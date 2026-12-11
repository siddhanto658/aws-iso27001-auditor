"""Spectrum 2: Data Protection & Jurisdiction Residency evaluators."""

from __future__ import annotations

from aws_audit.auditors.common import (
    CheckFn,
    bpa_fully_enabled,
    make_finding,
    policy_denies_delete,
    policy_denies_insecure_transport,
)
from aws_audit.models import (
    AuditRule,
    AwsAccountSnapshot,
    CheckStatus,
    CompanyProfile,
    Finding,
    ResolvedJurisdictionContext,
)


def check_jurisdiction_region_residency(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    allowed = set(ctx.allowed_aws_regions)
    findings: list[Finding] = []
    for bucket in snap.s3_buckets:
        if bucket.get("region") and bucket["region"] not in allowed:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"s3://{bucket['name']}",
                    bucket["region"],
                    f"S3 bucket '{bucket['name']}' resides in '{bucket['region']}', outside approved regions {ctx.allowed_aws_regions}.",
                )
            )
    for db in snap.rds_instances:
        if db.get("region") and db["region"] not in allowed:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"rds/{db['db_identifier']}",
                    db["region"],
                    f"RDS instance '{db['db_identifier']}' runs in unapproved region '{db['region']}'.",
                )
            )
    for vol in snap.ebs_volumes:
        if vol.get("region") and vol["region"] not in allowed:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"ebs/{vol['volume_id']}",
                    vol["region"],
                    f"EBS volume '{vol['volume_id']}' resides in unapproved region '{vol['region']}'.",
                )
            )
    for inst in snap.ec2_instances:
        if inst.get("region") and inst["region"] not in allowed:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"ec2/{inst['instance_id']}",
                    inst["region"],
                    f"EC2 instance '{inst['instance_id']}' runs in '{inst['region']}', violating jurisdiction residency.",
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:residency",
            snap.home_region,
            f"All workloads reside strictly within approved jurisdiction regions {ctx.allowed_aws_regions}.",
        )
    ]


def check_s3_block_public_access(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    findings: list[Finding] = []
    if not bpa_fully_enabled(snap.s3_account_bpa):
        findings.append(
            make_finding(
                rule,
                CheckStatus.FAIL,
                f"account:{snap.account_id}:s3-bpa",
                snap.home_region,
                "Account-level S3 Block Public Access is incomplete or disabled.",
            )
        )
    for b in snap.s3_buckets:
        if not bpa_fully_enabled(b.get("public_access_block")):
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"s3://{b['name']}",
                    b.get("region", snap.home_region),
                    f"Bucket '{b['name']}' is missing one or more S3 Block Public Access flags.",
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:s3-bpa",
            snap.home_region,
            "Account-level and all bucket-level S3 Block Public Access settings are enforced.",
        )
    ]


def check_s3_encryption_and_tls(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    if not snap.s3_buckets:
        return [
            make_finding(
                rule,
                CheckStatus.NOT_APPLICABLE,
                f"account:{snap.account_id}:s3",
                snap.home_region,
                "No S3 buckets present in snapshot.",
            )
        ]
    findings: list[Finding] = []
    for b in snap.s3_buckets:
        issues = []
        if not b.get("encrypted"):
            issues.append("missing default encryption")
        if not policy_denies_insecure_transport(b.get("policy")):
            issues.append("missing Deny on aws:SecureTransport=false")
        if issues:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"s3://{b['name']}",
                    b.get("region", snap.home_region),
                    f"Bucket '{b['name']}' encryption/TLS gap: {', '.join(issues)}.",
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:s3-tls",
            snap.home_region,
            "All S3 buckets enforce server-side encryption and HTTPS-only policies.",
        )
    ]


def check_s3_immutable_audit_buckets(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    audit_buckets = [b for b in snap.s3_buckets if b.get("is_audit_bucket")]
    if not audit_buckets:
        return [
            make_finding(
                rule,
                CheckStatus.WARN,
                f"account:{snap.account_id}:audit-buckets",
                snap.home_region,
                "No dedicated audit/compliance S3 bucket with Versioning + Object Lock identified.",
            )
        ]
    findings: list[Finding] = []
    for b in audit_buckets:
        versioned = b.get("versioning_status") == "Enabled"
        immutable = bool(b.get("object_lock_enabled")) or policy_denies_delete(b.get("policy"))
        if not (versioned and immutable):
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"s3://{b['name']}",
                    b.get("region", snap.home_region),
                    f"Audit bucket '{b['name']}' lacks WORM immutability (versioning={b.get('versioning_status')}, object_lock={b.get('object_lock_enabled')}).",
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"s3://{audit_buckets[0]['name']}",
            audit_buckets[0].get("region", snap.home_region),
            f"All {len(audit_buckets)} audit/compliance bucket(s) enforce Versioning + WORM protection.",
        )
    ]


def check_ebs_encryption_default_and_volumes(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    findings: list[Finding] = []
    for reg, enabled in snap.ebs_encryption_by_default.items():
        if not enabled:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"ebs-default/{reg}",
                    reg,
                    f"EBS Encryption by Default is disabled in region '{reg}'.",
                )
            )
    for vol in snap.ebs_volumes:
        if not vol.get("encrypted"):
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"ebs/{vol['volume_id']}",
                    vol.get("region", snap.home_region),
                    f"EBS volume '{vol['volume_id']}' ({vol.get('size_gb', 0)} GB) is unencrypted.",
                )
            )
    for sn in snap.ebs_snapshots:
        if not sn.get("encrypted"):
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"snapshot/{sn['snapshot_id']}",
                    sn.get("region", snap.home_region),
                    f"EBS snapshot '{sn['snapshot_id']}' is unencrypted.",
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:ebs-encryption",
            snap.home_region,
            "EBS default encryption is enabled and all volumes/snapshots are encrypted.",
        )
    ]


def check_rds_encryption_and_private(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    if not snap.rds_instances:
        return [
            make_finding(
                rule,
                CheckStatus.NOT_APPLICABLE,
                f"account:{snap.account_id}:rds",
                snap.home_region,
                "No RDS instances detected.",
            )
        ]
    findings: list[Finding] = []
    for db in snap.rds_instances:
        issues = []
        if not db.get("encrypted"):
            issues.append("StorageEncrypted=False")
        if db.get("publicly_accessible"):
            issues.append("PubliclyAccessible=True")
        if int(db.get("backup_retention_period", 0)) < 7:
            issues.append(f"backup_retention={db.get('backup_retention_period', 0)}d (<7d)")
        if issues:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"rds/{db['db_identifier']}",
                    db.get("region", snap.home_region),
                    f"RDS instance '{db['db_identifier']}' fails hardening: {', '.join(issues)}.",
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:rds",
            snap.home_region,
            "All RDS/Aurora databases are encrypted, private, and backed up (>=7d).",
        )
    ]


def check_kms_key_rotation(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    customer_keys = [k for k in snap.kms_keys if k.get("key_manager") == "CUSTOMER"]
    if not customer_keys:
        return [
            make_finding(
                rule,
                CheckStatus.NOT_APPLICABLE,
                f"account:{snap.account_id}:kms",
                snap.home_region,
                "No customer-managed KMS keys detected.",
            )
        ]
    findings = [
        make_finding(
            rule,
            CheckStatus.FAIL,
            f"kms/{k['key_id']}",
            k.get("region", snap.home_region),
            f"Customer-managed KMS key '{k['key_id']}' does not have automatic annual rotation enabled.",
        )
        for k in customer_keys
        if not k.get("rotation_enabled")
    ]
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:kms",
            snap.home_region,
            f"All {len(customer_keys)} customer-managed KMS key(s) enforce automatic rotation.",
        )
    ]


def check_secrets_manager_rotation(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    if not snap.secrets:
        return [
            make_finding(
                rule,
                CheckStatus.NOT_APPLICABLE,
                f"account:{snap.account_id}:secrets",
                snap.home_region,
                "No Secrets Manager secrets detected.",
            )
        ]
    findings = [
        make_finding(
            rule,
            CheckStatus.FAIL,
            f"secret/{s['name']}",
            s.get("region", snap.home_region),
            f"Secret '{s['name']}' does not have automatic rotation enabled.",
        )
        for s in snap.secrets
        if not s.get("rotation_enabled")
    ]
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:secrets",
            snap.home_region,
            f"All {len(snap.secrets)} Secrets Manager secret(s) have rotation enabled.",
        )
    ]


DATA_RESIDENCY_CHECKS: dict[str, CheckFn] = {
    "jurisdiction_region_residency": check_jurisdiction_region_residency,
    "s3_block_public_access": check_s3_block_public_access,
    "s3_encryption_and_tls": check_s3_encryption_and_tls,
    "s3_immutable_audit_buckets": check_s3_immutable_audit_buckets,
    "ebs_encryption_default_and_volumes": check_ebs_encryption_default_and_volumes,
    "rds_encryption_and_private": check_rds_encryption_and_private,
    "kms_key_rotation": check_kms_key_rotation,
    "secrets_manager_rotation": check_secrets_manager_rotation,
}
