"""Spectrum 4: Logging, Threat Detection & Incident Readiness evaluators."""

from __future__ import annotations

from aws_audit.auditors.common import CheckFn, make_finding
from aws_audit.models import (
    AuditRule,
    AwsAccountSnapshot,
    CheckStatus,
    CompanyProfile,
    Finding,
    ResolvedJurisdictionContext,
)


def check_cloudtrail_multi_region_validated(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    if not snap.cloudtrails:
        return [
            make_finding(
                rule,
                CheckStatus.FAIL,
                f"account:{snap.account_id}:cloudtrail",
                snap.home_region,
                "No CloudTrail trails configured in account.",
            )
        ]
    compliant = [
        tr
        for tr in snap.cloudtrails
        if tr.get("is_multi_region")
        and tr.get("log_file_validation")
        and tr.get("is_logging")
        and tr.get("kms_key_id")
    ]
    if compliant:
        return [
            make_finding(
                rule,
                CheckStatus.PASS,
                f"cloudtrail/{compliant[0]['name']}",
                compliant[0].get("region", snap.home_region),
                f"Multi-region KMS-encrypted CloudTrail '{compliant[0]['name']}' is logging with file validation enabled.",
            )
        ]
    first = snap.cloudtrails[0]
    gaps = []
    if not first.get("is_multi_region"):
        gaps.append("single-region only")
    if not first.get("log_file_validation"):
        gaps.append("log file validation off")
    if not first.get("kms_key_id"):
        gaps.append("not KMS encrypted")
    if not first.get("is_logging"):
        gaps.append("logging stopped")
    return [
        make_finding(
            rule,
            CheckStatus.FAIL,
            f"cloudtrail/{first['name']}",
            first.get("region", snap.home_region),
            f"CloudTrail '{first['name']}' fails full audit readiness ({', '.join(gaps)}).",
        )
    ]


def check_log_retention_jurisdiction_sla(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    if not snap.cloudwatch_log_groups:
        return [
            make_finding(
                rule,
                CheckStatus.NOT_APPLICABLE,
                f"account:{snap.account_id}:logs",
                snap.home_region,
                "No CloudWatch Log Groups present in snapshot.",
            )
        ]
    min_days = ctx.required_min_log_retention_days
    findings: list[Finding] = []
    for lg in snap.cloudwatch_log_groups:
        ret = lg.get("retention_in_days")
        stored_gb = float(lg.get("stored_bytes", 0)) / (1024**3)
        if ret is None:
            savings = round(0.03 * stored_gb * 0.55, 2)
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"logs:{lg['name']}",
                    lg.get("region", snap.home_region),
                    f"Log Group '{lg['name']}' is set to Never Expire ({stored_gb:.1f} GB); enforce >= {min_days}d retention + IA log class.",
                    est_monthly_savings_usd=savings,
                )
            )
        elif int(ret) < min_days:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"logs:{lg['name']}",
                    lg.get("region", snap.home_region),
                    f"Log Group '{lg['name']}' retention ({ret}d) falls below strictest jurisdiction SLA ({min_days}d).",
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:logs",
            snap.home_region,
            f"All CloudWatch Log Groups enforce bounded >= {min_days}d retention.",
        )
    ]


def check_guardduty_and_securityhub_enabled(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    active_regs = set(snap.active_regions or [snap.home_region])
    gd_regs = {
        d["region"]
        for d in snap.guardduty_detectors
        if str(d.get("status", "")).upper() == "ENABLED"
    }
    sh_regs = {h["region"] for h in snap.securityhub_hubs}
    missing_gd = sorted(active_regs - gd_regs)
    missing_sh = sorted(active_regs - sh_regs)
    if not missing_gd and not missing_sh:
        return [
            make_finding(
                rule,
                CheckStatus.PASS,
                f"account:{snap.account_id}:threat-detection",
                snap.home_region,
                f"GuardDuty and Security Hub are active across all {len(active_regs)} active region(s).",
            )
        ]
    gaps = []
    if missing_gd:
        gaps.append(f"GuardDuty missing in {missing_gd}")
    if missing_sh:
        gaps.append(f"Security Hub missing in {missing_sh}")
    return [
        make_finding(
            rule,
            CheckStatus.FAIL,
            f"account:{snap.account_id}:threat-detection",
            snap.home_region,
            f"Threat detection coverage gap: {'; '.join(gaps)}.",
        )
    ]


def check_config_and_backup_vault_lock(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    recording = [c for c in snap.config_recorders if c.get("recording")]
    locked_vaults = [v for v in snap.backup_vaults if v.get("locked")]
    issues = []
    if not recording:
        issues.append("AWS Config recorder not actively recording")
    if not snap.backup_vaults:
        issues.append("no AWS Backup vaults configured")
    elif not locked_vaults:
        issues.append("AWS Backup Vault Lock disabled")
    if issues:
        return [
            make_finding(
                rule,
                CheckStatus.FAIL,
                f"account:{snap.account_id}:config-backup",
                snap.home_region,
                f"Configuration & ransomware resilience gap: {'; '.join(issues)}.",
            )
        ]
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:config-backup",
            snap.home_region,
            "AWS Config is actively recording and Backup Vault Lock is enabled.",
        )
    ]


LOGGING_IR_CHECKS: dict[str, CheckFn] = {
    "cloudtrail_multi_region_validated": check_cloudtrail_multi_region_validated,
    "log_retention_jurisdiction_sla": check_log_retention_jurisdiction_sla,
    "guardduty_and_securityhub_enabled": check_guardduty_and_securityhub_enabled,
    "config_and_backup_vault_lock": check_config_and_backup_vault_lock,
}
