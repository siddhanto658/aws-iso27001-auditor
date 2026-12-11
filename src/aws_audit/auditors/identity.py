"""Spectrum 1: Identity & Access Governance (IAM / STS / SSO) evaluators."""

from __future__ import annotations

from aws_audit.auditors.common import CheckFn, as_list, days_since, make_finding
from aws_audit.models import (
    AuditRule,
    AwsAccountSnapshot,
    CheckStatus,
    CompanyProfile,
    Finding,
    ResolvedJurisdictionContext,
)


def check_iam_root_mfa_and_keys(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    summary = snap.iam_account_summary
    mfa = int(summary.get("AccountMFAEnabled", 0))
    keys = int(summary.get("AccountAccessKeysPresent", 0))
    if mfa == 1 and keys == 0:
        return [
            make_finding(
                rule,
                CheckStatus.PASS,
                f"account:{snap.account_id}:root",
                "global",
                "Root user has MFA enabled and holds zero active access keys.",
            )
        ]
    issues = []
    if mfa != 1:
        issues.append("root MFA disabled")
    if keys > 0:
        issues.append(f"{keys} root access key(s) present")
    return [
        make_finding(
            rule,
            CheckStatus.FAIL,
            f"account:{snap.account_id}:root",
            "global",
            f"Root account exposure detected: {', '.join(issues)}.",
        )
    ]


def check_iam_users_mfa_and_sso(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    findings = [
        make_finding(
            rule,
            CheckStatus.FAIL,
            f"iam-user/{u['UserName']}",
            "global",
            f"Console IAM user '{u['UserName']}' does not have an MFA device registered.",
        )
        for u in snap.iam_users
        if u.get("HasLoginProfile") and int(u.get("MfaCount", 0)) == 0
    ]
    if findings:
        return findings
    if snap.iam_users and not snap.sso_instances:
        return [
            make_finding(
                rule,
                CheckStatus.WARN,
                f"account:{snap.account_id}:sso",
                "global",
                "Console IAM users have MFA, but static IAM users remain instead of AWS IAM Identity Center (SSO).",
            )
        ]
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:iam-users",
            "global",
            "All human access uses MFA or federated AWS IAM Identity Center.",
        )
    ]


def check_iam_access_key_hygiene(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    findings: list[Finding] = []
    for u in snap.iam_users:
        uname = u.get("UserName", "unknown")
        for key in u.get("AccessKeys", []):
            if key.get("Status") != "Active":
                continue
            key_id = key.get("AccessKeyId", "unknown")
            age_days = days_since(key.get("CreateDate"))
            idle_days = days_since(key.get("LastUsedDate"))
            reasons = []
            if age_days is not None and age_days > 90:
                reasons.append(f"created {int(age_days)}d ago (>90d)")
            if idle_days is not None and idle_days > 45:
                reasons.append(f"unused for {int(idle_days)}d (>45d)")
            elif idle_days is None and age_days is not None and age_days > 45:
                reasons.append(f"never used in {int(age_days)}d")
            if reasons:
                findings.append(
                    make_finding(
                        rule,
                        CheckStatus.FAIL,
                        f"iam-key/{uname}:{key_id}",
                        "global",
                        f"Active static IAM key '{key_id}' for '{uname}' violates hygiene ({'; '.join(reasons)}).",
                    )
                )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:access-keys",
            "global",
            "No stale (>90d) or unused (>45d) static IAM access keys found.",
        )
    ]


def check_iam_no_wildcard_admin(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    findings: list[Finding] = []
    for pol in snap.iam_policies:
        doc = pol.get("Document") or {}
        for stmt in as_list(doc.get("Statement")):
            if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
                continue
            actions = [str(a) for a in as_list(stmt.get("Action"))]
            resources = [str(r) for r in as_list(stmt.get("Resource"))]
            if ("*" in actions or "*:*" in actions) and "*" in resources:
                findings.append(
                    make_finding(
                        rule,
                        CheckStatus.FAIL,
                        f"iam-policy/{pol.get('PolicyName', 'unknown')}",
                        "global",
                        f"Customer policy '{pol.get('PolicyName')}' grants full wildcard '*:*' on Resource '*'.",
                    )
                )
                break
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:iam-policies",
            "global",
            "Zero customer-managed policies grant full administrative '*:*' wildcards.",
        )
    ]


def check_iam_cross_account_external_id(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    findings: list[Finding] = []
    for role in snap.iam_roles:
        doc = role.get("AssumeRolePolicyDocument") or {}
        for stmt in as_list(doc.get("Statement")):
            if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
                continue
            aws_prins = as_list((stmt.get("Principal") or {}).get("AWS"))
            external = [
                p
                for p in aws_prins
                if isinstance(p, str)
                and snap.account_id not in p
                and not p.endswith(":service-role")
            ]
            if not external:
                continue
            cond_str = str(stmt.get("Condition") or {})
            has_guard = any(
                k in cond_str
                for k in ("sts:ExternalId", "aws:PrincipalOrgID", "aws:MultiFactorAuthPresent")
            )
            if not has_guard:
                findings.append(
                    make_finding(
                        rule,
                        CheckStatus.FAIL,
                        f"iam-role/{role.get('RoleName', 'unknown')}",
                        "global",
                        f"Cross-account trust on role '{role.get('RoleName')}' ({external[0]}) lacks sts:ExternalId, PrincipalOrgID, or MFA condition.",
                    )
                )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:cross-account-roles",
            "global",
            "All cross-account IAM trust policies enforce ExternalId, PrincipalOrgID, or MFA guards.",
        )
    ]


def check_iam_access_analyzer_enabled(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    active = [a for a in snap.access_analyzers if str(a.get("status", "")).upper() == "ACTIVE"]
    if active:
        return [
            make_finding(
                rule,
                CheckStatus.PASS,
                f"access-analyzer/{active[0].get('name', 'active')}",
                active[0].get("region", snap.home_region),
                f"IAM Access Analyzer is active ({len(active)} analyzer(s)).",
            )
        ]
    return [
        make_finding(
            rule,
            CheckStatus.FAIL,
            f"account:{snap.account_id}:access-analyzer",
            snap.home_region,
            "No active AWS IAM Access Analyzer found to detect unintended external access.",
        )
    ]


def check_iam_password_policy(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    pol = snap.iam_password_policy
    if not pol:
        passed = bool(snap.sso_instances and not snap.iam_users)
        return [
            make_finding(
                rule,
                CheckStatus.PASS if passed else CheckStatus.FAIL,
                f"account:{snap.account_id}:password-policy",
                "global",
                "SSO federation active with zero static IAM users."
                if passed
                else "No custom IAM account password policy configured.",
            )
        ]

    gaps = []
    min_len = int(pol.get("MinimumPasswordLength", 0))
    reuse = int(pol.get("PasswordReusePrevention", 0))
    if min_len < 14:
        gaps.append(f"MinimumPasswordLength={min_len} (<14)")
    if reuse < 24:
        gaps.append(f"PasswordReusePrevention={reuse} (<24)")
    for req_key in (
        "RequireSymbols",
        "RequireNumbers",
        "RequireUppercaseCharacters",
        "RequireLowercaseCharacters",
    ):
        if not pol.get(req_key):
            gaps.append(f"{req_key}=False")
    if gaps:
        return [
            make_finding(
                rule,
                CheckStatus.FAIL,
                f"account:{snap.account_id}:password-policy",
                "global",
                f"IAM password policy falls below CIS v5 baseline: {', '.join(gaps)}.",
            )
        ]
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:password-policy",
            "global",
            "IAM password policy enforces >=14 chars, complexity, and 24-password reuse history.",
        )
    ]


IDENTITY_CHECKS: dict[str, CheckFn] = {
    "iam_root_mfa_and_keys": check_iam_root_mfa_and_keys,
    "iam_users_mfa_and_sso": check_iam_users_mfa_and_sso,
    "iam_access_key_hygiene": check_iam_access_key_hygiene,
    "iam_no_wildcard_admin": check_iam_no_wildcard_admin,
    "iam_cross_account_external_id": check_iam_cross_account_external_id,
    "iam_access_analyzer_enabled": check_iam_access_analyzer_enabled,
    "iam_password_policy": check_iam_password_policy,
}
