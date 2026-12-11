"""Shared evaluation helpers for all 7 audit spectra."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from aws_audit.models import (
    AuditRule,
    AwsAccountSnapshot,
    CheckStatus,
    CompanyProfile,
    Finding,
    ResolvedJurisdictionContext,
)

CheckFn = Callable[
    [AuditRule, AwsAccountSnapshot, CompanyProfile, ResolvedJurisdictionContext],
    list[Finding],
]

SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    9200: "Elasticsearch/OpenSearch",
}

DEPRECATED_LAMBDA_RUNTIMES = {
    "python3.6",
    "python3.7",
    "python3.8",
    "python3.9",
    "nodejs12.x",
    "nodejs14.x",
    "nodejs16.x",
    "nodejs18.x",
    "dotnetcore3.1",
    "dotnet6",
    "ruby2.7",
    "java8",
    "go1.x",
}

GRAVITON_PREFIXES = ("t4g.", "c6g", "c7g", "c8g", "m6g", "m7g", "m8g", "r6g", "r7g", "r8g")
MODERN_TLS_POLICIES = ("TLS13", "FS-1-2-Res", "TLS-1-2-Ext")
SECRET_ENV_MARKERS = ("PASSWORD", "SECRET", "API_KEY", "PRIVATE_KEY", "TOKEN", "ACCESS_KEY")


def as_list(val: Any) -> list[Any]:
    """Normalize optional scalar-or-list IAM/resource JSON fields into a list."""
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def parse_iso_dt(ts: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp safely to a UTC-aware datetime."""
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt
    except ValueError:
        return None


def days_since(ts: str | None) -> float | None:
    """Return elapsed days since an ISO-8601 timestamp, or None if unavailable."""
    dt = parse_iso_dt(ts)
    if dt is None:
        return None
    return max(0.0, (datetime.now(UTC) - dt).total_seconds() / 86400.0)


def make_finding(
    rule: AuditRule,
    status: CheckStatus,
    resource_id: str,
    region: str,
    message: str,
    est_monthly_savings_usd: float = 0.0,
    metadata: dict[str, Any] | None = None,
) -> Finding:
    """Construct a Finding pre-populated with rule remediation and framework citations."""
    return Finding(
        rule_id=rule.id,
        rule_title=rule.title,
        spectrum=rule.spectrum,
        severity=rule.severity,
        status=status,
        resource_id=resource_id,
        region=region,
        message=message,
        remediation_summary=rule.remediation_summary,
        better_workway=rule.better_workway,
        cli_remediation=rule.cli_remediation,
        terraform_snippet=rule.terraform_snippet,
        aws_feature_id=rule.aws_feature_id,
        framework_refs=[f"{m.framework_id}:{m.control_ref}" for m in rule.mappings],
        est_monthly_savings_usd=round(est_monthly_savings_usd, 2),
        metadata=metadata or {},
    )


def bpa_fully_enabled(bpa: dict[str, Any] | None) -> bool:
    """Verify all 4 S3 Block Public Access flags are True."""
    if not bpa:
        return False
    return all(
        bool(bpa.get(flag))
        for flag in (
            "BlockPublicAcls",
            "IgnorePublicAcls",
            "BlockPublicPolicy",
            "RestrictPublicBuckets",
        )
    )


def policy_denies_insecure_transport(policy: dict[str, Any] | None) -> bool:
    """Check whether a bucket policy explicitly denies requests where aws:SecureTransport is false."""
    for stmt in as_list((policy or {}).get("Statement")):
        if not isinstance(stmt, dict) or stmt.get("Effect") != "Deny":
            continue
        cond = stmt.get("Condition") or {}
        for cond_block in (cond.get("Bool") or {}, cond.get("BoolIfExists") or {}):
            val = cond_block.get("aws:SecureTransport")
            if val is not None and str(val).lower() == "false":
                return True
    return False


def policy_denies_delete(policy: dict[str, Any] | None) -> bool:
    """Check whether a bucket policy explicitly denies S3 object deletion actions."""
    for stmt in as_list((policy or {}).get("Statement")):
        if not isinstance(stmt, dict) or stmt.get("Effect") != "Deny":
            continue
        actions = [str(a).lower() for a in as_list(stmt.get("Action"))]
        if any("s3:deleteobject" in a or a == "s3:*" or a == "*" for a in actions):
            return True
    return False


def has_open_cidr(perm: dict[str, Any]) -> bool:
    """Check whether an EC2 Security Group permission allows 0.0.0.0/0 or ::/0."""
    ipv4 = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", []))
    ipv6 = any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
    return ipv4 or ipv6


def exposed_sensitive_ports(perm: dict[str, Any]) -> list[str]:
    """Return sensitive port labels exposed to the public internet by a Security Group rule."""
    if not has_open_cidr(perm):
        return []
    if str(perm.get("IpProtocol", "")) == "-1":
        return ["ALL(-1)"]
    from_p = perm.get("FromPort")
    to_p = perm.get("ToPort")
    if from_p is None or to_p is None:
        return []
    return [
        f"{port}/{label}"
        for port, label in SENSITIVE_PORTS.items()
        if int(from_p) <= port <= int(to_p)
    ]


def is_graviton_instance(instance_type: str, arch: str = "") -> bool:
    """Determine if an EC2, RDS, or compute shape targets AWS Graviton (arm64)."""
    if arch.lower() == "arm64":
        return True
    clean = instance_type.lower().removeprefix("db.")
    return clean.startswith(GRAVITON_PREFIXES)


def has_secret_like_env(keys: list[str]) -> list[str]:
    """Return environment variable names resembling hardcoded secret/token keys."""
    return [k for k in keys if any(marker in str(k).upper() for marker in SECRET_ENV_MARKERS)]
