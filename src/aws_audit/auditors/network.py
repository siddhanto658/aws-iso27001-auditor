"""Spectrum 3: Network & Perimeter Defense evaluators."""

from __future__ import annotations

from aws_audit.auditors.common import (
    MODERN_TLS_POLICIES,
    CheckFn,
    exposed_sensitive_ports,
    make_finding,
)
from aws_audit.models import (
    AuditRule,
    AwsAccountSnapshot,
    CheckStatus,
    CompanyProfile,
    Finding,
    ResolvedJurisdictionContext,
)


def check_vpc_block_public_access_enabled(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    regions_to_check = sorted({v.get("region", snap.home_region) for v in snap.vpcs} or set(snap.active_regions))
    findings = []
    for reg in regions_to_check:
        mode = str(snap.vpc_block_public_access.get(reg, "off")).lower()
        if mode in ("off", "none", ""):
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"vpc-bpa/{reg}",
                    reg,
                    f"Amazon VPC Block Public Access is '{mode or 'off'}' in '{reg}'. Enable block-ingress or block-bidirectional.",
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:vpc-bpa",
            snap.home_region,
            "Amazon VPC Block Public Access is enforced across active VPC regions.",
        )
    ]


def check_sg_no_unrestricted_sensitive_ports(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    findings: list[Finding] = []
    for sg in snap.security_groups:
        exposed: list[str] = []
        for perm in sg.get("ip_permissions", []):
            exposed.extend(exposed_sensitive_ports(perm))
        if exposed:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"sg/{sg['group_id']}",
                    sg.get("region", snap.home_region),
                    f"Security Group '{sg.get('group_name') or sg['group_id']}' exposes sensitive ports publicly: {', '.join(sorted(set(exposed)))}.",
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:security-groups",
            snap.home_region,
            "Zero Security Groups expose SSH, RDP, or database ports to 0.0.0.0/0 or ::/0.",
        )
    ]


def check_vpc_flow_logs_enabled(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    if not snap.vpcs:
        return [
            make_finding(
                rule,
                CheckStatus.NOT_APPLICABLE,
                f"account:{snap.account_id}:vpcs",
                snap.home_region,
                "No VPCs found in snapshot.",
            )
        ]
    logged_vpcs = {
        fl.get("resource_id")
        for fl in snap.vpc_flow_logs
        if str(fl.get("status", "ACTIVE")).upper() == "ACTIVE"
    }
    findings = [
        make_finding(
            rule,
            CheckStatus.FAIL,
            f"vpc/{v['vpc_id']}",
            v.get("region", snap.home_region),
            f"VPC '{v['vpc_id']}' does not have active VPC Flow Logs enabled.",
        )
        for v in snap.vpcs
        if not v.get("is_default") and v["vpc_id"] not in logged_vpcs
    ]
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:vpc-flow-logs",
            snap.home_region,
            "All active custom VPCs stream active VPC Flow Logs.",
        )
    ]


def check_default_vpc_isolation(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    ec2_vpcs = {inst.get("vpc_id") for inst in snap.ec2_instances if inst.get("vpc_id")}
    findings: list[Finding] = []
    for v in snap.vpcs:
        if not v.get("is_default"):
            continue
        in_use = v["vpc_id"] in ec2_vpcs
        findings.append(
            make_finding(
                rule,
                CheckStatus.FAIL if in_use else CheckStatus.WARN,
                f"vpc/{v['vpc_id']}",
                v.get("region", snap.home_region),
                (
                    f"Active workloads are running inside Default VPC '{v['vpc_id']}' ({v.get('region')})."
                    if in_use
                    else f"Default VPC '{v['vpc_id']}' remains unisolated in '{v.get('region')}'."
                ),
            )
        )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:default-vpc",
            snap.home_region,
            "No active workloads or unisolated Default VPCs detected.",
        )
    ]


def check_alb_tls_and_waf(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    public_albs = [lb for lb in snap.load_balancers if lb.get("scheme", "internet-facing") == "internet-facing"]
    if not public_albs:
        return [
            make_finding(
                rule,
                CheckStatus.NOT_APPLICABLE,
                f"account:{snap.account_id}:alb",
                snap.home_region,
                "No internet-facing Application Load Balancers present.",
            )
        ]
    findings: list[Finding] = []
    for lb in public_albs:
        issues = []
        if not lb.get("has_waf"):
            issues.append("no AWS WAFv2 WebACL attached")
        policies = lb.get("ssl_policies", [])
        if not policies or not any(any(m in p for m in MODERN_TLS_POLICIES) for p in policies):
            issues.append(f"weak/missing TLS 1.3 SSL policy ({policies or 'none'})")
        if issues:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"alb/{lb['name']}",
                    lb.get("region", snap.home_region),
                    f"Internet-facing ALB '{lb['name']}' exposes {', '.join(issues)}.",
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:alb",
            snap.home_region,
            f"All {len(public_albs)} public ALB(s) enforce TLS 1.3 policies and AWS WAFv2 protection.",
        )
    ]


NETWORK_CHECKS: dict[str, CheckFn] = {
    "vpc_block_public_access_enabled": check_vpc_block_public_access_enabled,
    "sg_no_unrestricted_sensitive_ports": check_sg_no_unrestricted_sensitive_ports,
    "vpc_flow_logs_enabled": check_vpc_flow_logs_enabled,
    "default_vpc_isolation": check_default_vpc_isolation,
    "alb_tls_and_waf": check_alb_tls_and_waf,
}
