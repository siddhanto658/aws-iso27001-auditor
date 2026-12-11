"""Spectrum 7: FinOps & Cost-Efficient Workways evaluators."""

from __future__ import annotations

from aws_audit.auditors.common import CheckFn, days_since, is_graviton_instance, make_finding
from aws_audit.models import (
    AuditRule,
    AwsAccountSnapshot,
    CheckStatus,
    CompanyProfile,
    Finding,
    ResolvedJurisdictionContext,
)


def check_finops_ebs_gp2_to_gp3(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    gp2 = [v for v in snap.ebs_volumes if v.get("volume_type") == "gp2"]
    if not gp2:
        return [
            make_finding(
                rule,
                CheckStatus.PASS if snap.ebs_volumes else CheckStatus.NOT_APPLICABLE,
                f"account:{snap.account_id}:ebs-gp3",
                snap.home_region,
                "All EBS volumes already run modern gp3 (or higher) storage."
                if snap.ebs_volumes
                else "No EBS volumes detected.",
            )
        ]
    return [
        make_finding(
            rule,
            CheckStatus.FAIL,
            f"ebs/{v['volume_id']}",
            v.get("region", snap.home_region),
            f"EBS volume '{v['volume_id']}' ({v.get('size_gb', 0)} GB) uses legacy gp2; migrate zero-downtime to gp3.",
            est_monthly_savings_usd=0.02 * float(v.get("size_gb", 0)),
        )
        for v in gp2
    ]


def check_finops_orphaned_resources(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    findings: list[Finding] = []
    for v in snap.ebs_volumes:
        if v.get("state") == "available":
            gb = float(v.get("size_gb", 0))
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"ebs/{v['volume_id']}",
                    v.get("region", snap.home_region),
                    f"Unattached EBS volume '{v['volume_id']}' ({gb:.0f} GB, state=available) burns idle storage spend.",
                    est_monthly_savings_usd=0.10 * gb,
                )
            )
    for eip in snap.elastic_ips:
        if not eip.get("associated"):
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"eip/{eip.get('public_ip') or eip.get('allocation_id')}",
                    eip.get("region", snap.home_region),
                    f"Unassociated Elastic IP '{eip.get('public_ip')}' incurs idle IPv4 fees.",
                    est_monthly_savings_usd=3.65,
                )
            )
    for sn in snap.ebs_snapshots:
        age = days_since(sn.get("start_time"))
        if age is not None and age > 90:
            gb = float(sn.get("volume_size_gb", 0))
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.WARN,
                    f"snapshot/{sn['snapshot_id']}",
                    sn.get("region", snap.home_region),
                    f"EBS snapshot '{sn['snapshot_id']}' ({gb:.0f} GB) is {int(age)}d old (>90d); review via DLM lifecycle.",
                    est_monthly_savings_usd=0.05 * gb,
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:orphaned",
            snap.home_region,
            "No unattached EBS volumes, idle Elastic IPs, or stale (>90d) snapshots found.",
        )
    ]


def check_finops_nat_gateway_endpoints(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    if not snap.nat_gateways:
        return [
            make_finding(
                rule,
                CheckStatus.NOT_APPLICABLE,
                f"account:{snap.account_id}:nat-endpoints",
                snap.home_region,
                "No active NAT Gateways detected.",
            )
        ]
    vpc_nats: dict[tuple[str, str], int] = {}
    for ng in snap.nat_gateways:
        key = (ng.get("vpc_id", "unknown"), ng.get("region", snap.home_region))
        vpc_nats[key] = vpc_nats.get(key, 0) + 1

    findings: list[Finding] = []
    for (vpc_id, reg), count in vpc_nats.items():
        services = [
            ep.get("service_name", "").lower()
            for ep in snap.vpc_endpoints
            if ep.get("vpc_id") == vpc_id
        ]
        missing = [svc for svc in ("s3", "dynamodb") if not any(svc in s for s in services)]
        if missing:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"vpc/{vpc_id}",
                    reg,
                    f"VPC '{vpc_id}' runs {count} NAT Gateway(s) without free Gateway Endpoint(s) for {', '.join(missing)}.",
                    est_monthly_savings_usd=32.0 * len(missing),
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:nat-endpoints",
            snap.home_region,
            "All VPCs with NAT Gateways route S3 & DynamoDB traffic via free Gateway Endpoints.",
        )
    ]


def check_finops_graviton_modernization(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    has_compute = bool(snap.ec2_instances or snap.rds_instances or snap.lambda_functions)
    if not has_compute:
        return [
            make_finding(
                rule,
                CheckStatus.NOT_APPLICABLE,
                f"account:{snap.account_id}:graviton",
                snap.home_region,
                "No EC2, RDS, or Lambda compute workloads present.",
            )
        ]
    findings: list[Finding] = []
    for inst in snap.ec2_instances:
        itype = inst.get("instance_type", "")
        if not is_graviton_instance(itype, inst.get("architecture", "")):
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.WARN,
                    f"ec2/{inst['instance_id']}",
                    inst.get("region", snap.home_region),
                    f"EC2 '{inst['instance_id']}' ({itype}) runs x86; adopt Graviton4 (c8g/m8g/t4g) for ~20%-40% price-perf savings.",
                    est_monthly_savings_usd=18.0,
                )
            )
    for db in snap.rds_instances:
        icls = db.get("instance_class", "")
        if not is_graviton_instance(icls):
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.WARN,
                    f"rds/{db['db_identifier']}",
                    db.get("region", snap.home_region),
                    f"RDS '{db['db_identifier']}' ({icls}) runs x86; modernize to db.r7g/db.r8g/db.t4g Graviton.",
                    est_monthly_savings_usd=25.0,
                )
            )
    for fn in snap.lambda_functions:
        archs = [a.lower() for a in fn.get("architectures", ["x86_64"])]
        if "arm64" not in archs:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.WARN,
                    f"lambda/{fn['function_name']}",
                    fn.get("region", snap.home_region),
                    f"Lambda '{fn['function_name']}' uses {archs}; switch to arm64 Graviton (~20% cheaper duration).",
                    est_monthly_savings_usd=4.0,
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:graviton",
            snap.home_region,
            "All active EC2, RDS, and Lambda workloads run on AWS Graviton (arm64).",
        )
    ]


def check_finops_s3_lifecycle_tiering(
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
                f"account:{snap.account_id}:s3-lifecycle",
                snap.home_region,
                "No S3 buckets detected.",
            )
        ]
    findings = []
    for b in snap.s3_buckets:
        if not b.get("has_lifecycle_or_tiering"):
            gb = float(b.get("size_gb", 0) or 0)
            savings = round(0.01 * gb, 2) if gb > 0 else 5.0
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.WARN,
                    f"s3://{b['name']}",
                    b.get("region", snap.home_region),
                    f"Bucket '{b['name']}' lacks Lifecycle / Intelligent-Tiering & AbortIncompleteMultipartUpload rules.",
                    est_monthly_savings_usd=savings,
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:s3-lifecycle",
            snap.home_region,
            "All S3 buckets implement automated Lifecycle or Intelligent-Tiering policies.",
        )
    ]


def check_finops_idle_alb_and_savings_plans(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    findings: list[Finding] = []
    for lb in snap.load_balancers:
        if int(lb.get("target_count", 0)) == 0:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"alb/{lb['name']}",
                    lb.get("region", snap.home_region),
                    f"Load balancer '{lb['name']}' has 0 targets and burns baseline hourly ALB fees.",
                    est_monthly_savings_usd=22.0,
                )
            )
    if (snap.ec2_instances or snap.ecs_task_definitions) and not snap.savings_plans:
        sp_est = round(max(15.0, (profile.monthly_aws_spend_usd or 300.0) * 0.12), 2)
        findings.append(
            make_finding(
                rule,
                CheckStatus.WARN,
                f"account:{snap.account_id}:savings-plans",
                snap.home_region,
                "Steady-state compute detected with zero active AWS Compute Savings Plans.",
                est_monthly_savings_usd=sp_est,
            )
        )
    if not snap.cost_optimization_hub_enabled:
        findings.append(
            make_finding(
                rule,
                CheckStatus.WARN,
                f"account:{snap.account_id}:cost-optimization-hub",
                snap.home_region,
                "AWS Cost Optimization Hub is disabled.",
            )
        )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:finops-governance",
            snap.home_region,
            "Active Savings Plans, Cost Optimization Hub, and zero idle load balancers verified.",
        )
    ]


FINOPS_CHECKS: dict[str, CheckFn] = {
    "finops_ebs_gp2_to_gp3": check_finops_ebs_gp2_to_gp3,
    "finops_orphaned_resources": check_finops_orphaned_resources,
    "finops_nat_gateway_endpoints": check_finops_nat_gateway_endpoints,
    "finops_graviton_modernization": check_finops_graviton_modernization,
    "finops_s3_lifecycle_tiering": check_finops_s3_lifecycle_tiering,
    "finops_idle_alb_and_savings_plans": check_finops_idle_alb_and_savings_plans,
}
