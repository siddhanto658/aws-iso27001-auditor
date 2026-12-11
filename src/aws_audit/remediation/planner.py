"""Prioritized remediation & FinOps workway recommendation planner."""

from __future__ import annotations

from aws_audit.models import (
    AuditRule,
    AwsFeature,
    CheckStatus,
    Finding,
    Severity,
    WorkwayRecommendation,
)

SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

EFFORT_BY_CHECK_KEY: dict[str, str] = {
    "jurisdiction_region_residency": "High",
    "ai_residency_and_sagemaker_hardening": "High",
    "default_vpc_isolation": "High",
    "finops_graviton_modernization": "Medium",
    "ebs_encryption_default_and_volumes": "Medium",
    "rds_encryption_and_private": "Medium",
    "config_and_backup_vault_lock": "Medium",
    "ecs_and_ecr_hardening": "Medium",
}


def build_workway_recommendations(
    findings: list[Finding],
    rules_by_id: dict[str, AuditRule],
    features_by_id: dict[str, AwsFeature],
) -> list[WorkwayRecommendation]:
    """Group non-passing findings into ranked security & FinOps remediation workways."""
    grouped: dict[str, list[Finding]] = {}
    for f in findings:
        if f.status in (CheckStatus.FAIL, CheckStatus.WARN):
            grouped.setdefault(f.rule_id, []).append(f)

    recs: list[WorkwayRecommendation] = []
    for rule_id, rule_findings in grouped.items():
        rule = rules_by_id.get(rule_id)
        if not rule:
            continue
        feat = features_by_id.get(rule.aws_feature_id) if rule.aws_feature_id else None
        monthly = round(sum(f.est_monthly_savings_usd for f in rule_findings), 2)
        annual = round(monthly * 12.0, 2)
        resources = [f"{f.resource_id} ({f.region})" for f in rule_findings[:6]]
        if len(rule_findings) > 6:
            resources.append(f"... +{len(rule_findings) - 6} more")

        recs.append(
            WorkwayRecommendation(
                priority_rank=0,
                rule_id=rule.id,
                title=rule.title,
                spectrum=rule.spectrum,
                current_pattern=rule_findings[0].message,
                recommended_workway=rule.better_workway,
                aws_feature_name=feat.name if feat else None,
                affected_resources=resources,
                est_monthly_savings_usd=monthly,
                est_annual_savings_usd=annual,
                effort_level=EFFORT_BY_CHECK_KEY.get(rule.check_key, "Low"),
                cli_command=rule.cli_remediation,
                terraform_snippet=rule.terraform_snippet.strip(),
            )
        )

    recs.sort(
        key=lambda r: (
            -r.est_monthly_savings_usd,
            -SEVERITY_RANK.get(rules_by_id[r.rule_id].severity, 0),
            r.rule_id,
        )
    )
    for idx, rec in enumerate(recs, start=1):
        rec.priority_rank = idx
    return recs
