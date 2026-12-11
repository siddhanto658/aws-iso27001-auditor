"""Spectrum 6: AI & Data Pipeline Governance (Bedrock / SageMaker / ISO 22989) evaluators."""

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


def check_bedrock_logging_and_guardrails(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    has_ai = profile.uses_ai_workloads or bool(
        snap.bedrock_inference_profiles or snap.sagemaker_notebooks or snap.bedrock_guardrails
    )
    if not has_ai:
        return [
            make_finding(
                rule,
                CheckStatus.NOT_APPLICABLE,
                f"account:{snap.account_id}:bedrock",
                snap.home_region,
                "Company profile and snapshot report zero AI/ML workloads.",
            )
        ]
    logging_enabled = any(bool(v) for v in snap.bedrock_logging_config.values())
    has_guardrails = len(snap.bedrock_guardrails) > 0
    issues = []
    if not logging_enabled:
        issues.append("Bedrock Model Invocation Logging disabled")
    if not has_guardrails:
        issues.append("zero Bedrock Guardrails configured for PII/prompt-attack defense")
    if issues:
        return [
            make_finding(
                rule,
                CheckStatus.FAIL,
                f"account:{snap.account_id}:bedrock-ai-gov",
                snap.home_region,
                f"AI governance control gap: {'; '.join(issues)}.",
            )
        ]
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:bedrock-ai-gov",
            snap.home_region,
            "Amazon Bedrock invocation logging and Guardrails are configured.",
        )
    ]


def check_ai_residency_and_sagemaker_hardening(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    profile: CompanyProfile,
    ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    if not (
        profile.uses_ai_workloads or snap.bedrock_inference_profiles or snap.sagemaker_notebooks
    ):
        return [
            make_finding(
                rule,
                CheckStatus.NOT_APPLICABLE,
                f"account:{snap.account_id}:ai-residency",
                snap.home_region,
                "No Bedrock inference profiles or SageMaker notebooks detected.",
            )
        ]
    allowed = set(ctx.allowed_aws_regions)
    findings: list[Finding] = []
    for ip in snap.bedrock_inference_profiles:
        reg = ip.get("region", "")
        if reg and reg not in allowed:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"bedrock-profile/{ip.get('id', 'unknown')}",
                    reg,
                    f"Bedrock inference profile '{ip.get('id')}' routes prompts via '{reg}', outside approved {ctx.allowed_aws_regions}.",
                )
            )
    for nb in snap.sagemaker_notebooks:
        issues = []
        if nb.get("root_access") == "Enabled":
            issues.append("RootAccess=Enabled")
        if nb.get("direct_internet_access") == "Enabled":
            issues.append("DirectInternetAccess=Enabled")
        if not nb.get("kms_key_id"):
            issues.append("missing KMS encryption")
        if issues:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"sagemaker/{nb['name']}",
                    nb.get("region", snap.home_region),
                    f"SageMaker notebook '{nb['name']}' fails hardening: {', '.join(issues)}.",
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:ai-residency",
            snap.home_region,
            "AI inference profiles respect data residency and SageMaker notebooks are hardened.",
        )
    ]


AI_GOVERNANCE_CHECKS: dict[str, CheckFn] = {
    "bedrock_logging_and_guardrails": check_bedrock_logging_and_guardrails,
    "ai_residency_and_sagemaker_hardening": check_ai_residency_and_sagemaker_hardening,
}
