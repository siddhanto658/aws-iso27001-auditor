"""Core Pydantic domain models for CloudAegis AWS Auditor."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class CheckStatus(StrEnum):
    PASS = "PASS"  # nosec B105
    FAIL = "FAIL"
    WARN = "WARN"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class Spectrum(StrEnum):
    IDENTITY_ACCESS = "identity_access"
    DATA_RESIDENCY = "data_residency"
    NETWORK_PERIMETER = "network_perimeter"
    LOGGING_INCIDENT = "logging_incident"
    COMPUTE_SERVERLESS = "compute_serverless"
    AI_GOVERNANCE = "ai_governance"
    FINOPS_EFFICIENCY = "finops_efficiency"


SPECTRUM_LABELS: dict[str, str] = {
    Spectrum.IDENTITY_ACCESS.value: "Identity & Access Governance",
    Spectrum.DATA_RESIDENCY.value: "Data Protection & Residency",
    Spectrum.NETWORK_PERIMETER.value: "Network & Perimeter Defense",
    Spectrum.LOGGING_INCIDENT.value: "Logging, Threat Detection & IR",
    Spectrum.COMPUTE_SERVERLESS.value: "Compute, Containers & Serverless",
    Spectrum.AI_GOVERNANCE.value: "AI & Data Pipeline Governance",
    Spectrum.FINOPS_EFFICIENCY.value: "FinOps & Cost-Efficient Workways",
}


class Industry(StrEnum):
    ALL = "all"
    SAAS = "saas"
    FINTECH = "fintech"
    BANKING = "banking"
    HEALTHCARE = "healthcare"
    AI_GENAI = "ai"
    ECOMMERCE = "ecommerce"
    PUBLIC_SECTOR = "public_sector"


class Jurisdiction(BaseModel):
    code: str
    name: str
    scope_type: str  # global | continent | country
    parent_continent: str | None = None
    allowed_aws_regions: list[str] = Field(default_factory=list)
    residency_strictness: str = "recommended"
    breach_notification_hours: int | None = None
    min_log_retention_days: int = 180
    notes: str = ""


class ComplianceFramework(BaseModel):
    id: str
    name: str
    version: str
    jurisdiction_code: str
    industries: list[str] = Field(default_factory=lambda: ["all"])
    effective_date: str = ""
    summary: str
    source_url: str = ""


class AwsFeature(BaseModel):
    id: str
    name: str
    service: str
    category: str
    release_era: str
    aws_guideline: str
    cost_impact_summary: str
    security_impact_summary: str
    doc_url: str = ""
    last_verified: str


class FrameworkMapping(BaseModel):
    framework_id: str
    control_ref: str
    control_title: str = ""


class AuditRule(BaseModel):
    id: str
    title: str
    spectrum: Spectrum
    severity: Severity
    description: str
    rationale: str
    check_key: str
    applicable_jurisdictions: list[str] = Field(default_factory=lambda: ["GLOBAL"])
    applicable_industries: list[str] = Field(default_factory=lambda: ["all"])
    aws_feature_id: str | None = None
    remediation_summary: str
    better_workway: str
    cli_remediation: str = ""
    terraform_snippet: str = ""
    est_monthly_savings_formula: str = ""
    enabled: bool = True
    mappings: list[FrameworkMapping] = Field(default_factory=list)


class CompanyProfile(BaseModel):
    """Describes where the company operates, serves customers, and what industry it runs in."""

    company_name: str = "Acme Cloud Corp"
    operating_countries: list[str] = Field(default_factory=lambda: ["IN"])
    customer_regions: list[str] = Field(default_factory=list)
    industry: str = "saas"
    company_stage: str = "growth"  # startup | growth | enterprise
    uses_ai_workloads: bool = False
    processes_payment_cards: bool = False
    processes_health_data: bool = False
    preferred_aws_regions: list[str] = Field(default_factory=list)
    monthly_aws_spend_usd: float | None = None


class ResolvedJurisdictionContext(BaseModel):
    """Resolved regulatory footprint derived from CompanyProfile + AWS account telemetry."""

    company_name: str
    operating_countries: list[str]
    operating_continents: list[str]
    customer_regions: list[str]
    industry: str
    effective_jurisdiction_codes: list[str]
    allowed_aws_regions: list[str]
    detected_aws_regions: list[str]
    residency_drift_regions: list[str]
    strictest_breach_sla_hours: int
    required_min_log_retention_days: int
    applicable_frameworks: list[ComplianceFramework]
    rationale_notes: list[str] = Field(default_factory=list)


class AwsAccountSnapshot(BaseModel):
    """Normalized read-only telemetry snapshot collected from AWS (live boto3 or mock/scenario)."""

    account_id: str = "111122223333"
    account_alias: str = ""
    home_region: str = "ap-south-1"
    source_mode: str = "scenario"
    collected_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    enabled_regions: list[str] = Field(default_factory=list)
    active_regions: list[str] = Field(default_factory=list)

    # IAM & Identity
    iam_account_summary: dict[str, Any] = Field(default_factory=dict)
    iam_password_policy: dict[str, Any] | None = None
    iam_users: list[dict[str, Any]] = Field(default_factory=list)
    iam_roles: list[dict[str, Any]] = Field(default_factory=list)
    iam_policies: list[dict[str, Any]] = Field(default_factory=list)
    access_analyzers: list[dict[str, Any]] = Field(default_factory=list)
    sso_instances: list[dict[str, Any]] = Field(default_factory=list)

    # Storage & Data
    s3_account_bpa: dict[str, Any] | None = None
    s3_buckets: list[dict[str, Any]] = Field(default_factory=list)
    ebs_volumes: list[dict[str, Any]] = Field(default_factory=list)
    ebs_snapshots: list[dict[str, Any]] = Field(default_factory=list)
    ebs_encryption_by_default: dict[str, bool] = Field(default_factory=dict)
    kms_keys: list[dict[str, Any]] = Field(default_factory=list)
    rds_instances: list[dict[str, Any]] = Field(default_factory=list)
    secrets: list[dict[str, Any]] = Field(default_factory=list)

    # Network & Perimeter
    vpcs: list[dict[str, Any]] = Field(default_factory=list)
    vpc_block_public_access: dict[str, Any] = Field(default_factory=dict)
    security_groups: list[dict[str, Any]] = Field(default_factory=list)
    vpc_flow_logs: list[dict[str, Any]] = Field(default_factory=list)
    vpc_endpoints: list[dict[str, Any]] = Field(default_factory=list)
    nat_gateways: list[dict[str, Any]] = Field(default_factory=list)
    elastic_ips: list[dict[str, Any]] = Field(default_factory=list)
    load_balancers: list[dict[str, Any]] = Field(default_factory=list)
    waf_web_acls: list[dict[str, Any]] = Field(default_factory=list)

    # Logging, Threat Detection & Resilience
    cloudtrails: list[dict[str, Any]] = Field(default_factory=list)
    cloudwatch_log_groups: list[dict[str, Any]] = Field(default_factory=list)
    guardduty_detectors: list[dict[str, Any]] = Field(default_factory=list)
    securityhub_hubs: list[dict[str, Any]] = Field(default_factory=list)
    config_recorders: list[dict[str, Any]] = Field(default_factory=list)
    backup_plans: list[dict[str, Any]] = Field(default_factory=list)
    backup_vaults: list[dict[str, Any]] = Field(default_factory=list)

    # Compute, Serverless & Containers
    ec2_instances: list[dict[str, Any]] = Field(default_factory=list)
    lambda_functions: list[dict[str, Any]] = Field(default_factory=list)
    ecs_task_definitions: list[dict[str, Any]] = Field(default_factory=list)
    ecr_repositories: list[dict[str, Any]] = Field(default_factory=list)

    # AI & Governance
    bedrock_logging_config: dict[str, Any] = Field(default_factory=dict)
    bedrock_guardrails: list[dict[str, Any]] = Field(default_factory=list)
    bedrock_inference_profiles: list[dict[str, Any]] = Field(default_factory=list)
    sagemaker_notebooks: list[dict[str, Any]] = Field(default_factory=list)

    # FinOps / Savings Plans
    savings_plans: list[dict[str, Any]] = Field(default_factory=list)
    cost_optimization_hub_enabled: bool = False


class Finding(BaseModel):
    rule_id: str
    rule_title: str
    spectrum: Spectrum
    severity: Severity
    status: CheckStatus
    resource_id: str
    region: str
    message: str
    remediation_summary: str
    better_workway: str
    cli_remediation: str = ""
    terraform_snippet: str = ""
    aws_feature_id: str | None = None
    framework_refs: list[str] = Field(default_factory=list)
    est_monthly_savings_usd: float = 0.0
    metadata: dict[str, Any] = Field(default_factory=dict)


class WorkwayRecommendation(BaseModel):
    """Actionable cost + resource-efficiency + modern AWS workway recommendation."""

    priority_rank: int
    rule_id: str
    title: str
    spectrum: Spectrum
    current_pattern: str
    recommended_workway: str
    aws_feature_name: str | None = None
    affected_resources: list[str] = Field(default_factory=list)
    est_monthly_savings_usd: float = 0.0
    est_annual_savings_usd: float = 0.0
    effort_level: str = "Low"  # Low | Medium | High
    cli_command: str = ""
    terraform_snippet: str = ""


class SpectrumSummary(BaseModel):
    spectrum: str
    label: str
    total_checks: int
    passed: int
    failed: int
    warned: int
    score_pct: float
    est_monthly_savings_usd: float = 0.0


class FeatureAdoptionItem(BaseModel):
    feature_id: str
    name: str
    service: str
    category: str
    release_era: str
    status: str  # ADOPTED | PARTIAL | NOT_ADOPTED
    impact_summary: str
    aws_guideline: str


class AuditReport(BaseModel):
    run_id: str
    generated_at: str
    profile: CompanyProfile
    jurisdiction_context: ResolvedJurisdictionContext
    account_id: str
    source_mode: str
    overall_score: float
    compliance_score: float
    finops_score: float
    severity_counts: dict[str, int]
    status_counts: dict[str, int]
    est_monthly_savings_usd: float
    est_annual_savings_usd: float
    spectrum_summaries: list[SpectrumSummary]
    framework_readiness: dict[str, dict[str, Any]]
    feature_adoption: list[FeatureAdoptionItem]
    workway_recommendations: list[WorkwayRecommendation]
    findings: list[Finding]
