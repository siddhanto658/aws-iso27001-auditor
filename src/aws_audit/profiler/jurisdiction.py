"""Resolves company countries, continents, industries, and AWS active regions into compliance scope."""

from __future__ import annotations

from aws_audit.db.repository import KnowledgeBaseDB
from aws_audit.models import (
    AwsAccountSnapshot,
    CompanyProfile,
    ComplianceFramework,
    Jurisdiction,
    ResolvedJurisdictionContext,
)

COUNTRY_ALIASES: dict[str, str] = {
    "INDIA": "IN",
    "IND": "IN",
    "BHARAT": "IN",
    "UNITED KINGDOM": "UK",
    "GREAT BRITAIN": "UK",
    "BRITAIN": "UK",
    "GB": "UK",
    "GBR": "UK",
    "EUROPE": "EU",
    "EUROPEAN UNION": "EU",
    "EEA": "EU",
    "GERMANY": "DE",
    "DEU": "DE",
    "FRANCE": "FR",
    "FRA": "FR",
    "IRELAND": "IE",
    "IRL": "IE",
    "UNITED STATES": "US",
    "USA": "US",
    "AMERICA": "US",
    "CANADA": "CA",
    "CAN": "CA",
    "SINGAPORE": "SG",
    "SGP": "SG",
    "AUSTRALIA": "AU",
    "AUS": "AU",
    "JAPAN": "JP",
    "JPN": "JP",
    "UAE": "AE",
    "UNITED ARAB EMIRATES": "AE",
    "DUBAI": "AE",
    "SAUDI ARABIA": "SA",
    "KSA": "SA",
    "SAU": "SA",
    "BRAZIL": "BR",
    "BRA": "BR",
    "SOUTH AFRICA": "ZA",
    "ZAF": "ZA",
    "ASIA": "AS",
    "ASIA PACIFIC": "APAC",
    "NORTH AMERICA": "NA",
    "MIDDLE EAST": "MEA",
    "LATIN AMERICA": "LATAM",
    "GLOBAL": "GLOBAL",
    "WORLDWIDE": "GLOBAL",
}


def normalize_jurisdiction_input(raw_codes: list[str]) -> list[str]:
    """Normalize country or continent names/ISO aliases to canonical KB jurisdiction codes."""
    normalized: list[str] = []
    seen: set[str] = set()
    for item in raw_codes:
        cleaned = item.strip().upper()
        if not cleaned:
            continue
        code = COUNTRY_ALIASES.get(cleaned, cleaned)
        if code not in seen:
            normalized.append(code)
            seen.add(code)
    return normalized or ["GLOBAL"]


def detect_snapshot_regions(snapshot: AwsAccountSnapshot | None) -> list[str]:
    """Extract all AWS regions currently hosting workloads or storage in the snapshot."""
    if snapshot is None:
        return []
    regions: set[str] = set()
    for r in snapshot.active_regions:
        if r:
            regions.add(r)
    for bucket in snapshot.s3_buckets:
        if bucket.get("region"):
            regions.add(bucket["region"])
    for item in (
        snapshot.ebs_volumes
        + snapshot.rds_instances
        + snapshot.vpcs
        + snapshot.ec2_instances
        + snapshot.lambda_functions
        + snapshot.sagemaker_notebooks
        + snapshot.bedrock_inference_profiles
    ):
        if item.get("region"):
            regions.add(item["region"])
    return sorted(regions)


def profile_company_footprint(
    profile: CompanyProfile,
    db: KnowledgeBaseDB,
    snapshot: AwsAccountSnapshot | None = None,
) -> ResolvedJurisdictionContext:
    """Resolve operating countries/continents + industry + AWS snapshot into regulatory requirements."""
    primary_codes = normalize_jurisdiction_input(profile.operating_countries)
    customer_codes = normalize_jurisdiction_input(profile.customer_regions) if profile.customer_regions else []

    all_input_codes = list(dict.fromkeys(primary_codes + customer_codes))
    jurisdictions_by_code: dict[str, Jurisdiction] = {j.code: j for j in db.list_jurisdictions()}

    effective_codes: list[str] = []
    continents: list[str] = []
    countries: list[str] = []
    rationale: list[str] = []

    def _add_code(code: str) -> None:
        if code not in effective_codes:
            effective_codes.append(code)

    for code in all_input_codes:
        jur = jurisdictions_by_code.get(code)
        if not jur:
            rationale.append(
                f"Jurisdiction '{code}' not found in catalog; falling back to GLOBAL baseline."
            )
            continue
        _add_code(jur.code)
        if jur.scope_type == "country":
            if jur.code not in countries:
                countries.append(jur.code)
            if jur.parent_continent:
                _add_code(jur.parent_continent)
                if jur.parent_continent not in continents:
                    continents.append(jur.parent_continent)
        elif jur.scope_type == "continent":
            if jur.code not in continents:
                continents.append(jur.code)

    _add_code("GLOBAL")

    # Compute allowed AWS regions from explicit operating jurisdictions
    allowed_region_set: set[str] = set()
    breach_hours: list[int] = []
    retention_days: list[int] = [180]

    for code in all_input_codes:
        jur = jurisdictions_by_code.get(code)
        if not jur:
            continue
        if jur.code != "GLOBAL":
            allowed_region_set.update(jur.allowed_aws_regions)
        if jur.breach_notification_hours is not None:
            breach_hours.append(jur.breach_notification_hours)
        retention_days.append(jur.min_log_retention_days)
        if jur.notes:
            rationale.append(f"[{jur.code} - {jur.name}] {jur.notes}")

    if not allowed_region_set:
        global_jur = jurisdictions_by_code.get("GLOBAL")
        if global_jur:
            allowed_region_set.update(global_jur.allowed_aws_regions)

    if profile.preferred_aws_regions:
        preferred = {r.strip() for r in profile.preferred_aws_regions if r.strip()}
        # Warn if user preferred regions fall outside strict jurisdiction regions
        outside = sorted(preferred - allowed_region_set)
        if outside and allowed_region_set:
            rationale.append(
                f"Warning: Preferred regions {outside} sit outside default jurisdiction allowlist {sorted(allowed_region_set)}."
            )
        allowed_region_set = preferred

    # Determine applicable industry tags
    industry_tags = [profile.industry.lower()]
    if profile.processes_payment_cards and "fintech" not in industry_tags:
        industry_tags.append("fintech")
    if profile.processes_health_data and "healthcare" not in industry_tags:
        industry_tags.append("healthcare")
    if profile.uses_ai_workloads and "ai" not in industry_tags:
        industry_tags.append("ai")

    frameworks_map: dict[str, ComplianceFramework] = {}
    for ind in industry_tags:
        for fw in db.list_frameworks(jurisdiction_codes=effective_codes, industry=ind):
            frameworks_map[fw.id] = fw

    detected_regions = detect_snapshot_regions(snapshot)
    drift_regions = sorted(r for r in detected_regions if r not in allowed_region_set)

    if drift_regions:
        rationale.append(
            f"RESIDENCY ALERT: Detected active AWS workloads in {drift_regions}, outside approved regions {sorted(allowed_region_set)}."
        )

    strictest_sla = min(breach_hours) if breach_hours else 72
    min_retention = max(retention_days) if retention_days else 365

    return ResolvedJurisdictionContext(
        company_name=profile.company_name,
        operating_countries=countries or primary_codes,
        operating_continents=continents,
        customer_regions=customer_codes,
        industry=profile.industry.lower(),
        effective_jurisdiction_codes=effective_codes,
        allowed_aws_regions=sorted(allowed_region_set),
        detected_aws_regions=detected_regions,
        residency_drift_regions=drift_regions,
        strictest_breach_sla_hours=strictest_sla,
        required_min_log_retention_days=min_retention,
        applicable_frameworks=sorted(frameworks_map.values(), key=lambda f: (f.jurisdiction_code, f.id)),
        rationale_notes=rationale,
    )
