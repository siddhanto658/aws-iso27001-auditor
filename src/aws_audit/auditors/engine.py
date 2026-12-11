"""7-Spectrum Audit Evaluation Engine orchestrating rules, scoring, framework readiness, and persistence."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from aws_audit.auditors.ai_governance import AI_GOVERNANCE_CHECKS
from aws_audit.auditors.common import CheckFn
from aws_audit.auditors.compute_serverless import COMPUTE_SERVERLESS_CHECKS
from aws_audit.auditors.data_residency import DATA_RESIDENCY_CHECKS
from aws_audit.auditors.finops_workways import FINOPS_CHECKS
from aws_audit.auditors.identity import IDENTITY_CHECKS
from aws_audit.auditors.logging_ir import LOGGING_IR_CHECKS
from aws_audit.auditors.network import NETWORK_CHECKS
from aws_audit.db.repository import KnowledgeBaseDB
from aws_audit.models import (
    SPECTRUM_LABELS,
    AuditReport,
    AuditRule,
    AwsAccountSnapshot,
    AwsFeature,
    CheckStatus,
    CompanyProfile,
    FeatureAdoptionItem,
    Finding,
    ResolvedJurisdictionContext,
    Severity,
    Spectrum,
    SpectrumSummary,
)
from aws_audit.profiler.jurisdiction import profile_company_footprint
from aws_audit.remediation.planner import build_workway_recommendations

CHECK_REGISTRY: dict[str, CheckFn] = {
    **IDENTITY_CHECKS,
    **DATA_RESIDENCY_CHECKS,
    **NETWORK_CHECKS,
    **LOGGING_IR_CHECKS,
    **COMPUTE_SERVERLESS_CHECKS,
    **AI_GOVERNANCE_CHECKS,
    **FINOPS_CHECKS,
}

SEVERITY_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 15.0,
    Severity.HIGH: 10.0,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 2.0,
    Severity.INFO: 1.0,
}


def _rule_outcome(rule_findings: list[Finding]) -> tuple[str, float]:
    """Summarize a rule's findings into (PASS|WARN|FAIL|N/A, credit in [0.0, 1.0])."""
    active = [f for f in rule_findings if f.status != CheckStatus.NOT_APPLICABLE]
    if not active:
        return "NOT_APPLICABLE", 1.0
    if any(f.status == CheckStatus.FAIL for f in active):
        return "FAIL", 0.0
    if any(f.status == CheckStatus.WARN for f in active):
        return "WARN", 0.5
    return "PASS", 1.0


def _weighted_score(rules: list[AuditRule], by_rule: dict[str, list[Finding]]) -> float:
    total_weight = 0.0
    earned = 0.0
    for rule in rules:
        outcome, credit = _rule_outcome(by_rule.get(rule.id, []))
        if outcome == "NOT_APPLICABLE":
            continue
        w = SEVERITY_WEIGHTS.get(rule.severity, 5.0)
        total_weight += w
        earned += w * credit
    if total_weight == 0.0:
        return 100.0
    return round((earned / total_weight) * 100.0, 1)


def _compute_framework_readiness(
    ctx: ResolvedJurisdictionContext,
    rules: list[AuditRule],
    by_rule: dict[str, list[Finding]],
) -> dict[str, dict[str, Any]]:
    readiness: dict[str, dict[str, Any]] = {}
    for fw in ctx.applicable_frameworks:
        mapped_rules = [r for r in rules if any(m.framework_id == fw.id for m in r.mappings)]
        passed = 0
        warned = 0
        failed = 0
        total_active = 0
        controls_checked: list[str] = []
        for r in mapped_rules:
            outcome, _ = _rule_outcome(by_rule.get(r.id, []))
            for m in r.mappings:
                if m.framework_id == fw.id and m.control_ref not in controls_checked:
                    controls_checked.append(m.control_ref)
            if outcome == "NOT_APPLICABLE":
                continue
            total_active += 1
            if outcome == "PASS":
                passed += 1
            elif outcome == "WARN":
                warned += 1
            else:
                failed += 1
        score_pct = (
            round(((passed + 0.5 * warned) / total_active) * 100.0, 1)
            if total_active > 0
            else None
        )
        readiness[fw.id] = {
            "name": fw.name,
            "version": fw.version,
            "jurisdiction_code": fw.jurisdiction_code,
            "controls_mapped": len(controls_checked),
            "rules_applicable": total_active,
            "passed": passed,
            "warned": warned,
            "failed": failed,
            "readiness_pct": score_pct,
            "status": "EVALUATED" if total_active > 0 else "MANUAL_OR_NA",
        }
    return readiness


def _compute_feature_adoption(
    features: list[AwsFeature],
    rules: list[AuditRule],
    by_rule: dict[str, list[Finding]],
) -> list[FeatureAdoptionItem]:
    items: list[FeatureAdoptionItem] = []
    rules_by_feature: dict[str, list[AuditRule]] = {}
    for r in rules:
        if r.aws_feature_id:
            rules_by_feature.setdefault(r.aws_feature_id, []).append(r)

    for feat in features:
        linked = rules_by_feature.get(feat.id, [])
        outcomes = [_rule_outcome(by_rule.get(r.id, []))[0] for r in linked]
        active = [o for o in outcomes if o != "NOT_APPLICABLE"]
        if not active:
            status = "PARTIAL"
        elif all(o == "PASS" for o in active):
            status = "ADOPTED"
        elif any(o == "PASS" for o in active):
            status = "PARTIAL"
        else:
            status = "NOT_ADOPTED"

        items.append(
            FeatureAdoptionItem(
                feature_id=feat.id,
                name=feat.name,
                service=feat.service,
                category=feat.category,
                release_era=feat.release_era,
                status=status,
                impact_summary=(
                    feat.cost_impact_summary
                    if feat.category == "cost_finops"
                    else feat.security_impact_summary
                ),
                aws_guideline=feat.aws_guideline,
            )
        )
    return items


class AuditEngine:
    """Runs jurisdiction resolution, 7-spectrum checks, scoring, workways, and persistence."""

    def __init__(self, db: KnowledgeBaseDB) -> None:
        self.db = db
        self.db.ensure_seeded()

    def run(
        self,
        profile: CompanyProfile,
        snapshot: AwsAccountSnapshot,
        persist: bool = True,
        run_id: str | None = None,
    ) -> AuditReport:
        """Execute a complete 7-spectrum AWS audit and optionally store history in SQLite."""
        ctx = profile_company_footprint(profile, self.db, snapshot)
        include_ai = profile.uses_ai_workloads or bool(
            snapshot.bedrock_inference_profiles or snapshot.sagemaker_notebooks
        )
        rules = self.db.get_rules_for_context(
            jurisdiction_codes=ctx.effective_jurisdiction_codes,
            industry=ctx.industry,
            include_ai=include_ai,
        )
        rules_by_id = {r.id: r for r in rules}
        features = self.db.list_aws_features()
        features_by_id = {f.id: f for f in features}

        all_findings: list[Finding] = []
        by_rule: dict[str, list[Finding]] = {}
        for rule in rules:
            check_fn = CHECK_REGISTRY.get(rule.check_key)
            if not check_fn:
                raise KeyError(f"Missing evaluator for check_key '{rule.check_key}' ({rule.id}).")
            rule_findings = check_fn(rule, snapshot, profile, ctx)
            by_rule[rule.id] = rule_findings
            all_findings.extend(rule_findings)

        spectrum_summaries: list[SpectrumSummary] = []
        for spec in Spectrum:
            spec_rules = [r for r in rules if r.spectrum == spec]
            spec_findings = [f for f in all_findings if f.spectrum == spec]
            passed = sum(1 for f in spec_findings if f.status == CheckStatus.PASS)
            failed = sum(1 for f in spec_findings if f.status == CheckStatus.FAIL)
            warned = sum(1 for f in spec_findings if f.status == CheckStatus.WARN)
            spec_savings = round(sum(f.est_monthly_savings_usd for f in spec_findings), 2)
            spectrum_summaries.append(
                SpectrumSummary(
                    spectrum=spec.value,
                    label=SPECTRUM_LABELS[spec.value],
                    total_checks=len(spec_findings),
                    passed=passed,
                    failed=failed,
                    warned=warned,
                    score_pct=_weighted_score(spec_rules, by_rule),
                    est_monthly_savings_usd=spec_savings,
                )
            )

        compliance_rules = [r for r in rules if r.spectrum != Spectrum.FINOPS_EFFICIENCY]
        finops_rules = [r for r in rules if r.spectrum == Spectrum.FINOPS_EFFICIENCY]

        severity_counts = {sev.value: 0 for sev in Severity}
        status_counts = {st.value: 0 for st in CheckStatus}
        for f in all_findings:
            status_counts[f.status.value] = status_counts.get(f.status.value, 0) + 1
            if f.status in (CheckStatus.FAIL, CheckStatus.WARN):
                severity_counts[f.severity.value] = severity_counts.get(f.severity.value, 0) + 1

        monthly_savings = round(sum(f.est_monthly_savings_usd for f in all_findings), 2)
        workways = build_workway_recommendations(all_findings, rules_by_id, features_by_id)

        actual_run_id = run_id or f"run-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:6]}"
        report = AuditReport(
            run_id=actual_run_id,
            generated_at=datetime.now(UTC).isoformat(),
            profile=profile,
            jurisdiction_context=ctx,
            account_id=snapshot.account_id,
            source_mode=snapshot.source_mode,
            overall_score=_weighted_score(rules, by_rule),
            compliance_score=_weighted_score(compliance_rules, by_rule),
            finops_score=_weighted_score(finops_rules, by_rule),
            severity_counts=severity_counts,
            status_counts=status_counts,
            est_monthly_savings_usd=monthly_savings,
            est_annual_savings_usd=round(monthly_savings * 12.0, 2),
            spectrum_summaries=spectrum_summaries,
            framework_readiness=_compute_framework_readiness(ctx, rules, by_rule),
            feature_adoption=_compute_feature_adoption(features, rules, by_rule),
            workway_recommendations=workways,
            findings=all_findings,
        )
        if persist:
            self.db.save_audit_run(report)
        return report


def run_audit(
    profile: CompanyProfile,
    snapshot: AwsAccountSnapshot,
    db: KnowledgeBaseDB,
    persist: bool = True,
) -> AuditReport:
    """Convenience helper executing AuditEngine(db).run(profile, snapshot)."""
    return AuditEngine(db).run(profile, snapshot, persist=persist)
