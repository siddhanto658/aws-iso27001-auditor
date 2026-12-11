"""Tests for all 7 audit spectra across scenarios and targeted edge cases."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from aws_audit.auditors.engine import AuditEngine
from aws_audit.collectors.scenarios import get_scenario_snapshot
from aws_audit.db.repository import KnowledgeBaseDB
from aws_audit.models import AwsAccountSnapshot, CheckStatus, CompanyProfile


def _engine(tmp_path: Path) -> AuditEngine:
    db = KnowledgeBaseDB(tmp_path / "audit.db")
    return AuditEngine(db)


def test_three_built_in_scenarios_scoring_order(tmp_path: Path) -> None:
    eng = _engine(tmp_path)
    p_in, s_in = get_scenario_snapshot("india_fintech_startup")
    p_eu, s_eu = get_scenario_snapshot("eu_genai_saas")
    p_hd, s_hd = get_scenario_snapshot("hardened_reference")

    rep_in = eng.run(p_in, s_in)
    rep_eu = eng.run(p_eu, s_eu)
    rep_hd = eng.run(p_hd, s_hd)

    assert rep_hd.overall_score > rep_eu.overall_score > rep_in.overall_score
    assert rep_hd.compliance_score >= 95.0
    assert rep_hd.severity_counts["CRITICAL"] == 0
    assert rep_hd.severity_counts["HIGH"] == 0

    assert rep_in.severity_counts["CRITICAL"] >= 3
    assert rep_in.est_monthly_savings_usd > 100.0
    in_failed_rules = {f.rule_id for f in rep_in.findings if f.status == CheckStatus.FAIL}
    assert {"RES-001", "NET-002", "LOG-001", "CMP-001", "AI-001", "FIN-001", "FIN-003"} <= in_failed_rules

    eu_failed_rules = {f.rule_id for f in rep_eu.findings if f.status == CheckStatus.FAIL}
    assert {"AI-001", "AI-002", "RES-001", "FIN-001"} <= eu_failed_rules
    assert "ISO27001_2022" in rep_in.framework_readiness
    assert rep_in.workway_recommendations[0].priority_rank == 1


def test_root_key_and_stale_access_key_and_cloudwatch_edge_cases(tmp_path: Path) -> None:
    eng = _engine(tmp_path)
    old_date = (datetime.now(UTC) - timedelta(days=120)).isoformat()
    profile = CompanyProfile(
        company_name="EdgeCheck Inc",
        operating_countries=["IN"],
        industry="saas",
        uses_ai_workloads=False,
    )
    snap = AwsAccountSnapshot(
        account_id="123456789012",
        home_region="ap-south-1",
        active_regions=["ap-south-1"],
        iam_account_summary={"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1},
        iam_users=[
            {
                "UserName": "legacy-user",
                "HasLoginProfile": True,
                "MfaCount": 1,
                "AccessKeys": [
                    {"AccessKeyId": "AKIAOLD", "Status": "Active", "CreateDate": old_date, "LastUsedDate": old_date}
                ],
            }
        ],
        cloudwatch_log_groups=[
            {"name": "/aws/test/short", "region": "ap-south-1", "retention_in_days": 30, "stored_bytes": 1024**3}
        ],
        s3_account_bpa={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
        s3_buckets=[
            {
                "name": "edge-audit-bucket",
                "region": "ap-south-1",
                "public_access_block": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
                "encrypted": True,
                "versioning_status": "Enabled",
                "object_lock_enabled": False,
                "has_lifecycle_or_tiering": True,
                "policy": {
                    "Statement": [
                        {"Effect": "Deny", "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
                        {"Effect": "Deny", "Action": ["s3:DeleteObject"]},
                    ]
                },
                "is_audit_bucket": True,
            }
        ],
    )

    rep = eng.run(profile, snap)
    by_rule = {f.rule_id: f for f in rep.findings if f.status == CheckStatus.FAIL}
    assert "IAM-001" in by_rule
    assert "IAM-003" in by_rule
    assert "LOG-002" in by_rule
    # Audit bucket explicitly denies s3:DeleteObject -> RES-004 passes
    res004 = [f for f in rep.findings if f.rule_id == "RES-004"]
    assert res004 and res004[0].status == CheckStatus.PASS
    # uses_ai_workloads=False -> AI-001 is omitted from context
    assert not [f for f in rep.findings if f.rule_id == "AI-001"]
