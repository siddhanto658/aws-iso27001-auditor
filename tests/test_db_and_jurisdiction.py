"""Tests for SQLite Knowledge Base seeding, RSS parsing, jurisdiction resolution, and drift diffing."""

from __future__ import annotations

from pathlib import Path

from aws_audit.auditors.engine import CHECK_REGISTRY, AuditEngine
from aws_audit.collectors.scenarios import get_scenario_snapshot
from aws_audit.db.repository import KnowledgeBaseDB, resolve_seeds_dir
from aws_audit.db.sync import parse_aws_rss_items, sync_aws_whats_new
from aws_audit.models import CompanyProfile
from aws_audit.profiler.jurisdiction import normalize_jurisdiction_input, profile_company_footprint


def test_seed_catalog_counts_and_registry_completeness(tmp_path: Path) -> None:
    db = KnowledgeBaseDB(tmp_path / "kb.db")
    counts = db.seed_from_yaml(resolve_seeds_dir())
    assert counts["jurisdictions"] == 21
    assert counts["frameworks"] == 26
    assert counts["aws_features"] == 15
    assert counts["rules"] == 35
    assert counts["mappings"] > 100

    all_rules = db.get_rules_for_context()
    missing = [r.check_key for r in all_rules if r.check_key not in CHECK_REGISTRY]
    assert missing == [], f"Missing evaluators for check keys: {missing}"


def test_jurisdiction_aliases_and_india_residency_drift(tmp_path: Path) -> None:
    assert normalize_jurisdiction_input(["India", "United Kingdom", "Europe"]) == ["IN", "UK", "EU"]

    db = KnowledgeBaseDB(tmp_path / "kb.db")
    db.ensure_seeded()
    profile, snap = get_scenario_snapshot("india_fintech_startup")
    ctx = profile_company_footprint(profile, db, snap)

    assert "IN" in ctx.effective_jurisdiction_codes
    assert "AS" in ctx.effective_jurisdiction_codes
    assert "GLOBAL" in ctx.effective_jurisdiction_codes
    assert ctx.strictest_breach_sla_hours == 6
    assert ctx.required_min_log_retention_days >= 180
    assert "us-east-1" in ctx.residency_drift_regions
    fw_ids = {f.id for f in ctx.applicable_frameworks}
    assert {"ISO27001_2022", "IN_DPDP", "IN_CERT_IN", "IN_RBI", "PCI_DSS_4_0_1"} <= fw_ids


def test_rss_sync_parser_and_offline_sync(tmp_path: Path) -> None:
    sample_xml = b"""<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel><title>AWS What's New</title>
      <item>
        <title>Amazon VPC Block Public Access adds cross-account controls</title>
        <link>https://aws.amazon.com/about-aws/whats-new/2026/11/vpc-bpa/</link>
        <description>&lt;p&gt;Enforces ingress blocking on IGWs.&lt;/p&gt;</description>
        <pubDate>Tue, 01 Dec 2026 10:00:00 GMT</pubDate>
      </item>
      <item>
        <title>AWS Graviton4 instances now available in Mumbai</title>
        <link>https://aws.amazon.com/about-aws/whats-new/2026/11/graviton4/</link>
        <description>Improves EC2 price performance.</description>
        <pubDate>Wed, 02 Dec 2026 10:00:00 GMT</pubDate>
      </item>
      <item>
        <title>Unrelated Marketing Event Recap</title>
        <link>https://aws.amazon.com/events/</link>
        <description>General keynote session.</description>
        <pubDate>Thu, 03 Dec 2026 10:00:00 GMT</pubDate>
      </item>
    </channel></rss>"""

    parsed = parse_aws_rss_items(sample_xml)
    assert len(parsed) == 2
    assert parsed[0].service == "Amazon VPC"
    assert parsed[1].category == "cost_finops"

    db = KnowledgeBaseDB(tmp_path / "kb.db")
    res = sync_aws_whats_new(db, include_live_rss=False)
    assert res["rss_status"] == "SKIPPED"
    assert res["seed_counts"]["rules"] == 35

    # Reject non-HTTPS RSS feed safely and record fallback event via log_sync_event
    bad_res = sync_aws_whats_new(db, include_live_rss=True, rss_url="http://example.com/feed.xml")
    assert "OFFLINE_FALLBACK" in bad_res["rss_status"]


def test_audit_history_and_drift_diff(tmp_path: Path) -> None:
    db = KnowledgeBaseDB(tmp_path / "kb.db")
    engine = AuditEngine(db)

    profile_in, snap_bad = get_scenario_snapshot("india_fintech_startup")
    _, snap_good = get_scenario_snapshot("hardened_reference")
    profile_in = CompanyProfile(
        company_name="DriftTest Corp",
        operating_countries=["IN"],
        customer_regions=["IN"],
        industry="fintech",
        uses_ai_workloads=True,
        processes_payment_cards=True,
    )

    rep1 = engine.run(profile_in, snap_bad, run_id="run-baseline")
    rep2 = engine.run(profile_in, snap_good, run_id="run-hardened")

    diff = db.diff_audit_runs("run-baseline", "run-hardened")
    assert diff["overall_score_delta"] > 30.0
    assert diff["resolved_count"] > 5
    assert rep2.overall_score > rep1.overall_score
