"""SQLite Knowledge Base repository for jurisdictions, compliance frameworks, AWS features, rules, and audit runs."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from aws_audit.models import (
    AuditReport,
    AuditRule,
    AwsFeature,
    ComplianceFramework,
    FrameworkMapping,
    Jurisdiction,
    Severity,
    Spectrum,
)


def resolve_seeds_dir(explicit: Path | None = None) -> Path:
    """Locate the YAML seed catalogs directory relative to the repo or package."""
    if explicit is not None:
        return Path(explicit)
    env_dir = os.environ.get("AWS_AUDIT_SEEDS_DIR")
    if env_dir:
        return Path(env_dir)
    # Repo checkout layout: src/aws_audit/db/repository.py -> <root>/data/seeds
    repo_candidate = Path(__file__).resolve().parents[3] / "data" / "seeds"
    if repo_candidate.exists():
        return repo_candidate
    cwd_candidate = Path.cwd() / "data" / "seeds"
    if cwd_candidate.exists():
        return cwd_candidate
    raise FileNotFoundError("Could not locate data/seeds directory containing YAML knowledge catalogs.")


def resolve_default_db_path(explicit: Path | str | None = None) -> Path:
    """Resolve SQLite database path, honoring AWS_AUDIT_DB_PATH when set."""
    if explicit is not None:
        return Path(explicit)
    env_path = os.environ.get("AWS_AUDIT_DB_PATH")
    if env_path:
        return Path(env_path)
    return Path.home() / ".aws_audit" / "knowledge_base.db"


class KnowledgeBaseDB:
    """Manages the local SQLite database for compliance guidelines, AWS features, and audit history."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = resolve_default_db_path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        schema_file = Path(__file__).resolve().with_name("schema.sql")
        schema_sql = schema_file.read_text(encoding="utf-8")
        with self._connect() as conn:
            conn.executescript(schema_sql)

    def is_seeded(self) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM audit_rules").fetchone()
            return bool(row and row["cnt"] > 0)

    def ensure_seeded(self, seeds_dir: Path | None = None) -> dict[str, int] | None:
        if not self.is_seeded():
            return self.seed_from_yaml(seeds_dir=seeds_dir)
        return None

    def seed_from_yaml(self, seeds_dir: Path | None = None) -> dict[str, int]:
        """Idempotently load or refresh all YAML catalogs into SQLite."""
        sdir = resolve_seeds_dir(seeds_dir)
        jurisdictions_data = yaml.safe_load((sdir / "jurisdictions.yaml").read_text(encoding="utf-8"))
        frameworks_data = yaml.safe_load((sdir / "frameworks.yaml").read_text(encoding="utf-8"))
        features_data = yaml.safe_load((sdir / "aws_features_catalog.yaml").read_text(encoding="utf-8"))
        rules_data = yaml.safe_load((sdir / "guidelines_rules.yaml").read_text(encoding="utf-8"))

        counts = {"jurisdictions": 0, "frameworks": 0, "aws_features": 0, "rules": 0, "mappings": 0}

        with self._connect() as conn:
            for item in jurisdictions_data.get("jurisdictions", []):
                conn.execute(
                    """
                    INSERT INTO jurisdictions (
                        code, name, scope_type, parent_continent, allowed_aws_regions,
                        residency_strictness, breach_notification_hours, min_log_retention_days, notes
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(code) DO UPDATE SET
                        name = excluded.name,
                        scope_type = excluded.scope_type,
                        parent_continent = excluded.parent_continent,
                        allowed_aws_regions = excluded.allowed_aws_regions,
                        residency_strictness = excluded.residency_strictness,
                        breach_notification_hours = excluded.breach_notification_hours,
                        min_log_retention_days = excluded.min_log_retention_days,
                        notes = excluded.notes
                    """,
                    (
                        item["code"].upper(),
                        item["name"],
                        item["scope_type"],
                        item.get("parent_continent"),
                        json.dumps(item.get("allowed_aws_regions", [])),
                        item.get("residency_strictness", "recommended"),
                        item.get("breach_notification_hours"),
                        int(item.get("min_log_retention_days", 180)),
                        item.get("notes", ""),
                    ),
                )
                counts["jurisdictions"] += 1

            for fw in frameworks_data.get("frameworks", []):
                conn.execute(
                    """
                    INSERT INTO frameworks (
                        id, name, version, jurisdiction_code, industries, effective_date, summary, source_url
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        version = excluded.version,
                        jurisdiction_code = excluded.jurisdiction_code,
                        industries = excluded.industries,
                        effective_date = excluded.effective_date,
                        summary = excluded.summary,
                        source_url = excluded.source_url
                    """,
                    (
                        fw["id"],
                        fw["name"],
                        str(fw["version"]),
                        fw["jurisdiction_code"].upper(),
                        json.dumps(fw.get("industries", ["all"])),
                        fw.get("effective_date", ""),
                        fw["summary"],
                        fw.get("source_url", ""),
                    ),
                )
                counts["frameworks"] += 1

            for feat in features_data.get("aws_features", []):
                conn.execute(
                    """
                    INSERT INTO aws_features (
                        id, name, service, category, release_era, aws_guideline,
                        cost_impact_summary, security_impact_summary, doc_url, last_verified
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        service = excluded.service,
                        category = excluded.category,
                        release_era = excluded.release_era,
                        aws_guideline = excluded.aws_guideline,
                        cost_impact_summary = excluded.cost_impact_summary,
                        security_impact_summary = excluded.security_impact_summary,
                        doc_url = excluded.doc_url,
                        last_verified = excluded.last_verified
                    """,
                    (
                        feat["id"],
                        feat["name"],
                        feat["service"],
                        feat["category"],
                        feat["release_era"],
                        feat["aws_guideline"],
                        feat["cost_impact_summary"],
                        feat["security_impact_summary"],
                        feat.get("doc_url", ""),
                        feat["last_verified"],
                    ),
                )
                counts["aws_features"] += 1

            for rule in rules_data.get("rules", []):
                conn.execute(
                    """
                    INSERT INTO audit_rules (
                        id, title, spectrum, severity, description, rationale, check_key,
                        applicable_jurisdictions, applicable_industries, aws_feature_id,
                        remediation_summary, better_workway, cli_remediation,
                        terraform_snippet, est_monthly_savings_formula, enabled
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        title = excluded.title,
                        spectrum = excluded.spectrum,
                        severity = excluded.severity,
                        description = excluded.description,
                        rationale = excluded.rationale,
                        check_key = excluded.check_key,
                        applicable_jurisdictions = excluded.applicable_jurisdictions,
                        applicable_industries = excluded.applicable_industries,
                        aws_feature_id = excluded.aws_feature_id,
                        remediation_summary = excluded.remediation_summary,
                        better_workway = excluded.better_workway,
                        cli_remediation = excluded.cli_remediation,
                        terraform_snippet = excluded.terraform_snippet,
                        est_monthly_savings_formula = excluded.est_monthly_savings_formula,
                        enabled = excluded.enabled
                    """,
                    (
                        rule["id"],
                        rule["title"],
                        rule["spectrum"],
                        rule["severity"],
                        rule["description"],
                        rule["rationale"],
                        rule["check_key"],
                        json.dumps(rule.get("applicable_jurisdictions", ["GLOBAL"])),
                        json.dumps(rule.get("applicable_industries", ["all"])),
                        rule.get("aws_feature_id"),
                        rule["remediation_summary"],
                        rule["better_workway"],
                        rule.get("cli_remediation", ""),
                        rule.get("terraform_snippet", ""),
                        rule.get("est_monthly_savings_formula", ""),
                        1 if rule.get("enabled", True) else 0,
                    ),
                )
                counts["rules"] += 1

                conn.execute("DELETE FROM rule_framework_mappings WHERE rule_id = ?", (rule["id"],))
                for m in rule.get("mappings", []):
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO rule_framework_mappings (
                            rule_id, framework_id, control_ref, control_title
                        ) VALUES (?, ?, ?, ?)
                        """,
                        (rule["id"], m["framework_id"], m["control_ref"], m.get("control_title", "")),
                    )
                    counts["mappings"] += 1

            conn.execute(
                """
                INSERT INTO kb_sync_log (synced_at, source, items_added, items_updated, status, details)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    datetime.now(UTC).isoformat(),
                    "seed_yaml",
                    counts["rules"] + counts["aws_features"],
                    0,
                    "SUCCESS",
                    json.dumps(counts),
                ),
            )

        return counts

    def get_stats(self) -> dict[str, Any]:
        count_queries = {
            "jurisdictions": "SELECT COUNT(*) AS cnt FROM jurisdictions",
            "frameworks": "SELECT COUNT(*) AS cnt FROM frameworks",
            "aws_features": "SELECT COUNT(*) AS cnt FROM aws_features",
            "audit_rules": "SELECT COUNT(*) AS cnt FROM audit_rules",
            "rule_framework_mappings": "SELECT COUNT(*) AS cnt FROM rule_framework_mappings",
            "audit_runs": "SELECT COUNT(*) AS cnt FROM audit_runs",
        }
        with self._connect() as conn:
            stats = {}
            for table, query in count_queries.items():
                row = conn.execute(query).fetchone()
                stats[table] = int(row["cnt"]) if row else 0
            last_sync = conn.execute(
                "SELECT synced_at, source, status, details FROM kb_sync_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            stats["last_sync"] = dict(last_sync) if last_sync else None
            return stats

    def list_jurisdictions(self, scope_type: str | None = None) -> list[Jurisdiction]:
        query = "SELECT * FROM jurisdictions"
        params: tuple[Any, ...] = ()
        if scope_type:
            query += " WHERE scope_type = ?"
            params = (scope_type,)
        query += " ORDER BY CASE scope_type WHEN 'global' THEN 0 WHEN 'continent' THEN 1 ELSE 2 END, code"
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [
            Jurisdiction(
                code=r["code"],
                name=r["name"],
                scope_type=r["scope_type"],
                parent_continent=r["parent_continent"],
                allowed_aws_regions=json.loads(r["allowed_aws_regions"]),
                residency_strictness=r["residency_strictness"],
                breach_notification_hours=r["breach_notification_hours"],
                min_log_retention_days=r["min_log_retention_days"],
                notes=r["notes"],
            )
            for r in rows
        ]

    def get_jurisdiction(self, code: str) -> Jurisdiction | None:
        with self._connect() as conn:
            r = conn.execute("SELECT * FROM jurisdictions WHERE code = ?", (code.upper(),)).fetchone()
        if not r:
            return None
        return Jurisdiction(
            code=r["code"],
            name=r["name"],
            scope_type=r["scope_type"],
            parent_continent=r["parent_continent"],
            allowed_aws_regions=json.loads(r["allowed_aws_regions"]),
            residency_strictness=r["residency_strictness"],
            breach_notification_hours=r["breach_notification_hours"],
            min_log_retention_days=r["min_log_retention_days"],
            notes=r["notes"],
        )

    def list_frameworks(
        self,
        jurisdiction_codes: list[str] | None = None,
        industry: str | None = None,
    ) -> list[ComplianceFramework]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM frameworks ORDER BY jurisdiction_code, id").fetchall()
        codes_upper = {c.upper() for c in jurisdiction_codes} if jurisdiction_codes else None
        ind_lower = industry.lower() if industry else None

        result: list[ComplianceFramework] = []
        for r in rows:
            inds = [i.lower() for i in json.loads(r["industries"])]
            if codes_upper is not None and r["jurisdiction_code"] not in codes_upper:
                continue
            if ind_lower and "all" not in inds and ind_lower not in inds:
                continue
            result.append(
                ComplianceFramework(
                    id=r["id"],
                    name=r["name"],
                    version=r["version"],
                    jurisdiction_code=r["jurisdiction_code"],
                    industries=inds,
                    effective_date=r["effective_date"],
                    summary=r["summary"],
                    source_url=r["source_url"],
                )
            )
        return result

    def list_aws_features(self, category: str | None = None, search: str | None = None) -> list[AwsFeature]:
        query = "SELECT * FROM aws_features"
        clauses = []
        params: list[Any] = []
        if category:
            clauses.append("category = ?")
            params.append(category)
        if search:
            clauses.append("(LOWER(name) LIKE ? OR LOWER(service) LIKE ? OR LOWER(aws_guideline) LIKE ?)")
            term = f"%{search.lower()}%"
            params.extend([term, term, term])
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY last_verified DESC, id"
        with self._connect() as conn:
            rows = conn.execute(query, tuple(params)).fetchall()
        return [AwsFeature(**dict(r)) for r in rows]

    def upsert_aws_feature(self, feature: AwsFeature) -> str:
        """Insert or update an AWS feature entry, returning 'inserted' or 'updated'."""
        with self._connect() as conn:
            existing = conn.execute("SELECT id FROM aws_features WHERE id = ?", (feature.id,)).fetchone()
            conn.execute(
                """
                INSERT INTO aws_features (
                    id, name, service, category, release_era, aws_guideline,
                    cost_impact_summary, security_impact_summary, doc_url, last_verified
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    service = excluded.service,
                    category = excluded.category,
                    release_era = excluded.release_era,
                    aws_guideline = excluded.aws_guideline,
                    cost_impact_summary = excluded.cost_impact_summary,
                    security_impact_summary = excluded.security_impact_summary,
                    doc_url = excluded.doc_url,
                    last_verified = excluded.last_verified
                """,
                (
                    feature.id,
                    feature.name,
                    feature.service,
                    feature.category,
                    feature.release_era,
                    feature.aws_guideline,
                    feature.cost_impact_summary,
                    feature.security_impact_summary,
                    feature.doc_url,
                    feature.last_verified,
                ),
            )
            return "updated" if existing else "inserted"

    def log_sync_event(
        self,
        source: str,
        items_added: int,
        items_updated: int,
        status: str,
        details: str = "",
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO kb_sync_log (synced_at, source, items_added, items_updated, status, details)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (datetime.now(UTC).isoformat(), source, items_added, items_updated, status, details),
            )

    def get_rules_for_context(
        self,
        jurisdiction_codes: list[str] | None = None,
        industry: str | None = None,
        spectrum: str | None = None,
        include_ai: bool = True,
    ) -> list[AuditRule]:
        """Return enabled rules matching effective jurisdictions, industry, and optional spectrum."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_rules WHERE enabled = 1 ORDER BY id").fetchall()
            map_rows = conn.execute("SELECT * FROM rule_framework_mappings").fetchall()

        mappings_by_rule: dict[str, list[FrameworkMapping]] = {}
        for mr in map_rows:
            mappings_by_rule.setdefault(mr["rule_id"], []).append(
                FrameworkMapping(
                    framework_id=mr["framework_id"],
                    control_ref=mr["control_ref"],
                    control_title=mr["control_title"],
                )
            )

        target_codes = {c.upper() for c in jurisdiction_codes} if jurisdiction_codes else None
        ind_lower = industry.lower() if industry else None

        rules: list[AuditRule] = []
        for r in rows:
            rule_jurs = {j.upper() for j in json.loads(r["applicable_jurisdictions"])}
            rule_inds = {i.lower() for i in json.loads(r["applicable_industries"])}

            if spectrum and r["spectrum"] != spectrum:
                continue
            if not include_ai and r["spectrum"] == Spectrum.AI_GOVERNANCE.value:
                continue
            if target_codes is not None and "GLOBAL" not in rule_jurs and not (rule_jurs & target_codes):
                continue
            if ind_lower and "all" not in rule_inds and ind_lower not in rule_inds:
                continue

            rules.append(
                AuditRule(
                    id=r["id"],
                    title=r["title"],
                    spectrum=Spectrum(r["spectrum"]),
                    severity=Severity(r["severity"]),
                    description=r["description"],
                    rationale=r["rationale"],
                    check_key=r["check_key"],
                    applicable_jurisdictions=sorted(rule_jurs),
                    applicable_industries=sorted(rule_inds),
                    aws_feature_id=r["aws_feature_id"],
                    remediation_summary=r["remediation_summary"],
                    better_workway=r["better_workway"],
                    cli_remediation=r["cli_remediation"],
                    terraform_snippet=r["terraform_snippet"],
                    est_monthly_savings_formula=r["est_monthly_savings_formula"],
                    enabled=bool(r["enabled"]),
                    mappings=mappings_by_rule.get(r["id"], []),
                )
            )
        return rules

    def save_audit_run(self, report: AuditReport) -> None:
        """Persist an AuditReport and all individual findings for historical drift tracking."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO audit_runs (
                    run_id, started_at, completed_at, company_name, account_id, source_mode,
                    operating_countries, operating_continents, industry, detected_regions,
                    applicable_frameworks, overall_score, compliance_score, finops_score,
                    total_findings, critical_count, high_count, est_monthly_savings_usd, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.run_id,
                    report.generated_at,
                    datetime.now(UTC).isoformat(),
                    report.profile.company_name,
                    report.account_id,
                    report.source_mode,
                    json.dumps(report.jurisdiction_context.operating_countries),
                    json.dumps(report.jurisdiction_context.operating_continents),
                    report.profile.industry,
                    json.dumps(report.jurisdiction_context.detected_aws_regions),
                    json.dumps([fw.id for fw in report.jurisdiction_context.applicable_frameworks]),
                    report.overall_score,
                    report.compliance_score,
                    report.finops_score,
                    len(report.findings),
                    report.severity_counts.get("CRITICAL", 0),
                    report.severity_counts.get("HIGH", 0),
                    report.est_monthly_savings_usd,
                    report.model_dump_json(),
                ),
            )
            conn.execute("DELETE FROM audit_findings WHERE run_id = ?", (report.run_id,))
            for f in report.findings:
                conn.execute(
                    """
                    INSERT INTO audit_findings (
                        run_id, rule_id, spectrum, severity, status, resource_id,
                        region, message, est_monthly_savings_usd
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report.run_id,
                        f.rule_id,
                        f.spectrum.value,
                        f.severity.value,
                        f.status.value,
                        f.resource_id,
                        f.region,
                        f.message,
                        f.est_monthly_savings_usd,
                    ),
                )

    def list_audit_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT run_id, started_at, company_name, account_id, source_mode,
                       operating_countries, industry, overall_score, compliance_score,
                       finops_score, total_findings, critical_count, high_count,
                       est_monthly_savings_usd
                FROM audit_runs
                ORDER BY started_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        result = []
        for r in rows:
            item = dict(r)
            item["operating_countries"] = json.loads(item["operating_countries"])
            result.append(item)
        return result

    def get_audit_run(self, run_id: str) -> AuditReport | None:
        with self._connect() as conn:
            row = conn.execute("SELECT report_json FROM audit_runs WHERE run_id = ?", (run_id,)).fetchone()
        if not row:
            return None
        return AuditReport.model_validate_json(row["report_json"])

    def diff_audit_runs(self, baseline_run_id: str, latest_run_id: str) -> dict[str, Any]:
        """Compute compliance and FinOps drift between two stored audit runs."""
        old = self.get_audit_run(baseline_run_id)
        new = self.get_audit_run(latest_run_id)
        if not old or not new:
            raise ValueError("Both baseline and latest run IDs must exist in audit_runs.")

        old_fails = {(f.rule_id, f.resource_id, f.region) for f in old.findings if f.status.value in ("FAIL", "WARN")}
        new_fails = {(f.rule_id, f.resource_id, f.region) for f in new.findings if f.status.value in ("FAIL", "WARN")}

        resolved = sorted(old_fails - new_fails)
        introduced = sorted(new_fails - old_fails)
        return {
            "baseline_run_id": baseline_run_id,
            "latest_run_id": latest_run_id,
            "overall_score_delta": round(new.overall_score - old.overall_score, 2),
            "compliance_score_delta": round(new.compliance_score - old.compliance_score, 2),
            "finops_score_delta": round(new.finops_score - old.finops_score, 2),
            "monthly_savings_delta_usd": round(new.est_monthly_savings_usd - old.est_monthly_savings_usd, 2),
            "resolved_count": len(resolved),
            "introduced_count": len(introduced),
            "resolved_findings": [{"rule_id": r, "resource_id": res, "region": reg} for r, res, reg in resolved],
            "introduced_findings": [{"rule_id": r, "resource_id": res, "region": reg} for r, res, reg in introduced],
        }
