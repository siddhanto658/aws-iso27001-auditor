# CloudAegis (`aws-audit`) Architecture

## Data Flow

```
CompanyProfile (YAML / CLI) ──▶ Jurisdiction Profiler ──▶ ResolvedJurisdictionContext
                                        ▲                        │
YAML Seeds (data/seeds/*.yaml)          │                        ▼
  + AWS What's New RSS ──────▶ SQLite KnowledgeBaseDB ──▶ 7-Spectrum AuditEngine
                                                                 ▲
Boto3Collector (Read-Only / AssumeRole) or Scenarios ────────────┘
                                        │
                                        ▼
        AuditReport (Scores + Framework Readiness + Workways + Findings)
                 │                                       │
                 ▼                                       ▼
    JSON (+SHA256) / MD / CSV / HTML          SQLite audit_runs + diff_audit_runs
```

## Directory Layout

- `data/seeds/`: Normalized YAML catalogs for `21` jurisdictions, `26` frameworks, `15` AWS feature baselines, and `35` mapped audit rules.
- `src/aws_audit/db/`: SQLite schema (`schema.sql`), `KnowledgeBaseDB` repository (`repository.py`), and `defusedxml`-protected AWS What's New RSS synchronization (`sync.py`).
- `src/aws_audit/profiler/`: `jurisdiction.py` resolves operating countries, continent overlays, customer regions, allowed AWS regions, strictest breach notification SLA (e.g., `6h` CERT-In), and log retention floors (`180d` / `365d`).
- `src/aws_audit/collectors/`: `aws_boto3.py` (strictly read-only `boto3` + cross-account `sts:AssumeRole` w/ `ExternalId`) and `scenarios.py` (`india_fintech_startup`, `eu_genai_saas`, `hardened_reference`).
- `src/aws_audit/auditors/`: 7 modular spectrum evaluators (`identity`, `data_residency`, `network`, `logging_ir`, `compute_serverless`, `ai_governance`, `finops_workways`) plus `engine.py`.
- `src/aws_audit/remediation/`: `planner.py` ranks actionable security and cost-saving AWS workways by monthly USD impact and severity.
- `src/aws_audit/reporting/`: JSON + `.sha256` sidecar, Markdown executive & Annex A report, formula-safe CSV export, and Jinja2 HTML dashboard (`templates/report.html.j2`).

## Scoring & Readiness Model

- Rules returning only `NOT_APPLICABLE` are excluded from denominators rather than inflating scores.
- Active rule credits: `PASS = 1.0`, `WARN = 0.5`, `FAIL = 0.0`.
- Severity weights: `CRITICAL = 15`, `HIGH = 10`, `MEDIUM = 5`, `LOW = 2`, `INFO = 1`.
- Compliance Score covers Spectra 1–6; FinOps Score covers Spectrum 7; Overall Score aggregates all 7.
- Framework readiness separates `EVALUATED` technical posture from `MANUAL_OR_NA` administrative controls.
