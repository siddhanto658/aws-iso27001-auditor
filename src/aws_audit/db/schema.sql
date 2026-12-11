-- CloudAegis / aws-audit Knowledge Base & Audit History Schema

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS jurisdictions (
    code TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    scope_type TEXT NOT NULL CHECK (scope_type IN ('global', 'continent', 'country')),
    parent_continent TEXT,
    allowed_aws_regions TEXT NOT NULL,      -- JSON list of preferred/compliant AWS region codes
    residency_strictness TEXT NOT NULL,     -- strict_localization | sectoral_localization | adequacy_required | recommended | flexible
    breach_notification_hours INTEGER,
    min_log_retention_days INTEGER NOT NULL DEFAULT 180,
    notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS frameworks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    jurisdiction_code TEXT NOT NULL,
    industries TEXT NOT NULL,               -- JSON list e.g. ["all"] or ["fintech", "banking"]
    effective_date TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL,
    source_url TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (jurisdiction_code) REFERENCES jurisdictions(code) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS aws_features (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    service TEXT NOT NULL,
    category TEXT NOT NULL CHECK (category IN ('security', 'cost_finops', 'resiliency', 'ai_governance', 'observability')),
    release_era TEXT NOT NULL,
    aws_guideline TEXT NOT NULL,
    cost_impact_summary TEXT NOT NULL,
    security_impact_summary TEXT NOT NULL,
    doc_url TEXT NOT NULL DEFAULT '',
    last_verified TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_rules (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    spectrum TEXT NOT NULL CHECK (spectrum IN (
        'identity_access',
        'data_residency',
        'network_perimeter',
        'logging_incident',
        'compute_serverless',
        'ai_governance',
        'finops_efficiency'
    )),
    severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
    description TEXT NOT NULL,
    rationale TEXT NOT NULL,
    check_key TEXT NOT NULL,
    applicable_jurisdictions TEXT NOT NULL, -- JSON list of jurisdiction codes e.g. ["GLOBAL"] or ["IN", "EU"]
    applicable_industries TEXT NOT NULL,    -- JSON list e.g. ["all"] or ["fintech", "healthcare"]
    aws_feature_id TEXT,
    remediation_summary TEXT NOT NULL,
    better_workway TEXT NOT NULL,
    cli_remediation TEXT NOT NULL DEFAULT '',
    terraform_snippet TEXT NOT NULL DEFAULT '',
    est_monthly_savings_formula TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    FOREIGN KEY (aws_feature_id) REFERENCES aws_features(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS rule_framework_mappings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    framework_id TEXT NOT NULL,
    control_ref TEXT NOT NULL,
    control_title TEXT NOT NULL DEFAULT '',
    UNIQUE(rule_id, framework_id, control_ref),
    FOREIGN KEY (rule_id) REFERENCES audit_rules(id) ON DELETE CASCADE,
    FOREIGN KEY (framework_id) REFERENCES frameworks(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS kb_sync_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    synced_at TEXT NOT NULL,
    source TEXT NOT NULL,
    items_added INTEGER NOT NULL DEFAULT 0,
    items_updated INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS audit_runs (
    run_id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    company_name TEXT NOT NULL,
    account_id TEXT NOT NULL,
    source_mode TEXT NOT NULL,
    operating_countries TEXT NOT NULL,      -- JSON list
    operating_continents TEXT NOT NULL,     -- JSON list
    industry TEXT NOT NULL,
    detected_regions TEXT NOT NULL,         -- JSON list
    applicable_frameworks TEXT NOT NULL,    -- JSON list
    overall_score REAL NOT NULL,
    compliance_score REAL NOT NULL,
    finops_score REAL NOT NULL,
    total_findings INTEGER NOT NULL,
    critical_count INTEGER NOT NULL,
    high_count INTEGER NOT NULL,
    est_monthly_savings_usd REAL NOT NULL,
    report_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    spectrum TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PASS', 'FAIL', 'WARN', 'NOT_APPLICABLE')),
    resource_id TEXT NOT NULL,
    region TEXT NOT NULL,
    message TEXT NOT NULL,
    est_monthly_savings_usd REAL NOT NULL DEFAULT 0.0,
    FOREIGN KEY (run_id) REFERENCES audit_runs(run_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_rules_spectrum ON audit_rules(spectrum);
CREATE INDEX IF NOT EXISTS idx_rules_check_key ON audit_rules(check_key);
CREATE INDEX IF NOT EXISTS idx_map_rule ON rule_framework_mappings(rule_id);
CREATE INDEX IF NOT EXISTS idx_map_framework ON rule_framework_mappings(framework_id);
CREATE INDEX IF NOT EXISTS idx_findings_run ON audit_findings(run_id);
