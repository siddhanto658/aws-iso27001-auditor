"""Multi-format report exporters (JSON evidence, Markdown, CSV, standalone HTML)."""

from __future__ import annotations

import csv
import hashlib
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from aws_audit.models import AuditReport, CheckStatus

SUPPORTED_FORMATS = ("json", "md", "csv", "html")


def _safe_csv_cell(value: str) -> str:
    """Prevent CSV formula injection in spreadsheet tools."""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def render_markdown_report(report: AuditReport) -> str:
    """Render an executive & ISO 27001 / DPDP auditor Markdown evidence report."""
    ctx = report.jurisdiction_context
    lines: list[str] = [
        f"# CloudAegis (`aws-audit`) Report — {report.profile.company_name}",
        "",
        f"- **Run ID:** `{report.run_id}` | **Generated:** `{report.generated_at}`",
        f"- **AWS Account:** `{report.account_id}` | **Source:** `{report.source_mode}`",
        f"- **Operating Jurisdictions:** `{', '.join(ctx.effective_jurisdiction_codes)}` | **Industry:** `{report.profile.industry}`",
        f"- **Approved Regions:** `{', '.join(ctx.allowed_aws_regions)}` | **Detected:** `{', '.join(ctx.detected_aws_regions) or 'none'}`",
        f"- **Strictest Breach SLA:** `{ctx.strictest_breach_sla_hours}h` | **Min Log Retention:** `{ctx.required_min_log_retention_days} days`",
        "",
        "## Executive Scorecard",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Overall Posture Score | **{report.overall_score}%** |",
        f"| Compliance & Security Score | **{report.compliance_score}%** |",
        f"| FinOps Cost-Efficiency Score | **{report.finops_score}%** |",
        f"| Findings Summary | `{report.status_counts.get('FAIL', 0)} FAIL`, `{report.status_counts.get('WARN', 0)} WARN`, `{report.status_counts.get('PASS', 0)} PASS` |",
        f"| Critical / High Open Issues | `{report.severity_counts.get('CRITICAL', 0)} CRITICAL` / `{report.severity_counts.get('HIGH', 0)} HIGH` |",
        f"| Estimated Savings Potential | **${report.est_monthly_savings_usd:.2f}/mo** (`${report.est_annual_savings_usd:.2f}/yr`) |",
        "",
    ]

    if ctx.residency_drift_regions:
        lines.extend(
            [
                f"> **DATA RESIDENCY ALERT:** Active resources detected in `{', '.join(ctx.residency_drift_regions)}` outside approved regions `{', '.join(ctx.allowed_aws_regions)}`. Inspect RES-001 / AI-002 findings immediately.",
                "",
            ]
        )

    lines.extend(
        [
            "## Regulatory & Framework Readiness",
            "",
            "| Framework | Scope | Mapped Controls | Readiness | Pass / Warn / Fail |",
            "|---|---|---|---|---|",
        ]
    )
    for fw_id, fw in report.framework_readiness.items():
        pct = f"**{fw['readiness_pct']}%**" if fw["readiness_pct"] is not None else "Manual / N/A"
        lines.append(
            f"| {fw['name']} (`{fw_id}`) | `{fw['jurisdiction_code']}` | {fw['controls_mapped']} | {pct} | {fw['passed']} / {fw['warned']} / {fw['failed']} |"
        )

    lines.extend(
        [
            "",
            "## 7-Spectrum Breakdown",
            "",
            "| Spectrum | Score | Pass | Warn | Fail | Monthly Savings |",
            "|---|---|---|---|---|---|",
        ]
    )
    for s in report.spectrum_summaries:
        lines.append(
            f"| {s.label} | {s.score_pct}% | {s.passed} | {s.warned} | {s.failed} | ${s.est_monthly_savings_usd:.2f} |"
        )

    lines.extend(["", "## Prioritized FinOps & Security Workways", ""])
    if report.workway_recommendations:
        for rec in report.workway_recommendations[:10]:
            lines.extend(
                [
                    f"### {rec.priority_rank}. `{rec.rule_id}` — {rec.title}",
                    f"- **Savings / Effort:** `${rec.est_monthly_savings_usd:.2f}/mo` (`${rec.est_annual_savings_usd:.2f}/yr`) | Effort: `{rec.effort_level}`",
                    f"- **Affected:** `{', '.join(rec.affected_resources)}`",
                    f"- **Recommended Workway:** {rec.recommended_workway}",
                ]
            )
            if rec.cli_command:
                lines.append(f"- **Quick CLI:** `{rec.cli_command}`")
            lines.append("")
    else:
        lines.extend(["No failing or warning recommendations.", ""])

    lines.extend(["## Actionable Findings (`FAIL` & `WARN`)", ""])
    actionable = [f for f in report.findings if f.status in (CheckStatus.FAIL, CheckStatus.WARN)]
    if actionable:
        lines.extend(
            [
                "| Status | Severity | Rule | Resource | Region | Details | Frameworks |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for f in actionable:
            refs = ", ".join(f.framework_refs[:4])
            lines.append(
                f"| `{f.status.value}` | `{f.severity.value}` | `{f.rule_id}` | `{f.resource_id}` | `{f.region}` | {f.message} | `{refs}` |"
            )
    else:
        lines.append("All evaluated checks passed.")

    lines.extend(
        [
            "",
            "---",
            "_Boundary Note: Automated checks validate live/mocked read-only AWS configuration telemetry. Organizational controls (DPO appointment, DPIAs, vendor DPAs) require manual attestation._",
        ]
    )
    return "\n".join(lines) + "\n"


def render_html_report(report: AuditReport) -> str:
    """Render a self-contained HTML dashboard report using the Jinja2 template."""
    env = Environment(
        loader=PackageLoader("aws_audit.reporting", "templates"),
        autoescape=select_autoescape(["html", "j2"]),
    )
    template = env.get_template("report.html.j2")
    return template.render(report=report)


def write_json_report(report: AuditReport, path: Path) -> Path:
    """Write validated JSON evidence report plus SHA-256 checksum sidecar."""
    payload = report.model_dump_json(indent=2)
    path.write_text(payload, encoding="utf-8")
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    path.with_suffix(".json.sha256").write_text(f"{digest}  {path.name}\n", encoding="utf-8")
    return path


def write_markdown_report(report: AuditReport, path: Path) -> Path:
    """Write Markdown audit report."""
    path.write_text(render_markdown_report(report), encoding="utf-8")
    return path


def write_csv_report(report: AuditReport, path: Path) -> Path:
    """Write flat findings matrix CSV suitable for Excel / auditor GRC import."""
    fieldnames = [
        "rule_id",
        "spectrum",
        "severity",
        "status",
        "resource_id",
        "region",
        "framework_refs",
        "est_monthly_savings_usd",
        "message",
        "remediation_summary",
    ]
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for f in report.findings:
            writer.writerow(
                {
                    "rule_id": _safe_csv_cell(f.rule_id),
                    "spectrum": _safe_csv_cell(f.spectrum.value),
                    "severity": _safe_csv_cell(f.severity.value),
                    "status": _safe_csv_cell(f.status.value),
                    "resource_id": _safe_csv_cell(f.resource_id),
                    "region": _safe_csv_cell(f.region),
                    "framework_refs": _safe_csv_cell("; ".join(f.framework_refs)),
                    "est_monthly_savings_usd": f.est_monthly_savings_usd,
                    "message": _safe_csv_cell(f.message),
                    "remediation_summary": _safe_csv_cell(f.remediation_summary),
                }
            )
    return path


def write_html_report(report: AuditReport, path: Path) -> Path:
    """Write standalone HTML audit report."""
    path.write_text(render_html_report(report), encoding="utf-8")
    return path


def export_reports(
    report: AuditReport,
    out_dir: Path | str,
    formats: tuple[str, ...] | list[str] = SUPPORTED_FORMATS,
) -> dict[str, Path]:
    """Export the AuditReport in one or more requested formats and return written paths."""
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{report.account_id}_{report.run_id}"
    outputs: dict[str, Path] = {}
    normalized = [fmt.strip().lower() for fmt in formats]
    if "all" in normalized:
        normalized = list(SUPPORTED_FORMATS)

    writers = {
        "json": (".json", write_json_report),
        "md": (".md", write_markdown_report),
        "csv": (".csv", write_csv_report),
        "html": (".html", write_html_report),
    }
    for fmt in normalized:
        if fmt not in writers:
            raise ValueError(f"Unsupported report format '{fmt}'. Choose from {SUPPORTED_FORMATS} or 'all'.")
        ext, fn = writers[fmt]
        outputs[fmt] = fn(report, target_dir / f"{stem}{ext}")
    return outputs
