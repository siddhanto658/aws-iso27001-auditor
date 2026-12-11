"""Rich Click CLI for CloudAegis (aws-audit)."""

from __future__ import annotations

import shutil
from pathlib import Path

import click
import yaml
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from aws_audit import __version__
from aws_audit.auditors.engine import AuditEngine
from aws_audit.collectors.aws_boto3 import Boto3Collector, load_snapshot_file
from aws_audit.collectors.scenarios import SCENARIO_CATALOG, get_scenario_snapshot
from aws_audit.db.repository import KnowledgeBaseDB, resolve_seeds_dir
from aws_audit.db.sync import sync_aws_whats_new
from aws_audit.models import CheckStatus, CompanyProfile, Severity
from aws_audit.reporting.exporters import export_reports

console = Console()

DEFAULT_PROFILE_TEMPLATE = """company_name: "FinPulse Technologies Pvt Ltd"
operating_countries:
  - IN
customer_regions:
  - IN
industry: fintech
company_stage: startup
uses_ai_workloads: true
processes_payment_cards: true
processes_health_data: false
preferred_aws_regions:
  - ap-south-1
  - ap-south-2
monthly_aws_spend_usd: 1500.0
"""


def _open_db(db_path: Path | None) -> KnowledgeBaseDB:
    return KnowledgeBaseDB(db_path=db_path)


def _load_profile(
    config_path: Path | None,
    base_profile: CompanyProfile | None,
    company: str | None,
    countries: tuple[str, ...],
    customer_regions: tuple[str, ...],
    industry: str | None,
    uses_ai: bool | None,
    pci: bool | None,
) -> CompanyProfile:
    if config_path:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        profile = CompanyProfile.model_validate(raw)
    elif base_profile is not None:
        profile = base_profile.model_copy(deep=True)
    else:
        profile = CompanyProfile()

    if company:
        profile.company_name = company
    if countries:
        profile.operating_countries = list(countries)
    if customer_regions:
        profile.customer_regions = list(customer_regions)
    if industry:
        profile.industry = industry
    if uses_ai is not None:
        profile.uses_ai_workloads = uses_ai
    if pci is not None:
        profile.processes_payment_cards = pci
    return profile


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="aws-audit")
@click.option(
    "--db-path",
    type=click.Path(path_type=Path),
    default=None,
    help="Override SQLite knowledge base path (defaults to ~/.aws_audit/knowledge_base.db).",
)
@click.pass_context
def main(ctx: click.Context, db_path: Path | None) -> None:
    """CloudAegis (aws-audit): Jurisdiction-aware AWS Security, GRC & FinOps Auditor."""
    ctx.ensure_object(dict)
    ctx.obj["db_path"] = db_path


@main.command("init")
@click.option("--out", "out_path", type=click.Path(path_type=Path), default=Path("company_profile.yaml"))
@click.option("--force", is_flag=True, help="Overwrite existing profile YAML file.")
def init_cmd(out_path: Path, force: bool) -> None:
    """Scaffold a company_profile.yaml configuration file."""
    if out_path.exists() and not force:
        raise click.ClickException(f"{out_path} already exists. Re-run with --force to overwrite.")
    example = Path("company_profile.example.yaml")
    if example.exists():
        shutil.copyfile(example, out_path)
    else:
        out_path.write_text(DEFAULT_PROFILE_TEMPLATE, encoding="utf-8")
    console.print(f"[green]Created profile configuration:[/green] {out_path}")


@main.group("db")
def db_group() -> None:
    """Manage the SQLite compliance & AWS feature knowledge base."""


@db_group.command("seed")
@click.option("--seeds-dir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None)
@click.pass_context
def db_seed(ctx: click.Context, seeds_dir: Path | None) -> None:
    """Load YAML seed catalogs into the local SQLite knowledge base."""
    db = _open_db(ctx.obj["db_path"])
    resolved = resolve_seeds_dir(seeds_dir)
    counts = db.seed_from_yaml(seeds_dir=resolved)
    console.print(f"[green]Seeded KB[/green] ({db.db_path}): {counts}")


@db_group.command("stats")
@click.pass_context
def db_stats(ctx: click.Context) -> None:
    """Show counts of jurisdictions, frameworks, AWS features, rules, and audit runs."""
    db = _open_db(ctx.obj["db_path"])
    db.ensure_seeded()
    stats = db.get_stats()
    table = Table(title=f"CloudAegis Knowledge Base ({db.db_path})")
    table.add_column("Table", style="cyan")
    table.add_column("Records", justify="right", style="bold")
    for key in ("jurisdictions", "frameworks", "aws_features", "audit_rules", "rule_framework_mappings", "audit_runs"):
        table.add_row(key, str(stats.get(key, 0)))
    console.print(table)


@db_group.command("sync")
@click.option("--offline", is_flag=True, help="Skip live AWS What's New RSS fetch and refresh YAML catalogs only.")
@click.pass_context
def db_sync(ctx: click.Context, offline: bool) -> None:
    """Refresh local YAML catalogs and optionally sync latest AWS What's New RSS items."""
    db = _open_db(ctx.obj["db_path"])
    res = sync_aws_whats_new(db, include_live_rss=not offline)
    console.print(
        f"[cyan]Sync status:[/cyan] {res['rss_status']} | inserted={res['rss_inserted']} | updated={res['rss_updated']} | seeds={res['seed_counts']}"
    )


@db_group.command("query")
@click.option("--country", multiple=True, help="Filter applicable rules by country/continent code (e.g. IN, EU).")
@click.option("--industry", default=None, help="Industry overlay (fintech, saas, ai, banking, healthcare).")
@click.option("--spectrum", default=None, help="Spectrum filter (e.g. identity_access, data_residency, finops_efficiency).")
@click.option("--framework", default=None, help="Filter rules mapped to a framework ID (e.g. ISO27001_2022, IN_DPDP).")
@click.pass_context
def db_query(
    ctx: click.Context,
    country: tuple[str, ...],
    industry: str | None,
    spectrum: str | None,
    framework: str | None,
) -> None:
    """Query compliance & FinOps audit rules from the SQLite catalog."""
    db = _open_db(ctx.obj["db_path"])
    db.ensure_seeded()
    jurs = [c.upper() for c in country] + ["GLOBAL"] if country else None
    rules = db.get_rules_for_context(jurisdiction_codes=jurs, industry=industry, spectrum=spectrum)
    if framework:
        fw_upper = framework.upper()
        rules = [r for r in rules if any(m.framework_id == fw_upper for m in r.mappings)]

    table = Table(title=f"Matching Audit Rules ({len(rules)})")
    table.add_column("ID", style="cyan")
    table.add_column("Severity", style="bold")
    table.add_column("Spectrum")
    table.add_column("Title")
    table.add_column("Framework Mappings")
    for r in rules:
        fws = ", ".join(f"{m.framework_id}:{m.control_ref}" for m in r.mappings[:3])
        table.add_row(r.id, r.severity.value, r.spectrum.value, r.title, fws)
    console.print(table)


@main.command("scenarios")
def scenarios_cmd() -> None:
    """List built-in zero-AWS-cost evaluation scenarios."""
    table = Table(title="Built-In Evaluation Scenarios")
    table.add_column("Name", style="cyan bold")
    table.add_column("Title")
    table.add_column("Description")
    for name, info in SCENARIO_CATALOG.items():
        table.add_row(name, info["title"], info["description"])
    console.print(table)


@main.command("audit")
@click.option("--scenario", type=click.Choice(sorted(SCENARIO_CATALOG.keys())), default=None, help="Run against a built-in realistic scenario.")
@click.option("--snapshot", "snapshot_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Run against a saved JSON snapshot file.")
@click.option("--live", is_flag=True, help="Run read-only audit against a live AWS account using boto3.")
@click.option("--aws-profile", default=None, help="AWS CLI profile name for --live mode.")
@click.option("--role-arn", default=None, help="Optional cross-account read-only Role ARN (STS AssumeRole).")
@click.option("--external-id", default=None, help="Optional STS ExternalId when assuming --role-arn.")
@click.option("--regions", default=None, help="Comma-separated AWS regions (e.g. ap-south-1,eu-central-1).")
@click.option("--config", "config_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Path to company_profile.yaml.")
@click.option("--company", default=None, help="Override company name.")
@click.option("--country", "countries", multiple=True, help="Operating country/continent code (repeatable, e.g. --country IN --country EU).")
@click.option("--customer-region", "customer_regions", multiple=True, help="Customer region code (repeatable).")
@click.option("--industry", default=None, help="Industry vertical (saas, fintech, banking, healthcare, ai, ecommerce).")
@click.option("--ai/--no-ai", "uses_ai", default=None, help="Override whether AI/GenAI workloads are active.")
@click.option("--pci/--no-pci", "pci", default=None, help="Override whether payment card data is processed.")
@click.option("--out-dir", type=click.Path(path_type=Path), default=Path("reports"), help="Output directory for generated reports.")
@click.option("--format", "formats_raw", default="all", help="Comma-separated output formats: json,md,csv,html or 'all'.")
@click.option("--fail-on", type=click.Choice(["CRITICAL", "HIGH", "MEDIUM", "NONE"], case_sensitive=False), default="NONE", help="Exit code 2 if any FAIL finding meets threshold severity.")
@click.option("--no-persist", is_flag=True, help="Do not save audit run into SQLite history.")
@click.pass_context
def audit_cmd(
    ctx: click.Context,
    scenario: str | None,
    snapshot_path: Path | None,
    live: bool,
    aws_profile: str | None,
    role_arn: str | None,
    external_id: str | None,
    regions: str | None,
    config_path: Path | None,
    company: str | None,
    countries: tuple[str, ...],
    customer_regions: tuple[str, ...],
    industry: str | None,
    uses_ai: bool | None,
    pci: bool | None,
    out_dir: Path,
    formats_raw: str,
    fail_on: str,
    no_persist: bool,
) -> None:
    """Execute a 7-spectrum GRC, security & FinOps audit and export reports."""
    mode_count = sum(bool(x) for x in (scenario, snapshot_path, live))
    if mode_count == 0:
        raise click.ClickException("Specify exactly one telemetry source: --scenario <name>, --snapshot <file>, or --live.")
    if mode_count > 1:
        raise click.ClickException("Choose only one of --scenario, --snapshot, or --live.")

    base_profile: CompanyProfile | None = None
    if scenario:
        base_profile, snapshot = get_scenario_snapshot(scenario)
    elif snapshot_path:
        snapshot = load_snapshot_file(snapshot_path)
    else:
        reg_list = [r.strip() for r in regions.split(",") if r.strip()] if regions else None
        collector = Boto3Collector(
            profile_name=aws_profile,
            home_region=(reg_list[0] if reg_list else "ap-south-1"),
            role_arn=role_arn,
            external_id=external_id,
        )
        snapshot = collector.collect(regions=reg_list)

    profile = _load_profile(
        config_path=config_path,
        base_profile=base_profile,
        company=company,
        countries=countries,
        customer_regions=customer_regions,
        industry=industry,
        uses_ai=uses_ai,
        pci=pci,
    )

    db = _open_db(ctx.obj["db_path"])
    report = AuditEngine(db).run(profile, snapshot, persist=not no_persist)

    fmt_list = [f.strip() for f in formats_raw.split(",") if f.strip()]
    exported = export_reports(report, out_dir=out_dir, formats=fmt_list)

    console.print(
        Panel.fit(
            f"[bold]{report.profile.company_name}[/bold] | Account: [cyan]{report.account_id}[/cyan] | Run: [cyan]{report.run_id}[/cyan]\n"
            f"Overall: [bold]{report.overall_score}%[/bold] | Compliance: [bold]{report.compliance_score}%[/bold] | FinOps: [bold]{report.finops_score}%[/bold]\n"
            f"Fail: [red]{report.status_counts.get('FAIL', 0)}[/red] | Warn: [yellow]{report.status_counts.get('WARN', 0)}[/yellow] | Pass: [green]{report.status_counts.get('PASS', 0)}[/green] | Savings: [green]${report.est_monthly_savings_usd:.2f}/mo[/green]",
            title="CloudAegis Audit Summary",
        )
    )

    fw_table = Table(title="Applicable Framework Readiness")
    fw_table.add_column("Framework ID", style="cyan")
    fw_table.add_column("Scope")
    fw_table.add_column("Readiness", justify="right")
    fw_table.add_column("Pass / Warn / Fail", justify="right")
    for fw_id, fw in report.framework_readiness.items():
        pct = f"{fw['readiness_pct']}%" if fw["readiness_pct"] is not None else "Manual/NA"
        fw_table.add_row(fw_id, fw["jurisdiction_code"], pct, f"{fw['passed']} / {fw['warned']} / {fw['failed']}")
    console.print(fw_table)

    for fmt, p in exported.items():
        console.print(f"[green]Exported ({fmt.upper()}):[/green] {p}")

    gate = fail_on.upper()
    if gate != "NONE":
        order = {Severity.CRITICAL: 3, Severity.HIGH: 2, Severity.MEDIUM: 1}
        threshold = order[Severity(gate)]
        breaches = [
            f
            for f in report.findings
            if f.status == CheckStatus.FAIL and order.get(f.severity, 0) >= threshold
        ]
        if breaches:
            console.print(f"[red]Failing CI gate (--fail-on {gate}): {len(breaches)} finding(s) exceeded threshold.[/red]")
            raise SystemExit(2)


@main.command("history")
@click.option("--limit", default=10, show_default=True)
@click.pass_context
def history_cmd(ctx: click.Context, limit: int) -> None:
    """List recent saved audit runs from SQLite history."""
    db = _open_db(ctx.obj["db_path"])
    db.ensure_seeded()
    runs = db.list_audit_runs(limit=limit)
    table = Table(title=f"Recent Audit Runs ({len(runs)})")
    table.add_column("Run ID", style="cyan", overflow="fold")
    table.add_column("Company", overflow="fold")
    table.add_column("Source", overflow="fold")
    table.add_column("Overall", justify="right")
    table.add_column("Crit/High", justify="right")
    table.add_column("Savings/mo", justify="right")
    for r in runs:
        table.add_row(
            r["run_id"],
            r["company_name"],
            r["source_mode"],
            f"{r['overall_score']}%",
            f"{r['critical_count']}/{r['high_count']}",
            f"${r['est_monthly_savings_usd']:.2f}",
        )
    console.print(table)


@main.command("diff")
@click.argument("baseline_run_id")
@click.argument("latest_run_id")
@click.pass_context
def diff_cmd(ctx: click.Context, baseline_run_id: str, latest_run_id: str) -> None:
    """Compare posture & FinOps drift between two stored audit runs."""
    db = _open_db(ctx.obj["db_path"])
    try:
        delta = db.diff_audit_runs(baseline_run_id, latest_run_id)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    console.print(
        Panel.fit(
            f"Overall Delta: [bold]{delta['overall_score_delta']:+.1f}%[/bold] | Compliance: {delta['compliance_score_delta']:+.1f}% | FinOps: {delta['finops_score_delta']:+.1f}%\n"
            f"Resolved Findings: [green]{delta['resolved_count']}[/green] | Introduced Regressions: [red]{delta['introduced_count']}[/red] | Savings Delta: ${delta['monthly_savings_delta_usd']:+.2f}/mo",
            title=f"Audit Drift: {baseline_run_id} -> {latest_run_id}",
        )
    )


if __name__ == "__main__":
    main()
