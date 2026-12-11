"""CLI, CSV injection safety, and multi-format reporting tests."""

from __future__ import annotations

import csv
from pathlib import Path

from click.testing import CliRunner

from aws_audit.cli import main
from aws_audit.reporting.exporters import _safe_csv_cell


def test_csv_formula_injection_neutralization() -> None:
    assert _safe_csv_cell("=CMD|'/C calc'!A0") == "'=CMD|'/C calc'!A0"
    assert _safe_csv_cell("+1+1") == "'+1+1"
    assert _safe_csv_cell("-2+3") == "'-2+3"
    assert _safe_csv_cell("@SUM(A1:A2)") == "'@SUM(A1:A2)"
    assert _safe_csv_cell("normal-resource-id") == "normal-resource-id"


def test_cli_full_workflow(tmp_path: Path) -> None:
    runner = CliRunner()
    db_file = tmp_path / "cli_kb.db"
    cfg_file = tmp_path / "profile.yaml"
    reports_dir = tmp_path / "reports"

    res_init = runner.invoke(main, ["init", "--out", str(cfg_file)])
    assert res_init.exit_code == 0, res_init.output
    assert cfg_file.exists()

    res_seed = runner.invoke(main, ["--db-path", str(db_file), "db", "seed"])
    assert res_seed.exit_code == 0, res_seed.output

    res_stats = runner.invoke(main, ["--db-path", str(db_file), "db", "stats"])
    assert res_stats.exit_code == 0
    assert "35" in res_stats.output

    res_query = runner.invoke(
        main,
        ["--db-path", str(db_file), "db", "query", "--country", "IN", "--framework", "ISO27001_2022"],
    )
    assert res_query.exit_code == 0
    assert "IAM-001" in res_query.output

    res_scen = runner.invoke(main, ["scenarios"])
    assert res_scen.exit_code == 0
    assert "india_fintech_startup" in res_scen.output

    # Failing CI gate on India Fintech scenario should exit code 2
    res_fail = runner.invoke(
        main,
        [
            "--db-path",
            str(db_file),
            "audit",
            "--scenario",
            "india_fintech_startup",
            "--out-dir",
            str(reports_dir),
            "--format",
            "all",
            "--fail-on",
            "CRITICAL",
        ],
    )
    assert res_fail.exit_code == 2

    csv_files = list(reports_dir.glob("*.csv"))
    html_files = list(reports_dir.glob("*.html"))
    md_files = list(reports_dir.glob("*.md"))
    json_files = list(reports_dir.glob("*.json"))
    assert len(csv_files) == 1 and len(html_files) == 1 and len(md_files) == 1 and len(json_files) == 1
    with csv_files[0].open("r", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
        assert len(rows) > 25

    # Hardened reference scenario passes CRITICAL gate cleanly
    res_pass = runner.invoke(
        main,
        [
            "--db-path",
            str(db_file),
            "audit",
            "--scenario",
            "hardened_reference",
            "--out-dir",
            str(reports_dir),
            "--format",
            "md",
            "--fail-on",
            "CRITICAL",
        ],
    )
    assert res_pass.exit_code == 0, res_pass.output

    res_hist = runner.invoke(main, ["--db-path", str(db_file), "history"], env={"COLUMNS": "160"})
    assert res_hist.exit_code == 0
    assert "RupayFlow" in res_hist.output
    assert "Aegis Sovereign" in res_hist.output

    # Extract run IDs and verify CLI diff command
    runs = sorted(
        (json_files[0].parent / p.name for p in json_files),
    )
    assert runs
    bad_run_id = json_files[0].stem.split("_", 1)[1]
    good_md = [p for p in reports_dir.glob("*.md") if p.stem != json_files[0].stem][0]
    good_run_id = good_md.stem.split("_", 1)[1]
    res_diff = runner.invoke(
        main,
        ["--db-path", str(db_file), "diff", bad_run_id, good_run_id],
        env={"COLUMNS": "160"},
    )
    assert res_diff.exit_code == 0
    assert "Resolved Findings" in res_diff.output
