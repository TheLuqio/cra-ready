"""The evaluation scripts (scripts/evaluate.py, scripts/comparison.py), without the network.

The pip-audit and npm audit outputs below are small hand-written samples in the format the
tools document; CRA Ready's report is a real one, made by the CLI against the fakes.
"""

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import evaluate
import pytest
from comparison import (
    Finding,
    compare,
    craready_findings,
    craready_summary,
    make_finding,
    match_keys,
    normalise_name,
    npm_audit_findings,
    pip_audit_findings,
    pip_audit_skipped,
    render_summary,
)
from fakes import FakeInternet
from typer.testing import CliRunner

from craready import cli

ROOT = Path(__file__).parent.parent

PIP_AUDIT_OUTPUT = {
    "dependencies": [
        {
            "name": "Django",
            "version": "3.1",
            "vulns": [
                {
                    "id": "PYSEC-2021-9",
                    "fix_versions": ["3.1.6"],
                    "aliases": ["CVE-2021-3281", "GHSA-fvgf-6h6h-3322"],
                    "description": "Directory traversal",
                }
            ],
        },
        {"name": "zope.interface", "version": "5.1.0", "vulns": []},
        {"name": "private-package", "skip_reason": "Dependency not found on PyPI"},
    ],
    "fixes": [],
}

NPM_AUDIT_OUTPUT = {
    "auditReportVersion": 2,
    "vulnerabilities": {
        "lodash": {
            "name": "lodash",
            "severity": "critical",
            "via": [
                {
                    "source": 1106913,
                    "name": "lodash",
                    "url": "https://github.com/advisories/GHSA-p6mc-m468-83gw",
                },
                {"source": 1094499, "name": "lodash", "url": ""},
            ],
        },
        "express": {"name": "express", "severity": "high", "via": ["body-parser"]},
    },
}


def ids(*values: str) -> frozenset[str]:
    return frozenset(values)


# --- Matching ---


def test_python_names_are_normalised_and_npm_names_are_kept() -> None:
    assert normalise_name("Zope.Interface", "PyPI") == "zope-interface"
    assert normalise_name("typing__extensions", "PyPI") == "typing-extensions"
    assert normalise_name("@Babel/core", "npm") == "@Babel/core"


def test_make_finding_upper_cases_ids_and_drops_empty_ones() -> None:
    finding = make_finding("Django", "PyPI", ["ghsa-abcd-efgh-ijkl", ""])
    assert finding == Finding("django", ids("GHSA-ABCD-EFGH-IJKL"))


def test_matching_uses_cve_and_ghsa_ids_or_all_ids_when_there_are_none() -> None:
    assert match_keys(Finding("a", ids("PYSEC-1", "CVE-1", "GHSA-1"))) == ids("CVE-1", "GHSA-1")
    assert match_keys(Finding("a", ids("PYSEC-1", "OSV-2"))) == ids("PYSEC-1", "OSV-2")


def test_findings_that_share_an_alias_are_found_by_both() -> None:
    ours = [Finding("django", ids("GHSA-1", "CVE-1"))]
    theirs = [Finding("django", ids("PYSEC-9", "CVE-1"))]

    result = compare(ours, theirs)

    assert result["both"] == [{"package": "django", "ids": ["CVE-1", "GHSA-1", "PYSEC-9"]}]
    assert result["craready_only"] == result["other_only"] == []


def test_findings_without_a_shared_id_are_sorted_by_tool() -> None:
    result = compare([Finding("django", ids("CVE-1"))], [Finding("django", ids("CVE-2"))])

    assert result["both"] == []
    assert result["craready_only"] == [{"package": "django", "ids": ["CVE-1"]}]
    assert result["other_only"] == [{"package": "django", "ids": ["CVE-2"]}]


def test_the_same_id_for_another_package_is_not_a_match() -> None:
    result = compare([Finding("django", ids("CVE-1"))], [Finding("flask", ids("CVE-1"))])

    assert len(result["craready_only"]) == len(result["other_only"]) == 1


def test_a_package_installed_in_two_versions_counts_once_per_vulnerability() -> None:
    ours = [Finding("lodash", ids("GHSA-1")), Finding("lodash", ids("GHSA-1"))]

    result = compare(ours, [Finding("lodash", ids("GHSA-1"))])

    assert len(result["both"]) == 1


def test_two_entries_of_the_other_tool_for_one_vulnerability_form_one_group() -> None:
    ours = [Finding("django", ids("GHSA-1", "CVE-1"))]
    theirs = [Finding("django", ids("PYSEC-9", "CVE-1")), Finding("django", ids("GHSA-1"))]

    result = compare(ours, theirs)

    assert result["both"] == [{"package": "django", "ids": ["CVE-1", "GHSA-1", "PYSEC-9"]}]
    assert result["other_only"] == []


def test_a_finding_without_cve_or_ghsa_matches_by_its_own_id() -> None:
    result = compare([Finding("pkg", ids("OSV-1"))], [Finding("pkg", ids("OSV-1"))])

    assert len(result["both"]) == 1


# --- Reading the tools' output ---


def test_pip_audit_findings_include_aliases_and_skip_reasons_are_kept() -> None:
    assert pip_audit_findings(PIP_AUDIT_OUTPUT) == [
        Finding("django", ids("PYSEC-2021-9", "CVE-2021-3281", "GHSA-FVGF-6H6H-3322"))
    ]
    assert pip_audit_skipped(PIP_AUDIT_OUTPUT) == ["private-package: Dependency not found on PyPI"]


def test_npm_audit_findings_take_the_ghsa_id_from_the_advisory_url() -> None:
    assert npm_audit_findings(NPM_AUDIT_OUTPUT) == [
        Finding("lodash", ids("GHSA-P6MC-M468-83GW")),
        Finding("lodash", ids("NPM-1094499")),  # no URL: matched by npm's own ID
    ]  # "express" only names body-parser, whose advisory is listed under body-parser


def test_npm_audit_without_vulnerabilities_has_no_findings() -> None:
    assert npm_audit_findings({"auditReportVersion": 2, "vulnerabilities": {}}) == []


@pytest.fixture
def node_app_report(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Any]:
    """A real JSON report of the node_app fixture project, scanned against the fakes."""
    monkeypatch.setattr(cli, "make_client", FakeInternet().client)
    monkeypatch.setattr(cli, "_pause", lambda seconds: None)
    project = ROOT / "tests" / "fixtures" / "projects" / "node_app"
    result = CliRunner().invoke(
        cli.app, ["scan", str(project), "--format", "json", "--output-dir", str(tmp_path)]
    )
    assert result.exit_code == 0
    return json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))


def test_craready_findings_are_read_from_a_real_report(node_app_report: dict[str, Any]) -> None:
    findings = craready_findings(node_app_report)

    assert len(findings) == len(node_app_report["findings"])
    kev = next(f for f in findings if "GHSA-2M8V-572M-FF2V" in f.ids)
    assert kev.package == "systeminformation"
    assert any(i.startswith("CVE-") for i in kev.ids)  # the aliases are included


def test_craready_summary_is_read_from_a_real_report(node_app_report: dict[str, Any]) -> None:
    summary = craready_summary(node_app_report)

    assert summary["verdict"] == "NOT READY"
    assert summary["complete"] is True
    assert summary["components"] == 2
    assert summary["kev"] == 1
    assert summary["severity_counts"]["HIGH"] == 12
    assert summary["kev_catalog_version"] == node_app_report["provenance"]["kev_catalog_version"]


# --- The result tables ---


def result(project: str, **changes: Any) -> dict[str, Any]:
    craready = {
        "verdict": "ACTION NEEDED",
        "complete": True,
        "components": 20,
        "severity_counts": {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 0, "UNKNOWN": 0},
        "kev": 0,
        "kev_catalog_version": "2026.12.10",
        "tool_version": "0.1.0",
    }
    comparison = {
        "both": [{"package": "a", "ids": ["CVE-1"]}] * 4,
        "craready_only": [{"package": "b", "ids": ["CVE-2"]}],
        "other_only": [],
        "skipped": [],
    }
    base = {
        "project": project,
        "scanned_at": "2026-12-10T12:00:00Z",
        "craready": {**craready, **changes.pop("craready", {})},
        "cold_seconds": [3.0, 1.0, 2.0],
        "warm_seconds": [0.5, 0.7, 0.6],
        "warm_fetched_results": [0, 0, 0],
        "runs_agree": True,
        "comparisons": {"pip-audit (pypi)": comparison},
    }
    return {**base, **changes}


def test_summary_tables_show_counts_medians_and_run_details() -> None:
    text = render_summary([result("dvpwa")], {"pip-audit": "pip-audit 2.9.0"})

    assert "- Scan date: 2026-12-10" in text
    assert "- CISA KEV catalogue: 2026.12.10" in text
    assert "- pip-audit: pip-audit 2.9.0" in text
    assert "| `dvpwa` | 20 | 1 | 2 | 3 | 0 | 0 | 0 | ACTION NEEDED |" in text
    assert "| `dvpwa` | 2.0 | 0.6 | 0 | yes |" in text
    assert "| `dvpwa` | pip-audit (pypi) | 4 | 1 | 0 | 0 |" in text


def test_summary_marks_incomplete_scans_runs_that_disagree_and_warm_requests() -> None:
    text = render_summary(
        [
            result(
                "x",
                craready={"complete": False},
                runs_agree=False,
                warm_fetched_results=[0, 3, 0],
            )
        ],
        {},
    )

    assert "ACTION NEEDED (incomplete) |" in text
    assert "| `x` | 2.0 | 0.6 | 3 | NO |" in text


def test_every_table_row_has_as_many_cells_as_its_header() -> None:
    text = render_summary([result("a"), result("b")], {})

    for table in re.findall(r"(?:^\|.*\|\n)+", text, re.MULTILINE):
        widths = {row.count("|") for row in table.splitlines()}
        assert len(widths) == 1, table


# --- The projects and the tool runs ---


def test_projects_are_pinned_to_full_commits_and_listed_in_the_evaluation_document() -> None:
    document = (ROOT / "docs" / "evaluation.md").read_text(encoding="utf-8")
    keys = [p.key for p in evaluate.PROJECTS]

    assert len(keys) == len(set(keys)) == 9
    for project in evaluate.PROJECTS:
        assert re.fullmatch(r"[0-9a-f]{40}", project.commit), project.key
        assert project.ecosystem in ("PyPI", "npm")
        assert f"`{project.key}`" in document
        assert f"{project.repo}/tree/{project.commit}" in document


def test_npm_projects_need_both_package_files() -> None:
    python, node = evaluate.PROJECTS[0], evaluate.PROJECTS[-1]
    assert python.files == ("requirements.txt",)
    assert node.files == ("package.json", "package-lock.json")


class FakeCraready:
    """Stands in for subprocess.run of `craready scan`: writes a report and a cache file
    under the home folder it was given, and remembers which home folders it saw."""

    def __init__(self, use_home: bool = True) -> None:
        self.homes: list[str] = []
        self.use_home = use_home

    def __call__(self, command: list[str], env: dict[str, str], **kwargs: Any) -> None:
        home = Path(env["USERPROFILE"])
        assert env["HOME"] == str(home)
        warm = str(home) in self.homes
        self.homes.append(str(home))
        if self.use_home:
            cache = home / ".cache" / "craready" / "cache.sqlite3"
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_bytes(b"")
        out = Path(command[command.index("--output-dir") + 1])
        out.mkdir(parents=True)
        report = {"findings": [], "provenance": {"fetched_results": 0 if warm else 5}}
        (out / "report.json").write_text(json.dumps(report), encoding="utf-8")


def test_cold_runs_each_get_a_new_cache_and_warm_runs_reuse_the_last(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake = FakeCraready()
    monkeypatch.setattr(evaluate.subprocess, "run", fake)

    timing = evaluate.time_craready("craready", tmp_path / "project", tmp_path)

    cold, warm = fake.homes[:3], fake.homes[3:]
    assert len(set(cold)) == 3
    assert warm == [cold[-1]] * 3
    assert all(Path(h).parent == tmp_path for h in fake.homes)  # never the real home
    assert len(timing["cold_seconds"]) == len(timing["warm_seconds"]) == 3
    assert timing["warm_fetched_results"] == [0, 0, 0]
    assert timing["runs_agree"] is True


def test_a_scan_that_ignores_the_temporary_home_stops_the_evaluation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(evaluate.subprocess, "run", FakeCraready(use_home=False))

    with pytest.raises(SystemExit, match="temporary home"):
        evaluate.run_craready("craready", tmp_path, tmp_path / "home", tmp_path / "out")


@pytest.mark.parametrize("exit_code", [0, 1])
def test_audit_tools_may_exit_with_0_or_1(exit_code: int) -> None:
    code = f"import sys; print('{{\"ok\": true}}'); sys.exit({exit_code})"
    assert evaluate.run_tool([sys.executable, "-c", code]) == {"ok": True}


@pytest.mark.parametrize(
    "code",
    [
        "import sys; print('{}'); sys.exit(2)",  # a real failure
        "import sys; sys.stderr.write('no output')",  # nothing to read
    ],
)
def test_audit_tool_failures_are_reported(code: str) -> None:
    with pytest.raises(RuntimeError, match="failed"):
        evaluate.run_tool([sys.executable, "-c", code])


def test_the_script_runs_offline_to_print_its_help() -> None:
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "evaluate.py"), "--help"],
        capture_output=True,
        encoding="utf-8",
    )
    assert done.returncode == 0
    assert "fetch" in done.stdout and "summary" in done.stdout
