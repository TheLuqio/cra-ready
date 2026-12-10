"""Evaluation of CRA Ready on real projects; the method is in docs/evaluation.md.

Not part of the tool. Three commands:

    fetch    download each project's dependency files at its pinned commit
    run      scan each project with craready and pip-audit or npm audit; save the results
    summary  print the tables for docs/evaluation.md from the saved results

Only `fetch` and `run` use the network. Everything is written to evaluation-runs/, which
git ignores.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from comparison import (
    compare,
    craready_findings,
    craready_summary,
    npm_audit_findings,
    pip_audit_findings,
    pip_audit_skipped,
    render_summary,
)

from craready.config import CACHE_PATH

RUNS_DIR = Path(__file__).resolve().parent.parent / "evaluation-runs"
RAW_URL = "https://raw.githubusercontent.com/{repo}/{commit}/{path}"
TIMING_RUNS = 3
PIP_AUDIT_SERVICES = ("pypi", "osv")


@dataclass(frozen=True)
class Project:
    key: str
    repo: str
    ref: str
    commit: str
    ecosystem: str  # "PyPI" or "npm", spelled as in CRA Ready's reports

    @property
    def files(self) -> tuple[str, ...]:
        if self.ecosystem == "PyPI":
            return ("requirements.txt",)
        return ("package.json", "package-lock.json")  # npm audit needs both


PROJECTS = (
    Project("pygoat", "adeyosemanputra/pygoat", "master",
            "2aa4cc14f251e4a780e94e200aed6b36a5b15c21", "PyPI"),
    Project("dvpwa", "anxolerd/dvpwa", "master",
            "4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756", "PyPI"),
    Project("healthchecks", "healthchecks/healthchecks", "master",
            "486b7b1911277690937a81568a7751dead47e1d2", "PyPI"),
    Project("netbox-2.10", "netbox-community/netbox", "v2.10.0",
            "91ea12344c73797fdd9767fd518b842c3efdb62e", "PyPI"),
    Project("netbox-main", "netbox-community/netbox", "main",
            "4e1cc5dbb988bed76a0f2eb0d6a660ad29c8112c", "PyPI"),
    Project("nodegoat", "OWASP/NodeGoat", "master",
            "c5cb68a7084e4ae7dcc60e6a98768720a81841e8", "npm"),
    Project("juice-shop", "juice-shop/juice-shop", "master",
            "9fdb1f8f09d13bf12b18219ace3d8f7c3d77222f", "npm"),
    Project("uptime-kuma-1.10", "louislam/uptime-kuma", "1.10.0",
            "124c98ce766a0d0ccc45f239fd94e3d61222cf60", "npm"),
    Project("uptime-kuma-master", "louislam/uptime-kuma", "master",
            "d8e08ffb17a8ce7bfffaf362e303fb4f60be2048", "npm"),
)  # fmt: skip


# --- Running the tools (network) ---


def run_craready(craready: str, project_dir: Path, home: Path, out_dir: Path) -> float:
    """One scan with `home` as the home folder, so it uses the cache inside it. Returns
    the wall-clock time in seconds."""
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home)}
    command = [craready, "scan", str(project_dir), "--format", "json", "--output-dir", str(out_dir)]
    start = time.perf_counter()
    subprocess.run(command, env=env, check=True, capture_output=True)
    seconds = time.perf_counter() - start
    if not (home / ".cache" / "craready" / "cache.sqlite3").exists():
        sys.exit("craready did not use the temporary home folder; stopping")
    return seconds


def time_craready(craready: str, project_dir: Path, work: Path) -> dict[str, Any]:
    """Three cold runs, each with an empty cache, then three warm runs on the cache of
    the last cold run. Keeps every report to check that the runs agree."""
    cold, warm, reports = [], [], []
    for run in range(1, TIMING_RUNS + 1):
        home = Path(tempfile.mkdtemp(prefix="home-", dir=work))
        cold.append(run_craready(craready, project_dir, home, work / f"cold-{run}"))
        reports.append(_load(work / f"cold-{run}" / "report.json"))
    for run in range(1, TIMING_RUNS + 1):
        warm.append(run_craready(craready, project_dir, home, work / f"warm-{run}"))
        reports.append(_load(work / f"warm-{run}" / "report.json"))
    finding_sets = [set(craready_findings(r)) for r in reports]
    return {
        "report": reports[0],
        "cold_seconds": cold,
        "warm_seconds": warm,
        "warm_fetched_results": [r["provenance"]["fetched_results"] for r in reports[TIMING_RUNS:]],
        "runs_agree": all(s == finding_sets[0] for s in finding_sets),
    }


def run_tool(command: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> Any:
    """Run an audit tool that prints JSON. Both tools exit with 1 when they find something."""
    done = subprocess.run(command, cwd=cwd, env=env, capture_output=True, encoding="utf-8")
    if done.returncode not in (0, 1) or not done.stdout.strip():
        raise RuntimeError(f"{command[0]} failed ({done.returncode}): {done.stderr.strip()}")
    return json.loads(done.stdout)


def run_pip_audit(pip_audit: str, project_dir: Path, service: str, work: Path) -> Any:
    return run_tool([
        pip_audit, "-r", str(project_dir / "requirements.txt"), "--no-deps", "--disable-pip",
        "--format", "json", "--progress-spinner", "off",
        "--vulnerability-service", service, "--cache-dir", str(work / f"pip-audit-cache-{service}"),
    ])  # fmt: skip


def run_npm_audit(npm: str, project_dir: Path, work: Path) -> Any:
    env = {**os.environ, "npm_config_cache": str(work / "npm-cache")}
    return run_tool([npm, "audit", "--package-lock-only", "--json"], cwd=project_dir, env=env)


def evaluate(project: Project, tools: dict[str, str]) -> dict[str, Any]:
    project_dir = RUNS_DIR / project.key / "files"
    output_dir = RUNS_DIR / project.key / "output"
    shutil.rmtree(output_dir, ignore_errors=True)
    output_dir.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix="craready-eval-") as temporary:
        work = Path(temporary)
        timing = time_craready(tools["craready"], project_dir, work)
        shutil.copytree(work / "cold-1", output_dir / "craready")
        ours = craready_findings(timing["report"])
        comparisons = {}
        if project.ecosystem == "PyPI":
            for service in PIP_AUDIT_SERVICES:
                output = run_pip_audit(tools["pip-audit"], project_dir, service, work)
                _save(output_dir / f"pip-audit-{service}.json", output)
                comparisons[f"pip-audit ({service})"] = {
                    **compare(ours, pip_audit_findings(output)),
                    "skipped": pip_audit_skipped(output),
                }
        else:
            output = run_npm_audit(tools["npm"], project_dir, work)
            _save(output_dir / "npm-audit.json", output)
            comparisons["npm audit"] = {**compare(ours, npm_audit_findings(output)), "skipped": []}
    return {
        "project": project.key,
        "scanned_at": timing["report"]["scanned_at"],
        "craready": craready_summary(timing["report"]),
        "cold_seconds": timing["cold_seconds"],
        "warm_seconds": timing["warm_seconds"],
        "warm_fetched_results": timing["warm_fetched_results"],
        "runs_agree": timing["runs_agree"],
        "comparisons": comparisons,
    }


def tool_versions(tools: dict[str, str]) -> dict[str, str]:
    def version(command: list[str]) -> str:
        return subprocess.run(command, capture_output=True, encoding="utf-8").stdout.strip()

    return {
        "python": sys.version.split()[0],
        "pip-audit": version([tools["pip-audit"], "--version"]),
        "npm": version([tools["npm"], "--version"]),
        "node": version(["node", "--version"]),
    }


# --- Commands ---


def fetch(projects: Iterable[Project]) -> None:
    with httpx.Client(headers={"User-Agent": "craready-evaluation"}, timeout=60) as client:
        for project in projects:
            for name in project.files:
                url = RAW_URL.format(repo=project.repo, commit=project.commit, path=name)
                response = client.get(url)
                response.raise_for_status()
                target = RUNS_DIR / project.key / "files" / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(response.content)
                print(f"{project.key}: {name} ({len(response.content)} bytes)")


def run(projects: Iterable[Project], tools: dict[str, str]) -> None:
    """Evaluate each project. Stops if the user's own craready cache changed."""
    before = _file_state(CACHE_PATH)
    _save(RUNS_DIR / "versions.json", tool_versions(tools))
    for project in projects:
        print(f"{project.key}: running", flush=True)
        _save(RUNS_DIR / project.key / "results.json", evaluate(project, tools))
        if _file_state(CACHE_PATH) != before:
            sys.exit(f"{CACHE_PATH} changed during the evaluation; stopping")


def summary(projects: Iterable[Project]) -> str:
    """The result tables, in Markdown, for the projects that have results."""
    results = [
        _load(path)
        for project in projects
        if (path := RUNS_DIR / project.key / "results.json").exists()
    ]
    versions = RUNS_DIR / "versions.json"
    return render_summary(results, _load(versions) if versions.exists() else {})


def _file_state(path: Path) -> tuple[int, int] | None:
    if not path.exists():
        return None
    stat = path.stat()
    return stat.st_size, stat.st_mtime_ns


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _save(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("fetch", "run", "summary"))
    parser.add_argument("--only", nargs="+", metavar="KEY", help="only these projects")
    parser.add_argument("--pip-audit", default=shutil.which("pip-audit"), help="pip-audit to use")
    args = parser.parse_args()

    projects = [p for p in PROJECTS if not args.only or p.key in args.only]
    if args.command == "fetch":
        fetch(projects)
    elif args.command == "run":
        tools = {"craready": shutil.which("craready"), "npm": shutil.which("npm"),
                 "pip-audit": args.pip_audit}  # fmt: skip
        missing = [name for name, path in tools.items() if not path]
        if missing:
            sys.exit(f"not found: {', '.join(missing)}")
        run(projects, tools)
    else:
        print(summary(projects), end="")


if __name__ == "__main__":
    main()
