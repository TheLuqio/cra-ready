"""The pure part of the evaluation: reading each tool's output, matching findings across
tools, and the result tables. No network and no file access; see scripts/evaluate.py."""

import re
import statistics
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


# --- Findings and the comparison ---


@dataclass(frozen=True)
class Finding:
    package: str  # normalised, so both tools spell it the same way
    ids: frozenset[str]  # the advisory ID and its aliases, upper case


def normalise_name(name: str, ecosystem: str) -> str:
    """Python package names ignore case and treat -, _ and . alike (PEP 503)."""
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name


def make_finding(name: str, ecosystem: str, ids: Iterable[str]) -> Finding:
    return Finding(normalise_name(name, ecosystem), frozenset(i.upper() for i in ids if i))


def match_keys(finding: Finding) -> frozenset[str]:
    """The IDs used for matching: CVE and GHSA IDs, or all IDs if it has neither."""
    keys = frozenset(i for i in finding.ids if i.startswith(("CVE-", "GHSA-")))
    return keys or finding.ids


def compare(ours: list[Finding], theirs: list[Finding]) -> dict[str, list[dict[str, Any]]]:
    """Group findings for the same package that share a matching ID (directly or through
    another finding), then sort the groups by which tool found them."""
    findings = [("craready", f) for f in ours] + [("other", f) for f in theirs]
    parent: dict[Any, Any] = {}

    def root(node: Any) -> Any:
        while parent.setdefault(node, node) != node:
            node = parent[node]
        return node

    for index, (_, finding) in enumerate(findings):
        root(index)
        for key in match_keys(finding):
            parent[root(index)] = root((finding.package, key))

    groups: dict[Any, list[tuple[str, Finding]]] = {}
    for index, member in enumerate(findings):
        groups.setdefault(root(index), []).append(member)

    result: dict[str, list[dict[str, Any]]] = {"both": [], "craready_only": [], "other_only": []}
    for members in groups.values():
        tools = {tool for tool, _ in members}
        if tools == {"craready", "other"}:
            label = "both"
        else:
            label = "craready_only" if "craready" in tools else "other_only"
        ids = sorted(set().union(*(f.ids for _, f in members)))
        result[label].append({"package": members[0][1].package, "ids": ids})
    for groups_of_label in result.values():
        groups_of_label.sort(key=lambda g: (g["package"], g["ids"]))
    return result


# --- Reading each tool's output ---


def craready_findings(report: dict[str, Any]) -> list[Finding]:
    return [
        make_finding(f["package"]["name"], f["package"]["ecosystem"], [f["id"], *f["aliases"]])
        for f in report["findings"]
    ]


def pip_audit_findings(output: dict[str, Any]) -> list[Finding]:
    return [
        make_finding(dependency["name"], "PyPI", [vuln["id"], *vuln.get("aliases", [])])
        for dependency in output["dependencies"]
        for vuln in dependency.get("vulns", [])
    ]


def pip_audit_skipped(output: dict[str, Any]) -> list[str]:
    """Packages pip-audit could not audit, with its reason."""
    return [
        f"{d['name']}: {d['skip_reason']}" for d in output["dependencies"] if "skip_reason" in d
    ]


def npm_audit_findings(output: dict[str, Any]) -> list[Finding]:
    """One finding per advisory object. A plain string in `via` only names another
    package whose advisory affects this one; that advisory is listed under that package."""
    findings = []
    for entry in output.get("vulnerabilities", {}).values():
        for via in entry.get("via", []):
            if isinstance(via, dict):
                ghsa = re.search(r"GHSA(-[0-9a-z]{4}){3}", via.get("url", ""), re.IGNORECASE)
                advisory_id = ghsa.group(0) if ghsa else f"NPM-{via.get('source')}"
                findings.append(make_finding(via["name"], "npm", [advisory_id]))
    return findings


def craready_summary(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "verdict": report["verdict"],
        "complete": report["complete"],
        "components": len(report["components"]),
        "severity_counts": report["severity_counts"],
        "kev": sum(1 for f in report["findings"] if f["in_kev"]),
        "kev_catalog_version": report["provenance"]["kev_catalog_version"],
        "tool_version": report["tool"]["version"],
    }


# --- The result tables ---


def render_summary(results: list[dict[str, Any]], versions: dict[str, str]) -> str:
    """The result tables for docs/evaluation.md, in Markdown."""
    lines = ["### Run details", ""]
    lines.append(f"- Scan date: {_joined(r['scanned_at'][:10] for r in results)}")
    lines.append(f"- CRA Ready: {_joined(r['craready']['tool_version'] for r in results)}")
    lines += [f"- {tool}: {version}" for tool, version in versions.items()]
    kev = _joined(r["craready"]["kev_catalog_version"] or "none" for r in results)
    lines += [f"- CISA KEV catalogue: {kev}", ""]

    lines += ["### Findings and verdicts", ""]
    lines += _header(["Project", "Components", *(s.title() for s in SEVERITIES), "KEV", "Verdict"])
    for r in results:
        c = r["craready"]
        counts = [str(c["severity_counts"].get(s, 0)) for s in SEVERITIES]
        verdict = c["verdict"] if c["complete"] else f"{c['verdict']} (incomplete)"
        cells = [f"`{r['project']}`", str(c["components"]), *counts, str(c["kev"]), verdict]
        lines.append(_row(cells))

    lines += ["", "### Scan times (median of three runs, seconds)", ""]
    lines += _header(["Project", "Cold cache", "Warm cache", "Requests on warm runs", "Runs agree"])
    for r in results:
        lines.append(_row([
            f"`{r['project']}`",
            f"{statistics.median(r['cold_seconds']):.1f}",
            f"{statistics.median(r['warm_seconds']):.1f}",
            str(max(r["warm_fetched_results"])),
            "yes" if r["runs_agree"] else "NO",
        ]))  # fmt: skip

    lines += ["", "### Comparison per (package, vulnerability)", ""]
    lines += _header(
        ["Project", "Compared with", "Both", "Only CRA Ready", "Only the other tool", "Skipped"]
    )
    for r in results:
        for tool, c in r["comparisons"].items():
            counts = [str(len(c[k])) for k in ("both", "craready_only", "other_only", "skipped")]
            lines.append(_row([f"`{r['project']}`", tool, *counts]))
    return "\n".join(lines) + "\n"


def _joined(values: Iterable[str]) -> str:
    return ", ".join(sorted(set(values)))


def _row(cells: list[str]) -> str:
    return "| " + " | ".join(cells) + " |"


def _header(cells: list[str]) -> list[str]:
    return [_row(cells), "|" + "---|" * len(cells)]
