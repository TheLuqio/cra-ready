"""Render a ScanResult as a JSON or a self-contained HTML report. Pure: returns strings.

Both formats are built from the same `report_data()`, so they cannot disagree.
See docs/decisions.md D25.
"""

import json
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from jinja2 import Environment, PackageLoader, StrictUndefined

from craready.config import CACHE_MAX_AGE_SECONDS, TOOL_NAME
from craready.models import Component, Finding, FixAdvice, Provenance, ScanResult, Severity
from craready.remediation import what_to_fix_first
from craready.scoring import (
    MALICIOUS,
    count_by_severity,
    malicious_findings,
    severity_label,
    unknown_findings,
    upgrade_target,
)

# Increase when the JSON structure changes in a way that could break its readers.
REPORT_FORMAT = 1

DISCLAIMER = (
    "This report states what CRA Ready checked: the dependencies listed in the scanned "
    "files, compared with OSV.dev and the CISA Known Exploited Vulnerabilities catalogue at "
    "the time of the scan. It does not state whether the product complies with the EU Cyber "
    "Resilience Act, and it is not legal advice. The obligation themes show which area of "
    "the Act each check relates to; they are not a legal assessment. Pinning versions "
    "(check C5) is good practice that supports component documentation; it is not a CRA "
    "obligation itself."
)

# --fail-on thresholds at which UNKNOWN findings do not fail the build (decision D20).
_UNKNOWN_DOES_NOT_FAIL = (Severity.HIGH, Severity.CRITICAL)


def render_json(result: ScanResult, fail_on: Severity | None = None) -> str:
    """The report as JSON text, ending with a newline."""
    return json.dumps(report_data(result, fail_on), indent=2, ensure_ascii=False) + "\n"


def render_html(result: ScanResult, fail_on: Severity | None = None) -> str:
    """The report as one HTML page with inline CSS, no scripts and no external resources."""
    template = _environment().get_template("report.html.j2")
    return template.render(report=report_data(result, fail_on))


def report_data(result: ScanResult, fail_on: Severity | None = None) -> dict[str, Any]:
    """Everything the report shows, as plain JSON-ready values."""
    return {
        "report_format": REPORT_FORMAT,
        "tool": {"name": TOOL_NAME, "version": result.provenance.tool_version},
        "project": result.project_name,
        "scanned_at": _utc(result.scanned_at),
        "verdict": result.verdict.value,
        "complete": result.is_complete,
        "disclaimer": DISCLAIMER,
        "fail_on": fail_on.value.lower() if fail_on else None,  # as typed: --fail-on high
        "unknown_severity_warning": _unknown_warning(result.findings, fail_on),
        "notices": list(result.notices),
        "checks": [
            {
                "id": check.check_id,
                "title": check.title,
                "obligation_theme": check.obligation_theme,
                "status": check.status.value,
                "details": check.details,
            }
            for check in result.checks
        ],
        "fix_first": [_fix_advice(advice) for advice in what_to_fix_first(result.findings)],
        "severity_counts": {s.value: n for s, n in count_by_severity(result.findings).items()},
        "malicious_findings": len(malicious_findings(result.findings)),
        "findings": [_finding(f) for f in result.findings],
        "unpinned_components": [_component(c) for c in result.components if c.version is None],
        "parse_warnings": [
            {"file": w.source, "line": w.line, "message": w.message} for w in result.warnings
        ],
        "scan_errors": list(result.errors),
        "components": [_component(c) for c in result.components],
        "provenance": _provenance(result.provenance),
    }


# --- Parts of the report data ---


def _finding(finding: Finding) -> dict[str, Any]:
    vulnerability = finding.vulnerability
    return {
        "id": vulnerability.id,
        "aliases": list(vulnerability.aliases),
        "summary": vulnerability.summary,
        "severity": severity_label(finding),
        "cvss_score": vulnerability.cvss_score,
        "cvss_vector": vulnerability.cvss_vector,
        "cvss_source": vulnerability.cvss_source,
        "in_kev": finding.in_kev,
        "malicious": vulnerability.is_malicious,
        "package": _component(finding.component),
        "fixed_versions": list(vulnerability.fixed_versions),
        "upgrade_to": upgrade_target(finding),
        "references": list(vulnerability.references),
    }


def _fix_advice(advice: FixAdvice) -> dict[str, Any]:
    return {
        "package": _component(advice.component),
        "upgrade_to": advice.upgrade_to,
        "fixed": advice.fixed,
        "findings": advice.findings,
        "kev_fixed": advice.kev_fixed,
        "kev_findings": advice.kev_findings,
        "malicious_findings": advice.malicious_findings,
        "highest_severity": MALICIOUS
        if advice.malicious_findings
        else advice.highest_severity.value,
        "crosses_major": advice.crosses_major,
        "summary": fix_summary(advice),
    }


def fix_summary(advice: FixAdvice) -> str:
    """One line of the "What to fix first" section."""
    line = _upgrade_summary(advice)
    if advice.malicious_findings:
        line += " This release is reported as a malicious package: remove or replace it."
    return line


def _upgrade_summary(advice: FixAdvice) -> str:
    package = f"{advice.component.name} {advice.component.version}"
    if advice.upgrade_to is None:
        found = _plural(advice.findings, "finding", "findings")
        return f"{package}: no fixed version is known yet for its {found}; monitor or mitigate."

    if advice.fixed == advice.findings:
        scope = "its only finding" if advice.findings == 1 else f"all {advice.findings} findings"
    else:
        scope = f"{advice.fixed} of {advice.findings} findings"
    line = f"{package}: upgrade to {advice.upgrade_to}. Fixes {scope}"

    if advice.kev_fixed:
        line += (
            f", including {_plural(advice.kev_fixed, 'finding', 'findings')} on the CISA KEV list"
        )
    line += "."
    kev_left = advice.kev_findings - advice.kev_fixed
    if kev_left:
        left = _plural(kev_left, "finding", "findings")
        line += f" It does not fix {left} on the CISA KEV list."
    if advice.crosses_major:
        installed = (advice.component.version or "").split(".")[0]
        target = advice.upgrade_to.split(".")[0]
        line += f" Major version change ({installed}.x to {target}.x): check for breaking changes."
    return line


def _component(component: Component) -> dict[str, Any]:
    return {
        "name": component.name,
        "version": component.version,
        "ecosystem": component.ecosystem.value,
        "purl": component.purl,
        "direct": component.is_direct,
    }


def _unknown_warning(
    findings: tuple[Finding, ...], fail_on: Severity | None
) -> dict[str, Any] | None:
    """At --fail-on high or critical, UNKNOWN findings do not fail the build, so the report
    must point them out (decision D20)."""
    unknown = unknown_findings(findings)
    if fail_on not in _UNKNOWN_DOES_NOT_FAIL or not unknown:
        return None
    count = _plural(len(unknown), "finding has", "findings have")
    return {
        "message": (
            f"{count} no severity rating. With --fail-on {fail_on.value.lower()} they do not "
            f"fail the build, so review them by hand."
        ),
        "findings": [
            f"{f.vulnerability.id} in {f.component.name} {f.component.version}" for f in unknown
        ],
    }


def _provenance(provenance: Provenance) -> dict[str, Any]:
    return {
        "tool_version": provenance.tool_version,
        "input_files": list(provenance.input_files),
        "vulnerability_source": provenance.vulnerability_source,
        "kev_catalog_version": provenance.kev_catalog_version,
        "cached_results": provenance.cached_results,
        "fetched_results": provenance.fetched_results,
        "cache_summary": cache_summary(provenance),
    }


def cache_summary(provenance: Provenance) -> str:
    """One sentence on whether the results came from the local cache or the network."""
    cached, fetched = provenance.cached_results, provenance.fetched_results
    if cached == 0 and fetched == 0:
        return "No lookup results were available, from the cache or from the network."
    hours = round(CACHE_MAX_AGE_SECONDS / 3600)
    return (
        f"Lookup results: {fetched} fetched during this scan, {cached} reused from the "
        f"local cache, which keeps results for up to {hours} hours."
    )


# --- Helpers ---


def _utc(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _plural(number: int, singular: str, plural: str) -> str:
    return f"{number} {singular if number == 1 else plural}"


# Labels of the most useful reference kinds, best first; other links are labelled by site.
_LABEL_ORDER = ("GitHub advisory", "NVD", "Project advisory", "Release notes", "Commit")
HTML_LINKS_PER_FINDING = 2


def reference_links(urls: list[str]) -> dict[str, Any]:
    """The HTML report's links for one finding: at most two web links, the most useful
    kinds first, each with a short label, plus how many more the JSON report has."""
    links = [{"label": _link_label(url), "url": url} for url in dict.fromkeys(web_links(urls))]
    links.sort(key=lambda link: _label_rank(link["label"]))  # stable: keeps OSV's order
    shown = links[:HTML_LINKS_PER_FINDING]
    return {"shown": shown, "more": len(links) - len(shown)}


def _link_label(url: str) -> str:
    parts = urlsplit(url)
    host, path = parts.netloc.lower(), parts.path
    if host == "nvd.nist.gov":
        return "NVD"
    if host == "github.com":
        if path.startswith("/advisories/"):
            return "GitHub advisory"
        if "/security/advisories/" in path:
            return "Project advisory"
        if "/releases/" in path:
            return "Release notes"
        if "/commit/" in path:
            return "Commit"
    return host.removeprefix("www.")


def _label_rank(label: str) -> int:
    return _LABEL_ORDER.index(label) if label in _LABEL_ORDER else len(_LABEL_ORDER)


def web_links(urls: list[str]) -> list[str]:
    """Only plain http(s) URLs may become links. Escaping alone does not stop a
    `javascript:` link, so every other scheme, and anything with spaces, is left out."""
    return [url for url in urls if _is_web_link(url)]


def _is_web_link(url: str) -> bool:
    if any(char.isspace() or not char.isprintable() for char in url):
        return False
    parts = urlsplit(url)
    return parts.scheme in ("http", "https") and bool(parts.netloc)


def _environment() -> Environment:
    environment = Environment(
        loader=PackageLoader("craready.report", "templates"),
        autoescape=True,  # advisory text comes from outside; never trust it as HTML
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    environment.filters["reference_links"] = reference_links
    environment.filters["css_class"] = lambda value: str(value).lower().replace(" ", "-")
    return environment
