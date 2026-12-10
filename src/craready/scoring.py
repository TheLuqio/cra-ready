"""Mark, rank, count and gate findings. Pure: no network, no files. See D19, D20, D30.

Severity itself is computed earlier, in osv_records.py (D13, D14).
"""

from collections.abc import Iterable
from dataclasses import replace

from packaging.version import InvalidVersion, Version

from craready.models import Finding, KevCatalog, Severity

MALICIOUS = "MALICIOUS"


def score_findings(findings: Iterable[Finding], catalog: KevCatalog) -> tuple[Finding, ...]:
    """Mark KEV findings and sort them, most urgent first."""
    return rank_findings(mark_kev(findings, catalog))


def mark_kev(findings: Iterable[Finding], catalog: KevCatalog) -> tuple[Finding, ...]:
    """Set `in_kev` on findings whose id or any alias is on the KEV list."""
    return tuple(replace(f, in_kev=_is_in_kev(f, catalog)) for f in findings)


def _is_in_kev(finding: Finding, catalog: KevCatalog) -> bool:
    vulnerability = finding.vulnerability
    identifiers = {i.strip().upper() for i in (vulnerability.id, *vulnerability.aliases)}
    return not identifiers.isdisjoint(catalog.cve_ids)


def upgrade_target(finding: Finding) -> str | None:
    """The lowest fixed version newer than the installed one, or None if there is none.

    A fixed version lower than the installed one belongs to an older release line and is
    not a fix for this installation. If a version cannot be compared, it is assumed to be
    a possible fix: for check C3 it is safer to say "fix available" than to hide one.
    """
    installed = finding.component.version
    candidates = [v for v in finding.vulnerability.fixed_versions if _is_newer(v, installed)]
    if not candidates:
        return None
    return min(candidates, key=_sort_key)


def has_fix(finding: Finding) -> bool:
    return upgrade_target(finding) is not None


def _is_newer(candidate: str, installed: str | None) -> bool:
    parsed_candidate, parsed_installed = parse_version(candidate), parse_version(installed)
    if parsed_candidate is None or parsed_installed is None:
        return True
    return parsed_candidate > parsed_installed


def _sort_key(version: str) -> tuple[int, Version | None, str]:
    """Sort comparable versions first, in version order, then the others by text."""
    parsed = parse_version(version)
    return (0, parsed, "") if parsed is not None else (1, None, version)


def parse_version(version: str | None) -> Version | None:
    """The version as a `packaging` Version, or None if it is missing or not comparable."""
    if version is None:
        return None
    try:
        return Version(version)
    except InvalidVersion:
        return None


def rank_findings(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    """Sort: malicious packages first, then KEV, then severity, then CVSS score, then
    package name, version and id."""
    return tuple(sorted(findings, key=_urgency))


def _urgency(finding: Finding) -> tuple[bool, bool, int, float, str, str, str]:
    vulnerability = finding.vulnerability
    score = vulnerability.cvss_score if vulnerability.cvss_score is not None else -1.0
    return (
        not vulnerability.is_malicious,
        not finding.in_kev,
        -vulnerability.severity.rank,
        -score,
        finding.component.name,
        finding.component.version or "",
        vulnerability.id,
    )


def count_by_severity(findings: Iterable[Finding]) -> dict[Severity, int]:
    """Number of findings per severity; every severity is present, most severe first.
    Malicious packages are not counted here: they are counted on their own (D30)."""
    counts = dict.fromkeys(sorted(Severity, key=lambda s: -s.rank), 0)
    for finding in findings:
        if not finding.vulnerability.is_malicious:
            counts[finding.vulnerability.severity] += 1
    return counts


def malicious_findings(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    """Findings that report a malicious package release (decision D30)."""
    return tuple(f for f in findings if f.vulnerability.is_malicious)


def severity_label(finding: Finding) -> str:
    """The severity shown in reports: MALICIOUS for a malicious package, never UNKNOWN."""
    if finding.vulnerability.is_malicious:
        return MALICIOUS
    return finding.vulnerability.severity.value


def meets_threshold(severity: Severity, threshold: Severity) -> bool:
    """True if `severity` is at least `threshold`. UNKNOWN never meets a threshold."""
    return severity is not Severity.UNKNOWN and severity.rank >= threshold.rank


def failing_findings(findings: Iterable[Finding], threshold: Severity) -> tuple[Finding, ...]:
    """Findings that fail the build for `--fail-on threshold` (decision D20).

    A malicious package (D30) and a KEV finding always fail. A rated finding fails if it
    meets the threshold. An UNKNOWN finding fails only when the threshold is MEDIUM or lower.
    """
    unknown_fails = threshold.rank <= Severity.MEDIUM.rank
    return tuple(
        f
        for f in findings
        if f.vulnerability.is_malicious
        or f.in_kev
        or meets_threshold(f.vulnerability.severity, threshold)
        or (unknown_fails and f.vulnerability.severity is Severity.UNKNOWN)
    )


def unknown_findings(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    """Findings without any severity information, for the report's warning (decision D20).
    A malicious package is never among them: it always fails (D30)."""
    return tuple(
        f
        for f in findings
        if f.vulnerability.severity is Severity.UNKNOWN and not f.vulnerability.is_malicious
    )
