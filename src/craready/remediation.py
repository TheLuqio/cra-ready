"""Work out what to fix first: per package, the one upgrade that fixes the most findings.

Pure: no network, no files. See docs/decisions.md D26.
"""

from collections.abc import Iterable

from packaging.version import Version

from craready.models import Finding, FixAdvice
from craready.scoring import parse_version


def what_to_fix_first(findings: Iterable[Finding]) -> tuple[FixAdvice, ...]:
    """One FixAdvice per package with findings: packages with a malicious release first,
    then those with KEV findings, then by their most severe finding, then by number of
    findings, then by name."""
    by_package: dict[str, list[Finding]] = {}
    for finding in findings:
        by_package.setdefault(finding.component.purl, []).append(finding)
    advice = [_advise(group) for group in by_package.values()]
    return tuple(sorted(advice, key=_priority))


def fixes(target: Version, finding: Finding) -> bool:
    """True if upgrading to `target` fixes `finding`, judged from its fixed versions.

    Advisories can name one fix per release line, e.g. 1.26.18 and 2.0.7. If one of them
    is on the target's own line (same major.minor), the target must be at least that fix:
    2.0.6 is not fixed although it is above 1.26.18. Otherwise the target must be at least
    one fix that is newer than the installed version.
    """
    installed = parse_version(finding.component.version)
    fixed = _versions(finding.vulnerability.fixed_versions)
    same_line = [v for v in fixed if v.release[:2] == target.release[:2]]
    if same_line:
        return target >= min(same_line)
    return any(v <= target and (installed is None or v > installed) for v in fixed)


def _advise(group: list[Finding]) -> FixAdvice:
    component = group[0].component
    installed = parse_version(component.version)
    # Each candidate keeps the advisory's spelling: npm "1.0.0-beta.1", not "1.0.0b1".
    spelling = {
        parsed: text
        for finding in group
        for text in finding.vulnerability.fixed_versions
        if (parsed := parse_version(text)) is not None and (installed is None or parsed > installed)
    }
    target: Version | None = None
    fixed: list[Finding] = []
    for candidate in sorted(spelling):  # lowest first, so a tie keeps the smaller upgrade
        fixed_here = [f for f in group if fixes(candidate, f)]
        if len(fixed_here) > len(fixed):
            target, fixed = candidate, fixed_here

    return FixAdvice(
        component=component,
        upgrade_to=spelling[target] if target else None,
        fixed=len(fixed),
        findings=len(group),
        kev_fixed=sum(f.in_kev for f in fixed),
        kev_findings=sum(f.in_kev for f in group),
        malicious_findings=sum(f.vulnerability.is_malicious for f in group),
        highest_severity=max((f.vulnerability.severity for f in group), key=lambda s: s.rank),
        crosses_major=bool(target and installed and target.major > installed.major),
    )


def _versions(texts: Iterable[str]) -> list[Version]:
    """The comparable versions among `texts`; others cannot be ordered, so they are skipped."""
    return [v for v in (parse_version(t) for t in texts) if v is not None]


def _priority(advice: FixAdvice) -> tuple[bool, bool, int, int, str, str]:
    return (
        advice.malicious_findings == 0,
        advice.kev_findings == 0,
        -advice.highest_severity.rank,
        -advice.findings,
        advice.component.name,
        advice.component.version or "",
    )
