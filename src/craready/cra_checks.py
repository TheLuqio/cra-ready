"""CRA readiness checks C1-C5 and the verdict. Pure: no network, no files.

Titles and obligation themes use the wording of the specification, section 4. The checks
state what the tool tested, not whether a product complies. See docs/decisions.md D21,
D22 and D30.
"""

from collections.abc import Iterable, Sequence

from craready.models import (
    CheckResult,
    CheckStatus,
    Component,
    Ecosystem,
    Finding,
    KevCatalog,
    Severity,
    Verdict,
)
from craready.scoring import has_fix

_SERIOUS = (Severity.CRITICAL, Severity.HIGH)
_SERIOUS_SINGULAR = "critical or high vulnerability"
_SERIOUS_PLURAL = "critical or high vulnerabilities"
_INCOMPLETE = "Vulnerability data is incomplete, so this could not be fully checked."

# The checks whose failure makes the verdict NOT READY (specification, section 4).
_BLOCKING_CHECKS = ("C1", "C2", "C3")


def run_checks(
    components: Sequence[Component],
    findings: Sequence[Finding],
    sbom_problems: Sequence[str],
    kev: KevCatalog,
    vulnerability_data_complete: bool,
    parse_warnings: int = 0,
) -> tuple[CheckResult, ...]:
    """Evaluate C1-C5. Confirmed problems are FAIL even when other data is missing."""
    return (
        _c1_inventory(components, sbom_problems, parse_warnings),
        _c2_known_exploited(findings, kev, vulnerability_data_complete),
        _c3_critical_high(findings, vulnerability_data_complete),
        _c4_remaining(findings, vulnerability_data_complete),
        _c5_pinned(components),
    )


def verdict(checks: Iterable[CheckResult]) -> Verdict:
    """NOT READY if C1, C2 or C3 fails; ACTION NEEDED if anything else fails or is not
    checked; otherwise READY. An incomplete scan is therefore never READY."""
    checks = list(checks)
    if any(c.status is CheckStatus.FAIL and c.check_id in _BLOCKING_CHECKS for c in checks):
        return Verdict.NOT_READY
    if any(c.status is not CheckStatus.PASS for c in checks):
        return Verdict.ACTION_NEEDED
    return Verdict.READY


# --- The five checks ---


def _c1_inventory(
    components: Sequence[Component], sbom_problems: Sequence[str], parse_warnings: int
) -> CheckResult:
    skipped = (
        f" Some input was skipped ({_count(parse_warnings, 'parse warning')}); "
        f"see the parse warnings."
        if parse_warnings
        else ""
    )
    if sbom_problems:
        status = CheckStatus.FAIL
        details = (
            f"The SBOM failed CycloneDX 1.5 schema validation with "
            f"{_count(len(sbom_problems), 'problem')}. First: {sbom_problems[0]}"
        )
    else:
        status = CheckStatus.PASS
        details = (
            f"An SBOM of {_count(len(components), 'component')} was generated and passes "
            f"CycloneDX 1.5 schema validation."
        )
    return _result("C1", status, details + skipped)


def _c2_known_exploited(
    findings: Sequence[Finding], kev: KevCatalog, data_complete: bool
) -> CheckResult:
    exploited = [f for f in findings if f.in_kev]
    if exploited:
        return _result(
            "C2",
            CheckStatus.FAIL,
            f"{_count(len(exploited), 'vulnerability', 'vulnerabilities')} on the CISA KEV "
            f"list: {_list(exploited)}.",
        )
    if kev.error:
        return _result("C2", CheckStatus.NOT_CHECKED, "The CISA KEV list could not be loaded.")
    if not data_complete:
        return _result("C2", CheckStatus.NOT_CHECKED, _INCOMPLETE)
    return _result("C2", CheckStatus.PASS, "No dependency matches the CISA KEV list.")


def _c3_critical_high(findings: Sequence[Finding], data_complete: bool) -> CheckResult:
    """Also fails on any malicious package, with or without a fixed version (D30)."""
    malicious = [f for f in findings if f.vulnerability.is_malicious]
    fixable = [
        f
        for f in findings
        if f.vulnerability.severity in _SERIOUS and has_fix(f) and not f.vulnerability.is_malicious
    ]
    problems = []
    if malicious:
        problems.append(
            f"{_count(len(malicious), 'malicious package release')}, to remove or replace: "
            f"{_list(malicious)}."
        )
    if fixable:
        problems.append(
            f"{_count(len(fixable), _SERIOUS_SINGULAR, _SERIOUS_PLURAL)} with a fixed version "
            f"available: {_list(fixable)}."
        )
    if problems:
        return _result("C3", CheckStatus.FAIL, " ".join(problems))
    if not data_complete:
        return _result("C3", CheckStatus.NOT_CHECKED, _INCOMPLETE)
    return _result(
        "C3",
        CheckStatus.PASS,
        "No malicious package, and no critical or high vulnerability with a fixed version "
        "available.",
    )


def _c4_remaining(findings: Sequence[Finding], data_complete: bool) -> CheckResult:
    """Everything C3 does not cover (D21); malicious packages are C3's (D30)."""
    findings = [f for f in findings if not f.vulnerability.is_malicious]
    groups = {
        "medium": [f for f in findings if f.vulnerability.severity is Severity.MEDIUM],
        "low": [f for f in findings if f.vulnerability.severity is Severity.LOW],
        "of unknown severity": [
            f for f in findings if f.vulnerability.severity is Severity.UNKNOWN
        ],
        "critical or high with no fix available yet": [
            f for f in findings if f.vulnerability.severity in _SERIOUS and not has_fix(f)
        ],
    }
    parts = [f"{len(group)} {label}" for label, group in groups.items() if group]
    if parts:
        total = sum(len(group) for group in groups.values())
        return _result(
            "C4",
            CheckStatus.FAIL,
            f"{_count(total, 'remaining vulnerability', 'remaining vulnerabilities')}: "
            f"{', '.join(parts)}.",
        )
    if not data_complete:
        return _result("C4", CheckStatus.NOT_CHECKED, _INCOMPLETE)
    return _result("C4", CheckStatus.PASS, "No remaining vulnerabilities.")


def _c5_pinned(components: Sequence[Component]) -> CheckResult:
    python = [c for c in components if c.ecosystem is Ecosystem.PYPI]
    unpinned = [c for c in python if c.version is None]
    if not python:
        # npm components come from a lockfile, which records the exact installed version.
        details = "No Python dependencies; npm lockfiles always pin exact versions."
        if not components:
            details = "No dependencies were found."
        return _result("C5", CheckStatus.PASS, details)
    if unpinned:
        names = ", ".join(c.name for c in unpinned)
        return _result(
            "C5",
            CheckStatus.FAIL,
            f"{_count(len(unpinned), 'Python dependency', 'Python dependencies')} not pinned, "
            f"so {'the installed version' if len(unpinned) == 1 else 'the installed versions'} "
            f"cannot be verified: {names}.",
        )
    if len(python) == 1:
        return _result("C5", CheckStatus.PASS, "The only Python dependency is pinned.")
    return _result("C5", CheckStatus.PASS, f"All {len(python)} Python dependencies are pinned.")


# --- Helpers ---

# (title, obligation theme with its place in Regulation (EU) 2024/2847), worded as in the
# specification's table in section 4. C4's title differs because its scope is wider (D21).
_CHECKS = {
    "C1": (
        "Component inventory",
        "Identify and document components in an SBOM (Annex I, Part II, point (1))",
    ),
    "C2": (
        "Known exploited",
        "Reporting of actively exploited vulnerabilities (Article 14)",
    ),
    "C3": (
        "Critical / high",
        "No known exploitable vulnerabilities; remediate without delay "
        "(Annex I, Part I, point (2)(a), and Annex I, Part II, point (2))",
    ),
    "C4": ("Remaining vulnerabilities", "Remediate without delay (Annex I, Part II, point (2))"),
    "C5": ("Pinned versions", "Supports component documentation (Annex I, Part II, point (1))"),
}


def _result(check_id: str, status: CheckStatus, details: str) -> CheckResult:
    title, theme = _CHECKS[check_id]
    return CheckResult(check_id, title, theme, status, details)


def _count(number: int, singular: str, plural: str | None = None) -> str:
    word = singular if number == 1 else (plural or f"{singular}s")
    return f"{number} {word}"


def _list(findings: Sequence[Finding], limit: int = 3) -> str:
    """'GHSA-... in pkg 1.0, ...' for the first `limit` findings, then 'and N more'."""
    shown = [
        f"{f.vulnerability.id} in {f.component.name} {f.component.version}"
        for f in findings[:limit]
    ]
    rest = len(findings) - limit
    return ", ".join(shown) + (f" and {rest} more" if rest > 0 else "")
