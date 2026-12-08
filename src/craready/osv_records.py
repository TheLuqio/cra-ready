"""Turn OSV.dev advisory records into Vulnerability objects. Pure: no network, no files.

This module is not in the specification's architecture; see docs/decisions.md D13.
Severity rules: D14. Merging duplicate advisories: D15.
"""

from collections.abc import Iterable
from typing import Any

from cvss import CVSS3, CVSS4, CVSSError
from packaging.utils import canonicalize_name

from craready.config import (
    CVSS_CRITICAL_MIN,
    CVSS_HIGH_MIN,
    CVSS_MEDIUM_MIN,
    PREFERRED_ADVISORY_PREFIXES,
)
from craready.models import Component, Ecosystem, Severity, Vulnerability

_CVSS_CLASSES = {"CVSS_V3": CVSS3, "CVSS_V4": CVSS4}
_VERSION_RANGE_TYPES = ("ECOSYSTEM", "SEMVER")  # GIT ranges hold commit hashes, not versions

# GitHub advisories say MODERATE where CVSS says MEDIUM.
_LABELS = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


# --- One advisory ---


def vulnerability_from_osv(record: dict[str, Any], component: Component) -> Vulnerability | None:
    """Convert one OSV record about `component`. Returns None if the record has no id."""
    advisory_id = record.get("id")
    if not isinstance(advisory_id, str) or not advisory_id:
        return None

    score, vector = _highest_cvss(record)
    severity = severity_from_score(score) if score is not None else _label_severity(record)

    return Vulnerability(
        id=advisory_id,
        aliases=tuple(a for a in record.get("aliases") or [] if isinstance(a, str)),
        summary=_summary(record),
        severity=severity,
        cvss_score=score,
        fixed_versions=_fixed_versions(record, component),
        references=tuple(
            ref["url"] for ref in record.get("references") or [] if isinstance(ref.get("url"), str)
        ),
        cvss_vector=vector,
        cvss_source=advisory_id if score is not None else None,
    )


def severity_from_score(score: float) -> Severity:
    """Map a CVSS base score to a severity band (v3.1 bands, used for v4 as well)."""
    if score >= CVSS_CRITICAL_MIN:
        return Severity.CRITICAL
    if score >= CVSS_HIGH_MIN:
        return Severity.HIGH
    if score >= CVSS_MEDIUM_MIN:
        return Severity.MEDIUM
    return Severity.LOW


def _highest_cvss(record: dict[str, Any]) -> tuple[float | None, str | None]:
    """Score every CVSS v3/v4 vector in the record and return the highest (score, vector)."""
    best: tuple[float | None, str | None] = (None, None)
    for entry in record.get("severity") or []:
        cvss_class = _CVSS_CLASSES.get(entry.get("type"))
        vector = entry.get("score")
        if cvss_class is None or not isinstance(vector, str):
            continue
        try:
            score = float(cvss_class(vector).base_score)
        except CVSSError:
            continue  # a malformed vector is skipped; the next source is used instead
        if best[0] is None or score > best[0]:
            best = (score, vector)
    return best


def _label_severity(record: dict[str, Any]) -> Severity:
    label = (record.get("database_specific") or {}).get("severity")
    if not isinstance(label, str):
        return Severity.UNKNOWN
    return _LABELS.get(label.upper(), Severity.UNKNOWN)


def _summary(record: dict[str, Any]) -> str:
    """The summary, or else the first line of the details (PYSEC records have no summary)."""
    summary = record.get("summary")
    if isinstance(summary, str) and summary.strip():
        return summary.strip()
    details = record.get("details")
    if isinstance(details, str) and details.strip():
        return details.strip().splitlines()[0]
    return ""


def _fixed_versions(record: dict[str, Any], component: Component) -> tuple[str, ...]:
    """Fixed versions from version ranges of the `affected` entries for this component."""
    fixed: dict[str, None] = {}  # a dict keeps first-seen order without duplicates
    for affected in record.get("affected") or []:
        if not _is_same_package(affected.get("package") or {}, component):
            continue
        for version_range in affected.get("ranges") or []:
            if version_range.get("type") not in _VERSION_RANGE_TYPES:
                continue
            for event in version_range.get("events") or []:
                if isinstance(event.get("fixed"), str):
                    fixed[event["fixed"]] = None
    return tuple(fixed)


def _is_same_package(package: dict[str, Any], component: Component) -> bool:
    if package.get("ecosystem") != component.ecosystem:
        return False
    name = package.get("name")
    if not isinstance(name, str):
        return False
    if component.ecosystem is Ecosystem.PYPI:
        return canonicalize_name(name) == component.name
    return name == component.name


# --- Merging advisories that describe the same vulnerability ---


def merge_duplicates(vulnerabilities: Iterable[Vulnerability]) -> tuple[Vulnerability, ...]:
    """Merge advisories connected through their ids or aliases into one each.

    Call it with the advisories of one component only. Order of first appearance is kept.
    """
    groups: list[tuple[set[str], list[Vulnerability]]] = []  # (identifiers, advisories)
    for vulnerability in vulnerabilities:
        identifiers = {vulnerability.id, *vulnerability.aliases}
        connected = [group for group in groups if group[0] & identifiers]
        if not connected:
            groups.append((identifiers, [vulnerability]))
            continue
        # Join the earliest connected group, and fold any later ones into it (A-B, B-C chains).
        first_ids, first_members = connected[0]
        first_ids |= identifiers
        first_members.append(vulnerability)
        for other_ids, other_members in connected[1:]:
            first_ids |= other_ids
            first_members.extend(other_members)
            groups.remove((other_ids, other_members))
    return tuple(_merge_group(members) for _, members in groups)


def _merge_group(members: list[Vulnerability]) -> Vulnerability:
    if len(members) == 1:
        return members[0]
    ordered = sorted(members, key=_preference)
    primary = ordered[0]
    # max() returns the first of equal values, so a tie goes to the preferred advisory.
    scored = [m for m in ordered if m.cvss_score is not None]
    if scored:
        best = max(scored, key=lambda m: m.cvss_score)  # highest score wins (decision D14)
    else:
        best = max(ordered, key=lambda m: m.severity.rank)

    all_ids = {m.id for m in members} | {a for m in members for a in m.aliases}
    return Vulnerability(
        id=primary.id,
        aliases=tuple(sorted(all_ids - {primary.id})),
        summary=next((m.summary for m in ordered if m.summary), ""),
        severity=best.severity,
        cvss_score=best.cvss_score,
        fixed_versions=_union(m.fixed_versions for m in ordered),
        references=_union(m.references for m in ordered),
        cvss_vector=best.cvss_vector,
        cvss_source=best.cvss_source,
    )


def _preference(vulnerability: Vulnerability) -> tuple[int, str]:
    """Sort key: preferred prefixes first (in config order), then alphabetical id."""
    for index, prefix in enumerate(PREFERRED_ADVISORY_PREFIXES):
        if vulnerability.id.startswith(prefix):
            return index, vulnerability.id
    return len(PREFERRED_ADVISORY_PREFIXES), vulnerability.id


def _union(groups: Iterable[tuple[str, ...]]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(item for group in groups for item in group))
