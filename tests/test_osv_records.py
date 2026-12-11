import json
from pathlib import Path
from typing import Any

import pytest

from craready.models import Component, Ecosystem, Severity, Vulnerability
from craready.osv_records import merge_duplicates, severity_from_score, vulnerability_from_osv

OSV = Path(__file__).parent / "fixtures" / "osv"

REQUESTS = Component("requests", "2.19.0", Ecosystem.PYPI, is_direct=True)
URLLIB3 = Component("urllib3", "1.26.4", Ecosystem.PYPI, is_direct=True)
LODASH = Component("lodash", "4.17.15", Ecosystem.NPM, is_direct=True)
SYSTEMINFORMATION = Component("systeminformation", "5.3.0", Ecosystem.NPM, is_direct=True)
DEMO = Component("demo-pkg", "1.0.0", Ecosystem.PYPI, is_direct=True)


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def convert(record: dict[str, Any], component: Component = DEMO) -> Vulnerability:
    vulnerability = vulnerability_from_osv(record, component)
    assert vulnerability is not None
    return vulnerability


def recorded(advisory_id: str, component: Component) -> Vulnerability:
    return convert(load(OSV / "vulns" / f"{advisory_id}.json"), component)


def recorded_batch(component: Component) -> list[Vulnerability]:
    """All advisories the recorded querybatch returned for `component`, converted."""
    for name in ("querybatch", "querybatch_kev"):
        queries = load(OSV / f"{name}_request.json")["queries"]
        results = load(OSV / f"{name}_response.json")["results"]
        for query, result in zip(queries, results, strict=True):
            if query["package"]["name"] == component.name:
                return [recorded(v["id"], component) for v in result.get("vulns", [])]
    raise AssertionError(f"{component.name} is not in the recorded batches")


def merged_by_id(component: Component) -> dict[str, Vulnerability]:
    return {v.id: v for v in merge_duplicates(recorded_batch(component))}


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (10.0, Severity.CRITICAL),
        (9.0, Severity.CRITICAL),
        (8.9, Severity.HIGH),
        (7.0, Severity.HIGH),
        (6.9, Severity.MEDIUM),
        (4.0, Severity.MEDIUM),
        (3.9, Severity.LOW),
        (0.0, Severity.LOW),
    ],
)
def test_severity_bands(score: float, expected: Severity) -> None:
    assert severity_from_score(score) is expected


# --- Converting one advisory ---


def test_cvss_v3_advisory() -> None:
    vulnerability = recorded("GHSA-2m8v-572m-ff2v", SYSTEMINFORMATION)

    assert vulnerability == Vulnerability(
        id="GHSA-2m8v-572m-ff2v",
        aliases=("CVE-2021-21315",),
        summary="Command Injection Vulnerability",
        severity=Severity.HIGH,
        cvss_score=7.8,
        fixed_versions=("5.3.1",),
        references=vulnerability.references,
        cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H/E:H",
        cvss_source="GHSA-2m8v-572m-ff2v",
    )
    assert len(vulnerability.references) == 9


@pytest.mark.parametrize(
    ("advisory", "component", "score", "severity"),
    [
        ("GHSA-qccp-gfcp-xxvc", URLLIB3, 8.2, Severity.HIGH),  # v3 5.3, v4 8.2: highest wins
        ("GHSA-2xpw-w6gg-jr37", URLLIB3, 8.9, Severity.HIGH),  # v4 only
        ("PYSEC-2018-28", REQUESTS, None, Severity.UNKNOWN),  # no severity at all
    ],
)
def test_recorded_scores(
    advisory: str, component: Component, score: float | None, severity: Severity
) -> None:
    vulnerability = recorded(advisory, component)

    assert (vulnerability.cvss_score, vulnerability.severity) == (score, severity)


@pytest.mark.parametrize(
    ("advisory", "component", "fixed"),
    [
        # Also lists lodash.omit and lodash.unset, fixed in 4.18.0: not this package.
        ("GHSA-xxjr-mmjv-4gpg", LODASH, ("4.17.23",)),
        ("PYSEC-2018-28", REQUESTS, ("2.20.0",)),  # git commit hashes are not versions
    ],
)
def test_recorded_fixed_versions(advisory: str, component: Component, fixed: tuple) -> None:
    assert recorded(advisory, component).fixed_versions == fixed


def test_missing_score_and_summary() -> None:
    vulnerability = recorded("PYSEC-2018-28", REQUESTS)

    assert (vulnerability.cvss_vector, vulnerability.cvss_source) == (None, None)
    assert vulnerability.summary.startswith("The Requests package before 2.20.0")
    assert "\n" not in vulnerability.summary  # first line of the details


def test_synthetic_advisories() -> None:
    # "Moderate" means MEDIUM; the fixture spells the package "Demo_Pkg" (PyPI names are
    # compared normalised).
    label_only = convert(load(OSV / "synthetic" / "label_only.json"))
    assert (label_only.severity, label_only.cvss_score) == (Severity.MEDIUM, None)
    assert label_only.fixed_versions == ("1.1.0",)

    invalid_vector = convert(load(OSV / "synthetic" / "invalid_vector.json"))
    assert (invalid_vector.severity, invalid_vector.cvss_score) == (Severity.HIGH, None)
    assert invalid_vector.fixed_versions == ()

    fixed_in = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}]
    other_packages = {
        "id": "SYNTHETIC-OTHERS",
        "affected": [
            {"package": {"ecosystem": "npm", "name": "demo-pkg"}, "ranges": fixed_in},
            {"package": {"ecosystem": "PyPI"}, "ranges": fixed_in},
        ],
    }
    assert convert(other_packages).fixed_versions == ()

    unknown_label = {"id": "SYNTHETIC-X", "database_specific": {"severity": "SEVERE"}}
    assert convert(unknown_label).severity is Severity.UNKNOWN


def test_minimal_records() -> None:
    assert vulnerability_from_osv({"summary": "no id"}, DEMO) is None
    assert convert({"id": "SYNTHETIC-MINIMAL"}) == Vulnerability(
        id="SYNTHETIC-MINIMAL",
        aliases=(),
        summary="",
        severity=Severity.UNKNOWN,
        cvss_score=None,
        fixed_versions=(),
        references=(),
    )


# --- Merging duplicates, on recorded data ---


def test_recorded_twins_are_merged_in_order() -> None:
    requests = recorded_batch(REQUESTS)
    merged = merge_duplicates(requests)

    assert [v.id for v in merged] == [v.id for v in requests if v.id.startswith("GHSA-")]
    assert len(merged) == 5
    assert len(merge_duplicates(recorded_batch(URLLIB3))) == 11
    lodash = recorded_batch(LODASH)  # no twins: unchanged
    assert merge_duplicates(lodash) == tuple(lodash)


def test_merged_advisory_keeps_ids_and_the_best_score() -> None:
    requests, urllib3 = merged_by_id(REQUESTS), merged_by_id(URLLIB3)

    # PYSEC-2018-28 has no severity; its GHSA twin scores 7.5.
    assert requests["GHSA-x84v-xcm2-53pg"].aliases == ("CVE-2018-18074", "PYSEC-2018-28")
    assert requests["GHSA-x84v-xcm2-53pg"].severity is Severity.HIGH
    assert requests["GHSA-x84v-xcm2-53pg"].cvss_source == "GHSA-x84v-xcm2-53pg"
    # Both twins score 5.3 with the same vector: the preferred advisory is the source.
    assert requests["GHSA-9hjg-9r4m-mvj7"].cvss_source == "GHSA-9hjg-9r4m-mvj7"
    # GHSA scores 5.9 (v3) and 7.4 (v4); its PYSEC twin scores 8.1 (v3).
    cookie_leak = urllib3["GHSA-v845-jxx5-vc9f"]
    assert (cookie_leak.cvss_score, cookie_leak.severity) == (8.1, Severity.HIGH)
    assert cookie_leak.cvss_source == "PYSEC-2023-192"
    assert cookie_leak.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    assert cookie_leak.summary == "`Cookie` HTTP header isn't stripped on cross-origin redirects"


# --- Merging duplicates, on synthetic data ---


def test_chain_of_aliases_becomes_one_vulnerability() -> None:
    # A names B, C shares an alias with B, and A and C have nothing in common directly.
    # The order A, C, B means two separate groups exist until B joins them.
    a, c, b = (convert(record) for record in load(OSV / "synthetic" / "chain.json"))

    (merged,) = merge_duplicates([a, c, b])

    assert merged.id == "SYNTHETIC-CHAIN-A"  # no GHSA id, so the alphabetically first
    assert merged.aliases == ("SYNTHETIC-CHAIN-B", "SYNTHETIC-CHAIN-C", "SYNTHETIC-SHARED-ALIAS")
    assert (merged.cvss_score, merged.cvss_source) == (7.5, "SYNTHETIC-CHAIN-A")
    assert merged.summary == "Synthetic advisory linked to A only through B"
    assert merged.fixed_versions == ("1.2.0", "2.0.1")
    assert merged.references == (
        "https://example.org/synthetic/a",
        "https://example.org/synthetic/c",
    )


def test_labels_and_unrelated_advisories() -> None:
    low = convert({"id": "SYNTHETIC-1", "database_specific": {"severity": "LOW"}})
    high = convert(
        {"id": "SYNTHETIC-2", "aliases": ["SYNTHETIC-1"], "database_specific": {"severity": "HIGH"}}
    )
    (merged,) = merge_duplicates([low, high])  # without any score, the highest label wins
    assert (merged.severity, merged.cvss_source) == (Severity.HIGH, None)

    first = convert({"id": "SYNTHETIC-1", "aliases": ["CVE-1"]})
    second = convert({"id": "SYNTHETIC-2", "aliases": ["CVE-2"]})
    assert merge_duplicates([first, second]) == (first, second)
    assert merge_duplicates([]) == ()
