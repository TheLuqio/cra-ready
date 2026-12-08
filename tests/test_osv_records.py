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


def recorded(advisory_id: str) -> dict[str, Any]:
    return json.loads((OSV / "vulns" / f"{advisory_id}.json").read_text(encoding="utf-8"))


def synthetic(name: str) -> Any:
    return json.loads((OSV / "synthetic" / name).read_text(encoding="utf-8"))


def convert(record: dict[str, Any], component: Component) -> Vulnerability:
    vulnerability = vulnerability_from_osv(record, component)
    assert vulnerability is not None
    return vulnerability


def recorded_batch(component: Component) -> list[Vulnerability]:
    """All advisories the recorded querybatch returned for `component`, converted."""
    pairs = [
        ("querybatch_request.json", "querybatch_response.json"),
        ("querybatch_kev_request.json", "querybatch_kev_response.json"),
    ]
    for request_file, response_file in pairs:
        queries = json.loads((OSV / request_file).read_text(encoding="utf-8"))["queries"]
        results = json.loads((OSV / response_file).read_text(encoding="utf-8"))["results"]
        for query, result in zip(queries, results, strict=True):
            if query["package"]["name"] == component.name:
                return [convert(recorded(v["id"]), component) for v in result.get("vulns", [])]
    raise AssertionError(f"{component.name} is not in the recorded batches")


# --- Severity bands ---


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


# --- Converting one recorded advisory ---


def test_cvss_v3_advisory() -> None:
    vulnerability = convert(recorded("GHSA-2m8v-572m-ff2v"), SYSTEMINFORMATION)

    assert vulnerability.id == "GHSA-2m8v-572m-ff2v"
    assert vulnerability.aliases == ("CVE-2021-21315",)
    assert vulnerability.summary == "Command Injection Vulnerability"
    assert vulnerability.cvss_score == 7.8
    assert vulnerability.severity is Severity.HIGH
    assert vulnerability.cvss_vector == "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H/E:H"
    assert vulnerability.cvss_source == "GHSA-2m8v-572m-ff2v"
    assert vulnerability.fixed_versions == ("5.3.1",)
    assert len(vulnerability.references) == 9


def test_highest_of_v3_and_v4_wins() -> None:
    # v3 scores 5.3 (MEDIUM), v4 scores 8.2 (HIGH); GitHub's own label is HIGH.
    vulnerability = convert(recorded("GHSA-qccp-gfcp-xxvc"), URLLIB3)

    assert vulnerability.cvss_score == 8.2
    assert vulnerability.severity is Severity.HIGH
    assert vulnerability.cvss_vector.startswith("CVSS:4.0/")


def test_v4_only_advisory() -> None:
    vulnerability = convert(recorded("GHSA-2xpw-w6gg-jr37"), URLLIB3)

    assert vulnerability.cvss_score == 8.9
    assert vulnerability.severity is Severity.HIGH


def test_fixed_versions_only_for_the_scanned_package() -> None:
    # The advisory also lists lodash.omit and lodash.unset, fixed in 4.18.0.
    vulnerability = convert(recorded("GHSA-xxjr-mmjv-4gpg"), LODASH)

    assert vulnerability.fixed_versions == ("4.17.23",)


def test_git_commit_hashes_are_not_fixed_versions() -> None:
    vulnerability = convert(recorded("PYSEC-2018-28"), REQUESTS)

    assert vulnerability.fixed_versions == ("2.20.0",)


def test_advisory_without_severity_is_unknown() -> None:
    vulnerability = convert(recorded("PYSEC-2018-28"), REQUESTS)

    assert vulnerability.severity is Severity.UNKNOWN
    assert vulnerability.cvss_score is None
    assert vulnerability.cvss_vector is None
    assert vulnerability.cvss_source is None


def test_missing_summary_falls_back_to_first_line_of_details() -> None:
    vulnerability = convert(recorded("PYSEC-2018-28"), REQUESTS)

    assert vulnerability.summary.startswith("The Requests package before 2.20.0")
    assert "\n" not in vulnerability.summary


# --- Converting synthetic advisories ---


def test_label_without_vector_is_used_and_moderate_means_medium() -> None:
    vulnerability = convert(synthetic("label_only.json"), DEMO)

    assert vulnerability.severity is Severity.MEDIUM
    assert vulnerability.cvss_score is None


def test_pypi_package_names_are_compared_normalised() -> None:
    # The fixture spells the package "Demo_Pkg"; the component is "demo-pkg".
    vulnerability = convert(synthetic("label_only.json"), DEMO)

    assert vulnerability.fixed_versions == ("1.1.0",)


def test_malformed_vector_falls_back_to_label() -> None:
    vulnerability = convert(synthetic("invalid_vector.json"), DEMO)

    assert vulnerability.severity is Severity.HIGH
    assert vulnerability.cvss_score is None
    assert vulnerability.fixed_versions == ()


def test_affected_entries_for_other_packages_are_ignored() -> None:
    fixed_in = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}]
    record = {
        "id": "SYNTHETIC-OTHERS",
        "affected": [
            {"package": {"ecosystem": "npm", "name": "demo-pkg"}, "ranges": fixed_in},
            {"package": {"ecosystem": "PyPI"}, "ranges": fixed_in},
        ],
    }

    assert convert(record, DEMO).fixed_versions == ()


def test_unknown_label_is_unknown() -> None:
    record = {"id": "SYNTHETIC-X", "database_specific": {"severity": "SEVERE"}}

    assert convert(record, DEMO).severity is Severity.UNKNOWN


def test_record_without_id_is_not_converted() -> None:
    assert vulnerability_from_osv({"summary": "no id"}, DEMO) is None


def test_minimal_record() -> None:
    vulnerability = convert({"id": "SYNTHETIC-MINIMAL"}, DEMO)

    assert vulnerability == Vulnerability(
        id="SYNTHETIC-MINIMAL",
        aliases=(),
        summary="",
        severity=Severity.UNKNOWN,
        cvss_score=None,
        fixed_versions=(),
        references=(),
    )


# --- Merging duplicates, on recorded data ---


def test_requests_twins_are_merged() -> None:
    merged = merge_duplicates(recorded_batch(REQUESTS))

    assert len(merged) == 5
    assert all(v.id.startswith("GHSA-") for v in merged)


def test_urllib3_twins_are_merged() -> None:
    assert len(merge_duplicates(recorded_batch(URLLIB3))) == 11


def test_advisories_without_twins_are_unchanged() -> None:
    advisories = recorded_batch(LODASH)

    assert merge_duplicates(advisories) == tuple(advisories)


def test_merged_advisory_keeps_every_identifier() -> None:
    merged = {v.id: v for v in merge_duplicates(recorded_batch(REQUESTS))}

    assert merged["GHSA-x84v-xcm2-53pg"].aliases == ("CVE-2018-18074", "PYSEC-2018-28")


def test_merged_advisory_uses_highest_score_and_names_its_source() -> None:
    # GHSA scores 5.9 (v3) and 7.4 (v4); its PYSEC twin scores 8.1 (v3).
    merged = {v.id: v for v in merge_duplicates(recorded_batch(URLLIB3))}
    cookie_leak = merged["GHSA-v845-jxx5-vc9f"]

    assert cookie_leak.cvss_score == 8.1
    assert cookie_leak.severity is Severity.HIGH
    assert cookie_leak.cvss_source == "PYSEC-2023-192"
    assert cookie_leak.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    assert cookie_leak.summary == "`Cookie` HTTP header isn't stripped on cross-origin redirects"


def test_score_of_one_twin_fills_a_twin_without_one() -> None:
    # PYSEC-2018-28 has no severity; its GHSA twin scores 7.5.
    merged = {v.id: v for v in merge_duplicates(recorded_batch(REQUESTS))}

    assert merged["GHSA-x84v-xcm2-53pg"].severity is Severity.HIGH
    assert merged["GHSA-x84v-xcm2-53pg"].cvss_source == "GHSA-x84v-xcm2-53pg"


def test_equal_scores_name_the_preferred_advisory_as_source() -> None:
    # Both twins score 5.3 with the same vector.
    merged = {v.id: v for v in merge_duplicates(recorded_batch(REQUESTS))}

    assert merged["GHSA-9hjg-9r4m-mvj7"].cvss_source == "GHSA-9hjg-9r4m-mvj7"


def test_merge_keeps_order_of_first_appearance() -> None:
    advisories = recorded_batch(REQUESTS)
    first_ids = [v.id for v in advisories if v.id.startswith("GHSA-")]

    assert [v.id for v in merge_duplicates(advisories)] == first_ids


# --- Merging duplicates, on synthetic data ---


def test_chain_of_aliases_becomes_one_vulnerability() -> None:
    # A names B, C shares an alias with B, and A and C have nothing in common directly.
    # The order A, C, B means two separate groups exist until B joins them.
    a, c, b = (convert(record, DEMO) for record in synthetic("chain.json"))

    (merged,) = merge_duplicates([a, c, b])

    assert merged.id == "SYNTHETIC-CHAIN-A"  # no GHSA id, so the alphabetically first
    assert merged.aliases == ("SYNTHETIC-CHAIN-B", "SYNTHETIC-CHAIN-C", "SYNTHETIC-SHARED-ALIAS")
    assert merged.cvss_score == 7.5
    assert merged.cvss_source == "SYNTHETIC-CHAIN-A"
    assert merged.summary == "Synthetic advisory linked to A only through B"
    assert merged.fixed_versions == ("1.2.0", "2.0.1")
    assert merged.references == (
        "https://example.org/synthetic/a",
        "https://example.org/synthetic/c",
    )


def test_without_any_score_the_highest_label_wins() -> None:
    low = convert({"id": "SYNTHETIC-1", "database_specific": {"severity": "LOW"}}, DEMO)
    high = convert(
        {
            "id": "SYNTHETIC-2",
            "aliases": ["SYNTHETIC-1"],
            "database_specific": {"severity": "HIGH"},
        },
        DEMO,
    )

    (merged,) = merge_duplicates([low, high])

    assert merged.severity is Severity.HIGH
    assert merged.cvss_source is None


def test_unrelated_advisories_are_not_merged() -> None:
    first = convert({"id": "SYNTHETIC-1", "aliases": ["CVE-1"]}, DEMO)
    second = convert({"id": "SYNTHETIC-2", "aliases": ["CVE-2"]}, DEMO)

    assert merge_duplicates([first, second]) == (first, second)


def test_merging_nothing_gives_nothing() -> None:
    assert merge_duplicates([]) == ()
