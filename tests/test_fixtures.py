"""Checks that the recorded fixtures are complete and agree with each other."""

import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
OSV = FIXTURES / "osv"
QUERY_PAIRS = [
    ("querybatch_request.json", "querybatch_response.json"),
    ("querybatch_kev_request.json", "querybatch_kev_response.json"),
]


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def advisory_ids() -> set[str]:
    return {
        vuln["id"]
        for _, response in QUERY_PAIRS
        for result in load(OSV / response)["results"]
        for vuln in result.get("vulns", [])
    }


@pytest.mark.parametrize(("request_file", "response_file"), QUERY_PAIRS)
def test_each_query_has_one_result(request_file: str, response_file: str) -> None:
    queries = load(OSV / request_file)["queries"]
    results = load(OSV / response_file)["results"]

    assert len(results) == len(queries)


def test_every_advisory_in_a_response_has_a_detail_file() -> None:
    files = {path.stem for path in (OSV / "vulns").glob("*.json")}

    assert files == advisory_ids()


def test_detail_files_match_their_names() -> None:
    for path in (OSV / "vulns").glob("*.json"):
        assert load(path)["id"] == path.stem


def test_kev_fixture_count_matches_its_entries() -> None:
    kev = load(FIXTURES / "kev" / "kev_trimmed.json")

    assert kev["count"] == len(kev["vulnerabilities"])


def test_recorded_data_contains_a_real_kev_match() -> None:
    kev_ids = {v["cveID"] for v in load(FIXTURES / "kev" / "kev_trimmed.json")["vulnerabilities"]}
    aliases = set(load(OSV / "vulns" / "GHSA-2m8v-572m-ff2v.json")["aliases"])

    assert aliases & kev_ids == {"CVE-2021-21315"}
