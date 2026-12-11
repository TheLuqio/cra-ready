"""Checks that the recorded fixtures are complete and agree with each other."""

import json
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"
OSV = FIXTURES / "osv"


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_osv_recordings_are_complete() -> None:
    advisory_ids = set()
    for name in ("querybatch", "querybatch_kev"):
        queries = load(OSV / f"{name}_request.json")["queries"]
        results = load(OSV / f"{name}_response.json")["results"]
        assert len(results) == len(queries)
        advisory_ids |= {vuln["id"] for result in results for vuln in result.get("vulns", [])}

    details = sorted((OSV / "vulns").glob("*.json"))
    assert {path.stem for path in details} == advisory_ids
    assert all(load(path)["id"] == path.stem for path in details)


def test_kev_recording_is_complete_and_has_a_real_match() -> None:
    kev = load(FIXTURES / "kev" / "kev_trimmed.json")
    aliases = set(load(OSV / "vulns" / "GHSA-2m8v-572m-ff2v.json")["aliases"])

    assert kev["count"] == len(kev["vulnerabilities"])
    assert aliases & {v["cveID"] for v in kev["vulnerabilities"]} == {"CVE-2021-21315"}
