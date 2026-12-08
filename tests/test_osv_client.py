import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from craready import osv_client
from craready.cache import ResponseCache
from craready.models import Component, Ecosystem, OsvLookup, Severity
from craready.osv_client import find_vulnerabilities

OSV = Path(__file__).parent / "fixtures" / "osv"

REQUESTS = Component("requests", "2.19.0", Ecosystem.PYPI, is_direct=True)
URLLIB3 = Component("urllib3", "1.26.4", Ecosystem.PYPI, is_direct=False)
LODASH = Component("lodash", "4.17.15", Ecosystem.NPM, is_direct=True)
PACKAGING = Component("packaging", "24.1", Ecosystem.PYPI, is_direct=True)
SYSTEMINFORMATION = Component("systeminformation", "5.3.0", Ecosystem.NPM, is_direct=True)
RECORDED = [REQUESTS, URLLIB3, LODASH, PACKAGING, SYSTEMINFORMATION]


class FakeOsv:
    """Answers OSV API requests from the recorded fixtures and counts every request.

    Tests can queue failures per URL path; queued items are used before normal answers.
    """

    def __init__(self) -> None:
        self.results: dict[tuple[str, str, str], dict[str, Any]] = {}
        for name in ("querybatch", "querybatch_kev"):
            queries = load(OSV / f"{name}_request.json")["queries"]
            results = load(OSV / f"{name}_response.json")["results"]
            for query, result in zip(queries, results, strict=True):
                package = query["package"]
                key = (package["ecosystem"], package["name"], query["version"])
                self.results[key] = result
        self.requests: list[httpx.Request] = []
        self.failures: dict[str, list[httpx.Response | Exception]] = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        queued = self.failures.get(request.url.path)
        if queued:
            item = queued.pop(0)
            if isinstance(item, Exception):
                raise item
            return item
        if request.url.path == "/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            return httpx.Response(200, json={"results": [self.answer(q) for q in queries]})
        advisory_file = OSV / "vulns" / f"{request.url.path.removeprefix('/v1/vulns/')}.json"
        if advisory_file.is_file():
            return httpx.Response(200, content=advisory_file.read_bytes())
        return httpx.Response(404, json={"message": "Bug not found"})

    def answer(self, query: dict[str, Any]) -> dict[str, Any]:
        package = query["package"]
        return self.results.get((package["ecosystem"], package["name"], query["version"]), {})

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self))

    def batch_requests(self) -> list[dict[str, Any]]:
        return [json.loads(r.content) for r in self.requests if r.url.path == "/v1/querybatch"]

    def advisory_requests(self) -> list[str]:
        return [r.url.path for r in self.requests if r.url.path.startswith("/v1/vulns/")]


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def osv() -> FakeOsv:
    return FakeOsv()


@pytest.fixture
def cache(tmp_path: Path) -> Iterator[ResponseCache]:
    with ResponseCache(tmp_path / "cache.sqlite3") as response_cache:
        yield response_cache


def scan(components: list[Component], osv: FakeOsv, cache: ResponseCache) -> OsvLookup:
    return find_vulnerabilities(components, osv.client(), cache, sleep=lambda _: None)


def ids_for(lookup: OsvLookup, component: Component) -> list[str]:
    return [f.vulnerability.id for f in lookup.findings if f.component == component]


# --- Results ---


def test_findings_for_recorded_packages(osv: FakeOsv, cache: ResponseCache) -> None:
    lookup = scan(RECORDED, osv, cache)

    assert lookup.errors == ()
    assert len(ids_for(lookup, REQUESTS)) == 5  # 10 advisories, merged in pairs
    assert len(ids_for(lookup, URLLIB3)) == 11  # 22 advisories, merged in pairs
    assert len(ids_for(lookup, LODASH)) == 5
    assert len(ids_for(lookup, SYSTEMINFORMATION)) == 12
    assert ids_for(lookup, PACKAGING) == []


def test_findings_are_not_yet_marked_as_kev(osv: FakeOsv, cache: ResponseCache) -> None:
    lookup = scan([SYSTEMINFORMATION], osv, cache)

    assert not any(finding.in_kev for finding in lookup.findings)


def test_finding_carries_converted_vulnerability(osv: FakeOsv, cache: ResponseCache) -> None:
    lookup = scan([URLLIB3], osv, cache)
    finding = next(f for f in lookup.findings if f.vulnerability.id == "GHSA-v845-jxx5-vc9f")

    assert finding.component == URLLIB3
    assert finding.vulnerability.severity is Severity.HIGH
    assert finding.vulnerability.cvss_source == "PYSEC-2023-192"
    assert finding.vulnerability.fixed_versions == ("2.0.6", "1.26.17")


def test_no_components_means_no_requests(osv: FakeOsv, cache: ResponseCache) -> None:
    assert scan([], osv, cache) == OsvLookup(findings=(), errors=())
    assert osv.requests == []


# --- What is sent ---


def test_all_components_go_in_one_batch(osv: FakeOsv, cache: ResponseCache) -> None:
    scan(RECORDED, osv, cache)

    (batch,) = osv.batch_requests()
    assert batch["queries"][0] == {
        "package": {"name": "requests", "ecosystem": "PyPI"},
        "version": "2.19.0",
    }
    assert len(batch["queries"]) == 5


def test_large_inputs_are_split_into_batches(
    osv: FakeOsv, cache: ResponseCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osv_client, "OSV_BATCH_SIZE", 2)

    scan(RECORDED, osv, cache)

    assert [len(b["queries"]) for b in osv.batch_requests()] == [2, 2, 1]


def test_unpinned_components_are_not_queried(osv: FakeOsv, cache: ResponseCache) -> None:
    unpinned = Component("flask", None, Ecosystem.PYPI, is_direct=True)

    lookup = scan([unpinned, PACKAGING], osv, cache)

    (batch,) = osv.batch_requests()
    assert [q["package"]["name"] for q in batch["queries"]] == ["packaging"]
    assert lookup.errors == ()


def test_duplicate_components_are_queried_once(osv: FakeOsv, cache: ResponseCache) -> None:
    transitive_copy = Component("lodash", "4.17.15", Ecosystem.NPM, is_direct=False)

    scan([LODASH, transitive_copy], osv, cache)

    (batch,) = osv.batch_requests()
    assert len(batch["queries"]) == 1


def test_each_advisory_is_fetched_once(osv: FakeOsv, cache: ResponseCache) -> None:
    scan(RECORDED, osv, cache)

    fetched = osv.advisory_requests()
    assert len(fetched) == len(set(fetched)) == 49


def test_pagination_tokens_are_followed(osv: FakeOsv, cache: ResponseCache) -> None:
    # Synthetic: the recorded responses have no next_page_token, so add one here.
    first_page = osv.results[("npm", "lodash", "4.17.15")]
    osv.results[("npm", "lodash", "4.17.15")] = {
        "vulns": first_page["vulns"][:2],
        "next_page_token": "SYNTHETIC-TOKEN",
    }
    original_answer = osv.answer

    def answer(query: dict[str, Any]) -> dict[str, Any]:
        if query.get("page_token") == "SYNTHETIC-TOKEN":
            return {"vulns": first_page["vulns"][2:]}
        return original_answer(query)

    osv.answer = answer  # type: ignore[method-assign]

    lookup = scan([LODASH, PACKAGING], osv, cache)

    second_batch = osv.batch_requests()[1]
    assert second_batch["queries"] == [
        {
            "package": {"name": "lodash", "ecosystem": "npm"},
            "version": "4.17.15",
            "page_token": "SYNTHETIC-TOKEN",
        }
    ]
    assert len(ids_for(lookup, LODASH)) == 5


# --- Cache ---


def test_second_scan_uses_the_cache(osv: FakeOsv, cache: ResponseCache) -> None:
    first = scan(RECORDED, osv, cache)
    requests_after_first_scan = len(osv.requests)

    second = scan(RECORDED, osv, cache)

    assert len(osv.requests) == requests_after_first_scan
    assert second == first


def test_only_uncached_components_are_queried(osv: FakeOsv, cache: ResponseCache) -> None:
    scan([REQUESTS], osv, cache)

    scan([REQUESTS, LODASH], osv, cache)

    second_batch = osv.batch_requests()[1]
    assert [q["package"]["name"] for q in second_batch["queries"]] == ["lodash"]


# --- Failures never crash the scan ---


def test_failed_batch_is_reported_as_error(osv: FakeOsv, cache: ResponseCache) -> None:
    osv.failures["/v1/querybatch"] = [httpx.Response(503), httpx.Response(503)]

    lookup = scan([REQUESTS, LODASH], osv, cache)

    assert lookup.findings == ()
    (error,) = lookup.errors
    assert "OSV lookup failed for 2 component(s) (requests 2.19.0, lodash 4.17.15)" in error
    assert "HTTP 503 (after one retry)" in error


def test_failed_batch_is_not_cached(osv: FakeOsv, cache: ResponseCache) -> None:
    osv.failures["/v1/querybatch"] = [httpx.ConnectError("down"), httpx.ConnectError("down")]
    scan([LODASH], osv, cache)

    lookup = scan([LODASH], osv, cache)

    assert lookup.errors == ()
    assert len(lookup.findings) == 5


def test_one_retry_recovers_silently(osv: FakeOsv, cache: ResponseCache) -> None:
    osv.failures["/v1/querybatch"] = [httpx.Response(503)]

    lookup = scan([LODASH], osv, cache)

    assert lookup.errors == ()
    assert len(lookup.findings) == 5


def test_other_batches_still_run_after_one_fails(
    osv: FakeOsv, cache: ResponseCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osv_client, "OSV_BATCH_SIZE", 1)
    osv.failures["/v1/querybatch"] = [httpx.Response(500), httpx.Response(500)]

    lookup = scan([REQUESTS, LODASH], osv, cache)

    assert len(lookup.errors) == 1
    assert "requests 2.19.0" in lookup.errors[0]
    assert len(ids_for(lookup, LODASH)) == 5


def test_long_component_lists_are_shortened_in_errors(osv: FakeOsv, cache: ResponseCache) -> None:
    osv.failures["/v1/querybatch"] = [httpx.Response(503), httpx.Response(503)]

    lookup = scan(RECORDED, osv, cache)

    assert (
        "5 component(s) (requests 2.19.0, urllib3 1.26.4, lodash 4.17.15 and 2 more)"
        in (lookup.errors[0])
    )


def test_failed_advisory_is_reported_and_others_kept(osv: FakeOsv, cache: ResponseCache) -> None:
    path = "/v1/vulns/GHSA-29mw-wpgm-hmr9"
    osv.failures[path] = [httpx.Response(500), httpx.Response(500)]

    lookup = scan([LODASH], osv, cache)

    assert len(lookup.errors) == 1
    assert lookup.errors[0].startswith("Could not fetch advisory GHSA-29mw-wpgm-hmr9:")
    assert "GHSA-29mw-wpgm-hmr9" not in ids_for(lookup, LODASH)
    assert len(ids_for(lookup, LODASH)) == 4


def test_unknown_advisory_is_reported(osv: FakeOsv, cache: ResponseCache) -> None:
    osv.results[("PyPI", "packaging", "24.1")] = {"vulns": [{"id": "SYNTHETIC-MISSING"}]}

    lookup = scan([PACKAGING], osv, cache)

    assert lookup.errors == (
        "Could not fetch advisory SYNTHETIC-MISSING: "
        "https://api.osv.dev/v1/vulns/SYNTHETIC-MISSING: HTTP 404",
    )


@pytest.mark.parametrize(
    "body",
    [
        [],  # not an object
        {"results": "nope"},  # results not a list
        {"results": [{}, {}]},  # wrong number of results
        {"results": ["nope"]},  # result not an object
    ],
)
def test_unexpected_batch_format_is_reported(body: Any, osv: FakeOsv, cache: ResponseCache) -> None:
    osv.failures["/v1/querybatch"] = [httpx.Response(200, json=body)]

    lookup = scan([LODASH], osv, cache)

    assert lookup.findings == ()
    assert "unexpected response format" in lookup.errors[0]


def test_unexpected_advisory_format_is_reported(osv: FakeOsv, cache: ResponseCache) -> None:
    osv.failures["/v1/vulns/GHSA-29mw-wpgm-hmr9"] = [httpx.Response(200, json=["not", "a", "dict"])]

    lookup = scan([LODASH], osv, cache)

    assert lookup.errors == ("Could not fetch advisory GHSA-29mw-wpgm-hmr9: unexpected format",)


def test_advisory_record_without_id_is_skipped(osv: FakeOsv, cache: ResponseCache) -> None:
    osv.failures["/v1/vulns/GHSA-29mw-wpgm-hmr9"] = [httpx.Response(200, json={"summary": "x"})]

    lookup = scan([LODASH], osv, cache)

    assert len(ids_for(lookup, LODASH)) == 4
