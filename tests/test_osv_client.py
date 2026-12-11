from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fakes import FakeOsv

from craready import osv_client
from craready.cache import ResponseCache
from craready.models import Component, Ecosystem, OsvLookup, Severity
from craready.osv_client import find_vulnerabilities

REQUESTS = Component("requests", "2.19.0", Ecosystem.PYPI, is_direct=True)
URLLIB3 = Component("urllib3", "1.26.4", Ecosystem.PYPI, is_direct=False)
LODASH = Component("lodash", "4.17.15", Ecosystem.NPM, is_direct=True)
PACKAGING = Component("packaging", "24.1", Ecosystem.PYPI, is_direct=True)
SYSTEMINFORMATION = Component("systeminformation", "5.3.0", Ecosystem.NPM, is_direct=True)
RECORDED = [REQUESTS, URLLIB3, LODASH, PACKAGING, SYSTEMINFORMATION]
LODASH_ADVISORY = "/v1/vulns/GHSA-29mw-wpgm-hmr9"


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


def queried_names(batch: dict[str, Any]) -> list[str]:
    return [query["package"]["name"] for query in batch["queries"]]


# --- Results and what is sent ---


def test_recorded_packages(osv: FakeOsv, cache: ResponseCache) -> None:
    lookup = scan(RECORDED, osv, cache)

    assert lookup.errors == ()
    # requests and urllib3 have twin advisories, merged in pairs (10 -> 5, 22 -> 11).
    assert [len(ids_for(lookup, c)) for c in RECORDED] == [5, 11, 5, 0, 12]
    assert not any(finding.in_kev for finding in lookup.findings)  # marked later
    finding = next(f for f in lookup.findings if f.vulnerability.id == "GHSA-v845-jxx5-vc9f")
    assert (finding.component, finding.vulnerability.severity) == (URLLIB3, Severity.HIGH)
    assert finding.vulnerability.fixed_versions == ("2.0.6", "1.26.17")

    (batch,) = osv.batch_requests()  # one batch, each advisory fetched once
    assert batch["queries"][0] == {
        "package": {"name": "requests", "ecosystem": "PyPI"},
        "version": "2.19.0",
    }
    assert len(batch["queries"]) == 5
    assert len(osv.advisory_requests()) == len(set(osv.advisory_requests())) == 49


def test_what_is_queried(osv: FakeOsv, cache: ResponseCache) -> None:
    unpinned = Component("flask", None, Ecosystem.PYPI, is_direct=True)
    transitive_copy = Component("lodash", "4.17.15", Ecosystem.NPM, is_direct=False)

    assert scan([], osv, cache) == OsvLookup(findings=(), errors=())
    assert osv.requests == []

    lookup = scan([unpinned, LODASH, transitive_copy], osv, cache)

    assert lookup.errors == ()
    assert [queried_names(b) for b in osv.batch_requests()] == [["lodash"]]


def test_large_inputs_are_split_into_batches(
    osv: FakeOsv, cache: ResponseCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osv_client, "OSV_BATCH_SIZE", 2)

    scan(RECORDED, osv, cache)

    assert [len(b["queries"]) for b in osv.batch_requests()] == [2, 2, 1]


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

    assert osv.batch_requests()[1]["queries"] == [
        {
            "package": {"name": "lodash", "ecosystem": "npm"},
            "version": "4.17.15",
            "page_token": "SYNTHETIC-TOKEN",
        }
    ]
    assert len(ids_for(lookup, LODASH)) == 5


def test_cache_is_used(osv: FakeOsv, cache: ResponseCache) -> None:
    first = scan([REQUESTS], osv, cache)
    requests_so_far = len(osv.requests)

    assert scan([REQUESTS], osv, cache) == first
    assert len(osv.requests) == requests_so_far

    scan([REQUESTS, LODASH], osv, cache)

    assert queried_names(osv.batch_requests()[-1]) == ["lodash"]  # only what is not cached


# --- Failures never crash the scan ---


@pytest.mark.parametrize(
    ("components", "message"),
    [
        (
            [REQUESTS, LODASH],
            "OSV lookup failed for 2 component(s) (requests 2.19.0, lodash 4.17.15)",
        ),
        (
            RECORDED,
            "5 component(s) (requests 2.19.0, urllib3 1.26.4, lodash 4.17.15 and 2 more)",
        ),
    ],
)
def test_failed_batch_is_reported_and_not_cached(
    osv: FakeOsv, cache: ResponseCache, components: list[Component], message: str
) -> None:
    osv.failures["/v1/querybatch"] = [httpx.Response(503), httpx.Response(503)]

    lookup = scan(components, osv, cache)

    assert lookup.findings == ()
    (error,) = lookup.errors
    assert message in error
    assert "HTTP 503 (after one retry)" in error
    assert scan(components, osv, cache).errors == ()  # the next scan tries again


def test_one_retry_recovers_silently(osv: FakeOsv, cache: ResponseCache) -> None:
    osv.failures["/v1/querybatch"] = [httpx.ConnectError("down")]

    lookup = scan([LODASH], osv, cache)

    assert (lookup.errors, len(lookup.findings)) == ((), 5)


def test_other_batches_still_run_after_one_fails(
    osv: FakeOsv, cache: ResponseCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osv_client, "OSV_BATCH_SIZE", 1)
    osv.failures["/v1/querybatch"] = [httpx.Response(500), httpx.Response(500)]

    lookup = scan([REQUESTS, LODASH], osv, cache)

    (error,) = lookup.errors
    assert "requests 2.19.0" in error
    assert len(ids_for(lookup, LODASH)) == 5


@pytest.mark.parametrize(
    ("answer", "error"),
    [
        (
            [httpx.Response(500), httpx.Response(500)],
            "Could not fetch advisory GHSA-29mw-wpgm-hmr9: https://api.osv.dev",
        ),
        (
            [httpx.Response(200, json=["not", "a", "dict"])],
            "Could not fetch advisory GHSA-29mw-wpgm-hmr9: unexpected format",
        ),
        ([httpx.Response(200, json={"summary": "no id"})], None),  # skipped quietly
    ],
)
def test_failed_advisory_is_left_out(
    osv: FakeOsv, cache: ResponseCache, answer: list, error: str | None
) -> None:
    osv.failures[LODASH_ADVISORY] = answer

    lookup = scan([LODASH], osv, cache)

    assert [e[: len(error)] for e in lookup.errors] == ([error] if error else [])
    assert len(ids_for(lookup, LODASH)) == 4


def test_unknown_advisory_is_reported(osv: FakeOsv, cache: ResponseCache) -> None:
    osv.results[("PyPI", "packaging", "24.1")] = {"vulns": [{"id": "SYNTHETIC-MISSING"}]}

    assert scan([PACKAGING], osv, cache).errors == (
        "Could not fetch advisory SYNTHETIC-MISSING: "
        "https://api.osv.dev/v1/vulns/SYNTHETIC-MISSING: HTTP 404",
    )


@pytest.mark.parametrize(
    "body",
    [[], {"results": "nope"}, {"results": [{}, {}]}, {"results": ["nope"]}],
    ids=["not an object", "results not a list", "wrong count", "result not an object"],
)
def test_unexpected_batch_format_is_reported(body: Any, osv: FakeOsv, cache: ResponseCache) -> None:
    osv.failures["/v1/querybatch"] = [httpx.Response(200, json=body)]

    lookup = scan([LODASH], osv, cache)

    assert lookup.findings == ()
    assert "unexpected response format" in lookup.errors[0]
