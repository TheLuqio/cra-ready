from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from craready import config
from craready.cache import ResponseCache
from craready.kev import load_kev_catalog
from craready.models import KevCatalog

KEV_FIXTURE = Path(__file__).parent / "fixtures" / "kev" / "kev_trimmed.json"
RECORDED_IDS = {
    "CVE-2014-6271",
    "CVE-2017-5638",
    "CVE-2021-21315",
    "CVE-2021-44228",
    "CVE-2021-45046",
}


class FakeCisa:
    """Serves the trimmed KEV fixture, or queued responses first, and counts requests."""

    def __init__(self) -> None:
        self.queued: list[httpx.Response | Exception] = []
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.queued:
            item = self.queued.pop(0)
            if isinstance(item, Exception):
                raise item
            return item
        return httpx.Response(200, content=KEV_FIXTURE.read_bytes())

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self))


@pytest.fixture
def cisa() -> FakeCisa:
    return FakeCisa()


@pytest.fixture
def cache(tmp_path: Path) -> Iterator[ResponseCache]:
    with ResponseCache(tmp_path / "cache.sqlite3") as response_cache:
        yield response_cache


def load(cisa: FakeCisa, cache: ResponseCache) -> KevCatalog:
    return load_kev_catalog(cisa.client(), cache, sleep=lambda _: None)


# --- Normal loading ---


def test_loads_recorded_catalogue(cisa: FakeCisa, cache: ResponseCache) -> None:
    catalog = load(cisa, cache)

    assert catalog.cve_ids == RECORDED_IDS
    assert catalog.catalog_version == "2026.12.08"
    assert catalog.error is None


def test_requests_the_official_feed(cisa: FakeCisa, cache: ResponseCache) -> None:
    load(cisa, cache)

    (request,) = cisa.requests
    assert str(request.url) == config.KEV_FEED_URL
    assert request.method == "GET"


# --- Cache ---


def test_second_load_uses_the_cache(cisa: FakeCisa, cache: ResponseCache) -> None:
    first = load(cisa, cache)

    second = load(cisa, cache)

    assert len(cisa.requests) == 1
    assert second == first


def test_cache_holds_only_version_and_ids(cisa: FakeCisa, cache: ResponseCache) -> None:
    load(cisa, cache)

    assert cache.get("kev:catalog") == {
        "catalog_version": "2026.12.08",
        "cve_ids": sorted(RECORDED_IDS),
    }


# --- Failures never crash the scan ---


def test_network_failure_gives_empty_catalogue_with_error(
    cisa: FakeCisa, cache: ResponseCache
) -> None:
    cisa.queued = [httpx.ConnectError("refused"), httpx.ConnectError("refused")]

    catalog = load(cisa, cache)

    assert catalog.cve_ids == frozenset()
    assert catalog.catalog_version is None
    assert catalog.error is not None
    assert catalog.error.startswith("Could not load the CISA KEV catalogue:")
    assert "ConnectError: refused (after one retry)" in catalog.error


def test_failure_is_not_cached(cisa: FakeCisa, cache: ResponseCache) -> None:
    cisa.queued = [httpx.Response(503), httpx.Response(503)]
    load(cisa, cache)

    catalog = load(cisa, cache)

    assert catalog.error is None
    assert catalog.cve_ids == RECORDED_IDS


def test_one_retry_recovers_silently(cisa: FakeCisa, cache: ResponseCache) -> None:
    cisa.queued = [httpx.Response(503)]

    catalog = load(cisa, cache)

    assert catalog.error is None
    assert len(cisa.requests) == 2


@pytest.mark.parametrize(
    "feed",
    [
        [],  # not an object
        {"title": "no list"},  # no vulnerabilities
        {"vulnerabilities": "nope"},  # vulnerabilities not a list
    ],
)
def test_unexpected_format_gives_error(feed: Any, cisa: FakeCisa, cache: ResponseCache) -> None:
    cisa.queued = [httpx.Response(200, json=feed)]

    catalog = load(cisa, cache)

    assert catalog.cve_ids == frozenset()
    assert "unexpected format" in (catalog.error or "")
    assert cache.get("kev:catalog") is None


# --- Individual entries (synthetic) ---


def test_malformed_entries_are_skipped_and_others_kept(
    cisa: FakeCisa, cache: ResponseCache
) -> None:
    feed = {
        "catalogVersion": "SYNTHETIC",
        "vulnerabilities": [
            {"cveID": "CVE-2021-44228"},
            "not an object",
            {"vendorProject": "no cveID"},
            {"cveID": 2021},
            {"cveID": "NOT-A-CVE"},
            {"cveID": " cve-2017-5638 "},
        ],
    }
    cisa.queued = [httpx.Response(200, json=feed)]

    catalog = load(cisa, cache)

    assert catalog.cve_ids == {"CVE-2021-44228", "CVE-2017-5638"}
    assert catalog.error is None


def test_missing_version_is_none(cisa: FakeCisa, cache: ResponseCache) -> None:
    cisa.queued = [httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2021-44228"}]})]

    assert load(cisa, cache).catalog_version is None


def test_empty_list_is_a_valid_catalogue(cisa: FakeCisa, cache: ResponseCache) -> None:
    cisa.queued = [httpx.Response(200, json={"catalogVersion": "X", "vulnerabilities": []})]

    catalog = load(cisa, cache)

    assert catalog.cve_ids == frozenset()
    assert catalog.error is None
