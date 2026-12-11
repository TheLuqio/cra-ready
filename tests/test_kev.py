from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fakes import FakeCisa

from craready import config
from craready.cache import ResponseCache
from craready.kev import load_kev_catalog
from craready.models import KevCatalog

RECORDED_IDS = {
    "CVE-2014-6271",
    "CVE-2017-5638",
    "CVE-2021-21315",
    "CVE-2021-44228",
    "CVE-2021-45046",
}


@pytest.fixture
def cisa() -> FakeCisa:
    return FakeCisa()


@pytest.fixture
def cache(tmp_path: Path) -> Iterator[ResponseCache]:
    with ResponseCache(tmp_path / "cache.sqlite3") as response_cache:
        yield response_cache


def load(cisa: FakeCisa, cache: ResponseCache) -> KevCatalog:
    return load_kev_catalog(cisa.client(), cache, sleep=lambda _: None)


def test_loads_the_official_feed_once_and_caches_only_ids(
    cisa: FakeCisa, cache: ResponseCache
) -> None:
    first = load(cisa, cache)

    assert first == KevCatalog(frozenset(RECORDED_IDS), "2026.12.08")
    assert load(cisa, cache) == first
    (request,) = cisa.requests
    assert (str(request.url), request.method) == (config.KEV_FEED_URL, "GET")
    assert cache.get("kev:catalog") == {
        "catalog_version": "2026.12.08",
        "cve_ids": sorted(RECORDED_IDS),
    }


# --- Failures never crash the scan ---


def test_network_failure_gives_an_error_that_is_not_cached(
    cisa: FakeCisa, cache: ResponseCache
) -> None:
    cisa.queued = [httpx.ConnectError("refused"), httpx.ConnectError("refused")]

    failed = load(cisa, cache)

    assert (failed.cve_ids, failed.catalog_version) == (frozenset(), None)
    assert (failed.error or "").startswith("Could not load the CISA KEV catalogue:")
    assert "ConnectError: refused (after one retry)" in (failed.error or "")
    assert load(cisa, cache).cve_ids == RECORDED_IDS  # the next load tries again


def test_one_retry_recovers_silently(cisa: FakeCisa, cache: ResponseCache) -> None:
    cisa.queued = [httpx.Response(503)]

    assert load(cisa, cache).error is None
    assert len(cisa.requests) == 2


@pytest.mark.parametrize("feed", [[], {"title": "no list"}, {"vulnerabilities": "nope"}])
def test_unexpected_format_gives_error(feed: Any, cisa: FakeCisa, cache: ResponseCache) -> None:
    cisa.queued = [httpx.Response(200, json=feed)]

    catalog = load(cisa, cache)

    assert catalog.cve_ids == frozenset()
    assert "unexpected format" in (catalog.error or "")
    assert cache.get("kev:catalog") is None


@pytest.mark.parametrize(
    ("feed", "expected"),
    [
        (  # malformed entries are skipped, the others kept
            {
                "catalogVersion": "X",
                "vulnerabilities": [
                    {"cveID": "CVE-2021-44228"},
                    "not an object",
                    {"vendorProject": "no cveID"},
                    {"cveID": 2021},
                    {"cveID": "NOT-A-CVE"},
                    {"cveID": " cve-2017-5638 "},
                ],
            },
            KevCatalog(frozenset({"CVE-2021-44228", "CVE-2017-5638"}), "X"),
        ),
        (
            {"vulnerabilities": [{"cveID": "CVE-2021-44228"}]},
            KevCatalog(frozenset({"CVE-2021-44228"}), None),
        ),
        ({"catalogVersion": "X", "vulnerabilities": []}, KevCatalog(frozenset(), "X")),
    ],
)
def test_entries(feed: dict, expected: KevCatalog, cisa: FakeCisa, cache: ResponseCache) -> None:
    cisa.queued = [httpx.Response(200, json=feed)]

    assert load(cisa, cache) == expected
