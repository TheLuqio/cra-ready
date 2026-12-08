"""Load the CISA Known Exploited Vulnerabilities catalogue. See docs/decisions.md D18."""

import re
import time
from typing import Any

import httpx

from craready.cache import ResponseCache
from craready.config import KEV_FEED_URL
from craready.fetch import FetchError, Sleep, get_json
from craready.models import KevCatalog

_CACHE_KEY = "kev:catalog"
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")


def load_kev_catalog(
    client: httpx.Client,
    cache: ResponseCache,
    sleep: Sleep = time.sleep,
) -> KevCatalog:
    """Return the CVE ids on the KEV list. On failure, an empty catalogue with `error` set."""
    cached = cache.get(_CACHE_KEY)
    if cached is not None:
        return KevCatalog(frozenset(cached["cve_ids"]), cached["catalog_version"])

    try:
        feed = get_json(client, KEV_FEED_URL, sleep)
        catalog = _parse(feed)
    except (FetchError, ValueError) as error:
        return KevCatalog(frozenset(), error=f"Could not load the CISA KEV catalogue: {error}")

    cache.set(
        _CACHE_KEY,
        {"catalog_version": catalog.catalog_version, "cve_ids": sorted(catalog.cve_ids)},
    )
    return catalog


def _parse(feed: Any) -> KevCatalog:
    """Extract the CVE ids. Raises ValueError if the feed does not have the expected shape."""
    if not isinstance(feed, dict) or not isinstance(feed.get("vulnerabilities"), list):
        raise ValueError("unexpected format: no 'vulnerabilities' list")

    cve_ids = set()
    for entry in feed["vulnerabilities"]:
        cve_id = entry.get("cveID") if isinstance(entry, dict) else None
        if not isinstance(cve_id, str):
            continue  # one malformed entry must not hide all the others
        cve_id = cve_id.strip().upper()
        if _CVE_ID.match(cve_id):
            cve_ids.add(cve_id)

    version = feed.get("catalogVersion")
    return KevCatalog(frozenset(cve_ids), version if isinstance(version, str) else None)
