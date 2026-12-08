"""Look up components on OSV.dev, through the cache. See docs/decisions.md D16 and D17."""

import time
from collections.abc import Iterable
from typing import Any

import httpx

from craready.cache import ResponseCache
from craready.config import OSV_API_URL, OSV_BATCH_SIZE
from craready.fetch import FetchError, Sleep, get_json, post_json
from craready.models import Component, Finding, OsvLookup
from craready.osv_records import merge_duplicates, vulnerability_from_osv


def find_vulnerabilities(
    components: Iterable[Component],
    client: httpx.Client,
    cache: ResponseCache,
    sleep: Sleep = time.sleep,
) -> OsvLookup:
    """Find known vulnerabilities for every pinned component.

    Unpinned components are skipped: without a version there is nothing to look up
    (check C5 reports them). Failed requests become `errors`; they never raise.
    """
    pinned = list({c.purl: c for c in components if c.version is not None}.values())
    errors: list[str] = []

    advisory_ids = _advisory_ids(pinned, client, cache, sleep, errors)
    records = _records(_unique(advisory_ids.values()), client, cache, sleep, errors)

    findings: list[Finding] = []
    for component in pinned:
        if component.purl not in advisory_ids:
            continue  # its query failed; already reported in `errors`
        vulnerabilities = []
        for advisory_id in advisory_ids[component.purl]:
            record = records.get(advisory_id)
            vulnerability = vulnerability_from_osv(record, component) if record else None
            if vulnerability is not None:
                vulnerabilities.append(vulnerability)
        for vulnerability in merge_duplicates(vulnerabilities):
            findings.append(Finding(component, vulnerability))

    return OsvLookup(findings=tuple(findings), errors=tuple(errors))


# --- Step 1: which advisories affect each component (querybatch) ---


def _advisory_ids(
    components: list[Component],
    client: httpx.Client,
    cache: ResponseCache,
    sleep: Sleep,
    errors: list[str],
) -> dict[str, list[str]]:
    """Map purl to advisory ids. Components whose query failed are left out."""
    ids: dict[str, list[str]] = {}
    to_query: list[Component] = []
    for component in components:
        cached = cache.get(_query_key(component))
        if cached is None:
            to_query.append(component)
        else:
            ids[component.purl] = cached

    for start in range(0, len(to_query), OSV_BATCH_SIZE):
        batch = to_query[start : start + OSV_BATCH_SIZE]
        try:
            batch_ids = _query_batch(batch, client, sleep)
        except FetchError as error:
            errors.append(f"OSV lookup failed for {_describe(batch)}: {error}")
            continue
        for component, component_ids in zip(batch, batch_ids, strict=True):
            cache.set(_query_key(component), component_ids)
            ids[component.purl] = component_ids
    return ids


def _query_batch(batch: list[Component], client: httpx.Client, sleep: Sleep) -> list[list[str]]:
    """Advisory ids for each component in `batch`, following pagination tokens."""
    ids: list[list[str]] = [[] for _ in batch]
    page_tokens: dict[int, str | None] = dict.fromkeys(range(len(batch)))  # None = first page
    while page_tokens:
        positions = list(page_tokens)
        body = {"queries": [_query(batch[i], page_tokens[i]) for i in positions]}
        response = post_json(client, f"{OSV_API_URL}/querybatch", body, sleep)
        results = response.get("results") if isinstance(response, dict) else None
        if not _is_list_of_dicts(results) or len(results) != len(positions):
            raise FetchError("OSV querybatch: unexpected response format")
        page_tokens = {}
        for position, result in zip(positions, results, strict=True):
            vulns = result.get("vulns") or []
            ids[position].extend(v["id"] for v in vulns if isinstance(v, dict) and "id" in v)
            if result.get("next_page_token"):
                page_tokens[position] = result["next_page_token"]
    return [_unique([component_ids]) for component_ids in ids]


def _query(component: Component, page_token: str | None) -> dict[str, Any]:
    query: dict[str, Any] = {
        "package": {"name": component.name, "ecosystem": str(component.ecosystem)},
        "version": component.version,
    }
    if page_token is not None:
        query["page_token"] = page_token
    return query


# --- Step 2: the full record of each advisory (vulns/{id}) ---


def _records(
    advisory_ids: list[str],
    client: httpx.Client,
    cache: ResponseCache,
    sleep: Sleep,
    errors: list[str],
) -> dict[str, dict[str, Any]]:
    """Map advisory id to its OSV record. Advisories that could not be fetched are left out."""
    records: dict[str, dict[str, Any]] = {}
    for advisory_id in advisory_ids:
        key = f"osv:vuln:{advisory_id}"
        record = cache.get(key)
        if record is None:
            try:
                record = get_json(client, f"{OSV_API_URL}/vulns/{advisory_id}", sleep)
            except FetchError as error:
                errors.append(f"Could not fetch advisory {advisory_id}: {error}")
                continue
            if not isinstance(record, dict):
                errors.append(f"Could not fetch advisory {advisory_id}: unexpected format")
                continue
            cache.set(key, record)
        records[advisory_id] = record
    return records


# --- Helpers ---


def _query_key(component: Component) -> str:
    return f"osv:query:{component.purl}"


def _is_list_of_dicts(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, dict) for item in value)


def _unique(groups: Iterable[list[str]]) -> list[str]:
    return list(dict.fromkeys(item for group in groups for item in group))


def _describe(components: list[Component]) -> str:
    names = ", ".join(f"{c.name} {c.version}" for c in components[:3])
    more = f" and {len(components) - 3} more" if len(components) > 3 else ""
    return f"{len(components)} component(s) ({names}{more})"
