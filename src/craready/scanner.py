"""Run one scan: find inputs, parse, build the SBOM, look up vulnerabilities, check, decide.

The HTTP client and the cache are passed in, so the whole pipeline runs offline in tests.
This module only passes the client on: all requests are made by osv_client.py and kev.py.
See docs/decisions.md D23.
"""

import time
from collections.abc import Callable, Iterable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import httpx

from craready.cache import ResponseCache
from craready.config import TOOL_VERSION, VULNERABILITY_SOURCE
from craready.cra_checks import run_checks, verdict
from craready.kev import load_kev_catalog
from craready.models import Component, ParseResult, ParseWarning, Provenance, ScanOutput, ScanResult
from craready.osv_client import find_vulnerabilities
from craready.parsers import ParseError
from craready.parsers.npm_lock import parse_package_lock
from craready.parsers.requirements_txt import parse_requirements
from craready.sbom import build_sbom, validate_sbom
from craready.scoring import rank_findings, score_findings

Sleep = Callable[[float], None]  # same as fetch.Sleep; fetch.py may not be imported here

# Supported input files, by exact name, in the order they are scanned.
PARSERS: dict[str, Callable[[str], ParseResult]] = {
    "requirements.txt": parse_requirements,
    "package-lock.json": parse_package_lock,
}


class InputError(Exception):
    """The input cannot be scanned: missing, unsupported, unreadable or broken."""


def scan_project(
    path: Path,
    client: httpx.Client,
    cache: ResponseCache,
    sleep: Sleep = time.sleep,
    scanned_at: datetime | None = None,
    serial_number: UUID | None = None,
) -> ScanOutput:
    """Scan a project folder or a single dependency file.

    Raises InputError when the input cannot be used. Network problems never raise: they
    become `errors` in the result, which then counts as incomplete.
    """
    scanned_at = scanned_at or datetime.now(UTC)
    inputs = find_inputs(path)
    project_name = _project_name(path)

    components, warnings = _parse_all(inputs)
    sbom = build_sbom(components, project_name, serial_number or uuid4(), scanned_at)
    sbom_problems = validate_sbom(sbom)

    hits_before, stores_before = cache.hits, cache.stores
    osv = find_vulnerabilities(components, client, cache, sleep)
    kev = load_kev_catalog(client, cache, sleep)
    findings = rank_findings(score_findings(osv.findings, kev))
    errors = osv.errors + ((kev.error,) if kev.error else ())

    checks = run_checks(
        components,
        findings,
        sbom_problems,
        kev,
        vulnerability_data_complete=not osv.errors,
        parse_warnings=len(warnings),
    )
    provenance = Provenance(
        tool_version=TOOL_VERSION,
        input_files=tuple(p.name for p in inputs),
        vulnerability_source=VULNERABILITY_SOURCE,
        kev_catalog_version=kev.catalog_version,
        cached_results=cache.hits - hits_before,
        fetched_results=cache.stores - stores_before,
    )
    result = ScanResult(
        project_name=project_name,
        components=components,
        findings=findings,
        checks=checks,
        verdict=verdict(checks),
        scanned_at=scanned_at,
        provenance=provenance,
        warnings=warnings,
        errors=errors,
    )
    return ScanOutput(result=result, sbom=sbom)


def find_inputs(path: Path) -> list[Path]:
    """The dependency files to scan: `path` itself, or the supported files at the top level
    of the folder `path`. Subfolders are not searched."""
    if path.is_file():
        if path.name not in PARSERS:
            supported = " or ".join(PARSERS)
            raise InputError(f"{path.name}: unsupported file; expected {supported}")
        return [path]
    if path.is_dir():
        found = [path / name for name in PARSERS if (path / name).is_file()]
        if not found:
            raise InputError(f"{path}: no {' or '.join(PARSERS)} found in this folder")
        return found
    raise InputError(f"{path}: no such file or folder")


def _project_name(path: Path) -> str:
    folder = path.resolve() if path.is_dir() else path.resolve().parent
    return folder.name or "project"


def _parse_all(inputs: Iterable[Path]) -> tuple[tuple[Component, ...], tuple[ParseWarning, ...]]:
    components: list[Component] = []
    warnings: list[ParseWarning] = []
    for path in inputs:
        parsed = _parse_file(path)
        components.extend(parsed.components)
        warnings.extend(replace(w, source=path.name) for w in parsed.warnings)
    return tuple(components), tuple(warnings)


def _parse_file(path: Path) -> ParseResult:
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise InputError(f"{path.name}: not a UTF-8 text file") from None
    except OSError as error:
        raise InputError(f"{path.name}: cannot be read ({error.strerror})") from None
    try:
        return PARSERS[path.name](text)
    except ParseError as error:
        raise InputError(f"{path.name}: {error}") from None
