"""Data models shared by all layers. See docs/decisions.md D1 and D6."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any
from urllib.parse import quote

from craready.config import MALICIOUS_ID_PREFIX


class Ecosystem(StrEnum):
    """Package ecosystems, spelled the way OSV.dev spells them."""

    PYPI = "PyPI"
    NPM = "npm"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"

    @property
    def rank(self) -> int:
        """Higher means more severe: CRITICAL 4 ... LOW 1, UNKNOWN 0."""
        return _SEVERITY_RANKS[self]


_SEVERITY_RANKS = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.UNKNOWN: 0,
}


class Verdict(StrEnum):
    READY = "READY"
    ACTION_NEEDED = "ACTION NEEDED"
    NOT_READY = "NOT READY"


class CheckStatus(StrEnum):
    """NOT_CHECKED: the data needed for the check was not available (decision D22)."""

    PASS = "PASS"
    FAIL = "FAIL"
    NOT_CHECKED = "NOT CHECKED"


_PURL_TYPES = {Ecosystem.PYPI: "pypi", Ecosystem.NPM: "npm"}


@dataclass(frozen=True)
class Component:
    """One third-party package. `version` is None when the input did not pin it."""

    name: str
    version: str | None
    ecosystem: Ecosystem
    is_direct: bool

    @property
    def purl(self) -> str:
        """Package URL, e.g. `pkg:npm/%40babel/core@7.24.0`."""
        if self.ecosystem is Ecosystem.NPM and self.name.startswith("@"):
            scope, short_name = self.name.split("/", 1)
            path = f"{quote(scope, safe='')}/{quote(short_name, safe='')}"
        else:
            path = quote(self.name, safe="")
        purl = f"pkg:{_PURL_TYPES[self.ecosystem]}/{path}"
        if self.version is None:
            return purl
        return f"{purl}@{quote(self.version, safe='')}"


@dataclass(frozen=True)
class ParseWarning:
    """A part of an input file the parser could not use. `line` is None for JSON inputs.

    `source` is the input file's name; the scanner fills it in, the parsers do not know it.
    """

    line: int | None
    message: str
    source: str | None = None


@dataclass(frozen=True)
class ParseResult:
    components: tuple[Component, ...]
    warnings: tuple[ParseWarning, ...] = ()


@dataclass(frozen=True)
class Vulnerability:
    """One vulnerability, possibly merged from several advisories (decision D15).

    When `cvss_score` is set, `cvss_vector` is the vector it was computed from and
    `cvss_source` the id of the advisory that vector came from.
    """

    id: str
    aliases: tuple[str, ...]
    summary: str
    severity: Severity
    cvss_score: float | None
    fixed_versions: tuple[str, ...]
    references: tuple[str, ...]
    cvss_vector: str | None = None
    cvss_source: str | None = None

    @property
    def is_malicious(self) -> bool:
        """True for a report of a malicious package release, such as MAL-2023-462: its id or
        an alias has the MAL- prefix (decision D30)."""
        identifiers = (self.id, *self.aliases)
        return any(i.strip().upper().startswith(MALICIOUS_ID_PREFIX) for i in identifiers)


@dataclass(frozen=True)
class Finding:
    component: Component
    vulnerability: Vulnerability
    in_kev: bool = False


@dataclass(frozen=True)
class OsvLookup:
    """Vulnerabilities found on OSV.dev. A non-empty `errors` means some lookups failed."""

    findings: tuple[Finding, ...]
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class KevCatalog:
    """CVE ids on the CISA KEV list. `error` is set if the list could not be loaded."""

    cve_ids: frozenset[str]
    catalog_version: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class FixAdvice:
    """The one upgrade that fixes the most findings of a package (decision D26).

    `upgrade_to` is None when no fixed version is known for any of its findings.
    """

    component: Component
    upgrade_to: str | None
    fixed: int
    findings: int
    kev_fixed: int
    kev_findings: int
    malicious_findings: int
    highest_severity: Severity
    crosses_major: bool


@dataclass(frozen=True)
class CheckResult:
    """One CRA readiness check. `title` and `obligation_theme` use the specification's wording."""

    check_id: str
    title: str
    obligation_theme: str
    status: CheckStatus
    details: str


@dataclass(frozen=True)
class Provenance:
    """Where the results of a scan came from, for the report's provenance section.

    The two counts are lookup results (one per component query, advisory or KEV
    catalogue): how many were reused from the cache and how many were fetched fresh.
    """

    tool_version: str
    input_files: tuple[str, ...]
    vulnerability_source: str
    kev_catalog_version: str | None
    cached_results: int
    fetched_results: int


@dataclass(frozen=True)
class ScanResult:
    """Everything a report needs. A non-empty `errors` means the scan is incomplete.

    `notices` are things the reader should know that do not make the results incomplete,
    such as the cache file being unusable.
    """

    project_name: str
    components: tuple[Component, ...]
    findings: tuple[Finding, ...]
    checks: tuple[CheckResult, ...]
    verdict: Verdict
    scanned_at: datetime
    provenance: Provenance
    warnings: tuple[ParseWarning, ...] = ()
    errors: tuple[str, ...] = ()
    notices: tuple[str, ...] = ()

    @property
    def is_complete(self) -> bool:
        return not self.errors


@dataclass(frozen=True)
class ScanOutput:
    """What one scan produces: the result for the report, and the SBOM document to write."""

    result: ScanResult
    sbom: dict[str, Any]
