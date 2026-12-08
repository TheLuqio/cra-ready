"""Data models shared by all layers. See docs/decisions.md D1 and D6."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from urllib.parse import quote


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


class Verdict(StrEnum):
    READY = "READY"
    ACTION_NEEDED = "ACTION NEEDED"
    NOT_READY = "NOT READY"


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
    """A part of an input file the parser could not use. `line` is None for JSON inputs."""

    line: int | None
    message: str


@dataclass(frozen=True)
class ParseResult:
    components: tuple[Component, ...]
    warnings: tuple[ParseWarning, ...] = ()


@dataclass(frozen=True)
class Vulnerability:
    id: str
    aliases: tuple[str, ...]
    summary: str
    severity: Severity
    cvss_score: float | None
    fixed_versions: tuple[str, ...]
    references: tuple[str, ...]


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
class CheckResult:
    check_id: str
    passed: bool
    details: str


@dataclass(frozen=True)
class ScanResult:
    """Everything a report needs. A non-empty `errors` means the scan is incomplete."""

    project_name: str
    components: tuple[Component, ...]
    findings: tuple[Finding, ...]
    checks: tuple[CheckResult, ...]
    verdict: Verdict
    scanned_at: datetime
    warnings: tuple[ParseWarning, ...] = ()
    errors: tuple[str, ...] = ()

    @property
    def is_complete(self) -> bool:
        return not self.errors
