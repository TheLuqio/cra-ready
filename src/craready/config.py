"""Project-wide constants. Every tunable value lives here."""

from pathlib import Path

from craready import __version__

TOOL_NAME = "craready"
TOOL_VERSION = __version__

CYCLONEDX_SPEC_VERSION = "1.5"

# --- Network ---

OSV_API_URL = "https://api.osv.dev/v1"
VULNERABILITY_SOURCE = "OSV.dev"
# Queries per querybatch request. OSV documents no limit on the number of queries, only a
# 32 MiB response limit over HTTP/1.1, so batches are kept to a conservative size.
OSV_BATCH_SIZE = 1000
KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
USER_AGENT = f"{TOOL_NAME}/{TOOL_VERSION}"
HTTP_TIMEOUT_SECONDS = 30.0
RETRY_DELAY_SECONDS = 2.0

# --- Cache ---

CACHE_PATH = Path.home() / ".cache" / TOOL_NAME / "cache.sqlite3"
CACHE_MAX_AGE_SECONDS = 24 * 60 * 60

# --- Severity: lowest CVSS base score for each band, from the CVSS v3.1 specification.
# Every score below CVSS_MEDIUM_MIN is LOW (the tool has no separate "None" band for 0.0).

CVSS_CRITICAL_MIN = 9.0
CVSS_HIGH_MIN = 7.0
CVSS_MEDIUM_MIN = 4.0

# --- Malicious packages (decision D30) ---
# OSV.dev publishes reports of malicious package releases (from the OpenSSF Malicious
# Packages project) under ids with this prefix, e.g. MAL-2023-462.
MALICIOUS_ID_PREFIX = "MAL-"

# --- Merging duplicate advisories (decision D15) ---

# The advisory whose id names a merged vulnerability: the first prefix that matches wins,
# then the alphabetically first id. GitHub advisories are reviewed and always carry a
# summary and a severity label.
PREFERRED_ADVISORY_PREFIXES = ("GHSA-",)

# --- Command line (decision D27) ---

SBOM_FILE_NAME = "sbom.cdx.json"
REPORT_FILE_STEM = "report"  # report.html or report.json

EXIT_OK = 0  # scan finished; no --fail-on, or nothing meets it
EXIT_FAIL_ON = 1  # --fail-on triggered
EXIT_INVALID_INPUT = 2  # bad arguments, or an input that cannot be scanned or written
EXIT_INCOMPLETE = 3  # --fail-on given and the scan is incomplete
