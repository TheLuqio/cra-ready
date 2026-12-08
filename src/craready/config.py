"""Project-wide constants. Every tunable value lives here."""

from pathlib import Path

from craready import __version__

TOOL_NAME = "craready"
TOOL_VERSION = __version__

CYCLONEDX_SPEC_VERSION = "1.5"

# --- Network ---

OSV_API_URL = "https://api.osv.dev/v1"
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

# --- Severity: lowest CVSS base score for each band, from the CVSS v3.1 specification ---

CVSS_CRITICAL_MIN = 9.0
CVSS_HIGH_MIN = 7.0
CVSS_MEDIUM_MIN = 4.0
CVSS_LOW_MIN = 0.1
