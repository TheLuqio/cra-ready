from collections.abc import Callable, Iterator
from pathlib import Path

import httpx
import pytest

from craready import cli, config, fetch

FIXTURES = Path(__file__).parent / "fixtures"

# The real default cache, taken before any test can redirect it.
REAL_CACHE_PATH = config.CACHE_PATH


class RealNetworkBlocked(Exception):
    """A test tried to use the real HTTP client. Not an httpx error, so it is never
    mistaken for a network failure and turned into a quiet "incomplete" result."""


def _refuse(request: httpx.Request) -> httpx.Response:
    raise RealNetworkBlocked(f"tests may not send real requests: {request.url}")


def blocked_client() -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(_refuse))


@pytest.fixture(autouse=True)
def no_real_cache_or_network(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Every test: the default cache is a temporary file, and the real client refuses
    every request. Tests that need answers pass in the fakes from tests/fakes.py."""
    default_cache = tmp_path / "default-cache" / "cache.sqlite3"
    monkeypatch.setattr(config, "CACHE_PATH", default_cache)
    monkeypatch.setattr(cli, "CACHE_PATH", default_cache)
    monkeypatch.setattr(fetch, "make_client", blocked_client)
    monkeypatch.setattr(cli, "make_client", blocked_client)
    return default_cache


def _state(path: Path) -> tuple[int, int] | None:
    """Size and modification time, or None if the file does not exist."""
    if not path.exists():
        return None
    stat = path.stat()
    return stat.st_size, stat.st_mtime_ns


@pytest.fixture(autouse=True, scope="session")
def real_cache_is_untouched() -> Iterator[None]:
    """Fails the run if anything during the tests changed the real cache file."""
    before = _state(REAL_CACHE_PATH)
    yield
    assert _state(REAL_CACHE_PATH) == before, f"the tests changed {REAL_CACHE_PATH}"


@pytest.fixture
def read_fixture() -> Callable[[str], str]:
    """Return a function that reads a file from tests/fixtures by relative path."""

    def read(relative_path: str) -> str:
        return (FIXTURES / relative_path).read_text(encoding="utf-8")

    return read
