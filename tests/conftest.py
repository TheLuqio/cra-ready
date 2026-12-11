from collections.abc import Callable
from pathlib import Path

import httpx
import pytest

from craready import cli, config, fetch

FIXTURES = Path(__file__).parent / "fixtures"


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


@pytest.fixture
def read_fixture() -> Callable[[str], str]:
    """Return a function that reads a file from tests/fixtures by relative path."""

    def read(relative_path: str) -> str:
        return (FIXTURES / relative_path).read_text(encoding="utf-8")

    return read
