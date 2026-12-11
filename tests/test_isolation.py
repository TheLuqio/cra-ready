"""Tests never touch the real cache file or the real network (see tests/conftest.py)."""

from pathlib import Path

import httpx
from conftest import RealNetworkBlocked
from typer.testing import CliRunner

from craready import cli, config

PROJECTS = Path(__file__).parent / "fixtures" / "projects"


def test_every_test_gets_a_temporary_default_cache(no_real_cache_or_network: Path) -> None:
    assert config.CACHE_PATH == cli.CACHE_PATH == no_real_cache_or_network
    assert no_real_cache_or_network != Path.home() / ".cache" / "craready" / "cache.sqlite3"


def test_a_scan_without_the_fakes_stops_loudly(
    no_real_cache_or_network: Path, tmp_path: Path
) -> None:
    # A CLI test that forgot the fake servers must fail, not quietly report "incomplete".
    result = CliRunner().invoke(
        cli.app, ["scan", str(PROJECTS / "clean"), "--output-dir", str(tmp_path / "out")]
    )

    assert isinstance(result.exception, RealNetworkBlocked)
    assert no_real_cache_or_network.exists()  # the temporary cache was the one used


def test_blocked_requests_are_not_network_errors() -> None:
    # If it were an httpx error, fetch.py would retry it and the scan would carry on.
    assert not issubclass(RealNetworkBlocked, httpx.HTTPError)
