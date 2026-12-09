"""Tests never touch the real cache file or the real network (see tests/conftest.py)."""

from pathlib import Path

import httpx
import pytest
from conftest import REAL_CACHE_PATH, RealNetworkBlocked, _state
from typer.testing import CliRunner

from craready import cli, config, fetch

PROJECTS = Path(__file__).parent / "fixtures" / "projects"


def test_the_real_cache_path_is_the_users_home_folder() -> None:
    assert Path.home() / ".cache" / "craready" / "cache.sqlite3" == REAL_CACHE_PATH


def test_every_test_gets_a_temporary_default_cache(no_real_cache_or_network: Path) -> None:
    assert config.CACHE_PATH == cli.CACHE_PATH == no_real_cache_or_network
    assert config.CACHE_PATH != REAL_CACHE_PATH


def test_the_real_client_refuses_requests() -> None:
    for make_client in (fetch.make_client, cli.make_client):
        with make_client() as client, pytest.raises(RealNetworkBlocked):
            client.get("https://api.osv.dev/v1/vulns/GHSA-2m8v-572m-ff2v")


def test_a_scan_without_the_fakes_stops_loudly(
    no_real_cache_or_network: Path, tmp_path: Path
) -> None:
    # A CLI test that forgot the fake servers must fail, not quietly report "incomplete".
    result = CliRunner().invoke(
        cli.app, ["scan", str(PROJECTS / "clean"), "--output-dir", str(tmp_path / "out")]
    )

    assert isinstance(result.exception, RealNetworkBlocked)
    assert no_real_cache_or_network.exists()  # the temporary cache was the one used


def test_invalid_input_creates_no_cache_file(no_real_cache_or_network: Path) -> None:
    result = CliRunner().invoke(cli.app, ["scan", "nowhere"])

    assert result.exit_code == 2
    assert not no_real_cache_or_network.parent.exists()


def test_the_session_guard_sees_a_change(tmp_path: Path) -> None:
    path = tmp_path / "cache.sqlite3"
    assert _state(path) is None

    path.write_bytes(b"one")
    first = _state(path)
    path.write_bytes(b"two, longer")

    assert first is not None
    assert _state(path) != first


def test_blocked_requests_are_not_network_errors() -> None:
    # If it were an httpx error, fetch.py would retry it and the scan would carry on.
    assert not issubclass(RealNetworkBlocked, httpx.HTTPError)
