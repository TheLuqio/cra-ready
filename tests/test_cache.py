import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from craready.cache import ResponseCache

ONE_DAY = 24 * 60 * 60


class FakeClock:
    """A clock the test moves by hand, so expiry can be tested without waiting."""

    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def cache(tmp_path: Path, clock: FakeClock) -> Iterator[ResponseCache]:
    with ResponseCache(tmp_path / "cache.sqlite3", max_age_seconds=ONE_DAY, clock=clock) as c:
        yield c


@pytest.mark.parametrize(
    "value",
    [
        {"vulns": [{"id": "GHSA-j8r2-6x86-q33q"}]},
        {},  # OSV's answer for a package without vulnerabilities is a hit, not a miss
        [1, "zwei", 3.0],
        "Masaüstü – ok",
    ],
)
def test_values_round_trip(cache: ResponseCache, value: object) -> None:
    cache.set("key", value)
    cache.set("other", "independent")

    assert cache.get("key") == value
    assert cache.get("missing") is None


def test_expiry_replacement_and_counts(cache: ResponseCache, clock: FakeClock) -> None:
    cache.set("key", "old")
    clock.now += ONE_DAY - 10
    cache.set("key", "new")  # replacing resets the age
    clock.now += ONE_DAY - 1
    assert cache.get("key") == "new"  # fresh just before expiry
    clock.now += 1
    assert cache.get("key") is None  # expired: not a hit

    assert (cache.hits, cache.stores) == (1, 2)


def test_none_cannot_be_stored(cache: ResponseCache) -> None:
    with pytest.raises(ValueError, match="None cannot be cached"):
        cache.set("key", None)


def test_file_is_created_and_kept(tmp_path: Path) -> None:
    path = tmp_path / "a" / "b" / "cache.sqlite3"
    with ResponseCache(path) as first:
        first.set("key", {"saved": True})

    with ResponseCache(path) as second:
        assert second.get("key") == {"saved": True}
    with pytest.raises(sqlite3.ProgrammingError):  # closed by the with block
        second.get("key")


def test_in_memory_cache_works_and_is_not_kept() -> None:
    with ResponseCache(None) as memory:
        memory.set("key", [1, 2])
        assert memory.get("key") == [1, 2]

    with ResponseCache(None) as fresh:
        assert fresh.get("key") is None


def test_damaged_cache_file_raises_on_open(tmp_path: Path) -> None:
    damaged = tmp_path / "cache.sqlite3"
    damaged.write_bytes(b"this is not an SQLite database, just some text" * 20)

    with pytest.raises(sqlite3.DatabaseError):
        ResponseCache(damaged)
