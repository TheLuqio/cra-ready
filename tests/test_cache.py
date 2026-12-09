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


def test_missing_key_returns_none(cache: ResponseCache) -> None:
    assert cache.get("osv:query:PyPI:requests:2.31.0") is None


def test_stored_value_is_returned(cache: ResponseCache) -> None:
    value = {"vulns": [{"id": "GHSA-j8r2-6x86-q33q", "modified": "2024-01-01T00:00:00Z"}]}

    cache.set("osv:query:PyPI:requests:2.19.0", value)

    assert cache.get("osv:query:PyPI:requests:2.19.0") == value


def test_lists_strings_and_unicode_round_trip(cache: ResponseCache) -> None:
    cache.set("list", [1, "zwei", 3.0])
    cache.set("text", "Masaüstü – ok")

    assert cache.get("list") == [1, "zwei", 3.0]
    assert cache.get("text") == "Masaüstü – ok"


def test_empty_dict_is_a_hit_not_a_miss(cache: ResponseCache) -> None:
    # OSV answers {} for a package with no known vulnerabilities; that must be cached too.
    cache.set("osv:query:PyPI:clean:1.0", {})

    assert cache.get("osv:query:PyPI:clean:1.0") == {}


def test_set_replaces_existing_value(cache: ResponseCache) -> None:
    cache.set("key", {"version": 1})
    cache.set("key", {"version": 2})

    assert cache.get("key") == {"version": 2}


def test_keys_are_independent(cache: ResponseCache) -> None:
    cache.set("a", "first")
    cache.set("b", "second")

    assert cache.get("a") == "first"
    assert cache.get("b") == "second"


def test_entry_is_fresh_just_before_expiry(cache: ResponseCache, clock: FakeClock) -> None:
    cache.set("key", "value")
    clock.now += ONE_DAY - 1

    assert cache.get("key") == "value"


def test_entry_expires_after_max_age(cache: ResponseCache, clock: FakeClock) -> None:
    cache.set("key", "value")
    clock.now += ONE_DAY

    assert cache.get("key") is None


def test_replacing_an_entry_resets_its_age(cache: ResponseCache, clock: FakeClock) -> None:
    cache.set("key", "old")
    clock.now += ONE_DAY - 10
    cache.set("key", "new")
    clock.now += 20

    assert cache.get("key") == "new"


def test_hits_and_stores_are_counted(cache: ResponseCache, clock: FakeClock) -> None:
    assert (cache.hits, cache.stores) == (0, 0)

    cache.get("missing")
    cache.set("key", {"a": 1})
    cache.get("key")
    cache.get("key")
    clock.now += ONE_DAY
    cache.get("key")  # expired: not a hit

    assert (cache.hits, cache.stores) == (2, 1)


def test_none_cannot_be_stored(cache: ResponseCache) -> None:
    with pytest.raises(ValueError, match="None cannot be cached"):
        cache.set("key", None)


def test_values_persist_across_instances(tmp_path: Path, clock: FakeClock) -> None:
    path = tmp_path / "cache.sqlite3"
    with ResponseCache(path, clock=clock) as first:
        first.set("key", {"saved": True})

    with ResponseCache(path, clock=clock) as second:
        assert second.get("key") == {"saved": True}


def test_missing_parent_folders_are_created(tmp_path: Path) -> None:
    path = tmp_path / "a" / "b" / "cache.sqlite3"

    with ResponseCache(path) as cache:
        cache.set("key", "value")

    assert path.is_file()


def test_close_releases_the_connection(tmp_path: Path) -> None:
    cache = ResponseCache(tmp_path / "cache.sqlite3")
    cache.close()

    with pytest.raises(sqlite3.ProgrammingError):
        cache.get("key")


def test_in_memory_cache_works_and_is_not_kept(tmp_path: Path) -> None:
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
