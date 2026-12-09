"""SQLite cache for API responses, so repeated scans are fast. See docs/decisions.md D11."""

import json
import sqlite3
import time
from collections.abc import Callable
from pathlib import Path
from types import TracebackType
from typing import Any, Self

from craready.config import CACHE_MAX_AGE_SECONDS

_CREATE_TABLE = """
    CREATE TABLE IF NOT EXISTS entries (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        fetched_at REAL NOT NULL
    )
"""


class ResponseCache:
    """Key-value store of JSON values that expire after `max_age_seconds`.

    With `path=None` the store lives in memory and is lost on close: the fallback when the
    cache file cannot be used. Opening a damaged file raises `sqlite3.Error` or `OSError`.
    """

    def __init__(
        self,
        path: Path | None,
        max_age_seconds: float = CACHE_MAX_AGE_SECONDS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if path is None:
            self._connection = sqlite3.connect(":memory:")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._connection = sqlite3.connect(path)
        try:
            self._connection.execute(_CREATE_TABLE)
        except sqlite3.Error:
            self._connection.close()
            raise
        self._max_age_seconds = max_age_seconds
        self._clock = clock
        self.hits = 0  # values returned from the cache, for the report's provenance
        self.stores = 0  # values stored, i.e. fetched fresh from the network

    def get(self, key: str) -> Any | None:
        """Return the cached value for `key`, or None if it is missing or expired."""
        row = self._connection.execute(
            "SELECT value, fetched_at FROM entries WHERE key = ?", (key,)
        ).fetchone()
        if row is None:
            return None
        value, fetched_at = row
        if self._clock() - fetched_at >= self._max_age_seconds:
            return None
        self.hits += 1
        return json.loads(value)

    def set(self, key: str, value: Any) -> None:
        """Store `value` (anything JSON can encode except None) under `key`."""
        if value is None:
            raise ValueError("None cannot be cached: get() uses None to mean 'not cached'")
        with self._connection:  # commits the transaction
            self._connection.execute(
                "INSERT OR REPLACE INTO entries (key, value, fetched_at) VALUES (?, ?, ?)",
                (key, json.dumps(value), self._clock()),
            )
        self.stores += 1

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()
