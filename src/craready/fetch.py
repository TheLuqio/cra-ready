"""HTTP transport for osv_client.py and kev.py: JSON requests with one retry (decision D16).

No other module may import this one. Network errors never crash a scan: callers catch
FetchError and record the failure as an error in their result.
"""

import time
from collections.abc import Callable
from typing import Any

import httpx

from craready.config import HTTP_TIMEOUT_SECONDS, RETRY_DELAY_SECONDS, USER_AGENT

Sleep = Callable[[float], None]


class FetchError(Exception):
    """A request failed, after one retry where retrying made sense."""


def make_client() -> httpx.Client:
    """An HTTP client that identifies only the tool and gives up after the timeout."""
    return httpx.Client(headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT_SECONDS)


def get_json(client: httpx.Client, url: str, sleep: Sleep = time.sleep) -> Any:
    """GET `url` and return the decoded JSON body. Raises FetchError."""
    return _send(lambda: client.get(url), url, sleep)


def post_json(client: httpx.Client, url: str, body: Any, sleep: Sleep = time.sleep) -> Any:
    """POST `body` as JSON to `url` and return the decoded JSON body. Raises FetchError."""
    return _send(lambda: client.post(url, json=body), url, sleep)


def _send(send: Callable[[], httpx.Response], url: str, sleep: Sleep) -> Any:
    """Send once, and once more after a pause if the failure may be temporary."""
    problem = ""
    for attempt in (1, 2):
        try:
            response = send()
        except httpx.TransportError as error:  # connection refused, timeout, DNS, ...
            problem = f"{type(error).__name__}: {error}"
        else:
            if response.status_code == 429 or response.status_code >= 500:
                problem = f"HTTP {response.status_code}"
            elif response.is_error:
                raise FetchError(f"{url}: HTTP {response.status_code}")  # retrying will not help
            else:
                return _decode(response, url)
        if attempt == 1:
            sleep(RETRY_DELAY_SECONDS)
    raise FetchError(f"{url}: {problem} (after one retry)")


def _decode(response: httpx.Response, url: str) -> Any:
    try:
        return response.json()
    except ValueError as error:
        raise FetchError(f"{url}: response is not valid JSON") from error
