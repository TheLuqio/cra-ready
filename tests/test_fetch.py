import httpx
import pytest

from craready import config
from craready.fetch import FetchError, get_json, make_client, post_json

URL = "https://example.org/data"


class Server:
    """Answers with a queue of responses or exceptions, then with `{"ok": true}`."""

    def __init__(self, *queued: httpx.Response | Exception) -> None:
        self.queued = list(queued)
        self.bodies: list[bytes] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.bodies.append(request.content)
        if self.queued:
            item = self.queued.pop(0)
            if isinstance(item, Exception):
                raise item
            return item
        return httpx.Response(200, json={"ok": True})

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self))


@pytest.mark.parametrize(
    ("queued", "requests", "pauses"),
    [
        ([], 1, []),
        ([httpx.Response(429)], 2, [config.RETRY_DELAY_SECONDS]),
        ([httpx.Response(500)], 2, [config.RETRY_DELAY_SECONDS]),
        ([httpx.Response(503)], 2, [config.RETRY_DELAY_SECONDS]),
        ([httpx.ConnectError("refused")], 2, [config.RETRY_DELAY_SECONDS]),
    ],
)
def test_success_and_one_retry(queued: list, requests: int, pauses: list[float]) -> None:
    server, slept = Server(*queued), []

    assert get_json(server.client(), URL, slept.append) == {"ok": True}
    assert (len(server.bodies), slept) == (requests, pauses)


def test_post_sends_json_body() -> None:
    server = Server()

    assert post_json(server.client(), URL, {"queries": []}, lambda _: None) == {"ok": True}
    assert server.bodies == [b'{"queries":[]}']


@pytest.mark.parametrize(
    ("queued", "message", "requests"),
    [
        ([httpx.ReadTimeout("timed out"), httpx.Response(503)], r"HTTP 503 \(after one retry\)", 2),
        ([httpx.ConnectError("refused")] * 2, "ConnectError: refused", 2),
        ([httpx.Response(404)], "HTTP 404", 1),  # a client error is not retried
        ([httpx.Response(200, text="<html>not json</html>")], "not valid JSON", 1),
    ],
)
def test_failures_raise_fetch_error(queued: list, message: str, requests: int) -> None:
    server = Server(*queued)

    with pytest.raises(FetchError, match=message):
        get_json(server.client(), URL, lambda _: None)
    assert len(server.bodies) == requests


def test_client_identifies_only_the_tool() -> None:
    with make_client() as client:
        assert client.headers["User-Agent"] == "craready/0.1.0"
        assert client.timeout.read == config.HTTP_TIMEOUT_SECONDS
