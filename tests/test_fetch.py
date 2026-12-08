import httpx
import pytest

from craready import config
from craready.fetch import FetchError, get_json, make_client, post_json

URL = "https://example.org/data"


class Server:
    """Answers with a queue of responses or exceptions, then with `{"ok": true}`."""

    def __init__(self, *queued: httpx.Response | Exception) -> None:
        self.queued = list(queued)
        self.calls = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        if self.queued:
            item = self.queued.pop(0)
            if isinstance(item, Exception):
                raise item
            return item
        return httpx.Response(200, json={"ok": True})

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self))


@pytest.fixture
def pauses() -> list[float]:
    return []


def test_success_needs_one_request(pauses: list[float]) -> None:
    server = Server()

    assert get_json(server.client(), URL, pauses.append) == {"ok": True}
    assert server.calls == 1
    assert pauses == []


def test_post_sends_json_body(pauses: list[float]) -> None:
    seen: list[bytes] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.content)
        return httpx.Response(200, json={"ok": True})

    client = httpx.Client(transport=httpx.MockTransport(handler))

    assert post_json(client, URL, {"queries": []}, pauses.append) == {"ok": True}
    assert seen == [b'{"queries":[]}']


@pytest.mark.parametrize("status", [429, 500, 503])
def test_temporary_error_is_retried_once(status: int, pauses: list[float]) -> None:
    server = Server(httpx.Response(status))

    assert get_json(server.client(), URL, pauses.append) == {"ok": True}
    assert server.calls == 2
    assert pauses == [config.RETRY_DELAY_SECONDS]


def test_connection_error_is_retried_once(pauses: list[float]) -> None:
    server = Server(httpx.ConnectError("connection refused"))

    assert get_json(server.client(), URL, pauses.append) == {"ok": True}
    assert server.calls == 2


def test_two_failures_raise_fetch_error(pauses: list[float]) -> None:
    server = Server(httpx.ReadTimeout("timed out"), httpx.Response(503))

    with pytest.raises(FetchError, match=r"HTTP 503 \(after one retry\)"):
        get_json(server.client(), URL, pauses.append)
    assert server.calls == 2
    assert pauses == [config.RETRY_DELAY_SECONDS]


def test_two_connection_errors_name_the_problem(pauses: list[float]) -> None:
    server = Server(httpx.ConnectError("refused"), httpx.ConnectError("refused"))

    with pytest.raises(FetchError, match="ConnectError: refused"):
        get_json(server.client(), URL, pauses.append)


def test_client_error_is_not_retried(pauses: list[float]) -> None:
    server = Server(httpx.Response(404))

    with pytest.raises(FetchError, match="HTTP 404"):
        get_json(server.client(), URL, pauses.append)
    assert server.calls == 1
    assert pauses == []


def test_invalid_json_raises_fetch_error(pauses: list[float]) -> None:
    server = Server(httpx.Response(200, text="<html>not json</html>"))

    with pytest.raises(FetchError, match="not valid JSON"):
        get_json(server.client(), URL, pauses.append)


def test_client_identifies_only_the_tool() -> None:
    with make_client() as client:
        assert client.headers["User-Agent"] == "craready/0.1.0"
        assert client.timeout.read == config.HTTP_TIMEOUT_SECONDS
