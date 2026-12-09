"""Fake OSV.dev and CISA servers for tests: they answer from the recorded fixtures.

No test ever reaches the real network; see tests/fixtures/README.md for the recordings.
"""

import json
from pathlib import Path
from typing import Any

import httpx

FIXTURES = Path(__file__).parent / "fixtures"
OSV = FIXTURES / "osv"
KEV_FIXTURE = FIXTURES / "kev" / "kev_trimmed.json"


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


class FakeOsv:
    """Answers OSV API requests from the recorded fixtures and counts every request.

    Tests can queue failures per URL path; queued items are used before normal answers.
    """

    def __init__(self) -> None:
        self.results: dict[tuple[str, str, str], dict[str, Any]] = {}
        for name in ("querybatch", "querybatch_kev"):
            queries = load(OSV / f"{name}_request.json")["queries"]
            results = load(OSV / f"{name}_response.json")["results"]
            for query, result in zip(queries, results, strict=True):
                package = query["package"]
                key = (package["ecosystem"], package["name"], query["version"])
                self.results[key] = result
        self.requests: list[httpx.Request] = []
        self.failures: dict[str, list[httpx.Response | Exception]] = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        queued = self.failures.get(request.url.path)
        if queued:
            item = queued.pop(0)
            if isinstance(item, Exception):
                raise item
            return item
        if request.url.path == "/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            return httpx.Response(200, json={"results": [self.answer(q) for q in queries]})
        advisory_file = OSV / "vulns" / f"{request.url.path.removeprefix('/v1/vulns/')}.json"
        if advisory_file.is_file():
            return httpx.Response(200, content=advisory_file.read_bytes())
        return httpx.Response(404, json={"message": "Bug not found"})

    def answer(self, query: dict[str, Any]) -> dict[str, Any]:
        package = query["package"]
        return self.results.get((package["ecosystem"], package["name"], query["version"]), {})

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self))

    def batch_requests(self) -> list[dict[str, Any]]:
        return [json.loads(r.content) for r in self.requests if r.url.path == "/v1/querybatch"]

    def advisory_requests(self) -> list[str]:
        return [r.url.path for r in self.requests if r.url.path.startswith("/v1/vulns/")]


class FakeCisa:
    """Serves the trimmed KEV fixture, or queued responses first, and counts requests."""

    def __init__(self) -> None:
        self.queued: list[httpx.Response | Exception] = []
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.queued:
            item = self.queued.pop(0)
            if isinstance(item, Exception):
                raise item
            return item
        return httpx.Response(200, content=KEV_FIXTURE.read_bytes())

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self))


class FakeInternet:
    """One transport for both fakes, routed by host, like the single client the scanner uses."""

    def __init__(self) -> None:
        self.osv = FakeOsv()
        self.cisa = FakeCisa()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.osv.dev":
            return self.osv(request)
        if request.url.host == "www.cisa.gov":
            return self.cisa(request)
        raise AssertionError(f"unexpected request to {request.url}")

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self))

    def request_count(self) -> int:
        return len(self.osv.requests) + len(self.cisa.requests)
