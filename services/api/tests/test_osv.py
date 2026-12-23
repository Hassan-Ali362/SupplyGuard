"""OSV.dev client: batching, pagination, retries, caching and failure handling."""

import json

import httpx
import pytest

from supplyguard.intel.osv import OsvClient, OsvUnavailable


class DictCache:
    def __init__(self) -> None:
        self.data: dict[str, str] = {}

    def mget(self, keys: list[str]) -> list[str | None]:
        return [self.data.get(k) for k in keys]

    def pipeline(self) -> "DictCache":
        return self

    def set(self, key: str, value: str, ex: int) -> None:
        self.data[key] = value

    def execute(self) -> None:
        pass


def _client(handler, cache=None) -> OsvClient:  # noqa: ANN001
    return OsvClient(transport=httpx.MockTransport(handler), cache=cache)


def test_batches_of_at_most_1000_and_follows_page_tokens() -> None:
    sizes: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        queries = json.loads(request.content)["queries"]
        sizes.append(len(queries))
        results = []
        for q in queries:
            if q["package"]["name"] == "p0" and "page_token" not in q:
                results.append(
                    {"vulns": [{"id": "GHSA-1", "modified": "x"}], "next_page_token": "t"}
                )
            elif q["package"]["name"] == "p0":
                assert q["page_token"] == "t"
                results.append({"vulns": [{"id": "GHSA-2", "modified": "y"}]})
            else:
                results.append({})
        return httpx.Response(200, json={"results": results})

    packages = [("npm", f"p{i}", "1.0.0") for i in range(1500)]
    with _client(handler) as client:
        result = client.query(packages)
    assert sizes == [1000, 1, 500]  # the follow-up page only re-asks for p0
    assert [v["id"] for v in result[("npm", "p0", "1.0.0")]] == ["GHSA-1", "GHSA-2"]
    assert result[("npm", "p1", "1.0.0")] == []


def test_retries_transient_errors_then_succeeds() -> None:
    attempts = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        if len(attempts) < 3:
            return httpx.Response(503)
        return httpx.Response(200, json={"results": [{}]})

    with _client(handler) as client:
        assert client.query([("npm", "a", "1.0.0")]) == {("npm", "a", "1.0.0"): []}
    assert len(attempts) == 3


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(503),
        httpx.Response(400, json={"code": 3}),
        httpx.Response(200, json={"results": []}),  # wrong length
        httpx.Response(200, content=b"<html>"),
    ],
)
def test_failures_raise_instead_of_returning_no_vulnerabilities(response: httpx.Response) -> None:
    with _client(lambda _r: response) as client, pytest.raises(OsvUnavailable):
        client.query([("npm", "a", "1.0.0")])


def test_network_errors_raise() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down", request=request)

    with _client(handler) as client, pytest.raises(OsvUnavailable):
        client.query([("npm", "a", "1.0.0")])


def test_cache_avoids_repeat_queries() -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(len(json.loads(request.content)["queries"]))
        return httpx.Response(
            200, json={"results": [{"vulns": [{"id": "GHSA-1", "modified": "m"}]}]}
        )

    cache = DictCache()
    with _client(handler, cache) as client:
        first = client.query([("npm", "a", "1.0.0")])
        second = client.query([("npm", "a", "1.0.0")])
    assert first == second and calls == [1]


def test_vulnerability_lookup_validates_ids_and_records() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/vulns/GHSA-ok":
            return httpx.Response(200, json={"id": "GHSA-ok"})
        if request.url.path == "/v1/vulns/GHSA-wrong":
            return httpx.Response(200, json={"id": "GHSA-other"})
        return httpx.Response(404)

    with _client(handler) as client:
        assert client.vulnerabilities(["GHSA-ok", "GHSA-gone"]) == {"GHSA-ok": {"id": "GHSA-ok"}}
        with pytest.raises(OsvUnavailable):
            client.vulnerability("GHSA-wrong")
        with pytest.raises(OsvUnavailable):
            client.vulnerability("../../admin")
