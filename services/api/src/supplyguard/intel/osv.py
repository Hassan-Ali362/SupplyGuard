"""OSV.dev client: which advisories affect a package version, and their full records.

OSV aggregates GitHub Security Advisories, the OpenSSF malicious-packages feed (MAL-…)
and other databases. Only package names and versions are sent; never repository code.
"""

import json
import re
import time
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx

from supplyguard.config import get_settings
from supplyguard.logging import log

# Ecosystem ids used by SupplyGuard → OSV ecosystem names.
OSV_ECOSYSTEMS = {
    "npm": "npm",
    "pypi": "PyPI",
    "go": "Go",
    "cargo": "crates.io",
    "maven": "Maven",
    "nuget": "NuGet",
    "packagist": "Packagist",
    "rubygems": "RubyGems",
    "pub": "Pub",
    "hex": "Hex",
    "swift": "SwiftURL",
}


def osv_ecosystem(ecosystem: str) -> str:
    """Our id to OSV's. Distribution packages carry the release: "debian:12"."""
    family, _, release = ecosystem.partition(":")
    if family == "debian":
        return f"Debian:{release}"
    if family == "alpine":
        return f"Alpine:v{release}"
    if family == "ubuntu":
        year, _, month = release.partition(".")
        lts = month == "04" and year.isdigit() and int(year) % 2 == 0
        return f"Ubuntu:{release}{':LTS' if lts else ''}"
    return OSV_ECOSYSTEMS[ecosystem]


_BATCH_SIZE = 1000  # querybatch maximum
_MAX_RESPONSE_BYTES = 32 * 1024 * 1024
_ATTEMPTS = 3
_RETRY_STATUS = {429, 500, 502, 503, 504}
_MAX_PAGES = 20

PackageKey = tuple[str, str, str]  # (ecosystem, name, version)
_VULN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")


class OsvUnavailable(Exception):
    """OSV.dev could not be reached or answered with an error. Results are incomplete."""


class OsvClient:
    def __init__(
        self,
        base_url: str | None = None,
        transport: httpx.BaseTransport | None = None,
        cache: Any | None = None,
        cache_ttl: int | None = None,
    ) -> None:
        settings = get_settings()
        self._http = httpx.Client(
            base_url=base_url or settings.osv_api_url,
            timeout=settings.osv_timeout_seconds,
            transport=transport,
            follow_redirects=False,
            headers={"User-Agent": "SupplyGuard", "Accept": "application/json"},
        )
        self._cache = cache
        self._ttl = cache_ttl if cache_ttl is not None else settings.osv_cache_ttl_seconds
        self.requests = 0

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "OsvClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # -- HTTP -------------------------------------------------------------------------

    def _request(self, method: str, url: str, body: Any = None) -> Any:
        last: Exception | None = None
        for attempt in range(_ATTEMPTS):
            if attempt:
                time.sleep(0.5 * 2**attempt)
            try:
                self.requests += 1
                with self._http.stream(method, url, json=body) as resp:
                    if resp.status_code in _RETRY_STATUS:
                        last = OsvUnavailable(f"OSV.dev answered {resp.status_code}")
                        continue
                    if resp.status_code == 404:
                        return None
                    if resp.status_code != 200:
                        raise OsvUnavailable(f"OSV.dev answered {resp.status_code}")
                    chunks: list[bytes] = []
                    size = 0
                    for chunk in resp.iter_bytes():
                        size += len(chunk)
                        if size > _MAX_RESPONSE_BYTES:
                            raise OsvUnavailable("OSV.dev response exceeded the size limit")
                        chunks.append(chunk)
                return json.loads(b"".join(chunks))
            except (httpx.TransportError, json.JSONDecodeError) as exc:
                last = exc
        raise OsvUnavailable(f"OSV.dev request failed: {type(last).__name__}") from last

    # -- Cache ------------------------------------------------------------------------

    def _cache_key(self, pkg: PackageKey) -> str:
        return "osv:q:" + json.dumps(pkg, separators=(",", ":"))

    def _cache_get(self, pkgs: list[PackageKey]) -> dict[PackageKey, list[dict[str, str]]]:
        if self._cache is None or not pkgs:
            return {}
        try:
            values = self._cache.mget([self._cache_key(p) for p in pkgs])
        except Exception:  # the cache is an optimisation; never fail a scan over it
            log.warning("osv.cache_unavailable")
            return {}
        return {p: json.loads(v) for p, v in zip(pkgs, values, strict=True) if v is not None}

    def _cache_put(self, results: dict[PackageKey, list[dict[str, str]]]) -> None:
        if self._cache is None or not results:
            return
        try:
            pipe = self._cache.pipeline()
            for pkg, vulns in results.items():
                pipe.set(self._cache_key(pkg), json.dumps(vulns), ex=self._ttl)
            pipe.execute()
        except Exception:
            log.warning("osv.cache_unavailable")

    # -- API --------------------------------------------------------------------------

    def query(self, packages: Iterable[PackageKey]) -> dict[PackageKey, list[dict[str, str]]]:
        """Return {package: [{"id", "modified"}, …]} for every package given.

        Raises OsvUnavailable if any batch fails, so a partial answer is never mistaken
        for "no known vulnerabilities".
        """
        wanted = sorted(set(packages))
        results = self._cache_get(wanted)
        missing = [p for p in wanted if p not in results]
        fresh: dict[PackageKey, list[dict[str, str]]] = {}
        for start in range(0, len(missing), _BATCH_SIZE):
            batch = missing[start : start + _BATCH_SIZE]
            for pkg, vulns in zip(batch, self._query_batch(batch), strict=True):
                fresh[pkg] = vulns
        self._cache_put(fresh)
        results.update(fresh)
        return results

    def _query_batch(self, batch: list[PackageKey]) -> list[list[dict[str, str]]]:
        found: list[list[dict[str, str]]] = [[] for _ in batch]
        pending: dict[int, str | None] = dict.fromkeys(range(len(batch)))
        for _ in range(_MAX_PAGES):
            if not pending:
                return found
            order = list(pending)
            queries = []
            for i in order:
                eco, name, version = batch[i]
                query: dict[str, Any] = {
                    "package": {"ecosystem": osv_ecosystem(eco), "name": name},
                    "version": version,
                }
                if pending[i]:
                    query["page_token"] = pending[i]
                queries.append(query)
            data = self._request("POST", "/v1/querybatch", {"queries": queries})
            results = (data or {}).get("results")
            if not isinstance(results, list) or len(results) != len(order):
                raise OsvUnavailable("OSV.dev returned a malformed batch response")
            pending = {}
            for i, result in zip(order, results, strict=True):
                for vuln in (result or {}).get("vulns") or []:
                    if isinstance(vuln, dict) and _VULN_ID.match(str(vuln.get("id", ""))):
                        found[i].append({"id": vuln["id"], "modified": vuln.get("modified", "")})
                token = (result or {}).get("next_page_token")
                if token:
                    pending[i] = token
        raise OsvUnavailable("OSV.dev pagination did not finish")

    def vulnerability(self, vuln_id: str) -> dict[str, Any] | None:
        if not _VULN_ID.match(vuln_id):
            raise OsvUnavailable("Refusing to fetch an advisory with an unexpected id")
        data = self._request("GET", f"/v1/vulns/{vuln_id}")
        if data is not None and not (isinstance(data, dict) and data.get("id") == vuln_id):
            raise OsvUnavailable("OSV.dev returned an unexpected advisory record")
        return data

    def vulnerabilities(self, ids: Iterable[str], workers: int = 8) -> dict[str, dict[str, Any]]:
        unique = sorted(set(ids))
        if not unique:
            return {}
        with ThreadPoolExecutor(max_workers=min(workers, len(unique))) as pool:
            records = list(pool.map(self.vulnerability, unique))
        return {i: r for i, r in zip(unique, records, strict=True) if r is not None}
