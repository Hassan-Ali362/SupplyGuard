"""Test configuration. Integration tests use a real Postgres database (supplyguard_test)
and Redis DB 15. Run inside the compose stack:  docker compose run --rm api pytest
"""

import json
import os
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path

# Test runs with different shard numbers use separate databases, so they can overlap.
_shard = os.environ.get("SG_TEST_SHARD", "")
_tmp = Path(tempfile.mkdtemp(prefix="sg-tests-"))
_db_url = os.environ.get(
    "SG_DATABASE_URL", "postgresql+psycopg://supplyguard:supplyguard@localhost:5432/supplyguard"
)
os.environ["SG_DATABASE_URL"] = _db_url.rsplit("/", 1)[0] + "/supplyguard_test" + _shard
os.environ["SG_REDIS_URL"] = (
    os.environ.get("SG_REDIS_URL", "redis://localhost:6379/0").rsplit("/", 1)[0]
    + f"/{15 - int(_shard or 0)}"
)
os.environ["SG_STORAGE_ROOT"] = str(_tmp / "storage")
os.environ["SG_WORKSPACE_ROOT"] = str(_tmp / "workspaces")
os.environ["SG_SCANJOBS_ROOT"] = str(_tmp / "scanjobs")
os.environ["SG_TRUST_PROXY_HEADERS"] = "false"
# A real key in .env must never be used, or paid for, by a test.
for _name in ("PROVIDER", "API_KEY", "MODEL", "BASE_URL"):
    os.environ[f"SG_LLM_{_name}"] = ""

import httpx  # noqa: E402
import pytest  # noqa: E402
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, text  # noqa: E402

from supplyguard.db import get_engine  # noqa: E402
from supplyguard.models import Base  # noqa: E402
from supplyguard.security.ratelimit import get_redis  # noqa: E402

ORIGIN = "http://localhost:3000"


@pytest.fixture(scope="session")
def _migrated() -> None:
    """Build the schema through the real migrations, so tests also verify them."""
    if _shard:
        admin = create_engine(_db_url, isolation_level="AUTOCOMMIT")
        name = f"supplyguard_test{int(_shard)}"
        with admin.connect() as conn:
            known = conn.scalar(text("SELECT 1 FROM pg_database WHERE datname = :n"), {"n": name})
            if not known:
                conn.execute(text(f'CREATE DATABASE "{name}"'))
        admin.dispose()
    with get_engine().begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public;"))
    cfg = Config(str(Path(__file__).parent.parent / "alembic.ini"))
    command.upgrade(cfg, "head")
    yield
    shutil.rmtree(_tmp, ignore_errors=True)


@pytest.fixture
def db_clean(_migrated: None) -> None:
    tables = ", ".join(t.name for t in Base.metadata.sorted_tables)
    with get_engine().begin() as conn:
        conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
    get_redis().flushdb()


@pytest.fixture
def inline_scans(monkeypatch: pytest.MonkeyPatch) -> list:
    """Run scans synchronously instead of via Celery. Returns the list of scan ids run."""
    from supplyguard.scanning import dispatch, pipeline

    ran: list = []

    def run_now(scan_id):  # noqa: ANN001
        ran.append(scan_id)
        pipeline.run_scan(scan_id)

    monkeypatch.setattr(dispatch, "enqueue_scan", run_now)
    return ran


class FakeOsv:
    """In-process stand-in for OSV.dev. Tests register advisory records and which
    (name, version) pairs they match; `fail` makes every request answer 503."""

    def __init__(self) -> None:
        self.records: dict[str, dict] = {}
        self.matches: dict[tuple[str, str], list[str]] = {}
        self.fail = False
        self.calls: list[str] = []

    def add(self, record: dict, *matches: tuple[str, str]) -> None:
        self.records[record["id"]] = record
        for match in matches:
            self.matches.setdefault(match, []).append(record["id"])

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(f"{request.method} {request.url.path}")
        if self.fail:
            return httpx.Response(503)
        if request.method == "POST" and request.url.path == "/v1/querybatch":
            results = []
            for q in json.loads(request.content)["queries"]:
                ids = self.matches.get((q["package"]["name"], q["version"]), [])
                vulns = [{"id": i, "modified": self.records[i]["modified"]} for i in ids]
                results.append({"vulns": vulns} if vulns else {})
            return httpx.Response(200, json={"results": results})
        if request.method == "GET" and request.url.path.startswith("/v1/vulns/"):
            record = self.records.get(request.url.path.rsplit("/", 1)[1])
            return httpx.Response(200, json=record) if record else httpx.Response(404)
        return httpx.Response(404)


@pytest.fixture(autouse=True)
def fake_osv(monkeypatch: pytest.MonkeyPatch) -> FakeOsv:
    """No test reaches the real OSV.dev."""
    from supplyguard.intel import osv

    fake = FakeOsv()
    original = osv.OsvClient.__init__

    def init(self, base_url=None, transport=None, cache=None, cache_ttl=None):  # noqa: ANN001
        original(
            self,
            base_url="https://osv.test",
            transport=transport or httpx.MockTransport(fake.handle),
            cache=cache,
            cache_ttl=cache_ttl,
        )

    monkeypatch.setattr(osv.OsvClient, "__init__", init)
    monkeypatch.setattr(osv.time, "sleep", lambda _s: None)
    return fake


class FakePackages:
    """Stands in for the package registries. `npm` maps names to versions to the published
    package.json; a package of the scan that is not listed gets a plain, harmless one."""

    def __init__(self) -> None:
        self.npm: dict[str, dict[str, dict]] = {}
        self.poms: dict[str, str] = {}  # "group:artifact:version" -> POM on Maven Central
        self.calls: list[str] = []
        self.answer: httpx.Response | None = None

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(str(request.url))
        if self.answer is not None:
            return self.answer
        path = request.url.path
        if request.url.host == "repo1.maven.org" and path.endswith("/maven-metadata.xml"):
            *group, artifact, _ = path.removeprefix("/maven2/").split("/")
            name = f"{'.'.join(group)}:{artifact}:"
            found = [key.removeprefix(name) for key in self.poms if key.startswith(name)]
            text = "".join(f"<version>{v}</version>" for v in found)
            return httpx.Response(200 if found else 404, text=f"<metadata>{text}</metadata>")
        if request.url.host == "repo1.maven.org":
            *group, artifact, version, _ = path.removeprefix("/maven2/").split("/")
            pom = self.poms.get(f"{'.'.join(group)}:{artifact}:{version}")
            return httpx.Response(404) if pom is None else httpx.Response(200, text=pom)
        if request.url.host == "pypi.org":
            return httpx.Response(200, json={"info": {"summary": "x"}, "urls": []})
        if path.startswith("/-/package/"):
            return httpx.Response(200, json={})
        name, _, version = path[1:].rpartition("/")
        if request.url.host != "registry.npmjs.org" or not name:
            return httpx.Response(200, json={"versions": self.npm.get(path[1:], {})})
        plain = {"description": "x", "repository": "https://example.test"}
        found = self.npm.get(name, {version: {}}).get(version)
        return httpx.Response(404) if found is None else httpx.Response(200, json=plain | found)


@pytest.fixture(autouse=True)
def fake_packages(monkeypatch: pytest.MonkeyPatch) -> FakePackages:
    """No test reaches a real registry."""
    from supplyguard.scanning import analysis, packages
    from supplyguard.simulation.registry import Registry

    fake = FakePackages()
    for module in (analysis, packages):
        monkeypatch.setattr(
            module,
            "open_registry",
            lambda: Registry(transport=httpx.MockTransport(fake.handle), budget=10_000),
        )
    return fake


class FakeScanner:
    """Stands in for the scanner container. By default the tools succeed and find
    nothing; tests set `secrets`, `code`, `components` or `fail` ({tool: ToolResult})."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.secrets: list[dict] = []
        self.code: list[dict] = []
        self.code_extra: dict = {}
        self.components: list[dict] = []
        self.fail: dict = {}

    @contextmanager
    def run_tool(self, tool, scan_id, name):  # noqa: ANN001, ANN201
        from supplyguard.scanning.toolrunner import ToolResult

        if tool in self.fail:
            yield self.fail[tool]
            return
        if tool == "gitleaks":
            data = {"findings": self.secrets, "total": len(self.secrets)}
            yield ToolResult("ok", None, "test", data, self.directory)
            return
        if tool == "semgrep":
            data = {"findings": self.code, "total": len(self.code), "files_scanned": 2}
            yield ToolResult("ok", None, "test", data | self.code_extra, self.directory)
            return
        cyclonedx = {"bomFormat": "CycloneDX", "components": self.components}
        (self.directory / "cyclonedx.json").write_text(json.dumps(cyclonedx), "utf-8")
        (self.directory / "spdx.json").write_text('{"spdxVersion": "SPDX-2.3"}', "utf-8")
        yield ToolResult("ok", None, "test", {}, self.directory)


@pytest.fixture(autouse=True)
def fake_scanner(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeScanner:
    from supplyguard.scanning import scanners

    fake = FakeScanner(tmp_path)
    monkeypatch.setattr(scanners, "run_tool", fake.run_tool)
    return fake


@pytest.fixture
def client(db_clean: None, inline_scans: list) -> TestClient:
    from supplyguard.api.main import create_app

    return TestClient(create_app(), headers={"Origin": ORIGIN})


def register(client: TestClient, email: str = "dev@example.com", name: str = "Dev") -> dict:
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "correct-horse-battery", "display_name": name},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()
