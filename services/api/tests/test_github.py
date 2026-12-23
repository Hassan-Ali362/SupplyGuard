from pathlib import Path

import httpx
import pytest

from supplyguard.config import Settings
from supplyguard.ingestion import IngestionError
from supplyguard.ingestion.github import GitHubClient, GitHubRepoRef, parse_github_url
from tests.zipfactory import build_zip

SHA = "a" * 40


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/expressjs/express", GitHubRepoRef("expressjs", "express")),
        ("github.com/expressjs/express.git", GitHubRepoRef("expressjs", "express")),
        ("https://www.github.com/a-b/c.d_e/", GitHubRepoRef("a-b", "c.d_e")),
        ("https://github.com/o/r/tree/feature/x-1", GitHubRepoRef("o", "r", "feature/x-1")),
        ("  https://github.com/o/r?tab=readme  ", GitHubRepoRef("o", "r")),
    ],
)
def test_parse_valid(url: str, expected: GitHubRepoRef) -> None:
    assert parse_github_url(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "https://gitlab.com/o/r",
        "https://github.com.evil.com/o/r",
        "https://evil.com/github.com/o/r",
        "https://user:pw@github.com/o/r",
        "https://github.com:8443/o/r",
        "http://169.254.169.254/latest/meta-data",
        "file:///etc/passwd",
        "https://github.com/onlyowner",
        "https://github.com/o/..",
        "https://github.com/-bad/r",
        "https://github.com/o/r/blob/main/x",
        "https://github.com/o/r/tree/../../x",
        "https://github.com/o/r/tree/a..b",
    ],
)
def test_parse_rejects(url: str) -> None:
    with pytest.raises(IngestionError):
        parse_github_url(url)


def _transport(
    location: str = f"https://codeload.github.com/o/r/legacy.zip/{SHA}", meta: dict | None = None
) -> httpx.MockTransport:
    archive = build_zip({f"o-r-{SHA[:7]}/package.json": "{}"})

    def handler(request: httpx.Request) -> httpx.Response:
        host, path = request.url.host, request.url.path
        if host == "api.github.com" and path == "/repos/o/r":
            return httpx.Response(
                200, json=meta or {"private": False, "size": 10, "default_branch": "main"}
            )
        if host == "api.github.com" and path == "/repos/o/r/commits/main":
            return httpx.Response(200, json={"sha": SHA})
        if host == "api.github.com" and path == f"/repos/o/r/zipball/{SHA}":
            return httpx.Response(302, headers={"location": location})
        if host == "codeload.github.com":
            assert "authorization" not in request.headers  # token never leaves api.github.com
            return httpx.Response(200, content=archive)
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def test_fetch_downloads_pinned_commit(tmp_path: Path) -> None:
    client = GitHubClient(Settings(github_token="t0ken"), transport=_transport())
    fetched = client.fetch(GitHubRepoRef("o", "r"), tmp_path)
    assert fetched.commit_sha == SHA
    assert fetched.ref == "main"
    assert fetched.path.read_bytes().startswith(b"PK")


def test_redirect_to_unexpected_host_is_refused(tmp_path: Path) -> None:
    client = GitHubClient(Settings(), transport=_transport(location="https://169.254.169.254/x"))
    with pytest.raises(IngestionError, match="unexpected host"):
        client.fetch(GitHubRepoRef("o", "r"), tmp_path)


def test_private_repo_refused(tmp_path: Path) -> None:
    client = GitHubClient(Settings(), transport=_transport(meta={"private": True, "size": 1}))
    with pytest.raises(IngestionError) as exc:
        client.fetch(GitHubRepoRef("o", "r"), tmp_path)
    assert exc.value.code == "private_repo"


def test_missing_repo(tmp_path: Path) -> None:
    client = GitHubClient(Settings(), transport=_transport())
    with pytest.raises(IngestionError) as exc:
        client.fetch(GitHubRepoRef("o", "missing"), tmp_path)
    assert exc.value.code == "repo_not_found"
