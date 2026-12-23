"""Public GitHub repository import.

SSRF posture: user input only ever supplies an owner, repository name and optional ref,
each validated against GitHub's own naming rules. Every outbound URL is built by this
module against a fixed host allowlist; redirects are followed manually and only to
allowlisted hosts. No user-supplied URL is ever fetched directly.
"""

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlsplit

import httpx

from supplyguard.config import Settings
from supplyguard.ingestion import IngestionError

_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,255}$")
_ALLOWED_DOWNLOAD_HOSTS = {"codeload.github.com"}
_CHUNK = 1024 * 256


@dataclass(frozen=True)
class GitHubRepoRef:
    owner: str
    repo: str
    ref: str | None = None

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.repo}"


def _valid_ref(ref: str) -> bool:
    return (
        bool(_REF_RE.match(ref))
        and ".." not in ref
        and not ref.startswith(("/", "-"))
        and not ref.endswith(("/", ".lock"))
    )


def parse_github_url(raw: str) -> GitHubRepoRef:
    """Accepts https://github.com/owner/repo[.git][/tree/<ref>] (scheme optional)."""
    text = raw.strip()
    if not text.lower().startswith(("http://", "https://")):
        text = "https://" + text
    parts = urlsplit(text)
    invalid = IngestionError(
        "invalid_url", "Enter a GitHub repository URL like https://github.com/owner/repo"
    )
    if parts.scheme not in ("http", "https") or parts.username or parts.password or parts.port:
        raise invalid
    if (parts.hostname or "").lower() not in ("github.com", "www.github.com"):
        raise invalid

    segments = [s for s in parts.path.split("/") if s]
    if len(segments) < 2:
        raise invalid
    owner, repo = segments[0], segments[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not _OWNER_RE.match(owner) or not _REPO_RE.match(repo) or repo in (".", ".."):
        raise invalid

    ref = None
    if len(segments) > 2:
        if segments[2] != "tree" or len(segments) < 4:
            raise invalid
        ref = "/".join(segments[3:])
        if not _valid_ref(ref):
            raise IngestionError("invalid_url", "The branch, tag or commit in the URL is not valid")
    return GitHubRepoRef(owner=owner, repo=repo, ref=ref)


@dataclass(frozen=True)
class FetchedArchive:
    path: Path
    sha256: str
    size: int
    commit_sha: str
    ref: str


class GitHubClient:
    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None) -> None:
        self.settings = settings
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "SupplyGuard-Scanner",
        }
        if settings.github_token:
            headers["Authorization"] = f"Bearer {settings.github_token}"
        self._api = httpx.Client(
            base_url=settings.github_api_base,
            headers=headers,
            timeout=httpx.Timeout(20.0, connect=10.0),
            follow_redirects=False,
            transport=transport,
        )
        # The download client never carries the API token.
        self._download = httpx.Client(
            headers={"User-Agent": "SupplyGuard-Scanner"},
            timeout=httpx.Timeout(120.0, connect=10.0),
            follow_redirects=False,
            transport=transport,
        )

    def close(self) -> None:
        self._api.close()
        self._download.close()

    def _check(self, resp: httpx.Response, ref: GitHubRepoRef) -> None:
        if resp.status_code == 404:
            raise IngestionError(
                "repo_not_found",
                f"Repository {ref.full_name} was not found, or it is private. "
                "Private repositories need the GitHub App integration, which is not available yet.",
            )
        if resp.status_code in (403, 429) and resp.headers.get("x-ratelimit-remaining") == "0":
            raise IngestionError(
                "github_rate_limited",
                "GitHub API rate limit reached. Try again later, or set SG_GITHUB_TOKEN.",
            )
        if resp.status_code >= 400:
            raise IngestionError(
                "github_error", f"GitHub returned HTTP {resp.status_code} for {ref.full_name}"
            )

    def fetch(self, ref: GitHubRepoRef, dest_dir: Path) -> FetchedArchive:
        owner, repo = quote(ref.owner, safe=""), quote(ref.repo, safe="")
        try:
            meta = self._api.get(f"/repos/{owner}/{repo}")
            self._check(meta, ref)
            info = meta.json()
            if info.get("private"):
                raise IngestionError(
                    "private_repo",
                    "This repository is private. Private repositories need the GitHub App "
                    "integration.",
                )
            if int(info.get("size") or 0) > self.settings.github_max_repo_kb:
                raise IngestionError("repo_too_large", "Repository exceeds the import size limit")

            target_ref = ref.ref or info.get("default_branch") or "HEAD"
            commit = self._api.get(f"/repos/{owner}/{repo}/commits/{quote(target_ref, safe='/')}")
            if commit.status_code in (404, 422):
                raise IngestionError(
                    "ref_not_found", f"Branch, tag or commit {target_ref!r} was not found"
                )
            self._check(commit, ref)
            commit_sha = commit.json()["sha"]
            if not re.fullmatch(r"[0-9a-f]{40}", commit_sha):
                raise IngestionError(
                    "github_error", "GitHub returned an unexpected commit identifier"
                )

            # The zipball endpoint answers with a redirect to codeload.github.com.
            redirect = self._api.get(f"/repos/{owner}/{repo}/zipball/{commit_sha}")
            if redirect.status_code not in (301, 302, 307, 308):
                self._check(redirect, ref)
                raise IngestionError("github_error", "GitHub did not provide a download location")
            location = redirect.headers.get("location", "")
            loc = urlsplit(location)
            if loc.scheme != "https" or (loc.hostname or "") not in _ALLOWED_DOWNLOAD_HOSTS:
                raise IngestionError("github_error", "GitHub redirected to an unexpected host")

            return self._download_archive(location, dest_dir, commit_sha, target_ref)
        except httpx.HTTPError as exc:
            raise IngestionError("github_unreachable", "Could not reach GitHub") from exc

    def _download_archive(
        self, url: str, dest_dir: Path, commit_sha: str, ref: str
    ) -> FetchedArchive:
        dest_dir.mkdir(parents=True, exist_ok=True)
        path = dest_dir / f"github-{commit_sha}.zip"
        digest = hashlib.sha256()
        size = 0
        limit = self.settings.max_upload_bytes
        with self._download.stream("GET", url) as resp:
            if resp.status_code != 200:
                raise IngestionError(
                    "github_error", f"Archive download failed (HTTP {resp.status_code})"
                )
            with path.open("wb") as out:
                for chunk in resp.iter_bytes(_CHUNK):
                    size += len(chunk)
                    if size > limit:
                        out.close()
                        path.unlink(missing_ok=True)
                        raise IngestionError(
                            "repo_too_large", "Repository archive exceeds the size limit"
                        )
                    digest.update(chunk)
                    out.write(chunk)
        return FetchedArchive(
            path=path, sha256=digest.hexdigest(), size=size, commit_sha=commit_sha, ref=ref
        )
