"""Read-only clients for the public package registries.

Only fixed hosts are contacted and only package names and versions are sent. Package
files are never downloaded: everything here is the registries' own metadata.
"""

import contextlib
import json
import re
import threading
import time
import zlib
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

import httpx
from packaging.markers import Marker, default_environment
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from supplyguard.deps.golang import parse_go_mod
from supplyguard.deps.model import LockfileError
from supplyguard.ecosystems import SIMULATED
from supplyguard.intel import semver
from supplyguard.simulation import ranges
from supplyguard.simulation.declared import pub_spec, swift_requirements

_MAX_BYTES = 40 * 1024 * 1024
_NAMES = {
    "npm": re.compile(r"^(@[a-z0-9~-][a-z0-9._~-]*/)?[A-Za-z0-9~_-][A-Za-z0-9._~-]*$"),
    "pypi": re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$"),
    "cargo": re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$"),
    "go": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~/-]*$"),
    "maven": re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.-]*$"),
}
_NAMES |= {
    "packagist": re.compile(r"^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*$"),
    "rubygems": re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$"),
    "pub": re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$"),
    "hex": re.compile(r"^[a-z][a-z0-9_]*$"),
    # Swift has no registry: a package is its Git repository, and only GitHub is asked.
    "swift": re.compile(r"^github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"),
    "nuget": re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$"),
}
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+!_-]{0,127}$")


class RegistryUnavailable(Exception):
    """The registry could not be reached; nothing can be concluded."""


class PackageNotFound(Exception):
    """The registry answered that there is no such package or version."""


@dataclass(frozen=True)
class Requires:
    name: str
    spec: str | None
    kind: str = "prod"  # prod | optional | peer
    # Only used with an optional feature or extra, so it may not be installed at all.
    conditional: bool = False


@dataclass
class Release:
    name: str
    version: str
    requires: list[Requires] = field(default_factory=list)
    runtime: str | None = None  # e.g. "node >=18"
    deprecated: str | None = None
    install_script: bool = False
    # Composer: packages this one stands in for, and ones it refuses to be installed with.
    provides: dict[str, str] = field(default_factory=dict)
    conflicts: dict[str, str] = field(default_factory=dict)
    # NuGet: what it needs per target framework; None if it does not say what it supports.
    groups: dict[str, list[Requires]] | None = None
    listed: bool = True
    license: str | None = None
    # npm: packages that come inside the download, in versions the registry does not name.
    contains: frozenset[str] = frozenset()


@dataclass
class Listing:
    versions: list[str]  # ascending, without withdrawn (yanked) ones
    latest: str | None


class NotSimulated(PackageNotFound):
    """Versions of this ecosystem's packages cannot be looked up or resolved here."""


def valid_name(ecosystem: str, name: str) -> bool:
    pattern = _NAMES.get(ecosystem)
    return bool(pattern and len(name) <= 214 and pattern.match(name) and ".." not in name)


def _text(value: Any, limit: int = 300) -> str | None:
    return value[:limit] if isinstance(value, str) and value else None


class Registry:
    """Caches per instance, so one simulation sees each package once."""

    def __init__(self, transport: httpx.BaseTransport | None = None, budget: int = 600) -> None:
        self._http = httpx.Client(
            timeout=20,
            transport=transport,
            follow_redirects=False,
            headers={"User-Agent": "SupplyGuard"},
        )
        self._cache: dict[tuple[str, ...], Any] = {}
        self._lock = threading.Lock()
        self.budget = budget  # requests left

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "Registry":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _get(self, url: str, accept: str = "application/json", moved: bool = False) -> bytes:
        """`moved`: follow one redirect within the same host, for renamed repositories."""
        for attempt in range(3):
            if attempt:
                time.sleep(0.4 * 2**attempt)
            with self._lock:
                if self.budget <= 0:
                    raise RegistryUnavailable("too many packages to look up")
                self.budget -= 1
            try:
                with self._http.stream("GET", url, headers={"Accept": accept}) as resp:
                    if resp.status_code in (404, 410, 451):
                        raise PackageNotFound(url)
                    if moved and resp.status_code in (301, 302, 307, 308):
                        there = resp.url.join(resp.headers.get("Location", ""))
                        if (there.scheme, there.host) == ("https", resp.url.host):
                            return self._get(str(there), accept)
                    if resp.status_code != 200:
                        continue
                    chunks, size = [], 0
                    for chunk in resp.iter_bytes():
                        size += len(chunk)
                        if size > _MAX_BYTES:
                            raise RegistryUnavailable("the registry's answer is too large")
                        chunks.append(chunk)
                    return b"".join(chunks)
            except httpx.HTTPError:
                continue
        raise RegistryUnavailable("the package registry did not answer")

    def _json(self, url: str, accept: str = "application/json") -> dict[str, Any]:
        try:
            data = json.loads(self._get(url, accept))
        except ValueError as exc:
            raise RegistryUnavailable("the registry sent an unreadable answer") from exc
        if not isinstance(data, dict):
            raise RegistryUnavailable("the registry sent an unexpected answer")
        return data

    def _cached(self, key: tuple[str, ...], load) -> Any:  # noqa: ANN001
        with self._lock:
            hit = self._cache.get(key)
        if hit is None:
            try:
                hit = load()
            except PackageNotFound as exc:
                hit = exc
            with self._lock:
                self._cache[key] = hit
        if isinstance(hit, PackageNotFound):
            raise hit
        return hit

    # -- Public interface --------------------------------------------------------------

    def listing(self, ecosystem: str, name: str) -> Listing:
        if ecosystem not in SIMULATED:
            raise NotSimulated(name)
        if not valid_name(ecosystem, name):
            raise PackageNotFound(name)
        load = {
            "npm": self._npm_listing,
            "pypi": self._pypi_listing,
            "cargo": self._cargo_listing,
            "go": self._go_listing,
            "maven": self._maven_listing,
            "packagist": self._packagist_listing,
            "rubygems": self._gem_listing,
            "nuget": self._nuget_listing,
            "pub": self._pub_listing,
            "hex": self._hex_listing,
            "swift": lambda n: _listing("swift", self._swift_tags(n)),
        }[ecosystem]
        listing: Listing = self._cached(("list", ecosystem, name), lambda: load(name))
        return listing

    def release(self, ecosystem: str, name: str, version: str) -> Release:
        if not valid_name(ecosystem, name) or not _VERSION.match(version):
            raise PackageNotFound(name)
        load = {
            "npm": self._npm_release,
            "pypi": self._pypi_release,
            "cargo": self._cargo_release,
            "go": self._go_release,
            "maven": self._maven_release,
            "packagist": self._packagist_release,
            "rubygems": self._gem_release,
            "nuget": self._nuget_release,
            "pub": self._pub_release,
            "hex": self._hex_release,
            "swift": self._swift_release,
        }[ecosystem]
        release: Release = self._cached(
            ("release", ecosystem, name, version), lambda: load(name, version)
        )
        return release

    def best(self, ecosystem: str, name: str, spec: str | None) -> str | None:
        """The version a package manager would normally pick for a range."""
        listing = self.listing(ecosystem, name)
        if ecosystem == "go":
            return spec  # Go uses the lowest version that satisfies everyone
        if spec is None:
            return listing.latest
        if listing.latest and ranges.satisfies(ecosystem, listing.latest, spec):
            return listing.latest
        fitting = [v for v in listing.versions if ranges.satisfies(ecosystem, v, spec)]
        stable = [v for v in fitting if not ranges.is_prerelease(ecosystem, v)]
        return (stable or fitting or [None])[-1]

    def warm(self, ecosystem: str, names: Iterable[str]) -> None:
        """Fetch several listings at once. Failures surface when they are used."""

        def fetch(name: str) -> None:
            with contextlib.suppress(RegistryUnavailable, PackageNotFound):
                self.listing(ecosystem, name)

        wanted = [n for n in set(names) if ("list", ecosystem, n) not in self._cache]
        if len(wanted) > 1:
            with ThreadPoolExecutor(max_workers=min(8, len(wanted))) as pool:
                list(pool.map(fetch, wanted))

    def license(self, ecosystem: str, name: str, version: str) -> str | None:
        """Best effort: None means unknown."""
        try:
            if ecosystem == "npm":
                doc = self._json(f"{_npm_url(name)}/{quote(version, safe='')}")
                value = doc.get("license")
                return _text(value.get("type") if isinstance(value, dict) else value, 256)
            if ecosystem == "pypi":
                info = self._pypi(name, version).get("info") or {}
                if text := _text(info.get("license_expression"), 256):
                    return text
                text = _text(info.get("license"), 256)
                return text if text and len(text) <= 64 and "\n" not in text else None
            if ecosystem == "packagist":
                return _joined(self._packagist_entry(name, version).get("license"))
            if ecosystem == "rubygems":
                url = "https://rubygems.org/api/v2/rubygems/"
                path = f"{quote(name, safe='')}/versions/{quote(version, safe='')}.json"
                return _joined(self._json(url + path).get("licenses"))
            if ecosystem == "nuget":
                return self._nuget_release(name, version).license
            if ecosystem == "hex":  # the same for all versions
                meta = self._json(f"https://hex.pm/api/packages/{quote(name)}").get("meta")
                return _joined(meta.get("licenses")) if isinstance(meta, dict) else None
        except (RegistryUnavailable, PackageNotFound):
            return None
        return None

    # -- Maven Central -----------------------------------------------------------------

    def maven_pom(self, group: str, artifact: str, version: str) -> str:
        path = "/".join(quote(p, safe="") for p in (*group.split("."), artifact, version))
        url = f"https://repo1.maven.org/maven2/{path}/{quote(f'{artifact}-{version}.pom')}"

        def load() -> str:
            raw = self._get(url, "*/*")
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                return raw.decode("latin-1")

        return self._cached(("pom", group, artifact, version), load)

    def maven_module(self, group: str, artifact: str, version: str) -> dict[str, Any]:
        """Gradle's own metadata, which some libraries publish beside their POM."""
        path = "/".join(quote(p, safe="") for p in (*group.split("."), artifact, version))
        url = f"https://repo1.maven.org/maven2/{path}/{quote(f'{artifact}-{version}.module')}"
        return self._cached(("module", group, artifact, version), lambda: self._json(url, "*/*"))

    def _maven_listing(self, name: str) -> Listing:
        group, _, artifact = name.partition(":")
        path = "/".join(quote(p, safe="") for p in (*group.split("."), artifact))
        url = f"https://repo1.maven.org/maven2/{path}/maven-metadata.xml"
        text = self._get(url, "*/*").decode("utf-8", "replace")
        versions = [
            v for v in re.findall(r"<version>\s*([^<\s]+)\s*</version>", text) if _VERSION.match(v)
        ]
        # Some old libraries were first published with a date, which sorts above everything.
        numbered = [v for v in versions if not re.match(r"(?:19|20)\d{6}(?!\d)", v)]
        versions = sorted(
            set(numbered or versions), key=lambda v: (ranges.order_key("maven", v), v)
        )
        stable = [v for v in versions if not ranges.is_prerelease("maven", v)]
        return Listing(versions, (stable or versions or [None])[-1])

    def _maven_release(self, name: str, version: str) -> Release:
        """Only that it exists: what it needs depends on the project (simulation/java.py)."""
        text = self.maven_pom(*name.split(":"), version)
        moved = re.search(r"<relocation>(.*?)</relocation>", text, re.S)
        return Release(name, version, deprecated="moved to a new name" if moved else None)

    # -- Dart --------------------------------------------------------------------------

    def _pub(self, name: str) -> dict[str, dict[str, Any]]:
        def load() -> dict[str, dict[str, Any]]:
            found = self._json(f"https://pub.dev/api/packages/{quote(name)}").get("versions")
            return {
                str(e.get("version")): e
                for e in (found if isinstance(found, list) else ())
                if isinstance(e, dict) and isinstance(e.get("pubspec"), dict)
            }

        return self._cached(("pub", name), load)

    def _pub_listing(self, name: str) -> Listing:
        return _listing("pub", [v for v, e in self._pub(name).items() if not e.get("retracted")])

    def _pub_release(self, name: str, version: str) -> Release:
        entry = self._pub(name).get(version)
        if entry is None:
            raise PackageNotFound(name)
        pubspec = entry["pubspec"]
        needs, environment = pubspec.get("dependencies"), pubspec.get("environment")
        sdk = environment.get("sdk") if isinstance(environment, dict) else None
        if isinstance(sdk, str) and ranges.satisfies("pub", "2.19.0", sdk) and "<3.0.0" in sdk:
            low = re.search(r"(?:>=|\^)\s*(\S+)", sdk)
            if low and ranges.order_key("pub", low.group(1)) >= ranges.order_key("pub", "2.12.0"):
                sdk = sdk.replace("<3.0.0", "<4.0.0")  # Dart 3 reads it like that
        specs = {str(n): pub_spec(v) for n, v in (needs if isinstance(needs, dict) else {}).items()}
        return Release(
            name,
            version,
            [Requires(n, s) for n, s in specs.items() if s != "sdk:"],
            runtime=f"Dart {sdk}" if isinstance(sdk, str) else None,
            deprecated="withdrawn by its authors" if entry.get("retracted") else None,
        )

    # -- Elixir ------------------------------------------------------------------------

    def _hex(self, name: str) -> dict[str, tuple[Release, bool]]:
        """From the repository that Mix reads. The second value: withdrawn by its authors."""

        def load() -> dict[str, tuple[Release, bool]]:
            raw = self._get(f"https://repo.hex.pm/packages/{quote(name)}", "*/*")
            unpacker = zlib.decompressobj(wbits=31)
            try:
                data = unpacker.decompress(raw, _MAX_BYTES)
                package = next((v for k, v in _fields(data) if k == 1), b"")
                found = [_hex_entry(name, v) for k, v in _fields(package) if k == 1]
            except (zlib.error, ValueError, IndexError, TypeError) as exc:
                raise RegistryUnavailable("the registry sent an unreadable answer") from exc
            return {release.version: (release, gone) for release, gone in found}

        return self._cached(("hex", name), load)

    def _hex_listing(self, name: str) -> Listing:
        return _listing("hex", [v for v, (_, gone) in self._hex(name).items() if not gone])

    def _hex_release(self, name: str, version: str) -> Release:
        found = self._hex(name).get(version)
        if found is None:
            raise PackageNotFound(name)
        return found[0]

    # -- Swift -------------------------------------------------------------------------

    def _swift_tags(self, name: str) -> dict[str, str]:
        """Version -> Git tag, from the list that Git itself reads."""

        def load() -> dict[str, str]:
            path = quote(name.removeprefix("github.com/"))
            url = f"https://github.com/{path}.git/info/refs?service=git-upload-pack"
            text = self._get(url, "*/*", moved=True).decode("utf-8", "replace")
            tags = re.findall(r"^[0-9a-f]{44} refs/tags/([^\s^]+)$", text, re.M)
            tags.sort(key=lambda t: t.count("."))  # a complete tag wins over a short one
            versions = {semver.full(t).removeprefix("v"): t for t in tags if _VERSION.match(t)}
            return {v: t for v, t in versions.items() if semver.parse(v)}

        return self._cached(("swift", name), load)

    def _swift_release(self, name: str, version: str) -> Release:
        tag = self._swift_tags(name).get(version.removeprefix("v"))
        if tag is None:
            raise PackageNotFound(name)
        path = f"{quote(name.removeprefix('github.com/'))}/{quote(tag)}"
        url = f"https://raw.githubusercontent.com/{path}/Package.swift"
        text = self._get(url, "*/*").decode("utf-8", "replace")
        tools = re.match(r"\s*//\s*swift-tools-version\s*:\s*(\d+(?:\.\d+)?)", text)
        needs = swift_requirements(text).items()
        return Release(
            name,
            version,
            [Requires(n, spec, conditional=rare) for n, (spec, rare) in needs if n != name],
            runtime=f"Swift >={float(tools.group(1))}.0" if tools else None,
        )

    # -- NuGet -------------------------------------------------------------------------

    def nuget(self, name: str) -> dict[str, Release]:
        """Every release by its normalised version, ascending, withdrawn ones included."""
        if not valid_name("nuget", name):
            raise PackageNotFound(name)
        base = f"https://api.nuget.org/v3/registration5-gz-semver2/{quote(name.lower())}/"

        def items(page: Any) -> list[Any]:
            if isinstance(page, dict) and not isinstance(page.get("items"), list):
                # Long histories come in pages of their own, always below the same address.
                url = str(page.get("@id"))
                if not url.startswith(base) or not re.fullmatch(r"[\w./+-]+", url[len(base) :]):
                    raise RegistryUnavailable("the registry sent an unexpected answer")
                page = self._json(url)
            found = page.get("items") if isinstance(page, dict) else None
            return found if isinstance(found, list) else []

        def load() -> dict[str, Release]:
            pages = self._json(f"{base}index.json").get("items")
            pages = pages if isinstance(pages, list) else []
            with ThreadPoolExecutor(max_workers=max(1, min(4, len(pages)))) as pool:
                entries = [e for page in pool.map(items, pages) for e in page]
            releases = [
                r
                for e in entries
                if isinstance(e, dict) and (r := _nuget_entry(name, e.get("catalogEntry")))
            ]
            releases.sort(key=lambda r: ranges.order_key("nuget", r.version))
            return {r.version.lower(): r for r in releases}

        return self._cached(("nuget", name.lower()), load)

    def _nuget_listing(self, name: str) -> Listing:
        return _listing("nuget", [r.version for r in self.nuget(name).values() if r.listed])

    def _nuget_release(self, name: str, version: str) -> Release:
        release = self.nuget(name).get(normal_nuget(version).lower())
        if release is None:
            raise PackageNotFound(name)
        return release

    # -- Packagist ---------------------------------------------------------------------

    def _packagist(self, name: str) -> dict[str, dict[str, Any]]:
        def load() -> dict[str, dict[str, Any]]:
            found = self._json(f"https://repo.packagist.org/p2/{quote(name)}.json").get("packages")
            entries = found.get(name) if isinstance(found, dict) else None
            out: dict[str, dict[str, Any]] = {}
            full: dict[str, Any] = {}
            # Each entry only holds what differs from the one before it.
            for entry in entries if isinstance(entries, list) else ():
                full = {k: v for k, v in (full | entry).items() if v != "__unset"}
                out[str(full.get("version"))] = full
            return out

        return self._cached(("packagist", name), load)

    def _packagist_entry(self, name: str, version: str) -> dict[str, Any]:
        entries = self._packagist(name)
        for written in (version, f"v{version}", version.removeprefix("v")):
            if written in entries:
                return entries[written]
        raise PackageNotFound(f"{name}@{version}")

    def _packagist_listing(self, name: str) -> Listing:
        return _listing("packagist", self._packagist(name))

    def _packagist_release(self, name: str, version: str) -> Release:
        entry = self._packagist_entry(name, version)

        def packages(field_name: str) -> dict[str, str]:
            value = entry.get(field_name)
            return {
                str(k).lower(): version if v == "self.version" else str(v)
                for k, v in (value.items() if isinstance(value, dict) else ())
                if "/" in str(k)  # not PHP itself or an extension
            }

        needs = entry.get("require")
        php = _text(needs.get("php")) if isinstance(needs, dict) else None
        abandoned = entry.get("abandoned")
        instead = f"; use {abandoned[:200]}" if isinstance(abandoned, str) and abandoned else ""
        return Release(
            name,
            version,
            [Requires(k, v) for k, v in packages("require").items()],
            runtime=f"PHP {php}" if php else None,
            deprecated=f"abandoned{instead}" if abandoned else None,
            install_script=entry.get("type") == "composer-plugin",
            provides=packages("provide") | packages("replace"),
            conflicts=packages("conflict"),
        )

    # -- RubyGems ----------------------------------------------------------------------

    def _gem(self, name: str) -> dict[str, tuple[str, str]]:
        """What Bundler reads itself: one line per version, "1.0 dep:~> 1&< 2|ruby:>= 3"."""

        def load() -> dict[str, tuple[str, str]]:
            text = self._get(f"https://index.rubygems.org/info/{quote(name, safe='')}", "*/*")
            out: dict[str, tuple[str, str]] = {}
            for line in text.decode("utf-8", "replace").splitlines():
                m = re.fullmatch(r"([0-9][^\s-]*)(?:-(\S+))? ([^|]*)\|(.*)", line)
                if m is None:
                    continue
                version, platform, needs, about = m.groups()
                # The build for every platform counts, else the one for Linux.
                if platform is None or ("linux" in platform and version not in out):
                    out[version] = (needs.strip(), about)
            return out

        return self._cached(("gem", name), load)

    def _gem_listing(self, name: str) -> Listing:
        return _listing("rubygems", self._gem(name))

    def _gem_release(self, name: str, version: str) -> Release:
        entry = self._gem(name).get(version)
        if entry is None:
            raise PackageNotFound(f"{name}@{version}")
        requires = []
        for need in filter(None, entry[0].split(",")):
            other, _, spec = need.partition(":")
            if other != "bundler":  # Bundler itself is never part of a lockfile
                requires.append(Requires(other, spec.replace("&", ", ") or None))
        ruby = re.search(r"(?:^|,)ruby:([^,]+)", entry[1])
        runtime = f"Ruby {ruby.group(1).replace('&', ', ')}" if ruby else None
        return Release(name, version, requires, runtime=runtime)

    # -- npm ---------------------------------------------------------------------------

    def _packument(self, name: str) -> dict[str, Any]:
        accept = "application/vnd.npm.install-v1+json"
        return self._cached(("npm", name), lambda: self._json(_npm_url(name), accept))

    def _npm_listing(self, name: str) -> Listing:
        doc = self._packument(name)
        versions = doc.get("versions") or {}
        latest = (doc.get("dist-tags") or {}).get("latest")
        return Listing(
            sorted(versions, key=lambda v: ranges.order_key("npm", v)),
            latest if latest in versions else None,
        )

    def _npm_release(self, name: str, version: str) -> Release:
        entry = (self._packument(name).get("versions") or {}).get(version)
        if not isinstance(entry, dict):
            raise PackageNotFound(f"{name}@{version}")
        optional = entry.get("optionalDependencies") or {}
        peers_meta = entry.get("peerDependenciesMeta") or {}
        requires = [
            Requires(n, str(s))
            for n, s in (entry.get("dependencies") or {}).items()
            if n not in optional
        ]
        requires += [Requires(n, str(s), "optional") for n, s in optional.items()]
        requires += [
            Requires(n, str(s), "peer", conditional=bool((peers_meta.get(n) or {}).get("optional")))
            for n, s in (entry.get("peerDependencies") or {}).items()
        ]
        contains = entry.get("bundleDependencies") or entry.get("bundledDependencies") or ()
        if contains is True:
            contains = entry.get("dependencies") or ()
        engines = entry.get("engines")
        node = _text(engines.get("node")) if isinstance(engines, dict) else None
        return Release(
            name,
            version,
            requires,
            runtime=f"Node.js {node}" if node else None,
            deprecated=_text(entry.get("deprecated")),
            install_script=entry.get("hasInstallScript") is True,
            contains=frozenset(map(str, contains)),
        )

    def npm_manifest(self, name: str, version: str) -> dict[str, Any]:
        """The package.json of one version, as published."""
        if not valid_name("npm", name) or not _VERSION.match(version):
            raise PackageNotFound(name)
        return self._json(f"{_npm_url(name)}/{quote(version, safe='')}")

    def npm_exists(self, name: str) -> bool:
        try:
            self._get(f"https://registry.npmjs.org/-/package/{quote(name, safe='@')}/dist-tags")
        except PackageNotFound:
            return False
        return True

    def npm_history(self, name: str) -> dict[str, Any]:
        """Everything about a package: dates and publishers of all versions."""
        return self._json(_npm_url(name))

    def npm_downloads(self, name: str) -> int | None:
        url = f"https://api.npmjs.org/downloads/point/last-week/{quote(name, safe='@/')}"
        try:
            count = self._json(url).get("downloads")
        except (PackageNotFound, RegistryUnavailable):
            return None
        return count if isinstance(count, int) else None

    def pypi_document(self, name: str, version: str | None = None) -> dict[str, Any]:
        if not valid_name("pypi", name) or (version and not _VERSION.match(version)):
            raise PackageNotFound(name)
        return self._pypi(canonicalize_name(name), version)

    # -- PyPI --------------------------------------------------------------------------

    def _pypi(self, name: str, version: str | None = None) -> dict[str, Any]:
        path = f"{name}/{quote(version, safe='')}" if version else name
        url = f"https://pypi.org/pypi/{path}/json"
        return self._cached(("pypi", name, version or ""), lambda: self._json(url))

    def _pypi_listing(self, name: str) -> Listing:
        doc = self._pypi(canonicalize_name(name))
        versions = [
            v
            for v, files in (doc.get("releases") or {}).items()
            if files and not all(f.get("yanked") for f in files)
        ]
        versions.sort(key=lambda v: ranges.order_key("pypi", v))
        latest = (doc.get("info") or {}).get("version")
        return Listing(versions, latest if latest in versions else None)

    def _pypi_release(self, name: str, version: str) -> Release:
        info = self._pypi(canonicalize_name(name), version).get("info") or {}
        requires = []
        for text in info.get("requires_dist") or []:
            try:
                req = Requirement(text)
            except InvalidRequirement:
                continue
            conditional = req.marker is not None and "extra" in str(req.marker)
            if req.marker is not None and not conditional and not _applies(req.marker):
                continue
            requires.append(
                Requires(
                    canonicalize_name(req.name), str(req.specifier) or "*", conditional=conditional
                )
            )
        python = _text(info.get("requires_python"))
        return Release(name, version, requires, runtime=f"Python {python}" if python else None)

    # -- crates.io ---------------------------------------------------------------------

    def _crate(self, name: str) -> dict[str, dict[str, Any]]:
        low = name.lower()
        prefix = {1: "1", 2: "2", 3: f"3/{low[0]}"}.get(len(low), f"{low[:2]}/{low[2:4]}")

        def load() -> dict[str, dict[str, Any]]:
            out = {}
            for line in self._get(f"https://index.crates.io/{prefix}/{low}", "*/*").splitlines():
                try:
                    entry = json.loads(line)
                except ValueError as exc:
                    raise RegistryUnavailable("the registry sent an unreadable answer") from exc
                out[str(entry.get("vers"))] = entry
            return out

        return self._cached(("cargo", name), load)

    def _cargo_listing(self, name: str) -> Listing:
        versions = [v for v, e in self._crate(name).items() if not e.get("yanked")]
        versions.sort(key=lambda v: ranges.order_key("cargo", v))
        stable = [v for v in versions if not ranges.is_prerelease("cargo", v)]
        return Listing(versions, (stable or versions or [None])[-1])

    def _cargo_release(self, name: str, version: str) -> Release:
        entry = self._crate(name).get(version)
        if entry is None:
            raise PackageNotFound(f"{name}@{version}")
        requires = [
            Requires(
                d.get("package") or d["name"], d.get("req"), conditional=bool(d.get("optional"))
            )
            for d in entry.get("deps") or []
            if d.get("kind") in (None, "normal", "build")
        ]
        rust = _text(entry.get("rust_version"))
        return Release(name, version, requires, runtime=f"Rust {rust} or later" if rust else None)

    # -- Go module proxy ---------------------------------------------------------------

    def _go_url(self, name: str) -> str:
        escaped = re.sub(r"[A-Z]", lambda m: f"!{m.group().lower()}", name)
        return f"https://proxy.golang.org/{quote(escaped, safe='/!')}"

    def _go_listing(self, name: str) -> Listing:
        versions = (
            self._get(f"{self._go_url(name)}/@v/list", "*/*").decode("utf-8", "replace").split()
        )
        versions.sort(key=lambda v: ranges.order_key("go", v))
        stable = [v for v in versions if not ranges.is_prerelease("go", v)]
        return Listing(versions, (stable or versions or [None])[-1])

    def _go_release(self, name: str, version: str) -> Release:
        text = self._get(f"{self._go_url(name)}/@v/{quote(version, safe='+')}.mod", "*/*")
        try:
            graph = parse_go_mod(text.decode("utf-8", "replace"), f"{name}@{version}")
        except LockfileError as exc:
            raise RegistryUnavailable("the module's go.mod could not be read") from exc
        requires = [
            Requires(graph.packages[e.child].name, graph.packages[e.child].version)
            for e in graph.edges
            if not graph.packages[e.child].local
        ]
        return Release(name, version, requires)


def _listing(ecosystem: str, published: Iterable[str]) -> Listing:
    versions = sorted(published, key=lambda v: ranges.order_key(ecosystem, v))
    stable = [v for v in versions if not ranges.is_prerelease(ecosystem, v)]
    return Listing(versions, (stable or versions or [None])[-1])


_RETIRED = ("", "invalid", "security problem", "deprecated", "renamed")


def _fields(data: bytes) -> Iterator[tuple[int, Any]]:
    """The fields of a protocol buffer message: numbers, or bytes that may be a message."""
    at = 0

    def number() -> int:
        nonlocal at
        value = shift = 0
        while True:
            byte = data[at]
            at += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
            shift += 7
            if shift > 63:
                raise ValueError("not a number")

    while at < len(data):
        key = number()
        if key & 7 == 0:
            yield key >> 3, number()
        elif key & 7 == 2:
            size = number()
            if at + size > len(data):
                raise ValueError("cut off")
            yield key >> 3, data[at : at + size]
            at += size
        else:
            raise ValueError("unexpected type")


def _hex_entry(name: str, data: bytes) -> tuple[Release, bool]:
    release, gone = Release(name, ""), False
    for key, value in _fields(data):
        if key == 1:
            release.version = value.decode()
        elif key == 3:
            need = dict(_fields(value))
            if need.get(5, b"hexpm") == b"hexpm":
                release.requires.append(
                    Requires(
                        need[1].decode(),
                        need[2].decode(),
                        "optional" if need.get(3) else "prod",
                        conditional=bool(need.get(3)),
                    )
                )
        elif key == 4:
            why, gone = dict(_fields(value)), True
            reason = _RETIRED[why.get(1, 0)] if why.get(1, 0) < len(_RETIRED) else ""
            message = why.get(2, b"").decode("utf-8", "replace")
            release.deprecated = ": ".join(filter(None, (reason, message)))[:300] or "withdrawn"
    return release, gone


def normal_nuget(version: str) -> str:
    """1.0 and 1.0.0.0 are 1.0.0, and what follows a plus sign does not count."""
    numbers, dash, pre = version.partition("+")[0].partition("-")
    parts = [str(int(p)) if p.isdigit() else p for p in numbers.split(".")]
    parts += ["0"] * (3 - len(parts))
    return ".".join(parts[:3] if parts[3:] == ["0"] else parts) + dash + pre


def _nuget_entry(name: str, entry: Any) -> Release | None:
    version = entry.get("version") if isinstance(entry, dict) else None
    if not isinstance(version, str) or not _VERSION.match(normal_nuget(version)):
        return None
    groups: dict[str, list[Requires]] | None = None
    if isinstance(entry.get("dependencyGroups"), list):
        groups = {}
        for group in filter(lambda g: isinstance(g, dict), entry["dependencyGroups"]):
            needs = group.get("dependencies")
            groups[str(group.get("targetFramework") or "")] = [
                Requires(str(n["id"]), str(n.get("range") or "[0.0.0, )"))
                for n in (needs if isinstance(needs, list) else ())
                if isinstance(n, dict) and n.get("id")
            ]
    old = entry.get("deprecation")
    why = None
    if isinstance(old, dict):
        reasons = old.get("reasons")
        why = _text(old.get("message")) or ", ".join(
            map(str, reasons if isinstance(reasons, list) else ())
        )
    proper = entry.get("id")
    return Release(
        proper if isinstance(proper, str) and valid_name("nuget", proper) else name,
        normal_nuget(version),
        deprecated=why[:300] if why else None,
        groups=groups,
        listed=entry.get("listed") is not False,
        license=_text(entry.get("licenseExpression"), 256),
    )


def _joined(licences: Any) -> str | None:
    """Several licences mean a choice between them."""
    if not isinstance(licences, list):
        return None
    return _text(" OR ".join(x for x in licences if isinstance(x, str)), 256)


def _npm_url(name: str) -> str:
    return f"https://registry.npmjs.org/{quote(name, safe='@')}"


def _applies(marker: Marker) -> bool:
    """Assumes Linux and a current CPython; the simulation says so."""
    environment = default_environment()
    environment.update(
        {
            "sys_platform": "linux",
            "platform_system": "Linux",
            "os_name": "posix",
            "python_version": "3.13",
            "python_full_version": "3.13.0",
        }
    )
    try:
        return marker.evaluate(environment)
    except Exception:  # noqa: BLE001 - an odd marker must not break the simulation
        return True
