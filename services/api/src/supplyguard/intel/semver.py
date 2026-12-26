"""Semantic Versioning 2.0 ordering (as used by npm) and OSV range evaluation.

Unparseable versions return None rather than guessing: callers must treat that as
"unknown", never as "not affected".
"""

import re
from collections.abc import Callable
from dataclasses import dataclass
from functools import total_ordering
from typing import Any

from supplyguard.intel import distro, pep440, versions

_SEMVER = re.compile(
    r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


@total_ordering
@dataclass(frozen=True)
class Version:
    major: int
    minor: int
    patch: int
    pre: tuple[int | str, ...] = ()

    def _key(self) -> tuple:
        # A release sorts after all of its prereleases; numeric identifiers sort before
        # alphanumeric ones, and numerically among themselves.
        pre = tuple((0, p, "") if isinstance(p, int) else (1, 0, p) for p in self.pre)
        return (self.major, self.minor, self.patch, 0 if self.pre else 1, pre)

    def __lt__(self, other: "Version") -> bool:
        return self._key() < other._key()


def parse(text: str) -> Version | None:
    m = _SEMVER.match(text.strip())
    if not m:
        return None
    pre = tuple(int(p) if p.isdigit() else p for p in m.group(4).split(".")) if m.group(4) else ()
    return Version(int(m.group(1)), int(m.group(2)), int(m.group(3)), pre)


def full(text: str) -> str:
    """1.20 as 1.20.0: Swift reads tags like that, and advisories are written like that."""
    m = re.fullmatch(r"v?(\d+(?:\.\d+)?)", text.strip())
    return ".".join([*m.group(1).split("."), "0", "0"][:3]) if m else text


def parse_short(text: str) -> Version | None:
    return parse(full(text))


_ZERO = Version(0, 0, 0, (0,))  # OSV "introduced: 0" — below every real version


@dataclass(frozen=True)
class Scheme:
    """How one ecosystem orders versions."""

    parse: Callable[[str], Any | None]
    zero: Any


NPM = Scheme(parse, _ZERO)
SCHEMES = {
    "npm": NPM,
    "PyPI": Scheme(pep440.parse, pep440.ZERO),
    # These use Semantic Versioning; Go writes a leading "v", which parse() accepts.
    "Go": NPM,
    "crates.io": NPM,
    "Pub": NPM,
    "Hex": NPM,
    "SwiftURL": Scheme(parse_short, _ZERO),
    "Maven": Scheme(versions.parse_maven, versions.MAVEN_ZERO),
    "NuGet": Scheme(versions.parse_nuget, versions.NUGET_ZERO),
    "Packagist": Scheme(versions.parse_composer, versions.COMPOSER_ZERO),
    "RubyGems": Scheme(versions.parse_gem, versions.GEM_ZERO),
}


def scheme_for(ecosystem: str) -> Scheme:
    """`ecosystem` as OSV writes it, for distributions with the release: "Debian:12"."""
    family = ecosystem.split(":", 1)[0]
    if family in ("Debian", "Ubuntu"):
        return Scheme(distro.parse_deb, distro.DEB_ZERO)
    if family == "Alpine":
        return Scheme(distro.parse_apk, distro.APK_ZERO)
    return SCHEMES[ecosystem]


def range_affects(events: list[dict[str, str]], version: Any, scheme: Scheme = NPM) -> bool | None:
    """Evaluate one OSV SEMVER/ECOSYSTEM range per the OSV schema's algorithm.
    Returns None if any event version cannot be parsed."""
    parsed: list[tuple[Any, str]] = []
    for event in events:
        for kind in ("introduced", "fixed", "last_affected"):
            if kind in event:
                v = scheme.zero if event[kind] == "0" else scheme.parse(event[kind])
                if v is None:
                    return None
                parsed.append((v, kind))
    parsed.sort(key=lambda item: item[0])
    affected = False
    for v, kind in parsed:
        if kind == "introduced" and version >= v:
            affected = True
        elif kind == "fixed" and version >= v or kind == "last_affected" and version > v:
            affected = False
    return affected


@dataclass(frozen=True)
class Match:
    affected: bool | None  # None: could not be evaluated
    fixed: list[str]  # fixed versions newer than the installed one, ascending
    ranges: list[str]  # human-readable ranges that contain the installed version


def evaluate(affected_entry: dict[str, Any], installed: str, scheme: Scheme = NPM) -> Match:
    """Evaluate an OSV `affected[]` entry against an installed version."""
    version = scheme.parse(installed)
    if version is None:
        return Match(None, [], [])

    # Explicit version list; compared as versions, since 1.0 and 1.0.0 are equal in Python.
    listed = affected_entry.get("versions") or []
    hit = installed in listed or any(scheme.parse(v) == version for v in listed)
    unknown = False
    fixed: set[str] = set()
    ranges: list[str] = []
    for rng in affected_entry.get("ranges") or []:
        if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        events = rng.get("events") or []
        result = range_affects(events, version, scheme)
        if result is None:
            unknown = True
            continue
        if not result:
            continue
        hit = True
        ranges.append(_describe(events))
        for event in events:
            if "fixed" in event and (fv := scheme.parse(event["fixed"])) and fv > version:
                fixed.add(event["fixed"])

    ordered = sorted(fixed, key=lambda f: scheme.parse(f) or scheme.zero)
    if hit:
        return Match(True, ordered, ranges)
    return Match(None if unknown else False, [], [])


def _describe(events: list[dict[str, str]]) -> str:
    parts = []
    for event in events:
        if "introduced" in event:
            parts.append(f">= {event['introduced']}" if event["introduced"] != "0" else ">= 0")
        if "fixed" in event:
            parts.append(f"< {event['fixed']}")
        if "last_affected" in event:
            parts.append(f"<= {event['last_affected']}")
    return ", ".join(parts)
