"""Semantic Versioning 2.0 ordering (as used by npm) and OSV range evaluation.

Unparseable versions return None rather than guessing: callers must treat that as
"unknown", never as "not affected".
"""

import re
from dataclasses import dataclass
from functools import total_ordering
from typing import Any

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


_ZERO = Version(0, 0, 0, (0,))  # OSV "introduced: 0" — below every real version


def _event_version(value: str) -> Version | None:
    return _ZERO if value == "0" else parse(value)


def range_affects(events: list[dict[str, str]], version: Version) -> bool | None:
    """Evaluate one OSV SEMVER/ECOSYSTEM range per the OSV schema's algorithm.
    Returns None if any event version cannot be parsed."""
    parsed: list[tuple[Version, str]] = []
    for event in events:
        for kind in ("introduced", "fixed", "last_affected"):
            if kind in event:
                v = _event_version(event[kind])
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


def evaluate(affected_entry: dict[str, Any], installed: str) -> Match:
    """Evaluate an OSV `affected[]` entry against an installed version."""
    version = parse(installed)
    if version is None:
        return Match(None, [], [])

    hit = installed in (affected_entry.get("versions") or [])  # explicit version list
    unknown = False
    fixed: set[str] = set()
    ranges: list[str] = []
    for rng in affected_entry.get("ranges") or []:
        if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        events = rng.get("events") or []
        result = range_affects(events, version)
        if result is None:
            unknown = True
            continue
        if not result:
            continue
        hit = True
        ranges.append(_describe(events))
        for event in events:
            if "fixed" in event and (fv := parse(event["fixed"])) and fv > version:
                fixed.add(event["fixed"])

    ordered = sorted(fixed, key=lambda f: parse(f) or _ZERO)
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
