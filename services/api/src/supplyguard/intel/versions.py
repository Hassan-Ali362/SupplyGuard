"""Version order of Maven, NuGet, Composer and RubyGems, each by its own tool's rules.

Versions that do not follow the format give None, never a guess."""

import re
from functools import lru_cache, total_ordering
from typing import Any

_MAX = 128
_REMEMBERED = 50_000  # comparing ranges parses the same versions again and again

# -- Maven (org.apache.maven.artifact.versioning.ComparableVersion) ------------------------

_MAVEN = re.compile(r"[0-9A-Za-z_][0-9A-Za-z._+-]*")
_QUALIFIERS = ("alpha", "beta", "milestone", "rc", "snapshot", "", "sp")
_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
_SHORT = {"a": "alpha", "b": "beta", "m": "milestone"}


def _qualifier(text: str) -> tuple[int, str]:
    known = text in _QUALIFIERS
    return (_QUALIFIERS.index(text), "") if known else (len(_QUALIFIERS), text)


_RELEASE = _qualifier("")


def _cmp(a: Any, b: Any) -> int:
    return (a > b) - (a < b)


def _compare(a: Any, b: Any) -> int:
    """Items are numbers, qualifiers or nested lists; None stands for a missing one."""
    if a is None:
        return 0 if b is None else -_compare(b, None)
    if isinstance(a, int):
        if b is None:
            return 1 if a else 0
        return _cmp(a, b) if isinstance(b, int) else 1
    if isinstance(a, str):
        if b is None:
            return _cmp(_qualifier(a), _RELEASE)
        return _cmp(_qualifier(a), _qualifier(b)) if isinstance(b, str) else -1
    if b is None:
        return next((r for item in a if (r := _compare(item, None))), 0)
    if isinstance(b, int):
        return -1
    if isinstance(b, str):
        return 1
    for i in range(max(len(a), len(b))):
        result = _compare(a[i] if i < len(a) else None, b[i] if i < len(b) else None)
        if result:
            return result
    return 0


def _trim(items: list) -> None:
    for i in range(len(items) - 1, -1, -1):
        if items[i] in (0, "", []):
            del items[i]
        elif not isinstance(items[i], list):
            break


@total_ordering
class Maven:
    def __init__(self, text: str) -> None:
        self.items: list = []
        stack = [self.items]

        def nest() -> None:
            stack.append([])
            stack[-2].append(stack[-1])

        def add(token: str, before_digit: bool = False) -> None:
            if not token:
                stack[-1].append(0)
            elif token.isdigit():
                stack[-1].append(int(token))
            else:
                if before_digit:
                    token = _SHORT.get(token, token)
                stack[-1].append(_ALIASES.get(token, token))

        token = ""
        for char in text.lower():
            if char in ".-":
                add(token)
                token = ""
                if char == "-":
                    nest()
                continue
            if token and char.isdigit() != token[-1].isdigit():
                add(token, before_digit=char.isdigit())
                token = ""
                nest()
            token += char
        if token:
            add(token)
        for items in reversed(stack):
            _trim(items)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Maven) and _compare(self.items, other.items) == 0

    def __lt__(self, other: "Maven") -> bool:
        return _compare(self.items, other.items) < 0

    def __hash__(self) -> int:
        return hash(repr(self.items))


@lru_cache(_REMEMBERED)
def parse_maven(text: str) -> Maven | None:
    text = text.strip()
    if len(text) > _MAX or not text.isascii() or not _MAVEN.fullmatch(text):
        return None
    # Placeholders for "whatever is newest", not versions.
    return None if text.upper() in ("LATEST", "RELEASE") else Maven(text)


MAVEN_ZERO = Maven("0-alpha-0")

# -- NuGet (SemVer 2 with an optional fourth number; case does not matter) -------------------

_NUGET = re.compile(
    r"v?(\d+(?:\.\d+){0,3})(?:-([0-9a-z-]+(?:\.[0-9a-z-]+)*))?(?:\+[0-9a-z.-]+)?", re.ASCII
)


def _numbers(text: str) -> tuple[int, ...]:
    return tuple([*map(int, text.split(".")), 0, 0, 0][:4])


@lru_cache(_REMEMBERED)
def parse_nuget(text: str) -> tuple | None:
    if len(text) > _MAX or not (m := _NUGET.fullmatch(text.strip().lower())):
        return None
    pre = tuple(
        (0, int(p), "") if p.isdigit() else (1, 0, p) for p in (m.group(2) or "").split(".") if p
    )
    return (_numbers(m.group(1)), 0 if pre else 1, pre)


NUGET_ZERO = ((-1,), 0, ())

# -- Composer --------------------------------------------------------------------------------

_COMPOSER = re.compile(
    r"v?(\d+(?:\.\d+){0,3})"
    r"(?:[._-]?(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?\d+)*))?([.-]?dev)?(?:\+\S*)?",
    re.ASCII,
)
_STABILITY = {
    "alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "stable": 4, "patch": 5, "pl": 5, "p": 5,
}  # fmt: skip


@lru_cache(_REMEMBERED)
def parse_composer(text: str) -> tuple | None:
    """Branches such as "dev-main" have no place in the order and give None."""
    if len(text) > _MAX or not (m := _COMPOSER.fullmatch(text.strip().lower())):
        return None
    stability = _STABILITY[m.group(2) or "stable"]
    counter = tuple(int(n) for n in re.findall(r"\d+", m.group(3) or ""))
    if m.group(4) and not m.group(2):
        stability = 0
    return (_numbers(m.group(1)), stability, counter, 0 if m.group(4) else 1)


COMPOSER_ZERO = ((-1,), 0, (), 0)

# -- RubyGems (Gem::Version) -------------------------------------------------------------------

_GEM = re.compile(r"\d+(?:\.[0-9A-Za-z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?", re.ASCII)


@lru_cache(_REMEMBERED)
def parse_gem(text: str) -> tuple | None:
    text = text.strip()
    if len(text) > _MAX or not _GEM.fullmatch(text):
        return None
    parts = re.findall(r"\d+|[A-Za-z]+", text.replace("-", ".pre."))
    first_letter = next((i for i, p in enumerate(parts) if not p.isdigit()), len(parts))
    key: list[tuple] = []
    for group in (parts[:first_letter], parts[first_letter:]):
        while group and group[-1].isdigit() and int(group[-1]) == 0:
            group.pop()  # 1.0 equals 1
        key += [(1, int(p)) if p.isdigit() else (0, p) for p in group]
    # The end sorts after letters (1.0.rc1 < 1.0) and before any further number.
    return (*key, (1, -1))


GEM_ZERO = ()
