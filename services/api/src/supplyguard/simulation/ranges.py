"""Does a version satisfy the range a package asks for? One function per ecosystem.

Returns None when the range is not one we can evaluate (a tag, URL or odd syntax), which
callers must treat as "unknown", never as yes or no.
"""

import re

from packaging.specifiers import InvalidSpecifier, SpecifierSet

from supplyguard.intel import pep440, semver, versions
from supplyguard.intel.semver import Version

_PARTIAL = re.compile(
    r"^[v=\s]*(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?"
    r"(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)
_COMPARATOR = re.compile(r"(\^|~>?|>=|<=|>|<|=)?\s*([^\s<>=^~]+)")
_LOWEST = (0,)  # "-0": below every pre-release of the same version

Bound = tuple[str, Version]  # (operator, version)


def _partial(text: str) -> tuple[int | None, int | None, int | None, tuple] | None:
    m = _PARTIAL.match(text)
    if not m:
        return None
    numbers = [None if p is None or p in "xX*" else int(p) for p in m.groups()[:3]]
    pre: tuple = ()
    if m.group(4):
        parsed = semver.parse(f"0.0.0-{m.group(4)}")
        if parsed is None:
            return None
        pre = parsed.pre
    major, minor, patch = numbers
    if major is None:
        minor = None
    if minor is None:
        patch = None
    return major, minor, patch, pre


def _next(major: int, minor: int | None) -> Version:
    """The first version after 1.x (minor None) or 1.2.x."""
    return (
        Version(major + 1, 0, 0, _LOWEST)
        if minor is None
        else Version(major, minor + 1, 0, _LOWEST)
    )


def _bounds(op: str, text: str) -> list[Bound] | None:
    parts = _partial(text)
    if parts is None:
        return None
    major, minor, patch, pre = parts
    if major is None:
        return [("<", Version(0, 0, 0, _LOWEST))] if op in ("<", ">") else []
    low = Version(major, minor or 0, patch or 0, pre)
    if op == "^":
        if major > 0 or minor is None:
            high = Version(major + 1, 0, 0, _LOWEST)
        elif minor > 0 or patch is None:
            high = Version(0, minor + 1, 0, _LOWEST)
        else:
            high = Version(0, 0, patch + 1, _LOWEST)
        return [(">=", low), ("<", high)]
    if op.startswith("~"):
        return [(">=", low), ("<", _next(major, minor))]
    if patch is None:  # 1.x or 1.2.x, on its own or behind an operator
        after = _next(major, minor)
        return {
            "": [(">=", low), ("<", after)],
            "=": [(">=", low), ("<", after)],
            ">=": [(">=", low)],
            "<": [("<", Version(major, minor or 0, 0, _LOWEST))],
            ">": [(">=", after)],
            "<=": [("<", after)],
        }[op]
    return [(op or "=", low)]


def _holds(version: Version, bound: Bound) -> bool:
    op, other = bound
    return {
        "=": version == other,
        ">": version > other,
        ">=": version >= other,
        "<": version < other,
        "<=": version <= other,
    }[op]


def _alternative(text: str) -> list[Bound] | None:
    text = text.strip()
    if " - " in text:
        first, _, last = text.partition(" - ")
        low, high = _bounds(">=", first.strip()), _bounds("<=", last.strip())
        return None if low is None or high is None else low + high
    out: list[Bound] = []
    rest = _COMPARATOR.sub("", text).strip()
    if rest:
        return None
    for op, value in _COMPARATOR.findall(text):
        bounds = _bounds(op, value)
        if bounds is None:
            return None
        out += bounds
    return out


def npm(version: str, spec: str) -> bool | None:
    installed = semver.parse(version)
    if installed is None:
        return None
    alternatives = [_alternative(part) for part in spec.split("||")]
    for bounds in alternatives:
        if bounds is None or not all(_holds(installed, b) for b in bounds):
            continue
        # Pre-releases only match a range that names a pre-release of the same version.
        if not installed.pre or any(
            b.pre and b.pre != _LOWEST and (b.major, b.minor, b.patch) == installed_core
            for _, b in bounds
            for installed_core in [(installed.major, installed.minor, installed.patch)]
        ):
            return True
    return None if any(b is None for b in alternatives) else False


def cargo(version: str, spec: str) -> bool | None:
    """Cargo's requirements: comma means "and", and a bare version means ^version."""
    parts = [p.strip() for p in spec.split(",") if p.strip()]
    converted = [p if p[0] in "^~<>=*" or "*" in p else f"^{p}" for p in parts]
    return npm(version, " ".join(converted))


def pypi(version: str, spec: str) -> bool | None:
    parsed = pep440.parse(version)
    if parsed is None:
        return None
    try:
        # Poetry also writes ^1.2 and ~1.2, which are not PEP 440.
        if spec[:1] in ("^", "~") and not spec.startswith("~="):
            padded = [*parsed.release, 0, 0][:3]
            return npm(".".join(map(str, padded)), spec)
        allowed = SpecifierSet(spec if spec != "*" else "")
    except InvalidSpecifier:
        return None
    return allowed.contains(parsed, prereleases=parsed.is_prerelease)


def go(version: str, spec: str) -> bool | None:
    """A go.mod requirement is a minimum version."""
    installed, minimum = semver.parse(version), semver.parse(spec)
    return None if installed is None or minimum is None else installed >= minimum


_INTERVAL = re.compile(r"([\[(])([^\[\](),]*)(,?)([^\[\](),]*)([\])])")


def maven(version: str, spec: str) -> bool | None:
    """A plain version is only a preference, which the project may overrule; [1,2) is not."""
    installed = versions.parse_maven(version)
    if installed is None:
        return None
    if spec[:1] not in ("[", "("):
        return None if versions.parse_maven(spec) is None else True
    if _INTERVAL.sub("", spec).strip(", "):
        return None
    for opening, low_text, comma, high_text, closing in _INTERVAL.findall(spec):
        low, high = versions.parse_maven(low_text), versions.parse_maven(high_text)
        if (low_text.strip() and low is None) or (high_text.strip() and high is None):
            return None
        if not comma:
            high = low
        above = low is None or low < installed or (low == installed and opening == "[")
        below = high is None or installed < high or (high == installed and closing == "]")
        if above and below:
            return True
    return False


_CHECKS = {"npm": npm, "pypi": pypi, "cargo": cargo, "go": go, "maven": maven}


def satisfies(ecosystem: str, version: str, spec: str | None) -> bool | None:
    if spec is None:
        return None
    return _CHECKS[ecosystem](version, spec.strip())


def order_key(ecosystem: str, version: str):  # noqa: ANN201
    """Sort key; versions that cannot be parsed sort first."""
    if ecosystem == "pypi":
        return pep440.parse(version) or pep440.ZERO
    if ecosystem == "maven":
        return versions.parse_maven(version) or versions.MAVEN_ZERO
    return semver.parse(version) or Version(0, 0, 0, _LOWEST)


_MAVEN_PRE = re.compile(
    r"(?:^|[\d._-])(?:alpha|beta|milestone|rc|cr|snapshot|preview|pre|ea|dev)(?![a-z])"
    r"|[\d._-][abm]-?\d",
    re.I,
)
_MAVEN_PLAIN = re.compile(r"(?:final|ga|release|sp\d*|v\d{8}\d*)?", re.I)


def maven_variant(version: str) -> str:
    """Builds of one release for different platforms, such as 33.0-jre and 33.0-android."""
    m = re.search(r"[.-]([A-Za-z]\w*)$", version)
    word = m.group(1).lower() if m else ""
    return "" if _MAVEN_PLAIN.fullmatch(word) else word


def is_prerelease(ecosystem: str, version: str) -> bool:
    if ecosystem == "maven":
        return bool(_MAVEN_PRE.search(version))
    if ecosystem == "pypi":
        parsed = pep440.parse(version)
        return parsed is not None and parsed.is_prerelease
    parsed_semver = semver.parse(version)
    return parsed_semver is not None and bool(parsed_semver.pre)


def breaking(ecosystem: str, old: str, new: str) -> bool | None:
    """Whether the version number itself announces an incompatible change."""
    if ecosystem == "pypi":
        a, b = pep440.parse(old), pep440.parse(new)
        return None if a is None or b is None else a.major != b.major
    if ecosystem == "maven":
        # Versions may have any number of parts, so only the first two are compared.
        before, after = (
            tuple(int(p or 0) for p in m.groups())
            if (m := re.match(r"(\d+)(?:\.(\d+))?", v))
            else None
            for v in (old, new)
        )
        if before is None or after is None:
            return None
        return before[0] != after[0] or (before[0] == 0 and before != after)
    x, y = semver.parse(old), semver.parse(new)
    if x is None or y is None:
        return None
    if x.major or y.major:
        return x.major != y.major
    return x.minor != y.minor  # before 1.0 a minor release may break things
