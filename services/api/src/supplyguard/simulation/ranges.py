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


_COMPOSER_PART = re.compile(r"(\^|~|>=|<=|!=|<>|==|>|<|=)?\s*([^\s,<>=^~!]+)")
_NUMBERS = re.compile(r"v?(\d+)(?:\.(\d+|[x*]))?(?:\.(\d+|[x*]))?(?:\.(\d+|[x*]))?", re.I)


def _composer_bounds(op: str, text: str) -> list[tuple[str, tuple]] | None:
    text = re.sub(r"@\w+$", "", text)  # "^1.0@dev" only allows less stable versions
    if text in ("*", "x", ""):
        return []
    core = _NUMBERS.match(text)
    if core is None:
        return None
    parts = [p for p in core.groups() if p is not None]
    wild = next((i for i, p in enumerate(parts) if p in "xX*"), None)
    numbers = [int(p) for p in parts[:wild]]

    def at(values: list[int]) -> tuple:
        """The lowest version with these numbers, below its own pre-releases."""
        return versions.parse_composer(".".join(map(str, values)) + "-dev") or ()

    def after(position: int) -> tuple:
        return at([*numbers[: position - 1], numbers[position - 1] + 1])

    if wild == 0:
        return []
    if wild is not None:
        return [(">=", at(numbers)), ("<", after(wild))] if op in ("", "=", "==") else None
    exact = versions.parse_composer(text)
    if exact is None:
        return None
    low = at(numbers) if core.end() == len(text) else exact
    if op == "^":
        first = next((i for i, n in enumerate(numbers[:3]) if n), len(numbers[:3]) - 1)
        return [(">=", low), ("<", after(first + 1))]
    if op == "~":
        return [(">=", low), ("<", after(max(1, len(numbers) - 1)))]
    if op in (">=", "<"):
        return [(op, low)]
    return [({"": "=", "==": "=", "<>": "!="}.get(op, op), exact)]


def packagist(version: str, spec: str) -> bool | None:
    installed = versions.parse_composer(version)
    if installed is None:
        return None
    unknown = False
    for alternative in re.split(r"\|\|?", spec):
        alternative = re.split(r"\s+as\s+", alternative.strip())[0].partition("#")[0]
        if alternative.lower().startswith("dev-") or alternative.lower().endswith(".x-dev"):
            continue  # a branch, never a released version
        bounds: list[tuple[str, tuple]] | None = []
        if " - " in alternative:
            first, _, last = alternative.partition(" - ")
            low = _composer_bounds(">=", first.strip())
            partial = re.fullmatch(r"v?\d+(\.\d+)?", last.strip())
            high = (
                _composer_bounds("", f"{last.strip()}.*")
                if partial
                else _composer_bounds("<=", last.strip())
            )
            bounds = None if low is None or high is None else low + high[-1:]
        elif _COMPOSER_PART.sub("", alternative).strip(" ,"):
            bounds = None
        else:
            for op, text in _COMPOSER_PART.findall(alternative):
                part = _composer_bounds(op, text)
                bounds = None if part is None or bounds is None else bounds + part
        if bounds is None:
            unknown = True
        elif all(_compare(installed, op, bound) for op, bound in bounds):
            return True
    return None if unknown else False


def _compare(version: tuple, op: str, other: tuple) -> bool:
    return {
        "=": version == other,
        "!=": version != other,
        ">": version > other,
        ">=": version >= other,
        "<": version < other,
        "<=": version <= other,
    }[op]


def _gem_release(version: str) -> list[str]:
    """The numbers before any letter: 2.0.0.rc1 belongs to 2.0.0."""
    parts = version.replace("-", ".pre.").split(".")
    return parts[: next((i for i, p in enumerate(parts) if not p.isdigit()), len(parts))]


def rubygems(version: str, spec: str) -> bool | None:
    """Every part has to hold: "~> 1.4, >= 1.4.2"."""
    installed = versions.parse_gem(version)
    if installed is None:
        return None
    for part in filter(None, (p.strip() for p in spec.split(","))):
        m = re.fullmatch(r"(~>|>=|<=|!=|=|>|<)?\s*(\S+)", part)
        wanted = versions.parse_gem(m.group(2)) if m else None
        if m is None or wanted is None:
            return None
        op = m.group(1) or "="
        if op == "~>":
            numbers = _gem_release(m.group(2))
            numbers = numbers[:-1] or numbers
            above = versions.parse_gem(".".join([*numbers[:-1], str(int(numbers[-1]) + 1)]))
            release = versions.parse_gem(".".join(_gem_release(version)))
            if above is None or release is None:
                return None
            if installed < wanted or release >= above:
                return False
        elif not _compare(installed, op, wanted):
            return False
    return True


def _nuget_interval(spec: str) -> tuple[str, bool, str, bool] | None:
    """Lowest and highest version, empty where there is none, and whether they count."""
    if m := re.fullmatch(r"([\[(])\s*([^,\s]*)\s*(,?)\s*([^,\s]*)\s*([\])])", spec):
        opening, low, comma, high, closing = m.groups()
        found = (low, opening == "[", high if comma else low, closing == "]")
    elif m := re.fullmatch(r"((?:\d+\.){0,3})\*", spec):  # 6.*: the newest 6.x
        numbers = [int(n) for n in m.group(1).split(".") if n]
        above = ".".join(map(str, [*numbers[:-1], numbers[-1] + 1])) if numbers else ""
        found = (".".join(map(str, numbers or [0])), True, above and f"{above}-0", False)
    else:
        found = (spec, True, "", False)
    known = all(not v or versions.parse_nuget(v) for v in (found[0], found[2]))
    return found if known and spec else None


def nuget_floor(spec: str) -> str | None:
    """The lowest version of a range, which is what NuGet installs if it exists."""
    interval = _nuget_interval(spec.strip())
    return interval[0] or None if interval else None


def nuget(version: str, spec: str) -> bool | None:
    """A plain "1.0" is a minimum. "[1.0, 2.0)" has an upper end, "[1.0]" is exact."""
    installed, interval = versions.parse_nuget(version), _nuget_interval(spec)
    if installed is None or interval is None:
        return None
    low, low_counts, high, high_counts = interval
    if low and not _compare(installed, ">=" if low_counts else ">", versions.parse_nuget(low)):
        return False
    return not high or _compare(installed, "<=" if high_counts else "<", versions.parse_nuget(high))


def _pub_key(version: str) -> tuple[Version, tuple] | None:
    """Unlike others, Dart orders versions by what follows a plus sign as well."""
    parsed = semver.parse(version)
    if parsed is None:
        return None
    build = version.partition("+")[2]
    parts = ((0, int(p), "") if p.isdigit() else (1, 0, p) for p in build.split(".") if p)
    return parsed, tuple(parts)


def pub(version: str, spec: str) -> bool | None:
    installed = _pub_key(version)
    if installed is None or not spec:
        return None
    if spec == "any":
        return True
    pattern = r"(\^|>=|<=|>|<)?\s*(\d[^\s<>=^]*)"
    if re.sub(pattern, "", spec).strip():
        return None
    for op, text in re.findall(pattern, spec):
        bound = _pub_key(text)
        if bound is None:
            return None
        v = bound[0]
        if op == "^":
            above = Version(v.major + 1, 0, 0) if v.major else Version(0, v.minor + 1, 0)
            if installed < bound or not installed[0] < Version(
                above.major, above.minor, 0, _LOWEST
            ):
                return False
        elif op == "<" and not v.pre:  # early versions of the excluded one do not count either
            if not installed[0] < Version(v.major, v.minor, v.patch, _LOWEST):
                return False
        elif not _compare(installed, op or "=", bound):
            return False
    return True


def hex_pm(version: str, spec: str) -> bool | None:
    installed = semver.parse(version)
    if installed is None or not spec:
        return None
    unknown = False
    for alternative in re.split(r"\s+or\s+", spec):
        fits: bool | None = True
        early = False
        for part in re.split(r"\s+and\s+", alternative):
            m = re.fullmatch(r"\s*(~>|==|!=|>=|<=|>|<)?\s*(\d+(?:\.\d+){0,2})([-+]\S+)?\s*", part)
            numbers = m.group(2).split(".") if m else []
            wanted = (
                semver.parse(".".join([*numbers, "0", "0"][:3]) + (m.group(3) or "")) if m else None
            )
            if m is None or wanted is None:
                fits = None
                break
            early = early or bool(wanted.pre)
            op = m.group(1) or "="
            if op == "~>":
                above = _next(wanted.major, wanted.minor if len(numbers) > 2 else None)
                fits = fits and wanted <= installed < above
            else:
                fits = fits and _compare(installed, "=" if op == "==" else op, wanted)  # type: ignore[arg-type]
        if fits is None:
            unknown = True
        elif fits and (early or not installed.pre):
            return True
    return None if unknown else False


_CHECKS = {
    "npm": npm,
    "pypi": pypi,
    "cargo": cargo,
    "go": go,
    "maven": maven,
    "packagist": packagist,
    "rubygems": rubygems,
    "nuget": nuget,
    "pub": pub,
    "hex": hex_pm,
    "swift": npm,  # ranges are written this way (simulation/declared.py)
}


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
    if ecosystem == "packagist":
        return versions.parse_composer(version) or versions.COMPOSER_ZERO
    if ecosystem == "rubygems":
        return versions.parse_gem(version) or versions.GEM_ZERO
    if ecosystem == "nuget":
        return versions.parse_nuget(version) or versions.NUGET_ZERO
    if ecosystem == "pub":
        return _pub_key(version) or (Version(0, 0, 0, _LOWEST), ())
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
    if ecosystem == "packagist":
        composer = versions.parse_composer(version)
        return composer is None or composer[1] < 4 or composer[3] == 0
    if ecosystem == "rubygems":
        return re.search(r"[A-Za-z]", version) is not None
    if ecosystem == "nuget":
        found = versions.parse_nuget(version)
        return found is None or bool(found[2])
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
    if ecosystem in ("maven", "packagist", "rubygems", "nuget"):
        # Versions may have any number of parts, so only the first two are compared.
        before, after = (
            tuple(int(p or 0) for p in m.groups())
            if (m := re.match(r"v?(\d+)(?:\.(\d+))?", v))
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
