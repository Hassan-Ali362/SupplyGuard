"""Which build of a NuGet package a .NET project uses, by the target framework of both."""

import re
from collections.abc import Iterable

Framework = tuple[str, tuple[int, ...], str]  # family, version, platform such as "windows"

_NAME = re.compile(
    r"\.?(netcoreapp|netstandard|netframework|net)(?:,version=v)?(\d[\d.]*)(?:-([a-z]+)[\d.]*)?"
)
_LABELS = {"core": ".NET", "standard": ".NET Standard", "framework": ".NET Framework"}


def parse(text: str) -> Framework | None:
    m = _NAME.fullmatch(text.strip().lower().partition("/")[0])
    if m is None:
        return None
    family, number, platform = m.group(1), m.group(2), m.group(3) or ""
    if "." in number:
        version = tuple(int(n) for n in number.split(".") if n)
    else:  # net472 is 4.7.2
        version = tuple(int(n) for n in number)
    # .NET Framework ended with 4.8.1; the registry writes some builds for .NET 5 that way.
    if family in ("net", "netframework"):
        family = "core" if version[0] >= 5 else "framework"
    else:
        family = {"netcoreapp": "core", "netstandard": "standard"}[family]
    while len(version) > 1 and version[-1] == 0:
        version = version[:-1]
    return family, version, platform


def _standard(project: Framework) -> tuple[int, ...]:
    """The newest .NET Standard a framework implements."""
    family, version, _ = project
    if family == "core":
        return (2, 1) if version >= (3,) else (2,) if version >= (2,) else (1, 6)
    if family == "framework":
        steps = (((4, 6, 1), (2,)), ((4, 6), (1, 3)), ((4, 5, 1), (1, 2)), ((4, 5), (1, 1)))
        return next((standard for since, standard in steps if version >= since), (0,))
    return version


def nearest(project: Framework, groups: Iterable[str]) -> str | None:
    """The best match among a package's framework groups; None if it has none that fits."""
    best: tuple[tuple, str] | None = None
    for group in groups:
        offered = parse(group)
        if group.strip().lower() in ("", "any"):
            rank: tuple = (0,)
        elif offered is None:
            continue
        elif offered[0] == project[0] and offered[1] <= project[1]:
            if offered[2] not in ("", project[2]):
                continue
            rank = (3, offered[1], offered[2])
        elif offered[0] == "standard" and offered[1] <= _standard(project):
            rank = (2, offered[1], "")
        elif offered[0] == "framework" and project[0] == "core" and project[1] >= (2,):
            rank = (1, offered[1], "")  # accepted as a last resort, with a warning
        else:
            continue
        if best is None or rank > best[0]:
            best = rank, group
    return best[1] if best else None


def describe(groups: Iterable[str]) -> str:
    """The oldest framework of each family, for a person to read."""
    oldest: dict[str, tuple[int, ...]] = {}
    for family, version, _ in filter(None, map(parse, groups)):
        oldest[family] = min(oldest.get(family, version), version)
    texts = [
        f"{_LABELS[f]} {'.'.join(map(str, v if len(v) > 1 else (*v, 0)))}"
        for f, v in sorted(oldest.items())
    ]
    return " or ".join(texts) or "another framework"
