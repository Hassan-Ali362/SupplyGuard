"""Is a package name a likely misspelling of a well-known one?

The bundled lists hold widely used packages. A similar name proves nothing by itself:
plenty of honest packages differ by a letter, which is why callers must combine this with
how established the package is."""

import re
from functools import lru_cache
from importlib import resources

_LISTED = ("npm", "pypi", "cargo")
_LOOKALIKES = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s"})
SUCCESSOR = "adds a number to the end, as successors often do, and so differs"
_MIN_LENGTH = 4  # shorter names are all one edit apart


@lru_cache
def popular(ecosystem: str) -> frozenset[str]:
    if ecosystem not in _LISTED:
        return frozenset()
    path = resources.files("supplyguard.intel") / "popular" / f"{ecosystem}.txt"
    return frozenset(path.read_text("utf-8").split())


def _squash(name: str) -> str:
    return re.sub(r"[-_.]", "", name.lower())


@lru_cache
def _squashed(ecosystem: str) -> dict[str, str]:
    return {_squash(p): p for p in popular(ecosystem)}


def one_edit(a: str, b: str) -> bool:
    """One insertion, deletion, substitution or swap of neighbouring letters."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) > len(b):
        a, b = b, a
    i = next((k for k, (x, y) in enumerate(zip(a, b, strict=False)) if x != y), len(a))
    if len(a) < len(b):
        return a[i:] == b[i + 1 :]
    return a[i + 1 :] == b[i + 1 :] or (
        a[i + 2 :] == b[i + 2 :] and a[i : i + 2] == b[i : i + 2][::-1]
    )


def lookalike(ecosystem: str, name: str) -> tuple[str, str] | None:
    """(well-known package, how the name resembles it), or None."""
    known = popular(ecosystem)
    if name in known or len(name) < _MIN_LENGTH or name.startswith("@"):
        return None
    if name[-1].isdigit() and name[:-1].rstrip("-_.") in known:
        return name[:-1].rstrip("-_."), SUCCESSOR
    squashed = _squash(name)
    table = _squashed(ecosystem)
    if squashed in table:
        return table[squashed], "differs only in punctuation"
    plain = squashed.translate(_LOOKALIKES).replace("rn", "m")
    for key, original in table.items():
        if key != squashed and key.translate(_LOOKALIKES).replace("rn", "m") == plain:
            return original, "uses look-alike characters"
    if len(name) > _MIN_LENGTH:
        for candidate in sorted(known):
            if len(candidate) > _MIN_LENGTH and one_edit(name, candidate):
                return candidate, "differs by one letter"
    return None
