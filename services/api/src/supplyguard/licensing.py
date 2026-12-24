"""Coarse licence categories for SPDX identifiers. A sorting aid, not legal advice."""

import re

CATEGORIES = (
    "network_copyleft",
    "strong_copyleft",
    "weak_copyleft",
    "permissive",
    "unrecognised",
    "unknown",
)

_PERMISSIVE = {
    "0bsd", "afl-2.1", "afl-3.0", "apache-2.0", "artistic-2.0", "blueoak-1.0.0", "bsd-2-clause",
    "bsd-3-clause", "bsd-3-clause-clear", "bsd-4-clause", "bsl-1.0", "cc-by-3.0", "cc-by-4.0",
    "cc0-1.0", "isc", "mit", "mit-0", "ncsa", "postgresql", "psf-2.0", "python-2.0",
    "unicode-3.0", "unicode-dfs-2016", "unlicense", "upl-1.0", "w3c", "wtfpl", "x11", "zlib",
}  # fmt: skip
_PREFIXES = (
    ("agpl-", "network_copyleft"),
    ("sspl-", "network_copyleft"),
    ("lgpl-", "weak_copyleft"),
    ("gpl-", "strong_copyleft"),
    ("mpl-", "weak_copyleft"),
    ("epl-", "weak_copyleft"),
    ("cddl-", "weak_copyleft"),
    ("eupl-", "strong_copyleft"),
    ("osl-", "network_copyleft"),
)
_TOKEN = re.compile(r"\(|\)|[^\s()]+")


def _all_apply(categories: list[str]) -> str:
    """The most restrictive category; permissive only if nothing is unrecognised."""
    strictest = min(categories, key=CATEGORIES.index)
    if strictest == "permissive" and "unrecognised" in categories:
        return "unrecognised"
    return strictest


def _identifier(value: str) -> str:
    key = value.lower().rstrip("+")
    if key in _PERMISSIVE:
        return "permissive"
    return next((c for prefix, c in _PREFIXES if key.startswith(prefix)), "unrecognised")


def _expression(value: str) -> str:
    """OR lets the user choose, so the least restrictive side counts; AND binds both.
    AND takes precedence over OR, as in SPDX."""
    tokens = _TOKEN.findall(value)
    pos = 0

    def peek() -> str | None:
        return tokens[pos].upper() if pos < len(tokens) else None

    def atom() -> str:
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError("incomplete expression")
        word = tokens[pos]
        pos += 1
        if word == "(":
            inner = alternatives()
            if peek() != ")":
                raise ValueError("unbalanced parentheses")
            pos += 1
            return inner
        if word == ")" or word.upper() in ("AND", "OR", "WITH"):
            raise ValueError("unexpected word")
        category = _identifier(word)
        if peek() == "WITH":  # an exception; keep the base licence's category
            pos += 2
            if pos > len(tokens):
                raise ValueError("incomplete exception")
        return category

    def conjunction() -> str:
        nonlocal pos
        parts = [atom()]
        while peek() == "AND":
            pos += 1
            parts.append(atom())
        return _all_apply(parts)

    def alternatives() -> str:
        nonlocal pos
        parts = [conjunction()]
        while peek() == "OR":
            pos += 1
            parts.append(conjunction())
        # An unrecognised alternative never makes a recognised one look worse or better.
        known = [p for p in parts if p != "unrecognised"]
        return max(known or parts, key=CATEGORIES.index)

    result = alternatives()
    if pos != len(tokens):
        raise ValueError("trailing tokens")
    return result


def categorise(licenses: list[str]) -> str:
    """Category of a component. Several separate licences are treated as all applying."""
    if not licenses:
        return "unknown"
    found = []
    for value in licenses:
        try:
            found.append(_expression(value) if len(value) <= 512 else "unrecognised")
        except (ValueError, RecursionError):
            found.append("unrecognised")
    return _all_apply(found)
