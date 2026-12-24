"""Coarse licence categories for SPDX identifiers. A sorting aid, not legal advice."""

import re
from collections.abc import Callable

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


def _any_applies(categories: list[str]) -> str:
    # An unrecognised alternative never makes a recognised one look worse or better.
    known = [c for c in categories if c != "unrecognised"]
    return max(known or categories, key=CATEGORIES.index)


def _evaluate[T](
    value: str,
    identifier: Callable[[str], T],
    all_apply: Callable[[list[T]], T],
    any_applies: Callable[[list[T]], T],
) -> T:
    """OR lets the user choose, so the least restrictive side counts; AND binds both.
    AND takes precedence over OR, as in SPDX."""
    tokens = _TOKEN.findall(value)
    pos = 0

    def peek() -> str | None:
        return tokens[pos].upper() if pos < len(tokens) else None

    def atom() -> T:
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
        result = identifier(word)
        if peek() == "WITH":  # an exception; keep the base licence's category
            pos += 2
            if pos > len(tokens):
                raise ValueError("incomplete exception")
        return result

    def conjunction() -> T:
        nonlocal pos
        parts = [atom()]
        while peek() == "AND":
            pos += 1
            parts.append(atom())
        return all_apply(parts)

    def alternatives() -> T:
        nonlocal pos
        parts = [conjunction()]
        while peek() == "OR":
            pos += 1
            parts.append(conjunction())
        return any_applies(parts)

    result = alternatives()
    if pos != len(tokens):
        raise ValueError("trailing tokens")
    return result


def _expression(value: str) -> str:
    if len(value) > 512:
        return "unrecognised"
    return _evaluate(value, _identifier, _all_apply, _any_applies)


def categorise(licenses: list[str]) -> str:
    """Category of a component. Several separate licences are treated as all applying."""
    if not licenses:
        return "unknown"
    found = []
    for value in licenses:
        try:
            found.append(_expression(value))
        except (ValueError, RecursionError):
            found.append("unrecognised")
    return _all_apply(found)


# -- Policies --------------------------------------------------------------------------

ACTIONS = ("allow", "review", "deny")  # least to most strict


def decide(licenses: list[str], rules: dict[str, str], exceptions: dict[str, str]) -> str:
    """What a policy says about a component. `rules` maps every category to an action and
    `exceptions` maps single licence ids (lower case) to one, which takes precedence.

    With "A OR B" the least strict action counts, as the user may choose; otherwise every
    licence applies and the strictest action counts."""

    def identifier(word: str) -> str:
        return exceptions.get(word.lower()) or rules[_identifier(word)]

    def strictest(actions: list[str]) -> str:
        return max(actions, key=ACTIONS.index)

    def mildest(actions: list[str]) -> str:
        return min(actions, key=ACTIONS.index)

    if not licenses:
        return rules["unknown"]
    found = []
    for value in licenses:
        if (exact := exceptions.get(value.lower())) is not None:
            found.append(exact)  # also covers names that are not SPDX ids
            continue
        try:
            if len(value) > 512:
                raise ValueError("too long")
            found.append(_evaluate(value, identifier, strictest, mildest))
        except (ValueError, RecursionError):
            found.append(rules["unrecognised"])
    return strictest(found)
