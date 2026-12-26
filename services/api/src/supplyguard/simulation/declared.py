"""What a Dart, Elixir or Swift project asks for itself, and changes to that text.

mix.exs and Package.swift are programs. They are never run: only plain entries are read, and
only plain entries are changed.
"""

import posixpath
import re
from collections.abc import Iterable
from typing import Any

import yaml

from supplyguard.deps.others import swift_name
from supplyguard.intel import semver
from supplyguard.simulation import ranges

FILES = {"pub": "pubspec.yaml", "hex": "mix.exs", "swift": "Package.swift"}
_SECTIONS = ("dependencies", "dev_dependencies", "dependency_overrides")


class CannotEdit(ValueError):
    pass


def beside(ecosystem: str, lockfile: str, files: Iterable[str]) -> list[str]:
    """The files that belong to a lockfile. Each app of an Elixir project has its own."""
    directory = posixpath.dirname(lockfile)
    root = posixpath.join(directory, FILES[ecosystem])
    if ecosystem != "hex":
        return [root] if root in files else []
    return sorted(
        p
        for p in files
        if posixpath.basename(p) == FILES["hex"]
        and (not directory or p.startswith(f"{directory}/"))
        and not {"deps", "node_modules"} & set(p.split("/"))
    )


def read(ecosystem: str, texts: list[str]) -> dict[str, str | None]:
    """Package -> the range asked for, None where that is not a plain one."""
    found: dict[str, str | None] = {}
    for text in texts:
        for name, spec in _READERS[ecosystem](text).items():
            if name in found and found[name] != spec:
                both = [s for s in (found[name], spec) if s]
                # Apps of one Elixir project each have a file, and all ranges have to hold.
                spec = " and ".join(both) if not any(" or " in s for s in both) else None
            found[name] = spec
    return found


# -- pubspec.yaml ----------------------------------------------------------------------


def _pubspec(text: str) -> dict[str, Any]:
    try:
        data = yaml.load(text, Loader=yaml.BaseLoader)  # noqa: S506 - only text, lists, dicts
    except (yaml.YAMLError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def pub_spec(value: Any) -> str | None:
    """A requirement from a pubspec; anything but a version range is named by its source."""
    if isinstance(value, str):
        return value.strip() or "any"
    if isinstance(value, dict):
        for source in ("sdk", "git", "path"):
            if source in value:
                return f"{source}:"
        return str(value.get("version") or "any")
    return "any"


def _read_pubspec(text: str) -> dict[str, str | None]:
    data = _pubspec(text)
    out: dict[str, str | None] = {}
    for section in _SECTIONS:
        entries = data.get(section)
        for name, value in entries.items() if isinstance(entries, dict) else ():
            spec = pub_spec(value)
            out[str(name)] = None if spec is None or ":" in spec else spec
    return out


def dart_sdk(text: str) -> str | None:
    environment = _pubspec(text).get("environment")
    value = environment.get("sdk") if isinstance(environment, dict) else None
    return str(value) if value else None


def uses_flutter(text: str) -> bool:
    entries = _pubspec(text).get("dependencies")
    return isinstance(entries, dict) and "flutter" in entries


def edit_pubspec(text: str, change: dict[str, Any], new_spec: str | None) -> str:
    name, target = change["name"], change.get("new_name") or change["name"]
    before, lines, section, found = _pubspec(text), [], "", 0
    entry = re.compile(rf"(\s+){re.escape(name)}(\s*:\s*)(['\"]?)([^'\"#\r\n]*?)\3(\s*(?:#.*)?)$")
    for line in re.findall(r"[^\n]*\n|[^\n]+$", text):
        if m := re.match(r"([\w-]+)\s*:", line):
            section = m.group(1)
        body = line.rstrip("\r\n")
        m = entry.match(body) if section in _SECTIONS else None
        if m is None:
            lines.append(line)
            continue
        found += 1
        if change["action"] == "remove":
            continue
        quote = m.group(3) or ('"' if re.search(r"[<>\s]", new_spec or "") else "")
        written = f"{m.group(1)}{target}{m.group(2).rstrip()} {quote}{new_spec}{quote}{m.group(5)}"
        lines.append(written + line[len(body) :])
    after = "".join(lines)
    expected = _pubspec(text)
    for part in _SECTIONS:
        entries = expected.get(part)
        if isinstance(entries, dict) and name in entries:
            if not isinstance(entries[name], str):
                raise CannotEdit  # from Git, a path or another server
            del entries[name]
            if change["action"] != "remove":
                entries[target] = new_spec
    now = _pubspec(after)
    for part in _SECTIONS:  # an emptied section reads as an empty text
        for data in (expected, now):
            data[part] = data.get(part) or {}
    if not found or now != expected or before == now:
        raise CannotEdit
    return after


# -- mix.exs ---------------------------------------------------------------------------

_MIX = re.compile(r'\{\s*:(\w+)\s*,\s*(?:"([^"]*)")?')


def _code(text: str) -> str:
    """The text with comments blanked, so that positions stay. "#{…}" is no comment."""
    return re.sub(r"(?m)(?:(?<=\s)|^)#(?!\{)[^\n]*", lambda m: " " * len(m.group(0)), text)


def _read_mix(text: str) -> dict[str, str | None]:
    return {m.group(1): m.group(2) for m in _MIX.finditer(_code(text))}


def edit_mix(text: str, change: dict[str, Any], new_spec: str | None) -> str:
    name = change["name"]
    found = [m for m in _MIX.finditer(_code(text)) if m.group(1) == name]
    if len(found) != 1 or found[0].group(2) is None:
        raise CannotEdit
    m = found[0]
    if change["action"] == "set":
        return text[: m.start(2)] + str(new_spec) + text[m.end(2) :]
    line = text.rfind("\n", 0, m.start()) + 1
    whole = re.compile(r"[ \t]*\{[^{}\n]*\}[ \t]*,?[ \t]*(?:#[^\n]*)?\r?\n").match(text, line)
    if whole is None:
        raise CannotEdit
    if change["action"] == "remove":
        return text[:line] + text[whole.end() :]
    rest = text[m.end() : whole.end()]
    if ":" in rest.partition("#")[0]:
        raise CannotEdit  # options that belong to the old package
    head = text[line : m.start()] + f'{{:{change["new_name"]}, "{new_spec}"'
    return text[:line] + head + text[m.end() :]


# -- Package.swift ---------------------------------------------------------------------

_SWIFT_VERSION = r'"(\d+(?:\.\d+){0,2}(?:[-+][\w.+-]*)?)"'
_SWIFT_KINDS = (
    ("=", re.compile(rf"\bexact\s*[:(]\s*{_SWIFT_VERSION}")),
    ("~", re.compile(rf"\.upToNextMinor\s*\(\s*from\s*:\s*{_SWIFT_VERSION}")),
    ("^", re.compile(rf"\bfrom\s*:\s*{_SWIFT_VERSION}")),
    ("..", re.compile(rf"{_SWIFT_VERSION}\s*\.\.([.<])\s*{_SWIFT_VERSION}")),
)


def _swift_code(text: str) -> str:
    def blank(m: re.Match[str]) -> str:
        return m.group(0) if m.group(0)[0] == '"' else re.sub(r"[^\n]", " ", m.group(0))

    return re.sub(r'"(?:\\.|[^"\\\n])*"|//[^\n]*|/\*.*?\*/', blank, text, flags=re.S)


def _calls(code: str, name: str) -> list[tuple[int, int]]:
    """Where `.name( … )` starts and ends."""
    out = []
    for m in re.finditer(rf"\.{name}\s*\(", code):
        depth, quoted = 0, False
        for i in range(m.end() - 1, len(code)):
            c = code[i]
            if c == '"' and code[i - 1] != "\\":
                quoted = not quoted
            elif not quoted:
                depth += (c == "(") - (c == ")")
                if depth == 0:
                    out.append((m.start(), i + 1))
                    break
    return out


def _full(version: str) -> str:
    core = re.match(r"\d+(?:\.\d+)*", version)
    assert core is not None
    return ".".join([*core.group(0).split("."), "0", "0"][:3]) + version[core.end() :]


def _swift_spec(entry: str) -> tuple[str | None, re.Match[str] | None]:
    """The range in npm's notation, which has the same meaning."""
    for kind, pattern in _SWIFT_KINDS:
        if m := pattern.search(entry):
            low = _full(m.group(1))
            parsed = semver.parse(low)
            if parsed is None:
                return None, m
            if kind == "=":
                return f"={low}", m
            if kind == "~":
                return f">={low} <{parsed.major}.{parsed.minor + 1}.0", m
            if kind == "^":
                return f">={low} <{parsed.major + 1}.0.0", m
            return f">={low} <{'=' if m.group(2) == '.' else ''}{_full(m.group(3))}", m
    return ("branch:", None) if re.search(r"\b(?:branch|revision)\b", entry) else (None, None)


def _swift_entries(text: str) -> list[tuple[str, int, int]]:
    code, out = _swift_code(text), []
    for start, end in _calls(code, "package"):
        url = re.search(r'\burl\s*:\s*"([^"]+)"', code[start:end])
        name = swift_name(url.group(1)) if url else None
        if name:
            out.append((name, start, end))
    return out


def _read_swift(text: str) -> dict[str, str | None]:
    code = _swift_code(text)
    out: dict[str, str | None] = {}
    for name, start, end in _swift_entries(text):
        spec = _swift_spec(code[start:end])[0]
        out[name] = None if spec is None or ":" in spec else spec
    return out


def swift_requirements(text: str) -> dict[str, tuple[str | None, bool]]:
    """What a published package asks for, and whether only its tests or its documentation
    need it: Swift does not fetch that for those who use the package."""
    code = _swift_code(text)
    tests = _calls(code, "testTarget")
    out = {}
    for name, start, end in _swift_entries(text):
        short = re.escape(name.rpartition("/")[2])
        uses = [m.start() for m in re.finditer(rf'package\s*:\s*"{short}"', code, re.I)]
        only_tests = bool(uses) and all(any(a <= u < b for a, b in tests) for u in uses)
        out[name] = (_swift_spec(code[start:end])[0], only_tests or "swift-docc-plugin" in name)
    return out


def edit_swift(text: str, change: dict[str, Any], _new_spec: str | None) -> str:
    """Only versions: a package also appears in the targets that use it."""
    code = _swift_code(text)
    found = [(s, e) for name, s, e in _swift_entries(text) if name == change["name"]]
    if change["action"] != "set" or len(found) != 1:
        raise CannotEdit
    start, end = found[0]
    spec, m = _swift_spec(code[start:end])
    if spec is None or m is None:
        raise CannotEdit
    version = change["version"].removeprefix("v")
    if m.re is _SWIFT_KINDS[3][1]:
        a, b, new = m.start(), m.end(), f'from: "{version}"'
    else:
        a, b, new = m.start(1), m.end(1), version
    return text[: start + a] + new + text[start + b :]


_READERS = {"pub": _read_pubspec, "hex": _read_mix, "swift": _read_swift}
EDITORS = {"pub": edit_pubspec, "hex": edit_mix, "swift": edit_swift}


def edit(
    files: dict[str, str], paths: list[str], change: dict[str, Any], spec_for: Any
) -> dict[str, str]:
    """The changed files among `paths`. A range that already allows the version stays."""
    eco, name, out, met = change["ecosystem"], change["name"], {}, False
    for path in paths:
        own = _READERS[eco](files[path])
        if name not in own:
            continue
        old = own[name]
        if change["action"] == "set" and ranges.satisfies(eco, change["version"], old):
            met = True
            continue
        new = None
        if change["action"] != "remove":
            new = spec_for(eco, None if change.get("new_name") else old, change["version"])
        after = EDITORS[eco](files[path], change, new)
        others = _READERS[eco](after)
        target = change.get("new_name") or name
        left = {n: s for n, s in own.items() if n != name}
        if {n: s for n, s in others.items() if n != target} != left:
            raise CannotEdit
        if change["action"] != "remove" and not ranges.satisfies(
            eco, change["version"], others.get(target)
        ):
            raise CannotEdit
        out[path] = after
    if not out and not met:
        raise CannotEdit
    return out
