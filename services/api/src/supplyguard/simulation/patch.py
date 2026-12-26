"""Turns a simulation's manifest changes into a unified diff for a person to review.

Nothing is written to the repository. Every edit is made on the text, so formatting and
comments survive, and is then checked by parsing the file again: if anything but the
intended value changed, the edit is dropped and described in words instead. Lockfiles are
never generated, because only the package manager can do that correctly.
"""

import difflib
import json
import posixpath
import re
import tomllib
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

import yaml
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from supplyguard.deps.golang import parse_go_mod
from supplyguard.deps.model import LockfileError
from supplyguard.deps.nuget import PROJECT_FILES, SHARED
from supplyguard.deps.others import swift_name
from supplyguard.simulation import ranges
from supplyguard.simulation.declared import beside, edit, uses_flutter
from supplyguard.simulation.engine import updated_spec
from supplyguard.simulation.gradlefiles import build_file, edit_gradle, reads
from supplyguard.simulation.msbuild import edit_project, project_file
from supplyguard.simulation.pom import edit_pom
from supplyguard.simulation.registry import valid_name

_NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_PNPM_SETTINGS = "pnpm-workspace.yaml"
_COMPOSER_SECTIONS = ("require", "require-dev")
_SOLUTIONS = (".sln", ".slnx")
_LOCKED = {  # the names in lockfiles whose tools need all moving packages in one command
    "bundler": re.compile(r"^ {4}([\w.-]+) \(", re.MULTILINE),
    "pub": re.compile(r"^ {2}(\w+):\s*$", re.MULTILINE),
    "mix": re.compile(r'^\s*"(\w+)":', re.MULTILINE),
    "swiftpm": re.compile(r'"(?:location|repositoryURL)"\s*:\s*"([^"]+)"'),
}
_SAFE_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+!_-]*$")
_REQUIREMENTS = re.compile(r"(^|/)[^/]*requirements[^/]*\.(txt|in)$|(^|/)requirements/[^/]+\.txt$")


@dataclass
class Patch:
    diff: str = ""
    files: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)  # to run afterwards, by a person
    manual: list[str] = field(default_factory=list)  # changes that could not be written


class _CannotEdit(Exception):
    """The text, if any, is said instead of the usual description."""


def wanted(path: str) -> bool:
    name = posixpath.basename(path)
    return (
        name in {*_MANIFESTS.values()}
        or name.endswith(".gemspec")
        or name in SHARED
        or name == _PNPM_SETTINGS
        or name == "yarn.lock"  # says which Yarn it belongs to
        or name == "Gemfile.lock"  # and this one, which gems a command may name
        or name in ("pubspec.lock", "mix.lock", "Package.resolved")
        or name == "Cargo.lock"  # and whether it still fits the manifests
        or reads(path)
        or name.lower().endswith((*PROJECT_FILES, *_SOLUTIONS))
        or bool(_REQUIREMENTS.search(path))
    )


# -- package.json ----------------------------------------------------------------------


def _json_block(text: str, key: str, start: int = 0, end: int | None = None) -> tuple[int, int]:
    """Offsets inside the braces of a flat `"key": { … }` object."""
    m = re.compile(rf'"{re.escape(key)}"\s*:\s*\{{').search(text, start, end or len(text))
    if m is None:
        raise _CannotEdit
    decoder = json.JSONDecoder()
    _, stop = decoder.raw_decode(text, m.end() - 1)
    return m.end(), stop - 1


def _json_edit(text: str, change: dict[str, Any], tool: str) -> str:
    before = json.loads(text)
    expected = json.loads(text)
    if change["action"] == "override":
        return _json_override(text, before, change, tool)
    eco, new_name = change["ecosystem"], change.get("new_name")
    # Composer ignores case in names, and PHP writes "/" as "\/" unless told not to.
    found = [
        (section, name)
        for section in (_COMPOSER_SECTIONS if eco == "packagist" else _NPM_SECTIONS)
        for name in before.get(section) or {}
        if name == change["name"] or (eco == "packagist" and name.lower() == change["name"])
    ]
    if not found:
        raise _CannotEdit

    def written(value: str) -> str:
        return re.escape(json.dumps(value, ensure_ascii=False)).replace("/", r"\\?/")

    for section, name in found:
        old = before[section][name]
        start, stop = _json_block(text, section)
        entry = re.compile(rf"{written(name)}(\s*:\s*){written(old)}")
        m = entry.search(text, start, stop)
        if m is None:
            raise _CannotEdit
        if change["action"] == "remove":
            a, b = m.span()
            if tail := re.compile(r"\s*,").match(text, b, stop):
                b = tail.end()
                a = len(text[:a].rstrip(" \t"))  # take the whole line
                if text[a - 1] == "\n" and text[b : b + 1] in ("\n", "\r"):
                    b += 2 if text[b : b + 2] == "\r\n" else 1
            elif head := re.search(r",\s*$", text[start:a]):
                a = start + head.start()
            text = text[:a] + text[b:]
            del expected[section][name]
            continue
        target = new_name or name
        spec = updated_spec(eco, None if new_name else old, change["version"])
        if new_name and target in expected[section]:
            raise _CannotEdit
        key = json.dumps(target).replace("/", r"\/" if r"\/" in m.group(0) else "/")
        text = f"{text[: m.start()]}{key}{m.group(1)}{json.dumps(spec)}{text[m.end() :]}"
        expected[section].pop(name)
        expected[section][target] = spec
    if json.loads(text) != expected:
        raise _CannotEdit
    return text


def _json_override(text: str, before: dict[str, Any], change: dict[str, Any], tool: str) -> str:
    name, version, spec = change["name"], change["version"], change.get("old_spec")
    declared = any(name in (before.get(s) or {}) for s in _NPM_SECTIONS)
    if tool == "yarn":
        if spec:
            raise _CannotEdit  # Yarn cannot limit a resolution to one requested range
        path, key, value = ["resolutions"], name, version
    else:
        path = ["pnpm", "overrides"] if tool == "pnpm" else ["overrides"]
        key = f"{name}@{spec}" if spec else name
        # npm refuses an override that differs from a direct dependency's own range.
        value = f"${name}" if declared and not spec else version
    expected = json.loads(text)
    holder = expected
    for part in path:
        holder = holder.setdefault(part, {})
        if not isinstance(holder, dict):
            raise _CannotEdit
    if holder.get(key) == value:
        return text
    if key in holder:
        raise _CannotEdit
    holder[key] = value
    # New keys go at the end of an existing object, or of the file.
    unit = m.group(1) if (m := re.search(r'\n([ \t]+)"', text)) else "  "
    newline = "\r\n" if "\r\n" in text else "\n"
    existing = 0
    current: Any = before
    start, stop = text.index("{") + 1, text.rstrip().rindex("}")
    for part in path:
        if not isinstance(current, dict) or part not in current:
            break
        current = current[part]
        start, stop = _json_block(text, part, start, stop)
        existing += 1
    missing = path[existing:]
    value_text = json.dumps(value)
    lines = [f"{unit * (existing + 1 + i)}{json.dumps(p)}: {{" for i, p in enumerate(missing)]
    lines.append(f"{unit * (len(path) + 1)}{json.dumps(key)}: {value_text}")
    lines += [f"{unit * (existing + 1 + i)}}}" for i in reversed(range(len(missing)))]
    body = text[start:stop].rstrip()
    block = newline.join([f"{body}{',' if body else ''}", *lines, unit * existing])
    text = f"{text[:start]}{block}{text[stop:]}"
    if json.loads(text) != expected:
        raise _CannotEdit
    return text


def _pnpm_place(root: str, files: dict[str, str]) -> str:
    """The file whose overrides pnpm reads: package.json before version 10, both in 10, and only
    pnpm-workspace.yaml from 11 on, where those in package.json are ignored without a word."""
    data = json.loads(files[root])
    used = re.match(r"pnpm@(\d+)", str(data.get("packageManager") or ""))
    present = isinstance(data.get("pnpm"), dict) and "overrides" in data["pnpm"]
    if (used and int(used[1]) < 10) or (present and (not used or int(used[1]) == 10)):
        return root
    return posixpath.join(posixpath.dirname(root), _PNPM_SETTINGS)


def _pnpm_override(text: str, change: dict[str, Any]) -> str:
    version, spec = change["version"], change.get("old_spec")
    key = f"{change['name']}@{spec}" if spec else change["name"]
    before = yaml.safe_load(text) or {}
    held = before.get("overrides") or {}
    if held.get(key) == version:
        return text
    if key in held:
        raise _CannotEdit
    newline = "\r\n" if "\r\n" in text else "\n"
    if text and not text.endswith("\n"):
        text += newline
    unit = "  "
    if m := re.search(
        r"^overrides:[ \t]*(?:#[^\n]*)?\r?\n(?:(?:[ \t]*(?:#[^\n]*)?\r?\n)*([ ]+)\S)?", text, re.M
    ):
        unit, at = m[1] or unit, text.index("\n", m.start()) + 1
    else:
        text, at = f"{text}overrides:{newline}", len(text) + len("overrides:") + len(newline)
    line = f"{unit}{json.dumps(key)}: {json.dumps(version)}{newline}"
    text = text[:at] + line + text[at:]
    if yaml.safe_load(text) != before | {"overrides": held | {key: version}}:
        raise _CannotEdit
    return text


# -- TOML ------------------------------------------------------------------------------


def _leaves(value: Any, path: tuple = ()) -> dict[tuple, Any]:
    if isinstance(value, dict):
        out: dict[tuple, Any] = {}
        for k, v in value.items():
            out |= _leaves(v, (*path, k))
        return out or {path: {}}
    if isinstance(value, list):
        return {(*path, "[]", json.dumps(v, default=str, sort_keys=True)): True for v in value}
    return {path: value}


def _check_toml(before: str, after: str, names: set[str], most: int) -> str:
    """Only entries of the named packages may differ."""
    try:
        old, new = _leaves(tomllib.loads(before)), _leaves(tomllib.loads(after))
    except tomllib.TOMLDecodeError as exc:
        raise _CannotEdit from exc
    changed = [k for k in old.keys() | new.keys() if old.get(k) != new.get(k)]
    wanted_names = {canonicalize_name(n) for n in names}
    for path in changed:
        words = {canonicalize_name(w) for part in path for w in re.findall(r"[\w.-]+", str(part))}
        if not words & wanted_names:
            raise _CannotEdit
    if not changed or len(changed) > most:
        raise _CannotEdit
    return after


def _toml_table(text: str, change: dict[str, Any]) -> str:
    """`name = "1.0"`, `name = { version = "1.0" }` or `[dependencies.name]`."""
    eco, name, new_name = change["ecosystem"], change["name"], change.get("new_name")
    out, section, count = [], "", 0
    in_own_table = False
    for line in text.splitlines(keepends=True):
        if header := re.match(r"\s*\[+\s*([^\]]+?)\s*\]+", line):
            section = header.group(1)
            last = section.rpartition(".")[2].strip("\"'")
            in_own_table = "dependencies" in section and _same(eco, last, name)
            if in_own_table and change["action"] != "set":
                raise _CannotEdit
        relevant = "dependencies" in section or section in ("packages", "dev-packages")
        entry = re.match(r"(\s*)([\"']?)([\w.-]+)\2(\s*=\s*)(.*)", line, re.S)
        if in_own_table and entry and entry.group(3) == "version":
            line = _version_value(line, change)
            count += 1
        elif relevant and not in_own_table and entry and _same(eco, entry.group(3), name):
            count += 1
            if change["action"] == "remove":
                if "{" in line and "}" not in line:
                    raise _CannotEdit
                continue
            if change["action"] == "replace":
                spec = updated_spec(eco, None, change["version"])
                end = "\r\n" if line.endswith("\r\n") else "\n"
                line = f'{entry.group(1)}{new_name}{entry.group(4)}"{spec}"{end}'
            else:
                line = _version_value(line, change)
        out.append(line)
    if not count:
        raise _CannotEdit
    return _check_toml(text, "".join(out), {name, new_name or name}, 6 * count)


def _crate_line(version: str) -> str:
    """The part of a version that Cargo installs only once, so it names one copy exactly."""
    major, minor, patch = [*version.partition("+")[0].split("."), "0", "0"][:3]
    if "-" in version:
        return version  # a shorter form never means a prerelease
    return major if major != "0" else f"0.{minor}" if minor != "0" else f"0.0.{patch}"


def _cargo_edit(text: str, change: dict[str, Any], path: str, files: dict[str, str]) -> str:
    """`files` has the originals; `text` may hold earlier changes."""
    name = change["name"]
    try:
        data = tomllib.loads(files[path])
        crates = tomllib.loads(files.get(change["lockfile"], "")).get("package", [])
    except tomllib.TOMLDecodeError as exc:
        raise _CannotEdit from exc
    locked = [c["version"] for c in crates if c["name"] == name]
    if change["action"] in ("remove", "replace"):
        uses = re.compile(rf"(dep:)?{re.escape(name)}(\??/.*)?")
        named = [
            feature
            for feature, parts in (data.get("features") or {}).items()
            if any(uses.fullmatch(p) for p in parts)
        ]
        if named:
            raise _CannotEdit(
                f"{_describe(change, path)}. Its features {', '.join(named)} name {name} too; "
                "Cargo refuses the file until they are changed"
            )
    asked = [
        spec
        for where, spec in _leaves(data).items()
        if (where[-1] == name and where[-2:-1] and str(where[-2]).endswith("dependencies"))
        or (where[-2:] == (name, "version") and str(where[-3]).endswith("dependencies"))
    ]
    if (
        change["action"] == "set"
        and asked
        and locked
        and not any(ranges.cargo(v, str(s)) is not False for v in locked for s in asked)
    ):
        # Writing the version there could even lower what the project asks for.
        raise _CannotEdit(
            f"{change['lockfile']} is out of date: {path} asks for {name} {asked[0]}, but "
            f"{', '.join(locked)} is locked. Run cargo update --workspace there and scan again"
        )
    return _toml_table(text, change)


def _version_value(line: str, change: dict[str, Any]) -> str:
    m = re.search(r"(version\s*=\s*)([\"'])([^\"']*)\2", line) or re.match(
        r"([^=]+=\s*)([\"'])([^\"']*)\2", line
    )
    if m is None:
        raise _CannotEdit
    spec = updated_spec(change["ecosystem"], m.group(3), change["version"])
    return f"{line[: m.start(3)]}{spec}{line[m.end(3) :]}"


def _same(ecosystem: str, a: str, b: str) -> bool:
    return canonicalize_name(a) == canonicalize_name(b) if ecosystem == "pypi" else a == b


def _requirement(text: str, change: dict[str, Any]) -> str | None:
    """A PEP 508 string after the change, "" if removed, None if it is another package."""
    try:
        req = Requirement(text)
    except InvalidRequirement:
        return None
    if canonicalize_name(req.name) != canonicalize_name(change["name"]):
        return None
    if req.url:
        raise _CannotEdit
    if change["action"] == "remove":
        return ""
    if change["action"] == "replace":
        new = f"{change['new_name']}{updated_spec('pypi', None, change['version'])}"
    else:
        extras = f"[{','.join(sorted(req.extras))}]" if req.extras else ""
        new = f"{req.name}{extras}{updated_spec('pypi', str(req.specifier), change['version'])}"
    return f"{new};{text.partition(';')[2]}" if req.marker else new


def _pyproject_edit(text: str, change: dict[str, Any], tool: str) -> str:
    if change["action"] == "override":
        return _pyproject_override(text, change, tool)
    count = 0
    out, position = [], 0
    # PEP 621 and dependency groups: quoted requirement strings in arrays.
    for m in re.finditer(r"(?<=[\[,\n\s])([\"'])((?:(?!\1)[^\n])+)\1(\s*,)?", text):
        if re.match(r"\s*=", text[m.end() :]) or re.search(r"=\s*$", text[: m.start()]):
            continue
        new = _requirement(m.group(2), change)
        if new is None:
            continue
        count += 1
        if new and m.group(1) in new:
            raise _CannotEdit
        start, end = m.span()
        if not new:
            line_start = text.rfind("\n", 0, start) + 1
            if not text[line_start:start].strip() and text[end : end + 1] == "\n":
                start, end = line_start, end + 1
            replacement = ""
        else:
            replacement = f"{m.group(1)}{new}{m.group(1)}{m.group(3) or ''}"
        out += [text[position:start], replacement]
        position = end
    if count:
        after = "".join([*out, text[position:]])
        names = {change["name"], change.get("new_name") or change["name"]}
        return _check_toml(text, after, names, 2 * count)
    return _toml_table(text, change)


def _pyproject_override(text: str, change: dict[str, Any], tool: str) -> str:
    name, version = change["name"], change["version"]
    doc = tomllib.loads(text)
    settings = (doc.get("tool") or {}).get(tool) or {}
    text = text if text.endswith("\n") else f"{text}\n"
    if tool == "pdm" and not (settings.get("resolution") or {}).get("overrides"):
        after = f'{text}\n[tool.pdm.resolution.overrides]\n{name} = "{version}"\n'
    elif tool == "uv" and "override-dependencies" not in settings:
        line = f'override-dependencies = ["{name}=={version}"]\n'
        if header := re.search(r"^\[tool\.uv\][^\n]*\n", text, re.M):
            after = text[: header.end()] + line + text[header.end() :]
        else:
            after = f"{text}\n[tool.uv]\n{line}"
    elif tool == "uv":
        m = re.search(r"^override-dependencies\s*=\s*\[", text, re.M)
        if m is None:
            raise _CannotEdit
        after = f'{text[: m.end()]}"{name}=={version}", {text[m.end() :]}'
    else:
        header = re.search(r"^\[tool\.pdm\.resolution\.overrides\][^\n]*\n", text, re.M)
        if header is None:
            raise _CannotEdit
        after = f'{text[: header.end()]}{name} = "{version}"\n{text[header.end() :]}'
    return _check_toml(text, after, {name}, 2)


# -- Line formats ----------------------------------------------------------------------


def _requirements_edit(text: str, change: dict[str, Any]) -> str:
    out, count = [], 0
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        content, hash_mark, comment = body.partition(" #")
        new = _requirement(content.strip(), change) if "--hash" not in body else None
        name = re.match(r"\s*([\w.-]+)", body)
        if new is None and name and _same("pypi", name.group(1), change["name"]):
            raise _CannotEdit  # hashes or options that would no longer fit
        if new is None:
            out.append(line)
            continue
        count += 1
        if new:
            tail = f"{content[len(content.rstrip()) :]}{hash_mark}{comment}"
            out.append(f"{new}{tail}{line[len(body) :]}")
    if not count:
        raise _CannotEdit
    return "".join(out)


def _go_edit(text: str, change: dict[str, Any]) -> str:
    name = change["name"]
    line = re.compile(
        rf"^(?P<head>[ \t]*(?:require[ \t]+)?){re.escape(name)}"
        r"(?P<gap>[ \t]+)(?P<v>v\S+)(?P<tail>[^\n]*)\n?",
        re.M,
    )
    found = [m for m in line.finditer(text) if "=>" not in m.group(0)]
    if len(found) != 1:
        raise _CannotEdit
    m = found[0]
    if change["action"] == "remove":
        after = text[: m.start()] + text[m.end() :]
    else:
        target = change.get("new_name") or name
        end = "\n" if m.group(0).endswith("\n") else ""
        row = f"{m['head']}{target}{m['gap']}{change['version']}{m['tail']}{end}"
        after = text[: m.start()] + row + text[m.end() :]
    try:
        old = {p.name for p in parse_go_mod(text, "go.mod").packages.values()}
        new = {p.name for p in parse_go_mod(after, "go.mod").packages.values()}
    except LockfileError as exc:
        raise _CannotEdit from exc
    if not old ^ new <= {name, change.get("new_name")}:
        raise _CannotEdit
    return after


_GEM_LINE = re.compile(
    r"""^(?P<head>\s*(?:gem|\w+\.add_(?:runtime_|development_)?dependency)[\s(]+)"""
    r"""(?P<q>['"])(?P<name>[\w.-]+)(?P=q)(?P<versions>(?:\s*,\s*(?:'[^']*'|"[^"]*"))*)"""
    r"""(?P<rest>.*)$""",
    re.S,
)
# What may follow the versions: options, a condition, a comment or the closing bracket.
_GEM_REST = re.compile(r"\s*(?:,\s*(?::\w+\s*=>|\w+:)|\)|if\b|unless\b|#|$)")


def _gem_edit(text: str, change: dict[str, Any]) -> str:
    """A Gemfile or gemspec is a Ruby program, so only plain one-line entries are changed."""
    lines = re.findall(r"[^\n]*\n|[^\n]+$", text)
    found = [
        (i, m) for i, line in enumerate(lines) if (m := _GEM_LINE.match(line))
        and m["name"] == change["name"]
    ]  # fmt: skip
    if len(found) != 1:
        raise _CannotEdit
    index, m = found[0]
    code = m["rest"].partition(" #")[0].rstrip()
    if not _GEM_REST.match(m["rest"]) or code.endswith((",", "\\", "(")):
        raise _CannotEdit  # continues on the next line, or takes its version from code
    if change["action"] == "remove":
        del lines[index]
        return "".join(lines)
    quote = m["q"]
    old = ", ".join(a or b for a, b in re.findall(r"""'([^']*)'|"([^"]*)\"""", m["versions"]))
    name = change.get("new_name") or m["name"]
    if name != m["name"]:
        old = ""
        if re.search(r"\brequire\b", code):
            raise _CannotEdit  # names a file of the old gem
    spec = updated_spec("rubygems", old, change["version"])
    versions = "".join(f", {quote}{part}{quote}" for part in spec.split(", "))
    lines[index] = f"{m['head']}{quote}{name}{quote}{versions}{m['rest']}"
    return "".join(lines)


# -- Putting it together ---------------------------------------------------------------

_MANIFESTS = {
    "npm": "package.json",
    "pnpm": "package.json",
    "yarn": "package.json",
    "bun": "package.json",
    "poetry": "pyproject.toml",
    "uv": "pyproject.toml",
    "pdm": "pyproject.toml",
    "pipenv": "Pipfile",
    "cargo": "Cargo.toml",
    "go": "go.mod",
    "maven": "pom.xml",
    "composer": "composer.json",
    "bundler": "Gemfile",
    "pub": "pubspec.yaml",
    "mix": "mix.exs",
    "swiftpm": "Package.swift",
}
_DECLARED = ("pub", "mix", "swiftpm")  # simulation/declared.py reads and edits these
# Composer 2.9 and later refuse to plan any update while a package with a known advisory stays, also
# one that has no fix. Without --minimal-changes, everything the packages need is updated too.
_ALL = "--with-all-dependencies --minimal-changes --no-security-blocking"
_REFRESH = {
    "npm": "npm install",
    "pnpm": "pnpm install",
    "yarn": "yarn install",
    "bun": "bun install",
    "poetry": "poetry lock",
    "uv": "uv lock",
    "pdm": "pdm lock --update-reuse",  # else every package moves
    "pipenv": "pipenv lock",
    "go": "go mod tidy",
    "cargo": "cargo update --workspace",
    "maven": "mvn verify",
    # Without names, `composer update` would move every package.
    "composer": f"composer update {{name}} {_ALL}",
    "bundler": "bundle install",
    "nuget": "dotnet restore",
    "pub": "dart pub get",
    "mix": "mix deps.get",
}
_REFRESH_ONE = {
    "npm": "npm update {name}",
    "pnpm": "pnpm update {name} --depth Infinity",
    "yarn": "yarn up -R {name}",
    "bun": "bun update {name}",
    "poetry": "poetry update {name}",
    "uv": "uv lock --upgrade-package {name}=={version}",
    "pdm": "pdm update {name}",
    "pipenv": "pipenv upgrade {name}=={version}",
    "cargo": "cargo update -p {name}@{line} --precise {version}",
    "go": "go get {name}@{version}",
    "composer": "composer update {name}:{version}",
    "bundler": "bundle update {name} --conservative",  # `build` writes these four
    "pub": "dart pub upgrade {name}",
    "mix": "mix deps.unlock {name}",
    "swiftpm": "swift package update {name}",
}


def _project_name(path: str, text: str) -> str | None:
    try:
        if path.endswith(".json"):
            data = json.loads(text)
            return data.get("name") if isinstance(data, dict) else None
        if path.endswith(".toml"):
            data = tomllib.loads(text)
            poetry = (data.get("tool") or {}).get("poetry") or {}
            own = data.get("project") or data.get("package") or poetry
            return own.get("name")
    except (ValueError, AttributeError, RecursionError):
        return None
    return None


def _manifest_path(change: dict[str, Any], tool: str, files: dict[str, str]) -> str | None:
    lockfile = change["lockfile"]
    if tool in ("pip", "maven"):
        return lockfile
    if tool == "nuget":
        return project_file(lockfile, files)
    if tool == "gradle":
        return change.get("place") or build_file(lockfile, files)
    manifest = _MANIFESTS.get(tool)
    if manifest is None:
        return None
    directory = posixpath.dirname(lockfile)
    root = posixpath.join(directory, manifest)
    if tool == "bundler":  # a gem of the project's own lists its needs in its gemspec
        own = [p for p in files if posixpath.basename(p) == f"{change['project']}.gemspec"]
        return own[0] if len(own) == 1 else root
    if change["action"] in ("override", "refresh"):
        return root
    prefix = f"{directory}/" if directory else ""
    named = [
        path
        for path, text in files.items()
        if posixpath.basename(path) == manifest and _project_name(path, text) == change["project"]
    ]
    near = [p for p in named if p.startswith(prefix)]
    if root in near:
        return root
    # A path dependency can live outside the directory of the lockfile that uses it.
    if len(near or named) == 1:
        return (near or named)[0]
    # Projects without a name go by their directory, so the name was not found.
    unnamed = root in files and not _project_name(root, files[root])
    return root if unnamed or tool in ("go", "pipenv") else None


def _editor(path: str, tool: str) -> Callable[[str, dict[str, Any]], str]:
    name = posixpath.basename(path)
    if name == _PNPM_SETTINGS:
        return _pnpm_override
    if name == "package.json":
        return lambda text, change: _json_edit(text, change, tool)
    if name == "composer.json":
        return lambda text, change: _json_edit(text, change, tool)
    if name == "Gemfile" or name.endswith(".gemspec"):
        return _gem_edit
    if name == "pyproject.toml":
        return lambda text, change: _pyproject_edit(text, change, tool)
    if name == "Pipfile":
        return _toml_table
    if name == "pom.xml":
        return edit_pom
    return _go_edit if name == "go.mod" else _requirements_edit


def _directory(lockfile: str) -> str:
    directory = posixpath.dirname(lockfile)
    # Names and paths come from the repository, so only plain ones reach a command.
    plain = not directory or re.fullmatch(r"[\w./@-]+", directory)
    return directory if plain else "the project's directory"


def _solution(path: str, files: dict[str, str]) -> str | None:
    """The topmost solution in a directory at or above `path`."""
    solutions = [p for p in sorted(files) if p.lower().endswith(_SOLUTIONS)]
    above = [p for p in solutions if "/" not in p or path.startswith(f"{posixpath.dirname(p)}/")]
    return min(above, key=lambda p: len(posixpath.dirname(p)), default=None)


def _there(line: str, lockfile: str) -> str:
    directory = _directory(lockfile)
    return f"{line}  # in {directory}" if directory else line


def _describe(change: dict[str, Any], path: str | None) -> str:
    where = path or f"the manifest of {change['project']}"
    name, version = change["name"], change.get("version")
    if change["ecosystem"] == "nuget" and change["action"] == "override":
        return f"Add a direct reference to {name} {version} in {where}"
    if change["ecosystem"] == "maven" and change["action"] == "override" and change.get("entry"):
        return f"Add a constraint for {name} {version} in {where}"
    if change["action"] == "exclude" and not change.get("entry"):
        return f"Exclude {name} from all configurations in {where}"
    return {
        "remove": f"Remove {name} from {where}",
        "exclude": f"Exclude {name} from {change.get('entry')} in {where}",
        "replace": f"Replace {name} with {change.get('new_name')} {version} in {where}",
        "override": f"Force {name} to {version}"
        + (f" where {change['old_spec']} is asked for" if change.get("old_spec") else "")
        + f" in {where}",
    }.get(change["action"], f"Set {name} to {version} in {where}")


def build(
    edits: list[dict[str, Any]],
    files: dict[str, str],
    tools: dict[str, str],
    moved: Iterable[tuple[str, str]] = (),
) -> Patch:
    """`moved` has the ecosystem and name of every package that the simulation moves, also of
    those that only follow another one."""
    patch = Patch()
    edited = dict(files)
    commands: dict[str, None] = {}
    composer: dict[str, dict[str, None]] = {}  # directory -> changed packages
    locks: dict[str, dict[str, None]] = {}  # the same for Gradle
    together: dict[tuple[str, str], dict[str, None]] = {}  # and by tool and lockfile
    classic: dict[str, dict[str, None]] = {}  # and for lockfiles of Yarn 1
    rewritten: set[str] = set()  # Gradle lockfiles that lose packages

    def command(tool: str, lockfile: str, template: str, change: dict[str, Any]) -> None:
        directory = _directory(lockfile)
        names = [change["name"], change.get("new_name")]
        name = " ".join(n for n in names if n)
        if tool == "composer":
            # Composer refuses to update some packages while others no longer match the lock or
            # hold them back, so all go into one command.
            if template == _REFRESH_ONE[tool]:
                name = f"{name}:{change['version']}"
            composer.setdefault(directory, {}).update(dict.fromkeys(name.split()))
            return
        if tool in _LOCKED:
            # `bundle install` keeps locked versions that a changed gem no longer accepts, and
            # `bundle update` refuses gems that are not locked yet. Mix has to forget them too.
            stays = tool == "mix" or change["action"] not in ("remove", "replace")
            names_there = together.setdefault((tool, lockfile), {})
            names_there.update({change["name"]: None} if stays else {})
            return
        version = change.get("version")
        line = _crate_line(version) if tool == "cargo" and version else ""
        written = template.format(name=name, version=version, line=line)
        commands[_there(written, lockfile)] = None

    # npm keeps an old copy if it gets an override for one range next to one for every range.
    everywhere = {
        (e["lockfile"], e["project"], e["name"], e["version"])
        for e in edits
        if e["action"] == "override" and e["ecosystem"] == "npm" and not e.get("old_spec")
    }
    edits = [
        e
        for e in edits
        if e["action"] != "override"
        or not e.get("old_spec")
        or (e["lockfile"], e["project"], e["name"], e["version"]) not in everywhere
    ]

    # Maven's were tried one after the other, and a later one may build on an override.
    ordered = sorted(edits, key=lambda e: e["action"] == "override" and e["ecosystem"] != "maven")
    for change in ordered:
        tool = tools.get(change["lockfile"], "")
        target = change.get("new_name") or change["name"]
        safe = valid_name(change["ecosystem"], target) and (
            change.get("version") is None or _SAFE_VERSION.match(change["version"])
        )
        path = _manifest_path(change, tool, files)
        if tool == "gradle" and safe:
            locks.setdefault(change["lockfile"], {})[target] = None
            if change["action"] in ("remove", "replace", "exclude"):
                rewritten.add(change["lockfile"])
            if change["action"] == "refresh":
                continue
        if safe and change["lockfile"].endswith("packages.config"):
            # The project file repeats the versions, with paths that only NuGet knows.
            if change["action"] == "set":
                # `nuget update` works on the unpacked packages and stops if they are missing.
                if top := _solution(change["lockfile"], files):
                    commands[_there("nuget restore", top)] = None
                else:
                    patch.manual.append("Run nuget restore for the solution before the updates")
                template = "nuget update packages.config -Id {name} -Version {version}"
                command(tool, change["lockfile"], template, change)
            else:
                patch.manual.append(f"{_describe(change, change['lockfile'])}, with NuGet")
            continue
        if not safe:
            patch.manual.append(_describe(change, path))
            continue
        if change["action"] == "refresh":
            if tool == "swiftpm" and path not in files:  # Xcode keeps the versions elsewhere
                patch.manual.append(f"Update {change['name']} to {change['version']} in Xcode")
            elif tool == "yarn" and "# yarn lockfile v1" in files.get(change["lockfile"], "")[:500]:
                # Its `yarn upgrade` succeeds for an indirect package, but changes nothing.
                classic.setdefault(change["lockfile"], {})[change["name"]] = None
            elif tool in _REFRESH_ONE:
                command(tool, change["lockfile"], _REFRESH_ONE[tool], change)
            else:
                patch.manual.append(_describe(change, path))
            continue
        try:
            if path is None or path not in edited:
                raise _CannotEdit
            if tool == "pnpm" and change["action"] == "override":
                path = _pnpm_place(path, files)
                edited.setdefault(path, "")
            if tool in _DECLARED:
                own = beside(change["ecosystem"], change["lockfile"], files)
                edited |= edit(edited, own, change, updated_spec)
                gone = change["action"] in ("remove", "replace")
                template = (_REFRESH if gone else _REFRESH_ONE)[tool]
                command(tool, change["lockfile"], template, change)
                continue
            if tool == "nuget":
                edited |= edit_project(edited, path, change)
            elif tool == "gradle":
                edited |= edit_gradle(edited, change)
            elif tool == "cargo":
                edited[path] = _cargo_edit(edited[path], change, path, files)
            else:
                edited[path] = _editor(path, tool)(edited[path], change)
        except (
            _CannotEdit,
            ValueError,
            KeyError,
            TypeError,
            RecursionError,
            yaml.YAMLError,
        ) as exc:
            said = str(exc) if isinstance(exc, _CannotEdit) else ""
            patch.manual.append(said or _describe(change, path))
            continue
        if tool == "go" and change["action"] in ("remove", "replace"):
            patch.manual.append(
                f"Remove the imports of {change['name']} from the code before running go mod tidy, "
                "which otherwise adds it again in its newest version"
            )
        if tool in _REFRESH:
            where = change["lockfile"]
            if tool == "maven":  # one build at the top covers the modules below it
                tops = (p for p in files if posixpath.basename(p) == "pom.xml")
                above = [p for p in tops if where.startswith(p.removesuffix("pom.xml"))]
                where = min(above, key=len)
            template = _REFRESH[tool]
            if tool == "pdm" and change["action"] == "override":
                template = _REFRESH_ONE[tool]  # --update-reuse keeps the old version instead
            if tool == "nuget":
                locked = posixpath.basename(where) == "packages.lock.json"
                template += " --force-evaluate" if locked else ""
                where = _solution(where, files) or where
            command(tool, where, template, change)
            if tool == "cargo" and change["action"] != "remove":
                # The manifest only sets a minimum, so Cargo would take the newest that fits.
                pinned = change | {"name": target, "new_name": None}
                command(tool, where, _REFRESH_ONE[tool], pinned)

    for lockfile, names in classic.items():
        patch.manual.append(
            f"Delete the entries of these packages from {lockfile}, then run yarn install, which "
            f"adds them again in the newest version that fits: {', '.join(names)}"
        )
    for directory, names in composer.items():
        line = _REFRESH["composer"].format(name=" ".join(names))
        commands[f"{line}  # in {directory}" if directory else line] = None
    followers = list(moved)
    for (tool, lockfile), names in together.items():
        # A package that has to follow another one would stay where it is unless it is named.
        eco = {"bundler": "rubygems", "mix": "hex", "swiftpm": "swift"}.get(tool, tool)
        locked = set(_LOCKED[tool].findall(files.get(lockfile, "")))
        if tool == "swiftpm":
            locked = {swift_name(url) for url in locked}
        also = [n for e, n in followers if e == eco and n in locked and valid_name(eco, n)]
        listed = " ".join(names | dict.fromkeys(also)) if names else ""
        if tool == "mix":
            # `mix deps.update` moves neighbours as well, and knows no indirect package before
            # everything is downloaded.
            commands[_there(f"mix deps.unlock {listed}", lockfile)] = None
            line = _REFRESH[tool]
        elif tool == "swiftpm":
            # It says nothing and changes nothing if a package that has to follow is missing.
            line = f"swift package update {' '.join(n.rpartition('/')[2] for n in listed.split())}"
        elif tool == "pub":
            line = f"dart pub upgrade {listed}" if listed else _REFRESH[tool]
            beside_it = posixpath.join(posixpath.dirname(lockfile), "pubspec.yaml")
            if uses_flutter(files.get(beside_it, "")):
                line = line.replace("dart", "flutter", 1)
        else:
            line = f"bundle update {listed} --conservative" if listed else _REFRESH[tool]
        commands[_there(line, lockfile)] = None
    for lockfile, names in locks.items():
        # Only the named packages, so that ranges do not move others as well.
        only = "--write-locks" if lockfile in rewritten else f"--update-locks {','.join(names)}"
        command("gradle", lockfile, f"gradle dependencies {only}", {"name": ""})

    chunks = []
    for path in sorted(edited):
        if edited[path] == files.get(path, ""):
            continue
        patch.files.append(path)
        chunks += _diff(path, files.get(path), edited[path])
    patch.diff = "".join(chunks)
    # Whole-lockfile refreshes first, then single packages.
    patch.commands = sorted(
        commands,
        key=lambda c: (
            not c.startswith(("mix deps.unlock", "nuget restore"))
            and (1 if _ALL in c or c.startswith(tuple(_REFRESH.values())) else 2)
        ),
    )
    patch.manual = list(dict.fromkeys(patch.manual))
    return patch


def _diff(path: str, before: str | None, after: str) -> list[str]:
    out = []
    # Split only at \n: other characters Python treats as line ends are not for Git.
    a, b = (re.findall(r"[^\n]*\n|[^\n]+$", t) for t in (before or "", after))
    was = "/dev/null" if before is None else f"a/{path}"
    for line in difflib.unified_diff(a, b, was, f"b/{path}"):
        out.append(line if line.endswith("\n") else f"{line}\n\\ No newline at end of file\n")
    return out
