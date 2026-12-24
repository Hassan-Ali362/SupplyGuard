"""Python lockfiles and pinned requirements files.

Poetry, uv and PDM lockfiles list what each package depends on, so they give a full
graph. Pipfile.lock and most requirements files are flat lists. Where a file does not say
what brings a package in, the package is linked to the project with an "indirect" edge
and is not reported as a direct dependency.

Only exact versions are analysed. An unpinned requirement is reported, never guessed.
"""

import json
import posixpath
import re
import tomllib
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name

from supplyguard.deps.model import LockfileError, LockGraph, Package
from supplyguard.intel import pep440

ROOT = "(root)"
_MAX_INCLUDES = 50
_LOCAL_SOURCES = ("git", "url", "file", "directory", "path", "editable", "virtual")


def _table(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _toml(text: str, path: str) -> dict[str, Any]:
    try:
        return tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        raise LockfileError(f"{path} is not valid TOML") from exc


def _requirement(text: Any) -> Requirement | None:
    try:
        return Requirement(text) if isinstance(text, str) else None
    except InvalidRequirement:
        return None


def _graph(path: str, tool: str, project: str | None) -> LockGraph:
    graph = LockGraph(lockfile=path, tool=tool, ecosystem="pypi")
    graph.add(
        Package(ROOT, project or ROOT, "0.0.0", local=True, root=True, first_party=True),
    )
    return graph


def _attach_unreached(graph: LockGraph, is_dev: Callable[[str], bool]) -> None:
    """Link packages nothing leads to, so they keep a path and their dev/prod status."""
    children: dict[str, list[str]] = {}
    for edge in graph.edges:
        children.setdefault(edge.parent, []).append(edge.child)
    seen: set[str] = set()

    def visit(start: str) -> None:
        stack = [start]
        while stack:
            key = stack.pop()
            if key not in seen:
                seen.add(key)
                stack.extend(children.get(key, ()))

    visit(ROOT)
    has_parent = {edge.child for edge in graph.edges}
    # Tops of unreached trees first, then whatever is left (cycles).
    for key in sorted(graph.packages, key=lambda k: (k in has_parent, k)):
        if key not in seen:
            graph.link(ROOT, key, "indirect-dev" if is_dev(key) else "indirect", None)
            visit(key)


# -- pyproject.toml --------------------------------------------------------------------

Declared = list[tuple[str, str, str | None]]  # (name, kind, version spec)


def _groups(pyproject: dict[str, Any]) -> Declared:
    """PEP 735 dependency groups and the older uv and PDM equivalents."""
    tool = _table(pyproject.get("tool"))
    groups = [
        *_table(pyproject.get("dependency-groups")).values(),
        *_table(_table(tool.get("pdm")).get("dev-dependencies")).values(),
        _table(tool.get("uv")).get("dev-dependencies"),
    ]
    out: Declared = []
    for group in groups:
        for item in _list(group):
            if (req := _requirement(item)) is not None:
                out.append((canonicalize_name(req.name), "dev", str(req.specifier) or None))
    return out


def declared_dependencies(pyproject: dict[str, Any]) -> Declared:
    """What the project itself asks for, in PEP 621 or Poetry form."""
    out: Declared = []
    project = _table(pyproject.get("project"))
    optional = _table(project.get("optional-dependencies"))
    for kind, items in [
        ("prod", project.get("dependencies")),
        *(("optional", group) for group in optional.values()),
    ]:
        for item in _list(items):
            if (req := _requirement(item)) is not None:
                out.append((canonicalize_name(req.name), kind, str(req.specifier) or None))
    out += _groups(pyproject)

    poetry = _table(_table(pyproject.get("tool")).get("poetry"))
    tables = [("prod", poetry.get("dependencies")), ("dev", poetry.get("dev-dependencies"))]
    for name, group in _table(poetry.get("group")).items():
        tables.append(("prod" if name == "main" else "dev", _table(group).get("dependencies")))
    for kind, table in tables:
        for name, spec in _table(table).items():
            if name.lower() == "python":
                continue
            text = spec if isinstance(spec, str) else _table(spec).get("version")
            is_optional = kind == "prod" and _table(spec).get("optional") is True
            out.append(
                (
                    canonicalize_name(name),
                    "optional" if is_optional else kind,
                    text if isinstance(text, str) else None,
                )
            )
    # Extras of the project itself ("mypkg[all]") are not dependencies.
    own = canonicalize_name(project_name(pyproject) or "")
    return [d for d in out if d[0] != own]


def project_name(pyproject: dict[str, Any] | None) -> str | None:
    pyproject = _table(pyproject)
    poetry = _table(_table(pyproject.get("tool")).get("poetry"))
    name = _table(pyproject.get("project")).get("name") or poetry.get("name")
    return name if isinstance(name, str) else None


def _choose(candidates: list[Package], spec: str | None) -> list[Package]:
    """A lock may hold several versions of a package for different platforms. Prefer the
    ones the range allows; if the range cannot be read, keep all."""
    if len(candidates) < 2 or not spec:
        return candidates
    try:
        allowed = SpecifierSet(spec)
    except InvalidSpecifier:
        return candidates
    fitting = [p for p in candidates if allowed.contains(p.version, prereleases=True)]
    return fitting or candidates


def _link_declared(graph: LockGraph, by_name: dict[str, list[Package]], declared: Declared) -> None:
    for name, kind, spec in declared:
        matches = _choose(by_name.get(name, []), spec)
        if not matches:
            if kind != "optional":
                graph.unresolved.append(f"{ROOT} -> {name}{spec or ''}")
            continue
        for pkg in matches:
            graph.link(ROOT, pkg.key, kind, spec)


# -- Poetry and PDM --------------------------------------------------------------------


def _poetry_dependencies(entry: dict[str, Any]) -> list[tuple[str, str | None]]:
    out = []
    for name, value in _table(entry.get("dependencies")).items():
        for option in value if isinstance(value, list) else [value]:
            spec = option if isinstance(option, str) else _table(option).get("version")
            spec = spec if isinstance(spec, str) and spec != "*" else None
            out.append((canonicalize_name(name), spec))
    return out


def _pdm_dependencies(entry: dict[str, Any]) -> list[tuple[str, str | None]]:
    requirements = [_requirement(d) for d in _list(entry.get("dependencies"))]
    return [(canonicalize_name(r.name), str(r.specifier) or None) for r in requirements if r]


def _parse_toml_lock(
    text: str, path: str, tool: str, pyproject: dict[str, Any] | None
) -> LockGraph:
    data = _toml(text, path)
    entries = data.get("package")
    if entries is None and "metadata" in data:
        entries = []  # a project without dependencies
    if not isinstance(entries, list):
        raise LockfileError(f"{path} has no package list")
    graph = _graph(path, tool, project_name(pyproject))
    by_name: dict[str, list[Package]] = {}
    dev_keys: set[str] = set()
    parsed: list[tuple[str, dict[str, Any]]] = []
    for entry in entries:
        entry = _table(entry)
        name, version = entry.get("name"), entry.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            raise LockfileError(f"{path} has a package without a name or version")
        name = canonicalize_name(name)
        source = _table(entry.get("source"))
        # Poetry names the kind of source; PDM uses keys such as "git" on the package.
        local = source.get("type") in _LOCAL_SOURCES or any(entry.get(k) for k in _LOCAL_SOURCES)
        key = f"{name}@{version}"
        if key not in graph.packages:
            package = Package(key, name, version, local=local or pep440.parse(version) is None)
            package.optional = entry.get("optional") is True
            by_name.setdefault(name, []).append(graph.add(package))
        # PDM repeats a package once per set of extras; keep every entry's edges.
        parsed.append((key, entry))
        groups = _list(entry.get("groups")) or [entry.get("category") or "main"]
        if not {"main", "default"} & {g for g in groups if isinstance(g, str)}:
            dev_keys.add(key)

    dependencies = _poetry_dependencies if tool == "poetry" else _pdm_dependencies
    linked: set[tuple[str, str]] = set()
    for key, entry in parsed:
        for name, spec in dependencies(entry):
            # Absent ones belong to extras or platforms this project does not use.
            for child in _choose(by_name.get(name, []), spec):
                if child.key != key and (key, child.key) not in linked:
                    linked.add((key, child.key))
                    graph.link(key, child.key, "prod", spec)
    if pyproject is None:
        graph.notes.append(
            f"{path}: no readable pyproject.toml beside it, so direct dependencies are unknown"
        )
    else:
        _link_declared(graph, by_name, declared_dependencies(pyproject))
    _attach_unreached(graph, dev_keys.__contains__)
    return graph


def parse_poetry_lock(text: str, path: str, pyproject: dict[str, Any] | None) -> LockGraph:
    return _parse_toml_lock(text, path, "poetry", pyproject)


def parse_pdm_lock(text: str, path: str, pyproject: dict[str, Any] | None) -> LockGraph:
    return _parse_toml_lock(text, path, "pdm", pyproject)


# -- uv --------------------------------------------------------------------------------


def parse_uv_lock(text: str, path: str, pyproject: dict[str, Any] | None) -> LockGraph:
    data = _toml(text, path)
    if not isinstance(data.get("version"), int):
        raise LockfileError(f"{path} has no lockfile version")
    if data["version"] != 1:
        raise LockfileError(
            f"{path}: uv lockfile version {data['version']} is not supported yet",
            unsupported=True,
        )
    graph = _graph(path, "uv", project_name(pyproject))
    by_name: dict[str, list[Package]] = {}
    parsed: list[tuple[str, dict[str, Any], bool]] = []
    members = {
        canonicalize_name(m)
        for m in _list(_table(data.get("manifest")).get("members"))
        if isinstance(m, str)
    }
    root_found = False
    for entry in _list(data.get("package")):
        entry = _table(entry)
        if not isinstance(entry.get("name"), str):
            raise LockfileError(f"{path} has a package without a name")
        name = canonicalize_name(entry["name"])
        version = entry["version"] if isinstance(entry.get("version"), str) else "0.0.0"
        source = _table(entry.get("source"))
        location = source.get("editable") or source.get("virtual") or source.get("directory")
        if source.get("editable") == "." or source.get("virtual") == ".":
            root_found = True
            graph.packages[ROOT].name = entry["name"]
            by_name.setdefault(name, []).append(graph.packages[ROOT])
            parsed.append((ROOT, entry, True))
            continue
        first_party = name in members or isinstance(location, str)
        local = first_party or any(k in source for k in _LOCAL_SOURCES)
        package = Package(
            f"{name}@{version}",
            name,
            version,
            local=local or pep440.parse(version) is None,
            first_party=first_party,
        )
        by_name.setdefault(name, []).append(graph.add(package))
        parsed.append((package.key, entry, first_party))
        if first_party:
            graph.link(ROOT, package.key, "prod", "workspace")

    def link(parent: str, items: Any, kind: str) -> None:
        for item in _list(items):
            item = _table(item)
            if not isinstance(item.get("name"), str):
                continue
            candidates = by_name.get(canonicalize_name(item["name"]), [])
            if isinstance(item.get("version"), str):  # given only when ambiguous
                candidates = [c for c in candidates if c.version == item["version"]]
            if not candidates:
                graph.unresolved.append(f"{parent} -> {item['name']}")
            for child in candidates:
                if child.key != parent:
                    graph.link(parent, child.key, kind, None)

    for key, entry, first_party in parsed:
        link(key, entry.get("dependencies"), "prod")
        for group in _table(entry.get("optional-dependencies")).values():
            link(key, group, "optional")
        if first_party:
            for group in _table(entry.get("dev-dependencies")).values():
                link(key, group, "dev")
    if not root_found and pyproject is not None:  # a workspace root that is not a package
        _link_declared(graph, by_name, _groups(pyproject))
    _attach_unreached(graph, lambda _key: False)
    return graph


# -- Pipenv ----------------------------------------------------------------------------


def parse_pipfile_lock(text: str, path: str, pipfile: dict[str, Any] | None) -> LockGraph:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise LockfileError(f"{path} is not valid JSON") from exc
    if not isinstance(data, dict) or not isinstance(data.get("_meta"), dict):
        raise LockfileError(f"{path} is not a Pipenv lockfile")
    graph = _graph(path, "pipenv", None)
    direct = {
        section: {canonicalize_name(n) for n in _table(_table(pipfile).get(section))}
        for section in ("packages", "dev-packages")
    }
    if pipfile is None:
        graph.notes.append(
            f"{path}: no readable Pipfile beside it, so direct dependencies are unknown"
        )
    for section, wanted, kind in (
        ("default", direct["packages"], "prod"),
        ("develop", direct["dev-packages"], "dev"),
    ):
        locked = set()
        for raw_name, entry in _table(data.get(section)).items():
            entry, name = _table(entry), canonicalize_name(raw_name)
            locked.add(name)
            pinned = entry.get("version")
            version = pinned.lstrip("=").strip() if isinstance(pinned, str) else ""
            local = not version or any(k in entry for k in _LOCAL_SOURCES)
            version = version or "(not from a registry)"
            key = f"{name}@{version}"
            graph.add(Package(key, name, version, local=local or pep440.parse(version) is None))
            if name in wanted:
                graph.link(ROOT, key, kind, None)
            else:
                graph.link(ROOT, key, "indirect" if kind == "prod" else "indirect-dev", None)
        graph.unresolved += [f"{ROOT} -> {name}" for name in sorted(wanted - locked)]
    return graph


# -- requirements files ----------------------------------------------------------------

_DEV_FILE = re.compile(r"(^|[-_.])(dev|develop|development|tests?|testing|docs?|lint)([-_.]|$)")
_COMMENT = re.compile(r"(^|\s+)#.*$")
_OPTION = re.compile(r"\s--?[A-Za-z]")
_INCLUDE = re.compile(r"^(-r|--requirement|-c|--constraint)[\s=]*(.+)$")
_EDITABLE = re.compile(r"^(-e|--editable)[\s=]*(.+)$")


_CREDENTIALS = re.compile(r"//[^/@\s]*@")


def _shown(text: str) -> str:
    """Text for messages: bounded, and without credentials in a URL."""
    return _CREDENTIALS.sub("//", text)[:100]


def is_dev_file(path: str) -> bool:
    return bool(_DEV_FILE.search(posixpath.basename(path).lower().removesuffix(".txt")))


def _logical_lines(text: str) -> list[tuple[str, list[str]]]:
    """(requirement, "via" comment lines) pairs. pip-compile and uv write what required a
    package in the comments that follow it."""
    out: list[tuple[str, list[str]]] = []
    pending = ""
    annotating = False  # only comments directly below a requirement belong to it
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped and not pending:
            annotating = False
            continue
        if stripped.startswith("#") and not pending:
            if out and annotating:
                out[-1][1].append(stripped.lstrip("# ").strip())
            continue
        comment = _COMMENT.search(raw)
        body = _COMMENT.sub("", raw).strip()
        if body.endswith("\\"):
            pending += body[:-1] + " "
            continue
        body = (pending + body).strip()
        pending = ""
        if body:
            annotating = True
            out.append((body, [comment.group(0).strip().lstrip("# ")] if comment else []))
    if pending.strip():
        out.append((pending.strip(), []))
    return out


def _via(comments: list[str]) -> list[str] | None:
    """Names from a "via" annotation, or None if there is none."""
    names: list[str] = []
    active = False
    for comment in comments:
        if comment == "via" or comment.startswith("via "):
            active = True
            comment = comment[3:]
        elif not active:
            continue
        # "-c file" only says that a constraint also names the package.
        parts = [part.strip() for part in comment.split(",")]
        names += [part for part in parts if part and not part.startswith("-c ")]
    return names if active else None


def _exact(req: Requirement) -> str | None:
    pins = [s for s in req.specifier if s.operator in ("==", "===") and "*" not in s.version]
    return pins[0].version if len(pins) == 1 else None


def parse_requirements(text: str, path: str, read: Callable[[str], str | None]) -> LockGraph:
    """`read` returns the text of another file in the source tree, or None."""
    graph = _graph(path, "pip", None)
    rows: list[tuple[Requirement, str, list[str] | None]] = []  # requirement, kind, via
    constraints: dict[str, str] = {}
    unpinned: list[str] = []
    seen: set[tuple[str, bool]] = set()

    def load(content: str, file: str, constraint: bool) -> None:
        if (file, constraint) in seen:
            return
        if len(seen) >= _MAX_INCLUDES:
            raise LockfileError(f"{path} includes too many other files")
        seen.add((file, constraint))
        kind = "dev" if is_dev_file(file) else "prod"
        for line, comments in _logical_lines(content):
            if include := _INCLUDE.match(line):
                target = include.group(2).strip().strip("\"'")
                full = posixpath.normpath(posixpath.join(posixpath.dirname(file), target))
                is_constraint = constraint or include.group(1) in ("-c", "--constraint")
                if (full, is_constraint) in seen:
                    continue
                other = None
                if not urlsplit(target).scheme and not full.startswith(("..", "/")):
                    other = read(full)
                if other is None:
                    unpinned.append(f"{file}: {_shown(target)} could not be read")
                else:
                    load(other, full, is_constraint)
                continue
            if editable := _EDITABLE.match(line):
                target = editable.group(2)
                if not constraint and "egg=" in target:
                    _add_url(target.rsplit("egg=", 1)[1].split("&")[0], target, kind)
                continue  # otherwise the project's own code
            if line.startswith("-"):
                continue  # an option such as --index-url
            option = _OPTION.search(line)  # per-requirement options, e.g. --hash
            spec = (line[: option.start()] if option else line).strip()
            req = _requirement(spec)
            if req is None and "://" in spec:
                if not constraint:
                    name = spec.rsplit("egg=", 1)[1].split("&")[0] if "egg=" in spec else ""
                    location = urlsplit(spec).path.rsplit("@", 1)[0]
                    name = name or posixpath.basename(location).split(".")[0]
                    _add_url(name, spec, kind)
                continue
            if req is None:
                if not constraint and not spec.startswith((".", "/")):
                    unpinned.append(f"{file}: {_shown(spec)}")
                continue
            if constraint:
                if (version := _exact(req)) is not None:
                    constraints[canonicalize_name(req.name)] = version
            else:
                rows.append((req, kind, _via(comments)))

    def _add_url(name: str, url: str, kind: str) -> None:
        name = canonicalize_name(name)
        reference = urlsplit(url)
        # Only the host and path: a URL can carry credentials.
        version = f"{reference.hostname or ''}{reference.path}"[:120] or "(not from a registry)"
        key = f"{name}@{version}"
        graph.add(Package(key, name, version, local=True))
        graph.link(ROOT, key, kind, None)

    load(text, path, False)
    by_name: dict[str, list[str]] = {}
    located: list[tuple[str, str, list[str] | None, str | None]] = []
    for req, kind, via in rows:
        name = canonicalize_name(req.name)
        if req.url:
            _add_url(name, req.url, kind)
            continue
        version = _exact(req) or constraints.get(name)
        if version is None or pep440.parse(version) is None:
            unpinned.append(f"{name}{req.specifier}")
            continue
        key = f"{name}@{version}"
        # With a marker, the package may not be installed on every platform.
        graph.add(Package(key, name, version, optional=req.marker is not None))
        by_name.setdefault(name, []).append(key)
        located.append((key, kind, via, str(req.specifier) or None))

    if not located and unpinned:
        raise LockfileError(
            f"{path} has no exact versions, so what gets installed is unknown", unsupported=True
        )
    for key, kind, via, spec in located:
        parents = [
            parent
            for source in via or []
            for parent in by_name.get(canonicalize_name(source.split("[")[0]), [])
            if parent != key
        ]
        for parent in dict.fromkeys(parents):
            graph.link(parent, key, "prod", None)
        # Listed by the project itself: no annotation, or via a file or the project.
        if not parents or len(parents) < len(via or []):
            graph.link(ROOT, key, kind, spec)
    if unpinned:
        graph.unpinned = unpinned
    dev = is_dev_file(path)
    _attach_unreached(graph, lambda _key: dev)
    return graph
