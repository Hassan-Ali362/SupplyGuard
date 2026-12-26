"""Changes to the text of .NET project files, keeping their formatting and comments.

A version can stand in the project file, in Directory.Packages.props or behind a property.
Every edit is checked by reading the files again: only the intended package may differ.
"""

import posixpath
import re
from dataclasses import dataclass, field
from typing import Any
from xml.parsers import expat

from supplyguard.deps.model import LockfileError
from supplyguard.deps.nuget import PROJECT_FILES, ProjectFile, read_project
from supplyguard.simulation import ranges
from supplyguard.simulation.pom import START_TAG, CannotEdit

_REFERENCES = ("PackageReference", "GlobalPackageReference")
_PROPERTY = re.compile(r"\$\(([\w.]+)\)")


@dataclass
class _Item:
    tag: str
    attributes: dict[str, str]
    start: int
    inner: int
    inner_end: int = -1
    end: int = -1
    children: list["_Item"] = field(default_factory=list)
    conditional: bool = False  # itself or something around it

    @property
    def package(self) -> str:
        return (self.attributes.get("Include") or self.attributes.get("Update") or "").lower()


class _File:
    def __init__(self, text: str) -> None:
        self.data = text.encode()
        self.newline = "\r\n" if b"\r\n" in self.data else "\n"
        self.items: list[_Item] = []
        self.splices: list[tuple[int, int, str]] = []
        stack: list[_Item] = []
        parser = expat.ParserCreate("utf-8")

        def start(tag: str, attributes: dict[str, str]) -> None:
            at = parser.CurrentByteIndex
            m = START_TAG.match(self.data, at)
            if m is None:
                raise CannotEdit
            item = _Item(tag.rpartition(":")[2], attributes, at, m.end())
            item.conditional = "Condition" in attributes or any(i.conditional for i in stack)
            if stack:
                stack[-1].children.append(item)
            self.items.append(item)
            stack.append(item)

        def end(_tag: str) -> None:
            item, at = stack.pop(), parser.CurrentByteIndex
            if self.data[at : at + 2] == b"</" and at >= item.inner:
                item.inner_end, item.end = at, self.data.index(b">", at) + 1
            else:
                item.inner_end = item.end = item.inner

        parser.StartElementHandler, parser.EndElementHandler = start, end
        try:
            parser.Parse(self.data, True)
        except expat.ExpatError as exc:
            raise CannotEdit from exc

    def indent(self, at: int) -> str:
        before = self.data[:at].decode()
        line = before[before.rfind("\n") + 1 :]
        return line if not line.strip() else ""

    def value(self, item: _Item, *keys: str) -> tuple[int, int, str] | None:
        """Where an attribute or child element of that name has its value, and the value."""
        for key in keys:
            if key in item.attributes:
                m = re.compile(
                    rb"\s" + key.encode() + rb"\s*=\s*(?:\"([^\"]*)\"|'([^']*)')"
                ).search(self.data, item.start, item.inner)
                if m is None:
                    raise CannotEdit
                a, b = m.span(1 if m.group(1) is not None else 2)
                return a, b, self.data[a:b].decode()
            if child := next((c for c in item.children if c.tag == key), None):
                raw = self.data[child.inner : child.inner_end]
                a = child.inner + len(raw) - len(raw.lstrip())
                return a, a + len(raw.strip()), raw.strip().decode()
        return None

    def cut(self, item: _Item) -> None:
        """Removes an element, with its line if it stands alone on it."""
        start, end = item.start, item.end
        line = self.data.rfind(b"\n", 0, start) + 1
        rest = re.compile(rb"[ \t]*\r?\n").match(self.data, end)
        if rest and not self.data[line:start].strip():
            start, end = line, rest.end()
        self.splices.append((start, end, ""))

    def add(self, tag: str, attributes: str) -> None:
        """After the last such entry that applies always, or in a new group at the end."""
        project = self.items[0]
        groups = [
            g for g in project.children if g.tag == "ItemGroup" and not g.conditional
        ]  # fmt: skip
        same = [i for g in groups for i in g.children if i.tag == tag]
        entry = f"<{tag} {attributes} />"
        if same:
            at = same[-1].end
            self.splices.append((at, at, f"{self.newline}{self.indent(same[-1].start)}{entry}"))
            return
        if project.inner_end == project.inner or not project.children:
            raise CannotEdit
        last = project.children[-1]
        unit = self.indent(last.start) or "  "
        text = "".join(
            f"{self.newline}{line}"
            for line in (f"{unit}<ItemGroup>", f"{unit * 2}{entry}", f"{unit}</ItemGroup>")
        )
        self.splices.append((last.end, last.end, text))

    def result(self) -> str:
        data = self.data
        for start, end, text in sorted(set(self.splices), reverse=True):
            data = data[:start] + text.encode() + data[end:]
        return data.decode()


def project_file(path: str, files: dict[str, str]) -> str | None:
    """The project a lockfile belongs to, if there is just one beside it."""
    if path.lower().endswith(PROJECT_FILES):
        return path if path in files else None
    beside = [
        p
        for p in files
        if posixpath.dirname(p) == posixpath.dirname(path) and p.lower().endswith(PROJECT_FILES)
    ]
    return beside[0] if len(beside) == 1 else None


def _key(spec: str | None) -> Any:
    return ranges.order_key("nuget", ranges.nuget_floor(spec or "") or "")


def edit_project(files: dict[str, str], path: str, change: dict[str, Any]) -> dict[str, str]:
    """The files that a change to the project at `path` alters, with their new text. None are
    if the change was already made for another project that shares them."""
    try:
        project = read_project(files[path], path, files.get)
        edits = _Edits(files, project, change)
        getattr(edits, f"_{change['action']}")()
        changed = {p: f.result() for p, f in edits.open.items() if f.splices}
        if changed:
            now = files | changed
            _check(project, read_project(now[path], path, now.get), change)
    except (LockfileError, KeyError, AttributeError) as exc:
        raise CannotEdit from exc
    return changed


def _check(before: ProjectFile, after: ProjectFile, change: dict[str, Any]) -> None:
    names = {change["name"].lower(), (change.get("new_name") or change["name"]).lower()}
    others = [
        [i for i in p.items if i[0].lower() not in names] for p in (before, after)
    ]  # fmt: skip
    mine = [spec for name, spec, _ in after.items if name.lower() == max(names - {
        change["name"].lower()}, default=change["name"].lower())]  # fmt: skip
    if others[0] != others[1]:
        raise CannotEdit
    if change["action"] == "remove":
        if mine:
            raise CannotEdit
    elif _key(change["version"]) not in [_key(spec) for spec in mine] and not (
        change["action"] == "override" and _pins_transitive(after)
    ):
        raise CannotEdit


def _pins_transitive(project: ProjectFile) -> bool:
    value = project.properties.get("centralpackagetransitivepinningenabled", "")
    return project.central and value.lower() == "true"


class _Edits:
    def __init__(self, files: dict[str, str], project: ProjectFile, change: dict) -> None:
        self.files, self.project, self.change = files, project, change
        self.name: str = change["name"].lower()
        self.open: dict[str, _File] = {}

    def _file(self, path: str) -> _File:
        if path not in self.open:
            self.open[path] = _File(self.files[path])
        return self.open[path]

    def _entries(self, name: str, *tags: str) -> list[tuple[_File, _Item]]:
        return [
            (file, item)
            for path in (self.project.path, *self.project.shared)
            for file in [self._file(path)]
            for item in file.items
            if item.tag in tags and item.package == name
        ]

    def _write(self, file: _File, at: tuple[int, int, str], version: str) -> None:
        start, end, raw = at
        filled = self.project.fill(raw) or ""
        text = f"[{version}]" if re.fullmatch(r"\[[^,]+\]", filled) else version
        used = _PROPERTY.fullmatch(raw)
        if used and self._alone(used.group(1), text):
            return
        file.splices.append((start, end, text))

    def _alone(self, name: str, text: str) -> bool:
        """Changes a property, if it holds the version of nothing else."""
        use = re.compile(rf"\$\({re.escape(name)}\)", re.I)
        if sum(len(use.findall(t)) for t in self.files.values()) != 1:
            return False
        found = [
            (file, item)
            for path in (self.project.path, *self.project.shared)
            for file in [self._file(path)]
            for group in file.items
            if group.tag == "PropertyGroup"
            for item in group.children
            if item.tag.lower() == name.lower()
        ]
        if len(found) != 1 or found[0][1].conditional or found[0][1].children:
            return False
        file, item = found[0]
        raw = file.data[item.inner : item.inner_end].decode()
        if not raw.strip() or "$(" in raw:
            return False
        start = item.inner + raw.encode().index(raw.strip().encode())
        file.splices.append((start, start + len(raw.strip().encode()), text))
        return True

    def _versions(self) -> list[tuple[_File, tuple[int, int, str]]]:
        """Where the version of the package is given, for this project."""
        for tags, keys in ((_REFERENCES, ("VersionOverride", "Version")),
                           (("PackageVersion",), ("Version",))):  # fmt: skip
            found = [
                (file, at)
                for file, item in self._entries(self.name, *tags)
                if (at := file.value(item, *keys)) is not None
            ]
            if found:
                return found
        return []

    def _set(self) -> None:
        old, new = _key(self.change.get("old_spec")), _key(self.change["version"])
        found = [(f, at, _key(self.project.fill(at[2]))) for f, at in self._versions()]
        matching = [(f, at) for f, at, key in found if key == old]
        if not matching and new not in [key for *_, key in found]:
            raise CannotEdit
        for file, at in matching:
            self._write(file, at, self.change["version"])

    def _override(self) -> None:
        """NuGet uses the version that the project itself names, for any package."""
        name, version = self.change["name"], self.change["version"]
        project = self.project
        if self._entries(self.name, *_REFERENCES):
            raise CannotEdit  # only under some condition, or without a version
        if not project.central:
            self._file(project.path).add(
                "PackageReference", f'Include="{name}" Version="{version}"'
            )
            return
        central = [p for p in project.shared if p.endswith("Directory.Packages.props")]
        listed = self._versions()
        if len(listed) > 1 or not central:
            raise CannotEdit
        if listed and _key(project.fill(listed[0][1][2])) < _key(version):
            self._write(*listed[0], version)
        elif not listed:
            self._file(central[0]).add("PackageVersion", f'Include="{name}" Version="{version}"')
        if not _pins_transitive(project):
            self._file(project.path).add("PackageReference", f'Include="{name}"')

    def _remove(self) -> None:
        for file, item in self._entries(self.name, *_REFERENCES):
            file.cut(item)

    def _replace(self) -> None:
        name, version = self.change["new_name"], self.change["version"]
        entries = self._entries(self.name, *_REFERENCES)
        if self._entries(name.lower(), *_REFERENCES):
            raise CannotEdit
        for file, item in entries:
            for start, end, _ in filter(None, [file.value(item, "Include")]):
                file.splices.append((start, end, name))
            if at := file.value(item, "VersionOverride", "Version"):
                self._write(file, at, version)
            elif not self._entries(name.lower(), "PackageVersion"):
                central = [p for p in self.project.shared if p.endswith("Directory.Packages.props")]
                if not central:
                    raise CannotEdit
                target = self._file(central[0])
                if not target.splices:
                    target.add("PackageVersion", f'Include="{name}" Version="{version}"')
