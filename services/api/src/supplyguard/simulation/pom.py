"""Changes to the text of a pom.xml, keeping its formatting and comments.

The simulation resolves the edited file and the patch shows it, so both use this module.
Every edit is checked by reading the file again: nothing but the intended entry may differ.
"""

import re
from dataclasses import dataclass, field
from typing import Any
from xml.parsers import expat

from supplyguard.deps.maven import Pom, read_pom
from supplyguard.deps.model import LockfileError

_START_TAG = re.compile(rb"<[^\s/>]+(?:\s+[^\s=]+\s*=\s*(?:\"[^\"]*\"|'[^']*'))*\s*/?>")

Block = tuple[str, "str | list[Block]"]  # tag, and its text or children
Splice = tuple[int, int, str]


class CannotEdit(ValueError):
    pass


@dataclass
class _Element:
    tag: str
    start: int
    inner: int
    inner_end: int = -1
    end: int = -1
    closed: bool = False  # written as <tag/>
    children: list["_Element"] = field(default_factory=list)

    def all(self, tag: str) -> list["_Element"]:
        return [c for c in self.children if c.tag == tag]

    def first(self, *tags: str) -> "_Element | None":
        element: _Element | None = self
        for tag in tags:
            element = next(iter(element.all(tag)), None) if element else None
        return element


def _tree(data: bytes) -> _Element:
    top = _Element("", 0, 0)
    stack = [top]
    parser = expat.ParserCreate("utf-8")

    def start(tag: str, _attrs: dict[str, str]) -> None:
        at = parser.CurrentByteIndex
        m = _START_TAG.match(data, at)
        if m is None:
            raise CannotEdit
        element = _Element(tag.rpartition(":")[2], at, m.end())
        stack[-1].children.append(element)
        stack.append(element)

    def end(_tag: str) -> None:
        element, at = stack.pop(), parser.CurrentByteIndex
        if data[at : at + 2] == b"</" and at >= element.inner:
            element.inner_end, element.end = at, data.index(b">", at) + 1
        else:
            element.inner_end = element.end = element.inner
            element.closed = True

    parser.StartElementHandler, parser.EndElementHandler = start, end
    parser.Parse(data, True)
    return top.children[0]


class _File:
    def __init__(self, text: str) -> None:
        self.data = text.encode()
        self.project = _tree(self.data)
        self.newline = "\r\n" if b"\r\n" in self.data else "\n"
        first = self.project.children[0] if self.project.children else None
        self.unit = (self.indent(first) if first else None) or "  "
        self.splices: list[Splice] = []

    def text(self, element: _Element | None) -> str | None:
        if element is None or element.children:
            return None
        return self.data[element.inner : element.inner_end].decode().strip()

    def indent(self, element: _Element) -> str | None:
        """What stands before the element on its line; None if that is not just space."""
        before = self.data[: element.start].decode()
        line = before[before.rfind("\n") + 1 :]
        return line if "\n" in before and not line.strip() else None

    def dependencies(self, place: str, name: str) -> list[_Element]:
        path = ("dependencyManagement", "dependencies") if place == "managed" else ("dependencies",)
        holder = self.project.first(*path)
        return [
            d
            for d in (holder.all("dependency") if holder else ())
            if f"{self.text(d.first('groupId'))}:{self.text(d.first('artifactId'))}" == name
        ]

    def write(self, element: _Element | None, value: str) -> None:
        """Replace an element's text, keeping the space around it."""
        old = self.text(element)
        if element is None or not old or "<" in old or "&" in old:
            raise CannotEdit
        start = self.data.index(old.encode(), element.inner)
        self.splices.append((start, start + len(old.encode()), value))

    def render(self, block: Block, indent: str | None) -> str:
        """Starts at the current position; `indent` is None in a file without line breaks."""
        tag, content = block
        if isinstance(content, str):
            return f"<{tag}>{content}</{tag}>"
        deeper = None if indent is None else indent + self.unit
        inner = "".join(self._break(deeper) + self.render(c, deeper) for c in content)
        return f"<{tag}>{inner}{self._break(indent)}</{tag}>"

    def _break(self, indent: str | None) -> str:
        return "" if indent is None else self.newline + indent

    def append(self, parent: _Element, block: Block) -> None:
        if parent.closed:
            raise CannotEdit
        if parent.children:
            last = parent.children[-1]
            indent, at = self.indent(last), last.end
            self.splices.append((at, at, self._break(indent) + self.render(block, indent)))
            return
        outer = self.indent(parent)
        indent = None if outer is None else outer + self.unit
        text = self._break(indent) + self.render(block, indent) + self._break(outer)
        self.splices.append((parent.inner, parent.inner_end, text))

    def insert_before(self, element: _Element, block: Block) -> None:
        indent = self.indent(element)
        text = self.render(block, indent) + self._break(indent)
        self.splices.append((element.start, element.start, text))

    def remove(self, element: _Element) -> None:
        indent = self.indent(element)
        start = element.start - len((indent or "").encode())
        if indent is not None:
            start -= 2 if self.data[start - 2 : start] == b"\r\n" else 1
        self.splices.append((start, element.end, ""))

    def result(self) -> str:
        if not self.splices:
            raise CannotEdit
        out = self.data
        for start, end, text in sorted(self.splices, reverse=True):
            out = out[:start] + text.encode() + out[end:]
        return out.decode()


def _coordinates(name: str) -> list[Block]:
    group, _, artifact = name.partition(":")
    return [("groupId", group), ("artifactId", artifact)]


def edit_pom(text: str, change: dict[str, Any]) -> str:
    """`change` is a ManifestEdit as a dictionary. `entry` names the <dependency> as it is
    written in the file, where the name may contain variables."""
    try:
        before = read_pom(text, "pom.xml")
        after = _edit(_File(text), change)
        unchanged = _others(before, change) == _others(read_pom(after, "pom.xml"), change)
    except (LockfileError, expat.ExpatError, UnicodeError, IndexError) as exc:
        raise CannotEdit from exc
    if not unchanged:
        raise CannotEdit
    return after


def _others(pom: Pom, change: dict[str, Any]) -> tuple:
    """Everything the change must leave alone."""
    names = {change.get("entry") or change["name"], change.get("new_name")}
    variable = (change.get("place") or "").removeprefix("property:")
    head = (pom.group, pom.artifact, pom.version, pom.parent)
    if change.get("place") == "parent":  # a file without its own version takes the parent's
        head = (pom.group, pom.artifact, None, pom.parent[:2] if pom.parent else None)
    return (
        head,
        {k: v for k, v in pom.properties.items() if k != variable},
        [d for d in pom.managed if d.name not in names],
        [d for d in pom.dependencies if d.name not in names],
    )


def _edit(file: _File, change: dict[str, Any]) -> str:
    action, place, version = change["action"], change.get("place") or "", change.get("version")
    if place.startswith("property:"):
        file.write(file.project.first("properties", place.removeprefix("property:")), version or "")
        return file.result()
    if place == "parent":
        file.write(file.project.first("parent", "version"), version or "")
        return file.result()
    if action == "override":
        entry: Block = ("dependency", [*_coordinates(change["name"]), ("version", version or "")])
        if holder := file.project.first("dependencyManagement", "dependencies"):
            file.append(holder, entry)
        elif file.project.first("dependencyManagement"):
            raise CannotEdit
        else:
            block: Block = ("dependencyManagement", [("dependencies", [entry])])
            if own := file.project.first("dependencies"):
                file.insert_before(own, block)
            else:
                file.append(file.project, block)
        return file.result()
    for dep in file.dependencies(place, change["entry"]):
        if action == "remove":
            file.remove(dep)
        elif action == "exclude":
            exclusion: Block = ("exclusion", _coordinates(change["name"]))
            if holder := dep.first("exclusions"):
                file.append(holder, exclusion)
            else:
                file.append(dep, ("exclusions", [exclusion]))
        elif action == "replace":
            group, _, artifact = change["new_name"].partition(":")
            file.write(dep.first("groupId"), group)
            file.write(dep.first("artifactId"), artifact)
            if old := dep.first("version"):
                file.write(old, version or "")
            else:
                file.append(dep, ("version", version or ""))
        elif action == "set" and dep.first("version"):
            file.write(dep.first("version"), version or "")
    return file.result()
