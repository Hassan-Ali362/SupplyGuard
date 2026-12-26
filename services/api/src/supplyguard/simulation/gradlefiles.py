"""Reads and edits the text of Gradle build files.

A build file is a program and is never run, so only plain ways to write a dependency are
understood: "group:name:version" strings, `group: …, name: …`, version catalogs, and versions
kept in one variable or in gradle.properties. Whatever is written another way is left alone;
a constraint in the project's own build file works for that as well.
"""

import posixpath
import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from supplyguard.deps.maven import named_in

SCRIPTS = (".gradle", ".gradle.kts")
SPRING = "io.spring.dependency-management"  # decides versions itself and ignores constraints
MANAGED = "dependencyManagement"  # stands for a rule of that plugin instead of a constraint

_SKIPPED = re.compile(
    r""""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|(?P<comment>//[^\n]*|/\*.*?\*/)""", re.S
)
_COORDINATES = re.compile(
    r"""(?P<q>['"])(?P<g>[\w.-]+):(?P<a>[\w.-]+)(?::(?P<v>[^'":@]*))?(?P<rest>[:@][\w.:@-]*)?(?P=q)"""
)
_MAP = re.compile(
    r"""\bgroup\s*[:=]\s*(?P<q>['"])(?P<g>[\w.-]+)(?P=q)\s*,\s*name\s*[:=]\s*(?P<p>['"])"""
    r"""(?P<a>[\w.-]+)(?P=p)(?:\s*,\s*version\s*[:=]\s*(?:(?P<r>['"])(?P<v>[^'"]*)(?P=r)|"""
    r"""(?P<var>[A-Za-z_][\w.]*)))?"""
)
_VARIABLE = re.compile(r"\$\{\s*([A-Za-z_][\w.]*)\s*\}|\$([A-Za-z_]\w*)")
_JOINED = re.compile(r"\s*\+\s*([A-Za-z_][\w.]*)")
# What stands before a dependency: implementation(…, implementation platform(…, add("x", …
_BEFORE = re.compile(
    r"""(\w+)["']?\s*[\s(,]\s*(?:(?:platform|enforcedPlatform|testFixtures)\s*\(\s*)?(?:\w+\s*\[\s*)?$"""
)
_BUCKET = re.compile(
    r"(?:api|mplementation|Only|OnlyApi|rocessor|lasspath|compile|runtime)$|^(?:kapt|ksp)"
)
_LINK = re.compile(r"""\bproject\(\s*(?:path\s*[:=]\s*)?["']:([\w.:-]+)["']""")


class CannotEdit(ValueError):
    pass


@dataclass(frozen=True)
class Entry:
    """A place where a build names a package together with its version."""

    path: str
    name: str
    spec: str  # without the "!!" that makes it strict
    at: tuple[str, int, int]  # file and position of the version
    strict: bool = False
    variable: str | None = None
    alias: str | None = None  # how build files call an entry of a version catalog


@dataclass(frozen=True)
class Usage:
    """A place where a build file asks for a package."""

    path: str
    start: int
    end: int
    bucket: str | None  # implementation, testImplementation, …; None if not known
    versioned: bool


def is_script(path: str) -> bool:
    return path.endswith(SCRIPTS) and not posixpath.basename(path).startswith("settings.")


def reads(path: str) -> bool:
    return (
        path.endswith((*SCRIPTS, ".versions.toml"))
        or posixpath.basename(path) == "gradle.properties"
    )


@dataclass(frozen=True)
class _Written:
    """A group and name in a build script, with what is said about the version."""

    name: str
    version: str | None  # as written, or None if there is none
    variable: str | None
    start: int
    end: int
    version_at: int
    word: str | None  # what stands before it


@lru_cache(maxsize=256)
def _written(code: str) -> tuple[_Written, ...]:
    out = []
    for pattern in (_COORDINATES, _MAP):
        for m in pattern.finditer(code):
            version, variable = m["v"], m.groupdict().get("var")
            if pattern is _COORDINATES and version == "":
                joined = _JOINED.match(code, m.end())
                variable = joined.group(1) if joined else None
            if version and (whole := _VARIABLE.fullmatch(version.removesuffix("!!"))):
                variable = whole.group(1) or whole.group(2)
            name, word = f"{m['g']}:{m['a']}", _word_before(code, m.start())
            out.append(_Written(name, version, variable, *m.span(), m.start("v"), word))
    return tuple(out)


def _word_before(code: str, at: int) -> str | None:
    m = _BEFORE.search(code[max(0, at - 90) : at])
    return m.group(1) if m else None


def _blank(m: re.Match[str]) -> str:
    return re.sub(r"[^\n]", " ", m.group(0)) if m.group("comment") else m.group(0)


@lru_cache(maxsize=256)
def _code(path: str, text: str) -> str:
    """The text with comments blanked out, so that positions stay the same."""
    if path.endswith(SCRIPTS):
        return _SKIPPED.sub(_blank, text)
    return re.sub(r"^[ \t]*[#!][^\n]*", lambda m: " " * len(m.group(0)), text, flags=re.M)


def build_file(lockfile: str, texts: Iterable[str]) -> str | None:
    directory = posixpath.dirname(lockfile)
    names = (posixpath.join(directory, n) for n in ("build.gradle", "build.gradle.kts"))
    return next((n for n in names if n in texts), None)


class Build:
    """The files that shape one project of a Gradle build."""

    def __init__(self, texts: dict[str, str], lockfile: str) -> None:
        self.texts = texts
        self.own = build_file(lockfile, texts)
        directory = posixpath.dirname(lockfile)
        self.top = self._top(directory)
        self.linked = self._linked()
        above = {self.top, directory}
        while directory not in ("", self.top):
            directory = posixpath.dirname(directory)
            above.add(directory)
        near = above | {posixpath.join(d, "gradle") for d in above}
        self.files = [
            p
            for p in sorted(texts)
            if reads(p) and (posixpath.dirname(p) in near or p in self.linked)
        ]
        self.code = {p: _code(p, texts[p]) for p in self.files}
        self.entries = self._entries()

    def _top(self, directory: str) -> str:
        while True:
            for name in ("settings.gradle", "settings.gradle.kts"):
                if posixpath.join(directory, name) in self.texts:
                    return directory
            if not directory:
                return ""
            directory = posixpath.dirname(directory)

    def _linked(self) -> set[str]:
        """Build files of the other projects that this one uses, directly or not."""
        found: set[str] = set()
        queue = [self.own] if self.own else []
        while queue:
            path = queue.pop()
            for m in _LINK.finditer(_code(path, self.texts[path])):
                directory = posixpath.join(self.top, m.group(1).replace(":", "/"))
                other = build_file(posixpath.join(directory, "x"), self.texts)
                if other and other not in found and other != self.own:
                    found.add(other)
                    queue.append(other)
        return found

    @property
    def spring(self) -> bool:
        return any(SPRING in code for code in self.code.values())

    def names(self, name: str) -> bool:
        """Whether any file of the build mentions the package."""
        return any(name in named_in(c) for c in self.code.values()) or bool(self.usages(name))

    # -- Versions ----------------------------------------------------------------------

    def _entries(self) -> list[Entry]:
        found: list[Entry] = []
        for path in self.files:
            if path.endswith(".toml"):
                found += self._catalog(path)
            elif is_script(path):
                found += self._script(path)
        return found

    def _script(self, path: str) -> list[Entry]:
        out = []
        for found in _written(self.code[path]):
            version = found.version
            if found.word == "classpath":
                continue  # for the build itself, not for the project
            strict = bool(version and version.endswith("!!"))
            if found.variable:
                if at := self._definition(found.variable, path):
                    spec = self.texts[at[0]][at[1] : at[2]]
                    out.append(Entry(path, found.name, spec, at, strict, found.variable))
            elif version and "$" not in version:
                spec = version.removesuffix("!!")
                at = (path, found.version_at, found.version_at + len(spec))
                out.append(Entry(path, found.name, spec, at, strict))
        return out

    def _definition(self, variable: str, path: str) -> tuple[str, int, int] | None:
        """The only place that gives a variable its value."""
        name = re.escape(variable.rpartition(".")[2])
        value = r"""(?P<q>['"])(?P<v>[^'"$\n]+)(?P=q)"""
        script = re.compile(
            rf"""(?:(?<!\w){name}\s*(?::\s*String\s*)?[:=]|\[\s*['"]{name}['"]\s*\]\s*=|"""
            rf"""\bset\(\s*['"]{name}['"]\s*,|\bval\s+{name}\s+by\s+extra\()\s*{value}"""
        )
        plain = re.compile(rf"^[ \t]*{name}[ \t]*[=:][ \t]*(?P<v>\S+)[ \t]*$", re.M)
        found = [
            (where, *m.span("v"))
            for where, code in self.code.items()
            if not where.endswith(".toml")
            for m in (plain if where.endswith(".properties") else script).finditer(code)
        ]
        inside = [at for at in found if at[0] == path]
        found = inside if len(inside) == 1 else found
        return found[0] if len(found) == 1 else None

    def _catalog(self, path: str) -> list[Entry]:
        code = self.code[path]
        try:
            data = tomllib.loads(self.texts[path])
        except tomllib.TOMLDecodeError:
            return []
        prefix = posixpath.basename(path).removesuffix(".versions.toml")
        libraries, versions = data.get("libraries"), data.get("versions")
        out = []
        for alias, value in (libraries if isinstance(libraries, dict) else {}).items():
            line = re.search(
                rf"""^[ \t]*["']?{re.escape(alias)}["']?[ \t]*=[ \t]*(?P<value>[^\n]*)""",
                code[self._section(code, "libraries") :],
                re.M,
            )
            if line is None:
                continue
            offset = self._section(code, "libraries") + line.start("value")
            name, version, ref = _library(value)
            strict = False
            if ref is not None:
                start = self._section(code, "versions")
                held = versions.get(ref) if isinstance(versions, dict) else None
                strict = isinstance(held, dict) and "strictly" in held
                m = re.compile(
                    rf"""^[ \t]*["']?{re.escape(ref)}["']?[ \t]*=[^\n"']*["'](?P<v>[^"'\n]+)["']""",
                    re.M,
                ).search(code, start)
                at = (path, *m.span("v")) if m else None
            elif isinstance(value, str) and version:
                start = offset + line["value"].index(version, len(name))
                at = (path, start, start + len(version))
            else:
                m = re.search(r"""\bversion\s*=[^"'\n]*["'](?P<v>[^"'\n]+)["']""", line["value"])
                at = (path, offset + m.start("v"), offset + m.end("v")) if m else None
            if not name or at is None:
                continue
            called = f"{prefix}.{re.sub(r'[-_]', '.', alias)}"
            spec = self.texts[path][at[1] : at[2]]
            out.append(
                Entry(path, name, spec.removesuffix("!!"),
                      (path, at[1], at[2] - 2 * spec.endswith("!!")),
                      strict or spec.endswith("!!"), ref, called)
            )  # fmt: skip
        return out

    @staticmethod
    def _section(code: str, name: str) -> int:
        m = re.search(rf"^[ \t]*\[{name}\][^\n]*\n", code, re.M)
        return m.end() if m else len(code)

    # -- Uses --------------------------------------------------------------------------

    def _accessors(self, name: str) -> set[str]:
        """How build files refer to a package in a version catalog."""
        out = {e.alias for e in self.entries if e.alias and e.name == name}
        for path in self.files:
            if path.endswith(".toml"):
                with_none = tomllib.loads(self.texts[path]) if _valid(self.texts[path]) else {}
                libraries = with_none.get("libraries")
                prefix = posixpath.basename(path).removesuffix(".versions.toml")
                for alias, value in (libraries if isinstance(libraries, dict) else {}).items():
                    if _library(value)[0] == name:
                        out.add(f"{prefix}.{re.sub(r'[-_]', '.', alias)}")
        return out

    def usages(self, name: str) -> list[Usage]:
        patterns = [
            re.compile(rf"\b{re.escape(a)}(?![\w.]|-)") for a in sorted(self._accessors(name))
        ]
        out = []
        for path in filter(is_script, self.files):
            code = self.code[path]
            shared = path != self.own and path not in self.linked
            if shared and posixpath.basename(path).startswith("build.gradle"):
                shared_block = re.search(r"\b(?:subprojects|allprojects)\b", code)
                if shared_block is None:
                    continue  # another project's own dependencies
            spans = [
                (w.start, w.end, w.version is not None or w.variable is not None, w.word)
                for w in _written(code)
                if w.name == name
            ]
            spans += [
                (*m.span(), False, _word_before(code, m.start()))
                for p in patterns
                for m in p.finditer(code)
            ]
            for start, end, versioned, word in sorted(spans, key=lambda s: s[:2]):
                bucket = word if word and _BUCKET.search(word) else None
                if word in ("classpath", "exclude", "force", "dependency", "module"):
                    continue
                if bucket or path == self.own:
                    out.append(Usage(path, start, end, bucket, versioned))
        return out


def _valid(text: str) -> bool:
    try:
        tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return False
    return True


def _library(value: Any) -> tuple[str, str | None, str | None]:
    """Name, version and version reference of a catalog entry."""
    if isinstance(value, str):
        group, _, rest = value.partition(":")
        artifact, _, version = rest.partition(":")
        return f"{group}:{artifact}", version or None, None
    if not isinstance(value, dict):
        return "", None, None
    name = str(value.get("module") or f"{value.get('group')}:{value.get('name')}")
    version = value.get("version")
    if isinstance(version, dict):
        ref = version.get("ref")
        held = version.get("strictly") or version.get("require") or version.get("prefer")
        return name, str(held) if held else None, str(ref) if ref else None
    return name, str(version) if version else None, None


# -- Edits ---------------------------------------------------------------------------------


def edit_gradle(texts: dict[str, str], change: dict[str, Any]) -> dict[str, str]:
    """The files that differ after a change; `change` is a ManifestEdit as a dictionary."""
    build = Build(texts, change["lockfile"])
    action, name = change["action"], change["name"]
    if action == "set":
        found = {
            e.at
            for e in build.entries
            if e.name == name and e.at[0] == change["place"] and e.spec == change["old_spec"]
        }
        if not found:
            raise CannotEdit
        out = _splice(texts, [(at, change["version"]) for at in found])
        moved = {e.name for e in build.entries if e.at in found}
        return _checked(texts, out, change["lockfile"], moved)
    if build.own is None:
        raise CannotEdit
    text, kotlin = texts[build.own], build.own.endswith(".kts")
    if action == "override":
        coordinates = f"{name}:{change['version']}"
        if change["entry"] == MANAGED:
            lines = [f'dependency("{coordinates}")']
            return {build.own: _append(text, MANAGED, "dependencies", lines)}
        lines = [
            f'{b}("{coordinates}")' if b in _PLAIN else f'add("{b}", "{coordinates}")'
            for b in change["entry"].split(",")
        ]
        return {build.own: _append(text, "dependencies", "constraints", lines)}
    if action == "exclude":
        group, _, artifact = name.partition(":")
        rule = (
            f'exclude(group = "{group}", module = "{artifact}")'
            if kotlin
            else f'exclude group: "{group}", module: "{artifact}"'
        )
        return {build.own: _append(text, "configurations.all", None, [rule])}
    return _swap(texts, build, change)


_PLAIN = {"implementation", "testImplementation", "annotationProcessor", "testAnnotationProcessor"}


def _splice(texts: dict[str, str], edits: list[tuple[tuple[str, int, int], str]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for (path, start, end), new in sorted(edits, reverse=True):
        text = out.get(path, texts[path])
        out[path] = text[:start] + new + text[end:]
    return out


def _checked(
    texts: dict[str, str], changed: dict[str, str], lockfile: str, names: set[str]
) -> dict[str, str]:
    """Only the named packages may have another version than before."""

    def rest(files: dict[str, str]) -> list[tuple[str, str, str]]:
        entries = Build(files, lockfile).entries
        return sorted((e.path, e.name, e.spec) for e in entries if e.name not in names)

    if rest(texts) != rest(texts | changed):
        raise CannotEdit
    return changed


def _append(text: str, outer: str, inner: str | None, lines: list[str]) -> str:
    """Adds lines to a block at the end of the file, which an earlier edit may have made."""
    newline = "\r\n" if "\r\n" in text else "\n"
    depth = "        " if inner else "    "
    body = "".join(f"{depth}{line}{newline}" for line in lines)
    tail = f"    }}{newline}}}{newline}" if inner else f"}}{newline}"
    head = f"{outer} {{{newline}" + (f"    {inner} {{{newline}" if inner else "")
    if text.endswith(tail) and (at := text.rfind(head)) >= 0:
        inside = text[at + len(head) : -len(tail)]
        if all(re.fullmatch(rf"{depth}\S.*", x) for x in inside.splitlines()):
            return text[: -len(tail)] + body + tail
    start = text if text.endswith("\n") or not text else text + newline
    return f"{start}{newline if text else ''}{head}{body}{tail}"


def _swap(texts: dict[str, str], build: Build, change: dict[str, Any]) -> dict[str, str]:
    """Removes the lines that ask for a package, or names another one there."""
    assert build.own is not None
    text = texts[build.own]
    uses = [u for u in build.usages(change["name"]) if u.path == build.own]
    if not uses or any(u.bucket is None for u in uses):
        raise CannotEdit
    edits = []
    for use in uses:
        start = text.rfind("\n", 0, use.start) + 1
        end = text.find("\n", use.end)
        end = len(text) if end < 0 else end + 1
        line = text[start:end]
        # Only a statement that begins and ends on this line.
        if not re.fullmatch(
            r"""\s*\w+[\s(]+(?:\w+\[)?[^\s()\[\]{}]+\]?\)?\s*(?://[^\n]*)?""",
            re.sub(r"\s*([:=,])\s*", r"\1", line.rstrip()),
        ):
            raise CannotEdit
        if change["action"] == "remove":
            edits.append(((build.own, start, end), ""))
        else:
            new = f'"{change["new_name"]}:{change["version"]}"'
            inner = text[use.start : use.end]
            at_start, at_end = use.start, use.end
            if text[at_end : at_end + 1] == "]":  # deps['group:name']
                m = re.search(r"\w+\s*\[\s*$", text[start:at_start])
                if m is None:
                    raise CannotEdit
                at_start, at_end = start + m.start(), at_end + 1
            elif inner.startswith("'") or inner.startswith("group"):
                new = new.replace('"', "'") if "'" in inner else new
            edits.append(((build.own, at_start, at_end), new))
    names = {change["name"], change.get("new_name") or change["name"]}
    return _checked(texts, _splice(texts, edits), change["lockfile"], names)
