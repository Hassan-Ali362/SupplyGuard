"""Ruby: Gemfile.lock.

The lockfile does not record groups. Those come from the Gemfile, which is a Ruby
program: it is only read as text, never run, and anything unusual counts as production."""

import re

from supplyguard.deps.model import LockfileError, LockGraph, Package
from supplyguard.intel import versions

ROOT = "."
_RUBYGEMS = ("https://rubygems.org", "http://rubygems.org")
_SPEC = re.compile(r"(\S+?)(!)?(?: \((.+)\))?(!)?$")
_GEM = re.compile(r"""^gem[\s(]+['"]([\w.-]+)['"](.*)$""")
_GROUP = re.compile(r"^group[\s(]+(.+?)\)?\s+do\b")
_INLINE = re.compile(r"(?:\bgroups?:|:groups?\s*=>)\s*(\[[^\]]*\]|:\w+|['\"]\w+['\"])")
_OPENS = re.compile(r"\bdo\b(?:\s*\|[^|]*\|)?\s*$|^(?:if|unless|case|def|begin|while)\b")
_DEVELOPMENT = {"development", "test", "ci", "lint", "docs", "doc"}
_GEMSPEC_DEV = re.compile(r"""add_development_dependency[\s(]+['"]([\w.-]+)['"]""")


def _is_dev(groups: str) -> bool:
    names = set(re.findall(r"""[:'"](\w+)""", groups))
    return bool(names) and names <= _DEVELOPMENT


def development_gems(gemfile: str, gemspecs: list[str]) -> set[str]:
    """Gems that are only asked for in development and test groups."""
    dev: set[str] = set()
    prod: set[str] = set()
    blocks: list[bool] = []  # for each open block: is it a development group?
    for raw in gemfile.splitlines():
        line = raw.split(" #")[0].strip()
        if line.startswith("#"):
            continue
        if line == "end" and blocks:
            blocks.pop()
        elif m := _GEM.match(line):
            inline = _INLINE.search(m.group(2))
            is_dev = any(blocks) or bool(inline and _is_dev(inline.group(1)))
            (dev if is_dev else prod).add(m.group(1))
        elif m := _GROUP.match(line):
            blocks.append(_is_dev(m.group(1)))
        elif _OPENS.search(line):
            blocks.append(False)
    for text in gemspecs:
        dev |= set(_GEMSPEC_DEV.findall(text))
    return dev - prod


def parse_gemfile_lock(text: str, path: str, gemfile: str | None, gemspecs: list[str]) -> LockGraph:
    graph = LockGraph(path, "bundler", ecosystem="rubygems")
    graph.add(Package(ROOT, "", "0.0.0", local=True, root=True, first_party=True))
    section, remotes = "", []
    keys: dict[str, str] = {}
    wanted: list[tuple[str, str, str | None]] = []
    direct: dict[str, str | None] = {}
    current: str | None = None
    for raw in text.splitlines():
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        if raw.startswith(("<<<<<<<", "=======", ">>>>>>>")):
            raise LockfileError(f"{path} contains merge conflict markers")
        if indent == 0:
            section, remotes, current = line, [], None
        elif section in ("GEM", "GIT", "PATH", "PLUGIN SOURCE"):
            if indent == 2 and line.startswith("remote:"):
                remotes.append(line.removeprefix("remote:").strip())
            elif indent in (4, 6):
                m = _SPEC.match(line)
                if m is None or (indent == 4 and m.group(3) is None):
                    raise LockfileError(f"{path} has a line that could not be read: {line[:80]}")
                name, details = m.group(1), m.group(3)
                if indent == 6:
                    if current is not None:
                        wanted.append((current, name, details))
                    continue
                # "1.13.3-x86_64-linux": the build for one platform. Versions have no "-".
                version = details.split("-")[0]
                public = section == "GEM" and all(r.startswith(_RUBYGEMS) for r in remotes)
                local = not public or versions.parse_gem(version) is None
                package = graph.add(
                    Package(
                        f"{name}@{version}",
                        name,
                        version,
                        local=local,
                        first_party=section == "PATH",
                    )
                )
                current = keys[name] = package.key
        elif section == "DEPENDENCIES" and indent == 2 and (m := _SPEC.match(line)):
            direct[m.group(1)] = m.group(3)
    if not keys and not direct and "GEM" not in text:
        raise LockfileError(f"{path} is not a Gemfile.lock")

    dev = development_gems(gemfile or "", gemspecs)
    has_parent = set()
    for parent, name, spec in dict.fromkeys(wanted):
        if name in keys:
            graph.link(parent, keys[name], "prod", spec)
            has_parent.add(keys[name])
        elif name != "bundler":  # Bundler itself is never listed
            graph.unresolved.append(f"{parent} -> {name}")
    for name, spec in direct.items():
        if name in keys:
            graph.link(ROOT, keys[name], "dev" if name in dev else "prod", spec)
            has_parent.add(keys[name])
        elif name != "bundler":
            graph.unresolved.append(f"Gemfile -> {name}")
    for key in keys.values():
        if key not in has_parent:
            graph.link(ROOT, key, "indirect", None)
    return graph
