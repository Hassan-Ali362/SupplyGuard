"""go.mod parser.

Since Go 1.17, go.mod lists every module needed to build the main module, with the exact
version Go selects. go.sum is not used: it also holds checksums of versions that were
considered but not selected. go.mod does not record which module requires an indirect one.
"""

import re

from supplyguard.deps.model import LockfileError, LockGraph, Package
from supplyguard.intel import semver

ROOT = "."
_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|`[^`]*`|[^\s"`]+')
_GO_VERSION = re.compile(r"^(\d+)\.(\d+)")
_BLOCKS = {"require", "replace", "exclude", "retract", "tool", "ignore", "godebug"}


def _statements(text: str) -> list[tuple[str, list[str], str]]:
    """(directive, arguments, comment) for every line, with ( … ) blocks expanded."""
    out = []
    block: str | None = None
    for line in text.splitlines():
        code, _, comment = line.partition("//")
        tokens = [t[1:-1] if t[0] in '"`' else t for t in _TOKEN.findall(code)]
        if not tokens:
            continue
        if block is not None:
            if tokens[0] == ")":
                block = None
            else:
                out.append((block, tokens, comment.strip()))
        elif tokens[0] in _BLOCKS and tokens[1:] and tokens[1] in ("(", "()"):
            block = tokens[0] if tokens[1] == "(" and ")" not in tokens[2:] else None
        else:
            out.append((tokens[0], tokens[1:], comment.strip()))
    return out


def _is_local_path(target: str) -> bool:
    return target.startswith(("./", "../", "/")) or target in (".", "..")


def parse_go_mod(text: str, path: str) -> LockGraph:
    graph = LockGraph(path, "go", ecosystem="go")
    module: str | None = None
    go_version: tuple[int, int] | None = None
    required: dict[str, tuple[str, bool]] = {}
    replaced: dict[tuple[str, str | None], tuple[str, str | None]] = {}
    for directive, args, comment in _statements(text):
        if directive == "module" and args:
            module = args[0]
        elif directive == "go" and args and (m := _GO_VERSION.match(args[0])):
            go_version = (int(m.group(1)), int(m.group(2)))
        elif directive == "require":
            if len(args) != 2:
                raise LockfileError(f"{path} has a require line that could not be read")
            required[args[0]] = (args[1], comment.split(";")[0].strip() == "indirect")
        elif directive == "replace" and "=>" in args:
            at = args.index("=>")
            old, new = args[:at], args[at + 1 :]
            if not old or not new:
                raise LockfileError(f"{path} has a replace line that could not be read")
            replaced[(old[0], old[1] if len(old) > 1 else None)] = (
                new[0],
                new[1] if len(new) > 1 else None,
            )
    if module is None:
        raise LockfileError(f"{path} has no module line")

    graph.add(Package(ROOT, module, "0.0.0", local=True, root=True, first_party=True))
    for name, (version, indirect) in required.items():
        own_code = False
        # A replacement for one version takes precedence over one for all versions.
        target = replaced.get((name, version)) or replaced.get((name, None))
        if target is not None:
            if _is_local_path(target[0]) or target[1] is None:
                own_code = True
            else:
                graph.notes.append(f"{path}: {name} is replaced by {target[0]} {target[1]}")
                name, version = target[0], target[1]
        package = graph.add(
            Package(
                f"{name}@{version}",
                name,
                version,
                local=own_code or semver.parse(version) is None,
                first_party=own_code,
            )
        )
        graph.link(ROOT, package.key, "indirect" if indirect else "prod", None)
    if required and (go_version is None or go_version < (1, 17)):
        graph.incomplete = (
            f"{path} was written for a Go version before 1.17, so it does not list every "
            "indirect module; the missing ones were not checked"
        )
    return graph
