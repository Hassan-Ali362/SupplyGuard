"""What-if changes to Gradle projects that have a gradle.lockfile.

The lockfile gives one version per package for each configuration (what is compiled with,
what runs, what tests use, …), but not what needs what. That comes from the metadata on Maven
Central. Gradle's rule is then applied to each configuration: of all versions asked for, the
highest wins. Versions that nothing asks to change stay as they are locked.
"""

import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from supplyguard.deps.graph import ScanGraph, merge
from supplyguard.deps.maven import (
    Fetch,
    MavenResolver,
    gradle_build_files,
    parse_gradle_lock,
)
from supplyguard.deps.model import LockfileError
from supplyguard.simulation import ranges
from supplyguard.simulation.engine import Conflict, InvalidChange, ManifestEdit
from supplyguard.simulation.gradlefiles import (
    MANAGED,
    Build,
    CannotEdit,
    Entry,
    Usage,
    edit_gradle,
)
from supplyguard.simulation.registry import PackageNotFound, Registry, RegistryUnavailable

_OWN_METADATA = "published-with-gradle-metadata"  # a comment that Gradle leaves in such POMs
_LINE = re.compile(r"([\w.-]+:[\w.-]+):([^=\s]+)=(\S*)")
_ROUNDS = 5000

FetchModule = Callable[[str, str, str], dict[str, Any]]


@dataclass(frozen=True)
class _Need:
    name: str
    spec: str | None
    strict: bool = False
    rule: bool = False  # sets a version only for a package that is there anyway


@dataclass
class _Lock:
    path: str
    confs: dict[str, dict[str, str]]  # configuration -> package -> version

    def copy(self) -> "_Lock":
        return _Lock(self.path, {c: dict(v) for c, v in self.confs.items()})


@dataclass
class _Plan:
    locks: list[_Lock]
    texts: dict[str, str]
    edits: list[ManifestEdit] = field(default_factory=list)
    conflicts: list[Conflict] = field(default_factory=list)
    refused: bool = False  # Gradle would stop with an error
    touched: dict[str, set[str]] = field(default_factory=dict)  # lockfile -> packages
    builds: dict[str, Build] = field(default_factory=dict)


def _key(version: str) -> Any:
    return ranges.order_key("maven", version)


def _dynamic(spec: str) -> bool:
    return spec[:1] in ("[", "(", "]") or spec.endswith("+") or spec.startswith("latest.")


def _accepts(spec: str | None, version: str) -> bool:
    """Whether a version is one that a range allows; plain versions are a minimum."""
    if not spec or spec.startswith("latest."):
        return True
    if spec.endswith("+"):
        return version.startswith(spec[:-1])
    if _dynamic(spec):
        return ranges.satisfies("maven", version, spec) is not False
    return _key(version) >= _key(spec)


def _is_test(conf: str) -> bool:
    return conf.startswith("test") or "Test" in conf


def _is_processor(conf: str) -> bool:
    return conf.endswith("rocessor") or conf.startswith(("kapt", "ksp"))


class GradleProject:
    def __init__(
        self,
        texts: dict[str, str],
        analysed: list[str],
        registry: Registry,
        fetch: Fetch,
        fetch_module: FetchModule,
    ) -> None:
        """`texts`: build files and lockfiles; `analysed`: the lockfiles of the scan."""
        self._registry = registry
        self._own_metadata: set[tuple[str, str, str]] = set()

        def read(group: str, artifact: str, version: str) -> str:
            text = fetch(group, artifact, version)
            if _OWN_METADATA in text:
                self._own_metadata.add((group, artifact, version))
            return text

        self._resolver = MavenResolver((), texts.get, read)
        self._fetch_module = fetch_module
        self._known: dict[tuple[str, str, bool], list[_Need] | None] = {}
        self.uncertain: dict[str, None] = {}
        self.conflicts: list[Conflict] = []
        self.texts = texts
        self.locks: list[_Lock] = []
        for path in analysed:
            if path not in texts:
                raise InvalidChange(f"{path} could not be read from the stored source")
            confs: dict[str, dict[str, str]] = {}
            for line in map(str.strip, texts[path].splitlines()):
                if line.startswith("empty="):
                    confs |= {c: {} for c in line[6:].split(",") if c and c not in confs}
                elif m := _LINE.fullmatch(line):
                    for conf in m.group(3).split(","):
                        confs.setdefault(conf, {})[m.group(1)] = m.group(2)
            self.locks.append(_Lock(path, confs))
        self._as_scanned = [lock.copy() for lock in self.locks]
        self._following: dict[tuple[str, str], bool] = {}

    def note(self, text: str) -> None:
        self.uncertain[text] = None

    # -- What the packages need --------------------------------------------------------

    def _needs(self, name: str, version: str, compiles: bool) -> list[_Need] | None:
        key = (name, version, compiles)
        if key not in self._known:
            self._known[key] = self._read_needs(name, version, compiles)
        return self._known[key]

    def _read_needs(self, name: str, version: str, compiles: bool) -> list[_Need] | None:
        model = self._resolver.library(name, version)
        if self._resolver.unavailable:
            raise RegistryUnavailable("Maven Central did not answer")
        if model is None:
            return None
        group, _, artifact = name.partition(":")
        if (group, artifact, version) in self._own_metadata:
            try:
                module = self._fetch_module(group, artifact, version)
            except PackageNotFound:
                module = {}
            if (needs := _variant(module, compiles)) is not None:
                return needs
        out = [
            _Need(d.name, d.version)
            for d in model.dependencies
            if not d.optional
            and d.scope in ((None, "compile") if compiles else (None, "compile", "runtime"))
        ]
        if not model.dependencies and re.search(r"(?:bom|platform|dependencies)$", artifact):
            # Used as a platform, it gives versions to packages that others bring in.
            out += [_Need(d.name, d.version, rule=True) for d in model.managed.values()]
        return out

    def _load(self, confs: list[tuple[str, dict[str, str]]]) -> None:
        wanted = {(n, v, _compiles(c)) for c, packages in confs for n, v in packages.items()}
        todo = sorted(wanted - self._known.keys())
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda key: self._needs(*key), todo))

    # -- Which configurations a place in the build files decides -------------------------

    def _follows(self, lock: _Lock, conf: str) -> bool:
        """Whether a configuration takes over what the main code uses, going by the versions
        before any change."""
        if (lock.path, conf) not in self._following:
            first = next(k for k in self._as_scanned if k.path == lock.path)
            self._following[(lock.path, conf)] = self._taking_over(first, conf)
        return self._following[(lock.path, conf)]

    @staticmethod
    def _taking_over(lock: _Lock, conf: str) -> bool:
        if _is_processor(conf) or _is_test(conf):
            return _is_test(conf) and not _is_processor(conf)
        if conf in ("compileClasspath", "runtimeClasspath"):
            return True
        mains = [lock.confs.get(c) for c in ("compileClasspath", "runtimeClasspath")]
        here = lock.confs[conf]
        return any(
            main and all(n in here and _key(here[n]) >= _key(v) for n, v in main.items())
            for main in mains
        )

    def _covers(self, lock: _Lock, bucket: str | None, conf: str) -> bool:
        if bucket is None or bucket == conf:
            return True
        if _is_processor(bucket) or _is_processor(conf):
            return False
        running = "untime" in conf
        prefix = re.sub(
            r"(?:api|implementation|compileOnlyApi|compileOnly|runtimeOnly|compile|runtime)$",
            "",
            bucket,
            flags=re.I,
        )
        if bucket.lower().endswith("runtimeonly") and not running:
            return False
        if "compileonly" in bucket.lower() and running:
            return False
        if not prefix:
            only_here = bucket.startswith("compileOnly")
            return conf == "compileClasspath" if only_here else self._follows(lock, conf)
        return _is_test(conf) if prefix == "test" else conf.startswith(prefix)

    def _reaches(self, lock: _Lock, build: Build, use: Usage, conf: str) -> bool:
        if use.path not in build.linked:
            return self._covers(lock, use.bucket, conf)
        # From another project of the build, only what that one passes on.
        bucket = use.bucket or ""
        if bucket not in ("api", "implementation", "runtimeOnly", "compile"):
            return False
        return self._follows(lock, conf) and (bucket in ("api", "compile") or "untime" in conf)

    def _bucket(self, lock: _Lock, conf: str) -> str:
        """Where a constraint has to be written to count for a configuration."""
        if _is_processor(conf):
            return conf
        if _is_test(conf):
            return "testImplementation"
        if self._follows(lock, conf):
            return "implementation"
        m = re.fullmatch(r"(\w+?)(?:Compile|Runtime)Classpath", conf)
        return f"{m.group(1)}Implementation" if m else conf

    def _build(self, plan: _Plan, lock: _Lock) -> Build:
        if lock.path not in plan.builds:
            plan.builds[lock.path] = Build(plan.texts, lock.path)
        return plan.builds[lock.path]

    # -- Settling a change -------------------------------------------------------------

    def _edit(self, plan: _Plan, edit: ManifestEdit) -> bool:
        """Applies an edit to the texts as the patch will; False if it has to be described."""
        plan.edits.append(edit)
        try:
            plan.texts = plan.texts | edit_gradle(plan.texts, edit.as_dict())
        except CannotEdit:
            if edit.action == "set":
                plan.edits.pop()
            return False
        plan.builds = {}
        return True

    def _touch(self, plan: _Plan, lock: _Lock, name: str) -> None:
        plan.touched.setdefault(lock.path, set()).add(name)

    def _settle(self, plan: _Plan, changed: dict[tuple[str, str], dict[str, str | None]]) -> None:
        """`changed`: per lockfile and configuration, the packages that changed and the version
        they had. Raises and adds what the new versions need, then drops what nothing needs."""
        for lock in plan.locks:
            for conf, packages in lock.confs.items():
                was = changed.get((lock.path, conf))
                if not was:
                    continue
                self._raise(plan, lock, conf, was)
                self._load([(conf, packages)])
                self._prune(plan, lock, conf, was)
                self._warn(plan, lock, conf, was)

    def _raise(self, plan: _Plan, lock: _Lock, conf: str, was: dict[str, str | None]) -> None:
        packages, build = lock.confs[conf], self._build(plan, lock)
        queue = [name for name in was if name in packages]
        for _ in range(_ROUNDS):
            if not queue:
                return
            name = queue.pop(0)
            needs = self._needs(name, packages[name], _compiles(conf))
            if needs is None:
                self.note(f"What {name}@{packages[name]} needs could not be looked up")
                continue
            old = was.get(name)
            before = {
                n.name for n in (self._needs(name, old, _compiles(conf)) if old else ()) or ()
            }
            for need in needs:
                child, now = need.name, packages.get(need.name)
                if now is None:
                    if need.rule or child in before or child in was:
                        continue  # left out on purpose, as the project did before
                elif _accepts(need.spec, now):
                    continue
                elif need.spec and _dynamic(need.spec) and not self._below(need.spec, now):
                    if need.strict:
                        self._refuse(plan, child, f"{name}@{packages[name]}", need.spec, now)
                    continue
                version = self._pick(child, need.spec)
                if version is None:
                    self.note(f"No version of {child} was found for {name}@{packages[name]}")
                    continue
                pinned = next((e for e in build.entries if e.name == child and e.strict), None)
                if (
                    now
                    and pinned
                    and not (
                        _accepts(pinned.spec, version)
                        if _dynamic(pinned.spec)
                        else pinned.spec == version
                    )
                ):
                    self._refuse(plan, child, f"{name}@{packages[name]}", need.spec, pinned.spec)
                    continue
                was.setdefault(child, now)
                packages[child] = version
                queue.append(child)
                if now and build.spring:
                    edit = ManifestEdit(
                        "override", "maven", "", lock.path, child, None, version, entry=MANAGED
                    )
                    if edit not in plan.edits:
                        self._edit(plan, edit)
                        build = self._build(plan, lock)
        self.note(f"The versions for {conf} in {lock.path} did not settle, so some may differ")

    @staticmethod
    def _below(spec: str, version: str) -> bool:
        """Whether a version is older than all that a range allows."""
        if spec.endswith("+"):
            return _key(version) < _key(spec.rstrip("+."))
        m = re.match(r"[\[(]([^,\])]*)", spec)
        return bool(m and m.group(1).strip() and _key(version) < _key(m.group(1).strip()))

    def _pick(self, name: str, spec: str | None) -> str | None:
        if spec and not _dynamic(spec):
            return spec
        try:
            return self.newest(name, spec)
        except (PackageNotFound, RegistryUnavailable):
            return None

    def newest(self, name: str, spec: str | None) -> str | None:
        """What Gradle takes for a range: the newest version it allows."""
        fitting = [v for v in self._registry.listing("maven", name).versions if _accepts(spec, v)]
        if not spec or spec.startswith("latest."):
            fitting = [v for v in fitting if not ranges.is_prerelease("maven", v)] or fitting
        return fitting[-1] if fitting else None

    def _refuse(self, plan: _Plan, name: str, by: str, spec: str | None, has: str) -> None:
        conflict = Conflict(
            name,
            by,
            spec,
            f"Asks for {spec}, but the version is fixed to {has}, so Gradle will stop",
        )
        plan.refused = True
        if conflict not in plan.conflicts:
            plan.conflicts.append(conflict)

    def _prune(self, plan: _Plan, lock: _Lock, conf: str, was: dict[str, str | None]) -> None:
        packages, build, compiles = lock.confs[conf], self._build(plan, lock), _compiles(conf)

        def asked(name: str, version: str | None) -> set[str]:
            needs = self._needs(name, version, compiles) if version else None
            return {n.name for n in needs or () if not n.rule}

        queue = [
            child
            for name, old in was.items()
            if old and packages.get(name) != old
            for child in asked(name, old) - asked(name, packages.get(name))
        ]
        if not any(child in packages for child in queue):
            return
        if unknown := [n for n, v in packages.items() if self._needs(n, v, compiles) is None]:
            self.note(
                f"What {unknown[0]} needs could not be looked up, so packages in {lock.path} that "
                "may no longer be needed are kept"
            )
            return
        while queue:
            child = queue.pop()
            if child not in packages or build.names(child):
                continue
            if any(child in asked(n, v) for n, v in packages.items()):
                continue
            queue += asked(child, packages.pop(child))

    def _warn(self, plan: _Plan, lock: _Lock, conf: str, was: dict[str, str | None]) -> None:
        """Gradle takes the highest version without a word, even where that breaks something."""
        packages = lock.confs[conf]
        for name, old in was.items():
            now = packages.get(name)
            if now is None or old is None or now == old:
                continue
            for by, version in packages.items():
                for need in self._needs(by, version, _compiles(conf)) or ():
                    if need.name != name or not need.spec or need.rule:
                        continue
                    if _dynamic(need.spec):
                        if _accepts(need.spec, now) or not _accepts(need.spec, old):
                            continue
                        message = f"Asks for {need.spec}, which rules out {now}"
                    elif ranges.breaking("maven", need.spec, now) and not ranges.breaking(
                        "maven", need.spec, old
                    ):
                        message = f"Was built with {need.spec}, so {now} may not work with it"
                    else:
                        continue
                    conflict = Conflict(name, f"{by}@{version}", need.spec, message)
                    if conflict not in plan.conflicts:
                        plan.conflicts.append(conflict)

    # -- The changes -------------------------------------------------------------------

    def _new_plan(self) -> _Plan:
        return _Plan([lock.copy() for lock in self.locks], self.texts)

    def commit(self, plan: _Plan) -> list[ManifestEdit]:
        self.locks, self.texts = plan.locks, plan.texts
        self.conflicts += [c for c in plan.conflicts if c not in self.conflicts]
        named = {(e.lockfile, e.name) for e in plan.edits}
        for path, names in plan.touched.items():  # a change elsewhere in the build reaches them
            for name in sorted(names):
                if (path, name) not in named:
                    plan.edits.append(ManifestEdit("refresh", "maven", "", path, name))
        return plan.edits

    def _with(self, plan: _Plan, name: str, version: str) -> list[_Lock]:
        return [k for k in plan.locks if any(p.get(name) == version for p in k.confs.values())]

    def declares(self, name: str) -> bool:
        plan = self._new_plan()
        return any(e.name == name for k in self.locks for e in self._build(plan, k).entries)

    def allowed(self, name: str, version: str) -> list[str]:
        """The versions that ranges in the build files lead to on their own."""
        plan = self._new_plan()
        specs = {
            e.spec
            for lock in self._with(plan, name, version)
            for e in self._build(plan, lock).entries
            if e.name == name and _dynamic(e.spec)
        }
        return [v for s in specs if (v := self.newest(name, s))]

    def upgrade(self, name: str, old: str, new: str) -> _Plan:
        plan, lower = self._new_plan(), _key(new) < _key(old)
        if lower:
            self._lower(name, old, new)
        changed: dict[tuple[str, str], dict[str, str | None]] = {}

        def move(lock: _Lock, conf: str, package: str, version: str) -> None:
            packages = lock.confs[conf]
            now = packages.get(package)
            if now is None or now == version or (_key(now) > _key(version) and now != old):
                return
            changed.setdefault((lock.path, conf), {}).setdefault(package, now)
            packages[package] = version
            self._touch(plan, lock, package)

        having = self._with(plan, name, old)
        # First where the build files name a version, which may count for several lockfiles.
        for lock in having:
            for entry in [e for e in self._build(plan, lock).entries if e.name == name]:
                build = self._build(plan, lock)
                if entry.spec == new or (_dynamic(entry.spec) and not _accepts(entry.spec, old)):
                    continue  # another version won over what this range leads to
                if not any(
                    p.get(name) == old and self._decided(lock, build, name, conf, [entry])
                    for conf, p in lock.confs.items()
                ):
                    continue
                along = self._along(plan, lock, entry, new)
                if along is None:
                    continue
                if _dynamic(entry.spec):
                    if _accepts(entry.spec, new) and self.newest(name, entry.spec) == new:
                        continue
                elif _key(entry.spec) >= _key(new) and not lower:
                    continue
                edit = ManifestEdit(
                    "set", "maven", "", lock.path, name, entry.spec, new,
                    place=entry.at[0], entry=entry.variable,
                )  # fmt: skip
                if edit in plan.edits or not self._edit(plan, edit):
                    continue
                for other in plan.locks:
                    build = self._build(plan, other)
                    if entry.path not in build.files:
                        continue
                    for package in {name, *along}:
                        for conf in other.confs:
                            if self._asks(other, build, package, conf, new):
                                move(other, conf, package, new)
        for lock in having:
            build = self._build(plan, lock)
            for conf in lock.confs:  # those a range leads to the new version
                if lock.confs[conf].get(name) == old and self._asks(lock, build, name, conf, new):
                    move(lock, conf, name, new)
            left = [c for c, p in lock.confs.items() if p.get(name) == old]
            if not left:
                continue
            if lower:
                raise InvalidChange(
                    f"{name} {old} is not set by the project alone in {lock.path}, and Gradle "
                    "takes the highest version that anything asks for"
                )
            buckets = list(dict.fromkeys(self._bucket(lock, c) for c in left))
            if "implementation" in buckets and "testImplementation" in buckets:
                buckets.remove("testImplementation")  # takes over what the main code uses
            entry_text = MANAGED if build.spring else ",".join(buckets)
            self._edit(
                plan,
                ManifestEdit("override", "maven", "", lock.path, name, None, new, entry=entry_text),
            )
            for conf in lock.confs:
                if build.spring or any(self._covers(lock, b, conf) for b in buckets):
                    move(lock, conf, name, new)
        if not changed:
            raise InvalidChange(f"No Gradle lockfile with {name} {old} was found")
        self._settle(plan, changed)
        return plan

    def _lower(self, name: str, old: str, new: str) -> None:
        for lock in self.locks:
            for conf, packages in lock.confs.items():
                if packages.get(name) != old:
                    continue
                self._load([(conf, packages)])
                for by, version in packages.items():
                    for need in self._needs(by, version, _compiles(conf)) or ():
                        if need.name == name and not _accepts(need.spec, new):
                            raise InvalidChange(
                                f"{by}@{version} asks for {need.spec}, and Gradle takes the "
                                f"highest version, so {name} cannot go back to {new}"
                            )

    def _asks(self, lock: _Lock, build: Build, name: str, conf: str, version: str) -> bool:
        """Whether the build files now lead to a version in a configuration."""
        reached = [
            e
            for e in build.entries
            if e.name == name
            and (e.spec == version or (_dynamic(e.spec) and self.newest(name, e.spec) == version))
        ]
        return self._decided(lock, build, name, conf, reached)

    def _decided(
        self, lock: _Lock, build: Build, name: str, conf: str, reached: list[Entry]
    ) -> bool:
        """Whether one of these versions counts in a configuration."""
        if not reached:
            return False
        for use in build.usages(name):
            if not self._reaches(lock, build, use, conf):
                continue
            if not use.versioned or any(e.path == use.path and not e.alias for e in reached):
                return True
        return False

    def _along(self, plan: _Plan, lock: _Lock, entry: Entry, new: str) -> set[str] | None:
        """Packages whose version is kept in the same place; None if one has no such version."""
        others = {
            e.name
            for e in self._build(plan, lock).entries
            if e.at == entry.at and e.name != entry.name
        }
        for other in others:
            try:
                self._registry.release("maven", other, new)
            except PackageNotFound:
                return None
        return others

    def remove(self, name: str) -> _Plan:
        plan = self._new_plan()
        having = [k for k in plan.locks if any(name in p for p in k.confs.values())]
        direct = [k for k in having if self._own_uses(plan, k, name)]
        changed: dict[tuple[str, str], dict[str, str | None]] = {}
        for lock in direct:
            uses = self._own_uses(plan, lock, name)
            self._edit(plan, ManifestEdit("remove", "maven", "", lock.path, name))
            build = self._build(plan, lock)
            left = [u for u in build.usages(name) if u.path != build.own]
            for conf, packages in lock.confs.items():
                if name not in packages or not any(
                    self._covers(lock, u.bucket, conf) for u in uses
                ):
                    continue
                self._load([(conf, packages)])
                by = [
                    f"{n}@{v}"
                    for n, v in packages.items()
                    if any(
                        d.name == name and not d.rule
                        for d in self._needs(n, v, _compiles(conf)) or ()
                    )
                ]
                if by or any(self._reaches(lock, build, u, conf) for u in left):
                    who = by[0] if by else "another project of the build"
                    text = f"Still installed, because {who} needs it"
                    conflict = Conflict(f"{name}@{packages[name]}", who, None, text)
                    if conflict not in plan.conflicts:
                        plan.conflicts.append(conflict)
                    continue
                changed.setdefault((lock.path, conf), {})[name] = packages.pop(name)
                self._touch(plan, lock, name)
        if not direct:
            for lock in having:
                self._edit(plan, ManifestEdit("exclude", "maven", "", lock.path, name))
                for conf, packages in lock.confs.items():
                    if name not in packages:
                        continue
                    self._load([(conf, packages)])
                    for by, version in packages.items():
                        needs = self._needs(by, version, _compiles(conf)) or ()
                        if any(d.name == name and not d.rule for d in needs):
                            text = f"{by}@{version} needs it and may stop working without it"
                            conflict = Conflict(name, f"{by}@{version}", None, text)
                            if conflict not in plan.conflicts:
                                plan.conflicts.append(conflict)
                    changed.setdefault((lock.path, conf), {})[name] = packages.pop(name)
                    self._touch(plan, lock, name)
        self._settle(plan, changed)
        return plan

    def _own_uses(self, plan: _Plan, lock: _Lock, name: str) -> list[Usage]:
        build = self._build(plan, lock)
        return [u for u in build.usages(name) if u.path == build.own]

    def replace(self, name: str, new_name: str, version: str) -> _Plan:
        plan = self._new_plan()
        changed: dict[tuple[str, str], dict[str, str | None]] = {}
        for lock in plan.locks:
            uses = self._own_uses(plan, lock, name)
            if not uses or not any(name in p for p in lock.confs.values()):
                continue
            confs = [
                c
                for c, p in lock.confs.items()
                if name in p and any(self._covers(lock, u.bucket, c) for u in uses)
            ]
            if any(new_name in lock.confs[c] for c in confs):
                raise InvalidChange(f"{new_name} is already used by the project")
            self._edit(
                plan,
                ManifestEdit(
                    "replace", "maven", "", lock.path, name, None, version, new_name=new_name
                ),
            )
            for conf in confs:
                packages = lock.confs[conf]
                self._load([(conf, packages)])
                by = [
                    f"{n}@{v}"
                    for n, v in packages.items()
                    if any(d.name == name for d in self._needs(n, v, _compiles(conf)) or ())
                ]
                was = changed.setdefault((lock.path, conf), {})
                was[new_name] = None
                packages[new_name] = version
                if by:
                    text = f"Still installed, because {by[0]} needs it"
                    conflict = Conflict(f"{name}@{packages[name]}", by[0], None, text)
                    if conflict not in plan.conflicts:
                        plan.conflicts.append(conflict)
                else:
                    was[name] = packages.pop(name)
        if not changed:
            raise InvalidChange(f"No build file names {name} in a way that can be edited")
        self._settle(plan, changed)
        return plan

    # -- Result ------------------------------------------------------------------------

    def merged(self) -> ScanGraph:
        """The packages in the form a scan would find them."""
        graphs = []
        for lock in self.locks:
            used: dict[tuple[str, str], list[str]] = {}
            for conf, packages in lock.confs.items():
                for name, version in packages.items():
                    used.setdefault((name, version), []).append(conf)
            lines = [f"{n}:{v}={','.join(sorted(c))}" for (n, v), c in sorted(used.items())]
            build_files = [self.texts[p] for p in gradle_build_files(lock.path) if p in self.texts]
            try:
                text = "\n".join([*lines, "empty="])
                graphs.append(parse_gradle_lock(text, lock.path, build_files))
            except LockfileError as exc:
                raise InvalidChange(exc.message) from exc
        return merge(graphs)


def _compiles(conf: str) -> bool:
    return conf.lower().endswith("compileclasspath")


def _variant(module: dict[str, Any], compiles: bool) -> list[_Need] | None:
    """What a library needs according to its Gradle metadata; None if it does not say."""
    wanted = ("java-api", "kotlin-api") if compiles else ("java-runtime", "kotlin-runtime")
    best: tuple[int, dict[str, Any]] | None = None
    for variant in module.get("variants") or ():
        at = variant.get("attributes") or {}
        category = at.get("org.gradle.category", "library")
        usage = at.get("org.gradle.usage")
        if usage not in wanted or category not in ("library", "platform"):
            continue
        if at.get("org.jetbrains.kotlin.platform.type", "jvm") != "jvm":
            continue
        if at.get("org.gradle.dependency.bundling", "external") != "external":
            continue
        score = (
            4 * (category == "library")
            + 2 * (at.get("org.gradle.jvm.environment", "standard-jvm") == "standard-jvm")
            + (usage == wanted[0])
        )
        if best is None or score > best[0]:
            best = (score, variant)
    if best is None:
        return None
    variant = best[1]
    if elsewhere := variant.get("available-at"):
        return [_Need(f"{elsewhere['group']}:{elsewhere['module']}", elsewhere.get("version"))]
    out = []
    for key, rule in (("dependencies", False), ("dependencyConstraints", True)):
        for entry in variant.get(key) or ():
            version = entry.get("version") or {}
            strictly = version.get("strictly")
            spec = strictly or version.get("requires") or version.get("prefers")
            name = f"{entry.get('group')}:{entry.get('module')}"
            out.append(_Need(name, str(spec) if spec else None, bool(strictly), rule))
    return out
