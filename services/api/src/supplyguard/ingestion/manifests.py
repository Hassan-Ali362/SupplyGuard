"""Detect dependency manifests, lockfiles, container files and languages in a source tree.

Detection only: finding a manifest says nothing about whether SupplyGuard can analyse
that ecosystem yet. See supplyguard.ecosystems for what is actually supported.
"""

import fnmatch
import os
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Directories holding installed or generated third-party code, not the project's own
# manifests. Skipped entirely.
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "bower_components",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".next",
    ".nuxt",
    ".gradle",
    ".idea",
    ".vscode",
    ".terraform",
}

MAX_MANIFESTS = 5000

# (pattern, ecosystem, kind, tool). Patterns match the file name, case-sensitively,
# matching how the package managers themselves look for these files.
RULES: list[tuple[str, str, str, str]] = [
    ("package.json", "npm", "manifest", "npm"),
    ("package-lock.json", "npm", "lockfile", "npm"),
    ("npm-shrinkwrap.json", "npm", "lockfile", "npm"),
    ("pnpm-lock.yaml", "npm", "lockfile", "pnpm"),
    ("yarn.lock", "npm", "lockfile", "yarn"),
    ("bun.lock", "npm", "lockfile", "bun"),
    ("requirements*.txt", "pypi", "manifest", "pip"),
    ("Pipfile", "pypi", "manifest", "pipenv"),
    ("Pipfile.lock", "pypi", "lockfile", "pipenv"),
    ("pyproject.toml", "pypi", "manifest", "pyproject"),
    ("poetry.lock", "pypi", "lockfile", "poetry"),
    ("uv.lock", "pypi", "lockfile", "uv"),
    ("pdm.lock", "pypi", "lockfile", "pdm"),
    ("setup.py", "pypi", "manifest", "setuptools"),
    ("setup.cfg", "pypi", "manifest", "setuptools"),
    ("pom.xml", "maven", "manifest", "maven"),
    ("build.gradle", "maven", "manifest", "gradle"),
    ("build.gradle.kts", "maven", "manifest", "gradle"),
    ("gradle.lockfile", "maven", "lockfile", "gradle"),
    ("*.csproj", "nuget", "manifest", "nuget"),
    ("*.fsproj", "nuget", "manifest", "nuget"),
    ("*.vbproj", "nuget", "manifest", "nuget"),
    ("packages.config", "nuget", "manifest", "nuget"),
    ("Directory.Packages.props", "nuget", "manifest", "nuget"),
    ("packages.lock.json", "nuget", "lockfile", "nuget"),
    ("go.mod", "go", "manifest", "go"),
    ("go.sum", "go", "lockfile", "go"),
    ("Cargo.toml", "cargo", "manifest", "cargo"),
    ("Cargo.lock", "cargo", "lockfile", "cargo"),
    ("composer.json", "packagist", "manifest", "composer"),
    ("composer.lock", "packagist", "lockfile", "composer"),
    ("Gemfile", "rubygems", "manifest", "bundler"),
    ("*.gemspec", "rubygems", "manifest", "bundler"),
    ("Gemfile.lock", "rubygems", "lockfile", "bundler"),
    ("pubspec.yaml", "pub", "manifest", "pub"),
    ("pubspec.lock", "pub", "lockfile", "pub"),
    ("mix.exs", "hex", "manifest", "mix"),
    ("mix.lock", "hex", "lockfile", "mix"),
    ("Package.swift", "swift", "manifest", "swiftpm"),
    ("Package.resolved", "swift", "lockfile", "swiftpm"),
    ("Dockerfile", "container", "container", "docker"),
    ("Dockerfile.*", "container", "container", "docker"),
    ("*.Dockerfile", "container", "container", "docker"),
    ("Containerfile", "container", "container", "docker"),
    ("docker-compose.yml", "container", "container", "compose"),
    ("docker-compose.yaml", "container", "container", "compose"),
    ("compose.yml", "container", "container", "compose"),
    ("compose.yaml", "container", "container", "compose"),
]

LANGUAGES: dict[str, str] = {
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".mts": "TypeScript",
    ".cts": "TypeScript",
    ".py": "Python",
    ".java": "Java",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".scala": "Scala",
    ".groovy": "Groovy",
    ".cs": "C#",
    ".fs": "F#",
    ".vb": "Visual Basic",
    ".go": "Go",
    ".rs": "Rust",
    ".php": "PHP",
    ".rb": "Ruby",
    ".c": "C",
    ".h": "C",
    ".cc": "C++",
    ".cpp": "C++",
    ".hpp": "C++",
    ".swift": "Swift",
    ".m": "Objective-C",
    ".dart": "Dart",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".erl": "Erlang",
    ".hs": "Haskell",
    ".lua": "Lua",
    ".sh": "Shell",
    ".bash": "Shell",
    ".ps1": "PowerShell",
    ".sql": "SQL",
    ".vue": "Vue",
    ".svelte": "Svelte",
    ".tf": "HCL",
    ".html": "HTML",
    ".css": "CSS",
    ".scss": "CSS",
}


@dataclass(frozen=True)
class DetectedManifest:
    path: str  # POSIX, relative to the source root
    ecosystem: str
    kind: str
    tool: str
    size_bytes: int


def classify(filename: str) -> tuple[str, str, str] | None:
    for pattern, ecosystem, kind, tool in RULES:
        if fnmatch.fnmatchcase(filename, pattern):
            return ecosystem, kind, tool
    return None


@dataclass
class DetectionResult:
    manifests: list[DetectedManifest]
    truncated: bool
    summary: dict[str, Any]


def detect(root: Path) -> DetectionResult:
    manifests: list[DetectedManifest] = []
    truncated = False
    lang_bytes: dict[str, int] = defaultdict(int)
    lang_files: dict[str, int] = defaultdict(int)
    skipped_dirs: set[str] = set()

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root)
        for d in list(dirnames):
            if d in SKIP_DIRS:
                skipped_dirs.add(d)
                dirnames.remove(d)
        dirnames.sort()
        for name in sorted(filenames):
            full = Path(dirpath) / name
            try:
                size = full.lstat().st_size
            except OSError:
                continue
            if (lang := LANGUAGES.get(full.suffix.lower())) is not None:
                lang_bytes[lang] += size
                lang_files[lang] += 1
            hit = classify(name)
            if hit is None and rel_dir.name == "requirements" and name.endswith(".txt"):
                hit = ("pypi", "manifest", "pip")  # requirements/base.txt and similar
            if hit is None:
                continue
            if len(manifests) >= MAX_MANIFESTS:
                truncated = True
                continue
            manifests.append(DetectedManifest((rel_dir / name).as_posix(), *hit, size_bytes=size))

    return DetectionResult(
        manifests=manifests,
        truncated=truncated,
        summary=_summarise(manifests, lang_bytes, lang_files, skipped_dirs, truncated),
    )


def _summarise(
    manifests: list[DetectedManifest],
    lang_bytes: dict[str, int],
    lang_files: dict[str, int],
    skipped_dirs: set[str],
    truncated: bool,
) -> dict[str, Any]:
    total = sum(lang_bytes.values()) or 1
    languages = [
        {"name": n, "bytes": b, "files": lang_files[n], "share": round(b / total, 4)}
        for n, b in sorted(lang_bytes.items(), key=lambda kv: -kv[1])
    ]

    ecosystems: dict[str, dict[str, Any]] = {}
    for m in manifests:
        e = ecosystems.setdefault(
            m.ecosystem,
            {
                "ecosystem": m.ecosystem,
                "manifests": 0,
                "lockfiles": 0,
                "containers": 0,
                "tools": set(),
            },
        )
        e[
            {"manifest": "manifests", "lockfile": "lockfiles", "container": "containers"}[m.kind]
        ] += 1
        e["tools"].add(m.tool)

    # Lockfiles pin the full transitive tree. Without one, dependency analysis can only
    # approximate it; record that so later stages and the UI can say so.
    dirs_with_lock = {
        (m.ecosystem, str(Path(m.path).parent)) for m in manifests if m.kind == "lockfile"
    }
    unlocked = sorted(
        m.path
        for m in manifests
        if m.kind == "manifest"
        and (m.ecosystem, str(Path(m.path).parent)) not in dirs_with_lock
        and not (m.ecosystem == "npm" and _has_ancestor_lock(m.path, dirs_with_lock))
    )

    return {
        "languages": languages,
        "ecosystems": [{**v, "tools": sorted(v["tools"])} for _, v in sorted(ecosystems.items())],
        "manifests_without_lockfile": unlocked[:200],
        "skipped_directories": sorted(skipped_dirs),
        "manifests_truncated": truncated,
    }


def _has_ancestor_lock(path: str, dirs_with_lock: set[tuple[str, str]]) -> bool:
    """npm/pnpm/yarn workspaces keep a single lockfile at the workspace root."""
    return any(("npm", str(parent)) in dirs_with_lock for parent in Path(path).parents)
