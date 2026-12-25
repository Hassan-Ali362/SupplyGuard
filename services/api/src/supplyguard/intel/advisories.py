"""Turn OSV records into advisory rows and match them to installed packages.

Everything here is deterministic. Severity comes from the advisory itself: the
database's own label (e.g. GitHub's reviewed severity), else a CVSS v3 base score
computed from the published vector, else "unknown". It is never guessed.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from packaging.utils import canonicalize_name

from supplyguard.intel import cvss, semver

SEVERITIES = ("critical", "high", "medium", "low", "unknown")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

_LABELS = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
}
_UBUNTU = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "negligible": "low",
}
_TEXT_LIMIT = 20_000


@dataclass
class AdvisoryFields:
    id: str
    aliases: list[str]
    summary: str | None
    details: str | None
    severity: str
    severity_source: str | None
    cvss_vector: str | None
    cvss_score: float | None
    cwe_ids: list[str]
    is_malicious: bool
    published: datetime | None
    modified: datetime | None
    withdrawn: datetime | None


def _ts(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _strings(value: Any, limit: int = 64) -> list[str]:
    if not isinstance(value, list):
        return []
    return [v[:128] for v in value if isinstance(v, str)][:limit]


def _text(value: Any) -> str | None:
    return value[:_TEXT_LIMIT] if isinstance(value, str) else None


def is_malicious_id(vuln_id: str, aliases: list[str]) -> bool:
    """OpenSSF malicious-packages entries are published under MAL- ids."""
    return any(i.startswith("MAL-") for i in (vuln_id, *aliases))


def normalise(record: dict[str, Any]) -> AdvisoryFields:
    vuln_id = str(record["id"])
    aliases = _strings(record.get("aliases"))
    db_specific = record.get("database_specific") or {}

    vector = None
    for entry in record.get("severity") or []:
        if isinstance(entry, dict) and entry.get("type") == "CVSS_V3":
            vector = str(entry.get("score", ""))[:256] or None
            break
    score = cvss.base_score(vector) if vector else None

    # Ubuntu rates each flaw for its own packages.
    ubuntu = next(
        (
            _UBUNTU.get(str(e.get("score")).lower())
            for e in record.get("severity") or []
            if isinstance(e, dict) and e.get("type") == "Ubuntu"
        ),
        None,
    )

    malicious = is_malicious_id(vuln_id, aliases)
    label = _LABELS.get(str(db_specific.get("severity", "")).upper())
    if malicious:
        severity, source = "critical", "malicious-package"
    elif ubuntu:
        severity, source = ubuntu, "ubuntu"
    elif label:
        severity, source = label, "advisory-database"
    elif score is not None:
        # A 0.0 base score rates "none"; keep it in the lowest band rather than hide it.
        severity, source = (cvss.rating(score) if score > 0 else "low"), "cvss-v3"
    else:
        severity, source = "unknown", None

    return AdvisoryFields(
        id=vuln_id,
        aliases=aliases,
        summary=_text(record.get("summary")),
        details=_text(record.get("details")),
        severity=severity,
        severity_source=source,
        cvss_vector=vector,
        cvss_score=score,
        cwe_ids=_strings(db_specific.get("cwe_ids")),
        is_malicious=malicious,
        published=_ts(record.get("published")),
        modified=_ts(record.get("modified")),
        withdrawn=_ts(record.get("withdrawn")),
    )


@dataclass
class PackageMatch:
    confirmed: bool | None  # our own range check: True, False, or None if not evaluable
    fixed: list[str]
    ranges: list[str]


# Databases whose records OSV.dev also publishes as a GitHub advisory for the same flaw.
_COPIES = ("PYSEC-", "GO-", "RUSTSEC-", "EEF-")


def _same_package(entry: dict[str, Any], ecosystem: str, name: str) -> bool:
    pkg = entry.get("package") or {}
    listed = str(pkg.get("name"))
    if ecosystem == "PyPI":
        listed = canonicalize_name(listed)
    elif ecosystem in ("NuGet", "Packagist", "SwiftURL"):  # these ignore case
        listed, name = listed.lower(), name.lower()
    return pkg.get("ecosystem") == ecosystem and listed == name


def notice_kind(record: dict[str, Any], ecosystem: str, name: str) -> str | None:
    """RustSec also publishes notices that are not vulnerabilities, such as "this crate is
    unmaintained". "unsound" is not one of them: it describes a memory-safety flaw."""
    for entry in record.get("affected") or []:
        if entry and _same_package(entry, ecosystem, name):
            kind = (entry.get("database_specific") or {}).get("informational")
            if kind in ("unmaintained", "notice"):
                return kind
            # Debian: the flaw has no security effect in the packages it ships.
            if (entry.get("ecosystem_specific") or {}).get("urgency") == "unimportant":
                return "unimportant"
    return None


def merge_duplicates(records: dict[str, list[str]]) -> dict[str, list[str]]:
    """Given {advisory id: aliases} for one package, return {id to report: merged ids}.

    OSV.dev publishes many Python, Go, Rust and Elixir advisories twice: as a GHSA record and
    as a PYSEC, GO, RUSTSEC or EEF one that usually has no severity. The latter is folded into the
    record it is an alias of."""
    kept = {i: [] for i in records if not i.startswith(_COPIES)}
    for vuln_id, aliases in records.items():
        if vuln_id in kept:
            continue
        ids = {vuln_id, *aliases}
        twin = next((k for k in sorted(kept) if ids & {k, *records[k]}), None)
        if twin is None or twin.startswith(_COPIES):
            kept[vuln_id] = []
        else:
            kept[twin].append(vuln_id)
    return kept


def match(record: dict[str, Any], ecosystem: str, name: str, version: str) -> PackageMatch:
    """Re-check the advisory's affected ranges for this exact package locally.

    OSV.dev already matched the version; this recovers the fixed versions from the
    affected entry for this package only (advisories often cover several packages).
    """
    scheme = semver.scheme_for(ecosystem)
    confirmed: bool | None = False
    fixed: set[str] = set()
    ranges: list[str] = []
    for entry in record.get("affected") or []:
        if not entry or not _same_package(entry, ecosystem, name):
            continue
        result = semver.evaluate(entry, version, scheme)
        if result.affected:
            confirmed = True
            fixed.update(result.fixed)
            ranges.extend(result.ranges)
        elif result.affected is None and confirmed is False:
            confirmed = None
    ordered = sorted(fixed, key=lambda v: scheme.parse(v) or scheme.zero)
    return PackageMatch(confirmed, ordered, ranges)


# Where each tool declares dependencies, and how it is told to update its lockfile.
_FILES = {
    "poetry": ("pyproject.toml", "run `poetry lock`"),
    "uv": ("pyproject.toml", "run `uv lock`"),
    "pdm": ("pyproject.toml", "run `pdm lock`"),
    "pipenv": ("the Pipfile", "run `pipenv lock`"),
    "pip": ("the requirements file", "reinstall"),
    "go": ("go.mod", "run `go mod tidy`"),
    "cargo": ("Cargo.toml", "run `cargo update`"),
    "maven": ("pom.xml", "rebuild"),
    "gradle": ("the Gradle build file", "run `gradle dependencies --write-locks`"),
    "nuget": ("the project file", "run `dotnet restore --force-evaluate`"),
    "composer": ("composer.json", "run `composer update {name} --with-dependencies`"),
    "bundler": ("the Gemfile", "run `bundle update {name}`"),
    "pub": ("pubspec.yaml", "run `dart pub upgrade {name}`"),
    "mix": ("mix.exs", "run `mix deps.update {name}`"),
    "swiftpm": ("Package.swift", "run `swift package update`"),
}


def _override(tool: str, name: str, fixed: str) -> str | None:
    """How to force a transitive package to a fixed version."""
    return {
        "npm": f'pin it with "overrides": {{ "{name}": "{fixed}" }} in package.json',
        "pnpm": f'pin it with "pnpm": {{ "overrides": {{ "{name}": "{fixed}" }} }} in package.json',
        "yarn": f'pin it with "resolutions": {{ "{name}": "{fixed}" }} in package.json',
        "poetry": f'add {name} = ">={fixed}" to [tool.poetry.dependencies]',
        "uv": f'add "{name}>={fixed}" to constraint-dependencies in [tool.uv]',
        "pdm": f'set {name} = ">={fixed}" in [tool.pdm.resolution.overrides]',
        "pipenv": f'add {name} = ">={fixed}" to the Pipfile',
        "pip": f"pin {name}=={fixed} in the requirements file",
        "go": f"run `go get {name}@{fixed}` and `go mod tidy`",
        "cargo": f"run `cargo update -p {name} --precise {fixed}`, if the version ranges allow it",
        "bun": f'pin it with "overrides": {{ "{name}": "{fixed}" }} in package.json',
        "maven": f"set {name} to {fixed} under <dependencyManagement> in pom.xml",
        "gradle": f'add a dependency constraint for "{name}:{fixed}" to the build file',
        "nuget": f"add {name} {fixed} to the project file as a direct reference",
        "composer": f"run `composer update {name}`, if the version ranges allow {fixed}",
        "bundler": f"run `bundle update {name} --conservative`, if the ranges allow {fixed}",
        "pub": f"set {name}: {fixed} under dependency_overrides in pubspec.yaml",
        "mix": f"run `mix deps.update {name}`, if the version ranges allow {fixed}",
    }.get(tool)


def remediation(
    *,
    name: str,
    version: str,
    fixed: list[str],
    is_direct: bool,
    malicious: bool,
    dev_only: bool,
    tool: str,
) -> dict[str, Any]:
    """Deterministic guidance. Never claims exploitability; never applied automatically."""
    if tool == "go":  # advisories write 1.2.3 where Go itself needs v1.2.3
        fixed = [f if f.startswith("v") else f"v{f}" for f in fixed]
    notes = [
        "Presence of this package in the dependency tree does not show that the vulnerable "
        "code is reachable or exploitable in this project."
    ]
    if dev_only:
        notes.append(
            "Only development dependencies bring this package in, so it is usually not "
            "shipped to production. It can still run on developer and CI machines."
        )
    if malicious:
        return {
            "action": "remove",
            "summary": f"Remove {name}@{version}: it is listed as a malicious package.",
            "steps": [
                f"Remove {name} (or the dependency that brings it in) from the project"
                + (
                    f", or move to {fixed[0]} or later, which this advisory does not list."
                    if fixed
                    else "."
                ),
                "Treat machines and CI runners that installed it as potentially "
                "compromised: rotate credentials they could access.",
            ],
            "notes": notes,
        }

    if not fixed:
        return {
            "action": "no_fix",
            "summary": f"No fixed version of {name} is published for this advisory.",
            "steps": [
                "Check whether the affected functionality is used, and consider replacing "
                "the package or removing the dependency that brings it in.",
            ],
            "notes": notes,
        }
    target = fixed[0]
    if is_direct:
        return {
            "action": "upgrade",
            "target_version": target,
            "summary": f"Upgrade {name} from {version} to {target} or later.",
            "steps": [
                f"Update {name} to {target} or later in {_FILES[tool][0]}, "
                f"then {_FILES[tool][1].replace('{name}', name)}."
                if tool in _FILES
                else f"Update {name} to {target} or later in package.json and the lockfile."
            ],
            "notes": notes,
        }
    steps = [
        f"Update the dependency that brings in {name} to a release that allows {target}, "
        "then refresh the lockfile.",
    ]
    if override := _override(tool, name, target):
        steps.append(f"Or {override}, then test the project.")
    return {
        "action": "upgrade_transitive",
        "target_version": target,
        "summary": f"{name} {version} is a transitive dependency; {target} fixes it.",
        "steps": steps,
        "notes": notes,
    }
