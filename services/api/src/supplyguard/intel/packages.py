"""Package intelligence: signs that a package may be malicious, from registry metadata.

Only a published malicious-package advisory makes a package "confirmed". Everything else
is a heuristic: each signal carries points and belongs to a category, and the level comes
from fixed rules, so one weak sign can never raise an alarm on its own.

Rules (sg-packages-v1):
* confirmed  - an advisory lists this exact version as malicious.
* strong     - 5 or more points, from at least two categories.
* potential  - 2 or more points.
* none       - metadata was read and stays below that.
* unknown    - metadata could not be read, or this ecosystem offers too little of it.

Package files are never downloaded, so code inside a package is not examined.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from supplyguard.intel.similarity import SUCCESSOR, lookalike

MODEL = "sg-packages-v1"
LEVELS = ("confirmed", "strong", "potential", "unknown", "none")
STRONG_POINTS, POTENTIAL_POINTS = 5, 2

ESTABLISHED_DOWNLOADS = 50_000  # a week
ESTABLISHED_AGE = timedelta(days=730)
ESTABLISHED_RELEASES = 5
NEW_PACKAGE = timedelta(days=30)
NEW_RELEASE = timedelta(days=30)
_INSTALL_HOOKS = ("preinstall", "install", "postinstall")
_MAX_SCRIPT = 400


@dataclass(frozen=True)
class Signal:
    id: str
    category: str  # name | script | history | metadata | dependencies | advisory
    points: int  # 0 = information only
    title: str
    detail: str
    source: str

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class PackageFacts:
    """What a registry says about one package version. None means "not known"."""

    ecosystem: str
    name: str
    version: str
    source: str  # the registry's host name
    scripts: dict[str, str] = field(default_factory=dict)
    publisher: str | None = None
    description: str | None = None
    repository: str | None = None
    deprecated: str | None = None
    outside_dependencies: list[str] = field(default_factory=list)  # "name from URL"
    source_only: bool = False  # Python: no wheel, so installing runs its setup code
    has_description_data: bool = False
    # From the package's history, read only for packages that need a closer look.
    created: datetime | None = None
    published: datetime | None = None
    releases: int | None = None
    earlier_publishers: set[str] | None = None
    previous_had_script: bool | None = None
    weekly_downloads: int | None = None


@dataclass
class Assessment:
    level: str
    confidence: str  # high | medium | low
    points: int
    signals: list[Signal]


# What a lifecycle script does that ordinary build steps do not. (id, points, title, regex)
_SCRIPT_RULES: tuple[tuple[str, int, str, re.Pattern[str]], ...] = tuple(
    (i, p, t, re.compile(r, re.I))
    for i, p, t, r in (
        (
            "script_remote_shell",
            3,
            "Runs downloaded content as a program",
            r"\b(curl|wget|iwr|invoke-webrequest)\b[^|;&]*\|\s*(ba|z|da)?sh\b"
            r"|\b(curl|wget)\b[^|;&]*\|\s*(node|python3?|perl)\b"
            r"|(ba|z)?sh\s+-c\s+[\"']?\$\((curl|wget)\b"
            r"|\b(iex|invoke-expression)\b",
        ),
        (
            "script_collector_host",
            3,
            "Contacts a service often used to collect stolen data",
            r"webhook\.site|requestbin|pipedream\.net|burpcollaborator|oastify\.com|interact\.sh"
            r"|\.oast\.|discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|\bngrok\b",
        ),
        (
            "script_reads_credentials",
            3,
            "Reads files or variables that hold credentials",
            r"\.npmrc|\.ssh/|id_rsa|\.aws/credentials|/etc/passwd|NPM_TOKEN|GITHUB_TOKEN|\.netrc",
        ),
        (
            "script_obfuscated",
            3,
            "Hides what it does",
            r"base64\s+(-d|--decode)|frombase64string|-enc(odedcommand)?\s+[a-z0-9+/=]{20}"
            r"|buffer\.from\([^)]*base64|\batob\(|\beval\(|(\\x[0-9a-f]{2}){6}|(\\u[0-9a-f]{4}){6}",
        ),
        (
            "script_downloads",
            1,
            "Downloads something with a shell command",
            r"\b(curl|wget|invoke-webrequest)\b\s",
        ),
    )
)


def script_signals(scripts: dict[str, str], source: str) -> list[Signal]:
    hooks = {h: scripts[h] for h in _INSTALL_HOOKS if scripts.get(h)}
    if not hooks:
        return []
    shown = "; ".join(f"{h}: {s[:_MAX_SCRIPT]}" for h, s in hooks.items())
    out = [Signal("install_script", "script", 0, "Runs a script when installed", shown, source)]
    text = "\n".join(hooks.values())
    found = [(i, p, t) for i, p, t, rx in _SCRIPT_RULES if rx.search(text)]
    if any(p > 1 for _, p, _ in found):
        found = [f for f in found if f[1] > 1]  # the plain download adds nothing then
    return out + [Signal(i, "script", p, t, shown, source) for i, p, t in found]


def needs_history(facts: PackageFacts) -> bool:
    """Whether the package's full history is worth reading (it can be megabytes)."""
    return (
        any(facts.scripts.get(h) for h in _INSTALL_HOOKS)
        or lookalike(facts.ecosystem, facts.name) is not None
        or bool(facts.outside_dependencies)
        or odd_version(facts.version)
    )


def odd_version(version: str) -> bool:
    """Attackers publish huge versions to win over a private package of the same name."""
    m = re.match(r"v?(\d+)\.(\d+)", version)
    return (
        bool(m) and int(m[1]) in range(99, 1900) and int(m[2]) in (0, 9, 99, 999, *range(90, 100))
    )


def established(facts: PackageFacts, now: datetime) -> bool | None:
    # Where downloads are known, they decide: age alone does not make a package established.
    if facts.weekly_downloads is not None:
        return facts.weekly_downloads >= ESTABLISHED_DOWNLOADS
    if facts.created is None:
        return None
    old = now - facts.created >= ESTABLISHED_AGE
    return old and (facts.releases or 0) >= ESTABLISHED_RELEASES


def assess(
    facts: PackageFacts | None,
    malicious: Iterable[tuple[str, str | None]] = (),
    *,
    ecosystem: str = "",
    name: str = "",
    missing: str | None = None,
    now: datetime | None = None,
) -> Assessment:
    """`malicious` holds (advisory id, summary) of advisories matching this version.
    `missing` explains why there are no facts; "version_gone" is itself a signal."""
    now = now or datetime.now(UTC)
    signals = [
        Signal(
            "malicious_advisory",
            "advisory",
            10,
            "Listed as a malicious package",
            f"{i}: {s or 'no summary'}",
            "osv.dev",
        )
        for i, s in malicious
    ]
    eco, name = (facts.ecosystem, facts.name) if facts else (ecosystem, name)
    sure = facts is not None

    if missing == "version_gone":
        signals.append(
            Signal(
                "version_removed",
                "history",
                2,
                "This version is no longer in the registry",
                "The package exists, but this version was removed. Registries remove malicious "
                "versions; authors also withdraw versions for ordinary reasons.",
                "registry",
            )
        )
        sure = True
    if facts:
        signals += _metadata_signals(facts, now)
    elif similar := lookalike(eco, name):
        signals.append(_name_signal(name, similar, 1, ""))

    points = sum(s.points for s in signals)
    categories = {s.category for s in signals if s.points}
    if any(s.id == "malicious_advisory" for s in signals):
        return Assessment("confirmed", "high", points, signals)
    if points >= STRONG_POINTS and len(categories) >= 2:
        return Assessment("strong", "medium", points, signals)
    if points >= POTENTIAL_POINTS:
        return Assessment("potential", "low", points, signals)
    if not sure:
        return Assessment("unknown", "low", points, signals)
    return Assessment("none", "medium", points, signals)


def _name_signal(name: str, similar: tuple[str, str], points: int, extra: str) -> Signal:
    return Signal(
        "similar_name",
        "name",
        points,
        f"Name resembles {similar[0]}",
        f"{name} {similar[1]} from the widely used package {similar[0]}.{extra}",
        "SupplyGuard list of well-known packages",
    )


def _metadata_signals(facts: PackageFacts, now: datetime) -> list[Signal]:
    known = established(facts, now)
    source = facts.source
    signals: list[Signal] = []
    if similar := lookalike(facts.ecosystem, facts.name):
        downloads = (
            f" It has {facts.weekly_downloads:,} downloads a week."
            if facts.weekly_downloads is not None
            else ""
        )
        # A widely used package with a similar name is simply another package.
        points = 0 if known else 1 if known is None or similar[1] == SUCCESSOR else 2
        signals.append(_name_signal(facts.name, similar, points, downloads))
    signals += script_signals(facts.scripts, source)

    new_script = facts.previous_had_script is False and any(
        facts.scripts.get(h) for h in _INSTALL_HOOKS
    )
    if new_script:
        signals.append(
            Signal(
                "script_added",
                "history",
                1,
                "Install script is new in this version",
                "The version before it did not run a script when installed.",
                source,
            )
        )
    recent = facts.published is not None and now - facts.published < NEW_RELEASE
    if (
        facts.publisher
        and facts.earlier_publishers
        and facts.publisher not in facts.earlier_publishers
        and facts.publisher != "GitHub Actions"  # publishing from a pipeline
    ):
        # Projects change hands all the time; it only counts for a fresh release.
        signals.append(
            Signal(
                "publisher_changed",
                "history",
                2 if recent and new_script else 1 if recent else 0,
                "First version from a new publisher",
                f"Published by {facts.publisher}; no earlier version was.",
                source,
            )
        )
    if facts.created is not None and now - facts.created < NEW_PACKAGE:
        signals.append(
            Signal(
                "new_package",
                "history",
                1,
                "The package is new",
                f"First published on {facts.created.date().isoformat()}.",
                source,
            )
        )
    if odd_version(facts.version) and not known:
        signals.append(
            Signal(
                "inflated_version",
                "metadata",
                2,
                "Unusually high version number",
                f"Version {facts.version} is typical of attempts to be installed instead of a "
                "private package with the same name.",
                source,
            )
        )
    if facts.outside_dependencies:
        signals.append(
            Signal(
                "outside_dependency",
                "dependencies",
                1,
                "Gets a dependency from outside the registry",
                "; ".join(facts.outside_dependencies[:5]),
                source,
            )
        )
    if (
        facts.has_description_data
        and not known
        and not (facts.description or "").strip()
        and not facts.repository
    ):
        signals.append(
            Signal(
                "bare_metadata",
                "metadata",
                1 if known is False else 0,
                "No description and no source repository",
                "Honest packages usually say what they are and where their code is.",
                source,
            )
        )
    if facts.version.endswith("-security"):
        signals.append(
            Signal(
                "security_placeholder",
                "metadata",
                0,
                "Placeholder published by npm",
                "npm replaced an earlier package of this name, usually a malicious one, with "
                "this empty version. It is safe itself, but the project does not need it.",
                source,
            )
        )
    if facts.deprecated:
        signals.append(Signal("deprecated", "metadata", 0, "Deprecated", facts.deprecated, source))
    if facts.source_only:
        signals.append(
            Signal(
                "source_only",
                "script",
                0,
                "Installing it runs its own setup code",
                "This version is published as source only, without a wheel.",
                source,
            )
        )
    return signals
