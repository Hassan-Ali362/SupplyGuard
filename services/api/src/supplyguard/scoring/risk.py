"""Deterministic, explainable dependency risk score (0 = no known risk, 100 = severe).

The score is computed only from recorded evidence, by fixed rules that are returned
with the result. No model or LLM is involved. Version the model (`MODEL`) whenever a
weight or rule changes, so scores from different versions are never compared silently.

Rules (sg-risk-v2):

1. Each finding is worth points by severity: critical 10, high 6, medium 3, low 1,
   unknown 2 (unknown is not treated as safe). A malicious package is worth 40.
2. Exposure: a package reached only through development dependencies counts 30%.
3. Advisories on one package that share an id or alias (e.g. two GHSA records for the
   same CVE) are one vulnerability and count once, at the worst of their severities.
   Distinct vulnerabilities on one package version add with diminishing returns: the
   worst counts in full, each further one at 25%. Fixing that package removes them all.
4. Points across packages are summed (raw) and mapped onto 0-100 by
   `100 * (1 - exp(-raw / 50))`, rounded. Each extra problem adds less as the total
   grows; from about 265 raw points the rounded score is 100.
5. Floors: a malicious package in production raises the score to at least 85; any
   critical finding in production to at least 40.
6. Coverage: if no supported lockfile was analysed the score is null ("not enough
   data"), never 0. If analysis was incomplete, the score is a lower bound.
"""

import math
from dataclasses import dataclass
from typing import Any

MODEL = "sg-risk-v2"
SEVERITY_POINTS = {"critical": 10.0, "high": 6.0, "medium": 3.0, "low": 1.0, "unknown": 2.0}
MALICIOUS_POINTS = 40.0
DEV_ONLY_FACTOR = 0.3
EXTRA_ADVISORY_FACTOR = 0.25
SCALE = 50.0
MALICIOUS_FLOOR = 85
CRITICAL_FLOOR = 40
BANDS = ((75, "critical"), (50, "high"), (25, "moderate"), (1, "low"), (0, "none"))

# What the score does not yet cover; shown with every score.
NOT_COVERED = [
    "Secrets in the repository",
    "Source code weaknesses (SAST)",
    "License compliance",
    "Container images",
    "Languages without a supported lockfile, such as C and C++",
]


@dataclass(frozen=True)
class FindingFact:
    package: str  # "name@version"
    advisory_id: str
    severity: str
    malicious: bool
    dev_only: bool
    is_direct: bool
    aliases: tuple[str, ...] = ()


def rating(score: int | None) -> str:
    if score is None:
        return "unknown"
    return next(label for threshold, label in BANDS if score >= threshold)


def _finding_points(f: FindingFact) -> float:
    return MALICIOUS_POINTS if f.malicious else SEVERITY_POINTS.get(f.severity, 2.0)


def _distinct_vulnerabilities(items: list[FindingFact]) -> list[list[FindingFact]]:
    """Group findings whose advisory ids/aliases overlap (connected components)."""
    groups: list[tuple[set[str], list[FindingFact]]] = []
    for f in sorted(items, key=lambda x: x.advisory_id):
        keys = {f.advisory_id, *f.aliases}
        merged_keys, merged_items = set(keys), [f]
        rest = []
        for g_keys, g_items in groups:
            if g_keys & merged_keys:
                merged_keys |= g_keys
                merged_items += g_items
            else:
                rest.append((g_keys, g_items))
        groups = [*rest, (merged_keys, merged_items)]
    return [g_items for _, g_items in groups]


def compute(
    findings: list[FindingFact],
    *,
    analysed_packages: int,
    dependencies_complete: bool,
    vulnerabilities_status: str | None,
) -> dict[str, Any]:
    by_package: dict[str, list[FindingFact]] = {}
    for f in findings:
        by_package.setdefault(f.package, []).append(f)

    contributions = []
    for package, items in by_package.items():
        vulns = _distinct_vulnerabilities(items)
        points = sorted((max(_finding_points(f) for f in v) for v in vulns), reverse=True)
        base = points[0] + EXTRA_ADVISORY_FACTOR * sum(points[1:])
        dev_only = all(f.dev_only for f in items)
        exposure = DEV_ONLY_FACTOR if dev_only else 1.0
        worst = min(items, key=lambda f: (not f.malicious, list(SEVERITY_POINTS).index(f.severity)))
        contributions.append(
            {
                "package": package,
                "points": round(base * exposure, 2),
                "base_points": round(base, 2),
                "exposure": "development only" if dev_only else "production",
                "advisories": len(items),
                "distinct_vulnerabilities": len(vulns),
                "worst": "malicious" if worst.malicious else worst.severity,
                "is_direct": any(f.is_direct for f in items),
            }
        )
    contributions.sort(key=lambda c: (-c["points"], c["package"]))
    raw = sum(c["points"] for c in contributions)

    unavailable = vulnerabilities_status in (None, "unavailable")
    if analysed_packages == 0 and not findings:
        score: int | None = None
        coverage = "not_enough_data"
    elif unavailable:
        score, coverage = None, "unavailable"
    else:
        score = round(100 * (1 - math.exp(-raw / SCALE)))
        complete = dependencies_complete and vulnerabilities_status == "complete"
        coverage = "complete" if complete else "lower_bound"

    floors = []
    if score is not None:
        prod = [f for f in findings if not f.dev_only]
        if any(f.malicious for f in prod) and score < MALICIOUS_FLOOR:
            floors.append({"rule": "malicious package in production", "minimum": MALICIOUS_FLOOR})
            score = MALICIOUS_FLOOR
        if any(f.severity == "critical" for f in prod) and score < CRITICAL_FLOOR:
            floors.append({"rule": "critical finding in production", "minimum": CRITICAL_FLOOR})
            score = CRITICAL_FLOOR

    return {
        "model": MODEL,
        "score": score,
        "rating": rating(score),
        "coverage": coverage,
        "raw_points": round(raw, 2),
        "floors_applied": floors,
        "contributions": contributions[:25],
        "contributing_packages": len(contributions),
        "analysed_packages": analysed_packages,
        "not_covered": NOT_COVERED,
        "parameters": {
            "severity_points": SEVERITY_POINTS,
            "malicious_points": MALICIOUS_POINTS,
            "dev_only_factor": DEV_ONLY_FACTOR,
            "extra_advisory_factor": EXTRA_ADVISORY_FACTOR,
            "scale": SCALE,
            "malicious_floor": MALICIOUS_FLOOR,
            "critical_floor": CRITICAL_FLOOR,
        },
    }
