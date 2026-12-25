"""Evaluates security policies against a scan. Fixed rules over recorded results; no AI.

A check that did not run, or not fully, never counts as passed: without a violation the
result is then "review", with the reason."""

import fnmatch
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from supplyguard.licensing import decide
from supplyguard.models import (
    CodeFinding,
    ContainerFinding,
    Dependency,
    Finding,
    LicensePolicy,
    PackageAssessment,
    Policy,
    PolicyResult,
    SbomComponent,
    Scan,
    SecretFinding,
    SourceType,
)

_EVIDENCE = 50
Severity = Literal["critical", "high", "medium", "low", "unknown"]
Pattern = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=214, pattern=r"^\S+$")
]


class _Config(BaseModel):
    model_config = ConfigDict(extra="forbid")


class VulnerabilityConfig(_Config):
    severities: list[Severity] = Field(min_length=1, max_length=5)
    include_dev: bool = True
    only_fixable: bool = False


class MaliciousConfig(_Config):
    levels: list[Literal["confirmed", "strong", "potential"]] = Field(min_length=1, max_length=3)


class LicenseConfig(_Config):
    """Uses the organization's licence policy: "deny" violates, "review" needs review."""


class PackagesConfig(_Config):
    mode: Literal["only", "never"]  # only these are approved | these are refused
    packages: list[Pattern] = Field(min_length=1, max_length=500)
    direct_only: bool = False


class PinnedConfig(_Config):
    pass


class SecretsConfig(_Config):
    include_generic: bool = True  # also matches of generic patterns, which are often wrong


class CodeConfig(_Config):
    severities: list[Literal["high", "medium", "low"]] = Field(min_length=1, max_length=3)


class ContainerConfig(_Config):
    severities: list[Literal["high", "medium", "low"]] = Field(min_length=1, max_length=3)


class RiskConfig(_Config):
    max_score: int = Field(ge=0, le=99)


@dataclass
class Outcome:
    violations: list[str] = field(default_factory=list)
    message: str = ""
    remediation: str = ""
    # Why the rule could not be judged fully; empty if it could.
    gaps: list[str] = field(default_factory=list)
    # Things that need a look but do not violate the rule.
    to_review: list[str] = field(default_factory=list)


def _n(count: int, one: str, many: str | None = None) -> str:
    return f"{count} {one if count == 1 else many or one + 's'}"


def _label(dep: Dependency) -> str:
    return f"{dep.name}@{dep.version}"


def _part(scan: Scan, name: str) -> dict[str, Any]:
    return (scan.summary or {}).get(name) or {}


def _gap(scan: Scan, part: str, what: str) -> list[str]:
    status = _part(scan, part).get("status")
    if status == "complete":
        return []
    return [f"{what} {'was only partly completed' if status == 'incomplete' else 'did not run'}"]


def _coverage(scan: Scan) -> list[str]:
    """Packages that no check on dependencies can see."""
    deps = _part(scan, "dependencies")
    gaps = []
    if not deps.get("complete", False):
        gaps.append("not every lockfile could be read")
    if n := len(deps.get("manifests_not_analysed") or []):
        gaps.append(f"{n} manifest file(s) have no analysable lockfile")
    if deps.get("unpinned"):
        gaps.append("some requirements have no exact version")
    if deps.get("not_checked"):
        gaps.append(f"{sum(deps['not_checked'].values())} packages are of a type without support")
    return gaps


def _vulnerabilities(db: Session, scan: Scan, cfg: VulnerabilityConfig) -> Outcome:
    query = (
        select(Finding, Dependency)
        .join(Dependency, Dependency.id == Finding.dependency_id)
        .where(Finding.scan_id == scan.id, Finding.severity.in_(cfg.severities))
        .order_by(Dependency.name, Dependency.version, Finding.advisory_id)
    )
    if not cfg.include_dev:
        query = query.where(Dependency.dev_only.is_(False))
    if cfg.only_fixable:
        query = query.where(func.cardinality(Finding.fixed_versions) > 0)
    found = [
        f"{_label(d)}: {f.advisory_id} ({f.severity})"
        + (f", fixed in {f.fixed_versions[0]}" if f.fixed_versions else ", no fix published")
        for f, d in db.execute(query)
    ]
    return Outcome(
        found,
        _n(len(found), f"{' or '.join(cfg.severities)} finding"),
        "Upgrade or replace the listed packages; a what-if simulation shows the effect first.",
        _gap(scan, "vulnerabilities", "The vulnerability check") + _coverage(scan),
    )


def _malicious(db: Session, scan: Scan, cfg: MaliciousConfig) -> Outcome:
    # Advisories on their own are enough for "confirmed", even if the registry check failed.
    confirmed = {
        _label(d): "listed as malicious"
        for d in db.scalars(
            select(Dependency)
            .join(Finding, Finding.dependency_id == Dependency.id)
            .where(Finding.scan_id == scan.id, Finding.kind == "malicious")
        )
    }
    found = dict(confirmed) if "confirmed" in cfg.levels else {}
    for a, d in db.execute(
        select(PackageAssessment, Dependency)
        .join(Dependency, Dependency.id == PackageAssessment.dependency_id)
        .where(PackageAssessment.scan_id == scan.id, PackageAssessment.level.in_(cfg.levels))
    ):
        titles = "; ".join(s["title"] for s in a.signals if s["points"])
        found.setdefault(_label(d), f"{a.level}: {titles}")
    gaps = _gap(scan, "vulnerabilities", "The check for malicious-package advisories")
    if set(cfg.levels) != {"confirmed"}:
        gaps += _gap(scan, "packages", "The package trust check")
    return Outcome(
        [f"{name}: {why}" for name, why in sorted(found.items())],
        _n(len(found), "package") + f" at trust level {' or '.join(cfg.levels)}",
        "Remove confirmed packages and treat machines that installed them as compromised. "
        "Anything below confirmed is a hint: look into it before acting.",
        gaps + _coverage(scan),
    )


def _licenses(db: Session, scan: Scan, _cfg: LicenseConfig) -> Outcome:
    policy = db.get(LicensePolicy, scan.organization_id)
    if policy is None:
        return Outcome(gaps=["no licence policy is set for this workspace"])
    decided: dict[tuple[str, ...], str] = {}
    lists: dict[str, set[str]] = {"deny": set(), "review": set()}
    for name, version, licenses in db.execute(
        select(SbomComponent.name, SbomComponent.version, SbomComponent.licenses).where(
            SbomComponent.scan_id == scan.id
        )
    ):
        key = tuple(licenses)
        if key not in decided:
            decided[key] = decide(licenses, policy.rules, policy.exceptions)
        if decided[key] in lists:
            shown = ", ".join(licenses) or "no licence found"
            lists[decided[key]].add(f"{name}@{version or '?'}: {shown}")
    return Outcome(
        sorted(lists["deny"]),
        _n(len(lists["deny"]), "component") + " with a licence your licence policy does not allow",
        "Replace the component, or add an exception to the licence policy after review.",
        _gap(scan, "sbom", "The SBOM"),
        sorted(lists["review"]),
    )


def _packages(db: Session, scan: Scan, cfg: PackagesConfig) -> Outcome:
    query = select(Dependency).where(
        Dependency.scan_id == scan.id, Dependency.is_local.is_(False), Dependency.is_root.is_(False)
    )
    if cfg.direct_only:
        query = query.where(Dependency.is_direct.is_(True))

    def listed(dep: Dependency) -> bool:
        names = (dep.name.lower(), f"{dep.ecosystem}:{dep.name}".lower())
        return any(fnmatch.fnmatchcase(n, p.lower()) for n in names for p in cfg.packages)

    wanted = cfg.mode == "never"
    found = sorted({_label(d) for d in db.scalars(query) if listed(d) is wanted})
    return Outcome(
        found,
        _n(len(found), "package")
        + (" on the refused list" if wanted else " not on the approved list"),
        "Remove the package, or change the list after review.",
        _coverage(scan),
    )


def _pinned(_db: Session, scan: Scan, _cfg: PinnedConfig) -> Outcome:
    deps = _part(scan, "dependencies")
    found = [
        f"{path}: no lockfile or exact versions"
        for path in deps.get("manifests_not_analysed") or []
    ]
    found += [
        f"{r['path']}: {r['unpinned']} entries without an exact version"
        for r in deps.get("lockfiles") or []
        if r.get("unpinned")
    ]
    return Outcome(
        found,
        _n(len(found), "place") + " where versions are not fixed",
        "Commit a lockfile, or pin exact versions in requirements files.",
        [] if deps.get("complete") else ["not every lockfile could be read"],
    )


def _secrets(db: Session, scan: Scan, cfg: SecretsConfig) -> Outcome:
    query = select(SecretFinding).where(SecretFinding.scan_id == scan.id)
    if not cfg.include_generic:
        query = query.where(SecretFinding.confidence == "specific")
    found = [
        f"{s.path}:{s.start_line} ({s.rule_id})"
        for s in db.scalars(query.order_by(SecretFinding.path, SecretFinding.start_line))
    ]
    return Outcome(
        found,
        _n(len(found), "possible secret"),
        "Revoke real secrets at the provider first, then remove them from the code and history.",
        _gap(scan, "secrets", "The secret scan"),
    )


def _code(db: Session, scan: Scan, cfg: CodeConfig) -> Outcome:
    found = [
        f"{c.path}:{c.start_line} {c.title} ({c.severity})"
        for c in db.scalars(
            select(CodeFinding)
            .where(CodeFinding.scan_id == scan.id, CodeFinding.severity.in_(cfg.severities))
            .order_by(CodeFinding.path, CodeFinding.start_line)
        )
    ]
    return Outcome(
        found,
        _n(len(found), "possible weakness", "possible weaknesses")
        + f" of {' or '.join(cfg.severities)} severity",
        "Follow the fix given with each finding.",
        _gap(scan, "code", "The code check"),
    )


def _containers(db: Session, scan: Scan, cfg: ContainerConfig) -> Outcome:
    found = [
        f"{c.path}{f':{c.line}' if c.line else ''} {c.title} ({c.severity})"
        for c in db.scalars(
            select(ContainerFinding)
            .where(
                ContainerFinding.scan_id == scan.id, ContainerFinding.severity.in_(cfg.severities)
            )
            .order_by(ContainerFinding.path, ContainerFinding.line)
        )
    ]
    return Outcome(
        found,
        _n(len(found), "risky container setting") + f" of {' or '.join(cfg.severities)} severity",
        "Follow the fix given with each finding.",
        _gap(scan, "containers", "The container check"),
    )


def _risk(_db: Session, scan: Scan, cfg: RiskConfig) -> Outcome:
    risk = _part(scan, "risk")
    if scan.risk_score is None:
        return Outcome(gaps=["the scan has no risk score"])
    over = scan.risk_score > cfg.max_score
    return Outcome(
        [f"Risk score {scan.risk_score}, limit {cfg.max_score}"] if over else [],
        f"Risk score {scan.risk_score} of 100, limit {cfg.max_score}",
        "Fix the findings that add the most points first; the scan page lists them.",
        ["the score is only a lower bound"] if risk.get("coverage") == "lower_bound" else [],
    )


@dataclass(frozen=True)
class Rule:
    title: str
    config: type[_Config]
    check: Callable[[Session, Scan, Any], Outcome]
    # Whether it can say something about a container image, which has no source code,
    # lockfiles or risk score.
    images: bool = False


RULES: dict[str, Rule] = {
    "vulnerabilities": Rule("Vulnerability severity", VulnerabilityConfig, _vulnerabilities, True),
    "malicious_packages": Rule("Malicious packages", MaliciousConfig, _malicious, True),
    "licenses": Rule("Licences", LicenseConfig, _licenses, True),
    "packages": Rule("Approved packages", PackagesConfig, _packages, True),
    "pinned_versions": Rule("Pinned versions", PinnedConfig, _pinned),
    "secrets": Rule("Exposed secrets", SecretsConfig, _secrets),
    "code": Rule("Code weaknesses", CodeConfig, _code),
    "containers": Rule("Container settings", ContainerConfig, _containers, True),
    "risk_score": Rule("Risk score limit", RiskConfig, _risk),
}

# Offered as a starting point; nothing is checked until someone adds policies.
STARTER: list[dict[str, Any]] = [
    {
        "name": "No critical vulnerabilities",
        "description": "Production dependencies must have no critical advisory.",
        "rule": "vulnerabilities",
        "config": {"severities": ["critical"], "include_dev": False},
        "outcome": "fail",
        "severity": "critical",
    },
    {
        "name": "Review high vulnerabilities",
        "description": "Someone looks at every high-severity advisory.",
        "rule": "vulnerabilities",
        "config": {"severities": ["high"]},
        "outcome": "review",
        "severity": "high",
    },
    {
        "name": "No known malicious packages",
        "description": "Packages listed in a malicious-package advisory are never allowed.",
        "rule": "malicious_packages",
        "config": {"levels": ["confirmed"]},
        "outcome": "fail",
        "severity": "critical",
    },
    {
        "name": "No exposed secrets",
        "description": "Matches of a known key format fail; generic patterns are not included.",
        "rule": "secrets",
        "config": {"include_generic": False},
        "outcome": "fail",
        "severity": "critical",
    },
    {
        "name": "Versions are pinned",
        "description": "Every manifest has a lockfile or exact versions.",
        "rule": "pinned_versions",
        "config": {},
        "outcome": "review",
        "severity": "medium",
    },
]


def snapshot(policy: Policy) -> dict[str, Any]:
    fields = ("name", "description", "rule", "config", "outcome", "severity")
    return {k: getattr(policy, k) for k in fields}


def judge(db: Session, scan: Scan, policy: Policy) -> dict[str, Any]:
    rule = RULES[policy.rule]
    out = rule.check(db, scan, rule.config.model_validate(policy.config))
    if out.violations:
        result, message = policy.outcome, out.message
        listed = out.violations
    elif out.to_review or out.gaps:
        result = "review"
        listed = out.to_review
        message = f"{_n(len(listed), 'component')} to look at" if listed else "No violation found"
    else:
        result, message, listed = "pass", "No violation found", []
    if out.gaps:
        message += f", but this could not be judged fully: {'; '.join(out.gaps)}"
    return {
        "result": result,
        "message": f"{message}.",
        "remediation": out.remediation if listed else "",
        "evidence": [e[:300] for e in listed[:_EVIDENCE]],
        "violations": len(out.violations),
    }


def evaluate(db: Session, scan: Scan) -> list[PolicyResult]:
    """Judge a finished scan by the enabled policies, replacing earlier results of those
    policies. Results of policies deleted since are kept."""
    policies = db.scalars(
        select(Policy)
        .where(Policy.organization_id == scan.organization_id, Policy.enabled.is_(True))
        .order_by(Policy.created_at, Policy.name)
    ).all()
    if scan.repository.source_type == SourceType.IMAGE:
        policies = [p for p in policies if RULES[p.rule].images]
    db.execute(
        delete(PolicyResult).where(
            PolicyResult.scan_id == scan.id, PolicyResult.policy_id.is_not(None)
        )
    )
    results = [
        PolicyResult(scan_id=scan.id, policy_id=p.id, policy=snapshot(p), **judge(db, scan, p))
        for p in policies
    ]
    db.add_all(results)
    db.flush()
    return results


def verdict(results: list[PolicyResult]) -> str | None:
    """fail, review or pass for the whole scan; None if no policy was evaluated."""
    found = {r.result for r in results}
    return next((r for r in ("fail", "review", "pass") if r in found), None)


def store_verdict(scan: Scan, results: list[PolicyResult]) -> None:
    """Keep the outcome in the scan's summary, which lists and the timeline read."""
    summary = {k: v for k, v in (scan.summary or {}).items() if k != "policies"}
    if results:
        summary["policies"] = {
            "verdict": verdict(results),
            **{r: sum(x.result == r for x in results) for r in ("pass", "review", "fail")},
        }
    scan.summary = summary


def results_of(db: Session, scan_id: uuid.UUID) -> list[PolicyResult]:
    rows = db.scalars(select(PolicyResult).where(PolicyResult.scan_id == scan_id)).all()
    order = {"fail": 0, "review": 1, "pass": 2}
    return sorted(rows, key=lambda r: (order[r.result], r.policy["name"].lower()))
