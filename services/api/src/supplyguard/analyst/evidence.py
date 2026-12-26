"""Collects what the scan recorded, as numbered facts the model may cite.

Facts are chosen by fixed rules and by the packages and advisories a question names. Secret
values are never stored, and matched code lines are left out as they can hold secrets that
Gitleaks does not recognise. Text that comes from outside is shortened and stripped of
control characters; the prompt tells the model to treat all of it as data."""

import json
import re
import uuid
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from supplyguard.intel import advisories
from supplyguard.intel.osv import osv_ecosystem
from supplyguard.intel.semver import scheme_for
from supplyguard.licensing import decide
from supplyguard.models import (
    Advisory,
    CodeFinding,
    ContainerFinding,
    Dependency,
    Finding,
    LicensePolicy,
    PackageAssessment,
    SbomComponent,
    Scan,
    SecretFinding,
    Simulation,
)

_ADVISORY = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3}|MAL-\d{4}-\d+|PYSEC-\d{4}-\d+|GO-\d{4}-\d+"
    r"|RUSTSEC-\d{4}-\d+)\b",
    re.I,
)
_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Fact:
    id: str
    kind: str
    title: str  # shown to people
    data: dict[str, Any]

    def line(self) -> str:
        body = json.dumps(self.data, ensure_ascii=False, separators=(",", ":"))
        return f"[{self.id}] {self.kind}: {body}"

    def as_dict(self) -> dict[str, Any]:
        return {"id": self.id, "kind": self.kind, "title": self.title, "data": self.data}


@dataclass
class Evidence:
    limit: int
    facts: list[Fact] = field(default_factory=list)
    left_out: int = 0
    _size: int = 0

    def add(self, kind: str, title: str, data: dict[str, Any]) -> None:
        clean = {k: v for k, v in data.items() if v not in (None, "", [], {})}
        fact = Fact(f"E{len(self.facts) + 1}", kind, title, clean)
        size = len(fact.line()) + 1
        if self._size + size > self.limit:
            self.left_out += 1
            return
        self._size += size
        self.facts.append(fact)

    def text(self) -> str:
        return "\n".join(f.line() for f in self.facts)


def clean(value: str | None, limit: int = 200) -> str | None:
    """Outside text: one line, no control or invisible characters, limited length."""
    if not value:
        return None
    text = "".join(c if c.isprintable() else " " for c in value)
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(r"(?i)\b(begin|end) facts\b", "[…]", text)  # our own delimiters
    return text if len(text) <= limit else f"{text[: limit - 1]}…"


def _finding_groups(db: Session, scan_id: uuid.UUID) -> list[tuple[Dependency, list[Any]]]:
    rows = db.execute(
        select(Finding, Dependency, Advisory)
        .join(Dependency, Dependency.id == Finding.dependency_id)
        .join(Advisory, Advisory.id == Finding.advisory_id)
        .where(Finding.scan_id == scan_id)
        .order_by(Finding.advisory_id)
    )
    groups: dict[uuid.UUID, tuple[Dependency, list[Any]]] = {}
    for finding, dep, advisory in rows:
        groups.setdefault(dep.id, (dep, []))[1].append((finding, advisory))

    def order(group: tuple[Dependency, list[Any]]) -> tuple:
        dep, found = group
        malicious = any(f.kind == "malicious" for f, _ in found)
        worst = min(_RANK.get(f.severity, 4) for f, _ in found)
        return (not malicious, dep.dev_only, worst, -len(found), dep.name, dep.version)

    return sorted(groups.values(), key=order)


def package_advice(dep: Dependency, found: list[Any]) -> str:
    """One recommendation for all findings of a package. The one stored with a finding looks
    at a single advisory, so its version may still have the others."""
    for f, _ in found:
        if f.kind == "malicious":
            return f.remediation.get("summary", "")
    if len(found) == 1:
        return found[0][0].remediation.get("summary", "")
    fixable = [(f, a) for f, a in found if f.fixed_versions]
    if not fixable:
        return f"No fixed version of {dep.name} is published for these advisories."
    ecosystem = osv_ecosystem(dep.ecosystem)
    scheme = scheme_for(ecosystem)
    candidates = sorted(
        {v for f, _ in fixable for v in f.fixed_versions},
        key=lambda v: scheme.parse(v) or scheme.zero,
    )
    for version in candidates:
        if all(
            advisories.match(a.raw, ecosystem, dep.name, version).confirmed is False
            for _, a in fixable
        ):
            text = f"Upgrade {dep.name} from {dep.version} to {version} or later."
            left = len(found) - len(fixable)
            return text if not left else f"{text} {left} of its advisories have no published fix."
    return "No single listed version fixes every advisory; see the fixed versions of each."


def _add_package(ev: Evidence, dep: Dependency, found: list[Any], detailed: bool = False) -> None:
    found = sorted(found, key=lambda r: (_RANK.get(r[0].severity, 4), r[0].advisory_id))
    shown = found if detailed else found[:4]
    first = found[0][0]
    ev.add(
        "vulnerable package",
        f"{dep.name}@{dep.version}: {len(found)} finding{'s' if len(found) != 1 else ''}",
        {
            "package": f"{dep.name}@{dep.version}",
            "ecosystem": dep.ecosystem,
            "direct": dep.is_direct,
            "development_only": dep.dev_only,
            "shortest_path": [clean(p, 80) for p in first.example_path[:12]],
            "number_of_paths": first.path_count,
            "findings": [
                {
                    "id": f.advisory_id,
                    "aliases": [a for a in advisory.aliases if a.startswith("CVE-")][:2],
                    "severity": "malicious package" if f.kind == "malicious" else f.severity,
                    "summary": clean(advisory.summary, 400 if detailed else 110),
                    "fixed_in": f.fixed_versions[:3],
                }
                for f, advisory in shown
            ],
            "further_findings_not_shown": len(found) - len(shown) or None,
            "suggested_by_rules": clean(package_advice(dep, found), 200),
        },
    )


def _add_overview(ev: Evidence, db: Session, scan: Scan) -> None:
    s = scan.summary or {}
    deps, vulns, risk = (s.get(k) or {} for k in ("dependencies", "vulnerabilities", "risk"))
    ev.add(
        "scan",
        "Scan overview",
        {
            "status": str(scan.status),
            "packages": deps.get("total"),
            "direct": deps.get("direct"),
            "vulnerable_packages": vulns.get("vulnerable_packages"),
            "findings": vulns.get("findings"),
            "by_severity": vulns.get("by_severity"),
            "malicious_packages": vulns.get("malicious"),
            "vulnerability_check": vulns.get("status", "not run"),
            "manifests_not_checked": len(deps.get("manifests_not_analysed") or []) or None,
            "requirements_without_exact_version": deps.get("unpinned") or None,
        },
    )
    if risk:
        largest = (risk.get("contributions") or [])[:8]
        ev.add(
            "risk score",
            f"Risk score {risk.get('score')}",
            {
                "score": risk.get("score"),
                "scale": "0 (no known risk) to 100",
                "rating": risk.get("rating"),
                "coverage": risk.get("coverage"),
                "raw_points": risk.get("raw_points"),
                "raised_by_rules": risk.get("floors_applied"),
                "largest_contributions": [
                    {k: c.get(k) for k in ("package", "points", "worst", "exposure", "advisories")}
                    for c in largest
                ],
                "points_of_these_together": round(sum(c.get("points") or 0 for c in largest), 2),
                "counts_only": "known advisories of dependencies. Secrets, code, licences and "
                "containers are separate parts of the scan with facts of their own, and leaving "
                "them out of the score does not mean that they were not scanned",
                "formula": "score = 100 * (1 - exp(-raw_points / 50)); fixed rules, no AI",
            },
        )


def _add_packages(ev: Evidence, db: Session, scan: Scan, ids: set[uuid.UUID] | None) -> None:
    query = (
        select(PackageAssessment, Dependency)
        .join(Dependency, Dependency.id == PackageAssessment.dependency_id)
        .where(PackageAssessment.scan_id == scan.id)
        .order_by(PackageAssessment.points.desc(), Dependency.name)
    )
    if ids is None:
        query = query.where(PackageAssessment.level.in_(("confirmed", "strong", "potential")))
    else:
        query = query.where(PackageAssessment.dependency_id.in_(ids))
    for a, dep in db.execute(query.limit(8)):
        ev.add(
            "package trust",
            f"{dep.name}@{dep.version}: {a.level}",
            {
                "package": f"{dep.name}@{dep.version}",
                "level": a.level,
                "confidence": a.confidence,
                "signals": [
                    {"title": x["title"], "detail": clean(x["detail"], 160), "points": x["points"]}
                    for x in a.signals[:6]
                ],
                "note": a.note or "A heuristic below 'confirmed' is a hint, not a verdict.",
            },
        )


def _add_code_and_secrets(ev: Evidence, db: Session, scan: Scan) -> None:
    summary = scan.summary or {}
    secrets = db.execute(
        select(SecretFinding.rule_id, SecretFinding.path, SecretFinding.confidence)
        .where(SecretFinding.scan_id == scan.id)
        .order_by(SecretFinding.confidence.desc(), SecretFinding.path)
    ).all()
    ev.add(
        "secrets",
        f"{len(secrets)} possible secrets",
        {
            "check": (summary.get("secrets") or {}).get("status", "not run"),
            "possible_secrets": len(secrets),
            "by_rule": dict(Counter(r for r, _, _ in secrets).most_common(8)),
            "example_files": sorted({clean(p, 120) or "" for _, p, _ in secrets[:20]})[:8],
            "note": "Values are not available. Git history was not searched.",
        },
    )
    code = db.scalars(select(CodeFinding).where(CodeFinding.scan_id == scan.id)).all()
    code = sorted(code, key=lambda c: (_RANK.get(c.severity, 4), c.path, c.start_line))
    ev.add(
        "code weaknesses",
        f"{len(code)} possible code weaknesses",
        {
            "check": (summary.get("code") or {}).get("status", "not run"),
            "total": len(code),
            "worst": [
                {
                    "title": c.title,
                    "severity": c.severity,
                    "confidence": c.confidence,
                    "cwe": c.cwe,
                    "at": f"{clean(c.path, 120)}:{c.start_line}",
                    "fix": clean(c.remediation, 160),
                }
                for c in code[:6]
            ],
        },
    )


def _add_containers(ev: Evidence, db: Session, scan: Scan) -> None:
    part = (scan.summary or {}).get("containers") or {}
    if not part.get("files") and "image" not in part:
        return
    found = db.scalars(select(ContainerFinding).where(ContainerFinding.scan_id == scan.id)).all()
    found = sorted(found, key=lambda c: (_RANK.get(c.severity, 4), c.path, c.line))
    data: dict[str, Any] = {
        "check": part.get("status", "not run"),
        "total": len(found),
        "worst": [
            {
                "title": c.title,
                "severity": c.severity,
                "at": f"{clean(c.path, 120)}:{c.line}" if c.line else "the image",
                "detail": clean(c.message, 200),
                "fix": clean(c.remediation, 160),
            }
            for c in found[:6]
        ],
    }
    if image := part.get("image"):
        data["image"] = {k: clean(v, 120) if v else None for k, v in image.items()}
        data["note"] = "The scan is of a container image; source code and secrets are not checked."
    ev.add("container settings", f"{len(found)} risky container settings", data)


def _add_licences(ev: Evidence, db: Session, scan: Scan) -> None:
    policy = db.get(LicensePolicy, scan.organization_id)
    rows = db.execute(
        select(SbomComponent.license_category, func.count())
        .where(SbomComponent.scan_id == scan.id)
        .group_by(SbomComponent.license_category)
    ).all()
    data: dict[str, Any] = {"components_by_group": {c: n for c, n in rows}}
    if policy:
        denied = [
            f"{name}@{version}"
            for name, version, licenses in db.execute(
                select(SbomComponent.name, SbomComponent.version, SbomComponent.licenses)
                .where(SbomComponent.scan_id == scan.id)
                .order_by(SbomComponent.name)
            )
            if decide(licenses, policy.rules, policy.exceptions) == "deny"
        ]
        data |= {"not_allowed_by_policy": len(denied), "examples": denied[:8]}
    else:
        data["policy"] = "none set"
    ev.add("licences", "Licences", data)


def _add_simulation(ev: Evidence, sim: Simulation) -> None:
    r = sim.result or {}
    if not r:
        return
    keep = ("score", "coverage", "findings", "by_severity", "packages", "raw_points")

    def listed(kind: str, n: int) -> dict[str, Any]:
        part = r["findings"][kind]
        return {
            "total": part["total"],
            "worst": [
                {"package": f"{f['name']}@{f['versions'][0]}"}
                | {k: f[k] for k in ("advisory_id", "severity")}
                for f in part["items"][:n]
            ],
        }

    ev.add(
        "simulation",
        "What-if simulation",
        {
            "changes": [
                {k: v for k, v in c.items() if k != "dependency_id"} for c in sim.changes[:10]
            ],
            "before": {k: r["before"][k] for k in keep},
            "after_predicted": {k: r["after"][k] for k in keep},
            "fixed": listed("fixed", 6),
            "introduced": listed("introduced", 6),
            "remaining": listed("remaining", 6),
            "note": "Installed versions are predicted from registry data. Nothing was run.",
        },
    )
    ev.add(
        "simulation risks",
        "What-if: conflicts and breaking changes",
        {
            "conflicts": [
                {"package": c["package"], "says": clean(c["message"], 160), "by": c["required_by"]}
                for c in r["conflicts"][:8]
            ],
            "conflicts_total": len(r["conflicts"]),
            "possible_breaking_changes": [
                {"package": b["package"], "reasons": [clean(x, 140) for x in b["reasons"][:3]]}
                for b in r["breaking"][:8]
            ],
            "breaking_total": len(r["breaking"]),
            "not_fixed": [
                {"package": f["package"], "reason": f["reason"]} for f in r["fixes"] if f["reason"]
            ][:6],
            "incomplete": [clean(x, 160) for x in r["incomplete"][:5]],
        },
    )


def collect(
    db: Session,
    scan: Scan,
    *,
    question: str = "",
    finding: Finding | None = None,
    simulation: Simulation | None = None,
    limit: int = 12_000,
) -> Evidence:
    """The most relevant facts first: when the limit is reached, the rest is left out."""
    ev = Evidence(limit)
    _add_overview(ev, db, scan)
    if simulation is not None:
        _add_simulation(ev, simulation)

    groups = _finding_groups(db, scan.id)
    named_ids = {m.group().upper() for m in _ADVISORY.finditer(question)}
    words = {w.strip(".,;:?!()'\"`").lower() for w in question.split()}
    words |= {w.rpartition("@")[0] for w in words if "@" in w[1:]}

    def asked_about(dep: Dependency, found: list[Any]) -> bool:
        if finding is not None and dep.id == finding.dependency_id:
            return True
        ids = {i.upper() for f, a in found for i in (f.advisory_id, *a.aliases)}
        return dep.name.lower() in words or bool(named_ids & ids)

    asked = [g for g in groups if asked_about(*g)][:6]
    for dep, found in asked:
        _add_package(ev, dep, found, detailed=True)
    # Packages the question names, vulnerable or not.
    named = (
        db.scalars(
            select(Dependency)
            .where(
                Dependency.scan_id == scan.id,
                Dependency.is_local.is_(False),
                func.lower(Dependency.name).in_(words),
            )
            .order_by(Dependency.name, Dependency.version)
            .limit(8)
        ).all()
        if words
        else []
    )
    vulnerable = {dep.id for dep, _ in groups}
    for dep in named:
        if dep.id not in vulnerable:
            ev.add(
                "package",
                f"{dep.name}@{dep.version}",
                {
                    "package": f"{dep.name}@{dep.version}",
                    "direct": dep.is_direct,
                    "development_only": dep.dev_only,
                    "licence": dep.license,
                    "known_advisories": 0,
                },
            )
    subjects = {dep.id for dep, _ in asked} | {dep.id for dep in named}
    if subjects:
        _add_packages(ev, db, scan, subjects)
    if finding is not None or simulation is not None:
        return ev

    _add_packages(ev, db, scan, None)
    _add_code_and_secrets(ev, db, scan)
    _add_containers(ev, db, scan)
    _add_licences(ev, db, scan)
    for dep, found in groups[:40]:
        if dep.id not in subjects:
            _add_package(ev, dep, found)
    ev.left_out += max(0, len(groups) - 40)
    return ev
