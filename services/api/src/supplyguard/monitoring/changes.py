"""What changed between two scans of a repository, for the timeline and notifications.

An area is only compared if its check completed in both scans; otherwise a missing finding
could mean "not checked", so the area is reported as not comparable instead of resolved."""

import uuid
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from supplyguard.intel.advisories import SEVERITY_RANK
from supplyguard.models import (
    CodeFinding,
    ContainerFinding,
    Dependency,
    Finding,
    PackageAssessment,
    PolicyResult,
    Scan,
    ScanStatus,
    SecretFinding,
)

FINISHED = (ScanStatus.COMPLETED, ScanStatus.PARTIAL)
_SUSPICIOUS = ("confirmed", "strong", "potential")


@dataclass
class Snapshot:
    """The parts of a scan that are compared, as plain values."""

    scan: Scan
    findings: dict[tuple[str, str, str], dict[str, Any]]  # (ecosystem, package, advisory)
    packages: dict[tuple[str, str], set[str]]  # (ecosystem, name) -> versions
    suspicious: dict[str, str]  # name@version -> level
    secrets: Counter[tuple[str, str]]  # (path, rule); line numbers move too easily
    code: Counter[tuple[str, str]]
    containers: Counter[tuple[str, str]]
    policies: dict[str, tuple[str, str]]  # id -> (name, result)

    def status(self, part: str) -> str | None:
        return ((self.scan.summary or {}).get(part) or {}).get("status")

    @property
    def packages_complete(self) -> bool:
        return bool(((self.scan.summary or {}).get("dependencies") or {}).get("complete"))


def load(db: Session, scan: Scan) -> Snapshot:
    findings: dict[tuple[str, str, str], dict[str, Any]] = {}
    for f, name, version, ecosystem in db.execute(
        select(Finding, Dependency.name, Dependency.version, Dependency.ecosystem)
        .join(Dependency, Dependency.id == Finding.dependency_id)
        .where(Finding.scan_id == scan.id)
    ):
        entry = findings.setdefault(
            (ecosystem, name, f.advisory_id),
            {
                "advisory_id": f.advisory_id,
                "package": name,
                "ecosystem": ecosystem,
                "versions": [],
                "severity": f.severity,
                "malicious": f.kind == "malicious",
                "finding_id": str(f.id),
            },
        )
        entry["versions"].append(version)
    packages: dict[tuple[str, str], set[str]] = defaultdict(set)
    for ecosystem, name, version in db.execute(
        select(Dependency.ecosystem, Dependency.name, Dependency.version).where(
            Dependency.scan_id == scan.id,
            Dependency.is_local.is_(False),
            Dependency.is_root.is_(False),
        )
    ):
        packages[(ecosystem, name)].add(version)
    suspicious = {
        f"{name}@{version}": level
        for name, version, level in db.execute(
            select(Dependency.name, Dependency.version, PackageAssessment.level)
            .join(Dependency, Dependency.id == PackageAssessment.dependency_id)
            .where(PackageAssessment.scan_id == scan.id, PackageAssessment.level.in_(_SUSPICIOUS))
        )
    }

    def counted(
        model: type[SecretFinding | CodeFinding | ContainerFinding],
    ) -> Counter[tuple[str, str]]:
        rows = db.execute(select(model.path, model.rule_id).where(model.scan_id == scan.id))
        return Counter((path, rule) for path, rule in rows)

    policies = {
        str(r.policy_id): (r.policy["name"], r.result)
        for r in db.scalars(select(PolicyResult).where(PolicyResult.scan_id == scan.id))
        if r.policy_id
    }
    return Snapshot(
        scan,
        findings,
        dict(packages),
        suspicious,
        counted(SecretFinding),
        counted(CodeFinding),
        counted(ContainerFinding),
        policies,
    )


def previous(db: Session, scan: Scan) -> Scan | None:
    return db.scalar(
        select(Scan)
        .where(
            Scan.repository_id == scan.repository_id,
            Scan.created_at < scan.created_at,
            Scan.status.in_(FINISHED),
        )
        .order_by(Scan.created_at.desc())
        .limit(1)
    )


def _by_severity(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        items,
        key=lambda f: (
            not f["malicious"],
            SEVERITY_RANK.get(f["severity"], 9),
            f["package"],
            f["advisory_id"],
        ),
    )


def _places(gained: Counter[tuple[str, str]]) -> list[dict[str, Any]]:
    return [{"path": p, "rule_id": r, "count": n} for (p, r), n in sorted(gained.items())]


def compare(old: Snapshot, new: Snapshot) -> dict[str, Any]:
    gaps: list[str] = []

    def comparable(part: str, label: str) -> bool:
        if old.status(part) is None and new.status(part) is None:
            return False  # not part of this kind of scan
        ok = old.status(part) == "complete" and new.status(part) == "complete"
        if not ok:
            gaps.append(label)
        return ok

    out: dict[str, Any] = {
        "score": {"before": old.scan.risk_score, "after": new.scan.risk_score},
        "findings": None,
        "packages": None,
        "suspicious": None,
        "secrets": None,
        "code": None,
        "containers": None,
    }
    if comparable("vulnerabilities", "vulnerabilities"):
        added = [v for k, v in new.findings.items() if k not in old.findings]
        gone = [v for k, v in old.findings.items() if k not in new.findings]
        for item in added:
            # Tells a new advisory for code you already had from a newly added package.
            key = (item["ecosystem"], item["package"])
            item["package_was_present"] = key in old.packages
        out["findings"] = {
            "new": _by_severity(added),
            "resolved": _by_severity(gone),
            "remaining": len(new.findings.keys() & old.findings.keys()),
        }
    if old.packages_complete and new.packages_complete:
        changed = []
        for key in sorted(old.packages.keys() | new.packages.keys(), key=lambda k: (k[1], k[0])):
            before, after = old.packages.get(key, set()), new.packages.get(key, set())
            if before == after:
                continue
            changed.append(
                {
                    "ecosystem": key[0],
                    "name": key[1],
                    "kind": "added" if not before else "removed" if not after else "updated",
                    "before": sorted(before - after),
                    "after": sorted(after - before),
                }
            )
        out["packages"] = changed
    else:
        gaps.append("dependencies")
    if comparable("packages", "package trust"):
        out["suspicious"] = [
            {"package": p, "level": level}
            for p, level in sorted(new.suspicious.items())
            if p not in old.suspicious
        ]
    if comparable("secrets", "secrets"):
        out["secrets"] = {
            "new": _places(new.secrets - old.secrets),
            "resolved": _places(old.secrets - new.secrets),
        }
    if comparable("code", "code weaknesses"):
        out["code"] = {
            "new": _places(new.code - old.code),
            "resolved": _places(old.code - new.code),
        }
    if comparable("containers", "container settings"):
        out["containers"] = {
            "new": _places(new.containers - old.containers),
            "resolved": _places(old.containers - new.containers),
        }
    out["policies"] = [
        {
            "name": name,
            "before": old.policies[i][1] if i in old.policies else None,
            "after": result,
        }
        for i, (name, result) in sorted(new.policies.items(), key=lambda p: p[1][0])
        if old.policies.get(i, (None, None))[1] != result
    ]
    out["not_comparable"] = gaps
    return out


def counts(change: dict[str, Any]) -> dict[str, int | None]:
    """Numbers for the timeline; None where the two scans cannot be compared."""

    def size(part: str, key: str) -> int | None:
        return None if change[part] is None else len(change[part][key])

    def places(part: str, key: str) -> int | None:
        return None if change[part] is None else sum(p["count"] for p in change[part][key])

    def kind(name: str) -> int | None:
        found = change["packages"]
        return None if found is None else sum(p["kind"] == name for p in found)

    return {
        "findings_new": size("findings", "new"),
        "findings_resolved": size("findings", "resolved"),
        "packages_added": kind("added"),
        "packages_removed": kind("removed"),
        "packages_updated": kind("updated"),
        "suspicious_new": None if change["suspicious"] is None else len(change["suspicious"]),
        "secrets_new": places("secrets", "new"),
        "secrets_resolved": places("secrets", "resolved"),
        "code_new": places("code", "new"),
        "code_resolved": places("code", "resolved"),
        "containers_new": places("containers", "new"),
        "containers_resolved": places("containers", "resolved"),
        "policies_changed": len(change["policies"]),
    }


def compare_scans(db: Session, base: Scan, scan: Scan) -> dict[str, Any]:
    return compare(load(db, base), load(db, scan))


def base_id(scan: Scan) -> uuid.UUID | None:
    value = ((scan.summary or {}).get("changes") or {}).get("base_scan_id")
    return uuid.UUID(value) if value else None
