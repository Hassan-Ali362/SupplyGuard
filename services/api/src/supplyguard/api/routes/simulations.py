"""What-if simulations: predict what a dependency change would do before making it.

Nothing here changes a scan or a repository. The patch is text for a person to review."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import select
from sqlalchemy.orm import Session

from supplyguard.api.deps import DB, Member, Viewer, audit
from supplyguard.api.errors import AppError, not_found
from supplyguard.api.routes.findings import FINISHED, _scan_or_404
from supplyguard.config import get_settings
from supplyguard.ecosystems import ECOSYSTEMS, SIMULATED
from supplyguard.ingestion import IngestionError
from supplyguard.ingestion.zip_safety import Limits, read_texts
from supplyguard.intel import advisories
from supplyguard.intel.osv import OSV_ECOSYSTEMS
from supplyguard.models import (
    Advisory,
    Dependency,
    DependencyEdge,
    Finding,
    Scan,
    Simulation,
    SourceType,
)
from supplyguard.scanning import dispatch
from supplyguard.security import ratelimit
from supplyguard.simulation import patch, ranges
from supplyguard.simulation.registry import PackageNotFound, Registry, RegistryUnavailable
from supplyguard.storage import get_storage

router = APIRouter(prefix="/orgs/{org_id}", tags=["simulations"])

_MAX_VERSIONS = 200
# Longer than the task's own time limit, so only a lost task is reported this way.
_LOST_AFTER = timedelta(minutes=6)

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=214)]
Version = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]


class Remove(BaseModel):
    type: Literal["remove"]
    dependency_id: uuid.UUID


class Upgrade(BaseModel):
    type: Literal["upgrade"]
    dependency_id: uuid.UUID
    version: Version
    # Use the package manager's override feature where a parent does not accept the version.
    force: bool = False


class Replace(BaseModel):
    type: Literal["replace"]
    dependency_id: uuid.UUID
    name: Name
    version: Version | None = None


class FixSevere(BaseModel):
    type: Literal["fix_severe"]


Change = Annotated[Remove | Upgrade | Replace | FixSevere, Field(discriminator="type")]


class SimulationIn(BaseModel):
    changes: list[Change] = Field(min_length=1, max_length=10)


class SimulationBrief(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    changes: list[dict[str, Any]]
    status: str
    error: str | None
    created_at: datetime
    finished_at: datetime | None
    score_before: int | None = None
    score_after: int | None = None


class SimulationOut(SimulationBrief):
    result: dict[str, Any] | None


class VersionOption(BaseModel):
    version: str
    advisories: int | None  # of those the scan found; None if one could not be evaluated
    breaking: bool | None


class ParentOption(BaseModel):
    id: uuid.UUID
    name: str
    version: str
    first_party: bool
    spec: str | None


class Options(BaseModel):
    dependency_id: uuid.UUID
    ecosystem: str
    name: str
    version: str
    is_direct: bool
    latest: str | None
    versions: list[VersionOption]
    known_advisories: int
    parents: list[ParentOption]


class PatchOut(BaseModel):
    diff: str
    files: list[str]
    commands: list[str]
    manual: list[str]


def get_registry() -> Registry:
    """Replaced in tests."""
    return Registry(budget=20)


def _ready_scan(db: Session, org_id: uuid.UUID, scan_id: uuid.UUID) -> Scan:
    scan = _scan_or_404(db, org_id, scan_id)
    summary = scan.summary or {}
    if scan.repository.source_type == SourceType.IMAGE:
        raise AppError(
            409, "not_supported", "Changes to a container image cannot be simulated; rebuild it"
        )
    if scan.status not in FINISHED or not (summary.get("dependencies") or {}).get("total"):
        raise AppError(409, "not_ready", "This scan has no analysed dependencies to simulate with")
    if (summary.get("vulnerabilities") or {}).get("status") in (None, "unavailable"):
        raise AppError(
            409, "not_ready", "This scan has no vulnerability results to compare with; scan again"
        )
    return scan


def _dependency(db: Session, scan: Scan, dependency_id: uuid.UUID) -> Dependency:
    dep = db.get(Dependency, dependency_id)
    if dep is None or dep.scan_id != scan.id or dep.is_local:
        raise not_found("Dependency")
    if dep.ecosystem not in SIMULATED:
        label = ECOSYSTEMS[dep.ecosystem].label
        raise AppError(409, "not_supported", f"Changes to {label} packages can’t be simulated yet")
    if dep.ecosystem == "maven" and not any(s.endswith("pom.xml") for s in dep.sources):
        raise AppError(
            409, "not_supported", "Changes to Gradle projects can’t be simulated yet, only Maven"
        )
    if dep.ecosystem == "nuget" and all(s.endswith("packages.config") for s in dep.sources):
        raise AppError(
            409, "not_supported", "Changes to projects with a packages.config can’t be simulated"
        )
    return dep


def _brief(sim: Simulation) -> dict[str, Any]:
    status, error = sim.status, sim.error
    if status == "running" and sim.started_at and datetime.now(UTC) - sim.started_at > _LOST_AFTER:
        status, error = "failed", "The simulation was interrupted; run it again"
    result = sim.result or {}
    return {
        "id": sim.id,
        "scan_id": sim.scan_id,
        "changes": sim.changes,
        "status": status,
        "error": error,
        "created_at": sim.created_at,
        "finished_at": sim.finished_at,
        "score_before": (result.get("before") or {}).get("score"),
        "score_after": (result.get("after") or {}).get("score"),
    }


def _simulation(db: Session, org_id: uuid.UUID, simulation_id: uuid.UUID) -> Simulation:
    sim = db.scalar(
        select(Simulation).where(
            Simulation.id == simulation_id, Simulation.organization_id == org_id
        )
    )
    if sim is None:
        raise not_found("Simulation")
    return sim


@router.get("/scans/{scan_id}/dependencies/{dependency_id}/options", response_model=Options)
def options(scan_id: uuid.UUID, dependency_id: uuid.UUID, membership: Member, db: DB) -> Options:
    """Published versions of a package and what asks for it. Asks the public registry."""
    ratelimit.hit("registry", str(membership.user_id), get_settings().rate_registry_lookup)
    scan = _ready_scan(db, membership.organization_id, scan_id)
    dep = _dependency(db, scan, dependency_id)
    records = db.scalars(
        select(Advisory.raw)
        .join(Finding, Finding.advisory_id == Advisory.id)
        .where(Finding.dependency_id == dep.id)
    ).all()
    try:
        with get_registry() as registry:
            listing = registry.listing(dep.ecosystem, dep.name)
    except PackageNotFound as exc:
        raise AppError(404, "not_in_registry", f"{dep.name} is not in the public registry") from exc
    except RegistryUnavailable as exc:
        raise AppError(
            503, "registry_unavailable", "The package registry could not be reached. Try again."
        ) from exc

    def affecting(version: str) -> int | None:
        checks = [
            advisories.match(r, OSV_ECOSYSTEMS[dep.ecosystem], dep.name, version).confirmed
            for r in records
        ]
        return None if None in checks else sum(map(bool, checks))

    parents = db.execute(
        select(Dependency, DependencyEdge.spec)
        .join(DependencyEdge, DependencyEdge.parent_id == Dependency.id)
        .where(DependencyEdge.child_id == dep.id)
        .order_by(Dependency.first_party.desc(), Dependency.name, Dependency.version)
        .limit(50)
    ).all()
    return Options(
        dependency_id=dep.id,
        ecosystem=dep.ecosystem,
        name=dep.name,
        version=dep.version,
        is_direct=dep.is_direct,
        latest=listing.latest,
        versions=[
            VersionOption(
                version=v,
                advisories=affecting(v),
                breaking=ranges.breaking(dep.ecosystem, dep.version, v),
            )
            for v in listing.versions[: -_MAX_VERSIONS - 1 : -1]
        ],
        known_advisories=len(records),
        parents=[
            ParentOption(
                id=p.id, name=p.name, version=p.version, first_party=p.first_party, spec=spec
            )
            for p, spec in parents
        ],
    )


@router.post("/scans/{scan_id}/simulations", response_model=SimulationBrief, status_code=202)
def create(
    scan_id: uuid.UUID, body: SimulationIn, membership: Member, db: DB, request: Request
) -> dict[str, Any]:
    ratelimit.hit("simulation", str(membership.user_id), get_settings().rate_simulation)
    scan = _ready_scan(db, membership.organization_id, scan_id)
    changes = []
    for change in body.changes:
        entry = change.model_dump(mode="json", exclude_none=True)
        if not isinstance(change, FixSevere):
            dep = _dependency(db, scan, change.dependency_id)
            entry["label"] = f"{dep.name}@{dep.version}"
        changes.append(entry)
    sim = Simulation(
        organization_id=membership.organization_id,
        scan_id=scan.id,
        created_by=membership.user_id,
        changes=changes,
        status="queued",
    )
    db.add(sim)
    db.flush()
    audit(
        db,
        request,
        "simulation.created",
        user=membership.user,
        org_id=membership.organization_id,
        target_type="simulation",
        target_id=sim.id,
        scan_id=str(scan.id),
    )
    db.commit()
    dispatch.enqueue_simulation(sim.id)
    db.refresh(sim)
    return _brief(sim)


@router.get("/scans/{scan_id}/simulations", response_model=list[SimulationBrief])
def list_for_scan(scan_id: uuid.UUID, membership: Viewer, db: DB) -> list[dict[str, Any]]:
    scan = _scan_or_404(db, membership.organization_id, scan_id)
    rows = db.scalars(
        select(Simulation)
        .where(Simulation.scan_id == scan.id)
        .order_by(Simulation.created_at.desc())
        .limit(20)
    )
    return [_brief(s) for s in rows]


@router.get("/simulations/{simulation_id}", response_model=SimulationOut)
def get(simulation_id: uuid.UUID, membership: Viewer, db: DB) -> dict[str, Any]:
    sim = _simulation(db, membership.organization_id, simulation_id)
    return {**_brief(sim), "result": sim.result}


def _build_patch(db: Session, sim: Simulation) -> patch.Patch:
    if sim.status != "completed" or not sim.result:
        raise AppError(409, "not_ready", "The simulation has no result")
    scan = db.get_one(Scan, sim.scan_id)
    storage = get_storage()
    if not scan.archive_key or not storage.exists(scan.archive_key):
        raise AppError(409, "no_source", "The scanned source is no longer stored")
    try:
        files = read_texts(
            storage.local_path(scan.archive_key), Limits.from_settings(get_settings()), patch.wanted
        )
    except IngestionError as exc:
        raise AppError(409, "no_source", "The scanned source could not be read") from exc
    lockfiles = ((scan.summary or {}).get("dependencies") or {}).get("lockfiles", [])
    return patch.build(
        sim.result["edits"], files, {f["path"]: f.get("tool", "") for f in lockfiles}
    )


@router.get("/simulations/{simulation_id}/patch", response_model=PatchOut)
def get_patch(simulation_id: uuid.UUID, membership: Viewer, db: DB) -> PatchOut:
    built = _build_patch(db, _simulation(db, membership.organization_id, simulation_id))
    return PatchOut(**built.__dict__)


@router.get("/simulations/{simulation_id}/patch.diff", response_class=PlainTextResponse)
def download_patch(simulation_id: uuid.UUID, membership: Viewer, db: DB) -> PlainTextResponse:
    built = _build_patch(db, _simulation(db, membership.organization_id, simulation_id))
    if not built.diff:
        raise AppError(409, "empty_patch", "There is no file change to download")
    return PlainTextResponse(
        built.diff,
        headers={"Content-Disposition": 'attachment; filename="supplyguard.patch"'},
    )
