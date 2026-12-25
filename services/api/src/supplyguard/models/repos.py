import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    DateTime,
    Enum,
    ForeignKey,
    Identity,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from supplyguard.models.base import Base, CreatedAt, UUIDPk


def _enum(cls: type[enum.Enum], length: int = 24) -> Enum:
    return Enum(
        cls,
        native_enum=False,
        create_constraint=True,
        length=length,
        values_callable=lambda e: [m.value for m in e],
    )


class SourceType(enum.StrEnum):
    ZIP = "zip"
    GITHUB = "github"
    IMAGE = "image"  # a container image exported with `docker save`


class ScanStatus(enum.StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    # Finished, but an analysis step could not run (e.g. advisory source unreachable).
    # Results are incomplete and must not be read as "no issues".
    PARTIAL = "partial"
    FAILED = "failed"


class Repository(UUIDPk, CreatedAt, Base):
    __tablename__ = "repositories"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_repositories_org_name"),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    source_type: Mapped[SourceType] = mapped_column(_enum(SourceType), nullable=False)
    github_owner: Mapped[str | None] = mapped_column(String(100))
    github_repo: Mapped[str | None] = mapped_column(String(100))
    github_ref: Mapped[str | None] = mapped_column(String(255))  # branch/tag/sha; None = default
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    # Automatic scans.
    schedule: Mapped[str] = mapped_column(
        String(8), nullable=False, default="off", server_default="off"
    )  # off | daily | weekly
    next_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    # Shared with GitHub to sign push notices. It has to be readable to check a signature;
    # all it allows is starting a scan of this repository.
    webhook_secret: Mapped[str | None] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    scans: Mapped[list["Scan"]] = relationship(
        back_populates="repository", order_by="desc(Scan.created_at)", passive_deletes=True
    )


class Scan(UUIDPk, CreatedAt, Base):
    """One immutable snapshot of a repository and everything found in it."""

    __tablename__ = "scans"
    __table_args__ = (
        Index("ix_scans_repository_created", "repository_id", "created_at"),
        Index("ix_scans_org_created", "organization_id", "created_at"),
    )

    # Denormalised for tenant-scoped queries without a join.
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    repository_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False
    )
    triggered_by_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    trigger: Mapped[str] = mapped_column(
        String(16), nullable=False, default="manual", server_default="manual"
    )  # manual | schedule | webhook | ci
    status: Mapped[ScanStatus] = mapped_column(
        _enum(ScanStatus), nullable=False, default=ScanStatus.QUEUED
    )
    current_stage: Mapped[str | None] = mapped_column(String(32))
    stages_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    stages_done: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    source_ref: Mapped[str | None] = mapped_column(String(255))
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    archive_key: Mapped[str | None] = mapped_column(String(255))
    archive_sha256: Mapped[str | None] = mapped_column(String(64))
    archive_bytes: Mapped[int | None] = mapped_column(BigInteger)
    file_count: Mapped[int | None] = mapped_column(Integer)
    extracted_bytes: Mapped[int | None] = mapped_column(BigInteger)
    summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    # Deterministic dependency risk score (scoring.risk); null when there is not enough
    # data. The full explanation is in summary["risk"].
    risk_score: Mapped[int | None] = mapped_column(Integer)

    @property
    def vulnerability_summary(self) -> dict[str, Any] | None:
        return (self.summary or {}).get("vulnerabilities")

    @property
    def risk_rating(self) -> str | None:
        return ((self.summary or {}).get("risk") or {}).get("rating")

    @property
    def policy_verdict(self) -> str | None:
        return ((self.summary or {}).get("policies") or {}).get("verdict")

    error_code: Mapped[str | None] = mapped_column(String(64))
    error_message: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    repository: Mapped[Repository] = relationship(back_populates="scans")
    events: Mapped[list["ScanEvent"]] = relationship(order_by="ScanEvent.id", passive_deletes=True)
    manifests: Mapped[list["ScanManifest"]] = relationship(
        order_by="ScanManifest.path", passive_deletes=True
    )


class ScanEvent(CreatedAt, Base):
    """Append-only log of what a scan actually did. Drives the progress UI."""

    __tablename__ = "scan_events"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    stage: Mapped[str] = mapped_column(String(32), nullable=False)
    level: Mapped[str] = mapped_column(String(8), nullable=False, default="info")
    message: Mapped[str] = mapped_column(Text, nullable=False)
    data: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)


class ScanManifest(UUIDPk, Base):
    """A dependency manifest, lockfile or container file found in a scan's source tree."""

    __tablename__ = "scan_manifests"

    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    path: Mapped[str] = mapped_column(String(1024), nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(32), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # manifest|lockfile|container
    tool: Mapped[str] = mapped_column(String(32), nullable=False)  # npm, pnpm, poetry, ...
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
