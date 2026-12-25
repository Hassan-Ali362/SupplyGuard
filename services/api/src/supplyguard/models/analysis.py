"""Dependency graph, advisories and findings attached to a scan snapshot."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Identity,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from supplyguard.models.base import Base, CreatedAt, UUIDPk


class Dependency(UUIDPk, Base):
    """One package version present in a scan (deduplicated across lockfiles), or a
    project root (`is_root`) that the graph starts from."""

    __tablename__ = "dependencies"
    __table_args__ = (
        UniqueConstraint(
            "scan_id",
            "ecosystem",
            "name",
            "version",
            "is_root",
            "is_local",
            name="uq_dependencies_node",
        ),
        Index("ix_dependencies_scan_name", "scan_id", "name"),
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ecosystem: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(214), nullable=False)
    version: Mapped[str] = mapped_column(String(128), nullable=False)
    purl: Mapped[str | None] = mapped_column(String(512))

    is_root: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Local workspace/file/link packages: part of the graph, never looked up in registries.
    is_local: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # The project's own code: roots and workspace members.
    first_party: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    is_direct: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Reachable only through development dependencies.
    dev_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    optional: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    depth: Mapped[int | None] = mapped_column(Integer)  # shortest distance from a root
    license: Mapped[str | None] = mapped_column(String(256))
    integrity: Mapped[str | None] = mapped_column(String(256))
    sources: Mapped[list[str]] = mapped_column(ARRAY(String), nullable=False, default=list)


class DependencyEdge(Base):
    __tablename__ = "dependency_edges"
    __table_args__ = (
        UniqueConstraint("parent_id", "child_id", name="uq_dependency_edges_pair"),
        Index("ix_dependency_edges_scan", "scan_id"),
        Index("ix_dependency_edges_child", "child_id"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    parent_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("dependencies.id", ondelete="CASCADE"), nullable=False
    )
    child_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("dependencies.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # prod|dev|optional|peer
    spec: Mapped[str | None] = mapped_column(String(256))  # the requested range


class Advisory(Base):
    """A public advisory as published by its source (OSV.dev). Global, not tenant data."""

    __tablename__ = "advisories"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # e.g. GHSA-…, MAL-…
    source: Mapped[str] = mapped_column(String(16), nullable=False, default="osv")
    aliases: Mapped[list[str]] = mapped_column(ARRAY(String), nullable=False, default=list)
    summary: Mapped[str | None] = mapped_column(Text)
    details: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)  # critical…low|unknown
    severity_source: Mapped[str | None] = mapped_column(String(64))
    cvss_vector: Mapped[str | None] = mapped_column(String(256))
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cwe_ids: Mapped[list[str]] = mapped_column(ARRAY(String), nullable=False, default=list)
    is_malicious: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    published: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    withdrawn: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    raw: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class Finding(UUIDPk, CreatedAt, Base):
    """An advisory matched to a package version present in a scan.

    Presence in the dependency tree is not proof that vulnerable code is reachable or
    exploitable in the application; the UI and API say so.
    """

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("dependency_id", "advisory_id", name="uq_findings_dep_advisory"),
        Index("ix_findings_scan_severity", "scan_id", "severity"),
        Index("ix_findings_org_created", "organization_id", "created_at"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    dependency_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("dependencies.id", ondelete="CASCADE"), nullable=False
    )
    advisory_id: Mapped[str] = mapped_column(ForeignKey("advisories.id"), nullable=False)
    kind: Mapped[str] = mapped_column(String(24), nullable=False)  # vulnerability|malicious
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    fixed_versions: Mapped[list[str]] = mapped_column(ARRAY(String), nullable=False, default=list)
    affected_ranges: Mapped[list[str]] = mapped_column(ARRAY(String), nullable=False, default=list)
    # Shortest dependency path from a project root, as "name@version" strings.
    example_path: Mapped[list[str]] = mapped_column(ARRAY(String), nullable=False, default=list)
    path_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    remediation: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    dependency: Mapped[Dependency] = relationship()
    advisory: Mapped[Advisory] = relationship()
