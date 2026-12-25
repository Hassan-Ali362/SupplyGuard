import uuid
from typing import Any

from sqlalchemy import ForeignKey, Index, Integer, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from supplyguard.models.analysis import Dependency
from supplyguard.models.base import Base, CreatedAt, UUIDPk


class PackageAssessment(UUIDPk, CreatedAt, Base):
    """What package metadata says about how trustworthy a package version is. Only stored
    if there is something to say; the scan's summary counts the rest."""

    __tablename__ = "package_assessments"
    __table_args__ = (Index("ix_package_assessments_scan_level", "scan_id", "level"),)

    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    dependency_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("dependencies.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    level: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[str] = mapped_column(String(8), nullable=False)
    points: Mapped[int] = mapped_column(Integer, nullable=False)
    model: Mapped[str] = mapped_column(String(32), nullable=False)
    signals: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    note: Mapped[str | None] = mapped_column(String(200))  # why it is unknown

    dependency: Mapped[Dependency] = relationship()
