"""Results from the isolated scanner tools, attached to a scan snapshot."""

import uuid

from sqlalchemy import Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from supplyguard.models.base import Base, UUIDPk


class SecretFinding(UUIDPk, Base):
    """A possible hardcoded secret: where it is, never what it is. The value is redacted
    inside the scanner and is not available to store."""

    __tablename__ = "secret_findings"
    __table_args__ = (Index("ix_secret_findings_scan", "scan_id", "path"),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    path: Mapped[str] = mapped_column(String(1024), nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, nullable=False)
    end_line: Mapped[int] = mapped_column(Integer, nullable=False)
    entropy: Mapped[float | None] = mapped_column(Float)
    # specific: the rule matches a provider's own format; heuristic: a generic pattern.
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)


class CodeFinding(UUIDPk, Base):
    """A possible weakness in the source code, matched by one of SupplyGuard's rules."""

    __tablename__ = "code_findings"
    __table_args__ = (Index("ix_code_findings_scan", "scan_id", "severity"),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)  # high|medium|low
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)  # high|medium|low
    cwe: Mapped[str | None] = mapped_column(String(16))
    path: Mapped[str] = mapped_column(String(1024), nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, nullable=False)
    end_line: Mapped[int] = mapped_column(Integer, nullable=False)
    # Matched lines, with possible secrets hidden. Null if secrets could not be checked.
    snippet: Mapped[list[str] | None] = mapped_column(ARRAY(Text))


class ContainerFinding(UUIDPk, Base):
    """A risky setting in a Dockerfile, Compose file or image. Kept apart from findings in
    source code and dependencies."""

    __tablename__ = "container_findings"
    __table_args__ = (Index("ix_container_findings_scan", "scan_id", "severity"),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)  # high|medium|low
    path: Mapped[str] = mapped_column(String(1024), nullable=False)
    line: Mapped[int] = mapped_column(Integer, nullable=False)  # 0: the image itself


class SbomComponent(UUIDPk, Base):
    """A component from the scan's CycloneDX SBOM. The documents are in object storage."""

    __tablename__ = "sbom_components"
    __table_args__ = (Index("ix_sbom_components_scan_name", "scan_id", "name"),)

    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(512), nullable=False)
    version: Mapped[str | None] = mapped_column(String(256))
    kind: Mapped[str] = mapped_column(String(32), nullable=False)  # CycloneDX component type
    package_type: Mapped[str | None] = mapped_column(String(32))  # from the purl: npm, pypi…
    purl: Mapped[str | None] = mapped_column(String(1024))
    licenses: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, default=list)
    license_category: Mapped[str] = mapped_column(String(24), nullable=False)
    locations: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, default=list)
