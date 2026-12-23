import re
import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from supplyguard.models import Role, ScanStatus, SourceType

_NAME_RE = re.compile(r"^[\w .@/()+-]{1,200}$")


def _validate_repo_name(value: str) -> str:
    value = value.strip()
    if not _NAME_RE.match(value):
        raise ValueError("Use letters, numbers, spaces and . _ - / @ ( ) + only (max 200)")
    return value


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---- auth -------------------------------------------------------------------


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    display_name: str = Field(min_length=1, max_length=120)

    @field_validator("display_name")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Display name is required")
        return v


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class OrgOut(ORM):
    id: uuid.UUID
    name: str
    slug: str


class MembershipOut(BaseModel):
    organization: OrgOut
    role: Role


class UserOut(ORM):
    id: uuid.UUID
    email: str
    display_name: str


class MeOut(BaseModel):
    user: UserOut
    memberships: list[MembershipOut]


# ---- repositories & scans ---------------------------------------------------


class GitHubImportIn(BaseModel):
    url: str = Field(min_length=1, max_length=500)
    name: str | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, v: str | None) -> str | None:
        return _validate_repo_name(v) if v else None


def validate_repo_name(value: str) -> str:
    return _validate_repo_name(value)


class ScanBrief(ORM):
    id: uuid.UUID
    status: ScanStatus
    current_stage: str | None
    stages_total: int
    stages_done: int
    source_ref: str | None
    commit_sha: str | None
    error_code: str | None
    error_message: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class RepositoryOut(ORM):
    id: uuid.UUID
    name: str
    source_type: SourceType
    github_owner: str | None
    github_repo: str | None
    github_ref: str | None
    created_at: datetime
    latest_scan: ScanBrief | None = None


class RepositoryDetail(RepositoryOut):
    scans: list[ScanBrief]


class CreatedOut(BaseModel):
    repository: RepositoryOut
    scan: ScanBrief


class ScanEventOut(ORM):
    id: int
    stage: str
    level: str
    message: str
    data: dict[str, Any]
    created_at: datetime


class ManifestOut(ORM):
    path: str
    ecosystem: str
    kind: str
    tool: str
    size_bytes: int


class RepositoryRef(ORM):
    id: uuid.UUID
    name: str
    source_type: SourceType


class ScanDetail(ScanBrief):
    repository: RepositoryRef
    archive_sha256: str | None
    archive_bytes: int | None
    file_count: int | None
    extracted_bytes: int | None
    summary: dict[str, Any]
    events: list[ScanEventOut]
    manifests: list[ManifestOut]


class OverviewOut(BaseModel):
    repositories: int
    scans_total: int
    scans_by_status: dict[str, int]
    ecosystems_detected: list[str]
    recent_scans: list[dict[str, Any]]
