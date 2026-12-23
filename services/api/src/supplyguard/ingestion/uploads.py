"""Receive a ZIP upload into storage: stream with a size cap, hash, validate structure."""

import hashlib
import uuid
from dataclasses import dataclass
from typing import BinaryIO

from supplyguard.config import get_settings
from supplyguard.ingestion import IngestionError
from supplyguard.ingestion.zip_safety import Limits, inspect_zip
from supplyguard.storage import archive_key, get_storage

_ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06")  # local file header; empty-archive EOCD
_CHUNK = 1024 * 1024


@dataclass(frozen=True)
class StoredArchive:
    key: str
    sha256: str
    size: int


def store_zip_upload(stream: BinaryIO, organization_id: uuid.UUID) -> StoredArchive:
    settings = get_settings()
    storage = get_storage()
    tmp = storage.temp_dir() / f"upload-{uuid.uuid4().hex}.zip"
    digest = hashlib.sha256()
    size = 0
    try:
        with tmp.open("wb") as out:
            first = True
            while chunk := stream.read(_CHUNK):
                if first:
                    if not chunk.startswith(_ZIP_MAGIC):
                        raise IngestionError("not_a_zip", "The uploaded file is not a ZIP archive")
                    first = False
                size += len(chunk)
                if size > settings.max_upload_bytes:
                    raise IngestionError(
                        "upload_too_large",
                        f"Archives are limited to {settings.max_upload_bytes // (1024 * 1024)} MB",
                    )
                digest.update(chunk)
                out.write(chunk)
        if size == 0:
            raise IngestionError("empty_upload", "The uploaded file is empty")

        inspect_zip(tmp, Limits.from_settings(settings))

        key = archive_key(str(organization_id), digest.hexdigest())
        if storage.exists(key):
            tmp.unlink()
        else:
            storage.put_file(key, tmp)
        return StoredArchive(key=key, sha256=digest.hexdigest(), size=size)
    finally:
        tmp.unlink(missing_ok=True)
