"""Receive a ZIP upload into storage: stream with a size cap, hash, validate structure."""

import hashlib
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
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
    limits = Limits.from_settings(get_settings())
    return _store(
        stream,
        organization_id,
        get_settings().max_upload_bytes,
        lambda head: head.startswith(_ZIP_MAGIC),
        ("not_a_zip", "The uploaded file is not a ZIP archive"),
        lambda path: inspect_zip(path, limits),
    )


def store_image_upload(stream: BinaryIO, organization_id: uuid.UUID) -> StoredArchive:
    """An image exported with `docker save`: a plain tar file."""
    from supplyguard.scanning.containers import read_image_config

    return _store(
        stream,
        organization_id,
        get_settings().max_image_bytes,
        lambda head: head[257:262] == b"ustar",
        ("not_an_image", "The uploaded file is not a tar archive as written by `docker save`"),
        read_image_config,
    )


def _store(
    stream: BinaryIO,
    organization_id: uuid.UUID,
    max_bytes: int,
    is_format: Callable[[bytes], bool],
    wrong_format: tuple[str, str],
    inspect: Callable[[Path], object],
) -> StoredArchive:
    storage = get_storage()
    tmp = storage.temp_dir() / f"upload-{uuid.uuid4().hex}"
    digest = hashlib.sha256()
    size = 0
    try:
        with tmp.open("wb") as out:
            first = True
            while chunk := stream.read(_CHUNK):
                if first:
                    if not is_format(chunk):
                        raise IngestionError(*wrong_format)
                    first = False
                size += len(chunk)
                if size > max_bytes:
                    raise IngestionError(
                        "upload_too_large",
                        f"Archives are limited to {max_bytes // (1024 * 1024)} MB",
                    )
                digest.update(chunk)
                out.write(chunk)
        if size == 0:
            raise IngestionError("empty_upload", "The uploaded file is empty")

        inspect(tmp)

        key = archive_key(str(organization_id), digest.hexdigest())
        if storage.exists(key):
            tmp.unlink()
        else:
            storage.put_file(key, tmp)
        return StoredArchive(key=key, sha256=digest.hexdigest(), size=size)
    finally:
        tmp.unlink(missing_ok=True)
