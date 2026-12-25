"""Defensive ZIP handling for untrusted archives.

Threats handled:
- Path traversal ("../", absolute paths, drive letters, backslash tricks, NUL bytes).
- Symlinks and special files: never created; skipped and reported.
- ZIP bombs: entry-count cap, per-file and total size caps enforced on bytes actually
  decompressed (headers are not trusted), and a compression-ratio cap.
- Overlapping or duplicate entries: duplicates rejected. CPython's zipfile rejects
  overlapping entries and CRC mismatches.
- Encrypted entries: rejected (cannot be scanned).
Nested archives are stored as ordinary files and are never recursively extracted.
"""

import os
import re
import stat
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from supplyguard.config import Settings
from supplyguard.ingestion import IngestionError

_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_CHUNK = 1024 * 1024
# Ratio checks only apply above this size; tiny highly-compressible files are normal.
_RATIO_MIN_BYTES = 1024 * 1024


@dataclass(frozen=True)
class Limits:
    max_entries: int
    max_total_bytes: int
    max_file_bytes: int
    max_ratio: int
    max_depth: int

    @classmethod
    def from_settings(cls, s: Settings) -> "Limits":
        return cls(
            max_entries=s.max_archive_entries,
            max_total_bytes=s.max_extracted_bytes,
            max_file_bytes=s.max_file_bytes,
            max_ratio=s.max_compression_ratio,
            max_depth=s.max_path_depth,
        )


@dataclass
class ExtractionResult:
    file_count: int = 0
    total_bytes: int = 0
    stripped_root: str | None = None
    skipped: list[tuple[str, str]] = field(default_factory=list)


def _reject(message: str) -> IngestionError:
    return IngestionError("archive_rejected", message)


def safe_member_path(raw_name: str, max_depth: int) -> PurePosixPath | None:
    """Return a safe relative path for an entry, None for entries to ignore ('.'),
    or raise if the name is malicious."""
    if "\x00" in raw_name:
        raise _reject("Archive entry name contains a NUL byte")
    name = raw_name.replace("\\", "/")
    if name.startswith("/") or _DRIVE_RE.match(name):
        raise _reject(f"Archive entry uses an absolute path: {raw_name[:200]!r}")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise _reject(f"Archive entry escapes the extraction directory: {raw_name[:200]!r}")
    if not parts:
        return None
    if len(parts) > max_depth:
        raise _reject("Archive entry is nested too deeply")
    if any(len(p.encode()) > 255 for p in parts):
        raise _reject("Archive entry has a path component longer than 255 bytes")
    return PurePosixPath(*parts)


def _unix_mode(info: zipfile.ZipInfo) -> int:
    return (info.external_attr >> 16) & 0xFFFF


def _is_special(info: zipfile.ZipInfo) -> str | None:
    mode = _unix_mode(info)
    # No Unix metadata, or permission bits only (common: many tools omit the file type),
    # means an ordinary file or directory.
    if info.create_system != 3 or stat.S_IFMT(mode) == 0:
        return None
    if stat.S_ISLNK(mode):
        return "symlink"
    if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
        return "special file"
    return None


def _open_zip(path: Path) -> zipfile.ZipFile:
    try:
        return zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        raise _reject("File is not a valid ZIP archive") from exc
    except OSError as exc:
        raise _reject("Archive could not be read") from exc


Plan = list[tuple[zipfile.ZipInfo, PurePosixPath]]


def _plan(zf: zipfile.ZipFile, limits: Limits) -> tuple[Plan, list[tuple[str, str]]]:
    """Validate every entry up front (from the central directory) and return the entries
    to extract, in archive order, plus the entries deliberately skipped."""
    infos = zf.infolist()
    if len(infos) > limits.max_entries:
        raise _reject(f"Archive has {len(infos)} entries; the limit is {limits.max_entries}")

    plan: Plan = []
    skipped: list[tuple[str, str]] = []
    seen: set[PurePosixPath] = set()
    declared_total = 0
    for info in infos:
        rel = safe_member_path(info.filename, limits.max_depth)
        if rel is None:
            continue
        if info.flag_bits & 0x1:
            raise _reject("Archive contains encrypted entries, which cannot be scanned")
        if (reason := _is_special(info)) is not None:
            skipped.append((str(rel), reason))
            continue
        if rel in seen:
            raise _reject(f"Archive contains duplicate entries for {str(rel)[:200]!r}")
        seen.add(rel)
        if not info.is_dir():
            if info.file_size > limits.max_file_bytes:
                raise _reject(f"{str(rel)[:200]!r} exceeds the per-file size limit")
            declared_total += info.file_size
        plan.append((info, rel))
    if declared_total > limits.max_total_bytes:
        raise _reject("Archive's uncompressed size exceeds the limit")
    return plan, skipped


def _common_root(plan: Plan) -> str | None:
    """If every entry sits under one top-level directory (e.g. GitHub zipballs, or a
    zipped project folder), return it so it can be stripped."""
    roots = {rel.parts[0] for _, rel in plan}
    if len(roots) != 1:
        return None
    root = next(iter(roots))
    has_nested = any(len(rel.parts) > 1 for _, rel in plan)
    only_dir_at_root = all(len(rel.parts) > 1 or info.is_dir() for info, rel in plan)
    return root if has_nested and only_dir_at_root else None


def inspect_zip(path: Path, limits: Limits) -> int:
    """Cheap structural validation at upload time (no decompression). Returns entry count."""
    with _open_zip(path) as zf:
        plan, _ = _plan(zf, limits)
        if not any(not info.is_dir() for info, _ in plan):
            raise _reject("Archive contains no files")
        return len(plan)


def read_texts(
    path: Path, limits: Limits, wanted: Callable[[str], bool], max_bytes: int = 1024 * 1024
) -> dict[str, str]:
    """Small text files of a stored archive, by the path they have in the scan."""
    out: dict[str, str] = {}
    with _open_zip(path) as zf:
        plan, _ = _plan(zf, limits)
        root = _common_root(plan)
        for info, rel in plan:
            name = str(PurePosixPath(*rel.parts[1:]) if root else rel)
            if info.is_dir() or info.file_size > max_bytes or not wanted(name):
                continue
            with zf.open(info) as handle:
                data = handle.read(max_bytes + 1)
            if len(data) > max_bytes or len(out) >= 2000:
                continue
            try:
                out[name] = data.decode("utf-8")
            except UnicodeDecodeError:
                continue
    return out


def extract_zip(path: Path, dest: Path, limits: Limits) -> ExtractionResult:
    """Extract into `dest` (which must not exist). Enforces all limits on actual bytes."""
    dest.mkdir(parents=True, exist_ok=False)
    dest_root = dest.resolve()
    result = ExtractionResult()

    with _open_zip(path) as zf:
        plan, result.skipped = _plan(zf, limits)
        root = _common_root(plan)
        result.stripped_root = root

        for info, rel in plan:
            if root is not None:
                if len(rel.parts) == 1:
                    continue  # the root directory itself
                rel = PurePosixPath(*rel.parts[1:])
            target = (dest_root / rel).resolve()
            if not target.is_relative_to(dest_root):  # defence in depth
                raise _reject("Archive entry escapes the extraction directory")

            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue

            target.parent.mkdir(parents=True, exist_ok=True)
            written = _extract_member(zf, info, target, limits, result.total_bytes)
            result.total_bytes += written
            result.file_count += 1

    return result


def _extract_member(
    zf: zipfile.ZipFile, info: zipfile.ZipInfo, target: Path, limits: Limits, total_so_far: int
) -> int:
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    written = 0
    try:
        fd = os.open(target, flags, 0o640)
    except FileExistsError as exc:
        raise _reject(
            f"Archive entry collides with another entry: {info.filename[:200]!r}"
        ) from exc
    try:
        with os.fdopen(fd, "wb") as out, zf.open(info) as src:
            while chunk := src.read(_CHUNK):
                written += len(chunk)
                if written > limits.max_file_bytes or written > info.file_size:
                    raise _reject(
                        f"{info.filename[:200]!r} decompresses beyond its declared or allowed size"
                    )
                if total_so_far + written > limits.max_total_bytes:
                    raise _reject("Archive's uncompressed size exceeds the limit")
                if written > _RATIO_MIN_BYTES and written > limits.max_ratio * max(
                    info.compress_size, 1
                ):
                    raise _reject(f"{info.filename[:200]!r} has a suspicious compression ratio")
                out.write(chunk)
    except zipfile.BadZipFile as exc:
        raise _reject(f"Archive is corrupt ({exc})") from exc
    except (NotImplementedError, RuntimeError) as exc:  # unsupported compression, encryption
        raise _reject(f"Archive entry cannot be extracted: {info.filename[:200]!r}") from exc
    return written
