import io
import zipfile
from pathlib import Path

import pytest

from supplyguard.ingestion import IngestionError
from supplyguard.ingestion.zip_safety import Limits, extract_zip, inspect_zip, safe_member_path
from tests.zipfactory import build_zip

LIMITS = Limits(
    max_entries=100,
    max_total_bytes=10 * 1024 * 1024,
    max_file_bytes=5 * 1024 * 1024,
    max_ratio=100,
    max_depth=20,
)


def _write(tmp_path: Path, data: bytes) -> Path:
    p = tmp_path / "a.zip"
    p.write_bytes(data)
    return p


@pytest.mark.parametrize(
    "name",
    [
        "../evil.txt",
        "a/../../evil.txt",
        "/etc/passwd",
        "C:/Windows/x",
        "c:evil",
        "a\\..\\..\\evil",
        "..\\evil",
        "ok/\x00.txt",
    ],
)
def test_malicious_names_rejected(name: str) -> None:
    with pytest.raises(IngestionError) as exc:
        safe_member_path(name, 20)
    assert exc.value.code == "archive_rejected"


def test_benign_names_normalised() -> None:
    assert str(safe_member_path("./a//b/c.txt", 20)) == "a/b/c.txt"
    assert safe_member_path("./", 20) is None
    assert str(safe_member_path("a\\b.txt", 20)) == "a/b.txt"


def test_traversal_archive_writes_nothing_outside(tmp_path: Path) -> None:
    archive = _write(tmp_path, build_zip({"ok.txt": "x", "../../escaped.txt": "pwned"}))
    with pytest.raises(IngestionError):
        extract_zip(archive, tmp_path / "out", LIMITS)
    assert not (tmp_path / "escaped.txt").exists()
    assert not (tmp_path.parent / "escaped.txt").exists()


def test_symlinks_are_skipped_not_created(tmp_path: Path) -> None:
    archive = _write(tmp_path, build_zip({"a/real.txt": "hi"}, symlinks={"a/link": "/etc/passwd"}))
    result = extract_zip(archive, tmp_path / "out", LIMITS)
    assert result.skipped == [("a/link", "symlink")]
    assert not (tmp_path / "out" / "link").exists()
    assert (tmp_path / "out" / "real.txt").read_text() == "hi"  # single root "a" stripped


def test_too_many_entries(tmp_path: Path) -> None:
    archive = _write(tmp_path, build_zip({f"f{i}.txt": "x" for i in range(101)}))
    with pytest.raises(IngestionError, match="entries"):
        inspect_zip(archive, LIMITS)


def test_zip_bomb_ratio_rejected(tmp_path: Path) -> None:
    # 4 MB of zeros compresses ~1000:1, above the 100:1 cap.
    archive = _write(tmp_path, build_zip({"bomb.bin": b"\0" * (4 * 1024 * 1024)}))
    with pytest.raises(IngestionError, match="compression ratio"):
        extract_zip(archive, tmp_path / "out", LIMITS)


def test_total_size_cap_on_declared_sizes(tmp_path: Path) -> None:
    files = {f"f{i}.bin": b"\0" * (3 * 1024 * 1024) for i in range(4)}  # 12 MB > 10 MB
    archive = _write(tmp_path, build_zip(files, compression=zipfile.ZIP_STORED))
    with pytest.raises(IngestionError, match="uncompressed size"):
        inspect_zip(archive, LIMITS)


def test_lying_header_is_caught_on_actual_bytes(tmp_path: Path) -> None:
    """A central directory that under-declares a file's size must not bypass the caps."""
    data = bytearray(build_zip({"big.txt": b"A" * 5000}, compression=zipfile.ZIP_STORED))
    # Patch the central directory's uncompressed-size field (offset 24 in the record).
    cd = data.rfind(b"PK\x01\x02")
    data[cd + 24 : cd + 28] = (10).to_bytes(4, "little")
    archive = _write(tmp_path, bytes(data))
    with pytest.raises(IngestionError):
        extract_zip(archive, tmp_path / "out", LIMITS)


def test_duplicate_entries_rejected(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf, pytest.warns(UserWarning):
        zf.writestr("dup.txt", "one")
        zf.writestr("dup.txt", "two")
    with pytest.raises(IngestionError, match="duplicate"):
        inspect_zip(_write(tmp_path, buf.getvalue()), LIMITS)


def test_encrypted_entries_rejected(tmp_path: Path) -> None:
    data = bytearray(build_zip({"secret.txt": "x"}, compression=zipfile.ZIP_STORED))
    cd = data.rfind(b"PK\x01\x02")
    data[cd + 8] |= 0x1  # general purpose flag bit 0 = encrypted
    with pytest.raises(IngestionError, match="encrypted"):
        inspect_zip(_write(tmp_path, bytes(data)), LIMITS)


def test_not_a_zip(tmp_path: Path) -> None:
    with pytest.raises(IngestionError, match="not a valid ZIP"):
        inspect_zip(_write(tmp_path, b"hello world"), LIMITS)


def test_root_not_stripped_when_files_at_top_level(tmp_path: Path) -> None:
    archive = _write(tmp_path, build_zip({"README.md": "x", "src/a.py": "y"}))
    result = extract_zip(archive, tmp_path / "out", LIMITS)
    assert result.stripped_root is None
    assert (tmp_path / "out" / "src" / "a.py").exists()
    assert result.file_count == 2
