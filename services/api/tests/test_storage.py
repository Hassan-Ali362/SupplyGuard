import errno
import os
from pathlib import Path

import pytest

from supplyguard.storage import LocalStorage


def test_put_file_across_filesystems(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Workspaces and storage are separate Docker volumes; a plain rename fails there."""
    storage = LocalStorage(tmp_path / "storage")
    source = tmp_path / "workspace" / "a.zip"
    source.parent.mkdir()
    source.write_bytes(b"PK\x03\x04data")

    real_replace = os.replace

    def replace(src, dst):  # noqa: ANN001, ANN202
        if Path(src).parent != Path(dst).parent:  # simulate a cross-device move
            raise OSError(errno.EXDEV, "Invalid cross-device link")
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", replace)
    storage.put_file("archives/org/abc.zip", source)

    assert storage.local_path("archives/org/abc.zip").read_bytes() == b"PK\x03\x04data"
    assert not source.exists()
    assert list((tmp_path / "storage" / "archives" / "org").iterdir()) == [
        storage.local_path("archives/org/abc.zip")
    ]  # no staging file left behind


@pytest.mark.parametrize("key", ["../x", "a/../../x", "/abs", "UPPER", "a b"])
def test_rejects_unsafe_keys(tmp_path: Path, key: str) -> None:
    with pytest.raises(ValueError):
        LocalStorage(tmp_path).local_path(key)
