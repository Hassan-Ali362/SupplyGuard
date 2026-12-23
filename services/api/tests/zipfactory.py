"""Build ZIP archives in memory for tests, including deliberately malicious ones."""

import io
import stat
import zipfile


def build_zip(
    files: dict[str, bytes | str],
    symlinks: dict[str, str] | None = None,
    compression: int = zipfile.ZIP_DEFLATED,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, content in files.items():
            info = zipfile.ZipInfo(name)
            info.compress_type = compression
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            zf.writestr(info, content)
        for name, target in (symlinks or {}).items():
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, target)
    return buf.getvalue()


def sample_project() -> bytes:
    return build_zip(
        {
            "myapp/package.json": '{"name":"myapp","dependencies":{"lodash":"^4.17.20"}}',
            "myapp/package-lock.json": "{}",
            "myapp/src/index.ts": "export const x = 1;\n",
            "myapp/api/requirements.txt": "flask==2.0.0\n",
            "myapp/api/app.py": "print('hi')\n",
            "myapp/Dockerfile": "FROM node:20\n",
            "myapp/node_modules/lodash/package.json": "{}",
        }
    )
