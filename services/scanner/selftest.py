"""Runs the real tools on a generated source tree. Run inside the scanner image:

    docker run --rm --network none --read-only --tmpfs /tmp \
      -v "$PWD/services/scanner:/opt/scanner:ro" supplyguard-scanner:dev \
      python3 /opt/scanner/selftest.py
"""

import hashlib
import io
import json
import os
import random
import string
import subprocess
import tarfile
import tempfile
import uuid
from pathlib import Path

root = Path(tempfile.mkdtemp())
os.environ["SCANNER_JOBS_ROOT"] = str(root / "jobs")
os.environ["SCANNER_WORKSPACE_ROOT"] = str(root / "ws")

import runner  # noqa: E402

runner.HOME = Path(__file__).parent
scan_id = str(uuid.uuid4())
src = root / "ws" / scan_id / "src"
(src / "app").mkdir(parents=True)

# Tokens are generated, so this repository contains none.
rng = random.Random(7)
tokens = [
    "ghp_" + "".join(rng.choices(string.ascii_letters + string.digits, k=36)) for _ in range(2)
]
(src / "app/a.js").write_text(
    f'const a = 1;\nconst t = "{tokens[0]}";\nconst u = "{tokens[1]}"; // gitleaks:allow\n'
)
# A scanned repository must not be able to switch detection off.
(src / ".gitleaksignore").write_text("app/a.js:github-pat:2\nsrc/app/a.js:github-pat:2\n")
(src / ".gitleaks.toml").write_text('title = "none"\n')
(src / "app/b.js").write_text(
    "function f(req, res) {\n  // nosemgrep\n  eval(req.query.x); // nosemgrep\n}\n"
)
(src / "app/tests").mkdir()  # skipped by Semgrep's default ignore list
(src / "app/tests/c.py").write_text("import pickle\npickle.loads(x)\n")
(src / "node_modules/x").mkdir(parents=True)
(src / "node_modules/x/d.js").write_text("function f(req) { eval(req.query.x); }\n")
(src / ".semgrepignore").write_text("*\n")
(src / ".gitignore").write_text("*\n")
(src / ".syft.yaml").write_text("exclude: ['**/*']\n")
lock = {
    "name": "p",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "packages": {
        "": {"name": "p", "version": "1.0.0"},
        "node_modules/lodash": {"version": "4.17.20", "license": "MIT"},
        "node_modules/mocha": {"version": "9.0.0", "dev": True, "license": "MIT"},
    },
}
(src / "package-lock.json").write_text(json.dumps(lock))
(src / "requirements.txt").write_text("requests==2.31.0\n")

versions = runner.tool_versions()


def run(tool: str, scan: str = scan_id) -> tuple[dict, Path]:
    job = uuid.uuid4().hex
    runner.handle(job, {"tool": tool, "scan_id": scan, "name": "self-test"}, versions)
    out = runner.JOBS / "out" / job
    return json.loads((out / "result.json").read_text()), out


result, out = run("gitleaks")
assert result["status"] == "ok", result
assert [(f["path"], f["start_line"]) for f in result["findings"]] == [
    ("app/a.js", 2),
    ("app/a.js", 3),
], result
everything = "".join(p.read_text() for p in out.iterdir())
assert not any(t in everything for t in tokens), "raw secret in scanner output"

result, out = run("syft")
assert result["status"] == "ok", result
bom_text, spdx_text = (out / "cyclonedx.json").read_text(), (out / "spdx.json").read_text()
assert str(root) not in bom_text + spdx_text, "internal path in SBOM"
found = {c["name"]: c for c in json.loads(bom_text)["components"] if c["type"] != "file"}
assert {"lodash", "mocha", "requests"} <= set(found), sorted(found)
assert found["lodash"]["licenses"] == [{"license": {"id": "MIT"}}], found["lodash"]
assert json.loads(spdx_text)["spdxVersion"].startswith("SPDX-")

result, out = run("semgrep")
assert result["status"] == "ok", result
found_code = {(f["rule_id"], f["path"], f["start_line"]) for f in result["findings"]}
assert found_code == {
    ("js-code-injection", "app/b.js", 3),
    ("py-insecure-deserialization", "app/tests/c.py", 2),
}, result
assert result["findings"][0]["snippet"] == ["  eval(req.query.x); // nosemgrep"], result
assert not result["files_not_analysed"], result

# Every rule against its vulnerable and safe examples.
tests = Path(__file__).parent / "rule_tests"
rules = subprocess.run(
    ["semgrep", "scan", "--test", f"--config={runner.HOME / 'rules'}", str(tests)],
    env=runner._ENV,
    cwd="/tmp",
    capture_output=True,
    text=True,
)
assert rules.returncode == 0, rules.stdout + rules.stderr
defined = {
    line.split("id:")[1].strip()
    for file in (runner.HOME / "rules").glob("*.yml")
    for line in file.read_text().splitlines()
    if line.startswith("  - id:")
}
examples = "".join(file.read_text() for file in tests.iterdir())
for rule in defined:
    assert f"ruleid: {rule}\n" in examples and f"ok: {rule}\n" in examples, rule

# An exported image: a manifest, its settings and one layer.
def tar_of(files: dict[str, bytes]) -> bytes:
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tar:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    return data.getvalue()


layer = tar_of(
    {
        "etc/os-release": b'ID=alpine\nVERSION_ID=3.22.1\nPRETTY_NAME="Alpine Linux v3.22"\n',
        "lib/apk/db/installed": b"P:libcrypto3\nV:3.5.1-r0\nA:x86_64\no:openssl\n\n",
    }
)
digest = hashlib.sha256(layer).hexdigest()
settings = {
    "architecture": "amd64",
    "os": "linux",
    "config": {},
    "rootfs": {"type": "layers", "diff_ids": [f"sha256:{digest}"]},
}
manifest = [{"Config": "c.json", "RepoTags": ["acme/app:1"], "Layers": ["l.tar"]}]
(src.parent / "image.tar").write_bytes(
    tar_of(
        {
            "manifest.json": json.dumps(manifest).encode(),
            "c.json": json.dumps(settings).encode(),
            "l.tar": layer,
        }
    )
)
result, out = run("syft-image")
assert result["status"] == "ok", result
found = {
    c["name"]: c
    for c in json.loads((out / "cyclonedx.json").read_text())["components"]
    if c["type"] != "file"
}
assert "upstream=openssl" in found["libcrypto3"]["purl"], found
assert "distro=alpine-3.22" in found["libcrypto3"]["purl"], found
assert not (runner.JOBS / "tmp").exists()

assert run("gitleaks", "../../etc")[0]["reason"] == "invalid_request"
assert run("gitleaks", str(uuid.uuid4()))[0]["reason"] == "source_missing"
assert run("sh")[0]["reason"] == "invalid_request"
print("scanner self-test passed", versions, len(defined), "rules")
