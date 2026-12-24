"""Runs the real tools on a generated source tree. Run inside the scanner image:

    docker run --rm --network none --read-only --tmpfs /tmp \
      -v "$PWD/services/scanner:/opt/scanner:ro" supplyguard-scanner:dev \
      python /opt/scanner/selftest.py
"""

import json
import os
import random
import string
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

assert run("gitleaks", "../../etc")[0]["reason"] == "invalid_request"
assert run("gitleaks", str(uuid.uuid4()))[0]["reason"] == "source_missing"
assert run("sh")[0]["reason"] == "invalid_request"
print("scanner self-test passed", versions)
