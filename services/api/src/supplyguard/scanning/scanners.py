"""Secret, code and SBOM stages. The tools run in the isolated scanner container; here their
output is validated and stored. Each stage returns False when its results are missing or
incomplete, so the scan is reported as partial rather than clean."""

import json
from collections import Counter
from pathlib import Path
from typing import Any

from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from supplyguard.licensing import CATEGORIES, categorise
from supplyguard.logging import log
from supplyguard.models import CodeFinding, SbomComponent, Scan, ScanEvent, SecretFinding
from supplyguard.scanning.toolrunner import ToolResult, run_tool
from supplyguard.storage import get_storage, sbom_key

SBOM_FILES = {"cyclonedx": "cyclonedx.json", "spdx": "spdx.json"}
_MAX_FINDINGS = 5000
_MAX_COMPONENTS = 50_000
_MAX_SBOM_BYTES = 200 * 1024 * 1024
_LEVELS = ("high", "medium", "low")
HIDDEN_LINE = "[hidden: possible secret]"
_HEURISTIC_RULES = {"generic-api-key"}


def _event(db: Session, scan: Scan, stage: str, message: str, level: str = "info", **data: Any):
    db.add(ScanEvent(scan_id=scan.id, stage=stage, level=level, message=message, data=data))


def _text(value: Any, limit: int) -> str:
    """Bounded text without NUL, which Postgres rejects."""
    return str(value or "").replace("\x00", "")[:limit]


def _line(value: Any) -> int:
    return value if isinstance(value, int) and 0 <= value < 2**31 else 0


def _not_run(db: Session, scan: Scan, stage: str, result: ToolResult, meaning: str) -> bool:
    log.warning("scanner.no_result", scan_id=str(scan.id), stage=stage, reason=result.reason)
    scan.summary = {
        **(scan.summary or {}),
        stage: {"status": result.status, "reason": result.reason},
    }
    what = "is not running" if result.status == "unavailable" else "did not finish"
    _event(
        db,
        scan,
        stage,
        f"The scanner {what} ({result.reason}). {meaning}",
        level="error",
        reason=result.reason,
    )
    return False


def scan_secrets(db: Session, scan: Scan) -> bool:
    with run_tool("gitleaks", scan.id, scan.repository.name) as result:
        if result.status != "ok":
            return _not_run(
                db, scan, "secrets", result, "Secrets were not checked; some may be present."
            )
        raw = result.data.get("findings") or []
        total = max(_line(result.data.get("total")), len(raw))
    rows = [
        {
            "organization_id": scan.organization_id,
            "scan_id": scan.id,
            "rule_id": _text(f.get("rule_id"), 128),
            "description": _text(f.get("description"), 1000),
            "path": _text(f.get("path"), 1024),
            "start_line": _line(f.get("start_line")),
            "end_line": _line(f.get("end_line")),
            "entropy": f["entropy"] if isinstance(f.get("entropy"), int | float) else None,
            "confidence": "heuristic" if f.get("rule_id") in _HEURISTIC_RULES else "specific",
        }
        for f in raw[:_MAX_FINDINGS]
        if isinstance(f, dict)
    ]
    if rows:
        db.execute(insert(SecretFinding), rows)
    complete = total <= len(rows)
    files = len({r["path"] for r in rows})
    scan.summary = {
        **(scan.summary or {}),
        "secrets": {
            "status": "complete" if complete else "incomplete",
            "tool": "gitleaks",
            "version": result.version,
            "findings": total,
            "stored": len(rows),
            "files": files,
            "by_confidence": dict(Counter(r["confidence"] for r in rows)),
            "history_scanned": False,
        },
    }
    _event(
        db,
        scan,
        "secrets",
        f"Gitleaks {result.version}: {total} possible secrets in {files} files"
        if total
        else f"Gitleaks {result.version}: no secrets matched",
        findings=total,
    )
    if not complete:
        _event(db, scan, "secrets", f"Only the first {len(rows)} secrets were stored", level="warn")
    return complete


def _snippet(finding: dict[str, Any], secret_lines: set[tuple[str, int]]) -> list[str]:
    lines = finding.get("snippet")
    if not isinstance(lines, list):
        return []
    path, first = _text(finding.get("path"), 1024), _line(finding.get("start_line"))
    return [
        HIDDEN_LINE if (path, first + i) in secret_lines else _text(line, 200)
        for i, line in enumerate(lines[:6])
    ]


def scan_code(db: Session, scan: Scan) -> bool:
    """Runs after scan_secrets, whose results decide which excerpt lines are hidden."""
    with run_tool("semgrep", scan.id, scan.repository.name) as result:
        if result.status != "ok":
            return _not_run(db, scan, "code", result, "Source code was not checked for weaknesses.")
        data = result.data
    raw = data.get("findings") or []
    total = max(_line(data.get("total")), len(raw))
    secrets_checked = ((scan.summary or {}).get("secrets") or {}).get("status") == "complete"
    secret_lines = {
        (path, line)
        for path, start, end in db.execute(
            select(SecretFinding.path, SecretFinding.start_line, SecretFinding.end_line).where(
                SecretFinding.scan_id == scan.id
            )
        )
        for line in range(start, min(end, start + 10_000) + 1)
    }
    rows = [
        {
            "organization_id": scan.organization_id,
            "scan_id": scan.id,
            "rule_id": _text(f.get("rule_id"), 128),
            "title": _text(f.get("title"), 200),
            "message": _text(f.get("message"), 1000),
            "remediation": _text(f.get("remediation"), 1000),
            "severity": f["severity"] if f.get("severity") in _LEVELS else "medium",
            "confidence": f["confidence"] if f.get("confidence") in _LEVELS else "low",
            "cwe": _text(f.get("cwe"), 16) or None,
            "path": _text(f.get("path"), 1024),
            "start_line": _line(f.get("start_line")),
            "end_line": _line(f.get("end_line")),
            "snippet": _snippet(f, secret_lines) if secrets_checked else None,
        }
        for f in raw[:_MAX_FINDINGS]
        if isinstance(f, dict)
    ]
    if rows:
        db.execute(insert(CodeFinding), rows)
    scanned = _line(data.get("files_scanned"))
    skipped = _line(data.get("files_not_analysed_count"))
    partly = _line(data.get("files_partly_analysed_count"))
    complete = total <= len(rows) and not skipped
    by_severity = Counter(r["severity"] for r in rows)
    scan.summary = {
        **(scan.summary or {}),
        "code": {
            "status": "complete" if complete else "incomplete",
            "tool": "semgrep",
            "version": result.version,
            "findings": total,
            "stored": len(rows),
            "by_severity": {s: by_severity[s] for s in _LEVELS},
            "files_scanned": scanned,
            "files_not_analysed": skipped,
            "files_partly_analysed": partly,
            "languages": ["JavaScript", "TypeScript", "Python"],
        },
    }
    _event(
        db,
        scan,
        "code",
        f"Semgrep {result.version}: {total} possible weaknesses in {scanned} files scanned",
        findings=total,
        files=scanned,
    )
    if skipped or partly:
        _event(
            db,
            scan,
            "code",
            f"{skipped} files could not be analysed and {partly} only in part",
            level="warn",
            files=[_text(p, 1024) for p in (data.get("files_not_analysed") or [])[:50]],
        )
    return complete


def _licenses(component: dict[str, Any]) -> list[str]:
    found = []
    for entry in component.get("licenses") or []:
        if not isinstance(entry, dict):
            continue
        nested = entry.get("license")
        nested = nested if isinstance(nested, dict) else {}
        value = entry.get("expression") or nested.get("id") or nested.get("name")
        if value:
            found.append(_text(value, 512))
    return list(dict.fromkeys(found))[:20]


def _locations(component: dict[str, Any]) -> list[str]:
    paths = [
        _text(p.get("value"), 1024).lstrip("/")
        for p in component.get("properties") or []
        if isinstance(p, dict)
        and str(p.get("name")).startswith("syft:location:")
        and str(p.get("name")).endswith(":path")
    ]
    return list(dict.fromkeys(paths))[:20]


def read_components(document: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for c in document.get("components") or []:
        if not isinstance(c, dict) or not c.get("name") or c.get("type") == "file":
            continue
        group = _text(c.get("group"), 256)
        name = _text(c["name"], 512)
        purl = _text(c.get("purl"), 1024) or None
        licenses = _licenses(c)
        rows.append(
            {
                "name": _text(f"{group}/{name}" if group else name, 512),
                "version": _text(c.get("version"), 256) or None,
                "kind": _text(c.get("type") or "library", 32),
                "package_type": purl[4:].split("/", 1)[0][:32]
                if purl and purl.startswith("pkg:")
                else None,
                "purl": purl,
                "licenses": licenses,
                "license_category": categorise(licenses),
                "locations": _locations(c),
            }
        )
    return rows


def _load(path: Path) -> dict[str, Any] | None:
    try:
        if path.is_symlink() or path.stat().st_size > _MAX_SBOM_BYTES:
            return None
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def build_sbom(db: Session, scan: Scan, tool: str = "syft") -> bool:
    meaning = "No SBOM is available for this scan."
    with run_tool(tool, scan.id, scan.repository.name) as result:
        if result.status != "ok" or result.directory is None:
            return _not_run(db, scan, "sbom", result, meaning)
        documents = {f: _load(result.directory / n) for f, n in SBOM_FILES.items()}
        if any(d is None for d in documents.values()):
            return _not_run(db, scan, "sbom", ToolResult("failed", "unreadable_result"), meaning)
        storage = get_storage()
        for fmt, filename in SBOM_FILES.items():
            storage.put_file(
                sbom_key(str(scan.organization_id), str(scan.id), fmt), result.directory / filename
            )
    components = read_components(documents["cyclonedx"] or {})
    stored = components[:_MAX_COMPONENTS]
    if stored:
        db.execute(insert(SbomComponent), [{"scan_id": scan.id, **row} for row in stored])
    complete = len(stored) == len(components)
    by_category = Counter(c["license_category"] for c in components)
    scan.summary = {
        **(scan.summary or {}),
        "sbom": {
            "status": "complete" if complete else "incomplete",
            "tool": "syft",
            "version": result.version,
            "components": len(components),
            "stored": len(stored),
            "by_type": dict(Counter(c["package_type"] or "other" for c in components)),
            "by_license_category": {c: by_category[c] for c in CATEGORIES if by_category[c]},
        },
    }
    _event(
        db,
        scan,
        "sbom",
        f"Syft {result.version}: {len(components)} components (CycloneDX and SPDX saved)",
        components=len(components),
    )
    return complete
