"""A Markdown report of a scan. The facts come from the database, never from a model; an AI
commentary can be added and is marked as such."""

import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from supplyguard.analyst.evidence import _finding_groups, clean, package_advice
from supplyguard.models import (
    AnalystAnswer,
    CodeFinding,
    ContainerFinding,
    Dependency,
    PackageAssessment,
    Repository,
    Scan,
    SecretFinding,
)

_MAX_ROWS = 100


def _md(value: Any, limit: int = 160) -> str:
    """Outside text inside a table cell: no markup, no links."""
    return re.sub(r"([\\`*_{}\[\]<>()#|!~])", r"\\\1", clean(str(value), limit) or "")


def _table(head: list[str], rows: list[list[str]], total: int) -> list[str]:
    out = [f"| {' | '.join(head)} |", f"|{'---|' * len(head)}"]
    out += [f"| {' | '.join(r)} |" for r in rows]
    if total > len(rows):
        out += ["", f"{total - len(rows)} more are not listed here."]
    return [*out, ""]


def build(db: Session, scan: Scan, commentary: AnalystAnswer | None) -> str:
    repo = db.get_one(Repository, scan.repository_id)
    s = scan.summary or {}
    risk, deps, vulns = (s.get(k) or {} for k in ("risk", "dependencies", "vulnerabilities"))
    score = risk.get("score")
    at_least = "at least " if risk.get("coverage") == "lower_bound" else ""
    lines = [
        f"# Security report: {_md(repo.name)}",
        "",
        f"- Scan: `{scan.id}`, {scan.created_at:%Y-%m-%d %H:%M} UTC, status {scan.status}",
        *([f"- Commit: `{scan.commit_sha}`"] if scan.commit_sha else []),
        "- Dependency risk score: "
        + (f"{at_least}{score} of 100 ({risk.get('rating')})" if score is not None else "unknown"),
        f"- Packages: {deps.get('total', 0)}, of which {deps.get('direct', 0)} direct",
        f"- Vulnerability check: {vulns.get('status', 'not run')}"
        + (f" on {vulns['checked_at'][:10]}" if vulns.get("checked_at") else ""),
        "",
    ]
    if commentary is not None:
        # Model text: keep headings, lists and bold, but no links, remote images or HTML.
        text = re.sub(r"(?m)^#", "##", commentary.answer)
        text = re.sub(r"([\[\]])", r"\\\1", text).replace("<", "&lt;")
        cited = set(re.findall(r"\bE\d+\b", commentary.answer))
        facts = [f for f in commentary.evidence if f["id"] in cited]
        lines += [
            "## AI commentary",
            "",
            f"_Written by {_md(commentary.model)} from the facts of this scan. It can be wrong; "
            "the sections below come from the scanners._",
            "",
            text,
            "",
            *(["Facts it refers to:", ""] if facts else []),
            *(f"- {f['id']}: {_md(f['title'])}" for f in facts),
            "",
        ]

    groups = _finding_groups(db, scan.id)
    lines += ["## Vulnerable packages", ""]
    if groups:
        rows = []
        for dep, found in groups[:_MAX_ROWS]:
            worst = min(
                (f.severity for f, _ in found),
                key=lambda x: ["critical", "high", "medium", "low", "unknown"].index(x),
            )
            malicious = any(f.kind == "malicious" for f, _ in found)
            ids = [f.advisory_id for f, _ in found]
            rows.append(
                [
                    _md(f"{dep.name}@{dep.version}"),
                    "malicious" if malicious else worst,
                    "direct" if dep.is_direct else "transitive",
                    "development" if dep.dev_only else "production",
                    ", ".join(ids[:4]) + (f" and {len(ids) - 4} more" if len(ids) > 4 else ""),
                    _md(package_advice(dep, found), 200),
                ]
            )
        lines += _table(
            ["Package", "Worst", "Kind", "Use", "Advisories", "Suggested by rules"],
            rows,
            len(groups),
        )
        lines += [
            "A listed advisory means that the version is present, not that the vulnerable code "
            "is reachable.",
            "",
        ]
    elif vulns.get("status") == "complete":
        lines += ["No known advisory matched the packages that were checked.", ""]
    else:
        lines += ["The check did not complete, so nothing can be concluded.", ""]

    trust = db.execute(
        select(PackageAssessment, Dependency)
        .join(Dependency, Dependency.id == PackageAssessment.dependency_id)
        .where(
            PackageAssessment.scan_id == scan.id,
            PackageAssessment.level.in_(("confirmed", "strong", "potential")),
        )
        .order_by(PackageAssessment.points.desc(), Dependency.name)
    ).all()
    lines += ["## Package trust", ""]
    if trust:
        lines += _table(
            ["Package", "Level", "Confidence", "Signs"],
            [
                [
                    _md(f"{d.name}@{d.version}"),
                    a.level,
                    a.confidence,
                    _md("; ".join(x["title"] for x in a.signals if x["points"]), 200),
                ]
                for a, d in trust[:_MAX_ROWS]
            ],
            len(trust),
        )
    else:
        checked = "packages" in s
        lines += ["No package stood out." if checked else "Not checked in this scan.", ""]

    secrets = db.scalars(select(SecretFinding).where(SecretFinding.scan_id == scan.id)).all()
    lines += ["## Possible secrets", ""]
    if secrets:
        lines += _table(
            ["File", "Line", "Rule"],
            [[_md(x.path), str(x.start_line), _md(x.rule_id)] for x in secrets[:_MAX_ROWS]],
            len(secrets),
        )
    else:
        done = (s.get("secrets") or {}).get("status") == "complete"
        lines += ["No pattern matched." if done else "Not checked.", ""]

    code = db.scalars(select(CodeFinding).where(CodeFinding.scan_id == scan.id)).all()
    lines += ["## Possible code weaknesses", ""]
    if code:
        order = {"high": 0, "medium": 1, "low": 2}
        code = sorted(code, key=lambda c: (order.get(c.severity, 3), c.path, c.start_line))
        lines += _table(
            ["Severity", "Weakness", "Where"],
            [[c.severity, _md(c.title), _md(f"{c.path}:{c.start_line}")] for c in code[:_MAX_ROWS]],
            len(code),
        )
    else:
        done = (s.get("code") or {}).get("status") == "complete"
        lines += ["No rule matched." if done else "Not checked, or not fully.", ""]

    containers = s.get("containers") or {}
    risky = db.scalars(select(ContainerFinding).where(ContainerFinding.scan_id == scan.id)).all()
    lines += ["## Container settings", ""]
    if risky:
        order = {"high": 0, "medium": 1, "low": 2}
        risky = sorted(risky, key=lambda c: (order.get(c.severity, 3), c.path, c.line))
        lines += _table(
            ["Severity", "Setting", "Where"],
            [
                [c.severity, _md(c.title), _md(f"{c.path}:{c.line}" if c.line else c.path)]
                for c in risky[:_MAX_ROWS]
            ],
            len(risky),
        )
    elif containers.get("status") == "complete":
        has_files = containers.get("files") or "image" in containers
        lines += ["No rule matched." if has_files else "There are no container files.", ""]
    else:
        lines += ["Not checked, or not fully.", ""]

    gaps = [f"Not covered by the score: {', '.join(risk['not_covered'])}."] if risk else []
    if missing := deps.get("manifests_not_analysed"):
        gaps.append(f"{len(missing)} manifest files without exact versions were not checked.")
    if unpinned := deps.get("unpinned"):
        gaps.append(f"{unpinned} requirements without an exact version were not checked.")
    if skipped := deps.get("not_checked"):
        gaps.append(f"{sum(skipped.values())} packages of types without support were not checked.")
    lines += ["## Limits", "", *(f"- {g}" for g in gaps), "- Git history was not searched.", ""]
    return "\n".join(lines)
