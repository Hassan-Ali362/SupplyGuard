"""Runs after the stages of a scan: policies, comparison with the scan before, and
notifications. A failure here must not fail the scan, whose results are already stored."""

from collections.abc import Collection
from typing import Any

from sqlalchemy.orm import Session

from supplyguard.logging import log
from supplyguard.models import Notification, PolicyResult, Scan
from supplyguard.monitoring import changes, policies

SCORE_STEP = 5  # smaller increases are not worth a notification
_SHOWN = 10


def _names(items: list[str]) -> list[str]:
    more = len(items) - _SHOWN
    return [i[:200] for i in items[:_SHOWN]] + ([f"and {more} more"] if more > 0 else [])


def _s(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def notices(
    change: dict[str, Any] | None, results: list[PolicyResult], known: Collection[str] = ()
) -> list[dict[str, Any]]:
    """The notifications a scan deserves. `known`: ids of policies that already failed."""
    out: list[dict[str, Any]] = []

    def add(kind: str, level: str, title: str, details: list[str]) -> None:
        out.append({"kind": kind, "level": level, "title": title, "details": _names(details)})

    if change:
        new = (change["findings"] or {}).get("new") or []
        bad = [f for f in new if f["malicious"]]
        if bad:
            add(
                "malicious_package",
                "critical",
                _s(len(bad), "new malicious package finding"),
                [f"{f['package']}: {f['advisory_id']}" for f in bad],
            )
        severe = [f for f in new if not f["malicious"] and f["severity"] in ("critical", "high")]
        if severe:
            add(
                "new_vulnerabilities",
                "critical" if any(f["severity"] == "critical" for f in severe) else "warning",
                _s(len(severe), "new critical or high finding"),
                [f"{f['package']}: {f['advisory_id']} ({f['severity']})" for f in severe],
            )
        # A confirmed package is already covered by its advisory.
        odd = [s for s in change["suspicious"] or [] if s["level"] != "confirmed"]
        if odd:
            add(
                "suspicious_package",
                "warning",
                f"{_s(len(odd), 'package')} with signs of malice since the last scan",
                [f"{s['package']}: {s['level']}" for s in odd],
            )
        leaks = (change["secrets"] or {}).get("new") or []
        if leaks:
            add(
                "new_secrets",
                "critical",
                _s(sum(p["count"] for p in leaks), "new possible secret"),
                [f"{p['path']} ({p['rule_id']})" for p in leaks],
            )
        before, after = change["score"]["before"], change["score"]["after"]
        if before is not None and after is not None and after - before >= SCORE_STEP:
            add("score_up", "warning", f"Risk score rose from {before} to {after}", [])
    failed = [r for r in results if r.result == "fail" and str(r.policy_id) not in known]
    if failed:
        add(
            "policy_failed",
            "critical" if any(r.policy["severity"] == "critical" for r in failed) else "warning",
            f"{_s(len(failed), 'policy', 'policies')} newly failing",
            [f"{r.policy['name']}: {r.message}" for r in failed],
        )
    return out


def finish_scan(db: Session, scan: Scan) -> None:
    try:
        with db.begin_nested():
            results = policies.evaluate(db, scan)
            base = changes.previous(db, scan)
            change, known = None, set()
            if base is not None:
                old = changes.load(db, base)
                change = changes.compare(old, changes.load(db, scan))
                known = {i for i, (_, result) in old.policies.items() if result == "fail"}
                scan.summary = {
                    **(scan.summary or {}),
                    "changes": {
                        "base_scan_id": str(base.id),
                        **changes.counts(change),
                        "not_comparable": change["not_comparable"],
                    },
                }
            policies.store_verdict(scan, results)
            for notice in notices(change, results, known):
                db.add(
                    Notification(organization_id=scan.organization_id, scan_id=scan.id, **notice)
                )
    except Exception:
        log.exception("scan.follow_up_failed", scan_id=str(scan.id))
        scan.summary = {**(scan.summary or {}), "follow_up": "failed"}


def notify_failure(db: Session, scan: Scan) -> None:
    """Nobody is watching a scan that a schedule or a push started, so report its failure."""
    if scan.trigger in ("schedule", "webhook"):
        db.add(
            Notification(
                organization_id=scan.organization_id,
                scan_id=scan.id,
                kind="scan_failed",
                level="warning",
                title="An automatic scan failed",
                details=[(scan.error_message or "")[:200]],
            )
        )
