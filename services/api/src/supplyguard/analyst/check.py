"""Compares an answer with the evidence it was given.

Advisory ids, package versions and citations are checked mechanically, so an invented CVE
or fixed version is caught whatever the model claims. Reasoning in prose cannot be checked
this way, which the interface says."""

import re
from dataclasses import dataclass, field
from typing import Any

from supplyguard.analyst.evidence import _ADVISORY, Evidence

_VERSION = re.compile(r"(?<![\w.-])v?\d+\.\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.-]*[0-9A-Za-z])?(?![\w%])")
_CITATION = re.compile(r"\[(E\d+(?:\s*,\s*E\d+)*)\]")
REMOVED = "[removed: not in the scan results]"


@dataclass
class Check:
    unknown_ids: list[str] = field(default_factory=list)
    unknown_versions: list[str] = field(default_factory=list)
    unknown_citations: list[str] = field(default_factory=list)
    cited: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not (self.unknown_ids or self.unknown_versions or self.unknown_citations)

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, **self.__dict__}


def _bare(version: str) -> str:
    return version.removeprefix("v").rstrip(".")


def check(answer: str, evidence: Evidence, question: str = "") -> Check:
    known = f"{evidence.text()}\n{question}"
    ids = {m.group().upper() for m in _ADVISORY.finditer(known)}
    # Advisory numbers and scores also look like versions; what counts is that they occur.
    versions = {_bare(m.group()) for m in _VERSION.finditer(known)}
    numbers = set(re.findall(r"\d+(?:\.\d+)+", known))
    cited = [c.strip() for m in _CITATION.finditer(answer) for c in m.group(1).split(",")]
    available = {f.id for f in evidence.facts}

    def unique(found: list[str]) -> list[str]:
        return list(dict.fromkeys(found))[:20]

    return Check(
        unknown_ids=unique(
            [m.group() for m in _ADVISORY.finditer(answer) if m.group().upper() not in ids]
        ),
        unknown_versions=unique(
            [
                m.group()
                for m in _VERSION.finditer(answer)
                if _bare(m.group()) not in versions and _bare(m.group()) not in numbers
            ]
        ),
        unknown_citations=unique([c for c in cited if c not in available]),
        cited=unique([c for c in cited if c in available]),
    )


def redact(answer: str, result: Check) -> str:
    """Take out what the evidence does not support, visibly."""
    for text in sorted({*result.unknown_ids, *result.unknown_versions}, key=len, reverse=True):
        answer = re.sub(rf"(?<![\w.-]){re.escape(text)}(?![\w-]|\.\d)", REMOVED, answer)
    for citation in result.unknown_citations:
        answer = re.sub(rf"\s*\[{citation}\]", "", answer)
    return answer
