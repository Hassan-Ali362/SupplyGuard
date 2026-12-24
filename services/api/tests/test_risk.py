"""The risk score follows its documented rules exactly."""

import math

from supplyguard.scoring.risk import MODEL, FindingFact, compute, rating


def fact(
    pkg: str, severity: str = "high", *, malicious=False, dev=False, adv="A", aliases=()
) -> FindingFact:  # noqa: ANN001, E501
    return FindingFact(pkg, adv, severity, malicious, dev, is_direct=True, aliases=tuple(aliases))


def run(findings: list[FindingFact], **kw) -> dict:  # noqa: ANN003
    args = {
        "analysed_packages": 100,
        "dependencies_complete": True,
        "vulnerabilities_status": "complete",
    }
    return compute(findings, **{**args, **kw})


def expected(raw: float) -> int:
    return round(100 * (1 - math.exp(-raw / 50)))


def test_no_findings_with_full_coverage_is_zero() -> None:
    result = run([])
    assert (result["score"], result["rating"], result["coverage"]) == (0, "none", "complete")
    assert result["model"] == MODEL and result["not_covered"]


def test_nothing_analysed_is_unknown_not_zero() -> None:
    result = run([], analysed_packages=0)
    assert result["score"] is None and result["rating"] == "unknown"
    assert result["coverage"] == "not_enough_data"


def test_unreachable_source_is_unknown() -> None:
    result = run([], vulnerabilities_status="unavailable")
    assert result["score"] is None and result["coverage"] == "unavailable"


def test_incomplete_analysis_is_a_lower_bound() -> None:
    assert run([fact("a@1")], dependencies_complete=False)["coverage"] == "lower_bound"
    assert run([fact("a@1")], vulnerabilities_status="incomplete")["coverage"] == "lower_bound"


def test_severity_points_and_saturation() -> None:
    assert run([fact("a@1", "high")])["score"] == expected(6)
    assert run([fact("a@1", "medium"), fact("b@1", "low")])["score"] == expected(4)
    many = run([fact(f"p{i}@1", "high") for i in range(40)])
    assert many["score"] == expected(240) and many["score"] < 100


def test_unknown_severity_is_not_free() -> None:
    assert run([fact("a@1", "unknown")])["score"] == expected(2)


def test_diminishing_returns_within_one_package() -> None:
    result = run(
        [fact("a@1", "high", adv="A"), fact("a@1", "medium", adv="B"), fact("a@1", "low", adv="C")]
    )
    assert result["raw_points"] == 6 + 0.25 * (3 + 1)
    (only,) = result["contributions"]
    assert only["advisories"] == 3 and only["worst"] == "high"


def test_dev_only_exposure_is_discounted() -> None:
    result = run([fact("a@1", "high", dev=True)])
    assert result["raw_points"] == 1.8  # 6 points * 0.3
    assert result["contributions"][0]["exposure"] == "development only"


def test_floors_for_critical_and_malicious_in_production() -> None:
    crit = run([fact("a@1", "critical")])
    assert crit["score"] == 40 and crit["floors_applied"][0]["minimum"] == 40
    evil = run([fact("e@1", malicious=True)])
    assert evil["score"] == 85 and evil["rating"] == "critical"
    dev_evil = run([fact("e@1", malicious=True, dev=True)])  # no floor when dev-only
    assert dev_evil["score"] == expected(40 * 0.3) and not dev_evil["floors_applied"]


def test_contributions_are_ordered_and_deterministic() -> None:
    findings = [fact("b@1", "medium"), fact("a@1", "high"), fact("c@1", "medium")]
    first, second = run(findings), run(list(reversed(findings)))
    assert first == second
    assert [c["package"] for c in first["contributions"]] == ["a@1", "b@1", "c@1"]


def test_rating_bands() -> None:
    scores = (None, 0, 1, 24, 25, 49, 50, 74, 75, 100)
    expected_bands = ["unknown", "none", "low", "low", "moderate", "moderate"]
    expected_bands += ["high", "high", "critical", "critical"]
    assert [rating(s) for s in scores] == expected_bands


def test_advisories_sharing_an_alias_count_once() -> None:
    same = [
        fact("p@1", "high", adv="GHSA-1", aliases=["CVE-1"]),
        fact("p@1", "critical", adv="GHSA-2", aliases=["CVE-1"]),
        fact("p@1", "low", adv="GHSA-3", aliases=["CVE-3"]),
    ]
    result = run(same)
    (only,) = result["contributions"]
    assert (only["advisories"], only["distinct_vulnerabilities"]) == (3, 2)
    assert result["raw_points"] == 10 + 0.25 * 1  # CVE-1 once, at its worst (critical)
    # Chains merge too: A~B via CVE-x, B~C via CVE-y.
    chained = run(
        [
            fact("q@1", adv="A", aliases=["CVE-x"]),
            fact("q@1", adv="B", aliases=["CVE-x", "CVE-y"]),
            fact("q@1", adv="C", aliases=["CVE-y"]),
        ]
    )
    assert chained["contributions"][0]["distinct_vulnerabilities"] == 1
    # The same CVE on different packages is still two exposures.
    two = run([fact("a@1", adv="G1", aliases=["CVE-1"]), fact("b@1", adv="G2", aliases=["CVE-1"])])
    assert two["raw_points"] == 12
