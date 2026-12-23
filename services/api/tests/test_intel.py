"""Version ranges, CVSS scoring, advisory normalisation and remediation text."""

import pytest

from supplyguard.intel import advisories, cvss, semver


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss3_base_scores(vector: str, score: float) -> None:
    assert cvss.base_score(vector) == score


@pytest.mark.parametrize(
    "vector",
    [
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "AV:N/AC:L/Au:N/C:P/I:P/A:P",  # CVSS v2
        "CVSS:3.1/AV:N/AC:L",  # incomplete
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "",
    ],
)
def test_cvss_unsupported_or_malformed_vectors_are_not_scored(vector: str) -> None:
    assert cvss.base_score(vector) is None


def test_cvss_rating_bands() -> None:
    assert [cvss.rating(s) for s in (0.0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0)] == [
        "none", "low", "low", "medium", "medium", "high", "high", "critical", "critical",
    ]  # fmt: skip


def test_semver_ordering_follows_the_spec() -> None:
    ordered = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.2.0",
        "1.10.0",
        "2.0.0",
    ]
    parsed = [semver.parse(v) for v in ordered]
    assert all(p is not None for p in parsed)
    assert parsed == sorted(parsed)
    assert semver.parse("1.0.0+build.5") == semver.parse("1.0.0")


@pytest.mark.parametrize("text", ["1.0", "latest", "^1.2.3", "01.2.3", "1.2.3-", "git+ssh://x"])
def test_semver_rejects_non_versions(text: str) -> None:
    assert semver.parse(text) is None


def _affects(events: list[dict[str, str]], version: str) -> bool | None:
    return semver.range_affects(events, semver.parse(version))


def test_range_introduced_fixed() -> None:
    events = [{"introduced": "0"}, {"fixed": "4.17.21"}]
    assert _affects(events, "0.0.1") is True
    assert _affects(events, "4.17.20") is True
    assert _affects(events, "4.17.21") is False
    assert _affects(events, "5.0.0") is False
    assert _affects(events, "4.17.21-rc.1") is True  # prerelease of the fix still affected


def test_range_last_affected_and_multiple_windows() -> None:
    events = [
        {"introduced": "1.0.0"},
        {"last_affected": "1.2.0"},
        {"introduced": "2.0.0"},
        {"fixed": "2.3.1"},
    ]
    assert _affects(events, "0.9.9") is False
    assert _affects(events, "1.2.0") is True
    assert _affects(events, "1.2.1") is False
    assert _affects(events, "2.3.0") is True
    assert _affects(events, "2.3.1") is False


def test_range_with_unparseable_event_is_unknown_not_safe() -> None:
    assert _affects([{"introduced": "0"}, {"fixed": "abc"}], "1.0.0") is None


def test_evaluate_reports_only_newer_fixes() -> None:
    entry = {
        "package": {"ecosystem": "npm", "name": "x"},
        "ranges": [
            {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.5.0"}]},
            {"type": "SEMVER", "events": [{"introduced": "2.0.0"}, {"fixed": "2.4.1"}]},
        ],
    }
    match = semver.evaluate(entry, "2.1.0")
    assert match.affected is True
    assert match.fixed == ["2.4.1"]
    assert semver.evaluate(entry, "1.9.0").affected is False
    assert semver.evaluate(entry, "not-a-version").affected is None


def test_evaluate_explicit_versions_list() -> None:
    entry = {"package": {"ecosystem": "npm", "name": "evil"}, "versions": ["1.0.1"]}
    assert semver.evaluate(entry, "1.0.1").affected is True
    assert semver.evaluate(entry, "1.0.2").affected is False


def _record(**extra: object) -> dict:
    return {
        "id": "GHSA-aaaa-bbbb-cccc",
        "modified": "2025-01-01T00:00:00Z",
        "published": "2024-06-01T00:00:00Z",
        "summary": "Prototype pollution in x",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "x"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}]}],
            },
            {
                "package": {"ecosystem": "PyPI", "name": "x"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}
                ],
            },
        ],
        **extra,
    }


def test_normalise_prefers_the_databases_own_severity() -> None:
    fields = advisories.normalise(
        _record(
            database_specific={"severity": "MODERATE", "cwe_ids": ["CWE-1321"]},
            severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        )
    )
    assert fields.severity == "medium"
    assert fields.severity_source == "advisory-database"
    assert fields.cvss_score == 9.8  # still recorded, as published
    assert fields.cwe_ids == ["CWE-1321"]
    assert fields.is_malicious is False
    assert fields.published is not None and fields.published.year == 2024


def test_normalise_falls_back_to_cvss_then_unknown() -> None:
    scored = advisories.normalise(
        _record(
            severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"}]
        )
    )
    assert (scored.severity, scored.severity_source, scored.cvss_score) == (
        "medium",
        "cvss-v3",
        5.9,
    )
    unknown = advisories.normalise(
        _record(
            severity=[
                {
                    "type": "CVSS_V4",
                    "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                }
            ]
        )
    )
    assert (unknown.severity, unknown.severity_source, unknown.cvss_score) == (
        "unknown",
        None,
        None,
    )


def test_normalise_malicious_package() -> None:
    fields = advisories.normalise({"id": "MAL-2099-1", "summary": "Malicious code in evil"})
    assert fields.is_malicious is True
    assert fields.severity == "critical"
    assert fields.severity_source == "malicious-package"
    aliased = advisories.normalise({"id": "GHSA-xxxx-yyyy-zzzz", "aliases": ["MAL-2099-2"]})
    assert aliased.is_malicious is True


def test_match_only_uses_this_packages_affected_entry() -> None:
    record = _record()
    match = advisories.match(record, "npm", "x", "1.0.0")
    assert match.confirmed is True
    assert match.fixed == ["1.2.3"]  # not 9.9.9 from the PyPI entry
    assert advisories.match(record, "npm", "x", "1.2.3").confirmed is False
    assert advisories.match(record, "npm", "other", "1.0.0").confirmed is False


def test_remediation_is_deterministic_and_never_claims_exploitability() -> None:
    common = {"name": "x", "version": "1.0.0", "malicious": False, "dev_only": False, "tool": "npm"}
    direct = advisories.remediation(fixed=["1.2.3", "2.0.0"], is_direct=True, **common)
    assert direct["action"] == "upgrade" and direct["target_version"] == "1.2.3"
    transitive = advisories.remediation(fixed=["1.2.3"], is_direct=False, **common)
    assert transitive["action"] == "upgrade_transitive"
    assert any('"overrides"' in step for step in transitive["steps"])
    assert advisories.remediation(fixed=[], is_direct=True, **common)["action"] == "no_fix"
    evil = advisories.remediation(fixed=[], is_direct=True, **{**common, "malicious": True})
    assert evil["action"] == "remove"
    for result in (direct, transitive, evil):
        assert "does not show that the vulnerable code is reachable" in result["notes"][0]
    assert (
        advisories.remediation(fixed=["1.2.3"], is_direct=False, **{**common, "tool": "yarn"})[
            "steps"
        ][1].count('"resolutions"')
        == 1
    )
