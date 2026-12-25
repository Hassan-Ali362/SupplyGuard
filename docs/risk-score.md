# Dependency risk score (`sg-risk-v2`)

A number from 0 to 100 summarising the known advisories present in a scan's dependency
tree. **0 means no known advisory matched; it does not mean the project is secure.** The
score is computed by fixed rules from recorded findings only. No machine-learning model or
LLM is involved, and the same findings always produce the same score.

Implementation: [`services/api/src/supplyguard/scoring/risk.py`](../services/api/src/supplyguard/scoring/risk.py).
Tests: [`services/api/tests/test_risk.py`](../services/api/tests/test_risk.py).

## Rules

1. **Points per finding.**

   | Finding | Points |
   |---|---|
   | Critical | 10 |
   | High | 6 |
   | Medium | 3 |
   | Low | 1 |
   | Unknown | 2 |
   | Malicious package | 40 |

   An advisory with no published rating is not treated as safe.
2. **Exposure.** A package that only development dependencies bring in counts at 30%.
   It is usually not shipped to production, but it still runs on developer and CI
   machines.
3. **One vulnerability, one count.** Advisories on the same package that share an id or
   alias form one vulnerability, for example two GHSA records for one CVE. It is scored
   once, at the worst of its severities.
4. **Diminishing returns per package.** Within one package version, the worst
   vulnerability counts in full and each further one at 25%. Upgrading or removing that
   package resolves all of them at once.
5. **Saturation.** The points of all packages are added together (*raw points*) and
   mapped to `round(100 × (1 − e^(−raw / 50)))`. Each additional problem adds less as the
   total grows; from about 265 raw points the rounded score is 100.
6. **Floors.**
   - A malicious package in production raises the score to at least 85.
   - A critical finding in production raises the score to at least 40.
7. **Coverage.**
   - **Not enough data** (score `null`): no supported lockfile was analysed.
   - **Unavailable** (score `null`): the advisory source was unreachable.
   - **Lower bound** (shown as `≥ N`): analysis was incomplete, for example a requirements file
     has entries without an exact version, a manifest has dependencies but no lockfile, a lockfile format is not supported yet, a lockfile
     failed to parse or some advisories could not be fetched.
   - **Complete:** none of the above.

## Rating bands

| Score | Rating |
|---|---|
| 0 | none |
| 1–24 | low |
| 25–49 | moderate |
| 50–74 | high |
| 75–100 | critical |

## What it does not measure (yet)

The score does not cover:
- reachability or exploitability of the vulnerable code;
- secrets;
- source code weaknesses (SAST);
- licences;
- container images;
- languages without a supported lockfile or advisory source (for example C and C++).

Every stored score lists these gaps in `not_covered`, and the UI shows them next to the
score.

## Stored explanation

Each scan stores the full result in `scan.summary.risk`:
- the model version;
- every parameter;
- raw points;
- any floors applied;
- the 25 largest per-package contributions.

The score itself is also kept in `scans.risk_score`, for sorting and timelines. If any
weight or rule changes, the model version is bumped, so scores from different versions
are never compared without that being visible.
