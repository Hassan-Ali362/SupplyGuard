# SupplyGuard

[![CI](https://github.com/Hassan-Ali362/SupplyGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/Hassan-Ali362/SupplyGuard/actions/workflows/ci.yml)

A software supply chain security analyzer. It ingests a repository (ZIP upload or public
GitHub URL), takes an immutable snapshot of it, and analyses what the software is built
from and what that exposes it to.

> **Status: all planned phases (0–11) done.** Ingestion, scan orchestration, authentication and tenant
> isolation, and **dependency analysis against OSV.dev** for JavaScript, Python, Java, .NET, Go,
> Rust, PHP, Ruby, Dart, Elixir and Swift work end to end. No finding is
> ever shown that a real advisory source did not produce. See [Roadmap](#roadmap).

## Demo

A real scan of [OWASP NodeGoat](https://github.com/OWASP/NodeGoat), a public project that is
vulnerable on purpose. The scan ran on 25 December 2026 and the what-if simulation on
26 December; the pictures were taken on 30 December. Waiting times are left out:

![The landing page, sign-up, importing a repository, the finished scan, the attack graph, a finding, a what-if simulation and its patch](docs/images/demo.gif)

<details>
<summary>Screenshots</summary>

**Landing page**: where visitors start, with sign-up and sign-in.

![Landing page with the headline Know what your software is built from, and a button to create an account](docs/images/landing.png)

**Risk score and findings**: 1,091 packages, 133 of them with known advisories, one malicious.

![Risk score of 100 with its largest contributors, and the list of findings](docs/images/scan-risk.png)

**Attack graph**: how a vulnerable package gets into the project.

![The two paths that bring the malicious package fsevents into the project, next to the list of vulnerable packages](docs/images/attack-graph.png)

**A finding**: what to do about it, and the paths that bring it in.

![Finding page for the malicious package fsevents 1.2.9](docs/images/finding.png)

**Secrets and code weaknesses**: the values of secrets are never stored or shown.

![Three possible secrets and the first code injection findings](docs/images/secrets-and-code.png)

**What-if simulation**: predicted effect of fixing every critical and high finding. Most of what is
left sits inside the downloads of two old development tools, where only their authors can update
it. Applied for real with npm 11, this patch left 177 findings and a score of 97: the
simulation warns that npm's own download can hold older copies than it can see.

![Predicted risk score falling from 100 to 95, with 142 of 366 findings left](docs/images/what-if.png)

**The patch**: the changes behind that prediction, to review and apply yourself. SupplyGuard never
changes the repository.

![Suggested changes to package.json, with a download button](docs/images/patch.png)

**Light mode**: dark is the default; the user menu switches to light or follows the system.

![The risk score and findings in the light theme](docs/images/light-mode.png)

</details>

## What works today

| Capability | Notes |
|---|---|
| Accounts & workspaces | Email/password (argon2id), server-side sessions, personal organization per user, roles (owner/admin/member/viewer), every query scoped to the organization. |
| ZIP upload | Streamed with size caps, validated before any scan runs, then extracted defensively (path traversal, symlinks, ZIP bombs, duplicates, encryption). Up to 200 MB. |
| Public GitHub import | `https://github.com/owner/repo[/tree/<ref>]`, pinned to an exact commit. Fixed-host allowlist, no user-supplied URL is ever fetched. |
| Scan jobs | Celery worker; real stage events (fetch → extract → detect → secrets → code → containers → sbom → dependencies → vulnerabilities → packages → score) drive the progress UI. Atomic claim, worker-loss detection, re-queue on worker start. |
| npm dependency graph | `package-lock.json` / `npm-shrinkwrap.json` v1–v3 (Node-style nested resolution, workspaces, aliases), `pnpm-lock.yaml` v6 and v9 (workspaces, peer variants; the part newer pnpm versions write about pnpm itself is skipped), `yarn.lock` of every Yarn version (workspaces) and `bun.lock`. Direct vs transitive, dev-only, depth, every path to each package (capped). Bun's older binary `bun.lockb` is not read. A `package.json` without a lockfile is reported, not guessed. |
| Python dependency graph | `poetry.lock`, `uv.lock` (version 1), `pdm.lock`, `Pipfile.lock` and pinned `requirements*.txt` (with `-r`/`-c` includes), using PEP 440 version ordering. Requirements without an exact version are listed as not checked, never guessed, and make the score a lower bound. `Pipfile.lock` and requirements files do not record what pulls a package in, so its parent is shown as unknown. Whether a requirements file is dev-only is inferred from its name. |
| Go and Rust dependencies | `go.mod` (complete from Go 1.17; older files list only part of the tree, and the scan says so) and `Cargo.lock` with workspaces, dev-only status read from `Cargo.toml`. `go.mod` does not record what pulls an indirect module in or which modules only tests use, and the Go standard library is not checked. `Cargo.lock` covers all platforms and features, so it can list crates a build does not use. RustSec notices such as "unmaintained" are listed separately and not scored. |
| Java dependencies | `pom.xml`: versions from parents, properties and imported BOMs, and everything the direct dependencies bring in, are worked out from the POM files on Maven Central by Maven's rules (Java 17, default profiles). Packages found nowhere there, version ranges and unreachable parents are reported and make the score a lower bound. Gradle needs a `gradle.lockfile`; a build file without one is reported, not guessed. |
| .NET dependencies | `packages.lock.json` with every path, `packages.config`, and project files including central versions (`Directory.Packages.props`). A project file names only direct packages, so without a lockfile the result is a lower bound. |
| PHP, Ruby, Dart, Elixir and Swift dependencies | `composer.lock`, `Gemfile.lock`, `pubspec.lock`, `mix.lock` and `Package.resolved`. Development packages are told apart by the manifest beside them, which is only read as text. Dart and Swift lockfiles do not record what brings a package in. Packages from Git branches or private sources are listed but have no advisories to match. |
| Container files | Dockerfiles and Compose files are checked for base images without support or without a fixed version, secrets in build variables, root users, privileged services, a mounted Docker socket and more. Base images are judged by name (end-of-life dates from endoflife.date, bundled with a retrieval date), not downloaded. Not part of the risk score. |
| Container images | Upload one image exported with `docker save` (up to 1 GB). Its Debian, Ubuntu, Alpine, npm, PyPI, Go, Cargo, NuGet, RubyGems and Composer packages are checked against OSV.dev using each distribution's own version order, and its settings are checked. Packages of other types (Java archives among them) are counted as not checked and make the scan partial. Images are never started or pulled, get no risk score, and are not searched for secret files. |
| Risk score | Deterministic 0–100 dependency risk score with a stored, line-by-line explanation, documented in [docs/risk-score.md](docs/risk-score.md). Unknown coverage gives "unknown" or a lower bound, never a reassuring 0. |
| Secret detection | Gitleaks in an isolated, network-less container. Reports file, line, rule and whether the rule matches a known format or a generic pattern. Values are redacted inside the scanner and never stored. Git history is not scanned. |
| Code checks (SAST) | Semgrep with SupplyGuard's own 25 rules for JavaScript, TypeScript and Python, such as code, command and SQL injection. Shows severity, confidence, CWE, the matched lines (possible secrets hidden) and a fix. Each file is analysed on its own, so problems that span files are missed. `node_modules`, `vendor`, `site-packages` and minified files are skipped. |
| SBOM | Syft inventory of every ecosystem it recognises, searchable by name and licence, with CycloneDX and SPDX export. Components are grouped by licence type as an aid, not legal advice. Listing a component is not a vulnerability check. |
| Licence policy | Per workspace: allow, review or refuse each licence group, with exceptions for single licences. Applied to every scan, old and new. Nothing is judged until a policy is saved. Syft works offline from lockfiles, so many Python, Go and Rust components have no licence data. |
| SBOM comparison | Components added, removed or updated since the previous scan of a repository, or any other scan of it, with licence changes. |
| What-if simulation (npm, Python, Go, Rust, PHP, Ruby, .NET, Java, Dart, Elixir, Swift) | Try removing, upgrading, downgrading or replacing packages, or fixing every critical and high finding, on a copy of a scan. Shows the predicted score, findings fixed and introduced, version conflicts, likely breaking changes, licence changes and a graph of the difference. New versions are resolved from public registry data, so the result is a prediction, and gaps are listed. Private registries are not consulted. |
| Remediation patch | A diff of `package.json`, `pnpm-workspace.yaml`, `pyproject.toml`, `Pipfile`, requirements files, `Cargo.toml`, `go.mod`, `pom.xml`, `composer.json`, `Gemfile` or gemspecs to review and apply yourself, with the command that refreshes the lockfile. SupplyGuard never changes a repository. Edits it cannot make safely are described instead. |
| Attack graph | Pick a vulnerable package, worst first, to see how it gets into the project: its four shortest paths, or all of them. A second view draws every path at once, laid out by dependency depth (very large graphs are cut to shortest paths, and say so). Can include or hide dev-only packages, and lists each package's advisories. |
| Vulnerabilities & malicious packages | Every registry package checked against OSV.dev (GHSA, OpenSSF malicious packages and more). Severity comes from the advisory's own rating, else its CVSS v3 vector, else "unknown". Fixed versions, affected ranges, dependency paths and deterministic remediation text per finding. If OSV.dev is unreachable the scan is marked **partial**, never clean. |
| Package trust | npm and PyPI metadata checked for signs of malice: names resembling well-known packages, suspicious install scripts, new publishers, removed versions, inflated version numbers and more, documented in [docs/package-trust.md](docs/package-trust.md). Five levels with evidence and confidence; only a published advisory makes a package "confirmed malicious". Other packages are checked for malicious-package advisories, Rust also for similar names. Code inside packages is not examined. |
| AI analyst (optional) | Explains a scan, a finding, the score or a what-if result, and answers questions, using only the recorded facts, which are listed with each answer. Works with Groq or any server that speaks the OpenAI chat format; off until you set `SG_LLM_PROVIDER` in `.env`. Advisory ids, versions and references that are not in the scan are removed from answers and reported; the reasoning itself cannot be checked. It never sees secret values or source code and cannot change findings or the score. So far tested against a stand-in server, not a live model. |
| Report | Markdown report of a scan, written from the database without AI. An AI commentary can be added and is marked as such. |
| Detection | Manifests, lockfiles and container files for npm/pnpm/Yarn/Bun, Python (pip/Poetry/uv/Pipenv/PDM), Maven/Gradle, NuGet, Go, Cargo, Composer, Bundler, pub, Mix, Swift Package Manager, Docker/Compose; language breakdown; manifests lacking a lockfile are flagged. Detection is **not** analysis. |
| Policies | Rules every new scan is judged by: vulnerabilities by severity, malicious packages, licences, approved or refused packages, pinned versions, secrets, code weaknesses, container settings, risk score limit. Results are pass, needs review or fail, with evidence and what to do. A check that did not run never passes. Nothing is enforced until you add a policy. |
| CI | `cli/supplyguard_ci.py` (Python, no dependencies) uploads a project with a workspace token, waits, prints the policy results and exits with 1 if one fails. |
| Monitoring | Daily or weekly scans, and scans after a push through a signed GitHub webhook (GitHub must be able to reach the server). In-app notifications for new severe findings, suspicious packages, secrets, failing policies, a rising score and failed automatic scans. Nothing is sent by email or to other services. |
| Security over time | Risk score per scan, and what changed between any two scans of a repository: findings new and resolved, dependencies, suspicious packages, secrets, code weaknesses, policy results. An area whose check did not complete in both scans is reported as not comparable instead of resolved. |
| History | Every scan is kept; re-scan a GitHub repo (fresh fetch) or a ZIP repo (stored archive, or upload a new version). |

## Quick start

Requires Docker with Compose v2.

```bash
cp .env.example .env          # optional: every setting has a local default
docker compose up -d --build  # postgres, redis, migrate, api, worker, scanner, web
```

Open <http://localhost:3000>: the landing page leads to sign-up and sign-in. Only the web app is published (on
`127.0.0.1`); the API, database and Redis are reachable only inside the Compose network.
The API's OpenAPI docs are at <http://localhost:3000/api/docs>.

To run it on a server for others, over HTTPS, see [docs/deployment.md](docs/deployment.md).

> On a memory-constrained machine, build images one at a time
> (`docker compose build api && docker compose build web`) before `up`.

## Development

```bash
# Backend tests against the real Postgres + Redis containers
docker compose up -d postgres redis
docker compose run --rm --no-deps migrate pytest -q

# Scanner self-test with the real tools
docker run --rm --network none --read-only --tmpfs /tmp -v "$PWD/services/scanner:/opt/scanner:ro" \
  supplyguard-scanner:dev python3 /opt/scanner/selftest.py

# Lint
docker compose run --rm --no-deps migrate sh -c "ruff check src tests && ruff format --check src tests"

# Frontend (needs the API reachable at API_INTERNAL_URL, default http://localhost:8000)
cd apps/web && pnpm install && pnpm dev
```

New migration after changing models:
`docker compose run --rm --no-deps -v "$PWD/services/api/migrations:/app/migrations" --user root migrate alembic revision --autogenerate -m "..."`
— then read the generated file before committing it. CI runs `alembic check`.

## Layout

```
apps/web/            Next.js 16 (App Router), TypeScript, Tailwind 4, shadcn/ui, TanStack Query
  src/app/api/       same-origin streaming proxy to the API
services/api/        FastAPI, SQLAlchemy 2.1, Alembic, Celery — one image, three roles
  src/supplyguard/
    api/             routes, schemas, dependencies (auth, tenant scoping, audit)
    ingestion/       zip_safety, github, manifests, uploads
    scanning/        pipeline (stages), dispatch
    simulation/      what-if engine, registry clients, version ranges, patches
    security/        passwords, sessions, rate limiting, middleware
    models/          SQLAlchemy models
  migrations/        Alembic
  tests/             pytest: unit + integration (real Postgres/Redis)
services/scanner/    isolated tool runner (Gitleaks, Syft, Semgrep), rules and self-test
cli/                 upload script for CI jobs
infra/               Postgres init, nginx, backup script
docs/                architecture, security, risk score, package trust, deployment
```

## Roadmap

| Phase | Scope | State |
|---|---|---|
| 0 | Skeleton, Compose, migrations, CI | ✅ |
| 1 | Auth, orgs, secure ZIP + GitHub ingestion, scan jobs, manifest detection | ✅ |
| 2 | npm lockfile parsing → dependency graph → OSV.dev vulnerabilities with paths | ✅ |
| 3 | Deterministic, explainable risk score; React Flow attack graph | ✅ |
| 4a | Isolated scanner container: Gitleaks secrets, Semgrep code checks, Syft SBOM, licence groups | ✅ |
| 4b | Python dependencies checked for vulnerabilities (Poetry, uv, PDM, Pipenv, pip) | ✅ |
| 4c | Go and Rust dependencies, licence policies, SBOM comparison between scans | ✅ |
| 5 | What-If simulation (remove / upgrade / replace / parent update / resolve criticals), remediation patches | ✅ |
| 6 | Malicious-package intelligence | ✅ |
| 7 | AI Security Analyst (provider-independent; Groq adapter first), Markdown report | ✅ |
| 8 | Policies, monitoring, webhooks, posture timeline, container scanning | ✅ |
| 9 | Hardening, performance, deployment | ✅ |
| 10 | Java, .NET, PHP, Ruby, Dart, Elixir and Swift dependencies; Yarn 2+ and Bun lockfiles | ✅ |
| 11 | What-if simulation and patches for Java (Maven and Gradle), PHP, Ruby, .NET, Dart, Elixir and Swift | ✅ |

An ecosystem is listed as *analysed* only once its parser and vulnerability integration
pass fixture tests (`services/api/src/supplyguard/ecosystems.py`).

Not included: private GitHub repositories, pull requests opened by SupplyGuard, email, and
languages without a common lockfile or advisory source, such as C and C++.

See [docs/architecture.md](docs/architecture.md) and [docs/security.md](docs/security.md).

## Licence

[MIT](LICENSE) © 2026 Hassan Ali
