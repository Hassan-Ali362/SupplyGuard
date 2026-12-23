# SupplyGuard

A software supply chain security analyzer. It ingests a repository (ZIP upload or public
GitHub URL), takes an immutable snapshot of it, and analyses what the software is built
from and what that exposes it to.

> **Status: foundation (phases 0–1).** Ingestion, scan orchestration, manifest and
> language detection, authentication and multi-tenant isolation work end to end.
> **Vulnerability analysis does not exist yet** — the UI says so, and no finding is ever
> shown that a real scanner did not produce. See [Roadmap](#roadmap).

## What works today

| Capability | Notes |
|---|---|
| Accounts & workspaces | Email/password (argon2id), server-side sessions, personal organization per user, roles (owner/admin/member/viewer), every query scoped to the organization. |
| ZIP upload | Streamed with size caps, validated before any scan runs, then extracted defensively (path traversal, symlinks, ZIP bombs, duplicates, encryption). Up to 200 MB. |
| Public GitHub import | `https://github.com/owner/repo[/tree/<ref>]`, pinned to an exact commit. Fixed-host allowlist, no user-supplied URL is ever fetched. |
| Scan jobs | Celery worker; real stage events (fetch → extract → detect) drive the progress UI. Atomic claim, worker-loss detection, re-queue on worker start. |
| Detection | Manifests, lockfiles and container files for npm/pnpm/Yarn/Bun, Python (pip/Poetry/uv/Pipenv/PDM), Maven/Gradle, NuGet, Go, Cargo, Composer, Bundler, Docker/Compose; language breakdown; manifests lacking a lockfile are flagged. Detection is **not** analysis. |
| History | Every scan is kept; re-scan a GitHub repo (fresh fetch) or a ZIP repo (stored archive, or upload a new version). |

## Quick start

Requires Docker with Compose v2.

```bash
cp .env.example .env          # optional: every setting has a local default
docker compose up -d --build  # postgres, redis, migrate, api, worker, web
```

Open <http://localhost:3000> and create an account. Only the web app is published (on
`127.0.0.1`); the API, database and Redis are reachable only inside the Compose network.
The API's OpenAPI docs are at <http://localhost:3000/api/docs>.

> On a memory-constrained machine, build images one at a time
> (`docker compose build api && docker compose build web`) before `up`.

## Development

```bash
# Backend tests against the real Postgres + Redis containers
docker compose up -d postgres redis
docker compose run --rm --no-deps migrate pytest -q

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
    security/        passwords, sessions, rate limiting, middleware
    models/          SQLAlchemy models
  migrations/        Alembic
  tests/             pytest: unit + integration (real Postgres/Redis)
infra/               Postgres init (test database)
docs/                architecture and security notes
```

## Roadmap

| Phase | Scope | State |
|---|---|---|
| 0 | Skeleton, Compose, migrations, CI | ✅ |
| 1 | Auth, orgs, secure ZIP + GitHub ingestion, scan jobs, manifest detection | ✅ |
| 2 | npm lockfile parsing → dependency graph → OSV.dev vulnerabilities with paths | next |
| 3 | Deterministic, explainable risk score; React Flow attack graph | |
| 4 | Isolated scanner image: Gitleaks, Semgrep, Syft (SBOM), licenses; more ecosystems | |
| 5 | What-If simulation (remove / upgrade / replace / parent update / resolve criticals), remediation patches | |
| 6 | Malicious-package intelligence | |
| 7 | AI Security Analyst (provider-independent; Groq adapter first) | |
| 8 | Policies, monitoring, webhooks, posture timeline, container scanning | |
| 9 | Hardening, performance, deployment | |

An ecosystem is listed as *analysed* only once its parser and vulnerability integration
pass fixture tests (`services/api/src/supplyguard/ecosystems.py`).

See [docs/architecture.md](docs/architecture.md) and [docs/security.md](docs/security.md).
