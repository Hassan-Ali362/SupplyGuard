# Architecture

## Components

```
 browser ──► web (Next.js, :3000) ──/api/*──► api (FastAPI) ──► Postgres
                  streaming proxy                 │  enqueue
                                                  ▼
                                             Redis (queue, rate limits)
                                                  │
                                                  ▼
                       storage volume ◄──── worker (Celery) ──► GitHub (fixed hosts)
                       (archives, SBOMs)    workspaces volume (disposable)
                                                  │ job files (scanjobs volume)
                                                  ▼
                                            scanner (Gitleaks, Syft, Semgrep; no network)
```

| Service | Role | Network exposure |
|---|---|---|
| `web` | UI; `/api/*` route handler streams requests to the API | `127.0.0.1:3000` only |
| `api` | HTTP API, auth, tenant scoping, upload intake | Compose network only |
| `worker` | Runs scan pipelines | Compose network + outbound HTTPS (GitHub) |
| `scanner` | Runs third-party tools over extracted source | None (`network_mode: none`) |
| `migrate` | `alembic upgrade head`, then exits | — |
| `postgres`, `redis` | State, queue, rate-limit counters | Compose network only |

`api`, `worker` and `migrate` share one image. Containers run as non-root with read-only
root filesystems, all capabilities dropped and `no-new-privileges`; the worker also has
memory, CPU and PID limits.

### Why a route handler instead of `rewrites()`

Next.js 16 buffers rewritten request bodies in memory and truncates them at 10 MB, which
silently broke large uploads. `apps/web/src/app/api/[...path]/route.ts` streams bodies
instead, strips hop-by-hop headers, and reads the API address at runtime.

## Scan lifecycle

1. **Intake (api).** Uploads stream to a temp file with a byte cap, are checked for the
   ZIP signature, and are structurally validated (`inspect_zip`) *before* a repository or
   scan row exists. Archives are content-addressed per organization
   (`archives/<org>/<sha256>.zip`), so re-scans share one copy.
2. **Queue.** The scan row is committed as `queued` with a `setup` event, then enqueued.
   If the queue is down, the scan is marked failed with that reason rather than left queued.
3. **Claim (worker).** `UPDATE … WHERE status='queued'` — exactly one delivery runs a scan.
4. **Stages.** `fetch` (GitHub download, or the stored archive) → `extract` (defensive
   extraction into a per-scan workspace) → `detect` (manifests, lockfiles, languages) →
   `secrets` (Gitleaks) → `code` (Semgrep, bundled rules) → `containers` (Dockerfiles and
   Compose files, see below) → `sbom` (Syft; documents stored under `sboms/<org>/<scan>/`) →
   `dependencies` (lockfiles parsed into one deduplicated graph per scan; `pom.xml` files are
   resolved with POMs from Maven Central, see `deps/maven.py`; nothing is installed or executed) → `vulnerabilities` (registry packages checked against OSV.dev;
   advisories cached globally, findings stored per scan) → `packages` (registry metadata
   judged for signs of malice, see [package-trust.md](package-trust.md)) → `score`.
   Each stage writes `started`/`completed` events with durations; failures write an
   `error` event and a user-safe message. The workspace is always deleted.
   A scan whose analysis could not fully run (advisory source unreachable, a supported
   lockfile unparseable, the scanner down or a tool failing) ends as `partial`, so missing findings are never read as clean.
5. **Recovery.** On worker start, queued scans are re-enqueued (messages may have been
   lost) and scans running longer than the hard time limit are marked `worker_lost`. A running
   scan also refreshes a key in Redis that expires after a minute. The worker checks these
   every 30 seconds and fails a scan whose key is missing twice in a row.

The UI polls a scan only while it is `queued` or `running`; all progress shown comes from
recorded events.

## Containers

Two separate things, both in `scanning/containers.py`:

* **Files in a repository.** Dockerfiles and Compose files are read as text and judged by a
  fixed list of rules. Results go to `container_findings`, apart from dependency and code
  findings, and do not affect the risk score.
* **Exported images** (`docker save`), a repository with source type `image`. They have four
  stages: `fetch` → `sbom` (Syft reads the archive in the scanner container) → `containers` (the
  image's settings) → `vulnerabilities`. Distributions publish advisories per source package,
  so installed packages are grouped by it, and versions are ordered by dpkg's or apk's rules
  (`intel/distro.py`). Debian flaws marked "unimportant" become notices, not findings.

End-of-life dates (`intel/eol.json`) are a dated copy from endoflife.date. Refresh it now and
then; products and releases it does not know are not judged.

## What-if simulation

`POST …/scans/{id}/simulations` stores the requested changes and queues `simulations.run`.
The worker copies the scan's graph and applies each change to the copy
(`simulation/engine.py`), so the scan stays as it was:

1. A new version's dependencies come from the registry's metadata. An installed version that
   fits is reused; otherwise the version the package manager would normally pick is added.
   npm can install two versions side by side, Cargo only incompatible ones, the others one.
2. Packages nothing needs any more are dropped, and depth and dev-only status recomputed.
3. Package versions the scan did not have are looked up in OSV.dev. Both sides are scored
   by the same code as scans.
4. "Fix every critical and high finding" tries, per package: a version that the requesting
   packages accept, then an override (npm, pnpm, Yarn, uv, PDM), and otherwise says why not.
   Composer and Bundler have no overrides, so there the newest compatible release of the direct
   dependency that holds the package back is tried first, such as `rails` for `actionpack`.
   They also refuse conflicting versions outright, so a fix that causes a conflict, or that no
   PHP or Ruby version allowed by the project (`simulation/runtimes.py`) can run, is dropped and
   the next version tried.

Maven projects have no lockfile, so they take another route (`simulation/java.py`). The change
is made to a copy of the project's `pom.xml` files (`simulation/pom.py`), and the scan's own
resolver works out the result, so the prediction belongs to exactly the patch shown. For a new
version it tries, in this order, the variable that holds the version, the version itself, and a
rule under `dependencyManagement`. The first that has the effect and leaves nothing without a
published version is used. If the unchanged files no longer give the scan's packages, the
simulation stops and asks for a new scan. Maven never refuses a version, so libraries built
with a much different one are listed as warnings. "Fix every critical and high finding" first
moves parents and imported version lists from outside the project, such as Spring Boot's, to
their newest release with the same major version, if that changes an affected package. Then it
moves libraries of one group and version together, and takes a new major version only for
packages whose version the project sets itself. A single change overrules just that package.

Gradle lockfiles give one version per package for each configuration (compiling, running, tests
and so on), but not what needs what. That comes from the POMs, and from Gradle's own metadata
where a library publishes it (`simulation/gradle.py`). In each configuration the highest version
that anything asks for wins, and locked versions never go down by themselves. A fix changes the
version where the build files give it, also in `libs.versions.toml`, `gradle.properties` or a
variable, which then moves everything that uses that variable. Otherwise it adds a constraint to
the project's build file, or a rule for Spring's dependency management plugin if that is used. A
range is left alone if its newest version is the fixed one. Build files are programs that are
never run, so only plain ways to write a dependency are understood
(`simulation/gradlefiles.py`), and which constraint counts for which configuration follows
Gradle's usual names. Packages that nothing needs any more are dropped only if the needs of all
others are known, which is not so for libraries outside Maven Central, such as Android's.

.NET solutions hold many projects, each with its own versions, so they have a resolver of their
own (`simulation/dotnet.py`). For each project and target framework, a version that the project
names wins, and every other package gets the lowest version that all requirements accept. What
unchanged packages need is read from `packages.lock.json`, the rest from the registry, using the
build that fits the framework (`simulation/frameworks.py`). A change reaches projects that use
the changed one. If a project names an older version than something now needs, which NuGet
refuses, that version is raised too. A package that others bring in is fixed by naming it in the
project. Versions are edited where they stand (`simulation/msbuild.py`): in the project file, in
`Directory.Packages.props`, or in a property if nothing else uses it. Without a lockfile only
direct packages are known, and the result says so.

Projects with a `packages.config` list every package without what needs it, which the registry
answers (`simulation/packages_config.py`). A package too old for a changed one is raised to the
lowest version that is enough, missing ones are added, and nothing is removed by itself. The
project file repeats each version in the paths of its references, so there is no patch: the
result gives the `nuget update` command, and removals are described.

Dart and Swift lockfiles do not say what needs what, and none of Dart, Elixir and Swift records
the ranges a project asks for. Both are added before a change is made, from the registry and from
`pubspec.yaml`, `mix.exs` or `Package.swift` (`simulation/declared.py`), and taken out again
afterwards, so that the result compares with a scan. A range that already allows the fixed version
is left alone, and only the update command is given. Flutter needs exact versions of some packages,
such as `intl`; those are not changed. Swift has no registry: versions are Git tags and
requirements come from each tag's `Package.swift`, on GitHub only. That file and `mix.exs` are
programs that are never run, so only plain entries are read or edited, and version-specific
manifests (`Package@swift-5.9.swift`) are not considered. Versions in Xcode projects are described
instead of edited. Which Elixir version a package needs is not checked.

If the first fixes bring in packages with critical or high findings of their own, those are
tried once more.

Packagist describes what a PHP package replaces or provides, and that counts as installed. A
Gemfile is a Ruby program that is never run: only entries on one line with plain versions are
edited, and any other change is described in words.

Some npm packages carry copies of others inside their own download (`inBundle` in the lockfile).
No override reaches those, so they stay until a newer version of the package that contains them is
used. For such a newer version the registry names the copies but not their versions; the newest that
fit are assumed, which is optimistic, and the result says so.

Known limits, shown with each result where they apply: Python markers are evaluated for
Linux and CPython 3.13; Cargo features are not resolved; flat lockfiles do not record what
brings a package in. The patch (`simulation/patch.py`) edits text and is checked by parsing
the file again; lockfiles are left to the package manager.

The commands that go with it follow what the package managers were found to do:

* npm keeps an old copy when the same override is given for one range and for all, so only the
  general one is written.
* pnpm 11 and later ignore overrides in `package.json` without a message. They go to
  `pnpm-workspace.yaml`, unless the project uses an older pnpm or already has them in `package.json`.
* Yarn 1 cannot update an indirect package: `yarn upgrade` succeeds and changes nothing. Its entries
  have to be deleted from `yarn.lock` first, which is described in words.
* Composer gets all packages in one command, because one at a time they block each other. Without
  `--no-security-blocking` it refuses while any package with a known advisory stays.
* PDM moves every package too, unless told to keep them with `--update-reuse`. That also keeps a
  package that a new override concerns, so overrides are applied with `pdm update`.
* Pipenv updates every package with `pipenv lock`, which a changed `Pipfile` needs. `pipenv upgrade`
  changes one package, and adds it to the `Pipfile`.
* Bundler also gets one command. It names every gem that moves, because `--conservative` keeps the
  others, such as `actionpack` when only `rails` is named, and then finds no solution.
* Cargo reads the version in `Cargo.toml` as a minimum and installs the newest that fits, so
  `cargo update --workspace` is followed by `cargo update -p name@1 --precise <version>`. The part
  after `@` is needed because Cargo refuses a bare name when two versions of a crate are installed.
  A crate that a feature names is not taken out by the patch: Cargo would refuse the file. If
  `Cargo.lock` does not fit the manifest any more, the patch says so, as the version it works out
  from the old lock could lower what the project asks for.
* `go mod tidy` adds a removed module again, in its newest version, while the code still imports it.
  It also removes modules that a new version no longer needs. `go.mod` does not show which those are,
  so the simulation keeps them and names the candidates.
* Dart, Mix and Swift also get one command that names every package that moves. Swift otherwise
  reports success and changes nothing when another package has to follow, and Dart settles for an
  older version. For Mix that is `mix deps.unlock` and `mix deps.get`, because `mix deps.update`
  does not know indirect packages in a fresh checkout and moves neighbours too. All three install
  the newest version that fits; if a simulation chose an older one, it says how to get that.
* `nuget update` stops if the packages are not unpacked yet, so `nuget restore` comes first.

## AI analyst

`POST …/scans/{id}/analyst` runs in the API process (`analyst/`):

1. `evidence.py` turns stored results into numbered facts, chosen by fixed rules and by the
   packages and advisories the question names, up to `SG_LLM_EVIDENCE_CHARS`. Facts that do
   not fit are counted and the answer says so.
2. `service.py` sends the rules, the facts and the task to the provider (`provider.py`, one
   adapter for the OpenAI chat format). The model has no tools.
3. `check.py` compares advisory ids, versions and citations in the answer with the facts. If
   one is unknown the model gets one more try; what is still unknown is cut out and reported.
   Typographic hyphens and brackets are written the usual way first, or an invented CVE
   could pass unnoticed. Arithmetic and reasoning are not checked, which the page says.
4. The answer is stored with its facts, the check result and the model name.

`GET …/scans/{id}/report.md` is built from the database alone.

## Policies and monitoring

After the last stage `monitoring/finish.py` judges the scan by the enabled policies
(`policies.py`), compares it with the previous finished scan (`changes.py`) and writes
notifications. If that fails, the scan's own results stay. Each policy result keeps a copy of
the policy, so later edits do not change history; "Judge by current policies" replaces them.

Due scans are started by the worker's 30-second watch thread (`schedule.py`), under a row
lock and only if the repository has no scan under way. After a stop, one overdue scan runs,
not one per missed day.

`POST /api/v1/hooks/github/{repository}` accepts GitHub's push notices, and
`/api/v1/ci/*` serves CI jobs.

## Data model (current)

```
users ─< memberships >─ organizations ─< repositories ─< scans ─< scan_events
  │                          │                              ├──< scan_manifests
  └─< user_sessions          └─< audit_logs                 ├──< dependencies ─< dependency_edges
                                                            ├──< secret_findings
                                                            ├──< code_findings
                                                            ├──< container_findings
                                                            ├──< sbom_components
                                                            ├──< simulations
                                                            ├──< package_assessments
                                                            ├──< analyst_answers
                                                            ├──< policy_results >── policies (per organization)
                                                            ├──< notifications
                                                            └──< findings >── advisories (global)
```

* `dependencies` holds one row per package version (or project root) in a scan; edges keep
  the requesting range and kind (prod/dev/optional/peer).
* `advisories` is shared, non-tenant data: the OSV record as published (`raw`) plus the
  normalised fields. It is re-fetched only when OSV reports a newer `modified` time.
* `findings` link a dependency to an advisory with severity, fixed versions, the shortest
  path, a capped list of all paths, and deterministic remediation text.

* `scans.organization_id` is denormalised so tenant-scoped queries need no join.
* Enumerations are stored as constrained `VARCHAR` with `CHECK` constraints.
* A scan is a snapshot: later phases attach dependencies, findings and risk assessments
  to a scan id, so history comparison and What-If simulation have a fixed baseline.

## Key decisions

| Decision | Rationale |
|---|---|
| Static analysis only; never install or execute repository code | Untrusted input. Dependency graphs will come from lockfiles, with registry metadata only where no lockfile exists (and labelled as predicted). |
| Server-side sessions, httpOnly `SameSite=Lax` cookie, Origin check on unsafe methods | Same-origin app; revocable sessions; CSRF defence without tokens in JS. |
| 404 (not 403) for other organizations' resources | IDs cannot be probed across tenants. |
| One backend image, three roles | Shared models and settings; no drift between API and worker. |
| OSV.dev as the primary vulnerability source (phase 2) | Aggregates GHSA and ecosystem databases, and the OpenSSF malicious-packages feed. |
| Scanner jobs are files on a shared volume | The scanner needs no network, queue credentials or Docker socket. A heartbeat file tells the worker whether it is running. |
| Risk score computed by versioned, deterministic code | Reproducible and explainable; an LLM may explain it but never computes it. |
