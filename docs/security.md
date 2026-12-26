# Security notes

SupplyGuard processes untrusted archives and source trees, so its own security is part
of the product. This document lists what is defended, how, and what is not (yet).

## Untrusted archives (`ingestion/zip_safety.py`)

| Threat | Control | Test |
|---|---|---|
| Path traversal (`../`, absolute, drive letters, backslashes, NUL) | Entry names normalised and rejected; resolved target must stay under the workspace | `test_malicious_names_rejected`, `test_traversal_archive_writes_nothing_outside` |
| Symlinks / device files | Never created; skipped and reported to the user | `test_symlinks_are_skipped_not_created` |
| ZIP bombs | Entry-count cap; per-file and total caps on **actual** decompressed bytes; ratio cap | `test_zip_bomb_ratio_rejected`, `test_bomb_passing_upload_check_fails_during_extraction` |
| Lying size headers | Stop when bytes exceed the declared size | `test_lying_header_is_caught_on_actual_bytes` |
| Duplicate / overlapping entries | Duplicates rejected; CPython rejects overlaps | `test_duplicate_entries_rejected` |
| Encrypted entries | Rejected | `test_encrypted_entries_rejected` |
| Nested archives | Stored as plain files, never recursively extracted | — |
| Oversized uploads | Body-size middleware (counts streamed bytes) + streaming cap during storage | `test_oversized_upload_rejected` |

Repository code is never executed and dependencies are never installed.

## Outbound requests (SSRF)

User input supplies only a GitHub owner, repository and ref, each validated against
GitHub's naming rules. URLs are built against `api.github.com`; the archive redirect is
followed manually and only to `codeload.github.com`. The optional API token is never
sent to the download host. (`test_github.py`)

The vulnerability stage sends **only package names and versions** to the fixed OSV.dev
API (`SG_OSV_API_URL`); never file contents or repository names. Advisory ids from
responses are validated before being used in a URL, and response bodies are size-capped.

What-if simulations also ask the public registries (`registry.npmjs.org`, `pypi.org`,
`index.crates.io`, `proxy.golang.org`, `repo1.maven.org`, `repo.packagist.org`,
`api.nuget.org`, `pub.dev`, `repo.hex.pm`, `github.com` and `raw.githubusercontent.com` for Swift
packages, `index.rubygems.org`, and `rubygems.org` and `hex.pm` for licences) about the packages involved. The hosts are fixed,
names are checked against each registry's own rules before they enter a URL, redirects are
not followed (except once within `github.com`, for renamed repositories), and the number and size of answers are limited. Only metadata is read; no
package is downloaded or run. Names from a private index are sent if they are part of a
simulated change.

Every scan also asks `registry.npmjs.org` and `pypi.org` for the metadata of its npm and
Python packages, and `api.npmjs.org` for the downloads of the few whose name resembles a
well-known one. The answers are cached for a day. Package metadata is untrusted text: it is
length-limited, matched against patterns and shown as plain text, never run.

A scan with `pom.xml` files reads the POM files of their dependencies from
`repo1.maven.org`, at most 10,000 and for at most three minutes, cached for a week. Only the
fixed host is asked: repositories named in a POM are ignored. XML with a DOCTYPE is refused,
which rules out entity expansion.

Names and versions reach a suggested command only if they match a strict pattern, since
people copy those commands into a shell.

## Scanner tools (`services/scanner`)

Gitleaks, Syft and Semgrep are third-party programs reading hostile input, so they run in their own
container: no network, no credentials, no database, read-only root and source tree, all
capabilities dropped, with memory, CPU, PID, time and output-size limits. Images are pinned
by digest. A job names a tool from a fixed list and a scan id, never a path or command.
Tool output is treated as untrusted when the worker reads it.

* **Secret values never leave Gitleaks.** It runs with `--redact=100`, and only the rule,
  file, line and entropy are passed on, not the matched line.
* **A repository cannot switch detection off.** Its `.gitleaks.toml`, `.gitleaksignore`,
  `gitleaks:allow` comments, `.syft.yaml`, `.semgrepignore`, `.gitignore` and `nosemgrep`
  comments have no effect.
* **Code excerpts hide possible secrets.** Any line Gitleaks flagged is replaced before it
  is stored. If the secret check did not finish, no excerpts are stored. A secret that
  Gitleaks does not recognise can still appear in an excerpt.
* **Semgrep runs only the bundled rules** (`services/scanner/rules`), with metrics and
  version checks off.
* `services/scanner/selftest.py` checks these with the real tools, and
  every code rule against a vulnerable and a safe example. Gitleaks' own default
  allowlist (such as lockfiles and `node_modules`) still applies.
* If the scanner is down or a tool fails, the scan is **partial**, never clean.

The original archive is kept for rescans, so any secret in it is still in the storage
volume until the repository is deleted.

**Exported images** are never started, loaded into Docker or unpacked by the worker, which reads
only `manifest.json` and the settings file from the archive. Syft unpacks the layers inside
the scanner container, on the job volume, with limits per file (2 GB) and in all (3 GB), and the
copy is deleted afterwards. Values of variables that look like secrets are not stored in
findings, only the names. The uploaded image itself is kept for rescans, like other archives.

## Third-party advisory content

Advisory summaries, details and references come from public databases and are treated as
untrusted: rendered as plain text (never HTML or Markdown), references limited to
well-formed `http(s)` URLs opened with `rel="noopener noreferrer nofollow"`.

## AI analyst

* Off by default. When on, scan facts and the question go to the configured provider; the
  page names the provider, host and model before anything is sent. Secret values are never
  stored, so never sent; matched code lines are left out as well. File paths and private
  package names are sent.
* Prompt injection: advisory, package and file text can contain instructions. It is
  shortened, stripped of control characters and delimited as data, and the model is told to
  ignore instructions in it. That is not a guarantee. The damage is limited by design: the
  model has no tools, cannot write to findings, scores or policies, and its output is shown
  without links, images or HTML, also in the downloaded report.
* The API key is read from the environment by the API container only, is never logged, and
  provider error texts are not passed on.
* Questions are limited per user (40 an hour) and recorded in the audit log without their text.

## Webhooks and CI tokens

* GitHub notices are accepted only with a valid HMAC-SHA256 signature made with the
  repository's own secret, compared in constant time; unknown repositories get the same
  answer. A notice only starts a scan: the code comes from GitHub, not from the notice.
  Repeats of a commit are ignored for ten minutes, and scans per repository are limited.
* The webhook secret has to be stored readable to check signatures. All it allows is starting
  a scan of that repository. SupplyGuard makes no outgoing webhook calls.
* CI tokens are random, stored as SHA-256, shown once, expire after at most a year and stop
  working when their creator is no longer an admin. They open only `/api/v1/ci/*`. The CI
  script does not follow redirects, so the token cannot be sent to another server.

## Lockfiles

Lockfiles are parsed as data (JSON, `yaml` safe loader, a hand-written Yarn v1 reader),
with size caps. Packages resolved from git, tarball URLs or local paths are kept in the
graph but never looked up, since a registry advisory says nothing about them.

Python, Go and Rust files are parsed the same way (TOML, JSON, hand-written readers for
requirements files, `go.mod`, `Gemfile.lock`, `mix.lock` and `gradle.lockfile`). Manifests that
are programs (`Gemfile`, `mix.exs`, `build.gradle`, `Package.swift`) are searched as text, never run.
`-r`/`-c` includes are followed only inside the extracted source tree, URLs in requirements
files are never fetched, and credentials in them are stripped before anything is stored.
Registry package names and versions are sent to OSV.dev; that includes the names of
packages that come from a private index.

## Authentication and tenancy

* argon2id password hashing; timing-equalised verification for unknown accounts.
* Server-side sessions; the cookie holds a random token, the database stores its SHA-256.
  Logout revokes server-side.
* Cookie: `HttpOnly`, `SameSite=Lax`, `Secure` when `SG_SESSION_COOKIE_SECURE=true`.
* CSRF: state-changing requests carrying the session cookie must send an allowed `Origin`
  (or `Referer`); otherwise 403.
* Every org-scoped route resolves the caller's membership first; other tenants' resources
  return 404. Role checks for write (member) and delete (admin).
* Rate limits (Redis): login per IP and per email, registration per IP, scan creation per user.
* Audit log: registration, login success/failure, repository create/delete, scan create.
* Validation errors never echo submitted values.
* Request bodies are read before the caller is identified, so requests without a session cookie or
  token are cut off at 1 MB, also on the upload routes.
* With `SG_ENVIRONMENT=production` the services refuse to start with the default database
  password, insecure cookies or an address without HTTPS.

## HTTP hardening

API: `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Cache-Control: no-store`,
request ID. Web: CSP (`default-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`),
`nosniff`, `X-Frame-Options`, `Permissions-Policy`. Only the web port is published, on
`127.0.0.1`.

## Known limitations

| Limitation | Impact | Plan |
|---|---|---|
| CSP allows `'unsafe-inline'` scripts | Weaker XSS defence-in-depth | A nonce per request would mean giving up the prerendered pages |
| Without the production setup there is no trustworthy client IP | Per-IP rate limits apply to all clients as one bucket (per-email login limits still work) | `docker-compose.prod.yml` puts nginx in front, which sets it |
| Docker is the only isolation boundary for ingestion | Adequate for parsing; not for executing code (which never happens) | Third-party tools already run in a separate network-less container; gVisor/microVM if dynamic analysis is ever added |
| No email verification, no password reset by the user | The person running the server creates accounts and resets passwords (`supplyguard.admin`); registration is closed in the production setup | Email delivery |
| Private GitHub repositories unsupported | — | GitHub App integration |
| Workspaces volume is shared by concurrent scans | Per-scan directories, deleted after each scan | The scanner sees all current workspaces, read-only |
