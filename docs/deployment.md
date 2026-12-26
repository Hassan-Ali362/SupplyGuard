# Deployment

The default `docker compose up` is for your own computer: plain HTTP on `127.0.0.1`, development
settings. This page is about one server that others reach over HTTPS.

## Before you start

* A Linux server with Docker and Compose 2.24 or later. Plan 4 GB of memory and 20 GB of
  disk; uploads are kept for rescans, and an image can be 1 GB.
* A domain name and a TLS certificate: a folder with `fullchain.pem` and `privkey.pem`, owned by
  root. nginx reads them at start, so restart it after a renewal.
* Outgoing HTTPS to `api.osv.dev`, `registry.npmjs.org`, `api.npmjs.org`, `pypi.org`, `repo1.maven.org`,
  GitHub, the other registries listed in [security.md](security.md), and the model provider if you use the AI analyst.

## Install

`.env` next to `docker-compose.yml`:

```bash
POSTGRES_PASSWORD=…              # openssl rand -hex 24 (letters and digits only: it goes into a URL)
PUBLIC_URL=https://supplyguard.example.com
TLS_CERT_DIR=/etc/supplyguard/certs
SG_ALLOW_REGISTRATION=false      # the default here; true lets anybody create an account
```

```bash
export COMPOSE_FILE=docker-compose.yml:docker-compose.prod.yml
docker compose up -d --build
docker compose exec api python -m supplyguard.admin create-user you@example.com
```

`docker-compose.prod.yml` adds nginx with HTTPS as the only published service, secure cookies,
the real client address for rate limits, log rotation and memory limits, and leaves out the
development tools and the API documentation page. With unsafe settings (default database password,
insecure cookies, an `http://` address) the API and worker refuse to start and say why.

`POSTGRES_PASSWORD` counts only when the database is first created. To change it later, also run
`ALTER USER supplyguard PASSWORD '…'` in the database.

## Operate

| Task | Command |
|---|---|
| Update | `infra/backup.sh save …`, `git pull`, `docker compose up -d --build` (migrations run first) |
| Back up | `infra/backup.sh save /var/backups/supplyguard/$(date +%F)` |
| Restore | `infra/backup.sh restore /var/backups/supplyguard/2026-12-25` (replaces all data) |
| Forgotten password | `docker compose exec api python -m supplyguard.admin reset-password someone@example.com` |
| Remove old sessions | `docker compose exec api python -m supplyguard.admin cleanup` |
| Health | `docker compose ps`; the API's `/readyz` checks the database and Redis |
| Logs | `docker compose logs api worker scanner` (JSON, no request bodies or secret values) |

Keep a copy of the backups on another machine; they contain the uploaded source code.

## Limits

* One server. Files are on a local volume, and the worker and scanner share one, so they have to run
  on the same machine. More scans at once: raise `--concurrency` of the worker, and its memory. The
  scanner works through its jobs one at a time.
* Rebuild now and then to get fixes for the base images. The Python packages are pinned in
  `services/api/constraints.txt` and the scanner tools by digest; both need a deliberate update.
* No email: no address verification, no password reset by the user, no notifications by mail.
* The disk is not watched. Deleting a repository frees its archives.
