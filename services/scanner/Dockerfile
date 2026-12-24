# Isolated scanner: runs third-party tools over untrusted source trees. It has no network,
# no credentials and no database access; see docker-compose.yml and docs/security.md.
# Tool images are pinned by digest (gitleaks 8.30.1, syft 1.58.0).
FROM ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f AS gitleaks
FROM anchore/syft@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03 AS syft

FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Same uid as the backend image: the two share the job volume.
RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home app \
 && mkdir -p /data/scanjobs /data/workspaces /opt/scanner/empty \
 && chown app:app /data/scanjobs /data/workspaces
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=syft /syft /usr/local/bin/syft
COPY gitleaks.toml runner.py /opt/scanner/
USER app
WORKDIR /tmp
CMD ["python", "-I", "/opt/scanner/runner.py"]
