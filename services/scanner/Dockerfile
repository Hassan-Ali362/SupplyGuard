# Isolated scanner: runs third-party tools over untrusted source trees. It has no network,
# no credentials and no database access; see docker-compose.yml and docs/security.md.
# Tool images are pinned by digest (gitleaks 8.30.1, syft 1.58.0, semgrep 1.189.0).
FROM ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f AS gitleaks
FROM anchore/syft@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03 AS syft

FROM semgrep/semgrep@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Same uid as the backend image: the two share the job volume.
RUN addgroup -S -g 10001 app && adduser -S -D -H -u 10001 -G app app \
 && mkdir -p /data/scanjobs /data/workspaces /opt/scanner/empty \
 && chown app:app /data/scanjobs /data/workspaces
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=syft /syft /usr/local/bin/syft
COPY gitleaks.toml runner.py /opt/scanner/
COPY rules /opt/scanner/rules
USER app
WORKDIR /tmp
ENTRYPOINT []
CMD ["python3", "-I", "/opt/scanner/runner.py"]
