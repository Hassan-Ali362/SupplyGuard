# Shared image for the API, the migration job and the Celery worker.
FROM python:3.13-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --system --gid 10001 app && useradd --system --uid 10001 --gid app --no-create-home app

WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
ARG INSTALL_DEV=false
RUN if [ "$INSTALL_DEV" = "true" ]; then pip install ".[dev]"; else pip install .; fi

COPY alembic.ini ./
COPY migrations ./migrations
COPY tests ./tests

RUN mkdir -p /data/storage /data/workspaces /data/scanjobs && chown -R app:app /data
USER app

EXPOSE 8000
# Client IPs from X-Forwarded-For are handled by the app (SG_TRUST_PROXY_HEADERS), not
# uvicorn, and the API is only reachable through the web container's proxy.
CMD ["uvicorn", "supplyguard.api.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers"]
