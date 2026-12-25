import tempfile
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text

from supplyguard.api.errors import install_error_handlers
from supplyguard.api.routes import (
    analyst,
    auth,
    ci,
    compare,
    findings,
    graph,
    licenses,
    monitoring,
    orgs,
    packages,
    repositories,
    scanners,
    scans,
    simulations,
)
from supplyguard.config import get_settings
from supplyguard.db import get_engine
from supplyguard.logging import configure_logging, log
from supplyguard.security.middleware import (
    BodySizeLimitMiddleware,
    OriginCheckMiddleware,
    SecurityHeadersMiddleware,
)
from supplyguard.security.ratelimit import get_redis


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    # Uploads are buffered here while they arrive. /tmp is a small in-memory file system in
    # the container, too small for an exported image.
    folder = get_settings().storage_root / "incoming"
    folder.mkdir(parents=True, exist_ok=True)
    tempfile.tempdir = str(folder)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)
    production = settings.environment == "production"

    app = FastAPI(
        title="SupplyGuard API",
        version="0.1.0",
        docs_url=None if production else "/api/docs",
        openapi_url=None if production else "/api/openapi.json",
        redoc_url=None,
        lifespan=_lifespan,
    )
    install_error_handlers(app)

    @app.middleware("http")
    async def request_context(request: Request, call_next):  # noqa: ANN001, ANN202
        request_id = uuid.uuid4().hex
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(request_id=request_id)
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        if request.url.path not in ("/healthz", "/readyz"):
            log.info(
                "request", method=request.method, path=request.url.path, status=response.status_code
            )
        return response

    # Starlette runs the last-added middleware first (outermost): headers wrap every
    # response, including rejections from the origin and body-size checks.
    app.add_middleware(
        BodySizeLimitMiddleware,
        default_limit=1024 * 1024,
        upload_limit=settings.max_upload_bytes + 1024 * 1024,
        image_limit=settings.max_image_bytes + 1024 * 1024,
        cookie_name=settings.session_cookie_name,
    )
    app.add_middleware(
        OriginCheckMiddleware,
        allowed_origins=settings.allowed_origins,
        cookie_name=settings.session_cookie_name,
    )
    app.add_middleware(SecurityHeadersMiddleware)

    for router in (
        auth.router,
        orgs.router,
        repositories.router,
        scans.router,
        findings.router,
        graph.router,
        scanners.router,
        licenses.router,
        compare.router,
        simulations.router,
        packages.router,
        analyst.router,
        monitoring.router,
        ci.router,
    ):
        app.include_router(router, prefix="/api/v1")

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/readyz", include_in_schema=False)
    def readyz() -> JSONResponse:
        checks = {}
        try:
            with get_engine().connect() as conn:
                conn.execute(text("SELECT 1"))
            checks["database"] = "ok"
        except Exception:
            checks["database"] = "unavailable"
        try:
            get_redis().ping()
            checks["redis"] = "ok"
        except Exception:
            checks["redis"] = "unavailable"
        ready = all(v == "ok" for v in checks.values())
        return JSONResponse({"ready": ready, "checks": checks}, status_code=200 if ready else 503)

    return app


app = create_app()
