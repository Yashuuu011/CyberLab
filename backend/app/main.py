"""CyberLab FastAPI application entrypoint (Phase 3 Backend Architecture)."""

import asyncio
import logging
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api.router import api_router
from app.api.system import _build_health_payload
from app.config import PROJECT_ROOT, get_settings
from app.core import lab_models, models  # noqa: F401 — registers SQLAlchemy metadata
from app.core.errors import register_exception_handlers
from app.core.logging_config import configure_logging
from app.core.rate_limiter import rate_limiter
from app.core.scan_manager import get_unified_dashboard_stats
from app.core.seed import seed_database
from app.database import Base, SessionLocal, engine

logger = logging.getLogger("cyberlab")


def create_app() -> FastAPI:
    """Create and configure the CyberLab FastAPI application."""
    settings = get_settings()
    configure_logging(settings.log_dir, debug=settings.debug)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        logger.info(
            "Starting %s v%s (env=%s, db=%s, host=%s:%s, max_workers=%s)",
            settings.app_name,
            settings.app_version,
            settings.app_env,
            settings.database_engine,
            settings.host,
            settings.port,
            settings.max_workers,
        )
        # Ensure schema exists if launched fresh without Alembic, then seed idempotently
        Base.metadata.create_all(bind=engine)
        db = SessionLocal()
        try:
            seed_database(db, include_demo_data=True)
        finally:
            db.close()
        yield
        logger.info("Shutting down %s cleanly.", settings.app_name)

    app = FastAPI(
        title=f"{settings.app_name} API",
        version=settings.app_version,
        description=(
            "Modular Ethical Hacking & Cybersecurity Research Laboratory API. "
            "Includes JWT Auth, RBAC, hash-chained audit logging, scope authorization, "
            "rate limiting, and structured interfaces for Modules A–H + Reports."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    # CORS — strictly allow configured local origins only
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )

    # Request ID + global rate limit + defensive security headers + request log
    @app.middleware("http")
    async def request_context_and_headers(request: Request, call_next: Any):
        request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:12]
        request.state.request_id = request_id
        started = time.perf_counter()

        # Global lightweight rate limiter (skipping static assets)
        if settings.rate_limit_enabled and request.url.path.startswith("/api/"):
            client_ip = request.client.host if request.client else "unknown"
            allowed, retry_after = rate_limiter.allow(
                key=f"global:{client_ip}",
                max_requests=settings.rate_limit_default_requests,
                window_seconds=settings.rate_limit_window_seconds,
            )
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    headers={
                        "Retry-After": str(retry_after),
                        "X-Request-ID": request_id,
                    },
                    content={
                        "error": {
                            "code": "RATE_LIMIT_EXCEEDED",
                            "message": f"Too many requests. Retry in {retry_after}s.",
                            "path": request.url.path,
                            "request_id": request_id,
                        }
                    },
                )

        response = await call_next(request)

        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        logger.info(
            "%s %s -> %s (%.2f ms) [rid=%s]",
            request.method,
            request.url.path,
            response.status_code,
            elapsed_ms,
            request_id,
        )
        return response

    register_exception_handlers(app)
    app.include_router(api_router)

    @app.websocket("/ws/live")
    async def websocket_live_stream(websocket: WebSocket) -> None:
        """Stream real-time health and unified SOC dashboard updates every 3s."""
        origin = websocket.headers.get("origin")
        if origin and origin.rstrip("/") not in settings.cors_origin_list:
            await websocket.close(code=1008)
            return

        await websocket.accept()
        try:
            while True:
                db = SessionLocal()
                try:
                    payload = {
                        "type": "snapshot",
                        "health": _build_health_payload(db),
                        "dashboard": get_unified_dashboard_stats(db),
                    }
                finally:
                    db.close()
                await websocket.send_json(payload)
                await asyncio.sleep(3)
        except WebSocketDisconnect:
            logger.debug("Live WebSocket client disconnected.")
        except Exception as exc:
            logger.debug("Live WebSocket closed: %s", exc)

    # Low-RAM single-process mode: serve built React SPA if present
    frontend_dist = PROJECT_ROOT / "frontend" / "dist"
    assets_dir = frontend_dist / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/", include_in_schema=False)
        def serve_spa_root():
            index_file = frontend_dist / "index.html"
            if index_file.is_file():
                return FileResponse(str(index_file))
            return JSONResponse({"service": settings.app_name, "status": "ok"})
    else:

        @app.get("/", tags=["System & Core"])
        def root_info() -> dict[str, str]:
            return {
                "service": settings.app_name,
                "version": settings.app_version,
                "status": "ok",
                "health": "/api/health",
                "docs": "/docs",
            }

    return app


app = create_app()
