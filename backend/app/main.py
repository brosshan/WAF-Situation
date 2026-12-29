"""WAF 資安戰情中心 FastAPI 應用程式入口（Phase 1 MVP，全唯讀本機服務）。"""

from __future__ import annotations

import asyncio
import uuid
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timezone
from typing import AsyncGenerator

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from backend.app.api.routes import router as api_router
from backend.app.core.config import Settings, get_settings
from backend.app.db.database import get_connection, init_db
from backend.app.mock.live_generator import insert_live_sample_event
from backend.app.mock.seeder import seed_if_empty


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """套用安全回應標頭（CSP、nosniff、DENY、no-referrer、no-store）。"""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response


def _last_log_lag_sec(db_path) -> float | None:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT MAX(timestamp) AS last_ts FROM security_events").fetchone()
    if not row or not row["last_ts"]:
        return None
    last_dt = datetime.fromisoformat(str(row["last_ts"]).replace("Z", "+00:00"))
    return (datetime.now(timezone.utc) - last_dt).total_seconds()


async def _demo_live_loop(settings: Settings) -> None:
    interval = max(5, int(settings.DEMO_LIVE_INTERVAL_SEC))
    while True:
        await asyncio.sleep(interval)
        with suppress(Exception):
            insert_live_sample_event(settings.DB_PATH)


async def _auto_sync_loop(settings: Settings) -> None:
    """背景排程：每 N 分鐘自動同步外部真實情資、CISA KEV 與 TWCERT/CC RSS（DB-IP 依天數快取）。"""
    from pipeline.sync_all import run_sync

    interval_sec = max(60, int(settings.AUTO_SYNC_INTERVAL_MIN) * 60)
    sync_lock = asyncio.Lock()
    while True:
        await asyncio.sleep(interval_sec)
        if sync_lock.locked():
            continue
        async with sync_lock:
            with suppress(Exception):
                await asyncio.to_thread(
                    run_sync,
                    dbip_max_age_days=settings.DBIP_REFRESH_DAYS,
                    enrich_events=False,
                )


def create_app(settings_override: Settings | None = None) -> FastAPI:
    settings = settings_override or get_settings()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
        init_db(settings.DB_PATH)
        seed_if_empty(settings.DB_PATH, settings.SITES_CONFIG_PATH)

        bg_tasks: list[asyncio.Task[None]] = []
        if settings.DEMO_LIVE_SIMULATOR:
            lag = _last_log_lag_sec(settings.DB_PATH)
            if lag is None or lag > settings.LOG_HEARTBEAT_YELLOW_SEC:
                with suppress(Exception):
                    insert_live_sample_event(settings.DB_PATH)
            bg_tasks.append(asyncio.create_task(_demo_live_loop(settings)))

        if settings.AUTO_SYNC_ENABLED:
            bg_tasks.append(asyncio.create_task(_auto_sync_loop(settings)))

        try:
            yield
        finally:
            for t in bg_tasks:
                t.cancel()
            for t in bg_tasks:
                with suppress(asyncio.CancelledError):
                    await t

    app = FastAPI(
        title="WAF 資安戰情中心 API",
        version="0.2.0-mvp",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Accept", "Content-Type", "Last-Event-ID"],
    )
    app.add_middleware(SecurityHeadersMiddleware)

    @app.exception_handler(HTTPException)
    async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
        req_id = f"req_{uuid.uuid4().hex[:8]}"
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": f"HTTP_{exc.status_code}",
                    "message": str(exc.detail),
                    "request_id": req_id,
                }
            },
        )

    app.include_router(api_router)
    return app


app = create_app()
