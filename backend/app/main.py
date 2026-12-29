"""WAF 資安戰情中心 FastAPI 應用程式入口（Phase 1 MVP，全唯讀本機服務）。"""

from __future__ import annotations

import asyncio
import time
import uuid
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timedelta, timezone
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
from backend.app.services.dashboard_service import DashboardService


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
    """背景排程：每 N 分鐘自動同步外部真實威脅情資 IP 名單（DB-IP 依天數快取；新聞與漏洞由獨立排程器負責）。"""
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
                    include_advisories=False,
                )


async def _news_sync_loop(app: FastAPI, settings: Settings) -> None:
    """獨立背景排程：依 app_settings / NEWS_SYNC_INTERVAL_MIN（預設 60 分鐘）抓取 TWISA、TWCERT/CC 與 CISA KEV。"""
    from pipeline.sync_all import run_advisories_sync

    wakeup: asyncio.Event = app.state.news_sync_wakeup
    lock: asyncio.Lock = app.state.news_sync_lock
    last_attempt_mono: float | None = None

    while True:
        cfg = DashboardService(settings.DB_PATH, settings).get_news_sync_settings()
        if not cfg["enabled"]:
            app.state.news_next_sync_at = None
            wakeup.clear()
            await wakeup.wait()
            continue

        interval_sec = max(300, int(cfg["interval_min"]) * 60)
        now_utc = datetime.now(timezone.utc)
        wait_sec = 5.0
        if cfg["last_synced_at"]:
            with suppress(ValueError):
                last_dt = datetime.fromisoformat(str(cfg["last_synced_at"]).replace("Z", "+00:00"))
                elapsed = (now_utc - last_dt).total_seconds()
                wait_sec = max(5.0, interval_sec - elapsed)

        if last_attempt_mono is not None:
            since_attempt = time.monotonic() - last_attempt_mono
            wait_sec = max(wait_sec, interval_sec - since_attempt)

        app.state.news_next_sync_at = (now_utc + timedelta(seconds=wait_sec)).strftime("%Y-%m-%dT%H:%M:%SZ")
        wakeup.clear()
        try:
            await asyncio.wait_for(wakeup.wait(), timeout=wait_sec)
            continue
        except asyncio.TimeoutError:
            pass

        if lock.locked():
            continue
        async with lock:
            app.state.news_sync_in_progress = True
            last_attempt_mono = time.monotonic()
            try:
                with suppress(Exception):
                    await asyncio.to_thread(run_advisories_sync, settings.DB_PATH)
            finally:
                app.state.news_sync_in_progress = False


def create_app(settings_override: Settings | None = None) -> FastAPI:
    settings = settings_override or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
        init_db(settings.DB_PATH)
        seed_if_empty(settings.DB_PATH, settings.SITES_CONFIG_PATH)

        app.state.news_sync_wakeup = asyncio.Event()
        app.state.news_sync_lock = asyncio.Lock()
        app.state.news_sync_in_progress = False
        app.state.news_next_sync_at = None

        bg_tasks: list[asyncio.Task[None]] = []
        if settings.DEMO_LIVE_SIMULATOR:
            lag = _last_log_lag_sec(settings.DB_PATH)
            if lag is None or lag > settings.LOG_HEARTBEAT_YELLOW_SEC:
                with suppress(Exception):
                    insert_live_sample_event(settings.DB_PATH)
            bg_tasks.append(asyncio.create_task(_demo_live_loop(settings)))

        if settings.AUTO_SYNC_ENABLED:
            bg_tasks.append(asyncio.create_task(_auto_sync_loop(settings)))
            bg_tasks.append(asyncio.create_task(_news_sync_loop(app, settings)))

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
        allow_methods=["GET", "POST", "PUT", "DELETE"],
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
