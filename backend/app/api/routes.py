"""REST API 與 SSE 即時推播端點（Phase 1 MVP：全唯讀，無寫入反控端點）。"""

from __future__ import annotations

import asyncio
import json
from typing import AsyncGenerator

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sse_starlette.sse import EventSourceResponse

from backend.app.core.config import Settings, get_settings
from backend.app.services.dashboard_service import DashboardService

router = APIRouter(prefix="/api/v1")


class WatchlistCreateRequest(BaseModel):
    ip: str = Field(..., min_length=2, max_length=64)
    label: str = Field(default="", max_length=80)
    notes: str = Field(default="", max_length=240)
    alert_enabled: bool = Field(default=True)


class AlertAckRequest(BaseModel):
    alert_id: str | None = Field(default=None, max_length=80)


class NewsScheduleUpdateRequest(BaseModel):
    enabled: bool = Field(default=True)
    interval_min: int = Field(..., ge=5, le=1440)


def get_service(settings: Settings = Depends(get_settings)) -> DashboardService:
    return DashboardService(db_path=settings.DB_PATH, settings=settings)


@router.get("/health")
def health_check(service: DashboardService = Depends(get_service)) -> dict[str, str]:
    summary = service.get_summary("24h")
    return {
        "status": "ok",
        "mode": "phase1_mvp_readonly",
        "collector_status": summary["collector_status"],
        "server_time": summary["server_time"],
    }


@router.get("/dashboard/summary")
def dashboard_summary(
    window: str = Query(default="24h"),
    service: DashboardService = Depends(get_service),
):
    try:
        return service.get_summary(window=window)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/dashboard/rankings")
def dashboard_rankings(
    by: str = Query(default="country"),
    limit: int = Query(default=10, ge=1, le=50),
    window: str = Query(default="24h"),
    service: DashboardService = Depends(get_service),
):
    try:
        return service.get_rankings(by=by, limit=limit, window=window)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/dashboard/map")
def dashboard_map(
    window: str = Query(default="24h"),
    service: DashboardService = Depends(get_service),
):
    try:
        return service.get_map_data(window=window)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/dashboard/map/replay")
def dashboard_map_replay(
    window: str = Query(default="24h"),
    limit: int = Query(default=120, ge=1, le=500),
    service: DashboardService = Depends(get_service),
):
    try:
        return {"items": service.get_map_replay(window=window, limit=limit)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/dashboard/trends/hourly")
def dashboard_hourly_trends(
    window: str = Query(default="24h"),
    service: DashboardService = Depends(get_service),
):
    try:
        return {"window": window, "points": service.get_hourly_trends(window=window)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/events")
def list_events(
    window: str = Query(default="24h"),
    action: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    attack_type: str | None = Query(default=None),
    site_id: str | None = Query(default=None),
    src_ip: str | None = Query(default=None),
    country: str | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    tool: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=128),
    page: int = Query(default=1, ge=1, le=1000),
    size: int = Query(default=50, ge=1, le=200),
    service: DashboardService = Depends(get_service),
):
    try:
        return service.list_events(
            window=window,
            action=action,
            severity=severity,
            attack_type=attack_type,
            site_id=site_id,
            src_ip=src_ip,
            country=country,
            rule_id=rule_id,
            tool=tool,
            q=q,
            page=page,
            size=size,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/events/export")
def export_events_csv(
    window: str = Query(default="24h"),
    action: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    attack_type: str | None = Query(default=None),
    site_id: str | None = Query(default=None),
    src_ip: str | None = Query(default=None),
    country: str | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    tool: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=128),
    service: DashboardService = Depends(get_service),
) -> Response:
    try:
        csv_text = service.export_events_csv(
            window=window,
            action=action,
            severity=severity,
            attack_type=attack_type,
            site_id=site_id,
            src_ip=src_ip,
            country=country,
            rule_id=rule_id,
            tool=tool,
            q=q,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return Response(
        content=("\ufeff" + csv_text).encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="waf-events-export.csv"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/events/{event_id}")
def get_event_detail(
    event_id: str,
    service: DashboardService = Depends(get_service),
):
    item = service.get_event_detail(event_id)
    if not item:
        raise HTTPException(status_code=404, detail="找不到指定的資安事件")
    return item


@router.get("/sites/status")
def sites_status(
    window: str = Query(default="24h"),
    service: DashboardService = Depends(get_service),
):
    try:
        return {"items": service.get_sites_status(window=window)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/http/summary")
def http_summary(
    window: str = Query(default="24h"),
    service: DashboardService = Depends(get_service),
):
    try:
        return service.get_http_summary(window=window)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/blocks")
def list_blocks(service: DashboardService = Depends(get_service)):
    """唯讀封鎖清單（Phase 1–2 不開放 POST/DELETE 反控寫入）。"""
    return {"readonly": True, "items": service.get_blocks()}


@router.get("/hosts/health")
def hosts_health(service: DashboardService = Depends(get_service)):
    return {"items": service.get_hosts_health()}


@router.get("/intel/matches")
def intel_matches(
    window: str = Query(default="24h"),
    service: DashboardService = Depends(get_service),
):
    try:
        return service.get_intel_matches(window=window)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/intel/cves")
def intel_cves(
    window: str = Query(default="24h"),
    service: DashboardService = Depends(get_service),
):
    try:
        return {"items": service.get_cves(window=window)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/intel/news")
def intel_news(
    limit: int = Query(default=20, ge=1, le=50),
    service: DashboardService = Depends(get_service),
):
    return {"items": service.get_news(limit=limit)}


@router.get("/intel/news/schedule")
def get_news_schedule(
    request: Request,
    service: DashboardService = Depends(get_service),
):
    """查詢資安新聞與重大漏洞自動抓取排程設定。"""
    is_syncing = bool(getattr(request.app.state, "news_sync_in_progress", False))
    next_override = getattr(request.app.state, "news_next_sync_at", None)
    return service.get_news_sync_settings(
        is_syncing=is_syncing,
        next_sync_at_override=next_override,
    )


@router.put("/intel/news/schedule")
def update_news_schedule(
    payload: NewsScheduleUpdateRequest,
    request: Request,
    service: DashboardService = Depends(get_service),
):
    """更新並持久化資安新聞與重大漏洞自動抓取排程設定，並即時喚醒背景排程器。"""
    try:
        updated = service.update_news_sync_settings(
            enabled=payload.enabled,
            interval_min=payload.interval_min,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if not updated["enabled"]:
        request.app.state.news_next_sync_at = None
    else:
        request.app.state.news_next_sync_at = updated["next_sync_at"]

    wakeup = getattr(request.app.state, "news_sync_wakeup", None)
    if isinstance(wakeup, asyncio.Event):
        wakeup.set()

    is_syncing = bool(getattr(request.app.state, "news_sync_in_progress", False))
    updated["is_syncing"] = is_syncing
    return updated


@router.post("/intel/news/sync")
async def trigger_news_sync_now(
    request: Request,
    service: DashboardService = Depends(get_service),
):
    """立即手動執行一次資安新聞與重大漏洞抓取（TWISA、TWCERT/CC、CISA KEV）。"""
    from pipeline.sync_all import run_advisories_sync

    lock = getattr(request.app.state, "news_sync_lock", None)
    if not isinstance(lock, asyncio.Lock):
        lock = asyncio.Lock()
        request.app.state.news_sync_lock = lock

    if lock.locked():
        raise HTTPException(status_code=409, detail="新聞與重大漏洞同步正在執行中，請稍候")

    async with lock:
        request.app.state.news_sync_in_progress = True
        try:
            results = await asyncio.to_thread(run_advisories_sync, service.db_path)
        finally:
            request.app.state.news_sync_in_progress = False

    wakeup = getattr(request.app.state, "news_sync_wakeup", None)
    if isinstance(wakeup, asyncio.Event):
        wakeup.set()

    schedule = service.get_news_sync_settings(is_syncing=False)
    request.app.state.news_next_sync_at = schedule["next_sync_at"]
    return {"status": "ok", "results": results, "schedule": schedule}


@router.get("/intel/sync-status")
def intel_sync_status(service: DashboardService = Depends(get_service)):
    """唯讀查詢 DB-IP 與外部情資／漏洞／新聞之同步狀態。"""
    return service.get_sync_status()


@router.get("/intel/major-vulns")
def intel_major_vulns(
    limit: int = Query(default=30, ge=1, le=100),
    q: str | None = Query(default=None, max_length=128),
    ransomware_only: bool = Query(default=False),
    service: DashboardService = Depends(get_service),
):
    """唯讀查詢重大漏洞資安訊息（CISA KEV 官方目錄 + 本站命中數 + TWCERT/CC TVN）。"""
    return service.get_major_vulns(limit=limit, q=q, ransomware_only=ransomware_only)


@router.get("/ips/attackers")
def attacker_ips(
    window: str = Query(default="24h"),
    service: DashboardService = Depends(get_service),
):
    try:
        return {"items": service.get_attacker_ips(window=window)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/ips/lookup")
def lookup_ip(
    ip: str = Query(..., min_length=2, max_length=64),
    window: str = Query(default="30d"),
    service: DashboardService = Depends(get_service),
):
    """純本機離線 IP 威脅偵測（DB-IP + CIDR 情資 + WAF 歷史攻擊）。"""
    try:
        return service.lookup_ip(ip_raw=ip, window=window)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/watchlist")
def get_watchlist(
    window: str = Query(default="24h"),
    service: DashboardService = Depends(get_service),
):
    try:
        return service.list_watched_ips(window=window)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/watchlist")
def create_watchlist_ip(
    payload: WatchlistCreateRequest,
    service: DashboardService = Depends(get_service),
):
    try:
        return service.add_watched_ip(
            ip_raw=payload.ip,
            label=payload.label,
            notes=payload.notes,
            alert_enabled=payload.alert_enabled,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/watchlist/{ip}")
def delete_watchlist_ip(
    ip: str,
    service: DashboardService = Depends(get_service),
):
    try:
        removed = service.remove_watched_ip(ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not removed:
        raise HTTPException(status_code=404, detail="找不到指定的監控 IP")
    return {"deleted": True, "ip": ip}


@router.get("/watchlist/alerts")
def get_watchlist_alerts(
    unread_only: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    service: DashboardService = Depends(get_service),
):
    return {"items": service.list_watched_alerts(unread_only=unread_only, limit=limit)}


@router.post("/watchlist/alerts/ack")
def ack_watchlist_alerts(
    payload: AlertAckRequest,
    service: DashboardService = Depends(get_service),
):
    updated = service.acknowledge_alerts(alert_id=payload.alert_id)
    return {"acknowledged": updated}


@router.get("/stream/events")
async def stream_events(
    request: Request,
    service: DashboardService = Depends(get_service),
) -> EventSourceResponse:
    """SSE 即時推播頻道（支援 Last-Event-ID 與心跳註解）。"""
    last_id_header = request.headers.get("last-event-id", "0")
    try:
        last_seq = max(0, int(last_id_header))
    except ValueError:
        last_seq = 0

    if last_seq == 0:
        last_seq = service.get_max_seq()

    async def event_generator() -> AsyncGenerator[dict[str, str], None]:
        nonlocal last_seq
        tick = 0
        # 連線建立立即發送一次 kpi_tick 快照
        summary = service.get_summary("24h")
        yield {
            "event": "kpi_tick",
            "data": json.dumps(
                {
                    "server_time": summary["server_time"],
                    "last_log_time": summary["last_log_time"],
                    "collector_status": summary["collector_status"],
                    "kpi": summary["kpi"],
                },
                ensure_ascii=False,
            ),
        }
        while True:
            if await request.is_disconnected():
                break
            await asyncio.sleep(4)
            tick += 1
            new_events = service.get_events_since_seq(last_seq, limit=10)
            for ev in new_events:
                last_seq = max(last_seq, int(ev["seq"]))
                yield {
                    "id": str(ev["seq"]),
                    "event": "security_event",
                    "data": json.dumps(ev, ensure_ascii=False),
                }
                watch_alert = service.record_watched_ip_event_if_monitored(ev)
                if watch_alert is not None:
                    yield {
                        "event": "watch_alert",
                        "data": json.dumps(watch_alert, ensure_ascii=False),
                    }
            if new_events or tick % 2 == 0:
                s = service.get_summary("24h")
                yield {
                    "event": "kpi_tick",
                    "data": json.dumps(
                        {
                            "server_time": s["server_time"],
                            "last_log_time": s["last_log_time"],
                            "collector_status": s["collector_status"],
                            "kpi": s["kpi"],
                        },
                        ensure_ascii=False,
                    ),
                }
            else:
                yield {"comment": "heartbeat"}

    return EventSourceResponse(event_generator())
