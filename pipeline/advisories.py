"""真實漏洞與資安新聞通報同步模組（CISA KEV JSON + TWCERT/CC RSS，防 XXE）。"""

from __future__ import annotations

import hashlib
import html
import json
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from defusedxml import ElementTree as SafeET

from backend.app.db.database import get_connection
from pipeline.http_client import fetch_bytes_safe

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
TWCERT_TVN_RSS_URL = "https://www.twcert.org.tw/tw/rss-132-1.xml"
TWCERT_NEWS_RSS_URL = "https://www.twcert.org.tw/tw/rss-104-1.xml"
TWISA_ALERTS_RSS_URL = "https://www.twisa.org/security-alerts/rss.xml"

_TAG_RE = re.compile(r"<[^>]+>")
_SPACE_RE = re.compile(r"\s+")


def _utc_iso(dt: datetime | None = None) -> str:
    return (dt or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean_plain_text(raw: str, max_len: int = 220) -> str:
    text = html.unescape(raw or "")
    text = _TAG_RE.sub(" ", text)
    text = _SPACE_RE.sub(" ", text).strip()
    if len(text) > max_len:
        return text[: max_len - 1] + "…"
    return text


def _is_safe_http_url(url: str) -> bool:
    try:
        parsed = urlparse(url.strip())
        return parsed.scheme in ("https", "http") and bool(parsed.hostname)
    except ValueError:
        return False


def _parse_pub_date(raw: str) -> str:
    if not raw:
        return _utc_iso()
    try:
        dt = parsedate_to_datetime(raw.strip())
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return _utc_iso(dt)
    except Exception:
        return _utc_iso()


def _upsert_sync_meta(
    db_path: Path,
    source_key: str,
    display_name: str,
    source_url: str,
    status: str,
    record_count: int = 0,
    last_error: str = "",
) -> None:
    now_iso = _utc_iso()
    with get_connection(db_path) as conn:
        if status == "ok":
            conn.execute(
                """
                INSERT INTO sync_metadata (source_key, display_name, source_url, last_synced_at, record_count, status, last_error, meta_json)
                VALUES (?, ?, ?, ?, ?, 'ok', '', '{}')
                ON CONFLICT(source_key) DO UPDATE SET
                    display_name=excluded.display_name,
                    source_url=excluded.source_url,
                    last_synced_at=excluded.last_synced_at,
                    record_count=excluded.record_count,
                    status='ok',
                    last_error=''
                """,
                (source_key, display_name, source_url, now_iso, record_count),
            )
        else:
            conn.execute(
                """
                INSERT INTO sync_metadata (source_key, display_name, source_url, last_synced_at, record_count, status, last_error, meta_json)
                VALUES (?, ?, ?, NULL, 0, 'error', ?, '{}')
                ON CONFLICT(source_key) DO UPDATE SET
                    display_name=excluded.display_name,
                    source_url=excluded.source_url,
                    status='error',
                    last_error=excluded.last_error
                """,
                (source_key, display_name, source_url, last_error[:500]),
            )
        conn.commit()


def sync_cisa_kev(db_path: Path) -> dict[str, Any]:
    """同步 CISA KEV 官方 JSON 目錄（僅擷取白名單欄位）。"""
    try:
        raw = fetch_bytes_safe(CISA_KEV_URL, max_bytes=15_000_000, timeout_sec=30.0)
        payload = json.loads(raw.decode("utf-8"))
        vulns = payload.get("vulnerabilities") if isinstance(payload, dict) else None
        if not isinstance(vulns, list) or not vulns:
            raise ValueError("CISA KEV 回應不含 vulnerabilities 清單")

        now_iso = _utc_iso()
        rows: list[tuple[str, ...]] = []
        for item in vulns:
            if not isinstance(item, dict):
                continue
            cve_id = str(item.get("cveID") or "").strip()
            if not cve_id.startswith("CVE-"):
                continue
            rows.append(
                (
                    cve_id,
                    "CISA KEV",
                    _clean_plain_text(str(item.get("vendorProject") or ""), 80),
                    _clean_plain_text(str(item.get("product") or ""), 80),
                    _clean_plain_text(str(item.get("vulnerabilityName") or ""), 160),
                    _clean_plain_text(str(item.get("shortDescription") or ""), 280),
                    _clean_plain_text(str(item.get("dateAdded") or ""), 20),
                    _clean_plain_text(str(item.get("dueDate") or ""), 20),
                    _clean_plain_text(str(item.get("knownRansomwareCampaignUse") or ""), 30),
                    now_iso,
                )
            )
        if not rows:
            raise ValueError("CISA KEV 解析結果為 0 筆")

        with get_connection(db_path) as conn:
            conn.execute("DELETE FROM cve_catalog WHERE source = 'CISA KEV'")
            conn.executemany(
                """
                INSERT INTO cve_catalog (
                    cve_id, source, vendor_project, product, title, summary,
                    date_added, due_date, known_ransomware, synced_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            conn.commit()

        _upsert_sync_meta(db_path, "cisa_kev", "CISA KEV 漏洞目錄", CISA_KEV_URL, "ok", len(rows))
        return {"status": "ok", "count": len(rows)}
    except Exception as exc:
        _upsert_sync_meta(db_path, "cisa_kev", "CISA KEV 漏洞目錄", CISA_KEV_URL, "error", last_error=str(exc))
        return {"status": "error", "error": str(exc)}


def parse_rss_items_safe(raw_xml: bytes, source_label: str, default_severity: str, limit: int = 12) -> list[dict[str, str]]:
    """使用 defusedxml 安全解析 RSS/XML（阻擋 XXE / Entity Expansion / DTD）。"""
    root = SafeET.fromstring(raw_xml)
    channel = root.find("channel")
    item_nodes = channel.findall("item") if channel is not None else root.findall(".//item")

    items: list[dict[str, str]] = []
    for node in item_nodes:
        title = _clean_plain_text(node.findtext("title") or "", 160)
        link = (node.findtext("link") or "").strip()
        desc = _clean_plain_text(node.findtext("description") or "", 200)
        pub = _parse_pub_date(node.findtext("pubDate") or "")
        if not title or not _is_safe_http_url(link):
            continue
        item_id = f"rss_{hashlib.sha256((source_label + link).encode('utf-8')).hexdigest()[:12]}"
        sev = default_severity
        if any(k in title.lower() for k in ("高風險", "重大", "漏洞", "cve-", "零時差", "zero-day", "rce")):
            sev = "high"
        items.append(
            {
                "item_id": item_id,
                "source": source_label,
                "published_at": pub,
                "title": title,
                "severity": sev,
                "summary": desc or title,
                "url": link,
            }
        )
        if len(items) >= limit:
            break
    return items


def sync_twcert_rss(db_path: Path) -> dict[str, Any]:
    """同步 TWCERT/CC（TVN／資安新聞）與 TWISA 資安告警官方 RSS（防 XXE）。"""
    collected: list[dict[str, str]] = []
    feed_results: dict[str, Any] = {}

    for key, label, url, default_sev, lim in (
        ("twisa_alerts_rss", "TWISA 資安告警", TWISA_ALERTS_RSS_URL, "high", 15),
        ("twcert_tvn_rss", "TWCERT/CC TVN", TWCERT_TVN_RSS_URL, "high", 10),
        ("twcert_news_rss", "TWCERT/CC 新聞", TWCERT_NEWS_RSS_URL, "medium", 12),
    ):
        try:
            raw = fetch_bytes_safe(url, max_bytes=5_000_000, timeout_sec=20.0)
            parsed = parse_rss_items_safe(raw, label, default_sev, limit=lim)
            if not parsed:
                raise ValueError("RSS 解析結果為 0 筆")
            collected.extend(parsed)
            _upsert_sync_meta(db_path, key, label, url, "ok", len(parsed))
            feed_results[key] = {"status": "ok", "count": len(parsed)}
        except Exception as exc:
            _upsert_sync_meta(db_path, key, label, url, "error", last_error=str(exc))
            feed_results[key] = {"status": "error", "error": str(exc)}

    if collected:
        collected.sort(key=lambda x: x["published_at"], reverse=True)
        with get_connection(db_path) as conn:
            conn.execute("DELETE FROM security_news")
            conn.executemany(
                """
                INSERT OR REPLACE INTO security_news (item_id, source, published_at, title, severity, summary, url)
                VALUES (:item_id, :source, :published_at, :title, :severity, :summary, :url)
                """,
                collected[:40],
            )
            conn.commit()
    return feed_results
