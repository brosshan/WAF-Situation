"""真實威脅情資名單同步與 CIDR/IP 快速比對引擎（Spamhaus DROP / CINS Army / blocklist.de / Feodo）。"""

from __future__ import annotations

import bisect
import ipaddress
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from backend.app.db.database import get_connection
from pipeline.http_client import fetch_bytes_safe


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_spamhaus_drop_json(raw: bytes) -> list[tuple[str, str]]:
    """解析 Spamhaus DROP v4/v6 JSON Lines（略過檔尾 metadata 物件）。"""
    results: list[tuple[str, str]] = []
    seen: set[str] = set()
    for line in raw.decode("utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        cidr = obj.get("cidr")
        if not isinstance(cidr, str):
            continue
        try:
            net = ipaddress.ip_network(cidr.strip(), strict=False)
        except ValueError:
            continue
        key = str(net)
        if key not in seen:
            seen.add(key)
            results.append((key, "cidr"))
    return results


def parse_plain_ip_list(raw: bytes) -> list[tuple[str, str]]:
    """嚴格逐行解析純文字 IP 或 CIDR 名單（略過註解與非合法 IP 行）。"""
    results: list[tuple[str, str]] = []
    seen: set[str] = set()
    for line in raw.decode("utf-8", errors="ignore").splitlines():
        token = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not token:
            continue
        try:
            if "/" in token:
                net = ipaddress.ip_network(token, strict=False)
                key = str(net)
                ind_type = "cidr"
            else:
                addr = ipaddress.ip_address(token)
                key = str(addr)
                ind_type = "ip"
        except ValueError:
            continue
        if key not in seen:
            seen.add(key)
            results.append((key, ind_type))
    return results


@dataclass(frozen=True)
class FeedSpec:
    source_key: str
    feed_name: str
    url: str
    parser: Callable[[bytes], list[tuple[str, str]]]
    max_bytes: int = 10_000_000


FEED_SPECS: tuple[FeedSpec, ...] = (
    FeedSpec(
        source_key="spamhaus_drop_v4",
        feed_name="Spamhaus DROP",
        url="https://www.spamhaus.org/drop/drop_v4.json",
        parser=parse_spamhaus_drop_json,
    ),
    FeedSpec(
        source_key="spamhaus_drop_v6",
        feed_name="Spamhaus DROP v6",
        url="https://www.spamhaus.org/drop/drop_v6.json",
        parser=parse_spamhaus_drop_json,
    ),
    FeedSpec(
        source_key="cins_army",
        feed_name="CINS Army",
        url="https://cinsscore.com/list/ci-badguys.txt",
        parser=parse_plain_ip_list,
    ),
    FeedSpec(
        source_key="blocklist_de_all",
        feed_name="blocklist.de 攻擊來源",
        url="https://lists.blocklist.de/lists/all.txt",
        parser=parse_plain_ip_list,
    ),
    FeedSpec(
        source_key="feodo_tracker",
        feed_name="Feodo Tracker",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        parser=parse_plain_ip_list,
    ),
)


def _replace_feed_rows(
    db_path: Path,
    spec: FeedSpec,
    entries: list[tuple[str, str]],
) -> None:
    now_iso = _utc_iso()
    with get_connection(db_path) as conn:
        # 原子交易替換單一情資來源（避免清空其他來源或寫入半套資料）
        conn.execute("DELETE FROM threat_intel_entries WHERE feed_name = ?", (spec.feed_name,))
        conn.executemany(
            """
            INSERT OR IGNORE INTO threat_intel_entries (indicator, indicator_type, feed_name, synced_at)
            VALUES (?, ?, ?, ?)
            """,
            [(ind, ind_type, spec.feed_name, now_iso) for ind, ind_type in entries],
        )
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
            (spec.source_key, spec.feed_name, spec.url, now_iso, len(entries)),
        )
        conn.commit()


def _record_feed_error(db_path: Path, spec: FeedSpec, err_msg: str) -> None:
    with get_connection(db_path) as conn:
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
            (spec.source_key, spec.feed_name, spec.url, err_msg[:500]),
        )
        conn.commit()


def sync_threat_intel_feeds(
    db_path: Path,
    specs: tuple[FeedSpec, ...] = FEED_SPECS,
) -> dict[str, dict[str, Any]]:
    """逐一同步威脅情資來源；任一來源失敗時保留既有有效快取。"""
    results: dict[str, dict[str, Any]] = {}
    for spec in specs:
        try:
            raw = fetch_bytes_safe(spec.url, max_bytes=spec.max_bytes, timeout_sec=30.0)
            entries = spec.parser(raw)
            if not entries:
                raise ValueError("解析結果為 0 筆，拒絕覆蓋既有快取")
            _replace_feed_rows(db_path, spec, entries)
            results[spec.source_key] = {"status": "ok", "count": len(entries), "feed_name": spec.feed_name}
        except Exception as exc:
            _record_feed_error(db_path, spec, str(exc))
            results[spec.source_key] = {"status": "error", "error": str(exc), "feed_name": spec.feed_name}
    return results


class ThreatIntelMatcher:
    """記憶體 O(1) 單 IP + 二分搜尋 IPv4/IPv6 CIDR 區間比對器。"""

    def __init__(self) -> None:
        self._exact_ips: dict[str, set[str]] = {}
        self._v4_starts: list[int] = []
        self._v4_ranges: list[tuple[int, int, str]] = []
        self._v6_starts: list[int] = []
        self._v6_ranges: list[tuple[int, int, str]] = []

    def add_indicator(self, indicator: str, indicator_type: str, feed_name: str) -> None:
        if indicator_type == "ip":
            try:
                norm = str(ipaddress.ip_address(indicator))
                self._exact_ips.setdefault(norm, set()).add(feed_name)
            except ValueError:
                return
        else:
            try:
                net = ipaddress.ip_network(indicator, strict=False)
                start_int = int(net.network_address)
                end_int = int(net.broadcast_address)
                if net.version == 4:
                    self._v4_ranges.append((start_int, end_int, feed_name))
                else:
                    self._v6_ranges.append((start_int, end_int, feed_name))
            except ValueError:
                return

    def finalize(self) -> None:
        self._v4_ranges.sort(key=lambda x: x[0])
        self._v4_starts = [x[0] for x in self._v4_ranges]
        self._v6_ranges.sort(key=lambda x: x[0])
        self._v6_starts = [x[0] for x in self._v6_ranges]

    @classmethod
    def from_db(cls, db_path: Path) -> "ThreatIntelMatcher":
        matcher = cls()
        with get_connection(db_path) as conn:
            rows = conn.execute(
                "SELECT indicator, indicator_type, feed_name FROM threat_intel_entries"
            ).fetchall()
        for r in rows:
            matcher.add_indicator(r["indicator"], r["indicator_type"], r["feed_name"])
        matcher.finalize()
        return matcher

    def match(self, ip_str: str) -> list[str]:
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return []
        hits: set[str] = set()
        norm = str(addr)
        if norm in self._exact_ips:
            hits.update(self._exact_ips[norm])

        ip_int = int(addr)
        starts = self._v4_starts if addr.version == 4 else self._v6_starts
        ranges = self._v4_ranges if addr.version == 4 else self._v6_ranges
        idx = bisect.bisect_right(starts, ip_int)
        # 往回掃描涵蓋可能重疊的較大網段（實務上限 64）
        scan_start = max(0, idx - 64)
        for j in range(idx - 1, scan_start - 1, -1):
            s_int, e_int, fname = ranges[j]
            if s_int <= ip_int <= e_int:
                hits.add(fname)
        return sorted(hits)
