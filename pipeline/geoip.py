"""DB-IP City Lite 離線 MMDB 同步與地理定位查詢模組（CC BY 4.0）。"""

from __future__ import annotations

import gzip
import ipaddress
import json
import os
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import maxminddb

from backend.app.db.database import get_connection
from pipeline.http_client import download_to_file_safe

MAX_COMPRESSED_BYTES = 120_000_000
MAX_DECOMPRESSED_BYTES = 250_000_000  # Anti-gzip-bomb ceiling

COUNTRY_ZH_TW: dict[str, str] = {
    "TW": "台灣",
    "US": "美國",
    "CN": "中國",
    "HK": "香港",
    "MO": "澳門",
    "JP": "日本",
    "KR": "韓國",
    "SG": "新加坡",
    "MY": "馬來西亞",
    "TH": "泰國",
    "VN": "越南",
    "PH": "菲律賓",
    "ID": "印尼",
    "IN": "印度",
    "AU": "澳洲",
    "NZ": "紐西蘭",
    "GB": "英國",
    "DE": "德國",
    "FR": "法國",
    "NL": "荷蘭",
    "CH": "瑞士",
    "LU": "盧森堡",
    "SI": "斯洛維尼亞",
    "SC": "塞席爾",
    "SE": "瑞典",
    "NO": "挪威",
    "FI": "芬蘭",
    "DK": "丹麥",
    "PL": "波蘭",
    "CZ": "捷克",
    "AT": "奧地利",
    "BE": "比利時",
    "IE": "愛爾蘭",
    "ES": "西班牙",
    "IT": "義大利",
    "PT": "葡萄牙",
    "RO": "羅馬尼亞",
    "BG": "保加利亞",
    "HU": "匈牙利",
    "UA": "烏克蘭",
    "RU": "俄羅斯",
    "TR": "土耳其",
    "IL": "以色列",
    "AE": "阿聯酋",
    "SA": "沙烏地阿拉伯",
    "ZA": "南非",
    "BR": "巴西",
    "AR": "阿根廷",
    "CL": "智利",
    "MX": "墨西哥",
    "CA": "加拿大",
    "PA": "巴拿馬",
    "CY": "賽普勒斯",
    "LT": "立陶宛",
    "LV": "拉脫維亞",
    "EE": "愛沙尼亞",
    "MD": "摩爾多瓦",
    "KZ": "哈薩克",
    "IR": "伊朗",
    "PK": "巴基斯坦",
    "BD": "孟加拉",
    "EG": "埃及",
    "NG": "奈及利亞",
    "KE": "肯亞",
    "MA": "摩洛哥",
    "CO": "哥倫比亞",
    "PE": "秘魯",
    "EC": "厄瓜多",
    "UY": "烏拉圭",
    "SK": "斯洛伐克",
    "HR": "克羅埃西亞",
    "RS": "塞爾維亞",
    "GR": "希臘",
    "IS": "冰島",
    "GE": "喬治亞",
    "AM": "亞美尼亞",
    "AZ": "亞塞拜然",
    "UZ": "烏茲別克",
}


def _utc_iso(dt: datetime | None = None) -> str:
    return (dt or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _candidate_dbip_urls(now: datetime | None = None) -> list[str]:
    dt = now or datetime.now(timezone.utc)
    ym_cur = dt.strftime("%Y-%m")
    prev_dt = (dt.replace(day=1) - timedelta(days=1))
    ym_prev = prev_dt.strftime("%Y-%m")
    return [
        f"https://download.db-ip.com/free/dbip-city-lite-{ym_cur}.mmdb.gz",
        f"https://download.db-ip.com/free/dbip-city-lite-{ym_prev}.mmdb.gz",
        "https://cdn.jsdelivr.net/npm/dbip-city-lite/dbip-city-lite.mmdb.gz",
    ]


def _upsert_sync_meta(
    db_path: Path,
    source_key: str,
    display_name: str,
    source_url: str,
    status: str,
    record_count: int = 0,
    last_error: str = "",
    meta: dict[str, Any] | None = None,
) -> None:
    now_iso = _utc_iso()
    with get_connection(db_path) as conn:
        if status == "ok":
            conn.execute(
                """
                INSERT INTO sync_metadata (source_key, display_name, source_url, last_synced_at, record_count, status, last_error, meta_json)
                VALUES (?, ?, ?, ?, ?, 'ok', '', ?)
                ON CONFLICT(source_key) DO UPDATE SET
                    display_name=excluded.display_name,
                    source_url=excluded.source_url,
                    last_synced_at=excluded.last_synced_at,
                    record_count=excluded.record_count,
                    status='ok',
                    last_error='',
                    meta_json=excluded.meta_json
                """,
                (source_key, display_name, source_url, now_iso, record_count, json.dumps(meta or {}, ensure_ascii=False)),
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


def _open_mmdb(path: Path) -> maxminddb.Reader:
    """以 Python 原生 Unicode 檔案控制代碼開啟 MMDB，避開 Windows C 擴充套件中文路徑 Errno 42 問題。"""
    fh = path.open("rb")
    try:
        return maxminddb.open_database(fh, mode=maxminddb.MODE_AUTO)
    except Exception:
        fh.close()
        raise


def is_dbip_fresh(mmdb_path: Path, max_age_days: int = 7) -> bool:
    """檢查本地 DB-IP MMDB 是否存在、大小合理且尚未超過更新天數上限。"""
    if not mmdb_path.exists():
        return False
    stat = mmdb_path.stat()
    if stat.st_size < 1_000_000:
        return False
    age_sec = datetime.now(timezone.utc).timestamp() - stat.st_mtime
    return age_sec < max_age_days * 86400


def sync_dbip_city_lite(mmdb_path: Path, db_path: Path) -> dict[str, Any]:
    """下載並原子替換 DB-IP City Lite (.mmdb)，含解壓上限防護（防 gzip bomb）。"""
    mmdb_path.parent.mkdir(parents=True, exist_ok=True)
    last_err = ""
    for url in _candidate_dbip_urls():
        tmp_gz: Path | None = None
        tmp_mmdb: Path | None = None
        try:
            fd_gz, gz_name = tempfile.mkstemp(suffix=".mmdb.gz", dir=str(mmdb_path.parent))
            os.close(fd_gz)
            tmp_gz = Path(gz_name)

            compressed_bytes = download_to_file_safe(
                url,
                tmp_gz,
                max_bytes=MAX_COMPRESSED_BYTES,
                timeout_sec=120.0,
            )

            fd_out, out_name = tempfile.mkstemp(suffix=".mmdb.tmp", dir=str(mmdb_path.parent))
            os.close(fd_out)
            tmp_mmdb = Path(out_name)

            decompressed_bytes = 0
            with gzip.open(tmp_gz, "rb") as src, tmp_mmdb.open("wb") as dst:
                while True:
                    chunk = src.read(131072)
                    if not chunk:
                        break
                    decompressed_bytes += len(chunk)
                    if decompressed_bytes > MAX_DECOMPRESSED_BYTES:
                        raise ValueError(f"MMDB 解壓超過安全上限 {MAX_DECOMPRESSED_BYTES} bytes")
                    dst.write(chunk)

            # 驗證 MMDB 結構可正常開啟後才原子替換
            with _open_mmdb(tmp_mmdb) as reader:
                meta = reader.metadata()
                build_epoch = meta.build_epoch
                node_count = meta.node_count
                db_type = meta.database_type

            os.replace(tmp_mmdb, mmdb_path)
            tmp_mmdb = None
            build_iso = _utc_iso(datetime.fromtimestamp(build_epoch, tz=timezone.utc))
            result = {
                "status": "ok",
                "url": url,
                "compressed_bytes": compressed_bytes,
                "decompressed_bytes": decompressed_bytes,
                "database_type": db_type,
                "build_date": build_iso,
                "node_count": node_count,
            }
            _upsert_sync_meta(
                db_path,
                source_key="dbip_city_lite",
                display_name="DB-IP City Lite (GeoIP)",
                source_url=url,
                status="ok",
                record_count=int(node_count),
                meta=result,
            )
            return result
        except Exception as exc:
            last_err = str(exc)
        finally:
            for tmp in (tmp_gz, tmp_mmdb):
                if tmp and tmp.exists():
                    try:
                        tmp.unlink()
                    except OSError:
                        pass

    _upsert_sync_meta(
        db_path,
        source_key="dbip_city_lite",
        display_name="DB-IP City Lite (GeoIP)",
        source_url="https://db-ip.com/db/download/ip-to-city-lite",
        status="error",
        last_error=last_err or "全部 DB-IP 下載來源皆失敗",
    )
    return {"status": "error", "error": last_err}


@dataclass(frozen=True)
class GeoLookupResult:
    is_private: bool
    country_code: str | None
    country_name: str
    city: str | None
    lat: float | None
    lon: float | None


class GeoIpResolver:
    """DB-IP MMDB 離線查詢器（缺失時自動優雅降級，不中斷系統運作）。"""

    def __init__(self, mmdb_path: Path) -> None:
        self.mmdb_path = mmdb_path
        self._reader: maxminddb.Reader | None = None
        if mmdb_path.exists():
            self._reader = _open_mmdb(mmdb_path)

    @property
    def available(self) -> bool:
        return self._reader is not None

    def close(self) -> None:
        if self._reader is not None:
            self._reader.close()
            self._reader = None

    def __enter__(self) -> "GeoIpResolver":
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def lookup(self, ip_str: str) -> GeoLookupResult:
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return GeoLookupResult(True, None, "內網/未知", None, None, None)

        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
            return GeoLookupResult(True, None, "內網/未知", "Private Network", None, None)

        if self._reader is None:
            return GeoLookupResult(False, None, "未知", None, None, None)

        try:
            data = self._reader.get(ip_str)
        except Exception:
            return GeoLookupResult(False, None, "未知", None, None, None)

        if not isinstance(data, dict):
            return GeoLookupResult(False, None, "未知", None, None, None)

        country = data.get("country") if isinstance(data.get("country"), dict) else {}
        cc = country.get("iso_code")
        names = country.get("names") if isinstance(country.get("names"), dict) else {}
        zh_name = COUNTRY_ZH_TW.get(str(cc).upper()) if cc else None
        cn = zh_name or names.get("zh-CN") or names.get("en") or "未知"

        city_obj = data.get("city") if isinstance(data.get("city"), dict) else {}
        city_names = city_obj.get("names") if isinstance(city_obj.get("names"), dict) else {}
        city = city_names.get("en") or city_names.get("zh-CN")

        loc = data.get("location") if isinstance(data.get("location"), dict) else {}
        lat = loc.get("latitude")
        lon = loc.get("longitude")
        if lat is None or lon is None or (float(lat) == 0.0 and float(lon) == 0.0):
            return GeoLookupResult(False, cc, str(cn), city, None, None)

        return GeoLookupResult(False, cc, str(cn), city, round(float(lat), 4), round(float(lon), 4))
