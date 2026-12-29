"""Phase 2 外部真實情資／DB-IP／CISA KEV／TWCERT/CC 統一同步 CLI。

用法（一律於專案 .venv 內執行）：
    .\\.venv\\Scripts\\python.exe -m pipeline.sync_all --enrich-events
"""

from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
from typing import Any

from backend.app.core.config import get_settings
from backend.app.db.database import get_connection, init_db
from backend.app.mock.seeder import seed_if_empty
from pipeline.advisories import sync_cisa_kev, sync_twcert_rss
from pipeline.geoip import GeoIpResolver, is_dbip_fresh, sync_dbip_city_lite
from pipeline.threat_intel import ThreatIntelMatcher, sync_threat_intel_feeds


def _pick_real_ips(
    db_path: Path,
    resolver: GeoIpResolver,
    matcher: ThreatIntelMatcher,
) -> list[tuple[str, str]]:
    """從真實同步的三大情資名單挑出 13 個在 DB-IP 中具有真實座標的代表性 IP。"""
    targets = [
        ("Spamhaus DROP", 4),
        ("CINS Army", 5),
        ("blocklist.de 攻擊來源", 4),
    ]
    chosen: list[tuple[str, str]] = []
    used_ips: set[str] = set()

    with get_connection(db_path) as conn:
        for feed_name, need in targets:
            rows = conn.execute(
                """
                SELECT indicator, indicator_type FROM threat_intel_entries
                WHERE feed_name = ?
                LIMIT 250
                """,
                (feed_name,),
            ).fetchall()
            picked_for_feed = 0
            for r in rows:
                if picked_for_feed >= need:
                    break
                ind = r["indicator"]
                try:
                    if r["indicator_type"] == "cidr":
                        net = ipaddress.ip_network(ind, strict=False)
                        if net.version != 4:
                            continue
                        candidate = str(net.network_address + (1 if net.num_addresses > 2 else 0))
                    else:
                        addr = ipaddress.ip_address(ind)
                        if addr.version != 4:
                            continue
                        candidate = str(addr)
                except ValueError:
                    continue
                if candidate in used_ips:
                    continue
                geo = resolver.lookup(candidate)
                if geo.is_private or geo.lat is None or geo.lon is None:
                    continue
                if not matcher.match(candidate):
                    continue
                used_ips.add(candidate)
                chosen.append((candidate, feed_name))
                picked_for_feed += 1
    return chosen


def enrich_events_with_real_data(db_path: Path, mmdb_path: Path) -> dict[str, Any]:
    """使用真實 DB-IP (.mmdb) 與真實情資名單豐富化現有事件（保留全部數學不變量 INV-1~INV-7）。"""
    matcher = ThreatIntelMatcher.from_db(db_path)
    with GeoIpResolver(mmdb_path) as resolver:
        if not resolver.available:
            return {"status": "skipped", "reason": "DB-IP MMDB 尚未下載"}

        with get_connection(db_path) as conn:
            # 找出原種子中被標記為命中情資的 13 個 IP（保持總 IP 數=57、有放行=2、全部阻擋=11）
            listed_rows = conn.execute(
                """
                SELECT src_ip, COUNT(*) AS cnt,
                       SUM(CASE WHEN action = 'detect' THEN 1 ELSE 0 END) AS det_cnt
                FROM security_events
                WHERE intel_hits_json != '[]'
                GROUP BY src_ip
                ORDER BY det_cnt DESC, cnt DESC
                """
            ).fetchall()

            real_candidates = _pick_real_ips(db_path, resolver, matcher)
            ip_remap: dict[str, str] = {}
            if len(real_candidates) >= len(listed_rows):
                for idx, row in enumerate(listed_rows):
                    old_ip = row["src_ip"]
                    new_ip, _ = real_candidates[idx]
                    ip_remap[old_ip] = new_ip

            # 1. 套用真實惡意 IP 映射（同步更新 blocked_ips）
            for old_ip, new_ip in ip_remap.items():
                conn.execute("UPDATE security_events SET src_ip = ? WHERE src_ip = ?", (new_ip, old_ip))
                geo_new = resolver.lookup(new_ip)
                hits_new = matcher.match(new_ip)
                reason = f"命中真實情資 {', '.join(hits_new)}" if hits_new else "命中惡意名單"
                conn.execute(
                    "UPDATE blocked_ips SET ip = ?, country_name = ?, reason = ? WHERE ip = ?",
                    (new_ip, geo_new.country_name, reason, old_ip),
                )

            # 2. 對全部不重複來源 IP 重新執行真實 DB-IP GeoIP 查詢
            all_ips = [r["src_ip"] for r in conn.execute("SELECT DISTINCT src_ip FROM security_events").fetchall()]
            geo_resolved_count = 0
            real_intel_hit_ips = 0
            for ip_str in all_ips:
                geo = resolver.lookup(ip_str)
                if geo.is_private:
                    conn.execute(
                        """
                        UPDATE security_events
                        SET is_private_ip = 1, country_code = NULL, country_name = '內網/未知',
                            city = 'Private Network', lat = NULL, lon = NULL
                        WHERE src_ip = ?
                        """,
                        (ip_str,),
                    )
                    continue
                conn.execute(
                    """
                    UPDATE security_events
                    SET is_private_ip = 0, country_code = ?, country_name = ?,
                        city = ?, lat = ?, lon = ?
                    WHERE src_ip = ?
                    """,
                    (geo.country_code, geo.country_name, geo.city, geo.lat, geo.lon, ip_str),
                )
                geo_resolved_count += 1

                hits = matcher.match(ip_str)
                if hits:
                    real_intel_hit_ips += 1
                    conn.execute(
                        "UPDATE security_events SET intel_hits_json = ? WHERE src_ip = ?",
                        (json.dumps(hits, ensure_ascii=False), ip_str),
                    )
                else:
                    conn.execute(
                        "UPDATE security_events SET intel_hits_json = '[]' WHERE src_ip = ?",
                        (ip_str,),
                    )

            conn.commit()

    return {
        "status": "ok",
        "remapped_listed_ips": len(ip_remap),
        "geo_resolved_ips": geo_resolved_count,
        "real_intel_hit_ips": real_intel_hit_ips,
    }


def run_advisories_sync(db_path: Path | None = None) -> dict[str, Any]:
    """僅同步資安新聞與重大漏洞通報（CISA KEV + TWCERT/CC TVN/新聞 + TWISA 告警）。"""
    target_db = db_path or get_settings().DB_PATH
    init_db(target_db)

    report: dict[str, Any] = {}
    print("[1/2] 同步 CISA KEV 官方漏洞目錄 ...")
    report["cisa_kev"] = sync_cisa_kev(target_db)
    print(f"      -> {report['cisa_kev']}")

    print("[2/2] 同步 TWISA 資安告警與 TWCERT/CC（TVN／資安新聞）RSS（defusedxml 防 XXE）...")
    report["twcert_rss"] = sync_twcert_rss(target_db)
    for k, v in report["twcert_rss"].items():
        print(f"      -> {k}: {v}")

    return report


def run_sync(
    *,
    skip_dbip: bool = False,
    dbip_max_age_days: int | None = None,
    enrich_events: bool = False,
    include_advisories: bool = True,
) -> dict[str, Any]:
    settings = get_settings()
    init_db(settings.DB_PATH)
    seed_if_empty(settings.DB_PATH, settings.SITES_CONFIG_PATH)

    report: dict[str, Any] = {}
    if skip_dbip:
        print("[1/4] 略過 DB-IP 下載（--skip-dbip）")
    elif dbip_max_age_days is not None and is_dbip_fresh(settings.GEOIP_MMDB_PATH, dbip_max_age_days):
        print(f"[1/4] DB-IP City Lite 仍在 {dbip_max_age_days} 天有效期內，略過重複下載")
        report["dbip"] = {"status": "cached", "path": settings.GEOIP_MMDB_PATH.name}
    else:
        print("[1/4] 同步 DB-IP City Lite (.mmdb) ...")
        report["dbip"] = sync_dbip_city_lite(settings.GEOIP_MMDB_PATH, settings.DB_PATH)
        print(f"      -> {report['dbip']}")

    print("[2/4] 同步威脅情資名單（Spamhaus DROP v4/v6、CINS Army、blocklist.de、Feodo）...")
    report["threat_intel"] = sync_threat_intel_feeds(settings.DB_PATH)
    for k, v in report["threat_intel"].items():
        print(f"      -> {k}: {v}")

    if include_advisories:
        print("[3/4] 同步 CISA KEV 官方漏洞目錄 ...")
        report["cisa_kev"] = sync_cisa_kev(settings.DB_PATH)
        print(f"      -> {report['cisa_kev']}")

        print("[4/4] 同步 TWCERT/CC TVN 與資安新聞 RSS（defusedxml 防 XXE）...")
        report["twcert_rss"] = sync_twcert_rss(settings.DB_PATH)
        for k, v in report["twcert_rss"].items():
            print(f"      -> {k}: {v}")
    else:
        print("[3-4/4] 略過新聞與漏洞公告（由獨立新聞排程器控管）")

    if enrich_events:
        print("[+] 使用真實 DB-IP 與真實情資名單豐富化戰情牆事件資料 ...")
        report["enrich"] = enrich_events_with_real_data(settings.DB_PATH, settings.GEOIP_MMDB_PATH)
        print(f"      -> {report['enrich']}")

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="WAF 資安戰情中心 Phase 2 真實情資與 DB-IP 同步工具")
    parser.add_argument("--skip-dbip", action="store_true", help="略過 DB-IP City Lite 下載")
    parser.add_argument("--enrich-events", action="store_true", help="以真實 DB-IP 與真實情資豐富化現有事件")
    parser.add_argument(
        "--advisories-only",
        action="store_true",
        help="僅同步 CISA KEV、TWISA 資安告警與 TWCERT/CC RSS",
    )
    args = parser.parse_args()
    if args.advisories_only:
        run_advisories_sync()
        return
    run_sync(skip_dbip=args.skip_dbip, enrich_events=args.enrich_events)


if __name__ == "__main__":
    main()
