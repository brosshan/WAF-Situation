"""Phase 2 外部情資與 DB-IP 管線離線安全性測試（SSRF / XXE / CIDR / 降級保留）。"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from defusedxml.common import DefusedXmlException

from backend.app.db.database import get_connection, init_db
from pipeline.advisories import parse_rss_items_safe
from pipeline.geoip import GeoIpResolver
from pipeline.http_client import SsrfBlockedError, validate_outbound_url
from pipeline.threat_intel import (
    FeedSpec,
    ThreatIntelMatcher,
    parse_plain_ip_list,
    parse_spamhaus_drop_json,
    sync_threat_intel_feeds,
)


def test_ssrf_allowlist_blocks_dangerous_urls():
    # Reject HTTP
    with pytest.raises(SsrfBlockedError):
        validate_outbound_url("http://www.spamhaus.org/drop/drop_v4.json", resolve_dns=False)

    # Reject non-allowlisted domain
    with pytest.raises(SsrfBlockedError):
        validate_outbound_url("https://evil.example.com/list.txt", resolve_dns=False)

    # Reject cloud metadata & localhost
    with pytest.raises(SsrfBlockedError):
        validate_outbound_url("https://169.254.169.254/latest/meta-data/", resolve_dns=False)
    with pytest.raises(SsrfBlockedError):
        validate_outbound_url("https://127.0.0.1:8000/api/v1/health", resolve_dns=False)

    # Reject non-443 port & embedded credentials
    with pytest.raises(SsrfBlockedError):
        validate_outbound_url("https://www.spamhaus.org:8443/drop/drop_v4.json", resolve_dns=False)
    with pytest.raises(SsrfBlockedError):
        validate_outbound_url("https://user:pass@www.spamhaus.org/drop/drop_v4.json", resolve_dns=False)

    # Reject DNS rebinding to private IP
    with patch("pipeline.http_client.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 443))]):
        with pytest.raises(SsrfBlockedError):
            validate_outbound_url("https://www.spamhaus.org/drop/drop_v4.json", resolve_dns=True)

    # Allow valid official URLs (skip live DNS lookup in unit test)
    assert (
        validate_outbound_url("https://www.spamhaus.org/drop/drop_v4.json", resolve_dns=False)
        == "https://www.spamhaus.org/drop/drop_v4.json"
    )
    assert (
        validate_outbound_url("https://www.twisa.org/security-alerts/rss.xml", resolve_dns=False)
        == "https://www.twisa.org/security-alerts/rss.xml"
    )


def test_rss_parser_blocks_xxe_and_unsafe_links():
    xxe_payload = b"""<?xml version="1.0"?>
    <!DOCTYPE foo [
      <!ENTITY xxe SYSTEM "file:///etc/passwd">
    ]>
    <rss><channel><item><title>&xxe;</title><link>https://www.twcert.org.tw/a</link></item></channel></rss>
    """
    with pytest.raises(DefusedXmlException):
        parse_rss_items_safe(xxe_payload, "TWCERT/CC", "high")

    clean_rss = b"""<?xml version="1.0" encoding="utf-8"?>
    <rss><channel>
      <item>
        <title><![CDATA[<b>Test CVE-2026-1234</b>]]></title>
        <link>https://www.twcert.org.tw/tw/cp-132-1.html</link>
        <description><![CDATA[<script>alert(1)</script>Summary text]]></description>
      </item>
      <item>
        <title>Bad JS Link</title>
        <link>javascript:alert(1)</link>
        <description>Should be dropped</description>
      </item>
    </channel></rss>
    """
    items = parse_rss_items_safe(clean_rss, "TWCERT/CC TVN", "medium")
    assert len(items) == 1
    assert items[0]["severity"] == "high"
    assert "<script>" not in items[0]["summary"]
    assert "<b>" not in items[0]["title"]


def test_parsers_and_cidr_matcher():
    ndjson = (
        b'{"cidr":"198.51.100.0/24","sblid":"SBL123"}\n'
        b'{"cidr":"2001:db8:abcd::/48","sblid":"SBL456"}\n'
        b'{"type":"metadata","count":2}\n'
    )
    v4v6 = parse_spamhaus_drop_json(ndjson)
    assert ("198.51.100.0/24", "cidr") in v4v6
    assert ("2001:db8:abcd::/48", "cidr") in v4v6
    assert len(v4v6) == 2

    plain = b"# comment\n203.0.113.10\nnot-an-ip\n203.0.113.11 # inline\n"
    ips = parse_plain_ip_list(plain)
    assert ips == [("203.0.113.10", "ip"), ("203.0.113.11", "ip")]

    matcher = ThreatIntelMatcher()
    for ind, itype in v4v6:
        matcher.add_indicator(ind, itype, "Spamhaus DROP")
    for ind, itype in ips:
        matcher.add_indicator(ind, itype, "CINS Army")
    matcher.finalize()

    assert matcher.match("198.51.100.42") == ["Spamhaus DROP"]
    assert matcher.match("2001:db8:abcd::1") == ["Spamhaus DROP"]
    assert matcher.match("203.0.113.11") == ["CINS Army"]
    assert matcher.match("8.8.8.8") == []


def test_failed_feed_preserves_previous_cache(tmp_path: Path):
    db_path = tmp_path / "intel_fallback.db"
    init_db(db_path)

    spec = FeedSpec(
        source_key="test_feed",
        feed_name="Test Feed",
        url="https://www.spamhaus.org/drop/drop_v4.json",
        parser=parse_plain_ip_list,
    )
    with patch("pipeline.threat_intel.fetch_bytes_safe", return_value=b"203.0.113.7\n"):
        res1 = sync_threat_intel_feeds(db_path, (spec,))
        assert res1["test_feed"]["status"] == "ok"

    # Simulate network failure on subsequent sync -> existing rows must be preserved
    with patch("pipeline.threat_intel.fetch_bytes_safe", side_effect=RuntimeError("timeout")):
        res2 = sync_threat_intel_feeds(db_path, (spec,))
        assert res2["test_feed"]["status"] == "error"

    with get_connection(db_path) as conn:
        count = conn.execute("SELECT COUNT(*) FROM threat_intel_entries WHERE feed_name = 'Test Feed'").fetchone()[0]
        status = conn.execute("SELECT status FROM sync_metadata WHERE source_key = 'test_feed'").fetchone()[0]
    assert count == 1
    assert status == "error"


def test_geoip_graceful_degradation_when_mmdb_missing(tmp_path: Path):
    with GeoIpResolver(tmp_path / "nonexistent.mmdb") as resolver:
        assert not resolver.available
        priv = resolver.lookup("10.0.0.5")
        assert priv.is_private is True
        assert priv.lat is None and priv.lon is None
        pub = resolver.lookup("8.8.8.8")
        assert pub.is_private is False
        assert pub.country_name == "未知"


def test_ip_lookup_endpoint_all_cases(tmp_path: Path):
    from fastapi.testclient import TestClient

    from backend.app.core.config import Settings, get_settings
    from backend.app.main import create_app
    from backend.app.mock.seeder import seed_if_empty

    test_db = tmp_path / "lookup_test.db"
    sites_cfg = Path(__file__).resolve().parents[2] / "configs" / "sites.yaml"
    init_db(test_db)
    seed_if_empty(test_db, sites_cfg)

    # Seed 1 public CIDR block covering 1.2.3.0/24 (unseen in local WAF events for .99)
    with get_connection(test_db) as conn:
        conn.execute(
            "INSERT INTO threat_intel_entries (indicator, indicator_type, feed_name, synced_at) VALUES (?, 'cidr', ?, ?)",
            ("1.2.3.0/24", "Spamhaus DROP", "2026-12-29T00:00:00Z"),
        )
        conn.commit()

    test_settings = Settings(
        DB_PATH=test_db,
        GEOIP_MMDB_PATH=tmp_path / "missing.mmdb",
        SITES_CONFIG_PATH=sites_cfg,
        RELOAD=False,
        DEMO_LIVE_SIMULATOR=False,
        AUTO_SYNC_ENABLED=False,
    )
    app = create_app(settings_override=test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings

    with TestClient(app) as tc:
        # 1. Invalid IP / SQLi payload rejected with 400
        bad = tc.get("/api/v1/ips/lookup", params={"ip": "' OR 1=1--"})
        assert bad.status_code == 400

        # 2. Private IP detected & excluded from threat intel
        priv = tc.get("/api/v1/ips/lookup", params={"ip": "10.0.0.5"}).json()
        assert priv["is_private_ip"] is True
        assert priv["risk_level"] == "private"
        assert priv["threat_intel"]["matched"] is False
        assert priv["local_stats"]["total_events"] == 2

        # 3. Clean public IP with no local events
        clean = tc.get("/api/v1/ips/lookup", params={"ip": "8.8.8.8"}).json()
        assert clean["risk_level"] == "clean"
        assert clean["risk_score"] == 0
        assert clean["threat_intel"]["matched"] is False
        assert clean["local_stats"]["total_events"] == 0

        # 4. Unseen public IP matched via CIDR threat intel feed
        intel_only = tc.get("/api/v1/ips/lookup", params={"ip": "1.2.3.99"}).json()
        assert intel_only["threat_intel"]["matched"] is True
        assert intel_only["threat_intel"]["feeds"] == ["Spamhaus DROP"]
        assert intel_only["risk_level"] == "medium"
        assert intel_only["local_stats"]["total_events"] == 0

        # 5. Seeded high-risk attacker IP with pass-through events
        attacker = tc.get("/api/v1/ips/lookup", params={"ip": "64.89.161.82"}).json()
        assert attacker["local_stats"]["total_events"] == 12
        assert attacker["local_stats"]["detect_events"] == 2
        assert attacker["risk_level"] in ("medium", "high")
        assert len(attacker["recent_events"]) == 12


def test_major_vulns_endpoint_and_dbip_freshness(tmp_path: Path):
    from fastapi.testclient import TestClient

    from backend.app.core.config import Settings, get_settings
    from backend.app.main import create_app
    from backend.app.mock.seeder import seed_if_empty
    from pipeline.geoip import is_dbip_fresh

    # DB-IP freshness check
    missing = tmp_path / "nope.mmdb"
    assert is_dbip_fresh(missing, max_age_days=7) is False
    fresh = tmp_path / "fresh.mmdb"
    fresh.write_bytes(b"x" * 1_100_000)
    assert is_dbip_fresh(fresh, max_age_days=7) is True

    test_db = tmp_path / "kev_test.db"
    sites_cfg = Path(__file__).resolve().parents[2] / "configs" / "sites.yaml"
    init_db(test_db)
    seed_if_empty(test_db, sites_cfg)

    with get_connection(test_db) as conn:
        conn.executemany(
            """
            INSERT INTO cve_catalog (
                cve_id, source, vendor_project, product, title, summary,
                date_added, due_date, known_ransomware, synced_at
            ) VALUES (?, 'CISA KEV', ?, ?, ?, ?, ?, ?, ?, '2026-12-29T00:00:00Z')
            """,
            [
                ("CVE-2024-4577", "PHP Group", "PHP", "PHP-CGI RCE", "Command injection", "2026-12-28", "2027-01-10", "Known"),
                ("CVE-2026-9999", "Acme", "WebProxy", "Header Bypass", "Auth bypass", "2026-12-29", "2027-01-12", "Unknown"),
            ],
        )
        conn.commit()

    test_settings = Settings(
        DB_PATH=test_db,
        GEOIP_MMDB_PATH=missing,
        SITES_CONFIG_PATH=sites_cfg,
        RELOAD=False,
        DEMO_LIVE_SIMULATOR=False,
        AUTO_SYNC_ENABLED=False,
    )
    app = create_app(settings_override=test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings

    with TestClient(app) as tc:
        all_res = tc.get("/api/v1/intel/major-vulns?limit=10").json()
        assert all_res["total_catalog_count"] == 2
        assert all_res["ransomware_count"] == 1
        assert all_res["items"][0]["cve_id"] == "CVE-2026-9999"

        ransom_res = tc.get("/api/v1/intel/major-vulns?ransomware_only=true").json()
        assert len(ransom_res["items"]) == 1
        assert ransom_res["items"][0]["cve_id"] == "CVE-2024-4577"
        assert ransom_res["items"][0]["local_hits"] >= 1
        assert ransom_res["items"][0]["ref_url"] == "https://nvd.nist.gov/vuln/detail/CVE-2024-4577"

        st = tc.get("/api/v1/intel/sync-status").json()
        assert st["auto_sync_interval_min"] == 15


def test_watchlist_crud_and_attack_alert_recording(tmp_path: Path):
    from fastapi.testclient import TestClient

    from backend.app.core.config import Settings, get_settings
    from backend.app.main import create_app
    from backend.app.mock.seeder import seed_if_empty
    from backend.app.services.dashboard_service import DashboardService

    test_db = tmp_path / "watch_test.db"
    sites_cfg = Path(__file__).resolve().parents[2] / "configs" / "sites.yaml"
    init_db(test_db)
    seed_if_empty(test_db, sites_cfg)

    test_settings = Settings(
        DB_PATH=test_db,
        GEOIP_MMDB_PATH=tmp_path / "missing.mmdb",
        SITES_CONFIG_PATH=sites_cfg,
        RELOAD=False,
        DEMO_LIVE_SIMULATOR=False,
        AUTO_SYNC_ENABLED=False,
    )
    app = create_app(settings_override=test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings

    with TestClient(app) as tc:
        # Invalid IP rejected
        assert tc.post("/api/v1/watchlist", json={"ip": "not-an-ip", "label": "bad"}).status_code == 400

        # Adding a clean IP produces no attack alert and exposes geo coordinate keys
        clean_res = tc.post("/api/v1/watchlist", json={"ip": "8.8.8.8", "label": "DNS"})
        assert clean_res.status_code == 200
        assert clean_res.json()["item"]["has_attack"] is False
        assert clean_res.json()["triggered_alert"] is None
        assert "lat" in clean_res.json()["item"] and "lon" in clean_res.json()["item"] and "city" in clean_res.json()["item"]

        # Adding an active attacker IP triggers immediate alert popup payload
        atk_res = tc.post("/api/v1/watchlist", json={"ip": "64.89.161.82", "label": "高風險觀察"})
        assert atk_res.status_code == 200
        body = atk_res.json()
        assert body["item"]["has_attack"] is True
        assert body["triggered_alert"] is not None
        alert_id = body["triggered_alert"]["alert_id"]

        # Simulate real-time event triggering a new alert
        svc = DashboardService(test_db, test_settings)
        rt_alert = svc.record_watched_ip_event_if_monitored(
            {
                "event_id": "evt_live_watch_001",
                "src_ip": "64.89.161.82",
                "attack_type_label": "SQL 注入",
                "site_domain": "portal.demo-corp.example",
                "action": "detect",
                "severity": "high",
                "timestamp": "2026-12-29T12:00:00Z",
            }
        )
        assert rt_alert is not None
        # Duplicate event_id should not double-alert
        assert (
            svc.record_watched_ip_event_if_monitored(
                {
                    "event_id": "evt_live_watch_001",
                    "src_ip": "64.89.161.82",
                    "attack_type_label": "SQL 注入",
                }
            )
            is None
        )

        wl = tc.get("/api/v1/watchlist").json()
        assert wl["unread_alert_count"] == 2

        # Acknowledge single alert then delete clean IP
        assert tc.post("/api/v1/watchlist/alerts/ack", json={"alert_id": alert_id}).json()["acknowledged"] == 1
        assert tc.get("/api/v1/watchlist").json()["unread_alert_count"] == 1
        assert tc.delete("/api/v1/watchlist/8.8.8.8").status_code == 200

        # Ensure /api/v1/blocks remains strictly read-only
        assert tc.post("/api/v1/blocks", json={"ip": "1.2.3.4"}).status_code in (404, 405)
        assert tc.delete("/api/v1/blocks/1.2.3.4").status_code in (404, 405)


def test_news_schedule_crud_and_manual_sync(tmp_path: Path):
    from fastapi.testclient import TestClient

    from backend.app.core.config import Settings, get_settings
    from backend.app.main import create_app
    from backend.app.mock.seeder import seed_if_empty
    from backend.app.services.dashboard_service import DashboardService

    test_db = tmp_path / "news_sched_test.db"
    sites_cfg = Path(__file__).resolve().parents[2] / "configs" / "sites.yaml"
    init_db(test_db)
    seed_if_empty(test_db, sites_cfg)

    test_settings = Settings(
        DB_PATH=test_db,
        GEOIP_MMDB_PATH=tmp_path / "missing.mmdb",
        SITES_CONFIG_PATH=sites_cfg,
        RELOAD=False,
        DEMO_LIVE_SIMULATOR=False,
        AUTO_SYNC_ENABLED=False,
    )
    app = create_app(settings_override=test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings

    with TestClient(app) as tc:
        # 1. Defaults: enabled=True, interval_min=60 (1 hour)
        default_sched = tc.get("/api/v1/intel/news/schedule").json()
        assert default_sched["enabled"] is True
        assert default_sched["interval_min"] == 60
        assert 60 in default_sched["preset_intervals_min"]

        # 2. Invalid intervals rejected with 422
        assert tc.put("/api/v1/intel/news/schedule", json={"enabled": True, "interval_min": 1}).status_code == 422
        assert tc.put("/api/v1/intel/news/schedule", json={"enabled": True, "interval_min": 2000}).status_code == 422

        # 3. Update to 120 min and verify persistence across fresh DashboardService
        updated = tc.put("/api/v1/intel/news/schedule", json={"enabled": True, "interval_min": 120})
        assert updated.status_code == 200
        assert updated.json()["enabled"] is True
        assert updated.json()["interval_min"] == 120

        fresh_svc = DashboardService(test_db, test_settings)
        persisted = fresh_svc.get_news_sync_settings()
        assert persisted["enabled"] is True
        assert persisted["interval_min"] == 120

        # 4. Sync status keeps threat intel at 15 min and reflects news at 120 min
        st = tc.get("/api/v1/intel/sync-status").json()
        assert st["auto_sync_interval_min"] == 15
        assert st["news_sync_enabled"] is True
        assert st["news_sync_interval_min"] == 120

        # 5. Disable auto-sync -> next_sync_at becomes None
        disabled = tc.put("/api/v1/intel/news/schedule", json={"enabled": False, "interval_min": 60}).json()
        assert disabled["enabled"] is False
        assert disabled["next_sync_at"] is None

        # 6. Manual sync endpoint triggers run_advisories_sync without real network access
        fake_report = {
            "cisa_kev": {"status": "ok", "count": 2},
            "twcert_rss": {"twisa_alerts_rss": {"status": "ok", "count": 3}},
        }
        with patch("pipeline.sync_all.run_advisories_sync", return_value=fake_report) as mock_sync:
            sync_res = tc.post("/api/v1/intel/news/sync")
            assert sync_res.status_code == 200
            body = sync_res.json()
            assert body["status"] == "ok"
            assert body["results"] == fake_report
            mock_sync.assert_called_once_with(test_db)




