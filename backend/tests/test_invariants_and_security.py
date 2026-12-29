"""Phase 1 MVP 數學不變量（INV-1~INV-7）與安全性驗證測試。"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.core.config import Settings, get_settings
from backend.app.db.database import init_db
from backend.app.main import create_app
from backend.app.mock.seeder import seed_if_empty


@pytest.fixture()
def client(tmp_path: Path):
    test_db = tmp_path / "test_waf_soc.db"
    project_root = Path(__file__).resolve().parents[2]
    sites_cfg = project_root / "configs" / "sites.yaml"

    init_db(test_db)
    seed_if_empty(test_db, sites_cfg)

    test_settings = Settings(
        DB_PATH=test_db,
        SITES_CONFIG_PATH=sites_cfg,
        RELOAD=False,
        DEMO_LIVE_SIMULATOR=False,
        AUTO_SYNC_ENABLED=False,
    )

    app = create_app(settings_override=test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings
    with TestClient(app) as tc:
        yield tc, test_db


def test_health_and_security_headers(client):
    tc, _ = client
    res = tc.get("/api/v1/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in res.headers["content-security-policy"]
    assert res.headers["cache-control"] == "no-store"


def test_invariants_summary_and_intel(client):
    client, _ = client
    summary = client.get("/api/v1/dashboard/summary?window=24h").json()
    kpi = summary["kpi"]
    bd = summary["attack_breakdown"]

    # INV-1: block_rate_pct
    expected_rate = round(kpi["blocked_24h"] / kpi["total_requests_24h"] * 100.0, 2)
    assert kpi["block_rate_pct"] == expected_rate == 39.85

    # INV-2: total_security_events == blocked + detect
    assert bd["total_security_events"] == kpi["blocked_24h"] + kpi["detect_only_24h"] == 262

    # INV-3: severity sum == total_security_events
    sev = bd["severity"]
    assert sev["high"] + sev["medium"] + sev["low"] == bd["total_security_events"] == 262

    # INV-4: category count sum & pct sum == 100.0
    assert sum(c["count"] for c in bd["categories"]) == bd["total_security_events"]
    assert round(sum(c["pct"] for c in bd["categories"]), 1) == 100.0

    # INV-6: site totals reconcile with KPI
    sites = client.get("/api/v1/sites/status?window=24h").json()["items"]
    assert sum(s["requests"] for s in sites) == kpi["total_requests_24h"]
    assert sum(s["blocked"] for s in sites) == kpi["blocked_24h"]
    assert sum(s["detect"] for s in sites) == kpi["detect_only_24h"]
    assert sum(1 for s in sites if s["requests"] > 0) == kpi["active_sites_24h"] == 7

    # INV-5 & INV-7: intel matches
    intel = client.get("/api/v1/intel/matches?window=24h").json()
    assert intel["attacker_ip_total"] == kpi["attacker_ips_24h"] == 57
    assert intel["listed_ip_count"] == 13
    items = intel["items"]
    assert items[0]["status"] == "has_passthrough"
    saw_all_blocked = False
    for it in items:
        if it["status"] == "has_passthrough":
            assert not saw_all_blocked, "有放行項目必須排在已全部阻擋之前"
            assert it["total_events"] > it["blocked_events"]
        else:
            saw_all_blocked = True
            assert it["total_events"] == it["blocked_events"] and it["total_events"] > 0


def test_map_excludes_private_ips(client):
    client, _ = client
    m = client.get("/api/v1/dashboard/map?window=24h").json()
    assert m["excluded_private_events"] == 2
    for src in m["sources"]:
        assert src["lat"] is not None and src["lon"] is not None
        assert not (src["lat"] == 0 and src["lon"] == 0)


def test_all_ranking_dimensions(client):
    client, _ = client
    for dim in ("country", "ip", "site", "path", "rule", "tool"):
        res = client.get(f"/api/v1/dashboard/rankings?by={dim}&limit=10&window=24h")
        assert res.status_code == 200
        assert len(res.json()["items"]) >= 1
    bad = client.get("/api/v1/dashboard/rankings?by=invalid")
    assert bad.status_code == 400


def test_hourly_trends_and_secondary_tabs(client):
    client, _ = client
    trends = client.get("/api/v1/dashboard/trends/hourly?window=24h").json()["points"]
    assert len(trends) == 24
    assert sum(p["requests"] for p in trends) == 537
    assert sum(p["blocked"] for p in trends) == 214

    assert client.get("/api/v1/http/summary").status_code == 200
    assert client.get("/api/v1/blocks").json()["readonly"] is True
    assert len(client.get("/api/v1/hosts/health").json()["items"]) == 3
    assert len(client.get("/api/v1/intel/cves").json()["items"]) >= 1
    news = client.get("/api/v1/intel/news").json()["items"]
    assert all(n["url"].startswith(("https://", "http://")) for n in news)
    assert len(client.get("/api/v1/ips/attackers").json()["items"]) == 57


def test_security_sqli_probe_pagination_and_readonly_blocks(client):
    client, _ = client
    # SQL injection probe returns safe 0 results (never crashes or leaks rows)
    res = client.get("/api/v1/events", params={"q": "' OR 1=1 --"})
    assert res.status_code == 200
    assert res.json()["total"] == 0

    # Pagination cap enforcement
    assert client.get("/api/v1/events?size=500").status_code == 422

    # Unsupported window rejected
    assert client.get("/api/v1/dashboard/summary?window=999d").status_code == 400

    # Phase 1-2 blocks must be strictly read-only
    assert client.post("/api/v1/blocks", json={"ip": "1.2.3.4"}).status_code in (404, 405)
    assert client.delete("/api/v1/blocks/1.2.3.4").status_code in (404, 405)


def test_csv_formula_injection_neutralized_and_xss_preserved(client):
    client, _ = client
    # Confirm XSS test string exists cleanly as raw data
    xss_res = client.get("/api/v1/events", params={"q": "<script>"})
    assert xss_res.status_code == 200
    assert xss_res.json()["total"] >= 1

    # Confirm CSV export prefixes formula cells with single quote
    csv_res = client.get("/api/v1/events/export?window=24h")
    assert csv_res.status_code == 200
    body = csv_res.text
    assert "'=SUM(1,1)" in body
    assert "'=CMD|" not in body or "Formula/XSS Probe" in body


def test_live_sample_event_preserves_invariants(client):
    from backend.app.mock.live_generator import insert_live_sample_event

    tc, test_db = client
    ev = insert_live_sample_event(test_db)
    assert ev is not None

    summary = tc.get("/api/v1/dashboard/summary?window=24h").json()
    assert summary["collector_status"] == "healthy"
    kpi = summary["kpi"]
    bd = summary["attack_breakdown"]
    assert kpi["total_requests_24h"] == 538
    assert bd["total_security_events"] == kpi["blocked_24h"] + kpi["detect_only_24h"] == 263
    sev = bd["severity"]
    assert sev["high"] + sev["medium"] + sev["low"] == 263
    assert kpi["block_rate_pct"] == round(kpi["blocked_24h"] / 538 * 100.0, 2)

    sites = tc.get("/api/v1/sites/status?window=24h").json()["items"]
    assert sum(s["requests"] for s in sites) == 538
    assert sum(s["blocked"] for s in sites) == kpi["blocked_24h"]
    assert sum(s["detect"] for s in sites) == kpi["detect_only_24h"]

