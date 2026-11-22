"""
Regression and security hardening tests for Uncloak v0.2.0.
Covers Win32 flag accuracy, bounded memory, input validation, SQLite FK upserts,
live cockpit collection, CSRF/XSS web console protection, and agent containment modes.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import time
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from uncloak import __version__
from uncloak.agent.service import (
    UncloakAgentService,
    query_service_status,
    uninstall_windows_service,
)
from uncloak.attribution.cache import CachedSocketAttribution
from uncloak.attribution.trust import (
    WTD_CACHE_ONLY_URL_RETRIEVAL,
    WTD_REVOCATION_CHECK_NONE,
)
from uncloak.capture.burst import BurstAggregator
from uncloak.capture.live import DEFAULT_OUTBOUND_BPF
from uncloak.capture.stats import compute_burst_stats
from uncloak.manager.ledger import ConnectionLedger
from uncloak.mitigation.eviction import sever_tcp_connection
from uncloak.mitigation.firewall import (
    block_application_destination,
    remove_containment_rule,
)
from uncloak.storage.database import TelemetryDatabase
from uncloak.ui.cockpit import collect_live_host_flows
from uncloak.ui.desktop import UncloakHTTPHandler, get_cockpit_html


def test_version_and_wintrust_flags() -> None:
    """Verifies unified version and WinTrust.h offline-safe flag constants."""
    assert __version__ == "0.2.0"
    assert WTD_REVOCATION_CHECK_NONE == 0x00000010
    assert WTD_CACHE_ONLY_URL_RETRIEVAL == 0x00001000
    assert DEFAULT_OUTBOUND_BPF == "tcp"


def test_burst_aggregator_bounded_memory_and_single_iat_stats() -> None:
    """Verifies BurstAggregator caps completed_bursts and single-value quartile safety."""
    agg = BurstAggregator(burst_threshold_seconds=0.200, max_bursts=16)
    for idx in range(40):
        agg.ingest_packet(timestamp=1000.0 + idx * 5.0, payload_bytes=256, is_outbound=True)

    assert len(agg.completed_bursts) == 16
    feats = agg.extract_features(min_bursts=8)
    assert feats is not None
    assert feats.n_bursts == 17  # 16 completed + 1 active

    single = compute_burst_stats([5.0], [200.0], [400.0])
    assert single["iat_median"] == 5.0
    assert single["iat_iqr_ratio"] == 0.0
    assert single["iat_bowley_skew"] == 0.0


def test_mitigation_input_validation() -> None:
    """Verifies strict IP/port/rule/path validation on eviction and firewall calls."""
    assert sever_tcp_connection("not-an-ip", 443, "10.0.0.1", 443) is False
    assert sever_tcp_connection("127.0.0.1", 0, "10.0.0.1", 443) is False
    assert sever_tcp_connection("127.0.0.1", 70000, "10.0.0.1", 443) is False
    assert sever_tcp_connection("::1", 49152, "10.0.0.1", 443) is False

    assert block_application_destination("bad;rule", r"C:\app.exe", "193.26.158.114") is False
    assert block_application_destination("ValidRule", 'C:\\bad"path.exe', "193.26.158.114") is False
    assert remove_containment_rule("bad;rule") is False


def test_sqlite_upsert_preserves_foreign_keys() -> None:
    """Verifies TelemetryDatabase.insert_flow updates existing rows without breaking alerts FK."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = str(Path(tmpdir) / "nested" / "uncloak.db")
        db = TelemetryDatabase(db_path=db_path)
        db.insert_flow("flow-1", 1234, "app.exe", r"C:\app.exe", "10.0.0.5", 50000, "1.2.3.4", 443, 0.85, "HIGH")

        conn = sqlite3.connect(db_path)
        try:
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute(
                "INSERT INTO alerts (alert_id, timestamp, flow_id, threat_score, threat_level) VALUES (?, ?, ?, ?, ?)",
                ("alert-1", time.time(), "flow-1", 0.85, "HIGH"),
            )
            conn.commit()
        finally:
            conn.close()

        # Re-inserting same flow_id must update in place without raising IntegrityError
        db.insert_flow("flow-1", 1234, "app.exe", r"C:\app.exe", "10.0.0.5", 50000, "1.2.3.4", 443, 0.95, "CRITICAL")


def test_connection_ledger_agent_schema_and_bandwidth() -> None:
    """Verifies ConnectionLedger ingests agent laddr/raddr/status keys and computes real bandwidth."""
    with tempfile.TemporaryDirectory() as tmpdir:
        ledger = ConnectionLedger(db_path=Path(tmpdir) / "history.db")
        ledger.record_connections(
            "host-live-01",
            [
                {
                    "pid": 4200,
                    "process_name": "implant.exe",
                    "laddr": "10.0.1.5:50100",
                    "raddr": "193.26.158.114:443",
                    "status": "ESTABLISHED",
                    "bytes_str": "2.0 KB",
                },
                {
                    "pid": 4200,
                    "process_name": "implant.exe",
                    "laddr": "10.0.1.5:50101",
                    "raddr": "193.26.158.114:443",
                    "status": "ESTABLISHED",
                    "bytes_str": "512 B",
                },
            ],
        )
        summary = ledger.get_pid_history_summary("host-live-01", 4200)
        assert summary["total_connections"] == 2
        assert summary["total_bandwidth"] == "2.5 KB"
        assert summary["destinations"] == ["193.26.158.114:443"]


def test_collect_live_host_flows_no_crash() -> None:
    """Regression test: collect_live_host_flows must invoke 3-arg generate_process_guid cleanly."""
    flows = collect_live_host_flows(limit=5)
    assert isinstance(flows, list)
    for f in flows:
        assert len(f.process_guid) == 32


def test_agent_auto_sever_vs_auto_wfp_and_non_win_service_calls() -> None:
    """Verifies auto_sever skips firewall rules and non-Windows service helpers do not crash."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = Path(tmpdir) / "agent.db"
        pol_file = Path(tmpdir) / "policy.json"

        with patch("uncloak.agent.service.PolicyManager") as mock_pm_cls:
            from uncloak.core.policy import PolicyManager
            pm = PolicyManager(policy_path=pol_file)
            pm.set_tier_policies(tier2="auto_sever")
            mock_pm_cls.return_value = pm

            agent = UncloakAgentService(db_path=str(db_file))
            agent.live_capture.local_ips.add("10.0.1.15")
            now_ts = time.time()
            agent.socket_cache.record(
                "10.0.1.15",
                51000,
                "193.26.158.114",
                443,
                CachedSocketAttribution(
                    pid=5824,
                    process_name="update.exe",
                    executable_path=r"C:\Users\Admin\AppData\Roaming\update.exe",
                    process_guid="g" * 32,
                    sha256="a" * 64,
                    is_signed=False,
                    path_class=1,
                    first_seen=now_ts,
                    last_seen=now_ts,
                ),
            )
            for i in range(10):
                ts = 1000.0 + i * 10.0
                agent.live_capture.ingest_packet(ts, "10.0.1.15", 51000, "193.26.158.114", 443, b"A" * 256)
                agent.live_capture.ingest_packet(ts + 0.01, "193.26.158.114", 443, "10.0.1.15", 51000, b"B" * 512)

            with patch("uncloak.agent.service.block_application_destination") as mock_fw:
                findings = agent.evaluate_live_flows(min_bursts=8)
                assert len(findings) == 1
                assert findings[0]["mitigated"] is True
                mock_fw.assert_not_called()

    with patch("sys.platform", "linux"):
        assert uninstall_windows_service() is False
        query_service_status()


def test_desktop_csrf_xss_and_input_hardening() -> None:
    """Verifies Web Console rejects cross-origin CSRF POSTs, bad JSON/PIDs, and escapes XSS."""
    # 1. XSS script-tag escape check
    html = get_cockpit_html({"evil": "</script><script>alert(1)</script>"})
    assert "</script><script>alert(1)</script>" not in html
    assert r"<\/script><script>alert(1)<\/script>" in html

    # 2. Live HTTP loopback server checks
    server = ThreadingHTTPServer(("127.0.0.1", 0), UncloakHTTPHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        # Cross-origin POST must be rejected with 403
        conn = HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request(
            "POST",
            "/api/sever",
            body=json.dumps({"pid": 5824}),
            headers={
                "Content-Type": "application/json",
                "Origin": "https://evil.example",
            },
        )
        resp = conn.getresponse()
        assert resp.status == 403
        assert resp.getheader("Access-Control-Allow-Origin") is None
        conn.close()

        # Invalid PID type must return 400 cleanly
        conn = HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request(
            "POST",
            "/api/sever",
            body=json.dumps({"pid": "not-an-int"}),
            headers={
                "Content-Type": "application/json",
                "Origin": f"http://127.0.0.1:{port}",
            },
        )
        resp = conn.getresponse()
        assert resp.status == 400
        conn.close()

        # Valid GET /api/state returns 200 with v0.2.0
        conn = HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request("GET", "/api/state")
        resp = conn.getresponse()
        assert resp.status == 200
        payload = json.loads(resp.read().decode("utf-8"))
        assert payload["version"] == "v0.2.0"
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
