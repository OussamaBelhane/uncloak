"""
Unit tests for Uncloak outbound-only Agent-to-Manager enrollment, SHA-256 bearer
authentication, per-host revocation, piggybacked command dispatch, and offline buffering.
"""

from __future__ import annotations

import asyncio
import json
import pathlib
import tempfile
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from uncloak.agent.transport import ManagerTransport
from uncloak.manager.server import IngestionServer


def test_enrollment_and_sha256_token_revocation() -> None:
    server = IngestionServer(enroll_token="secret-otp-123")

    try:
        server.enroll_agent("HOST-01", "wrong-otp")
        raise AssertionError("Expected PermissionError for invalid enroll token")
    except PermissionError:
        pass

    enrolled = server.enroll_agent("HOST-01", "secret-otp-123", {"os_version": "Windows 10"})
    token = enrolled["agent_token"]
    assert enrolled["status"] == "ENROLLED"
    assert len(token) == 64
    assert server.verify_agent_token("HOST-01", token) is True
    assert server.verify_agent_token("HOST-01", "bad-token") is False
    assert server.verify_agent_token("HOST-02", token) is False

    assert server.revoke_agent("HOST-01") is True
    assert server.verify_agent_token("HOST-01", token) is False


def test_piggybacked_mitigation_command_delivery() -> None:
    server = IngestionServer(enroll_token="otp-xyz")
    server.enroll_agent("HOST-02", "otp-xyz")

    asyncio.run(server.dispatch_mitigation("HOST-02", pid=4320, remote_ip="185.10.20.30", remote_port=443))
    resp = asyncio.run(server.ingest_telemetry("HOST-02", {"pid": 4320}))
    assert resp["status"] == "ACK"
    assert len(resp["commands"]) == 1
    assert resp["commands"][0]["action"] == "SEVER_SOCKET"
    assert resp["commands"][0]["pid"] == 4320

    # Queue is drained after delivery
    resp2 = asyncio.run(server.ingest_telemetry("HOST-02", {"pid": 4320}))
    assert resp2["commands"] == []


def test_manager_transport_offline_queue_and_config_persistence() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        cfg = pathlib.Path(tmp) / "agent.json"
        tr = ManagerTransport(manager_url="https://127.0.0.1:8443", host_id="HOST-03", config_path=cfg)
        tr.agent_token = "tok_abc123"
        tr.save_config()

        tr2 = ManagerTransport(config_path=cfg)
        assert tr2.host_id == "HOST-03"
        assert tr2.agent_token == "tok_abc123"

        # Simulate offline manager -> buffers in offline_queue
        def fail_post(endpoint: str, body: dict, auth: bool = True) -> dict:
            raise urllib.error.URLError("manager unreachable")

        tr2._post_json = fail_post  # type: ignore[method-assign]
        cmds = tr2.push_telemetry({"pid": 1111, "threat_score": 0.91})
        assert cmds == []
        assert len(tr2.offline_queue) == 1

        # Simulate manager back online -> flushes buffered event + delivers command
        sent: list[dict] = []

        def ok_post(endpoint: str, body: dict, auth: bool = True) -> dict:
            sent.append(body)
            return {"status": "ACK", "commands": [{"action": "SEVER_SOCKET", "pid": body["pid"]}]}

        tr2._post_json = ok_post  # type: ignore[method-assign]
        cmds = tr2.push_telemetry({"pid": 2222, "threat_score": 0.88})
        assert len(tr2.offline_queue) == 0
        assert len(sent) == 2
        assert len(cmds) == 2


def test_live_manager_http_enrollment_telemetry_and_commands() -> None:
    """End-to-end HTTP test: enroll, push a finding, verify live UI state, queue sever."""
    import uncloak.ui.desktop as desktop
    from uncloak.ui.desktop import CockpitDataManager, UncloakHTTPHandler

    old_manager = desktop.DATA_MANAGER
    desktop.DATA_MANAGER = CockpitDataManager(demo=False, enroll_token="enroll-live-test")
    server = ThreadingHTTPServer(("127.0.0.1", 0), UncloakHTTPHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = pathlib.Path(tmp) / "agent.json"
            transport = ManagerTransport(
                manager_url=f"http://127.0.0.1:{port}",
                host_id="host-win-live-01",
                config_path=cfg,
            )
            enrolled = transport.enroll("enroll-live-test", {"hostname": "WIN-LIVE-01"})
            assert enrolled["status"] == "ENROLLED"
            assert cfg.is_file()

            finding = {
                "flow_key": "10.0.0.5->192.168.122.1:8443",
                "src_ip": "10.0.0.5",
                "src_port": 55555,
                "dst_ip": "192.168.122.1",
                "dst_port": 8443,
                "pid": 4242,
                "process_name": "beacon.exe",
                "process_sha256": "a" * 64,
                "process_guid": "g" * 32,
                "executable_path": r"C:\Temp\beacon.exe",
                "is_signed": False,
                "ja4": "t13d1516h2_test",
                "sni": "",
                "threat_score": 0.9941,
                "verdict": "CRITICAL",
                "confidence_level": "CRITICAL",
                "c2_framework": "Sliver mTLS / Raw-IP C2",
                "mitre_technique": "T1071.001 (Web) / T1573.002",
                "reasons": ["Rigid Clockwork IAT Dispersion"],
                "features": {
                    "n_bursts": 14, "iat_median": 8.4, "iat_mad_ratio": 0.082,
                    "iat_iqr_ratio": 0.12, "iat_bowley_skew": 0.03,
                    "size_out_median": 512.0, "size_in_median": 1280.0,
                    "size_mad_ratio": 0.02, "conn_per_burst": 0.07,
                    "raw_ip_flag": 1, "proc_signed": 0, "proc_path_class": 1,
                },
                "mitigated": False,
                "effective_mode": "auto_wfp",
            }
            payload = {
                "host_id": "host-win-live-01",
                "hostname": "WIN-LIVE-01",
                "ip_address": "10.0.0.5",
                "os_version": "Windows 10",
                "agent_version": "0.2.0",
                "active_sockets": 1,
                "processes": [{"pid": 4242, "name": "beacon.exe", "socket_count": 1}],
                "connections": [{
                    "pid": 4242, "process_name": "beacon.exe",
                    "laddr": "10.0.0.5:55555", "raddr": "192.168.122.1:8443",
                    "status": "ESTABLISHED",
                }],
                "findings": [finding],
            }
            assert transport.push_telemetry(payload) == []
            assert len(transport.offline_queue) == 0

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=3) as resp:
                state = json.loads(resp.read().decode("utf-8"))
            assert state["demo_mode"] is False
            assert len(state["hosts"]) == 1
            assert state["selected_host"]["hostname"] == "WIN-LIVE-01"
            assert any(f["process_name"] == "beacon.exe" for f in state["flows"])
            assert any(a["eid"] == 9001 for a in state["alerts"])
            assert state["campaigns"], "live finding should create a correlated campaign"
            assert state["fleet_summary"]["total_hosts"] == 1

            sever_body = json.dumps({"host_id": "host-win-live-01", "pid": 4242}).encode("utf-8")
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/sever",
                data=sever_body,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Origin": f"http://127.0.0.1:{port}",
                },
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                assert json.loads(resp.read().decode("utf-8"))["success"] is True

            commands = transport.push_telemetry({
                "host_id": "host-win-live-01", "hostname": "WIN-LIVE-01",
                "ip_address": "10.0.0.5", "active_sockets": 1, "findings": [],
            })
            assert len(commands) == 1
            assert commands[0]["action"] == "SEVER_SOCKET"
            assert commands[0]["local_ip"] == "10.0.0.5"
            assert commands[0]["local_port"] == 55555
    finally:
        server.shutdown()
        server.server_close()
        desktop.DATA_MANAGER = old_manager
