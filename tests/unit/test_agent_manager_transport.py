"""
Unit tests for Uncloak outbound-only Agent-to-Manager enrollment, SHA-256 bearer
authentication, per-host revocation, piggybacked command dispatch, and offline buffering.
"""

from __future__ import annotations

import asyncio
import pathlib
import tempfile
import urllib.error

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
