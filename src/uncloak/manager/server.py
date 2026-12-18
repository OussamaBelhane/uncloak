"""
Central HTTP/HTTPS Telemetry Ingestion Server for Uncloak Fleet Manager.
Handles one-time enrollment, per-agent SHA-256 bearer token authentication,
telemetry ingestion, and piggybacked outbound-only mitigation command dispatch.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
from collections import defaultdict, deque
from typing import Any, Dict

from uncloak import __version__

logger = logging.getLogger("uncloak.manager.server")


def _sha256_hex(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


class IngestionServer:
    """Manages agent enrollment, token verification, flow ingestion, and command queuing."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 8443,
        enroll_token: str | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self._enroll_token = enroll_token or os.environ.get("UNCLOAK_ENROLL_TOKEN") or secrets.token_urlsafe(24)
        self.active_agents: Dict[str, dict[str, Any]] = {}
        self._agent_token_hashes: Dict[str, str] = {}
        self._pending_commands: Dict[str, deque[dict[str, Any]]] = defaultdict(lambda: deque(maxlen=64))
        self.is_running = False

    @property
    def enroll_token(self) -> str:
        """Returns the active one-time enrollment token for SOC deployment."""
        return self._enroll_token

    def enroll_agent(
        self,
        host_id: str,
        enroll_token: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Validates enrollment token and issues a unique 256-bit per-agent bearer token."""
        if not host_id or not enroll_token:
            raise PermissionError("Missing host_id or enroll_token")
        if not hmac.compare_digest(enroll_token, self._enroll_token):
            raise PermissionError("Invalid enrollment token")

        raw_token = secrets.token_hex(32)
        self._agent_token_hashes[host_id] = _sha256_hex(raw_token)
        self.active_agents[host_id] = dict(metadata or {})
        logger.info("Agent enrolled: %s", host_id)
        return {
            "status": "ENROLLED",
            "host_id": host_id,
            "agent_token": raw_token,
        }

    def verify_agent_token(self, host_id: str, bearer_token: str) -> bool:
        """Verifies a per-agent bearer token in constant time against its stored SHA-256 hash."""
        expected_hash = self._agent_token_hashes.get(host_id)
        if not expected_hash or not bearer_token:
            return False
        return hmac.compare_digest(_sha256_hex(bearer_token), expected_hash)

    def revoke_agent(self, host_id: str) -> bool:
        """Revokes a single compromised endpoint's token without affecting the rest of the fleet."""
        removed = self._agent_token_hashes.pop(host_id, None) is not None
        self.active_agents.pop(host_id, None)
        self._pending_commands.pop(host_id, None)
        return removed

    def queue_command(self, host_id: str, command: dict[str, Any]) -> None:
        """Queues a mitigation command to be delivered on the agent's next outbound telemetry check-in."""
        self._pending_commands[host_id].append(dict(command))

    async def register_agent(self, host_id: str, metadata: dict[str, Any]) -> dict[str, Any]:
        """Registers or updates metadata for an active endpoint agent."""
        self.active_agents[host_id] = metadata
        logger.info("Agent registered: %s (OS: %s)", host_id, metadata.get("os_version", "Unknown"))
        return {"status": "REGISTERED", "host_id": host_id}

    def pop_commands(self, host_id: str) -> list[dict[str, Any]]:
        """Synchronously drains pending commands for one agent check-in."""
        commands: list[dict[str, Any]] = []
        queue = self._pending_commands.get(host_id)
        if queue:
            while queue:
                commands.append(queue.popleft())
        return commands

    async def ingest_telemetry(self, host_id: str, flow_data: dict[str, Any]) -> dict[str, Any]:
        """Receives flow telemetry from an agent and drains any piggybacked mitigation commands."""
        logger.debug("Received telemetry from %s: keys=%s", host_id, sorted(flow_data.keys())[:8])
        commands = self.pop_commands(host_id)
        return {
            "status": "ACK",
            "mitigation": commands[0] if commands else None,
            "commands": commands,
        }

    async def dispatch_mitigation(
        self,
        host_id: str,
        pid: int,
        remote_ip: str,
        remote_port: int = 0,
        local_ip: str = "",
        local_port: int = 0,
        program_path: str = "",
    ) -> bool:
        """Queues an active SEVER_SOCKET command for outbound-only delivery to the endpoint."""
        cmd: dict[str, Any] = {
            "action": "SEVER_SOCKET",
            "pid": int(pid),
            "local_ip": str(local_ip),
            "local_port": int(local_port),
            "remote_ip": str(remote_ip),
            "remote_port": int(remote_port),
        }
        if program_path:
            cmd["program_path"] = str(program_path)
        self.queue_command(host_id, cmd)
        logger.warning("Queued SEVER_SOCKET command for %s (PID %d -> %s)", host_id, pid, remote_ip)
        return True


def create_app(enroll_token: str | None = None) -> Any:
    """Factory creating the FastAPI app instance when fastapi is installed."""
    try:
        from fastapi import FastAPI, Header, HTTPException

        app = FastAPI(title="Uncloak Central Fleet Manager API", version=__version__)
        server = IngestionServer(enroll_token=enroll_token)
        app.state.ingestion_server = server

        @app.get("/api/v1/health")
        def health_check() -> dict[str, str]:
            return {"status": "ONLINE", "version": __version__}

        @app.post("/api/v1/enroll")
        async def post_enroll(payload: dict[str, Any]) -> dict[str, Any]:
            host_id = str(payload.get("host_id", "")).strip()
            token = str(payload.get("enroll_token", "")).strip()
            metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
            try:
                return server.enroll_agent(host_id, token, metadata)
            except PermissionError as exc:
                raise HTTPException(status_code=401, detail=str(exc)) from exc

        @app.post("/api/v1/telemetry")
        async def post_telemetry(
            payload: dict[str, Any],
            authorization: str | None = Header(default=None),
        ) -> dict[str, Any]:
            host_id = str(payload.get("host_id", "")).strip()
            bearer = ""
            if authorization and authorization.lower().startswith("bearer "):
                bearer = authorization[7:].strip()
            if not server.verify_agent_token(host_id, bearer):
                raise HTTPException(status_code=401, detail="Invalid or revoked agent token")
            return await server.ingest_telemetry(host_id, payload)

        return app
    except ImportError:
        logger.warning("FastAPI not installed in current environment. IngestionServer API in standalone mode.")
        return None
