"""
Outbound-Only HTTPS Agent-to-Manager Transport for Uncloak.
Handles one-time enrollment, per-agent bearer token persistence, piggybacked
mitigation command retrieval, and bounded offline buffering during disconnects.
"""

from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.request
from collections import deque
from pathlib import Path
from typing import Any


class ManagerTransport:
    """Outbound HTTPS transport connecting an endpoint agent to Uncloak Fleet Manager."""

    def __init__(
        self,
        manager_url: str = "",
        host_id: str = "",
        agent_token: str = "",
        config_path: Path | None = None,
        ca_cert_path: Path | None = None,
        max_offline_events: int = 1000,
        timeout_sec: float = 10.0,
    ) -> None:
        self.manager_url = manager_url.rstrip("/")
        self.host_id = host_id
        self.agent_token = agent_token
        self.config_path = config_path
        self.ca_cert_path = ca_cert_path
        self.timeout_sec = timeout_sec
        self.offline_queue: deque[dict[str, Any]] = deque(maxlen=max_offline_events)

        if config_path and config_path.exists() and not self.agent_token:
            self.load_config(config_path)

    def _ssl_context(self) -> ssl.SSLContext | None:
        if not self.manager_url.lower().startswith("https://"):
            return None
        if self.ca_cert_path and self.ca_cert_path.exists():
            return ssl.create_default_context(cafile=str(self.ca_cert_path))
        return ssl.create_default_context()

    def save_config(self, path: Path | None = None) -> Path:
        target = path or self.config_path
        if target is None:
            raise ValueError("config_path is required to persist agent credentials")
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "manager_url": self.manager_url,
            "host_id": self.host_id,
            "agent_token": self.agent_token,
        }
        target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        if os.name != "nt":
            os.chmod(target, 0o600)
        return target

    def load_config(self, path: Path | None = None) -> None:
        target = path or self.config_path
        if target is None or not target.exists():
            return
        data = json.loads(target.read_text(encoding="utf-8"))
        self.manager_url = str(data.get("manager_url", self.manager_url)).rstrip("/")
        self.host_id = str(data.get("host_id", self.host_id))
        self.agent_token = str(data.get("agent_token", self.agent_token))

    def _post_json(self, endpoint: str, body: dict[str, Any], auth: bool = True) -> dict[str, Any]:
        url = f"{self.manager_url}{endpoint}"
        headers = {"Content-Type": "application/json"}
        if auth and self.agent_token:
            headers["Authorization"] = f"Bearer {self.agent_token}"
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_sec, context=self._ssl_context()) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def enroll(
        self,
        enroll_token: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Performs one-time enrollment and persists the issued per-agent bearer token."""
        resp = self._post_json(
            "/api/v1/enroll",
            {
                "host_id": self.host_id,
                "enroll_token": enroll_token,
                "metadata": metadata or {},
            },
            auth=False,
        )
        token = str(resp.get("agent_token", "")).strip()
        if not token:
            raise RuntimeError("Manager enrollment response did not include an agent_token")
        self.agent_token = token
        if self.config_path is not None:
            self.save_config(self.config_path)
        return resp

    def push_telemetry(self, flow_payload: dict[str, Any]) -> list[dict[str, Any]]:
        """
        Pushes telemetry to the Manager and returns any piggybacked mitigation commands.
        If the Manager is unreachable, buffers the event in offline_queue for later flush.
        """
        payload = dict(flow_payload)
        payload.setdefault("host_id", self.host_id)
        commands: list[dict[str, Any]] = []

        # Attempt to flush previously buffered offline events first
        while self.offline_queue:
            queued = self.offline_queue[0]
            try:
                resp = self._post_json("/api/v1/telemetry", queued, auth=True)
                self.offline_queue.popleft()
                commands.extend(resp.get("commands", []))
            except (OSError, urllib.error.URLError):
                self.offline_queue.append(payload)
                return commands

        try:
            resp = self._post_json("/api/v1/telemetry", payload, auth=True)
            commands.extend(resp.get("commands", []))
        except (OSError, urllib.error.URLError):
            self.offline_queue.append(payload)
        return commands
