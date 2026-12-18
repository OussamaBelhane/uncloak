r"""
Uncloak Silent Endpoint Agent Service.
Executes as a headless Windows background daemon under NT AUTHORITY\SYSTEM.
Performs local socket monitoring, non-parametric cadence calculations, and signed mitigation execution.
"""

from __future__ import annotations

import json
import logging
import os
import platform
import secrets
import socket
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any, Optional

import psutil

from uncloak import __version__
from uncloak.agent.transport import ManagerTransport
from uncloak.attribution.cache import SocketAttributionCache
from uncloak.attribution.identity import classify_path, generate_process_guid, get_file_sha256
from uncloak.attribution.table import get_extended_tcp_table
from uncloak.attribution.trust import verify_authenticode
from uncloak.capture.live import DEFAULT_OUTBOUND_BPF, LivePacketCapture
from uncloak.core.models import FlowSession
from uncloak.core.policy import PolicyManager
from uncloak.detection.model import C2Predictor
from uncloak.export.siem import (
    EVENT_ID_C2_DETECTED,
    EVENT_ID_CONTAINMENT_EXECUTED,
    append_ndjson_alert,
    build_ocsf_detection_event,
    emit_windows_event_log,
    render_service_console_preview,
)
from uncloak.mitigation.eviction import sever_tcp_connection
from uncloak.mitigation.firewall import block_application_destination
from uncloak.storage.database import TelemetryDatabase

logger = logging.getLogger("uncloak.agent")


def default_agent_config_path() -> str:
    """Returns the per-platform persistent agent config path."""
    if os.name == "nt":
        base = os.environ.get("ProgramData") or r"C:\ProgramData"
        return os.path.join(base, "Uncloak", "agent.json")
    return os.path.join(os.path.expanduser("~"), ".uncloak", "agent.json")


def default_agent_data_dir() -> str:
    """Returns the per-platform data directory for logs and SQLite state."""
    if os.name == "nt":
        base = os.environ.get("ProgramData") or r"C:\ProgramData"
        return os.path.join(base, "Uncloak")
    return os.path.join(os.path.expanduser("~"), ".uncloak")


class UncloakAgentService:
    """Headless enterprise agent daemon operating with lightweight footprint."""

    def __init__(
        self,
        manager_url: str = "http://127.0.0.1:8443",
        auth_token: Optional[str] = None,
        heartbeat_interval: float = 15.0,
        db_path: str = "uncloak.db",
        iface: Optional[str] = None,
        bpf_filter: Optional[str] = None,
        siem_out: Optional[str] = None,
        enroll_token: Optional[str] = None,
        config_path: Optional[str] = None,
        ca_cert_path: Optional[str] = None,
    ) -> None:
        self.config_path = Path(config_path) if config_path else None
        self.enroll_token = enroll_token or os.environ.get("UNCLOAK_ENROLL_TOKEN") or ""
        self.host_id = f"host-{socket.gethostname().lower()}"
        self.hostname = socket.gethostname().upper()
        self.ip_address = self._resolve_primary_ip()
        explicit_token = auth_token or os.environ.get("UNCLOAK_AGENT_TOKEN") or ""
        self.transport = ManagerTransport(
            manager_url=manager_url.rstrip("/"),
            host_id=self.host_id,
            agent_token=explicit_token,
            config_path=self.config_path,
            ca_cert_path=Path(ca_cert_path) if ca_cert_path else None,
        )
        if self.config_path and self.config_path.exists():
            self.transport.load_config(self.config_path)
            if self.transport.host_id:
                self.host_id = self.transport.host_id
                self.transport.host_id = self.host_id
            if self.transport.manager_url:
                self.transport.manager_url = self.transport.manager_url.rstrip("/")
        self.manager_url = self.transport.manager_url.rstrip("/")
        self.auth_token = self.transport.agent_token or secrets.token_urlsafe(32)
        self.heartbeat_interval = heartbeat_interval
        self.iface = iface
        self.siem_out = siem_out
        self.is_running = False
        self._lock = threading.Lock()
        self._active_sessions: dict[str, FlowSession] = {}
        self._pending_findings: list[dict[str, Any]] = []
        self._sig_cache: dict[tuple[str, float, int], tuple[bool, str]] = {}
        self._sha_cache: dict[tuple[str, float, int], str] = {}
        self._boot_time = float(psutil.boot_time())
        self.socket_cache = SocketAttributionCache(ttl_seconds=30.0)
        self.policy_manager = PolicyManager()
        self.predictor = C2Predictor()
        self._socket_refresh_lock = threading.Lock()
        self.live_capture = LivePacketCapture(
            bpf_filter=bpf_filter or DEFAULT_OUTBOUND_BPF,
            local_ips={self.ip_address, "127.0.0.1", "::1"},
        )
        self.live_capture.attribution_callback = self._refresh_socket_cache
        self.telemetry_db = TelemetryDatabase(db_path=db_path)

    def _cached_verify_authenticode(self, exe_path: str) -> tuple[bool, str]:
        """Caches WinVerifyTrust results keyed by file path, mtime, and size."""
        if not exe_path:
            return False, "FILE_NOT_FOUND"
        try:
            st = os.stat(exe_path)
            key = (exe_path, st.st_mtime, st.st_size)
        except OSError:
            return verify_authenticode(exe_path)

        cached = self._sig_cache.get(key)
        if cached is not None:
            return cached
        res = verify_authenticode(exe_path)
        if len(self._sig_cache) >= 512:
            self._sig_cache.clear()
        self._sig_cache[key] = res
        return res

    def _cached_file_sha256(self, exe_path: str) -> str:
        """Caches full-file SHA-256 hashes keyed by path, mtime, and size."""
        if not exe_path:
            return ""
        try:
            st = os.stat(exe_path)
            key = (exe_path, st.st_mtime, st.st_size)
        except OSError:
            return ""
        cached = self._sha_cache.get(key)
        if cached is not None:
            return cached
        digest = get_file_sha256(exe_path) or ""
        if len(self._sha_cache) >= 512:
            self._sha_cache.clear()
        self._sha_cache[key] = digest
        return digest

    def _resolve_pid_metadata(self, pid: int) -> dict[str, Any]:
        """Resolves Hybrid Triplet metadata (ProcessGuid, SHA-256, Authenticode, Path Tier) for a PID."""
        if pid <= 0:
            return {}
        try:
            proc = psutil.Process(pid)
            proc_name = proc.name() or f"pid-{pid}"
            exe_path = proc.exe() or ""
            create_time = float(proc.create_time() or 0.0)
            is_signed, _ = self._cached_verify_authenticode(exe_path)
            return {
                "process_name": proc_name,
                "executable_path": exe_path,
                "process_guid": generate_process_guid(self._boot_time, pid, create_time),
                "sha256": self._cached_file_sha256(exe_path),
                "is_signed": is_signed,
                "path_class": classify_path(exe_path),
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return {}

    def _refresh_socket_cache(self) -> int:
        """Populates the ephemeral 5-tuple attribution cache from the kernel TCP table."""
        if not self._socket_refresh_lock.acquire(blocking=False):
            return 0
        try:
            rows = get_extended_tcp_table()
            ingested = self.socket_cache.ingest_table_rows(rows, resolver=self._resolve_pid_metadata)
            self.socket_cache.prune_expired()
            return ingested
        except Exception as exc:
            logger.debug("Socket cache refresh error: %s", exc)
            return 0
        finally:
            self._socket_refresh_lock.release()

    def _resolve_primary_ip(self) -> str:
        """Determines the primary local IP address without external DNS calls."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("10.255.255.255", 1))
                return str(s.getsockname()[0])
        except Exception:
            return "127.0.0.1"

    def _ensure_manager_enrollment(self) -> bool:
        """Performs one-time enrollment when no per-agent bearer token is configured yet."""
        if self.transport.agent_token:
            return True
        if not self.enroll_token:
            return False
        try:
            self.transport.host_id = self.host_id
            self.transport.enroll(
                self.enroll_token,
                metadata={
                    "hostname": self.hostname,
                    "ip_address": self.ip_address,
                    "os_version": f"{platform.system()} {platform.release()}",
                    "agent_version": __version__,
                },
            )
            self.auth_token = self.transport.agent_token
            logger.info("Enrolled with Central Manager [%s] at %s", self.host_id, self.manager_url)
            return True
        except Exception as exc:
            logger.debug("Manager enrollment pending (%s): %s", self.manager_url, exc)
            return False

    def start(self, daemon: bool = True) -> None:
        """Starts live packet capture, socket attribution cache, and heartbeat synchronization."""
        self.is_running = True
        logger.info(
            "Starting Uncloak Agent [%s] reporting to %s",
            self.hostname,
            self.manager_url,
        )
        self.live_capture.start(iface=self.iface)
        self._ensure_manager_enrollment()

        if daemon:
            t = threading.Thread(target=self._telemetry_worker, daemon=True)
            t.start()
        else:
            self._telemetry_worker()

    def stop(self) -> None:
        """Gracefully halts the agent service and live packet sniffer."""
        self.is_running = False
        self.live_capture.stop()

    def evaluate_live_flows(self, min_bursts: Optional[int] = None) -> list[dict[str, Any]]:
        """Runs attribution, ML scoring, policy enforcement, and DB persistence on ready flows."""
        eff_pol = self.policy_manager.get_effective_policy(self.host_id)
        thresholds = eff_pol["thresholds"]
        req_bursts = min_bursts if min_bursts is not None else int(thresholds.get("min_bursts", 8))
        alert_conf = float(thresholds.get("alert_confidence", 0.97))
        block_conf = float(thresholds.get("block_confidence", 0.98))

        # Retire flows that went quiet before extracting, so a connection that ended
        # is still scored instead of waiting for the next packet that never arrives.
        self.live_capture.sweep()

        findings: list[dict[str, Any]] = []
        for state, features in self.live_capture.extract_ready_flows(min_bursts=req_bursts):
            if features.n_bursts <= state.evaluated_bursts:
                continue
            state.evaluated_bursts = features.n_bursts
            attr = self.socket_cache.lookup(
                local_ip=state.local_ip,
                local_port=state.last_local_port,
                remote_ip=state.dst_ip,
                remote_port=state.dst_port,
            )
            if attr is not None:
                features = replace(
                    features,
                    proc_signed=1 if attr.is_signed else 0,
                    proc_path_class=attr.path_class,
                )

            pred = self.predictor.predict_flow(features)
            score = float(pred.get("threat_score", 0.0))
            if score < alert_conf or state.alerted:
                continue
            state.alerted = True

            pid = attr.pid if attr else 0
            proc_name = attr.process_name if attr else "unknown"
            exe_path = attr.executable_path if attr else ""
            proc_guid = attr.process_guid if attr else ""
            proc_sha256 = attr.sha256 if attr else ""

            verdict = "CRITICAL" if score >= block_conf else "HIGH"
            self.telemetry_db.insert_flow(
                flow_id=state.flow_key,
                pid=pid,
                process_name=proc_name,
                exe_path=exe_path,
                src_ip=state.local_ip,
                src_port=state.last_local_port,
                dst_ip=state.dst_ip,
                dst_port=state.dst_port,
                threat_score=score,
                verdict=verdict,
                features={
                    "iat_median": features.iat_median,
                    "iat_mad_ratio": features.iat_mad_ratio,
                    "sni": state.sni,
                    "ja4": state.ja4,
                    "process_guid": proc_guid,
                    "process_sha256": proc_sha256,
                },
            )

            mitigated = False
            mode = eff_pol["effective_mode"]
            can_auto = (
                mode in ("auto_wfp", "auto_sever")
                and not eff_pol["maintenance_mode"]
                and score >= block_conf
            )
            if can_auto:
                severed = sever_tcp_connection(state.local_ip, state.last_local_port, state.dst_ip, state.dst_port)
                if mode == "auto_wfp":
                    firewall_blocked = (
                        block_application_destination(
                            rule_name=f"Uncloak_Auto_{state.dst_ip}",
                            program_path=exe_path,
                            remote_ip=state.dst_ip,
                        )
                        if exe_path
                        else False
                    )
                    # Short-lived HTTP check-ins may already have closed their TCP
                    # socket by the time the 8-burst window is scored. The per-app
                    # outbound firewall rule still contains the destination.
                    mitigated = bool(firewall_blocked or severed)
                else:
                    mitigated = bool(severed)
                action_type = "AUTONOMOUS_SEVER_WFP" if mode == "auto_wfp" else "AUTONOMOUS_SEVER_TCB"
                self.telemetry_db.record_mitigation(
                    action_id=f"mit-{state.flow_key}-{int(time.time() * 1000)}-{uuid.uuid4().hex[:6]}",
                    action_type=action_type,
                    target_pid=pid,
                    target_destination=f"{state.dst_ip}:{state.dst_port}",
                    success=mitigated,
                    details=f"guid={proc_guid} sha256={proc_sha256}",
                )

            if self.siem_out:
                shared_event = dict(
                    hostname=self.hostname,
                    src_ip=state.local_ip,
                    src_port=state.last_local_port,
                    dst_ip=state.dst_ip,
                    dst_port=state.dst_port,
                    pid=pid,
                    process_name=proc_name,
                    process_path=exe_path,
                    process_guid=proc_guid,
                    sha256=proc_sha256,
                    is_signed=bool(attr.is_signed) if attr else False,
                    threat_score=score,
                    severity_label=verdict,
                    c2_framework=str(pred.get("c2_profile_hint") or "Unknown C2 Beacon"),
                    mitre_technique=str(pred.get("mitre_technique") or "T1071.001"),
                    features_v1=pred.get("feature_vector_v1"),
                    reasons=pred.get("top_features"),
                )
                detection_event = build_ocsf_detection_event(
                    event_id=EVENT_ID_C2_DETECTED,
                    containment_action="Pending Analyst / SOAR",
                    **shared_event,
                )
                append_ndjson_alert(detection_event, log_path=self.siem_out)
                emit_windows_event_log(EVENT_ID_C2_DETECTED, verdict, detection_event["message"])
                if mitigated:
                    containment_event = build_ocsf_detection_event(
                        event_id=EVENT_ID_CONTAINMENT_EXECUTED,
                        containment_action="SetTcpEntry(DELETE_TCB) + netsh advfirewall Outbound Block",
                        **shared_event,
                    )
                    append_ndjson_alert(containment_event, log_path=self.siem_out)
                    emit_windows_event_log(
                        EVENT_ID_CONTAINMENT_EXECUTED,
                        verdict,
                        containment_event["message"],
                    )

            finding = {
                "flow_key": state.flow_key,
                "src_ip": state.local_ip,
                "src_port": state.last_local_port,
                "dst_ip": state.dst_ip,
                "dst_port": state.dst_port,
                "pid": pid,
                "process_name": proc_name,
                "process_guid": proc_guid,
                "process_sha256": proc_sha256,
                "executable_path": exe_path,
                "is_signed": bool(attr.is_signed) if attr else False,
                "ja4": state.ja4,
                "sni": state.sni,
                "threat_score": score,
                "verdict": verdict,
                "confidence_level": pred.get("confidence_level"),
                "c2_framework": str(pred.get("c2_profile_hint") or "Periodic C2 Beacon"),
                "mitre_technique": str(pred.get("mitre_technique") or "T1071.001 (Web Protocols)"),
                "reasons": pred.get("top_features") or [],
                "features": asdict(features),
                "mitigated": mitigated,
                "effective_mode": eff_pol["effective_mode"],
                "detected_at": time.time(),
            }
            findings.append(finding)
            self._pending_findings.append(finding)
        return findings

    def _telemetry_worker(self) -> None:
        """Continuous background loop refreshing socket attribution, evaluating live flows, and sending heartbeats."""
        while self.is_running:
            try:
                self._refresh_socket_cache()
                self._ensure_manager_enrollment()
                self.evaluate_live_flows()
                self._send_heartbeat()
            except Exception as exc:
                logger.debug("Telemetry cycle error: %s", exc)
            time.sleep(self.heartbeat_interval)

    def _collect_local_telemetry(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Harvests local OS process list and active TCP sockets."""
        processes: list[dict[str, Any]] = []
        connections: list[dict[str, Any]] = []

        try:
            raw_conns = psutil.net_connections(kind="tcp")
            for c in raw_conns:
                if c.status == "ESTABLISHED" and c.raddr:
                    laddr_str = f"{c.laddr.ip}:{c.laddr.port}"
                    raddr_str = f"{c.raddr.ip}:{c.raddr.port}"
                    connections.append({
                        "laddr": laddr_str,
                        "raddr": raddr_str,
                        "local_addr": laddr_str,
                        "remote_addr": raddr_str,
                        "status": c.status,
                        "state": c.status,
                        "pid": c.pid or 0,
                    })
        except Exception:
            pass

        try:
            for p in psutil.process_iter(["pid", "ppid", "name", "exe", "username", "cpu_percent", "memory_info", "create_time"]):
                try:
                    info = p.info
                    pid = info["pid"]
                    p_name = info.get("name") or "unknown"
                    exe_path = info.get("exe") or ""

                    # Correlate active sockets for this process
                    p_socks = [c for c in connections if c["pid"] == pid]

                    mem = info.get("memory_info")
                    ram_mb = round(mem.rss / (1024 * 1024), 1) if mem else 0.0

                    ctime = info.get("create_time") or 0.0
                    dt_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ctime)) if ctime else ""

                    # Process I/O bytes
                    total_bytes = 0
                    bandwidth_str = "0 B"
                    try:
                        io = p.io_counters()
                        if io:
                            total_bytes = io.read_bytes + io.write_bytes
                            if total_bytes < 1024:
                                bandwidth_str = f"{total_bytes} B"
                            elif total_bytes < 1024 * 1024:
                                bandwidth_str = f"{total_bytes / 1024:.1f} KB"
                            elif total_bytes < 1024 * 1024 * 1024:
                                bandwidth_str = f"{total_bytes / (1024 * 1024):.1f} MB"
                            else:
                                bandwidth_str = f"{total_bytes / (1024 * 1024 * 1024):.2f} GB"
                    except Exception:
                        pass

                    for sock in p_socks:
                        sock["process_name"] = p_name
                        sock["bytes_str"] = bandwidth_str if total_bytes > 0 else "0 B"

                    # Genuine Authenticode verification (cached) and path classification
                    is_signed, sig_details = self._cached_verify_authenticode(exe_path)
                    path_class = classify_path(exe_path)

                    processes.append({
                        "pid": pid,
                        "ppid": info.get("ppid") or 0,
                        "name": p_name,
                        "path": exe_path,
                        "username": info.get("username") or "SYSTEM",
                        "cpu_percent": round(info.get("cpu_percent") or 0.0, 1),
                        "ram_mb": ram_mb,
                        "bandwidth_usage": bandwidth_str,
                        "bandwidth_bytes": total_bytes,
                        "start_time": dt_str,
                        "socket_count": len(p_socks),
                        "is_signed": is_signed,
                        "sig_details": sig_details,
                        "path_class": path_class,
                        "threat_score": 0.0,
                        "status": "ACTIVE",
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception:
            pass

        processes.sort(key=lambda x: (x["socket_count"] > 0, x["ram_mb"]), reverse=True)
        return processes[:80], connections[:100]

    def _send_heartbeat(self) -> None:
        """Sends authenticated heartbeat/findings through the outbound ManagerTransport."""
        procs, conns = self._collect_local_telemetry()
        findings = list(self._pending_findings)
        own_cpu = 0.0
        own_ram_mb = 0.0
        try:
            own = psutil.Process()
            own_cpu = round(float(own.cpu_percent(interval=None)), 2)
            own_ram_mb = round(own.memory_info().rss / (1024 * 1024), 1)
        except Exception:
            pass
        payload = {
            "host_id": self.host_id,
            "hostname": self.hostname,
            "ip_address": self.ip_address,
            "os_version": f"{platform.system()} {platform.release()}",
            "agent_version": __version__,
            "timestamp": time.time(),
            "active_sockets": len(conns) if conns else len(self._active_sessions),
            "cpu_percent": own_cpu,
            "ram_mb": own_ram_mb,
            "processes": procs,
            "connections": conns,
            "findings": findings,
        }
        commands = self.transport.push_telemetry(payload)
        # push_telemetry either delivers the payload or appends the same dict to its
        # bounded offline queue, so the local pending list can be cleared safely.
        self._pending_findings.clear()
        for directive in commands:
            if isinstance(directive, dict):
                self._process_manager_directives(directive)

    def _process_manager_directives(self, directive: dict[str, Any]) -> None:
        """Processes mitigation directives dispatched by the Central Manager."""
        action = directive.get("action")
        target_pid = directive.get("pid")
        local_ip = directive.get("local_ip", "127.0.0.1")
        local_port = int(directive.get("local_port", 0))
        remote_ip = directive.get("remote_ip", "0.0.0.0")
        remote_port = int(directive.get("remote_port", 0))
        program_path = directive.get("program_path", "")

        if action == "SEVER_SOCKET" and local_port > 0 and remote_port > 0:
            logger.warning(
                "Executing authorized kernel TCP teardown on socket %s:%d -> %s:%d (PID %s)",
                local_ip,
                local_port,
                remote_ip,
                remote_port,
                target_pid,
            )
            success = sever_tcp_connection(local_ip, local_port, remote_ip, remote_port)
            self.telemetry_db.record_mitigation(
                action_id=f"remote-sever-{int(time.time() * 1000)}-{uuid.uuid4().hex[:6]}",
                action_type="REMOTE_SEVER_SOCKET",
                target_pid=int(target_pid or 0),
                target_destination=f"{remote_ip}:{remote_port}",
                success=success,
                details=f"dispatched by Central Manager local={local_ip}:{local_port}",
            )
        elif action == "BLOCK_DESTINATION" and program_path and remote_ip != "0.0.0.0":
            rule_name = f"Uncloak_Contain_{target_pid}_{remote_ip}"
            logger.warning(
                "Enforcing firewall containment rule '%s' for binary %s to %s",
                rule_name,
                program_path,
                remote_ip,
            )
            block_application_destination(rule_name, program_path, remote_ip)

    def emit_siem_cycle(
        self,
        ndjson_path: str = "uncloak_alerts.ndjson",
        include_sample_detections: bool = False,
    ) -> tuple[list[dict[str, Any]], str, list[tuple[int, bool, str]]]:
        """
        Emits structured OCSF v1.1.0 NDJSON events and Windows Event Log entries
        (Event ID 9001 C2 Detection, Event ID 9002 Containment Executed) for local SIEM agents
        (Wazuh, Splunk Universal Forwarder, Elastic Winlogbeat) without opening any listening UI ports.
        """
        events: list[dict[str, Any]] = []
        win_statuses: list[tuple[int, bool, str]] = []

        if include_sample_detections:
            ev_detect = build_ocsf_detection_event(
                event_id=EVENT_ID_C2_DETECTED,
                hostname=self.hostname,
                src_ip=self.ip_address,
                src_port=49152,
                dst_ip="193.26.158.114",
                dst_port=443,
                pid=5824,
                process_name="update.exe",
                process_path=r"C:\Users\Target\AppData\Roaming\update.exe",
                process_guid="{8f3a91c2-4d11-672a-0100-0000000016c0}",
                sha256="a4f982d17c63e01948b55209df712839ca004918273645519283746501928374",
                user_context=r"CORP\jdoe (Medium Integrity)",
                is_signed=False,
                threat_score=0.987,
                severity_label="CRITICAL",
                c2_framework="Sliver mTLS / Raw IP C2",
                mitre_technique="T1071.001 (Web Protocols) / T1573.002",
                features_v1={
                    "n_bursts": 14,
                    "iat_median": 8.4,
                    "iat_mad_ratio": 0.095,
                    "iat_iqr_ratio": 0.142,
                    "iat_bowley_skew": 0.03,
                    "size_out_median": 512.0,
                    "size_in_median": 1280.0,
                    "size_mad_ratio": 0.04,
                    "conn_per_burst": 1.0,
                    "raw_ip_flag": 1,
                    "proc_signed": 0,
                    "proc_path_class": 1,
                },
                reasons=[
                    "Rigid Clockwork IAT Dispersion (MAD=0.095, Median=8.4s)",
                    "Direct IP Egress Without Prior DNS Lookup (raw_ip_flag=1)",
                    "Unsigned PE Binary Executed on Disk (WinVerifyTrust Fail)",
                ],
                containment_action="SetTcpEntry(DELETE_TCB) Pending SOAR Approval",
            )
            ev_contain = build_ocsf_detection_event(
                event_id=EVENT_ID_CONTAINMENT_EXECUTED,
                hostname=self.hostname,
                src_ip=self.ip_address,
                src_port=51204,
                dst_ip="10.0.3.44",
                dst_port=445,
                pid=3104,
                process_name="wmiprvse.exe",
                process_path=r"C:\Windows\System32\wbem\WmiPrvSE.exe",
                process_guid="{8f3a91c2-500a-672a-0300-000000000c20}",
                sha256="4c92a77b128492a0038f91827364551290837465192837465192837465001122",
                user_context=r"NT AUTHORITY\NETWORK SERVICE",
                is_signed=True,
                threat_score=0.892,
                severity_label="HIGH",
                c2_framework="East-West Lateral Pivot / SMB Beacon",
                mitre_technique="T1021.002 (SMB/Admin Shares)",
                features_v1={
                    "n_bursts": 16,
                    "iat_median": 4.0,
                    "iat_mad_ratio": 0.050,
                    "iat_iqr_ratio": 0.075,
                    "iat_bowley_skew": 0.01,
                    "size_out_median": 256.0,
                    "size_in_median": 256.0,
                    "size_mad_ratio": 0.02,
                    "conn_per_burst": 1.0,
                    "raw_ip_flag": 1,
                    "proc_signed": 1,
                    "proc_path_class": 0,
                },
                reasons=[
                    "Rigid Clockwork IAT Dispersion (MAD=0.050, Median=4.0s)",
                    "East-West SMB Port 445 Periodic Polling",
                ],
                containment_action="SetTcpEntry(DELETE_TCB) + netsh advfirewall Outbound Block Enforced",
            )
            events.extend([ev_detect, ev_contain])

        out_path = ndjson_path
        for ev in events:
            out_path = append_ndjson_alert(ev, log_path=ndjson_path)
            eid = ev["metadata"]["windows_event_id"]
            sev = ev["severity"]
            ok, msg = emit_windows_event_log(eid, sev, ev["message"])
            win_statuses.append((eid, ok, msg))

        return events, out_path, win_statuses

    def run_local_tui(self, demo_mode: bool = False) -> int:
        """Launches the Rich terminal cockpit locally for physical break-glass triage."""
        from uncloak.ui.cockpit import run_cockpit
        return run_cockpit(demo_mode=demo_mode)


def _compact_bin_cmd(python_exe: str, max_len: int = 58) -> str:
    """Formats binary command cleanly without awkward wrapping on 80-column consoles."""
    full = f"{python_exe} -m uncloak.agent.service"
    if len(full) <= max_len:
        return full
    exe_short = os.path.basename(python_exe)
    parent_name = os.path.basename(os.path.dirname(python_exe))
    prefix = f"...\\{parent_name}\\{exe_short} -m uncloak.agent.service"
    if len(prefix) <= max_len:
        return prefix
    return f"{exe_short} -m uncloak.agent.service"


def _render_service_lifecycle_panel(
    title: str,
    state_label: str,
    state_style: str,
    rows: list[tuple[str, str, str]],
    hint: Optional[str] = None,
    console: Optional[object] = None,
) -> None:
    """Renders an enterprise Windows SYSTEM service lifecycle status panel."""
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.text import Text

    out = console or Console(color_system="truecolor")
    body = Text()
    body.append("Service Task   : ", style="#94a3b8")
    body.append("UncloakEndpointAgent", style="bold #f8fafc")
    body.append("    |    ", style="#475569")
    body.append("State : ", style="#94a3b8")
    body.append(f"{state_label}\n", style=state_style)

    for label, value, val_style in rows:
        body.append(f"{label:<15}: ", style="#94a3b8")
        body.append(f"{value}\n", style=val_style)

    if hint:
        body.append("Next Action    : ", style="#94a3b8")
        body.append(hint, style="#38bdf8")

    out.print(
        Panel(
            body,
            title=f"[bold #f8fafc] {title} [/]",
            box=box.ROUNDED,
            border_style="#334155",
            padding=(0, 1),
        )
    )


def install_windows_service(
    console: Optional[object] = None,
    manager_url: Optional[str] = None,
    config_path: Optional[str] = None,
    enroll_token: Optional[str] = None,
) -> bool:
    """Installs Uncloak Agent as a silent background SYSTEM task on Windows boot."""
    if sys.platform != "win32":
        _render_service_lifecycle_panel(
            "Windows SYSTEM Service Lifecycle (UncloakSensor)",
            "UNSUPPORTED OS",
            "bold #f59e0b",
            [("Platform", sys.platform, "#cbd5e1")],
            hint="Windows Task Scheduler registration requires Windows (Win32 API).",
            console=console,
        )
        return False

    target_config = config_path or default_agent_config_path()
    data_dir = default_agent_data_dir()
    try:
        os.makedirs(os.path.dirname(target_config), exist_ok=True)
        os.makedirs(os.path.join(data_dir, "logs"), exist_ok=True)
    except OSError:
        pass
    target_manager = (manager_url or "http://127.0.0.1:8830").rstrip("/")
    siem_path = os.path.join(data_dir, "logs", "uncloak_alerts.ndjson")
    db_path = os.path.join(data_dir, "uncloak.db")

    if getattr(sys, "frozen", False):
        exe = sys.executable
        task_cmd = (
            f'"{exe}" service --soc-url "{target_manager}" --agent-config "{target_config}" '
            f'--siem-out "{siem_path}" --db "{db_path}"'
        )
        bin_cmd = os.path.basename(exe)
    else:
        pythonw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
        if not os.path.exists(pythonw):
            pythonw = sys.executable
        task_cmd = (
            f'"{pythonw}" -m uncloak.agent.service --manager "{target_manager}" '
            f'--config "{target_config}" --siem-out "{siem_path}" --db "{db_path}"'
        )
        bin_cmd = _compact_bin_cmd(pythonw)
    if enroll_token:
        task_cmd += f' --enroll-token "{enroll_token}"'

    # Task Scheduler limits /tr to 261 characters. Put the full command in a
    # small launcher script under ProgramData and register only its path.
    launcher_path = os.path.join(data_dir, "start_agent.cmd")
    try:
        with open(launcher_path, "w", encoding="utf-8", newline="\r\n") as launcher:
            launcher.write("@echo off\n")
            launcher.write(task_cmd + "\n")
    except OSError as exc:
        logger.error("Could not write service launcher %s: %s", launcher_path, exc)
    task_cmd = f'"{launcher_path}"'

    task_name = "UncloakEndpointAgent"
    cmd = [
        "schtasks",
        "/create",
        "/tn",
        task_name,
        "/tr",
        task_cmd,
        "/sc",
        "onstart",
        "/ru",
        "SYSTEM",
        "/rl",
        "HIGHEST",
        "/f",
    ]
    res = subprocess.run(cmd, shell=False, capture_output=True, text=True)
    if res.returncode == 0:
        _render_service_lifecycle_panel(
            "Windows SYSTEM Service Lifecycle (UncloakSensor)",
            "REGISTERED & ARMED",
            "bold #10b981",
            [
                ("Privilege", "NT AUTHORITY\\SYSTEM (HIGHEST Integrity)", "#cbd5e1"),
                ("Binary Path", bin_cmd, "#e2e8f0"),
                ("Config", target_config, "#cbd5e1"),
                ("Manager", target_manager, "#cbd5e1"),
            ],
            hint="Run 'uncloak --status' to verify SCM trigger state.",
            console=console,
        )
        return True

    err_msg = (res.stderr or res.stdout or "Access denied").strip()
    _render_service_lifecycle_panel(
        "Windows SYSTEM Service Lifecycle (UncloakSensor)",
        "ELEVATION REQUIRED",
        "bold #f87171",
        [
            ("Privilege", "NT AUTHORITY\\SYSTEM (Administrator Shell Required)", "#cbd5e1"),
            ("Binary Path", bin_cmd, "#94a3b8"),
            ("SCM Detail", err_msg[:58], "#fca5a5"),
        ],
        hint="Re-run from an elevated Administrator PowerShell / cmd.",
        console=console,
    )
    return False


def uninstall_windows_service(console: Optional[object] = None) -> bool:
    """Removes the Uncloak Agent background task from Windows."""
    if sys.platform != "win32":
        _render_service_lifecycle_panel(
            "Windows SYSTEM Service Lifecycle (UncloakSensor)",
            "UNSUPPORTED OS",
            "bold #f59e0b",
            [("Platform", sys.platform, "#cbd5e1")],
            hint="Windows Task Scheduler removal requires Windows (Win32 API).",
            console=console,
        )
        return False

    task_name = "UncloakEndpointAgent"
    cmd = ["schtasks", "/delete", "/tn", task_name, "/f"]
    res = subprocess.run(cmd, shell=False, capture_output=True, text=True)
    if res.returncode == 0:
        _render_service_lifecycle_panel(
            "Windows SYSTEM Service Lifecycle (UncloakSensor)",
            "REMOVED",
            "bold #10b981",
            [("Action", f"Deleted '{task_name}' from Windows Task Scheduler", "#cbd5e1")],
            hint="Run 'uncloak --install' as Administrator to re-register.",
            console=console,
        )
        return True

    err_msg = (res.stderr or res.stdout or "Task not present or access denied").strip()
    _render_service_lifecycle_panel(
        "Windows SYSTEM Service Lifecycle (UncloakSensor)",
        "UNINSTALL FAILED",
        "bold #f87171",
        [("SCM Detail", err_msg[:110], "#fca5a5")],
        hint="Verify task exists via 'uncloak --status' or run as Administrator.",
        console=console,
    )
    return False


def query_service_status(console: Optional[object] = None) -> None:
    """Queries the running state of the Uncloak Agent Windows task."""
    if sys.platform != "win32":
        _render_service_lifecycle_panel(
            "Windows SYSTEM Service Lifecycle (UncloakSensor)",
            "UNSUPPORTED OS",
            "bold #f59e0b",
            [("Platform", sys.platform, "#cbd5e1")],
            hint="Windows Task Scheduler status requires Windows (Win32 API).",
            console=console,
        )
        return

    task_name = "UncloakEndpointAgent"
    cmd = ["schtasks", "/query", "/tn", task_name, "/fo", "LIST"]
    res = subprocess.run(cmd, shell=False, capture_output=True, text=True)
    pythonw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    if not os.path.exists(pythonw):
        pythonw = sys.executable

    bin_cmd = _compact_bin_cmd(pythonw)
    if res.returncode == 0:
        parsed_rows: list[tuple[str, str, str]] = [
            ("Privilege", "NT AUTHORITY\\SYSTEM", "#cbd5e1"),
            ("Binary Path", bin_cmd, "#e2e8f0"),
        ]
        scm_state = "INSTALLED"
        for line in res.stdout.splitlines():
            if ":" in line:
                k, _, v = line.partition(":")
                key = k.strip()
                val = v.strip()
                if key == "Status":
                    scm_state = val.upper() or "READY"
                elif key in ("Next Run Time", "Last Run Time", "Author"):
                    parsed_rows.append((key, val, "#cbd5e1"))

        state_style = "bold #10b981" if scm_state in ("RUNNING", "READY") else "bold #f59e0b"
        _render_service_lifecycle_panel(
            "Windows SYSTEM Service Lifecycle (UncloakSensor)",
            scm_state,
            state_style,
            parsed_rows,
            hint="Run 'uncloak service --once' to verify OCSF + EID 9001/9002.",
            console=console,
        )
    else:
        _render_service_lifecycle_panel(
            "Windows SYSTEM Service Lifecycle (UncloakSensor)",
            "NOT INSTALLED",
            "bold #f59e0b",
            [
                ("Privilege", "NT AUTHORITY\\SYSTEM (On Boot / HIGHEST)", "#94a3b8"),
                ("Binary Path", bin_cmd, "#94a3b8"),
                ("Endpoint Mode", "Manual CLI / On-Demand Execution Only", "#cbd5e1"),
            ],
            hint="Run 'uncloak --install' (as Admin) to deploy SYSTEM sensor.",
            console=console,
        )


def main(args: Optional[list[str]] = None) -> int:
    """CLI entrypoint for standalone uncloak-agent."""
    import argparse
    parser = argparse.ArgumentParser(
        prog="uncloak-agent",
        description="Uncloak Silent Endpoint Agent Daemon & Service Manager",
    )
    parser.add_argument("--install", action="store_true", help="Install agent as a silent Windows boot service (SYSTEM)")
    parser.add_argument("--uninstall", action="store_true", help="Remove agent from Windows startup")
    parser.add_argument("--status", action="store_true", help="Query Windows startup service registration status")
    parser.add_argument("--manager", default="http://127.0.0.1:8830", help="Central Fleet Manager URL (optional)")
    parser.add_argument("--config", default=None, help="Persistent agent config/credential JSON path")
    parser.add_argument("--enroll-token", default=None, help="Manager enrollment token (or UNCLOAK_ENROLL_TOKEN)")
    parser.add_argument("--once", action="store_true", help="Run a single SIEM OCSF/EventLog emission check and exit")
    parser.add_argument("--siem-out", default="uncloak_alerts.ndjson", help="Path to write OCSF v1.1.0 NDJSON SIEM log")
    parser.add_argument("--db", default="uncloak.db", help="Embedded SQLite WAL database path")
    
    parsed = parser.parse_args(args)

    if parsed.install:
        return 0 if install_windows_service(
            manager_url=parsed.manager,
            config_path=parsed.config,
            enroll_token=parsed.enroll_token,
        ) else 1
    if parsed.uninstall:
        return 0 if uninstall_windows_service() else 1
    if parsed.status:
        query_service_status()
        return 0

    agent = UncloakAgentService(
        manager_url=parsed.manager,
        db_path=parsed.db,
        siem_out=parsed.siem_out,
        enroll_token=parsed.enroll_token,
        config_path=parsed.config or default_agent_config_path(),
    )
    if parsed.once:
        from rich.console import Console
        console = Console(color_system="truecolor")
        events, out_path, statuses = agent.emit_siem_cycle(
            ndjson_path=parsed.siem_out,
            include_sample_detections=True,
        )
        render_service_console_preview(console, events, out_path, statuses)
        return 0

    from uncloak.cli.parser import _print_service_startup_banner
    _print_service_startup_banner(agent, parsed.siem_out)
    agent.start(daemon=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
