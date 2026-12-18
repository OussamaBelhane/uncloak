"""
Live Network Packet Capture & Flow Aggregation Engine for Uncloak.
Uses Npcap on Windows (or libpcap on POSIX) via BPF filtering to capture TCP flows,
extract JA4 TLS ClientHello fingerprints, and feed BurstAggregator in bounded RAM.
"""

from __future__ import annotations

import logging
import socket
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any, Callable, Optional

from uncloak.capture.burst import BurstAggregator
from uncloak.capture.ja4 import parse_tls_client_hello
from uncloak.core.models import FlowFeaturesV1

logger = logging.getLogger("uncloak.capture.live")

DEFAULT_OUTBOUND_BPF = "tcp"


def _discover_local_ips() -> set[str]:
    """Resolves primary local IPv4 addresses without generating DNS traffic."""
    ips = {"127.0.0.1"}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("10.255.255.255", 1))
            ips.add(str(sock.getsockname()[0]))
    except OSError:
        pass
    return ips


@dataclass
class LiveFlowState:
    """Tracks real-time burst aggregation and TLS fingerprint state for one flow."""

    flow_key: str
    local_ip: str
    dst_ip: str
    dst_port: int
    last_local_port: int
    aggregator: BurstAggregator
    ja4: Optional[str] = None
    sni: Optional[str] = None
    last_seen: float = 0.0
    evaluated_bursts: int = 0
    alerted: bool = False


class LivePacketCapture:
    """Thread-safe live TCP capture engine with bounded memory flow tracking."""

    def __init__(
        self,
        bpf_filter: str = DEFAULT_OUTBOUND_BPF,
        local_ips: Optional[set[str]] = None,
        max_flows: int = 2048,
        burst_threshold_seconds: float = 0.200,
        flow_idle_seconds: float = 900.0,
    ) -> None:
        if max_flows <= 0:
            raise ValueError("max_flows must be positive")
        if flow_idle_seconds <= 0:
            raise ValueError("flow_idle_seconds must be positive")
        self.bpf_filter = bpf_filter
        self.local_ips = set(local_ips) if local_ips is not None else _discover_local_ips()
        self.max_flows = int(max_flows)
        self.burst_threshold_seconds = float(burst_threshold_seconds)
        # A flow that stays silent longer than this is considered finished. Without
        # this boundary a single keepalive at 09:00 and another at 17:00 land in the
        # same burst series and produce an eight-hour inter-arrival time, which no
        # cadence model was trained to interpret.
        self.flow_idle_seconds = float(flow_idle_seconds)
        self._lock = threading.Lock()
        self._flows: OrderedDict[str, LiveFlowState] = OrderedDict()
        # Flows that ended, either by idling out or by LRU pressure. They keep their
        # aggregated bursts so the next evaluation cycle can still score them
        # instead of dropping the evidence on the floor.
        self._retired: deque[LiveFlowState] = deque(maxlen=max(32, self.max_flows // 8))
        self._sniffer: Any = None
        self.packets_processed = 0
        self._last_sweep = 0.0
        self.attribution_callback: Optional[Callable[[], Any]] = None

    def ingest_packet(
        self,
        timestamp: float,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        payload: bytes,
    ) -> Optional[str]:
        """Dissects a single TCP packet into bounded flow state and JA4 metadata."""
        if src_ip in self.local_ips:
            is_outbound = True
            local_ip, local_port = src_ip, int(src_port)
            remote_ip, remote_port = dst_ip, int(dst_port)
        elif dst_ip in self.local_ips:
            is_outbound = False
            local_ip, local_port = dst_ip, int(dst_port)
            remote_ip, remote_port = src_ip, int(src_port)
        else:
            is_outbound = True
            local_ip, local_port = src_ip, int(src_port)
            remote_ip, remote_port = dst_ip, int(dst_port)

        flow_key = f"{local_ip}->{remote_ip}:{remote_port}"
        conn_id = f"{local_ip}:{local_port}->{remote_ip}:{remote_port}"

        hello_info = None
        if is_outbound and len(payload) > 40:
            hello_info = parse_tls_client_hello(payload, transport="t")

        port_changed = False
        with self._lock:
            state = self._flows.get(flow_key)
            if state is not None and timestamp - state.last_seen > self.flow_idle_seconds:
                # Idle boundary. Close the previous session and open a new one so the
                # dormant period never becomes an inter-arrival observation.
                self._retire_locked(flow_key, state)
                state = None

            if state is None:
                state = LiveFlowState(
                    flow_key=flow_key,
                    local_ip=local_ip,
                    dst_ip=remote_ip,
                    dst_port=remote_port,
                    last_local_port=local_port,
                    aggregator=BurstAggregator(burst_threshold_seconds=self.burst_threshold_seconds),
                    last_seen=timestamp,
                )
                self._flows[flow_key] = state
                port_changed = True
                while len(self._flows) > self.max_flows:
                    _, evicted = self._flows.popitem(last=False)
                    self._retired.append(evicted)
            else:
                self._flows.move_to_end(flow_key)
                if is_outbound:
                    if local_port != state.last_local_port:
                        port_changed = True
                    state.last_local_port = local_port
                state.last_seen = max(state.last_seen, timestamp)

            if hello_info is not None:
                if state.ja4 is None:
                    state.ja4 = hello_info.ja4
                if hello_info.sni and state.sni is None:
                    state.sni = hello_info.sni

            state.aggregator.ingest_packet(
                timestamp=timestamp,
                payload_bytes=len(payload),
                is_outbound=is_outbound,
                connection_id=conn_id,
            )
            self.packets_processed += 1
        if port_changed and self.attribution_callback is not None:
            # Early SYN-cache behavior: refresh the kernel attribution table when a
            # new local port appears, while the TCP row still exists.
            try:
                self.attribution_callback()
            except Exception:
                logger.debug("Attribution callback failed", exc_info=True)
        self._maybe_sweep(timestamp)
        return flow_key

    def _retire_locked(self, flow_key: str, state: LiveFlowState) -> None:
        """Moves a flow out of the active table without losing its bursts."""
        self._flows.pop(flow_key, None)
        self._retired.append(state)

    def _maybe_sweep(self, now: float) -> None:
        """Runs the idle sweep at most once every 30 seconds of packet time."""
        if now - self._last_sweep < 30.0:
            return
        self._last_sweep = now
        self.sweep(now)

    def sweep(self, now: Optional[float] = None) -> int:
        """
        Retires every flow silent for longer than ``flow_idle_seconds``.

        Returns the number of flows retired. Safe to call from the agent loop with
        the current wall clock, which is what prevents a quietly abandoned socket
        from occupying a slot until LRU pressure evicts it.
        """
        current = time.time() if now is None else now
        retired = 0
        with self._lock:
            stale = [
                key for key, state in self._flows.items()
                if current - state.last_seen > self.flow_idle_seconds
            ]
            for key in stale:
                state = self._flows.pop(key, None)
                if state is not None:
                    self._retired.append(state)
                    retired += 1
        return retired

    def ingest_scapy_packet(self, pkt: Any) -> Optional[str]:
        """Adapter converting a live Scapy IPv4/IPv6 TCP packet into internal flow ingestion."""
        try:
            from scapy.layers.inet import IP, TCP  # type: ignore[import-untyped]
            from scapy.layers.inet6 import IPv6  # type: ignore[import-untyped]
            from scapy.packet import Raw  # type: ignore[import-untyped]
        except ImportError:
            return None

        if not pkt.haslayer(TCP):
            return None

        if pkt.haslayer(IP):
            ip_layer = pkt[IP]
        elif pkt.haslayer(IPv6):
            ip_layer = pkt[IPv6]
        else:
            return None

        tcp_layer = pkt[TCP]
        raw_payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
        ts = float(getattr(pkt, "time", 0.0) or time.time())
        return self.ingest_packet(
            timestamp=ts,
            src_ip=str(ip_layer.src),
            src_port=int(tcp_layer.sport),
            dst_ip=str(ip_layer.dst),
            dst_port=int(tcp_layer.dport),
            payload=raw_payload,
        )

    def extract_ready_flows(
        self,
        min_bursts: int = 8,
        path_class: int = 0,
        is_signed: bool = False,
    ) -> list[tuple[LiveFlowState, FlowFeaturesV1]]:
        """
        Extracts FlowFeaturesV1 vectors for all flows meeting minimum burst count.

        Active flows and retired flows are both evaluated. Retired entries are
        drained, so a flow that ended is reported exactly once, which is what keeps
        a completed connection from disappearing before it has been scored.
        """
        ready: list[tuple[LiveFlowState, FlowFeaturesV1]] = []
        with self._lock:
            candidates = list(self._flows.values())
            while self._retired:
                candidates.append(self._retired.popleft())

        for state in candidates:
            features = state.aggregator.extract_features(
                raw_ip_flag=0 if state.sni else 1,
                proc_signed=1 if is_signed else 0,
                proc_path_class=path_class,
                min_bursts=min_bursts,
            )
            if features is not None:
                ready.append((state, features))
        return ready

    def start(self, iface: Optional[str] = None) -> bool:
        """Starts asynchronous packet capture using Scapy AsyncSniffer."""
        if self._sniffer is not None:
            return True
        try:
            from scapy.sendrecv import AsyncSniffer  # type: ignore[import-untyped]
        except ImportError as exc:
            logger.error("Scapy is required for live capture: %s", exc)
            return False

        try:
            self._sniffer = AsyncSniffer(
                iface=iface,
                filter=self.bpf_filter,
                prn=self.ingest_scapy_packet,
                store=False,
            )
            self._sniffer.start()
            logger.info("Live packet capture started (iface=%s, filter=%s)", iface or "default", self.bpf_filter)
            return True
        except Exception as exc:
            self._sniffer = None
            logger.warning("Live packet capture unavailable (iface=%s): %s", iface or "default", exc)
            return False

    def stop(self) -> None:
        """Stops asynchronous packet capture cleanly and retires active flows."""
        if self._sniffer is None:
            return
        try:
            self._sniffer.stop()
        except Exception:
            pass
        self._sniffer = None
        with self._lock:
            for key in list(self._flows):
                state = self._flows.pop(key, None)
                if state is not None:
                    self._retired.append(state)
