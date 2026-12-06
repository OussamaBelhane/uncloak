"""
Unit tests for the SOC presentation layer of Issue #2:
  1. OCSF SIEM events carry top-3 ML contributors for high-risk alerts only
  2. Rich CUI (pinned alert + dossier) shows the ML Top-3 for threat_score >= 0.70
  3. WebUI state payload exposes per-flow top-3 and Fleet Manager host summaries
  4. Fleet Manager separates active and disconnected endpoints
"""

from __future__ import annotations

import time

from rich.console import Console

from uncloak.core.models import FlowFeaturesV1
from uncloak.export.siem import build_ocsf_detection_event, render_service_console_preview
from uncloak.manager.fleet import FleetManager
from uncloak.ui.cockpit import get_demo_flows
from uncloak.ui.layout import (
    FEATURE_LABELS,
    flow_top_contributors,
    format_top_contributors,
    render_dossier_modal,
    render_pinned_alert,
)

C2_FEATURES = {
    "n_bursts": 14.0,
    "iat_median": 8.4,
    "iat_mad_ratio": 0.082,
    "iat_iqr_ratio": 0.12,
    "iat_bowley_skew": 0.03,
    "size_out_median": 512.0,
    "size_in_median": 1280.0,
    "size_mad_ratio": 0.02,
    "conn_per_burst": 0.07,
    "raw_ip_flag": 1.0,
    "proc_signed": 0.0,
    "proc_path_class": 1.0,
}


def _event(score: float, **kw: object) -> dict:
    return build_ocsf_detection_event(
        hostname="WS-01",
        src_ip="10.0.0.5",
        src_port=50000,
        dst_ip="193.26.158.114",
        dst_port=443,
        pid=4242,
        process_name="update.exe",
        threat_score=score,
        features_v1=C2_FEATURES,
        **kw,  # type: ignore[arg-type]
    )


def _render(renderable: object, width: int = 150) -> str:
    console = Console(width=width, record=True, color_system=None)
    console.print(renderable)
    return console.export_text()


def test_siem_event_includes_top3_for_high_risk() -> None:
    ev = _event(0.93)
    top3 = ev["uncloak_telemetry"]["top_contributors"]
    assert len(top3) == 3
    assert all(set(c) == {"feature", "contribution"} for c in top3)
    assert all(c["feature"] in C2_FEATURES for c in top3)


def test_siem_event_has_no_top3_below_threshold() -> None:
    assert _event(0.42)["uncloak_telemetry"]["top_contributors"] == []


def test_siem_event_uses_explicit_contributors() -> None:
    given = [("iat_mad_ratio", 0.61), ("raw_ip_flag", 0.2), ("proc_signed", 0.1), ("n_bursts", 0.01)]
    top3 = _event(0.9, top_contributors=given)["uncloak_telemetry"]["top_contributors"]
    assert [c["feature"] for c in top3] == ["iat_mad_ratio", "raw_ip_flag", "proc_signed"]


def test_service_console_preview_shows_top3() -> None:
    console = Console(width=160, record=True, color_system=None)
    render_service_console_preview(console, [_event(0.95)], "uncloak_alerts.ndjson", [(9001, False, "OCSF NDJSON Sink")])
    assert "ML Top-3" in console.export_text()


def test_flow_top_contributors_only_for_high_risk() -> None:
    flows = get_demo_flows()
    high = [f for f in flows if f.threat_score >= 0.70 and not f.is_severed]
    low = [f for f in flows if f.threat_score < 0.70]
    assert high
    assert low
    for f in high:
        top3 = flow_top_contributors(f)
        assert len(top3) == 3
        assert all(name in FEATURE_LABELS for name, _ in top3)
    for f in low:
        assert flow_top_contributors(f) == []


def test_format_top_contributors() -> None:
    txt = format_top_contributors([("iat_mad_ratio", 0.57), ("raw_ip_flag", -0.02)], sep=" | ")
    assert txt == "IAT MAD Ratio (+0.57) | Raw IP (No DNS) (-0.02)"


def test_rich_cui_renders_ml_top3() -> None:
    flow = get_demo_flows()[0]
    assert flow.threat_score >= 0.70
    assert "ML Top-3" in _render(render_dossier_modal(flow, width=150))
    assert "ML TOP-3" in _render(render_pinned_alert(flow, width=150))


def test_rich_dossier_keeps_fixed_height() -> None:
    flows = get_demo_flows()
    threat_lines = _render(render_dossier_modal(flows[0], width=150)).count("\n")
    benign = next(f for f in flows if f.threat_score < 0.70)
    benign_lines = _render(render_dossier_modal(benign, width=150)).count("\n")
    assert threat_lines == benign_lines


def test_fleet_host_summaries_active_and_disconnected() -> None:
    fleet = FleetManager()
    fleet.register_or_update_agent({"host_id": "host-live-01", "hostname": "LIVE-01", "ip_address": "10.9.9.1"})
    fleet.register_or_update_agent({"host_id": "host-stale-01", "hostname": "STALE-01", "ip_address": "10.9.9.2"})
    fleet.hosts["host-stale-01"].last_heartbeat = time.time() - 600

    summary = fleet.get_host_summaries()
    active_ids = {h["host_id"] for h in summary["active"]}
    disc_ids = {h["host_id"] for h in summary["disconnected"]}
    assert "host-live-01" in active_ids
    assert "host-stale-01" in disc_ids
    assert not active_ids & disc_ids
    assert summary["active_count"] + summary["disconnected_count"] == summary["total"] == len(fleet.hosts)
    stale = next(h for h in summary["disconnected"] if h["host_id"] == "host-stale-01")
    assert stale["status"] == "DISCONNECTED"
    assert stale["seconds_since_heartbeat"] >= 600
    scores = [h["threat_score"] for h in summary["active"]]
    assert scores == sorted(scores, reverse=True)


def test_webui_payload_exposes_top3_and_fleet_hosts() -> None:
    from uncloak.ui.desktop import CockpitDataManager, get_cockpit_html

    manager = CockpitDataManager()
    state = manager.get_state_payload()
    assert {"active", "disconnected", "active_count", "disconnected_count"} <= set(state["fleet_hosts"])
    for flow in state["flows"]:
        if flow["threat_score"] >= 0.70 and not flow["is_severed"]:
            assert len(flow["top_contributors"]) == 3
        elif flow["threat_score"] < 0.70:
            assert flow["top_contributors"] == []
    html = get_cockpit_html(state)
    assert "ML Top-3 Contributing Features" in html
    assert "kpi-muted-sub" in html


def test_predictor_result_carries_top_contributors() -> None:
    from uncloak.detection.model import C2Predictor

    res = C2Predictor().predict_v1(FlowFeaturesV1(**{k: (int(v) if k in ("n_bursts", "raw_ip_flag", "proc_signed", "proc_path_class") else v) for k, v in C2_FEATURES.items()}))
    assert res["threat_score"] >= 0.70
    assert len(res["top_contributors"]) == 3
    assert res["model_backend"] in ("heuristic", "json", "onnx")
