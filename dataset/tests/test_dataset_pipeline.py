"""
Integration tests for the Uncloak dataset toolkit.

Runs under pytest and also as a plain script:

    python dataset/tests/test_dataset_pipeline.py

Every test builds its own fixtures in a temporary directory, so the suite never
depends on captured traffic being present in the repository.
"""

from __future__ import annotations

import csv
import http.client
import json
import random
import socket
import sqlite3
import struct
import sys
import tempfile
import threading
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "dataset"))
sys.path.insert(0, str(PROJECT_ROOT / "dataset" / "extract"))
sys.path.insert(0, str(PROJECT_ROOT / "dataset" / "train"))
sys.path.insert(0, str(PROJECT_ROOT / "dataset" / "collect"))
sys.path.insert(0, str(PROJECT_ROOT / "dataset" / "diagnostics"))

import burst_extract  # noqa: E402
import windowing  # noqa: E402
import derive_dataset  # noqa: E402
import gates  # noqa: E402
import splits  # noqa: E402
import ingest_session  # noqa: E402
import inspect_capture  # noqa: E402
from c2 import beacon as beacon_mod  # noqa: E402
from c2 import c2_server  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _client_hello(sni: str) -> bytes:
    host_bytes = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(host_bytes)) + host_bytes
    sni_ext = struct.pack("!HH", 0x0000, len(sni_entry) + 2) + struct.pack("!H", len(sni_entry)) + sni_entry
    version_ext = struct.pack("!HH", 0x002B, 3) + b"\x02\x03\x04"
    extensions = sni_ext + version_ext
    ciphers = struct.pack("!HH", 0x1301, 0x1302)
    body = (
        struct.pack("!H", 0x0303)
        + b"\x11" * 32
        + b"\x00"
        + struct.pack("!H", len(ciphers))
        + ciphers
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0301, len(handshake)) + handshake


def _build_pcap(path: Path, base_time: float = 1_800_000_000.0) -> dict[str, float]:
    """Creates a capture with a segmented beacon, a DNS-resolved flow and a raw-IP flow."""
    from scapy.layers.dns import DNS, DNSQR, DNSRR
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.packet import Raw
    from scapy.utils import wrpcap

    local = "10.0.0.5"
    base = base_time
    packets = []

    def tcp(ts: float, dst: str, dport: int, sport: int, payload: bytes, inbound: bool = False) -> None:
        src, dst_ip = (dst, local) if inbound else (local, dst)
        src_port, dst_port = (dport, sport) if inbound else (sport, dport)
        pkt = IP(src=src, dst=dst_ip) / TCP(sport=src_port, dport=dst_port, flags="PA") / Raw(load=payload)
        pkt.time = ts
        packets.append(pkt)

    # Flow A: 20 beacons at 60 s, then a 3 hour outage, then 10 more beacons.
    for i in range(20):
        tcp(base + i * 60.0, "203.0.113.9", 443, 51000, b"A" * 120)
    outage = base + 20 * 60.0 + 10_800.0
    for i in range(10):
        tcp(outage + i * 60.0, "203.0.113.9", 443, 51000, b"A" * 120)

    # Flow B: DNS answer before a TLS ClientHello carrying SNI.
    dns = (
        IP(src="10.0.0.1", dst=local)
        / UDP(sport=53, dport=53000)
        / DNS(id=1, qr=1, aa=1, qd=DNSQR(qname="cdn.example.test"), an=DNSRR(rrname="cdn.example.test", rdata="198.51.100.7"))
    )
    dns.time = base - 5.0
    packets.append(dns)
    for i in range(10):
        payload = _client_hello("cdn.example.test") if i == 0 else b"B" * 200
        tcp(base + i * 30.0, "198.51.100.7", 443, 52000, payload)

    # Flow C: dense packets, all inside one burst window.
    for i in range(5):
        tcp(base + i * 0.05, "192.0.2.44", 8080, 53000, b"C" * 64)

    wrpcap(str(path), packets)
    return {"base": base, "outage": outage}


def _extract(pcap: Path, db: Path, session_id: str = "TEST-S1", label: int = 1, sleep: float = 60.0) -> dict:
    argv = [
        "--pcap", str(pcap),
        "--session-id", session_id,
        "--label", str(label),
        "--host-id", "B1",
        "--configured-sleep", str(sleep),
        "--db", str(db),
        "--local-ips", "10.0.0.5",
    ]
    code = burst_extract.main(argv)
    assert code == 0, f"extractor failed with {code}"
    return {"db": db}


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
def test_extractor_flows_dns_and_raw_ip() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        pcap = tmp_path / "fixture.pcap"
        _build_pcap(pcap)
        db = tmp_path / "bursts.db"
        _extract(pcap, db)

        import sqlite3

        conn = sqlite3.connect(str(db))
        flows = dict(conn.execute("SELECT flow_key, count(*) FROM bursts GROUP BY flow_key").fetchall())
        raw = dict(conn.execute("SELECT flow_key, max(raw_ip_flag) FROM bursts GROUP BY flow_key").fetchall())
        sni = dict(conn.execute("SELECT flow_key, max(coalesce(sni,'')) FROM bursts GROUP BY flow_key").fetchall())
        conn.close()

        beacon_flow = "10.0.0.5->203.0.113.9:443"
        dns_flow = "10.0.0.5->198.51.100.7:443"
        raw_flow = "10.0.0.5->192.0.2.44:8080"
        assert beacon_flow in flows and dns_flow in flows and raw_flow in flows
        assert flows[beacon_flow] == 30, flows
        assert flows[raw_flow] == 1, flows
        assert raw[beacon_flow] == 1
        assert raw[dns_flow] == 0, "DNS answer seen before the flow must clear raw_ip_flag"
        assert raw[raw_flow] == 1
        assert sni[dns_flow] == "cdn.example.test", sni


def test_gap_segmentation_blocks_multi_hour_windows() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        pcap = tmp_path / "fixture.pcap"
        _build_pcap(pcap)
        db = tmp_path / "bursts.db"
        _extract(pcap, db)

        argv = [
            "--db", str(db),
            "--out", str(tmp_path / "windows.csv"),
            "--n-bursts", "8",
            "--stride", "4",
            "--max-gap", "3600",
        ]
        assert windowing.main(argv) == 0
        report = windowing.derive(db, tmp_path / "windows.csv", 8, 4, 3600.0, 8)
        assert report["segments_total"] >= 4, report
        assert report["rows"] > 0

        with open(tmp_path / "windows.csv", newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        beacon_rows = [r for r in rows if r["flow_key"].endswith("203.0.113.9:443")]
        assert beacon_rows, "beacon flow must produce windows"
        for row in beacon_rows:
            assert float(row["span_per_burst"]) <= 3600.0
            # A window must never contain the 3 hour outage.
            assert float(row["window_span"]) <= 8 * 60.0 + 1.0, row["window_span"]


def test_eiw_is_lower_than_row_count_and_monotonic_in_stride() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        pcap = tmp_path / "fixture.pcap"
        _build_pcap(pcap)
        db = tmp_path / "bursts.db"
        _extract(pcap, db)

        tight = windowing.derive(db, tmp_path / "w4.csv", 8, 4, 3600.0, 8)
        loose = windowing.derive(db, tmp_path / "w1.csv", 8, 1, 3600.0, 8)
        assert loose["rows"] > tight["rows"]
        assert loose["effective_independent_windows"]["1"] < loose["rows"] / 2
        # Nearly all the information is shared, so EIW barely moves with stride.
        assert abs(loose["effective_independent_windows"]["1"] - tight["effective_independent_windows"]["1"]) < 1.0


def test_mad_solver_hits_adversarial_targets() -> None:
    profile_path = PROJECT_ROOT / "dataset" / "c2" / "profiles" / "fam3_anti_mad.json"
    profile = beacon_mod.load_profile(profile_path)
    for target in (0.20, 0.35, 0.45):
        jitter = beacon_mod.solve_jitter_for_mad(profile, target)
        measured = beacon_mod.mad_ratio(
            beacon_mod.draw_intervals(profile, 20_000, random.Random(99), jitter)
        )
        assert abs(measured - target) <= 0.03, (target, jitter, measured)


def test_all_profiles_load_and_are_lab_safe() -> None:
    profiles = sorted((PROJECT_ROOT / "dataset" / "c2" / "profiles").glob("*.json"))
    assert len(profiles) >= 8
    families = set()
    for path in profiles:
        profile = beacon_mod.load_profile(path)
        families.add(profile.family)
        for destination in profile.destinations:
            host, port = beacon_mod.assert_lab_destination(destination)
            assert 1 <= port <= 65535
            assert host
    assert {"rigid", "rotation", "chaff", "diurnal", "random_sleep"} <= families


def test_beacon_rejects_public_destination() -> None:
    try:
        beacon_mod.assert_lab_destination("8.8.8.8:443")
    except ValueError:
        pass
    else:
        raise AssertionError("public destination must be refused")


def test_grouped_splits_never_leak() -> None:
    rows = []
    for session in range(12):
        for _ in range(50):
            rows.append({
                "session_id": f"S{session}",
                "host_id": f"H{session % 4}",
                "label": 1 if session % 3 == 0 else 0,
                "family": f"fam{session % 5}",
            })
    folds = splits.group_kfold(rows, n_splits=4, group_field="session_id", seed=11)
    splits.assert_no_group_leakage(rows, folds, group_field="session_id")
    assert sum(len(test) for _, test in folds) == len(rows)


def test_gates_reject_thin_dataset() -> None:
    thin = {
        "rows_benign": 100,
        "rows_c2": 50,
        "effective_independent_windows": {"0": 5.0, "1": 3.0},
        "benign_host_days": 0.5,
        "per_class_hosts": {"0": ["B1"], "1": ["B1"]},
        "sessions": 4,
        "c2_families": {"rigid": 10},
        "frameworks": {"custom": 10, "n/a": 0},
        "benign_share": 0.66,
        "rejections": {"impossible_iat": 12},
    }
    results = gates.evaluate(thin, gates.DEFAULT_GATES)
    failed = {name for name, ok, _ in results if not ok}
    assert "benign rows" in failed
    assert "benign host-days" in failed
    assert "attack families" in failed
    assert "impossible IAT windows" in failed
    assert "distinct frameworks" in failed


def test_pilot_gate_profile_never_relaxes_the_full_contract() -> None:
    """A pilot-sized corpus must pass the pilot profile and fail the full one."""
    pilot = {
        "rows_benign": 1_300,
        "rows_c2": 150,
        "effective_independent_windows": {"0": 260.0, "1": 40.0},
        "benign_host_days": 0.035,
        "per_class_hosts": {"0": ["B2"], "1": ["B2"]},
        "sessions": 5,
        "c2_families": {"rigid": 50, "uniform": 50, "anti_mad": 50},
        "frameworks": {"custom": 120, "sliver": 30, "n/a": 1200},
        "benign_share": 0.90,
        "rejections": {"impossible_iat": 0},
    }
    pilot_failed = {name for name, ok, _ in gates.evaluate(pilot, gates.PILOT_GATES) if not ok}
    assert pilot_failed == set(), pilot_failed

    full_failed = {name for name, ok, _ in gates.evaluate(pilot, gates.DEFAULT_GATES) if not ok}
    assert "benign rows" in full_failed
    assert "c2 rows" in full_failed
    assert "benign host-days" in full_failed
    assert gates.PILOT_GATES["min_benign_rows"] < gates.DEFAULT_GATES["min_benign_rows"]


def test_listener_holds_one_connection_across_check_ins() -> None:
    """HTTP/1.0 made every check-in its own flow, which no window can cover."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        log_path = tmp_path / "arrivals.ndjson"
        server = c2_server.build_server("127.0.0.1", 0, log_path, tls=False, max_requests=0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            ports = []
            for seq in range(3):
                conn.request("POST", f"/beacon?seq={seq}", body=b"x" * 128)
                response = conn.getresponse()
                response.read()
                assert response.status == 200
                ports.append(conn.sock.getsockname()[1])
            conn.close()
            assert len(set(ports)) == 1, ports
            lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            assert [line["seq"] for line in lines] == ["0", "1", "2"]
        finally:
            server.shutdown()
            server.server_close()


def test_derive_rejects_impossible_iat() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        windows = tmp_path / "windows.csv"
        # The input to derive_dataset is a windowing CSV, not the final matrix.
        columns = list(windowing.WINDOW_COLUMNS)
        good = {name: "0" for name in columns}
        good.update({
            "n_bursts": "15", "iat_median": "60", "iat_mad_ratio": "0.1", "iat_iqr_ratio": "0.2",
            "label": "1", "window_id": "w1", "session_id": "S1", "flow_key": "a->b:443",
            "raw_ip_flag": "0", "proc_signed": "1", "proc_path_class": "0",
            "remote_ip": "203.0.113.9", "remote_port": "443",
        })
        bad = dict(good)
        bad.update({"window_id": "w2", "iat_median": "86403", "label": "1"})
        with open(windows, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=columns)
            writer.writeheader()
            writer.writerow(good)
            writer.writerow(bad)

        out = tmp_path / "dataset.csv"
        report = tmp_path / "report.json"
        code = derive_dataset.main([
            "--windows", str(windows), "--out", str(out), "--report", str(report), "--max-iat", "3600",
        ])
        assert code == 0
        payload = json.loads(report.read_text(encoding="utf-8"))
        assert payload["rejections"].get("impossible_iat") == 1
        with open(out, newline="", encoding="utf-8") as fh:
            assert len(list(csv.DictReader(fh))) == 1


def test_listener_and_beacon_end_to_end() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        log_path = tmp_path / "arrivals.ndjson"
        server = c2_server.build_server("127.0.0.1", 0, log_path, tls=False, max_requests=1000)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            profile = beacon_mod.Profile(
                name="unit-fast",
                family="rigid",
                sleep_base_s=0.2,
                jitter_pct=0.0,
                destinations=[f"127.0.0.1:{port}"],
                transport="http",
            )
            manifest = beacon_mod.run(profile, duration_s=1.5, manifest_path=tmp_path / "manifest.json")
            assert manifest["sent"] >= 2, manifest
            assert (tmp_path / "manifest.json").is_file()
            lines = log_path.read_text(encoding="utf-8").strip().splitlines()
            assert len(lines) >= 2
            first = json.loads(lines[0])
            assert first["path"].startswith("/beacon")
            assert first["ts"] > 0
        finally:
            server.shutdown()
            server.server_close()


def test_windows_are_reproducible_from_bursts() -> None:
    """Deriving twice from the same burst store must produce identical windows."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        pcap = tmp_path / "fixture.pcap"
        _build_pcap(pcap)
        db = tmp_path / "bursts.db"
        _extract(pcap, db)
        a = windowing.derive(db, tmp_path / "a.csv", 8, 4, 3600.0, 8)
        b = windowing.derive(db, tmp_path / "b.csv", 8, 4, 3600.0, 8)
        assert a["rows"] == b["rows"]
        assert (tmp_path / "a.csv").read_text(encoding="utf-8") == (tmp_path / "b.csv").read_text(encoding="utf-8")


def test_process_grouping_recovers_reconnecting_beacons() -> None:
    """
    A beacon that reconnects per check-in leaves one burst per flow, so per-flow
    windowing can never form a fifteen-burst window. Grouping by the attributed
    process is the only view in which that cadence exists at all.
    """
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        db = tmp_path / "store.db"
        schema = (PROJECT_ROOT / "dataset" / "schema" / "burst_store.sql").read_text(encoding="utf-8")
        con = sqlite3.connect(db)
        con.executescript(schema)
        con.execute(
            "insert into sessions (session_id, label, host_id, os_family, family, framework) "
            "values ('S1', 1, 'B2', 'win11', 'rigid', 'sliver')"
        )
        bursts = []
        for flow, remote in ((1, "10.0.2.2:8443"), (2, "10.0.2.2:8888")):
            for index in range(6):
                start = 1_000.0 + index * 20.0 + flow * 0.5
                bursts.append((
                    "S1", f"10.0.2.15->{remote}", "B2", "implant.exe", "0",
                    start, start + 0.05, 400, 120, 4, "", 20.0, "", 1, 1, 1, 0, 3,
                ))
        con.executemany(
            "insert into bursts (session_id, flow_key, host_id, proc_name, proc_guid, ts_start, ts_end, "
            "bytes_out, bytes_in, packets, local_ports, gap_before, sni, dns_prior, proc_known, "
            "proc_signed, proc_path_class, raw_ip_flag) "
            "values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            bursts,
        )
        con.commit()
        con.close()

        per_flow = windowing.derive(db, tmp_path / "flow.csv", 8, 4, 3600.0, 8, group_by="flow")
        per_process = windowing.derive(db, tmp_path / "proc.csv", 8, 4, 3600.0, 8, group_by="process")

        assert per_flow["rows"] == 0, per_flow
        assert per_process["rows"] > 0, per_process
        assert per_process["effective_independent_windows"]["1"] > 0
        assert per_process["group_by"] == "process"


def test_stratified_group_kfold_keeps_both_classes_in_every_fold() -> None:
    """
    Row-count balancing alone puts one long benign session in its own fold and
    leaves the test set single-class, which makes ROC-AUC undefined and the false
    positive rate unmeasurable. Every fold must hold both classes.
    """
    rows = []
    for session, label in (("B1", 0), ("B2", 0), ("C1", 1), ("C2", 1)):
        for index in range(40):
            rows.append({
                "session_id": session,
                "label": label,
                "host_id": session[0],
                "proc_name": "p",
                "remote_ip": "10.0.0.1",
                "remote_port": 443,
            })

    assert splits.feasible_stratified_folds(rows, 5, "session_id", "label") == 2
    folds = splits.stratified_group_kfold(rows, 2, "session_id", "label")
    assert len(folds) == 2
    for train_idx, test_idx in folds:
        for name, indices in (("train", train_idx), ("test", test_idx)):
            classes = {rows[i]["label"] for i in indices}
            assert classes == {0, 1}, f"{name} fold is single-class: {classes}"

    splits.assert_no_group_leakage(rows, folds, group_field="session_id")


def test_stratified_group_kfold_uses_every_fold_on_imbalanced_groups() -> None:
    """Large benign sessions must not cause the greedy loop to leave folds empty."""
    rows = []
    groups = [
        ("B-big", 0, 350), ("B-2", 0, 120), ("B-3", 0, 80),
        ("B-4", 0, 50), ("B-5", 0, 30),
        ("C-1", 1, 260), ("C-2", 1, 240), ("C-3", 1, 220),
        ("C-4", 1, 180), ("C-5", 1, 150), ("C-6", 1, 120),
        ("C-7", 1, 80), ("C-8", 1, 60), ("C-9", 1, 40),
    ]
    for session, label, count in groups:
        for _ in range(count):
            rows.append({"session_id": session, "label": label})
    folds = splits.stratified_group_kfold(rows, 5, "session_id", "label")
    assert len(folds) == 5
    for train_idx, test_idx in folds:
        assert train_idx and test_idx, "grouped fold must not be empty"
        assert {rows[i]["label"] for i in test_idx} == {0, 1}
        assert {rows[i]["label"] for i in train_idx} == {0, 1}
    covered = {rows[i]["session_id"] for _, test_idx in folds for i in test_idx}
    assert covered == {session for session, _, _ in groups}
    splits.assert_no_group_leakage(rows, folds, group_field="session_id")


def test_class_group_coverage_counts_sessions_per_class() -> None:
    """A class living in one session cannot support cross-session evaluation."""
    rows = [{"session_id": "B1", "label": 0}, {"session_id": "C1", "label": 1},
            {"session_id": "C2", "label": 1}]
    assert splits.class_group_coverage(rows, "session_id", "label") == {0: 1, 1: 2}


def test_ingest_session_maps_manifest_onto_extractor() -> None:
    """A benign manifest must land in the burst store with its metadata intact."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        pcap = tmp_path / "capture.pcapng"
        _build_pcap(pcap)
        manifest = {
            "session_id": "T1-20261215-office",
            "label": 0,
            "host_id": "T1",
            "os_family": "win10",
            "persona": "office",
            "started_utc": "2026-12-15T08:00:00Z",
            "ended_utc": "2026-12-15T12:00:00Z",
            "pcap": str(pcap),
            "pcap_sha256": burst_extract.sha256_file(pcap),
            "collector": {"tool": "pktmon", "tool_version": "10.0"},
            "benign": {"hard_negatives": ["ntp", "defender_signature"], "interactive_user": True},
        }
        manifest_path = tmp_path / "session.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        db = tmp_path / "bursts.db"

        code = ingest_session.main([
            "--manifest", str(manifest_path),
            "--db", str(db),
            "--local-ips", "10.0.0.5",
            "--strict-sha",
        ])
        assert code == 0

        conn = sqlite3.connect(str(db))
        row = conn.execute(
            "SELECT label, host_id, os_family, persona, family, started_utc, ended_utc FROM sessions"
        ).fetchone()
        bursts = conn.execute("SELECT count(*) FROM bursts").fetchone()[0]
        conn.close()

        assert row == (0, "T1", "win10", "office", "benign", "2026-12-15T08:00:00Z", "2026-12-15T12:00:00Z"), row
        assert bursts > 0


def test_ingest_session_rejects_bad_label_and_hash() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        pcap = tmp_path / "capture.pcapng"
        _build_pcap(pcap)
        base = {
            "session_id": "T2-20261215-office",
            "label": 0,
            "host_id": "T2",
            "os_family": "win10",
            "persona": "office",
            "started_utc": "2026-12-15T08:00:00Z",
            "ended_utc": "2026-12-15T12:00:00Z",
            "pcap": str(pcap),
            "pcap_sha256": burst_extract.sha256_file(pcap),
            "collector": {"tool": "pktmon", "tool_version": "10.0"},
            "benign": {"hard_negatives": [], "interactive_user": True},
        }
        db = tmp_path / "bursts.db"

        bad_label = dict(base, label=2)
        path = tmp_path / "bad_label.json"
        path.write_text(json.dumps(bad_label), encoding="utf-8")
        assert ingest_session.main(["--manifest", str(path), "--db", str(db), "--local-ips", "10.0.0.5"]) == 2

        # A C2 label without the c2 block is a labelling hole, not a warning.
        bad_c2 = dict(base, label=1)
        path = tmp_path / "bad_c2.json"
        path.write_text(json.dumps(bad_c2), encoding="utf-8")
        assert ingest_session.main(["--manifest", str(path), "--db", str(db), "--local-ips", "10.0.0.5"]) == 2

        wrong_hash = dict(base, pcap_sha256="0" * 64)
        path = tmp_path / "wrong_hash.json"
        path.write_text(json.dumps(wrong_hash), encoding="utf-8")
        assert ingest_session.main([
            "--manifest", str(path), "--db", str(db), "--local-ips", "10.0.0.5", "--strict-sha",
        ]) == 4


def test_extractor_infers_single_endpoint_without_syn() -> None:
    """A capture where only the host speaks must still resolve the local address."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        pcap = tmp_path / "outbound_only.pcapng"
        from scapy.layers.inet import IP, TCP
        from scapy.packet import Raw
        from scapy.utils import wrpcap

        packets = []
        for index in range(12):
            pkt = IP(src="10.0.0.5", dst="10.10.10.10") / TCP(sport=52000, dport=443, flags="PA") / Raw(load=b"C" * 300)
            pkt.time = 1_800_000_000.0 + index * 60.0
            packets.append(pkt)
        wrpcap(str(pcap), packets)

        assert burst_extract.detect_local_ips(pcap) == {"10.0.0.5"}
        db = tmp_path / "bursts.db"
        assert burst_extract.main([
            "--pcap", str(pcap), "--session-id", "T3", "--label", "1",
            "--host-id", "T3", "--db", str(db),
        ]) == 0
        conn = sqlite3.connect(str(db))
        bursts = conn.execute("SELECT count(*) FROM bursts").fetchone()[0]
        conn.close()
        assert bursts == 12, bursts


def test_inspector_reads_sni_from_a_real_client_hello() -> None:
    """The idna codec rejects errors= and would silently zero every SNI."""
    import os

    def client_hello(host: str) -> bytes:
        sni = host.encode()
        server_name = b"\x00" + len(sni).to_bytes(2, "big") + sni
        name_list = len(server_name).to_bytes(2, "big") + server_name
        ext = b"\x00\x00" + len(name_list).to_bytes(2, "big") + name_list
        body = (
            b"\x03\x03" + os.urandom(32) + b"\x00"
            + b"\x00\x02\x13\x01" + b"\x01\x00"
            + len(ext).to_bytes(2, "big") + ext
        )
        handshake = b"\x01" + len(body).to_bytes(3, "big") + body
        return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake

    assert inspect_capture._sni(client_hello("example.org")) == "example.org"
    assert inspect_capture._sni(client_hello("update.microsoft.com")) == "update.microsoft.com"


def test_inspector_flags_non_epoch_timestamps() -> None:
    """Captures whose clock starts at zero are the defect that poisoned v1."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "zeroed.pcap"
        _build_pcap(path, base_time=100.0)

        report = inspect_capture.inspect(path)
        assert report["timestamp_is_epoch"] is False
        assert report["verdict"] == "defective"
        assert any("epoch" in defect for defect in report["defects"])


def test_sysmon_csv_with_powershell_bom_keeps_timestamps() -> None:
    """PowerShell writes a UTF-8 BOM; the first header must still be UtcTime."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sysmon.csv"
        header = "UtcTime,ProcessGuid,ProcessId,Image,SourceIp,SourcePort,DestinationIp,DestinationPort,Initiated\n"
        row = "2026-12-12 12:30:01.500,{abc},4242,C:\\WINDOWS\\explorer.exe,10.0.2.15,49152,20.190.1.1,443,tcp\n"
        path.write_bytes(b"\xef\xbb\xbf" + (header + row).encode("utf-8"))

        index = burst_extract.load_sysmon(path)
        records = index[("10.0.2.15", 49152, "20.190.1.1", 443)]
        assert len(records) == 1
        assert records[0].image.endswith("explorer.exe")
        # 2026-12-12T12:30:01Z, not the 0.0 a BOM-mangled header would produce.
        assert records[0].ts > 1_700_000_000.0


def test_ingest_resolves_windows_absolute_pcap_path() -> None:
    """A manifest written on the guest records D:\\..., which must still resolve."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        pcap = tmp_path / "capture.pcapng"
        _build_pcap(pcap)
        manifest = {
            "session_id": "T4-20261215-office",
            "label": 0,
            "host_id": "T4",
            "os_family": "win11",
            "persona": "office",
            "started_utc": "2026-12-15T08:00:00Z",
            "ended_utc": "2026-12-15T12:00:00Z",
            "pcap": r"D:\session\capture.pcapng",
            "pcap_sha256": burst_extract.sha256_file(pcap),
            "collector": {"tool": "pktmon", "tool_version": "10.0"},
            "benign": {"hard_negatives": [], "interactive_user": False},
        }
        manifest_path = tmp_path / "session.json"
        # PowerShell 5.1 writes UTF-8 with a BOM, so the real artefact has one.
        manifest_path.write_bytes(b"\xef\xbb\xbf" + json.dumps(manifest).encode("utf-8"))

        resolved = ingest_session.resolve_pcap(manifest, manifest_path)
        assert resolved == pcap
        assert ingest_session.main([
            "--manifest", str(manifest_path),
            "--db", str(tmp_path / "b.db"),
            "--local-ips", "10.0.0.5",
            "--strict-sha",
        ]) == 0


def test_manifest_schema_is_valid_json_and_covers_every_family() -> None:
    import json as jsonlib

    schema_path = PROJECT_ROOT / "dataset" / "schema" / "manifest.schema.json"
    schema = jsonlib.loads(schema_path.read_text(encoding="utf-8"))
    families = set(schema["properties"]["c2"]["properties"]["family"]["enum"])
    profile_families = set()
    for path in (PROJECT_ROOT / "dataset" / "c2" / "profiles").glob("*.json"):
        profile_families.add(jsonlib.loads(path.read_text(encoding="utf-8"))["family"])
    assert profile_families <= families, profile_families - families


TESTS = [value for name, value in sorted(globals().items()) if name.startswith("test_")]


def _run_all() -> int:
    failures = 0
    for test in TESTS:
        name = test.__name__
        try:
            test()
            print(f"[PASS] {name}")
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"[FAIL] {name}: {type(exc).__name__}: {exc}")
    print(f"\n{len(TESTS) - failures}/{len(TESTS)} tests passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(_run_all())
