# Uncloak Deployment and Live Validation Runbook

This runbook records the two-machine deployment used for the final Uncloak validation and the exact evidence collected from it.

## 1. Lab topology

| Role | Machine | Network | Notes |
|---|---|---|---|
| Central SOC Manager | Fedora host | `192.168.122.1` (libvirt `virbr0`), UI on `127.0.0.1:8830` | Live-only mode by default, `--demo` loads the isolated 32-host simulation fleet |
| Endpoint Agent | `Uncloak-Win10-Agent` libvirt domain | `192.168.122.139/24` on libvirt default NAT | Clean Windows 10 Pro 22H2 installation, Python 3.12.10, Npcap 1.90 in WinPcap API-compatible mode |
| Controlled C2 listener | Fedora host | `192.168.122.1:8443` | `dataset/c2/c2_server.py` bound only to the lab gateway address |
| Controlled beacon client | Windows 10 guest | Outbound to `192.168.122.1:8443` | `beacon.py` rigid profile and a persistent HTTP/1.1 validation client |

The endpoint agent opens no listening ports. It enrolls outbound to the Manager, persists its per-agent bearer token in `C:\ProgramData\Uncloak\agent.json`, pushes telemetry and findings, and receives mitigation commands piggybacked on the next telemetry response.

## 2. Host firewall and Manager startup

The libvirt zone had a default reject rule for guest-to-host traffic. Allow only the two lab service ports from the libvirt subnet:

```bash
sudo firewall-cmd --permanent --zone=libvirt --add-rich-rule='rule priority="-10" family="ipv4" source address="192.168.122.0/24" port port="8830" protocol="tcp" accept'
sudo firewall-cmd --permanent --zone=libvirt --add-rich-rule='rule priority="-10" family="ipv4" source address="192.168.122.0/24" port port="8443" protocol="tcp" accept'
sudo firewall-cmd --reload
```

Start the live Central Manager from the repository root:

```bash
PYTHONPATH=src BROWSER=/bin/true uncloak manager \
  --host 0.0.0.0 --port 8830 --enroll-token "$UNCLOAK_ENROLL_TOKEN"
```

Health check:

```bash
curl -s http://127.0.0.1:8830/api/v1/health
# {"status":"ONLINE","version":"0.2.0","mode":"live"}
```

The Manager UI stays loopback-only. Remote requests from the guest are accepted only on `/api/v1/enroll` and `/api/v1/telemetry`, and telemetry requires the issued per-agent bearer token.

Start the controlled C2 listener:

```bash
python3 dataset/c2/c2_server.py \
  --bind 192.168.122.1 --port 8443 --log /tmp/opencode/c2_arrivals_live.ndjson
```

## 3. Clean Windows 10 endpoint setup

The replacement VM was built from the official Microsoft Windows 10 22H2 x64 ISO, verified against SHA-256 `a6f470ca6d331eb353b815c043e327a347f594f37ff525f17764738fe812852e`.

Installed components on the guest:

- Python 3.12.10 for all users with pip on PATH.
- Npcap 1.90 with **Install Npcap in WinPcap API-compatible Mode** enabled. Scapy reports the live interface as `\Device\NPF_{...}` on the Ethernet adapter.
- Uncloak installed editable from the repository and the bundled XGBoost JSON model verified at `C:\uncloak-src\src\uncloak\detection\c2_model_v2.json`.

Install and start the SYSTEM endpoint task from an elevated guest shell:

```powershell
python -m uncloak --install `
  --soc-url http://192.168.122.1:8830 `
  --enroll-token <TOKEN> `
  --agent-config C:\ProgramData\Uncloak\agent.json
schtasks /run /tn UncloakEndpointAgent
```

`install_windows_service` writes the full launch command to `C:\ProgramData\Uncloak\start_agent.cmd` because Task Scheduler limits `/tr` to 261 characters. For the final standalone run the task was registered by `C:\uncloak-src\dist\uncloak.exe --install ...`, so the launcher runs the single-file binary with `service --soc-url ... --agent-config ... --siem-out ... --db ... --enroll-token ...`. In a source checkout the same installer uses `pythonw.exe -m uncloak.agent.service`. After first check-in the agent persists its issued 64-character bearer token in `agent.json` and enrolls only once.

## 4. Live validation scenario and measured evidence

The final live validation used the standalone `uncloak.exe` binary as the SYSTEM endpoint task. A persistent HTTP/1.1 client sent 512-byte POST check-ins every 2 seconds to the controlled listener. The client completed 8 requests over 16.43 seconds, then received `WinError 10054` (connection reset by the remote host) immediately after Uncloak autonomous containment.

Observed results:

- The Windows guest enrolled as `host-uncloak-win10` and appeared in the live Manager fleet as `UNCLOAK-WIN10` (`192.168.122.139`, Windows 10, agent `0.2.0`), status `ONLINE`.
- The agent attributed the flow to `python.exe` PID `5960` with Authenticode-signed binary state, not an unknown PID.
- The bundled XGBoost model scored the flow `0.9858` (`CRITICAL`) at `iat_median = 2.0 s` and `iat_mad_ratio = 0.000`.
- The agent wrote both OCSF v1.1.0 records to `C:\ProgramData\Uncloak\logs\uncloak_alerts.ndjson`: EID `9001` detection and EID `9002` containment, both with `threat_score = 0.9858`.
- Windows Application Event Log entries were written by source `UncloakSensor` containing `[Uncloak EID 9001]` and `[Uncloak EID 9002]`. `eventcreate.exe` only accepts IDs 1 to 1000, so the native Application IDs are `901` and `902` and the logical Uncloak EID is preserved in the message and OCSF metadata.
- The agent created the outbound firewall rule `Uncloak_Auto_192.168.122.1` for `python.exe` and recorded `AUTONOMOUS_SEVER_WFP` success in `C:\ProgramData\Uncloak\uncloak.db`.
- The Manager displayed the live host as `CRITICAL` with measured agent footprint `0.0%` CPU and `70.8 MB` RSS (reported by the agent process itself), the flow as `SEVERED` (`SEVERED (Kernel TCB Dropped)`), both alert rows (`9001` detection and `9002` containment), and one correlated live campaign for `192.168.122.1:8443` in `CONTAINED` status.
- The C2 listener recorded 8 arrival records for `192.168.122.139`, confirming the traffic was real network traffic generated across the VM boundary.
- The standalone executable is `31,221,918` bytes with SHA-256 `7c22f881513e5ab0563993448bc4d8bea73b3da018cd355767293326e8b1574e`, copied to `release/uncloak.exe`. Smoke tests passed: `uncloak.exe --version` and offline PCAP replay producing 5 OCSF lines with exit code 0.

Captured screenshots from the running live Manager:

- [`docs/screenshots/live-fleet.png`](screenshots/live-fleet.png): Live Fleet view with `UNCLOAK-WIN10`, CRITICAL threat level, 98.6% score, measured agent footprint 0% CPU and 70.8 MB RSS, 1 monitored host and 0 disconnected.
- [`docs/screenshots/live-triage.png`](screenshots/live-triage.png): Endpoint Triage view showing `python.exe (PID 5960) -> 192.168.122.1:8443`, 98.6% verdict, 2.0 s cadence, SEVERED state and Windows 10 host metadata.
- [`docs/screenshots/live-alerts.png`](screenshots/live-alerts.png): Alerts and Event Log view showing both live indexed events (`Showing 2 of 2 Indexed Events`, 1 EID 9001 detection and 1 EID 9002 containment).
- [`docs/screenshots/live-campaigns.png`](screenshots/live-campaigns.png): Campaign view showing the live correlated campaign for destination `192.168.122.1:8443`.

## 5. Combined-corpus model validation

Training and model selection use the combined dataset `data/samples/uncloak_combined_dataset_v1.csv` with 3,254 windows from 58 groups. The full comparison and thresholds are in [`dataset/COMBINED_MODEL_RESULTS.md`](../dataset/COMBINED_MODEL_RESULTS.md) and [`RESUME_DATASET_ET_VALIDATION.md`](../RESUME_DATASET_ET_VALIDATION.md).

Summary:

- Best single model: XGBoost, combined ROC-AUC `0.8492`, PR-AUC `0.9306`, hard-pilot ROC-AUC `0.9015`, hard-pilot PR-AUC `0.8590`, hard-pilot recall at matched 5% false-positive rate `0.7623`.
- Runtime artefact: safe JSON `src/uncloak/detection/c2_model_v2.json` (400 trees, 196 KB, pure Python/NumPy evaluation, no pickle or joblib).
- Default policy thresholds: alert `0.970`, block `0.980`, model verdict thresholds HIGH `0.970872` and CRITICAL `0.983066`.

Reproduce training and export from the repository root:

```bash
python dataset/train/train_v1.py \
  --dataset data/samples/uncloak_combined_dataset_v1.csv \
  --folds 5 --gates-profile none \
  --models logistic_regression random_forest hist_gradient_boosting xgboost \
  --metrics dataset/models/metrics_combined_v1.json \
  --oof dataset/work/oof_combined_v1.csv
python dataset/train/export_xgboost_runtime.py \
  --dataset data/samples/uncloak_combined_dataset_v1.csv \
  --metrics dataset/models/metrics_combined_v1.json \
  --oof dataset/work/oof_combined_v1.csv \
  --out src/uncloak/detection/c2_model_v2.json
```

## 6. Automated verification

From the repository root:

```bash
python tests/run_tests.py
# 75 PASSED, 0 FAILED

python dataset/tests/test_dataset_pipeline.py
# 25/25 tests passed
```

The test suite covers Win32 attribution fixtures, burst and robust statistics, JA4 parsing, SQLite WAL persistence, mitigation validation, OCSF export, live Agent to Manager HTTP enrollment and commands, live Manager state, the bundled 400-tree XGBoost runtime contract, grouped split balance and dataset pipeline gates.

The CI workflow template `docs/ci.yml.template` (installed as `.github/workflows/ci.yml` when the repository token has workflow scope) runs the unit suite, dataset suite and model/CLI smoke checks on Ubuntu and Windows with Python 3.11 and 3.12, and builds `dist/uncloak.exe` with `packaging/uncloak.spec` on main pushes.

## 7. Known limits

- The legacy 2,636-row corpus carries documented capture defects and the Windows 11 hard pilot covers one host with five sessions, so combined metrics are grouped within-corpus estimates, not proof of general production generalization.
- The full multi-host, multi-day, four-framework acceptance corpus has not been captured.
- The free Npcap installer is interactive. Run it in the interactive desktop session and keep **WinPcap API-compatible Mode** checked.
- Final RAM and CPU optimization and measurement on the standalone Windows binary remains assigned to Salah-Eddine and is not claimed as completed in this runbook.
