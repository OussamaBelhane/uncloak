# Changelog

All notable changes to **Uncloak** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Combined training corpus (`data/samples/uncloak_combined_dataset_v1.csv`, 3,254 rows, 58 groups) merging the legacy 2,636-row corpus with the 618-row Windows 11 hard pilot.
- Safe JSON XGBoost runtime model `src/uncloak/detection/c2_model_v2.json` with pure Python/NumPy tree evaluation, model-specific thresholds, host-context masking and no pickle/joblib dependency.
- Combined model evaluation artifacts and decision record (`dataset/COMBINED_MODEL_RESULTS.md`, `dataset/models/metrics_combined_v1.json`, `dataset/train/export_xgboost_runtime.py`).
- Live Agent to Manager HTTP transport wiring: `/api/v1/enroll`, `/api/v1/telemetry`, bearer token verification, finding ingestion, live alerts/campaigns, remote `SEVER_SOCKET` command dispatch and live-only Manager mode with `--demo` isolation.
- Persistent agent configuration and CLI flags (`--enroll-token`, `--agent-config`, `--host`, `--soc-url`, `--interval`), plus Task Scheduler service installation with Manager URL, config path and frozen executable support.
- Multi-OS GitHub Actions workflow template (`docs/ci.yml.template`) with unit tests, dataset tests, CLI/model smoke checks and Windows executable packaging. The ready-to-run workflow is also present at `.github/workflows/ci.yml` locally.
- PyInstaller one-file Windows build specification (`packaging/uncloak.spec`) and build script (`packaging/build_windows.ps1`).
- Combined dataset/model results summary and deployment/demo runbook, including captured live validation screenshots.

### Fixed
- Stratified grouped K-fold now evaluates the error delta when assigning groups, filling every fold and avoiding empty test folds on imbalanced combined datasets.
- `C2Predictor` loads the bundled model by default, masks excluded host-context features consistently and uses model-specific alert/critical thresholds for verdict levels.
- Agent evaluates each live flow once per new burst and alerts only once per flow session, preventing duplicate containment and duplicate Manager findings.
- Live findings and managed hosts now appear in the Manager fleet, campaign, flow and alert views instead of being dropped after local SQLite/SIEM export.

### Planned (In Progress)
- Final RAM/CPU performance optimization and measurement on the standalone Windows binary (assigned separately).

## [0.2.0] - 2026-11-15

### Added
- Foundational project architecture adopting the `src/` layout (`uncloak.core`, `uncloak.agent`, `uncloak.manager`, `uncloak.detection`, `uncloak.ui`).
- Core immutable data models (`PacketEvent`, `FlowSession`, `AttributionRecord`, `HostEndpoint`, `CampaignCluster`).
- Enterprise Fleet Manager state machine (`FleetManager`) with simulated fleet demo mode, campaign correlation, and 45-second dead-man switch.
- Rich-based terminal CUI cockpit featuring full-width table and collapsible telemetry drawer.
- WebView2 / loopback desktop cockpit with SVG attack topology and STIX/YARA export modals.
- Embedded SQLite telemetry ledger with Write-Ahead Logging (WAL) mode.
- Silent Windows Task Scheduler installer (`uncloak-agent --install`) and `psutil` process/socket heartbeat collector.
- `C2Predictor` inference wrapper with baseline heuristic fallback.
- Win32 `iphlpapi.dll` ctypes bindings (`GetExtendedTcpTable` for socket-to-PID attribution, `SetTcpEntry` for TCP RST eviction) and per-app Windows Firewall containment.
- Live Npcap/Scapy BPF packet ingestion and 200ms burst aggregation pipeline.
- Modern labeled C2 lab dataset and serialized ML model (ONNX/JSON tree export).
