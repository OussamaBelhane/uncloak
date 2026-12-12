#!/usr/bin/env bash
#
# run_pcap.sh - run the whole dataset pipeline on a single capture, without a
# guest manifest. Useful for validating a capture the moment it is extracted,
# and for measuring a pilot before a full collection campaign exists.
#
#   ./dataset/run_pcap.sh --pcap capture.pcapng --label 0 \
#                         --host-id B1 --session-id PILOT-W11-B1-01
#
# Writes bursts into work/pcap_bursts.db and the matrix into processed/.
# Gate failure is expected for a pilot and does not erase the reports.
#
set -euo pipefail

DATASET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="${DATASET_DIR}/work"
PROCESSED_DIR="${DATASET_DIR}/processed"

PCAP=""
LABEL=""
HOST_ID=""
SESSION_ID=""
LOCAL_IPS="auto"
SYSMON=""
OS_FAMILY="win11"
PERSONA="office"
FAMILY=""
FRAMEWORK=""
FRAMEWORK_VERSION=""
PROFILE_NAME=""
SLEEP_S=""
JITTER_PCT=""
TRANSPORT=""
NOTES=""
N_BURSTS=15
STRIDE=5
MAX_GAP=3600

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
die() { printf '[%s] ERROR: %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pcap)        PCAP="$2"; shift 2 ;;
    --label)       LABEL="$2"; shift 2 ;;
    --host-id)     HOST_ID="$2"; shift 2 ;;
    --session-id)  SESSION_ID="$2"; shift 2 ;;
    --local-ips)   LOCAL_IPS="$2"; shift 2 ;;
    --sysmon)      SYSMON="$2"; shift 2 ;;
    --os-family)   OS_FAMILY="$2"; shift 2 ;;
    --persona)     PERSONA="$2"; shift 2 ;;
    --family)      FAMILY="$2"; shift 2 ;;
    --framework)   FRAMEWORK="$2"; shift 2 ;;
    --framework-version) FRAMEWORK_VERSION="$2"; shift 2 ;;
    --profile-name) PROFILE_NAME="$2"; shift 2 ;;
    --sleep)       SLEEP_S="$2"; shift 2 ;;
    --jitter)      JITTER_PCT="$2"; shift 2 ;;
    --transport)   TRANSPORT="$2"; shift 2 ;;
    --notes)       NOTES="$2"; shift 2 ;;
    *)             die "unknown argument: $1" ;;
  esac
done

[[ -n "${PCAP}" && -n "${LABEL}" && -n "${HOST_ID}" && -n "${SESSION_ID}" ]] \
  || die "--pcap, --label, --host-id and --session-id are required"
[[ -f "${PCAP}" ]] || die "no such capture: ${PCAP}"

mkdir -p "${WORK_DIR}" "${PROCESSED_DIR}"
DB="${WORK_DIR}/pcap_bursts.db"
WINDOWS_CSV="${WORK_DIR}/pcap_windows.csv"
MATRIX="${PROCESSED_DIR}/pcap_matrix.csv"
REPORT="${PROCESSED_DIR}/pcap_report.json"

# Each run is a fresh measurement. A shared database silently mixes a previous
# capture's rows into this one, which is how a synthetic two-row test leaked into
# a real pilot report once already.
rm -f "${DB}" "${WINDOWS_CSV}" "${MATRIX}" "${REPORT}" \
      "${WORK_DIR}/pcap_windowing_report.json" "${WORK_DIR}/pcap_extract_summary.json"

log "extracting bursts from ${PCAP}"
extract_args=(
  --pcap "${PCAP}"
  --session-id "${SESSION_ID}"
  --label "${LABEL}"
  --host-id "${HOST_ID}"
  --os-family "${OS_FAMILY}"
  --persona "${PERSONA}"
  --db "${DB}"
  --local-ips "${LOCAL_IPS}"
  --summary "${WORK_DIR}/pcap_extract_summary.json"
)
[[ -n "${SYSMON}" ]] && extract_args+=(--sysmon "${SYSMON}")
[[ -n "${FAMILY}" ]] && extract_args+=(--family "${FAMILY}")
[[ -n "${FRAMEWORK}" ]] && extract_args+=(--framework "${FRAMEWORK}")
[[ -n "${FRAMEWORK_VERSION}" ]] && extract_args+=(--framework-version "${FRAMEWORK_VERSION}")
[[ -n "${PROFILE_NAME}" ]] && extract_args+=(--profile-name "${PROFILE_NAME}")
[[ -n "${SLEEP_S}" ]] && extract_args+=(--configured-sleep "${SLEEP_S}")
[[ -n "${JITTER_PCT}" ]] && extract_args+=(--configured-jitter "${JITTER_PCT}")
[[ -n "${TRANSPORT}" ]] && extract_args+=(--transport "${TRANSPORT}")
[[ -n "${NOTES}" ]] && extract_args+=(--notes "${NOTES}")
python3 "${DATASET_DIR}/extract/burst_extract.py" "${extract_args[@]}"

log "deriving windows (n_bursts=${N_BURSTS}, stride=${STRIDE})"
python3 "${DATASET_DIR}/extract/windowing.py" \
  --db "${DB}" --out "${WINDOWS_CSV}" \
  --n-bursts "${N_BURSTS}" --stride "${STRIDE}" --max-gap "${MAX_GAP}" \
  --report "${WORK_DIR}/pcap_windowing_report.json"

log "assembling matrix"
python3 "${DATASET_DIR}/extract/derive_dataset.py" \
  --windows "${WINDOWS_CSV}" \
  --windowing-report "${WORK_DIR}/pcap_windowing_report.json" \
  --out "${MATRIX}" \
  --report "${REPORT}" \
  --max-iat "${MAX_GAP}"

log "acceptance gates (a pilot is expected to fail these on purpose)"
if python3 "${DATASET_DIR}/gates.py" --report "${REPORT}"; then
  log "gates passed"
else
  log "gates failed, reports kept at ${REPORT}"
fi

log "done"
log "  burst store : ${DB}"
log "  windows     : ${WINDOWS_CSV}"
log "  matrix      : ${MATRIX}"
log "  report      : ${REPORT}"
