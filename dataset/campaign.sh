#!/usr/bin/env bash
#
# campaign.sh - accumulate laptop sessions into one burst store, then derive and gate.
#
# The burst store is the unit of accumulation, not the feature matrix. Sessions
# are extracted once and appended, so recalibrating windowing never requires
# recapturing traffic, and a capture can be deleted the moment its bursts are
# committed.
#
# Session list format, pipe separated, one line per session. Lines starting with
# a hash and blank lines are ignored:
#
#   session_id|label|host_id|os_family|persona|family|framework|sleep|jitter|transport|pcap|sysmon|out_dir
#
# family, framework, sleep, jitter and transport may be empty for benign rows.
# A tab cannot be the delimiter: bash treats it as whitespace and collapses
# runs of empty fields, which silently shifts every column to the left.
#
# Usage:
#   dataset/campaign.sh --sessions dataset/work/campaign_sessions.tsv --add
#   dataset/campaign.sh --finalize --profile pilot
#
set -euo pipefail

DATASET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="${DATASET_DIR}/work"
PROCESSED_DIR="${DATASET_DIR}/processed"
DB="${WORK_DIR}/campaign.db"
SESSIONS="${WORK_DIR}/campaign_sessions.tsv"
PROFILE="pilot"
MODE=""
LOCAL_IPS="10.0.2.15"
N_BURSTS=15
STRIDE=5
MAX_GAP=3600

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
die() { printf '[%s] ERROR: %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --sessions) SESSIONS="$2"; shift 2 ;;
    --db)       DB="$2"; shift 2 ;;
    --add)      MODE="add"; shift ;;
    --finalize) MODE="finalize"; shift ;;
    --profile)  PROFILE="$2"; shift 2 ;;
    --local-ips) LOCAL_IPS="$2"; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ -n "${MODE}" ]] || die "pass --add or --finalize"
[[ -f "${SESSIONS}" ]] || die "no session list: ${SESSIONS}"
mkdir -p "${WORK_DIR}" "${PROCESSED_DIR}"

if [[ "${MODE}" == "add" ]]; then
  log "appending sessions from ${SESSIONS} into ${DB}"
  added=0
  skipped=0
  while IFS='|' read -r session_id label host_id os_family persona family framework sleep jitter transport pcap sysmon out_dir; do
    [[ -z "${session_id}" || "${session_id}" == \#* ]] && continue
    [[ -f "${pcap}" ]] || { log "SKIP ${session_id}: missing pcap ${pcap}"; skipped=$((skipped + 1)); continue; }

    # A session already in the store is replaced rather than duplicated, so a
    # re-run after a fix cannot double-count the same traffic.
    if python3 - "${DB}" "${session_id}" <<'PY'
import sqlite3, sys
db, sid = sys.argv[1], sys.argv[2]
try:
    con = sqlite3.connect(db)
    try:
        n = con.execute("select count(*) from sessions where session_id = ?", (sid,)).fetchone()[0]
    finally:
        con.close()
except sqlite3.OperationalError:
    # Fresh store: the schema is created by the extractor on first run.
    n = 0
sys.exit(0 if n else 1)
PY
    then
      log "REPLACE ${session_id}: deleting previous rows"
      python3 - "${DB}" "${session_id}" <<'PY'
import sqlite3, sys
db, sid = sys.argv[1], sys.argv[2]
con = sqlite3.connect(db)
con.execute("pragma foreign_keys = on")
try:
    con.execute("delete from sessions where session_id = ?", (sid,))
    con.commit()
except sqlite3.OperationalError:
    pass
finally:
    con.close()
PY
    fi

    args=(
      --pcap "${pcap}"
      --session-id "${session_id}"
      --label "${label}"
      --host-id "${host_id}"
      --os-family "${os_family}"
      --persona "${persona}"
      --db "${DB}"
      --local-ips "${LOCAL_IPS}"
    )
    [[ -n "${sysmon}" ]] && args+=(--sysmon "${sysmon}")
    [[ -n "${family}" ]] && args+=(--family "${family}")
    [[ -n "${framework}" ]] && args+=(--framework "${framework}")
    [[ -n "${sleep}" ]] && args+=(--configured-sleep "${sleep}")
    [[ -n "${jitter}" ]] && args+=(--configured-jitter "${jitter}")
    [[ -n "${transport}" ]] && args+=(--transport "${transport}")

    log "extracting ${session_id} (${label}) ${pcap}"
    python3 "${DATASET_DIR}/extract/burst_extract.py" "${args[@]}" > "${WORK_DIR}/extract_${session_id}.log" 2>&1 \
      || { log "FAILED ${session_id}, see ${WORK_DIR}/extract_${session_id}.log"; tail -5 "${WORK_DIR}/extract_${session_id}.log"; exit 1; }
    added=$((added + 1))
    log "  ok ${session_id}"
  done < "${SESSIONS}"
  log "added ${added}, skipped ${skipped}"
  exit 0
fi

log "deriving windows from ${DB}"
python3 "${DATASET_DIR}/extract/windowing.py" \
  --db "${DB}" --out "${WORK_DIR}/dataset_windows.csv" \
  --n-bursts "${N_BURSTS}" --stride "${STRIDE}" --max-gap "${MAX_GAP}" \
  --report "${WORK_DIR}/dataset_windowing_report.json"

log "assembling matrix"
python3 "${DATASET_DIR}/extract/derive_dataset.py" \
  --windows "${WORK_DIR}/dataset_windows.csv" \
  --windowing-report "${WORK_DIR}/dataset_windowing_report.json" \
  --out "${PROCESSED_DIR}/dataset_matrix.csv" \
  --report "${PROCESSED_DIR}/dataset_report.json" \
  --max-iat "${MAX_GAP}"

log "gates (profile=${PROFILE})"
python3 "${DATASET_DIR}/gates.py" --report "${PROCESSED_DIR}/dataset_report.json" --profile "${PROFILE}" || true

log "done"
log "  burst store : ${DB}"
log "  matrix      : ${PROCESSED_DIR}/dataset_matrix.csv"
log "  report      : ${PROCESSED_DIR}/dataset_report.json"
