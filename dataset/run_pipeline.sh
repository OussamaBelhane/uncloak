#!/usr/bin/env bash
#
# End to end dataset pipeline for the collection host.
#
# Takes the manifests produced on the Windows guests and drives
#   ingest -> window -> derive -> gates -> train
# refusing to train when the acceptance gates fail.
#
# Usage:
#   ./dataset/run_pipeline.sh --manifest captures/benign/B1/session.json \
#                             --manifest captures/c2/C1/session.json
#   ./dataset/run_pipeline.sh --manifests-dir captures --dry-run
#
set -euo pipefail

DATASET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${DATASET_DIR}/.." && pwd)"
WORK_DIR="${DATASET_DIR}/work"
PROCESSED_DIR="${DATASET_DIR}/processed"
MODEL_DIR="${DATASET_DIR}/models"
DB="${WORK_DIR}/bursts.db"
WINDOWS_CSV="${WORK_DIR}/windows.csv"
DATASET_REPORT="${PROCESSED_DIR}/dataset_report.json"
MATRIX="${PROCESSED_DIR}/uncloak_master_v2.csv"

N_BURSTS=15
STRIDE=5
MAX_GAP=3600
MIN_FREE_GB=15

MANIFESTS=()
DRY_RUN=0

log()  { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
fail() { printf '[%s] ERROR: %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }

usage() {
  sed -n '3,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit 0
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --manifest)       MANIFESTS+=("$2"); shift 2 ;;
    --manifests-dir)
      [[ -d "$2" ]] || fail "no such directory: $2"
      while IFS= read -r -d '' found; do MANIFESTS+=("$found"); done \
        < <(find "$2" -name session.json -print0 | sort -z)
      shift 2 ;;
    --db)             DB="$2"; shift 2 ;;
    --n-bursts)       N_BURSTS="$2"; shift 2 ;;
    --stride)         STRIDE="$2"; shift 2 ;;
    --max-gap)        MAX_GAP="$2"; shift 2 ;;
    --dry-run)        DRY_RUN=1; shift ;;
    -h|--help)        usage ;;
    *)                fail "unknown argument: $1" ;;
  esac
done

[[ ${#MANIFESTS[@]} -gt 0 ]] || fail "pass at least one --manifest or --manifests-dir"

# ---------------------------------------------------------------------------
# Preconditions
# ---------------------------------------------------------------------------
log "checking disk headroom"
FREE_GB=$(df --output=avail -BG "${ROOT_DIR}" | tail -1 | tr -dc '0-9')
if [[ -z "${FREE_GB}" ]]; then
  fail "could not read free space for ${ROOT_DIR}"
fi
if (( FREE_GB < MIN_FREE_GB )); then
  fail "only ${FREE_GB} GB free on ${ROOT_DIR}, ${MIN_FREE_GB} GB required. Clean up before writing data."
fi
log "free space: ${FREE_GB} GB"

PYTHON_BIN="${PYTHON_BIN:-python3}"
command -v "${PYTHON_BIN}" >/dev/null || fail "python3 not found"
"${PYTHON_BIN}" - <<'PY' || fail "missing Python dependencies (need scapy and numpy)"
import sys
if sys.version_info < (3, 10):
    raise SystemExit("Python 3.10 or newer is required")
import numpy  # noqa: F401
import scapy  # noqa: F401
PY
log "python and dependencies ok"

mkdir -p "${WORK_DIR}" "${PROCESSED_DIR}" "${MODEL_DIR}"

# ---------------------------------------------------------------------------
# 1. Ingest every manifest into the burst store
# ---------------------------------------------------------------------------
for manifest in "${MANIFESTS[@]}"; do
  [[ -f "${manifest}" ]] || fail "manifest not found: ${manifest}"
  log "ingesting ${manifest}"
  "${PYTHON_BIN}" "${DATASET_DIR}/collect/ingest_session.py" \
    --manifest "${manifest}" \
    --db "${DB}" \
    --strict-sha \
    --summary "${WORK_DIR}/ingest_$(basename "$(dirname "${manifest}")").json"
done

# ---------------------------------------------------------------------------
# 2. Derive windows from bursts
# ---------------------------------------------------------------------------
log "deriving windows (n_bursts=${N_BURSTS}, stride=${STRIDE}, max_gap=${MAX_GAP}s)"
"${PYTHON_BIN}" "${DATASET_DIR}/extract/windowing.py" \
  --db "${DB}" \
  --out "${WINDOWS_CSV}" \
  --n-bursts "${N_BURSTS}" \
  --stride "${STRIDE}" \
  --max-gap "${MAX_GAP}" \
  --report "${WORK_DIR}/windowing_report.json"

# ---------------------------------------------------------------------------
# 3. Assemble and validate the training matrix
# ---------------------------------------------------------------------------
log "assembling the training matrix"
"${PYTHON_BIN}" "${DATASET_DIR}/extract/derive_dataset.py" \
  --windows "${WINDOWS_CSV}" \
  --windowing-report "${WORK_DIR}/windowing_report.json" \
  --out "${MATRIX}" \
  --report "${DATASET_REPORT}" \
  --max-iat "${MAX_GAP}"

# ---------------------------------------------------------------------------
# 4. Acceptance gates
# ---------------------------------------------------------------------------
log "evaluating acceptance gates"
if ! "${PYTHON_BIN}" "${DATASET_DIR}/gates.py" --report "${DATASET_REPORT}"; then
  fail "acceptance gates failed. Training is blocked on purpose: a model trained on an under-specified corpus produces numbers that cannot be defended."
fi

# ---------------------------------------------------------------------------
# 5. Train
# ---------------------------------------------------------------------------
log "verifying split integrity"
"${PYTHON_BIN}" "${DATASET_DIR}/train/train_v1.py" \
  --dataset "${MATRIX}" \
  --report "${DATASET_REPORT}" \
  --dry-run

if (( DRY_RUN == 1 )); then
  log "dry run complete, training skipped"
  exit 0
fi

if ! "${PYTHON_BIN}" -c 'import sklearn' >/dev/null 2>&1; then
  fail "scikit-learn is required: pip install scikit-learn scipy"
fi

log "training"
"${PYTHON_BIN}" "${DATASET_DIR}/train/train_v1.py" \
  --dataset "${MATRIX}" \
  --report "${DATASET_REPORT}" \
  --out-json "${MODEL_DIR}/c2_model_v2.json" \
  --out-onnx "${MODEL_DIR}/c2_model_v2.onnx" \
  --metrics "${MODEL_DIR}/metrics_v2.json"

log "done"
log "  matrix   : ${MATRIX}"
log "  report   : ${DATASET_REPORT}"
log "  model    : ${MODEL_DIR}/c2_model_v2.json"
log "  metrics  : ${MODEL_DIR}/metrics_v2.json"
