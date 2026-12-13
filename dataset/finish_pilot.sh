#!/usr/bin/env bash
#
# finish_pilot.sh - derive the campaign, gate it, train, and compare detectors.
#
# One command so the final stage cannot drift from the documented procedure:
#
#   1. derive windows and the feature matrix from the accumulated burst store
#   2. evaluate the pilot acceptance gates
#   3. train with grouped folds and write out-of-fold predictions
#   4. compare the shipped v1 model, a v1 retrained on the legacy corpus, and the
#      new model on identical rows at identical false-positive rates
#
set -euo pipefail

DATASET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${DATASET_DIR}/.." && pwd)"
WORK="${DATASET_DIR}/work"
PROCESSED="${DATASET_DIR}/processed"
MODELS="${DATASET_DIR}/models"

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

mkdir -p "${WORK}" "${PROCESSED}" "${MODELS}"

log "1/6 deriving dataset"
"${DATASET_DIR}/campaign.sh" --finalize --profile pilot

log "2/6 training (pilot gates, failure recorded in the artefact)"
python3 "${DATASET_DIR}/train/train_v1.py" \
  --dataset "${PROCESSED}/dataset_matrix.csv" \
  --report "${PROCESSED}/dataset_report.json" \
  --gates-profile pilot \
  --allow-failed-gates \
  --out-json "${MODELS}/c2_model_v2_pilot.json" \
  --metrics "${MODELS}/metrics_v2_pilot.json" \
  --oof "${WORK}/oof_predictions.csv" \
  --folds 5 | tail -40

log "3/6 comparing detectors on identical rows"
python3 "${DATASET_DIR}/evaluate/compare_models.py" \
  --matrix "${PROCESSED}/dataset_matrix.csv" \
  --oof "${WORK}/oof_predictions.csv" \
  --legacy "${REPO_ROOT}/data/samples/uncloak_master_dataset_v1.csv" \
  --model "${REPO_ROOT}/data/samples/c2_model_v1.json" \
  --out "${PROCESSED}/model_comparison.json"

log "4/6 sweeping model families at a matched false-positive rate"
python3 "${DATASET_DIR}/evaluate/model_sweep.py" \
  --oof "${WORK}/oof_predictions.csv" \
  --fpr 0.05 \
  --out "${PROCESSED}/model_sweep.json" | tail -10

log "5/6 rendering the report"
python3 "${DATASET_DIR}/evaluate/pilot_summary.py" \
  --report "${PROCESSED}/dataset_report.json" \
  --metrics "${MODELS}/metrics_v2_pilot.json" \
  --comparison "${PROCESSED}/model_comparison.json" \
  --sweep "${PROCESSED}/model_sweep.json" \
  --profile pilot \
  --out "${DATASET_DIR}/PILOT_RESULTS.md" | tail -20

log "6/6 artefacts"
ls -lh "${MODELS}" "${PROCESSED}/dataset_matrix.csv" "${PROCESSED}/model_comparison.json"
