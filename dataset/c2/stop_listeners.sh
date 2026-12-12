#!/usr/bin/env bash
#
# stop_listeners.sh - stop the lab C2 listeners started by start_listeners.sh.
#
set -uo pipefail

DATASET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PID_FILE="${DATASET_DIR}/work/c2_listeners.pids"

[[ -f "${PID_FILE}" ]] || { echo "no listener pid file"; exit 0; }

while read -r pid port; do
  [[ -z "${pid}" ]] && continue
  if kill -0 "${pid}" 2>/dev/null; then
    kill "${pid}" 2>/dev/null || true
    printf '[%s] stopped listener on port %s (pid %s)\n' "$(date +%H:%M:%S)" "${port}" "${pid}"
  fi
done < "${PID_FILE}"
rm -f "${PID_FILE}"
