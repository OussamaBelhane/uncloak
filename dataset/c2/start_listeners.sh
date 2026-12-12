#!/usr/bin/env bash
#
# start_listeners.sh - one lab C2 listener per destination port.
#
# The guest reaches the host through QEMU user-mode NAT, where 10.0.2.2 is the
# host. Listeners bind loopback, which is what slirp connects to, so nothing is
# exposed on a real interface.
#
# The port list matters for the rotation family: each port becomes a distinct
# (remote ip, remote port) flow in the capture, which is how destination
# rotation is represented on a NAT that only offers one host address.
#
# Usage:
#   dataset/c2/start_listeners.sh 8443 8444
#   dataset/c2/stop_listeners.sh
#
set -euo pipefail

DATASET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="${DATASET_DIR}/work"
PID_FILE="${WORK_DIR}/c2_listeners.pids"
LOG_DIR="${WORK_DIR}/listener_logs"

mkdir -p "${WORK_DIR}" "${LOG_DIR}"
: > "${PID_FILE}"

for port in "$@"; do
  python3 "${DATASET_DIR}/c2/c2_server.py" \
    --bind 127.0.0.1 --port "${port}" --tls \
    --log "${WORK_DIR}/c2_arrivals_${port}.ndjson" \
    > "${LOG_DIR}/listener_${port}.log" 2>&1 &
  pid=$!
  echo "${pid} ${port}" >> "${PID_FILE}"
  printf '[%s] listener on 127.0.0.1:%s pid=%s\n' "$(date +%H:%M:%S)" "${port}" "${pid}"
done

sleep 2
ok=0
while read -r pid port; do
  [[ -z "${pid}" ]] && continue
  if kill -0 "${pid}" 2>/dev/null; then
    ok=$((ok + 1))
  else
    printf '[%s] listener %s died, see %s/listener_%s.log\n' "$(date +%H:%M:%S)" "${port}" "${LOG_DIR}" "${port}" >&2
    tail -5 "${LOG_DIR}/listener_${port}.log" >&2 || true
  fi
done < "${PID_FILE}"
printf '[%s] %s listener(s) live\n' "$(date +%H:%M:%S)" "${ok}"
