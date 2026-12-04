#!/usr/bin/env bash
# Automated Zero-Overlay deployment for CMAA Dynamic Sandbox (Core Engine + Cloud Adapter).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"
REMOTE_ENGINE_DIR="${REMOTE_ENGINE_DIR:-/home/ubuntu/android-detection-system}"
REMOTE_ADAPTER_DIR="${REMOTE_ADAPTER_DIR:-/home/ubuntu/cmaa-dynamic-adapter}"
REMOTE_BACKUP_DIR="${REMOTE_BACKUP_DIR:-/home/ubuntu/cmaa-dynamic-backups}"
DYNAMIC_ENV_FILE="${DYNAMIC_ENV_FILE:-/etc/cmaa-dynamic.env}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:5002/health}"
CHECK_ONLY=0

if [[ "${1:-}" == "--check-only" ]]; then
  CHECK_ONLY=1
fi

echo "[1/5] Running Python syntax checks..."
"$PYTHON_BIN" -m py_compile "$SCRIPT_DIR/wrapper.py" "$SCRIPT_DIR/service_process.py" "$SCRIPT_DIR/test_cloud_adapter.py"

echo "[2/5] Running Cloud Adapter behavior tests..."
"$PYTHON_BIN" -m unittest "$SCRIPT_DIR/test_cloud_adapter.py" -v

if [[ -n "${LOCAL_ENGINE_DIR:-}" && -f "$LOCAL_ENGINE_DIR/tests/test_seam_contract.py" ]]; then
  echo "[2.5/5] Running Core Engine seam contract tests..."
  "$PYTHON_BIN" -m unittest "$LOCAL_ENGINE_DIR/tests/test_seam_contract.py" -v
fi

if [[ "$CHECK_ONLY" == "1" ]]; then
  echo "Pre-flight checks passed (--check-only); skipping EC2 deployment."
  exit 0
fi

: "${EC2_SSH_TARGET:?Set EC2_SSH_TARGET (e.g. ubuntu@172.31.22.42) to deploy}"
SSH_OPTS="${SSH_OPTS:--o BatchMode=yes -o StrictHostKeyChecking=accept-new}"
TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_PATH="$REMOTE_BACKUP_DIR/adapter-$TIMESTAMP"

echo "[3/5] Backing up remote Cloud Adapter and recording Engine SHA..."
# shellcheck disable=SC2086
PREV_ENGINE_SHA="$(ssh $SSH_OPTS "$EC2_SSH_TARGET" bash -s -- "$REMOTE_ADAPTER_DIR" "$REMOTE_ENGINE_DIR" "$BACKUP_PATH" "$REMOTE_BACKUP_DIR" <<'REMOTE'
set -euo pipefail
ADAPTER_DIR="$1"
ENGINE_DIR="$2"
BACKUP_PATH="$3"
BACKUP_ROOT="$4"
mkdir -p "$BACKUP_ROOT"
if [[ -d "$ADAPTER_DIR" ]]; then
  cp -a "$ADAPTER_DIR" "$BACKUP_PATH"
fi
ls -1dt "$BACKUP_ROOT"/adapter-* 2>/dev/null | tail -n +4 | xargs -r rm -rf
git -C "$ENGINE_DIR" rev-parse HEAD
REMOTE
)"

rollback() {
  echo "[ROLLBACK] Deployment failed; restoring previous adapter and engine state..." >&2
  # shellcheck disable=SC2086
  ssh $SSH_OPTS "$EC2_SSH_TARGET" bash -s -- "$REMOTE_ADAPTER_DIR" "$REMOTE_ENGINE_DIR" "$BACKUP_PATH" "$PREV_ENGINE_SHA" <<'REMOTE' || true
set -euo pipefail
ADAPTER_DIR="$1"
ENGINE_DIR="$2"
BACKUP_PATH="$3"
PREV_SHA="$4"
if [[ -d "$BACKUP_PATH" ]]; then
  rm -rf "$ADAPTER_DIR"
  cp -a "$BACKUP_PATH" "$ADAPTER_DIR"
fi
if [[ -n "$PREV_SHA" ]]; then
  git -C "$ENGINE_DIR" reset --hard "$PREV_SHA"
fi
sudo systemctl restart cmaa-sandbox || true
REMOTE
}
trap rollback ERR

echo "[4/5] Syncing read-only Engine (git pull) and parallel Cloud Adapter..."
# shellcheck disable=SC2086
ssh $SSH_OPTS "$EC2_SSH_TARGET" "mkdir -p '$REMOTE_ADAPTER_DIR' && git -C '$REMOTE_ENGINE_DIR' pull --ff-only"
# shellcheck disable=SC2086
scp $SSH_OPTS "$SCRIPT_DIR/start_all.sh" "$SCRIPT_DIR/wrapper.py" "$SCRIPT_DIR/service_process.py" "$SCRIPT_DIR/cmaa-dynamic.env.example" "$EC2_SSH_TARGET:$REMOTE_ADAPTER_DIR/"

echo "[5/5] Running --check preflight, restarting service, and verifying /health..."
# shellcheck disable=SC2086
ssh $SSH_OPTS "$EC2_SSH_TARGET" bash -s -- "$REMOTE_ADAPTER_DIR" "$REMOTE_ENGINE_DIR" "$DYNAMIC_ENV_FILE" "$HEALTH_URL" <<'REMOTE'
set -euo pipefail
ADAPTER_DIR="$1"
ENGINE_DIR="$2"
ENV_FILE="$3"
HEALTH_URL="$4"
chmod +x "$ADAPTER_DIR/start_all.sh"
DYNAMIC_ENV_FILE="$ENV_FILE" ENGINE_DIR="$ENGINE_DIR" ADAPTER_DIR="$ADAPTER_DIR" bash "$ADAPTER_DIR/start_all.sh" --check
sudo systemctl restart cmaa-sandbox
for _ in $(seq 1 30); do
  if curl -fsS "$HEALTH_URL" >/dev/null; then
    echo "Health check passed: $HEALTH_URL"
    exit 0
  fi
  sleep 2
done
echo "Health check failed after 60s: $HEALTH_URL" >&2
exit 1
REMOTE

trap - ERR
echo "Dynamic sandbox deployment completed successfully."
