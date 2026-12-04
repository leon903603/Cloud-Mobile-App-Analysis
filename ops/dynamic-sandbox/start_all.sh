#!/usr/bin/env bash
# AWS launcher only. Laboratory deployments retain run.sh/docker-compose.yml.
set -euo pipefail
ADAPTER_DIR="${ADAPTER_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
PROJECT_ROOT="${PROJECT_ROOT:-$ADAPTER_DIR}"
if [[ -n "${DYNAMIC_ENV_FILE:-}" ]]; then
  # Operator-owned deployment configuration; do not source uploaded files.
  source "$DYNAMIC_ENV_FILE"
fi
ENGINE_DIR="${ENGINE_DIR:-$PROJECT_ROOT}"
: "${DEPLOYMENT_ENV:?Set DEPLOYMENT_ENV=aws; do not run this launcher on the laboratory host}"
[[ "$DEPLOYMENT_ENV" == aws ]] || { echo 'This launcher is for AWS only.' >&2; exit 1; }
: "${DEVICEID:?Set the Redroid ADB serial}"
: "${PYTHON_BIN:?Set the Python interpreter containing core and wrapper dependencies}"
: "${REDROID_CONTAINER:?Set the existing Redroid container name}"
export DEVICEID ENGINE_DIR
export WRAPPER_ARTIFACT_DIR="${WRAPPER_ARTIFACT_DIR:-$ADAPTER_DIR/var/jobs}"
export DYNAMIC_CORE_URL="${DYNAMIC_CORE_URL:-http://127.0.0.1:8080}"
export WRAPPER_CLEANUP="${WRAPPER_CLEANUP:-1}"
export WRAPPER_BIND="${WRAPPER_BIND:-0.0.0.0}"
export WRAPPER_PHASE_TIMEOUT="${WRAPPER_PHASE_TIMEOUT:-420}"
export REPORT_MODE="${REPORT_MODE:-owasp}"
RUNTIME_DIR="${RUNTIME_DIR:-$ADAPTER_DIR/var/run}"
ADB_BIN="${ADB_BIN:-adb}"
SERVICE_PROCESS_BIN="$ADAPTER_DIR/service_process.py"
[[ -f "$SERVICE_PROCESS_BIN" ]] || SERVICE_PROCESS_BIN="$ENGINE_DIR/tools/service_process.py"
WRAPPER_BIN="$ADAPTER_DIR/wrapper.py"
[[ -f "$WRAPPER_BIN" ]] || WRAPPER_BIN="$ENGINE_DIR/ws_wrapper/wrapper.py"
for command in timeout "$ADB_BIN" "$PYTHON_BIN" docker iptables; do
  command -v "$command" >/dev/null || { echo "Missing command: $command" >&2; exit 1; }
done
for required_file in "$ENGINE_DIR/Frida/webapp.py" "$ENGINE_DIR/pdf-generator/app/report.py" "$ENGINE_DIR/tools/check_artifacts.py" "$SERVICE_PROCESS_BIN" "$WRAPPER_BIN"; do
  [[ -f "$required_file" ]] || { echo "Missing required file: $required_file" >&2; exit 1; }
done
(cd "$ENGINE_DIR" && "$PYTHON_BIN" "$ENGINE_DIR/tools/check_artifacts.py")
if [[ "${1:-}" == --check ]]; then
  echo 'Configuration and artifact checks passed; no services changed.'
  exit 0
fi
umask 077
mkdir -p "$RUNTIME_DIR" "$WRAPPER_ARTIFACT_DIR"
# Stateless EC2 sandbox: wipe leftover artifacts and uploaded APKs from previous boots
rm -rf "${WRAPPER_ARTIFACT_DIR:?}"/* "$ENGINE_DIR"/Frida/web_upload/*.apk 2>/dev/null || true
# Host and Docker forwarding paths both need metadata isolation.
sudo iptables -C OUTPUT -d 169.254.169.254 -j DROP 2>/dev/null || sudo iptables -I OUTPUT 1 -d 169.254.169.254 -j DROP
sudo iptables -nL DOCKER-USER >/dev/null
sudo iptables -C DOCKER-USER -d 169.254.169.254 -j DROP 2>/dev/null || sudo iptables -I DOCKER-USER 1 -d 169.254.169.254 -j DROP
# EC2 IPv6 metadata is separately blocked when an IPv6 firewall is available.
if command -v ip6tables >/dev/null; then
  sudo ip6tables -C OUTPUT -d fd00:ec2::254 -j DROP 2>/dev/null || sudo ip6tables -I OUTPUT 1 -d fd00:ec2::254 -j DROP
  if sudo ip6tables -nL DOCKER-USER >/dev/null 2>&1; then
    sudo ip6tables -C DOCKER-USER -d fd00:ec2::254 -j DROP 2>/dev/null || sudo ip6tables -I DOCKER-USER 1 -d fd00:ec2::254 -j DROP
  fi
fi
sudo modprobe binder_linux devices=binder,hwbinder,vndbinder
sudo mkdir -p /dev/binderfs
mountpoint -q /dev/binderfs || sudo mount -t binder binder /dev/binderfs
# Never create a new privileged container implicitly or select another team's container.
sudo docker inspect "$REDROID_CONTAINER" >/dev/null
timeout 60 sudo docker start "$REDROID_CONTAINER" >/dev/null
adb_cmd() { timeout 30 "$ADB_BIN" -s "$DEVICEID" "$@"; }
timeout 30 "$ADB_BIN" connect "$DEVICEID" || true
adb_cmd wait-for-device || true
timeout 10 "$ADB_BIN" -s "$DEVICEID" root || true
sleep 2
for _ in 1 2 3 4 5; do
  timeout 10 "$ADB_BIN" connect "$DEVICEID" >/dev/null 2>&1 || true
  if adb_cmd wait-for-device >/dev/null 2>&1 && adb_cmd shell true >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
adb_cmd shell true
adb_cmd reverse "tcp:${PORT:-3353}" "tcp:${PORT:-3353}"
for artifact in Injector FlowController; do
  adb_cmd push "$ENGINE_DIR/Frida/$artifact.dex" "/data/local/tmp/$artifact.dex.new"
  adb_cmd shell chmod 444 "/data/local/tmp/$artifact.dex.new"
  adb_cmd shell mv -f "/data/local/tmp/$artifact.dex.new" "/data/local/tmp/$artifact.dex"
done
if ! adb_cmd shell pidof frida-server >/dev/null; then
  timeout 30 sudo docker exec -d "$REDROID_CONTAINER" /data/local/tmp/frida-server
fi
# No global pkill, recursive chown, or filesystem alias creation.
"$PYTHON_BIN" "$SERVICE_PROCESS_BIN" start "$RUNTIME_DIR" "$ENGINE_DIR/Frida/webapp.py"
"$PYTHON_BIN" - <<'PY'
import os, time, urllib.request
url = os.environ['DYNAMIC_CORE_URL'] + '/'
deadline = time.monotonic() + 60
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(url, timeout=2) as response:
            if response.status == 200:
                break
    except Exception:
        time.sleep(1)
else:
    raise SystemExit('Core did not become ready; wrapper not started')
PY
"$PYTHON_BIN" "$SERVICE_PROCESS_BIN" start "$RUNTIME_DIR" "$WRAPPER_BIN"
echo 'Configured services started. EC2 shutdown/upload remain owned by the platform.'
