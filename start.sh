#!/usr/bin/env bash
# Artex — JCDS native lifecycle script (Rules #5, #19, #31, #55, #68).
# Production runs the CI-built Linux amd64 ./artex binary in the foreground
# under systemd supervision, bound strictly to 127.0.0.1:${PORT}.
# Never compiles on the deploy host; stage verified GitLab CI artifacts via
# `jcds remote prepare-release lab01 artex --stage-file ... --sha256 ...`.
if [ -z "${BASH_VERSION:-}" ]; then
  command -v bash >/dev/null 2>&1 && exec bash "$0" "$@"
  echo "ERROR: bash is required." >&2; exit 1
fi
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

# ─── JCDS PORT RESOLUTION ──────────────────────────────────────────────
JCDS_CONFIG="$SCRIPT_DIR/jcds.config"
jcds_stage() {
  case "${1:-}" in
    prod|live|production) printf 'prod' ;;
    dev|development) printf 'dev' ;;
    uat|prelive|pre-live)
      echo "ERROR: Artex does not support UAT stage (dev|prod only, Rule #55)." >&2
      exit 2
      ;;
    *)
      echo "ERROR: unsupported stage '${1:-}' (expected dev|prod)." >&2
      exit 2
      ;;
  esac
}

jcds_port() {
  local stage="${1:-dev}" p=""
  [ -f "$JCDS_CONFIG" ] || { printf 'ERROR: jcds.config not found at %s\n' "$JCDS_CONFIG" >&2; exit 1; }
  if command -v jq >/dev/null 2>&1; then
    p="$(jq -r --arg s "$stage" '.ports[$s] // empty' "$JCDS_CONFIG" 2>/dev/null || true)"
  fi
  if [ -z "$p" ] || [ "$p" = "null" ]; then
    p="$(sed -n '/"ports"/,/}/p' "$JCDS_CONFIG" | grep -oE "\"$stage\"[[:space:]]*:[[:space:]]*[0-9]+" | grep -oE '[0-9]+$' | head -1)"
  fi
  case "$p" in ''|*[!0-9]*) printf 'ERROR: jcds.config has no numeric ports.%s\n' "$stage" >&2; exit 1 ;; esac
  [ "$p" -ne 0 ] || { printf 'ERROR: jcds.config ports.%s is 0\n' "$stage" >&2; exit 1; }
  printf '%s' "$p"
}
# ───────────────────────────────────────────────────────────────────────

PROJECT_KEY="artex"
BIN="$SCRIPT_DIR/${PROJECT_KEY}"
LOG_FILE="$SCRIPT_DIR/${PROJECT_KEY}.log"
PID_FILE="$SCRIPT_DIR/.${PROJECT_KEY}.pid"

# jcds_env_file: where this stage's environment lives. At prod JCDS
# delivers it to /etc/jcds/env (rules.md #31); .env is dev only.
jcds_env_file() {
  local stage="$1"
  local f="/etc/jcds/env/${PROJECT_KEY}-${stage}.env"
  if [ -r "$f" ]; then
    echo "$f"
  elif [ "$stage" = "dev" ] && [ -f .env ]; then
    echo .env
  fi
}

default_stage_for_op() {
  if [ -n "${1:-}" ]; then
    jcds_stage "$1"
  elif [ -n "${ARTEX_STAGE:-}" ]; then
    jcds_stage "$ARTEX_STAGE"
  elif [ -r "/etc/jcds/env/${PROJECT_KEY}-prod.env" ] || { [ -d "/opt/${PROJECT_KEY}" ] && [ "$SCRIPT_DIR" = "/opt/${PROJECT_KEY}" ]; }; then
    printf 'prod'
  else
    printf 'dev'
  fi
}

load_stage_env() {
  local stage="$1" env_file=""
  env_file="$(jcds_env_file "$stage")"
  if [ -n "$env_file" ]; then
    set -a
    # shellcheck disable=SC1090
    . "$env_file"
    set +a
  fi
  if [ "$stage" = "prod" ] && [ -z "${ARTEX_PG_DSN:-}" ]; then
    echo "ERROR: ARTEX_PG_DSN is empty (expected in /etc/jcds/env/${PROJECT_KEY}-prod.env or systemd EnvironmentFile); refusing to start prod." >&2
    exit 1
  fi
}

configure_stage_defaults() {
  local stage="$1" port="$2"
  export PORT="$port"
  export ARTEX_STAGE="$stage"
  export ARTEX_BIND_ADDR="${ARTEX_BIND_ADDR:-127.0.0.1}"
  export ARTEX_PROXY_ADDR="${ARTEX_PROXY_ADDR:-127.0.0.1:8788}"
  export ARTEX_TRUSTED_PROXIES="${ARTEX_TRUSTED_PROXIES:-127.0.0.1/32}"
  export ARTEX_EXEC_UID="${ARTEX_EXEC_UID:--1}"
  export ARTEX_ALLOW_UNISOLATED="${ARTEX_ALLOW_UNISOLATED:-1}"
  export ARTEX_ZEUS_BASE_URL="${ARTEX_ZEUS_BASE_URL:-http://127.0.0.1:3188/v1}"
  export ARTEX_ZEUS_PROFILE="${ARTEX_ZEUS_PROFILE:-artex-pentest}"
  export ARTEX_LLM_PROVIDER="${ARTEX_LLM_PROVIDER:-zeus}"
  export ARTEX_LLM_MODEL="${ARTEX_LLM_MODEL:-zeus/profile/artex-pentest}"
  export ARTEX_LLM_PRIVATE_ENDPOINTS="${ARTEX_LLM_PRIVATE_ENDPOINTS:-127.0.0.1:3188,zeus.int:443}"
  export ARTEX_UPDATE_CHECK="${ARTEX_UPDATE_CHECK:-0}"
  export ARTEX_INTERNAL_ONLY="${ARTEX_INTERNAL_ONLY:-1}"

  if [ "$stage" = "prod" ]; then
    if [ "$ARTEX_BIND_ADDR" != "127.0.0.1" ]; then
      echo "ERROR: ARTEX_BIND_ADDR must be 127.0.0.1 in prod (Rule #5); got '${ARTEX_BIND_ADDR}'." >&2
      exit 1
    fi
    export ARTEX_DATA_DIR="${ARTEX_DATA_DIR:-/opt/artex/data}"
    export ARTEX_SKILL_DIR="${ARTEX_SKILL_DIR:-/opt/artex/skills}"
    export ARTEX_JWT_KEY_DIR="${ARTEX_JWT_KEY_DIR:-/opt/artex/keys}"
  else
    export ARTEX_DATA_DIR="${ARTEX_DATA_DIR:-$SCRIPT_DIR/data}"
    export ARTEX_SKILL_DIR="${ARTEX_SKILL_DIR:-$SCRIPT_DIR/skills}"
    export ARTEX_JWT_KEY_DIR="${ARTEX_JWT_KEY_DIR:-$SCRIPT_DIR/keys}"
  fi

  mkdir -p "$ARTEX_DATA_DIR" "$ARTEX_SKILL_DIR"
  mkdir -p -m 0700 "$ARTEX_JWT_KEY_DIR"
  chmod 0700 "$ARTEX_JWT_KEY_DIR" 2>/dev/null || true
}

require_staged_binary() {
  if [ ! -x "$BIN" ]; then
    echo "ERROR: executable $BIN not found. Stage the verified GitLab CI Linux amd64 artifact via 'jcds remote prepare-release lab01 artex --stage-file <artex> artex.next --sha256 <sha256>' and '--activate-file artex.next artex' (never compile on lab01)." >&2
    exit 1
  fi
}

stop_native() {
  local stage="$1" port="$2" pid="" pids="" i=0
  if [ -f "$PID_FILE" ]; then
    pid="$(tr -d '[:space:]' < "$PID_FILE" 2>/dev/null || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      echo "==> stopping ${PROJECT_KEY} (${stage}) pid ${pid}"
      kill -TERM "$pid" 2>/dev/null || true
      while [ "$i" -lt 30 ] && kill -0 "$pid" 2>/dev/null; do
        sleep 1
        i=$((i + 1))
      done
    fi
    rm -f "$PID_FILE"
  fi
  if command -v lsof >/dev/null 2>&1; then
    pids="$(lsof -ti "TCP:${port}" -sTCP:LISTEN 2>/dev/null || true)"
    if [ -n "$pids" ]; then
      echo "==> stopping pid(s) $pids listening on ${port}"
      kill -TERM $pids 2>/dev/null || true
      i=0
      while [ "$i" -lt 15 ] && [ -n "$(lsof -ti "TCP:${port}" -sTCP:LISTEN 2>/dev/null || true)" ]; do
        sleep 1
        i=$((i + 1))
      done
    fi
  elif command -v fuser >/dev/null 2>&1; then
    if fuser "${port}/tcp" >/dev/null 2>&1; then
      echo "==> signalling listener on tcp/${port}"
      fuser -k -TERM "${port}/tcp" >/dev/null 2>&1 || true
      i=0
      while [ "$i" -lt 15 ] && fuser "${port}/tcp" >/dev/null 2>&1; do
        sleep 1
        i=$((i + 1))
      done
    fi
  fi
}

run_dev() {
  local port
  port="$(jcds_port dev)"
  load_stage_env dev
  configure_stage_defaults dev "$port"
  stop_native dev "$port"
  require_staged_binary
  echo "==> ${PROJECT_KEY} dev on http://${ARTEX_BIND_ADDR}:${PORT}"
  nohup "$BIN" \
    -addr "${ARTEX_BIND_ADDR}:${PORT}" \
    -proxy "${ARTEX_PROXY_ADDR}" \
    -data "${ARTEX_DATA_DIR}" \
    -exec-uid "${ARTEX_EXEC_UID}" >> "$LOG_FILE" 2>&1 &
  local pid=$!
  printf '%s\n' "$pid" > "$PID_FILE"
  for _ in $(seq 1 30); do
    if curl -fsS "http://127.0.0.1:${PORT}/api/health" >/dev/null 2>&1; then
      echo "✓ healthy"
      return 0
    fi
    sleep 0.5
  done
  echo "ERROR: /api/health not answering after 15s" >&2
  tail -20 "$LOG_FILE" >&2 || true
  exit 1
}

run_prod() {
  local port
  port="$(jcds_port prod)"
  load_stage_env prod
  configure_stage_defaults prod "$port"
  require_staged_binary
  printf '%s\n' "$$" > "$PID_FILE"
  echo "==> ${PROJECT_KEY} prod (native) on http://${ARTEX_BIND_ADDR}:${PORT} (proxy=${ARTEX_PROXY_ADDR:-disabled})"
  exec "$BIN" \
    -addr "${ARTEX_BIND_ADDR}:${PORT}" \
    -proxy "${ARTEX_PROXY_ADDR}" \
    -data "${ARTEX_DATA_DIR}" \
    -exec-uid "${ARTEX_EXEC_UID}"
}

CMD="${1:-}"
case "$CMD" in
  dev)
    run_dev
    ;;
  prod)
    run_prod
    ;;
  stop)
    STAGE="$(default_stage_for_op "${2:-}")"
    PORT="$(jcds_port "$STAGE")"
    stop_native "$STAGE" "$PORT"
    ;;
  restart)
    STAGE="$(default_stage_for_op "${2:-}")"
    PORT="$(jcds_port "$STAGE")"
    stop_native "$STAGE" "$PORT"
    if [ "$STAGE" = "dev" ]; then
      run_dev
    else
      run_prod
    fi
    ;;
  status)
    STAGE="$(default_stage_for_op "${2:-}")"
    PORT="$(jcds_port "$STAGE")"
    if curl -fsS "http://127.0.0.1:${PORT}/api/health" 2>/dev/null; then
      echo
    else
      echo "○ ${PROJECT_KEY} (${STAGE}) not answering on 127.0.0.1:${PORT}"
      exit 1
    fi
    ;;
  logs)
    if [ -f "$LOG_FILE" ]; then
      tail -n 50 -f "$LOG_FILE"
    elif command -v journalctl >/dev/null 2>&1; then
      journalctl -u "${PROJECT_KEY}.service" -n 50 -f
    else
      echo "ERROR: no log file ($LOG_FILE) and journalctl not found" >&2
      exit 1
    fi
    ;;
  clean)
    rm -f "$LOG_FILE" "$PID_FILE"
    ;;
  *)
    echo "Usage: $0 {dev|prod|stop [stage]|restart [stage]|status [stage]|logs|clean}" >&2
    exit 2
    ;;
esac
