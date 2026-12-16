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
    export ARTEX_EXEC_UID="${ARTEX_EXEC_UID:-10001}"
    export ARTEX_EXEC_GID="${ARTEX_EXEC_GID:-10001}"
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

# prepare_root_isolation_state prepares root-only private directories, an
# executor-traversable runtime root (/var/lib/artex), and a dedicated sticky
# TMPDIR (/var/tmp/artex-tmp) when artex.service starts as root
# (privileged_start). It also locks down /opt/artex and every root-executed or
# root-read entrypoint (start.sh, artex, jcds.config, install.sh, skills/,
# wordlists/, scripts/) to root:root with non-group/non-world-writable modes so
# non-root accounts (including prodsvc) cannot tamper with files run by root.
# Keeping /opt untouched (2750 jcds:jcds) prevents the unprivileged executor
# (uid 10001) from traversing /opt or seeing sibling estate services, while
# bind-mounting /opt/artex/{data,skills,wordlists} into /var/lib/artex keeps
# all persistent state under /opt/artex in place.
# Every ownership/mode change uses O_NOFOLLOW + fstat + fchown/fchmod (never
# following symlinks or touching multi-link files).
prepare_root_isolation_state() {
  [ "$(id -u)" = "0" ] || return 0
  for p in "$SCRIPT_DIR" "$SCRIPT_DIR/start.sh" "$BIN" "$JCDS_CONFIG" "$ARTEX_DATA_DIR" "$ARTEX_SKILL_DIR" "$ARTEX_JWT_KEY_DIR"; do
    if [ -L "$p" ]; then
      echo "ERROR: refusing symlink $p" >&2
      exit 1
    fi
  done

  # Lock down /opt/artex and every root-executed/parsed file BEFORE copying
  # $BIN or bind-mounting directories into /var/lib/artex.
  python3 -I -S -B - "$SCRIPT_DIR" "$(basename "$BIN")" "$(basename "$JCDS_CONFIG")" ".${PROJECT_KEY}.pid" <<'PY_LOCK'
import errno, os, stat, sys

script_dir, bin_name, cfg_name, legacy_pid = sys.argv[1:5]

def open_real_dir(path, dir_fd=None):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return None
        raise
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        os.close(fd)
        raise RuntimeError(f"{path} is not a directory")
    return fd

def lock_regular_file(parent_fd, name, mode, required=True):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno == errno.ENOENT and not required:
            return
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"refusing non-regular root entrypoint file: {name}")
        if st.st_nlink != 1:
            raise RuntimeError(f"refusing hard-linked root entrypoint file: {name}")
        os.fchown(fd, 0, 0)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)

def lock_readonly_tree(fd):
    os.fchown(fd, 0, 0)
    os.fchmod(fd, 0o755)
    for name in os.listdir(fd):
        cfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            st = os.fstat(cfd)
            if stat.S_ISDIR(st.st_mode):
                lock_readonly_tree(cfd)
            elif stat.S_ISREG(st.st_mode):
                if st.st_nlink != 1:
                    raise RuntimeError(f"refusing hard-linked asset file: {name}")
                os.fchown(cfd, 0, 0)
                os.fchmod(cfd, 0o755 if (st.st_mode & 0o111) else 0o644)
            else:
                raise RuntimeError(f"refusing special file under root asset tree: {name}")
        finally:
            os.close(cfd)

sfd = open_real_dir(script_dir)
if sfd is None:
    raise RuntimeError(f"missing script_dir: {script_dir}")
try:
    os.fchown(sfd, 0, 0)
    os.fchmod(sfd, 0o755)
    lock_regular_file(sfd, "start.sh", 0o755, required=True)
    lock_regular_file(sfd, bin_name, 0o755, required=True)
    lock_regular_file(sfd, cfg_name, 0o644, required=True)
    lock_regular_file(sfd, "install.sh", 0o755, required=False)
    for tree in ("skills", "wordlists", "scripts"):
        tfd = open_real_dir(tree, dir_fd=sfd)
        if tfd is not None:
            try:
                lock_readonly_tree(tfd)
            finally:
                os.close(tfd)
    # Remove any legacy root pidfile from /opt/artex now that root prod writes
    # its pidfile inside /var/lib/artex. Refuse symlinks.
    try:
        pfd = os.open(legacy_pid, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=sfd)
    except OSError as exc:
        if exc.errno != errno.ENOENT:
            raise
    else:
        try:
            pst = os.fstat(pfd)
            if not stat.S_ISREG(pst.st_mode):
                raise RuntimeError(f"refusing non-regular legacy pidfile: {legacy_pid}")
        finally:
            os.close(pfd)
        os.unlink(legacy_pid, dir_fd=sfd)
finally:
    os.close(sfd)
PY_LOCK

  local tmp_dir="${ARTEX_TMPDIR:-/var/tmp/artex-tmp}"
  if [ -L "$tmp_dir" ]; then
    echo "ERROR: refusing symlink ARTEX_TMPDIR=$tmp_dir" >&2
    exit 1
  fi
  mkdir -p "$tmp_dir"
  chown 0:0 "$tmp_dir"
  chmod 1777 "$tmp_dir"
  export TMPDIR="$tmp_dir"

  local runtime_root="${ARTEX_RUNTIME_ROOT:-/var/lib/artex}"
  if [ -L "$runtime_root" ]; then
    echo "ERROR: refusing symlink ARTEX_RUNTIME_ROOT=$runtime_root" >&2
    exit 1
  fi
  mkdir -p "$runtime_root"
  chown 0:0 "$runtime_root"
  chmod 0755 "$runtime_root"
  PID_FILE="$runtime_root/.${PROJECT_KEY}.pid"
  for sub in data skills; do
    if ! mountpoint -q "$runtime_root/$sub"; then
      mkdir -p "$runtime_root/$sub"
      chown 0:0 "$runtime_root/$sub"
      chmod 0755 "$runtime_root/$sub"
    fi
  done

  # Sync the verified binary into /var/lib/artex/artex (root:root 0755) so the
  # unprivileged executor (uid 10001) can execute the bash/MCP shims and
  # startup isolation probe without needing traverse rights on /opt.
  local exec_bin="$runtime_root/${PROJECT_KEY}"
  if [ -L "$exec_bin" ]; then
    echo "ERROR: refusing symlink $exec_bin" >&2
    exit 1
  fi
  if [ ! -x "$exec_bin" ] || ! cmp -s "$BIN" "$exec_bin"; then
    install -o root -g root -m 0755 "$BIN" "${exec_bin}.tmp.$$"
    mv -f "${exec_bin}.tmp.$$" "$exec_bin"
  fi
  RUN_BIN="$exec_bin"

  # Bind-mount persistent data/skills (and optional wordlists) from /opt/artex
  # into /var/lib/artex so /opt remains 2750 jcds:jcds while persistent files
  # stay in /opt/artex/{data,skills}.
  if [ "$ARTEX_DATA_DIR" != "$runtime_root/data" ]; then
    if ! mountpoint -q "$runtime_root/data"; then
      mount --bind "$ARTEX_DATA_DIR" "$runtime_root/data"
    fi
    export ARTEX_DATA_DIR="$runtime_root/data"
  fi
  if [ "$ARTEX_SKILL_DIR" != "$runtime_root/skills" ]; then
    if ! mountpoint -q "$runtime_root/skills"; then
      mount --bind "$ARTEX_SKILL_DIR" "$runtime_root/skills"
    fi
    export ARTEX_SKILL_DIR="$runtime_root/skills"
  fi
  if [ -d "$SCRIPT_DIR/wordlists" ] && [ ! -L "$SCRIPT_DIR/wordlists" ]; then
    if ! mountpoint -q "$runtime_root/wordlists"; then
      mkdir -p "$runtime_root/wordlists"
      chown 0:0 "$runtime_root/wordlists"
      chmod 0755 "$runtime_root/wordlists"
      mount --bind "$SCRIPT_DIR/wordlists" "$runtime_root/wordlists"
      mount -o remount,bind,ro "$runtime_root/wordlists" 2>/dev/null || true
    fi
  fi

  python3 -I -S -B - "$ARTEX_JWT_KEY_DIR" "$ARTEX_DATA_DIR" <<'PY'
import errno, os, stat, sys

key_dir, data_dir = sys.argv[1], sys.argv[2]

def open_real_dir(path, create_mode=None):
    if create_mode is not None:
        try:
            os.mkdir(path, create_mode)
        except FileExistsError:
            pass
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return None
        raise
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        os.close(fd)
        raise RuntimeError(f"{path} is not a directory")
    return fd

def secure_dir_fd(fd, dir_mode, file_mode, recursive, only_names=None):
    os.fchown(fd, 0, 0)
    os.fchmod(fd, dir_mode)
    for name in os.listdir(fd):
        if only_names is not None and name not in only_names:
            continue
        try:
            cfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ELOOP):
                continue
            raise
        try:
            st = os.fstat(cfd)
            if stat.S_ISDIR(st.st_mode):
                if recursive:
                    secure_dir_fd(cfd, dir_mode, file_mode, True)
            elif stat.S_ISREG(st.st_mode):
                if st.st_nlink != 1:
                    raise RuntimeError(f"refusing hard-linked private file: {name}")
                os.fchown(cfd, 0, 0)
                os.fchmod(cfd, file_mode)
        finally:
            os.close(cfd)

# Top-level data directory owned by root:root 0755 so permission migration cache works.
top_fd = open_real_dir(data_dir, 0o755)
if top_fd is not None:
    try:
        os.fchown(top_fd, 0, 0)
        os.fchmod(top_fd, 0o755)
    finally:
        os.close(top_fd)

# Keys directory (0700) and key files (0600)
kfd = open_real_dir(key_dir, 0o700)
if kfd is not None:
    try:
        secure_dir_fd(kfd, 0o700, 0o600, False, {"jwt.key", "secret.key"})
    finally:
        os.close(kfd)

# Private data subtrees checked by LockDownPrivateDataDirs / execPermissionCache / traffic.LockDownIndex
for sub in ("noa", "transcripts", ".exec-permissions-v1"):
    p = os.path.join(data_dir, sub)
    dfd = open_real_dir(p)
    if dfd is not None:
        try:
            secure_dir_fd(dfd, 0o700, 0o600, True)
        finally:
            os.close(dfd)

traffic_dir = os.path.join(data_dir, "traffic")
if os.path.isdir(traffic_dir) and not os.path.islink(traffic_dir):
    tfd = open_real_dir(traffic_dir)
    if tfd is not None:
        try:
            os.fchown(tfd, 0, 0)
            os.fchmod(tfd, 0o755)
        finally:
            os.close(tfd)
    idx_fd = open_real_dir(os.path.join(traffic_dir, "_index"))
    if idx_fd is not None:
        try:
            secure_dir_fd(idx_fd, 0o700, 0o600, False, {"index.sqlite", "index.sqlite-wal", "index.sqlite-shm", "index.sqlite-journal"})
        finally:
            os.close(idx_fd)
    blobs_fd = open_real_dir(os.path.join(traffic_dir, "_blobs"))
    if blobs_fd is not None:
        try:
            secure_dir_fd(blobs_fd, 0o700, 0o600, True)
        finally:
            os.close(blobs_fd)
    ca_fd = open_real_dir(os.path.join(traffic_dir, "_ca"))
    if ca_fd is not None:
        try:
            secure_dir_fd(ca_fd, 0o755, 0o600, False, {"mitmproxy-ca.pem"})
        finally:
            os.close(ca_fd)
PY
}

require_staged_binary() {
  if [ ! -x "$BIN" ]; then
    echo "ERROR: executable $BIN not found. Stage the verified GitLab CI Linux amd64 artifact via 'jcds remote prepare-release lab01 artex --stage-file <artex> artex.next --sha256 <sha256>' and '--activate-file artex.next artex' (never compile on lab01)." >&2
    exit 1
  fi
}

stop_native() {
  local stage="$1" port="$2" pid="" pids="" i=0 pf=""
  local -a pid_files=()
  if [ "$stage" = "prod" ] && [ "$(id -u)" = "0" ]; then
    pid_files+=("${ARTEX_RUNTIME_ROOT:-/var/lib/artex}/.${PROJECT_KEY}.pid")
  fi
  pid_files+=("$PID_FILE")
  for pf in "${pid_files[@]}"; do
    if [ -f "$pf" ] && [ ! -L "$pf" ]; then
      pid="$(tr -d '[:space:]' < "$pf" 2>/dev/null || true)"
      case "$pid" in
        ''|*[!0-9]*) pid="" ;;
      esac
      if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        echo "==> stopping ${PROJECT_KEY} (${stage}) pid ${pid}"
        kill -TERM "$pid" 2>/dev/null || true
        i=0
        while [ "$i" -lt 30 ] && kill -0 "$pid" 2>/dev/null; do
          sleep 1
          i=$((i + 1))
        done
      fi
      rm -f "$pf"
    fi
  done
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
  local -a extra_args=()
  if [ -n "${ARTEX_EXEC_UID:-}" ]; then
    extra_args+=(-exec-uid "${ARTEX_EXEC_UID}")
  fi
  if [ -n "${ARTEX_EXEC_GID:-}" ]; then
    extra_args+=(-exec-gid "${ARTEX_EXEC_GID}")
  fi
  echo "==> ${PROJECT_KEY} dev on http://${ARTEX_BIND_ADDR}:${PORT}"
  nohup "$BIN" \
    -addr "${ARTEX_BIND_ADDR}:${PORT}" \
    -proxy "${ARTEX_PROXY_ADDR}" \
    -data "${ARTEX_DATA_DIR}" \
    "${extra_args[@]}" >> "$LOG_FILE" 2>&1 &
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
  RUN_BIN="$BIN"
  prepare_root_isolation_state
  printf '%s\n' "$$" > "$PID_FILE"
  echo "==> ${PROJECT_KEY} prod (native) on http://${ARTEX_BIND_ADDR}:${PORT} (proxy=${ARTEX_PROXY_ADDR:-disabled}, exec=${ARTEX_EXEC_UID}:${ARTEX_EXEC_GID}, bin=${RUN_BIN})"
  exec "$RUN_BIN" \
    -addr "${ARTEX_BIND_ADDR}:${PORT}" \
    -proxy "${ARTEX_PROXY_ADDR}" \
    -data "${ARTEX_DATA_DIR}" \
    -exec-uid "${ARTEX_EXEC_UID}" \
    -exec-gid "${ARTEX_EXEC_GID}"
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
