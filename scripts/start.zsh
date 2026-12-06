#!/bin/zsh
set -euo pipefail

ROOT_DIR=${0:A:h:h}
RUN_DIR="$ROOT_DIR/.run"
LOG_DIR="$RUN_DIR/logs"
PID_DIR="$RUN_DIR/pids"
PYTHON_BIN="${PYTHON_BIN:-$ROOT_DIR/.venv/bin/python}"
HEALTH_HOST="${NETMON_HOST:-127.0.0.1}"
[[ "$HEALTH_HOST" == "0.0.0.0" || "$HEALTH_HOST" == "::" ]] && HEALTH_HOST="127.0.0.1"
HEALTH_URL="${NETMON_HEALTH_URL:-http://$HEALTH_HOST:${NETMON_PORT:-8745}/api/health}"

if [[ ! -x "$PYTHON_BIN" ]]; then
    PYTHON_BIN="$(command -v python3 || true)"
fi
if [[ -z "$PYTHON_BIN" || ! -x "$PYTHON_BIN" ]]; then
    print -u2 "Python 3 not found. Create the project virtual environment and install dependencies first."
    exit 1
fi

mkdir -p "$LOG_DIR" "$PID_DIR"

is_running() {
    local pid_file="$1"
    local module_name="$2"
    [[ -f "$pid_file" ]] || return 1

    local pid command
    pid="$(<"$pid_file")"
    [[ "$pid" == <-> ]] || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    command="$(ps -p "$pid" -o command= 2>/dev/null || true)"
    [[ "$command" == *"$module_name"* ]]
}

BACKEND_PID_FILE="$PID_DIR/backend.pid"
DESKTOP_PID_FILE="$PID_DIR/desktop.pid"

if is_running "$BACKEND_PID_FILE" "backend.main"; then
    print "Backend is already running (PID $(<"$BACKEND_PID_FILE"))."
elif curl -fsS --max-time 2 "$HEALTH_URL" >/dev/null 2>&1; then
    print "A backend is already responding at $HEALTH_URL; using it."
else
    rm -f "$BACKEND_PID_FILE"
    print "Starting backend..."
    (
        cd "$ROOT_DIR"
        nohup "$PYTHON_BIN" -m backend.main \
            >>"$LOG_DIR/backend.log" 2>&1 </dev/null &
        print $! > "$BACKEND_PID_FILE"
    )

    backend_ready=false
    for _ in {1..30}; do
        if curl -fsS --max-time 2 "$HEALTH_URL" >/dev/null 2>&1; then
            backend_ready=true
            break
        fi
        if ! is_running "$BACKEND_PID_FILE" "backend.main"; then
            break
        fi
        sleep 1
    done
    if [[ "$backend_ready" != true ]]; then
        print -u2 "Backend did not become ready. See $LOG_DIR/backend.log"
        exit 1
    fi
    print "Backend is ready (PID $(<"$BACKEND_PID_FILE"))."
fi

if is_running "$DESKTOP_PID_FILE" "desktop.main"; then
    print "Desktop app is already running (PID $(<"$DESKTOP_PID_FILE"))."
else
    rm -f "$DESKTOP_PID_FILE"
    print "Starting desktop app..."
    (
        cd "$ROOT_DIR"
        nohup "$PYTHON_BIN" -m desktop.main \
            >>"$LOG_DIR/desktop.log" 2>&1 </dev/null &
        print $! > "$DESKTOP_PID_FILE"
    )
    sleep 1
    if is_running "$DESKTOP_PID_FILE" "desktop.main"; then
        print "Desktop app started (PID $(<"$DESKTOP_PID_FILE"))."
    else
        rm -f "$DESKTOP_PID_FILE"
        print -u2 "Desktop app exited during startup. See $LOG_DIR/desktop.log"
        exit 1
    fi
fi

print "Logs: $LOG_DIR"
