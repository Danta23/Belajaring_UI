#!/bin/zsh
set -euo pipefail

ROOT_DIR=${0:A:h:h}
PID_DIR="$ROOT_DIR/.run/pids"

stop_process() {
    local name="$1"
    local module_name="$2"
    local pid_file="$PID_DIR/$name.pid"

    if [[ ! -f "$pid_file" ]]; then
        print "$name is not running."
        return
    fi

    local pid command
    pid="$(<"$pid_file")"
    if [[ "$pid" != <-> ]] || ! kill -0 "$pid" 2>/dev/null; then
        rm -f "$pid_file"
        print "$name was not running; removed stale PID file."
        return
    fi

    command="$(ps -p "$pid" -o command= 2>/dev/null || true)"
    if [[ "$command" != *"$module_name"* ]]; then
        rm -f "$pid_file"
        print -u2 "$name PID does not match the expected process; left it untouched."
        return
    fi

    print "Stopping $name (PID $pid)..."
    kill -TERM "$pid"
    for _ in {1..15}; do
        if ! kill -0 "$pid" 2>/dev/null; then
            rm -f "$pid_file"
            print "$name stopped."
            return
        fi
        sleep 1
    done

    command="$(ps -p "$pid" -o command= 2>/dev/null || true)"
    if [[ "$command" == *"$module_name"* ]]; then
        print -u2 "$name did not stop gracefully; sending SIGKILL."
        kill -KILL "$pid"
    fi
    rm -f "$pid_file"
}

stop_process desktop "desktop.main"
stop_process backend "backend.main"
