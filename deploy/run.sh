#!/bin/bash
# Simple wrapper for running solana-grpc-proxy in the background without
# systemd. Writes PID to a file so upgrade.sh can SIGQUIT the old process.
#
# Usage:
#   BIN=/path/to/solana-grpc-proxy CFG=/path/to/config.toml ./deploy/run.sh
#
# Defaults assume /root/.grpc-proxy/ layout — override via env vars.
set -euo pipefail

BIN="${BIN:-/root/.grpc-proxy/bin/solana-grpc-proxy}"
CFG="${CFG:-/root/.grpc-proxy/config.toml}"
PID="${PID:-/var/run/solana-grpc-proxy.pid}"
LOG="${LOG:-/var/log/solana-grpc-proxy.log}"

if [[ -f "$PID" ]] && kill -0 "$(cat "$PID")" 2>/dev/null; then
    echo "already running: PID $(cat "$PID")" >&2
    exit 1
fi

mkdir -p "$(dirname "$PID")" "$(dirname "$LOG")"
nohup "$BIN" -c "$CFG" >> "$LOG" 2>&1 &
echo $! > "$PID"
echo "started: PID $(cat "$PID")  log=$LOG"
