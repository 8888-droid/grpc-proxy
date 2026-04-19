#!/bin/bash
# Zero-downtime binary upgrade for solana-grpc-proxy.
#
# Prerequisites:
#   - A running instance launched via deploy/run.sh (or compatible)
#   - New binary already copied over $BIN
#
# Flow:
#   1. Start new process with --upgrade (listens on pingora upgrade sock)
#   2. SIGQUIT the old process so it hands FDs to the new one
#   3. Update PID file; old process gracefully exits after ~5s
#
# Usage:
#   BIN=/path/to/solana-grpc-proxy CFG=/path/to/config.toml ./deploy/upgrade.sh
set -euo pipefail

BIN="${BIN:-/root/.grpc-proxy/bin/solana-grpc-proxy}"
CFG="${CFG:-/root/.grpc-proxy/config.toml}"
PID="${PID:-/var/run/solana-grpc-proxy.pid}"
LOG="${LOG:-/var/log/solana-grpc-proxy.log}"

if [[ ! -f "$PID" ]]; then
    echo "no PID file at $PID — is the proxy running?" >&2
    exit 1
fi

OLD_PID="$(cat "$PID")"
if ! kill -0 "$OLD_PID" 2>/dev/null; then
    echo "old process $OLD_PID is not running" >&2
    exit 1
fi

echo "old PID: $OLD_PID — starting new with --upgrade..."
nohup "$BIN" --upgrade -c "$CFG" >> "$LOG" 2>&1 &
NEW_PID=$!

# Give the new process a moment to set up its upgrade socket.
sleep 2

if ! kill -0 "$NEW_PID" 2>/dev/null; then
    echo "new process failed to start — check $LOG" >&2
    exit 1
fi

echo "new PID: $NEW_PID — sending SIGQUIT to $OLD_PID"
kill -QUIT "$OLD_PID"

echo "$NEW_PID" > "$PID"
echo "upgrade complete: $OLD_PID → $NEW_PID (old exits in ~5s)"
