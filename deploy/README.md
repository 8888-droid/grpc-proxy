# Deployment

Two supported ways to run `solana-grpc-proxy` in production with support
for zero-downtime binary upgrades.

## Option A: plain shell (no systemd)

Good for small setups / initial testing.

```bash
# First start
BIN=/root/.grpc-proxy/bin/solana-grpc-proxy \
CFG=/root/.grpc-proxy/config.toml \
    ./deploy/run.sh

# Later — upgrade the binary without dropping connections
cp new-solana-grpc-proxy /root/.grpc-proxy/bin/solana-grpc-proxy
./deploy/upgrade.sh
```

Scripts use these env vars (with defaults):
- `BIN` — binary path (`/root/.grpc-proxy/bin/solana-grpc-proxy`)
- `CFG` — config file (`/root/.grpc-proxy/config.toml`)
- `PID` — PID file (`/var/run/solana-grpc-proxy.pid`)
- `LOG` — log file (`/var/log/solana-grpc-proxy.log`)

Caveats: no auto-restart on crash, manual PID management.

## Option B: systemd (recommended for production)

### 1. Directory layout
```
/opt/solana-grpc-proxy/bin/solana-grpc-proxy
/etc/solana-grpc-proxy/config.toml
/etc/solana-grpc-proxy/rules/*.toml
```

### 2. config.toml
Add the PID file path (systemd uses it via `PIDFile=`):
```toml
pid_file = "/var/run/solana-grpc-proxy/pingora.pid"
rules_dir = "/etc/solana-grpc-proxy/rules"
```

### 3. Install the unit
```bash
sudo cp deploy/systemd/solana-grpc-proxy.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now solana-grpc-proxy
```

### 4. Operate
```bash
sudo systemctl start    solana-grpc-proxy
sudo systemctl stop     solana-grpc-proxy
sudo systemctl reload   solana-grpc-proxy    # zero-downtime binary upgrade
sudo systemctl status   solana-grpc-proxy
sudo journalctl -u      solana-grpc-proxy -f
```

### Upgrade flow with systemd
```bash
sudo cp new-binary /opt/solana-grpc-proxy/bin/solana-grpc-proxy
sudo systemctl reload solana-grpc-proxy
```
`ExecReload` launches the new binary with `--upgrade`, then signals the
old process via `kill -QUIT $MAINPID`. Active gRPC streams don't drop.

## How the upgrade actually works (Pingora)

1. `--upgrade` process creates a Unix socket at `/tmp/pingora_upgrade.sock`
   and waits for the old process to connect.
2. Old process (on SIGQUIT) connects to that socket and sends its listening
   TCP file descriptors via `SCM_RIGHTS` ancillary data.
3. New process receives the FDs, binds to them, and starts `accept()`ing.
4. Old process stops accepting, drains in-flight requests, exits in ~5s.

Only Unix is supported (Windows has no `SCM_RIGHTS`). The upgrade socket
path is not configurable in our current build — it's Pingora's default.
