# Deployment

Two supported ways to run `solana-grpc-proxy` in production.

## Option A: plain shell (no systemd)

```bash
# First start
BIN=/root/.grpc-proxy/bin/solana-grpc-proxy \
CFG=/root/.grpc-proxy/config.toml \
    ./deploy/run.sh

# Later — zero-downtime upgrade
cp new-binary /root/.grpc-proxy/bin/solana-grpc-proxy
./deploy/upgrade.sh
```

Scripts use these env vars (defaults shown):
- `BIN` — binary path (`/root/.grpc-proxy/bin/solana-grpc-proxy`)
- `CFG` — config file (`/root/.grpc-proxy/config.toml`)
- `PID` — PID file (`/var/run/solana-grpc-proxy.pid`)
- `LOG` — log file (`/var/log/solana-grpc-proxy.log`)

Caveats: no auto-restart on crash.

## Option B: systemd

### 1. Directory layout
```
/opt/solana-grpc-proxy/bin/solana-grpc-proxy
/etc/solana-grpc-proxy/config.toml
/etc/solana-grpc-proxy/rules/*.toml
```

### 2. config.toml
```toml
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
sudo systemctl restart  solana-grpc-proxy       # restart with ~1s downtime
sudo systemctl status   solana-grpc-proxy
sudo journalctl -u      solana-grpc-proxy -f
```

### Rules hot-reload (no restart needed)

The watcher thread reacts to `rules_dir` changes in <300ms automatically.
Just edit/add/remove TOML files in the configured rules directory.

To force an immediate reload:
```bash
sudo kill -HUP $(systemctl show -p MainPID --value solana-grpc-proxy)
```

### Zero-downtime binary upgrade with systemd

**Important:** the service uses `Type=simple` (single foreground process,
no daemonize — otherwise the filesystem watcher thread gets orphaned by
`fork()`). This means `systemctl reload` cannot do the SCM_RIGHTS FD
transfer without confusing systemd's PID tracking.

Use the manual upgrade flow — systemd can be configured to tolerate it:

```bash
sudo cp new-binary /opt/solana-grpc-proxy/bin/solana-grpc-proxy

# Start the new process directly with --upgrade. It will steal the
# listening sockets from the systemd-managed old process:
sudo /opt/solana-grpc-proxy/bin/solana-grpc-proxy --upgrade \
    -c /etc/solana-grpc-proxy/config.toml &

sleep 2

# SIGQUIT the old (systemd-managed) process. systemd sees the MainPID
# disappear and will try to restart — but the new process already holds
# the sockets, so the restart will fail to bind. That's why we then:
OLD_PID=$(systemctl show -p MainPID --value solana-grpc-proxy)
sudo kill -QUIT $OLD_PID

# Hand the service file off to the new process. Easiest way: stop
# systemd from tracking the old unit, then adopt the new process.
sudo systemctl stop solana-grpc-proxy     # NOP — MainPID already gone
```

If you need bulletproof zero-downtime, **do not use systemctl's restart
semantics for upgrade at all**. Use `deploy/upgrade.sh` manually and
accept that `systemctl status` will show inactive until the next
`systemctl start` (which will fail because the new process still holds
the socket).

**Pragmatic recommendation:** for prod use systemd for auto-restart on
crashes and for start/stop, and accept a ~1 second gap on
`systemctl restart` when rolling out new binaries. True zero-downtime is
only clean with Option A (shell scripts).

## How the upgrade actually works (Pingora)

1. New process with `--upgrade` creates a Unix socket at
   `/tmp/pingora_upgrade.sock` and waits.
2. Old process on SIGQUIT connects to that socket, sends listening
   TCP file descriptors via `SCM_RIGHTS`.
3. New process binds to those FDs, starts `accept()`ing.
4. Old process stops accepting, drains in-flight requests, exits ~5s later.

Unix only — Windows has no `SCM_RIGHTS`.
