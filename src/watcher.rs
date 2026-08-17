//! Hot-reload for per-client access/filter TOML files.
//!
//! Hybrid event-driven + polling watcher:
//! - **Event-driven** via `notify` — sub-second reaction on local filesystems
//!   (inotify/FSEvents/ReadDirectoryChangesW).
//! - **Polling fallback** every `POLL_INTERVAL` as a safety net for network
//!   mounts (NFS / SMB / WSL cross-mount) where fs events don't propagate.
//! - **Debounce** of `DEBOUNCE` coalesces editor rename/replace storms
//!   (vim swap+rename, VSCode temp-file flow) into a single reload.
//!
//! Change detection: after loading, the new map is compared to the currently
//! installed one (derived `PartialEq` on `FilterRules`). A swap via
//! `ArcSwap::store` happens only when something actually changed — polling
//! ticks never thrash memory on a stable config.
//!
//! On parse errors the old map is kept and a single WARN is logged — a broken
//! TOML must never take the proxy down. Per-file errors are already handled
//! inside `rules::load_rules_from_dir`.

use arc_swap::ArcSwap;
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::proxy::{reload_rules, EvictRegistry};
use crate::rules::RulesCatalog;

/// How long to keep draining further events after the first one before
/// committing the reload — coalesces editor rename/replace bursts.
const DEBOUNCE: Duration = Duration::from_millis(300);

/// Spawn a dedicated OS thread that watches `dir` and re-loads `target`
/// whenever the directory contents change, plus a periodic poll as a
/// fallback for filesystems that don't deliver events reliably.
///
/// `poll_interval` comes from `config.reload_interval` — controls how often
/// the watcher falls back to re-reading the directory when no fs event
/// fires (useful for NFS / SMB / WSL cross-mount).
pub fn spawn(
    dir: Arc<PathBuf>,
    target: Arc<ArcSwap<RulesCatalog>>,
    evict_registry: EvictRegistry,
    poll_interval: Duration,
) {
    thread::Builder::new()
        .name("rules-watcher".into())
        .spawn(move || run(dir, target, evict_registry, poll_interval))
        .expect("spawn rules-watcher thread");
}

fn run(
    dir: Arc<PathBuf>,
    target: Arc<ArcSwap<RulesCatalog>>,
    evict_registry: EvictRegistry,
    poll_interval: Duration,
) {
    let (tx, rx) = mpsc::channel::<notify::Result<notify::Event>>();

    let mut watcher: RecommendedWatcher = match notify::recommended_watcher(tx) {
        Ok(w) => w,
        Err(e) => {
            tracing::error!(error = %e, "hot-reload disabled: cannot create watcher");
            return;
        }
    };
    if let Err(e) = watcher.watch(dir.as_path(), RecursiveMode::NonRecursive) {
        tracing::error!(
            dir = %dir.display(),
            error = %e,
            "hot-reload disabled: cannot watch directory"
        );
        return;
    }
    tracing::info!(
        dir = %dir.display(),
        debounce_ms = DEBOUNCE.as_millis() as u64,
        poll_interval_s = poll_interval.as_secs(),
        "hot-reload watcher started"
    );

    loop {
        match rx.recv_timeout(poll_interval) {
            Ok(Ok(ev)) => {
                if !is_interesting(&ev.kind) {
                    continue;
                }
                drain_debounce(&rx);
                reload_rules(&target, &evict_registry, dir.as_path(), "event");
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "watcher error");
            }
            Err(RecvTimeoutError::Timeout) => {
                reload_rules(&target, &evict_registry, dir.as_path(), "poll");
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// Drain any further events arriving within `DEBOUNCE` to coalesce editor
/// rename/replace storms into a single reload.
fn drain_debounce(rx: &mpsc::Receiver<notify::Result<notify::Event>>) {
    let deadline = Instant::now() + DEBOUNCE;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match rx.recv_timeout(remaining) {
            Ok(_) => continue,
            Err(_) => break,
        }
    }
}

fn is_interesting(kind: &EventKind) -> bool {
    matches!(
        kind,
        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
    )
}

/// Immediate reload trigger for SIGHUP or other out-of-band sources.
/// Called directly from the SIGHUP thread — no channel needed because
/// `ArcSwap::store` is atomic and reload_rules is safe to call from any
/// thread concurrently.
pub fn force_reload(rules: &ArcSwap<RulesCatalog>, evict_registry: &EvictRegistry, dir: &Path) {
    reload_rules(rules, evict_registry, dir, "sighup");
}
