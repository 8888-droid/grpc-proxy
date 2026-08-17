// Main proxy configuration loaded from TOML.

use pingora::listeners::TcpSocketOptions;
use pingora::protocols::TcpKeepalive;
use serde::{Deserialize, Deserializer};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct Config {
    /// Address to listen on (e.g. "0.0.0.0:10000")
    pub listen: String,

    /// Optional address for /metrics and /health endpoint
    /// (e.g. "127.0.0.1:9090"). If unset, metrics service is disabled.
    #[serde(default)]
    pub metrics_listen: Option<String>,

    /// Upstream Yellowstone gRPC address (e.g. "127.0.0.1:11000")
    pub upstream: String,

    /// Directory with versioned per-client rule files and legacy <IP>.toml files
    pub rules_dir: PathBuf,

    /// How often to reload rules from disk
    #[serde(
        default = "default_reload_interval",
        deserialize_with = "deserialize_duration"
    )]
    pub reload_interval: Duration,

    /// Log level (e.g. "info", "warn", "debug")
    #[serde(default = "default_log_level")]
    pub log_level: String,

    /// Upstream idle timeout
    #[serde(default, deserialize_with = "deserialize_opt_duration")]
    pub upstream_idle_timeout: Option<Duration>,

    /// Upstream connection timeout
    #[serde(default, deserialize_with = "deserialize_opt_duration")]
    pub upstream_connection_timeout: Option<Duration>,

    /// TCP keepalive idle time
    #[serde(default, deserialize_with = "deserialize_opt_duration")]
    pub tcp_keepalive_idle: Option<Duration>,

    /// TCP keepalive probe interval
    #[serde(default, deserialize_with = "deserialize_opt_duration")]
    pub tcp_keepalive_interval: Option<Duration>,

    /// TCP keepalive probe count
    #[serde(default)]
    pub tcp_keepalive_count: Option<usize>,

    /// Optional TLS listener address (e.g. "0.0.0.0:10443").
    /// When set together with tls_cert and tls_key, the proxy will
    /// accept HTTPS connections on this address in addition to the
    /// plain HTTP listener on `listen`.
    #[serde(default)]
    pub tls_listen: Option<String>,

    /// Path to TLS certificate (PEM)
    #[serde(default)]
    pub tls_cert: Option<String>,

    /// Path to TLS private key (PEM)
    #[serde(default)]
    pub tls_key: Option<String>,

    /// Path to the PID file when running with --daemon (default
    /// Pingora value: "/tmp/pingora.pid"). Used by systemd units to track
    /// the MainPID across graceful upgrades.
    #[serde(default)]
    pub pid_file: Option<String>,

    /// Path to subscriptions audit log file (JSON Lines, append-only).
    /// One record is written per successfully validated SubscribeRequest
    /// (after connection-limit, validation, and churn checks pass).
    /// If unset, subscription logging is disabled.
    #[serde(default)]
    pub subscriptions_log: Option<PathBuf>,
}

fn default_reload_interval() -> Duration {
    Duration::from_secs(30)
}

fn default_log_level() -> String {
    "info".to_string()
}

fn deserialize_duration<'de, D>(d: D) -> Result<Duration, D::Error>
where
    D: Deserializer<'de>,
{
    let s = String::deserialize(d)?;
    humantime::parse_duration(&s).map_err(serde::de::Error::custom)
}

fn deserialize_opt_duration<'de, D>(d: D) -> Result<Option<Duration>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt: Option<String> = Option::deserialize(d)?;
    match opt {
        Some(s) => humantime::parse_duration(&s)
            .map(Some)
            .map_err(serde::de::Error::custom),
        None => Ok(None),
    }
}

impl Config {
    pub fn load(path: &str) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read config {path}: {e}"))?;
        toml::from_str(&content).map_err(|e| format!("failed to parse config: {e}"))
    }

    /// Build TcpSocketOptions from the `tcp_keepalive_*` fields.
    ///
    /// Returns `Ok(None)` if none of the three fields are set (no-op — OS default,
    /// which on Linux is `tcp_keepalive_time=7200s`, ~2h to detect a dead peer).
    /// Returns `Ok(Some(_))` only when ALL THREE are set together. Fails loud on
    /// partial configuration to avoid silent half-config drift.
    pub fn tcp_socket_options(&self) -> Result<Option<TcpSocketOptions>, String> {
        match (
            self.tcp_keepalive_idle,
            self.tcp_keepalive_interval,
            self.tcp_keepalive_count,
        ) {
            (None, None, None) => Ok(None),
            (Some(idle), Some(interval), Some(count)) => {
                let mut opts = TcpSocketOptions::default();
                opts.tcp_keepalive = Some(TcpKeepalive {
                    idle,
                    interval,
                    count,
                    #[cfg(target_os = "linux")]
                    user_timeout: idle.saturating_add(interval.saturating_mul(count as u32)),
                });
                Ok(Some(opts))
            }
            _ => Err("tcp_keepalive_* must be all set or all unset \
                 (tcp_keepalive_idle, tcp_keepalive_interval, tcp_keepalive_count)"
                .into()),
        }
    }
}
