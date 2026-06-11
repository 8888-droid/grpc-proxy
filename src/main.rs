mod config;
mod grpc;
mod metrics_service;
mod protobuf;
mod proxy;
mod rules;
mod sub_log;
mod validator;
mod watcher;

use clap::Parser;
use config::Config;
use metrics_service::MetricsApp;
use pingora::apps::http_app::HttpServer;
use pingora::apps::HttpServerOptions;
use pingora::listeners::tls::TlsSettings;
use pingora::prelude::*;
use pingora::services::listening::Service;
use proxy::SolanaGrpcProxy;
use std::sync::Arc;
use sub_log::SubscriptionWriter;

#[derive(Parser, Debug)]
#[command(name = "solana-grpc-proxy")]
#[command(about = "Pingora-based gRPC proxy for Yellowstone/Solana with per-token filters")]
struct Args {
    /// Path to config.toml
    #[arg(short, long, default_value = "config.toml")]
    config: String,

    /// Zero-downtime upgrade — pick up listening FDs from the old process
    /// via /tmp/pingora_upgrade.sock. Send SIGQUIT to the old process after
    /// starting this one with --upgrade. See README for the full flow.
    #[arg(long)]
    upgrade: bool,

    /// Daemonize — fork into the background and write a PID file.
    /// PID file path comes from `pid_file` in config.toml, or Pingora's
    /// default (/tmp/pingora.pid) if not set. Required for systemd
    /// Type=forking with PIDFile=.
    #[arg(long)]
    daemon: bool,
}

fn main() {
    let args = Args::parse();

    let config = match Config::load(&args.config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed to load config: {e}");
            std::process::exit(1);
        }
    };

    // Init tracing. ANSI colors disabled — clean logs for file redirect,
    // journald, grep, editors. Tradeoff: no colored levels in live terminal.
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&config.log_level));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .with_ansi(false)
        .init();

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        pid = std::process::id(),
        listen = %config.listen,
        upstream = %config.upstream,
        rules_dir = ?config.rules_dir,
        "starting solana-grpc-proxy"
    );

    // Optional subscriptions audit log. Best-effort, runs in a dedicated OS
    // thread so I/O latency never reaches the client hot path.
    let sub_writer = match &config.subscriptions_log {
        Some(path) => match SubscriptionWriter::spawn(path) {
            Ok(w) => {
                tracing::info!(path = %path.display(), "subscriptions log enabled");
                Some(Arc::new(w))
            }
            Err(e) => {
                eprintln!(
                    "failed to open subscriptions log {}: {e}",
                    path.display()
                );
                std::process::exit(1);
            }
        },
        None => None,
    };

    let proxy = match SolanaGrpcProxy::new(config.clone(), sub_writer) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("failed to init proxy: {e}");
            std::process::exit(1);
        }
    };

    // SIGHUP → force immediate rules hot-reload (Unix only).
    //
    // CRITICAL: Signals::new() installs a sigaction handler. We install it
    // here in the main thread BEFORE spawning the signal-watcher thread so
    // that SIGHUP arriving early (e.g. tty hangup when running via SSH) is
    // caught by our handler instead of the default (terminate).
    #[cfg(unix)]
    let sighup_signals = {
        use signal_hook::{consts::SIGHUP, iterator::Signals};
        Signals::new([SIGHUP]).expect("register SIGHUP handler")
    };

    // Spawn the filesystem watcher (notify + polling fallback + debounce).
    // Reacts to rules_dir changes in <300ms on local FS; polls every
    // `reload_interval` as a fallback for network mounts. Also evicts
    // active streams whose token rules file was removed.
    watcher::spawn(
        proxy.rules_dir_handle(),
        proxy.rules_handle(),
        proxy.evict_registry_handle(),
        config.reload_interval,
    );

    // SIGHUP thread: force an immediate reload. Safe to call concurrently
    // with the watcher thread — ArcSwap::store is atomic.
    #[cfg(unix)]
    {
        let rules = proxy.rules_handle();
        let dir = proxy.rules_dir_handle();
        let registry = proxy.evict_registry_handle();
        let mut signals = sighup_signals;
        std::thread::Builder::new()
            .name("sighup-handler".to_string())
            .spawn(move || {
                for _ in signals.forever() {
                    tracing::info!("SIGHUP received — forcing rules reload");
                    watcher::force_reload(&rules, &registry, dir.as_path());
                }
            })
            .expect("spawn sighup-handler thread");
    }

    // Build Pingora's Opt (surfacing --upgrade and --daemon from our CLI).
    let pingora_opt = pingora::server::configuration::Opt {
        upgrade: args.upgrade,
        daemon: args.daemon,
        ..Default::default()
    };

    // Build ServerConf — override pid_file path if configured. Otherwise
    // Pingora uses its default (/tmp/pingora.pid).
    let mut server_conf = pingora::server::configuration::ServerConf::default();
    if let Some(pid) = &config.pid_file {
        server_conf.pid_file = pid.clone();
    }

    let mut server = Server::new_with_opt_and_conf(Some(pingora_opt), server_conf);
    server.bootstrap();

    let listen_addr = config.listen.clone();
    let mut service = http_proxy_service(&server.configuration, proxy);

    // Enable h2c (HTTP/2 cleartext) — required for gRPC without TLS
    if let Some(http_logic) = service.app_logic_mut() {
        let mut http_server_options = HttpServerOptions::default();
        http_server_options.h2c = true;
        http_logic.server_options = Some(http_server_options);
    }

    // Build downstream TCP socket options (currently only TCP keepalive).
    // Without this the OS default (Linux: ~2h) leaves dead connections
    // holding their per-token inflight slot for hours after an abrupt client
    // disconnect — manifested as bogus `ResourceExhausted` for the client.
    let sock_opts = match config.tcp_socket_options() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("invalid TCP keepalive config: {e}");
            std::process::exit(1);
        }
    };
    if let Some(opts) = &sock_opts {
        if let Some(ka) = &opts.tcp_keepalive {
            tracing::info!(
                idle = ?ka.idle,
                interval = ?ka.interval,
                count = ka.count,
                "downstream TCP keepalive enabled"
            );
        }
        service.add_tcp_with_settings(&listen_addr, opts.clone());
    } else {
        service.add_tcp(&listen_addr);
    }

    // Optional TLS listener on a separate port
    if let (Some(tls_addr), Some(cert), Some(key)) =
        (&config.tls_listen, &config.tls_cert, &config.tls_key)
    {
        let mut tls_settings =
            TlsSettings::intermediate(cert, key).expect("failed to load TLS cert/key");
        tls_settings.enable_h2();
        service.add_tls_with_settings(tls_addr, sock_opts.clone(), tls_settings);
        tracing::info!(addr = %tls_addr, "TLS listener enabled");
    }

    server.add_service(service);

    // Optional metrics/health endpoint
    if let Some(metrics_addr) = config.metrics_listen.clone() {
        let metrics_app = HttpServer::new_app(MetricsApp);
        let mut metrics_service = Service::new("metrics".to_string(), metrics_app);
        metrics_service.add_tcp(&metrics_addr);
        server.add_service(metrics_service);
        tracing::info!(addr = %metrics_addr, "metrics endpoint enabled at /metrics and /health");
    }

    server.run_forever();
}
