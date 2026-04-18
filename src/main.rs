mod config;
mod grpc;
mod metrics_service;
mod protobuf;
mod proxy;
mod rules;
mod validator;

use clap::Parser;
use config::Config;
use metrics_service::MetricsApp;
use pingora::apps::http_app::HttpServer;
use pingora::apps::HttpServerOptions;
use pingora::prelude::*;
use pingora::services::listening::Service;
use proxy::SolanaGrpcProxy;

#[derive(Parser, Debug)]
#[command(name = "solana-grpc-proxy")]
#[command(about = "Pingora-based gRPC proxy for Yellowstone/Solana with per-IP filters")]
struct Args {
    /// Path to config.toml
    #[arg(short, long, default_value = "config.toml")]
    config: String,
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

    // Init tracing
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&config.log_level));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .init();

    tracing::info!(
        listen = %config.listen,
        upstream = %config.upstream,
        rules_dir = ?config.rules_dir,
        "starting solana-grpc-proxy"
    );

    let proxy = match SolanaGrpcProxy::new(config.clone()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("failed to init proxy: {e}");
            std::process::exit(1);
        }
    };

    // SIGHUP → trigger immediate rules hot-reload (Unix only).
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

    // Background hot-reload: a dedicated thread re-reads rules_dir every
    // `reload_interval` *regardless of traffic*. SIGHUP wakes it up early.
    //
    // Channel bound = 1: if a trigger is already queued, drop extras — one
    // reload covers any number of pending signals.
    let (reload_tx, reload_rx) = std::sync::mpsc::sync_channel::<()>(1);
    {
        let rules = proxy.rules_handle();
        let dir = proxy.rules_dir_handle();
        let interval = config.reload_interval;
        std::thread::Builder::new()
            .name("rules-reloader".to_string())
            .spawn(move || {
                loop {
                    match reload_rx.recv_timeout(interval) {
                        Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                            proxy::reload_rules(&rules, &dir);
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .expect("spawn rules-reloader thread");
    }

    #[cfg(unix)]
    {
        let tx = reload_tx.clone();
        let mut signals = sighup_signals;
        std::thread::Builder::new()
            .name("sighup-handler".to_string())
            .spawn(move || {
                for _ in signals.forever() {
                    tracing::info!("SIGHUP received — triggering rules reload");
                    let _ = tx.try_send(()); // non-blocking: drop if already queued
                }
            })
            .expect("spawn sighup-handler thread");
    }

    // reload_tx is kept alive implicitly — the sighup thread owns a clone,
    // and the original binds for the program lifetime. Drop would cause the
    // reloader to exit on Disconnected.
    let _reload_tx = reload_tx;

    let mut server = Server::new(None).expect("create pingora server");
    server.bootstrap();

    let listen_addr = config.listen.clone();
    let mut service = http_proxy_service(&server.configuration, proxy);

    // Enable h2c (HTTP/2 cleartext) — required for gRPC without TLS
    if let Some(http_logic) = service.app_logic_mut() {
        let mut http_server_options = HttpServerOptions::default();
        http_server_options.h2c = true;
        http_logic.server_options = Some(http_server_options);
    }

    service.add_tcp(&listen_addr);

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
