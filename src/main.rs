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

    // SIGHUP → force rules hot-reload (Unix only).
    //
    // CRITICAL: Signals::new() installs a sigaction handler. We MUST install
    // it here in the main thread, BEFORE server.run_forever() starts. If we
    // deferred it to a spawned thread, a SIGHUP arriving before the thread
    // had a chance to run would hit the default action (terminate) and
    // kill the process — this was observed when running via SSH where tty
    // hangup fires early.
    //
    // signal-hook uses sigaction — the handler is process-global, so
    // registering here protects the whole process immediately.
    #[cfg(unix)]
    {
        use signal_hook::{consts::SIGHUP, iterator::Signals};
        let signals = Signals::new([SIGHUP]).expect("register SIGHUP handler");
        let reload_trigger = proxy.last_reload_handle();
        std::thread::Builder::new()
            .name("sighup-handler".to_string())
            .spawn(move || {
                use std::sync::atomic::Ordering;
                let mut signals = signals;
                for _ in signals.forever() {
                    tracing::info!("SIGHUP received — forcing rules hot-reload");
                    reload_trigger.store(0, Ordering::Release);
                }
            })
            .expect("spawn sighup-handler thread");
    }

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
