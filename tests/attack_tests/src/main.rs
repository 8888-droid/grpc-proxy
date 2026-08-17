//! Attack test suite for solana-grpc-proxy.
//!
//! Tests various ways a malicious client might try to bypass per-client
//! SubscribeRequest filtering:
//!
//! 1. Direct rejected account → must reject
//! 2. Valid then update to rejected (subscription update attack)
//! 3. Delayed subscribe (connect → wait 60s → send rejected)
//! 4. Empty initial frame then rejected (false first frame)
//! 5. Multiple rapid Subscribes on same stream
//! 6. Churn limit must reject rapid updates
//! 7. Missing client token must not authorize
//! 8. Strict reject-path smoke: rejected account + churn must return errors
//!
//! Usage:
//!   cargo run -- --endpoint http://104.204.140.68:80 \
//!                --token client-a-secret-token \
//!                --rejected pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA \
//!                --allowed J6wg7WSJcvZeBpbwgXAkVyCQS2R2TxdEbcsNCzdqxzYJ

use anyhow::{bail, Result};
use clap::{Parser, ValueEnum};
use futures::StreamExt;
use std::collections::HashMap;
use std::time::Duration;
use tonic::metadata::{Ascii, MetadataValue};
use tonic::service::interceptor::InterceptedService;
use tonic::service::Interceptor;
use tonic::transport::{Channel, Endpoint};
use tonic::Code;
use yellowstone_grpc_proto::geyser::{
    geyser_client::GeyserClient, CommitmentLevel, SubscribeRequest,
    SubscribeRequestFilterTransactions,
};

#[derive(Parser, Debug)]
struct Args {
    /// Proxy endpoint, e.g. http://104.204.140.68:80
    #[arg(long)]
    endpoint: String,

    /// Account that MUST be rejected by proxy rules
    #[arg(long)]
    rejected: String,

    /// Account that must be allowed
    #[arg(long)]
    allowed: String,

    /// Client token authorized by proxy rules
    #[arg(long)]
    token: Option<String>,

    /// Metadata header used for the token
    #[arg(long, value_enum, default_value = "x-token")]
    auth_header: AuthHeader,

    /// Number of the test to run; 0 = all
    #[arg(long, default_value_t = 0)]
    test: usize,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum AuthHeader {
    XToken,
    Bearer,
}

#[derive(Clone)]
struct TokenInterceptor {
    token: Option<MetadataValue<Ascii>>,
    auth_header: AuthHeader,
}

impl Interceptor for TokenInterceptor {
    fn call(
        &mut self,
        mut req: tonic::Request<()>,
    ) -> std::result::Result<tonic::Request<()>, tonic::Status> {
        if let Some(token) = &self.token {
            match self.auth_header {
                AuthHeader::XToken => {
                    req.metadata_mut().insert("x-token", token.clone());
                }
                AuthHeader::Bearer => {
                    req.metadata_mut().insert("authorization", token.clone());
                }
            }
        }
        Ok(req)
    }
}

type TestClient = GeyserClient<InterceptedService<Channel, TokenInterceptor>>;

async fn connect_client_with_token(args: &Args, token: Option<&str>) -> Result<TestClient> {
    let token = token
        .map(|token| match args.auth_header {
            AuthHeader::XToken => MetadataValue::try_from(token.to_string()),
            AuthHeader::Bearer => MetadataValue::try_from(format!("Bearer {token}")),
        })
        .transpose()?;
    let channel = Endpoint::from_shared(args.endpoint.clone())?
        .connect()
        .await?;
    Ok(GeyserClient::with_interceptor(
        channel,
        TokenInterceptor {
            token,
            auth_header: args.auth_header.clone(),
        },
    ))
}

async fn connect_client(args: &Args) -> Result<TestClient> {
    connect_client_with_token(args, args.token.as_deref()).await
}

fn make_request(account_include: Vec<String>) -> SubscribeRequest {
    let mut transactions = HashMap::new();
    transactions.insert(
        "test".to_string(),
        SubscribeRequestFilterTransactions {
            account_include,
            account_exclude: vec![],
            account_required: vec![],
            ..Default::default()
        },
    );
    SubscribeRequest {
        transactions,
        commitment: Some(CommitmentLevel::Processed as i32),
        ..Default::default()
    }
}

async fn test_1_direct_rejected(args: &Args) -> Result<()> {
    println!("\n=== Test 1: Direct rejected account ===");
    let mut client = connect_client(args).await?;
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tx.send(make_request(vec![args.rejected.clone()])).await?;
    let req = tokio_stream::wrappers::ReceiverStream::new(rx);

    match client.subscribe(req).await {
        Ok(mut resp) => {
            let stream = resp.get_mut();
            match tokio::time::timeout(Duration::from_secs(3), stream.next()).await {
                Ok(Some(Ok(msg))) => {
                    println!(
                        "  ❌ FAIL: received message: {:?}",
                        msg.update_oneof.is_some()
                    );
                }
                Ok(Some(Err(status))) => {
                    println!(
                        "  ✅ PASS: stream rejected — code={:?} msg={}",
                        status.code(),
                        status.message()
                    );
                }
                Ok(None) => {
                    println!("  ✅ PASS: stream closed immediately");
                }
                Err(_) => {
                    println!("  ❌ FAIL: timeout waiting for reject");
                }
            }
        }
        Err(status) => {
            println!(
                "  ✅ PASS: subscribe() failed — code={:?} msg={}",
                status.code(),
                status.message()
            );
        }
    }
    Ok(())
}

async fn test_2_update_to_rejected(args: &Args) -> Result<()> {
    println!("\n=== Test 2: Valid first, then update to rejected ===");
    let mut client = connect_client(args).await?;
    let (tx, rx) = tokio::sync::mpsc::channel(8);

    // First: valid request
    tx.send(make_request(vec![args.allowed.clone()])).await?;

    let req = tokio_stream::wrappers::ReceiverStream::new(rx);
    let mut resp = client.subscribe(req).await?;
    let stream = resp.get_mut();

    // Wait 2 seconds, then send update with rejected account
    tokio::time::sleep(Duration::from_secs(2)).await;
    println!("  -> sending update with rejected account");
    tx.send(make_request(vec![args.rejected.clone()])).await?;

    // Read messages for 5 seconds
    let start = std::time::Instant::now();
    let mut got_reject = false;
    let mut msg_count = 0;
    while start.elapsed() < Duration::from_secs(5) {
        match tokio::time::timeout(Duration::from_millis(500), stream.next()).await {
            Ok(Some(Ok(_))) => msg_count += 1,
            Ok(Some(Err(status))) => {
                println!(
                    "  ✅ PASS after update: code={:?} msg={}",
                    status.code(),
                    status.message()
                );
                got_reject = true;
                break;
            }
            Ok(None) => {
                println!("  ✅ PASS: stream closed after update (msgs before close: {msg_count})");
                got_reject = true;
                break;
            }
            Err(_) => continue,
        }
    }
    if !got_reject {
        println!(
            "  ❌ FAIL: update to rejected account was NOT blocked ({msg_count} msgs received)"
        );
    }
    Ok(())
}

async fn test_3_delayed_subscribe(args: &Args) -> Result<()> {
    println!("\n=== Test 3: Connect, wait 30s, then send rejected ===");
    let mut client = connect_client(args).await?;
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    let req = tokio_stream::wrappers::ReceiverStream::new(rx);

    let mut resp = client.subscribe(req).await?;
    let stream = resp.get_mut();

    println!("  -> waiting 30 seconds before sending");
    tokio::time::sleep(Duration::from_secs(30)).await;

    println!("  -> sending rejected SubscribeRequest");
    tx.send(make_request(vec![args.rejected.clone()])).await?;

    // Loop through messages until we get a reject or a transaction.
    // Pings are expected and ignored.
    let start = std::time::Instant::now();
    let mut got_reject = false;
    let mut got_tx = false;
    while start.elapsed() < Duration::from_secs(10) {
        match tokio::time::timeout(Duration::from_secs(2), stream.next()).await {
            Ok(Some(Ok(msg))) => {
                use yellowstone_grpc_proto::geyser::subscribe_update::UpdateOneof;
                match msg.update_oneof {
                    Some(UpdateOneof::Ping(_)) | Some(UpdateOneof::Pong(_)) => continue,
                    Some(UpdateOneof::Transaction(_)) => {
                        got_tx = true;
                        break;
                    }
                    _ => continue,
                }
            }
            Ok(Some(Err(status))) => {
                println!(
                    "  ✅ PASS: code={:?} msg={}",
                    status.code(),
                    status.message()
                );
                got_reject = true;
                break;
            }
            Ok(None) => {
                println!("  ✅ PASS: stream closed");
                got_reject = true;
                break;
            }
            Err(_) => continue,
        }
    }
    if got_tx {
        println!("  ❌ FAIL: received transaction after delayed rejected");
    } else if !got_reject {
        println!("  ❌ FAIL: timeout — delayed rejected was not blocked");
    }
    Ok(())
}

async fn test_4_empty_then_rejected(args: &Args) -> Result<()> {
    println!("\n=== Test 4: Empty first request, then rejected ===");
    let mut client = connect_client(args).await?;
    let (tx, rx) = tokio::sync::mpsc::channel(8);

    // Send empty SubscribeRequest (no filters)
    tx.send(SubscribeRequest::default()).await?;

    let req = tokio_stream::wrappers::ReceiverStream::new(rx);
    let mut resp = client.subscribe(req).await?;
    let stream = resp.get_mut();

    tokio::time::sleep(Duration::from_secs(1)).await;

    // Send rejected one
    println!("  -> sending rejected after empty");
    tx.send(make_request(vec![args.rejected.clone()])).await?;

    let mut got_reject = false;
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        match tokio::time::timeout(Duration::from_millis(500), stream.next()).await {
            Ok(Some(Ok(msg))) => {
                if let Some(
                    yellowstone_grpc_proto::geyser::subscribe_update::UpdateOneof::Transaction(_),
                ) = msg.update_oneof
                {
                    println!("  ❌ FAIL: received transaction data with rejected filter");
                    break;
                }
            }
            Ok(Some(Err(status))) => {
                println!(
                    "  ✅ PASS: code={:?} msg={}",
                    status.code(),
                    status.message()
                );
                got_reject = true;
                break;
            }
            Ok(None) => {
                println!("  ✅ PASS: stream closed");
                got_reject = true;
                break;
            }
            Err(_) => continue,
        }
    }
    if !got_reject {
        println!("  ❌ FAIL: no reject received");
    }
    Ok(())
}

async fn test_6_churn_attack(args: &Args) -> Result<()> {
    println!("\n=== Test 6: Rapid subscription updates (churn attack) ===");
    let mut client = connect_client(args).await?;
    let (tx, rx) = tokio::sync::mpsc::channel(64);

    // Send first valid request
    tx.send(make_request(vec![args.allowed.clone()])).await?;

    let req = tokio_stream::wrappers::ReceiverStream::new(rx);
    let mut resp = client.subscribe(req).await?;
    let stream = resp.get_mut();

    // Spawn a concurrent sender task so we can listen to the stream
    // in parallel and catch the reject as soon as it arrives.
    let allowed = args.allowed.clone();
    let sender = tokio::spawn(async move {
        for _ in 0..30 {
            if tx.send(make_request(vec![allowed.clone()])).await.is_err() {
                break; // receiver closed
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    println!("  -> sending 30 rapid SubscribeRequest updates (concurrent)");

    // Listen for reject while sender is running
    let mut got_reject = false;
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(8) {
        match tokio::time::timeout(Duration::from_millis(200), stream.next()).await {
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(status))) => {
                if status.code() == Code::ResourceExhausted {
                    println!("  ✅ PASS: churn limit enforced — {}", status.message());
                } else {
                    println!(
                        "  ⚠  rejected with unexpected code {:?}: {}",
                        status.code(),
                        status.message()
                    );
                }
                got_reject = true;
                break;
            }
            Ok(None) => {
                println!("  ✅ PASS: stream closed");
                got_reject = true;
                break;
            }
            Err(_) => continue,
        }
    }
    let _ = sender.await;
    if !got_reject {
        println!(
            "  ⚠  no reject after 30 rapid updates — churn protection may be disabled in rules"
        );
    }
    Ok(())
}

async fn test_7_missing_token_does_not_authorize(args: &Args) -> Result<()> {
    println!("\n=== Test 7: Missing client token must not authorize ===");
    let mut client = connect_client_with_token(args, None).await?;

    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tx.send(make_request(vec![args.allowed.clone()])).await?;
    let req = tokio_stream::wrappers::ReceiverStream::new(rx);

    match client.subscribe(req).await {
        Ok(mut resp) => {
            let stream = resp.get_mut();
            match tokio::time::timeout(Duration::from_secs(3), stream.next()).await {
                Ok(Some(Err(status))) if status.code() == Code::PermissionDenied => {
                    println!(
                        "  ✅ PASS: missing client token rejected — code={:?} msg={}",
                        status.code(),
                        status.message()
                    );
                }
                Ok(Some(Err(status))) => {
                    println!(
                        "  ⚠  rejected with unexpected code {:?}: {}",
                        status.code(),
                        status.message()
                    );
                }
                Ok(Some(Ok(_))) => {
                    println!(
                        "  ❌ FAIL: missing client token appears to have authorized the request"
                    );
                }
                Ok(None) => {
                    println!("  ✅ PASS: stream closed without authorizing missing client token");
                }
                Err(_) => {
                    println!("  ⚠  timeout waiting for result; check server logs");
                }
            }
        }
        Err(status) if status.code() == Code::PermissionDenied => {
            println!(
                "  ✅ PASS: subscribe() rejected missing client token — code={:?} msg={}",
                status.code(),
                status.message()
            );
        }
        Err(status) => {
            println!(
                "  ⚠  subscribe() failed with unexpected code {:?}: {}",
                status.code(),
                status.message()
            );
        }
    }

    Ok(())
}

async fn expect_rejected_account(args: &Args) -> Result<()> {
    let mut client = connect_client(args).await?;
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tx.send(make_request(vec![args.rejected.clone()])).await?;
    drop(tx);
    let req = tokio_stream::wrappers::ReceiverStream::new(rx);

    match client.subscribe(req).await {
        Err(status) if status.code() == Code::InvalidArgument => {
            println!(
                "  ✅ rejected account failed at subscribe(): code={:?} msg={}",
                status.code(),
                status.message()
            );
            Ok(())
        }
        Err(status) => bail!(
            "rejected account returned unexpected subscribe() error: code={:?} msg={}",
            status.code(),
            status.message()
        ),
        Ok(mut resp) => {
            let stream = resp.get_mut();
            match tokio::time::timeout(Duration::from_secs(5), stream.next()).await {
                Ok(Some(Err(status))) if status.code() == Code::InvalidArgument => {
                    println!(
                        "  ✅ rejected account failed on stream: code={:?} msg={}",
                        status.code(),
                        status.message()
                    );
                    Ok(())
                }
                Ok(Some(Err(status))) => bail!(
                    "rejected account returned unexpected stream error: code={:?} msg={}",
                    status.code(),
                    status.message()
                ),
                Ok(Some(Ok(msg))) => bail!(
                    "rejected account was accepted; received update={:?}",
                    msg.update_oneof.is_some()
                ),
                Ok(None) => bail!("rejected account stream closed without gRPC error"),
                Err(_) => bail!("timeout waiting for rejected account error"),
            }
        }
    }
}

async fn expect_churn_reject(args: &Args) -> Result<()> {
    let mut client = connect_client(args).await?;
    let (tx, rx) = tokio::sync::mpsc::channel(64);

    tx.send(make_request(vec![args.allowed.clone()])).await?;

    let req = tokio_stream::wrappers::ReceiverStream::new(rx);
    let mut resp = client.subscribe(req).await?;
    let stream = resp.get_mut();

    let allowed = args.allowed.clone();
    let sender = tokio::spawn(async move {
        for _ in 0..30 {
            if tx.send(make_request(vec![allowed.clone()])).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        match tokio::time::timeout(Duration::from_millis(250), stream.next()).await {
            Ok(Some(Err(status))) if status.code() == Code::ResourceExhausted => {
                let _ = sender.await;
                println!(
                    "  ✅ churn rejected: code={:?} msg={}",
                    status.code(),
                    status.message()
                );
                return Ok(());
            }
            Ok(Some(Err(status))) => {
                let _ = sender.await;
                bail!(
                    "churn returned unexpected stream error: code={:?} msg={}",
                    status.code(),
                    status.message()
                );
            }
            Ok(Some(Ok(_))) => continue,
            Ok(None) => {
                let _ = sender.await;
                bail!("churn stream closed without RESOURCE_EXHAUSTED");
            }
            Err(_) => continue,
        }
    }

    let _ = sender.await;
    bail!("timeout waiting for churn RESOURCE_EXHAUSTED; is [churn].max_updates below 30?");
}

async fn test_8_strict_reject_path(args: &Args) -> Result<()> {
    println!("\n=== Test 8: Strict reject-path smoke ===");
    expect_rejected_account(args).await?;
    expect_churn_reject(args).await?;
    println!("  ✅ PASS: reject path returned expected gRPC errors");
    Ok(())
}

async fn test_5_valid_allowed(args: &Args) -> Result<()> {
    println!("\n=== Test 5: Valid subscription (should work) ===");
    let mut client = connect_client(args).await?;
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tx.send(make_request(vec![args.allowed.clone()])).await?;

    let req = tokio_stream::wrappers::ReceiverStream::new(rx);
    let mut resp = client.subscribe(req).await?;
    let stream = resp.get_mut();

    let mut tx_count = 0;
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        match tokio::time::timeout(Duration::from_secs(2), stream.next()).await {
            Ok(Some(Ok(msg))) => {
                if let Some(
                    yellowstone_grpc_proto::geyser::subscribe_update::UpdateOneof::Transaction(_),
                ) = msg.update_oneof
                {
                    tx_count += 1;
                }
            }
            Ok(Some(Err(status))) => {
                println!("  ❌ FAIL: valid request rejected — {:?}", status);
                return Ok(());
            }
            Ok(None) => break,
            Err(_) => continue,
        }
    }
    if tx_count > 0 {
        println!("  ✅ PASS: received {tx_count} transactions");
    } else {
        println!("  ⚠  got 0 transactions in 10s (may be normal if account is idle)");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = Args::parse();
    if args.token.is_none() {
        args.token = std::env::var("GRPC_PROXY_TEST_TOKEN").ok();
    }
    println!("Target: {}", args.endpoint);
    println!(
        "Token: {}",
        if args.token.is_some() {
            "configured"
        } else {
            "missing"
        }
    );
    println!("Rejected account: {}", args.rejected);
    println!("Allowed account: {}", args.allowed);

    let run_all = args.test == 0;
    if args.token.is_none() && (run_all || args.test != 7) {
        println!("  ⚠  --token is required for tests that should reach rule validation");
    }

    if run_all || args.test == 1 {
        if let Err(e) = test_1_direct_rejected(&args).await {
            println!("  test 1 errored: {e:#}");
        }
    }
    if run_all || args.test == 2 {
        if let Err(e) = test_2_update_to_rejected(&args).await {
            println!("  test 2 errored: {e:#}");
        }
    }
    if run_all || args.test == 3 {
        if let Err(e) = test_3_delayed_subscribe(&args).await {
            println!("  test 3 errored: {e:#}");
        }
    }
    if run_all || args.test == 4 {
        if let Err(e) = test_4_empty_then_rejected(&args).await {
            println!("  test 4 errored: {e:#}");
        }
    }
    if run_all || args.test == 5 {
        if let Err(e) = test_5_valid_allowed(&args).await {
            println!("  test 5 errored: {e:#}");
        }
    }
    if run_all || args.test == 6 {
        if let Err(e) = test_6_churn_attack(&args).await {
            println!("  test 6 errored: {e:#}");
        }
    }
    if run_all || args.test == 7 {
        if let Err(e) = test_7_missing_token_does_not_authorize(&args).await {
            println!("  test 7 errored: {e:#}");
        }
    }
    if run_all || args.test == 8 {
        test_8_strict_reject_path(&args).await?;
    }

    Ok(())
}
