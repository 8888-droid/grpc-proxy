// ProxyHttp implementation for solana-grpc-proxy.

use crate::config::Config;
use crate::grpc::{
    build_grpc_error_header, build_grpc_error_trailers, send_grpc_error,
    GRPC_STATUS_INVALID_ARGUMENT, GRPC_STATUS_PERMISSION_DENIED,
    GRPC_STATUS_RESOURCE_EXHAUSTED,
};
use crate::protobuf::MAX_BODY_SIZE;
use crate::rules::{load_rules_from_dir, FilterRules};
use crate::sub_log::SubscriptionWriter;
use crate::validator::validate_subscribe_request;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use pingora::prelude::*;
use pingora::proxy::FailToProxy;
use pingora::upstreams::peer::ALPN;
use pingora_limits::inflight::{Guard, Inflight};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

const SUBSCRIBE_PATH: &str = "/geyser.Geyser/Subscribe";
const CLIENT_TOKEN_HEADER: &str = "x-token";

pub struct RequestCtx {
    pub client_token: String,
    #[allow(dead_code)]
    pub guard: Option<Guard>,
    /// True if we already wrote a response and the request should terminate
    pub response_sent: bool,
    /// Buffer for partial gRPC frames that span multiple DATA frames.
    /// We accumulate bytes until we have a complete gRPC message, then
    /// validate it. Every SubscribeRequest in the stream is validated —
    /// no early-exit.
    pub pending_frame: bytes::BytesMut,
    /// Per-stream churn counter: number of SubscribeRequest updates
    /// received within the current churn window.
    pub churn_count: u32,
    /// When the current churn window started (None = no updates yet).
    pub churn_window_start: Option<std::time::Instant>,
    /// Set to true by reload_rules() when this stream's token rules file was
    /// deleted. Checked on every body frame (request and response) — if
    /// set, the stream is torn down with PERMISSION_DENIED.
    pub evict_flag: Arc<AtomicBool>,
    /// True only for `/geyser.Geyser/Subscribe`. Body hooks short-circuit
    /// on `false` so non-Subscribe unary RPCs (e.g. `GetVersion`) aren't
    /// tripped by the rules-lookup logic that expects `client_token` to be set.
    pub is_subscribe: bool,
}

impl Default for RequestCtx {
    fn default() -> Self {
        Self {
            client_token: String::new(),
            guard: None,
            response_sent: false,
            pending_frame: bytes::BytesMut::new(),
            churn_count: 0,
            churn_window_start: None,
            evict_flag: Arc::new(AtomicBool::new(false)),
            is_subscribe: false,
        }
    }
}

pub type RulesMap = HashMap<String, Arc<FilterRules>>;
pub type SharedRules = Arc<ArcSwap<RulesMap>>;
/// token → list of weak refs to evict-flags of currently active sessions for
/// that token. When token rules are deleted, `reload_rules` sets each flag to
/// true; sessions see it on their next body frame and tear themselves down.
pub type EvictRegistry = Arc<Mutex<HashMap<String, Vec<Weak<AtomicBool>>>>>;

pub struct SolanaGrpcProxy {
    pub config: Config,
    rules: SharedRules,
    rules_dir: Arc<PathBuf>,
    inflight: Inflight,
    evict_registry: EvictRegistry,
    sub_writer: Option<Arc<SubscriptionWriter>>,
}

impl SolanaGrpcProxy {
    pub fn new(
        config: Config,
        sub_writer: Option<Arc<SubscriptionWriter>>,
    ) -> Result<Self, String> {
        let rules_dir = Arc::new(config.rules_dir.clone());
        let rules = load_rules_from_dir(&rules_dir)?;
        tracing::info!(
            dir = ?rules_dir,
            count = rules.len(),
            "loaded per-token grpc filter rules"
        );
        Ok(Self {
            config,
            rules: Arc::new(ArcSwap::from_pointee(rules)),
            rules_dir,
            inflight: Inflight::new(),
            evict_registry: Arc::new(Mutex::new(HashMap::new())),
            sub_writer,
        })
    }

    /// Handle to the rules map — shared with the watcher thread.
    /// Lock-free reads via ArcSwap::load() (hazard pointers).
    pub fn rules_handle(&self) -> SharedRules {
        self.rules.clone()
    }

    /// Handle to the rules directory path — shared with the watcher thread.
    pub fn rules_dir_handle(&self) -> Arc<PathBuf> {
        self.rules_dir.clone()
    }

    /// Handle to the evict registry — shared with the watcher thread so it
    /// can set eviction flags when a rules file disappears.
    pub fn evict_registry_handle(&self) -> EvictRegistry {
        self.evict_registry.clone()
    }

    fn get_rules_for_token(&self, token: &str) -> Option<Arc<FilterRules>> {
        self.rules.load().get(token).cloned()
    }

    /// Register a new session's evict-flag under its client token so
    /// reload_rules can signal teardown on file removal.
    fn register_evict_flag(&self, token: &str, flag: &Arc<AtomicBool>) {
        if let Ok(mut reg) = self.evict_registry.lock() {
            reg.entry(token.to_string())
                .or_default()
                .push(Arc::downgrade(flag));
        }
    }
}

/// Re-read the rules directory and atomically swap the map if anything changed.
/// Invoked by the watcher thread (on fs events, poll-tick, or SIGHUP).
///
/// - If the loaded map is identical to the current one → debug log, no swap
///   (hot-loop friendly — polling ticks on a stable config are free).
/// - If `load_rules_from_dir` fails (directory missing / unreadable) → warn,
///   keep the current map.
/// - Individual broken TOML files are skipped with WARN inside
///   `load_rules_from_dir` (per-file fail-soft) and don't affect the rest.
/// - For any token present in the old map but missing from the new one, every
///   active session's evict-flag is set so the next body frame tears it
///   down with PERMISSION_DENIED.
///
/// `source` is a short label ("event" / "poll" / "sighup") used in the log.
pub fn reload_rules(
    rules: &ArcSwap<RulesMap>,
    evict_registry: &Mutex<HashMap<String, Vec<Weak<AtomicBool>>>>,
    dir: &Path,
    source: &str,
) {
    match load_rules_from_dir(dir) {
        Ok(new_map) => {
            let current = rules.load();
            let current_len = current.len();
            let new_len = new_map.len();
            let unchanged = **current == new_map;

            // Compute tokens present before but not now (only if something changed).
            let removed_tokens: Vec<String> = if unchanged {
                Vec::new()
            } else {
                let new_keys: HashSet<&String> = new_map.keys().collect();
                current
                    .keys()
                    .filter(|k| !new_keys.contains(k))
                    .cloned()
                    .collect()
            };
            // Release the load Guard before the store so ArcSwap doesn't
            // keep the old Arc alive longer than necessary.
            drop(current);

            if unchanged {
                tracing::debug!(
                    "hot-reload: no change (source={source}, count={new_len})"
                );
                return;
            }
            rules.store(Arc::new(new_map));
            tracing::info!(
                "hot-reload: rules updated (source={source}, count={new_len}, was={current_len})"
            );

            // Evict active sessions for removed tokens.
            if !removed_tokens.is_empty() {
                if let Ok(mut reg) = evict_registry.lock() {
                    for token in &removed_tokens {
                        if let Some(flags) = reg.remove(token) {
                            let mut evicted = 0usize;
                            for weak in flags {
                                if let Some(flag) = weak.upgrade() {
                                    flag.store(true, Ordering::Release);
                                    evicted += 1;
                                }
                            }
                            if evicted > 0 {
                                tracing::info!(
                                    "evicted {evicted} active stream(s) for removed token"
                                );
                            }
                        }
                    }
                    // Opportunistic cleanup of dangling Weaks from other tokens
                    // whose sessions have already dropped.
                    reg.retain(|_, flags| {
                        flags.retain(|w| w.strong_count() > 0);
                        !flags.is_empty()
                    });
                }
            }
        }
        Err(e) => {
            tracing::warn!(
                "hot-reload: failed (keeping old rules) (source={source}, error={e})"
            );
        }
    }
}

/// Send a gRPC error response and return an error that aborts the request.
/// Used from within request_body_filter. The RST_STREAM to upstream is
/// emitted by our patched proxy_h2.rs when it sees the returned Err.
async fn reject_body(
    session: &mut Session,
    ctx: &mut RequestCtx,
    body: &mut Option<Bytes>,
    grpc_status: u8,
    msg: &str,
) -> Result<()> {
    let write_result = if session.response_written().is_some() {
        let trailers = build_grpc_error_trailers(grpc_status, msg)?;
        session.write_response_trailers(trailers).await
    } else {
        let header = build_grpc_error_header(grpc_status, msg)?;
        session.write_response_header(header, true).await
    };
    let _ = write_result;
    ctx.response_sent = true;
    *body = None;
    session.set_keepalive(None);
    Err(Error::because(
        ErrorType::ConnectionClosed,
        "grpc subscribe rejected",
        Error::new(ErrorType::HTTPStatus(200)),
    ))
}

/// Extract client token from the downstream request headers.
fn get_client_token(session: &Session) -> std::result::Result<String, &'static str> {
    let mut values = session
        .req_header()
        .headers
        .get_all(CLIENT_TOKEN_HEADER)
        .iter();

    let Some(value) = values.next() else {
        return Err("missing x-token header");
    };
    if values.next().is_some() {
        return Err("multiple x-token headers");
    }

    let token = value
        .to_str()
        .map_err(|_| "x-token header must be valid ASCII")?
        .trim();
    if token.is_empty() {
        return Err("empty x-token header");
    }

    Ok(token.to_string())
}

#[async_trait]
impl ProxyHttp for SolanaGrpcProxy {
    type CTX = RequestCtx;

    fn new_ctx(&self) -> Self::CTX {
        RequestCtx::default()
    }

    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<bool> {
        let path = session.req_header().uri.path();
        if path != SUBSCRIBE_PATH {
            // Non-Subscribe requests pass through to upstream as-is
            return Ok(false);
        }
        ctx.is_subscribe = true;

        let token = match get_client_token(session) {
            Ok(token) => token,
            Err(msg) => {
                tracing::warn!(reason = msg, "missing or invalid client token, rejecting");
                send_grpc_error(session, GRPC_STATUS_PERMISSION_DENIED, msg).await?;
                ctx.response_sent = true;
                return Ok(true);
            }
        };
        ctx.client_token = token.clone();

        // Check if token has rules configured
        let Some(rules) = self.get_rules_for_token(&token) else {
            tracing::warn!("no rules configured for client token, rejecting");
            send_grpc_error(
                session,
                GRPC_STATUS_PERMISSION_DENIED,
                "no subscription rules configured for this token",
            )
            .await?;
            ctx.response_sent = true;
            return Ok(true);
        };

        // Check inflight connection limit
        if rules.max_connections > 0 {
            let (guard, current) = self.inflight.incr(&token, 1);
            if current as i64 > rules.max_connections {
                tracing::warn!(
                    current,
                    max = rules.max_connections,
                    "too many concurrent connections for client token"
                );
                send_grpc_error(
                    session,
                    GRPC_STATUS_RESOURCE_EXHAUSTED,
                    &format!(
                        "too many simultaneous connections (limit: {})",
                        rules.max_connections
                    ),
                )
                .await?;
                ctx.response_sent = true;
                return Ok(true);
            }
            ctx.guard = Some(guard);
        }

        // Register this session's evict-flag so reload_rules() can signal
        // teardown if the token's rules are deleted. The flag's Arc lives
        // in ctx; registry stores only a Weak, so drop(ctx) at stream end
        // cleans up automatically.
        self.register_evict_flag(&token, &ctx.evict_flag);

        // The token is a proxy credential, not upstream application data.
        session.req_header_mut().remove_header(CLIENT_TOKEN_HEADER);

        Ok(false)
    }

    /// Hook added by our pingora fork: called after upstream TCP connect but
    /// BEFORE request headers are forwarded upstream.
    ///
    /// We used to read the body here (for grpcurl-style clients that send
    /// DATA immediately), but calling `read_request_body()` with a timeout
    /// appears to put h2::RecvStream into a state where subsequent reads
    /// in the main proxy loop don't fire, breaking streaming clients.
    ///
    /// Now this hook is a no-op stub. All validation happens in
    /// `request_body_filter` when the client actually sends DATA frames —
    /// which works for both grpcurl (sends immediately) and tonic (sends
    /// after receiving server response headers).
    async fn pre_upstream_body_filter(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<bool>
    where
        Self::CTX: Send + Sync,
    {
        Ok(false)
    }

    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        // Body hook fires for every request, but our rules/evict logic only
        // makes sense for Subscribe streams — `client_token` isn't set and no
        // evict-flag is registered for non-Subscribe RPCs, so the lookup
        // below would wrongly reject them.
        if !ctx.is_subscribe {
            return Ok(());
        }

        // Fast-path eviction check: if reload_rules() flipped our flag,
        // tear down the stream with PERMISSION_DENIED — the admin deleted
        // our token's rules while we were streaming.
        if ctx.evict_flag.load(Ordering::Acquire) {
            tracing::warn!(
                client_token_set = !ctx.client_token.is_empty(),
                "rules revoked — terminating stream (request body)"
            );
            return reject_body(
                session,
                ctx,
                body,
                GRPC_STATUS_PERMISSION_DENIED,
                "rules for this token have been revoked",
            )
            .await;
        }

        // Re-resolve rules on every body chunk. If the token is no longer in
        // the map (e.g. file removed but watcher didn't flip evict_flag yet
        // because of a race), treat it same as evict: tear down.
        let Some(rules) = self.get_rules_for_token(&ctx.client_token) else {
            tracing::warn!(
                client_token_set = !ctx.client_token.is_empty(),
                "rules gone mid-stream — terminating"
            );
            return reject_body(
                session,
                ctx,
                body,
                GRPC_STATUS_PERMISSION_DENIED,
                "rules for this token have been revoked",
            )
            .await;
        };

        let Some(buf) = body.as_ref() else {
            return Ok(());
        };
        if buf.is_empty() {
            return Ok(());
        }

        // Append the incoming chunk to the pending frame buffer. This handles
        // the case where a single SubscribeRequest is split across multiple
        // DATA frames, or multiple small SubscribeRequests arrive in one frame.
        ctx.pending_frame.extend_from_slice(buf);

        // Enforce a hard upper bound on buffered data to prevent memory abuse.
        if ctx.pending_frame.len() > MAX_BODY_SIZE * 4 {
            tracing::warn!(
                client_token_set = !ctx.client_token.is_empty(),
                size = ctx.pending_frame.len(),
                "pending frame buffer exceeded limit"
            );
            return reject_body(
                session,
                ctx,
                body,
                GRPC_STATUS_RESOURCE_EXHAUSTED,
                "grpc frame too large",
            )
            .await;
        }

        // Parse and validate every complete gRPC frame in the buffer.
        // gRPC frame format: [1 byte compressed][4 bytes length BE][N bytes protobuf]
        loop {
            if ctx.pending_frame.len() < 5 {
                break; // Incomplete header
            }
            let len = u32::from_be_bytes([
                ctx.pending_frame[1],
                ctx.pending_frame[2],
                ctx.pending_frame[3],
                ctx.pending_frame[4],
            ]) as usize;
            let total_frame_size = 5 + len;
            if ctx.pending_frame.len() < total_frame_size {
                break; // Incomplete body
            }
            if len > MAX_BODY_SIZE {
                return reject_body(
                    session,
                    ctx,
                    body,
                    GRPC_STATUS_RESOURCE_EXHAUSTED,
                    "grpc message too large",
                )
                .await;
            }

            let compressed = ctx.pending_frame[0];
            let proto_buf = ctx.pending_frame[5..total_frame_size].to_vec();

            // Reject compressed frames — we can't parse them
            if compressed != 0 {
                return reject_body(
                    session,
                    ctx,
                    body,
                    GRPC_STATUS_INVALID_ARGUMENT,
                    "compressed gRPC frames not supported",
                )
                .await;
            }

            tracing::debug!(
                client_token_set = !ctx.client_token.is_empty(),
                frame_len = len,
                end_of_stream,
                churn_max = rules.max_updates_per_window,
                churn_count = ctx.churn_count,
                "validating SubscribeRequest frame"
            );

            if let Err(msg) = validate_subscribe_request(&rules, &proto_buf) {
                tracing::warn!(
                    client_token_set = !ctx.client_token.is_empty(),
                    error = %msg,
                    "grpc subscribe filter rejected"
                );
                return reject_body(
                    session,
                    ctx,
                    body,
                    GRPC_STATUS_INVALID_ARGUMENT,
                    &msg,
                )
                .await;
            }

            // Per-stream churn protection: limit how often a client can
            // update their subscription within a fixed time window
            // (counter resets when the window expires; not a sliding window).
            if rules.max_updates_per_window > 0 {
                let now = std::time::Instant::now();
                let window = std::time::Duration::from_secs(rules.churn_window_secs.max(1) as u64);
                match ctx.churn_window_start {
                    None => {
                        ctx.churn_window_start = Some(now);
                        ctx.churn_count = 1;
                    }
                    Some(start) if now.duration_since(start) >= window => {
                        // Reset window
                        ctx.churn_window_start = Some(now);
                        ctx.churn_count = 1;
                    }
                    Some(_) => {
                        ctx.churn_count += 1;
                        if ctx.churn_count as i64 > rules.max_updates_per_window {
                            tracing::warn!(
                                client_token_set = !ctx.client_token.is_empty(),
                                count = ctx.churn_count,
                                max = rules.max_updates_per_window,
                                window_secs = rules.churn_window_secs,
                                "subscription churn limit exceeded"
                            );
                            return reject_body(
                                session,
                                ctx,
                                body,
                                GRPC_STATUS_RESOURCE_EXHAUSTED,
                                &format!(
                                    "subscription churn limit: {} updates in {}s",
                                    ctx.churn_count, rules.churn_window_secs
                                ),
                            )
                            .await;
                        }
                    }
                }
            }

            // All checks passed — best-effort audit log. Hot path is CPU-only
            // (parse + serde_json + try_send into a bounded channel); the I/O
            // runs in the sub-log-writer OS thread. On backpressure the record
            // is dropped with a tracing::warn!, never blocks the client.
            if let Some(writer) = &self.sub_writer {
                writer.log(&ctx.client_token, &proto_buf);
            }

            // Consume the validated frame from the buffer
            let _ = ctx.pending_frame.split_to(total_frame_size);
        }

        Ok(())
    }

    /// For Subscribe streams the client often sends one SubscribeRequest and
    /// then only reads — so relying on `request_body_filter` alone wouldn't
    /// detect rule revocations. Upstream streaming frames come through here
    /// thousands of times per second for Yellowstone, so we check the
    /// eviction flag on every one and tear the stream down within ~1ms of
    /// the token rules being deleted.
    fn response_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<std::time::Duration>>
    where
        Self::CTX: Send + Sync,
    {
        if !ctx.is_subscribe {
            return Ok(None);
        }
        if ctx.evict_flag.load(Ordering::Acquire) {
            tracing::warn!(
                client_token_set = !ctx.client_token.is_empty(),
                "rules revoked — terminating stream (response body)"
            );
            // Drop the upstream body, stop keepalive, return error so
            // Pingora closes the downstream h2 stream with the gRPC-style
            // trailers our fail_to_proxy will attach.
            *body = None;
            session.set_keepalive(None);
            ctx.response_sent = true;
            return Err(Error::because(
                ErrorType::ConnectionClosed,
                "rules revoked mid-stream",
                Error::new(ErrorType::HTTPStatus(200)),
            ));
        }
        Ok(None)
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let mut peer = HttpPeer::new(&self.config.upstream, false, String::new());
        peer.options.alpn = ALPN::H2;
        if let Some(t) = self.config.upstream_idle_timeout {
            peer.options.idle_timeout = Some(t);
        }
        if let Some(t) = self.config.upstream_connection_timeout {
            peer.options.connection_timeout = Some(t);
        }
        Ok(Box::new(peer))
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy
    where
        Self::CTX: Send + Sync,
    {
        // If we already sent a gRPC error response (from request_body_filter),
        // do nothing — the response is already on the wire.
        if ctx.response_sent {
            return FailToProxy {
                error_code: 0, // 0 = connection dead, don't try to write
                can_reuse_downstream: false,
            };
        }

        // For real proxy errors (upstream down, etc), send a gRPC internal error.
        let msg = format!("{}", e);
        let _ = send_grpc_error(session, crate::grpc::GRPC_STATUS_INTERNAL, &msg).await;
        FailToProxy {
            error_code: 500,
            can_reuse_downstream: false,
        }
    }
}
