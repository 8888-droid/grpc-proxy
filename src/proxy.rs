// ProxyHttp implementation for solana-grpc-proxy.

use crate::access::AccessMode;
use crate::config::Config;
use crate::grpc::{
    build_grpc_error_header, build_grpc_error_trailers, send_grpc_error,
    GRPC_STATUS_INVALID_ARGUMENT, GRPC_STATUS_PERMISSION_DENIED, GRPC_STATUS_RESOURCE_EXHAUSTED,
};
use crate::protobuf::MAX_BODY_SIZE;
use crate::rules::{load_rules_from_dir, ClientRule, RulesCatalog};
use crate::sub_log::SubscriptionWriter;
use crate::validator::{validate_subscribe_request, SubscriptionUsage};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use http::header::AUTHORIZATION;
use http::HeaderMap;
use pingora::prelude::*;
use pingora::protocols::l4::socket::SocketAddr;
use pingora::proxy::FailToProxy;
use pingora::upstreams::peer::ALPN;
use pingora_limits::inflight::{Guard, Inflight};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

const SUBSCRIBE_PATH: &str = "/geyser.Geyser/Subscribe";
const CLIENT_TOKEN_HEADER: &str = "x-token";

pub struct RequestCtx {
    pub client_id: String,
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
    /// Set to true by reload_rules() when this stream's access policy/filter
    /// changes or its authenticating token is revoked.
    pub evict_flag: Arc<AtomicBool>,
    /// True only for `/geyser.Geyser/Subscribe`. Body hooks short-circuit
    /// on `false` so non-Subscribe unary RPCs (e.g. `GetVersion`) aren't
    /// tripped by the rules-lookup logic that expects `client_id` to be set.
    pub is_subscribe: bool,
    /// Per-client aggregate accounting slot for this Subscribe stream. A
    /// replacement SubscribeRequest overwrites this slot; dropping the stream
    /// removes it from the client's total.
    usage_guard: Option<ClientUsageGuard>,
}

impl Default for RequestCtx {
    fn default() -> Self {
        Self {
            client_id: String::new(),
            guard: None,
            response_sent: false,
            pending_frame: bytes::BytesMut::new(),
            churn_count: 0,
            churn_window_start: None,
            evict_flag: Arc::new(AtomicBool::new(false)),
            is_subscribe: false,
            usage_guard: None,
        }
    }
}

pub type SharedRules = Arc<ArcSwap<RulesCatalog>>;

pub(crate) struct ActiveSession {
    token: Option<String>,
    flag: Weak<AtomicBool>,
}

/// Stable client id → active Subscribe streams. The optional plaintext token
/// exists only in process memory so a revoke can evict precisely the affected
/// streams; it is never formatted or exposed.
pub(crate) type EvictRegistry = Arc<Mutex<HashMap<String, Vec<ActiveSession>>>>;

#[derive(Default)]
struct ClientUsageRegistry {
    next_stream_id: AtomicU64,
    streams: Mutex<HashMap<String, HashMap<u64, SubscriptionUsage>>>,
}

impl ClientUsageRegistry {
    fn register(self: &Arc<Self>, client_id: &str) -> ClientUsageGuard {
        ClientUsageGuard {
            registry: self.clone(),
            client_id: client_id.to_string(),
            stream_id: self.next_stream_id.fetch_add(1, Ordering::Relaxed),
        }
    }

    fn replace(
        &self,
        client_id: &str,
        stream_id: u64,
        usage: SubscriptionUsage,
        rules: &crate::rules::FilterRules,
    ) -> Result<(), String> {
        let mut registry = self
            .streams
            .lock()
            .map_err(|_| "client subscription usage registry is unavailable".to_string())?;
        let streams = registry.entry(client_id.to_string()).or_default();
        let total = streams
            .iter()
            .filter(|(id, _)| **id != stream_id)
            .try_fold(usage, |total, (_, current)| {
                total
                    .checked_add(*current)
                    .ok_or_else(|| "client subscription usage counter overflow".to_string())
            })?;
        total.validate(rules)?;
        streams.insert(stream_id, usage);
        Ok(())
    }

    fn remove(&self, client_id: &str, stream_id: u64) {
        let Ok(mut registry) = self.streams.lock() else {
            return;
        };
        let Some(streams) = registry.get_mut(client_id) else {
            return;
        };
        streams.remove(&stream_id);
        if streams.is_empty() {
            registry.remove(client_id);
        }
    }
}

struct ClientUsageGuard {
    registry: Arc<ClientUsageRegistry>,
    client_id: String,
    stream_id: u64,
}

impl ClientUsageGuard {
    fn replace(
        &self,
        usage: SubscriptionUsage,
        rules: &crate::rules::FilterRules,
    ) -> Result<(), String> {
        self.registry
            .replace(&self.client_id, self.stream_id, usage, rules)
    }
}

impl Drop for ClientUsageGuard {
    fn drop(&mut self) {
        self.registry.remove(&self.client_id, self.stream_id);
    }
}

pub struct SolanaGrpcProxy {
    pub config: Config,
    rules: SharedRules,
    rules_dir: Arc<PathBuf>,
    inflight: Inflight,
    evict_registry: EvictRegistry,
    usage_registry: Arc<ClientUsageRegistry>,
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
            "loaded grpc client access/filter rules"
        );
        Ok(Self {
            config,
            rules: Arc::new(ArcSwap::from_pointee(rules)),
            rules_dir,
            inflight: Inflight::new(),
            evict_registry: Arc::new(Mutex::new(HashMap::new())),
            usage_registry: Arc::new(ClientUsageRegistry::default()),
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

    fn get_rules_for_client(&self, client_id: &str) -> Option<Arc<ClientRule>> {
        self.rules.load().client(client_id)
    }

    fn register_evict_flag(&self, client_id: &str, token: Option<String>, flag: &Arc<AtomicBool>) {
        if let Ok(mut reg) = self.evict_registry.lock() {
            reg.entry(client_id.to_string())
                .or_default()
                .push(ActiveSession {
                    token,
                    flag: Arc::downgrade(flag),
                });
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
pub(crate) fn reload_rules(
    rules: &ArcSwap<RulesCatalog>,
    evict_registry: &Mutex<HashMap<String, Vec<ActiveSession>>>,
    dir: &Path,
    source: &str,
) {
    match load_rules_from_dir(dir) {
        Ok(new_map) => {
            let current = rules.load();
            let current_len = current.len();
            let new_len = new_map.len();
            let unchanged = **current == new_map;

            let changed_clients: HashSet<String> = current
                .clients()
                .filter_map(|(client_id, old_rule)| match new_map.client(client_id) {
                    Some(new_rule) if old_rule.runtime_policy_eq(&new_rule) => None,
                    _ => Some(client_id.clone()),
                })
                .collect();
            let removed_or_reassigned_tokens: HashSet<String> = current
                .tokens()
                .filter(|(token, old_owner)| new_map.token_owner(token) != Some(old_owner.as_str()))
                .map(|(token, _)| token.clone())
                .collect();
            // Release the load Guard before the store so ArcSwap doesn't
            // keep the old Arc alive longer than necessary.
            drop(current);

            if unchanged {
                tracing::debug!("hot-reload: no change (source={source}, count={new_len})");
                return;
            }
            rules.store(Arc::new(new_map));
            tracing::info!(
                "hot-reload: rules updated (source={source}, count={new_len}, was={current_len})"
            );

            if let Ok(mut reg) = evict_registry.lock() {
                reg.retain(|client_id, sessions| {
                    let policy_changed = changed_clients.contains(client_id);
                    let mut evicted = 0usize;
                    sessions.retain(|session| {
                        let revoked = session
                            .token
                            .as_ref()
                            .is_some_and(|token| removed_or_reassigned_tokens.contains(token));
                        let should_evict = policy_changed || revoked;
                        if let Some(flag) = session.flag.upgrade() {
                            if should_evict {
                                flag.store(true, Ordering::Release);
                                evicted += 1;
                                return false;
                            }
                            return true;
                        }
                        false
                    });
                    if evicted > 0 {
                        tracing::info!(
                            client_id = %client_id,
                            evicted,
                            "evicted active stream(s) after access rules reload"
                        );
                    }
                    !sessions.is_empty()
                });
            }
        }
        Err(e) => {
            tracing::warn!("hot-reload: failed (keeping old rules) (source={source}, error={e})");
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

fn get_client_ip(session: &Session) -> Option<IpAddr> {
    match session.client_addr()? {
        SocketAddr::Inet(address) => Some(address.ip()),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PresentedCredential {
    Missing,
    Invalid(&'static str),
    Token(String),
}

fn parse_authorization(headers: &HeaderMap) -> Result<Option<String>, &'static str> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err("multiple authorization headers");
    }
    let Ok(value) = value.to_str() else {
        return Err("authorization must be valid ASCII");
    };

    let mut parts = value.split_ascii_whitespace();
    let Some(scheme) = parts.next() else {
        return Err("authorization is empty");
    };
    let Some(token) = parts.next() else {
        return Err("Bearer token is missing");
    };
    if !scheme.eq_ignore_ascii_case("bearer") || parts.next().is_some() {
        return Err("authorization must use Bearer <token>");
    }
    if token.len() > 512 {
        return Err("Bearer token exceeds 512 bytes");
    }
    Ok(Some(token.to_string()))
}

fn parse_x_token(headers: &HeaderMap) -> Result<Option<String>, &'static str> {
    let mut values = headers.get_all(CLIENT_TOKEN_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err("multiple x-token headers");
    }
    let Ok(token) = value.to_str() else {
        return Err("x-token must be valid ASCII");
    };
    if token.is_empty() {
        return Err("x-token is empty");
    }
    if token.len() > 512 {
        return Err("x-token exceeds 512 bytes");
    }
    if token.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err("x-token must not contain whitespace");
    }
    Ok(Some(token.to_string()))
}

fn parse_credential(headers: &HeaderMap) -> PresentedCredential {
    let bearer = match parse_authorization(headers) {
        Ok(value) => value,
        Err(reason) => return PresentedCredential::Invalid(reason),
    };
    let x_token = match parse_x_token(headers) {
        Ok(value) => value,
        Err(reason) => return PresentedCredential::Invalid(reason),
    };

    match (x_token, bearer) {
        (None, None) => PresentedCredential::Missing,
        (Some(token), None) | (None, Some(token)) => PresentedCredential::Token(token),
        (Some(x_token), Some(bearer)) if x_token == bearer => PresentedCredential::Token(x_token),
        (Some(_), Some(_)) => {
            PresentedCredential::Invalid("x-token and authorization credentials do not match")
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShadowTokenStatus {
    Valid,
    Missing,
    Invalid,
    UnknownOrMismatched,
}

impl ShadowTokenStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Missing => "missing",
            Self::Invalid => "invalid",
            Self::UnknownOrMismatched => "unknown_or_mismatched",
        }
    }
}

struct AccessGrant {
    rule: Arc<ClientRule>,
    /// Present only for enforced token modes. Used for precise stream eviction
    /// on revoke and never logged.
    token: Option<String>,
    shadow_status: Option<ShadowTokenStatus>,
}

fn resolve_access(
    catalog: &RulesCatalog,
    client_ip: Option<IpAddr>,
    credential: PresentedCredential,
) -> Result<AccessGrant, &'static str> {
    if let PresentedCredential::Token(token) = &credential {
        if let Some(rule) = catalog.client_for_token(token) {
            match rule.access_mode {
                AccessMode::TokenOnly => {
                    return Ok(AccessGrant {
                        rule,
                        token: Some(token.clone()),
                        shadow_status: None,
                    });
                }
                AccessMode::TokenAndIp => {
                    let Some(ip) = client_ip else {
                        return Err("source IP is unavailable for token_and_ip policy");
                    };
                    if !rule.allows_ip(ip) {
                        return Err("source IP is not allowed for this token");
                    }
                    return Ok(AccessGrant {
                        rule,
                        token: Some(token.clone()),
                        shadow_status: None,
                    });
                }
                AccessMode::LegacyIpOnly | AccessMode::ShadowToken => {
                    // Legacy/shadow modes remain IP-authorized. The token is
                    // evaluated below only as migration telemetry.
                }
            }
        }
    }

    let Some(ip) = client_ip else {
        return Err("source IP is unavailable and no valid token was provided");
    };
    let rule = catalog
        .ip_boundary_client(ip)
        .map_err(|_| "source IP matches an ambiguous legacy policy")?
        .ok_or(match credential {
            PresentedCredential::Missing => {
                "missing client token (use x-token or Authorization Bearer)"
            }
            PresentedCredential::Invalid(reason) => reason,
            PresentedCredential::Token(_) => "unknown client token",
        })?;

    let shadow_status = if rule.access_mode == AccessMode::ShadowToken {
        Some(match &credential {
            PresentedCredential::Missing => ShadowTokenStatus::Missing,
            PresentedCredential::Invalid(_) => ShadowTokenStatus::Invalid,
            PresentedCredential::Token(token) => match catalog.token_owner(token) {
                Some(owner) if owner == rule.client_id => ShadowTokenStatus::Valid,
                _ => ShadowTokenStatus::UnknownOrMismatched,
            },
        })
    } else {
        None
    };

    Ok(AccessGrant {
        rule,
        token: None,
        shadow_status,
    })
}

#[async_trait]
impl ProxyHttp for SolanaGrpcProxy {
    type CTX = RequestCtx;

    fn new_ctx(&self) -> Self::CTX {
        RequestCtx::default()
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        ctx.is_subscribe = session.req_header().uri.path() == SUBSCRIBE_PATH;
        let client_ip = get_client_ip(session);
        let credential = parse_credential(&session.req_header().headers);
        let rules_catalog = self.rules.load();
        let grant = match resolve_access(&rules_catalog, client_ip, credential) {
            Ok(grant) => grant,
            Err(reason) => {
                tracing::warn!(?client_ip, reason, "grpc access rejected");
                send_grpc_error(session, GRPC_STATUS_PERMISSION_DENIED, reason).await?;
                ctx.response_sent = true;
                return Ok(true);
            }
        };
        drop(rules_catalog);

        ctx.client_id = grant.rule.client_id.clone();
        if let Some(status) = grant.shadow_status {
            tracing::info!(
                client_id = %ctx.client_id,
                token_status = status.as_str(),
                "shadow token validation observed"
            );
        }

        // The client credential is never forwarded to Yellowstone.
        session.req_header_mut().remove_header(&AUTHORIZATION);
        session.req_header_mut().remove_header(CLIENT_TOKEN_HEADER);

        // max_connections describes long-lived Subscribe streams, not short
        // unary RPCs such as GetVersion.
        if ctx.is_subscribe && grant.rule.filters.max_connections > 0 {
            let (guard, current) = self.inflight.incr(&ctx.client_id, 1);
            if current as i64 > grant.rule.filters.max_connections {
                tracing::warn!(
                    client_id = %ctx.client_id,
                    current,
                    max = grant.rule.filters.max_connections,
                    "too many concurrent Subscribe streams for client"
                );
                send_grpc_error(
                    session,
                    GRPC_STATUS_RESOURCE_EXHAUSTED,
                    &format!(
                        "too many simultaneous connections (limit: {})",
                        grant.rule.filters.max_connections
                    ),
                )
                .await?;
                ctx.response_sent = true;
                return Ok(true);
            }
            ctx.guard = Some(guard);
        }

        if ctx.is_subscribe {
            self.register_evict_flag(&ctx.client_id, grant.token, &ctx.evict_flag);
            ctx.usage_guard = Some(self.usage_registry.register(&ctx.client_id));
        }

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
        // makes sense for Subscribe streams — `client_id` isn't set and no
        // evict-flag is registered for non-Subscribe RPCs, so the lookup
        // below would wrongly reject them.
        if !ctx.is_subscribe {
            return Ok(());
        }

        // Fast-path eviction check: if reload_rules() flipped our flag,
        // tear down the stream with PERMISSION_DENIED.
        if ctx.evict_flag.load(Ordering::Acquire) {
            tracing::warn!(
                client_id = %ctx.client_id,
                "rules revoked — terminating stream (request body)"
            );
            return reject_body(
                session,
                ctx,
                body,
                GRPC_STATUS_PERMISSION_DENIED,
                "access rules for this client have been revoked",
            )
            .await;
        }

        // Re-resolve by stable client identity on every body chunk. This closes
        // the race between an atomic catalog swap and the eviction flag.
        let Some(client_rule) = self.get_rules_for_client(&ctx.client_id) else {
            tracing::warn!(
                client_id = %ctx.client_id,
                "rules gone mid-stream — terminating"
            );
            return reject_body(
                session,
                ctx,
                body,
                GRPC_STATUS_PERMISSION_DENIED,
                "access rules for this client have been revoked",
            )
            .await;
        };
        let rules = &client_rule.filters;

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

        // Parse and validate every complete gRPC frame in the buffer.
        // gRPC frame format: [1 byte compressed][4 bytes length BE][N bytes protobuf]
        let mut replacement_usage = None;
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
            // Validate the declared size as soon as the five-byte header is
            // available. This prevents an oversized incomplete message from
            // growing the per-stream buffer past the hard product ceiling.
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
            let Some(total_frame_size) = 5usize.checked_add(len) else {
                return reject_body(
                    session,
                    ctx,
                    body,
                    GRPC_STATUS_RESOURCE_EXHAUSTED,
                    "grpc frame size overflow",
                )
                .await;
            };
            if ctx.pending_frame.len() < total_frame_size {
                break; // Incomplete body; declared length is already bounded.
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
                client_id = %ctx.client_id,
                frame_len = len,
                end_of_stream,
                churn_max = rules.max_updates_per_window,
                churn_count = ctx.churn_count,
                "validating SubscribeRequest frame"
            );

            let usage = match validate_subscribe_request(rules, &proto_buf) {
                Ok(usage) => usage,
                Err(msg) => {
                    tracing::warn!(
                        client_id = %ctx.client_id,
                        error = %msg,
                        "grpc subscribe filter rejected"
                    );
                    return reject_body(session, ctx, body, GRPC_STATUS_INVALID_ARGUMENT, &msg)
                        .await;
                }
            };
            replacement_usage = Some(usage);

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
                                client_id = %ctx.client_id,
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
                writer.log(&ctx.client_id, &proto_buf);
            }

            // Consume the validated frame from the buffer
            let _ = ctx.pending_frame.split_to(total_frame_size);
        }

        // SubscribeRequest update semantics are replacement, not addition.
        // Commit only after every complete frame in this DATA chunk passed
        // validation; on rejection the previous stream usage remains intact.
        if let Some(usage) = replacement_usage {
            let Some(usage_guard) = &ctx.usage_guard else {
                return reject_body(
                    session,
                    ctx,
                    body,
                    GRPC_STATUS_PERMISSION_DENIED,
                    "subscription accounting is unavailable",
                )
                .await;
            };
            if let Err(msg) = usage_guard.replace(usage, rules) {
                tracing::warn!(
                    client_id = %ctx.client_id,
                    error = %msg,
                    "aggregate grpc subscribe limit rejected"
                );
                return reject_body(session, ctx, body, GRPC_STATUS_RESOURCE_EXHAUSTED, &msg).await;
            }
        }

        Ok(())
    }

    /// For Subscribe streams the client often sends one SubscribeRequest and
    /// then only reads — so relying on `request_body_filter` alone wouldn't
    /// detect rule revocations. Upstream streaming frames come through here
    /// thousands of times per second for Yellowstone, so we check the
    /// eviction flag on every one and tear the stream down within ~1ms of
    /// access-policy changes or token revocation.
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
                client_id = %ctx.client_id,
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

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_rules_dir(test_name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "solana-grpc-proxy-auth-{test_name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn catalog(test_name: &str, files: &[(&str, &str)]) -> (PathBuf, RulesCatalog) {
        let dir = temp_rules_dir(test_name);
        for (name, content) in files {
            fs::write(dir.join(name), content).unwrap();
        }
        let catalog = load_rules_from_dir(&dir).unwrap();
        (dir, catalog)
    }

    #[test]
    fn parses_authorization_bearer_case_insensitively() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("bEaReR sk_value"));
        assert_eq!(
            parse_credential(&headers),
            PresentedCredential::Token("sk_value".into())
        );
    }

    #[test]
    fn parses_x_token_credential() {
        let mut headers = HeaderMap::new();
        headers.insert(CLIENT_TOKEN_HEADER, HeaderValue::from_static("sk_value"));
        assert_eq!(
            parse_credential(&headers),
            PresentedCredential::Token("sk_value".into())
        );
    }

    #[test]
    fn accepts_matching_x_token_and_bearer_credentials() {
        let mut headers = HeaderMap::new();
        headers.insert(CLIENT_TOKEN_HEADER, HeaderValue::from_static("sk_value"));
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer sk_value"));
        assert_eq!(
            parse_credential(&headers),
            PresentedCredential::Token("sk_value".into())
        );
    }

    #[test]
    fn rejects_conflicting_x_token_and_bearer_credentials() {
        let mut headers = HeaderMap::new();
        headers.insert(CLIENT_TOKEN_HEADER, HeaderValue::from_static("sk_x_token"));
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer sk_bearer"));
        assert_eq!(
            parse_credential(&headers),
            PresentedCredential::Invalid("x-token and authorization credentials do not match")
        );
    }

    #[test]
    fn rejects_ambiguous_or_malformed_credentials() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert!(matches!(
            parse_credential(&headers),
            PresentedCredential::Invalid(_)
        ));
        headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer second"));
        assert_eq!(
            parse_credential(&headers),
            PresentedCredential::Invalid("multiple authorization headers")
        );

        let mut headers = HeaderMap::new();
        headers.append(CLIENT_TOKEN_HEADER, HeaderValue::from_static("sk_first"));
        headers.append(CLIENT_TOKEN_HEADER, HeaderValue::from_static("sk_second"));
        assert_eq!(
            parse_credential(&headers),
            PresentedCredential::Invalid("multiple x-token headers")
        );
    }

    #[test]
    fn token_only_does_not_require_a_source_ip() {
        let (dir, catalog) = catalog(
            "token-only",
            &[(
                "client.toml",
                "client_id = \"client\"\naccess_mode = \"token_only\"\ntokens = [\"sk_value\"]\n",
            )],
        );
        let grant = resolve_access(
            &catalog,
            None,
            PresentedCredential::Token("sk_value".into()),
        )
        .unwrap();
        assert_eq!(grant.rule.client_id, "client");
        assert_eq!(grant.token.as_deref(), Some("sk_value"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn token_and_ip_requires_both_factors() {
        let (dir, catalog) = catalog(
            "token-and-ip",
            &[(
                "client.toml",
                "client_id = \"client\"\naccess_mode = \"token_and_ip\"\ntokens = [\"sk_value\"]\nallowed_networks = [\"203.0.113.0/24\"]\n",
            )],
        );
        assert!(resolve_access(
            &catalog,
            Some("203.0.114.10".parse().unwrap()),
            PresentedCredential::Token("sk_value".into()),
        )
        .is_err());
        assert!(resolve_access(
            &catalog,
            Some("203.0.113.10".parse().unwrap()),
            PresentedCredential::Missing,
        )
        .is_err());
        assert!(resolve_access(
            &catalog,
            Some("203.0.113.10".parse().unwrap()),
            PresentedCredential::Token("sk_value".into()),
        )
        .is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn shadow_mode_observes_token_but_keeps_ip_as_boundary() {
        let (dir, catalog) = catalog(
            "shadow",
            &[(
                "client.toml",
                "client_id = \"client\"\naccess_mode = \"shadow_token\"\ntokens = [\"sk_value\"]\nallowed_networks = [\"192.0.2.10\"]\n",
            )],
        );
        let missing = resolve_access(
            &catalog,
            Some("192.0.2.10".parse().unwrap()),
            PresentedCredential::Missing,
        )
        .unwrap();
        assert_eq!(missing.shadow_status, Some(ShadowTokenStatus::Missing));
        assert!(missing.token.is_none());

        let valid = resolve_access(
            &catalog,
            Some("192.0.2.10".parse().unwrap()),
            PresentedCredential::Token("sk_value".into()),
        )
        .unwrap();
        assert_eq!(valid.shadow_status, Some(ShadowTokenStatus::Valid));
        assert!(resolve_access(
            &catalog,
            Some("192.0.2.11".parse().unwrap()),
            PresentedCredential::Token("sk_value".into()),
        )
        .is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn known_token_cannot_fall_back_after_token_and_ip_denial() {
        let (dir, catalog) = catalog(
            "no-fallback",
            &[
                (
                    "token-client.toml",
                    "client_id = \"token-client\"\naccess_mode = \"token_and_ip\"\ntokens = [\"sk_value\"]\nallowed_networks = [\"203.0.113.0/24\"]\n",
                ),
                (
                    "shadow-client.toml",
                    "client_id = \"shadow-client\"\naccess_mode = \"shadow_token\"\nallowed_networks = [\"198.51.100.10\"]\n",
                ),
            ],
        );
        let result = resolve_access(
            &catalog,
            Some("198.51.100.10".parse().unwrap()),
            PresentedCredential::Token("sk_value".into()),
        );
        assert_eq!(
            result.err(),
            Some("source IP is not allowed for this token")
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn revoke_evicts_only_streams_using_removed_token() {
        let old_rule = "client_id = \"client\"\naccess_mode = \"token_only\"\ntokens = [\"sk_old\", \"sk_new\"]\n";
        let new_rule =
            "client_id = \"client\"\naccess_mode = \"token_only\"\ntokens = [\"sk_new\"]\n";
        let (old_dir, old_catalog) = catalog("revoke-old", &[("client.toml", old_rule)]);
        let (new_dir, _) = catalog("revoke-new", &[("client.toml", new_rule)]);

        let old_flag = Arc::new(AtomicBool::new(false));
        let new_flag = Arc::new(AtomicBool::new(false));
        let registry = Mutex::new(HashMap::from([(
            "client".to_string(),
            vec![
                ActiveSession {
                    token: Some("sk_old".into()),
                    flag: Arc::downgrade(&old_flag),
                },
                ActiveSession {
                    token: Some("sk_new".into()),
                    flag: Arc::downgrade(&new_flag),
                },
            ],
        )]));
        let rules = ArcSwap::from_pointee(old_catalog);

        reload_rules(&rules, &registry, &new_dir, "test");

        assert!(old_flag.load(Ordering::Acquire));
        assert!(!new_flag.load(Ordering::Acquire));
        fs::remove_dir_all(old_dir).unwrap();
        fs::remove_dir_all(new_dir).unwrap();
    }

    #[test]
    fn aggregate_usage_replaces_stream_state_and_releases_it_on_drop() {
        let table =
            toml::from_str::<toml::map::Map<String, toml::Value>>("[accounts]\naccount_max = 10\n")
                .unwrap();
        let rules = crate::rules::FilterRules::from_toml(&table);
        let registry = Arc::new(ClientUsageRegistry::default());
        let first = registry.register("client");
        let second = registry.register("client");

        first
            .replace(
                SubscriptionUsage {
                    accounts_account: 6,
                    ..SubscriptionUsage::default()
                },
                &rules,
            )
            .unwrap();
        let err = second
            .replace(
                SubscriptionUsage {
                    accounts_account: 5,
                    ..SubscriptionUsage::default()
                },
                &rules,
            )
            .unwrap_err();
        assert!(err.contains("accounts.account"), "{err}");
        assert!(err.contains("11 > 10"), "{err}");

        second
            .replace(
                SubscriptionUsage {
                    accounts_account: 4,
                    ..SubscriptionUsage::default()
                },
                &rules,
            )
            .unwrap();
        // Replacing the first stream must subtract its previous six before
        // considering the new value, not add both versions together.
        first
            .replace(
                SubscriptionUsage {
                    accounts_account: 3,
                    ..SubscriptionUsage::default()
                },
                &rules,
            )
            .unwrap();

        drop(first);
        second
            .replace(
                SubscriptionUsage {
                    accounts_account: 10,
                    ..SubscriptionUsage::default()
                },
                &rules,
            )
            .unwrap();
    }
}
