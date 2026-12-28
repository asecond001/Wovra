//! Zero-trust blind relay server with DO hibernation safe recovery gate (ADR-002 §3.2).
//!
//! Security & resource invariants:
//! - Holds ZERO workspace CA keys, TLS keys, or plaintext encryption keys.
//! - Rejects any route ticket passed in URL query strings (`HTTP 400`, `TicketInQueryString`).
//! - Never logs raw ticket secrets (all diagnostics redact via `RedactedTicket`).
//! - Enforces multi-dimensional token-bucket rate limits (pre-handshake, global, per-`home_route_id`,
//!   per-`pairing_route_ticket`).
//! - Persists durable non-secret route metadata (pinned pubkey, `current_route_gen`,
//!   `previous_route_gen`, `overlap_expires_at_ms`, `rotation_durable_ack_id`) via a pluggable
//!   `RouteMetadataStore` BEFORE acknowledging `RotateRouteGenAck`, supporting idempotent retries
//!   and overlap recovery across restarts/hibernation.
//! - Atomically reserves global stream slots, per-ticket stream slots, and bridge forwarding
//!   buffer memory via RAII `StreamBridgePermit` BEFORE awaiting Home `OPEN` ACK (zero leaks on
//!   cancellation, timeout, or error).
//! - Supports both single-frame and bounded multi-chunk atomic `RevocationSync`.

use crate::{
    auth::{
        HEADER_ROUTE_TICKET, HEADER_TICKET_PURPOSE, InMemoryRouteMetadataStore, RedactedTicket,
        RotationReceipt, RouteMetadataStore, TicketPurpose, now_wall_ms, random_token_b64,
        reject_ticket_in_query,
    },
    do_contract::{
        DoHibernationStateMachine, OpenGateDecision, PreparedRevocationSyncChunk, RelayState,
        RevocationSyncChunkInput,
    },
    error::{RelayError, Result},
    frame::{ControlMessage, OpenMeta, ResetCode},
    mux::{
        IncomingOpenRequest, MuxConfig, MuxSession, RelayByteStream, SharedMemoryTracker, StreamResetHandle,
    },
    ratelimit::{RelayRateLimitConfig, RelayRateLimiter},
};
use std::{
    collections::{HashMap, VecDeque},
    fmt, io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::handshake::server::{ErrorResponse, Request, Response},
};

const MAX_DIAGNOSTIC_LOG_LINES: usize = 512;

/// Configuration for the standalone zero-trust blind relay server.
#[derive(Clone)]
pub struct RelayServerConfig {
    pub mux: MuxConfig,
    pub rate_limits: RelayRateLimitConfig,
    /// Total relay-wide buffered ciphertext memory cap across ALL connections & bridge buffers.
    pub global_memory_cap_bytes: usize,
    /// Maximum total concurrent bridged (and pending-open) streams across the entire relay.
    pub global_max_streams: usize,
    /// Durable non-secret route metadata store (defaults to in-memory; pass
    /// `FileRouteMetadataStore` for persistent standalone deployments).
    pub metadata_store: Arc<dyn RouteMetadataStore>,
}

impl fmt::Debug for RelayServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayServerConfig")
            .field("mux", &self.mux)
            .field("rate_limits", &self.rate_limits)
            .field("global_memory_cap_bytes", &self.global_memory_cap_bytes)
            .field("global_max_streams", &self.global_max_streams)
            .finish()
    }
}

impl Default for RelayServerConfig {
    fn default() -> Self {
        Self {
            mux: MuxConfig::default(),
            rate_limits: RelayRateLimitConfig::default(),
            global_memory_cap_bytes: 64 * 1024 * 1024,
            global_max_streams: 1024,
            metadata_store: Arc::new(InMemoryRouteMetadataStore::new()),
        }
    }
}

/// Snapshot of relay server metrics for monitoring and leak verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayMetricsSnapshot {
    pub active_bridged_streams: usize,
    pub buffered_memory_bytes: usize,
}

struct ActiveBridge {
    ticket_id: String,
    client_reset: StreamResetHandle,
    home_reset: StreamResetHandle,
}

struct HomeSlot {
    do_sm: DoHibernationStateMachine,
    home_conn_id: u64,
    home_mux: Option<Arc<MuxSession>>,
    /// Active bridged streams keyed by `bridge_id`.
    bridges: HashMap<u64, ActiveBridge>,
    /// Reserved (pending-open + active) stream counts per `ticket_id`.
    ticket_stream_counts: HashMap<String, usize>,
}

impl HomeSlot {
    fn from_state_machine(do_sm: DoHibernationStateMachine) -> Self {
        Self {
            do_sm,
            home_conn_id: 0,
            home_mux: None,
            bridges: HashMap::new(),
            ticket_stream_counts: HashMap::new(),
        }
    }
}

struct RelayInner {
    cfg: RelayServerConfig,
    rate_limiter: RelayRateLimiter,
    global_mem: Arc<SharedMemoryTracker>,
    active_bridges: AtomicUsize,
    next_conn_id: AtomicU64,
    next_bridge_id: AtomicU64,
    homes: Mutex<HashMap<String, HomeSlot>>,
    /// Per-`home_route_id` async mutex serializing registration, single/chunked `RevocationSync`,
    /// and `RotateRouteGen` across ownership check, durable `RouteMetadataStore::save`, and commit.
    route_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    diag_logs: Mutex<VecDeque<String>>,
}

impl RelayInner {
    fn lock_homes(&self) -> std::sync::MutexGuard<'_, HashMap<String, HomeSlot>> {
        self.homes.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn route_mutation_lock(&self, home_route_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.route_locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            locks.entry(home_route_id.to_string()).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    async fn load_metadata(
        &self,
        home_route_id: String,
    ) -> Result<Option<crate::auth::DurableRouteMetadata>> {
        let store = Arc::clone(&self.cfg.metadata_store);
        tokio::task::spawn_blocking(move || store.load(&home_route_id))
            .await
            .map_err(|e| RelayError::Storage(format!("metadata store load task panicked: {e}")))?
    }

    async fn save_metadata(&self, meta: crate::auth::DurableRouteMetadata) -> Result<()> {
        let store = Arc::clone(&self.cfg.metadata_store);
        tokio::task::spawn_blocking(move || store.save(&meta))
            .await
            .map_err(|e| RelayError::Storage(format!("metadata store task panicked: {e}")))?
    }

    /// Load or rehydrate durable metadata from `RouteMetadataStore` under the caller's per-route mutex.
    async fn ensure_home_slot_async(&self, home_route_id: &str) -> Result<()> {
        let persisted = self.load_metadata(home_route_id.to_string()).await?;
        let mut homes = self.lock_homes();
        match homes.get_mut(home_route_id) {
            Some(slot) => {
                if let Some(meta) = persisted
                    && meta.durable_rev > slot.do_sm.durable_rev
                {
                    slot.do_sm.durable_rev = meta.durable_rev;
                    slot.do_sm.durable_min_route_gen =
                        slot.do_sm.durable_min_route_gen.max(meta.current_route_gen);
                    slot.do_sm.tickets.restore_durable_rotation(&meta, now_wall_ms());
                }
            }
            None => {
                let sm = match persisted {
                    Some(meta) => DoHibernationStateMachine::from_durable_metadata(meta, now_wall_ms())?,
                    None => DoHibernationStateMachine::new(home_route_id),
                };
                homes.insert(home_route_id.to_string(), HomeSlot::from_state_machine(sm));
            }
        }
        Ok(())
    }

    fn record_log(&self, line: String) {
        let mut logs = self.diag_logs.lock().unwrap_or_else(|e| e.into_inner());
        if logs.len() >= MAX_DIAGNOSTIC_LOG_LINES {
            logs.pop_front();
        }
        logs.push_back(line);
    }

    /// Atomically reserve 1 global stream slot (CAS loop against `global_max_streams`).
    fn try_reserve_global_stream(&self) -> bool {
        let mut current = self.active_bridges.load(Ordering::Acquire);
        loop {
            if current >= self.cfg.global_max_streams {
                return false;
            }
            match self.active_bridges.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }
}

/// RAII guard owning a global stream slot, a per-ticket stream slot, and the bridge's
/// forwarding buffer memory budget in `RelayInner::global_mem`.
///
/// Dropping this permit uniformly releases all reserved resources across normal completion,
/// error, timeout, task cancellation, revocation, and hibernation wake.
struct StreamBridgePermit {
    inner: Arc<RelayInner>,
    home_route_id: String,
    ticket_id: String,
    bridge_id: u64,
    reserved_mem_bytes: usize,
}

impl Drop for StreamBridgePermit {
    fn drop(&mut self) {
        self.inner.global_mem.release(self.reserved_mem_bytes);
        self.inner.active_bridges.fetch_sub(1, Ordering::AcqRel);
        let mut homes = self.inner.lock_homes();
        if let Some(slot) = homes.get_mut(&self.home_route_id) {
            slot.bridges.remove(&self.bridge_id);
            if let Some(cnt) = slot.ticket_stream_counts.get_mut(&self.ticket_id) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    slot.ticket_stream_counts.remove(&self.ticket_id);
                }
            }
        }
    }
}

/// Running zero-trust blind relay server.
pub struct RelayServer {
    local_addr: SocketAddr,
    inner: Arc<RelayInner>,
    accept_task: JoinHandle<()>,
}

impl RelayServer {
    /// Bind and start a blind relay server on `bind_addr`.
    pub async fn bind(bind_addr: SocketAddr, cfg: RelayServerConfig) -> Result<Self> {
        cfg.mux.validate()?;
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;

        let inner = Arc::new(RelayInner {
            rate_limiter: RelayRateLimiter::new(cfg.rate_limits.clone()),
            global_mem: Arc::new(SharedMemoryTracker::new(cfg.global_memory_cap_bytes)),
            active_bridges: AtomicUsize::new(0),
            next_conn_id: AtomicU64::new(1),
            next_bridge_id: AtomicU64::new(1),
            homes: Mutex::new(HashMap::new()),
            route_locks: Mutex::new(HashMap::new()),
            diag_logs: Mutex::new(VecDeque::new()),
            cfg,
        });

        let accept_inner = Arc::clone(&inner);
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, peer_addr) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let conn_inner = Arc::clone(&accept_inner);
                tokio::spawn(async move {
                    let _ = handle_tcp_connection(conn_inner, stream, peer_addr).await;
                });
            }
        });

        Ok(Self { local_addr, inner, accept_task })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Inspect current `RelayState` for a given `home_route_id`.
    pub fn home_state(&self, home_route_id: &str) -> RelayState {
        let homes = self.inner.lock_homes();
        homes
            .get(home_route_id)
            .map_or(RelayState::AwaitingHomeReregisterAndRevocationSync, |s| s.do_sm.state)
    }

    /// Inspect current per-ticket reserved (pending + active) stream count (for accounting tests).
    pub fn ticket_reserved_stream_count(&self, home_route_id: &str, ticket_id: &str) -> usize {
        let homes = self.inner.lock_homes();
        homes.get(home_route_id).and_then(|s| s.ticket_stream_counts.get(ticket_id).copied()).unwrap_or(0)
    }

    /// Simulate a Cloudflare Workers Durable Object hibernation eviction + wake-up for `home_route_id`.
    ///
    /// Serialized under the per-route mutation mutex so hibernation wake NEVER races with an
    /// in-flight registration, `RevocationSync`, or `RotateRouteGen` durable save:
    /// 1. Acquires the per-route mutex and rehydrates `durable_rev` / durable metadata from `RouteMetadataStore`.
    /// 2. Transitions the route to `RelayState::AwaitingHomeReregisterAndRevocationSync` and clears ownership.
    /// 3. Wipes volatile in-memory ticket/revocation state (retaining durable metadata including
    ///    pinned pubkey, `current_route_gen`, `durable_rev`, and immutable `last_rotation_receipt`).
    /// 4. Resets ALL active bridged streams with `RST(ResetCode::RelayRecovering, "RELAY_RECOVERING")`.
    /// 5. Closes the prior Home registration connection so Home must re-authenticate via Ed25519
    ///    and push an authoritative `RevocationSync` before ANY client `OPEN` is accepted again.
    pub async fn simulate_hibernation_wake(&self, home_route_id: &str) -> usize {
        let route_lock = self.inner.route_mutation_lock(home_route_id);
        let (resets, old_home_mux) = {
            let _route_guard = route_lock.lock().await;
            let _ = self.inner.ensure_home_slot_async(home_route_id).await;
            let mut homes = self.inner.lock_homes();
            let slot = homes.entry(home_route_id.to_string()).or_insert_with(|| {
                HomeSlot::from_state_machine(DoHibernationStateMachine::new(home_route_id.to_string()))
            });
            slot.do_sm.on_hibernation_wake();
            slot.home_conn_id = 0;
            let old_home = slot.home_mux.take();
            let bridges: Vec<ActiveBridge> = slot.bridges.drain().map(|(_, b)| b).collect();
            (bridges, old_home)
        };

        let mut terminated = 0;
        for b in resets {
            let r1 = b.client_reset.reset(ResetCode::RelayRecovering, "RELAY_RECOVERING");
            let r2 = b.home_reset.reset(ResetCode::RelayRecovering, "RELAY_RECOVERING");
            if r1 || r2 {
                terminated += 1;
            }
        }
        if let Some(hmux) = old_home_mux {
            hmux.reset_all_streams(ResetCode::RelayRecovering, "RELAY_RECOVERING");
            hmux.close();
        }
        self.inner.record_log(format!(
            "hibernation_wake home_route_id={home_route_id} terminated_streams={terminated} state=AwaitingHomeReregisterAndRevocationSync"
        ));
        terminated
    }

    /// Snapshot of active/reserved bridged streams and relay-wide buffered ciphertext memory.
    pub fn metrics(&self) -> RelayMetricsSnapshot {
        RelayMetricsSnapshot {
            active_bridged_streams: self.inner.active_bridges.load(Ordering::Acquire),
            buffered_memory_bytes: self.inner.global_mem.used_bytes(),
        }
    }

    /// Return redacted diagnostic log lines (for verifying zero secret ticket leakage).
    pub fn diagnostic_logs(&self) -> Vec<String> {
        self.inner.diag_logs.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect()
    }
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        self.accept_task.abort();
        let homes = self.inner.lock_homes();
        for slot in homes.values() {
            if let Some(hmux) = &slot.home_mux {
                hmux.close();
            }
        }
    }
}

enum EndpointRoute {
    Home { home_route_id: String },
    Client { home_route_id: String, header_ticket: Option<RedactedTicket>, header_purpose: TicketPurpose },
}

fn build_http_error(status: http::StatusCode, msg: &str) -> ErrorResponse {
    http::Response::builder()
        .status(status)
        .body(Some(msg.to_string()))
        .unwrap_or_else(|_| http::Response::new(Some(msg.to_string())))
}

async fn handle_tcp_connection(inner: Arc<RelayInner>, tcp: TcpStream, peer_addr: SocketAddr) -> Result<()> {
    let _ = tcp.set_nodelay(true);
    let peer_key = peer_addr.ip().to_string();
    let route_slot: Arc<Mutex<Option<EndpointRoute>>> = Arc::new(Mutex::new(None));
    let route_slot_cb = Arc::clone(&route_slot);
    let inner_cb = Arc::clone(&inner);

    let ws_res = tokio::time::timeout(
        inner.cfg.mux.handshake_timeout,
        accept_hdr_async(tcp, move |req: &Request, resp: Response| {
            // 1. Pre-handshake + global rate limit (before touching auth state).
            if let Err(RelayError::RateLimited { scope }) =
                inner_cb.rate_limiter.check_pre_handshake(&peer_key)
            {
                inner_cb.record_log(format!("reject_upgrade rate_limited scope={scope}"));
                return Err(build_http_error(http::StatusCode::TOO_MANY_REQUESTS, "rate limited"));
            }

            // 2. STRICTLY FORBID route tickets in URL query strings!
            if let Err(err) = reject_ticket_in_query(req.uri()) {
                match err {
                    RelayError::TicketInQueryString => {
                        inner_cb.record_log(format!(
                            "reject_upgrade path={} reason=ticket_in_query_string_forbidden",
                            req.uri().path()
                        ));
                        return Err(build_http_error(
                            http::StatusCode::BAD_REQUEST,
                            "route ticket in URL query string is forbidden",
                        ));
                    }
                    _ => {
                        inner_cb.record_log(format!(
                            "reject_upgrade path={} reason=query_string_forbidden",
                            req.uri().path()
                        ));
                        return Err(build_http_error(
                            http::StatusCode::BAD_REQUEST,
                            "query string not permitted",
                        ));
                    }
                }
            }

            // 3. Parse endpoint route.
            let path = req.uri().path();
            let parsed = if let Some(id) = path.strip_prefix("/v1/relay/home/") {
                if id.is_empty() || id.contains('/') || id.len() > 128 {
                    return Err(build_http_error(http::StatusCode::BAD_REQUEST, "invalid home_route_id"));
                }
                EndpointRoute::Home { home_route_id: id.to_string() }
            } else if let Some(id) = path.strip_prefix("/v1/relay/client/") {
                if id.is_empty() || id.contains('/') || id.len() > 128 {
                    return Err(build_http_error(http::StatusCode::BAD_REQUEST, "invalid home_route_id"));
                }
                let header_ticket = req
                    .headers()
                    .get(HEADER_ROUTE_TICKET)
                    .and_then(|v| v.to_str().ok())
                    .map(RedactedTicket::new);
                let header_purpose = match req.headers().get(HEADER_TICKET_PURPOSE) {
                    Some(v) => match v.to_str().ok().map(TicketPurpose::from_header_value) {
                        Some(Ok(p)) => p,
                        _ => {
                            return Err(build_http_error(
                                http::StatusCode::BAD_REQUEST,
                                "invalid X-Wovra-Ticket-Purpose header",
                            ));
                        }
                    },
                    None => TicketPurpose::DeviceStream,
                };
                EndpointRoute::Client { home_route_id: id.to_string(), header_ticket, header_purpose }
            } else {
                return Err(build_http_error(http::StatusCode::NOT_FOUND, "unknown relay endpoint"));
            };

            let home_id = match &parsed {
                EndpointRoute::Home { home_route_id } | EndpointRoute::Client { home_route_id, .. } => {
                    home_route_id
                }
            };
            if let Err(RelayError::RateLimited { scope }) = inner_cb.rate_limiter.check_home_route(home_id) {
                inner_cb
                    .record_log(format!("reject_upgrade home_route_id={home_id} rate_limited scope={scope}"));
                return Err(build_http_error(http::StatusCode::TOO_MANY_REQUESTS, "home route rate limited"));
            }

            *route_slot_cb.lock().unwrap_or_else(|e| e.into_inner()) = Some(parsed);
            Ok(resp)
        }),
    )
    .await;

    let ws = match ws_res {
        Ok(Ok(ws)) => ws,
        Ok(Err(e)) => return Err(RelayError::WebSocket(e.to_string())),
        Err(_) => return Err(RelayError::Timeout("websocket upgrade handshake")),
    };

    let route = route_slot
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .ok_or_else(|| RelayError::Protocol("missing parsed endpoint route".into()))?;

    match route {
        EndpointRoute::Home { home_route_id } => handle_home_connection(inner, ws, home_route_id).await,
        EndpointRoute::Client { home_route_id, header_ticket, header_purpose } => {
            handle_client_connection(inner, ws, home_route_id, header_ticket, header_purpose).await
        }
    }
}

async fn handle_home_connection(
    inner: Arc<RelayInner>,
    ws: tokio_tungstenite::WebSocketStream<TcpStream>,
    home_route_id: String,
) -> Result<()> {
    let (mux, mut incoming_opens, mut ctrl_rx) =
        MuxSession::spawn(ws, inner.cfg.mux.clone(), 2, Some(Arc::clone(&inner.global_mem)))?;
    let mux = Arc::new(mux);

    // Relay never accepts inbound OPEN from Home (clients initiate streams).
    let reject_opens = tokio::spawn(async move {
        while let Some(req) = incoming_opens.recv().await {
            req.reject(ResetCode::ProtocolError, "home cannot initiate relay streams");
        }
    });

    // Step 1: Send Ed25519 registration challenge nonce.
    let challenge_nonce = random_token_b64(32)?;
    let server_time_ms = now_wall_ms();
    mux.send_control(ControlMessage::RegisterHomeChallenge {
        challenge_nonce: challenge_nonce.clone(),
        server_time_ms,
    })?;

    // Step 2: Receive and verify `RegisterHome { proof }`.
    let first_ctrl = tokio::time::timeout(inner.cfg.mux.handshake_timeout, ctrl_rx.recv()).await;
    let proof = match first_ctrl {
        Ok(Some(ControlMessage::RegisterHome { proof })) => proof,
        Ok(Some(_)) => {
            let _ = mux.send_control(ControlMessage::ControlError {
                code: ResetCode::ProtocolError,
                reason: "expected RegisterHome proof".into(),
            });
            mux.flush_control(Duration::from_millis(500)).await;
            reject_opens.abort();
            return Err(RelayError::AuthFailed("expected RegisterHome proof".into()));
        }
        Ok(None) => {
            reject_opens.abort();
            return Err(RelayError::Closed);
        }
        Err(_) => {
            reject_opens.abort();
            return Err(RelayError::Timeout("home registration handshake"));
        }
    };

    let route_lock = inner.route_mutation_lock(&home_route_id);
    let my_conn_id = inner.next_conn_id.fetch_add(1, Ordering::Relaxed);

    // Serialize registration ownership check + durable metadata save + in-memory commit per route!
    // Registration is staged via `prepare_home_register` WITHOUT mutating `RelayState` until
    // AFTER durable `save_metadata(...)` succeeds, then atomically commits `home_conn_id` +
    // `RelayState::AwaitingRevocationSync` under the lock!
    let (route_gen, prev_home_to_close, prev_bridges_to_reset) = {
        let _route_guard = route_lock.lock().await;
        if let Err(e) = inner.ensure_home_slot_async(&home_route_id).await {
            let _ = mux.send_control(ControlMessage::ControlError {
                code: ResetCode::ProtocolError,
                reason: e.to_string(),
            });
            mux.flush_control(Duration::from_millis(500)).await;
            reject_opens.abort();
            return Err(e);
        }

        let prepared = {
            let mut homes = inner.lock_homes();
            let slot = homes.entry(home_route_id.clone()).or_insert_with(|| {
                HomeSlot::from_state_machine(DoHibernationStateMachine::new(home_route_id.clone()))
            });
            slot.do_sm.prepare_home_register(&proof, &challenge_nonce, now_wall_ms())
        };

        let prepared = match prepared {
            Ok(p) => p,
            Err(e) => {
                let _ = mux.send_control(ControlMessage::ControlError {
                    code: ResetCode::TicketInvalid,
                    reason: e.to_string(),
                });
                mux.flush_control(Duration::from_millis(500)).await;
                reject_opens.abort();
                return Err(e);
            }
        };

        // Persist durably BEFORE mutating `RelayState`, switching route ownership, or acknowledging!
        if let Err(e) = inner.save_metadata(prepared.durable_meta.clone()).await {
            let _ = mux.send_control(ControlMessage::ControlError {
                code: ResetCode::ProtocolError,
                reason: format!("persist home registration metadata failed: {e}"),
            });
            mux.flush_control(Duration::from_millis(500)).await;
            reject_opens.abort();
            return Err(e);
        }

        let route_gen = prepared.route_gen;
        let (prev_home, prev_bridges) = {
            let mut homes = inner.lock_homes();
            let slot = homes.entry(home_route_id.clone()).or_insert_with(|| {
                HomeSlot::from_state_machine(DoHibernationStateMachine::new(home_route_id.clone()))
            });
            // Atomically commit registration (sets `RelayState::AwaitingRevocationSync` +
            // `durable_rev` + `pinned_home_pubkey`) AND install the new `home_conn_id`!
            slot.do_sm.commit_home_register(prepared);
            let prev_home = slot.home_mux.replace(Arc::clone(&mux));
            slot.home_conn_id = my_conn_id;
            let prev_bridges: Vec<ActiveBridge> = slot.bridges.drain().map(|(_, b)| b).collect();
            (prev_home, prev_bridges)
        };
        (route_gen, prev_home, prev_bridges)
    };

    if let Some(old_home) = prev_home_to_close {
        old_home.reset_all_streams(ResetCode::RelayRecovering, "HOME_REREGISTERED");
        old_home.close();
    }
    for b in prev_bridges_to_reset {
        b.client_reset.reset(ResetCode::RelayRecovering, "RELAY_RECOVERING");
        b.home_reset.reset(ResetCode::RelayRecovering, "RELAY_RECOVERING");
    }

    inner.record_log(format!(
        "home_registered home_route_id={home_route_id} route_gen={route_gen} state=AwaitingRevocationSync"
    ));

    mux.send_control(ControlMessage::RegisterHomeAck {
        home_route_id: home_route_id.clone(),
        route_gen,
        requires_revocation_sync: true,
    })?;

    // Step 3: Process ongoing Home control messages (`RevocationSync`, `RevocationSyncChunk`,
    // `IssueTicket`, `RevokeTicket`, `RotateRouteGen`).
    while let Some(msg) = ctrl_rx.recv().await {
        match msg {
            ControlMessage::RevocationSync {
                home_route_id: msg_home_id,
                route_gen,
                sync_seq,
                active_overlap,
                revoked_ticket_ids,
                active_tickets,
            } => {
                if msg_home_id != home_route_id {
                    let _ = mux.send_control(ControlMessage::ControlError {
                        code: ResetCode::ProtocolError,
                        reason: "home_route_id mismatch in RevocationSync".into(),
                    });
                    continue;
                }
                // Hold per-route mutex across ownership check, durable save, and commit!
                let _route_guard = route_lock.lock().await;

                // Phase 1: Validate & prepare candidate durable metadata WITHOUT mutating state!
                let prepared = {
                    let homes = inner.lock_homes();
                    let Some(slot) = homes.get(&home_route_id) else {
                        break;
                    };
                    if slot.home_conn_id != my_conn_id {
                        break;
                    }
                    slot.do_sm.prepare_revocation_sync(
                        route_gen,
                        sync_seq,
                        active_overlap,
                        revoked_ticket_ids,
                        active_tickets,
                        now_wall_ms(),
                    )
                };

                let prepared = match prepared {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = mux.send_control(ControlMessage::ControlError {
                            code: ResetCode::ProtocolError,
                            reason: e.to_string(),
                        });
                        continue;
                    }
                };

                // Phase 2: Persist durably BEFORE transitioning to Active or returning ACK!
                if let Err(e) = inner.save_metadata(prepared.durable_meta.clone()).await {
                    let _ = mux.send_control(ControlMessage::ControlError {
                        code: ResetCode::ProtocolError,
                        reason: format!("persist RevocationSync metadata failed: {e}"),
                    });
                    continue;
                }

                // Phase 3: Commit in memory, transition to Active, and kill newly revoked bridges.
                let (commit_res, revoked_bridges) = {
                    let mut homes = inner.lock_homes();
                    let Some(slot) = homes.get_mut(&home_route_id) else {
                        break;
                    };
                    if slot.home_conn_id != my_conn_id {
                        break;
                    }
                    let res = slot.do_sm.commit_revocation_sync(prepared, now_wall_ms());
                    let mut to_kill = Vec::new();
                    if res.is_ok() {
                        let revoked_keys: Vec<u64> = slot
                            .bridges
                            .iter()
                            .filter(|(_, b)| slot.do_sm.tickets.is_revoked(&b.ticket_id))
                            .map(|(&k, _)| k)
                            .collect();
                        for k in revoked_keys {
                            if let Some(b) = slot.bridges.remove(&k) {
                                to_kill.push(b);
                            }
                        }
                    }
                    (res.map(|()| slot.do_sm.state == RelayState::Active), to_kill)
                };
                drop(_route_guard);

                for b in revoked_bridges {
                    b.client_reset.reset(ResetCode::TicketRevoked, "TICKET_REVOKED");
                    b.home_reset.reset(ResetCode::TicketRevoked, "TICKET_REVOKED");
                }

                match commit_res {
                    Ok(active) => {
                        inner.record_log(format!(
                            "revocation_sync_applied home_route_id={home_route_id} sync_seq={sync_seq} active={active}"
                        ));
                        let _ = mux.send_control(ControlMessage::RevocationSyncAck { sync_seq, active });
                    }
                    Err(e) => {
                        let _ = mux.send_control(ControlMessage::ControlError {
                            code: ResetCode::ProtocolError,
                            reason: e.to_string(),
                        });
                    }
                }
            }
            ControlMessage::RevocationSyncChunk {
                home_route_id: msg_home_id,
                route_gen,
                sync_seq,
                chunk_index,
                total_chunks,
                snapshot_digest,
                active_overlap,
                revoked_ticket_ids,
                active_tickets,
            } => {
                if msg_home_id != home_route_id {
                    let _ = mux.send_control(ControlMessage::ControlError {
                        code: ResetCode::ProtocolError,
                        reason: "home_route_id mismatch in RevocationSyncChunk".into(),
                    });
                    continue;
                }
                // Hold per-route mutex across ownership check, staging, durable save, and commit!
                let _route_guard = route_lock.lock().await;

                // Phase 1: Stage chunk; when complete, prepare WITHOUT transitioning to Active yet!
                let chunk_stage = {
                    let mut homes = inner.lock_homes();
                    let Some(slot) = homes.get_mut(&home_route_id) else {
                        break;
                    };
                    if slot.home_conn_id != my_conn_id {
                        break;
                    }
                    slot.do_sm.prepare_revocation_sync_chunk(
                        RevocationSyncChunkInput {
                            route_gen,
                            sync_seq,
                            chunk_index,
                            total_chunks,
                            snapshot_digest,
                            active_overlap,
                            revoked_ticket_ids,
                            active_tickets,
                        },
                        now_wall_ms(),
                    )
                };

                let prepared = match chunk_stage {
                    Ok(PreparedRevocationSyncChunk::Staged { .. }) => {
                        continue;
                    }
                    Ok(PreparedRevocationSyncChunk::ReadyToCommit(p)) => *p,
                    Err(e) => {
                        let _ = mux.send_control(ControlMessage::ControlError {
                            code: ResetCode::ProtocolError,
                            reason: e.to_string(),
                        });
                        continue;
                    }
                };

                // Phase 2: Persist durably BEFORE transitioning to Active or returning ACK!
                if let Err(e) = inner.save_metadata(prepared.durable_meta.clone()).await {
                    let _ = mux.send_control(ControlMessage::ControlError {
                        code: ResetCode::ProtocolError,
                        reason: format!("persist chunked RevocationSync metadata failed: {e}"),
                    });
                    continue;
                }

                // Phase 3: Commit in memory, transition to Active, and kill newly revoked bridges.
                let committed_seq = prepared.sync_seq;
                let (commit_res, revoked_bridges) = {
                    let mut homes = inner.lock_homes();
                    let Some(slot) = homes.get_mut(&home_route_id) else {
                        break;
                    };
                    if slot.home_conn_id != my_conn_id {
                        break;
                    }
                    let res = slot.do_sm.commit_revocation_sync(prepared, now_wall_ms());
                    let mut to_kill = Vec::new();
                    if res.is_ok() {
                        let revoked_keys: Vec<u64> = slot
                            .bridges
                            .iter()
                            .filter(|(_, b)| slot.do_sm.tickets.is_revoked(&b.ticket_id))
                            .map(|(&k, _)| k)
                            .collect();
                        for k in revoked_keys {
                            if let Some(b) = slot.bridges.remove(&k) {
                                to_kill.push(b);
                            }
                        }
                    }
                    (res.map(|()| slot.do_sm.state == RelayState::Active), to_kill)
                };
                drop(_route_guard);

                for b in revoked_bridges {
                    b.client_reset.reset(ResetCode::TicketRevoked, "TICKET_REVOKED");
                    b.home_reset.reset(ResetCode::TicketRevoked, "TICKET_REVOKED");
                }

                match commit_res {
                    Ok(active) => {
                        inner.record_log(format!(
                            "revocation_sync_chunked_applied home_route_id={home_route_id} sync_seq={committed_seq} active={active}"
                        ));
                        let _ = mux.send_control(ControlMessage::RevocationSyncAck {
                            sync_seq: committed_seq,
                            active,
                        });
                    }
                    Err(e) => {
                        let _ = mux.send_control(ControlMessage::ControlError {
                            code: ResetCode::ProtocolError,
                            reason: e.to_string(),
                        });
                    }
                }
            }
            ControlMessage::IssueTicket { ticket } => {
                let ticket_id = ticket.ticket_id.clone();
                let res = {
                    let mut homes = inner.lock_homes();
                    let Some(slot) = homes.get_mut(&home_route_id) else {
                        break;
                    };
                    if slot.home_conn_id != my_conn_id {
                        break;
                    }
                    slot.do_sm.tickets.issue_ticket(ticket, now_wall_ms())
                };
                match res {
                    Ok(()) => {
                        let _ = mux.send_control(ControlMessage::IssueTicketAck { ticket_id });
                    }
                    Err(e) => {
                        let _ = mux.send_control(ControlMessage::ControlError {
                            code: ResetCode::TicketScopeViolation,
                            reason: e.to_string(),
                        });
                    }
                }
            }
            ControlMessage::RevokeTicket { ticket_id, .. } => {
                let to_kill = {
                    let mut homes = inner.lock_homes();
                    let Some(slot) = homes.get_mut(&home_route_id) else {
                        break;
                    };
                    if slot.home_conn_id != my_conn_id {
                        break;
                    }
                    slot.do_sm.tickets.revoke_ticket(&ticket_id);
                    let matching_ids: Vec<u64> = slot
                        .bridges
                        .iter()
                        .filter(|(_, b)| b.ticket_id == ticket_id)
                        .map(|(&k, _)| k)
                        .collect();
                    let mut removed = Vec::with_capacity(matching_ids.len());
                    for id in matching_ids {
                        if let Some(b) = slot.bridges.remove(&id) {
                            removed.push(b);
                        }
                    }
                    removed
                };

                let mut terminated_streams: u32 = 0;
                for b in to_kill {
                    let r1 = b.client_reset.reset(ResetCode::TicketRevoked, "TICKET_REVOKED");
                    let r2 = b.home_reset.reset(ResetCode::TicketRevoked, "TICKET_REVOKED");
                    if r1 || r2 {
                        terminated_streams = terminated_streams.saturating_add(1);
                    }
                }
                inner.record_log(format!(
                    "ticket_revoked home_route_id={home_route_id} ticket_id={ticket_id} terminated_streams={terminated_streams}"
                ));
                let _ = mux.send_control(ControlMessage::RevokeTicketAck { ticket_id, terminated_streams });
            }
            ControlMessage::RotateRouteGen { new_route_gen, overlap_window_ms } => {
                // Hold per-route mutex across ownership check, durable save, and commit!
                let _route_guard = route_lock.lock().await;

                // Phase 1: Plan rotation without mutating in-memory state yet.
                let planned = {
                    let homes = inner.lock_homes();
                    let Some(slot) = homes.get(&home_route_id) else {
                        break;
                    };
                    if slot.home_conn_id != my_conn_id {
                        break;
                    }
                    slot.do_sm
                        .tickets
                        .plan_rotate_route_gen(new_route_gen, overlap_window_ms, now_wall_ms())
                        .map(|(rot, is_replay)| {
                            let mut meta = slot.do_sm.to_durable_metadata();
                            meta.durable_rev = slot.do_sm.durable_rev.saturating_add(1);
                            meta.current_route_gen = rot.active_route_gen;
                            meta.previous_route_gen = rot.previous_route_gen;
                            meta.overlap_expires_at_ms = rot.previous_route_gen.map(|_| rot.overlap_until_ms);
                            meta.rotation_durable_ack_id = Some(rot.durable_ack_id.clone());
                            meta.last_rotation_receipt = Some(RotationReceipt {
                                new_route_gen: rot.active_route_gen,
                                previous_route_gen: rot.previous_route_gen,
                                overlap_until_ms: rot.overlap_until_ms,
                                durable_ack_id: rot.durable_ack_id.clone(),
                            });
                            (rot, is_replay, meta)
                        })
                };

                match planned {
                    Ok((rot, is_replay, candidate_meta)) => {
                        // Phase 2: Persist durably BEFORE committing in memory and returning ACK!
                        if !is_replay && let Err(e) = inner.save_metadata(candidate_meta.clone()).await {
                            let _ = mux.send_control(ControlMessage::ControlError {
                                code: ResetCode::ProtocolError,
                                reason: format!("durable route rotation persist failed: {e}"),
                            });
                            continue;
                        }
                        if !is_replay {
                            let mut homes = inner.lock_homes();
                            let Some(slot) = homes.get_mut(&home_route_id) else {
                                break;
                            };
                            if slot.home_conn_id != my_conn_id {
                                break;
                            }
                            slot.do_sm.tickets.commit_rotate_route_gen(&rot);
                            slot.do_sm.durable_min_route_gen = rot.active_route_gen;
                            slot.do_sm.durable_rev = candidate_meta.durable_rev;
                        }
                        drop(_route_guard);
                        let _ = mux.send_control(ControlMessage::RotateRouteGenAck {
                            active_route_gen: rot.active_route_gen,
                            previous_route_gen: rot.previous_route_gen,
                            overlap_until_ms: rot.overlap_until_ms,
                            durable_ack_id: rot.durable_ack_id,
                        });
                    }
                    Err(e) => {
                        drop(_route_guard);
                        let _ = mux.send_control(ControlMessage::ControlError {
                            code: ResetCode::ProtocolError,
                            reason: e.to_string(),
                        });
                    }
                }
            }
            _ => {
                let _ = mux.send_control(ControlMessage::ControlError {
                    code: ResetCode::ProtocolError,
                    reason: "unexpected control message from home".into(),
                });
            }
        }
    }

    reject_opens.abort();

    // Home disconnected: acquire the SAME per-route mutation mutex and recheck `home_conn_id`
    // so old Home disconnect cleanup can NEVER race with a replacement Home registration!
    let orphaned_bridges = {
        let _route_guard = route_lock.lock().await;
        let mut homes = inner.lock_homes();
        if let Some(slot) = homes.get_mut(&home_route_id)
            && slot.home_conn_id == my_conn_id
        {
            slot.home_mux = None;
            slot.do_sm.state = RelayState::AwaitingHomeReregisterAndRevocationSync;
            slot.bridges.drain().map(|(_, b)| b).collect::<Vec<_>>()
        } else {
            Vec::new()
        }
    };
    for b in orphaned_bridges {
        b.client_reset.reset(ResetCode::HomeOffline, "HOME_OFFLINE");
        b.home_reset.reset(ResetCode::HomeOffline, "HOME_OFFLINE");
    }

    Ok(())
}

async fn handle_client_connection(
    inner: Arc<RelayInner>,
    ws: tokio_tungstenite::WebSocketStream<TcpStream>,
    home_route_id: String,
    header_ticket: Option<RedactedTicket>,
    header_purpose: TicketPurpose,
) -> Result<()> {
    let (mux, mut incoming_opens, mut ctrl_rx) =
        MuxSession::spawn(ws, inner.cfg.mux.clone(), 2, Some(Arc::clone(&inner.global_mem)))?;
    let mux = Arc::new(mux);

    let (ticket, claimed_purpose) = if let Some(t) = header_ticket {
        (t, header_purpose)
    } else {
        match tokio::time::timeout(inner.cfg.mux.handshake_timeout, ctrl_rx.recv()).await {
            Ok(Some(ControlMessage::ClientAuth { home_route_id: msg_home_id, ticket, purpose })) => {
                if msg_home_id != home_route_id {
                    let _ = mux.send_control(ControlMessage::ClientAuthReject {
                        code: ResetCode::TicketInvalid,
                        reason: "home_route_id mismatch".into(),
                    });
                    mux.flush_control(Duration::from_millis(500)).await;
                    return Err(RelayError::AuthFailed("home_route_id mismatch".into()));
                }
                (RedactedTicket::new(ticket), purpose)
            }
            Ok(Some(_)) => {
                let _ = mux.send_control(ControlMessage::ClientAuthReject {
                    code: ResetCode::ProtocolError,
                    reason: "expected ClientAuth control frame".into(),
                });
                mux.flush_control(Duration::from_millis(500)).await;
                return Err(RelayError::AuthFailed("expected ClientAuth control frame".into()));
            }
            Ok(None) => return Err(RelayError::Closed),
            Err(_) => return Err(RelayError::Timeout("client auth handshake")),
        }
    };

    if claimed_purpose == TicketPurpose::Pairing
        && let Err(RelayError::RateLimited { scope }) =
            inner.rate_limiter.check_pairing_ticket(&ticket.redacted_tag())
    {
        inner.record_log(format!(
            "client_auth_reject home_route_id={home_route_id} ticket={ticket} reason=rate_limited_{scope}"
        ));
        let _ = mux.send_control(ControlMessage::ClientAuthReject {
            code: ResetCode::RateLimited,
            reason: ResetCode::RateLimited.canonical_reason().into(),
        });
        mux.flush_control(Duration::from_millis(500)).await;
        return Err(RelayError::RateLimited { scope });
    }

    let initial_decision = {
        let homes = inner.lock_homes();
        match homes.get(&home_route_id) {
            Some(slot) => slot.do_sm.evaluate_client_open(&ticket, claimed_purpose, now_wall_ms()),
            None => OpenGateDecision::Reject {
                code: ResetCode::RelayRecovering,
                reason: ResetCode::RelayRecovering.canonical_reason().into(),
            },
        }
    };

    match initial_decision {
        OpenGateDecision::Allow { ticket_id, purpose, route_gen } => {
            inner.record_log(format!(
                "client_authenticated home_route_id={home_route_id} ticket={ticket} ticket_id={ticket_id} purpose={purpose:?}"
            ));
            mux.send_control(ControlMessage::ClientAuthAck { ticket_id, route_gen, purpose })?;
        }
        OpenGateDecision::Reject { code, reason } => {
            inner.record_log(format!(
                "client_auth_reject home_route_id={home_route_id} ticket={ticket} code={code:?}"
            ));
            let _ = mux.send_control(ControlMessage::ClientAuthReject { code, reason: reason.clone() });
            mux.flush_control(Duration::from_millis(500)).await;
            drain_rejected_opens(&mut incoming_opens, code, &reason).await;
            mux.flush_control(Duration::from_millis(500)).await;
            return Err(match code {
                ResetCode::RelayRecovering => RelayError::RelayRecovering,
                ResetCode::TicketRevoked => RelayError::TicketRevoked { ticket_id: ticket.redacted_tag() },
                ResetCode::TicketScopeViolation => RelayError::TicketScopeViolation(reason),
                _ => RelayError::AuthFailed(reason),
            });
        }
    }

    // Spawn each OPEN handler concurrently so multiple in-flight opens on the same connection
    // never head-of-line block each other while awaiting Home ACK (and RAII permits enforce caps!).
    while let Some(req) = incoming_opens.recv().await {
        let inner_open = Arc::clone(&inner);
        let home_id = home_route_id.clone();
        let ticket_clone = ticket.clone();
        tokio::spawn(async move {
            handle_client_open(inner_open, &home_id, &ticket_clone, claimed_purpose, req).await;
        });
    }

    Ok(())
}

async fn drain_rejected_opens(
    incoming_opens: &mut mpsc::Receiver<IncomingOpenRequest>,
    code: ResetCode,
    reason: &str,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
    while let Ok(Some(req)) = tokio::time::timeout_at(deadline, incoming_opens.recv()).await {
        req.reject(code, reason);
    }
}

async fn handle_client_open(
    inner: Arc<RelayInner>,
    home_route_id: &str,
    ticket: &RedactedTicket,
    session_purpose: TicketPurpose,
    req: IncomingOpenRequest,
) {
    // 0. If client already sent RST before accept, skip immediately without reserving permits!
    if req.is_cancelled() {
        return;
    }

    // 1. Enforce strict ticket purpose binding (pairing_route_ticket NEVER opens DeviceStream!).
    if req.meta.purpose != session_purpose {
        req.reject(
            ResetCode::TicketScopeViolation,
            "stream purpose does not match authenticated ticket scope",
        );
        return;
    }

    // 2. Rate limit per home_route_id and per pairing_route_ticket.
    if inner.rate_limiter.check_home_route(home_route_id).is_err() {
        req.reject(ResetCode::RateLimited, "RATE_LIMITED");
        return;
    }
    if req.meta.purpose == TicketPurpose::Pairing
        && inner.rate_limiter.check_pairing_ticket(&ticket.redacted_tag()).is_err()
    {
        req.reject(ResetCode::RateLimited, "PAIRING_TICKET_RATE_LIMITED");
        return;
    }

    // 3. Atomically reserve global stream slot BEFORE awaiting Home ACK.
    if !inner.try_reserve_global_stream() {
        req.reject(ResetCode::StreamLimitExceeded, "GLOBAL_STREAM_LIMIT");
        return;
    }

    // 4. Atomically reserve bridge forwarding buffer memory (2 * slice_size) in global_mem!
    let slice_size = inner.cfg.mux.max_frame_slice.min(64 * 1024);
    let bridge_buf_bytes = slice_size.saturating_mul(2);
    if !inner.global_mem.try_reserve(bridge_buf_bytes) {
        inner.active_bridges.fetch_sub(1, Ordering::AcqRel);
        req.reject(ResetCode::MemoryLimitExceeded, "BRIDGE_MEMORY_LIMIT");
        return;
    }

    // 5. Under `homes` lock, verify DO gate + ticket auth + per-ticket stream cap, and atomically
    //    increment `ticket_stream_counts[ticket_id]` to construct RAII `StreamBridgePermit`!
    let (home_mux, ticket_id, route_gen, permit) = {
        let mut homes = inner.lock_homes();
        let Some(slot) = homes.get_mut(home_route_id) else {
            drop(homes);
            inner.global_mem.release(bridge_buf_bytes);
            inner.active_bridges.fetch_sub(1, Ordering::AcqRel);
            req.reject(ResetCode::RelayRecovering, "RELAY_RECOVERING");
            return;
        };

        let now = now_wall_ms();
        let decision = slot.do_sm.evaluate_client_open(ticket, req.meta.purpose, now);
        let (ticket_id, route_gen) = match decision {
            OpenGateDecision::Allow { ticket_id, route_gen, .. } => (ticket_id, route_gen),
            OpenGateDecision::Reject { code, reason } => {
                drop(homes);
                inner.global_mem.release(bridge_buf_bytes);
                inner.active_bridges.fetch_sub(1, Ordering::AcqRel);
                req.reject(code, reason);
                return;
            }
        };

        let Some(hmux) = slot.home_mux.as_ref().map(Arc::clone) else {
            drop(homes);
            inner.global_mem.release(bridge_buf_bytes);
            inner.active_bridges.fetch_sub(1, Ordering::AcqRel);
            req.reject(ResetCode::HomeOffline, "HOME_OFFLINE");
            return;
        };

        let max_for_ticket = slot
            .do_sm
            .tickets
            .authenticate(ticket, req.meta.purpose, now)
            .map_or(0, |a| a.max_concurrent_streams as usize);
        let current_for_ticket = slot.ticket_stream_counts.get(&ticket_id).copied().unwrap_or(0);
        if current_for_ticket >= max_for_ticket {
            drop(homes);
            inner.global_mem.release(bridge_buf_bytes);
            inner.active_bridges.fetch_sub(1, Ordering::AcqRel);
            req.reject(ResetCode::StreamLimitExceeded, "TICKET_STREAM_LIMIT");
            return;
        }

        let bridge_id = inner.next_bridge_id.fetch_add(1, Ordering::Relaxed);
        *slot.ticket_stream_counts.entry(ticket_id.clone()).or_insert(0) += 1;

        let permit = StreamBridgePermit {
            inner: Arc::clone(&inner),
            home_route_id: home_route_id.to_string(),
            ticket_id: ticket_id.clone(),
            bridge_id,
            reserved_mem_bytes: bridge_buf_bytes,
        };
        (hmux, ticket_id, route_gen, permit)
    };

    // From this point on, `permit` guarantees exact cleanup on EVERY exit path (error, timeout,
    // task cancellation, post-ACK rejection, revocation, or normal completion)!
    let home_stream = match home_mux
        .open_stream(OpenMeta {
            purpose: req.meta.purpose,
            ticket_id: Some(ticket_id.clone()),
            route_gen: Some(route_gen),
        })
        .await
    {
        Ok(s) => s,
        Err(RelayError::StreamReset { code, reason, .. }) => {
            req.reject(code, reason);
            return;
        }
        Err(_) => {
            req.reject(ResetCode::HomeOffline, "HOME_STREAM_OPEN_FAILED");
            return;
        }
    };

    // Re-check recovery/revocation gate after awaiting Home ACK.
    let still_allowed = {
        let homes = inner.lock_homes();
        homes.get(home_route_id).is_some_and(|slot| {
            matches!(
                slot.do_sm.evaluate_client_open(ticket, req.meta.purpose, now_wall_ms()),
                OpenGateDecision::Allow { .. }
            )
        })
    };
    if !still_allowed {
        home_stream.reset(ResetCode::RelayRecovering, "RELAY_RECOVERING");
        req.reject(ResetCode::RelayRecovering, "RELAY_RECOVERING");
        return;
    }

    let client_stream = match req.accept() {
        Ok(s) => s,
        Err(_) => {
            home_stream.reset(ResetCode::PeerDisconnected, "client accept failed");
            return;
        }
    };

    let client_reset = client_stream.reset_handle();
    let home_reset = home_stream.reset_handle();

    {
        let mut homes = inner.lock_homes();
        if let Some(slot) = homes.get_mut(home_route_id) {
            slot.bridges.insert(
                permit.bridge_id,
                ActiveBridge {
                    ticket_id,
                    client_reset: client_reset.clone(),
                    home_reset: home_reset.clone(),
                },
            );
        }
    }

    tokio::spawn(async move {
        // Hold RAII `permit` for the entire lifetime of the bidirectional bridge!
        let _permit = permit;
        bridge_bidirectional_streams(client_stream, home_stream, client_reset, home_reset, slice_size).await;
    });
}

async fn bridge_bidirectional_streams(
    client_stream: RelayByteStream,
    home_stream: RelayByteStream,
    client_reset: StreamResetHandle,
    home_reset: StreamResetHandle,
    buf_size: usize,
) {
    let (mut c_rd, mut c_wr) = tokio::io::split(client_stream);
    let (mut h_rd, mut h_wr) = tokio::io::split(home_stream);

    let c2h_client_rst = client_reset.clone();
    let c2h_home_rst = home_reset.clone();
    let c_to_h = async move {
        let mut buf = vec![0u8; buf_size];
        loop {
            match c_rd.read(&mut buf).await {
                Ok(0) => {
                    if let Err(e) = h_wr.shutdown().await {
                        let code = classify_io_reset(&e);
                        c2h_client_rst.reset(code, e.to_string());
                        c2h_home_rst.reset(code, e.to_string());
                    }
                    break;
                }
                Ok(n) => {
                    if let Err(e) = h_wr.write_all(&buf[..n]).await {
                        let code = classify_io_reset(&e);
                        c2h_client_rst.reset(code, e.to_string());
                        c2h_home_rst.reset(code, e.to_string());
                        break;
                    }
                }
                Err(e) => {
                    let code = classify_io_reset(&e);
                    c2h_home_rst.reset(code, e.to_string());
                    c2h_client_rst.reset(code, e.to_string());
                    break;
                }
            }
        }
    };

    let h2c_client_rst = client_reset;
    let h2c_home_rst = home_reset;
    let h_to_c = async move {
        let mut buf = vec![0u8; buf_size];
        loop {
            match h_rd.read(&mut buf).await {
                Ok(0) => {
                    if let Err(e) = c_wr.shutdown().await {
                        let code = classify_io_reset(&e);
                        h2c_home_rst.reset(code, e.to_string());
                        h2c_client_rst.reset(code, e.to_string());
                    }
                    break;
                }
                Ok(n) => {
                    if let Err(e) = c_wr.write_all(&buf[..n]).await {
                        let code = classify_io_reset(&e);
                        h2c_home_rst.reset(code, e.to_string());
                        h2c_client_rst.reset(code, e.to_string());
                        break;
                    }
                }
                Err(e) => {
                    let code = classify_io_reset(&e);
                    h2c_client_rst.reset(code, e.to_string());
                    h2c_home_rst.reset(code, e.to_string());
                    break;
                }
            }
        }
    };

    tokio::join!(c_to_h, h_to_c);
}

fn classify_io_reset(err: &io::Error) -> ResetCode {
    let msg = err.to_string();
    if msg.contains("StallTimeout") || msg.contains("STALL_TIMEOUT") {
        ResetCode::StallTimeout
    } else if msg.contains("TicketRevoked") || msg.contains("TICKET_REVOKED") {
        ResetCode::TicketRevoked
    } else if msg.contains("RelayRecovering") || msg.contains("RELAY_RECOVERING") {
        ResetCode::RelayRecovering
    } else if msg.contains("Truncated") {
        ResetCode::Truncated
    } else {
        ResetCode::PeerDisconnected
    }
}
