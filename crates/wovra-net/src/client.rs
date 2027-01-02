//! mTLS 1.3 sync client, high-priority control events, offline narrowing reconciliation,
//! automatic reconnect, online-only approval decider, and HEAD-verified 1 MiB resumable
//! chunked object transfer.

use crate::relay_transport::{RouteSelector, Transport};
use crate::{
    error::{NetError, Result},
    http1::{OBJECT_CHUNK_BYTES, parse_content_range_span, send_http_request},
    pairing::{PairedIdentity, now_wall_ms},
    pki::{constant_time_eq, mtls_client_config, random_bytes, server_name_for_addr},
    server::{FeedHead, MAX_WORKBENCH_RPC_BODY_BYTES, NarrowedFromAllEvent, SessionAccessSpec},
};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::TcpStream,
    sync::{Notify, mpsc, oneshot},
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
use wovra_client::{
    ApprovalView, ClientError, ClientNext, SessionPolicyAction, SessionPolicyOutcome, WovraClient,
};
use wovra_protocol::{
    DEFAULT_MAX_FRAME, Feed, decode, encode, envelope, freeze_command, hex, sha256,
    v1::{self, ErrorCode, Verdict, command::Kind, envelope::Body},
};
use wovra_relay::TicketPurpose;

const MAX_DATA_EVENT_QUEUE: usize = 512;
const MAX_SYNC_PASSES: usize = 32;
const SYNC_DRAIN_DEADLINE: Duration = Duration::from_secs(15);
/// Default offline authorization lease duration renewed after successful online reconciliation (24h).
pub const DEFAULT_OFFLINE_GRANT_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// Proactive online grant renewal margin before expiry (1h).
pub const DEFAULT_GRANT_REFRESH_MARGIN_MS: u64 = 60 * 60 * 1000;

/// Deterministic test pause hook triggered right before fetching page 2 (`cursor > 0`) of
/// `GET /v1/sessions` so tests can exercise concurrent calls (e.g. `set_active_session`) mid-pagination.
#[derive(Debug)]
pub struct DirectoryPagePauseHook {
    pub entered: Notify,
    pub release: Notify,
    armed: AtomicBool,
}

impl DirectoryPagePauseHook {
    pub fn new() -> Self {
        Self { entered: Notify::new(), release: Notify::new(), armed: AtomicBool::new(false) }
    }

    pub fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    fn take_armed(&self) -> bool {
        self.armed.swap(false, Ordering::SeqCst)
    }
}

impl Default for DirectoryPagePauseHook {
    fn default() -> Self {
        Self::new()
    }
}

/// Configuration options for [`SyncClient::connect_with_options`].
#[derive(Debug, Clone)]
pub struct SyncClientOptions {
    pub staging_dir: PathBuf,
    pub routes: Option<Arc<RouteSelector>>,
    /// `true` for the built-in `HomeLocal` desktop operator (`wovrad`): skips writing the 24h
    /// mobile offline grant lease so desktop never locks out after >24h idle (P1-1).
    pub local_operator: bool,
    pub offline_grant_ttl_ms: u64,
    pub grant_refresh_margin_ms: u64,
    pub grant_check_interval: Duration,
    pub sync_pass_timeout: Duration,
    pub max_sync_passes: usize,
    pub max_commands_per_pass: usize,
    pub shutdown_timeout: Duration,
    /// Test-only: fail the very first `authorized_session_directory` call AFTER `Welcome` and
    /// writer/reader tasks have already started (P1-4).
    pub fail_initial_directory_for_test: bool,
    /// Test-only: block `writer_task` on `stop_rx` to exercise explicit `abort() + await` on
    /// `shutdown()` timeout (P1-4).
    pub block_writer_on_shutdown_for_test: bool,
    /// Test-only: enable `client.simulate_disk_full_for_test(true)` right after `Welcome` succeeds
    /// and before `reconcile_authorization` runs (R5 P0-2).
    pub enable_disk_full_after_welcome_for_test: bool,
    /// Test-only: tracks live writer+reader I/O tasks via RAII `Drop` guard.
    pub live_io_tasks_counter_for_test: Option<Arc<AtomicUsize>>,
    /// Test-only: pause directory pagination right before fetching page 2 (`cursor > 0`).
    pub pause_on_directory_second_page_for_test: Option<Arc<DirectoryPagePauseHook>>,
}

impl SyncClientOptions {
    pub fn mobile(staging_dir: PathBuf) -> Self {
        Self {
            staging_dir,
            routes: None,
            local_operator: false,
            offline_grant_ttl_ms: DEFAULT_OFFLINE_GRANT_TTL_MS,
            grant_refresh_margin_ms: DEFAULT_GRANT_REFRESH_MARGIN_MS,
            grant_check_interval: Duration::from_secs(30),
            sync_pass_timeout: Duration::from_secs(3),
            max_sync_passes: MAX_SYNC_PASSES,
            max_commands_per_pass: 64,
            shutdown_timeout: Duration::from_secs(2),
            fail_initial_directory_for_test: false,
            block_writer_on_shutdown_for_test: false,
            enable_disk_full_after_welcome_for_test: false,
            live_io_tasks_counter_for_test: None,
            pause_on_directory_second_page_for_test: None,
        }
    }

    pub fn local_operator(staging_dir: PathBuf) -> Self {
        Self {
            staging_dir,
            routes: None,
            local_operator: true,
            offline_grant_ttl_ms: DEFAULT_OFFLINE_GRANT_TTL_MS,
            grant_refresh_margin_ms: DEFAULT_GRANT_REFRESH_MARGIN_MS,
            grant_check_interval: Duration::from_secs(30),
            sync_pass_timeout: Duration::from_secs(3),
            max_sync_passes: MAX_SYNC_PASSES,
            max_commands_per_pass: 64,
            shutdown_timeout: Duration::from_secs(2),
            fail_initial_directory_for_test: false,
            block_writer_on_shutdown_for_test: false,
            enable_disk_full_after_welcome_for_test: false,
            live_io_tasks_counter_for_test: None,
            pause_on_directory_second_page_for_test: None,
        }
    }
}

/// Strict completion state for a `sync_once` cycle. `last_sync_ms` ONLY advances on `Complete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncOutcome {
    Complete,
    Incomplete,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncStatus {
    pub connected: bool,
    pub revoked: bool,
    pub outcome: SyncOutcome,
    pub last_sync_ms: u64,
    pub home_id: String,
    pub home_epoch: u64,
    pub policy_generation: u64,
    pub pending_outbox_count: u64,
    pub last_error: Option<String>,
    /// Authoritative session directory verified during the most recent reconciliation pass (P0-1).
    pub session_directory: Option<SessionDirectory>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncMetrics {
    pub connect_ms: u64,
    pub catchup_ms: u64,
    pub last_event_latency_ms: u64,
    pub bytes_rx: u64,
    pub bytes_tx: u64,
    pub reconnect_count: u64,
}

/// Authoritative session access directory returned by Home `GET /v1/sessions` and reconciled
/// against the local replica.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDirectory {
    pub access: SessionAccessSpec,
    pub sessions: Vec<String>,
    pub policy_generation: u64,
    #[serde(default)]
    pub revoked_sessions: Vec<String>,
    #[serde(default)]
    pub reauthorized_sessions: Vec<String>,
    #[serde(default)]
    pub session_heads: BTreeMap<String, FeedHead>,
    /// Authoritative per-session last revocation generation recorded by Home for this device.
    #[serde(default)]
    pub session_revoked_gens: BTreeMap<String, u64>,
    /// Authoritative `All -> Only(kept)` narrowing history recorded by Home for this device.
    #[serde(default)]
    pub narrowed_from_all_events: Vec<NarrowedFromAllEvent>,
}

impl SessionDirectory {
    pub fn covers(&self, session: &str) -> bool {
        match &self.access {
            SessionAccessSpec::All => true,
            SessionAccessSpec::Only { sessions } => sessions.iter().any(|s| s == session),
        }
    }

    /// Returns the highest authoritative `policy_generation` at which Home revoked `session`
    /// for this device (combining explicit `session_revoked_gens` and `All -> Only` narrowing
    /// events where `session` was NOT in `kept_sessions`). Returns `0` if never revoked.
    pub fn last_revoked_gen_for(&self, session: &str) -> u64 {
        let mut rev = self.session_revoked_gens.get(session).copied().unwrap_or(0);
        for ev in &self.narrowed_from_all_events {
            if !ev.kept_sessions.iter().any(|s| s == session) {
                rev = rev.max(ev.policy_gen);
            }
        }
        rev
    }
}

/// Live events pushed by the background mTLS WSS listener.
/// Control events (`DeviceRevoked`, `SessionRevoked`, `Disconnected`) live in a dedicated
/// high-priority queue that is NEVER evicted by normal data events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncEvent {
    BlocksChanged { session: String, max_ord: u64, generation: u64 },
    SessionRevoked { session: String, reason: String, policy_generation: u64 },
    DeviceRevoked { reason: String },
    Disconnected { reason: String },
    ApprovalsUpdated,
    OutboxUpdated { session: String },
}

/// Verified object payload returned by [`fetch_object_chunked_with_meta`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedObject {
    pub bytes: Vec<u8>,
    pub session_generation: u64,
}

struct DirectoryPage {
    all_sessions_mode: bool,
    sessions: Vec<String>,
    snapshot_policy_gen: u64,
    session_heads: BTreeMap<String, FeedHead>,
    session_revoked_gens: BTreeMap<String, u64>,
    narrowed_from_all_events: Vec<NarrowedFromAllEvent>,
    has_more: bool,
    next_cursor: Option<usize>,
}

enum CommandReply {
    Accepted,
    Error(v1::Error),
}

enum ClientWsOut {
    Binary(Vec<u8>),
    Ping(Vec<u8>),
}

struct LiveLink {
    out_tx: mpsc::Sender<ClientWsOut>,
    pending_cmds: Arc<Mutex<HashMap<String, oneshot::Sender<CommandReply>>>>,
    pending_pongs: Arc<Mutex<HashMap<Vec<u8>, oneshot::Sender<()>>>>,
    stop: Option<oneshot::Sender<()>>,
    writer_task: Option<tokio::task::JoinHandle<()>>,
    reader_task: Option<tokio::task::JoinHandle<()>>,
}

struct SyncInner {
    status: SyncStatus,
    metrics: SyncMetrics,
    link: Option<LiveLink>,
    disconnected_manually: bool,
    connected_once: bool,
    /// High-priority control events (`DeviceRevoked`, `SessionRevoked`, `Disconnected`): NEVER evicted by data events.
    control_events: VecDeque<SyncEvent>,
    /// Bounded FIFO for ordinary data events (`BlocksChanged`, `ApprovalsUpdated`, `OutboxUpdated`).
    data_events: VecDeque<SyncEvent>,
    /// Per-session monotonic download cancellation epochs (bumped on session/device revocation).
    session_download_epoch: HashMap<String, u64>,
    global_download_epoch: u64,
}

impl SyncInner {
    fn push_control_event(&mut self, ev: SyncEvent) {
        self.control_events.push_back(ev);
    }

    fn push_data_event(&mut self, ev: SyncEvent) {
        if self.data_events.len() >= MAX_DATA_EVENT_QUEUE {
            self.data_events.pop_front();
        }
        self.data_events.push_back(ev);
    }

    fn bump_session_download_epoch(&mut self, session: &str) {
        let entry = self.session_download_epoch.entry(session.to_owned()).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    fn download_tokens(&self, session: &str) -> (u64, u64) {
        (self.global_download_epoch, self.session_download_epoch.get(session).copied().unwrap_or(0))
    }
}

/// Stable directory slug scoping staging files to `(workspace, home_cert_fp, device_id)`.
pub fn identity_staging_key(identity: &PairedIdentity) -> String {
    let raw = format!(
        "{}\0{}\0{}",
        identity.workspace,
        identity.home_cert_fp.to_ascii_lowercase(),
        identity.device_id
    );
    hex(&sha256(raw.as_bytes()))[..16].to_owned()
}

/// Stable directory slug for a single session inside an identity's staging tree.
pub fn session_staging_tag(session: &str) -> String {
    hex(&sha256(session.as_bytes()))[..16].to_owned()
}

/// Computes the exact generation-scoped staging directory `<root>/<identity_key>/<session_tag>/g<gen>`.
pub fn object_staging_dir(
    root: &Path,
    identity: &PairedIdentity,
    session: &str,
    session_generation: u64,
) -> PathBuf {
    root.join(identity_staging_key(identity))
        .join(session_staging_tag(session))
        .join(format!("g{session_generation}"))
}

struct TaskDropGuard(Option<Arc<AtomicUsize>>);

impl TaskDropGuard {
    fn enter(counter: Option<Arc<AtomicUsize>>) -> Self {
        if let Some(ref c) = counter {
            c.fetch_add(1, Ordering::SeqCst);
        }
        Self(counter)
    }
}

impl Drop for TaskDropGuard {
    fn drop(&mut self) {
        if let Some(ref c) = self.0 {
            c.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Thread-safe mTLS 1.3 sync client bound to a `WovraClient` replica and `PairedIdentity`.
pub struct SyncClient {
    client: Arc<WovraClient>,
    identity: PairedIdentity,
    active_session: RwLock<String>,
    options: SyncClientOptions,
    fail_initial_dir_once: AtomicBool,
    inner: Arc<Mutex<SyncInner>>,
    msg_seq: AtomicU64,
    ping_seq: AtomicU64,
    in_flight_rx: Arc<AtomicU64>,
    had_receive_error: Arc<AtomicBool>,
    rx_notify: Arc<Notify>,
    reconnect_notify: Arc<Notify>,
    revoked_flag: Arc<AtomicBool>,
    reconnect_lock: tokio::sync::Mutex<()>,
}

impl SyncClient {
    /// Connects over mTLS 1.3 using a default staging directory next to the replica DB.
    pub async fn connect(
        client: Arc<WovraClient>,
        identity: PairedIdentity,
        active_session: String,
    ) -> Result<Arc<Self>> {
        let staging_dir = client.path().parent().unwrap_or_else(|| Path::new(".")).join("object-staging");
        Self::connect_with_options(client, identity, active_session, SyncClientOptions::mobile(staging_dir))
            .await
    }

    /// Connects over mTLS 1.3 (TLS 1.3 only, 0-RTT disabled) with an explicit protected
    /// `staging_dir` for `(identity, session, generation)`-scoped 1 MiB resumable downloads.
    pub async fn connect_with_staging(
        client: Arc<WovraClient>,
        identity: PairedIdentity,
        active_session: String,
        staging_dir: PathBuf,
    ) -> Result<Arc<Self>> {
        Self::connect_with_options(client, identity, active_session, SyncClientOptions::mobile(staging_dir))
            .await
    }

    /// Connects with full [`SyncClientOptions`] (mobile vs `HomeLocal` operator, proactive grant
    /// renewal intervals, sync pass timeouts). Guarantees zero orphan WSS connections or
    /// background tasks if initialization fails at any step (P1-5).
    pub async fn connect_with_options(
        client: Arc<WovraClient>,
        identity: PairedIdentity,
        active_session: String,
        mut options: SyncClientOptions,
    ) -> Result<Arc<Self>> {
        if client.is_device_revoked().unwrap_or(false) {
            return Err(NetError::DeviceRevoked("device has been revoked".into()));
        }
        if options.routes.is_none()
            && let Some(credential) = identity.relay.clone()
        {
            options.routes =
                Some(Arc::new(RouteSelector::configured(credential, TicketPurpose::DeviceStream, None)?));
        }
        let pending_outbox_count = client.pending_outbox_count().unwrap_or(0);
        let (home_id, home_epoch) = client.home_identity().ok().flatten().unwrap_or_default();
        let fail_initial_dir = options.fail_initial_directory_for_test;
        let this = Arc::new(Self {
            client,
            identity,
            active_session: RwLock::new(active_session),
            options,
            fail_initial_dir_once: AtomicBool::new(fail_initial_dir),
            inner: Arc::new(Mutex::new(SyncInner {
                status: SyncStatus {
                    connected: false,
                    revoked: false,
                    outcome: SyncOutcome::Incomplete,
                    last_sync_ms: 0,
                    home_id,
                    home_epoch,
                    policy_generation: 0,
                    pending_outbox_count,
                    last_error: None,
                    session_directory: None,
                },
                metrics: SyncMetrics::default(),
                link: None,
                disconnected_manually: false,
                connected_once: false,
                control_events: VecDeque::new(),
                data_events: VecDeque::new(),
                session_download_epoch: HashMap::new(),
                global_download_epoch: 0,
            })),
            msg_seq: AtomicU64::new(1),
            ping_seq: AtomicU64::new(1),
            in_flight_rx: Arc::new(AtomicU64::new(0)),
            had_receive_error: Arc::new(AtomicBool::new(false)),
            rx_notify: Arc::new(Notify::new()),
            reconnect_notify: Arc::new(Notify::new()),
            revoked_flag: Arc::new(AtomicBool::new(false)),
            reconnect_lock: tokio::sync::Mutex::new(()),
        });
        // P1-5: Do NOT spawn the resident background supervisor until initial link + sync succeed.
        // If either fails, actively close the WSS link and await reader/writer task exit first!
        if let Err(e) = this.establish_link().await {
            this.shutdown().await;
            return Err(e);
        }
        if let Err(e) = this.sync_once().await {
            this.shutdown().await;
            return Err(e);
        }
        this.spawn_auto_reconnect_supervisor();
        Ok(this)
    }

    /// Background supervisor that:
    /// 1. Wakes on unexpected WSS disconnects and automatically reconnects with exponential backoff.
    /// 2. For mobile clients (`!local_operator`), proactively renews the offline grant before
    ///    expiry while online so long-running online sessions cross 24h without interruption (P1-1).
    fn spawn_auto_reconnect_supervisor(self: &Arc<Self>) {
        let weak: Weak<Self> = Arc::downgrade(self);
        let check_interval = self.options.grant_check_interval;
        tokio::spawn(async move {
            loop {
                let notify = {
                    let Some(me) = weak.upgrade() else { break };
                    Arc::clone(&me.reconnect_notify)
                };
                // Wait with no strong ref held so dropping `SyncClient` ends this task cleanly.
                tokio::select! {
                    _ = notify.notified() => {}
                    _ = tokio::time::sleep(check_interval) => {}
                }

                let Some(me) = weak.upgrade() else { return };
                if me.revoked_flag.load(Ordering::SeqCst) {
                    return;
                }
                let (manual, already_connected) = me
                    .inner
                    .lock()
                    .map(|g| (g.disconnected_manually, g.status.connected && g.link.is_some()))
                    .unwrap_or((true, false));
                if manual {
                    continue;
                }
                if already_connected {
                    // Online proactive grant refresh before expiry (P1-1).
                    let _ = me.ensure_online_grant_fresh().await;
                    continue;
                }
                drop(me);

                let mut backoff_ms: u64 = 200;
                loop {
                    let Some(me) = weak.upgrade() else { return };
                    if me.revoked_flag.load(Ordering::SeqCst) {
                        return;
                    }
                    let (manual, already_connected) = me
                        .inner
                        .lock()
                        .map(|g| (g.disconnected_manually, g.status.connected && g.link.is_some()))
                        .unwrap_or((true, false));
                    if manual || already_connected {
                        break;
                    }
                    match me.reconnect_if_needed().await {
                        Ok(st) if st.connected => break,
                        Err(
                            NetError::DeviceRevoked(_)
                            | NetError::TlsUntrusted(_)
                            | NetError::PermissionDenied(_),
                        ) => return,
                        _ => {}
                    }
                    drop(me);
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    backoff_ms = (backoff_ms * 2).min(3000);
                }
            }
        });
    }

    /// Proactively refreshes a mobile replica's offline grant when online and within
    /// `grant_refresh_margin_ms` of expiry (or already crossed expiry while continuously online)
    /// by running a full `sync_once()` — so offline grant renewal ONLY commits at `SyncOutcome::Complete` (P1-2).
    pub async fn ensure_online_grant_fresh(self: &Arc<Self>) -> Result<bool> {
        if self.options.local_operator || self.revoked_flag.load(Ordering::SeqCst) {
            return Ok(false);
        }
        let connected = self.inner.lock().map(|g| g.status.connected).unwrap_or(false);
        if !connected {
            return Ok(false);
        }
        let needs_refresh = match self.client.offline_grant_remaining_ms()? {
            Some(rem) => rem <= self.options.grant_refresh_margin_ms,
            None => false,
        };
        if needs_refresh {
            let st = self.sync_once().await?;
            return Ok(st.outcome == SyncOutcome::Complete);
        }
        Ok(false)
    }

    /// Returns `true` if the active session is not yet ready, still has gaps, or has pending outbox work.
    pub fn active_session_needs_catchup(&self) -> bool {
        if self.client.deliverable_outbox_count().unwrap_or(0) > 0 {
            return true;
        }
        let sess = self.current_active_session();
        match self.client.stats(&sess) {
            Ok(st) => !st.locked && (!st.ready || st.gap_count > 0),
            Err(_) => true,
        }
    }

    fn current_policy_generation(&self) -> u64 {
        self.inner.lock().map(|g| g.status.policy_generation).unwrap_or(0)
    }

    fn current_active_session(&self) -> String {
        self.active_session.read().map(|s| s.clone()).unwrap_or_else(|_| "main".to_owned())
    }

    /// Switches the active subscribed session dynamically and sends ONLY the session
    /// subscription/catchup request (`max_commands = 0` — NEVER drains outbox commands!
    /// Outbox commands are drained strictly inside `sync_once()` AFTER complete directory
    /// pagination and reconciliation succeed, R9 Item 2).
    pub async fn set_active_session(&self, session: String) -> Result<()> {
        if self.revoked_flag.load(Ordering::SeqCst) {
            return Err(NetError::DeviceRevoked("device has been revoked".into()));
        }
        if session.trim().is_empty() {
            return Err(NetError::Invalid("session must not be empty".into()));
        }
        if let Ok(mut guard) = self.active_session.write() {
            *guard = session.clone();
        }
        let out_tx = self.inner.lock().ok().and_then(|g| g.link.as_ref().map(|l| l.out_tx.clone()));
        if let Some(tx) = out_tx {
            let frames = self.client.outgoing(Some(&session), &[], 40, 200, 0)?;
            for frame in frames {
                tx.send(ClientWsOut::Binary(frame))
                    .await
                    .map_err(|_| NetError::Network("failed to send session subscribe".into()))?;
            }
        }
        Ok(())
    }

    /// Fetches one snapshot-bound paginated slice of Home `GET /v1/sessions` and returns
    /// `(page, raw_body_bytes)`.
    async fn fetch_session_directory_page(
        &self,
        since_gen: u64,
        cursor: usize,
        limit: usize,
    ) -> Result<(DirectoryPage, usize)> {
        let mut tls = connect_mtls_routed(&self.identity, self.options.routes.as_deref()).await?;
        let req_path = format!("/v1/sessions?since_gen={since_gen}&cursor={cursor}&limit={limit}");
        let resp =
            send_http_request(&mut tls, "GET", &req_path, &self.identity.sync_addr, &[], &[], 256 * 1024)
                .await?;
        if resp.status == 401 {
            if is_confirmed_device_revoked_http(&resp) {
                self.mark_revoked("device revoked");
                return Err(NetError::DeviceRevoked("device revoked".into()));
            }
            return Err(NetError::PermissionDenied("unauthorized for /v1/sessions".into()));
        }
        if resp.status == 403 {
            return Err(NetError::PermissionDenied("read role required for /v1/sessions".into()));
        }
        if resp.status != 200 {
            return Err(NetError::Network(format!("GET /v1/sessions failed (HTTP {})", resp.status)));
        }
        let body_len = resp.body.len();
        let v: serde_json::Value = serde_json::from_slice(&resp.body)?;
        let sessions: Vec<String> = serde_json::from_value(
            v.get("sessions")
                .cloned()
                .ok_or_else(|| NetError::Invalid("/v1/sessions missing sessions field".into()))?,
        )?;
        let all_sessions_mode = match v.get("session_access_mode").and_then(|x| x.as_str()) {
            Some("all") => true,
            Some("only") => false,
            _ => match v.get("session_access") {
                Some(sa) => {
                    matches!(serde_json::from_value::<SessionAccessSpec>(sa.clone())?, SessionAccessSpec::All)
                }
                None => v.get("all_sessions").and_then(|x| x.as_bool()) == Some(true),
            },
        };
        let policy_generation = v.get("policy_generation").and_then(|x| x.as_u64()).unwrap_or(0);
        let snapshot_policy_gen =
            v.get("snapshot_policy_gen").and_then(|x| x.as_u64()).unwrap_or(policy_generation);
        let session_heads: BTreeMap<String, FeedHead> =
            v.get("session_heads").and_then(|x| serde_json::from_value(x.clone()).ok()).unwrap_or_default();
        let session_revoked_gens: BTreeMap<String, u64> = v
            .get("session_revoked_gens")
            .and_then(|x| serde_json::from_value(x.clone()).ok())
            .unwrap_or_default();
        let narrowed_from_all_events: Vec<NarrowedFromAllEvent> = v
            .get("narrowed_from_all_events")
            .and_then(|x| serde_json::from_value(x.clone()).ok())
            .unwrap_or_default();
        let has_more = v.get("has_more").and_then(|x| x.as_bool()).unwrap_or(false);
        let next_cursor = v.get("next_cursor").and_then(|x| x.as_u64()).map(|x| x as usize);
        Ok((
            DirectoryPage {
                all_sessions_mode,
                sessions,
                snapshot_policy_gen,
                session_heads,
                session_revoked_gens,
                narrowed_from_all_events,
                has_more,
                next_cursor,
            },
            body_len,
        ))
    }

    /// Queries Home `GET /v1/sessions` incrementally (`since_gen = min_completed_policy_gen`) across
    /// all snapshot-bound chunked pages until `has_more == false`, reassembling chunked `sessions`,
    /// `session_heads`, `session_revoked_gens`, and chunked `kept_sessions` of `All -> Only` events.
    /// Restarts from page 0 if Home's `snapshot_policy_gen` advances mid-pagination.
    /// Returns `(directory, pages_fetched, max_page_bytes)`.
    pub async fn authorized_session_directory_with_stats(&self) -> Result<(SessionDirectory, usize, usize)> {
        if self.revoked_flag.load(Ordering::SeqCst) {
            return Err(NetError::DeviceRevoked("device has been revoked".into()));
        }
        if self.fail_initial_dir_once.swap(false, Ordering::SeqCst) {
            return Err(NetError::Network("injected post-Welcome initial directory failure".into()));
        }
        const MAX_SNAPSHOT_RESTARTS: usize = 8;
        const PAGE_LIMIT: usize = 1024;
        let since_gen = self.client.min_completed_policy_gen_for_reconcile()?;
        let mut restarts = 0usize;
        loop {
            let mut cursor = 0usize;
            let mut snapshot_gen: Option<u64> = None;
            let mut all_sessions_mode: Option<bool> = None;
            let mut all_sessions: Vec<String> = Vec::new();
            let mut all_heads: BTreeMap<String, FeedHead> = BTreeMap::new();
            let mut all_revoked_gens: BTreeMap<String, u64> = BTreeMap::new();
            let mut narrow_by_gen: BTreeMap<u64, Vec<String>> = BTreeMap::new();
            let mut restarted = false;
            let mut pages_fetched = 0usize;
            let mut max_page_bytes = 0usize;

            loop {
                if cursor > 0
                    && let Some(ref hook) = self.options.pause_on_directory_second_page_for_test
                    && hook.take_armed()
                {
                    hook.entered.notify_waiters();
                    hook.release.notified().await;
                }
                let (page, body_len) =
                    self.fetch_session_directory_page(since_gen, cursor, PAGE_LIMIT).await?;
                pages_fetched += 1;
                max_page_bytes = max_page_bytes.max(body_len);
                if let Some(expected_gen) = snapshot_gen {
                    if page.snapshot_policy_gen != expected_gen {
                        // Snapshot advanced mid-pagination: discard old pages & restart from cursor 0!
                        restarted = true;
                        break;
                    }
                } else {
                    snapshot_gen = Some(page.snapshot_policy_gen);
                    all_sessions_mode = Some(page.all_sessions_mode);
                }
                all_sessions.extend(page.sessions);
                all_heads.extend(page.session_heads);
                for (s, g) in page.session_revoked_gens {
                    all_revoked_gens.entry(s).and_modify(|cur| *cur = (*cur).max(g)).or_insert(g);
                }
                for ev in page.narrowed_from_all_events {
                    narrow_by_gen.entry(ev.policy_gen).or_default().extend(ev.kept_sessions);
                }

                if !page.has_more {
                    break;
                }
                let Some(next) = page.next_cursor else {
                    return Err(NetError::Invalid(
                        "/v1/sessions page set has_more=true without next_cursor".into(),
                    ));
                };
                if next <= cursor {
                    return Err(NetError::Invalid("/v1/sessions pagination cursor did not advance".into()));
                }
                cursor = next;
            }

            if restarted {
                restarts += 1;
                if restarts > MAX_SNAPSHOT_RESTARTS {
                    return Err(NetError::Network(
                        "session directory snapshot changed repeatedly during pagination".into(),
                    ));
                }
                continue;
            }

            let is_all =
                all_sessions_mode.ok_or_else(|| NetError::Invalid("empty /v1/sessions response".into()))?;
            let access = if is_all {
                SessionAccessSpec::All
            } else {
                SessionAccessSpec::Only { sessions: all_sessions.clone() }
            };
            let narrowed_from_all_events = narrow_by_gen
                .into_iter()
                .map(|(policy_gen, kept_sessions)| NarrowedFromAllEvent { policy_gen, kept_sessions })
                .collect();
            let dir = SessionDirectory {
                access,
                sessions: all_sessions,
                policy_generation: snapshot_gen.unwrap_or(0),
                revoked_sessions: Vec::new(),
                reauthorized_sessions: Vec::new(),
                session_heads: all_heads,
                session_revoked_gens: all_revoked_gens,
                narrowed_from_all_events,
            };
            return Ok((dir, pages_fetched, max_page_bytes));
        }
    }

    /// Queries Home `GET /v1/sessions` for the exact `SessionAccessSpec`, session list,
    /// `policy_generation`, and complete paginated revocation history. Empty sets stay empty;
    /// errors are NEVER masked as a fallback.
    pub async fn authorized_session_directory(&self) -> Result<SessionDirectory> {
        self.authorized_session_directory_with_stats().await.map(|(dir, _, _)| dir)
    }

    /// Queries Home over mTLS HTTPS for the directory of sessions authorized for this device.
    pub async fn authorized_sessions(&self) -> Result<Vec<String>> {
        self.authorized_session_directory().await.map(|d| d.sessions)
    }

    /// Reconciles ALL local sessions (including unsubscribed drafts, object caches, and staging
    /// files) against Home's authoritative `SessionDirectory`:
    /// 1. Atomically arbitrates ALL covered & uncovered sessions against monotonic per-session
    ///    `policy_generation` under ONE serialized lock, locking & persisting ALL revoked sessions
    ///    to the pre-allocated 8 KiB `.pending-locks.slot` BEFORE any SQLite wipe runs (R5 P0-1/P0-2/P1-1).
    /// 2. Cancels downloads & enqueues `SessionRevoked` control events for ALL newly revoked sessions.
    /// 3. Attempts SQLite wipe for EVERY pending session without short-circuiting on the first error,
    ///    propagating the error so offline grant is NEVER renewed while any wipe remains uncommitted.
    /// 4. Unlocks ONLY covered sessions whose `dir.policy_generation` strictly supersedes prior state
    ///    (never letting a stale gen-N directory unlock a session revoked at gen N+1!).
    pub async fn reconcile_authorization(&self) -> Result<SessionDirectory> {
        let dir = self.authorized_session_directory().await?;
        self.apply_reconciled_directory(dir)
    }

    /// Applies an already-fetched [`SessionDirectory`] through the atomic single-`WriteQueue`
    /// SQLite policy state machine (R6 P0-1, P0-2, P0-3, P1-1).
    pub fn apply_reconciled_directory(&self, mut dir: SessionDirectory) -> Result<SessionDirectory> {
        let local = self.client.local_sessions()?;

        // Step 1: Collect ALL uncovered and covered sessions.
        let mut not_covered = Vec::new();
        let mut covered_set = std::collections::BTreeSet::new();
        for sess in &local {
            if !dir.covers(sess) {
                not_covered.push(sess.clone());
            } else {
                covered_set.insert(sess.clone());
            }
        }
        for s in &dir.sessions {
            if dir.covers(s) {
                covered_set.insert(s.clone());
            }
        }
        let active = self.current_active_session();
        if dir.covers(&active) {
            covered_set.insert(active);
        }
        let covered: Vec<String> = covered_set.into_iter().collect();

        // Build authoritative per-session revocation generations for all covered sessions
        // (combining explicit `session_revoked_gens` and `All -> Only` narrowing history).
        let mut effective_revoked_gens: BTreeMap<String, u64> = BTreeMap::new();
        for sess in &covered {
            let rev_g = dir.last_revoked_gen_for(sess);
            if rev_g > 0 {
                effective_revoked_gens.insert(sess.clone(), rev_g);
            }
        }

        // Step 2-5: Single serialized `WriteQueue` arbitration & SQLite state machine:
        // - Pre-locks ALL non-stale revoked sessions in memory + O(1) sidecar slot BEFORE any SQLite write.
        // - Attempts SQLite wipe for EVERY pending revoked session without short-circuiting.
        // - Executes atomic `Authorize` using Home's authoritative `effective_revoked_gens`
        //   (wiping stale old-gen drafts/intents FIRST if revoked after local completed_gen, while
        //   preserving untouched authorized sessions verbatim) without advancing `completed_gen`
        //   when unlock rolls back on DiskFull.
        // - Clears recoverable `require_online_reverify` ONLY when all wipes and unlocks commit cleanly.
        let is_all_access = matches!(dir.access, SessionAccessSpec::All);
        let outcome = self.client.apply_directory_policy_tx(
            dir.policy_generation,
            is_all_access,
            &covered,
            &not_covered,
            &effective_revoked_gens,
        )?;

        // Cancel in-flight downloads, clean staging, and push SessionRevoked control events for
        // EVERY accepted revoked session EVEN IF a subsequent SQLite wipe hit DiskFull!
        for sess in &outcome.accepted_revokes {
            self.notify_and_clean_staging_for_revoked_session(
                sess,
                dir.policy_generation,
                "session access withdrawn while offline",
            );
        }

        // Filter stale older SessionRevoked control events for sessions re-authorized at `dir_gen`.
        if !outcome.reauthorized_sessions.is_empty() {
            let unlock_set: std::collections::BTreeSet<&str> =
                outcome.reauthorized_sessions.iter().map(String::as_str).collect();
            if let Ok(mut g) = self.inner.lock() {
                g.control_events.retain(|ev| match ev {
                    SyncEvent::SessionRevoked { session, policy_generation, .. } => {
                        !unlock_set.contains(session.as_str()) || *policy_generation >= dir.policy_generation
                    }
                    _ => true,
                });
            }
        }

        if let Some(e) = outcome.first_error {
            return Err(NetError::Client(e));
        }

        dir.revoked_sessions = outcome.accepted_revokes;
        dir.reauthorized_sessions = outcome.reauthorized_sessions;

        // Retry any previously failed staging cleanups.
        let _ = self.client.retry_pending_staging_cleanups();

        // Advance in-memory directory & policy_generation monotonically (never let a stale directory
        // overwrite a newer policy_generation snapshot!). Offline grant renewal stays strictly
        // deferred to `sync_once()` upon `SyncOutcome::Complete` (P1-2).
        if let Ok(mut g) = self.inner.lock()
            && dir.policy_generation >= g.status.policy_generation
        {
            g.status.policy_generation = dir.policy_generation;
            g.status.session_directory = Some(dir.clone());
        }
        Ok(dir)
    }

    fn notify_and_clean_staging_for_revoked_session(
        &self,
        session: &str,
        policy_generation: u64,
        reason: &str,
    ) {
        if let Ok(mut g) = self.inner.lock() {
            g.bump_session_download_epoch(session);
            if policy_generation > g.status.policy_generation {
                g.status.policy_generation = policy_generation;
            }
            let already_queued = g.control_events.iter().any(|ev| {
                matches!(
                    ev,
                    SyncEvent::SessionRevoked { session: s, policy_generation: pg, .. }
                        if s == session && *pg >= policy_generation
                )
            });
            if !already_queued {
                g.push_control_event(SyncEvent::SessionRevoked {
                    session: session.to_owned(),
                    reason: reason.to_owned(),
                    policy_generation,
                });
            }
        }
        let session_stage = self
            .options
            .staging_dir
            .join(identity_staging_key(&self.identity))
            .join(session_staging_tag(session));
        remove_staging_path_or_record(&self.client, &session_stage);
    }

    /// Single-transaction arbitrated live session revocation handler (R6 P0-3):
    /// Executes generation check + sidecar lock + SQLite wipe atomically inside `WriteQueue`.
    /// Returns `Ok(false)` when stale (`incoming_gen <= completed_gen`), `Ok(true)` when revoked,
    /// or `Err` after memory + sidecar lockout and UI `SessionRevoked` notification if SQLite fails.
    fn handle_session_revoked_arbitrated(
        &self,
        session: &str,
        policy_generation: u64,
        reason: &str,
    ) -> Result<bool> {
        match self.client.apply_session_policy_tx(session, policy_generation, SessionPolicyAction::Revoke) {
            Ok(SessionPolicyOutcome::StaleIgnored) => Ok(false),
            Ok(SessionPolicyOutcome::Revoked) => {
                self.notify_and_clean_staging_for_revoked_session(session, policy_generation, reason);
                Ok(true)
            }
            Ok(SessionPolicyOutcome::Authorized { .. }) => Ok(false),
            Err(e) => {
                if !matches!(e, ClientError::DeviceRevoked(_)) {
                    self.notify_and_clean_staging_for_revoked_session(session, policy_generation, reason);
                }
                Err(NetError::Client(e))
            }
        }
    }

    /// Lists formal task projections for `session` from the bound local replica.
    pub fn list_session_tasks(&self, session: &str) -> Result<Vec<wovra_client::TaskView>> {
        Ok(self.client.list_session_tasks(session)?)
    }

    /// Drains up to `max_events` live sync events. High-priority control events
    /// (`DeviceRevoked`, `SessionRevoked`, `Disconnected`) are ALWAYS drained first and are
    /// never evicted by normal data events.
    pub fn poll_events(&self, max_events: usize) -> Vec<SyncEvent> {
        let cap = max_events.max(1);
        let Ok(mut g) = self.inner.lock() else { return vec![] };
        let mut out = Vec::with_capacity(cap.min(g.control_events.len() + g.data_events.len()));
        while out.len() < cap {
            if let Some(ev) = g.control_events.pop_front() {
                out.push(ev);
            } else {
                break;
            }
        }
        while out.len() < cap {
            if let Some(ev) = g.data_events.pop_front() {
                out.push(ev);
            } else {
                break;
            }
        }
        out
    }

    /// Reconnects if disconnected and executes a full reconciliation & catchup pass.
    pub async fn reconnect_if_needed(self: &Arc<Self>) -> Result<SyncStatus> {
        let _guard = self.reconnect_lock.lock().await;
        if self.revoked_flag.load(Ordering::SeqCst) {
            return Err(NetError::DeviceRevoked("device has been revoked".into()));
        }
        let need_connect = self.inner.lock().map(|g| !g.status.connected || g.link.is_none()).unwrap_or(true);
        if need_connect {
            self.establish_link().await?;
        }
        self.sync_once().await
    }

    async fn establish_link(self: &Arc<Self>) -> Result<()> {
        if self.revoked_flag.load(Ordering::SeqCst) {
            return Err(NetError::DeviceRevoked("device has been revoked".into()));
        }
        let t0 = Instant::now();
        let tls = connect_mtls_routed(&self.identity, self.options.routes.as_deref()).await?;
        let uri = format!("wss://{}/v1/sync", self.identity.sync_addr);
        let ws_req = uri.into_client_request().map_err(|e| NetError::Invalid(format!("ws request: {e}")))?;
        let (mut ws, _) = tokio_tungstenite::client_async(ws_req, tls)
            .await
            .map_err(|e| NetError::Network(format!("WebSocket handshake failed: {e}")))?;

        // Send Hello and wait for Welcome.
        let hello = self.client.connected()?;
        ws.send(WsMessage::Binary(hello.clone().into()))
            .await
            .map_err(|e| NetError::Network(format!("send Hello failed: {e}")))?;

        let welcome_bytes = loop {
            let next = tokio::time::timeout(Duration::from_secs(10), ws.next())
                .await
                .map_err(|_| NetError::Network("timed out waiting for Welcome".into()))?;
            match next {
                Some(Ok(WsMessage::Binary(b))) => break b.to_vec(),
                Some(Ok(WsMessage::Ping(_) | WsMessage::Pong(_))) => continue,
                Some(Ok(WsMessage::Close(_))) | None => {
                    return Err(NetError::Network("connection closed during Hello".into()));
                }
                Some(Err(e)) => {
                    return Err(NetError::Network(format!("WS read during Hello: {e}")));
                }
                _ => continue,
            }
        };

        let env = decode(&welcome_bytes, DEFAULT_MAX_FRAME)
            .map_err(|e| NetError::Invalid(format!("decode Welcome: {e}")))?;
        if let Some(Body::Error(e)) = &env.body {
            if ErrorCode::try_from(e.code).ok() == Some(ErrorCode::Revoked) && e.ref_id.is_empty() {
                self.mark_revoked(&e.message);
                return Err(NetError::DeviceRevoked(e.message.clone()));
            }
            if ErrorCode::try_from(e.code).ok() == Some(ErrorCode::PermissionDenied) {
                return Err(NetError::PermissionDenied(e.message.clone()));
            }
            return Err(NetError::Network(format!("Home refused Hello: {}", e.message)));
        }
        let (home_id, home_epoch) = match &env.body {
            Some(Body::Welcome(w)) => {
                w.home.as_ref().map(|h| (h.home_id.clone(), h.epoch)).unwrap_or_default()
            }
            _ => return Err(NetError::Invalid("expected Welcome after Hello".into())),
        };
        let _ = self.client.receive(&welcome_bytes)?;
        if self.options.enable_disk_full_after_welcome_for_test {
            self.client.simulate_disk_full_for_test(true);
        }

        let connect_ms = t0.elapsed().as_millis() as u64;
        let (ws_sink, ws_stream) = ws.split();
        let (out_tx, mut out_rx) = mpsc::channel::<ClientWsOut>(256);
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let pending_cmds: Arc<Mutex<HashMap<String, oneshot::Sender<CommandReply>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let pending_pongs: Arc<Mutex<HashMap<Vec<u8>, oneshot::Sender<()>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let inner_w = Arc::clone(&self.inner);
        let block_writer_for_test = self.options.block_writer_on_shutdown_for_test;
        let writer_guard_counter = self.options.live_io_tasks_counter_for_test.clone();
        let mut ws_sink = ws_sink;
        let writer_task = tokio::spawn(async move {
            let _task_guard = TaskDropGuard::enter(writer_guard_counter);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => {
                        if block_writer_for_test {
                            // Test-only stall to exercise explicit abort()+await in shutdown() (P1-4).
                            std::future::pending::<()>().await;
                        }
                        let _ = ws_sink.send(WsMessage::Close(None)).await;
                        let _ = ws_sink.close().await;
                        break;
                    }
                    msg = out_rx.recv() => match msg {
                        Some(ClientWsOut::Binary(bytes)) => {
                            let len = bytes.len() as u64;
                            if ws_sink.send(WsMessage::Binary(bytes.into())).await.is_err() {
                                break;
                            }
                            if let Ok(mut g) = inner_w.lock() {
                                g.metrics.bytes_tx += len;
                            }
                        }
                        Some(ClientWsOut::Ping(payload)) => {
                            if ws_sink.send(WsMessage::Ping(payload.into())).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
            }
        });

        // Hold Weak<Self> so internal tasks NEVER create a strong reference cycle preventing Drop (P1-5).
        let weak_me: Weak<Self> = Arc::downgrade(self);
        let pending_r = Arc::clone(&pending_cmds);
        let pending_pongs_r = Arc::clone(&pending_pongs);
        let reader_guard_counter = self.options.live_io_tasks_counter_for_test.clone();
        let mut ws_stream = ws_stream;
        let reader_task = tokio::spawn(async move {
            let _task_guard = TaskDropGuard::enter(reader_guard_counter);
            let mut disconnect_reason = "sync stream closed".to_owned();
            while let Some(item) = ws_stream.next().await {
                let bytes = match item {
                    Ok(WsMessage::Binary(b)) => b.to_vec(),
                    Ok(WsMessage::Pong(p)) => {
                        if let Ok(mut map) = pending_pongs_r.lock()
                            && let Some(tx) = map.remove(p.as_ref())
                        {
                            let _ = tx.send(());
                        }
                        continue;
                    }
                    Ok(WsMessage::Ping(_)) => continue,
                    Ok(WsMessage::Close(_)) => {
                        disconnect_reason = "peer closed sync websocket".into();
                        break;
                    }
                    Err(e) => {
                        disconnect_reason = format!("websocket read error: {e}");
                        break;
                    }
                    _ => continue,
                };
                let Some(me) = weak_me.upgrade() else { break };
                let recv_t0 = Instant::now();
                let len = bytes.len() as u64;
                let mut skip_client_receive = false;
                if let Ok(env) = decode(&bytes, DEFAULT_MAX_FRAME)
                    && let Some(body) = &env.body
                {
                    match body {
                        Body::Accepted(a) => {
                            if let Ok(mut map) = pending_r.lock()
                                && let Some(tx) = map.remove(&a.command_id)
                            {
                                let _ = tx.send(CommandReply::Accepted);
                            }
                        }
                        Body::Error(e) => {
                            if !e.ref_id.is_empty()
                                && let Ok(mut map) = pending_r.lock()
                                && let Some(tx) = map.remove(&e.ref_id)
                            {
                                let _ = tx.send(CommandReply::Error(e.clone()));
                            }
                            if ErrorCode::try_from(e.code).ok() == Some(ErrorCode::Revoked) {
                                if e.ref_id.is_empty() {
                                    me.mark_revoked(&e.message);
                                    me.rx_notify.notify_waiters();
                                    break;
                                } else if let Ok(Feed::Session(s)) = e.ref_id.parse::<Feed>() {
                                    // R5 P0-1 & P1-1: Arbitrate incoming policy_generation FIRST
                                    // BEFORE `client.receive(&bytes)`!
                                    // - If stale (`incoming_gen <= applied_gen`), drop immediately
                                    //   and NEVER pass to `client.receive -> revoke_feed`!
                                    // - If fresh, lock in memory + persist 8 KiB sidecar slot +
                                    //   emit SessionRevoked + run SQLite wipe (no duplicate receive!).
                                    let incoming_gen = e.current_rev;
                                    skip_client_receive = true;
                                    match me.handle_session_revoked_arbitrated(&s, incoming_gen, &e.message) {
                                        Ok(true) => {
                                            me.in_flight_rx.fetch_add(1, Ordering::SeqCst);
                                            me.rx_notify.notify_waiters();
                                        }
                                        Ok(false) => {
                                            // Stale gen-N revocation frame ignored safely!
                                            me.in_flight_rx.fetch_add(1, Ordering::SeqCst);
                                            me.rx_notify.notify_waiters();
                                        }
                                        Err(wipe_err) => {
                                            me.had_receive_error.store(true, Ordering::SeqCst);
                                            if let Ok(mut g) = me.inner.lock() {
                                                g.status.last_error = Some(wipe_err.to_string());
                                            }
                                            me.in_flight_rx.fetch_add(1, Ordering::SeqCst);
                                            me.rx_notify.notify_waiters();
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if skip_client_receive {
                    continue;
                }
                match me.client.receive(&bytes) {
                    Ok(ClientNext::DeviceRevoked) => {
                        me.mark_revoked("device revoked by Home");
                        me.rx_notify.notify_waiters();
                        break;
                    }
                    Ok(ClientNext::Locked { feed }) => {
                        if let Ok(Feed::Session(s)) = feed.parse::<Feed>() {
                            let pg = me.current_policy_generation();
                            if let Err(wipe_err) = me.handle_session_revoked_arbitrated(
                                &s,
                                pg,
                                "session access withdrawn by Home",
                            ) {
                                me.had_receive_error.store(true, Ordering::SeqCst);
                                if let Ok(mut g) = me.inner.lock() {
                                    g.status.last_error = Some(wipe_err.to_string());
                                }
                            }
                        }
                        me.in_flight_rx.fetch_add(1, Ordering::SeqCst);
                        me.rx_notify.notify_waiters();
                    }
                    Ok(next) => {
                        me.in_flight_rx.fetch_add(1, Ordering::SeqCst);
                        let lat = recv_t0.elapsed().as_millis() as u64;
                        let ev_to_push = match next {
                            ClientNext::Changed { feed, session, changes, .. } => {
                                if feed == "approvals" {
                                    Some(SyncEvent::ApprovalsUpdated)
                                } else {
                                    session.map(|s| {
                                        let stats = me.client.stats(&s).unwrap_or_default();
                                        let max_ord = changes
                                            .iter()
                                            .map(|c| c.ord)
                                            .max()
                                            .unwrap_or(stats.max_ord)
                                            .max(stats.max_ord);
                                        SyncEvent::BlocksChanged {
                                            session: s,
                                            max_ord,
                                            generation: stats.generation,
                                        }
                                    })
                                }
                            }
                            ClientNext::Intent { .. } => {
                                Some(SyncEvent::OutboxUpdated { session: me.current_active_session() })
                            }
                            _ => None,
                        };
                        if let Ok(mut g) = me.inner.lock() {
                            g.metrics.bytes_rx += len;
                            g.metrics.last_event_latency_ms = lat;
                            g.status.pending_outbox_count = me.client.pending_outbox_count().unwrap_or(0);
                            if let Some(ev) = ev_to_push {
                                g.push_data_event(ev);
                            }
                        }
                        me.rx_notify.notify_waiters();
                    }
                    Err(e) => {
                        me.had_receive_error.store(true, Ordering::SeqCst);
                        if let Ok(mut g) = me.inner.lock() {
                            g.status.last_error = Some(e.to_string());
                        }
                        me.rx_notify.notify_waiters();
                    }
                }
            }
            // Connection dropped: wake pending commands & pongs, mark disconnected, emit high-priority
            // Disconnected event, and trigger automatic background reconnect!
            if let Ok(mut map) = pending_r.lock() {
                for (_, tx) in map.drain() {
                    let _ = tx.send(CommandReply::Error(v1::Error {
                        code: ErrorCode::Unspecified as i32,
                        message: "connection closed before reply".into(),
                        ..Default::default()
                    }));
                }
            }
            if let Ok(mut pmap) = pending_pongs_r.lock() {
                pmap.clear();
            }
            if let Some(me) = weak_me.upgrade() {
                let should_auto_reconnect = if let Ok(mut g) = me.inner.lock() {
                    g.status.connected = false;
                    g.link = None;
                    let auto = !g.disconnected_manually && !me.revoked_flag.load(Ordering::SeqCst);
                    if auto {
                        g.status.last_error = Some(disconnect_reason.clone());
                        g.push_control_event(SyncEvent::Disconnected { reason: disconnect_reason });
                    }
                    auto
                } else {
                    false
                };
                me.rx_notify.notify_waiters();
                if should_auto_reconnect {
                    me.reconnect_notify.notify_one();
                }
            }
        });

        if let Ok(mut g) = self.inner.lock() {
            if g.connected_once {
                g.metrics.reconnect_count += 1;
            }
            g.connected_once = true;
            g.disconnected_manually = false;
            g.metrics.connect_ms = connect_ms;
            g.metrics.bytes_tx += hello.len() as u64;
            g.metrics.bytes_rx += welcome_bytes.len() as u64;
            g.status.connected = true;
            g.status.home_id = home_id;
            g.status.home_epoch = home_epoch;
            g.status.last_error = None;
            g.status.pending_outbox_count = self.client.pending_outbox_count().unwrap_or(0);
            g.link = Some(LiveLink {
                out_tx,
                pending_cmds,
                pending_pongs,
                stop: Some(stop_tx),
                writer_task: Some(writer_task),
                reader_task: Some(reader_task),
            });
        }
        Ok(())
    }

    fn mark_revoked(&self, reason: &str) {
        let was_revoked = self.revoked_flag.swap(true, Ordering::SeqCst);
        if let Ok(mut g) = self.inner.lock() {
            g.global_download_epoch = g.global_download_epoch.saturating_add(1);
        }
        let identity_stage = self.options.staging_dir.join(identity_staging_key(&self.identity));
        remove_staging_path_or_record(&self.client, &identity_stage);
        let _ = self.client.apply_revocation_wipe(None);
        if let Ok(mut g) = self.inner.lock() {
            g.status.connected = false;
            g.status.revoked = true;
            g.status.outcome = SyncOutcome::Failed;
            g.status.last_error = Some(reason.to_owned());
            if !was_revoked {
                g.push_control_event(SyncEvent::DeviceRevoked { reason: reason.to_owned() });
            }
            if let Some(mut link) = g.link.take()
                && let Some(stop) = link.stop.take()
            {
                let _ = stop.send(());
            }
        }
    }

    async fn connect_with_backoff(self: &Arc<Self>) -> Result<()> {
        let mut delay_ms = 200u64;
        for attempt in 0..3 {
            match self.establish_link().await {
                Ok(()) => return Ok(()),
                Err(
                    e @ (NetError::DeviceRevoked(_)
                    | NetError::TlsUntrusted(_)
                    | NetError::PermissionDenied(_)),
                ) => return Err(e),
                Err(e) if attempt == 2 => return Err(e),
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    delay_ms = (delay_ms * 2).min(800);
                }
            }
        }
        Err(NetError::Network("failed to reconnect after retries".into()))
    }

    /// Performs a full bounded reconciliation, catchup & outbox drain cycle.
    /// P1-2: Never treats silent timeout as caught up — every pass sends an ordered WSS FIFO
    /// `Ping` barrier and checks local `(generation, applied)` against Home's authoritative
    /// `session_heads` watermark from `GET /v1/sessions`!
    /// ONLY advances `last_sync_ms` and clears `last_error` when `SyncOutcome::Complete`.
    pub async fn sync_once(self: &Arc<Self>) -> Result<SyncStatus> {
        if self.revoked_flag.load(Ordering::SeqCst) {
            return Err(NetError::DeviceRevoked("device has been revoked".into()));
        }
        let need_connect = self.inner.lock().map(|g| !g.status.connected || g.link.is_none()).unwrap_or(true);
        if need_connect && let Err(e) = self.connect_with_backoff().await {
            if let Ok(mut g) = self.inner.lock() {
                g.status.outcome = SyncOutcome::Failed;
                g.status.last_error = Some(e.to_string());
            }
            return Err(e);
        }

        // 1. Reconcile authoritative session access directory & watermarks FIRST (wiping narrowed
        //    sessions + unlocking re-authorized sessions) before draining or renewing offline grant!
        let dir = match self.reconcile_authorization().await {
            Ok(d) => d,
            Err(e) => {
                if let Ok(mut g) = self.inner.lock() {
                    g.status.outcome = SyncOutcome::Failed;
                    g.status.last_error = Some(e.to_string());
                }
                return Err(e);
            }
        };

        let t0 = Instant::now();
        let deadline = t0 + SYNC_DRAIN_DEADLINE;
        self.had_receive_error.store(false, Ordering::SeqCst);
        let active_session = self.current_active_session();
        let active_allowed = dir.covers(&active_session);
        let target_head = dir.session_heads.get(&active_session).copied();
        let feeds = vec!["directory".to_owned(), "approvals".to_owned()];
        let mut sent_subscribe_pass = false;
        let mut incomplete_reason: Option<String> = None;
        let mut barrier_confirmed = false;

        let check_watermark = |client: &WovraClient, session: &str| -> Result<bool> {
            if !active_allowed {
                return Ok(true);
            }
            let stats = client.stats(session)?;
            if !stats.ready || stats.gap_count > 0 || stats.locked {
                return Ok(false);
            }
            let Some(head) = target_head else {
                return Ok(true);
            };
            if head.seq == 0 {
                return Ok(true);
            }
            let Some((g, applied, ready, locked)) = client.feed_position(session)? else {
                return Ok(false);
            };
            Ok(!locked && ready && g >= head.generation && applied >= head.seq)
        };

        let max_passes = self.options.max_sync_passes.max(1);
        let max_cmds = self.options.max_commands_per_pass.max(1);
        for pass in 0..max_passes {
            if Instant::now() >= deadline {
                incomplete_reason = Some("sync drain deadline exceeded".into());
                break;
            }
            if self.revoked_flag.load(Ordering::SeqCst) {
                return Err(NetError::DeviceRevoked("device revoked during sync".into()));
            }

            let pending_before = self.client.deliverable_outbox_count().unwrap_or(0);
            let active_opt = active_allowed.then_some(active_session.as_str());
            let frames = if pass == 0 || !sent_subscribe_pass || pending_before > 0 {
                self.client.outgoing(active_opt, &feeds, 40, 200, max_cmds)?
            } else {
                self.client.outgoing(active_opt, &[], 40, 200, max_cmds)?
            };

            if pass > 0 && pending_before == 0 {
                sent_subscribe_pass = true;
            }

            let (out_tx, pending_pongs) = {
                let g = self.inner.lock().map_err(|_| NetError::Storage("sync inner poisoned".into()))?;
                let link =
                    g.link.as_ref().ok_or_else(|| NetError::Network("sync link disconnected".into()))?;
                (link.out_tx.clone(), Arc::clone(&link.pending_pongs))
            };

            for f in frames {
                out_tx
                    .send(ClientWsOut::Binary(f))
                    .await
                    .map_err(|_| NetError::Network("failed to write sync frame".into()))?;
            }

            // Send an ordered FIFO Ping barrier after all Subscribe/Command frames in this pass.
            // Because Home processes WS messages strictly in order and queues Pong onto the same
            // data channel, receiving the matching Pong proves every preceding reply has been
            // received and applied locally (zero 200ms silent assumptions!).
            let nonce = format!("b-{}", self.ping_seq.fetch_add(1, Ordering::Relaxed)).into_bytes();
            let (pong_tx, pong_rx) = oneshot::channel();
            {
                let mut map =
                    pending_pongs.lock().map_err(|_| NetError::Storage("pending pongs poisoned".into()))?;
                map.insert(nonce.clone(), pong_tx);
            }
            if out_tx.send(ClientWsOut::Ping(nonce.clone())).await.is_err() {
                if let Ok(mut map) = pending_pongs.lock() {
                    map.remove(&nonce);
                }
                if let Ok(mut g) = self.inner.lock() {
                    g.status.outcome = SyncOutcome::Failed;
                    g.status.last_error = Some("sync link closed while sending barrier".into());
                }
                return Err(NetError::Network("sync link closed while sending barrier".into()));
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait_for = self.options.sync_pass_timeout.min(remaining);
            match tokio::time::timeout(wait_for, pong_rx).await {
                Ok(Ok(())) => {
                    barrier_confirmed = true;
                }
                Ok(Err(_)) => {
                    if self.revoked_flag.load(Ordering::SeqCst) {
                        return Err(NetError::DeviceRevoked("device revoked during sync".into()));
                    }
                    if let Ok(mut g) = self.inner.lock() {
                        g.status.outcome = SyncOutcome::Failed;
                        g.status.last_error = Some("sync link closed mid-sync".into());
                    }
                    return Err(NetError::Network("sync link closed mid-sync".into()));
                }
                Err(_) => {
                    if let Ok(mut map) = pending_pongs.lock() {
                        map.remove(&nonce);
                    }
                    if self.revoked_flag.load(Ordering::SeqCst) {
                        return Err(NetError::DeviceRevoked("device revoked during sync".into()));
                    }
                    incomplete_reason =
                        Some("timed out waiting for Home WSS subscribe/watermark confirmation".into());
                    break;
                }
            }

            if self.revoked_flag.load(Ordering::SeqCst) {
                return Err(NetError::DeviceRevoked("device revoked during sync".into()));
            }

            let pending_after = self.client.deliverable_outbox_count().unwrap_or(0);
            let watermark_ok = check_watermark(&self.client, &active_session)?;
            if pending_after == 0 && watermark_ok {
                break;
            }
            if pass + 1 == max_passes {
                incomplete_reason = Some("max sync passes reached before full drain".into());
            }
        }

        // Refresh approvals projection + policy_generation over HTTPS mTLS using true sessions.
        match self.fetch_approvals_http().await {
            Ok((approvals, policy_gen)) => {
                if let Err(e) = self.client.replace_approvals(&active_session, policy_gen, &approvals) {
                    incomplete_reason = Some(format!("failed to persist approvals: {e}"));
                }
                if let Ok(mut g) = self.inner.lock() {
                    g.status.policy_generation = policy_gen;
                }
            }
            Err(NetError::DeviceRevoked(m)) => return Err(NetError::DeviceRevoked(m)),
            Err(NetError::PermissionDenied(_)) => {}
            Err(e) => {
                if let Ok(mut g) = self.inner.lock() {
                    g.status.outcome = SyncOutcome::Failed;
                    g.status.last_error = Some(e.to_string());
                }
                return Err(e);
            }
        }

        let catchup_ms = t0.elapsed().as_millis() as u64;
        let pending_outbox = self.client.deliverable_outbox_count().unwrap_or(0);
        let watermark_ok = check_watermark(&self.client, &active_session)?;
        let recv_err = self.had_receive_error.load(Ordering::SeqCst);
        let pending_wipes = self.client.has_pending_session_wipes();
        let reverify_required = self.client.is_reverify_required();

        let mut is_complete = barrier_confirmed
            && incomplete_reason.is_none()
            && pending_outbox == 0
            && watermark_ok
            && !recv_err
            && !pending_wipes
            && !reverify_required;
        if !is_complete && incomplete_reason.is_none() {
            if reverify_required {
                incomplete_reason = Some("local revocation state requires online re-verification".into());
            } else if pending_wipes {
                incomplete_reason = Some("revoked session cleanup has not yet committed to disk".into());
            } else if recv_err {
                incomplete_reason = Some("local persistence error while applying incoming frames".into());
            } else if !barrier_confirmed {
                incomplete_reason = Some("Home did not confirm WSS subscribe/sync barrier".into());
            } else if pending_outbox > 0 {
                incomplete_reason = Some(format!("{pending_outbox} outbox command(s) still pending"));
            } else if !watermark_ok {
                incomplete_reason =
                    Some("active session has not yet caught up to authoritative Home watermark".into());
            }
        }

        // P1-2: Unify offline grant persistence STRICTLY to `SyncOutcome::Complete` (and only
        // after all revoked-session wipes have committed, P0-1)! Never renew early on Incomplete/Failed!
        if is_complete && !self.options.local_operator {
            let new_expires = self.client.current_wall_ms().saturating_add(self.options.offline_grant_ttl_ms);
            if let Err(e) = self.client.save_offline_grant(new_expires, dir.policy_generation) {
                is_complete = false;
                incomplete_reason = Some(format!("failed to commit renewed offline grant: {e}"));
            }
        }

        let status = {
            let mut g = self.inner.lock().map_err(|_| NetError::Storage("sync inner poisoned".into()))?;
            g.metrics.catchup_ms = catchup_ms;
            g.status.pending_outbox_count = self.client.pending_outbox_count().unwrap_or(pending_outbox);
            if is_complete {
                // ONLY advance `last_sync_ms` and clear `last_error` on a COMPLETE sync!
                g.status.outcome = SyncOutcome::Complete;
                g.status.last_sync_ms = now_wall_ms();
                g.status.last_error = None;
            } else {
                g.status.outcome = SyncOutcome::Incomplete;
                g.status.last_error = incomplete_reason;
            }
            g.status.clone()
        };
        Ok(status)
    }

    pub fn status(&self) -> SyncStatus {
        let pending = self.client.pending_outbox_count().unwrap_or(0);
        let mut s = self.inner.lock().map(|g| g.status.clone()).unwrap_or(SyncStatus {
            connected: false,
            revoked: self.revoked_flag.load(Ordering::SeqCst),
            outcome: SyncOutcome::Failed,
            last_sync_ms: 0,
            home_id: String::new(),
            home_epoch: 0,
            policy_generation: 0,
            pending_outbox_count: pending,
            last_error: None,
            session_directory: None,
        });
        s.pending_outbox_count = pending;
        s
    }

    pub fn metrics(&self) -> SyncMetrics {
        self.inner.lock().map(|g| g.metrics.clone()).unwrap_or_default()
    }

    /// Calls an allowlisted `v2.*` workbench RPC on Home over mTLS 1.3 (`POST /v1/workbench/rpc`).
    pub async fn workbench_rpc(&self, method: &str, params_json: &str) -> Result<String> {
        if self.revoked_flag.load(Ordering::SeqCst) {
            return Err(NetError::DeviceRevoked("device has been revoked".into()));
        }
        let trimmed_method = method.trim();
        if trimmed_method.is_empty() {
            return Err(NetError::Invalid("workbench RPC method must not be empty".into()));
        }
        let params_val: serde_json::Value = if params_json.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(params_json)
                .map_err(|e| NetError::Invalid(format!("invalid params_json: {e}")))?
        };
        let payload = serde_json::to_vec(&serde_json::json!({
            "method": trimmed_method,
            "params": params_val,
        }))?;
        if payload.len() > MAX_WORKBENCH_RPC_BODY_BYTES {
            return Err(NetError::Invalid(format!(
                "workbench RPC payload {} bytes exceeds limit {} bytes",
                payload.len(),
                MAX_WORKBENCH_RPC_BODY_BYTES
            )));
        }
        let map_mtls_err = |e: NetError| -> NetError {
            let msg = e.to_string();
            if msg.contains("CertificateRevoked") {
                self.mark_revoked(&msg);
                NetError::DeviceRevoked(msg)
            } else {
                e
            }
        };
        let mut tls = connect_mtls_routed(&self.identity, self.options.routes.as_deref())
            .await
            .map_err(map_mtls_err)?;
        let resp = send_http_request(
            &mut tls,
            "POST",
            "/v1/workbench/rpc",
            &self.identity.sync_addr,
            &[("Content-Type", "application/json")],
            &payload,
            4 * 1024 * 1024,
        )
        .await
        .map_err(map_mtls_err)?;
        let parsed_body = serde_json::from_slice::<serde_json::Value>(&resp.body).ok();
        let err_msg = parsed_body
            .as_ref()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()))
            .map(str::to_owned)
            .unwrap_or_else(|| format!("POST /v1/workbench/rpc failed (HTTP {})", resp.status));

        if resp.status == 401 {
            if is_confirmed_device_revoked_http(&resp) {
                self.mark_revoked(&err_msg);
                return Err(NetError::DeviceRevoked(err_msg));
            }
            return Err(NetError::PermissionDenied(err_msg));
        }
        if resp.status == 403 {
            return Err(NetError::PermissionDenied(err_msg));
        }
        if resp.status == 404 {
            return Err(NetError::NotFound(err_msg));
        }
        if resp.status == 409 {
            let current_rev = parsed_body
                .as_ref()
                .and_then(|v| v.get("current_rev").and_then(|c| c.as_u64()))
                .unwrap_or(0);
            return Err(NetError::VersionConflict { current_rev, message: err_msg });
        }
        if resp.status == 400 || resp.status == 413 || resp.status == 501 {
            return Err(NetError::Invalid(err_msg));
        }
        if resp.status != 200 {
            return Err(NetError::Network(err_msg));
        }
        let body_val = parsed_body
            .ok_or_else(|| NetError::Invalid("malformed JSON in /v1/workbench/rpc response".into()))?;
        let result_val = body_val.get("result").cloned().unwrap_or(serde_json::Value::Null);
        Ok(serde_json::to_string(&result_val)?)
    }

    /// Lists approvals: queries Home over mTLS HTTPS when connected (and replaces local cache
    /// by true session & policy_generation), or returns the local offline projection when disconnected.
    pub async fn list_approvals(&self) -> Result<Vec<ApprovalView>> {
        if self.revoked_flag.load(Ordering::SeqCst) {
            return Err(NetError::DeviceRevoked("device has been revoked".into()));
        }
        let connected = self.inner.lock().map(|g| g.status.connected).unwrap_or(false);
        if connected {
            match self.fetch_approvals_http().await {
                Ok((list, policy_gen)) => {
                    let active = self.current_active_session();
                    let _ = self.client.replace_approvals(&active, policy_gen, &list);
                    if let Ok(mut g) = self.inner.lock() {
                        g.status.policy_generation = policy_gen;
                    }
                    return Ok(list);
                }
                Err(NetError::DeviceRevoked(m)) => return Err(NetError::DeviceRevoked(m)),
                Err(NetError::PermissionDenied(m)) => return Err(NetError::PermissionDenied(m)),
                Err(_) => {}
            }
        }
        Ok(self.client.list_approvals()?)
    }

    /// Strictly online-only approval decision sent directly over the live mTLS WSS link.
    /// NEVER queued into the local replica outbox.
    pub async fn decide_approval(
        &self,
        approval_id: &str,
        action_id: &str,
        params_digest_hex: &str,
        policy_generation: u64,
        approve: bool,
    ) -> Result<ApprovalView> {
        if self.revoked_flag.load(Ordering::SeqCst) {
            return Err(NetError::DeviceRevoked("device has been revoked".into()));
        }
        let (out_tx, pending_cmds) = {
            let g = self.inner.lock().map_err(|_| NetError::Storage("sync inner poisoned".into()))?;
            if !g.status.connected {
                return Err(NetError::OnlineOnly("approvals require an active online connection".into()));
            }
            let link = g.link.as_ref().ok_or_else(|| {
                NetError::OnlineOnly("approvals require an active online connection".into())
            })?;
            (link.out_tx.clone(), Arc::clone(&link.pending_cmds))
        };

        let digest_bytes = decode_hex_32(params_digest_hex)?;
        let cmd_id = format!("mob-decide-{}", hex(&random_bytes(8)?));
        let verdict = if approve { Verdict::Approve } else { Verdict::Deny } as i32;
        let displayed = self.client.get_approval(approval_id)?;
        let kind =
            match displayed.as_ref().and_then(|view| view.metadata_v2.as_ref().map(|meta| (view, meta))) {
                Some((view, meta)) => {
                    if view.action_id != action_id
                        || view.policy_generation != policy_generation
                        || view.params_digest_hex != params_digest_hex
                    {
                        return Err(NetError::VersionConflict {
                            current_rev: view.policy_generation,
                            message: "the approval changed since it was shown".into(),
                        });
                    }
                    Kind::DecideV2(v1::DecideV2 {
                        approval: approval_id.to_owned(),
                        action_id: action_id.to_owned(),
                        kind: meta.kind as i32,
                        params_digest: digest_bytes.to_vec(),
                        policy_generation,
                        expires_at_ms: view.expires_at_ms,
                        verification_trust: meta.verification_trust as i32,
                        verdict,
                    })
                }
                None => Kind::Decide(v1::Decide {
                    approval: approval_id.to_owned(),
                    action_id: action_id.to_owned(),
                    params_digest: digest_bytes.to_vec(),
                    policy_generation,
                    verdict,
                }),
            };
        let frame = freeze_command(&cmd_id, kind).map_err(|e| NetError::Invalid(e.to_string()))?;

        let (reply_tx, reply_rx) = oneshot::channel();
        {
            let mut map =
                pending_cmds.lock().map_err(|_| NetError::Storage("pending cmds poisoned".into()))?;
            map.insert(cmd_id.clone(), reply_tx);
        }

        let env = envelope(
            &self.identity.workspace,
            format!("m-{}", self.msg_seq.fetch_add(1, Ordering::Relaxed)),
            Body::Command(frame),
        );
        let bytes = encode(&env).map_err(|e| NetError::Invalid(e.to_string()))?;
        if out_tx.send(ClientWsOut::Binary(bytes)).await.is_err() {
            if let Ok(mut map) = pending_cmds.lock() {
                map.remove(&cmd_id);
            }
            return Err(NetError::OnlineOnly("sync link closed while sending approval".into()));
        }

        let reply = tokio::time::timeout(Duration::from_secs(10), reply_rx)
            .await
            .map_err(|_| NetError::Network("timed out waiting for approval decision".into()))?
            .map_err(|_| NetError::Network("approval reply channel closed".into()))?;

        match reply {
            CommandReply::Accepted => {
                if let Ok((list, pg)) = self.fetch_approvals_http().await {
                    let active = self.current_active_session();
                    let _ = self.client.replace_approvals(&active, pg, &list);
                    if let Ok(mut g) = self.inner.lock() {
                        g.status.policy_generation = pg;
                    }
                    if let Some(found) = list.into_iter().find(|a| a.approval_id == approval_id) {
                        return Ok(found);
                    }
                }
                if let Some(mut view) = displayed {
                    view.status = if approve { "approved" } else { "denied" }.into();
                    view.decided_by = Some(self.identity.device_id.clone());
                    return Ok(view);
                }
                Ok(ApprovalView {
                    approval_id: approval_id.to_owned(),
                    task_id: String::new(),
                    action_id: action_id.to_owned(),
                    session: self.current_active_session(),
                    title: String::new(),
                    summary: String::new(),
                    diff_preview: String::new(),
                    params_digest_hex: params_digest_hex.to_owned(),
                    policy_generation,
                    expires_at_ms: 0,
                    status: if approve { "approved" } else { "denied" }.into(),
                    metadata_v2: None,
                    decided_by: Some(self.identity.device_id.clone()),
                })
            }
            CommandReply::Error(e) => match ErrorCode::try_from(e.code).unwrap_or(ErrorCode::Unspecified) {
                ErrorCode::VersionConflict => {
                    Err(NetError::VersionConflict { current_rev: e.current_rev, message: e.message })
                }
                ErrorCode::Revoked => {
                    if let Ok(Feed::Session(s)) = e.ref_id.parse::<Feed>() {
                        let pg = e.current_rev;
                        let _ = self.handle_session_revoked_arbitrated(&s, pg, &e.message);
                        Err(NetError::SessionLocked { session: s, message: e.message })
                    } else if e.ref_id.is_empty() {
                        self.mark_revoked(&e.message);
                        Err(NetError::DeviceRevoked(e.message))
                    } else {
                        Err(NetError::PermissionDenied(e.message))
                    }
                }
                ErrorCode::PermissionDenied => Err(NetError::PermissionDenied(e.message)),
                ErrorCode::NotFound => Err(NetError::NotFound(e.message)),
                _ => Err(NetError::Invalid(e.message)),
            },
        }
    }

    /// Fetches an object diff: hits local session-scoped replica cache first; if absent and offline
    /// returns `ClientError::NotCachedOffline`; otherwise downloads from Home over mTLS 1.3 HTTPS
    /// in HEAD-verified 1 MiB resumable `Range` chunks staged under
    /// `<staging_dir>/<identity_key>/<session_tag>/g<gen>/`. Aborts & cleans up immediately if
    /// the session or device is revoked mid-transfer, and rejects unknown `generation == 0`.
    pub async fn fetch_object_diff(&self, object_sha256: &str, session: &str) -> Result<String> {
        if self.revoked_flag.load(Ordering::SeqCst) {
            return Err(NetError::DeviceRevoked("device has been revoked".into()));
        }
        match self.client.get_cached_object_diff(object_sha256, session) {
            Ok(text) => return Ok(text),
            Err(ClientError::NotCachedOffline) => {}
            Err(ClientError::SessionLocked(s)) => {
                return Err(NetError::SessionLocked { session: s, message: "session is locked".into() });
            }
            Err(ClientError::DeviceRevoked(m)) => return Err(NetError::DeviceRevoked(m)),
            Err(e) => return Err(NetError::Client(e)),
        }
        let (connected, start_tokens) = self
            .inner
            .lock()
            .map(|g| (g.status.connected, g.download_tokens(session)))
            .unwrap_or((false, (0, 0)));
        if !connected {
            return Err(NetError::Client(ClientError::NotCachedOffline));
        }

        let fetched = fetch_object_routed(
            &self.identity,
            object_sha256,
            Some(session),
            Some(&self.options.staging_dir),
            self.options.routes.as_deref(),
        )
        .await?;

        // Cancel & discard if the session or device was revoked while this download was in flight!
        let cur_tokens =
            self.inner.lock().map(|g| g.download_tokens(session)).unwrap_or((u64::MAX, u64::MAX));
        if self.revoked_flag.load(Ordering::SeqCst) || cur_tokens.0 != start_tokens.0 {
            let identity_stage = self.options.staging_dir.join(identity_staging_key(&self.identity));
            remove_staging_path_or_record(&self.client, &identity_stage);
            return Err(NetError::DeviceRevoked("device revoked during object download".into()));
        }
        if cur_tokens.1 != start_tokens.1 {
            let session_stage = self
                .options
                .staging_dir
                .join(identity_staging_key(&self.identity))
                .join(session_staging_tag(session));
            remove_staging_path_or_record(&self.client, &session_stage);
            return Err(NetError::SessionLocked {
                session: session.to_owned(),
                message: "session revoked during object download".into(),
            });
        }
        if fetched.session_generation == 0 {
            return Err(NetError::Integrity(
                "refusing to cache object with unknown session generation 0".into(),
            ));
        }

        let text = String::from_utf8(fetched.bytes)
            .map_err(|_| NetError::Invalid("fetched diff object is not valid UTF-8".into()))?;
        self.client.put_cached_object_diff_with_gen(
            object_sha256,
            session,
            fetched.session_generation,
            &text,
        )?;
        Ok(text)
    }

    /// Gracefully closes the WSS link and awaits both writer and reader background tasks —
    /// explicitly calling `abort()` + `await` if either task exceeds `shutdown_timeout` —
    /// so zero sockets or tasks outlive a failed `connect` or explicit shutdown (P1-4/P1-5).
    pub async fn shutdown(&self) {
        let link_opt = if let Ok(mut g) = self.inner.lock() {
            g.disconnected_manually = true;
            g.status.connected = false;
            g.link.take()
        } else {
            None
        };
        self.reconnect_notify.notify_waiters();
        if let Some(mut link) = link_opt {
            if let Some(stop) = link.stop.take() {
                let _ = stop.send(());
            }
            drop(link.out_tx);
            if let Some(mut w) = link.writer_task.take()
                && tokio::time::timeout(self.options.shutdown_timeout, &mut w).await.is_err()
            {
                w.abort();
                let _ = w.await;
            }
            if let Some(mut r) = link.reader_task.take()
                && tokio::time::timeout(self.options.shutdown_timeout, &mut r).await.is_err()
            {
                r.abort();
                let _ = r.await;
            }
        }
    }

    pub fn disconnect(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.disconnected_manually = true;
            g.status.connected = false;
            if let Some(mut link) = g.link.take()
                && let Some(stop) = link.stop.take()
            {
                let _ = stop.send(());
            }
        }
        self.reconnect_notify.notify_waiters();
    }

    async fn fetch_approvals_http(&self) -> Result<(Vec<ApprovalView>, u64)> {
        let mut tls = connect_mtls_routed(&self.identity, self.options.routes.as_deref()).await?;
        let resp = send_http_request(
            &mut tls,
            "GET",
            "/v1/approvals",
            &self.identity.sync_addr,
            &[],
            &[],
            4 * 1024 * 1024,
        )
        .await?;
        if resp.status == 401 {
            if is_confirmed_device_revoked_http(&resp) {
                self.mark_revoked("device revoked");
                return Err(NetError::DeviceRevoked("device revoked".into()));
            }
            return Err(NetError::PermissionDenied("unauthorized for /v1/approvals".into()));
        }
        if resp.status == 403 {
            return Err(NetError::PermissionDenied(format!(
                "GET /v1/approvals forbidden (HTTP {})",
                resp.status
            )));
        }
        if resp.status != 200 {
            return Err(NetError::Network(format!("GET /v1/approvals failed (HTTP {})", resp.status)));
        }
        let v: serde_json::Value = serde_json::from_slice(&resp.body)?;
        let approvals: Vec<ApprovalView> =
            serde_json::from_value(v.get("approvals").cloned().unwrap_or(serde_json::json!([])))?;
        let pg = v.get("policy_generation").and_then(|x| x.as_u64()).unwrap_or(0);
        Ok((approvals, pg))
    }
}

impl Drop for SyncClient {
    fn drop(&mut self) {
        self.disconnect();
    }
}

fn remove_staging_path_or_record(client: &WovraClient, path: &Path) {
    if !path.exists() {
        return;
    }
    let res = if path.is_dir() { fs::remove_dir_all(path) } else { fs::remove_file(path) };
    if res.is_err() && path.exists() {
        let _ = client.record_pending_staging_cleanup(path);
    }
}

/// Uploads an object over mTLS 1.3 HTTPS (`PUT /v1/objects/<sha256>`).
/// Objects larger than `OBJECT_CHUNK_BYTES` (1 MiB) are automatically uploaded in 1 MiB
/// resumable `Content-Range` chunks with per-chunk `X-Wovra-Chunk-Sha256`.
pub async fn upload_object_mtls(
    identity: &PairedIdentity,
    bytes: &[u8],
    session: Option<&str>,
) -> Result<String> {
    upload_object_chunked_from(identity, bytes, session, 0).await
}

/// Uploads an object in 1 MiB `Content-Range` chunks starting from `start_offset` (for resume).
pub async fn upload_object_chunked_from(
    identity: &PairedIdentity,
    bytes: &[u8],
    session: Option<&str>,
    start_offset: usize,
) -> Result<String> {
    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let (_dl_tx, dl_rx) = tokio::sync::watch::channel(None);
    upload_object_chunked_from_cancellable(identity, bytes, session, start_offset, &cancel_rx, &dl_rx).await
}

async fn run_with_cancel_and_deadline<T, Fut>(
    fut: Fut,
    cancel_rx: &tokio::sync::watch::Receiver<bool>,
    stop_deadline_rx: &tokio::sync::watch::Receiver<Option<Instant>>,
) -> Result<T>
where
    Fut: std::future::Future<Output = Result<T>>,
{
    if *cancel_rx.borrow() {
        return Err(NetError::Invalid("upload cancelled".into()));
    }
    if let Some(dl) = *stop_deadline_rx.borrow()
        && Instant::now() >= dl
    {
        return Err(NetError::Invalid("upload stop-line expired".into()));
    }
    let mut c_rx = cancel_rx.clone();
    let mut d_rx = stop_deadline_rx.clone();
    tokio::pin!(fut);
    loop {
        let maybe_dl = *d_rx.borrow();
        let sleep_dl = async move {
            match maybe_dl {
                Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            biased;
            res = &mut fut => return res,
            changed = c_rx.changed() => {
                if changed.is_err() || *c_rx.borrow() {
                    return Err(NetError::Invalid("upload cancelled mid-chunk".into()));
                }
            }
            _ = sleep_dl => {
                return Err(NetError::Invalid("upload stop-line expired mid-chunk".into()));
            }
            dl_changed = d_rx.changed() => {
                if dl_changed.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        }
    }
}

/// Same as [`upload_object_chunked_from`], supervising `cancel_rx` AND `stop_deadline_rx` across
/// EVERY individual 1 MiB chunk `PUT` so cancellation/stop-line immediately aborts transfer (P0-3).
pub async fn upload_object_chunked_from_cancellable(
    identity: &PairedIdentity,
    bytes: &[u8],
    session: Option<&str>,
    start_offset: usize,
    cancel_rx: &tokio::sync::watch::Receiver<bool>,
    stop_deadline_rx: &tokio::sync::watch::Receiver<Option<Instant>>,
) -> Result<String> {
    let sess = session
        .filter(|s| !s.is_empty())
        .ok_or_else(|| NetError::Invalid("session is required for object upload".into()))?;
    let digest = hex(&sha256(bytes));
    let path = format!("/v1/objects/{digest}");
    let total = bytes.len();
    // P1-2: Never skip all PUTs and silently return `Ok` when `start_offset >= total` for an
    // incomplete upload (e.g., server wrote `.part`/`.stage` through EOF but commit/publish failed).
    // Always rewind to the final chunk boundary so the server explicitly re-runs commit + register!
    let effective_offset = if total == 0 {
        0
    } else if start_offset >= total {
        ((total - 1) / OBJECT_CHUNK_BYTES) * OBJECT_CHUNK_BYTES
    } else {
        start_offset
    };

    if total <= OBJECT_CHUNK_BYTES && effective_offset == 0 {
        let chunk_sha = hex(&sha256(bytes));
        let resp = run_with_cancel_and_deadline(
            async {
                let mut tls = connect_mtls_http(identity).await?;
                let headers = vec![
                    ("Content-Type", "application/octet-stream"),
                    ("X-Wovra-Session", sess),
                    ("X-Wovra-Chunk-Sha256", chunk_sha.as_str()),
                ];
                send_http_request(&mut tls, "PUT", &path, &identity.sync_addr, &headers, bytes, 64 * 1024)
                    .await
            },
            cancel_rx,
            stop_deadline_rx,
        )
        .await?;
        return check_upload_resp(&resp, &digest);
    }

    let mut offset = effective_offset;
    while offset < total {
        let end_excl = (offset + OBJECT_CHUNK_BYTES).min(total);
        let chunk = &bytes[offset..end_excl];
        let chunk_sha = hex(&sha256(chunk));
        let content_range = format!("bytes {offset}-{}/{total}", end_excl - 1);
        let resp = run_with_cancel_and_deadline(
            async {
                let mut tls = connect_mtls_http(identity).await?;
                let headers = vec![
                    ("Content-Type", "application/octet-stream"),
                    ("X-Wovra-Session", sess),
                    ("Content-Range", content_range.as_str()),
                    ("X-Wovra-Chunk-Sha256", chunk_sha.as_str()),
                ];
                send_http_request(&mut tls, "PUT", &path, &identity.sync_addr, &headers, chunk, 64 * 1024)
                    .await
            },
            cancel_rx,
            stop_deadline_rx,
        )
        .await?;
        if end_excl < total {
            if resp.status == 202 {
                offset = end_excl;
                continue;
            }
            // Server already confirmed full object committed & registered (idempotent 200 OK)
            // or returned an error (never loop indefinitely on non-202!).
            return check_upload_resp(&resp, &digest);
        } else {
            return check_upload_resp(&resp, &digest);
        }
    }
    unreachable!("effective_offset < total whenever total > 0")
}

fn check_upload_resp(resp: &crate::http1::HttpResponse, digest: &str) -> Result<String> {
    if resp.status == 401 {
        if is_confirmed_device_revoked_http(resp) {
            return Err(NetError::DeviceRevoked("device revoked".into()));
        }
        return Err(NetError::PermissionDenied("unauthorized object upload".into()));
    }
    if resp.status == 403 {
        return Err(NetError::PermissionDenied("object upload unauthorized".into()));
    }
    if matches!(resp.status, 502..=504) {
        return Err(NetError::Network(format!(
            "PUT /v1/objects transiently unavailable (HTTP {})",
            resp.status
        )));
    }
    if resp.status != 200 {
        return Err(NetError::Invalid(format!(
            "PUT /v1/objects failed (HTTP {}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        )));
    }
    Ok(digest.to_owned())
}

/// Probes `HEAD /v1/objects/<sha256>` to verify authorization, exact `Content-Length`,
/// and authoritative `X-Wovra-Session-Generation > 0` before touching `.part` files.
pub async fn head_object_mtls(
    identity: &PairedIdentity,
    object_sha256: &str,
    session: Option<&str>,
) -> Result<(usize, u64)> {
    head_object_routed(identity, object_sha256, session, None).await
}

async fn head_object_routed(
    identity: &PairedIdentity,
    object_sha256: &str,
    session: Option<&str>,
    routes: Option<&RouteSelector>,
) -> Result<(usize, u64)> {
    let path = match session {
        Some(s) if !s.is_empty() => format!("/v1/objects/{object_sha256}?session={s}"),
        _ => format!("/v1/objects/{object_sha256}"),
    };
    let mut tls = connect_mtls_routed(identity, routes).await?;
    let mut headers = Vec::new();
    if let Some(s) = session.filter(|s| !s.is_empty()) {
        headers.push(("X-Wovra-Session", s));
    }
    let resp = send_http_request(&mut tls, "HEAD", &path, &identity.sync_addr, &headers, &[], 4096).await?;
    match resp.status {
        200 => {
            let total = resp
                .header("content-length")
                .and_then(|v| v.trim().parse::<usize>().ok())
                .ok_or_else(|| NetError::Integrity("HEAD missing Content-Length".into()))?;
            let gen_val = resp
                .header("x-wovra-session-generation")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|&g| g > 0)
                .ok_or_else(|| NetError::Integrity("HEAD missing valid X-Wovra-Session-Generation".into()))?;
            Ok((total, gen_val))
        }
        401 => {
            if is_confirmed_device_revoked_http(&resp) {
                Err(NetError::DeviceRevoked("device revoked".into()))
            } else {
                Err(NetError::PermissionDenied("unauthorized for object".into()))
            }
        }
        403 => Err(NetError::PermissionDenied("unauthorized for object".into())),
        404 => Err(NetError::NotFound("object not found".into())),
        other => Err(NetError::Network(format!("unexpected HTTP {other} on HEAD /v1/objects"))),
    }
}

/// Downloads an object over mTLS 1.3 HTTPS in 1 MiB (`OBJECT_CHUNK_BYTES`) `Range` chunks,
/// verifying `HEAD` authorization + generation + total length first, resuming `.part` safely
/// (including zero-416 recovery when `.part` already holds `total` bytes!), and strictly
/// checking mandatory `X-Wovra-Chunk-Sha256`, `Content-Range`, and whole-file SHA-256.
pub async fn fetch_object_chunked(
    identity: &PairedIdentity,
    object_sha256: &str,
    session: Option<&str>,
    resume_dir: Option<&Path>,
) -> Result<Vec<u8>> {
    fetch_object_chunked_with_meta(identity, object_sha256, session, resume_dir).await.map(|f| f.bytes)
}

/// Same as [`fetch_object_chunked`], also returning the authoritative `session_generation > 0`.
pub async fn fetch_object_chunked_with_meta(
    identity: &PairedIdentity,
    object_sha256: &str,
    session: Option<&str>,
    resume_dir: Option<&Path>,
) -> Result<FetchedObject> {
    fetch_object_routed(identity, object_sha256, session, resume_dir, None).await
}

async fn fetch_object_routed(
    identity: &PairedIdentity,
    object_sha256: &str,
    session: Option<&str>,
    resume_dir: Option<&Path>,
    routes: Option<&RouteSelector>,
) -> Result<FetchedObject> {
    if object_sha256.len() != 64 || !object_sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(NetError::Invalid("invalid object sha256".into()));
    }

    // P1-6 & P0-4: Probe HEAD FIRST to verify auth, exact remote_total, and session_generation > 0!
    let (remote_total, mut session_generation) =
        head_object_routed(identity, object_sha256, session, routes).await?;

    let sess_name = session.filter(|s| !s.is_empty()).unwrap_or("default");
    let mut offset: usize = 0;

    let mut part_file = if let Some(dir) = resume_dir {
        let gen_dir = object_staging_dir(dir, identity, sess_name, session_generation);
        fs::create_dir_all(&gen_dir)?;
        let final_path = gen_dir.join(object_sha256);
        if final_path.exists() {
            let existing = fs::read(&final_path)?;
            if existing.len() == remote_total
                && constant_time_eq(hex(&sha256(&existing)).as_bytes(), object_sha256.as_bytes())
            {
                return Ok(FetchedObject { bytes: existing, session_generation });
            }
            let _ = fs::remove_file(&final_path);
        }

        let part_path = gen_dir.join(format!(".{object_sha256}.part"));
        if part_path.exists() {
            let part_len = fs::metadata(&part_path)?.len() as usize;
            if part_len == remote_total {
                // P1-6: Crash happened after final chunk write, before rename!
                // Verify whole-file SHA-256 directly and commit atomically — ZERO 416 Range request!
                let all = fs::read(&part_path)?;
                if constant_time_eq(hex(&sha256(&all)).as_bytes(), object_sha256.as_bytes()) {
                    if let Ok(f) = OpenOptions::new().read(true).write(true).open(&part_path) {
                        let _ = f.sync_all();
                    }
                    fs::rename(&part_path, &final_path)?;
                    return Ok(FetchedObject { bytes: all, session_generation });
                }
                // Digest mismatch -> discard corrupt `.part` and re-download cleanly from 0.
                let _ = fs::remove_file(&part_path);
            } else if part_len > remote_total {
                // Oversized corrupt `.part` -> discard and re-download from 0.
                let _ = fs::remove_file(&part_path);
            }
        }

        let mut f =
            OpenOptions::new().create(true).truncate(false).read(true).write(true).open(&part_path)?;
        offset = f.metadata()?.len() as usize;
        f.seek(SeekFrom::End(0))?;
        Some((part_path, final_path, f))
    } else {
        None
    };

    let mut mem_buf = Vec::new();
    let mut total_size: Option<usize> = Some(remote_total);

    loop {
        if let Some(total) = total_size
            && offset >= total
        {
            break;
        }
        let end = offset + OBJECT_CHUNK_BYTES - 1;
        let range_val = format!("bytes={offset}-{end}");
        let path = match session {
            Some(s) if !s.is_empty() => format!("/v1/objects/{object_sha256}?session={s}"),
            _ => format!("/v1/objects/{object_sha256}"),
        };
        let mut tls = connect_mtls_routed(identity, routes).await?;
        let mut headers = vec![("Range", range_val.as_str())];
        if let Some(s) = session.filter(|s| !s.is_empty()) {
            headers.push(("X-Wovra-Session", s));
        }
        let resp = send_http_request(
            &mut tls,
            "GET",
            &path,
            &identity.sync_addr,
            &headers,
            &[],
            OBJECT_CHUNK_BYTES + 4096,
        )
        .await?;

        match resp.status {
            401 => {
                if is_confirmed_device_revoked_http(&resp) {
                    return Err(NetError::DeviceRevoked("device revoked".into()));
                }
                return Err(NetError::PermissionDenied("unauthorized for object".into()));
            }
            403 => return Err(NetError::PermissionDenied("unauthorized for object".into())),
            404 => return Err(NetError::NotFound("object not found".into())),
            206 | 200 => {
                let expected_chunk_sha = resp.header("x-wovra-chunk-sha256").ok_or_else(|| {
                    NetError::Integrity("missing mandatory X-Wovra-Chunk-Sha256 header".into())
                })?;
                let actual_chunk_sha = hex(&sha256(&resp.body));
                if !constant_time_eq(
                    actual_chunk_sha.as_bytes(),
                    expected_chunk_sha.trim().to_ascii_lowercase().as_bytes(),
                ) {
                    if let Some((part_path, _, f)) = part_file.take() {
                        drop(f);
                        let _ = fs::remove_file(part_path);
                    }
                    return Err(NetError::Integrity("chunk sha256 verification failed".into()));
                }
                if let Some(gen_hdr) = resp.header("x-wovra-session-generation")
                    && let Ok(g) = gen_hdr.trim().parse::<u64>()
                    && g > 0
                {
                    session_generation = session_generation.max(g);
                }

                if resp.status == 206 {
                    let cr = resp
                        .header("content-range")
                        .ok_or_else(|| NetError::Integrity("206 response missing Content-Range".into()))?;
                    let (cr_start, cr_end, parsed_total) = parse_content_range_span(cr)
                        .ok_or_else(|| NetError::Integrity(format!("malformed Content-Range: {cr}")))?;
                    let span_len = cr_end - cr_start + 1;
                    if cr_start != offset || span_len != resp.body.len() {
                        return Err(NetError::Integrity(format!(
                            "Content-Range {cr} does not match expected offset {offset} and body len {}",
                            resp.body.len()
                        )));
                    }
                    if let Some(prev) = total_size
                        && prev != parsed_total
                    {
                        return Err(NetError::Integrity(
                            "object size changed during chunked download".into(),
                        ));
                    }
                    total_size = Some(parsed_total);
                } else {
                    if offset != 0 {
                        return Err(NetError::Integrity(
                            "received HTTP 200 for non-zero resume offset".into(),
                        ));
                    }
                    total_size = Some(resp.body.len());
                }

                if resp.body.is_empty() {
                    break;
                }
                if let Some((_, _, f)) = &mut part_file {
                    f.write_all(&resp.body)?;
                } else {
                    mem_buf.extend_from_slice(&resp.body);
                }
                offset += resp.body.len();
                if resp.status == 200 {
                    break;
                }
            }
            other => {
                return Err(NetError::Network(format!("unexpected HTTP {other} fetching object")));
            }
        }
    }

    let full = if let Some((part_path, final_path, mut f)) = part_file {
        f.sync_all()?;
        f.seek(SeekFrom::Start(0))?;
        let mut all = Vec::new();
        f.read_to_end(&mut all)?;
        let actual = hex(&sha256(&all));
        if !constant_time_eq(actual.as_bytes(), object_sha256.as_bytes()) {
            drop(f);
            let _ = fs::remove_file(&part_path);
            return Err(NetError::Integrity("assembled object sha256 mismatch".into()));
        }
        drop(f);
        fs::rename(&part_path, &final_path)?;
        all
    } else {
        let actual = hex(&sha256(&mem_buf));
        if !constant_time_eq(actual.as_bytes(), object_sha256.as_bytes()) {
            return Err(NetError::Integrity("object sha256 mismatch".into()));
        }
        mem_buf
    };

    Ok(FetchedObject { bytes: full, session_generation })
}

async fn connect_mtls_http(identity: &PairedIdentity) -> Result<tokio_rustls::client::TlsStream<Transport>> {
    connect_mtls_routed(identity, None).await
}

pub async fn connect_mtls_routed(
    identity: &PairedIdentity,
    routes: Option<&RouteSelector>,
) -> Result<tokio_rustls::client::TlsStream<Transport>> {
    let configured = if routes.is_none() {
        identity
            .relay
            .clone()
            .map(|credential| RouteSelector::configured(credential, TicketPurpose::DeviceStream, None))
            .transpose()?
    } else {
        None
    };
    let tls_cfg =
        mtls_client_config(&identity.home_cert_fp, &identity.client_cert_pem, &identity.client_key_pem)?;
    let sni = server_name_for_addr(&identity.sync_addr)?;
    let handshake = |stream| {
        let connector = TlsConnector::from(tls_cfg.clone());
        let name = sni.clone();
        async move {
            tokio::time::timeout(Duration::from_secs(10), connector.connect(name, stream))
                .await
                .map_err(|_| NetError::Network("mTLS handshake timed out".into()))?
                .map_err(|e| classify_tls_handshake_error(&e))
        }
    };
    if let Some(routes) = routes.or(configured.as_ref()) {
        return routes.connect(&identity.sync_addr, TicketPurpose::DeviceStream, handshake).await;
    }
    let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&identity.sync_addr))
        .await
        .map_err(|_| NetError::Network("mTLS HTTPS connect timed out".into()))?
        .map_err(|error| NetError::Network(format!("mTLS HTTPS TCP connect failed: {error}")))?;
    handshake(Transport::Tcp(stream)).await
}

fn classify_tls_handshake_error(e: &std::io::Error) -> NetError {
    let msg = format!("mTLS handshake failed: {e}");
    let lower = msg.to_ascii_lowercase();
    if lower.contains("certificaterevoked") || lower.contains("certificate revoked") {
        NetError::DeviceRevoked(msg)
    } else if lower.contains("unknownissuer")
        || lower.contains("notvalidforname")
        || lower.contains("badcertificate")
        || lower.contains("certificate")
        || lower.contains("invalidcertificate")
    {
        NetError::TlsUntrusted(msg)
    } else {
        NetError::Network(msg)
    }
}

fn is_confirmed_device_revoked_http(resp: &crate::http1::HttpResponse) -> bool {
    if resp.header("x-wovra-error-code").is_some_and(|v| v.eq_ignore_ascii_case("REVOKED")) {
        return true;
    }
    serde_json::from_slice::<serde_json::Value>(&resp.body)
        .ok()
        .and_then(|v| v.get("code").and_then(|c| c.as_str()).map(|s| s.eq_ignore_ascii_case("REVOKED")))
        .unwrap_or(false)
}

fn decode_hex_32(hex_str: &str) -> Result<[u8; 32]> {
    let s = hex_str.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(NetError::Invalid("params_digest_hex must be 64 hex chars".into()));
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| NetError::Invalid("invalid hex byte".into()))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_events_are_never_evicted_by_data_event_flood_and_drain_first() {
        let mut inner = SyncInner {
            status: SyncStatus {
                connected: false,
                revoked: false,
                outcome: SyncOutcome::Incomplete,
                last_sync_ms: 0,
                home_id: String::new(),
                home_epoch: 0,
                policy_generation: 0,
                pending_outbox_count: 0,
                last_error: None,
                session_directory: None,
            },
            metrics: SyncMetrics::default(),
            link: None,
            connected_once: false,
            disconnected_manually: false,
            control_events: VecDeque::new(),
            data_events: VecDeque::new(),
            session_download_epoch: HashMap::new(),
            global_download_epoch: 0,
        };

        inner.push_control_event(SyncEvent::SessionRevoked {
            session: "s-rev".into(),
            reason: "narrowed".into(),
            policy_generation: 2,
        });
        inner.push_control_event(SyncEvent::Disconnected { reason: "drop".into() });
        inner.push_control_event(SyncEvent::DeviceRevoked { reason: "revoked".into() });

        // Flood 600 data events (> MAX_DATA_EVENT_QUEUE = 512).
        for ord in 1..=600u64 {
            inner.push_data_event(SyncEvent::BlocksChanged {
                session: "main".into(),
                max_ord: ord,
                generation: 1,
            });
        }

        // Data events are bounded at 512 (retaining newest 89..=600), while ALL 3 control events
        // survive intact and drain FIRST.
        assert_eq!(inner.control_events.len(), 3);
        assert_eq!(inner.data_events.len(), MAX_DATA_EVENT_QUEUE);
        let first = inner.control_events.pop_front().unwrap();
        assert!(matches!(first, SyncEvent::SessionRevoked { ref session, .. } if session == "s-rev"));
        let second = inner.control_events.pop_front().unwrap();
        assert!(matches!(second, SyncEvent::Disconnected { .. }));
        let third = inner.control_events.pop_front().unwrap();
        assert!(matches!(third, SyncEvent::DeviceRevoked { .. }));
    }
}
