//! `m2.*` JSON RPCs for the Home mTLS 1.3 server, QR pairing, device revocation,
//! session scope control, online single-winner approvals, and the local desktop-to-Home
//! production sync pump.

use crate::role::DaemonRoleMode;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, MutexGuard, watch};
use wovra_client::WovraClient;
use wovra_m1::{AuthenticatedSession, ErrorCode, M1Error};
use wovra_net::{
    HomeServer, HomeServerConfig, NetError, ProjectTaskDefaults, SessionAccessSpec, SyncClient,
    SyncClientOptions, SyncOutcome, WorkbenchRpcHandler, parse_role,
};

#[derive(Clone, Copy)]
struct LocalSyncTestOverrides {
    max_sync_passes: usize,
    max_commands_per_pass: usize,
    sync_pass_timeout: Duration,
}

struct LocalSyncSlot {
    client: Option<Arc<SyncClient>>,
    last_error: Option<String>,
}

/// How a Home was or is to be started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HomeLaunch {
    /// URL and own CA of the relay it registers with.
    pub relay: Option<(String, Option<String>)>,
    /// Parameters of `m2.home.start`.
    pub params: String,
}

struct RunningHome {
    launch: HomeLaunch,
    server: HomeServer,
    sync_slot: Arc<Mutex<LocalSyncSlot>>,
    attach_stop: watch::Sender<bool>,
    attach_task: Option<tokio::task::JoinHandle<()>>,
}

/// A shared value that belongs to whoever began the latest version. Those before can neither
/// replace it nor take it away, however late they are.
pub(crate) struct Versioned<T>(std::sync::Mutex<(u64, Option<Arc<T>>)>);

impl<T> Default for Versioned<T> {
    fn default() -> Self {
        Self(std::sync::Mutex::new((0, None)))
    }
}

impl<T> Versioned<T> {
    fn lock(&self) -> std::sync::MutexGuard<'_, (u64, Option<Arc<T>>)> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Empties it and returns the version that may fill it from now on.
    pub fn begin(&self) -> u64 {
        let mut slot = self.lock();
        *slot = (slot.0 + 1, None);
        slot.0
    }

    pub fn is_current(&self, version: u64) -> bool {
        self.lock().0 == version
    }

    /// Does nothing and returns `false` if `version` is over.
    pub fn set(&self, version: u64, value: Option<Arc<T>>) -> bool {
        let mut slot = self.lock();
        let current = slot.0 == version;
        if current {
            slot.1 = value;
        }
        current
    }

    pub fn get(&self) -> Option<Arc<T>> {
        self.lock().1.clone()
    }
}

pub struct M2HomeManager {
    home_dir: PathBuf,
    workspace: String,
    /// `None` if this machine is not a Home.
    home_id: Option<String>,
    desktop_client: Arc<WovraClient>,
    workspace_dir: Option<PathBuf>,
    draining_for_update: Arc<AtomicBool>,
    mode: DaemonRoleMode,
    /// Held by whoever starts or stops the Home, from looking at its settings and what runs on it
    /// until it runs as it should again. Taken before every other lock.
    lifecycle: Mutex<()>,
    running: Mutex<Option<RunningHome>>,
    /// Test-only fault counter simulating transient initial attach failures (P1-3).
    injected_attach_failures: Arc<AtomicU32>,
    /// Test-only overrides for desktop local sync pass quota / timeout (R4 P1-3).
    local_sync_overrides: std::sync::Mutex<Option<LocalSyncTestOverrides>>,
    /// URL and own CA of the relay the Home registers with from its next start on.
    relay: std::sync::Mutex<Option<(String, Option<String>)>>,
    /// The user chose a Home elsewhere, so none may be started here. Read and written while
    /// `running` is locked.
    elsewhere: AtomicBool,
    /// The connection to the Home elsewhere, in mode paired-remote.
    remote_sync: Versioned<SyncClient>,
    /// Optional authenticated workbench RPC handler wired from `V2Manager` into `HomeServerConfig`.
    workbench_rpc_handler: std::sync::Mutex<Option<WorkbenchRpcHandler>>,
}

impl M2HomeManager {
    pub fn new(
        home_dir: PathBuf,
        workspace: String,
        home_id: Option<String>,
        desktop_client: Arc<WovraClient>,
        workspace_dir: Option<PathBuf>,
        draining_for_update: Arc<AtomicBool>,
        mode: DaemonRoleMode,
    ) -> Self {
        Self {
            home_dir,
            workspace,
            home_id,
            desktop_client,
            workspace_dir,
            draining_for_update,
            mode,
            lifecycle: Mutex::new(()),
            running: Mutex::new(None),
            injected_attach_failures: Arc::new(AtomicU32::new(0)),
            local_sync_overrides: std::sync::Mutex::new(None),
            relay: std::sync::Mutex::new(None),
            elsewhere: AtomicBool::new(false),
            remote_sync: Versioned::default(),
            workbench_rpc_handler: std::sync::Mutex::new(None),
        }
    }

    pub fn set_workbench_rpc_handler(&self, handler: WorkbenchRpcHandler) {
        *self.workbench_rpc_handler.lock().unwrap_or_else(|e| e.into_inner()) = Some(handler);
    }

    pub fn set_relay(&self, relay: Option<(String, Option<String>)>) {
        *self.relay.lock().unwrap_or_else(|e| e.into_inner()) = relay;
    }

    /// The relay the Home registers with if it is started now.
    pub(crate) fn next_relay(&self) -> Option<(String, Option<String>)> {
        self.relay.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(crate) fn remote_sync(&self) -> &Versioned<SyncClient> {
        &self.remote_sync
    }

    /// While this is held, nobody else starts or stops the Home or changes its settings.
    pub(crate) async fn lifecycle(&self) -> MutexGuard<'_, ()> {
        self.lifecycle.lock().await
    }

    /// Needs `lifecycle`.
    pub(crate) async fn start_home(&self, launch: &HomeLaunch) -> Result<(), M1Error> {
        self.mode.check_local_home("m2.home.start")?;
        self.set_relay(launch.relay.clone());
        self.run("m2.home.start", &launch.params).await.map(|_| ())
    }

    /// How the running Home was started. Stays true for as long as `lifecycle` is held.
    pub(crate) async fn launched(&self) -> Option<HomeLaunch> {
        self.running.lock().await.as_ref().map(|r| r.launch.clone())
    }

    /// From here on another Home decides. Refused once there is one here: tasks of this binding
    /// were decided by it, and two Homes would disagree about them.
    pub(crate) async fn leave_to_another_home(&self) -> Result<(), M1Error> {
        let running = self.running.lock().await;
        if running.is_some() || self.home_dir.join("home.db").try_exists()? {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_ROLE_MODE_CONFLICT: this workspace already has a local Home; use another state directory for another one",
            ));
        }
        self.elsewhere.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// For a manager nobody else uses yet.
    pub(crate) fn begin_elsewhere(&self, elsewhere: bool) {
        self.elsewhere.store(elsewhere, Ordering::SeqCst);
    }

    pub(crate) async fn set_elsewhere(&self, elsewhere: bool) {
        let _running = self.running.lock().await;
        self.elsewhere.store(elsewhere, Ordering::SeqCst);
    }

    pub fn inject_attach_failures_for_test(&self, count: u32) {
        self.injected_attach_failures.store(count, Ordering::SeqCst);
    }

    pub fn set_local_sync_limits_for_test(
        &self,
        max_sync_passes: usize,
        max_commands_per_pass: usize,
        sync_pass_timeout: Duration,
    ) {
        if let Ok(mut g) = self.local_sync_overrides.lock() {
            *g = Some(LocalSyncTestOverrides { max_sync_passes, max_commands_per_pass, sync_pass_timeout });
        }
    }

    pub async fn running_runtime(&self) -> Option<Arc<wovra_net::HomeRuntime>> {
        let guard = self.running.lock().await;
        guard.as_ref().map(|r| r.server.runtime())
    }

    pub async fn running_runtime_for_test(&self) -> Option<Arc<wovra_net::HomeRuntime>> {
        self.running_runtime().await
    }

    pub fn mode(&self) -> DaemonRoleMode {
        self.mode
    }

    pub(crate) fn home_id(&self) -> Option<&str> {
        self.home_id.as_deref()
    }

    pub fn home_dir(&self) -> &Path {
        &self.home_dir
    }

    async fn try_attach_local_sync(
        rt: &Arc<wovra_net::HomeRuntime>,
        desktop_client: &Arc<WovraClient>,
        home_dir: &Path,
        injected_failures: &AtomicU32,
        overrides: Option<LocalSyncTestOverrides>,
    ) -> Result<Arc<SyncClient>, String> {
        loop {
            let v = injected_failures.load(Ordering::SeqCst);
            if v == 0 {
                break;
            }
            if injected_failures.compare_exchange(v, v - 1, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                return Err("injected transient local sync attach failure".to_owned());
            }
        }
        let id = rt.issue_local_operator_identity().map_err(|e| e.to_string())?;
        let staging = home_dir.join("local-sync-staging");
        let mut opts = SyncClientOptions::local_operator(staging);
        if let Some(ov) = overrides {
            opts.max_sync_passes = ov.max_sync_passes;
            opts.max_commands_per_pass = ov.max_commands_per_pass;
            opts.sync_pass_timeout = ov.sync_pass_timeout;
        }
        SyncClient::connect_with_options(Arc::clone(desktop_client), id, "main".to_owned(), opts)
            .await
            .map_err(|e| e.to_string())
    }

    async fn stop_running_home(mut r: RunningHome) {
        let _ = r.attach_stop.send(true);
        if let Some(task) = r.attach_task.take() {
            let _ = task.await;
        }
        let sync_opt = {
            let mut slot = r.sync_slot.lock().await;
            slot.client.take()
        };
        if let Some(sync) = sync_opt {
            sync.shutdown().await;
        }
        r.server.stop().await;
    }

    /// Needs `lifecycle`.
    pub(crate) async fn stop_if_running(&self) {
        let running = self.running.lock().await.take();
        if let Some(r) = running {
            Self::stop_running_home(r).await;
        }
    }

    /// Pumps desktop's local replica outbox into the running local M2 Home and pulls Home
    /// events back into desktop's replica (used after ordinary desktop `send`/`follow_up`/`cancel`).
    pub async fn pump_local_sync(&self, session_opt: Option<&str>) {
        let slot_arc = {
            let guard = self.running.lock().await;
            guard.as_ref().map(|r| Arc::clone(&r.sync_slot))
        };
        let Some(slot_arc) = slot_arc else {
            let remote = self.remote_sync.get();
            if let Some(sync) = remote.filter(|s| s.status().connected) {
                if let Some(s) = session_opt.filter(|s| !s.is_empty()) {
                    let _ = sync.set_active_session(s.to_owned()).await;
                }
                // What does not get through now is sent by the task that keeps the connection.
                let _ = sync.sync_once().await;
            }
            return;
        };
        let sync_opt = {
            let slot = slot_arc.lock().await;
            slot.client.clone()
        };
        let Some(sync) = sync_opt else { return };
        if let Some(s) = session_opt.filter(|s| !s.is_empty()) {
            let _ = sync.set_active_session(s.to_owned()).await;
        }
        match sync.sync_once().await {
            Ok(_) => {
                let mut slot = slot_arc.lock().await;
                slot.last_error = None;
            }
            Err(e) => {
                let mut slot = slot_arc.lock().await;
                slot.last_error = Some(e.to_string());
            }
        }
    }

    pub async fn call(
        &self,
        session: &AuthenticatedSession,
        method: &str,
        params: &str,
    ) -> Result<Value, M1Error> {
        session.require_user()?;
        // Every other `m2.*` method acts as the administrator of a local Home.
        if method != "m2.home.status" {
            self.mode.check_local_home(method)?;
        }
        let _lifecycle = match method {
            "m2.home.start" | "m2.home.stop" => Some(self.lifecycle().await),
            _ => None,
        };
        self.run(method, params).await
    }

    async fn run(&self, method: &str, params: &str) -> Result<Value, M1Error> {
        match method {
            "m2.home.status" => {
                let _: Nothing = parse_args(params)?;
                let guard = self.running.lock().await;
                self.status_json(guard.as_ref()).await
            }
            "m2.home.start" => {
                let a: HomeStartArgs = parse_args(params)?;
                let mut guard = self.running.lock().await;
                if self.elsewhere.load(Ordering::SeqCst) {
                    return Err(M1Error::new(
                        ErrorCode::InvalidArgument,
                        "ERR_HOME_MODE_NOT_LOCAL: another Home is chosen; choose the local one first",
                    ));
                }
                if guard.is_none() {
                    let mut cfg = HomeServerConfig::local(&self.home_dir, &self.workspace);
                    cfg.home_id = self.home_id.clone().ok_or_else(|| {
                        M1Error::new(ErrorCode::Internal, "this machine is not a Home and has no name as one")
                    })?;
                    cfg.draining_for_update = Arc::clone(&self.draining_for_update);
                    cfg.workbench_rpc_handler =
                        self.workbench_rpc_handler.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    let relay = self.next_relay();
                    let launch = HomeLaunch { relay: relay.clone(), params: params.to_owned() };
                    if let Some((url, ca)) = relay {
                        (cfg.relay_url, cfg.relay_ca_pem) = (Some(url), ca);
                    }
                    cfg.persist_ports = a.pairing_port.is_none() && a.sync_port.is_none();
                    // P0-1: Wire desktop's bound workspace directory & trusted `.wovra/verify.json`
                    // into the local production Home so mobile plain `Submit` and desktop
                    // `m3.task.submit` always freeze a real `baseline_commit` and `verify_cmd`!
                    if let Some(ref ws_dir) = self.workspace_dir {
                        cfg.project_defaults = ProjectTaskDefaults::from_workspace_dir(ws_dir.clone());
                    } else {
                        cfg.project_defaults.enforce_frozen_baseline_and_verify = true;
                    }
                    if let Some(host) = a.bind_host {
                        cfg.bind_host = host;
                    }
                    if let Some(adv) = a.advertise_host {
                        cfg.advertise_host = Some(adv);
                    }
                    if let Some(port) = a.pairing_port {
                        cfg.pairing_port = port;
                    }
                    if let Some(port) = a.sync_port {
                        cfg.sync_port = port;
                    }
                    let srv = HomeServer::start(cfg).await.map_err(map_net_err)?;
                    let rt = srv.runtime();

                    let overrides = self.local_sync_overrides.lock().ok().and_then(|g| *g);
                    // Perform one immediate attach attempt so the happy path returns
                    // `desktop_sync_connected: true` right away; if it fails OR returns
                    // `Incomplete`, the single lifecycle-managed background task below
                    // automatically continues with exponential backoff until `Complete` (P1-3).
                    let initial = Self::try_attach_local_sync(
                        &rt,
                        &self.desktop_client,
                        &self.home_dir,
                        &self.injected_attach_failures,
                        overrides,
                    )
                    .await;
                    let sync_slot = Arc::new(Mutex::new(match initial {
                        Ok(sync) => {
                            LocalSyncSlot { last_error: sync.status().last_error, client: Some(sync) }
                        }
                        Err(e) => LocalSyncSlot { client: None, last_error: Some(e) },
                    }));

                    let (attach_stop, mut stop_rx) = watch::channel(false);
                    let slot_bg = Arc::clone(&sync_slot);
                    let rt_bg = Arc::clone(&rt);
                    let client_bg = Arc::clone(&self.desktop_client);
                    let home_dir_bg = self.home_dir.clone();
                    let faults_bg = Arc::clone(&self.injected_attach_failures);
                    let attach_task = tokio::spawn(async move {
                        let mut backoff_ms = 100u64;
                        loop {
                            if *stop_rx.borrow() {
                                break;
                            }
                            let attached = {
                                let slot = slot_bg.lock().await;
                                slot.client.clone()
                            };
                            match attached {
                                Some(sync) => {
                                    // R4 P1-3: Continue automatically whenever disconnected,
                                    // last outcome was `Incomplete`/`Failed`, outbox still has
                                    // commands this Home can take, or active session is not yet caught up!
                                    let st = sync.status();
                                    let needs_sync = !st.connected
                                        || st.outcome != SyncOutcome::Complete
                                        || sync.active_session_needs_catchup();
                                    if needs_sync {
                                        let res = if !st.connected {
                                            sync.reconnect_if_needed().await
                                        } else {
                                            sync.sync_once().await
                                        };
                                        match res {
                                            Ok(next_st) if next_st.outcome == SyncOutcome::Complete => {
                                                let mut slot = slot_bg.lock().await;
                                                slot.last_error = None;
                                                backoff_ms = 100;
                                            }
                                            Ok(next_st) => {
                                                let mut slot = slot_bg.lock().await;
                                                slot.last_error = next_st.last_error;
                                                tokio::select! {
                                                    _ = stop_rx.changed() => {
                                                        if *stop_rx.borrow() { break; }
                                                    }
                                                    _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                                                }
                                                backoff_ms = (backoff_ms * 2).min(1500);
                                                continue;
                                            }
                                            Err(e) => {
                                                let mut slot = slot_bg.lock().await;
                                                slot.last_error = Some(e.to_string());
                                                tokio::select! {
                                                    _ = stop_rx.changed() => {
                                                        if *stop_rx.borrow() { break; }
                                                    }
                                                    _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                                                }
                                                backoff_ms = (backoff_ms * 2).min(1500);
                                                continue;
                                            }
                                        }
                                    }
                                    tokio::select! {
                                        _ = stop_rx.changed() => {
                                            if *stop_rx.borrow() { break; }
                                        }
                                        _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                                    }
                                }
                                None => {
                                    tokio::select! {
                                        _ = stop_rx.changed() => {
                                            if *stop_rx.borrow() { break; }
                                        }
                                        _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                                    }
                                    if *stop_rx.borrow() {
                                        break;
                                    }
                                    match Self::try_attach_local_sync(
                                        &rt_bg,
                                        &client_bg,
                                        &home_dir_bg,
                                        &faults_bg,
                                        overrides,
                                    )
                                    .await
                                    {
                                        Ok(sync) => {
                                            let mut slot = slot_bg.lock().await;
                                            slot.last_error = sync.status().last_error;
                                            slot.client = Some(sync);
                                            backoff_ms = 100;
                                        }
                                        Err(e) => {
                                            let mut slot = slot_bg.lock().await;
                                            slot.last_error = Some(e);
                                            backoff_ms = (backoff_ms * 2).min(1500);
                                        }
                                    }
                                }
                            }
                        }
                    });

                    *guard = Some(RunningHome {
                        launch,
                        server: srv,
                        sync_slot,
                        attach_stop,
                        attach_task: Some(attach_task),
                    });
                }
                self.status_json(guard.as_ref()).await
            }
            "m2.home.stop" => {
                let _: Nothing = parse_args(params)?;
                let running = self.running.lock().await.take();
                if let Some(r) = running {
                    Self::stop_running_home(r).await;
                }
                self.status_json(None).await
            }
            "m2.pairing.create_invite" => {
                let a: CreateInviteArgs = parse_args(params)?;
                let guard = self.running.lock().await;
                let rt = running_runtime(&guard)?;
                let inv = rt.create_invite(a.ttl_secs).map_err(map_net_err)?;
                serde_json::to_value(inv).map_err(M1Error::from)
            }
            "m2.pairing.approve" => {
                let a: ApprovePairingArgs = parse_args(params)?;
                let roles = a
                    .roles
                    .iter()
                    .map(|r| parse_role(r))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(map_net_err)?;
                let session_access = resolve_session_access(a.session_access, a.allowed_sessions)?;
                let guard = self.running.lock().await;
                let rt = running_runtime(&guard)?;
                let dev = rt
                    .approve_pairing(
                        &a.pairing_id,
                        &a.short_code,
                        a.device_id.as_deref(),
                        roles,
                        session_access,
                    )
                    .map_err(map_net_err)?;
                let st = rt.status(true).map_err(map_net_err)?;
                Ok(json!({
                    "pairing_id": a.pairing_id,
                    "device_id": dev.device_id,
                    "roles": dev.roles.iter().map(|r| r.to_ascii_lowercase()).collect::<Vec<_>>(),
                    "session_access": dev.session_access,
                    "all_sessions": dev.all_sessions,
                    "allowed_sessions": if dev.all_sessions { vec!["*".to_owned()] } else { dev.allowed_sessions },
                    "policy_generation": st.policy_generation,
                }))
            }
            "m2.pairing.reject" => {
                let a: RejectPairingArgs = parse_args(params)?;
                let guard = self.running.lock().await;
                let rt = running_runtime(&guard)?;
                rt.reject_pairing(&a.pairing_id).map_err(map_net_err)?;
                Ok(json!({ "pairing_id": a.pairing_id, "rejected": true }))
            }
            "m2.device.revoke" => {
                let a: RevokeDeviceArgs = parse_args(params)?;
                let guard = self.running.lock().await;
                let rt = running_runtime(&guard)?;
                rt.revoke_device(&a.device_id).map_err(map_net_err)?;
                let st = rt.status(true).map_err(map_net_err)?;
                Ok(json!({
                    "device_id": a.device_id,
                    "revoked": true,
                    "policy_generation": st.policy_generation,
                }))
            }
            "m2.device.set_sessions" => {
                let a: SetSessionsArgs = parse_args(params)?;
                let session_access = resolve_session_access(a.session_access, a.allowed_sessions)?;
                let guard = self.running.lock().await;
                let rt = running_runtime(&guard)?;
                rt.set_device_sessions(&a.device_id, session_access.clone()).map_err(map_net_err)?;
                let st = rt.status(true).map_err(map_net_err)?;
                let legacy_allowed = match &session_access {
                    SessionAccessSpec::All => vec!["*".to_owned()],
                    SessionAccessSpec::Only { sessions } => sessions.clone(),
                };
                Ok(json!({
                    "device_id": a.device_id,
                    "session_access": session_access,
                    "allowed_sessions": legacy_allowed,
                    "policy_generation": st.policy_generation,
                }))
            }
            "m2.approval.create_test" => {
                let a: CreateTestApprovalArgs = parse_args(params)?;
                let guard = self.running.lock().await;
                let rt = running_runtime(&guard)?;
                let session_id = a.session.unwrap_or_else(|| "main".to_owned());
                let ap = rt
                    .create_approval(
                        &a.task_id,
                        &session_id,
                        &a.action_id,
                        &a.title,
                        &a.summary,
                        &a.diff_preview,
                        a.ttl_secs,
                    )
                    .map_err(map_net_err)?;
                serde_json::to_value(ap).map_err(M1Error::from)
            }
            "m2.approval.decide" => {
                let a: DecideApprovalArgs = parse_args(params)?;
                let approve = match a.verdict.trim().to_ascii_lowercase().as_str() {
                    "approve" => true,
                    "deny" => false,
                    other => {
                        return Err(M1Error::new(
                            ErrorCode::InvalidArgument,
                            format!("verdict must be approve or deny, got {other:?}"),
                        ));
                    }
                };
                let guard = self.running.lock().await;
                let rt = running_runtime(&guard)?;
                let updated = rt
                    .decide_approval_as_operator(
                        &a.approval_id,
                        &a.action_id,
                        &a.params_digest_hex,
                        a.policy_generation,
                        approve,
                    )
                    .map_err(map_net_err)?;
                let st = rt.status(true).map_err(map_net_err)?;
                Ok(json!({
                    "approval_id": updated.approval_id,
                    "action_id": updated.action_id,
                    "verdict": if approve { "approve" } else { "deny" },
                    "status": updated.status,
                    "policy_generation": st.policy_generation,
                    "decided_by": updated.decided_by,
                }))
            }
            _ => Err(M1Error::new(ErrorCode::NotFound, format!("unknown m2 method {method:?}"))),
        }
    }

    async fn status_json(&self, running: Option<&RunningHome>) -> Result<Value, M1Error> {
        if let Some(r) = running {
            let st = r.server.runtime().status(true).map_err(map_net_err)?;
            let (desktop_sync_connected, desktop_sync_error) = {
                let slot = r.sync_slot.lock().await;
                let conn = slot.client.as_ref().is_some_and(|sync| sync.status().connected);
                let err = slot
                    .client
                    .as_ref()
                    .and_then(|sync| sync.status().last_error)
                    .or_else(|| slot.last_error.clone());
                (conn, err)
            };
            let devices: Vec<Value> = st
                .devices
                .into_iter()
                .map(|d| {
                    json!({
                        "device_id": d.device_id,
                        "name": d.device_id,
                        "roles": d.roles.iter().map(|r| r.to_ascii_lowercase()).collect::<Vec<_>>(),
                        "session_access": d.session_access,
                        "all_sessions": d.all_sessions,
                        "allowed_sessions": if d.all_sessions { vec!["*".to_owned()] } else { d.allowed_sessions },
                        "revoked": d.revoked,
                        "connected": d.connected,
                        "online": d.connected,
                        "is_local_operator": d.is_local_operator,
                    })
                })
                .collect();
            return Ok(json!({
                "running": true,
                "daemon_role_mode": self.mode,
                "desktop_sync_connected": desktop_sync_connected,
                "desktop_sync_error": desktop_sync_error,
                "workspace": st.workspace,
                "home_id": st.home_id,
                "home_epoch": st.home_epoch,
                "policy_generation": st.policy_generation,
                "pairing_addr": st.pairing_addr,
                "sync_addr": st.sync_addr,
                "home_cert_fp": st.home_cert_fp,
                "devices": devices,
                "pending_pairings": st.pending_pairings,
                "pending_approvals": st.pending_approvals,
                "decided_approvals": st.decided_approvals,
            }));
        }
        Ok(json!({
            "running": false,
            "daemon_role_mode": self.mode,
            "desktop_sync_connected": false,
            "desktop_sync_error": Value::Null,
            "workspace": self.workspace,
            "home_id": self.home_id,
            "home_epoch": 0,
            "policy_generation": 0,
            "pairing_addr": Value::Null,
            "sync_addr": Value::Null,
            "home_cert_fp": Value::Null,
            "devices": [],
            "pending_pairings": [],
            "pending_approvals": [],
            "decided_approvals": [],
        }))
    }
}

/// Resolves explicit `session_access` (preferred) or legacy `allowed_sessions`.
/// Empty `allowed_sessions: []` STRICTLY resolves to `Only { sessions: [] }` (NEVER `All`!).
fn resolve_session_access(
    explicit: Option<SessionAccessSpec>,
    legacy: Option<Vec<String>>,
) -> Result<SessionAccessSpec, M1Error> {
    if let Some(spec) = explicit {
        if let SessionAccessSpec::Only { ref sessions } = spec
            && sessions.iter().any(|s| s == "*")
        {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "wildcard '*' is not allowed inside session_access.mode = 'only'; use mode = 'all'",
            ));
        }
        return Ok(spec);
    }
    let Some(list) = legacy else {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            "session_access is required (empty allowed_sessions does not default to all)",
        ));
    };
    if list.iter().any(|s| s == "*") {
        Ok(SessionAccessSpec::All)
    } else {
        Ok(SessionAccessSpec::Only { sessions: list })
    }
}

fn running_runtime(guard: &Option<RunningHome>) -> Result<Arc<wovra_net::HomeRuntime>, M1Error> {
    guard.as_ref().map(|r| r.server.runtime()).ok_or_else(|| {
        M1Error::new(ErrorCode::InvalidArgument, "M2 Home server is not running; call m2.home.start first")
    })
}

fn parse_args<T: serde::de::DeserializeOwned>(params: &str) -> Result<T, M1Error> {
    let text = if params.trim().is_empty() { "{}" } else { params };
    serde_json::from_str(text)
        .map_err(|e| M1Error::new(ErrorCode::InvalidArgument, format!("parameters: {e}")))
}

pub(crate) fn map_net_err(e: NetError) -> M1Error {
    match e {
        NetError::VersionConflict { current_rev, message } => M1Error::new(
            ErrorCode::InvalidArgument,
            format!("ERR_VERSION_CONFLICT (rev {current_rev}): {message}"),
        ),
        NetError::PermissionDenied(m) => {
            M1Error::new(ErrorCode::InvalidArgument, format!("ERR_PERMISSION_DENIED: {m}"))
        }
        NetError::NotFound(m) => M1Error::new(ErrorCode::NotFound, m),
        NetError::Storage(m) => M1Error::new(ErrorCode::Storage, m),
        other => M1Error::new(ErrorCode::InvalidArgument, other.to_string()),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HomeStartArgs {
    bind_host: Option<String>,
    advertise_host: Option<String>,
    pairing_port: Option<u16>,
    sync_port: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInviteArgs {
    ttl_secs: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovePairingArgs {
    pairing_id: String,
    short_code: String,
    device_id: Option<String>,
    roles: Vec<String>,
    #[serde(default)]
    session_access: Option<SessionAccessSpec>,
    #[serde(default)]
    allowed_sessions: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RejectPairingArgs {
    pairing_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeDeviceArgs {
    device_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetSessionsArgs {
    device_id: String,
    #[serde(default)]
    session_access: Option<SessionAccessSpec>,
    #[serde(default)]
    allowed_sessions: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateTestApprovalArgs {
    task_id: String,
    action_id: String,
    title: String,
    summary: String,
    diff_preview: String,
    ttl_secs: Option<u64>,
    session: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecideApprovalArgs {
    approval_id: String,
    action_id: String,
    params_digest_hex: String,
    policy_generation: u64,
    verdict: String,
}

#[cfg(test)]
mod tests {
    use super::Versioned;
    use std::sync::Arc;

    #[test]
    fn a_late_connection_neither_replaces_nor_removes_the_current_one() {
        let slot = Versioned::<&str>::default();
        let old = slot.begin();
        assert!(slot.set(old, Some(Arc::new("old"))));
        let new = slot.begin();
        assert!(slot.get().is_none(), "nobody uses the old one while the new one connects");
        assert!(!slot.set(old, Some(Arc::new("late"))) && slot.get().is_none());
        assert!(slot.set(new, Some(Arc::new("new"))));
        assert!(!slot.set(old, None) && !slot.is_current(old));
        assert_eq!(slot.get().as_deref(), Some(&"new"));
    }
}
