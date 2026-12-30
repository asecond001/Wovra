use std::{env, path::PathBuf, process::ExitCode, sync::Arc, time::Duration};
use wovra_import::{LimitedAllocator, READ_DOCUMENT, serve_document};
use wovra_m1::CodexConfig;
use wovrad::{
    DaemonConfig, DaemonRoleMode, DaemonState, LocalListener, default_replica_path, serve_listener,
    windows_default_pipe_name,
};

/// Without a limit, unless this process only unpacks a document (see `wovra_import`).
#[global_allocator]
static MEMORY: LimitedAllocator = LimitedAllocator::new(std::alloc::System, usize::MAX);

const USAGE: &str = "wovrad [--socket PATH] [--db PATH] [--workspace ID] [--workspace-dir DIR]
       [--state-dir DIR] [--account ID] [--rebind-workspace] [--claim-replica]
       [--mode standalone-home|embedded-home|paired-remote] [--adopt-shared-sessions]

Environment: WOVRA_SOCKET, WOVRA_DB, WOVRA_WORKSPACE, WOVRA_WORKSPACE_DIR, WOVRA_CODEX_BIN,
WOVRA_DAEMON_MODE, WOVRA_REMOTE_HOME_IDENTITY, WOVRA_ACCOUNT_API_URL or WOVRA_ACCOUNT_DIRECTORY
(the account service to offer; Wovra also works without an account)
Tasks and the terminal need a workspace directory; there is no default.

A workspace stays bound to the directory and repository it was first opened with. Pass
--rebind-workspace once to confirm that it now means another one. Earlier tasks can then
still be read, but not continued or published.

Every account and workspace has a replica of its own below ~/.wovra/replicas. A replica
belongs to the account and workspace that first opened it and is refused to all others, also
when named with --db. One from an earlier version that holds drafts or commands but no owner
needs --claim-replica once, to confirm that it is this account's.

--mode says which Home decides: this daemon as a service (standalone-home), this daemon when
the desktop starts it (embedded-home, the default), or one on another machine (paired-remote),
which is never replaced by a local one while it is offline. A state directory keeps the mode
it was first used with.

--adopt-shared-sessions starts no daemon. The first builds kept the sessions of all accounts in
one database, which wovrad never uses by itself, as nothing proves whose they are. This confirms
that they belong to the account and workspace named, which must not be running, and copies them
there. It is refused if only others were seen here before, or if a program has the database open.
Conversations it already has are never replaced, and the original stays where it is.";

/// How often postponed erasure and directory removal are tried again.
const MAINTENANCE: Duration = Duration::from_secs(30);

fn default_base_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(dir) = env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(dir).join("Wovra");
        }
    }
    wovra_m1::util::user_home_dir().unwrap_or_else(|| PathBuf::from(".")).join(".wovra")
}

fn config(args: &[String]) -> Result<DaemonConfig, String> {
    let base = default_base_dir();
    let path = |name: &str| env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    let mut db = path("WOVRA_DB");
    let explicit_socket = path("WOVRA_SOCKET");
    let mut socket_overridden = explicit_socket.is_some();
    let mut c = DaemonConfig::new(
        PathBuf::new(),
        env::var("WOVRA_WORKSPACE").unwrap_or_else(|_| "w1".into()),
        explicit_socket.unwrap_or_else(|| base.join("wovrad.sock")),
    );
    c.workspace_dir = path("WOVRA_WORKSPACE_DIR");
    c.codex = CodexConfig { binary: path("WOVRA_CODEX_BIN"), auth_home: None };
    // A mode that cannot be read is refused rather than taken for the default.
    if let Some(mode) = env::var_os("WOVRA_DAEMON_MODE").filter(|v| !v.is_empty()) {
        c.mode = Some(mode.to_string_lossy().parse::<DaemonRoleMode>()?);
    }
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        if flag == "--rebind-workspace" {
            c.rebind_workspace = true;
            continue;
        }
        if flag == "--claim-replica" {
            c.claim_replica = true;
            continue;
        }
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--socket" => {
                c.socket_path = value.into();
                socket_overridden = true;
            }
            "--db" => db = Some(value.into()),
            "--workspace" => c.workspace = value.clone(),
            "--workspace-dir" => c.workspace_dir = Some(value.into()),
            "--state-dir" => c.state_dir = Some(value.into()),
            "--mode" => c.mode = Some(value.parse()?),
            "--account" => c.account = value.clone(),
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    if cfg!(windows) && !socket_overridden {
        c.socket_path = PathBuf::from(windows_default_pipe_name(&c.account, &c.workspace));
    }
    c.db_path = db.unwrap_or_else(|| {
        // The device identity stays shared by all accounts of this installation.
        c.state_dir.get_or_insert_with(|| base.join("wovra-state"));
        let old = base.join("replica.db");
        if old.exists() {
            eprintln!("wovrad: {} from an earlier version is not used; open it with --db", old.display());
        }
        default_replica_path(&base, &c.account, &c.workspace)
    });
    Ok(c)
}

#[cfg(unix)]
async fn stop_requested() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

#[cfg(not(unix))]
async fn stop_requested() {
    let _ = tokio::signal::ctrl_c().await;
}

fn adopt_shared_sessions(config: DaemonConfig) -> Result<(), String> {
    let done = DaemonState::adopt_shared_sessions(config).map_err(|e| e.to_string())?;
    let mut out = serde_json::to_value(done).map_err(|e| e.to_string())?;
    out["status"] = "adopted".into();
    println!("{out}");
    Ok(())
}

async fn run(config: DaemonConfig) -> Result<(), String> {
    let socket_path = config.socket_path.clone();
    let db_path = config.db_path.clone();
    let state =
        DaemonState::open_launching(config).map_err(|e| format!("cannot open {}: {e}", db_path.display()))?;
    // P1-7: Authoritative Windows IPC token always lives at `<state_dir>/ipc.token`
    // and is echoed verbatim as `ipc_token_path` in the startup ready JSON.
    let listener = LocalListener::bind_with_token_dir(&socket_path, state.state_root())
        .map_err(|e| format!("cannot bind {}: {e}", socket_path.display()))?;
    // Only a daemon that clients can reach continues work accepted before a restart.
    // A replica has accepted nothing itself.
    let resumed = match state.engine() {
        Some(engine) => engine.resume_accepted_graphs().map_err(|e| e.to_string())?,
        None => Default::default(),
    };
    state.resume_turns().map_err(|e| e.to_string())?;
    // Nothing can stop the launch any more, so this is what the machine is from now on.
    state.keep_role().map_err(|e| e.to_string())?;
    let mut ready = serde_json::json!({
        "status": "ready",
        "pid": std::process::id(),
        "daemon_instance_id": state.daemon_instance_id(),
        "daemon_role_mode": state.role_mode(),
        "socket": socket_path,
        "db": db_path,
        "account_id": state.account_id(),
        "workspace_id": state.workspace_id(),
        "workspace_dir": state.workspace_dir(),
        "repo_identity": state.engine().and_then(|e| e.repo_identity()),
        "resumed": resumed,
    });
    if let Some(tok_path) = listener.token_path() {
        ready["ipc_token_path"] = serde_json::json!(tok_path);
    }
    println!("{ready}");

    if let Some(engine) = state.engine().cloned() {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(MAINTENANCE);
            loop {
                tick.tick().await;
                let engine = Arc::clone(&engine);
                let done = tokio::task::spawn_blocking(move || engine.maintain()).await;
                if let Ok(Err(e)) = done {
                    eprintln!("wovrad: maintenance: {e}");
                }
            }
        });
    }

    let (stop, stopped) = tokio::sync::oneshot::channel();
    let (ipc_stop, ipc_stopped) = tokio::sync::oneshot::channel();
    state.attach_shutdown_sender(ipc_stop);
    tokio::spawn(async move {
        tokio::select! {
            _ = stop_requested() => {}
            _ = ipc_stopped => {}
        }
        let _ = stop.send(());
    });
    let engine = state.engine().cloned();
    serve_listener(listener, Arc::clone(&state), stopped).await;
    state.shutdown_v2();
    state.stop_m2_home().await;
    if let Some(engine) = engine {
        let _ = tokio::task::spawn_blocking(move || engine.shutdown()).await;
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut args: Vec<String> = env::args().skip(1).collect();
    if args == [READ_DOCUMENT] {
        return serve_document(&MEMORY);
    }
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if let Some(at) = args.iter().position(|a| a == "--adopt-shared-sessions") {
        args.remove(at);
        return match config(&args).and_then(adopt_shared_sessions) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("wovrad: {e}");
                ExitCode::FAILURE
            }
        };
    }
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("wovrad: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = config(&args).and_then(|c| runtime.block_on(run(c)));
    // Calls still running keep only stored state; do not wait for them.
    runtime.shutdown_background();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wovrad: {e}");
            ExitCode::FAILURE
        }
    }
}
