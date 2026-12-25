use std::{env, path::PathBuf, process::ExitCode};
use wovrad::{DaemonState, bind_owner_only, serve_listener};

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn default_dir() -> PathBuf {
    env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(".")).join(".wovra")
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("wovrad --socket <path> --db <path> [--workspace w1]");
        return ExitCode::SUCCESS;
    }

    let base = default_dir();
    let socket_path = flag(&args, "--socket")
        .or_else(|| env::var("WOVRA_SOCKET").ok())
        .map(PathBuf::from)
        .unwrap_or_else(|| base.join("wovrad.sock"));
    let db_path = flag(&args, "--db")
        .or_else(|| env::var("WOVRA_DB").ok())
        .map(PathBuf::from)
        .unwrap_or_else(|| base.join("replica.db"));
    let workspace = flag(&args, "--workspace")
        .or_else(|| env::var("WOVRA_WORKSPACE").ok())
        .unwrap_or_else(|| "w1".to_owned());

    if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty())
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        eprintln!("wovrad: failed to create db directory {}: {e}", parent.display());
        return ExitCode::FAILURE;
    }

    let state = match DaemonState::open(&db_path, &workspace, &socket_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("wovrad: failed to open replica {}: {e}", db_path.display());
            return ExitCode::FAILURE;
        }
    };
    let listener = match bind_owner_only(&socket_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("wovrad: failed to bind socket {}: {e}", socket_path.display());
            return ExitCode::FAILURE;
        }
    };

    println!(
        "{{\"status\":\"ready\",\"pid\":{},\"uid\":{},\"socket\":\"{}\",\"db\":\"{}\"}}",
        std::process::id(),
        state.expected_uid(),
        socket_path.display(),
        db_path.display()
    );

    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = tx.send(());
    });

    let res = serve_listener(listener, state, rx).await;
    let _ = std::fs::remove_file(&socket_path);
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wovrad: listener error: {e}");
            ExitCode::FAILURE
        }
    }
}
