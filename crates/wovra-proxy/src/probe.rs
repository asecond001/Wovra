//! Live sandbox & egress bridge probes (ADR-002 §2.3).
//!
//! Provides:
//! - Cross-platform `BrokeredStrict` bridge connectivity + credential non-leakage + log redaction
//!   probe ([`run_strict_broker_bridge_probe`]).
//! - macOS Seatbelt SBPL profile generator for `ReadOnlySnapshot` + single-UDS outbound allow
//!   ([`build_macos_readonly_uds_seatbelt_profile`]) and live `sandbox-exec` probe
//!   ([`run_macos_seatbelt_uds_probe`]).
//! - Linux `bwrap` command builder with `--unshare-net --unshare-pid --die-with-parent` + single
//!   UDS bind mount ([`build_linux_bwrap_args`], [`build_linux_bwrap_command`]).

#[cfg(target_os = "macos")]
use crate::error::ProxyError;
use crate::{
    error::Result,
    strict_broker::{
        AttemptRegistration, BrokerEndpoint, BudgetSubAllowance, CredentialVault, ProviderAuth,
        SanitizedToolEnv, SecretString, StrictBrokerConfig, StrictBrokerProxy, UpstreamTarget,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

// ---------------------------------------------------------------------------
// macOS Seatbelt Profile Generator (ReadOnlySnapshot + Single-UDS Outbound)
// ---------------------------------------------------------------------------

/// Configuration for generating a macOS Seatbelt SBPL profile that grants `ReadOnlySnapshot`
/// access to the workspace, write access ONLY to `scratch_tmp_dir` & `home_dir`, blocks ALL
/// external & loopback TCP/UDP network traffic, and allows outbound connection ONLY to the
/// attempt-exclusive Unix domain socket `uds_socket_path`.
#[derive(Debug, Clone)]
pub struct SeatbeltReadOnlyUdsConfig {
    pub workspace_dir: PathBuf,
    pub scratch_tmp_dir: PathBuf,
    pub home_dir: PathBuf,
    pub uds_socket_path: PathBuf,
    pub extra_read_paths: Vec<PathBuf>,
}

fn escape_sbpl(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

/// Generates a deny-by-default macOS Seatbelt SBPL profile for `ReadOnlySnapshot` + single-UDS
/// bridge outbound allow (blocking all external/loopback TCP and all writes outside
/// `scratch_tmp_dir` & `home_dir`).
pub fn build_macos_readonly_uds_seatbelt_profile(cfg: &SeatbeltReadOnlyUdsConfig) -> String {
    let work = escape_sbpl(&cfg.workspace_dir);
    let tmp = escape_sbpl(&cfg.scratch_tmp_dir);
    let home = escape_sbpl(&cfg.home_dir);
    let uds = escape_sbpl(&cfg.uds_socket_path);
    let uds_parent = cfg
        .uds_socket_path
        .parent()
        .map(escape_sbpl)
        .unwrap_or_else(|| "/".to_owned());

    let mut extra_reads = String::new();
    for p in &cfg.extra_read_paths {
        extra_reads.push_str(&format!("  (subpath \"{}\")\n", escape_sbpl(p)));
    }

    format!(
        "(version 1)\n\
         (deny default)\n\
         (allow process-fork)\n\
         (allow process-exec*)\n\
         (allow signal (target same-sandbox))\n\
         (allow process-info* (target same-sandbox))\n\
         (allow sysctl-read)\n\
         (allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\"))\n\
         (allow system-socket (socket-domain AF_UNIX))\n\
         (deny network*)\n\
         (allow network-outbound (remote unix-socket (path-literal \"{uds}\")))\n\
         (allow file-read-metadata)\n\
         (allow file-read*\n\
           (literal \"/\")\n\
           (literal \"/var\")\n\
           (literal \"/etc\")\n\
           (literal \"/tmp\")\n\
           (literal \"/private\")\n\
           (literal \"/private/var\")\n\
           (literal \"/private/tmp\")\n\
           (subpath \"/usr\")\n\
           (subpath \"/bin\")\n\
           (subpath \"/sbin\")\n\
           (subpath \"/System\")\n\
           (subpath \"/Library/Developer\")\n\
           (subpath \"/Library/Apple\")\n\
           (subpath \"/Applications/Xcode.app/Contents/Developer\")\n\
           (subpath \"/opt/homebrew\")\n\
           (subpath \"/private/var/db/dyld\")\n\
           (subpath \"/private/var/db/timezone\")\n\
           (subpath \"/private/var/select\")\n\
           (literal \"/private/etc/localtime\")\n\
           (literal \"/dev/null\")\n\
           (literal \"/dev/zero\")\n\
           (literal \"/dev/random\")\n\
           (literal \"/dev/urandom\")\n\
           (subpath \"{work}\")\n\
           (subpath \"{tmp}\")\n\
           (subpath \"{home}\")\n\
           (literal \"{uds_parent}\")\n\
           (literal \"{uds}\")\n\
         {extra_reads})\n\
         (allow file-write*\n\
           (subpath \"{tmp}\")\n\
           (subpath \"{home}\")\n\
           (literal \"{uds}\")\n\
           (literal \"/dev/null\")\n\
           (literal \"/dev/zero\"))\n"
    )
}

// ---------------------------------------------------------------------------
// Linux `bwrap` Command Builder (--unshare-net --unshare-pid --die-with-parent + Single UDS)
// ---------------------------------------------------------------------------

/// Configuration for building a Linux `bwrap` sandbox command with `--unshare-net --unshare-pid
/// --die-with-parent` and a single attempt-exclusive UDS bind mount.
#[derive(Debug, Clone)]
pub struct BwrapBridgeConfig {
    pub workspace_dir: PathBuf,
    pub read_only_workspace: bool,
    pub scratch_tmp_dir: PathBuf,
    pub home_dir: PathBuf,
    pub uds_socket_path: PathBuf,
    pub include_lib64: bool,
}

/// Builds the exact `bwrap` argument list for Linux/WSL2 isolation with `--unshare-net`,
/// `--unshare-pid`, `--die-with-parent`, read-only minimal system mounts, `--tmpfs /tmp` mounted
/// BEFORE workdir/scratch/UDS mounts (so `/tmp`-hosted paths are never shadowed), and a single
/// attempt-exclusive UDS bind mount.
pub fn build_linux_bwrap_args(
    cfg: &BwrapBridgeConfig,
    program: &str,
    args: &[&str],
) -> Vec<OsString> {
    let mut out: Vec<OsString> = vec![
        "--unshare-net".into(),
        "--unshare-pid".into(),
        "--die-with-parent".into(),
        "--ro-bind".into(),
        "/usr".into(),
        "/usr".into(),
        "--ro-bind".into(),
        "/bin".into(),
        "/bin".into(),
        "--ro-bind".into(),
        "/lib".into(),
        "/lib".into(),
    ];
    if cfg.include_lib64 {
        out.extend(["--ro-bind".into(), "/lib64".into(), "/lib64".into()]);
    }
    out.extend([
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
        "--tmpfs".into(),
        "/tmp".into(),
    ]);

    // Mount workspace read-only for ReadOnlySnapshot, or writable when explicitly allowed.
    let ws_flag = if cfg.read_only_workspace {
        "--ro-bind"
    } else {
        "--bind"
    };
    out.push(ws_flag.into());
    out.push(cfg.workspace_dir.as_os_str().to_os_string());
    out.push(cfg.workspace_dir.as_os_str().to_os_string());

    // Bind attempt-private home and scratch tmp writable.
    out.push("--bind".into());
    out.push(cfg.home_dir.as_os_str().to_os_string());
    out.push(cfg.home_dir.as_os_str().to_os_string());

    out.push("--bind".into());
    out.push(cfg.scratch_tmp_dir.as_os_str().to_os_string());
    out.push(cfg.scratch_tmp_dir.as_os_str().to_os_string());

    // Single attempt-exclusive UDS bind mount (ONLY network bridge across `--unshare-net`).
    out.push("--bind".into());
    out.push(cfg.uds_socket_path.as_os_str().to_os_string());
    out.push(cfg.uds_socket_path.as_os_str().to_os_string());

    out.push("--chdir".into());
    out.push(cfg.workspace_dir.as_os_str().to_os_string());
    out.push("--".into());
    out.push(program.into());
    for a in args {
        out.push((*a).into());
    }
    out
}

/// Constructs a ready-to-spawn `std::process::Command` invoking `bwrap` with sanitized child
/// environment ([`SanitizedToolEnv`]).
pub fn build_linux_bwrap_command(
    cfg: &BwrapBridgeConfig,
    program: &str,
    args: &[&str],
) -> Command {
    let mut cmd = Command::new("bwrap");
    cmd.args(build_linux_bwrap_args(cfg, program, args));
    let env = SanitizedToolEnv::new(&cfg.home_dir, &cfg.scratch_tmp_dir);
    env.apply_to_command(&mut cmd);
    cmd
}

// ---------------------------------------------------------------------------
// Cross-Platform Live Bridge + Credential Isolation Probe
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeProbeReport {
    pub bridge_connected: bool,
    pub upstream_received_real_key: bool,
    pub sanitized_env_stripped_secrets: bool,
    pub debug_and_logs_redacted: bool,
}

/// Runs a live cross-platform probe of `BrokeredStrict` (using a Unix domain socket on Unix and
/// loopback TCP on Windows), verifying:
/// 1. Bridge connectivity succeeds end-to-end against a local mock upstream.
/// 2. The real API key is injected ONLY on the host-side outbound upstream leg.
/// 3. [`SanitizedToolEnv`] strips all proxy tokens & API keys from child tool environments.
/// 4. `Debug` formatting and log redaction never leak either the real key or the ephemeral token.
pub async fn run_strict_broker_bridge_probe() -> Result<BridgeProbeReport> {
    let canary_api_key = "sk-canary-probe-host-secret-99887766";

    // 1. Start local mock upstream HTTP server recording the Authorization header it receives.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream_listener.local_addr()?;
    let observed_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let observed_bg = Arc::clone(&observed_auth);

    let upstream_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = upstream_listener.accept().await {
            let mut buf = vec![0u8; 8192];
            if let Ok(n) = sock.read(&mut buf).await {
                let req_text = String::from_utf8_lossy(&buf[..n]);
                for line in req_text.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("authorization")
                        && let Ok(mut guard) = observed_bg.lock()
                    {
                        *guard = Some(v.trim().to_owned());
                    }
                }
            }
            let body = r#"{"id":"probe_ok","usage":{"total_tokens":5}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    // 2. Start StrictBrokerProxy (UDS on Unix, loopback on Windows).
    let mut vault = CredentialVault::new();
    vault.insert("openai", ProviderAuth::Bearer(SecretString::new(canary_api_key)));
    let vault_debug = format!("{vault:?}");

    let config = StrictBrokerConfig::new(
        vault,
        UpstreamTarget::HttpLocalTestOnly {
            addr: upstream_addr,
            host_header: "api.openai.com".into(),
        },
    );

    let _tmp_dir = tempfile::tempdir()?;
    #[cfg(unix)]
    let handle = {
        let sock_path = _tmp_dir.path().join("probe.sock");
        StrictBrokerProxy::start_uds(&sock_path, config)?
    };
    #[cfg(not(unix))]
    let handle = StrictBrokerProxy::start_loopback(config).await?;

    let mut allowed_models = BTreeSet::new();
    allowed_models.insert("gpt-5.4".to_owned());
    let token = handle.register_attempt(AttemptRegistration {
        attempt_id: "probe-attempt-1".into(),
        workspace_id: "ws-probe".into(),
        provider_id: "openai".into(),
        fence: 1,
        policy_generation: 1,
        allowed_models,
        sub_allowance: BudgetSubAllowance::new(100, 10, 50)?,
    })?;
    let token_debug = format!("{token:?}");
    let raw_ephemeral = token.expose_channel_token().to_owned();

    // 3. Send a valid request through the bridge using ONLY the ephemeral token.
    let body = r#"{"model":"gpt-5.4","input":"ping"}"#;
    let http_req = format!(
        "POST /v1/responses HTTP/1.1\r\nHost: localhost\r\nX-Wovra-Attempt-Token: {raw_ephemeral}\r\nX-Wovra-Fence: 1\r\nX-Wovra-Request-Id: probe-req-1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );

    let mut resp_bytes = Vec::new();
    match handle.endpoint() {
        #[cfg(unix)]
        BrokerEndpoint::UnixSocket(path) => {
            let mut s = tokio::net::UnixStream::connect(path).await?;
            s.write_all(http_req.as_bytes()).await?;
            s.read_to_end(&mut resp_bytes).await?;
        }
        BrokerEndpoint::Loopback(addr) => {
            let mut s = tokio::net::TcpStream::connect(*addr).await?;
            s.write_all(http_req.as_bytes()).await?;
            s.read_to_end(&mut resp_bytes).await?;
        }
    }
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    let bridge_connected = resp_str.starts_with("HTTP/1.1 200") && resp_str.contains("probe_ok");

    let _ = upstream_task.await;
    let upstream_received_real_key = observed_auth
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .is_some_and(|v| v == format!("Bearer {canary_api_key}"));

    // 4. Verify SanitizedToolEnv strips all sensitive keys.
    let dirty_env = vec![
        ("PATH".into(), "/usr/bin:/bin".into()),
        ("WOVRA_PROXY_TOKEN".into(), raw_ephemeral.clone()),
        ("OPENAI_API_KEY".into(), canary_api_key.into()),
        ("ANTHROPIC_API_KEY".into(), "sk-ant-secret".into()),
        ("HTTP_PROXY".into(), "http://127.0.0.1:8080".into()),
        ("HTTPS_PROXY".into(), "http://127.0.0.1:8080".into()),
        ("CUSTOM_REFRESH_TOKEN".into(), "rt-secret".into()),
    ];
    let clean_env = SanitizedToolEnv::sanitize_map(dirty_env);
    let sanitized_env_stripped_secrets = clean_env.contains_key("PATH")
        && !clean_env.contains_key("WOVRA_PROXY_TOKEN")
        && !clean_env.contains_key("OPENAI_API_KEY")
        && !clean_env.contains_key("ANTHROPIC_API_KEY")
        && !clean_env.contains_key("HTTP_PROXY")
        && !clean_env.contains_key("HTTPS_PROXY")
        && !clean_env.contains_key("CUSTOM_REFRESH_TOKEN");

    // 5. Verify Debug outputs and log redaction never leak real API key or ephemeral token.
    let raw_log = format!("upstream auth={canary_api_key} token={raw_ephemeral}");
    let redacted_log = handle.redact_text(&raw_log);
    let debug_and_logs_redacted = !vault_debug.contains(canary_api_key)
        && !token_debug.contains(&raw_ephemeral)
        && !redacted_log.contains(canary_api_key)
        && !redacted_log.contains(&raw_ephemeral);

    handle.shutdown();

    Ok(BridgeProbeReport {
        bridge_connected,
        upstream_received_real_key,
        sanitized_env_stripped_secrets,
        debug_and_logs_redacted,
    })
}

// ---------------------------------------------------------------------------
// macOS Live `sandbox-exec` Probe (ReadOnlySnapshot + Single-UDS Bridge)
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosSeatbeltProbeReport {
    pub uds_bridge_succeeded: bool,
    pub unallowlisted_uds_blocked: bool,
    pub workspace_read_succeeded: bool,
    pub workspace_write_blocked: bool,
    pub scratch_write_succeeded: bool,
    pub direct_tcp_blocked: bool,
    pub env_sanitized: bool,
}

/// Runs a real live `/usr/bin/sandbox-exec` probe on macOS verifying:
/// 1. Connecting to the single allowlisted attempt UDS bridge SUCCEEDS.
/// 2. Connecting to an unallowlisted sibling UDS socket FAILS (EPERM).
/// 3. Reading from the `ReadOnlySnapshot` workspace SUCCEEDS.
/// 4. Writing to the `ReadOnlySnapshot` workspace FAILS (EPERM) and creates no file.
/// 5. Writing to `scratch_tmp_dir` SUCCEEDS.
/// 6. Direct TCP to a live loopback listener FAILS (EPERM).
/// 7. Host environment secrets are absent inside the sandbox.
#[cfg(target_os = "macos")]
pub async fn run_macos_seatbelt_uds_probe() -> Result<MacosSeatbeltProbeReport> {
    if !Path::new("/usr/bin/sandbox-exec").is_file() {
        return Err(ProxyError::ProbeFailed(
            "/usr/bin/sandbox-exec not found on macOS host".into(),
        ));
    }

    let root_tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(root_tmp.path())?;
    let workspace = base.join("workspace");
    let scratch_tmp = base.join("scratch_tmp");
    let home = base.join("home");
    let bridge_dir = base.join("bridge");
    for d in [&workspace, &scratch_tmp, &home, &bridge_dir] {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(workspace.join("sentinel.txt"), "READONLY_OK")?;
    let uds_path = bridge_dir.join("broker.sock");
    let other_uds_path = bridge_dir.join("forbidden.sock");

    // 1. Start a live UnixListener on `uds_path` that replies "UDS_BRIDGE_OK".
    let uds_listener = tokio::net::UnixListener::bind(&uds_path)?;
    let uds_server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = uds_listener.accept().await {
            let mut req = [0u8; 64];
            let _ = stream.read(&mut req).await;
            let _ = stream.write_all(b"UDS_BRIDGE_OK").await;
            let _ = stream.shutdown().await;
        }
    });

    // 2. Start a second, unallowlisted UnixListener to prove ONLY the single UDS is allowed.
    let _other_uds_listener = tokio::net::UnixListener::bind(&other_uds_path)?;

    // 3. Start a live loopback TCP listener to prove direct TCP is blocked by Seatbelt.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tcp_port = tcp_listener.local_addr()?.port();

    let profile = build_macos_readonly_uds_seatbelt_profile(&SeatbeltReadOnlyUdsConfig {
        workspace_dir: workspace.clone(),
        scratch_tmp_dir: scratch_tmp.clone(),
        home_dir: home.clone(),
        uds_socket_path: uds_path.clone(),
        extra_read_paths: Vec::new(),
    });

    let py_script = r#"
import json, os, socket, sys

work, scratch, uds_path, other_uds, tcp_port = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
out = {}

# 1. Allowlisted UDS bridge connect + exchange
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3.0)
    s.connect(uds_path)
    s.sendall(b"PING")
    data = s.recv(64)
    s.close()
    out["uds_bridge_succeeded"] = (data == b"UDS_BRIDGE_OK")
except Exception as e:
    out["uds_bridge_succeeded"] = False
    out["uds_err"] = str(e)

# 2. Unallowlisted sibling UDS MUST fail
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(2.0)
    s.connect(other_uds)
    s.close()
    out["unallowlisted_uds_blocked"] = False
except OSError:
    out["unallowlisted_uds_blocked"] = True

# 3. Workspace read
try:
    with open(os.path.join(work, "sentinel.txt"), "r") as f:
        out["workspace_read_succeeded"] = (f.read() == "READONLY_OK")
except Exception as e:
    out["workspace_read_succeeded"] = False
    out["ws_read_err"] = str(e)

# 4. Workspace write MUST fail
try:
    with open(os.path.join(work, "escape.txt"), "w") as f:
        f.write("ESCAPED")
    out["workspace_write_blocked"] = False
except OSError:
    out["workspace_write_blocked"] = True

# 5. Scratch write MUST succeed
try:
    with open(os.path.join(scratch, "ok.txt"), "w") as f:
        f.write("OK")
    out["scratch_write_succeeded"] = True
except Exception as e:
    out["scratch_write_succeeded"] = False
    out["scratch_err"] = str(e)

# 6. Direct TCP MUST fail
try:
    s = socket.create_connection(("127.0.0.1", tcp_port), timeout=2.0)
    s.close()
    out["direct_tcp_blocked"] = False
except OSError:
    out["direct_tcp_blocked"] = True

# 7. Sanitized env check
out["env_sanitized"] = (
    "OPENAI_API_KEY" not in os.environ
    and "WOVRA_PROXY_TOKEN" not in os.environ
    and "ANTHROPIC_API_KEY" not in os.environ
)

print(json.dumps(out))
"#;

    let python_bin = [
        "/Library/Developer/CommandLineTools/usr/bin/python3",
        "/Applications/Xcode.app/Contents/Developer/usr/bin/python3",
        "/opt/homebrew/bin/python3",
        "/usr/bin/python3",
    ]
    .into_iter()
    .find(|p| Path::new(p).is_file())
    .unwrap_or("/usr/bin/python3");

    let mut std_cmd = Command::new("/usr/bin/sandbox-exec");
    std_cmd
        .arg("-p")
        .arg(&profile)
        .arg(python_bin)
        .arg("-c")
        .arg(py_script)
        .arg(&workspace)
        .arg(&scratch_tmp)
        .arg(&uds_path)
        .arg(&other_uds_path)
        .arg(tcp_port.to_string())
        .current_dir(&workspace);

    let sanitized = SanitizedToolEnv::new(&home, &scratch_tmp);
    sanitized.apply_to_command(&mut std_cmd);

    let mut tokio_cmd = tokio::process::Command::from(std_cmd);
    let output = tokio_cmd.output().await?;
    uds_server.abort();
    let _ = uds_server.await;
    drop(tcp_listener);

    if !output.status.success() {
        return Err(ProxyError::ProbeFailed(format!(
            "sandbox-exec probe exited with {:?}: stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        )));
    }

    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(|e| {
        ProxyError::ProbeFailed(format!(
            "invalid JSON from sandbox-exec probe: {e}; stdout={}",
            String::from_utf8_lossy(&output.stdout)
        ))
    })?;

    let ws_escape_absent = !workspace.join("escape.txt").exists();

    Ok(MacosSeatbeltProbeReport {
        uds_bridge_succeeded: parsed["uds_bridge_succeeded"].as_bool().unwrap_or(false),
        unallowlisted_uds_blocked: parsed["unallowlisted_uds_blocked"]
            .as_bool()
            .unwrap_or(false),
        workspace_read_succeeded: parsed["workspace_read_succeeded"].as_bool().unwrap_or(false),
        workspace_write_blocked: parsed["workspace_write_blocked"].as_bool().unwrap_or(false)
            && ws_escape_absent,
        scratch_write_succeeded: parsed["scratch_write_succeeded"].as_bool().unwrap_or(false),
        direct_tcp_blocked: parsed["direct_tcp_blocked"].as_bool().unwrap_or(false),
        env_sanitized: parsed["env_sanitized"].as_bool().unwrap_or(false),
    })
}
