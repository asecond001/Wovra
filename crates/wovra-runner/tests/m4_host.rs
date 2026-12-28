//! ADR-002 §1.6 and §3.1 on the runner's own machine: the sandbox with Apple's tools and in
//! read-only mode, freezing after sleep, and refusing to verify the work of the same host.
#![cfg(unix)]

use futures_util::{SinkExt, StreamExt};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Output,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, sync::watch};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use wovra_core::home::Role;
use wovra_net::{
    HomeServer, HomeServerConfig, IsolationLevel, M3TaskSubmitSpec, PairedIdentity, RunnerCapabilities,
    RunnerControlFrame, SessionAccessSpec, VerificationJobKind, VerificationTrustLevel, pair_begin,
    pair_finish, pki::HomePki,
};
use wovra_protocol::{
    DEFAULT_MAX_FRAME, PROTOCOL_VERSION, RUNNER_ENABLED_FEATURES, decode, encode, envelope,
    v1::{self, envelope::Body},
};
use wovra_runner::{
    ArtifactManifest, BoxFuture, HandoffKind, PlatformIsolation, Result, RunnerAgent, RunnerConfig,
    RunnerError, SandboxMode, SelfVerifyGrant, TaskExecutionContext, TaskExecutionOutput, TaskExecutor,
    TaskVerificationContext, TaskVerificationOutput, TaskVerifier, VerificationJobClaimAck,
    Wsl2QualificationConfig, agent::DisabledVerifier, create_restricted_snapshot, probe_platform_isolation,
    probe_platform_isolation_with_wsl2, run_sandboxed_command_async, run_sandboxed_command_async_in_mode,
    run_sandboxed_command_in_mode, upload_artifact_with_resume_retry_with_freeze,
    verify_restricted_snapshot_in_workdir_async,
};

/// `None` where there is no sandbox to test.
fn isolation() -> Option<PlatformIsolation> {
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    assert!(!cfg!(target_os = "macos") || iso.verified_platform, "{:?}", iso.probe_notes);
    iso.verified_platform.then_some(iso)
}

fn sh(dir: &Path, script: &str, iso: &PlatformIsolation, mode: SandboxMode) -> Output {
    run_sandboxed_command_in_mode(dir, "/bin/sh", &["-c", script], iso, mode).unwrap()
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

async fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[test]
fn git_works_inside_the_sandbox() {
    let Some(iso) = isolation() else { return };
    let dir = tempfile::tempdir().unwrap();
    let script = "set -e; git init -q -b main .; echo x > a; git add a; \
                  git -c user.name=t -c user.email=t@t commit -q -m c; git log --oneline | wc -l";
    let out = sh(dir.path(), script, &iso, SandboxMode::WorkspaceWrite);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "1");
}

#[cfg(target_os = "macos")]
#[test]
fn apple_tools_run_and_the_rest_stays_closed() {
    let Some(iso) = isolation() else { return };
    let root = tempfile::tempdir().unwrap();
    let (work, sibling) = (root.path().join("work"), root.path().join("sibling"));
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&sibling).unwrap();
    fs::write(sibling.join("private"), "SIBLING").unwrap();
    for mode in [SandboxMode::WorkspaceWrite, SandboxMode::ReadOnlySnapshot] {
        fs::write(work.join("main.swift"), "print(\"hi from swift\")\n").unwrap();
        if Path::new("/Applications/Xcode.app").exists() {
            let out = sh(&work, "xcodebuild -version", &iso, mode);
            assert!(out.status.success() && text(&out).contains("Xcode"), "{}", text(&out));
        }
        let build = "swiftc -module-cache-path \"$TMPDIR/mc\" -o \"$TMPDIR/hi\" main.swift && \"$TMPDIR/hi\"";
        let out = sh(&work, build, &iso, mode);
        assert!(text(&out).contains("hi from swift"), "{}", text(&out));

        let sibling = sibling.display();
        let home = std::env::var("HOME").unwrap();
        for (what, script) in [
            ("read sibling", format!("cat '{sibling}/private'")),
            ("write sibling", format!("touch '{sibling}/x'")),
            ("list home", format!("ls '{home}'")),
            ("write home", format!("touch '{home}/.wovra-sandbox-test'")),
            ("write Xcode", "touch /Applications/Xcode.app/x".into()),
            ("write /private/tmp", "touch /private/tmp/wovra-sandbox-test".into()),
        ] {
            let out = sh(&work, &script, &iso, mode);
            assert!(!out.status.success(), "{mode:?} allowed: {what}");
            assert!(!text(&out).contains("SIBLING"));
        }
        // Reachable from outside, not from inside.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let connect = format!("nc -z -w 2 127.0.0.1 {port}");
        assert!(std::process::Command::new("sh").args(["-c", &connect]).status().unwrap().success());
        assert!(!sh(&work, &connect, &iso, mode).status.success(), "{mode:?} allowed the network");
    }
}

#[tokio::test]
async fn read_only_mode_writes_nothing_but_scratch() {
    let Some(iso) = isolation() else { return };
    // `/tmp` is a link on macOS, and rules only match the real path.
    let dir = tempfile::Builder::new().prefix("wovra-ro-").tempdir_in("/tmp").unwrap();
    fs::write(dir.path().join("file"), "content\n").unwrap();
    let mode = SandboxMode::ReadOnlySnapshot;
    let ok = sh(
        dir.path(),
        "cat file && echo a > \"$TMPDIR/x\" && echo b > \"$HOME/y\" && echo written",
        &iso,
        mode,
    );
    assert!(text(&ok).contains("content") && text(&ok).contains("written"), "{}", text(&ok));
    for script in [
        "echo x >> file",
        "touch new",
        "rm file",
        "mv file other",
        "mkdir d",
        "chmod 600 file",
        "ln -s \"$PWD/file\" \"$TMPDIR/l\" && echo x >> \"$TMPDIR/l\"",
        "echo x > \"$TMPDIR/z\" && mv \"$TMPDIR/z\" new",
    ] {
        assert!(!sh(dir.path(), script, &iso, mode).status.success(), "allowed: {script}");
    }
    let (_c, cancel) = watch::channel(false);
    let (_d, deadline) = watch::channel(None);
    let args = ["-c", "touch new"];
    let out =
        run_sandboxed_command_async_in_mode(dir.path(), "/bin/sh", &args, &iso, cancel, deadline, mode).await;
    assert!(!out.unwrap().status.success());
    let names: Vec<_> = fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, ["file"]);
    assert_eq!(fs::read_to_string(dir.path().join("file")).unwrap(), "content\n");
    assert!(sh(dir.path(), "touch new", &iso, SandboxMode::WorkspaceWrite).status.success());
}

#[test]
fn a_wsl2_setting_changes_nothing_elsewhere() {
    let on = Wsl2QualificationConfig {
        explicitly_enabled: true,
        distro_name: Some("Ubuntu-24.04".into()),
        work_dir: Some("/mnt/c/work".into()),
    };
    if !cfg!(target_os = "linux") {
        let level = IsolationLevel::WorkspaceSandbox;
        assert_eq!(
            probe_platform_isolation_with_wsl2(level, None, &on),
            probe_platform_isolation(level, None)
        );
    }
}

/// Appends a line to `ticks` every 50 ms.
const TICKING: &str = "i=0; while [ $i -lt 60 ]; do echo $i >> ticks; i=$((i+1)); sleep 0.05; done";

fn ticks(dir: &Path) -> usize {
    fs::read_to_string(dir.join("ticks")).unwrap_or_default().lines().count()
}

async fn assert_stands_still(dir: &Path) {
    // The signal takes a moment.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = ticks(dir);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(ticks(dir), before, "still running while frozen");
}

#[tokio::test]
async fn a_frozen_command_stands_still_goes_on_and_can_be_killed() {
    let Some(iso) = isolation() else { return };
    for kill in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (cancel_tx, cancel) = watch::channel(false);
        let (_d, deadline) = watch::channel(None);
        let (work, gate) = (dir.path().to_owned(), iso.freeze.clone());
        let iso = iso.clone();
        let run = tokio::spawn(async move {
            run_sandboxed_command_async(&work, "/bin/sh", &["-c", TICKING], &iso, cancel, deadline).await
        });
        wait_for("first ticks", || ticks(dir.path()) >= 3).await;
        gate.freeze();
        assert_stands_still(dir.path()).await;
        if kill {
            cancel_tx.send(true).unwrap();
            let r = tokio::time::timeout(Duration::from_secs(5), run).await.unwrap().unwrap();
            assert!(matches!(r, Err(RunnerError::Cancelled(_))));
            gate.release();
        } else {
            gate.release();
            assert!(run.await.unwrap().unwrap().status.success());
            assert_eq!(ticks(dir.path()), 60, "nothing lost");
        }
    }
    iso.freeze.freeze();
    let dir = tempfile::tempdir().unwrap();
    let args = ["-c", "touch started"];
    assert!(
        run_sandboxed_command_in_mode(dir.path(), "/bin/sh", &args, &iso, SandboxMode::WorkspaceWrite)
            .is_err()
    );
    let (_c, cancel) = watch::channel(false);
    let (_d, deadline) = watch::channel(Some(Instant::now() + Duration::from_millis(200)));
    let r = run_sandboxed_command_async(dir.path(), "/bin/sh", &args, &iso, cancel, deadline).await;
    assert!(matches!(r, Err(RunnerError::Cancelled(_))));
    assert!(!dir.path().join("started").exists());
}

/// Runs [`TICKING`] and notes how it ended.
#[derive(Default)]
struct Ticker {
    ended: Arc<Mutex<Option<bool>>>,
}

impl TaskExecutor for Ticker {
    fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<Result<TaskExecutionOutput>> {
        let ended = Arc::clone(&self.ended);
        Box::pin(async move {
            let args = ["-c", TICKING];
            let (cancel, deadline) = (ctx.cancel_rx, ctx.stop_deadline_rx);
            let r = run_sandboxed_command_async(
                &ctx.work_dir,
                "/bin/sh",
                &args,
                &ctx.isolation,
                cancel,
                deadline,
            )
            .await;
            *ended.lock().unwrap() = Some(r.is_ok_and(|o| o.status.success()));
            Err(RunnerError::Invalid("nothing to deliver".into()))
        })
    }
}

struct CountingVerifier(Arc<AtomicUsize>);

impl TaskVerifier for CountingVerifier {
    fn verify(&self, _: TaskVerificationContext) -> BoxFuture<Result<TaskVerificationOutput>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(RunnerError::Invalid("only counts".into())) })
    }
}

async fn pair(srv: &HomeServer, device: &str) -> PairedIdentity {
    let invite = srv.runtime().create_invite(Some(120)).unwrap();
    let pairing = pair_begin(&invite.qr_payload, device).await.unwrap();
    let roles = vec![Role::Read, Role::Execute];
    srv.runtime()
        .approve_pairing(
            &pairing.pairing_id,
            &pairing.short_code,
            Some(device),
            roles,
            SessionAccessSpec::All,
        )
        .unwrap();
    pair_finish(&pairing).await.unwrap()
}

fn runner_config(
    device: &str,
    identity: PairedIdentity,
    dir: &Path,
    iso: &PlatformIsolation,
    executor: Arc<dyn TaskExecutor>,
    verifier: Arc<dyn TaskVerifier>,
) -> (RunnerConfig, PathBuf) {
    let work = dir.join(format!("{device}-work"));
    let caps = RunnerCapabilities {
        os: iso.os.clone(),
        arch: iso.arch.clone(),
        isolation_level: iso.isolation_level,
        free_slots: 1,
        on_ac_power: true,
        verified_platform: true,
        arbitrary_cli_allowed: true,
        healthy: true,
        can_execute: true,
        can_verify: true,
        supported_engines: vec!["codex".into()],
        ..Default::default()
    };
    let db = dir.join(format!("{device}.db"));
    let mut cfg =
        RunnerConfig::new(device, identity, db, work.clone(), caps, iso.clone(), executor, verifier);
    cfg.tick_interval = Duration::from_millis(40);
    (cfg, work)
}

fn submit(srv: &HomeServer) {
    srv.runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "tick".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: None,
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: None,
            repo_baseline: None,
            allowed_paths: vec!["ticks".into()],
            verify_cmd: None,
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();
}

#[tokio::test]
async fn after_sleep_nothing_moves_until_home_confirms_the_lease() {
    let Some(iso) = isolation() else { return };
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(HomeServerConfig::local(dir.path().join("home"), "ws-sleep")).await.unwrap();
    let id = pair(&srv, "mac").await;
    let ticker = Ticker::default();
    let ended = Arc::clone(&ticker.ended);
    let (cfg, work) =
        runner_config("mac", id, dir.path(), &iso, Arc::new(ticker), Arc::new(DisabledVerifier));
    let runner = RunnerAgent::start(cfg).await.unwrap();
    let gate = runner.freeze_gate();
    submit(&srv);
    wait_for("first ticks", || ticks(&work) >= 3).await;
    assert!(!gate.is_frozen());

    // Home cannot be reached yet after waking up.
    runner.simulate_disconnect_for_test();
    wait_for("disconnect", || !runner.is_connected()).await;
    runner.simulate_sleep_for_test(Duration::from_secs(5));
    assert!(gate.is_frozen());
    assert_stands_still(&work).await;
    assert!(gate.is_frozen() && ended.lock().unwrap().is_none());

    runner.resume_reconnect_for_test();
    wait_for("confirmation", || !gate.is_frozen()).await;
    assert!(runner.is_connected());
    wait_for("end", || ended.lock().unwrap().is_some()).await;
    assert_eq!((*ended.lock().unwrap(), ticks(&work)), (Some(true), 60));
    assert_eq!((runner.launched_attempt_count(), runner.killed_attempt_count()), (1, 0));

    // Without anything running, Home's identity is enough. The live connection is given up.
    let before = runner.reconnect_count();
    runner.simulate_sleep_for_test(Duration::from_secs(3600));
    assert!(gate.is_frozen());
    wait_for("confirmation", || !gate.is_frozen()).await;
    assert!(runner.reconnect_count() > before);
    runner.stop().await;
    srv.stop().await;
}

#[tokio::test]
async fn an_attempt_whose_lease_ran_out_meanwhile_is_killed_and_not_resumed() {
    let Some(iso) = isolation() else { return };
    let dir = tempfile::tempdir().unwrap();
    let mut home = HomeServerConfig::local(dir.path().join("home"), "ws-sleep-2");
    home.lease_ttl_ms = 1_500;
    home.heartbeat_timeout_ms = 1_000;
    home.tick_interval_ms = 40;
    let srv = HomeServer::start(home).await.unwrap();
    let id = pair(&srv, "mac").await;
    let ticker = Ticker::default();
    let ended = Arc::clone(&ticker.ended);
    let (cfg, work) =
        runner_config("mac", id, dir.path(), &iso, Arc::new(ticker), Arc::new(DisabledVerifier));
    let runner = RunnerAgent::start(cfg).await.unwrap();
    submit(&srv);
    wait_for("first ticks", || ticks(&work) >= 1).await;
    runner.simulate_disconnect_for_test();
    runner.simulate_sleep_for_test(Duration::from_secs(60));
    wait_for("end", || ended.lock().unwrap().is_some()).await;
    assert_eq!(*ended.lock().unwrap(), Some(false));
    let last = ticks(&work);
    assert!(last < 60);
    let gate = runner.freeze_gate();
    assert!(gate.is_frozen(), "Home has not said anything yet");
    runner.resume_reconnect_for_test();
    wait_for("confirmation", || !gate.is_frozen()).await;
    assert_eq!(ticks(&work), last);
    runner.stop().await;
    srv.stop().await;
}

#[tokio::test]
async fn a_runner_does_not_verify_its_own_work_without_a_grant() {
    let Some(iso) = isolation() else { return };
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(HomeServerConfig::local(dir.path().join("home"), "ws-self")).await.unwrap();
    let id_prod = pair(&srv, "mac-prod").await;
    let verified_prod = Arc::new(AtomicUsize::new(0));
    let (cfg_prod, work_prod) = runner_config(
        "mac-prod",
        id_prod,
        dir.path(),
        &iso,
        Arc::new(Ticker::default()),
        Arc::new(CountingVerifier(Arc::clone(&verified_prod))),
    );
    // Production default (`RunnerConfig::new`, `allow_legacy_v1_verify = false`) MUST refuse
    // hostless v1 `VerifyLease` from BOTH self AND another device!
    let runner_prod = RunnerAgent::start(cfg_prod).await.unwrap();

    let id_legacy = pair(&srv, "mac-legacy").await;
    let verified_legacy = Arc::new(AtomicUsize::new(0));
    let (cfg_legacy, work_legacy) = runner_config(
        "mac-legacy",
        id_legacy,
        dir.path(),
        &iso,
        Arc::new(Ticker::default()),
        Arc::new(CountingVerifier(Arc::clone(&verified_legacy))),
    );
    let runner_legacy = RunnerAgent::start(cfg_legacy.allow_legacy_v1_verify_for_test()).await.unwrap();

    let manifest = ArtifactManifest {
        task_id: "t1".into(),
        attempt_id: "t1/a1".into(),
        baseline_commit: "a".repeat(40),
        result_commit_or_patch: "b".repeat(40),
        toolchain: String::new(),
        test_cmd: "true".into(),
        test_exit_code: 0,
        log_object: String::new(),
        bundle_or_patch_object: "0".repeat(64),
        omitted_items: vec![],
        handoff_kind: HandoffKind::GitBundle,
    };
    let lease = |executor: &str, assignment: &str| RunnerControlFrame::VerifyLease {
        task_id: "t1".into(),
        attempt_id: "t1/a1".into(),
        rev: 1,
        assignment_id: assignment.into(),
        session: "main".into(),
        executor_device_id: executor.into(),
        manifest_digest: String::new(),
        manifest_json: serde_json::to_string(&manifest).unwrap(),
        expected_baseline_commit: None,
        expected_verify_cmd: None,
        expected_allowed_paths: vec!["a.txt".into()],
        expected_history_access: true,
    };
    wait_for("both runners at Home", || {
        let list = srv.runtime().list_runners().unwrap();
        list.iter().any(|r| r.device_id == "mac-prod" && r.online)
            && list.iter().any(|r| r.device_id == "mac-legacy" && r.online)
    })
    .await;
    // Production runner refuses BOTH same-device AND other-device hostless v1 leases.
    srv.runtime().send_runner_control_for_test("mac-prod", &lease("mac-prod", "va-p1"));
    srv.runtime().send_runner_control_for_test("mac-prod", &lease("other", "va-p2"));
    // Legacy test opt-in runner still refuses same-device, only allows other-device.
    srv.runtime().send_runner_control_for_test("mac-legacy", &lease("mac-legacy", "va-l1"));
    srv.runtime().send_runner_control_for_test("mac-legacy", &lease("other", "va-l2"));
    wait_for("legacy other-device work", || verified_legacy.load(Ordering::SeqCst) > 0).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(verified_prod.load(Ordering::SeqCst), 0, "production runner must refuse hostless VerifyLease");
    assert_eq!(verified_legacy.load(Ordering::SeqCst), 1, "legacy opt-in runner still refuses self-verify");
    assert!(!work_prod.join("self-verify").exists());
    assert!(!work_legacy.join("self-verify").exists());
    runner_prod.stop().await;
    runner_legacy.stop().await;
    srv.stop().await;
}

/// P0 #1 & P0 #2: End-to-end mTLS WSS test proving:
/// 1. Unbound verification (missing `upstream_host_ids`) is REFUSED fail-closed (`VerifyRelease`,
///    never `Ok(SelfVerifiedSingleHost, grant=None)`).
/// 2. Same-host second certificate without grant is REFUSED.
/// 3. U4 `SelfVerifyGrant` with all 11 fields requires a fresh `VerificationJobClaimAck` BEFORE
///    launching (rejected ACK -> `VerifyRelease`, 0 executions; approved ACK -> executes INSIDE
///    the claimed `self-verify/<verifier_workdir_nonce>/work` directory and echoes trust + nonces
///    in `VerifyReport`).
/// 4. Independent bound host with downgraded `input_trust = SelfVerifiedSingleHost` propagates
///    `verification_trust = "self_verified_single_host"` into `VerifyReport`.
#[tokio::test]
async fn v2_verification_refuses_unbound_hosts_requires_claim_ack_and_runs_in_claimed_nonce_dir() {
    let Some(iso) = isolation() else { return };
    if iso.os != "macos" {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let pki = HomePki::load_or_create(dir.path().join("pki"), "ws-v2", &["127.0.0.1".into()]).unwrap();
    let (client_cert_pem, client_key_pem) = pki.issue_local_client_identity("mac-cert-2").unwrap();
    let server_tls = pki.business_server_config(Arc::new(|_| true)).unwrap();
    let acceptor = TlsAcceptor::from(server_tls);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    // Build a tiny restricted snapshot whose verify script prints `$PWD`.
    let snap_src = tempfile::tempdir().unwrap();
    fs::write(snap_src.path().join("check.sh"), "#!/bin/sh\npwd\n").unwrap();
    let snap = create_restricted_snapshot(snap_src.path(), &["check.sh".into()]).unwrap();
    let snap_bytes = Arc::new(snap.bytes);

    type ObservedVerify = (String, VerificationTrustLevel, Option<String>, Vec<String>);
    let observed_pwds: Arc<Mutex<Vec<ObservedVerify>>> = Arc::new(Mutex::new(Vec::new()));
    struct WorkdirRecordingVerifier {
        snap_bytes: Arc<Vec<u8>>,
        observed: Arc<Mutex<Vec<ObservedVerify>>>,
    }
    impl TaskVerifier for WorkdirRecordingVerifier {
        fn verify(&self, ctx: TaskVerificationContext) -> BoxFuture<Result<TaskVerificationOutput>> {
            let snap_bytes = Arc::clone(&self.snap_bytes);
            let observed = Arc::clone(&self.observed);
            Box::pin(async move {
                let (_dl_tx, dl_rx) = watch::channel(None);
                let pwd = if ctx.verifier_workdir_nonce.is_some() {
                    let res = verify_restricted_snapshot_in_workdir_async(
                        &snap_bytes,
                        "sh check.sh",
                        &ctx.expected_allowed_paths,
                        &ctx.work_dir,
                        &ctx.isolation,
                        ctx.cancel_rx,
                        dl_rx,
                    )
                    .await?;
                    assert!(res.passed, "{}", String::from_utf8_lossy(&res.log_bytes));
                    String::from_utf8_lossy(&res.log_bytes).trim().to_owned()
                } else {
                    ctx.work_dir.display().to_string()
                };
                observed.lock().unwrap().push((
                    pwd,
                    ctx.verification_trust,
                    ctx.verifier_workdir_nonce,
                    ctx.upstream_execution_nonces,
                ));
                Ok(TaskVerificationOutput {
                    passed: true,
                    exit_code: 0,
                    log_object: None,
                    result_commit_or_patch: "0".repeat(40),
                    summary: "ok".into(),
                })
            })
        }
    }

    let manifest = ArtifactManifest {
        task_id: "t-v2".into(),
        attempt_id: "t-v2/a1".into(),
        baseline_commit: "a".repeat(40),
        result_commit_or_patch: "b".repeat(40),
        toolchain: "sha256:xcode-27.3".into(),
        test_cmd: "sh check.sh".into(),
        test_exit_code: 0,
        log_object: String::new(),
        bundle_or_patch_object: "0".repeat(64),
        omitted_items: vec![],
        handoff_kind: HandoffKind::RestrictedSnapshot,
    };
    let manifest_json = serde_json::to_string(&manifest).unwrap();

    // Mock Home WSS server driving exact v2 frames & capturing all runner responses.
    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tls).await.unwrap();

        // Handshake Hello -> Welcome
        let hello = ws.next().await.unwrap().unwrap();
        let WsMessage::Binary(b) = hello else { panic!("expected Hello binary frame") };
        let _ = decode(&b, DEFAULT_MAX_FRAME).unwrap();
        let welcome = Body::Welcome(v1::Welcome {
            version: PROTOCOL_VERSION,
            features: RUNNER_ENABLED_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
            max_frame_bytes: DEFAULT_MAX_FRAME as u32,
            home: Some(v1::HomeIdentity { home_id: "home-v2".into(), epoch: 1 }),
            mode: v1::HomeMode::Active as i32,
        });
        let env = envelope("ws-v2", "h-welcome", welcome);
        ws.send(WsMessage::Binary(encode(&env).unwrap().into())).await.unwrap();

        let next_non_caps_text = async |ws: &mut tokio_tungstenite::WebSocketStream<_>| -> serde_json::Value {
            loop {
                let msg = tokio::time::timeout(Duration::from_secs(10), ws.next())
                    .await
                    .expect("timeout waiting for runner frame")
                    .unwrap()
                    .unwrap();
                if let WsMessage::Text(txt) = msg {
                    let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
                    if v.get("type").and_then(|t| t.as_str()) == Some("register_capabilities") {
                        continue;
                    }
                    return v;
                }
            }
        };

        let base_lease = |executor: &str, assignment: &str| {
            serde_json::json!({
                "type": "verify_lease",
                "task_id": "t-v2",
                "attempt_id": "t-v2/a1",
                "rev": 1,
                "assignment_id": assignment,
                "session": "main",
                "executor_device_id": executor,
                "manifest_digest": "d".repeat(64),
                "manifest_json": manifest_json,
                "expected_baseline_commit": "a".repeat(40),
                "expected_verify_cmd": "sh check.sh",
                "expected_allowed_paths": ["check.sh"],
                "expected_history_access": false,
            })
        };

        // 1. Unbound lease (missing upstream_host_ids) -> MUST be refused with VerifyRelease!
        let mut unbound = base_lease("other-dev", "va-unbound");
        unbound["schema_version"] = 2.into();
        ws.send(WsMessage::Text(unbound.to_string().into())).await.unwrap();
        let r1 = next_non_caps_text(&mut ws).await;
        assert_eq!(r1["type"], "verify_release", "{r1}");
        assert!(r1["reason"].as_str().unwrap().contains("host_unbound"), "{r1}");

        // 2. Same-host second certificate without grant -> MUST be refused!
        let mut same_host_no_grant = base_lease("mac-cert-1", "va-nogrant");
        same_host_no_grant["schema_version"] = 2.into();
        same_host_no_grant["verifier_host_id"] = "h-mac-1".into();
        same_host_no_grant["binding_generation"] = 3.into();
        same_host_no_grant["upstream_host_ids"] = serde_json::json!(["h-mac-1"]);
        ws.send(WsMessage::Text(same_host_no_grant.to_string().into())).await.unwrap();
        let r2 = next_non_caps_text(&mut ws).await;
        assert_eq!(r2["type"], "verify_release", "{r2}");
        assert!(r2["reason"].as_str().unwrap().contains("no grant"), "{r2}");

        // 3. Valid U4 SelfVerifyGrant -> Runner MUST send `verification_job_claim` first;
        //    Home rejects it (`approved: false`) -> Runner MUST emit `verify_release` without executing!
        let grant_denied = SelfVerifyGrant {
            grant_id: "g-denied".into(),
            assignment_id: "va-u4-denied".into(),
            job_kind: VerificationJobKind::NodeVerify,
            verifier_device_id: "mac-cert-2".into(),
            host_id: "h-mac-1".into(),
            binding_generation: 3,
            trusted_toolchain_digest: "sha256:xcode-27.3".into(),
            policy_generation: 7,
            upstream_host_ids: vec!["h-mac-1".into()],
            upstream_execution_nonces: vec!["exec-nonce-0000001".into()],
            verifier_workdir_nonce: "ver-nonce-denied-01".into(),
        };
        let mut u4_denied = base_lease("mac-cert-1", "va-u4-denied");
        u4_denied["schema_version"] = 2.into();
        u4_denied["verifier_host_id"] = "h-mac-1".into();
        u4_denied["binding_generation"] = 3.into();
        u4_denied["policy_generation"] = 7.into();
        u4_denied["upstream_host_ids"] = serde_json::json!(["h-mac-1"]);
        u4_denied["self_verify_grant"] = serde_json::to_value(&grant_denied).unwrap();
        ws.send(WsMessage::Text(u4_denied.to_string().into())).await.unwrap();

        let claim1 = next_non_caps_text(&mut ws).await;
        assert_eq!(claim1["type"], "verification_job_claim", "{claim1}");
        assert_eq!(claim1["grant_id"], "g-denied");
        assert_eq!(claim1["verifier_workdir_nonce"], "ver-nonce-denied-01");
        let reject_ack = serde_json::json!({
            "type": "verification_job_claim_ack",
            "assignment_id": "va-u4-denied",
            "job_kind": "node_verify",
            "verifier_device_id": "mac-cert-2",
            "verifier_host_id": "h-mac-1",
            "binding_generation": 3,
            "policy_generation": 7,
            "trusted_toolchain_digest": "sha256:xcode-27.3",
            "upstream_execution_nonces": ["exec-nonce-0000001"],
            "verifier_workdir_nonce": "ver-nonce-denied-01",
            "grant_id": "g-denied",
            "approved": false,
            "reason": "second mac came online",
        });
        ws.send(WsMessage::Text(reject_ack.to_string().into())).await.unwrap();
        let r3 = next_non_caps_text(&mut ws).await;
        assert_eq!(r3["type"], "verify_release", "{r3}");
        assert!(r3["reason"].as_str().unwrap().contains("second mac"), "{r3}");

        // 4. Valid U4 SelfVerifyGrant + approved VerificationJobClaimAck -> executes INSIDE
        //    `self-verify/ver-nonce-approved-01/work` and reports downgraded trust + echoed nonces!
        let grant_ok = SelfVerifyGrant {
            grant_id: "g-approved".into(),
            assignment_id: "va-u4-ok".into(),
            job_kind: VerificationJobKind::NodeVerify,
            verifier_device_id: "mac-cert-2".into(),
            host_id: "h-mac-1".into(),
            binding_generation: 3,
            trusted_toolchain_digest: "sha256:xcode-27.3".into(),
            policy_generation: 7,
            upstream_host_ids: vec!["h-mac-1".into()],
            upstream_execution_nonces: vec!["exec-nonce-0000001".into(), "exec-nonce-0000002".into()],
            verifier_workdir_nonce: "ver-nonce-approved-01".into(),
        };
        let mut u4_ok = base_lease("mac-cert-1", "va-u4-ok");
        u4_ok["schema_version"] = 2.into();
        u4_ok["verifier_host_id"] = "h-mac-1".into();
        u4_ok["binding_generation"] = 3.into();
        u4_ok["policy_generation"] = 7.into();
        u4_ok["upstream_host_ids"] = serde_json::json!(["h-mac-1"]);
        u4_ok["self_verify_grant"] = serde_json::to_value(&grant_ok).unwrap();
        ws.send(WsMessage::Text(u4_ok.to_string().into())).await.unwrap();

        let claim2 = next_non_caps_text(&mut ws).await;
        assert_eq!(claim2["type"], "verification_job_claim", "{claim2}");
        assert_eq!(claim2["verifier_workdir_nonce"], "ver-nonce-approved-01");
        let approve_ack = VerificationJobClaimAck {
            assignment_id: "va-u4-ok".into(),
            job_kind: VerificationJobKind::NodeVerify,
            verifier_device_id: "mac-cert-2".into(),
            verifier_host_id: "h-mac-1".into(),
            binding_generation: 3,
            policy_generation: 7,
            trusted_toolchain_digest: Some("sha256:xcode-27.3".into()),
            upstream_execution_nonces: vec!["exec-nonce-0000001".into(), "exec-nonce-0000002".into()],
            verifier_workdir_nonce: "ver-nonce-approved-01".into(),
            grant_id: Some("g-approved".into()),
            approved: true,
            reason: String::new(),
        };
        let mut ack_val = serde_json::to_value(&approve_ack).unwrap();
        ack_val["type"] = "verification_job_claim_ack".into();
        ws.send(WsMessage::Text(ack_val.to_string().into())).await.unwrap();

        let report_u4 = next_non_caps_text(&mut ws).await;
        assert_eq!(report_u4["type"], "verify_report", "{report_u4}");
        assert_eq!(report_u4["assignment_id"], "va-u4-ok");
        assert_eq!(report_u4["passed"], true);
        assert_eq!(report_u4["verification_trust"], "self_verified_single_host");
        assert_eq!(report_u4["verifier_workdir_nonce"], "ver-nonce-approved-01");
        assert_eq!(
            report_u4["upstream_execution_nonces"],
            serde_json::json!(["exec-nonce-0000001", "exec-nonce-0000002"])
        );
        assert_eq!(report_u4["grant_id"], "g-approved");
        // Acknowledge va-u4-ok so periodic unacked-report retry does not retransmit it.
        let ack_u4 = RunnerControlFrame::VerifyReportAck {
            task_id: "t-v2".into(),
            attempt_id: "t-v2/a1".into(),
            assignment_id: "va-u4-ok".into(),
            accepted: true,
            message: String::new(),
        };
        ws.send(WsMessage::Text(serde_json::to_string(&ack_u4).unwrap().into())).await.unwrap();

        // 5. Inline `claim_ack` embedded directly on a lease MUST be rejected fail-closed!
        let grant_inline = SelfVerifyGrant {
            grant_id: "g-inline".into(),
            assignment_id: "va-inline-ack".into(),
            job_kind: VerificationJobKind::NodeVerify,
            verifier_device_id: "mac-cert-2".into(),
            host_id: "h-mac-1".into(),
            binding_generation: 3,
            trusted_toolchain_digest: "sha256:xcode-27.3".into(),
            policy_generation: 7,
            upstream_host_ids: vec!["h-mac-1".into()],
            upstream_execution_nonces: vec!["exec-nonce-0000001".into()],
            verifier_workdir_nonce: "ver-nonce-inline-01".into(),
        };
        let mut u4_inline = base_lease("mac-cert-1", "va-inline-ack");
        u4_inline["schema_version"] = 2.into();
        u4_inline["verifier_host_id"] = "h-mac-1".into();
        u4_inline["binding_generation"] = 3.into();
        u4_inline["policy_generation"] = 7.into();
        u4_inline["upstream_host_ids"] = serde_json::json!(["h-mac-1"]);
        u4_inline["self_verify_grant"] = serde_json::to_value(&grant_inline).unwrap();
        u4_inline["claim_ack"] = serde_json::json!({
            "assignment_id": "va-inline-ack",
            "job_kind": "node_verify",
            "verifier_device_id": "mac-cert-2",
            "verifier_host_id": "h-mac-1",
            "binding_generation": 3,
            "policy_generation": 7,
            "trusted_toolchain_digest": "sha256:xcode-27.3",
            "upstream_execution_nonces": ["exec-nonce-0000001"],
            "verifier_workdir_nonce": "ver-nonce-inline-01",
            "grant_id": "g-inline",
            "approved": true,
            "reason": "",
        });
        ws.send(WsMessage::Text(u4_inline.to_string().into())).await.unwrap();
        let r_inline = loop {
            let v = next_non_caps_text(&mut ws).await;
            if v["assignment_id"] == "va-inline-ack" {
                break v;
            }
        };
        assert_eq!(r_inline["type"], "verify_release", "{r_inline}");
        assert!(r_inline["reason"].as_str().unwrap().contains("inline claim_ack"), "{r_inline}");

        // 6. Unsolicited `verification_job_claim_ack` with no matching pending claim MUST be ignored!
        let unsolicited_ack = serde_json::json!({
            "type": "verification_job_claim_ack",
            "assignment_id": "va-never-claimed",
            "job_kind": "node_verify",
            "verifier_device_id": "mac-cert-2",
            "verifier_host_id": "h-mac-1",
            "binding_generation": 3,
            "policy_generation": 7,
            "trusted_toolchain_digest": "sha256:xcode-27.3",
            "upstream_execution_nonces": ["exec-nonce-0000001"],
            "verifier_workdir_nonce": "ver-nonce-unsolicited",
            "grant_id": "g-unsolicited",
            "approved": true,
            "reason": "",
        });
        ws.send(WsMessage::Text(unsolicited_ack.to_string().into())).await.unwrap();

        // 7. Native v2 `verification_job_lease` frame -> Runner emits `verification_job_claim`,
        //    waits for matched `verification_job_claim_ack`, executes inside exact claimed nonce
        //    directory, and reports downgraded trust!
        let grant_v2 = SelfVerifyGrant {
            grant_id: "g-v2-native".into(),
            assignment_id: "va-v2-native".into(),
            job_kind: VerificationJobKind::NodeVerify,
            verifier_device_id: "mac-cert-2".into(),
            host_id: "h-mac-1".into(),
            binding_generation: 3,
            trusted_toolchain_digest: "sha256:xcode-27.3".into(),
            policy_generation: 7,
            upstream_host_ids: vec!["h-mac-1".into()],
            upstream_execution_nonces: vec!["exec-nonce-v2-001".into()],
            verifier_workdir_nonce: "ver-nonce-v2-native-01".into(),
        };
        let v2_native = serde_json::json!({
            "type": "verification_job_lease",
            "schema_version": 2,
            "required_capabilities": ["task_kind_v1"],
            "job": {
                "home_id": "home-v2",
                "home_epoch": 1,
                "job_kind": "node_verify",
                "task_id": "t-v2",
                "attempt_id": "t-v2/a1",
                "task_rev": 1,
                "manifest_digest": "d".repeat(64),
                "job_gen": 1,
                "assignment_id": "va-v2-native",
                "verifier_device_id": "mac-cert-2",
                "policy_generation": 7,
                "input_digest": "d".repeat(64),
            },
            "session": "main",
            "ttl_ms": 30_000,
            "write_policy": {
                "mode": "read_only_snapshot",
                "allowed_read_paths": ["check.sh"],
            },
            "input_trust": "independent_verified",
            "executor_device_id": "mac-cert-1",
            "manifest_json": manifest_json,
            "expected_baseline_commit": "a".repeat(40),
            "expected_verify_cmd": "sh check.sh",
            "expected_history_access": false,
            "verifier_host_id": "h-mac-1",
            "binding_generation": 3,
            "upstream_host_ids": ["h-mac-1"],
            "self_verify_grant": grant_v2,
        });
        ws.send(WsMessage::Text(v2_native.to_string().into())).await.unwrap();
        let claim_v2 = loop {
            let v = next_non_caps_text(&mut ws).await;
            if v["assignment_id"] == "va-v2-native" {
                break v;
            }
        };
        assert_eq!(claim_v2["type"], "verification_job_claim", "{claim_v2}");
        assert_eq!(claim_v2["assignment_id"], "va-v2-native");
        assert_eq!(claim_v2["verifier_workdir_nonce"], "ver-nonce-v2-native-01");
        let ack_v2_claim = serde_json::json!({
            "type": "verification_job_claim_ack",
            "assignment_id": "va-v2-native",
            "job_kind": "node_verify",
            "verifier_device_id": "mac-cert-2",
            "verifier_host_id": "h-mac-1",
            "binding_generation": 3,
            "policy_generation": 7,
            "trusted_toolchain_digest": "sha256:xcode-27.3",
            "upstream_execution_nonces": ["exec-nonce-v2-001"],
            "verifier_workdir_nonce": "ver-nonce-v2-native-01",
            "grant_id": "g-v2-native",
            "approved": true,
            "reason": "",
        });
        ws.send(WsMessage::Text(ack_v2_claim.to_string().into())).await.unwrap();
        let report_v2 = loop {
            let v = next_non_caps_text(&mut ws).await;
            if v["type"] == "verify_report" && v["assignment_id"] == "va-v2-native" {
                break v;
            }
        };
        assert_eq!(report_v2["passed"], true);
        assert_eq!(report_v2["verification_trust"], "self_verified_single_host");
        let ack_v2_rep = RunnerControlFrame::VerifyReportAck {
            task_id: "t-v2".into(),
            attempt_id: "t-v2/a1".into(),
            assignment_id: "va-v2-native".into(),
            accepted: true,
            message: String::new(),
        };
        ws.send(WsMessage::Text(serde_json::to_string(&ack_v2_rep).unwrap().into())).await.unwrap();

        // 8. Independent bound host with downgraded `input_trust = self_verified_single_host`
        //    MUST propagate downgraded trust into `VerifyReport`!
        let mut ind_downgraded = base_lease("other-dev", "va-ind-down");
        ind_downgraded["verifier_host_id"] = "h-mac-1".into();
        ind_downgraded["binding_generation"] = 3.into();
        ind_downgraded["policy_generation"] = 7.into();
        ind_downgraded["upstream_host_ids"] = serde_json::json!(["h-other-2"]);
        ind_downgraded["input_trust"] = "self_verified_single_host".into();
        ws.send(WsMessage::Text(ind_downgraded.to_string().into())).await.unwrap();

        let report_ind = loop {
            let v = next_non_caps_text(&mut ws).await;
            if v["type"] == "verify_report" && v["assignment_id"] == "va-ind-down" {
                break v;
            }
        };
        assert_eq!(report_ind["passed"], true);
        assert_eq!(report_ind["verification_trust"], "self_verified_single_host");
    });

    let identity = PairedIdentity {
        workspace: "ws-v2".into(),
        device_id: "mac-cert-2".into(),
        sync_addr: addr,
        home_cert_fp: pki.home_cert_fp().to_owned(),
        home_cert_pem: pki.home_cert_pem().to_owned(),
        client_cert_pem,
        client_key_pem,
        relay: None,
    };
    let verifier = Arc::new(WorkdirRecordingVerifier { snap_bytes, observed: Arc::clone(&observed_pwds) });
    let (mut cfg, _work) =
        runner_config("mac-cert-2", identity, dir.path(), &iso, Arc::new(Ticker::default()), verifier);
    cfg = cfg.with_host_binding("h-mac-1", 3);
    cfg.trusted_toolchain_digests = vec!["sha256:xcode-27.3".into()];
    let runner = RunnerAgent::start(cfg).await.unwrap();

    server_task.await.unwrap();
    let seen = observed_pwds.lock().unwrap().clone();
    assert_eq!(seen.len(), 3, "only approved U4 + native v2 U4 + independent bound leases may run");
    assert!(
        seen[0].0.ends_with("self-verify/ver-nonce-approved-01/work"),
        "verification must run directly inside the exact claimed nonce workdir, got: {}",
        seen[0].0
    );
    assert_eq!(seen[0].1, VerificationTrustLevel::SelfVerifiedSingleHost);
    assert_eq!(seen[0].2.as_deref(), Some("ver-nonce-approved-01"));
    assert_eq!(seen[0].3, ["exec-nonce-0000001", "exec-nonce-0000002"]);
    assert!(
        seen[1].0.ends_with("self-verify/ver-nonce-v2-native-01/work"),
        "native v2 verification must run inside exact claimed nonce workdir, got: {}",
        seen[1].0
    );
    assert_eq!(seen[1].1, VerificationTrustLevel::SelfVerifiedSingleHost);
    assert_eq!(seen[1].2.as_deref(), Some("ver-nonce-v2-native-01"));
    assert_eq!(seen[2].1, VerificationTrustLevel::SelfVerifiedSingleHost);
    runner.stop().await;
}

/// P0 #5: An escaped descendant holding stdout open outside the process group MUST return
/// `RunnerError::Indeterminate` (NOT `Cancelled`), and an `Indeterminate` executor completion
/// MUST report `ProcessEvidence::Indeterminate` rather than falsely recording `Stopped`!
#[tokio::test]
async fn escaped_descendant_and_unproven_cutoff_propagate_indeterminate_never_stopped() {
    let Some(iso) = isolation() else { return };

    // Part A: Spawn a sandboxed script that forks a child into a new session (`setsid`) holding
    // stdout open for 1.5s, then cancel the parent. Because the escaped descendant keeps stdout
    // open after `kill -KILL -- -pgid`, cutoff is unproven -> MUST return `Indeterminate`!
    if Path::new("/usr/bin/python3").is_file() {
        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("escaped.ready");
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (_dl_tx, dl_rx) = watch::channel(None);
        let py = "import os, time\npid = os.fork()\nif pid == 0:\n    os.setsid()\n    open('escaped.ready', 'w').write('ok')\n    time.sleep(1.5)\nelse:\n    time.sleep(10)\n";
        let work = dir.path().to_owned();
        let iso_c = iso.clone();
        let run = tokio::spawn(async move {
            run_sandboxed_command_async(&work, "/usr/bin/python3", &["-c", py], &iso_c, cancel_rx, dl_rx)
                .await
        });
        wait_for("escaped descendant ready", || ready.exists()).await;
        cancel_tx.send(true).unwrap();
        let res = tokio::time::timeout(Duration::from_secs(5), run).await.unwrap().unwrap();
        assert!(
            matches!(res, Err(RunnerError::Indeterminate(_))),
            "escaped descendant holding stdout must produce Indeterminate, got: {res:?}"
        );
    }

    // Part B: RunnerAgent receiving `Err(RunnerError::Indeterminate)` from executor MUST send
    // `ProcessEvidence::Indeterminate` to Home and MUST NEVER record `ProcessEvidence::Stopped`!
    struct IndeterminateExec;
    impl TaskExecutor for IndeterminateExec {
        fn execute(&self, _ctx: TaskExecutionContext) -> BoxFuture<Result<TaskExecutionOutput>> {
            Box::pin(async { Err(RunnerError::Indeterminate("escaped descendant holding pipe".into())) })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(HomeServerConfig::local(dir.path().join("home"), "ws-indet")).await.unwrap();
    let id = pair(&srv, "mac-indet").await;
    let (cfg, _work) = runner_config(
        "mac-indet",
        id,
        dir.path(),
        &iso,
        Arc::new(IndeterminateExec),
        Arc::new(DisabledVerifier),
    );
    let db_path = cfg.db_path.clone();
    let runner = RunnerAgent::start(cfg).await.unwrap();
    submit(&srv);

    wait_for("task enters reconciling on Indeterminate", || {
        srv.runtime().list_m3_tasks(Some("main")).unwrap().iter().any(|t| t.state == "reconciling")
    })
    .await;

    // RunnerDb MUST NOT have falsely recorded `ProcessEvidence::Stopped`!
    let rdb = wovra_store::RunnerDb::open(&db_path, "mac-indet", wovra_store::Durability::Full).unwrap();
    assert!(
        !rdb.state().runs.values().any(|r| r.evidence == Some(v1::ProcessEvidence::Stopped as i32)),
        "Indeterminate execution must NEVER be mapped to ProcessEvidence::Stopped"
    );
    runner.stop().await;
    srv.stop().await;

    // Part C (Round-2 P0 #4): Ordinary non-Cancelled error on cancel MUST map to `Indeterminate`
    // (never `Stopped`), AND verifier returning `Indeterminate` on `VerifyCancel` MUST emit
    // `VerifyRelease { reason: "indeterminate: ..." }`!
    struct OrdinaryErrorOnCancelExec;
    impl TaskExecutor for OrdinaryErrorOnCancelExec {
        fn execute(&self, mut ctx: TaskExecutionContext) -> BoxFuture<Result<TaskExecutionOutput>> {
            Box::pin(async move {
                let _ = ctx.cancel_rx.changed().await;
                Err(RunnerError::Invalid("ordinary error without cutoff proof".into()))
            })
        }
    }

    let dir_c = tempfile::tempdir().unwrap();
    let mut cfg_c = HomeServerConfig::local(dir_c.path().join("home"), "ws-indet-err");
    cfg_c.lease_ttl_ms = 600;
    cfg_c.heartbeat_timeout_ms = 400;
    cfg_c.tick_interval_ms = 40;
    let srv_c = HomeServer::start(cfg_c).await.unwrap();
    let id_c = pair(&srv_c, "mac-indet-err").await;
    let (rcfg_c, _w) = runner_config(
        "mac-indet-err",
        id_c,
        dir_c.path(),
        &iso,
        Arc::new(OrdinaryErrorOnCancelExec),
        Arc::new(DisabledVerifier),
    );
    let db_c = rcfg_c.db_path.clone();
    let runner_c = RunnerAgent::start(rcfg_c).await.unwrap();
    submit(&srv_c);
    wait_for("task launched", || runner_c.launched_attempt_count() >= 1).await;
    runner_c.simulate_disconnect_for_test();
    tokio::time::sleep(Duration::from_millis(850)).await;
    runner_c.resume_reconnect_for_test();
    wait_for("task enters reconciling on ordinary-error cancel", || {
        srv_c.runtime().list_m3_tasks(Some("main")).unwrap().iter().any(|t| t.state == "reconciling")
    })
    .await;
    let rdb_c = wovra_store::RunnerDb::open(&db_c, "mac-indet-err", wovra_store::Durability::Full).unwrap();
    assert!(
        !rdb_c.state().runs.values().any(|r| r.evidence == Some(v1::ProcessEvidence::Stopped as i32)),
        "ordinary error on cancel must NEVER be falsely recorded as ProcessEvidence::Stopped"
    );
    runner_c.stop().await;
    srv_c.stop().await;

    // Part D: Verifier cancellation with unproven cutoff (`Indeterminate`) emits `VerifyRelease`
    // carrying `"indeterminate:"` instead of silently swallowing the unproven state!
    let dir_d = tempfile::tempdir().unwrap();
    let pki = HomePki::load_or_create(dir_d.path().join("pki"), "ws-vcancel", &["127.0.0.1".into()]).unwrap();
    let (cert_pem, key_pem) = pki.issue_local_client_identity("mac-vcancel").unwrap();
    let acceptor = TlsAcceptor::from(pki.business_server_config(Arc::new(|_| true)).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let started_v = Arc::new(AtomicUsize::new(0));
    struct IndeterminateOnCancelVerifier(Arc<AtomicUsize>);
    impl TaskVerifier for IndeterminateOnCancelVerifier {
        fn verify(&self, mut ctx: TaskVerificationContext) -> BoxFuture<Result<TaskVerificationOutput>> {
            let started = Arc::clone(&self.0);
            Box::pin(async move {
                started.fetch_add(1, Ordering::SeqCst);
                let _ = ctx.cancel_rx.changed().await;
                Err(RunnerError::Indeterminate("verifier descendant escaped".into()))
            })
        }
    }

    let started_srv = Arc::clone(&started_v);
    let server_d = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tls).await.unwrap();
        let WsMessage::Binary(b) = ws.next().await.unwrap().unwrap() else { panic!("expected Hello") };
        let _ = decode(&b, DEFAULT_MAX_FRAME).unwrap();
        let welcome = Body::Welcome(v1::Welcome {
            version: PROTOCOL_VERSION,
            features: RUNNER_ENABLED_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
            max_frame_bytes: DEFAULT_MAX_FRAME as u32,
            home: Some(v1::HomeIdentity { home_id: "home-vc".into(), epoch: 1 }),
            mode: v1::HomeMode::Active as i32,
        });
        ws.send(WsMessage::Binary(encode(&envelope("ws-vcancel", "w1", welcome)).unwrap().into()))
            .await
            .unwrap();

        let manifest = ArtifactManifest {
            task_id: "t-vc".into(),
            attempt_id: "t-vc/a1".into(),
            baseline_commit: "a".repeat(40),
            result_commit_or_patch: "b".repeat(40),
            toolchain: String::new(),
            test_cmd: "true".into(),
            test_exit_code: 0,
            log_object: String::new(),
            bundle_or_patch_object: "0".repeat(64),
            omitted_items: vec![],
            handoff_kind: HandoffKind::RestrictedSnapshot,
        };
        let lease = serde_json::json!({
            "type": "verify_lease",
            "task_id": "t-vc",
            "attempt_id": "t-vc/a1",
            "rev": 1,
            "assignment_id": "va-vc-1",
            "session": "main",
            "executor_device_id": "other-dev",
            "manifest_digest": "d".repeat(64),
            "manifest_json": serde_json::to_string(&manifest).unwrap(),
            "expected_baseline_commit": "a".repeat(40),
            "expected_verify_cmd": "true",
            "expected_allowed_paths": ["a.txt"],
            "expected_history_access": false,
            "verifier_host_id": "h-vc-1",
            "binding_generation": 1,
            "policy_generation": 1,
            "upstream_host_ids": ["h-other-1"],
        });
        ws.send(WsMessage::Text(lease.to_string().into())).await.unwrap();
        wait_for("verifier started", || started_srv.load(Ordering::SeqCst) == 1).await;

        let cancel = RunnerControlFrame::VerifyCancel {
            task_id: "t-vc".into(),
            attempt_id: "t-vc/a1".into(),
            assignment_id: "va-vc-1".into(),
            reason: "stop verifier".into(),
        };
        ws.send(WsMessage::Text(serde_json::to_string(&cancel).unwrap().into())).await.unwrap();

        let release = loop {
            let msg = tokio::time::timeout(Duration::from_secs(10), ws.next())
                .await
                .expect("timeout waiting for indeterminate VerifyRelease")
                .unwrap()
                .unwrap();
            if let WsMessage::Text(txt) = msg {
                let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
                if v["type"] == "verify_release" && v["assignment_id"] == "va-vc-1" {
                    break v;
                }
            }
        };
        assert!(
            release["reason"].as_str().unwrap().starts_with("indeterminate:"),
            "cancelled verifier with unproven cutoff must emit indeterminate VerifyRelease, got: {release}"
        );
    });

    let id_d = PairedIdentity {
        workspace: "ws-vcancel".into(),
        device_id: "mac-vcancel".into(),
        sync_addr: addr,
        home_cert_fp: pki.home_cert_fp().to_owned(),
        home_cert_pem: pki.home_cert_pem().to_owned(),
        client_cert_pem: cert_pem,
        client_key_pem: key_pem,
        relay: None,
    };
    let (mut cfg_d, _) = runner_config(
        "mac-vcancel",
        id_d,
        dir_d.path(),
        &iso,
        Arc::new(Ticker::default()),
        Arc::new(IndeterminateOnCancelVerifier(started_v)),
    );
    cfg_d = cfg_d.with_host_binding("h-vc-1", 1);
    let runner_d = RunnerAgent::start(cfg_d).await.unwrap();
    server_d.await.unwrap();
    runner_d.stop().await;
}

/// P1 #8: Closing the `ClockJumpMonitor` freeze gate IMMEDIATELY halts BOTH a running sandboxed
/// command AND active chunk/upload streams, resuming cleanly ONLY after full-lease revalidation!
#[tokio::test]
async fn clock_jump_halts_active_command_and_active_upload_stream_until_revalidated() {
    let Some(iso) = isolation() else { return };
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(HomeServerConfig::local(dir.path().join("home"), "ws-stream-freeze"))
        .await
        .unwrap();
    let id = pair(&srv, "mac-stream").await;

    let upload_started = Arc::new(AtomicUsize::new(0));
    let upload_finished = Arc::new(AtomicUsize::new(0));
    let cmd_finished = Arc::new(AtomicUsize::new(0));

    struct CommandAndStreamExec {
        upload_started: Arc<AtomicUsize>,
        upload_finished: Arc<AtomicUsize>,
        cmd_finished: Arc<AtomicUsize>,
    }

    impl TaskExecutor for CommandAndStreamExec {
        fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<Result<TaskExecutionOutput>> {
            let up_start = Arc::clone(&self.upload_started);
            let up_done = Arc::clone(&self.upload_finished);
            let cmd_done = Arc::clone(&self.cmd_finished);
            Box::pin(async move {
                // 1. Emit an initial output chunk, then run a sandboxed ticking command.
                let _ = ctx.chunk_tx.send("before-freeze\n".into());
                let cmd_res = run_sandboxed_command_async(
                    &ctx.work_dir,
                    "/bin/sh",
                    &["-c", TICKING],
                    &ctx.isolation,
                    ctx.cancel_rx.clone(),
                    ctx.stop_deadline_rx.clone(),
                )
                .await?;
                assert!(cmd_res.status.success());
                cmd_done.fetch_add(1, Ordering::SeqCst);

                // 2. Also stream a freeze-aware artifact upload; if frozen mid-flight it halts
                //    immediately, preserves `.pending`, and resumes cleanly after thaw!
                up_start.fetch_add(1, Ordering::SeqCst);
                let payload = vec![b'z'; 64 * 1024];
                let pending = ctx.work_dir.join("stream-pending");
                let digest = upload_artifact_with_resume_retry_with_freeze(
                    &ctx.identity,
                    &ctx.session,
                    &payload,
                    &pending,
                    "stream",
                    &ctx.cancel_rx,
                    &ctx.stop_deadline_rx,
                    &ctx.isolation.freeze,
                )
                .await?;
                assert_eq!(digest.len(), 64);
                up_done.fetch_add(1, Ordering::SeqCst);
                Err(RunnerError::Invalid("stream test complete".into()))
            })
        }
    }

    let exec = Arc::new(CommandAndStreamExec {
        upload_started: Arc::clone(&upload_started),
        upload_finished: Arc::clone(&upload_finished),
        cmd_finished: Arc::clone(&cmd_finished),
    });
    let (cfg, work) =
        runner_config("mac-stream", id.clone(), dir.path(), &iso, exec, Arc::new(DisabledVerifier));
    let runner = RunnerAgent::start(cfg).await.unwrap();
    let gate = runner.freeze_gate();

    // Also test an independent active freeze-aware upload stream halting immediately while frozen!
    let (_c_tx, c_rx) = watch::channel(false);
    let (_d_tx, d_rx) = watch::channel(None);
    let upload_id = id.clone();
    let upload_gate = gate.clone();
    let upload_pending = dir.path().join("independent-pending");

    submit(&srv);
    wait_for("command running", || ticks(&work) >= 3).await;

    // Trigger clock-jump freeze while disconnected.
    runner.simulate_disconnect_for_test();
    wait_for("disconnect", || !runner.is_connected()).await;
    runner.simulate_sleep_for_test(Duration::from_secs(10));
    assert!(gate.is_frozen());

    // Start an active freeze-aware upload stream while frozen: MUST NOT complete while frozen!
    let active_upload = tokio::spawn(async move {
        let data = vec![b'u'; 32 * 1024];
        upload_artifact_with_resume_retry_with_freeze(
            &upload_id,
            "main",
            &data,
            &upload_pending,
            "frozen-upload",
            &c_rx,
            &d_rx,
            &upload_gate,
        )
        .await
    });

    // Running command stands completely still while frozen, AND active upload does not finish!
    assert_stands_still(&work).await;
    assert!(!active_upload.is_finished(), "active upload stream must stay halted while frozen");
    assert_eq!(cmd_finished.load(Ordering::SeqCst), 0);

    // Reconnect -> Home confirms full lease identity -> BOTH command AND upload streams resume!
    runner.resume_reconnect_for_test();
    wait_for("thaw after full-lease revalidation", || !gate.is_frozen()).await;
    let uploaded_sha =
        tokio::time::timeout(Duration::from_secs(10), active_upload).await.unwrap().unwrap().unwrap();
    assert_eq!(uploaded_sha.len(), 64);

    wait_for("command and executor upload stream complete", || {
        cmd_finished.load(Ordering::SeqCst) == 1 && upload_finished.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(ticks(&work), 60);
    assert_eq!(upload_started.load(Ordering::SeqCst), 1);

    runner.stop().await;
    srv.stop().await;
}

/// Round-3 P0 (R2 #4): When a verification future or sandboxed command is NOT polled across its
/// deadline (500ms deadline, 550ms shell test exiting 0, polling paused for 780ms), resuming poll
/// MUST NEVER prefer `child.wait() == Ok(0)` / `passed = true` over the expired deadline — it
/// MUST return `Err(RunnerError::Indeterminate(_))`!
#[tokio::test]
async fn delayed_poll_past_deadline_never_returns_passed_true() {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    let Some(iso) = isolation() else { return };

    // 1. `verify_restricted_snapshot_in_workdir_async`: 500ms deadline, 550ms exit-0 script,
    //    pause polling 780ms -> MUST return `Err(RunnerError::Indeterminate(_))`, NEVER `passed = true`!
    let snap_src = tempfile::tempdir().unwrap();
    fs::write(snap_src.path().join("slow_ok.sh"), "#!/bin/sh\nsleep 0.55\necho ok\nexit 0\n").unwrap();
    let snap = create_restricted_snapshot(snap_src.path(), &["slow_ok.sh".into()]).unwrap();
    let claimed = tempfile::tempdir().unwrap();
    let (_c_tx, c_rx) = watch::channel(false);
    let (_d_tx, d_rx) = watch::channel(Some(Instant::now() + Duration::from_millis(500)));

    let allowed = vec!["slow_ok.sh".to_owned()];
    let mut verify_fut = Box::pin(verify_restricted_snapshot_in_workdir_async(
        &snap.bytes,
        "sh slow_ok.sh",
        &allowed,
        claimed.path(),
        &iso,
        c_rx,
        d_rx,
    ));
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let first_poll = verify_fut.as_mut().poll(&mut cx);
    assert!(matches!(first_poll, Poll::Pending), "550ms verify script must be pending on first poll");

    // Pause polling this future for 780ms so BOTH the 500ms deadline expires AND the 550ms child
    // finishes with exit code 0 before the next poll!
    std::thread::sleep(Duration::from_millis(780));

    let verify_res = verify_fut.await;
    assert!(
        matches!(verify_res, Err(RunnerError::Indeterminate(_))),
        "delayed poll past 500ms deadline must NEVER return passed=true; expected Indeterminate, got: {verify_res:?}"
    );

    // 2. Direct `run_sandboxed_command_async` with the exact same delayed-poll timeline ->
    //    MUST return `Err(RunnerError::Indeterminate(_))`, NEVER `Ok(Output { status: 0 })`!
    let work = tempfile::tempdir().unwrap();
    let (_c2_tx, c2_rx) = watch::channel(false);
    let (_d2_tx, d2_rx) = watch::channel(Some(Instant::now() + Duration::from_millis(500)));
    let mut cmd_fut = Box::pin(run_sandboxed_command_async(
        work.path(),
        "/bin/sh",
        &["-c", "sleep 0.55; echo ok; exit 0"],
        &iso,
        c2_rx,
        d2_rx,
    ));
    let first_cmd_poll = cmd_fut.as_mut().poll(&mut cx);
    assert!(matches!(first_cmd_poll, Poll::Pending));
    std::thread::sleep(Duration::from_millis(780));
    let cmd_res = cmd_fut.await;
    assert!(
        matches!(cmd_res, Err(RunnerError::Indeterminate(_))),
        "delayed poll past deadline on run_sandboxed_command_async must return Indeterminate, got: {cmd_res:?}"
    );
}

/// Round-4 P0 (R2 #4): Dropping `stop_deadline_tx` while retaining `cancel_tx` MUST NOT hang the
/// `tokio::select!` loop — the last known `stop_deadline` MUST still terminate the command promptly!
#[tokio::test]
async fn dropped_deadline_sender_completes_promptly_instead_of_hanging() {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    let Some(iso) = isolation() else { return };
    let work = tempfile::tempdir().unwrap();
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let (deadline_tx, deadline_rx) = watch::channel(Some(Instant::now() + Duration::from_millis(500)));

    let mut cmd_fut = Box::pin(run_sandboxed_command_async(
        work.path(),
        "/bin/sh",
        &["-c", "sleep 0.55; echo ok; exit 0"],
        &iso,
        cancel_rx,
        deadline_rx,
    ));
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(
        matches!(cmd_fut.as_mut().poll(&mut cx), Poll::Pending),
        "550ms command must be pending on first poll"
    );

    // Drop ONLY the deadline sender while retaining `_cancel_tx`: previously `std::future::pending().await`
    // inside the selected branch hung forever!
    let t0 = Instant::now();
    drop(deadline_tx);

    let res = tokio::time::timeout(Duration::from_secs(2), cmd_fut)
        .await
        .expect("dropping stop_deadline_tx must NEVER hang run_sandboxed_command_async");
    assert!(
        matches!(res, Err(RunnerError::Cancelled(_) | RunnerError::Indeterminate(_))),
        "550ms command under 500ms deadline must terminate on deadline, got: {res:?}"
    );
    assert!(
        t0.elapsed() < Duration::from_millis(900),
        "deadline termination must complete promptly after sender drop, elapsed {:?}",
        t0.elapsed()
    );
}
