//! ADR-002 §1.6 and §3.1 on the runner's own machine: the sandbox with Apple's tools and in
//! read-only mode, freezing after sleep, and refusing to verify the work of the same host.
#![cfg(unix)]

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
use tokio::sync::watch;
use wovra_core::home::Role;
use wovra_net::{
    HomeServer, HomeServerConfig, IsolationLevel, M3TaskSubmitSpec, PairedIdentity, RunnerCapabilities,
    RunnerControlFrame, SessionAccessSpec, pair_begin, pair_finish,
};
use wovra_runner::{
    ArtifactManifest, BoxFuture, HandoffKind, PlatformIsolation, Result, RunnerAgent, RunnerConfig,
    RunnerError, SandboxMode, TaskExecutionContext, TaskExecutionOutput, TaskExecutor,
    TaskVerificationContext, TaskVerificationOutput, TaskVerifier, Wsl2QualificationConfig,
    agent::DisabledVerifier, probe_platform_isolation, probe_platform_isolation_with_wsl2,
    run_sandboxed_command_async, run_sandboxed_command_async_in_mode, run_sandboxed_command_in_mode,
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
    let id = pair(&srv, "mac").await;
    let verified = Arc::new(AtomicUsize::new(0));
    let verifier = Arc::new(CountingVerifier(Arc::clone(&verified)));
    let (cfg, work) = runner_config("mac", id, dir.path(), &iso, Arc::new(Ticker::default()), verifier);
    let runner = RunnerAgent::start(cfg).await.unwrap();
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
    wait_for("the runner at Home", || srv.runtime().list_runners().unwrap().iter().any(|r| r.online)).await;
    srv.runtime().send_runner_control_for_test("mac", &lease("mac", "va-1"));
    srv.runtime().send_runner_control_for_test("mac", &lease("other", "va-2"));
    // Frames are handled in order, so the refused one is through when the second one runs.
    wait_for("the other device's work", || verified.load(Ordering::SeqCst) > 0).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(verified.load(Ordering::SeqCst), 1);
    assert!(!work.join("self-verify").exists());
    runner.stop().await;
    srv.stop().await;
}
