#![cfg_attr(windows, allow(unused_imports, dead_code))]
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use wovra_core::{Now, home::Role};
use wovra_net::{
    HomePki, HomeServer, HomeServerConfig, IsolationLevel, IsolationProof, M3TaskSubmitSpec, NetworkMode,
    PairedIdentity, ProjectTaskDefaults, RunnerCapabilities, SessionAccessSpec, admin_activate_restored_home,
    admin_confirm_isolation, admin_precheck_isolation, admin_reconcile_restored_state,
    admin_record_isolation_proof, fetch_signed_home_declaration, observe_signed_home_over_mtls, pair_begin,
    pair_finish,
    pki::{pairing_client_config, server_name_for_addr},
    query_upload_status_mtls, upload_object_chunked_from,
};
use wovra_protocol::{hex, sha256, v1::HomeMode};
#[cfg(unix)]
use wovra_runner::create_restricted_snapshot_with_baseline;
use wovra_runner::{
    ArtifactManifest, BoxFuture, FreezeGate, GitHandoffSession, HandoffKind, PlatformIsolation, Result,
    RunnerAgent, RunnerConfig, RunnerError, TaskExecutionContext, TaskExecutionOutput, TaskExecutor,
    TaskVerificationContext, TaskVerificationOutput, TaskVerifier, create_git_bundle_from_worktree,
    create_git_bundle_from_worktree_scoped, create_restricted_snapshot,
    create_restricted_snapshot_from_git_commit, download_artifact_bytes, download_artifact_with_retry,
    extract_restricted_snapshot, handoff::git_safe, probe_platform_isolation, run_sandboxed_command,
    run_sandboxed_command_async, safe_cas_publish_bundle, safe_cas_publish_restricted_snapshot,
    upload_artifact_bytes, upload_artifact_with_resume_retry, verify_git_bundle_in_isolated_repo,
    verify_git_bundle_in_isolated_repo_async, verify_git_bundle_in_isolated_repo_checked,
    verify_git_bundle_in_workdir_async, verify_restricted_snapshot_in_isolated_dir,
    verify_restricted_snapshot_in_isolated_dir_checked,
};
use wovra_store::{
    Durability, HomeDb, ObjectKind, RestoreFaultForTest, RestoreReconcile, restore_encrypted_backup,
    restore_encrypted_backup_with_fault_for_test, verify_encrypted_backup,
};

async fn reconcile_and_activate(admin: &PairedIdentity, instance: &str) {
    let reconciled = admin_reconcile_restored_state(
        admin,
        instance,
        &RestoreReconcile { operator: "test operator".into(), ..Default::default() },
    )
    .await
    .unwrap();
    assert!(reconciled.committed, "{:?}", reconciled.unresolved);
    assert_eq!(wovra_net::admin_home_status(admin).await.unwrap().home_mode, "restored_read_only");
    assert_eq!(admin_activate_restored_home(admin, instance, "test operator").await.unwrap(), "active",);
}

async fn verify_and_activate(
    admin: &PairedIdentity,
    old_id: &str,
    old_epoch: u64,
    receipt: wovra_net::SignedSealedReceipt,
) {
    let instance = receipt.sealed_for_restore_instance_id.clone();
    admin_record_isolation_proof(
        admin,
        &instance,
        old_id,
        old_epoch,
        &IsolationProof::SealedReceipt { receipt },
    )
    .await
    .unwrap();
    reconcile_and_activate(admin, &instance).await;
}

/// A Home for a project that says what its tasks may change.
fn local_home(home_dir: impl Into<std::path::PathBuf>, workspace: &str) -> HomeServerConfig {
    let mut cfg = HomeServerConfig::local(home_dir, workspace);
    cfg.project_defaults.default_allowed_paths = vec!["hello.txt".into()];
    cfg
}

/// Legacy pre-M4 test fixture helper: opts into hostless v1 `VerifyLease` compatibility strictly
/// inside `m3_multimachine.rs` (production `RunnerConfig::new` defaults to fail-closed `false`).
#[allow(clippy::too_many_arguments)]
fn legacy_v1_runner_cfg(
    device_id: impl Into<String>,
    identity: PairedIdentity,
    db_path: PathBuf,
    work_dir: PathBuf,
    capabilities: RunnerCapabilities,
    isolation: PlatformIsolation,
    executor: Arc<dyn TaskExecutor>,
    verifier: Arc<dyn TaskVerifier>,
) -> RunnerConfig {
    wovra_runner::RunnerConfig::new(
        device_id,
        identity,
        db_path,
        work_dir,
        capabilities,
        isolation,
        executor,
        verifier,
    )
    .allow_legacy_v1_verify_for_test()
}

async fn pair_device(
    srv: &HomeServer,
    device_id: &str,
    roles: Vec<Role>,
    access: SessionAccessSpec,
) -> PairedIdentity {
    let inv = srv.runtime().create_invite(Some(120)).unwrap();
    let sess = pair_begin(&inv.qr_payload, device_id).await.unwrap();
    srv.runtime()
        .approve_pairing(&sess.pairing_id, &sess.short_code, Some(device_id), roles, access)
        .unwrap();
    pair_finish(&sess).await.unwrap()
}

#[tokio::test]
async fn stock_runner_and_sync_client_authorize_one_canonical_external_request() {
    use wovra_core::home::{CanonicalEffectRequest, EffectKind};
    use wovra_net::{HttpEffectMethod, HttpEffectPayload, SyncClient};
    use wovra_protocol::v1::EffectState;

    struct RequestingExecutor {
        request: CanonicalEffectRequest,
        results: tokio::sync::mpsc::UnboundedSender<(i32, i32)>,
    }

    impl TaskExecutor for RequestingExecutor {
        fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<Result<TaskExecutionOutput>> {
            let request = self.request.clone();
            let results = self.results.clone();
            Box::pin(async move {
                let effects = ctx.external_effects.as_ref().expect("Runner and Home negotiated effect_v2");
                let first = effects.request(request.clone()).await?;
                let replay = effects.request(request).await?;
                assert_eq!(first.action_id, replay.action_id);
                assert_eq!(first.receipt, replay.receipt);
                results.send((first.state, replay.state)).unwrap();
                Err(RunnerError::Cancelled("fixture finished after the external response".into()))
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let remote = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = format!("http://{}/status", remote.local_addr().unwrap());
    let canonical_body = "review this exact body";
    let request = CanonicalEffectRequest {
        kind: EffectKind::ExternalRemote,
        target: target.clone(),
        expected_old: "fixture-etag".into(),
        canonical_payload: serde_json::to_vec(&HttpEffectPayload {
            method: HttpEffectMethod::Post,
            body: canonical_body.as_bytes().to_vec(),
        })
        .unwrap(),
        origin_call_id: "live-effect-call".into(),
        durable_call_seq: 1,
    };
    let home = HomeServer::start(local_home(dir.path().join("home"), "ws-stock-effect")).await.unwrap();
    let runner_id =
        pair_device(&home, "stock-runner", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let reviewer_id =
        pair_device(&home, "effect-reviewer", vec![Role::Read, Role::Approve], SessionAccessSpec::All).await;
    let replica = Arc::new(
        wovra_client::WovraClient::open_with(
            dir.path().join("reviewer.db"),
            wovra_client::OpenConfig { workspace: "ws-stock-effect".into(), ..Default::default() },
        )
        .unwrap(),
    );
    let reviewer = SyncClient::connect(replica, reviewer_id, "main".into()).await.unwrap();
    let isolation = probe_platform_isolation(IsolationLevel::Worktree, None);
    // The executor runs no local command, so the task asks only for what this host verified. An
    // unverified platform (Windows) honestly reports `none` and never gets the `worktree` default.
    let isolation_level = isolation.isolation_level;
    let (results_tx, mut results) = tokio::sync::mpsc::unbounded_channel();
    let mut config = RunnerConfig::new(
        "stock-runner",
        runner_id,
        dir.path().join("runner.db"),
        dir.path().join("work"),
        RunnerCapabilities {
            can_verify: false,
            can_execute: true,
            healthy: true,
            free_slots: 1,
            isolation_level: isolation.isolation_level,
            supported_engines: vec!["codex".into()],
            ..Default::default()
        },
        isolation,
        Arc::new(RequestingExecutor { request: request.clone(), results: results_tx }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    );
    config.heartbeat_interval = Duration::from_millis(100);
    let runner = RunnerAgent::start(config).await.unwrap();
    home.runtime()
        .submit_m3_task(
            serde_json::from_value(serde_json::json!({
                "session": "main", "prompt": "Call a reviewed endpoint", "task_id": "live-effect-task",
                "min_isolation_level": isolation_level,
                "allowed_paths": ["hello.txt"], "repo_baseline": "1".repeat(40), "verify_cmd": "true",
            }))
            .unwrap(),
        )
        .unwrap();
    let approval = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if let Some(approval) =
                reviewer.list_approvals().await.unwrap().into_iter().find(|a| a.status == "pending")
            {
                break approval;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .unwrap();
    let metadata = approval.metadata_v2.as_ref().unwrap();
    assert_eq!(metadata.kind, wovra_protocol::v1::EffectKindV2::ExternalRemote);
    assert!(!metadata.diff_complete);
    assert!(metadata.test_log_object.is_none());
    assert_eq!(approval.params_digest_hex, hex(&request.canonical_params_digest()));
    let review: serde_json::Value =
        serde_json::from_str(metadata.external_request_json.as_deref().unwrap()).unwrap();
    assert_eq!(review["method"], "POST");
    assert_eq!(review["target"], target);
    assert_eq!(review["expected_old"], "fixture-etag");
    assert_eq!(review["body"], canonical_body);
    assert!(tokio::time::timeout(Duration::from_millis(75), remote.accept()).await.is_err());
    let responder = tokio::spawn(async move {
        let (mut socket, _) = remote.accept().await.unwrap();
        let head = wovra_net::http1::read_request_head(&mut socket).await.unwrap();
        assert_eq!(head.path, "/status");
        assert_eq!(head.header("x-wovra-send-generation"), Some("1"));
        assert_eq!(
            wovra_net::http1::read_body(&mut socket, &head, 1024).await.unwrap(),
            canonical_body.as_bytes()
        );
        wovra_net::http1::write_response(&mut socket, 200, "OK", &[], b"recorded").await.unwrap();
        remote
    });
    reviewer
        .decide_approval(
            &approval.approval_id,
            &approval.action_id,
            &approval.params_digest_hex,
            approval.policy_generation,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), results.recv()).await.unwrap().unwrap(),
        (EffectState::Done as i32, EffectState::Done as i32),
    );
    let remote = responder.await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(300), remote.accept()).await.is_err());
    runner.stop().await;
    reviewer.shutdown().await;
    home.stop().await;
}

/// Home listens to a runner connection only after its own handshake.
async fn say_hello(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>,
    workspace: &str,
) {
    use futures_util::{SinkExt, StreamExt};
    use wovra_protocol::v1::{self, envelope::Body};
    let hello = Body::Hello(v1::Hello {
        versions: vec![wovra_protocol::PROTOCOL_VERSION],
        features: wovra_protocol::RUNNER_ENABLED_FEATURES.iter().map(|f| (*f).to_owned()).collect(),
        max_frame_bytes: wovra_protocol::DEFAULT_MAX_FRAME as u32,
        ..Default::default()
    });
    let bytes = wovra_protocol::encode(&wovra_protocol::envelope(workspace, "hello", hello)).unwrap();
    ws.send(tokio_tungstenite::tungstenite::Message::Binary(bytes.into())).await.unwrap();
    let reply = ws.next().await.unwrap().unwrap().into_data();
    let reply = wovra_protocol::decode(&reply, wovra_protocol::DEFAULT_MAX_FRAME).unwrap();
    assert!(matches!(reply.body, Some(Body::Welcome(_))), "{reply:?}");
}

fn init_sample_git_repo(dir: &Path) -> String {
    fs::create_dir_all(dir).unwrap();
    let ok = |args: &[&str]| {
        let out = git_safe(dir).args(args).output().unwrap();
        assert!(out.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    ok(&["init", "-b", "main"]);
    fs::write(dir.join("hello.txt"), "baseline-v1\n").unwrap();
    fs::write(dir.join("check.sh"), "#!/bin/sh\ngrep -q 'm3-verified-change' hello.txt\n").unwrap();
    ok(&["add", "-A"]);
    ok(&["commit", "-m", "initial baseline"]);
    ok(&["rev-parse", "HEAD"])
}

fn git_head_and_status(dir: &Path) -> (String, String) {
    let head = String::from_utf8_lossy(&git_safe(dir).args(["rev-parse", "HEAD"]).output().unwrap().stdout)
        .trim()
        .to_owned();
    let status =
        String::from_utf8_lossy(&git_safe(dir).args(["status", "--porcelain"]).output().unwrap().stdout)
            .trim()
            .to_owned();
    (head, status)
}

struct GitBundleExecutor {
    sender_repo: PathBuf,
    baseline_commit: String,
    large_payload_pad: bool,
    last_handoff: Arc<Mutex<Option<GitHandoffSession>>>,
    saw_payload: Arc<AtomicBool>,
}

impl TaskExecutor for GitBundleExecutor {
    fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<Result<TaskExecutionOutput>> {
        let sender_repo = self.sender_repo.clone();
        let baseline = self.baseline_commit.clone();
        let pad = self.large_payload_pad;
        let last_handoff = Arc::clone(&self.last_handoff);
        let saw_payload = Arc::clone(&self.saw_payload);
        Box::pin(async move {
            ctx.isolation.ensure_arbitrary_cli_allowed()?;
            if ctx.payload.as_ref().is_some_and(|p| p.prompt == "apply m3 handoff fix") {
                saw_payload.store(true, Ordering::SeqCst);
            }
            let _ = ctx.chunk_tx.send("runner: starting isolated git edit\n".into());
            let handoff = create_git_bundle_from_worktree(
                &sender_repo,
                &baseline,
                &ctx.attempt_id,
                "feat: m3 isolated handoff change",
                move |iso| {
                    fs::write(iso.join("hello.txt"), "baseline-v1\nm3-verified-change\n")?;
                    if pad {
                        // > 1 MiB incompressible pseudo-random blob so 1 MiB chunked transfer runs >1 chunk.
                        let mut data = Vec::with_capacity(1_150_000);
                        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
                        for _ in 0..1_150_000 {
                            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                            data.push((x >> 32) as u8);
                        }
                        fs::write(iso.join("fixture.bin"), data)?;
                    }
                    Ok(())
                },
            )?;
            let bundle_sha =
                upload_artifact_bytes(&ctx.identity, &ctx.session, &handoff.bundle_bytes).await?;
            let log_bytes =
                format!("exec attempt={} result_commit={}\n", ctx.attempt_id, handoff.result_commit)
                    .into_bytes();
            let log_sha = upload_artifact_bytes(&ctx.identity, &ctx.session, &log_bytes).await?;
            let result_commit = handoff.result_commit.clone();
            if let Ok(mut slot) = last_handoff.lock() {
                *slot = Some(handoff);
            }
            let _ = ctx.chunk_tx.send("runner: uploaded git bundle + manifest\n".into());
            Ok(TaskExecutionOutput {
                manifest: ArtifactManifest {
                    task_id: ctx.task_id,
                    attempt_id: ctx.attempt_id,
                    baseline_commit: baseline,
                    result_commit_or_patch: result_commit,
                    toolchain: "git+sandbox".into(),
                    test_cmd: "sh check.sh".into(),
                    test_exit_code: 0,
                    log_object: log_sha,
                    bundle_or_patch_object: bundle_sha,
                    omitted_items: vec![],
                    handoff_kind: HandoffKind::GitBundle,
                },
                cost_units: 1,
            })
        })
    }
}

struct IndependentBundleVerifier {
    baseline_repo: PathBuf,
    verified_bundle_bytes: Arc<Mutex<Option<Vec<u8>>>>,
    delay_ms: u64,
}

impl TaskVerifier for IndependentBundleVerifier {
    fn verify(&self, ctx: TaskVerificationContext) -> BoxFuture<Result<TaskVerificationOutput>> {
        let baseline_repo = self.baseline_repo.clone();
        let saved = Arc::clone(&self.verified_bundle_bytes);
        let delay_ms = self.delay_ms;
        Box::pin(async move {
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let staging = ctx.work_dir.join("verify-staging");
            let bundle_bytes = download_artifact_bytes(
                &ctx.identity,
                &ctx.session,
                &ctx.manifest.bundle_or_patch_object,
                &staging,
            )
            .await?;
            let res = verify_git_bundle_in_isolated_repo(
                &baseline_repo,
                &ctx.manifest.baseline_commit,
                &bundle_bytes,
                &ctx.manifest.test_cmd,
                &ctx.isolation,
            )?;
            let log_sha = upload_artifact_bytes(&ctx.identity, &ctx.session, &res.log_bytes).await?;
            if let Ok(mut s) = saved.lock() {
                *s = Some(bundle_bytes);
            }
            Ok(TaskVerificationOutput {
                passed: res.passed,
                exit_code: res.exit_code,
                log_object: Some(log_sha),
                result_commit_or_patch: res.result_commit.clone(),
                summary: format!(
                    "sandboxed independent verifier passed={} commit={}",
                    res.passed, res.result_commit
                ),
            })
        })
    }
}

struct DelayedCancelExecutor {
    cancelled: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    launch_counter: Arc<AtomicUsize>,
    exit_delay_ms: u64,
}

impl TaskExecutor for DelayedCancelExecutor {
    fn execute(&self, mut ctx: TaskExecutionContext) -> BoxFuture<Result<TaskExecutionOutput>> {
        let cancelled = Arc::clone(&self.cancelled);
        let exited = Arc::clone(&self.exited);
        let launches = Arc::clone(&self.launch_counter);
        let delay_ms = self.exit_delay_ms;
        Box::pin(async move {
            launches.fetch_add(1, Ordering::SeqCst);
            let _ = ctx.cancel_rx.changed().await;
            if *ctx.cancel_rx.borrow() {
                cancelled.store(true, Ordering::SeqCst);
            }
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            exited.store(true, Ordering::SeqCst);
            Err(RunnerError::Cancelled("cancelled after graceful drain".into()))
        })
    }
}

async fn run_multimachine_scenario(vps_mode: bool) {
    let dir = tempfile::tempdir().unwrap();
    let sender_repo = dir.path().join("sender-repo");
    let baseline_commit = init_sample_git_repo(&sender_repo);
    let (head_before, status_before) = git_head_and_status(&sender_repo);
    assert_eq!(status_before, "");

    let cfg = if vps_mode {
        HomeServerConfig::vps_home(dir.path().join("home"), "ws-m3", "127.0.0.1", "127.0.0.1")
    } else {
        HomeServerConfig::local(dir.path().join("home"), "ws-m3")
    };
    let srv = HomeServer::start(cfg).await.unwrap();
    if vps_mode {
        assert!(!srv.runtime().execute_enabled());
        assert_eq!(srv.runtime().network_mode(), NetworkMode::PublicDirectMtls);
        assert!(srv.runtime().require_local_execute_allowed().is_err());
    } else {
        assert!(srv.runtime().execute_enabled());
        assert_eq!(srv.runtime().network_mode(), NetworkMode::LanDirect);
    }

    // Business port rejects unauthenticated TLS 1.3 clients at handshake & 0-RTT is disabled.
    {
        let unauth_cfg = pairing_client_config(srv.home_cert_fp()).unwrap();
        assert!(!unauth_cfg.enable_early_data);
        let connector = TlsConnector::from(unauth_cfg);
        let tcp = TcpStream::connect(srv.sync_addr()).await.unwrap();
        let sni = server_name_for_addr(srv.sync_addr()).unwrap();
        let hs = connector.connect(sni, tcp).await;
        if let Ok(mut tls) = hs {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let _ = tls.write_all(b"GET /v1/sessions HTTP/1.1\r\nHost: x\r\n\r\n").await;
            let mut buf = [0u8; 64];
            let res = tls.read(&mut buf).await;
            assert!(
                res.is_err() || res.unwrap_or(0) == 0,
                "unauthenticated client must never read business response"
            );
        }
    }

    // Pair independent Executor Runner (#1) and Verifier Runner (#2).
    let exec_id =
        pair_device(&srv, "runner-exec", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let verify_id =
        pair_device(&srv, "runner-verify", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;

    let last_handoff = Arc::new(Mutex::new(None));
    let saw_payload = Arc::new(AtomicBool::new(false));
    let verified_bundle = Arc::new(Mutex::new(None));
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    assert!(iso.verified_platform && iso.arbitrary_cli_allowed);
    assert_eq!(iso.isolation_level, IsolationLevel::WorkspaceSandbox);

    let exec_caps = RunnerCapabilities {
        os: iso.os.clone(),
        arch: iso.arch.clone(),
        toolchains: vec!["rust".into(), "git".into()],
        repo_baselines: vec![baseline_commit.clone()],
        models: vec!["gpt-5.4".into()],
        isolation_level: iso.isolation_level,
        free_slots: 2,
        on_ac_power: true,
        labels: vec!["sandbox-isolated".into()],
        residency: Some("cn-local".into()),
        cost_tier: 1,
        verified_platform: iso.verified_platform,
        arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
        healthy: true,
        ..Default::default()
    };
    let verify_caps = RunnerCapabilities {
        os: iso.os.clone(),
        arch: iso.arch.clone(),
        toolchains: vec!["rust".into(), "git".into()],
        repo_baselines: vec![baseline_commit.clone()],
        models: vec!["claude-sonnet-4".into()],
        isolation_level: iso.isolation_level,
        free_slots: 0,
        on_ac_power: true,
        labels: vec!["verifier".into()],
        residency: Some("cn-local".into()),
        cost_tier: 2,
        verified_platform: iso.verified_platform,
        arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
        healthy: true,
        can_execute: false,
        can_verify: true,
        supported_engines: vec![],
        ..Default::default()
    };

    let runner1 = RunnerAgent::start(legacy_v1_runner_cfg(
        "runner-exec",
        exec_id,
        dir.path().join("r1.db"),
        dir.path().join("r1-work"),
        exec_caps,
        iso.clone(),
        Arc::new(GitBundleExecutor {
            sender_repo: sender_repo.clone(),
            baseline_commit: baseline_commit.clone(),
            large_payload_pad: !vps_mode, // >1 MiB multi-chunk transfer in LAN test
            last_handoff: Arc::clone(&last_handoff),
            saw_payload: Arc::clone(&saw_payload),
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();

    let runner2 = RunnerAgent::start(legacy_v1_runner_cfg(
        "runner-verify",
        verify_id,
        dir.path().join("r2.db"),
        dir.path().join("r2-work"),
        verify_caps,
        iso,
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::new(AtomicUsize::new(0)),
            exit_delay_ms: 0,
        }),
        Arc::new(IndependentBundleVerifier {
            baseline_repo: sender_repo.clone(),
            verified_bundle_bytes: Arc::clone(&verified_bundle),
            delay_ms: 0,
        }),
    ))
    .await
    .unwrap();

    // Wait for both runners to register capabilities.
    for _ in 0..40 {
        if srv.runtime().list_runners().unwrap().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(srv.runtime().list_runners().unwrap().len(), 2);

    // P1-10: Exercise real transient disconnect + automatic exponential-backoff reconnect in BOTH LAN & VPS!
    runner1.simulate_transient_disconnect_for_test();
    for _ in 0..50 {
        if runner1.reconnect_count() >= 1 && runner1.is_connected() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        runner1.reconnect_count() >= 1 && runner1.is_connected(),
        "runner must automatically reconnect with exponential backoff"
    );

    // Submit routed task requiring `sandbox-isolated` + `gpt-5.4` + `WorkspaceSandbox`.
    let sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "apply m3 handoff fix".into(),
            needs: vec!["sandbox-isolated".into()],
            pinned_runner: None,
            verifier_runner: Some("runner-verify".into()),
            engine: "codex".into(),
            required_model: Some("gpt-5.4".into()),
            residency: Some("cn-local".into()),
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: Some(baseline_commit.clone()),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("sh check.sh".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();
    assert_eq!(sub.assigned_runner.as_deref(), Some("runner-exec"));
    assert!(sub.routing_reason.contains("runner-exec"));
    assert!(sub.routing_reason.contains("repo_cache_hit=true"));

    // Wait for full multi-machine execution -> Verifying -> independent sandboxed runner-verify -> Succeeded!
    let mut final_view = None;
    for _ in 0..140 {
        let tasks = srv.runtime().list_m3_tasks(Some("main")).unwrap();
        if let Some(t) = tasks.into_iter().find(|x| x.task_id == sub.task_id)
            && t.state == "succeeded"
        {
            final_view = Some(t);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let view = final_view.unwrap_or_else(|| {
        let tasks = srv.runtime().list_m3_tasks(Some("main")).unwrap();
        panic!(
            "task did not reach succeeded; tasks={tasks:?}, r1_claimed={}, r1_launched={}, r2_verified={}",
            runner1.claimed_attempt_count(),
            runner1.launched_attempt_count(),
            runner2.verified_task_count(),
        );
    });
    assert!(
        saw_payload.load(Ordering::SeqCst),
        "runner must receive immutable M3TaskPayload via Lease.input"
    );
    assert_eq!(view.assigned_runner.as_deref(), Some("runner-exec"));
    assert_eq!(view.verifier_runner.as_deref(), Some("runner-verify"));
    assert_ne!(view.assigned_runner, view.verifier_runner);
    assert_eq!(view.verification_status, "verified");
    assert!(view.artifact_manifest.is_some());
    assert_eq!(runner1.launched_attempt_count(), 1);
    assert_eq!(runner2.verified_task_count(), 1);

    // Sender repo HEAD, staging index, and worktree had ZERO mutations!
    let (head_after, status_after) = git_head_and_status(&sender_repo);
    assert_eq!(head_after, head_before);
    assert_eq!(status_after, "");

    // Temp ref exists BEFORE cleanup, then cleaned up ONLY after verifier confirmed!
    let handoff_session = last_handoff.lock().unwrap().take().unwrap();
    assert!(handoff_session.temp_ref_exists());
    handoff_session.cleanup_after_verifier_ack().unwrap();
    assert!(!handoff_session.temp_ref_exists());

    // P0-6: Safe CAS publish to dedicated review branch preserves uncommitted user edits on checked-out `main`!
    fs::write(sender_repo.join("user-uncommitted.txt"), "do-not-lose-me\n").unwrap();
    let bundle_bytes = verified_bundle.lock().unwrap().take().unwrap();

    // Direct overwrite of checked-out `main` MUST be refused (ZERO `git reset --hard`!).
    let checked_out_err = safe_cas_publish_bundle(
        &sender_repo,
        "main",
        "main",
        &baseline_commit,
        &handoff_session.result_commit,
        &bundle_bytes,
    )
    .unwrap_err();
    assert!(matches!(checked_out_err, RunnerError::CasConflict(_)));

    // Safe CAS publish to dedicated review branch `wovra/m3-<task>` succeeds without touching user worktree!
    let publish_branch = format!("wovra/m3-{}", sub.task_id);
    let published_commit = safe_cas_publish_bundle(
        &sender_repo,
        "main",
        &publish_branch,
        &baseline_commit,
        &handoff_session.result_commit,
        &bundle_bytes,
    )
    .unwrap();
    assert_eq!(published_commit, handoff_session.result_commit);
    assert_eq!(
        fs::read_to_string(sender_repo.join("user-uncommitted.txt")).unwrap(),
        "do-not-lose-me\n",
        "user uncommitted worktree edit must NEVER be lost"
    );

    // Re-running publish to same branch or with stale expected head MUST fail with CasConflict!
    let dup_err = safe_cas_publish_bundle(
        &sender_repo,
        "main",
        &publish_branch,
        &baseline_commit,
        &handoff_session.result_commit,
        &bundle_bytes,
    )
    .unwrap_err();
    assert!(matches!(dup_err, RunnerError::CasConflict(_)));

    runner1.stop().await;
    runner2.stop().await;
    srv.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn m3_full_multimachine_handoff_lan_direct_mode() {
    run_multimachine_scenario(false).await;
}

#[cfg(unix)]
#[tokio::test]
async fn m3_full_multimachine_handoff_vps_public_mtls_no_execute_mode() {
    run_multimachine_scenario(true).await;
}

#[cfg(unix)]
#[tokio::test]
async fn m3_low_isolation_runner_never_receives_higher_isolation_task_and_honest_probe() {
    // P0-3: Requesting Container on a macOS host without container runtime MUST NOT inflate above WorkspaceSandbox!
    let probed = probe_platform_isolation(IsolationLevel::Container, None);
    assert!(
        probed.isolation_level <= probed.max_verified_level,
        "probe must never inflate above max_verified_level"
    );

    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(HomeServerConfig::local(dir.path().join("home"), "ws-iso")).await.unwrap();

    // Connect a Worktree-only runner.
    let r_id = pair_device(&srv, "runner-wt", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let wt_iso = probe_platform_isolation(IsolationLevel::Worktree, None);
    assert_eq!(wt_iso.isolation_level, IsolationLevel::Worktree);
    let launches = Arc::new(AtomicUsize::new(0));
    let runner = RunnerAgent::start(legacy_v1_runner_cfg(
        "runner-wt",
        r_id,
        dir.path().join("rwt.db"),
        dir.path().join("rwt-work"),
        RunnerCapabilities {
            os: wt_iso.os.clone(),
            arch: wt_iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![],
            models: vec!["gpt-5.4".into()],
            isolation_level: IsolationLevel::Container, // RunnerAgent MUST cap this to honest wt_iso (Worktree)!
            free_slots: 2,
            on_ac_power: true,
            labels: vec!["any".into()],
            residency: None,
            cost_tier: 1,
            verified_platform: true,
            arbitrary_cli_allowed: true,
            healthy: true,
            ..Default::default()
        },
        wt_iso,
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::clone(&launches),
            exit_delay_ms: 0,
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();

    for _ in 0..30 {
        if srv.runtime().list_runners().unwrap().len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    // Verify runner advertised honest Worktree isolation (NOT inflated Container!).
    assert_eq!(srv.runtime().list_runners().unwrap()[0].isolation_level, IsolationLevel::Worktree);

    // Submit task requiring WorkspaceSandbox -> Worktree runner MUST NOT receive it!
    let sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "requires workspace sandbox".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: None,
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: None,
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: None,
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();
    assert_eq!(sub.assigned_runner, None);
    assert_eq!(sub.state, "queued");
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        launches.load(Ordering::SeqCst),
        0,
        "Worktree runner must NEVER be dispatched a WorkspaceSandbox task"
    );

    runner.stop().await;
    srv.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn m3_pinned_runner_offline_waits_and_model_never_silently_swaps() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(HomeServerConfig::local(dir.path().join("home"), "ws-pin")).await.unwrap();

    let r1_id = pair_device(&srv, "runner-a", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let iso = probe_platform_isolation(IsolationLevel::Worktree, None);
    let runner = RunnerAgent::start(legacy_v1_runner_cfg(
        "runner-a",
        r1_id,
        dir.path().join("ra.db"),
        dir.path().join("ra-work"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["rust".into()],
            repo_baselines: vec![],
            models: vec!["gpt-5.4".into()],
            isolation_level: IsolationLevel::Worktree,
            free_slots: 2,
            on_ac_power: true,
            labels: vec!["mac".into()],
            residency: None,
            cost_tier: 1,
            verified_platform: true,
            arbitrary_cli_allowed: true,
            healthy: true,
            ..Default::default()
        },
        iso,
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::new(AtomicUsize::new(0)),
            exit_delay_ms: 0,
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();

    for _ in 0..30 {
        if srv.runtime().list_runners().unwrap().len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let _offline_win =
        pair_device(&srv, "windows-gpu", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;

    let pinned_sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "must run on windows-gpu".into(),
            needs: vec![],
            pinned_runner: Some("windows-gpu".into()),
            verifier_runner: None,
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: None,
            repo_baseline: None,
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: None,
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();
    assert_eq!(pinned_sub.assigned_runner, None);
    assert_eq!(pinned_sub.state, "queued");
    assert!(pinned_sub.routing_reason.contains("windows-gpu"));

    let model_sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "requires claude-opus-4".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: None,
            engine: "claude".into(),
            required_model: Some("claude-opus-4".into()),
            residency: None,
            min_isolation_level: None,
            repo_baseline: None,
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: None,
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();
    assert_eq!(model_sub.assigned_runner, None);
    assert_eq!(model_sub.state, "queued");
    assert!(model_sub.routing_reason.contains("claude-opus-4"));

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(runner.launched_attempt_count(), 0);

    runner.stop().await;
    srv.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn m3_delayed_cancel_waits_for_real_exit_and_restart_reports_indeterminate() {
    // P0-4: Delayed-cancel executor takes 350ms to exit after cancel_rx; Home MUST NOT receive
    // `Stopped` before the executor truly exits!
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = HomeServerConfig::local(dir.path().join("home"), "ws-stop");
    cfg.heartbeat_timeout_ms = 500;
    cfg.lease_ttl_ms = 650;
    cfg.tick_interval_ms = 40;
    let srv = HomeServer::start(cfg).await.unwrap();

    let r_id =
        pair_device(&srv, "runner-stop", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let cancelled = Arc::new(AtomicBool::new(false));
    let exited = Arc::new(AtomicBool::new(false));
    let launches = Arc::new(AtomicUsize::new(0));
    let iso = probe_platform_isolation(IsolationLevel::Worktree, None);
    let rdb_path = dir.path().join("rstop.db");

    let mut rcfg = legacy_v1_runner_cfg(
        "runner-stop",
        r_id.clone(),
        rdb_path.clone(),
        dir.path().join("rstop-work"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["rust".into()],
            repo_baselines: vec![],
            models: vec!["gpt-5.4".into()],
            isolation_level: IsolationLevel::Worktree,
            free_slots: 1,
            on_ac_power: true,
            labels: vec!["fast".into()],
            residency: None,
            cost_tier: 1,
            verified_platform: true,
            arbitrary_cli_allowed: true,
            healthy: true,
            ..Default::default()
        },
        iso.clone(),
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::clone(&cancelled),
            exited: Arc::clone(&exited),
            launch_counter: Arc::clone(&launches),
            exit_delay_ms: 60,
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    );
    rcfg.heartbeat_interval = Duration::from_millis(120);
    rcfg.tick_interval = Duration::from_millis(40);

    let runner = RunnerAgent::start(rcfg).await.unwrap();
    for _ in 0..30 {
        if srv.runtime().list_runners().unwrap().iter().any(|r| r.online) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let _sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "delayed cancel task".into(),
            needs: vec!["fast".into()],
            pinned_runner: None,
            verifier_runner: None,
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: None,
            repo_baseline: None,
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: None,
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    for _ in 0..40 {
        if launches.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert_eq!(launches.load(Ordering::SeqCst), 1);

    // Sever runner network link (held): conservative stop-line fires cancel_rx!
    runner.simulate_disconnect_for_test();
    for _ in 0..50 {
        if cancelled.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(cancelled.load(Ordering::SeqCst));
    // Immediately after cancel_rx fires, executor is still draining for 350ms -> RunnerDb MUST NOT be Exited yet!
    assert!(!exited.load(Ordering::SeqCst));
    {
        let rdb_check = wovra_store::RunnerDb::open(&rdb_path, "runner-stop", Durability::Full).unwrap();
        let any_stopped = rdb_check
            .state()
            .runs
            .values()
            .any(|r| r.evidence == Some(wovra_protocol::v1::ProcessEvidence::Stopped as i32));
        assert!(!any_stopped, "RunnerDb MUST NOT record Stopped before the executor process actually exits!");
    }

    // Wait for executor to finish exiting -> now RunnerDb records Stopped!
    for _ in 0..30 {
        if exited.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(exited.load(Ordering::SeqCst));
    tokio::time::sleep(Duration::from_millis(120)).await;
    {
        let rdb_after = wovra_store::RunnerDb::open(&rdb_path, "runner-stop", Durability::Full).unwrap();
        let any_stopped = rdb_after
            .state()
            .runs
            .values()
            .any(|r| r.evidence == Some(wovra_protocol::v1::ProcessEvidence::Stopped as i32));
        assert!(any_stopped, "RunnerDb must record Stopped after process truly exits");
    }

    // Wait past heartbeat timeout and verify Home refuses to dispatch to timed-out runner.
    tokio::time::sleep(Duration::from_millis(550)).await;
    let runners = srv.runtime().list_runners().unwrap();
    assert!(!runners[0].online);

    runner.stop().await;

    // P0-4 part 2: Runner restart with a previously `Running` attempt MUST report `Indeterminate` (NOT `Gone`!).
    let crash_db_path = dir.path().join("crash-restart.db");
    {
        use wovra_core::runner::RunnerInput;
        use wovra_protocol::v1::{self, envelope::Body};
        let mut rdb = wovra_store::RunnerDb::open(&crash_db_path, "runner-stop", Durability::Full).unwrap();
        rdb.step(RunnerInput::TrustHome { home_id: "home-1".into(), epoch: 1 << 32 }, 0).unwrap();
        rdb.step(
            RunnerInput::Message(Body::Lease(v1::Lease {
                r#ref: Some(v1::LeaseRef {
                    task: "t-crash".into(),
                    attempt: "t-crash/1.0.1".into(),
                    epoch: 1 << 32,
                    fence: 1,
                }),
                home_id: "home-1".into(),
                runner: "runner-stop".into(),
                ttl_ms: 45_000,
                session: "main".into(),
                input: String::new(),
                base: String::new(),
                first_input: 1,
                checkpoint: String::new(),
            })),
            10,
        )
        .unwrap();
        rdb.step(
            RunnerInput::Message(Body::LeaseAck(v1::LeaseAck {
                r#ref: Some(v1::LeaseRef {
                    task: "t-crash".into(),
                    attempt: "t-crash/1.0.1".into(),
                    epoch: 1 << 32,
                    fence: 1,
                }),
                phase: v1::LeasePhase::Claimed as i32,
                ttl_ms: 45_000,
                echo: 10,
            })),
            20,
        )
        .unwrap();
        rdb.step(RunnerInput::Launched { attempt: "t-crash/1.0.1".into() }, 30).unwrap();
    }
    let restarted = RunnerAgent::start(legacy_v1_runner_cfg(
        "runner-stop",
        r_id,
        crash_db_path.clone(),
        dir.path().join("rstop-work2"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec![],
            repo_baselines: vec![],
            models: vec![],
            isolation_level: IsolationLevel::Worktree,
            free_slots: 1,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: true,
            arbitrary_cli_allowed: true,
            healthy: true,
            ..Default::default()
        },
        iso,
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::new(AtomicUsize::new(0)),
            exit_delay_ms: 0,
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();
    let rdb_restarted = wovra_store::RunnerDb::open(&crash_db_path, "runner-stop", Durability::Full).unwrap();
    let run = rdb_restarted.state().runs.get("t-crash/1.0.1").unwrap();
    assert_eq!(
        run.evidence,
        Some(wovra_protocol::v1::ProcessEvidence::Indeterminate as i32),
        "restarted runner with active Running attempt must report Indeterminate, NEVER Gone!"
    );

    restarted.stop().await;
    srv.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn m3_verifier_disconnect_and_home_restart_reassigns_verifying_task() {
    // P0-5: Verifier #1 disconnects mid-verification -> Home persists assignment & reassigns
    // across disconnect and Home restart to independent Verifier #2!
    let dir = tempfile::tempdir().unwrap();
    let home_dir = dir.path().join("home");
    let sender_repo = dir.path().join("repo");
    let baseline = init_sample_git_repo(&sender_repo);

    let mut cfg = HomeServerConfig::local(&home_dir, "ws-ver");
    cfg.persist_ports = true;
    cfg.verification_timeout_ms = 600;
    cfg.tick_interval_ms = 50;
    let srv1 = HomeServer::start(cfg).await.unwrap();

    let exec_id = pair_device(&srv1, "r-exec", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let ver1_id = pair_device(&srv1, "r-ver1", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let ver2_id = pair_device(&srv1, "r-ver2", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);

    let r_exec = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-exec",
        exec_id,
        dir.path().join("re.db"),
        dir.path().join("re-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![baseline.clone()],
            models: vec!["gpt-5.4".into()],
            isolation_level: iso.isolation_level,
            free_slots: 1,
            on_ac_power: true,
            labels: vec!["exec-only".into()],
            residency: None,
            cost_tier: 1,
            verified_platform: true,
            arbitrary_cli_allowed: true,
            healthy: true,
            ..Default::default()
        },
        iso.clone(),
        Arc::new(GitBundleExecutor {
            sender_repo: sender_repo.clone(),
            baseline_commit: baseline.clone(),
            large_payload_pad: false,
            last_handoff: Arc::new(Mutex::new(None)),
            saw_payload: Arc::new(AtomicBool::new(false)),
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();

    // Start slow Verifier #1 (delays 3s so we can disconnect it while Verifying!).
    let r_ver1 = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-ver1",
        ver1_id,
        dir.path().join("rv1.db"),
        dir.path().join("rv1-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 1,
            on_ac_power: true,
            labels: vec!["ver".into()],
            residency: None,
            cost_tier: 1,
            verified_platform: true,
            arbitrary_cli_allowed: true,
            healthy: true,
            ..Default::default()
        },
        iso.clone(),
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::new(AtomicUsize::new(0)),
            exit_delay_ms: 0,
        }),
        Arc::new(IndependentBundleVerifier {
            baseline_repo: sender_repo.clone(),
            verified_bundle_bytes: Arc::new(Mutex::new(None)),
            delay_ms: 3_000,
        }),
    ))
    .await
    .unwrap();

    for _ in 0..30 {
        if srv1.runtime().list_runners().unwrap().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let sub = srv1
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "apply m3 handoff fix".into(),
            needs: vec!["exec-only".into()],
            pinned_runner: None,
            verifier_runner: None,
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: Some(baseline.clone()),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("sh check.sh".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    // Wait until task enters Verifying (assigned to slow r-ver1).
    for _ in 0..60 {
        let tasks = srv1.runtime().list_m3_tasks(Some("main")).unwrap();
        if tasks.iter().any(|t| t.task_id == sub.task_id && t.state == "verifying") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Stop Verifier #1 AND restart Home completely!
    r_ver1.stop().await;
    r_exec.stop().await;
    srv1.stop().await;

    let mut cfg2 = HomeServerConfig::local(&home_dir, "ws-ver");
    cfg2.persist_ports = true;
    cfg2.verification_timeout_ms = 600;
    cfg2.tick_interval_ms = 50;
    let srv2 = HomeServer::start(cfg2).await.unwrap();

    // Connect fresh independent Verifier #2 -> Home MUST recover the persisted Verifying
    // assignment from SQLite and dispatch to r-ver2 automatically!
    let r_ver2 = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-ver2",
        ver2_id,
        dir.path().join("rv2.db"),
        dir.path().join("rv2-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 1,
            on_ac_power: true,
            labels: vec!["ver".into()],
            residency: None,
            cost_tier: 1,
            verified_platform: true,
            arbitrary_cli_allowed: true,
            healthy: true,
            ..Default::default()
        },
        iso,
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::new(AtomicUsize::new(0)),
            exit_delay_ms: 0,
        }),
        Arc::new(IndependentBundleVerifier {
            baseline_repo: sender_repo.clone(),
            verified_bundle_bytes: Arc::new(Mutex::new(None)),
            delay_ms: 0,
        }),
    ))
    .await
    .unwrap();

    let mut succeeded = None;
    for _ in 0..80 {
        let tasks = srv2.runtime().list_m3_tasks(Some("main")).unwrap();
        if let Some(t) = tasks.into_iter().find(|x| x.task_id == sub.task_id)
            && t.state == "succeeded"
        {
            succeeded = Some(t);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let view = succeeded.expect("restarted Home must recover Verifying assignment and finish on r-ver2");
    assert_eq!(view.verifier_runner.as_deref(), Some("r-ver2"));
    assert_eq!(view.verification_status, "verified");

    r_ver2.stop().await;
    srv2.stop().await;
}

#[tokio::test]
async fn m3_resumable_chunked_upload_resumes_from_server_confirmed_offset() {
    // P1-10: Upload first 1 MiB chunk only -> query server offset -> verify received_through == 1 MiB ->
    // call upload_artifact_bytes -> completes without restarting from byte 0!
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(HomeServerConfig::local(dir.path().join("home"), "ws-res")).await.unwrap();
    let id = pair_device(&srv, "runner-up", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;

    let mut blob = Vec::with_capacity(1_500_000);
    for i in 0..1_500_000usize {
        blob.push(((i * 31 + 7) & 0xff) as u8);
    }
    let digest = hex(&sha256(&blob));

    // Send ONLY the first 1 MiB chunk manually using Content-Range so server stages 1_048_576 bytes.
    let first_chunk = &blob[..1_048_576];
    let first_sha = hex(&sha256(first_chunk));
    let tls_cfg =
        wovra_net::pki::mtls_client_config(&id.home_cert_fp, &id.client_cert_pem, &id.client_key_pem)
            .unwrap();
    let tcp = TcpStream::connect(&id.sync_addr).await.unwrap();
    let sni = server_name_for_addr(&id.sync_addr).unwrap();
    let mut tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
    let resp = wovra_net::http1::send_http_request(
        &mut tls,
        "PUT",
        &format!("/v1/objects/{digest}"),
        &id.sync_addr,
        &[
            ("Content-Type", "application/octet-stream"),
            ("X-Wovra-Session", "main"),
            ("Content-Range", "bytes 0-1048575/1500000"),
            ("X-Wovra-Chunk-Sha256", &first_sha),
        ],
        first_chunk,
        64 * 1024,
    )
    .await
    .unwrap();
    assert_eq!(resp.status, 202);

    // Query server-confirmed offset BEFORE resuming!
    let st = query_upload_status_mtls(&id, &digest, "main").await.unwrap();
    assert!(!st.complete);
    assert_eq!(st.received_through, 1_048_576);

    // Resume via upload_artifact_bytes (starts from 1_048_576, NOT 0!) and confirm completion.
    let uploaded = upload_artifact_bytes(&id, "main", &blob).await.unwrap();
    assert_eq!(uploaded, digest);
    let st_done = query_upload_status_mtls(&id, &digest, "main").await.unwrap();
    assert!(st_done.complete);
    assert_eq!(st_done.received_through, 1_500_000);

    // Also verify direct upload_object_chunked_from at exact offset works cleanly.
    let _ = upload_object_chunked_from(&id, b"tiny-extra", Some("main"), 0).await.unwrap();

    srv.stop().await;
}

#[test]
fn m3_unverified_platform_and_hardened_restricted_snapshot_and_scoped_git_staging() {
    // 1. Unverified platform MUST refuse arbitrary CLI execution.
    let unverified = probe_platform_isolation(IsolationLevel::Worktree, Some(false));
    assert!(!unverified.verified_platform);
    assert!(!unverified.arbitrary_cli_allowed);
    assert!(matches!(unverified.ensure_arbitrary_cli_allowed(), Err(RunnerError::UnverifiedPlatform(_))));

    // 2. P1-11: Restricted snapshot rejects intermediate directory symlinks escaping root_dir,
    //    excludes secrets, preserves exec bit, rejects case collision.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(root.join("run.sh"), "#!/bin/sh\necho ok\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(root.join(".env"), "API_KEY=super-secret-value\n").unwrap();
    fs::write(root.join("server.pem"), "PRIVATE KEY").unwrap();
    fs::write(root.join(".git/config"), "[core]").unwrap();
    let outside_dir = dir.path().join("outside-dir");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(outside_dir.join("leak.txt"), "leaked-via-intermediate-symlink").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_dir, root.join("linked_dir")).unwrap();

    let snap = create_restricted_snapshot(
        &root,
        &[
            "src/main.rs".into(),
            "run.sh".into(),
            ".env".into(),
            "server.pem".into(),
            ".git/config".into(),
            "linked_dir/leak.txt".into(),
            "../outside-dir/leak.txt".into(),
        ],
    )
    .unwrap();
    assert_eq!(snap.included_paths, vec!["run.sh", "src/main.rs"]);
    assert!(snap.omitted_items.iter().any(|s| s.contains("linked_dir/leak.txt")));
    assert!(!String::from_utf8_lossy(&snap.bytes).contains("leaked-via-intermediate-symlink"));
    assert!(!String::from_utf8_lossy(&snap.bytes).contains("super-secret-value"));

    let out_dir = dir.path().join("extracted");
    let extracted = extract_restricted_snapshot(&snap.bytes, &out_dir).unwrap();
    assert_eq!(extracted, vec!["run.sh", "src/main.rs"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(out_dir.join("run.sh")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    // Case-insensitive collision must be rejected.
    fs::write(root.join("src/App.rs"), "a").unwrap();
    fs::write(root.join("src/app.rs"), "b").unwrap();
    let col = create_restricted_snapshot(&root, &["src/App.rs".into(), "src/app.rs".into()]);
    assert!(matches!(col, Err(RunnerError::Snapshot(_))));

    // 3. P1-11: Scoped Git staging stages ONLY allowed_paths (disallowed.txt is excluded!).
    let repo = dir.path().join("scoped-git");
    let base = init_sample_git_repo(&repo);
    let scoped = create_git_bundle_from_worktree_scoped(
        &repo,
        &base,
        "att-scoped",
        "scoped commit",
        Some(&["allowed.txt".into()]),
        |iso| {
            fs::write(iso.join("allowed.txt"), "permitted\n")?;
            fs::write(iso.join("disallowed.txt"), "must-not-be-staged\n")?;
            Ok(())
        },
    )
    .unwrap();
    let check_dir = dir.path().join("check-scoped");
    let _ = git_safe(dir.path()).args(["clone", "--local"]).arg(&repo).arg(&check_dir).output().unwrap();
    let bfile = dir.path().join("scoped.bundle");
    fs::write(&bfile, &scoped.bundle_bytes).unwrap();
    let _ = git_safe(&check_dir).args(["fetch", "--no-tags"]).arg(&bfile).arg("HEAD").output().unwrap();
    let _ = git_safe(&check_dir).args(["checkout", "--detach", "FETCH_HEAD"]).output().unwrap();
    assert!(check_dir.join("allowed.txt").is_file());
    assert!(
        !check_dir.join("disallowed.txt").exists(),
        "scoped git staging must NOT include files outside allowed_paths"
    );
}

#[tokio::test]
async fn m3_atomic_restore_embedded_pki_origin_nested_closure_and_signed_mtls_seal() {
    // Tests P0-7, P0-8, and P1-9 together WITHOUT EVER manually copying `pki/`!
    let dir = tempfile::tempdir().unwrap();
    let old_home_dir = dir.path().join("old-home");
    let srv_old = HomeServer::start(local_home(&old_home_dir, "ws-bk")).await.unwrap();
    let old_admin = srv_old.runtime().issue_local_operator_identity().unwrap();
    let old_status = srv_old.runtime().status(true).unwrap();
    let old_home_id = old_status.home_id.clone();
    let old_home_epoch = old_status.home_epoch;

    // P1-9: Store a nested child object ONLY inside `objects/` (NOT directly in SQLite `object` table!)
    // and reference it from a typed `ObjectKind::ArtifactManifest` object!
    let child_bytes = b"nested-child-artifact-only-referenced-by-manifest";
    let child_sha = {
        let store = wovra_store::ObjectStore::open(old_home_dir.join("objects")).unwrap();
        store.put(child_bytes).unwrap()
    };
    let manifest_json = serde_json::json!({
        "task_id": "t-bk-nested",
        "attempt_id": "t-bk-nested/1.0.1",
        "bundle_or_patch_object": child_sha,
    })
    .to_string();
    let (_manifest_sha, _) = srv_old
        .runtime()
        .put_object_with_kind(manifest_json.as_bytes(), "main", ObjectKind::ArtifactManifest)
        .unwrap();
    // P1-9 positive control: a RawBlob log containing `{"sha256":"<nonexistent>"}` MUST NOT
    // break backup creation, restore verification, or ConfirmIsolation!
    let fake_ext_sha = "a".repeat(64);
    let log_with_fake_sha = serde_json::json!({
        "note": "external package checksum in ordinary log",
        "sha256": fake_ext_sha,
    })
    .to_string();
    let (_log_sha, _) = srv_old
        .runtime()
        .put_object_with_kind(log_with_fake_sha.as_bytes(), "main", ObjectKind::RawBlob)
        .unwrap();
    srv_old
        .runtime()
        .submit_as_operator(
            "t-bk-1",
            "main",
            &format!("before backup check external sha {{\"sha256\":\"{fake_ext_sha}\"}}"),
        )
        .unwrap();

    // 1. Create encrypted backup (automatically embeds Workspace CA `pki/` + recursive child object!).
    let backup_file = dir.path().join("daily.wovrabk");
    let passphrase = "Correct-Horse-Battery-Staple-2026!";
    let summary = srv_old.runtime().create_encrypted_backup(&backup_file, passphrase).unwrap();
    assert!(summary.object_count >= 2, "must capture both manifest and nested child object");
    let raw_backup = fs::read(&backup_file).unwrap();
    assert!(
        !raw_backup.windows(passphrase.len()).any(|w| w == passphrase.as_bytes()),
        "passphrase must never appear in backup file"
    );
    assert!(verify_encrypted_backup(&backup_file, "wrong-pass").is_err());

    let now = Now { mono_ms: 0, wall_ms: 1_750_000_000_000 };

    // 2. P0-7: Interrupted restore after DB write before objects MUST leave target absent (zero Active leak!).
    let crashed_target = dir.path().join("restored-crashed");
    let crash_err = restore_encrypted_backup_with_fault_for_test(
        &backup_file,
        passphrase,
        &crashed_target,
        "home-restored-crash",
        now,
        RestoreFaultForTest::FailAfterDbWriteBeforeObjects,
    );
    assert!(crash_err.is_err());
    assert!(
        !crashed_target.exists(),
        "interrupted restore MUST NOT leave target directory or Active DB behind"
    );

    // P0-7: Refuses overwriting an existing or in-use directory!
    assert!(
        restore_encrypted_backup(&backup_file, passphrase, &old_home_dir, "home-overwrite", now).is_err(),
        "restore must refuse to overwrite an existing/in-use Home directory"
    );

    // 3. P1-9: Restore intact -> delete ONLY the nested child object -> ConfirmIsolation MUST BE REJECTED!
    let nested_missing_dir = dir.path().join("restored-nested-missing");
    let (db1, _, v1) =
        restore_encrypted_backup(&backup_file, passphrase, &nested_missing_dir, "home-restored-1", now)
            .unwrap();
    drop(db1);
    assert!(v1.ok && v1.can_confirm_isolation && v1.pki_restored);
    // Delete ONLY the nested child object (NOT directly listed in `object` table!).
    let child_file = nested_missing_dir.join("objects").join(&child_sha[..2]).join(&child_sha);
    fs::remove_file(&child_file).unwrap();

    // Notice: NO manual `copy_dir_all("pki")`! `pki/` was restored directly from encrypted backup!
    let srv_missing = HomeServer::start(local_home(&nested_missing_dir, "ws-bk")).await.unwrap();
    assert_eq!(srv_missing.runtime().home_mode().unwrap(), HomeMode::RestoredReadOnly);
    let missing_admin = srv_missing.runtime().issue_local_operator_identity().unwrap();
    let missing_id = wovra_net::admin_home_status(&missing_admin).await.unwrap().restore_instance_id.unwrap();
    admin_record_isolation_proof(
        &missing_admin,
        &missing_id,
        &old_home_id,
        old_home_epoch,
        &IsolationProof::ExternalAttestation { operator_reason: "test missing child object".into() },
    )
    .await
    .unwrap();
    assert!(
        admin_reconcile_restored_state(
            &missing_admin,
            &missing_id,
            &RestoreReconcile { operator: "test operator".into(), ..Default::default() }
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("referenced objects"),
    );
    assert!(admin_activate_restored_home(&missing_admin, &missing_id, "test operator").await.is_err());
    assert_eq!(srv_missing.runtime().home_mode().unwrap(), HomeMode::RestoredReadOnly);
    srv_missing.stop().await;

    // 4. P0-8: Intact restore (ZERO manual `pki/` copy!) -> persists origin -> rejects wrong origin ->
    //    seals old Home over REAL mTLS `/v1/home/observe` -> activates new Home!
    let intact_dir = dir.path().join("restored-intact");
    let (db2, _, v2) =
        restore_encrypted_backup(&backup_file, passphrase, &intact_dir, "home-restored-2", now).unwrap();
    drop(db2);
    assert!(v2.ok && v2.can_confirm_isolation && v2.pki_restored);
    assert_eq!(v2.old_home_id.as_deref(), Some(old_home_id.as_str()));
    assert_eq!(v2.old_home_epoch, Some(old_home_epoch));

    let srv_new = HomeServer::start(local_home(&intact_dir, "ws-bk")).await.unwrap();
    let new_admin = srv_new.runtime().issue_local_operator_identity().unwrap();
    let new_status = srv_new.runtime().status(true).unwrap();
    assert_eq!(new_status.home_mode, "restored_read_only");
    assert_eq!(new_status.old_home_id.as_deref(), Some(old_home_id.as_str()));
    assert_eq!(new_status.old_home_epoch, Some(old_home_epoch));

    let instance = new_status.restore_instance_id.unwrap();
    let attestation = IsolationProof::ExternalAttestation { operator_reason: "isolated from network".into() };
    assert!(
        admin_record_isolation_proof(&new_admin, &instance, "wrong-home-id", old_home_epoch, &attestation)
            .await
            .is_err()
    );
    assert!(
        admin_record_isolation_proof(&new_admin, &instance, &old_home_id, old_home_epoch + 999, &attestation)
            .await
            .is_err()
    );
    assert!(admin_activate_restored_home(&new_admin, &instance, "test operator").await.is_err());
    assert_eq!(srv_new.runtime().home_mode().unwrap(), HomeMode::RestoredReadOnly);

    // Forged declaration from a rogue CA over REAL mTLS `/v1/home/observe` MUST return error & NOT seal old Home!
    let rogue_pki = HomePki::load_or_create(dir.path().join("rogue-pki"), "ws-bk", &[]).unwrap();
    let forged = rogue_pki.sign_home_declaration("home-restored-2", 99 << 32, "forged-inst").unwrap();
    assert!(observe_signed_home_over_mtls(&old_admin, &forged).await.is_err());
    assert_eq!(srv_old.runtime().home_mode().unwrap(), HomeMode::Active);

    // Authentic CA-signed declaration fetched over mTLS from srv_new permanently seals srv_old over mTLS
    // and returns a Workspace-CA-signed `SignedSealedReceipt` (P0-7)!
    let authentic = fetch_signed_home_declaration(&new_admin).await.unwrap();
    let (sealed_str, receipt_opt) = observe_signed_home_over_mtls(&old_admin, &authentic).await.unwrap();
    assert_eq!(sealed_str, "sealed");
    assert_eq!(srv_old.runtime().home_mode().unwrap(), HomeMode::Sealed);
    let sealed_receipt = receipt_opt.expect("old Home must return SignedSealedReceipt on sealing");

    verify_and_activate(&new_admin, &old_home_id, old_home_epoch, sealed_receipt).await;
    let proof_rec = srv_new
        .runtime()
        .isolation_proof()
        .unwrap()
        .expect("home_isolation_proof must be persisted after activation");
    assert_eq!(proof_rec.proof_kind, "sealed_receipt");
    assert_eq!(proof_rec.old_home_id, old_home_id);
    assert_eq!(proof_rec.old_home_epoch, old_home_epoch);

    srv_new.stop().await;
    srv_old.stop().await;
}

#[test]
fn m3_runner_db_duplicate_attempt_id_is_strictly_idempotent() {
    use wovra_core::runner::{RunnerInput, Stage};
    use wovra_protocol::v1::{self, envelope::Body};

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("runner.db");
    let mut db = wovra_store::RunnerDb::open(&db_path, "runner-idem", Durability::Full).unwrap();
    db.step(RunnerInput::TrustHome { home_id: "home-1".into(), epoch: 1 << 32 }, 0).unwrap();

    let lease = Body::Lease(v1::Lease {
        r#ref: Some(v1::LeaseRef {
            task: "t-dup".into(),
            attempt: "t-dup/1.0.1".into(),
            epoch: 1 << 32,
            fence: 1,
        }),
        home_id: "home-1".into(),
        runner: "runner-idem".into(),
        ttl_ms: 45_000,
        session: "main".into(),
        input: String::new(),
        base: String::new(),
        first_input: 1,
        checkpoint: String::new(),
    });

    let out1 = db.step(RunnerInput::Message(lease.clone()), 10).unwrap();
    assert_eq!(db.state().runs.get("t-dup/1.0.1").unwrap().stage, Stage::Claimed);
    assert!(out1.launch.is_empty());
    assert!(out1.send.iter().any(|b| matches!(b, Body::Claimed(_))));

    let ack = Body::LeaseAck(v1::LeaseAck {
        r#ref: Some(v1::LeaseRef {
            task: "t-dup".into(),
            attempt: "t-dup/1.0.1".into(),
            epoch: 1 << 32,
            fence: 1,
        }),
        phase: v1::LeasePhase::Claimed as i32,
        ttl_ms: 45_000,
        echo: 10,
    });
    let out_ack = db.step(RunnerInput::Message(ack), 20).unwrap();
    assert_eq!(out_ack.launch, vec!["t-dup/1.0.1"]);

    let out_dup = db.step(RunnerInput::Message(lease), 30).unwrap();
    assert!(out_dup.launch.is_empty(), "duplicate attempt_id must never relaunch");
    assert_eq!(db.state().runs.len(), 1);
    let _ = HomeDb::open(dir.path().join("unused-home"), Durability::Full);
}

// =================================================================================================
// Gate 3 Round 2 Regression Tests (P0-1 .. P0-7, P1-9 .. P1-11)
// =================================================================================================

#[cfg(unix)]
#[tokio::test]
async fn m3_non_admin_client_submit_freezes_input_and_corrupt_input_refuses_execution() {
    // P0-1 part A: An ordinary non-admin mobile/desktop client submits a text-only `Submit`
    // (empty `input`) over WSS `/v1/sync` -> Home atomically freezes an `M3TaskPayload` into
    // `Task.input` -> `Lease.input` -> Runner receives the frozen payload, executes, and
    // independent verifier succeeds!
    let dir = tempfile::tempdir().unwrap();
    let sender_repo = dir.path().join("repo");
    let baseline = init_sample_git_repo(&sender_repo);
    let srv = HomeServer::start(local_home(dir.path().join("home"), "ws-p01")).await.unwrap();

    let mobile_id =
        pair_device(&srv, "mobile-user", vec![Role::Read, Role::Submit], SessionAccessSpec::All).await;
    let exec_id =
        pair_device(&srv, "runner-exec", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let ver_id =
        pair_device(&srv, "runner-ver", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;

    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    let saw_payload = Arc::new(AtomicBool::new(false));
    let runner_exec = RunnerAgent::start(legacy_v1_runner_cfg(
        "runner-exec",
        exec_id,
        dir.path().join("re.db"),
        dir.path().join("re-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![baseline.clone()],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 2,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: true,
            can_verify: false,
            supported_engines: vec!["codex".into()],
            ..Default::default()
        },
        iso.clone(),
        Arc::new(GitBundleExecutor {
            sender_repo: sender_repo.clone(),
            baseline_commit: baseline.clone(),
            large_payload_pad: false,
            last_handoff: Arc::new(Mutex::new(None)),
            saw_payload: Arc::clone(&saw_payload),
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();

    let runner_ver = RunnerAgent::start(legacy_v1_runner_cfg(
        "runner-ver",
        ver_id,
        dir.path().join("rv.db"),
        dir.path().join("rv-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![baseline.clone()],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 0,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: false,
            can_verify: true,
            supported_engines: vec![],
            ..Default::default()
        },
        iso.clone(),
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::new(AtomicUsize::new(0)),
            exit_delay_ms: 0,
        }),
        Arc::new(IndependentBundleVerifier {
            baseline_repo: sender_repo.clone(),
            verified_bundle_bytes: Arc::new(Mutex::new(None)),
            delay_ms: 0,
        }),
    ))
    .await
    .unwrap();

    for _ in 0..40 {
        if srv.runtime().list_runners().unwrap().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    // Ordinary non-admin client sends text-only Submit (`input == ""`) over mTLS WSS `/v1/sync`!
    {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
        use wovra_protocol::{
            DEFAULT_MAX_FRAME, KNOWN_FEATURES, PROTOCOL_VERSION, encode, envelope, freeze_command,
            v1::{self, command::Kind, envelope::Body},
        };

        let tls_cfg = wovra_net::pki::mtls_client_config(
            &mobile_id.home_cert_fp,
            &mobile_id.client_cert_pem,
            &mobile_id.client_key_pem,
        )
        .unwrap();
        let tcp = TcpStream::connect(&mobile_id.sync_addr).await.unwrap();
        let sni = server_name_for_addr(&mobile_id.sync_addr).unwrap();
        let tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
        let req = format!("wss://{}/v1/sync", mobile_id.sync_addr).into_client_request().unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();

        let hello = envelope(
            &mobile_id.workspace,
            "m-h",
            Body::Hello(v1::Hello {
                versions: vec![PROTOCOL_VERSION],
                features: KNOWN_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
                max_frame_bytes: DEFAULT_MAX_FRAME as u32,
                known_home: None,
                cursors: Default::default(),
            }),
        );
        ws.send(WsMessage::Binary(encode(&hello).unwrap().into())).await.unwrap();
        let _ = ws.next().await;

        let cmd = freeze_command(
            "mob-cmd-1",
            Kind::Submit(v1::Submit {
                task: "t-mobile-plain".into(),
                session: "main".into(),
                text: "apply m3 handoff fix".into(),
                input: String::new(), // EMPTY input — Home MUST synthesize frozen M3TaskPayload!
                base: baseline.clone(),
                needs: vec![],
                pinned_runner: String::new(),
                budget_units: 1,
                retry_safe: false,
            }),
        )
        .unwrap();
        let env = envelope(&mobile_id.workspace, "m-sub", Body::Command(cmd));
        ws.send(WsMessage::Binary(encode(&env).unwrap().into())).await.unwrap();
        let _ = ws.next().await;
    }

    let mut succeeded = false;
    for _ in 0..100 {
        let tasks = srv.runtime().list_m3_tasks(Some("main")).unwrap();
        if let Some(t) = tasks.iter().find(|x| x.task_id == "t-mobile-plain")
            && t.state == "succeeded"
            && t.verification_status == "verified"
        {
            succeeded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        succeeded && saw_payload.load(Ordering::SeqCst),
        "non-admin Submit must deliver frozen M3TaskPayload and complete verification"
    );

    // P0-1 part B: Corrupt / undecodable `Lease.input` object MUST cause Runner to refuse execution
    // (NEVER swallow decode failure into `None` and fall back to local HEAD)!
    let corrupt_exec_launched = Arc::new(AtomicUsize::new(0));
    let exec2_id =
        pair_device(&srv, "runner-corrupt-check", vec![Role::Read, Role::Execute], SessionAccessSpec::All)
            .await;
    let runner_corrupt = RunnerAgent::start(legacy_v1_runner_cfg(
        "runner-corrupt-check",
        exec2_id,
        dir.path().join("rc.db"),
        dir.path().join("rc-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 1,
            on_ac_power: true,
            labels: vec!["corrupt-target".into()],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: true,
            can_verify: false,
            supported_engines: vec!["codex".into()],
            ..Default::default()
        },
        iso,
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::clone(&corrupt_exec_launched),
            exit_delay_ms: 0,
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();

    for _ in 0..30 {
        if srv
            .runtime()
            .list_runners()
            .unwrap()
            .iter()
            .any(|r| r.device_id == "runner-corrupt-check" && r.online)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    // Store NON-JSON corrupt bytes as `input` object and submit directly via WSS.
    let (bad_input_sha, _) = srv
        .runtime()
        .put_object_with_kind(b"<<<NOT-VALID-M3TASKPAYLOAD-JSON>>>", "main", ObjectKind::M3TaskPayload)
        .unwrap();
    {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
        use wovra_protocol::{
            DEFAULT_MAX_FRAME, KNOWN_FEATURES, PROTOCOL_VERSION, encode, envelope, freeze_command,
            v1::{self, command::Kind, envelope::Body},
        };
        let tls_cfg = wovra_net::pki::mtls_client_config(
            &mobile_id.home_cert_fp,
            &mobile_id.client_cert_pem,
            &mobile_id.client_key_pem,
        )
        .unwrap();
        let tcp = TcpStream::connect(&mobile_id.sync_addr).await.unwrap();
        let sni = server_name_for_addr(&mobile_id.sync_addr).unwrap();
        let tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
        let req = format!("wss://{}/v1/sync", mobile_id.sync_addr).into_client_request().unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
        let hello = envelope(
            &mobile_id.workspace,
            "m-h2",
            Body::Hello(v1::Hello {
                versions: vec![PROTOCOL_VERSION],
                features: KNOWN_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
                max_frame_bytes: DEFAULT_MAX_FRAME as u32,
                known_home: None,
                cursors: Default::default(),
            }),
        );
        ws.send(WsMessage::Binary(encode(&hello).unwrap().into())).await.unwrap();
        let _ = ws.next().await;

        let cmd = freeze_command(
            "mob-cmd-corrupt",
            Kind::Submit(v1::Submit {
                task: "t-corrupt-input".into(),
                session: "main".into(),
                text: "should refuse".into(),
                input: bad_input_sha,
                base: baseline,
                needs: vec!["corrupt-target".into()],
                pinned_runner: "runner-corrupt-check".into(),
                budget_units: 1,
                retry_safe: false,
            }),
        )
        .unwrap();
        let env = envelope(&mobile_id.workspace, "m-sub2", Body::Command(cmd));
        ws.send(WsMessage::Binary(encode(&env).unwrap().into())).await.unwrap();
        let _ = ws.next().await;
    }

    tokio::time::sleep(Duration::from_millis(450)).await;
    assert_eq!(
        corrupt_exec_launched.load(Ordering::SeqCst),
        0,
        "corrupt M3TaskPayload MUST refuse execution and NEVER fall back to payload=None / local HEAD!"
    );

    runner_corrupt.stop().await;
    runner_exec.stop().await;
    runner_ver.stop().await;
    srv.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn m3_engine_routing_dispatches_exact_adapter_and_verifier_only_never_executes() {
    // P0-2: Pure verifier-only runner (`can_execute = false`) MUST NEVER receive untagged execution
    // tasks; tasks specifying `engine = "claude"` vs `engine = "codex"` MUST route strictly to
    // runners supporting that exact engine!
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(HomeServerConfig::local(dir.path().join("home"), "ws-eng")).await.unwrap();

    let ver_only_id =
        pair_device(&srv, "r-ver-only", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let claude_id =
        pair_device(&srv, "r-claude", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);

    let ver_launches = Arc::new(AtomicUsize::new(0));
    let claude_launches = Arc::new(AtomicUsize::new(0));

    let r_ver_only = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-ver-only",
        ver_only_id,
        dir.path().join("rvo.db"),
        dir.path().join("rvo-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 0,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: false,
            can_verify: true,
            supported_engines: vec![],
            ..Default::default()
        },
        iso.clone(),
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::clone(&ver_launches),
            exit_delay_ms: 0,
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();

    let r_claude = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-claude",
        claude_id,
        dir.path().join("rcl.db"),
        dir.path().join("rcl-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![],
            models: vec!["claude-sonnet-4".into()],
            isolation_level: iso.isolation_level,
            free_slots: 2,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: true,
            can_verify: false,
            supported_engines: vec!["claude".into()],
            ..Default::default()
        },
        iso,
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::clone(&claude_launches),
            exit_delay_ms: 0,
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();

    for _ in 0..30 {
        if srv.runtime().list_runners().unwrap().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    // 1. Submit untagged `engine = "codex"` task -> MUST WAIT (neither verifier-only nor claude-only may run it!).
    let codex_sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "run codex".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: None,
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: None,
            repo_baseline: None,
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: None,
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();
    assert_eq!(codex_sub.assigned_runner, None);
    assert_eq!(codex_sub.state, "queued");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(ver_launches.load(Ordering::SeqCst), 0, "verifier-only runner must NEVER execute");
    assert_eq!(claude_launches.load(Ordering::SeqCst), 0, "claude-only runner must NEVER execute codex task");

    // 2. Submit `engine = "claude"` task -> routes strictly to `r-claude`!
    let claude_sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "run claude".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: None,
            engine: "claude".into(),
            required_model: Some("claude-sonnet-4".into()),
            residency: None,
            min_isolation_level: None,
            repo_baseline: None,
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: None,
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();
    assert_eq!(claude_sub.assigned_runner.as_deref(), Some("r-claude"));
    for _ in 0..30 {
        if claude_launches.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert_eq!(claude_launches.load(Ordering::SeqCst), 1);
    assert_eq!(ver_launches.load(Ordering::SeqCst), 0);

    r_ver_only.stop().await;
    r_claude.stop().await;
    srv.stop().await;
}

#[cfg(unix)]
#[test]
fn m3_sandbox_boundary_blocks_sibling_dir_and_user_home_while_allowing_workdir() {
    // P0-3: Verify production OS sandbox:
    // 1. Clears host env (arbitrary host env vars are absent; HOME/TMPDIR point to private scratch).
    // 2. Blocks reading a non-sensitive boundary marker file in a sibling task directory.
    // 3. Blocks reading a non-sensitive boundary marker file in the user's real `$HOME` (if writable).
    // 4. Allows reading/writing inside the attempt's own `work_dir` and private `$TMPDIR`.
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    assert!(
        iso.verified_platform && iso.isolation_level == IsolationLevel::WorkspaceSandbox,
        "host sandbox self-test must pass: {:?}",
        iso.probe_notes
    );

    let root = tempfile::tempdir().unwrap();
    let work_dir = root.path().join("attempt-a");
    let sibling_dir = root.path().join("attempt-b-sibling");
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&sibling_dir).unwrap();

    let work_marker = work_dir.join("allowed.txt");
    let sibling_marker = sibling_dir.join("sibling-boundary-marker.txt");
    fs::write(&work_marker, "ALLOWED-WORK-CONTENT\n").unwrap();
    fs::write(&sibling_marker, "SIBLING-BOUNDARY-MARKER-42\n").unwrap();

    // 1. Reading own workdir & writing private TMPDIR succeed.
    let ok_out = run_sandboxed_command(
        &work_dir,
        "/bin/sh",
        &["-c", "cat allowed.txt && echo tmp-ok > \"$TMPDIR/scratch.txt\" && cat \"$TMPDIR/scratch.txt\""],
        &iso,
    )
    .unwrap();
    assert!(
        ok_out.status.success(),
        "own workdir/TMPDIR access failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&ok_out.stdout);
    assert!(stdout.contains("ALLOWED-WORK-CONTENT"));
    assert!(stdout.contains("tmp-ok"));

    // 2. Host environment is cleared (`HOME` is NOT the user's real home!).
    let env_out = run_sandboxed_command(&work_dir, "/bin/sh", &["-c", "echo \"HOME=$HOME\""], &iso).unwrap();
    assert!(env_out.status.success());
    let sandbox_home = String::from_utf8_lossy(&env_out.stdout).trim().to_owned();
    if let Ok(real_home) = std::env::var("HOME") {
        assert_ne!(
            sandbox_home,
            format!("HOME={real_home}"),
            "sandbox must inject a private HOME instead of host HOME"
        );
    }

    // 3. Reading sibling task directory marker MUST BE DENIED!
    let sib_out =
        run_sandboxed_command(&work_dir, "/bin/cat", &[sibling_marker.to_str().unwrap()], &iso).unwrap();
    assert!(!sib_out.status.success(), "sandbox MUST deny reading sibling task directory marker!");
    assert!(!String::from_utf8_lossy(&sib_out.stdout).contains("SIBLING-BOUNDARY-MARKER-42"));

    // 4. Reading a non-sensitive temporary boundary marker under real `$HOME` MUST BE DENIED!
    if let Ok(real_home) = std::env::var("HOME") {
        let home_marker =
            PathBuf::from(&real_home).join(format!(".wovra-sandbox-boundary-marker-{}", std::process::id()));
        if fs::write(&home_marker, "HOME-BOUNDARY-MARKER-99\n").is_ok() {
            let home_out =
                run_sandboxed_command(&work_dir, "/bin/cat", &[home_marker.to_str().unwrap()], &iso).unwrap();
            let _ = fs::remove_file(&home_marker);
            assert!(!home_out.status.success(), "sandbox MUST deny reading user's real $HOME!");
            assert!(!String::from_utf8_lossy(&home_out.stdout).contains("HOME-BOUNDARY-MARKER-99"));
        }
    }
}

/// Real non-cooperative long-running child process executor (spawns actual `/bin/sleep 30`
/// via `run_sandboxed_command_async` — does NOT cooperate with cancel_rx!) for P0-4!
struct RealBlockingSleepExecutor {
    started: Arc<AtomicBool>,
    uploaded: Arc<AtomicBool>,
    child_exited: Arc<AtomicBool>,
}

impl TaskExecutor for RealBlockingSleepExecutor {
    fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<Result<TaskExecutionOutput>> {
        let started = Arc::clone(&self.started);
        let uploaded = Arc::clone(&self.uploaded);
        let child_exited = Arc::clone(&self.child_exited);
        Box::pin(async move {
            started.store(true, Ordering::SeqCst);
            let res = run_sandboxed_command_async(
                &ctx.work_dir,
                "/bin/sleep",
                &["30"],
                &ctx.isolation,
                ctx.cancel_rx.clone(),
                ctx.stop_deadline_rx.clone(),
            )
            .await;
            child_exited.store(true, Ordering::SeqCst);
            match res {
                Ok(_) => {
                    uploaded.store(true, Ordering::SeqCst);
                    Err(RunnerError::Invalid("sleep should have been killed".into()))
                }
                Err(e) => Err(e),
            }
        })
    }
}

#[cfg(unix)]
#[tokio::test]
async fn m3_real_long_running_child_process_killed_on_stopline_without_upload() {
    // P0-4: Spawn a real non-cooperative `/bin/sleep 30` child process -> sever link ->
    // independent stop-line watchdog kills the process group, reaps it, uploads ZERO artifacts,
    // and ONLY THEN records `Stopped`!
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = HomeServerConfig::local(dir.path().join("home"), "ws-kill");
    cfg.heartbeat_timeout_ms = 500;
    cfg.lease_ttl_ms = 700;
    cfg.tick_interval_ms = 40;
    let srv = HomeServer::start(cfg).await.unwrap();

    let r_id = pair_device(&srv, "r-kill", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    let started = Arc::new(AtomicBool::new(false));
    let uploaded = Arc::new(AtomicBool::new(false));
    let child_exited = Arc::new(AtomicBool::new(false));
    let rdb_path = dir.path().join("rkill.db");

    let mut rcfg = legacy_v1_runner_cfg(
        "r-kill",
        r_id,
        rdb_path.clone(),
        dir.path().join("rkill-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 1,
            on_ac_power: true,
            labels: vec!["sleep-node".into()],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            ..Default::default()
        },
        iso,
        Arc::new(RealBlockingSleepExecutor {
            started: Arc::clone(&started),
            uploaded: Arc::clone(&uploaded),
            child_exited: Arc::clone(&child_exited),
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    );
    rcfg.heartbeat_interval = Duration::from_millis(120);
    rcfg.lease_renew_interval = Duration::from_millis(250);
    rcfg.tick_interval = Duration::from_millis(40);
    let runner = RunnerAgent::start(rcfg).await.unwrap();

    for _ in 0..30 {
        if srv.runtime().list_runners().unwrap().iter().any(|r| r.online) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let _sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "sleep 30".into(),
            needs: vec!["sleep-node".into()],
            pinned_runner: None,
            verifier_runner: None,
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: None,
            repo_baseline: None,
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: None,
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    for _ in 0..40 {
        if started.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(started.load(Ordering::SeqCst), "sleep child process must start");

    // Disconnect and hold reconnect so conservative stop-line expires well before 30s!
    let t0 = std::time::Instant::now();
    runner.simulate_disconnect_for_test();
    for _ in 0..80 {
        if child_exited.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        child_exited.load(Ordering::SeqCst),
        "real /bin/sleep 30 child process must be killed by stop-line watchdog!"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "watchdog must kill child promptly at stop-line (elapsed {:?})",
        t0.elapsed()
    );
    assert!(!uploaded.load(Ordering::SeqCst), "killed attempt must NEVER upload artifacts");

    tokio::time::sleep(Duration::from_millis(120)).await;
    let rdb = wovra_store::RunnerDb::open(&rdb_path, "r-kill", Durability::Full).unwrap();
    assert!(
        rdb.state()
            .runs
            .values()
            .any(|r| r.evidence == Some(wovra_protocol::v1::ProcessEvidence::Stopped as i32)),
        "RunnerDb must record Stopped AFTER child process is killed and reaped"
    );

    runner.stop().await;
    srv.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn m3_tampered_manifest_rejected_and_lost_verify_ack_converges_idempotently() {
    // P0-5:
    // 1. Executor tampers with `baseline_commit` in ArtifactManifest -> verifier checking frozen
    //    `expected_baseline_commit` rejects it (`passed == false`)!
    // 2. Valid verification commits atomically with `m3_verify_receipt` in SQLite; resending the
    //    exact same `VerifyReport` (simulating lost `VerifyReportAck`) returns idempotent
    //    `VerifyReportAck { accepted: true }` without error!
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let baseline = init_sample_git_repo(&repo);
    let srv = HomeServer::start(HomeServerConfig::local(dir.path().join("home"), "ws-p05")).await.unwrap();

    let exec_id = pair_device(&srv, "r-exec", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let ver_id = pair_device(&srv, "r-ver", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);

    // Executor that produces a valid bundle but tampers with `baseline_commit` in manifest when requested!
    struct TamperingExecutor {
        repo: PathBuf,
        baseline: String,
        tamper_baseline: bool,
    }
    impl TaskExecutor for TamperingExecutor {
        fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<Result<TaskExecutionOutput>> {
            let repo = self.repo.clone();
            let baseline = self.baseline.clone();
            let tamper = self.tamper_baseline;
            Box::pin(async move {
                let handoff = create_git_bundle_from_worktree(
                    &repo,
                    &baseline,
                    &ctx.attempt_id,
                    "p05 edit",
                    |iso_dir| fs::write(iso_dir.join("hello.txt"), "baseline-v1\nm3-verified-change\n"),
                )?;
                let bundle_sha =
                    upload_artifact_bytes(&ctx.identity, &ctx.session, &handoff.bundle_bytes).await?;
                let log_sha = upload_artifact_bytes(&ctx.identity, &ctx.session, b"ok").await?;
                Ok(TaskExecutionOutput {
                    manifest: ArtifactManifest {
                        task_id: ctx.task_id,
                        attempt_id: ctx.attempt_id,
                        baseline_commit: if tamper { "f".repeat(40) } else { baseline },
                        result_commit_or_patch: handoff.result_commit,
                        toolchain: "git".into(),
                        test_cmd: "sh check.sh".into(),
                        test_exit_code: 0,
                        log_object: log_sha,
                        bundle_or_patch_object: bundle_sha,
                        omitted_items: vec![],
                        handoff_kind: HandoffKind::GitBundle,
                    },
                    cost_units: 1,
                })
            })
        }
    }

    // Strict verifier enforcing Home's frozen `expected_baseline_commit` and `expected_verify_cmd`!
    type CapturedVerifyReport = (String, String, u64, String, String, String, String);
    struct StrictConstraintVerifier {
        repo: PathBuf,
        last_report: Arc<Mutex<Option<CapturedVerifyReport>>>,
    }
    impl TaskVerifier for StrictConstraintVerifier {
        fn verify(&self, ctx: TaskVerificationContext) -> BoxFuture<Result<TaskVerificationOutput>> {
            let repo = self.repo.clone();
            let last_report = Arc::clone(&self.last_report);
            Box::pin(async move {
                if let Some(ref exp_base) = ctx.expected_baseline_commit
                    && ctx.manifest.baseline_commit != *exp_base
                {
                    return Ok(TaskVerificationOutput {
                        passed: false,
                        exit_code: 1,
                        log_object: None,
                        result_commit_or_patch: String::new(),
                        summary: "tampered baseline_commit rejected against frozen constraint".into(),
                    });
                }
                let staging = ctx.work_dir.join("vs");
                let bytes = download_artifact_bytes(
                    &ctx.identity,
                    &ctx.session,
                    &ctx.manifest.bundle_or_patch_object,
                    &staging,
                )
                .await?;
                let res = verify_git_bundle_in_isolated_repo(
                    &repo,
                    &ctx.manifest.baseline_commit,
                    &bytes,
                    &ctx.manifest.test_cmd,
                    &ctx.isolation,
                )?;
                let log_sha = upload_artifact_bytes(&ctx.identity, &ctx.session, &res.log_bytes).await?;
                *last_report.lock().unwrap() = Some((
                    ctx.task_id,
                    ctx.attempt_id,
                    ctx.rev,
                    ctx.assignment_id,
                    ctx.manifest_digest,
                    res.result_commit.clone(),
                    log_sha.clone(),
                ));
                Ok(TaskVerificationOutput {
                    passed: res.passed,
                    exit_code: res.exit_code,
                    log_object: Some(log_sha),
                    result_commit_or_patch: res.result_commit,
                    summary: "verified ok".into(),
                })
            })
        }
    }

    let last_report = Arc::new(Mutex::new(None));
    let r_ver = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-ver",
        ver_id.clone(),
        dir.path().join("rv.db"),
        dir.path().join("rv-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![baseline.clone()],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 0,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: false,
            can_verify: true,
            supported_engines: vec![],
            ..Default::default()
        },
        iso.clone(),
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::new(AtomicUsize::new(0)),
            exit_delay_ms: 0,
        }),
        Arc::new(StrictConstraintVerifier { repo: repo.clone(), last_report: Arc::clone(&last_report) }),
    ))
    .await
    .unwrap();

    // Part 1: Tampered baseline_commit MUST fail verification!
    let r_bad = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-exec",
        exec_id.clone(),
        dir.path().join("re-bad.db"),
        dir.path().join("re-bad-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![baseline.clone()],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 1,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            ..Default::default()
        },
        iso.clone(),
        Arc::new(TamperingExecutor { repo: repo.clone(), baseline: baseline.clone(), tamper_baseline: true }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();

    for _ in 0..30 {
        if srv.runtime().list_runners().unwrap().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let sub_bad = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "tamper test".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: Some("r-ver".into()),
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: Some(baseline.clone()),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("sh check.sh".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    let mut bad_failed = false;
    for _ in 0..80 {
        let tasks = srv.runtime().list_m3_tasks(Some("main")).unwrap();
        if let Some(t) = tasks.iter().find(|x| x.task_id == sub_bad.task_id)
            && t.state == "failed"
            && t.verification_status == "failed"
        {
            bad_failed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(bad_failed, "tampered baseline_commit in manifest MUST fail verification!");
    r_bad.stop().await;

    // Part 2: Honest execution -> commits atomic `m3_verify_receipt` -> re-sending exact same
    // VerifyReport over `/v1/runner` converges idempotently with `VerifyReportAck { accepted: true }`!
    let r_good = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-exec",
        exec_id,
        dir.path().join("re-good.db"),
        dir.path().join("re-good-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![baseline.clone()],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 1,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            ..Default::default()
        },
        iso,
        Arc::new(TamperingExecutor {
            repo: repo.clone(),
            baseline: baseline.clone(),
            tamper_baseline: false,
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();

    let sub_ok = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "honest test".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: Some("r-ver".into()),
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: Some(baseline),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("sh check.sh".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    for _ in 0..80 {
        let tasks = srv.runtime().list_m3_tasks(Some("main")).unwrap();
        if let Some(t) = tasks.iter().find(|x| x.task_id == sub_ok.task_id)
            && t.state == "succeeded"
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let (tid, aid, rev, asg_id, mdig, commit, log_sha) =
        last_report.lock().unwrap().clone().expect("verifier must have captured committed report");
    let receipt = srv
        .runtime()
        .verify_receipt(&tid, &aid, "r-ver")
        .unwrap()
        .expect("m3_verify_receipt must be atomically persisted in HomeDb");
    assert!(receipt.0);
    assert!(receipt.1.contains(&log_sha));

    // Simulate lost VerifyReportAck: reconnect as `r-ver` and re-send the exact same VerifyReport!
    {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
        use wovra_net::RunnerControlFrame;
        let tls_cfg = wovra_net::pki::mtls_client_config(
            &ver_id.home_cert_fp,
            &ver_id.client_cert_pem,
            &ver_id.client_key_pem,
        )
        .unwrap();
        let tcp = TcpStream::connect(&ver_id.sync_addr).await.unwrap();
        let sni = server_name_for_addr(&ver_id.sync_addr).unwrap();
        let tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
        let req = format!("wss://{}/v1/runner", ver_id.sync_addr).into_client_request().unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
        say_hello(&mut ws, &ver_id.workspace).await;
        let dup_report = RunnerControlFrame::VerifyReport {
            task_id: tid.clone(),
            attempt_id: aid.clone(),
            rev,
            assignment_id: asg_id.clone(),
            manifest_digest: mdig,
            result_commit_or_patch: commit,
            passed: true,
            exit_code: 0,
            log_object: Some(log_sha),
            summary: "resend after lost ack".into(),
        };
        ws.send(WsMessage::Text(serde_json::to_string(&dup_report).unwrap().into())).await.unwrap();
        let mut got_idempotent_ack = false;
        for _ in 0..5 {
            if let Ok(Some(Ok(WsMessage::Text(txt)))) =
                tokio::time::timeout(Duration::from_secs(2), ws.next()).await
                && let Ok(RunnerControlFrame::VerifyReportAck {
                    task_id,
                    attempt_id,
                    assignment_id,
                    accepted,
                    ..
                }) = serde_json::from_str::<RunnerControlFrame>(txt.as_str())
                && task_id == tid
                && attempt_id == aid
                && assignment_id == asg_id
                && accepted
            {
                got_idempotent_ack = true;
                break;
            }
        }
        assert!(
            got_idempotent_ack,
            "resending already-committed VerifyReport after lost ACK MUST return idempotent VerifyReportAck(accepted=true)"
        );
    }

    r_good.stop().await;
    r_ver.stop().await;
    srv.stop().await;
}

#[test]
fn m3_concurrent_same_baseline_cas_publish_and_mismatched_candidate_rejected() {
    // P0-6:
    // 1. Mismatched `expected_candidate_sha` MUST be rejected!
    // 2. Two concurrent threads publishing from the same baseline onto the same review branch
    //    race through single atomic `git update-ref --stdin` -> strictly 1 succeeds, 1 fails with CasConflict!
    // 3. Advancing `main` causes atomic `verify refs/heads/main <old>` to abort cleanly!
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let baseline = init_sample_git_repo(&repo);

    let h1 = create_git_bundle_from_worktree(&repo, &baseline, "att-1", "c1", |iso| {
        fs::write(iso.join("hello.txt"), "hello world\nbranch-one\n")
    })
    .unwrap();
    let h2 = create_git_bundle_from_worktree(&repo, &baseline, "att-2", "c2", |iso| {
        fs::write(iso.join("hello.txt"), "hello world\nbranch-two\n")
    })
    .unwrap();

    // 1. Wrong `expected_candidate_sha` MUST be rejected!
    let wrong_sha = "1".repeat(40);
    let mismatch =
        safe_cas_publish_bundle(&repo, "main", "wovra/m3-mismatch", &baseline, &wrong_sha, &h1.bundle_bytes);
    assert!(matches!(mismatch, Err(RunnerError::CasConflict(_))));

    // 2. Two concurrent threads racing on the exact same review branch!
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let r_a = repo.clone();
    let b_a = baseline.clone();
    let c_a = h1.result_commit.clone();
    let bytes_a = h1.bundle_bytes.clone();
    let bar_a = Arc::clone(&barrier);
    let t1 = std::thread::spawn(move || {
        bar_a.wait();
        safe_cas_publish_bundle(&r_a, "main", "wovra/m3-race", &b_a, &c_a, &bytes_a)
    });

    let r_b = repo.clone();
    let b_b = baseline.clone();
    let c_b = h2.result_commit.clone();
    let bytes_b = h2.bundle_bytes.clone();
    let bar_b = Arc::clone(&barrier);
    let t2 = std::thread::spawn(move || {
        bar_b.wait();
        safe_cas_publish_bundle(&r_b, "main", "wovra/m3-race", &b_b, &c_b, &bytes_b)
    });

    let res1 = t1.join().unwrap();
    let res2 = t2.join().unwrap();
    let ok_count = usize::from(res1.is_ok()) + usize::from(res2.is_ok());
    let err_count = usize::from(res1.is_err()) + usize::from(res2.is_err());
    assert_eq!(ok_count, 1, "strictly one concurrent CAS publisher must succeed");
    assert_eq!(err_count, 1, "strictly one concurrent CAS publisher must fail with CasConflict");

    // 3. Advance `main` -> publishing a new branch against old `baseline` MUST atomically abort!
    fs::write(repo.join("advance.txt"), "moved main\n").unwrap();
    assert!(git_safe(&repo).args(["add", "advance.txt"]).status().unwrap().success());
    assert!(git_safe(&repo).args(["commit", "-m", "advance main"]).status().unwrap().success());
    let moved_err = safe_cas_publish_bundle(
        &repo,
        "main",
        "wovra/m3-after-move",
        &baseline,
        &h1.result_commit,
        &h1.bundle_bytes,
    );
    assert!(matches!(moved_err, Err(RunnerError::CasConflict(_))));
    // Confirm the aborted review branch was NOT created and no `refs/wovra-staging/*` leaked!
    let refs_out = git_safe(&repo).args(["for-each-ref", "--format=%(refname)"]).output().unwrap();
    let refs_str = String::from_utf8_lossy(&refs_out.stdout);
    assert!(!refs_str.contains("refs/heads/wovra/m3-after-move"));
    assert!(!refs_str.contains("refs/wovra-staging/"));
}

#[tokio::test]
async fn m3_mid_upload_network_drop_preserves_pending_and_resumes_from_server_offset() {
    // P1-10: Upload chunk 1 (1 MiB) -> stop Home mid-upload (real network outage on chunk 2!) ->
    // start `upload_artifact_with_resume_retry` which persists `.pending`, retries during outage,
    // restarts Home on the same persisted ports -> automatically queries `/upload-status` offset
    // (`1_048_576`) and finishes uploading cleanly!
    let dir = tempfile::tempdir().unwrap();
    let home_dir = dir.path().join("home");
    let mut cfg = HomeServerConfig::local(&home_dir, "ws-p110");
    cfg.persist_ports = true;
    let srv1 = HomeServer::start(cfg).await.unwrap();
    let id = pair_device(&srv1, "r-up", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;

    let mut blob = Vec::with_capacity(1_400_000);
    for i in 0..1_400_000usize {
        blob.push(((i * 17 + 3) & 0xff) as u8);
    }
    let digest = hex(&sha256(&blob));

    // Send chunk 1 (1 MiB) so server persists partial upload at offset 1_048_576.
    let chunk1 = &blob[..1_048_576];
    let chunk1_sha = hex(&sha256(chunk1));
    let tls_cfg =
        wovra_net::pki::mtls_client_config(&id.home_cert_fp, &id.client_cert_pem, &id.client_key_pem)
            .unwrap();
    let tcp = TcpStream::connect(&id.sync_addr).await.unwrap();
    let sni = server_name_for_addr(&id.sync_addr).unwrap();
    let mut tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
    let resp = wovra_net::http1::send_http_request(
        &mut tls,
        "PUT",
        &format!("/v1/objects/{digest}"),
        &id.sync_addr,
        &[
            ("Content-Type", "application/octet-stream"),
            ("X-Wovra-Session", "main"),
            ("Content-Range", &format!("bytes 0-1048575/{}", blob.len())),
            ("X-Wovra-Chunk-Sha256", &chunk1_sha),
        ],
        chunk1,
        64 * 1024,
    )
    .await
    .unwrap();
    assert_eq!(resp.status, 202);
    drop(tls);

    // Cut the network by stopping Home right before chunk 2!
    srv1.stop().await;

    let pending_dir = dir.path().join("pending-uploads");
    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let (_dl_tx, dl_rx) =
        tokio::sync::watch::channel(Some(std::time::Instant::now() + Duration::from_secs(15)));
    let id_up = id.clone();
    let blob_up = blob.clone();
    let pdir_up = pending_dir.clone();
    let upload_task = tokio::spawn(async move {
        let freeze = FreezeGate::default();
        upload_artifact_with_resume_retry(
            &id_up, "main", &blob_up, &pdir_up, "bundle", &cancel_rx, &dl_rx, &freeze,
        )
        .await
    });

    // While Home is down, verify `.pending` artifact is durably preserved on disk!
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        pending_dir.join(format!("bundle-{digest}.pending")).is_file(),
        "pending artifact must be preserved on disk during network outage"
    );

    // Restore network by restarting Home on the exact same persisted ports!
    let mut cfg2 = HomeServerConfig::local(&home_dir, "ws-p110");
    cfg2.persist_ports = true;
    let srv2 = HomeServer::start(cfg2).await.unwrap();

    let uploaded_sha = upload_task.await.unwrap().unwrap();
    assert_eq!(uploaded_sha, digest);
    // Pending file cleaned up after completion!
    assert!(!pending_dir.join(format!("bundle-{digest}.pending")).exists());

    let downloaded = download_artifact_bytes(&id, "main", &digest, &dir.path().join("dl")).await.unwrap();
    assert_eq!(downloaded, blob);

    srv2.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn m3_private_git_index_excludes_pre_staged_and_captures_deletions_plus_restricted_snapshot_e2e() {
    // P1-11 part 1: Executor pre-runs `git add outside.txt` into `.git/index` AND deletes an
    // allowed file `obsolete.txt` AND edits `hello.txt`. Private fresh `GIT_INDEX_FILE` MUST:
    // - Exclude `outside.txt` (even though pre-staged in `.git/index`!)
    // - Capture the deletion of `obsolete.txt`!
    // - Capture the edit of `hello.txt`!
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let ok = |args: &[&str]| {
        let out = git_safe(&repo).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    ok(&["init", "-b", "main"]);
    fs::write(repo.join("hello.txt"), "orig\n").unwrap();
    fs::write(repo.join("obsolete.txt"), "delete-me\n").unwrap();
    fs::write(repo.join("outside.txt"), "do-not-touch\n").unwrap();
    fs::write(
        repo.join("check.sh"),
        "#!/bin/sh\ntest ! -f obsolete.txt && grep -q 'updated-ok' hello.txt && grep -q 'do-not-touch' outside.txt\n",
    )
    .unwrap();
    ok(&["add", "-A"]);
    ok(&["commit", "-m", "base"]);
    let baseline = ok(&["rev-parse", "HEAD"]);

    let allowed = vec!["hello.txt".into(), "obsolete.txt".into()];
    let session = create_git_bundle_from_worktree_scoped(
        &repo,
        &baseline,
        "att-p111",
        "scoped private index",
        Some(&allowed),
        |iso_dir| {
            // Malicious/noisy tool modifies & `git add`s `outside.txt` directly to `.git/index`!
            fs::write(iso_dir.join("outside.txt"), "SMUGGLED-OUT-OF-SCOPE\n")?;
            let _ = git_safe(iso_dir).args(["add", "outside.txt"]).status();
            // Legitimate edit + deletion inside allowed_paths:
            fs::write(iso_dir.join("hello.txt"), "updated-ok\n")?;
            fs::remove_file(iso_dir.join("obsolete.txt"))?;
            Ok(())
        },
    )
    .unwrap();

    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    let ver =
        verify_git_bundle_in_isolated_repo(&repo, &baseline, &session.bundle_bytes, "sh check.sh", &iso)
            .unwrap();
    assert!(
        ver.passed,
        "private GIT_INDEX_FILE must exclude pre-staged outside.txt AND capture obsolete.txt deletion; log={}",
        String::from_utf8_lossy(&ver.log_bytes)
    );

    // P1-11 part 2: End-to-end `history_access: false` production RestrictedSnapshot handoff &
    // independent verification!
    let srv = HomeServer::start(HomeServerConfig::local(dir.path().join("home"), "ws-rsnap")).await.unwrap();
    let exec_id =
        pair_device(&srv, "r-snap-exec", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let ver_id =
        pair_device(&srv, "r-snap-ver", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;

    struct RestrictedSnapExecutor {
        root: PathBuf,
    }
    impl TaskExecutor for RestrictedSnapExecutor {
        fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<Result<TaskExecutionOutput>> {
            let root = self.root.clone();
            Box::pin(async move {
                let payload = ctx.payload.expect("frozen payload");
                assert!(!payload.history_access, "must receive history_access=false");
                let work = tempfile::tempdir()?;
                let init = create_restricted_snapshot(&root, &payload.allowed_paths)?;
                extract_restricted_snapshot(&init.bytes, work.path())?;
                fs::write(work.path().join("hello.txt"), "restricted-snapshot-ok\n")?;
                let out_snap = create_restricted_snapshot(work.path(), &payload.allowed_paths)?;
                let snap_sha = upload_artifact_bytes(&ctx.identity, &ctx.session, &out_snap.bytes).await?;
                let log_sha = upload_artifact_bytes(&ctx.identity, &ctx.session, b"snap ok").await?;
                Ok(TaskExecutionOutput {
                    manifest: ArtifactManifest {
                        task_id: ctx.task_id,
                        attempt_id: ctx.attempt_id,
                        baseline_commit: init.sha256,
                        result_commit_or_patch: out_snap.sha256,
                        toolchain: "restricted-snapshot".into(),
                        test_cmd: payload
                            .verify_cmd
                            .unwrap_or_else(|| "grep -q restricted-snapshot-ok hello.txt".into()),
                        test_exit_code: 0,
                        log_object: log_sha,
                        bundle_or_patch_object: snap_sha,
                        omitted_items: out_snap.omitted_items,
                        handoff_kind: HandoffKind::RestrictedSnapshot,
                    },
                    cost_units: 1,
                })
            })
        }
    }

    struct RestrictedSnapVerifier;
    impl TaskVerifier for RestrictedSnapVerifier {
        fn verify(&self, ctx: TaskVerificationContext) -> BoxFuture<Result<TaskVerificationOutput>> {
            Box::pin(async move {
                assert!(!ctx.expected_history_access);
                assert_eq!(ctx.manifest.handoff_kind, HandoffKind::RestrictedSnapshot);
                let bytes = download_artifact_bytes(
                    &ctx.identity,
                    &ctx.session,
                    &ctx.manifest.bundle_or_patch_object,
                    &ctx.work_dir.join("vs"),
                )
                .await?;
                let res = verify_restricted_snapshot_in_isolated_dir(
                    &bytes,
                    &ctx.manifest.test_cmd,
                    &ctx.isolation,
                )?;
                let log_sha = upload_artifact_bytes(&ctx.identity, &ctx.session, &res.log_bytes).await?;
                Ok(TaskVerificationOutput {
                    passed: res.passed && res.result_commit == ctx.manifest.result_commit_or_patch,
                    exit_code: res.exit_code,
                    log_object: Some(log_sha),
                    result_commit_or_patch: res.result_commit,
                    summary: "restricted snapshot independently verified".into(),
                })
            })
        }
    }

    let r_exec = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-snap-exec",
        exec_id,
        dir.path().join("rse.db"),
        dir.path().join("rse-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 1,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            ..Default::default()
        },
        iso.clone(),
        Arc::new(RestrictedSnapExecutor { root: repo.clone() }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();

    let r_ver = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-snap-ver",
        ver_id,
        dir.path().join("rsv.db"),
        dir.path().join("rsv-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 0,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: false,
            can_verify: true,
            supported_engines: vec![],
            ..Default::default()
        },
        iso,
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::new(AtomicUsize::new(0)),
            exit_delay_ms: 0,
        }),
        Arc::new(RestrictedSnapVerifier),
    ))
    .await
    .unwrap();

    for _ in 0..30 {
        if srv.runtime().list_runners().unwrap().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "restricted snapshot edit".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: Some("r-snap-ver".into()),
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: None,
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("grep -q restricted-snapshot-ok hello.txt".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: false,
        })
        .unwrap();

    let mut snap_ok = false;
    for _ in 0..80 {
        let tasks = srv.runtime().list_m3_tasks(Some("main")).unwrap();
        if let Some(t) = tasks.iter().find(|x| x.task_id == sub.task_id)
            && t.state == "succeeded"
            && t.verification_status == "verified"
        {
            snap_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        snap_ok,
        "history_access=false task must complete RestrictedSnapshot handoff & independent verification!"
    );

    r_exec.stop().await;
    r_ver.stop().await;
    srv.stop().await;
}

// =========================================================================
// Gate 3 Round 3 Regression Tests (P0-1, P0-2, P0-3, P0-4, P0-6, P1-7, P1-8)
// =========================================================================

#[tokio::test]
async fn m3_wss_confirm_isolation_bypass_rejected_and_activation_persists_proof() {
    // Both legacy transports reject even an authentic proof. Only the local three-stage
    // operator flow may persist the proof and activate the Home.
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
    use wovra_protocol::{
        DEFAULT_MAX_FRAME, KNOWN_FEATURES, PROTOCOL_VERSION, decode, encode, envelope, freeze_command,
        v1::{self, command::Kind, envelope::Body},
    };

    let now = Now { mono_ms: 0, wall_ms: 1_750_000_000_000 };
    let dir = tempfile::tempdir().unwrap();
    let old_dir = dir.path().join("old-home");
    let old_srv = HomeServer::start(HomeServerConfig::local(&old_dir, "ws-p01-wss")).await.unwrap();
    let old_st = old_srv.runtime().status(true).unwrap();
    let old_admin = old_srv.runtime().issue_local_operator_identity().unwrap();
    let bk_path = dir.path().join("p01.wovrabk");
    let pass = "P01-Wss-Bypass-Passphrase!";
    old_srv.runtime().create_encrypted_backup(&bk_path, pass).unwrap();

    let new_dir = dir.path().join("new-home");
    let (db_r, _, _) = restore_encrypted_backup(&bk_path, pass, &new_dir, "home-new-p01", now).unwrap();
    drop(db_r);
    let new_srv = HomeServer::start(HomeServerConfig::local(&new_dir, "ws-p01-wss")).await.unwrap();
    assert_eq!(new_srv.runtime().home_mode().unwrap(), HomeMode::RestoredReadOnly);
    assert!(new_srv.runtime().isolation_proof().unwrap().is_none());

    let mgr_id = new_srv.runtime().issue_local_operator_identity().unwrap();

    // Helper: send a WSS `ConfirmIsolation` command and return the response envelope body.
    async fn send_wss_confirm(id: &PairedIdentity, cmd_id: &str, evidence: &str) -> Body {
        let tls_cfg =
            wovra_net::pki::mtls_client_config(&id.home_cert_fp, &id.client_cert_pem, &id.client_key_pem)
                .unwrap();
        let tcp = TcpStream::connect(&id.sync_addr).await.unwrap();
        let sni = server_name_for_addr(&id.sync_addr).unwrap();
        let tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
        let req = format!("wss://{}/v1/sync", id.sync_addr).into_client_request().unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
        let hello = envelope(
            &id.workspace,
            "h-p01",
            Body::Hello(v1::Hello {
                versions: vec![PROTOCOL_VERSION],
                features: KNOWN_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
                max_frame_bytes: DEFAULT_MAX_FRAME as u32,
                known_home: None,
                cursors: Default::default(),
            }),
        );
        ws.send(WsMessage::Binary(encode(&hello).unwrap().into())).await.unwrap();
        let _ = ws.next().await;

        let cmd = freeze_command(
            cmd_id,
            Kind::ConfirmIsolation(v1::ConfirmIsolation { evidence: evidence.to_owned() }),
        )
        .unwrap();
        let env = envelope(&id.workspace, cmd_id, Body::Command(cmd));
        ws.send(WsMessage::Binary(encode(&env).unwrap().into())).await.unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        let WsMessage::Binary(bytes) = reply else {
            panic!("expected binary reply");
        };
        decode(&bytes, DEFAULT_MAX_FRAME).unwrap().body.unwrap()
    }

    // 1. Plain string bypass MUST be rejected!
    let r1 = send_wss_confirm(&mgr_id, "cmd-bypass-plain", "manual bypass string").await;
    assert!(
        matches!(r1, Body::Error(_)),
        "raw WSS ConfirmIsolation with plain string must be rejected, got: {r1:?}"
    );
    assert_eq!(new_srv.runtime().home_mode().unwrap(), HomeMode::RestoredReadOnly);
    assert!(new_srv.runtime().isolation_proof().unwrap().is_none());

    // 2. Spoofed `;proof=sealed_receipt:...` suffix MUST be rejected!
    let r2 = send_wss_confirm(&mgr_id, "cmd-bypass-spoof", "forged;proof=sealed_receipt:deadbeef").await;
    assert!(
        matches!(r2, Body::Error(_)),
        "raw WSS ConfirmIsolation with forged suffix must be rejected, got: {r2:?}"
    );
    assert_eq!(new_srv.runtime().home_mode().unwrap(), HomeMode::RestoredReadOnly);
    assert!(new_srv.runtime().isolation_proof().unwrap().is_none());

    // An authentic receipt still cannot use the retired operation.
    let decl = fetch_signed_home_declaration(&mgr_id).await.unwrap();
    let (_, receipt_opt) = observe_signed_home_over_mtls(&old_admin, &decl).await.unwrap();
    let receipt = receipt_opt.expect("sealing old Home must return SignedSealedReceipt");
    let evidence_json = serde_json::json!({
        "old_home_id": old_st.home_id,
        "old_home_epoch": old_st.home_epoch,
        "proof": IsolationProof::SealedReceipt { receipt: receipt.clone() },
    })
    .to_string();
    let r3 = send_wss_confirm(&mgr_id, "cmd-valid-wss", &evidence_json).await;
    assert!(matches!(r3, Body::Error(e) if e.code == v1::ErrorCode::Unsupported as i32));
    let error = admin_confirm_isolation(
        &mgr_id,
        &old_st.home_id,
        old_st.home_epoch,
        Some(&IsolationProof::SealedReceipt { receipt: receipt.clone() }),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("HTTP 410"));
    assert!(new_srv.runtime().isolation_proof().unwrap().is_none());

    verify_and_activate(&mgr_id, &old_st.home_id, old_st.home_epoch, receipt).await;
    assert_eq!(new_srv.runtime().home_mode().unwrap(), HomeMode::Active);
    let stored_proof = new_srv
        .runtime()
        .isolation_proof()
        .unwrap()
        .expect("restore activation MUST persist home_isolation_proof");
    assert_eq!(stored_proof.proof_kind, "sealed_receipt");
    assert_eq!(stored_proof.old_home_id, old_st.home_id);
    assert_eq!(stored_proof.old_home_epoch, old_st.home_epoch);

    new_srv.stop().await;
    old_srv.stop().await;
}

#[tokio::test]
async fn m3_old_home_binds_single_successor_and_tolerates_restart_epoch_bump() {
    // P0-2:
    // (a) Restoring the same backup into two Homes B and C: old Home seals for ONE unique
    //     successor B, returns B's receipt idempotently on retry, and REJECTS C (HTTP 409)
    //     so C can NEVER obtain a second sealed receipt!
    // (b) If old Home restarts normally after backup creation (bumping its running epoch above
    //     `backup_epoch`), sealing old Home produces `sealed_at_epoch > backup_epoch`, and the
    //     restored Home validates `sealed_at_epoch >= backup_epoch` and activates cleanly!
    let now = Now { mono_ms: 0, wall_ms: 1_750_000_000_000 };
    let dir = tempfile::tempdir().unwrap();
    let pass = "P02-Single-Successor-Pass!";

    // --- Part (a): single successor binding (B wins, C rejected) ---
    let old_dir = dir.path().join("old-a");
    let old_srv = HomeServer::start(HomeServerConfig::local(&old_dir, "ws-p02-a")).await.unwrap();
    let old_st = old_srv.runtime().status(true).unwrap();
    let old_admin = old_srv.runtime().issue_local_operator_identity().unwrap();
    let bk_a = dir.path().join("bk-a.wovrabk");
    old_srv.runtime().create_encrypted_backup(&bk_a, pass).unwrap();

    let dir_b = dir.path().join("home-b");
    let dir_c = dir.path().join("home-c");
    let (db_b, _, _) = restore_encrypted_backup(&bk_a, pass, &dir_b, "home-successor-b", now).unwrap();
    drop(db_b);
    let (db_c, _, _) = restore_encrypted_backup(&bk_a, pass, &dir_c, "home-successor-c", now).unwrap();
    drop(db_c);

    let srv_b = HomeServer::start(HomeServerConfig::local(&dir_b, "ws-p02-a")).await.unwrap();
    let srv_c = HomeServer::start(HomeServerConfig::local(&dir_c, "ws-p02-a")).await.unwrap();
    let admin_b = srv_b.runtime().issue_local_operator_identity().unwrap();
    let admin_c = srv_c.runtime().issue_local_operator_identity().unwrap();

    // Precheck succeeds on B before sealing old Home.
    admin_precheck_isolation(&admin_b, &old_st.home_id, old_st.home_epoch).await.unwrap();

    let decl_b = fetch_signed_home_declaration(&admin_b).await.unwrap();
    let decl_c = fetch_signed_home_declaration(&admin_c).await.unwrap();

    // First seal binds B exclusively.
    let (_, receipt_b1_opt) = observe_signed_home_over_mtls(&old_admin, &decl_b).await.unwrap();
    let receipt_b1 = receipt_b1_opt.expect("old Home must return SignedSealedReceipt for B");
    assert_eq!(receipt_b1.sealed_for_home_id, "home-successor-b");
    assert_eq!(old_srv.runtime().home_mode().unwrap(), HomeMode::Sealed);

    // Retry for the SAME successor B returns the exact same receipt idempotently.
    let (_, receipt_b2_opt) = observe_signed_home_over_mtls(&old_admin, &decl_b).await.unwrap();
    let receipt_b2 = receipt_b2_opt.expect("idempotent retry for B must return receipt");
    assert_eq!(receipt_b1, receipt_b2);

    // Second successor C MUST be rejected with conflict (HTTP 409 / VersionConflict)!
    let err_c = observe_signed_home_over_mtls(&old_admin, &decl_c).await.unwrap_err();
    let err_c_str = err_c.to_string();
    assert!(
        err_c_str.contains("already permanently sealed for successor")
            || err_c_str.contains("ERR_VERSION_CONFLICT")
            || err_c_str.contains("409"),
        "second successor C must be rejected by sealed old Home, got: {err_c_str}"
    );
    // C cannot activate with B's receipt either!
    assert!(
        admin_record_isolation_proof(
            &admin_c,
            &decl_c.restore_instance_id,
            &old_st.home_id,
            old_st.home_epoch,
            &IsolationProof::SealedReceipt { receipt: receipt_b1.clone() },
        )
        .await
        .is_err(),
        "C must reject a sealed receipt bound to B"
    );
    assert_eq!(srv_c.runtime().home_mode().unwrap(), HomeMode::RestoredReadOnly);

    // B activates cleanly with its bound receipt.
    verify_and_activate(&admin_b, &old_st.home_id, old_st.home_epoch, receipt_b1).await;
    assert_eq!(srv_b.runtime().home_mode().unwrap(), HomeMode::Active);

    srv_b.stop().await;
    srv_c.stop().await;
    old_srv.stop().await;

    // --- Part (b): old Home restarts normally after backup (epoch advances) ---
    let old2_dir = dir.path().join("old-b");
    let old2 = HomeServer::start(HomeServerConfig::local(&old2_dir, "ws-p02-b")).await.unwrap();
    let old2_st = old2.runtime().status(true).unwrap();
    let backup_home_id = old2_st.home_id;
    let backup_epoch = old2_st.home_epoch;
    let bk_b = dir.path().join("bk-b.wovrabk");
    old2.runtime().create_encrypted_backup(&bk_b, pass).unwrap();
    old2.stop().await;

    // Normal restart bumps old Home's running epoch strictly above `backup_epoch`!
    let old2_restarted = HomeServer::start(HomeServerConfig::local(&old2_dir, "ws-p02-b")).await.unwrap();
    let restarted_epoch = old2_restarted.runtime().status(true).unwrap().home_epoch;
    assert!(
        restarted_epoch > backup_epoch,
        "normal restart must advance old Home epoch ({restarted_epoch} > {backup_epoch})"
    );
    let old2_admin = old2_restarted.runtime().issue_local_operator_identity().unwrap();

    let new2_dir = dir.path().join("new-b");
    let (db_new2, _, _) = restore_encrypted_backup(&bk_b, pass, &new2_dir, "home-new-p02-b", now).unwrap();
    drop(db_new2);
    let new2 = HomeServer::start(HomeServerConfig::local(&new2_dir, "ws-p02-b")).await.unwrap();
    let new2_admin = new2.runtime().issue_local_operator_identity().unwrap();
    let decl_new2 = fetch_signed_home_declaration(&new2_admin).await.unwrap();

    let (_, receipt2_opt) = observe_signed_home_over_mtls(&old2_admin, &decl_new2).await.unwrap();
    let receipt2 = receipt2_opt.expect("sealing restarted old Home must return receipt");
    assert_eq!(receipt2.sealed_at_epoch, restarted_epoch);
    assert!(receipt2.sealed_at_epoch > backup_epoch);

    verify_and_activate(&new2_admin, &backup_home_id, backup_epoch, receipt2).await;
    assert_eq!(new2.runtime().home_mode().unwrap(), HomeMode::Active);

    new2.stop().await;
    old2_restarted.stop().await;
}

struct SelfCheckHangingExecutor {
    repo: PathBuf,
    baseline: String,
    self_check_dir: PathBuf,
    entered_self_check: Arc<AtomicBool>,
    self_check_exited: Arc<AtomicBool>,
    uploaded: Arc<AtomicBool>,
}

impl TaskExecutor for SelfCheckHangingExecutor {
    fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<Result<TaskExecutionOutput>> {
        let repo = self.repo.clone();
        let baseline = self.baseline.clone();
        let self_check_dir = self.self_check_dir.clone();
        let entered = Arc::clone(&self.entered_self_check);
        let exited = Arc::clone(&self.self_check_exited);
        let uploaded = Arc::clone(&self.uploaded);
        Box::pin(async move {
            // Main edit finishes instantaneously; then self-check runs a real `sleep 30` child!
            let (repo_bg, baseline_bg, att_bg) = (repo.clone(), baseline.clone(), ctx.attempt_id.clone());
            let handoff = tokio::task::spawn_blocking(move || {
                create_git_bundle_from_worktree(
                    &repo_bg,
                    &baseline_bg,
                    &att_bg,
                    "feat: quick edit before long self-check",
                    |iso| {
                        fs::write(iso.join("hello.txt"), "baseline-v1\nm3-verified-change\n")?;
                        Ok(())
                    },
                )
            })
            .await
            .map_err(|e| RunnerError::Invalid(format!("bundle task failed: {e}")))??;
            fs::create_dir_all(&self_check_dir)?;
            entered.store(true, Ordering::SeqCst);
            let res = verify_git_bundle_in_workdir_async(
                &repo,
                &baseline,
                &handoff.bundle_bytes,
                "sh hang_selfcheck.sh",
                &[],
                &self_check_dir,
                &ctx.isolation,
                ctx.cancel_rx.clone(),
                ctx.stop_deadline_rx.clone(),
            )
            .await;
            exited.store(true, Ordering::SeqCst);
            let _ = res?;
            // Must never reach upload if stop-line/cancel fired during self-check!
            let bundle_sha = upload_artifact_with_resume_retry(
                &ctx.identity,
                &ctx.session,
                &handoff.bundle_bytes,
                &ctx.work_dir,
                "bundle",
                &ctx.cancel_rx,
                &ctx.stop_deadline_rx,
                &ctx.isolation.freeze,
            )
            .await?;
            uploaded.store(true, Ordering::SeqCst);
            Ok(TaskExecutionOutput {
                manifest: ArtifactManifest {
                    task_id: ctx.task_id,
                    attempt_id: ctx.attempt_id,
                    baseline_commit: baseline,
                    result_commit_or_patch: handoff.result_commit,
                    toolchain: "git+sandbox".into(),
                    test_cmd: "sleep 30".into(),
                    test_exit_code: 0,
                    log_object: bundle_sha.clone(),
                    bundle_or_patch_object: bundle_sha,
                    omitted_items: vec![],
                    handoff_kind: HandoffKind::GitBundle,
                },
                cost_units: 1,
            })
        })
    }
}

#[cfg(unix)]
#[tokio::test]
async fn m3_self_check_long_running_process_killed_on_stopline_without_upload() {
    // P0-3:
    // 1. Pre-cancelled `upload_artifact_with_resume_retry` aborts immediately with `Cancelled`.
    // 2. When main adapter exits immediately and self-check runs a real long-running `sleep 30`
    //    via `verify_git_bundle_in_isolated_repo_async`, stop-line expiry kills & reaps the
    //    self-check process group promptly, uploads ZERO artifacts, and records `Stopped` AFTER exit!
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let _ = init_sample_git_repo(&repo);
    fs::write(repo.join("hang_selfcheck.sh"), "#!/bin/sh\necho started > selfcheck.started\nsleep 30\n")
        .unwrap();
    assert!(git_safe(&repo).args(["add", "hang_selfcheck.sh"]).status().unwrap().success());
    assert!(git_safe(&repo).args(["commit", "-m", "add hang_selfcheck.sh"]).status().unwrap().success());
    let baseline =
        String::from_utf8_lossy(&git_safe(&repo).args(["rev-parse", "HEAD"]).output().unwrap().stdout)
            .trim()
            .to_owned();

    let mut cfg = HomeServerConfig::local(dir.path().join("home"), "ws-p03");
    cfg.heartbeat_timeout_ms = 2_500;
    cfg.lease_ttl_ms = 3_500;
    cfg.tick_interval_ms = 40;
    let srv = HomeServer::start(cfg).await.unwrap();

    let r_id =
        pair_device(&srv, "r-p03-selfcheck", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;

    // Sub-check 1: cancelled upload aborts immediately without uploading!
    let (_tx_c, rx_c) = tokio::sync::watch::channel(true);
    let (_tx_d, rx_d) = tokio::sync::watch::channel(None);
    let freeze = FreezeGate::default();
    let up_err = upload_artifact_with_resume_retry(
        &r_id,
        "main",
        &vec![0xAB; 2 * 1024 * 1024 + 123],
        &dir.path().join("cancel-up"),
        "cancel-test",
        &rx_c,
        &rx_d,
        &freeze,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(up_err, RunnerError::Cancelled(_)),
        "cancelled upload must return RunnerError::Cancelled, got: {up_err:?}"
    );

    // Sub-check 2: long-running self-check killed promptly on stop-line expiry!
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    let entered = Arc::new(AtomicBool::new(false));
    let exited = Arc::new(AtomicBool::new(false));
    let uploaded = Arc::new(AtomicBool::new(false));
    let self_check_dir = dir.path().join("selfcheck-work");
    let rdb_path = dir.path().join("rp03.db");

    let mut rcfg = legacy_v1_runner_cfg(
        "r-p03-selfcheck",
        r_id,
        rdb_path.clone(),
        dir.path().join("rp03-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![baseline.clone()],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 1,
            on_ac_power: true,
            labels: vec!["selfcheck-node".into()],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            ..Default::default()
        },
        iso,
        Arc::new(SelfCheckHangingExecutor {
            repo: repo.clone(),
            baseline: baseline.clone(),
            self_check_dir: self_check_dir.clone(),
            entered_self_check: Arc::clone(&entered),
            self_check_exited: Arc::clone(&exited),
            uploaded: Arc::clone(&uploaded),
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    );
    rcfg.heartbeat_interval = Duration::from_millis(120);
    rcfg.lease_renew_interval = Duration::from_millis(250);
    rcfg.tick_interval = Duration::from_millis(40);
    let runner = RunnerAgent::start(rcfg).await.unwrap();

    for _ in 0..30 {
        if srv.runtime().list_runners().unwrap().iter().any(|r| r.online) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let _sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "quick edit then hanging self-check".into(),
            needs: vec!["selfcheck-node".into()],
            pinned_runner: None,
            verifier_runner: None,
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: Some(baseline),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("sh hang_selfcheck.sh".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    let started_marker = self_check_dir.join("selfcheck.started");
    for _ in 0..150 {
        if entered.load(Ordering::SeqCst) && started_marker.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        entered.load(Ordering::SeqCst) && started_marker.exists(),
        "executor must enter self-check phase and actually start hang_selfcheck.sh"
    );

    let t0 = std::time::Instant::now();
    runner.simulate_disconnect_for_test();
    for _ in 0..80 {
        if exited.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        exited.load(Ordering::SeqCst),
        "long-running self-check process group must be killed & reaped on stop-line!"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "self-check kill must happen promptly at stop-line, elapsed {:?}",
        t0.elapsed()
    );
    assert!(!uploaded.load(Ordering::SeqCst), "aborted self-check must NEVER upload artifacts");

    let mut recorded_stopped = false;
    let mut last_runs = String::new();
    for _ in 0..25 {
        let rdb = wovra_store::RunnerDb::open(&rdb_path, "r-p03-selfcheck", Durability::Full).unwrap();
        if rdb
            .state()
            .runs
            .values()
            .any(|r| r.evidence == Some(wovra_protocol::v1::ProcessEvidence::Stopped as i32))
        {
            recorded_stopped = true;
            break;
        }
        last_runs = format!("{:?}", rdb.state().runs);
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert!(
        recorded_stopped,
        "RunnerDb must record Stopped AFTER self-check process exited, runs={last_runs}"
    );

    runner.stop().await;
    srv.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn m3_plain_client_submit_freezes_engine_and_baseline_before_dispatch() {
    // P0-4:
    // 1. Only a `claude`-only runner is online -> plain mobile client submits WSS `Submit` with
    //    empty `input`, empty `base`, empty `needs` (default engine = `codex`) -> task MUST be
    //    enriched BEFORE core dispatch and stay `Queued` (NEVER dispatched to `claude`-only runner!).
    // 2. While task is queued, advance the repo HEAD from commit A -> commit B.
    // 3. Connect a `codex` runner + independent verifier -> runner receives frozen `baseline == A`
    //    (NOT `B`!), executes against `A`, and passes independent verification!
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
    use wovra_protocol::{
        DEFAULT_MAX_FRAME, KNOWN_FEATURES, PROTOCOL_VERSION, encode, envelope, freeze_command,
        v1::{self, command::Kind, envelope::Body},
    };

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let commit_a = init_sample_git_repo(&repo);

    let mut cfg = HomeServerConfig::local(dir.path().join("home"), "ws-p04");
    cfg.project_defaults = ProjectTaskDefaults {
        repo_dir: Some(repo.clone()),
        default_baseline_commit: None,
        default_engine: "codex".into(),
        default_verify_cmd: Some("sh check.sh".into()),
        default_min_isolation: IsolationLevel::WorkspaceSandbox,
        default_allowed_paths: vec!["hello.txt".into()],
        enforce_frozen_baseline_and_verify: true,
        ..Default::default()
    };
    let srv = HomeServer::start(cfg).await.unwrap();

    let mobile_id =
        pair_device(&srv, "mobile-p04", vec![Role::Read, Role::Submit], SessionAccessSpec::All).await;
    let claude_id =
        pair_device(&srv, "r-claude-only", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    let claude_launches = Arc::new(AtomicUsize::new(0));
    let r_claude = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-claude-only",
        claude_id,
        dir.path().join("rcl.db"),
        dir.path().join("rcl-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![commit_a.clone()],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 2,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: true,
            can_verify: false,
            supported_engines: vec!["claude".into()],
            ..Default::default()
        },
        iso.clone(),
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::clone(&claude_launches),
            exit_delay_ms: 0,
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();

    for _ in 0..30 {
        if srv.runtime().list_runners().unwrap().iter().any(|r| r.device_id == "r-claude-only" && r.online) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    // Mobile client sends a plain `Submit` with EMPTY `input`, EMPTY `base`, EMPTY `needs`!
    {
        let tls_cfg = wovra_net::pki::mtls_client_config(
            &mobile_id.home_cert_fp,
            &mobile_id.client_cert_pem,
            &mobile_id.client_key_pem,
        )
        .unwrap();
        let tcp = TcpStream::connect(&mobile_id.sync_addr).await.unwrap();
        let sni = server_name_for_addr(&mobile_id.sync_addr).unwrap();
        let tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
        let req = format!("wss://{}/v1/sync", mobile_id.sync_addr).into_client_request().unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
        let hello = envelope(
            &mobile_id.workspace,
            "m-p04-h",
            Body::Hello(v1::Hello {
                versions: vec![PROTOCOL_VERSION],
                features: KNOWN_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
                max_frame_bytes: DEFAULT_MAX_FRAME as u32,
                known_home: None,
                cursors: Default::default(),
            }),
        );
        ws.send(WsMessage::Binary(encode(&hello).unwrap().into())).await.unwrap();
        let _ = ws.next().await;

        let cmd = freeze_command(
            "mob-p04-submit",
            Kind::Submit(v1::Submit {
                task: "t-p04-plain".into(),
                session: "main".into(),
                text: "apply m3 handoff fix".into(),
                input: String::new(),
                base: String::new(),
                needs: vec![],
                pinned_runner: String::new(),
                budget_units: 1,
                retry_safe: false,
            }),
        )
        .unwrap();
        let env = envelope(&mobile_id.workspace, "m-p04-sub", Body::Command(cmd));
        ws.send(WsMessage::Binary(encode(&env).unwrap().into())).await.unwrap();
        let _ = ws.next().await;
    }

    // Wait and confirm `r-claude-only` NEVER gets the default-codex task!
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(
        claude_launches.load(Ordering::SeqCst),
        0,
        "plain Submit with default engine=codex MUST NOT be dispatched to a claude-only runner!"
    );

    // Verify Home froze `commit_a` in M3TaskPayload at submit time!
    let frozen_pl = srv
        .runtime()
        .get_task_payload("t-p04-plain")
        .unwrap()
        .expect("plain Submit must freeze M3TaskPayload immediately on submit");
    assert_eq!(frozen_pl.baseline_commit.as_deref(), Some(commit_a.as_str()));
    assert_eq!(frozen_pl.engine, "codex");

    // Advance repo HEAD to commit B while the task is still queued!
    fs::write(repo.join("hello.txt"), "advanced-to-commit-B\n").unwrap();
    let _ = git_safe(&repo).args(["add", "-A"]).output().unwrap();
    let _ = git_safe(&repo).args(["commit", "-m", "advance HEAD to B"]).output().unwrap();
    let commit_b =
        String::from_utf8_lossy(&git_safe(&repo).args(["rev-parse", "HEAD"]).output().unwrap().stdout)
            .trim()
            .to_owned();
    assert_ne!(commit_a, commit_b);

    // Connect a `codex` executor (that records the baseline it received from `ctx.payload`) + verifier!
    let observed_baseline = Arc::new(Mutex::new(None::<String>));
    struct BaselineCapturingExecutor {
        repo: PathBuf,
        observed_baseline: Arc<Mutex<Option<String>>>,
    }
    impl TaskExecutor for BaselineCapturingExecutor {
        fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<Result<TaskExecutionOutput>> {
            let repo = self.repo.clone();
            let obs = Arc::clone(&self.observed_baseline);
            Box::pin(async move {
                let pl = ctx.payload.expect("frozen payload required");
                let base = pl.baseline_commit.clone().expect("frozen baseline_commit required");
                *obs.lock().unwrap() = Some(base.clone());
                let handoff = create_git_bundle_from_worktree_scoped(
                    &repo,
                    &base,
                    &ctx.attempt_id,
                    "feat: edit from frozen commit A",
                    Some(&pl.allowed_paths),
                    |iso| {
                        fs::write(iso.join("hello.txt"), "baseline-v1\nm3-verified-change\n")?;
                        Ok(())
                    },
                )?;
                let bundle_sha =
                    upload_artifact_bytes(&ctx.identity, &ctx.session, &handoff.bundle_bytes).await?;
                let log_sha = upload_artifact_bytes(&ctx.identity, &ctx.session, b"ok\n").await?;
                Ok(TaskExecutionOutput {
                    manifest: ArtifactManifest {
                        task_id: ctx.task_id,
                        attempt_id: ctx.attempt_id,
                        baseline_commit: base,
                        result_commit_or_patch: handoff.result_commit,
                        toolchain: "git+sandbox".into(),
                        test_cmd: pl.verify_cmd.unwrap_or_else(|| "sh check.sh".into()),
                        test_exit_code: 0,
                        log_object: log_sha,
                        bundle_or_patch_object: bundle_sha,
                        omitted_items: vec![],
                        handoff_kind: HandoffKind::GitBundle,
                    },
                    cost_units: 1,
                })
            })
        }
    }

    let codex_id =
        pair_device(&srv, "r-codex-p04", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let ver_id =
        pair_device(&srv, "r-ver-p04", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let r_codex = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-codex-p04",
        codex_id,
        dir.path().join("rcod.db"),
        dir.path().join("rcod-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![commit_a.clone()],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 2,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: true,
            can_verify: false,
            supported_engines: vec!["codex".into()],
            ..Default::default()
        },
        iso.clone(),
        Arc::new(BaselineCapturingExecutor {
            repo: repo.clone(),
            observed_baseline: Arc::clone(&observed_baseline),
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();
    let r_ver = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-ver-p04",
        ver_id,
        dir.path().join("rver.db"),
        dir.path().join("rver-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![commit_a.clone()],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 0,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: false,
            can_verify: true,
            supported_engines: vec![],
            ..Default::default()
        },
        iso,
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::new(AtomicUsize::new(0)),
            exit_delay_ms: 0,
        }),
        Arc::new(IndependentBundleVerifier {
            baseline_repo: repo.clone(),
            verified_bundle_bytes: Arc::new(Mutex::new(None)),
            delay_ms: 0,
        }),
    ))
    .await
    .unwrap();

    let mut verified = false;
    for _ in 0..80 {
        let tasks = srv.runtime().list_m3_tasks(Some("main")).unwrap();
        if let Some(t) = tasks.iter().find(|x| x.task_id == "t-p04-plain")
            && t.state == "succeeded"
            && t.verification_status == "verified"
        {
            verified = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(verified, "plain Submit task must execute on codex runner and pass verification");
    assert_eq!(
        observed_baseline.lock().unwrap().as_deref(),
        Some(commit_a.as_str()),
        "runner must receive frozen baseline commit A even after repo HEAD advanced to commit B!"
    );

    r_codex.stop().await;
    r_ver.stop().await;
    r_claude.stop().await;
    srv.stop().await;
}

#[cfg(unix)]
#[test]
fn m3_restricted_snapshot_uses_frozen_baseline_and_verifier_rejects_out_of_scope_paths() {
    // P0-6:
    // 1. `create_restricted_snapshot_from_git_commit` extracts from frozen commit A, NEVER from
    //    the mutated working tree at commit B!
    // 2. Verifier rejects out-of-scope paths in BOTH GitBundle and RestrictedSnapshot BEFORE
    //    executing `test_cmd`, and rejects a GitBundle whose parent != frozen `baseline_commit`!
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let commit_a = init_sample_git_repo(&repo);
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);

    // Advance repo working tree & HEAD to commit B with modified `hello.txt` + `outside.txt`.
    fs::write(repo.join("hello.txt"), "mutated-at-B\n").unwrap();
    fs::write(repo.join("outside.txt"), "secret-at-B\n").unwrap();
    let _ = git_safe(&repo).args(["add", "-A"]).output().unwrap();
    let _ = git_safe(&repo).args(["commit", "-m", "commit B"]).output().unwrap();
    let commit_b =
        String::from_utf8_lossy(&git_safe(&repo).args(["rev-parse", "HEAD"]).output().unwrap().stdout)
            .trim()
            .to_owned();

    // 1. Restricted snapshot from frozen commit A reads commit A's `hello.txt`, NOT commit B's!
    let snap_a = create_restricted_snapshot_from_git_commit(&repo, &commit_a, &["hello.txt".into()]).unwrap();
    let ext_a = dir.path().join("ext-a");
    let files_a = extract_restricted_snapshot(&snap_a.bytes, &ext_a).unwrap();
    assert_eq!(files_a, vec!["hello.txt".to_owned()]);
    assert_eq!(fs::read_to_string(ext_a.join("hello.txt")).unwrap(), "baseline-v1\n");

    // 2a. Git bundle modifying an out-of-scope file (`outside.txt`) MUST be rejected by verifier
    //     BEFORE running `test_cmd`!
    let out_of_scope_bundle = create_git_bundle_from_worktree(
        &repo,
        &commit_a,
        "att-oos-bundle",
        "sneak outside edit",
        |iso_dir| {
            fs::write(iso_dir.join("hello.txt"), "baseline-v1\nm3-verified-change\n")?;
            fs::write(iso_dir.join("outside.txt"), "unapproved-change\n")?;
            Ok(())
        },
    )
    .unwrap();
    let oos_res = verify_git_bundle_in_isolated_repo_checked(
        &repo,
        &commit_a,
        &out_of_scope_bundle.bundle_bytes,
        "true",
        &["hello.txt".into()],
        &iso,
    )
    .unwrap();
    assert!(!oos_res.passed, "out-of-scope Git bundle must be rejected even if test_cmd=`true`!");
    let oos_log = String::from_utf8_lossy(&oos_res.log_bytes);
    assert!(
        oos_log.contains("outside.txt") && oos_log.contains("out-of-scope"),
        "expected out-of-scope rejection message, got: {oos_log}"
    );

    // 2b. Git bundle whose parent commit is B (not frozen commit A) MUST be rejected!
    let wrong_parent_bundle = create_git_bundle_from_worktree(
        &repo,
        &commit_b,
        "att-wrong-parent",
        "based on B instead of A",
        |iso_dir| {
            fs::write(iso_dir.join("hello.txt"), "baseline-v1\nm3-verified-change\n")?;
            Ok(())
        },
    )
    .unwrap();
    let wp_res = verify_git_bundle_in_isolated_repo_checked(
        &repo,
        &commit_a,
        &wrong_parent_bundle.bundle_bytes,
        "true",
        &["hello.txt".into()],
        &iso,
    )
    .unwrap();
    assert!(!wp_res.passed, "bundle with wrong parent commit must be rejected!");
    let wp_log = String::from_utf8_lossy(&wp_res.log_bytes);
    assert!(
        wp_log.contains("parent") && wp_log.contains(&commit_a),
        "expected parent baseline mismatch message, got: {wp_log}"
    );

    // 2c. RestrictedSnapshot containing `outside.txt` MUST be rejected BEFORE running `test_cmd`!
    let bad_snap = create_restricted_snapshot(&repo, &["hello.txt".into(), "outside.txt".into()]).unwrap();
    let snap_res = verify_restricted_snapshot_in_isolated_dir_checked(
        &bad_snap.bytes,
        "true",
        &["hello.txt".into()],
        &iso,
    )
    .unwrap();
    assert!(
        !snap_res.passed,
        "RestrictedSnapshot containing out-of-scope path must be rejected even when test_cmd=`true`!"
    );
    let snap_log = String::from_utf8_lossy(&snap_res.log_bytes);
    assert!(
        snap_log.contains("outside.txt") && snap_log.contains("out-of-scope"),
        "expected out-of-scope snapshot rejection, got: {snap_log}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn m3_duplicate_task_id_submit_never_overwrites_verified_metadata() {
    // P1-7: Re-submitting an existing `task_id` via `submit_m3_task` MUST fail without touching
    // or overwriting the existing verified task's `m3_task_meta` or `artifact_manifest`!
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let baseline = init_sample_git_repo(&repo);
    let srv = HomeServer::start(HomeServerConfig::local(dir.path().join("home"), "ws-p17")).await.unwrap();
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);

    let exec_id =
        pair_device(&srv, "r-p17-exec", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let ver_id =
        pair_device(&srv, "r-p17-ver", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;

    let r_exec = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-p17-exec",
        exec_id,
        dir.path().join("re.db"),
        dir.path().join("re-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![baseline.clone()],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 1,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: true,
            can_verify: false,
            supported_engines: vec!["codex".into()],
            ..Default::default()
        },
        iso.clone(),
        Arc::new(GitBundleExecutor {
            sender_repo: repo.clone(),
            baseline_commit: baseline.clone(),
            large_payload_pad: false,
            last_handoff: Arc::new(Mutex::new(None)),
            saw_payload: Arc::new(AtomicBool::new(false)),
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();
    let r_ver = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-p17-ver",
        ver_id,
        dir.path().join("rv.db"),
        dir.path().join("rv-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![baseline.clone()],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 0,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: false,
            can_verify: true,
            supported_engines: vec![],
            ..Default::default()
        },
        iso,
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::new(AtomicUsize::new(0)),
            exit_delay_ms: 0,
        }),
        Arc::new(IndependentBundleVerifier {
            baseline_repo: repo.clone(),
            verified_bundle_bytes: Arc::new(Mutex::new(None)),
            delay_ms: 0,
        }),
    ))
    .await
    .unwrap();

    for _ in 0..30 {
        if srv.runtime().list_runners().unwrap().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let task_id = "t-keep-verified-meta";
    srv.runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: Some(task_id.into()),
            session: "main".into(),
            prompt: "apply m3 handoff fix".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: Some("r-p17-ver".into()),
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: Some(baseline.clone()),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("sh check.sh".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    let mut original_view = None;
    for _ in 0..80 {
        let tasks = srv.runtime().list_m3_tasks(Some("main")).unwrap();
        if let Some(t) = tasks.into_iter().find(|x| x.task_id == task_id)
            && t.state == "succeeded"
            && t.verification_status == "verified"
        {
            original_view = Some(t);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let before = original_view.expect("initial task must finish verified");
    assert!(before.artifact_manifest.is_some());

    // Re-submitting the SAME `task_id` MUST fail and NEVER clobber `m3_task_meta`!
    let dup_err = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: Some(task_id.into()),
            session: "main".into(),
            prompt: "clobber attempt".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: None,
            engine: "claude".into(),
            required_model: None,
            residency: None,
            min_isolation_level: None,
            repo_baseline: Some(baseline),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: None,
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap_err();
    let _ = dup_err;

    let after = srv
        .runtime()
        .list_m3_tasks(Some("main"))
        .unwrap()
        .into_iter()
        .find(|x| x.task_id == task_id)
        .expect("original task must remain present");
    assert_eq!(after.state, "succeeded");
    assert_eq!(after.verification_status, "verified");
    assert_eq!(after.artifact_manifest, before.artifact_manifest);
    assert_eq!(after.engine, before.engine);
    assert_eq!(after.verifier_runner, before.verifier_runner);

    r_exec.stop().await;
    r_ver.stop().await;
    srv.stop().await;
}

struct RetryingOutageVerifier {
    baseline_repo: PathBuf,
    srv_rt: Arc<wovra_net::HomeRuntime>,
    attempts: Arc<AtomicUsize>,
    hit_outage: Arc<AtomicBool>,
}

impl TaskVerifier for RetryingOutageVerifier {
    fn verify(&self, ctx: TaskVerificationContext) -> BoxFuture<Result<TaskVerificationOutput>> {
        let baseline_repo = self.baseline_repo.clone();
        let rt = Arc::clone(&self.srv_rt);
        let attempts = Arc::clone(&self.attempts);
        let hit_outage = Arc::clone(&self.hit_outage);
        Box::pin(async move {
            let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
                // Simulate `/v1/objects/*` HTTP 503 outage right as verifier attempts download while WSS stays live!
                rt.set_object_http_unavailable_for_test(true);
            }
            let staging = ctx.work_dir.join("outage-staging");
            // Use short retry budget so test exercises real HTTP 503 -> NetError::Network -> VerifyRelease -> Home re-dispatch!
            let dl = download_artifact_with_retry(
                &ctx.identity,
                &ctx.session,
                &ctx.manifest.bundle_or_patch_object,
                &staging,
                2,
            )
            .await;
            let bundle_bytes = match dl {
                Ok(b) => b,
                Err(e) => {
                    hit_outage.store(true, Ordering::SeqCst);
                    return Err(e);
                }
            };
            let res = verify_git_bundle_in_isolated_repo_checked(
                &baseline_repo,
                &ctx.manifest.baseline_commit,
                &bundle_bytes,
                &ctx.manifest.test_cmd,
                &ctx.expected_allowed_paths,
                &ctx.isolation,
            )?;
            let log_sha = upload_artifact_bytes(&ctx.identity, &ctx.session, &res.log_bytes).await?;
            Ok(TaskVerificationOutput {
                passed: res.passed,
                exit_code: res.exit_code,
                log_object: Some(log_sha),
                result_commit_or_patch: res.result_commit,
                summary: "verified after object transfer recovery".into(),
            })
        })
    }
}

#[cfg(unix)]
#[tokio::test]
async fn m3_verifier_object_transfer_outage_releases_without_failing_task_and_recovers() {
    // P1-8: When WSS stays healthy but `/v1/objects/*` suffers transient HTTP 503 outage during
    // verification download/upload, the verifier emits `VerifyRelease` (NEVER false `passed=false`!),
    // task remains `verifying`, and once object transfer recovers Home re-dispatches and succeeds!
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let baseline = init_sample_git_repo(&repo);

    let mut cfg = HomeServerConfig::local(dir.path().join("home"), "ws-p18");
    cfg.tick_interval_ms = 60;
    let srv = HomeServer::start(cfg).await.unwrap();
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);

    let exec_id =
        pair_device(&srv, "r-p18-exec", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let ver_id =
        pair_device(&srv, "r-p18-ver", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;

    let ver_attempts = Arc::new(AtomicUsize::new(0));
    let hit_outage = Arc::new(AtomicBool::new(false));

    let r_exec = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-p18-exec",
        exec_id,
        dir.path().join("re.db"),
        dir.path().join("re-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![baseline.clone()],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 1,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: true,
            can_verify: false,
            supported_engines: vec!["codex".into()],
            ..Default::default()
        },
        iso.clone(),
        Arc::new(GitBundleExecutor {
            sender_repo: repo.clone(),
            baseline_commit: baseline.clone(),
            large_payload_pad: false,
            last_handoff: Arc::new(Mutex::new(None)),
            saw_payload: Arc::new(AtomicBool::new(false)),
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();
    let r_ver = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-p18-ver",
        ver_id,
        dir.path().join("rv.db"),
        dir.path().join("rv-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![baseline.clone()],
            models: vec![],
            isolation_level: iso.isolation_level,
            free_slots: 0,
            on_ac_power: true,
            labels: vec![],
            residency: None,
            cost_tier: 1,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: false,
            can_verify: true,
            supported_engines: vec![],
            ..Default::default()
        },
        iso,
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::new(AtomicUsize::new(0)),
            exit_delay_ms: 0,
        }),
        Arc::new(RetryingOutageVerifier {
            baseline_repo: repo.clone(),
            srv_rt: srv.runtime(),
            attempts: Arc::clone(&ver_attempts),
            hit_outage: Arc::clone(&hit_outage),
        }),
    ))
    .await
    .unwrap();

    for _ in 0..30 {
        if srv.runtime().list_runners().unwrap().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "p18 object outage test".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: Some("r-p18-ver".into()),
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: Some(baseline),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("sh check.sh".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    // Wait until verifier actually hit the HTTP 503 outage and emitted VerifyRelease!
    for _ in 0..80 {
        if hit_outage.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(hit_outage.load(Ordering::SeqCst), "verifier must hit object HTTP 503 outage");

    // Task MUST stay `verifying` (NEVER falsely failed by transport error)!
    tokio::time::sleep(Duration::from_millis(120)).await;
    let during = srv
        .runtime()
        .list_m3_tasks(Some("main"))
        .unwrap()
        .into_iter()
        .find(|x| x.task_id == sub.task_id)
        .unwrap();
    assert_eq!(during.state, "verifying", "transient object transfer 503 must NEVER mark task failed!");

    // Restore object transfer endpoint -> Home re-dispatches -> task verifies & succeeds!
    srv.runtime().set_object_http_unavailable_for_test(false);
    let mut recovered = false;
    for _ in 0..80 {
        let tasks = srv.runtime().list_m3_tasks(Some("main")).unwrap();
        if let Some(t) = tasks.iter().find(|x| x.task_id == sub.task_id)
            && t.state == "succeeded"
            && t.verification_status == "verified"
        {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        recovered,
        "after object endpoint recovers, Home must re-dispatch verifier and reach succeeded/verified"
    );
    assert!(
        ver_attempts.load(Ordering::SeqCst) >= 2,
        "verifier must have run at least twice (outage release + recovery pass)"
    );

    r_exec.stop().await;
    r_ver.stop().await;
    srv.stop().await;
}

// =========================================================================
// Gate 3 Round 4 Regression Tests (P0-2, P0-3, P0-4, P1-6)
// =========================================================================

#[tokio::test]
async fn m3_same_name_dual_restore_binds_only_first_instance_and_restarted_successor_activates() {
    // P0-2:
    // (a) Restoring the SAME backup into two directories with the EXACT SAME `new_home_id`
    //     generates two distinct `restore_instance_id`s: old Home seals ONLY for the first
    //     restore instance, REJECTS the second (HTTP 409 / VersionConflict), and the second
    //     restore CANNOT reuse the first's receipt!
    // (b) After old Home seals for successor B, if successor B restarts BEFORE calling
    //     `ConfirmIsolation` (advancing B's running epoch while preserving `restore_instance_id`),
    //     BOTH idempotent retry against sealed old Home AND B's existing receipt still activate B!
    let now = Now { mono_ms: 0, wall_ms: 1_750_000_000_000 };
    let dir = tempfile::tempdir().unwrap();
    let pass = "P02-RestoreInstanceId-Pass!";

    // --- Part (a): Two restores using the EXACT SAME `new_home_id` ---
    let old_dir = dir.path().join("old-same-name");
    let old_srv = HomeServer::start(HomeServerConfig::local(&old_dir, "ws-p02-inst")).await.unwrap();
    let old_st = old_srv.runtime().status(true).unwrap();
    let old_admin = old_srv.runtime().issue_local_operator_identity().unwrap();
    let bk = dir.path().join("same-name.wovrabk");
    old_srv.runtime().create_encrypted_backup(&bk, pass).unwrap();

    let dir_1 = dir.path().join("restore-copy-1");
    let dir_2 = dir.path().join("restore-copy-2");
    let (db1, _, sum1) = restore_encrypted_backup(&bk, pass, &dir_1, "home-same-name", now).unwrap();
    drop(db1);
    let (db2, _, sum2) = restore_encrypted_backup(&bk, pass, &dir_2, "home-same-name", now).unwrap();
    drop(db2);
    assert!(sum1.restore_instance_id.as_deref().is_some_and(|s| !s.is_empty()));
    assert!(sum2.restore_instance_id.as_deref().is_some_and(|s| !s.is_empty()));
    assert_ne!(
        sum1.restore_instance_id, sum2.restore_instance_id,
        "each backup restore MUST mint a fresh unique restore_instance_id"
    );

    let srv_1 = HomeServer::start(HomeServerConfig::local(&dir_1, "ws-p02-inst")).await.unwrap();
    let srv_2 = HomeServer::start(HomeServerConfig::local(&dir_2, "ws-p02-inst")).await.unwrap();
    // Both restored copies share the EXACT same `home_id` AND identical startup `home_epoch`!
    assert_eq!(srv_1.runtime().status(true).unwrap().home_id, "home-same-name");
    assert_eq!(srv_2.runtime().status(true).unwrap().home_id, "home-same-name");
    assert_eq!(
        srv_1.runtime().status(true).unwrap().home_epoch,
        srv_2.runtime().status(true).unwrap().home_epoch
    );
    let admin_1 = srv_1.runtime().issue_local_operator_identity().unwrap();
    let admin_2 = srv_2.runtime().issue_local_operator_identity().unwrap();

    let decl_1 = fetch_signed_home_declaration(&admin_1).await.unwrap();
    let decl_2 = fetch_signed_home_declaration(&admin_2).await.unwrap();
    assert_ne!(decl_1.restore_instance_id, decl_2.restore_instance_id);

    // First copy seals old Home and gets a receipt bound to `decl_1.restore_instance_id`.
    let (_, r1_opt) = observe_signed_home_over_mtls(&old_admin, &decl_1).await.unwrap();
    let receipt_1 = r1_opt.expect("first restore copy must receive SignedSealedReceipt");
    assert_eq!(receipt_1.sealed_for_restore_instance_id, decl_1.restore_instance_id);

    // Second copy with the SAME `home_id` MUST be rejected by old Home!
    let err_2 = observe_signed_home_over_mtls(&old_admin, &decl_2).await.unwrap_err();
    assert!(
        err_2.to_string().contains("already permanently sealed for successor"),
        "second same-name restore MUST be rejected by sealed old Home, got: {err_2}"
    );

    // Second copy MUST ALSO reject copy 1's receipt (different `restore_instance_id`)!
    assert!(
        admin_record_isolation_proof(
            &admin_2,
            &decl_2.restore_instance_id,
            &old_st.home_id,
            old_st.home_epoch,
            &IsolationProof::SealedReceipt { receipt: receipt_1.clone() },
        )
        .await
        .is_err(),
        "second same-name restore MUST NOT activate with first copy's receipt!"
    );
    assert_eq!(srv_2.runtime().home_mode().unwrap(), HomeMode::RestoredReadOnly);

    // First copy activates cleanly!
    verify_and_activate(&admin_1, &old_st.home_id, old_st.home_epoch, receipt_1).await;
    assert_eq!(srv_1.runtime().home_mode().unwrap(), HomeMode::Active);

    srv_1.stop().await;
    srv_2.stop().await;
    old_srv.stop().await;

    // --- Part (b): New Home B restarts AFTER old Home A sealed for B, BEFORE ConfirmIsolation ---
    let old_b_dir = dir.path().join("old-restart-succ");
    let old_b = HomeServer::start(HomeServerConfig::local(&old_b_dir, "ws-p02-succ")).await.unwrap();
    let old_b_st = old_b.runtime().status(true).unwrap();
    let old_b_admin = old_b.runtime().issue_local_operator_identity().unwrap();
    let bk_b = dir.path().join("succ-restart.wovrabk");
    old_b.runtime().create_encrypted_backup(&bk_b, pass).unwrap();

    let succ_dir = dir.path().join("succ-home-b");
    let (db_s, _, _) = restore_encrypted_backup(&bk_b, pass, &succ_dir, "home-succ-restart", now).unwrap();
    drop(db_s);

    let succ_first = HomeServer::start(HomeServerConfig::local(&succ_dir, "ws-p02-succ")).await.unwrap();
    let epoch_before = succ_first.runtime().status(true).unwrap().home_epoch;
    let succ_admin_1 = succ_first.runtime().issue_local_operator_identity().unwrap();
    let decl_before = fetch_signed_home_declaration(&succ_admin_1).await.unwrap();

    // Seal old Home A for successor B!
    let (_, rb_opt) = observe_signed_home_over_mtls(&old_b_admin, &decl_before).await.unwrap();
    let receipt_before = rb_opt.expect("old Home A must issue receipt for successor B");
    assert_eq!(old_b.runtime().home_mode().unwrap(), HomeMode::Sealed);

    // Restart successor B BEFORE calling ConfirmIsolation (its running epoch increments!).
    succ_first.stop().await;
    let succ_restarted = HomeServer::start(HomeServerConfig::local(&succ_dir, "ws-p02-succ")).await.unwrap();
    let epoch_after = succ_restarted.runtime().status(true).unwrap().home_epoch;
    assert!(
        epoch_after > epoch_before,
        "restarting successor B must advance its running epoch ({epoch_after} > {epoch_before})"
    );
    let succ_admin_2 = succ_restarted.runtime().issue_local_operator_identity().unwrap();
    let decl_after = fetch_signed_home_declaration(&succ_admin_2).await.unwrap();
    assert_eq!(
        decl_before.restore_instance_id, decl_after.restore_instance_id,
        "restore_instance_id must persist identically across restarts of successor B"
    );

    // Retry sealing from restarted B returns the exact same receipt idempotently!
    let (_, rb_retry_opt) = observe_signed_home_over_mtls(&old_b_admin, &decl_after).await.unwrap();
    let receipt_retry = rb_retry_opt.expect("retry from restarted successor B must succeed");
    assert_eq!(receipt_before, receipt_retry);

    // Restarted B activates cleanly with its bound receipt!
    verify_and_activate(&succ_admin_2, &old_b_st.home_id, old_b_st.home_epoch, receipt_before).await;
    assert_eq!(succ_restarted.runtime().home_mode().unwrap(), HomeMode::Active);

    succ_restarted.stop().await;
    old_b.stop().await;
}

#[test]
fn m3_restricted_snapshot_publish_rejects_moved_target_head_even_when_caller_passes_new_head() {
    // P0-3: When a RestrictedSnapshot was verified on frozen baseline A and target `main`
    // advances to B, passing `expected_target_head = B` MUST still be rejected by 4-way
    // baseline verification (`frozen == manifest == expected_target_head == refs/heads/main`)!
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let commit_a = init_sample_git_repo(&repo);

    // Build a RestrictedSnapshot verified against commit A.
    let stage = dir.path().join("stage-a");
    fs::create_dir_all(&stage).unwrap();
    fs::write(stage.join("hello.txt"), "baseline-v1\nverified-on-A\n").unwrap();
    let snap = create_restricted_snapshot(&stage, &["hello.txt".into()]).unwrap();

    // Advance `main` from A to B!
    fs::write(repo.join("other.txt"), "moved-to-B\n").unwrap();
    assert!(git_safe(&repo).args(["add", "-A"]).status().unwrap().success());
    assert!(git_safe(&repo).args(["commit", "-m", "advance main to B"]).status().unwrap().success());
    let commit_b =
        String::from_utf8_lossy(&git_safe(&repo).args(["rev-parse", "HEAD"]).output().unwrap().stdout)
            .trim()
            .to_owned();
    assert_ne!(commit_a, commit_b);

    // Caller tries to replay snapshot verified on A by passing `expected_target_head = commit_b`!
    let err = safe_cas_publish_restricted_snapshot(
        &repo,
        "main",
        "wovra/m3-stale-replay",
        &commit_b,
        &commit_a,
        &commit_a,
        &snap.sha256,
        &["hello.txt".into()],
        "should be rejected",
        &snap.bytes,
    )
    .unwrap_err();
    assert!(
        matches!(err, RunnerError::CasConflict(_)),
        "replaying commit-A snapshot onto moved head B must return CasConflict, got: {err:?}"
    );

    // Also reject when manifest baseline != frozen baseline, and when allowed_paths is empty!
    let err_m = safe_cas_publish_restricted_snapshot(
        &repo,
        "main",
        "wovra/m3-mismatch-manifest",
        &commit_b,
        &commit_b,
        &commit_a,
        &snap.sha256,
        &["hello.txt".into()],
        "mismatch manifest",
        &snap.bytes,
    )
    .unwrap_err();
    assert!(matches!(err_m, RunnerError::CasConflict(_)));

    let err_empty = safe_cas_publish_restricted_snapshot(
        &repo,
        "main",
        "wovra/m3-empty-allowed",
        &commit_b,
        &commit_b,
        &commit_b,
        &snap.sha256,
        &[],
        "empty allowed",
        &snap.bytes,
    )
    .unwrap_err();
    assert!(matches!(err_empty, RunnerError::CasConflict(_)));

    // Confirm ZERO review branches were created!
    let refs = String::from_utf8_lossy(
        &git_safe(&repo).args(["for-each-ref", "--format=%(refname)"]).output().unwrap().stdout,
    )
    .into_owned();
    assert!(!refs.contains("wovra/m3-stale-replay"));
    assert!(!refs.contains("wovra/m3-mismatch-manifest"));
    assert!(!refs.contains("wovra/m3-empty-allowed"));
}

#[cfg(unix)]
#[test]
fn m3_restricted_snapshot_preserves_omitted_dangling_symlink_while_applying_explicit_deletions() {
    // P0-4: Baseline commit contains a dangling symlink `broken.link` (omitted by restricted
    // snapshot into `omitted_items`), `hello.txt` (modified), and `remove_me.txt` (explicitly
    // deleted by the task). Publishing the RestrictedSnapshot MUST:
    //   1. Apply `hello.txt` edit;
    //   2. Apply explicit `deleted_paths` deletion of `remove_me.txt`;
    //   3. Preserve `broken.link` 100% untouched as a symlink (NEVER deleting omitted items)!
    use std::collections::BTreeSet;

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let _ = init_sample_git_repo(&repo);
    fs::write(repo.join("remove_me.txt"), "delete-this-file\n").unwrap();
    std::os::unix::fs::symlink("nonexistent-target-keep-me", repo.join("broken.link")).unwrap();
    assert!(git_safe(&repo).args(["add", "-A"]).status().unwrap().success());
    assert!(
        git_safe(&repo)
            .args(["commit", "-m", "add remove_me and dangling symlink"])
            .status()
            .unwrap()
            .success()
    );
    let baseline =
        String::from_utf8_lossy(&git_safe(&repo).args(["rev-parse", "HEAD"]).output().unwrap().stdout)
            .trim()
            .to_owned();

    let allowed = vec!["hello.txt".to_owned(), "remove_me.txt".to_owned(), "broken.link".to_owned()];
    let init_snap = create_restricted_snapshot_from_git_commit(&repo, &baseline, &allowed).unwrap();
    assert!(init_snap.included_paths.contains(&"hello.txt".to_owned()));
    assert!(init_snap.included_paths.contains(&"remove_me.txt".to_owned()));
    assert!(!init_snap.included_paths.contains(&"broken.link".to_owned()));
    assert!(
        init_snap
            .omitted_items
            .iter()
            .any(|s| s.contains("broken.link") && s.contains("dangling_symlink_rejected")),
        "dangling symlink must appear in omitted_items: {:?}",
        init_snap.omitted_items
    );

    // Extract into isolated workdir, edit `hello.txt`, delete `remove_me.txt`.
    let work = dir.path().join("work");
    let _ = extract_restricted_snapshot(&init_snap.bytes, &work).unwrap();
    fs::write(work.join("hello.txt"), "baseline-v1\nupdated-safely\n").unwrap();
    fs::remove_file(work.join("remove_me.txt")).unwrap();

    let baseline_delivered: BTreeSet<String> = init_snap.included_paths.iter().cloned().collect();
    let out_snap =
        create_restricted_snapshot_with_baseline(&work, &allowed, Some(&baseline_delivered)).unwrap();
    assert_eq!(out_snap.included_paths, vec!["hello.txt".to_owned()]);
    assert_eq!(out_snap.deleted_paths, vec!["remove_me.txt".to_owned()]);
    assert!(
        !out_snap.deleted_paths.contains(&"broken.link".to_owned()),
        "omitted dangling symlink must NEVER be placed in deleted_paths!"
    );

    // Publish atomically onto review branch and inspect tree entries!
    let _published = safe_cas_publish_restricted_snapshot(
        &repo,
        "main",
        "wovra/m3-p04-dangling",
        &baseline,
        &baseline,
        &baseline,
        &out_snap.sha256,
        &allowed,
        "feat: preserve omitted dangling symlink",
        &out_snap.bytes,
    )
    .unwrap();

    let hello_out =
        git_safe(&repo).args(["show", "refs/heads/wovra/m3-p04-dangling:hello.txt"]).output().unwrap();
    assert!(hello_out.status.success());
    assert_eq!(String::from_utf8_lossy(&hello_out.stdout), "baseline-v1\nupdated-safely\n");

    let rm_out =
        git_safe(&repo).args(["show", "refs/heads/wovra/m3-p04-dangling:remove_me.txt"]).output().unwrap();
    assert!(!rm_out.status.success(), "explicitly deleted remove_me.txt must be deleted");

    let link_tree = git_safe(&repo)
        .args(["ls-tree", "refs/heads/wovra/m3-p04-dangling", "broken.link"])
        .output()
        .unwrap();
    assert!(link_tree.status.success());
    let tree_line = String::from_utf8_lossy(&link_tree.stdout);
    assert!(
        tree_line.starts_with("120000 "),
        "omitted dangling symlink MUST remain intact as mode 120000 symlink, got: {tree_line:?}"
    );
    let link_target =
        git_safe(&repo).args(["show", "refs/heads/wovra/m3-p04-dangling:broken.link"]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&link_target.stdout), "nonexistent-target-keep-me");
}

#[cfg(unix)]
#[test]
fn m3_git_diff_no_renames_rejects_cross_scope_rename_in_executor_and_verifier() {
    // P1-6: Moving/renaming an unauthorized file (`secret/outside.txt`) into `allowed/inside.txt`
    // with 100% identical content MUST NOT bypass path scope checks via Git rename detection!
    // Both executor (`--no-renames -z`) AND verifier (`--no-renames -z`) must reject it!
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let _ = init_sample_git_repo(&repo);
    fs::create_dir_all(repo.join("secret")).unwrap();
    fs::create_dir_all(repo.join("allowed")).unwrap();
    let large_body = "identical-content-line-for-100-percent-git-rename-detection\n".repeat(40);
    fs::write(repo.join("secret/outside.txt"), &large_body).unwrap();
    fs::write(repo.join("allowed/inside.txt"), "orig\n").unwrap();
    assert!(git_safe(&repo).args(["add", "-A"]).status().unwrap().success());
    assert!(
        git_safe(&repo)
            .args(["commit", "-m", "add secret/outside and allowed/inside"])
            .status()
            .unwrap()
            .success()
    );
    let baseline =
        String::from_utf8_lossy(&git_safe(&repo).args(["rev-parse", "HEAD"]).output().unwrap().stdout)
            .trim()
            .to_owned();

    // 1. Construct a Git bundle that performs an exact 100% rename `git mv secret/outside.txt allowed/inside.txt`!
    let bundle_handoff = create_git_bundle_from_worktree(
        &repo,
        &baseline,
        "att-cross-scope-rename",
        "cross-scope rename from secret to allowed",
        |iso_dir| {
            fs::remove_file(iso_dir.join("secret/outside.txt"))?;
            fs::write(iso_dir.join("allowed/inside.txt"), &large_body)?;
            Ok(())
        },
    )
    .unwrap();

    // Verifier WITH `--no-renames -z` MUST catch `secret/outside.txt` and REJECT BEFORE `test_cmd`!
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    let ver_res = verify_git_bundle_in_isolated_repo_checked(
        &repo,
        &baseline,
        &bundle_handoff.bundle_bytes,
        "true",
        &["allowed/inside.txt".into()],
        &iso,
    )
    .unwrap();
    assert!(
        !ver_res.passed,
        "verifier MUST reject cross-scope rename (secret/outside.txt -> allowed/inside.txt) even when test_cmd=`true`!"
    );
    let ver_log = String::from_utf8_lossy(&ver_res.log_bytes);
    assert!(
        ver_log.contains("secret/outside.txt") && ver_log.contains("out-of-scope"),
        "expected out-of-scope rejection naming secret/outside.txt, got: {ver_log}"
    );

    // 2. Executor side (`create_git_bundle_from_worktree_scoped` with `allowed_paths = Some(["allowed/inside.txt"])`):
    //    even if the tool runs `mv secret/outside.txt allowed/inside.txt` in the worktree, the
    //    private index MUST NOT stage the unauthorized deletion of `secret/outside.txt`!
    let scoped = create_git_bundle_from_worktree_scoped(
        &repo,
        &baseline,
        "att-scoped-rename-guard",
        "scoped guard",
        Some(&["allowed/inside.txt".to_owned()]),
        |iso_dir| {
            fs::remove_file(iso_dir.join("secret/outside.txt"))?;
            fs::write(iso_dir.join("allowed/inside.txt"), &large_body)?;
            Ok(())
        },
    )
    .unwrap();
    // Verifier confirms `secret/outside.txt` was NOT touched in the scoped bundle!
    let scoped_ver = verify_git_bundle_in_isolated_repo_checked(
        &repo,
        &baseline,
        &scoped.bundle_bytes,
        "test -f secret/outside.txt",
        &["allowed/inside.txt".into()],
        &iso,
    )
    .unwrap();
    assert!(
        scoped_ver.passed,
        "scoped executor private index must preserve secret/outside.txt untouched: {}",
        String::from_utf8_lossy(&scoped_ver.log_bytes)
    );
}

// =========================================================================
// Gate 3 Round 5 Regression Tests (P0-1, P0-2, P0-3, P1-5)
// =========================================================================

#[cfg(unix)]
#[tokio::test]
async fn m3_symbolic_baseline_resolved_to_oid_at_submit_and_publish_rejects_moved_branch_and_symbolic_refs() {
    // P0-1:
    // 1. Submitting with `--baseline main` when Home has `repo_dir` at commit A resolves `"main"`
    //    into immutable 40-hex OID `commit_a` at submit time!
    // 2. Submitting with symbolic `"main"` when Home has NO `repo_dir` is REJECTED immediately!
    // 3. Verifier & publisher strictly reject symbolic refs (`main`, `HEAD`) without calling `rev-parse`!
    // 4. After verifying a RestrictedSnapshot on `commit_a` (submitted as `--baseline main`),
    //    advancing `main` to `commit_b` and calling publish with `expected_target_head = commit_b`
    //    is REJECTED (`CasConflict`) because frozen OID is `commit_a`, NOT `commit_b`!
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let commit_a = init_sample_git_repo(&repo);
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);

    // Sub-check A: Home WITHOUT `repo_dir` MUST reject symbolic `repo_baseline: "main"`!
    let srv_no_repo =
        HomeServer::start(HomeServerConfig::local(dir.path().join("home-norepo"), "ws-p01-norepo"))
            .await
            .unwrap();
    let sym_err = srv_no_repo
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "symbolic ref without repo".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: None,
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: None,
            repo_baseline: Some("main".into()),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("true".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: false,
        })
        .unwrap_err();
    assert!(
        sym_err.to_string().contains("ERR_INVALID_BASELINE"),
        "symbolic baseline without Home repo_dir must be rejected, got: {sym_err}"
    );
    srv_no_repo.stop().await;

    // Sub-check B: Home WITH `repo_dir` resolves `--baseline main` -> immutable `commit_a` OID!
    let mut cfg = HomeServerConfig::local(dir.path().join("home-repo"), "ws-p01-repo");
    cfg.project_defaults = ProjectTaskDefaults::from_workspace_dir(repo.clone());
    let srv = HomeServer::start(cfg).await.unwrap();
    let sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: Some("t-sym-main".into()),
            session: "main".into(),
            prompt: "submit with symbolic main".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: None,
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: Some("main".into()),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("grep -q verified-on-a hello.txt".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: false,
        })
        .unwrap();
    let frozen_pl = srv.runtime().get_task_payload(&sub.task_id).unwrap().expect("frozen payload must exist");
    let frozen_oid = frozen_pl.baseline_commit.expect("frozen baseline_commit must be resolved");
    assert_eq!(
        frozen_oid, commit_a,
        "Home must resolve symbolic 'main' to immutable OID commit_a at submit time!"
    );
    assert!(wovra_runner::is_immutable_git_oid(&frozen_oid));

    // Build and verify RestrictedSnapshot on frozen `commit_a`!
    let stage = dir.path().join("stage-a");
    fs::create_dir_all(&stage).unwrap();
    fs::write(stage.join("hello.txt"), "baseline-v1\nverified-on-a\n").unwrap();
    let snap = create_restricted_snapshot(&stage, &["hello.txt".into()]).unwrap();
    let vres = verify_restricted_snapshot_in_isolated_dir_checked(
        &snap.bytes,
        "grep -q verified-on-a hello.txt",
        &["hello.txt".into()],
        &iso,
    )
    .unwrap();
    assert!(vres.passed);

    // Advance `main` from A to B!
    fs::write(repo.join("advanced.txt"), "commit-B\n").unwrap();
    assert!(git_safe(&repo).args(["add", "-A"]).status().unwrap().success());
    assert!(git_safe(&repo).args(["commit", "-m", "advance main to B"]).status().unwrap().success());
    let commit_b =
        String::from_utf8_lossy(&git_safe(&repo).args(["rev-parse", "HEAD"]).output().unwrap().stdout)
            .trim()
            .to_owned();
    assert_ne!(commit_a, commit_b);

    // Publish with `expected_target_head = commit_b` MUST BE REJECTED because frozen OID is `commit_a`!
    let moved_err = safe_cas_publish_restricted_snapshot(
        &repo,
        "main",
        "wovra/m3-p01-moved",
        &commit_b,
        &frozen_oid,
        &frozen_oid,
        &snap.sha256,
        &["hello.txt".into()],
        "should reject moved branch",
        &snap.bytes,
    )
    .unwrap_err();
    assert!(matches!(moved_err, RunnerError::CasConflict(_)));

    // Passing symbolic `"main"` directly to publisher OR verifier MUST ALSO be rejected!
    let pub_sym_err = safe_cas_publish_restricted_snapshot(
        &repo,
        "main",
        "wovra/m3-p01-sym",
        &commit_b,
        "main",
        "main",
        &snap.sha256,
        &["hello.txt".into()],
        "symbolic must reject",
        &snap.bytes,
    )
    .unwrap_err();
    assert!(
        matches!(pub_sym_err, RunnerError::CasConflict(_))
            && pub_sym_err.to_string().contains("symbolic refs"),
        "publisher must reject symbolic refs directly, got: {pub_sym_err:?}"
    );
    let dummy_bundle = create_git_bundle_from_worktree(&repo, &commit_a, "att-sym-ver", "sym ver", |d| {
        fs::write(d.join("hello.txt"), "x\n")?;
        Ok(())
    })
    .unwrap();
    let ver_sym_err = verify_git_bundle_in_isolated_repo_checked(
        &repo,
        "main",
        &dummy_bundle.bundle_bytes,
        "true",
        &["hello.txt".into()],
        &iso,
    )
    .unwrap_err();
    assert!(
        matches!(ver_sym_err, RunnerError::CasConflict(_))
            && ver_sym_err.to_string().contains("symbolic refs"),
        "verifier must reject symbolic ref baseline_commit, got: {ver_sym_err:?}"
    );

    srv.stop().await;
}

#[cfg(unix)]
#[test]
fn m3_restricted_snapshot_permission_denied_aborts_packing_never_marks_deleted_while_real_delete_works() {
    // P0-2: Only `io::ErrorKind::NotFound` may be recorded into `deleted_paths`!
    // Making a delivered baseline directory or file unreadable (`chmod 000`) MUST abort snapshot
    // packing with `RunnerError::Io(PermissionDenied)` instead of recording it as deleted!
    // Restoring permissions and genuinely deleting another file records ONLY the genuine deletion.
    use std::collections::BTreeSet;
    use std::os::unix::fs::PermissionsExt;

    struct ChmodRestoreGuard(Vec<(PathBuf, u32)>);
    impl Drop for ChmodRestoreGuard {
        fn drop(&mut self) {
            for (p, mode) in self.0.iter().rev() {
                let _ = fs::set_permissions(p, fs::Permissions::from_mode(*mode));
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("work");
    let sub = root.join("sub");
    fs::create_dir_all(&sub).unwrap();
    let keep_file = sub.join("keep.txt");
    let unreadable_file = root.join("unreadable.txt");
    let del_file = root.join("remove_me.txt");
    fs::write(&keep_file, "keep-content\n").unwrap();
    fs::write(&unreadable_file, "secret-content\n").unwrap();
    fs::write(&del_file, "delete-me\n").unwrap();

    let allowed = vec!["sub/keep.txt".to_owned(), "unreadable.txt".to_owned(), "remove_me.txt".to_owned()];
    let baseline_delivered: BTreeSet<String> = allowed.iter().cloned().collect();

    // Case 1: `chmod 000` on parent directory `sub/` -> statting `sub/keep.txt` hits `PermissionDenied`!
    {
        let _guard = ChmodRestoreGuard(vec![(sub.clone(), 0o755)]);
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o000)).unwrap();
        let err =
            create_restricted_snapshot_with_baseline(&root, &allowed, Some(&baseline_delivered)).unwrap_err();
        match err {
            RunnerError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied => {}
            other => panic!(
                "chmod 000 on parent dir MUST abort packing with PermissionDenied (never mark deleted), got: {other:?}"
            ),
        }
    }

    // Case 2: `chmod 000` on leaf file `unreadable.txt` -> reading hits `PermissionDenied`!
    {
        let _guard = ChmodRestoreGuard(vec![(unreadable_file.clone(), 0o644)]);
        fs::set_permissions(&unreadable_file, fs::Permissions::from_mode(0o000)).unwrap();
        let err =
            create_restricted_snapshot_with_baseline(&root, &allowed, Some(&baseline_delivered)).unwrap_err();
        match err {
            RunnerError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied => {}
            other => panic!(
                "chmod 000 on leaf file MUST abort packing with PermissionDenied (never mark deleted), got: {other:?}"
            ),
        }
    }

    // Case 3: Genuine deletion (`fs::remove_file`) triggers `ErrorKind::NotFound` -> cleanly recorded in `deleted_paths`!
    fs::remove_file(&del_file).unwrap();
    let snap = create_restricted_snapshot_with_baseline(&root, &allowed, Some(&baseline_delivered)).unwrap();
    assert_eq!(snap.deleted_paths, vec!["remove_me.txt".to_owned()]);
    assert!(snap.included_paths.contains(&"sub/keep.txt".to_owned()));
    assert!(snap.included_paths.contains(&"unreadable.txt".to_owned()));
}

#[tokio::test]
async fn m3_live_policy_reload_narrowing_update_deletion_and_corruption_without_affecting_prior_tasks() {
    // P0-3 & P1-4:
    // While Home is running with `ProjectTaskDefaults::from_workspace_dir(repo)` (NO restart!):
    // 1. Initial `.wovra/verify.json` (`sh check_v1.sh`) + `.wovra/m3-policy.json` (`allowed_paths: ["a.txt", "b.txt"]`)
    //    -> Task 1 freezes v1 + `["a.txt", "b.txt"]`.
    // 2. Update & narrow disk policies to `sh check_v2.sh` + `allowed_paths: ["a.txt"]`
    //    -> Task 2 (AND mobile plain WSS Submit) immediately freezes v2 + `["a.txt"]`, while Task 1 stays v1 + `["a.txt", "b.txt"]`!
    // 3. Corrupt `.wovra/verify.json` with unknown field (`deny_unknown_fields`)
    //    -> Both `submit_m3_task` AND mobile plain WSS Submit fail closed with `ERR_POLICY_INVALID`!
    // 4. Delete `.wovra/verify.json`
    //    -> `submit_m3_task` fails with `ERR_MISSING_VERIFY_CMD`, and mobile plain WSS Submit is
    //       held with `wovra:blocked:missing_frozen_verify_cmd` (zero lease dispatched to online runner)!
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
    use wovra_protocol::{
        DEFAULT_MAX_FRAME, KNOWN_FEATURES, PROTOCOL_VERSION, decode, encode, envelope, freeze_command,
        v1::{self, command::Kind, envelope::Body},
    };

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let _base = init_sample_git_repo(&repo);
    let wovra_dir = repo.join(".wovra");
    fs::create_dir_all(&wovra_dir).unwrap();
    fs::write(
        wovra_dir.join("verify.json"),
        serde_json::json!({ "verify_cmd": "sh check_v1.sh" }).to_string(),
    )
    .unwrap();
    fs::write(
        wovra_dir.join("m3-policy.json"),
        serde_json::json!({ "allowed_paths": ["a.txt", "b.txt"] }).to_string(),
    )
    .unwrap();

    let mut cfg = HomeServerConfig::local(dir.path().join("home"), "ws-p03-live");
    cfg.project_defaults = ProjectTaskDefaults::from_workspace_dir(repo.clone());
    let srv = HomeServer::start(cfg).await.unwrap();
    let mobile_id =
        pair_device(&srv, "mob-p03", vec![Role::Read, Role::Submit], SessionAccessSpec::All).await;

    async fn send_plain_wss_submit(id: &PairedIdentity, cmd_id: &str, task_id: &str) -> Body {
        let tls_cfg =
            wovra_net::pki::mtls_client_config(&id.home_cert_fp, &id.client_cert_pem, &id.client_key_pem)
                .unwrap();
        let tcp = TcpStream::connect(&id.sync_addr).await.unwrap();
        let sni = server_name_for_addr(&id.sync_addr).unwrap();
        let tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
        let req = format!("wss://{}/v1/sync", id.sync_addr).into_client_request().unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
        let hello = envelope(
            &id.workspace,
            "h-p03",
            Body::Hello(v1::Hello {
                versions: vec![PROTOCOL_VERSION],
                features: KNOWN_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
                max_frame_bytes: DEFAULT_MAX_FRAME as u32,
                known_home: None,
                cursors: Default::default(),
            }),
        );
        ws.send(WsMessage::Binary(encode(&hello).unwrap().into())).await.unwrap();
        let _ = ws.next().await;
        let cmd = freeze_command(
            cmd_id,
            Kind::Submit(v1::Submit {
                task: task_id.into(),
                session: "main".into(),
                text: format!("task {task_id}"),
                input: String::new(),
                base: String::new(),
                needs: vec![],
                pinned_runner: String::new(),
                budget_units: 1,
                retry_safe: false,
            }),
        )
        .unwrap();
        let env = envelope(&id.workspace, cmd_id, Body::Command(cmd));
        ws.send(WsMessage::Binary(encode(&env).unwrap().into())).await.unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        let WsMessage::Binary(bytes) = reply else {
            panic!("expected binary reply");
        };
        decode(&bytes, DEFAULT_MAX_FRAME).unwrap().body.unwrap()
    }

    // 1. Initial submit freezes v1 + [a.txt, b.txt].
    let t1 = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: Some("t-pol-1".into()),
            session: "main".into(),
            prompt: "task 1".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: None,
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: None,
            repo_baseline: None,
            allowed_paths: vec![],
            verify_cmd: None,
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();
    let pl1 = srv.runtime().get_task_payload(&t1.task_id).unwrap().unwrap();
    assert_eq!(pl1.verify_cmd.as_deref(), Some("sh check_v1.sh"));
    assert_eq!(pl1.allowed_paths, vec!["a.txt".to_owned(), "b.txt".to_owned()]);

    // 2. Live narrow & update policy files while Home is STILL RUNNING!
    fs::write(
        wovra_dir.join("verify.json"),
        serde_json::json!({ "verify_cmd": "sh check_v2.sh" }).to_string(),
    )
    .unwrap();
    fs::write(
        wovra_dir.join("m3-policy.json"),
        serde_json::json!({ "allowed_paths": ["a.txt"] }).to_string(),
    )
    .unwrap();

    let t2 = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: Some("t-pol-2".into()),
            session: "main".into(),
            prompt: "task 2".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: None,
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: None,
            repo_baseline: None,
            allowed_paths: vec![],
            verify_cmd: None,
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();
    let pl2 = srv.runtime().get_task_payload(&t2.task_id).unwrap().unwrap();
    assert_eq!(pl2.verify_cmd.as_deref(), Some("sh check_v2.sh"));
    assert_eq!(pl2.allowed_paths, vec!["a.txt".to_owned()]);

    // Mobile plain WSS Submit also picks up live narrowed v2 immediately!
    let mob_r2 = send_plain_wss_submit(&mobile_id, "mob-pol-2", "t-mob-pol-2").await;
    assert!(matches!(mob_r2, Body::Accepted(_)));
    let pl_mob2 = srv.runtime().get_task_payload("t-mob-pol-2").unwrap().unwrap();
    assert_eq!(pl_mob2.verify_cmd.as_deref(), Some("sh check_v2.sh"));
    assert_eq!(pl_mob2.allowed_paths, vec!["a.txt".to_owned()]);

    // Task 1's already-frozen payload MUST remain untouched (v1 + [a.txt, b.txt])!
    let pl1_again = srv.runtime().get_task_payload(&t1.task_id).unwrap().unwrap();
    assert_eq!(pl1_again.verify_cmd.as_deref(), Some("sh check_v1.sh"));
    assert_eq!(pl1_again.allowed_paths, vec!["a.txt".to_owned(), "b.txt".to_owned()]);

    // 3. Corrupt `.wovra/verify.json` with an unknown field (`deny_unknown_fields`!) -> FAIL CLOSED!
    fs::write(
        wovra_dir.join("verify.json"),
        serde_json::json!({ "verify_cmd": "sh check_v2.sh", "unknown_extra": 42 }).to_string(),
    )
    .unwrap();
    let corrupt_err = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: Some("t-pol-corrupt".into()),
            session: "main".into(),
            prompt: "corrupt policy".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: None,
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: None,
            repo_baseline: None,
            allowed_paths: vec![],
            verify_cmd: None,
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap_err();
    assert!(
        corrupt_err.to_string().contains("ERR_POLICY_INVALID"),
        "unknown field in .wovra/verify.json must fail closed, got: {corrupt_err}"
    );
    let mob_corrupt = send_plain_wss_submit(&mobile_id, "mob-pol-corrupt", "t-mob-corrupt").await;
    assert!(
        matches!(mob_corrupt, Body::Error(ref e) if e.message.contains("ERR_POLICY_INVALID")),
        "mobile plain submit must fail closed on corrupt .wovra/verify.json, got: {mob_corrupt:?}"
    );

    // 4. Delete `.wovra/verify.json` -> admin submit rejected (`ERR_MISSING_VERIFY_CMD`) and
    //    mobile plain submit blocked from leasing to online runner!
    fs::remove_file(wovra_dir.join("verify.json")).unwrap();
    let del_err = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: Some("t-pol-deleted".into()),
            session: "main".into(),
            prompt: "deleted policy".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: None,
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: None,
            repo_baseline: None,
            allowed_paths: vec![],
            verify_cmd: None,
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap_err();
    assert!(
        del_err.to_string().contains("ERR_MISSING_VERIFY_CMD"),
        "deleting .wovra/verify.json must reject next submit without verify_cmd, got: {del_err}"
    );
    let mob_del = send_plain_wss_submit(&mobile_id, "mob-pol-del", "t-mob-del").await;
    assert!(matches!(mob_del, Body::Accepted(_)));
    let del_view = srv
        .runtime()
        .list_m3_tasks(Some("main"))
        .unwrap()
        .into_iter()
        .find(|t| t.task_id == "t-mob-del")
        .unwrap();
    assert_eq!(del_view.state, "queued");
    assert!(
        del_view.routing_reason.contains("missing frozen verify_cmd"),
        "deleted policy must hold plain submit with missing_frozen_verify_cmd, got: {}",
        del_view.routing_reason
    );

    srv.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn m3_verify_timeout_kills_hanging_process_and_stale_verify_renew_rejected() {
    // P1-5:
    // Part 1: Hanging verifier (`sleep 30` with 600ms async exec timeout) kills process group,
    //         stops `VerifyRenew`, and commits `failed` promptly (NEVER stuck in `Verifying`!).
    // Part 2: Late `VerifyRenew` carrying an OLD `assignment_id` (or wrong `attempt_id`/`rev`)
    //         from the SAME verifier device is strictly REJECTED by Home and NEVER alters the
    //         new live assignment's `dispatched_at_ms`, while matching live `assignment_id` renews!
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
    use wovra_net::RunnerControlFrame;
    use wovra_protocol::{
        DEFAULT_MAX_FRAME, KNOWN_FEATURES, PROTOCOL_VERSION, encode, envelope,
        v1::{self, envelope::Body},
    };

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let _ = init_sample_git_repo(&repo);
    fs::write(repo.join("hang.sh"), "#!/bin/sh\nsleep 30\n").unwrap();
    assert!(git_safe(&repo).args(["add", "hang.sh"]).status().unwrap().success());
    assert!(git_safe(&repo).args(["commit", "-m", "add hang.sh"]).status().unwrap().success());
    let baseline =
        String::from_utf8_lossy(&git_safe(&repo).args(["rev-parse", "HEAD"]).output().unwrap().stdout)
            .trim()
            .to_owned();

    let mut cfg = HomeServerConfig::local(dir.path().join("home"), "ws-p15");
    cfg.tick_interval_ms = 50;
    let srv = HomeServer::start(cfg).await.unwrap();
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);

    let exec_id =
        pair_device(&srv, "r-p15-exec", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let ver_id =
        pair_device(&srv, "r-p15-ver", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;

    // --- Part 1: Hanging verification test killed promptly by async exec timeout ---
    struct HangingTimedVerifier {
        repo: PathBuf,
        killed_flag: Arc<AtomicBool>,
    }
    impl TaskVerifier for HangingTimedVerifier {
        fn verify(&self, ctx: TaskVerificationContext) -> BoxFuture<Result<TaskVerificationOutput>> {
            let repo = self.repo.clone();
            let killed = Arc::clone(&self.killed_flag);
            Box::pin(async move {
                let staging = ctx.work_dir.join("hang-ver");
                let bytes = download_artifact_bytes(
                    &ctx.identity,
                    &ctx.session,
                    &ctx.manifest.bundle_or_patch_object,
                    &staging,
                )
                .await?;
                let (_c_tx, c_rx) = tokio::sync::watch::channel(false);
                let (_d_tx, d_rx) =
                    tokio::sync::watch::channel(Some(std::time::Instant::now() + Duration::from_millis(600)));
                let res = verify_git_bundle_in_isolated_repo_async(
                    &repo,
                    &ctx.manifest.baseline_commit,
                    &bytes,
                    "sh hang.sh",
                    &ctx.expected_allowed_paths,
                    &ctx.isolation,
                    c_rx,
                    d_rx,
                )
                .await;
                let Err(RunnerError::Cancelled(why)) = res else {
                    panic!("expected Cancelled on 600ms timeout of sleep 30, got: {res:?}");
                };
                killed.store(true, Ordering::SeqCst);
                let log_sha = upload_artifact_bytes(
                    &ctx.identity,
                    &ctx.session,
                    format!("timed out: {why}\n").as_bytes(),
                )
                .await?;
                Ok(TaskVerificationOutput {
                    passed: false,
                    exit_code: 124,
                    log_object: Some(log_sha),
                    result_commit_or_patch: ctx.manifest.result_commit_or_patch,
                    summary: format!("verification timed out: {why}"),
                })
            })
        }
    }

    let killed_flag = Arc::new(AtomicBool::new(false));
    let r_exec = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-p15-exec",
        exec_id,
        dir.path().join("re.db"),
        dir.path().join("re-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![baseline.clone()],
            isolation_level: iso.isolation_level,
            free_slots: 2,
            on_ac_power: true,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: true,
            can_verify: false,
            supported_engines: vec!["codex".into()],
            ..Default::default()
        },
        iso.clone(),
        Arc::new(GitBundleExecutor {
            sender_repo: repo.clone(),
            baseline_commit: baseline.clone(),
            large_payload_pad: false,
            last_handoff: Arc::new(Mutex::new(None)),
            saw_payload: Arc::new(AtomicBool::new(false)),
        }),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();
    let r_ver = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-p15-ver",
        ver_id.clone(),
        dir.path().join("rv.db"),
        dir.path().join("rv-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            toolchains: vec!["git".into()],
            repo_baselines: vec![baseline.clone()],
            isolation_level: iso.isolation_level,
            free_slots: 0,
            on_ac_power: true,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: false,
            can_verify: true,
            supported_engines: vec![],
            ..Default::default()
        },
        iso.clone(),
        Arc::new(DelayedCancelExecutor {
            cancelled: Arc::new(AtomicBool::new(false)),
            exited: Arc::new(AtomicBool::new(false)),
            launch_counter: Arc::new(AtomicUsize::new(0)),
            exit_delay_ms: 0,
        }),
        Arc::new(HangingTimedVerifier { repo: repo.clone(), killed_flag: Arc::clone(&killed_flag) }),
    ))
    .await
    .unwrap();

    for _ in 0..30 {
        if srv.runtime().list_runners().unwrap().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let t0 = std::time::Instant::now();
    let sub1 = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "hanging verify task".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: Some("r-p15-ver".into()),
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: Some(baseline.clone()),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("sh check.sh".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    let mut failed_cleanly = false;
    for _ in 0..100 {
        let tasks = srv.runtime().list_m3_tasks(Some("main")).unwrap();
        if let Some(t) = tasks.iter().find(|x| x.task_id == sub1.task_id)
            && t.state == "failed"
            && t.verification_status == "failed"
        {
            failed_cleanly = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(failed_cleanly, "hanging verification must time out and converge to failed!");
    assert!(killed_flag.load(Ordering::SeqCst));
    assert!(
        t0.elapsed() < Duration::from_secs(6),
        "hanging sleep 30 must be killed promptly well before 30s, elapsed {:?}",
        t0.elapsed()
    );
    r_ver.stop().await;

    // --- Part 2: Stale VerifyRenew with old assignment_id/attempt_id/rev is rejected ---
    // Connect raw verifier WSS over `/v1/runner` so we can directly inspect assignment_id_1 vs
    // assignment_id_2 and send stale vs authentic `VerifyRenew` frames!
    let sub2 = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "stale renew task".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: Some("r-p15-ver".into()),
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: Some(baseline),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("sh check.sh".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    // Wait until task2 finishes execution and enters `verifying` (waiting for r-p15-ver).
    for _ in 0..80 {
        let tasks = srv.runtime().list_m3_tasks(Some("main")).unwrap();
        if tasks.iter().any(|t| t.task_id == sub2.task_id && t.state == "verifying") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    async fn connect_raw_verifier(
        id: &PairedIdentity,
        iso: &wovra_runner::PlatformIsolation,
    ) -> tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>> {
        let tls_cfg =
            wovra_net::pki::mtls_client_config(&id.home_cert_fp, &id.client_cert_pem, &id.client_key_pem)
                .unwrap();
        let tcp = TcpStream::connect(&id.sync_addr).await.unwrap();
        let sni = server_name_for_addr(&id.sync_addr).unwrap();
        let tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
        let req = format!("wss://{}/v1/runner", id.sync_addr).into_client_request().unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
        let hello = envelope(
            &id.workspace,
            "v-h",
            Body::Hello(v1::Hello {
                versions: vec![PROTOCOL_VERSION],
                features: KNOWN_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
                max_frame_bytes: DEFAULT_MAX_FRAME as u32,
                known_home: None,
                cursors: Default::default(),
            }),
        );
        ws.send(WsMessage::Binary(encode(&hello).unwrap().into())).await.unwrap();
        let _ = ws.next().await;
        let caps = RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            isolation_level: iso.isolation_level,
            free_slots: 0,
            on_ac_power: true,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: false,
            can_verify: true,
            supported_engines: vec![],
            ..Default::default()
        };
        ws.send(WsMessage::Text(
            serde_json::to_string(&RunnerControlFrame::RegisterCapabilities(caps)).unwrap().into(),
        ))
        .await
        .unwrap();
        ws
    }

    // First connection receives assignment #1 (`asg1`).
    let mut ws1 = connect_raw_verifier(&ver_id, &iso).await;
    let mut asg1 = None;
    for _ in 0..40 {
        if let Some(a) = srv.runtime().get_verification_assignment(&sub2.task_id).unwrap()
            && a.assigned_verifier_device_id.as_deref() == Some("r-p15-ver")
            && !a.assignment_id.is_empty()
        {
            asg1 = Some(a);
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let asg1 = asg1.expect("first assignment must be minted");
    let _ = ws1.close(None).await;
    drop(ws1);

    // Wait briefly so disconnect resets assignment, then reconnect SAME device -> gets NEW `asg2`!
    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut ws2 = connect_raw_verifier(&ver_id, &iso).await;
    let mut asg2 = None;
    for _ in 0..40 {
        if let Some(a) = srv.runtime().get_verification_assignment(&sub2.task_id).unwrap()
            && a.assigned_verifier_device_id.as_deref() == Some("r-p15-ver")
            && !a.assignment_id.is_empty()
            && a.assignment_id != asg1.assignment_id
        {
            asg2 = Some(a);
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let asg2 = asg2.expect("reconnected verifier must receive a distinct assignment_id");
    assert_ne!(asg1.assignment_id, asg2.assignment_id);

    tokio::time::sleep(Duration::from_millis(120)).await;
    // Send STALE VerifyRenew carrying OLD `asg1.assignment_id` + wrong attempt_id + wrong rev!
    for stale in [
        RunnerControlFrame::VerifyRenew {
            task_id: asg2.task_id.clone(),
            attempt_id: asg2.attempt_id.clone(),
            rev: asg2.rev,
            assignment_id: asg1.assignment_id.clone(),
        },
        RunnerControlFrame::VerifyRenew {
            task_id: asg2.task_id.clone(),
            attempt_id: "stale-attempt-999".into(),
            rev: asg2.rev,
            assignment_id: asg2.assignment_id.clone(),
        },
        RunnerControlFrame::VerifyRenew {
            task_id: asg2.task_id.clone(),
            attempt_id: asg2.attempt_id.clone(),
            rev: asg2.rev + 99,
            assignment_id: asg2.assignment_id.clone(),
        },
    ] {
        ws2.send(WsMessage::Text(serde_json::to_string(&stale).unwrap().into())).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after_stale = srv.runtime().get_verification_assignment(&sub2.task_id).unwrap().unwrap();
    assert_eq!(
        after_stale.dispatched_at_ms, asg2.dispatched_at_ms,
        "stale VerifyRenew with old assignment_id/attempt_id/rev MUST NOT advance dispatched_at_ms!"
    );

    // Now send authentic VerifyRenew matching exact live `(task_id, attempt_id, rev, assignment_id)`!
    let live_renew = RunnerControlFrame::VerifyRenew {
        task_id: asg2.task_id.clone(),
        attempt_id: asg2.attempt_id.clone(),
        rev: asg2.rev,
        assignment_id: asg2.assignment_id.clone(),
    };
    ws2.send(WsMessage::Text(serde_json::to_string(&live_renew).unwrap().into())).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after_live = srv.runtime().get_verification_assignment(&sub2.task_id).unwrap().unwrap();
    assert!(
        after_live.dispatched_at_ms > asg2.dispatched_at_ms,
        "matching live VerifyRenew MUST advance dispatched_at_ms ({} > {})",
        after_live.dispatched_at_ms,
        asg2.dispatched_at_ms
    );

    // P1-4: Stale VerifyRelease carrying OLD `asg1.assignment_id` MUST NOT reset live `asg2`!
    let stale_release = RunnerControlFrame::VerifyRelease {
        task_id: asg2.task_id.clone(),
        attempt_id: asg2.attempt_id.clone(),
        rev: asg2.rev,
        assignment_id: asg1.assignment_id.clone(),
        reason: "stale release from old assignment".into(),
    };
    ws2.send(WsMessage::Text(serde_json::to_string(&stale_release).unwrap().into())).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after_stale_rel = srv
        .runtime()
        .get_verification_assignment(&sub2.task_id)
        .unwrap()
        .expect("stale VerifyRelease MUST NOT delete live assignment");
    assert_eq!(
        after_stale_rel.assigned_verifier_device_id.as_deref(),
        Some("r-p15-ver"),
        "stale VerifyRelease with old assignment_id MUST NOT clear live assignment!"
    );
    assert_eq!(after_stale_rel.assignment_id, asg2.assignment_id);

    // P1-4: Stale VerifyReport carrying OLD `asg1.assignment_id` MUST be rejected (accepted=false),
    // leaving `asg2` intact and writing ZERO receipt!
    let stale_report = RunnerControlFrame::VerifyReport {
        task_id: asg2.task_id.clone(),
        attempt_id: asg2.attempt_id.clone(),
        rev: asg2.rev,
        assignment_id: asg1.assignment_id.clone(),
        manifest_digest: asg2.manifest_digest.clone(),
        result_commit_or_patch: "0000000000000000000000000000000000000000".into(),
        passed: true,
        exit_code: 0,
        log_object: None,
        summary: "stale assignment report".into(),
    };
    ws2.send(WsMessage::Text(serde_json::to_string(&stale_report).unwrap().into())).await.unwrap();
    let mut got_stale_reject_ack = false;
    for _ in 0..8 {
        if let Ok(Some(Ok(WsMessage::Text(txt)))) =
            tokio::time::timeout(Duration::from_secs(2), ws2.next()).await
            && let Ok(RunnerControlFrame::VerifyReportAck {
                task_id,
                attempt_id,
                assignment_id,
                accepted,
                ..
            }) = serde_json::from_str::<RunnerControlFrame>(txt.as_str())
            && task_id == asg2.task_id
            && attempt_id == asg2.attempt_id
            && assignment_id == asg1.assignment_id
        {
            assert!(!accepted, "stale VerifyReport with old assignment_id MUST be rejected (accepted=false)");
            got_stale_reject_ack = true;
            break;
        }
    }
    assert!(got_stale_reject_ack, "Home must send VerifyReportAck(accepted=false) for stale assignment_id");
    assert!(
        srv.runtime().verify_receipt(&asg2.task_id, &asg2.attempt_id, "r-p15-ver").unwrap().is_none(),
        "rejected stale VerifyReport MUST NOT write m3_verify_receipt"
    );
    assert_eq!(
        srv.runtime().get_verification_assignment(&sub2.task_id).unwrap().unwrap().assignment_id,
        asg2.assignment_id
    );

    // Transfer the verifier role while the old socket is still live. Use a Ping on each
    // connection as an ordering barrier for registration and renewal.
    let mut replacement = connect_raw_verifier(&ver_id, &iso).await;
    replacement.send(WsMessage::Ping(vec![3].into())).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(frame)) = replacement.next().await {
            if matches!(frame, WsMessage::Pong(_)) {
                return;
            }
        }
        panic!("replacement connection closed before registering");
    })
    .await
    .unwrap();
    ws2.send(WsMessage::Text(serde_json::to_string(&live_renew).unwrap().into())).await.unwrap();
    ws2.send(WsMessage::Ping(vec![2].into())).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(frame)) = ws2.next().await {
            if matches!(frame, WsMessage::Pong(_)) {
                return;
            }
        }
        panic!("old connection closed before its renewal was processed");
    })
    .await
    .unwrap();
    let saved = srv.runtime().get_verification_assignment(&sub2.task_id).unwrap().unwrap();
    assert_eq!(saved.dispatched_at_ms, after_live.dispatched_at_ms);

    ws2.close(None).await.unwrap();
    drop(ws2);
    tokio::time::sleep(Duration::from_millis(120)).await;
    let after_close = srv.runtime().get_verification_assignment(&sub2.task_id).unwrap().unwrap();
    assert_eq!(after_close.assignment_id, asg2.assignment_id);
    replacement.send(WsMessage::Text(serde_json::to_string(&live_renew).unwrap().into())).await.unwrap();
    replacement.send(WsMessage::Ping(vec![4].into())).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(frame)) = replacement.next().await {
            if matches!(frame, WsMessage::Pong(_)) {
                return;
            }
        }
        panic!("replacement connection closed before renewing");
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let renewed = srv.runtime().get_verification_assignment(&sub2.task_id).unwrap().unwrap();
            assert_eq!(renewed.assignment_id, asg2.assignment_id);
            if renewed.dispatched_at_ms > saved.dispatched_at_ms {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("winning connection must renew the unchanged assignment");
    let mut ws2 = replacement;

    // P1-4: Live VerifyReport carrying exact `asg2.assignment_id` + real uploaded log commits cleanly!
    let live_log_sha = upload_artifact_bytes(&ver_id, "main", b"live verify ok\n").await.unwrap();
    let parsed_manifest: ArtifactManifest = serde_json::from_str(&asg2.manifest_json).unwrap();
    let live_report = RunnerControlFrame::VerifyReport {
        task_id: asg2.task_id.clone(),
        attempt_id: asg2.attempt_id.clone(),
        rev: asg2.rev,
        assignment_id: asg2.assignment_id.clone(),
        manifest_digest: asg2.manifest_digest.clone(),
        result_commit_or_patch: parsed_manifest.result_commit_or_patch,
        passed: true,
        exit_code: 0,
        log_object: Some(live_log_sha),
        summary: "live assignment report".into(),
    };
    ws2.send(WsMessage::Text(serde_json::to_string(&live_report).unwrap().into())).await.unwrap();
    let mut got_live_ack = false;
    for _ in 0..8 {
        if let Ok(Some(Ok(WsMessage::Text(txt)))) =
            tokio::time::timeout(Duration::from_secs(2), ws2.next()).await
            && let Ok(RunnerControlFrame::VerifyReportAck {
                task_id,
                attempt_id,
                assignment_id,
                accepted,
                ..
            }) = serde_json::from_str::<RunnerControlFrame>(txt.as_str())
            && task_id == asg2.task_id
            && attempt_id == asg2.attempt_id
            && assignment_id == asg2.assignment_id
            && accepted
        {
            got_live_ack = true;
            break;
        }
    }
    assert!(got_live_ack, "live VerifyReport with asg2.assignment_id must commit");

    // Post-commit: stale `asg1` replay is STILL rejected (accepted=false), while `asg2` replay is idempotent (accepted=true)!
    ws2.send(WsMessage::Text(serde_json::to_string(&stale_report).unwrap().into())).await.unwrap();
    let mut stale_after_commit_rejected = false;
    for _ in 0..8 {
        if let Ok(Some(Ok(WsMessage::Text(txt)))) =
            tokio::time::timeout(Duration::from_secs(2), ws2.next()).await
            && let Ok(RunnerControlFrame::VerifyReportAck { assignment_id, accepted, .. }) =
                serde_json::from_str::<RunnerControlFrame>(txt.as_str())
            && assignment_id == asg1.assignment_id
        {
            assert!(!accepted);
            stale_after_commit_rejected = true;
            break;
        }
    }
    assert!(stale_after_commit_rejected);

    ws2.send(WsMessage::Text(serde_json::to_string(&live_report).unwrap().into())).await.unwrap();
    let mut live_replay_acked = false;
    for _ in 0..8 {
        if let Ok(Some(Ok(WsMessage::Text(txt)))) =
            tokio::time::timeout(Duration::from_secs(2), ws2.next()).await
            && let Ok(RunnerControlFrame::VerifyReportAck { assignment_id, accepted, .. }) =
                serde_json::from_str::<RunnerControlFrame>(txt.as_str())
            && assignment_id == asg2.assignment_id
            && accepted
        {
            live_replay_acked = true;
            break;
        }
    }
    assert!(live_replay_acked);

    let _ = ws2.close(None).await;
    r_exec.stop().await;
    srv.stop().await;
}

/// Gate 3 R6 P0-1 regression:
/// Ordinary WSS `Submit` MUST check `HomeDb` for an existing idempotent receipt BEFORE reading
/// live policy files or running `git rev-parse` on an explicit baseline branch!
///   (a) Commit plain Submit -> corrupt `.wovra/verify.json` -> replay exact same frame ->
///       MUST return idempotent `Accepted` (while same command_id with different payload returns
///       `ID_REUSED`, and a brand-new command_id fails closed with `ERR_POLICY_INVALID`).
///   (b) Commit plain Submit with explicit branch `base = "feat-r6-ephemeral"` -> delete branch ->
///       replay exact same frame -> MUST return idempotent `Accepted` (while a brand-new command_id
///       referencing the deleted branch fails).
#[tokio::test]
async fn m3_plain_submit_lost_ack_replay_returns_accepted_after_policy_corruption_and_branch_deletion() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
    use wovra_protocol::{
        DEFAULT_MAX_FRAME, KNOWN_FEATURES, PROTOCOL_VERSION, decode, encode, envelope, freeze_command,
        v1::{self, ErrorCode, command::Kind, envelope::Body},
    };

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let commit_a = init_sample_git_repo(&repo);
    let wovra_dir = repo.join(".wovra");
    fs::create_dir_all(&wovra_dir).unwrap();
    fs::write(wovra_dir.join("verify.json"), serde_json::json!({ "verify_cmd": "sh check.sh" }).to_string())
        .unwrap();
    fs::write(
        wovra_dir.join("m3-policy.json"),
        serde_json::json!({ "allowed_paths": ["hello.txt"] }).to_string(),
    )
    .unwrap();

    let mut cfg = HomeServerConfig::local(dir.path().join("home"), "ws-r6-p01");
    cfg.project_defaults = ProjectTaskDefaults::from_workspace_dir(repo.clone());
    let srv = HomeServer::start(cfg).await.unwrap();
    let mobile =
        pair_device(&srv, "mob-r6-p01", vec![Role::Read, Role::Submit], SessionAccessSpec::All).await;

    async fn send_raw_cmd(id: &PairedIdentity, frame: v1::CommandFrame) -> Body {
        let tls_cfg =
            wovra_net::pki::mtls_client_config(&id.home_cert_fp, &id.client_cert_pem, &id.client_key_pem)
                .unwrap();
        let tcp = TcpStream::connect(&id.sync_addr).await.unwrap();
        let sni = server_name_for_addr(&id.sync_addr).unwrap();
        let tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
        let req = format!("wss://{}/v1/sync", id.sync_addr).into_client_request().unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
        let hello = envelope(
            &id.workspace,
            "h-r6-p01",
            Body::Hello(v1::Hello {
                versions: vec![PROTOCOL_VERSION],
                features: KNOWN_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
                max_frame_bytes: DEFAULT_MAX_FRAME as u32,
                known_home: None,
                cursors: Default::default(),
            }),
        );
        ws.send(WsMessage::Binary(encode(&hello).unwrap().into())).await.unwrap();
        let _ = ws.next().await;
        let msg_id = format!("m-{}", frame.command_id);
        let env = envelope(&id.workspace, msg_id, Body::Command(frame));
        ws.send(WsMessage::Binary(encode(&env).unwrap().into())).await.unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        let WsMessage::Binary(bytes) = reply else {
            panic!("expected binary reply");
        };
        decode(&bytes, DEFAULT_MAX_FRAME).unwrap().body.unwrap()
    }

    // (a) Commit plain Submit, then corrupt `.wovra/verify.json`, then replay exact same frame!
    let frame_a = freeze_command(
        "cmd-r6-corrupt",
        Kind::Submit(v1::Submit {
            task: "t-r6-corrupt".into(),
            session: "main".into(),
            text: "task submitted before policy corruption".into(),
            input: String::new(),
            base: String::new(),
            needs: vec![],
            pinned_runner: String::new(),
            budget_units: 1,
            retry_safe: false,
        }),
    )
    .unwrap();
    let r1 = send_raw_cmd(&mobile, frame_a.clone()).await;
    assert!(matches!(r1, Body::Accepted(ref a) if !a.replayed), "got: {r1:?}");

    // Corrupt `.wovra/verify.json` with unknown field -> invalid policy!
    fs::write(
        wovra_dir.join("verify.json"),
        serde_json::json!({ "verify_cmd": "sh check.sh", "corrupt_field": true }).to_string(),
    )
    .unwrap();

    // Replay EXACT same frame (simulating lost ACK) -> MUST return idempotent Accepted!
    let r1_replay = send_raw_cmd(&mobile, frame_a).await;
    assert!(
        matches!(r1_replay, Body::Accepted(ref a) if a.replayed),
        "lost-ACK replay after policy corruption MUST return original Accepted(replayed=true), NOT InvalidMessage! got: {r1_replay:?}"
    );

    // Same command_id with DIFFERENT payload -> MUST return ID_REUSED!
    let frame_a_conflict = freeze_command(
        "cmd-r6-corrupt",
        Kind::Submit(v1::Submit {
            task: "t-r6-corrupt".into(),
            session: "main".into(),
            text: "DIFFERENT text reusing same command_id".into(),
            input: String::new(),
            base: String::new(),
            needs: vec![],
            pinned_runner: String::new(),
            budget_units: 1,
            retry_safe: false,
        }),
    )
    .unwrap();
    let r1_conflict = send_raw_cmd(&mobile, frame_a_conflict).await;
    assert!(
        matches!(r1_conflict, Body::Error(ref e) if e.code == ErrorCode::IdReused as i32),
        "reusing command_id with different payload MUST return ID_REUSED even when policy is corrupt, got: {r1_conflict:?}"
    );

    // Brand-new command_id while policy is corrupt -> MUST fail closed with ERR_POLICY_INVALID!
    let frame_new = freeze_command(
        "cmd-r6-new-corrupt",
        Kind::Submit(v1::Submit {
            task: "t-r6-new-corrupt".into(),
            session: "main".into(),
            text: "brand new submit while policy corrupt".into(),
            input: String::new(),
            base: String::new(),
            needs: vec![],
            pinned_runner: String::new(),
            budget_units: 1,
            retry_safe: false,
        }),
    )
    .unwrap();
    let r_new = send_raw_cmd(&mobile, frame_new).await;
    assert!(
        matches!(r_new, Body::Error(ref e) if e.message.contains("ERR_POLICY_INVALID")),
        "new command while policy is corrupt MUST fail closed, got: {r_new:?}"
    );

    // (b) Restore valid policy, commit plain Submit with explicit branch, then DELETE branch, then replay!
    fs::write(wovra_dir.join("verify.json"), serde_json::json!({ "verify_cmd": "sh check.sh" }).to_string())
        .unwrap();
    assert!(git_safe(&repo).args(["branch", "feat-r6-ephemeral", &commit_a]).status().unwrap().success());
    let frame_b = freeze_command(
        "cmd-r6-branch",
        Kind::Submit(v1::Submit {
            task: "t-r6-branch".into(),
            session: "main".into(),
            text: "task pinned to ephemeral branch".into(),
            input: String::new(),
            base: "feat-r6-ephemeral".into(),
            needs: vec![],
            pinned_runner: String::new(),
            budget_units: 1,
            retry_safe: false,
        }),
    )
    .unwrap();
    let r2 = send_raw_cmd(&mobile, frame_b.clone()).await;
    assert!(matches!(r2, Body::Accepted(ref a) if !a.replayed), "got: {r2:?}");
    let pl_b = srv.runtime().get_task_payload("t-r6-branch").unwrap().unwrap();
    assert_eq!(pl_b.baseline_commit.as_deref(), Some(commit_a.as_str()));

    // Delete the explicit baseline branch!
    assert!(git_safe(&repo).args(["branch", "-D", "feat-r6-ephemeral"]).status().unwrap().success());

    // Replay EXACT same frame after branch deletion -> MUST return idempotent Accepted!
    let r2_replay = send_raw_cmd(&mobile, frame_b).await;
    assert!(
        matches!(r2_replay, Body::Accepted(ref a) if a.replayed),
        "lost-ACK replay after baseline branch deletion MUST return Accepted(replayed=true), got: {r2_replay:?}"
    );

    // Brand-new command referencing deleted branch -> MUST fail!
    let frame_b_new = freeze_command(
        "cmd-r6-branch-new",
        Kind::Submit(v1::Submit {
            task: "t-r6-branch-new".into(),
            session: "main".into(),
            text: "new task on deleted branch".into(),
            input: String::new(),
            base: "feat-r6-ephemeral".into(),
            needs: vec![],
            pinned_runner: String::new(),
            budget_units: 1,
            retry_safe: false,
        }),
    )
    .unwrap();
    let r2_new = send_raw_cmd(&mobile, frame_b_new).await;
    assert!(
        matches!(r2_new, Body::Error(_)),
        "new command referencing deleted branch MUST be rejected, got: {r2_new:?}"
    );

    srv.stop().await;
}

/// Gate 3 R6 P1-1 regression:
/// Auto-routing MUST merge the live project policy snapshot (`default_isolation`, `default_engine`,
/// etc.) FIRST before selecting a candidate Runner!
/// Setup: Runner A supports only `Worktree` (with lower cost & repo baseline cache hit so it would
/// win if policy isolation were ignored); Runner B supports `WorkspaceSandbox`; `.wovra/m3-policy.json`
/// requires `default_isolation: "workspace_sandbox"`. Unpinned submit MUST route directly to Runner B!
#[cfg(unix)]
#[tokio::test]
async fn m3_auto_routing_applies_live_policy_isolation_and_routes_to_eligible_runner() {
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    if iso.isolation_level < IsolationLevel::WorkspaceSandbox {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let baseline = init_sample_git_repo(&repo);
    let wovra_dir = repo.join(".wovra");
    fs::create_dir_all(&wovra_dir).unwrap();
    fs::write(wovra_dir.join("verify.json"), serde_json::json!({ "verify_cmd": "sh check.sh" }).to_string())
        .unwrap();
    fs::write(
        wovra_dir.join("m3-policy.json"),
        serde_json::json!({ "default_isolation": "workspace_sandbox" }).to_string(),
    )
    .unwrap();

    let mut cfg = HomeServerConfig::local(dir.path().join("home"), "ws-r6-p11");
    cfg.tick_interval_ms = 50;
    cfg.project_defaults = ProjectTaskDefaults::from_workspace_dir(repo.clone());
    let srv = HomeServer::start(cfg).await.unwrap();

    let a_id =
        pair_device(&srv, "r-a-worktree", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let b_id =
        pair_device(&srv, "r-b-sandbox", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;

    let exec_impl: Arc<dyn TaskExecutor> = Arc::new(GitBundleExecutor {
        sender_repo: repo.clone(),
        baseline_commit: baseline.clone(),
        large_payload_pad: false,
        last_handoff: Arc::new(Mutex::new(None)),
        saw_payload: Arc::new(AtomicBool::new(false)),
    });

    // Runner A: ONLY Worktree isolation, but cheaper + cached baseline (would win if isolation ignored!)
    let mut iso_a = iso.clone();
    iso_a.isolation_level = IsolationLevel::Worktree;
    let r_a = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-a-worktree",
        a_id,
        dir.path().join("ra.db"),
        dir.path().join("ra-w"),
        RunnerCapabilities {
            os: iso_a.os.clone(),
            arch: iso_a.arch.clone(),
            isolation_level: IsolationLevel::Worktree,
            free_slots: 4,
            on_ac_power: true,
            cost_tier: 0,
            repo_baselines: vec![baseline.clone()],
            verified_platform: iso_a.verified_platform,
            arbitrary_cli_allowed: iso_a.arbitrary_cli_allowed,
            healthy: true,
            can_execute: true,
            can_verify: false,
            supported_engines: vec!["codex".into()],
            ..Default::default()
        },
        iso_a,
        Arc::clone(&exec_impl),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();

    // Runner B: WorkspaceSandbox isolation, higher cost & uncached
    let r_b = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-b-sandbox",
        b_id,
        dir.path().join("rb.db"),
        dir.path().join("rb-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            isolation_level: IsolationLevel::WorkspaceSandbox,
            free_slots: 1,
            on_ac_power: false,
            cost_tier: 5,
            repo_baselines: vec![],
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: true,
            can_verify: false,
            supported_engines: vec!["codex".into()],
            ..Default::default()
        },
        iso.clone(),
        exec_impl,
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();

    // Wait until both runners are online & registered in Home.
    for _ in 0..40 {
        let runners = srv.runtime().list_runners().unwrap();
        if runners.iter().any(|r| r.device_id == "r-a-worktree" && r.online)
            && runners.iter().any(|r| r.device_id == "r-b-sandbox" && r.online)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Submit unpinned task with NO explicit `min_isolation_level` -> policy requires WorkspaceSandbox!
    let sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "auto-route respecting live policy isolation".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: None,
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: None,
            repo_baseline: None,
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: None,
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    assert_eq!(
        sub.assigned_runner.as_deref(),
        Some("r-b-sandbox"),
        "auto-routing MUST apply live policy WorkspaceSandbox BEFORE choosing runner! routing_reason={}",
        sub.routing_reason
    );
    assert!(sub.routing_reason.contains("routed to r-b-sandbox"));

    for _ in 0..60 {
        if r_b.launched_attempt_count() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(r_b.launched_attempt_count() >= 1, "eligible Runner B must execute the task");
    assert_eq!(
        r_a.launched_attempt_count(),
        0,
        "under-isolated Runner A MUST NEVER receive or launch the task"
    );

    r_a.stop().await;
    r_b.stop().await;
    srv.stop().await;
}

/// Gate 3 R6 P1-2 regression:
/// When a verification parent process exits immediately (`exit 0`) while a background grandchild
/// keeps stdout/stderr open (`sleep 30`), `run_sandboxed_command_async` MUST bound pipe draining
/// by the same deadline, SIGKILL the entire process group, abort+await pipe readers, stop
/// `VerifyRenew`, and converge the task promptly (well under 30s)!
#[cfg(unix)]
#[tokio::test]
async fn m3_verify_parent_exit_with_background_grandchild_holding_stdout_killed_on_deadline() {
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    if !iso.verified_platform {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let _baseline0 = init_sample_git_repo(&repo);
    // Parent writes grandchild PID and exits immediately with 0 while grandchild holds stdout for 30s!
    fs::write(
        repo.join("grandchild_pipe.sh"),
        "#!/bin/sh\n(sleep 30) &\necho $! > grandchild.pid\necho \"parent_exiting\"\nexit 0\n",
    )
    .unwrap();
    assert!(git_safe(&repo).args(["add", "grandchild_pipe.sh"]).status().unwrap().success());
    assert!(git_safe(&repo).args(["commit", "-m", "add grandchild pipe script"]).status().unwrap().success());
    let baseline = String::from_utf8(git_safe(&repo).args(["rev-parse", "HEAD"]).output().unwrap().stdout)
        .unwrap()
        .trim()
        .to_owned();

    // Part A: Direct `run_sandboxed_command_async` check — verifies bounded drain + grandchild PGID kill!
    let direct_work = dir.path().join("direct-work");
    fs::create_dir_all(&direct_work).unwrap();
    fs::copy(repo.join("grandchild_pipe.sh"), direct_work.join("grandchild_pipe.sh")).unwrap();
    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let (_dl_tx, dl_rx) =
        tokio::sync::watch::channel(Some(std::time::Instant::now() + Duration::from_millis(800)));
    let t_direct = std::time::Instant::now();
    let res =
        run_sandboxed_command_async(&direct_work, "sh", &["grandchild_pipe.sh"], &iso, cancel_rx, dl_rx)
            .await;
    assert!(
        matches!(res, Err(RunnerError::Cancelled(_))),
        "leaked grandchild holding stdout past deadline MUST trigger bounded cancellation, got: {res:?}"
    );
    assert!(
        t_direct.elapsed() < Duration::from_secs(4),
        "must NOT hang 30s waiting for grandchild stdout EOF, elapsed {:?}",
        t_direct.elapsed()
    );
    if let Ok(pid_txt) = fs::read_to_string(direct_work.join("grandchild.pid"))
        && let Ok(gc_pid) = pid_txt.trim().parse::<u32>()
    {
        // Give OS a brief moment to reap killed process group, then verify grandchild is dead.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let alive = std::process::Command::new("kill")
            .args(["-0", &gc_pid.to_string()])
            .status()
            .is_ok_and(|s| s.success());
        assert!(!alive, "background grandchild pid {gc_pid} holding stdout MUST be killed by PGID SIGKILL!");
    }

    // Part A-2 (R7 P1-1): Grandchild inherits ONLY `stderr` (`>/dev/null`), so `stdout_task`
    // completes BEFORE `drain_deadline` expires while `stderr_task` hangs! Must NOT panic with
    // Tokio `JoinHandle polled after completion`, must time out promptly, and must SIGKILL grandchild!
    {
        let stderr_work = dir.path().join("direct-stderr-only");
        fs::create_dir_all(&stderr_work).unwrap();
        fs::write(
            stderr_work.join("stderr_only.sh"),
            "#!/bin/sh\n(sleep 30 >/dev/null) &\necho $! > grandchild_stderr.pid\necho \"stdout_done\"\nexit 0\n",
        )
        .unwrap();
        let (_c_tx, c_rx) = tokio::sync::watch::channel(false);
        let (_d_tx, d_rx) =
            tokio::sync::watch::channel(Some(std::time::Instant::now() + Duration::from_millis(800)));
        let t_err = std::time::Instant::now();
        let res_err =
            run_sandboxed_command_async(&stderr_work, "sh", &["stderr_only.sh"], &iso, c_rx, d_rx).await;
        assert!(
            matches!(res_err, Err(RunnerError::Cancelled(_))),
            "grandchild holding ONLY stderr past deadline must cancel cleanly without JoinHandle panic, got: {res_err:?}"
        );
        assert!(
            t_err.elapsed() < Duration::from_secs(4),
            "stderr-only grandchild must NOT hang 30s, elapsed {:?}",
            t_err.elapsed()
        );
        let gc_pid: u32 =
            fs::read_to_string(stderr_work.join("grandchild_stderr.pid")).unwrap().trim().parse().unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let alive = std::process::Command::new("kill")
            .args(["-0", &gc_pid.to_string()])
            .status()
            .is_ok_and(|s| s.success());
        assert!(!alive, "stderr-only grandchild pid {gc_pid} MUST be killed by PGID SIGKILL!");
    }

    // Part A-3 (R7 P1-1): Detached grandchild closes BOTH stdout AND stderr (`</dev/null >/dev/null 2>&1`),
    // so parent exits normally and BOTH pipes reach EOF! Normal exit path MUST STILL kill the
    // remaining process group so no detached `sleep 30` survives!
    {
        let detached_work = dir.path().join("direct-detached");
        fs::create_dir_all(&detached_work).unwrap();
        fs::write(
            detached_work.join("detached_gc.sh"),
            "#!/bin/sh\n(sleep 30 </dev/null >/dev/null 2>&1) &\necho $! > grandchild_detached.pid\necho \"normal_exit_ok\"\nexit 0\n",
        )
        .unwrap();
        let (_c_tx, c_rx) = tokio::sync::watch::channel(false);
        let (_d_tx, d_rx) =
            tokio::sync::watch::channel(Some(std::time::Instant::now() + Duration::from_secs(10)));
        let out = run_sandboxed_command_async(&detached_work, "sh", &["detached_gc.sh"], &iso, c_rx, d_rx)
            .await
            .expect("normal exit after both pipes close must return Ok(Output)");
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("normal_exit_ok"));
        let gc_pid: u32 = fs::read_to_string(detached_work.join("grandchild_detached.pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let alive = std::process::Command::new("kill")
            .args(["-0", &gc_pid.to_string()])
            .status()
            .is_ok_and(|s| s.success());
        assert!(
            !alive,
            "detached grandchild pid {gc_pid} (closed stdout+stderr) MUST be killed on normal exit!"
        );
    }

    // Part B: End-to-end Home + Executor + Verifier convergence when verifier hits leaked grandchild!
    let mut cfg = HomeServerConfig::local(dir.path().join("home"), "ws-r6-p12");
    cfg.tick_interval_ms = 50;
    let srv = HomeServer::start(cfg).await.unwrap();
    let exec_id =
        pair_device(&srv, "r-p12-exec", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let ver_id =
        pair_device(&srv, "r-p12-ver", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;

    struct BoundedGrandchildVerifier {
        repo: PathBuf,
    }
    impl TaskVerifier for BoundedGrandchildVerifier {
        fn verify(&self, ctx: TaskVerificationContext) -> BoxFuture<Result<TaskVerificationOutput>> {
            let repo = self.repo.clone();
            Box::pin(async move {
                let bytes = download_artifact_bytes(
                    &ctx.identity,
                    &ctx.session,
                    &ctx.manifest.bundle_or_patch_object,
                    &ctx.work_dir.join("dl"),
                )
                .await?;
                let (_dl_tx, dl_rx) =
                    tokio::sync::watch::channel(Some(std::time::Instant::now() + Duration::from_millis(800)));
                let cmd = ctx.expected_verify_cmd.as_deref().unwrap_or("sh grandchild_pipe.sh");
                match verify_git_bundle_in_isolated_repo_async(
                    &repo,
                    &ctx.manifest.baseline_commit,
                    &bytes,
                    cmd,
                    &ctx.expected_allowed_paths,
                    &ctx.isolation,
                    ctx.cancel_rx,
                    dl_rx,
                )
                .await
                {
                    Ok(res) => Ok(TaskVerificationOutput {
                        passed: res.passed,
                        exit_code: res.exit_code,
                        log_object: None,
                        result_commit_or_patch: res.result_commit,
                        summary: "verified".into(),
                    }),
                    Err(RunnerError::Cancelled(msg)) => Ok(TaskVerificationOutput {
                        passed: false,
                        exit_code: 124,
                        log_object: None,
                        result_commit_or_patch: String::new(),
                        summary: format!("verification pipe-drain timeout: {msg}"),
                    }),
                    Err(e) => Err(e),
                }
            })
        }
    }

    let exec_impl: Arc<dyn TaskExecutor> = Arc::new(GitBundleExecutor {
        sender_repo: repo.clone(),
        baseline_commit: baseline.clone(),
        large_payload_pad: false,
        last_handoff: Arc::new(Mutex::new(None)),
        saw_payload: Arc::new(AtomicBool::new(false)),
    });
    let r_exec = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-p12-exec",
        exec_id,
        dir.path().join("re.db"),
        dir.path().join("re-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            isolation_level: iso.isolation_level,
            free_slots: 2,
            on_ac_power: true,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: true,
            can_verify: false,
            supported_engines: vec!["codex".into()],
            ..Default::default()
        },
        iso.clone(),
        Arc::clone(&exec_impl),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();
    let r_ver = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-p12-ver",
        ver_id,
        dir.path().join("rv.db"),
        dir.path().join("rv-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            isolation_level: iso.isolation_level,
            free_slots: 0,
            on_ac_power: true,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: false,
            can_verify: true,
            supported_engines: vec![],
            ..Default::default()
        },
        iso.clone(),
        exec_impl,
        Arc::new(BoundedGrandchildVerifier { repo: repo.clone() }),
    ))
    .await
    .unwrap();

    let t0 = std::time::Instant::now();
    let sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "grandchild pipe leak task".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: Some("r-p12-ver".into()),
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: Some(baseline),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("sh grandchild_pipe.sh".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    let mut converged_failed = false;
    for _ in 0..100 {
        let tasks = srv.runtime().list_m3_tasks(Some("main")).unwrap();
        if let Some(t) = tasks.iter().find(|x| x.task_id == sub.task_id)
            && t.state == "failed"
        {
            converged_failed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        converged_failed,
        "leaked grandchild holding stdout MUST converge task to failed (NOT hang in verifying)"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(6),
        "grandchild pipe leak must converge well under 30s, elapsed {:?}",
        t0.elapsed()
    );

    r_exec.stop().await;
    r_ver.stop().await;
    srv.stop().await;
}

/// Gate 3 R6 P1-3 regression:
/// Cancelling a task while it is in `Verifying` MUST:
///   1. Delete `m3_verification_assignment` inside the SAME SQLite transaction as `Cancel`;
///   2. Emit `RunnerControlFrame::VerifyCancel` to the assigned verifier, killing its verification
///      process group promptly (well before the 30s script finishes!);
///   3. Reject any late `VerifyRenew` and late `VerifyReport` (even carrying the exact original
///      `task_id`, `attempt_id`, `rev`, `assignment_id`) — writing ZERO `m3_verify_receipt` and
///      NEVER marking the cancelled task as `verified` or `succeeded`!
#[cfg(unix)]
#[tokio::test]
async fn m3_cancel_verifying_task_kills_verifier_and_rejects_late_renew_and_report() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
    use wovra_net::RunnerControlFrame;
    use wovra_protocol::{
        DEFAULT_MAX_FRAME, KNOWN_FEATURES, PROTOCOL_VERSION, decode, encode, envelope, freeze_command,
        v1::{self, command::Kind, envelope::Body},
    };

    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    if !iso.verified_platform {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let _baseline0 = init_sample_git_repo(&repo);
    fs::write(repo.join("hang_cancel.sh"), "#!/bin/sh\nsleep 30\n").unwrap();
    assert!(git_safe(&repo).args(["add", "hang_cancel.sh"]).status().unwrap().success());
    assert!(git_safe(&repo).args(["commit", "-m", "add hang cancel script"]).status().unwrap().success());
    let baseline = String::from_utf8(git_safe(&repo).args(["rev-parse", "HEAD"]).output().unwrap().stdout)
        .unwrap()
        .trim()
        .to_owned();

    let mut cfg = HomeServerConfig::local(dir.path().join("home"), "ws-r6-p13");
    cfg.tick_interval_ms = 50;
    let srv = HomeServer::start(cfg).await.unwrap();

    let exec_id =
        pair_device(&srv, "r-p13-exec", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let ver_id =
        pair_device(&srv, "r-p13-ver", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let client_id = pair_device(
        &srv,
        "cli-p13-cancel",
        vec![Role::Read, Role::Submit, Role::Manage],
        SessionAccessSpec::All,
    )
    .await;

    type CapturedAssign = (String, String, u64, String, String);
    let captured: Arc<Mutex<Option<CapturedAssign>>> = Arc::new(Mutex::new(None));
    let started = Arc::new(tokio::sync::Notify::new());
    let killed_by_cancel = Arc::new(AtomicBool::new(false));
    let finished = Arc::new(tokio::sync::Notify::new());

    struct CancellableSlowVerifier {
        repo: PathBuf,
        captured: Arc<Mutex<Option<CapturedAssign>>>,
        started: Arc<tokio::sync::Notify>,
        killed_by_cancel: Arc<AtomicBool>,
        finished: Arc<tokio::sync::Notify>,
    }
    impl TaskVerifier for CancellableSlowVerifier {
        fn verify(&self, ctx: TaskVerificationContext) -> BoxFuture<Result<TaskVerificationOutput>> {
            let repo = self.repo.clone();
            let captured = Arc::clone(&self.captured);
            let started = Arc::clone(&self.started);
            let killed_by_cancel = Arc::clone(&self.killed_by_cancel);
            let finished = Arc::clone(&self.finished);
            Box::pin(async move {
                let bytes = download_artifact_bytes(
                    &ctx.identity,
                    &ctx.session,
                    &ctx.manifest.bundle_or_patch_object,
                    &ctx.work_dir.join("dl"),
                )
                .await?;
                *captured.lock().unwrap() = Some((
                    ctx.task_id.clone(),
                    ctx.attempt_id.clone(),
                    ctx.rev,
                    ctx.assignment_id.clone(),
                    ctx.manifest_digest.clone(),
                ));
                started.notify_one();
                let (_dl_tx, dl_rx) =
                    tokio::sync::watch::channel(Some(std::time::Instant::now() + Duration::from_secs(60)));
                let cmd = ctx.expected_verify_cmd.as_deref().unwrap_or("sh hang_cancel.sh");
                let res = verify_git_bundle_in_isolated_repo_async(
                    &repo,
                    &ctx.manifest.baseline_commit,
                    &bytes,
                    cmd,
                    &ctx.expected_allowed_paths,
                    &ctx.isolation,
                    ctx.cancel_rx,
                    dl_rx,
                )
                .await;
                if matches!(res, Err(RunnerError::Cancelled(_))) {
                    killed_by_cancel.store(true, Ordering::SeqCst);
                }
                finished.notify_one();
                match res {
                    Ok(v) => Ok(TaskVerificationOutput {
                        passed: v.passed,
                        exit_code: v.exit_code,
                        log_object: None,
                        result_commit_or_patch: v.result_commit,
                        summary: "ok".into(),
                    }),
                    Err(e) => Err(e),
                }
            })
        }
    }

    let exec_impl: Arc<dyn TaskExecutor> = Arc::new(GitBundleExecutor {
        sender_repo: repo.clone(),
        baseline_commit: baseline.clone(),
        large_payload_pad: false,
        last_handoff: Arc::new(Mutex::new(None)),
        saw_payload: Arc::new(AtomicBool::new(false)),
    });
    let r_exec = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-p13-exec",
        exec_id,
        dir.path().join("re.db"),
        dir.path().join("re-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            isolation_level: iso.isolation_level,
            free_slots: 2,
            on_ac_power: true,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: true,
            can_verify: false,
            supported_engines: vec!["codex".into()],
            ..Default::default()
        },
        iso.clone(),
        Arc::clone(&exec_impl),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();
    let r_ver = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-p13-ver",
        ver_id.clone(),
        dir.path().join("rv.db"),
        dir.path().join("rv-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            isolation_level: iso.isolation_level,
            free_slots: 0,
            on_ac_power: true,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: false,
            can_verify: true,
            supported_engines: vec![],
            ..Default::default()
        },
        iso.clone(),
        exec_impl,
        Arc::new(CancellableSlowVerifier {
            repo: repo.clone(),
            captured: Arc::clone(&captured),
            started: Arc::clone(&started),
            killed_by_cancel: Arc::clone(&killed_by_cancel),
            finished: Arc::clone(&finished),
        }),
    ))
    .await
    .unwrap();

    let sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "cancel during verification".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: Some("r-p13-ver".into()),
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: Some(baseline),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("sh hang_cancel.sh".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    // Wait until verifier has actually started running `sh hang_cancel.sh`!
    tokio::time::timeout(Duration::from_secs(10), started.notified())
        .await
        .expect("verifier must start running sh hang_cancel.sh");
    tokio::time::sleep(Duration::from_millis(120)).await;
    let (tid, aid, ver_rev, asg_id, mdig) =
        captured.lock().unwrap().clone().expect("captured assignment details");
    assert_eq!(tid, sub.task_id);
    assert!(srv.runtime().get_verification_assignment(&tid).unwrap().is_some());

    // Send `Cancel` over WSS while verification is actively executing!
    let cancel_t0 = std::time::Instant::now();
    {
        let tls_cfg = wovra_net::pki::mtls_client_config(
            &client_id.home_cert_fp,
            &client_id.client_cert_pem,
            &client_id.client_key_pem,
        )
        .unwrap();
        let tcp = TcpStream::connect(&client_id.sync_addr).await.unwrap();
        let sni = server_name_for_addr(&client_id.sync_addr).unwrap();
        let tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
        let req = format!("wss://{}/v1/sync", client_id.sync_addr).into_client_request().unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
        let hello = envelope(
            &client_id.workspace,
            "h-cancel",
            Body::Hello(v1::Hello {
                versions: vec![PROTOCOL_VERSION],
                features: KNOWN_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
                max_frame_bytes: DEFAULT_MAX_FRAME as u32,
                known_home: None,
                cursors: Default::default(),
            }),
        );
        ws.send(WsMessage::Binary(encode(&hello).unwrap().into())).await.unwrap();
        let _ = ws.next().await;
        let cancel_cmd = freeze_command(
            "cmd-cancel-verifying",
            Kind::Cancel(v1::Cancel {
                task: tid.clone(),
                expected_rev: ver_rev,
                submit_command: String::new(),
            }),
        )
        .unwrap();
        let env = envelope(&client_id.workspace, "m-cancel", Body::Command(cancel_cmd));
        ws.send(WsMessage::Binary(encode(&env).unwrap().into())).await.unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        let WsMessage::Binary(bytes) = reply else {
            panic!("expected binary reply");
        };
        let body = decode(&bytes, DEFAULT_MAX_FRAME).unwrap().body.unwrap();
        assert!(matches!(body, Body::Accepted(_)), "Cancel must be accepted, got: {body:?}");
    }

    // 1. `m3_verification_assignment` MUST be immediately deleted in the same SQLite tx as Cancel!
    assert!(
        srv.runtime().get_verification_assignment(&tid).unwrap().is_none(),
        "Cancel during Verifying MUST atomically delete m3_verification_assignment!"
    );

    // 2. Verifier MUST receive `VerifyCancel` and kill `sh hang_cancel.sh` promptly (well under 30s)!
    tokio::time::timeout(Duration::from_secs(5), finished.notified())
        .await
        .expect("VerifyCancel must kill verifier process promptly (well under 30s)");
    assert!(
        killed_by_cancel.load(Ordering::SeqCst),
        "verifier must exit with RunnerError::Cancelled upon VerifyCancel"
    );
    assert!(
        cancel_t0.elapsed() < Duration::from_secs(5),
        "cancellation kill must be prompt, elapsed {:?}",
        cancel_t0.elapsed()
    );

    // 3. Late `VerifyRenew` and late `VerifyReport` carrying exact original `(tid, aid, ver_rev, asg_id)`
    //    MUST BOTH be rejected and write ZERO `m3_verify_receipt` or `verified` metadata!
    {
        let tls_cfg = wovra_net::pki::mtls_client_config(
            &ver_id.home_cert_fp,
            &ver_id.client_cert_pem,
            &ver_id.client_key_pem,
        )
        .unwrap();
        let tcp = TcpStream::connect(&ver_id.sync_addr).await.unwrap();
        let sni = server_name_for_addr(&ver_id.sync_addr).unwrap();
        let tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
        let req = format!("wss://{}/v1/runner", ver_id.sync_addr).into_client_request().unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
        say_hello(&mut ws, &ver_id.workspace).await;
        let late_renew = RunnerControlFrame::VerifyRenew {
            task_id: tid.clone(),
            attempt_id: aid.clone(),
            rev: ver_rev,
            assignment_id: asg_id.clone(),
        };
        ws.send(WsMessage::Text(serde_json::to_string(&late_renew).unwrap().into())).await.unwrap();
        let late_report = RunnerControlFrame::VerifyReport {
            task_id: tid.clone(),
            attempt_id: aid.clone(),
            rev: ver_rev,
            assignment_id: asg_id.clone(),
            manifest_digest: mdig,
            result_commit_or_patch: "2222222222222222222222222222222222222222".into(),
            passed: true,
            exit_code: 0,
            log_object: None,
            summary: "late verify pass after cancel".into(),
        };
        ws.send(WsMessage::Text(serde_json::to_string(&late_report).unwrap().into())).await.unwrap();
        let mut saw_rejected_ack = false;
        for _ in 0..8 {
            if let Ok(Some(Ok(WsMessage::Text(txt)))) =
                tokio::time::timeout(Duration::from_secs(2), ws.next()).await
                && let Ok(RunnerControlFrame::VerifyReportAck { task_id, assignment_id, accepted, .. }) =
                    serde_json::from_str::<RunnerControlFrame>(txt.as_str())
                && task_id == tid
                && assignment_id == asg_id
            {
                assert!(!accepted, "late VerifyReport after Cancel MUST be rejected (accepted=false)");
                saw_rejected_ack = true;
                break;
            }
        }
        assert!(saw_rejected_ack, "must receive VerifyReportAck(accepted=false) for late report");
        let _ = ws.close(None).await;
    }

    assert!(
        srv.runtime().get_verification_assignment(&tid).unwrap().is_none(),
        "late VerifyRenew MUST NOT resurrect cancelled verification assignment"
    );
    assert!(
        srv.runtime().verify_receipt(&tid, &aid, "r-p13-ver").unwrap().is_none(),
        "late VerifyReport after Cancel MUST NOT write m3_verify_receipt"
    );
    let task_view =
        srv.runtime().list_m3_tasks(Some("main")).unwrap().into_iter().find(|t| t.task_id == tid).unwrap();
    assert_eq!(task_view.state, "cancelled");
    assert_ne!(task_view.verification_status, "verified", "cancelled task MUST NEVER be marked verified!");

    r_exec.stop().await;
    r_ver.stop().await;
    srv.stop().await;
}

/// Gate 3 R7 P1-2 regression:
///   Part A: Long-running verification A is running -> verifier WSS disconnects -> Runner IMMEDIATELY
///           kills in-flight verification process group A (`kill -0` false) -> same verifier
///           reconnects and receives reassigned verification B (`asg2 != asg1`) -> task is cancelled ->
///           Runner kills process group B -> BOTH real OS process groups A and B are verified DEAD!
///   Part B: Home rejects a stale/expired `VerifyRenew` AND actively pushes back `VerifyCancel`
///           to the verifier connection so any lingering process stops!
#[cfg(unix)]
#[tokio::test]
async fn m3_verifier_disconnect_kills_inflight_verification_and_rejected_renew_pushes_cancel() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
    use wovra_net::RunnerControlFrame;
    use wovra_protocol::{
        DEFAULT_MAX_FRAME, KNOWN_FEATURES, PROTOCOL_VERSION, decode, encode, envelope, freeze_command,
        v1::{self, command::Kind, envelope::Body},
    };

    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    if !iso.verified_platform {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let baseline = init_sample_git_repo(&repo);

    let mut cfg = HomeServerConfig::local(dir.path().join("home"), "ws-r7-p12");
    cfg.tick_interval_ms = 50;
    let srv = HomeServer::start(cfg).await.unwrap();

    let exec_id =
        pair_device(&srv, "r-r7-p12-exec", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let ver_id =
        pair_device(&srv, "r-r7-p12-ver", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let client_id =
        pair_device(&srv, "cli-r7-p12", vec![Role::Read, Role::Submit, Role::Manage], SessionAccessSpec::All)
            .await;

    let run_records: Arc<Mutex<Vec<(String, PathBuf)>>> = Arc::new(Mutex::new(Vec::new()));
    let run_exited: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));

    struct RealProcessSleepVerifier {
        run_records: Arc<Mutex<Vec<(String, PathBuf)>>>,
        run_exited: Arc<AtomicUsize>,
    }
    impl TaskVerifier for RealProcessSleepVerifier {
        fn verify(&self, ctx: TaskVerificationContext) -> BoxFuture<Result<TaskVerificationOutput>> {
            let run_records = Arc::clone(&self.run_records);
            let run_exited = Arc::clone(&self.run_exited);
            Box::pin(async move {
                let run_dir = ctx.work_dir.join(format!("ver-{}", ctx.assignment_id));
                fs::create_dir_all(&run_dir)?;
                let pid_file = run_dir.join("ver.pid");
                fs::write(run_dir.join("sleep_pid.sh"), "#!/bin/sh\necho $$ > ver.pid\nsleep 30\n")?;
                run_records.lock().unwrap().push((ctx.assignment_id.clone(), pid_file));
                let (_dl_tx, dl_rx) =
                    tokio::sync::watch::channel(Some(std::time::Instant::now() + Duration::from_secs(60)));
                let res = run_sandboxed_command_async(
                    &run_dir,
                    "sh",
                    &["sleep_pid.sh"],
                    &ctx.isolation,
                    ctx.cancel_rx,
                    dl_rx,
                )
                .await;
                run_exited.fetch_add(1, Ordering::SeqCst);
                match res {
                    Ok(_) => Ok(TaskVerificationOutput {
                        passed: true,
                        exit_code: 0,
                        log_object: None,
                        result_commit_or_patch: ctx.manifest.result_commit_or_patch,
                        summary: "done".into(),
                    }),
                    Err(e) => Err(e),
                }
            })
        }
    }

    let exec_impl: Arc<dyn TaskExecutor> = Arc::new(GitBundleExecutor {
        sender_repo: repo.clone(),
        baseline_commit: baseline.clone(),
        large_payload_pad: false,
        last_handoff: Arc::new(Mutex::new(None)),
        saw_payload: Arc::new(AtomicBool::new(false)),
    });
    let r_exec = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-r7-p12-exec",
        exec_id,
        dir.path().join("re.db"),
        dir.path().join("re-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            isolation_level: iso.isolation_level,
            free_slots: 2,
            on_ac_power: true,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: true,
            can_verify: false,
            supported_engines: vec!["codex".into()],
            ..Default::default()
        },
        iso.clone(),
        Arc::clone(&exec_impl),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();
    let r_ver = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-r7-p12-ver",
        ver_id.clone(),
        dir.path().join("rv.db"),
        dir.path().join("rv-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            isolation_level: iso.isolation_level,
            free_slots: 0,
            on_ac_power: true,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: false,
            can_verify: true,
            supported_engines: vec![],
            ..Default::default()
        },
        iso.clone(),
        exec_impl,
        Arc::new(RealProcessSleepVerifier {
            run_records: Arc::clone(&run_records),
            run_exited: Arc::clone(&run_exited),
        }),
    ))
    .await
    .unwrap();

    let sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "disconnect kills in-flight verify A then cancel kills B".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: Some("r-r7-p12-ver".into()),
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: Some(baseline),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("sh check.sh".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    // Wait for Run A to start and write its real OS PID!
    let mut pid_a: Option<u32> = None;
    let mut asg_a = String::new();
    for _ in 0..120 {
        let recs = run_records.lock().unwrap().clone();
        if let Some((asg, pfile)) = recs.first()
            && let Ok(txt) = fs::read_to_string(pfile)
            && let Ok(pid) = txt.trim().parse::<u32>()
        {
            asg_a = asg.clone();
            pid_a = Some(pid);
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let pid_a = pid_a.expect("verification run A must launch and record its OS PID");
    assert!(
        std::process::Command::new("kill")
            .args(["-0", &pid_a.to_string()])
            .status()
            .is_ok_and(|s| s.success()),
        "verification process A (pid {pid_a}) should be running before disconnect"
    );

    // Cut verifier WSS -> Runner MUST immediately kill in-flight process group A, then reconnect & receive B!
    r_ver.simulate_transient_disconnect_for_test();

    for _ in 0..100 {
        if run_exited.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        run_exited.load(Ordering::SeqCst) >= 1,
        "disconnect MUST immediately cancel and exit in-flight verification A!"
    );
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !std::process::Command::new("kill")
            .args(["-0", &pid_a.to_string()])
            .status()
            .is_ok_and(|s| s.success()),
        "verification process A (pid {pid_a}) MUST be DEAD after WS disconnect!"
    );

    // Wait for reconnected verifier to launch Run B (`asg_b != asg_a`) and write its OS PID!
    let mut pid_b: Option<u32> = None;
    for _ in 0..150 {
        let recs = run_records.lock().unwrap().clone();
        if let Some((asg, pfile)) = recs.get(1)
            && *asg != asg_a
            && let Ok(txt) = fs::read_to_string(pfile)
            && let Ok(pid) = txt.trim().parse::<u32>()
        {
            pid_b = Some(pid);
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let pid_b = pid_b.expect("reconnected verifier must launch reassigned run B and record OS PID");
    assert!(
        std::process::Command::new("kill")
            .args(["-0", &pid_b.to_string()])
            .status()
            .is_ok_and(|s| s.success()),
        "verification process B (pid {pid_b}) should be running before Cancel"
    );

    // Cancel task on Home -> must kill process group B!
    let ver_rev = srv
        .runtime()
        .get_verification_assignment(&sub.task_id)
        .unwrap()
        .expect("run B assignment must be active")
        .rev;
    {
        let tls_cfg = wovra_net::pki::mtls_client_config(
            &client_id.home_cert_fp,
            &client_id.client_cert_pem,
            &client_id.client_key_pem,
        )
        .unwrap();
        let tcp = TcpStream::connect(&client_id.sync_addr).await.unwrap();
        let sni = server_name_for_addr(&client_id.sync_addr).unwrap();
        let tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
        let req = format!("wss://{}/v1/sync", client_id.sync_addr).into_client_request().unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
        let hello = envelope(
            &client_id.workspace,
            "h-r7-p12-c",
            Body::Hello(v1::Hello {
                versions: vec![PROTOCOL_VERSION],
                features: KNOWN_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
                max_frame_bytes: DEFAULT_MAX_FRAME as u32,
                known_home: None,
                cursors: Default::default(),
            }),
        );
        ws.send(WsMessage::Binary(encode(&hello).unwrap().into())).await.unwrap();
        let _ = ws.next().await;
        let cancel_cmd = freeze_command(
            "cmd-r7-p12-cancel",
            Kind::Cancel(v1::Cancel {
                task: sub.task_id.clone(),
                expected_rev: ver_rev,
                submit_command: String::new(),
            }),
        )
        .unwrap();
        let env = envelope(&client_id.workspace, "m-r7-p12-c", Body::Command(cancel_cmd));
        ws.send(WsMessage::Binary(encode(&env).unwrap().into())).await.unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        let WsMessage::Binary(bytes) = reply else {
            panic!("expected binary reply");
        };
        let body = decode(&bytes, DEFAULT_MAX_FRAME).unwrap().body.unwrap();
        assert!(matches!(body, Body::Accepted(_)), "Cancel must succeed, got: {body:?}");
    }

    for _ in 0..100 {
        if run_exited.load(Ordering::SeqCst) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(run_exited.load(Ordering::SeqCst) >= 2);
    tokio::time::sleep(Duration::from_millis(80)).await;
    // BOTH process A and process B MUST be dead!
    assert!(
        !std::process::Command::new("kill")
            .args(["-0", &pid_a.to_string()])
            .status()
            .is_ok_and(|s| s.success()),
        "process A (pid {pid_a}) MUST remain dead!"
    );
    assert!(
        !std::process::Command::new("kill")
            .args(["-0", &pid_b.to_string()])
            .status()
            .is_ok_and(|s| s.success()),
        "process B (pid {pid_b}) MUST be dead after Cancel!"
    );

    // Part B: Rejected `VerifyRenew` actively pushes `VerifyCancel` back to verifier!
    {
        let tls_cfg = wovra_net::pki::mtls_client_config(
            &ver_id.home_cert_fp,
            &ver_id.client_cert_pem,
            &ver_id.client_key_pem,
        )
        .unwrap();
        let tcp = TcpStream::connect(&ver_id.sync_addr).await.unwrap();
        let sni = server_name_for_addr(&ver_id.sync_addr).unwrap();
        let tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
        let req = format!("wss://{}/v1/runner", ver_id.sync_addr).into_client_request().unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
        say_hello(&mut ws, &ver_id.workspace).await;
        let stale_renew = RunnerControlFrame::VerifyRenew {
            task_id: sub.task_id.clone(),
            attempt_id: "att-stale".into(),
            rev: ver_rev,
            assignment_id: asg_a.clone(),
        };
        ws.send(WsMessage::Text(serde_json::to_string(&stale_renew).unwrap().into())).await.unwrap();
        let mut saw_verify_cancel = false;
        for _ in 0..8 {
            if let Ok(Some(Ok(WsMessage::Text(txt)))) =
                tokio::time::timeout(Duration::from_secs(2), ws.next()).await
                && let Ok(RunnerControlFrame::VerifyCancel { task_id, attempt_id, assignment_id, .. }) =
                    serde_json::from_str::<RunnerControlFrame>(txt.as_str())
                && task_id == sub.task_id
                && attempt_id == "att-stale"
                && assignment_id == asg_a
            {
                saw_verify_cancel = true;
                break;
            }
        }
        assert!(
            saw_verify_cancel,
            "rejected VerifyRenew MUST actively push VerifyCancel back to the verifier!"
        );
        let _ = ws.close(None).await;
    }

    r_exec.stop().await;
    r_ver.stop().await;
    srv.stop().await;
}

/// Gate 3 R7 P1-3 regression:
///   Part A: Pause Home right AFTER registering `m3_verification_assignment` and BEFORE sending
///           `VerifyLease` -> concurrently `Cancel` the task (which deletes assignment & emits
///           `VerifyCancel`) -> release pause so `dispatch_pending_verifications` resumes ->
///           assert verifier launch count is strictly ZERO!
///   Part B: Even when a raw `VerifyCancel(asg)` arrives strictly BEFORE `VerifyLease(asg)` over
///           the real mTLS `/v1/runner` WebSocket, `RunnerAgent`'s `cancelled_verify_assignments`
///           tombstone set drops the late `VerifyLease` -> verifier launch count stays strictly ZERO!
#[cfg(unix)]
#[tokio::test]
async fn m3_verify_lease_vs_cancel_pause_race_and_early_cancel_tombstone_zero_launches() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
    use wovra_net::RunnerControlFrame;
    use wovra_protocol::{
        DEFAULT_MAX_FRAME, KNOWN_FEATURES, PROTOCOL_VERSION, decode, encode, envelope, freeze_command,
        v1::{self, command::Kind, envelope::Body},
    };

    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    if !iso.verified_platform {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let baseline = init_sample_git_repo(&repo);

    let mut cfg = HomeServerConfig::local(dir.path().join("home"), "ws-r7-p13");
    cfg.tick_interval_ms = 50;
    let srv = HomeServer::start(cfg).await.unwrap();

    let exec_id =
        pair_device(&srv, "r-r7-p13-exec", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let ver_id =
        pair_device(&srv, "r-r7-p13-ver", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let client_id =
        pair_device(&srv, "cli-r7-p13", vec![Role::Read, Role::Submit, Role::Manage], SessionAccessSpec::All)
            .await;

    let verifier_launches = Arc::new(AtomicUsize::new(0));
    struct CountingVerifier {
        launches: Arc<AtomicUsize>,
    }
    impl TaskVerifier for CountingVerifier {
        fn verify(&self, ctx: TaskVerificationContext) -> BoxFuture<Result<TaskVerificationOutput>> {
            self.launches.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Ok(TaskVerificationOutput {
                    passed: true,
                    exit_code: 0,
                    log_object: None,
                    result_commit_or_patch: ctx.manifest.result_commit_or_patch,
                    summary: "should never launch".into(),
                })
            })
        }
    }

    let exec_impl: Arc<dyn TaskExecutor> = Arc::new(GitBundleExecutor {
        sender_repo: repo.clone(),
        baseline_commit: baseline.clone(),
        large_payload_pad: false,
        last_handoff: Arc::new(Mutex::new(None)),
        saw_payload: Arc::new(AtomicBool::new(false)),
    });
    let r_exec = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-r7-p13-exec",
        exec_id,
        dir.path().join("re.db"),
        dir.path().join("re-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            isolation_level: iso.isolation_level,
            free_slots: 2,
            on_ac_power: true,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: true,
            can_verify: false,
            supported_engines: vec!["codex".into()],
            ..Default::default()
        },
        iso.clone(),
        Arc::clone(&exec_impl),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();
    let r_ver = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-r7-p13-ver",
        ver_id,
        dir.path().join("rv.db"),
        dir.path().join("rv-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            isolation_level: iso.isolation_level,
            free_slots: 0,
            on_ac_power: true,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: false,
            can_verify: true,
            supported_engines: vec![],
            ..Default::default()
        },
        iso.clone(),
        exec_impl,
        Arc::new(CountingVerifier { launches: Arc::clone(&verifier_launches) }),
    ))
    .await
    .unwrap();

    // Arm deterministic pause right AFTER `db.assign_verifier` and BEFORE sending `VerifyLease`!
    srv.runtime().set_hold_verify_leases_for_test(true);

    let sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "pause race VerifyLease vs Cancel".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: Some("r-r7-p13-ver".into()),
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: Some(baseline.clone()),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("sh check.sh".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    // Wait until Home registers assignment in HomeDb AND holds outgoing VerifyLease BEFORE send!
    for _ in 0..100 {
        if srv.runtime().held_verify_lease_count_for_test() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(
        srv.runtime().held_verify_lease_count_for_test(),
        1,
        "Home must have registered assignment and held VerifyLease before send"
    );

    let ver_rev = srv
        .runtime()
        .get_verification_assignment(&sub.task_id)
        .unwrap()
        .expect("assignment must already be registered in HomeDb during pause")
        .rev;

    // Concurrently send `Cancel` on Home -> deletes assignment in SQLite AND sends VerifyCancel!
    {
        let tls_cfg = wovra_net::pki::mtls_client_config(
            &client_id.home_cert_fp,
            &client_id.client_cert_pem,
            &client_id.client_key_pem,
        )
        .unwrap();
        let tcp = TcpStream::connect(&client_id.sync_addr).await.unwrap();
        let sni = server_name_for_addr(&client_id.sync_addr).unwrap();
        let tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
        let req = format!("wss://{}/v1/sync", client_id.sync_addr).into_client_request().unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
        let hello = envelope(
            &client_id.workspace,
            "h-r7-p13-c",
            Body::Hello(v1::Hello {
                versions: vec![PROTOCOL_VERSION],
                features: KNOWN_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
                max_frame_bytes: DEFAULT_MAX_FRAME as u32,
                known_home: None,
                cursors: Default::default(),
            }),
        );
        ws.send(WsMessage::Binary(encode(&hello).unwrap().into())).await.unwrap();
        let _ = ws.next().await;
        let cancel_cmd = freeze_command(
            "cmd-r7-p13-cancel",
            Kind::Cancel(v1::Cancel {
                task: sub.task_id.clone(),
                expected_rev: ver_rev,
                submit_command: String::new(),
            }),
        )
        .unwrap();
        let env = envelope(&client_id.workspace, "m-r7-p13-c", Body::Command(cancel_cmd));
        ws.send(WsMessage::Binary(encode(&env).unwrap().into())).await.unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        let WsMessage::Binary(bytes) = reply else {
            panic!("expected binary reply");
        };
        let body = decode(&bytes, DEFAULT_MAX_FRAME).unwrap().body.unwrap();
        assert!(matches!(body, Body::Accepted(_)), "Cancel must succeed, got: {body:?}");
    }

    // Resume production serialized `VerifyLease` enqueue AFTER Cancel completed!
    tokio::time::sleep(Duration::from_millis(80)).await;
    srv.runtime().flush_held_verify_leases_for_test();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        verifier_launches.load(Ordering::SeqCst),
        0,
        "Part A: VerifyLease resumed after concurrent Cancel MUST launch strictly 0 verifications!"
    );

    // Part B: Direct out-of-order `VerifyCancel` arriving BEFORE `VerifyLease` on the live
    // mTLS `/v1/runner` WebSocket -> Runner tombstone set MUST drop the late `VerifyLease`!
    let dummy_manifest = ArtifactManifest {
        task_id: "t-ooo-r7".into(),
        attempt_id: "att-ooo-r7".into(),
        baseline_commit: baseline.clone(),
        result_commit_or_patch: baseline,
        toolchain: String::new(),
        test_cmd: "sh check.sh".into(),
        test_exit_code: 0,
        log_object: String::new(),
        handoff_kind: HandoffKind::GitBundle,
        bundle_or_patch_object: "0000000000000000000000000000000000000000000000000000000000000000".into(),
        omitted_items: vec![],
    };
    let manifest_json = serde_json::to_string(&dummy_manifest).unwrap();
    let manifest_digest = hex(&sha256(manifest_json.as_bytes()));

    srv.runtime().send_runner_control_for_test(
        "r-r7-p13-ver",
        &RunnerControlFrame::VerifyCancel {
            task_id: "t-ooo-r7".into(),
            attempt_id: "att-ooo-r7".into(),
            assignment_id: "va-ooo-early".into(),
            reason: "early cancel before lease".into(),
        },
    );
    tokio::time::sleep(Duration::from_millis(60)).await;
    srv.runtime().send_runner_control_for_test(
        "r-r7-p13-ver",
        &RunnerControlFrame::VerifyLease {
            task_id: "t-ooo-r7".into(),
            attempt_id: "att-ooo-r7".into(),
            rev: 1,
            assignment_id: "va-ooo-early".into(),
            session: "main".into(),
            executor_device_id: "r-r7-p13-exec".into(),
            manifest_digest,
            manifest_json,
            expected_baseline_commit: None,
            expected_verify_cmd: Some("sh check.sh".into()),
            expected_allowed_paths: vec![],
            expected_history_access: true,
        },
    );
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        verifier_launches.load(Ordering::SeqCst),
        0,
        "Part B: Early VerifyCancel tombstone MUST block late VerifyLease with strictly 0 launches!"
    );

    r_exec.stop().await;
    r_ver.stop().await;
    srv.stop().await;
}

/// Gate 3 R8 P1 regression:
/// With a real running `RunnerAgent` actively executing `asg2` (after `asg1` was superseded on
/// reconnect):
///   1. Sending `VerifyRenew` with wrong `rev` (`asg2, rev + 99`) -> rejected as `InvalidRequest`,
///      NO `VerifyCancel` sent, `asg2` stays alive and running;
///   2. Sending `VerifyRenew` with empty `assignment_id` (`""`) -> rejected as `InvalidRequest`,
///      NO `VerifyCancel` sent (and even a direct empty-`assignment_id` `VerifyCancel` is ignored
///      by `RunnerAgent`), `asg2` stays alive and running;
///   3. Sending `VerifyRenew` for genuinely stale `asg1` -> Home pushes targeted `VerifyCancel(asg1)`
///      without affecting `asg2`;
///   4. Releasing `asg2` lets the real verification process finish and commit `succeeded / verified`!
#[cfg(unix)]
#[tokio::test]
async fn m3_rejected_verify_renew_invalid_request_never_kills_live_assignment_while_stale_cancels() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
    use wovra_net::RunnerControlFrame;

    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    if !iso.verified_platform {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let baseline = init_sample_git_repo(&repo);

    let mut cfg = HomeServerConfig::local(dir.path().join("home"), "ws-r8-p1");
    cfg.tick_interval_ms = 50;
    let srv = HomeServer::start(cfg).await.unwrap();

    let exec_id =
        pair_device(&srv, "r-r8-exec", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let ver_id = pair_device(&srv, "r-r8-ver", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;

    let seen_assignments: Arc<Mutex<Vec<(String, String, u64)>>> = Arc::new(Mutex::new(Vec::new()));
    let allow_finish_asg2 = Arc::new(tokio::sync::Notify::new());
    let asg2_cancelled = Arc::new(AtomicBool::new(false));
    let asg2_started = Arc::new(tokio::sync::Notify::new());

    struct GatedRealVerifier {
        repo: PathBuf,
        seen: Arc<Mutex<Vec<(String, String, u64)>>>,
        allow_finish_asg2: Arc<tokio::sync::Notify>,
        asg2_cancelled: Arc<AtomicBool>,
        asg2_started: Arc<tokio::sync::Notify>,
    }
    impl TaskVerifier for GatedRealVerifier {
        fn verify(&self, mut ctx: TaskVerificationContext) -> BoxFuture<Result<TaskVerificationOutput>> {
            let repo = self.repo.clone();
            let seen = Arc::clone(&self.seen);
            let allow_finish_asg2 = Arc::clone(&self.allow_finish_asg2);
            let asg2_cancelled = Arc::clone(&self.asg2_cancelled);
            let asg2_started = Arc::clone(&self.asg2_started);
            Box::pin(async move {
                let run_idx = {
                    let mut g = seen.lock().unwrap();
                    g.push((ctx.assignment_id.clone(), ctx.attempt_id.clone(), ctx.rev));
                    g.len()
                };
                if run_idx == 1 {
                    // Run 1 (`asg1`): wait until disconnect cancels it so `asg2` takes over!
                    loop {
                        if *ctx.cancel_rx.borrow() {
                            return Err(RunnerError::Cancelled("asg1 cancelled on disconnect".into()));
                        }
                        if ctx.cancel_rx.changed().await.is_err() {
                            return Err(RunnerError::Cancelled("asg1 cancel sender closed".into()));
                        }
                    }
                }
                // Run 2 (`asg2`): wait for test to send invalid + stale renews, observing `cancel_rx`!
                asg2_started.notify_one();
                tokio::select! {
                    biased;
                    _ = ctx.cancel_rx.changed() => {
                        if *ctx.cancel_rx.borrow() {
                            asg2_cancelled.store(true, Ordering::SeqCst);
                            return Err(RunnerError::Cancelled("asg2 unexpectedly cancelled".into()));
                        }
                    }
                    _ = allow_finish_asg2.notified() => {}
                }
                if *ctx.cancel_rx.borrow() {
                    asg2_cancelled.store(true, Ordering::SeqCst);
                    return Err(RunnerError::Cancelled("asg2 cancelled before verify".into()));
                }
                let bytes = download_artifact_bytes(
                    &ctx.identity,
                    &ctx.session,
                    &ctx.manifest.bundle_or_patch_object,
                    &ctx.work_dir.join("dl-r8"),
                )
                .await?;
                let (_dl_tx, dl_rx) =
                    tokio::sync::watch::channel(Some(std::time::Instant::now() + Duration::from_secs(30)));
                let res = verify_git_bundle_in_isolated_repo_async(
                    &repo,
                    &ctx.manifest.baseline_commit,
                    &bytes,
                    ctx.expected_verify_cmd.as_deref().unwrap_or("sh check.sh"),
                    &ctx.expected_allowed_paths,
                    &ctx.isolation,
                    ctx.cancel_rx,
                    dl_rx,
                )
                .await?;
                let log_sha = upload_artifact_bytes(&ctx.identity, &ctx.session, &res.log_bytes).await?;
                Ok(TaskVerificationOutput {
                    passed: res.passed,
                    exit_code: res.exit_code,
                    log_object: Some(log_sha),
                    result_commit_or_patch: res.result_commit,
                    summary: "r8 live asg2 verified ok".into(),
                })
            })
        }
    }

    let exec_impl: Arc<dyn TaskExecutor> = Arc::new(GitBundleExecutor {
        sender_repo: repo.clone(),
        baseline_commit: baseline.clone(),
        large_payload_pad: false,
        last_handoff: Arc::new(Mutex::new(None)),
        saw_payload: Arc::new(AtomicBool::new(false)),
    });
    let r_exec = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-r8-exec",
        exec_id,
        dir.path().join("re.db"),
        dir.path().join("re-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            isolation_level: iso.isolation_level,
            free_slots: 2,
            on_ac_power: true,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: true,
            can_verify: false,
            supported_engines: vec!["codex".into()],
            ..Default::default()
        },
        iso.clone(),
        Arc::clone(&exec_impl),
        Arc::new(wovra_runner::agent::DisabledVerifier),
    ))
    .await
    .unwrap();
    let r_ver = RunnerAgent::start(legacy_v1_runner_cfg(
        "r-r8-ver",
        ver_id.clone(),
        dir.path().join("rv.db"),
        dir.path().join("rv-w"),
        RunnerCapabilities {
            os: iso.os.clone(),
            arch: iso.arch.clone(),
            isolation_level: iso.isolation_level,
            free_slots: 0,
            on_ac_power: true,
            verified_platform: iso.verified_platform,
            arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
            healthy: true,
            can_execute: false,
            can_verify: true,
            supported_engines: vec![],
            ..Default::default()
        },
        iso.clone(),
        exec_impl,
        Arc::new(GatedRealVerifier {
            repo: repo.clone(),
            seen: Arc::clone(&seen_assignments),
            allow_finish_asg2: Arc::clone(&allow_finish_asg2),
            asg2_cancelled: Arc::clone(&asg2_cancelled),
            asg2_started: Arc::clone(&asg2_started),
        }),
    ))
    .await
    .unwrap();

    let sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "r8 invalid renew must not kill live asg2".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: Some("r-r8-ver".into()),
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: Some(baseline),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("sh check.sh".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    // Wait for `asg1`, then transiently disconnect `r_ver` so `asg2` is minted on reconnect!
    for _ in 0..100 {
        if !seen_assignments.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let (asg1_id, attempt_id, ver_rev) = seen_assignments.lock().unwrap()[0].clone();
    r_ver.simulate_transient_disconnect_for_test();

    tokio::time::timeout(Duration::from_secs(10), asg2_started.notified())
        .await
        .expect("reconnected r_ver must launch live asg2");
    let (asg2_id, asg2_att, asg2_rev) = seen_assignments.lock().unwrap()[1].clone();
    assert_ne!(asg1_id, asg2_id);
    assert_eq!(attempt_id, asg2_att);
    assert_eq!(ver_rev, asg2_rev);

    // Open a probe WS as `r-r8-ver` to send malformed/stale VerifyRenew frames and observe Home's responses!
    let tls_cfg = wovra_net::pki::mtls_client_config(
        &ver_id.home_cert_fp,
        &ver_id.client_cert_pem,
        &ver_id.client_key_pem,
    )
    .unwrap();
    let tcp = TcpStream::connect(&ver_id.sync_addr).await.unwrap();
    let sni = server_name_for_addr(&ver_id.sync_addr).unwrap();
    let tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
    let req = format!("wss://{}/v1/runner", ver_id.sync_addr).into_client_request().unwrap();
    let (mut probe_ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
    say_hello(&mut probe_ws, &ver_id.workspace).await;

    // 1. Wrong `rev` (`asg2, rev + 99`) -> rejected as InvalidRequest, NO VerifyCancel pushed!
    let bad_rev_renew = RunnerControlFrame::VerifyRenew {
        task_id: sub.task_id.clone(),
        attempt_id: asg2_att.clone(),
        rev: asg2_rev + 99,
        assignment_id: asg2_id.clone(),
    };
    probe_ws.send(WsMessage::Text(serde_json::to_string(&bad_rev_renew).unwrap().into())).await.unwrap();
    let got_on_bad_rev = tokio::time::timeout(Duration::from_millis(250), probe_ws.next()).await;
    assert!(
        got_on_bad_rev.is_err(),
        "wrong-rev VerifyRenew for live asg2 MUST NOT push VerifyCancel, got: {got_on_bad_rev:?}"
    );
    assert!(!asg2_cancelled.load(Ordering::SeqCst), "wrong-rev VerifyRenew MUST NOT cancel live asg2!");

    // 2. Empty `assignment_id` (`""`) -> rejected as InvalidRequest, NO VerifyCancel pushed!
    let empty_asg_renew = RunnerControlFrame::VerifyRenew {
        task_id: sub.task_id.clone(),
        attempt_id: asg2_att.clone(),
        rev: asg2_rev,
        assignment_id: String::new(),
    };
    probe_ws.send(WsMessage::Text(serde_json::to_string(&empty_asg_renew).unwrap().into())).await.unwrap();
    let got_on_empty = tokio::time::timeout(Duration::from_millis(250), probe_ws.next()).await;
    assert!(
        got_on_empty.is_err(),
        "empty-assignment_id VerifyRenew MUST NOT push VerifyCancel, got: {got_on_empty:?}"
    );

    // Even if a raw empty-assignment_id VerifyCancel were injected directly, RunnerAgent ignores it!
    srv.runtime().send_runner_control_for_test(
        "r-r8-ver",
        &RunnerControlFrame::VerifyCancel {
            task_id: sub.task_id.clone(),
            attempt_id: asg2_att.clone(),
            assignment_id: String::new(),
            reason: "malformed empty assignment_id cancel".into(),
        },
    );
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        !asg2_cancelled.load(Ordering::SeqCst),
        "empty-assignment_id VerifyCancel MUST be ignored and NEVER wildcard-cancel live asg2!"
    );

    // 3. Genuinely stale `asg1` -> Home DOES push targeted `VerifyCancel(asg1)` while `asg2` stays alive!
    let stale_asg1_renew = RunnerControlFrame::VerifyRenew {
        task_id: sub.task_id.clone(),
        attempt_id: asg2_att.clone(),
        rev: asg2_rev,
        assignment_id: asg1_id.clone(),
    };
    probe_ws.send(WsMessage::Text(serde_json::to_string(&stale_asg1_renew).unwrap().into())).await.unwrap();
    let mut saw_asg1_cancel = false;
    for _ in 0..5 {
        if let Ok(Some(Ok(WsMessage::Text(txt)))) =
            tokio::time::timeout(Duration::from_secs(2), probe_ws.next()).await
            && let Ok(RunnerControlFrame::VerifyCancel { task_id, assignment_id, .. }) =
                serde_json::from_str::<RunnerControlFrame>(txt.as_str())
            && task_id == sub.task_id
            && assignment_id == asg1_id
        {
            saw_asg1_cancel = true;
            break;
        }
    }
    assert!(saw_asg1_cancel, "stale asg1 VerifyRenew MUST still push targeted VerifyCancel(asg1)!");
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(!asg2_cancelled.load(Ordering::SeqCst), "targeted VerifyCancel(asg1) MUST NOT cancel live asg2!");

    // 4. Release `asg2` -> completes real verification and commits `succeeded / verified`!
    allow_finish_asg2.notify_one();
    let mut succeeded = false;
    for _ in 0..100 {
        let tasks = srv.runtime().list_m3_tasks(Some("main")).unwrap();
        if let Some(t) = tasks.iter().find(|x| x.task_id == sub.task_id)
            && t.state == "succeeded"
            && t.verification_status == "verified"
        {
            succeeded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(succeeded, "live asg2 MUST survive invalid & stale renews and commit succeeded/verified!");
    assert!(!asg2_cancelled.load(Ordering::SeqCst));

    let _ = probe_ws.close(None).await;
    r_exec.stop().await;
    r_ver.stop().await;
    srv.stop().await;
}

/// P1-2: Final-chunk write succeeds but publish/commit fails -> server preserves recoverable `<key>.stage`,
/// status probe reports `complete == false` (never false-positive!), client/runner NEVER skip PUTs or
/// delete `.pending`, and after unblocking + restart recovery the object commits, registers, and cleans
/// all `.part`/`.stage`/`.pending` files!
#[tokio::test]
async fn m3_p1_2_failed_final_commit_preserves_stage_and_pending_never_falsely_succeeds_and_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let home_dir = dir.path().join("home");
    let srv = HomeServer::start(HomeServerConfig::local(&home_dir, "ws-p12")).await.unwrap();
    let id = pair_device(
        &srv,
        "runner-p12",
        vec![Role::Read, Role::Submit, Role::Execute],
        SessionAccessSpec::All,
    )
    .await;

    // 1.5 MiB payload (> 1 MiB chunk size).
    let total = wovra_net::OBJECT_CHUNK_BYTES + 512 * 1024;
    let payload: Vec<u8> = (0..total).map(|i| ((i * 29 + 3) % 251) as u8).collect();
    let digest = hex(&sha256(&payload));

    // Block destination shard prefix with a regular file so `commit_staged_file` fails with I/O error
    // right after the final chunk is written and verified into `<key>.stage`!
    let shard_blocker = home_dir.join("objects").join(&digest[..2]);
    fs::write(&shard_blocker, b"block-shard-dir-publish").unwrap();

    // 1. First upload attempt MUST fail (HTTP 503) — never report success!
    let first_err = upload_object_chunked_from(&id, &payload, Some("main"), 0).await.unwrap_err();
    assert!(
        matches!(first_err, wovra_net::NetError::Network(_)),
        "publish I/O failure must surface as retryable Network/503 error, got {first_err:?}"
    );

    // Verify `<key>.stage` is preserved on disk and status reports `complete == false, received_through == total`.
    let sess_tag = hex(&sha256(b"main"));
    let upload_key = format!("runner-p12.{digest}.{}", &sess_tag[..16]);
    let upload_dir = home_dir.join("objects").join(".uploads");
    let part_path = upload_dir.join(format!("{upload_key}.part"));
    let stage_path = upload_dir.join(format!("{upload_key}.stage"));
    assert!(
        stage_path.is_file() && fs::metadata(&stage_path).unwrap().len() == total as u64,
        "recoverable <key>.stage must be preserved after publish failure"
    );
    let st_blocked = query_upload_status_mtls(&id, &digest, "main").await.unwrap();
    assert!(
        !st_blocked.complete && st_blocked.received_through == total,
        "upload status must report complete=false with staged byte count, got {st_blocked:?}"
    );

    // 2. While still blocked: direct `upload_object_chunked_from(..., start_offset = total)` AND
    //    `upload_artifact_bytes` AND `upload_artifact_with_resume_retry` (with short stop-line)
    //    MUST ALL refuse false success and preserve `.pending`!
    assert!(
        upload_object_chunked_from(&id, &payload, Some("main"), total).await.is_err(),
        "start_offset == total MUST NOT skip PUTs and return Ok!"
    );
    assert!(
        upload_artifact_bytes(&id, "main", &payload).await.is_err(),
        "upload_artifact_bytes MUST NOT falsely succeed when complete==false and received_through==total!"
    );

    let pending_dir = dir.path().join("pending");
    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let (stop_tx, stop_rx) =
        tokio::sync::watch::channel(Some(std::time::Instant::now() + Duration::from_millis(220)));
    let freeze = FreezeGate::default();
    let retry_blocked = upload_artifact_with_resume_retry(
        &id,
        "main",
        &payload,
        &pending_dir,
        "bundle",
        &cancel_rx,
        &stop_rx,
        &freeze,
    )
    .await;
    assert!(
        retry_blocked.is_err(),
        "upload_artifact_with_resume_retry must fail while publish stays blocked"
    );
    let pending_file = pending_dir.join(format!("bundle-{digest}.pending"));
    assert!(pending_file.is_file(), ".pending artifact MUST remain preserved on disk when publish fails");
    assert!(stage_path.is_file(), "recoverable <key>.stage MUST remain preserved across failed retries");

    // 3. REAL Home server stop + restart on the same `home_dir`!
    srv.stop().await;
    fs::remove_file(&shard_blocker).unwrap();

    let srv_restarted = HomeServer::start(HomeServerConfig::local(&home_dir, "ws-p12")).await.unwrap();
    let mut id_restarted = id.clone();
    id_restarted.sync_addr = srv_restarted.sync_addr().to_string();

    // 4. After real restart, inject a transient `.stage` read I/O failure ->
    //    server MUST return retryable HTTP 503 (NEVER 409!), MUST preserve `<key>.stage` and `.pending`,
    //    and MUST NOT create a zero-byte `.part`!
    srv_restarted.runtime().set_fail_stage_read_for_test(true);
    let stage_io_err =
        upload_object_chunked_from(&id_restarted, &payload, Some("main"), total).await.unwrap_err();
    assert!(
        matches!(stage_io_err, wovra_net::NetError::Network(ref m) if m.contains("503")),
        "transient .stage read I/O error MUST return retryable HTTP 503 (never 409!), got {stage_io_err:?}"
    );
    assert!(
        stage_path.is_file() && fs::metadata(&stage_path).unwrap().len() == total as u64,
        "transient .stage read I/O error MUST preserve <key>.stage intact"
    );
    assert!(!part_path.exists(), "transient .stage read I/O error MUST NOT create a zero-byte .part");

    // Also verify `upload_artifact_with_resume_retry` keeps `.pending` and `<key>.stage` intact under transient 503!
    let _ = stop_tx.send(Some(std::time::Instant::now() + Duration::from_millis(220)));
    let retry_stage_io = upload_artifact_with_resume_retry(
        &id_restarted,
        "main",
        &payload,
        &pending_dir,
        "bundle",
        &cancel_rx,
        &stop_rx,
        &freeze,
    )
    .await;
    assert!(
        retry_stage_io.is_err(),
        "upload_artifact_with_resume_retry must not falsely succeed under transient .stage read 503"
    );
    assert!(pending_file.is_file(), ".pending MUST remain preserved under transient .stage read 503");
    assert!(
        stage_path.is_file() && !part_path.exists(),
        "<key>.stage MUST remain preserved without creating empty .part"
    );

    // 5. Clear transient `.stage` read I/O fault -> recovers cleanly from `<key>.stage` on restarted Home,
    //    commits & registers object, deletes `.pending`, and leaves ZERO `.part`/`.stage` files!
    srv_restarted.runtime().set_fail_stage_read_for_test(false);
    let _ = stop_tx.send(None);
    let committed_sha = upload_artifact_with_resume_retry(
        &id_restarted,
        "main",
        &payload,
        &pending_dir,
        "bundle",
        &cancel_rx,
        &stop_rx,
        &freeze,
    )
    .await
    .unwrap();
    assert_eq!(committed_sha, digest);
    assert!(
        !pending_file.exists(),
        ".pending file must be cleaned up once restarted Home confirms commit & registration"
    );
    let st_done = query_upload_status_mtls(&id_restarted, &digest, "main").await.unwrap();
    assert!(st_done.complete && st_done.received_through == total);
    let downloaded =
        download_artifact_bytes(&id_restarted, "main", &digest, &dir.path().join("dl-cache")).await.unwrap();
    assert_eq!(downloaded, payload);

    let leftovers: Vec<_> = fs::read_dir(&upload_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let n = e.file_name();
            let s = n.to_string_lossy();
            s.ends_with(".part") || s.ends_with(".stage")
        })
        .collect();
    assert!(
        leftovers.is_empty(),
        "all .part/.stage files must be cleaned after recovery commit, found {leftovers:?}"
    );

    srv_restarted.stop().await;
}

/// P1-9: Explicit Windows CI assertion confirming production isolation stays strictly fail-closed
/// on Windows (never relaxes arbitrary CLI sandbox execution).
#[cfg(windows)]
#[test]
fn m3_windows_platform_isolation_fails_closed_for_arbitrary_cli() {
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    assert!(!iso.verified_platform, "Windows must report verified_platform=false");
    assert!(!iso.arbitrary_cli_allowed, "Windows must forbid arbitrary CLI execution");
    assert!(
        iso.max_verified_level <= IsolationLevel::Worktree,
        "Windows max_verified_level must stay <= Worktree, got {:?}",
        iso.max_verified_level
    );
    let err = iso.ensure_arbitrary_cli_allowed().unwrap_err();
    assert!(
        matches!(err, RunnerError::UnverifiedPlatform(_)),
        "expected RunnerError::UnverifiedPlatform, got {err:?}"
    );
}
