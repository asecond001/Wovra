use std::process::Command;
#[cfg(unix)]
use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Stdio},
    time::{Duration, Instant},
};
use wovra_core::{
    Now,
    home::{Access, Device, Input, Limits, Role, Workspace},
};
use wovra_net::HomePki;
use wovra_protocol::v1::HomeMode;
#[cfg(unix)]
use wovra_runner::handoff::git_safe;
use wovra_store::{Durability, HomeDb};

fn wovra_bin() -> &'static str {
    env!("CARGO_BIN_EXE_wovra")
}

#[cfg(unix)]
struct ChildGuard(Child);

#[cfg(unix)]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
fn wait_for_file(path: &Path, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(s) = fs::read_to_string(path)
            && !s.trim().is_empty()
        {
            return s;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    panic!("timed out waiting for ready file {}", path.display());
}

#[cfg(unix)]
fn bind_fixture_runner(home: &Path, device: &str) {
    let machine = format!("synthetic-machine-{device}");
    let fingerprint =
        wovra_store::host_fingerprint("test-workspace", "test-home", std::env::consts::OS, &machine);
    let result = Command::new(wovra_bin())
        .args([
            "home",
            "bind-runner-host",
            "--device-id",
            device,
            "--fingerprint",
            &fingerprint,
            "--new-host",
            &machine,
            "--os",
            std::env::consts::OS,
            "--home-dir",
        ])
        .arg(home)
        .output()
        .unwrap();
    assert!(result.status.success(), "host binding failed: {}", String::from_utf8_lossy(&result.stderr));
}

#[cfg(unix)]
fn init_test_repo(dir: &Path) -> String {
    fs::create_dir_all(dir).unwrap();
    let ok = |args: &[&str]| {
        let out = git_safe(dir).args(args).output().unwrap();
        assert!(out.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    ok(&["init", "-b", "main"]);
    fs::write(dir.join("hello.txt"), "baseline-multiprocess\n").unwrap();
    fs::write(dir.join("apply_fix.sh"), "#!/bin/sh\nset -e\necho \"applied:$1\" >> hello.txt\n").unwrap();
    fs::write(dir.join("apply_claude.sh"), "#!/bin/sh\nset -e\necho \"claude-applied:$1\" >> hello.txt\n")
        .unwrap();
    fs::write(dir.join("check.sh"), "#!/bin/sh\ngrep -q 'applied:fix-multiprocess-bug' hello.txt\n").unwrap();
    fs::write(
        dir.join("check_claude.sh"),
        "#!/bin/sh\ngrep -q 'claude-applied:fix-claude-engine' hello.txt\n",
    )
    .unwrap();
    ok(&["add", "-A"]);
    ok(&["commit", "-m", "initial baseline"]);
    ok(&["rev-parse", "HEAD"])
}

#[test]
fn wovra_cli_backup_verify_restore_and_drills_smoke() {
    let dir = tempfile::tempdir().unwrap();
    let home_dir = dir.path().join("home");
    let mut db = HomeDb::open(&home_dir, Durability::Full).unwrap();
    let now = Now { mono_ms: 0, wall_ms: 1_750_000_000_000 };
    let ws = Workspace {
        id: "ws-cli".into(),
        home_id: "home-cli-1".into(),
        epoch: 1 << 32,
        mode: HomeMode::Active,
        policy_generation: 1,
        budget_total: 1000,
        budget_reserved: 0,
        budget_spent: 0,
        next_queue_no: 1,
        next_approval_no: 1,
        limits: Limits::default(),
    };
    let op = Device {
        id: "home-local".into(),
        user: "owner".into(),
        roles: [Role::Read, Role::Submit, Role::Execute, Role::Approve, Role::Manage].into_iter().collect(),
        access: Access::All,
        revoked: false,
    };
    db.handle(&Input::Init { workspace: Box::new(ws), devices: vec![op] }, now).unwrap();
    let _ = db.put_object_for_session(b"cli-backup-object-bytes", "main").unwrap();
    drop(db);

    let pass = "Cli-Backup-Passphrase-98765!";
    let bk_file = dir.path().join("out.wovrabk");

    // P1-8: Uninitialized / PKI-less Home MUST be rejected by `backup create`!
    let no_pki_out = Command::new(wovra_bin())
        .args([
            "backup",
            "create",
            "--home-dir",
            home_dir.to_str().unwrap(),
            "--out",
            bk_file.to_str().unwrap(),
            "--passphrase-env",
            "WOVRA_TEST_BK_PASS",
        ])
        .env("WOVRA_TEST_BK_PASS", pass)
        .output()
        .unwrap();
    assert!(
        !no_pki_out.status.success(),
        "backup create must reject a Home without initialized Workspace CA/PKI"
    );

    // Initialize Workspace CA/PKI so the Home is a genuine initialized Home.
    let _pki = HomePki::load_or_create(home_dir.join("pki"), "ws-cli", &[]).unwrap();

    let out = Command::new(wovra_bin())
        .args([
            "backup",
            "create",
            "--home-dir",
            home_dir.to_str().unwrap(),
            "--out",
            bk_file.to_str().unwrap(),
            "--passphrase-env",
            "WOVRA_TEST_BK_PASS",
        ])
        .env("WOVRA_TEST_BK_PASS", pass)
        .output()
        .unwrap();
    assert!(out.status.success(), "backup create failed: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains(pass), "passphrase must never appear in stdout");
    let created: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(created["object_count"].as_u64().unwrap() >= 1);

    let out = Command::new(wovra_bin())
        .args([
            "backup",
            "verify",
            "--backup",
            bk_file.to_str().unwrap(),
            "--passphrase-env",
            "WOVRA_TEST_BK_PASS",
        ])
        .env("WOVRA_TEST_BK_PASS", pass)
        .output()
        .unwrap();
    assert!(out.status.success());
    let verified: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["can_confirm_isolation"], true);

    let target = dir.path().join("restored");
    let out = Command::new(wovra_bin())
        .args([
            "backup",
            "restore",
            "--backup",
            bk_file.to_str().unwrap(),
            "--target",
            target.to_str().unwrap(),
            "--new-home-id",
            "home-cli-2",
            "--passphrase-env",
            "WOVRA_TEST_BK_PASS",
        ])
        .env("WOVRA_TEST_BK_PASS", pass)
        .output()
        .unwrap();
    assert!(out.status.success());
    let restored: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(restored["home_mode"], "restored_read_only");
    assert_eq!(restored["can_confirm_isolation"], true);

    let out = Command::new(wovra_bin()).args(["drills", "run", "--iterations", "5"]).output().unwrap();
    assert!(out.status.success());
    let drills: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(drills["ok"], true);
    assert_eq!(drills["total_iterations"], 30);
    assert_eq!(drills["drills"][0]["all_runs"].as_array().unwrap().len(), 5);
}

/// Real independent multi-process binary E2E test (P0-1, P0-2, P0-3, P0-6):
/// Spawns actual `wovra` OS processes:
///   1. `wovra home start --vps-mode` (`execute_enabled = false`, `PublicDirectMtls`)
///   2. Live mTLS pairing (`wovra pair invite` + `wovra runner pair` + `wovra pair approve`)
///      against the ALREADY RUNNING Home (without stealing `run_gen`!)
///   3. `wovra runner start` #1 (`runner-exec`, real sandboxed file-editing script)
///   4. `wovra runner start` #2 (`runner-verify`, independent `device_id`)
///   5. `wovra task submit` -> `wovra task list` waits for real execution + independent verification
///   6. `wovra task merge` publishes atomically to `refs/heads/wovra/m3-<task>` while preserving
///      uncommitted user edits on checked-out `main`!
#[cfg(unix)]
#[test]
fn wovra_multiprocess_vps_home_two_runners_live_pairing_and_safe_cas_merge() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let baseline = init_test_repo(&repo);
    let home_dir = dir.path().join("vps-home");
    let home_ready = dir.path().join("home-ready.json");

    // 1. Spawn standalone VPS Home process (`execute_enabled = false`).
    let home_child = ChildGuard(
        Command::new(wovra_bin())
            .args([
                "home",
                "start",
                "--home-dir",
                home_dir.to_str().unwrap(),
                "--workspace",
                "ws-mp",
                "--bind",
                "127.0.0.1",
                "--advertise",
                "127.0.0.1",
                "--vps-mode",
                "--ready-file",
                home_ready.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let home_status: serde_json::Value =
        serde_json::from_str(&wait_for_file(&home_ready, Duration::from_secs(10))).unwrap();
    assert_eq!(home_status["running"], true);
    assert_eq!(home_status["execute_enabled"], false);
    assert_eq!(home_status["network_mode"], "public_direct_mtls");

    // Helper: pair one runner LIVE against the already-running Home over mTLS 1.3 (P0-2).
    let pair_runner_live = |device_id: &str, out_id_path: &Path| {
        let inv_out = Command::new(wovra_bin())
            .args(["pair", "invite", "--home-dir", home_dir.to_str().unwrap(), "--ttl", "120", "--qr-v2"])
            .output()
            .unwrap();
        assert!(inv_out.status.success(), "pair invite failed: {}", String::from_utf8_lossy(&inv_out.stderr));
        let inv: serde_json::Value = serde_json::from_slice(&inv_out.stdout).unwrap();
        let qr = inv["qr_payload"].as_str().unwrap().to_owned();
        assert_eq!(serde_json::from_str::<serde_json::Value>(&qr).unwrap()["v"], 2);

        let mut pair_child = Command::new(wovra_bin())
            .args([
                "runner",
                "pair",
                "--qr",
                &qr,
                "--name",
                device_id,
                "--out",
                out_id_path.to_str().unwrap(),
                "--timeout-secs",
                "30",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut line = String::new();
        let mut reader = BufReader::new(pair_child.stdout.take().unwrap());
        reader.read_line(&mut line).unwrap();
        let pending: serde_json::Value = serde_json::from_str(&line).unwrap();
        let pid = pending["pairing_id"].as_str().unwrap().to_owned();
        let code = pending["short_code"].as_str().unwrap().to_owned();

        let approve_out = Command::new(wovra_bin())
            .args([
                "pair",
                "approve",
                "--home-dir",
                home_dir.to_str().unwrap(),
                "--pairing-id",
                &pid,
                "--short-code",
                &code,
                "--device-id",
                device_id,
                "--role",
                "Read",
                "--role",
                "Execute",
                "--all-sessions",
            ])
            .output()
            .unwrap();
        assert!(
            approve_out.status.success(),
            "pair approve failed: {}",
            String::from_utf8_lossy(&approve_out.stderr)
        );
        let st = pair_child.wait().unwrap();
        assert!(st.success(), "wovra runner pair must exit 0 after live approval");
        assert!(out_id_path.is_file());
    };

    let exec_id_path = dir.path().join("runner-exec.json");
    let verify_id_path = dir.path().join("runner-verify.json");
    pair_runner_live("runner-exec", &exec_id_path);
    pair_runner_live("runner-verify", &verify_id_path);
    bind_fixture_runner(&home_dir, "runner-exec");
    bind_fixture_runner(&home_dir, "runner-verify");

    // 2. Spawn standalone Executor Runner (#1) & Independent Verifier Runner (#2) processes.
    let r1_ready = dir.path().join("r1-ready.json");
    let r2_ready = dir.path().join("r2-ready.json");
    let r1_child = ChildGuard(
        Command::new(wovra_bin())
            .args([
                "runner",
                "start",
                "--identity",
                exec_id_path.to_str().unwrap(),
                "--db",
                dir.path().join("r1.db").to_str().unwrap(),
                "--work-dir",
                dir.path().join("r1-work").to_str().unwrap(),
                "--repo",
                repo.to_str().unwrap(),
                "--exec-program",
                "sh",
                "--exec-arg",
                "apply_fix.sh",
                "--exec-arg",
                "{prompt}",
                "--engine-exec",
                "claude=sh|apply_claude.sh|{prompt}",
                "--verify-cmd",
                "sh check.sh",
                "--label",
                "sandbox-exec",
                "--isolation",
                "workspace_sandbox",
                "--ready-file",
                r1_ready.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let r2_child = ChildGuard(
        Command::new(wovra_bin())
            .args([
                "runner",
                "start",
                "--identity",
                verify_id_path.to_str().unwrap(),
                "--db",
                dir.path().join("r2.db").to_str().unwrap(),
                "--work-dir",
                dir.path().join("r2-work").to_str().unwrap(),
                "--repo",
                repo.to_str().unwrap(),
                "--label",
                "independent-verifier",
                "--isolation",
                "workspace_sandbox",
                "--ready-file",
                r2_ready.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let _ = wait_for_file(&r1_ready, Duration::from_secs(10));
    let _ = wait_for_file(&r2_ready, Duration::from_secs(10));
    std::thread::sleep(Duration::from_millis(250));

    // 3. Submit a REAL task via `wovra task submit` -> Home routes to runner-exec -> runner-verify verifies!
    let sub_out = Command::new(wovra_bin())
        .args([
            "task",
            "submit",
            "--home-dir",
            home_dir.to_str().unwrap(),
            "--session",
            "main",
            "--prompt",
            "fix-multiprocess-bug",
            "--baseline",
            &baseline,
            "--need",
            "sandbox-exec",
            "--verifier-runner",
            "runner-verify",
            "--min-isolation",
            "workspace_sandbox",
            "--verify-cmd",
            "sh check.sh",
            "--allowed-path",
            "hello.txt",
        ])
        .output()
        .unwrap();
    assert!(sub_out.status.success(), "task submit failed: {}", String::from_utf8_lossy(&sub_out.stderr));
    let sub: serde_json::Value = serde_json::from_slice(&sub_out.stdout).unwrap();
    let task_id = sub["task_id"].as_str().unwrap().to_owned();
    assert_eq!(sub["assigned_runner"].as_str(), Some("runner-exec"));

    // Poll `wovra task list` until independent verification finishes (`succeeded` + `verified`).
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut verified_task = None;
    while Instant::now() < deadline {
        let list_out = Command::new(wovra_bin())
            .args(["task", "list", "--home-dir", home_dir.to_str().unwrap(), "--session", "main"])
            .output()
            .unwrap();
        if list_out.status.success() {
            let v: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
            if let Some(t) =
                v["tasks"].as_array().and_then(|arr| arr.iter().find(|x| x["task_id"] == task_id))
                && t["state"] == "succeeded"
            {
                verified_task = Some(t.clone());
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let task_view =
        verified_task.expect("multi-process task must complete execution + independent verification");
    assert_eq!(task_view["assigned_runner"], "runner-exec");
    assert_eq!(task_view["verifier_runner"], "runner-verify");
    assert_eq!(task_view["verification_status"], "verified");

    // 4. Put an uncommitted user edit on checked-out `main` and run `wovra task merge`:
    //    must publish to `refs/heads/wovra/m3-<task>` and NEVER lose user worktree edits (P0-6)!
    fs::write(repo.join("wip-user.txt"), "keep-my-uncommitted-work\n").unwrap();
    let merge_out = Command::new(wovra_bin())
        .args([
            "task",
            "merge",
            "--home-dir",
            home_dir.to_str().unwrap(),
            "--repo",
            repo.to_str().unwrap(),
            "--task-id",
            &task_id,
            "--target-branch",
            "main",
            "--expected-head",
            &baseline,
        ])
        .output()
        .unwrap();
    assert!(
        merge_out.status.success(),
        "wovra task merge failed: {}",
        String::from_utf8_lossy(&merge_out.stderr)
    );
    let merge_res: serde_json::Value = serde_json::from_slice(&merge_out.stdout).unwrap();
    assert_eq!(merge_res["merged"], true);
    let publish_ref = merge_res["publish_ref"].as_str().unwrap();
    assert_eq!(fs::read_to_string(repo.join("wip-user.txt")).unwrap(), "keep-my-uncommitted-work\n");

    // Inspect the published commit in Git to confirm the real file change from runner-exec!
    let show_out = git_safe(&repo).args(["show", &format!("{publish_ref}:hello.txt")]).output().unwrap();
    assert!(show_out.status.success());
    let file_text = String::from_utf8_lossy(&show_out.stdout);
    assert!(
        file_text.contains("applied:fix-multiprocess-bug"),
        "published branch must contain real file edit from runner-exec; got: {file_text:?}"
    );

    // 5. P0-2: Submit a second task selecting `--engine claude` -> ProductionGitExecutor MUST
    //    dispatch to `apply_claude.sh` (NOT `apply_fix.sh`!) and pass independent verification!
    let sub_claude_out = Command::new(wovra_bin())
        .args([
            "task",
            "submit",
            "--home-dir",
            home_dir.to_str().unwrap(),
            "--session",
            "main",
            "--engine",
            "claude",
            "--prompt",
            "fix-claude-engine",
            "--baseline",
            &baseline,
            "--verifier-runner",
            "runner-verify",
            "--min-isolation",
            "workspace_sandbox",
            "--verify-cmd",
            "sh check_claude.sh",
            "--allowed-path",
            "hello.txt",
        ])
        .output()
        .unwrap();
    assert!(
        sub_claude_out.status.success(),
        "claude task submit failed: {}",
        String::from_utf8_lossy(&sub_claude_out.stderr)
    );
    let sub_claude: serde_json::Value = serde_json::from_slice(&sub_claude_out.stdout).unwrap();
    let claude_task_id = sub_claude["task_id"].as_str().unwrap().to_owned();
    assert_eq!(sub_claude["assigned_runner"].as_str(), Some("runner-exec"));

    let claude_deadline = Instant::now() + Duration::from_secs(20);
    let mut claude_verified = false;
    while Instant::now() < claude_deadline {
        let list_out = Command::new(wovra_bin())
            .args(["task", "list", "--home-dir", home_dir.to_str().unwrap(), "--session", "main"])
            .output()
            .unwrap();
        if list_out.status.success() {
            let v: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
            if let Some(t) =
                v["tasks"].as_array().and_then(|arr| arr.iter().find(|x| x["task_id"] == claude_task_id))
                && t["state"] == "succeeded"
                && t["verification_status"] == "verified"
            {
                claude_verified = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        claude_verified,
        "claude engine task must dispatch to claude adapter (apply_claude.sh) and pass check_claude.sh"
    );

    drop(r1_child);
    drop(r2_child);
    drop(home_child);
}

/// P0-5 multi-process regression:
/// Per-engine model binding (`--engine-model codex=model-alpha`, `--engine-model codex=model-beta`,
/// `--engine-model claude=claude-only-model`) strictly prevents cross-engine model mismatch
/// (`claude` + `model-alpha` stays queued!) AND forwards the exact selected `--model <id>` to the
/// production adapter subprocess so identical prompts with different models produce distinct outputs!
#[cfg(unix)]
#[test]
fn wovra_multiprocess_per_engine_model_binding_and_adapter_model_arg() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let _base0 = init_test_repo(&repo);
    // Add an adapter script that records all received args (including `--model <id>`) into hello.txt!
    fs::write(repo.join("apply_model.sh"), "#!/bin/sh\nset -e\necho \"args:$*\" >> hello.txt\n").unwrap();
    fs::write(repo.join("check_alpha.sh"), "#!/bin/sh\ngrep -q -- '--model model-alpha' hello.txt\n")
        .unwrap();
    fs::write(repo.join("check_beta.sh"), "#!/bin/sh\ngrep -q -- '--model model-beta' hello.txt\n").unwrap();
    let _ = git_safe(&repo).args(["add", "-A"]).output().unwrap();
    let _ = git_safe(&repo).args(["commit", "-m", "add model adapter scripts"]).output().unwrap();
    let baseline =
        String::from_utf8_lossy(&git_safe(&repo).args(["rev-parse", "HEAD"]).output().unwrap().stdout)
            .trim()
            .to_owned();

    let home_dir = dir.path().join("home-p05");
    let home_ready = dir.path().join("home-p05-ready.json");
    let home_child = ChildGuard(
        Command::new(wovra_bin())
            .args([
                "home",
                "start",
                "--home-dir",
                home_dir.to_str().unwrap(),
                "--workspace",
                "ws-p05",
                "--bind",
                "127.0.0.1",
                "--advertise",
                "127.0.0.1",
                "--vps-mode",
                "--repo",
                repo.to_str().unwrap(),
                "--ready-file",
                home_ready.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let _ = wait_for_file(&home_ready, Duration::from_secs(10));

    let pair_runner = |device_id: &str, out_id_path: &Path| {
        let inv_out = Command::new(wovra_bin())
            .args(["pair", "invite", "--home-dir", home_dir.to_str().unwrap(), "--ttl", "120"])
            .output()
            .unwrap();
        assert!(inv_out.status.success());
        let inv: serde_json::Value = serde_json::from_slice(&inv_out.stdout).unwrap();
        let qr = inv["qr_payload"].as_str().unwrap().to_owned();

        let mut pair_child = Command::new(wovra_bin())
            .args([
                "runner",
                "pair",
                "--qr",
                &qr,
                "--name",
                device_id,
                "--out",
                out_id_path.to_str().unwrap(),
                "--timeout-secs",
                "30",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut line = String::new();
        let mut reader = BufReader::new(pair_child.stdout.take().unwrap());
        reader.read_line(&mut line).unwrap();
        let pending: serde_json::Value = serde_json::from_str(&line).unwrap();
        let approve_out = Command::new(wovra_bin())
            .args([
                "pair",
                "approve",
                "--home-dir",
                home_dir.to_str().unwrap(),
                "--pairing-id",
                pending["pairing_id"].as_str().unwrap(),
                "--short-code",
                pending["short_code"].as_str().unwrap(),
                "--device-id",
                device_id,
                "--role",
                "Read",
                "--role",
                "Execute",
                "--all-sessions",
            ])
            .output()
            .unwrap();
        assert!(approve_out.status.success());
        assert!(pair_child.wait().unwrap().success());
    };

    let exec_id_path = dir.path().join("r-model-exec.json");
    let ver_id_path = dir.path().join("r-model-ver.json");
    pair_runner("r-model-exec", &exec_id_path);
    pair_runner("r-model-ver", &ver_id_path);
    bind_fixture_runner(&home_dir, "r-model-exec");
    bind_fixture_runner(&home_dir, "r-model-ver");

    let r1_ready = dir.path().join("r1-p05.json");
    let r2_ready = dir.path().join("r2-p05.json");
    let r1 = ChildGuard(
        Command::new(wovra_bin())
            .args([
                "runner",
                "start",
                "--identity",
                exec_id_path.to_str().unwrap(),
                "--db",
                dir.path().join("r1.db").to_str().unwrap(),
                "--work-dir",
                dir.path().join("r1-w").to_str().unwrap(),
                "--repo",
                repo.to_str().unwrap(),
                "--engine-exec",
                "codex=sh|apply_model.sh|{prompt}",
                "--engine-exec",
                "claude=sh|apply_claude.sh|{prompt}",
                "--engine-model",
                "codex=model-alpha",
                "--engine-model",
                "codex=model-beta",
                "--engine-model",
                "claude=claude-only-model",
                "--isolation",
                "workspace_sandbox",
                "--ready-file",
                r1_ready.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let r2 = ChildGuard(
        Command::new(wovra_bin())
            .args([
                "runner",
                "start",
                "--identity",
                ver_id_path.to_str().unwrap(),
                "--db",
                dir.path().join("r2.db").to_str().unwrap(),
                "--work-dir",
                dir.path().join("r2-w").to_str().unwrap(),
                "--repo",
                repo.to_str().unwrap(),
                "--verifier-only",
                "--isolation",
                "workspace_sandbox",
                "--ready-file",
                r2_ready.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let _ = wait_for_file(&r1_ready, Duration::from_secs(10));
    let _ = wait_for_file(&r2_ready, Duration::from_secs(10));
    std::thread::sleep(Duration::from_millis(250));

    // 1. Cross-engine model mismatch (`claude` + `model-alpha`, where `model-alpha` belongs ONLY
    //    to `codex`!) MUST NOT route to `r-model-exec`!
    let mismatch_out = Command::new(wovra_bin())
        .args([
            "task",
            "submit",
            "--home-dir",
            home_dir.to_str().unwrap(),
            "--session",
            "main",
            "--engine",
            "claude",
            "--model",
            "model-alpha",
            "--prompt",
            "same-prompt",
            "--baseline",
            &baseline,
            "--verifier-runner",
            "r-model-ver",
            "--min-isolation",
            "workspace_sandbox",
            "--verify-cmd",
            "sh check_alpha.sh",
            "--allowed-path",
            "hello.txt",
        ])
        .output()
        .unwrap();
    assert!(mismatch_out.status.success());
    let mismatch: serde_json::Value = serde_json::from_slice(&mismatch_out.stdout).unwrap();
    assert!(
        mismatch["assigned_runner"].is_null(),
        "cross-engine (claude, model-alpha) must NOT route to runner supporting only (codex, model-alpha): {mismatch}"
    );

    // 2. Submit two tasks with IDENTICAL prompt (`same-prompt`) on `codex` with `model-alpha` vs
    //    `model-beta` -> adapter subprocess MUST receive `--model model-alpha` and `--model model-beta`!
    for (model, check_cmd) in [("model-alpha", "sh check_alpha.sh"), ("model-beta", "sh check_beta.sh")] {
        let sub_out = Command::new(wovra_bin())
            .args([
                "task",
                "submit",
                "--home-dir",
                home_dir.to_str().unwrap(),
                "--session",
                "main",
                "--engine",
                "codex",
                "--model",
                model,
                "--prompt",
                "same-prompt",
                "--baseline",
                &baseline,
                "--verifier-runner",
                "r-model-ver",
                "--min-isolation",
                "workspace_sandbox",
                "--verify-cmd",
                check_cmd,
                "--allowed-path",
                "hello.txt",
            ])
            .output()
            .unwrap();
        assert!(
            sub_out.status.success(),
            "submit for {model} failed: {}",
            String::from_utf8_lossy(&sub_out.stderr)
        );
        let sub: serde_json::Value = serde_json::from_slice(&sub_out.stdout).unwrap();
        let tid = sub["task_id"].as_str().unwrap().to_owned();
        assert_eq!(sub["assigned_runner"].as_str(), Some("r-model-exec"));

        let deadline = Instant::now() + Duration::from_secs(20);
        let mut ok = false;
        while Instant::now() < deadline {
            let list_out = Command::new(wovra_bin())
                .args(["task", "list", "--home-dir", home_dir.to_str().unwrap(), "--session", "main"])
                .output()
                .unwrap();
            if list_out.status.success() {
                let v: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
                if let Some(t) =
                    v["tasks"].as_array().and_then(|arr| arr.iter().find(|x| x["task_id"] == tid))
                    && t["state"] == "succeeded"
                    && t["verification_status"] == "verified"
                {
                    ok = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(80));
        }
        assert!(
            ok,
            "task with engine=codex model={model} must pass {check_cmd} proving exact --model arg reached adapter!"
        );
    }

    drop(r1);
    drop(r2);
    drop(home_child);
}

/// P1-5 multi-process regression:
/// Verification log-upload timeout MUST start STRICTLY AFTER the verification command exits
/// (NOT before the test begins!), and long-running verification commands keep their assignment
/// alive via `VerifyRenew`. With `WOVRA_VERIFY_LOG_UPLOAD_TIMEOUT_MS=800` and a 1.6s test:
///   (a) Slow PASS test (`sleep 1.6 && grep ...`) uploads log & converges to `succeeded`/`verified`;
///   (b) Slow FAIL test (`sleep 1.6 && exit 1`) uploads log & commits genuine `failed` (NO VerifyRelease loop!).
#[cfg(unix)]
#[test]
fn wovra_multiprocess_long_verify_exceeding_upload_window_succeeds_and_fails_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let _ = init_test_repo(&repo);
    fs::write(
        repo.join("slow_pass.sh"),
        "#!/bin/sh\nsleep 1.6\ngrep -q 'applied:slow-pass-task' hello.txt\n",
    )
    .unwrap();
    fs::write(
        repo.join("slow_fail.sh"),
        "#!/bin/sh\nsleep 1.6\necho 'intentional-slow-verify-failure'\nexit 1\n",
    )
    .unwrap();
    let _ = git_safe(&repo).args(["add", "-A"]).output().unwrap();
    let _ = git_safe(&repo).args(["commit", "-m", "add slow verify scripts"]).output().unwrap();
    let baseline =
        String::from_utf8_lossy(&git_safe(&repo).args(["rev-parse", "HEAD"]).output().unwrap().stdout)
            .trim()
            .to_owned();

    let home_dir = dir.path().join("home-p15");
    let home_ready = dir.path().join("home-p15-ready.json");
    let home_child = ChildGuard(
        Command::new(wovra_bin())
            .args([
                "home",
                "start",
                "--home-dir",
                home_dir.to_str().unwrap(),
                "--workspace",
                "ws-p15",
                "--bind",
                "127.0.0.1",
                "--advertise",
                "127.0.0.1",
                "--vps-mode",
                "--repo",
                repo.to_str().unwrap(),
                "--ready-file",
                home_ready.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let _ = wait_for_file(&home_ready, Duration::from_secs(10));

    let pair_runner = |device_id: &str, out_id_path: &Path| {
        let inv_out = Command::new(wovra_bin())
            .args(["pair", "invite", "--home-dir", home_dir.to_str().unwrap(), "--ttl", "120"])
            .output()
            .unwrap();
        assert!(inv_out.status.success());
        let inv: serde_json::Value = serde_json::from_slice(&inv_out.stdout).unwrap();
        let qr = inv["qr_payload"].as_str().unwrap().to_owned();

        let mut pair_child = Command::new(wovra_bin())
            .args([
                "runner",
                "pair",
                "--qr",
                &qr,
                "--name",
                device_id,
                "--out",
                out_id_path.to_str().unwrap(),
                "--timeout-secs",
                "30",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut line = String::new();
        let mut reader = BufReader::new(pair_child.stdout.take().unwrap());
        reader.read_line(&mut line).unwrap();
        let pending: serde_json::Value = serde_json::from_str(&line).unwrap();
        let approve_out = Command::new(wovra_bin())
            .args([
                "pair",
                "approve",
                "--home-dir",
                home_dir.to_str().unwrap(),
                "--pairing-id",
                pending["pairing_id"].as_str().unwrap(),
                "--short-code",
                pending["short_code"].as_str().unwrap(),
                "--device-id",
                device_id,
                "--role",
                "Read",
                "--role",
                "Execute",
                "--all-sessions",
            ])
            .output()
            .unwrap();
        assert!(approve_out.status.success());
        assert!(pair_child.wait().unwrap().success());
    };

    let exec_id_path = dir.path().join("r-p15-exec.json");
    let ver_id_path = dir.path().join("r-p15-ver.json");
    pair_runner("r-p15-exec", &exec_id_path);
    pair_runner("r-p15-ver", &ver_id_path);
    bind_fixture_runner(&home_dir, "r-p15-exec");
    bind_fixture_runner(&home_dir, "r-p15-ver");

    let r1_ready = dir.path().join("r1-p15.json");
    let r2_ready = dir.path().join("r2-p15.json");
    let r1 = ChildGuard(
        Command::new(wovra_bin())
            .args([
                "runner",
                "start",
                "--identity",
                exec_id_path.to_str().unwrap(),
                "--db",
                dir.path().join("r1.db").to_str().unwrap(),
                "--work-dir",
                dir.path().join("r1-w").to_str().unwrap(),
                "--repo",
                repo.to_str().unwrap(),
                "--exec-program",
                "sh",
                "--exec-arg",
                "apply_fix.sh",
                "--exec-arg",
                "{prompt}",
                "--isolation",
                "workspace_sandbox",
                "--ready-file",
                r1_ready.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    // Verifier runs with an 800ms log-upload timeout window while test takes 1.6s (>2x window)!
    let r2 = ChildGuard(
        Command::new(wovra_bin())
            .args([
                "runner",
                "start",
                "--identity",
                ver_id_path.to_str().unwrap(),
                "--db",
                dir.path().join("r2.db").to_str().unwrap(),
                "--work-dir",
                dir.path().join("r2-w").to_str().unwrap(),
                "--repo",
                repo.to_str().unwrap(),
                "--verifier-only",
                "--isolation",
                "workspace_sandbox",
                "--ready-file",
                r2_ready.to_str().unwrap(),
            ])
            .env("WOVRA_VERIFY_LOG_UPLOAD_TIMEOUT_MS", "800")
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let _ = wait_for_file(&r1_ready, Duration::from_secs(10));
    let _ = wait_for_file(&r2_ready, Duration::from_secs(10));
    std::thread::sleep(Duration::from_millis(250));

    // (a) Slow PASS test (1.6s > 800ms upload window) -> MUST reach succeeded/verified!
    let sub_pass = Command::new(wovra_bin())
        .args([
            "task",
            "submit",
            "--home-dir",
            home_dir.to_str().unwrap(),
            "--session",
            "main",
            "--prompt",
            "slow-pass-task",
            "--baseline",
            &baseline,
            "--verifier-runner",
            "r-p15-ver",
            "--min-isolation",
            "workspace_sandbox",
            "--verify-cmd",
            "sh slow_pass.sh",
            "--allowed-path",
            "hello.txt",
        ])
        .output()
        .unwrap();
    assert!(sub_pass.status.success());
    let pass_tid = serde_json::from_slice::<serde_json::Value>(&sub_pass.stdout).unwrap()["task_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut pass_done = false;
    while Instant::now() < deadline {
        let out = Command::new(wovra_bin())
            .args(["task", "list", "--home-dir", home_dir.to_str().unwrap(), "--session", "main"])
            .output()
            .unwrap();
        if out.status.success() {
            let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            if let Some(t) =
                v["tasks"].as_array().and_then(|arr| arr.iter().find(|x| x["task_id"] == pass_tid))
                && t["state"] == "succeeded"
                && t["verification_status"] == "verified"
            {
                pass_done = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    assert!(
        pass_done,
        "slow PASS verification (> upload window) must upload log AFTER test finishes and reach verified!"
    );

    // (b) Slow FAIL test (1.6s > 800ms upload window) -> MUST commit real `failed` (NO VerifyRelease loop!)
    let sub_fail = Command::new(wovra_bin())
        .args([
            "task",
            "submit",
            "--home-dir",
            home_dir.to_str().unwrap(),
            "--session",
            "main",
            "--prompt",
            "slow-fail-task",
            "--baseline",
            &baseline,
            "--verifier-runner",
            "r-p15-ver",
            "--min-isolation",
            "workspace_sandbox",
            "--verify-cmd",
            "sh slow_fail.sh",
            "--allowed-path",
            "hello.txt",
        ])
        .output()
        .unwrap();
    assert!(sub_fail.status.success());
    let fail_tid = serde_json::from_slice::<serde_json::Value>(&sub_fail.stdout).unwrap()["task_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let deadline_f = Instant::now() + Duration::from_secs(20);
    let mut fail_done = false;
    while Instant::now() < deadline_f {
        let out = Command::new(wovra_bin())
            .args(["task", "list", "--home-dir", home_dir.to_str().unwrap(), "--session", "main"])
            .output()
            .unwrap();
        if out.status.success() {
            let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            if let Some(t) =
                v["tasks"].as_array().and_then(|arr| arr.iter().find(|x| x["task_id"] == fail_tid))
                && t["state"] == "failed"
                && t["verification_status"] == "failed"
            {
                fail_done = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    assert!(
        fail_done,
        "slow FAIL verification (> upload window) must upload failure log AFTER test finishes and commit failed!"
    );

    drop(r1);
    drop(r2);
    drop(home_child);
}

/// P1-5 multi-process regression (real `wovra` verifier binary + `WOVRA_VERIFY_TIMEOUT_MS`):
/// A hanging verification command (`sleep 30`) executed by the real `wovra runner start --verifier-only`
/// process with `WOVRA_VERIFY_TIMEOUT_MS=1200` MUST kill its entire process group promptly, stop
/// `VerifyRenew`, upload a timeout log, and converge the task to `failed` (well under 10s, NOT 30s)!
#[cfg(unix)]
#[test]
fn wovra_multiprocess_hanging_verify_times_out_kills_process_group_and_fails_cleanly() {
    use std::sync::Arc;
    use wovra_net::{IsolationLevel, PairedIdentity, RunnerCapabilities};
    use wovra_runner::{
        ArtifactManifest, BoxFuture, HandoffKind, Result as RunnerResult, RunnerAgent, RunnerConfig,
        TaskExecutionContext, TaskExecutionOutput, TaskExecutor, create_git_bundle_from_worktree,
        probe_platform_isolation, upload_artifact_bytes,
    };

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let _ = init_test_repo(&repo);
    fs::write(repo.join("hang_verify.sh"), "#!/bin/sh\nsleep 30\n").unwrap();
    let _ = git_safe(&repo).args(["add", "-A"]).output().unwrap();
    let _ = git_safe(&repo).args(["commit", "-m", "add hanging verify script"]).output().unwrap();
    let baseline =
        String::from_utf8_lossy(&git_safe(&repo).args(["rev-parse", "HEAD"]).output().unwrap().stdout)
            .trim()
            .to_owned();

    let home_dir = dir.path().join("home-p15-hang");
    let home_ready = dir.path().join("home-p15-hang-ready.json");
    let home_child = ChildGuard(
        Command::new(wovra_bin())
            .args([
                "home",
                "start",
                "--home-dir",
                home_dir.to_str().unwrap(),
                "--workspace",
                "ws-p15-hang",
                "--bind",
                "127.0.0.1",
                "--advertise",
                "127.0.0.1",
                "--vps-mode",
                "--repo",
                repo.to_str().unwrap(),
                "--ready-file",
                home_ready.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let _ = wait_for_file(&home_ready, Duration::from_secs(10));

    let pair_runner = |device_id: &str, out_id_path: &Path| {
        let inv_out = Command::new(wovra_bin())
            .args(["pair", "invite", "--home-dir", home_dir.to_str().unwrap(), "--ttl", "120"])
            .output()
            .unwrap();
        assert!(inv_out.status.success());
        let inv: serde_json::Value = serde_json::from_slice(&inv_out.stdout).unwrap();
        let qr = inv["qr_payload"].as_str().unwrap().to_owned();

        let mut pair_child = Command::new(wovra_bin())
            .args([
                "runner",
                "pair",
                "--qr",
                &qr,
                "--name",
                device_id,
                "--out",
                out_id_path.to_str().unwrap(),
                "--timeout-secs",
                "30",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut line = String::new();
        let mut reader = BufReader::new(pair_child.stdout.take().unwrap());
        reader.read_line(&mut line).unwrap();
        let pending: serde_json::Value = serde_json::from_str(&line).unwrap();
        let approve_out = Command::new(wovra_bin())
            .args([
                "pair",
                "approve",
                "--home-dir",
                home_dir.to_str().unwrap(),
                "--pairing-id",
                pending["pairing_id"].as_str().unwrap(),
                "--short-code",
                pending["short_code"].as_str().unwrap(),
                "--device-id",
                device_id,
                "--role",
                "Read",
                "--role",
                "Execute",
                "--all-sessions",
            ])
            .output()
            .unwrap();
        assert!(approve_out.status.success());
        assert!(pair_child.wait().unwrap().success());
    };

    let exec_id_path = dir.path().join("r-hang-exec.json");
    let ver_id_path = dir.path().join("r-hang-ver.json");
    pair_runner("r-hang-exec", &exec_id_path);
    pair_runner("r-hang-ver", &ver_id_path);
    bind_fixture_runner(&home_dir, "r-hang-exec");
    bind_fixture_runner(&home_dir, "r-hang-ver");

    // Spawn REAL `wovra runner start --verifier-only` OS process with `WOVRA_VERIFY_TIMEOUT_MS=1200`!
    let ver_ready = dir.path().join("r-hang-ver-ready.json");
    let ver_child = ChildGuard(
        Command::new(wovra_bin())
            .args([
                "runner",
                "start",
                "--identity",
                ver_id_path.to_str().unwrap(),
                "--db",
                dir.path().join("rv.db").to_str().unwrap(),
                "--work-dir",
                dir.path().join("rv-w").to_str().unwrap(),
                "--repo",
                repo.to_str().unwrap(),
                "--verifier-only",
                "--isolation",
                "workspace_sandbox",
                "--ready-file",
                ver_ready.to_str().unwrap(),
            ])
            .env("WOVRA_VERIFY_TIMEOUT_MS", "1200")
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let _ = wait_for_file(&ver_ready, Duration::from_secs(10));

    // Fast executor uploads a real bundle targeting `sh hang_verify.sh` so only the verifier hits `sleep 30`!
    struct FastBundleExec {
        repo: std::path::PathBuf,
    }
    impl TaskExecutor for FastBundleExec {
        fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<RunnerResult<TaskExecutionOutput>> {
            let repo = self.repo.clone();
            Box::pin(async move {
                let pl = ctx.payload.expect("payload");
                let base = pl.baseline_commit.expect("baseline");
                let handoff = create_git_bundle_from_worktree(
                    &repo,
                    &base,
                    &ctx.attempt_id,
                    "feat: fast edit before hanging verify",
                    |iso| {
                        fs::write(iso.join("hello.txt"), "baseline-multiprocess\nhang-test\n")?;
                        Ok(())
                    },
                )?;
                let bsha = upload_artifact_bytes(&ctx.identity, &ctx.session, &handoff.bundle_bytes).await?;
                let lsha = upload_artifact_bytes(&ctx.identity, &ctx.session, b"ok\n").await?;
                Ok(TaskExecutionOutput {
                    manifest: ArtifactManifest {
                        task_id: ctx.task_id,
                        attempt_id: ctx.attempt_id,
                        baseline_commit: base,
                        result_commit_or_patch: handoff.result_commit,
                        toolchain: "git+sandbox".into(),
                        test_cmd: pl.verify_cmd.unwrap(),
                        test_exit_code: 0,
                        log_object: lsha,
                        bundle_or_patch_object: bsha,
                        omitted_items: vec![],
                        handoff_kind: HandoffKind::GitBundle,
                    },
                    cost_units: 1,
                })
            })
        }
    }

    let rt = tokio::runtime::Runtime::new().unwrap();
    let exec_identity: PairedIdentity =
        serde_json::from_str(&fs::read_to_string(&exec_id_path).unwrap()).unwrap();
    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    let r_exec = rt.block_on(async {
        RunnerAgent::start(RunnerConfig::new(
            "r-hang-exec",
            exec_identity,
            dir.path().join("re.db"),
            dir.path().join("re-w"),
            RunnerCapabilities {
                os: iso.os.clone(),
                arch: iso.arch.clone(),
                toolchains: vec!["git".into()],
                repo_baselines: vec![baseline.clone()],
                isolation_level: iso.isolation_level,
                free_slots: 1,
                on_ac_power: true,
                verified_platform: iso.verified_platform,
                arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
                healthy: true,
                can_execute: true,
                can_verify: false,
                supported_engines: vec!["codex".into()],
                ..Default::default()
            },
            iso,
            Arc::new(FastBundleExec { repo: repo.clone() }),
            Arc::new(wovra_runner::agent::DisabledVerifier),
        ))
        .await
        .unwrap()
    });
    std::thread::sleep(Duration::from_millis(250));

    let t0 = Instant::now();
    let sub_out = Command::new(wovra_bin())
        .args([
            "task",
            "submit",
            "--home-dir",
            home_dir.to_str().unwrap(),
            "--session",
            "main",
            "--prompt",
            "hang-verify-timeout",
            "--baseline",
            &baseline,
            "--verifier-runner",
            "r-hang-ver",
            "--min-isolation",
            "workspace_sandbox",
            "--verify-cmd",
            "sh hang_verify.sh",
            "--allowed-path",
            "hello.txt",
        ])
        .output()
        .unwrap();
    assert!(sub_out.status.success());
    let tid = serde_json::from_slice::<serde_json::Value>(&sub_out.stdout).unwrap()["task_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let deadline = Instant::now() + Duration::from_secs(12);
    let mut failed_cleanly = false;
    while Instant::now() < deadline {
        let out = Command::new(wovra_bin())
            .args(["task", "list", "--home-dir", home_dir.to_str().unwrap(), "--session", "main"])
            .output()
            .unwrap();
        if out.status.success() {
            let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            if let Some(t) = v["tasks"].as_array().and_then(|arr| arr.iter().find(|x| x["task_id"] == tid))
                && t["state"] == "failed"
                && t["verification_status"] == "failed"
            {
                failed_cleanly = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    assert!(
        failed_cleanly,
        "real `wovra` verifier process must kill hanging sleep 30 at WOVRA_VERIFY_TIMEOUT_MS and converge to failed!"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(10),
        "timeout must kill sleep 30 promptly (elapsed {:?})",
        t0.elapsed()
    );

    rt.block_on(r_exec.stop());
    drop(ver_child);
    drop(home_child);
}

#[cfg(unix)]
#[test]
fn wovra_runner_start_refuses_hostless_v1_verify_lease() {
    use std::sync::Arc;
    use wovra_net::{
        HomeServer, HomeServerConfig, IsolationLevel, M3TaskSubmitSpec, PairedIdentity, RunnerCapabilities,
        SessionAccessSpec, pair_begin, pair_finish,
    };
    use wovra_runner::{
        ArtifactManifest, BoxFuture, HandoffKind, Result as RunnerResult, RunnerAgent, RunnerConfig,
        TaskExecutionContext, TaskExecutionOutput, TaskExecutor, create_git_bundle_from_worktree,
        probe_platform_isolation, upload_artifact_bytes,
    };

    // Round-2 P0 #1: Production `wovra runner start` MUST default to `allow_legacy_v1_verify = false`
    // and refuse hostless v1 `VerifyLease` frames rather than executing unbound verification!
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let _ = init_test_repo(&repo);
    // Write a verify script that creates a sentinel file if executed.
    let sentinel = dir.path().join("hostless-ran.marker");
    fs::write(
        repo.join("check_hostless.sh"),
        format!("#!/bin/sh\necho ran > '{}'\nexit 0\n", sentinel.display()),
    )
    .unwrap();
    let out = git_safe(&repo).args(["add", "check_hostless.sh"]).output().unwrap();
    assert!(out.status.success());
    let out = git_safe(&repo).args(["commit", "-m", "add hostless check"]).output().unwrap();
    assert!(out.status.success());
    let baseline =
        String::from_utf8_lossy(&git_safe(&repo).args(["rev-parse", "HEAD"]).output().unwrap().stdout)
            .trim()
            .to_owned();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt
        .block_on(HomeServer::start(HomeServerConfig::local(dir.path().join("home"), "ws-hostless")))
        .unwrap();

    let pair_dev = |dev: &str| -> PairedIdentity {
        rt.block_on(async {
            let inv = srv.runtime().create_invite(Some(120)).unwrap();
            let sess = pair_begin(&inv.qr_payload, dev).await.unwrap();
            srv.runtime()
                .approve_pairing(
                    &sess.pairing_id,
                    &sess.short_code,
                    Some(dev),
                    vec![Role::Read, Role::Execute],
                    SessionAccessSpec::All,
                )
                .unwrap();
            pair_finish(&sess).await.unwrap()
        })
    };

    let exec_id = pair_dev("r-hl-exec");
    let ver_id = pair_dev("r-hl-ver");
    let ver_id_path = dir.path().join("r-hl-ver.json");
    fs::write(&ver_id_path, serde_json::to_string(&ver_id).unwrap()).unwrap();

    let ver_ready = dir.path().join("r-hl-ver-ready.json");
    let _ver_child = ChildGuard(
        Command::new(wovra_bin())
            .args([
                "runner",
                "start",
                "--identity",
                ver_id_path.to_str().unwrap(),
                "--db",
                dir.path().join("rv-hl.db").to_str().unwrap(),
                "--work-dir",
                dir.path().join("rv-hl-w").to_str().unwrap(),
                "--repo",
                repo.to_str().unwrap(),
                "--verifier-only",
                "--isolation",
                "workspace_sandbox",
                "--ready-file",
                ver_ready.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let _ = wait_for_file(&ver_ready, Duration::from_secs(10));

    struct BundleExec {
        repo: std::path::PathBuf,
    }
    impl TaskExecutor for BundleExec {
        fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<RunnerResult<TaskExecutionOutput>> {
            let repo = self.repo.clone();
            Box::pin(async move {
                let pl = ctx.payload.expect("payload");
                let base = pl.baseline_commit.expect("baseline");
                let handoff = create_git_bundle_from_worktree(
                    &repo,
                    &base,
                    &ctx.attempt_id,
                    "feat: hostless verify refusal test",
                    |iso| {
                        fs::write(iso.join("hello.txt"), "baseline-multiprocess\nhostless-test\n")?;
                        Ok(())
                    },
                )?;
                let bsha = upload_artifact_bytes(&ctx.identity, &ctx.session, &handoff.bundle_bytes).await?;
                let lsha = upload_artifact_bytes(&ctx.identity, &ctx.session, b"ok\n").await?;
                Ok(TaskExecutionOutput {
                    manifest: ArtifactManifest {
                        task_id: ctx.task_id,
                        attempt_id: ctx.attempt_id,
                        baseline_commit: base,
                        result_commit_or_patch: handoff.result_commit,
                        toolchain: "git+sandbox".into(),
                        test_cmd: pl.verify_cmd.unwrap(),
                        test_exit_code: 0,
                        log_object: lsha,
                        bundle_or_patch_object: bsha,
                        omitted_items: vec![],
                        handoff_kind: HandoffKind::GitBundle,
                    },
                    cost_units: 1,
                })
            })
        }
    }

    let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
    let r_exec = rt.block_on(async {
        RunnerAgent::start(RunnerConfig::new(
            "r-hl-exec",
            exec_id,
            dir.path().join("re-hl.db"),
            dir.path().join("re-hl-w"),
            RunnerCapabilities {
                os: iso.os.clone(),
                arch: iso.arch.clone(),
                toolchains: vec!["git".into()],
                repo_baselines: vec![baseline.clone()],
                isolation_level: iso.isolation_level,
                free_slots: 1,
                on_ac_power: true,
                verified_platform: iso.verified_platform,
                arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
                healthy: true,
                can_execute: true,
                can_verify: false,
                supported_engines: vec!["codex".into()],
                ..Default::default()
            },
            iso,
            Arc::new(BundleExec { repo: repo.clone() }),
            Arc::new(wovra_runner::agent::DisabledVerifier),
        ))
        .await
        .unwrap()
    });

    let sub = srv
        .runtime()
        .submit_m3_task(M3TaskSubmitSpec {
            task_id: None,
            session: "main".into(),
            prompt: "hostless-v1-refusal".into(),
            needs: vec![],
            pinned_runner: Some("r-hl-exec".into()),
            verifier_runner: Some("r-hl-ver".into()),
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(IsolationLevel::WorkspaceSandbox),
            repo_baseline: Some(baseline),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("sh check_hostless.sh".into()),
            budget_units: 1,
            retry_safe: false,
            history_access: true,
        })
        .unwrap();

    // Wait for executor to finish and Home to dispatch the hostless v1 VerifyLease to `wovra runner start`.
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut reached_verifying = false;
    while Instant::now() < deadline {
        let tasks = srv.runtime().list_m3_tasks(Some("main")).unwrap();
        if let Some(t) = tasks.iter().find(|t| t.task_id == sub.task_id) {
            assert_ne!(
                t.verification_status, "verified",
                "production `wovra runner start` MUST refuse hostless v1 VerifyLease!"
            );
            if t.state == "verifying" || t.verification_status == "verifying" {
                reached_verifying = true;
            }
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    assert!(reached_verifying, "task must have finished execution and entered verifying");
    // Give extra time for any erroneous verification to settle and confirm it NEVER ran!
    std::thread::sleep(Duration::from_millis(600));
    assert!(
        !sentinel.exists(),
        "hostless verify script MUST NOT execute under production `wovra runner start`"
    );
    let tasks = srv.runtime().list_m3_tasks(Some("main")).unwrap();
    let t = tasks.iter().find(|t| t.task_id == sub.task_id).unwrap();
    assert_ne!(t.verification_status, "verified");

    rt.block_on(r_exec.stop());
    rt.block_on(srv.stop());
}
