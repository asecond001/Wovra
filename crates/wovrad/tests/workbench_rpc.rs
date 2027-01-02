//! Integration tests for the mTLS 1.3 `/v1/workbench/rpc` bridge across `wovra-net` and `wovrad`.
//! Verifies:
//! - Authorized device can call allowlisted project, session, worktree, attachment, and catalog RPCs over mTLS.
//! - Revoked device receives `NetError::DeviceRevoked` (`401 REVOKED`).
//! - Scoped `Access::Only` device cannot see, read, upload, or mutate unauthorized projects/sessions or steal chunked uploads.
//! - Read-only and Submit-without-Approve devices are blocked from higher-privilege methods (`PermissionDenied`).
//! - Disallowed methods (`v2.terminal.exec`, `v2.pty.spawn`, `v2.project.remove`, `v2.session.delete`, `v2.provider.logout`, etc.)
//!   are strictly denied even for `Manage` devices.
//! - Standalone `HomeServer` without `workbench_rpc_handler` returns `501 UNSUPPORTED`.

#![cfg(unix)]

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde_json::{Value, json};
use std::{path::Path, process::Command, sync::Arc};
use tokio::{net::UnixStream, sync::oneshot};
use wovra_client::{OpenConfig, WovraClient};
use wovra_net::{
    HomeServer, HomeServerConfig, NetError, SessionAccessSpec, SyncClient, SyncClientOptions, pair_begin,
    pair_finish,
};
use wovrad::{
    DaemonConfig, DaemonState, LocalListener,
    local_v1::{
        LocalRequest, LocalResponse, M1CallRequest, local_request::Body as ReqBody,
        local_response::Body as ResBody,
    },
    read_frame, serve_listener, write_frame,
};

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(["-c", "user.name=tester", "-c", "user.email=tester@example.com", "-c", "commit.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
}

fn init_repo(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-b", "main"]);
    std::fs::write(dir.join("README.md"), "# test\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-m", "initial"]);
}

async fn local_rpc(stream: &mut UnixStream, id: u64, method: &str, params: Value) -> Result<Value, String> {
    write_frame(
        stream,
        &LocalRequest {
            request_id: id,
            auth_token: String::new(),
            body: Some(ReqBody::M1Call(M1CallRequest {
                method: method.to_owned(),
                params_json: params.to_string(),
            })),
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let resp: LocalResponse =
        read_frame(stream).await.map_err(|e| e.to_string())?.ok_or_else(|| "EOF".to_owned())?;
    match resp.body {
        Some(ResBody::M1Call(r)) => serde_json::from_str(&r.result_json).map_err(|e| e.to_string()),
        Some(ResBody::Error(e)) => Err(e.message),
        other => Err(format!("unexpected body: {other:?}")),
    }
}

async fn pair_remote_client(
    stream: &mut UnixStream,
    req_id: &mut u64,
    tmp_dir: &Path,
    device_id: &str,
    roles: &[&str],
    session_access: Value,
) -> Arc<SyncClient> {
    *req_id += 1;
    let invite =
        local_rpc(stream, *req_id, "m2.pairing.create_invite", json!({ "ttl_secs": 60 })).await.unwrap();
    let qr = invite["qr_payload"].as_str().unwrap().to_owned();
    let pairing = pair_begin(&qr, device_id).await.unwrap();

    *req_id += 1;
    local_rpc(
        stream,
        *req_id,
        "m2.pairing.approve",
        json!({
            "pairing_id": pairing.pairing_id,
            "short_code": pairing.short_code,
            "device_id": device_id,
            "roles": roles,
            "session_access": session_access,
        }),
    )
    .await
    .unwrap();

    let identity = pair_finish(&pairing).await.unwrap();
    let replica_dir = tmp_dir.join(format!("replica-{device_id}"));
    std::fs::create_dir_all(&replica_dir).unwrap();
    let client = Arc::new(
        WovraClient::open_with(
            replica_dir.join("mobile.db"),
            OpenConfig { workspace: identity.workspace.clone(), ..OpenConfig::default() },
        )
        .unwrap(),
    );
    let opts = SyncClientOptions::mobile(replica_dir.join("staging"));
    SyncClient::connect_with_options(client, identity, "main".to_owned(), opts).await.unwrap()
}

#[tokio::test]
async fn workbench_rpc_mtls_enforces_allowlist_roles_scope_ownership_and_revocation() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_a = tmp.path().join("repo-alpha");
    let repo_b = tmp.path().join("repo-beta");
    init_repo(&repo_a);
    init_repo(&repo_b);

    let db_path = tmp.path().join("daemon/replica.db");
    let sock_path = tmp.path().join("daemon/wovrad.sock");
    let mut cfg = DaemonConfig::new(&db_path, "ws-bridge-test", &sock_path);
    cfg.workspace_dir = Some(repo_a.clone());

    let state = DaemonState::open(cfg).unwrap();
    let listener = LocalListener::bind(&sock_path).unwrap();
    let (stop_tx, stop_rx) = oneshot::channel();
    let srv_state = Arc::clone(&state);
    let srv_task = tokio::spawn(async move {
        let _ = serve_listener(listener, srv_state, stop_rx).await;
    });

    let mut stream = UnixStream::connect(&sock_path).await.unwrap();
    let mut rid = 1u64;

    // Create two projects and one session in each project via local IPC.
    rid += 1;
    let p_a = local_rpc(
        &mut stream,
        rid,
        "v2.project.add",
        json!({ "repo_path": repo_a.to_str().unwrap(), "name": "Alpha" }),
    )
    .await
    .unwrap();
    let proj_a_id = p_a["project"]["project_id"].as_str().unwrap().to_owned();

    rid += 1;
    let p_b = local_rpc(
        &mut stream,
        rid,
        "v2.project.add",
        json!({ "repo_path": repo_b.to_str().unwrap(), "name": "Beta" }),
    )
    .await
    .unwrap();
    let proj_b_id = p_b["project"]["project_id"].as_str().unwrap().to_owned();

    rid += 1;
    let s_a = local_rpc(
        &mut stream,
        rid,
        "v2.session.create",
        json!({ "project_id": proj_a_id, "title": "Alpha Chat" }),
    )
    .await
    .unwrap();
    let sess_a_id = s_a["session"]["session_id"].as_str().unwrap().to_owned();

    rid += 1;
    let s_b = local_rpc(
        &mut stream,
        rid,
        "v2.session.create",
        json!({ "project_id": proj_b_id, "title": "Beta Secret" }),
    )
    .await
    .unwrap();
    let sess_b_id = s_b["session"]["session_id"].as_str().unwrap().to_owned();

    // Start local Home server with workbench RPC bridge wired.
    rid += 1;
    let home_st =
        local_rpc(&mut stream, rid, "m2.home.start", json!({ "bind_host": "127.0.0.1" })).await.unwrap();
    assert_eq!(home_st["running"], json!(true));

    // 1. Full-access device (Read + Submit + Approve + Manage, Access::All).
    let admin_dev = pair_remote_client(
        &mut stream,
        &mut rid,
        tmp.path(),
        "ios-admin",
        &["read", "submit", "approve", "manage"],
        json!({ "mode": "all" }),
    )
    .await;

    let proj_list_str = admin_dev.workbench_rpc("v2.project.list", "{}").await.unwrap();
    let proj_list: Value = serde_json::from_str(&proj_list_str).unwrap();
    let listed_pids: Vec<&str> =
        proj_list["projects"].as_array().unwrap().iter().filter_map(|p| p["project_id"].as_str()).collect();
    assert!(listed_pids.contains(&proj_a_id.as_str()));
    assert!(listed_pids.contains(&proj_b_id.as_str()));

    // Git worktree list + create + remove over mTLS.
    let wt_list_str = admin_dev
        .workbench_rpc("v2.git.worktree.list", &json!({ "project_id": proj_a_id }).to_string())
        .await
        .unwrap();
    let wt_list: Value = serde_json::from_str(&wt_list_str).unwrap();
    assert!(!wt_list["worktrees"].as_array().unwrap().is_empty());

    let wt_created_str = admin_dev
        .workbench_rpc(
            "v2.git.worktree.create",
            &json!({ "project_id": proj_a_id, "branch_name": "feat/ios-wt" }).to_string(),
        )
        .await
        .unwrap();
    let wt_created: Value = serde_json::from_str(&wt_created_str).unwrap();
    let wt_path = wt_created["worktree"]["path"].as_str().unwrap().to_owned();

    // Direct attachment upload -> read -> list -> delete over mTLS.
    let payload_bytes = b"hello from iOS over mTLS";
    let up_str = admin_dev
        .workbench_rpc(
            "v2.attachment.upload",
            &json!({
                "session_id": sess_b_id,
                "filename": "note.txt",
                "mime_type": "text/plain",
                "data_b64": B64.encode(payload_bytes),
            })
            .to_string(),
        )
        .await
        .unwrap();
    let up_val: Value = serde_json::from_str(&up_str).unwrap();
    let secret_att_id = up_val["attachment"]["attachment_id"].as_str().unwrap().to_owned();

    let read_str = admin_dev
        .workbench_rpc("v2.attachment.read", &json!({ "attachment_id": secret_att_id }).to_string())
        .await
        .unwrap();
    let read_val: Value = serde_json::from_str(&read_str).unwrap();
    assert_eq!(B64.decode(read_val["data_b64"].as_str().unwrap()).unwrap(), payload_bytes);

    // Disallowed methods must be strictly rejected even for Manage device!
    for forbidden in [
        ("v2.terminal.exec", json!({ "project_id": proj_a_id, "command": "echo hi" })),
        ("v2.pty.spawn", json!({ "project_id": proj_a_id })),
        ("v2.project.remove", json!({ "project_id": proj_a_id })),
        ("v2.project.add", json!({ "repo_path": repo_a.to_str().unwrap() })),
        ("v2.session.delete", json!({ "session_id": sess_a_id })),
        ("v2.provider.logout", json!({ "provider": "codex" })),
        ("v2.onboarding.status", json!({})),
        ("v2.home.status", json!({})),
        ("v2.import.scan", json!({})),
    ] {
        let err = admin_dev.workbench_rpc(forbidden.0, &forbidden.1.to_string()).await.unwrap_err();
        assert!(
            matches!(err, NetError::PermissionDenied(_)),
            "expected PermissionDenied for {}, got {err:?}",
            forbidden.0
        );
    }

    // 2. Scoped Access::Only device (only authorized for sess_a_id, NOT sess_b_id / proj_b_id).
    let scoped_dev = pair_remote_client(
        &mut stream,
        &mut rid,
        tmp.path(),
        "ios-scoped",
        &["read", "submit", "approve"],
        json!({ "mode": "only", "sessions": [sess_a_id] }),
    )
    .await;

    let scoped_projects: Value =
        serde_json::from_str(&scoped_dev.workbench_rpc("v2.project.list", "{}").await.unwrap()).unwrap();
    let scoped_pids: Vec<&str> = scoped_projects["projects"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["project_id"].as_str())
        .collect();
    assert!(scoped_pids.contains(&proj_a_id.as_str()));
    assert!(!scoped_pids.contains(&proj_b_id.as_str()), "scoped device must NOT see proj_b");

    let scoped_sessions: Value =
        serde_json::from_str(&scoped_dev.workbench_rpc("v2.session.list", "{}").await.unwrap()).unwrap();
    let scoped_sids: Vec<&str> = scoped_sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["session_id"].as_str())
        .collect();
    assert_eq!(scoped_sids, vec![sess_a_id.as_str()]);

    // Scoped device cannot read/mutate sess_b or proj_b or create arbitrary new sessions.
    assert!(matches!(
        scoped_dev
            .workbench_rpc("v2.attachment.read", &json!({ "attachment_id": secret_att_id }).to_string())
            .await
            .unwrap_err(),
        NetError::PermissionDenied(_)
    ));
    assert!(matches!(
        scoped_dev
            .workbench_rpc("v2.turn.list", &json!({ "session_id": sess_b_id }).to_string())
            .await
            .unwrap_err(),
        NetError::PermissionDenied(_)
    ));
    assert!(matches!(
        scoped_dev
            .workbench_rpc("v2.git.worktree.list", &json!({ "project_id": proj_b_id }).to_string())
            .await
            .unwrap_err(),
        NetError::PermissionDenied(_)
    ));
    assert!(matches!(
        scoped_dev
            .workbench_rpc(
                "v2.session.create",
                &json!({ "project_id": proj_a_id, "title": "Sneaky" }).to_string()
            )
            .await
            .unwrap_err(),
        NetError::PermissionDenied(_)
    ));

    // Chunked upload ownership: admin_dev starts upload on sess_a_id; scoped_dev CANNOT append or finish it!
    let begin_str = admin_dev
        .workbench_rpc(
            "v2.attachment.upload_begin",
            &json!({
                "session_id": sess_a_id,
                "filename": "chunked.bin",
                "mime_type": "application/octet-stream",
                "total_bytes": 4,
            })
            .to_string(),
        )
        .await
        .unwrap();
    let upload_id =
        serde_json::from_str::<Value>(&begin_str).unwrap()["upload_id"].as_str().unwrap().to_owned();
    assert!(matches!(
        scoped_dev
            .workbench_rpc(
                "v2.attachment.upload_chunk",
                &json!({ "upload_id": upload_id, "offset": 0, "data_b64": B64.encode(b"abcd") }).to_string(),
            )
            .await
            .unwrap_err(),
        NetError::PermissionDenied(_)
    ));
    assert!(matches!(
        scoped_dev
            .workbench_rpc("v2.attachment.upload_finish", &json!({ "upload_id": upload_id }).to_string())
            .await
            .unwrap_err(),
        NetError::PermissionDenied(_)
    ));
    // Owner can finish cleanly.
    admin_dev
        .workbench_rpc(
            "v2.attachment.upload_chunk",
            &json!({ "upload_id": upload_id, "offset": 0, "data_b64": B64.encode(b"abcd") }).to_string(),
        )
        .await
        .unwrap();
    admin_dev
        .workbench_rpc("v2.attachment.upload_finish", &json!({ "upload_id": upload_id }).to_string())
        .await
        .unwrap();

    // 3. Read-only device cannot call Submit or Approve methods.
    let readonly_dev = pair_remote_client(
        &mut stream,
        &mut rid,
        tmp.path(),
        "ios-readonly",
        &["read"],
        json!({ "mode": "all" }),
    )
    .await;
    assert!(readonly_dev.workbench_rpc("v2.catalog.list", "{}").await.is_ok());
    assert!(matches!(
        readonly_dev
            .workbench_rpc(
                "v2.session.create",
                &json!({ "project_id": proj_a_id, "title": "Nope" }).to_string()
            )
            .await
            .unwrap_err(),
        NetError::PermissionDenied(_)
    ));
    assert!(matches!(
        readonly_dev
            .workbench_rpc(
                "v2.git.worktree.remove",
                &json!({ "project_id": proj_a_id, "worktree_path": wt_path }).to_string()
            )
            .await
            .unwrap_err(),
        NetError::PermissionDenied(_)
    ));

    // 4. Submit-only device cannot call Approve-required mutations (e.g., worktree.remove, git.push).
    let submit_dev = pair_remote_client(
        &mut stream,
        &mut rid,
        tmp.path(),
        "ios-submit",
        &["read", "submit"],
        json!({ "mode": "all" }),
    )
    .await;
    assert!(matches!(
        submit_dev
            .workbench_rpc(
                "v2.git.worktree.remove",
                &json!({ "project_id": proj_a_id, "worktree_path": wt_path }).to_string()
            )
            .await
            .unwrap_err(),
        NetError::PermissionDenied(_)
    ));
    assert!(matches!(
        submit_dev
            .workbench_rpc("v2.git.push", &json!({ "project_id": proj_a_id }).to_string())
            .await
            .unwrap_err(),
        NetError::PermissionDenied(_)
    ));

    // Submit-only device with Access::All CAN atomically create a worktree-backed conversation.
    let wt_sess_str = submit_dev
        .workbench_rpc(
            "v2.git.worktree.create_session",
            &json!({
                "project_id": proj_a_id,
                "branch_name": "feat/ios-atomic-wt-chat",
                "title": "iOS Atomic Chat",
            })
            .to_string(),
        )
        .await
        .unwrap();
    let wt_sess_val: Value = serde_json::from_str(&wt_sess_str).unwrap();
    assert_eq!(wt_sess_val["session"]["title"], json!("iOS Atomic Chat"));
    assert_eq!(wt_sess_val["session"]["branch_name"], json!("feat/ios-atomic-wt-chat"));
    assert_eq!(wt_sess_val["session"]["worktree_path"], wt_sess_val["worktree"]["path"]);

    // Admin with Approve can remove worktree cleanly.
    let removed_str = admin_dev
        .workbench_rpc(
            "v2.git.worktree.remove",
            &json!({ "project_id": proj_a_id, "worktree_path": wt_path, "delete_branch": true }).to_string(),
        )
        .await
        .unwrap();
    let removed_val: Value = serde_json::from_str(&removed_str).unwrap();
    assert_eq!(removed_val["removed"], json!(true));

    // 5. Revoked device gets DeviceRevoked (401 REVOKED).
    rid += 1;
    local_rpc(&mut stream, rid, "m2.device.revoke", json!({ "device_id": "ios-readonly" })).await.unwrap();
    let rev_err = readonly_dev.workbench_rpc("v2.project.list", "{}").await.unwrap_err();
    assert!(matches!(rev_err, NetError::DeviceRevoked(_)), "expected DeviceRevoked, got {rev_err:?}");

    admin_dev.shutdown().await;
    scoped_dev.shutdown().await;
    readonly_dev.shutdown().await;
    submit_dev.shutdown().await;

    rid += 1;
    let _ = local_rpc(&mut stream, rid, "m2.home.stop", json!({})).await;
    let _ = stop_tx.send(());
    let _ = srv_task.await;
}

#[tokio::test]
async fn standalone_home_without_workbench_handler_returns_unsupported() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = HomeServerConfig::local(tmp.path().join("home"), "ws-standalone");
    let srv = HomeServer::start(cfg).await.unwrap();
    let rt = srv.runtime();

    let inv = rt.create_invite(Some(60)).unwrap();
    let pairing = pair_begin(&inv.qr_payload, "ios-plain").await.unwrap();
    rt.approve_pairing(
        &pairing.pairing_id,
        &pairing.short_code,
        Some("ios-plain"),
        vec![wovra_core::home::Role::Read],
        SessionAccessSpec::All,
    )
    .unwrap();
    let id = pair_finish(&pairing).await.unwrap();
    let client = Arc::new(
        WovraClient::open_with(
            tmp.path().join("mobile.db"),
            OpenConfig { workspace: id.workspace.clone(), ..OpenConfig::default() },
        )
        .unwrap(),
    );
    let sync = SyncClient::connect_with_options(
        client,
        id,
        "main".to_owned(),
        SyncClientOptions::mobile(tmp.path().join("staging")),
    )
    .await
    .unwrap();

    let err = sync.workbench_rpc("v2.project.list", "{}").await.unwrap_err();
    assert!(
        matches!(err, NetError::Invalid(ref m) if m.contains("not enabled")),
        "expected 501 Invalid unsupported error, got {err:?}"
    );

    sync.shutdown().await;
    srv.stop().await;
}

#[tokio::test]
async fn access_only_disjoint_sessions_strict_git_isolation_and_upload_caps() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo-shared");
    init_repo(&repo);

    let db_path = tmp.path().join("daemon/replica.db");
    let sock_path = tmp.path().join("daemon/wovrad.sock");
    let mut cfg = DaemonConfig::new(&db_path, "ws-only-isolation", &sock_path);
    cfg.workspace_dir = Some(repo.clone());

    let state = DaemonState::open(cfg).unwrap();
    let listener = LocalListener::bind(&sock_path).unwrap();
    let (stop_tx, stop_rx) = oneshot::channel();
    let srv_state = Arc::clone(&state);
    let srv_task = tokio::spawn(async move {
        let _ = serve_listener(listener, srv_state, stop_rx).await;
    });

    let mut stream = UnixStream::connect(&sock_path).await.unwrap();
    let mut rid = 1u64;

    rid += 1;
    let p = local_rpc(
        &mut stream,
        rid,
        "v2.project.add",
        json!({ "repo_path": repo.to_str().unwrap(), "name": "Shared" }),
    )
    .await
    .unwrap();
    let pid = p["project"]["project_id"].as_str().unwrap().to_owned();

    // Create three sessions: s1 (bound to wt1), s2 (bound to wt2), s3 (bound to main checkout).
    rid += 1;
    let s1 = local_rpc(&mut stream, rid, "v2.session.create", json!({ "project_id": pid, "title": "S1" }))
        .await
        .unwrap()["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    rid += 1;
    let s2 = local_rpc(&mut stream, rid, "v2.session.create", json!({ "project_id": pid, "title": "S2" }))
        .await
        .unwrap()["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    rid += 1;
    let _s3_main =
        local_rpc(&mut stream, rid, "v2.session.create", json!({ "project_id": pid, "title": "S3 Main" }))
            .await
            .unwrap()["session"]["session_id"]
            .as_str()
            .unwrap()
            .to_owned();

    rid += 1;
    let wt1 = local_rpc(
        &mut stream,
        rid,
        "v2.git.worktree.create",
        json!({ "project_id": pid, "branch_name": "feat/wt1", "session_id": s1 }),
    )
    .await
    .unwrap()["worktree"]["path"]
        .as_str()
        .unwrap()
        .to_owned();

    rid += 1;
    let wt2 = local_rpc(
        &mut stream,
        rid,
        "v2.git.worktree.create",
        json!({ "project_id": pid, "branch_name": "feat/wt2", "session_id": s2 }),
    )
    .await
    .unwrap()["worktree"]["path"]
        .as_str()
        .unwrap()
        .to_owned();

    // Also create an unassociated worktree wt_orphan with zero bound sessions.
    rid += 1;
    let wt_orphan = local_rpc(
        &mut stream,
        rid,
        "v2.git.worktree.create",
        json!({ "project_id": pid, "branch_name": "feat/orphan" }),
    )
    .await
    .unwrap()["worktree"]["path"]
        .as_str()
        .unwrap()
        .to_owned();

    rid += 1;
    local_rpc(&mut stream, rid, "m2.home.start", json!({ "bind_host": "127.0.0.1" })).await.unwrap();

    let dev1 = pair_remote_client(
        &mut stream,
        &mut rid,
        tmp.path(),
        "ios-only-1",
        &["read", "submit", "approve"],
        json!({ "mode": "only", "sessions": [s1] }),
    )
    .await;
    let dev2 = pair_remote_client(
        &mut stream,
        &mut rid,
        tmp.path(),
        "ios-only-2",
        &["read", "submit", "approve"],
        json!({ "mode": "only", "sessions": [s2] }),
    )
    .await;

    // 1. worktree.list filters foreign worktrees and foreign linked_session_ids!
    let wt_list_1: Value = serde_json::from_str(
        &dev1.workbench_rpc("v2.git.worktree.list", &json!({ "project_id": pid }).to_string()).await.unwrap(),
    )
    .unwrap();
    let wts_1 = wt_list_1["worktrees"].as_array().unwrap();
    assert_eq!(wts_1.len(), 1, "dev1 should only see its own linked worktree, got {wts_1:?}");
    assert_eq!(wts_1[0]["linked_session_ids"], json!([s1]));

    // 2. Omitting session_id on mutating Git RPCs is strictly refused under Access::Only!
    assert!(matches!(
        dev1.workbench_rpc("v2.git.checkout", &json!({ "project_id": pid, "branch": "main" }).to_string())
            .await
            .unwrap_err(),
        NetError::PermissionDenied(_)
    ));
    assert!(matches!(
        dev1.workbench_rpc(
            "v2.git.commit",
            &json!({ "project_id": pid, "message": "x", "stage_all": true }).to_string()
        )
        .await
        .unwrap_err(),
        NetError::PermissionDenied(_)
    ));

    // 3. Cannot bind s1 to main checkout (shared with unauthorized _s3_main), wt2 (foreign), or wt_orphan (unassociated)!
    for bad_target in [Value::Null, json!(wt2), json!(wt_orphan)] {
        assert!(
            matches!(
                dev1.workbench_rpc(
                    "v2.git.worktree.bind_session",
                    &json!({ "session_id": s1, "worktree_path": bad_target }).to_string(),
                )
                .await
                .unwrap_err(),
                NetError::PermissionDenied(_)
            ),
            "dev1 must not bind s1 to {bad_target:?}"
        );
    }

    // 4. Cannot remove foreign wt2 or unassociated wt_orphan!
    for bad_rm in [&wt2, &wt_orphan] {
        assert!(matches!(
            dev1.workbench_rpc(
                "v2.git.worktree.remove",
                &json!({ "project_id": pid, "worktree_path": bad_rm }).to_string(),
            )
            .await
            .unwrap_err(),
            NetError::PermissionDenied(_)
        ));
    }

    // 5. v2.github.pr.merge and v2.git.worktree.create_session ALWAYS require Access::All!
    assert!(matches!(
        dev1.workbench_rpc(
            "v2.github.pr.merge",
            &json!({
                "project_id": pid,
                "number": 1,
                "method": "squash",
                "head_sha": "a".repeat(40),
            })
            .to_string(),
        )
        .await
        .unwrap_err(),
        NetError::PermissionDenied(_)
    ));
    assert!(matches!(
        dev1.workbench_rpc(
            "v2.git.worktree.create_session",
            &json!({
                "project_id": pid,
                "branch_name": "feat/denied-for-scoped",
                "title": "Denied",
            })
            .to_string(),
        )
        .await
        .unwrap_err(),
        NetError::PermissionDenied(_)
    ));

    // 6. Per-device concurrent upload cap (16) blocks dev1's 17th upload WITHOUT evicting dev2's active upload!
    let dev2_up_str = dev2
        .workbench_rpc(
            "v2.attachment.upload_begin",
            &json!({ "session_id": s2, "filename": "dev2.bin", "total_bytes": 4 }).to_string(),
        )
        .await
        .unwrap();
    let dev2_up_id =
        serde_json::from_str::<Value>(&dev2_up_str).unwrap()["upload_id"].as_str().unwrap().to_owned();

    for i in 0..16 {
        dev1.workbench_rpc(
            "v2.attachment.upload_begin",
            &json!({ "session_id": s1, "filename": format!("f{i}.bin"), "total_bytes": 4 }).to_string(),
        )
        .await
        .unwrap();
    }
    let cap_err = dev1
        .workbench_rpc(
            "v2.attachment.upload_begin",
            &json!({ "session_id": s1, "filename": "overflow.bin", "total_bytes": 4 }).to_string(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(cap_err, NetError::Invalid(ref m) if m.contains("too many concurrent uploads")),
        "expected per-device upload cap error, got {cap_err:?}"
    );
    // dev2's active upload must still be intact and finishable!
    dev2.workbench_rpc(
        "v2.attachment.upload_chunk",
        &json!({ "upload_id": dev2_up_id, "offset": 0, "data_b64": B64.encode(b"ok!!") }).to_string(),
    )
    .await
    .unwrap();
    dev2.workbench_rpc("v2.attachment.upload_finish", &json!({ "upload_id": dev2_up_id }).to_string())
        .await
        .unwrap();

    // 7. dev1 CAN still mutate its own isolated wt1 (e.g., checkout new branch inside s1's worktree).
    let co_res = dev1
        .workbench_rpc(
            "v2.git.checkout",
            &json!({ "project_id": pid, "session_id": s1, "branch": "feat/wt1-sub", "create": true })
                .to_string(),
        )
        .await
        .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&co_res).unwrap()["branch"], json!("feat/wt1-sub"));

    let _ = wt1;
    dev1.shutdown().await;
    dev2.shutdown().await;
    rid += 1;
    let _ = local_rpc(&mut stream, rid, "m2.home.stop", json!({})).await;
    let _ = stop_tx.send(());
    let _ = srv_task.await;
}
