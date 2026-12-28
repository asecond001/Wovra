//! Authenticated mTLS 1.3 management & object-resume client helpers for talking to a
//! **running** Home (local or remote VPS) without opening `home.db` or stealing `run_gen` (P0-2, P0-8, P1-10).

use crate::{
    error::{NetError, Result},
    http1::send_http_request,
    pairing::{CreatedInvite, PairedIdentity, PendingPairingSummary},
    pki::{
        IsolationProof, SignedHomeDeclaration, SignedSealedReceipt, mtls_client_config, server_name_for_addr,
    },
    runner_proto::{M3TaskSubmitResult, M3TaskSubmitSpec, M3TaskView, RunnerSummary},
    server::{
        ActivateRestoreRequest, DeviceSummary, HomeStatus, ReconcileRestoreRequest, RecordIsolationRequest,
        SessionAccessSpec,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};
use wovra_store::{DeviceHost, HostChoice, RestoreReconcile, RestoreReconciled, RestoreResolution};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadResumeStatus {
    pub received_through: usize,
    pub complete: bool,
}

async fn connect_mtls(identity: &PairedIdentity) -> Result<TlsStream<TcpStream>> {
    let cfg =
        mtls_client_config(&identity.home_cert_fp, &identity.client_cert_pem, &identity.client_key_pem)?;
    let connector = TlsConnector::from(cfg);
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&identity.sync_addr))
        .await
        .map_err(|_| NetError::Network("mTLS admin TCP connect timeout".into()))??;
    let sni = server_name_for_addr(&identity.sync_addr)?;
    let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, tcp))
        .await
        .map_err(|_| NetError::Network("mTLS admin TLS handshake timeout".into()))?
        .map_err(|e| NetError::TlsUntrusted(format!("mTLS admin handshake failed: {e}")))?;
    Ok(tls)
}

async fn mtls_json_call(
    identity: &PairedIdentity,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value> {
    let mut tls = connect_mtls(identity).await?;
    let payload = match body {
        Some(v) => serde_json::to_vec(v)?,
        None => Vec::new(),
    };
    let headers = [("Content-Type", "application/json")];
    let resp = send_http_request(&mut tls, method, path, &identity.sync_addr, &headers, &payload, 256 * 1024)
        .await?;
    let parsed: Value = serde_json::from_slice(&resp.body)
        .unwrap_or_else(|_| json!({ "error": String::from_utf8_lossy(&resp.body) }));
    if (200..300).contains(&resp.status) {
        return Ok(parsed);
    }
    let msg = parsed.get("error").and_then(|v| v.as_str()).unwrap_or("request failed").to_owned();
    match resp.status {
        401 => Err(NetError::DeviceRevoked(msg)),
        403 => Err(NetError::PermissionDenied(msg)),
        404 => Err(NetError::NotFound(msg)),
        409 => Err(NetError::VersionConflict { current_rev: 0, message: msg }),
        502..=504 => Err(NetError::Network(format!("HTTP {}: {msg}", resp.status))),
        _ => Err(NetError::Invalid(format!("HTTP {}: {msg}", resp.status))),
    }
}

/// Reads one digest from the live assignment's authorized input closure.
pub async fn fetch_verification_job_object(
    identity: &PairedIdentity,
    assignment: &str,
    digest: &str,
) -> Result<Vec<u8>> {
    if !valid_assignment(assignment) || digest.len() != 64 || !digest.bytes().all(|ch| ch.is_ascii_hexdigit())
    {
        return Err(NetError::Invalid("invalid job object address".into()));
    }
    let mut tls = connect_mtls(identity).await?;
    let path = format!("/v1/runner/jobs/{assignment}/objects/{digest}");
    let response = send_http_request(
        &mut tls,
        "GET",
        &path,
        &identity.sync_addr,
        &[],
        &[],
        crate::http1::MAX_OBJECT_BYTES,
    )
    .await?;
    if response.status != 200 {
        return Err(NetError::PermissionDenied("job object did not pass Home authorization".into()));
    }
    if wovra_protocol::hex(&wovra_protocol::sha256(&response.body)) != digest {
        return Err(NetError::Integrity("job object digest does not match its address".into()));
    }
    Ok(response.body)
}

pub async fn upload_verification_job_log(
    identity: &PairedIdentity,
    assignment: &str,
    bytes: &[u8],
) -> Result<String> {
    if !valid_assignment(assignment) {
        return Err(NetError::Invalid("invalid assignment id".into()));
    }
    let mut tls = connect_mtls(identity).await?;
    let path = format!("/v1/runner/jobs/{assignment}/upload/verify_log");
    let response = send_http_request(&mut tls, "PUT", &path, &identity.sync_addr, &[], bytes, 4096).await?;
    if response.status != 200 {
        return Err(NetError::PermissionDenied("job did not have an active log upload slot".into()));
    }
    let result: Value = serde_json::from_slice(&response.body)?;
    let digest = wovra_protocol::hex(&wovra_protocol::sha256(bytes));
    if result["sha256"] != digest {
        return Err(NetError::Integrity("job log upload digest differs from local bytes".into()));
    }
    Ok(digest)
}

fn valid_assignment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 200
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Retrieves the binding for the Runner's own authenticated certificate.
pub async fn runner_host_binding(identity: &PairedIdentity) -> Result<Option<DeviceHost>> {
    match mtls_json_call(identity, "GET", "/v1/runner/host-binding", None).await {
        Ok(value) => Ok(Some(serde_json::from_value(value)?)),
        Err(NetError::NotFound(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

pub async fn admin_bind_runner_host(
    identity: &PairedIdentity,
    device_id: &str,
    fingerprint: &str,
    choice: &HostChoice,
) -> Result<DeviceHost> {
    let body = json!({ "device_id": device_id, "fingerprint": fingerprint, "choice": choice });
    let value = mtls_json_call(identity, "POST", "/v1/admin/runners/bind-host", Some(&body)).await?;
    Ok(serde_json::from_value(value)?)
}

/// Queries Home's live status over mTLS 1.3 (`GET /v1/admin/status`).
pub async fn admin_home_status(identity: &PairedIdentity) -> Result<HomeStatus> {
    let v = mtls_json_call(identity, "GET", "/v1/admin/status", None).await?;
    Ok(serde_json::from_value(v)?)
}

/// Creates a single-use pairing invite on the **running** Home (`POST /v1/admin/pair/invite`).
pub async fn admin_create_invite(identity: &PairedIdentity, ttl_secs: Option<u64>) -> Result<CreatedInvite> {
    let v = mtls_json_call(identity, "POST", "/v1/admin/pair/invite", Some(&json!({ "ttl_secs": ttl_secs })))
        .await?;
    Ok(serde_json::from_value(v)?)
}

/// Creates a v2 LAN pairing QR with an explicit persistence acknowledgement.
pub async fn admin_create_invite_v2(
    identity: &PairedIdentity,
    ttl_secs: Option<u64>,
) -> Result<CreatedInvite> {
    let v = mtls_json_call(
        identity,
        "POST",
        "/v1/admin/pair/invite",
        Some(&json!({ "ttl_secs": ttl_secs, "version": 2 })),
    )
    .await?;
    Ok(serde_json::from_value(v)?)
}

/// Lists pending pairing requests on the **running** Home (`GET /v1/admin/pair/pending`).
pub async fn admin_list_pending_pairings(identity: &PairedIdentity) -> Result<Vec<PendingPairingSummary>> {
    let v = mtls_json_call(identity, "GET", "/v1/admin/pair/pending", None).await?;
    let list = v.get("pending_pairings").cloned().unwrap_or_else(|| json!([]));
    Ok(serde_json::from_value(list)?)
}

/// Approves a pending pairing request on the **running** Home (`POST /v1/admin/pair/approve`).
pub async fn admin_approve_pairing(
    identity: &PairedIdentity,
    pairing_id: &str,
    short_code: &str,
    device_id: Option<&str>,
    roles: &[String],
    session_access: SessionAccessSpec,
) -> Result<DeviceSummary> {
    let v = mtls_json_call(
        identity,
        "POST",
        "/v1/admin/pair/approve",
        Some(&json!({
            "pairing_id": pairing_id,
            "short_code": short_code,
            "device_id": device_id,
            "roles": roles,
            "session_access": session_access,
        })),
    )
    .await?;
    Ok(serde_json::from_value(v)?)
}

/// Pre-validates on the restored Home that `home_restore_origin` matches `(old_home_id, old_home_epoch)`
/// AND the full typed recursive object closure is intact BEFORE sealing the old Home (P0-2).
pub async fn admin_precheck_isolation(
    identity: &PairedIdentity,
    old_home_id: &str,
    old_home_epoch: u64,
) -> Result<()> {
    let _ = mtls_json_call(
        identity,
        "POST",
        "/v1/admin/home/precheck-isolation",
        Some(&json!({
            "old_home_id": old_home_id,
            "old_home_epoch": old_home_epoch,
        })),
    )
    .await?;
    Ok(())
}

/// Calls the retired route to verify the server rejects legacy clients.
pub async fn admin_confirm_isolation(
    identity: &PairedIdentity,
    old_home_id: &str,
    old_home_epoch: u64,
    proof: Option<&IsolationProof>,
) -> Result<String> {
    let v = mtls_json_call(
        identity,
        "POST",
        "/v1/admin/home/confirm-isolation",
        Some(&json!({
            "old_home_id": old_home_id,
            "old_home_epoch": old_home_epoch,
            "proof": proof,
        })),
    )
    .await?;
    Ok(v.get("home_mode").and_then(|x| x.as_str()).unwrap_or("unknown").to_owned())
}

pub async fn admin_record_isolation_proof(
    identity: &PairedIdentity,
    restore_instance_id: &str,
    old_home_id: &str,
    old_home_epoch: u64,
    proof: &IsolationProof,
) -> Result<()> {
    let body = serde_json::to_value(RecordIsolationRequest {
        restore_instance_id: restore_instance_id.to_owned(),
        old_home_id: old_home_id.to_owned(),
        old_home_epoch,
        proof: proof.clone(),
    })?;
    mtls_json_call(identity, "POST", "/v1/admin/home/record-isolation-proof", Some(&body)).await?;
    Ok(())
}

pub async fn admin_reconcile_restored_state(
    identity: &PairedIdentity,
    restore_instance_id: &str,
    reconcile: &RestoreReconcile,
) -> Result<RestoreReconciled> {
    let body = serde_json::to_value(ReconcileRestoreRequest {
        restore_instance_id: restore_instance_id.to_owned(),
        reconcile: reconcile.clone(),
        resolution: None,
    })?;
    let reply =
        mtls_json_call(identity, "POST", "/v1/admin/home/reconcile-restored-state", Some(&body)).await?;
    Ok(serde_json::from_value(reply)?)
}

pub async fn admin_record_restore_resolution(
    identity: &PairedIdentity,
    restore_instance_id: &str,
    operator: &str,
    resolution: &RestoreResolution,
) -> Result<()> {
    let body = serde_json::to_value(ReconcileRestoreRequest {
        restore_instance_id: restore_instance_id.to_owned(),
        reconcile: RestoreReconcile { operator: operator.to_owned(), ..Default::default() },
        resolution: Some(resolution.clone()),
    })?;
    mtls_json_call(identity, "POST", "/v1/admin/home/reconcile-restored-state", Some(&body)).await?;
    Ok(())
}

pub async fn admin_activate_restored_home(
    identity: &PairedIdentity,
    restore_instance_id: &str,
    operator: &str,
) -> Result<String> {
    let body = serde_json::to_value(ActivateRestoreRequest {
        restore_instance_id: restore_instance_id.to_owned(),
        operator: operator.to_owned(),
    })?;
    let reply =
        mtls_json_call(identity, "POST", "/v1/admin/home/activate-restored-home", Some(&body)).await?;
    reply
        .get("home_mode")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| NetError::Invalid("restore activation reply is missing home_mode".into()))
}

/// Submits an M3 task to a running local or remote VPS Home over mTLS 1.3 (`POST /v1/admin/tasks/submit`).
pub async fn admin_submit_m3_task(
    identity: &PairedIdentity,
    spec: &M3TaskSubmitSpec,
) -> Result<M3TaskSubmitResult> {
    let body = serde_json::to_value(spec)?;
    let v = mtls_json_call(identity, "POST", "/v1/admin/tasks/submit", Some(&body)).await?;
    Ok(serde_json::from_value(v)?)
}

/// Lists M3 tasks on a running local or remote Home over mTLS 1.3 (`GET /v1/admin/tasks`).
pub async fn admin_list_m3_tasks(
    identity: &PairedIdentity,
    session: Option<&str>,
) -> Result<Vec<M3TaskView>> {
    let path = match session.filter(|s| !s.is_empty()) {
        Some(s) => format!("/v1/admin/tasks?session={s}"),
        None => "/v1/admin/tasks".to_owned(),
    };
    let v = mtls_json_call(identity, "GET", &path, None).await?;
    let list = v.get("tasks").cloned().unwrap_or_else(|| json!([]));
    Ok(serde_json::from_value(list)?)
}

/// Lists registered Runners on a running local or remote Home over mTLS 1.3 (`GET /v1/admin/runners`).
pub async fn admin_list_runners(identity: &PairedIdentity) -> Result<Vec<RunnerSummary>> {
    let v = mtls_json_call(identity, "GET", "/v1/admin/runners", None).await?;
    let list = v.get("runners").cloned().unwrap_or_else(|| json!([]));
    Ok(serde_json::from_value(list)?)
}

/// Fetches the frozen [`M3TaskPayload`] for `task_id` over mTLS 1.3 (`GET /v1/admin/tasks/<id>/payload`) (P1-9).
pub async fn admin_get_task_payload(
    identity: &PairedIdentity,
    task_id: &str,
) -> Result<Option<crate::M3TaskPayload>> {
    let path = format!("/v1/admin/tasks/{task_id}/payload");
    match mtls_json_call(identity, "GET", &path, None).await {
        Ok(v) => Ok(Some(serde_json::from_value(v)?)),
        Err(NetError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Fetches a Home's CA-signed identity declaration (`GET /v1/home/declaration`).
pub async fn fetch_signed_home_declaration(identity: &PairedIdentity) -> Result<SignedHomeDeclaration> {
    let v = mtls_json_call(identity, "GET", "/v1/home/declaration", None).await?;
    Ok(serde_json::from_value(v)?)
}

/// Sends a CA-signed declaration to an old Home over mTLS 1.3 (`POST /v1/home/observe`)
/// to permanently seal it, returning `(home_mode, Option<SignedSealedReceipt>)` (P0-7).
pub async fn observe_signed_home_over_mtls(
    old_home_identity: &PairedIdentity,
    decl: &SignedHomeDeclaration,
) -> Result<(String, Option<SignedSealedReceipt>)> {
    let body = serde_json::to_value(decl)?;
    let v = mtls_json_call(old_home_identity, "POST", "/v1/home/observe", Some(&body)).await?;
    let mode = v.get("home_mode").and_then(|x| x.as_str()).unwrap_or("unknown").to_owned();
    let receipt = v
        .get("sealed_receipt")
        .filter(|x| !x.is_null())
        .map(|x| serde_json::from_value::<SignedSealedReceipt>(x.clone()))
        .transpose()?;
    Ok((mode, receipt))
}

/// Queries the server's exact committed upload byte offset for a resumable 1 MiB chunked upload
/// (`GET /v1/objects/<sha256>/upload-status?session=<session>`) (P1-10).
pub async fn query_upload_status_mtls(
    identity: &PairedIdentity,
    digest: &str,
    session: &str,
) -> Result<UploadResumeStatus> {
    let path = format!("/v1/objects/{digest}/upload-status?session={session}");
    let v = mtls_json_call(identity, "GET", &path, None).await?;
    Ok(serde_json::from_value(v)?)
}
