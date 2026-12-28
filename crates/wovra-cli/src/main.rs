//! `wovra` CLI: standalone always-on Home, outbound Runner (with real isolated Git execution &
//! sandboxed independent verification), live-Home mTLS pairing/management, encrypted backup/restore,
//! safe CAS merge, and ADR §7.2 fault drills.

use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::{Duration, Instant},
};
use wovra_net::{
    ERR_EMPTY_WRITE_SUBSET, HomeServer, HomeServerConfig, IsolationLevel, IsolationProof, M3TaskPayload,
    M3TaskSubmitSpec, PairedIdentity, ProjectTaskDefaults, RunnerCapabilities, SessionAccessSpec,
    TaskKindSpec, WritePolicySpec, admin_activate_restored_home, admin_approve_pairing,
    admin_bind_runner_host, admin_create_invite, admin_create_invite_v2, admin_get_task_payload,
    admin_home_status, admin_list_m3_tasks, admin_list_pending_pairings, admin_precheck_isolation,
    admin_reconcile_restored_state, admin_record_isolation_proof, admin_submit_m3_task,
    fetch_signed_home_declaration, fetch_verification_job_object, observe_signed_home_over_mtls, pair_begin,
    pair_begin_v2, pair_finish_v2, pair_finish_with_timeout, runner_host_binding,
    upload_verification_job_log,
};
use wovra_runner::{
    ArtifactManifest, BoxFuture, HandoffKind, Result as RunnerResult, RunnerAgent, RunnerConfig, RunnerError,
    TaskExecutionContext, TaskExecutionOutput, TaskExecutor, TaskVerificationContext, TaskVerificationOutput,
    TaskVerifier, create_git_bundle_from_worktree_scoped_async, create_restricted_snapshot_from_git_commit,
    create_restricted_snapshot_with_baseline, download_artifact_bytes, download_artifact_with_retry,
    extract_restricted_snapshot, handoff::git_safe, is_immutable_git_oid, probe_platform_isolation,
    run_sandboxed_command_async, safe_cas_publish_bundle, safe_cas_publish_restricted_snapshot,
    upload_artifact_with_resume_retry, verify_git_bundle_in_isolated_repo_async,
    verify_git_bundle_in_workdir_async, verify_restricted_snapshot_in_isolated_dir_async,
    verify_restricted_snapshot_in_workdir_async,
};
use wovra_sim::drills::run_all_drills;
use wovra_store::{
    Durability, HomeDb, HostChoice, RestoreReconcile, create_encrypted_backup, restore_encrypted_backup,
    verify_encrypted_backup,
};

fn usage() -> &'static str {
    "wovra — Wovra M3 CLI (always-on Home, outbound Runner, live mTLS pairing, encrypted backups, drills)

USAGE:
  wovra home start [--home-dir DIR] [--workspace WS] [--bind HOST] [--advertise HOST]
                   [--pairing-port PORT] [--sync-port PORT] [--relay-url URL] [--relay-ca FILE]
                   [--vps-mode | --no-execute]
                   [--repo DIR] [--verify-cmd CMD] [--default-engine ENGINE]
                   [--default-isolation LEVEL] [--persist-ports] [--ready-file FILE]
  wovra home status --home-dir DIR [--admin-identity FILE]
  wovra home record-isolation-proof --home-dir DIR --restore-instance-id ID
                    --old-home-id ID --old-home-epoch EPOCH
                    [--old-home-admin-identity FILE | --external-attestation REASON]
  wovra home reconcile-restored-state --home-dir DIR --restore-instance-id ID
                    [--operator NAME | --reconcile-file FILE]
  wovra home activate-restored-home --home-dir DIR --restore-instance-id ID --operator NAME
  wovra pair invite --home-dir DIR [--admin-identity FILE] [--ttl SECS] [--qr-v2]
  wovra pair pending --home-dir DIR [--admin-identity FILE]
  wovra pair approve --home-dir DIR --pairing-id ID --short-code CODE
                     [--device-id ID] --role ROLE... [--session S... | --all-sessions]
                     [--admin-identity FILE]
  wovra home bind-runner-host --home-dir DIR --device-id ID --fingerprint HASH
                    [--new-host NAME --os OS | --existing-host ID]
  wovra runner pair --qr JSON --name NAME --out IDENTITY_FILE [--timeout-secs N]
  wovra runner start --identity FILE --db PATH --work-dir DIR --repo DIR
                     [--exec-program PROG] [--exec-arg ARG]... [--engine ENGINE]
                     [--engine-exec ENGINE=PROG[|ARG...]]... [--engine-model ENGINE=MODEL]...
                     [--verifier-only] [--verify-cmd CMD] [--label LABEL]... [--model MODEL]...
                     [--isolation LEVEL] [--ready-file FILE]
  wovra task submit --home-dir DIR --prompt TEXT [--session main] [--baseline SHA]
                    [--need TAG]... [--pinned-runner ID] [--verifier-runner ID]
                    [--min-isolation LEVEL] [--verify-cmd CMD] [--allowed-path P]...
                    [--no-history-access] [--engine codex|claude|acp] [--admin-identity FILE]
  wovra task list --home-dir DIR [--session S] [--admin-identity FILE]
  wovra task merge --home-dir DIR --repo DIR --task-id ID --target-branch BRANCH
                   --expected-head SHA [--publish-branch BRANCH] [--admin-identity FILE]
  wovra backup create --home-dir DIR --out FILE --passphrase-env VAR
  wovra backup verify --backup FILE --passphrase-env VAR
  wovra backup restore --backup FILE --target DIR --new-home-id ID --passphrase-env VAR
  wovra drills run [--iterations N]
  wovra version
"
}

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn flag_all(args: &[String], flag: &str) -> Vec<String> {
    args.windows(2).filter(|w| w[0] == flag).map(|w| w[1].clone()).collect()
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn read_passphrase(args: &[String]) -> Result<String, String> {
    let var = flag_val(args, "--passphrase-env").ok_or_else(|| {
        "missing --passphrase-env <ENV_VAR> (passphrases are read from env, never logged)".to_owned()
    })?;
    let val = env::var(&var).map_err(|_| format!("environment variable {var} is not set"))?;
    if val.is_empty() {
        return Err(format!("environment variable {var} is empty"));
    }
    Ok(val)
}

fn parse_isolation(s: &str) -> IsolationLevel {
    match s.to_ascii_lowercase().as_str() {
        "none" => IsolationLevel::None,
        "workspace_sandbox" | "sandbox" => IsolationLevel::WorkspaceSandbox,
        "container" => IsolationLevel::Container,
        "micro_vm" | "microvm" => IsolationLevel::MicroVm,
        _ => IsolationLevel::Worktree,
    }
}

fn load_admin_identity(args: &[String]) -> Result<PairedIdentity, String> {
    let path = if let Some(explicit) = flag_val(args, "--admin-identity") {
        PathBuf::from(explicit)
    } else if let Some(home_dir) = flag_val(args, "--home-dir") {
        PathBuf::from(home_dir).join("local-admin-identity.json")
    } else {
        return Err(
            "missing --home-dir or --admin-identity to contact the running Home over mTLS 1.3".to_owned()
        );
    };
    let raw = fs::read_to_string(&path).map_err(|e| {
        format!(
            "failed to read live Home admin identity at {} (is `wovra home start` running?): {e}",
            path.display()
        )
    })?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid admin identity JSON: {e}"))
}

fn read_repo_head(repo: &Path) -> Result<String, String> {
    let out = git_safe(repo)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| format!("git rev-parse HEAD failed: {e}"))?;
    if !out.status.success() {
        return Err(format!("git rev-parse HEAD failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Real production isolated executor (P0-1, P0-2, P0-3, P0-4, P1-10, P1-11):
/// - Dispatches STRICTLY by `payload.engine` (`codex` / `claude` / `acp`), refusing unconfigured engines!
/// - Runs inside the verified production OS sandbox with async Unix process-group supervision
///   (`run_sandboxed_command_async`) killing the entire process group on `cancel_rx` or `stop_deadline_rx`!
/// - Supports BOTH incremental Git bundles (private `GIT_INDEX_FILE`) AND `history_access == false`
///   `RestrictedSnapshot` handoff!
/// - Persists pending uploads and resumes via Home's `/upload-status` offset on transient drops!
struct ProductionGitExecutor {
    repo_dir: PathBuf,
    engine_adapters: BTreeMap<String, (String, Vec<String>)>,
    engine_models: BTreeMap<String, Vec<String>>,
}

fn render_adapter_args(
    args_template: &[String],
    prompt: &str,
    prompt_file: &Path,
    engine: &str,
    required_model: Option<&str>,
) -> Vec<String> {
    let mut saw_model_placeholder = false;
    let mut out: Vec<String> = args_template
        .iter()
        .map(|a| {
            if a.contains("{model}") {
                saw_model_placeholder = true;
            }
            a.replace("{prompt}", prompt)
                .replace("{prompt_file}", &prompt_file.display().to_string())
                .replace("{engine}", engine)
                .replace("{model}", required_model.unwrap_or(""))
        })
        .collect();
    if out.is_empty() {
        out.push(prompt.to_owned());
    }
    // P0-5: Always pass explicit `--model <required_model>` when the task specified a model
    // and the adapter template did not already expand `{model}`!
    if let Some(m) = required_model
        && !m.trim().is_empty()
        && !saw_model_placeholder
    {
        out.push("--model".to_owned());
        out.push(m.to_owned());
    }
    out
}

/// The paths a task may edit, decided before anything is started. `ProductionGitExecutor` only
/// produces edits, so a task that may not edit is refused, and so is one that names no path:
/// an empty list never stands for the whole repository.
fn resolve_edit_paths(payload: Option<&M3TaskPayload>) -> RunnerResult<Vec<String>> {
    let Some(payload) = payload else {
        return Err(RunnerError::Invalid(format!(
            "{ERR_EMPTY_WRITE_SUBSET}: the lease carries no task payload naming paths to write"
        )));
    };
    let payload = payload.clone().normalized().map_err(RunnerError::Invalid)?;
    if let Some(kind) = payload.task_kind.filter(|k| *k != TaskKindSpec::CodeEdit) {
        return Err(RunnerError::Invalid(format!(
            "ERR_TASK_KIND_UNSUPPORTED: this executor runs code edits only, not {kind:?}"
        )));
    }
    let Some(policy) = payload.write_policy else {
        return Err(RunnerError::Invalid("ERR_INCOMPLETE_TASK_TRIPLE: no write_policy".into()));
    };
    match policy {
        WritePolicySpec::DenyAll {} | WritePolicySpec::ReadOnlySnapshot { .. } => Err(RunnerError::Invalid(
            "ERR_WRITE_POLICY_FORBIDS_EDITS: the task may not change the repository".into(),
        )),
        // With history, the engine sees the whole repository, so a limit on reading cannot be
        // kept. A restricted snapshot discloses no more than the paths to write.
        WritePolicySpec::WriteSubset { ref allowed_read_paths, .. }
            if payload.history_access && !allowed_read_paths.is_empty() =>
        {
            Err(RunnerError::Invalid(
                "ERR_READ_LIMIT_UNSUPPORTED: allowed_read_paths cannot be enforced with history_access"
                    .into(),
            ))
        }
        WritePolicySpec::WriteSubset { allowed_paths, .. } => Ok(allowed_paths),
    }
}

impl TaskExecutor for ProductionGitExecutor {
    fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<RunnerResult<TaskExecutionOutput>> {
        let repo_dir = self.repo_dir.clone();
        let engine_adapters = self.engine_adapters.clone();
        let engine_models = self.engine_models.clone();
        Box::pin(async move {
            ctx.isolation.ensure_arbitrary_cli_allowed()?;
            let payload = ctx.payload.clone();
            let allowed_paths = resolve_edit_paths(payload.as_ref())?;
            let requested_engine = payload
                .as_ref()
                .map(|p| p.engine.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "codex".to_owned());
            let Some((prog, args_template)) = engine_adapters.get(&requested_engine).cloned() else {
                return Err(RunnerError::Invalid(format!(
                    "requested engine '{requested_engine}' is not configured on runner '{}' (configured: {:?})",
                    ctx.identity.device_id,
                    engine_adapters.keys().collect::<Vec<_>>()
                )));
            };
            // P0-5: Strictly validate `required_model` against THIS engine's configured model list!
            let required_model =
                payload.as_ref().and_then(|p| p.required_model.clone()).filter(|s| !s.trim().is_empty());
            if let Some(ref req_model) = required_model {
                let allowed_for_engine = engine_models
                    .get(&requested_engine)
                    .is_some_and(|list| list.iter().any(|m| m == req_model));
                if !allowed_for_engine {
                    return Err(RunnerError::Invalid(format!(
                        "requested model '{req_model}' is not bound to engine '{requested_engine}' on runner '{}'",
                        ctx.identity.device_id
                    )));
                }
            }

            // P0-1, P0-4 & P0-6: Require frozen full immutable commit OID `baseline_commit` from
            // payload or Lease.base — NEVER accept symbolic refs (`main`, `HEAD`) or runner HEAD!
            let baseline = payload
                .as_ref()
                .and_then(|p| p.baseline_commit.clone())
                .filter(|s| !s.trim().is_empty())
                .or_else(|| (!ctx.base_commit.trim().is_empty()).then_some(ctx.base_commit.clone()))
                .ok_or_else(|| {
                    RunnerError::Invalid(
                        "frozen task payload missing baseline_commit; refusing to fall back to mutable runner HEAD".into(),
                    )
                })?;
            if !is_immutable_git_oid(&baseline) {
                return Err(RunnerError::Invalid(format!(
                    "frozen baseline_commit '{baseline}' must be a full immutable 40/64-char hex commit OID (symbolic refs forbidden)"
                )));
            }

            let history_access = payload.as_ref().map(|p| p.history_access).unwrap_or(true);
            // P0-1: Require frozen `verify_cmd` from Home's immutable task payload — NEVER fall
            // back to runner-local default verify command!
            let verify_cmd = payload
                .as_ref()
                .and_then(|p| p.verify_cmd.clone())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    RunnerError::Invalid(
                        "frozen task payload missing verify_cmd; refusing to fall back to runner-local default verify command".into(),
                    )
                })?;
            let prompt = ctx.prompt.clone();
            let isolation = ctx.isolation.clone();
            let cancel_rx = ctx.cancel_rx.clone();
            let stop_deadline_rx = ctx.stop_deadline_rx.clone();
            let pending_dir = ctx.work_dir.join("pending-uploads").join(
                ctx.attempt_id
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                    .collect::<String>(),
            );

            let check_not_cancelled = || -> RunnerResult<()> {
                if *cancel_rx.borrow() {
                    return Err(RunnerError::Cancelled("attempt cancelled".into()));
                }
                if let Some(dl) = *stop_deadline_rx.borrow()
                    && Instant::now() >= dl
                {
                    return Err(RunnerError::Cancelled("stop-line expired".into()));
                }
                Ok(())
            };
            check_not_cancelled()?;

            let exec_log = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));

            if !history_access {
                // P0-6 & P1-11: Production `history_access == false` RestrictedSnapshot handoff!
                // Construct initial workspace STRICTLY from frozen `baseline_commit` (NEVER mutable worktree!).
                let _ = ctx.chunk_tx.send(format!(
                    "runner '{}': starting restricted snapshot execution engine='{}' baseline={} task='{}'\n",
                    ctx.identity.device_id, requested_engine, baseline, ctx.task_id
                ));
                let init_snap =
                    create_restricted_snapshot_from_git_commit(&repo_dir, &baseline, &allowed_paths)?;
                let tmp = tempfile::tempdir()?;
                let iso_dir = tmp.path().join("restricted-work");
                let _ = extract_restricted_snapshot(&init_snap.bytes, &iso_dir)?;

                let prompt_file = iso_dir.join(".wovra-prompt.tmp");
                fs::write(&prompt_file, &prompt)?;
                let arg_strs = render_adapter_args(
                    &args_template,
                    &prompt,
                    &prompt_file,
                    &requested_engine,
                    required_model.as_deref(),
                );
                let arg_refs: Vec<&str> = arg_strs.iter().map(String::as_str).collect();
                let out = run_sandboxed_command_async(
                    &iso_dir,
                    &prog,
                    &arg_refs,
                    &isolation,
                    cancel_rx.clone(),
                    stop_deadline_rx.clone(),
                )
                .await?;
                let _ = fs::remove_file(&prompt_file);
                if let Ok(mut buf) = exec_log.lock() {
                    buf.extend_from_slice(&out.stdout);
                    buf.extend_from_slice(&out.stderr);
                }
                if !out.status.success() {
                    return Err(RunnerError::Invalid(format!(
                        "sandboxed executor '{prog}' exited with {:?}",
                        out.status.code()
                    )));
                }
                check_not_cancelled()?;

                // P0-4: Track genuine task deletions ONLY against paths actually delivered in `init_snap`
                // so omitted baseline items (e.g., dangling symlinks) are NEVER recorded as deletions!
                let baseline_delivered: BTreeSet<String> = init_snap.included_paths.iter().cloned().collect();
                let out_snap = create_restricted_snapshot_with_baseline(
                    &iso_dir,
                    &allowed_paths,
                    Some(&baseline_delivered),
                )?;
                // P0-3: Async process-group supervised self-check!
                let self_check = verify_restricted_snapshot_in_isolated_dir_async(
                    &out_snap.bytes,
                    &verify_cmd,
                    &allowed_paths,
                    &isolation,
                    cancel_rx.clone(),
                    stop_deadline_rx.clone(),
                )
                .await?;
                check_not_cancelled()?;

                let mut full_log = exec_log.lock().map(|g| g.clone()).unwrap_or_default();
                full_log.extend_from_slice(b"\n--- self-check ---\n");
                full_log.extend_from_slice(&self_check.log_bytes);

                let snap_sha = upload_artifact_with_resume_retry(
                    &ctx.identity,
                    &ctx.session,
                    &out_snap.bytes,
                    &pending_dir,
                    "snapshot",
                    &cancel_rx,
                    &stop_deadline_rx,
                    &isolation.freeze,
                )
                .await?;
                let log_sha = upload_artifact_with_resume_retry(
                    &ctx.identity,
                    &ctx.session,
                    &full_log,
                    &pending_dir,
                    "log",
                    &cancel_rx,
                    &stop_deadline_rx,
                    &isolation.freeze,
                )
                .await?;

                return Ok(TaskExecutionOutput {
                    manifest: ArtifactManifest {
                        task_id: ctx.task_id,
                        attempt_id: ctx.attempt_id,
                        baseline_commit: baseline,
                        result_commit_or_patch: out_snap.sha256,
                        toolchain: format!("{requested_engine}:{prog}"),
                        test_cmd: verify_cmd,
                        test_exit_code: self_check.exit_code,
                        log_object: log_sha,
                        bundle_or_patch_object: snap_sha,
                        omitted_items: out_snap.omitted_items,
                        handoff_kind: HandoffKind::RestrictedSnapshot,
                    },
                    cost_units: 1,
                });
            }

            let _ = ctx.chunk_tx.send(format!(
                "runner '{}': starting isolated execution engine='{}' task='{}' baseline={}\n",
                ctx.identity.device_id, requested_engine, ctx.task_id, baseline
            ));

            let exec_log_cb = Arc::clone(&exec_log);
            let prompt_cb = prompt.clone();
            let iso_cb = isolation.clone();
            let prog_cb = prog.clone();
            let args_cb = args_template.clone();
            let engine_cb = requested_engine.clone();
            let model_cb = required_model.clone();
            let cancel_cb = cancel_rx.clone();
            let deadline_cb = stop_deadline_rx.clone();

            let handoff = create_git_bundle_from_worktree_scoped_async(
                &repo_dir,
                &baseline,
                &ctx.attempt_id,
                &format!("wovra(m3): {}", ctx.task_id),
                Some(allowed_paths.as_slice()),
                move |iso_dir| async move {
                    let prompt_file = iso_dir.join(".wovra-prompt.tmp");
                    fs::write(&prompt_file, &prompt_cb)?;
                    let arg_strs = render_adapter_args(
                        &args_cb,
                        &prompt_cb,
                        &prompt_file,
                        &engine_cb,
                        model_cb.as_deref(),
                    );
                    let arg_refs: Vec<&str> = arg_strs.iter().map(String::as_str).collect();
                    let out = run_sandboxed_command_async(
                        &iso_dir,
                        &prog_cb,
                        &arg_refs,
                        &iso_cb,
                        cancel_cb,
                        deadline_cb,
                    )
                    .await?;
                    let _ = fs::remove_file(&prompt_file);
                    if let Ok(mut buf) = exec_log_cb.lock() {
                        buf.extend_from_slice(&out.stdout);
                        buf.extend_from_slice(&out.stderr);
                    }
                    if !out.status.success() {
                        return Err(RunnerError::Invalid(format!(
                            "sandboxed executor '{prog_cb}' exited with {:?}",
                            out.status.code()
                        )));
                    }
                    Ok(())
                },
            )
            .await?;

            // P0-4: Never proceed to self-check or upload if cancelled/expired!
            check_not_cancelled()?;

            // P0-3: Async process-group supervised self-check inside the isolated bundle!
            let self_check = verify_git_bundle_in_isolated_repo_async(
                &repo_dir,
                &baseline,
                &handoff.bundle_bytes,
                &verify_cmd,
                &allowed_paths,
                &isolation,
                cancel_rx.clone(),
                stop_deadline_rx.clone(),
            )
            .await?;
            check_not_cancelled()?;

            let mut full_log = exec_log.lock().map(|g| g.clone()).unwrap_or_default();
            full_log.extend_from_slice(b"\n--- self-check ---\n");
            full_log.extend_from_slice(&self_check.log_bytes);

            let bundle_sha = upload_artifact_with_resume_retry(
                &ctx.identity,
                &ctx.session,
                &handoff.bundle_bytes,
                &pending_dir,
                "bundle",
                &cancel_rx,
                &stop_deadline_rx,
                &isolation.freeze,
            )
            .await?;
            let log_sha = upload_artifact_with_resume_retry(
                &ctx.identity,
                &ctx.session,
                &full_log,
                &pending_dir,
                "log",
                &cancel_rx,
                &stop_deadline_rx,
                &isolation.freeze,
            )
            .await?;

            let _ = ctx.chunk_tx.send(format!(
                "runner '{}': uploaded bundle={} commit={} self_check_exit={}\n",
                ctx.identity.device_id, bundle_sha, handoff.result_commit, self_check.exit_code
            ));

            Ok(TaskExecutionOutput {
                manifest: ArtifactManifest {
                    task_id: ctx.task_id,
                    attempt_id: ctx.attempt_id,
                    baseline_commit: baseline,
                    result_commit_or_patch: handoff.result_commit,
                    toolchain: format!("{requested_engine}:{prog}"),
                    test_cmd: verify_cmd,
                    test_exit_code: self_check.exit_code,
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

struct CliGitVerifier {
    baseline_repo: Option<PathBuf>,
    log_upload_timeout: Duration,
    verify_exec_timeout: Duration,
}

async fn upload_verifier_log(
    ctx: &TaskVerificationContext,
    bytes: &[u8],
    pending_dir: &Path,
    timeout: Duration,
) -> RunnerResult<String> {
    if ctx.uses_job_objects {
        let mut cancelled = ctx.cancel_rx.clone();
        if *cancelled.borrow() {
            return Err(RunnerError::Cancelled("verification cancelled before log upload".into()));
        }
        return tokio::select! {
            _ = cancelled.changed() => Err(RunnerError::Cancelled("verification cancelled during log upload".into())),
            result = tokio::time::timeout(timeout, upload_verification_job_log(&ctx.identity, &ctx.assignment_id, bytes)) => {
                result.map_err(|_| RunnerError::Net(wovra_net::NetError::Network("verification log upload timed out".into())))?
                    .map_err(RunnerError::from)
            }
        };
    }
    let (_deadline, deadline_rx) = tokio::sync::watch::channel(Some(Instant::now() + timeout));
    upload_artifact_with_resume_retry(
        &ctx.identity,
        &ctx.session,
        bytes,
        pending_dir,
        "verify-log",
        &ctx.cancel_rx,
        &deadline_rx,
        &ctx.isolation.freeze,
    )
    .await
}

impl TaskVerifier for CliGitVerifier {
    fn verify(&self, ctx: TaskVerificationContext) -> BoxFuture<RunnerResult<TaskVerificationOutput>> {
        let baseline_repo = self.baseline_repo.clone();
        let log_upload_timeout = self.log_upload_timeout;
        let verify_exec_timeout = self.verify_exec_timeout;
        Box::pin(async move {
            // P0-5: Strictly validate executor's manifest against Home's frozen task constraints!
            if ctx.manifest.task_id != ctx.task_id || ctx.manifest.attempt_id != ctx.attempt_id {
                return Ok(TaskVerificationOutput {
                    passed: false,
                    exit_code: 1,
                    log_object: None,
                    result_commit_or_patch: String::new(),
                    summary: "manifest task_id/attempt_id mismatch against frozen VerifyLease".into(),
                });
            }
            if !is_immutable_git_oid(&ctx.manifest.baseline_commit) {
                return Ok(TaskVerificationOutput {
                    passed: false,
                    exit_code: 1,
                    log_object: None,
                    result_commit_or_patch: String::new(),
                    summary: format!(
                        "manifest baseline_commit '{}' is not a full immutable 40/64-char hex commit OID (symbolic refs forbidden)",
                        ctx.manifest.baseline_commit
                    ),
                });
            }
            if let Some(ref exp_base) = ctx.expected_baseline_commit
                && !exp_base.is_empty()
                && (!is_immutable_git_oid(exp_base)
                    || !ctx.manifest.baseline_commit.eq_ignore_ascii_case(exp_base))
            {
                return Ok(TaskVerificationOutput {
                    passed: false,
                    exit_code: 1,
                    log_object: None,
                    result_commit_or_patch: String::new(),
                    summary: format!(
                        "manifest baseline_commit '{}' does not match frozen immutable task baseline '{}'",
                        ctx.manifest.baseline_commit, exp_base
                    ),
                });
            }
            if let Some(ref exp_cmd) = ctx.expected_verify_cmd
                && !exp_cmd.is_empty()
                && ctx.manifest.test_cmd != *exp_cmd
            {
                return Ok(TaskVerificationOutput {
                    passed: false,
                    exit_code: 1,
                    log_object: None,
                    result_commit_or_patch: String::new(),
                    summary: format!(
                        "manifest test_cmd '{}' does not match frozen task verify_cmd '{}'",
                        ctx.manifest.test_cmd, exp_cmd
                    ),
                });
            }
            let expected_kind = if ctx.expected_history_access {
                HandoffKind::GitBundle
            } else {
                HandoffKind::RestrictedSnapshot
            };
            if ctx.manifest.handoff_kind != expected_kind {
                return Ok(TaskVerificationOutput {
                    passed: false,
                    exit_code: 1,
                    log_object: None,
                    result_commit_or_patch: String::new(),
                    summary: format!(
                        "manifest handoff_kind {:?} does not match frozen history_access={}",
                        ctx.manifest.handoff_kind, ctx.expected_history_access
                    ),
                });
            }

            // Without a list there is nothing to hold the result against; the checks below would
            // take that for "every path is allowed".
            if ctx.expected_allowed_paths.is_empty() {
                return Ok(TaskVerificationOutput {
                    passed: false,
                    exit_code: 1,
                    log_object: None,
                    result_commit_or_patch: String::new(),
                    summary: format!(
                        "{ERR_EMPTY_WRITE_SUBSET}: frozen task names no path that may be changed"
                    ),
                });
            }

            // Round-2 P0 #2: Keep staging and pending-upload directories OUTSIDE the claimed
            // nonce workspace (`ctx.work_dir`) so `ctx.work_dir` stays completely empty for
            // `verify_*_in_workdir_async`!
            let aux_tmp = tempfile::tempdir()?;
            let staging = aux_tmp.path().join("verify-staging");
            let artifact_bytes = if ctx.uses_job_objects {
                fetch_verification_job_object(
                    &ctx.identity,
                    &ctx.assignment_id,
                    &ctx.manifest.bundle_or_patch_object,
                )
                .await?
            } else {
                download_artifact_with_retry(
                    &ctx.identity,
                    &ctx.session,
                    &ctx.manifest.bundle_or_patch_object,
                    &staging,
                    3,
                )
                .await?
            };

            let pending_dir = aux_tmp.path().join("verify-pending-uploads");
            // Execute directly inside the claimed nonce directory when present (NEVER an
            // unrelated random tempdir!); fallback to a clean dir in `aux_tmp` only if unbound.
            let verify_work_dir = if ctx.verifier_workdir_nonce.is_some() {
                ctx.work_dir.clone()
            } else {
                let fallback = aux_tmp.path().join("verify-work");
                fs::create_dir_all(&fallback)?;
                fallback
            };
            // P1-3: Wire Home's `VerifyCancel` signal (`ctx.cancel_rx`) directly into the
            // sandboxed verification process group & upload supervision!
            let cancel_rx = ctx.cancel_rx.clone();
            let (_exec_dl_tx, exec_dl_rx) =
                tokio::sync::watch::channel(Some(Instant::now() + verify_exec_timeout));

            if ctx.manifest.handoff_kind == HandoffKind::RestrictedSnapshot {
                // Round-2 P0 #2: Run restricted snapshot verification strictly INSIDE the claimed
                // `verifier_workdir_nonce` directory via `verify_restricted_snapshot_in_workdir_async`!
                let run_res = verify_restricted_snapshot_in_workdir_async(
                    &artifact_bytes,
                    &ctx.manifest.test_cmd,
                    &ctx.expected_allowed_paths,
                    &verify_work_dir,
                    &ctx.isolation,
                    cancel_rx.clone(),
                    exec_dl_rx,
                )
                .await;
                let (passed, exit_code, result_commit, log_bytes, summary) = match run_res {
                    Ok(res) => {
                        let digest_ok = res.result_commit == ctx.manifest.result_commit_or_patch;
                        (
                            res.passed && digest_ok,
                            if digest_ok { res.exit_code } else { 1 },
                            res.result_commit.clone(),
                            res.log_bytes,
                            format!(
                                "sandboxed independent restricted-snapshot verification exit_code={} digest={} digest_ok={digest_ok}",
                                res.exit_code, res.result_commit
                            ),
                        )
                    }
                    Err(RunnerError::Cancelled(why)) => {
                        if *cancel_rx.borrow() {
                            return Err(RunnerError::Cancelled(format!(
                                "verification cancelled by Home VerifyCancel: {why}"
                            )));
                        }
                        let msg = format!(
                            "verification command timed out after {}ms (process group killed): {why}",
                            verify_exec_timeout.as_millis()
                        );
                        (
                            false,
                            124,
                            ctx.manifest.result_commit_or_patch.clone(),
                            format!("{msg}\n").into_bytes(),
                            msg,
                        )
                    }
                    Err(e) => return Err(e),
                };
                let log_sha = upload_verifier_log(&ctx, &log_bytes, &pending_dir, log_upload_timeout).await?;
                return Ok(TaskVerificationOutput {
                    passed,
                    exit_code,
                    log_object: Some(log_sha),
                    result_commit_or_patch: result_commit,
                    summary,
                });
            }

            let Some(repo) = baseline_repo else {
                return Ok(TaskVerificationOutput {
                    passed: false,
                    exit_code: 1,
                    log_object: None,
                    result_commit_or_patch: String::new(),
                    summary: "runner started without --repo baseline for git bundle verification".into(),
                });
            };
            // Round-2 P0 #2: Run Git bundle verification strictly INSIDE the claimed
            // `verifier_workdir_nonce` directory via `verify_git_bundle_in_workdir_async`!
            let run_res = verify_git_bundle_in_workdir_async(
                &repo,
                &ctx.manifest.baseline_commit,
                &artifact_bytes,
                &ctx.manifest.test_cmd,
                &ctx.expected_allowed_paths,
                &verify_work_dir,
                &ctx.isolation,
                cancel_rx.clone(),
                exec_dl_rx,
            )
            .await;
            let (passed, exit_code, result_commit, log_bytes, summary) = match run_res {
                Ok(res) => {
                    let commit_ok = res.result_commit == ctx.manifest.result_commit_or_patch;
                    (
                        res.passed && commit_ok,
                        if commit_ok { res.exit_code } else { 1 },
                        res.result_commit.clone(),
                        res.log_bytes,
                        format!(
                            "sandboxed independent verification exit_code={} commit={} commit_ok={commit_ok}",
                            res.exit_code, res.result_commit
                        ),
                    )
                }
                Err(RunnerError::Cancelled(why)) => {
                    if *cancel_rx.borrow() {
                        return Err(RunnerError::Cancelled(format!(
                            "verification cancelled by Home VerifyCancel: {why}"
                        )));
                    }
                    let msg = format!(
                        "verification command timed out after {}ms (process group killed): {why}",
                        verify_exec_timeout.as_millis()
                    );
                    (
                        false,
                        124,
                        ctx.manifest.result_commit_or_patch.clone(),
                        format!("{msg}\n").into_bytes(),
                        msg,
                    )
                }
                Err(e) => return Err(e),
            };
            let log_sha = upload_verifier_log(&ctx, &log_bytes, &pending_dir, log_upload_timeout).await?;
            Ok(TaskVerificationOutput {
                passed,
                exit_code,
                log_object: Some(log_sha),
                result_commit_or_patch: result_commit,
                summary,
            })
        })
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || has_flag(&args, "--help") || has_flag(&args, "-h") {
        print!("{}", usage());
        return ExitCode::SUCCESS;
    }

    let res = match (args.first().map(String::as_str), args.get(1).map(String::as_str)) {
        (Some("version"), _) | (Some("--version"), _) => {
            println!("{}", json!({ "name": "wovra", "version": env!("CARGO_PKG_VERSION") }));
            Ok(())
        }
        (Some("home"), Some("start")) => cmd_home_start(&args[2..]).await,
        (Some("home"), Some("status")) => cmd_home_status(&args[2..]).await,
        (Some("home"), Some("bind-runner-host")) => cmd_home_bind_runner_host(&args[2..]).await,
        (Some("home"), Some("confirm-isolation")) => Err(
            "confirm-isolation has been retired. Run record-isolation-proof, reconcile-restored-state, then activate-restored-home.".to_owned()
        ),
        (Some("home"), Some("record-isolation-proof")) => cmd_home_record_isolation_proof(&args[2..]).await,
        (Some("home"), Some("reconcile-restored-state")) => cmd_home_reconcile(&args[2..]).await,
        (Some("home"), Some("activate-restored-home")) => cmd_home_activate(&args[2..]).await,
        (Some("pair"), Some("invite")) => cmd_pair_invite(&args[2..]).await,
        (Some("pair"), Some("pending")) => cmd_pair_pending(&args[2..]).await,
        (Some("pair"), Some("approve")) => cmd_pair_approve(&args[2..]).await,
        (Some("runner"), Some("pair")) => cmd_runner_pair(&args[2..]).await,
        (Some("runner"), Some("start")) => cmd_runner_start(&args[2..]).await,
        (Some("task"), Some("submit")) => cmd_task_submit(&args[2..]).await,
        (Some("task"), Some("list")) => cmd_task_list(&args[2..]).await,
        (Some("task"), Some("merge")) => cmd_task_merge(&args[2..]).await,
        (Some("backup"), Some("create")) => cmd_backup_create(&args[2..]),
        (Some("backup"), Some("verify")) => cmd_backup_verify(&args[2..]),
        (Some("backup"), Some("restore")) => cmd_backup_restore(&args[2..]),
        (Some("drills"), Some("run")) => cmd_drills_run(&args[2..]),
        _ => {
            eprintln!("unknown command: {:?}\n\n{}", args, usage());
            return ExitCode::from(2);
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{}", json!({ "ok": false, "error": msg }));
            ExitCode::FAILURE
        }
    }
}

async fn cmd_home_start(args: &[String]) -> Result<(), String> {
    let home_dir = PathBuf::from(flag_val(args, "--home-dir").unwrap_or_else(|| ".wovra-home".into()));
    let workspace = flag_val(args, "--workspace").unwrap_or_else(|| "w1".into());
    let bind = flag_val(args, "--bind").unwrap_or_else(|| "127.0.0.1".into());
    let advertise = flag_val(args, "--advertise");
    let vps_mode = has_flag(args, "--vps-mode") || has_flag(args, "--no-execute");

    let mut cfg = if vps_mode {
        HomeServerConfig::vps_home(
            &home_dir,
            &workspace,
            &bind,
            advertise.clone().unwrap_or_else(|| bind.clone()),
        )
    } else {
        let mut c = HomeServerConfig::local(&home_dir, &workspace);
        c.bind_host = bind;
        c.advertise_host = advertise;
        c
    };
    if let Some(p) = flag_val(args, "--pairing-port").and_then(|s| s.parse::<u16>().ok()) {
        cfg.pairing_port = p;
    }
    if let Some(p) = flag_val(args, "--sync-port").and_then(|s| s.parse::<u16>().ok()) {
        cfg.sync_port = p;
    }
    cfg.persist_ports = has_flag(args, "--persist-ports");
    cfg.relay_url = flag_val(args, "--relay-url");
    cfg.relay_ca_pem = flag_val(args, "--relay-ca")
        .map(fs::read_to_string)
        .transpose()
        .map_err(|error| error.to_string())?;
    // P0-1: Load trusted project defaults from `--repo` (including `.wovra/verify.json`) and
    // enforce frozen `baseline_commit` + `verify_cmd` on production Home!
    if let Some(repo) = flag_val(args, "--repo") {
        cfg.project_defaults = ProjectTaskDefaults::from_workspace_dir(PathBuf::from(repo));
    } else {
        cfg.project_defaults.enforce_frozen_baseline_and_verify = true;
    }
    if let Some(cmd) = flag_val(args, "--verify-cmd") {
        cfg.project_defaults.default_verify_cmd = Some(cmd);
    }
    if let Some(eng) = flag_val(args, "--default-engine") {
        cfg.project_defaults.cli_engine_override = Some(eng.clone());
        cfg.project_defaults.default_engine = eng;
    }
    if let Some(iso) = flag_val(args, "--default-isolation") {
        let parsed = parse_isolation(&iso);
        cfg.project_defaults.cli_isolation_override = Some(parsed);
        cfg.project_defaults.default_min_isolation = parsed;
    }

    let srv = HomeServer::start(cfg).await.map_err(|e| e.to_string())?;
    let status = srv.runtime().status(true).map_err(|e| e.to_string())?;
    let status_json = serde_json::to_string_pretty(&status).map_err(|e| e.to_string())?;
    if let Some(ready_file) = flag_val(args, "--ready-file") {
        let tmp = format!("{ready_file}.tmp");
        fs::write(&tmp, &status_json).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &ready_file).map_err(|e| e.to_string())?;
    }
    println!("{status_json}");
    let _ = std::io::stdout().flush();

    tokio::signal::ctrl_c().await.map_err(|e| e.to_string())?;
    srv.stop().await;
    Ok(())
}

async fn cmd_home_status(args: &[String]) -> Result<(), String> {
    // P0-2: Contact the already-running Home over mTLS 1.3 when available!
    if let Ok(admin_id) = load_admin_identity(args)
        && let Ok(st) = admin_home_status(&admin_id).await
    {
        println!("{}", serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?);
        return Ok(());
    }
    let home_dir =
        PathBuf::from(flag_val(args, "--home-dir").ok_or_else(|| "missing --home-dir".to_owned())?);
    let db = HomeDb::open(&home_dir, Durability::Full).map_err(|e| e.to_string())?;
    let ws = db.state().ws();
    let origin = db.get_restore_origin().ok().flatten();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "running": false,
            "workspace": ws.id,
            "home_id": ws.home_id,
            "home_epoch": ws.epoch,
            "home_mode": format!("{:?}", ws.mode),
            "old_home_id": origin.as_ref().map(|o| o.old_home_id.clone()),
            "old_home_epoch": origin.as_ref().map(|o| o.old_home_epoch),
            "restore_instance_id": db.restore_instance_id().map_err(|e| e.to_string())?,
            "policy_generation": ws.policy_generation,
            "devices": db.state().devices.len(),
            "tasks": db.state().tasks.len(),
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

async fn cmd_home_bind_runner_host(args: &[String]) -> Result<(), String> {
    let admin = load_admin_identity(args)?;
    let device = flag_val(args, "--device-id").ok_or_else(|| "missing --device-id".to_owned())?;
    let fingerprint = flag_val(args, "--fingerprint").ok_or_else(|| "missing --fingerprint".to_owned())?;
    let choice = match (flag_val(args, "--new-host"), flag_val(args, "--existing-host")) {
        (Some(label), None) => HostChoice::New {
            label,
            os_family: flag_val(args, "--os").ok_or_else(|| "missing --os".to_owned())?,
        },
        (None, Some(host)) => HostChoice::Existing(host),
        _ => return Err("choose --new-host with --os, or --existing-host".to_owned()),
    };
    let binding = admin_bind_runner_host(&admin, &device, &fingerprint, &choice)
        .await
        .map_err(|error| error.to_string())?;
    println!("{}", serde_json::to_string_pretty(&binding).map_err(|error| error.to_string())?);
    Ok(())
}

fn restore_instance_arg(args: &[String]) -> Result<String, String> {
    flag_val(args, "--restore-instance-id").ok_or_else(|| "missing --restore-instance-id".to_owned())
}

async fn cmd_home_record_isolation_proof(args: &[String]) -> Result<(), String> {
    let admin_id = load_admin_identity(args)?;
    let restore_instance_id = restore_instance_arg(args)?;
    let old_home_id = flag_val(args, "--old-home-id").ok_or_else(|| "missing --old-home-id".to_owned())?;
    let old_home_epoch: u64 = flag_val(args, "--old-home-epoch")
        .ok_or_else(|| "missing --old-home-epoch".to_owned())?
        .parse()
        .map_err(|_| "invalid --old-home-epoch".to_owned())?;

    // P0-2 & P0-7: Precheck origin & recursive object closure on the restored Home BEFORE sealing
    // the old Home, so a mistyped origin or missing backup object NEVER prematurely seals old Home!
    let proof = if let Some(old_id_path) = flag_val(args, "--old-home-admin-identity") {
        admin_precheck_isolation(&admin_id, &old_home_id, old_home_epoch)
            .await
            .map_err(|e| format!("precheck on restored Home failed (old Home NOT sealed): {e}"))?;
        let old_raw = fs::read_to_string(&old_id_path).map_err(|e| e.to_string())?;
        let old_admin: PairedIdentity = serde_json::from_str(&old_raw).map_err(|e| e.to_string())?;
        let decl = fetch_signed_home_declaration(&admin_id)
            .await
            .map_err(|e| format!("failed to fetch signed declaration from new Home: {e}"))?;
        if decl.restore_instance_id != restore_instance_id {
            return Err("restore instance does not match the signed Home declaration".to_owned());
        }
        let (sealed_mode, receipt_opt) = observe_signed_home_over_mtls(&old_admin, &decl)
            .await
            .map_err(|e| format!("failed to seal old Home over mTLS: {e}"))?;
        if sealed_mode != "sealed" {
            return Err(format!("old Home did not transition to sealed: {sealed_mode}"));
        }
        let receipt = receipt_opt.ok_or_else(|| {
            "old Home transitioned to sealed without returning a SignedSealedReceipt".to_owned()
        })?;
        IsolationProof::SealedReceipt { receipt }
    } else {
        let operator_reason = flag_val(args, "--external-attestation")
            .ok_or_else(|| "provide --old-home-admin-identity or --external-attestation".to_owned())?;
        IsolationProof::ExternalAttestation { operator_reason }
    };

    admin_record_isolation_proof(&admin_id, &restore_instance_id, &old_home_id, old_home_epoch, &proof)
        .await
        .map_err(|e| e.to_string())?;
    println!("{}", json!({ "home_mode": "restored_read_only", "stage": "restored_isolated" }));
    Ok(())
}

async fn cmd_home_reconcile(args: &[String]) -> Result<(), String> {
    let admin_id = load_admin_identity(args)?;
    let restore_instance_id = restore_instance_arg(args)?;
    let reconcile = if let Some(path) = flag_val(args, "--reconcile-file") {
        let body = fs::read(path).map_err(|e| e.to_string())?;
        serde_json::from_slice(&body).map_err(|e| e.to_string())?
    } else {
        RestoreReconcile {
            operator: flag_val(args, "--operator").ok_or_else(|| "missing --operator".to_owned())?,
            ..Default::default()
        }
    };
    let result = admin_reconcile_restored_state(&admin_id, &restore_instance_id, &reconcile)
        .await
        .map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?);
    Ok(())
}

async fn cmd_home_activate(args: &[String]) -> Result<(), String> {
    let admin_id = load_admin_identity(args)?;
    let restore_instance_id = restore_instance_arg(args)?;
    let operator = flag_val(args, "--operator").ok_or_else(|| "missing --operator".to_owned())?;
    let mode = admin_activate_restored_home(&admin_id, &restore_instance_id, &operator)
        .await
        .map_err(|e| e.to_string())?;
    println!("{}", json!({ "home_mode": mode }));
    Ok(())
}

async fn cmd_pair_invite(args: &[String]) -> Result<(), String> {
    // P0-2: Talk directly to the RUNNING Home over mTLS 1.3 (never open home.db!).
    let admin_id = load_admin_identity(args)?;
    let ttl = flag_val(args, "--ttl").and_then(|s| s.parse::<u64>().ok());
    let inv = if has_flag(args, "--qr-v2") {
        admin_create_invite_v2(&admin_id, ttl).await
    } else {
        admin_create_invite(&admin_id, ttl).await
    }
    .map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string_pretty(&inv).map_err(|e| e.to_string())?);
    Ok(())
}

async fn cmd_pair_pending(args: &[String]) -> Result<(), String> {
    let admin_id = load_admin_identity(args)?;
    let pending = admin_list_pending_pairings(&admin_id).await.map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({ "pending_pairings": pending })).map_err(|e| e.to_string())?
    );
    Ok(())
}

async fn cmd_pair_approve(args: &[String]) -> Result<(), String> {
    let admin_id = load_admin_identity(args)?;
    let pairing_id = flag_val(args, "--pairing-id").ok_or_else(|| "missing --pairing-id".to_owned())?;
    let short_code = flag_val(args, "--short-code").ok_or_else(|| "missing --short-code".to_owned())?;
    let device_id = flag_val(args, "--device-id");
    let roles = flag_all(args, "--role");
    if roles.is_empty() {
        return Err("at least one --role <Read|Submit|Execute|Approve|Manage> is required".into());
    }
    let session_access = if has_flag(args, "--all-sessions") {
        SessionAccessSpec::All
    } else {
        SessionAccessSpec::Only { sessions: flag_all(args, "--session") }
    };
    let dev = admin_approve_pairing(
        &admin_id,
        &pairing_id,
        &short_code,
        device_id.as_deref(),
        &roles,
        session_access,
    )
    .await
    .map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string_pretty(&dev).map_err(|e| e.to_string())?);
    Ok(())
}

async fn cmd_runner_pair(args: &[String]) -> Result<(), String> {
    let qr = flag_val(args, "--qr").ok_or_else(|| "missing --qr <payload-json>".to_owned())?;
    let name = flag_val(args, "--name").unwrap_or_else(|| "wovra-runner".into());
    let out_path =
        PathBuf::from(flag_val(args, "--out").ok_or_else(|| "missing --out <identity.json>".to_owned())?);
    let timeout_secs: u64 = flag_val(args, "--timeout-secs").and_then(|s| s.parse().ok()).unwrap_or(120);

    let qr_version = serde_json::from_str::<serde_json::Value>(&qr)
        .map_err(|e| e.to_string())?
        .get("v")
        .and_then(serde_json::Value::as_u64);
    let sess = if qr_version == Some(2) {
        pair_begin_v2(&qr, &name, None).await
    } else {
        pair_begin(&qr, &name).await
    }
    .map_err(|e| e.to_string())?;
    println!(
        "{}",
        json!({
            "status": "pending_approval",
            "pairing_id": sess.pairing_id,
            "short_code": sess.short_code,
            "workspace": sess.workspace,
        })
    );
    let _ = std::io::stdout().flush();

    let timeout = Duration::from_secs(timeout_secs);
    let identity = if qr_version == Some(2) {
        pair_finish_v2(&sess, timeout, None, |credentials| {
            save_runner_identity(&out_path, &credentials.identity)
        })
        .await
        .map_err(|e| e.to_string())?
        .identity
    } else {
        let identity = pair_finish_with_timeout(&sess, timeout).await.map_err(|e| e.to_string())?;
        save_runner_identity(&out_path, &identity).map_err(|e| e.to_string())?;
        identity
    };
    println!(
        "{}",
        json!({
            "status": "paired",
            "device_id": identity.device_id,
            "workspace": identity.workspace,
            "identity_path": out_path.display().to_string(),
        })
    );
    Ok(())
}

fn save_runner_identity(path: &Path, identity: &PairedIdentity) -> wovra_net::Result<()> {
    let directory =
        path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(directory)?;
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer_pretty(file.as_file_mut(), identity)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    #[cfg(unix)]
    fs::File::open(directory)?.sync_all()?;
    Ok(())
}

async fn cmd_runner_start(args: &[String]) -> Result<(), String> {
    let id_path =
        PathBuf::from(flag_val(args, "--identity").ok_or_else(|| "missing --identity <json>".to_owned())?);
    let db_path =
        PathBuf::from(flag_val(args, "--db").ok_or_else(|| "missing --db <sqlite-path>".to_owned())?);
    let work_dir =
        PathBuf::from(flag_val(args, "--work-dir").ok_or_else(|| "missing --work-dir <dir>".to_owned())?);
    let repo_dir =
        PathBuf::from(flag_val(args, "--repo").ok_or_else(|| "missing --repo <git-repo-dir>".to_owned())?);
    let exec_program = flag_val(args, "--exec-program");
    let exec_args = flag_all(args, "--exec-arg");
    let default_engine = flag_val(args, "--engine").unwrap_or_else(|| "codex".into());
    let verifier_only = has_flag(args, "--verifier-only");
    let mut engine_adapters: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    if !verifier_only {
        if let Some(prog) = exec_program {
            engine_adapters.insert(default_engine.to_ascii_lowercase(), (prog, exec_args));
        }
        // P0-2: Explicit per-engine adapter mapping (`--engine-exec claude=/bin/sh|apply_claude.sh`).
        for spec in flag_all(args, "--engine-exec") {
            let (eng, cmd_spec) = spec
                .split_once('=')
                .ok_or_else(|| format!("invalid --engine-exec {spec:?}; expected ENGINE=PROGRAM[|ARG...]"))?;
            let mut parts = cmd_spec.split('|');
            let prog = parts
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("missing program in --engine-exec {spec:?}"))?
                .to_owned();
            let eargs: Vec<String> = parts.map(str::to_owned).collect();
            engine_adapters.insert(eng.trim().to_ascii_lowercase(), (prog, eargs));
        }
    }
    let can_execute = !verifier_only && !engine_adapters.is_empty();
    let supported_engines: Vec<String> = engine_adapters.keys().cloned().collect();
    let labels = flag_all(args, "--label");
    let models = flag_all(args, "--model");
    // P0-5: Per-engine model bindings (`--engine-model codex=gpt-5.4`).
    let mut engine_models: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for spec in flag_all(args, "--engine-model") {
        let (eng, model) = spec
            .split_once('=')
            .ok_or_else(|| format!("invalid --engine-model {spec:?}; expected ENGINE=MODEL"))?;
        let eng_norm = eng.trim().to_ascii_lowercase();
        let m = model.trim().to_owned();
        if !eng_norm.is_empty() && !m.is_empty() {
            engine_models.entry(eng_norm).or_default().push(m);
        }
    }
    if engine_models.is_empty() && !models.is_empty() {
        for eng in &supported_engines {
            engine_models.insert(eng.clone(), models.clone());
        }
    }
    let requested_iso = flag_val(args, "--isolation")
        .map(|s| parse_isolation(&s))
        .unwrap_or(IsolationLevel::WorkspaceSandbox);

    let id_raw = fs::read_to_string(&id_path).map_err(|e| e.to_string())?;
    let identity: PairedIdentity = serde_json::from_str(&id_raw).map_err(|e| e.to_string())?;
    // P0-3: Honest host isolation probe — never inflates beyond real probed host capability!
    let isolation = probe_platform_isolation(requested_iso, None);
    let baseline_commit = read_repo_head(&repo_dir).ok();

    let caps = RunnerCapabilities {
        os: isolation.os.clone(),
        arch: isolation.arch.clone(),
        toolchains: vec!["git".into()],
        repo_baselines: baseline_commit.into_iter().collect(),
        models,
        isolation_level: isolation.isolation_level,
        free_slots: if can_execute { 2 } else { 0 },
        on_ac_power: true,
        labels,
        residency: None,
        cost_tier: 1,
        verified_platform: isolation.verified_platform,
        arbitrary_cli_allowed: isolation.arbitrary_cli_allowed,
        healthy: true,
        can_execute,
        can_verify: true,
        supported_engines,
        engine_models: engine_models.clone(),
    };

    let device_id = identity.device_id.clone();
    let log_upload_timeout = env::var("WOVRA_VERIFY_LOG_UPLOAD_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
        .unwrap_or_else(|| Duration::from_secs(15));
    let verify_exec_timeout = env::var("WOVRA_VERIFY_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
        .unwrap_or_else(|| Duration::from_secs(300));
    let home_binding = runner_host_binding(&identity).await.map_err(|error| error.to_string())?;
    let configured_host = flag_val(args, "--host-id");
    let configured_generation = flag_val(args, "--binding-generation")
        .map(|value| value.parse::<u64>().map_err(|_| "invalid --binding-generation".to_owned()))
        .transpose()?;
    if configured_host.as_ref().is_some_and(|host| home_binding.as_ref().is_none_or(|b| &b.host_id != host))
        || configured_generation
            .is_some_and(|generation| home_binding.as_ref().is_none_or(|b| b.binding_gen != generation))
    {
        return Err("configured host does not match the Home-issued binding".into());
    }
    let mut cfg = RunnerConfig::new(
        device_id.clone(),
        identity,
        db_path,
        work_dir,
        caps,
        isolation.clone(),
        Arc::new(ProductionGitExecutor { repo_dir: repo_dir.clone(), engine_adapters, engine_models }),
        Arc::new(CliGitVerifier { baseline_repo: Some(repo_dir), log_upload_timeout, verify_exec_timeout }),
    );
    if let Some(binding) = home_binding {
        cfg = cfg.with_host_binding(binding.host_id, binding.binding_gen);
    }
    let trusted_digests = flag_all(args, "--trusted-toolchain-digest");
    if !trusted_digests.is_empty() {
        cfg.trusted_toolchain_digests = trusted_digests;
    }
    cfg.heartbeat_interval = Duration::from_secs(10);

    let handle = RunnerAgent::start(cfg).await.map_err(|e: RunnerError| e.to_string())?;
    let ready_json = serde_json::to_string_pretty(&json!({
        "running": true,
        "device_id": device_id,
        "isolation_level": isolation.isolation_level.as_str(),
        "verified_platform": isolation.verified_platform,
        "arbitrary_cli_allowed": isolation.arbitrary_cli_allowed,
    }))
    .map_err(|e| e.to_string())?;
    if let Some(ready_file) = flag_val(args, "--ready-file") {
        let tmp = format!("{ready_file}.tmp");
        fs::write(&tmp, &ready_json).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &ready_file).map_err(|e| e.to_string())?;
    }
    println!("{ready_json}");
    let _ = std::io::stdout().flush();

    tokio::signal::ctrl_c().await.map_err(|e| e.to_string())?;
    handle.stop().await;
    Ok(())
}

async fn cmd_task_submit(args: &[String]) -> Result<(), String> {
    let admin_id = load_admin_identity(args)?;
    let prompt = flag_val(args, "--prompt").ok_or_else(|| "missing --prompt".to_owned())?;
    let session = flag_val(args, "--session").unwrap_or_else(|| "main".into());
    let needs = flag_all(args, "--need");
    let pinned_runner = flag_val(args, "--pinned-runner");
    let verifier_runner = flag_val(args, "--verifier-runner");
    let engine = flag_val(args, "--engine").unwrap_or_else(|| "codex".into());
    let required_model = flag_val(args, "--model");
    let min_isolation_level = flag_val(args, "--min-isolation").map(|s| parse_isolation(&s));
    let repo_baseline = flag_val(args, "--baseline");
    let allowed_paths = flag_all(args, "--allowed-path");
    let verify_cmd = flag_val(args, "--verify-cmd");
    let spec = M3TaskSubmitSpec {
        task_id: flag_val(args, "--task-id"),
        session,
        prompt,
        needs,
        pinned_runner,
        verifier_runner,
        engine,
        required_model,
        residency: flag_val(args, "--residency"),
        min_isolation_level,
        repo_baseline,
        allowed_paths,
        verify_cmd,
        budget_units: 1,
        retry_safe: false,
        history_access: !has_flag(args, "--no-history-access"),
    };
    let res = admin_submit_m3_task(&admin_id, &spec).await.map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?);
    Ok(())
}

async fn cmd_task_list(args: &[String]) -> Result<(), String> {
    let admin_id = load_admin_identity(args)?;
    let session = flag_val(args, "--session");
    let tasks = admin_list_m3_tasks(&admin_id, session.as_deref()).await.map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string_pretty(&json!({ "tasks": tasks })).map_err(|e| e.to_string())?);
    Ok(())
}

async fn cmd_task_merge(args: &[String]) -> Result<(), String> {
    let admin_id = load_admin_identity(args)?;
    let repo = PathBuf::from(flag_val(args, "--repo").ok_or_else(|| "missing --repo".to_owned())?);
    let task_id = flag_val(args, "--task-id").ok_or_else(|| "missing --task-id".to_owned())?;
    let target_branch = flag_val(args, "--target-branch").unwrap_or_else(|| "main".into());
    let expected_head =
        flag_val(args, "--expected-head").ok_or_else(|| "missing --expected-head".to_owned())?;
    if !is_immutable_git_oid(&expected_head) {
        return Err(format!(
            "--expected-head '{expected_head}' must be a full immutable 40/64-char hex commit OID"
        ));
    }
    let publish_branch = flag_val(args, "--publish-branch").unwrap_or_else(|| format!("wovra/m3-{task_id}"));

    let tasks = admin_list_m3_tasks(&admin_id, None).await.map_err(|e| e.to_string())?;
    let task = tasks
        .into_iter()
        .find(|t| t.task_id == task_id)
        .ok_or_else(|| format!("task {task_id} not found on Home"))?;
    if task.state != "succeeded" || task.verification_status != "verified" {
        return Err(format!(
            "task {task_id} is not independently verified (state={}, verification_status={})",
            task.state, task.verification_status
        ));
    }
    let manifest =
        task.artifact_manifest.ok_or_else(|| format!("task {task_id} has no artifact_manifest"))?;
    let bundle_sha = manifest
        .get("bundle_or_patch_object")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "artifact_manifest missing bundle_or_patch_object".to_owned())?;
    let candidate_sha = manifest
        .get("result_commit_or_patch")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "artifact_manifest missing result_commit_or_patch".to_owned())?;
    let handoff_kind = manifest.get("handoff_kind").and_then(|v| v.as_str()).unwrap_or("git_bundle");
    let staging = tempfile::tempdir().map_err(|e| e.to_string())?;
    let artifact_bytes = download_artifact_bytes(&admin_id, &task.session, bundle_sha, staging.path())
        .await
        .map_err(|e| e.to_string())?;
    let commit = if handoff_kind == "restricted_snapshot" {
        let pl = admin_get_task_payload(&admin_id, &task_id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("missing frozen task payload for restricted_snapshot task {task_id}"))?;
        let write_paths = pl.write_paths().to_vec();
        let frozen_baseline = pl
            .baseline_commit
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| format!("frozen task payload missing baseline_commit for task {task_id}"))?;
        let manifest_baseline = manifest
            .get("baseline_commit")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "artifact_manifest missing baseline_commit".to_owned())?;
        safe_cas_publish_restricted_snapshot(
            &repo,
            &target_branch,
            &publish_branch,
            &expected_head,
            &frozen_baseline,
            manifest_baseline,
            candidate_sha,
            &write_paths,
            &format!("wovra(m3-restricted): {task_id}"),
            &artifact_bytes,
        )
        .map_err(|e| e.to_string())?
    } else {
        safe_cas_publish_bundle(
            &repo,
            &target_branch,
            &publish_branch,
            &expected_head,
            candidate_sha,
            &artifact_bytes,
        )
        .map_err(|e| e.to_string())?
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "merged": true,
            "task_id": task_id,
            "publish_ref": format!("refs/heads/{publish_branch}"),
            "commit": commit,
            "bundle_sha256": bundle_sha,
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_backup_create(args: &[String]) -> Result<(), String> {
    let home_dir =
        PathBuf::from(flag_val(args, "--home-dir").ok_or_else(|| "missing --home-dir".to_owned())?);
    let out_path = PathBuf::from(flag_val(args, "--out").ok_or_else(|| "missing --out".to_owned())?);
    let passphrase = read_passphrase(args)?;
    let db = HomeDb::open(&home_dir, Durability::Full).map_err(|e| e.to_string())?;
    let summary = create_encrypted_backup(&db, &out_path, &passphrase).map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?);
    Ok(())
}

fn cmd_backup_verify(args: &[String]) -> Result<(), String> {
    let backup = PathBuf::from(flag_val(args, "--backup").ok_or_else(|| "missing --backup".to_owned())?);
    let passphrase = read_passphrase(args)?;
    let summary = verify_encrypted_backup(&backup, &passphrase).map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?);
    Ok(())
}

fn cmd_backup_restore(args: &[String]) -> Result<(), String> {
    let backup = PathBuf::from(flag_val(args, "--backup").ok_or_else(|| "missing --backup".to_owned())?);
    let target = PathBuf::from(flag_val(args, "--target").ok_or_else(|| "missing --target".to_owned())?);
    let new_home_id = flag_val(args, "--new-home-id").ok_or_else(|| "missing --new-home-id".to_owned())?;
    let passphrase = read_passphrase(args)?;
    let wall_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let now = wovra_core::Now { mono_ms: 0, wall_ms };
    let (_db, _dec, summary) = restore_encrypted_backup(&backup, &passphrase, &target, &new_home_id, now)
        .map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?);
    Ok(())
}

fn cmd_drills_run(args: &[String]) -> Result<(), String> {
    let iterations: usize = flag_val(args, "--iterations").and_then(|s| s.parse().ok()).unwrap_or(100);
    let report = run_all_drills(iterations);
    println!("{}", serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?);
    if report.ok { Ok(()) } else { Err("one or more fault drills failed".into()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wovra_net::ResultKindSpec;

    fn payload(allowed: &[&str], policy: Option<WritePolicySpec>) -> M3TaskPayload {
        M3TaskPayload {
            task_id: "t1".into(),
            session: "main".into(),
            prompt: "p".into(),
            engine: "codex".into(),
            required_model: None,
            baseline_commit: Some("a".repeat(40)),
            min_isolation_level: IsolationLevel::Worktree,
            allowed_paths: allowed.iter().map(|p| (*p).to_owned()).collect(),
            verify_cmd: Some("true".into()),
            history_access: true,
            schema_version: policy.is_some().then_some(2),
            required_capabilities: policy.iter().map(|_| "task_kind_v1".into()).collect(),
            task_kind: policy.is_some().then_some(TaskKindSpec::CodeEdit),
            result_kind: policy.is_some().then_some(ResultKindSpec::GitArtifact),
            write_policy: policy,
        }
    }
    fn subset(paths: &[&str], read: &[&str]) -> Option<WritePolicySpec> {
        Some(WritePolicySpec::WriteSubset {
            allowed_paths: paths.iter().map(|p| (*p).to_owned()).collect(),
            allowed_read_paths: read.iter().map(|p| (*p).to_owned()).collect(),
        })
    }
    fn refusal(p: &M3TaskPayload) -> String {
        resolve_edit_paths(Some(p)).unwrap_err().to_string()
    }

    #[test]
    fn an_empty_write_subset_is_refused_not_widened() {
        let mut restricted = payload(&[], None);
        restricted.history_access = false;
        for p in [
            payload(&[], None),
            restricted,
            payload(&[], subset(&[], &[])),
            payload(&[], subset(&[], &["src"])),
            payload(&["a.txt"], subset(&[], &[])),
        ] {
            assert!(refusal(&p).contains(ERR_EMPTY_WRITE_SUBSET), "{p:?}");
        }
        assert!(resolve_edit_paths(None).unwrap_err().to_string().contains(ERR_EMPTY_WRITE_SUBSET));
    }

    #[test]
    fn named_paths_are_kept_exactly() {
        assert_eq!(
            resolve_edit_paths(Some(&payload(&["a.txt", "b/c.rs"], None))).unwrap(),
            ["a.txt", "b/c.rs"]
        );
        assert_eq!(
            resolve_edit_paths(Some(&payload(&["b/c.rs"], subset(&["b/c.rs"], &[])))).unwrap(),
            ["b/c.rs"]
        );
    }

    #[test]
    fn policies_this_executor_cannot_keep_are_refused() {
        let read_only = Some(WritePolicySpec::ReadOnlySnapshot { allowed_read_paths: vec![] });
        for policy in [Some(WritePolicySpec::DenyAll {}), read_only.clone()] {
            assert!(refusal(&payload(&[], policy)).contains("ERR_WRITE_POLICY_FORBIDS_EDITS"));
        }
        assert!(refusal(&payload(&["../x"], subset(&["../x"], &[]))).contains("ERR_UNSAFE_PATH"));
        assert!(refusal(&payload(&["b"], subset(&["a"], &[]))).contains("ERR_WRITE_POLICY_MISMATCH"));
        assert!(refusal(&payload(&["a"], subset(&["a"], &["docs"]))).contains("ERR_READ_LIMIT_UNSUPPORTED"));
        let mut plan = payload(&[], read_only);
        plan.task_kind = Some(TaskKindSpec::LeadPlan);
        plan.result_kind = Some(ResultKindSpec::StructuredLeadOutcome);
        assert!(refusal(&plan).contains("ERR_TASK_KIND_UNSUPPORTED"));
        let mut partial = payload(&["a"], subset(&["a"], &[]));
        partial.result_kind = None;
        assert!(refusal(&partial).contains("ERR_INCOMPLETE_TASK_TRIPLE"));
    }

    /// The whole executor, with an engine that would leave a trace if it were started.
    #[tokio::test]
    async fn the_executor_starts_nothing_for_an_empty_write_subset() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("started");
        let executor = ProductionGitExecutor {
            repo_dir: dir.path().to_owned(),
            engine_adapters: BTreeMap::from([(
                "codex".to_owned(),
                ("touch".to_owned(), vec![marker.display().to_string()]),
            )]),
            engine_models: BTreeMap::new(),
        };
        let mut isolation = probe_platform_isolation(IsolationLevel::Worktree, None);
        isolation.verified_platform = true;
        isolation.arbitrary_cli_allowed = true;
        for policy in [None, subset(&[], &[]), Some(WritePolicySpec::DenyAll {})] {
            let (_cancel, cancel_rx) = tokio::sync::watch::channel(false);
            let (_deadline, stop_deadline_rx) = tokio::sync::watch::channel(None);
            let (chunk_tx, mut chunks) = tokio::sync::mpsc::unbounded_channel();
            let result = executor
                .execute(TaskExecutionContext {
                    task_id: "t1".into(),
                    attempt_id: "a1".into(),
                    session: "main".into(),
                    prompt: "p".into(),
                    input_digest: String::new(),
                    base_commit: "a".repeat(40),
                    payload: Some(payload(&[], policy.clone())),
                    work_dir: dir.path().join("work"),
                    identity: identity(),
                    isolation: isolation.clone(),
                    cancel_rx,
                    stop_deadline_rx,
                    chunk_tx,
                    external_effects: None,
                })
                .await;
            let error = result.map(|_| ()).unwrap_err().to_string();
            let expected = match policy {
                Some(WritePolicySpec::DenyAll {}) => "ERR_WRITE_POLICY_FORBIDS_EDITS",
                _ => ERR_EMPTY_WRITE_SUBSET,
            };
            assert!(error.contains(expected), "{error}");
            assert!(chunks.try_recv().is_err() && !marker.exists(), "something was started");
        }
    }

    fn identity() -> PairedIdentity {
        PairedIdentity {
            workspace: "w1".into(),
            device_id: "r1".into(),
            home_cert_pem: String::new(),
            client_cert_pem: String::new(),
            client_key_pem: String::new(),
            sync_addr: String::new(),
            home_cert_fp: String::new(),
            relay: None,
        }
    }

    /// Round-2 P0 #2 & P1 #6: Verify `CliGitVerifier` runs BOTH restricted snapshot AND Git bundle
    /// verification commands with exact `cwd == claimed_nonce_dir` (keeping staging outside!), AND
    /// halts its real log upload immediately when the live `ClockJumpMonitor` freeze gate closes!
    #[cfg(unix)]
    #[tokio::test]
    async fn cli_verifier_runs_in_claimed_nonce_dir_and_freezes_upload_on_clock_jump() {
        use wovra_core::home::Role;
        use wovra_net::{VerificationTrustLevel, pair_finish};
        use wovra_runner::{
            agent::FreshWorkdir, create_git_bundle_from_worktree_scoped, create_restricted_snapshot,
            upload_artifact_bytes,
        };

        let iso = probe_platform_isolation(IsolationLevel::WorkspaceSandbox, None);
        if !iso.verified_platform {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let srv =
            HomeServer::start(HomeServerConfig::local(dir.path().join("home"), "ws-cli-ver")).await.unwrap();
        let invite = srv.runtime().create_invite(Some(120)).unwrap();
        let pairing = pair_begin(&invite.qr_payload, "cli-ver").await.unwrap();
        srv.runtime()
            .approve_pairing(
                &pairing.pairing_id,
                &pairing.short_code,
                Some("cli-ver"),
                vec![Role::Read, Role::Execute],
                SessionAccessSpec::All,
            )
            .unwrap();
        let id = pair_finish(&pairing).await.unwrap();

        // Build baseline git repo with a verify script that prints `pwd`.
        let repo = dir.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let run_git = |args: &[&str]| {
            let out = git_safe(&repo).args(args).output().unwrap();
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        run_git(&["init", "-q", "-b", "main"]);
        fs::write(repo.join("check.sh"), "#!/bin/sh\npwd\n").unwrap();
        run_git(&["add", "-A"]);
        run_git(&["commit", "-q", "-m", "init"]);
        let baseline = run_git(&["rev-parse", "HEAD"]);

        let verifier = CliGitVerifier {
            baseline_repo: Some(repo.clone()),
            log_upload_timeout: Duration::from_secs(10),
            verify_exec_timeout: Duration::from_secs(15),
        };

        // 1. Restricted snapshot verification executes with exact `cwd == claimed_nonce_dir`!
        let snap_src = dir.path().join("snap-src");
        fs::create_dir_all(&snap_src).unwrap();
        fs::write(snap_src.join("check.sh"), "#!/bin/sh\npwd\n").unwrap();
        let snap = create_restricted_snapshot(&snap_src, &["check.sh".into()]).unwrap();
        let snap_obj = upload_artifact_bytes(&id, "main", &snap.bytes).await.unwrap();
        let snap_fresh = FreshWorkdir::claim_nonce(dir.path(), "cli-snap-nonce-0001").unwrap();
        let snap_dir = snap_fresh.path().to_owned();
        let (_c_tx, c_rx) = tokio::sync::watch::channel(false);
        let out_snap = verifier
            .verify(TaskVerificationContext {
                uses_job_objects: false,
                task_id: "t-snap".into(),
                attempt_id: "t-snap/a1".into(),
                rev: 1,
                assignment_id: "va-snap".into(),
                session: "main".into(),
                executor_device_id: "exec-1".into(),
                manifest_digest: "0".repeat(64),
                manifest: ArtifactManifest {
                    task_id: "t-snap".into(),
                    attempt_id: "t-snap/a1".into(),
                    baseline_commit: baseline.clone(),
                    result_commit_or_patch: snap.sha256.clone(),
                    toolchain: "git".into(),
                    test_cmd: "sh check.sh".into(),
                    test_exit_code: 0,
                    log_object: String::new(),
                    bundle_or_patch_object: snap_obj,
                    omitted_items: vec![],
                    handoff_kind: HandoffKind::RestrictedSnapshot,
                },
                expected_baseline_commit: Some(baseline.clone()),
                expected_verify_cmd: Some("sh check.sh".into()),
                expected_allowed_paths: vec!["check.sh".into()],
                expected_history_access: false,
                verification_trust: VerificationTrustLevel::SelfVerifiedSingleHost,
                verifier_workdir_nonce: Some("cli-snap-nonce-0001".into()),
                upstream_execution_nonces: vec!["exec-nonce-0000001".into()],
                work_dir: snap_dir.clone(),
                identity: id.clone(),
                isolation: iso.clone(),
                cancel_rx: c_rx.clone(),
            })
            .await
            .unwrap();
        assert!(out_snap.passed, "{}", out_snap.summary);
        let log_obj = out_snap.log_object.unwrap();
        let log_bytes =
            download_artifact_bytes(&id, "main", &log_obj, &dir.path().join("dl1")).await.unwrap();
        assert_eq!(
            String::from_utf8_lossy(&log_bytes).trim(),
            snap_dir.display().to_string(),
            "CLI restricted snapshot verifier must execute directly inside claimed nonce dir"
        );
        assert!(!snap_dir.join("verify-staging").exists());
        assert!(!snap_dir.join("verify-pending-uploads").exists());
        drop(snap_fresh);

        // 2. Git bundle verification executes with exact `cwd == claimed_nonce_dir`!
        let handoff = create_git_bundle_from_worktree_scoped(
            &repo,
            &baseline,
            "t-git-a1",
            "change check.sh",
            Some(&["check.sh".into()]),
            |iso_dir| {
                fs::write(iso_dir.join("check.sh"), "#!/bin/sh\npwd\n")?;
                Ok(())
            },
        )
        .unwrap();
        let bundle_obj = upload_artifact_bytes(&id, "main", &handoff.bundle_bytes).await.unwrap();
        let git_fresh = FreshWorkdir::claim_nonce(dir.path(), "cli-git-nonce-0002").unwrap();
        let git_dir = git_fresh.path().to_owned();
        let out_git = verifier
            .verify(TaskVerificationContext {
                uses_job_objects: false,
                task_id: "t-git".into(),
                attempt_id: "t-git/a1".into(),
                rev: 1,
                assignment_id: "va-git".into(),
                session: "main".into(),
                executor_device_id: "exec-1".into(),
                manifest_digest: "0".repeat(64),
                manifest: ArtifactManifest {
                    task_id: "t-git".into(),
                    attempt_id: "t-git/a1".into(),
                    baseline_commit: baseline.clone(),
                    result_commit_or_patch: handoff.result_commit.clone(),
                    toolchain: "git".into(),
                    test_cmd: "sh check.sh".into(),
                    test_exit_code: 0,
                    log_object: String::new(),
                    bundle_or_patch_object: bundle_obj.clone(),
                    omitted_items: vec![],
                    handoff_kind: HandoffKind::GitBundle,
                },
                expected_baseline_commit: Some(baseline.clone()),
                expected_verify_cmd: Some("sh check.sh".into()),
                expected_allowed_paths: vec!["check.sh".into()],
                expected_history_access: true,
                verification_trust: VerificationTrustLevel::SelfVerifiedSingleHost,
                verifier_workdir_nonce: Some("cli-git-nonce-0002".into()),
                upstream_execution_nonces: vec!["exec-nonce-0000001".into()],
                work_dir: git_dir.clone(),
                identity: id.clone(),
                isolation: iso.clone(),
                cancel_rx: c_rx.clone(),
            })
            .await
            .unwrap();
        assert!(out_git.passed, "{}", out_git.summary);
        let log_bytes =
            download_artifact_bytes(&id, "main", &out_git.log_object.unwrap(), &dir.path().join("dl2"))
                .await
                .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&log_bytes).trim(),
            git_dir.display().to_string(),
            "CLI git bundle verifier must execute directly inside claimed nonce dir"
        );
        assert!(!git_dir.join("incoming.bundle").exists());
        drop(git_fresh);

        // 3. Round-2 P1 #6: Closing the live `ClockJumpMonitor` freeze gate halts CLI log/artifact
        //    upload immediately and resumes cleanly ONLY after thaw!
        let freeze_iso = iso.clone();
        freeze_iso.freeze.freeze();
        let (_dl_tx, dl_rx) = tokio::sync::watch::channel(Some(Instant::now() + Duration::from_secs(10)));
        let up_id = id.clone();
        let up_pending = dir.path().join("cli-freeze-pending");
        let up_gate = freeze_iso.freeze.clone();
        let upload_task = tokio::spawn(async move {
            upload_artifact_with_resume_retry(
                &up_id,
                "main",
                b"cli-verify-log-payload",
                &up_pending,
                "verify-log",
                &c_rx,
                &dl_rx,
                &up_gate,
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!upload_task.is_finished(), "CLI upload must stay halted while freeze gate is closed");
        freeze_iso.freeze.release();
        let uploaded =
            tokio::time::timeout(Duration::from_secs(5), upload_task).await.unwrap().unwrap().unwrap();
        assert_eq!(uploaded.len(), 64);

        srv.stop().await;
    }
}
