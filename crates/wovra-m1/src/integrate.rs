//! Single integrator: verify one immutable candidate, then merge exactly that candidate.
//!
//! Verification and approval are separate steps. Approval never rebuilds anything: it must
//! quote the candidate, target and test digest shown to the user. A candidate without a
//! passed combo test or without a complete diff cannot be approved at all.
//!
//! Beginning a verification revokes the approval of the previous one in the same transaction.
//! However the new run ends, only its own stored success can be approved afterwards.
//!
//! The result is always published as the new branch `wovra/<graph id>`, created only if no
//! such branch exists. A branch the user already has is never moved; if one was named as the
//! target, the published candidate is handed off and the user takes it over with their own
//! Git. A ledger row written beforehand lets startup settle an interrupted publication, and
//! only a definite answer from Git ends that row.

use crate::{
    binding,
    codex::{MAX_LOG_BYTES, redact},
    engine::M1Engine,
    error::{ErrorCode, M1Error, Result, fail},
    git_iso::{
        BranchState, Composition, GraphRepo, IntegrationOutcome, MANAGED_PREFIX, SourceRepo, zero_oid,
    },
    graph::{ApprovalBinding, GraphStatus, IntegrationRecord, TaskGraph},
    isolation::{CommandOutput, ISOLATION_LABEL, Isolated},
    memory,
    sandbox::RelPath,
    scheduler::{StoredDiff, candidates},
    store::{self, MergeIntent, NewMerge},
    supervisor::Limits,
    util::sha256_hex,
    workdir::{WorkRoot, WorkdirKind},
};
use serde_json::json;
use std::{
    path::Path,
    sync::{Arc, Mutex, PoisonError},
};

fn record(g: &TaskGraph, outcome: IntegrationOutcome) -> IntegrationRecord {
    IntegrationRecord {
        outcome,
        version: g.version,
        generation: g.integration_generation,
        running_in: None,
        candidate_sha: None,
        expected_target_sha: None,
        test_digest: None,
        merged_nodes: vec![],
        tests_run: false,
        message: String::new(),
        test_output: String::new(),
        diff_total_bytes: 0,
        diff_complete: true,
    }
}

/// Commits the approval to what was run, where, what it printed, and in which verification.
fn test_digest(generation: u64, candidate: &str, command: &str, out: &CommandOutput) -> String {
    let body = json!({
        "generation": generation,
        "candidate_sha": candidate,
        "command": command,
        "isolation": ISOLATION_LABEL,
        "exit_code": out.exit_code,
        "output_sha256": sha256_hex(format!("{}\0{}", out.stdout, out.stderr).as_bytes()),
    });
    sha256_hex(body.to_string().as_bytes())
}

impl M1Engine {
    fn repo_lock(&self, key: &str) -> Arc<Mutex<()>> {
        Arc::clone(
            self.repo_locks.lock().unwrap_or_else(PoisonError::into_inner).entry(key.into()).or_default(),
        )
    }

    /// `approve == false` builds and tests a candidate. `approve == true` publishes the
    /// candidate named by `binding`, which must match the stored one in all three parts. While
    /// an earlier publication is unsettled, either call first tries to settle it.
    pub fn integrate_graph(
        &self,
        graph_id: &str,
        approve: bool,
        binding: Option<&ApprovalBinding>,
    ) -> Result<(TaskGraph, IntegrationOutcome)> {
        // P0-2: Atomically check `!draining_for_update` and register this in-flight
        // integration/merge under the SAME drain lock before clearing old records, composing
        // candidates, running combo tests, writing merge intents, or publishing!
        let _in_flight = self.begin_in_flight_integration(graph_id, approve)?;
        let g = self.get_graph(graph_id)?;
        binding::require(&self.db(), &g)?;
        if g.status != GraphStatus::Merging {
            g.check_integrable()?;
        }
        let source = self.source(&g)?;
        let lock = self.repo_lock(&source.identity().common_dir);
        let _serial = lock.lock().unwrap_or_else(PoisonError::into_inner);
        // Read again: another integration may have finished while this one waited.
        let g = self.get_graph(graph_id)?;
        let graph = if g.status == GraphStatus::Merging {
            self.settle_pending(&g, &source)?
        } else {
            g.check_integrable()?;
            if approve { self.approve(&g, &source, binding)? } else { self.verify(&g, &source)? }
        };
        let outcome = graph.integration.as_ref().map(|r| r.outcome.clone());
        let outcome =
            outcome.ok_or_else(|| M1Error::new(ErrorCode::Internal, "integration left no record"))?;
        Ok((graph, outcome))
    }

    /// Whether the branch the work was based on, or the name to publish under, changed.
    fn target_moved(&self, g: &TaskGraph, source: &SourceRepo) -> Result<Option<IntegrationOutcome>> {
        let absent = zero_oid(&g.base_commit);
        for (branch, expected) in
            [(&g.target_branch, g.expected_target()), (&g.publish_branch(), absent.clone())]
        {
            let actual = match source.branch(branch)? {
                BranchState::At(sha) => sha,
                BranchState::Missing => absent.clone(),
            };
            if actual != expected {
                return Ok(Some(IntegrationOutcome::BaseMoved { expected, actual }));
            }
        }
        Ok(None)
    }

    /// From here on nothing can be approved until this verification has stored its success.
    fn begin_verification(&self, graph_id: &str) -> Result<TaskGraph> {
        let (graph, ()) = store::mutate(&mut self.db(), graph_id, |tx, g| {
            binding::require(tx, g)?;
            g.check_integrable()?;
            g.integration_generation += 1;
            if let Some(old) = g.integration.take().and_then(|r| r.candidate_sha) {
                store::delete_artifact(tx, &g.id, &old)?;
            }
            g.last_error = None;
            g.refresh_status();
            Ok(())
        })?;
        Ok(graph)
    }

    fn verify(&self, g: &TaskGraph, source: &SourceRepo) -> Result<TaskGraph> {
        let g = self.begin_verification(&g.id)?;
        let result = self.verify_candidate(&g, source);
        if let Err(e) = &result {
            // The error itself still reaches the caller if this cannot be stored.
            let _ = store::mutate(&mut self.db(), &g.id, |_, now| {
                if now.integration_generation == g.integration_generation {
                    if let Some(r) = &mut now.integration {
                        r.running_in = None;
                    }
                    // After a conflict a newer decision about the graph speaks for itself.
                    if e.code() != ErrorCode::VersionConflict {
                        now.last_error = Some(e.to_string());
                    }
                }
                Ok(())
            });
        }
        result
    }

    fn verify_candidate(&self, g: &TaskGraph, source: &SourceRepo) -> Result<TaskGraph> {
        let empty = StoredDiff::default;
        // A test run that a crash interrupted must have ended before the next one starts.
        let earlier = self.work.active(&self.db(), WorkdirKind::Integration)?;
        for (id, _) in earlier.into_iter().filter(|(_, graph)| *graph == g.id) {
            self.stop_leftover(&id)?;
            self.reclaim(&id)?;
        }
        let nodes = candidates(g, |_| true);
        if nodes.is_empty() {
            let nothing = record(g, IntegrationOutcome::NothingToMerge);
            return self.store_record(g, GraphStatus::ReadyToIntegrate, nothing, &empty());
        }
        if let Some(moved) = self.target_moved(g, source)? {
            return self.store_record(g, GraphStatus::Conflict, record(g, moved), &empty());
        }

        let repo = self.graph_repo(g)?;
        self.fire_integrate_stage_hook("compose");
        let candidate = match repo.compose(&g.base_commit, &nodes)? {
            Composition::Clean(c) => c,
            Composition::Conflict { node_id, files, message } => {
                let mut r = record(
                    g,
                    IntegrationOutcome::TextConflict {
                        node_id,
                        conflicting_files: files,
                        message: message.clone(),
                    },
                );
                r.message = message;
                return self.store_record(g, GraphStatus::Conflict, r, &empty());
            }
        };
        repo.pin("integration", &candidate)?;
        let tree = repo.tree_of(&candidate)?;
        let diff = self.read_diff(&repo, &g.base_commit, &candidate)?;
        let merged_nodes: Vec<String> = nodes.iter().map(|n| n.node_id.clone()).collect();

        // Not tested is not the same as passed: no digest, nothing to bind an approval to.
        let unverified = |message: &str| IntegrationRecord {
            candidate_sha: Some(candidate.clone()),
            expected_target_sha: Some(g.expected_target()),
            merged_nodes: merged_nodes.clone(),
            message: message.into(),
            ..record(
                g,
                IntegrationOutcome::Unverified {
                    candidate_sha: candidate.clone(),
                    merged_nodes: merged_nodes.clone(),
                },
            )
        };
        let Some(command) = g.combo_test_cmd.as_deref() else {
            let why = "no combo test is configured, so this candidate cannot be approved; set combo_test_cmd in \
                       .wovra/verify.json or for the task and create it again";
            return self.store_record(g, GraphStatus::ReadyToIntegrate, unverified(why), &diff);
        };
        // What remains if the test never reports back, for whatever reason.
        let open = IntegrationRecord {
            running_in: Some(self.instance.clone()),
            ..unverified("the combo test of this candidate did not finish; verify it again")
        };
        let seen = self.store_record(g, GraphStatus::ReadyToIntegrate, open, &diff)?;
        let output = self.run_combo_test(g, &repo, &candidate, command)?;
        // The tests ran on a copy, but the approval depends on this object: check it again.
        if repo.pinned("integration")?.as_deref() != Some(&candidate) || repo.tree_of(&candidate)? != tree {
            return fail(ErrorCode::VersionConflict, "the candidate changed while it was being tested");
        }

        let (status, outcome, message) = if output.exit_code == 0 {
            let (candidate_sha, merged_nodes) = (candidate.clone(), merged_nodes.clone());
            let message = if diff.complete || diff.total == 0 {
                String::new()
            } else {
                format!("the diff has {} bytes, too many to be reviewed; it cannot be approved", diff.total)
            };
            (
                GraphStatus::ReadyToIntegrate,
                IntegrationOutcome::VerifiedCandidate { candidate_sha, merged_nodes },
                message,
            )
        } else {
            let exit_code = output.exit_code;
            let outcome = IntegrationOutcome::SemanticConflict { command: command.into(), exit_code };
            (GraphStatus::Conflict, outcome, format!("combo test exited with {exit_code}"))
        };
        let r = IntegrationRecord {
            test_digest: Some(test_digest(g.integration_generation, &candidate, command, &output)),
            candidate_sha: Some(candidate),
            expected_target_sha: Some(g.expected_target()),
            merged_nodes,
            tests_run: true,
            message,
            test_output: redact(&format!("{}{}", output.stdout, output.stderr), &[]),
            ..record(g, outcome)
        };
        self.store_record(&seen, status, r, &diff)
    }

    fn run_combo_test(
        &self,
        g: &TaskGraph,
        repo: &GraphRepo,
        candidate: &str,
        command: &str,
    ) -> Result<CommandOutput> {
        let dir = self.work.create(&self.db(), WorkdirKind::Integration, &g.id)?;
        let running = self.enlist(&dir.id);
        let result = (|| {
            let (work, scratch) = (dir.path.join("work"), dir.path.join("scratch"));
            for d in [&work, &scratch] {
                crate::util::create_private_dir(d)?;
            }
            repo.materialize(candidate, &work, &dir.path.join("git"), &[RelPath::parse(".")?])?;
            let test = Isolated {
                work: &work,
                scratch: &scratch,
                denied: &dir.path.join("git"),
                tag: &dir.id,
                limits: Limits::new(self.limits.verify_timeout, MAX_LOG_BYTES, MAX_LOG_BYTES),
                cancel: running.cancel(),
            };
            test.run(command, &mut |child| self.register(&dir.id, child, None))
        })();
        // The directory stays registered and in place while a process may still use it.
        self.confirm_ended(&dir.id)?;
        if !matches!(&result, Err(e) if e.code() == ErrorCode::ProcessUnconfirmed) {
            self.reclaim(&dir.id)?;
        }
        result
    }

    /// Stores a verification result unless the graph changed since `seen` was read.
    fn store_record(
        &self,
        seen: &TaskGraph,
        status: GraphStatus,
        mut r: IntegrationRecord,
        diff: &StoredDiff,
    ) -> Result<TaskGraph> {
        r.diff_total_bytes = diff.total;
        r.diff_complete = diff.complete || diff.total == 0;
        let (graph, ()) = store::mutate(&mut self.db(), &seen.id, |tx, g| {
            binding::require(tx, g)?;
            if g.version != seen.version {
                return fail(
                    ErrorCode::VersionConflict,
                    "the graph changed during verification; verify again",
                );
            }
            g.status = status;
            g.last_error = None;
            if let Some(candidate) = &r.candidate_sha {
                store::put_artifact(tx, &g.id, candidate, &diff.clone().into())?;
            }
            g.integration = Some(r);
            Ok(())
        })?;
        Ok(graph)
    }

    fn approve(
        &self,
        g: &TaskGraph,
        source: &SourceRepo,
        binding: Option<&ApprovalBinding>,
    ) -> Result<TaskGraph> {
        if let Some(r) = &g.integration {
            let passed = matches!(
                r.outcome,
                IntegrationOutcome::VerifiedCandidate { .. } | IntegrationOutcome::TargetCheckedOut { .. }
            );
            if matches!(r.outcome, IntegrationOutcome::Unverified { .. }) || (passed && !r.tests_run) {
                let why = if r.message.is_empty() {
                    "no combo test was run for this candidate"
                } else {
                    &r.message
                };
                return self.refuse_approval(g, ErrorCode::ComboTestRequired, why);
            }
            if passed && !r.diff_complete {
                let why = "the complete diff cannot be shown, so it cannot have been reviewed";
                return self.refuse_approval(g, ErrorCode::DiffIncomplete, why);
            }
        }
        let own = g.integration.as_ref().filter(|r| r.generation == g.integration_generation);
        let pending = own.and_then(IntegrationRecord::pending_approval);
        let mismatch = ErrorCode::ApprovalBindingMismatch;
        let bound = match (pending, binding) {
            (Some(p), Some(b)) if p == *b => p,
            (None, _) => {
                return self.refuse_approval(g, mismatch, "there is no verified candidate to approve");
            }
            (_, None) => return self.refuse_approval(g, mismatch, "the approval names no candidate"),
            _ => {
                return self.refuse_approval(
                    g,
                    mismatch,
                    "the approval does not match the verified candidate",
                );
            }
        };
        let repo = self.graph_repo(g)?;
        if !repo.has_commit(&bound.candidate_sha)? {
            return fail(
                ErrorCode::UpstreamUnavailable,
                "the verified candidate is no longer available; verify again",
            );
        }
        let set_outcome = |outcome: IntegrationOutcome, status: GraphStatus| {
            store::mutate(&mut self.db(), &g.id, |tx, g| {
                binding::require(tx, g)?;
                g.status = status;
                if let Some(r) = &mut g.integration {
                    r.outcome = outcome;
                }
                Ok(())
            })
            .map(|(g, ())| g)
        };
        let branch = g.publish_branch();
        if let Some(paused) = source.publish_blocked(&branch)? {
            return set_outcome(paused, GraphStatus::ReadyToIntegrate);
        }
        if let Some(moved) = self.target_moved(g, source)? {
            return set_outcome(moved, GraphStatus::Conflict);
        }

        self.fire_integrate_stage_hook("before_merge_intent");
        let intent = MergeIntent {
            id: 0,
            graph_id: g.id.clone(),
            repo_key: g.repo.id(),
            target_ref: format!("refs/heads/{branch}"),
            expected: zero_oid(&g.base_commit),
            candidate: bound.candidate_sha,
        };
        let (_, id) = store::mutate(&mut self.db(), &g.id, |tx, now| {
            binding::require(tx, now)?;
            if now.version != g.version {
                return fail(
                    ErrorCode::VersionConflict,
                    "the graph changed before the merge; review it again",
                );
            }
            now.status = GraphStatus::Merging;
            let target = format!("{}@{}", intent.target_ref, intent.candidate);
            memory::audit(tx, "user", "merge_approve", &target, true, "approved")?;
            store::begin_merge(
                tx,
                &NewMerge {
                    graph_id: &intent.graph_id,
                    repo_key: &intent.repo_key,
                    target_ref: &intent.target_ref,
                    base: &g.base_commit,
                    expected: &intent.expected,
                    candidate: &intent.candidate,
                    test_digest: &bound.test_digest,
                },
            )
        })?;
        let published = self.with_scratch(&g.id, |scratch| {
            source.publish(&repo, &branch, &g.base_commit, &intent.candidate, scratch)
        });
        // Whatever Git reported, the branch itself decides how the ledger row ends.
        let graph = self.settle_merge(&MergeIntent { id, ..intent }, source)?;
        match published {
            // Refused for a reason the graph does not show, such as a full disk.
            Err(e) if graph.status == GraphStatus::ReadyToIntegrate => Err(e),
            _ => Ok(graph),
        }
    }

    /// Runs `f` with an empty directory that is removed afterwards, after a crash at startup.
    fn with_scratch<T>(&self, graph_id: &str, f: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
        let dir = self.work.create(&self.db(), WorkdirKind::Integration, graph_id)?;
        let result = f(&dir.path);
        self.reclaim(&dir.id)?;
        result
    }

    fn refuse_approval<T>(&self, g: &TaskGraph, code: ErrorCode, why: &str) -> Result<T> {
        memory::audit(&self.db(), "user", "merge_approve", &g.id, false, code.as_str())?;
        fail(code, why)
    }

    /// Ends a ledger row by looking at the published branch. If Git cannot give a definite
    /// answer, or what was published is not intact, the row stays pending and the graph says
    /// why. Its private repository, then the only good copy, is kept.
    fn settle_merge(&self, m: &MergeIntent, source: &SourceRepo) -> Result<TaskGraph> {
        let settled = self.try_settle(m, source);
        if let Err(e) = &settled {
            let note = M1Error::new(e.code(), format!("merge result is unknown: {}", e.message()));
            self.note_error(&m.graph_id, &note)?;
        }
        let graph = settled?;
        self.clean_up(false)?;
        Ok(graph)
    }

    fn try_settle(&self, m: &MergeIntent, source: &SourceRepo) -> Result<TaskGraph> {
        if m.repo_key != source.identity().id() {
            return fail(ErrorCode::RepoIdentityMismatch, "the merge was approved for another repository");
        }
        let Some(branch) = m.target_ref.strip_prefix("refs/heads/").filter(|b| b.starts_with(MANAGED_PREFIX))
        else {
            return fail(
                ErrorCode::MergeIndeterminate,
                format!("{:?} is not a branch of this engine", m.target_ref),
            );
        };
        source.verify()?;
        let actual = source.branch(branch)?;
        // Later commits on top of the candidate still mean it was published.
        let applied = match &actual {
            BranchState::Missing => false,
            BranchState::At(sha) => *sha == m.candidate || source.is_ancestor(&m.candidate, sha)?,
        };
        if applied {
            let base = self.get_graph(&m.graph_id)?.base_commit;
            let intact = self
                .with_scratch(&m.graph_id, |scratch| source.verify_complete(&base, &m.candidate, scratch));
            intact.map_err(|e| match e.code() {
                ErrorCode::Git => {
                    let what = format!(
                        "{branch} was created, but the repository cannot deliver all of it: {}",
                        e.message()
                    );
                    M1Error::new(ErrorCode::MergeIndeterminate, what)
                }
                _ => e,
            })?;
        }
        source.verify()?;
        let (graph, ()) = store::mutate(&mut self.db(), &m.graph_id, |tx, g| {
            let merged_nodes = g.integration.as_ref().map(|r| r.merged_nodes.clone()).unwrap_or_default();
            let candidate_sha = m.candidate.clone();
            let (ledger, status, outcome) = match &actual {
                _ if applied && g.hands_off() => {
                    let (published_ref, target_branch) = (m.target_ref.clone(), g.target_branch.clone());
                    let outcome =
                        IntegrationOutcome::HandOffRequired { candidate_sha, published_ref, target_branch };
                    ("applied", GraphStatus::HandedOff, outcome)
                }
                _ if applied => {
                    let outcome = IntegrationOutcome::Merged { new_head: candidate_sha, merged_nodes };
                    ("applied", GraphStatus::Merged, outcome)
                }
                BranchState::Missing => {
                    // The approval ended with the merge. One from before verifications were
                    // numbered cannot be given a second time.
                    let outcome = if g.integration.as_ref().is_some_and(|r| r.generation > 0) {
                        IntegrationOutcome::VerifiedCandidate { candidate_sha, merged_nodes }
                    } else {
                        IntegrationOutcome::Unverified { candidate_sha, merged_nodes }
                    };
                    ("failed", GraphStatus::ReadyToIntegrate, outcome)
                }
                BranchState::At(sha) => {
                    let outcome =
                        IntegrationOutcome::BaseMoved { expected: m.expected.clone(), actual: sha.clone() };
                    ("failed", GraphStatus::Conflict, outcome)
                }
            };
            store::finish_merge(tx, m.id, ledger, &format!("{branch}: {actual:?}"))?;
            g.status = status;
            g.last_error = None;
            if let Some(r) = &mut g.integration {
                r.outcome = outcome;
            }
            if applied {
                WorkRoot::schedule(tx, &g.id)?;
            }
            Ok(())
        })?;
        Ok(graph)
    }

    /// Settles what an earlier publication of this graph left open. The caller holds the
    /// repository lock, so no publication is under way.
    fn settle_pending(&self, g: &TaskGraph, source: &SourceRepo) -> Result<TaskGraph> {
        let pending = store::pending_merges(&self.db())?;
        match pending.iter().find(|m| m.graph_id == g.id) {
            Some(m) => self.settle_merge(m, source),
            None => fail(ErrorCode::Internal, "the graph is merging but has no open ledger row"),
        }
    }

    /// Settles merges interrupted between the ledger entry and the stored result. One whose
    /// repository is unavailable, was replaced or cannot answer stays pending; the reason is
    /// stored with the graph and nothing about it is guessed.
    pub(crate) fn recover_merges(&self) -> Result<()> {
        let pending = store::pending_merges(&self.db())?;
        for m in pending {
            let g = self.get_graph(&m.graph_id)?;
            match self.source(&g) {
                Ok(source) => _ = self.settle_merge(&m, &source),
                Err(e) => {
                    let note = M1Error::new(e.code(), format!("merge result is unknown: {}", e.message()));
                    self.note_error(&g.id, &note)?;
                }
            }
        }
        Ok(())
    }
}
