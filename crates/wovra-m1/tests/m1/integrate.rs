use crate::support::*;
use rusqlite::Connection;
use std::{fs, sync::Arc};
use wovra_m1::{
    ApprovalBinding, EngineConfig, ErrorCode, GraphStatus, IntegrationOutcome as Outcome, M1Engine, TaskGraph,
};

impl Fixture {
    /// Runs and verifies a one-file change for `target`, which must already exist.
    pub fn candidate(&self, e: &M1Engine, id: &str, target: Option<&str>, file: &str) -> TaskGraph {
        let mut p = plan(self, id, vec![node("w", &[], &[(file, "candidate\n")])]);
        p.target_branch = target.map(str::to_owned);
        p.combo_test_cmd = Some(format!("grep -q candidate {file}"));
        e.create_graph(p).unwrap();
        e.run_graph(id).unwrap();
        let (g, outcome) = e.integrate_graph(id, false, None).unwrap();
        assert!(matches!(outcome, Outcome::VerifiedCandidate { .. }), "{outcome:?}");
        g
    }
}

pub trait Approve {
    fn integrate_graph_approved(&self, id: &str, binding: &ApprovalBinding) -> TaskGraph;
}

impl Approve for M1Engine {
    #[track_caller]
    fn integrate_graph_approved(&self, id: &str, binding: &ApprovalBinding) -> TaskGraph {
        let (g, outcome) = self.integrate_graph(id, true, Some(binding)).unwrap();
        assert!(matches!(outcome, Outcome::Merged { .. }), "{outcome:?}");
        assert_eq!(g.status, GraphStatus::Merged);
        g
    }
}

#[test]
fn a_semantic_conflict_blocks_the_merge_until_a_worker_is_discarded() {
    let f = python_fixture();
    let before = f.sha("main");
    let e = f.open();
    let nodes = vec![
        verified(
            node("lib", &[], &[("lib.py", "def calc(x):\n    return x * 10\n")]),
            "python3 -c 'import lib; assert lib.calc(2) == 20'",
        ),
        verified(
            node(
                "caller",
                &[],
                &[("caller.py", "from lib import calc\nassert calc(4) == 5, 'combo-broke'\n")],
            ),
            "python3 caller.py",
        ),
    ];
    let mut p = plan(&f, "g", nodes);
    p.combo_test_cmd = Some("python3 caller.py".into());
    e.create_graph(p).unwrap();
    assert_eq!(e.run_graph("g").unwrap().status, GraphStatus::ReadyToIntegrate);

    let (g, outcome) = e.integrate_graph("g", false, None).unwrap();
    assert!(matches!(outcome, Outcome::SemanticConflict { exit_code: 1, .. }), "{outcome:?}");
    let r = g.integration.as_ref().unwrap();
    assert!(r.test_output.contains("combo-broke") && r.pending_approval().is_none());
    assert_eq!(g.status, GraphStatus::Conflict);
    // A failed candidate cannot be approved, even by quoting its own identifiers.
    let forged = ApprovalBinding {
        candidate_sha: r.candidate_sha.clone().unwrap(),
        expected_target_sha: r.expected_target_sha.clone().unwrap(),
        test_digest: r.test_digest.clone().unwrap(),
    };
    assert_eq!(code(e.integrate_graph("g", true, Some(&forged))), ErrorCode::ApprovalBindingMismatch);
    assert_eq!(f.git(&["for-each-ref", "refs/heads/wovra"]), "");

    e.discard_node("g", "lib").unwrap();
    let (g, _) = e.integrate_graph("g", false, None).unwrap();
    e.integrate_graph_approved("g", &binding(&g));
    assert_eq!(f.sha("wovra/g"), binding(&g).candidate_sha, "exactly the approved commit");
    assert!(f.show("wovra/g", "lib.py").contains("x + 1"));
    assert_eq!(f.sha("main"), before);
}

#[test]
fn approval_must_quote_all_three_parts() {
    let f = fixture(&[("a.txt", "a\n")]);
    f.git(&["branch", "release"]);
    let before = f.sha("release");
    let e = f.open();
    let b = binding(&f.candidate(&e, "g", Some("release"), "a.txt"));
    assert_eq!(b.expected_target_sha, before);
    let wrong = [
        None,
        Some(ApprovalBinding { candidate_sha: before.clone(), ..b.clone() }),
        Some(ApprovalBinding { expected_target_sha: "0".repeat(40), ..b.clone() }),
        Some(ApprovalBinding { test_digest: "0".repeat(64), ..b.clone() }),
    ];
    for w in &wrong {
        assert_eq!(code(e.integrate_graph("g", true, w.as_ref())), ErrorCode::ApprovalBindingMismatch);
    }
    assert_eq!(f.sha("release"), before);
    assert!(e.merge_history("g").unwrap().is_empty(), "a refused approval is not a merge attempt");
    let refusals =
        e.audit_log(50).unwrap().into_iter().filter(|a| a.action == "merge_approve" && !a.allowed).count();
    assert_eq!(refusals, wrong.len());

    // The named branch exists, so the user takes the published candidate over themselves.
    let (g, outcome) = e.integrate_graph("g", true, Some(&b)).unwrap();
    let handed_off = Outcome::HandOffRequired {
        candidate_sha: b.candidate_sha.clone(),
        published_ref: "refs/heads/wovra/g".into(),
        target_branch: "release".into(),
    };
    assert_eq!((g.status, outcome), (GraphStatus::HandedOff, handed_off));
    assert_eq!((f.sha("release"), f.sha("wovra/g")), (before.clone(), b.candidate_sha.clone()));
    assert_eq!(e.merge_history("g").unwrap(), [("applied".to_owned(), b.candidate_sha.clone())]);
    assert_eq!(code(e.integrate_graph("g", true, Some(&b))), ErrorCode::GraphMerged);
    assert_eq!(code(e.discard_node("g", "w")), ErrorCode::GraphMerged);
    assert_eq!(f.git(&["rev-list", "--count", &format!("{before}..wovra/g")]), "1");
}

/// No test, a failing test and a passing test, each up to the approval.
#[test]
fn only_a_candidate_whose_combo_test_passed_can_be_approved() {
    for (command, name) in [
        (None, "unverified"),
        (Some("  "), "unverified"),
        (Some("exit 9"), "failed"),
        (Some("true"), "passed"),
    ] {
        let f = fixture(&[("a.txt", "a\n")]);
        let e = f.open();
        let mut p = plan(&f, "g", vec![node("w", &[], &[("a.txt", "b\n")])]);
        p.combo_test_cmd = command.map(str::to_owned);
        e.create_graph(p).unwrap();
        e.run_graph("g").unwrap();
        let (g, outcome) = e.integrate_graph("g", false, None).unwrap();
        let r = g.integration.clone().unwrap();
        let candidate = r.candidate_sha.clone().unwrap();
        let quoted = ApprovalBinding {
            candidate_sha: candidate.clone(),
            expected_target_sha: r.expected_target_sha.clone().unwrap(),
            test_digest: r.test_digest.clone().unwrap_or_else(|| "0".repeat(64)),
        };
        let approve = |b| e.integrate_graph("g", true, b);
        match name {
            "unverified" => {
                assert!(matches!(outcome, Outcome::Unverified { .. }), "{outcome:?}");
                assert!(!r.tests_run && r.test_digest.is_none() && r.pending_approval().is_none());
                for b in [None, Some(&quoted)] {
                    assert_eq!(code(approve(b)), ErrorCode::ComboTestRequired);
                }
                let detail = e.graph_detail("g").unwrap();
                assert_eq!(
                    (&detail["integration"]["status"], &detail["integration"]["tests_run"]),
                    (&"unverified".into(), &false.into())
                );
                assert!(detail["pending_approval_candidate_sha"].is_null());
                assert!(
                    e.audit_log(9)
                        .unwrap()
                        .iter()
                        .any(|a| !a.allowed && a.reason == "ERR_COMBO_TEST_REQUIRED")
                );
            }
            "failed" => {
                assert!(matches!(outcome, Outcome::SemanticConflict { exit_code: 9, .. }), "{outcome:?}");
                assert!(r.tests_run && r.pending_approval().is_none());
                assert_eq!(code(approve(Some(&quoted))), ErrorCode::ApprovalBindingMismatch);
            }
            _ => {
                assert!(r.tests_run);
                assert_eq!(r.pending_approval(), Some(quoted.clone()));
                e.integrate_graph_approved("g", &quoted);
                assert_eq!(f.sha("wovra/g"), candidate);
                continue;
            }
        }
        assert_eq!(f.git(&["for-each-ref", "refs/heads/wovra"]), "", "{name}");
        assert!(e.merge_history("g").unwrap().is_empty());
    }
}

#[test]
fn a_target_that_moved_since_verification_is_never_overwritten() {
    let f = fixture(&[("a.txt", "a\n"), ("b.txt", "b\n")]);
    f.git(&["branch", "release"]);
    let e = f.open();
    let b = binding(&f.candidate(&e, "g", Some("release"), "a.txt"));
    // Someone else commits to the branch while the user is reviewing.
    f.git(&["checkout", "-q", "release"]);
    fs::write(f.repo.join("b.txt"), "someone else\n").unwrap();
    let theirs = f.commit("theirs");
    f.git(&["checkout", "-q", "main"]);

    let (g, outcome) = e.integrate_graph("g", true, Some(&b)).unwrap();
    assert_eq!(
        outcome,
        Outcome::BaseMoved { expected: b.expected_target_sha.clone(), actual: theirs.clone() }
    );
    assert_eq!(g.status, GraphStatus::Conflict);
    assert_eq!(f.sha("release"), theirs);
    assert_eq!(code(e.integrate_graph("g", true, Some(&b))), ErrorCode::ApprovalBindingMismatch);
    // Verifying again notices the same thing.
    assert!(matches!(e.integrate_graph("g", false, None).unwrap().1, Outcome::BaseMoved { .. }));
}

/// The target may be checked out, with unsaved work, because it is not touched.
#[test]
fn a_checked_out_target_keeps_its_commit_and_its_files() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = f.open();
    let b = binding(&f.candidate(&e, "g", Some("main"), "a.txt"));
    let head = f.sha("HEAD");
    fs::write(f.repo.join("a.txt"), "unsaved work\n").unwrap();
    let (_, outcome) = e.integrate_graph("g", true, Some(&b)).unwrap();
    assert!(matches!(outcome, Outcome::HandOffRequired { .. }), "{outcome:?}");
    assert_eq!((f.sha("main"), f.sha("HEAD"), f.sha("wovra/g")), (head.clone(), head, b.candidate_sha));
    assert_eq!(fs::read_to_string(f.repo.join("a.txt")).unwrap(), "unsaved work\n");
}

#[test]
fn a_worktree_sitting_on_the_new_branch_name_pauses_and_keeps_the_candidate() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = f.open();
    let b = binding(&f.candidate(&e, "g", None, "a.txt"));
    f.git(&["symbolic-ref", "HEAD", "refs/heads/wovra/g"]);
    let (g, outcome) = e.integrate_graph("g", true, Some(&b)).unwrap();
    assert!(
        matches!(outcome, Outcome::TargetCheckedOut { ref branch, .. } if branch == "wovra/g"),
        "{outcome:?}"
    );
    assert_eq!((g.status, binding(&g)), (GraphStatus::ReadyToIntegrate, b.clone()));
    f.git(&["symbolic-ref", "HEAD", "refs/heads/main"]);
    e.integrate_graph_approved("g", &b);
}

#[test]
fn the_default_target_is_a_new_branch_and_must_still_be_absent() {
    let f = fixture(&[("a.txt", "a\n")]);
    let status = f.git(&["status", "--porcelain"]);
    let e = f.open();
    let b = binding(&f.candidate(&e, "g", None, "a.txt"));
    assert_eq!(b.expected_target_sha, "0".repeat(40));
    assert_eq!(f.git(&["for-each-ref", "refs/heads/wovra"]), "", "nothing appears before approval");
    e.integrate_graph_approved("g", &b);
    assert_eq!(f.sha("wovra/g"), b.candidate_sha);
    assert_eq!(f.git(&["status", "--porcelain"]), status);

    let b = binding(&f.candidate(&e, "g2", None, "a.txt"));
    f.git(&["branch", "wovra/g2"]);
    assert!(matches!(e.integrate_graph("g2", true, Some(&b)).unwrap().1, Outcome::BaseMoved { .. }));
    assert_eq!(f.sha("wovra/g2"), f.sha("main"));
}

#[test]
fn concurrent_approvals_of_one_candidate_publish_it_once() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = f.open();
    let b = binding(&f.candidate(&e, "g", None, "a.txt"));
    let results: Vec<_> = std::thread::scope(|s| {
        let runs: Vec<_> = (0..4)
            .map(|_| {
                let (e, b) = (Arc::clone(&e), b.clone());
                s.spawn(move || e.integrate_graph("g", true, Some(&b)).map(|(_, o)| o))
            })
            .collect();
        runs.into_iter().map(|r| r.join().unwrap()).collect()
    });
    assert_eq!(results.iter().filter(|r| matches!(r, Ok(Outcome::Merged { .. }))).count(), 1, "{results:?}");
    assert!(results.iter().all(|r| r.as_ref().map_or_else(|e| e.code() == ErrorCode::GraphMerged, |_| true)));
    assert_eq!(e.merge_history("g").unwrap().len(), 1);
    assert_eq!(f.sha("wovra/g"), b.candidate_sha);
}

#[test]
fn text_conflicts_name_the_node_and_the_files() {
    let f = fixture(&[("a.txt", "base\n")]);
    let e = f.open();
    let nodes = vec![node("one", &[], &[("a.txt", "one\n")]), node("two", &[], &[("a.txt", "two\n")])];
    e.create_graph(plan(&f, "g", nodes)).unwrap();
    e.run_graph("g").unwrap();
    let (g, outcome) = e.integrate_graph("g", false, None).unwrap();
    let Outcome::TextConflict { node_id, conflicting_files, .. } = outcome else { panic!("{outcome:?}") };
    assert_eq!((node_id.as_str(), conflicting_files), ("two", vec!["a.txt".to_owned()]));
    assert_eq!(g.status, GraphStatus::Conflict);
}

#[test]
fn the_combo_test_cannot_leave_its_copy_or_change_the_candidate() {
    let f = fixture(&[("a.txt", "a\n")]);
    let marker = f.dir.join("marker.txt");
    fs::write(&marker, MARKER).unwrap();
    let e = f.open();
    let mut p = plan(&f, "g", vec![node("w", &[], &[("b.txt", "b\n")])]);
    p.combo_test_cmd = Some(format!(
        "cat '{0}' && echo READ_OUTSIDE; echo x > '{0}' && echo WROTE_OUTSIDE; \
         /bin/sh -c \"echo x >> '{0}'\" && echo CHILD_WROTE; ls '{1}' && echo LISTED; echo changed > b.txt; exit 0",
        marker.display(),
        f.repo.display()
    ));
    e.create_graph(p).unwrap();
    e.run_graph("g").unwrap();
    let (g, _) = e.integrate_graph("g", false, None).unwrap();
    let out = &g.integration.as_ref().unwrap().test_output;
    for sign in ["READ_OUTSIDE", "WROTE_OUTSIDE", "CHILD_WROTE", "LISTED", MARKER] {
        assert!(!out.contains(sign), "{sign}: {out}");
    }
    assert_eq!(fs::read_to_string(&marker).unwrap(), MARKER);
    e.integrate_graph_approved("g", &binding(&g));
    assert_eq!(f.show("wovra/g", "b.txt"), "b", "what the test wrote is not part of the merge");
}

/// Rewinds the store to the moment between the ledger entry and its result.
fn crash_during_merge(e: Arc<M1Engine>, b: &ApprovalBinding) {
    crash_during_merge_of("g", e, b);
}

fn crash_during_merge_of(id: &str, e: Arc<M1Engine>, b: &ApprovalBinding) {
    let path = db(&e);
    let key = e.get_graph(id).unwrap().repo.id();
    drop(e);
    let raw = Connection::open(path).unwrap();
    raw.execute("DELETE FROM m1_merge_ledger", []).unwrap();
    raw.execute(
        "INSERT INTO m1_merge_ledger (graph_id, repo_key, target_ref, base_sha, expected_target_sha, candidate_sha,
                                      test_digest, status, created_at_ms)
         VALUES (?5, ?1, 'refs/heads/wovra/' || ?5, ?2, ?2, ?3, ?4, 'pending', 1)",
        [key.as_str(), &b.expected_target_sha, &b.candidate_sha, &b.test_digest, id],
    )
    .unwrap();
    raw.execute("UPDATE m1_graph SET status = 'merging', body = json_set(body, '$.status', 'merging')", [])
        .unwrap();
}

fn prepared() -> (Fixture, Arc<M1Engine>, ApprovalBinding) {
    let f = fixture(&[("a.txt", "a\n"), ("b.txt", "b\n")]);
    let e = f.open();
    let b = binding(&f.candidate(&e, "g", None, "a.txt"));
    (f, e, b)
}

#[test]
fn an_interrupted_merge_is_settled_from_the_real_branch() {
    // The branch was created: the merge counts, even if more commits followed.
    let (f, e, b) = prepared();
    e.integrate_graph_approved("g", &b);
    f.git(&["checkout", "-q", "wovra/g"]);
    f.commit("later work");
    f.git(&["checkout", "-q", "main"]);
    crash_during_merge(e, &b);
    let e = reopen(&f.config());
    assert_eq!(e.get_graph("g").unwrap().status, GraphStatus::Merged);
    assert_eq!(e.merge_history("g").unwrap()[0].0, "applied");

    // It was not created: the candidate can be approved again.
    let (f, e, b) = prepared();
    crash_during_merge(e, &b);
    let e = reopen(&f.config());
    let g = e.get_graph("g").unwrap();
    assert_eq!((g.status, binding(&g)), (GraphStatus::ReadyToIntegrate, b.clone()));
    e.integrate_graph_approved("g", &b);
    let states: Vec<_> = e.merge_history("g").unwrap().into_iter().map(|(s, _)| s).collect();
    assert_eq!(states, ["failed", "applied"]);

    // Someone else created it, and the candidate never arrived: a conflict, theirs stays.
    let (f, e, b) = prepared();
    f.git(&["branch", "wovra/g"]);
    crash_during_merge(e, &b);
    let e = reopen(&f.config());
    assert_eq!(e.get_graph("g").unwrap().status, GraphStatus::Conflict);
    assert_eq!(f.sha("wovra/g"), f.sha("main"));
}

/// Neither a damaged repository nor an absent one says anything about the merge.
#[test]
fn a_merge_whose_result_cannot_be_read_stays_open_until_it_can() {
    let open_as = |id: &str, e: &M1Engine, reason: &str| {
        let g = e.get_graph(id).unwrap();
        assert_eq!(g.status, GraphStatus::Merging);
        let error = g.last_error.unwrap();
        assert!(error.starts_with(reason) && error.contains("unknown"), "{error}");
        assert_eq!(e.merge_history(id).unwrap()[0].0, "pending");
        let waiting = e.list_graphs(None, None, true).unwrap();
        assert_eq!(waiting["graphs"][0]["id"], id);
    };
    let open = |e: &M1Engine, reason: &str| open_as("g", e, reason);
    let object = |f: &Fixture, sha: &str| f.repo.join(".git/objects").join(&sha[..2]).join(&sha[2..]);

    // The published commit itself is missing, then only truncated.
    for damage in ["remove", "truncate"] {
        let (f, e, b) = prepared();
        e.integrate_graph_approved("g", &b);
        let (file, saved) = (object(&f, &b.candidate_sha), f.dir.join("saved"));
        fs::rename(&file, &saved).unwrap();
        if damage == "truncate" {
            fs::write(&file, &fs::read(&saved).unwrap()[..10]).unwrap();
        }
        crash_during_merge(e, &b);
        let e = reopen(&f.config());
        open(&e, "ERR_MERGE_INDETERMINATE");
        for approve in [false, true] {
            assert_eq!(code(e.integrate_graph("g", approve, Some(&b))), ErrorCode::MergeIndeterminate);
        }
        open(&e, "ERR_MERGE_INDETERMINATE");
        assert_eq!(code(e.discard_node("g", "w")), ErrorCode::GraphNotReady);
        let _ = fs::remove_file(&file);
        fs::rename(&saved, &file).unwrap();
        let (g, outcome) = e.integrate_graph("g", false, None).unwrap();
        assert!(matches!(outcome, Outcome::Merged { .. }), "{outcome:?}");
        assert_eq!((g.status, g.last_error), (GraphStatus::Merged, None));
    }

    // A later commit is on top, but the history below it is broken.
    let (f, e, b) = prepared();
    e.integrate_graph_approved("g", &b);
    f.git(&["checkout", "-q", "wovra/g"]);
    f.commit("one");
    let middle = f.sha("HEAD");
    f.commit("two");
    f.git(&["checkout", "-q", "main"]);
    fs::remove_file(object(&f, &middle)).unwrap();
    crash_during_merge(e, &b);
    open(&reopen(&f.config()), "ERR_MERGE_INDETERMINATE");

    // The repository is not there at all, and then another one took its place. Without its
    // directory a workspace does not open, so this takes the repository of a demo.
    let f = fixture(&[("x", "x")]);
    let e = f.open();
    let id = e.create_demo_graph(wovra_m1::DemoMode::CleanMerge, 0).unwrap().id;
    e.run_graph(&id).unwrap();
    let b = binding(&e.integrate_graph(&id, false, None).unwrap().0);
    let repo = std::path::PathBuf::from(e.get_graph(&id).unwrap().repo_path);
    crash_during_merge_of(&id, e, &b);
    let away = f.dir.join("away");
    fs::rename(&repo, &away).unwrap();
    let e = reopen(&f.config());
    open_as(&id, &e, "ERR_GIT");
    drop(e);
    fs::rename(other_repo(&f, "second"), &repo).unwrap();
    let e = reopen(&f.config());
    open_as(&id, &e, "ERR_REPO_IDENTITY_MISMATCH");
    drop(e);
    fs::rename(&repo, f.dir.join("impostor")).unwrap();
    fs::rename(&away, &repo).unwrap();
    assert_eq!(reopen(&f.config()).get_graph(&id).unwrap().status, GraphStatus::ReadyToIntegrate);

    // An entry that names another repository is not applied to this one.
    let (f, e, b) = prepared();
    let path = db(&e);
    crash_during_merge(e, &b);
    Connection::open(path).unwrap().execute("UPDATE m1_merge_ledger SET repo_key = 'other'", []).unwrap();
    open(&reopen(&f.config()), "ERR_REPO_IDENTITY_MISMATCH");
}

fn whole_diff(e: &M1Engine, source: serde_json::Value) -> (String, serde_json::Value) {
    let (mut text, mut offset) = (String::new(), 0);
    loop {
        let mut q = source.clone();
        q["graph_id"] = "g".into();
        q["offset"] = offset.into();
        q["limit"] = 200_000.into();
        let c = e.diff_chunk(&serde_json::from_value(q).unwrap()).unwrap();
        text.push_str(c["chunk"].as_str().unwrap());
        let next = c["next_offset"].as_u64().unwrap();
        if next >= c["total_bytes"].as_u64().unwrap() {
            return (text, c);
        }
        assert!(next > offset, "no progress at {offset}");
        offset = next;
    }
}

#[test]
fn a_diff_larger_than_the_stored_part_is_read_completely_and_by_fixed_source() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = f.open();
    let big = "一行中文 0123456789\n".repeat(400_000); // 9.6 MB
    let p = tested(plan(&f, "g", vec![node("w", &[], &[("big.txt", &big)])]));
    e.create_graph(p).unwrap();
    e.run_graph("g").unwrap();
    let (g, _) = e.integrate_graph("g", false, None).unwrap();
    let (r, n) = (g.integration.clone().unwrap(), &g.nodes[0]);
    let candidate = r.candidate_sha.clone().unwrap();
    let (text, last) = whole_diff(&e, serde_json::json!({ "candidate_id": candidate }));
    assert!(text.len() > 9_600_000 && text.lines().filter(|l| l.starts_with("+一行")).count() == 400_000);
    assert_eq!(
        (last["total_bytes"].as_u64(), r.diff_total_bytes),
        (Some(text.len() as u64), text.len() as u64)
    );
    assert_eq!((&last["complete"], &last["truncated"]), (&true.into(), &false.into()));
    assert_eq!(
        (&last["candidate_id"], last["version"].as_u64()),
        (&candidate.clone().into(), Some(r.version))
    );
    let attempt = n.attempt_id.clone().unwrap();
    let (same, last) = whole_diff(&e, serde_json::json!({ "attempt_id": attempt }));
    assert_eq!((same.len(), &last["attempt_id"]), (text.len(), &attempt.into()));

    let query = |q: serde_json::Value| e.diff_chunk(&serde_json::from_value(q).unwrap());
    let nobody = "0".repeat(40);
    assert_eq!(
        code(query(serde_json::json!({ "graph_id": "g", "candidate_id": nobody }))),
        ErrorCode::NotFound
    );
    assert_eq!(
        code(query(serde_json::json!({ "graph_id": "g", "attempt_id": "attempt-x" }))),
        ErrorCode::NotFound
    );

    // Once published, the private repository is gone. What is left says that it is a part.
    e.integrate_graph_approved("g", &r.pending_approval().unwrap());
    let (part, last) = whole_diff(&e, serde_json::json!({ "candidate_id": candidate }));
    assert!(part.len() < text.len() && text.starts_with(&part));
    assert_eq!((&last["complete"], last["total_bytes"].as_u64()), (&false.into(), Some(text.len() as u64)));
}

#[test]
fn a_candidate_whose_diff_cannot_be_shown_completely_cannot_be_approved() {
    let f = fixture(&[("a.txt", "a\n")]);
    let mut config: EngineConfig = f.config();
    config.limits.max_diff_bytes = 1000;
    let e = open(config);
    let big = "0123456789\n".repeat(500);
    e.create_graph(tested(plan(&f, "g", vec![node("w", &[], &[("big.txt", &big)])]))).unwrap();
    e.run_graph("g").unwrap();
    let (g, _) = e.integrate_graph("g", false, None).unwrap();
    let r = g.integration.unwrap();
    assert!(r.tests_run && !r.diff_complete && r.diff_total_bytes > 5000 && r.pending_approval().is_none());
    assert!(r.message.contains("cannot be approved"));
    let candidate = r.candidate_sha.clone().unwrap();
    let (text, last) = whole_diff(&e, serde_json::json!({ "candidate_id": candidate }));
    assert_eq!((text.len(), &last["complete"], &last["truncated"]), (1000, &false.into(), &true.into()));
    let quoted = ApprovalBinding {
        candidate_sha: candidate,
        expected_target_sha: r.expected_target_sha.unwrap(),
        test_digest: r.test_digest.unwrap(),
    };
    assert_eq!(code(e.integrate_graph("g", true, Some(&quoted))), ErrorCode::DiffIncomplete);
    assert_eq!(f.git(&["for-each-ref", "refs/heads/wovra"]), "");
}

/// Texts belong to one attempt. While its successor works, there is nothing to show yet.
#[test]
fn a_later_attempt_never_shows_what_an_earlier_one_made() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = f.open();
    let check = "echo LOG-$(cat a.txt); exit 1";
    let mut p = plan(&f, "g", vec![verified(delayed(node("w", &[], &[("a.txt", "first\n")]), 1500), check)]);
    p.budget_total = 100;
    e.create_graph(p).unwrap();
    assert_eq!(e.run_graph("g").unwrap().nodes[0].status, wovra_m1::NodeStatus::Failed);
    let diff = |q: serde_json::Value| e.diff_chunk(&serde_json::from_value(q).unwrap()).unwrap();
    let latest = serde_json::json!({ "graph_id": "g", "node_id": "w" });
    let first = diff(latest.clone());
    let old = first["attempt_id"].as_str().unwrap().to_owned();
    assert_eq!((&first["ready"], &first["attempt_status"]), (&true.into(), &"failed".into()));
    assert!(first["chunk"].as_str().unwrap().contains("+first"));
    let log = e.log_chunk("g", "w", None, 0, 1000).unwrap();
    assert!(log["text"].as_str().unwrap().contains("LOG-first") && log["attempt_id"] == old.as_str());

    let empty = |attempt: &str| {
        let (d, l) = (diff(latest.clone()), e.log_chunk("g", "w", None, 0, 1000).unwrap());
        assert_eq!(
            (&d["ready"], &d["chunk"], &d["total_bytes"], &d["complete"]),
            (&false.into(), &"".into(), &0.into(), &false.into())
        );
        assert_eq!((&l["ready"], &l["text"], &l["total_bytes"]), (&false.into(), &"".into(), &0.into()));
        for v in [&d, &l] {
            assert_eq!(
                (v["attempt_id"].as_str(), v["attempt_status"].as_str()),
                (Some(attempt), Some("running"))
            );
        }
        let n = &e.graph_detail("g").unwrap()["nodes"][0];
        assert_eq!(
            (&n["ready"], &n["diff"], &n["changed_files"]),
            (&false.into(), &"".into(), &serde_json::json!([]))
        );
        assert_eq!((&n["diff_total_bytes"], &n["log_total_bytes"]), (&0.into(), &0.into()));
    };
    e.retry_node("g", "w").unwrap();
    // Nothing new has begun yet, and what is shown still names the attempt it is from.
    assert_eq!(diff(latest.clone())["attempt_id"], old.as_str());
    e.start_graph("g").unwrap();
    let new = wait_for("the second attempt", || {
        let n = e.get_graph("g").unwrap().nodes.remove(0);
        n.attempt_id.filter(|_| n.status == wovra_m1::NodeStatus::Running)
    });
    assert_ne!(new, old);
    empty(&new);
    // The first one stays readable for whoever asks for it by name.
    let named = diff(serde_json::json!({ "graph_id": "g", "attempt_id": old }));
    assert!(named["ready"] == true && named["chunk"].as_str().unwrap().contains("+first"));
    assert!(
        e.log_chunk("g", "w", Some(&old), 0, 1000).unwrap()["text"].as_str().unwrap().contains("LOG-first")
    );
    assert_eq!(code(e.log_chunk("g", "w", Some("attempt-x"), 0, 10)), ErrorCode::NotFound);
    wait_for("its end", || (diff(latest.clone())["ready"] == true).then_some(()));
    assert_eq!(diff(latest.clone())["attempt_id"], new);
}

/// Readers see a record together with the diff of that very candidate, whatever runs meanwhile.
#[test]
fn integration_details_are_read_at_one_moment() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = f.open();
    let mut p = tested(plan(
        &f,
        "g",
        vec![node("one", &[], &[("one.txt", "one\n")]), node("two", &[], &[("two.txt", "two\n")])],
    ));
    p.budget_total = 100;
    e.create_graph(p).unwrap();
    e.run_graph("g").unwrap();
    e.integrate_graph("g", false, None).unwrap();
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            e.integrate_graph("g", false, None).unwrap();
            e.discard_node("g", "two").unwrap();
            for _ in 0..3 {
                e.integrate_graph("g", false, None).unwrap();
            }
            done.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        let mut seen = std::collections::BTreeSet::new();
        while !done.load(std::sync::atomic::Ordering::SeqCst) {
            let i = e.graph_detail("g").unwrap()["integration"].take();
            let Some(nodes) = i["merged_nodes"].as_array() else { continue };
            let diff = i["diff"].as_str().unwrap();
            assert_eq!(diff.len() as u64, i["diff_total_bytes"].as_u64().unwrap());
            assert_eq!((diff.contains("+one"), diff.contains("+two")), (true, nodes.len() == 2), "{i}");
            seen.insert(nodes.len());
        }
        assert!(!seen.is_empty());
    });
}
