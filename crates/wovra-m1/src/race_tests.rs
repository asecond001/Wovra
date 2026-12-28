//! Interleavings that need to stop the engine at an exact point, or a system call to fail.

use crate::{
    error::{ErrorCode, M1Error, fail},
    fault::Fault,
    git_iso::IntegrationOutcome as Outcome,
    graph::{GraphStatus, NodeStatus},
    memory::MemoryScope,
    process,
    session::AuthenticatedSession,
    store,
    workdir::WorkdirKind,
};
use rusqlite::Connection;
use std::{
    os::unix::process::CommandExt,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use support::*;

#[allow(dead_code)]
#[path = "../tests/m1/support.rs"]
mod support;

// ----------------------------------------------------------------- publication
//
// Faults are keyed by the candidate commit, so every test here writes different content.

/// While the approved objects are being imported, someone checks the target branch out and
/// commits to it. Nothing of that may be disturbed.
#[test]
fn a_checkout_during_the_import_never_sees_its_branch_move() {
    let f = fixture(&[("a.txt", "a\n")]);
    f.git(&["branch", "release"]);
    let before = f.sha("release");
    let e = f.open();
    let mut p = tested(plan(&f, "g", vec![node("w", &[], &[("a.txt", "checkout\n")])]));
    p.target_branch = Some("release".into());
    e.create_graph(p).unwrap();
    e.run_graph("g").unwrap();
    let b = binding(&e.integrate_graph("g", false, None).unwrap().0);

    let (repo, tree) = (f.repo.clone(), f.dir.join("tree"));
    let (at, to) = (tree.clone(), tree.display().to_string());
    let _fault = Fault::set("publish.imported", &b.candidate_sha, move || {
        git_in(&repo, &["worktree", "add", "-q", &to, "release"]);
        Ok(())
    });
    let (g, outcome) = e.integrate_graph("g", true, Some(&b)).unwrap();
    assert!(matches!(outcome, Outcome::HandOffRequired { .. }), "{outcome:?}");
    assert_eq!(g.status, GraphStatus::HandedOff);
    assert_eq!((f.sha("release"), f.sha("wovra/g")), (before.clone(), b.candidate_sha));
    assert_eq!(git_in(&at, &["status", "--porcelain"]), "", "the new worktree matches its branch");
    assert_eq!(git_in(&at, &["rev-parse", "HEAD"]), before);
}

/// The new name itself is taken during the import: the compare-and-swap refuses to replace it.
#[test]
fn a_branch_created_during_the_import_is_never_replaced() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = f.open();
    e.create_graph(tested(plan(&f, "g", vec![node("w", &[], &[("a.txt", "new branch\n")])]))).unwrap();
    e.run_graph("g").unwrap();
    let b = binding(&e.integrate_graph("g", false, None).unwrap().0);
    let repo = f.repo.clone();
    let _fault = Fault::set("publish.imported", &b.candidate_sha, move || {
        git_in(&repo, &["checkout", "-q", "-b", "wovra/g"]);
        Ok(())
    });
    let (g, outcome) = e.integrate_graph("g", true, Some(&b)).unwrap();
    assert!(matches!(outcome, Outcome::BaseMoved { .. }), "{outcome:?}");
    assert_eq!((g.status, f.sha("wovra/g")), (GraphStatus::Conflict, f.sha("main")));
    assert_eq!(e.merge_history("g").unwrap()[0].0, "failed");
}

/// The repository is swapped after the approval was stored and before the branch is created.
#[test]
fn a_repository_swapped_during_the_import_receives_no_branch() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = f.open();
    e.create_graph(tested(plan(&f, "g", vec![node("w", &[], &[("a.txt", "swap\n")])]))).unwrap();
    e.run_graph("g").unwrap();
    let b = binding(&e.integrate_graph("g", false, None).unwrap().0);
    let impostor = other_repo(&f, "impostor");
    let (git, own, theirs) = (f.repo.join(".git"), f.dir.join("own"), impostor.join(".git"));
    let swap = (git.clone(), own.clone(), theirs.clone());
    let fault = Fault::set("publish.imported", &b.candidate_sha, move || {
        std::fs::rename(&swap.0, &swap.1).unwrap();
        std::fs::rename(&swap.2, &swap.0).unwrap();
        Ok(())
    });
    e.integrate_graph("g", true, Some(&b)).unwrap_err();
    assert_eq!(e.get_graph("g").unwrap().status, GraphStatus::Merging, "undecided, not failed");
    assert_eq!(f.git(&["for-each-ref", "refs/heads/wovra"]), "");
    drop(fault);
    std::fs::rename(&git, &theirs).unwrap();
    std::fs::rename(&own, &git).unwrap();
    let (g, _) = e.integrate_graph("g", false, None).unwrap();
    assert_eq!(
        (g.status, g.integration.unwrap().pending_approval()),
        (GraphStatus::ReadyToIntegrate, Some(b))
    );
}

/// The same path means another repository from the moment the objects are packed. Not one of
/// them may arrive there.
#[test]
fn a_repository_swapped_before_the_import_receives_no_object() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = f.open();
    e.create_graph(tested(plan(&f, "g", vec![node("w", &[], &[("a.txt", "early swap\n")])]))).unwrap();
    e.run_graph("g").unwrap();
    let b = binding(&e.integrate_graph("g", false, None).unwrap().0);
    let impostor = other_repo(&f, "impostor");
    let contents = |git: &std::path::Path| {
        let (mut all, mut open) =
            (std::collections::BTreeMap::new(), vec![git.join("objects"), git.join("refs")]);
        while let Some(dir) = open.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let content = if path.is_dir() {
                    open.push(path.clone());
                    None
                } else {
                    Some(std::fs::read(&path).unwrap())
                };
                all.insert(path.strip_prefix(git).unwrap().to_owned(), content);
            }
        }
        all
    };
    let describe_diff = |before: &std::collections::BTreeMap<std::path::PathBuf, Option<Vec<u8>>>,
                         after: &std::collections::BTreeMap<std::path::PathBuf, Option<Vec<u8>>>|
     -> String {
        let mut lines = Vec::new();
        for (k, v) in after {
            match before.get(k) {
                None => lines.push(format!("+ {} ({:?} bytes)", k.display(), v.as_ref().map(Vec::len))),
                Some(bv) if bv != v => lines.push(format!(
                    "~ {} ({:?} -> {:?} bytes)",
                    k.display(),
                    bv.as_ref().map(Vec::len),
                    v.as_ref().map(Vec::len)
                )),
                _ => {}
            }
        }
        for (k, bv) in before {
            if !after.contains_key(k) {
                lines.push(format!("- {} ({:?} bytes)", k.display(), bv.as_ref().map(Vec::len)));
            }
        }
        lines.join("\n")
    };
    // The path is swapped as a whole in one case, and only its Git directory in the other.
    for whole in [true, false] {
        let part = if whole { "" } else { ".git" };
        let (here, own, theirs) = (f.repo.join(part), f.dir.join("own"), impostor.join(part));
        let (ours_before, theirs_before) = (contents(&f.repo.join(".git")), contents(&impostor.join(".git")));
        assert!(theirs_before.len() > 5);
        let swap = (here.clone(), own.clone(), theirs.clone());
        let hits = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&hits);
        let fault = Fault::set("publish.packed", &b.candidate_sha, move || {
            count.fetch_add(1, Ordering::SeqCst);
            std::fs::rename(&swap.0, &swap.1).unwrap();
            std::fs::rename(&swap.2, &swap.0).unwrap();
            Ok(())
        });
        e.integrate_graph("g", true, Some(&b)).unwrap_err();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let theirs_after = contents(&f.repo.join(".git"));
        assert!(
            theirs_after == theirs_before,
            "the other repository changed (whole={whole}):\n{}",
            describe_diff(&theirs_before, &theirs_after)
        );
        assert_eq!(f.git(&["for-each-ref", "refs/heads/wovra"]), "");
        drop(fault);
        std::fs::rename(&here, &theirs).unwrap();
        std::fs::rename(&own, &here).unwrap();
        let ours_after = contents(&f.repo.join(".git"));
        assert!(
            ours_after == ours_before,
            "refused before anything was written (whole={whole}):\n{}",
            describe_diff(&ours_before, &ours_after)
        );
        // Back in place, the open entry is settled as not published.
        let (g, _) = e.integrate_graph("g", false, None).unwrap();
        assert_eq!(g.integration.unwrap().pending_approval(), Some(b.clone()));
    }
    e.integrate_graph("g", true, Some(&b)).unwrap();
    assert_eq!(f.sha("wovra/g"), b.candidate_sha);
    f.git(&["fsck", "--strict"]);
}

/// An existing branch blocks its name also when it is only listed in `packed-refs`, and a
/// lock held by another Git process is respected.
#[test]
fn a_packed_or_locked_branch_is_not_overwritten() {
    let f = fixture(&[("a.txt", "a\n")]);
    let e = f.open();
    e.create_graph(tested(plan(&f, "g", vec![node("w", &[], &[("a.txt", "packed\n")])]))).unwrap();
    e.run_graph("g").unwrap();
    let b = binding(&e.integrate_graph("g", false, None).unwrap().0);
    let lock = f.repo.join(".git/refs/heads/wovra/g.lock");
    let held = lock.clone();
    let fault = Fault::set("publish.imported", &b.candidate_sha, move || {
        std::fs::create_dir_all(held.parent().unwrap()).unwrap();
        std::fs::write(&held, "").unwrap();
        Ok(())
    });
    assert_eq!(code(e.integrate_graph("g", true, Some(&b))), ErrorCode::Git);
    assert!(lock.exists() && f.git(&["for-each-ref", "refs/heads/wovra"]).is_empty());
    drop(fault);
    std::fs::remove_file(&lock).unwrap();

    let repo = f.repo.clone();
    let _fault = Fault::set("publish.imported", &b.candidate_sha, move || {
        git_in(&repo, &["branch", "wovra/g"]);
        git_in(&repo, &["pack-refs", "--all"]);
        Ok(())
    });
    let (g, outcome) = e.integrate_graph("g", true, Some(&b)).unwrap();
    assert!(matches!(outcome, Outcome::BaseMoved { .. }), "{outcome:?}");
    assert_eq!((g.status, f.sha("wovra/g")), (GraphStatus::Conflict, f.sha("main")));
    assert!(!f.repo.join(".git/refs/heads/wovra/g").exists());
}

/// What the user approved, and the names of its new objects.
struct Approved {
    f: Fixture,
    e: Arc<crate::M1Engine>,
    b: crate::ApprovalBinding,
    blob: String,
    subtree: String,
}

impl Approved {
    /// `text` has to be different in every test, as faults are keyed by the candidate.
    fn new(text: &str) -> Self {
        let f = fixture(&[("a.txt", "a\n"), ("dir/old.txt", "old\n")]);
        let e = f.open();
        e.create_graph(tested(plan(&f, "g", vec![node("w", &[], &[("dir/new.txt", text)])]))).unwrap();
        e.run_graph("g").unwrap();
        let b = binding(&e.integrate_graph("g", false, None).unwrap().0);
        let own = Self::private_repo(&e);
        let name = |path: &str| git_in(&own, &["rev-parse", &format!("{}:{path}", b.candidate_sha)]);
        let (blob, subtree) = (name("dir/new.txt"), name("dir"));
        Self { f, e, b, blob, subtree }
    }

    fn private_repo(e: &crate::M1Engine) -> std::path::PathBuf {
        let dir = e.work.find(&e.db(), WorkdirKind::GraphRepo, "g").unwrap();
        dir.expect("the private repository is still there").path
    }

    fn file(&self, oid: &str) -> std::path::PathBuf {
        self.f.repo.join(".git/objects").join(&oid[..2]).join(&oid[2..])
    }

    /// The private repository is complete and not going to be removed.
    fn assert_kept(&self) {
        let e = &self.e;
        e.clean_up(true).unwrap();
        let own = Self::private_repo(e);
        assert_eq!(git_in(&own, &["show", &format!("{}:a.txt", self.b.candidate_sha)]), "a");
        assert_eq!(git_in(&own, &["rev-parse", &format!("{}:dir/new.txt", self.b.candidate_sha)]), self.blob);
        git_in(&own, &["cat-file", "blob", &self.blob]);
        // Directories used for checking do not stay behind.
        assert!(e.work.active(&e.db(), WorkdirKind::Integration).unwrap().is_empty());
    }

    fn restart(self) -> Self {
        close(self.e);
        Self { e: reopen(&self.f.config()), ..self }
    }

    fn assert_refused(&self) {
        let e = self.e.integrate_graph("g", true, Some(&self.b)).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Git, "{e}");
        assert!(e.message().contains("object "), "{e}");
        let g = self.e.get_graph("g").unwrap();
        assert_eq!((g.status, binding(&g)), (GraphStatus::ReadyToIntegrate, self.b.clone()));
        assert_eq!(self.f.git(&["for-each-ref", "refs/heads/wovra"]), "");
        assert_eq!(self.e.merge_history("g").unwrap()[0].0, "failed");
        self.assert_kept();
    }

    fn assert_published(&self) {
        let (g, _) = self.e.integrate_graph("g", true, Some(&self.b)).unwrap();
        assert_eq!((g.status, self.f.sha("wovra/g")), (GraphStatus::Merged, self.b.candidate_sha.clone()));
        self.f.git(&["fsck", "--strict"]);
    }
}

fn overwrite(file: &std::path::Path, content: &[u8]) {
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    let _ = std::fs::remove_file(file);
    std::fs::write(file, content).unwrap();
}

/// The repository already has files under the names of new objects, but not their content.
#[test]
fn a_damaged_object_of_the_same_name_is_not_taken_for_the_new_one() {
    let a = Approved::new("same name\n");
    let own = Approved::private_repo(&a.e).join("objects");
    let base = a.f.sha("main");
    for oid in [&a.blob, &a.subtree, &a.b.candidate_sha] {
        let good = std::fs::read(own.join(&oid[..2]).join(&oid[2..])).unwrap();
        // The last one is a perfectly readable object, only a different one.
        for bad in [&b""[..], b"garbage", &good[..good.len() / 2], &std::fs::read(a.file(&base)).unwrap()] {
            overwrite(&a.file(oid), bad);
            let before = a.f.git(&["count-objects"]);
            a.assert_refused();
            assert_eq!(std::fs::read(a.file(oid)).unwrap(), bad, "the user's file is left alone");
            assert_eq!(a.f.git(&["count-objects"]), before, "refused before anything was written");
        }
        std::fs::remove_file(a.file(oid)).unwrap();
        std::fs::create_dir(a.file(oid)).unwrap();
        a.e.integrate_graph("g", true, Some(&a.b)).unwrap_err();
        std::fs::remove_dir(a.file(oid)).unwrap();
        // The same object, already there and intact, is no obstacle.
        overwrite(&a.file(oid), &good);
    }
    a.assert_published();
}

/// Objects get lost or damaged between their import and the creation of the branch, new ones
/// as well as those the repository had before.
#[test]
fn a_candidate_that_did_not_arrive_completely_gets_no_branch() {
    let a = Approved::new("incomplete\n");
    let old_blob = a.f.sha("main:dir/old.txt");
    let root =
        git_in(&Approved::private_repo(&a.e), &["rev-parse", &format!("{}^{{tree}}", a.b.candidate_sha)]);
    let other = std::fs::read(a.file(&a.f.sha("main:a.txt"))).unwrap();
    for oid in [&a.blob, &a.subtree, &root, &a.b.candidate_sha, &old_blob] {
        for damage in ["remove", "truncate", "replace"] {
            let (file, saved, other) = (a.file(oid), a.f.dir.join("saved"), other.clone());
            let fault = {
                let (file, saved) = (file.clone(), saved.clone());
                Fault::set("publish.imported", &a.b.candidate_sha, move || {
                    std::fs::rename(&file, &saved).unwrap();
                    let content = std::fs::read(&saved).unwrap();
                    match damage {
                        "remove" => {}
                        "truncate" => std::fs::write(&file, &content[..content.len() - 5]).unwrap(),
                        _ => std::fs::write(&file, &other).unwrap(),
                    }
                    Ok(())
                })
            };
            a.assert_refused();
            drop(fault);
            let _ = std::fs::remove_file(&file);
            std::fs::rename(&saved, &file).unwrap();
        }
    }
    // Packed objects are checked as well, and found.
    a.f.git(&["branch", "keep", &a.b.candidate_sha]);
    a.f.git(&["gc", "-q", "--prune=now"]);
    assert!(!a.file(&a.blob).exists());
    a.assert_published();
}

/// The daemon stops right after the branch was created, and a file of it is damaged by the
/// time it starts again. The only good copy is the private repository.
#[test]
fn a_recovered_merge_does_not_count_until_every_object_is_intact() {
    for (damage, text) in
        [("truncate", "recovered 1\n"), ("remove", "recovered 2\n"), ("subtree", "recovered 3\n")]
    {
        let a = Approved::new(text);
        let oid = if damage == "subtree" { &a.subtree } else { &a.blob };
        let (file, saved) = (a.file(oid), a.f.dir.join("saved"));
        let target = (file.clone(), saved.clone());
        let fault = Fault::set("publish.created", &a.b.candidate_sha, move || {
            std::fs::rename(&target.0, &target.1).unwrap();
            if damage == "truncate" {
                std::fs::write(&target.0, &std::fs::read(&target.1).unwrap()[..9]).unwrap();
            }
            Ok(())
        });
        let undecided = |a: &Approved| {
            let g = a.e.get_graph("g").unwrap();
            assert_eq!(
                (g.status, a.e.merge_history("g").unwrap()[0].0.as_str()),
                (GraphStatus::Merging, "pending")
            );
            let error = g.last_error.unwrap();
            assert!(error.contains("unknown") && error.contains("object "), "{error}");
            a.assert_kept();
        };
        assert_eq!(code(a.e.integrate_graph("g", true, Some(&a.b))), ErrorCode::MergeIndeterminate);
        drop(fault);
        assert_eq!(a.f.sha("wovra/g"), a.b.candidate_sha);
        undecided(&a);
        // Asking again and starting again change nothing about it.
        assert_eq!(code(a.e.integrate_graph("g", false, None)), ErrorCode::MergeIndeterminate);
        let a = a.restart();
        undecided(&a);
        let _ = std::fs::remove_file(&file);
        std::fs::rename(&saved, &file).unwrap();
        let e = a.restart().e;
        assert_eq!(e.get_graph("g").unwrap().status, GraphStatus::Merged);
        assert!(e.work.find(&e.db(), WorkdirKind::GraphRepo, "g").unwrap().is_none(), "now it can go");
    }
}

/// A verification that begins takes the earlier approval back, however it ends.
#[test]
fn an_interrupted_verification_leaves_nothing_to_approve() {
    let f = fixture(&[("a.txt", "a\n")]);
    let mut config = f.config();
    config.limits.verify_timeout = Duration::from_secs(3);
    let e = open(config.clone());
    let mut p = plan(&f, "g", vec![node("w", &[], &[("a.txt", "again\n")])]);
    p.combo_test_cmd = Some("true".into());
    e.create_graph(p).unwrap();
    e.run_graph("g").unwrap();
    let raw = Connection::open(db(&e)).unwrap();
    // The sandbox hides every switch outside the checkout, so the stored command is changed.
    let command = |c: &str| {
        raw.execute("UPDATE m1_graph SET body = json_set(body, '$.combo_test_cmd', ?1)", [c]).unwrap();
        assert_eq!(e.get_graph("g").unwrap().combo_test_cmd.as_deref(), Some(c));
    };
    let refused = |e: &crate::M1Engine, old: &crate::ApprovalBinding, generation: u64| {
        let g = e.get_graph("g").unwrap();
        assert_eq!(g.integration_generation, generation);
        assert!(g.integration.as_ref().is_none_or(|r| r.pending_approval().is_none()));
        let v = e.graph_detail("g").unwrap();
        assert!(v["pending_approval_candidate_sha"].is_null());
        assert_eq!((&v["verifying"], &v["integration_status"]), (&false.into(), &"unverified".into()));
        let why = code(e.integrate_graph("g", true, Some(old)));
        assert!(matches!(why, ErrorCode::ComboTestRequired | ErrorCode::ApprovalBindingMismatch), "{why:?}");
        assert_eq!(f.git(&["for-each-ref", "refs/heads/wovra"]), "");
        assert!(e.merge_history("g").unwrap().is_empty());
    };
    let first = binding(&e.integrate_graph("g", false, None).unwrap().0);
    let none = serde_json::Value::Null;

    // Out of time. Meanwhile the old approval is refused as well.
    command("sleep 30");
    std::thread::scope(|s| {
        let run = s.spawn(|| code(e.integrate_graph("g", false, None)));
        wait_for("the second verification", || {
            let g = e.get_graph("g").unwrap();
            (g.integration_generation == 2 && g.integration.is_some()).then_some(())
        });
        let g = e.get_graph("g").unwrap();
        assert!(matches!(g.integration.unwrap().outcome, Outcome::Unverified { .. }));
        // Shown as under way, not as a result.
        let v = e.graph_detail("g").unwrap();
        assert_eq!(
            (&v["verifying"], &v["integration"], &v["integration_status"]),
            (&true.into(), &none, &none)
        );
        assert_eq!(e.list_graphs(None, None, false).unwrap()["graphs"][0]["verifying"], true);
        assert_eq!(run.join().unwrap(), ErrorCode::ProcessTimeout);
    });
    refused(&e, &first, 2);
    assert!(e.get_graph("g").unwrap().last_error.unwrap().starts_with("ERR_PROCESS_TIMEOUT"));

    // It cannot be confirmed that the test ended.
    command("true");
    let second = binding(&e.integrate_graph("g", false, None).unwrap().0);
    assert_ne!(second, first, "every verification has its own approval");
    raw.execute_batch(
        "CREATE TRIGGER t BEFORE DELETE ON m1_process BEGIN SELECT RAISE(ABORT, 'unconfirmed'); END;",
    )
    .unwrap();
    e.integrate_graph("g", false, None).unwrap_err();
    raw.execute_batch("DROP TRIGGER t").unwrap();
    refused(&e, &second, 4);

    // The daemon ends during the test.
    let third = binding(&e.integrate_graph("g", false, None).unwrap().0);
    command("sleep 30");
    std::thread::scope(|s| {
        let run = s.spawn(|| code(e.integrate_graph("g", false, None)));
        wait_for("the test", || {
            let n: i64 = raw.query_row("SELECT COUNT(*) FROM m1_process", [], |r| r.get(0)).unwrap();
            (n > 0).then_some(())
        });
        e.shutdown();
        assert_eq!(run.join().unwrap(), ErrorCode::ProcessCancelled);
    });
    command("true");
    drop(e);
    let e = reopen(&config);
    refused(&e, &third, 6);
    let last = binding(&e.integrate_graph("g", false, None).unwrap().0);
    for old in [&first, &second, &third] {
        assert_eq!(code(e.integrate_graph("g", true, Some(old))), ErrorCode::ApprovalBindingMismatch);
    }
    assert_eq!(e.integrate_graph("g", true, Some(&last)).unwrap().0.status, GraphStatus::Merged);
}

// -------------------------------------------------------------------- starting

/// Holds the first start request inside its storing step until all others wait for it.
fn start_together(
    id: &str,
    result: Result<(), M1Error>,
) -> (Fixture, Arc<crate::M1Engine>, Vec<crate::Result<crate::StartReceipt>>) {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    e.create_graph(plan(&f, id, vec![node("w", &[], &[("a.txt", "x")])])).unwrap();
    let (entered, stored) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    let calls = Arc::new(AtomicUsize::new(0));
    let hook = (Arc::clone(&entered), Arc::clone(&stored), Arc::clone(&calls));
    let _fault = Fault::set("start.accept", id, move || {
        hook.2.fetch_add(1, Ordering::SeqCst);
        hook.0.wait();
        hook.1.wait();
        result.clone()
    });
    let answered = Arc::new(Mutex::new(0));
    let replies = std::thread::scope(|s| {
        let call = || {
            let (e, answered) = (Arc::clone(&e), Arc::clone(&answered));
            move || {
                let r = e.start_graph(id);
                *answered.lock().unwrap() += 1;
                r
            }
        };
        let mut calls = vec![s.spawn(call())];
        entered.wait();
        calls.extend((0..5).map(|_| s.spawn(call())));
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(*answered.lock().unwrap(), 0, "nobody hears anything before the request is stored");
        assert!(e.get_graph(id).unwrap().started_at_ms.is_none());
        stored.wait();
        calls.into_iter().map(|c| c.join().unwrap()).collect()
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1, "stored by one caller for all");
    (f, e, replies)
}

#[test]
fn concurrent_starts_are_answered_after_the_one_request_is_stored() {
    let (_f, e, replies) = start_together("start-ok", Ok(()));
    let replies: Vec<_> = replies.into_iter().map(|r| r.unwrap()).collect();
    assert!(replies.iter().all(|r| r.started));
    assert_eq!(replies.iter().filter(|r| !r.already_running).count(), 1);
    assert!(e.get_graph("start-ok").unwrap().started_at_ms.is_some());
    let g = wait_for("the run", || {
        Some(e.get_graph("start-ok").unwrap()).filter(|g| g.status == GraphStatus::ReadyToIntegrate)
    });
    assert_eq!(g.nodes[0].run_count, 1);
}

#[test]
fn a_start_that_could_not_be_stored_fails_for_everyone_who_asked() {
    let (_f, e, replies) = start_together("start-bad", fail(ErrorCode::Storage, "disk full"));
    assert_eq!(replies.len(), 6);
    for r in replies {
        assert_eq!(code(r), ErrorCode::Storage);
    }
    let g = e.get_graph("start-bad").unwrap();
    assert_eq!((g.started_at_ms, g.nodes[0].run_count), (None, 0));
    // The failure is not remembered.
    assert!(!e.start_graph("start-bad").unwrap().already_running);
    assert_eq!(code(e.start_graph("no-such-graph")), ErrorCode::NotFound);
}

// ----------------------------------------------------------- processes and recovery

fn sleeper(tag: &str) -> Child {
    Command::new("/bin/sh")
        .args(["-c", "sleep 60; :", tag])
        .process_group(0)
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

/// A combo test left running by a crash. As long as that cannot be ruled out, its directory
/// stays and no other test starts for this graph.
#[test]
fn an_interrupted_combo_test_is_confirmed_dead_before_the_next_one() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    e.create_graph(tested(plan(&f, "g", vec![node("w", &[], &[("a.txt", "x")])]))).unwrap();
    e.run_graph("g").unwrap();
    let dir = e.work.create(&e.db(), WorkdirKind::Integration, "g").unwrap();
    let mut child = sleeper(&dir.id);
    e.register(&dir.id, process::identify_bounded(child.id(), None).unwrap(), None).unwrap();
    drop(e);

    let fault = Fault::set("process.table", &dir.id, || fail(ErrorCode::ProcessTimeout, "simulated"));
    let e = reopen(&f.config());
    assert!(e.get_graph("g").unwrap().last_error.unwrap().starts_with("ERR_PROCESS_UNCONFIRMED"));
    assert_eq!(code(e.integrate_graph("g", false, None)), ErrorCode::ProcessUnconfirmed);
    assert!(dir.path.exists() && child.try_wait().unwrap().is_none());
    assert_eq!(store::processes(&e.db(), &dir.id).unwrap().len(), 1, "the record is kept");
    drop(fault);

    let (g, outcome) = e.integrate_graph("g", false, None).unwrap();
    assert!(matches!(outcome, Outcome::VerifiedCandidate { .. }), "{outcome:?}");
    assert_eq!(g.last_error, None);
    assert!(!dir.path.exists() && !child.wait().unwrap().success());
    assert!(store::processes(&e.db(), &dir.id).unwrap().is_empty());
}

/// The same for an attempt, whose node must not be queued again on a guess.
#[test]
fn an_attempt_that_may_still_run_is_neither_queued_nor_cleaned_up() {
    for engine in ["scripted", "codex"] {
        let f = fixture(&[("a.txt", "a")]);
        let e = f.open();
        e.create_graph(plan(&f, "g", vec![node("w", &[], &[("a.txt", "x")])])).unwrap();
        let dir = e.work.create(&e.db(), WorkdirKind::Attempt, "g").unwrap();
        let mut child = sleeper(&dir.id);
        let id = dir.id.clone();
        let (_, ()) = store::mutate(&mut e.db(), "g", |tx, g| {
            g.started_at_ms = Some(1);
            let n = g.node_mut("w")?;
            (n.status, n.run_count, n.attempt_token, n.attempt_id) =
                (NodeStatus::Running, 1, 1, Some(id.clone()));
            store::insert_attempt(tx, &id, "g", "w", 1, engine)
        })
        .unwrap();
        e.register(&dir.id, process::identify_bounded(child.id(), None).unwrap(), Some("engine")).unwrap();
        drop(e);

        let fault = Fault::set("process.table", &dir.id, || fail(ErrorCode::ProcessTimeout, "simulated"));
        let e = reopen(&f.config());
        let g = e.get_graph("g").unwrap();
        assert_eq!((g.status, g.nodes[0].status), (GraphStatus::Paused, NodeStatus::Reconciling), "{engine}");
        assert!(g.nodes[0].summary.contains("may still be running"), "{}", g.nodes[0].summary);
        assert_eq!(g.budget.unknown, if engine == "codex" { 10 } else { 0 });
        assert!(e.resume_accepted_graphs().unwrap().is_empty());
        for decision in [e.retry_node("g", "w"), e.discard_node("g", "w")] {
            assert_eq!(code(decision), ErrorCode::ProcessUnconfirmed);
        }
        assert!(dir.path.exists() && child.try_wait().unwrap().is_none());
        drop(fault);

        assert_eq!(e.retry_node("g", "w").unwrap().nodes[0].status, NodeStatus::Queued);
        assert!(!dir.path.exists() && !child.wait().unwrap().success());
        assert_eq!(e.run_graph("g").unwrap().nodes[0].status, NodeStatus::Completed);
    }
}

/// The same again, but the workspace now means another directory. A decision about the old
/// graph is refused before the process is stopped or its directory touched.
#[test]
fn a_decision_after_a_rebind_stops_nothing() {
    let f = fixture(&[("a.txt", "a")]);
    let b = other_repo(&f, "b");
    let e = f.open();
    e.create_graph(plan(&f, "g", vec![node("w", &[], &[("a.txt", "x")])])).unwrap();
    let dir = e.work.create(&e.db(), WorkdirKind::Attempt, "g").unwrap();
    let mut child = sleeper(&dir.id);
    let id = dir.id.clone();
    store::mutate(&mut e.db(), "g", |tx, g| {
        g.started_at_ms = Some(1);
        let n = g.node_mut("w")?;
        (n.status, n.run_count, n.attempt_token, n.attempt_id) =
            (NodeStatus::Running, 1, 1, Some(id.clone()));
        store::insert_attempt(tx, &id, "g", "w", 1, "codex")
    })
    .unwrap();
    e.register(&dir.id, process::identify_bounded(child.id(), None).unwrap(), Some("engine")).unwrap();
    close(e);

    let fault = Fault::set("process.table", &dir.id, || fail(ErrorCode::ProcessTimeout, "simulated"));
    let e = open(crate::EngineConfig { workspace_dir: Some(b), rebind: true, ..f.config() });
    drop(fault);
    let before = e.get_graph("g").unwrap();
    assert_eq!(before.nodes[0].status, NodeStatus::Reconciling);
    for r in [e.retry_node("g", "w"), e.discard_node("g", "w"), e.run_graph("g")] {
        assert_eq!(code(r), ErrorCode::WorkspaceBindingMismatch);
    }
    assert_eq!(e.get_graph("g").unwrap(), before);
    assert!(dir.path.exists() && child.try_wait().unwrap().is_none(), "nothing was stopped or removed");
    assert_eq!(store::processes(&e.db(), &dir.id).unwrap().len(), 1);
    child.kill().unwrap();
    child.wait().unwrap();
}

/// A child that cannot be recorded, as when the daemon dies at that moment, never runs.
#[test]
fn a_combo_test_that_could_not_be_recorded_does_not_run() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let mut p = plan(&f, "g", vec![node("w", &[], &[("a.txt", "x")])]);
    p.combo_test_cmd = Some("echo THE-TEST-RAN; exit 5".into());
    e.create_graph(p).unwrap();
    e.run_graph("g").unwrap();
    let raw = Connection::open(db(&e)).unwrap();
    raw.execute_batch("CREATE TRIGGER t BEFORE INSERT ON m1_process BEGIN SELECT RAISE(ABORT, 'full'); END;")
        .unwrap();
    assert_eq!(code(e.integrate_graph("g", false, None)), ErrorCode::Storage);
    let r = e.get_graph("g").unwrap().integration.unwrap();
    assert!(matches!(r.outcome, Outcome::Unverified { .. }) && r.test_output.is_empty());
    raw.execute_batch("DROP TRIGGER t").unwrap();
    let (g, _) = e.integrate_graph("g", false, None).unwrap();
    assert!(g.integration.unwrap().test_output.contains("THE-TEST-RAN"));
}

#[test]
fn every_running_graph_is_found_after_a_restart() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let conn = e.db();
    conn.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 12000)
         INSERT INTO m1_graph SELECT 'g-' || i, 1, i, i, CASE WHEN i % 1000 = 0 THEN 'merged' ELSE 'running' END,
                                     i % 1000 <> 1, 0, '{}' FROM n;",
    )
    .unwrap();
    assert_eq!(store::resumable_ids(&conn).unwrap().len(), 12_000 - 12 - 12);
}

// --------------------------------------------------------------------- sessions

/// A session with any changed claim is refused, although the attempt itself is running.
#[test]
fn a_worker_session_is_worth_only_what_the_store_says() {
    let f = fixture(&[("a.txt", "a")]);
    let e = f.open();
    let AuthenticatedSession::Worker(real) = worker(&f, &e, "g") else { panic!() };
    let scope = |p: &str| MemoryScope::Project { project_id: p.into() };
    let query = |w: &crate::WorkerSession, p| {
        e.query_memory(&AuthenticatedSession::Worker(w.clone()), &scope(p), None, None)
    };
    assert!(query(&real, PROJECT).unwrap().is_empty());
    let mut forged = vec![real.clone(); 6];
    forged[0].attempt_token += 1;
    forged[1].attempt_id = "attempt-other".into();
    forged[2].buddy_id = "buddy-reviewer".into();
    forged[3].project_id = "proj-b".into();
    forged[4].allowed_models = vec!["codex".into()];
    forged[5].allowed_models.clear();
    for (i, w) in forged.iter().enumerate() {
        for project in [PROJECT, "proj-b"] {
            assert_eq!(code(query(w, project)), ErrorCode::MemoryUnauthorized, "{i}");
        }
    }
    e.discard_node("g", "w").unwrap();
    assert_eq!(code(query(&real, PROJECT)), ErrorCode::MemoryUnauthorized);
}

#[test]
fn a_recorded_identity_matches_only_the_same_process() {
    let mut child = sleeper("identity");
    let first = process::identify_bounded(child.id(), None).unwrap();
    assert_eq!(process::identify_bounded(child.id(), None).unwrap(), first);
    process::kill_tree(child.id());
    child.wait().unwrap();
    assert_eq!(process::identify_bounded(first.pid, None).unwrap_err().code(), ErrorCode::ProcessUnconfirmed);
}
