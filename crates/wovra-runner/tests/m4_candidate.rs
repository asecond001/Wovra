//! ADR-002 §1.5 and §1.6 against real Git repositories: composing baselines, building
//! candidates without touching the target, and finding out what became of a publish.
#![cfg(unix)]

use std::{collections::BTreeMap, fs, io::Write as _, os::unix::fs::symlink, path::Path, process::Stdio};
use wovra_protocol::{hex, sha256};
use wovra_runner::{
    BaselineManifest, BaselineSource, BuildCandidateOutcome, BuildCandidateSpec, CandidateBuild,
    CandidateBundle, CandidateSource, ComposeOutcome, ComposedBaseline, DurablePublishReceipt,
    DurablePublisherLock, GitObjectFormat, MAX_INTEGRATION_DIFF_BYTES, MultiMergeBasePolicy, PublishBinding,
    PublishReconcileOutcome as Outcome, PublisherRecord, RestrictedSnapshotBundle, Result, UpstreamArtifact,
    build_candidate_readonly, compose_baseline_deterministic, create_restricted_snapshot_with_baseline,
    handoff::git_safe, publish_preapproved_candidate_cas, read_durable_publish_receipts,
    reconcile_publish_after_disconnect, safe_cas_publish_bundle,
};

struct Repo {
    dir: tempfile::TempDir,
    root: String,
}

impl Repo {
    fn path(&self) -> &Path {
        self.dir.path()
    }
    fn git(&self, args: &[&str]) -> String {
        git(self.path(), args)
    }
    fn write(&self, file: &str, text: &str) {
        let path = self.path().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    fn commit(&self, message: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", message]);
        self.git(&["rev-parse", "HEAD"])
    }
    /// One commit on top of `on`, changing `file`. Leaves `main` checked out.
    fn branch(&self, on: &str, file: &str, text: &str) -> String {
        self.git(&["checkout", "-q", "--detach", on]);
        self.write(file, text);
        let oid = self.commit(file);
        self.git(&["checkout", "-q", "main"]);
        oid
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_safe(dir).args(args).output().unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn repo_in(format: &str) -> Repo {
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    let mut repo = Repo { dir, root: String::new() };
    repo.write("a.txt", "a\n");
    repo.write("b.txt", "b\n");
    repo.root = repo.commit("root");
    repo
}

/// Every file under `.git` with its content, ignoring `.git/wovra-publish-locks` where reconcile
/// atomically acquires the shared canonical publisher lock before scanning refs/receipts.
fn git_dir_state_excluding_publish_locks(repo: &Path) -> BTreeMap<String, String> {
    let mut out = git_dir_state(repo);
    let prefix = repo.join(".git/wovra-publish-locks").display().to_string();
    out.retain(|k, _| !k.starts_with(&prefix));
    out
}

/// Every file under `.git` with its content: refs, `HEAD`, index, logs and objects.
fn git_dir_state(repo: &Path) -> BTreeMap<String, String> {
    fn walk(dir: &Path, out: &mut BTreeMap<String, String>) {
        for e in fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.insert(path.display().to_string(), hex(&sha256(&fs::read(&path).unwrap())));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(&repo.join(".git"), &mut out);
    out
}

fn manifest(repo: &Repo, parents: &[&String]) -> BaselineManifest {
    BaselineManifest {
        repo_id: "repo-1".into(),
        git_object_format: GitObjectFormat::Sha1,
        trusted_root_oid: repo.root.clone(),
        source: BaselineSource::PreprovisionedLocalRepo {
            repo_id: "repo-1".into(),
            trusted_root_oid: repo.root.clone(),
        },
        prerequisite_oids: vec![],
        ordered_parents: parents.iter().map(|p| (*p).clone()).collect(),
        unique_ancestors: vec![],
        upstream_artifacts: vec![UpstreamArtifact { node_id: "n1".into(), sha256: "a".repeat(64) }],
    }
}

fn compose(repo: &Repo, m: &BaselineManifest) -> Result<ComposeOutcome> {
    let before = git_dir_state(repo.path());
    let r = compose_baseline_deterministic(repo.path(), "repo-1", m, None, &MultiMergeBasePolicy::FailClosed);
    assert_eq!(git_dir_state(repo.path()), before, "composing must only read");
    r
}

fn composed(r: Result<ComposeOutcome>) -> ComposedBaseline {
    match r.unwrap() {
        ComposeOutcome::Composed(c) => c,
        other => panic!("not composed: {other:?}"),
    }
}

/// Two commits that each merged both of two branches, so they have two best common ancestors.
fn criss_cross(repo: &Repo) -> (String, String, [String; 2]) {
    let x = repo.branch(&repo.root, "x.txt", "x\n");
    let y = repo.branch(&repo.root, "y.txt", "y\n");
    let merge = |a: &str, b: &str, file: &str| {
        repo.git(&["checkout", "-q", "--detach", a]);
        repo.git(&["merge", "-q", "--no-ff", "-m", "merge", b]);
        repo.write(file, "after\n");
        let oid = repo.commit(file);
        repo.git(&["checkout", "-q", "main"]);
        oid
    };
    let left = merge(&x, &y, "left.txt");
    let right = merge(&y, &x, "right.txt");
    (left, right, [x, y])
}

#[test]
fn manifest_is_strict_and_bound_to_its_digest() {
    let repo = repo_in("sha1");
    let m = manifest(&repo, &[&repo.root]);
    let (bytes, digest) = m.to_bytes().unwrap();
    assert_eq!(BaselineManifest::from_bytes_verified(&bytes, &digest).unwrap(), m);
    assert!(BaselineManifest::from_bytes_verified(&bytes, &"0".repeat(64)).is_err());

    let read = |v: &serde_json::Value| {
        let bytes = serde_json::to_vec(v).unwrap();
        BaselineManifest::from_bytes_verified(&bytes, &hex(&sha256(&bytes)))
    };
    let good = serde_json::to_value(&m).unwrap();
    assert!(read(&good).is_ok());
    type Change = fn(&mut serde_json::Value);
    let changes: [Change; 10] = [
        |v| v["extra"] = 1.into(),
        |v| v["source"]["extra"] = 1.into(),
        |v| v["source"]["trusted_root_oid"] = "b".repeat(40).into(),
        |v| v["git_object_format"] = "sha256".into(),
        |v| v["git_object_format"] = "md5".into(),
        |v| v["ordered_parents"] = serde_json::json!([]),
        |v| v["ordered_parents"] = serde_json::json!(["main"]),
        |v| v["ordered_parents"] = serde_json::json!(["a".repeat(40), "a".repeat(40)]),
        |v| v["upstream_artifacts"][0]["sha256"] = "x".into(),
        |v| drop(v.as_object_mut().unwrap().remove("prerequisite_oids")),
    ];
    for (i, change) in changes.iter().enumerate() {
        let mut v = good.clone();
        change(&mut v);
        assert!(read(&v).is_err(), "change {i} was accepted");
    }
}

#[test]
fn composing_is_deterministic_and_deaf_to_the_repository_configuration() {
    let repo = repo_in("sha1");
    let p1 = repo.branch(&repo.root, "a.txt", "a changed\n");
    let p2 = repo.branch(&repo.root, "b.txt", "b changed\n");
    let p3 = repo.branch(&repo.root, "c.txt", "new\r\n");
    let m = manifest(&repo, &[&p1, &p2, &p3]);
    let first = composed(compose(&repo, &m));
    assert_eq!(first.merge_bases, std::slice::from_ref(&repo.root));

    // Hooks, filters and a merge driver that would leave a trace, and line ending conversion.
    let trace = repo.path().join("trace");
    let touch = format!("touch '{}'; cat", trace.display());
    for (key, value) in [
        ("filter.evil.clean", touch.as_str()),
        ("filter.evil.smudge", &touch),
        ("merge.evil.driver", &touch),
        ("core.autocrlf", "true"),
        ("user.name", "Somebody"),
    ] {
        repo.git(&["config", key, value]);
    }
    fs::write(repo.path().join(".git/info/attributes"), "* filter=evil merge=evil text\n").unwrap();
    let hook = repo.path().join(".git/hooks/reference-transaction");
    fs::create_dir_all(hook.parent().unwrap()).unwrap();
    fs::write(&hook, format!("#!/bin/sh\ntouch '{}'\n", trace.display())).unwrap();
    fs::set_permissions(&hook, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let second = composed(compose(&repo, &m));
    assert_eq!(second, first);
    assert!(!trace.exists());

    // The bundle brings exactly the composed commit, with the parents in order.
    let bundle = repo.path().join("composed.bundle");
    fs::write(&bundle, first.bundle_bytes.unwrap()).unwrap();
    repo.git(&["fetch", "-q", bundle.to_str().unwrap(), "HEAD"]);
    let commit = repo.git(&["cat-file", "-p", &first.commit]);
    let parents: Vec<_> = commit.lines().filter_map(|l| l.strip_prefix("parent ")).collect();
    assert_eq!(parents, [&p1, &p2, &p3]);
    assert!(commit.contains("Wovra Runner <runner@wovra.local> 1700000000 +0000"), "{commit}");
    assert_eq!(repo.git(&["show", &format!("{}:a.txt", first.commit)]), "a changed");

    let other_order = composed(compose(&repo, &manifest(&repo, &[&p2, &p1, &p3])));
    assert_ne!(other_order.commit, first.commit);
    assert_eq!(other_order.tree, first.tree);

    let single = composed(compose(&repo, &manifest(&repo, &[&p1])));
    assert_eq!((single.commit, single.bundle_bytes), (p1, None));
}

#[test]
fn missing_objects_conflicts_and_foreign_repositories_do_not_compose() {
    let repo = repo_in("sha1");
    let p1 = repo.branch(&repo.root, "a.txt", "one\n");
    let p2 = repo.branch(&repo.root, "a.txt", "two\n");
    let gone = "d".repeat(40);
    for field in ["prerequisite", "parent", "ancestor"] {
        let mut m = manifest(&repo, &[&p1]);
        match field {
            "prerequisite" => m.prerequisite_oids.push(gone.clone()),
            "parent" => m.ordered_parents.push(gone.clone()),
            _ => m.unique_ancestors.push(gone.clone()),
        }
        let want = ComposeOutcome::PausedMissingPrerequisites { missing: vec![gone.clone()] };
        assert_eq!(compose(&repo, &m).unwrap(), want, "{field}");
    }
    assert_eq!(
        compose(&repo, &manifest(&repo, &[&p1, &p2])).unwrap(),
        ComposeOutcome::MergeConflict { conflicting_paths: vec!["a.txt".into()] }
    );

    // The commit is there, but a file of it is not.
    let blob = repo.git(&["rev-parse", &format!("{p1}:a.txt")]);
    let object = repo.path().join(format!(".git/objects/{}/{}", &blob[..2], &blob[2..]));
    fs::rename(&object, repo.path().join("moved")).unwrap();
    assert_eq!(
        compose(&repo, &manifest(&repo, &[&p1])).unwrap(),
        ComposeOutcome::PausedMissingPrerequisites { missing: vec![blob] }
    );

    let policy = MultiMergeBasePolicy::FailClosed;
    let m = manifest(&repo, &[&p2]);
    assert!(compose_baseline_deterministic(repo.path(), "repo-2", &m, None, &policy).is_err());
    let mut wrong_base = manifest(&repo, &[&p2, &repo.branch(&repo.root, "b.txt", "x\n")]);
    wrong_base.unique_ancestors = vec![p2.clone()];
    assert!(compose(&repo, &wrong_base).is_err());
    // A root that is not below the parent.
    let mut unrelated = manifest(&repo, &[&repo.root]);
    unrelated.trusted_root_oid = p2.clone();
    unrelated.source =
        BaselineSource::PreprovisionedLocalRepo { repo_id: "repo-1".into(), trusted_root_oid: p2 };
    assert!(compose(&repo, &unrelated).unwrap_err().to_string().contains("trusted root"));
}

#[test]
fn several_merge_bases_pause_unless_a_pinned_recursive_merge_is_allowed() {
    let repo = repo_in("sha1");
    let (left, right, mut bases) = criss_cross(&repo);
    bases.sort();
    let m = manifest(&repo, &[&left, &right]);
    match compose(&repo, &m).unwrap() {
        ComposeOutcome::PausedMultipleMergeBases { bases: mut found } => {
            found.sort();
            assert_eq!(found, bases);
        }
        other => panic!("{other:?}"),
    }
    let with = |git_version: &str| {
        let policy = MultiMergeBasePolicy::DeterministicRecursive { git_version: git_version.into() };
        compose_baseline_deterministic(repo.path(), "repo-1", &m, None, &policy)
    };
    assert!(with("git version 1.0").unwrap_err().to_string().contains("pinned"));
    let version = repo.git(&["--version"]);
    let merged = composed(with(&version));
    assert_eq!(merged, composed(with(&version)));
    assert_eq!(merged.merge_bases.len(), 2);

    // Building a candidate has the same rule.
    repo.git(&["update-ref", "refs/heads/main", &left]);
    let allowed = ["right.txt".to_owned()];
    let spec = graph(&left, &allowed, std::slice::from_ref(&right), &MultiMergeBasePolicy::FailClosed);
    assert!(matches!(
        build_candidate_readonly(repo.path(), &spec).unwrap(),
        BuildCandidateOutcome::NotComposed(ComposeOutcome::PausedMultipleMergeBases { .. })
    ));
}

#[test]
fn an_empty_sha256_repository_composes_from_a_root_bundle() {
    let origin = repo_in("sha256");
    let p1 = origin.branch(&origin.root, "a.txt", "one\n");
    let p2 = origin.branch(&origin.root, "b.txt", "two\n");
    origin.git(&["update-ref", "refs/heads/p1", &p1]);
    origin.git(&["update-ref", "refs/heads/p2", &p2]);
    let file = origin.path().join("root.bundle");
    origin.git(&["bundle", "create", "-q", file.to_str().unwrap(), "main", "p1", "p2"]);
    let bundle = fs::read(&file).unwrap();
    let bundle_sha = hex(&sha256(&bundle));

    let mut m = manifest(&origin, &[&p1, &p2]);
    m.git_object_format = GitObjectFormat::Sha256;
    m.source = BaselineSource::RootBundle {
        verify_digest: BaselineManifest::root_bundle_verify_digest(
            "repo-1",
            GitObjectFormat::Sha256,
            &origin.root,
            &bundle_sha,
        ),
        sha256: bundle_sha.clone(),
    };
    let empty = tempfile::tempdir().unwrap();
    git(empty.path(), &["init", "-q", "--object-format=sha256"]);
    let run = |m: &BaselineManifest, b: Option<&[u8]>| {
        compose_baseline_deterministic(empty.path(), "repo-1", m, b, &MultiMergeBasePolicy::FailClosed)
    };
    let c = composed(run(&m, Some(&bundle)));
    assert_eq!(c.commit.len(), 64);
    assert_eq!(
        run(&m, None).unwrap(),
        ComposeOutcome::PausedMissingPrerequisites { missing: vec![format!("root_bundle:{bundle_sha}")] }
    );
    assert!(run(&m, Some(&bundle[1..])).is_err());
    let mut other_repo = m.clone();
    other_repo.repo_id = "repo-2".into();
    assert!(other_repo.validate().is_err(), "the bundle was issued for repo-1");

    let sha1 = repo_in("sha1");
    let policy = MultiMergeBasePolicy::FailClosed;
    assert!(compose_baseline_deterministic(sha1.path(), "repo-1", &m, Some(&bundle), &policy).is_err());
    let nowhere = tempfile::tempdir().unwrap();
    assert!(compose_baseline_deterministic(nowhere.path(), "repo-1", &m, None, &policy).is_err());
}

fn graph<'a>(
    target: &'a str,
    allowed_paths: &'a [String],
    ordered_parents: &'a [String],
    merge_policy: &'a MultiMergeBasePolicy,
) -> BuildCandidateSpec<'a> {
    BuildCandidateSpec {
        expected_target_sha: target,
        allowed_paths,
        commit_message: "candidate",
        source: CandidateSource::GraphIntegration { ordered_parents, upstream_bundles: &[], merge_policy },
    }
}

fn from_snapshot<'a>(
    target: &'a str,
    allowed_paths: &'a [String],
    snap: &'a RestrictedSnapshotBundle,
) -> BuildCandidateSpec<'a> {
    BuildCandidateSpec {
        expected_target_sha: target,
        allowed_paths,
        commit_message: "candidate",
        source: CandidateSource::RestrictedSnapshot {
            snapshot_bytes: &snap.bytes,
            snapshot_sha256: &snap.sha256,
            baseline_commit: target,
        },
    }
}

/// Builds, and checks that nothing at all in `.git` is different afterwards.
fn build(repo: &Repo, spec: &BuildCandidateSpec<'_>) -> Result<CandidateBuild> {
    let before = git_dir_state(repo.path());
    let r = build_candidate_readonly(repo.path(), spec);
    assert_eq!(git_dir_state(repo.path()), before, "building must only read");
    r.map(|o| match o {
        BuildCandidateOutcome::Built(c) => *c,
        other => panic!("not built: {other:?}"),
    })
}

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

/// Edits given as `Some(text)` or `None` for deleted, packed as a restricted executor would.
fn snapshot(edits: &[(&str, Option<&str>)]) -> (Vec<String>, RestrictedSnapshotBundle) {
    let work = tempfile::tempdir().unwrap();
    for (path, text) in edits {
        if let Some(text) = text {
            let full = work.path().join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, text).unwrap();
        }
    }
    let paths: Vec<String> = edits.iter().map(|(p, _)| (*p).to_owned()).collect();
    let delivered = paths.iter().cloned().collect();
    let snap = create_restricted_snapshot_with_baseline(work.path(), &paths, Some(&delivered)).unwrap();
    (paths, snap)
}

#[test]
fn a_snapshot_candidate_keeps_everything_it_was_not_told_about() {
    let repo = repo_in("sha1");
    repo.write("dir/secret.txt", "undisclosed\n");
    repo.write("run.sh", "#!/bin/sh\n");
    fs::set_permissions(repo.path().join("run.sh"), std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .unwrap();
    symlink("missing-target", repo.path().join("dangling")).unwrap();
    symlink("a.txt", repo.path().join("link")).unwrap();
    let target = repo.commit("more");
    let (paths, snap) =
        snapshot(&[("a.txt", Some("changed\r\n")), ("dir/new.txt", Some("new\n")), ("b.txt", None)]);
    let c = build(&repo, &from_snapshot(&target, &paths, &snap)).unwrap();
    assert_eq!(c.diff.changed_paths, ["a.txt", "b.txt", "dir/new.txt"]);
    assert_eq!(c.diff.sha256, hex(&sha256(&c.diff.bytes)));
    assert_eq!(build(&repo, &from_snapshot(&target, &paths, &snap)).unwrap(), c, "same input, same result");

    let published =
        safe_cas_publish_bundle(repo.path(), "main", "wovra/t1", &target, &c.candidate_sha, &c.bundle_bytes)
            .unwrap();
    assert_eq!(published, c.candidate_sha);
    let tree = |c: &str| repo.git(&["ls-tree", "-r", c]);
    let unchanged = |c: &str| {
        let keep = ["dir/secret.txt", "run.sh", "dangling", "link"];
        tree(c).lines().filter(|l| keep.iter().any(|k| l.ends_with(k))).map(str::to_owned).collect::<Vec<_>>()
    };
    assert_eq!(unchanged(&target).len(), 4);
    assert_eq!(unchanged(&published), unchanged(&target));
    assert!(!tree(&published).contains("b.txt"));
    assert_eq!(repo.git(&["show", &format!("{published}:a.txt")]), "changed");
    assert_eq!(repo.git(&["rev-parse", "main"]), target);
}

#[test]
fn a_candidate_outside_its_write_set_or_baseline_is_refused() {
    let repo = repo_in("sha1");
    let (paths, snap) = snapshot(&[("a.txt", Some("x\n")), ("b.txt", None)]);
    let base = from_snapshot(&repo.root, &paths, &snap);
    let refused = |spec: &BuildCandidateSpec<'_>| build(&repo, spec).unwrap_err().to_string();

    let only_a = strings(&["a.txt"]);
    assert!(refused(&BuildCandidateSpec { allowed_paths: &only_a, ..base }).contains("out-of-scope"));
    for bad in [&[][..], &strings(&["../a.txt"]), &strings(&["a.txt", ".env"])] {
        assert!(refused(&BuildCandidateSpec { allowed_paths: bad, ..base }).contains("write set"), "{bad:?}");
    }
    assert!(refused(&BuildCandidateSpec { expected_target_sha: "main", ..base }).contains("immutable"));
    let moved = repo.branch(&repo.root, "c.txt", "c\n");
    assert!(
        refused(&BuildCandidateSpec { expected_target_sha: &moved, ..base }).contains("not on the target")
    );
    let digest = CandidateSource::RestrictedSnapshot {
        snapshot_bytes: &snap.bytes,
        snapshot_sha256: &"0".repeat(64),
        baseline_commit: &repo.root,
    };
    assert!(refused(&BuildCandidateSpec { source: digest, ..base }).contains("sha256"));

    // A file where the target has a directory must not take the directory's files with it.
    repo.write("dir/secret.txt", "undisclosed\n");
    let target = repo.commit("dir");
    let (paths, over_dir) = snapshot(&[("dir", Some("now a file\n"))]);
    build(&repo, &from_snapshot(&target, &paths, &over_dir)).unwrap_err();
    let (paths, rm_dir) = snapshot(&[("dir", None)]);
    assert!(refused(&from_snapshot(&target, &paths, &rm_dir)).contains("could not be deleted"));
}

#[test]
fn a_graph_candidate_merges_upstream_results_within_the_write_set() {
    let repo = repo_in("sha1");
    let n1 = repo.branch(&repo.root, "a.txt", "one\n");
    let n2 = repo.branch(&repo.root, "b.txt", "two\n");
    let policy = MultiMergeBasePolicy::FailClosed;
    let parents = [n1.clone(), n2.clone()];
    let allowed = strings(&["a.txt", "b.txt"]);
    let c = build(&repo, &graph(&repo.root, &allowed, &parents, &policy)).unwrap();
    assert_eq!(c.diff.changed_paths, allowed);
    assert_eq!(c.diff.base_commit, repo.root);
    safe_cas_publish_bundle(repo.path(), "main", "wovra/g1", &repo.root, &c.candidate_sha, &c.bundle_bytes)
        .unwrap();

    let e = build(&repo, &graph(&repo.root, &allowed[..1], &parents, &policy)).unwrap_err().to_string();
    assert!(e.contains("\"b.txt\" outside the write set"), "{e}");
    assert!(build(&repo, &graph(&repo.root, &allowed, &[], &policy)).is_err());

    // A target without the upstream commits gets them from their bundles.
    let clone = tempfile::tempdir().unwrap();
    git(clone.path(), &["init", "-q", "-b", "main"]);
    git(clone.path(), &["fetch", "-q", repo.path().to_str().unwrap(), "main:refs/heads/up"]);
    let spec = graph(&repo.root, &allowed, &parents, &policy);
    assert!(matches!(
        build_candidate_readonly(clone.path(), &spec).unwrap(),
        BuildCandidateOutcome::NotComposed(ComposeOutcome::PausedMissingPrerequisites { missing })
            if missing == parents
    ));
    let bundle = |tip: &str| {
        let file = repo.path().join("node.bundle");
        repo.git(&["update-ref", "refs/heads/node", tip]);
        let not_root = format!("^{}", repo.root);
        repo.git(&["bundle", "create", "-q", file.to_str().unwrap(), "refs/heads/node", &not_root]);
        fs::read(&file).unwrap()
    };
    let (b1, b2) = (bundle(&n1), bundle(&n2));
    let source = CandidateSource::GraphIntegration {
        ordered_parents: &parents,
        upstream_bundles: &[&b1, &b2],
        merge_policy: &policy,
    };
    let same = build_candidate_readonly(clone.path(), &BuildCandidateSpec { source, ..spec }).unwrap();
    let BuildCandidateOutcome::Built(same) = same else { panic!("{same:?}") };
    assert_eq!(same.candidate_sha, c.candidate_sha);
    assert_eq!(same.diff, c.diff);

    let clash = repo.branch(&repo.root, "a.txt", "other\n");
    let spec_parents = [n1, clash];
    let spec = graph(&repo.root, &allowed, &spec_parents, &policy);
    assert!(matches!(
        build_candidate_readonly(repo.path(), &spec).unwrap(),
        BuildCandidateOutcome::NotComposed(ComposeOutcome::MergeConflict { conflicting_paths })
            if conflicting_paths == ["a.txt"]
    ));
}

#[test]
fn a_diff_over_64_mib_fails_closed() {
    let repo = repo_in("sha1");
    // Every two bytes of this take three in the diff.
    let text = "x\n".repeat(MAX_INTEGRATION_DIFF_BYTES / 3 + 1);
    let (paths, snap) = snapshot(&[("big.txt", Some(&text))]);
    let e = build(&repo, &from_snapshot(&repo.root, &paths, &snap)).unwrap_err().to_string();
    assert!(e.contains("ERR_DIFF_INCOMPLETE"), "{e}");
}

#[test]
fn reconciling_looks_for_the_publish_first_and_guesses_nothing() {
    let repo = repo_in("sha1");
    let target = repo.root.clone();
    let candidate = repo.branch(&target, "a.txt", "candidate\n");
    let publish_ref = "refs/heads/wovra/t1";
    let intent = DurablePublishReceipt {
        effect_id: "eff-1".into(),
        send_gen: 1,
        binding_digest: "b".repeat(64),
        publisher_device_id: "mac-pub-1".into(),
        target_branch: "main".into(),
        expected_target_sha: target.clone(),
        publish_ref: publish_ref.into(),
        candidate_sha: candidate.clone(),
        committed: false,
    };
    let committed = DurablePublishReceipt { committed: true, ..intent.clone() };
    let ask_at = |dir: &Path, record: PublisherRecord<'_>| {
        reconcile_publish_after_disconnect(dir, "main", &target, publish_ref, &candidate, record)
    };
    let ask = |record: PublisherRecord<'_>| {
        let before = git_dir_state_excluding_publish_locks(repo.path());
        let r = ask_at(repo.path(), record);
        assert_eq!(git_dir_state_excluding_publish_locks(repo.path()), before);
        r
    };
    let unknown = |r: Outcome| matches!(r, Outcome::FrozenUnknown { .. });
    use PublisherRecord::{Absent, Found, Unreadable};

    // Not published, target unchanged:
    // - Absent (never started) -> ConfirmedNotPublished.
    // - Unsettled in-flight durable intent (committed = false) -> MUST freeze as FrozenUnknown!
    assert_eq!(ask(Absent), Outcome::ConfirmedNotPublished);
    assert!(unknown(ask(Found(&intent))), "unsettled in-flight intent must freeze as Unknown");
    assert!(unknown(ask(Unreadable)));
    assert!(unknown(ask(Found(&committed))), "recorded as done, but the ref is gone");

    // Not published, target moved.
    repo.write("b.txt", "somebody else\n");
    let moved = repo.commit("moved");
    let drifted = Outcome::TargetDriftedNeedsReapproval { current_target: Some(moved) };
    assert_eq!(ask(Absent), drifted);
    assert!(unknown(ask(Found(&intent))), "unsettled intent stays FrozenUnknown even if target moved");
    assert!(unknown(ask(Unreadable)));

    // Published. That the target moved on does not matter.
    repo.git(&["update-ref", publish_ref, &candidate]);
    assert_eq!(ask(Found(&committed)), Outcome::AlreadyPublishedDone);
    assert_eq!(ask(Found(&intent)), Outcome::AlreadyPublishedDone, "crashed before noting the success");
    assert!(unknown(ask(Absent)));
    assert!(unknown(ask(Unreadable)));
    let other = DurablePublishReceipt { candidate_sha: target.clone(), ..committed.clone() };
    assert!(unknown(ask(Found(&other))));

    // Something else is there, or nothing readable.
    repo.git(&["update-ref", publish_ref, &target]);
    assert!(unknown(ask(Found(&committed))));
    fs::write(repo.path().join(".git").join(publish_ref), "garbage\n").unwrap();
    assert!(unknown(ask(Found(&intent))));

    // Another repository, no repository, and a directory inside of one.
    let elsewhere = repo_in("sha1");
    elsewhere.git(&["commit", "-q", "--amend", "--allow-empty", "-m", "different root"]);
    elsewhere.git(&["reflog", "expire", "--expire=now", "--all"]);
    elsewhere.git(&["gc", "-q", "--prune=now"]);
    assert!(unknown(ask_at(elsewhere.path(), Found(&intent))));
    assert!(unknown(ask_at(&repo.path().join("gone"), Found(&intent))));
    fs::create_dir(repo.path().join("sub")).unwrap();
    assert!(unknown(ask_at(&repo.path().join("sub"), Found(&intent))));
    // Never the target branch itself.
    let r = reconcile_publish_after_disconnect(
        repo.path(),
        "main",
        &target,
        "refs/heads/main",
        &candidate,
        Absent,
    );
    assert!(unknown(r));
}

/// P0 #3: Hard-forbid direct publish to `target_branch` (even when unchecked-out!) and enforce
/// pre-approved frozen `CandidateBundle` + `expected_candidate_sha` without rebuilding.
#[test]
fn publish_forbids_target_branch_and_enforces_preapproved_candidate_sha() {
    let repo = repo_in("sha1");
    let target = repo.root.clone();
    let (paths, snap) = snapshot(&[("a.txt", Some("preapproved\n"))]);
    let built = build(&repo, &from_snapshot(&target, &paths, &snap)).unwrap();

    // Detach HEAD so `main` is NOT checked out: `publish_branch == target_branch` MUST STILL FAIL!
    repo.git(&["checkout", "-q", "--detach", &target]);
    let direct_err = safe_cas_publish_bundle(
        repo.path(),
        "main",
        "main",
        &target,
        &built.candidate_sha,
        &built.bundle_bytes,
    )
    .unwrap_err();
    assert!(direct_err.to_string().contains("distinct"), "{direct_err}");

    // Any branch outside `wovra/<id>` is also refused.
    let non_review_err = safe_cas_publish_bundle(
        repo.path(),
        "main",
        "feature/direct",
        &target,
        &built.candidate_sha,
        &built.bundle_bytes,
    )
    .unwrap_err();
    assert!(non_review_err.to_string().contains("wovra/"), "{non_review_err}");

    let binding = PublishBinding {
        effect_id: "eff-preapproved-1",
        send_gen: 1,
        binding_digest: &"c".repeat(64),
        publisher_device_id: "mac-pub-1",
    };
    let bundle = CandidateBundle {
        candidate_sha: &built.candidate_sha,
        bundle_bytes: &built.bundle_bytes,
        bundle_sha256: &built.bundle_sha256,
    };

    // Missing or mismatched expected_candidate_sha MUST fail closed.
    assert!(
        publish_preapproved_candidate_cas(repo.path(), "main", "wovra/pre-1", &target, "", bundle, binding)
            .is_err()
    );
    let wrong_sha = "f".repeat(40);
    assert!(
        publish_preapproved_candidate_cas(
            repo.path(),
            "main",
            "wovra/pre-1",
            &target,
            &wrong_sha,
            bundle,
            binding,
        )
        .is_err()
    );
    let tampered_digest = CandidateBundle { bundle_sha256: &"0".repeat(64), ..bundle };
    assert!(
        publish_preapproved_candidate_cas(
            repo.path(),
            "main",
            "wovra/pre-1",
            &target,
            &built.candidate_sha,
            tampered_digest,
            binding,
        )
        .is_err()
    );
    assert!(repo.git(&["branch", "--list", "wovra/pre-1"]).is_empty());

    // Valid pre-approved publish succeeds and writes a durable committed receipt under `.git/wovra-publish-locks/`.
    let receipt = publish_preapproved_candidate_cas(
        repo.path(),
        "main",
        "wovra/pre-1",
        &target,
        &built.candidate_sha,
        bundle,
        binding,
    )
    .unwrap();
    assert!(receipt.committed);
    assert_eq!(receipt.candidate_sha, built.candidate_sha);
    assert_eq!(repo.git(&["rev-parse", "refs/heads/wovra/pre-1"]), built.candidate_sha);
    assert_eq!(repo.git(&["rev-parse", "refs/heads/main"]), target);
    let stored = read_durable_publish_receipts(repo.path(), "refs/heads/wovra/pre-1").unwrap();
    assert_eq!(stored, vec![receipt.clone()]);
    assert_eq!(
        reconcile_publish_after_disconnect(
            repo.path(),
            "main",
            &target,
            "refs/heads/wovra/pre-1",
            &built.candidate_sha,
            PublisherRecord::Found(&receipt),
        ),
        Outcome::AlreadyPublishedDone
    );
}

/// P0 #4: Pause an active `git update-ref --stdin` transaction at `prepare` and prove
/// reconciliation returns `FrozenUnknown` (NEVER `ConfirmedNotPublished`) both with AND without
/// the durable publisher lock held, then converges to `AlreadyPublishedDone` after commit.
#[test]
fn reconcile_freezes_unknown_while_git_update_ref_is_paused_at_prepare() {
    let repo = repo_in("sha1");
    let target = repo.root.clone();
    let candidate = repo.branch(&target, "a.txt", "prepared\n");
    let publish_ref = "refs/heads/wovra/paused-prepare";
    let mut receipt = DurablePublishReceipt {
        effect_id: "eff-prepare-1".into(),
        send_gen: 2,
        binding_digest: "e".repeat(64),
        publisher_device_id: "mac-pub-1".into(),
        target_branch: "main".into(),
        expected_target_sha: target.clone(),
        publish_ref: publish_ref.into(),
        candidate_sha: candidate.clone(),
        committed: false,
    };

    // 1. Acquire durable publisher lock, persist unsettled intent, and pause `git update-ref` at `prepare`.
    let lock = DurablePublisherLock::acquire(repo.path(), publish_ref).unwrap();
    lock.write_receipt(&receipt).unwrap();

    let mut child = git_safe(repo.path())
        .args(["update-ref", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "start\nverify refs/heads/main {target}\ncreate {publish_ref} {candidate}\nprepare")
        .unwrap();
    stdin.flush().unwrap();

    // Wait briefly for Git to materialize the ref lockfile at `prepare`.
    let ref_lock = repo.path().join(".git").join(format!("{publish_ref}.lock"));
    for _ in 0..50 {
        if ref_lock.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(ref_lock.exists(), "git update-ref prepare must hold ref lock");

    // While lock + prepare are active: MUST return FrozenUnknown, NEVER ConfirmedNotPublished!
    let while_locked = reconcile_publish_after_disconnect(
        repo.path(),
        "main",
        &target,
        publish_ref,
        &candidate,
        PublisherRecord::Absent,
    );
    assert!(
        matches!(while_locked, Outcome::FrozenUnknown { .. }),
        "active lock + prepared tx must freeze as Unknown, got: {while_locked:?}"
    );

    // Even if the advisory lock were released while Git's `prepare` lockfile or on-disk unsettled
    // intent still exists, reconciliation STILL MUST return FrozenUnknown!
    drop(lock);
    let while_prepared_only = reconcile_publish_after_disconnect(
        repo.path(),
        "main",
        &target,
        publish_ref,
        &candidate,
        PublisherRecord::Absent,
    );
    assert!(
        matches!(while_prepared_only, Outcome::FrozenUnknown { .. }),
        "prepared git update-ref without advisory lock must STILL freeze as Unknown, got: {while_prepared_only:?}"
    );

    // Now finish committing the paused transaction and mark the durable receipt committed.
    writeln!(stdin, "commit").unwrap();
    stdin.flush().unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let lock = DurablePublisherLock::acquire(repo.path(), publish_ref).unwrap();
    receipt.committed = true;
    lock.write_receipt(&receipt).unwrap();
    drop(lock);

    assert_eq!(
        reconcile_publish_after_disconnect(
            repo.path(),
            "main",
            &target,
            publish_ref,
            &candidate,
            PublisherRecord::Found(&receipt),
        ),
        Outcome::AlreadyPublishedDone
    );
}

/// Round-2 P0 #3: On a brand-new repository where NO `.git/wovra-publish-locks/` directory or
/// lockfile existed beforehand, pausing the VERY FIRST publisher at `prepare: ok` (before any
/// receipt file is even written!) MUST cause `reconcile_publish_after_disconnect` to contend on
/// the same canonical per-ref lockfile and return `FrozenUnknown` (NEVER `ConfirmedNotPublished`)!
#[test]
fn first_publisher_paused_at_prepare_with_no_prior_lockfile_freezes_unknown() {
    let repo = repo_in("sha1");
    let target = repo.root.clone();
    let candidate = repo.branch(&target, "a.txt", "first-publisher\n");
    let publish_ref = "refs/heads/wovra/first-pub-1";
    let locks_dir = repo.path().join(".git/wovra-publish-locks");
    assert!(!locks_dir.exists(), "repo must start with NO prior lock directory");

    // First publisher acquires the canonical lockfile (creating it for the first time) and pauses
    // `git update-ref --stdin` at `prepare` BEFORE writing any receipt file!
    let lock = DurablePublisherLock::acquire(repo.path(), publish_ref).unwrap();
    assert!(locks_dir.is_dir());

    let mut child = git_safe(repo.path())
        .args(["update-ref", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "start\nverify refs/heads/main {target}\ncreate {publish_ref} {candidate}\nprepare")
        .unwrap();
    stdin.flush().unwrap();

    // Wait for `prepare: ok` on stdout so Git has staged the prepared transaction.
    let ref_lock = repo.path().join(".git").join(format!("{publish_ref}.lock"));
    for _ in 0..50 {
        if ref_lock.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(ref_lock.exists(), "first publisher prepare must materialize ref lock");

    // Reconcile MUST atomically open the same canonical lockfile, hit WouldBlock, and return FrozenUnknown!
    let during = reconcile_publish_after_disconnect(
        repo.path(),
        "main",
        &target,
        publish_ref,
        &candidate,
        PublisherRecord::Absent,
    );
    assert!(
        matches!(during, Outcome::FrozenUnknown { .. }),
        "reconcile during first publisher prepare MUST return FrozenUnknown, got: {during:?}"
    );

    // Abort cleanly and drop lock -> now reconcile confirms not published.
    writeln!(stdin, "abort").unwrap();
    stdin.flush().unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    drop(lock);

    assert_eq!(
        reconcile_publish_after_disconnect(
            repo.path(),
            "main",
            &target,
            publish_ref,
            &candidate,
            PublisherRecord::Absent,
        ),
        Outcome::ConfirmedNotPublished
    );
}

/// P1 #6: `RootBundle` uses a truly isolated empty scratch repo with ZERO alternates, and an
/// incremental bundle with a missing prerequisite deterministically maps to
/// `PausedMissingPrerequisites` in BOTH an empty repo AND a populated repo!
#[test]
fn root_bundle_is_isolated_and_incremental_missing_prereq_pauses_in_empty_and_populated_repos() {
    let origin = repo_in("sha1");
    let mid = origin.branch(&origin.root, "a.txt", "mid\n");
    let tip = origin.branch(&mid, "b.txt", "tip\n");

    // 1. RootBundle with ONLY `root` (omitting `mid`) against `origin` (which DOES have `mid`
    // locally!): MUST NOT borrow `mid` from `origin`'s local objects!
    let root_only_path = origin.path().join("root-only.bundle");
    origin.git(&["bundle", "create", "-q", root_only_path.to_str().unwrap(), "main"]);
    let root_only = fs::read(&root_only_path).unwrap();
    let root_only_sha = hex(&sha256(&root_only));
    let mut root_m = manifest(&origin, &[&mid]);
    root_m.source = BaselineSource::RootBundle {
        verify_digest: BaselineManifest::root_bundle_verify_digest(
            "repo-1",
            GitObjectFormat::Sha1,
            &origin.root,
            &root_only_sha,
        ),
        sha256: root_only_sha,
    };
    let iso_outcome = compose_baseline_deterministic(
        origin.path(),
        "repo-1",
        &root_m,
        Some(&root_only),
        &MultiMergeBasePolicy::FailClosed,
    )
    .unwrap();
    assert_eq!(iso_outcome, ComposeOutcome::PausedMissingPrerequisites { missing: vec![mid.clone()] });

    // 2. Create an incremental bundle `mid..tip` (prerequisite is `mid`).
    origin.git(&["update-ref", "refs/heads/tip", &tip]);
    let inc_path = origin.path().join("inc.bundle");
    let not_mid = format!("^{mid}");
    origin.git(&["bundle", "create", "-q", inc_path.to_str().unwrap(), "refs/heads/tip", &not_mid]);
    let inc_bundle = fs::read(&inc_path).unwrap();
    let inc_sha = hex(&sha256(&inc_bundle));

    let empty = tempfile::tempdir().unwrap();
    git(empty.path(), &["init", "-q", "-b", "main"]);
    let populated = tempfile::tempdir().unwrap();
    git(populated.path(), &["init", "-q", "-b", "main"]);
    git(populated.path(), &["fetch", "-q", origin.path().to_str().unwrap(), "main:refs/heads/up"]);

    // 2a. `compose_baseline_deterministic` with incremental RootBundle -> PausedMissingPrerequisites
    // in BOTH empty repo AND populated repo (even in `origin` which has `mid` locally!).
    let mut inc_m = manifest(&origin, &[&tip]);
    inc_m.source = BaselineSource::RootBundle {
        verify_digest: BaselineManifest::root_bundle_verify_digest(
            "repo-1",
            GitObjectFormat::Sha1,
            &origin.root,
            &inc_sha,
        ),
        sha256: inc_sha,
    };
    for (label, dir) in [("empty", empty.path()), ("populated", populated.path()), ("origin", origin.path())]
    {
        let out = compose_baseline_deterministic(
            dir,
            "repo-1",
            &inc_m,
            Some(&inc_bundle),
            &MultiMergeBasePolicy::FailClosed,
        )
        .unwrap();
        assert_eq!(
            out,
            ComposeOutcome::PausedMissingPrerequisites { missing: vec![mid.clone()] },
            "compose_baseline_deterministic in {label} repo"
        );
    }

    // 2b. `build_candidate_readonly` (GraphIntegration) with incremental bundle missing `mid` ->
    // `NotComposed(PausedMissingPrerequisites)` in BOTH empty repo AND populated repo!
    let allowed = strings(&["a.txt", "b.txt"]);
    let parents = [tip.clone()];
    let bundles = [inc_bundle.as_slice()];
    let policy = MultiMergeBasePolicy::FailClosed;
    let spec = BuildCandidateSpec {
        expected_target_sha: &origin.root,
        allowed_paths: &allowed,
        commit_message: "inc",
        source: CandidateSource::GraphIntegration {
            ordered_parents: &parents,
            upstream_bundles: &bundles,
            merge_policy: &policy,
        },
    };
    for (label, dir) in [("empty", empty.path()), ("populated", populated.path())] {
        let out = build_candidate_readonly(dir, &spec).unwrap();
        assert_eq!(
            out,
            BuildCandidateOutcome::NotComposed(ComposeOutcome::PausedMissingPrerequisites {
                missing: vec![mid.clone()],
            }),
            "build_candidate_readonly in {label} repo"
        );
    }
}
