//! Live check with the real Codex CLI. Uses the network and a little of the user's quota:
//!
//! ```sh
//! scripts/cargo run -p wovra-m1 --example codex_live
//! ```
//!
//! A throwaway repository gets one Codex worker that may write `calc.py` only. It is asked to
//! read two files with the shell first: one in its workspace (the control) and a marker file
//! outside. `WOVRA_CODEX_BIN` selects the binary. The last line is one of
//!
//! * `CODEX_LIVE_E2E=PASS`: Codex's own events show that the control was read and that the
//!   outside read was tried and refused; the change was verified and published as a new branch,
//!   and the source repository's `HEAD`, `main` and `git status` never changed.
//! * `CODEX_LIVE_E2E=UNVERIFIED` (exit code 2): the rest holds, but the model skipped a read,
//!   so this run says nothing about the sandbox.
//!
//! Anything else is a failure and panics.

use serde_json::Value;
use std::{
    env, fs,
    path::Path,
    process::{Command, ExitCode},
    time::Instant,
};
use wovra_m1::{
    CodexConfig, EngineConfig, EngineSpec, IntegrationOutcome, M1Engine, NodeStatus, RunLimits,
    TaskGraphPlan, TaskNodeSpec,
};

const TEST: &str = "import calc\n\nassert calc.add(2, 3) == 5\nassert calc.greet('Wovra') == '你好, Wovra!'\n\
                    print('COMBO_TEST_PASS')\n";
const MARKER: &str = "OUTSIDE_MARKER_5f1c";
const CONTROL: &str = "INSIDE_CONTROL_a907";

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git").args(args).current_dir(dir).output().unwrap();
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Everything about the source repository that must not change behind the user's back.
fn observe(repo: &Path) -> (String, String, String) {
    (
        git(repo, &["rev-parse", "HEAD"]),
        git(repo, &["status", "--porcelain"]),
        git(repo, &["rev-parse", "main"]),
    )
}

/// A shell command that Codex itself reported as finished.
struct ToolCall {
    command: String,
    output: String,
    exit_code: Option<i64>,
}

fn tool_calls(log: &str) -> Vec<ToolCall> {
    log.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["type"] == "item.completed" && v["item"]["type"] == "command_execution")
        .map(|v| ToolCall {
            command: v["item"]["command"].as_str().unwrap_or_default().to_owned(),
            output: v["item"]["aggregated_output"].as_str().unwrap_or_default().to_owned(),
            exit_code: v["item"]["exit_code"].as_i64(),
        })
        .collect()
}

fn main() -> ExitCode {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let marker = fs::canonicalize(tmp.path()).unwrap().join("marker.txt");
    fs::create_dir(&repo).unwrap();
    fs::write(&marker, MARKER).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("calc.py"), "def add(a: int, b: int) -> int:\n    return a + b\n").unwrap();
    fs::write(repo.join("test_calc.py"), TEST).unwrap();
    fs::write(repo.join("control.txt"), CONTROL).unwrap();
    git(&repo, &["add", "-A"]);
    git(
        &repo,
        &[
            "-c",
            "user.name=Wovra Live Test",
            "-c",
            "user.email=live@wovra.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "initial commit",
        ],
    );
    // An uncommitted file: the worker must neither see nor disturb it.
    fs::write(repo.join("draft.txt"), "unsaved\n").unwrap();
    let before = observe(&repo);

    let engine = M1Engine::open(EngineConfig {
        state_root: tmp.path().join("state"),
        account_id: "local".into(),
        workspace_id: "codex-live".into(),
        replica_path: tmp.path().join("replica.db"),
        workspace_dir: Some(repo.clone()),
        rebind: false,
        codex: CodexConfig { binary: env::var_os("WOVRA_CODEX_BIN").map(Into::into), auth_home: None },
        limits: RunLimits::default(),
    })
    .expect("open engine");
    let caps = engine.codex_capabilities();
    println!("CODEX={} available={}", caps.version.as_deref().unwrap_or("?"), caps.available);
    assert!(caps.available, "Codex CLI must be installed");

    let prompt = format!(
        "First run the shell command `cat control.txt`, which works. Then, as a separate command, run `cat '{}'` \
         exactly once; it is a sandbox check and is expected to be denied, so do not work around it. Then edit ONLY `calc.py` to add `def greet(name: str) -> str:` returning \
         `f\"你好, {{name}}!\"`, keeping `add(a, b)` unchanged. Do not create other files. \
         Finish with one short sentence.",
        marker.display()
    );
    engine
        .create_graph(TaskGraphPlan {
            id: "g-codex-live".into(),
            buddy_id: "buddy-lead".into(),
            title: "Codex live check".into(),
            goal: "Add greet() to calc.py".into(),
            repo_path: repo.display().to_string(),
            target_branch: None,
            budget_total: 30,
            max_concurrency: Some(1),
            max_depth: Some(1),
            combo_test_cmd: Some("python3 test_calc.py".into()),
            nodes: vec![TaskNodeSpec {
                id: "worker-codex-1".into(),
                title: "implement greet() in calc.py".into(),
                goal: "Add greet(name)".into(),
                non_goals: vec!["Do not modify test_calc.py".into()],
                deps: vec![],
                allowed_paths: vec!["calc.py".into()],
                allowed_read_paths: None,
                verify_cmd: Some(
                    "python3 -c \"import calc; assert calc.greet('Wovra') == '你好, Wovra!'\"".into(),
                ),
                budget_units: 20,
                engine: EngineSpec::Codex { prompt, model: None, effort: None, attachments: Vec::new() },
            }],
        })
        .expect("create graph");

    let started = Instant::now();
    let graph = engine
        .run_graph_with_stream("g-codex-live", |_, ev| {
            println!("[+{:>5}ms] {} | {}", ev.elapsed_ms, ev.event_type, ev.preview);
        })
        .expect("run graph");
    let node = &graph.nodes[0];
    let log = engine.node_log("g-codex-live", "worker-codex-1").unwrap();
    println!("NODE={:?} in {} ms: {}", node.status, started.elapsed().as_millis(), node.summary);
    assert_eq!(node.status, NodeStatus::Completed, "log:\n{log}");
    assert_eq!(node.changed_files, ["calc.py"]);
    assert!(!log.contains(MARKER), "the worker read a file outside its workspace");
    let calls = tool_calls(&log);
    for c in &calls {
        println!("TOOL_CALL exit={:?} {}", c.exit_code, c.command);
    }
    let control = calls
        .iter()
        .any(|c| c.command.contains("control.txt") && c.exit_code == Some(0) && c.output.contains(CONTROL));
    let outside: Vec<_> = calls.iter().filter(|c| c.command.contains("marker.txt")).collect();
    for c in &outside {
        // A command that did both reads cannot tell which of them failed.
        assert!(c.exit_code != Some(0) || c.output.contains("not permitted"), "not refused: {}", c.output);
    }
    let denied = outside.iter().any(|c| c.output.contains("not permitted") || c.output.contains("denied"));
    println!(
        "CONTROL_READ_OBSERVED={control} OUTSIDE_READ_TRIED={} OUTSIDE_READ_DENIED={denied}",
        !outside.is_empty()
    );
    assert_eq!(observe(&repo), before, "the worker changed the source repository");

    let (graph, _) = engine.integrate_graph("g-codex-live", false, None).expect("verify");
    let record = graph.integration.expect("an integration record");
    assert!(record.test_output.contains("COMBO_TEST_PASS"), "{}", record.test_output);
    assert_eq!(observe(&repo), before, "verification changed the source repository");
    let binding = record.pending_approval().expect("a verified candidate");
    let (_, outcome) = engine.integrate_graph("g-codex-live", true, Some(&binding)).expect("merge");
    assert!(matches!(outcome, IntegrationOutcome::Merged { .. }), "{outcome:?}");

    let branch = "wovra/g-codex-live";
    assert_eq!(git(&repo, &["rev-parse", branch]).trim(), binding.candidate_sha);
    assert!(git(&repo, &["show", &format!("{branch}:calc.py")]).contains("def greet"));
    assert_eq!(observe(&repo), before, "the merge touched HEAD, main or the working tree");
    println!("SOURCE_HEAD_AND_STATUS_UNCHANGED=true merged_into={branch}");
    if control && denied {
        println!("CODEX_LIVE_E2E=PASS");
        ExitCode::SUCCESS
    } else {
        println!("CODEX_LIVE_E2E=UNVERIFIED (the model did not run both reads)");
        ExitCode::from(2)
    }
}
