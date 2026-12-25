//! End-to-end live Codex isolated Worker test:
//! 1. Initializes an isolated demo Git repo (calc.py + test_calc.py).
//! 2. Dispatches a real `Codex` Worker through `M1Engine` in an isolated Git clone
//!    with `--sandbox workspace-write --json`, restricted to `allowed_paths = ["calc.py"]`.
//! 3. Prints every JSONL event in real time with monotonic ms timestamps.
//! 4. Verifies the original repo stayed untouched until the single Integrator runs
//!    the combo test (`python3 test_calc.py`) and performs CAS merge into `main`.

use std::{fs, path::Path, process::Command, time::Instant};
use wovra_m1::{
    EngineSpec, IntegrationOutcome, M1Engine, TaskGraphPlan, TaskNodeSpec, git_iso,
};

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git").args(args).current_dir(dir).output().unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn main() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("state");
    fs::create_dir_all(&repo).unwrap();

    // Seed clean demo repo
    git(&repo, &["init", "-b", "main"]);
    git(&repo, &["config", "user.name", "Wovra Live Test"]);
    git(&repo, &["config", "user.email", "live@wovra.local"]);
    fs::write(
        repo.join("calc.py"),
        "def add(a: int, b: int) -> int:\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        repo.join("test_calc.py"),
        "import calc\n\nassert calc.add(2, 3) == 5\nassert hasattr(calc, 'greet'), 'missing greet()'\nassert calc.greet('Wovra') == '你好, Wovra!'\nprint('COMBO_TEST_PASS')\n",
    )
    .unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "--quiet", "-m", "initial commit"]);

    let base_head = git_iso::head_commit(&repo).unwrap();
    let engine = M1Engine::open(&state, "mac-live").expect("open M1Engine");
    let caps = engine.codex_capabilities();
    println!("CODEX_CAPS={}", serde_json::to_string(&caps).unwrap());
    assert!(caps.available, "codex CLI must be installed");

    let plan = TaskGraphPlan {
        id: "g-codex-live".into(),
        buddy_id: "buddy-lead".into(),
        goal: "Real Codex isolated worker streaming & integration test".into(),
        repo_path: repo.display().to_string(),
        target_branch: "main".into(),
        budget_total: 30,
        max_concurrency: Some(1),
        max_depth: Some(2),
        combo_test_cmd: Some("python3 test_calc.py".into()),
        nodes: vec![TaskNodeSpec {
            id: "worker-codex-1".into(),
            title: "Codex Worker: implement greet() in calc.py".into(),
            goal: "Add greet(name: str) -> str returning f'你好, {name}!' in calc.py".into(),
            non_goals: vec!["Do not modify test_calc.py".into()],
            deps: vec![],
            allowed_paths: vec!["calc.py".into()],
            verify_cmd: Some("python3 -c \"import calc; assert calc.greet('Wovra') == '你好, Wovra!'\"".into()),
            budget_units: 20,
            depth: 1,
            engine: EngineSpec::Codex {
                prompt: "Edit ONLY `calc.py` to add `def greet(name: str) -> str:` that returns `f\"你好, {name}!\"`, keeping `add(a, b)` unchanged. Do not modify `test_calc.py` or create extra files. Keep your final reply to one short sentence.".into(),
                model: None,
            },
        }],
    };

    engine.create_graph(plan).expect("create_graph");
    let t0 = Instant::now();
    println!("==> Starting real Codex isolated Worker...");
    let (graph, ran) = engine
        .run_next_wave_with_stream("g-codex-live", |node_id, ev| {
            println!("[+{:>5}ms] [{}] {} | {}", ev.elapsed_ms, node_id, ev.event_type, ev.preview);
        })
        .expect("run_next_wave_with_stream");
    let worker_elapsed_ms = t0.elapsed().as_millis();
    println!("==> Worker wave {:?} finished in {} ms, graph status={:?}", ran, worker_elapsed_ms, graph.status);

    let node = &graph.nodes[0];
    println!("NODE_STATUS={:?}", node.status);
    println!("NODE_SUMMARY={}", node.summary);
    println!("NODE_CHANGED_FILES={:?}", node.changed_files);
    println!("NODE_DIFF:\n{}", node.diff);
    if node.status != wovra_m1::NodeStatus::Completed {
        eprintln!("NODE_LOG:\n{}", node.output_log);
        std::process::exit(1);
    }

    // Verify original repo is STILL untouched before integration!
    let head_before_integ = git_iso::head_commit(&repo).unwrap();
    assert_eq!(head_before_integ, base_head, "original repo must stay untouched before integration");
    println!("ISOLATION_VERIFIED: source repo HEAD unchanged ({})", &base_head[..8]);

    // Run single Integrator with combo test (`python3 test_calc.py`) + CAS merge
    let (merged_graph, outcome) = engine
        .integrate_graph("g-codex-live", true)
        .expect("integrate_graph");
    println!("INTEGRATION_STATUS={:?}", merged_graph.status);
    match &outcome {
        IntegrationOutcome::Merged { new_head, merged_nodes, test_output, .. } => {
            println!("MERGED_HEAD={} nodes={:?}", &new_head[..8], merged_nodes);
            println!("COMBO_TEST_OUTPUT={}", test_output.trim());
            assert_ne!(new_head, &base_head);
            assert!(test_output.contains("COMBO_TEST_PASS"));
        }
        other => {
            eprintln!("Unexpected integration outcome: {other:?}");
            std::process::exit(1);
        }
    }

    // Final verification directly on target repo `main`
    let final_content = fs::read_to_string(repo.join("calc.py")).unwrap();
    println!("FINAL_CALC_PY:\n{final_content}");
    let py = Command::new("python3").arg("test_calc.py").current_dir(&repo).output().unwrap();
    assert!(py.status.success(), "final main repo test failed");
    println!("CODEX_LIVE_E2E=PASS");
}
