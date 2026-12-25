//! M1 Workbench RPC dispatcher hosted inside `wovrad`.
//!
//! Runs background DAG/Codex executions independently of desktop windows so
//! closing Electron never stops running tasks.

use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};
use wovra_m1::{
    EngineSpec, FileEdit, LayoutConfig, M1Engine, M1Error, MemoryCaller, MemoryScope, MemorySource,
    PluginManifest, TaskGraphPlan, TaskNodeSpec, ThemeConfig, now_wall_ms,
};

pub async fn handle_m1_call(
    engine: Arc<M1Engine>,
    workspace_dir: PathBuf,
    method: String,
    params_json: String,
) -> std::result::Result<String, String> {
    let params: Value = if params_json.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(&params_json).map_err(|e| format!("invalid params_json: {e}"))?
    };

    match method.as_str() {
        "m1.overview" => {
            let eng = Arc::clone(&engine);
            let ws_dir = workspace_dir.clone();
            let val = tokio::task::spawn_blocking(move || -> wovra_m1::Result<Value> {
                let user_caller = MemoryCaller {
                    actor_id: "user".into(),
                    is_user: true,
                    device_id: eng.local_device_id().to_owned(),
                    buddy_id: None,
                    project_id: None,
                    task_id: None,
                    model: "codex".into(),
                    allow_user_scope: true,
                    now_ms: now_wall_ms(),
                };
                Ok(json!({
                    "local_device_id": eng.local_device_id(),
                    "workspace_dir": ws_dir.display().to_string(),
                    "buddies": eng.list_buddies()?,
                    "personas": eng.list_personas()?,
                    "theme": eng.get_theme()?,
                    "theme_presets": ThemeConfig::builtins(),
                    "layout": eng.get_layout()?,
                    "layout_presets": LayoutConfig::presets(),
                    "plugins": eng.list_plugins()?,
                    "codex": eng.codex_capabilities(),
                    "graphs": eng.list_graphs()?,
                    "memories": eng.list_visible_memories(&user_caller)?,
                    "proposals": eng.list_proposals()?,
                    "audit_log": eng.audit_log(40)?,
                }))
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            serde_json::to_string(&val).map_err(|e| e.to_string())
        }

        "m1.theme.set" => {
            let raw = params
                .get("theme_json")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .unwrap_or_else(|| params.to_string());
            let eng = Arc::clone(&engine);
            let res = tokio::task::spawn_blocking(move || eng.set_theme_json(&raw))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&res).map_err(|e| e.to_string())
        }

        "m1.layout.set" => {
            let layout: LayoutConfig = if let Some(preset) =
                params.get("preset_id").and_then(|v| v.as_str())
            {
                if params.get("root").is_some() {
                    serde_json::from_value(params).map_err(|e| e.to_string())?
                } else {
                    LayoutConfig::preset(preset)
                }
            } else {
                serde_json::from_value(params).map_err(|e| e.to_string())?
            };
            let eng = Arc::clone(&engine);
            let saved = tokio::task::spawn_blocking(move || eng.set_layout(&layout))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&saved).map_err(|e| e.to_string())
        }

        "m1.plugin.install" => {
            let manifest: PluginManifest =
                serde_json::from_value(params).map_err(|e| e.to_string())?;
            let eng = Arc::clone(&engine);
            let installed = tokio::task::spawn_blocking(move || eng.install_plugin(manifest))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&installed).map_err(|e| e.to_string())
        }

        "m1.memory.propose" => {
            #[derive(Deserialize)]
            struct Args {
                id: String,
                scope: MemoryScope,
                title: String,
                content: String,
                source: MemorySource,
                proposed_by: String,
                #[serde(default = "default_conf")]
                confidence: f32,
                #[serde(default)]
                allowed_models: Vec<String>,
                expires_at_ms: Option<u64>,
            }
            fn default_conf() -> f32 {
                0.9
            }
            let a: Args = serde_json::from_value(params).map_err(|e| e.to_string())?;
            let eng = Arc::clone(&engine);
            let prop = tokio::task::spawn_blocking(move || {
                eng.propose_memory(
                    a.id,
                    a.scope,
                    a.title,
                    a.content,
                    a.source,
                    a.proposed_by,
                    a.confidence,
                    a.allowed_models,
                    a.expires_at_ms,
                )
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            serde_json::to_string(&prop).map_err(|e| e.to_string())
        }

        "m1.memory.approve" => {
            let proposal_id = req_str(&params, "proposal_id")?;
            let memory_id = params
                .get("memory_id")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .unwrap_or_else(|| format!("mem-{}", now_wall_ms()));
            let eng = Arc::clone(&engine);
            let entry = tokio::task::spawn_blocking(move || {
                eng.approve_proposal(&proposal_id, &memory_id)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            serde_json::to_string(&entry).map_err(|e| e.to_string())
        }

        "m1.memory.reject" => {
            let proposal_id = req_str(&params, "proposal_id")?;
            let eng = Arc::clone(&engine);
            let p = tokio::task::spawn_blocking(move || eng.reject_proposal(&proposal_id))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&p).map_err(|e| e.to_string())
        }

        "m1.memory.delete" => {
            let memory_id = req_str(&params, "memory_id")?;
            let eng = Arc::clone(&engine);
            let ok = tokio::task::spawn_blocking(move || eng.delete_memory(&memory_id))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&json!({ "scrubbed": ok })).map_err(|e| e.to_string())
        }

        "m1.memory.query" => {
            #[derive(Deserialize)]
            struct Args {
                caller: MemoryCaller,
                scope: MemoryScope,
                keyword: Option<String>,
            }
            let a: Args = serde_json::from_value(params).map_err(|e| e.to_string())?;
            let eng = Arc::clone(&engine);
            let res = tokio::task::spawn_blocking(move || {
                eng.query_memory_scope(&a.caller, &a.scope, a.keyword.as_deref())
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            serde_json::to_string(&res).map_err(|e| e.to_string())
        }

        "m1.graph.create" => {
            let plan: TaskGraphPlan =
                serde_json::from_value(params).map_err(|e| e.to_string())?;
            let eng = Arc::clone(&engine);
            let g = tokio::task::spawn_blocking(move || eng.create_graph(plan))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&g).map_err(|e| e.to_string())
        }

        // Launches graph execution asynchronously in wovrad so closing UI never interrupts it!
        "m1.graph.start" => {
            let graph_id = req_str(&params, "graph_id")?;
            let eng = Arc::clone(&engine);
            let gid = graph_id.clone();
            tokio::task::spawn_blocking(move || {
                let _ = eng.run_graph(&gid);
            });
            serde_json::to_string(&json!({ "started": true, "graph_id": graph_id }))
                .map_err(|e| e.to_string())
        }

        "m1.graph.run_sync" => {
            let graph_id = req_str(&params, "graph_id")?;
            let eng = Arc::clone(&engine);
            let g = tokio::task::spawn_blocking(move || eng.run_graph(&graph_id))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&g).map_err(|e| e.to_string())
        }

        "m1.graph.get" => {
            let graph_id = req_str(&params, "graph_id")?;
            let eng = Arc::clone(&engine);
            let g = tokio::task::spawn_blocking(move || eng.get_graph(&graph_id))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&g).map_err(|e| e.to_string())
        }

        "m1.graph.list" => {
            let eng = Arc::clone(&engine);
            let list = tokio::task::spawn_blocking(move || eng.list_graphs())
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&list).map_err(|e| e.to_string())
        }

        "m1.graph.discard_node" => {
            let graph_id = req_str(&params, "graph_id")?;
            let node_id = req_str(&params, "node_id")?;
            let eng = Arc::clone(&engine);
            let g = tokio::task::spawn_blocking(move || eng.discard_node(&graph_id, &node_id))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&g).map_err(|e| e.to_string())
        }

        "m1.graph.integrate" => {
            let graph_id = req_str(&params, "graph_id")?;
            let approve_merge = params.get("approve_merge").and_then(|v| v.as_bool()).unwrap_or(false);
            let eng = Arc::clone(&engine);
            let (g, outcome) =
                tokio::task::spawn_blocking(move || eng.integrate_graph(&graph_id, approve_merge))
                    .await
                    .map_err(|e| e.to_string())?
                    .map_err(|e| e.to_string())?;
            serde_json::to_string(&json!({ "graph": g, "outcome": outcome }))
                .map_err(|e| e.to_string())
        }

        "m1.demo.setup_dual_worker" => {
            let mode = params
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("semantic_conflict")
                .to_owned();
            let delay_ms = params.get("delay_ms").and_then(|v| v.as_u64()).unwrap_or(0);
            let eng = Arc::clone(&engine);
            let g = tokio::task::spawn_blocking(move || create_demo_graph(&eng, &mode, delay_ms))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&g).map_err(|e| e.to_string())
        }

        "m1.diff.sample_large" => {
            let lines = params.get("lines").and_then(|v| v.as_u64()).unwrap_or(4000).min(20_000)
                as usize;
            let diff = build_large_sample_diff(lines);
            serde_json::to_string(&json!({
                "lines": diff.lines().count(),
                "bytes": diff.len(),
                "diff": diff
            }))
            .map_err(|e| e.to_string())
        }

        "m1.terminal.exec" => {
            let command = req_str(&params, "command")?;
            let eng = Arc::clone(&engine);
            let ws_dir = workspace_dir.clone();
            let out = tokio::task::spawn_blocking(move || eng.run_scoped_terminal(&ws_dir, &command))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&out).map_err(|e| e.to_string())
        }

        other => Err(format!("unknown m1 method: {other}")),
    }
}

fn req_str(v: &Value, key: &str) -> std::result::Result<String, String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(str::to_owned)
        .ok_or_else(|| format!("missing required string field `{key}`"))
}

fn create_demo_graph(
    engine: &M1Engine,
    mode: &str,
    delay_ms: u64,
) -> wovra_m1::Result<wovra_m1::TaskGraph> {
    let stamp = now_wall_ms();
    let gid = format!("graph-{mode}-{stamp}");
    let repo_dir = engine.state_dir().join("demo-repos").join(&gid);
    fs::create_dir_all(&repo_dir)?;
    init_demo_repo(&repo_dir)?;

    let (goal, nodes) = match mode {
        "clean_merge" => (
            "双隔离 Worker 并发修改不同模块并合并验证".to_owned(),
            vec![
                TaskNodeSpec {
                    id: "worker-api".into(),
                    title: "Worker A · 扩展接口注释".into(),
                    goal: "在 lib.py 中新增辅助函数 double(x)".into(),
                    non_goals: vec!["不修改 caller.py".into()],
                    deps: vec![],
                    allowed_paths: vec!["lib.py".into()],
                    verify_cmd: Some("python3 -c 'import lib; assert lib.double(3) == 6'".into()),
                    budget_units: 15,
                    depth: 1,
                    engine: EngineSpec::Scripted {
                        edits: vec![FileEdit {
                            path: "lib.py".into(),
                            content: "def calc(x):\n    return x + 1\n\ndef double(x):\n    return x * 2\n".into(),
                        }],
                        delay_ms,
                    },
                },
                TaskNodeSpec {
                    id: "worker-docs".into(),
                    title: "Worker B · 更新调用与测试".into(),
                    goal: "在 caller.py 中补充回归断言".into(),
                    non_goals: vec!["不修改 lib.py".into()],
                    deps: vec![],
                    allowed_paths: vec!["caller.py".into()],
                    verify_cmd: Some("python3 caller.py".into()),
                    budget_units: 15,
                    depth: 1,
                    engine: EngineSpec::Scripted {
                        edits: vec![FileEdit {
                            path: "caller.py".into(),
                            content: "from lib import calc\nassert calc(2) == 3\nassert calc(10) == 11\nprint('combo-ok')\n".into(),
                        }],
                        delay_ms,
                    },
                },
            ],
        ),
        "codex_live" => (
            "Codex 真实适配器 · 在隔离副本中完成改动与自测".to_owned(),
            vec![TaskNodeSpec {
                id: "worker-codex".into(),
                title: "Codex Worker · 隔离执行".into(),
                goal: "在 lib.py 中添加 greet(name) 函数并返回 '你好, ' + name".into(),
                non_goals: vec!["禁止修改 caller.py".into()],
                deps: vec![],
                allowed_paths: vec!["lib.py".into()],
                verify_cmd: Some("python3 caller.py".into()),
                budget_units: 25,
                depth: 1,
                engine: EngineSpec::Codex {
                    prompt: "Edit lib.py to add a function `greet(name)` returning f'你好, {name}', keeping `calc(x)` returning `x + 1` unchanged. Do not touch caller.py.".into(),
                    model: None,
                },
            }],
        ),
        _ => (
            "双隔离 Worker 语义冲突演练（无文本冲突，组合测试拦截）".to_owned(),
            vec![
                TaskNodeSpec {
                    id: "worker-lib".into(),
                    title: "Worker A · 变更 lib.py 语义".into(),
                    goal: "将 calc(x) 改为 x * 10（单文件自测通过）".into(),
                    non_goals: vec!["不修改 caller.py".into()],
                    deps: vec![],
                    allowed_paths: vec!["lib.py".into()],
                    verify_cmd: Some("python3 -c 'import lib; assert lib.calc(2) == 20'".into()),
                    budget_units: 15,
                    depth: 1,
                    engine: EngineSpec::Scripted {
                        edits: vec![FileEdit {
                            path: "lib.py".into(),
                            content: "def calc(x):\n    return x * 10\n".into(),
                        }],
                        delay_ms,
                    },
                },
                TaskNodeSpec {
                    id: "worker-caller".into(),
                    title: "Worker B · 依赖旧契约扩展 caller.py".into(),
                    goal: "新增断言 calc(4) == 5（基于基线自测通过）".into(),
                    non_goals: vec!["不修改 lib.py".into()],
                    deps: vec![],
                    allowed_paths: vec!["caller.py".into()],
                    verify_cmd: Some("python3 caller.py".into()),
                    budget_units: 15,
                    depth: 1,
                    engine: EngineSpec::Scripted {
                        edits: vec![FileEdit {
                            path: "caller.py".into(),
                            content: "from lib import calc\nassert calc(2) == 3\nassert calc(4) == 5\n".into(),
                        }],
                        delay_ms,
                    },
                },
            ],
        ),
    };

    engine.create_graph(TaskGraphPlan {
        id: gid,
        buddy_id: "buddy-lead".into(),
        goal,
        repo_path: repo_dir.display().to_string(),
        target_branch: "main".into(),
        budget_total: 50,
        max_concurrency: Some(2),
        max_depth: Some(2),
        combo_test_cmd: Some("python3 caller.py".into()),
        nodes,
    })
}

fn init_demo_repo(dir: &Path) -> wovra_m1::Result<()> {
    let run = |args: &[&str]| -> wovra_m1::Result<()> {
        let out = Command::new("git").args(args).current_dir(dir).output()?;
        if !out.status.success() {
            return Err(M1Error::Git(String::from_utf8_lossy(&out.stderr).into_owned()));
        }
        Ok(())
    };
    run(&["init", "-b", "main"])?;
    run(&["config", "user.name", "Wovra Demo"])?;
    run(&["config", "user.email", "demo@wovra.local"])?;
    fs::write(dir.join("lib.py"), "def calc(x):\n    return x + 1\n")?;
    fs::write(dir.join("caller.py"), "from lib import calc\nassert calc(2) == 3\n")?;
    run(&["add", "-A"])?;
    run(&["commit", "--quiet", "-m", "initial demo repo"])?;
    Ok(())
}

fn build_large_sample_diff(target_lines: usize) -> String {
    let mut out = String::with_capacity(target_lines * 72);
    let files = [
        "crates/wovra-m1/src/graph.rs",
        "crates/wovra-m1/src/memory.rs",
        "crates/wovra-m1/src/git_iso.rs",
        "desktop/src/renderer/App.tsx",
    ];
    let per_file = (target_lines / files.len()).max(50);
    for (fi, file) in files.iter().enumerate() {
        out.push_str(&format!("diff --git a/{file} b/{file}\n"));
        out.push_str(&format!("--- a/{file}\n"));
        out.push_str(&format!("+++ b/{file}\n"));
        out.push_str(&format!("@@ -1,{per_file} +1,{per_file} @@ // 长 diff 渲染样本 #{fi}\n"));
        for i in 1..=per_file {
            match i % 5 {
                0 => out.push_str(&format!("-    // 旧实现行 {i}: 同步阻塞检查（待替换为隔离队列）\n")),
                1 => out.push_str(&format!("+    // 新实现行 {i}: 通过 WriteQueue 与隔离副本提交，支持中文与长 diff 虚拟滚动\n")),
                _ => out.push_str(&format!("     let step_{fi}_{i} = verify_invariant({i});\n")),
            }
        }
    }
    out
}
