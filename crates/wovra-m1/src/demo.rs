//! Bundled demo graphs. They run on a throwaway repository named by the server, never on the
//! user's workspace, and go through exactly the same pipeline as real tasks.

use crate::{
    codex::{EngineSpec, FileEdit},
    engine::M1Engine,
    error::Result,
    git_iso::init_demo_repository,
    graph::{TaskGraph, TaskGraphPlan, TaskNodeSpec},
    workdir::WorkdirKind,
};
use serde::Deserialize;

const MAX_DELAY_MS: u64 = 60_000;
const FILES: [(&str, &str); 2] = [
    ("lib.py", "def calc(x):\n    return x + 1\n"),
    ("caller.py", "from lib import calc\nassert calc(2) == 3\n"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DemoMode {
    /// No textual conflict, but the combined result fails the combo test.
    SemanticConflict,
    CleanMerge,
    CodexLive,
}

struct Worker {
    id: &'static str,
    title: &'static str,
    goal: &'static str,
    non_goal: &'static str,
    path: &'static str,
    verify: &'static str,
    content: &'static str,
}

impl Worker {
    fn spec(&self, engine: EngineSpec, budget_units: u64) -> TaskNodeSpec {
        TaskNodeSpec {
            id: self.id.into(),
            title: self.title.into(),
            goal: self.goal.into(),
            non_goals: vec![self.non_goal.into()],
            deps: vec![],
            allowed_paths: vec![self.path.into()],
            allowed_read_paths: None,
            verify_cmd: Some(self.verify.into()),
            budget_units,
            engine,
        }
    }

    fn scripted(&self, delay_ms: u64) -> TaskNodeSpec {
        let edits = vec![FileEdit { path: self.path.into(), content: self.content.into() }];
        self.spec(EngineSpec::Scripted { edits, delay_ms }, 15)
    }
}

impl M1Engine {
    pub fn create_demo_graph(&self, mode: DemoMode, delay_ms: u64) -> Result<TaskGraph> {
        self.check_not_draining()?;
        let delay = delay_ms.min(MAX_DELAY_MS);
        let (title, nodes) = match mode {
            DemoMode::SemanticConflict => (
                "双隔离 Worker 语义冲突演练（无文本冲突，组合测试拦截）",
                vec![
                    Worker {
                        id: "worker-lib",
                        title: "Worker A · 变更 lib.py 语义",
                        goal: "将 calc(x) 改为 x * 10（单文件自测通过）",
                        non_goal: "不修改 caller.py",
                        path: "lib.py",
                        verify: "python3 -c 'import lib; assert lib.calc(2) == 20'",
                        content: "def calc(x):\n    return x * 10\n",
                    }
                    .scripted(delay),
                    Worker {
                        id: "worker-caller",
                        title: "Worker B · 依赖旧契约扩展 caller.py",
                        goal: "新增断言 calc(4) == 5（基于基线自测通过）",
                        non_goal: "不修改 lib.py",
                        path: "caller.py",
                        verify: "python3 caller.py",
                        content: "from lib import calc\nassert calc(2) == 3\nassert calc(4) == 5\n",
                    }
                    .scripted(delay),
                ],
            ),
            DemoMode::CleanMerge => (
                "双隔离 Worker 并发修改不同模块并合并验证",
                vec![
                    Worker {
                        id: "worker-api",
                        title: "Worker A · 扩展接口",
                        goal: "在 lib.py 中新增辅助函数 double(x)",
                        non_goal: "不修改 caller.py",
                        path: "lib.py",
                        verify: "python3 -c 'import lib; assert lib.double(3) == 6'",
                        content: "def calc(x):\n    return x + 1\n\ndef double(x):\n    return x * 2\n",
                    }
                    .scripted(delay),
                    Worker {
                        id: "worker-docs",
                        title: "Worker B · 更新调用与测试",
                        goal: "在 caller.py 中补充回归断言",
                        non_goal: "不修改 lib.py",
                        path: "caller.py",
                        verify: "python3 caller.py",
                        content: "from lib import calc\nassert calc(2) == 3\nassert calc(10) == 11\nprint('combo-ok')\n",
                    }
                    .scripted(delay),
                ],
            ),
            DemoMode::CodexLive => {
                let prompt = "Edit lib.py to add a function `greet(name)` returning f'你好, {name}', keeping \
                              `calc(x)` returning `x + 1` unchanged. Do not touch caller.py.";
                let worker = Worker {
                    id: "worker-codex",
                    title: "Codex Worker · 隔离执行",
                    goal: "在 lib.py 中添加 greet(name) 函数并返回 '你好, ' + name",
                    non_goal: "禁止修改 caller.py",
                    path: "lib.py",
                    verify: "python3 caller.py",
                    content: "",
                };
                (
                    "Codex 真实适配器 · 在隔离副本中完成改动与自测",
                    vec![worker.spec(
                        EngineSpec::Codex {
                            prompt: prompt.into(),
                            model: None,
                            effort: None,
                            attachments: Vec::new(),
                        },
                        25,
                    )],
                )
            }
        };
        let id = self.new_graph_id()?;
        let dir = self.work.create(&self.db(), WorkdirKind::DemoRepo, &id)?;
        let created = init_demo_repository(&dir.path, &FILES).and_then(|()| {
            self.create_demo_task(TaskGraphPlan {
                id,
                buddy_id: "buddy-lead".into(),
                title: title.into(),
                goal: title.into(),
                repo_path: dir.path.display().to_string(),
                target_branch: None,
                budget_total: 50,
                max_concurrency: Some(2),
                max_depth: Some(2),
                combo_test_cmd: Some("python3 caller.py".into()),
                nodes,
            })
        });
        if created.is_err() {
            self.reclaim(&dir.id)?;
        }
        created
    }
}
