//! Persistent Buddy identity and versioned Persona definitions (ADR §5.1).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Persona {
    pub id: String,
    pub version: u32,
    pub name: String,
    pub role_summary: String,
    pub instructions: String,
    pub output_format: String,
    pub model_preference: String,
    pub allowed_tools: Vec<String>,
    /// Models a task may name explicitly. Empty: only the engine's own default.
    #[serde(default)]
    pub allowed_models: Vec<String>,
    pub max_budget_units: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Buddy {
    pub id: String,
    pub name: String,
    pub title: String,
    pub accent_hex: String,
    pub persona_id: String,
    /// Device authorized to hold this buddy's private memory domain.
    pub private_device_id: String,
    pub shared_preferences: Vec<String>,
}

pub const LEAD_PERSONA: &str = "persona-lead";
pub const WORKER_PERSONA: &str = "persona-worker-coder";

pub fn default_personas() -> Vec<Persona> {
    vec![
        Persona {
            id: LEAD_PERSONA.into(),
            version: 1,
            name: "Lead 协调者".into(),
            role_summary: "拆解任务图、分配隔离 Worker 并主持集成测试".into(),
            instructions:
                "将目标拆为无环任务图，为每个 Worker 限定允许写入路径与验收命令，合入前跑组合测试。".into(),
            output_format: "structured-plan-and-diff".into(),
            model_preference: "codex".into(),
            allowed_tools: vec![
                "plan_dag".into(),
                "spawn_worker".into(),
                "integrate".into(),
                "memory_propose".into(),
            ],
            allowed_models: vec![],
            max_budget_units: 100,
        },
        Persona {
            id: WORKER_PERSONA.into(),
            version: 1,
            name: "隔离编码 Worker".into(),
            role_summary: "在独立 Git 副本内按边界实现改动并自测".into(),
            instructions:
                "仅修改允许路径内的文件，禁止访问宿主敏感目录或越权记忆，完成后提交候选改动并输出测试报告。"
                    .into(),
            output_format: "patch-and-test-summary".into(),
            model_preference: "codex".into(),
            allowed_tools: vec!["read_workspace".into(), "write_workspace".into(), "run_verify".into()],
            allowed_models: vec![],
            max_budget_units: 30,
        },
        Persona {
            id: "persona-reviewer".into(),
            version: 1,
            name: "代码评审伙伴".into(),
            role_summary: "审阅长 diff、检测契约与语义回归".into(),
            instructions: "聚焦接口契约、并发安全与回退风险，不对工作区做未授权写入。".into(),
            output_format: "review-checklist".into(),
            model_preference: "codex".into(),
            allowed_tools: vec!["read_workspace".into(), "diff_inspect".into()],
            allowed_models: vec![],
            max_budget_units: 20,
        },
    ]
}

pub fn default_buddies(local_device_id: &str) -> Vec<Buddy> {
    vec![
        Buddy {
            id: "buddy-lead".into(),
            name: "流萤 · Lead".into(),
            title: "工作区主协调伙伴".into(),
            accent_hex: "#4F7CFF".into(),
            persona_id: LEAD_PERSONA.into(),
            private_device_id: local_device_id.to_owned(),
            shared_preferences: vec!["中文沟通".into(), "结论先行".into(), "合入前必跑组合测试".into()],
        },
        Buddy {
            id: "buddy-reviewer".into(),
            name: "镜 · Reviewer".into(),
            title: "契约与 Diff 评审伙伴".into(),
            accent_hex: "#10B981".into(),
            persona_id: "persona-reviewer".into(),
            private_device_id: local_device_id.to_owned(),
            shared_preferences: vec!["严查跨文件语义冲突".into()],
        },
    ]
}
