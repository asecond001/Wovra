//! Real Codex CLI adapter (`codex exec --json -s workspace-write`) + deterministic
//! scripted adapter for offline/CI verification (ADR §5.4 & R7).

use crate::{
    error::{M1Error, Result},
    sandbox::WorkspaceGuard,
};
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterCapabilities {
    pub engine: String,
    pub available: bool,
    pub binary_path: Option<String>,
    pub version: Option<String>,
    pub supports_resume: bool,
    pub supports_cancel: bool,
    pub supports_streaming_jsonl: bool,
    pub sandbox_mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEdit {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EngineSpec {
    /// Real Codex CLI executing inside the isolated worker checkout with
    /// `--sandbox workspace-write --json --no-subagents --ephemeral`.
    Codex {
        prompt: String,
        model: Option<String>,
    },
    /// Deterministic local file edits enforced through `WorkspaceGuard` (used for
    /// reproducible dual-worker merge, discard, restart and semantic-conflict demos/tests).
    Scripted {
        edits: Vec<FileEdit>,
        delay_ms: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionOutput {
    pub summary: String,
    pub log: String,
    pub exit_code: i32,
    pub thread_id: Option<String>,
}

pub struct CodexAdapter {
    binary: Option<PathBuf>,
}

impl CodexAdapter {
    pub fn discover() -> Self {
        let mut candidates = Vec::new();
        if let Ok(custom) = env::var("WOVRA_CODEX_BIN")
            && !custom.trim().is_empty()
        {
            candidates.push(PathBuf::from(custom));
        }
        if let Ok(home) = env::var("HOME") {
            candidates.push(PathBuf::from(home).join(".local/bin/codex"));
        }
        if let Ok(path_var) = env::var("PATH") {
            for dir in env::split_paths(&path_var) {
                candidates.push(dir.join("codex"));
            }
        }
        let binary = candidates.into_iter().find(|p| p.is_file());
        Self { binary }
    }

    pub fn capabilities(&self) -> AdapterCapabilities {
        let version = self.binary.as_ref().and_then(|bin| {
            let out = Command::new(bin).arg("--version").output().ok()?;
            let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if s.is_empty() { None } else { Some(s) }
        });
        AdapterCapabilities {
            engine: "codex".into(),
            available: self.binary.is_some(),
            binary_path: self.binary.as_ref().map(|p| p.display().to_string()),
            version,
            supports_resume: true,
            supports_cancel: true,
            supports_streaming_jsonl: true,
            sandbox_mode: "workspace-write".into(),
        }
    }

    /// Constructs the exact argv for `codex exec` so callers and tests can inspect it.
    pub fn build_exec_args(
        worktree: &Path,
        last_message_file: &Path,
        prompt: &str,
        model: Option<&str>,
    ) -> Vec<String> {
        let mut args = vec![
            "exec".into(),
            "--json".into(),
            "-C".into(),
            worktree.display().to_string(),
            "-s".into(),
            "workspace-write".into(),
            "--no-subagents".into(),
            "--ephemeral".into(),
            "-o".into(),
            last_message_file.display().to_string(),
        ];
        if let Some(m) = model.filter(|s| !s.trim().is_empty()) {
            args.push("-m".into());
            args.push(m.to_owned());
        }
        args.push(prompt.to_owned());
        args
    }

    pub fn run(
        &self,
        worktree: &Path,
        guard: &WorkspaceGuard,
        spec: &EngineSpec,
        verify_cmd: Option<&str>,
    ) -> Result<ExecutionOutput> {
        let mut out = match spec {
            EngineSpec::Codex { prompt, model } => {
                self.run_codex_cli(worktree, prompt, model.as_deref())?
            }
            EngineSpec::Scripted { edits, delay_ms } => {
                if *delay_ms > 0 {
                    std::thread::sleep(std::time::Duration::from_millis((*delay_ms).min(5_000)));
                }
                let mut written = Vec::new();
                for edit in edits {
                    guard.write_string(&edit.path, &edit.content)?;
                    written.push(edit.path.clone());
                }
                ExecutionOutput {
                    summary: format!("updated {} file(s): {}", written.len(), written.join(", ")),
                    log: format!("[scripted-worker] wrote {:?}", written),
                    exit_code: 0,
                    thread_id: None,
                }
            }
        };

        if out.exit_code == 0
            && let Some(cmd) = verify_cmd.map(str::trim).filter(|c| !c.is_empty())
        {
            let verify = run_worktree_command(worktree, cmd)?;
            out.log.push_str(&format!(
                "\n[verify `{cmd}` exit={}]\n{}{}",
                verify.exit_code, verify.stdout, verify.stderr
            ));
            if verify.exit_code != 0 {
                out.exit_code = verify.exit_code;
                out.summary = format!("verify command failed (exit {}): {cmd}", verify.exit_code);
            }
        }
        Ok(out)
    }

    fn run_codex_cli(
        &self,
        worktree: &Path,
        prompt: &str,
        model: Option<&str>,
    ) -> Result<ExecutionOutput> {
        let bin = self.binary.as_ref().ok_or_else(|| {
            M1Error::Adapter("codex binary not found in PATH or ~/.local/bin/codex".into())
        })?;
        let last_msg = worktree.join(".wovra-codex-last-message.txt");
        let args = Self::build_exec_args(worktree, &last_msg, prompt, model);

        let mut cmd = Command::new(bin);
        cmd.args(&args)
            .current_dir(worktree)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear();
        // Minimal scrubbed environment only; never pass unrelated secrets.
        for key in ["PATH", "HOME", "CODEX_HOME", "TERM", "LANG", "TMPDIR", "USER"] {
            if let Ok(val) = env::var(key) {
                cmd.env(key, val);
            }
        }

        let output = cmd
            .output()
            .map_err(|e| M1Error::Adapter(format!("failed to spawn codex: {e}")))?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let exit_code = output.status.code().unwrap_or(-1);

        let mut thread_id = None;
        for line in stdout.lines() {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line)
                && v.get("type").and_then(|t| t.as_str()) == Some("thread.started")
                && let Some(tid) = v.get("thread_id").and_then(|t| t.as_str())
            {
                thread_id = Some(tid.to_owned());
            }
        }

        let summary = fs::read_to_string(&last_msg)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if exit_code == 0 {
                    "codex completed".into()
                } else {
                    format!("codex exited with code {exit_code}")
                }
            });
        let _ = fs::remove_file(&last_msg);

        let log = if stderr.is_empty() {
            stdout
        } else {
            format!("{stdout}\n[stderr]\n{stderr}")
        };
        Ok(ExecutionOutput { summary, log, exit_code, thread_id })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Runs a command scoped to a clean working directory with a scrubbed environment.
pub fn run_worktree_command(cwd: &Path, command_str: &str) -> Result<CommandOutput> {
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(command_str)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    for key in ["PATH", "HOME", "TERM", "LANG", "TMPDIR", "USER", "LC_ALL"] {
        if let Ok(val) = env::var(key) {
            cmd.env(key, val);
        }
    }
    let out = cmd
        .output()
        .map_err(|e| M1Error::Adapter(format!("failed to execute `{command_str}`: {e}")))?;
    Ok(CommandOutput {
        exit_code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}
