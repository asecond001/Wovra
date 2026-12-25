//! Real Codex CLI adapter (`codex exec --json -s workspace-write`) + deterministic
//! scripted adapter for offline/CI verification (ADR §5.4 & R7).

use crate::{
    error::{M1Error, Result},
    sandbox::WorkspaceGuard,
};
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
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
pub struct StreamEvent {
    pub elapsed_ms: u64,
    pub event_type: String,
    pub preview: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionOutput {
    pub summary: String,
    pub log: String,
    pub exit_code: i32,
    pub thread_id: Option<String>,
    pub stream_events: Vec<StreamEvent>,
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
            candidates.push(PathBuf::from(&home).join(".local/bin/codex"));
        }
        candidates.push(PathBuf::from(
            "/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex",
        ));
        candidates.push(PathBuf::from(
            "/Applications/Codex.app/Contents/Resources/codex",
        ));
        if let Ok(path_var) = env::var("PATH") {
            for dir in env::split_paths(&path_var) {
                candidates.push(dir.join("codex"));
            }
        }
        let existing: Vec<PathBuf> = candidates.into_iter().filter(|p| p.is_file()).collect();
        // Prefer a codex installation that ships its companion `codex-code-mode-host` binary
        // so code-mode capable models do not fail closed in headless worker runs.
        let with_host = existing.iter().find(|p| {
            p.parent().is_some_and(|dir| dir.join("codex-code-mode-host").is_file())
        });
        let binary = with_host.cloned().or_else(|| existing.into_iter().next());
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
    /// Uses `--ignore-user-config` (still reads `$CODEX_HOME` auth) so personal TUI
    /// settings, MCPs or Computer Use hooks never leak into isolated Wovra workers.
    pub fn build_exec_args(
        worktree: &Path,
        last_message_file: &Path,
        prompt: &str,
        model: Option<&str>,
    ) -> Vec<String> {
        let mut args = vec![
            "exec".into(),
            "--json".into(),
            "--ignore-user-config".into(),
            "-c".into(),
            "approval_policy=\"never\"".into(),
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
        self.run_streaming(worktree, guard, spec, verify_cmd, &mut |_| {})
    }

    pub fn run_streaming(
        &self,
        worktree: &Path,
        guard: &WorkspaceGuard,
        spec: &EngineSpec,
        verify_cmd: Option<&str>,
        on_event: &mut dyn FnMut(&StreamEvent),
    ) -> Result<ExecutionOutput> {
        let mut out = match spec {
            EngineSpec::Codex { prompt, model } => {
                self.run_codex_cli(worktree, prompt, model.as_deref(), on_event)?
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
                let ev = StreamEvent {
                    elapsed_ms: 0,
                    event_type: "scripted.done".into(),
                    preview: format!("wrote {:?}", written),
                };
                on_event(&ev);
                ExecutionOutput {
                    summary: format!("updated {} file(s): {}", written.len(), written.join(", ")),
                    log: format!("[scripted-worker] wrote {:?}", written),
                    exit_code: 0,
                    thread_id: None,
                    stream_events: vec![ev],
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
        on_event: &mut dyn FnMut(&StreamEvent),
    ) -> Result<ExecutionOutput> {
        let bin = self.binary.as_ref().ok_or_else(|| {
            M1Error::Adapter("codex binary not found in PATH or ~/.local/bin/codex".into())
        })?;
        let last_msg = worktree
            .parent()
            .unwrap_or(worktree)
            .join(format!(
                ".wovra-codex-last-{}.txt",
                worktree.file_name().and_then(|n| n.to_str()).unwrap_or("node")
            ));
        let _ = fs::remove_file(&last_msg);
        let args = Self::build_exec_args(worktree, &last_msg, prompt, model);

        let mut cmd = Command::new(bin);
        cmd.args(&args)
            .current_dir(worktree)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear();
        // Scrubbed environment: preserve runtime, Codex auth & proxy settings only.
        for key in [
            "PATH",
            "HOME",
            "CODEX_HOME",
            "TERM",
            "LANG",
            "TMPDIR",
            "USER",
            "OPENAI_API_KEY",
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "https_proxy",
            "http_proxy",
            "all_proxy",
            "no_proxy",
        ] {
            if let Ok(val) = env::var(key) {
                cmd.env(key, val);
            }
        }

        let started = Instant::now();
        let mut child = cmd
            .spawn()
            .map_err(|e| M1Error::Adapter(format!("failed to spawn codex: {e}")))?;

        let mut stderr_pipe = child.stderr.take();
        let stderr_thread = std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(ref mut p) = stderr_pipe {
                let _ = p.read_to_string(&mut s);
            }
            s
        });

        let mut stdout_buf = String::new();
        let mut thread_id = None;
        let mut stream_events = Vec::new();
        if let Some(stdout_pipe) = child.stdout.take() {
            let reader = BufReader::new(stdout_pipe);
            for line in reader.lines() {
                let line = line.map_err(|e| M1Error::Adapter(format!("codex stdout read: {e}")))?;
                stdout_buf.push_str(&line);
                stdout_buf.push('\n');
                let elapsed_ms = started.elapsed().as_millis() as u64;
                let (event_type, preview) = summarize_codex_jsonl(&line, &mut thread_id);
                let ev = StreamEvent { elapsed_ms, event_type, preview };
                on_event(&ev);
                stream_events.push(ev);
            }
        }

        let status = child
            .wait()
            .map_err(|e| M1Error::Adapter(format!("failed waiting on codex: {e}")))?;
        let stderr = stderr_thread.join().unwrap_or_default();
        let exit_code = status.code().unwrap_or(-1);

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
            stdout_buf
        } else {
            format!("{stdout_buf}\n[stderr]\n{stderr}")
        };
        Ok(ExecutionOutput { summary, log, exit_code, thread_id, stream_events })
    }
}

fn summarize_codex_jsonl(line: &str, thread_id: &mut Option<String>) -> (String, String) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
        let trimmed = line.trim();
        let preview: String = trimmed.chars().take(120).collect();
        return ("raw".into(), preview);
    };
    let ev_type = v.get("type").and_then(|t| t.as_str()).unwrap_or("event").to_owned();
    if ev_type == "thread.started"
        && let Some(tid) = v.get("thread_id").and_then(|t| t.as_str())
    {
        *thread_id = Some(tid.to_owned());
        return (ev_type, format!("thread_id={tid}"));
    }
    if let Some(item) = v.get("item") {
        let kind = item.get("type").and_then(|t| t.as_str()).unwrap_or("item");
        let text = item
            .get("text")
            .or_else(|| item.get("command"))
            .or_else(|| item.get("status"))
            .and_then(|t| t.as_str())
            .unwrap_or("");
        let short: String = text.replace('\n', " ").chars().take(100).collect();
        return (format!("{ev_type}:{kind}"), short);
    }
    if let Some(usage) = v.get("usage") {
        return (ev_type, usage.to_string());
    }
    let short: String = line.chars().take(100).collect();
    (ev_type, short)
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
