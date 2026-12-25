# M1 状态（Mac 单机桌面工作台）

2026-12-25 · Apple M5 Pro，macOS 27.3，Rust 1.101.0，Node.js v22.24.0，Codex CLI 0.179.0

在 iPhone 18 Pro Max TestFlight 真机离线实测通过后，已按 [决策 001](architecture-decision.md) §4.2、§5、§7 及 R7 完成 **M1 Mac 单机桌面工作台** 的核心引擎（`crates/wovra-m1`）、守护进程集成（`crates/wovrad`）与 Electron + React 工作台（`desktop/`），并通过全部自动化测试与真实 Electron 端到端验证。

---

## 交付清单与放行条件对照

| M1 交付 / 放行条件 | 实现位置 | 实测验证结果 |
| --- | --- | --- |
| 伙伴（Buddy / Persona）与 Lead 持久任务图 | `crates/wovra-m1/src/{buddy,graph,lib}.rs` | SQLite WAL（`FULL` + `F_FULLFSYNC`）持久化 DAG、预算预留与重叠路径串行化；**重启 Lead 自动恢复任务图且已完成节点 `run_count == 1` 绝不重跑** |
| 关闭 UI 后任务继续 | `crates/wovrad/src/m1_rpc.rs`、`desktop/src/main/main.ts` | Electron 窗口 #1 启动双 Worker 后台任务图后立即关闭，`wovrad` 保持同 PID 持续运行并完成任务；窗口 #2 重连后直接接续集成，中文草稿与布局均保留 |
| 双隔离 Worker 合并 / 丢弃与语义冲突发现 | `crates/wovra-m1/src/git_iso.rs` | 独立 Git 克隆执行不碰宿主工作区；双 Worker 改不同文件（无文本冲突）时单一集成节点运行组合测试捕获 `semantic_conflict` 且拒绝推进主分支；丢弃冲突 Worker 后剩余 Worker 经 CAS 检查干净合并 |
| 首个真实 Agent 适配器：**Codex** | `crates/wovra-m1/src/codex.rs` | 自动发现本机 `codex-cli 0.179.0`（`/Users/asecond/.local/bin/codex`），封装 `codex exec --json -C <worktree> -s workspace-write --no-subagents --ephemeral` 并清理无关环境变量 |
| 三域记忆与提案、越权记忆 & 宿主目录读取全拒绝 | `crates/wovra-m1/src/{memory,sandbox}.rs` | `User` / `BuddyPrivate` / `Project` 三域 + 自动去重 + 用户确认 + 墓碑删除（同步清除提案明文并截断 WAL，盘上零残留）；跨设备/跨伙伴/跨项目/非法模型读取与网页提权全部拒绝并记入审计日志；`WorkspaceGuard` 与隔离终端拒绝 `/etc/passwd`、`..`、逃逸符号链接、`.env`/`*.pem`/`.ssh` 等宿主读取 |
| 主题（`theme.json`）、可保存分屏（`layout.json`）、声明式扩展（`plugin.json`） | `crates/wovra-m1/src/config.rs`、`desktop/src/renderer/DeclarativePluginPane.tsx` | 3 套内置主题 + WCAG 对比度不足自动回退 + 宿主固定安全条不可覆盖；3 套可保存布局（伙伴对话 / 多 Worker 总览 / 代码评审）跨窗口持久化与损坏安全模式；内置声明式扩展 `wovra.worker-metrics`（`task-list` / `chart` / `diff-card`），拒绝未知权限与静默提权 |
| 中文输入、长 Diff、终端可用 | `desktop/src/renderer/{App,VirtualDiffViewer}.tsx` | 中文 IME 组合输入保护（`compositionStart`/`compositionEnd` 防误发）+ 草稿持久化；虚拟滚动长 Diff 查看器实测 4,016 行无卡顿并支持按文件跳转；隔离工作区终端支持中文 UTF-8 输出且拦截宿主逃逸命令 |

---

## 自动化验证记录

1. **全量 Rust 测试**：`scripts/cargo test --workspace` **38 / 38 全部通过**（M0 33 项 + `wovra-m1` 4 项核心不变量测试 + `wovrad` M1 后台任务/语义冲突/终端沙箱 IPC 集成测试）。
2. **静态检查**：`scripts/cargo clippy --workspace --all-targets -- -D warnings` **0 警告**；`wovra-m1` 与 `wovrad` 全程保持 `unsafe_code = "forbid"`。
3. **Electron + React 构建**：`scripts/npm --prefix desktop run typecheck && scripts/npm --prefix desktop run build` 零错误通过（300 ms）。
4. **真实 Electron + `wovrad` 端到端验证（`desktop/scripts/verify-desktop.sh`）**：
   - `ok: true`；渲染进程沙箱隔离通过（`noNodeRequire: true`, `noProcess: true`, `hasWovraBridge: true`）；
   - 10 万块副本库尾部 60 块 `1.0 ms`，缺页 `[99851..=99880]` 显式展示；
   - 低对比度主题自动回退、非法插件权限 `execShell` 拒绝、越权私密记忆拒绝、终端 `cat /etc/passwd` 拒绝、中文输出 `终端中文输出OK`、4,016 行长 Diff 加载全部通过；
   - 窗口 #1 关闭后 `wovrad` PID 持续存活，后台双 Worker 完成 → 窗口 #2 重连恢复 `code-review` 布局与中文草稿 → 组合测试捕获 `semantic_conflict` → 丢弃 `worker-lib` → 剩余 Worker 干净 `merged`。
5. **真实 Codex 隔离 Worker 联网实测（`crates/wovra-m1/examples/codex_live.rs`）**：
   - 实测中暴露并修复两项真实环境问题：
     1. 自动优先发现自带 `codex-code-mode-host` 伴生程序的完整 Codex 安装（`/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex`，`codex-cli 0.179.0-alpha.5.1`），避免独立 `~/.local/bin/codex` 缺少 `codex-code-mode-host` 时工具调用 fail-closed；
     2. 为无头 Worker 固定启用 `--ignore-user-config -c approval_policy="never" -s workspace-write --no-subagents --ephemeral`，隔离个人 `~/.codex/config.toml` 中的 Computer Use / MCP / 交互审批配置，防止泄漏到隔离 Worker。
   - **流式输出与集成实测通过（`CODEX_LIVE_E2E=PASS`，总耗时 14.5 s）**：
     - 实时逐行收到 JSONL 流事件：`+1.25s thread.started` → `+5.99s agent_message` → `+6.55s command_execution`（读 `calc.py`）→ `+10.08s command_execution`（新增中文 `greet()`）→ `+12.13s turn.completed`；
     - `WorkspaceGuard` 校验改动严格限定在 `["calc.py"]`，原仓库在集成前 HEAD 保持未动（`a2b0a3b5`）；
     - 单一集成节点跑通组合测试 `python3 test_calc.py`（`COMBO_TEST_PASS`）并完成 CAS 快进合并至 `main`（`69b047c2`）。

---

## 已知边界与下一步

- **Windows 同阶段验证**：当前已在 macOS（Apple Silicon）完成全部实测；Windows 需补充 Named Pipe 传输层与受控文件隔离验证。
- M1 Mac 端全部放行条件（含真实 Codex 隔离 Worker 流式输出与集成）均已实测通过，可正式进入 **M2 手机跟进**（扫码配对、局域网直连同步、离线派单/追问/Diff/审批）。
