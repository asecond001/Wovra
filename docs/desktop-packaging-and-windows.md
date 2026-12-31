# Wovra 桌面打包、自动更新与 Windows PC 端核心说明

本文档说明 Wovra 桌面端（macOS `arm64` + Windows `x64`）的打包发版、自动更新清单配置、Windows PC 端 Rust 核心实现细节，以及在 macOS 上的 `x86_64-pc-windows-msvc` 交叉检查实测边界。

## 一、macOS (`arm64`) 安装包、Apple 签名公证与自动更新

### 本地一键打包
```sh
sh scripts/package-mac.sh
```
默认输出到 `desktop/dist/`：
- `Wovra-<version>-arm64.dmg`（拖拽安装镜像）
- `Wovra-<version>-arm64-mac.zip`（Squirrel.Mac 应用内自动更新压缩包）
- `latest-mac.yml`（`electron-updater` 自动更新元数据，含版本、文件名与 `sha512`）
- `Wovra.app/Contents/Resources/bin/{wovrad,wovra}` 与 `Resources/proto/wovra/local/v1/local.proto`（随应用一起打包）

### Apple Developer ID 签名与公证
- 未设置签名环境变量时，`scripts/package-mac.sh` 自动启用 `CSC_IDENTITY_AUTO_DISCOVERY=false` 生成本地未签名包（可供本机打开验证；但 macOS Squirrel.Mac 应用内热更新要求已签名公证的发布包）。
- 在本地或 GitHub Actions（`macos-15`）注入以下环境变量 / Secrets 即可启用正式签名与 Apple 公证：
  - 代码签名：`MAC_CSC_LINK`（Base64 编码的 `.p12` Developer ID Application 证书）、`MAC_CSC_KEY_PASSWORD`（或本机钥匙串 `CSC_NAME`）；
  - Apple 公证（二选一）：
    - App Store Connect API Key：GitHub Actions Secrets 使用 `APPLE_API_KEY_P8`（`.p8` 私钥原文，工作流以 `umask 077` 写入临时 `AuthKey_<ID>.p8` 并向 `electron-builder` 导出文件路径 `APPLE_API_KEY`）、`APPLE_API_KEY_ID`、`APPLE_API_ISSUER`（本地直跑 `scripts/package-mac.sh` 时 `APPLE_API_KEY` 直接设为本地 `.p8` 文件路径）；
    - 或 Apple ID：`APPLE_ID`、`APPLE_APP_SPECIFIC_PASSWORD`、`APPLE_TEAM_ID`。

## 二、Windows PC 端 Rust 核心实现（100% safe Rust，全工作区保持 `unsafe_code = "forbid"`）

### 1. Named Pipe 本地 IPC 与每请求令牌鉴权（`crates/wovrad/`）
- **协议向后兼容**：`crates/wovrad/proto/wovra/local/v1/local.proto` 在 `LocalRequest` 顶层新增可选字段 `string auth_token = 99;`。macOS/Linux 继续由内核 `SO_PEERCRED` 核验对端 UID，不要求客户端传 `auth_token`。
- **命名管道监听**（`crates/wovrad/src/transport.rs`）：
  - 使用 `tokio::net::windows::named_pipe::ServerOptions`（零 `unsafe`），强制启用 `.first_pipe_instance(true)`（防止多开抢占）与 `.reject_remote_clients(true)`（拒绝 SMB 远端客户端）；每次 `accept()` 后立即创建下一管道实例支持并发客户端。
  - 默认管道名为 `\\.\pipe\wovra-<sha256_prefix_16(account + ":" + workspace)>`（也支持 `--socket \\.\pipe\...` 显式传入并校验合法性）。
- **当前用户纵深防御（fail-closed）**：
  - 启动时在权威状态目录 `<state_dir>` 下调用 `whoami /user /fo csv /nh` 与 `icacls <path> /inheritance:r /grant:r *<SID>:(OI)(CI)F` 移除继承并仅授予当前用户 SID 完全控制，**随后通过 `Get-Acl` SDDL 独立核验最终所有者与完整 DACL**（确认所有者等于当前用户 SID、受保护继承 `D:P(...)`、无任何继承 ACE 且不存在任何其他主体的显式 ACE；否则 fail-closed 返回 `ERR_UNSAFE_DIR_ACL` 拒绝启动）。
  - 使用 `OpenOptions::new().share_mode(0)` 持有单实例排他锁 `ipc.lock`；在 `<state_dir>/ipc.token` 通过 CSPRNG 生成 256-bit 十六进制令牌并同样收紧与核验文件 ACL（退出 Drop 时自动删除），并在启动 ready JSON 中回传权威 `ipc_token_path` 与每次启动唯一生成的 `daemon_instance_id`。
  - `serve_connection` 对每条 `LocalRequest` 使用 `constant_time_token_eq` 核对 `auth_token`；缺失或任意 1 字节不匹配均立即返回 `ERR_UNAUTHORIZED_IPC`，绝不进入任何业务逻辑。
- **跨平台权威更新前检查与 IPC 优雅关闭**（`crates/wovrad/src/{lib,m2_rpc,m3_rpc,main}.rs`、`crates/wovra-m1/src/{engine,integrate}.rs`、`crates/wovra-net/src/server.rs`、`crates/wovra-core/src/home/lifecycle.rs`）：
  - `daemon.update.preflight` `{ pause_new_tasks?: bool }`：采用**先置位暂停 → 同步等待在途提交/派发临界区 → 全量复查**的无竞态顺序；全量 SQL 扫描所有 M1 图（不受 40 条概览分页截断，覆盖 `running`、`ReadyToIntegrate` 组合测试 `verifying`、`merging`）、**同一暂停锁下的在途 M1 候选合成/验证/合并 RAII 守卫与在途 M3 产物下载/CAS 发布 RAII 守卫**，以及全部 M3 存在活动尝试或处于活跃/过渡态的任务（`leased`/`claimed`/`running`/`verifying`/`reconciling`/`cancel_requested`/`pause_requested`），任一查询失败即报错并回滚暂停态；启用 `draining_for_update` 后同步覆盖本地 M1/M3 RPC、本地 Home 的手机 WSS `/v1/sync` 新 `Submit`、管理接口 `/v1/admin/tasks/submit` 与排队任务新租约派发（保留既有在跑任务的 `Chunk`/`Complete`/`VerifyReport`/`StopOrder`/`Cancel`/`Pause` 收尾）；暂停租约严格绑定 `owner_conn_id`（其他连接仅可只读查询 `{}`，发起 `pause_new_tasks: true/false` 均返回 `ERR_DRAIN_HELD_BY_OTHER_CLIENT`，且其他连接断开绝不清除持有者租约），并自带 60s 安全超时与持有者断开自动释放。
  - `daemon.shutdown` `{ daemon_instance_id, force_with_active_tasks }`：严格核对 `daemon_instance_id`，同样先置位暂停并同步临界区后再全量复查活跃任务，确认放行后锁存停机标志并触发内部优雅停机（macOS 与 Windows 统一走 IPC 优雅停服，彻底避免 Windows 上强杀进程）。
  - 旧版守护进程接替（`desktop/src/main/localIpc.ts`）：`wovrad` 在应用退出后仍会运行，因此应用升级后可能连到不上报角色与实例标识的 v0.1.1 及更早进程。仅当其账号、工作区、数据库与目录全部一致且没有活跃任务时，桌面端才通过上述两个接口请它优雅退出并启动随包的新版本；否则报 `ERR_DAEMON_OUTDATED`，绝不强杀。`WOVRA_EXTERNAL_DAEMON=1` 时从不接替。

### 2. 文件隔离、句柄锁、进程树与适配器发现（`crates/wovra-m1/`、`crates/wovra-runner/`、`crates/wovra-net/`）
- **私有目录与排他锁**（`wovra-m1/src/util.rs`, `workdir.rs`）：
  - `create_private_dir` / `ensure_private_dir` 在 Windows 下通过 `icacls` 仅授权当前用户 SID 并拒绝重解析点（`FILE_ATTRIBUTE_REPARSE_POINT = 0x0400`）；
  - `lock_exclusive_path` 使用 `share_mode(0)` 实现单实例排他锁；`unlock_dirs` 清理只读属性以安全回收工作树。
- **受控文件访问与 `WorkspaceGuard`**（`crates/wovra-m1/src/{util,dirfd,sandbox,workdir,git_iso}.rs`）：
  - `dirfd::Dir` 与 `util::path_dev_ino` 的 `#[cfg(windows)]` 实现（100% safe Rust，零 `unsafe`）通过 `winapi-util` 读取真实 Windows 卷序列号、文件索引与硬链接数（`dwVolumeSerialNumber`、`nFileIndex`、`nNumberOfLinks`），彻底杜绝 `(0, 0)` / `nlink = 1` 假值；文件系统无法提供真实身份时 fail-closed 拒绝替换或递归回收。
  - 所有写入在 `sync_all()` 后显式关闭临时写句柄，再执行保留原件的原子替换（`TempPath::persist` / `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`，绝不先删原件）或独占发布（`TempPath::persist_noclobber` / `MoveFileExW(0)`，拒绝覆盖既有 Git 对象/引用）；同时在每一层检查 `file_attributes() & 0x0400 != 0`，严格拦截符号链接与 NTFS 目录联接（Junction）。
  - `RelPath::parse` 与 `normalize_windows_subpath` 跨平台统一拦截 `..`、UNC（`\\?\`、`\\server\share`）、跨盘符逃逸、NTFS 备用数据流 ADS（`:`）、Windows 保留设备名（`CON`/`PRN`/`AUX`/`NUL`/`COM1`–`COM9`/`LPT1`–`LPT9` 含扩展名形式如 `NUL.txt`）与 8.3 短名。
- **进程树、Git 隔离与适配器发现**（`wovra-m1/src/{supervisor,process,isolation,git_iso,codex,claude,adapter}.rs`, `wovra-runner/src/{isolation,handoff}.rs`, `wovra-net/src/server.rs`）：
  - 子进程使用 `CommandExt::creation_flags(0x0000_0200)`（`CREATE_NEW_PROCESS_GROUP`），终止整棵进程树调用 `taskkill /F /T /PID <pid>`；重启残留探测使用 `tasklist /FI "PID eq <pid>" /FO CSV /NH`（无法确认或 PID 仍存活时报 `Unconfirmed` / `Indeterminate`，绝不盲报已退出或误杀复用 PID）。
  - Git 隔离参数在 Windows 自动使用 `GIT_CONFIG_GLOBAL=NUL` 与 `core.hooksPath=NUL`，保留 `GIT_CONFIG_NOSYSTEM=1` 及精简环境变量白名单（`SystemRoot`、`ComSpec`、`PATH`、私有 `USERPROFILE`/`TEMP`/`TMP`）。
  - 适配器发现新增 `windows_binary_candidates`，自动检索 `%LOCALAPPDATA%\Programs\<name>`、`%LOCALAPPDATA%\<name>`、`%APPDATA%\npm` 及 `PATH` 下的 `.exe` / `.cmd` / `.bat`。
- **诚实隔离边界（ADR §2 & §7 M3）**：
  - 在 Windows 上，受控内置文件工具与受控只读 Git 查询（`git status`/`git diff`/`git log`）可正常工作；
  - 未经 Windows 实机验证的任意不可信 shell 验证命令与无沙箱 Agent 执行保持 **fail-closed**：`wovra-m1::isolation::available()` 返回 `false`（返回 `ERR_ISOLATION_UNAVAILABLE`），`wovra-runner::probe_platform_isolation` 诚实上报最高 `IsolationLevel::Worktree`、`verified_platform = false`、`arbitrary_cli_allowed = false`。

## 三、macOS 上 `x86_64-pc-windows-msvc` 实测交叉检查边界

在 macOS 主机（`.tools/rustup` 已安装 `x86_64-pc-windows-msvc` 标准库）上的实测结果分为两类（严格区分，不混淆）：
1. **无外部桩脚本的直接 `cargo check --target x86_64-pc-windows-msvc --offline`**：
   - `wovra-protocol`：**PASS**
   - `wovra-core`：**PASS**
   - `wovra-store` / `wovra-client` / `wovra-m1` / `wovra-net` / `wovra-runner` / `wovra-sim` / `wovrad` / `wovra-cli`：在 macOS 宿主上因缺少 Windows MSVC C 头文件（`stdlib.h` / `assert.h`），`libsqlite3-sys` 与 `ring` 的 `build.rs` C 编译阶段会报错中止（这是 macOS 无 Windows SDK 的预期限制，与 Rust 源码无关）。
2. **使用仅用于 `cargo check`/`clippy` 元数据校验的临时 `CC`/`AR` 空桩（不链接任何可执行文件），直接驱动真实 `rustc` + `clippy` 针对 `x86_64-pc-windows-msvc` 检查全部源码**：
   - 全部 10 个非 FFI 工作区 crate（`wovra-protocol`、`wovra-core`、`wovra-store`、`wovra-client`、`wovra-m1`、`wovra-net`、`wovra-runner`、`wovra-sim`、`wovrad`、`wovra-cli`）含全部 `--all-targets`（含 Windows Named Pipe 测试与所有 `#[cfg(windows)]` 实现）：**`cargo clippy --target x86_64-pc-windows-msvc --workspace --exclude wovra-ffi --all-targets -- -D warnings` 0 错误、0 警告**。
3. **真实 Windows C 链接与运行时测试**：需在 GitHub Actions `windows-latest` 或物理 Windows PC（`Columbula`）上执行。

## 四、在 Windows PC（`Columbula`）与 GitHub Actions 上一键构建发版

### 在 Windows PC（PowerShell）本地测试与打包 `.exe`
前提：已安装 Rust 1.91+（MSVC toolchain + Visual Studio Build Tools）、Node.js 22+ 与 Git for Windows。
```powershell
# 1. 运行全量 Rust 测试（含真机 Windows Named Pipe、单实例锁、icacls ACL 与受控文件隔离）
cargo test --workspace --exclude wovra-ffi
cargo clippy --workspace --exclude wovra-ffi --all-targets -- -D warnings

# 2. 安装桌面依赖并打包 NSIS x64 安装包 + latest.yml
npm --prefix desktop ci
.\scripts\package-win.ps1
```
产出位于 `desktop\dist\`：
- `Wovra-Setup-<version>.exe`（NSIS x64 安装包，无空格连字符命名，内置 `wovrad.exe`、`wovra.exe`、`local.proto`）
- `latest.yml`（Windows `electron-updater` 自动更新清单）

### 通过 GitHub Actions 自动构建双平台 Release
工作流文件见 [.github/workflows/release.yml](../.github/workflows/release.yml)：
- **最小权限与严格发版门禁**：顶层权限收紧为 `contents: read`，仅 `publish-release` job 持有 `contents: write` 并显式绑定 `GH_REPO` / `--repo`；构建 job 强制执行全量 Rust 测试（按平台能力门控：Windows 必跑全部跨平台状态机、Named Pipe + `auth_token`、真实文件 ID / 原子替换 / 禁覆盖、SDDL ACL 校验及 Windows fail-closed 隔离断言，绝不放宽生产隔离）与 `clippy -D warnings`（移除跳测旁路）。
- **手动预演（永不发 Release）**：触发 `workflow_dispatch` 仅在 `macos-15` 与 `windows-latest` 执行测试、Clippy、打包并上传构件。
- **正式发版与发布前完整性校验**：仅当 `push` `v*` 标签且双平台构建测试全部通过后进入 `publish-release`，发布前强制校验：Git 标签版本严格等于 `desktop/package.json` 版本、`latest-mac.yml` 与 `latest.yml` 中声明的每个文件名真实存在且其实际字节数与 base64 `SHA-512` 逐字节一致：
  ```sh
  git tag v0.1.0
  git push origin v0.1.0
  ```
- 可选签名 Secrets：
  - macOS：`MAC_CSC_LINK`、`MAC_CSC_KEY_PASSWORD`、`MAC_CSC_NAME`、`APPLE_API_KEY_P8`（`.p8` 私钥原文）、`APPLE_API_KEY_ID`、`APPLE_API_ISSUER`（或 `APPLE_ID` / `APPLE_APP_SPECIFIC_PASSWORD` / `APPLE_TEAM_ID`）
  - Windows：`WIN_CSC_LINK`、`WIN_CSC_KEY_PASSWORD`
