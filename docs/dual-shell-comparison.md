# Wovra 桌面双壳实机对称对比报告（Electron 45.8.2 vs Tauri 2.13.1）

- **日期**：2026-12-29
- **评判依据**：[ADR-002 D4](adr-002-unified-core-acp-relay.md#4-d4双壳对称实机重评门禁闭合-p1-6--p1-g--三轮-p1-5) 与 [M7 双壳门禁协议](m7-dual-shell-gate.md)
- **实测双机**：
  - **macOS**：`asecond的MacBook Pro` — macOS 27.3 (`Darwin 27.3.0 arm64`)，Apple M5 Pro，48 GiB RAM，Node `v22.24.0`，Rust `1.101.0`
  - **Windows**：`Columbula` — Windows 11 Pro `10.0.26300` (`win32-x64`)，AMD Ryzen 7 9800X3D (8C/16T)，31.15 GiB RAM，WebView2 Evergreen `159.0.4402.78`，Node `v24.14.0`，Rust `1.100.0`
- **对称候选版本**：
  - **Electron `45.8.2`**（Chrome `156.0.8078.159`，6 项 Fuses 全加固，自定义 `wovra://app/` 协议，严格 CSP，禁导航与弹窗，`sandbox` + `contextIsolation`）
  - **Tauri 2（`@tauri-apps/cli@2.13.1` / `tauri@2.13.1`）**（macOS WKWebView / Windows Edge WebView2 `159.0.4402.78`，最小 `capabilities/default.json`，严格 CSP，`on_navigation` + `on_new_window(Deny)`，`portable-pty` 本地终端）
- **共用载荷与样本**：两壳加载完全一致的 Vite + React 19 + CodeMirror 6 + `@xterm/xterm@5.5.0` 前端构建；G2 大 Diff 使用与 [bench-g2-diff.mjs](../desktop/scripts/bench-g2-diff.mjs) 逐字节一致的 **10,485,760 字节 / 100,000 行 / 100 文件**统一 Diff（`SHA-256: 55cfb9b17e3e1030edd2ab440d5f4b4d56292b58d77edd3e0d8ac949605510a7`）。

---

## 一、最终裁决结论

> **正式定选：Electron（升级至 `45.8.2` + 6 项 Fuses 全加固 + `wovra://` 协议）。**

### 按 ADR-002 D4 / M7 量化裁决规则逐项核对

规则要求：**仅当以下 3 项指标在 macOS 与 Windows 上分别全部达标时才选择 Tauri 2，否则定选 Electron**：
1. Tauri 2 安装包体积 `≤ Electron 的 50%`
2. Tauri 2 全进程树空闲 p95 内存 `≤ Electron 的 65%`
3. Tauri 2 全进程树中载 p95 内存 `≤ Electron 的 65%`

| 量化门禁（G6） | macOS（Apple M5 Pro） | Windows（`Columbula` 9800X3D） | 规则判定 |
| --- | --- | --- | --- |
| **安装包体积（≤ 50%）** | 裸壳 `4.31 vs 115.64 MiB`（**3.73%**）；含 `wovrad`+`wovra` 实发包 `17.67 vs 138.60 MiB`（**12.75%**） | 裸壳 `2.06 vs 116.22 MiB`（**1.77%**，依赖预装 WebView2 Evergreen） | **双端通过** |
| **全进程树空闲 p95 内存（≤ 65%）** | `phys_footprint`: `95.03 vs 147.90 MiB`（**64.25%**，四轮实测在 `64.25%–68.07%` 边界波动） | `WorkingSet64`: **`369.36 vs 333.79 MiB`（110.66%）**<br>`PrivateMemory`: **`192.32 vs 187.07 MiB`（102.80%）** | **Windows 明确失败（Tauri 反而更费内存）** |
| **全进程树中载 p95 内存（≤ 65%）** | `phys_footprint`: `169.35 vs 287.19 MiB`（**58.97%**；V8 GC 稳态后 `164.13 vs 188.18 MiB = 87.2%`） | `WorkingSet64`: **`424.77 vs 420.45 MiB`（101.03%）**<br>`PrivateMemory`: **`263.38 vs 303.37 MiB`（86.82%）** | **Windows 明确失败（均远超 65% 门槛）** |

**核心原因一目了然**：
1. **Windows 平台 WebView2 打破了「Tauri 必然更省内存」的直觉**：Tauri 2 的 Rust 主进程本身仅占 `27 MiB`，但 Windows WebView2 本质上是完整 Edge Chromium，会自动拉起 **6 个 `msedgewebview2.exe` 子进程**（共 7 个进程），导致全进程树空闲内存（`369.36 MiB` WS / `192.32 MiB` Private）**高于 Electron 45.8.2**（4 个进程，`333.79 MiB` WS / `187.07 MiB` Private），中载同样无 35% 以上的节省优势。
2. **Windows 启动速度 Electron 明显更快**：冷启动 `318 ms vs 897 ms`（Electron 快 **2.8×**），暖启动 p50 `307 ms vs 458 ms`、p95 `513 ms vs 836 ms`（Electron 快 **1.5–1.6×**）。
3. **跨平台 UI 与动效一致性决定性优势（直接服务 v0.3.0 Cindy 风格 UI 与强一致动效）**：Electron 在 macOS 与 Windows 上均运行完全相同的 Chromium 156 内核；而 Tauri 2 在 macOS 使用 WebKit（WKWebView）、在 Windows 使用 Chromium（WebView2），实测中已暴露出显著引擎差异（例如 macOS WKWebView 在窗口遮挡/锁屏 1s 后触发 App Nap 降频至 E-core、15s 后挂起 WebContent 进程、并完全暂停 `requestAnimationFrame` 导致 `xterm.js` 回调滞留；以及 Windows 10 MiB 大载荷 IPC 耗时 `227.2 ms vs Electron 40.1 ms`）。
4. **既有工程资产复用**：Wovra 现有 `desktop/` 的 Electron 壳、本地 IPC 桥、E2E 与更新排空链路已成型，只需按本次实测验证的加固方案升级至 **Electron `45.8.2` + 6 项 Fuses + `wovra://` 协议** 即可直接进入 v0.2.0 / v0.3.0 迭代。

---

## 二、G6 资源与性能实测明细

### 2.1 安装包体积与运行时前置成本

| 维度 | Electron `45.8.2` | Tauri 2 (`2.13.1`) | 比例（Tauri / Electron） |
| --- | ---: | ---: | ---: |
| **macOS 裸壳 DMG** | `121,261,914 B` (115.64 MiB) | `4,521,758 B` (4.31 MiB) | **3.73%** |
| **macOS 裸壳 ZIP** | `117,067,713 B` (111.64 MiB) | — | — |
| **macOS 裸壳 `.app` 解压磁盘占用** | `271,695,872 B` (259.11 MiB) | `15,618,048 B` (14.89 MiB) | **5.75%** |
| **macOS 实发 DMG（内置实测 `wovrad` 18.9 MiB + `wovra` 14.7 MiB）** | `145,336,028 B` (138.60 MiB) | `18,531,045 B` (17.67 MiB) | **12.75%** |
| **Windows 裸壳 NSIS `.exe`** | `121,867,606 B` (116.22 MiB) | `2,155,612 B` (2.06 MiB) | **1.77%** |
| **Windows 裸壳解压目录占用** | `376,336,173 B` (358.90 MiB, 74 文件) | `9,146,368 B` (8.72 MiB, 1 文件) | **2.43%** |
| **运行时前置与离线分发成本** | 自包含 Chromium 156，零外部运行时依赖 | macOS 用系统 WKWebView；Windows 依赖 WebView2 Evergreen（已装 `159.0.4402.78`）；若需纯离线不联网安装，WebView2 Fixed Version 需另加约 130–170 MiB | — |

### 2.2 冷启动与暖启动耗时（10 轮交替：第 1 轮冷启 + 后 9 轮暖启）

| 平台与口径 | Electron `45.8.2` | Tauri 2 (`2.13.1`) | 说明 |
| --- | --- | --- | --- |
| **macOS 冷启（DOM Mounted）** | **`244 ms`**（Painted `249 ms`） | `562 ms`（Painted `643 ms`*） | Electron 冷启快 **2.3×** |
| **macOS 暖启 p50 / p95（DOM Mounted）** | `265 ms` / `272 ms`（样本：`[265, 253, 265, 257, 272, 261, 272, 260, 266]`） | **`240 ms` / `269 ms`**（样本：`[240, 228, 249, 238, 269, 236, 244, 235, 244]`） | 几乎持平（*锁屏态 WKWebView `rAF` 挂起，Painted 含 80ms 探针超时，故以无偏 `DOM Mounted` 为主比较） |
| **Windows 冷启（Mounted / Painted）** | **`318 ms` / `382 ms`** | `897 ms` / `909 ms` | Electron 冷启快 **2.8×** |
| **Windows 暖启 p50 / p95（Mounted）** | **`307 ms` / `513 ms`**（样本：`[513, 289, 266, 469, 291, 307, 272, 318, 352]`） | `458 ms` / `836 ms`（样本：`[836, 458, 442, 435, 472, 470, 473, 447, 440]`） | Electron 快 **1.5–1.6×** |
| **Windows 暖启 p50 / p95（Painted）** | **`368 ms` / `567 ms`**（样本：`[567, 354, 325, 524, 355, 368, 326, 370, 406]`） | `519 ms` / `869 ms`（样本：`[869, 519, 505, 491, 526, 527, 530, 504, 497]`） | Electron 快 **1.4–1.5×** |

### 2.3 全进程树内存采样（稳定 6s 后每 2s 采样 1 次，共 15 次 / 30s）

> **采集口径说明**：
> - **macOS**：使用 Apple 官方 `/usr/bin/footprint --noCategories -f bytes`（`phys_footprint`，与活动监视器口径一致）+ `ps rss`，完整计入 Electron 全部 Helper 进程以及 Tauri 2 通过 XPC 拉起并在退出时确认销毁的 **全部 3 个 `com.apple.WebKit.*` 辅助进程**（`WebContent`、`GPU`、`Networking`，零遗漏、零误计无关进程）。
> - **Windows**：通过 PowerShell `Win32_Process` + `Get-Process` 按父子进程树 + 独立隔离的 `WEBVIEW2_USER_DATA_FOLDER` / `--user-data-dir` 命令行匹配，完整计入全部 `WovraBenchElectron.exe`（4 进程）及 Tauri 2 + 全部 **6 个 `msedgewebview2.exe`**（共 7 进程），同时报告 `WorkingSet64` 与 `PrivateMemorySize64`。

#### macOS 全进程树内存（MiB）

| 负载与指标 | Electron `45.8.2`（p50 / **p95**） | Tauri 2（p50 / **p95**） | Tauri / Electron（p95） |
| --- | ---: | ---: | ---: |
| **空闲 · `phys_footprint`** | `140.65` / **`147.90`** | `90.91` / **`95.03`** | **64.25%**（4 次独立运行区间 `64.25%–68.07%`） |
| **空闲 · `RSS`** | `385.23` / `385.31` | `197.98` / `198.19` | 51.44% |
| **中载 · `phys_footprint`** | `274.15` / **`287.19`**（GC 后稳态 `188.18`） | `164.14` / **`169.35`** | **58.97%**（稳态比 `87.2%`） |
| **中载 · `RSS`** | `518.53` / `518.63`（GC 后稳态 `443.31`） | `330.84` / `331.14` | 63.85% |

- **macOS 末次采样进程明细（中载）**：
  - Electron（4 进程，总 `phys_footprint 188.17 MiB`）：主进程 `40.31 MiB` + GPU/Helper `73.94 MiB` + Network Helper `7.28 MiB` + Renderer `66.64 MiB`。
  - Tauri 2（4 进程，总 `phys_footprint 164.13 MiB`）：`wovra-bench-tauri` `43.25 MiB` + `com.apple.WebKit.WebContent` `102.27 MiB` + `com.apple.WebKit.GPU` `14.02 MiB` + `com.apple.WebKit.Networking` `4.59 MiB`。

#### Windows (`Columbula`) 全进程树内存（MiB）

| 负载与指标 | Electron `45.8.2`（p50 / **p95**） | Tauri 2（p50 / **p95**） | Tauri / Electron（p95） |
| --- | ---: | ---: | ---: |
| **空闲 · `WorkingSet64`** | `332.24` / **`333.79`** | `368.96` / **`369.36`** | **110.66%（FAIL）** |
| **空闲 · `PrivateMemorySize64`** | `185.19` / **`187.07`** | `191.48` / **`192.32`** | **102.80%（FAIL）** |
| **中载 · `WorkingSet64`** | `381.11` / **`420.45`** | `423.56` / **`424.77`** | **101.03%（FAIL）** |
| **中载 · `PrivateMemorySize64`** | `242.17` / **`303.37`** | `223.30` / **`263.38`** | **86.82%（FAIL）** |

- **Windows 末次采样进程明细（空闲）**：
  - Electron（4 进程，总 WS `329.05 MiB` / Private `180.82 MiB`）：`WovraBenchElectron` ×4（`106.93 / 97.95 / 78.30 / 45.88 MiB` WS）。
  - Tauri 2（7 进程，总 WS `369.34 MiB` / Private `191.48 MiB`）：`wovra-bench-tauri`（`26.97 MiB` WS / `6.22 MiB` Private）+ **`msedgewebview2` ×6**（`117.78 / 76.74 / 66.86 / 40.38 / 20.34 / 20.28 MiB` WS）。
- **Windows 末次采样进程明细（中载）**：
  - Electron（4 进程，总 WS `373.11 MiB` / Private `233.38 MiB`）：`119.45 / 109.59 / 98.34 / 45.74 MiB` WS。
  - Tauri 2（7 进程，总 WS `419.58 MiB` / Private `218.85 MiB`）：`wovra-bench-tauri`（`27.51 MiB` WS）+ **`msedgewebview2` ×6**（`121.35 / 116.78 / 78.27 / 41.04 / 20.75 / 13.88 MiB` WS）。

---

## 三、G1–G5 功能与安全门禁实测矩阵

| 门禁 | 检验项 | Electron `45.8.2`（macOS / Windows） | Tauri 2（macOS / Windows） | 关键发现与后续动作 |
| --- | --- | --- | --- | --- |
| **G1 · 中文 IME** | 程序化 `CompositionEvent`（Composer + CodeMirror 6，防误提交/误换行） | macOS **PASS** / Windows **PASS**（0 误提交、0 误换行） | macOS **PASS** / Windows **PASS** | 真人键盘切换系统拼音输入法复核保留为 v0.3.0 UI 验收项 |
| **G2 · 10 MiB 大 Diff（CodeMirror 6）** | IPC 传输 / 首次打开渲染 | macOS `4.1 ms` / `16.6 ms`<br>Windows `40.1 ms` / `40.1 ms` | macOS `6.0 ms`* / `11.0 ms`<br>Windows `227.2 ms` / `44.1 ms` | *Tauri 需显式使用 `tauri::ipc::Response` 原始二进制 IPC；Windows Tauri 10 MiB IPC 仍慢 **5.7×** |
| **G2 · 滚动帧率（目标 ≥ 55 fps）** | 120 帧贯通 10 万行滚动 | macOS **`120.12 fps`**（p95 `8.5 ms`，0 掉帧）<br>Windows **`240.00 fps`**（p95 `4.3 ms`，0 掉帧） | macOS `N/A`（锁屏态 WKWebView 挂起 DisplayLink `rAF`）<br>Windows **`239.95 fps`**（p95 `4.4 ms`，0 掉帧） | Electron 在 120Hz/240Hz 双端均满帧零抖动；同时暴露 WKWebView 锁屏/遮挡挂起特性 |
| **G2 · 检索延迟（目标 p95 ≤ 100 ms）** | 同序 4 查询（重复/尾/缺失/首） | 朴素 `SearchCursor`：macOS `294.9 ms` / Win `609.9 ms`（**超标**）<br>**扁平字符串索引 + CM6 高亮跳转**：macOS p50 **`8.3 ms`** / p95 **`8.4 ms`**（**PASS**） | 朴素 `SearchCursor`：macOS `148–659 ms` / Win `712.5 ms`（**超标**）<br>**扁平索引 + CM6**：macOS 布局 p95 **`16 ms`**（**PASS**） | **重要架构收获**：无论何种壳，10 MiB 大 Diff 绝不可直接用 CM6 朴素 `SearchCursor` 扫全树，v0.3.0 Diff 查看器必须采用「扁平字符串/行索引 + CM6 视口高亮跳转」 |
| **G3 · 本地 PTY + xterm.js** | 真实 Unix PTY / Windows ConPTY 吞吐、`132×40` 缩放、粘贴安全、进程清理 + 512 KiB xterm 渲染 | macOS **PASS**（`21.04 MiB/s`，`132×40`，`xterm 11.5 ms`，无残留）<br>Windows **PASS**（ConPTY `132×40`，`xterm 30.1 ms`，无残留） | macOS **PASS**（`11.33 MiB/s`，`132×40`，`xterm` 回调受锁屏 `rAF` 挂起）<br>Windows **PASS**（ConPTY `132×40`，`xterm 30.2 ms`，无残留） | 建议把本地 PTY 统一放在 `wovrad`（Rust `portable-pty`）暴露给本地受信桌面 IPC，彻底免除 Electron `node-pty` 原生模块重建负担 |
| **G4 · 窗口隔离与安全** | `noNodeLeak`、严格 CSP 拦截 inline `<script>` / `eval` / 外网 `fetch`、禁弹窗与任意导航 | macOS **PASS** / Windows **PASS**（5/5 全通过） | macOS **PASS** / Windows **PASS**（5/5 全通过） | Electron 启用 `GrantFileProtocolExtraPrivileges=false` 后，必须用自定义受限 `wovra://app/` 协议替代 `file://` 加载渲染包（已在本次实测验证通过） |
| **G5 · 壳层加固与签名** | Fuses / Capabilities 实测 + 签名凭据检查 | 双端 **6 项 Fuses 全加固通过** + 实测 `ELECTRON_RUN_AS_NODE=1` 被拒；**代码签名待补**（macOS 缺 Developer ID 且 Gatekeeper 关；Windows 个人/本机证书库为 0） | 双端最小 `capabilities` + CSP 通过；**代码签名待补**（同左） | 发正式签名 Release 前由用户补充 Apple Developer ID / 公证凭据与 Windows 代码签名证书，并在开启 Gatekeeper 的 Mac 复验 |

---

## 四、对 Wovra 后续开发的 4 条直接工程结论

1. **锁定桌面壳为 Electron，并立即在 `v0.2.0` 同步本次实测验证过的加固配置**：
   - 将 [desktop/package.json](../desktop/package.json) 的 Electron 从 `35.7.5` 升级至 **`45.8.2`**（消除 M4a B8 阻塞项）。
   - 加入 `afterPack` `@electron/fuses` 加固全部 6 项 Fuse（`RunAsNode=false`、`EnableNodeOptionsEnvironmentVariable=false`、`EnableNodeCliInspectArguments=false`、`EnableEmbeddedAsarIntegrityValidation=true`、`OnlyLoadAppFromAsar=true`、`GrantFileProtocolExtraPrivileges=false`）。
   - 将渲染入口从 `file://` 迁移至自定义受限 `wovra://app/` 协议并由主进程注入严格 CSP 响应头。
2. **本地交互式 PTY 收口至 Rust `wovrad`（`portable-pty`）**：
   - 保持跨 macOS（Unix PTY）与 Windows（ConPTY）100% 纯 Rust 实现，彻底避免 `electron-rebuild` / `node-pty` 在不同 Node ABI 下的编译与打包问题，同时天然复用 `wovrad` 的本地 IPC 鉴权与远端拒访边界。
3. **CodeMirror 6 10 MiB 大 Diff 采用「扁平索引 + 视口高亮」**：
   - 避免直接调用 `@codemirror/search` `SearchCursor` 扫描 10 MiB Rope（双端均超 280–700 ms），改用扁平字符串索引定位 + `setSearchQuery` / `scrollIntoView`（端到端 p95 稳定在 **`~8.4 ms`**）。
4. **原始样本归档说明**：
   - 完整机器原始采样 JSON 保存在会话 scratch 归档（`macos-full-report.json` 与 `windows-full-report.json`），所有汇总数据均逐项核对，未做任何估算或替填；G1 真人键盘中文 IME 复核与 G5 正式证书签名/公证/更新中断回滚继续作为发布前人工与凭据门禁单列保留。
