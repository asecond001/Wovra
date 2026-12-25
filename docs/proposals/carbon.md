# MultiAgent-ADE 架构提案（Carbon 路线）

> **提案代号**：`architect-carbon`  
> **文档状态**：完整架构提案（独立调研与技术决策版）  
> **核心主张**：**Rust 统一内核（`ade-core` / `ade-daemon`） + SQLite(WAL)/HLC增量日志/Loro CRDT/BLAKE3 CAS 混合本地优先存储 + Electron 精简工作台（Chromium OOPIF 强隔离） + 原生 Swift/UIKit 120Hz 移动伴侣（零离屏 WebView） + Iroh QUIC 端到端加密多机算力网格**

---

## 0. 调研基线、证据边界与核心设计哲学

在进入具体工程设计前，本节明确联网一手调研结论，并严格区分 **`[已核实事实]`**、**`[合理推测/证据边界]`** 与 **`[设计目标/架构决策]`**。本提案后续关键技术判断均遵循同一标注规范。

### 0.1 Lody 相关体验与架构核实

1. **`[已核实事实]` 产品定位与跨端形态**：公开开源仓库 **Lody**（[LodyAI/Lody](https://github.com/LodyAI/Lody) 及 iOS 客户端 [LodyAI/lody-ios](https://github.com/LodyAI/lody-ios)，App Store 发布名 *"Lody - Run Code Agent Anywhere"*）是一套面向 AI 编程 Agent（Claude Code、Codex、Gemini CLI 及 ACP 兼容 Agent）的 local-first 协作工作区与跨端远程控制客户端。它并非在手机端离线运行重型大模型，而是将代码与执行环境留在用户自有电脑或开发服务器上，为移动端提供轻量、加密的实时会话流阅读、Diff 审阅、权限审批与任务调度体验。
2. **`[已核实事实]` 守护进程、隔离与安全模型**：根据 [LodyAI/Lody](https://github.com/LodyAI/Lody) 公开文档，开发机侧运行常驻后台 Daemon，负责接管本地仓库、并行 **Git Worktrees** 与 Agent 子进程生命周期，并通过端到端加密帧（公开说明中提及混合后量子密钥封装 X-Wing 与 P-384 设备签名器）支持移动端远程审批 MCP 命令与仓库脚本。
3. **`[已核实事实]` 同步协议与 iOS 客户端实现**：Lody 采用高性能 CRDT 库 **Loro**（[loro.dev](https://loro.dev) / [loro-dev/loro](https://github.com/loro-dev/loro)）结合其 Flock 流协议运行时，将会话状态拆分为可寻址流（如 `<workspaceId>:meta`、`<workspaceId>:s:<sessionId>`）。其 iOS 客户端（[LodyAI/lody-ios](https://github.com/LodyAI/lody-ios)）的界面与导航核心（`LodyKit`）使用 **原生 Swift + UIKit** 编写，并集成了 iOS **Live Activities** 锁屏进度展示与推送通知审批；但其底层 Loro/Flock 协议运行时在公开架构中通过一个 **Swift 托管的离屏 WebView（offscreen WebView）** 执行打包的 JS/WASM 协议栈。
4. **`[合理推测/证据边界]`**：公开仓库未完全开源其云端 Flock 中继控制面的全部内部实现细节（如多租户推送网关调度策略），且若用户语境中的“Lody”还包含未公开的内部演进分支，本提案不对其未公开内部代码做臆测，仅以公开可核实架构与“local-first + iOS 近乎即时的阅读与交互”体验目标作为设计基线。
5. **`[设计目标/架构决策]` 对 Lody 公开架构的取舍与超越**：
   - **保留并强化**：原生 Swift + UIKit 会话流渲染、按可寻址流（Addressable Streams）细粒度拆分的同步模型、并行代码工作树隔离、Live Activities 灵动岛/锁屏感知与移动端一键加密审批。
   - **关键架构修正（彻底移除 iOS 离屏 WebView 协议层）**：在 iOS 平台上，用离屏 `WKWebView` 跑同步引擎存在两项致命系统限制：① iOS 后台或内存承压时，`WKWebView` 的独立 `WebContent` 进程极易被系统 Jetsam 单独回收，导致切回前台时协议引擎冷重启与状态断档；② iOS 通知服务扩展 `UNNotificationServiceExtension`（[Apple Developer Docs](https://developer.apple.com/documentation/usernotifications/unnotificationserviceextension)）内存硬上限仅约 **24MB**，根本无法拉起 WebView 解密推送并预写本地库。因此，本提案采用 **Rust 核心库（`ade-core`）通过 UniFFI 直编原生 `AdeCore.xcframework`**，直接读写 App Group 共享 **SQLite (WAL)**，实现通知到达瞬间后台解密落盘、点开 App 零网络等待即刻呈现最新上下文。

### 0.2 Cindy 桌面端体验与多 Agent 协作基因提炼

`[设计目标/架构决策]` MultiAgent-ADE 在桌面端与协作心智上融合三大核心能力：
1. **高表现力可定制桌面（Cindy UI 基因）**：支持全维度主题包（双模态色彩、UI/正文/代码/终端四轨字体、壁纸与半透明材质、阅读排版密度、微动效与手绘/品牌装饰层）以及 **Open Artifact** 实时本地交互画布（幻灯片、白板、设计稿、数据看板、文档的实时预览与双向视觉批注回流）。
2. **伙伴（Buddy）陪伴 + 多 Worker 军团协同**：平时由拥有长期记忆与用户默契的常驻 **Buddy（兼默认 Lead Coordinator）** 统一接待、澄清意图与汇报摘要；复杂工程任务自动裂变为多个上下文与代码树严格隔离的 **Worker** 并行推进，支持队列治理（插队纠偏 Steer、过时汇报折叠 Merge/Cancel、静默心跳 Silent Report）。
3. **跨设备统一算力织网（Personal Compute Fabric）**：用户的 MacBook、Windows 台式机、云端/内网 Linux GPU 服务器与 iPhone 组成零信任端到端加密网格，任意端发起意图，自动路由至具备对应仓库、GPU 或插件能力的节点执行，代码工作树与构建产物跨机秒级无损交接。

---

## 1. 总体技术选型、替代方案权衡与部署拓扑

### 1.1 核心技术栈选型总览

| 架构层次 | 最终选型（Carbon 方案） | 关键支撑组件 | 核心职责 |
| :--- | :--- | :--- | :--- |
| **Core / Daemon 内核** | **Rust** (Edition 2024, Tokio) | `ade-daemon`（桌面/服务器守护进程）<br>`ade-core`（经 Mozilla **UniFFI** 导出至 Swift/Node） | 加密身份、Iroh P2P 网络、同步状态机、SQLite 投影引擎、Git/Jujutsu 工作树管理、Agent/PTY 进程编排、MCP/ACP 宿主、Wasmtime 插件沙箱 |
| **PC 桌面端工作台** | **Electron 精简壳** (Chromium + React 19 + TypeScript) | Dockview / Tiling 布局引擎、CodeMirror 6 / Monaco、xterm.js (WebGL)、Chromium **OOPIF** 沙箱视图 | 跨 Win/macOS/Linux 像素级一致主题渲染、低延迟多面板工作台、Open Artifact 画布、隔离插件 UI 渲染（**所有重逻辑下沉至 Rust `ade-daemon`**） |
| **iOS 移动端** | **原生 Swift 6 + UIKit / SwiftUI 混合** | 主会话/Diff 流：**UIKit (`UICollectionView` + TextKit 2)**<br>导航/配置/灵动岛：**SwiftUI + `ActivityKit`**<br>数据层：**`GRDB.swift` + `AdeCore.xcframework`** | `< 80ms` 冷启动首屏、120Hz 万级长会话滚动、NSE 后台推送解密直写 SQLite、锁屏实时进度与硬件签名远程审批 |
| **本地存储与同步** | **SQLite (WAL + FTS5) + HLC 分段事件日志 + Loro CRDT + BLAKE3 CAS** | `rusqlite` / `GRDB.swift`、`loro` (Rust 原生 CRDT)、`iroh-blobs` (BLAKE3 树哈希校验流) | 关系型查询与全文检索走 SQLite；单写者会话/任务流走 HLC Append-Only Log；多端并发编辑文档/批注走 Loro CRDT；代码包与大附件走 CAS 按需流式拉取 |
| **多设备网络与协议** | **Iroh (QUIC P2P) + 零知识 Relay + APNs 唤醒桥** | `iroh` / `quinn` (QUIC + TLS 1.3 Ed25519 mTLS)、`iroh-gossip`、mDNS/Bonjour、SPAKE2+ | 公钥即地址寻址、UDP 自动打洞、HTTPS/WebSocket 443 中继平滑保底、多流优先级防队头阻塞、跨网 0-RTT 连接迁移 |
| **Agent 与生态协议** | **ACP + MCP + WASI 0.2** | Agent Client Protocol (ACP)、Model Context Protocol (MCP `stdio` & `Streamable HTTP`)、`wasmtime` | 无缝接入 Claude Code / Codex / Gemini CLI 等外部 Agent，统一挂载本地/跨机 MCP 工具，兼容 Cindy Skill/Ghost 体系 |

---

### 1.2 关键技术选型的替代方案深度权衡

#### 权衡一：PC 桌面端框架 —— 为什么选「Rust Daemon + Electron 精简壳」而非 Tauri v2 或 Zed GPUI？

- **`[已核实事实]`** 三种主流路线对比：
  1. **Tauri v2**（[v2.tauri.app](https://v2.tauri.app)）：复用系统原生 WebView（macOS `WKWebView`、Windows `WebView2`、Linux `WebKitGTK`），安装包仅 5~15MB，并新增了 Multiwebview 支持。
  2. **Zed GPUI**（[zed.dev/gpui](https://zed.dev/gpui)）：纯 Rust 直接调用 Metal/Vulkan/DirectX 进行 GPU 混合即时/保留模式渲染，无 DOM、无 JS 桥接开销，稳定 120FPS。
  3. **Electron**（[electronjs.org](https://www.electronjs.org/docs/latest)）：内置统一版本 Chromium 与多进程沙箱架构（Renderer + UtilityProcess + Out-of-Process iframes）。

- **工程否决与抉择依据（`[设计目标/架构决策]`）**：
  - **为何不选 GPUI**：MultiAgent-ADE 需要承载高度可定制的 Cindy 风格主题（复杂 CSS 滤镜、动态壁纸模糊、手绘 SVG 装饰图层、多变排版）以及 **Open Artifact**（任意 HTML/React/Mermaid/Canvas 实时可交互页面）与丰富的第三方前端插件生态。纯 Rust GPU UI 无法原生运行 Web Artifacts，且社区 UI 插件开发门槛过高。
  - **为何不选 Tauri v2（关键深水区陷阱）**：
    1. **插件与 Artifact 的渲染进程隔离缺陷**：在 macOS `WKWebView` 中，普通 `iframe` 与主界面共享同一个 `WebContent` 渲染进程，一旦某个 Open Artifact 里的用户生成脚本死循环或内存暴涨，会直接卡死整个主工作台！而若改用 Tauri v2 的原生子 WebView（`Multiwebview`）拼接在主窗口上，它属于操作系统级原生视图叠加层（`NSView` / `HWND`），**无法参与主界面的 CSS 层叠上下文（会遮挡全局命令面板 `Cmd+K`、弹出菜单、拖拽分屏预览框与圆角毛玻璃遮罩）**。
    2. **三端引擎碎片化**：`WebKitGTK` 在 Linux Wayland 分数缩放与复杂 CSS `backdrop-filter` / Grid 布局上与 Chromium 存在大量渲染差异，极难保障高表现力主题包在三端像素级一致。
  - **我们的解法（Electron Thin-Shell + Rust `ade-daemon`）**：吸取传统 Electron 应用“把业务后端写在 Node Main 进程里导致内存臃肿、关窗口即杀任务”的教训，我们将**所有数据库、P2P 网络、文件索引、Git/JJ 隔离与 Agent 编排 100% 下沉至独立 Rust `ade-daemon`**。Electron 仅作为纯粹的 **Chromium 渲染薄壳**，既获得跨三端一致渲染与 **Chromium OOPIF（Out-of-Process iframe 独立站点进程隔离）** 能力，又保证关闭 UI 窗口后后台 Daemon 仅占 ~25MB 内存继续托管所有运行中的 Worker。

#### 权衡二：iOS 客户端 —— 为什么选「Swift + UIKit/SwiftUI + Rust UniFFI」而非 React Native/Expo 或 Flutter？

- **工程否决与抉择依据（`[设计目标/架构决策]`）**：
  - **冷启动与扩展内存硬约束**：iOS 的 `UNNotificationServiceExtension`（约 24MB 上限）、`WidgetExtension` / Live Activities 与 `AppIntent` 均要求极小内存足迹与毫秒级拉起。Rust `AdeCore.xcframework` 按需初始化内存 `< 6MB`，可在主 App 与所有系统 Extension 间 100% 共享同一套解密与 SQLite 写入逻辑；而 RN/Flutter 引擎运行时在 NSE 中极易触碰 Jetsam 强杀线。
  - **120Hz 流式变高长列表**：AI 编程会话单贴动辄数千条消息，穿插 Markdown 表格、折叠思维链、多文件语法高亮 Diff 与流式每帧跳动的 Token。SwiftUI 的 `LazyVStack` 在顶部插入历史页（Prepend）或高频局部高度变化时存在已知的 Scroll Jump 锚点漂移；React Native 即使在新架构 JSI/Fabric 下，跨层异步测量复杂代码块的尾帧抖动仍高于原生。因此，**主会话流与 Diff 审阅器采用原生 UIKit `UICollectionView`（自定义倒置底锚定 Layout + TextKit 2 后台预排版）**，其余辅助界面采用 SwiftUI，兼顾极致手感与迭代速度。

#### 权衡三：Local-First 同步引擎 —— 为什么不直接套用 PowerSync / ElectricSQL / Rocicorp Zero 或纯单文档 CRDT？

| 候选引擎 | 核心机制（`[已核实事实]`） | 在 MultiAgent-ADE 场景下的适配瓶颈 |
| :--- | :--- | :--- |
| **Rocicorp Zero** ([zero.rocicorp.dev](https://zero.rocicorp.dev)) | 基于 ZQL 的增量视图维护（IVM），围绕中心化云端 Postgres + `zero-cache` 服务端运行 | 强依赖中心化明文 PostgreSQL 计算查询视图；无法在无中心数据库的设备间 P2P 直连运行，也无法对端到端加密（服务端密文盲态）数据做服务端查询投影 |
| **PowerSync** ([docs.powersync.com](https://docs.powersync.com)) | 成熟的 Postgres/Mongo 到移动端 SQLite 分桶（Sync Rules）双向同步，原生 Swift SDK 完善 | 同样强依赖中心化后端数据库计算 Sync Buckets；不适用于“Mac 与 iPhone 在高铁局域网直连或经零知识中继端到端加密同步”的去中心化拓扑 |
| **ElectricSQL** ([electric-sql.com](https://electric-sql.com)) | 基于 Postgres Logical Replication 的 HTTP Shape 单向流式同步（写路径需自建 API） | 仅解决中心库到端侧的读同步，强绑定云端明文 Postgres |
| **Turso Offline Sync** ([turso.tech](https://turso.tech)) | 基于 `libSQL` 嵌入式副本与云端 Turso 逻辑变更 Push/Pull | 拓扑为星型绑定单主云端库，不支持多开发机自治守护进程间的对等网格流式直推与细粒度富文档 CRDT |
| **纯全量 CRDT 文档**（单会话单 Automerge/Loro 大文档） | 所有消息与工具输出全量写入单一 CRDT 文档树（[automerge.org](https://automerge.org) / [loro.dev](https://loro.dev)） | 万条消息+数 MB 工具日志塞进同一 CRDT 会导致移动端冷启动必须全量加载反序列化（突破 NSE 24MB 限制），且无法直接做跨会话 SQL 分页与 FTS5 毫秒级全文检索 |

- **最终选型结论（`[设计目标/架构决策]`）**：自研轻量级 **「SQLite 权威读投影 + HLC 分段增量事件流 + 按需细粒度 Loro CRDT + BLAKE3 CAS」** 四层融合引擎。既零服务器依赖支持 P2P E2EE 直连，又在端侧保留完整的纯正 SQLite SQL 分页、索引与 FTS5 检索性能。

---

### 1.3 系统分层、进程边界与部署拓扑

#### 分层与进程边界架构图

```mermaid
flowchart TB
    subgraph PC["PC / Mac / Linux 桌面节点"]
        subgraph ElectronShell["Electron 工作台进程组"]
            MainProc["Electron Main 进程<br/>(仅窗口/菜单/托盘生命周期)"]
            WorkbenchUI["主工作台 Renderer<br/>(React 19 + 主题引擎 + 面板树)"]
            OOPIF1["隔离 OOPIF 进程 A<br/>(Open Artifact 实时画布)"]
            OOPIF2["隔离 OOPIF 进程 B<br/>(第三方插件自定义 UI)"]
        end

        subgraph DaemonGroup["Rust 本地守护进程组 (独立生命周期)"]
            ADEDaemon["ade-daemon 主进程 (Rust/Tokio)<br/>同步内核 | 编排器 | 路由器 | CAS | Iroh P2P"]
            WasmSandbox["Wasmtime WASI 0.2 沙箱池<br/>(轻量跨端逻辑插件)"]
            ExtHost["受限 Extension Host 子进程<br/>(OS Sandbox: Ghost/Node/Python 兼容插件)"]
            Workers["隔离 Worker 进程组 (ACP / MCP / PTY)<br/>各自绑定独立 jj workspace / git worktree"]
            LocalDB[("本地存储目录<br/>SQLite(WAL+FTS5) + Loro 快照 + BLAKE3 CAS")]
        end

        WorkbenchUI <-->|"本地 Unix Domain Socket / Named Pipe<br/>(双向二进制帧 + 共享本地 CAS 协议)"| ADEDaemon
        OOPIF1 <-.->|"受控 postMessage 桥"| WorkbenchUI
        OOPIF2 <-.->|"受控 postMessage 桥"| ExtHost
        ADEDaemon <--> WasmSandbox
        ADEDaemon <--> ExtHost
        ADEDaemon <--> Workers
        ADEDaemon <--> LocalDB
    end

    subgraph RemoteServer["远程开发机 / Linux GPU 服务器"]
        ServerDaemon["Headless ade-daemon<br/>(无 UI，常驻 systemd)"]
        ServerWorkers["远程并行 Worker 军团<br/>(GPU / Docker / 大型编译树)"]
        ServerDB[("远程 SQLite + CAS + Worktrees")]
        ServerDaemon <--> ServerWorkers
        ServerDaemon <--> ServerDB
    end

    subgraph iOSDevice["iOS 移动设备 (App Group 安全容器边界)"]
        iOSApp["主应用进程 (Swift 6)<br/>UIKit 120Hz 会话流 + SwiftUI + AdeCore(UniFFI)"]
        iOSNSE["UNNotificationServiceExtension<br/>(<=24MB: AdeCore 后台解密直写 SQLite)"]
        iOSLive["Live Activity / Interactive Widget<br/>(ActivityKit + AppIntent 签名快速审批)"]
        SharedSQLite[("App Group 共享存储<br/>SQLite (WAL) + 缩略 CAS LRU 缓存")]

        iOSApp <--> SharedSQLite
        iOSNSE -->|"BEGIN IMMEDIATE 短事务落盘<br/>+ Darwin Notification"| SharedSQLite
        iOSLive <--> SharedSQLite
    end

    subgraph RelayCloud["零知识中继与推送协调层 (官方托管或私有化自建)"]
        ZeroRelay["ade-relay (Iroh 兼容中继 + 可选密文离线信箱)<br/>全程无明文密钥，仅按 EndpointId 路由密文"]
        PushGW["盲态 APNs 推送唤醒网关"]
    end

    ADEDaemon <-->|"Iroh QUIC P2P 直连 (mTLS + E2EE)<br/>局域网 mDNS / 广域网 UDP 打洞"| ServerDaemon
    ADEDaemon <-->|"Iroh QUIC P2P 直连 / 0-RTT 迁移"| iOSApp
    ServerDaemon <-->|"Iroh QUIC P2P 直连 / 0-RTT 迁移"| iOSApp
    ADEDaemon <-.->|"打洞失败保底 (TCP 443) / 离线暂存"| ZeroRelay
    ServerDaemon <-.->|"休眠唤醒 / 密文通知投递"| ZeroRelay
    ZeroRelay -.->|"mutable-content:1 / liveactivity"| PushGW
    PushGW -.->|"APNs"| iOSNSE
    PushGW -.->|"APNs"| iOSLive
```

#### 四种渐进式部署拓扑

1. **拓扑 A：单机离线自治模式（Solo Local）**  
   PC 端启动 UI 与本地 `ade-daemon`，零账号注册、断网 100% 可用（配合本地 Ollama/MLX 模型或内网 LLM 网关）。
2. **拓扑 B：个人多设备对等直连网格（Personal P2P Mesh）**  
   用户的 Mac、Windows 台式机与 iPhone 扫码组网。同局域网走 mDNS 毫秒级直连；跨网走 Iroh QUIC UDP 打洞直连，无状态 `ade-relay` 仅协助握手打洞与受限网络下的密文转发，**无任何中心数据库**。
3. **拓扑 C：常驻算力节点 / 零知识暂存增强模式（Always-On Anchor）**  
   当用户的唯一开发机是 MacBook 且合盖休眠时，支持两种互补锚点：① 挂载一台常驻云服务器/家里 Mac mini 的 Headless `ade-daemon`；② 启用中继上的**零知识加密离线信箱（Encrypted Store-and-Forward Vault）**——笔记本合盖前加密上传活跃会话浅快照，iOS 在途离线阅读并下发加密派活指令存入信箱，笔记本开盖（或经 macOS DarkWake / Wake-on-LAN 唤醒）瞬间自动拉取执行。
4. **拓扑 D：团队共享项目流模式（Scoped Team Space，后续演进）**  
   团队成员仅将某个指定 `Workspace` 的协作流通过独立群组 Epoch 密钥共享，个人的 `Buddy`、全局 `User Memory` 与其他私有仓库物理隔离不跨出个人设备圈。

---

## 2. Local-First 数据模型、同步缓存与 iOS 无感交互工程

### 2.1 数据分类、权威归属（Ownership）与冲突消解矩阵

MultiAgent-ADE 拒绝“所有数据一刀切套同一种同步算法”，而是按写入并发模型精确划分为 6 类数据域：

| 数据域 | 典型内容 | 权威归属（Source of Truth） | 本地存储介质 | 同步载体与优先级 | 冲突解决策略 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **D1. 身份与设备信任链** | 用户根公钥、设备证书链、吊销列表（CRL）、Epoch 密钥包 | 根密钥签发者（或授权管理端）单调签名演进 | OS 硬件密钥库（Secure Enclave / TPM）+ SQLite `trust_store` | **P0（最高优即时广播）**：签名证书链与 CRL | **密码学单调版本号 + 吊销优先（Revocation-Wins）** |
| **D2. 会话消息与事件流** | 用户提问、Buddy/Agent 回复、思维链、工具调用记录、系统通知 | **分流单写者**：每条消息由发起端生成 UUIDv7；Agent 回复流由当前持有租约的 **Executor Daemon** 唯一顺序追加 | SQLite `stream_oplog` + 物化投影表 `messages` + `messages_fts` (FTS5) | **P1（当前视口流）/ P2（列表摘要）/ P3（后台会话）**：HLC 有序事件日志 `(stream_id, epoch, seq)` | 追加天然无冲突；同一流并发用户插话按 **HLC `(physical_ms, logical, node_id)` 因果全序排列** |
| **D3. 任务与审批状态机** | Worker 生命周期、派发指令、租约 `lease_epoch`、高危副作用审批状态 | 当前持有合法 `fencing_token` 的 **Executor Daemon** 为状态转移唯一裁决者；其他端仅投递 **幂等意图命令（Intent Command）** | SQLite `tasks` + `command_outbox` + `processed_commands` | **P0（控制信令流）**：带 `cmd_id` 与 `expected_rev` 的确定性状态跃迁事件 | **服务端单调状态机 CAS（Compare-And-Swap）+ Fencing Token 防脑裂** |
| **D4. 富协作与可变视图态** | Open Artifact 协作画布/文档、行级代码审阅批注树、共享任务看板、会话草稿 | **多端无主对等可写（Multi-Master）** | SQLite `crdt_containers`（存 Loro 二进制快照与增量）+ 检索投影列 | **P1/P2**：Loro Version Vector 差量同步 + 定期 `shallow-snapshot` 裁剪 | **Loro CRDT**（Fugue 文本/列表算法 + Movable Tree 自动无损收敛） |
| **D5. 长期记忆与配置** | `user` / `project` / `buddy` Memory 分片、主题偏好、面板布局预设 | 偏好配置多端可改；**长期记忆仅限 Buddy/Lead 整合写入（Worker 只读）** | 人类可读 `.md` 分片文件（PC/Server）+ SQLite 镜像与 FTS5 索引 | **P2**：字段级 HLC-LWW；记忆分片附带 `base_hash` 乐观锁 | 配置采用 **HLC-LWW**；记忆并发修改同分片时**双本保留并标记 `needs_consolidation`**，由 Buddy 合并，绝不静默丢数据 |
| **D6. 代码快照与大产物** | 完整 Diff Hunk 包、终端原始字节流、截图/录屏、构建产物、隐藏 Git/JJ Pack | 内容不可变（Immutable by Hash），由生成该产物的节点首发做种 | 本地文件系统 **BLAKE3 CAS 仓库**（iOS 维护有界 LRU 缓存池，默认上限 500MB 可调） | **P4（按需懒加载 / 视口抢占提升至 P1）**：`iroh-blobs` 树哈希流式区间拉取 | **内容寻址天然零冲突**（`hash == content`） |

---

### 2.2 核心本地 SQLite 数据模型（Schema 核心骨架）

所有端（PC `ade-daemon`、Server `ade-daemon`、iOS App Group）共享同一套由 Rust `ade-core` 管理的 SQLite Schema（开启 `PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;`）：

```sql
-- 1. 可寻址同步流元数据与水位线表（驱动 O(1) 断线对比与首屏会话列表秒开）
CREATE TABLE streams (
    stream_id           TEXT PRIMARY KEY,          -- 如 "ws_01J...:meta", "ws_01J...:sess_01K..."
    workspace_id        TEXT NOT NULL,
    stream_kind         TEXT NOT NULL,             -- 'workspace_meta' | 'session' | 'task_log' | 'memory'
    owner_endpoint_id   TEXT,                      -- 当前持有执行租约的节点公钥 ID
    lease_epoch         INTEGER NOT NULL DEFAULT 0,
    remote_head_seq     INTEGER NOT NULL DEFAULT 0,-- 已知全局最新序号
    local_contiguous_seq INTEGER NOT NULL DEFAULT 0,-- 本地已连续补齐的水位线
    compaction_floor_seq INTEGER NOT NULL DEFAULT 0,-- 历史浅快照裁剪基线
    -- 以下为反范式物化首屏投影列（iOS 冷启动直接单表扫描即出完整列表）
    title               TEXT NOT NULL DEFAULT '',
    status_badge        TEXT NOT NULL DEFAULT 'idle', -- 'running' | 'waiting_approval' | 'done' | 'failed'
    progress_pct        INTEGER NOT NULL DEFAULT 0,
    last_preview_text   TEXT NOT NULL DEFAULT '',
    unread_count        INTEGER NOT NULL DEFAULT 0,
    updated_hlc         TEXT NOT NULL              -- 字典序可比较 HLC: "01953f8a2c00-0001-nodeA"
);
CREATE INDEX idx_streams_ws_updated ON streams(workspace_id, updated_hlc DESC);

-- 2. 分段式增量事件日志表（支持 Tail-First 尾部优先拉取与空洞补齐）
CREATE TABLE stream_oplog (
    stream_id           TEXT NOT NULL,
    seq                 INTEGER NOT NULL,          -- 流内严格连续递增序号 1, 2, 3...
    epoch               INTEGER NOT NULL,
    op_id               TEXT NOT NULL UNIQUE,      -- UUIDv7 幂等全局标识
    hlc                 TEXT NOT NULL,
    author_id           TEXT NOT NULL,             -- user / buddy / worker_id / device_id
    op_kind             TEXT NOT NULL,             -- 'msg_create' | 'msg_finalize' | 'tool_call' | 'approval_req' | 'state_transition'
    payload_cbor        BLOB NOT NULL,             -- Zstd 压缩结构化载荷（大文本/Diff 仅存 blake3_ref）
    PRIMARY KEY (stream_id, seq)
) WITHOUT ROWID;

-- 3. 显式断线空洞区间表（支持 iOS 先拉最新 40 条秒开界面，后台渐进填平历史空洞）
CREATE TABLE stream_gaps (
    stream_id           TEXT NOT NULL,
    gap_start_seq       INTEGER NOT NULL,          -- 闭区间起点
    gap_end_seq         INTEGER NOT NULL,          -- 闭区间终点
    priority            INTEGER NOT NULL DEFAULT 5,
    PRIMARY KEY (stream_id, gap_start_seq)
) WITHOUT ROWID;

-- 4. 会话消息物化读表 + 预排版尺寸缓存（支撑 UIKit 120Hz Keyset 分页滚动）
CREATE TABLE messages_projection (
    stream_id           TEXT NOT NULL,
    seq                 INTEGER NOT NULL,          -- 排序游标键（严禁 OFFSET 分页）
    msg_id              TEXT NOT NULL PRIMARY KEY,
    sender_role         TEXT NOT NULL,             -- 'user' | 'buddy' | 'worker' | 'system'
    sender_name         TEXT NOT NULL,
    delivery_state      TEXT NOT NULL,             -- 'queued_offline' | 'streaming' | 'committed' | 'failed'
    summary_text        TEXT NOT NULL,             -- 前 512 字符纯文本摘要
    rich_blocks_json    BLOB NOT NULL,             -- 结构化渲染块（代码块 AST 令牌流 / Diff 引用 / Artifact 卡片）
    cas_attachments     TEXT,                      -- JSON 数组: 关联的 BLAKE3 哈希与字节大小
    cached_layout_w393  REAL,                      -- 针对当前设备屏宽预计算的 Cell 高度缓存
    created_hlc         TEXT NOT NULL
);
CREATE INDEX idx_msg_proj_cursor ON messages_projection(stream_id, seq DESC);

-- 5. 离线乐观写队列（Local Outbox，断网 0ms 响应与重连幂等重放）
CREATE TABLE local_outbox (
    cmd_id              TEXT PRIMARY KEY,          -- UUIDv7 幂等键
    target_stream_id    TEXT NOT NULL,
    target_endpoint_id  TEXT,                      -- 指定目标节点或为空待路由器分配
    cmd_kind            TEXT NOT NULL,             -- 'send_message' | 'dispatch_task' | 'submit_approval' | 'steer_worker'
    expected_rev        INTEGER,
    signed_envelope     BLOB NOT NULL,             -- Ed25519 签名的完整命令信封
    retry_count         INTEGER NOT NULL DEFAULT 0,
    created_at_ms       INTEGER NOT NULL
);

-- 6. 跨进程变更感知表（解决 iOS App Group 下 NSE 写入后唤醒主 App 刷新）
CREATE TABLE ipc_sync_state (
    singleton_id        INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    external_write_epoch INTEGER NOT NULL DEFAULT 0,
    last_writer_proc    TEXT NOT NULL DEFAULT 'app' -- 'app' | 'nse' | 'intent'
);
```

---

### 2.3 离线读写、双通道流式增量与「Tail-First」断线补齐

1. **全离线乐观读写（Optimistic Offline Mutations）**：
   - 用户在地铁无网环境下输入指令、批注某行代码 Diff 或点击“新建任务”：客户端在同一本地 SQLite 事务内同时写入 `local_outbox` 与 `messages_projection`（`delivery_state = 'queued_offline'`，分配本地临时负序号或排序 HLC），UI **0ms 立即上屏**。
   - 网络恢复后，同步器按 `created_at_ms` 因果序投递 `local_outbox` 信封；目标 Daemon 通过 `cmd_id` 幂等确认并分配正式 `seq`，回推确认帧后客户端原子将乐观记录切换为 `committed` 并删除 Outbox 条目。

2. **双通道流式传输（Fast Ephemeral Lane + Durable Commit Lane）**：
   - **问题**：当 5 个 Worker 同时以 80 tokens/s 流式输出代码与终端日志时，若每个 Token 都生成一条持久化 SQLite `stream_oplog` 记录，将产生严重的磁盘写放大与索引碎片。
   - **解法**：
     - **瞬态快车道（Fast Lane）**：通过 QUIC 独立低延迟流（或 QUIC Datagram）推送内存态增量帧 `EphemeralChunk { stream_id, msg_id, chunk_seq, delta_bytes }`，UI 接收后直接在内存活跃 Cell 中做增量流式渲染。
     - **持久慢车道（Durable Checkpoint Lane）**：Executor 每 **250ms** 或遇到语义边界（代码块闭合、Tool 调用发起、单轮回复完成）才聚合成一条持久化 `stream_oplog` 刷入 SQLite WAL。客户端一旦收到正式 `seq` 的持久帧，即用持久态覆盖对应 `msg_id` 的内存瞬态缓冲。

3. **「Tail-First + 显式空洞（Explicit Gap）」断线补齐协议**：
   - **短断线（差距 $\le 200$ 条 ops）**：客户端上报 `local_contiguous_seq`，服务端直接单流Zstd压缩下发 `[local_contiguous_seq + 1 .. remote_head_seq]`，百毫秒内无缝闭合。
   - **长断线（如 iOS 离线一天后打开一个已产生 3,000 条工具日志的会话）**：
     - **绝不按从旧到新顺序阻塞拉取 3,000 条后再渲染**！
     - 服务端立即执行 **Tail-First 响应**：先下发最新流元数据摘要 + **尾部最后 40 条消息（`[2961 .. 3000]`）**；客户端将 `[local_contiguous_seq + 1 .. 2960]` 写入 `stream_gaps` 表。
     - 用户在 **150ms 内** 即可看到最新一屏结果并立刻输入新指令；当用户向上滑动接近 `seq = 2961` 边界（距离 15 个 Cell 时预触发），或设备处于空闲网络时，后台按块（每块 100 条）逆序拉取并擦除 `stream_gaps` 区间。
   - **超越裁剪基线的极长断线（`local_contiguous_seq < compaction_floor_seq`）**：对于 Loro CRDT 容器下发最新 `shallow-snapshot`（[Loro Shallow Snapshot Docs](https://loro.dev/docs/tutorial/encoding)）；对于会话流直接保留尾部最近窗口并按需走历史归档分页查询，避免旧设备因历史裁剪无法合并。

---

### 2.4 iOS 极致无感体验专项架构

针对 iOS 严苛的沙箱、进程挂起与能耗预算，我们通过以下六项精密工程手段达成“像本地备忘录一样秒开、像原生 IM 一样顺滑”的体验：

1. **冷启动（Cold Start `< 80ms` 首屏可交互）**：
   - `application(_:didFinishLaunchingWithOptions:)` 主线程**零网络 I/O、零全量 JSON 解析、零 WebView 初始化**。
   - 直接通过 `GRDB.swift` `DatabasePool`（只读并发快照）执行单条覆盖索引查询：`SELECT * FROM streams ORDER BY updated_hlc DESC LIMIT 30`，渲染会话与活跃 Worker 列表；同时后台高优线程预热最近活跃 Top-1 会话尾部 30 条 `messages_projection`，冷启动首帧达标 `< 80ms`。
   - QUIC `Endpoint` 绑定与 Home Relay 重连完全在后台 Tokio 线程异步推进，UI 顶部仅以极克制的 2px 状态呼吸灯体现同步追平，绝不弹全屏 Loading 遮罩。

2. **滚动万级长会话（120Hz ProMotion 稳态渲染）**：
   - 采用原生 **UIKit `UICollectionView`** 配合几何倒置（`transform = CGAffineTransform(scaleX: 1, y: -1)` 的底锚定技术），使新消息插入和顶部历史分页插入天然锚定视口底部，**彻底消灭顶部加载历史时的画面跳动（Scroll Jump）**。
   - **Rust 预编译富文本 AST + TextKit 2 离屏尺寸缓存**：消息入库时，Rust `ade-core` 使用 `pulldown-cmark` 与 `tree-sitter` 预先切分出结构化渲染块（段落、折叠思考块、带语法高亮 Token 偏移量的代码块、Diff 摘要卡片），并在后台工作队列按设备当前列宽计算高度写入 `cached_layout_w393`。主线程 `cellForItemAt` 仅做纯视图属性绑定，单帧主线程耗时控制在 **`< 3.5ms`**（远低于 120Hz 的 `8.33ms` 红线）。
   - 流式打字机节流（Frame-Paced Coalescing）：利用 `CADisplayLink` 对齐屏幕刷新率，将高频网络 delta 聚合为每帧最多一次局部 `NSTextStorage` 增量更新，禁止触发表格级重排。

3. **会话与工作区秒切（0ms 视觉切换）**：
   - 内存维护 **Hot Session Ring Cache**（固定缓存最近访问的 6 个会话 + 当前正在 `running` / `waiting_approval` 的最多 4 个活跃会话的尾部 40 条 ViewModel）。点击切换会话时同帧同步直出内存数据，随后异步校验 `remote_head_seq`。

4. **缓存未命中（Cache Miss）的渐进式优雅降级**：
   - 当用户点开某条消息引用的 500 行大文件 Diff 或历史归档区间，若本地 CAS 未命中：
     - **0ms**：立即利用消息内嵌的轻量元数据渲染精确高度的骨架卡（展示文件路径、`+128 / -45` 行数统计、变更函数签名列表）；
     - **1~150ms**：发起 QUIC P1 抢占流，利用 `iroh-blobs` 的 **BLAKE3 Verified Range Request**（[iroh-blobs Docs](https://docs.rs/iroh-blobs/latest/iroh_blobs/)）仅拉取首屏可视的前 32KB Diff Hunk 边校验边渲染，无需等整个数 MB 补丁包下完。

5. **iOS 后台限制合规突围（NSE 预落盘 + Live Activities + Darwin 跨进程唤醒）**：
   - **`[已核实事实]` 平台红线**：iOS 切入后台数秒后挂起所有网络套接字；APNs `content-available: 1` 静默推送受系统电量与使用频率配额严格限流，不可作为可靠实时同步手段；且 `GRDB.swift` 的 `ValueObservation` 仅能监听当前进程内的数据库连接变更，无法自动感知 Extension 进程对共享 App Group 数据库的写入（[GRDB App Group Guide](https://github.com/groue/GRDB.swift)）。
   - **我们的四级合规组合架构（`[设计目标/架构决策]`）**：
     1. **可见关键节点走 `mutable-content: 1` + `UNNotificationServiceExtension` (NSE 预落盘)**：当 Worker 完工、遇到阻塞报错或请求高危审批时，Daemon 经中继发送携带 `<= 3.5KB` E2EE 密文信封的富通知。iOS 唤醒独立 NSE 进程 -> NSE 加载轻量 `AdeCore`（常驻内存峰值严格控制在 `< 12MB`，留足 50% 安全余量应对系统 24MB 限制）解密信封；若存在稍大尾部文本（`< 128KB`），在 3 秒限时内通过 QUIC 0-RTT 快速拉取 -> 使用 **`BEGIN IMMEDIATE` 极短同步事务（`< 10ms`）** 写入 App Group 共享 SQLite WAL 并递增 `ipc_sync_state.external_write_epoch` -> 发送 `CFNotificationCenterPostNotification` (Darwin Notification) -> 调用 `contentHandler` 弹出交互式通知（支持通知栏直接点“批准 / 追问”）。**用户点开 App 时数据已在本地 SQLite 中就绪，实现真 0ms 瞬时衔接！**
     2. **彻底根除 `0xdead10cc` 跨进程锁强杀风险**：主 App 监听 `UIApplication.willResignActiveNotification`，在挂起前申请短暂 `beginBackgroundTask` 排空所有进行中的 SQLite 写事务并释放文件锁，确保主 App 挂起期间绝不持有 SQLite 文件锁。
     3. **长任务全程感知走 `ActivityKit` Live Activities**：多 Worker 编排任务启动后，注册专属 Live Activity APNs Token。普通步骤更新走 `apns-priority: 5` 低优推送（Apple 官方机制下不消耗高优每日预算配额），关键审批与完成态走 `apns-priority: 10`，灵动岛与锁屏实时显示 `3/5 Workers Done · 等待批准 git push`，配合 iOS 17+ 交互式按钮触发 `AppIntent` 直接完成硬件签名授权。
     4. **充电/Wi-Fi 闲时维护走 `BGProcessingTask`**：执行 SQLite `PRAGMA wal_checkpoint(TRUNCATE)`、FTS5 索引合并与超出 500MB 配额的 CAS 冷块淘汰。

6. **弱网对抗（地铁/跨国高丢包/电梯网切）**：
   - **QUIC 连接迁移（Connection Migration）+ 0-RTT**：Wi-Fi 切 5G IP 变化时，凭借 QUIC Connection ID 保持逻辑连接不断，省去 TCP+TLS 多轮重握手。
   - **严格流优先级隔离**：在单个 QUIC 连接上复用多条独立双向/单向流并设置 `quinn::SendStream::set_priority`，确保 `P0 审批/控制指令` 与 `P1 当前屏幕流式文字` 永远不会被后台 `P4 构建产物下载` 产生队头阻塞（HoL Blocking）。
   - **自适应带宽档位**：探测到平滑 RTT `> 350ms` 或重传率 `> 5%` 时，协议自动切入 `LowBandwidthProfile`——默认折叠冗长终端标准输出（仅同步首尾 15 行 + 退出码 + CAS Hash），启用预训练编程语料 Zstd 共享字典（提升 JSON/代码增量压缩率 2.5~4 倍）。

---

### 2.5 可验证的性能目标（SLOs）与测试方法

| 性能指标维度 | 量化目标（SLO） | 基准测试硬件与前提条件 | 可复现自动化测试与验证方法 |
| :--- | :--- | :--- | :--- |
| **iOS 冷启动首屏可交互 (TTI)** | **P50 $\le 55\text{ms}$**<br>**P95 $\le 80\text{ms}$** | iPhone 14 及以上机型；本地库含 200 个会话、总计 15 万条消息、开启飞行模式或 300ms 弱网 | `XCTest` `measure(metrics: [XCTApplicationLaunchMetric(waitUntilResponsive: true), XCTOSSignpostMetric])` 连续冷启 30 次统计 |
| **iOS 万条长会话滚动流畅度** | **Hitch Time Ratio $\le 1.0\text{ms/s}$**<br>**P99 帧耗时 $\le 8.33\text{ms}$ (120Hz)** | 单会话含 10,000 条混合 Markdown、LaTeX、500 行语法高亮 Diff 消息，同时尾部以 80 tok/s 流式追加 | 自动化 UI 测试高速上下惯性滑动（`XCUIElement.swipeUp(velocity: .fast)`）采集 `XCTOSSignpostMetric.scrollDecelerationMetric` 与 MetricKit Hitch 报告 |
| **iOS 已缓存会话切换耗时** | **P95 $\le 16\text{ms}$（单帧内完成）** | 在 10 个活跃会话间连续随机点击切换 | 插桩 `os_signpost` 测量从 `didSelectItemAt` 到目标会话首屏 `layoutSubviews` 完成的挂钟时间 |
| **iOS 后台通知唤醒至前台追平** | **通知点击打开时已落盘率 $\ge 98\%$**；未落盘尾部 **0-RTT 追平 P95 $\le 180\text{ms}$** | App 处于后台 Suspended 状态，服务端产生 50 条新消息并触发完成通知 | 集成测试注入真实 APNs 沙箱负载，验证 NSE 日志及 App 进入 `sceneWillEnterForeground` 首帧时 `local_contiguous_seq == remote_head_seq` |
| **NSE 内存峰值与耗时安全线** | **峰值内存 $\le 14\text{MB}$**（硬红线 24MB）<br>**处理耗时 P99 $\le 800\text{ms}$** | 接收最大 128KB 压缩增量包并解密写入 WAL | 使用 `phys_footprint`（`task_info` `TASK_VM_INFO`）在 NSE 生命周期结尾采样断言，超 14MB 构建流水线直接判定失败 |
| **PC 10-Worker 并发重负载稳态** | **主界面帧率 $\ge 60\text{FPS}$**，`ade-daemon` RSS **$\le 180\text{MB}$**，单指令派发端到端延迟 **P95 $\le 35\text{ms}$** (LAN) | 10 个 Worker 同时运行代码搜索、修改文件并以 60 tok/s 输出日志 + 1 个高负载 Open Artifact 动画画布 | 自动化混沌压测脚本模拟 10 路 ACP Agent 并发流 + Linux `tc netem delay 120ms 30ms loss 5%` 弱网注入，采集 Chromium Performance Trace 与 Daemon Prometheus 指标 |

---

## 3. PC 主题、布局、面板、扩展/插件 API 与隔离、兼容性

### 3.1 高表现力主题引擎（Cindy-Heritage Theme Engine v2）

为兼具 Cindy 的审美温度与专业开发工具的长时间阅读舒适度，PC 工作台构建**三层令牌化 + 可选装饰合成层**主题架构：

1. **三层设计令牌体系（Design Tokens）**：
   - `Primitive Palette`（基础色阶、字号比例、圆角、阴影曲线） $\rightarrow$ `Semantic Tokens`（如 `--ade-surface-canvas`、`--ade-msg-buddy-bg`、`--ade-diff-add-subtle`、`--ade-status-approval-amber`） $\rightarrow$ `Engine Bridges`（自动同步编译为 Monaco/CodeMirror 语法高亮主题与 `xterm.js` ANSI 16/256 色表，切换主题时编辑器与终端零闪烁同步变色）。
2. **全维度个性化清单（`theme.json` 规范）**：
   - **色彩与材质**：支持 Light / Dark / High-Contrast 自动跟随系统；支持背景壁纸图层、多级亚克力毛玻璃（`backdrop-filter` 强度分级与低配 GPU 纯色自动回退）。
   - **四轨独立字体栈**：分别配置 `uiFont`（界面控件）、`proseFont`（Buddy 深度长文阅读，支持衬线/人文无衬线与字距微调）、`codeFont`（代码编辑与连字 `font-variant-ligatures`）、`terminalFont`（Nerd Font 图标对齐）。
   - **信息密度与阅读风格**：提供 `Compact`（高密度 IDE 视图）、`Cozy`（默认平衡）、`Editorial`（沉浸杂志式长文对话排版）三档一键切换。
   - **微动效与手绘装饰层（Decorative Overlay Layer）**：支持主题包附带手绘 SVG 边框、面板角标贴纸、Buddy 状态微动画。**性能隔离约束**：所有装饰元素强制渲染在 `pointer-events: none; contain: strict;` 的独立 GPU 合成图层中，禁止触发重排（Reflow），并在检测到系统开启 `prefers-reduced-motion` 或电池省电模式时自动静默降级。

---

### 3.2 模块化面板与三模态工作台布局

工作台基于**可序列化有向分屏树（Serializable Dock/Split Layout Tree）**构建，所有面板均为一等公民（First-Class Panel），支持任意拖拽分屏、标签页合并、撕裂为副屏独立原生窗口（多窗口共享同一 `ade-daemon` 连接）：

- **内建核心面板类型**：
  1. `Buddy & Session Stream Panel`（富交互主对话流，内嵌折叠工具链、内联 Diff 审批卡与语音输入）；
  2. `Mission Control / Orca Topology Panel`（多 Worker 实时状态图、队列积压监控、文件租约矩阵、一键 Steer/暂停）；
  3. `Open Artifact Live Stage`（实时渲染幻灯片、白板、设计稿、数据看板、Mermaid 图表，支持**框选元素双向视觉批注**——用户在画布上圈选某个按钮写下“改成圆角胶囊”，批注连同对应 DOM 选择器/源码行映射直接注入对话上下文）；
  4. `Code & Worktree Diff Explorer`（支持一键切换查看任意 Worker 的隔离 `jj workspace` 文件树与三方合并预览，无需切换主目录分支）；
  5. `Multiplexed Terminal & Log Panel`（基于 WebGL 加速的 `xterm.js`，聚合展示各 Worker 的 PTY 终端与 MCP Server 日志）。
- **三种场景工作区预设（快捷键秒切）**：
  - **`Companion Mode`（伙伴轻量态）**：极简居中对话 + 右侧自适应 Open Artifact 画布，适合头脑风暴、文档写稿、方案评审（复刻最纯粹的 Cindy 桌面直觉）。
  - **`Commander Mode`（多智能体指挥态）**：左侧 Worker 拓扑与任务队列 + 中部双列活跃 Worker 流监控 + 右侧合并 Diff 门禁。
  - **`Craftsman Mode`（深度编码态）**：文件树 + 代码编辑器为主，Buddy 与终端停靠侧栏/底栏，适合人工亲自精修接管后的代码。

---

### 3.3 扩展/插件 API 与纵深安全隔离（Defense-in-Depth）

插件系统的最大架构隐患是**“一个写得糟糕的插件拖慢整个 UI”**以及**“恶意插件窃取本地 SSH 私钥或借提示词注入悄悄执行危险命令”**。我们按能力复杂度提供三级隔离沙箱：

| 扩展层级 | 形态与适用场景 | 运行时与隔离边界 | 权限与通信机制 |
| :--- | :--- | :--- | :--- |
| **L1. 声明式资产包** | **Skills (`SKILL.md`)**、**Themes (`.ade-theme`)**、快捷键与布局模版 | **零代码执行**：由宿主静态 Schema 校验器与 CSS 净化器加载 | 无系统调用能力；`SKILL.md` 按场景关键词渐进式按需挂载至 Agent 上下文 |
| **L2. 跨端核心插件** | 自定义工具集、文档解析器、外部 SaaS API 连接器、自定义同步钩子 | **`ade-daemon` 内嵌 `Wasmtime`（WASI 0.2 Component Model / WIT 接口）**（[Wasmtime Security](https://docs.wasmtime.dev/security.html), [WASI.dev](https://wasi.dev)） | **Deny-by-Default 能力安全**：默认零文件、零网络、零环境变量访问；仅注入用户批准的虚拟目录句柄与域名白名单 HTTP 客户端；启用 `ResourceLimiter`（默认单插件内存上限 64MB）与 Epoch CPU 计费熔断；**一套 `.wasm` 可跨 Win/Mac/Linux/Server 运行** |
| **L3. 本机生态与 UI 插件** | 需要调本机 CLI/浏览器的重型插件（如 Cindy `.cindy` Ghost 插件）、带复杂自定义界面的面板插件 | **后端**：受 OS 沙箱约束（macOS Seatbelt / Linux Landlock+bwrap / Win AppContainer）的独立 **Extension Host 子进程**<br>**前端 UI**：独立随机源 `ade-webview://<uuid>` 的 **Chromium OOPIF 隔离渲染进程**（借鉴 [VS Code Webview Architecture](https://code.visualstudio.com/api/extension-guides/webview)） | 插件后端严禁直触 UI 主进程；OOPIF 禁用 Node/本地直连，强制严格 CSP，仅通过结构化异步 `postMessage` JSON-RPC 桥与宿主交换声明的数据槽位（UI Slots） |

- **渐进式工具发现机制（Progressive Tool Discovery）**：借鉴 Cindy Ghost 召回经验，即便用户安装了 50 个插件，系统**绝不在每次 LLM 请求中塞入几百个完整 Tool JSON Schema**（避免撑爆上下文与降低函数调用准确率），而是仅注入单行场景召回摘要（Roster Index），Agent 命中场景后再通过 `plugin_inspect` 动态装载具体工具 Schema。

---

### 3.4 生态兼容性设计

1. **Cindy 生态无缝承接**：
   - 原生识别 `SKILL.md` 技能目录结构与 Open Artifact 本地多文件交互目录协议；
   - 在 L3 Extension Host 中内置 **`Cindy Ghost 兼容适配层`**，解析 `.cindy` 包与 `ghost.json` 清单，映射 `ghost_info` / `ghost_manual` / `ghost_call` 调用生命周期与插件配置原生控件声明。
2. **MCP (Model Context Protocol) 全规范支持**：
   - `[已核实事实]` MCP（[modelcontextprotocol.io](https://modelcontextprotocol.io)）已成为 AI 工具连接事实标准，包含本地 `stdio` 与远程 `Streamable HTTP` 传输。
   - `ade-daemon` 内置统一 **MCP Hub**，管理本地与远程 MCP Server 连接池、OAuth 2.1 凭证刷新与细粒度工具级审批策略，并可将某台设备上的专属 MCP（如 Mac 上的 Figma / 个人浏览器插件）通过加密网格按策略暴露给远程 Linux Worker 安全调用。
3. **ACP (Agent Client Protocol) 与外部 Agent 兼容**：
   - `[已核实事实]` 由 Zed 与 JetBrains 共推的 **ACP**（[agentclientprotocol.com](https://agentclientprotocol.com)）采用 JSON-RPC 2.0 标准化了编辑器与外部编程 Agent 的交互。
   - `ade-daemon` 原生实现 **ACP Host 接口**，使 Claude Code、Codex、Gemini CLI、Goose 等任意 ACP 兼容 Agent 无需专门重写即可作为标准 Worker 接入 MultiAgent-ADE，享受移动端远程流式追踪、Worktree 隔离与统一审批门禁。
4. **VS Code 开发者资产兼容**：支持一键导入 VS Code 颜色主题 JSON、TextMate `.tmLanguage` / Tree-sitter 语法包以及标准 LSP（Language Server Protocol）跳转补全服务，降低开发者迁移门槛。

---

## 4. Buddy / Persona / Memory 治理体系与多 Worker 编排协作

### 4.1 Buddy、Persona 与 Memory 的边界定义

```mermaid
flowchart LR
    User(("用户<br/>(PC / iOS)")) <-->|"自然陪伴 / 意图对齐 / 最终审批"| Buddy["Buddy (常驻伙伴 & 默认 Lead)<br/>持久关系锚点 · 全局路由 · 记忆唯一写守护者"]

    subgraph PersonaLib["Persona 角色契约库 (只读可复用模版)"]
        P1["architect<br/>系统架构师"]
        P2["rust-impl<br/>后端实现专家"]
        P3["qa-verifier<br/>独立验证测试员"]
    end

    subgraph MemoryVault["分层长期记忆库 (Markdown 真源 + SQLite FTS5)"]
        MUser["Scope: user<br/>(全局角色/偏好/通用纠偏 feedback)"]
        MBuddy["Scope: buddy_private<br/>(伙伴专属默契与关怀上下文)"]
        MProj["Scope: project<br/>(当前仓库外部协作规则与外部系统引用)"]
    end

    Buddy <-->|"读 + 唯一授权整合写"| MemoryVault
    Buddy -->|"实例化 + 下发隔离 Brief"| W1["Worker-1 (绑定 P1)<br/>只读挂载 user + project 记忆"]
    Buddy -->|"实例化 + 下发隔离 Brief"| W2["Worker-2 (绑定 P2)<br/>独立 jj workspace A"]
    Buddy -->|"实例化 + 下发隔离 Brief"| W3["Worker-3 (绑定 P3)<br/>独立 jj workspace B"]

    PersonaLib -.->|"注入提示词/工具白名单/模型偏好"| W1
    PersonaLib -.->|"注入提示词/工具白名单/模型偏好"| W2
    PersonaLib -.->|"注入提示词/工具白名单/模型偏好"| W3
    MemoryVault -.->|"快照只读视图 (不含 buddy_private)"| W1
    MemoryVault -.->|"快照只读视图 (不含 buddy_private)"| W2
    MemoryVault -.->|"快照只读视图 (不含 buddy_private)"| W3

    W2 -->|"结项报告 + MemoryProposal(提议)"| Buddy
```

- **Buddy（伙伴）**：每个用户拥有一个常驻主伙伴实例。它不是用完即弃的会话窗口，而是贯穿所有设备与项目的主协调者（Lead）。负责理解模糊意图、过滤多 Worker 执行噪音、在移动端以朋友般简明准确的口吻汇报进展，并守护长期记忆的质量。
- **Persona（职能画像）**：无状态的专业能力契约（含角色指令、推荐模型档位、允许挂载的 MCP/Skill 白名单、输出检查清单）。支持版本化纳入仓库（`.ade/personas/*.toml`）或个人全局共享。
- **Memory（分层长期记忆）**：持久化知识分片（Shards），物理上存储为**带 Frontmatter 元数据的 Markdown 文件（可被人类直接审阅编辑）+ SQLite FTS5 全文索引与本地轻量嵌入检索**。

---

### 4.2 作用域（Scopes）、授权模型与完整生命周期

#### 五级作用域与严格读写授权矩阵

| 作用域 (`scope`) | 适用内容边界 | 同步范围 | Buddy / Lead 权限 | 并发 Worker 权限 | 外部/不可信插件权限 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`user`** | 用户身份背景、沟通风格偏好、跨项目通用的复用纠偏（`feedback`，强制含 `Why` 与 `How to apply`） | 用户所有已认证个人设备（`owner_interactive`） | **读 / 写 / 整合 / 删除** | **只读快照**（禁止任何写操作） | 默认无权读取；按需脱敏注入 |
| **`buddy_private`** | 用户与伙伴的私密谈话备忘、个人日程习惯、非技术私人偏好 | **仅限交互主设备（PC/Mac/iOS）**，严禁同步至共享/无头远程计算服务器 | **读 / 写 / 删除** | **完全不可见（物理隔离）** | **完全不可见** |
| **`surface_channel`** | 特定交互端或群组渠道规则（如“iOS 端回复控制在 5 行摘要内”） | 关联交互端 | **读 / 写** | 只读（仅当产出直达该渠道时） | 不可见 |
| **`project`** | 当前仓库**不宜写进代码库本身**的协作上下文（如合并审批责任人、关联飞书/Jira 看板链接 `reference`） | 挂载该项目的已授权设备（含执行该项目的远程服务器） | **读 / 写 / 整合 / 删除** | **只读快照 + 提交 `MemoryProposal` 提议权** | 仅限显式授权的项目插件只读 |
| **`task_scratch`** | 单次复杂编排任务的共享黑板、阶段结论与中间产物索引 | 当前任务参与节点 | **读 / 写 / 归档清理** | **按租约受控追加写** | 无 |

#### 关键安全机制：防记忆投毒（Anti-Memory-Poisoning）与生命周期闭环

1. **Worker 严格只读铁律**：任何子 Worker 在执行过程中不得直接修改 `user` 或 `project` 记忆库（杜绝多 Worker 竞态写坏索引或因局部排错幻觉污染全局规则）。Worker 只能在最终报告中提交结构化 `MemoryProposal`，由 Buddy 在任务收尾时统一审核去重落盘。
2. **外部污点隔离（Taint Tracking）**：当会话上下文读取了外部网页、GitHub 第三方 Issue 评论或未签名外部邮件时，当前轮次标记 `context_taint = untrusted_external`。在带污点状态下，**禁止静默自动写入长期记忆**——若触发了潜在记忆保存规则，必须在 UI 弹出轻量确认条（“检测到新规则建议，是否存入长期记忆？”），从根源阻断间接提示词注入（Indirect Prompt Injection）持久化驻留。
3. **记忆生命周期治理**：
   - **准入边界**：凡是需要后台主动执行、定期巡检或提交门禁拦截的诉求（如“每次发版前检查版本号”），Buddy 引导创建真实的 CI 脚本、`ade_scheduler` 定时任务或仓库 `AGENTS.md`，**严禁拿静态记忆充当自动化机制替代品**。
   - **行动前时效核验（Verify-Before-Act）**：每条记忆索引附带 `updated_at` 绝对日期；当记忆涉及文件路径、命令开关或架构结论时，Agent 行动前必须先与当前代码树交叉核验，若发现规则已写进代码/文档或已过时，立即执行物理删除（不留墓碑垃圾）。
   - **容量软硬水位与自动压缩（Consolidation）**：单分片设软上限 `4KB` / 硬上限 `12KB`，总索引设软上限 `16KB`。超软上限时由 Buddy 在空闲期触发原子 `memory_consolidate` 合并冗余条目；所有写删操作记录在本地 `memory_audit_log` 中，支持任意时间点一键回滚。

---

### 4.3 多 Worker 编排、上下文隔离、协作通信与代码冲突处理

#### 1. 灵活编排拓扑与信箱队列治理（Mailbox & Queue Governance）

`ade-daemon` 内置状态持久化的多智能体编排器，支持三种模式自由组合：
- **Lead-Worker 主从分发（默认稳态）**：Buddy/Lead 拆解任务并并行拉起 $N$ 个专职 Worker，Worker 之间默认不直接私聊避免发散，所有结论汇总至 Lead。
- **Staged Pipeline 阶段流水线**：例如 `[Researcher x2 并行调研] -> [Implementer 编码] -> [Independent Verifier 盲测验收]`，前序结构化产物自动校验 Schema 后喂给后序阶段。
- **Peer Blackboard 专家会诊（受控 Swarm）**：仅在用户显式开启深度会诊时，允许指定 Worker 在任务作用域的 `task_scratch` 共享消息板上围绕架构分歧交叉质询，并配置独立超时巡检防死锁。

**信箱防风暴协议**（吸收大型多 Agent 实战经验）：
- **单一终态汇报 + 队列自愈**：Worker 默认不发无意义的进度刷屏；若 Lead 正忙导致汇报进入排队（返回 `queued_msg_id` 及该 Worker 尚未被 Lead 读取的早期排队消息列表），Worker 发现新情况时必须调用 **`update_queued_report` / `merge_queued_reports` / `cancel_queued_report` 原地修订队列**，严禁连续追加“忽略我上一条消息”的噪音。
- **双向紧急插队（`delivery = steer`）**：用户在 iOS 上临时改变主意（如“先别改数据库表，只改接口层”），Buddy 可向正在运行中的 Worker 发送 `steer` 控制帧，在 Worker 下一次工具调用间隙立刻注入当前轮次扭转方向，无需杀掉重跑浪费已完成的前期探索。

#### 2. 三维硬核隔离：上下文 + Jujutsu/Git 代码树 + 运行时端口

1. **上下文零串扰**：每个 Worker 拥有独立会话上下文，Lead 下发的 `WorkerBrief` 显式包含 `goal`、`owned_paths`（负责目录）、`readonly_paths`、`acceptance_commands`（自测命令），不携带无关闲聊历史。
2. **代码工作树无锁隔离（Jujutsu `jj` 优先 + `git worktree` 透明兼容）**：
   - **`[已核实事实]`** **Jujutsu (`jj`)**（[jj-vcs.dev](https://www.jj-vcs.dev)）在 Colocated 模式（`.jj` 与 `.git` 并存）下通过 `jj workspace add` 创建独立工作副本，不仅同时自动维护标准 `.git` 结构使所有传统编译器与 CLI Agent 100% 原生兼容，而且彻底消除了 Git worktree“同一分支名不能多处检出”的限制，支持全局 `jj op log` 原子级操作撤销，并能将合并冲突作为**一等树结构对象（First-Class Conflicts）**安全记录而不卡死自动化命令流。
   - **`[设计目标/架构决策]`**：`ade-daemon` 默认内置静态编译的 `jj` 核心库/二进制，在开启并行写任务时自动启用 Colocated `jj workspace`（若检测到特殊 Git Submodule/LFS 边缘不兼容场景，自动无缝回退至标准 `git worktree add -b ade/w/<task>/<worker>`）。
   - **磁盘零膨胀优化（CoW 依赖克隆）**：创建新工作树后，对于 `node_modules/`、`target/`、`.venv/` 等数 GB 忽略目录，在 macOS APFS 上调用 **`clonefile(2)`**、在 Linux Btrfs/XFS 上调用 **`FICLONE` reflink** 执行毫秒级写时复制（Copy-on-Write）浅克隆，使 5 个并行 Worker 共享 99% 相同编译缓存块且互不写脏！
3. **运行时沙箱与端口命名空间**：为每个 Worker 注入独立 `ADE_WORKER_SLOT=1..N`、`PORT=$((3000 + SLOT * 100))`、专属临时目录与测试数据库前缀，杜绝两个 Worker 同时跑 `npm test` 时因端口冲突假死。

#### 3. 代码与语义冲突的三道防线

1. **事前：路径租约软/硬锁（Path Ownership Lease）**  
   Lead 派活时在编排器登记各 Worker 的写路径通配符（如 Worker-A 持有 `crates/sync/**`，Worker-B 持有 `apps/ios/**`，共享接口定义 `proto/**` 由 Lead 先锁定定稿后再扇出）。若 Worker-A 调用 `edit_file` 或在工作树中修改了 Worker-B 独占锁定的文件，`ade-daemon` 文件监控/工具拦截器立即在工具返回中附加冲突预警（`LEASE_CONFLICT_WARNING`），阻止大面积重叠返工。
2. **事中：影子集成工作区三方预合并（Shadow Integration Workspace）**  
   所有 Worker 的产出**绝不直接合入用户正在手动编辑的主工作目录**！`ade-daemon` 维护一个隐藏的 `integration-workspace`，按拓扑完成序执行 `jj rebase` / 三方合并。若无文本冲突，自动推进至第三道门禁。
3. **事后：语义编译验证门禁 + 专职冲突消解（Verification Gate & Resolver）**  
   文本无冲突 $\neq$ 代码正确（例如 Worker-A 给结构体加了必填字段，Worker-B 新增了旧构造函数调用）。`integration-workspace` 合并后自动运行项目增量检查（如 `cargo check && cargo test` / `tsc --noEmit`）：
   - 若出现文本冲突标记或集成编译失败，Lead 自动在 `integration-workspace` 上唤醒一个短生命周期的 **`Merge-Resolver Worker`**（同时注入 A 和 B 的提交说明与冲突上下文）完成对齐修复并跑绿测试；
   - 仅当测试全绿（或明确标注需人工裁决的架构冲突）时，才向用户 PC / iOS 推送一张干净的**「最终集成变更集审批卡」**，用户一键确认后原子快进（Fast-forward / Squash）应用到主分支。

---

## 5. 多设备发现、配对、零信任网络、派发状态机与跨端代码交接

### 5.1 分层密码学身份、发现与防中间人配对

1. **三层零信任身份体系**：
   - **User Root Key (`K_root`, Ed25519)**：用户最高主权身份，首次初始化生成（支持导出离线 24 词 BIP-39 恢复助记词），仅用于签发/吊销设备证书。
   - **Device Keypair (`K_dev`, Ed25519 签名 + X25519/ML-KEM-768 混合密钥协商)**：每台设备本地硬件生成，私钥存于 **iOS/macOS Secure Enclave**、**Windows TPM 2.0** 或 **Linux Kernel Keyring**，**永不出本机**。设备唯一网络地址即为 `EndpointId = Ed25519PublicKey`。
   - **Device Certificate (`Cert_dev`)**：由 `K_root`（或拥有 `can_enroll_devices` 委托权限的主设备）签发的 CBOR 证书，显式编码设备角色与权限边界：
     - `owner_interactive`（个人主力 Mac/PC/iPhone：全权限，可签发高危副作用审批）；
     - `compute_headless`（云端/实验室服务器：仅可接收显式派发的项目流，**无权访问 `buddy_private`、全局 `user` 记忆及签发高危审批**）。

2. **多模发现与安全配对**：
   - **局域网隐私保护发现**：通过 **mDNS / Bonjour (`_ade-mesh._udp.local.`)** 广播旋转匿名标识 `HMAC-SHA256(K_root_pub, floor(unix_ts / 900))[0..8]`，仅同属一个用户的设备能识别出“我的另一台设备在同一 Wi-Fi 下”，杜绝公共场所硬件指纹追踪。
   - **PC $\leftrightarrow$ iOS 扫码配对**：PC 展示一次性动态二维码（含 `EndpointId`、局域网候选 IP:Port、Home Relay URL、256-bit 一次性预共享令牌 `oob_token` 及 120s 过期时间），iOS 扫码直连并在 TLS 1.3 握手后完成双向带外认证与 `Cert_dev` 签发。
   - **Headless Linux 服务器 SSH 配对**：终端运行 `ade pair` 生成一次性短配对码，与 PC/iOS 之间运行 **SPAKE2+（RFC 9383 密码认证密钥交换）** 抵抗离线字典猜测，并在主设备屏幕核验主机信息与 4 词 SAS 校验指纹后授权入网。

---

### 5.2 NAT 穿透、零知识中继与即时设备吊销

1. **Iroh QUIC 打洞与零阻塞中继保底**：
   - `[已核实事实]` **Iroh**（[iroh.computer/docs](https://www.iroh.computer/docs) / [n0-computer/iroh](https://github.com/n0-computer/iroh)）通过 QUIC over UDP 实现按公钥直接拨号（Dial by `EndpointId`），利用 Home Relay 协调双向同时发包打洞（UDP Hole Punching），打洞成功后中继退出数据链路，失败则无缝回退至中继加密转发。
   - `[设计目标/架构决策]` 为兼顾企业防火墙环境：
     - **0ms 并行竞速（Happy Eyeballs for P2P）**：发起连接时第 0 毫秒立即通过 Home Relay 发送首帧密文（保证无论多复杂的 NAT 首包必在 `< 100ms` 抵达），后台并行跑局域网直连探测与广域网 UDP 打洞，一旦直连就绪无感热切，用户完全感知不到打洞耗时。
     - **防火墙穿透保底**：当企业网络封禁全部 UDP 流量时，自动回退至 `ade-relay` 的 **QUIC-over-WebSocket / HTTP/2 TLS 443** 隧道；且支持团队/极客使用单个 Docker 镜像私有化部署专属 `ade-relay`。

2. **权限隔离与亚秒级设备撤销（Instant Device Revocation）**：
   - 当手机不慎遗失或某台云服务器即将退租时，用户在任意主设备上点击**「立即吊销设备」**：
     1. 生成带单调序号与时间戳的签名吊销令 `SignedRevocation { revoked_endpoint_id, crl_seq, effective_at, sig_by_root_or_admin }`；
     2. 通过 `iroh-gossip` 向所有在线节点广播，并推送至所有关联 `ade-relay`；
     3. **连接层瞬时切断**：所有在线 Daemon 与中继在 `< 500ms` 内强制终止与该 `EndpointId` 的现有 QUIC 会话，并将其加入本地持久 `trust_store` 黑名单，拒绝一切后续握手；
     4. **数据层前向隔离（Epoch Key Rotation）**：立即将所有同步流的对称内容加密密钥升级至新世代 `K_epoch_{n+1}`，仅使用剩余合法设备公钥执行密钥封装分发（HPKE）。被吊销设备即便离线缓存了中继地址，也无法解密吊销时刻后的任何新消息或推送包；若该设备重新联网触碰中继，将收到带根签名的 `REMOTE_CACHE_WIPE` 擦除指令清空本地 App Group SQLite 与 CAS 缓存。

---

### 5.3 能力路由（Capability Routing）与跨机派发引擎

所有在线 `ade-daemon` 每 30 秒（或状态变化时立即）通过 `iroh-gossip` 同步签名能力画像 `NodeCapabilityAdvertisement`：

```json
{
  "endpoint_id": "ed25519:8f9a2b...c41e",
  "hostname": "ubuntu-rtx4090-devbox",
  "device_role": "compute_headless",
  "os_arch": "linux-x86_64",
  "power_state": { "on_ac": true, "battery_pct": null, "sleep_inhibit_supported": true },
  "compute": { "cpu_cores": 32, "ram_free_mb": 48200, "gpus": [{ "model": "RTX 4090", "vram_mb": 24576 }] },
  "repos": [
    { "repo_id": "blake3:7d12...9a", "remote_url_hash": "blake3:e411...02", "local_path": "/work/MultiAgent-ADE", "jj_supported": true }
  ],
  "agents": ["claude-code", "codex", "ade-native-worker"],
  "mcp_capabilities": ["docker", "postgres-local", "cuda-profiler"],
  "load": { "active_workers": 2, "max_worker_slots": 8, "load_avg_1m": 1.45 },
  "updated_hlc": "01953f901120-0000-8f9a2b"
}
```

**三步智能路由算法**：
1. **硬约束过滤（Hard Filter）**：匹配任务声明的 `required_repo_id`（或允许自动从 Git 远端/对等节点克隆的机器）、目标 OS（如编译 Xcode iOS 项目必须路由到 `macos-aarch64`）、GPU/MCP 硬依赖与空闲槽位。
2. **亲和性打分（Affinity Score）**：`已有该仓库热缓存 (+50)` + `接通外接电源 (+25)` + `低 CPU/内存负载 (+0~20)` + `局域网低延迟直连 (+5)`。
3. **跨机透明工具桥（Cross-Device MCP RPC）**：若任务主体路由到 `ubuntu-rtx4090-devbox` 编译代码，但中途需要调用用户 Mac 上的 `cindy-figma` 读取设计图层，Linux Worker 发起网格工具调用请求 $\rightarrow$ 经加密隧道转发至 Mac `ade-daemon` 执行只读导出并返回 CAS Blob Hash，全链路无需把整个重编译任务搬回轻薄本。

---

### 5.4 核心协议消息与任务派发状态机示例

#### 1. 跨设备任务生命周期状态机（含租约抢占与高危审批门禁）

```mermaid
stateDiagram-v2
    [*] --> DRAFT_LOCAL: 用户在 iOS/PC 输入任务
    DRAFT_LOCAL --> QUEUED_OUTBOX: 本地 SQLite 事务落盘 (0ms UI 响应)
    QUEUED_OUTBOX --> ROUTED_ASSIGNED: 命中目标节点 · 幂等登记 cmd_id · 签发 lease_epoch=1

    ROUTED_ASSIGNED --> PROVISIONING_WS: 创建隔离 jj workspace / CoW 克隆依赖
    PROVISIONING_WS --> RUNNING: 启动 Worker 进程 · 流式回传 Token & OpLog

    RUNNING --> WAITING_APPROVAL: 触碰 Class 2 高危外部副作用
    WAITING_APPROVAL --> RUNNING: 收到用户设备硬件私钥签名的 ApprovalGrant (校验参数哈希一致)
    WAITING_APPROVAL --> CANCELLED: 用户拒绝或审批超时中止

    RUNNING --> PAUSED: 用户主动暂停 / 发送 Steer 指令重规划
    PAUSED --> RUNNING: 注入新上下文继续执行

    RUNNING --> LEASE_EXPIRED_RECOVERING: Executor 心跳超时 / 机器断电休眠
    LEASE_EXPIRED_RECOVERING --> RUNNING: 原节点在宽限期内凭 WAL 检查点恢复续跑
    LEASE_EXPIRED_RECOVERING --> ROUTED_ASSIGNED: 故障转移至备用节点 (递增 lease_epoch+1 & 新 fencing_token)

    RUNNING --> VERIFYING: 代码修改完毕 · 进入影子工作区编译测试门禁
    VERIFYING --> RUNNING: 单测/编译未过 · 自动回流自愈修复
    VERIFYING --> COMPLETED: 门禁全绿 · 发布 CAS DiffBundle & 隐藏 Git/JJ Ref
    RUNNING --> FAILED: 不可恢复错误 (附诊断日志 CAS 引用)

    COMPLETED --> [*]
    FAILED --> [*]
    CANCELLED --> [*]
```

#### 2. 核心线级协议消息结构（Wire Protocol JSON 等价表示，实际传输采用确定性 CBOR + Ed25519 签名）

```jsonc
// (A) 跨设备任务派发信封（防重放、幂等去重、声明副作用策略）
{
  "protocol_version": "ade.mesh.v1",
  "msg_type": "TaskDispatchEnvelope",
  "cmd_id": "01953f95-7c10-7b22-91a4-33e09d112a01", // UUIDv7: 全局幂等去重键
  "task_id": "task_01953f957c10",
  "issuer_endpoint_id": "ed25519:ios_iphone16pro_pubkey",
  "target_endpoint_id": "ed25519:8f9a2b...c41e",
  "hlc": "01953f957c10-0001-ios01",
  "workspace_anchor": {
    "repo_id": "blake3:7d12...9a",
    "base_commit_oid": "a94f82e1c03b...",
    "handoff_bundle_cas": null // 若从另一台机器未提交态接力，此处填入增量包 BLAKE3 Hash
  },
  "assignment": {
    "persona": "rust-impl",
    "agent_runtime": "claude-code-acp",
    "prompt": "为同步模块补充断线 Gap 合并单元测试，并推送草稿分支供我审阅",
    "owned_paths": ["crates/ade-sync/**"],
    "acceptance_cmd": "cargo test -p ade-sync"
  },
  "side_effect_policy": {
    "class0_local_sandbox": "auto_allow",
    "class1_idempotent_draft_branch": "auto_allow_with_outbox",
    "class2_irreversible_external": "require_cryptographic_approval"
  },
  "ed25519_sig": "base64:9Kx2...=="
}

// (B) Class 2 高危外部副作用审批请求（由 Executor 发往用户主交互设备）
{
  "protocol_version": "ade.mesh.v1",
  "msg_type": "SideEffectApprovalRequest",
  "approval_id": "appr_01953fa19900",
  "task_id": "task_01953f957c10",
  "lease_epoch": 1,
  "fencing_token": 10042,
  "action_class": "CLASS_2_IRREVERSIBLE",
  "tool_name": "github.merge_pull_request",
  "human_summary": "将 PR #128 (feat: gap recovery) 使用 Squash 模式合并入 main 分支",
  "canonical_params_json": "{\"owner\":\"acme\",\"pr_number\":128,\"repo\":\"ade\",\"strategy\":\"squash\"}",
  "params_blake3": "blake3:5f0e81a4...99c1", // 参数哈希绑定，防止审批后参数被偷梁换柱
  "expires_at_ms": 1766654000000,
  "executor_sig": "base64:4Lm9...=="
}

// (C) 用户设备硬件密钥签发的批准票据（iOS Secure Enclave / Mac TouchID 签名）
{
  "protocol_version": "ade.mesh.v1",
  "msg_type": "SignedApprovalGrant",
  "approval_id": "appr_01953fa19900",
  "task_id": "task_01953f957c10",
  "fencing_token": 10042,
  "decision": "APPROVED",
  "bound_params_blake3": "blake3:5f0e81a4...99c1",
  "approver_endpoint_id": "ed25519:ios_iphone16pro_pubkey",
  "approved_at_ms": 1766651120450,
  "ed25519_sig": "base64:7Qp1...==" // Executor 必须验签并比对 bound_params_blake3 后才放行执行！
}
```

---

### 5.5 重复派发、故障恢复与外部副作用一致性保障

1. **重复派发零副作用（Idempotent Command Ledger + Lease Fencing）**：
   - iOS 在电梯弱网点击“派发”后断连重试 3 次，3 个信封携带同一 `cmd_id`。目标 Daemon 在 SQLite 执行原子事务：`INSERT INTO processed_commands(cmd_id, task_id, response_blob) VALUES ... ON CONFLICT(cmd_id) DO NOTHING`。后两次重试直接幂等返回首次已创建的任务快照，**绝对不会启动重复 Worker**。
   - **Fencing Token 脑裂防护**：当任务因节点失联被故障转移至节点 B 时，任务控制流递增 `lease_epoch = 2` 并颁发更高的单调 `fencing_token = 20001`。所有本地同步合流器、远端 Git 辅助引用更新与受管 MCP 代理均强制校验 `incoming.fencing_token >= resource.max_fencing_token`，旧节点 A 哪怕死而复生，其延迟发出的残余写请求也会被瞬间拦截（Fenced Off），并收到 `ERR_STALE_FENCING_TOKEN` 自动终止本地僵尸 Worker。

2. **进程/整机崩溃恢复与外部副作用三级分类治理**：
   - **Class 0（工作树内文件读写、本地测试编译）**：天然幂等或受 `jj op log` 快照保护。`ade-daemon` 崩溃重启后扫描 `RUNNING` 任务，直接基于工作树当前快照注入断点恢复提示词续跑。
   - **Class 1（可幂等化的受控外部写操作，如推送 `refs/heads/ade-draft/*`、创建带幂等键的草稿评论）**：通过本地 SQLite **Transactional Outbox** 执行——先持久化 `intent_record(step_id, external_idempotency_key, state='IN_FLIGHT')`，再调外部 API，成功后回写 `external_receipt_id`。若在 `IN_FLIGHT` 期间掉电崩溃，重启后先凭 `external_idempotency_key` 查询远端是否已生效，确认未生效才重发。
   - **Class 2（不可逆外部副作用：合并主干、生产部署、发消息/邮件、删除云资源、计费接口）**：
     1. 强制经由 `SignedApprovalGrant` **硬件签名与 `params_blake3` 参数哈希强绑定**授权；
     2. 若恰在调用外部不可逆 API 的飞行途中（已发出 HTTP 请求但未收到响应前）发生机器断电，重启后状态强制置为 **`UNCERTAIN_SIDE_EFFECT_HALTED`**，**严禁系统自动盲目重试第二次**！必须先执行只读探测或向用户推送人工确认卡（“步骤 X 在断电前已发出请求但回执未知，请确认是否已生效”）。

---

### 5.6 代码与构建产物如何跨设备丝滑交接

```mermaid
sequenceDiagram
    participant Linux as Linux GPU 服务器<br/>(Headless Daemon)
    participant iOS as iPhone 伴侣端<br/>(Swift/UIKit + AdeCore)
    participant Mac as MacBook Pro<br/>(办公主力机)

    Note over Linux: Worker 在隔离 jj workspace 完成编码与测试
    Linux->>Linux: 1. 生成轻量 SemanticDiffBundle (AST摘要+Hunks)<br/>2. 打包增量 Git/JJ Packfile + 未追踪产物 HashSeq 存入本地 BLAKE3 CAS<br/>3. 更新隐藏引用 refs/ade/ws/<task_id>/head

    Linux-->>iOS: QUIC 推送任务完成摘要 + DiffBundle root_hash (仅数十 KB)
    iOS->>Linux: 按打开的文件流式拉取对应 Hunk (iroh-blobs Verified Range)
    iOS->>Linux: 用户在地铁审阅 Diff 并在第 42 行添加修改批注 (Loro CRDT 同步)

    Note over Mac: 用户到公司打开 Mac，点击「接管到本地继续编码」
    Mac->>Linux: 请求工作区迁移 (AcquireLease + Fetch Handoff Snapshot)
    Linux-->>Mac: 1. 原子冻结 Linux 本地写租约，签发 lease_epoch+1 移交 Mac<br/>2. 通过 iroh-blobs (LAN/P2P 满速) 传输增量 Git Pack + 脏工作区快照
    Mac->>Mac: 在本地仓库秒级还原一致的 jj workspace (不产生任何垃圾 WIP Git 提交!)<br/>自动在编辑器打开第 42 行及 iOS 留下的审阅批注
```

这套跨设备交接设计解决了多机开发最痛的三个工程细节：
1. **零 Git 历史污染**：跨机同步不往业务分支（如 `feat/login`）推任何临时 `"wip"` 提交，全部走 P2P `iroh-blobs` 增量 Packfile 或远端隐藏命名空间 `refs/ade/workspaces/*`。
2. **未跟踪产物与构建结果按需流式共享**：测试截图、前端预览静态站（Open Artifact 文件夹）、编译出的 `.ipa`/二进制包通过 `iroh-blobs` `HashSeq` 清单导出。iOS 只拉取十几 KB 的截图缩略图和 HTML 预览；Mac 需要复现调试时才按需流式拉取大体积二进制产物，且天然享受 BLAKE3 块级去重。
3. **写主权原子交接（Explicit Lease Handoff）**：同一工作树任意时刻仅有一台设备持有活跃写租约（`active_writer_lease`），移交 Mac 时 Linux 端自动将该工作树设为只读快照态，彻底杜绝双机同时改同一工作树引发隐式覆盖。

---

## 6. 关键风险、架构取舍、分阶段 MVP 路线与待用户决策问题

### 6.1 核心架构取舍声明（Explicit Trade-offs）

1. **取舍一：自研轻量混合同步内核 vs 现成云端 Postgres 同步引擎（Zero / PowerSync）**  
   - *我们放弃了* 开箱即用的服务端 SQL 视图分发能力；*换取了* **零云端数据库依赖、纯局域网/P2P 可用以及真正的端到端加密（中继服务器零明文）**。
2. **取舍二：Electron 精简薄壳 + Rust Daemon vs Tauri v2**  
   - *我们承受了* 桌面安装包增大约 90MB、UI 空闲内存多约 100MB 的成本；*换取了* **Win/Mac/Linux 三端像素级一致的 Cindy 主题表现力，以及 Chromium OOPIF 对 Open Artifact 与第三方插件 UI 的真正独立进程级故障隔离**。
3. **取舍三：iOS 原生 Swift/UIKit + Rust UniFFI vs 跨端 UI 框架 / 离屏 WebView**  
   - *我们放弃了* PC 与 iOS 之间的前端 UI 组件代码复用（双端仅复用底层 ~60% 的 Rust `ade-core` 协议、加密、存储与查询投影代码）；*换取了* **`< 80ms` 冷启动、120Hz 万级会话零跳帧滚动，以及在 24MB 严苛限制的 iOS NSE 扩展中后台直写 SQLite 的杀手级体验**。
4. **取舍四：长期记忆「Worker 只读 + Buddy 归口审批写」vs 全员自由并发写**  
   - *我们放弃了* Worker 之间毫秒级直接通过长期记忆库互相同步琐碎发现；*换取了* **长期记忆库的高信噪比、无竞态损坏以及对外部间接提示词注入（记忆投毒）的强免疫力**。

---

### 6.2 关键技术风险登记册与缓解预案

| 编号 | 风险描述 | 触发场景 | 严重度 | 工程缓解措施与兜底预案 |
| :--- | :--- | :--- | :---: | :--- |
| **R1** | **iOS NSE 后台扩展突破 24MB 内存红线被系统 Jetsam 静默查杀** | 后台推送唤醒期间拉取了过大的消息增量或 Rust 内存池未及时归还 | 高 | `AdeCore` 在 NSE 编译目标下启用精简内存分配配置、禁用非必要缓存池；单次 NSE 严格限制只拉取并解密 `<= 128KB` 尾部纯文本增量（超大包仅记录最新 `remote_head_seq` 留待点开 App 瞬间 0-RTT 拉取）；CI 纳入 `phys_footprint <= 14MB` 硬门禁 |
| **R2** | **iOS App Group 多进程读写 SQLite WAL 引发 `0xdead10cc` 强杀或锁死** | 主 App 持写锁期间被切入后台挂起，或 NSE 与主 App 并发抢写锁 | 高 | 所有写入强制走 `< 10ms` 内存预序列化 + `BEGIN IMMEDIATE` 短事务；主 App 监听 `willResignActive` 排空写队列释放锁；配置 `busy_timeout = 1500ms`；NSE 写失败时降级落盘独立追加小文件 `nse_spool/*.cbor`，主 App 唤醒时优先吸纳合并 |
| **R3** | **对称型 NAT 与企业防火墙封杀 UDP 导致多机直连失败** | 公司内网与家庭开发机跨运营商组网，UDP 全阻断 | 中 | Iroh 节点第 0ms 并行启用 Relay 保底通道；`ade-relay` 同时监听 QUIC/UDP 与 HTTPS WebSocket (TCP 443)，确保只要能正常浏览网页就能连通 |
| **R4** | **多 Worker 并行工作树导致磁盘空间与编译产物爆炸** | 同一 20GB Rust/C++ 单体仓库并发跑 8 个 Worker | 中 | 强制启用 APFS `clonefile` / Linux `reflink` 写时复制克隆编译缓存 + 挂载共享 `sccache` / `pnpm store`；守护进程设置磁盘水位监控，完结任务的工作树保留轻量元数据与隐藏 Git/JJ Ref 后自动回收物理工作目录 |
| **R5** | **长时间离线旧设备落后于 Loro / OpLog 历史裁剪水位线** | 某台备用 iPad 关机两个月后重新开机联网 | 中 | 显式协商 `compaction_floor_seq`：一旦发现客户端游标低于裁剪地板，自动放弃增量追平，单事务原子拉取最新浅快照覆盖本地投影，再将本地 `local_outbox` 中未发出的离线草稿作为新命令重放 |
| **R6** | **恶意插件或被注入的 Agent 滥用权限引发代码泄露与破坏** | 浏览含恶意指令的外部 PR 触发工具调用 | 高 | WASI 0.2 默认零权限沙箱 + 外部输入污点标记拦截记忆写入 + Class 2 高危动作强制要求用户交互端硬件私钥对 `params_blake3` 签名放行（连被攻破的 Worker 也无法伪造签名或偷换参数） |
| **R7** | **用户唯一开发机（笔记本）合盖休眠导致移动端无法派活与调阅** | 下班路上想看白天跑完的完整未缓存文件，但 MacBook 已在包里休眠 | 中 | 桌面端在任务运行期自动持有系统防休眠断言（`IOPMAssertion` / `systemd-inhibit`）；支持可选配零知识云端加密暂存信箱（合盖前自动推送活跃工作区浅快照密文，移动端离线提交的新任务入信箱排队，开盖即执行） |

---

### 6.3 分阶段 MVP 路线图与可量化验收标准

我们拒绝“憋半年一次性大爆炸交付”，规划为 **5 个可独立验证、每阶段均可真实自举（Dogfooding）使用的里程碑**：

#### Phase 0：核心协议与 iOS 极限边界技术验证（第 1 ~ 3 周）
- **交付范围**：Rust `ade-core` 最小内核（SQLite WAL Schema + HLC OpLog + Loro 容器封装 + Iroh QUIC 双端直连/中继 + UniFFI Swift 绑定）与 iOS NSE 模拟压测壳。
- **硬核验收标准（Exit Criteria）**：
  1. Mac 与 iPhone 跨 5G/Wi-Fi 通过 `EndpointId` 连通，Wi-Fi 切蜂窝网络 0-RTT 恢复延迟 `< 200ms`；
  2. iOS NSE 扩展在真机接收模拟推送、完成解密写入 App Group SQLite WAL 并触发 Darwin 通知，峰值 `phys_footprint <= 14MB`，连续 500 次压测零 `SQLITE_BUSY` 丢包与零 `0xdead10cc` 崩溃。

#### Phase 1：PC 单机自举 MVP —— Cindy 体验融合与本地多 Worker 编排（第 4 ~ 8 周）
- **交付范围**：Electron 精简工作台 + 本地 `ade-daemon`；主题引擎 v2（内置 3 套高品质主题含手绘装饰层示范）；三模态面板树与 Open Artifact OOPIF 实时画布（支持双向视觉批注）；Buddy + Persona + 分层 Memory（Worker 只读 + Lead 审批落盘）；基于 Colocated `jj workspace` / `git worktree` 的多 Worker 并行编排 + ACP（接入 Claude Code / Codex）与 MCP Hub。
- **硬核验收标准（Exit Criteria）**：
  1. 研发团队开始全天候使用 Phase 1 客户端自举开发 Phase 2 代码；
  2. 单机并发运行 6 个 ACP Worker 修改同一仓库不同模块，影子集成工作区自动完成合并与 `cargo test` 验证，UI 保持 60FPS，某个 Open Artifact 内死循环脚本不影响主工作台响应。

#### Phase 2：iOS 原生伴侣 MVP —— Lody 级近乎即时阅读、派活与锁屏审批（第 9 ~ 14 周）
- **交付范围**：iOS 原生 Swift + UIKit 120Hz 会话与 Diff 审阅器；扫码配对与 Secure Enclave 硬件身份；Tail-First 尾部优先断线秒级补齐与离线 Outbox；NSE 后台直写 SQLite + `ActivityKit` 灵动岛/锁屏实时进度 + Class 2 高危动作硬件签名审批。
- **硬核验收标准（Exit Criteria）**：
  1. 全部达成 **2.5 节 SLO 指标表**（iOS 冷启动 P95 `<= 80ms`、10,000 条混合代码会话滑动 Hitch `<= 1.0ms/s`、锁屏点开通知首屏零网络等待直接呈现最新结果）；
  2. 在 Linux `tc netem` 10% 丢包 + 250ms 延迟模拟地铁弱网下，连续点击 5 次派发按钮严格只产生 1 个 Worker，参数篡改伪造审批包 100% 被 Executor 验签拦截。

#### Phase 3：多机算力网格与跨设备代码/产物无损交接（第 15 ~ 20 周）
- **交付范围**：Headless Linux Server `ade-daemon` 与 SPAKE2+ 命令行配对；基于 `iroh-gossip` 的实时能力画像与自动能力路由；跨设备 MCP 工具透明代理；基于 `iroh-blobs` 与隐藏 Git/JJ Ref 的跨机工作树秒级接管（Server $\leftrightarrow$ Mac $\leftrightarrow$ Windows）；亚秒级设备吊销与 Epoch 密钥轮换。
- **硬核验收标准（Exit Criteria）**：
  1. iOS 发起 GPU 测试任务自动命中 Linux 服务器执行，完成后在 Mac 上点击“接管到本地”，5 秒内（局域网 / 百兆宽带增量 `< 20MB` 场景）在 Mac 本地还原完整未提交工作树与历史 `op log`，原分支零垃圾提交；
  2. 吊销某台测试设备后 1 秒内，该设备一切进行中的流连接中断且无法解密后续新产生的会话消息。

#### Phase 4：开放插件沙箱生态、零知识离线信箱与生产级加固（第 21 ~ 26 周）
- **交付范围**：`Wasmtime` WASI 0.2 跨端插件运行时与开发者 SDK；Cindy `.cindy` Ghost 插件兼容桥与主题转换工具；可选配的零知识加密离线信箱（解决单笔记本用户合盖休眠期间的移动端排队派活）；私有化 `ade-relay` 一键部署包与第三方安全渗透审计。
- **硬核验收标准（Exit Criteria）**：
  1. 至少迁移/运行 5 款典型插件（含 GitHub PR 卡、Figma 设计查看器、Art 媒体生成、Open Artifact 扩展）通过沙箱权限边界与内存限额压测；
  2. MacBook 合盖期间 iOS 阅读已暂存快照并排队提交 3 项任务，MacBook 开盖唤醒 5 秒内自动按序拉取拉起 Worker 执行。

---

### 6.4 待用户 / 产品决策者拍板的 6 个关键问题

为确保首期工程聚焦并精准匹配产品战略，以下 6 项边界问题提请决策确认（均附本提案推荐默认项）：

1. **单笔记本合盖休眠期的官方云端角色边界**：
   - *问题*：MVP 阶段我们是否同步提供官方托管的**「零知识加密离线暂存信箱（Encrypted Store-and-Forward Vault）」**（服务端仅存定时过期的端到端密文块，解决用户没有常驻云服务器、笔记本合盖时手机仍要离线派活和看最近快照的需求），还是首期仅提供纯流转发中继，要求常驻在线必须自备开机电脑/服务器？
   - *推荐默认项*：**Phase 2 先上轻量无状态转发+推送唤醒中继，Phase 4 补齐有配额上限（如每用户 200MB 滚动密文窗口）的零知识离线信箱**。
2. **存量 Cindy 插件（`.cindy` / `ghost.json`）与主题的兼容承诺级别**：
   - *问题*：是否要求对现有 `.cindy` 插件包做到 **100% 零修改二进制直接安装运行**，还是允许提供官方转换 CLI（`ade plugin migrate`）将存量插件迁移至新的权限清单规范？
   - *推荐默认项*：**对 `SKILL.md` 与 Open Artifact 做到 100% 零修改原生兼容；对 `.cindy` 插件提供 L3 Extension Host 兼容运行时层覆盖 90% 高频核心 API，同时主推新插件采用 WASI 0.2 沙箱规范**。
3. **移动端（iOS / iPadOS）首期能力边界**：
   - *问题*：首期移动端是否严格聚焦于**「iPhone 优先的极致阅读、语音/文字派活、Diff 审阅批注、Artifact 预览与锁屏安全审批」**，还是需要同步支持 **iPadOS 外接键盘分屏直接手写代码编辑器与完整交互式 SSH 终端**？
   - *推荐默认项*：**Phase 2 聚焦 iPhone 伴侣核心闭环（附带只读/轻交互 PTY 日志流），将 iPadOS 全功能代码编辑与完整交互终端放入 Phase 3+**，避免分散 UIKit 120Hz 会话流打磨精力。
4. **Jujutsu (`jj`) 随包内置策略**：
   - *问题*：是否同意在桌面与服务器 `ade-daemon` 安装包中默认内置静态编译的 `jj` 核心引擎（在用户现有 Git 仓库中默认使用 `.git` 共存或内部影子存储透明启用无锁工作区，用户日常敲 `git` 命令不受影响）？
   - *推荐默认项*：**默认内置并提供项目级开关（默认采用不修改用户仓库根目录隐藏文件的外部关联工作区或按需开启 Colocated 模式，并提供纯 `git worktree` 一键回退选项）**。
5. **多用户团队协作（Multiplayer Team Workspace）纳入时机**：
   - *问题*：前四个阶段是否严格锁定**「单用户跨多自有设备（Personal Multi-Device Mesh）」**，暂不引入多人类账号在同一会话流中的 RBAC 权限与群组密钥协商（MLS）？
   - *推荐默认项*：**是（Phase 0 ~ Phase 3 严格聚焦单用户多设备主权网格）**，待个人多机与多 Agent 体验做到极致后，再以独立共享流扩展团队多人协作，防止早期密码学与权限复杂度失控。
6. **端侧本地小模型（On-Device SLM）职责定位**：
   - *问题*：是否需要在 Mac（Apple Silicon MLX）或 iOS（CoreML / Apple Foundation Models）端侧内置轻量本地模型，专门用于**零延迟通知标题提炼、敏感记忆入库前本地隐私扫描与离线路由预分类**？
   - *推荐默认项*：**预留本地推理 Provider 插件接口，但首期不默认捆绑数 GB 本地模型权重**，核心编排与编码默认调用用户已授权的主力大模型以保障推理质量与安装包轻量化。

---

## 附录：关键一手参考资料与规范索引

1. **Lody 开源工作区与 iOS 客户端**：[LodyAI/Lody](https://github.com/LodyAI/Lody) · [LodyAI/lody-ios](https://github.com/LodyAI/lody-ios)
2. **Loro 高性能 CRDT 与浅快照机制**：[Loro Official Documentation](https://loro.dev) · [Loro GitHub (`loro-dev/loro`)](https://github.com/loro-dev/loro)
3. **Iroh QUIC P2P 网络、NAT 穿透与 BLAKE3 校验流**：[Iroh Official Docs](https://www.iroh.computer/docs) · [`iroh` Crate Docs](https://docs.rs/iroh/latest/iroh/) · [`iroh-blobs` Crate Docs](https://docs.rs/iroh-blobs/latest/iroh_blobs/)
4. **iOS SQLite WAL 并发、通知扩展与实时活动规范**：[GRDB.swift (`groue/GRDB.swift`)](https://github.com/groue/GRDB.swift) · [Apple `UNNotificationServiceExtension`](https://developer.apple.com/documentation/usernotifications/unnotificationserviceextension) · [Apple `ActivityKit` (Live Activities)](https://developer.apple.com/documentation/activitykit)
5. **桌面架构与插件进程/沙箱隔离**：[Electron Process Model](https://www.electronjs.org/docs/latest/tutorial/process-model) · [Tauri v2 Architecture](https://v2.tauri.app) · [Zed GPUI](https://zed.dev/gpui) · [VS Code Extension Host](https://code.visualstudio.com/api/advanced-topics/extension-host) · [VS Code Webview API](https://code.visualstudio.com/api/extension-guides/webview) · [Wasmtime Security](https://docs.wasmtime.dev/security.html) · [WASI 0.2 / Component Model](https://wasi.dev)
6. **多 Agent 与工具开放协议**：[Agent Client Protocol (ACP)](https://agentclientprotocol.com) · [Model Context Protocol (MCP)](https://modelcontextprotocol.io) · [Agent2Agent (A2A) Protocol](https://a2a-protocol.org)
7. **并发代码工作树与主流同步引擎对比参考**：[Jujutsu VCS (`jj-vcs.dev`)](https://www.jj-vcs.dev) · [PowerSync Docs](https://docs.powersync.com) · [ElectricSQL](https://electric-sql.com) · [Rocicorp Zero](https://zero.rocicorp.dev) · [Turso Sync](https://turso.tech) · [Automerge](https://automerge.org)
