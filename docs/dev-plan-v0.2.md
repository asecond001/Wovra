# Wovra 下一阶段产品化开发方案（v0.2 – v0.3）

- **日期**：2026-12-29
- **当前基线**：`v0.1.4`（`0016c6e`，已完成 ADR-001/002 核心后端能力、桌面/iOS 首轮视觉整理）
- **目标定位**：将 Wovra 从「具备强一致性内核的早期多机工程原型」，升级为**开箱即用、体验接近 Cindy / Lody、跨模型多 Agent 协同**的个人多设备 AI 开发工作台。
- **已拍板前置约束（2026-12-29 用户确认）**：
  1. **中转优先策略**：首版优先落地**本地 Home + 盲中继**（自有设备作 Home + 零信任盲中继转发），暂不先建官方云端托管 Home（仅预留协议接口）。
  2. **双壳先测后定（已完成 → 定选 Electron `45.8.2`）**：已完成 macOS（M5 Pro）与 Windows（`Columbula` 9800X3D）双机 **Electron `45.8.2` vs Tauri 2（`2.13.1`）** 对称实测（详见 [双壳实机对比报告](dual-shell-comparison.md)）。Tauri 2 在 Windows 上因 WebView2 拉起 6 个 Chromium 子进程导致全进程树空闲/中载内存未达 ≤65% 门槛（空闲 110.66% WS / 102.80% Private，中载 101.03% WS / 86.82% Private），且启动慢 1.5–2.8×；按 ADR-002 D4 规则**正式定选 Electron（升级至 `45.8.2` + 6 项 Fuses 全加固 + `wovra://` 协议）**。
  3. **订阅模式默认体验**：普通个人项目默认启用**「顺滑订阅模式」**（会话级自动在场租约，锁屏自动断流），仅高敏项目强制 `BrokeredStrict` API Key 与逐任务审批。
  4. **紧凑版本规划**：Phase 1–2 合并发布 **`v0.2.0`**，Phase 3–6 合并发布 **`v0.3.0`**。

---

## 一、现状盘点与目标差距分析

Wovra 在 `v0.1.4` 已经拥有远超一般原型项目的底层底座：
- **权威状态与同步内核**：`wovra-core` + `wovra-store`（统一状态机、DAG 图编排、`verification_job`、预算账本、逐条输入账本、`EffectV2` 两阶段审批、三阶段恢复）。
- **零信任跨网传输**：`wovra-relay` + `wovra-net` + `wovra-push`（TLS-in-WSS 盲中继、Ed25519 注册、每设备可撤销路由票据、QR v2、LAN 优先与中继回退）。
- **受控出口与协议适配**：`wovra-proxy`（`BrokeredStrict` 严格代理 + `ScopedEgressSubscription` 短期令牌订阅代理）与 `wovra-m1`（Codex、Claude Code、Lody ACP v1 + `_meta.lody` 协商与 12 字段跨模式 `resume` 隔离）。
- **多端基础壳**：`wovrad` 角色互斥（`embedded-home` / `standalone-home` / `paired-remote`）、Electron 桌面端与 Swift/UIKit iOS 端。

但对照本次 6 项产品目标，**从「能跑通内核」到「日常主力好用」之间存在 6 处核心断层**：

| # | 产品目标 | 当前基线（v0.1.4）真实状态 | 核心缺口 |
| --- | --- | --- | --- |
| **1** | 简单 Landing 页 + 账号注册/登录 + 官方/自有设备 Home 中转 | 桌面启动直连本地写死 `account="local", workspace="w1"`；无登录与引导流；`wovra-relay` 仅有 Rust 库无账号发现服务 | 缺少账号控制面与设备发现、官方中继/云端 Home 接入、3 步式 Landing 引导页 |
| **2** | 从 Cindy / Lody / Claude Code / Codex 导入项目与对话 | 完全空白；桌面端 `SessionPanel.tsx` 甚至写死单会话 `SESSION = "main"`，无多项目/多对话树 | 需先补齐**多项目 × 多会话**底座，再构建只读幂等导入引擎 `wovra-import` |
| **3** | 简洁 UI（参照 Cindy PC 端）+ 强一致性动效 + 直接开始工作 | 仍为 M1/M2/M3 工程调试台布局（发消息在中间，真正跑 Agent 却要到右侧填路径/测试命令表单）；对话区纯文本且 500 字符截断；无动效系统 | 需重构为「对话即工作流」的三段式简洁壳 + 富语义时间线 + 一体化 Composer + 统一 Motion System |
| **4** | 登录 Claude Code / Codex / Antigravity 账号并使用订阅额度 | `wovra-proxy` 有 Codex/Claude 令牌剥离原语，但无 UI 登录流、无刷新托管、完全没有 Antigravity 支持，且默认策略过于繁琐 | 需建设 `ProviderAuthManager`、新增 `AntigravityAdapter`（`agy`/SDK）、打通三家官方 OAuth 与额度展示 |
| **5** | 使用过程中自由切换 Model 和 Harness | `SessionPanel` 无选择器；`WorkersPanel` 写死仅可选 `codex`；跨引擎切换缺上下文承接 | 需正交抽象 `Harness × Model × Effort` + 动态模型目录 + 跨 Harness 无损上下文接力包 |
| **6** | 类 Cindy/Lody 多 Agent 协同（如「Neon 实现 + Astra 逐项审查」） | `wovra-core` 仅有静态一次性 DAG 与确定性假 Lead，尚未接入真实 LLM Lead，不支持动态修审循环，且未接通桌面 V2 UI | 需构建真实 Lead 编排器 + 动态 Worker 会话与 Review Gate 修审闭环 + 右侧 Team 协同面板 |

> **关键架构判断**：必须**保留并接线**现有 `wovra-core` / `wovra-store` / `wovra-relay` / `wovra-proxy` 的安全与一致性红线，同时把当前桌面端对老旧 `m1.*` 调试接口的依赖整体升级到统一 `WovraBridgeV2`，避免在废弃层上堆砌新 UI。

---

## 二、总体架构演进

```mermaid
flowchart TD
    subgraph Cloud["控制面与中转层（可选官方 / 纯自托管）"]
        AuthAPI["账号与设备发现服务\n(注册/登录 · 设备目录 · 票据签发)"]
        Relay["wovra-relay 零信任盲中继\n(官方托管 CF DO / 自建 Docker)"]
        ManagedHome["官方云端 Home（可选）\n(免常开设备协调中转)"]
    end

    subgraph Desktop["桌面工作台（Electron + React + Motion）"]
        Landing["Landing 与引导向导\n(登录 · 选 Home · 导入历史)"]
        Workbench["Cindy 风格主工作台\n(项目/对话侧栏 · 富时间线 · 一体化 Composer · 右侧抽屉)"]
        Settings["统一设置中心\n(订阅账号/额度 · 模型别名 · 设备与中转 · 记忆)"]
    end

    subgraph Daemon["本地守护进程 wovrad（统一内核）"]
        BridgeV2["WovraBridgeV2 + 多项目/多会话路由"]
        Importer["wovra-import 导入引擎\n(Claude Code / Codex / Lody / Cindy)"]
        ProvAuth["ProviderAuthManager\n(OAuth 托管 · 短期令牌 · 额度探测)"]
        Orchestrator["Lead 编排器 & Team 会话管理\n(别名路由 · Worktree 隔离 · Review Gate)"]
        CoreStore["wovra-core + wovra-store\n(HomeDb / ReplicaDb / PrivateDb)"]
    end

    subgraph Runtime["多 Harness 执行层（wovra-runner + wovra-proxy）"]
        HClaude["Claude Code Harness\n(CLI / acp-extension-claude)"]
        HCodex["Codex Harness\n(CLI / acp-extension-codex)"]
        HAgy["Antigravity Harness\n(agy CLI / SDK · Neon/Helium/Carbon)"]
        HACP["通用 ACP / API Harness"]
    end

    Mobile["iOS 伴侣端（Swift + wovra-ffi）"]

    Landing --> BridgeV2
    Workbench --> BridgeV2
    Settings --> BridgeV2
    BridgeV2 --> Importer
    BridgeV2 --> ProvAuth
    BridgeV2 --> Orchestrator
    Orchestrator --> CoreStore
    ProvAuth --> Runtime
    Orchestrator --> Runtime
    Runtime --> HClaude
    Runtime --> HCodex
    Runtime --> HAgy
    Runtime --> HACP

    CoreStore <-->|"LAN 直连 / mTLS-in-WSS"| Relay
    CoreStore <-->|"账号登录 / 自动配对"| AuthAPI
    CoreStore <-->|"选择官方云端模式时"| ManagedHome
    Mobile <-->|"LAN / Relay mTLS"| Relay
```

---

## 三、六大核心模块详细设计

### 模块 1：Landing 页面、账号体系与「官方 / 自有设备 Home」中转

#### 1.1 账号与设备发现控制面（轻量 `wovra-cloud`）
- **最小职责原则**：控制面只管「账号身份、设备名录、中继路由票据（`device_route_ticket`）与官方中继入口」，**不持有端到端加密密钥**（在自有设备 Home 模式下无法解密任何代码或对话）。
- **认证方式**：Email + 验证码 / Passkey / GitHub 或 Google OAuth；桌面端通过系统默认浏览器完成回调（自定义协议 `wovra://auth/callback`），Token 存于系统 Keychain / Windows Credential Manager。
- **离线退路**：Landing 底部始终提供「跳过登录，仅在本机离线使用」，零外部依赖即可工作。

#### 1.2 三种 Home 与中转模式（对齐 Cindy 体验 + 保持透明信任边界）

| 模式 | 适用场景 | 拓扑与权威位置 | 数据与隐私边界 |
| --- | --- | --- | --- |
| **A1 · 本机作为 Home + 官方盲中继（默认推荐）** | 个人单机/主力笔记本，希望手机或另一台电脑免配置远程连入 | 本机 `wovrad` 运行 `EmbeddedHome`，出站注册到官方 `wovra-relay`；同账号新设备登录即可一键安全核码配对 | 对话与代码 100% 留在本机；官方中继零密钥仅转发密文；本机休眠时远端只读缓存与排队 |
| **A2 · 我的另一台常开设备作 Home** | 家中有常开 Windows PC 或独享 VPS（ADR-002 U1 形态） | 常开设备运行 `StandaloneHomeService`；当前电脑以 `PairedRemoteReplica`（+ 可选本地 Runner）连入；LAN 优先，跨网自动走官方或自建盲中继 | 全天候在线协调，代码与历史完全掌控在自有设备 |
| **B · 官方云端托管 Home（Cloud Home）** | 没有常开电脑，希望合盖后手机/多设备仍能全天候同步与发起异步协调 | 官方轻量化托管 Home 负责会话权威日志与消息路由；用户的桌面设备作为受控执行 Runner 挂载上去 | 明确告知云端托管 Home 可见协调元数据/消息状态；支持按工作区随时迁回自有设备 |

#### 1.3 极简 3 步 Landing 页面设计
1. **Step 1 · 欢迎与登录**：居中极简卡片（Wovra 品牌徽标 + 一句话定位 + 注册/登录 +「本地离线开始」次入口）。
2. **Step 2 · 选择中转与主控（Home）**：三张清晰卡片（官方云端托管 / 使用当前设备作为 Home 并开启官方盲中继 / 连接已有设备 Home），高亮显示「延迟/离线能力/隐私级别」三行对比，支持后续在设置中无缝切换。
3. **Step 3 · 准备项目与引擎**：自动探测本机已登录的 Claude Code / Codex / Antigravity 账号与历史对话数量，一键「导入已有项目」或「打开本地文件夹」，点击即平滑过渡进入主工作台。

---

### 模块 2：多项目/多会话底座与历史导入引擎（`wovra-import`）

#### 2.1 前置底座：从单 `main` 升级为「多项目 × 多会话」
在现有 `wovrad` + `HomeDb` + `ReplicaDb` 之上补齐一层清晰的多项目与多会话模型：
- **Project（项目）**：`project_id`、名称、本机绑定路径（每台设备独立的 `repo_path` 映射）、`repo_id`、Git 默认分支、项目级默认 Harness/Model、安全档位（标准开发 / 高敏隔离）、排序与折叠状态。
- **Session / Thread（对话线程）**：解除桌面 `SESSION = "main"` 写死限制；每个 Project 下可创建任意多个 `session_id`，记录标题（首轮自动生成 + 可重命名）、创建时间、活跃时间、当前使用的 `(harness, model, effort)`、关联 Git 分支/worktree、运行状态（idle / running / waiting_approval / error）以及导入来源元数据（`imported_from`, `external_session_id`）。

#### 2.2 统一只读导入引擎（`crates/wovra-import`）
采用 **统一中间格式（Canonical Import IR）+ 可插拔源适配器**，严格遵循四条原则：**只读不改源库、强制凭据脱敏、幂等增量去重、预览勾选后导入**。

- **Canonical Import IR**：
  - `ImportScanSummary`：扫描到的源软件、项目列表（路径、对话数、时间跨度、预估大小）。
  - `ImportedSession`：`source_app`、`external_id`、`project_path`、`title`、`created_at_ms`、`updated_at_ms`、`origin_harness`、`origin_model`、`turns[]`（含 user / assistant / thinking / tool_call_summary / diff_summary 语义块）。
  - **幂等键**：`sha256(source_app || external_session_id)`；重复导入同一来源时仅追加新增轮次，绝不制造重复项目或重复对话。

- **四大源适配器设计**：

| 来源 | 默认探测路径（支持手动选目录） | 解析策略与保留内容 | 导入后接续能力 |
| --- | --- | --- | --- |
| **Claude Code** | `~/.claude/projects/<encoded-path>/*.jsonl`、`sessions-index.json`、`history.jsonl` | 按 `uuid`/`parentUuid` 还原主对话链（兼容分叉），提取文本、`thinking`、`tool_use`/`tool_result` 摘要与 `model` 字段，反向解码真实项目路径 | 保留 `external_session_id`，支持原生 `claude --resume` 或通过 Wovra 接力包换任意模型续聊 |
| **Codex** | `$CODEX_HOME/sessions/**/rollout-*.jsonl`、`~/.codex/history.jsonl` | 解析 `session_meta`（`cwd`、git branch、model）与 `event_msg`/`response_item`（用户指令、推理、命令/补丁事件与最终答复） | 保留原 session 元数据，可直接用 Codex 或切换 Claude/Antigravity 接力续聊 |
| **Lody** | macOS `~/Library/Application Support/Lody` / `~/.lody`；Windows `%APPDATA%/Lody`（+ 手动路径） | 只读打开本地 SQLite / JSON 存储，做 Schema 版本自探测，映射 Workspace、ACP Session、消息块与绑定的模型/分支信息 | 完整映射为 Wovra Project + Session，支持历史浏览与上下文接力 |
| **Cindy** | macOS `~/Library/Application Support/Cindy*`；Windows `%APPDATA%/Cindy*`（+ 手动选择目录或导出包） | 声明式只读解析器 + Schema 版本适配；优先读取项目目录绑定、会话历史与助手元数据；遇未识别字段时优雅降级并展示字段映射报告 | 映射为 Wovra Project + Session，绝不读取/迁移原软件私密凭据 |

- **安全脱敏关口**：所有导入正文在写入 `HomeDb`/`ReplicaDb` 前必经 `wovra-m1` 的 `redact` 管道与规则扫描，自动剥离旧日志中可能残留的 API Key / Bearer Token / 私钥片段。

---

### 模块 3：简洁桌面 UI（参照 Cindy PC 端）与一致性动效体系

#### 3.1 「对话即工作流」极简信息架构（取代当前工程调试台）
参照 Cindy PC 端的克制、清爽、高密度但不杂乱的桌面体验，将主界面收敛为清晰的三段式结构：

1. **左侧栏（Project & Thread Sidebar，宽度 240–280px，可平滑折叠）**：
   - 顶部紧凑操作行：`+ 新建对话`、`打开项目`、全局快速搜索（`⌘K`）。
   - **按项目分组的对话树**：项目名（带折叠箭头与 `+` 快捷新建）→ 下挂该项目的对话线程列表（单行标题 + 相对时间 + 轻量状态点：运行中呼吸点 / 待审批琥珀点 / 失败红点）。
   - 底部固定精简状态区：
     - **Home 与设备状态胶囊**（绿/黄/灰点 +「本机 Home · 2 台设备在线」或「官方云端 · 已连接」，点击弹出设备与配对面板）；
     - **账号与设置入口**（头像 + 订阅引擎状态点，一键进入设置中心 / 导入向导 / 记忆中心）。
   - *架构瘦身*：原有的 `DevicesPairingPanel`、`FleetPanel`、`MemoryPanel` 不再占据主工作台常驻侧栏 Tab，而是收纳进清爽的**设置与设备管理弹窗/视图**，主界面专注编码与协作。

2. **中央主画布（Conversation Canvas）**：
   - **极简顶栏（44px）**：项目名 / 当前对话标题（点击重命名）+ Git 分支与隔离工作区胶囊 + 右侧轻量按钮（`变更 +N` 徽标按钮、`协同团队` 按钮、`终端` 按钮）。
   - **富语义时间线（Rich Timeline）**：
     - 取消现有 `500` 字符截断；完整支持流式 **Markdown 渲染**、代码语法高亮与一键复制；
     - **折叠式执行过程组（Execution Steps）**：将 Agent 的思考（Thinking）、读文件、搜索、跑命令自动归组为紧凑可展开的胶囊条（默认收起显示摘要如「已检索 4 个文件 · 运行测试通过」，点击平滑展开详情）；
     - **内联交互卡片**：文件变更预览卡（点击在右侧展开完整 Diff）、**Host-Owned 审批确认卡**（保持 ADR 固定高对比样式，不吃主题变量，在对话中直接审阅与批准）、**模型/Harness 切换分割线**、以及**多 Agent 协同进度总览卡**；
     - 每条 Agent 回复末尾带极简元信息条（模型/Harness 徽标、耗时、一键复制、换模型重试）。
   - **悬浮一体化底部 Composer**：
     - 用户直接输入需求回车即在当前项目启动工作，**彻底消灭提交前填表单的摩擦**；
     - 支持 `@文件` 模糊补全、`@模型/角色` 提及（直接配合多 Agent 协同）、图片/文件拖拽粘贴、队列追问（运行中发送自动走 `steer` 或排队，并可撤回）；
     - Composer 底部单行紧凑控制栏：
       - `[Harness 图标 + Model 名称 ▾]` 胶囊（一键切换引擎与模型）；
       - `[思考深度 ▾]` 胶囊（随所选模型动态显示，如 Low/Med/High/XHigh）；
       - `[工作模式]` 胶囊（`直聊 / 自动编码 / 协同模式`）；
       - 发送 / 停止按钮。

3. **右侧按需上下文抽屉（Contextual Drawer，默认收起，宽度可拖拽）**：
   - **Changes / Diff 视图**：接入 **CodeMirror 6** 虚拟化高亮 Diff（同时满足 ADR-002 G2 10 MiB / 10 万行性能门禁），支持文件树过滤、逐文件/整组评审与一键应用/回退。
   - **Team / Workers 视图**：多 Agent 协同时自动提示或展开，左侧缩略 Worker 列表（如 `Lead`、`Neon · 实现`、`Astra · 审查`），右侧实时查看所选 Worker 的独立时间线、输出日志、产出文件，并支持直接对其发 `steer` 纠偏或暂停。
   - **Terminal 视图**：集成 **xterm.js** 受控本地 PTY（遵循 ADR-002 G3 本地受信用户边界，硬禁远程隐式拉起）。

#### 3.2 一致性动效体系（Unified Motion System）
为消除界面「硬切」感并保证全端手感一致，建立声明式 Motion Token 与有限原语（可引入轻量 `motion/react` 或原生 Web Animations + FLIP 封装）：

- **全局 Motion Token（与 `theme.ts` `reduce_motion` 及 OS `prefers-reduced-motion` 强绑定）**：
  - 曲线：`--ease-out-expo: cubic-bezier(0.22, 1, 0.36, 1)`（所有面板、抽屉、菜单的统一收尾曲线）；`--ease-spring-subtle: cubic-bezier(0.34, 1.35, 0.64, 1)`（胶囊滑块与轻量反馈）；`--ease-exit: cubic-bezier(0.4, 0, 1, 1)`（退场更快更干脆）。
  - 四级时长：`--dur-micro: 120ms`（按钮按压/聚焦/微状态）、`--dur-ui: 200ms`（弹窗/菜单/Tab 滑块/折叠手风琴）、`--dur-layout: 280ms`（侧栏与右侧抽屉展开、Landing→工作台转场）、`--dur-ambient: 1800ms`（Agent 思考光晕、运行态脉冲点）。
  - 无障碍降级：`reduce_motion = true` 时全部位移动画坍缩为 `0ms` 或极短纯透明度切换。
- **6 大统一动效规范（严格只动画 `transform`、`opacity`、`clip-path`）**：
  1. **Landing → 工作台转场**：Landing 卡片轻缩放淡出，侧栏与画布交错微位移浮现（总时长 ≤ 320ms）。
  2. **共享指示器滑块**：侧栏选中态、右抽屉 Tab、模式切换胶囊共用滑动背景指示条，切换跟手连贯。
  3. **抽屉与侧栏联动**：左侧栏与右侧抽屉统一 `280ms --ease-out-expo` 展开/收起，不触发布局抖动。
  4. **手风琴与 Composer 高度过渡**：Tool 调用折叠、思考过程展开、Composer 附加追问条/附件条统一平滑高度与透明过渡。
  5. **消息流微进场**：仅对新到达的尾部气泡与状态胶囊应用 `6px` 轻量上浮淡入；历史翻页与虚拟列表快速滚动期间**完全禁用入场动画**以守住 60/120fps。
  6. **审批与弹窗弹层**：基于触发源方向轻微缩放（`0.97 -> 1`）+ 背景柔和模糊，退出略快于进入（`150ms`）。

---

### 模块 4：Claude Code / Codex / Antigravity 订阅账号登录与额度使用

#### 4.1 统一供应商账号中心（`ProviderAuthManager`）
在 `wovrad` 中新增宿主机侧凭证与登录编排模块，支持三大订阅引擎开箱即用，同时保留 `BrokeredStrict` API Key 模式：

| 供应商 / Harness | 官方认证与复用方式 | 令牌安全隔离策略 | 额度与模型状态探测 |
| --- | --- | --- | --- |
| **Claude Code** | ① 自动探测复用本机 `~/.claude/.credentials.json` / Keychain 登录态；② UI 点击「登录 Claude 账号」唤起官方 `claude auth login` 浏览器 OAuth 流程 | 宿主机侧保管与刷新 OAuth；进入沙箱仅投递短期 `CLAUDE_CODE_OAUTH_TOKEN`（`StrippedAccessToken`）并经 `SubscriptionConnectProxy` 域名白名单出网 | 探测登录邮箱/组织、订阅档位（Pro/Max/Team）、可用模型清单（Opus / Sonnet / Haiku）及限流提示 |
| **Codex** | ① 自动探测复用本机 `~/.codex/auth.json`；② UI 点击「登录 Codex / ChatGPT」唤起官方 `codex login` OAuth 流程 | 宿主机侧读取并外置刷新 `refresh_token`，**绝不将 `refresh_token` 传入沙箱**；仅构造剥离后的短期 `OPENAI_ACCESS_TOKEN` + 白名单 CONNECT 代理 | 探测 ChatGPT 订阅账号、可用 Codex/GPT 模型（如 GPT-6.3-Astra、GPT-5.x 等）及速率限制状态 |
| **Antigravity（新增）** | ① 新增 `AntigravityAdapter`（对接官方 `agy` CLI / ACP 桥，支持 Python SDK 备选）；② 探测 `~/.gemini/antigravity-cli` 登录态；③ UI 一键唤起官方 **Continue with Google / Enterprise SSO** 登录 | 遵循同等短期令牌与官方域名白名单隔离（扩展 `wovra-proxy` `DEFAULT_SUBSCRIPTION_ALLOWLIST` 纳入 Google Antigravity 官方域名），不落盘明文长期凭据至沙箱 | 通过 `agy` 官方状态/用量接口读取 5 小时 & 周订阅额度、Plan 档位（AI Pro / Ultra / Team / Workspace）及可用模型（Neon / Helium / Carbon / Hydrogen / Orchestrator）与思考深度 |

> **安全边界与日常流畅度的平衡**：
> - **标准个人项目（默认）**：允许开启订阅额度直连工作，使用「桌面活跃窗口自动续期」的会话级在场租约（Presence Lease）；电脑锁屏或长时间离开自动收紧并关断代理隧道，**无需每发一句话都手工弹窗确认**。
> - **高敏项目（按项目开关）**：严格执行 ADR-002 U2×U3 红线——禁止订阅模式、仅允许 `BrokeredStrict`（API Key 零凭据入箱）、严禁 `BuddyPrivate` 混流。

---

### 模块 5：使用过程中自由切换模型与 Harness

#### 5.1 正交运行时抽象：`Harness × Model × Reasoning Effort`
- **Harness 层**：决定底层代理循环、工具调用能力与执行环境（`claude-code`、`codex`、`antigravity`、`acp-generic`）。
- **Model 层**：由各已登录 Harness 动态发现并缓存到本地目录，附带能力元数据（`supports_thinking`、`effort_levels`、`context_window`、`supports_vision`、`supports_steer`）。
- **Model Alias Registry（别名映射表）**：内置常用短名并允许用户自定义编辑，统一服务于 UI 快捷搜索与自然语言多 Agent 指派：
  - 示例默认值：`neon` → `antigravity / Gemini Neon (High)`、`helium` → `antigravity / Gemini Helium (High)`、`astra` → `codex / GPT-6.3-Astra`、`opus` → `claude-code / Claude Opus`、`sonnet` → `claude-code / Claude Sonnet`。

#### 5.2 会话中热切换与跨 Harness 无损上下文接力（Context Handoff）
1. **同 Harness 切模型**（例：Antigravity `Helium → Neon` 或 Claude `Sonnet → Opus`）：
   - 优先通过该 Harness 原生参数/RPC 切模型，保持会话连续；时间线插入轻量分割线并更新后续轮次角标。
2. **跨 Harness 切换**（例：正在用 `Antigravity / Neon` 写完功能，切到 `Codex / Astra` 审阅或继续排错）：
   - **严守安全隔离**：触发 `SessionResumeGate`（ADR-002 12 字段边界），对目标 Harness 开启全新底层会话，**绝不跨供应商混用底层 session 状态**；
   - **自动构建 `HandoffContextPacket`**（由 `wovrad` 从统一 `HomeDb` 对话与仓库状态实时生成）：
     - ① 历史对话滚动摘要（超过阈值时由轻量模型或结构化压缩生成）+ 最近 N 轮完整对话原文；
     - ② 当前工作区实时快照摘要（当前分支、`git status --short`、近阶段修改文件列表与 `git diff --stat`）；
     - ③ 当前对话已确认的决策、待办清单与授权项目记忆；
   - 将 `HandoffContextPacket` 自动作为首轮上下文注入目标 Harness，并在 UI 时间线渲染一条清晰的状态分割胶囊（如：`已切换至 Codex · GPT-6.3-Astra · 已自动承接上下文与 6 个变更文件`）。
3. **快捷交互**：Composer 底部选择器 + 全局快捷键（`⌘⇧M` / 输入 `/model`、`/harness`）秒切；任意已完成的助手回复支持「换模型重新生成」。

---

### 模块 6：类 Cindy / Lody 多 Agent 协同机制（Lead + 动态 Team 编排）

以用户的真实场景为例：**“用 neon 来实现 feature，在每一个 feature 完成之后用 astra 审查”**，设计端到端的动态多 Agent 协同机制。

#### 6.1 端到端协作流程

```mermaid
sequenceDiagram
    actor User as 用户
    participant Lead as 主对话 Lead 编排器
    participant Impl as Worker: Neon (Antigravity)
    participant Rev as Reviewer: Astra (Codex)
    participant Git as Worktree / 候选分支

    User->>Lead: "用 neon 实现 3 个 feature，每完成一个用 astra 审查"
    Lead->>Lead: 解析策略: implementer=neon, reviewer=astra, loop=per_feature
    Lead->>Lead: 校验 Antigravity & Codex 账号均已登录（未登录则明确拦截提示）
    Lead-->>User: 输出执行计划卡片（Feature 1/2/3 + 角色模型绑定）

    loop 每个 Feature (i = 1..N)
        Lead->>Git: 为 Feature i 分配隔离 worktree
        Lead->>Impl: spawn_worker(role=implementer, harness=antigravity, model=neon, brief=Feature i)
        Impl-->>User: （右侧 Team 面板实时流式可见，支持 steer 插话）
        Impl->>Git: 实现代码并运行单元自测
        Impl-->>Lead: Report(commit_sha, diff_ref, test_log)

        loop 审查修复闭环 (最多 R=3 轮)
            Lead->>Rev: spawn_worker(role=reviewer, harness=codex, model=astra, mode=ReadOnlySnapshot, diff_ref)
            Rev-->>Lead: ReviewReport(verdict=PASS|CHANGES_REQUESTED, findings[P0/P1/P2])
            alt verdict == CHANGES_REQUESTED
                Lead->>Impl: send_to_worker("请修复 Astra 指出的 P0/P1 问题: ...")
                Impl->>Git: 修复代码并重跑测试
                Impl-->>Lead: Report(updated_diff_ref)
            else verdict == PASS
                Lead-->>User: 更新主对话协作进度卡（Feature i: Neon 实现 ✓ → Astra 审查 PASS ✓）
            end
        end
    end

    Lead-->>User: 汇总全部 Feature 变更，弹出内联 Diff 与合并审批卡
    User->>Lead: 一键批准合入目标分支
```

#### 6.2 核心机制设计（基于 `wovra-core` 统一扩展，对齐 Cindy Orca / Lody）
1. **真实 LLM Lead 编排器（替代当前确定性假 Lead）**：
   - Lead 运行在只读/协调权限下，挂载标准编排工具集（参考 Cindy Orca 范式，全部经 `HomeDb` 持久落盘保证崩溃可恢复）：
     - `create_team_plan(features[], role_bindings{}, loop_policy)`：持久化协作计划与角色模型绑定；
     - `spawn_worker(name, role, harness, model, effort, workspace_mode, brief)`：创建独立 Worker 会话（写者分配隔离 Git worktree `WriteSubset`；审查者强制 `ReadOnlySnapshot`）；
     - `send_to_worker(worker_id, message)`：向已有 Worker 续发任务或评审修复意见（走 `InputAssigned`/`steer` 账本）；
     - `read_worker_report(worker_id)`：读取结构化产出（改动摘要、commit SHA、测试结果、Review JSON）；
     - `propose_integration(target_branch)`：触发受控集成与组合测试，弹出用户审批卡。
2. **严格的模型绑定与「绝不静默降级」**：
   - 通过 `Model Alias Registry` 解析自然语言（`neon` → Antigravity / Gemini Neon，`astra` → Codex / GPT-6.3-Astra）；
   - 如果所指名模型对应的订阅账号未登录、额度耗尽或 Runner 不具备该 Harness，Lead **立即暂停并在主对话给出清晰引导**（一键登录或由用户明确指定替补模型），绝不悄悄换成别的模型敷衍执行。
3. **结构化 Review Gate 协议**：
   - Reviewer 节点强制使用结构化输出 Schema：`{ verdict: "PASS" | "CHANGES_REQUESTED", summary, findings: [{ severity: "P0"|"P1"|"P2", file, line, issue, suggestion }] }`；
   - 默认策略：存在任何 `P0` 或 `P1` 即判 `CHANGES_REQUESTED` 并自动打回给 Implementer Worker 修复；单 Feature 最多循环 `3` 轮（可配置），超限自动挂起请用户拍板，防止无限消耗订阅额度。
4. **独立可见、可随时干预的 Worker 会话（Orca-Style UX）**：
   - **主对话**：只呈现清晰、高信噪比的「协同总览卡片」（每个 Feature 的阶段流水线、当前运行 Worker、审查轮次与结论摘要），不被海量工具日志刷屏；
   - **右侧 Team 面板**：列出所有活跃与历史 Worker（带模型徽标与状态灯），点击即可进入该 Worker 的完整对话流与 Diff，用户可直接向单个 Worker 发送纠偏消息（`steer`）、暂停或丢弃其改动；
   - **协作预设模板**：提供快捷模板（`实现 + 跨模型审查`、`双模型方案竞写`、`前后端并行 + 统一验收`），支持用户一键保存自己的常用编排组合（如「Neon 写 + Astra 审」设为项目默认协作流）。

---

## 四、分阶段开发路线图（Phased Roadmap）

先完成 **Phase 0（双壳实机对比定选）**，随后按 **`v0.2.0`（底座 + 账号与热切换）→ `v0.3.0`（UI/动效 + 本地/中转 Landing + 导入 + 多 Agent 协同）** 两个主版本推进：

| 版本 | 阶段 | 核心交付内容 | 阶段验收标准（Definition of Done） |
| --- | --- | --- | --- |
| **前置门禁（已完成）** | **Phase 0 · 双壳实机对比** | 在 macOS（MBP）与 Windows（`Columbula`）上完成 **Electron `45.8.2` vs Tauri 2（`2.13.1`）** G1–G6 实机对称对比（[dual-shell-comparison.md](dual-shell-comparison.md)），按 ADR-002 D4 规则**定选 Electron `45.8.2`** | 已归档双机原始样本与全进程树内存明细；确认 `v0.2.0` 同步升级 Electron `45.8.2` + 6 项 Fuses + `wovra://` 协议；确定 CM6 10 MiB Diff 采用扁平索引检索 + 本地 PTY 收口 `wovrad`（`portable-pty`） |
| **`v0.2.0`** | **Phase 1 · 底座统一、壳层加固与多项目/多会话** | ① `wovrad` 接线统一 `WovraBridgeV2`（逐步淘汰 `m1.*` 调试路径）；② 升级桌面 Electron 至 `45.8.2` + 6 项 Fuses 加固 + `wovra://` 协议；③ 落地 `ProjectRegistry` 与多 `Session/Thread` 数据模型；④ 解除桌面 `SESSION="main"` 写死限制；⑤ 补齐桌面实时事件推送（替代纯轮询） | 桌面可添加/切换多个本地 Git 项目、每项目开多个并发对话；6 项 Fuses 与 `wovra://` 生效；刷新/重开窗口、关窗重启状态 100% 持久恢复 |
| **`v0.2.0`** | **Phase 2 · 三大订阅账号与模型/Harness 热切换** | ① `ProviderAuthManager`（Claude Code / Codex 探测 + OAuth 登录 + 宿主机刷新）；② 新增 `AntigravityAdapter`（`agy` CLI/SDK + Google 登录 + 白名单扩展 + 额度查询）；③ 动态 `Harness × Model × Effort` 目录与别名表；④ `HandoffContextPacket` 跨 Harness 无损上下文接力 | 账号中心一键登录 Claude Code / Codex / Antigravity 并显示额度；同一对话中从 Neon 热切至 Astra / Claude，新引擎无缝承接上下文与工作区变更 |
| **`v0.3.0`** | **Phase 3 · Cindy 风格桌面 UI 与动效系统** | ① 基于 Phase 0 定选外壳重构三段式简洁工作台（项目对话侧栏 + 富语义时间线 + 一体化悬浮 Composer + 右侧按需抽屉）；② 富 Markdown/代码高亮/折叠 Tool 过程/内联审批卡；③ 集成 CodeMirror 6 Diff 与 xterm.js 本地终端；④ 落地统一 Motion Token 与 6 类核心动效；⑤ 收纳设备/Fleet/记忆至设置中心 | 打开项目发一句话直接开始编码，零前置表单；所有交互过渡一致顺滑（支持 `reduce_motion`）；通过中文 IME（G1）与 10 MiB 大 Diff（G2）门禁 |
| **`v0.3.0`** | **Phase 4 · Landing 页、账号体系与本地 Home 中转** | ① 轻量账号与设备发现控制面；② 首版优先落地**本地/自有设备 Home + 零信任盲中继（`wovra-relay`）**（预留官方云端 Home 接口）；③ 落地 3 步 Landing 页面（登录或本地跳过 → 选自有设备 Home / 中继模式 → 打开/导入项目）；④ 同步适配 iOS 端账号发现与一键配对 | 新安装用户 2 分钟内完成登录与 Home/中继配置；跨网（Mac/PC ↔ iPhone 5G）免配 IP/VPN 自动连通；支持离线本地跳过登录 |
| **`v0.3.0`** | **Phase 5 · 多源历史导入引擎（`wovra-import`）** | ① 构建 `crates/wovra-import` 统一 IR 与幂等增量导入管道；② 落地 Claude Code、Codex、Lody、Cindy 四大只读适配器；③ 敏感凭据强制脱敏；④ 桌面可视化扫描/预览/勾选导入向导与导入后无缝续聊 | 可准确扫描本机 Claude Code / Codex / Lody / Cindy 项目与对话，预览勾选导入；重复导入零重复条目；导入后可直接选任意模型继续工作 |
| **`v0.3.0`** | **Phase 6 · 动态多 Agent 协同引擎（Orca/Lody 范式）** | ① 接入真实 LLM Lead 编排器与动态 Team 工具集；② 自然语言角色-模型别名解析与未登录拦截；③ Implementer 隔离 worktree + Reviewer 只读 Review Gate 修审闭环（上限护栏）；④ 主对话协同进度卡 + 右侧 Team 面板实时围观与 `steer` 干预 + 协作预设模板 | 输入「用 neon 实现 feature，每个 feature 完成后用 astra 审查」，系统自动分 feature 派发 Neon 实现、触发 Astra 只读审查与打回修复，通过后汇总 Diff 供一键合并 |

---

## 五、关键风险控制与待拍板决策

### 5.1 核心工程风险与对策
1. **第三方 CLI 协议与订阅接口演进风险**：Claude Code、Codex、`agy` CLI 均处于高频迭代期。对策：全部收敛在独立 Adapter 层（优先走标准 ACP / 官方 CLI 稳定子命令），提供能力探测与清晰版本提示，禁止写死脆弱的非公开内部抓包协议。
2. **外部软件导入 Schema 漂移风险**：Claude Code 与 Codex 的 JSONL 较为透明稳定；Cindy/Lody 随版本可能调整本地表结构。对策：导入器采用版本探针 + 宽松只读解析 + 字段映射预览，且始终支持「手动选取目录 / 导出包」，单条解析异常只跳过并报告而不中断整批导入。
3. **多 Agent 修审死循环与额度飙升风险**：跨模型互相挑刺容易无限来回消耗订阅额度。对策：硬编码单 Feature 最大修审轮次（默认 3 轮）、单次协作预算/时长软上限、超限自动挂起交用户裁决，且仅对 `P0/P1` 触发打回（`P2` 仅作建议记录）。
4. **安全红线不可因体验重构退化**：无论 UI 如何极简，始终坚持 ADR-002 底线——审批/设备身份/权限告警由 Host 固定绘制、高敏项目禁止订阅模式与 `BuddyPrivate` 混流、沙箱内零长期凭据与 `refresh_token`、主分支合并必须显式 CAS 确认。

### 5.2 已拍板决策记录（2026-12-29）

1. **中转模式**：已拍板——**先做本地 Home + 盲中继**（自有设备作 Home 配合零信任盲中继，官方云端托管 Home 仅保留协议扩展口）。
2. **桌面外壳**：已实测定选——完成 macOS + Windows 双机 G1–G6 对称实测（[dual-shell-comparison.md](dual-shell-comparison.md)），Tauri 2 在 Windows 上未通过 G6 内存门槛且启动较慢，按 ADR-002 D4 正式定选 **Electron `45.8.2`（6 项 Fuses + `wovra://` 协议）**，本地 PTY 收口至 `wovrad`（`portable-pty`），CM6 大 Diff 检索采用扁平索引方案。
3. **订阅模式安全粒度**：已拍板——普通个人项目默认启用**「顺滑订阅模式」**（会话级自动在场租约、锁屏自动断流），仅高敏项目强制 `BrokeredStrict` API Key 与逐任务审批。
4. **版本规划**：已拍板——Phase 1–2 合并为 **`v0.2.0`**，Phase 3–6 合并为 **`v0.3.0`**。
