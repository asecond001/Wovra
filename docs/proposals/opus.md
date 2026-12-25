# MultiAgent-ADE 架构提案（architect-opus）

- 状态：提案，待 Lead 和用户决策
- 日期：2026-12-25
- 作者：architect-opus，独立调研，未参考其他 Worker 的提案
- 暂用名：产品 `ADE`，本机守护进程 `aded`，共享内核 `ade-core`，同步中继 `ade-hub`

文中标记的含义：

| 标记 | 含义 |
| --- | --- |
| 【事实】 | 有一手来源，链接就在旁边。来源自己的测量会注明测量方和条件 |
| 【实测】 | 本次在本机跑出的数字 |
| 【推测】 | 由事实推出，尚无直接证据 |
| 【目标】 | 我们自己定的设计目标，还没有达成 |
| 【决策】 | 本提案的选择 |

---

## 0. 结论摘要

**一句话方案：** 每台机器上一个 Rust 守护进程独占本机数据和执行。桌面端用 Electron，iPhone 用原生 Swift，两端共用同一个 Rust 内核。每条数据流只有一个写入者，会话历史用“分段日志加窗口读取”，不把它放进通用 CRDT 文档。

| 主题 | 选择 | 最主要的理由 |
| --- | --- | --- |
| 桌面端 | Electron + React/TypeScript | 三个系统的渲染一致，内嵌浏览器、终端和插件面板都依赖它 |
| iOS | Swift，会话页用 UIKit，外围页用 SwiftUI | 长会话滚动和首帧必须由原生层掌控 |
| Core/Daemon | Rust，桌面和服务器跑 `aded`，iOS 经 UniFFI 内嵌 | 同步、加密、状态机只写一份 |
| 本地存储 | SQLite（WAL）加内容寻址文件库 | 按窗口读取的成本与会话总长基本无关 |
| 会话同步 | 单写者分段日志，按“块”补齐 | 避免长会话整份加载，断线后也不用重放每个 token |
| 设置类同步 | 每设备一条操作流，按字段合并 | 冲突少，规则可解释 |
| 协作文本 | Loro，只用于真正多人同时编辑的文档，后期引入 | 把 CRDT 用在它擅长的地方 |
| 传输 | 先用经 Hub 的 WebSocket，随后加 iroh 直连 | 先保证处处能用，再降低延迟 |
| Hub | 可自托管，只存密文、收件箱和推送 | 目标机器离线时，手机仍可阅读和派活 |
| Agent 接入 | ACP v1 为基线，v2 放在开关后；能力不足时用原生适配器 | 覆盖面广，又不受单一协议进度限制 |
| 重复派发 | 启动前先持久化“认领”，每次尝试（attempt）最多启动一次；只有声明可安全重试的任务才自动开新尝试 | 外部副作用无法靠重试变安全 |

**我认为最重要的三条判断：**

1. **“无感”来自本地已有数据，不来自更快的网络。** 首帧只读本地快照，网络只负责让它变新。
2. **历史与配置应该用不同的数据结构。** Lody 是最接近的参照物，它的公开记录显示，它正在给长历史增加一套专用存储（§1.2）。
3. **系统不能承诺“恰好执行一次”。** 正确做法是每次尝试最多启动一次，把结果不明的情况如实交给用户处理。

---

## 1. 调研结论与证据边界

### 1.1 Lody 是什么，哪些能确认

【事实】Lody 可以确定为 `lody.ai` 的产品，不存在同名歧义。它是一个管理 Claude Code、Codex 等 Agent 的跨设备工作区，支持派发到多台机器、手机跟进、实时活动和子会话协调（[官网](https://lody.ai/)，[仓库](https://github.com/LodyAI/Lody)）。

【事实】主仓库采用 Apache-2.0。iOS 客户端在单独仓库，README 标注 AGPL-3.0-only（[lody-ios](https://github.com/LodyAI/lody-ios)）。**因此 iOS 代码不能直接复制进来，除非我们接受 AGPL 义务。**

【事实】Lody 自己说明，它仍在向完整 local-first 过渡，跨设备协作依赖其托管同步服务（[README](https://github.com/LodyAI/Lody#beyond-conversations)，[开源公告](https://lody.ai/blog/lody-is-now-open-source/)，后者写于 2026-08-26）。

【事实】iOS 端是 UIKit 加 `UICollectionView`，本地用 SQLite 保存显示投影以加快冷启动；Loro/Flock 同步内核跑在一个离屏 WebView 里（[lody-ios README](https://github.com/LodyAI/lody-ios#readme)）。作者的说明是，官方 SDK 依赖无法打包进 React Native，所以才采用这个办法（[开发记录](https://innei.in/en/posts/tech/lody-ios-prototype-to-product)）。

**证据边界：**

- 我读的是公开仓库的设计笔记，没有安装、登录或在真机上测量 Lody。
- 下文引用的性能数字都来自 Lody 自己的合成基准，不代表它在 iPhone 上的实际体验。
- 设计笔记标为“已实现”，不等于线上版本默认启用。
- “近乎即时”是用户给出的体验目标。我把它拆成了 §3.8 的可测指标，没有把它当成 Lody 的官方承诺。

### 1.2 从 Lody 的公开工程记录中得到的教训

| 观察到的事实 | 对本方案的影响 |
| --- | --- |
| 长会话的通用 CRDT 打开成本很高。1 万条记录时，Loro 本地打开 1,629 ms，进程内存 1,930 MiB；专用的 Roost 存储为 183 ms 和 445 MiB。每格只有两次试验，内存含测试进程自身（[基准记录](https://github.com/LodyAI/Lody/blob/main/.agents/notes/implemented/architecture/2026-10-24-roost-position-paging.md)） | 会话历史从第一天起就按窗口存取 |
| 反过来，同一基准在 100 和 1,000 条时，Loro 读最旧一页更快；多数写入负载的总 CPU 也更低 | 专用日志不是处处更优，必须用自己的负载复测 |
| 截至所读版本，Roost 仍需开发者开关启用，Loro 是默认值（[开关说明](https://github.com/LodyAI/Lody/blob/main/.agents/notes/implemented/feature/2026-10-08-roost-history-feature-gate.md)） | 不直接依赖 Roost，只借鉴方向 |
| Roost 的 npm 包自称实验性，线格式和存储布局可能变化（[npm 登记信息](https://registry.npmjs.org/@loro-dev/roost)） | 同上 |
| 一次只改了头尾两处的同步批次，被当成整段变化，1,000 轮会话为一个 token 花掉约 1.2 秒主线程 CPU（[缺陷记录](https://github.com/LodyAI/Lody/blob/main/.agents/notes/implemented/bug-fix/2026-09-16-streaming-cost-scales-with-conversation-length.md)） | 变更通知必须携带精确的块 ID，不能用最小到最大的区间 |
| 2,000 轮缓存失去校验点后，整份恢复要 41 秒，改为只补变化后是 2.2 秒（模拟 250 ms RTT、2 Mbps）（[恢复记录](https://github.com/LodyAI/Lody/blob/main/.agents/notes/implemented/bug-fix/2026-10-21-roost-cache-recovery-network-cost.md)） | 缓存校验失败时只修最近窗口，不清空重下 |
| 两个副本各自推进队列，会产生重复的轮次 ID（[修复记录](https://github.com/LodyAI/Lody/blob/main/.agents/notes/implemented/bug-fix/2026-09-27-duplicate-turn-dispatch-repair.md)） | 队列只允许执行设备推进 |
| 连接断开时“没看到输出”不能证明 Agent 没收到输入（[幂等记录](https://github.com/LodyAI/Lody/blob/main/.agents/notes/implemented/bug-fix/2026-10-10-agent-message-idempotency.md)） | 断线后不自动重发，转为“结果待确认” |
| iroh 直连时，发送到开始处理的中位数为 112.5 ms，经其 Streams 回退为 733 ms；iOS 模拟器为 184 ms。真机和打洞成功率未测（[iroh 记录](https://github.com/LodyAI/Lody/blob/main/.agents/notes/implemented/architecture/2026-11-10-e2ee-iroh-transport.md)） | 直连值得做，但必须保留中继回退 |
| Lody 也在起草 Rust 守护进程规范，并有面向移动端的 UniFFI 绑定（[规范草案](https://github.com/LodyAI/Lody/blob/main/specs/rust-cli-daemon-architecture.md)，[绑定说明](https://github.com/LodyAI/Lody/blob/main/apps/cli-rs/crates/lody-mobile-uniffi/README.md)） | 与我们的核心选型方向一致，但草案不等于成功证明 |

### 1.3 Cindy 提供的产品参照

【事实】Cindy 是 Apache-2.0 开源项目，具备伙伴、Lead/Worker、独立 worktree、跨设备 Worker、插件和手机端（[README](https://github.com/makecindy/cindy#readme)）。对本方案有用的几点：

- 布局按 `panelKind` 识别面板，聊天主面板唯一且不可关闭；含网页的面板离开页面时只停放，不销毁（[架构不变量](https://github.com/makecindy/cindy/blob/main/docs/dev-rules/architecture-invariants.md)）。
- 伙伴属于账号，在所有设备可见，但只在一台主电脑上运行（[伙伴说明](https://github.com/makecindy/cindy/blob/main/apps/desktop/help-knowledge/teammates.md)）。
- Worker 可以读记忆，但不直接写长期记忆（[记忆说明](https://github.com/makecindy/cindy/blob/main/apps/desktop/help-knowledge/memory.md)）。
- 插件升级若没有新增权限则自动更新，有新增权限则保留旧版并等待确认（[插件说明](https://github.com/makecindy/cindy/blob/main/apps/desktop/help-knowledge/plugins.md)）。
- 一个设备的故障不得拆掉其他设备共用的连接（[远程适配规则](https://github.com/makecindy/cindy/blob/main/docs/dev-rules/remote-and-mobile-adaptation.md)）。

它的主进程与独立 Host 仍在迁移，文档为此维护了一套“不新增第二个写入方”的检查（同上，架构不变量）。【推测】这说明事后把核心从 Electron 主进程拆出来代价不小，所以我们应当从第一天就让守护进程独立。

### 1.4 为什么不直接 fork

| 方案 | 收益 | 代价 | 结论 |
| --- | --- | --- | --- |
| fork Cindy | 桌面体验和伙伴功能现成 | 仓库目录树约有 3.6 万个条目，要承担其历史兼容和仍在进行的 Host 迁移 | 不采用，借鉴交互和约束 |
| fork Lody | 同步和派发现成 | 数据面与 Loro Streams 深度绑定，iOS 端是 AGPL | 不采用，借鉴其经验 |
| 新建，选择性复用 | 数据模型和边界干净 | 初期功能少，需要自建同步层 | **采用** |

如果用户更看重尽快可用，而不是掌控数据模型，这个结论应当翻转。见 §8 的问题 1。

---

## 2. 总体技术选型

### 2.1 进程与分层

```mermaid
flowchart TB
  subgraph PC["Mac / Windows PC"]
    R["界面进程<br/>React，沙箱内"]
    M["Electron 主进程<br/>窗口与系统集成"]
    P["插件界面进程<br/>逐插件隔离"]
    D["aded 守护进程<br/>唯一写入者"]
    A["Agent 子进程<br/>ACP / 原生适配器"]
    DB[("SQLite + 文件库")]
    R <--> M
    P <--> M
    M <-->|本机套接字| D
    D --> A
    D --> DB
  end
```

```mermaid
flowchart TB
  subgraph IOS["iPhone"]
    UI["Swift 界面"]
    CORE["ade-core<br/>内嵌 Rust 库"]
    IDB[("SQLite 缓存<br/>+ 发件箱")]
    UI <-->|UniFFI| CORE
    CORE --> IDB
  end
  subgraph REMOTE["其他机器"]
    D2["aded<br/>PC / Mac / Linux 服务器"]
  end
  HUB["ade-hub<br/>密文暂存 · 收件箱 · 推送"]
  CORE <-->|iroh 直连| D2
  CORE <-->|WebSocket| HUB
  D2 <-->|WebSocket| HUB
  HUB -->|APNs| UI
```

**关键边界：**

| 组件 | 负责 | 明确不负责 |
| --- | --- | --- |
| `aded` | 会话、调度、权限判定、Agent 生命周期、worktree、同步 | 任何界面逻辑 |
| Electron 主进程 | 窗口、菜单、系统通知、插件视图容器、启动 `aded` | 业务状态，不直接打开数据库 |
| 界面进程 | 渲染和输入，只在内存中保留当前窗口 | Node 能力、凭证、文件系统 |
| `ade-core` | 纯状态机、合并规则、加密、协议、SQLite 访问 | 平台界面、直接启动进程（由 `aded` 提供） |
| `ade-hub` | 存密文、转发、在线状态、推送 | 解密内容、决定任务能否执行 |

关闭桌面窗口不会停止任务。`aded` 按用户登录启动：macOS 用 LaunchAgent，Linux 用 systemd 用户服务，Windows 用登录启动任务。这也意味着界面崩溃不影响 Agent。

桌面端永远只连接本机的 `aded`。查看远端会话时，由本机 `aded` 复制远端数据再提供给界面。这样桌面端和手机端走同一套“先读本地副本”的路径，只需测试一种一致性模型。

### 2.2 桌面端：Electron

【决策】采用 Electron，界面用 React 和 TypeScript，停靠布局用 [dockview](https://github.com/dockview/dockview)，编辑器用 Monaco，终端用 xterm.js。dockview 的许可证在 GitHub 元数据中未被识别，接入前需要人工核对。

| 方案 | 优点 | 主要问题 | 判断 |
| --- | --- | --- | --- |
| **Electron** | 自带同一版本 Chromium，每个窗口和网页内容有独立进程（[进程模型](https://www.electronjs.org/docs/latest/tutorial/process-model)） | 安装包和内存较大，需跟进安全更新 | **选用** |
| Tauri 2 | 体积小，后端就是 Rust | macOS 用 WKWebView，Linux 用 WebKitGTK，Windows 用 WebView2（[引擎差异](https://v2.tauri.app/reference/webview-versions/)）；官方也列出 Linux 图形兼容问题（[说明](https://v2.tauri.app/develop/debug/linux-graphics/)） | 备选 |
| Tauri 3 + CEF | 可能兼得 Rust 和一致的 Chromium | 截至 2026-12-13 仍是 alpha（[发布页](https://github.com/tauri-apps/tauri/releases)） | 稳定后重评 |
| SwiftUI + WinUI 两套原生 | 平台体验最好 | 插件、主题和面板要做两遍 | 不选 |

选择 Electron 的决定性原因是产品形态。ADE 要长期承载终端、diff、网页预览和第三方面板，这些功能都需要成熟且一致的网页引擎。由于业务全部在 `aded`，**将来更换桌面壳不需要改动核心**，这是对这个选择的主要保险。

安全基线：渲染进程启用沙箱和上下文隔离，不开放 Node；每个 IPC 入口校验来源和参数（[Electron 安全清单](https://www.electronjs.org/docs/latest/tutorial/security)）。

### 2.3 iOS：原生 Swift

【决策】会话时间线用 UIKit 的 `UICollectionView`，设置和表单用 SwiftUI，同步和存储用内嵌的 Rust 内核。最低系统版本暂定 iOS 18，待用户确认。

| 方案 | 优点 | 主要问题 | 判断 |
| --- | --- | --- | --- |
| **Swift + Rust 内核** | 首帧、排版和滚动可控，协议与 PC 共用 | 需要维护 FFI 和三种语言 | **选用** |
| React Native | 与桌面复用部分代码 | 流式长文本和复杂排版最终仍要写原生模块。Lody iOS 起步于 RN，后来改为纯 Swift 界面（[README](https://github.com/LodyAI/lody-ios#readme)） | 不选 |
| 纯 SwiftUI | 开发快 | 【推测】十万块级别的反向列表和锚点保持，控制力不够；需由 P0 验证 | 只用于外围 |
| WebView 壳 | 复用最多 | 首帧和后台恢复受网页进程影响，难达到目标 | 不选 |

**FFI 约束：** 不逐行跨边界调用。内核一次返回整页数据（约 60 块），变更以批次通知。

**数据库约束：** Swift 不自行打开内核的数据库。SQLite 官方指出，同一应用链接多份 SQLite 并访问同一文件，可能破坏数据库（[说明 §2.3](https://www.sqlite.org/howtocorrupt.html#multiple_copies_of_sqlite_linked_into_the_same_application)）。所有读写都经过 `ade-core`。

### 2.4 Core/Daemon：Rust

【决策】核心按依赖方向分四层：

```text
入口   aded 本机套接字 / CLI / MCP / UniFFI / 远端协议
运行时 进程监督、计时器、网络、文件（可以有副作用）
应用   命令与查询、权限判定（唯一入口）
内核   会话、派发、合并状态机（无 I/O、无时钟、无随机数）
```

内核是纯函数，输入“状态加事件”，输出“新状态加动作”。好处是可以用随机事件序列、任意断电点反复测试，这对 §6 的派发正确性很重要。

| 方案 | 主要问题 | 判断 |
| --- | --- | --- |
| Rust | 开发速度较慢，招聘面较窄 | **选用** |
| Node/TypeScript | 与桌面同语言，但无法自然内嵌到 iOS，同步与加密要写两遍 | 不选 |
| Go | 守护进程很好写，但 iOS 内嵌的运行时和绑定较重 | 不选 |
| Swift 核心 | Windows 和 Linux 服务器生态较弱 | 不选 |

协议用 Protobuf 定义，自动生成 Rust 和 TypeScript 代码，CI 用 [Buf 兼容性检查](https://buf.build/docs/breaking/overview)阻止破坏性改动。签名覆盖原始字节，接收方不重新序列化，避免各语言编码差异。

### 2.5 本地存储

【决策】SQLite WAL 存结构化数据，大对象按内容哈希存文件。

- WAL 允许读写并行，但所有进程必须在同一主机上，不能放在网络文件系统（[SQLite 文档](https://www.sqlite.org/wal.html)）。所以数据目录禁止放进网盘同步目录，启动时检测并警告。
- 超过 32 KiB 的工具输出、图片和补丁进入文件库，数据库只留头尾预览、大小和哈希。
- 全文搜索用 SQLite FTS5，索引异步更新，可随时重建。

【实测】为了检验“窗口读取与总长无关”，我在本机造了一条 10 万块的会话，数据库 189 MB：

| 操作 | 中位数 | 最大值 |
| --- | ---: | ---: |
| 新进程打开数据库并读最后 60 块 | 2.2 ms | 4.6 ms |
| 随机位置读 60 块 | 0.09 ms | 0.12 ms |
| 读最旧 60 块 | 0.12 ms | 0.14 ms |
| 一次流式提交（追加事件并更新尾块） | 0.019 ms | P99 为 0.048 ms |

条件：Apple M5 Pro，SQLite 3.54，Python 脚本，读取 20 次、写入 2,000 次，`synchronous=NORMAL`，数据多半已在系统缓存中。**它只说明表结构可行，不能代表 iPhone、加密、FFI 或排版后的性能。** iPhone 数据由 P0 验证。

持久性分级：普通流式文本用 `NORMAL`，断电可能丢失最后一小段，但不会损坏数据库。命令、审批、派发认领和副作用记录在另一个数据库中，用 `FULL` 提交后才允许继续。WAL 模式下跨附加库的事务对整体不保证原子性（[WAL 文档](https://www.sqlite.org/wal.html)），所以两库之间用幂等事件衔接，不假设能同时提交。

### 2.6 同步引擎选择

| 引擎 | 已核实的特点 | 不作为核心的原因 |
| --- | --- | --- |
| [PowerSync](https://docs.powersync.com/architecture/consistency.md) | 后端数据库是权威，客户端用 SQLite、检查点和上传队列，有 Swift SDK | 我们的权威是用户自己的多台机器，不是中心数据库 |
| [Electric](https://electric-sql.com/docs/intro) | Postgres 的读路径同步，写入由应用自己处理 | 同上，且仍需自建离线写 |
| [Zero](https://zero.rocicorp.dev/docs/when-to-use) | 官方明确：不是 local-first，不支持离线写，只有 TypeScript 客户端 | 三项都与需求冲突 |
| [Jazz](https://jazz.tools) | 关系数据、权限和实时查询，可选本地优先，客户端引擎为 Rust | 数据模型绑定较深，且我们需要按设备归属的执行权 |
| [Automerge](https://automerge.org/docs/hello/) | 成熟 CRDT，JS/Rust/Swift | 历史模型对高频流式日志偏重，需实测 |
| [Loro](https://github.com/loro-dev/loro) | CRDT，Rust/JS/Swift | 适合协作文档；长会话见 §1.2 的数据 |
| **自建单写者日志** | 规则简单，权威归属明确 | 要自己证明正确性，这是最大工程风险 |

【决策】自建的范围严格限定为“单写者日志加按字段合并”。不自创通用 CRDT。凡是出现多人同时编辑同一段文字的需求，一律交给 Loro。

选择自建的理由是：**Agent 会话天然只有一个事实来源，就是运行 Agent 的那台机器。** 为没有写冲突的数据支付通用合并的成本，不划算。

### 2.7 部署拓扑

| 拓扑 | 组成 | 能力 | 限制 |
| --- | --- | --- | --- |
| 单机 | 桌面端 + `aded` | 全部本地功能，无需账号 | 没有远程访问 |
| 个人多设备 | 若干 `aded` + iPhone + 托管 Hub | 离线阅读、收件箱、推送、远程派发 | 依赖 Hub 的可用性，但 Hub 看不到内容 |
| 完全自托管 | 自建 `ade-hub` 和 iroh relay | 数据路径自己控制 | iOS 推送仍需经过 APNs，见下 |
| 服务器节点 | Linux 上的无界面 `aded` | 长时间任务、CI 类工作 | 审批需转到其他设备 |

APNs 推送需要由持有应用推送凭证的一方发出。自托管用户若使用我们上架的 App，仍要经过官方推送网关。该网关只接收不透明的设备令牌和密文。用户也可以自行编译并使用自己的凭证。

---

## 3. Local-first 数据模型与同步

### 3.1 三条总规则

1. **每条流只有一个写入者。** 唯一例外是成员账本，它需要比较后追加（§6.2）。
2. **每个可变对象都有明确的归属者。** 其他设备通过命令请求修改，不直接改。
3. **界面显示的每种状态都要说明依据。** “已保存在手机”“对方已收到”“已开始执行”是三件不同的事。

### 3.2 数据归属与冲突策略

| 数据 | 归属者 | 其他设备如何修改 | 冲突处理 |
| --- | --- | --- | --- |
| 会话历史、轮次、工具调用 | 会话的执行设备（home） | 发送命令 | 无并发写。换设备时递增 epoch |
| 会话输入队列 | 执行设备 | 发送 `prompt.enqueue`、`queue.move` | 归属者按接收顺序落盘 |
| 任务与派发 | 协调设备 | 发送命令 | 状态机拒绝非法转换 |
| 审批 | 请求审批的设备 | 发送 `approval.decide` | 第一个有效决定生效，后到的返回“已处理” |
| 标题、置顶、归档、标签 | 各设备的操作流 | 直接写自己的流 | 按字段后写者胜，用混合逻辑时钟排序 |
| 已读位置 | 各设备的操作流 | 直接写 | 取最大值，只进不退 |
| 未发送草稿 | 起草设备 | 可接管到另一台设备 | 并发编辑保留两份，不静默覆盖 |
| 伙伴配置 | 各设备的操作流 | 直接写 | 普通字段后写者胜，长文本冲突时保留两版 |
| 记忆条目 | 记忆存储 | 提议或带版本修改 | 比较版本，冲突时两版并存待选 |
| 协作文档（后期） | 共享 | 直接编辑 | Loro 合并 |
| 权限与设备成员 | 成员账本 | 管理设备签名 | 比较后追加，冲突即失败重试 |
| 工作区文件 | 文件所在设备 | 经 Agent 或 Git | 交给 Git，不做文件同步 |

混合逻辑时钟只用于排序低风险字段。它不参与权限、租约或派发判断，因为设备时间可能不准。时钟明显超前的写入仍按原值排序，否则各端会得出不同结果；同时提示检查设备时间。之后任何设备修改同一字段时，逻辑计数会超过已见到的值，所以它不会被永久压住。

### 3.3 会话的存储结构

```sql
-- 事实：仅归属者追加
CREATE TABLE session_event (
  session_id BLOB, epoch INT, seq INT,
  kind INT, turn_id BLOB, block_id BLOB,
  payload BLOB, created_hlc INT,
  PRIMARY KEY (session_id, epoch, seq)
) WITHOUT ROWID;

-- 投影：界面实际读取的窗口
CREATE TABLE session_block (
  session_id BLOB, ord INT,            -- 稳定顺序
  block_id BLOB, turn_id BLOB, kind INT,
  rev INT, last_epoch INT, last_seq INT,
  sealed INT, text_bytes INT,
  body BLOB, blob_hash BLOB,           -- 二者取一
  PRIMARY KEY (session_id, ord)
) WITHOUT ROWID;
CREATE INDEX block_changes
  ON session_block(session_id, last_epoch, last_seq);

-- 目录：正文未下载时也能搭出页面骨架
CREATE TABLE session_outline (
  session_id BLOB, ord INT, block_id BLOB,
  kind INT, byte_len INT, line_hint INT,
  cached INT, segment_id BLOB,
  PRIMARY KEY (session_id, ord)
) WITHOUT ROWID;
```

块是显示、同步和缓存的共同单位。一段文字、一次工具调用、一个计划、一张差异卡都是块。单块正文超过约 16 KiB 时，投影层按段落或代码行切成多个显示块，使任何一格的排版成本有上限。

归属者定期把已完成的块打成**段**：约 256 KiB，带前一段的哈希和设备签名。段是跨设备传输和 Hub 暂存的单位。会话历史压缩只删除“已封存块的流式中间事件”，不会删除最终内容。

### 3.4 流式增量

```mermaid
sequenceDiagram
  participant A as Agent
  participant D as aded（归属者）
  participant H as Hub
  participant P as iPhone
  A->>D: 文本片段
  D->>D: 约 50 ms 合并并落盘
  D-->>P: 直连：block.append
  D-->>H: 密文尾部帧
  H-->>P: 无直连时转发
  A->>D: 本段结束
  D->>D: 封存块，计算哈希
  D-->>P: block.sealed
```

增量消息包含块 ID、起始字节偏移和内容：

```json
{
  "type": "block.append",
  "session": "ses_01", "epoch": 3, "seq": 9182,
  "block": "blk_7f", "base_offset": 4096,
  "text": "下一段内容"
}
```

接收规则：

- `base_offset` 等于本地长度时追加。
- 小于本地长度时，核对重叠部分，一致则去重。
- 大于本地长度时，只请求缺失的字节范围，不重拉整个会话。
- 封存时核对哈希，不一致则重取这一块。
- 界面通知携带**精确的块 ID 集合**，禁止合并成区间。

本地按约 50 ms 合并落盘。远端按网络状况在 50 至 250 ms 之间调节，后台设备停止逐段推送。

### 3.5 断线补齐

客户端为每个会话保存 `{epoch, seq}` 游标，重连时把所有关注会话的游标放进一个请求：

```json
{
  "type": "sync.catchup",
  "cursors": [
    {"session": "ses_01", "epoch": 3, "seq": 9000, "priority": "visible"},
    {"session": "ses_02", "epoch": 1, "seq": 210, "priority": "recent"}
  ],
  "budget_bytes": 262144
}
```

归属者返回“自该游标以来变化过的块的最终状态”，而不是期间的每个事件。例如断线期间生成了 2 万个 token，手机只收到这几个块的当前内容。

| 情况 | 处理 |
| --- | --- |
| 游标有效 | 返回变化的块，先返回可见会话 |
| 归属者离线 | 从 Hub 取密文段和尾部帧，界面标出数据截止时间 |
| 游标早于压缩边界 | 返回最近窗口和目录，旧正文滚动到时再取 |
| epoch 已变化 | 先取交接记录，确认切换点再继续 |
| 本地校验失败 | 只替换最近窗口；保留旧缓存但标记待核对 |
| 同一位置出现不同哈希 | 停止合并该会话并报告，不自行选边 |

新内容提交到本地数据库后，游标才前移，两者在同一事务中完成。

### 3.6 离线写入

所有写操作先进本机发件箱，再改界面，再发送。以手机发送消息为例：

```text
本机已存 → 中继已存 → 执行设备已收 → 已接受 / 已拒绝 / 已过期
                                    ↓
                               Agent 开始处理
```

- 每条命令带客户端生成的 `command_id` 和内容摘要。重试沿用同一 ID。
- 执行设备以该 ID 去重。相同 ID 但内容不同，直接拒绝。
- 去重 ID 长期保留，只清除正文。Lody 曾因过期清理 ID 而允许旧请求再次被接受（[记录](https://github.com/LodyAI/Lody/blob/main/.agents/notes/implemented/bug-fix/2026-10-10-agent-message-idempotency.md)）。
- 离线时允许：读缓存、写草稿、排队发送、创建任务、改设置。
- 离线时不假装成功：审批、停止任务、修改设备权限。界面显示“待送达”，并说明远端可能仍在运行。
- 停止和审批命令可带有效期。过期后需要用户重新确认，避免几小时后突然生效。

### 3.7 iOS 无感体验的具体实现

#### 冷启动

```mermaid
sequenceDiagram
  participant U as 用户
  participant S as Swift 界面
  participant F as 启动快照文件
  participant C as ade-core
  participant N as 网络
  U->>S: 点击图标
  S->>F: 读取快照（≤256 KiB）
  F-->>S: 会话列表 + 上次会话尾部
  S-->>U: 首帧即为真实内容
  S->>C: 后台打开数据库
  C-->>S: 接管并校正差异
  C->>N: 建连，发送游标
  N-->>S: 就地更新，不整页刷新
```

启动快照包含前 30 条会话、上次打开会话的可见块、阅读锚点和已测高度。它在进入后台时写入，并采用先写临时文件再替换的方式。快照损坏或版本不符时直接走数据库路径。快照使用 iOS 数据保护，锁定的工作区不写正文。

数据库迁移不得阻塞首帧。需要较长迁移时，先显示快照，再在后台迁移，此时输入框仍可写草稿。

#### 长会话滚动

- 只保留可见区前后各约 3 屏的块，按 `ord` 分页，不用 `OFFSET`。
- 高度缓存的键是“块 ID、版本、宽度、字体设置”。没有缓存时，用目录中的字数和行数估算。
- Markdown 解析、代码高亮和文字测量在后台完成，主线程只应用结果。
- 上方插入内容时锁定首个可见块的像素位置，避免跳动。
- 用户向上滚动后停止自动跟随，只显示“有新内容”。
- 流式更新只重排最后一块，每个屏幕刷新周期最多提交一次。
- 预取不能替代兜底。Apple 说明，预取方法不保证为每个单元格调用（[文档](https://developer.apple.com/documentation/uikit/uicollectionviewdatasourceprefetching)）。

#### 切换会话

- 内存中保留最近 5 个会话的已排版窗口，收到内存警告时释放。
- 列表中按下会话行时就开始读数据库，抬手时通常已经就绪。
- 恢复到上次阅读位置，而不是一律跳到底部。
- 切走会话只降低其同步优先级，不取消正在保存的数据。

#### 缓存未命中

1. 100 ms 内显示标题、状态和由目录生成的骨架。
2. 先取可见区，再取前后一屏，其余等待滚动。
3. 大型工具输出先显示头尾各 2 KiB，点开后再取全文。
4. 归属者和 Hub 都不可用时，明确显示“这部分尚未下载，Mac 目前离线”，不显示无限加载。

预取顺序是：正在看、置顶、运行中或未读、最近打开。自动预取限制为 20 个会话，每个最近 60 块。蜂窝网络的低数据模式下只取可见内容。文本缓存默认上限 500 MiB，大文件另设 1 GiB，按最近使用淘汰。用户可以把会话设为“始终离线可用”。

#### iOS 后台限制

以下是平台边界，不是我们能优化掉的问题：

| 能力 | 【事实】限制 | 本方案的使用方式 |
| --- | --- | --- |
| 后台静默推送 | 低优先级，不保证送达，每小时不应超过两三条（[Apple](https://developer.apple.com/documentation/usernotifications/pushing-background-updates-to-your-app)） | 只作机会性预取 |
| 普通推送 | 载荷上限 4 KiB（[Apple](https://developer.apple.com/documentation/usernotifications/generating-a-remote-notification)） | 完成、失败、等待审批时发送 |
| 通知扩展 | 最多 30 秒处理时间（[Apple](https://developer.apple.com/documentation/usernotifications/unnotificationserviceextension/didreceive(_:withcontenthandler:))） | 解密通知，尽力取回尾部内容 |
| 实时活动 | 有推送预算，低优先级更新不计入预算（[Apple](https://developer.apple.com/documentation/activitykit/starting-and-updating-live-activities-with-activitykit-push-notifications)） | 只显示阶段和耗时，不逐字更新 |
| 退到后台 | 系统很快挂起应用，可申请少量额外时间（[Apple](https://developer.apple.com/documentation/uikit/extending-your-app-s-background-execution-time)） | 完成发件箱落盘和一次发送 |
| 持续后台任务 | 会显示实时活动，且可能被系统终止（[Apple](https://developer.apple.com/documentation/backgroundtasks/bgcontinuedprocessingtask)） | 只用于用户发起的大文件传输 |

因此，**不承诺 iPhone 在后台持续同步**。我们承诺的是：回到前台时先立即显示本地内容，随后快速追平。

实现上还有一处陷阱。应用挂起时若持有共享容器中的文件锁或数据库锁，会被系统终止（`0xDEAD10CC`，见 [GRDB 说明](https://github.com/groue/GRDB.swift/blob/master/GRDB/Documentation.docc/DatabaseSharing.md)）。所以主数据库放在应用私有目录；通知扩展只向共享目录写独立的小文件，由主应用稍后导入。

#### 弱网

- 连接恢复后用一个请求携带所有游标，减少往返次数。
- 控制消息、可见内容、预取、大文件走不同优先级，大文件不能阻塞审批。
- 直连与 Hub 并行竞速，任一路径可用就开始。同一数据从两路到达时按 `seq` 去重。
- 网络恢复后由系统网络事件触发重连，失败时退避并加随机抖动。
- 界面不因短暂断线闪烁。断线超过 3 秒才显示提示。

### 3.8 性能目标与测试方法

以下全部是【目标】，尚未达成。Release 构建，设备暂定为最低支持机型和当年主流机型各一台。

| 指标 | P50 | P95 | 测量口径 |
| --- | ---: | ---: | --- |
| 冷启动到真实内容 | 400 ms | 800 ms | 点击图标到首个真实内容帧，不算骨架 |
| 热恢复到可操作 | 50 ms | 100 ms | 场景激活到首次响应触摸 |
| 打开已缓存会话 | 50 ms | 100 ms | 抬手到首个内容帧 |
| 未缓存会话，良好网络 | 300 ms | 700 ms | RTT 50 ms，连接已建立 |
| 未缓存会话，弱网 | 700 ms | 1.5 s | RTT 250 ms，2 Mbps，丢包 1% |
| 滚动卡顿率 | — | ≤5 ms/s | 10 万块混合会话，连续滚动 60 秒 |
| 点发送到本地气泡 | 30 ms | 50 ms | 已写入发件箱 |
| 远端输出到手机显示 | 250 ms | 600 ms | `aded` 收到片段到屏幕帧，RTT 50 ms |
| 回前台到追平可见会话 | 600 ms | 1.5 s | 良好网络，中断 10 分钟 |
| 10 万块会话的内存 | — | ≤200 MiB | 打开并随机滚动 5 分钟 |

卡顿率参照 Apple 的口径：10 ms/s 及以下为良好（[文档](https://developer.apple.com/documentation/xcode/understanding-hitches-in-your-app)）。我们取更严格的一半。

**测试方法：**

1. **固定数据集。** 小型 200 块；大型 1 万轮、10 万块；极端型含 5 MiB 工具输出、长表格、中日韩和表情混排。由固定种子生成并入库。
2. **真机自动化。** 用 `XCTApplicationLaunchMetric` 和 `XCTHitchMetric` 每日运行。每项冷启动至少 50 次，报告原始样本。
3. **端到端打点。** 使用同一 trace ID 记录片段接收、落盘、发送、手机收到、上屏。跨设备时间用往返法估算误差，并把误差一并报告。
4. **网络矩阵。** 良好、250 ms/2 Mbps、丢包 5%、Wi-Fi 切蜂窝、飞行模式往返。
5. **一致性测试。** 随机打乱、重复、丢弃消息，并在任意提交点杀进程。最终手机各块哈希必须等于归属者。
6. **回归门槛。** P95 比基线差 10% 且连续两次复现，即阻止合并。

---

## 4. PC 主题、布局、面板与插件

### 4.1 主题

主题采用三层变量：

```text
基础值  color.blue.500、space.3、radius.md
语义值  surface.panel、text.muted、status.running
组件值  chat.bubble.user.background、terminal.cursor
```

插件和主题主要依赖语义值，组件值作为少量精调入口。一个主题包可包含明暗两套颜色、字体、密度、圆角、动效、图标、壁纸和高亮配色。

- 主题默认是纯数据，不含脚本。
- 高级 CSS 属于单独的“高级主题”权限，限制在固定的级联层内，**不保证跨主版本兼容**。
- 应用前检查对比度。不达标可以使用，但会明确提示。
- 提供 VS Code 颜色主题导入，无法映射的项目列给用户看。
- 启动时按住快捷键可进入安全模式，恢复默认主题和布局。

### 4.2 布局与面板

布局是一棵可序列化的树：

```json
{
  "schema": 1,
  "root": {
    "split": "horizontal",
    "children": [
      {"size": 260, "panel": "core.sidebar"},
      {"flex": 1, "panel": "core.chat"},
      {"size": 420, "tabs": ["core.diff", "core.terminal", "acme.board/main"]}
    ]
  },
  "hidden": ["core.usage"]
}
```

规则：

- 聊天、diff、终端、文件、浏览器、团队、任务板都是面板，内置面板与插件面板使用同一套注册接口。
- 支持拆分、标签、浮动窗口、停靠和命名布局，例如“专注”“评审”“多 Agent 总览”。
- 布局按设备和显示器组合保存，默认不同步。可以手动导出或复制到另一台电脑。
- 插件缺失时保留占位和原位置，重新安装后恢复。
- 含终端或网页的面板隐藏时停放而不销毁，超出资源上限时才休眠。
- 核心聊天面板可移动、可缩小，但不能被插件替换为无法识别来源的审批界面。

审批弹窗、权限说明、设备身份和删除确认始终由主程序绘制。插件不能覆盖或模仿这些受信任区域。

### 4.3 插件分级

【事实】VS Code 官方说明，其扩展宿主拥有与 VS Code 本身相同的权限（[文档](https://code.visualstudio.com/docs/configure/extensions/extension-runtime-security)）。ADE 掌握代码、凭证和远端机器，不能照搬这种默认信任。

| 级别 | 形式 | 运行位置 | 默认权限 |
| --- | --- | --- | --- |
| L0 声明式 | 主题、布局、命令、快捷键、提示词模板 | 不执行代码 | 无 |
| L1 界面插件 | HTML/JS 面板 | 独立来源的沙箱视图，逐插件隔离 | 只能通过消息通道调用已授权 API |
| L2 逻辑插件 | WebAssembly 组件 | `aded` 管理的独立进程 | 无文件、无网络，逐项授予 |
| L3 本机程序 | MCP 服务、ACP Agent、命令行工具 | 普通子进程 | **等同运行一个本机程序**，安装时明确告知 |

L2 采用 [WebAssembly 组件模型](https://component-model.bytecodealliance.org/)和 Wasmtime。Wasmtime 以隔离执行不可信代码为主要目标（[安全说明](https://docs.wasmtime.dev/security.html)），并支持中断执行（[说明](https://docs.wasmtime.dev/examples-interrupting-wasm.html)）。插件宿主仍放在独立进程，并设置内存、时间和调用频率上限。

不提供“在主界面注入任意 JavaScript”的能力。它最灵活，但会让安全边界和升级兼容同时失效。

### 4.4 插件清单与 API

```json
{
  "id": "acme.board",
  "version": "1.4.0",
  "api": ">=1.2 <2",
  "contributes": {
    "panels": [{"id": "main", "title": "看板", "entry": "ui/index.html"}],
    "commands": [{"id": "board.open", "title": "打开看板"}]
  },
  "logic": {"component": "logic.wasm"},
  "permissions": {
    "tasks.read": {"scope": "project"},
    "network": {"hosts": ["api.acme.example"]},
    "secrets": ["acme-token"]
  }
}
```

首批 API 包括：任务和会话的只读查询、创建任务草稿、命令注册、面板状态、受控网络请求、插件私有存储、主题变量。写文件、执行命令和发送消息都需要单独授权，并经过与 Agent 相同的权限判定。

插件只拿到凭证句柄。真正的密钥由主程序在发出请求时注入，且只能发往清单声明的主机。

### 4.5 兼容性与故障隔离

- API 使用语义化版本。主版本内只增加，不改含义。至少同时支持当前和上一主版本。
- 实验 API 单独命名，未显式开启不可用。
- 未知清单字段保留并忽略，未知**权限**则拒绝启用。
- 更新不增加权限时可自动安装。增加权限时，旧版继续运行，等待用户确认。
- 数据迁移前保存副本，新版启动失败时可回退代码和数据。
- 插件 10 分钟内崩溃 3 次即停用，其他插件和会话不受影响。
- CI 为每个公开 API 保留旧插件样例，发布前必须全部通过。

iOS 的边界不同。App Store 规则限制下载会改变应用功能的代码，同时对 HTML5 小程序和插件有单独条款（[审核指南 2.5.2 与 4.7](https://developer.apple.com/app-store/review/guidelines/)）。首版 iOS 只支持主题变量和由插件数据生成的标准卡片，不运行插件代码。

---

## 5. Buddy、Persona、Memory 与多 Worker

### 5.1 概念区分

| 概念 | 是什么 | 生命周期 |
| --- | --- | --- |
| Buddy | 用户长期相处的伙伴，有身份、记忆和连续对话 | 长期，直到用户删除 |
| Persona | 语气、职责、模型偏好和默认工具的版本化配置 | 可复用，可被多个 Buddy 或 Worker 引用 |
| Memory | 带来源、作用域和版本的事实或偏好 | 按策略保留 |
| Worker | 为一次任务创建的执行者 | 任务结束即归档 |
| Lead | 一个团队运行中的协调角色 | 与该次团队运行相同 |
| Agent 引擎 | Claude Code、Codex 等实际执行程序 | 可替换 |

**人格不等于权限。** Persona 写着“你是运维专家”，不会带来任何服务器权限。授权单独保存，单独显示。

Buddy 有一台主设备，避免两台机器同时以同一身份行动。其他设备可以看到它并发消息。主设备离线时，消息排队，或由用户把它迁移到另一台机器。

### 5.2 记忆作用域

| 作用域 | 示例 | 谁能读 | 谁能写 |
| --- | --- | --- | --- |
| 用户 | “回答用中文” | 获准的 Buddy 和会话 | 用户；Agent 按设置写入或提议 |
| 项目 | “发布前要跑某套测试” | 该项目的会话 | 项目参与者按权限 |
| Buddy 私有 | 与某伙伴的共同经历 | 该 Buddy、用户 | 该 Buddy、用户 |
| 任务 | 中间结论和工作笔记 | 该任务的参与者 | 该任务的参与者 |

默认不能跨作用域扩散。把任务笔记提升为项目记忆，或把项目内容提升为用户记忆，都需要新的写入动作。

```json
{
  "id": "mem_01",
  "scope": {"kind": "project", "id": "prj_9"},
  "text": "发布前需要运行 smoke 测试",
  "source": {"session": "ses_01", "block": "blk_7f"},
  "trust": "agent_inferred",
  "version": 4,
  "expires_at": null,
  "status": "active"
}
```

生命周期为 `提议 → 生效 → 被替代 / 过期 → 删除`：

- 用户明确说“记住”时直接写入。Agent 自行推断的内容默认进入待确认列表。
- 来自网页、邮件或第三方仓库的内容标为不可信，不能自动成为长期记忆。这样可以减少提示词注入的长期影响。
- 每次运行只带入检索到的相关条目，并记录实际使用了哪些。
- 删除会清除正文、索引和缓存，并同步删除标记。已经发给模型服务商的内容无法收回，界面需如实说明。
- 密钥检测命中时拒绝写入。

### 5.3 授权模型

每次操作的有效权限取以下各项的**交集**：

```text
用户授权 ∩ 设备策略 ∩ 项目策略 ∩ Buddy/Worker 授权 ∩ 本任务授权 ∩ 引擎能力
```

- 子 Worker 的权限不能超过创建者，也不能自行扩大。
- 审批绑定到具体动作：命令、目录、目标、内容摘要和有效期。内容改变后，原批准失效。
- 授权可选“仅此一次”“本任务”“本项目”。涉及发布、付款、删除远端数据时，不提供永久批准。
- “完全访问”只对一台设备上的一个项目生效，不随会话迁移。

需要诚实说明的是，如果 Agent 能运行任意 shell，仅靠工具级审批挡不住全部行为。高隔离任务必须使用操作系统沙箱、容器或独立虚拟机，并限制网络和凭证。首版提供两档：“受信任，本机直接运行”和“隔离，容器或受限账户”。界面不把第一档描述成沙箱。

### 5.4 多 Worker 编排

```mermaid
flowchart LR
  G["目标与验收标准"] --> L["Lead 拆分任务图"]
  L --> W1["Worker A<br/>独立 worktree"]
  L --> W2["Worker B<br/>独立 worktree"]
  W1 --> Q["合并队列"]
  W2 --> Q
  Q --> V["自动检查 + 独立评审"]
  V -->|通过| U["用户确认合入"]
  V -->|不通过| L
```

任务图由 `aded` 持久化和推进，不依赖 Lead 的对话上下文。Lead 崩溃、更换模型或上下文压缩后，仍能从任务状态继续。

每个子任务必须包含：目标、非目标、输入、允许修改的范围、验收命令、预算和交付物。缺少验收标准时只能创建为草稿。

默认限制：

| 限制 | 默认值 |
| --- | --- |
| 同时运行的 Worker | 每机按 CPU 和内存计算，初始上限 4 |
| 派生深度 | 2 层 |
| 单次目标自动创建的任务总数 | 20 |
| 失败自动重试 | 1 次，且仅限可安全重试的任务 |
| 费用或额度 | 用户设定，到 80% 提醒，到 100% 暂停新任务 |

### 5.5 上下文隔离

Worker 不继承 Lead 的完整对话。每次派发生成一个固定的**上下文包**：

```json
{
  "task": "tsk_12",
  "instructions": "sha256:…",
  "base_commit": "4f2c…",
  "files": ["src/sync/**"],
  "memories": [{"id": "mem_01", "version": 4}],
  "upstream_results": ["art_55"],
  "permissions": "grant_88",
  "digest": "sha256:…"
}
```

它带来三个好处：可以审查 Worker 看到了什么；失败后可用相同输入重跑；不会把 Lead 对话中的无关隐私一并送出。

Worker 之间通过结构化消息通信，包括问题、发现、交付和阻塞。消息标明发送者，并作为**数据**交给对方，不具有用户指令的权威。为避免互相唤醒的死循环，一条用户消息引发的派生链有长度上限。

### 5.6 协作冲突

1. 有写操作的 Worker 默认使用独立的 [Git worktree](https://git-scm.com/docs/git-worktree)。只读任务可以共享目录。
2. 派发前声明预计修改范围。重叠时 Lead 可以改为串行，或接受后续合并成本。这只是提醒，不当作可靠的锁。
3. worktree 只隔离文件，不隔离端口、数据库和全局缓存。每个 Worker 另分配端口段、临时目录和测试数据库名。
4. 合并队列一次处理一个结果：更新到最新基线、运行检查、再进入下一项。
5. 文本冲突由新的集成任务处理。集成者能看到双方目标和测试，不得简单选择一方。
6. 没有文本冲突也可能有语义冲突，因此合并后的组合结果必须重新运行检查。
7. 默认由用户确认合入主分支和推送。

### 5.7 接入 Agent 引擎

【事实】ACP 的 `session/resume` 已稳定（[公告](https://agentclientprotocol.com/announcements/session-resume-stabilized)）。v2 于 2026-11-20 进入 Preview，加入 `idempotencyKey`、后台工作和重放完成标记，但官方说明尚未冻结（[公告](https://agentclientprotocol.com/announcements/acp-v2-preview)）。远程 HTTP/WebSocket 传输仍有单独的提案文档（[RFD](https://agentclientprotocol.com/rfds/streamable-http-websocket-transport)）。

【决策】

- 本机用 ACP v1 over stdio 为基线，v2 放在能力协商和开关后。
- **设备之间不直接传 ACP，使用 ADE 自己的协议。** ACP 解决“客户端与 Agent 如何对话”，不负责离线收件箱、设备授权、任务派发和代码交接。
- Claude、Codex 若有 ACP 未覆盖的必要能力，用原生适配器补齐，但统一转换成 ADE 事件。
- MCP 用于工具接入。A2A 作为未来与外部 Agent 互通的网关。

不能依赖引擎自己的历史作为唯一来源。例如 Codex app-server 明确说明运行中线程的重放是尽力而为（[README](https://github.com/openai/codex/blob/main/codex-rs/app-server/README.md)）。ADE 必须边收边存。

---

## 6. 多设备：发现、连接、派发与交接

### 6.1 身份

每台设备首次启动时生成三把用途分开的密钥：

| 密钥 | 用途 |
| --- | --- |
| 设备签名密钥 | 签署命令、日志段和回执 |
| 设备加密密钥 | 接收工作区密钥 |
| 传输密钥 | 作为 iroh 的端点身份 |

【决策】传输身份不等于业务授权。即使连接来自已知设备，每条命令仍需验证签名和当前权限。

iOS 的 Secure Enclave 支持 P-256（[Apple](https://developer.apple.com/documentation/cryptokit/secureenclave/p256)），因此设备签名密钥采用 P-256。传输密钥为 Ed25519，存入钥匙串，由系统数据保护。服务器没有硬件密钥时，使用仅服务账户可读的文件，并在设备列表中标出保护级别。

账号只用于找回工作区名单、计费和推送路由。**登录账号本身不能解密内容，也不能控制机器**，新设备还必须由已有设备批准。

### 6.2 配对与成员账本

工作区维护一份签名账本，记录设备加入、角色、授权范围和撤销。每条记录包含上一条的哈希。新增记录采用比较后追加：若已有别的管理设备先写入，则重新读取后再试。

```mermaid
sequenceDiagram
  participant N as 新设备
  participant O as 已信任设备
  participant H as Hub
  O->>O: 生成一次性配对密钥
  O-->>N: 二维码（配对 ID + 密钥 + 工作区指纹）
  N->>H: 加密的设备公钥与能力
  H->>O: 转发
  O->>O: 两端显示同一短码，用户核对
  O->>H: 签名：加入设备 + 角色
  O->>N: 用新设备公钥加密的工作区密钥
  N->>N: 验证账本，完成加入
```

- 配对密钥一次有效，5 分钟过期。
- 服务器用 `ade enroll` 和一次性令牌加入，仍需在已有设备上批准。
- 如果所有设备都丢失，只能用用户保存的恢复码找回。Hub 无法代为恢复。

角色分为：管理设备、可执行、可控制、只读。“能控制别人”和“允许被控制”是两个独立开关。iPhone 默认只有控制权，没有执行能力。

### 6.3 发现与连接

连接按以下顺序并行尝试，先通者先用：

1. 已有连接。
2. 局域网发现，或曾经成功的地址。
3. iroh 打洞直连。
4. iroh relay。
5. Hub WebSocket 与收件箱。

【事实】iroh 1.0 于 2026-06-15 发布，承诺 1.x 线协议稳定，并提供 Swift 等绑定（[公告](https://www.iroh.computer/blog/v1)）。官方称约九成网络条件可直连，其余经 relay 转发，relay 看不到明文；公共 relay 有限速且无可用性保证，不建议用于生产（[文档](https://docs.iroh.computer/concepts/relays)）。九成是供应方数字，我们需要自己测量。

使用 iroh 时的注意事项：

- 生产环境使用自建或付费 relay，不依赖公共 relay。
- Lody 记录，iroh-ffi 移动绑定默认启用的端口映射会触发 iOS 局域网权限提示，且有一项特性涉及 Apple 私有 API（[记录](https://github.com/LodyAI/Lody/blob/main/.agents/notes/implemented/architecture/2026-11-10-e2ee-iroh-transport.md)）。那是较早版本的结论，最新的 iroh-ffi 2.0 是否仍如此，我没有验证。我们在 `ade-core` 中直接编译 iroh 并控制特性，同时在 P0 检查。
- 访问局域网地址需要用户授权，使用组播还需要专门的权限声明（[TN3179](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy)）。所以 iPhone 首次使用时不主动扫描局域网。用户点“查找附近设备”时才请求。被拒绝时仍可走中继。
- 传输层做成接口。若 iroh 在 iOS 上不合格，回退到 WebSocket，不影响上层协议。

| 替代方案 | 不作为默认的原因 |
| --- | --- |
| Tailscale 等 VPN | 体验依赖用户另装和登录；已有用户可直接把它当作可达网络使用 |
| WebRTC 数据通道 | 可用，但需自建信令和 TURN，守护进程端更重 |
| SSH | 很适合服务器，但手机体验、离线和细粒度授权不足；作为安装和救援通道保留 |
| 只用 Hub | 最简单，但延迟和大文件流量更高；作为首个版本和永久回退 |

### 6.4 加密与撤销

- 内容用工作区密钥派生的会话密钥加密。工作区密钥用 HPKE（[RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)）分别封给每台设备。
- Hub 能看到设备 ID、流 ID、大小和时间，看不到标题、正文、文件名和提示词。
- 只读设备有解密能力，但其签名不能通过控制命令的授权检查。

撤销一台设备时：

1. 管理设备写入撤销记录，Hub 立即断开它并停止投递。
2. 轮换工作区密钥，新内容不再封给被撤销的设备。
3. 在线设备收到后，立即拒绝它的命令，并终止它持有的审批权。
4. 若它是执行设备，未完成任务标为“执行设备已撤销”，由用户决定是否改派。

**撤销的边界必须向用户说明：** 它不能抹掉对方已经下载的内容。长期离线的执行设备在得知撤销之前，也可能继续本地任务。远端凭证应同时在对应服务上吊销。

为了缩小延迟窗口，涉及发布和远端删除的命令要求执行设备先确认账本是最新的。无法确认则等待，不降级放行。

### 6.5 状态同步与能力路由

在线状态是短期提示，30 秒刷新，90 秒无消息显示“可能离线”。它不能证明任务已停止。

设备发布能力快照：

```json
{
  "device": "dev_mac",
  "observed_at": "2026-12-25T10:00:00Z",
  "os": "macos", "arch": "arm64",
  "engines": [{"id": "codex", "ready": true}, {"id": "claude-code", "ready": true}],
  "tools": ["git", "docker", "xcode"],
  "projects": [{"id": "prj_9", "clean": false, "head": "4f2c…"}],
  "slots": {"total": 4, "free": 2},
  "power": "ac",
  "accepts": ["prj_9"]
}
```

路由分两步：

1. **硬条件过滤：** 权限、系统、引擎、工具、项目、数据驻留要求。
2. **排序：** 已有代码和依赖缓存、空闲槽位、供电、网络、用户偏好。

结果附带可读理由，例如“选择 Mac Studio：已有该项目，Xcode 可用，空闲 2 个槽位”。用户指定了设备时绝不悄悄改派，设备离线就排队并询问。快照可能过时，所以目标设备在接单时会重新检查。

### 6.6 核心协议消息

公共信封：

```json
{
  "v": 1,
  "id": "cmd_0192…",
  "type": "dispatch.offer",
  "workspace": "ws_1",
  "from": "dev_iphone",
  "to": "dev_mac",
  "ledger_head": "sha256:…",
  "body_digest": "sha256:…",
  "expires_at": null,
  "signature": "…"
}
```

JSON 仅为便于阅读，实际传输用 Protobuf。

| 消息 | 方向 | 含义 |
| --- | --- | --- |
| `dispatch.offer` | 协调者 → 执行者 | 任务、上下文包、授权、代码基线、副作用策略 |
| `dispatch.accepted` | 执行者 → 协调者 | 已持久化并通过检查，**不等于已开始** |
| `dispatch.rejected` | 执行者 → 协调者 | 拒绝原因，可安全改派 |
| `attempt.started` | 执行者 → 协调者 | 已认领，附 `attempt` 和设备 |
| `attempt.progress` | 执行者 → 协调者 | 阶段和最近活动，可丢弃 |
| `attempt.needs_input` | 执行者 → 用户 | 等待审批或回答 |
| `attempt.finished` | 执行者 → 协调者 | 结果、检查、产物、副作用清单 |
| `attempt.uncertain` | 执行者 → 协调者 | 无法证明是否执行，需核对 |
| `dispatch.cancel` | 协调者 → 执行者 | 请求取消；以执行者确认为准 |
| `dispatch.query` | 协调者 → 执行者 | 断线后按 ID 查询真实状态 |

### 6.7 派发状态机

```mermaid
stateDiagram-v2
  [*] --> queued
  queued --> offered: 选定设备
  offered --> accepted: 对方已落盘
  offered --> queued: 明确拒绝，可改派
  accepted --> preparing: 准备代码和环境
  preparing --> claimed: 持久化认领
  claimed --> running: Agent 已启动
  claimed --> uncertain: 启动结果不明
  running --> waiting: 等待用户
  waiting --> running: 收到有效回答
  running --> uncertain: 进程或主机中断
  running --> finished: 成功 / 失败 / 已取消
  uncertain --> running: 核对后找到原进程
  uncertain --> finished: 核对出结果
  uncertain --> queued: 开新 attempt，见 6.8
  queued --> finished: 启动前取消
  accepted --> finished: 启动前取消
  preparing --> finished: 准备失败或取消
  finished --> [*]
```

“失去联系”不在状态机里，它只是界面提示。网络断开不会改变远端任务的真实状态。

**唯一认领点**在执行设备本机：

```sql
INSERT INTO dispatch_claim(dispatch_id, attempt, body_digest, claimed_at)
VALUES (?, ?, ?, ?);
-- dispatch_id + attempt 唯一；FULL 持久化成功后才能启动 Agent
```

### 6.8 重复派发与故障恢复

| 故障 | 处理 |
| --- | --- |
| 派发请求重复到达 | 同一 ID 和摘要返回原状态；摘要不同则拒绝 |
| 收到回执前断线 | 重连后先查询，再决定是否补发同一 ID |
| 接受后、认领前崩溃 | 可以安全继续准备，因为 Agent 尚未启动 |
| 认领后、启动确认前崩溃 | 标为 `uncertain`，检查进程、引擎会话和工作区，不自动重启 |
| 运行中 `aded` 崩溃 | 重启后尝试接回子进程或恢复会话；做不到则 `uncertain` |
| 协调设备离线 | 执行设备继续到下一个需要批准的点，结果先存本机 |
| 执行设备离线 | 显示最后状态和时间；不因超时自动派到别处 |
| 用户强制改派 | 新 `attempt`，提示旧执行可能仍在进行 |
| 旧 attempt 的结果迟到 | 保留为“迟到结果”，不自动合入 |

只有以下情况允许自动改派：目标明确拒绝；协调者尚未发出派发；或任务声明为可安全重试、使用隔离 worktree，并且没有外部写权限。

租约只表示“预期多久会有消息”，**不能证明旧执行者已经停止**，因此不用租约过期作为改派依据。

ACP v2 的 `idempotencyKey` 可以减少重复输入，但前提是 Agent 仍保留该键（[重试规则](https://agentclientprotocol.com/protocol/v2/overview)）。A2A 规定发送消息只是“可以”幂等（[规范](https://a2a-protocol.org/latest/specification/)）。所以去重责任由 ADE 承担，不外包给下游协议。

### 6.9 外部副作用

| 类别 | 例子 | 中断后的处理 |
| --- | --- | --- |
| 只读 | 查询、搜索 | 可以重试 |
| 工作区内 | 修改 worktree、运行测试 | 检查差异后继续，或从基线重来 |
| 可按键去重 | 服务方支持幂等键的 API | 用同一键重试 |
| 可查询 | 创建 PR、推送分支 | 先查远端是否已存在 |
| 不可逆 | 发消息、付款、部署、删数据 | 不自动重试，由用户确认 |
| 不透明 | 任意 shell 命令 | 按不可逆处理，除非在隔离环境中运行 |

经 ADE 工具发出的外部写操作采用以下顺序：先记录意图和幂等键，再执行，最后记录回执。重启时看到只有意图没有回执，就去核对远端，而不是直接重做。

局限在于，Agent 若直接在 shell 中使用已有凭证调用外部服务，ADE 看不到确切效果。为此，默认不把敏感凭证放进 Agent 环境，而是通过受控工具或短期令牌提供。

### 6.10 代码和产物交接

**代码用 Git 交接，不同步整个工作目录。**

1. 识别项目：初始提交、规范化的远端地址，加上用户首次确认的对应关系。不用本机路径作为身份。
2. 生成交接提交：用临时索引收集已跟踪改动和选定的新文件，不移动用户当前的 HEAD，也不改动暂存区。
3. 忽略文件默认不带。疑似密钥、`.env`、大文件和子模块逐项提示。
4. 对方已有基线时，传送只含新增对象的 [Git bundle](https://git-scm.com/docs/git-bundle)；没有时传完整 bundle，或从共同远端获取。
5. 接收方先核对哈希和 `git bundle verify`，再导入独立引用，并创建新 worktree。
6. 接收方确认完成后，发送方才可清理临时引用。
7. 结果以提交加检查记录返回，进入合并队列，不直接改用户当前目录。

交接清单示例：

```json
{
  "handoff": "hnd_7",
  "project": "prj_9",
  "base": "4f2c…", "snapshot": "9ab1…",
  "bundle": {"blob": "blake3:…", "bytes": 81234},
  "omitted": [{"path": ".env", "reason": "secret"}],
  "requires": {"node": "24", "lfs": true},
  "session_summary": "blk_91"
}
```

跨系统时额外检查大小写冲突、符号链接、换行符和可执行位。LFS 对象与子模块单独列出，缺失时阻止开始，而不是运行到一半才失败。

**产物**（截图、日志、报告、构建包）按内容哈希分块存储，支持断点续传和去重。每个产物记录来源任务、提交和生成命令。构建包默认不当作可信可执行文件自动运行。

**会话迁移**不是复制 Agent 的内部状态：

- 原设备在安全点停止，写下最终序号，签署 epoch 移交。
- 新设备用交接摘要、任务状态和代码快照启动新的引擎会话。界面中仍是同一个 ADE 会话。
- 若原设备已丢失，则从 Hub 最后保存的位置建立**分支会话**。原设备以后恢复时，多出的内容保留为独立分支，不强行合并。

---

## 7. 风险、路线与验收

### 7.1 关键风险

| 风险 | 影响 | 应对 | 放弃或转向条件 |
| --- | --- | --- | --- |
| 自建同步层出现数据错误 | 高 | 单写者、纯状态机、故障注入、块哈希 | P0 无法在随机故障下稳定收敛，则改为 Hub 权威的 SQLite 同步 |
| Rust、TypeScript、Swift 三种语言拖慢进度 | 高 | 协议自动生成，界面只做渲染 | 若没有 Rust 维护者，改为 TypeScript 守护进程加较薄的 Swift 同步层 |
| iroh 在 iOS 上的审核、体积或后台恢复问题 | 中 | 传输接口化，先上 WebSocket | 不合格则 iOS 只走 Hub |
| 任意 shell 绕过权限控制 | 高 | 隔离档、短期凭证、如实标注 | 不可消除，只能降低 |
| ACP 和各引擎接口变化 | 中 | 适配器隔离，录制回放测试 | 单引擎故障只停用该引擎 |
| 端到端加密的密钥丢失 | 高 | 恢复码、多管理设备 | 无法代用户恢复，必须在设置时说明 |
| 插件 API 过早固定 | 中 | 先由内置面板使用，稳定后再开放 | P5 前不承诺第三方兼容 |
| Electron 资源占用 | 中 | 业务移出、面板休眠、限制网页视图 | Tauri/CEF 稳定后可替换外壳 |
| Hub 成为单点 | 中 | 本机和直连可继续，自托管可用 | 离线收件箱在 Hub 故障时会延迟 |

### 7.2 主要取舍

- 用自建同步的工作量，换取明确的数据归属和稳定的长会话性能。
- 用 Electron 的体积，换取一致的面板和插件能力。
- 用原生 iOS 的单独开发成本，换取滚动和首帧控制力。
- 用偶尔需要用户确认，换取不在不明状态下重复执行。
- 用不支持任意界面注入，换取安全和升级兼容。

### 7.3 分阶段路线

因团队规模未知，这里只给顺序和验收，不给日历工期。每一阶段都必须可用，未过验收不进入下一阶段。

#### P0：验证四个最大假设

| 验证 | 通过标准 |
| --- | --- |
| iPhone 长会话原型 | 10 万块会话达到 §3.8 的缓存打开、滚动和内存目标 |
| 单写者同步内核 | 100 万步随机故障测试后，各副本哈希一致，无已确认命令丢失 |
| iroh 真机连接 | 覆盖家用 Wi-Fi、蜂窝、公司网络；记录直连率、包体增量、前后台恢复；确认不使用私有 API |
| Agent 适配 | Claude Code 和 Codex 均能启动、流式输出、审批、取消，并在 `aded` 重启后给出正确状态 |

产出是数据和取舍记录，原型代码可以丢弃。

#### P1：单机可用的 ADE

范围：Electron 桌面、`aded`、会话、diff、终端、worktree、审批、基础主题、可保存布局、最多两个 Worker。先支持 macOS，随后 Windows。

验收：

- 关闭或杀掉界面，任务不中断；重新打开后内容完整。
- 任意时刻杀掉 `aded`，不会自动重复启动 Agent。
- 10 万块会话在桌面端打开 P95 不超过 150 ms。
- 两个 Worker 在各自 worktree 修改，结果可检查、合并或丢弃。
- 全程无需账号，断网时除模型请求外均可使用。

#### P2：iPhone 无感跟进

范围：Hub、配对、端到端加密、离线阅读、发件箱、推送、审批、实时活动。传输只用 WebSocket。

验收：

- §3.8 指标在两档真机上全部达到。
- 飞行模式下可以阅读、起草和排队，恢复后每条消息恰好入队一次。
- Mac 关机时，手机仍能读到 Hub 已收到的内容，并看到截止时间。
- 抓包和检查 Hub 存储，找不到测试用明文标记。
- 撤销手机后，新内容不可解密，新命令被拒绝。

#### P3：多设备派发

范围：Mac、PC、Linux 服务器互派，能力路由，代码和产物交接，iroh 直连。

验收：

- 从 iPhone 指派 Linux 任务，代码在新 worktree 执行，结果返回 Mac 合并。
- §6.8 每一行都有自动化故障测试，除声明可安全重试的任务外，**未经用户确认的重复启动次数为 0**。
- 发送、认领、启动、完成四个阶段分别断网和杀进程，最终状态都可解释。
- 跨系统交接不会改动发送方的当前分支和暂存区，也不会默认带出 `.env`。

#### P4：伙伴、记忆与团队

范围：Buddy、Persona、分级记忆、任务图、上下文包、合并队列、预算。

验收：

- Buddy 在各设备显示一致，主设备离线时不会出现两个执行者。
- 记忆可查看来源、编辑、删除和导出；越权读取测试全部被拒绝。
- 5 个任务的示例目标，能从 Lead 崩溃后继续推进。
- 有文本冲突和仅有语义冲突的示例，均能在合入前被发现。

#### P5：深度定制和插件

范围：主题包、命名布局、L0 至 L2 插件、开发工具、本地安装。

验收：

- 第三方主题和面板无需修改主程序即可安装和移除。
- 恶意插件样例无法读取未授权文件、密钥、其他插件数据或伪造审批。
- 插件死循环、内存膨胀和崩溃都不影响会话。
- 上一版本 API 的样例插件全部可用。

#### P6：扩展

按实际需求选择：插件市场、Android、协作文档、多人工作区、企业登录、A2A 网关。它们不是首个完整产品的前置条件。

### 7.4 首个可对外版本的边界

建议以 **P1 + P2 + P3 的基础派发** 作为首个 Beta。伙伴先提供基础身份和用户记忆，插件先只开放主题。

首个版本明确不做：任意设备间的文件夹同步、自动选择并切换主设备、多人实时共编、iOS 上运行插件代码、跨机器迁移引擎内部状态。

---

## 8. 需要用户决定的问题

| # | 问题 | 我的建议 | 选择不同的后果 |
| --- | --- | --- | --- |
| 1 | 新建项目，还是 fork Cindy 或 Lody？ | 新建，选择性复用 Apache-2.0 部分 | fork 上手快，但继承其数据模型和兼容负担 |
| 2 | 首批用户是个人还是团队？ | 先做一人多设备 | 若先做团队，成员权限和共享要提前到 P2 |
| 3 | Hub 由谁运行？ | 官方托管与自托管都提供，默认托管 | 只做自托管会显著提高入门门槛 |
| 4 | 是否从首个远程版本起就端到端加密？ | 是 | 以后补做会涉及数据迁移和重新配对；代价是 Hub 无法搜索，丢失全部密钥无法恢复 |
| 5 | 桌面平台顺序？ | macOS，然后 Windows；Linux 先做无界面服务器 | 同时起步会增加 P1 工作量 |
| 6 | iOS 最低版本？ | iOS 18 | 支持更早版本会增加适配和测试 |
| 7 | 首批 Agent？ | Claude Code 和 Codex | 更多引擎应在适配器测试稳定后加入 |
| 8 | 默认权限档位？ | 新项目默认逐项审批，用户可按项目放宽 | 默认完全访问更省事，风险也更高 |
| 9 | 是否愿意开源，用什么许可证？ | 先保持依赖兼容 Apache-2.0，不复制 AGPL 代码 | 若接受 AGPL，可评估复用 lody-ios |
| 10 | 团队是否有人长期维护 Rust 和 Swift？ | 这是采用本方案的前提 | 没有则应选择更偏 TypeScript 的方案 |

其中 1、3、4、10 会改变架构，应在 P0 前确定。其余可以采用建议值先推进。

---

## 9. 未验证假设与调研限制

**未验证假设：**

1. iPhone 上的 SQLite、解密、FFI 和排版合计能达到 §3.8 目标。本机测试没有覆盖这些成本。
2. 块级补齐和 Hub 密文段在真实流量下的存储放大可以接受。
3. iroh 的移动端体积、电量、审核和国内网络表现合格。
4. ACP 适配器能可靠报告“是否已接收输入”。做不到的引擎，会更频繁地进入 `uncertain`。
5. 用户能接受结果不明时手动确认。需要用真实故障场景做可用性测试。
6. 各处默认值，如 50 ms 合并、60 块窗口、20 个预取会话和 4 个 Worker，都是起点，需用数据调整。

**调研限制：**

- 没有安装、登录或真机测试 Lody 与 Cindy，结论来自官网、公开仓库和文档。
- `loro.dev` 的网页对命令行访问返回验证页面，未能通读其文章。Loro 的结论来自仓库、发布页、Lody 的公开基准和搜索摘要。
- GitHub 原始文件服务期间出现限流，部分文件改从 jsDelivr 镜像读取同一仓库内容。
- Lody 仓库更新频繁，文中链接指向主分支，内容可能变化。
- 没有评估各依赖的完整许可证链、出口合规和 App Store 审核结果。

**文中版本信息的核对日期均为 2026-12-25**，来自各项目 GitHub 发布页：iroh 1.7.0、iroh-ffi 2.0.0、Electron 45.8.2、Tauri 2.13.1（3.0 为 alpha）、Loro 1.21.3、Wasmtime 52.0.1、A2A 1.0.1、GRDB 7.12.1。

---

## 附录 A：建议的仓库结构

```text
proto/                 协议定义与兼容性检查
crates/
  ade-kernel/          纯状态机
  ade-store/           SQLite、分段、文件库
  ade-sync/            游标、补齐、合并、加密
  ade-transport/       WebSocket、iroh
  ade-agents/          ACP 与原生适配器
  ade-daemon/          aded
  ade-hub/             中继服务
  ade-ffi/             UniFFI 绑定
apps/
  desktop/             Electron + React
  ios/                 Swift
packages/
  ui-tokens/           主题变量，生成 CSS 与 Swift
  plugin-sdk/          插件类型与测试工具
tests/
  fixtures/            固定种子会话数据
  fault/               断网、重复、崩溃测试
  perf/                性能基线
```

## 附录 B：必须始终成立的规则

1. 未持久化的命令，不显示为已保存。
2. 未持久化认领，不启动 Agent。
3. 每个会话 epoch 只有一个写入者。
4. 没有确切证据，不把“失去联系”改写为“失败”或“已停止”。
5. 同一 ID 不接受不同内容。
6. 游标只在数据提交后前移。
7. 子任务权限不超过父任务。
8. 插件和 Agent 的文字不能冒充系统审批。
9. Hub 永远不需要明文密钥。
10. 单个设备、插件或会话的故障，不影响其他对象。
