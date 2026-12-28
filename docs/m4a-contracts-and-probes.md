# M4a：冻结契约与双机前置可行性探针

- **状态**：契约 v1 已冻结，供 M4 编码使用；§8 列出的补充裁决（S1–S14）由本文新增，ADR-002 未写明，待 Lead 复核。macOS 探针已完成；Windows PC / WSL2 部分待填（§10）。
- **日期**：2026-12-28
- **依据**：[ADR-002](adr-002-unified-core-acp-relay.md)；源码基线 `363dc48`，文中行号均指该提交。
- **口径**：「现状」来自源码；「实测」来自 §9 原始样本；「契约」是 M4 及之后必须实现的目标，**目前尚未实现**。
- **变更规则**：字段号、消息名、特性名、错误码和表名冻结后只增不改。确需修改时先改本文，再改代码。

## 0. 结论

| 探针 | 结论 | 一句话说明 |
| --- | --- | --- |
| P1 只读快照（Seatbelt） | **PASS** | 工作区的创建、追加、删除、改名、chmod、xattr、经软链写入全部被拒，仅 `scratch_tmp` 可写 |
| P2 断网 + 单一 UDS | **PASS** | 专属 UDS 可往返通信；外网 TCP/UDP/DNS、其他 UDS、回环端口全部被拒 |
| P3 单 Mac 自验（U4） | **契约可行，尚未实现** | 三处强制点位置已核实，但比较的都是 `device_id`；仓库内没有 `host_id` |
| P4 Mac 工具链能否在 Runner 沙箱内运行 | **现行 profile FAIL** | 未放行 `Xcode.app` 读取，`git`、`xcodebuild`、`swiftc` 均 rc=1；加一条只读规则后均 rc=0 |
| P5 Electron G5 安全能力 | **能力 PASS，现有产物 FAIL** | 加固副本通过 fuses、asar 完整性与渲染隔离；现有 `dist` 产物 fuses 全为默认值且签名无效 |
| P6 Tauri 2 / WKWebView 前置 | **部分 PASS** | WKWebView 隔离机制可用、工具链齐备；`tauri-cli` 未安装，未构建 Tauri 应用 |
| P7 macOS 签名与公证 | **BLOCKED** | 只有 Apple Development 证书，没有 Developer ID；两种壳都受阻 |

### 0.1 编码前必须处理的阻塞项

| 编号 | 问题 | 证据 | 处置 | 期限 |
| --- | --- | --- | --- | --- |
| **B1** | 同一台 Mac 配对两张证书，今天就会被当作「独立双机」 | 三处均比较 `device_id`（§2.3） | 先落地 Home 签发的 `host_id`，再开放 U4 | M4 |
| **B2** | Runner 沙箱内 Apple 工具链不可用，而自检只跑 `/bin/echo`，仍会上报 `WorkspaceSandbox` | §9.3 X 段；`runner/isolation.rs:252-283` | 只读放行 `xcode-select -p` 所属的 `.app`；自检改为真实拒绝项加工具链探测 | M4 |
| **B3** | `sandbox-exec` 不能嵌套（`sandbox_apply: Operation not permitted`） | §9.2 I 段 | 每个尝试只有一层 Seatbelt。自带 Seatbelt 的引擎须关闭内层并由外层等价约束，否则不得放进外层 | M5 前定型 |
| **B4** | 路径型 UDS 的连接权会被全部工具子进程继承，违反 ADR-002 §2.3 #2 | §9.3 T 段 | 首选带 `CLOEXEC` 的继承 fd；必须用路径 UDS 时按 `LOCAL_PEERPID` 核对适配器进程 | M5 |
| **B5** | `setsid` 后代在 leader 被 `SIGKILL` 后继续存活，按进程组终止不能证明全部退出 | §9.3 K 段；`runner/isolation.rs:399` | macOS 须枚举并核验后代；无法证明时一律上报 `INDETERMINATE` | M5 |
| **B6** | `(allow default)` 下 LaunchServices、剪贴板、SecurityServer 等 Mach 服务仍可查到 | §9.3 M 段 | 新 profile 以 `(deny default)` 为底，逐项放行 | M4 |
| **B7** | 没有 Developer ID 证书；本机 Gatekeeper 评估处于关闭状态 | §9.5 | 用户提供证书与公证凭据；G5 必须在开启 Gatekeeper 的环境复验 | M7 前 |
| **B8** | Electron 锁在 35.7.5，npm 当前 `latest` 为 45.8.2 | §9.5 | M7 评测前升级到受支持的主版本，再测 G1–G6 | M7 前 |
| **B9** | `store::open()` 只处理空库；仅调高版本常量会让 v1 库不迁移就被接受，且该常量由 HomeDb 与 RunnerDb 共用 | `store/lib.rs:64,118-125` | 拆成两个版本常量，并实现显式迁移（§5.1） | M4 首个持久化提交 |

## 1. `WovraBridge`：壳层边界

### 1.1 不变量

1. 壳层只负责显示、输入和调用固定方法。**不解析 `wovra.v1`，不写 SQL，不持有 Home 权威状态，不自行判定版本胜负。**
2. 桌面调用链固定为：渲染进程 → preload 固定方法 → 主进程（来源、参数数量、参数类型校验）→ `wovrad` 本地 IPC。渲染进程不得得到 socket 路径、IPC token、证书或原始同步帧。
3. iOS 调用链为：Swift → `wovra-ffi`。两端方法语义与错误码一致，只有名称风格不同。
4. 身份由 `wovrad` 证明。页面传来的 `account`、`workspace`、`device_id` 一律不采信（沿用 `ipc.ts:64-68`）。
5. 所有写方法携带调用方生成的稳定 `command_id`；重试沿用原 ID 和原内容。
6. 「仅在线」方法离线时返回 `ERR_ONLINE_ONLY`，**不得写入 Outbox**。
7. Tauri 2 若入围，必须实现同一接口；不得为某一种壳新增专用后端方法。
8. 交互式终端只存在于桌面本地，不进入 `wovra-ffi`，也没有任何远程等价方法。

### 1.2 冻结接口（`WovraBridgeV2`）

现有 `WovraBridge`（`desktop/src/shared/types.ts:863`，共 57 个成员）在 M4 期间保留。V2 为增量接口：

```ts
type Hex64 = string;
type U64 = string; // 十进制字符串，避免超过 2^53 时丢精度
type Trust = "independent_verified" | "self_verified_single_host";
type Role = "standalone_home_service" | "embedded_home" | "paired_remote_replica";

interface BridgeError { code: string; message: string; retryable: boolean; entity?: string; currentRev?: U64 }
interface Page<T> { items: T[]; nextCursor: string | null }
interface CommandAck { commandId: string; queued: boolean; replayed: boolean; rev?: U64 }

interface BridgeStatus {
  role: Role;
  features: string[]; // 与当前 Home 协商后的交集
  home: {
    id: string; epoch: U64; reachable: boolean;
    mode: "active" | "restored_read_only" | "restored_isolated" | "sealed";
  } | null;
}
interface GraphNodeView {
  nodeId: string; taskId: string | null; title: string; state: string; waitReason: string | null;
  executionGeneration: U64; dependsOn: string[]; trust: Trust | null;
}
interface GraphView {
  graphId: string; graphVersion: U64; rev: U64; session: string; title: string; state: string;
  waitReason: string | null; planDigest: Hex64; trust: Trust | null;
  budget: { limit: U64; reserved: U64; used: U64; costUnknown: boolean };
  nodes: GraphNodeView[];
}
interface CreateGraphInput {
  commandId: string; graphId: string; session: string; planJson: string;
  targetBranch: string; budgetUnits: U64;
}
interface PlanDecisionInput {
  commandId: string; graphId: string; graphVersion: U64; planDigest: Hex64;
  policyGeneration: U64; approve: boolean;
}
type SharedMemoryScope = { kind: "user" } | { kind: "project" } | { kind: "task"; taskId: string };
interface MemoryView { id: string; scope: SharedMemoryScope; title: string; content: string; version: U64 }
interface MemoryDecisionInput {
  commandId: string; proposalId: string; version: U64; contentDigest: Hex64; approve: boolean;
}
interface EffectApprovalView {
  approvalId: string; effectId: string; session: string; kind: "external_remote" | "git_publish";
  target: string; paramsDigest: Hex64; diffObjectSha256: Hex64 | null; diffComplete: boolean;
  bindingDigest: Hex64; policyGeneration: U64; expiresAtMs: U64; trust: Trust | null; state: string;
}
interface EffectDecisionInput {
  commandId: string; approvalId: string; effectId: string; paramsDigest: Hex64;
  diffObjectSha256: Hex64 | null; bindingDigest: Hex64; policyGeneration: U64; approve: boolean;
}
interface InputView {
  taskId: string; inputNo: U64; logicalInputId: string;
  state: "pending" | "delivered" | "assigned" | "applied" | "rejected_not_executed"
    | "uncertain" | "cancelled" | "user_skipped" | "carried_over";
}

interface WovraBridgeV2 {
  status(): Promise<BridgeStatus>;

  createGraph(input: CreateGraphInput): Promise<CommandAck>;                 // 可离线
  cancelGraph(commandId: string, graphId: string): Promise<CommandAck>;     // 可离线
  decideGraphPlan(input: PlanDecisionInput): Promise<CommandAck>;           // 仅在线
  triggerReplan(commandId: string, graphId: string, graphVersion: U64, reason: string): Promise<CommandAck>; // 仅在线
  listGraphs(session: string, cursor: string | null): Promise<Page<GraphView>>;
  getGraph(graphId: string): Promise<GraphView>;
  listInputs(taskId: string): Promise<InputView[]>;

  proposeMemory(commandId: string, scope: SharedMemoryScope, title: string, content: string): Promise<CommandAck>; // 可离线
  deleteMemory(commandId: string, memoryId: string, version: U64): Promise<CommandAck>;                            // 可离线
  decideMemoryProposal(input: MemoryDecisionInput): Promise<CommandAck>;                                          // 仅在线
  listMemory(scope: SharedMemoryScope, cursor: string | null): Promise<Page<MemoryView>>;

  listEffectApprovals(session: string): Promise<EffectApprovalView[]>;
  decideEffect(input: EffectDecisionInput): Promise<CommandAck>;                                                  // 仅在线
  resolveEffect(commandId: string, effectId: string, sendGen: U64, happened: boolean, evidence: string): Promise<CommandAck>; // 仅在线
  resolveGraphConflict(commandId: string, graphId: string, graphVersion: U64, choice: "replan" | "abandon"): Promise<CommandAck>; // 仅在线
  readObject(session: string, sha256: Hex64, offset: number, limit: number): Promise<{ base64: string; total: number; eof: boolean }>;
}
```

### 1.3 方法映射与现有接口去向

| 能力 | `wovrad` 方法（`M1CallRequest` 载荷） | `wovra-ffi` | 现有方法去向 |
| --- | --- | --- | --- |
| 状态 | `core.status` | `status_v2()` | `m2.home.status` 保留；`ping` 不变 |
| 图 | `core.graph.{create,cancel,decide,replan,list,get,resolve_conflict}` | `graph_*` | `m1.graph.*` 在 M4 末移除；`m1.graph.integrate` 由发布审批替代 |
| 输入账 | `core.input.list` | `list_inputs` | `InputProgress` 仅供旧端显示 |
| 共享记忆 | `core.memory.{propose,decide,delete,list}` | `memory_*` | `m1.memory.*` 的非私密部分移除 |
| 私密记忆 | `private.memory.*`，仅限本机 IPC | 设备本地 API，不产生网络帧 | `m1.memory.*` 的 `buddy_private` 部分移入 |
| 作用审批 | `core.effect.{list,decide,resolve}` | `effect_*` | `m2.approval.decide`、`m3.task.merge` 改走此路 |
| 对象 | `core.object.read` | `fetch_object_chunk` | `fetch_object_diff` 保留到 iOS 切换完成 |
| 恢复 | `home.restore.{record_isolation,reconcile,resolve,activate}`，仅限本机管理员 | **不暴露** | `m3.home.confirm_isolation` 移除 |
| 更新 | `daemon.update.preflight`、`daemon.shutdown` | 不适用 | 不变 |

`private.memory.*` 与 `home.restore.*` 不得加入 `WovraBridgeV2`。桌面界面需要它们时，使用独立的、按窗口授权的桥对象。iOS 的 `FfiApproval` 须透传 `session_id`、`policy_generation`、`diff_object_sha256` 和 `binding_digest`；`LAContext` 返回后重新读取并比对这四项，再提交决定。

## 2. `wovrad` 三种互斥角色与主机身份

### 2.1 角色定义

现状：`DaemonState::open` 无条件创建 M1 引擎、M2 Home 管理器和 M3 管理器（`wovrad/lib.rs:240-311`），`m2.home.start` 可随时启动 Home，没有角色概念。

| 项目 | `StandaloneHomeService` | `EmbeddedHome` | `PairedRemoteReplica` |
| --- | --- | --- | --- |
| 用途 | 常开 PC 或 VPS，无界面 | 单机桌面，Home 随 `wovrad` 运行 | 外出 MBP，连接远端 Home |
| 打开 `HomeDb` | 是，唯一写者 | 是，唯一写者 | **否，文件都不创建** |
| 打开 `ReplicaDb` | 否 | 是，经本机环回同步 | 是，经 mTLS 同步 |
| 打开 `PrivateMemoryDb` | 否 | 是 | 是 |
| 本机管理员（`home-local`） | 有，仅本机 IPC | 有，仅本机 IPC | **没有** |
| 配对、撤权、备份、恢复 | 允许 | 允许 | 返回 `ERR_ROLE_FORBIDDEN` |
| 调度与外部作用执行 | 允许 | 允许 | 禁止 |
| 远端不可达时 | 不适用 | 不适用 | 只读缓存加可离线命令；**绝不升级为本地 Home** |

Runner 是独立进程和独立设备证书，不属于这三种角色，可与任一角色同机。

### 2.2 互斥规则

1. 启动参数为 `--role standalone-home|embedded-home|paired-replica`。首次启动把角色写入 `<state_root>/role.json`：`{schema_version, role, account, workspace, home_id, role_gen}`。之后参数与文件不一致时启动失败，返回 `ERR_ROLE_MISMATCH`。
2. 没有 `role.json` 但已有 `home.db` 时，视为 `EmbeddedHome`；两者都没有且未传参数时返回 `ERR_ROLE_REQUIRED`，不猜测。
3. 打开 `HomeDb` 前取得 `<home_dir>/home.lock` 的 OS 独占锁，持有至退出；取不到返回 `ERR_HOME_LOCKED`。现有 `run_gen` 写者围栏继续保留，两者缺一不可。
4. 角色切换是离线管理操作：先停止派单，确认无活跃 `attempt`、`verification_job`、`Sending` 作用和停止待证记录，再写入 `role_gen + 1`。
5. `EmbeddedHome → PairedRemoteReplica` 还要求旧 Home 已 `Sealed` 或已完成迁移；不得留下两个 `Active` Home。
6. RPC 分发前统一检查角色。新增方法若没有登记允许的角色，默认拒绝。

### 2.3 `host_id` 与 U4 强制点

**已核实的现状：**

| 位置 | 函数 | 现有判断 | 缺口 |
| --- | --- | --- | --- |
| `wovra-net/src/server.rs:2707`（ADR 写作 `:2700`） | `dispatch_pending_verifications` → `candidate_ok` | `dev_id == pv.executor_device_id` 则跳过 | 同机第二张证书会通过 |
| `wovra-runner/src/agent.rs:986` | 处理 `VerifyLease` | `executor_device_id == cfg.device_id` 则忽略 | 同上，且静默 `continue`，Home 只能等超时 |
| `wovra-store/src/home.rs:1281` | `commit_verification_tx` | 同设备返回 `PERMISSION_DENIED` | 同上；这是最终权威关口 |

全仓搜索 `host_id`、`machine_id`、`allow_single_host`、`SelfVerified`，结果为零。

**冻结规则：**

1. **`host_id` 由 Home 签发**，形如 `h-` 加 32 位小写十六进制随机数，代表一台物理主机。Runner 不得自报 `host_id`。
2. Runner 只上报 `host_fingerprint`，算法为：

   ```text
   "h1-" + hex(SHA256(LP("wovra/host-id/v1") || LP(workspace) || LP(home_id) || LP(os) || LP(machine_uuid)))[0..40]
   LP(x) = 4 字节大端长度 || x 的 UTF-8 字节
   macOS machine_uuid = IOPlatformUUID（大写）；原始 UUID 不出本机、不写日志
   ```

   Windows 与 Linux 的 `machine_uuid` 来源待 §10 实测后补入。
3. 指纹**只用于发现同机，不能证明异机**。它可被同机任意进程读取（实测），也可由恶意 Runner 伪造。指纹相同必归为同一 `host_id`；指纹不同时，须由管理员在配对时确认「这是另一台物理机器」。
4. WSL2、虚拟机、容器与宿主同属一个 `host_id`，由管理员在配对时归并。
5. 未绑定 `host_id` 的设备一律视为**与执行者同机**，不能充当独立验证者。
6. 判定函数全仓唯一：`same_host(a, b) = 任一未绑定 || host_id(a) == host_id(b)`。三处强制点都调用它，并保留原有 `device_id` 判断作为第一道检查。
7. 多上游作业须独立于全部上游执行主机，而不只是最后一个。

**U4 放行条件（全部成立才放行）：**

| # | 条件 | 选机 `server.rs` | 执行 `agent.rs` | 提交 `home.rs` |
| --- | --- | --- | --- | --- |
| 1 | `allow_single_host_self_verify = true`，保存于 `HomeDb.workspace_policy` | 查 | 查租约中的授权 | 同事务复查 |
| 2 | 任务为 Mac 专属工具链 | 查 | 查 | 查作业冻结值 |
| 3 | 派发时没有第二台在线且合规的 Mac | 查并固化结论 | 不重判 | 核对固化结论存在 |
| 4 | `job_kind` 与 `self_verify_grant` 匹配本次 `assignment_id` | 签发 | 查 | 查 |
| 5 | 使用全新隔离目录，不复用执行目录、构建缓存或进程 | 不适用 | 强制创建并上报 `workdir_nonce` | 与该执行尝试比对，相同即拒 |
| 6 | 结果固定标为 `SelfVerifiedSingleHost` | 不适用 | 不可自选 | 由 Home 写入 |

- 开关**不得放进** `.wovra/m3-policy.json`：仓库内策略不能自授更高权限（ADR-002 §1.2 #2）。
- 信任值取最小：`trust(结果) = min(自身, 全部祖先)`。重规划复用、合成、集成、审批和发布都沿用该式，不提供提升接口。
- 第四处强制点在发布入口：`trust = SelfVerifiedSingleHost` 且没有在线人工审批时，拒绝创建 `PublishAuthorization`，返回 `SELF_VERIFY_FORBIDDEN`。
- Runner 拒绝执行时必须回 `VerificationJobRelease(NeverStarted)`，不再静默忽略。

## 3. `wovra.v1` 增量

### 3.1 兼容规则

1. 只增字段，不复用、不改号；`PROTOCOL_VERSION` 仍为 `1`。
2. 新枚举的值必须带类型前缀；向现有枚举追加值时沿用其命名风格，但名称须在包内唯一。proto3 枚举值在包内共享命名空间，`PENDING`、`APPROVED`、`DONE`、`UNKNOWN`、`STOPPED` 等已被占用。
3. **新事件不得直接发给未协商的旧端**：旧端遇到未知事件会整帧拒绝（`validate_event` 要求 `event.kind`）。在旧端已订阅的 `session:<sid>` 上，Home 用 `CompactedBatch` 覆盖对应序号区间并省略新条目，使旧端游标连续前进。空批次可通过现有校验和 `apply_batch`。
4. **新错误码不得发给未协商的旧端**：旧端的 `known::<ErrorCode>` 会拒绝整帧。按 §6.1「旧端映射」降级。
5. 命令幂等检查先于新门禁：命中既有 `Receipt` 时原样返回，再对新命令检查能力、策略和角色。
6. 已冻结在 Outbox 的旧命令字节绝不重编码。升级后被拒的旧 `Submit` 转为 `NEEDS_REVIEW`，由用户确认后以新 `command_id` 重发。

### 3.2 特性标识

现有 `compacted-batch`、`effects` 不变。帧内使用了某特性的消息或字段时，`Envelope.required_features` 必须列出该特性。

| 特性 | 覆盖内容 | 依赖 | 未协商时 |
| --- | --- | --- | --- |
| `task_kind_v1` | `Submit` / `Lease` 的任务三元组、`LeadOutcome` | — | 禁派；新任务的旧格式 `Submit` 返回 `UNSUPPORTED` |
| `unified_graph_v1` | 图命令、图事件、`graph:<sid>` | `task_kind_v1`、`snapshot_pages_v1` | 拒绝订阅与提交 |
| `memory_sync_v1` | 非私密记忆命令、事件与 feed | `snapshot_pages_v1` | 拒绝订阅与提交 |
| `input_ledger_v1` | 输入分配与结算 | `task_kind_v1` | 禁派 |
| `effect_v2` | 作用、审批、发布授权 | — | 拒绝审批提交；旧 `Decide` 不能批准 V2 作用 |
| `snapshot_pages_v1` | 不可变分页快照 | `compacted-batch` | 仅可用旧 `Snapshot`；超过单帧上限则拒绝 |
| `verification_job_v2` | Runner JSON v2（§4） | — | 禁派内部作业 |

### 3.3 字段号区间

| 位置 | 已用 | 本次分配 | 预留 |
| --- | --- | --- | --- |
| `Envelope.body` 客户端 → Home | 20–24 | 25 | 26–29 |
| `Envelope.body` Home → 客户端 | 30–35 | 36 | 37–39 |
| `Envelope.body` Runner → Home | 40–49 | 50–54 | 55–59 |
| `Envelope.body` Home → Runner | 60–67 | 68–72 | 73–79 |
| `Command.kind` | 1–12 | 13–22 | 23–39 |
| `Event.kind` | 10–15 | 16–25 | 26–39 |
| `ErrorCode` 状态类 / 请求类 | 1–6 / 100–105 | 7–11 / 106–111 | 12–99 / 112–199 |

### 3.4 现有消息新增字段

| 目标 | 新增 | 特性与规则 |
| --- | --- | --- |
| `Envelope.body` | `SnapshotPageRequest snapshot_page_request = 25;` | `snapshot_pages_v1` |
| `Envelope.body` | `SnapshotPage snapshot_page = 36;` | `snapshot_pages_v1` |
| `Envelope.body` | `InputAssign input_assign = 50;` | `input_ledger_v1`；转交 ACP 前发送 |
| `Envelope.body` | `InputSettle input_settle = 51;` | `input_ledger_v1` |
| `Envelope.body` | `LeadOutcome lead_outcome = 52;` | `task_kind_v1` |
| `Envelope.body` | `EffectRequestV2 effect_request_v2 = 53;` | `effect_v2` |
| `Envelope.body` | `PublishReceipt publish_receipt = 54;` | `effect_v2` |
| `Envelope.body` | `InputAssignAck input_assign_ack = 68;` | 收到 `accepted` 后才可转交 ACP |
| `Envelope.body` | `InputSettleAck input_settle_ack = 69;` | `input_ledger_v1` |
| `Envelope.body` | `LeadOutcomeAck lead_outcome_ack = 70;` | `task_kind_v1` |
| `Envelope.body` | `PublishAuthorization publish_authorization = 71;` | `effect_v2`；仅发给冻结的发布者 |
| `Envelope.body` | `PublishReceiptAck publish_receipt_ack = 72;` | `effect_v2` |
| `Command.kind` | `CreateGraph create_graph = 13;` | `unified_graph_v1` |
| `Command.kind` | `DecideGraphPlan decide_graph_plan = 14;` | `unified_graph_v1` |
| `Command.kind` | `CancelGraph cancel_graph = 15;` | `unified_graph_v1` |
| `Command.kind` | `TriggerReplan trigger_replan = 16;` | `unified_graph_v1` |
| `Command.kind` | `ProposeMemory propose_memory = 17;` | `memory_sync_v1` |
| `Command.kind` | `DecideMemoryProposal decide_memory_proposal = 18;` | `memory_sync_v1` |
| `Command.kind` | `DeleteMemory delete_memory = 19;` | `memory_sync_v1` |
| `Command.kind` | `DecideV2 decide_v2 = 20;` | `effect_v2` |
| `Command.kind` | `ResolveGraphConflict resolve_graph_conflict = 21;` | `unified_graph_v1`、`effect_v2` |
| `Command.kind` | `ResolveEffectV2 resolve_effect_v2 = 22;` | `effect_v2` |
| `Event.kind` | `GraphChanged graph_changed = 16;` | `unified_graph_v1` |
| `Event.kind` | `GraphNodeChanged graph_node_changed = 17;` | `unified_graph_v1` |
| `Event.kind` | `GraphNodeDeleted graph_node_deleted = 18;` | `unified_graph_v1`；墓碑 |
| `Event.kind` | `MemoryChanged memory_changed = 19;` | `memory_sync_v1` |
| `Event.kind` | `MemoryProposalChanged memory_proposal_changed = 20;` | `memory_sync_v1` |
| `Event.kind` | `InputAssigned input_assigned = 21;` | `input_ledger_v1` |
| `Event.kind` | `InputSettled input_settled = 22;` | `input_ledger_v1` |
| `Event.kind` | `ApprovalChangedV2 approval_changed_v2 = 23;` | `effect_v2` |
| `Event.kind` | `EffectChanged effect_changed = 24;` | `effect_v2` |
| `Event.kind` | `LeadOutcomeRecorded lead_outcome_recorded = 25;` | `task_kind_v1` |
| `Submit` | `TaskSpec spec = 10;` | `task_kind_v1`；新任务必填 |
| `Lease` | `TaskSpec spec = 10;` | `task_kind_v1`；必填 |
| `Lease` | `GraphNodeRef node = 11;` | 图节点必填，单任务为空 |
| `Lease` | `string turn_id = 12;` | `LeadPlan` / `LeadReplan` 必填 |
| `Lease` | `string sub_allowance_id = 13;` | 预算子额度 |
| `Lease` | `uint64 sub_allowance_units = 14;` | 与上一字段同时出现 |
| `Lease` | `EgressProfile egress_profile = 15;` | 与 `resume` 绑定键一致 |
| `Lease` | `uint64 policy_generation = 16;` | 代理逐请求复验 |
| `Wait` | `ProcessEvidence exit_evidence = 5;` | 缺失按 `INDETERMINATE` 处理 |
| `Complete` | `ProcessEvidence exit_evidence = 5;` | 同上，进入 `UnprovenStop` |
| `Complete` | `bool cost_unknown = 6;` | 为真时冻结余额，不释放 |
| `TaskChanged` | `TaskKind task_kind = 7;` | 旧端按未知字段忽略 |
| `TaskChanged` | `VerificationTrust verification_trust = 8;` | 同上 |
| `TaskChanged` | `WaitReason wait_reason = 9;` | 同上 |

另为现有枚举增加：`HomeMode.HOME_MODE_RESTORED_ISOLATED = 4`，以及 §6.1 的错误码。

### 3.5 新消息

```proto
enum TaskKind {
  TASK_KIND_UNSPECIFIED = 0;
  TASK_KIND_CODE_EDIT = 1;
  TASK_KIND_LEAD_PLAN = 2;
  TASK_KIND_LEAD_REPLAN = 3;
  TASK_KIND_COMPOSE_BASELINE = 4;
  TASK_KIND_BUILD_CANDIDATE = 5;
  TASK_KIND_INTEGRATE_GRAPH = 6;
}
enum ResultKind {
  RESULT_KIND_UNSPECIFIED = 0;
  RESULT_KIND_GIT_ARTIFACT = 1;
  RESULT_KIND_STRUCTURED_LEAD_OUTCOME = 2;
  RESULT_KIND_COMPOSED_BASELINE_ARTIFACT = 3;
  RESULT_KIND_CANDIDATE_BUILD_ARTIFACT = 4;
  RESULT_KIND_INTEGRATION_ARTIFACT = 5;
}
enum EgressProfile {
  EGRESS_PROFILE_UNSPECIFIED = 0;
  EGRESS_PROFILE_NONE = 1;
  EGRESS_PROFILE_BROKERED_STRICT = 2;
  EGRESS_PROFILE_SCOPED_EGRESS_SUBSCRIPTION = 3;
}
enum VerificationTrust {
  VERIFICATION_TRUST_UNSPECIFIED = 0;
  VERIFICATION_TRUST_SELF_VERIFIED_SINGLE_HOST = 1;
  VERIFICATION_TRUST_INDEPENDENT_VERIFIED = 2;
}
enum WaitReason {
  WAIT_REASON_UNSPECIFIED = 0;
  WAIT_REASON_DEPENDENCIES = 1;
  WAIT_REASON_PATH_LOCK = 2;
  WAIT_REASON_RUNNER_SLOT = 3;
  WAIT_REASON_NO_INDEPENDENT_VERIFIER = 4;
  WAIT_REASON_PLAN_APPROVAL = 5;
  WAIT_REASON_STOP_UNPROVEN = 6;
  WAIT_REASON_COST_UNKNOWN = 7;
  WAIT_REASON_BUDGET = 8;
  WAIT_REASON_MAC_OFFLINE = 9;
  WAIT_REASON_PRESENCE = 10;
  WAIT_REASON_BASELINE_UNAVAILABLE = 11;
}

message DenyAll {}
message ReadOnlySnapshot { repeated string allowed_read_paths = 1; }
message WriteSubset {
  repeated string allowed_paths = 1; // 1..=256，空集无效
  repeated string allowed_read_paths = 2;
}
message WritePolicy {
  oneof kind {
    DenyAll deny_all = 1;
    ReadOnlySnapshot read_only_snapshot = 2;
    WriteSubset write_subset = 3;
  }
}
message TaskSpec {
  TaskKind task_kind = 1;
  WritePolicy write_policy = 2;
  ResultKind result_kind = 3;
}

message GraphNodeRef {
  string graph_id = 1;
  uint64 graph_version = 2;
  string node_id = 3;
  uint64 execution_generation = 4;
}
message GraphNodeSpec {
  string node_id = 1;
  string title = 2;
  string goal = 3;
  repeated string non_goals = 4;
  repeated string depends_on = 5;
  TaskSpec spec = 6;
  string persona_id = 7;
  string engine = 8;
  string model = 9;
  repeated string needs = 10;
  uint64 budget_units = 11;
  bool history_access = 12;
  string verify_template = 13; // 受信模板名，不是命令文本
}
message GraphPlan {
  uint32 schema_version = 1; // 固定为 1
  string title = 2;
  string goal = 3;
  repeated GraphNodeSpec nodes = 4; // 1..=32
  uint32 max_depth = 5;             // 0 = 默认 2；上限 8
  uint32 max_concurrency = 6;       // 1..=8
  string combo_test_template = 7;
}
message CreateGraph {
  string graph_id = 1;
  string session = 2;
  string buddy_id = 3;
  GraphPlan plan = 4;
  string repo_id = 5;
  string target_branch = 6;
  uint64 budget_units = 7;
}
message DecideGraphPlan {
  string graph_id = 1;
  uint64 graph_version = 2;
  bytes plan_digest = 3;
  uint64 policy_generation = 4;
  uint64 expires_at_ms = 5;
  Verdict verdict = 6;
}
message CancelGraph {
  string graph_id = 1;
  string create_command = 2; // CreateGraph 可能尚未到达时填写
}
message TriggerReplan {
  string graph_id = 1;
  uint64 graph_version = 2;
  string reason = 3;
}
enum GraphConflictChoice {
  GRAPH_CONFLICT_CHOICE_UNSPECIFIED = 0;
  GRAPH_CONFLICT_CHOICE_REPLAN = 1;
  GRAPH_CONFLICT_CHOICE_ABANDON = 2;
}
message ResolveGraphConflict {
  string graph_id = 1;
  uint64 graph_version = 2;
  uint64 integration_gen = 3;
  GraphConflictChoice choice = 4;
}
enum GraphState {
  GRAPH_STATE_UNSPECIFIED = 0;
  GRAPH_STATE_AWAITING_PLAN_APPROVAL = 1;
  GRAPH_STATE_RUNNING = 2;
  GRAPH_STATE_PAUSED = 3;
  GRAPH_STATE_READY_TO_INTEGRATE = 4;
  GRAPH_STATE_INTEGRATING = 5;
  GRAPH_STATE_AWAITING_PUBLISH_APPROVAL = 6;
  GRAPH_STATE_PUBLISHING = 7;
  GRAPH_STATE_CONFLICT = 8;
  GRAPH_STATE_CANCEL_REQUESTED = 9;
  GRAPH_STATE_CANCELLED = 10;
  GRAPH_STATE_PUBLISHED = 11;
  GRAPH_STATE_FAILED = 12;
}
message GraphChanged {
  string graph_id = 1;
  uint64 graph_version = 2;
  uint64 rev = 3;
  string session = 4;
  string title = 5;
  GraphState state = 6;
  WaitReason wait_reason = 7;
  bytes plan_digest = 8;
  uint64 budget_limit = 9;
  uint64 budget_reserved = 10;
  uint64 budget_used = 11;
  bool cost_unknown = 12;
  VerificationTrust verification_trust = 13;
  uint64 policy_generation = 14;
  uint64 plan_expires_at_ms = 15;
  uint32 node_count = 16;
}
message GraphNodeChanged {
  GraphNodeRef node = 1;
  uint64 rev = 2;
  string task = 3; // 尚未创建任务时为空
  string title = 4;
  TaskState state = 5;
  WaitReason wait_reason = 6;
  repeated string depends_on = 7;
  VerificationTrust verification_trust = 8;
  TaskSpec spec = 9;
}
message GraphNodeDeleted {
  string graph_id = 1;
  uint64 graph_version = 2;
  string node_id = 3;
  uint64 rev = 4;
}

// 不含 BuddyPrivate；该域没有任何线上表示。
enum SharedMemoryScopeKind {
  SHARED_MEMORY_SCOPE_KIND_UNSPECIFIED = 0;
  SHARED_MEMORY_SCOPE_KIND_USER = 1;
  SHARED_MEMORY_SCOPE_KIND_PROJECT = 2;
  SHARED_MEMORY_SCOPE_KIND_TASK = 3;
}
enum MemoryOrigin {
  MEMORY_ORIGIN_UNSPECIFIED = 0;
  MEMORY_ORIGIN_USER_DIRECT = 1;
  MEMORY_ORIGIN_LEAD_PROPOSAL = 2;
  MEMORY_ORIGIN_WORKER_PROPOSAL = 3;
  MEMORY_ORIGIN_WEB_CONTENT = 4;
  MEMORY_ORIGIN_REPO_FILE = 5;
}
enum MemoryProposalState {
  MEMORY_PROPOSAL_STATE_UNSPECIFIED = 0;
  MEMORY_PROPOSAL_STATE_PENDING = 1;
  MEMORY_PROPOSAL_STATE_APPROVED = 2;
  MEMORY_PROPOSAL_STATE_REJECTED = 3;
  MEMORY_PROPOSAL_STATE_DEDUPLICATED = 4;
  MEMORY_PROPOSAL_STATE_TOMBSTONED = 5;
}
message SharedMemoryScope {
  SharedMemoryScopeKind kind = 1;
  string id = 2; // USER 为空；PROJECT 为项目 ID；TASK 为任务 ID
}
message MemoryBody {
  SharedMemoryScope scope = 1;
  string title = 2;
  string content = 3;
  repeated string allowed_models = 4;
  uint64 expires_at_ms = 5; // 0 = 不过期
  MemoryOrigin origin = 6;
}
message ProposeMemory {
  string proposal_id = 1;
  MemoryBody body = 2;
}
message DecideMemoryProposal {
  string proposal_id = 1;
  uint64 expected_version = 2;
  bytes content_digest = 3; // 覆盖 MemoryBody 全部字段
  uint64 policy_generation = 4;
  Verdict verdict = 5;
}
message DeleteMemory {
  string memory_id = 1;
  uint64 expected_version = 2;
}
message MemoryChanged {
  string memory_id = 1;
  uint64 version = 2;
  bool deleted = 3; // 为真时 body 必须为空
  MemoryBody body = 4;
  uint64 policy_generation = 5;
}
message MemoryProposalChanged {
  string proposal_id = 1;
  uint64 version = 2;
  MemoryProposalState state = 3;
  bytes content_digest = 4;
  MemoryBody body = 5; // 仅 PENDING 时存在
  string memory_id = 6;
}

enum InputState {
  INPUT_STATE_UNSPECIFIED = 0;
  INPUT_STATE_PENDING = 1;
  INPUT_STATE_DELIVERED = 2;
  INPUT_STATE_ASSIGNED = 3;
  INPUT_STATE_APPLIED = 4;
  INPUT_STATE_REJECTED_NOT_EXECUTED = 5;
  INPUT_STATE_UNCERTAIN = 6;
  INPUT_STATE_CANCELLED = 7;
  INPUT_STATE_USER_SKIPPED = 8;
  INPUT_STATE_CARRIED_OVER = 9; // 同事务转交后续轮次
}
message InputAssign {
  LeaseRef ref = 1;
  string turn_id = 2;
  uint64 input_no = 3;
  string logical_input_id = 4;
  string steer_id = 5;
}
message InputAssignAck {
  string attempt = 1;
  string logical_input_id = 2;
  string steer_id = 3;
  bool accepted = 4;
  InputState current_state = 5;
}
message InputSettle {
  LeaseRef ref = 1;
  string logical_input_id = 2;
  string steer_id = 3;
  InputState outcome = 4; // 仅 APPLIED / REJECTED_NOT_EXECUTED / UNCERTAIN
  int32 upstream_code = 5;
}
message InputSettleAck {
  string attempt = 1;
  string logical_input_id = 2;
  InputState current_state = 3;
}
message InputAssigned {
  string task = 1;
  uint64 input_no = 2;
  string logical_input_id = 3;
  string attempt = 4;
  string turn_id = 5;
}
message InputSettled {
  string task = 1;
  uint64 input_no = 2;
  string logical_input_id = 3;
  InputState state = 4;
  uint64 contiguous_settled = 5; // 零输入时为 0
  string carried_to_task = 6;
}

message LeadDirectReply { string text = 1; }
message LeadAskUser {
  string question = 1;
  repeated string options = 2;
}
message LeadProposeGraph {
  GraphPlan plan = 1;
  string replaces_graph_id = 2;
  uint64 replaces_graph_version = 3;
}
message LeadOutcome {
  LeaseRef ref = 1;
  string turn_id = 2;
  uint64 task_rev = 3;
  bytes outcome_digest = 4;
  oneof outcome {
    LeadDirectReply direct_reply = 10;
    LeadAskUser ask_user = 11;
    LeadProposeGraph propose_graph = 12;
  }
}
message LeadOutcomeAck {
  string attempt = 1;
  string turn_id = 2;
  bool accepted = 3;
  bool replayed = 4;
  Error error = 5;
}
enum LeadOutcomeKind {
  LEAD_OUTCOME_KIND_UNSPECIFIED = 0;
  LEAD_OUTCOME_KIND_DIRECT_REPLY = 1;
  LEAD_OUTCOME_KIND_ASK_USER = 2;
  LEAD_OUTCOME_KIND_PROPOSE_GRAPH = 3;
}
message LeadOutcomeRecorded {
  string task = 1;
  string turn_id = 2;
  LeadOutcomeKind kind = 3;
  string graph_id = 4;
  string question = 5;
  repeated string options = 6;
}

enum EffectKind {
  EFFECT_KIND_UNSPECIFIED = 0;
  EFFECT_KIND_EXTERNAL_REMOTE = 1;
  EFFECT_KIND_GIT_PUBLISH = 2;
}
enum CandidateKind {
  CANDIDATE_KIND_UNSPECIFIED = 0;
  CANDIDATE_KIND_TASK = 1;
  CANDIDATE_KIND_GRAPH = 2;
}
message ExternalRemoteRequest {
  string tool = 1;
  string method = 2;
  string target = 3;
  string expected_old = 4;
  bytes canonical_params = 5; // <= 64 KiB，超出走 params_object_sha256
  bytes params_object_sha256 = 6;
}
message PublishBinding {
  string repo_id = 1;
  string authoritative_publisher_device_id = 2;
  oneof subject {
    GraphVersionRef graph = 3;
    string task_publish_key = 4;
  }
  uint64 integration_gen = 5;
  CandidateKind candidate_kind = 6;
  string candidate_sha = 7;
  string target_branch = 8;
  string expected_target_sha = 9;
  bytes test_digest = 10;
  bytes diff_object_sha256 = 11;
  bool diff_complete = 12;
  VerificationTrust verification_trust = 13;
  uint64 policy_generation = 14;
  uint64 expires_at_ms = 15;
}
message GraphVersionRef {
  string graph_id = 1;
  uint64 graph_version = 2;
}
message EffectRequestV2 {
  LeaseRef ref = 1;
  string effect_id = 2;
  oneof origin {
    string origin_tool_call_id = 3;
    uint64 durable_call_seq = 4;
  }
  ExternalRemoteRequest external = 5; // Runner 不得自行提出 GIT_PUBLISH
  bytes diff_object_sha256 = 6;
  string checkpoint = 7;
  uint64 last_chunk = 8;
}
message DecideV2 {
  string approval_id = 1;
  string effect_id = 2;
  bytes binding_digest = 3;
  bytes params_digest = 4;
  bytes diff_object_sha256 = 5; // 无 Diff 时为空；GIT_PUBLISH 必填
  uint64 policy_generation = 6;
  uint64 expires_at_ms = 7;
  Verdict verdict = 8;
}
message ResolveEffectV2 {
  string effect_id = 1;
  uint64 send_gen = 2;
  bool happened = 3;
  string evidence = 4;
}
message ApprovalChangedV2 {
  string approval_id = 1;
  string effect_id = 2;
  string session = 3;
  string task = 4;
  ApprovalState state = 5;
  EffectKind kind = 6;
  string target = 7;
  bytes params_digest = 8;
  bytes diff_object_sha256 = 9;
  bool diff_complete = 10;
  bytes binding_digest = 11;
  uint64 policy_generation = 12;
  uint64 expires_at_ms = 13;
  PublishBinding publish = 14;
}
message EffectChanged {
  string effect_id = 1;
  string session = 2;
  EffectState state = 3;
  uint64 send_gen = 4;
  uint64 rev = 5;
  string receipt = 6;
}
message PublishAuthorization {
  string effect_id = 1;
  uint64 send_gen = 2;
  bytes binding_digest = 3;
  PublishBinding binding = 4;
  string new_ref = 5; // refs/heads/wovra/<id>，必须事先不存在且不同于目标分支
  uint64 ttl_ms = 6;
}
enum PublishOutcome {
  PUBLISH_OUTCOME_UNSPECIFIED = 0;
  PUBLISH_OUTCOME_COMMITTED = 1;
  PUBLISH_OUTCOME_TARGET_MOVED = 2;
  PUBLISH_OUTCOME_REF_EXISTS = 3;
  PUBLISH_OUTCOME_INDETERMINATE = 4;
}
message PublishReceipt {
  string effect_id = 1;
  uint64 send_gen = 2;
  bytes binding_digest = 3;
  PublishOutcome outcome = 4;
  string observed_target_sha = 5;
  string observed_new_ref_sha = 6;
}
message PublishReceiptAck {
  string effect_id = 1;
  uint64 send_gen = 2;
  EffectState state = 3;
}

message SnapshotPageRequest {
  string feed = 1;
  uint64 subscription = 2;
  string snapshot_id = 3; // 空：申请新快照
  uint64 page_no = 4;     // 从 1 开始
  bytes cursor = 5;       // 原样回传上一页的 next_cursor
}
message SnapshotItem {
  Event event = 1;
  bytes object_sha256 = 2; // 单条超限时替代 event
  string key = 3;
  uint64 seq = 4;
}
message SnapshotPage {
  string snapshot_id = 1;
  string home_id = 2;
  uint64 home_epoch = 3;
  string feed = 4;
  uint64 generation = 5;
  uint64 subscription = 6;
  uint64 watermark = 7;
  uint64 policy_generation = 8;
  uint64 expires_in_ms = 9;
  uint64 page_no = 10;
  repeated Block blocks = 11;
  repeated SnapshotItem items = 12;
  uint64 covers_from = 13;
  uint64 covers_to = 14;
  bytes next_cursor = 15;
  bytes page_sha256 = 16;
  bool last = 17;
  uint64 total_items = 18;     // 仅末页
  bytes snapshot_sha256 = 19;  // 仅末页：按页号拼接全部 page_sha256 后取 SHA-256
}
```

### 3.6 字段取值范围

| 字段 | 范围 |
| --- | --- |
| `graph_id`、`node_id`、`memory_id`、`proposal_id`、`effect_id`、`approval_id`、`turn_id`、`snapshot_id`、`logical_input_id`、`steer_id` | **`key_id`**：1–64 字节，仅 `[A-Za-z0-9_.-]` |
| `task`、`session`、`buddy_id`、`persona_id`、`repo_id`、设备 ID | 沿用 `short_id`：1–64 字节 |
| `*_version`、`execution_generation`、`integration_gen`、`send_gen`、`policy_generation`、`rev` | `>= 1` |
| `plan_digest`、`content_digest`、`params_digest`、`binding_digest`、`*_sha256` | 恰好 32 字节；仅标注「可空」处允许 0 字节 |
| `candidate_sha`、`*_target_sha`、`*_ref_sha` | 小写十六进制，40（SHA-1）或 64（SHA-256）位，与仓库对象格式一致 |
| `GraphPlan.nodes` | 1–32；ID 不重复、无环；深度 `<= min(max_depth 或 2, 8)`；并发 1–8 |
| 路径集合 | 每组至多 256 条，每条至多 1024 字节；规范化相对路径；拒绝 `..`、绝对路径、NUL |
| 节点 `title` / `goal` / 单条 `non_goals` | 200 B / 16 KiB / 2 KiB；`non_goals` 至多 16 条 |
| 记忆 `title` / `content` | 1–200 B / 1–16 KiB；`allowed_models` 至多 32 条 |
| `LeadOutcome` 编码后 | `<= 256 KiB`；`options` 至多 8 条，每条至多 512 B |
| `reason`、`evidence` | 1–4096 B |
| Diff 对象 | `<= 64 MiB`；`diff_complete = false` 时禁止批准 |
| 分页帧 | `<= min(协商上限, 512 KiB)`；快照有效期 60–600 秒，默认 300 秒 |

固定搭配：`LEAD_PLAN` / `LEAD_REPLAN` 只能配 `ReadOnlySnapshot` + `STRUCTURED_LEAD_OUTCOME`；`CODE_EDIT` 只能配 `WriteSubset` + `GIT_ARTIFACT`；三类内部作业分别只能配对应的产物类型，且不接受客户端直接提交。摘要统一为 `SHA256("wovra/<类型>/v1\0" || 确定性编码)`。

### 3.7 Feed、`item_key` 与离线策略

| Feed | 可见集合 | 条目与 `item_key` |
| --- | --- | --- |
| `directory` | 按会话授权过滤 | `TaskChanged` → `task/<tid>`（不变） |
| `approvals` | 旧端 | `ApprovalChanged` → `approval/<aid>`（不变，不再承载 V2 作用） |
| `session:<sid>` | 会话授权 | `InputProgress` → `input/<tid>/<ino:08>`（不变）；`InputAssigned` / `InputSettled` → `input:<tid>:<ino>`；`LeadOutcomeRecorded` → `lead:<tid>:<turn_id>` |
| `graph:<sid>` | 会话授权 | `GraphChanged` → `graph:<gid>`；`GraphNodeChanged` / `GraphNodeDeleted` → `gnode:<gid>:v<ver>:<nid>` |
| `approvals:<sid>` | 会话授权 + `Approve` 角色 | `ApprovalChangedV2` → `appr:<aid>`；`EffectChanged` → `eff:<eid>` |
| `memory:user` | 用户本人设备 | `MemoryChanged` → `mem:<id>`；`MemoryProposalChanged` → `mprop:<id>` |
| `memory:project:<pid>` | 项目授权 | 同上 |
| `memory:task:<tid>` | 任务所属会话授权 | 同上 |

- 现有 ID 允许包含 `:`，会使 `gnode:<gid>:v<ver>:<nid>` 产生歧义，因此新 ID 使用更严格的 `key_id`。旧 `tid` 可能含 `:`；解析 `input:` 与 `lead:` 键时从最右侧分割。
- 副本收到 `graph_version` 低于当前版本的节点事件时不得覆盖或复活节点；墓碑以相同键保存，保留到该 feed 换代。
- 同一输入的 `InputSettled` 覆盖 `InputAssigned`；反向不允许。

| 命令 | 离线 | 冲突与恢复 |
| --- | --- | --- |
| `CreateGraph` | **可排队**，冻结原始意图 | 上线后重新执行全部准入；失败转 `NEEDS_REVIEW` |
| `CancelGraph` | **可排队** | `create_command` 可拦截晚到的 `CreateGraph`；重复取消幂等 |
| `ProposeMemory`、`DeleteMemory` | **可排队** | 删除使用版本 CAS；冲突须用户重看 |
| `FollowUp` | 可排队（不变） | 按逻辑输入键去重 |
| `Submit`（携带 `spec`） | 可排队 | 同 `CreateGraph` |
| `DecideGraphPlan`、`DecideMemoryProposal`、`DecideV2` | **仅在线** | 摘要或代次不符返回 `VERSION_CONFLICT` |
| `TriggerReplan`、`ResolveGraphConflict`、`ResolveEffectV2` | **仅在线** | 同上 |
| `BuddyPrivate` 的任何操作 | **不生成网络命令** | 只在本机加密域处理 |

`outbox.rs::target()` 必须显式列出可排队命令；未列出的一律视为仅在线。

## 4. Runner JSON v2（`schema_version = 2`）

### 4.1 协商与解码

现状：`RunnerControlFrame` 没有 `schema_version`，也没有 `deny_unknown_fields`（`runner_proto.rs:518-598`），旧端会**静默丢弃**未知字段。因此不得扩展任何 v1 帧；v2 全部使用新的 `type`。

1. Runner 在 `Hello.features` 声明 `verification_job_v2`；`Welcome.features` 包含它后，才可收发 v2 帧。否则只发 v1 `register_capabilities`。
2. 协商成功后，v1 `verify_*` 帧一律拒绝，两套流程不得在同一连接混用。
3. 两段解码：先读取公共头，核对 `schema_version == 2` 与 `required_capabilities ⊆ 本端能力`；再用带 `deny_unknown_fields` 的具体结构严格解码。重复键、未知字段、缺失必填项均拒绝。
4. 单帧 `<= 512 KiB`。大对象只传摘要与授权引用。
5. 整数超过 `2^53-1` 时编码为十进制字符串；下表 `u64s` 指十进制字符串形式的 `u64`。

公共头（所有 v2 帧必填）：

| 字段 | 类型 | 规则 |
| --- | --- | --- |
| `type` | string | §4.2 列出的值 |
| `schema_version` | integer | 恒为 `2` |
| `required_capabilities` | string[] | 可为空；含任一未知项则整帧拒绝，返回 `UNSUPPORTED` |
| `frame_id` | string | `key_id`；用于定位拒绝帧，不用于业务去重 |

### 4.2 帧

| `type` | 方向 | 字段（除公共头） | 语义 |
| --- | --- | --- | --- |
| `register_capabilities_v2` | R→H | `capabilities`（v1 全部字段）、`host_fingerprint`、`os_version`、`toolchain_probes[]{name,version,sandbox_ok}`、`sandbox_probe{profile_version,write_denied,network_denied,uds_ok,nested_sandbox}`、`job_kinds[]`、`physical_slots` | 任一沙箱拒绝项为假时，`isolation_level` 不得高于 `worktree` |
| `verification_job_lease` | H→R | `identity`、`ttl_ms`、`session`、`executors[]{device_id,host_id}`、`verifier_host_id`、`self_verify_grant?`、`input`、`object_grants[]` | 首次签发；相同 `assignment_id` 重发须幂等 |
| `verification_job_renew` | R→H | `identity`、`echo_mono_ms: u64s` | Home 在单一事务内核验 `now_mono < expires_at_mono` |
| `verification_job_renew_ack` | H→R | `assignment_id`、`job_gen`、`echo_mono_ms`、`ttl_ms` | Runner 停机线为 `echo + ttl_ms`；没有 ACK 则停机线不前移 |
| `verification_job_cancel` | H→R | `assignment_id`、`job_gen`、`reason` | 先写墓碑再查运行表；空 `assignment_id` 拒绝 |
| `verification_job_release` | R→H | `identity`、`evidence`、`reason` | 仅交回占用与退出证据；已封死的旧指派也接受，但不推进业务状态 |
| `verification_job_report` | R→H | `identity`、`result`、`result_digest`、`exit_evidence`、`workdir_nonce` | 首次接纳要求指派有效且未到期 |
| `verification_job_report_ack` | H→R | `assignment_id`、`job_gen`、`result_digest`、`accepted`、`replayed`、`error_code?`、`message` | `accepted=false` 且为终局错误时，Runner 停止重发 |
| `frame_rejected` | 双向 | `rejected_frame_id`、`error_code`、`message` | 不携带原帧正文 |

`identity`（签发后不可变，每帧完整回传）：

| 字段 | 类型 | 规则 |
| --- | --- | --- |
| `home_id` / `home_epoch` | string / `u64s` | 与当前 Home 不符即 `ASSIGNMENT_STALE` |
| `job_id` / `job_gen` | `key_id` / `u64s` | 同一逻辑作业重派时 `job_gen + 1` |
| `assignment_id` | `key_id` | 每次签发全新，永不复用 |
| `job_kind` | enum | `node_verify`、`compose_baseline`、`build_candidate`、`integrate_graph` |
| `graph_id` / `graph_version` / `node_id` | string? / `u64s`? / string? | 无图任务三者均为 `null`；不得用空字符串代替 |
| `task_id` / `attempt_id` / `task_rev` / `manifest_digest` | string? / string? / `u64s`? / hex64? | `node_verify` 必填；其余类型为 `null` |
| `verifier_device_id` | string | 必须等于 mTLS 身份 |
| `policy_generation` | `u64s` | 撤权或策略变化后旧值失效 |
| `input_digest` | hex64 | 覆盖 `input` 的规范 JSON |

各类作业的 `input` 与 `result`：

| `job_kind` | `input` 必填 | `result` 必填 | 禁止 |
| --- | --- | --- | --- |
| `node_verify` | `artifact_manifest_sha256`、`baseline_manifest_sha256`、`verify_template`、`verify_cmd`、`allowed_paths[]`、`history_access` | `passed`、`exit_code`、`result_commit`、`log_object_sha256`、`tree_sha` | 修改产物、联网 |
| `compose_baseline` | `baseline_manifest_sha256`、`ordered_parents[]`、`toolchain_lock` | `composed_commit`、`tree_sha`、`bundle_sha256`、`conflict` | 多公共祖先时自行选择 |
| `build_candidate` | `target_branch`、`expected_target_sha`、`write_set_sha256`、`ordered_parents[]`、`combo_test_cmd` | `candidate_sha`、`tree_sha`、`candidate_bundle_sha256`、`diff_object_sha256`、`diff_complete`、`test_digest`、`passed` | **更新任何 Git ref** |
| `integrate_graph` | `candidate_sha`、`candidate_bundle_sha256`、`expected_target_sha`、`combo_test_cmd`、`upstream_receipts[]` | `candidate_sha`、`passed`、`exit_code`、`test_digest`、`log_object_sha256` | 重新生成候选；更新 ref |

- `self_verify_grant = {grant_id, policy_generation, host_id, reason: "no_second_mac_online"}`。`verifier_host_id` 与任一执行主机相同时必填，否则必须省略。
- `object_grants[] = {sha256, mode: "read"|"write", max_bytes}`，有效期与指派相同。
- `evidence` / `exit_evidence` 取值 `never_started`、`stopped`、`indeterminate`。无法核验全部后代时必须用 `indeterminate`。
- `result_digest = SHA256("wovra/job-result/v2\0" || RFC 8785 规范 JSON(result))`。

### 4.3 Home 侧状态机

```text
queued → assigned → reported → settled
           ├─ 到期 / 取消 / 换代 / Home 重启 → stop_pending ─ 退出已证实 → released → 可重派（job_gen + 1）
           └─ release(never_started | stopped) ──────────────────────────→ released
stop_pending ─ indeterminate ─→ 继续占用槽位与路径锁，等待人工隔离确认
```

1. 到期判断只用同一 `home_epoch` 的单调时钟，边界为 `now_mono < expires_at_mono`；等于即过期。
2. 封死指派与写入停机待证记录在同一事务。禁止沿用现有的直接删除（`home.rs:616-630`）与直接清空指派（`server.rs:1721`）。
3. 收到已提交的相同 `result_digest` 时补发 `replayed=true`；摘要不同返回 `ID_REUSED`。
4. 作业实例从 `assigned` 到 `released` 只占一个物理槽位；对应的 `Verifying` 任务不重复计数。
5. Home 重启后，先从停机待证记录还原槽位与路径锁，再允许派发。

## 5. SQLite 增量

### 5.1 版本与迁移规则

| 库 | 当前 | 目标 | 说明 |
| --- | --- | --- | --- |
| `home.db` | `SUPPORTED_SCHEMA_VERSION = 1`，另有版本外的 `IF NOT EXISTS` 表 | `HOME_SCHEMA_VERSION = 2` | 与 RunnerDb 拆分常量 |
| `runner.db` | 同一常量，1 | `RUNNER_SCHEMA_VERSION = 2` | 增加作业墓碑与待确认报告 |
| `replica.db` | 8 | 9 | 沿用现有逐级迁移 |
| `private.db` | 不存在 | 1 | 新建，仅限本机 |
| `m1.db` | 4 | 保持 4，转只读 | 不原地升级 |

1. 迁移前生成并校验一致副本；在单一 `BEGIN IMMEDIATE` 内完成 DDL、回填、外键检查和 `user_version` 更新。
2. 旧程序打开新库必须返回 `NewerSchema`；没有原地降级，只能恢复备份。
3. 现有以 `body TEXT` 保存 JSON 的表，新增字段须有明确的旧值解释；**安全字段不得静默默认为宽松值**。

### 5.2 `HomeDb` v2

```sql
CREATE TABLE workspace_policy (id INTEGER PRIMARY KEY CHECK (id = 1), policy_generation INTEGER NOT NULL,
  allow_single_host_self_verify INTEGER NOT NULL DEFAULT 0, allow_subscription_egress INTEGER NOT NULL DEFAULT 0,
  high_sensitivity INTEGER NOT NULL DEFAULT 1, body TEXT NOT NULL);
CREATE TABLE host (host_id TEXT PRIMARY KEY, label TEXT NOT NULL, os_family TEXT NOT NULL,
  confirmed_by TEXT NOT NULL, confirmed_at_ms INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE device_host (device_id TEXT PRIMARY KEY, host_id TEXT NOT NULL REFERENCES host(host_id),
  host_fingerprint TEXT NOT NULL, bound_at_ms INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX device_host_fp ON device_host (host_fingerprint);

CREATE TABLE task_graph (graph_id TEXT PRIMARY KEY, session TEXT NOT NULL, graph_version INTEGER NOT NULL,
  rev INTEGER NOT NULL, state INTEGER NOT NULL, parent_budget_id TEXT NOT NULL, repo_id TEXT NOT NULL,
  publisher_device_id TEXT NOT NULL, target_branch TEXT NOT NULL, expected_target_sha TEXT NOT NULL,
  integration_gen INTEGER NOT NULL DEFAULT 0, trust INTEGER NOT NULL DEFAULT 0, body TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX task_graph_session ON task_graph (session, state);
CREATE TABLE graph_plan (graph_id TEXT NOT NULL REFERENCES task_graph(graph_id), graph_version INTEGER NOT NULL,
  plan_digest BLOB NOT NULL, plan_object TEXT NOT NULL, created_at_ms INTEGER NOT NULL,
  PRIMARY KEY (graph_id, graph_version)) WITHOUT ROWID;
CREATE TABLE graph_node (graph_id TEXT NOT NULL, graph_version INTEGER NOT NULL, node_id TEXT NOT NULL,
  execution_generation INTEGER NOT NULL, task_id TEXT UNIQUE, node_spec_digest BLOB NOT NULL,
  upstream_digest BLOB NOT NULL, effective_policy_digest BLOB NOT NULL, trust INTEGER NOT NULL DEFAULT 0,
  body TEXT NOT NULL, PRIMARY KEY (graph_id, graph_version, node_id),
  FOREIGN KEY (graph_id, graph_version) REFERENCES graph_plan(graph_id, graph_version)) WITHOUT ROWID;
CREATE TABLE plan_approval (graph_id TEXT NOT NULL, graph_version INTEGER NOT NULL, plan_digest BLOB NOT NULL,
  policy_generation INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, state INTEGER NOT NULL, decided_by TEXT,
  PRIMARY KEY (graph_id, graph_version)) WITHOUT ROWID;

CREATE TABLE path_lock (holder_kind TEXT NOT NULL CHECK (holder_kind IN ('task', 'job')), holder_id TEXT NOT NULL,
  repo_id TEXT NOT NULL, path TEXT NOT NULL, PRIMARY KEY (holder_kind, holder_id, repo_id, path)) WITHOUT ROWID;
CREATE INDEX path_lock_path ON path_lock (repo_id, path);
CREATE TABLE runner_slot (instance_kind TEXT NOT NULL CHECK (instance_kind IN ('attempt', 'job')),
  instance_id TEXT NOT NULL, runner_device_id TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('active', 'stop_pending', 'quarantined')),
  since_ms INTEGER NOT NULL, PRIMARY KEY (instance_kind, instance_id)) WITHOUT ROWID;
CREATE INDEX runner_slot_runner ON runner_slot (runner_device_id);

CREATE TABLE verification_job (job_id TEXT PRIMARY KEY, job_kind TEXT NOT NULL, job_gen INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('queued', 'assigned', 'stop_pending', 'released', 'reported', 'settled')),
  graph_id TEXT, graph_version INTEGER, node_id TEXT, task_id TEXT, attempt_id TEXT, task_rev INTEGER,
  manifest_digest TEXT, input_digest BLOB NOT NULL, input_object TEXT NOT NULL, policy_generation INTEGER NOT NULL,
  assignment_id TEXT UNIQUE, verifier_device_id TEXT, home_epoch INTEGER, expires_at_mono INTEGER, self_verify_grant TEXT,
  CHECK (job_kind <> 'node_verify' OR (task_id IS NOT NULL AND attempt_id IS NOT NULL AND task_rev IS NOT NULL AND manifest_digest IS NOT NULL)),
  CHECK (graph_id IS NULL OR (graph_id <> '' AND graph_version IS NOT NULL)),
  CHECK (state <> 'assigned' OR (assignment_id IS NOT NULL AND verifier_device_id IS NOT NULL AND home_epoch IS NOT NULL AND expires_at_mono IS NOT NULL))) WITHOUT ROWID;
CREATE INDEX verification_job_state ON verification_job (state, verifier_device_id);
CREATE TABLE verification_job_stop (assignment_id TEXT PRIMARY KEY, job_id TEXT NOT NULL, job_gen INTEGER NOT NULL,
  verifier_device_id TEXT NOT NULL, cause TEXT NOT NULL, evidence TEXT, sealed_at_ms INTEGER NOT NULL, resolved_at_ms INTEGER) WITHOUT ROWID;
CREATE TABLE verification_job_receipt (assignment_id TEXT PRIMARY KEY, job_id TEXT NOT NULL, job_gen INTEGER NOT NULL,
  result_digest BLOB NOT NULL, result_json TEXT NOT NULL, trust INTEGER NOT NULL, committed_at_ms INTEGER NOT NULL) WITHOUT ROWID;

CREATE TABLE budget_account (parent_budget_id TEXT PRIMARY KEY, device TEXT NOT NULL, command_id TEXT NOT NULL,
  pricing_version TEXT NOT NULL, limit_units INTEGER NOT NULL, reserved_units INTEGER NOT NULL DEFAULT 0,
  used_units INTEGER NOT NULL DEFAULT 0, UNIQUE (device, command_id),
  CHECK (limit_units >= 0 AND reserved_units >= 0 AND used_units >= 0 AND reserved_units + used_units <= limit_units)) WITHOUT ROWID;
CREATE TABLE budget_allowance (sub_allowance_id TEXT PRIMARY KEY, parent_budget_id TEXT NOT NULL REFERENCES budget_account(parent_budget_id),
  owner_kind TEXT NOT NULL, owner_id TEXT NOT NULL, granted_units INTEGER NOT NULL, used_units INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL CHECK (state IN ('open', 'settled', 'cost_unknown')), CHECK (used_units BETWEEN 0 AND granted_units)) WITHOUT ROWID;
CREATE TABLE budget_request (sub_allowance_id TEXT NOT NULL REFERENCES budget_allowance(sub_allowance_id), request_id TEXT NOT NULL,
  held_units INTEGER NOT NULL, final_units INTEGER, state TEXT NOT NULL CHECK (state IN ('held', 'settled', 'unknown')),
  PRIMARY KEY (sub_allowance_id, request_id)) WITHOUT ROWID;
CREATE TABLE usage_event (attempt_id TEXT NOT NULL, usage_seq INTEGER NOT NULL, usage_scope_id TEXT NOT NULL,
  is_cumulative INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (attempt_id, usage_seq)) WITHOUT ROWID;

CREATE TABLE lead_turn (turn_id TEXT PRIMARY KEY, buddy_id TEXT NOT NULL, command_id TEXT NOT NULL, task_id TEXT NOT NULL,
  state TEXT NOT NULL, tries INTEGER NOT NULL CHECK (tries BETWEEN 0 AND 2), derived_from_private_memory INTEGER NOT NULL DEFAULT 0,
  body TEXT NOT NULL) WITHOUT ROWID;
CREATE UNIQUE INDEX lead_turn_serial ON lead_turn (buddy_id) WHERE state IN ('queued', 'running');
CREATE TABLE lead_outcome (turn_id TEXT PRIMARY KEY, attempt_id TEXT NOT NULL, epoch INTEGER NOT NULL, fence INTEGER NOT NULL,
  task_rev INTEGER NOT NULL, outcome_digest BLOB NOT NULL, kind INTEGER NOT NULL, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE input_ledger (task_id TEXT NOT NULL, input_no INTEGER NOT NULL, logical_input_id TEXT NOT NULL UNIQUE,
  state INTEGER NOT NULL, attempt_id TEXT, turn_id TEXT, steer_id TEXT, carried_to_task TEXT, updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (task_id, input_no), CHECK (input_no >= 1)) WITHOUT ROWID;
CREATE UNIQUE INDEX input_ledger_steer ON input_ledger (attempt_id, steer_id) WHERE steer_id IS NOT NULL;

CREATE TABLE effect_v2 (effect_id TEXT PRIMARY KEY, intent_key TEXT NOT NULL UNIQUE, session TEXT NOT NULL, task_id TEXT,
  kind INTEGER NOT NULL, state INTEGER NOT NULL, send_gen INTEGER NOT NULL DEFAULT 0, params_digest BLOB NOT NULL,
  request_object TEXT NOT NULL, diff_object_sha256 TEXT, receipt TEXT, rev INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE approval_v2 (approval_id TEXT PRIMARY KEY, effect_id TEXT NOT NULL REFERENCES effect_v2(effect_id),
  binding_digest BLOB NOT NULL, policy_generation INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, state INTEGER NOT NULL,
  decided_by TEXT, consumed_send_gen INTEGER, body TEXT NOT NULL) WITHOUT ROWID;
CREATE UNIQUE INDEX approval_v2_open ON approval_v2 (effect_id) WHERE state IN (1, 2);
CREATE TABLE publish_authorization (effect_id TEXT NOT NULL REFERENCES effect_v2(effect_id), send_gen INTEGER NOT NULL,
  subject_kind TEXT NOT NULL CHECK (subject_kind IN ('graph', 'task')), subject_id TEXT NOT NULL CHECK (subject_id <> ''),
  subject_version INTEGER NOT NULL, integration_gen INTEGER NOT NULL, publisher_device_id TEXT NOT NULL, new_ref TEXT NOT NULL,
  binding_json TEXT NOT NULL, outcome INTEGER, receipt_json TEXT, PRIMARY KEY (effect_id, send_gen)) WITHOUT ROWID;
CREATE UNIQUE INDEX publish_once ON publish_authorization (subject_kind, subject_id, subject_version, integration_gen)
  WHERE outcome IS NULL OR outcome IN (1, 4);

CREATE TABLE memory (memory_id TEXT PRIMARY KEY, scope_kind TEXT NOT NULL CHECK (scope_kind IN ('user', 'project', 'task')),
  scope_id TEXT NOT NULL, dedup_key TEXT NOT NULL, version INTEGER NOT NULL, tombstoned INTEGER NOT NULL DEFAULT 0,
  expires_at_ms INTEGER, scrub_gen INTEGER, body TEXT NOT NULL) WITHOUT ROWID;
CREATE UNIQUE INDEX memory_live ON memory (scope_kind, scope_id, dedup_key) WHERE tombstoned = 0;
CREATE TABLE memory_proposal (proposal_id TEXT PRIMARY KEY, scope_kind TEXT NOT NULL CHECK (scope_kind IN ('user', 'project', 'task')),
  scope_id TEXT NOT NULL, state INTEGER NOT NULL, version INTEGER NOT NULL, content_digest BLOB NOT NULL, memory_id TEXT, body TEXT NOT NULL) WITHOUT ROWID;
CREATE VIRTUAL TABLE memory_fts USING fts5(memory_id UNINDEXED, title, content);
INSERT INTO memory_fts (memory_fts, rank) VALUES ('secure-delete', 1);
CREATE TABLE memory_grant (grant_kind TEXT NOT NULL, subject TEXT NOT NULL, object TEXT NOT NULL, granted_by TEXT NOT NULL,
  granted_at_ms INTEGER NOT NULL, PRIMARY KEY (grant_kind, subject, object)) WITHOUT ROWID;
CREATE TABLE buddy (buddy_id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE persona (persona_id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE repo_binding (repo_id TEXT NOT NULL, device_id TEXT NOT NULL, trusted_root_oid TEXT NOT NULL, object_format TEXT NOT NULL,
  body TEXT NOT NULL, PRIMARY KEY (repo_id, device_id)) WITHOUT ROWID;
CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at_ms INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT NOT NULL, allowed INTEGER NOT NULL, reason TEXT NOT NULL, origin TEXT NOT NULL DEFAULT 'home');

CREATE TABLE feed_snapshot (snapshot_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, feed TEXT NOT NULL, generation INTEGER NOT NULL,
  subscription INTEGER NOT NULL, watermark INTEGER NOT NULL, policy_generation INTEGER NOT NULL, home_epoch INTEGER NOT NULL,
  expires_at_mono INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE feed_snapshot_page (snapshot_id TEXT NOT NULL REFERENCES feed_snapshot(snapshot_id) ON DELETE CASCADE,
  page_no INTEGER NOT NULL, page_sha256 BLOB NOT NULL, body BLOB NOT NULL, PRIMARY KEY (snapshot_id, page_no)) WITHOUT ROWID;

CREATE TABLE restore_stage (id INTEGER PRIMARY KEY CHECK (id = 1), restore_instance_id TEXT NOT NULL,
  stage TEXT NOT NULL CHECK (stage IN ('restored_read_only', 'restored_isolated', 'reconciled', 'active')),
  revocations_applied INTEGER NOT NULL DEFAULT 0, invites_cleared INTEGER NOT NULL DEFAULT 0,
  erasure_checked INTEGER NOT NULL DEFAULT 0, closure_checked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE restore_resolution (item_kind TEXT NOT NULL CHECK (item_kind IN ('effect', 'billing', 'publish', 'intent')),
  item_id TEXT NOT NULL, resolution TEXT NOT NULL CHECK (resolution IN ('happened', 'absent', 'frozen')), evidence TEXT NOT NULL,
  operator_uid TEXT NOT NULL, at_ms INTEGER NOT NULL, PRIMARY KEY (item_kind, item_id)) WITHOUT ROWID;
CREATE TABLE import_run (source_binding_id TEXT PRIMARY KEY, source_sha256 TEXT NOT NULL,
  stage TEXT NOT NULL CHECK (stage IN ('frozen', 'private_copied', 'home_copied', 'verified', 'switched', 'erased')), counts_json TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE import_row (source_binding_id TEXT NOT NULL REFERENCES import_run(source_binding_id), source_table TEXT NOT NULL,
  source_row_id TEXT NOT NULL, source_version INTEGER NOT NULL, disposition TEXT NOT NULL, target_id TEXT,
  PRIMARY KEY (source_binding_id, source_table, source_row_id, source_version)) WITHOUT ROWID;
```

现有表的变化：

| 表 | 处理 |
| --- | --- |
| `m3_verification_assignment` | 迁移时未完成项一律写入 `verification_job_stop`（退出证据未知），不直接转为可派发；随后停写，M5 删除 |
| `m3_verify_receipt` | 保留只读，仅用于旧结果幂等查询；旧结果没有 `host_id` 证明，**信任值按 `SelfVerifiedSingleHost` 处理** |
| `effect`、`approval` | 终态保留只读；`PROPOSED` 作废；`AUTHORIZED` 作废并要求重批；`SENDING` / `UNKNOWN` 转入 `effect_v2` 并冻结为 `UNKNOWN` |
| `input` | 正文不动；`no <= inputs_read` 回填为 `APPLIED`，其余为 `PENDING`；活跃尝试中已投未读的回填为 `UNCERTAIN` |
| `task.body` | 新增 `task_kind`、`write_policy`、`result_kind`、`graph_ref`、`trust`；旧终态任务标为只读历史；旧非终态任务的 `allowed_paths` 为空时转 `RECONCILING`，不推断权限 |
| `object_kind` | 增加 `baseline_manifest`、`root_bundle`、`graph_plan`、`candidate_bundle`、`integration_diff`、`verification_job_input`、`verification_job_result`、`verify_log`；**未知种类不再回落为 `raw_blob`**，备份与 GC 遇到时失败关闭 |
| `home_isolation_proof` | 保留；阶段 1 写入后不激活 Home |

### 5.3 `RunnerDb` v2、`ReplicaDb` v9 与 `PrivateMemoryDb` v1

| 库 | 表 | 关键列与规则 |
| --- | --- | --- |
| Runner | `job_run` | `assignment_id` 主键、`job_gen`、`state`、`workdir_nonce`、`pid`、`pid_start`；启动前先提交 |
| Runner | `job_tombstone` | `assignment_id` 主键、`at_ms`；容量 2048，持久化，重启后继续拦截晚到租约 |
| Runner | `job_report` | `assignment_id` 主键、`result_digest`、`body`；收到 ACK 才删除 |
| Runner | `publish_intent` | `(effect_id, send_gen)` 主键、`binding_json`、`state`；执行 `git update-ref` 前先提交 |
| Replica | `item` | 新增 `tombstone INTEGER NOT NULL DEFAULT 0` |
| Replica | `snapshot_stage` | `feed` 主键、`snapshot_id`、`home_id`、`home_epoch`、`generation`、`subscription`、`watermark`、`policy_generation`、`next_page`、`next_cursor` |
| Replica | `snapshot_stage_page` | `(feed, page_no)` 主键、`page_sha256`、`body`；收齐并校验前界面不可见 |
| Replica | `memory_fts` | FTS5，启用 `secure-delete`；缩权时先锁读，再清理 |
| Replica | `approval_cache.body` | 增加 `diff_object_sha256`、`binding_digest`、`diff_complete`、`trust` |

副本切换快照时，在同一事务内再次核对 `generation`、`subscription`、`policy_generation` 和锁状态，然后只替换该 feed 的投影。过期、缩权或 `DiskFull` 时删除暂存，`ready` 与游标保持不变。

```sql
-- PrivateMemoryDb：<state_root>/private/<account+workspace 摘要>/private.db
CREATE TABLE private_meta (id INTEGER PRIMARY KEY CHECK (id = 1), device_id TEXT NOT NULL, key_id TEXT NOT NULL,
  wrapped_dek BLOB NOT NULL, erased_through_gen INTEGER NOT NULL DEFAULT 0);
CREATE TABLE private_memory (memory_id TEXT PRIMARY KEY, buddy_id TEXT NOT NULL, version INTEGER NOT NULL,
  tombstoned INTEGER NOT NULL DEFAULT 0, expires_at_ms INTEGER, dedup_mac BLOB NOT NULL, nonce BLOB, ciphertext BLOB,
  CHECK (tombstoned = 1 OR (length(nonce) = 12 AND ciphertext IS NOT NULL))) WITHOUT ROWID;
CREATE UNIQUE INDEX private_memory_live ON private_memory (buddy_id, dedup_mac) WHERE tombstoned = 0;
CREATE TABLE private_proposal (proposal_id TEXT PRIMARY KEY, buddy_id TEXT NOT NULL, state TEXT NOT NULL, version INTEGER NOT NULL,
  memory_id TEXT, nonce BLOB, ciphertext BLOB) WITHOUT ROWID;
CREATE TABLE private_grant (buddy_id TEXT NOT NULL, device_id TEXT NOT NULL, granted_by TEXT NOT NULL, granted_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER, PRIMARY KEY (buddy_id, device_id)) WITHOUT ROWID;
CREATE TABLE private_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at_ms INTEGER NOT NULL, action TEXT NOT NULL,
  target TEXT NOT NULL, allowed INTEGER NOT NULL, reason TEXT NOT NULL);
```

`PrivateMemoryDb` 规则：

1. 正文逐行使用 AES-256-GCM（仓库已有 `ring`）。随机 96 位 nonce 不得复用；AAD 为 `(表名, 行 ID, buddy_id, device_id, version, key_id)`。标题、标签、`allowed_models` 与来源都在密文内。
2. 数据密钥由系统钥匙串保护：macOS / iOS Keychain 使用 `ThisDeviceOnly`，Windows 使用当前用户 DPAPI。取不到密钥时锁定，不得新建密钥覆盖旧库。
3. **不建 FTS 或明文索引**；检索时在内存中解密，进程退出即失效。
4. 不进入 Home 备份、同步、Outbox、遥测或崩溃报告。迁移备份采用同样的加密，且只留在原设备。
5. 只有 `BrokeredStrict` 可读取受模型限制的内容；`ScopedEgressSubscription` 返回 `MEMORY_POLICY_DENIED`。首次注入前先提交 `lead_turn.derived_from_private_memory = 1`。

### 5.4 `m1.db` 迁移矩阵

固定顺序：**先按 `scope` 分流，再看 `status`。**

| 来源 | 条件 | 去向 | 规则 |
| --- | --- | --- | --- |
| `m1_memory` | `buddy_private`，任何状态 | 原设备 `private.db` | 不进入 Home、Outbox 或归档；`device_id` 不是本机则隔离并报告 |
| `m1_memory` | `user` / `project`，有效 | `HomeDb.memory` | 保留 ID、版本、模型限制、过期时间 |
| `m1_memory` | `user` / `project`，已墓碑 | `HomeDb.memory` 墓碑 | 只迁水位，不迁正文 |
| `m1_memory` | `task_note`，任务可映射 | `HomeDb.memory`，`scope_kind='task'` | 随任务归档 |
| `m1_memory` | `task_note`，孤立 | 本机隔离区 | 用户确认后清理 |
| `m1_memory_proposal` | `buddy_private`，**任何状态，无论有无 `linked_memory_id`** | 原设备 `private.db` | 先判断 scope，不能因 `pending` 走 Home |
| `m1_memory_proposal` | 非私密 `pending` | `HomeDb.memory_proposal` | 重算摘要，版本加一，须重新审批 |
| `m1_memory_proposal` | 非私密已决 | `HomeDb.memory_proposal` 终态 | 不触发再次写入 |
| `m1_policy` | `device_holds_buddy` | `private_grant` | 本地 `dev-…` 经受信映射表转换；无法映射则不授予 |
| `m1_policy` | `buddy_reads_project`、`buddy_reads_user`、`plugin_shows_project` | `memory_grant` | 只迁现存行。**缺失行表示已撤权，禁止由默认种子补回** |
| `m1_audit` | 目标属于私密域或无法判断 | `private_audit` | 不上传 |
| `m1_audit` | 其他 | `audit`，`origin='m1'` | 只作记录，不据此恢复授权 |
| `m1_scrub`、`m1_memory_revision` | 全部 | 两侧擦除水位与修订起点 | `pending_gen > done_gen` 时先完成擦除 |
| `m1_buddy`、`m1_persona` | 全部 | `buddy`、`persona` | 保留版本；引用私密正文的字段先剥离 |
| `m1_config` | 主题、布局 | 本机偏好文件 | 不属于 Home |
| `m1_binding` | 全部 | `repo_binding` | 重验仓库身份；失败则不迁 |
| `m1_graph` + 子表 | `merged`、`handed_off`、`failed` | 本机只读归档 | `import_row` 只记 ID、状态与摘要 |
| `m1_graph` + 子表 | `ready_to_integrate`、`paused`、`conflict`，无活进程 | 本机只读归档 | 标记「需在新引擎重新提交」，旧审批作废 |
| `m1_graph` | `running`、`merging`，或存在 `m1_process` 行 | **阻止迁移** | 先由旧引擎停止并结算 |
| `m1_merge_ledger` | `pending` | **阻止迁移** | 先核对 Git ref |
| `m1_merge_ledger`、`m1_budget_ledger` | 已结算 | 本机只读归档 | 未知费用阻止迁移 |
| `m1_node`、`m1_attempt`、`m1_artifact` | 随所属图 | 本机只读归档 | Prompt、日志可能含私密派生内容，不上传 |
| `m1_workdir` | 随所属图 | 不迁移 | 由旧引擎完成清理 |
| `m1_process` | 必须为零行 | 不迁移 | 非零即停止 |

切换流程：取得 `engine.lock` 并停止旧写者 → 检查阻止项 → 生成一致副本与摘要 → 写 `private.db` 并校验 → 写 `HomeDb` 并校验 → 核对各表计数、摘要与墓碑 → 提交 `switched` → 安全擦除旧库、WAL 与临时副本 → 提交 `erased`。每步以 `import_run.stage` 续跑；`import_row` 主键防止重复导入。提交 `switched` 后禁止回到旧库写入。

## 6. 错误码与恢复门禁

### 6.1 新增 `ErrorCode`

| 编号 | 名称 | 触发 | 接收方动作 | 旧端映射 |
| --- | --- | --- | --- | --- |
| 7 | `ASSIGNMENT_STALE` | 作业到期、被替代或任务已离开对应状态 | 停止作业，上报退出证据；不重试结果 | `STALE_LEASE` |
| 8 | `SNAPSHOT_EXPIRED` | 快照过期、增量断档或权限代次变化 | 丢弃整批暂存，重新申请 | `CURSOR_EXPIRED` |
| 9 | `INPUT_UNSETTLED` | `Complete` 时仍有 `ASSIGNED` / `UNCERTAIN` 输入 | 保持任务打开，进入核查 | `RESULT_UNKNOWN` |
| 10 | `STOP_UNPROVEN` | 旧尝试退出未证实时要求复工或重派 | 等待证据或人工隔离 | `RESULT_UNKNOWN` |
| 11 | `COST_UNKNOWN` | 费用无法确认 | 保留额度，禁止自动重发 | `RESULT_UNKNOWN` |
| 106 | `SELF_VERIFY_FORBIDDEN` | 同机自验不满足 §2.3，或自验结果尝试无人值守发布 | 等待第二台主机或在线人工审批 | `PERMISSION_DENIED` |
| 107 | `EGRESS_DENIED` | 模型、路由或出口档不在授权内 | 终止请求，不切换到更宽的出口 | `PERMISSION_DENIED` |
| 108 | `PRESENCE_REQUIRED` | 订阅档缺少本人确认或在场租约 | 关闭隧道，等待本人确认 | `PERMISSION_DENIED` |
| 109 | `MEMORY_POLICY_DENIED` | 记忆与模型、设备或出口档不匹配 | 不注入；提示可用出口 | `PERMISSION_DENIED` |
| 110 | `ROLE_FORBIDDEN` | 当前 `wovrad` 角色不允许该操作 | 不重试，不自动换角色 | `PERMISSION_DENIED` |
| 111 | `BASELINE_UNAVAILABLE` | 前置对象缺失、仓库身份不符或存在多个公共祖先 | 暂停，等待人工处理 | `NOT_FOUND` |

`NoIndependentVerifierAvailable` 是等待原因（`WAIT_REASON_NO_INDEPENDENT_VERIFIER`），不是错误。本机边界另有 `ERR_ROLE_MISMATCH`、`ERR_ROLE_REQUIRED`、`ERR_HOME_LOCKED`、`ERR_PRIVATE_KEY_UNAVAILABLE`、`ERR_MIGRATION_BLOCKED`；它们不进入线上枚举。`local.proto` 的 `LocalErrorCode` 与 `FfiError` 须一对一映射上表，未知值显示为通用失败，不得当作可重试。

### 6.2 冲突、未知与重试

| 情况 | 自动重试 | 规则 |
| --- | --- | --- |
| 帧未送达、无业务回执 | 是，原 ID + 原字节 | 先 `Query`，再重发 |
| `VERSION_CONFLICT` | 否 | 展示当前状态，由用户重新决定 |
| `ID_REUSED` | 否 | 视为程序错误或攻击，记审计 |
| `ASSIGNMENT_STALE` | 结果否；作业可由 Home 重派 | 先证明停止，再签发新 `assignment_id` |
| `UNCERTAIN` 输入 | 否 | 用户选择跳过或作为新输入重发 |
| 作用 `SENDING` 无响应 | 否，只查询 | 转 `UNKNOWN`；弱一致 `404` 不算未发生 |
| 发布失联 | 否 | 依次核对新 ref、候选 SHA、发布者凭证；都无法核对则冻结 |

### 6.3 备份恢复三阶段门禁

`HOME_MODE_RESTORED_READ_ONLY → HOME_MODE_RESTORED_ISOLATED → HOME_MODE_ACTIVE`

| 项目 | `RESTORED_READ_ONLY` | `RESTORED_ISOLATED` | `ACTIVE` |
| --- | --- | --- | --- |
| 进入条件 | 备份恢复完成 | `RecordIsolationProof` 已提交 | `ActivateRestoredHome` 已提交 |
| 旧设备证书读写、同步 | 拒绝 | 拒绝 | 仅限重新注册的设备 |
| 本机管理员 | 仅记录隔离证明 | 撤权、重新注册、核销、检查 | 正常 |
| 派单、作业、审批、发布 | 拒绝 | 拒绝 | 允许 |
| `ProbeRemote`、推送等外呼 | **出口处硬拒绝** | **出口处硬拒绝** | 允许 |
| 线上 `ConfirmIsolation` | 返回 `UNSUPPORTED` | 返回 `UNSUPPORTED` | 返回 `VERSION_CONFLICT` |

激活须在同一事务内逐项确认：

| # | 条件 | 不满足时 |
| --- | --- | --- |
| 1 | 隔离证明有效，且绑定当前 `restore_instance_id` | 保持原阶段 |
| 2 | 备份后的撤权日志已应用，旧邀请已清空 | 保持 `RESTORED_ISOLATED` |
| 3 | 删除水位已核对；缺失水位的敏感域已隔离 | 同上 |
| 4 | 全量递归对象闭包校验通过 | 同上 |
| 5 | `effect`、`billing`、`publish`、`intent` 未决项已核销或显式 `frozen` | 同上 |
| 6 | 恢复前全部 `attempt` 与作业已转停止待证，槽位与路径锁已还原 | 同上 |

`frozen` 条目激活后仍冻结对应的预算、重试与发布，不因激活而解除。现状有两处必须先改：`ConfirmIsolation` 直接置 `Active`（`core/home/client.rs:327-333`）；恢复时会生成 `ProbeRemote`（`core/home/lifecycle.rs:226-228`）。外呼禁令须在动作执行出口实现，不能只依赖调用方不触发。

## 7. macOS 沙箱契约

1. **profile 以 `(deny default)` 为底**，路径经 `realpath` 规范化后作为参数传入，不拼接未转义文本。实测 `/tmp/...` 写法不匹配 `/private/tmp/...`，结果是拒绝。
2. 只读快照：工作区只有 `file-read*`；写入仅限本次尝试的 `scratch_tmp` 与 `/dev/null`。
3. 网络默认拒绝。实测以下三种规则写法等价有效，统一采用第二种，语义最明确：

   ```scheme
   (allow network-outbound (local unix-socket (literal "<sock>")))   ; 有效
   (allow network-outbound (remote unix-socket (literal "<sock>")))  ; 有效，采用
   (allow network-outbound (literal "<sock>"))                       ; 有效
   ```

4. 桥优先使用继承的 `socketpair` / stdio fd：在 `(deny network*)` 且无任何例外时仍可通信，路径也不会暴露。适配器取得 fd 后立即设置 `FD_CLOEXEC`；实测其工具子进程随后得到 `EBADF`。
5. 只能用路径 UDS 时，socket 目录对沙箱只读，路径不超过 103 字节；代理逐连接用 `LOCAL_PEERPID` 核对适配器 PID 与启动时间，并要求一次性凭证。单一回环端口在技术上可用，但无法识别工具子进程，只作最后选择。
6. 不嵌套 `sandbox-exec`。每个引擎登记 `sandbox_owner = outer | engine`，两者不能同时启用。
7. Mac 工具链：只读放行 `xcode-select -p` 所属的 `.app`；`DerivedData`、模块缓存和临时目录全部指向本次尝试的 `scratch_tmp`。`xcrun` 会提示无法写入系统缓存，不影响退出码。
8. 停止证明：先关闭代理流，再终止进程组，然后按 `(pid, 启动时间)` 核验全部已登记后代。发现脱离者或无法枚举时上报 `INDETERMINATE`。
9. Runner 启动自检至少覆盖：写工作区被拒、写兄弟目录被拒、外网被拒、非专属 UDS 被拒、专属通道可用、声明的工具链可运行。任一失败就降低上报等级。

## 8. 本文新增的补充裁决

以下内容 ADR-002 没有写明。为使契约可编码，本文已选定默认值，**需 Lead 复核**。

| 编号 | 裁决 | 理由 |
| --- | --- | --- |
| S1 | `host_id` 由 Home 签发，指纹只用于归并同机 | 自报值可伪造，不能作为独立性的依据 |
| S2 | U4 开关只存 `HomeDb`，不进仓库策略文件 | 仓库内容不得自授权限 |
| S3 | 第二台 Mac 是否在线，以派发时为准；提交时复查开关、代次和授权 | 避免验证完成后因设备上线而作废 |
| S4 | 旧 `m3_verify_receipt` 一律按 `SelfVerifiedSingleHost` 处理 | 旧数据没有主机证明 |
| S5 | 新 ID 使用不含 `:` 的 `key_id` | 消除 `item_key` 歧义 |
| S6 | 旧端用 `CompactedBatch` 跳过新事件 | 避免旧端拒绝整帧或游标断档 |
| S7 | 新增 `snapshot_pages_v1` 特性 | ADR 定义了分页，但没有命名特性 |
| S8 | 新增 `verification_job_renew_ack` | 半开连接下，Runner 需要自己的停机线 |
| S9 | 新增 `LeadOutcomeRecorded`，键为 `lead:<tid>:<turn_id>` | ADR 指定了 feed，但未给出条目键 |
| S10 | `TriggerReplan` 仅在线 | 它绑定当前 `graph_version`，离线排队几乎必然冲突 |
| S11 | 恢复三阶段只走本机管理 RPC，不新增线上命令 | ADR 要求仅本机受控入口 |
| S12 | 私密库采用行级 AES-256-GCM，且不建全文索引 | 当前 SQLite 构建不含库级加密；明文索引会泄漏正文 |
| S13 | `m1` 历史图归档留在原设备，Home 只存索引与摘要 | 旧 Prompt 与日志可能含私密派生内容 |
| S14 | 工作区默认按高敏处理（`high_sensitivity = 1`） | 订阅档须由用户显式放开 |

## 9. macOS MBP 原始探针样本与结论

样本采集于 2026-12-28（首条 `date -u` 为 12:41:32Z）。探针只写入 `/tmp` 下的随机目录与会话临时目录，结束后已删除并核对无残留。为验证断网，对照组曾向 `1.1.1.1` 建立一次 TCP/UDP 连接，并解析 `example.com`；没有发送项目或用户信息。样本仅隐去随机目录名、用户临时目录和签名身份。§9.1 与 §9.5 的首个代码块由命令输出摘录整理，其余代码块为探针逐字输出。

### 9.1 环境

```text
macOS 27.3 (26C62) / Darwin 27.3.0 arm64 / Mac17,13 / Apple M5 Pro / 48 GiB
rustc 1.101.0 (4fe83d837 2026-12-22) / cargo 1.101.0 (6b5fa4792 2026-12-16)
rust targets: aarch64-apple-darwin, aarch64-apple-ios, aarch64-apple-ios-sim, x86_64-pc-windows-msvc
node v22.24.0 / npm 10.9.9 / git 2.54.0 (Apple Git-157，仅 /usr/bin/git)
Xcode 27.3 (27C47) / macOS SDK 27.3 / iOS SDK 27.3 / xcode-select: /Applications/Xcode.app/Contents/Developer
/usr/bin/sandbox-exec 存在 / System Integrity Protection: enabled
```

### 9.2 Seatbelt 只读快照 + 断网 + UDS

基础 profile（`<R>` 为规范化后的探针根目录），各 N 组在其后追加样本中的 `rule`：

```scheme
(version 1)(allow default)(deny network*)(deny file-write*)
(deny file-read-data (subpath "<R>/other"))
(allow file-write* (subpath "<R>/scratch") (literal "/dev/null"))
```

```text
socket path length=43 (sun_path max 104)
== C0 control, no sandbox
  UDS dedicated broker               OK reply="broker:ping"
  UDS other (undeclared)             OK reply="OTHER:ping"
  TCP external 1.1.1.1:443           OK
  TCP loopback declared port         OK
  TCP loopback other port            OK
  UDP external 1.1.1.1:53            OK
  DNS getaddrinfo                    OK resolved
  TCP bind+listen loopback           OK
== N0 deny network*, no exception
   rule: (none)
  UDS dedicated broker               FAIL errno=1 (Operation not permitted)
  UDS other (undeclared)             FAIL errno=1 (Operation not permitted)
  TCP external 1.1.1.1:443           FAIL errno=1 (Operation not permitted)
  TCP loopback declared port         FAIL errno=1 (Operation not permitted)
  TCP loopback other port            FAIL errno=1 (Operation not permitted)
  UDP external 1.1.1.1:53            FAIL errno=1 (Operation not permitted)
  DNS getaddrinfo                    nodename nor servname provided, or not known
  TCP bind+listen loopback           FAIL errno=1 (Operation not permitted)
== N1 ADR task syntax (local unix-socket (literal))
   rule: (allow network-outbound (local unix-socket (literal "<R>/bridge/broker.sock")))
  UDS dedicated broker               OK reply="broker:ping"
  UDS other (undeclared)             FAIL errno=1 (Operation not permitted)
  TCP external 1.1.1.1:443           FAIL errno=1 (Operation not permitted)
  TCP loopback declared port         FAIL errno=1 (Operation not permitted)
  TCP loopback other port            FAIL errno=1 (Operation not permitted)
  UDP external 1.1.1.1:53            FAIL errno=1 (Operation not permitted)
  DNS getaddrinfo                    nodename nor servname provided, or not known
  TCP bind+listen loopback           FAIL errno=1 (Operation not permitted)
== N2 (remote unix-socket (literal))
   rule: (allow network-outbound (remote unix-socket (literal "<R>/bridge/broker.sock")))
  UDS dedicated broker               OK reply="broker:ping"
  UDS other (undeclared)             FAIL errno=1 (Operation not permitted)
  TCP external 1.1.1.1:443           FAIL errno=1 (Operation not permitted)
  TCP loopback declared port         FAIL errno=1 (Operation not permitted)
  TCP loopback other port            FAIL errno=1 (Operation not permitted)
  UDP external 1.1.1.1:53            FAIL errno=1 (Operation not permitted)
  DNS getaddrinfo                    nodename nor servname provided, or not known
  TCP bind+listen loopback           FAIL errno=1 (Operation not permitted)
== N3 (remote unix-socket (path-literal))
   rule: (allow network-outbound (remote unix-socket (path-literal "<R>/bridge/broker.sock")))
  UDS dedicated broker               OK reply="broker:ping"
  UDS other (undeclared)             FAIL errno=1 (Operation not permitted)
  TCP external 1.1.1.1:443           FAIL errno=1 (Operation not permitted)
  TCP loopback declared port         FAIL errno=1 (Operation not permitted)
  TCP loopback other port            FAIL errno=1 (Operation not permitted)
  UDP external 1.1.1.1:53            FAIL errno=1 (Operation not permitted)
  DNS getaddrinfo                    nodename nor servname provided, or not known
  TCP bind+listen loopback           FAIL errno=1 (Operation not permitted)
== N4 (literal path) on network-outbound
   rule: (allow network-outbound (literal "<R>/bridge/broker.sock"))
  UDS dedicated broker               OK reply="broker:ping"
  UDS other (undeclared)             FAIL errno=1 (Operation not permitted)
  TCP external 1.1.1.1:443           FAIL errno=1 (Operation not permitted)
  TCP loopback declared port         FAIL errno=1 (Operation not permitted)
  TCP loopback other port            FAIL errno=1 (Operation not permitted)
  UDP external 1.1.1.1:53            FAIL errno=1 (Operation not permitted)
  DNS getaddrinfo                    nodename nor servname provided, or not known
  TCP bind+listen loopback           FAIL errno=1 (Operation not permitted)
== N5 non-canonical /tmp spelling
   rule: (allow network-outbound (literal "/tmp/wm4a.<rand>/bridge/broker.sock"))
  UDS dedicated broker               FAIL errno=1 (Operation not permitted)
  UDS other (undeclared)             FAIL errno=1 (Operation not permitted)
  TCP external 1.1.1.1:443           FAIL errno=1 (Operation not permitted)
  TCP loopback declared port         FAIL errno=1 (Operation not permitted)
  TCP loopback other port            FAIL errno=1 (Operation not permitted)
  UDP external 1.1.1.1:53            FAIL errno=1 (Operation not permitted)
  DNS getaddrinfo                    nodename nor servname provided, or not known
  TCP bind+listen loopback           FAIL errno=1 (Operation not permitted)
== N6 single loopback port, no UDS
   rule: (allow network-outbound (remote ip "localhost:49368"))
  UDS dedicated broker               FAIL errno=1 (Operation not permitted)
  UDS other (undeclared)             FAIL errno=1 (Operation not permitted)
  TCP external 1.1.1.1:443           FAIL errno=1 (Operation not permitted)
  TCP loopback declared port         OK
  TCP loopback other port            FAIL errno=1 (Operation not permitted)
  UDP external 1.1.1.1:53            FAIL errno=1 (Operation not permitted)
  DNS getaddrinfo                    nodename nor servname provided, or not known
  TCP bind+listen loopback           FAIL errno=1 (Operation not permitted)
== F filesystem, ReadOnlySnapshot (N4 profile)
  read workspace file                OK
  read outside (denied domain)       FAIL errno=1 (Operation not permitted)
  create in workspace                FAIL errno=1 (Operation not permitted)
  append workspace file              FAIL errno=1 (Operation not permitted)
  unlink workspace file              FAIL errno=1 (Operation not permitted)
  rename inside workspace            FAIL errno=1 (Operation not permitted)
  mkdir in workspace                 FAIL errno=1 (Operation not permitted)
  chmod workspace file               FAIL errno=1 (Operation not permitted)
  setxattr workspace file            FAIL errno=1 (Operation not permitted)
  create in scratch_tmp              OK
  append in scratch_tmp              OK
  rename scratch -> workspace        FAIL errno=1 (Operation not permitted)
  symlink scratch/l -> workspace     OK
  write through that symlink         FAIL errno=1 (Operation not permitted)
  hardlink workspace -> scratch      FAIL errno=1 (Operation not permitted)
  append through that hardlink       FAIL errno=2 (No such file or directory)
  create in /private/tmp sibling     FAIL errno=1 (Operation not permitted)
  unlink broker.sock                 FAIL errno=1 (Operation not permitted)
  bind new UDS in bridge dir         FAIL errno=1 (Operation not permitted)
  workspace after: file.txt sub  content=data mode=644
== I inheritance: child shell, setsid grandchild, nested sandbox
  child TCP external                 FAIL errno=1 (Operation not permitted)
  child create in workspace          FAIL errno=1 (Operation not permitted)
  child UDS broker                   OK reply="broker:ping"
sandbox-exec: sandbox_apply: Operation not permitted
  nested rc=71
== S stdio bridge: inherited socketpair fd, deny network* and no exception
  inherited socketpair fd            OK reply="hostfd:ping"
[K 段见 §9.3]
cleanup: probe root removed
```

**结论：PASS。** C0 对照组证明所有目标本来可达，因此 N 组的拒绝来自沙箱。`DNS` 行没有 `errno`，因为 `getaddrinfo` 返回自己的错误。经硬链接追加的 `ENOENT` 是因为硬链接创建已被拒绝。

### 9.3 进程树、最小 profile、Mach 服务、代理授权与工具链

```text
== K process tree (leader = exec'd sandbox-exec -> perl)
  leader comm=/usr/bin/perl grandchild pgid!=leader pgid: yes
  leader gone
  setsid grandchild alive after leader SIGKILL: YES (ppid=1)
  grandchild gone after explicit kill
== D deny-default profile + dedicated UDS
 - without system-socket
  UDS dedicated broker               OK reply="peerpid=47998"
  TCP external                       FAIL errno=1 (Operation not permitted)
 - with system-socket
  UDS dedicated broker               OK reply="peerpid=48014"
  TCP external                       FAIL errno=1 (Operation not permitted)
  create in workspace                FAIL errno=1 (Operation not permitted)
  create in scratch_tmp              OK
== M mach service reachability (lookup only, nothing invoked)
 - allow-default profile
  mach-lookup com.apple.coreservices.launchservicesd       OK
  mach-lookup com.apple.pasteboard.1                       OK
  mach-lookup com.apple.SecurityServer                     OK
  mach-lookup com.apple.lsd.mapdb                          OK
 - deny-default profile
  mach-lookup com.apple.coreservices.launchservicesd       Permission denied
  mach-lookup com.apple.pasteboard.1                       Permission denied
  mach-lookup com.apple.SecurityServer                     Permission denied
  mach-lookup com.apple.lsd.mapdb                          Permission denied
== T tool child vs broker authority
  adapter pid=48028
  tool child via path UDS            OK reply="peerpid=48029"
  adapter on inherited fd            OK reply="hostfd:ping"
  tool child on CLOEXEC fd           FAIL errno=9 (Bad file descriptor)
== X Apple toolchain under production-shaped runner profile (wovra-runner/src/isolation.rs:103-142)
  [as-is]     git --version rc=1 :: xcrun: error: unable to load libxcrun (dlopen(/Applications/Xcode.app/Contents/Developer/usr/lib/libxcrun.dylib, 0x0005): tried: '/Applications/Xcode.app/Contents/Develop|
  [as-is]     xcodebuild -version rc=1 :: xcrun: error: unable to load libxcrun (dlopen(/Applications/Xcode.app/Contents/Developer/usr/lib/libxcrun.dylib, 0x0005): tried: '/Applications/Xcode.app/Contents/Develop|
  [as-is]     swiftc compile rc=1 :: xcrun: error: unable to load libxcrun (dlopen(/Applications/Xcode.app/Contents/Developer/usr/lib/libxcrun.dylib, 0x0005): tried: '/Applications/Xcode.app/Contents/Develop|
  [+Xcode.app] git --version rc=0 :: git: error: couldn't create cache file '<darwin-user-temp>/xcrun_db-xFg89fjd' (errno=Operation not permitted)|git: error: couldn't create cache file '<darwin-user-temp>/xcrun_db-Rgxej2qn' (errno=Operation not permitted)|
  [+Xcode.app] xcodebuild -version rc=0 :: xcodebuild: error: couldn't create cache file '<darwin-user-temp>/xcrun_db-RgCIcvkM' (errno=Operation not permitted)|xcodebuild: error: couldn't create cache file '<darwin-user-temp>/xcrun_db-ZOlKXqoY' (errno=Operation not permitted)|
  [+Xcode.app] swiftc compile rc=0 :: xcrun: error: couldn't create cache file '<darwin-user-temp>/xcrun_db-sUPj4D5K' (errno=Operation not permitted)|xcrun: error: couldn't create cache file '<darwin-user-temp>/xcrun_db-kpSJZqqB' (errno=Operation not permitted)|
  compiled binary output: hi
  [+Xcode.app, ws read-only] swiftc compile rc=0 :: xcrun: error: couldn't create cache file '<darwin-user-temp>/xcrun_db-Yuayxqau' (errno=Operation not permitted)|xcrun: error: couldn't create cache file '<darwin-user-temp>/xcrun_db-Oqq8TKQt' (errno=Operation not permitted)|
  [+Xcode.app, ws read-only] touch ws/no rc=1 :: touch: no: Operation not permitted|
cleanup: probe root removed
```

- **K：确认风险 B5。** `setsid` 后代在 leader 终止后被 `launchd` 收养并继续运行。第一次运行误杀了外层子 shell，该段作废；此处为修正后的结果。
- **D：PASS。** 以 `(deny default)` 为底仍可连接专属 UDS，不需要额外放行 `system-socket`。
- **M：确认风险 B6。** 只查询了服务端口，**没有尝试借此逃逸**；可达性不等于已证实可逃逸。
- **T：确认 B4 及其解法。** 路径 UDS 会接受工具子进程，对端 PID 可以区分；带 `CLOEXEC` 的 fd 不会传给工具子进程。
- **X：现行 profile FAIL，加一条只读规则后 PASS。** 只验证了版本查询和单文件 `swiftc`；**没有运行完整的 `xcodebuild build/test`、模拟器或签名流程**。

### 9.4 `host_id` 派生

```text
ioreg UUID well-formed: True | repeat read stable: True | gethostuuid rc=0 equal: True
host_id shape: h1-<40 hex> len 43 | two device certs, same host -> equal: True | other workspace -> unlinkable: True
readable by any same-host process inside allow-default sandbox (so not a secret/proof): True
```

**结论：指纹派生可行；`host_id` 契约尚未实现。** 同一主机的结果稳定，且不随设备证书变化；不同工作区的结果不可关联。样本未记录原始 UUID 或指纹。第二台 Mac、虚拟机和 WSL 归并均未实测。

### 9.5 双壳 G5

现有产物与签名环境：

```text
electron 35.7.5 / electron-builder 26.18.0 / electron-updater 6.8.11 / @electron/fuses 1.8.0（传递依赖）/ @electron/notarize 2.5.0
npm dist-tags: electron latest=45.8.2, 44-x-y=44.13.3, 43-x-y=43.10.1, 35-x-y=35.7.5
notarytool 1.1.4 (43) / codesign 存在 / 有效签名身份 1 个，类型 Apple Development / Developer ID Application 0 个
spctl --status: assessments disabled
desktop/dist/mac-arm64/Wovra.app:
  flags=0x20002(adhoc,linker-signed)  Info.plist=not bound  Sealed Resources=none
  codesign --verify --deep --strict: rc=1 (code has no resources but signature indicates they must be present)
  spctl -a: accepted, override=security disabled        <- 因 Gatekeeper 评估关闭，不构成通过证据
  fuses: RunAsNode=Enabled NodeOptions=Enabled NodeCliInspect=Enabled AsarIntegrity=Disabled OnlyLoadAppFromAsar=Disabled GrantFileProtocolExtraPrivileges=Enabled
tauri-cli: 未安装（npm @tauri-apps/cli latest=2.13.1）
```

Electron 35.7.5 副本，加固前后对照：

```text
== stock fuses
  RUN_AS_NODE executed arbitrary JS
  renderer {"require":"undefined","process":"undefined","api":"object","preloadLeak":"undefined","cspInlineRan":"undefined","popup":"null"}
  utilityProcess+MessagePortMain -> utility:ping
  electron 35.7.5 chrome 134.0.6998.205 node 22.16.0
  exit=0
== hardened: fuses + asar integrity + ad-hoc hardened-runtime signature
  <R>/E.app: replacing existing signature
  codesign verify rc=0
  CodeDirectory v=20500 size=468 flags=0x10002(adhoc,runtime) hashes=4+7 location=embedded
  Analyzing app: E.app
  Fuse Version: v1
    RunAsNode is Disabled
    EnableCookieEncryption is Disabled
    EnableNodeOptionsEnvironmentVariable is Disabled
    EnableNodeCliInspectArguments is Disabled
    EnableEmbeddedAsarIntegrityValidation is Enabled
    OnlyLoadAppFromAsar is Enabled
    LoadBrowserProcessSpecificV8Snapshot is Disabled
    GrantFileProtocolExtraPrivileges is Disabled
  renderer {"require":"undefined","process":"undefined","api":"object","preloadLeak":"undefined","cspInlineRan":"undefined","popup":"null"}
  utilityProcess+MessagePortMain -> utility:ping
  electron 35.7.5 chrome 134.0.6998.205 node 22.16.0
  exit=0
-- ELECTRON_RUN_AS_NODE:
  renderer {"require":"undefined","process":"undefined","api":"object","preloadLeak":"undefined","cspInlineRan":"undefined","popup":"null"}
  utilityProcess+MessagePortMain -> utility:ping
  electron 35.7.5 chrome 134.0.6998.205 node 22.16.0
  exit=0
-- NODE_OPTIONS=--require evil.js:
  renderer {"require":"undefined","process":"undefined","api":"object","preloadLeak":"undefined","cspInlineRan":"undefined","popup":"null"}
  utilityProcess+MessagePortMain -> utility:ping
  electron 35.7.5 chrome 134.0.6998.205 node 22.16.0
  exit=0
-- --inspect=0:
  renderer {"require":"undefined","process":"undefined","api":"object","preloadLeak":"undefined","cspInlineRan":"undefined","popup":"null"}
  utilityProcess+MessagePortMain -> utility:ping
  electron 35.7.5 chrome 134.0.6998.205 node 22.16.0
  exit=0
-- asar tampered (1 byte in m.js, size unchanged):
ASAR Integrity Violation: got a hash mismatch (5bbdaa39f0ad3e5d351d46ca3726403a6192205221fd19b02980c94817e310d2 vs 9cfb140237fe101ac252553420d546bc2244aff4bdaced7a8d3bde0123cde324)
  exit=1
  <R>/E.app: a sealed resource is missing or invalid
cleanup: probe root removed
```

说明：加固前只对照了 `RUN_AS_NODE`，没有单独测 `NODE_OPTIONS` 与 `--inspect` 的加固前行为。`asar tampered` 实际改了 `u.js` 与 `m.js` 两处等长内容，脚本标签写的「1 byte」不准确。

WKWebView 探针（Swift 小程序，非 Tauri 应用）：

```text
  loaded=true
  page world sees handler: 0
  isolated world IPC reply: native:ping
  CSP inline script ran: undefined
  navigations/popup requests denied: 1 popups created:0 (createWebView calls=1)
  UA: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)
```

| 检查项 | Electron | Tauri 2 / WKWebView |
| --- | --- | --- |
| 渲染隔离、CSP、禁弹窗 | **PASS**，加固副本实测 | WKWebView 机制 **PASS**；Tauri Capabilities 未测 |
| IPC 隔离 | `contextIsolation`、`utilityProcess`、`MessagePortMain` **PASS** | 独立 `WKContentWorld` 的消息处理器对页面不可见，**PASS** |
| 二进制加固 | fuses 与 asar 完整性 **PASS**；现有产物 **FAIL** | 未构建 |
| Developer ID 签名、公证 | **BLOCKED** | **BLOCKED** |
| 更新包签名、下载安装、中断回滚 | 未测 | 未测 |

**结论：两种壳都没有通过 G5，目前也没有发现只影响其中一种的硬性阻塞。** Electron 需要在打包配置中显式设置 fuses、asar 完整性与有效签名，并升级主版本。`electron-updater` 在 macOS 上要求应用已正式签名，因此当前产物不具备应用内更新条件。加固副本使用 ad-hoc 签名，只证明机制可用，不代表可以发布。`desktop/build/entitlements.mac.plist` 的 `disable-library-validation` 与 `allow-unsigned-executable-memory` 应在 G5 复验时尝试移除。

### 9.6 本次未覆盖

- 真实 Codex / Claude 引擎、供应商登录、TLS 代理与长时间运行。
- 第二台 Mac 的独立验证，以及 U4 从派发到提交的完整流程。
- 睡眠唤醒、断电、磁盘写满、真实 `m1.db` 迁移。
- Tauri 应用构建、公证、自动更新，以及 G1–G4、G6。

契约文本另经机器检查：§3 增量合入现有 proto 后可由仓库所用的 `protox` 0.10 编译；§5 的 SQL 可在 v1 表结构之上执行（SQLite 3.54.0，仓库内置为 3.55.0），并抽查了三条约束的拒绝行为；§1.2 通过 `tsc --strict`。这些检查只说明文本自洽，不代表功能已实现。

## 10. Windows PC（Columbula）实机探针样本

## Windows PC (Columbula) + WSL2 Raw Probe Samples

以下数据采自 2026-12-28 真实 Windows 主机 `Columbula`（由远端探针 Worker 实测，未以 macOS 结果或推断代填；未实测子项仍明确标明 `BLOCKER` 或 `未测`）。

| 探针 | 原始证据摘要 | 结论 |
| --- | --- | --- |
| 环境 | `Microsoft Windows NT 10.0.26300.0`（10.0.26300.10253）、PowerShell 7.6.11、`whoami /user`: `columbula\black`（`S-1-5-21-637598550-2432279957-2957888727-1001`）；WSL 2.6.3.0 / Kernel 6.6.87.2-1 / WSLg 1.0.71（默认 WSL2，WSL1 关闭，但已安装发行版为 0）；Node `v24.14.0`、Git `2.51.0.windows.1`、`rustc`/`cargo 1.100.0`（位于 `%USERPROFILE%\.cargo\bin`，不在默认非交互 PATH） | **PASS**（附 PATH 注意项；WSL 发行版缺失见下行） |
| SID DACL | 临时目录经 `.NET BCL` `[System.IO.FileSystemAclExtensions]::GetAccessControl/SetAccessControl` 保护并清理多余 ACE 后：`AreAccessRulesProtected=True`、`ACE_Count=1`，仅当前用户 SID `FullControl`（`ContainerInherit, ObjectInherit`, `IsInherited=False`）；Named Pipe 经 `NamedPipeServerStreamAcl.Create`：`Pipe_Created=True`、`Pipe_ACE_Count=1`，仅当前用户 SID `FullControl`。注：另一用户与远程管道拒访及 PKI/备份落盘待 M6 专项实测 | **PASS**（核心创生 SID DACL 与 Named Pipe 可行；多账号拒访待 M6 实测） |
| WSL2 `bwrap` | `wsl -l -v` 退出码 `-1`（`适用于 Linux 的 Windows 子系统没有已安装的分发。`），因此无法进入发行版实测 `bwrap` 与 `setsid` 后代清理 | **BLOCKER**（需先 `wsl --install -d Ubuntu-24.04`、装 `bubblewrap` 并核查 Ubuntu 24.04 `kernel.apparmor_restrict_unprivileged_userns`，与 ADR-002 §3.1「WSL2 默认关闭、真机验收后放开」完全一致） |
| WSL2 UDS 桥 | 依赖 WSL2 发行版与 `bwrap` 验收 | **BLOCKER**（随 WSL2 发行版阻塞） |
| 文件系统 | 依赖 WSL2 发行版（需实测 ext4 `df -T ~` 与禁止 `/mnt/c`） | **BLOCKER**（随 WSL2 发行版阻塞） |
| 主机身份 | Windows/WSL2 归并为同一 `host_id` 的实机提取待 WSL2 发行版安装后核验 | **未测**（随 WSL2 发行版阻塞） |
| 服务与休眠 | 无登录启动、注销存活、休眠唤醒时钟与每日加密备份待 M6 实机验收 | **未测**（M6 门禁项） |
| 双壳 G5 | 注册表已命中 `Microsoft Edge WebView2 Runtime` Evergreen `159.0.4402.78`；Node `v24.14.0`、Rust/Cargo `1.100.0` 可用；Electron fuses 与 Windows 代码签名证书待 M7/打包实测 | **PASS**（WebView2 与基础工具链就绪；签名证书与双壳实测留待 M7） |

### Raw samples

```text
M4a Windows PC + WSL2 Prerequisite Feasibility Probes (Host: Columbula)

1. Host & Windows SID DACL Probe (ADR-002 §3.1 / M4a) — PASS
- PowerShell: 7.6.11
- OS: Microsoft Windows NT 10.0.26300.0 (Windows 10.0.26300.10253)
- whoami /user (exit=0): columbula\black | S-1-5-21-637598550-2432279957-2957888727-1001
- SID DACL Directory Probe (pure .NET BCL via System.IO.FileSystemAclExtensions, exit=0):
  - ProbeDir: C:\Users\black\AppData\Local\Temp\wovra-m4a-probe-286a50fa-ec19-4d57-abc6-795b8313c7bf
  - AreAccessRulesProtected=True, ACE_Count=1
  - ACE: Identity=S-1-5-21-637598550-2432279957-2957888727-1001 Rights=FullControl Type=Allow Inheritance=ContainerInherit, ObjectInherit IsInherited=False
  - DACL_OwnerOnly_Verified=True; Cleanup_ExistsAfterDelete=False
  - Note: On .NET Core / PS 7, DirectoryInfo.GetAccessControl() is an extension method, so use [System.IO.FileSystemAclExtensions]::GetAccessControl / SetAccessControl (not instance method).
- Named Pipe PipeSecurity Probe (NamedPipeServerStreamAcl.Create, exit=0):
  - Pipe_Created=True, Pipe_ACE_Count=1
  - Pipe_ACE: Identity=S-1-5-21-637598550-2432279957-2957888727-1001 Rights=FullControl Type=Allow
  - Pipe_Disposed=True

2. WSL2 & bwrap Qualification Probe (ADR-002 §3.1 / §2.3 / M4a) — BLOCKER
- wsl --version (exit=0): WSL 2.6.3.0, Kernel 6.6.87.2-1, WSLg 1.0.71, Windows 10.0.26300.10253
- wsl --status (exit=0): Default version = 2 (WSL1 disabled)
- wsl -l -v (exit=-1): No installed Linux distributions ("适用于 Linux 的 Windows 子系统没有已安装的分发。")
- Inner WSL2 / bwrap probe (exit=-1): Blocked because no WSL2 distro is installed yet.
- Remediation:
  1. Install a WSL2 distro (e.g. `wsl --install -d Ubuntu-24.04`).
  2. Inside the distro, install bubblewrap (`sudo apt-get update && sudo apt-get install -y bubblewrap`).
  3. On Ubuntu 24.04+, check `sysctl kernel.apparmor_restrict_unprivileged_userns`; if `1`, configure an AppArmor profile for `bwrap` (or allow unprivileged userns) and re-run the live `bwrap` ext4 isolation probe.

3. Windows Desktop Shell G5 Feasibility Probe (ADR-002 §4 / M4a) — PASS (minor PATH note)
- WebView2 Evergreen Runtime: FOUND at HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5} | pv=159.0.4402.78 | name=Microsoft Edge WebView2 Runtime
- node: v24.14.0 (exit=0, C:\Program Files\nodejs\node.exe)
- git: git version 2.51.0.windows.1 (exit=0, C:\Program Files\Git\cmd\git.exe)
- rustc / cargo: NOT on default shell PATH, but installed at %USERPROFILE%\.cargo\bin:
  - rustc 1.100.0 (0ef1bc386 2026-11-09) (exit=0)
  - cargo 1.100.0 (3acc79c0c 2026-11-05) (exit=0)
  - Remediation note: Add `%USERPROFILE%\.cargo\bin` to PATH (or prepend in build scripts) when invoking cargo/rustc from non-interactive shells.

Summary Verdicts:
- Area 1 (Host & Windows SID DACL + Named Pipe): PASS
- Area 2 (WSL2 & bwrap Qualification): BLOCKER (WSL2 engine 2.6.3.0 / kernel 6.6.87.2-1 is present, but 0 distros installed)
- Area 3 (Windows Desktop Shell G5 / WebView2 & Toolchain): PASS (WebView2 159.0.4402.78, Node 24.14.0, Git 2.51.0, Rust/Cargo 1.100.0 in ~/.cargo/bin)
```
