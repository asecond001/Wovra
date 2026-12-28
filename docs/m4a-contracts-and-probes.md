# M4a：冻结契约与双机前置可行性探针

- **状态**：契约修订 r4，**待复审**。r1（`7aa33b6`）经 Astra 对抗审查判 `FAIL`（7 P0 / 7 P1）；r2（`dc21a08`）复审仍为 `FAIL`（2 P0 / 7 P1）；r3（`707f10e`）复审为 `FAIL`（0 P0 / 2 P1）。三轮逐项处置见 §11；§8 的补充裁决待 Lead 复核。复审通过前不得据此开始 M4 编码。
- **探针状态**：macOS 已完成（§9）；Windows PC `Columbula` 已采样（§10），其中 **WSL2 三项为 BLOCKER**，Windows 双壳 G5、代码签名、跨用户与远程拒访均未验证。
- **日期**：2026-12-28
- **依据**：[ADR-002](adr-002-unified-core-acp-relay.md)；源码基线 `363dc48`，文中行号均指该提交。
- **口径**：「现状」来自源码；「实测」来自 §9、§10 原始样本；「契约」是 M4 及之后必须实现的目标，**目前尚未实现**。
- **变更规则**：复审通过后，字段号、消息名、特性名、错误码和表名冻结后只增不改。确需修改时先改本文，再改代码。

## 0. 结论

| 探针 | 平台 | 结论 | 一句话说明 |
| --- | --- | --- | --- |
| P1 只读快照（Seatbelt） | macOS | **PASS** | 工作区的创建、追加、删除、改名、chmod、xattr、经软链写入全部被拒，仅 `scratch_tmp` 可写 |
| P2 断网 + 单一 UDS | macOS | **PASS** | 专属 UDS 可往返通信；外网 TCP/UDP/DNS、其他 UDS、回环端口全部被拒 |
| P3 单 Mac 自验（U4） | macOS | **契约可行，尚未实现** | 三处强制点位置已核实，但比较的都是 `device_id`；仓库内没有 `host_id` |
| P4 Mac 工具链能否在 Runner 沙箱内运行 | macOS | **现行 profile FAIL** | 未放行 `Xcode.app` 读取，`git`、`xcodebuild`、`swiftc` 均 rc=1；加一条只读规则后均 rc=0，但只验证了版本查询与单文件编译 |
| P5 Electron G5 安全能力 | macOS | **能力 PASS，现有产物 FAIL** | 加固副本通过 fuses、asar 完整性与渲染隔离；现有 `dist` 产物 fuses 全为默认值且签名无效。不等于通过 G5 |
| P6 Tauri 2 / WKWebView 前置 | macOS | **部分 PASS** | WKWebView 隔离机制可用；`tauri-cli` 未安装，未构建 Tauri 应用 |
| P7 签名与公证 | macOS | **BLOCKED** | 只有 Apple Development 证书，没有 Developer ID；两种壳都受阻 |
| W1 目录 SID DACL | Windows | **部分 PASS** | 建目录后再 `SetAccessControl`，最终只剩当前用户一条 ACE；**没有证明创建瞬间即受保护** |
| W2 Named Pipe SID DACL | Windows | **部分 PASS** | `NamedPipeServerStreamAcl.Create` 创建时即为单 SID；跨用户与远程拒访未测 |
| W3 WSL2 `bwrap`、UDS 桥、ext4 | Windows | **BLOCKER** | WSL2 引擎已安装，但发行版数为 0，三项均无法测试 |
| W4 双壳前置 | Windows | **仅前置 PASS** | WebView2 运行时与基础工具链就绪；**双壳 G5 未验证，代码签名证书状况未知** |
| W5 主机归并、服务化、休眠、PKI 与备份落盘 | Windows | **未测** | 留待 WSL2 发行版就绪及 M6 验收 |

### 0.1 编码前必须处理的阻塞项

| 编号 | 问题 | 证据 | 处置 | 期限 |
| --- | --- | --- | --- | --- |
| **B1** | 同一台 Mac 配对两张证书，今天就会被当作「独立双机」 | 三处均比较 `device_id`（§2.3） | 先落地 Home 签发的 `host_id`，再开放 U4 | M4 |
| **B2** | Runner 沙箱内 Apple 工具链不可用，而自检只跑 `/bin/echo`，仍会上报 `WorkspaceSandbox` | §9.3 X 段；`runner/isolation.rs:252-283` | 只读放行 `xcode-select -p` 所属的 `.app`；自检改为真实拒绝项加工具链探测 | M4 |
| **B3** | `sandbox-exec` 不能嵌套（`sandbox_apply: Operation not permitted`） | §9.2 I 段 | 每个尝试只有一层 Seatbelt。自带 Seatbelt 的引擎须关闭内层并由外层等价约束，否则不得放进外层 | M5 前定型 |
| **B4** | 路径型 UDS 的连接权会被全部工具子进程继承，违反 ADR-002 §2.3 #2 | §9.3 T 段 | 首选继承 fd，并在适配器拉起工具前阻断继承（`CLOEXEC` 只覆盖 `exec`，见 §7 #4）；必须用路径 UDS 时按 `LOCAL_PEERPID` 核对适配器进程 | M5 |
| **B5** | `setsid` 后代在 leader 被 `SIGKILL` 后继续存活，按进程组终止不能证明全部退出 | §9.3 K 段；`runner/isolation.rs:399` | macOS 须枚举并核验后代；无法证明时一律上报 `INDETERMINATE` | M5 |
| **B6** | `(allow default)` 下 LaunchServices、剪贴板、SecurityServer 等 Mach 服务仍可查到 | §9.3 M 段 | 新 profile 以 `(deny default)` 为底，逐项放行 | M4 |
| **B7** | 没有 Developer ID 证书；本机 Gatekeeper 评估处于关闭状态 | §9.5 | 用户提供证书与公证凭据；G5 必须在开启 Gatekeeper 的环境复验 | M7 前 |
| **B8** | Electron 锁在 35.7.5，npm 当前 `latest` 为 45.8.2 | §9.5 | M7 评测前升级到受支持的主版本，再测 G1–G6 | M7 前 |
| **B9** | `store::open()` 只处理空库；仅调高版本常量会让 v1 库不迁移就被接受，且该常量由 HomeDb 与 RunnerDb 共用 | `store/lib.rs:64,118-125` | 拆成两个版本常量，并实现显式迁移（§5.1） | M4 首个持久化提交 |
| **B10** | **Columbula 没有任何 WSL2 发行版**，`bwrap`、后代清理、UDS 桥与 ext4 工作树都未经实测 | §10 Area 2，`wsl -l -v` 退出码 -1 | 安装 `Ubuntu-24.04` 与 `bubblewrap`，核查 `apparmor_restrict_unprivileged_userns` 后重跑探针；**此前 WSL2 `WorkspaceSandbox` 保持关闭，不派任何任务** | M6 前；M5 的 WSL 门禁也依赖它 |
| **B11** | Windows 目录「创建即受保护」没有证据：探针是先建目录、后改 ACL，中间存在继承 ACL 的窗口 | §10 Area 1 | 改为创建时传入安全描述符（`CreateDirectoryW` 的 `SECURITY_ATTRIBUTES` 或等价 API），并实测另一用户、远程管道、PKI 与备份文件 | M6 前 |
| **B12** | Windows 双壳 G5 未验证，代码签名证书状况未知 | §10 Area 3 | 分别构建两种壳并在 Windows 上完成 G5；由用户提供签名证书 | M7 前 |

## 1. `WovraBridge`：壳层边界

### 1.1 不变量

1. 壳层只负责显示、输入和调用固定方法。**不解析 `wovra.v1`，不写 SQL，不持有 Home 权威状态，不自行判定版本胜负。**
2. 桌面调用链固定为：渲染进程 → preload 固定方法 → 主进程（来源、参数数量、参数类型校验）→ `wovrad` 本地 IPC。渲染进程不得得到 socket 路径、IPC token、证书或原始同步帧。
3. iOS 调用链为：Swift → `wovra-ffi`。两端方法语义与错误码一致，只有名称风格不同。
4. 身份由 `wovrad` 证明。页面传来的 `account`、`workspace`、`device_id` 一律不采信（沿用 `ipc.ts:64-68`）。
5. 所有写方法携带调用方生成的稳定 `command_id`；重试沿用原 ID 和原内容。
6. 审批方法必须回传用户所见内容的完整绑定字段；`wovrad` 原样转发，不得代为补填或刷新。对象过期或换代后只能重新审阅，不得沿用旧确认。
7. 「仅在线」方法离线时返回 `ERR_ONLINE_ONLY`，**不得写入 Outbox**。
8. Tauri 2 若入围，必须实现同一接口；不得为某一种壳新增专用后端方法。
9. 交互式终端只存在于桌面本地，不进入 `wovra-ffi`，也没有任何远程等价方法。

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
  bindingId: string;
  features: string[]; // 与当前 Home 协商后的交集
  offlineGrant: { enforced: boolean; expiresAtMs: U64 | null; locked: boolean };
  home: {
    id: string; epoch: U64; reachable: boolean;
    mode: "active" | "restored_read_only" | "restored_isolated" | "sealed";
  } | null;
}

// ---- 图
interface GraphNodeView {
  nodeId: string; executionGeneration: U64; taskId: string | null; reusedFromTaskId: string | null;
  title: string; state: string; waitReason: string | null; dependsOn: string[]; trust: Trust | null;
}
interface GraphView {
  graphId: string; graphVersion: U64; rev: U64; session: string; title: string; state: string;
  buddyId: string; projectId: string; repoId: string; targetBranch: string;
  waitReason: string | null; trust: Trust | null;
  planDigest: Hex64; policyGeneration: U64; expiresAtMs: U64; // 计划审批单的绑定值
  integrationGen: U64 | null; // 尚未集成时为 null
  budget: { limit: U64; reserved: U64; used: U64; costUnknown: boolean };
  nodeCount: number;
  nodes: GraphNodeView[]; // 至多 32 个，不截断
}
type WritePolicyView =
  | { kind: "deny_all" }
  | { kind: "read_only_snapshot"; allowedReadPaths: string[] }
  | { kind: "write_subset"; allowedPaths: string[]; allowedReadPaths: string[] };
interface PlanNodeReview {
  nodeId: string; title: string; goal: string; nonGoals: string[]; dependsOn: string[];
  taskKind: string; writePolicy: WritePolicyView; resultKind: string;
  personaId: string; engine: string; model: string; needs: string[]; budgetUnits: U64;
  historyAccess: boolean; verifyTemplate: string; effectivePolicyDigest: Hex64;
}
interface GraphPlanReviewPage {
  graphId: string; graphVersion: U64; planDigest: Hex64; policyGeneration: U64; expiresAtMs: U64;
  title: string; goal: string; maxDepth: number; maxConcurrency: number; comboTestTemplate: string;
  totalNodes: number; nodes: PlanNodeReview[]; nextCursor: string | null; // null 表示已读完整份计划
}
interface CreateGraphInput {
  commandId: string; graphId: string; session: string;
  buddyId: string; projectId: string; repoId: string;
  planJson: string; // GraphPlan 的 proto3 JSON；未知字段一律拒绝
  targetBranch: string; budgetUnits: U64;
}
interface CancelGraphInput {
  commandId: string; graphId: string;
  createCommandId: string | null; // 离线建图尚未送达时，填原 CreateGraph 的 commandId
}
interface PlanDecisionInput {
  commandId: string; graphId: string; graphVersion: U64; planDigest: Hex64;
  policyGeneration: U64; expiresAtMs: U64; approve: boolean;
}
interface GraphConflictInput {
  commandId: string; graphId: string; graphVersion: U64; integrationGen: U64; choice: "replan" | "abandon";
}

// ---- 共享记忆
type SharedMemoryScope =
  | { kind: "user" }
  | { kind: "project"; projectId: string }
  | { kind: "task"; taskId: string };
type MemoryOrigin = "user_direct" | "lead_proposal" | "worker_proposal" | "web_content" | "repo_file";
interface MemoryView {
  id: string; scope: SharedMemoryScope; title: string; content: string; version: U64;
  allowedModels: string[]; memoryExpiresAtMs: U64 | null; origin: MemoryOrigin; policyGeneration: U64;
}
interface ProposeMemoryInput {
  commandId: string; proposalId: string; scope: SharedMemoryScope; title: string; content: string;
  allowedModels: string[]; memoryExpiresAtMs: U64 | null;
}
interface MemoryProposalView {
  proposalId: string; version: U64; state: "pending" | "approved" | "rejected" | "deduplicated" | "tombstoned";
  scope: SharedMemoryScope; title: string; content: string | null; // 仅 pending 时有正文
  allowedModels: string[]; memoryExpiresAtMs: U64 | null; origin: MemoryOrigin;
  contentDigest: Hex64; policyGeneration: U64; memoryId: string | null;
}
interface MemoryDecisionInput {
  commandId: string; proposalId: string; version: U64; contentDigest: Hex64;
  policyGeneration: U64; approve: boolean;
}

// ---- 作用与发布审批
interface ExternalRequestView {
  kind: "external_remote"; tool: string; method: string; target: string; expectedOld: string;
  canonicalParams: string | null;          // 规范化请求全文；过大时为 null
  paramsObjectSha256: Hex64 | null;        // 过大时用 readObject 读取全文
}
interface PublishRequestView {
  kind: "git_publish"; repoId: string; authoritativePublisherDeviceId: string;
  subject: { kind: "graph"; graphId: string; graphVersion: U64 } | { kind: "task"; taskPublishKey: string; taskId: string };
  integrationGen: U64; candidateKind: "graph" | "task"; candidateSha: string;
  targetBranch: string; expectedTargetSha: string; newRef: string; testDigest: Hex64;
}
interface EffectApprovalView {
  approvalId: string; effectId: string; session: string; taskId: string | null;
  request: ExternalRequestView | PublishRequestView;
  paramsDigest: Hex64; bindingDigest: Hex64;
  diffObjectSha256: Hex64 | null; diffComplete: boolean; testLogObject: Hex64 | null;
  verificationTrust: Trust | null; policyGeneration: U64; expiresAtMs: U64;
  sendGen: U64 | null; // 进入 Sending 之前为 null，之后 >= 1
  state: string;
}
interface EffectDecisionInput {
  commandId: string; approvalId: string; effectId: string; paramsDigest: Hex64;
  diffObjectSha256: Hex64 | null; bindingDigest: Hex64; policyGeneration: U64; expiresAtMs: U64; approve: boolean;
}
interface EffectResolveInput {
  commandId: string; effectId: string; sendGen: U64; happened: boolean; evidence: string;
}

interface InputView {
  taskId: string; inputNo: U64; logicalInputId: string; attemptId: string | null;
  deliveryNo: U64 | null; // 迁移来的旧输入没有投递记录，为 null
  resolution: InputResolution | null; replacedByInputNo: U64 | null; // 仅用户裁决过的输入
  state: "pending" | "delivered" | "assigned" | "applied" | "rejected_not_executed"
    | "uncertain" | "cancelled" | "user_skipped" | "carried_over";
}
type InputResolution = "mark_user_skipped" | "mark_confirmed_applied" | "replace_with_new_input";
interface ResolveInputInput {
  commandId: string; taskId: string; logicalInputId: string;
  expectedDeliveryNo: U64 | null; // 原样回传 InputView.deliveryNo
  choice: InputResolution;
  replacementText: string | null; // 仅 replace_with_new_input 非空
  evidence: string;               // 用户看到的依据或说明
}
// 读取对象必须说明归属，不能只凭会话与摘要
type ObjectOwner =
  | { kind: "approval"; approvalId: string }
  | { kind: "graph_plan"; graphId: string; graphVersion: U64 }
  | { kind: "task_artifact"; taskId: string }
  | { kind: "feed_object"; feed: string; generation: U64; grantId: string }; // 快照或批次外置的正文（§4.4 (e)）

interface WovraBridgeV2 {
  status(): Promise<BridgeStatus>;

  createGraph(input: CreateGraphInput): Promise<CommandAck>;                // 可离线
  cancelGraph(input: CancelGraphInput): Promise<CommandAck>;                // 可离线
  decideGraphPlan(input: PlanDecisionInput): Promise<CommandAck>;           // 仅在线
  triggerReplan(commandId: string, graphId: string, graphVersion: U64, reason: string): Promise<CommandAck>; // 仅在线
  resolveGraphConflict(input: GraphConflictInput): Promise<CommandAck>;     // 仅在线
  listGraphs(session: string, cursor: string | null): Promise<Page<GraphView>>;
  getGraph(graphId: string): Promise<GraphView>;
  reviewGraphPlan(graphId: string, graphVersion: U64, cursor: string | null): Promise<GraphPlanReviewPage>;
  listInputs(taskId: string): Promise<InputView[]>;
  resolveUncertainInput(input: ResolveInputInput): Promise<CommandAck>;     // 仅在线

  proposeMemory(input: ProposeMemoryInput): Promise<CommandAck>;                                   // 可离线
  deleteMemory(commandId: string, memoryId: string, version: U64): Promise<CommandAck>;            // 可离线
  listMemory(scope: SharedMemoryScope, cursor: string | null): Promise<Page<MemoryView>>;
  listMemoryProposals(scope: SharedMemoryScope, cursor: string | null): Promise<Page<MemoryProposalView>>;
  getMemoryProposal(proposalId: string): Promise<MemoryProposalView>;
  decideMemoryProposal(input: MemoryDecisionInput): Promise<CommandAck>;                           // 仅在线

  listEffectApprovals(session: string, cursor: string | null): Promise<Page<EffectApprovalView>>;
  getEffectApproval(approvalId: string): Promise<EffectApprovalView>;
  decideEffect(input: EffectDecisionInput): Promise<CommandAck>;                                   // 仅在线
  resolveEffect(input: EffectResolveInput): Promise<CommandAck>;                                   // 仅在线
  readObject(owner: ObjectOwner, sha256: Hex64, offset: number, limit: number): Promise<{ base64: string; total: number; eof: boolean }>;
}
```

知情审批规则：

1. `reviewGraphPlan` 由 `wovrad` 取回计划对象，先校验原始字节的 SHA-256，再重算 `planDigest`，全部一致才返回分页。任一页的 `graphVersion`、`planDigest`、`policyGeneration` 或 `expiresAtMs` 变化，界面须清空并从头审阅。
2. 计划未读到 `nextCursor = null`、`diffComplete = false`、任一引用对象无法读取时，界面禁用批准。
3. `verificationTrust = self_verified_single_host` 的发布必须能打开 `testLogObject` 与完整 Diff，否则 Home 拒绝批准（不只靠界面禁用）。
4. 离线排队时，`cancelGraph` 若发现本机 Outbox 中仍有未发出的 `CreateGraph`，自动填入其 `commandId`；Home 先收到取消时据此拦截晚到的建图命令。`createCommandId` 对应线上 `CancelGraph.create_command`。

### 1.3 方法映射与现有接口去向

| 能力 | `wovrad` 方法（`M1CallRequest` 载荷） | `wovra-ffi` | 现有方法去向 |
| --- | --- | --- | --- |
| 状态 | `core.status` | `status_v2()` | `m2.home.status` 保留；`ping` 不变 |
| 图 | `core.graph.{create,cancel,decide,replan,list,get,review_plan,resolve_conflict}` | `graph_*` | `m1.graph.*` 在 M4 末移除；`m1.graph.integrate` 由发布审批替代 |
| 输入账 | `core.input.{list,resolve}` | `list_inputs`、`resolve_uncertain_input` | `InputProgress` 仅供旧端显示 |
| 共享记忆 | `core.memory.{propose,decide,delete,list,list_proposals,get_proposal}` | `memory_*` | `m1.memory.*` 的非私密部分移除 |
| 私密记忆 | `private.memory.*`，仅限本机 IPC | 设备本地 API，不产生网络帧 | `m1.memory.*` 的 `buddy_private` 部分移入 |
| 作用审批 | `core.effect.{list,get,decide,resolve}` | `effect_*` | `m2.approval.decide` 改走此路；`m3.task.merge` **停用**，不做兼容转发（§4.6） |
| 对象 | `core.object.read` | `fetch_object_chunk` | `fetch_object_diff` 保留到 iOS 切换完成，但只能读取审批或任务具名引用的对象（§4.4） |
| 旧库迁移 | `migration.m1.{preflight,run,status}`，仅限本机 IPC | **不暴露** | 远端 Home 时由 `wovrad` 发送 `ImportM1NonPrivateBatch`（§5.4） |
| 恢复 | `home.restore.{record_isolation,reconcile,resolve,activate}`，仅限本机管理员 | **不暴露** | `m3.home.confirm_isolation` 移除 |
| 更新 | `daemon.update.preflight`、`daemon.shutdown` | 不适用 | 不变 |

`private.memory.*`、`migration.m1.*` 与 `home.restore.*` 不得加入 `WovraBridgeV2`。桌面界面需要它们时，使用独立的、按窗口授权的桥对象。iOS 使用与上表同名同义的 UniFFI 记录：`FfiGraphView`、`FfiGraphPlanReviewPage`、`FfiMemoryProposalView`、`FfiEffectApprovalView` 与 `FfiInputView`，字段一项不少，`U64` 映射为 Swift `UInt64`，可空字段映射为 Optional，联合类型映射为枚举。`FfiCreateGraphInput` 同样携带 `buddyId`、`projectId`、`repoId`，`FfiCancelGraphInput` 携带 `createCommandId`。现有 `FfiApproval`（`wovra-ffi/src/lib.rs:658`）只服务旧审批，不能用于 V2 作用。

`LAContext` 返回后，iOS 重新调用 `getEffectApproval`、`getMemoryProposal` 或 `reviewGraphPlan`，逐项比对即将提交的全部绑定字段；任一项变化就作废本次确认并重新展示。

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

1. **角色按 `(account, workspace, binding)` 记录，不设 `state_root` 级全局角色。** 位置为 `<state_root>/roles/<ws_key>.json`，`ws_key` 沿用 `wovrad/lib.rs` 中 `home_key` 的算法（`SHA256(JSON[account, workspace])` 前 24 位），与 Home 目录分区一致：

   ```json
   {"schema_version":2,"account":"…","workspace":"…","active_binding_id":"b-…","role_gen":3,
    "bindings":{"b-…":{"role":"paired_remote_replica","home_id":"…","home_cert_fp":"…","device_id":"…"}}}
   ```

   同一 `(account, workspace)` 任何时刻只有一个 `active_binding_id`。整个文件一次性替换：写临时文件 → `fsync` → 原子改名 → `fsync` 目录；读到损坏或未知版本时拒绝启动，不重建。
2. 启动参数为 `--role standalone-home|embedded-home|paired-replica`，只用于首次登记和核对。与记录不一致返回 `ERR_ROLE_MISMATCH`。
3. **记录缺失时不猜测角色，更不默认成 `EmbeddedHome`：**

   | 本机遗留 | 处理 |
   | --- | --- |
   | 什么都没有 | 必须显式给出 `--role`，否则 `ERR_ROLE_REQUIRED` |
   | 只有 `home.db` | `ERR_ROLE_REQUIRED`；由本机操作者核对 `home_id` 后执行 `role adopt` |
   | 有远端配对身份或 `replica_binding`，无 `home.db` | 同上，只能登记为 `paired_remote_replica` |
   | 两者都有，或指向不同 Home | `ERR_ROLE_CONFLICT`；先隔离其中一方，再登记 |

   现有安装升级时也走本表，桌面首次启动显示一次确认页。
4. `HomeDb` 内另存 `home_role`（§5.2）。角色记录与 `home_role` 必须一致；`PairedRemoteReplica` 路径上不得出现打开 `HomeDb` 的调用。
5. **所有打开 `HomeDb` 的入口都先取得 `<home_dir>/home.lock` 的 OS 独占锁**，持有至关闭；取不到返回 `ERR_HOME_LOCKED`。锁放在 `HomeDb` 打开函数内部，不靠调用方自觉，因此同时覆盖 `HomeServer::start`（`net/server.rs:3949`）、CLI `home start`（`cli/main.rs:840-890`）、CLI 离线命令（`:918`、`:1422`）、`wovrad`（`m3_rpc.rs:670`）和备份恢复（`store/backup.rs:976`）。取得锁之后才可执行迁移、监听端口或取得新 `run_gen`；每个写事务仍核对 `run_gen`，两者缺一不可。
6. CLI `home start` 只能以 `standalone_home_service` 运行；目录已登记为 `embedded_home` 时拒绝启动，反之亦然。
7. 角色切换是离线管理操作：先停止派单，确认无活跃 `attempt`、`verification_job`、`Sending` 作用和停止待证记录，再在同一次原子替换中写入新绑定与 `role_gen + 1`。目标为 Home 角色时先提交 `home_role`、后替换角色文件；中途崩溃会表现为两者不一致，按 `ERR_ROLE_CONFLICT` 拒绝启动，由操作者重做，不自动选边。
8. 任何涉及 Home 的切换都须**显式隔离旧 Home**：提供绑定旧 `home_id` 与 `epoch` 的 `SignedSealedReceipt`，或操作者签署的隔离证明。`EmbeddedHome → PairedRemoteReplica` 要求本机旧 Home 已 `Sealed`；`PairedRemoteReplica → EmbeddedHome` 只能新建空 Home 或走 §6.3 恢复，**不得用副本缓存升级成 Home**。远端不可达、授权过期或角色文件丢失都不是切换理由。
9. **`PairedRemoteReplica` 必须启用离线授权期限**（`enforce_offline_grant = true`）。到期后锁定全部读取、草稿之外的写入与私密注入，直到重新在线取得授权。现状对所有桌面固定为 `false`（`wovrad/lib.rs:257`），只允许 `EmbeddedHome` 的本机环回继续如此。
10. RPC 分发前统一检查角色。新增方法若没有登记允许的角色，默认拒绝。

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
5. 未绑定 `host_id` 的设备**既不能作独立验证者，也不能使用 U4**，须先由管理员绑定。
6. 判定函数全仓唯一，三处强制点都调用它，不再各自比较 `device_id`。**「有几台合规 Mac 在线」与「谁能独立验证」是两个不同的问题，分开计算：**

   ```text
   online_macs      = { host(d) | d 为 Mac，已绑定 host_id、未撤权、有 Execute 角色与会话授权、
                                  can_verify、工具链满足要求、心跳有效 }      # 按 host_id 去重；不排除上游主机
   independent(job) = { h ∈ 在线合规验证主机 | h ∉ upstream_hosts }          # 只用于选独立验证者

   eligibility(verifier, upstream_hosts, grant?) =
     verifier 或任一上游执行设备未绑定                       → Reject(host_unbound)
     host(verifier) ∉ upstream_hosts                         → Independent
     independent(job) 非空                                   → Reject(same_host)，改派给独立主机
     online_macs == { host(verifier) }，且下表其余条件全满足  → SelfVerifySingleHost
     其他（含在线合规 Mac >= 2 但全部参与过上游）             → Wait(NO_INDEPENDENT_VERIFIER)
   ```

   | 在线合规 Mac | 其中未参与上游 | 结果 |
   | --- | --- | --- |
   | 1 台，即执行机自己 | 0 | 满足其余条件时可用 U4 |
   | 2 台 | 1 | 派给未参与的那台 |
   | 2 台，均参与过上游 | 0 | **等待，不启用 U4** |
   | 1 台，未参与上游 | 1 | 普通独立验证，不需要 U4 |

   **同一张设备证书也按此判定。** 只有一张证书的 MBP 完成绑定后，走 `SelfVerifySingleHost` 分支；现有三处 `device_id` 硬拒由本函数取代，不得叠加保留，否则合法 U4 会被挡住。没有有效许可时，同设备与同主机一样被拒。
7. `upstream_hosts` 是该作业全部上游执行主机的集合，而不只是最后一个。

**U4 三处强制。** 与 ADR-002 §1.6 一致，派发、执行前确认、首报接纳**各自重新核验全部条件**，不以早先结论代替：

| # | 条件 | ① 派发（`server.rs` 选机） | ② 执行前（`verification_job_claim`，Home 确认） | ③ 首报接纳（`home.rs` 提交） |
| --- | --- | --- | --- | --- |
| 1 | `HomeDb.workspace_policy.allow_single_host_self_verify = true` | 同事务查 | 同事务重查 | 同事务重查 |
| 2 | 作业属于 Mac 专属工具链，由受信模板登记，不采信计划自述 | 查并冻结 `toolchain_digest` | 核对 Runner 实报与冻结值 | 核对冻结值 |
| 3 | **此刻在线的合规物理 Mac 恰为一台**（`online_macs` 按 `host_id` 去重后数量为 1，且就是本机） | 查 | **重查** | **重查** |
| 4 | 许可有效且逐字段匹配 | 签发 | 核对 | 核对并消费 |
| 5 | 执行目录与验证目录不同且全新 | Home 签发两个不同 `workdir_nonce` | 核对回报值 | 再次核对 |
| 6 | `policy_generation` 与全部主机绑定代次未变 | 冻结 | 重查 | 重查 |
| 7 | 结果固定标为 `SelfVerifiedSingleHost` | 不适用 | 不适用 | 由 Home 写入 |

- **计数不看是否参与上游**：第二台合规 Mac 只要在线，哪怕它也是上游执行者、不能充当独立验证者，U4 仍不成立，作业停在 `WAIT_REASON_NO_INDEPENDENT_VERIFIER`。忙碌也算在线，应当等它。同一主机上的多张证书只算一台。未绑定的 Mac 不计入，但界面提示去绑定。
- 条件在 ② 失效：Home 拒绝确认，返回 `SELF_VERIFY_FORBIDDEN`；Runner 回 `never_started` 后重新排队。条件在 ③ 失效：不接纳结果，封死指派并写入停机待证，收到 `verification_job_release` 证实退出后，再改派给独立主机；没有独立主机就等待。宁可重跑一次，也不把降级结果当成合法。
- **许可不可变**，保存于 `self_verify_grant`，绑定 `(grant_id, assignment_id, job_kind, toolchain_digest, verifier_device_id, host_id, host_binding_gen, upstream_hosts, execution_workdir_nonces, verification_workdir_nonce, policy_generation)`。每个许可只对应一个指派，消费一次；重派须重新签发。
- 执行目录 nonce 由 Home 随 `Lease.workdir_nonce` 下发，Runner 在 `Started` 中回报；验证目录 nonce 随作业租约下发，在 claim 与 report 中回报。目录名包含 nonce，须以「不存在才创建」方式建立。旧尝试没有 nonce，不能作为 U4 的上游。nonce 是 Runner 自报的执行凭据，能防误用旧目录，**不能证明恶意 Runner 确实隔离**，所以 U4 结果始终不可无人值守发布。
- **换绑**：`device_host` 的任何变更都在同一事务内递增 `binding_gen` 与 `policy_generation`，撤销涉及该设备或主机的全部未消费许可，并把在途 U4 作业转入停机待证。若换绑发现两台「独立」设备其实同机，相关未发布结果的信任值按新归属重算，**只降不升**，并作废其未消费的发布审批。
- 开关**不得放进** `.wovra/m3-policy.json`：仓库内策略不能自授更高权限（ADR-002 §1.2 #2）。
- 信任值取最小：`trust(结果) = min(自身, 全部祖先)`。重规划复用、合成、集成、审批和发布都沿用该式，不提供提升接口。
- 第四处强制点在发布入口：`trust = SelfVerifiedSingleHost` 且没有在线人工审批时，拒绝创建 `PublishAuthorization`，返回 `SELF_VERIFY_FORBIDDEN`。
- Runner 拒绝执行时必须回 `verification_job_release(never_started)`，不再静默忽略。

## 3. `wovra.v1` 增量

### 3.1 兼容规则

1. 只增字段，不复用、不改号；`PROTOCOL_VERSION` 仍为 `1`。
2. 新枚举的值必须带类型前缀；向现有枚举追加值时沿用其命名风格，但名称须在包内唯一。proto3 枚举值在包内共享命名空间，`PENDING`、`APPROVED`、`DONE`、`UNKNOWN`、`STOPPED` 等已被占用。
3. **旧端游标绝不越过没有投影给它的事件。** 对未协商的旧端，Home 在**同一序号**上发送等价的旧事件，不跳号、不留空批次：

   | 新事件 | 旧端收到的同序号投影 |
   | --- | --- |
   | `InputAssigned` | `InputProgress(read=false)` |
   | `InputSettled` | `InputProgress`，`read` 仅在 `state = APPLIED` 时为真 |
   | `LeadOutcomeRecorded` | 该任务当前的 `TaskChanged` |
   | 带新增字段的 `TaskChanged` | 清除字段 7–9 后的 `TaskChanged` |

   日后出现没有等价投影的事件时，Home 停止增量并返回 `CURSOR_EXPIRED`，由旧端重取快照；**不得用省略条目的 `CompactedBatch` 推进游标**。
4. **协商特性集变化必须重取快照。** 游标与产生它的特性集绑定：Home 在 `feed_projection` 中按 `(设备, feed)` 记录 `feature_digest`，客户端在本地 feed 状态中保存同一摘要。重连时摘要不同或没有记录（无论升级还是降级），Home 忽略 `Hello.cursors` 与 `Subscribe.after`，返回 `CURSOR_EXPIRED`；客户端也主动执行 `begin_subscription`。这样升级后不会永久漏掉旧投影期间的内容（`core/replica/mod.rs:349-371` 只按序号推进，自身无法发现遗漏）。
5. `CompactedBatch` 只发给已协商 `compacted-batch` 的客户端；批次内每个条目同样按第 3 条投影。未协商者断档时返回 `CURSOR_EXPIRED`。
6. 旧 `Snapshot`、`directory`、HTTP 列表与增量使用**同一个投影函数**：同一特性集下，任何通道都不得多出或少掉字段。投影后的帧只列出实际用到的 `required_features`；含新特性内容的帧不得省略标识来绕过旧端检查。
7. **新错误码不得发给未协商的旧端**：旧端的 `known::<ErrorCode>` 会拒绝整帧。按 §6.1「旧端映射」降级。
8. 命令幂等检查先于新门禁，但**不是无条件放行**：先确认连接身份仍有效，再依次核对 `(device, command_id)`、原始载荷摘要、以及当前对该会话的可见权限（沿用 `core/home/client.rs:41-70`）。摘要不同返回 `ID_REUSED`，权限已撤返回 `REVOKED`，全部通过才重放原回执；没有回执的命令再检查能力、策略和角色。重放只返回原结论，不重新执行。
9. 已冻结在 Outbox 的旧命令字节绝不重编码。升级后被拒的旧 `Submit` 转为 `NEEDS_REVIEW`，由用户确认后以新 `command_id` 重发。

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
| `task_payload_v2` | 任务载荷 JSON v2（§3.10） | `task_kind_v1`、`verification_job_v2` | 禁派 |
| `m1_import_v1` | 旧 `m1.db` 非私密数据导入（§5.4） | `memory_sync_v1` | 不迁移，旧库保持只读 |
| `private_derived_v1` | 私密派生预标记与持有租约 | — | 拒绝注入任何 `BuddyPrivate` 内容 |

### 3.3 字段号区间

| 位置 | 已用 | 本次分配 | 预留 |
| --- | --- | --- | --- |
| `Envelope.body` 客户端 → Home | 20–24 | 25–27 | 28–29 |
| `Envelope.body` Home → 客户端 | 30–35 | 36–38 | 39 |
| `Envelope.body` Runner → Home | 40–49 | 50–54 | 55–59 |
| `Envelope.body` Home → Runner | 60–67 | 68–72 | 73–79 |
| `Command.kind` | 1–12 | 13–24 | 25–39 |
| `Event.kind` | 10–15 | 16–25 | 26–39 |
| `ErrorCode` 状态类 / 请求类 | 1–6 / 100–105 | 7–11 / 106–111 | 12–99 / 112–199 |

### 3.4 现有消息新增字段

| 目标 | 新增 | 特性与规则 |
| --- | --- | --- |
| `Envelope.body` | `SnapshotPageRequest snapshot_page_request = 25;` | `snapshot_pages_v1` |
| `Envelope.body` | `SnapshotPage snapshot_page = 36;` | `snapshot_pages_v1` |
| `Envelope.body` | `MarkPrivateDerived mark_private_derived = 26;` | `private_derived_v1`；注入前必须收到确认 |
| `Envelope.body` | `PrivateHolderRenew private_holder_renew = 27;` | `private_derived_v1` |
| `Envelope.body` | `MarkPrivateDerivedAck mark_private_derived_ack = 37;` | `private_derived_v1` |
| `Envelope.body` | `PrivateHolderLease private_holder_lease = 38;` | `private_derived_v1` |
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
| `Command.kind` | `ResolveUncertainInput resolve_uncertain_input = 23;` | `input_ledger_v1`；仅在线（§3.8） |
| `Command.kind` | `ImportM1NonPrivateBatch import_m1_non_private_batch = 24;` | `m1_import_v1`；仅在线，需 `Manage` 角色（§5.4） |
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
| `Lease` | `uint64 launch_task_rev = 17;` | `task_kind_v1`；签发时的任务版本，不可变，**只作审计**，不参与结果接纳 |
| `Lease` | `string workdir_nonce = 18;` | Home 生成的执行目录 nonce（§2.3） |
| `LeaseAck` | `uint64 task_rev = 5;` | 每个 ACK（`CLAIMED` / `STARTED` / `RENEWED`）都带提交后的当前任务版本；`LeadOutcome` 只用这个值（§3.11） |
| `Started` | `string workdir_nonce = 3;` | 回报实际使用的目录 nonce，不符即拒绝 |
| `InputDelivery` | `string logical_input_id = 4;` | `input_ledger_v1`；必填，跨尝试不变 |
| `InputDelivery` | `uint64 delivery_no = 5;` | 该逻辑输入的第几次投递，从 1 起 |
| `CompactedBatch` | `repeated SnapshotBlockRef block_refs = 8;` | `snapshot_pages_v1`；超限正文走对象引用 |
| `CompactedBatch` | `repeated SnapshotItem item_refs = 9;` | 同上 |
| `CompactedBatch` | `FeedObjectGrant object_grant = 10;` | 含 `block_refs` 或 `item_refs` 时必填 |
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
  WAIT_REASON_MANUAL_RECONCILE = 12; // 迁移或恢复后需人工核对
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
  string project_id = 8;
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
  optional uint64 integration_gen = 17; // 尚未集成时不出现
  string buddy_id = 18;
  string project_id = 19;
  string repo_id = 20;
  string target_branch = 21;
  bytes plan_object_sha256 = 22; // 计划全文，经 §4.4 审阅授权读取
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
  string reused_from_task = 10; // 重规划复用旧版本结果时填写，此时 task 为空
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
  uint64 policy_generation = 7;
}

// 旧 m1.db 的非私密导入（§5.4）；没有 BuddyPrivate 的任何表示
message M1MemoryEntry {
  string memory_id = 1;
  uint64 version = 2;     // 原版本
  bool tombstoned = 3;    // 为真时 body 只含 scope
  MemoryBody body = 4;
  uint64 shared_scrub_gen = 5; // 本范围内重编的删除序号，不是旧库 scrub_gen；未删除为 0
  uint64 updated_at_ms = 6;
}
message M1ProposalEntry {
  string proposal_id = 1;
  uint64 version = 2;     // 原版本
  MemoryProposalState state = 3;
  MemoryBody body = 4;    // 非 PENDING 时只含 scope
  string linked_memory_id = 5;
  uint64 created_at_ms = 6;
}
message M1PolicyEntry {
  string grant_kind = 1;  // buddy_reads_project / buddy_reads_user / plugin_shows_project
  string subject = 2;
  string object = 3;
  bool revoked = 4;
  string decided_by = 5;
  uint64 decided_at_ms = 6;
}
message M1AuditEntry {
  uint64 id = 1;          // 只在非私密行内从 1 连续重编，不是旧库 ID
  uint64 at_ms = 2;
  string actor = 3;
  string action = 4;
  string target = 5;
  bool allowed = 6;
  string reason = 7;
}
message M1ProfileEntry {
  bool persona = 1;       // 假为 Buddy
  string id = 2;
  uint64 version = 3;
  string canonical_json = 4; // 严格解码；引用私密正文的字段已剥离
}
message M1BindingMetadata {
  uint64 root_dev = 1;
  uint64 root_ino = 2;
  string common_dir = 3;  // 全部工作树共用的 Git 目录，规范路径
  uint64 common_dev = 4;
  uint64 common_ino = 5;
  bool current = 6;
  uint64 bound_at_ms = 7;
}
message M1RepoBindingEntry {
  string repo_id = 1;          // 由受信映射或用户在确认页指定，不从目录名推断
  string canonical_root = 2;
  string trusted_root_oid = 3; // 旧 RepoIdentity.initial_commit
  string baseline_commit = 4;  // 核验时的 HEAD 提交
  string object_format = 5;    // sha1 / sha256
  M1BindingMetadata metadata = 6;
  uint64 verified_at_ms = 7;   // 本机完成重验的时间
}
message M1ArchiveIndexEntry {
  string source_table = 1;     // m1_graph / m1_merge_ledger / m1_budget_ledger
  string final_state = 2;
  bytes archive_digest = 3;    // 正文留在原设备
}
message M1ImportEntry {
  string source_row_id = 1;
  uint64 source_version = 2;
  bytes entry_digest = 3; // 覆盖下方条目的确定性编码
  oneof entry {
    M1MemoryEntry memory = 10;
    M1ProposalEntry proposal = 11;
    M1PolicyEntry policy = 12;
    M1AuditEntry audit = 13;
    M1ProfileEntry profile = 14;
    M1RepoBindingEntry repo_binding = 15;
    M1ArchiveIndexEntry archive = 16;
  }
}
message M1TableCount {
  string source_table = 1;
  uint64 rows = 2;
}
// 只含非私密范围；没有 BuddyPrivate 的条数、摘要，也没有旧库的合并计数器
message M1ScopeCheckpoint {
  SharedMemoryScope scope = 1;
  uint64 live_count = 2;
  uint64 tombstone_count = 3;
  uint64 proposal_count = 4;
  uint64 deletion_watermark = 5; // >= tombstone_count；没有任何条目时也可大于 0
  uint64 revision_base = 6;      // = 1 + live_count + tombstone_count + proposal_count
}
message M1ImportCheckpoint {
  repeated M1ScopeCheckpoint scopes = 1; // 按 (kind, id) 升序且不重复；必含 USER
  repeated M1TableCount totals = 2;
  uint64 entry_count = 3;                // 全部批次的条目总数，可为 0
  uint64 batch_count = 4;                // 含末批，>= 1
  bool policy_snapshot_complete = 5;     // 必须为真
}
message ImportM1NonPrivateBatch {
  string source_binding_id = 1;
  bytes shared_export_digest = 2;
  uint64 batch_no = 3;    // 从 1 连续
  repeated M1ImportEntry entries = 4;    // 末批可为空
  bool last = 5;
  M1ImportCheckpoint checkpoint = 6;     // 当且仅当 last = true
  bytes batch_digest = 7;                // 覆盖 entries 的确定性编码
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
  uint64 delivery_no = 6;
}
message InputAssignAck {
  string attempt = 1;
  string logical_input_id = 2;
  string steer_id = 3;
  bool accepted = 4;
  InputState current_state = 5;
  uint64 delivery_no = 6;
}
message InputSettle {
  LeaseRef ref = 1;
  string logical_input_id = 2;
  string steer_id = 3;
  InputState outcome = 4; // 仅 APPLIED / REJECTED_NOT_EXECUTED / UNCERTAIN
  int32 upstream_code = 5;
  uint64 delivery_no = 6;
}
message InputSettleAck {
  string attempt = 1;
  string logical_input_id = 2;
  InputState current_state = 3;
  uint64 delivery_no = 4;
}
message InputAssigned {
  string task = 1;
  uint64 input_no = 2;
  string logical_input_id = 3;
  string attempt = 4;
  string turn_id = 5;
  uint64 delivery_no = 6; // >= 1
}
message InputSettled {
  string task = 1;
  uint64 input_no = 2;
  string logical_input_id = 3; // 必填
  InputState state = 4;
  uint64 contiguous_settled = 5; // 零输入时为 0
  string carried_to_task = 6;  // 仅 CARRIED_OVER
  uint64 delivery_no = 7;      // 0 = 迁移来的旧输入，没有投递记录
  InputResolutionChoice resolution = 8;      // 仅用户裁决时出现
  string replacement_logical_input_id = 9;   // 仅 REPLACE_WITH_NEW_INPUT
}
enum InputResolutionChoice {
  INPUT_RESOLUTION_CHOICE_UNSPECIFIED = 0;
  INPUT_RESOLUTION_CHOICE_MARK_USER_SKIPPED = 1;
  INPUT_RESOLUTION_CHOICE_MARK_CONFIRMED_APPLIED = 2;
  INPUT_RESOLUTION_CHOICE_REPLACE_WITH_NEW_INPUT = 3;
}
message ResolveUncertainInput {
  string task = 1;
  string logical_input_id = 2;
  optional uint64 expected_delivery_no = 3; // 不出现 = 用户看到的是没有投递记录的旧输入
  InputResolutionChoice choice = 4;
  string replacement_text = 5; // 仅 REPLACE_WITH_NEW_INPUT 非空，限制同 FollowUp.text
  string evidence = 6;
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
  uint64 task_rev = 3;      // 本尝试最近收到的 LeaseAck.task_rev，不是 Lease.launch_task_rev
  bytes outcome_digest = 4; // 只覆盖 outcome，不含 task_rev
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
  uint64 task_rev = 6; // Home 当前版本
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
  bytes test_log_object_sha256 = 16; // 必填
  bytes candidate_bundle_sha256 = 17; // 发布者只取此对象，不重建候选
  string new_ref = 18;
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
  ExternalRemoteRequest external = 15;    // 与 publish 恰有其一
  VerificationTrust verification_trust = 16;
  bytes test_log_object_sha256 = 17;
  optional uint64 send_gen = 18;          // Sending 之前不出现
}
message EffectChanged {
  string effect_id = 1;
  string session = 2;
  EffectState state = 3;
  optional uint64 send_gen = 4; // Sending 之前不出现，之后 >= 1
  uint64 rev = 5;
  string receipt = 6;
}
message PublishAuthorization {
  string effect_id = 1;
  uint64 send_gen = 2;
  bytes binding_digest = 3;
  PublishBinding binding = 4;
  string new_ref = 5; // refs/heads/wovra/<id>；与 binding.new_ref 相同，事先不存在且不同于目标分支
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

// 只含元数据：不带记忆 ID、标题、条数、摘要或正文
message MarkPrivateDerived {
  string mark_id = 1; // 幂等键
  string session = 2;
  string task = 3;
  string attempt = 4;
  string turn_id = 5;
  string buddy_id = 6;
  uint64 policy_generation = 7;
}
message MarkPrivateDerivedAck {
  string mark_id = 1;
  bool accepted = 2;
  uint64 policy_generation = 3;
  Error error = 4;
}
message PrivateHolderRenew {
  string buddy_id = 1;
  uint64 policy_generation = 2;
  bool erase_confirmed = 3; // 收到撤权并销毁密钥后置真
}
enum PrivateHolderState {
  PRIVATE_HOLDER_STATE_UNSPECIFIED = 0;
  PRIVATE_HOLDER_STATE_AUTHORIZED = 1;
  PRIVATE_HOLDER_STATE_REVOKED = 2;
}
message PrivateHolderLease {
  string buddy_id = 1;
  PrivateHolderState state = 2;
  uint64 policy_generation = 3;
  uint64 valid_for_ms = 4; // REVOKED 时为 0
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
message SnapshotBlockRef {
  string block_id = 1;
  uint64 ord = 2;
  uint64 rev = 3;
  bool sealed = 4;
  Author author = 5;
  uint64 total_len = 6;
  bytes object_sha256 = 7;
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
  repeated SnapshotBlockRef block_refs = 20;
  FeedObjectGrant object_grant = 21; // 含对象引用时必填；grant_id 等于 snapshot_id
}
// 外置正文的读取许可（§4.4 (e)）；只说明归属与期限，不是可转发令牌
message FeedObjectGrant {
  string grant_id = 1;
  bytes projection_digest = 2;
  uint64 expires_in_ms = 3;
}
```

### 3.6 字段取值范围

| 字段 | 范围 |
| --- | --- |
| `graph_id`、`node_id`、`memory_id`、`proposal_id`、`effect_id`、`approval_id`、`turn_id`、`snapshot_id`、`grant_id`、`logical_input_id`、`steer_id`、`mark_id`、`task_publish_key`、`project_id`、`workdir_nonce` | **`key_id`**：1–64 字节，仅 `[A-Za-z0-9_.-]` |
| `task`、`session`、`buddy_id`、`persona_id`、`repo_id`、设备 ID | 沿用 `short_id`：1–64 字节 |
| `*_version`、`execution_generation`、`integration_gen`、`policy_generation`、`rev`、`task_rev`、`launch_task_rev`、`delivery_no`、`allowance_gen` | `>= 1`；唯一例外是 `InputSettled.delivery_no`，`0` 表示旧输入没有投递记录 |
| `send_gen` | 按状态取值：`PROPOSED` / `AUTHORIZED` / `DENIED` 时**不出现**（SQL 为 `NULL`）；`SENDING` 及以后 `>= 1`。`PublishAuthorization`、`PublishReceipt`、`ResolveEffectV2` 只在发送后存在，因此恒 `>= 1`；收到 `0` 一律拒绝 |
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

固定搭配：`LEAD_PLAN` / `LEAD_REPLAN` 只能配 `ReadOnlySnapshot` + `STRUCTURED_LEAD_OUTCOME`；`CODE_EDIT` 只能配 `WriteSubset` + `GIT_ARTIFACT`；三类内部作业分别只能配对应的产物类型，且不接受客户端直接提交。契约摘要（`*_digest`）为 `SHA256("wovra/<类型>/v1\0" || 确定性编码)`，对象引用（`*_sha256`、`*_object`）为 `SHA256(原始字节)`，两者不可互换，见 §5.6。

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
- 输入条目按 `(delivery_no, 阶段)` 比较，两类事件共用同一个 `item_key`：
  - **`delivery_no` 较大者覆盖较小者**，不论类型。A 尝试的 `InputSettled(CARRIED_OVER, delivery_no = 1)` 之后，B 尝试的 `InputAssigned(delivery_no = 2)` 必须显示为当前状态；
  - `delivery_no` 相同时，`InputSettled` 覆盖 `InputAssigned`，反向不允许；同为 `InputSettled` 时按事件序号取后者（`UNCERTAIN` 之后由用户裁决）；
  - `delivery_no` 较小的迟到事件忽略。旧输入的 `0` 小于任何真实投递。

| 命令 | 离线 | 冲突与恢复 |
| --- | --- | --- |
| `CreateGraph` | **可排队**，冻结原始意图（含 `buddy_id`、`project_id`、`repo_id`） | 上线后重新执行全部准入；失败转 `NEEDS_REVIEW` |
| `CancelGraph` | **可排队** | `create_command` 可拦截晚到的 `CreateGraph`；重复取消幂等 |
| `ProposeMemory`、`DeleteMemory` | **可排队** | 删除使用版本 CAS；冲突须用户重看 |
| `FollowUp` | 可排队（不变） | 按逻辑输入键去重 |
| `Submit`（携带 `spec`） | 可排队 | 同 `CreateGraph` |
| `DecideGraphPlan`、`DecideMemoryProposal`、`DecideV2` | **仅在线** | 摘要或代次不符返回 `VERSION_CONFLICT` |
| `TriggerReplan`、`ResolveGraphConflict`、`ResolveEffectV2` | **仅在线** | 同上 |
| `ResolveUncertainInput` | **仅在线** | 投递号或状态已变返回 `VERSION_CONFLICT`，刷新后重选 |
| `ImportM1NonPrivateBatch` | **仅在线** | 每行按来源键幂等；同键不同内容返回 `ID_REUSED` |
| `BuddyPrivate` 的任何操作 | **不生成网络命令** | 只在本机加密域处理 |

`outbox.rs::target()` 必须显式列出可排队命令；未列出的一律视为仅在线。

### 3.8 输入账：不丢、不重

**模型。** `logical_input` 是逻辑主表，每条已接纳输入一行，`logical_input_id` 在首次接纳时由 `(来源设备, command_id)` 导出，跨尝试、跨任务不变。`input_delivery_attempt` 记录每次投递；同一逻辑输入最多一条未结投递，由部分唯一索引保证。

| 状态 | 是否已结 | 遇到 `Complete` |
| --- | --- | --- |
| `PENDING`、`DELIVERED`、`REJECTED_NOT_EXECUTED` | 否 | **同事务转交下一轮** |
| `ASSIGNED`、`UNCERTAIN` | 否 | **拒绝** `Complete`，返回 `INPUT_UNSETTLED`，任务转 `RECONCILING` |
| `APPLIED`、`CANCELLED`、`USER_SKIPPED` | 是 | 不阻塞 |
| `CARRIED_OVER` | 该次投递已结 | 以后继投递的状态为准 |

`Complete` 与 `FollowUp` 都在 Home 的 `BEGIN IMMEDIATE` 事务内执行，因此先后唯一。`Complete` 的步骤固定为：

1. 幂等检查：相同尝试、相同设备、相同清单已提交过，直接补发原 `CompleteAck`。
2. 核对租约、`last_chunk`、未封口正文块、未决作用。
3. 枚举 `1 <= no < next_input` 的**全部**逻辑输入。行数与区间不符即视为数据损坏，拒绝完成。
4. 存在 `ASSIGNED` 或 `UNCERTAIN`：拒绝，不写结果。
5. 只剩 `PENDING` / `DELIVERED` / `REJECTED_NOT_EXECUTED`：把旧投递改为 `CARRIED_OVER`，插入 `delivery_no + 1` 的 `PENDING` 投递，发出 `InputSettled(CARRIED_OVER)`；本轮产物保留为中间结果，任务**不进入 `VERIFYING`**，经 §4.5 门禁后在同一任务内重新排队（`carried_to_task` 为本任务；Lead 轮次则为承接的新轮次任务）。预算不足时停在可见等待，输入仍为 `PENDING`。
6. 全部已结：正常进入 `VERIFYING`。此后到达的 `FollowUp` 按现有规则返回 `VERSION_CONFLICT`。

`DELIVERED` 可以安全转交：Runner 必须先收到 `InputAssignAck(accepted=true)` 才能把正文交给 ACP，而尝试关闭后 Home 会拒绝一切 `InputAssign`。

其他规则：

- **选取下一条**：取 `input_no` 最小的未结输入；若它是 `ASSIGNED` 或 `UNCERTAIN`，后面的也不投。替换 `core/home/exec.rs:22,31-35,294` 中以 `inputs_read + 1` 决定投递的逻辑；`Lease.first_input` 仅供显示。
- **断线、取消、超时、断电**：无法证明未消费的 `ASSIGNED` 转 `UNCERTAIN`，**不自动重发**，由用户用 `ResolveUncertainInput` 裁决（见下）。单独发送新的 `FollowUp` 只会排在后面，不能解除阻塞。
- 由引擎证明的 `APPLIED` 只有一种来源：匹配 `(sessionId, steerId)` 的 `steer_applied`；唯一的例外是用户明确选择 `MARK_CONFIRMED_APPLIED`，该条目另带 `resolution` 标记，界面显示为「由用户确认」。只有协议明确拒收才能进入 `REJECTED_NOT_EXECUTED`。
- 取消任务：`PENDING` / `DELIVERED` / `REJECTED_NOT_EXECUTED` 转 `CANCELLED`；`ASSIGNED` 先转 `UNCERTAIN`。
- `contiguous_settled` 是从 1 起连续处于已结状态的最大序号，零输入时为 0。旧 `InputRead` 只映射连续 `APPLIED` 前缀，不驱动投递。
- `InputAssign`、`InputSettle` 及其 ACK 都按 `(logical_input_id, delivery_no)` 匹配；重复发送返回当前状态，迟到的旧投递不改动新投递。

**用户裁决 `ResolveUncertainInput`。** 仅在线；要求发起方对该会话有 `Submit` 权限。Home 在一个 `BEGIN IMMEDIATE` 事务内依次执行：

1. 按 `(device, command_id)` 去重：相同载荷重放原回执，不同载荷返回 `ID_REUSED`（§3.1 #8）。
2. 任务未到终态；`(task_id, logical_input_id)` 存在且当前为 `UNCERTAIN`。`expected_delivery_no` 必须等于该输入最大的 `delivery_no`；**不出现时，要求该输入确实没有任何投递行**，这是迁移来的旧输入。不符返回 `VERSION_CONFLICT`。
3. **先结清旧输入**：写入 `input_resolution`（触发器在此时核对状态与投递号），再更新逻辑行与当前投递行（若有）并发出 `InputSettled`，最后才追加替换输入：

   | 选择 | 旧输入终态 | 附加动作 |
   | --- | --- | --- |
   | `MARK_USER_SKIPPED` | `USER_SKIPPED` | 无 |
   | `MARK_CONFIRMED_APPLIED` | `APPLIED`，带用户确认标记 | 无；不重发正文 |
   | `REPLACE_WITH_NEW_INPUT` | `USER_SKIPPED` | 同一事务内追加新输入：`input_no = next_input`，`logical_input_id` 由本命令的 `(来源设备, command_id)` 导出，状态 `PENDING` |

4. 重新计算 `contiguous_settled` 与下一条待投输入。任务若只因输入未结而停在 `RECONCILING`，按 §4.5 `resume_gate` 继续；停机、费用或作用仍未核清时，保持原等待原因。**裁决输入不等于证明旧进程已停。**

裁决后迟到的 `InputSettle` 只返回当前状态，不改写用户结论。每条输入最多裁决一次；多条 `UNCERTAIN` 逐条处理，不提供「全部跳过」的线上命令。

### 3.9 快照与补拉

1. **保留窗口**：`snapshot_id` 存续期间，Home 不得裁剪该 feed 中 `seq > H` 的事件；`feed.trimmed` 的上限取全部有效快照水位的最小值。单设备单 feed 至多一份有效快照，保留量超过 64 MiB 时作废最旧快照，而不是悄悄裁剪。
2. **补拉**：客户端须在快照到期前切换并以 `Subscribe(after = (generation, H))` 从 `H+1` 续传。Home 发现 `H+1` 已不可用时返回 `CURSOR_EXPIRED`；客户端将该 feed 置为未就绪并整批重取，不得接着使用有断档的投影。
3. **失效条件**：到期、`home_epoch` / `generation` / `policy_generation` / 特性集变化、权限缩窄、暂存写入失败。任一发生即丢弃全部暂存页，旧投影与游标不变。权限缩窄还须先锁定旧投影。
4. **超限内容**：单帧上限为 `min(协商上限, 512 KiB)`。单个尾块改用 `block_refs`，单个事件改用 `SnapshotItem.object_sha256`；`CompactedBatch` 先按序号拆分，拆到单条仍超限时用 `block_refs` / `item_refs`；`GET /v1/approvals` 等 HTTP 列表改为游标分页，超限详情只返回对象引用。引用对象按 §4.4 (e) 的 feed 对象许可读取，**不走 (d) 审阅授权**；客户端核对字节摘要、解码并确认 `key` / `block_id`、`seq` / `rev` 与引用一致后才入库。快照的全部外置正文未取齐前不得切换投影；许可到期即丢弃暂存并重取。对端未协商 `snapshot_pages_v1` 时返回 `UNSUPPORTED`，不截断内容。
5. **规范校验**：`page_sha256` 覆盖清空 `page_sha256` 与 `snapshot_sha256` 后的确定性编码。客户端重新编码并比对，同时检查：页号从 1 连续；全部页的身份字段一致；条目按键严格递增且跨页不重复；仅末页带 `last`、`total_items` 与 `snapshot_sha256`，且总数相符。任何一项不符即整批作废。
6. **暂存到期**：以收到首页的本机单调时钟加 `expires_in_ms` 为界。进程重启后不续用旧暂存，启动时清除。

### 3.10 四层版本与拒绝矩阵

任务载荷升为 JSON v2，对象种类为 `m3_task_payload_v2`。两段解码、`deny_unknown_fields`、重复键拒绝，**所有字段必填，没有默认值**；可空字段须显式写 `null`。

| `M3TaskPayloadV2` 字段 | 类型 | 规则 |
| --- | --- | --- |
| `schema_version` | integer | 恒为 `2` |
| `required_capabilities` | string[] | 含未知项即拒绝 |
| `task_id` / `session` | string / string | 与租约一致 |
| `launch_task_rev` | `u64s` | 等于 `Lease.launch_task_rev`；载荷冻结后不可变，只作审计 |
| `task_kind` / `write_policy` / `result_kind` | enum / object / enum | 与 `Lease.spec` 相同；搭配规则见 §3.6 |
| `write_policy` | tagged object | `deny_all`；`read_only_snapshot{allowed_read_paths}`；`write_subset{allowed_paths(1..=256), allowed_read_paths}` |
| `prompt` | string | 1 B–256 KiB |
| `engine` / `model` / `egress_profile` | string / string / enum | `model` 不得为空或「自动」；由 Home 解析后冻结 |
| `baseline_manifest_sha256` | hex64 | 必填；空仓也有根清单 |
| `min_isolation_level` | enum | 低于受信策略时拒绝，不提升也不降级 |
| `verify_template` | string? | 受信模板名；不接受命令文本 |
| `history_access` | bool | **没有默认值**；取代现有默认 `true` |
| `graph_ref` | object? | `{graph_id, graph_version, node_id, execution_generation}` |
| `task_publish_key` | string? | `code_edit`：与 `graph_ref` 恰有其一；`lead_plan` / `lead_replan`：两者均为 `null` |
| `budget_units` / `policy_generation` | `u64s` / `u64s` | `>= 1` |
| `input_objects[]` | `{name, kind, sha256}` | 具名引用；备份据此展开（§5.6） |

HTTP 提交改为 `POST /v2/admin/tasks/submit`，结构 `M3TaskSubmitSpecV2` 为上表中客户端可填的子集：`task_id`、`session`、`prompt`、`needs`、`pinned_runner`、`engine`、`model`、`write_policy`、`min_isolation_level`、`verify_template`、`history_access`、`budget_units`、`retry_safe`、`repo_id`、`target_branch`。只能产生 `code_edit`。`residency` 与自由文本 `verify_cmd` 不再接受。

| 层 | 现状 | v2 规则 | 旧格式或旧端的处理 |
| --- | --- | --- | --- |
| `wovra.v1` 握手与帧 | `features`、`required_features` | §3.1–3.2 | 未知必需特性返回 `UNSUPPORTED`；新任务的旧 `Submit`（无 `spec`）返回 `UNSUPPORTED` |
| Runner 控制帧 | v1 无版本，静默丢弃未知字段 | §4 | 协商 v2 后拒绝 v1 `verify_*`；未协商者禁派 |
| `M3TaskPayload` | 缺路径取空集，`history_access` 默认 `true`（`runner_proto.rs:423-479`） | 上表 | v1 载荷只读历史，**不再派发**；Runner 遇到 v1 或缺字段载荷回 `never_started` |
| CLI Runner | 空路径转 `None`，等于不限路径（`cli/main.rs:423`） | 删除该分支；空集是错误 | 同上 |
| HTTP | `POST /v1/admin/tasks/submit`（`server.rs:5254`） | `/v2/admin/tasks/submit` | v1 返回 410 与 `UNSUPPORTED`，不做字段补全 |
| `local.proto` | 无版本字段 | `LocalRequest` 增加 `uint32 local_schema_version = 98` 与 `repeated string required_features = 97`；`PingResponse` 增加 `uint32 local_schema_version = 8` 与 `repeated string local_features = 9` | 版本缺失或为 1：只允许 `ping`、只读列表与 `daemon.shutdown`；写操作返回 `LocalErrorCode.UNSUPPORTED` |
| `m1_call` 载荷 | 多数带严格解析 | 新方法一律 `deny_unknown_fields`，并带 `schema_version: 2` | `m1.graph.*`、`m3.task.submit`、`m3.task.merge` 返回 `UNSUPPORTED` |
| `wovra-ffi` | 无契约版本 | `ffi_contract_version() -> 2`，App 启动时核对；另有 UniFFI 校验和 | 不一致时只读启动并提示更新 |
| SQLite | 单一版本常量 | §5.1 各库独立版本 | 旧程序打开新库返回 `NewerSchema` |

**混用一律拒绝**：图节点载荷带 `task_publish_key`、无图任务带 `graph_ref`、`graph_ref` 以空字符串代替 `null`、`lead_plan` 带写路径，都返回 `INVALID_MESSAGE`。

### 3.11 建图与重规划的统一准入

`admit_graph_tx` 是唯一写入图版本的函数。入口包括：`CreateGraph`、`LeadOutcome.propose_graph`（首轮与重规划）、`TriggerReplan` 之后的提案、`ResolveGraphConflict(REPLAN)`，以及本地 RPC 与 iOS 的同名方法。任何入口不得自行写 `task_graph`、`graph_plan` 或 `graph_node`。

同一 `BEGIN IMMEDIATE` 内固定执行：

1. 回执去重（§3.1 #8）、发起方权限；重规划另核对当前 `graph_version`。`LeadOutcome` 还须通过下文的版本规则。
2. `GraphPlan` 结构、无环、深度、并发与路径校验（§3.6）。
3. **冻结根**：`repo_id`、`trusted_root_oid`、`BaselineManifest`、目标分支与预期 SHA、唯一发布设备。重规划沿用原根，换根须新建图。
4. **策略交集**：每节点计算 `plan ∩ persona ∩ workspace ∩ device ∩ engine`，写入 `effective_policy_digest`；计划要求超出交集即拒绝，不静默缩减。
5. **整图可验证性预检**：每个节点和最终集成是否存在独立主机。不满足时图可以保存，但停在 `NO_INDEPENDENT_VERIFIER`，不派发任何节点；U4 只在 §2.3 条件成立时计入。
6. **预算**：节点之和不超过图预算，图预算不超过父额度余额；重规划只能使用未花费部分，费用未知的部分继续冻结。
7. **旧版本作废**：作废旧计划审批、未消费的发布审批与 U4 许可；向在途尝试和作业下发取消并转停机待证；已进入 `Sending` 的发布不受影响，且在其核清前禁止集成新版本。
8. 写入新版本、节点映射与 `AwaitingPlanApproval` 或 `Running`。任一步失败则整体回滚。

**`LeadOutcome` 的版本规则只有一条：** Home 在接纳事务内要求 `LeadOutcome.task_rev == task.rev`，且 `(turn_id, attempt_id, epoch, fence)` 等于任务当前活跃尝试、任务处于 `RUNNING`。Runner 填写该尝试**最近收到的 `LeaseAck.task_rev`**。`Lease.launch_task_rev` 与载荷中的同名字段不参与比较。

| 情形 | `task.rev` | `LeadOutcome.task_rev` | 结果 |
| --- | --- | --- | --- |
| 正常推进：签发（`launch_task_rev = 5`）→ `CLAIMED` ACK 6 → `STARTED` ACK 7 → 提交 | 7 | 7 | 接纳 |
| 误填签发版本 | 7 | 5 | 拒绝，`VERSION_CONFLICT`，ACK 带当前版本 7 |
| 启动后用户请求暂停或取消，版本升到 8 | 8 | 7 | 拒绝，不建图；任务已不是 `RUNNING`，刷新版本后重交仍被拒 |
| 旧尝试迟到，任务已由新尝试接手 | 任意 | 任意 | `STALE_LEASE`；`(attempt, epoch, fence)` 先于版本核对 |
| 已接纳后重发，`(turn_id, attempt_id, outcome_digest)` 相同 | 任意 | 原值 | 返回 `accepted = true, replayed = true`，不重复建图 |

版本不符但任务仍为 `RUNNING` 时，Runner 须先续期取得新 ACK，再决定是否重交；不得直接采用 `LeadOutcomeAck.task_rev`。

节点映射按 `(graph_id, graph_version, node_id, execution_generation)` 分代保留；重试新增一代，不覆盖旧代。重规划复用成功节点时不重复占用 `task_id`，而是记录 `reused_from_task_id`，并沿用原信任值。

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
| `register_capabilities_v2` | R→H | `capabilities`（v1 全部字段）、`host_fingerprint`、`os_version`、`toolchain_probes[]{name,version,sandbox_ok}`、`sandbox_probe{profile_version,write_denied,network_denied,uds_ok,nested_sandbox}`、`job_kinds[]`、`physical_slots`、`startup_inventory`（`clean` / `indeterminate`，附仍存活的旧 `assignment_id[]`） | 任一沙箱拒绝项为假时，`isolation_level` 不得高于 `worktree`；`startup_inventory = indeterminate` 时该 Runner 不分配新槽位 |
| `verification_job_lease` | H→R | `identity`、`ttl_ms`、`session`、`executors[]{device_id,host_id}`、`verifier_host_id`、`workdir_nonce`、`self_verify_grant?`、`input`、`object_reads[]`、`upload_slots[]` | 首次签发，**只是要约，不授权开工**；相同 `assignment_id` 重发须幂等 |
| `verification_job_claim` | R→H | `identity`、`echo_mono_ms: u64s`、`workdir_nonce`、`toolchain_digest` | 启动任何进程、下载任何对象之前发送；Home 在单一事务内重查指派、任务状态、到期与 U4 条件 |
| `verification_job_claim_ack` | H→R | `assignment_id`、`job_gen`、`echo_mono_ms`、`ttl_ms`、`accepted`、`error_code?` | 仅 `accepted=true` 才可开工；停机线为 `echo + ttl_ms` |
| `verification_job_renew` | R→H | `identity`、`echo_mono_ms: u64s` | 与首报使用同一事务条件（§4.4）；过期返回 `ASSIGNMENT_STALE` 并发送定向 `verification_job_cancel` |
| `verification_job_renew_ack` | H→R | `assignment_id`、`job_gen`、`echo_mono_ms`、`ttl_ms` | Runner 停机线为 `echo + ttl_ms`；没有 ACK 则停机线不前移 |
| `verification_job_cancel` | H→R | `assignment_id`、`job_gen`、`reason` | 先写墓碑再查运行表；空 `assignment_id` 拒绝 |
| `verification_job_release` | R→H | `identity`、`evidence`、`reason` | **封死后唯一可改变停机证据的 Runner 帧**；旧 `home_epoch` 或已封死的指派也接受，但不推进业务状态（§4.5） |
| `verification_job_release_ack` | H→R | `assignment_id`、`job_gen`、`evidence`、`accepted`、`error_code?` | 返回 Home 当前记录的证据；Runner 在收到它之前保留 `job_run` 并重发 `release` |
| `verification_job_report` | R→H | `identity`、`result`、`result_digest`、`exit_evidence`、`workdir_nonce` | 首次接纳按 §4.4 同事务条件；已有回执的重发走幂等例外 |
| `verification_job_report_ack` | H→R | `assignment_id`、`job_gen`、`result_digest`、`accepted`、`replayed`、`error_code?`、`message` | `accepted=false` 且为终局错误时，Runner 停止重发 |
| `frame_rejected` | 双向 | `rejected_frame_id`、`error_code`、`message` | 不携带原帧正文 |

`identity`（签发后不可变，每帧完整回传）：

| 字段 | 类型 | 规则 |
| --- | --- | --- |
| `home_id` / `home_epoch` | string / `u64s` | 与当前 Home 不符即 `ASSIGNMENT_STALE`；仅 §4.5 列出的两种例外除外 |
| `job_id` / `job_gen` | `key_id` / `u64s` | 同一逻辑作业重派时 `job_gen + 1` |
| `assignment_id` | `key_id` | 每次签发全新，永不复用 |
| `job_kind` | enum | `node_verify`、`compose_baseline`、`build_candidate`、`integrate_graph` |
| `graph_id` / `graph_version` / `node_id` | string? / `u64s`? / string? | 无图任务三者均为 `null`；不得用空字符串代替 |
| `task_publish_key` | string? | 仅无图 `build_candidate` 必填，其余情况为 `null` |
| `task_id` / `attempt_id` / `task_rev` / `manifest_digest` | string? / string? / `u64s`? / hex64? | `node_verify` 必填；无图 `build_candidate` 须填 `task_id`；其余为 `null` |
| `verifier_device_id` | string | 必须等于 mTLS 身份 |
| `policy_generation` | `u64s` | 撤权或策略变化后旧值失效 |
| `input_digest` | hex64 | 覆盖 `input` 的规范 JSON |

各类作业的 `input` 与 `result`：

| `job_kind` | `input` 必填 | `result` 必填 | 禁止 |
| --- | --- | --- | --- |
| `node_verify` | `artifact_manifest_sha256`、`baseline_manifest_sha256`、`verify_template`、`verify_cmd`、`allowed_paths[]`、`history_access` | `passed`、`exit_code`、`result_commit`、`log_object_sha256`、`tree_sha` | 修改产物、联网 |
| `compose_baseline` | `baseline_manifest_sha256`、`ordered_parents[]`、`toolchain_lock` | `outcome`（`composed` / `merge_conflict` / `failed`）；其余字段按下文搭配，不适用者显式为 `null`：`composed_commit`、`tree_sha`、`composed_bundle_sha256`、`conflict_manifest_sha256`、`failure_code` | 多公共祖先时自行选择 |
| `build_candidate` | `target_branch`、`expected_target_sha`、`write_set_sha256`、`ordered_parents[]`、`combo_test_cmd` | `candidate_sha`、`tree_sha`、`candidate_bundle_sha256`、`diff_object_sha256`、`diff_complete`、`test_digest`、`exit_code`、`log_object_sha256`、`passed` | **更新任何 Git ref** |
| `integrate_graph` | `candidate_sha`、`candidate_bundle_sha256`、`expected_target_sha`、`combo_test_cmd`、`upstream_receipts[]` | `candidate_sha`、`passed`、`exit_code`、`test_digest`、`log_object_sha256` | 重新生成候选；更新 ref |

- **身份组合按 `job_kind` 判定**，与 §5.2 的 `CHECK` 一致。「图身份与发布键恰有其一」只适用于 `build_candidate`：

  | `job_kind` | 图字段 | `task_publish_key` | 说明 |
  | --- | --- | --- | --- |
  | `node_verify` | 图节点必填，无图任务为 `null` | 恒为 `null` | 无图任务两者都为 `null` 是合法的，身份由 `task_id`、`attempt_id`、`task_rev`、`manifest_digest` 确定 |
  | `compose_baseline`、`integrate_graph` | 必填 | 恒为 `null` | 只属于图 |
  | `build_candidate` | 与发布键**恰有其一** | 与图字段**恰有其一** | 无图时另须填 `task_id`；两者都空或都填均为 `INVALID_MESSAGE` |

- `self_verify_grant` 携带 §2.3 列出的全部绑定字段。`verifier_host_id` 与任一上游执行主机相同时必填，否则必须省略。
- 无图任务没有 `integrate_graph`；其组合测试在 `build_candidate` 内、对最终候选执行。构造主机须独立于执行主机，否则按 §2.3 处理。
- `build_candidate` 与 `integrate_graph` 的 `input` 另含 `integration_gen`，回执据此匹配发布。
- **`compose_baseline` 没有 `passed`、`exit_code` 与日志**，结论只看 `outcome`：

  | `outcome` | 必须非空 | 必须为 `null` | 图的去向 |
  | --- | --- | --- | --- |
  | `composed` | `composed_commit`、`tree_sha`、`composed_bundle_sha256` | 冲突清单、`failure_code` | 冻结 `BaselineManifest`，继续派发 |
  | `merge_conflict` | `conflict_manifest_sha256`（冲突路径与各父提交） | 合成结果、`failure_code` | 转 `GRAPH_STATE_CONFLICT`，等待用户 |
  | `failed` | `failure_code`（如 `multiple_merge_bases`、`object_unavailable`、`tool_error`） | 合成结果、冲突清单 | 转 `GRAPH_STATE_PAUSED` 并显示原因，不当作冲突 |

- `object_reads[] = {name, kind, sha256}`，只列摘要已知的输入；`upload_slots[]` 见 §4.4。
- `evidence` / `exit_evidence` 取值 `never_started`、`stopped`、`indeterminate`。无法核验全部后代时必须用 `indeterminate`。
- `result_digest = SHA256("wovra/job-result/v2\0" || RFC 8785 规范 JSON(result))`。

### 4.3 Home 侧状态机

```text
queued → assigned ─ claim 确认 → claimed ─ 首报接纳 → reported ─ 退出已证实 → settled
             │                      │                    └─ 退出未证实 → stop_pending(已有回执)
             │                      └─ 到期 / 取消 / 换代 / 断线 / Home 重启 → stop_pending
             ├─ 到期 / 取消 / 换代 / 断线 / Home 重启 ─────────────────────→ stop_pending
             └─ release(never_started | stopped) → released

stop_pending ─ release(never_started | stopped) | 人工隔离确认 ─→ 有回执 → settled
                                                    └→ 无回执 → released → queued（job_gen + 1）
stop_pending ─ release(indeterminate) ─→ 留在 stop_pending
stop_pending ─ 迟到的首报、续期、claim ─→ 拒绝，状态与证据都不变
```

1. 到期判断只用同一 `home_epoch` 的单调时钟，边界为 `now_mono < expires_at_mono`；等于即过期。
2. **封死指派与写入停机待证记录在同一事务。** 以下现有路径都会直接删行或清空指派，必须全部改为转入 `stop_pending`：任务离开 `Verifying`（`store/home.rs:616-630`，`confirm_isolation_tx` 内有同样代码）、Tick 超时或断线（`net/server.rs:1706-1721`）、Home 启动恢复（`:2581-2599`）、验证机断线（`release_verifier_assignments`）、派发前清理（`:2694-2701`）。
3. 收到已提交的相同 `result_digest` 时补发 `replayed=true`；摘要不同返回 `ID_REUSED`。
4. 作业实例从 `assigned` 到 `released` / `settled` 只占一个物理槽位；对应的 `Verifying` 任务不重复计数。
5. Home 重启在同一 `Restarted` 事务内把旧代 `assigned` / `claimed` 作业转为 `stop_pending`，还原槽位与路径锁，之后才允许派发。
6. **证据与结论不得矛盾。** 本表只适用于通过 `check_job_authority` 的首报；未通过的首报一律按 §4.5 拒绝。「成功结论」指 `compose_baseline` 的 `composed` / `merge_conflict`，以及其余三类作业的 `passed = true`：

   | 首报内容 | 处理 |
   | --- | --- |
   | `never_started` 且带任何结果 | 拒绝，`INVALID_MESSAGE`；没有开工就不可能有结果 |
   | 成功结论且 `indeterminate` | 不写回执，返回 `STOP_UNPROVEN`；继续占槽。租约有效期内可用相同摘要与 `stopped` 重报；到期后重报按迟报拒绝，只能由 `release` 交回证据 |
   | 失败结论（`passed = false` 或 `outcome = failed`）且 `indeterminate` | 接纳失败结论并写回执，但进入 `stop_pending`，槽位与路径锁不释放 |
   | 任一结论且 `stopped` | 正常进入 `reported → settled` |

   四类作业都必须取得 `stopped` 或操作者隔离确认，才能进入 `settled`；**失败作业结算只说明它已结束，不代表通过**，凡需要通过结论之处一律查回执的 `outcome`。

   任务的业务推进（离开 `VERIFYING`、触发集成或发布）以 `settled` 为准，不以 `reported` 为准。

### 4.4 作业授权与对象闭包

**同一事务条件。** 首报、续期、claim 以及作业对象的每一次访问，都在单个 `BEGIN IMMEDIATE` 事务内执行同一个核验函数 `check_job_authority`：

1. mTLS 设备有效、未撤权、有 `Execute` 角色与会话授权，且等于 `verifier_device_id`。
2. `home_id`、`home_epoch`、`job_id`、`job_gen`、`assignment_id`、`policy_generation`、`input_digest` 与当前行一致；`state` 为 `claimed`（claim 自身要求 `assigned`）。
3. `node_verify`：任务仍为 `TaskState::Verifying`，且 `task.rev == task_rev`、`attempt_id` 与 `manifest_digest` 相符。图作业：`graph_version` 仍为当前版本，且图未取消。无图 `build_candidate`：`task_publish_key` 有效且候选代次未变。
4. 严格 `now_mono < expires_at_mono`。不满足时返回 `ASSIGNMENT_STALE`，同事务转入停机待证，并发送定向 `verification_job_cancel`；迟到的续期不能复活指派。

首报另须满足 §4.3 #6，并**按 `job_kind` 检查证据**；不适用的字段不得要求，也不得出现：

| `job_kind` | 接纳成功结论的证据 | 不适用 |
| --- | --- | --- |
| `node_verify` | `passed = true`、`exit_code = 0`；`result_commit` 非空且等于清单中的提交；`log_object_sha256` 已提交；`tree_sha`、模板与基线相符（保留 `store/home.rs:1230-1346` 的全部非空检查） | 候选包、Diff |
| `compose_baseline` | `composed`：合成提交、树与 `composed_bundle` 已提交，且父提交顺序等于 `ordered_parents`；`merge_conflict`：`conflict_manifest` 已提交 | `passed`、`exit_code`、`result_commit`、`log_object_sha256` |
| `build_candidate` | `passed = true`、`exit_code = 0`；`candidate_bundle` 含且恰以 `candidate_sha` 为头；`integration_diff`、`verify_log` 已提交；`diff_complete` 如实填写（为假可入账，但不能发布） | `result_commit` |
| `integrate_graph` | `passed = true`、`exit_code = 0`；`candidate_sha` 等于输入中的冻结候选；`verify_log` 已提交；`test_digest` 可重算 | `result_commit`、新候选包、新 Diff |

首报引用的产物必须已提交并绑定到本指派的上传槽。`passed = false` 时仍须有退出码与日志；`failed` 的合成须有 `failure_code`。

**五类凭证互不通用。** 凭证是 Home 的数据库状态，不是可转发的令牌：

| 类别 | 持有者与有效条件 | 可读闭包（具名边，见 §5.6） | 可写 |
| --- | --- | --- | --- |
| (a) 执行尝试 | 活跃 `LeaseRef(attempt, epoch, fence)` 的 Runner 设备；租约未到期 | 本任务 `M3TaskPayloadV2` 及其 `baseline_manifest`、`root_bundle`、`input_objects`、检查点 | 槽：`artifact_manifest`、`artifact_bundle`、`snapshot_manifest`、`snapshot_entry`、`checkpoint`、`exec_log`、`effect_diff`、`effect_params` |
| (b) 内部作业 | `check_job_authority` 通过的验证机 | 本作业 `VerificationJobInput` 及其具名边 | 槽：`verify_log`、`candidate_bundle`、`integration_diff`、`composed_bundle`，`conflict_manifest`，按 `job_kind` 限定 |
| (c) 发布者 | 冻结的发布设备；`PublishAuthorization` 已消费、`outcome` 为空、`send_gen` 相符 | 仅 `candidate_bundle` | 无 |
| (d) 审阅读取 | 有会话授权的客户端设备；审批与计划另需 `Approve` 角色 | 指定审批、计划或任务具名引用的 Diff、测试日志、计划全文、请求参数、产物 | 无 |
| (e) feed 外置正文 | 收到该快照或批次的客户端设备；`feed_object_grant` 与 `(device_id, feed, snapshot_id 或批次区间, generation, projection_digest)` 全部一致，`now_mono < expires_at_mono`，且该设备**当前**仍有此 feed 的授权 | 仅该许可在 `feed_object_ref` 中列出的 `snapshot_event`、`snapshot_block` | 无 |

`node_verify` 只读产物与基线；`build_candidate` 才有完整仓与上游写集闭包；`integrate_graph` 只读已冻结候选。请求的摘要不在对应闭包内时返回统一的 `PERMISSION_DENIED`，不区分「不存在」与「无权」。

**feed 外置正文许可。** Home 生成含外置正文的快照页或 `CompactedBatch` 时，在同一事务内写入对象、`feed_object_grant` 与逐条 `feed_object_ref`。

- 快照许可的 `grant_id` 等于 `snapshot_id`，有效期与快照相同；批次许可另取新 ID，绑定 `(feed, generation, from_seq, to_seq)`，有效期 300 秒。
- `projection_digest` 覆盖协商特性集、会话授权范围与 `policy_generation`。任一变化、`home_epoch` 变化、换代、撤权或 feed 退订都使许可立即失效；每个 1 MiB 分段都重新核验。
- 不匹配统一返回 `PERMISSION_DENIED`；仅过期或换代返回 `SNAPSHOT_EXPIRED`，客户端重取整批。
- 许可只放行外置正文本身。正文里引用的 Diff、日志或计划**不随之放行**，仍须按 (d) 单独授权。
- 用例：同一对象由另一设备、另一 feed、旧 `generation`、旧投影、过期许可或未列入许可的摘要读取，均被拒；超限尾块与超限事件可由正确许可完整读回。

**输出用上传槽。** 日志、包和 Diff 的摘要在完成前未知，因此不能预先按摘要授权。签发租约时 Home 预分配有限的槽：

```text
upload_slot = (slot_id, holder = attempt_id | assignment_id, slot_kind, ordinal, max_bytes, expires_at_mono)
```

- 槽只属于一个尝试或指派；同类多件用 `ordinal` 区分，数量与字节上限在签发时固定（`snapshot_entry` 至多 4096 个且合计受限）。`expires_at_mono` 随租约续期一同更新，永不晚于租约。
- 流程：分块上传（每块至多 1 MiB，带偏移与块摘要）→ 断点查询 → 提交。提交时 Home **对暂存的完整字节自行计算 SHA-256**，与声明值比对，并校验大小与种类；文件先 `fsync` 并放入对象库，再在事务内登记 `object`、`object_kind` 与槽摘要。事务失败留下的文件由 GC 回收。
- 每个分块、断点查询和最终提交都重新执行 (a) 或 (b) 的核验。到期后已传部分作废，不能提交。
- **槽种类与 `ObjectKind` 的唯一对应**，其他组合拒绝提交：

  | 持有者 | 槽种类 → `ObjectKind` |
  | --- | --- |
  | 执行尝试 | `artifact_manifest`、`checkpoint`、`effect_diff`、`effect_params` → 同名；`artifact_bundle`、`snapshot_entry`、`exec_log` → `raw_blob`；`snapshot_manifest` → `restricted_snapshot_manifest` |
  | `node_verify` | `verify_log` → 同名 |
  | `compose_baseline` | `composed_bundle`、`conflict_manifest` → 同名 |
  | `build_candidate` | `candidate_bundle`、`integration_diff`、`verify_log` → 同名 |
  | `integrate_graph` | `verify_log` → 同名 |

- 首报与 `Complete` 只能引用本持有者已提交的槽，且种类与摘要一致；接纳时把槽标为 `bound`。引用其他会话、其他指派或未提交的摘要一律拒绝。

| HTTP | 用途 |
| --- | --- |
| `HEAD` / `GET /v2/objects/<sha256>` | 读取；头部携带凭证类别与标识，支持 1 MiB 分段，**每段重新核验** |
| `HEAD` / `PUT /v2/slots/<slot_id>` | 断点查询 / 分块上传 |
| `POST /v2/slots/<slot_id>/commit` | 最终提交 |

**关闭会话级旁路。** 现有 `/v1/objects/<sha256>` 只凭会话与角色放行（`net/server.rs:5463-5568`）：`PUT` 停用；Runner 设备的 `HEAD` / `GET` 停用；客户端的 `HEAD` / `GET` 在 iOS 切换前保留，但内部改按 (d) 判定，仅凭 `object_session_ref` 不再足够。`read_object_for_session`（`:1371`）同样处理。

**归属缺失失败关闭。** 删除把未知归属当作 `"main"` 的回落（`net/server.rs:912`、`:6297` 及同类写法）：先查热状态，再从 `HomeDb` 冷加载，仍找不到就从列表中剔除并记审计，单条查询返回 `PERMISSION_DENIED`。

### 4.5 停机证明、重启与统一复工门禁

**开工前确认。** 租约可能延迟到达，因此收到 `Lease` 或 `verification_job_lease` 不等于可以开工。Runner 先记录本机单调时钟 `echo`，发送 `Claimed` 或 `verification_job_claim`，收到首个有效 ACK 且本机时钟仍小于 `echo + ttl_ms` 后，先持久化运行记录，再启动进程。ACK 迟到就不开工，回 `never_started`。断线重连后若停机线已过，也不得继续。

**证据只收紧结论，不放宽。** `never_started` 与 `indeterminate` 都不能让任务或作业直接变为已结算。全部后代未证实退出时，持续保留：物理 Runner 槽位、路径锁、`UnprovenStop` 记录。`core/home/tx.rs:210-220` 把 `Waited` / `Completed` 自动当成已停，须改为读取 `exit_evidence`。已有 `Started`、续期或结果的实例再报 `never_started`，视为矛盾，按 `indeterminate` 处理并记审计。

**迟到消息的唯一规则。** 指派已封死、到期、换代，或 `home_epoch` 不是当前代时，消息按下表处理，**都不推进业务状态**：

| 消息 | 匹配条件 | 效果 |
| --- | --- | --- |
| `verification_job_release`；尝试侧对应消息是 `AttemptReport` | 认证设备等于停机记录中的原设备，且 `(assignment_id, job_gen)` 或 `(attempt, fence)` 与该记录一致 | **唯一能更新停机证据的 Runner 消息。** `never_started` / `stopped` 释放该实例自己的槽位与锁；`indeterminate` 只留档；不触碰已签发的新指派 |
| 已有回执的重发：`verification_job_report`、`Complete` | `(assignment_id, 认证设备, 完整 result_digest)` 与已存回执全部相同；`Complete` 用 `(attempt, device, manifest)` | 只补发 `replayed = true` 的 ACK；**帧内 `exit_evidence` 忽略**，不改变停机记录 |
| 没有回执的迟到 `verification_job_report`、`Complete`、`Wait`、续期、claim | — | 返回 `ASSIGNMENT_STALE` / `STALE_LEASE`。**结果与其中的退出证据都不采信**，不写回执，不改 `verification_job_stop`、`unproven`、槽位或路径锁；只记审计 |

- Runner 收到 `ASSIGNMENT_STALE` 后，丢弃该结果，核验后代并另发 `verification_job_release`（尝试侧发 `AttemptReport`）。迟报声称 `stopped` 也不能代替这一步：迟报与停机记录没有绑定关系，采信它就等于让已封死的授权继续产生效果。
- Runner 侧始终收不到或拿不到证据时，只有操作者隔离确认可以解除，证据记为 `operator_isolated`。
- 数据库触发器同样把守：存在未解除的停机记录时，作业不能转为 `settled` / `released` / `queued`，对应的 `runner_slot` 与 `path_lock` 行不能删除；停机记录只能经 `release` 或 `operator` 解除，解除后不可改写。

**崩溃与重启用例（M4 必须自动化）：**

| 步骤 | 操作 | 必须成立 |
| --- | --- | --- |
| 1 | 作业 `claimed`，Runner 跑完但首报未送达；Home 被强杀后重启，`home_epoch + 1` | 作业为 `stop_pending`，证据 `indeterminate`，槽位与路径锁都在 |
| 2 | Runner 重连，补发旧代首报：`passed = true`、`exit_evidence = stopped`，Home 无回执 | 返回 `ASSIGNMENT_STALE`；无回执；**停机记录、槽位与路径锁逐字段不变**；不重派；任务状态不变 |
| 3 | 其他设备，或 `job_gen` 不符，发送 `release(stopped)` | 拒绝，状态不变 |
| 4 | 原设备发送匹配的 `release(indeterminate)` | 仍为 `stop_pending`，槽位与锁不释放 |
| 5 | 原设备发送匹配的 `release(stopped)`；再重发一次 | 首次释放槽位与锁，`job_gen + 1` 重新排队；重发幂等 |
| 6 | 对照：首报已写回执、ACK 丢失后 Home 重启，Runner 以相同摘要重发 | `replayed = true`；停机记录不因重发改变 |

`Complete` 与 `AttemptReport` 按同一组步骤各测一遍，`compose_baseline` 的三种 `outcome` 也须覆盖第 2 步。

证据更新只允许 `indeterminate → stopped | never_started | operator_isolated`；已证实的结论不能改写。

**统一复工门禁 `resume_gate`。** 任何会产生新租约或新指派的路径都在签发事务内调用它，没有例外：首次派发、`requeue`、`Decide` 批准后续跑、`Resume`、`ResolveTask(RETRY)`、`retry_safe` 自动重试、`never_started` 后重排、输入到达后续跑、输入转交、内部作业重派、图节点调度。逐项检查：

| # | 条件 | 不满足时的可见等待 |
| --- | --- | --- |
| 1 | 该任务的 `unproven` 为空，旧代理流已关闭 | `STOP_UNPROVEN` |
| 2 | 费用、写入与外部作用均可裁决 | `COST_UNKNOWN` 或 `RECONCILING` |
| 3 | `graph_version` 为当前版本，依赖摘要未变，图未取消 | 不再派发 |
| 4 | 路径锁可取得，**比较时排除自身已持有的锁** | `PATH_LOCK` |
| 5 | Runner 物理槽位有余量，且未超过图并发上限；`stop_pending` 与 `quarantined` 都计入占用 | `RUNNER_SLOT` |
| 6 | 预算足够并完成预占 | `BUDGET` |
| 7 | 设备、会话、策略代次与审批未撤销 | 不再派发 |

`lifecycle.rs:39-62` 的 `retry_safe` 与 `never_started` 分支目前不检查第 1 项，须一并改走门禁。`ResolveTask(CONFIRM_STOPPED)` 与人工隔离确认只满足第 1 项，其余照常检查；操作者身份与证据写入审计。

### 4.6 唯一发布路径

图与无图单任务共用一条路径，任何其他入口都不得更新权威仓库的 `refs/heads/*`。

**关闭现有旁路：**

| 入口 | 现状 | 处置 |
| --- | --- | --- |
| CLI `task merge`（`cli/main.rs:820`、`:1310-1400`） | 凭 `succeeded` / `verified` 直接写 ref；仓库、分支与预期提交均由命令行自选；`restricted_snapshot` 到发布时才生成候选 | **移除执行体**，命令只返回 `ERR_PUBLISH_PATH_REMOVED` 与新用法。替代命令 `publish list / show / decide` 仅调用 `core.effect.*` |
| 桌面 `m3.task.merge`（`wovrad/m3_rpc.rs:293`、`desktop/src/main/ipc.ts:395`） | 本机直接 CAS | 停用，返回 `UNSUPPORTED`；界面改为打开发布审批 |
| 本地 `m1.graph.integrate`（`m1/integrate.rs`） | 自行审批并写 ref | M4 切换时停用，随 `wovra-m1` 移除 |
| 旧管理 HTTP | 没有直接写 ref 的端点，但 `/v1/admin/tasks`、`/v1/admin/tasks/<id>/payload` 与 `/v1/objects` 合起来足以在 Home 之外自行发布 | `payload` 端点停用，`/v1/objects` 按 §4.4 收紧；不新增任何 `merge` / `publish` 管理端点，未知路径保持 404 |
| 旧作用分支（`core/home/effects.rs:89-99`） | `Consumed && proven_absent` 时可复用已消费的许可 | V2 删除该分支：许可只消费一次；证实未发生后须重新审批。旧 `EffectRequest` 不接受发布类请求，旧 `Decide` 不能批准 V2 作用 |
| 库函数 `safe_cas_publish_bundle` / `safe_cas_publish_restricted_snapshot`（`runner/handoff.rs`） | 公开；前者还允许发布分支等于目标分支 | 前者改为发布执行器私有，只接受已消费的授权，并禁止两者相同；后者拆出候选构造部分供 `build_candidate` 使用，**写 ref 的部分删除** |

- 旧 `m3_verify_receipt`、旧 `Approval` 与 M3 `verified` 标记**一律不能换取发布授权**。旧任务要发布，须按新契约重新提交并验证。
- `task_id` 出现在任何 `graph_node`（含 `reused_from_task_id`）中的任务**不得单独发布**：准入事务、消费事务与数据库触发器都检查。
- **发布主体不可改写。** `task_publish` 只服务无图任务，**没有 `graph_id` / `graph_version` 列**；其 `task_publish_key`、`task_id`、`repo_id`、`publisher_device_id`、`target_branch` 由 `BEFORE UPDATE` 触发器锁定，不能把已有行改指图任务。图主体由 `(graph_id, graph_version)` 表示，冻结在 `publish_authorization.subject_id / subject_version`；该行除 `outcome`、`receipt_json` 外全部不可改，`graph_plan` 的主键与摘要、`task_graph.graph_id` 同样锁定。`task_graph.graph_version` 只在重规划时递增，旧授权不随之迁移。
- CI 增加静态检查：除发布执行器外，非测试代码不得以 `refs/heads/` 为目标调用 `update-ref`。

**冻结内容**（图与无图相同，缺一不可）：

| 时点 | 字段 |
| --- | --- |
| 准入 | `repo_id`、`authoritative_publisher_device_id`、`target_branch`、`expected_target_sha`、`graph_id + graph_version` 或 `task_publish_key` |
| 候选完成 | `integration_gen`、`candidate_kind`、`candidate_sha`、`candidate_bundle_sha256`、`diff_object_sha256`、`diff_complete`、`test_digest`、`test_log_object_sha256`、`verification_trust`、`new_ref` |
| 审批生成 | `policy_generation`、`expires_at_ms`，并对以上全部字段计算 `binding_digest` |

客户端与命令行都不能指定或覆盖这些值。目标分支前移后须以新的 `expected_target_sha` 和 `integration_gen + 1` 重新构造、测试并审批。

**可发布条件。** 审批单只能在下列条件全部成立时生成，消费时在同一事务内**从当前行重新核对**，不沿用审批时的结论：

| 主体 | 当前状态 | 必须匹配的已结算、已通过回执 |
| --- | --- | --- |
| 无图任务 | `task.state = SUCCEEDED`；`task_publish.integration_gen` 等于待发布代次；`task_id` 不在任何 `graph_node` 中 | ① 使该任务成功的 `node_verify` 回执，`(task_id, attempt_id, manifest_digest)` 等于候选的来源产物；② `build_candidate` 回执，`(task_publish_key, integration_gen, candidate_sha)` 全部相同 |
| 图 | `task_graph.graph_version` 为当前版本，状态为 `AWAITING_PUBLISH_APPROVAL`；该版本全部必需节点已接受；`integration_gen` 相同 | ① `build_candidate` 回执，`(graph_id, graph_version, integration_gen, candidate_sha)` 相同；② 同一组身份的 `integrate_graph` 回执 |

- 「已通过」指回执 `outcome = 'passed'` 且作业 `state = 'settled'`。**`settled` 本身不够**：失败作业同样会结算。旧代次、其他候选或其他图版本的通过回执不能替代。
- 发布的 `verification_trust` 不得高于任一匹配回执；图主体还不得高于 `task_graph.trust`。
- 回执入库后不可改写，不能把 `failed` 改成 `passed`。`publish_authorization_ready` 触发器对上述可由 SQL 表达的部分再查一次；「全部必需节点已接受」与来源产物比对由事务代码执行。

**事务顺序：**

1. **审批**：`DecideV2(APPROVE)` 核对 `binding_digest` 等全部字段，只把作用推进到 `AUTHORIZED`；`send_gen` 仍为 `NULL`。
2. **消费**：单个 `BEGIN IMMEDIATE` 内重查**上表全部可发布条件**（无图任务须再次确认不属于任何图）、审批为 `APPROVED` 且未过期、审批人仍有权、策略代次与图版本未变、未取消、从冻结行重算的 `binding_digest` 相同、`diff_complete = true`、Diff / 日志 / 候选包均存在且摘要正确、信任规则（§2.3）、停机与费用无未决项、发布设备有效。随后审批置 `CONSUMED`，写入 `publish_authorization`，作用置 `SENDING`，并取得 `send_gen = last_send_gen + 1`。**提交之后**才发出 `PublishAuthorization`。
3. **执行**：发布者核对授权与本机仓库身份，下载 `candidate_bundle`，确认其中提交**恰为** `candidate_sha` 且是预期目标的后代；先把 `publish_intent` 落盘，再执行唯一一次原子事务：

   ```text
   git update-ref --stdin
   start
   verify refs/heads/<target_branch> <expected_target_sha>
   create refs/heads/wovra/<id> <candidate_sha>
   prepare
   commit
   ```

   发布者**不合并、不变基、不生成新提交、不套用补丁**；候选不可用就报错，绝不现场重建。
4. **回执**：`PublishReceipt` 按 `(effect_id, send_gen, binding_digest)` 与认证设备匹配，重复提交幂等。
5. **失联**：依次核对 `refs/heads/wovra/<id>`、`candidate_sha` 与 `publish_intent`。新 ref 指向候选即为已提交，即使目标分支随后前移；确认未创建且目标已移动为 `TARGET_MOVED`；无法核对则冻结为 `UNKNOWN`，不重发。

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
  host_fingerprint TEXT NOT NULL, binding_gen INTEGER NOT NULL CHECK (binding_gen >= 1), bound_at_ms INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX device_host_fp ON device_host (host_fingerprint);
CREATE TABLE home_role (id INTEGER PRIMARY KEY CHECK (id = 1), role TEXT NOT NULL CHECK (role IN ('standalone_home_service', 'embedded_home')),
  binding_id TEXT NOT NULL, role_gen INTEGER NOT NULL);
CREATE TABLE feed_projection (device_id TEXT NOT NULL, feed TEXT NOT NULL, feature_digest BLOB NOT NULL,
  PRIMARY KEY (device_id, feed)) WITHOUT ROWID;

CREATE TABLE task_graph (graph_id TEXT PRIMARY KEY, session TEXT NOT NULL, graph_version INTEGER NOT NULL,
  buddy_id TEXT NOT NULL, project_id TEXT NOT NULL, rev INTEGER NOT NULL, state INTEGER NOT NULL, parent_budget_id TEXT NOT NULL, repo_id TEXT NOT NULL,
  publisher_device_id TEXT NOT NULL, target_branch TEXT NOT NULL, expected_target_sha TEXT NOT NULL,
  integration_gen INTEGER CHECK (integration_gen >= 1), trust INTEGER NOT NULL DEFAULT 0, body TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX task_graph_session ON task_graph (session, state);
CREATE TABLE graph_plan (graph_id TEXT NOT NULL REFERENCES task_graph(graph_id), graph_version INTEGER NOT NULL,
  plan_digest BLOB NOT NULL, plan_object TEXT NOT NULL, created_at_ms INTEGER NOT NULL,
  PRIMARY KEY (graph_id, graph_version)) WITHOUT ROWID;
CREATE TABLE graph_node (graph_id TEXT NOT NULL, graph_version INTEGER NOT NULL, node_id TEXT NOT NULL,
  execution_generation INTEGER NOT NULL CHECK (execution_generation >= 1), is_current INTEGER NOT NULL CHECK (is_current IN (0, 1)),
  task_id TEXT UNIQUE REFERENCES task(id), reused_from_task_id TEXT REFERENCES task(id), node_spec_digest BLOB NOT NULL,
  upstream_digest BLOB NOT NULL, effective_policy_digest BLOB NOT NULL, trust INTEGER NOT NULL DEFAULT 0, body TEXT NOT NULL,
  PRIMARY KEY (graph_id, graph_version, node_id, execution_generation),
  CHECK (task_id IS NULL OR reused_from_task_id IS NULL),
  FOREIGN KEY (graph_id, graph_version) REFERENCES graph_plan(graph_id, graph_version)) WITHOUT ROWID;
CREATE UNIQUE INDEX graph_node_current ON graph_node (graph_id, graph_version, node_id) WHERE is_current = 1;
CREATE INDEX graph_node_reuse ON graph_node (reused_from_task_id);
CREATE TABLE plan_approval (graph_id TEXT NOT NULL, graph_version INTEGER NOT NULL, plan_digest BLOB NOT NULL,
  policy_generation INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, state INTEGER NOT NULL, decided_by TEXT,
  PRIMARY KEY (graph_id, graph_version)) WITHOUT ROWID;

CREATE TABLE task_publish (task_publish_key TEXT PRIMARY KEY CHECK (task_publish_key <> ''), task_id TEXT NOT NULL UNIQUE REFERENCES task(id),
  repo_id TEXT NOT NULL, publisher_device_id TEXT NOT NULL, target_branch TEXT NOT NULL, expected_target_sha TEXT NOT NULL,
  integration_gen INTEGER CHECK (integration_gen >= 1)) WITHOUT ROWID;
CREATE TRIGGER task_publish_identity BEFORE UPDATE OF task_publish_key, task_id, repo_id, publisher_device_id, target_branch ON task_publish
  BEGIN SELECT RAISE(ABORT, 'task_publish identity cannot change'); END;
CREATE TRIGGER task_graph_identity BEFORE UPDATE OF graph_id ON task_graph
  BEGIN SELECT RAISE(ABORT, 'graph identity cannot change'); END;
CREATE TRIGGER task_graph_version_forward BEFORE UPDATE OF graph_version ON task_graph WHEN NEW.graph_version < OLD.graph_version
  BEGIN SELECT RAISE(ABORT, 'graph version cannot go back'); END;
CREATE TRIGGER graph_plan_identity BEFORE UPDATE ON graph_plan
  BEGIN SELECT RAISE(ABORT, 'graph plan cannot change'); END;
CREATE TRIGGER task_publish_not_graph BEFORE INSERT ON task_publish
  WHEN EXISTS (SELECT 1 FROM graph_node WHERE task_id = NEW.task_id OR reused_from_task_id = NEW.task_id)
  BEGIN SELECT RAISE(ABORT, 'graph task cannot publish alone'); END;
CREATE TRIGGER graph_node_not_standalone BEFORE INSERT ON graph_node
  WHEN EXISTS (SELECT 1 FROM task_publish WHERE task_id IN (NEW.task_id, NEW.reused_from_task_id))
  BEGIN SELECT RAISE(ABORT, 'standalone task cannot join a graph'); END;
CREATE TRIGGER graph_node_not_standalone_upd BEFORE UPDATE OF task_id, reused_from_task_id ON graph_node
  WHEN EXISTS (SELECT 1 FROM task_publish WHERE task_id IN (NEW.task_id, NEW.reused_from_task_id))
  BEGIN SELECT RAISE(ABORT, 'standalone task cannot join a graph'); END;

CREATE TABLE path_lock (holder_kind TEXT NOT NULL CHECK (holder_kind IN ('task', 'job')), holder_id TEXT NOT NULL,
  repo_id TEXT NOT NULL, path TEXT NOT NULL, PRIMARY KEY (holder_kind, holder_id, repo_id, path)) WITHOUT ROWID;
CREATE INDEX path_lock_path ON path_lock (repo_id, path);
CREATE TABLE runner_slot (instance_kind TEXT NOT NULL CHECK (instance_kind IN ('attempt', 'job')),
  instance_id TEXT NOT NULL, runner_device_id TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('active', 'stop_pending', 'quarantined')),
  since_ms INTEGER NOT NULL, PRIMARY KEY (instance_kind, instance_id)) WITHOUT ROWID;
CREATE INDEX runner_slot_runner ON runner_slot (runner_device_id);

CREATE TABLE verification_job (job_id TEXT PRIMARY KEY,
  job_kind TEXT NOT NULL CHECK (job_kind IN ('node_verify', 'compose_baseline', 'build_candidate', 'integrate_graph')),
  job_gen INTEGER NOT NULL CHECK (job_gen >= 1),
  state TEXT NOT NULL CHECK (state IN ('queued', 'assigned', 'claimed', 'reported', 'stop_pending', 'released', 'settled')),
  graph_id TEXT CHECK (graph_id <> ''), graph_version INTEGER, node_id TEXT CHECK (node_id <> ''),
  task_publish_key TEXT REFERENCES task_publish(task_publish_key), task_id TEXT REFERENCES task(id),
  attempt_id TEXT CHECK (attempt_id <> ''), task_rev INTEGER, manifest_digest TEXT, integration_gen INTEGER CHECK (integration_gen >= 1),
  input_digest BLOB NOT NULL, input_object TEXT NOT NULL, policy_generation INTEGER NOT NULL,
  assignment_id TEXT UNIQUE CHECK (assignment_id <> ''), verifier_device_id TEXT CHECK (verifier_device_id <> ''),
  home_epoch INTEGER, expires_at_mono INTEGER, workdir_nonce TEXT UNIQUE,
  CHECK ((graph_id IS NULL) = (graph_version IS NULL)),
  CHECK ((job_kind IN ('build_candidate', 'integrate_graph')) = (integration_gen IS NOT NULL)),
  -- 图身份与发布键「恰有其一」只约束 build_candidate；无图 node_verify 两者都为空
  CHECK (job_kind <> 'node_verify' OR (task_id IS NOT NULL AND attempt_id IS NOT NULL AND task_rev IS NOT NULL
    AND manifest_digest IS NOT NULL AND task_publish_key IS NULL)),
  CHECK (job_kind NOT IN ('compose_baseline', 'integrate_graph') OR (graph_id IS NOT NULL AND task_publish_key IS NULL)),
  CHECK (job_kind <> 'build_candidate' OR ((graph_id IS NULL) <> (task_publish_key IS NULL)
    AND (task_publish_key IS NULL OR task_id IS NOT NULL))),
  CHECK (state NOT IN ('assigned', 'claimed') OR (assignment_id IS NOT NULL AND verifier_device_id IS NOT NULL
    AND home_epoch IS NOT NULL AND expires_at_mono IS NOT NULL AND workdir_nonce IS NOT NULL)),
  CHECK (state <> 'queued' OR (assignment_id IS NULL AND verifier_device_id IS NULL))) WITHOUT ROWID;
CREATE INDEX verification_job_state ON verification_job (state, verifier_device_id);
CREATE TABLE verification_job_stop (assignment_id TEXT PRIMARY KEY CHECK (assignment_id <> ''), job_id TEXT NOT NULL, job_gen INTEGER NOT NULL,
  verifier_device_id TEXT NOT NULL CHECK (verifier_device_id <> ''), home_epoch INTEGER, cause TEXT NOT NULL,
  evidence TEXT NOT NULL DEFAULT 'indeterminate' CHECK (evidence IN ('never_started', 'stopped', 'indeterminate', 'operator_isolated')),
  sealed_at_ms INTEGER NOT NULL, resolved_at_ms INTEGER, resolved_via TEXT CHECK (resolved_via IN ('release', 'operator')),
  CHECK ((evidence = 'indeterminate') = (resolved_at_ms IS NULL)), CHECK ((resolved_at_ms IS NULL) = (resolved_via IS NULL)),
  CHECK (resolved_via IS NULL OR (resolved_via = 'operator') = (evidence = 'operator_isolated'))) WITHOUT ROWID;
CREATE TRIGGER job_stop_final BEFORE UPDATE ON verification_job_stop WHEN OLD.resolved_at_ms IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'resolved stop record cannot change'); END;
CREATE TRIGGER job_needs_stop BEFORE UPDATE OF state ON verification_job WHEN NEW.state IN ('settled', 'released', 'queued')
    AND EXISTS (SELECT 1 FROM verification_job_stop s WHERE s.assignment_id = OLD.assignment_id AND s.resolved_at_ms IS NULL)
  BEGIN SELECT RAISE(ABORT, 'job cannot settle: stop unproven'); END;
CREATE TRIGGER slot_needs_stop BEFORE DELETE ON runner_slot WHEN OLD.instance_kind = 'job'
    AND EXISTS (SELECT 1 FROM verification_job_stop s WHERE s.assignment_id = OLD.instance_id AND s.resolved_at_ms IS NULL)
  BEGIN SELECT RAISE(ABORT, 'slot cannot be freed: stop unproven'); END;
-- path_lock.holder_id：task 为任务 ID，job 为 job_id
CREATE TRIGGER lock_needs_stop BEFORE DELETE ON path_lock
  WHEN EXISTS (SELECT 1 FROM verification_job_stop s LEFT JOIN verification_job j ON j.job_id = s.job_id WHERE s.resolved_at_ms IS NULL
    AND ((OLD.holder_kind = 'job' AND s.job_id = OLD.holder_id) OR (OLD.holder_kind = 'task' AND j.task_id = OLD.holder_id)))
  BEGIN SELECT RAISE(ABORT, 'path lock cannot be freed: stop unproven'); END;
CREATE TABLE verification_job_receipt (assignment_id TEXT PRIMARY KEY CHECK (assignment_id <> ''), job_id TEXT NOT NULL REFERENCES verification_job(job_id),
  job_gen INTEGER NOT NULL, job_kind TEXT NOT NULL CHECK (job_kind IN ('node_verify', 'compose_baseline', 'build_candidate', 'integrate_graph')),
  outcome TEXT NOT NULL, exit_evidence TEXT NOT NULL CHECK (exit_evidence IN ('stopped', 'indeterminate')),
  graph_id TEXT, graph_version INTEGER, task_publish_key TEXT, task_id TEXT, attempt_id TEXT, manifest_digest TEXT, integration_gen INTEGER, candidate_sha TEXT,
  verifier_device_id TEXT NOT NULL, home_epoch INTEGER NOT NULL, verifier_host_id TEXT NOT NULL, upstream_hosts_json TEXT NOT NULL,
  result_digest BLOB NOT NULL, result_object TEXT NOT NULL, trust INTEGER NOT NULL CHECK (trust IN (1, 2)), committed_at_ms INTEGER NOT NULL,
  CHECK ((job_kind = 'compose_baseline' AND outcome IN ('composed', 'merge_conflict', 'failed'))
    OR (job_kind <> 'compose_baseline' AND outcome IN ('passed', 'failed'))),
  CHECK (outcome = 'failed' OR exit_evidence = 'stopped'),
  CHECK (outcome <> 'passed' OR job_kind = 'node_verify' OR (integration_gen IS NOT NULL AND candidate_sha IS NOT NULL))) WITHOUT ROWID;
CREATE INDEX job_receipt_job ON verification_job_receipt (job_id);
CREATE TRIGGER job_receipt_final BEFORE UPDATE ON verification_job_receipt
  BEGIN SELECT RAISE(ABORT, 'receipt cannot change'); END;
-- 已结算且通过的回执；发布与图推进只认本视图，不直接看 state = 'settled'
CREATE VIEW passed_receipt AS SELECT r.* FROM verification_job_receipt r JOIN verification_job j
  ON j.job_id = r.job_id AND j.job_gen = r.job_gen AND j.assignment_id = r.assignment_id WHERE j.state = 'settled' AND r.outcome = 'passed';
CREATE TABLE workdir_nonce (nonce TEXT PRIMARY KEY, holder_kind TEXT NOT NULL CHECK (holder_kind IN ('attempt', 'job')),
  holder_id TEXT NOT NULL, echoed_at_ms INTEGER, UNIQUE (holder_kind, holder_id)) WITHOUT ROWID;
CREATE TABLE self_verify_grant (grant_id TEXT PRIMARY KEY, assignment_id TEXT NOT NULL UNIQUE, job_kind TEXT NOT NULL,
  toolchain_digest BLOB NOT NULL, verifier_device_id TEXT NOT NULL, host_id TEXT NOT NULL REFERENCES host(host_id),
  host_binding_gen INTEGER NOT NULL, upstream_hosts_json TEXT NOT NULL, execution_nonces_json TEXT NOT NULL,
  verification_nonce TEXT NOT NULL REFERENCES workdir_nonce(nonce), policy_generation INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('issued', 'claimed', 'consumed', 'revoked')), issued_at_ms INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE object_upload_slot (slot_id TEXT PRIMARY KEY, holder_kind TEXT NOT NULL CHECK (holder_kind IN ('attempt', 'job')),
  holder_id TEXT NOT NULL CHECK (holder_id <> ''), slot_kind TEXT NOT NULL, ordinal INTEGER NOT NULL DEFAULT 0,
  max_bytes INTEGER NOT NULL CHECK (max_bytes > 0), received_bytes INTEGER NOT NULL DEFAULT 0, home_epoch INTEGER NOT NULL,
  expires_at_mono INTEGER NOT NULL, state TEXT NOT NULL CHECK (state IN ('open', 'committed', 'bound', 'revoked')), sha256 TEXT,
  UNIQUE (holder_kind, holder_id, slot_kind, ordinal), CHECK (received_bytes BETWEEN 0 AND max_bytes),
  CHECK (state NOT IN ('committed', 'bound') OR length(sha256) = 64)) WITHOUT ROWID;

CREATE TABLE budget_account (parent_budget_id TEXT PRIMARY KEY, device TEXT NOT NULL, command_id TEXT NOT NULL,
  pricing_version TEXT NOT NULL, limit_units INTEGER NOT NULL, reserved_units INTEGER NOT NULL DEFAULT 0,
  used_units INTEGER NOT NULL DEFAULT 0, UNIQUE (device, command_id),
  CHECK (limit_units >= 0 AND reserved_units >= 0 AND used_units >= 0 AND reserved_units + used_units <= limit_units)) WITHOUT ROWID;
CREATE TABLE budget_allowance (sub_allowance_id TEXT PRIMARY KEY, parent_budget_id TEXT NOT NULL REFERENCES budget_account(parent_budget_id),
  attempt_id TEXT NOT NULL CHECK (attempt_id <> ''), allowance_gen INTEGER NOT NULL CHECK (allowance_gen >= 1),
  granted_units INTEGER NOT NULL, used_units INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL CHECK (state IN ('open', 'settled', 'cost_unknown')), UNIQUE (attempt_id, allowance_gen),
  CHECK (used_units BETWEEN 0 AND granted_units)) WITHOUT ROWID;
CREATE TABLE budget_request (sub_allowance_id TEXT NOT NULL REFERENCES budget_allowance(sub_allowance_id), request_id TEXT NOT NULL,
  held_units INTEGER NOT NULL, final_units INTEGER, state TEXT NOT NULL CHECK (state IN ('held', 'settled', 'unknown')),
  CHECK ((state = 'settled') = (final_units IS NOT NULL)),
  PRIMARY KEY (sub_allowance_id, request_id)) WITHOUT ROWID;
-- 没有请求能解释的剩余额度；used_units 与已结算请求取较大者，避免漏掉没有请求行的部分用量
CREATE VIEW budget_remainder AS SELECT a.sub_allowance_id, a.attempt_id, a.allowance_gen, a.state,
    a.granted_units - max(a.used_units, coalesce(sum(CASE WHEN r.state = 'settled' THEN r.final_units END), 0))
      - coalesce(sum(CASE WHEN r.state <> 'settled' THEN r.held_units END), 0) AS remainder,
    count(CASE WHEN r.state <> 'settled' THEN 1 END) AS open_requests
  FROM budget_allowance a LEFT JOIN budget_request r USING (sub_allowance_id) GROUP BY a.sub_allowance_id;
CREATE TABLE usage_event (attempt_id TEXT NOT NULL, usage_seq INTEGER NOT NULL, usage_scope_id TEXT NOT NULL,
  is_cumulative INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (attempt_id, usage_seq)) WITHOUT ROWID;

CREATE TABLE lead_turn (turn_id TEXT PRIMARY KEY, buddy_id TEXT NOT NULL, command_id TEXT NOT NULL, task_id TEXT NOT NULL,
  state TEXT NOT NULL, tries INTEGER NOT NULL CHECK (tries BETWEEN 0 AND 2), derived_from_private_memory INTEGER NOT NULL DEFAULT 0,
  body TEXT NOT NULL) WITHOUT ROWID;
CREATE UNIQUE INDEX lead_turn_serial ON lead_turn (buddy_id) WHERE state IN ('queued', 'running');
CREATE TABLE lead_outcome (turn_id TEXT PRIMARY KEY, attempt_id TEXT NOT NULL, epoch INTEGER NOT NULL, fence INTEGER NOT NULL,
  task_rev INTEGER NOT NULL, outcome_digest BLOB NOT NULL, kind INTEGER NOT NULL, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE logical_input (task_id TEXT NOT NULL REFERENCES task(id), input_no INTEGER NOT NULL CHECK (input_no >= 1),
  logical_input_id TEXT NOT NULL CHECK (logical_input_id <> ''), command_id TEXT NOT NULL, state INTEGER NOT NULL CHECK (state BETWEEN 1 AND 9),
  carried_to_task TEXT, updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (task_id, input_no), UNIQUE (task_id, logical_input_id)) WITHOUT ROWID;
CREATE TABLE input_delivery_attempt (task_id TEXT NOT NULL, logical_input_id TEXT NOT NULL, delivery_no INTEGER NOT NULL CHECK (delivery_no >= 1),
  attempt_id TEXT, turn_id TEXT, steer_id TEXT, state INTEGER NOT NULL CHECK (state BETWEEN 1 AND 9), upstream_code INTEGER,
  updated_at_ms INTEGER NOT NULL, PRIMARY KEY (task_id, logical_input_id, delivery_no),
  FOREIGN KEY (task_id, logical_input_id) REFERENCES logical_input(task_id, logical_input_id),
  CHECK (state NOT IN (2, 3, 4, 5) OR attempt_id IS NOT NULL), CHECK (state NOT IN (3, 4, 5) OR steer_id IS NOT NULL)) WITHOUT ROWID;
-- 未结投递：PENDING 1、DELIVERED 2、ASSIGNED 3、REJECTED_NOT_EXECUTED 5、UNCERTAIN 6；跨任务也至多一条
CREATE UNIQUE INDEX input_delivery_active ON input_delivery_attempt (logical_input_id) WHERE state IN (1, 2, 3, 5, 6);
CREATE UNIQUE INDEX input_delivery_steer ON input_delivery_attempt (attempt_id, steer_id) WHERE steer_id IS NOT NULL;
-- delivery_no 为空：迁移来的旧输入，没有投递行
CREATE TABLE input_resolution (task_id TEXT NOT NULL, logical_input_id TEXT NOT NULL, delivery_no INTEGER CHECK (delivery_no >= 1),
  device_id TEXT NOT NULL, command_id TEXT NOT NULL, choice INTEGER NOT NULL CHECK (choice BETWEEN 1 AND 3), replacement_logical_input_id TEXT,
  evidence TEXT NOT NULL CHECK (evidence <> ''), at_ms INTEGER NOT NULL,
  PRIMARY KEY (task_id, logical_input_id), UNIQUE (device_id, command_id), CHECK ((choice = 3) = (replacement_logical_input_id IS NOT NULL)),
  CHECK (replacement_logical_input_id <> logical_input_id),
  FOREIGN KEY (task_id, logical_input_id) REFERENCES logical_input(task_id, logical_input_id),
  FOREIGN KEY (task_id, replacement_logical_input_id) REFERENCES logical_input(task_id, logical_input_id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (task_id, logical_input_id, delivery_no) REFERENCES input_delivery_attempt(task_id, logical_input_id, delivery_no)) WITHOUT ROWID;
CREATE TRIGGER input_resolution_current BEFORE INSERT ON input_resolution
  WHEN NOT EXISTS (SELECT 1 FROM logical_input l WHERE l.task_id = NEW.task_id AND l.logical_input_id = NEW.logical_input_id AND l.state = 6)
    OR NEW.delivery_no IS NOT (SELECT max(d.delivery_no) FROM input_delivery_attempt d
      WHERE d.task_id = NEW.task_id AND d.logical_input_id = NEW.logical_input_id)
  BEGIN SELECT RAISE(ABORT, 'input cannot be resolved: not current'); END;

CREATE TABLE effect_v2 (effect_id TEXT PRIMARY KEY, intent_key TEXT NOT NULL UNIQUE, session TEXT NOT NULL, task_id TEXT,
  kind INTEGER NOT NULL, state INTEGER NOT NULL, send_gen INTEGER, last_send_gen INTEGER NOT NULL DEFAULT 0, params_digest BLOB NOT NULL,
  request_object TEXT NOT NULL, diff_object_sha256 TEXT, test_log_object TEXT, receipt TEXT, rev INTEGER NOT NULL,
  -- PROPOSED 1、AUTHORIZED 2、DENIED 6 没有 send_gen；SENDING 3、UNKNOWN 4、DONE 5、REJECTED_BY_REMOTE 7 必有
  CHECK (state BETWEEN 1 AND 7), CHECK ((state IN (1, 2, 6)) = (send_gen IS NULL)),
  CHECK (send_gen IS NULL OR (send_gen >= 1 AND send_gen = last_send_gen))) WITHOUT ROWID;
CREATE TABLE approval_v2 (approval_id TEXT PRIMARY KEY, effect_id TEXT NOT NULL REFERENCES effect_v2(effect_id),
  binding_digest BLOB NOT NULL, policy_generation INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, state INTEGER NOT NULL,
  decided_by TEXT, consumed_send_gen INTEGER, body TEXT NOT NULL,
  CHECK ((state = 4) = (consumed_send_gen IS NOT NULL)), CHECK (consumed_send_gen >= 1)) WITHOUT ROWID;
CREATE UNIQUE INDEX approval_v2_open ON approval_v2 (effect_id) WHERE state IN (1, 2);
CREATE TABLE publish_authorization (effect_id TEXT NOT NULL REFERENCES effect_v2(effect_id), send_gen INTEGER NOT NULL CHECK (send_gen >= 1),
  subject_kind TEXT NOT NULL CHECK (subject_kind IN ('graph', 'task')), subject_id TEXT NOT NULL CHECK (subject_id <> ''),
  subject_version INTEGER NOT NULL CHECK (subject_version >= 1), integration_gen INTEGER NOT NULL, repo_id TEXT NOT NULL, publisher_device_id TEXT NOT NULL,
  target_branch TEXT NOT NULL, expected_target_sha TEXT NOT NULL, new_ref TEXT NOT NULL, candidate_sha TEXT NOT NULL,
  candidate_bundle_sha256 TEXT NOT NULL, diff_object_sha256 TEXT NOT NULL, diff_complete INTEGER NOT NULL CHECK (diff_complete = 1),
  test_digest BLOB NOT NULL, test_log_object TEXT NOT NULL, verification_trust INTEGER NOT NULL CHECK (verification_trust IN (1, 2)),
  policy_generation INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, binding_digest BLOB NOT NULL, outcome INTEGER, receipt_json TEXT, PRIMARY KEY (effect_id, send_gen),
  CHECK (subject_kind <> 'task' OR subject_version = 1), -- 无图任务没有版本，恒为 1
  CHECK (new_ref LIKE 'refs/heads/wovra/%' AND new_ref <> 'refs/heads/' || target_branch)) WITHOUT ROWID;
CREATE UNIQUE INDEX publish_once ON publish_authorization (subject_kind, subject_id, subject_version, integration_gen)
  WHERE outcome IS NULL OR outcome IN (1, 4);
-- 8 = TASK_STATE SUCCEEDED；6 = GRAPH_STATE_AWAITING_PUBLISH_APPROVAL。审批消费与状态切到 PUBLISHING 在本插入之后、同一事务内完成
CREATE TRIGGER publish_authorization_ready BEFORE INSERT ON publish_authorization WHEN NOT CASE NEW.subject_kind
  WHEN 'task' THEN EXISTS (SELECT 1 FROM task_publish p JOIN task t ON t.id = p.task_id
      JOIN passed_receipt v ON v.job_kind = 'node_verify' AND v.task_id = p.task_id AND v.trust >= NEW.verification_trust
      JOIN passed_receipt b ON b.job_kind = 'build_candidate' AND b.task_publish_key = p.task_publish_key
        AND b.integration_gen = NEW.integration_gen AND b.candidate_sha = NEW.candidate_sha AND b.trust >= NEW.verification_trust
    WHERE p.task_publish_key = NEW.subject_id AND t.state = 8 AND p.integration_gen = NEW.integration_gen AND p.repo_id = NEW.repo_id
      AND p.publisher_device_id = NEW.publisher_device_id AND p.target_branch = NEW.target_branch AND p.expected_target_sha = NEW.expected_target_sha
      AND NOT EXISTS (SELECT 1 FROM graph_node n WHERE n.task_id = p.task_id OR n.reused_from_task_id = p.task_id))
  ELSE EXISTS (SELECT 1 FROM task_graph g
      JOIN passed_receipt b ON b.job_kind = 'build_candidate' AND b.graph_id = g.graph_id AND b.graph_version = g.graph_version
        AND b.integration_gen = NEW.integration_gen AND b.candidate_sha = NEW.candidate_sha AND b.trust >= NEW.verification_trust
      JOIN passed_receipt i ON i.job_kind = 'integrate_graph' AND i.graph_id = g.graph_id AND i.graph_version = g.graph_version
        AND i.integration_gen = NEW.integration_gen AND i.candidate_sha = NEW.candidate_sha AND i.trust >= NEW.verification_trust
    WHERE g.graph_id = NEW.subject_id AND g.graph_version = NEW.subject_version AND g.state = 6 AND g.integration_gen = NEW.integration_gen
      AND g.trust >= NEW.verification_trust AND g.repo_id = NEW.repo_id AND g.publisher_device_id = NEW.publisher_device_id
      AND g.target_branch = NEW.target_branch AND g.expected_target_sha = NEW.expected_target_sha) END
  BEGIN SELECT RAISE(ABORT, 'subject cannot publish: not verified'); END;
CREATE TRIGGER publish_authorization_identity BEFORE UPDATE OF effect_id, send_gen, subject_kind, subject_id, subject_version, integration_gen, repo_id,
    publisher_device_id, target_branch, expected_target_sha, new_ref, candidate_sha, candidate_bundle_sha256, diff_object_sha256, diff_complete,
    test_digest, test_log_object, verification_trust, policy_generation, expires_at_ms, binding_digest ON publish_authorization
  BEGIN SELECT RAISE(ABORT, 'publish authorization cannot change'); END;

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
-- 每个共享范围的 Home 删除水位与修订号；只增不减
CREATE TABLE memory_scope_state (scope_kind TEXT NOT NULL CHECK (scope_kind IN ('user', 'project', 'task')), scope_id TEXT NOT NULL,
  deletion_watermark INTEGER NOT NULL CHECK (deletion_watermark >= 0), revision INTEGER NOT NULL CHECK (revision >= 1),
  PRIMARY KEY (scope_kind, scope_id), CHECK ((scope_kind = 'user') = (scope_id = ''))) WITHOUT ROWID;
CREATE TRIGGER memory_scope_forward BEFORE UPDATE ON memory_scope_state
  WHEN NEW.deletion_watermark < OLD.deletion_watermark OR NEW.revision < OLD.revision
  BEGIN SELECT RAISE(ABORT, 'scope watermark cannot go back'); END;
CREATE TABLE memory_grant_revocation (grant_kind TEXT NOT NULL, subject TEXT NOT NULL, object TEXT NOT NULL, revoked_by TEXT NOT NULL,
  revoked_at_ms INTEGER NOT NULL, origin TEXT NOT NULL CHECK (origin IN ('home', 'm1')), PRIMARY KEY (grant_kind, subject, object)) WITHOUT ROWID;
CREATE TRIGGER memory_grant_not_revoked BEFORE INSERT ON memory_grant
  WHEN EXISTS (SELECT 1 FROM memory_grant_revocation r WHERE r.grant_kind = NEW.grant_kind AND r.subject = NEW.subject AND r.object = NEW.object)
  BEGIN SELECT RAISE(ABORT, 'grant cannot be restored: revoked'); END; -- 管理员重新授权时，同一事务内先删除撤权行
CREATE TRIGGER memory_no_revive BEFORE UPDATE ON memory WHEN NEW.version < OLD.version OR (OLD.tombstoned = 1 AND NEW.tombstoned = 0)
  BEGIN SELECT RAISE(ABORT, 'memory cannot go back'); END;
CREATE TABLE private_holder (buddy_id TEXT NOT NULL, device_id TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('authorized', 'revoked')),
  policy_generation INTEGER NOT NULL, erase_confirmed_at_ms INTEGER, PRIMARY KEY (buddy_id, device_id)) WITHOUT ROWID;
CREATE TABLE private_derived_mark (mark_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, session TEXT NOT NULL, task_id TEXT NOT NULL,
  attempt_id TEXT NOT NULL, turn_id TEXT NOT NULL, policy_generation INTEGER NOT NULL, marked_at_ms INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE buddy (buddy_id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE persona (persona_id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE repo_binding (repo_id TEXT NOT NULL, device_id TEXT NOT NULL, trusted_root_oid TEXT NOT NULL, object_format TEXT NOT NULL,
  canonical_root TEXT NOT NULL CHECK (canonical_root <> ''), baseline_commit TEXT NOT NULL CHECK (length(baseline_commit) IN (40, 64)),
  verified_at_ms INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (repo_id, device_id)) WITHOUT ROWID;
CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at_ms INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT NOT NULL, allowed INTEGER NOT NULL, reason TEXT NOT NULL, origin TEXT NOT NULL DEFAULT 'home');

CREATE TABLE feed_snapshot (snapshot_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, feed TEXT NOT NULL, generation INTEGER NOT NULL,
  subscription INTEGER NOT NULL, watermark INTEGER NOT NULL, policy_generation INTEGER NOT NULL, home_epoch INTEGER NOT NULL,
  expires_at_mono INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE feed_snapshot_page (snapshot_id TEXT NOT NULL REFERENCES feed_snapshot(snapshot_id) ON DELETE CASCADE,
  page_no INTEGER NOT NULL, page_sha256 BLOB NOT NULL, body BLOB NOT NULL, PRIMARY KEY (snapshot_id, page_no)) WITHOUT ROWID;

-- 快照：grant_id = snapshot_id，from_seq / to_seq 为空；批次：两者必填
CREATE TABLE feed_object_grant (grant_id TEXT PRIMARY KEY, source_kind TEXT NOT NULL CHECK (source_kind IN ('snapshot', 'batch')),
  snapshot_id TEXT REFERENCES feed_snapshot(snapshot_id) ON DELETE CASCADE, device_id TEXT NOT NULL, feed TEXT NOT NULL, generation INTEGER NOT NULL,
  from_seq INTEGER, to_seq INTEGER, projection_digest BLOB NOT NULL CHECK (length(projection_digest) = 32), policy_generation INTEGER NOT NULL,
  home_epoch INTEGER NOT NULL, expires_at_mono INTEGER NOT NULL,
  CHECK ((source_kind = 'snapshot' AND snapshot_id IS NOT NULL AND snapshot_id = grant_id AND from_seq IS NULL AND to_seq IS NULL)
    OR (source_kind = 'batch' AND snapshot_id IS NULL AND from_seq IS NOT NULL AND to_seq IS NOT NULL AND from_seq <= to_seq))) WITHOUT ROWID;
CREATE TABLE feed_object_ref (grant_id TEXT NOT NULL REFERENCES feed_object_grant(grant_id) ON DELETE CASCADE,
  sha256 TEXT NOT NULL CHECK (length(sha256) = 64), kind TEXT NOT NULL CHECK (kind IN ('snapshot_event', 'snapshot_block')),
  item_key TEXT NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY (grant_id, kind, item_key, seq)) WITHOUT ROWID;
CREATE INDEX feed_object_ref_sha ON feed_object_ref (sha256);

CREATE TABLE restore_stage (id INTEGER PRIMARY KEY CHECK (id = 1), restore_instance_id TEXT NOT NULL CHECK (restore_instance_id <> ''),
  stage TEXT NOT NULL CHECK (stage IN ('restored_read_only', 'restored_isolated', 'reconciled', 'active')),
  revocations_applied INTEGER NOT NULL DEFAULT 0, invites_cleared INTEGER NOT NULL DEFAULT 0,
  erasure_checked INTEGER NOT NULL DEFAULT 0, closure_checked INTEGER NOT NULL DEFAULT 0,
  stops_rebuilt INTEGER NOT NULL DEFAULT 0, items_scanned INTEGER NOT NULL DEFAULT 0, revocation_watermark INTEGER, erasure_watermark INTEGER,
  reconcile_stage_committed INTEGER NOT NULL DEFAULT 0 CHECK (reconcile_stage_committed IN (0, 1)),
  reconciled_instance_id TEXT, reconciled_by TEXT, reconciled_at_ms INTEGER,
  CHECK (reconcile_stage_committed = 0 OR (reconciled_instance_id IS restore_instance_id AND reconciled_by IS NOT NULL AND reconciled_at_ms IS NOT NULL
    AND revocations_applied = 1 AND invites_cleared = 1 AND erasure_checked = 1 AND closure_checked = 1 AND stops_rebuilt = 1 AND items_scanned = 1
    AND revocation_watermark IS NOT NULL AND erasure_watermark IS NOT NULL)),
  CHECK (stage NOT IN ('reconciled', 'active') OR reconcile_stage_committed = 1));
CREATE TABLE restore_isolation_proof (restore_instance_id TEXT PRIMARY KEY, old_home_id TEXT NOT NULL, old_home_epoch INTEGER NOT NULL,
  proof_kind TEXT NOT NULL, proof_json TEXT NOT NULL, recorded_at_ms INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE restore_item (restore_instance_id TEXT NOT NULL CHECK (restore_instance_id <> ''), item_kind TEXT NOT NULL, item_id TEXT NOT NULL,
  generation_key TEXT NOT NULL CHECK (generation_key <> ''), blocking INTEGER NOT NULL DEFAULT 1 CHECK (blocking IN (0, 1)),
  max_units INTEGER CHECK (max_units >= 0), detail_json TEXT NOT NULL, PRIMARY KEY (restore_instance_id, item_kind, item_id, generation_key),
  CHECK ((item_kind IN ('billing', 'billing_allowance')) = (max_units IS NOT NULL)),
  CHECK (blocking = 1 OR item_kind IN ('draft_command', 'expired_approval', 'feed_snapshot', 'isolated_memory'))) WITHOUT ROWID;
CREATE TABLE restore_resolution (restore_instance_id TEXT NOT NULL, item_kind TEXT NOT NULL, item_id TEXT NOT NULL, generation_key TEXT NOT NULL,
  resolution TEXT NOT NULL CHECK (resolution IN ('happened', 'absent', 'charged_max')), evidence TEXT NOT NULL CHECK (evidence <> ''),
  charged_units INTEGER CHECK (charged_units >= 0), operator_uid TEXT NOT NULL, at_ms INTEGER NOT NULL,
  PRIMARY KEY (restore_instance_id, item_kind, item_id, generation_key),
  CHECK (resolution <> 'charged_max' OR item_kind IN ('billing', 'billing_allowance')),
  CHECK ((item_kind IN ('billing', 'billing_allowance')) = (charged_units IS NOT NULL)), CHECK (resolution <> 'absent' OR coalesce(charged_units, 0) = 0),
  FOREIGN KEY (restore_instance_id, item_kind, item_id, generation_key)
    REFERENCES restore_item(restore_instance_id, item_kind, item_id, generation_key)) WITHOUT ROWID;
CREATE TRIGGER restore_charge_bound BEFORE INSERT ON restore_resolution WHEN NEW.charged_units IS NOT NULL
    AND EXISTS (SELECT 1 FROM restore_item i WHERE i.restore_instance_id = NEW.restore_instance_id AND i.item_kind = NEW.item_kind
      AND i.item_id = NEW.item_id AND i.generation_key = NEW.generation_key
      AND (NEW.charged_units > i.max_units OR (NEW.resolution = 'charged_max' AND NEW.charged_units <> i.max_units)))
  BEGIN SELECT RAISE(ABORT, 'charge cannot exceed the unaccounted units'); END;
CREATE TRIGGER restore_reconcile_ready BEFORE UPDATE ON restore_stage WHEN NEW.reconcile_stage_committed = 1 AND OLD.reconcile_stage_committed = 0
    AND EXISTS (SELECT 1 FROM restore_item i LEFT JOIN restore_resolution r USING (restore_instance_id, item_kind, item_id, generation_key)
      WHERE i.restore_instance_id = NEW.restore_instance_id AND i.blocking = 1 AND r.resolution IS NULL
      UNION ALL SELECT 1 FROM budget_allowance WHERE state <> 'settled' UNION ALL SELECT 1 FROM budget_request WHERE state <> 'settled')
  BEGIN SELECT RAISE(ABORT, 'reconcile cannot commit: unresolved items'); END;
-- 扫描完成前：不得再有 open 子额度或 held 请求，且每个未知额度都已有本实例的条目
CREATE TRIGGER restore_scan_ready BEFORE UPDATE ON restore_stage WHEN NEW.items_scanned = 1 AND OLD.items_scanned = 0
    AND (EXISTS (SELECT 1 FROM budget_allowance WHERE state = 'open') OR EXISTS (SELECT 1 FROM budget_request WHERE state = 'held')
      OR EXISTS (SELECT 1 FROM budget_remainder b WHERE b.state = 'cost_unknown' AND b.remainder <> 0 AND NOT EXISTS (SELECT 1 FROM restore_item i
        WHERE i.restore_instance_id = NEW.restore_instance_id AND i.item_kind = 'billing_allowance' AND i.item_id = b.sub_allowance_id))
      OR EXISTS (SELECT 1 FROM budget_request r WHERE r.state = 'unknown' AND NOT EXISTS (SELECT 1 FROM restore_item i
        WHERE i.restore_instance_id = NEW.restore_instance_id AND i.item_kind = 'billing' AND i.generation_key = r.sub_allowance_id || ':' || r.request_id)))
  BEGIN SELECT RAISE(ABORT, 'scan cannot commit: allowance not frozen'); END;
CREATE TRIGGER restore_scan_once BEFORE UPDATE ON restore_stage
  WHEN OLD.items_scanned = 1 AND NEW.items_scanned = 0 AND NEW.restore_instance_id = OLD.restore_instance_id
  BEGIN SELECT RAISE(ABORT, 'scan cannot be repeated'); END;
CREATE TRIGGER restored_allowance_needs_proof BEFORE UPDATE OF state ON budget_allowance WHEN NEW.state = 'settled' AND OLD.state <> 'settled'
    AND EXISTS (SELECT 1 FROM restore_stage s JOIN restore_item i USING (restore_instance_id)
      LEFT JOIN restore_resolution r USING (restore_instance_id, item_kind, item_id, generation_key)
      WHERE s.id = 1 AND i.item_kind IN ('billing', 'billing_allowance') AND i.item_id = NEW.sub_allowance_id AND r.resolution IS NULL)
  BEGIN SELECT RAISE(ABORT, 'allowance cannot settle: unresolved items'); END;

-- 只覆盖非私密数据；私密迁移的摘要、计数与逐行记录只在 private.db
CREATE TABLE import_run (source_binding_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, shared_export_digest BLOB NOT NULL CHECK (length(shared_export_digest) = 32), last_batch_no INTEGER NOT NULL DEFAULT 0,
  stage TEXT NOT NULL CHECK (stage IN ('frozen', 'private_done', 'home_copied', 'verified', 'switched', 'erased')), shared_counts_json TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE import_row (source_binding_id TEXT NOT NULL REFERENCES import_run(source_binding_id),
  source_table TEXT NOT NULL CHECK (source_table IN ('m1_memory', 'm1_memory_proposal', 'm1_policy', 'm1_audit', 'm1_buddy', 'm1_persona', 'm1_binding', 'm1_graph', 'm1_merge_ledger', 'm1_budget_ledger',
    'm1_scrub', 'm1_memory_revision')), -- 末两种每个共享范围一行，source_row_id 为范围键，只记拆分后的值
  source_row_id TEXT NOT NULL, source_version INTEGER NOT NULL, entry_digest BLOB NOT NULL, disposition TEXT NOT NULL, target_id TEXT,
  PRIMARY KEY (source_binding_id, source_table, source_row_id, source_version)) WITHOUT ROWID;
CREATE TABLE import_batch (source_binding_id TEXT NOT NULL REFERENCES import_run(source_binding_id), batch_no INTEGER NOT NULL CHECK (batch_no >= 1),
  batch_digest BLOB NOT NULL CHECK (length(batch_digest) = 32), entry_count INTEGER NOT NULL CHECK (entry_count BETWEEN 0 AND 256),
  is_last INTEGER NOT NULL CHECK (is_last IN (0, 1)), receipt_json TEXT NOT NULL, PRIMARY KEY (source_binding_id, batch_no),
  CHECK (entry_count > 0 OR is_last = 1)) WITHOUT ROWID;
CREATE UNIQUE INDEX import_batch_last ON import_batch (source_binding_id) WHERE is_last = 1;
CREATE TABLE import_checkpoint (source_binding_id TEXT PRIMARY KEY REFERENCES import_run(source_binding_id),
  checkpoint_digest BLOB NOT NULL CHECK (length(checkpoint_digest) = 32), entry_count INTEGER NOT NULL CHECK (entry_count >= 0),
  batch_count INTEGER NOT NULL CHECK (batch_count >= 1), policy_snapshot_complete INTEGER NOT NULL CHECK (policy_snapshot_complete = 1),
  totals_json TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE import_checkpoint_scope (source_binding_id TEXT NOT NULL REFERENCES import_checkpoint(source_binding_id),
  scope_kind TEXT NOT NULL CHECK (scope_kind IN ('user', 'project', 'task')), scope_id TEXT NOT NULL,
  live_count INTEGER NOT NULL CHECK (live_count >= 0), tombstone_count INTEGER NOT NULL CHECK (tombstone_count >= 0),
  proposal_count INTEGER NOT NULL CHECK (proposal_count >= 0), deletion_watermark INTEGER NOT NULL CHECK (deletion_watermark >= tombstone_count),
  revision_base INTEGER NOT NULL CHECK (revision_base = 1 + live_count + tombstone_count + proposal_count),
  PRIMARY KEY (source_binding_id, scope_kind, scope_id), CHECK ((scope_kind = 'user') = (scope_id = ''))) WITHOUT ROWID;
CREATE TRIGGER import_run_verified BEFORE UPDATE OF stage ON import_run WHEN NEW.stage IN ('verified', 'switched', 'erased')
    AND NOT EXISTS (SELECT 1 FROM import_checkpoint c WHERE c.source_binding_id = NEW.source_binding_id
      AND c.batch_count = (SELECT count(*) FROM import_batch b WHERE b.source_binding_id = c.source_binding_id)
      AND c.batch_count = (SELECT b.batch_no FROM import_batch b WHERE b.source_binding_id = c.source_binding_id AND b.is_last = 1)
      AND c.entry_count = (SELECT coalesce(sum(b.entry_count), 0) FROM import_batch b WHERE b.source_binding_id = c.source_binding_id)
      AND c.entry_count = (SELECT count(*) FROM import_row r WHERE r.source_binding_id = c.source_binding_id
        AND r.source_table NOT IN ('m1_scrub', 'm1_memory_revision'))
      AND EXISTS (SELECT 1 FROM import_checkpoint_scope s WHERE s.source_binding_id = c.source_binding_id AND s.scope_kind = 'user')
      AND NOT EXISTS (SELECT 1 FROM import_checkpoint_scope s LEFT JOIN memory_scope_state m USING (scope_kind, scope_id)
        WHERE s.source_binding_id = c.source_binding_id
          AND (m.revision IS NULL OR m.revision < s.revision_base OR m.deletion_watermark < s.deletion_watermark)))
  BEGIN SELECT RAISE(ABORT, 'import cannot be verified: checkpoint mismatch'); END;
CREATE TABLE migration_quarantine (item_kind TEXT NOT NULL, source_key TEXT NOT NULL, reason TEXT NOT NULL, payload_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL, resolution TEXT, resolved_by TEXT, resolved_at_ms INTEGER, PRIMARY KEY (item_kind, source_key),
  CHECK ((resolution IS NULL) = (resolved_at_ms IS NULL))) WITHOUT ROWID;
```

**`m3_verification_assignment` 的迁移。** v1 合法地存在 `assigned_verifier_device_id IS NULL`、`assignment_id = ''` 的行：刚创建时如此（`net/server.rs:2560-2572`），超时或断线重置后也如此（`store/home.rs:1519-1520`）。**两者逐列相同，单看这一行无法区分「从未派发」与「派发后被重置」**，因此默认不能当作前者。

| 类别 | 判定 | 去向 |
| --- | --- | --- |
| `never_dispatched` | 未指派，且有外部证据证明从未派发 | `verification_job` 置 `queued`，不占槽、不写停机记录 |
| `dispatched` | 验证机与指派 ID 均非空 | 写入 `verification_job_stop`（证据 `indeterminate`）、`runner_slot = stop_pending` 与路径锁；作业置 `stop_pending` |
| `quarantine` | 其余全部：无法证明的重置行、只有一半指派信息、`attempt_id` 为空、载荷缺失或损坏 | 写入 `migration_quarantine` 等待人工核销；任务转 `RECONCILING`，保留路径锁，不派发；验证机已知时另占其槽位 |

- `never_dispatched` 的迁移期证据只有一种：`device` 表中（含已撤销设备与 `home-local`）除执行者外，从未有过任何具备 `Execute` 角色的设备，因此不可能存在候选验证机。日常部署多半不满足，届时进入隔离是预期结果。
- 隔离项的核销途径：所有可能的验证机升级后上报 `startup_inventory = clean`，或操作者提交隔离证明。核销后才转为 `queued`。
- **不得编造验证机或指派 ID**，也不得为了满足 `NOT NULL` 填占位值。

```sql
-- 迁移程序先在同一事务内填充两张临时表，再执行后续语句
CREATE TEMP TABLE m3_job_input (task_id TEXT PRIMARY KEY, job_id TEXT NOT NULL UNIQUE, input_digest BLOB NOT NULL,
  input_object TEXT NOT NULL, policy_generation INTEGER NOT NULL); -- 仅包含载荷完整、已写入输入对象的任务
CREATE TEMP TABLE m3_never_dispatched (task_id TEXT PRIMARY KEY, proof TEXT NOT NULL);
-- @fill
CREATE TEMP TABLE m3_class AS SELECT a.*, CASE
    WHEN a.assigned_verifier_device_id <> '' AND a.assignment_id <> '' THEN 'dispatched'
    WHEN a.assigned_verifier_device_id IS NULL AND a.assignment_id = '' AND a.dispatched_at_ms = 0 AND a.attempt_id <> ''
      AND EXISTS (SELECT 1 FROM m3_never_dispatched p WHERE p.task_id = a.task_id)
      AND EXISTS (SELECT 1 FROM m3_job_input i WHERE i.task_id = a.task_id) THEN 'never_dispatched'
    ELSE 'quarantine' END AS class
  FROM m3_verification_assignment a;
INSERT INTO verification_job (job_id, job_kind, job_gen, state, task_id, attempt_id, task_rev, manifest_digest, input_digest, input_object, policy_generation)
  SELECT i.job_id, 'node_verify', 1, 'queued', c.task_id, c.attempt_id, c.rev, c.manifest_digest, i.input_digest, i.input_object, i.policy_generation
  FROM m3_class c JOIN m3_job_input i USING (task_id) WHERE c.class = 'never_dispatched';
INSERT INTO verification_job (job_id, job_kind, job_gen, state, task_id, attempt_id, task_rev, manifest_digest, input_digest, input_object, policy_generation,
    assignment_id, verifier_device_id)
  SELECT i.job_id, 'node_verify', 1, 'stop_pending', c.task_id, c.attempt_id, c.rev, c.manifest_digest, i.input_digest, i.input_object, i.policy_generation,
    c.assignment_id, c.assigned_verifier_device_id
  FROM m3_class c JOIN m3_job_input i USING (task_id) WHERE c.class = 'dispatched' AND c.attempt_id <> '';
INSERT INTO verification_job_stop (assignment_id, job_id, job_gen, verifier_device_id, home_epoch, cause, sealed_at_ms)
  SELECT c.assignment_id, coalesce(i.job_id, 'legacy-' || c.task_id), 1, c.assigned_verifier_device_id, NULL, 'migrated_v1', 0
  FROM m3_class c LEFT JOIN m3_job_input i USING (task_id) WHERE c.class = 'dispatched';
INSERT INTO runner_slot (instance_kind, instance_id, runner_device_id, state, since_ms)
  SELECT 'job', assignment_id, assigned_verifier_device_id, 'stop_pending', 0 FROM m3_class WHERE class = 'dispatched';
INSERT INTO runner_slot (instance_kind, instance_id, runner_device_id, state, since_ms) -- 验证机已知但指派 ID 缺失：只占槽，不补造指派
  SELECT 'job', 'quarantine:' || task_id, assigned_verifier_device_id, 'quarantined', 0 FROM m3_class
  WHERE class = 'quarantine' AND assigned_verifier_device_id <> '';
INSERT INTO migration_quarantine (item_kind, source_key, reason, payload_json, created_at_ms)
  SELECT 'm3_verification_assignment', c.task_id, CASE WHEN c.class = 'dispatched' THEN 'input_unavailable' ELSE 'dispatch_unprovable' END,
    json_object('attempt_id', c.attempt_id, 'rev', c.rev, 'verifier', c.assigned_verifier_device_id, 'assignment_id', c.assignment_id,
      'manifest_digest', c.manifest_digest), 0
  FROM m3_class c LEFT JOIN m3_job_input i USING (task_id)
  WHERE c.class = 'quarantine' OR (c.class = 'dispatched' AND (i.task_id IS NULL OR c.attempt_id = ''));
```

路径锁由迁移程序从冻结载荷写入；`repo_id` 无法确认或 `allowed_paths` 为空时，按整仓加锁。

现有表的变化：

| 表 | 处理 |
| --- | --- |
| `m3_verification_assignment` | 按上文三类迁移；随后停写，M5 删除 |
| `m3_verify_receipt` | 保留只读，仅用于旧结果幂等查询；旧结果没有 `host_id` 证明，显示时按 `SelfVerifiedSingleHost` 从严标注。**这只是历史降级，不授予 U4 资格**：不能作为图上游、不能复用、不能申请发布 |
| `effect`、`approval` | 终态保留只读；`PROPOSED` 作废；`AUTHORIZED` 作废并要求重批；`SENDING` / `UNKNOWN` 转入 `effect_v2` 并冻结为 `UNKNOWN`，`send_gen = last_send_gen = max(sends, 1)` |
| `input` | 正文不动，逐条写入 `logical_input`。旧 `InputItem` 只有 `task`、`no`、`command_id`、`text`（`core/home/model.rs:279-284`），**没有投递标记**：只有该任务从无尝试、或全部尝试均证实 `NEVER_STARTED` 时，才算证明未投，迁为 `PENDING`；**其余非终态任务的输入一律迁为 `UNCERTAIN`**。`no <= inputs_read` 也不例外，因为 `InputRead` 不是 `(sessionId, steerId)` 匹配的消费证明。终态任务只留历史，不建投递记录。`UNCERTAIN` 的旧输入没有投递行，由用户以不带 `expected_delivery_no` 的 `ResolveUncertainInput` 逐条裁决，裁决后任务即可继续 |
| `task.body` | 新增 `task_kind`、`write_policy`、`result_kind`、`graph_ref`、`trust`；旧终态任务标为只读历史；旧非终态任务的 `allowed_paths` 为空时转 `RECONCILING`，不推断权限 |
| `object_kind` | 种类与边见 §5.6；**未知种类不再回落为 `raw_blob`**（`store/home.rs:161-168`），备份、GC 与恢复遇到时失败关闭 |
| `home_isolation_proof` | 只读历史；新证明写入 `restore_isolation_proof`，按 `restore_instance_id` 隔离，写入后不激活 Home |

### 5.3 `RunnerDb` v2、`ReplicaDb` v9 与 `PrivateMemoryDb` v1

| 库 | 表 | 关键列与规则 |
| --- | --- | --- |
| Runner | `job_run` | `assignment_id` 主键、`job_gen`、`state`、`workdir_nonce`、`claim_echo`、`stop_deadline`、`pid`、`pid_start`；收到 claim ACK 后、启动进程前提交 |
| Runner | `job_tombstone` | `assignment_id` 主键、`at_ms`；容量 2048，持久化，重启后继续拦截晚到租约 |
| Runner | `job_report` | `assignment_id` 主键、`result_digest`、`body`；收到接纳或终局拒绝的 ACK 才删除。被判 `ASSIGNMENT_STALE` 时，`job_run` 保留到 `release_ack` |
| Runner | `publish_intent` | `(effect_id, send_gen)` 主键、`binding_json`、`state`；执行 `git update-ref` 前先提交 |
| Replica | `item` | 新增 `tombstone INTEGER NOT NULL DEFAULT 0` |
| Replica | `snapshot_stage` | `feed` 主键、`snapshot_id`、`home_id`、`home_epoch`、`generation`、`subscription`、`watermark`、`policy_generation`、`next_page`、`next_cursor` |
| Replica | `snapshot_stage_page` | `(feed, page_no)` 主键、`page_sha256`、`body`；收齐并校验前界面不可见 |
| Replica | `memory_fts` | FTS5，启用 `secure-delete`；缩权时先锁读，再清理 |
| Replica | `approval_cache.body` | 增加 `diff_object_sha256`、`binding_digest`、`diff_complete`、`trust`、`test_log_object`、`send_gen`（可空）、`expires_at_ms` |
| Replica | `feed` | 新增 `feature_digest`；与当前协商结果不符即视为未就绪 |

副本切换快照时，在同一事务内再次核对 `generation`、`subscription`、`policy_generation`、特性集摘要、到期时间和锁状态，然后只替换该 feed 的投影。过期、缩权或 `DiskFull` 时删除暂存，`ready` 与游标保持不变。

```sql
-- PrivateMemoryDb：<state_root>/private/<account+workspace 摘要>/private.db
CREATE TABLE private_meta (id INTEGER PRIMARY KEY CHECK (id = 1), device_id TEXT NOT NULL, master_key_id TEXT NOT NULL,
  retiring_master_key_id TEXT, wrapped_ledger_key BLOB NOT NULL, erased_through_gen INTEGER NOT NULL DEFAULT 0,
  CHECK (retiring_master_key_id <> master_key_id)); -- 库内不存主密钥，只存钥匙串条目 ID
CREATE TABLE private_buddy_key (buddy_id TEXT NOT NULL CHECK (buddy_id <> ''), key_gen INTEGER NOT NULL CHECK (key_gen >= 1),
  state TEXT NOT NULL CHECK (state IN ('active', 'destroying', 'destroyed')), master_key_id TEXT, wrapped_dek BLOB,
  revoke_policy_generation INTEGER, destroyed_at_ms INTEGER, PRIMARY KEY (buddy_id, key_gen),
  CHECK ((state = 'active') = (wrapped_dek IS NOT NULL)), CHECK ((wrapped_dek IS NULL) = (master_key_id IS NULL)),
  CHECK (state = 'active' OR revoke_policy_generation IS NOT NULL), CHECK ((state = 'destroyed') = (destroyed_at_ms IS NOT NULL))) WITHOUT ROWID;
CREATE UNIQUE INDEX private_buddy_key_live ON private_buddy_key (buddy_id) WHERE state <> 'destroyed';
CREATE TABLE private_memory (memory_id TEXT PRIMARY KEY, buddy_id TEXT NOT NULL, key_gen INTEGER NOT NULL, version INTEGER NOT NULL,
  tombstoned INTEGER NOT NULL DEFAULT 0, expires_at_ms INTEGER, dedup_mac BLOB, nonce BLOB, ciphertext BLOB,
  CHECK (tombstoned = 1 OR (dedup_mac IS NOT NULL AND length(nonce) = 12 AND ciphertext IS NOT NULL)),
  FOREIGN KEY (buddy_id, key_gen) REFERENCES private_buddy_key(buddy_id, key_gen)) WITHOUT ROWID;
CREATE UNIQUE INDEX private_memory_live ON private_memory (buddy_id, dedup_mac) WHERE tombstoned = 0;
CREATE TABLE private_proposal (proposal_id TEXT PRIMARY KEY, buddy_id TEXT NOT NULL, key_gen INTEGER NOT NULL, state TEXT NOT NULL, version INTEGER NOT NULL,
  memory_id TEXT, nonce BLOB, ciphertext BLOB, FOREIGN KEY (buddy_id, key_gen) REFERENCES private_buddy_key(buddy_id, key_gen)) WITHOUT ROWID;
CREATE TABLE private_grant (buddy_id TEXT NOT NULL, device_id TEXT NOT NULL, granted_by TEXT NOT NULL, granted_at_ms INTEGER NOT NULL,
  lease_expires_at_ms INTEGER NOT NULL, policy_generation INTEGER NOT NULL, revoked_at_ms INTEGER, PRIMARY KEY (buddy_id, device_id)) WITHOUT ROWID;
CREATE TABLE private_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at_ms INTEGER NOT NULL, action TEXT NOT NULL,
  target TEXT NOT NULL, allowed INTEGER NOT NULL, reason TEXT NOT NULL);
CREATE TABLE private_import_run (source_binding_id TEXT PRIMARY KEY, stage TEXT NOT NULL CHECK (stage IN ('frozen', 'copied', 'verified', 'erased')),
  nonce BLOB NOT NULL, ciphertext BLOB NOT NULL) WITHOUT ROWID; -- 以账本密钥加密；只含整库摘要与总数，不含任何 Buddy 的 ID、正文或逐条摘要
CREATE TABLE private_import_row (source_binding_id TEXT NOT NULL REFERENCES private_import_run(source_binding_id), source_row_mac BLOB NOT NULL,
  buddy_id TEXT NOT NULL, key_gen INTEGER NOT NULL, nonce BLOB, ciphertext BLOB, PRIMARY KEY (source_binding_id, source_row_mac),
  FOREIGN KEY (buddy_id, key_gen) REFERENCES private_buddy_key(buddy_id, key_gen)) WITHOUT ROWID; -- 以所属 Buddy 的密钥加密
```

`PrivateMemoryDb` 规则：

1. **每个 Buddy 有自己的数据密钥（DEK）。** 正文逐行使用 AES-256-GCM（仓库已有 `ring`），密钥取该行 `(buddy_id, key_gen)` 的 DEK。随机 96 位 nonce 不得复用；AAD 为 `(表名, 行 ID, buddy_id, device_id, version, key_gen)`。标题、标签、`allowed_models` 与来源都在密文内；`dedup_mac` 的密钥也由该 DEK 派生，不得跨 Buddy 共用。
2. DEK 由**设备主密钥**包裹后存入 `private_buddy_key.wrapped_dek`。主密钥只在系统钥匙串中：macOS / iOS Keychain 使用 `ThisDeviceOnly`，Windows 使用当前用户 DPAPI 保护的独立文件。取不到主密钥时锁定，不得新建密钥覆盖旧库。迁移账本使用另一把账本密钥，其中不含单个 Buddy 的信息。
3. **不建 FTS 或明文索引**；检索时在内存中解密，进程退出即失效。
4. 不进入 Home 备份、同步、Outbox、遥测或崩溃报告。迁移备份采用同样的加密，且只留在原设备。
5. 注入与撤权见 §5.5，迁移记账见 §5.4。
6. **销毁一个 Buddy 的密钥**按下列步骤执行，可从任一步崩溃后续做，启动时先完成未尽的销毁，再开放任何私密读取。仅删除 `wrapped_dek` 不够：旧副本可能残留在 WAL、空闲页或文件系统快照里，仍能被原主密钥解开，因此须同时更换主密钥。

   | 步骤 | 动作 | 崩溃后 |
   | --- | --- | --- |
   | ① | 停止该 Buddy 的注入与代理流，清零内存中的 DEK；事务内把密钥行置 `destroying`、`wrapped_dek` 置空，该 Buddy 的记忆转墓碑并清空 `dedup_mac` / `nonce` / `ciphertext`，提案与迁移行同样清空 | 未提交则重做 |
   | ② | 在钥匙串生成新主密钥；一个事务内用它重新包裹**其余全部 Buddy 的 DEK** 与账本密钥，`master_key_id` 指向新条目，旧条目记入 `retiring_master_key_id` | 未提交则删除孤立的新条目后重做；**其余 Buddy 的 DEK 与正文都不变，无须重新加密** |
   | ③ | `secure_delete = ON` 下执行 `wal_checkpoint(TRUNCATE)` 与 `VACUUM`，`fsync` | 重做，幂等 |
   | ④ | 从钥匙串删除旧主密钥，并读取一次确认已不存在 | 重做，幂等 |
   | ⑤ | 事务内清空 `retiring_master_key_id`，密钥行置 `destroyed` | 重做，幂等 |
   | ⑥ | 发送 `PrivateHolderRenew(erase_confirmed = true)` | 重发；`destroyed` 是唯一允许发送的依据 |

   任何一步失败都不得回报 `erase_confirmed`。以后重新授权同一 Buddy 时使用 `key_gen + 1` 的新密钥，旧正文不恢复。
7. 用例：同机持有 Buddy A、B，撤销 A 并在 ①–⑥ 每一步后强杀；重启后 A 的正文与旧 WAL 副本均不可解密，**B 的读取与注入不受影响**，Home 只在 ⑤ 之后收到确认。

### 5.4 `m1.db` 迁移矩阵

固定顺序：**先按 `scope` 分流，再看 `status`。**

| 来源 | 条件 | 去向 | 规则 |
| --- | --- | --- | --- |
| `m1_memory` | `buddy_private`，任何状态 | 原设备 `private.db` | 不进入 Home、Outbox 或归档；`device_id` 不是本机则隔离并报告 |
| `m1_memory` | `user` / `project`，有效 | `HomeDb.memory` | 保留 ID、版本、模型限制、过期时间 |
| `m1_memory` | `user` / `project`，已墓碑 | `HomeDb.memory` 墓碑 | 只迁水位，不迁正文 |
| `m1_memory` | `task_note`，可经受信映射定位 | `HomeDb.memory`，`scope_kind='task'` | 随任务归档；映射规则见下 |
| `m1_memory` | `task_note`，映射不到或有歧义 | 本机隔离区 | 不上传；用户确认后清理 |
| `m1_memory_proposal` | `task_note`，任何状态 | 同上两行 | 提案与正文使用同一映射；映射不到时整条隔离 |
| `m1_memory_proposal` | `buddy_private`，**任何状态，无论有无 `linked_memory_id`** | 原设备 `private.db` | 先判断 scope，不能因 `pending` 走 Home |
| `m1_memory_proposal` | `user` / `project`，`pending` | `HomeDb.memory_proposal` | 重算摘要，版本加一，须重新审批 |
| `m1_memory_proposal` | `user` / `project`，已决 | `HomeDb.memory_proposal` 终态 | 不触发再次写入 |
| `m1_policy` | `device_holds_buddy` | `private_grant` | 本地 `dev-…` 经受信映射表转换；无法映射则不授予 |
| `m1_policy` | `buddy_reads_project`、`buddy_reads_user`、`plugin_shows_project` | `memory_grant` | 只迁现存行。**缺失行表示已撤权，禁止由默认种子补回**；审计中可查到的撤权另写入 `memory_grant_revocation` |
| `m1_audit` | 目标属于私密域或无法判断 | `private_audit` | 不上传 |
| `m1_audit` | 其他 | `audit`，`origin='m1'` | 只作记录，不据此恢复授权 |
| `m1_scrub`、`m1_memory_revision` | 全部 | 按范围拆成 Home 与 `private.db` 两侧各自的水位与修订起点 | `pending_gen > done_gen` 时先完成擦除；**合并计数器的原值不进入 Home**，拆分规则见下 |
| `m1_buddy`、`m1_persona` | 全部 | `buddy`、`persona` | 保留版本；引用私密正文的字段先剥离 |
| `m1_config` | 主题、布局 | 本机偏好文件 | 不属于 Home |
| `m1_binding` | 有仓库且重验通过 | `repo_binding` | 以 `M1RepoBindingEntry` 携带；规则见下 |
| `m1_binding` | 无仓库、无提交，或重验失败 | 本机隔离区 | 不上传；在新引擎中重新绑定 |
| `m1_graph` + 子表 | `merged`、`handed_off`、`failed` | 本机只读归档 | `import_row` 只记 ID、状态与摘要 |
| `m1_graph` + 子表 | `ready_to_integrate`、`paused`、`conflict`，无活进程 | 本机只读归档 | 标记「需在新引擎重新提交」，旧审批作废 |
| `m1_graph` | `running`、`merging`，或存在 `m1_process` 行 | **阻止迁移** | 先由旧引擎停止并结算 |
| `m1_merge_ledger` | `pending` | **阻止迁移** | 先核对 Git ref |
| `m1_merge_ledger`、`m1_budget_ledger` | 已结算 | 本机只读归档 | 未知费用阻止迁移 |
| `m1_node`、`m1_attempt`、`m1_artifact` | 随所属图 | 本机只读归档 | Prompt、日志可能含私密派生内容，不上传 |
| `m1_workdir` | 随所属图 | 不迁移 | 由旧引擎完成清理 |
| `m1_process` | 必须为零行 | 不迁移 | 非零即停止 |

**`TaskNote` 映射。** 旧 `TaskNote.task_id` 实际保存的是 **`attempt_id`**（`m1/memory.rs:248`），不能直接当任务 ID 使用。迁移程序从旧库 `m1_attempt`、`m1_node`、`m1_graph` 的历史行建立 `attempt_id → (graph_id, node_id) → 归档任务 ID` 映射，要求唯一命中且 `buddy_id`、`project_id` 一致；不采信笔记正文或审计文本中的 ID。

**记账隔离。** `HomeDb.import_run` 只记非私密导出集的摘要与计数，`import_row` 只记非私密行。整库摘要、`buddy_private` 行的 ID、数量、版本、去向以及隔离区条目，一律只写入原设备 `private.db` 的加密字段；Home 只看到 `private_done` 阶段，不含条数。

**远端 Home。** 旧库所在机器是 `PairedRemoteReplica` 时，不能直接写 `HomeDb`：私密部分照常留在本机；非私密条目用专用命令 `ImportM1NonPrivateBatch` 导入。**不得改用 `ProposeMemory`**：它不能携带墓碑水位、原版本、撤权与已决提案，改用它会让已删除的内容重新成为待批提案。`EmbeddedHome` 的本机导入调用同一个 Home 函数，规则相同。

1. **授权与顺序**：仅在线；设备须有 `Manage` 角色，用户在本机看到各表条数与 `shared_export_digest` 并确认后才发送。首批建立 `import_run`，绑定 `(source_binding_id, shared_export_digest, 设备)`；之后任一项不同即拒绝。批次从 1 连续编号，每批不超过 256 条且编码后不超过 512 KiB，整批一个事务，任一条非法则全批拒绝。
2. **逐行幂等**：键为 `(source_binding_id, source_table, source_row_id, source_version)`，另存 `entry_digest`。相同键与摘要返回原处置，不重复写；相同键而摘要不同返回 `ID_REUSED`。旧表没有版本列的行（授权、审计、绑定、归档索引）`source_version` 固定为 1。
   **逐批幂等**：`import_batch` 保存 `(source_binding_id, batch_no, batch_digest)` 与原回执。已提交的批次以相同摘要重发时，**不论 `command_id` 是否相同、阶段是否已推进**，只返回原回执，不改动任何行、水位或阶段；同号不同摘要返回 `ID_REUSED`；新批次号须为 `last_batch_no + 1`，否则返回 `VERSION_CONFLICT`。
3. **保真规则：**

   | 来源 | 保留 | 冲突处理 |
   | --- | --- | --- |
   | 有效记忆 | 原 ID、**原版本**、来源、模型限制、过期时间 | Home 已有同 ID 且版本不低，或已有墓碑：不覆盖。同一去重键已有其他有效条目：保留 Home 的，导入项转为待批提案 |
   | 墓碑 | 原 ID、版本水位、擦除代次；**不得带正文** | 水位高于 Home 当前版本时把 Home 条目转墓碑；**较低版本永远不能复活** |
   | 待批提案 | 原 ID；版本加一，摘要重算，须重新审批 | 同 ID 已存在则不覆盖 |
   | 已决提案 | 原状态、原版本、`linked_memory_id`；不带正文 | 只写历史，**不触发审批，也不写入记忆** |
   | 现行授权 | 授权种类、主体、对象、授权人、时间 | Home 已有撤权记录时**撤权优先** |
   | 撤权 | 来自审计 `policy_revoke` 且当前无对应行的条目 | 写入 `memory_grant_revocation`；默认种子与以后的导入都不得补回，只有管理员新授权可以解除 |

4. **仓库绑定。** 发送端在取得旧库独占锁后重新打开 `canonical_root`，逐项比对规范路径、`(dev, ino)`、共用 Git 目录与最早根提交，全部相同才生成条目。Home 看不到该磁盘，因此只核对：设备取自 mTLS 身份而非条目；`object_format` 与 OID 长度相符；`repo_id` 若已登记，`trusted_root_oid` 与 `object_format` 必须一致，否则全批拒绝。Home 已有同一 `(repo_id, device_id)` 时保留 Home 的行；同一仓库有多个旧目录时取 `current = 1` 者，否则取最近绑定者，其余记为 `superseded`。**导入绑定不等于授权执行**：派发时仍按 §3.11 冻结根、由 Runner 重验。
5. **检查点与末批。** 末批（`last = true`）必须带 `M1ImportCheckpoint`；没有任何共享条目时，也要发送一个 `entries` 为空的末批。`shared_export_digest = SHA256("wovra/m1-shared-export/v1\0" || 按序拼接的全部 batch_digest || checkpoint_digest)`，`checkpoint_digest` 覆盖检查点的确定性编码。Home 在末批事务内依次：
   - 由 `import_batch` 与检查点重算 `shared_export_digest`；核对批次数、条目总数、各表总数，以及每个范围的有效、墓碑、提案条数；
   - 写入 `import_checkpoint`、每个范围一行 `import_checkpoint_scope`，并在 `import_row` 为每个范围各记一行 `m1_scrub` 与 `m1_memory_revision`；
   - 更新 `memory_scope_state`：`deletion_watermark` 加上检查点的值，`revision` 取 `max(当前值, revision_base) + 1`。不同来源的删除序号不可比较，因此相加而不取最大值；检查点主键保证只加一次；
   - 授权快照完整时，未列出者一律视为未授予；
   - 全部一致才把阶段推进到 `verified`，`import_run_verified` 触发器再核对一次。任一不符则整批回滚，返回 `INVALID_MESSAGE`。
6. **私密内容不得进入该命令。** 线上类型没有 `BuddyPrivate` 取值，检查点也只列 `user`、`project`、`task` 范围；发送端先按 `scope` 分流，并对无法判断的行整行隔离。发送端只向本机界面报告「有条目留在本机」，不向 Home 发送其数量。

**合并计数器的拆分。** 旧 `m1_memory_revision.revision` 在记忆、提案与授权表的每次写入时加一，`m1_scrub.pending_gen / done_gen` 在每次删除时加一（`m1/memory.rs:42-61`、`:796-800`），**都把私密与共享写入混在一起，无法从数值反推两边各占多少**。直接上传原值，或上传带空档的旧 `scrub_gen`、审计 ID，都会泄漏私密域的活动量，因此两侧重新起算：

| 项目 | Home（非私密） | `PrivateMemoryDb`（只在本机） |
| --- | --- | --- |
| 修订起点 | 每个范围 `revision_base = 1 + 该范围导出的有效、墓碑与提案行数`；授权不计入，由快照完整标记覆盖 | 原 `revision` 的完整值，不小于任何旧值；存入 `private_import_run` 密文 |
| 删除水位 | 每个范围的非私密删除数：墓碑行与可确定归属的共享 `memory_delete` 审计按记忆 ID 去重后计数。`shared_scrub_gen` 按旧 `scrub_gen` 的先后在该范围内从 1 连续重编 | `erased_through_gen = 原 done_gen` |
| 无法判断归属的删除 | 不上传，也不计入 | 计入本机，并在本机界面提示 |
| 切换后 | 按范围独立递增 | 独立递增；两侧数值不可比较，也不得合并 |

若旧库的全局水位非零、但找不到任何共享删除，各范围水位必须为 0，**不得用全局值代填**。

**导入用例（M4 必须自动化）：**

| 情形 | 必须成立 |
| --- | --- |
| 空共享导出：`entries` 为空，`user` 范围三项条数为 0、`deletion_watermark = 3` | 单个末批即可进入 `verified`；Home 水位增加 3，不生成任何记忆 |
| 缺少检查点、末批，或条目总数不符 | 不能进入 `verified`，可续传 |
| 末批已提交但 ACK 丢失，以新 `command_id` 重发 | 返回原回执；水位仍只增加 3，阶段与行数不变 |
| 同一批次号换了内容 | `ID_REUSED`，不改动已有数据 |
| 旧库只有私密删除 | 上传的水位与审计 ID 中看不出其存在 |
| 仓库目录已移动或根提交不符 | 本机隔离，不产生 `repo_binding` 条目 |

切换流程：取得 `engine.lock` 并停止旧写者 → 检查阻止项 → 生成一致副本（加密、只留本机）→ 写 `private.db`、校验并在其中记账 → 写 `HomeDb` 并校验 → 核对各表计数、摘要与墓碑 → 提交 `switched` → 安全擦除旧库、WAL 与临时副本 → 提交 `erased`。每步以 `import_run.stage` 续跑；`import_row` 与 `import_batch` 主键防止重复导入。提交 `switched` 后禁止回到旧库写入。

### 5.5 `BuddyPrivate` 的注入、撤权与来源规则

1. **所有** `BuddyPrivate` 内容，不论是否设置 `allowed_models`，注入模型时都要求 `BrokeredStrict`。`ScopedEgressSubscription` 与 `EGRESS_PROFILE_NONE` **一条也不能读**，包括标题、数量、摘要和检索命中提示，一律返回 `MEMORY_POLICY_DENIED`。
2. 每次注入前依次核验，任一不满足即拒绝：本机是条目的 `device_id`；`DeviceHoldsBuddy` 有效且未撤；`private_grant` 租期未到；条目未过期、未墓碑；目标模型在 `allowed_models` 内（为空表示不额外限制模型，**不表示可用其他出口**）；会话、任务与尝试仍有效；出口档为 `BrokeredStrict`。
3. **先标记，后注入。** `lead_turn.derived_from_private_memory` 位于 `HomeDb`，而 `PairedRemoteReplica` 没有 `HomeDb`，因此统一使用只含元数据的确认：
   - 设备发送 `MarkPrivateDerived`；Home 核对设备、`private_holder` 与会话，在一个事务内写入 `private_derived_mark`，并标记该轮次、尝试及其后续正文块、检查点与子代理，然后回 `MarkPrivateDerivedAck(accepted=true)`。
   - **收到确认之前不得读取明文，也不得发往代理。** 离线、超时、拒绝或策略代次不符都放弃注入；标记不进入 Outbox，不得先排队后注入。也可在创建轮次时由 Home 预先标记并随租约下发，效力相同。
   - `EmbeddedHome` 走同一函数，不走捷径。标记只能置真，不能清除；多标记一次无害，漏标记不可接受。
   - 消息不含记忆 ID、标题、条数或摘要。
4. **每次模型复用都重新授权。** 会话续接、检查点加载、子代理、重试、上下文压缩与工具实参回填，只要上下文带有派生标记，就按第 2 条重新核验；会话换用其他出口档时必须新开上下文。
5. **撤权与离线**：`PrivateHolderRenew` / `PrivateHolderLease` 维护短期持有租约，默认 24 小时，由 Home 的 `private_holder` 控制。租约到期即锁定读取；收到 `REVOKED` 立即停止注入、关闭相关代理流并清除内存缓存，**只销毁该 Buddy 的密钥**（§5.3 规则 6），完成后才以 `erase_confirmed = true` 回报。同机其他 Buddy 不受影响。设备被整体撤销、无法回连时，Home 显示「销毁未确认」，不得显示为已清除。Home 因此会知道哪台设备持有哪个 Buddy 的私密域，但不知道内容与数量。
6. **来源规则保持不变**（`m1/memory.rs:224-251`、`:342`），迁移后在 Home 与本机两侧执行：Worker 每次调用都核对活跃尝试，只能访问自己的 Buddy、获授权的项目和本次任务笔记；网页与仓库文本**只能提议 `Project` 事实**，且不得携带 `allowed_models`、过期时间等策略字段；Worker 自称来自用户的来源改记为 `WORKER_PROPOSAL`；任何记忆或提案都不能修改策略与授权表。

### 5.6 对象图、保留与摘要域

**摘要分两类，字段名必须可区分：**

| 类别 | 算法 | 字段 |
| --- | --- | --- |
| 对象引用 | `SHA256(原始字节)`，64 位小写十六进制；即 `ObjectStore` 的键 | `*_sha256`、`*_object`，以及沿用旧名的 `manifest_digest` |
| 契约摘要 | `SHA256("wovra/<类型>/v<n>\0" \|\| 规范编码)` | 其他 `*_digest`：`plan_digest`、`params_digest`、`binding_digest`、`input_digest`、`result_digest`、`content_digest`、`test_digest` |

契约摘要**不能**拿去查 `ObjectStore`，对象引用也不能充当绑定摘要。两者同时存在时（如 `plan_digest` 与 `plan_object`），读取后先验原始字节，再解码并重算契约摘要。

**具名根**（SQL 列或 JSON 具名字段；不扫描正文中的十六进制串）：

| 根 | 字段 → 种类 | 保留期 |
| --- | --- | --- |
| `task.body` | `input` → `m3_task_payload` / `_v2`；`manifest` → `artifact_manifest` | 任务保留期 |
| `attempt.body`、`quarantine` | `manifest` → `artifact_manifest`；`checkpoint_object` → `checkpoint` | 同上 |
| `graph_plan.plan_object` | → `graph_plan` | 图保留期，含旧版本 |
| `task_graph.body` | `baseline_manifest_sha256` → `baseline_manifest` | 同上 |
| `verification_job.input_object` | → `verification_job_input` | 未结作业不得回收 |
| `verification_job_receipt.result_object` | → `verification_job_result` | 图或任务保留期 |
| `effect_v2` | `request_object` → `effect_request`；`diff_object_sha256` → `integration_diff` / `effect_diff`；`test_log_object` → `verify_log` | 审计保留期；`SENDING` / `UNKNOWN` 永不回收 |
| `approval_v2.body` | `review_object` → `effect_approval` | 同上 |
| `publish_authorization` | `candidate_bundle_sha256`、`diff_object_sha256`、`test_log_object` | 同上 |
| `object_upload_slot` | 已提交的 `sha256` → 槽种类 | 绑定前保留到租约到期后 24 小时 |
| `feed_object_ref` | `sha256` → `snapshot_event` / `snapshot_block`，种类取自 `kind` 列；`feed_snapshot_page` 与批次中的摘要必须全部在此登记 | 许可到期前不得回收，到期后删行并回收。**不进入备份**：快照与许可在恢复时一律作废，正文可由 `event`、`item`、`block` 重新生成 |
| 旧 `m3_verification_assignment`、`m3_verify_receipt`、`object_session_ref`、`migration_quarantine` | 沿用现有字段 | 旧表删除前 |

**递归边：**

| 种类 | 子引用 |
| --- | --- |
| `m3_task_payload_v2` | `baseline_manifest_sha256` → `baseline_manifest`；`input_objects[]` → 各自声明的种类。**不再是叶节点**（现状见 `store/backup.rs:171-176`） |
| `m3_task_payload`（v1） | 没有对象字段，保持叶节点；其余字段不扫描 |
| `baseline_manifest` | `root_bundle_sha256` → `root_bundle`；`upstream_artifacts[]` → `artifact_manifest`；`composed_bundle_sha256` → `composed_bundle` |
| `artifact_manifest` | 沿用现有边：包、补丁、日志、`restricted_snapshot_manifest` |
| `restricted_snapshot_manifest` | 沿用现有边：外置条目 → `raw_blob` |
| `verification_job_input` | `artifact_manifest_sha256`、`baseline_manifest_sha256`、`ordered_parents[].artifact_manifest_sha256`、`write_set_sha256` → `raw_blob`、`candidate_bundle_sha256`、`upstream_receipts[]` → `verification_job_result` |
| `verification_job_result` | `log_object_sha256` → `verify_log`；`candidate_bundle_sha256` → `candidate_bundle`；`diff_object_sha256` → `integration_diff`；`composed_bundle_sha256` → `composed_bundle`；`conflict_manifest_sha256` → `conflict_manifest` |
| `effect_request` | `params_object_sha256` → `effect_params`；`diff_object_sha256` → `effect_diff` |
| `effect_approval` | 所展示的 `effect_request`、`integration_diff` / `effect_diff`、`verify_log`、`candidate_bundle` |
| `graph_plan` | 叶节点：`GraphPlan` 不含对象字段，其基线由 `task_graph.body` 直接作根 |
| `root_bundle`、`composed_bundle`、`candidate_bundle`、`conflict_manifest`、`snapshot_event`、`snapshot_block`、`integration_diff`、`verify_log`、`checkpoint`、`effect_params`、`effect_diff`、`raw_blob` | 叶节点 |

**两种包不可互换：** `composed_bundle` 是多个父节点合成的**执行基线**，只由 `compose_baseline` 产出，只被 `baseline_manifest` 引用；`candidate_bundle` 是**待发布候选**，只由 `build_candidate` 产出，是发布者唯一可读的对象。槽、作业结果、边表与对象登记使用同一名称。`snapshot_event` / `snapshot_block` 是可重建的 feed 正文，按叶节点处理；其中的业务对象由各自的业务根保留。

规则：

1. 备份、GC、恢复校验和 `HomeDb::missing_objects()` 共用同一份边表与同一个遍历函数。新增种类必须同时登记边或声明为叶节点，否则编译期穷尽匹配不通过。
2. 具名字段存在但格式非法、父子种类不符、出现环或超过 64 层，均视为损坏。现有 `insert_typed_ref` 忽略非法摘要，须改为报错。
3. **GC**：先在事务内收集全部根并递归标记，再删除未标记且超过 24 小时的对象；备份、有效快照、已签发凭证与上传中的槽都会钉住相应对象。GC 与登记新引用互斥，避免边标记边新增。遇到未知种类时整轮放弃删除。
4. **恢复**：任一可达对象缺失或摘要不符，**拒绝把备份标为可激活**，不得降级为警告。只读查看仍可进行，并列出缺失对象与引用路径。
5. 归档超期后可删除日志与 Diff，但须先把引用它的根一并转为墓碑；不允许留下悬空引用。

## 6. 错误码与恢复门禁

### 6.1 新增 `ErrorCode`

| 编号 | 名称 | 触发 | 接收方动作 | 旧端映射 |
| --- | --- | --- | --- | --- |
| 7 | `ASSIGNMENT_STALE` | 作业到期、被替代或任务已离开对应状态 | 停止作业，丢弃结果，另发 `verification_job_release` 交回退出证据（§4.5） | `STALE_LEASE` |
| 8 | `SNAPSHOT_EXPIRED` | 快照过期、增量断档或权限代次变化 | 丢弃整批暂存，重新申请 | `CURSOR_EXPIRED` |
| 9 | `INPUT_UNSETTLED` | `Complete` 时仍有 `ASSIGNED` / `UNCERTAIN` 输入（其他未结状态按 §3.8 转交） | 保持任务打开，进入核查 | `RESULT_UNKNOWN` |
| 10 | `STOP_UNPROVEN` | 旧实例退出未证实时要求复工或重派，或成功结果附带 `indeterminate` | 等待证据或人工隔离 | `RESULT_UNKNOWN` |
| 11 | `COST_UNKNOWN` | 费用无法确认 | 保留额度，禁止自动重发 | `RESULT_UNKNOWN` |
| 106 | `SELF_VERIFY_FORBIDDEN` | 同机自验不满足 §2.3，或自验结果尝试无人值守发布 | 等待第二台主机或在线人工审批 | `PERMISSION_DENIED` |
| 107 | `EGRESS_DENIED` | 模型、路由或出口档不在授权内 | 终止请求，不切换到更宽的出口 | `PERMISSION_DENIED` |
| 108 | `PRESENCE_REQUIRED` | 订阅档缺少本人确认或在场租约 | 关闭隧道，等待本人确认 | `PERMISSION_DENIED` |
| 109 | `MEMORY_POLICY_DENIED` | 记忆与模型、设备或出口档不匹配 | 不注入；提示可用出口 | `PERMISSION_DENIED` |
| 110 | `ROLE_FORBIDDEN` | 当前 `wovrad` 角色不允许该操作 | 不重试，不自动换角色 | `PERMISSION_DENIED` |
| 111 | `BASELINE_UNAVAILABLE` | 前置对象缺失、仓库身份不符或存在多个公共祖先 | 暂停，等待人工处理 | `NOT_FOUND` |

`NoIndependentVerifierAvailable` 是等待原因（`WAIT_REASON_NO_INDEPENDENT_VERIFIER`），不是错误。本机边界另有 `ERR_ROLE_MISMATCH`、`ERR_ROLE_REQUIRED`、`ERR_ROLE_CONFLICT`、`ERR_PUBLISH_PATH_REMOVED`、`ERR_HOME_LOCKED`、`ERR_PRIVATE_KEY_UNAVAILABLE`、`ERR_MIGRATION_BLOCKED`；它们不进入线上枚举。`local.proto` 的 `LocalErrorCode`（另增 `UNSUPPORTED = 9`）与 `FfiError` 须一对一映射上表，未知值显示为通用失败，不得当作可重试。

### 6.2 冲突、未知与重试

| 情况 | 自动重试 | 规则 |
| --- | --- | --- |
| 帧未送达、无业务回执 | 是，原 ID + 原字节 | 先 `Query`，再重发 |
| `VERSION_CONFLICT` | 否 | 展示当前状态，由用户重新决定 |
| `ID_REUSED` | 否 | 视为程序错误或攻击，记审计 |
| `ASSIGNMENT_STALE` | 结果否；作业可由 Home 重派 | 先证明停止，再签发新 `assignment_id` |
| `UNCERTAIN` 输入 | 否 | 用户以 `ResolveUncertainInput` 选择跳过、确认已生效，或以新输入替换 |
| 作用 `SENDING` 无响应 | 否，只查询 | 转 `UNKNOWN`；弱一致 `404` 不算未发生 |
| 发布失联 | 否 | 依次核对新 ref、候选 SHA、发布者凭证；都无法核对则冻结 |

### 6.3 备份恢复三阶段门禁

`HOME_MODE_RESTORED_READ_ONLY → HOME_MODE_RESTORED_ISOLATED → HOME_MODE_ACTIVE`

| 项目 | `RESTORED_READ_ONLY` | `RESTORED_ISOLATED` | `ACTIVE` |
| --- | --- | --- | --- |
| 进入条件 | 备份恢复完成 | `RecordIsolationProof` 已提交 | `ActivateRestoredHome` 已提交 |
| 旧设备证书读写、同步 | 拒绝 | 拒绝 | 仅限重新注册的设备 |
| 本机管理员 | 仅记录隔离证明 | 撤权、受限重新注册（见下）、核销、检查 | 正常 |
| 派单、作业、审批、发布 | 拒绝 | 拒绝 | 允许 |
| `ProbeRemote`、推送等外呼 | **出口处硬拒绝** | **出口处硬拒绝** | 允许 |
| 旧 `ConfirmIsolation`（WSS、HTTP、本地 RPC、CLI） | 返回 `UNSUPPORTED` | 返回 `UNSUPPORTED` | 返回 `UNSUPPORTED`；仅可重放激活前已有的回执，不产生任何状态变化 |

激活须在同一事务内逐项确认：

| # | 条件 | 不满足时 |
| --- | --- | --- |
| 1 | `restore_isolation_proof` 有当前 `restore_instance_id` 的有效证明 | 保持原阶段 |
| 2 | 备份后的撤权日志已应用，旧邀请已清空 | 保持 `RESTORED_ISOLATED` |
| 3 | 删除水位已核对；缺失水位的敏感域已隔离 | 同上 |
| 4 | 全量递归对象闭包校验通过 | 同上 |
| 5 | **当前恢复实例的每个阻断项都有对应核销记录，且逐项匹配发送或预算代次** | 同上；没有「冻结后激活」这一选项 |
| 6 | 恢复前全部 `attempt` 与作业已转停止待证，槽位与路径锁已还原 | 同上 |
| 7 | **本实例的核销阶段已提交**：`stage = 'reconciled'`、`reconcile_stage_committed = 1`，且 `reconciled_instance_id` 等于当前 `restore_instance_id` | 同上；**没有未核销项不等于核销已执行** |

**核销阶段必须单独提交。** `home.restore.reconcile` 依次应用撤权日志、清空旧邀请、核对删除水位、校验对象闭包、还原停机待证，**再把全部 `open` 子额度转为 `cost_unknown`**，最后扫描生成 `restore_item`；每步完成才置对应标记，并记下所用的撤权与删除水位。全部标记为 1 且没有未核销的阻断项时，才在一个事务内写入 `reconcile_stage_committed = 1` 与实例 ID。它是 `RESTORED_ISOLATED` 内的 Home 内部阶段，不改变线上 `HomeMode`。扫描未执行、中途崩溃或标记来自上一次恢复，都不能激活；重新恢复会生成新的 `restore_stage` 行，全部标记归零。

**`open` 子额度一律先冻结。** 备份中的 `open` 只说明 Home 当时还没收到结算：Runner 可能在备份前后已经花费，而请求行、用量事件都没有送达。因此**没有请求行不等于没有花费**，不得按未使用释放。转换、枚举与 `items_scanned = 1` 在同一个事务内完成；`(attempt_id, allowance_gen)` 只冻结一次，中断后要么全部重来，要么全部已生效：

```sql
-- restore scan：全部语句以 items_scanned = 0 为前提，重放不产生任何变化
BEGIN IMMEDIATE;
UPDATE budget_request SET state = 'unknown' WHERE state = 'held' AND EXISTS (SELECT 1 FROM restore_stage WHERE id = 1 AND items_scanned = 0);
UPDATE budget_allowance SET state = 'cost_unknown' WHERE state = 'open' AND EXISTS (SELECT 1 FROM restore_stage WHERE id = 1 AND items_scanned = 0);
INSERT INTO restore_item (restore_instance_id, item_kind, item_id, generation_key, blocking, max_units, detail_json)
  SELECT s.restore_instance_id, 'billing', r.sub_allowance_id, r.sub_allowance_id || ':' || r.request_id, 1, r.held_units, '{}'
  FROM restore_stage s JOIN budget_request r ON r.state = 'unknown' WHERE s.id = 1 AND s.items_scanned = 0;
INSERT INTO restore_item (restore_instance_id, item_kind, item_id, generation_key, blocking, max_units, detail_json)
  SELECT s.restore_instance_id, 'billing_allowance', b.sub_allowance_id, b.attempt_id || ':' || b.allowance_gen, 1, b.remainder, '{}'
  FROM restore_stage s JOIN budget_remainder b ON b.state = 'cost_unknown' AND b.remainder <> 0 WHERE s.id = 1 AND s.items_scanned = 0; -- 负数违反 CHECK，整体回滚
UPDATE budget_allowance SET state = 'settled', used_units = granted_units WHERE state = 'cost_unknown'
  AND EXISTS (SELECT 1 FROM restore_stage WHERE id = 1 AND items_scanned = 0)
  AND sub_allowance_id IN (SELECT sub_allowance_id FROM budget_remainder WHERE remainder = 0 AND open_requests = 0); -- 已证实用尽
-- 其他种类（effect、publish、intent 等）也在此处写入 restore_item
UPDATE restore_stage SET items_scanned = 1 WHERE id = 1 AND items_scanned = 0;
COMMIT;
```

| 恢复时的状态（额度 100） | 冻结结果 | 激活 |
| --- | --- | --- |
| `open`，没有请求行 | `billing_allowance` 100 | 核销前阻断 |
| `open`，已结算 30，未知请求 50 | `billing` 50 与 `billing_allowance` 20 | 两项都核销前阻断 |
| `open`，`used_units = 40`，没有请求行 | `billing_allowance` 60 | 核销前阻断 |
| `open`，请求已结算满 100 | 直接 `settled`，不生成条目 | 不因此阻断 |
| 扫描事务提交前崩溃 | 全部回滚，仍为 `open` | 阻断；重跑后只冻结一次 |
| 核销一项后崩溃 | 冻结值与已写核销都保留，重跑扫描不重算 | 剩余项核销前阻断 |

**阻断与非阻断。** 恢复完成时，由 Home 扫描全库生成 `restore_item`，操作者不能删除条目或修改分类：

| 类别 | 条目 | 是否阻断激活 |
| --- | --- | --- |
| 外部作用 | `effect`：`SENDING`、`UNKNOWN` | **阻断** |
| 费用（请求） | `billing`：每个 `held` / `unknown` 请求一项 | **阻断** |
| 费用（子额度） | `billing_allowance`：`cost_unknown` 子额度（含由 `open` 转来的）中**没有任何请求能解释的剩余部分**，每个子额度一项 | **阻断** |
| 发布 | `publish`：`outcome` 为空或 `INDETERMINATE` | **阻断** |
| 意图 | `intent`：已消费许可但没有结果、已提交但未确认执行的动作 | **阻断** |
| 未登记的种类、无法解析的条目 | 任意 | **阻断**（默认值） |
| 待发命令草稿、已过期审批、分页快照、已隔离的旧记忆域 | `draft_command`、`expired_approval`、`feed_snapshot`、`isolated_memory` | 不阻断；分别转待复核、作废、丢弃、保持隔离 |

- 阻断项只能以 `happened` 或 `absent` 加证据核销；两种费用项另可选 `charged_max`，即按该项的 `max_units` 计入已用（规则见下）。核销按实际状态写入终态：`absent` 的作用也不自动重发，须重新审批。
- **不能核清就不能激活。** 冻结只是在 `RESTORED_ISOLATED` 中的停留状态，不是核销结果。界面显示阻断清单；用户可以继续取证，或放弃本次恢复并新建 Home。
- **按恢复实例隔离**：`generation_key` 对作用与发布取 `send:<send_gen>`，对 `billing` 取 `<sub_allowance_id>:<request_id>`，对 `billing_allowance` 取 `<attempt_id>:<allowance_gen>`（从最右侧冒号分割），对意图取其持久代次；v1 作用取 `v1-send:<sends>`。同一备份再次恢复会得到新的 `restore_instance_id`，旧证明与旧核销只作历史，不参与新一次激活判断。
- **父额度与请求不得重复计费。** 扫描时按下式冻结剩余部分，写入 `billing_allowance` 项的 `max_units`：

  ```text
  remainder = granted_units − max(used_units, Σ(已结算请求的 final_units)) − Σ(held / unknown 请求的 held_units)
  ```

  | 例：`granted = 100`，已结算 30，一个未知请求占用 50 | `max_units` | 全部选 `charged_max` 后 |
  | --- | --- | --- |
  | `billing`（该请求） | 50 | 计 50 |
  | `billing_allowance`（该子额度） | 100 − 30 − 50 = 20 | 计 20；合计 30 + 50 + 20 = 100，**恰为上限，不超出** |

  `remainder = 0` 时不生成子额度项，子额度随最后一个请求核销而结清，没有未知请求时在扫描事务内直接结清；为负视为数据损坏，拒绝恢复。`cost_unknown` 且从未登记请求时，剩余部分即全部未用额度。
- **核销与记账同一事务**：写入证据、`charged_units`、请求终态、子额度 `used_units`、父账户 `reserved_units → used_units`；`restore_resolution` 主键保证每项只计一次，重放返回原结果。`happened` 填实际金额，`absent` 填 0，都不得超过 `max_units`。该子额度全部项目核销后置 `settled`，余款才释放。
- 激活检查即下列查询结果为 0，与状态切换在同一事务内。第一部分统计未核销的阻断项，第二部分在核销阶段未为**当前实例**提交时加 1；第三部分直接统计未结算的子额度与请求，即使扫描漏项也会阻断：

```sql
SELECT (SELECT count(*) FROM restore_item i JOIN restore_stage s ON s.id = 1 AND s.restore_instance_id = i.restore_instance_id
    LEFT JOIN restore_resolution r USING (restore_instance_id, item_kind, item_id, generation_key)
    WHERE i.blocking = 1 AND r.resolution IS NULL)
  + (SELECT NOT EXISTS (SELECT 1 FROM restore_stage s JOIN restore_isolation_proof p USING (restore_instance_id)
    WHERE s.id = 1 AND s.stage = 'reconciled' AND s.reconcile_stage_committed = 1 AND s.reconciled_instance_id = s.restore_instance_id))
  + (SELECT count(*) FROM budget_allowance WHERE state <> 'settled') + (SELECT count(*) FROM budget_request WHERE state <> 'settled');
```

**`RestrictedReenrollStage`** 只在 `RESTORED_ISOLATED` 内可用，只允许：生成新邀请、批准设备重新配对、签发新设备证书、轮换 Home 注册凭证与 `device_route_ticket`、撤销设备。**不允许**读取或同步任何会话与记忆、提交命令、派单、审批、发布、修改策略，也不允许打开 U4 或订阅出口开关。重新注册的设备在激活前只能得到 `Welcome(mode = RESTORED_ISOLATED)`。

**关闭旧激活入口。** 现状有多个入口可一步激活，必须全部停用，而不只是界面隐藏：`POST /v1/admin/home/confirm-isolation`（`net/server.rs:5203`，改为返回 410 与 `UNSUPPORTED`）；WSS `Command::ConfirmIsolation`（`net/server.rs:3056` 分支与 `core/home/client.rs:327-333`）；`confirm_isolation_tx`（`store/home.rs:1006`）；本地 `m3.home.confirm_isolation`（`wovrad/m3_rpc.rs`）；CLI `home confirm-isolation`（`cli/main.rs:812`）。`precheck-isolation` 可保留为只读检查。能写入 `HOME_MODE_ACTIVE` 的只有新建 Home 与 `ActivateRestoredHome`，由 `HomeState` 的状态转换表统一限制。

恢复时还会生成 `ProbeRemote`（`core/home/lifecycle.rs:226-228`）。外呼禁令须在动作执行出口实现，不能只依赖调用方不触发。

## 7. macOS 沙箱契约

1. **profile 以 `(deny default)` 为底**，路径经 `realpath` 规范化后作为参数传入，不拼接未转义文本。实测 `/tmp/...` 写法不匹配 `/private/tmp/...`，结果是拒绝。
2. 只读快照：工作区只有 `file-read*`；写入仅限本次尝试的 `scratch_tmp` 与 `/dev/null`。
3. 网络默认拒绝。实测以下三种规则写法等价有效，统一采用第二种，语义最明确：

   ```scheme
   (allow network-outbound (local unix-socket (literal "<sock>")))   ; 有效
   (allow network-outbound (remote unix-socket (literal "<sock>")))  ; 有效，采用
   (allow network-outbound (literal "<sock>"))                       ; 有效
   ```

4. 桥优先使用继承的 `socketpair` / stdio fd：在 `(deny network*)` 且无任何例外时仍可通信，路径也不会暴露。适配器取得 fd 后立即设置 `FD_CLOEXEC`；实测经 `exec` 启动的工具子进程随后得到 `EBADF`。**该结论只覆盖 `exec`**：`fork` 之后、`exec` 之前的子进程仍持有此 fd，只 `fork` 不 `exec` 的子进程会一直持有。因此适配器须用 `posix_spawn`（`POSIX_SPAWN_CLOEXEC_DEFAULT`）或在 `fork` 后立即关闭并 `exec`；代理另须核对对端与一次性凭证，不能把 `CLOEXEC` 当作唯一边界。
5. 只能用路径 UDS 时，socket 目录对沙箱只读，路径不超过 103 字节；代理逐连接用 `LOCAL_PEERPID` 核对适配器 PID 与启动时间，并要求一次性凭证。单一回环端口在技术上可用，但无法识别工具子进程，只作最后选择。
6. 不嵌套 `sandbox-exec`。每个引擎登记 `sandbox_owner = outer | engine`，两者不能同时启用。
7. Mac 工具链：只读放行 `xcode-select -p` 所属的 `.app`；`DerivedData`、模块缓存和临时目录全部指向本次尝试的 `scratch_tmp`。`xcrun` 会提示无法写入系统缓存，不影响退出码。
8. 停止证明：先关闭代理流，再终止进程组，然后按 `(pid, 启动时间)` 核验全部已登记后代。发现脱离者、无法枚举，或**不能证明已登记集合就是完整后代集合**时，一律上报 `INDETERMINATE`。枚举为空不等于已证明退出：本次探针只核验了一个预先登记 PID 的后代。
9. Runner 启动自检至少覆盖：写工作区被拒、写兄弟目录被拒、外网被拒、非专属 UDS 被拒、专属通道可用、声明的工具链可运行。任一失败就降低上报等级。

## 8. 本文新增的补充裁决

以下内容 ADR-002 没有写明。为使契约可编码，本文已选定默认值，**需 Lead 复核**。

| 编号 | 裁决 | 理由 |
| --- | --- | --- |
| S1 | `host_id` 由 Home 签发，指纹只用于归并同机 | 自报值可伪造，不能作为独立性的依据 |
| S2 | U4 开关只存 `HomeDb`，不进仓库策略文件 | 仓库内容不得自授权限 |
| S3 | **撤回 r1 的「只看派发时」**。第二台合规 Mac 是否在线，在派发、执行前确认、首报接纳三处都重查。r3 补充：在线 Mac 按 `host_id` 单独计数，不排除上游主机；多台在线但都参与过上游时只能等待 | 与 ADR-002 §1.6 一致；代价是条件变化时要重跑一次 |
| S4 | 旧 `m3_verify_receipt` 降为只读历史，显示时从严标为 `SelfVerifiedSingleHost`；**不授予 U4 资格，不能复用或发布** | 旧数据没有主机证明，降级不能变成授权 |
| S5 | 新 ID 使用不含 `:` 的 `key_id` | 消除 `item_key` 歧义 |
| S6 | **撤回 r1 的「用 `CompactedBatch` 跳过」**。旧端在同一序号收到等价旧事件；协商特性集变化必须重取快照 | 跳过会让旧端升级后永久漏掉内容 |
| S7 | 新增 `snapshot_pages_v1` 特性 | ADR 定义了分页，但没有命名特性 |
| S8 | 新增 `verification_job_claim` / `claim_ack` 与 `renew_ack` | 初始租约可能迟到，须先确认再开工；半开连接下 Runner 需要自己的停机线 |
| S9 | 新增 `LeadOutcomeRecorded`，键为 `lead:<tid>:<turn_id>` | ADR 指定了 feed，但未给出条目键 |
| S10 | `TriggerReplan` 仅在线 | 它绑定当前 `graph_version`，离线排队几乎必然冲突 |
| S11 | 恢复三阶段只走本机管理 RPC，不新增线上命令 | ADR 要求仅本机受控入口 |
| S12 | 私密库采用行级 AES-256-GCM，每个 Buddy 一把数据密钥，且不建全文索引；撤权时同时更换设备主密钥 | 当前 SQLite 构建不含库级加密；明文索引会泄漏正文；共用一把密钥就无法只擦除一个 Buddy |
| S13 | `m1` 历史图归档留在原设备，Home 只存非私密索引与摘要 | 旧 Prompt 与日志可能含私密派生内容 |
| S14 | 工作区默认按高敏处理（`high_sensitivity = 1`） | 订阅档须由用户显式放开 |
| S15 | 未知输出使用预分配上传槽，凭证分五类（r3 新增 feed 外置正文） | 输出摘要无法预知，按会话授权又过宽；快照正文不属于审批、计划或任务产物，须有自己的归属 |
| S16 | 成功结论（含 `composed` 与 `merge_conflict`）必须附 `stopped`，`indeterminate` 时不写成功回执；**撤回 r2 的「旧代迟报可取其退出证据」**，封死后只认 `release` / `AttemptReport` 与操作者隔离 | ADR-002 §1.6 只允许 `Release` 回传旧指派的退出证据；矛盾首报的处理 ADR 未规定 |
| S17 | 执行与验证目录 nonce 都由 Home 签发 | 需要可比较的值；自行生成无法保证不重复 |
| S18 | 新增 `MarkPrivateDerived`、`PrivateHolderRenew` 及其响应 | 远端副本没有 `HomeDb`，需要仅含元数据的注入前确认与撤权回执。Home 因此知道哪台设备持有哪个 Buddy 的私密域 |
| S19 | 角色按 `(account, workspace, binding)` 记录，缺失时一律要求显式登记 | 全局角色文件与现有目录分区不符，且会误升为本机 Home |
| S20 | 恢复阻断项不能以冻结代替核销；费用允许按上限计入 | ADR §3.3 要求全部结清；费用按上限计入只会多算。子额度只核销请求无法解释的剩余部分，避免重复计费；核销阶段单独落盘，激活时必查。备份中的 `open` 子额度一律先按费用未知冻结，因为 Runner 用量可能从未送达 |
| S21 | 无法证明从未派发的 v1 验证行进入隔离 | 新建行与重置行逐列相同，不能猜测 |
| S22 | `InputRead` 覆盖的旧输入也迁为 `UNCERTAIN` | 它不是引擎消费证明；宁可请用户核对。核对入口为 `ResolveUncertainInput`，含没有投递行的旧输入 |
| S23 | 旧任务载荷与旧提交端点直接停用，不做兼容补全 | 缺省值会放宽路径与历史访问权限 |
| S24 | 无图任务须 `SUCCEEDED` 且有匹配的 `node_verify` 与 `build_candidate` 通过回执；图须处于待发布审批且有匹配的 `build_candidate` 与 `integrate_graph` 通过回执 | ADR 要求「已完成」的主体；`settled` 含失败，须另定可判定的条件 |
| S25 | 用户可把 `UNCERTAIN` 输入确认为已生效，并永久标记为用户确认 | 否则迁移来的输入只能跳过或重发，后者可能重复执行 |
| S26 | 撤销一个 Buddy 时同时更换设备主密钥并重新包裹其余密钥 | 仅删行无法保证旧的包裹副本不可用；其余 Buddy 的正文不必重写 |
| S27 | 远端迁移使用需 `Manage` 角色的专用导入命令，已生效的共享记忆保留原版本，不重新审批 | 重新提案会丢失墓碑、撤权与已决状态；导入前由用户在本机确认清单 |
| S28 | `LeadOutcome` 只以最近 `LeaseAck.task_rev` 接纳，签发版本改名 `launch_task_rev` 仅作审计 | 签发后版本必然推进，同一字段不能同时表示两者 |
| S29 | 旧库合并的修订号与删除代次不上传原值；Home 侧按共享范围重新起算，本机私库保留原值 | 原计数器混有私密写入，原值或空档都会泄漏私密活动量 |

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
- **T：确认 B4 及其解法。** 路径 UDS 会接受工具子进程，对端 PID 可以区分；带 `CLOEXEC` 的 fd 没有传给本次以 `exec` 启动的工具子进程。未测只 `fork` 不 `exec` 的情形，该结论不能外推（§7 #4）。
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

契约文本另经机器检查（r4）：§3 增量合入现有 proto 后可由仓库所用的 `protox` 0.10 编译；§1.2 通过 `tsc --noEmit --strict`；§5 与 §6.3 的五个 SQL 块在 v1 表结构之上、`foreign_keys = ON` 时执行通过（SQLite 3.54.0，仓库内置为 3.55.0），外键与完整性检查无异常。用内存库实测的约束包括：

- 把已有 `task_publish` 行的 `task_id` 改指图任务被拒，`UPDATE`、`INSERT OR REPLACE` 与 `UPSERT` 三种写法均如此；没有回执、回执失败、作业未结算、代次或候选不符、任务未成功、图已重规划时，写入发布授权均被拒；
- 停机未证实时，释放槽位、释放路径锁、结算与重派均被拒；只有以 `release` 或 `operator` 解除后才可继续；
- 没有投递行的旧输入可裁决并替换；过期投递号与重复裁决被拒；同一输入由尝试 A 转交 B；
- 未提交核销阶段、标记来自旧恢复实例或仍有未核销项时，激活查询不为 0；父额度只计剩余部分，超额与重复计费被拒；
- 恢复出的 `open` 100 单位子额度在没有请求行、已有部分用量、扫描或核销中断三种情形下，未核销前激活查询始终大于 0；重跑扫描不改变冻结值；
- 空共享导出携带非零删除水位可通过核对；末批重放不重复累加水位；缺批、条目数不符时不能进入 `verified`；仓库绑定与每个范围的检查点行可写入；
- 撤销 Buddy A 的密钥后，B 的密钥与密文仍在；v1 验证行按三类迁移且无 `NOT NULL` 错误。

这些检查只说明文本自洽，**不代表功能已实现**；§4.5 的崩溃重启用例、§5.3 的密钥销毁与钥匙串操作、`task_rev` 与 U4 的三处判定都没有可运行的实现，须在 M4 编码时自动化。

## 10. Windows PC（Columbula）实机探针样本

以下数据采自 2026-12-28 的真实 Windows 主机 `Columbula`，由远端探针 Worker 实测，没有用 macOS 结果或推断代填。

> **审阅注（r2）。** 「Raw samples」代码块为原始引文，逐字保留，其中的 `PASS` 是探针执行者当时的措辞，**不是本文的门禁结论**。本文采用的结论以下表为准，差异如下：
>
> - **Area 1 目录**：探针先建目录，再调用 `SetAccessControl`。它证明**最终** ACL 正确，**不证明创建瞬间即受保护**；期间存在继承 ACL 的窗口。ADR-002 §3.1 要求「创建时即设」，尚未满足。
> - **Area 1 管道**：`NamedPipeServerStreamAcl.Create` 在创建时传入 ACL，单 SID 创建有证据。另一用户连接、远程连接、PKI 文件与备份文件均**未测**。
> - **Area 2**：没有发行版，`bwrap`、UDS 桥与 ext4 全部为 BLOCKER。
> - **Area 3**：只证明 WebView2 运行时与工具链存在。**没有构建或测试任何一种壳**；Windows 双壳 G5 未验证，签名证书状况未知，待 M7。

| 探针 | 原始证据摘要 | 结论 |
| --- | --- | --- |
| 环境 | `Microsoft Windows NT 10.0.26300.0`（10.0.26300.10253）、PowerShell 7.6.11、`whoami /user`: `columbula\black`（`S-1-5-21-637598550-2432279957-2957888727-1001`）；WSL 2.6.3.0 / Kernel 6.6.87.2-1 / WSLg 1.0.71（默认 WSL2，WSL1 关闭，但已安装发行版为 0）；Node `v24.14.0`、Git `2.51.0.windows.1`、`rustc`/`cargo 1.100.0`（位于 `%USERPROFILE%\.cargo\bin`，不在默认非交互 PATH） | **PASS**（附 PATH 注意项；WSL 发行版缺失见下行） |
| SID DACL | 临时目录经 `.NET BCL` `[System.IO.FileSystemAclExtensions]::GetAccessControl/SetAccessControl` 保护并清理多余 ACE 后：`AreAccessRulesProtected=True`、`ACE_Count=1`，仅当前用户 SID `FullControl`（`ContainerInherit, ObjectInherit`, `IsInherited=False`）；Named Pipe 经 `NamedPipeServerStreamAcl.Create`：`Pipe_Created=True`、`Pipe_ACE_Count=1`，仅当前用户 SID `FullControl`。注：另一用户与远程管道拒访及 PKI/备份落盘待 M6 专项实测 | **部分 PASS**：目录仅证明最终 ACL，管道证明创建时单 SID；创建即保护（目录）、跨用户、远程、PKI、备份**未测** |
| WSL2 `bwrap` | `wsl -l -v` 退出码 `-1`（`适用于 Linux 的 Windows 子系统没有已安装的分发。`），因此无法进入发行版实测 `bwrap` 与 `setsid` 后代清理 | **BLOCKER**（需先 `wsl --install -d Ubuntu-24.04`、装 `bubblewrap` 并核查 Ubuntu 24.04 `kernel.apparmor_restrict_unprivileged_userns`，与 ADR-002 §3.1「WSL2 默认关闭、真机验收后放开」完全一致） |
| WSL2 UDS 桥 | 依赖 WSL2 发行版与 `bwrap` 验收 | **BLOCKER**（随 WSL2 发行版阻塞） |
| 文件系统 | 依赖 WSL2 发行版（需实测 ext4 `df -T ~` 与禁止 `/mnt/c`） | **BLOCKER**（随 WSL2 发行版阻塞） |
| 主机身份 | Windows/WSL2 归并为同一 `host_id` 的实机提取待 WSL2 发行版安装后核验 | **未测**（随 WSL2 发行版阻塞） |
| 服务与休眠 | 无登录启动、注销存活、休眠唤醒时钟与每日加密备份待 M6 实机验收 | **未测**（M6 门禁项） |
| 双壳 G5 | 注册表已命中 `Microsoft Edge WebView2 Runtime` Evergreen `159.0.4402.78`；Node `v24.14.0`、Rust/Cargo `1.100.0` 可用；Electron fuses 与 Windows 代码签名证书待 M7/打包实测 | **仅前置 PASS**：双壳 G5 **未验证**，签名状况**未知**，待 M7 |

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

## 11. Astra 审查闭合对照

「处置」指契约文本已修订，**不代表功能已实现**；是否闭合由复审判定。

### 11.1 第一轮：r1（`7aa33b6`），`FAIL`（7 P0 / 7 P1）

第二轮复审确认其中 5 项完全闭合，其余在 §11.2 继续处置；两表不一致时以 §11.2 为准。

| # | 级别 | 问题 | 处置位置 | M4 起须有的验收用例 |
| --- | --- | --- | --- | --- |
| 1 | P0 | 发布入口未闭合 | §4.6、§5.2 `task_publish` / `publish_authorization`、S4 | 每个旧入口均被拒；图节点单独发布被拒；旧回执不能换授权；候选缺失时报错而不重建；同一授权并发消费只有一次成功 |
| 2 | P0 | 作业授权与对象闭包 | §4.2–4.4、§5.2 | 到期瞬间的首报、续期与分块上传均被拒；跨会话、跨指派摘要被拒；归属缺失不回落 `main` |
| 3 | P0 | 停机与重启不守恒 | §4.3、§4.5 | 租约迟到不开工；`indeterminate` 不释放槽位；重启后旧代 `Release` 与回执重发可用；每条复工路径都经过门禁 |
| 4 | P0 | U4 授权不闭合 | §2.3、§5.2 `self_verify_grant`、S3 | 派发后第二台 Mac 上线，在 claim 与首报处分别被拒；单证书合法自验可通过；未绑定被拒；换绑撤销许可 |
| 5 | P0 | 输入账 | §3.4、§3.5、§3.8、§5.2 | 五种未结状态分别遇到 `Complete`；A 转交 B；断线转 `UNCERTAIN` 不重发；旧输入迁移 |
| 6 | P0 | 私密内容与撤权 | §5.3–5.5、§3.5、S18 | 无模型限制的私密条目在订阅档同样被拒；标记未确认不注入；Home 库中检索不到私密摘要与计数；`TaskNote` 映射与隔离 |
| 7 | P0 | 恢复激活条件 | §5.2、§6.3、S20 | 任一阻断项未核销即无法激活；同一项二次恢复互不影响；全部旧入口返回 `UNSUPPORTED` |
| 8 | P1 | 知情审批字段 | §1.2、§1.3、§3.5 | 桌面与 iOS 均能展示并回传全部绑定字段；换代后旧确认作废；离线取消拦截晚到建图 |
| 9 | P1 | 角色边界 | §2.2、§5.2 `home_role`、S19 | 角色文件丢失不升权；CLI 与桌面同开一个 Home 时后者失败；远端副本离线到期后锁读 |
| 10 | P1 | 协商与快照 | §3.1、§3.9、S6 | 旧端升级后补齐旧投影期间的内容；`H+1` 断档整批重取；超限尾块、批次与 HTTP 详情走引用 |
| 11 | P1 | 四层版本与建图约束 | §3.10、§3.11、§5.2 `graph_node` | 每一层的旧格式拒绝；所有建图入口得到相同准入结果；`task_rev` 不符的 `LeadOutcome` 被拒 |
| 12 | P1 | v1 空验证行迁移 | §5.2 迁移脚本、S21 | 三类行各自去向正确，无 `NOT NULL` 错误，无编造身份 |
| 13 | P1 | 备份与 GC 对象边、`send_gen` | §3.6、§5.2 `effect_v2`、§5.6 | 每条边缺对象时恢复被拒；GC 不删未结作业与上传中对象；`send_gen` 各状态取值 |
| 14 | P1 | 证据夸大 | 文首、§0、§7 #4 / #8、§9.3、§10 | 不适用（文档修订） |

### 11.2 第二轮：r2（`dc21a08`），`FAIL`（2 P0 / 7 P1）

| # | 级别 | 问题（对应第一轮编号） | 处置位置 | M4 起须有的验收用例 |
| --- | --- | --- | --- | --- |
| 1 | P0 | 发布未要求主体成功与匹配的通过回执；`task_publish.task_id` 可改指图任务（#1） | §4.6 可发布条件、§5.2 `passed_receipt` / `publish_authorization_ready` / `task_publish_identity`、S24 | 失败但已结算、旧代次、其他候选、已重规划均不能发布；消费时重查无图归属；改写主体被拒 |
| 2 | P0 | 迟报可提供退出证据；`compose_baseline` 没有结论定义（#3） | §4.2 `outcome`、§4.3 #6、§4.5 迟到消息规则与崩溃用例、S16 | 无回执的旧代首报声称 `stopped`，槽位与路径锁仍不释放；仅匹配的 `Release` 或人工隔离可解除 |
| 3 | P1 | 无图 `node_verify` 无法满足身份约束；证据检查未分作业种类（#2） | §4.2 身份组合表、§4.4 证据表 | 无图验证两类身份均为 `null` 时接纳；`compose_baseline` 不要求退出码与日志 |
| 4 | P1 | 「第二台合规 Mac」混同于独立验证者（#4） | §2.3 `online_macs` / `independent`、S3 | 两台在线 Mac 均参与过上游时，在派发、claim、首报三处分别等待或拒绝 |
| 5 | P1 | `UNCERTAIN` 没有用户裁决入口；重派后的分配不可见（#5、#8） | §3.8 `ResolveUncertainInput`、§3.7 覆盖规则、§3.5 `InputAssigned.delivery_no`、S25 | 无投递行的旧输入三种选择；重复与过期裁决；`CARRIED_OVER` 后 B 的分配可见 |
| 6 | P1 | 私密密钥不能按 Buddy 擦除；远端迁移丢失墓碑与撤权（#6） | §5.3 规则 1、2、6、7；§5.4 `ImportM1NonPrivateBatch`；S12、S26、S27 | 撤销 A 时每步强杀，B 不受影响；重复批次幂等；墓碑、撤权、已决提案不复活 |
| 7 | P1 | 子额度没有代次标识且可能重复计费；核销阶段未落盘（#7） | §6.3 `billing_allowance` / 剩余部分公式 / 核销阶段、§5.2 `restore_stage`、S20 | 父子两项都按上限计入时总额恰为额度；没有未核销项但未执行核销时不能激活 |
| 8 | P1 | 外置快照正文没有读取归属；两种包名称不一致（#10、#13） | §4.4 (e) 与槽对应表、§3.5 `FeedObjectGrant`、§5.2 `feed_object_grant`、§5.6 | 跨设备、跨 feed、旧代次、过期许可读取被拒；超限尾块可完整读回；槽、结果与边表种类一致 |
| 9 | P1 | `LeadOutcome.task_rev` 含义矛盾（#11） | §3.4 `launch_task_rev`、§3.11 版本规则、S28 | 5 → 6 → 7 正常推进后以 7 接纳；以 5 提交、暂停后以旧值提交均被拒 |

### 11.3 第三轮：r3（`707f10e`），`FAIL`（0 P0 / 2 P1）

复审确认 §11.2 的第 1–5、8、9 项在契约层面闭合，第 6、7 项继续处置如下。

| # | 级别 | 问题（对应第二轮编号） | 处置位置 | M4 起须有的验收用例 |
| --- | --- | --- | --- | --- |
| 1 | P1 | 远端导入缺少仓库绑定、按范围的删除水位与修订起点（#6） | §3.5 `M1RepoBindingEntry` / `M1ImportCheckpoint`、§5.2 `import_batch` / `import_checkpoint*` / `memory_scope_state`、§5.4 规则 2、4、5 与计数器拆分、S29 | 空共享导出且水位非零；末批 ACK 丢失后重放；缺批与条目数不符；只有私密删除时不泄漏 |
| 2 | P1 | 恢复出的 `open` 子额度未被扫描，可在费用未知时激活（#7） | §6.3 扫描事务与激活查询、§5.2 `budget_remainder` / `restore_scan_ready`、S20 | 无请求行、部分用量、扫描中断、核销中断；每种情形核销前均不能激活 |
