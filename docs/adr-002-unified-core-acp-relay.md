# Wovra 架构决策 002（ADR-002）：统一权威内核、受控 ACP/MCP 代理、零信任密文中继与桌面壳重评

- **状态**：Accepted / Architecture PASS（2026-12-28 经用户拍板 U1–U5，并通过 GPT-6.3-Astra 5 轮源码对抗审查最终 `PASS`，可进入 M4a；审查记录：`t2iil8wduyc4909uzj1jg209` → `kdv43l1ryk5bv2mp6bb35i47` → `y10ust2svt294x1u7esuij6q` → `jhkbaf28brhmuhlpob0l4h6r` → 第 5 轮 `PASS`）
- **日期**：2026-12-28
- **前置基线**：[架构决策 001](architecture-decision.md)（含 §9 修订 R1–R7）、[M1 状态](m1-status.md)、[M2 状态](m2-status.md)、[M3 状态](m3-status.md)、[桌面打包与 Windows 支持](desktop-packaging-and-windows.md)
- **证据口径声明**：文中所有「既有现状」均对照本仓 `HEAD 1ef54f5` 源码核实；外部代码参考基线为 2026-12-28 核验的锁定提交：`LodyAI/acp-extension-core@9fc8d81d3bcd`（MIT，v0.4.0）、`LodyAI/acp-extension-codex@7ff0aa3f9a15`（Apache-2.0，v1.12.0）、`LodyAI/acp-extension-claude@97bf87944c39`（Apache-2.0，v0.79.0）；`yetone/alma-relay`（MIT）仅作零信任中继与流控设计参考，Wovra 独立实现 `wovra-relay`，不依赖其代码。文中严格区分 **历史已跑门禁**、**设计目标（待测预算）** 与 **待验证硬件项**；不以测试总数替代逐项安全与恢复门禁。

---

## 0. 用户已拍板的产品取舍与核心决策摘要

### 0.1 已确认的 5 项产品与信任边界拍板（2026-12-28）

| 编号 | 拍板事项 | 用户已确认的决定 | 边界与显式后果 |
| --- | --- | --- | --- |
| **U1** | 主 Home 部署形态（修订 ADR-001 R2/R3） | **家中常开 Windows PC 作为主用 Home**，独享公网 VPS 保留为并行可选形态 | 接受家庭停电或宽带中断期间手机/外出 MBP 仅能读取本地缓存与待发排队；[M3 状态](m3-status.md) 单列的物理原生 Windows Runner、海外 VPS 24h+ 与物理 iPhone Release 待测项继续独列，不以 WSL/家用 PC 替代 |
| **U2** | `BuddyPrivate` 记忆与云端模型边界 | **允许经可验证模型出口使用已授权的云端模型 API 推理**，不强制纯本地模型 | 私密正文仅存于授权设备独立加密私库，不上传 Home 或其他 Runner，仅从持有私库的授权设备经可验证模型出口（`BrokeredStrict`）发送所需片段；**明确声明**：发往云端模型的内容无法收回，派生会话按目标会话可见性流转并在首次注入前持久标记 `derived_from_private_memory` |
| **U3** | 首版（M5）支持订阅制 CLI | **必须支持**（用户日常主力为 Codex / Claude 订阅制） | M5 同时交付 `BrokeredStrict`（API Key 严格代理）与 **`ScopedEgressSubscription`**（订阅制 CLI）；后者默认关闭、须工作区显式授权（禁高敏项目）、按任务显式本人确认加实时在线在场租约、无硬预算保证、禁止读取受模型限制的 `BuddyPrivate` 内容 |
| **U4** | 单台 MBP 的 Xcode / macOS 验证策略 | **允许单 Mac 显式降级自验（`SelfVerifiedSingleHost`）** | 默认要求独立双机验证（按受信 `host_id` 判定，同机双证书不算双机）；**仅当无第二台合规 Mac 在线、工作区显式开启 `allow_single_host_self_verify = true` 且属 Mac 专属任务**时，允许同机 MBP 在全新隔离环境执行**节点验收与内部作业自验**；`SelfVerifiedSingleHost` 信任标记沿依赖、重规划复用、验收、审批与全部发布入口单调传播（不可被末次独立集成洗白），**硬禁止无人值守自动合并/发布**；MBP 离线期间保持可见等待，WSL 绝不代验 |
| **U5** | 中继与 iOS 推送的元数据/托管取舍 | **接受 Cloudflare Workers DO 第三方托管中继的连接元数据 + 独立无正文 APNs 唤醒通道** | `wovra-relay` 严格保持零密钥；APNs **服务端凭据**（`.p8` Team Key / Key ID / Team ID）仅置于独立受信推送服务 `wovra-push` 或直连发送的 Home；iOS 端须具备合法 `aps-environment` 应用权限（未获该权限的普通自签包明确不可用）；推送保持可关闭、仅不透明唤醒、不依赖送达 |

### 0.2 四项核心架构决策总览

| 编号 | 决策事项 | 核心裁决 |
| --- | --- | --- |
| **D1** | **统一权威内核（先于重 UI）** | 消灭 `wovra-m1`（`m1.db`）与 `wovra-core`（`home.db`/`replica.db`）双脑割裂；恢复 `CreateGraph`/`LeadReplan` 全图校验、`AwaitingPlanApproval` 与 `LeadOutcome` 精确绑定；严格分离「未获准等待 / 路径持锁 / 物理占用槽位（含取消/暂停/审批/退出待证） / 停止待证」；统一 `verification_job` 授权与审批前只读候选构造作业 `BuildCandidate`；统一 Graph 与单任务的唯一消费许可 + 唯一发布者单事务 Git CAS；按 `scope` 优先迁移 `m1.db` 并包含 `m1_policy`、`TaskNote` 与无活进程非终态图处置；补齐 `BaselineManifest`、版本化节点投影与完整 `snapshot_id` 分页校验 |
| **D2** | **受控 ACP 常驻适配与真实外部作用接线** | 按 `LodyAI/acp-extension-core@9fc8d81d3bcd` 真实键名（能力键 `steering`、RPC 方法 `_lody/session/steer`）逐项协商，`resume` 键补齐 `egress_profile` 与供应商账号/引擎身份防跨模式复用；在 Home 同事务排序 `Complete` 与全部已接纳输入（含待送达/`Delivered`/明确拒收）杜绝吞追问；落实 UDS/stdio 桥接 `BrokeredStrict` 与默认关闭+显式授权+任务本人确认+在线在场租约的 `ScopedEgressSubscription`；取消 M5 `ApprovalParked`；严格拆分 `Decide -> Authorized` 与复查后消费 `-> Sending(send_gen)` 两阶段事务并前置恢复期外呼禁令至 M5 |
| **D3** | **Windows PC Home + WSL2 Runner + 零信任盲中继** | Windows 原生 `wovra.exe` Home（创生即设 SID DACL + 每日加密备份与独立防回滚水位）+ 真机验收合格后的 WSL2 `bwrap` Runner；`wovra-relay` 实行独立 Home 注册凭证 + 每设备独立可撤销路由票据 + QR 密钥材料仅含 `home_cert_fp` 且内层 `invite_token` 与外层 `pairing_route_ticket` 严格分离 + 密文字节信用流控 + DO 休眠后先重注册并同步作废表再放行 `OPEN`；`conn_generation` 仅管连接所有权；备份恢复拆为三阶段独立事务（`RecordIsolationProof` → `ReconcileRestoredState` 含受限本地核销入口 → `ActivateRestoredHome`）并禁用恢复期外呼；iOS 提供可等待全资源 `quiesce()` |
| **D4** | **双壳对称实机重评门禁** | Electron 与 Tauri 2 **仅自身独立通过 G1–G5 全部安全与功能门禁者入围**（单方过线即选，双失败不发布）；仅当双方均通过 G1–G5 时再按 G6 在 macOS 与 Windows 分别判定资源收益排序；交互式 PTY 明确为受信本地用户权限且硬禁远程隐式 shell |

---

## 1. D1：统一权威内核与分布式编排契约（先于重 UI）

### 1.1 协议版本、能力矩阵与增量契约（闭合 P1-1 / P1-A / 三轮 P1-2）

严格遵守 [wovra.proto](../crates/wovra-protocol/proto/wovra/v1/wovra.proto) 的兼容性规则（字段只增不复用、`Command` 严格解码拒绝未知字段），并补齐 [codec.rs](../crates/wovra-protocol/src/codec.rs) 与 [runner_proto.rs](../crates/wovra-net/src/runner_proto.rs) 的显式能力检查：

1. **四层显式能力校验**：握手（`Hello`/`Welcome`）、消息帧（`Envelope.required_features`）、Runner JSON 控制帧与载荷（`schema_version` + `required_capabilities` + `deny_unknown_fields`）、以及本地 `local.proto` / `wovra-ffi` / HTTP / SQLite schema 逐层校验。**旧端收到未知功能标识或试图直接提交旧载荷绕过新门禁（如空 `WritePolicy`、无图/图节点混用）一律硬拒绝（`UNSUPPORTED` / `INVALID_MESSAGE`）**。
2. **协议与发件箱增量表（对照 `proto:148–178`、`codec.rs:item_key`、`core/replica/outbox.rs:80–89`）**：

| 实体 / 指令类别 | 命令或事件（`wovra.v1`） | 所属等价可见 Feed 与 `item_key` | 离线排队策略 | 旧端读写策略 |
| --- | --- | --- | --- | --- |
| 图编排 | `CreateGraph`, `DecideGraphPlan`, `CancelGraph`, `TriggerReplan`；`GraphChanged`, `GraphNodeChanged`, `GraphNodeDeleted` | `graph:<sid>`；`item_key`: `graph:<gid>`, **`gnode:<gid>:v<ver>:<nid>`**（版本化键 + 移除发墓碑，拒绝旧 `graph_version` 迟到覆盖或复活已删节点） | `CreateGraph`（冻结意图）/ `CancelGraph` 可离线排队；`DecideGraphPlan` **严格仅在线** | 未协商 `unified_graph_v1` 拒绝订阅与提交 |
| 验证与内部作业 | `VerificationJobLease/Renew/Cancel/Release/Report/ReportAck`（JSON v2，覆盖 `NodeVerify`/`ComposeBaseline`/`BuildCandidate`/`IntegrateGraph`） | 仅 Home↔Runner 控制面；结果摘要经 `graph:<sid>` 或 `session:<sid>` 投影 | 不入客户端 Outbox | 未协商 `verification_job_v2` 禁派 |
| 记忆与提案 | `ProposeMemory`, `DecideMemoryProposal`, `DeleteMemory`；`MemoryChanged`, `MemoryProposalChanged` | `memory:user`, `memory:project:<pid>`, `memory:task:<tid>`；`item_key`: `mem:<id>`, `mprop:<id>`（**绝不含 `BuddyPrivate`**） | 非私密 `ProposeMemory` / `DeleteMemory` 可排队；`DecideMemoryProposal` **严格仅在线** | 未协商 `memory_sync_v1` 拒绝订阅与提交 |
| Lead 结果与输入 | `LeadOutcome`（`DirectReply` / `AskUser` / `ProposeGraph`）；`InputAssigned`, `InputSettled` | `session:<sid>`；`item_key`: `input:<tid>:<ino>` | `FollowUp` 可排队，受唯一逻辑输入键去重 | 未协商 `task_kind_v1` / `input_ledger_v1` 禁派 |
| 审批与外部作用 | `EffectRequestV2`, `DecideV2`, `ResolveGraphConflict`, `ResolveEffectV2` | `approvals:<sid>`；`item_key`: `appr:<aid>`, `eff:<eid>` | `DecideV2` / `Resolve*` **严格仅在线** | 未协商 `effect_v2` 拒绝旧格式审批提交 |

### 1.2 显式 `TaskKind`、`WritePolicy`、建图与重规划权限门禁（闭合 P0-1 / P0-A / 三轮 P1-1 / P2）

1. **强制三元组声明（杜绝空路径宽权）**：
   - `TaskKind`: `CodeEdit` | `LeadPlan` | `LeadReplan` | `ComposeBaseline` | `BuildCandidate` | `IntegrateGraph`；
   - `WritePolicy`: `DenyAll` | `ReadOnlySnapshot { allowed_read_paths }`（Linux `bwrap --ro-bind`；macOS Seatbelt 拒绝工作区 `file-write*`，仅独立 `scratch_tmp` 可写）| `WriteSubset { allowed_paths: NonEmptyVec<RelPath>, allowed_read_paths }`（空集硬拒绝，**彻底删除** [cli/main.rs:423](../crates/wovra-cli/src/main.rs) 将空集转为 `None` 的分支）；
   - `ResultKind`: `GitArtifact` | `StructuredLeadOutcome` | `ComposedBaselineArtifact` | `CandidateBuildArtifact` | `IntegrationArtifact`。
   - `LeadPlan` / `LeadReplan` 强制绑定 `WritePolicy::ReadOnlySnapshot` + `ResultKind::StructuredLeadOutcome`，禁止任意 shell、写工具、外部作用及仓库内默认配置文件（`.claude/`、`.codex/`、`.mcp.json`）。
   - **`LeadOutcome` 精确绑定与校验**：结果必须携带并由 Home 严格核验 `(turn_id, attempt_id, epoch, fence, task_rev)`、严格 JSON Schema、字节上限 `<= 256 KiB` 及受信命令模板归属；**与用户原命令回执 `Receipt` 分键存储**；`DirectReply`、`AskUser`、`ProposeGraph` 各自对应独立幂等终态。
2. **全入口建图、重规划准入与整图可验证性预检**：
   - 无论经用户 `Command::CreateGraph`、Lead 产出 `ProposeGraph` 还是 `LeadReplan`，**全部入口必须在同一 `BEGIN IMMEDIATE` 事务内执行完整准入**：
     1. 校验原帧 `Receipt(device, command_id)` 幂等去重、操作者/发起方 ACL、工作区受信策略快照版本（`.wovra/verify.json` / `.wovra/m3-policy.json`）、冻结基线与预算余额；
     2. 完整执行 `validate_plan`（对齐 [m1/graph.rs:16–20,388–442](../crates/wovra-m1/src/graph.rs)）：节点数 `1..=32`、无重复 ID、无环检测、最大深度 `<= min(配置深度或默认 2, MAX_DEPTH = 8)`、并发 `<= 8`、路径规范化及有效范围校验、单节点与全图预算守恒；
     3. 强制计算并持久化每节点有效策略交集（`plan ∩ persona ∩ workspace_policy ∩ device_policy ∩ engine_capabilities`，对齐 [m1/engine.rs:1036–1066](../crates/wovra-m1/src/engine.rs)），**计划与仓库内策略均不得自授更高权限**；
     4. **整图可排与独立可验证性预检（闭合三轮 P1-1）**：准入前按当前在线/已登记 Runner 的受信 `host_id`、工具链与 `history_access` 核查各节点及最终 `IntegrateGraph` 是否存在合规独立验证机（例如仅 WSL PC 与 MBP 两台主机均参与执行同一图的上游节点时，已无第三台独立主机执行跨上游独立验证）；若不具备可完成条件，准入期即提前给出明确等待原因（`NoIndependentVerifierAvailable`）并暂停，**严禁借此扩大 Mac 专属自验例外**。
   - **计划确认门禁（`AwaitingPlanApproval`）**：预算超自动放行阈值、触及受限路径或策略要求确认时，Graph 停于 `AwaitingPlanApproval`，由 Home 生成绑定 `(plan_digest, graph_version, policy_generation, expires_at_ms)` 的单胜者在线审批单；
   - **换代作废与集成前置条件**：重规划生成 `graph_version + 1` 时，同事务作废旧版本全部未消费审批与计划确认，并封住旧版本未完成作业与外部效果；**只有全部必需节点均取得当前 `graph_version` 下的有效验收后，方允许发起 `IntegrateGraph`**。

### 1.3 单执行态 `Task`、物理槽位守恒与分离四状态集（闭合 P0-2 / P0-B / 三轮 P0-1）

1. **状态所有权唯一化与独立短 ID**：
   - `Task` 唯一持有执行态；`GraphNode` 仅持编排元数据与唯一外键 `(graph_id, graph_version, node_id, execution_generation) -> task_id`；`task_id` 采用符合 [validate.rs:38–54,89](../crates/wovra-protocol/src/validate.rs) 长度限制的独立短 ID，**严禁字符串拼接**。
2. **严格分离四个状态集合（杜绝等待死锁、审批早于退出竞态与单槽超售）**：
   - **集合 1 · 未获准等待者（`PendingDeps` / `QueuedWaitPath` / 尚未指派的 `Verifying` 等候）**：**不持有写路径锁（仅 `PendingDeps`/`QueuedWaitPath` 不持锁；`Verifying` 持路径锁见下）、不占 Runner 物理计算槽位**；
   - **集合 2 · 写路径持锁者（`PathLockHolder`）**：包括所有已获准推进且尚未结算终态的 `Task`（`QUEUED_LOCKED`、`LEASED`、`CLAIMED`、`RUNNING`、`WAITING_INPUT`、`WAITING_APPROVAL`、`VERIFYING`、`RECONCILING`、`CANCEL_REQUESTED`、`PAUSE_REQUESTED`、`PAUSED`）及在途 `verification_job`；跨 `graph_version` 重规划时，旧版本尚未停机证实或费用/写入未明的节点继续保持旧路径锁直至结算；持锁者自身复工校验重叠路径时**排除自身锁**；
   - **集合 3 · Runner 物理容量槽位（`OccupiedRunnerSlot`，闭合三轮 P0-1）**：**按实际已分配给该 Runner 且尚未取得全后代退出证明的 `attempt` / `verification_job` 物理实例计数**，而不仅是状态名：
     - 凡已派发到该 Runner 的 `attempt` 或 `verification_job`，在 `LEASED`/`CLAIMED`/`RUNNING` 以及进入 **`CANCEL_REQUESTED`、`PAUSE_REQUESTED`、`WAITING_APPROVAL`（退出未证前）和 `UnprovenStop` 期间，均继续保留或隔离该 Runner 槽位容量**，直至收到退出证明（或人工隔离释放）才归还槽位；
     - 尚未向任何验证机签发 `assignment_id` 的 `Verifying` 等候状态**不占槽位**；实际签发 `NodeVerify` 作业后，该验证机槽位**严格只计一次**（绝不在 `Task` 与 `verification_job` 间重复计数）；
     - 强制补齐**「单槽 Runner 上 A 处于取消退出中或 `UnprovenStop` 时，异路径任务 B 不得抢占该槽位」**验收用例。
   - **集合 4 · 停止待证（`UnprovenStop`）**：修正 [home/tx.rs:210–220](../crates/wovra-core/src/home/tx.rs)（禁止将 `Waited`/`Completed` 自动视为已停）与 [home/lifecycle.rs:39–62](../crates/wovra-core/src/home/lifecycle.rs)（`retry_safe` 分支强制要求 `unproven_attempts` 为空）：
     - `Wait` 与 `Complete` 须附退出证明，否则进入 `UnprovenStop`；
     - 在线审批（`Decide`）允许在旧尝试退出前先记录 `Authorized`，但**任何复工/新租约派发（含 `requeue`、`Decide`、`Resume`、`ResolveTask`）必须经同一事务门禁**：先确认旧进程树与代理流已证实停止、费用与写入可裁决，再校验 `graph_version`、依赖摘要、路径锁（排除自身）、Runner 物理槽位与 Graph 并发上限、预算与撤权。
3. **`CancelGraph` 与重规划复用**：
   - `CancelGraph` 同事务冻结派发并作废未消费审批，向活跃 `Task` 与 `verification_job` 下发取消，逐项取证结算后才释放路径锁与槽位并转入 `Cancelled`；
   - 新 `graph_version` 仅在 `(node_spec_digest, upstream_input_closure_digest, effective_policy_digest, verification_trust_policy)` 全一致时复用成功节点，变更节点及其传递后代强制重新验收。

### 1.4 守恒型统一预算账本、跨机原子预占与 Lead 循环上限（闭合 P0-3 / P0-F）

1. **单一父额度与跨 Runner 独占子额预占**：
   - 每个顶层 Buddy 指令在 `Home` 只冻结**一次**父额度（`parent_budget_id` + 冻结 `pricing_version`），Lead 规划、DAG 节点与内部作业均从此父额度划拨，消除双扣与固定报 `1`；
   - `BrokeredStrict` 下由 Home 向每个活动尝试原子预占或**预先独占划拨有界子额度（`sub_allowance`）**；代理每次请求前按稳定 `request_id` 从独占子额预占可验证上限（与遥测事件键 `(attempt_id, usage_seq)` 分离），确认计量后将冻结额转为已用并释放余款（溢出拒绝、禁重复扣减）；费用未知则保持锁定（`CostUnknown`）并禁止自动重发未知请求。
2. **Buddy 串行与循环上限**：
   - 按 Buddy 串行 `command -> lead_turn -> plan`，硬上限覆盖澄清、重规划、子代理、工具、时长、预算与自动重试（**对齐 ADR-001 §6.3：自动另试最多 1 次，含首试最多 2 次尝试**）；审批拒绝、过期与重复提案均确定收敛。
3. **上游 ACP 用量归一**：
   - 对照 `acp-extension-codex@7ff0aa3f9a15`（恢复近似、根用量不含子代理）与 `acp-extension-claude@97bf87944c39`（不同累计范围）归一 `(usage_scope_id, cumulative_vs_delta, missing_report, late_report)`；无法强控上限的模式（含 `ScopedEgressSubscription` 与近似恢复）禁声明无人值守硬预算。

### 1.5 `BaselineManifest`、空仓根包、多公共祖先与受限候选构造（闭合 P0-4 / P0-D / P1-B / 三轮 P0-4）

1. **空仓可复现 `BaselineManifest`（`ObjectKind::BaselineManifest`）**：
   - 包含 `repo_id`、`git_object_format`（`sha1`/`sha256`）、`trusted_root_oid`、前置基线来源（二选一：(a) Home `ObjectStore` 下发的授权 `root_bundle_sha256` + 具名校验摘要与传输授权；或 (b) 目标端已预置并经 `repo_id` + `trusted_root_oid` 校验的精确本地仓）、`prerequisite_oids`、`ordered_parents`、`unique_ancestors` 与 `upstream_artifacts` 摘要；前置对象缺失一律暂停。
2. **多最佳公共祖先与确定性 Git 合成**：
   - `git merge-base --all` 返回多个最佳公共祖先时默认 fail-closed 暂停交人工裁决（或仅在策略显式启用固定递归合并策略时按固定工具链版本与 `(depth, node_id)` 父序合成），固定提交元数据与禁 hooks/filters/autocrlf/symlinks/submodules 配置，明确冲突状态。
3. **审批前受限候选构造作业 `BuildCandidate`（闭合三轮 P0-4）**：
   - 对于 `RestrictedSnapshot`（`history_access = false`）及整图集成：在 `combo_test_cmd`、Diff 与在线审批**之前**，Home 向有权发布/整合端派发**审批前受限的 `BuildCandidate` 作业**（具备完整仓与上游写集对象只读下载闭包，**硬禁止更新任何 Git ref**）；
   - 该作业在冻结目标基线上仅应用显式写集的新增/修改/删除（严格保留未披露与只读文件原样）生成唯一的确定性完整候选树/提交与完整 Diff 对象（`<= 64 MiB`，延续 [m1/graph.rs:180–192](../crates/wovra-m1/src/graph.rs) 与 [m1/integrate.rs:306–328](../crates/wovra-m1/src/integrate.rs) 完整性门禁），随后 **`combo_test_cmd`、Diff、在线审批与原子 CAS 全部绑定这同一完整候选**，彻底杜绝测 A 发 B 与审批前无授权闭包问题。
4. **扩展 `ObjectKind`、备份根与 GC 保留**：
   - 扩展 `store/home.rs::ObjectKind`（`BaselineManifest`, `RootBundle`, `GraphPlan`, `CandidateBundle`, `IntegrationDiff`, `VerificationJobInput`, `VerificationJobResult`, `VerifyLog`），更新 `store/backup.rs` 递归遍历（`M3TaskPayload` 沿具名引用展开，覆盖候选、日志、Diff 与未完成作业）及 GC 钉扎与恢复校验。

### 1.6 统一 `verification_job`、单 Mac 自验传播与唯一路径发布 CAS（闭合 P0-5 / P0-C / P0-6 / 三轮 P0-4 / P1-1）

1. **统一验证与内部作业表（`verification_job`）及事务条件（闭合三轮 P1-1）**：
   - 统一承载 `NodeVerify`、`ComposeBaseline`、`BuildCandidate` 与 `IntegrateGraph` 四类作业，拆分为：
     - **不可变身份字段**：`home_id`, `home_epoch`, `job_kind`, `graph_id`（无图任务为 `None`）, `graph_version`, `task_id` / `node_id`, `attempt_id`（`NodeVerify` 必填）, `task_rev`（`NodeVerify` 必填）, `manifest_digest`（`NodeVerify` 必填）, `job_gen`, `assignment_id`, `verifier_device_id`, `policy_generation`, `input_digest`；
     - **可变租约到期字段**：`expires_at_mono`（同 `home_epoch` 内的 Home 单调时钟到期线；Home 重启递增 `home_epoch` 或休眠跳变时旧代授权即刻失效并转入停机待证/重派）。
   - **完整事务条件（延续并加固 [store/home.rs:616–630,1230–1307,1528–1578](../crates/wovra-store/src/home.rs) 与 [server.rs:1706–1715](../crates/wovra-net/src/server.rs)）**：
     - **续期、首次结果接纳与作业对象访问**：三者均须在 Home 单一 `BEGIN IMMEDIATE` 事务内核验不可变身份、代次、有效状态（`NodeVerify` 强制核对 `TaskState::Verifying` 与 `task.rev == task_rev`）以及严格单调时钟边界 **`now_mono < expires_at_mono`**（消除到期后至独立 Tick 清理前仍被迟到续期复活的漏洞）；到期或过界（`now_mono >= expires_at_mono`）的续期一律返回 **`AssignmentStale`** 并回送定向 `VerifyCancel`；首次结果接纳额外要求必填非空证据与完整结果摘要；
     - **已提交回执幂等补发**：与过期新提交严格隔离——仅当 `verification_job_receipt` 已持久化且重发完整结果摘要完全一致时补发 `ReportAck`；
     - **撤销与持久停机待证（闭合重启槽位还原）**：任务离开 `Verifying`、图取消/重规划或作业超时封死时，严禁直接删行丢失占用状态——**必须在同一事务内按 `assignment_id` 持久化独立的停机待证记录（保留原 `verifier_device_id`、写路径锁、物理 Runner 槽位与 `UnprovenStop` 状态）**并下发 `VerifyCancel(assignment_id)`，Runner 以有界墓碑 `CancelledVerifyTombstones`（容量 2048）拦截早到取消；Home 重启后据此完整还原槽位与路径锁占用；允许已撤权/封死的旧 `assignment_id` **仅通过幂等 `Release(NeverStarted | Stopped | Indeterminate)` 回传退出证据**，迟报绝不推进业务态或释放新指派；
     - **重派（与首次结果接纳彻底拆开）**：超时无结果或取消后的重派不要求旧作业仍有效或已产出结果——先封死旧 `assignment_id` 授权并落盘停机待证记录，待通过停机证明与物理槽位容量门禁后签发全新 `assignment_id`；强制覆盖**到期瞬间、Tick 清理前迟到续期、超时无结果重派、以及取消已提交但退出未证时 Home 重启**四类验收用例；
   - **四类独立对象闭包授权**：执行机（活跃 `attempt` 闭包）、验证/构造/集成机（活跃 `verification_job` 闭包，含 `BuildCandidate` 只读构造闭包）、发布者（已消费 `PublishAuthorization` 闭包），各自拥有唯一状态持有者、读写闭包与到期清理规则。
2. **独立双机与 U4 单 Mac 自验传播**：
   - 独立双机按受信 `host_id` 判定（同机双证书不算双机）；多上游作业须独立于参与该阶段的全部上游执行 `host_id`；
   - **U4 严格边界**：**仅当在线设备中无第二台合规 Mac、工作区显式开启 `allow_single_host_self_verify = true` 且任务为 Mac 专属工具链**时，在选机、执行、提交三处（[server.rs:2700](../crates/wovra-net/src/server.rs)、[runner/agent.rs:986](../crates/wovra-runner/src/agent.rs)、[store/home.rs:1281](../crates/wovra-store/src/home.rs)）同时放行 `NodeVerify` 与 `verification_job` 同 `host_id` 全新隔离目录自验；
   - `verification_trust`（`IndependentVerified` > `SelfVerifiedSingleHost`）沿依赖、重规划复用、验收、审批与全部发布入口单调传播（任何自验祖先永不被洗白），**自验结果硬禁无人值守发布，必须在线人工复核 Diff 与测试日志**；单父校验用于单节点提交，多父合成校验 `ordered_parents`。
3. **统一 Graph 与无图单任务的唯一发布路径（闭合三轮 P0-4）**：
   - 准入冻结 `(repo_id, authoritative_publisher_device_id, target_branch, expected_target_sha)`；属于 Graph 的单个节点硬禁止走单任务发布入口；无图独立任务使用独立的 `task_publish_key` 主键（禁空 `graph_id`）；
   - **发布审批专用绑定摘要**：强制绑定 `(repo_id, authoritative_publisher_device_id, graph_id + graph_version 或 task_publish_key, integration_gen, candidate_kind, candidate_sha, expected_target_sha, test_digest, diff_object_sha256, diff_complete, verification_trust, policy_generation, expires_at_ms)`；
   - **明确两类外部执行器职责边界**：
     - 外部 HTTP/MCP 写操作（`EffectKind::ExternalRemote`）：由 Home 侧唯一外呼执行器在单事务消费批准后发起，Runner 只收结果；
     - 权威仓库 Git CAS 发布（`EffectKind::GitPublish`，**统一覆盖已完成 Graph 与已完成无图单任务**）：由 Home 经独立的 `PublishAuthorization` 单事务消费批准一次并写入 `Sending(send_gen)`，仅唯一冻结的 `authoritative_publisher_device_id` 持持久合并意图（借鉴 [m1/integrate.rs:422–447](../crates/wovra-m1/src/integrate.rs)）执行**单次原子 `git update-ref --stdin` 事务**（`start` → `verify refs/heads/<target_branch> <expected_target_sha>` → `create refs/heads/wovra/<id> <candidate_sha>` → `prepare` → `commit`，强制新 ref 与 `target_branch` 不同且事先不存在，对齐 [handoff.rs:1151–1160](../crates/wovra-runner/src/handoff.rs)，绝不只做事前检查！）并回写携带 `send_gen` 的凭证；
   - **失联后分支前移核对序**：先核对发布 ref `refs/heads/wovra/<id>`、候选 SHA 与发布者持久凭证（已成功则幂等收敛 `Done`），仅确认未发布且 `target_branch != expected_target_sha` 时判漂移重审，无法核对冻结 `Unknown` 禁重发。

### 1.7 记忆权限、U2×U3 隔离、冷查、完整分页与按域迁移（闭合 P0-7..11 / 三轮 P0-3 / P1-2）

1. **`BuddyPrivate` 与 U2×U3 边界（闭合 P0-E + U2）**：
   - 持有 `BuddyPrivate` 的授权设备仅允许经**可验证模型出口（`BrokeredStrict`）**按 `(allowed_models, expires_at_ms, DeviceHoldsBuddy)` 发送所需片段，不向 Home 或其他 Runner 传原文；
   - **U2×U3 防绕过**：`ScopedEgressSubscription` 无等价模型证明，**硬禁止读取受模型限制的 `BuddyPrivate` 记忆**，提示等待或切换至已授权 `BrokeredStrict` API；
   - 首次注入前持久标记整轮 `derived_from_private_memory = true`（覆盖流式分片、检查点与子代理）；派生内容被后续重用于模型上下文、工具实参或对外发送时，仍须分别过各自授权；
   - 完整保留 [m1/memory.rs:24–43,214–251,327–354](../crates/wovra-m1/src/memory.rs) 与 [m1/session.rs:43–55](../crates/wovra-m1/src/session.rs) 规则：网页/仓库内容仅可提议 `Project` 级事实、Worker 每次调用验活跃尝试权限与任务归属、提案 CAS `(version, content_digest)` 且审批摘要含 `(scope, allowed_models, expires_at_ms, source)`、**`BuddyPrivate` 提案仅在本机加密域审**；离线撤权定义为即刻禁新授权、租期到期锁读、重连销毁确认。
2. **等价可见分流与 FTS5 `secure-delete`**：
   - 全部按等价可见集分流（§1.1 表），WSS/HTTP/对象下载统一校验 `(project, task, session, device, model, policy_generation)`；缩权先锁读、失效分页/缓存/授权，再清理提案、摘要、FTS、临时页与待发箱敏感字段；启用 SQLite FTS5 `secure-delete` 配合墓碑清理/重建，明确 `wal_checkpoint(TRUNCATE)` 仅证明 WAL 截断。
3. **冷数据 fail-closed、动态策略容错与合成测试重放**：
   - 清除 [server.rs:895–914,6023–6034](../crates/wovra-net/src/server.rs) 及所有旁路查无归属回落 `"main"` 逻辑；保持 [server.rs:3110–3159](../crates/wovra-net/src/server.rs) 先 `BEGIN IMMEDIATE` 验 `run_gen`/身份/原帧回执（动态策略损坏前仍返既有回执），再加载类型化 `FactBundle` 喂给纯零 I/O `HomeState::decide`，提交后更新缓存；`sim/trace.rs` 完整事实重放仅用合成测试数据，生产日志不复制私密正文。
4. **不可变 `snapshot_id` 分页完整契约（闭合三轮 P1-2）**：
   - Home 绑定不可变 `snapshot_id` 至 `(home_id, home_epoch, device_id, feed, generation, subscription, watermark H)` 与固定投影，设显式快照有效期并限时保留 `H+1` 增量（增量断档则作废本次快照并整批重取）；每页携带稳定键游标、页校验和、末页标记与整批完整性校验和，单帧 `<= min(negotiated_max_frame, 512 KiB)`（单条超大项走对象引用，覆盖尾块、`CompactedBatch` 与 HTTP 审批列表）；
   - 修复 [core/replica/mod.rs:156–163,303–332](../crates/wovra-core/src/replica/mod.rs) 与 [store/replica.rs:861–879](../crates/wovra-store/src/replica.rs)：暂存期间不重启同一快照流程；遇快照过期、权限缩窄或 `DiskFull` 立即作废暂存并不推进 `ready/H`；全部授权分页收齐校验通过后，**切换前再次复核代次与权限**，仅原子替换该目标 feed 投影（禁止用新代重标旧条目，避免旧读取复活），再主动从 `H+1` 补拉增量并校验 ACL 与代次不倒退。
5. **单主角色互斥与按 `scope` 优先的 `m1.db` 迁移围栏（闭合三轮 P0-3）**：
   - 明确定义 `wovrad` 三种互斥模式（`StandaloneHomeService` / `EmbeddedHome` / `PairedRemoteReplica`）并禁止远端离线回退为本地管理员；
   - **迁移前冻结与快照**：先冻结旧 `M1Engine` 写者、核实零存活进程（`m1_process`）、已结算合并账本与未知费用，再取一致副本备份；以受信映射表映射 [m1/engine.rs:204–232,1079–1093](../crates/wovra-m1/src/engine.rs) 本地 dev ID 至配对 `device_id`，用稳定 `(source_binding_id, source_row_id, source_version)` 防重导；
   - **严格先按 `scope` 分流，再按 `status` 分类（彻底消除私密未决提案冲突）**：
     - **`BuddyPrivate` 全域（含正文、所有 `Pending`/已决提案 [无论是否含 `linked_memory_id`]、关联摘要与迁移备份）**：**100% 留驻原持有设备独立加密私库**，严禁进入通用 Outbox、`HomeDb` 审批流或 Home 归档；在原设备完成导入校验后再按安全流程擦除旧库与 WAL；
     - **非私密实体（`User` / `Project`）**：`Buddy`、`Persona`、`m1_binding`、**实际授权表 `m1_policy`（对齐 [m1/session.rs:95–125,153–161](../crates/wovra-m1/src/session.rs)，显式保留已撤授权绝不补回；`m1_audit` 仅迁移为审计记录，不替代当前授权）**、已批准共享记忆与墓碑/擦除水位、重算校验摘要后的非私密 `Pending` 提案 → 迁移入 `HomeDb`；
     - **`TaskNote`**：已关联活跃/历史任务者按 `memory:task:<tid>` 随任务归档或迁移，孤立项隔离清理；
     - **历史终结图与无活进程非终态图（`ReadyToIntegrate` / `Paused` / `Conflict`）**：历史已终结图与已发布合并记录转只读受控归档；无活进程的非终态旧图**统一隔离至只读归档并标记需用户在新引擎显式重提**，禁止半成品直接注入新调度器；
     - 核对全部计数、摘要与崩溃续跑演练通过后才切换活跃库并移除旧恢复逻辑，严禁切回旧库双写。

---

## 2. D2：Lody ACP 适配器、防吞追问 `steer` 与受控双代理

### 2.1 标准 ACP v1 + `_meta.lody` 精确协商与防跨模式 `resume`（闭合 P1-A / 三轮 P1-3 / P2）

1. **精确能力键**：按 `LodyAI/acp-extension-core@9fc8d81d3bcd`（`src/capabilities.ts#L11-24,66-76`），Agent 能力键为 **`steering`**，RPC 方法为 `_lody/session/steer`；逐项协商 `version`、`transport`、`upstreamTurn`、`configPolicy`、`usage`、`subagentEvents`、`forkAtTurn`，客户端只声明实际支持字段；标准 ACP `resume` 独立按 `sessionCapabilities.resume` 判定；
2. **防跨模式复用私密上下文的 `resume` 绑定键（闭合三轮 P1-3）**：
   - 绑定 `(account_id, workspace_id, buddy_id, session_id, device_id, engine_identity, provider_account_id, egress_profile, model, policy_generation, memory_auth_version, baseline_digest)`；
   - **`egress_profile` 或供应商账号/引擎身份切换强制开启全新会话**，禁止同模型从 `BrokeredStrict` 切往 `ScopedEgressSubscription` 时复用含私密上下文的既有会话；任何恢复、上下文续接与检查点加载均重新执行同一模型与记忆授权核验；临时 `$HOME` 销毁后绝不承诺 `resume`；
3. **全链依赖锁定**：同步锁定适配器版本、实际 CLI 与 SDK（含 `acp-extension-claude@97bf87944c39` `src/claude-cli.ts` 本机二进制与版本条件）、平台产物、**SHA-256 摘要校验及受信签名验证**，在 Linux、WSL2、macOS 分别实测。

### 2.2 `Complete` 与全部已接纳输入同事务排序及跨机 `steer`（闭合 P0-12 / P0-G / 三轮 P0-2）

1. **`Complete` 与 `FollowUp` 同事务排序及逐条投递游标（闭合三轮 P0-2 / 四轮 P0-1）**：
   - 在 Home 单一 `BEGIN IMMEDIATE` 事务内对 `FollowUp` 与 `Complete` 严格排序，覆盖 **`1 <= no < next_input` 全部已接纳输入**（严格对齐 [home/client.rs:389–390,420–421](../crates/wovra-core/src/home/client.rs) 从 1 起先取号再自增与 [home/exec.rs:366](../crates/wovra-core/src/home/exec.rs) `next_input - 1` 截断；零条输入时末号与连续已结算水位均为 `0`），囊括待送达/在途、`Delivered`、`Assigned`、明确拒收待转下一轮 `RejectedNotExecuted` 与 `Uncertain`；
   - **只要存在任何未结算的已接纳输入**，`Complete` 绝不可直接关闭任务吞掉输入——存在 `Assigned`/`Uncertain` 时拒绝完成并进入核查；仅存在待送达/`Delivered`/`RejectedNotExecuted` 时，必须在同事务内持久转交后续轮次（或拒绝提前完成）；
   - **替换旧投递游标**：明确替换 [home/exec.rs:22,31–35,294](../crates/wovra-core/src/home/exec.rs) 中以 `inputs_read + 1` 决定首条、投递与重排的逻辑（防止跳过 1、应用 2 后连续 `Applied` 前缀仍为 `0` 而重发）——**只按逐条输入账本与连续已结算水位选择下一条待投输入**，任何未决 `Assigned`/`Uncertain` 严禁重发；
2. **先 Home 持久分配再转交 ACP 与独立水位**：
   - 每条逻辑输入持跨尝试稳定 `logical_input_id`，转交 ACP 前由 Home 持久登记并确认唯一 `InputAssigned(task_id, attempt_id, turn_id, logical_input_id, steer_id)`；
   - 仅精确匹配 `(sessionId, steerId)` 的 `steer_applied` 通知（或等价协议保证）进入 `Applied`；仅明确协议拒收（如 `-32600`）进入 `RejectedNotExecuted`；`failed`、断线、取消、超时或断电无法证实未消费一律转 `Uncertain` 禁重发；
   - 旧版 `InputRead(through)` 仅保留用于兼容展示连续 `Applied` 前缀（不再驱动投递或重排）；跨过取消/跳过后的单条状态（`Cancelled` / `UserSkipped` / 后续 `Applied`）在输入账本 `InputSettled` 独立记录（绝不把跳过冒充 `Applied`），首版保留单尝试串行插话约束并补齐 [runner/agent.rs:1314–1644](../crates/wovra-runner/src/agent.rs) 真实消费与崩溃恢复。

### 2.3 双代理隔离与三层防线「有人值守」订阅档（闭合 P0-13 / P0-F / 三轮 P1-3 + U3）

1. **跨沙箱 UDS/stdio 桥与活体隔离探针**：Linux `bwrap`（`--unshare-net --unshare-pid --die-with-parent`）挂载专属 UDS/stdio 桥；macOS Seatbelt 收紧至最小白名单与单专属 UDS/受控端口；活体探针实测拦截宿主 `$HOME`、兄弟目录、外网直连与绕过代理访问宿主端口；
2. **`BrokeredStrict`（API Key 默认档，高保证 · 长期凭据零入箱）**：
   - **长期凭据严格留箱外（替代旧 [m1/codex.rs:509+](../crates/wovra-m1/src/codex.rs) `write_private_auth` 写入含 API Key 的 `auth.json` 与 [m1/claude.rs:184–213,255](../crates/wovra-m1/src/claude.rs) 向环境注入真实 API Key）**：真实 API Key、刷新令牌与长期代理/MCP 凭据**仅由沙箱外宿主机代理持有**，绝不落盘进私有 `$HOME` 或传入环境变量；沙箱内适配器仅持有本次尝试专属的受控通道（UDS/stdio 或单次临时受限凭证），且**适配器拉起的一切工具子进程严禁继承代理授权**；
   - 代理固定上游 TLS 信任根、官方路由、HTTP 方法与请求体 Schema，禁用重定向，按请求重验 `(attempt_id, fence, policy_generation, allowed_models, sub_allowance)`；撤权或停机线立即关断全部活跃代理流；外部只读 MCP 工具须逐工作区显式白名单授权；
3. **`ScopedEgressSubscription`（订阅制 CLI 档，低保证 / 三层有人值守防线，闭合三轮 P1-3 + U3）**：
   - **三层叠加防线**：(a) **默认关闭**；(b) **工作区显式授权（高敏工作区硬禁止订阅模式）**；(c) **按任务显式操作者本人确认（未锁屏窗口绝不能替代任务本人确认！）+ 短期在线在场租约**；
   - 沙箱内**仅允许注入必要的剥离后短期访问令牌（绝不注入刷新令牌或长期代理凭据）**；宿主机 `HTTP CONNECT` 代理规范化主机名、代理侧解析并校验全部 A/AAAA 均为公网地址并绑定真实连接 IP（防 DNS Rebinding），仅放行官方订阅域名 443 端口；明确按 RFC 9110 §9.3.6 无法核验内层 SNI/Host/模型/费用或阻止外流，短期 OAuth 为真凭据；
   - 操作者失联、在场租约过期、锁屏、撤权或停机线到达时立即关闭全部活跃 `CONNECT` 隧道与新请求，先证实停机再允许人工恢复，不继承自动重试，不声明硬预算；M5 对 Codex 与 Claude 订阅实测真实登录、短期令牌、到期及前后台切换，原生回退（[codex.rs](../crates/wovra-m1/src/codex.rs) / [claude.rs](../crates/wovra-m1/src/claude.rs)）必须遵循同等凭据隔离、沙箱与代理规则。

### 2.4 取消 M5 `ApprovalParked` 与全后代进程树退出证明（闭合 P0-14 / P0-B）

- M5 首版仅允许可检查点释放（或终结尝试并持久化待审批意图）；2 秒 `session/cancel` 优雅期严格置于 `stop_deadline` **之内**；Linux 通过 `bwrap --unshare-pid --die-with-parent`（辅以可用 cgroup v2 `cgroup.kill`）保证全部后代终结，macOS 先关代理流再核验整棵进程树退出；无全后代退出证明一律上报 `INDETERMINATE`，绝不伪报 `STOPPED`。

### 2.5 规范化不可变 `EffectRequest`、两阶段消费事务与 iOS 真实 Diff（闭合 P0-15 / P0-H / 三轮 P0-4）

1. **不可变规范请求与意图键**：Home 校验权限、保存类型化不可变请求、自算 `params_digest` 并分配跨尝试稳定 `intent_key`，绑定 `(origin_tool_call_id / durable_call_seq, canonical_request_digest, send_gen)` 区分传输重放与两次主动操作；
2. **两阶段事务（对齐 ADR-001 §6.3 与 `core/home/effects.rs:89–99,147–169`）**：
   - **事务 1（审批登记）**：`Decide(Approve)` 绑定完整主体/作用域/目标/前置条件/`diff_object_sha256`/`params_digest`/`policy_generation`/`expires_at_ms`，**仅将 Effect 推进至 `Authorized`**；
   - **事务 2（单次消费并执行）**：对运行中任务由新租约领取原 `intent_key`，对已完成 Graph 或已完成无图单任务由独立 `PublishAuthorization` 领取（不可恢复 ACP 亦复用持久 `intent_key`），单事务复查审批人、完整作用域、策略代次、未取消与未过期后原子消费一次并写入 `Sending(send_gen)`；持久提交后，外部 HTTP/MCP 写操作由 Home 唯一执行器调用（Runner 只收结果），权威仓库 Git CAS 由唯一冻结的 `authoritative_publisher_device_id` 执行（§1.6 #3）；
   - 回调与 `ProbeRemote` 严格匹配 `send_gen`；无响应只查不重发，弱一致 `404` 不算 `ProvenAbsent`，未明态保持 `Unknown` 冻结重试、预算释放与恢复；
3. **修复 iOS 审批链路**：经 `wovra-ffi` 透传 [SyncModels.swift:275](../ios/WovraApp/Sources/SyncModels.swift) 与 [ApprovalSheetViewController.swift:499–506](../ios/WovraApp/Sources/ApprovalSheetViewController.swift) 所需的 `session_id`、`policy_generation` 与独立 `diff_object_sha256`，并在 `LAContext` 返回后重验当前审批身份与摘要再发 `Decide`。

---

## 3. D3：Windows PC 常开 Home + WSL2 Runner + 零信任盲中继

### 3.1 Windows 原生 Home、WSL2 资格、SID DACL 与每日备份（闭合 P1-4 / P1-F + U1）

1. **默认关闭、真机验收开放**：WSL2 `WorkspaceSandbox` 默认关闭，须在目标 Windows PC 上针对固定发行版、非特权用户、内核与活体 `bwrap` 探针验收通过后方开放；原生 Windows Runner 继续 fail-closed；
2. **独立身份、目录与创生 SID DACL**：Home、桌面、WSL2 三角色持有独立设备证书与数据目录；Windows 服务账号目录、PKI、临时文件、备份与 Named Pipe **从创建时即设严格 SID DACL**，拒绝跨用户与远程管道；
3. **仓库、休眠与每日加密备份**：三端按 `repo_id` 映射独立仓，WSL2 工作树严格置于 WSL 原生 ext4 文件系统，**严禁跨文件系统共享活跃 SQLite 或可写 `.git`**；覆盖大小写、Unicode、保留名、EOL、软链接、可执行位、SHA 格式、NAT/mirrored、Hyper-V 防火墙、无登录启动、IP 变化、注销与服务恢复；**Home 与 Runner 两侧**遇休眠或 `Instant`/挂钟异常立即冻结派单、执行与代理流，唤醒重验代次与租约；补齐 `deploy/windows/wovra-backup.ps1` 每日加密备份、校验与恢复演练，异地密文清单防回滚依赖**独立于备份目标的可信最新水位**。

### 3.2 零信任盲中继（`wovra-relay`）：分离凭证、QR 契约与流控（闭合 P0-16 / P0-I / P1-3 / 三轮 P1-4 / P2）

1. **零密钥与凭证分离**：Home 注册 `home_route_id` 持独立 Ed25519 注册凭证；每台设备持独立可撤销 `device_route_ticket`（认证头/首帧传递，禁入 URL，日志脱敏）；撤销设备时，**Home 吊销目标设备证书并切断该设备活跃流**，再向中继仅作废该设备票据（离线合法设备不受影响）；计划轮换走 `(route_gen, durable_ack, bounded_overlap_window)` 并保留重配入口；
2. **QR v2 精确契约与两段领证（闭合三轮 P1-4）**：
   - **QR 中的密钥材料仅含 Home 证书指纹 `home_cert_fp`，同时携带 `v`、工作区 ID、端点集、`invite_token`（内层一次性高熵邀请秘密）、`expires_at_ms` 与 `pairing_route_ticket`（仅作外层中继寻址，绝不充当配对授权）**；
   - 客户端扫码后生成密钥对，在 `pair/begin` 绑定 `client_pubkey` + CSR + PoP，继续强制受信端 6 位 SAS 短码与角色/会话权限核对（[net/pairing.rs:45–66](../crates/wovra-net/src/pairing.rs)、[net/server.rs:620–650](../crates/wovra-net/src/server.rs)）；批准消耗邀请后立即禁新 `pair/begin`，仅保留绑定 PoP 的 `pair/finish` 领证通道至领取确认或 TTL；**客户端在 Keychain/安全库持久保存证书与 `device_route_ticket` 后才发领取 ACK**；内层保持 TLS 指纹钉扎、业务 mTLS 与禁 0-RTT，禁止弱降级；限流覆盖握手前、全局、路由与邀请，不单信中继 IP；
3. **TLS-in-WSS 帧/信用流控与 DO 休眠安全重建**：
   - `wovra-net` 全部路径统一抽象为 `AsyncRead + AsyncWrite` 字节流，不假设 RFC 6455 分片与 TLS record/内层消息对齐；定义双向 `OPEN/ACK/DATA/WINDOW/FIN/RST`、`stream_gen`、最大切片、TLS `close_notify` 与截断语义；按已读取密文字节归还信用，独立读写、公平队列、控制帧预留、总流数与内存上限；握手、空闲、停滞强断（严小于 45s 租期）与停机线分别计时；DO 休眠唤醒后**在 Home 完成重注册且作废票据状态同步完成前硬拒绝所有 `OPEN`** 并重置旧流；Docker 与 DO 共跑双向满窗、慢端、半关、乱序旧代与掉线混沌测试。

### 3.3 多路 `conn_generation` 与备份恢复三阶段独立事务（闭合 P0-17 / P0-18 / P0-J / 三轮 P0-5）

1. **`conn_generation` 仅管连接所有权**：保持 LAN 优先、失败回退与回切滞回选路，探测零副作用；每个 `(device_id, role)` 维护唯一获胜 `conn_generation`（不覆盖稳定 `attempt_id`/`assignment_id`/`send_gen`），旧代不准续租、退出仅清自身，原作业幂等凭证可经新连接提交，重连核对未完成输入、外部作用与内部作业；
2. **拆分备份恢复为三阶段独立事务（闭合三轮 P0-5）**：
   - **禁止直接复用现有直激活事务**（[core/home/client.rs:327–333](../crates/wovra-core/src/home/client.rs) 直接置 `Active`，[store/home.rs:1006–1057](../crates/wovra-store/src/home.rs) 仅在 `became_active` 时落盘证明）；全程仅允许本机受控管理入口操作，硬拒绝旧证书读写/同步/执行，并在动作出口处**硬禁用 `Action::ProbeRemote`、推送与一切自动外呼**（修复 [core/home/lifecycle.rs:213–232](../crates/wovra-core/src/home/lifecycle.rs) 与 [home/mod.rs:291](../crates/wovra-core/src/home/mod.rs)，**此禁令及单机回归测试前置至 M5 真实外部作用上线前完成**）：
     1. **阶段 1 · `RecordIsolationProof`**：验签绑定 `restore_instance_id` 的 `SignedSealedReceipt` 或显式隔离证明，独立持久化至 `home_isolation_proof`，状态由 `RestoredReadOnly -> RestoredIsolated`（**尚不激活业务面**）；
     2. **阶段 2 · `ReconcileRestoredState`（受限管理与受限注册态）**：显式应用备份后撤权日志并清除全部恢复出来的旧配对邀请；校验或隔离缺失删除水位的旧敏感域（禁被新设备自动同步或检索）；开放独立 `RestrictedReenrollStage` 仅用于重配设备与轮换密钥/路由票据（旧业务面仍全关）；**新增受限本机操作者证据核销入口（`ResolveRestoredEffect` / `ResolveRestoredBilling` / `ResolveRestoredPublish` / `ResolveRestoredIntent`）**，绕开 [core/home/client.rs:88–89](../crates/wovra-core/src/home/client.rs) 在恢复态拦截普通 `ResolveEffect` 的死锁，无法核对的条目继续显式冻结；
     3. **阶段 3 · `ActivateRestoredHome`**：仅在阶段 1 证明、阶段 2 授权与删除水位/隔离、全量递归对象闭包核验及阻断性未决项全部结清后，才单事务原子激活至 `HOME_MODE_ACTIVE` 并放行外呼与业务面。

### 3.4 iOS 全资源 `quiesce()` 与解耦推送网关（闭合 P1-5 / P1-F / 三轮 P1-4 + U5）

- 在 `wovra-ffi` 与 `wovra-net` 暴露可等待 `quiesce(deadline)`，覆盖读写队列、对象与暂存普通文件锁、同步重拨与后台任务；提前申请后台时间、禁新事务、取消/回滚等待锁释放、`TRUNCATE` busy 有界退出，前台重开重验授权；
- APNs 注册/更新/撤销绑定 `(authenticated_device, app_env, workspace)`；**Home 直发或独立受信 `wovra-push` 网关均须配置 APNs 服务端令牌凭据**（Team Key `.p8` / Key ID / Team ID），而 **iOS 客户端构建须具备合法 `aps-environment` 应用权限**（未获该权限的普通自签包明确关闭推送）；仅发不透明唤醒，去重限流，保持可关且无推送完整可用；
- 局域网发现保持用户主动启用且可关闭，补齐 `ios/WovraApp/Resources/Info.plist` 本地网络/Bonjour 声明与拒权回退。

---

## 4. D4：双壳对称实机重评门禁（闭合 P1-6 / P1-G / 三轮 P1-5）

1. **统一裁决规则（摘要与正文严格一致）**：
   - **G1–G5 为强制入围门禁**：仅自身完整通过 G1–G5 的候选有资格入围；
   - **单方过线即定选该方**；**双方均不达标则阻断发布并先修至达标**（任一方不合格绝不自动成为保底）；
   - **仅当 Electron 与 Tauri 2 双方均独立通过 G1–G5 时，按 G6 比较定选**：在同负载、同 OS 版本、冷/暖启动、**全进程树内存**（含 WebView2/Chromium 全子进程）与 WebView 运行时依赖成本上产出原始样本与 p50/p95——**须在 macOS 与 Windows 两个系统上分别均满足**「Tauri 2 安装包体积 `<= Electron 50%` 且全进程树空闲/中载 p95 内存 `<= Electron 65%`」方定选 Tauri 2，否则定选 Electron。安全与恢复门禁**绝不因日程豁免**。
2. **G1–G5 对称实测清单**：
   - **G1 中文 IME**：macOS 与 Windows 双机在 Composer 与 CodeMirror 6 完整组合/候选框/Esc/Enter/退格无异常；
   - **G2 大 Diff 性能**：CodeMirror 6 加载 10 MiB / 10 万行高亮 Diff，记录原始样本与 p50/p95（目标滚动 `>= 55 fps`、检索 p95 `<= 100 ms`）；
   - **G3 交互式 PTY 终端安全**：明确 **绑定 `cwd` 不等于文件系统隔离**，交互式 PTY 运行于**受信本地桌面用户权限**，**硬禁止经由远程接口触发隐式 shell**；在 Windows ConPTY 与 macOS PTY 实测高吞吐、控制序列、`SIGWINCH`、粘贴安全与进程退出；
   - **G4 窗口边界、关窗保活与崩溃恢复**：对等保留 [windows.ts:45–93](../desktop/src/main/windows.ts)、[localIpc.ts:768–944](../desktop/src/main/localIpc.ts) 与 `wovrad` 的按窗口/来源/工作区授权、严格 CSP、禁任意导航/新窗、原生 IPC 对端身份验证、恶意预览隔离、重订阅背压、草稿 CAS 冲突、崩溃恢复及外部 Home 不被误杀；
   - **G5 壳层安全与更新独立验收**：Electron 验 Fuses + `sandbox`/`contextIsolation` + `utilityProcess`/`MessagePortMain`；Tauri 2 验窗口 Capabilities + WebView2 Evergreen/离线安装与安全补丁；双壳共同验收 OS 签名（macOS 公证 + Windows 安装包签名）、**更新包密码学签名**、元数据完整性、版本下限、`daemon.update.preflight`/`daemon.shutdown` 排空、`wovrad`/适配器兼容与更新中断回滚（对齐 [updater.ts:752–783](../desktop/src/main/updater.ts)）。

---

## 5. 分阶段实施路线与门禁（M4–M7，闭合 P1-7 / P1-H / 三轮 P0-5）

| 阶段 | 核心交付 | 放行门禁（历史已跑门禁全部保留；3 项未测硬件项继续独列） |
| --- | --- | --- |
| **M4a · 契约与前置可行性探针** | 冻结 `WovraBridge`、角色互斥、协议/持久化增量表；在真实 Windows PC / WSL2 / MBP 前置验证 Windows SID DACL、WSL `bwrap` 资格、单 Mac 自验契约与两壳 G5 安全可行性 | 产出双机探针原始样本与结论；阻塞项在编码前暴露 |
| **M4 · 统一内核、共享 Effect Schema 与确定性假 Lead** | 合并 `wovra-m1` 至 `wovra-core`/`HomeDb`/`ReplicaDb`；落地 `TaskKind`/`WritePolicy`/`CreateGraph`+`AwaitingPlanApproval`+整图可验证预检/物理槽位守恒与分离四状态集/单一父预算/`BaselineManifest`+`BuildCandidate`/统一 `verification_job`（含 `now_mono < expires_at_mono`、独立重派与持久停机待证）+ U4 传播/等价可见分流/冷数据 fail-closed/版本化节点投影与完整 `snapshot_id` 分页/按 `scope` 优先 `m1` 迁移清单（含 `m1_policy`、`TaskNote`、非终态图隔离）；**前置共享 Effect/Approval V2 Schema（含 `diff_object_sha256`、`send_gen`、两阶段事务、Graph 与单任务统一发布许可）与假外部执行器**；以**确定性假 Lead** 跑通全链 | 1. 重跑并全部通过既有历史门禁；<br>2. 确定性断点演练覆盖：**单槽异路径防超售与取消后退出未证时 Home 重启还原占用**、**输入零条/全结/跳过 1 应用 2 后切机与 `Complete`/`FollowUp` 竞序**、**验证到期瞬间/Tick 前迟到续期/超时无结果重派**、**U4×重规划**、**审批早于退出（停机线×审批）**、**冷热驱逐一致**、**同路径等待不死锁**、**FTS5 `secure-delete` 与撤权防复活**、**`m1` 迁移（含私密未决提案隔离与 `m1_policy`）崩溃续跑**；<br>3. 手机模拟端基于真实 `diff_object_sha256` 完成 DAG 计划确认、非私密记忆提案与发布审批 |
| **M5 · 真实 ACP 适配、双代理、真实外部作用与恢复期外呼禁令** | 接入锁版本 `acp-extension-codex` / `acp-extension-claude`（`steering` 能力协商 + `egress_profile` 绑定 `resume` + `InputAssigned` 顺序账）；实现 UDS 桥接 `BrokeredStrict`（长期凭据零入箱、工具子进程不继承代理授权）与三层有人值守 `ScopedEgressSubscription`；将 M4 假执行器替换为真实外部执行器，**并在真实外部作用上线前前置落地备份恢复三阶段事务与恢复期外呼禁令（含受限本地核销入口与单机回归）**；补齐 iOS `LAContext` 返回后二次核验；**待严格代理与跨机预算预占落地后再启用真实 LLM Lead** | 1. Linux/WSL 与 macOS 实测活体沙箱探针、**Strict 私有 `$HOME`/工具子进程环境/脱敏日志/撤权立即断流核查**与真实 ACP 多轮/`steer`/全后代进程树退出证明；<br>2. 确定性断点演练覆盖：**U2×U3 拒绝受限私密记忆注入与跨模式禁复用**、**提交插话×断电切机转 `Uncertain` 不重发**、**真实外部调用未知态冻结**、**恢复期禁 `ProbeRemote` 与受限本机核销单机回归**；<br>3. 分别实测 Codex/Claude 订阅真实登录、短期令牌、到期与任务确认/锁屏断连停机 |
| **M6 · Windows PC Home + WSL2 Runner + 零信任盲中继** | Windows 原生 `wovra.exe` Home（SID DACL + 服务化 + 每日加密备份与独立防回滚水位）+ 验收合格的 WSL2 `bwrap` Runner；先用**单套中继实现**跑通全链 TLS-in-WSS 密文信用流控/独立票据/两段配对/`conn_generation`/异机恢复三阶段混沌测试，再验证第二套实现（含 CF DO 休眠后先重注册并同步作废表再放行 `OPEN`）；接独立 `wovra-push`（APNs 服务端凭据）盲推送与 iOS 全资源 `quiesce()` | 1. 确定性断点演练覆盖：**异机备份恢复×撤权/删除防复活**、**旧连接迟退不杀新验证**、**单设备撤权不断离线 MBP**；<br>2. 在用户真实 **Windows PC + MBP + iPhone** 实测 LAN 观察延迟、切 5G 中继切换、单 Mac `SelfVerifiedSingleHost`、Windows 每日加密备份恢复及 iOS `quiesce()` + `Info.plist` 拒权回退；<br>3. 明确继续单独保留 [M3 状态](m3-status.md) 原生 Windows Runner、海外 VPS 24h+ 与物理 iPhone Release 三项独立硬件验收，绝不混同销项 |
| **M7 · 双壳对称定选与日用重 UI** | 在 MBP + Windows PC 完成双壳 G1–G6 对称实测并仅从独立达标方案中定选桌面壳；补齐多会话、CodeMirror 6 Diff/编辑、受控本地 PTY 终端；iOS 补齐 Markdown/高亮与 200 MiB/500 MiB 缓存淘汰 | 1. 双壳原始样本（macOS 与 Windows 分别判定 p50/p95、全进程树内存）与安全门禁归档；<br>2. 桌面与 iOS 连续 1 周主力日用连续性验收零 P0 阻断；<br>3. 守住 ADR-001 §7.1 10 万块库冷启/翻页/内存预算（原始样本与 p50/p95） |
