# M3 状态（多机闭环：常开 Home + 独立出站 Runner + 代码交接 + 加密备份恢复 + 6×100 故障演练 + `wovra` CLI）

本文严格按照 **四类证据边界**（纯状态机演练 / 环回集成测试 / 独立多进程二进制实测 / 硬件受限待测项）记录 M3 Rust 核心与 CLI 交付物的 Gate 3 第八轮收口实测结果，绝不将本机多进程或环回验证表述为物理跨机/真机验证。对照架构基线见 [决策 001](architecture-decision.md) §5.4、§6.1–6.4、§7 M3、§7.2、§9 R2/R3/R4/R9.2。

## 一、Gate 3 第一轮至第八轮核心加固与闭环清单

### 第八轮收口（针对 Astra 复审，零 P0 + 最后 1 项 P1 闭环）
1. **P1 拒续回包精确区分 `InvalidRequest` 与 `AssignmentStale`，绝不误停当前活跃验证**：
   - `HomeDb::renew_verifier_assignment`（`crates/wovra-store/src/home.rs`）返回显式三态枚举 `VerifyRenewOutcome::{ Renewed, InvalidRequest, AssignmentStale }`：空 `assignment_id` 或匹配当前活跃 `(task_id, verifier_device_id, assignment_id)` 但 `rev`/`attempt_id` 不符时返回 `InvalidRequest`；仅当非空 `assignment_id` 确已失效（任务离开 `Verifying`、指派已撤销或已被新 `assignment_id`/验证机替代）时返回 `AssignmentStale`；
   - `HomeRuntime`（`crates/wovra-net/src/server.rs`）仅在 `VerifyRenewOutcome::AssignmentStale` 且 `assignment_id` 非空时回送定向 `VerifyCancel`，`InvalidRequest` 仅拒绝该帧绝不推送 `VerifyCancel`；
   - `RunnerAgent`（`crates/wovra-runner/src/agent.rs`）彻底移除空 `assignment_id` 通配取消分支，收到空 `assignment_id` 的 `VerifyCancel` 直接忽略（既不终止活跃验证、也不写通配墓碑）。

### 第七轮收口（针对 Astra 复审 `myumiytpyhu6zgwyac3odvaw`，零 P0 + 3 P1 全部闭环）
1. **P1-1 管道读取句柄采用 `Option<JoinHandle>` 防重复 `await` panic，正常出口亦清理残余进程组**：
   - `run_sandboxed_command_async`（`crates/wovra-runner/src/isolation.rs`）将 `stdout_task` 与 `stderr_task` 存为 `Option<JoinHandle<Vec<u8>>>`，任一路完成即置 `None` 消费结果，超时/取消清理仅对仍为 `Some` 的未完成句柄调用 `abort() + await`，彻底消除先排空 stdout 再遇 stderr 超时触发 Tokio `JoinHandle polled after completion` panic；
   - 两条管道均正常关闭返回前同样对进程组执行 `kill_process_group_hard(pgid)`，确保关闭 stdout/stderr 仍 `sleep 30` 的脱离孙进程绝不残留。
2. **P1-2 断线即终止在跑验证（保留已完成待 ACK 报告）+ 续期被拒主动回送 `VerifyCancel`**：
   - `RunnerAgent`（`crates/wovra-runner/src/agent.rs`）通过统一 `on_ws_disconnected` 路径在任意 WSS 断线事件发生时立即取消当前全部在跑验证（`verify_cancel_map`），终止孤立验证进程组，同时完整保留已完成待 Home ACK 的 `pending_verify_reports`；
   - Home 侧 `VerifyRenew` 返回未续期（过期/被替代/任务离开 `Verifying`）时主动经 `send_verify_cancel_reliable` 回送 `VerifyCancel { task_id, attempt_id, assignment_id, reason }`。
3. **P1-3 串行化 `VerifyLease` 与 `VerifyCancel` + 取消投递失败关断连接 + Runner 墓碑拦截早到 `VerifyCancel`**：
   - Home 新增 `verify_dispatch_lock` 串行化 `enqueue_verify_lease_checked`（入队前再查 `HomeDb` 确认该 `assignment_id` 仍有效）与 `send_verify_cancel_reliable`；若 `VerifyCancel` 遇出站队列满 `try_send` 失败，立即向高优先级无界 `ctrl_tx` 发送 `ControlMsg::Shutdown` 关闭该 Runner 连接以触发本地停机，绝不静默丢弃；
   - `RunnerAgent` 新增有界墓碑集 `CancelledVerifyTombstones`（容量 2048）：若 `VerifyCancel(asg)` 先于 `VerifyLease(asg)` 到达，先记入墓碑，迟到的同 `asg` 租约直接丢弃，验证命令启动次数严格为 0。

### 第六轮收口（针对 Astra 复审 `katcmgb650n77hjc3t34cf8c`，1 P0 + 4 P1 全部闭环）
1. **P0-1 普通 `Submit` 先查既有幂等回执，仅对新命令解析动态策略与基线**：
   - `HomeRuntime::process_home_message` 在读取磁盘策略文件或执行 `git rev-parse` 之前，先在 `HomeDb` 锁下核对 Home `Active` 模式、设备 `Submit` 权限以及 `(device, command_id)` 既有回执（并在并发竞态报错路径再次复查）；
   - 命中同键同摘要既有回执直接交由 `HomeDb::handle` 幂等返回原 `Accepted(replayed = true)`（同键异摘要返回 `ID_REUSED`），即使首次入库之后 `.wovra/verify.json` 损坏或显式基线分支被删除也绝不误报 `InvalidMessage`。
2. **P1-1 先合入本次项目策略快照得到有效约束，再执行自动选机路由**：
   - `HomeRuntime::submit_m3_task` 先读取并校验当次磁盘策略快照，合入全部有效约束 `(engine, required_model, min_isolation_level, repo_baseline, verify_cmd, allowed_paths)` 构造统一 `effective_spec`，再以同一 `effective_spec` 驱动 `route_task_decision`、生成 `core_needs` 与冻结 `M3TaskPayload`，彻底避免按空隔离先选中低隔离机器后再叠加策略要求导致合规空闲机无法派单。
3. **P1-2 管道排空与进程组清理统一纳入同一截止时间与取消监控**：
   - `run_sandboxed_command_async` 在 `child.wait()` 返回后不再无界等待 stdout/stderr EOF，而是以 `min(exit + 2s, stop_deadline)` 与 `cancel_rx` 共同限定管道排空；超时或取消立即 `SIGKILL` 整个进程组并 `abort() + await` 有界回收两个管道读任务，父进程退出但后台孙进程仍持有 stdout 管道时按时终止并收敛任务。
4. **P1-3 取消 `Verifying` 任务同事务撤销验证指派、下发 `VerifyCancel` 终止验证进程，且续期与首次提交强制核对 `TaskState::Verifying` 与 `rev`**：
   - `HomeDb::handle_inner` 在任意 `Change::Task(t)` 离开 `TaskState::Verifying`（如 `Cancel`）的同一 `BEGIN IMMEDIATE` 事务内删除对应 `m3_verification_assignment`；
   - `HomeRuntime::process_home_message` 立即向该验证机下发 `RunnerControlFrame::VerifyCancel { task_id, attempt_id, assignment_id, reason }`，`RunnerAgent` 与 `CliGitVerifier` 接入 `ctx.cancel_rx` 立刻终止验证进程组并停发 `VerifyRenew`；
   - `HomeDb::renew_verifier_assignment` 与 `HomeDb::commit_verification_tx` 均在事务内严格核对任务仍为 `TaskState::Verifying` 且 `task.rev == expected_rev`，拒绝一切迟到续期与迟到验证报告（绝不写入 `m3_verify_receipt` 或 `verified` 元数据）。
5. **P1-4 将 `assignment_id` 贯穿 `VerifyRelease` / `VerifyReport` / `VerifyReportAck` / Runner 待确认队列与 `m3_verify_receipt`**：
   - 所有验证控制帧（`VerifyLease` / `VerifyRenew` / `VerifyCancel` / `VerifyRelease` / `VerifyReport` / `VerifyReportAck`）、Runner `pending_verify_reports` 与 `verify_cancel_map`、以及 `HomeDb` `m3_verify_receipt.assignment_id` 全链路精确绑定 `assignment_id`；
   - 同一验证机重连获发新 `asg2` 后，旧 `asg1` 迟到的 `VerifyRelease` 与 `VerifyReport` 一律拒绝（并回送 `VerifyReportAck { assignment_id, accepted: false }`），仅匹配活 `asg2` 的报告提交且幂等 ACK 仅按精确 `(task_id, attempt_id, assignment_id)` 清理队列。

### 第五轮收口（针对 Astra 复审 `swjdywl22nisn380qamx823a`，3 P0 + 2 P1 全部闭环）
1. **P0-1 提交时将基线解析为完整不可变提交 OID，验证与发布严格拒绝符号引用**：
   - `HomeRuntime::resolve_immutable_baseline` 在 `submit_m3_task` 与普通 WSS `Submit` 冻结载荷前：有绑定仓库时经 `git rev-parse --verify <ref>^{commit}` 解析为完整 40/64 位小写 hex 提交 OID；无绑定仓库时仅接受完整不可变 hex OID，拒绝 `main`/`HEAD` 等可变符号引用（`ERR_INVALID_BASELINE`）；
   - `is_immutable_git_oid` 贯穿 `ProductionGitExecutor`、`CliGitVerifier`、`prepare_and_check_git_bundle_for_verify`、`safe_cas_publish_restricted_snapshot`、`safe_cas_publish_bundle` 与 `wovra task merge`，发布端绝不再对冻结/清单/期望基线调用 `git rev-parse`，符号引用直接拒绝。
2. **P0-2 受限快照仅对确定 `io::ErrorKind::NotFound` 记入 `deleted_paths`，其他 I/O/权限错误立即中止打包并严格检查发布删除错误**：
   - `check_intermediate_components` 与 `create_restricted_snapshot_with_baseline` 仅对 `io::ErrorKind::NotFound` 判定缺失并记入 `deleted_paths`；遇 `PermissionDenied` 或任意其他 I/O 错误立即返回 `Err(RunnerError::Io(e))` 中止打包，绝不将不可读文件误写成删除；
   - `safe_cas_publish_restricted_snapshot` 对每条 `fs::remove_file` 严格检查返回结果，仅忽略 `ErrorKind::NotFound`，其余错误一律上报。
3. **P0-3 分离显式 CLI 覆盖与动态磁盘项目策略文件，每次新提交实时读取校验**：
   - `ProjectTaskDefaults::from_workspace_dir` 不再在启动时缓存磁盘策略文件；每次新提交原子调用 `load_live_policy_snapshot()` 实时从磁盘读取同一份策略快照并与显式 CLI 覆盖合并，Home 运行期间收窄 `allowed_paths`、更换 `verify_cmd`、删除或写坏策略文件（`ERR_POLICY_INVALID`）立即作用于后续手机与桌面新提交，且不影响已冻结的旧任务。
4. **P1-4 `.wovra/verify.json` 与 M1 100% 兼容，M3 扩展策略独立拆至 `.wovra/m3-policy.json`（均启用 `#[serde(deny_unknown_fields)]`）**：
   - `ProjectVerifyPolicyFile` 严格对齐 M1 `ProjectChecks`（仅含 `{ verify_cmd, combo_test_cmd }` + `deny_unknown_fields`）；
   - 新增独立 `ProjectM3PolicyFile`（`.wovra/m3-policy.json`，含 `{ allowed_paths, default_engine, default_isolation }` + `deny_unknown_fields`），同一工作区同时创建 M1 `m1.graph.create` 与 M3 任务全部通过。
5. **P1-5 `VerifyRenew` 严格绑定 `(task_id, attempt_id, rev, verifier_device_id, assignment_id)` + 验证命令接入独立超时与异步进程组终止**：
   - `m3_verification_assignment` 新增 `assignment_id`，每次派发生成唯一 ID 随 `VerifyLease` 下发；`HomeDb::renew_verifier_assignment` 严格校验五元组精确匹配，旧尝试/旧指派迟到的 `VerifyRenew` 全部拒绝；
   - `CliGitVerifier` 全面改走异步进程组监管 `verify_git_bundle_in_isolated_repo_async` / `verify_restricted_snapshot_in_isolated_dir_async`，独立配置 `WOVRA_VERIFY_TIMEOUT_MS`（默认 300_000 ms）；超时立即 `SIGKILL` 整个进程组、确认回收退出、停止 `VerifyRenew` 保活、上传超时日志并上报 `passed = false`（exit 124），彻底杜绝无限续期卡死在 `Verifying`。

### 第四轮收口（针对 Astra 复审 `ezpmon9i9666nby590tgspj5`，4 P0 + 2 P1 全部闭环）
1. **P0-1 本地生产 Home 接入桌面绑定工作区与 `.wovra/verify.json`，禁止缺基线或回退执行机默认验收命令**：
   - `ProjectTaskDefaults::from_workspace_dir` 绑定工作区 Git 目录并读取受信项目策略 `<workspace>/.wovra/verify.json`（支持启动后动态读取），`wovrad` `M2HomeManager` 在 `m2.home.start` 时注入当前 `workspace_dir` 并启用 `enforce_frozen_baseline_and_verify = true`；
   - `submit_m3_task` 缺少可解析的 `baseline_commit` 或 `verify_cmd` 时直接返回 `ERR_MISSING_BASELINE` / `ERR_MISSING_VERIFY_CMD`；普通 WSS `Submit` 若缺少冻结基线/验收命令则保留会话消息同步并挂起 `wovra:blocked:missing_frozen_*` 阻塞标签，绝不向 Runner 派发空基线/空验收租约；`ProductionGitExecutor` 彻底移除 `default_verify_cmd` 执行机本地回退，严格要求冻结 `payload.verify_cmd`。
2. **P0-2 每次恢复独立生成 128-bit `restore_instance_id`，绑定声明、唯一继任记录与封存回执**：
   - `restore_encrypted_backup` 每次恢复生成唯一随机 `restore_instance_id` 持久化到 `home_restore_origin`；`SignedHomeDeclaration`（`wovra-home-decl-v2\0`）、旧主 `home_sealed_successor.successor_restore_instance_id` 与 `SignedSealedReceipt`（`wovra-sealed-receipt-v3\0`）全链路绑定 `restore_instance_id`；
   - 同一备份以相同 `new_home_id` 恢复两处时仅先到者可获封存回执，后到者被拒（HTTP 409）且无法复用回执；旧主封存后新主重启（运行 `epoch` 递增、`restore_instance_id` 不变）既有回执与幂等重试均保持有效并成功激活。
3. **P0-3 受限快照发布四方强制校验冻结基线，杜绝叠到前移目标**：
   - `safe_cas_publish_restricted_snapshot`、`wovrad` `m3.task.merge` 与 `wovra task merge` 强制要求非空冻结载荷与非空 `allowed_paths`，并校验 `frozen_payload.baseline_commit == manifest.baseline_commit == expected_target_head == refs/heads/<target_branch>` 四方精确一致；目标分支从 A 前移至 B 后即使传入 B 作期望值也原子拒绝（`CasConflict`）。
4. **P0-4 受限快照显式拆分 `deleted_paths` 与 `omitted_items`，绝不误删省略项**：
   - `RestrictedSnapshotPayload` 与 `RestrictedSnapshotBundle` 显式新增 `deleted_paths: Vec<String>`，由 `create_restricted_snapshot_with_baseline` 仅针对初始已交付基线文件记录任务真实删除，与 `omitted_items`（如悬空符号链接）彻底分离；
   - `safe_cas_publish_restricted_snapshot` 重建候选提交时仅将 `included_paths ∪ deleted_paths` 传给私有 `GIT_INDEX_FILE`，基线中的省略悬空符号链接 100% 原样保留（`mode 120000`）。
5. **P1-5 验证日志上传超时严格在测试结束后起算 + 独立 `VerifyRenew` 保活续期**：
   - 新增 `RunnerControlFrame::VerifyRenew` 与 `HomeDb::renew_verifier_assignment`，`RunnerAgent` 在验证测试执行期间独立周期续期防止长耗时测试被误判超时重派；
   - `CliGitVerifier` 将沙箱验证移至 `spawn_blocking`，且在测试命令退出**之后**才创建 `log_upload_timeout` 上传截止窗口（支持 `WOVRA_VERIFY_LOG_UPLOAD_TIMEOUT_MS`），无论长耗时测试通过或失败均正常上传日志收敛，消除无限 `VerifyRelease` 循环。
6. **P1-6 Git 差异路径核验全面加 `--no-renames -z`，杜绝跨范围重命名漏验源路径**：
   - `create_git_bundle_from_worktree_scoped` 与 `verify_git_bundle_in_isolated_repo_checked` 两处 `git diff` 均强制加 `--no-renames -z`，100% 相似度的跨范围重命名（如 `secret/outside.txt -> allowed/inside.txt`）拆成删源加目标逐项核验并明确拒绝。

### 第三轮收口（针对 Astra 复审 `esat9555rctk70oln9u5k31v`，6 P0 + 3 P1 全部闭环）
1. **P0-1 彻底封死 WSS `ConfirmIsolation` 旁路，确保所有激活必经权威验签并落盘 `home_isolation_proof`**：
   - `HomeDb::restore_gate` 新增 `verified_confirm_tx: bool` 门禁：凡存在 `home_restore_origin` 时，通用 `HomeDb::handle` 一律拒绝 `ConfirmIsolation`，仅 `HomeDb::confirm_isolation_tx` 内部事务允许放行；
   - `HomeRuntime::process_home_message` 拦截 WSS `/v1/sync` 上的 `Command::ConfirmIsolation`，要求结构化 JSON `{ old_home_id, old_home_epoch, proof }` 并统一路由至 `confirm_isolation_for_device` -> `db.confirm_isolation_tx`，原始字符串或伪造 `;proof=...` 后缀一律拒绝且保持 `HOME_MODE_RESTORED_READ_ONLY`；有效 CA 签发 `SignedSealedReceipt` 激活同时原子持久化 `home_isolation_proof`。
2. **P0-2 旧主单事务绑定唯一继任者、支持重启纪元递增、且封存旧主前先预检新主**：
   - `HomeDb` 新增单行表 `home_sealed_successor` 与 `seal_for_successor_tx`：旧主首次封存原子绑定唯一继任者 `(successor_home_id, successor_epoch)`，同继任者重试幂等返回同一回执，第二个继任者（如恢复自同一备份的 `C`）返回 HTTP 409 / `VersionConflict` 严禁再签发第二份回执；
   - `SignedSealedReceipt` 升级至 `"wovra-sealed-receipt-v2\0"` 并区分 `sealed_at_epoch` 与备份 `old_home_epoch`，允许旧主备份后正常重启纪元前移（新主核验 `receipt.sealed_at_epoch >= origin.old_home_epoch`）；
   - `HomeRuntime::precheck_isolation` + `POST /v1/admin/home/precheck-isolation`：`wovra home confirm-isolation` 先远程预检新主来源/对象闭包无误后才封存旧主。
3. **P0-3 自检命令与分块上传全链路接入异步取消/停机线监督**：
   - 新增 `verify_git_bundle_in_isolated_repo_async`、`verify_restricted_snapshot_in_isolated_dir_async` 与 `upload_object_chunked_from_cancellable`，并在 `upload_artifact_with_resume_retry` 的状态查询、逐 1 MiB 分块 PUT 与退避睡眠全链路监听 `cancel_rx` 与 `stop_deadline_rx`；
   - `ProductionGitExecutor` 的 Git bundle 与 RestrictedSnapshot 自检全面改走 `_async` 监督路径，停机线到期或 `StopOrder` 到达时立即 `SIGKILL` 自检进程组并回收退出、中止上传，绝不继续上传产物。
4. **P0-4 普通客户端 `Submit` 在内核派发前冻结 `engine`/`baseline_commit`/`needs`，彻底移除生产执行器回退本机 `HEAD`**：
   - `wovra-core` 新增 `Input::SubmitEnriched`（保留客户端原始 `CommandFrame` 摘要幂等性），`HomeServerConfig` 新增 `project_defaults: ProjectTaskDefaults`（`wovra home start` 支持 `--repo`、`--verify-cmd`、`--default-engine`、`--default-isolation`）；
   - 普通非管理客户端经 WSS 提交空 `input`/`base`/`needs` 的 `Submit` 时，Home 在进入 `wovra-core` 派发前即冻结 `baseline_commit`、默认 `engine`、`min_isolation` 与 `core_needs` 并在单一 SQLite 事务内原子提交，防止被误派至不匹配引擎的 Runner 或在仓库 `HEAD` 前移后漂移；`ProductionGitExecutor` 彻底删除 `read_repo_head` 回退分支，缺冻结 `baseline_commit` 直接拒跑。
5. **P0-5 按引擎绑定模型集合并将选中 `--model` 精确透传给生产适配器子进程**：
   - `RunnerCapabilities` 与 `RunnerSummary` 新增 `engine_models: BTreeMap<String, Vec<String>>` 与 `supports_engine_model(engine, model)`，并在能力标签中写入 `engine_model:{engine}:{model}`；Home 路由与 Runner 接单双重校验 `(engine, required_model)` 组合（`wovra runner start` 新增 `--engine-model ENGINE=MODEL`）；
   - `wovra-cli` `render_adapter_args` 支持 `{model}` 占位符并在未显式占位但任务指定 `required_model` 时自动追加 `--model <required_model>`，严禁忽略已选模型。
6. **P0-6 受限快照严格基于冻结 `baseline_commit` 抽取 + 验证机在运行 `test_cmd` 前强制核验 `allowed_paths` 与精确父提交**：
   - 新增 `create_restricted_snapshot_from_git_commit`：从独立临时目录 `git archive <baseline_commit>` 抽取受限基线，彻底摆脱可变工作树 `HEAD`；
   - 新增 `verify_git_bundle_in_isolated_repo_checked` 与 `verify_restricted_snapshot_in_isolated_dir_checked`：在执行 `test_cmd` 之前严格校验 Git bundle 唯一父提交等于冻结 `baseline_commit`、且变更路径与受限快照路径全部落于冻结 `expected_allowed_paths` 之内；`dispatch_pending_verifications` 对非空 `task.input` 无法读取或解码时严格 fail-closed 拒绝派发。
7. **P1-7 重复 `task_id` 绝不覆盖既有任务元数据**：
   - 新增 `HomeDb::handle_submit_tx`：仅在核心确实创建全新 `Change::Task` 时在同事务内以 `INSERT OR IGNORE` 写入 `m3_task_meta`；重复 `task_id` 返回冲突且已验证任务的 `verification_status`、`artifact_manifest`、`engine` 与 `verifier_runner` 100% 完好。
8. **P1-8 验证机对象传输瞬态故障释放租约而非误判任务失败**：
   - HTTP `502..=504` 统一映射为 `NetError::Network`；新增 `download_artifact_with_retry` 与 `RunnerControlFrame::VerifyRelease`；验证机在对象下载/上传遇 `Net`/`Io`/`Cancelled` 瞬态故障时上报 `VerifyRelease` 释放验证指派，任务保持 `Verifying` 并在对象服务恢复后由 Home 自动重派收敛至 `succeeded / verified`。
9. **P1-9 `history_access=false` 受限快照全链路打通桌面 `m3.task.merge` 与 `wovra task merge` 原子 CAS 发布**：
   - 新增 `safe_cas_publish_restricted_snapshot` 与 `GET /v1/admin/tasks/<id>/payload`：校验已验证快照摘要与冻结 `allowed_paths`、经私有 `GIT_INDEX_FILE` + `commit-tree` 构造目标提交、再以单次原子 `git update-ref --stdin` 发布至 `refs/heads/wovra/m3-<task>`；`wovrad` `m3.task.merge`（保持现有桌面 JSON 契约零破坏）与 `wovra task merge` 均按 `handoff_kind == "restricted_snapshot"` 自动走原子发布且保护已检出 `main` 未提交改动。

### 第二轮收口（针对 Astra 复审 `xqo1aj8eip1vdrucom92lu50`，7 P0 + 4 P1 全部闭环）
1. **P0-1 手机/普通客户端与管理派单统一冻结输入，下载/解码失败严禁静默降级开工**：
   - `HomeDb::handle_with_frozen_submit_input` 与 `HomeRuntime::process_home_message`：普通非管理客户端经 WSS `/v1/sync` 提交仅含 `text`（`input` 为空）的 `Submit` 时，在同一 SQLite 事务内原子构造并落盘带 `ObjectKind::M3TaskPayload` 的冻结输入对象，绑定 `Task.input` 与 outgoing `Lease.input`，同时 100% 保留原始 `CommandFrame` 回执摘要幂等性；
   - `wovra-runner/src/agent.rs` (`download_and_decode_task_payload`)：遇到瞬态网络故障在租期内指数退避重试，遇到对象损坏/JSON 解码失败直接拒跑返回错误，彻底禁止吞成 `None` 跳过隔离复核或退回本机 `HEAD`。
2. **P0-2 严格绑定所选 `engine`/`model` 并彻底拆分 `can_execute` 与 `can_verify`**：
   - `RunnerCapabilities` 与 `RunnerSummary` 显式拆分 `can_execute`、`can_verify`、`supported_engines`；纯验证机（`--verifier-only` 或未配置执行适配器）声明 `can_execute = false` 并上报 `slots = 0`，普通无标签执行单绝不派给纯验证机；
   - `HomeRuntime::route_task_decision`、`submit_m3_task`、`RunnerAgent` 与 `wovra-cli` `ProductionGitExecutor`（支持 `--engine-exec ENGINE=PROG[|ARG...]`）全链路按精确 `engine`（`codex` / `claude` / `acp`）与 `required_model` 路由并分派对应适配器，绝不静默换引擎或换模型。
3. **P0-3 隔离探针与生产沙箱完全一致 + 清空宿主环境 + 严格挂载顺序与边界隔离**：
   - `probe_platform_isolation` 通过与生产执行完全一致的 `build_sandbox_std_command` 实跑自检（Linux 仅真实 `bwrap` 自检通过才上报 `WorkspaceSandbox`，仅有 `unshare` 绝不上报）；
   - Linux `bwrap` 严格先挂 `--tmpfs /tmp` 再 `--bind <attempt_workdir>` 与私有 `HOME`/`TMPDIR`，仅只读挂载最小系统目录（`/usr`, `/bin`, `/lib`, `/lib64`），绝不挂整个宿主 `/`；
   - macOS `sandbox-exec` 默认拒绝 `network*`、`file-write*` 与 `file-read-data`，仅放行最小系统运行目录及本次尝试私有工作目录/`TMPDIR`/`HOME`，实测阻止读取跨任务兄弟目录与用户真实 `$HOME`；
   - 双平台均先 `env_clear()` 再注入严格白名单环境变量（`PATH`、私有 `HOME`、私有 `TMPDIR`、`LC_ALL=C.UTF-8`、`GIT_CONFIG_*`）。
4. **P0-4 生产进程独立监督停机时钟与真实进程树退出证明**：
   - 每个活动尝试启动独立于 WSS 重连循环的停机线 watchdog 任务，实时追踪 `Run::stop_line_ms()`；
   - `run_sandboxed_command_async` 与 `ProductionGitExecutor` 将子进程放入独立 Unix 进程组（`process_group(0)`），通过 `tokio::select!` 实时监听 `cancel_rx` 与 `stop_deadline_rx`，触发后立即 `SIGKILL` 整个进程组并 `child.wait().await` 确认 OS 回收、禁止继续自检与上传，确认退出后才记录 `Exited` 上报 `Stopped`（实测真实长时阻塞子进程 `/bin/sleep 30`）。
5. **P0-5 独立验证绑定冻结任务约束 + 单事务原子证据与幂等 `VerifyReportAck`**：
   - Home 从冻结 `task.input`（`M3TaskPayload`）派生验证约束（`expected_baseline_commit`、`expected_verify_cmd`、`expected_allowed_paths`、`expected_history_access`）随 `VerifyLease` 下发，验证机严格核对执行机清单；
   - `HomeDb::commit_verification_tx` 在单一 `BEGIN IMMEDIATE` SQLite 事务内原子校验通过报告必填非空 `result_commit_or_patch` 与 `log_object`、推进 `Input::Verified`、持久化 `m3_verify_receipt(evidence_json)`、更新 `m3_task_meta` 并清理待验指派（任何 DB 错误全事务回滚）；
   - `VerifyReportAck` 丢失重发同一报告时命中 `m3_verify_receipt` 幂等回送 `VerifyReportAck { accepted: true }` 收敛。
6. **P0-6 单次原子 `git update-ref --stdin` 事务 + 独立临时 ref + 精确校验获批 `candidate_sha`**：
   - `m3.task.merge`、`wovra task merge` 与 `safe_cas_publish_bundle` 强制传入并校验获批 `expected_candidate_sha`；
   - 先 fetch 到每次调用唯一的私有临时引用 `refs/wovra-staging/<random>`（彻底弃用共享 `FETCH_HEAD`，Drop 自动清理），核对 SHA 一致后通过单次原子 `git update-ref --stdin` 事务（`start` → `verify refs/heads/<target> <expected_head>` → `create refs/heads/wovra/m3-<task> <candidate_sha>` → `prepare` → `commit`）发布，并发竞态严格单胜者且目标前移原子中止。
7. **P0-7 新主激活强制绑定旧主加密封存回执或可审计隔离证明**：
   - 旧主验签 `SignedHomeDeclaration` 封存为 `HOME_MODE_SEALED` 时，由工作区 CA 签发并返回 `SignedSealedReceipt { workspace, old_home_id, old_home_epoch, sealed_for_home_id, sealed_for_epoch, signature_hex }`；
   - `HomeRuntime::confirm_isolation` 与 `HomeDb::confirm_isolation_tx` / `restore_gate` 强制要求：(a) 持久化 `home_restore_origin` 存在且 `(old_home_id, old_home_epoch)` 精确匹配；(b) 完整类型化递归对象闭包无缺损；(c) 附带通过 CA 验签且绑定双主的 `SignedSealedReceipt` 或显式非空 `ExternalAttestation` 并落盘至 `home_isolation_proof` 表；无证明调用一律拒绝并保持 `HOME_MODE_RESTORED_READ_ONLY`。
8. **P1-8 备份严格绑定所选 Home，远端模式禁备空本地库**：
   - `wovrad` 连接远端 Home（`WOVRA_REMOTE_HOME_IDENTITY`）时，`m3.fleet.status` 返回 `home_scope: "remote"`、`backup_supported: false`，`m3.backup.create` / `m3.backup.verify_restore` 直接返回 `ERR_REMOTE_BACKUP_UNSUPPORTED` 且绝不创建本地 `home.db`；
   - `create_encrypted_backup` / `verify_encrypted_backup` / `restore_encrypted_backup` 统一校验有效 `workspace` 与完整 `pki/{ca.crt,ca.key,home.crt,home.key}`，拒绝空库/未初始化库。
9. **P1-9 递归对象闭包严格按已注册对象类型与具名引用字段遍历**：
   - `HomeDb` 新增 `object_kind` 表标注 `ArtifactManifest` / `M3TaskPayload` / `RestrictedSnapshotManifest` / `RawBlob`，彻底删除任意 JSON/字符串 64 位 hex 启发式扫描；
   - `collect_recursive_object_closure` 仅沿明确清单类型与具名引用字段遍历：提示词/普通日志包含 `{"sha256":"<64hex>"}` 时备份恢复完全通过，而删除真实清单引用的子对象仍严格阻断 `ConfirmIsolation`。
10. **P1-10 上传中途断网保留待传产物并重查服务端偏移自动续传**：
    - `upload_artifact_with_resume_retry` 先落盘 `pending-uploads/*.pending`，遇真实中途断网按退避循环重查 `GET /v1/objects/<sha256>/upload-status` 并从服务端确认偏移自动续传完成，绝不丢弃为 `finish = None`。
11. **P1-11 私有全新 Git 索引 + 接入生产受限快照路径**：
    - `create_git_bundle_from_worktree_scoped` / `_async` 始终基于 `baseline_commit` 新建私有临时索引 `GIT_INDEX_FILE`（`git read-tree <baseline>`），仅按 `allowed_paths` 同步新增、修改及删除（`update-index --force-remove`）并用 `git commit-tree` 打包，工具在 `.git/index` 预先 `git add` 的范围外文件绝不随包交付；
    - `history_access: false` 全链路接入 `ProductionGitExecutor`、`CliGitVerifier` 与 `verify_restricted_snapshot_in_isolated_dir`。

### 第一轮已闭环基础能力（保持全绿）
- 常开 VPS 模式（`execute_enabled = false` + `PublicDirectMtls`）、在线 mTLS 1.3 `/v1/admin/*` 管理通道、原子 `0o700` 暂存只读恢复（`BACKUP_VERSION = 2` 内置 `pki/`）、可部署每日加密备份定时模板（[wovra-backup.service](../deploy/systemd/wovra-backup.service)、[wovra-backup.timer](../deploy/systemd/wovra-backup.timer)、[dev.wovra.backup.plist](../deploy/launchd/dev.wovra.backup.plist)）、Verifier 掉线/Home 重启重派、及 `wovra-m1` 多引擎适配器发现（`m3.adapters.list`）。

## 二、分层实测证据（macOS `aarch64-apple-darwin`）

### 1. 纯状态机演练（`wovra-sim` + 发布版 `wovra drills run`）
- `scripts/cargo test --offline -p wovra-sim`：**11 / 11 通过**（含 `structured_redacted_6x100_drills_report_contains_no_prompt_code_or_credentials`、100k 块摘要一致、SIGKILL 与随机故障不丢意图、golden 校验）。
- `target/release/wovra drills run --iterations 100`：**600 / 600 通过（6 类 ADR §7.2 演练各 100/100，完整保留脱敏 `all_runs` 与 `trace::replay` 复验统计，0 失败）**。

### 2. 本机环回与模块集成测试（`scripts/cargo test --workspace --offline`）
- 全工作区 Rust 测试：**334 / 334 通过（0 失败、0 忽略）**：
  - `wovra-m1`: 170（78 unit + 92 integration，含 ACP stdio + Claude Code 适配器套件）
  - `wovra-net`: 36（1 unit + 35 integration）
  - `wovra-runner`: 40（涵盖前七轮 39 项 + 第八轮新增 1 项精确回归：`m3_rejected_verify_renew_invalid_request_never_kills_live_assignment_while_stale_cancels`）
  - `wovrad`: 29（1 unit + 25 daemon contract/process + 3 ipc；`m3_wovrad_local_home_freezes_workspace_baseline_and_verify_cmd_for_mobile_and_desktop` 同步覆盖 P1-4 同一工作区连续创建 M1 `m1.graph.create` 与 M3 任务）
  - `wovra-client`: 19
  - `wovra-sim`: 11（7 drills + 4 properties）
  - `wovra-core`: 8（1 unit + 7 replica_rules）
  - `wovra-protocol`: 7
  - `wovra-ffi`: 5
  - `wovra-cli`: 5（CLI 备份/空库拦截/恢复/演练冒烟 + 下方 4 项独立多进程二进制实测）
  - `wovra-store`: 4
- 严格静态检查 `scripts/cargo clippy --workspace --all-targets --offline -- -D warnings`：**0 警告、0 错误**。
- Release 构建 `scripts/cargo build --release --offline -p wovrad -p wovra-cli`：**PASS**（产出 `target/release/wovrad` 与 `target/release/wovra`）。

### 3. 独立多进程二进制端到端实测（`crates/wovra-cli/tests/cli_smoke.rs`）
- `wovra_multiprocess_vps_home_two_runners_live_pairing_and_safe_cas_merge`：**PASS**
  - 真实启动 3 个独立 OS 进程（`wovra home start --vps-mode`、`wovra runner start` 双引擎执行机 `codex`+`claude`、`wovra runner start` 纯验证机 `can_execute = false`）+ 多次独立 CLI 管理进程（`wovra pair invite/approve`、`wovra runner pair`、`wovra task submit/list/merge`）；
  - 依次跑通默认 `codex` 任务与 `--engine claude` 精确适配器分派任务、独立验证机沙箱复验、带 `expected_candidate_sha` 校验的单次原子 `git update-ref --stdin` 发布至 `refs/heads/wovra/m3-<task>`，且已检出 `main` 未提交用户改动零丢失。
- `wovra_multiprocess_per_engine_model_binding_and_adapter_model_arg`（第三轮 P0-5）：**PASS**
  - 真实启动多进程 VPS Home + 配置 `--engine-exec` 与 `--engine-model codex=model-alpha` / `codex=model-beta` / `claude=claude-only-model` 的执行机 + `--verifier-only` 验证机；
  - 验证跨引擎模型错配（`claude` + `model-alpha`）严格不路由；相同提示词分别指定 `--model model-alpha` 与 `--model model-beta` 时精确向子进程透传对应 `--model` 参数并通过独立验证。
- `wovra_multiprocess_long_verify_exceeding_upload_window_succeeds_and_fails_cleanly`（第四轮 P1-5）：**PASS**
  - 真实启动多进程 VPS Home + 执行机 + 设置 `WOVRA_VERIFY_LOG_UPLOAD_TIMEOUT_MS=800` 的独立验证机，依次执行耗时 `1.6s`（超过上传超时窗口 2 倍）的通过与失败验证脚本；
  - 验证日志上传在测试退出后起算并正常上传，通过任务收敛至 `succeeded / verified`，失败任务准确提交 `failed / failed`（无无限 `VerifyRelease` 循环）。
- `wovra_multiprocess_hanging_verify_times_out_kills_process_group_and_fails_cleanly`（第五轮 P1-5）：**PASS**
  - 真实启动独立 `wovra home start --vps-mode` + 设置 `WOVRA_VERIFY_TIMEOUT_MS=1200` 的独立 `wovra runner start --verifier-only` 进程执行挂起的 `sh hang_verify.sh`（`sleep 30`）；
  - 验证 1.2s 超时后立即 `SIGKILL` 整个进程组、停止 `VerifyRenew`、上传超时日志并使任务在 3.4s 内收敛至 `failed / failed`。

### 4. 硬件受限待测项（本机环回/多进程不替代下列物理实测）
1. **物理 Windows PC Runner 实机验证**：Windows 真实文件系统、路径大小写/反斜杠、隔离探针、本地凭据与断电恢复实测。
2. **物理海外 Linux VPS 常开 Home 实机验证**：真实公网固定 IP + 跨洋 RTT/丢包条件下的直连 mTLS 1.3 长连接、24h+ 稳定性与分块续传吞吐。
3. **物理 iPhone 18 Pro Max 真机 Release / TestFlight 遥测**：真实蜂窝/Wi-Fi 切网、弱网追平延迟与真机内存/电量遥测。
