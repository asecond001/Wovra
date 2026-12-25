# M1 状态（Mac 单机桌面工作台）

2026-12-26 · Apple M5 Pro，macOS 27.3，Rust 1.101.0，Node.js v22.24.0，Codex CLI 0.179.0-alpha.5.1

M1 的核心引擎在 `crates/wovra-m1`，守护进程在 `crates/wovrad`，工作台在 `desktop/`。本页对应 Astra 第五轮复审之后的返工，**改动尚未提交，也尚未经过再次复审**。

**结论：复审列出的守护进程与引擎问题都已修改，并有自动测试。这不等于放行：macOS 端仍待复审，Windows 端没有编译过，也没有运行过。**

上一版写的"macOS 端的放行条件已通过"和各项隔离的绝对说法不成立，已撤回。

下文分三类：**自动断言**（测试失败就会报错）、**实测观察**（在这台机器上跑过，不保证每次一样）、**剩余边界**（没有解决或没有验证）。

---

## 自动断言

### 权限与记忆

| 行为 | 测试 |
| --- | --- |
| 私密记忆先按当前策略授权，再读正文。撤权或换设备后，概览、列表、详情、批准、拒绝、查询、删除全部拒绝并写审计 | `memory::losing_the_right_to_a_private_domain_closes_every_entry_point` |
| Worker 会话每次使用都核对当前尝试、令牌、模型和节点状态，节点丢弃后立即失效 | `race_tests::a_worker_session_is_worth_only_what_the_store_says`、`memory::worker_rights_*` |
| 授权、撤权与审计在同一事务，审计写不进去就不生效 | `memory::a_policy_change_without_its_audit_row_does_not_happen` |
| 提案去重不会透露当前模型看不到或已过期的条目 | `memory::a_duplicate_is_only_linked_for_those_who_may_see_it` |
| 记忆、提案或授权一有改动，`memory_revision` 就在同一事务内递增；读取、被拒的请求和其他工作不会让它变 | `memory::the_memory_revision_counts_every_change_*`、`contract::a_second_client_notices_changes_*`（删除后再产生 60 条无关审计） |
| 条目到期后，没有任何写入也会从概览、列表、查询和详情里消失；已批准及关联去重提案（含提交时去重、批准时去重、已有旧行）统一按自身与关联记忆两者较早有效期过滤并透传 `expires_at_ms`。空的删除记录保留 | `memory::an_expired_text_disappears_from_every_list_*`、`memory::a_deduplicated_proposal_expires_with_the_earlier_of_itself_and_its_memory` |

### 草稿与发件箱

| 行为 | 测试 |
| --- | --- |
| 副本库登记账户和工作区。换任何一个去打开都返回 `ERR_REPLICA_OWNERSHIP_MISMATCH`，读不到原来的草稿和待发消息，库也不会被改动 | `process::a_replica_is_refused_to_every_other_account_and_workspace` |
| 每次读写都在同一事务里核对归属。库被别人自动或用 `--claim-replica` 认领后，之前打开、一直没关的客户端读写全部被拒，新归属的数据完好 | `wovra-client` 的 `a_client_from_before_the_claim_*`（16 个读写入口） |
| 默认副本路径按账户和工作区分开 | `process::every_account_and_workspace_has_its_own_default_replica` |
| 保存草稿时版本不符就不写入，并返回最新内容。发送只清掉它所依据的那一版草稿 | `contract::a_draft_of_the_second_window_survives_*`、`wovra-core` 与 `wovra-client` 的草稿测试 |
| 一个窗口接管另一个窗口还没入队的发送后，旧请求迟到也只会收到 `ERR_COMMAND_SUPERSEDED`。旧请求已入队且未撤回时，带 `supersede_command_id` 的草稿保存与发送均拒绝落盘/入队，原样保留当前草稿并返回 `applied=false, already_queued=true`；仅在本地撤回（`withdrawn`）后才允许接管保存与重发。两边同时到达时恰好入队一条 | `contract::a_send_replaced_by_the_second_window_*`、`wovra-client` 的 `a_send_taken_over_*`、`a_send_that_arrived_first_*`、`of_a_late_send_*` |

### 工作区与仓库身份

| 行为 | 测试 |
| --- | --- |
| 工作区根目录打开后一直持有句柄，读取、临时文件、替换和清理都相对句柄进行，不重新解析路径 | `sandbox::tests::fs_attacks::*`（7 项，含改名前一刻替换目录） |
| `cat` 与 `git diff` 对硬链接、符号链接和受限文件的结论一致；Git 在只读沙箱中运行，运行期间文件被换掉则作废输出 | `terminal::tests::git_and_cat_refuse_the_same_files`、`a_file_swapped_while_git_runs_voids_its_output` |
| 换目录、同一路径换仓库都会拒绝启动，需要 `--rebind-workspace` 确认。旧任务之后只能查看，不能运行或发布 | `state::a_store_bound_to_one_directory_*`、`state::another_repository_at_the_same_path_*`、`process::a_changed_workspace_directory_*` |
| 换绑之后，对旧任务图的丢弃、重试、启动、验证和批准全部拒绝；数据库各表、私有目录和两个仓库都保持原样，仍在运行的旧进程也不会被停掉 | `state::decisions_about_graphs_of_the_earlier_directory_*`、`race_tests::a_decision_after_a_rebind_stops_nothing` |
| 建图只接受当前绑定的仓库，演示图只能用为它登记的演示仓库 | `state::only_the_bound_repository_takes_new_graphs` |
| 终端命令只解析一次。`"git" log`、`'git' status` 这类写法同样核对仓库身份 | `state::a_quoted_git_is_bound_to_the_repository_as_well` |
| 握手与概览返回账户、工作区、目录、数据库和仓库身份，两边一致 | `process::a_daemon_serves_one_workspace_for_life` |

### 验证与发布

| 行为 | 测试 |
| --- | --- |
| 没有组合测试就是 `unverified`，不签发审批，批准返回 `ERR_COMBO_TEST_REQUIRED`。无测试、失败、成功三条链路都覆盖 | `integrate::only_a_candidate_whose_combo_test_passed_can_be_approved` |
| 只创建新分支 `wovra/<任务图 ID>`，从不移动已有分支。指定了已有分支时返回 `hand_off_required`，由用户自己合入 | `integrate::approval_must_quote_all_three_parts`、`race_tests::a_checkout_during_the_import_*` |
| 对象和分支都通过事先核验并一直持有的 `.git` 目录句柄写入，不让 Git 按路径写。打包后、导入前换成另一个仓库时发布被拒，那个仓库的 `objects/` 和 `refs/` 逐字节不变 | `race_tests::a_repository_swapped_before_the_import_receives_no_object` |
| 导入期间有人抢先创建同名分支（包括只在 `packed-refs` 里的）、持有分支锁，或仓库被换掉，都不会覆盖或误写 | `race_tests::a_branch_created_during_the_import_*`、`race_tests::a_packed_or_locked_branch_*`、`race_tests::a_repository_swapped_during_the_import_*` |
| 创建分支前和结算前，从候选提交开始逐个读回提交、目录树和全部文件，重新计算哈希。仓库里已有同名损坏对象、缺子树、对象被截断或换成别的内容时，都不创建分支，不标 `merged`，私有仓库保留 | `race_tests::a_damaged_object_of_the_same_name_*`、`race_tests::a_candidate_that_did_not_arrive_completely_*` |
| 分支创建后、结算前中断，重启时对象已损坏：保持待定，修好后再结算为 `merged` | `race_tests::a_recovered_merge_does_not_count_until_*` |
| 每次验证开始时就撤销上一次的审批。超时、存储失败或守护进程退出后保持 `unverified`，旧审批不能发布 | `race_tests::an_interrupted_verification_leaves_nothing_to_approve` |
| Diff 和日志按尝试保存。新尝试没有产物时返回 `ready: false`，不会显示上一次的内容 | `integrate::a_later_attempt_never_shows_what_an_earlier_one_made` |
| 从版本 3 升级时撤销全部待审批，候选显示为 `unverified`，重新验证后才能发布。已发布的图和待结算的账本不变 | `state::an_approval_from_an_older_store_*` |
| 从版本 3 升级时，旧日志和 Diff 只归给确实完成的那次尝试；说不清归属的返回 `ready: false` 并清掉旧的展示字段 | `state::an_older_store_keeps_its_texts_*` |
| 集成结果和它的 Diff 在同一个快照里读取 | `integrate::integration_details_are_read_at_one_moment` |
| 发布中断后按真实分支结算。对象缺失、损坏、仓库不在或身份不符时保持待定，不当作失败 | `integrate::a_merge_whose_result_cannot_be_read_stays_open_until_it_can` |
| Diff 按固定候选或尝试分块读取，超过 8 MiB 也完整。无法完整提供时不能批准 | `integrate::a_diff_larger_than_the_stored_part_*`、`integrate::a_candidate_whose_diff_cannot_be_shown_completely_*` |

### 进程、凭据与恢复

| 行为 | 测试 |
| --- | --- |
| 验收命令看不到 Codex 的登录目录、临时目录和 Git 索引 | `codex::a_check_finds_nothing_of_the_engine` |
| 登录副本删不掉时停止后续步骤，节点等待处理，清理任务保留并在重启后重试 | `codex::a_login_copy_that_cannot_be_removed_stops_the_attempt` |
| 畸形行、失败事件、stderr 和最终说明先脱敏，再进入回调、摘要和数据库 | `codex::a_login_printed_in_any_form_*` |
| 子进程先登记再执行；登记失败则不执行 | `supervisor::tests::the_gate_opens_*`、`race_tests::a_combo_test_that_could_not_be_recorded_*` |
| 无法确认旧进程已结束时，不清目录、不重排，等待处理 | `race_tests::an_attempt_that_may_still_run_*`、`race_tests::an_interrupted_combo_test_*` |
| 真实 `SIGKILL` 后停掉残留的 Codex 和组合测试；`SIGTERM` 会等它们停下再退出 | `process::sigkill_during_*`（2 项）、`process::sigterm_ends_running_workers` |
| 输出读取出错或没有完整结束时，不算成功。主进程退出后最多再等 2 秒，且不超过总时限；遗留进程继续输出也不会延长，期间仍可取消 | `supervisor::tests::output_held_open_or_unreadable_*` |
| 遗留进程仍占着输出时返回 `ERR_PROCESS_UNCONFIRMED`，节点等待用户处理 | `codex::an_engine_that_leaves_a_process_behind_*` |
| 启动前就失败的运行不扣预算，修好后可重试 | `codex::a_run_that_never_started_costs_nothing_*` |
| 同时发起的 `start` 共享同一个落盘结果，失败时所有人都收到错误 | `race_tests::concurrent_starts_*`、`race_tests::a_start_that_could_not_be_stored_*` |
| 恢复扫描没有数量上限；待处理的任务不会被较新的任务挤出 | `race_tests::every_running_graph_is_found_*`、`state::waiting_graphs_stay_visible_*` |
| 已结束任务的目录由持久登记的清理任务删除 | `graph::directories_of_finished_graphs_*` |

### 结果

1. `scripts/cargo test --workspace`：**200/200**，连续 2 轮全部通过（`wovra-client` 13、`wovra-core` 8、`wovra-m1` 单测 67 + 集成 69、`wovra-protocol` 7、`wovra-sim` 10、`wovra-store` 4、`wovrad` 单测 1 + 集成 21）。
2. `scripts/cargo clippy --workspace --all-targets -- -D warnings`：**0 警告**，全工作区保持 `unsafe_code = "forbid"`。
3. `desktop/scripts/verify-desktop.sh`（对接本次重新编译的 `release` 版 `wovrad`）：**175/175**（`WOVRA_DESKTOP_E2E={"ok":true,"passed":175,"failed":0}`），单独运行通过。**这套验证不要并行跑。**

---

## 实测观察

真实 Codex 在上一轮返工后跑了一次，本轮没有重跑（`scripts/cargo run -p wovra-m1 --example codex_live`），结果 `PASS`：

- Codex 的事件里能看到两次真实的读取：工作区内的对照文件读取成功，工作区外的标记文件读取被拒绝。
- 只改了 `calc.py`，组合测试通过后发布到新分支。源仓库的 `HEAD`、`main` 和工作区状态没有变化。
- 用户的登录文件前后校验和一致。

如果模型跳过了任一次读取，示例会输出 `UNVERIFIED` 并以退出码 2 结束，不会算作通过。这一次通过只说明这条读取被拦住，不能证明 Codex 沙箱没有其他漏洞。

---

## 使用要点

- **组合测试**：创建任务时传入，或写在项目的 `.wovra/verify.json`，例如 `{"verify_cmd": "make check", "combo_test_cmd": "make test"}`。传入的值优先。Worker 不能修改 `.wovra/`。
- **副本库**：默认在 `~/.wovra/replicas/<账户与工作区的摘要>/replica.db`。旧的 `~/.wovra/replica.db` 不会自动迁移。没有登记归属、又含有用户数据的旧库会返回 `ERR_REPLICA_UNCLAIMED`，确认属于当前账户后，用 `--db <旧库> --claim-replica` 启动一次即可认领。
- **升级**：`m1.db` 从版本 3 升到 4，副本库升到版本 3，都在首次启动时自动完成，有测试覆盖。升级后旧版 `wovrad` 不能再打开它们。旧库里等待批准的候选需要重新验证。
- **验证进行中**：图上显示 `verifying: true`，`integration` 为空，结束后才有结果。
- **终态**：`merged` 表示已发布到新分支；`handed_off` 表示已发布，但还需要用户合入自己指定的分支。
- **Codex 程序**：`WOVRA_CODEX_BIN` 优先，指定的文件不存在就报错，不会改用别的版本。
- **Codex 登录**：每次只复制必要的登录信息，不含刷新令牌。登录即将过期时拒绝启动。
- **Codex 续接**：不支持。重试是新的运行，会重新占用预算。

---

## 剩余边界

### Windows 待实机验证

本机没有 Windows 编译目标，相关代码**从未编译**：

- **命名管道**：只有骨架，启动时返回 `ERR_TRANSPORT_UNSUPPORTED`。
- **命令沙箱**：没有实现，验收和组合测试返回 `ERR_ISOLATION_UNAVAILABLE`。
- **文件访问**：默认拒绝。路径规则只在 macOS 上测过。

### macOS

- **沙箱**：依赖系统的 `sandbox-exec`，Apple 已将它标为弃用。它的策略由系统执行，我们只测了列出的读写方式。
- **脱离控制的进程**：残留进程靠登记的进程组和标记查找。故意改换进程组并抹掉标记的后台进程可能找不到。节点此时会等待处理，但用户选择重试或守护进程重启后，找不到的进程会按已结束对待。
- **已检出检查**：发布前会检查新分支名是否已被某个工作树占用，这只是提示，不是互斥。真正的保证是从不移动已有分支。
- **发布校验的范围**：覆盖候选的提交、它到基准之间的提交，以及它们的全部目录树和文件。基准之前的历史是用户自己的，不重新读取。仓库里原有文件的对象若已损坏，也会拒绝发布。约 300 MB、1 万个文件的仓库，一次发布约 3 秒。
- **发布**：新分支没有 reflog 记录。仓库使用 reftable 格式时拒绝发布。如果恰好在创建分支的瞬间崩溃，可能留下 `<ID>.lock`，需要手动删除。
- **记忆版本号**：只反映写入。条目到期时版本号不变，客户端要按 `expires_at_ms` 自己淘汰缓存。
- **未决定的提案**：即使已过有效期，仍显示给用户，直到批准或拒绝。
- **仓库身份**：由目录、`.git` 位置和初始提交组成。磁盘设备号在重启后可能变化，因此启动时不作为拒绝依据。
- **同一用户的其他程序**：可以直接改写状态目录或仓库，不在防护范围内。
- **Git 版本**：需要 2.43 或更新；更旧的版本会让分支状态显示为"不可判定"。
- **Diff**：单个上限 64 MiB，超过就不能批准。任务结束并清理后，只保留前 8 MiB 供查看，并标明不完整。非 UTF-8 字节显示为 `<E9>` 这样的转义。
- **脱敏**：按已知登录值和常见格式匹配，编码或拆开后的内容可能漏掉。
- **受保护的文件**：`.env`、密钥和符号链接不会进入 Worker 的副本，依赖它们的命令会失败。
- **预算**：按节点预留额度结算，不是 Codex 的真实用量。
- **Worker 记忆访问**：Worker 还没有连接守护进程的通道，它的记忆权限只在引擎接口层执行和测试。
- **第三方插件**：安装关闭，只接受未改动的内置插件。
