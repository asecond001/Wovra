# M2 状态（Rust 网络层、同步/配对/审批客户端、UniFFI 与 XCFramework）

2026-12-26 · Apple M5 Pro，macOS 27.3，Rust 1.101.0，iOS Deployment Target 17.0

本页记录 M2（手机跟进）与 **Gate 2 第九轮 Rust 单点收口修复**（针对 Astra 报告 `hpvwy68vs1u54drixeeijq5n`）后 Rust 核心侧的实现与实测结果，对应 `crates/wovra-store/`、`crates/wovra-client/`、`crates/wovra-net/`、`crates/wovra-ffi/`、`crates/wovrad/` 及双切片 `ios/Frameworks/WovraFFI.xcframework`。**改动尚未提交，仍待 Astra 终审放行。**

---

## 一、实现与 Gate 2 九轮闭环清单

### 1. Gate 2 第九轮精准收口（针对 Astra `hpvwy68vs1u54drixeeijq5n` 项 2 + 项 3，Swift FFI 签名零改动）
- **项 2（`set_active_session` 仅发订阅不附带出队命令）**：
  - `crates/wovra-net/src/client.rs` `set_active_session()` 不再调用默认带 64 条全局出队命令的 `outgoing_default`，改为 `outgoing(Some(&session), &[], 40, 200, 0)`（`max_commands = 0`，零出队命令），仅在完整目录分页对账成功后由 `sync_once()` 排空待发箱；
  - 新增 `DirectoryPagePauseHook` 并在回归测试中验证：离线收权再恢复 `All` 后重连暂停在目录第 2 页且活跃 WSS 已建立时调用 `set_active_session`，旧待发命令始终保持 `Saved`、从未发往 Home，放行分页后被安全擦除。
- **项 3（目录 `sessions` 列表与单条超大 `All→Only` 撤权历史的 `kept_sessions` 均按实际字节预算拆页重组）**：
  - `crates/wovra-net/src/server.rs` `authorized_sessions_for_page` 将 `sessions`/`session_heads`、`device_session_revocation` 及每条 `device_narrow_event` 的 `kept_sessions` 统一展平为单快照游标流，按实际 JSON 序列化字节预算（`MAX_DIRECTORY_PAGE_BYTES = 48 KiB`，每页严格 `<= 64 KiB << 256 KiB`）拆分为多块，并以轻量 `"session_access_mode": "all" | "only"` 替代重复序列化整套 `sessions`；
  - `crates/wovra-net/src/client.rs` `authorized_session_directory_with_stats` 在同一 `snapshot_policy_gen` 下循环收齐全部切片，按序拼接 `sessions`/`session_heads`、合并 `session_revoked_gens` 并按 `policy_gen` 完整重组 `kept_sessions`（快照前进则丢弃旧页从第 0 页重启），收齐后才进入对账与出队。

### 2. 前八轮核心基础能力（R1–R8，均保持回归全绿）
- `crates/wovra-core` & `crates/wovra-store`（`unsafe_code = "forbid"`）：跨端正式 `cancel_task`、端口先绑再 `HomeDb::open_and_takeover` 单事务接管、配对 `begin`/`approve`/`reject` 全条件单事务闭环、同动作换参数旧审批原子作废、`object_session_ref` 与 `ObjectStore::read_range` 流式分块、副本 Schema v8 `session_policy_state` + `policy_meta`、Home 权威撤权历史表 `device_session_revocation` / `device_narrow_event`（含增量查询）。
- `crates/wovra-client`（`unsafe_code = "forbid"`）：O(1) 8 KiB 侧车 + 64 字节 `.reverify.slot` 应急标记、可恢复独立错误 `ReverifyRequired`（绝不误报 `DeviceRevoked`）、`WriteQueue` 单事务会话策略状态机（先清旧代再解锁、区分 `applied_gen` 与 `completed_gen`、首次离线新建会话同事务登记 `verified_all_auth_gen`）、绑定副本全事务核验、WAL `pending_scrub` 与暂存清理队列自动重试。
- `crates/wovra-net`（`unsafe_code = "forbid"`）：纯 Rust TLS 1.3 + 禁 0-RTT、业务强制 mTLS / 配对端口分离限流、权威 `session_heads` 水位 + 有序 WSS `Ping`/`Pong` FIFO 屏障、离线授权提交严格绑定 `SyncOutcome::Complete`、高优先级无淘汰 `control_events`（`SessionRevoked` 含 `policy_generation`）、`HEAD` 满长 `.part` 零 416 原子恢复、`shutdown()` 超时显式 `abort()+await`。
- `crates/wovrad`：单一 `attach_task` 后台带退避挂载重试，在已连接且 `Incomplete`/待发箱未清/未追平时自动续跑直至 `Complete`。
- `crates/wovra-ffi` & `WovraFFI.xcframework`：双切片 `ios-arm64` + `ios-arm64-simulator` 与 `ios/WovraApp/Generated/wovra_ffi.swift`（154,624 字节，与 R7/R8 SHA-256 逐字节一致 `85b074e4...`，零 Swift 签名变动，`git diff --check` 零问题）。

---

## 二、自动化验证结果（macOS 本机实测）

| 验证项 | 结果 | 关键证据 |
| --- | --- | --- |
| `scripts/cargo test --workspace --offline` | **250 / 250 通过**（0 失败，14 个测试套件） | `wovra-net` 36（1 unit + 35 integration）、`wovra-ffi` 5、`wovra-client` 19、`wovra-store` 4、`wovra-core` 8、`wovra-protocol` 7、`wovra-sim` 10、`wovra-m1` 136、`wovrad` 25（1 unit + 21 daemon + 3 ipc） |
| `scripts/cargo clippy --workspace --all-targets --offline -- -D warnings` | **0 警告** | 除 `wovra-ffi` 胶水外全工作区 `unsafe_code = "forbid"` |
| `scripts/cargo build --release --offline -p wovrad` | **通过** | 已更新 `target/release/wovrad` |
| `scripts/build-xcframework.sh` | **通过** | 双切片 `ios-arm64` + `ios-arm64-simulator`（`lipo -info` 均为 `arm64`）+ `wovra_ffi.swift` 与 R7/R8 逐字节一致（154,624 字节，`git diff --check` 零警告） |

### Gate 2 第九轮新增 Rust 自动化回归测试（共 +2 项，总数 248 → 250）
- `wovra-net::m2_net::r9_item2_set_active_session_paused_on_directory_page_2_never_drains_old_outbox_command`（项 2）：离线期间 `All → Only(1200×64B) → All`，重连时 WSS 已连上但目录分页暂停在第 2 页 → 调用 `set_active_session("sess-old")` 与 `set_active_session("main")` → 断言旧待发命令始终保持 `Saved` 未出队，放行分页后被安全擦除且 Home 从未收到旧命令。
- `wovra-net::m2_net::r9_item3_max_4096_sessions_64b_all_only_all_chunks_sessions_and_kept_sessions_under_64kib`（项 3）：构造协议最大合法列表 **4096 个 64 字节会话 ID**（~274 KiB > 256 KiB HTTP 上限）执行 `All → Only(4096) → All` → 实测 `Only(4096)` 全部 4096 条 `sessions` 与 `All` 恢复后的单条 4096 元 `kept_sessions` 撤权历史均按 `<= 64 KiB` 多页无损拆页重组，且冷启动重启追平成功。

---

## 三、测试分层与尚未完成的真机项（诚实声明）

| 层级 | 状态 | 说明 |
| --- | --- | --- |
| **Rust 自动化单元/集成/FFI/守护进程测试** | **已通过（250 / 250）** | 本机 macOS 全离线跑通，Clippy 0 警告，`WovraFFI.xcframework` 双切片编译通过 |
| **Desktop 侧** | **Astra R2–R9 确认零阻断** | `target/release/wovrad` 已同步更新 |
| **iOS 模拟器联编 & XCTest** | **Swift FFI 签名与 R7/R8 100% 逐字节一致** | `WovraFFI.xcframework` 已同步更新包含全部 R9 Rust 修复，无需改 Swift 绑定可直接复跑 `xcodebuild test` |
| **iPhone 18 Pro Max 真机 Release / TestFlight 基准实测** | **单列待真机实测（不阻断本轮代码收口）** | 50 次冷启动、200 次发单/切换/滚动交互、5 分钟连续滚动帧率与弱网/切网实测、广域网公网 mTLS 直连均需真机硬件执行，本文档绝不以模拟器或自动化数据替代 |
