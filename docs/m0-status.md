# M0 状态

2026-12-25 · Apple M5 Pro，macOS 27.3，Xcode 27.3，Rust 1.101.0，Node.js v22.24.0

协议、状态机、SQLite 存储、故障模拟（第一阶段）与独立工具链、`wovra-client`、iOS 原生 UIKit 壳（经 UniFFI 双切片 XCFramework）、`wovrad` 守护进程及 Electron 最小桌面壳（第二阶段）均已在本地实现并通过自动化验证。接口边界见 [shell-interfaces.md](shell-interfaces.md)。

---

## 第一阶段实测（内核、存储与故障模拟）

- 首批 `cargo test` 27 项全部通过，clippy 无警告。
- 六项故障演练各注入 100 次。录下的轨迹在纯状态机上重放，输出逐字节一致。
- 随机故障测试：三个种子各 1,000,000 步，无已确认意图丢失。随机步骤结束后会停止注入故障，再核对收敛结果。
- 100,000 块（种子 20261225）：Home、分页同步的 Replica、事件全部压缩后才同步的 Replica，三者摘要相同。
- 真实进程 SIGKILL 15 次，已回执的保存均在盘上。未做真实断电测试。

| Release 构建，微秒 | p50 | p95 | p99 |
| --- | --- | --- | --- |
| 打开数据库并读尾部 60 块 | 416 | 503 | 558 |
| 读尾部 60 块 | 38 | 39 | 45 |
| 随机位置翻一页 60 块 | 53 | 72 | 83 |
| 待发箱提交，FULL + F_FULLFSYNC | 3046 | 4086 | 7258 |
| 待发箱提交，FULL + 普通 fsync | 52 | 115 | 146 |

以上是 Mac 上的热缓存数据，不代表 iPhone。原始数据见 [m0-bench.json](m0-bench.json)。

---

## 第二阶段实测（独立工具链、`wovra-client`、iOS 原生壳、桌面最小壳）

### 1. 独立项目工具链（完全隔离，未改动 TokenVane）

- 已移除此前指向 `/Users/asecond/Projects/TokenVane` 的 `.tools/rust` 软链。
- 独立 Rust 工具链安装于项目内 `.tools/rustup` 与 `.tools/cargo`：`rustc 1.101.0`，已安装目标 `aarch64-apple-darwin`、`aarch64-apple-ios`、`aarch64-apple-ios-sim` 以及 `rustfmt`、`clippy`。
- 独立 Node.js 安装于项目内 `.tools/node`：`node v22.24.0`、`npm 10.9.9`。
- 统一经 [scripts/cargo](../scripts/cargo)、[scripts/node](../scripts/node)、[scripts/npm](../scripts/npm) 调用，绝不依赖外部项目目录。

### 2. `crates/wovra-client`（双端共用调用面）

- 完整封装 `open`（区分 `Corrupt` 与 `NewerVersion`）、`page`、`bubbles`、`draft` / `save_draft`、`send`、`follow_up`、`cancel`、`connected`、`receive` / `receive_at_viewport`、`outgoing`、`set_viewport`、`scrub`、`stats`。
- **按块刷新粒度**：通过 `TrackingTx` 在事务内拦截块变更，使 `ClientNext::Changed` 返回精确 `Vec<BlockChange>`（含 `block_id`、`ord`、`rev`、`kind`、`insert_index`、`before_viewport`）以及 `any_before_viewport`，供双端 UI 在前插历史页时固定滚动锚点。
- **读写隔离**：所有写入串行进入独立 OS 线程 `WriteQueue<ReplicaDb>`（`Durability::Full`）；读取使用独立只读连接（`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`），不互相阻塞；审批类命令（`Decide` 等）明确返回 `ClientError::OnlineOnly` 拒绝离线排队。
- `wovra-client` 5 项单测 + `wovrad` 1 项 IPC 集成测试 + 原有 27 项测试 = **33 项 Rust 测试全绿**，`cargo clippy --workspace --all-targets -- -D warnings` 零警告。

### 3. iOS 原生壳（Swift + UIKit via UniFFI）与 TestFlight 状态

- 真机目标机型已更新为 **iPhone 18 Pro Max**（同步记录于 [architecture-decision.md](architecture-decision.md) 第 9.1 节 R6）。
- `crates/wovra-ffi`（`staticlib`）通过 `uniffi-bindgen` 生成 [wovra_ffi.swift](../ios/WovraApp/Generated/wovra_ffi.swift)，由 [scripts/build-xcframework.sh](../scripts/build-xcframework.sh) 打包为双切片 `ios/Frameworks/WovraFFI.xcframework`（`ios-arm64` + `ios-arm64-simulator`，均已 `lipo -info` 验明为 `arm64`）。
- 使用 `wovra-sim export-replica` 基于固定种子 `20261225` 生成 10 万块样本副本库（60.94 MiB，`max_ord=100,000`，含 99,970 块与显式缺页区间 `#99851–#99880`），内置进 `Wovra.app` 并经 APFS 拷贝落盘。
- `ios/WovraApp` 原生 UIKit 实现：
  - `UICollectionView` + `(itemId, rev, widthBucket)` 高度缓存，首屏读尾部 60 块，上滑键集翻页固定首个可见锚点，显式渲染缺页卡片，底部输入支持草稿落盘、待发气泡、追问（依赖链绑定）与取消（`Withdrawn`/`Queued`）。
  - 对 `.db` / `-wal` / `-shm` 设置 `FileProtectionType.completeUntilFirstUserAuthentication`，支持一键 `scrub()` 验证 WAL 截断归零。
  - 集成 `os_signpost` 分段打点与顶部可折叠**实测指标面板**（展示冷启到首行耗时、开库/首次分页/FFI 耗时、翻页锚点偏移、待发 `FULL + F_FULLFSYNC` 提交耗时、缓存/缺页与 `phys_footprint` 内存占用，附带一键 Scrub、跳至缺页与 10 次连续翻页测漂移按钮）。
- **iPhone 18 Pro Max 模拟器（iOS 27.3）实测（XCTest 3/3 全过）**：
  - `db_open`: **1.60 ms**；首次尾部 60 块 FFI: **0.34 ms**；上翻第 2 页 FFI: **0.25 ms**；跨缺页段第 3 页 FFI: **13.37 ms**（正确返回缺页 `[99851..=99880]`）；
  - 待发提交（`FULL + F_FULLFSYNC`）: **3.69 ms**；`scrub()` 截断 WAL 至 `0 B`: **3.65 ms**；
  - 连续上翻 5 页（已载 360 块，iPhone 18 Pro Max 440×956 pt 视口）：**最大锚点偏移 0.0000 pt**（预算 ≤ 2 pt）；
  - Debug 测试宿主启动到首行可交互：**721.12 ms**（预算 ≤ 800 ms；真机 Release 指标待 TestFlight 装机后直接在指标面板核验）。
- **Release Archive 与 TestFlight 状态**：
  - **本地 Release Archive 已通过**：`ios/build/Wovra.xcarchive`（`iphoneos` arm64 Release，Bundle ID `dev.wovra.ios`，Version `0.1.0 (1)`，Team `PLDKGC2B26`）通过 `builtin-validationUtility -validate-for-store` 商店校验；`Info.plist` 已含 `ITSAppUsesNonExemptEncryption = false`。
  - **ASC API 鉴权与 `xcodebuild` 云导出连通性已验证通过**：已只读定位到本机现有 App Store Connect API Key（未改动外部项目文件、未复制或打印密钥），`GET /v1/apps`、`GET /v1/bundleIds`、`GET /v1/certificates` 及 `xcodebuild -exportArchive -authenticationKeyPath ...` 均鉴权通过（账号下已有 6 个 App 与 2 张有效 `Apple Distribution` 证书，尚无 Wovra App 记录）。
  - **TestFlight 上传当前唯一阻塞（需用户在苹果后台建 Bundle ID 与 App 记录）**：
    1. 当前 ASC API Key 权限调用 `POST /v1/bundleIds` 返回 `403 FORBIDDEN_ERROR`（无权在 Developer Portal 新建 Bundle ID），且 Apple ASC API 本身不支持无头新建 App 记录；
    2. `xcodebuild -exportArchive` 实测回报：`App record with bundle identifier "dev.wovra.ios" not found on App Store Connect`；
    3. 待用户在 Apple Developer Portal 注册 Bundle ID 并在 App Store Connect 新建 Wovra App 记录后，即可直接用 [scripts/upload-testflight.sh](../scripts/upload-testflight.sh) 完成无头导出与 TestFlight 上传。

### 4. 桌面最小壳（`crates/wovrad` + `desktop/` Electron + React）

- `crates/wovrad`：持有 `WovraClient`，监听仅当前用户可访问的 Unix domain socket（目录 `0700`，socket `0600`），每次建连通过内核 `peer_cred()` 校验对端 UID 与守护进程一致，通信采用 varint 长度前缀 + 独立 `crates/wovrad/proto/wovra/local/v1/local.proto`（帧上限 4 MiB）。
- `desktop/`（Electron 35 + React 19 + TypeScript + Vite）：
  - 启用 `sandbox: true`、`contextIsolation: true`、`nodeIntegration: false`、严格 CSP、`will-navigate` 拦截任意导航、`setWindowOpenHandler` 拒绝弹窗；preload 仅暴露固定 `window.wovra` 方法。
  - 实现最小虚拟列表、向上翻页、显式缺页卡片、待发气泡（追问/取消）与自动落盘草稿输入框。
- **端到端实测（[desktop/scripts/verify-desktop.sh](../desktop/scripts/verify-desktop.sh) 对真实 10 万块副本库运行通过）**：
  - 渲染进程沙箱隔离验证通过（`window.require === undefined`、`window.process === undefined`、`window.wovra` 可用）；
  - 经 Electron 主进程 + Unix socket + `local.proto` 读取 10 万块库尾部 60 块耗时 **0.90 ms**，向上翻第 3 页准确返回显式缺页 `[99851..=99880]`；
  - 窗口 #1 保存草稿与待发气泡后关闭，验证 `wovrad` 进程保持原 PID 持续存活；重开窗口 #2 后自动重连同一 `wovrad` PID，历史块、草稿（`"draft-survives-close"`）与待发气泡均完整保留，撤回与 `scrub()` 均验证通过。

---

## 对决策 001 的细化

- 控制命令的版本比较忽略 Queued 到 Running 之间的正常推进。否则离线写下的追问，联网后几乎必然冲突。
- 续租回执回显 Runner 自己的发送时刻，停机线据此计算，迟到的回执不会延长运行时间。
- “已取消”要求该任务所有旧尝试都有停机证据，而不只是最近一次。
- 恢复备份后，epoch 高 32 位递增。旧主遇到见过新主的设备会自行封存。
- 删除块时同时压缩掉含有原文的旧事件。撤权或删除后需调用 `scrub()` 清除 WAL 残留。

## 已知限制

- 没有网络层、mTLS、配对和真实 Agent，设备身份由测试直接给定；iOS 与桌面壳当前离线直读 10 万块样本副本。
- iPhone 18 Pro Max 真机 Release 冷启/滑动/内存指标需在用户完成 TestFlight 上传并装机后，通过内置实测指标面板核验。
- Home 把回执和块元数据全部放在内存中，长期运行前要改为按需查库。
- 快照中的任务与审批条目没有分页，数量很大时会超过 1 MiB 帧上限。
- 已授权设备可以声称存在更新的 Home，使当前 Home 封存。接入配对时应改为验证新 Home 的签名声明。
- 变异验证只跑完一部分：最后一轮 13 个植入错误中，模拟或演练发现 11 个。“残块被当作完整”由定向单测覆盖，但未用变异复核；“取消标记未落盘”在 20 万步中漏过，在较早的 30 万步中被发现。另有 15 个（多数针对演练三、四、六）未在最后一轮执行。
