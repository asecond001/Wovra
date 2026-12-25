# iOS 与桌面最小壳：接口边界与前置条件

2026-12-25 · 对应 M0 第二阶段 · 尚未实现，本文只定边界

第一阶段已经把“收包、投影、缺页、待发箱”的规则全部放进 Rust。两个壳只负责显示、输入和收发字节，不解析 Protobuf，不写 SQL，也不判断版本。

## 1. 两端共用的调用面

现有入口都在 `wovra_core::replica` 与 `wovra_store::ReplicaDb`，下一步用一个新 crate `wovra-client` 包成稳定接口，再分别接 UniFFI 和本机守护进程。

| 调用 | 现有实现 | 说明 |
| --- | --- | --- |
| `open(path)` | `ReplicaDb::open` | 打开失败要能区分“损坏”和“版本更新” |
| `page(session, before, limit)` | `ReplicaDb::page` | 返回块和明确的缺页范围。界面必须显示缺页，不能当作没有内容 |
| `bubbles(session)` | `replica::pending_bubbles` | 尚未被正式块替换的本地气泡及其状态 |
| `save_draft` / `send` / `follow_up` / `cancel` | `set_draft`、`save_intent`、`cancel_submission` | 返回即已落盘。审批类命令会被拒绝排队，只能在线发送 |
| `connected()` | `replica::hello` | 每次连接的第一帧 |
| `receive(frame) -> Next` | `decode` + `replica::receive` | 壳只按 `Next` 决定刷新、补齐、锁屏或断开 |
| `outgoing() -> [frame]` | `sync_requests` + `outgoing` | 当前会话放在列表最前面。可以随时重复调用 |

**还缺一项必须先补：** `Next::Changed` 目前只精确到 feed。4.1 节要求按块刷新，所以 `wovra-client` 要返回变化的块 ID、插入位置，以及变化是否位于当前窗口之前（用于固定滚动锚点）。

线程约定：写入走 `WriteQueue` 的单一线程，分页读取使用独立只读连接。两者都不得在主线程调用。

## 2. iOS：Swift + UIKit，经 UniFFI

1. 新建 `wovra-ffi`（`staticlib`），以 UniFFI 生成 Swift 绑定，打包为真机与模拟器两个切片的 XCFramework。
2. 首屏只做一个会话的 `UICollectionView`：读尾部 60 块，向上翻页，插页后固定首个可见块。数据用 `wovra-sim` 生成的 10 万块库直接放进应用目录，先不接网络。
3. 用 signpost 分段记录“进程启动、打开数据库、首次分页、FFI 转换、首行可点”，再对照 7.1 节的 800 ms 与 100 ms。
4. 数据库、WAL 和 SHM 三个文件都要设置系统文件保护。撤权或删除后调用 `scrub()`，否则旧内容仍留在 WAL 中。

## 3. 桌面：Electron + React，经 `wovrad`

1. 先做 `wovrad`：持有 Replica，监听仅当前用户可访问的 Unix socket，并校验对端用户。渲染进程不能直接连它。
2. 本机 IPC 沿用现有的长度前缀帧，另立 `local.proto` 描述上表的调用。它与设备间协议分开演进。
3. Electron 主进程连接 `wovrad`，preload 只暴露上表的固定方法。启用 sandbox 和 contextIsolation，关闭 Node 集成，禁止任意导航。
4. 首个窗口只做一条虚拟列表和一个输入框，验证关闭窗口后 `wovrad` 继续运行，重开后内容和草稿仍在。
