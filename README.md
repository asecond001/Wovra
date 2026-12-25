# Wovra

单人多设备的 Agent 工作台。架构见 [决策 001](docs/architecture-decision.md)，进度见 [M0 状态](docs/m0-status.md) 与 [M1 状态](docs/m1-status.md)，壳层边界见 [接口边界](docs/shell-interfaces.md)。

## 工具链（项目独立）

Wovra 使用项目目录 `.tools/` 下的独立 Rust（`aarch64-apple-darwin` / `aarch64-apple-ios` / `aarch64-apple-ios-sim`）与独立 Node.js，不依赖外部项目或系统 `protoc`。

```sh
scripts/cargo test --workspace                                  # 全部 Rust 测试
scripts/cargo clippy --workspace --all-targets -- -D warnings   # 静态检查
scripts/cargo run --release -p wovra-sim -- fuzz --steps 1000000
scripts/cargo run --release -p wovra-sim -- drills --seeds 100
scripts/cargo run --release -p wovra-sim -- bench
scripts/cargo run --release -p wovra-sim -- export-replica --output ios/WovraApp/Resources/wovra-sample-100k.db --blocks 100000 --gap 99851-99880
```

## iOS 原生壳（Swift + UIKit via UniFFI）

```sh
scripts/build-xcframework.sh                                    # 生成双切片 WovraFFI.xcframework 与 Swift 绑定
xcodebuild test -project ios/Wovra.xcodeproj -scheme Wovra -destination 'platform=iOS Simulator,name=iPhone 18 Pro Max' CODE_SIGNING_ALLOWED=NO
scripts/upload-testflight.sh                                    # 归档并上传 TestFlight（支持 ASC API Key 或 Xcode Organizer）
```

## 桌面最小壳（`wovrad` + Electron + React）

```sh
scripts/cargo build --release -p wovrad
scripts/npm --prefix desktop run build
desktop/scripts/verify-desktop.sh                               # 10 万块库 + 关窗保活 + 重开持久化端到端验证
```
