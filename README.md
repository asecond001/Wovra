# Wovra

单人多设备的 Agent 工作台。架构见 [决策 001](docs/architecture-decision.md)，进度见 [M0 状态](docs/m0-status.md)、[M1 状态](docs/m1-status.md)、[M2 状态](docs/m2-status.md) 与 [M3 状态](docs/m3-status.md)，壳层边界见 [接口边界](docs/shell-interfaces.md)。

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

## M3 多机命令行（`wovra`：常开 Home / 独立 Runner / 加密备份 / 故障演练）

```sh
scripts/cargo build --release -p wovrad -p wovra-cli
target/release/wovra home start --home-dir .wovra-home --workspace w1 --vps-mode
target/release/wovra pair invite --home-dir .wovra-home --ttl 120
target/release/wovra runner pair --qr '<QR_JSON>' --name runner-exec --out runner-exec.json
target/release/wovra pair approve --home-dir .wovra-home --pairing-id <ID> --short-code <CODE> --device-id runner-exec --role Read --role Execute --all-sessions
target/release/wovra runner start --identity runner-exec.json --db runner.db --work-dir .wovra-work --repo /path/to/repo --exec-program sh --exec-arg apply.sh --label sandbox-exec
WOVRA_BACKUP_PASS="..." target/release/wovra backup create --home-dir .wovra-home --out daily.wovrabk --passphrase-env WOVRA_BACKUP_PASS
WOVRA_BACKUP_PASS="..." target/release/wovra backup verify --backup daily.wovrabk --passphrase-env WOVRA_BACKUP_PASS
target/release/wovra drills run --iterations 100
```

### 每日加密备份定时部署（`deploy/`）

- **Linux (`systemd`)**：将 [wovra-backup.service](deploy/systemd/wovra-backup.service) 与 [wovra-backup.timer](deploy/systemd/wovra-backup.timer) 安装至 `/etc/systemd/system/`，写入 `0600` 权限的 `/etc/wovra/backup.env`（仅含 `WOVRA_BACKUP_PASSPHRASE=...`），执行：
  ```sh
  sudo systemctl daemon-reload && sudo systemctl enable --now wovra-backup.timer
  sudo systemctl list-timers wovra-backup.timer && sudo systemctl start wovra-backup.service
  ```
- **macOS (`launchd`)**：配置 `0600` 权限的 `~/.config/wovra/backup.env`（设置 `WOVRA_BIN`、`WOVRA_HOME_DIR`、`WOVRA_BACKUP_DIR`、`WOVRA_BACKUP_PASSPHRASE`），将 [dev.wovra.backup.plist](deploy/launchd/dev.wovra.backup.plist) 拷入 `~/Library/LaunchAgents/` 并执行：
  ```sh
  launchctl load -w ~/Library/LaunchAgents/dev.wovra.backup.plist
  launchctl start dev.wovra.backup && launchctl list | grep dev.wovra.backup
  ```

## iOS 原生壳（Swift + UIKit via UniFFI）

```sh
scripts/build-xcframework.sh                                    # 生成双切片 WovraFFI.xcframework 与 Swift 绑定
xcodebuild test -project ios/Wovra.xcodeproj -scheme Wovra -destination 'platform=iOS Simulator,name=iPhone 18 Pro Max' CODE_SIGNING_ALLOWED=NO
scripts/upload-testflight.sh                                    # 归档并上传 TestFlight（支持 ASC API Key 或 Xcode Organizer）
```

## 桌面最小壳与双平台安装包（`wovrad` + Electron + React）

详细打包、签名公证、自动更新（含 `daemon.update.preflight` / `daemon.shutdown` 优雅关停）与 Windows PC 端核心说明见 [桌面打包与 Windows PC 支持](docs/desktop-packaging-and-windows.md)，双平台 GitHub Actions 自动发版流水线见 [.github/workflows/release.yml](.github/workflows/release.yml)。

```sh
scripts/cargo build --release -p wovrad
scripts/npm --prefix desktop run build
desktop/scripts/verify-desktop.sh                               # 10 万块库 + 关窗保活 + 重开持久化端到端验证
sh scripts/package-mac.sh                                       # macOS arm64 (.dmg + .zip + latest-mac.yml)
# Windows (PowerShell): .\scripts\package-win.ps1               # Windows x64 (NSIS Setup .exe + latest.yml)
```
