# Wovra

单人多设备的 Agent 工作台。架构见 [决策 001](docs/architecture-decision.md)，当前进度见 [M0 状态](docs/m0-status.md)。

```sh
scripts/cargo test --workspace                                  # 全部测试
scripts/cargo run --release -p wovra-sim -- fuzz --steps 1000000
scripts/cargo run --release -p wovra-sim -- drills --seeds 100
scripts/cargo run --release -p wovra-sim -- bench
scripts/cargo run --release -p wovra-sim -- samples             # 重新生成样例
```

`scripts/cargo` 优先使用 PATH 中的 cargo，否则使用 `.tools/rust` 指向的工具链（Rust 1.91 起）。无需安装 `protoc`。
