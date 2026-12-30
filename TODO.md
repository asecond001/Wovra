# Wovra v0.3.0 发版后续事项（TODO）

本文档记录 `v0.3.0` 正式发版后的已知待办与演进项，按优先级与模块归类，并注明当前状态及对应代码位置。

---

## 1. Windows 代码签名与发布闭环

- **当前状态**：`desktop/package.json` 已配置 NSIS 安装器打包、`scripts/package-win.ps1` 与 `.github/workflows/release.yml` 已具备发布骨架，但尚未配置正式 Windows 代码签名证书与发布者主体；macOS 端已完成真实 `Developer ID Application`（Hardened Runtime + 6 Fuses + 0 高风险权限例外）本地签名与实机冒烟，公证（Notarization）与 Gatekeeper 验收随正式发版凭据补齐。
- **待办事项**：
  - [ ] 选定并落地 Windows 云签方案（Microsoft Artifact Signing / Azure Trusted Signing、开源 SignPath 或传统 CA 云签）。
  - [ ] 在 GitHub Actions / 发布环境配置对应签名 Secrets（或 `azureSignOptions`），并接入 `.github/workflows/release.yml` 与 `scripts/package-win.ps1`。
  - [ ] 在 `desktop/package.json` 的 `build.win.signtoolOptions.publisherName` 或 `build.win.azureSignOptions.publisherName` 补齐发布者主体，确保生成的 `app-update.yml` 及实际代码签名与签名证书主体一致（`latest.yml` 校验文件 SHA-512 与字节大小），并通过 `verify-g5-shell.mjs` 的 `updater-windows-publisher-config` 校验。
  - [ ] 在真实 Windows 主机上完成全链路实测：签名安装器安装/卸载、自动更新签名校验、Windows `Credential Manager` 凭据读写、命名管道（Named Pipe）本地 IPC 以及全量桌面 E2E。
  - [ ] （参考文档：`docs/desktop-packaging-and-windows.md`）

## 2. iOS 端 Phase 4 界面接入与新检出构建体验

- **当前状态**：`ios/WovraApp/Generated/wovra_ffi.swift` 已重新生成并测通 Phase 4 账号发现与配对 FFI 接口（`ffiParsePairingOffer`、`ffiParseDeviceDirectory`、`ffiFindOfferingHome`），但 iOS UI 层尚未接入一键发现与配对流程；仓库新检出后默认不含约 64 MB 的 `ios/WovraApp/Resources/wovra-sample-100k.db` 压测样本库。
- **待办事项**：
  - [ ] 将 `ios/WovraApp/Generated/wovra_ffi.swift` 中的 `ffiParsePairingOffer`、`ffiParseDeviceDirectory`、`ffiFindOfferingHome` 接入 `ios/WovraApp/Sources/PairingViewController.swift`，补齐同账号 Home 发现与一键配对界面及交互测试。
  - [ ] 在 iOS 构建说明与构建脚本（`scripts/build-xcframework.sh` / `scripts/gen-ios-xcodeproj.py`）中补充缺失 `ios/WovraApp/Resources/wovra-sample-100k.db` 时的自动生成或提示步骤：
    ```sh
    ./scripts/cargo run --release -p wovra-sim -- export-replica \
      --output ios/WovraApp/Resources/wovra-sample-100k.db \
      --blocks 100000 --gap 99851-99880
    ```

## 3. 真实供应商 OAuth / 计费实测与非阻塞体验打磨

- **当前状态**：桌面端及后端的供应商登录、状态查询、额度展示与多 Agent 协同主链路已通过隔离夹具与回归测试验收，但真实外部 CLI 账号端到端走查及部分历史审查记录的非阻塞 P2 优化项尚未落地。
- **待办事项**：
  - [ ] 使用真实 Claude Code、Codex 与 Antigravity 账号在本地实机走查完整登录、会话续接、模型切换与真实额度/计费状态读取。
  - [ ] `crates/wovrad/src/team_store.rs`（约 `2156–2160` 行附近）：为单条 `TeamRun` 二次压缩结果补齐末长度强兜底，确保极端大字段下也严格不超过单帧预算上限。
  - [ ] `desktop/src/renderer/TeamOverviewCard.tsx`：在协同总览卡中对被服务端/前端截断的摘要补充更明确的截断提示与完整详情跳转引导。
  - [ ] `desktop/src/renderer/markdown.ts`：结合真实超长多代码块回复场景微调 Markdown 渲染预算与降级阈值，兼顾流畅度与排版完整度。
