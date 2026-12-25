import UIKit

/// Collapsible live telemetry panel for on-device verification (iPhone 18 Pro Max),
/// reporting both M0 cold-start/scroll/outbox baselines and M2 sync/reconnect metrics.
final class MetricsPanelView: UIView {
    private let headerButton = UIButton(type: .system)
    private let detailStack = UIStackView()
    private let detailsLabel = UILabel()
    private let scrubButton = UIButton(type: .system)
    private let jumpGapButton = UIButton(type: .system)
    private let benchButton = UIButton(type: .system)

    private(set) var isExpanded = false

    var onScrub: (() -> Void)?
    var onJumpToGap: (() -> Void)?
    var onRunPageBench: (() -> Void)?
    var onToggleExpanded: (() -> Void)?

    var detailsText: String { detailsLabel.text ?? "" }

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .secondarySystemBackground
        layer.borderWidth = 0.5
        layer.borderColor = UIColor.separator.cgColor

        headerButton.contentHorizontalAlignment = .leading
        headerButton.titleLabel?.font = .monospacedSystemFont(ofSize: 11.5, weight: .semibold)
        headerButton.setTitleColor(.label, for: .normal)
        headerButton.contentEdgeInsets = UIEdgeInsets(top: 8, left: 12, bottom: 8, right: 12)
        headerButton.addTarget(self, action: #selector(toggleExpanded), for: .touchUpInside)
        headerButton.accessibilityIdentifier = "metrics-panel-toggle"

        detailsLabel.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        detailsLabel.textColor = .secondaryLabel
        detailsLabel.numberOfLines = 0
        detailsLabel.accessibilityIdentifier = "metrics-panel-details"

        var b1 = UIButton.Configuration.tinted()
        b1.title = "Scrub WAL"
        b1.buttonSize = .mini
        scrubButton.configuration = b1
        scrubButton.addTarget(self, action: #selector(tappedScrub), for: .touchUpInside)

        var b2 = UIButton.Configuration.tinted()
        b2.title = "翻页至缺页"
        b2.buttonSize = .mini
        jumpGapButton.configuration = b2
        jumpGapButton.addTarget(self, action: #selector(tappedJumpGap), for: .touchUpInside)

        var b3 = UIButton.Configuration.tinted()
        b3.title = "10次翻页测漂移"
        b3.buttonSize = .mini
        benchButton.configuration = b3
        benchButton.addTarget(self, action: #selector(tappedBench), for: .touchUpInside)

        let actionRow = UIStackView(arrangedSubviews: [scrubButton, jumpGapButton, benchButton, UIView()])
        actionRow.axis = .horizontal
        actionRow.spacing = 6

        detailStack.axis = .vertical
        detailStack.spacing = 8
        detailStack.isLayoutMarginsRelativeArrangement = true
        detailStack.layoutMargins = UIEdgeInsets(top: 0, left: 12, bottom: 10, right: 12)
        detailStack.addArrangedSubview(detailsLabel)
        detailStack.addArrangedSubview(actionRow)
        detailStack.isHidden = true

        let root = UIStackView(arrangedSubviews: [headerButton, detailStack])
        root.axis = .vertical
        root.translatesAutoresizingMaskIntoConstraints = false
        addSubview(root)

        NSLayoutConstraint.activate([
            root.topAnchor.constraint(equalTo: topAnchor),
            root.bottomAnchor.constraint(equalTo: bottomAnchor),
            root.leadingAnchor.constraint(equalTo: leadingAnchor),
            root.trailingAnchor.constraint(equalTo: trailingAnchor),
        ])

        refresh()
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    func refresh() {
        let m = MetricsTracker.shared
        let arrow = isExpanded ? "▾" : "▸"
        let coldStr = m.coldStartToFirstRowMs > 0 ? String(format: "%.1fms", m.coldStartToFirstRowMs) : "…"
        let memStr = String(format: "%.1fMiB", m.residentMemoryMiB)
        headerButton.setTitle(
            "\(arrow) \(m.syncStateLabel) · 首行 \(coldStr) · 待发 \(m.pendingOutboxCount) · 内存 \(memStr)",
            for: .normal
        )

        let pageP50 = m.percentile(m.pageUpDurationsMs, p: 0.5).map { String(format: "%.2fms", $0) } ?? "—"
        let pageLast = m.pageUpDurationsMs.last.map { String(format: "%.2fms", $0) } ?? "—"
        let driftMax = m.anchorDriftsPt.max().map { String(format: "%.2fpt", $0) } ?? "—"
        let driftLast = m.anchorDriftsPt.last.map { String(format: "%.2fpt", $0) } ?? "—"
        let outboxP50 = m.percentile(m.outboxCommitDurationsMs, p: 0.5).map { String(format: "%.2fms", $0) } ?? "—"
        let outboxLast = m.outboxCommitDurationsMs.last.map { String(format: "%.2fms", $0) } ?? "—"
        let scrubStr: String
        if let s = m.lastScrubMs {
            scrubStr = String(format: "%.2fms (WAL %@ → %@)", s, Self.fmtBytes(m.lastScrubWalBeforeBytes), Self.fmtBytes(m.lastScrubWalAfterBytes))
        } else {
            scrubStr = "未触发 (WAL \(Self.fmtBytes(m.walBytes)))"
        }

        let lastSyncStr: String
        if m.lastSyncMs > 0 {
            let date = Date(timeIntervalSince1970: Double(m.lastSyncMs) / 1000.0)
            let fmt = DateFormatter()
            fmt.dateFormat = "HH:mm:ss"
            lastSyncStr = fmt.string(from: date)
        } else {
            lastSyncStr = "从未"
        }

        detailsLabel.text = """
        目标机型基线: iPhone 18 Pro Max | 当前: \(m.deviceLabel)
        冷启→首行可点: \(String(format: "%.1fms", m.coldStartToFirstRowMs)) (进程启动 \(String(format: "%.1fms", m.processToFirstRowMs)) / 预算 ≤800ms)
        分解: 拷贝 \(String(format: "%.1fms", m.dbCopyMs)) | 开库 \(String(format: "%.2fms", m.dbOpenMs)) | 首页60 FFI \(String(format: "%.2fms", m.firstPageFfiMs)) (总 \(String(format: "%.2fms", m.firstPageTotalMs)))
        向上翻页(\(m.pageUpDurationsMs.count)次): p50 \(pageP50) / 最近 \(pageLast) | 锚点偏移 max \(driftMax) / 最近 \(driftLast) (预算 ≤2pt)
        待发提交(\(m.outboxCommitDurationsMs.count)次, FULL+F_FULLFSYNC): p50 \(outboxP50) / 最近 \(outboxLast) (预算 ≤100ms)
        M2 同步: 状态 \(m.syncStateLabel) | 连接 \(String(format: "%.1fms", m.syncConnectMs)) | 追平 \(String(format: "%.1fms", m.syncCatchupMs)) | 最近同步 \(lastSyncStr)
        M2 网络: 待发箱 \(m.pendingOutboxCount) 条 | 切网重连 \(m.reconnectCount) 次 | RX \(Self.fmtBytes(m.syncBytesRx)) / TX \(Self.fmtBytes(m.syncBytesTx))
        库与缓存: max_ord \(m.maxOrd) | 缺页段 \(m.gapCount) | 高度缓存 \(m.heightCacheCount) | 内存 \(memStr) (预算 ≤250MiB)
        文件保护: \(m.fileProtectionSummary) | DB \(Self.fmtBytes(m.dbBytes)) · Scrub: \(scrubStr)
        """
    }

    @objc private func toggleExpanded() {
        isExpanded.toggle()
        detailStack.isHidden = !isExpanded
        refresh()
        onToggleExpanded?()
    }

    @objc private func tappedScrub() { onScrub?() }
    @objc private func tappedJumpGap() { onJumpToGap?() }
    @objc private func tappedBench() { onRunPageBench?() }

    private static func fmtBytes(_ n: UInt64) -> String {
        if n >= 1_048_576 {
            return String(format: "%.2fMiB", Double(n) / 1_048_576.0)
        } else if n >= 1024 {
            return String(format: "%.1fKiB", Double(n) / 1024.0)
        }
        return "\(n)B"
    }
}
