import UIKit

/// Collapsible live telemetry panel for on-device verification (iPhone 18 Pro Max),
/// reporting both M0 cold-start/scroll/outbox baselines and M2 sync/reconnect metrics.
final class MetricsPanelView: UIView {
    private let cardView = UIView()
    private let headerButton = UIButton(type: .system)
    private let headerIcon = UIImageView()
    private let headerSummaryLabel = UILabel()
    private let chevronIcon = UIImageView()
    private let dividerView = UIView()
    private let detailStack = UIStackView()
    private let detailsCard = UIView()
    private let detailsScrollView = UIScrollView()
    private let detailsLabel = UILabel()
    private let scrubButton = AccessibleTouchButton(type: .system)
    private let jumpGapButton = AccessibleTouchButton(type: .system)
    private let benchButton = AccessibleTouchButton(type: .system)

    private(set) var isExpanded = false

    var onScrub: (() -> Void)?
    var onJumpToGap: (() -> Void)?
    var onRunPageBench: (() -> Void)?
    var onToggleExpanded: (() -> Void)?

    var detailsText: String { detailsLabel.text ?? "" }

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .clear

        cardView.backgroundColor = WovraTheme.surface
        cardView.layer.cornerRadius = 12
        cardView.layer.cornerCurve = .continuous
        cardView.layer.borderWidth = 0.5
        cardView.translatesAutoresizingMaskIntoConstraints = false
        addSubview(cardView)

        headerButton.accessibilityIdentifier = "metrics-panel-toggle"
        headerButton.addTarget(self, action: #selector(toggleExpanded), for: .touchUpInside)
        headerButton.translatesAutoresizingMaskIntoConstraints = false

        let iconCfg = UIImage.SymbolConfiguration(pointSize: 11, weight: .semibold)
        headerIcon.image = UIImage(systemName: "waveform.path.ecg", withConfiguration: iconCfg)
        headerIcon.tintColor = .tertiaryLabel
        headerIcon.contentMode = .scaleAspectFit
        headerIcon.isUserInteractionEnabled = false
        headerIcon.translatesAutoresizingMaskIntoConstraints = false

        headerSummaryLabel.font = .monospacedSystemFont(ofSize: 11, weight: .medium)
        headerSummaryLabel.textColor = .secondaryLabel
        headerSummaryLabel.lineBreakMode = .byTruncatingTail
        headerSummaryLabel.isUserInteractionEnabled = false
        headerSummaryLabel.translatesAutoresizingMaskIntoConstraints = false

        let chevronCfg = UIImage.SymbolConfiguration(pointSize: 10, weight: .semibold)
        chevronIcon.image = UIImage(systemName: "chevron.right", withConfiguration: chevronCfg)
        chevronIcon.tintColor = .tertiaryLabel
        chevronIcon.contentMode = .scaleAspectFit
        chevronIcon.isUserInteractionEnabled = false
        chevronIcon.translatesAutoresizingMaskIntoConstraints = false

        headerButton.addSubview(headerIcon)
        headerButton.addSubview(headerSummaryLabel)
        headerButton.addSubview(chevronIcon)

        NSLayoutConstraint.activate([
            headerButton.heightAnchor.constraint(equalToConstant: 30),

            headerIcon.leadingAnchor.constraint(equalTo: headerButton.leadingAnchor, constant: 11),
            headerIcon.centerYAnchor.constraint(equalTo: headerButton.centerYAnchor),
            headerIcon.widthAnchor.constraint(equalToConstant: 14),
            headerIcon.heightAnchor.constraint(equalToConstant: 14),

            headerSummaryLabel.leadingAnchor.constraint(equalTo: headerIcon.trailingAnchor, constant: 7),
            headerSummaryLabel.centerYAnchor.constraint(equalTo: headerButton.centerYAnchor),
            headerSummaryLabel.trailingAnchor.constraint(lessThanOrEqualTo: chevronIcon.leadingAnchor, constant: -8),

            chevronIcon.trailingAnchor.constraint(equalTo: headerButton.trailingAnchor, constant: -11),
            chevronIcon.centerYAnchor.constraint(equalTo: headerButton.centerYAnchor),
            chevronIcon.widthAnchor.constraint(equalToConstant: 12),
            chevronIcon.heightAnchor.constraint(equalToConstant: 12),
        ])

        dividerView.backgroundColor = WovraTheme.hairline
        dividerView.heightAnchor.constraint(equalToConstant: 0.5).isActive = true

        detailsCard.backgroundColor = WovraTheme.surfaceSecondary
        detailsCard.layer.cornerRadius = 10
        detailsCard.layer.cornerCurve = .continuous
        detailsCard.layer.borderWidth = 0.5
        detailsCard.clipsToBounds = true
        detailsCard.translatesAutoresizingMaskIntoConstraints = false

        detailsScrollView.showsVerticalScrollIndicator = true
        detailsScrollView.alwaysBounceVertical = true
        detailsScrollView.translatesAutoresizingMaskIntoConstraints = false

        detailsLabel.font = .monospacedSystemFont(ofSize: 10.5, weight: .regular)
        detailsLabel.textColor = .secondaryLabel
        detailsLabel.numberOfLines = 0
        detailsLabel.accessibilityIdentifier = "metrics-panel-details"
        detailsLabel.translatesAutoresizingMaskIntoConstraints = false

        detailsScrollView.addSubview(detailsLabel)
        detailsCard.addSubview(detailsScrollView)

        let preferredScrollHeight = detailsScrollView.heightAnchor.constraint(equalTo: detailsScrollView.contentLayoutGuide.heightAnchor)
        preferredScrollHeight.priority = .defaultHigh

        NSLayoutConstraint.activate([
            detailsScrollView.topAnchor.constraint(equalTo: detailsCard.topAnchor),
            detailsScrollView.bottomAnchor.constraint(equalTo: detailsCard.bottomAnchor),
            detailsScrollView.leadingAnchor.constraint(equalTo: detailsCard.leadingAnchor),
            detailsScrollView.trailingAnchor.constraint(equalTo: detailsCard.trailingAnchor),
            detailsScrollView.heightAnchor.constraint(lessThanOrEqualToConstant: 152),
            preferredScrollHeight,

            detailsLabel.topAnchor.constraint(equalTo: detailsScrollView.contentLayoutGuide.topAnchor, constant: 9),
            detailsLabel.bottomAnchor.constraint(equalTo: detailsScrollView.contentLayoutGuide.bottomAnchor, constant: -9),
            detailsLabel.leadingAnchor.constraint(equalTo: detailsScrollView.contentLayoutGuide.leadingAnchor, constant: 10),
            detailsLabel.trailingAnchor.constraint(equalTo: detailsScrollView.contentLayoutGuide.trailingAnchor, constant: -10),
            detailsLabel.widthAnchor.constraint(equalTo: detailsScrollView.frameLayoutGuide.widthAnchor, constant: -20),
        ])

        configureActionPill(scrubButton, title: "Scrub WAL", symbol: "sparkles", tint: WovraTheme.accent)
        scrubButton.addTarget(self, action: #selector(tappedScrub), for: .touchUpInside)

        configureActionPill(jumpGapButton, title: "翻页至缺页", symbol: "arrow.up.to.line", tint: WovraTheme.amber)
        jumpGapButton.addTarget(self, action: #selector(tappedJumpGap), for: .touchUpInside)

        configureActionPill(benchButton, title: "10次翻页测漂移", symbol: "gauge.with.needle", tint: WovraTheme.pending)
        benchButton.addTarget(self, action: #selector(tappedBench), for: .touchUpInside)

        let actionRow = UIStackView(arrangedSubviews: [scrubButton, jumpGapButton, benchButton, UIView()])
        actionRow.axis = .horizontal
        actionRow.spacing = 6
        actionRow.alignment = .center
        scrubButton.setContentCompressionResistancePriority(.required, for: .horizontal)
        jumpGapButton.setContentCompressionResistancePriority(.required, for: .horizontal)
        benchButton.setContentCompressionResistancePriority(.required, for: .horizontal)

        detailStack.axis = .vertical
        detailStack.spacing = 8
        detailStack.isLayoutMarginsRelativeArrangement = true
        detailStack.layoutMargins = UIEdgeInsets(top: 0, left: 10, bottom: 10, right: 10)
        detailStack.addArrangedSubview(dividerView)
        detailStack.addArrangedSubview(detailsCard)
        detailStack.addArrangedSubview(actionRow)
        detailStack.isHidden = true

        let root = UIStackView(arrangedSubviews: [headerButton, detailStack])
        root.axis = .vertical
        root.translatesAutoresizingMaskIntoConstraints = false
        cardView.addSubview(root)

        NSLayoutConstraint.activate([
            cardView.topAnchor.constraint(equalTo: topAnchor, constant: 2),
            cardView.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -4),
            cardView.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 14),
            cardView.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -14),

            root.topAnchor.constraint(equalTo: cardView.topAnchor),
            root.bottomAnchor.constraint(equalTo: cardView.bottomAnchor),
            root.leadingAnchor.constraint(equalTo: cardView.leadingAnchor),
            root.trailingAnchor.constraint(equalTo: cardView.trailingAnchor),
        ])

        updateBorderColors()
        registerForTraitChanges([UITraitUserInterfaceStyle.self]) { (self: MetricsPanelView, _) in
            self.updateBorderColors()
        }

        refresh()
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    private func configureActionPill(_ button: UIButton, title: String, symbol: String, tint: UIColor) {
        var cfg = UIButton.Configuration.tinted()
        cfg.cornerStyle = .capsule
        cfg.buttonSize = .mini
        cfg.baseForegroundColor = tint
        cfg.baseBackgroundColor = tint
        cfg.image = UIImage(systemName: symbol, withConfiguration: UIImage.SymbolConfiguration(pointSize: 9.5, weight: .semibold))
        cfg.imagePadding = 3.5
        cfg.titleLineBreakMode = .byClipping
        cfg.contentInsets = NSDirectionalEdgeInsets(top: 5, leading: 8, bottom: 5, trailing: 8)
        cfg.attributedTitle = AttributedString(
            title,
            attributes: AttributeContainer([.font: UIFont.systemFont(ofSize: 10.5, weight: .semibold)])
        )
        button.configuration = cfg
    }

    private func updateBorderColors() {
        let hairline = WovraTheme.hairline.resolvedColor(with: traitCollection).cgColor
        cardView.layer.borderColor = hairline
        detailsCard.layer.borderColor = hairline
    }

    func setExpanded(_ expanded: Bool) {
        guard isExpanded != expanded else { return }
        isExpanded = expanded
        detailStack.isHidden = !isExpanded
        refresh()
    }

    func refresh() {
        let m = MetricsTracker.shared
        let coldStr = m.coldStartToFirstRowMs > 0 ? String(format: "%.1fms", m.coldStartToFirstRowMs) : "—"
        let memStr = String(format: "%.1fMiB", m.residentMemoryMiB)
        // Collapsed telemetry bar intentionally avoids duplicating connection/pending state from syncBanner.
        headerSummaryLabel.text = "遥测 · 首行 \(coldStr) · 内存 \(memStr)"

        let chevronCfg = UIImage.SymbolConfiguration(pointSize: 10, weight: .semibold)
        chevronIcon.image = UIImage(
            systemName: isExpanded ? "chevron.down" : "chevron.right",
            withConfiguration: chevronCfg
        )
        headerIcon.tintColor = isExpanded ? WovraTheme.accent : .tertiaryLabel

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

        let rawDetails = """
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

        let paragraph = NSMutableParagraphStyle()
        paragraph.lineSpacing = 3.5
        let attr = NSMutableAttributedString(
            string: rawDetails,
            attributes: [
                .font: UIFont.monospacedSystemFont(ofSize: 10.5, weight: .regular),
                .foregroundColor: UIColor.secondaryLabel,
                .paragraphStyle: paragraph,
            ]
        )
        let nsRaw = rawDetails as NSString
        for prefix in ["目标机型基线:", "冷启→首行可点:", "分解:", "向上翻页", "待发提交", "M2 同步:", "M2 网络:", "库与缓存:", "文件保护:"] {
            let range = nsRaw.range(of: prefix)
            if range.location != NSNotFound {
                attr.addAttributes([
                    .font: UIFont.monospacedSystemFont(ofSize: 10.5, weight: .semibold),
                    .foregroundColor: UIColor.label,
                ], range: range)
            }
        }
        detailsLabel.attributedText = attr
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
