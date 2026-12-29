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
    let detailsScrollView = UIScrollView()
    private let detailsLabel = UILabel()
    private let scrubButton = AccessibleTouchButton(type: .system)
    private let jumpGapButton = AccessibleTouchButton(type: .system)
    private let benchButton = AccessibleTouchButton(type: .system)

    private var headerHeightConstraint: NSLayoutConstraint!
    private var detailsMaxHeightConstraint: NSLayoutConstraint!
    private var cardTopConstraint: NSLayoutConstraint!
    private var cardBottomConstraint: NSLayoutConstraint!
    private var cardLeadingConstraint: NSLayoutConstraint!
    private var cardTrailingConstraint: NSLayoutConstraint!
    private var isCompactLayout = false

    /// When true (e.g., compact landscape viewport), expanding telemetry delegates to a native
    /// scrollable sheet instead of expanding inline so the main timeline/auth-gate keeps >100pt height.
    var prefersSheetPresentation = false
    var onRequestSheetPresentation: ((Bool) -> Void)?
    var onDetailsUpdated: ((NSAttributedString) -> Void)?

    var attributedDetailsText: NSAttributedString {
        detailsLabel.attributedText ?? NSAttributedString(string: detailsText)
    }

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

        headerHeightConstraint = headerButton.heightAnchor.constraint(equalToConstant: 30)

        NSLayoutConstraint.activate([
            headerHeightConstraint,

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
        detailsLabel.setContentCompressionResistancePriority(.required, for: .vertical)
        detailsLabel.setContentHuggingPriority(.required, for: .vertical)
        detailsLabel.translatesAutoresizingMaskIntoConstraints = false

        detailsScrollView.addSubview(detailsLabel)
        detailsCard.addSubview(detailsScrollView)

        detailsMaxHeightConstraint = detailsScrollView.heightAnchor.constraint(lessThanOrEqualToConstant: 152)
        detailsMaxHeightConstraint.priority = .required

        let preferredScrollHeight = detailsScrollView.heightAnchor.constraint(equalTo: detailsScrollView.contentLayoutGuide.heightAnchor)
        preferredScrollHeight.priority = .defaultLow

        NSLayoutConstraint.activate([
            detailsScrollView.topAnchor.constraint(equalTo: detailsCard.topAnchor),
            detailsScrollView.bottomAnchor.constraint(equalTo: detailsCard.bottomAnchor),
            detailsScrollView.leadingAnchor.constraint(equalTo: detailsCard.leadingAnchor),
            detailsScrollView.trailingAnchor.constraint(equalTo: detailsCard.trailingAnchor),
            detailsMaxHeightConstraint,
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

        cardTopConstraint = cardView.topAnchor.constraint(equalTo: topAnchor, constant: 2)
        cardBottomConstraint = cardView.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -4)
        cardLeadingConstraint = cardView.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 14)
        cardTrailingConstraint = cardView.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -14)

        NSLayoutConstraint.activate([
            cardTopConstraint,
            cardBottomConstraint,
            cardLeadingConstraint,
            cardTrailingConstraint,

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

    func updateMaxExpandedHeight(_ maxHeight: CGFloat, compact: Bool = false) {
        let clamped = max(44, maxHeight)
        if detailsMaxHeightConstraint.constant != clamped {
            detailsMaxHeightConstraint.constant = clamped
        }
        if isCompactLayout != compact {
            isCompactLayout = compact
            headerHeightConstraint.constant = compact ? 24 : 30
            cardTopConstraint.constant = compact ? 0 : 2
            cardBottomConstraint.constant = compact ? 0 : -4
            cardLeadingConstraint.constant = compact ? 0 : 14
            cardTrailingConstraint.constant = compact ? 0 : -14
            cardView.layer.cornerRadius = compact ? 12 : 12
            detailStack.spacing = compact ? 5 : 8
            detailStack.layoutMargins = compact
                ? UIEdgeInsets(top: 0, left: 10, bottom: 6, right: 10)
                : UIEdgeInsets(top: 0, left: 10, bottom: 10, right: 10)
            let verticalInset: CGFloat = compact ? 3 : 5
            for btn in [scrubButton, jumpGapButton, benchButton] {
                if var cfg = btn.configuration {
                    cfg.contentInsets = NSDirectionalEdgeInsets(top: verticalInset, leading: 8, bottom: verticalInset, trailing: 8)
                    btn.configuration = cfg
                }
            }
        }
        if prefersSheetPresentation && !detailStack.isHidden {
            detailStack.isHidden = true
        }
    }

    func setExpanded(_ expanded: Bool, notifySheet: Bool = true) {
        guard isExpanded != expanded else { return }
        isExpanded = expanded
        detailStack.isHidden = prefersSheetPresentation ? true : !isExpanded
        refresh()
        if isExpanded && !prefersSheetPresentation {
            detailsScrollView.flashScrollIndicators()
        }
        if prefersSheetPresentation && notifySheet {
            onRequestSheetPresentation?(isExpanded)
        }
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
        onDetailsUpdated?(attr)
    }

    @objc private func toggleExpanded() {
        setExpanded(!isExpanded, notifySheet: true)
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

/// Native scrollable telemetry sheet presented in compact-height (landscape) viewports
/// so expanding telemetry never crushes the underlying timeline or Auth Gate below 100pt.
final class MetricsSheetViewController: UIViewController {
    let scrollView = UIScrollView()
    private let detailsCard = UIView()
    private let detailsLabel = UILabel()
    private let scrubButton = AccessibleTouchButton(type: .system)
    private let jumpGapButton = AccessibleTouchButton(type: .system)
    private let benchButton = AccessibleTouchButton(type: .system)

    var onScrub: (() -> Void)?
    var onJumpToGap: (() -> Void)?
    var onRunPageBench: (() -> Void)?
    var onDismissed: (() -> Void)?

    private var initialAttributedDetails: NSAttributedString

    init(attributedDetails: NSAttributedString) {
        self.initialAttributedDetails = attributedDetails
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = WovraTheme.canvas
        title = "性能遥测"

        navigationItem.rightBarButtonItem = UIBarButtonItem(
            title: "完成",
            style: .done,
            target: self,
            action: #selector(tappedDone)
        )

        detailsCard.backgroundColor = WovraTheme.surfaceSecondary
        detailsCard.layer.cornerRadius = 12
        detailsCard.layer.cornerCurve = .continuous
        detailsCard.layer.borderWidth = 0.5
        detailsCard.clipsToBounds = true
        detailsCard.translatesAutoresizingMaskIntoConstraints = false

        scrollView.showsVerticalScrollIndicator = true
        scrollView.alwaysBounceVertical = true
        scrollView.translatesAutoresizingMaskIntoConstraints = false

        detailsLabel.numberOfLines = 0
        detailsLabel.attributedText = initialAttributedDetails
        detailsLabel.setContentCompressionResistancePriority(.required, for: .vertical)
        detailsLabel.setContentHuggingPriority(.required, for: .vertical)
        detailsLabel.translatesAutoresizingMaskIntoConstraints = false

        scrollView.addSubview(detailsLabel)
        detailsCard.addSubview(scrollView)

        configureActionPill(scrubButton, title: "Scrub WAL", symbol: "sparkles", tint: WovraTheme.accent)
        scrubButton.addTarget(self, action: #selector(tappedScrub), for: .touchUpInside)

        configureActionPill(jumpGapButton, title: "翻页至缺页", symbol: "arrow.up.to.line", tint: WovraTheme.amber)
        jumpGapButton.addTarget(self, action: #selector(tappedJumpGap), for: .touchUpInside)

        configureActionPill(benchButton, title: "10次翻页测漂移", symbol: "gauge.with.needle", tint: WovraTheme.pending)
        benchButton.addTarget(self, action: #selector(tappedBench), for: .touchUpInside)

        let actionRow = UIStackView(arrangedSubviews: [scrubButton, jumpGapButton, benchButton, UIView()])
        actionRow.axis = .horizontal
        actionRow.spacing = 8
        actionRow.alignment = .center
        actionRow.translatesAutoresizingMaskIntoConstraints = false

        view.addSubview(detailsCard)
        view.addSubview(actionRow)

        NSLayoutConstraint.activate([
            detailsCard.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 8),
            detailsCard.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 14),
            detailsCard.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -14),
            detailsCard.bottomAnchor.constraint(equalTo: actionRow.topAnchor, constant: -10),

            scrollView.topAnchor.constraint(equalTo: detailsCard.topAnchor),
            scrollView.bottomAnchor.constraint(equalTo: detailsCard.bottomAnchor),
            scrollView.leadingAnchor.constraint(equalTo: detailsCard.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: detailsCard.trailingAnchor),

            detailsLabel.topAnchor.constraint(equalTo: scrollView.contentLayoutGuide.topAnchor, constant: 10),
            detailsLabel.bottomAnchor.constraint(equalTo: scrollView.contentLayoutGuide.bottomAnchor, constant: -10),
            detailsLabel.leadingAnchor.constraint(equalTo: scrollView.contentLayoutGuide.leadingAnchor, constant: 12),
            detailsLabel.trailingAnchor.constraint(equalTo: scrollView.contentLayoutGuide.trailingAnchor, constant: -12),
            detailsLabel.widthAnchor.constraint(equalTo: scrollView.frameLayoutGuide.widthAnchor, constant: -24),

            actionRow.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 14),
            actionRow.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -14),
            actionRow.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -8),
            actionRow.heightAnchor.constraint(equalToConstant: 44),
        ])

        updateBorderColor()
        registerForTraitChanges([UITraitUserInterfaceStyle.self]) { (self: MetricsSheetViewController, _) in
            self.updateBorderColor()
        }
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        if isBeingDismissed || navigationController?.isBeingDismissed == true {
            onDismissed?()
        }
    }

    func updateDetails(_ attributed: NSAttributedString) {
        initialAttributedDetails = attributed
        if isViewLoaded {
            detailsLabel.attributedText = attributed
        }
    }

    private func updateBorderColor() {
        detailsCard.layer.borderColor = WovraTheme.hairline.resolvedColor(with: traitCollection).cgColor
    }

    private func configureActionPill(_ button: UIButton, title: String, symbol: String, tint: UIColor) {
        var cfg = UIButton.Configuration.tinted()
        cfg.cornerStyle = .capsule
        cfg.buttonSize = .mini
        cfg.baseForegroundColor = tint
        cfg.baseBackgroundColor = tint
        cfg.background.backgroundInsets = NSDirectionalEdgeInsets(top: 7, leading: 0, bottom: 7, trailing: 0)
        cfg.image = UIImage(systemName: symbol, withConfiguration: UIImage.SymbolConfiguration(pointSize: 10.5, weight: .semibold))
        cfg.imagePadding = 4
        cfg.titleLineBreakMode = .byClipping
        cfg.contentInsets = NSDirectionalEdgeInsets(top: 12, leading: 11, bottom: 12, trailing: 11)
        cfg.attributedTitle = AttributedString(
            title,
            attributes: AttributeContainer([.font: UIFont.systemFont(ofSize: 11.5, weight: .semibold)])
        )
        button.configuration = cfg
    }

    @objc private func tappedDone() {
        dismiss(animated: true)
    }

    @objc private func tappedScrub() { onScrub?() }
    @objc private func tappedJumpGap() { onJumpToGap?() }
    @objc private func tappedBench() { onRunPageBench?() }
}
