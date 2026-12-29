import UIKit

/// Full-screen opaque lockout overlay displayed immediately upon `DeviceRevoked`
/// (ADR §4.1, §6.3, Gate 2 P0-4). Covers the entire window (including after dismissing
/// any modal sheets), surfaces cleanup retry status if Keychain/WAL wipe partially failed,
/// and blocks re-pairing until cleanup succeeds.
final class RevokedLockoutView: UIView {
    private enum Palette {
        static let canvas = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.039, green: 0.043, blue: 0.055, alpha: 1.0)
                : UIColor(red: 0.961, green: 0.965, blue: 0.973, alpha: 1.0)
        }
        static let card = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.075, green: 0.082, blue: 0.106, alpha: 1.0)
                : UIColor.white
        }
        static let border = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor.white.withAlphaComponent(0.09)
                : UIColor(red: 0.059, green: 0.090, blue: 0.165, alpha: 0.09)
        }
        static let divider = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor.white.withAlphaComponent(0.07)
                : UIColor(red: 0.059, green: 0.090, blue: 0.165, alpha: 0.07)
        }
        static let primaryText = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.957, green: 0.961, blue: 0.969, alpha: 1.0)
                : UIColor(red: 0.059, green: 0.090, blue: 0.165, alpha: 1.0)
        }
        static let secondaryText = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.620, green: 0.647, blue: 0.698, alpha: 1.0)
                : UIColor(red: 0.278, green: 0.333, blue: 0.412, alpha: 1.0)
        }
        static let accentRed = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.973, green: 0.443, blue: 0.443, alpha: 1.0)
                : UIColor(red: 0.725, green: 0.110, blue: 0.110, alpha: 1.0)
        }
        static let accentAmber = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.984, green: 0.749, blue: 0.141, alpha: 1.0)
                : UIColor(red: 0.573, green: 0.251, blue: 0.055, alpha: 1.0)
        }
        static let accentAmberBorder = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.961, green: 0.620, blue: 0.043, alpha: 0.34)
                : UIColor(red: 0.706, green: 0.325, blue: 0.035, alpha: 0.30)
        }
        static let accentAmberBg = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.961, green: 0.620, blue: 0.043, alpha: 0.12)
                : UIColor(red: 0.961, green: 0.620, blue: 0.043, alpha: 0.10)
        }
        static let accentGreen = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.290, green: 0.871, blue: 0.502, alpha: 1.0)
                : UIColor(red: 0.082, green: 0.502, blue: 0.239, alpha: 1.0)
        }
        static let accentBlueFill = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.231, green: 0.510, blue: 0.965, alpha: 1.0)
                : UIColor(red: 0.114, green: 0.306, blue: 0.847, alpha: 1.0)
        }
    }

    private struct ChecklistItem {
        let iconName: String
        let iconColor: UIColor
        let text: String
        let textColor: UIColor
    }

    let scrollView = UIScrollView()
    private let centeringContainer = UIView()
    private let outerHalo = UIView()
    private let innerHalo = UIView()
    private let iconView = UIImageView()
    private let statusTagPill = UIView()
    private let titleLabel = UILabel()
    private let reasonLabel = UILabel()
    private let detailCard = UIView()
    private let cardHeaderIcon = UIImageView()
    private let cardHeaderTitle = UILabel()
    private let checklistStack = UIStackView()
    private let cleanupWarningCard = UIView()
    private let cleanupWarningLabel = UILabel()
    private let retryCleanupButton = UIButton(type: .system)
    private let repairButton = UIButton(type: .system)

    var onRepairTapped: (() -> Void)?
    var onRetryCleanupTapped: (() -> Void)?

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = Palette.canvas
        accessibilityIdentifier = "revoked-lockout-view"

        // Scrollable safe-area container (auto-centers short content; scrolls smoothly on landscape or long errors)
        scrollView.alwaysBounceVertical = true
        scrollView.showsVerticalScrollIndicator = true
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        addSubview(scrollView)

        centeringContainer.translatesAutoresizingMaskIntoConstraints = false
        scrollView.addSubview(centeringContainer)

        // 1. Concentric Crimson Halo Emblem
        outerHalo.backgroundColor = Palette.accentRed.withAlphaComponent(0.08)
        outerHalo.layer.cornerRadius = 48
        outerHalo.translatesAutoresizingMaskIntoConstraints = false

        innerHalo.backgroundColor = Palette.accentRed.withAlphaComponent(0.15)
        innerHalo.layer.cornerRadius = 35
        innerHalo.layer.borderWidth = 1.0
        innerHalo.translatesAutoresizingMaskIntoConstraints = false

        let cfg = UIImage.SymbolConfiguration(pointSize: 32, weight: .semibold)
        iconView.image = UIImage(systemName: "lock.shield.fill", withConfiguration: cfg)
        iconView.tintColor = Palette.accentRed
        iconView.contentMode = .scaleAspectFit
        iconView.translatesAutoresizingMaskIntoConstraints = false

        outerHalo.addSubview(innerHalo)
        innerHalo.addSubview(iconView)
        NSLayoutConstraint.activate([
            outerHalo.widthAnchor.constraint(equalToConstant: 96),
            outerHalo.heightAnchor.constraint(equalToConstant: 96),
            innerHalo.widthAnchor.constraint(equalToConstant: 70),
            innerHalo.heightAnchor.constraint(equalToConstant: 70),
            innerHalo.centerXAnchor.constraint(equalTo: outerHalo.centerXAnchor),
            innerHalo.centerYAnchor.constraint(equalTo: outerHalo.centerYAnchor),
            iconView.centerXAnchor.constraint(equalTo: innerHalo.centerXAnchor),
            iconView.centerYAnchor.constraint(equalTo: innerHalo.centerYAnchor),
        ])

        let emblemWrapper = UIView()
        emblemWrapper.addSubview(outerHalo)
        NSLayoutConstraint.activate([
            outerHalo.topAnchor.constraint(equalTo: emblemWrapper.topAnchor),
            outerHalo.bottomAnchor.constraint(equalTo: emblemWrapper.bottomAnchor),
            outerHalo.centerXAnchor.constraint(equalTo: emblemWrapper.centerXAnchor),
        ])

        // 2. Status Tag Pill
        statusTagPill.backgroundColor = Palette.accentRed.withAlphaComponent(0.12)
        statusTagPill.layer.cornerRadius = 11
        statusTagPill.layer.borderWidth = 1.0
        statusTagPill.translatesAutoresizingMaskIntoConstraints = false
        let statusTagLabel = UILabel()
        statusTagLabel.text = "SECURITY LOCKOUT · ACCESS REVOKED"
        statusTagLabel.font = .monospacedSystemFont(ofSize: 10.5, weight: .bold)
        statusTagLabel.textColor = Palette.accentRed
        statusTagLabel.translatesAutoresizingMaskIntoConstraints = false
        statusTagPill.addSubview(statusTagLabel)
        NSLayoutConstraint.activate([
            statusTagLabel.topAnchor.constraint(equalTo: statusTagPill.topAnchor, constant: 4),
            statusTagLabel.bottomAnchor.constraint(equalTo: statusTagPill.bottomAnchor, constant: -4),
            statusTagLabel.leadingAnchor.constraint(equalTo: statusTagPill.leadingAnchor, constant: 10),
            statusTagLabel.trailingAnchor.constraint(equalTo: statusTagPill.trailingAnchor, constant: -10),
        ])

        let tagWrapper = UIView()
        tagWrapper.addSubview(statusTagPill)
        NSLayoutConstraint.activate([
            statusTagPill.topAnchor.constraint(equalTo: tagWrapper.topAnchor),
            statusTagPill.bottomAnchor.constraint(equalTo: tagWrapper.bottomAnchor),
            statusTagPill.centerXAnchor.constraint(equalTo: tagWrapper.centerXAnchor),
        ])

        // 3. Title & Reason
        titleLabel.text = "此设备已被撤权"
        titleLabel.font = .systemFont(ofSize: 25, weight: .bold)
        titleLabel.textColor = Palette.primaryText
        titleLabel.textAlignment = .center
        titleLabel.accessibilityIdentifier = "revoked-title-label"

        reasonLabel.font = .systemFont(ofSize: 14.5, weight: .medium)
        reasonLabel.textColor = Palette.accentRed
        reasonLabel.textAlignment = .center
        reasonLabel.numberOfLines = 0
        reasonLabel.accessibilityIdentifier = "revoked-reason-label"

        // 4. Security Actions Status Card (dynamically reflects verified vs pending cleanup)
        detailCard.backgroundColor = Palette.card
        detailCard.layer.cornerRadius = 16
        detailCard.layer.borderWidth = 1.0
        detailCard.layer.shadowColor = UIColor.black.cgColor
        detailCard.layer.shadowOffset = CGSize(width: 0, height: 3)
        detailCard.layer.shadowRadius = 10

        cardHeaderIcon.setContentHuggingPriority(.defaultHigh, for: .horizontal)
        cardHeaderIcon.setContentCompressionResistancePriority(.required, for: .horizontal)

        cardHeaderTitle.font = .systemFont(ofSize: 13, weight: .semibold)
        cardHeaderTitle.textColor = Palette.primaryText
        cardHeaderTitle.numberOfLines = 0

        let cardHeaderRow = UIStackView(arrangedSubviews: [cardHeaderIcon, cardHeaderTitle, UIView()])
        cardHeaderRow.axis = .horizontal
        cardHeaderRow.spacing = 7
        cardHeaderRow.alignment = .center

        let cardDivider = UIView()
        cardDivider.backgroundColor = Palette.divider
        cardDivider.heightAnchor.constraint(equalToConstant: 0.5).isActive = true

        checklistStack.axis = .vertical
        checklistStack.spacing = 10

        let cardStack = UIStackView(arrangedSubviews: [cardHeaderRow, cardDivider, checklistStack])
        cardStack.axis = .vertical
        cardStack.spacing = 12
        cardStack.translatesAutoresizingMaskIntoConstraints = false
        detailCard.addSubview(cardStack)
        NSLayoutConstraint.activate([
            cardStack.topAnchor.constraint(equalTo: detailCard.topAnchor, constant: 15),
            cardStack.bottomAnchor.constraint(equalTo: detailCard.bottomAnchor, constant: -15),
            cardStack.leadingAnchor.constraint(equalTo: detailCard.leadingAnchor, constant: 16),
            cardStack.trailingAnchor.constraint(equalTo: detailCard.trailingAnchor, constant: -16),
        ])

        // 5. Cleanup Pending Warning Card (Conditional)
        cleanupWarningCard.backgroundColor = Palette.accentAmberBg
        cleanupWarningCard.layer.cornerRadius = 14
        cleanupWarningCard.layer.borderWidth = 1.0
        cleanupWarningCard.isHidden = true

        let warnIcon = UIImageView(
            image: UIImage(
                systemName: "exclamationmark.triangle.fill",
                withConfiguration: UIImage.SymbolConfiguration(pointSize: 15, weight: .semibold)
            )
        )
        warnIcon.tintColor = Palette.accentAmber
        warnIcon.setContentHuggingPriority(.defaultHigh, for: .horizontal)
        warnIcon.setContentCompressionResistancePriority(.required, for: .horizontal)

        cleanupWarningLabel.font = .systemFont(ofSize: 13, weight: .semibold)
        cleanupWarningLabel.textColor = Palette.accentAmber
        cleanupWarningLabel.numberOfLines = 0
        cleanupWarningLabel.textAlignment = .left
        cleanupWarningLabel.isHidden = true
        cleanupWarningLabel.accessibilityIdentifier = "revoked-cleanup-warning"

        let warnRow = UIStackView(arrangedSubviews: [warnIcon, cleanupWarningLabel])
        warnRow.axis = .horizontal
        warnRow.spacing = 8
        warnRow.alignment = .top

        var retryCfg = UIButton.Configuration.tinted()
        retryCfg.title = "重试本地擦除与钥匙串清理"
        retryCfg.image = UIImage(
            systemName: "arrow.clockwise",
            withConfiguration: UIImage.SymbolConfiguration(pointSize: 14, weight: .semibold)
        )
        retryCfg.imagePadding = 6
        retryCfg.baseForegroundColor = Palette.accentAmber
        retryCfg.baseBackgroundColor = Palette.accentAmber.withAlphaComponent(0.16)
        retryCfg.background.cornerRadius = 11
        retryCfg.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = UIFont.systemFont(ofSize: 14, weight: .semibold)
            return out
        }
        retryCleanupButton.configuration = retryCfg
        retryCleanupButton.isHidden = true
        let retryHeight = retryCleanupButton.heightAnchor.constraint(equalToConstant: 44)
        retryHeight.priority = UILayoutPriority(999)
        retryHeight.isActive = true
        retryCleanupButton.addTarget(self, action: #selector(tappedRetryCleanup), for: .touchUpInside)

        let cleanupStack = UIStackView(arrangedSubviews: [warnRow, retryCleanupButton])
        cleanupStack.axis = .vertical
        cleanupStack.spacing = 10
        cleanupStack.translatesAutoresizingMaskIntoConstraints = false
        cleanupWarningCard.addSubview(cleanupStack)
        let cleanupBottom = cleanupStack.bottomAnchor.constraint(equalTo: cleanupWarningCard.bottomAnchor, constant: -13)
        cleanupBottom.priority = UILayoutPriority(999)
        NSLayoutConstraint.activate([
            cleanupStack.topAnchor.constraint(equalTo: cleanupWarningCard.topAnchor, constant: 13),
            cleanupBottom,
            cleanupStack.leadingAnchor.constraint(equalTo: cleanupWarningCard.leadingAnchor, constant: 14),
            cleanupStack.trailingAnchor.constraint(equalTo: cleanupWarningCard.trailingAnchor, constant: -14),
        ])

        // 6. Primary Re-Pair Button
        var btnCfg = UIButton.Configuration.filled()
        btnCfg.title = "重新扫码配对"
        btnCfg.image = UIImage(
            systemName: "qrcode.viewfinder",
            withConfiguration: UIImage.SymbolConfiguration(pointSize: 16, weight: .semibold)
        )
        btnCfg.imagePadding = 8
        btnCfg.baseBackgroundColor = Palette.accentBlueFill
        btnCfg.baseForegroundColor = .white
        btnCfg.background.cornerRadius = 14
        btnCfg.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = UIFont.systemFont(ofSize: 16, weight: .semibold)
            return out
        }
        repairButton.configuration = btnCfg
        repairButton.configurationUpdateHandler = { button in
            var cfg = button.configuration ?? UIButton.Configuration.filled()
            if button.isEnabled {
                cfg.baseBackgroundColor = Palette.accentBlueFill
                cfg.baseForegroundColor = .white
                cfg.background.strokeWidth = 0
            } else {
                cfg.baseBackgroundColor = Palette.accentBlueFill.withAlphaComponent(0.20)
                cfg.baseForegroundColor = Palette.secondaryText
                cfg.background.strokeWidth = 1.0
                cfg.background.strokeColor = Palette.border
            }
            button.configuration = cfg
        }
        repairButton.addTarget(self, action: #selector(tappedRepair), for: .touchUpInside)
        repairButton.accessibilityIdentifier = "revoked-repair-button"

        let stack = UIStackView(arrangedSubviews: [
            emblemWrapper,
            tagWrapper,
            titleLabel,
            reasonLabel,
            detailCard,
            cleanupWarningCard,
            repairButton,
        ])
        stack.axis = .vertical
        stack.spacing = 12
        stack.alignment = .fill
        stack.setCustomSpacing(12, after: emblemWrapper)
        stack.setCustomSpacing(9, after: tagWrapper)
        stack.setCustomSpacing(6, after: titleLabel)
        stack.setCustomSpacing(18, after: reasonLabel)
        stack.setCustomSpacing(16, after: detailCard)
        stack.setCustomSpacing(16, after: cleanupWarningCard)
        stack.translatesAutoresizingMaskIntoConstraints = false
        centeringContainer.addSubview(stack)

        let stackCenterY = stack.centerYAnchor.constraint(equalTo: centeringContainer.centerYAnchor)
        stackCenterY.priority = .defaultHigh

        let preferredWidth = stack.widthAnchor.constraint(equalTo: centeringContainer.widthAnchor, constant: -44)
        preferredWidth.priority = UILayoutPriority(999)

        NSLayoutConstraint.activate([
            scrollView.topAnchor.constraint(equalTo: safeAreaLayoutGuide.topAnchor),
            scrollView.bottomAnchor.constraint(equalTo: safeAreaLayoutGuide.bottomAnchor),
            scrollView.leadingAnchor.constraint(equalTo: safeAreaLayoutGuide.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: safeAreaLayoutGuide.trailingAnchor),

            centeringContainer.topAnchor.constraint(equalTo: scrollView.contentLayoutGuide.topAnchor),
            centeringContainer.bottomAnchor.constraint(equalTo: scrollView.contentLayoutGuide.bottomAnchor),
            centeringContainer.leadingAnchor.constraint(equalTo: scrollView.contentLayoutGuide.leadingAnchor),
            centeringContainer.trailingAnchor.constraint(equalTo: scrollView.contentLayoutGuide.trailingAnchor),
            centeringContainer.widthAnchor.constraint(equalTo: scrollView.frameLayoutGuide.widthAnchor),
            centeringContainer.heightAnchor.constraint(greaterThanOrEqualTo: scrollView.frameLayoutGuide.heightAnchor),

            stack.centerXAnchor.constraint(equalTo: centeringContainer.centerXAnchor),
            stackCenterY,
            stack.topAnchor.constraint(greaterThanOrEqualTo: centeringContainer.topAnchor, constant: 20),
            stack.bottomAnchor.constraint(lessThanOrEqualTo: centeringContainer.bottomAnchor, constant: -20),
            stack.leadingAnchor.constraint(greaterThanOrEqualTo: centeringContainer.leadingAnchor, constant: 22),
            stack.trailingAnchor.constraint(lessThanOrEqualTo: centeringContainer.trailingAnchor, constant: -22),
            preferredWidth,
            stack.widthAnchor.constraint(lessThanOrEqualToConstant: 520),

            repairButton.heightAnchor.constraint(equalToConstant: 50),
        ])

        renderChecklist(cleanupPending: false)
        refreshDynamicLayerColors()
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func layoutSubviews() {
        super.layoutSubviews()
        refreshDynamicLayerColors()
    }

    override func traitCollectionDidChange(_ previousTraitCollection: UITraitCollection?) {
        super.traitCollectionDidChange(previousTraitCollection)
        if traitCollection.hasDifferentColorAppearance(comparedTo: previousTraitCollection) {
            refreshDynamicLayerColors()
        }
    }

    private func renderChecklist(cleanupPending: Bool) {
        let headerCfg = UIImage.SymbolConfiguration(pointSize: 13.5, weight: .semibold)
        if cleanupPending {
            cardHeaderIcon.image = UIImage(systemName: "exclamationmark.shield.fill", withConfiguration: headerCfg)
            cardHeaderIcon.tintColor = Palette.accentAmber
            cardHeaderTitle.text = "本机安全保护状态（部分清理待重试）"
        } else {
            cardHeaderIcon.image = UIImage(systemName: "checkmark.shield.fill", withConfiguration: headerCfg)
            cardHeaderIcon.tintColor = Palette.accentGreen
            cardHeaderTitle.text = "本机已自动执行以下安全保护动作"
        }

        let items: [ChecklistItem]
        if cleanupPending {
            items = [
                ChecklistItem(
                    iconName: "checkmark.circle.fill",
                    iconColor: Palette.accentGreen,
                    text: "立即遮蔽全部页面与模态窗口，清空会话正文、草稿与待发气泡",
                    textColor: Palette.secondaryText
                ),
                ChecklistItem(
                    iconName: "exclamationmark.circle.fill",
                    iconColor: Palette.accentAmber,
                    text: "本地数据库擦除待重试（数据库日志清理尚未确认）",
                    textColor: Palette.accentAmber
                ),
                ChecklistItem(
                    iconName: "exclamationmark.circle.fill",
                    iconColor: Palette.accentAmber,
                    text: "钥匙串凭据清理尚未确认（清理完成前已禁止重新配对）",
                    textColor: Palette.accentAmber
                ),
                ChecklistItem(
                    iconName: "checkmark.circle.fill",
                    iconColor: Palette.accentGreen,
                    text: "已禁止派单、追问、取消与在线审批操作",
                    textColor: Palette.secondaryText
                ),
            ]
        } else {
            items = [
                ChecklistItem(
                    iconName: "checkmark.circle.fill",
                    iconColor: Palette.accentGreen,
                    text: "立即遮蔽全部页面与模态窗口，清空会话正文、草稿与待发气泡",
                    textColor: Palette.secondaryText
                ),
                ChecklistItem(
                    iconName: "checkmark.circle.fill",
                    iconColor: Palette.accentGreen,
                    text: "已调用本地数据库擦除并核验数据库日志清理结果",
                    textColor: Palette.secondaryText
                ),
                ChecklistItem(
                    iconName: "checkmark.circle.fill",
                    iconColor: Palette.accentGreen,
                    text: "已从系统钥匙串永久删除设备证书与私钥",
                    textColor: Palette.secondaryText
                ),
                ChecklistItem(
                    iconName: "checkmark.circle.fill",
                    iconColor: Palette.accentGreen,
                    text: "已禁止派单、追问、取消与在线审批操作",
                    textColor: Palette.secondaryText
                ),
            ]
        }

        checklistStack.arrangedSubviews.forEach { $0.removeFromSuperview() }
        for item in items {
            checklistStack.addArrangedSubview(makeChecklistRow(item))
        }
    }

    private func makeChecklistRow(_ item: ChecklistItem) -> UIView {
        let dotIcon = UIImageView(
            image: UIImage(
                systemName: item.iconName,
                withConfiguration: UIImage.SymbolConfiguration(pointSize: 14, weight: .semibold)
            )
        )
        dotIcon.tintColor = item.iconColor
        dotIcon.contentMode = .scaleAspectFit
        dotIcon.setContentHuggingPriority(.defaultHigh, for: .horizontal)
        dotIcon.setContentCompressionResistancePriority(.required, for: .horizontal)

        let paragraph = NSMutableParagraphStyle()
        paragraph.lineSpacing = 2.5
        let label = UILabel()
        label.attributedText = NSAttributedString(
            string: item.text,
            attributes: [
                .font: UIFont.systemFont(ofSize: 13.5, weight: item.iconColor == Palette.accentAmber ? .medium : .regular),
                .foregroundColor: item.textColor,
                .paragraphStyle: paragraph,
            ]
        )
        label.numberOfLines = 0

        let row = UIStackView(arrangedSubviews: [dotIcon, label])
        row.axis = .horizontal
        row.spacing = 10
        row.alignment = .top
        return row
    }

    private func refreshDynamicLayerColors() {
        let tc = traitCollection
        let isDark = tc.userInterfaceStyle == .dark
        detailCard.layer.borderColor = Palette.border.resolvedColor(with: tc).cgColor
        detailCard.layer.shadowOpacity = isDark ? 0.0 : 0.05
        innerHalo.layer.borderColor = Palette.accentRed.withAlphaComponent(0.28).resolvedColor(with: tc).cgColor
        statusTagPill.layer.borderColor = Palette.accentRed.withAlphaComponent(0.28).resolvedColor(with: tc).cgColor
        cleanupWarningCard.layer.borderColor = Palette.accentAmberBorder.resolvedColor(with: tc).cgColor
    }

    func configure(reason: String, cleanupPendingError: String? = nil) {
        let displayReason = reason.isEmpty ? "工作区主机已撤销本设备的访问授权。" : reason
        let paragraph = NSMutableParagraphStyle()
        paragraph.lineSpacing = 3.0
        paragraph.alignment = .center
        reasonLabel.attributedText = NSAttributedString(
            string: displayReason,
            attributes: [
                .font: UIFont.systemFont(ofSize: 14.5, weight: .medium),
                .foregroundColor: Palette.accentRed,
                .paragraphStyle: paragraph,
            ]
        )

        let hasPendingCleanup = (cleanupPendingError?.isEmpty == false)
        renderChecklist(cleanupPending: hasPendingCleanup)

        if let err = cleanupPendingError, !err.isEmpty {
            cleanupWarningLabel.text = "清理尚未完成（已登记重试）：\(err)"
            cleanupWarningLabel.isHidden = false
            retryCleanupButton.isHidden = false
            cleanupWarningCard.isHidden = false
            repairButton.isEnabled = false
        } else {
            cleanupWarningLabel.isHidden = true
            retryCleanupButton.isHidden = true
            cleanupWarningCard.isHidden = true
            repairButton.isEnabled = true
        }
        repairButton.setNeedsUpdateConfiguration()
    }

    @objc private func tappedRepair() {
        onRepairTapped?()
    }

    @objc private func tappedRetryCleanup() {
        onRetryCleanupTapped?()
    }
}
