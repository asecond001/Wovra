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
                ? UIColor(red: 0.580, green: 0.608, blue: 0.659, alpha: 1.0)
                : UIColor(red: 0.392, green: 0.455, blue: 0.545, alpha: 1.0)
        }
        static let accentRed = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.973, green: 0.443, blue: 0.443, alpha: 1.0)
                : UIColor(red: 0.863, green: 0.149, blue: 0.149, alpha: 1.0)
        }
        static let accentAmber = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.961, green: 0.620, blue: 0.043, alpha: 1.0)
                : UIColor(red: 0.851, green: 0.467, blue: 0.024, alpha: 1.0)
        }
        static let accentGreen = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.290, green: 0.871, blue: 0.502, alpha: 1.0)
                : UIColor(red: 0.086, green: 0.639, blue: 0.290, alpha: 1.0)
        }
        static let accentBlueFill = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.231, green: 0.510, blue: 0.965, alpha: 1.0)
                : UIColor(red: 0.145, green: 0.388, blue: 0.922, alpha: 1.0)
        }
    }

    private let outerHalo = UIView()
    private let innerHalo = UIView()
    private let iconView = UIImageView()
    private let statusTagPill = UIView()
    private let titleLabel = UILabel()
    private let reasonLabel = UILabel()
    private let detailCard = UIView()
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

        // 1. Concentric Crimson Halo Emblem
        outerHalo.backgroundColor = Palette.accentRed.withAlphaComponent(0.08)
        outerHalo.layer.cornerRadius = 52
        outerHalo.translatesAutoresizingMaskIntoConstraints = false

        innerHalo.backgroundColor = Palette.accentRed.withAlphaComponent(0.15)
        innerHalo.layer.cornerRadius = 38
        innerHalo.layer.borderWidth = 1.0
        innerHalo.translatesAutoresizingMaskIntoConstraints = false

        let cfg = UIImage.SymbolConfiguration(pointSize: 34, weight: .semibold)
        iconView.image = UIImage(systemName: "lock.shield.fill", withConfiguration: cfg)
        iconView.tintColor = Palette.accentRed
        iconView.contentMode = .scaleAspectFit
        iconView.translatesAutoresizingMaskIntoConstraints = false

        outerHalo.addSubview(innerHalo)
        innerHalo.addSubview(iconView)
        NSLayoutConstraint.activate([
            outerHalo.widthAnchor.constraint(equalToConstant: 104),
            outerHalo.heightAnchor.constraint(equalToConstant: 104),
            innerHalo.widthAnchor.constraint(equalToConstant: 76),
            innerHalo.heightAnchor.constraint(equalToConstant: 76),
            innerHalo.centerXAnchor.constraint(equalTo: outerHalo.centerXAnchor),
            innerHalo.centerYAnchor.constraint(equalTo: outerHalo.centerYAnchor),
            iconView.centerXAnchor.constraint(equalTo: innerHalo.centerXAnchor),
            iconView.centerYAnchor.constraint(equalTo: innerHalo.centerYAnchor),
        ])

        let emblemWrapper = UIStackView(arrangedSubviews: [outerHalo])
        emblemWrapper.axis = .vertical
        emblemWrapper.alignment = .center

        // 2. Status Tag Pill
        statusTagPill.backgroundColor = Palette.accentRed.withAlphaComponent(0.12)
        statusTagPill.layer.cornerRadius = 11
        statusTagPill.layer.borderWidth = 1.0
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

        let tagWrapper = UIStackView(arrangedSubviews: [statusTagPill])
        tagWrapper.axis = .vertical
        tagWrapper.alignment = .center

        // 3. Title & Reason
        titleLabel.text = "此设备已被撤权"
        titleLabel.font = .systemFont(ofSize: 26, weight: .bold)
        titleLabel.textColor = Palette.primaryText
        titleLabel.textAlignment = .center
        titleLabel.accessibilityIdentifier = "revoked-title-label"

        reasonLabel.font = .systemFont(ofSize: 14.5, weight: .medium)
        reasonLabel.textColor = Palette.accentRed
        reasonLabel.textAlignment = .center
        reasonLabel.numberOfLines = 0
        reasonLabel.accessibilityIdentifier = "revoked-reason-label"

        // 4. Executed Security Actions Checklist Card
        detailCard.backgroundColor = Palette.card
        detailCard.layer.cornerRadius = 16
        detailCard.layer.borderWidth = 1.0
        detailCard.layer.shadowColor = UIColor.black.cgColor
        detailCard.layer.shadowOffset = CGSize(width: 0, height: 3)
        detailCard.layer.shadowRadius = 10

        let cardHeaderIcon = UIImageView(
            image: UIImage(
                systemName: "checkmark.shield.fill",
                withConfiguration: UIImage.SymbolConfiguration(pointSize: 13.5, weight: .semibold)
            )
        )
        cardHeaderIcon.tintColor = Palette.accentGreen
        cardHeaderIcon.setContentHuggingPriority(.required, for: .horizontal)

        let cardHeaderTitle = UILabel()
        cardHeaderTitle.text = "本机已自动执行以下安全保护动作"
        cardHeaderTitle.font = .systemFont(ofSize: 13, weight: .semibold)
        cardHeaderTitle.textColor = Palette.primaryText

        let cardHeaderRow = UIStackView(arrangedSubviews: [cardHeaderIcon, cardHeaderTitle, UIView()])
        cardHeaderRow.axis = .horizontal
        cardHeaderRow.spacing = 7
        cardHeaderRow.alignment = .center

        let cardDivider = UIView()
        cardDivider.backgroundColor = Palette.divider
        cardDivider.heightAnchor.constraint(equalToConstant: 0.5).isActive = true

        let actions = [
            "立即遮蔽全部页面与模态窗口，清空会话正文、草稿与待发气泡",
            "已调用本地数据库擦除并核验 WAL scrub 结果",
            "已从系统钥匙串永久删除设备证书与私钥",
            "已禁止派单、追问、取消与在线审批操作",
        ]
        let checklistStack = UIStackView(arrangedSubviews: actions.map { makeChecklistRow(text: $0) })
        checklistStack.axis = .vertical
        checklistStack.spacing = 10

        let cardStack = UIStackView(arrangedSubviews: [cardHeaderRow, cardDivider, checklistStack])
        cardStack.axis = .vertical
        cardStack.spacing = 12
        cardStack.translatesAutoresizingMaskIntoConstraints = false
        detailCard.addSubview(cardStack)
        NSLayoutConstraint.activate([
            cardStack.topAnchor.constraint(equalTo: detailCard.topAnchor, constant: 16),
            cardStack.bottomAnchor.constraint(equalTo: detailCard.bottomAnchor, constant: -16),
            cardStack.leadingAnchor.constraint(equalTo: detailCard.leadingAnchor, constant: 16),
            cardStack.trailingAnchor.constraint(equalTo: detailCard.trailingAnchor, constant: -16),
        ])

        // 5. Cleanup Pending Warning Card (Conditional)
        cleanupWarningCard.backgroundColor = Palette.accentAmber.withAlphaComponent(0.11)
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
        warnIcon.setContentHuggingPriority(.required, for: .horizontal)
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
            withConfiguration: UIImage.SymbolConfiguration(pointSize: 13.5, weight: .semibold)
        )
        retryCfg.imagePadding = 6
        retryCfg.baseForegroundColor = Palette.accentAmber
        retryCfg.baseBackgroundColor = Palette.accentAmber.withAlphaComponent(0.16)
        retryCfg.background.cornerRadius = 11
        retryCfg.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = UIFont.systemFont(ofSize: 13.5, weight: .semibold)
            return out
        }
        retryCleanupButton.configuration = retryCfg
        retryCleanupButton.isHidden = true
        retryCleanupButton.heightAnchor.constraint(equalToConstant: 40).isActive = true
        retryCleanupButton.addTarget(self, action: #selector(tappedRetryCleanup), for: .touchUpInside)

        let cleanupStack = UIStackView(arrangedSubviews: [warnRow, retryCleanupButton])
        cleanupStack.axis = .vertical
        cleanupStack.spacing = 10
        cleanupStack.translatesAutoresizingMaskIntoConstraints = false
        cleanupWarningCard.addSubview(cleanupStack)
        NSLayoutConstraint.activate([
            cleanupStack.topAnchor.constraint(equalTo: cleanupWarningCard.topAnchor, constant: 13),
            cleanupStack.bottomAnchor.constraint(equalTo: cleanupWarningCard.bottomAnchor, constant: -13),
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
        stack.setCustomSpacing(14, after: emblemWrapper)
        stack.setCustomSpacing(10, after: tagWrapper)
        stack.setCustomSpacing(6, after: titleLabel)
        stack.setCustomSpacing(20, after: reasonLabel)
        stack.setCustomSpacing(18, after: detailCard)
        stack.setCustomSpacing(16, after: cleanupWarningCard)
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)

        NSLayoutConstraint.activate([
            stack.centerYAnchor.constraint(equalTo: safeAreaLayoutGuide.centerYAnchor),
            stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 22),
            stack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -22),
            repairButton.heightAnchor.constraint(equalToConstant: 52),
        ])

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

    private func makeChecklistRow(text: String) -> UIView {
        let dotIcon = UIImageView(
            image: UIImage(
                systemName: "checkmark.circle.fill",
                withConfiguration: UIImage.SymbolConfiguration(pointSize: 14, weight: .medium)
            )
        )
        dotIcon.tintColor = Palette.accentGreen.withAlphaComponent(0.9)
        dotIcon.contentMode = .scaleAspectFit
        dotIcon.setContentHuggingPriority(.required, for: .horizontal)
        dotIcon.setContentCompressionResistancePriority(.required, for: .horizontal)

        let paragraph = NSMutableParagraphStyle()
        paragraph.lineSpacing = 2.5
        let label = UILabel()
        label.attributedText = NSAttributedString(
            string: text,
            attributes: [
                .font: UIFont.systemFont(ofSize: 13.5, weight: .regular),
                .foregroundColor: Palette.secondaryText,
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
        cleanupWarningCard.layer.borderColor = Palette.accentAmber.withAlphaComponent(0.32).resolvedColor(with: tc).cgColor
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

        if let err = cleanupPendingError, !err.isEmpty {
            cleanupWarningLabel.text = "清理尚未完成（已登记重试）：\(err)"
            cleanupWarningLabel.isHidden = false
            retryCleanupButton.isHidden = false
            cleanupWarningCard.isHidden = false
            repairButton.isEnabled = false
            repairButton.alpha = 0.45
        } else {
            cleanupWarningLabel.isHidden = true
            retryCleanupButton.isHidden = true
            cleanupWarningCard.isHidden = true
            repairButton.isEnabled = true
            repairButton.alpha = 1.0
        }
    }

    @objc private func tappedRepair() {
        onRepairTapped?()
    }

    @objc private func tappedRetryCleanup() {
        onRetryCleanupTapped?()
    }
}
