import UIKit

/// Full-screen opaque lockout overlay displayed immediately upon `DeviceRevoked`
/// (ADR §4.1, §6.3, Gate 2 P0-4). Covers the entire window (including after dismissing
/// any modal sheets), surfaces cleanup retry status if Keychain/WAL wipe partially failed,
/// and blocks re-pairing until cleanup succeeds.
final class RevokedLockoutView: UIView {
    private let iconView = UIImageView()
    private let titleLabel = UILabel()
    private let reasonLabel = UILabel()
    private let wipeDetailsLabel = UILabel()
    private let cleanupWarningLabel = UILabel()
    private let retryCleanupButton = UIButton(type: .system)
    private let repairButton = UIButton(type: .system)

    var onRepairTapped: (() -> Void)?
    var onRetryCleanupTapped: (() -> Void)?

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .systemBackground
        accessibilityIdentifier = "revoked-lockout-view"

        let cfg = UIImage.SymbolConfiguration(pointSize: 56, weight: .semibold)
        iconView.image = UIImage(systemName: "lock.shield.fill", withConfiguration: cfg)
        iconView.tintColor = .systemRed
        iconView.contentMode = .scaleAspectFit

        titleLabel.text = "此设备已被撤权"
        titleLabel.font = .systemFont(ofSize: 24, weight: .bold)
        titleLabel.textColor = .label
        titleLabel.textAlignment = .center
        titleLabel.accessibilityIdentifier = "revoked-title-label"

        reasonLabel.font = .systemFont(ofSize: 15, weight: .medium)
        reasonLabel.textColor = .systemRed
        reasonLabel.textAlignment = .center
        reasonLabel.numberOfLines = 0
        reasonLabel.accessibilityIdentifier = "revoked-reason-label"

        wipeDetailsLabel.text = """
        为保护工作区安全，本机已执行以下锁闭动作：
        • 立即遮蔽全部页面与模态窗口，清空所有会话正文、草稿与待发气泡
        • 已调用本地数据库擦除并核验 WAL scrub 结果
        • 已从系统钥匙串永久删除设备证书与私钥
        • 已禁止派单、追问、取消与审批操作
        """
        wipeDetailsLabel.font = .systemFont(ofSize: 13.5, weight: .regular)
        wipeDetailsLabel.textColor = .secondaryLabel
        wipeDetailsLabel.numberOfLines = 0

        let detailCard = UIView()
        detailCard.backgroundColor = .secondarySystemBackground
        detailCard.layer.cornerRadius = 12
        detailCard.layer.borderWidth = 0.5
        detailCard.layer.borderColor = UIColor.separator.cgColor
        wipeDetailsLabel.translatesAutoresizingMaskIntoConstraints = false
        detailCard.addSubview(wipeDetailsLabel)
        NSLayoutConstraint.activate([
            wipeDetailsLabel.topAnchor.constraint(equalTo: detailCard.topAnchor, constant: 14),
            wipeDetailsLabel.bottomAnchor.constraint(equalTo: detailCard.bottomAnchor, constant: -14),
            wipeDetailsLabel.leadingAnchor.constraint(equalTo: detailCard.leadingAnchor, constant: 14),
            wipeDetailsLabel.trailingAnchor.constraint(equalTo: detailCard.trailingAnchor, constant: -14),
        ])

        cleanupWarningLabel.font = .systemFont(ofSize: 13, weight: .semibold)
        cleanupWarningLabel.textColor = .systemOrange
        cleanupWarningLabel.numberOfLines = 0
        cleanupWarningLabel.textAlignment = .center
        cleanupWarningLabel.isHidden = true
        cleanupWarningLabel.accessibilityIdentifier = "revoked-cleanup-warning"

        var retryCfg = UIButton.Configuration.tinted()
        retryCfg.title = "重试本地擦除与钥匙串清理"
        retryCfg.baseForegroundColor = .systemOrange
        retryCfg.baseBackgroundColor = .systemOrange
        retryCleanupButton.configuration = retryCfg
        retryCleanupButton.isHidden = true
        retryCleanupButton.addTarget(self, action: #selector(tappedRetryCleanup), for: .touchUpInside)

        var btnCfg = UIButton.Configuration.filled()
        btnCfg.title = "重新扫码配对"
        btnCfg.cornerStyle = .large
        btnCfg.baseBackgroundColor = .systemBlue
        repairButton.configuration = btnCfg
        repairButton.addTarget(self, action: #selector(tappedRepair), for: .touchUpInside)
        repairButton.accessibilityIdentifier = "revoked-repair-button"

        let stack = UIStackView(arrangedSubviews: [
            iconView,
            titleLabel,
            reasonLabel,
            detailCard,
            cleanupWarningLabel,
            retryCleanupButton,
            repairButton,
        ])
        stack.axis = .vertical
        stack.spacing = 14
        stack.alignment = .fill
        stack.setCustomSpacing(20, after: detailCard)
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)

        NSLayoutConstraint.activate([
            stack.centerYAnchor.constraint(equalTo: safeAreaLayoutGuide.centerYAnchor),
            stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 24),
            stack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -24),
            repairButton.heightAnchor.constraint(equalToConstant: 48),
        ])
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    func configure(reason: String, cleanupPendingError: String? = nil) {
        reasonLabel.text = reason.isEmpty ? "工作区主机已撤销本设备的访问授权。" : reason
        if let err = cleanupPendingError, !err.isEmpty {
            cleanupWarningLabel.text = "清理尚未完成（已登记重试）：\(err)"
            cleanupWarningLabel.isHidden = false
            retryCleanupButton.isHidden = false
            repairButton.isEnabled = false
        } else {
            cleanupWarningLabel.isHidden = true
            retryCleanupButton.isHidden = true
            repairButton.isEnabled = true
        }
    }

    @objc private func tappedRepair() {
        onRepairTapped?()
    }

    @objc private func tappedRetryCleanup() {
        onRetryCleanupTapped?()
    }
}
