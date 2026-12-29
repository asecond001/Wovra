import UIKit
import LocalAuthentication

/// Explicit outcome of local device re-authentication before sensitive approval actions (Gate 2 P0-9).
enum LocalAuthOutcome: Equatable {
    case authenticated
    case cancelled
    case unavailable(reason: String)
}

/// Abstraction over local device re-authentication before sensitive approval actions
/// (ADR §4.1, §6.2, §6.3, Gate 2 P0-9).
protocol LocalAuthenticator: AnyObject {
    @MainActor
    func authenticate(reason: String, presentingFrom viewController: UIViewController) async -> LocalAuthOutcome
}

/// Production `LAContext` re-authenticator using Face ID / Touch ID / device passcode.
/// CRITICAL SECURITY RULE (Gate 2 P0-9):
/// If the device cannot evaluate `.deviceOwnerAuthentication` (no biometrics AND no device passcode),
/// this MUST return `.unavailable` and FORBID approval — NEVER degrade to a plain alert returning `true`!
final class LiveLocalAuthenticator: LocalAuthenticator {
    @MainActor
    func authenticate(reason: String, presentingFrom viewController: UIViewController) async -> LocalAuthOutcome {
        _ = viewController
        let context = LAContext()
        var authError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
            let detail = authError?.localizedDescription ?? "未启用面容 ID / 触控 ID 或设备锁屏密码"
            return .unavailable(reason: "此设备无法执行本机生物识别或设备密码认证（\(detail)），已禁止审批。请在系统设置中启用设备密码后重试。")
        }

        return await withCheckedContinuation { cont in
            context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, evalError in
                if success {
                    cont.resume(returning: .authenticated)
                    return
                }
                let ns = evalError as NSError?
                if let code = ns?.code,
                   code == LAError.userCancel.rawValue
                    || code == LAError.systemCancel.rawValue
                    || code == LAError.appCancel.rawValue {
                    cont.resume(returning: .cancelled)
                } else {
                    cont.resume(returning: .cancelled)
                }
            }
        }
    }
}

/// M2 / Gate 2 Online Approval Sheet (ADR §6.2, §6.3, P0-3, P0-9):
/// - Displays complete approval target (`title`, `actionId`, `summary`, `diffPreview`, `policyGeneration`, expiry countdown)
/// - Enforces mandatory local re-authentication via `LAContext`; refuses approval if device lacks passcode/biometrics (P0-9)
/// - Strictly online-only: disables Approve/Deny offline and shows "审批仅支持在线处理"
/// - Handles `PermissionDenied` cleanly without wiping Keychain/data (P0-3)
/// - Handles concurrent cross-device approval `VersionConflict` without duplicate submission
final class ApprovalSheetViewController: UIViewController {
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
        static let codeSurface = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.051, green: 0.059, blue: 0.078, alpha: 1.0)
                : UIColor(red: 0.953, green: 0.961, blue: 0.973, alpha: 1.0)
        }
        static let barSurface = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.067, green: 0.075, blue: 0.094, alpha: 1.0)
                : UIColor.white
        }
        static let border = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor.white.withAlphaComponent(0.09)
                : UIColor(red: 0.059, green: 0.090, blue: 0.165, alpha: 0.09)
        }
        static let subtleBorder = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor.white.withAlphaComponent(0.06)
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
        static let accentBlue = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.376, green: 0.647, blue: 0.980, alpha: 1.0)
                : UIColor(red: 0.114, green: 0.306, blue: 0.847, alpha: 1.0)
        }
        static let accentGreen = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.133, green: 0.773, blue: 0.369, alpha: 1.0)
                : UIColor(red: 0.082, green: 0.502, blue: 0.239, alpha: 1.0)
        }
        static let approveFill = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.098, green: 0.588, blue: 0.286, alpha: 1.0)
                : UIColor(red: 0.086, green: 0.639, blue: 0.290, alpha: 1.0)
        }
        static let accentAmber = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.961, green: 0.620, blue: 0.043, alpha: 1.0)
                : UIColor(red: 0.706, green: 0.325, blue: 0.035, alpha: 1.0)
        }
        static let accentAmberText = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.984, green: 0.749, blue: 0.141, alpha: 1.0)
                : UIColor(red: 0.573, green: 0.251, blue: 0.055, alpha: 1.0)
        }
        static let accentRed = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.973, green: 0.443, blue: 0.443, alpha: 1.0)
                : UIColor(red: 0.725, green: 0.110, blue: 0.110, alpha: 1.0)
        }
        static let denyFill = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.937, green: 0.267, blue: 0.267, alpha: 0.16)
                : UIColor(red: 0.863, green: 0.149, blue: 0.149, alpha: 0.10)
        }
        static let denyBorder = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.973, green: 0.443, blue: 0.443, alpha: 0.35)
                : UIColor(red: 0.863, green: 0.149, blue: 0.149, alpha: 0.28)
        }
        static let amberBannerBg = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.961, green: 0.620, blue: 0.043, alpha: 0.12)
                : UIColor(red: 0.961, green: 0.620, blue: 0.043, alpha: 0.10)
        }
        static let amberBannerBorder = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.961, green: 0.620, blue: 0.043, alpha: 0.32)
                : UIColor(red: 0.851, green: 0.467, blue: 0.024, alpha: 0.28)
        }
        static let redBannerBg = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.937, green: 0.267, blue: 0.267, alpha: 0.12)
                : UIColor(red: 0.863, green: 0.149, blue: 0.149, alpha: 0.08)
        }
        static let redBannerBorder = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.973, green: 0.443, blue: 0.443, alpha: 0.34)
                : UIColor(red: 0.863, green: 0.149, blue: 0.149, alpha: 0.26)
        }
    }

    private let syncCoordinator: SyncCoordinator
    private let authenticator: LocalAuthenticator

    private let scrollView = UIScrollView()
    private let contentStack = UIStackView()

    private let offlineBanner = UIView()
    private let offlineLabel = UILabel()
    private let selfVerifiedWarningBanner = UIView()
    private let selfVerifiedWarningLabel = UILabel()
    private let conflictBanner = UIView()
    private let conflictLabel = UILabel()

    private let selectorContainer = UIView()
    private let selectorControl = UISegmentedControl()
    private let detailCard = UIView()
    private let statusPill = UIView()
    private let statusDot = UIView()
    private let statusBadge = UILabel()
    private let expiryPill = UIView()
    private let expiryIcon = UIImageView()
    private let expiryLabel = UILabel()
    private let titleLabel = UILabel()
    private let summaryLabel = UILabel()
    private let metaContainer = UIView()
    private let toggleMetadataButton = UIButton(type: .system)
    private let metaLabel = UILabel()
    private let diffPreviewContainer = UIView()
    private let diffPreviewHeaderLabel = UILabel()
    private let diffPreviewDivider = UIView()
    private let diffPreviewTextView = UITextView()
    private let inspectionBar = UIStackView()
    private let openFullDiffButton = UIButton(type: .system)
    private let openTestLogButton = UIButton(type: .system)

    private let actionBarContainer = UIView()
    private let actionBarDivider = UIView()
    private let actionBar = UIStackView()
    private let denyButton = UIButton(type: .system)
    private let approveButton = UIButton(type: .system)
    private let emptyContainer = UIView()
    private let emptyLabel = UILabel()

    private var approvals: [ApprovalItem]
    private var selectedIndex: Int = 0
    private var isMetadataExpanded: Bool = false
    private var countdownTimer: Timer?
    private var isSubmitting = false
    /// Inspection credit strictly bound to `(approvalId, policyGeneration, diffObjectSha256, testLogObject, expiresAtMs)`
    /// (Astra P0 #2) — any field mutation automatically invalidates prior inspection credit.
    private var inspectedDiffKeys: Set<ApprovalInspectionKey> = []
    private var inspectedTestLogKeys: Set<ApprovalInspectionKey> = []

    /// Injectable wall-clock milliseconds provider for deterministic expiry & post-LAContext re-verification tests.
    var nowMsProvider: () -> UInt64 = {
        UInt64(Date().timeIntervalSince1970 * 1000.0)
    }

    private(set) var lastConflictMessage: String?
    private(set) var lastErrorMessage: String?
    private(set) var lastReverificationFailureMessage: String?
    private(set) var lastCompletedApproval: ApprovalItem?
    private(set) var lastOpenedDiffObjectSha256: String?
    private(set) var lastOpenedDiffSessionId: String?
    private(set) var lastOpenedTestLogObjectSha256: String?

    var isOfflineBannerVisible: Bool { !offlineBanner.isHidden }
    var isSelfVerifiedWarningVisible: Bool { !selfVerifiedWarningBanner.isHidden }
    var isApproveButtonEnabled: Bool { approveButton.isEnabled }
    var isDenyButtonEnabled: Bool { denyButton.isEnabled }
    var areDecisionButtonsEnabled: Bool { approveButton.isEnabled && denyButton.isEnabled }
    var currentApproval: ApprovalItem? {
        guard selectedIndex >= 0, selectedIndex < approvals.count else { return nil }
        return approvals[selectedIndex]
    }

    init(
        syncCoordinator: SyncCoordinator,
        approvals: [ApprovalItem]? = nil,
        authenticator: LocalAuthenticator = LiveLocalAuthenticator()
    ) {
        self.syncCoordinator = syncCoordinator
        self.approvals = approvals ?? syncCoordinator.pendingApprovals
        self.authenticator = authenticator
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "在线审批"
        view.backgroundColor = Palette.canvas
        configureNavigationAppearance()

        navigationItem.leftBarButtonItem = UIBarButtonItem(
            title: "关闭",
            style: .plain,
            target: self,
            action: #selector(tappedClose)
        )
        navigationItem.rightBarButtonItem = UIBarButtonItem(
            image: UIImage(systemName: "arrow.clockwise"),
            style: .plain,
            target: self,
            action: #selector(tappedRefresh)
        )

        setupUI()
        renderCurrentState()
        startCountdownTimer()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        refreshDynamicLayerColors()
    }

    override func traitCollectionDidChange(_ previousTraitCollection: UITraitCollection?) {
        super.traitCollectionDidChange(previousTraitCollection)
        if traitCollection.hasDifferentColorAppearance(comparedTo: previousTraitCollection) {
            refreshDynamicLayerColors()
            renderCurrentState()
        }
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        updateExpiryCountdown()
        startCountdownTimer()
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        countdownTimer?.invalidate()
        countdownTimer = nil
    }

    private func configureNavigationAppearance() {
        let appearance = UINavigationBarAppearance()
        appearance.configureWithOpaqueBackground()
        appearance.backgroundColor = Palette.canvas
        appearance.shadowColor = Palette.border
        appearance.titleTextAttributes = [
            .foregroundColor: Palette.primaryText,
            .font: UIFont.systemFont(ofSize: 16, weight: .semibold),
        ]
        navigationItem.standardAppearance = appearance
        navigationItem.scrollEdgeAppearance = appearance
        navigationItem.compactAppearance = appearance
    }

    private func setupUI() {
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        scrollView.alwaysBounceVertical = true
        scrollView.showsVerticalScrollIndicator = false
        view.addSubview(scrollView)

        contentStack.axis = .vertical
        contentStack.spacing = 12
        contentStack.translatesAutoresizingMaskIntoConstraints = false
        scrollView.addSubview(contentStack)

        // 1. Segmented queue switcher (top, when multiple approvals exist)
        selectorControl.addTarget(self, action: #selector(selectorChanged), for: .valueChanged)
        selectorControl.translatesAutoresizingMaskIntoConstraints = false
        selectorContainer.backgroundColor = .clear
        selectorContainer.addSubview(selectorControl)
        NSLayoutConstraint.activate([
            selectorControl.topAnchor.constraint(equalTo: selectorContainer.topAnchor),
            selectorControl.bottomAnchor.constraint(equalTo: selectorContainer.bottomAnchor),
            selectorControl.leadingAnchor.constraint(equalTo: selectorContainer.leadingAnchor),
            selectorControl.trailingAnchor.constraint(equalTo: selectorContainer.trailingAnchor),
            selectorControl.heightAnchor.constraint(equalToConstant: 36),
        ])
        contentStack.addArrangedSubview(selectorContainer)

        // 2. Modern Native Banner Cards (Offline / U4 Self-Verified / Conflict)
        configureBanner(
            offlineBanner,
            stripeColor: Palette.accentAmber,
            headingColor: Palette.accentAmberText,
            backgroundColor: Palette.amberBannerBg,
            iconName: "wifi.slash",
            title: "离线只读模式",
            label: offlineLabel,
            textColor: Palette.accentAmberText,
            accessibilityId: "approval-offline-banner"
        )
        offlineLabel.text = "审批仅支持在线处理 · 当前离线或未连接工作区主机，批准与拒绝已禁用。"
        contentStack.addArrangedSubview(offlineBanner)

        configureBanner(
            selfVerifiedWarningBanner,
            stripeColor: Palette.accentAmber,
            headingColor: Palette.accentAmberText,
            backgroundColor: Palette.amberBannerBg,
            iconName: "exclamationmark.shield.fill",
            title: "单机自验降级 · SelfVerifiedSingleHost",
            label: selfVerifiedWarningLabel,
            textColor: Palette.primaryText,
            accessibilityId: "approval-u4-self-verified-banner"
        )
        selfVerifiedWarningLabel.text = "严禁无人值守合并/发布。批准前必须人工查看完整 Diff 与测试日志。"
        selfVerifiedWarningBanner.isHidden = true
        contentStack.addArrangedSubview(selfVerifiedWarningBanner)

        configureBanner(
            conflictBanner,
            stripeColor: Palette.accentRed,
            headingColor: Palette.accentRed,
            backgroundColor: Palette.redBannerBg,
            iconName: "exclamationmark.triangle.fill",
            title: "安全校验提示",
            label: conflictLabel,
            textColor: Palette.accentRed,
            accessibilityId: "approval-conflict-banner"
        )
        conflictBanner.isHidden = true
        contentStack.addArrangedSubview(conflictBanner)

        // 3. Structured Review Card (`detailCard`)
        detailCard.backgroundColor = Palette.card
        detailCard.layer.cornerRadius = 16
        detailCard.layer.borderWidth = 1.0
        detailCard.layer.shadowColor = UIColor.black.cgColor
        detailCard.layer.shadowOffset = CGSize(width: 0, height: 2)
        detailCard.layer.shadowRadius = 8

        // Top badge row: Status Pill (left) + Monospace Countdown Pill (right)
        statusPill.layer.cornerRadius = 12
        statusPill.layer.borderWidth = 1.0
        statusDot.layer.cornerRadius = 3.5
        statusDot.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            statusDot.widthAnchor.constraint(equalToConstant: 7),
            statusDot.heightAnchor.constraint(equalToConstant: 7),
        ])
        statusBadge.font = .systemFont(ofSize: 12, weight: .semibold)
        statusBadge.accessibilityIdentifier = "approval-status-label"

        let statusRow = UIStackView(arrangedSubviews: [statusDot, statusBadge])
        statusRow.axis = .horizontal
        statusRow.spacing = 6
        statusRow.alignment = .center
        statusRow.translatesAutoresizingMaskIntoConstraints = false
        statusPill.addSubview(statusRow)
        NSLayoutConstraint.activate([
            statusRow.topAnchor.constraint(equalTo: statusPill.topAnchor, constant: 5),
            statusRow.bottomAnchor.constraint(equalTo: statusPill.bottomAnchor, constant: -5),
            statusRow.leadingAnchor.constraint(equalTo: statusPill.leadingAnchor, constant: 10),
            statusRow.trailingAnchor.constraint(equalTo: statusPill.trailingAnchor, constant: -10),
        ])

        expiryPill.layer.cornerRadius = 12
        expiryPill.layer.borderWidth = 1.0
        let clockCfg = UIImage.SymbolConfiguration(pointSize: 11, weight: .semibold)
        expiryIcon.image = UIImage(systemName: "timer", withConfiguration: clockCfg)
        expiryIcon.contentMode = .scaleAspectFit
        expiryLabel.font = .monospacedDigitSystemFont(ofSize: 12, weight: .semibold)
        expiryLabel.setContentCompressionResistancePriority(.required, for: .horizontal)

        let expiryRow = UIStackView(arrangedSubviews: [expiryIcon, expiryLabel])
        expiryRow.axis = .horizontal
        expiryRow.spacing = 5
        expiryRow.alignment = .center
        expiryRow.translatesAutoresizingMaskIntoConstraints = false
        expiryPill.addSubview(expiryRow)
        NSLayoutConstraint.activate([
            expiryRow.topAnchor.constraint(equalTo: expiryPill.topAnchor, constant: 5),
            expiryRow.bottomAnchor.constraint(equalTo: expiryPill.bottomAnchor, constant: -5),
            expiryRow.leadingAnchor.constraint(equalTo: expiryPill.leadingAnchor, constant: 10),
            expiryRow.trailingAnchor.constraint(equalTo: expiryPill.trailingAnchor, constant: -10),
        ])

        let spacer = UIView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let headerRow = UIStackView(arrangedSubviews: [statusPill, spacer, expiryPill])
        headerRow.axis = .horizontal
        headerRow.spacing = 8
        headerRow.alignment = .center

        // Title & Summary
        titleLabel.font = .systemFont(ofSize: 19, weight: .bold)
        titleLabel.textColor = Palette.primaryText
        titleLabel.numberOfLines = 0
        titleLabel.accessibilityIdentifier = "approval-title-label"

        summaryLabel.font = .systemFont(ofSize: 14, weight: .regular)
        summaryLabel.textColor = Palette.secondaryText
        summaryLabel.numberOfLines = 0

        // Bound Security Metadata Code Box
        metaContainer.backgroundColor = Palette.codeSurface
        metaContainer.layer.cornerRadius = 12
        metaContainer.layer.borderWidth = 1.0

        let metaHeaderIcon = UIImageView(
            image: UIImage(
                systemName: "lock.doc",
                withConfiguration: UIImage.SymbolConfiguration(pointSize: 11.5, weight: .semibold)
            )
        )
        metaHeaderIcon.tintColor = Palette.secondaryText
        let metaHeaderLabel = UILabel()
        metaHeaderLabel.text = "安全绑定元数据"
        metaHeaderLabel.font = .systemFont(ofSize: 11.5, weight: .semibold)
        metaHeaderLabel.textColor = Palette.secondaryText

        toggleMetadataButton.addTarget(self, action: #selector(toggleMetadataExpansion), for: .touchUpInside)
        toggleMetadataButton.accessibilityIdentifier = "approval-toggle-metadata-button"
        toggleMetadataButton.setContentHuggingPriority(.required, for: .horizontal)
        toggleMetadataButton.setContentCompressionResistancePriority(.required, for: .horizontal)
        updateMetadataToggleButtonAppearance()

        let metaHeaderRow = UIStackView(arrangedSubviews: [metaHeaderIcon, metaHeaderLabel, UIView(), toggleMetadataButton])
        metaHeaderRow.axis = .horizontal
        metaHeaderRow.spacing = 5
        metaHeaderRow.alignment = .center

        metaLabel.font = .monospacedSystemFont(ofSize: 11.0, weight: .regular)
        metaLabel.textColor = Palette.secondaryText
        metaLabel.numberOfLines = 0
        metaLabel.lineBreakMode = .byCharWrapping

        let metaStack = UIStackView(arrangedSubviews: [metaHeaderRow, metaLabel])
        metaStack.axis = .vertical
        metaStack.spacing = 6
        embed(metaStack, in: metaContainer, inset: 12)

        // Embedded Diff / Payload Preview Box
        diffPreviewContainer.backgroundColor = Palette.codeSurface
        diffPreviewContainer.layer.cornerRadius = 12
        diffPreviewContainer.layer.borderWidth = 1.0
        diffPreviewContainer.clipsToBounds = true

        let diffIcon = UIImageView(
            image: UIImage(
                systemName: "chevron.left.forwardslash.chevron.right",
                withConfiguration: UIImage.SymbolConfiguration(pointSize: 11, weight: .semibold)
            )
        )
        diffIcon.tintColor = Palette.secondaryText
        diffPreviewHeaderLabel.text = "变更预览 · UNIFIED DIFF"
        diffPreviewHeaderLabel.font = .monospacedSystemFont(ofSize: 10.5, weight: .semibold)
        diffPreviewHeaderLabel.textColor = Palette.secondaryText

        let diffHeaderRow = UIStackView(arrangedSubviews: [diffIcon, diffPreviewHeaderLabel, UIView()])
        diffHeaderRow.axis = .horizontal
        diffHeaderRow.spacing = 6
        diffHeaderRow.alignment = .center
        diffHeaderRow.isLayoutMarginsRelativeArrangement = true
        diffHeaderRow.layoutMargins = UIEdgeInsets(top: 8, left: 12, bottom: 8, right: 12)

        diffPreviewDivider.backgroundColor = Palette.subtleBorder
        diffPreviewDivider.heightAnchor.constraint(equalToConstant: 0.5).isActive = true

        diffPreviewTextView.isEditable = false
        diffPreviewTextView.backgroundColor = .clear
        diffPreviewTextView.textContainerInset = UIEdgeInsets(top: 8, left: 10, bottom: 8, right: 10)
        diffPreviewTextView.showsHorizontalScrollIndicator = false
        diffPreviewTextView.heightAnchor.constraint(equalToConstant: 132).isActive = true

        let diffBoxStack = UIStackView(arrangedSubviews: [diffHeaderRow, diffPreviewDivider, diffPreviewTextView])
        diffBoxStack.axis = .vertical
        diffBoxStack.spacing = 0
        diffBoxStack.translatesAutoresizingMaskIntoConstraints = false
        diffPreviewContainer.addSubview(diffBoxStack)
        NSLayoutConstraint.activate([
            diffBoxStack.topAnchor.constraint(equalTo: diffPreviewContainer.topAnchor),
            diffBoxStack.bottomAnchor.constraint(equalTo: diffPreviewContainer.bottomAnchor),
            diffBoxStack.leadingAnchor.constraint(equalTo: diffPreviewContainer.leadingAnchor),
            diffBoxStack.trailingAnchor.constraint(equalTo: diffPreviewContainer.trailingAnchor),
        ])

        // Inspection Pill Buttons (44pt hit target)
        openFullDiffButton.addTarget(self, action: #selector(tappedOpenFullDiff), for: .touchUpInside)
        openFullDiffButton.accessibilityIdentifier = "approval-open-diff-button"
        openFullDiffButton.heightAnchor.constraint(equalToConstant: 44).isActive = true

        openTestLogButton.addTarget(self, action: #selector(tappedOpenTestLog), for: .touchUpInside)
        openTestLogButton.accessibilityIdentifier = "approval-open-test-log-button"
        openTestLogButton.heightAnchor.constraint(equalToConstant: 44).isActive = true
        openTestLogButton.isHidden = true

        inspectionBar.axis = .horizontal
        inspectionBar.distribution = .fillEqually
        inspectionBar.spacing = 10
        inspectionBar.addArrangedSubview(openFullDiffButton)
        inspectionBar.addArrangedSubview(openTestLogButton)

        let cardStack = UIStackView(arrangedSubviews: [
            headerRow,
            titleLabel,
            summaryLabel,
            metaContainer,
            diffPreviewContainer,
            inspectionBar,
        ])
        cardStack.axis = .vertical
        cardStack.spacing = 10
        cardStack.setCustomSpacing(5, after: titleLabel)
        embed(cardStack, in: detailCard, inset: 14)
        contentStack.addArrangedSubview(detailCard)

        // 4. Empty State Card
        emptyContainer.backgroundColor = Palette.card
        emptyContainer.layer.cornerRadius = 16
        emptyContainer.layer.borderWidth = 1.0
        emptyContainer.isHidden = true

        let emptyIcon = UIImageView(
            image: UIImage(
                systemName: "checkmark.seal",
                withConfiguration: UIImage.SymbolConfiguration(pointSize: 30, weight: .medium)
            )
        )
        emptyIcon.tintColor = Palette.secondaryText
        emptyLabel.text = "当前暂无待处理审批。"
        emptyLabel.font = .systemFont(ofSize: 15, weight: .medium)
        emptyLabel.textColor = Palette.secondaryText
        emptyLabel.textAlignment = .center

        let emptyStack = UIStackView(arrangedSubviews: [emptyIcon, emptyLabel])
        emptyStack.axis = .vertical
        emptyStack.spacing = 10
        emptyStack.alignment = .center
        embed(emptyStack, in: emptyContainer, inset: 28)
        contentStack.addArrangedSubview(emptyContainer)

        // 5. Fixed Bottom Action Bar
        actionBarContainer.backgroundColor = Palette.barSurface
        actionBarContainer.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(actionBarContainer)

        actionBarDivider.backgroundColor = Palette.border
        actionBarDivider.translatesAutoresizingMaskIntoConstraints = false
        actionBarContainer.addSubview(actionBarDivider)

        var denyCfg = UIButton.Configuration.filled()
        denyCfg.title = "拒绝"
        denyCfg.image = UIImage(
            systemName: "xmark.circle",
            withConfiguration: UIImage.SymbolConfiguration(pointSize: 15, weight: .semibold)
        )
        denyCfg.imagePadding = 6
        denyCfg.baseBackgroundColor = Palette.denyFill
        denyCfg.baseForegroundColor = Palette.accentRed
        denyCfg.background.cornerRadius = 14
        denyCfg.background.strokeWidth = 1.0
        denyCfg.background.strokeColor = Palette.denyBorder
        denyCfg.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = UIFont.systemFont(ofSize: 15.5, weight: .semibold)
            return out
        }
        denyButton.configuration = denyCfg
        denyButton.configurationUpdateHandler = { button in
            var cfg = button.configuration ?? UIButton.Configuration.filled()
            if button.isEnabled {
                cfg.baseBackgroundColor = Palette.denyFill
                cfg.baseForegroundColor = Palette.accentRed
                cfg.background.strokeColor = Palette.denyBorder
            } else {
                cfg.baseBackgroundColor = Palette.denyFill.withAlphaComponent(0.06)
                cfg.baseForegroundColor = Palette.accentRed.withAlphaComponent(0.45)
                cfg.background.strokeColor = Palette.denyBorder.withAlphaComponent(0.25)
            }
            button.configuration = cfg
        }
        denyButton.addTarget(self, action: #selector(tappedDeny), for: .touchUpInside)
        denyButton.accessibilityIdentifier = "approval-deny-button"

        var approveCfg = UIButton.Configuration.filled()
        approveCfg.title = "鉴权并批准"
        approveCfg.image = UIImage(
            systemName: "faceid",
            withConfiguration: UIImage.SymbolConfiguration(pointSize: 15.5, weight: .semibold)
        )
        approveCfg.imagePadding = 7
        approveCfg.baseBackgroundColor = Palette.approveFill
        approveCfg.baseForegroundColor = .white
        approveCfg.background.cornerRadius = 14
        approveCfg.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = UIFont.systemFont(ofSize: 15.5, weight: .semibold)
            return out
        }
        approveButton.configuration = approveCfg
        approveButton.configurationUpdateHandler = { button in
            var cfg = button.configuration ?? UIButton.Configuration.filled()
            if button.isEnabled {
                cfg.baseBackgroundColor = Palette.approveFill
                cfg.baseForegroundColor = .white
                cfg.background.strokeWidth = 0
            } else {
                cfg.baseBackgroundColor = Palette.approveFill.withAlphaComponent(0.22)
                cfg.baseForegroundColor = Palette.accentGreen.withAlphaComponent(0.85)
                cfg.background.strokeWidth = 1.0
                cfg.background.strokeColor = Palette.accentGreen.withAlphaComponent(0.30)
            }
            button.configuration = cfg
        }
        approveButton.addTarget(self, action: #selector(tappedApprove), for: .touchUpInside)
        approveButton.accessibilityIdentifier = "approval-approve-button"

        actionBar.axis = .horizontal
        actionBar.distribution = .fill
        actionBar.spacing = 12
        actionBar.addArrangedSubview(denyButton)
        actionBar.addArrangedSubview(approveButton)
        actionBar.translatesAutoresizingMaskIntoConstraints = false
        actionBarContainer.addSubview(actionBar)

        NSLayoutConstraint.activate([
            scrollView.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            scrollView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            scrollView.bottomAnchor.constraint(equalTo: actionBarContainer.topAnchor),

            contentStack.topAnchor.constraint(equalTo: scrollView.contentLayoutGuide.topAnchor, constant: 14),
            contentStack.bottomAnchor.constraint(equalTo: scrollView.contentLayoutGuide.bottomAnchor, constant: -20),
            contentStack.leadingAnchor.constraint(equalTo: scrollView.frameLayoutGuide.leadingAnchor, constant: 16),
            contentStack.trailingAnchor.constraint(equalTo: scrollView.frameLayoutGuide.trailingAnchor, constant: -16),

            actionBarContainer.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            actionBarContainer.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            actionBarContainer.bottomAnchor.constraint(equalTo: view.bottomAnchor),

            actionBarDivider.topAnchor.constraint(equalTo: actionBarContainer.topAnchor),
            actionBarDivider.leadingAnchor.constraint(equalTo: actionBarContainer.leadingAnchor),
            actionBarDivider.trailingAnchor.constraint(equalTo: actionBarContainer.trailingAnchor),
            actionBarDivider.heightAnchor.constraint(equalToConstant: 0.5),

            actionBar.topAnchor.constraint(equalTo: actionBarContainer.topAnchor, constant: 12),
            actionBar.leadingAnchor.constraint(equalTo: actionBarContainer.leadingAnchor, constant: 16),
            actionBar.trailingAnchor.constraint(equalTo: actionBarContainer.trailingAnchor, constant: -16),
            actionBar.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -12),
            actionBar.heightAnchor.constraint(equalToConstant: 50),

            denyButton.widthAnchor.constraint(equalTo: actionBar.widthAnchor, multiplier: 0.34),
        ])

        refreshDynamicLayerColors()
    }

    private func configureBanner(
        _ container: UIView,
        stripeColor: UIColor,
        headingColor: UIColor,
        backgroundColor: UIColor,
        iconName: String,
        title: String,
        label: UILabel,
        textColor: UIColor,
        accessibilityId: String
    ) {
        container.backgroundColor = backgroundColor
        container.layer.cornerRadius = 14
        container.layer.borderWidth = 1.0
        container.clipsToBounds = true
        container.accessibilityIdentifier = accessibilityId

        let accentStripe = UIView()
        accentStripe.backgroundColor = stripeColor
        accentStripe.layer.cornerRadius = 1.5
        accentStripe.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(accentStripe)

        let iconCfg = UIImage.SymbolConfiguration(pointSize: 15, weight: .semibold)
        let iconView = UIImageView(image: UIImage(systemName: iconName, withConfiguration: iconCfg))
        iconView.tintColor = headingColor
        iconView.contentMode = .scaleAspectFit
        iconView.setContentHuggingPriority(.required, for: .horizontal)
        iconView.setContentCompressionResistancePriority(.required, for: .horizontal)

        let heading = UILabel()
        heading.text = title
        heading.font = .systemFont(ofSize: 12.5, weight: .bold)
        heading.textColor = headingColor
        heading.numberOfLines = 1

        let headingRow = UIStackView(arrangedSubviews: [iconView, heading, UIView()])
        headingRow.axis = .horizontal
        headingRow.spacing = 6
        headingRow.alignment = .center

        label.font = .systemFont(ofSize: 12.5, weight: .medium)
        label.textColor = textColor
        label.numberOfLines = 0

        let textStack = UIStackView(arrangedSubviews: [headingRow, label])
        textStack.axis = .vertical
        textStack.spacing = 4
        textStack.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(textStack)

        NSLayoutConstraint.activate([
            accentStripe.topAnchor.constraint(equalTo: container.topAnchor, constant: 10),
            accentStripe.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -10),
            accentStripe.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 8),
            accentStripe.widthAnchor.constraint(equalToConstant: 3),

            textStack.topAnchor.constraint(equalTo: container.topAnchor, constant: 11),
            textStack.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -11),
            textStack.leadingAnchor.constraint(equalTo: accentStripe.trailingAnchor, constant: 10),
            textStack.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -12),
        ])
    }

    private func refreshDynamicLayerColors() {
        let tc = traitCollection
        detailCard.layer.borderColor = Palette.border.resolvedColor(with: tc).cgColor
        detailCard.layer.shadowOpacity = tc.userInterfaceStyle == .dark ? 0.0 : 0.04
        metaContainer.layer.borderColor = Palette.subtleBorder.resolvedColor(with: tc).cgColor
        diffPreviewContainer.layer.borderColor = Palette.subtleBorder.resolvedColor(with: tc).cgColor
        emptyContainer.layer.borderColor = Palette.border.resolvedColor(with: tc).cgColor
        offlineBanner.layer.borderColor = Palette.amberBannerBorder.resolvedColor(with: tc).cgColor
        selfVerifiedWarningBanner.layer.borderColor = Palette.amberBannerBorder.resolvedColor(with: tc).cgColor
        conflictBanner.layer.borderColor = Palette.redBannerBorder.resolvedColor(with: tc).cgColor
    }

    private func configureInspectionButton(
        _ button: UIButton,
        title: String,
        iconName: String,
        inspected: Bool
    ) {
        var cfg = UIButton.Configuration.tinted()
        cfg.title = title
        cfg.image = UIImage(
            systemName: inspected ? "checkmark.circle.fill" : iconName,
            withConfiguration: UIImage.SymbolConfiguration(pointSize: 13, weight: .semibold)
        )
        cfg.imagePadding = 6
        cfg.cornerStyle = .capsule
        cfg.buttonSize = .small
        let tint = inspected ? Palette.accentGreen : Palette.accentBlue
        cfg.baseForegroundColor = tint
        cfg.baseBackgroundColor = tint.withAlphaComponent(inspected ? 0.16 : 0.14)
        cfg.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = UIFont.systemFont(ofSize: 12.5, weight: .semibold)
            return out
        }
        button.configuration = cfg
    }

    private func invalidateInspection(forApprovalId approvalId: String) {
        inspectedDiffKeys = inspectedDiffKeys.filter { $0.approvalId != approvalId }
        inspectedTestLogKeys = inspectedTestLogKeys.filter { $0.approvalId != approvalId }
    }

    func hasInspectedFullDiff(for item: ApprovalItem) -> Bool {
        guard let key = item.inspectionKey else { return false }
        return inspectedDiffKeys.contains(key)
    }

    func hasInspectedFullTestLog(for item: ApprovalItem) -> Bool {
        guard let key = item.inspectionKey, let logSha = item.testLogObject, !logSha.isEmpty else {
            return false
        }
        return inspectedTestLogKeys.contains(key)
    }

    func hasCompletedSelfVerifiedInspection(for item: ApprovalItem) -> Bool {
        guard item.hasRequiredApprovalEvidence else { return false }
        guard item.requiresSelfVerifiedInspectionGate else { return true }
        return hasInspectedFullDiff(for: item) && hasInspectedFullTestLog(for: item)
    }

    func refreshFromCoordinatorState() {
        approvals = syncCoordinator.pendingApprovals
        if selectedIndex >= approvals.count {
            selectedIndex = max(0, approvals.count - 1)
        }
        renderCurrentState()
    }

    private func renderCurrentState() {
        let online = syncCoordinator.isOnline
        offlineBanner.isHidden = online

        selectorControl.removeAllSegments()
        if approvals.count > 1 {
            selectorContainer.isHidden = false
            for (idx, item) in approvals.enumerated() {
                selectorControl.insertSegment(withTitle: "#\(idx + 1) \(item.parsedStatus.displayLabel)", at: idx, animated: false)
            }
            selectorControl.selectedSegmentIndex = min(selectedIndex, approvals.count - 1)
        } else {
            selectorContainer.isHidden = true
        }

        guard let item = currentApproval else {
            detailCard.isHidden = true
            selfVerifiedWarningBanner.isHidden = true
            emptyContainer.isHidden = false
            approveButton.isEnabled = false
            denyButton.isEnabled = false
            return
        }

        detailCard.isHidden = false
        emptyContainer.isHidden = true
        selfVerifiedWarningBanner.isHidden = !item.requiresSelfVerifiedInspectionGate
        if item.requiresSelfVerifiedInspectionGate {
            let diffTag = hasInspectedFullDiff(for: item) ? "✓ 完整 Diff 已复核" : "○ 待加载完整 Diff"
            let logTag: String
            if let logSha = item.testLogObject, !logSha.isEmpty {
                logTag = hasInspectedFullTestLog(for: item) ? "✓ 完整测试日志已复核" : "○ 待加载完整测试日志"
            } else {
                logTag = "✗ 缺失测试日志对象（禁止批准）"
            }
            selfVerifiedWarningLabel.text = "禁止无人值守合并/发布，批准前须人工复核完整对象：\n\(diffTag)  ·  \(logTag)"
        }

        titleLabel.text = item.title
        let deciderSuffix = item.decidedBy.map { " · \($0)" } ?? ""
        statusBadge.text = "\(item.parsedStatus.displayLabel)\(deciderSuffix)"
        let statusTint: UIColor = {
            switch item.parsedStatus {
            case .pending: return Palette.accentBlue
            case .approved: return Palette.accentGreen
            case .denied: return Palette.accentRed
            case .expired, .unknown: return Palette.secondaryText
            }
        }()
        statusBadge.textColor = statusTint
        statusDot.backgroundColor = statusTint
        statusPill.backgroundColor = statusTint.withAlphaComponent(0.12)
        statusPill.layer.borderColor = statusTint.withAlphaComponent(0.28).resolvedColor(with: traitCollection).cgColor

        let sendGenDisplay = item.sendGen.map(String.init) ?? "-"
        let sessionDisplay = item.boundSessionId ?? "（缺失绑定会话）"
        let isExternal = item.effectKind == .externalRemote
        let metadataText: String
        if isMetadataExpanded {
            let fullDiffObj = item.diffObjectSha256 ?? "（缺失独立 Diff 对象）"
            let fullTestLog = item.testLogObject ?? "（无）"
            let fullBinding = """
            approval_id: \(item.approvalId)
            session_id:  \(sessionDisplay)
            action_id:   \(item.actionId)
            task_id:     \(item.taskId)
            effect_kind: \(item.effectKind.rawValue)
            policy_gen:  \(item.policyGeneration) | send_gen: \(sendGenDisplay)
            params_digest:
            \(item.paramsDigestHex)
            """
            let fullEvidence = """
            verification_trust: \(item.parsedVerificationTrust.displayLabel)
            diff_complete: \(item.diffComplete)
            diff_object_sha256:
            \(fullDiffObj)
            test_log_object:
            \(fullTestLog)
            """
            metadataText = isExternal ? fullBinding : fullBinding + "\n" + fullEvidence
        } else {
            let diffObjDisplay = item.diffObjectSha256.map { Self.abbreviateDigest($0) } ?? "（缺失独立 Diff 对象）"
            let testLogDisplay = item.testLogObject.map { Self.abbreviateDigest($0) } ?? "（无）"
            let paramsDisplay = Self.abbreviateDigest(item.paramsDigestHex)
            let binding = """
            approval:   \(item.approvalId) · task \(item.taskId)
            session:    \(sessionDisplay) · action \(item.actionId)
            policy_gen: \(item.policyGeneration) · send_gen \(sendGenDisplay) · \(item.effectKind.rawValue)
            params_sha: \(paramsDisplay)
            """
            let publishEvidence = """
            diff_sha:   \(diffObjDisplay) (complete=\(item.diffComplete))
            test_log:   \(testLogDisplay)
            """
            metadataText = isExternal ? binding : binding + "\n" + publishEvidence
        }
        updateMetadataToggleButtonAppearance()
        let metaParagraph = NSMutableParagraphStyle()
        metaParagraph.lineSpacing = isMetadataExpanded ? 3.0 : 2.5
        metaParagraph.lineBreakMode = .byCharWrapping
        metaLabel.attributedText = NSAttributedString(
            string: metadataText,
            attributes: [
                .font: UIFont.monospacedSystemFont(ofSize: 11.0, weight: .regular),
                .foregroundColor: Palette.secondaryText,
                .paragraphStyle: metaParagraph,
            ]
        )

        let summaryParagraph = NSMutableParagraphStyle()
        summaryParagraph.lineSpacing = 3.0
        summaryLabel.attributedText = NSAttributedString(
            string: item.summary,
            attributes: [
                .font: UIFont.systemFont(ofSize: 14, weight: .regular),
                .foregroundColor: Palette.secondaryText,
                .paragraphStyle: summaryParagraph,
            ]
        )

        if isExternal {
            diffPreviewHeaderLabel.text = "外部请求参数 · JSON PAYLOAD"
            let jsonParagraph = NSMutableParagraphStyle()
            jsonParagraph.lineSpacing = 3.5
            diffPreviewTextView.attributedText = NSAttributedString(
                string: item.externalRequestJSON ?? "（缺失外部请求参数）",
                attributes: [
                    .font: UIFont.monospacedSystemFont(ofSize: 12.5, weight: .regular),
                    .foregroundColor: Palette.primaryText,
                    .paragraphStyle: jsonParagraph,
                ]
            )
        } else {
            diffPreviewHeaderLabel.text = "变更预览 · UNIFIED DIFF"
            let (formattedDiff, _) = DiffViewerViewController.formatUnifiedDiff(
                item.diffPreview.isEmpty ? "（无差异预览）" : item.diffPreview
            )
            diffPreviewTextView.attributedText = formattedDiff
        }

        inspectionBar.isHidden = isExternal
        let hasBoundSession = item.boundSessionId != nil
        let diffInspected = hasInspectedFullDiff(for: item)
        let logInspected = hasInspectedFullTestLog(for: item)
        configureInspectionButton(
            openFullDiffButton,
            title: diffInspected ? "已复核完整 Diff" : "查看完整 Diff",
            iconName: "doc.text.magnifyingglass",
            inspected: diffInspected
        )
        configureInspectionButton(
            openTestLogButton,
            title: logInspected ? "已复核测试日志" : "查看测试日志",
            iconName: "terminal",
            inspected: logInspected
        )

        openFullDiffButton.isEnabled = !isExternal && hasBoundSession && item.diffComplete && (item.diffObjectSha256?.isEmpty == false)
        openTestLogButton.isHidden = isExternal || (item.testLogObject?.isEmpty != false)
        openTestLogButton.isEnabled = hasBoundSession && !openTestLogButton.isHidden
        updateExpiryCountdown()

        let nowMs = nowMsProvider()
        let baseCanDecide = online && !isSubmitting && hasBoundSession && !item.parsedStatus.isTerminal && item.remainingSeconds(nowMs: nowMs) > 0
        let canApprove = baseCanDecide && hasCompletedSelfVerifiedInspection(for: item)
        approveButton.isEnabled = canApprove
        denyButton.isEnabled = baseCanDecide
        approveButton.setNeedsUpdateConfiguration()
        denyButton.setNeedsUpdateConfiguration()
    }

    private static func abbreviateDigest(_ digest: String) -> String {
        guard digest.count > 24 else { return digest }
        return "\(digest.prefix(14))…\(digest.suffix(8))"
    }

    private func startCountdownTimer() {
        countdownTimer?.invalidate()
        countdownTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.updateExpiryCountdown()
            }
        }
    }

    private func updateExpiryCountdown() {
        guard let item = currentApproval else { return }
        let rem = item.remainingSeconds(nowMs: nowMsProvider())
        let tint: UIColor
        if item.parsedStatus.isTerminal {
            expiryLabel.text = "已终态 · \(item.parsedStatus.displayLabel)"
            tint = Palette.secondaryText
        } else if rem <= 0 {
            expiryLabel.text = "已过期 00:00"
            tint = Palette.accentRed
            approveButton.isEnabled = false
            denyButton.isEnabled = false
            approveButton.setNeedsUpdateConfiguration()
            denyButton.setNeedsUpdateConfiguration()
        } else {
            let mins = rem / 60
            let secs = rem % 60
            expiryLabel.text = String(format: "%02d:%02d", mins, secs)
            tint = rem < 30 ? Palette.accentRed : Palette.accentAmberText
        }
        expiryLabel.textColor = tint
        expiryIcon.tintColor = tint
        expiryPill.backgroundColor = tint.withAlphaComponent(0.11)
        expiryPill.layer.borderColor = tint.withAlphaComponent(0.28).resolvedColor(with: traitCollection).cgColor
    }

    private func updateMetadataToggleButtonAppearance() {
        var cfg = UIButton.Configuration.plain()
        cfg.title = isMetadataExpanded ? "收起摘要" : "展开完整摘要"
        cfg.image = UIImage(
            systemName: isMetadataExpanded ? "chevron.up" : "chevron.down",
            withConfiguration: UIImage.SymbolConfiguration(pointSize: 10, weight: .bold)
        )
        cfg.imagePlacement = .trailing
        cfg.imagePadding = 4
        cfg.contentInsets = NSDirectionalEdgeInsets(top: 4, leading: 6, bottom: 4, trailing: 2)
        cfg.baseForegroundColor = Palette.accentBlue
        cfg.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = UIFont.systemFont(ofSize: 11.5, weight: .semibold)
            return out
        }
        toggleMetadataButton.configuration = cfg
    }

    @objc func toggleMetadataExpansion() {
        isMetadataExpanded.toggle()
        renderCurrentState()
    }

    // MARK: - Decision Execution

    @MainActor
    @discardableResult
    func performDecision(_ verdict: ApprovalVerdict) async -> Result<ApprovalItem, SyncTransportError> {
        guard let item = currentApproval else {
            return .failure(.invalid(message: "当前无选中的审批项"))
        }

        // 1. Strict online enforcement (ADR §6.2, §6.3)
        guard syncCoordinator.isOnline else {
            let err = SyncTransportError.onlineOnly
            lastErrorMessage = err.localizedDescription
            renderCurrentState()
            return .failure(err)
        }

        // 2. Prevent duplicate submit on already terminal or expired approval
        let preAuthNowMs = nowMsProvider()
        if item.parsedStatus.isTerminal || item.remainingSeconds(nowMs: preAuthNowMs) <= 0 {
            let err = SyncTransportError.invalid(message: "该审批已结束或已过期，不可重复提交")
            lastErrorMessage = err.localizedDescription
            renderCurrentState()
            return .failure(err)
        }

        // 2a. Fail-closed bound `session_id` check BEFORE auth or submission (Astra P0 #1 — NEVER substitute activeSession!)
        guard let boundSessionId = item.boundSessionId else {
            let err = SyncTransportError.invalid(
                message: "审批记录缺失绑定的 session_id，拒绝鉴权与提交（禁止使用当前会话兜底）。"
            )
            lastErrorMessage = err.localizedDescription
            showBannerMessage(err.localizedDescription)
            renderCurrentState()
            return .failure(err)
        }

        // 2b. Fail-closed publish evidence & U4 SelfVerifiedSingleHost inspection gate before approving (Astra P0 #1, P0 #2)
        if verdict == .approve && item.effectKind == .externalRemote {
            guard item.hasRequiredApprovalEvidence else {
                let err = SyncTransportError.invalid(message: "缺失外部请求参数、参数摘要或策略代次，禁止批准。")
                lastErrorMessage = err.localizedDescription
                showBannerMessage(err.localizedDescription)
                renderCurrentState()
                return .failure(err)
            }
        } else if verdict == .approve {
            if !item.diffComplete {
                let err = SyncTransportError.invalid(message: "候选差异 Diff 不完整（diff_complete=false），禁止批准。")
                lastErrorMessage = err.localizedDescription
                showBannerMessage(err.localizedDescription)
                renderCurrentState()
                return .failure(err)
            }
            guard let diffSha = item.diffObjectSha256, !diffSha.isEmpty else {
                let err = SyncTransportError.invalid(message: "缺失独立的 diff_object_sha256 证据对象，禁止批准。")
                lastErrorMessage = err.localizedDescription
                showBannerMessage(err.localizedDescription)
                renderCurrentState()
                return .failure(err)
            }
            guard item.hasRequiredPublishEvidence else {
                let err = SyncTransportError.invalid(message: "缺失必填的 test_log_object 证据对象，禁止批准。")
                lastErrorMessage = err.localizedDescription
                showBannerMessage(err.localizedDescription)
                renderCurrentState()
                return .failure(err)
            }
            if !hasCompletedSelfVerifiedInspection(for: item) {
                let err = SyncTransportError.invalid(
                    message: "单机自验降级（SelfVerifiedSingleHost）审批须先加载并展示完整的验证 Diff 与测试日志后才可批准。"
                )
                lastErrorMessage = err.localizedDescription
                showBannerMessage(err.localizedDescription)
                renderCurrentState()
                return .failure(err)
            }
        }

        // 3. Capture immutable binding snapshot BEFORE invoking `LAContext` (ADR-002 §2.5 #3)
        let capturedBinding = item.bindingSnapshot
        let capturedTrust = item.verificationTrust
        let capturedDiffComplete = item.diffComplete
        let capturedTestLog = item.testLogObject

        // 4. Mandatory local device owner authentication (Gate 2 P0-9: NEVER degrade to alert confirm!)
        let actionText = verdict == .approve ? "批准" : "拒绝"
        let authOutcome = await authenticator.authenticate(
            reason: "确认\(actionText)敏感操作：\(item.title)（session:\(boundSessionId), action:\(item.actionId)）",
            presentingFrom: self
        )
        switch authOutcome {
        case .authenticated:
            break
        case .cancelled:
            let err = SyncTransportError.authCancelled
            lastErrorMessage = err.localizedDescription
            showBannerMessage(err.localizedDescription)
            return .failure(err)
        case .unavailable(let reason):
            let err = SyncTransportError.authUnavailable(message: reason)
            lastErrorMessage = err.localizedDescription
            showBannerMessage(reason)
            return .failure(err)
        }

        // 5. Post-`LAContext` Re-Verification (ADR-002 §2.5 #3):
        //    Re-fetch live approval snapshot and verify ALL binding fields are unchanged AND not expired
        //    BEFORE issuing `Decide`!
        isSubmitting = true
        lastReverificationFailureMessage = nil
        renderCurrentState()
        defer {
            isSubmitting = false
            renderCurrentState()
        }

        let liveApprovals: [ApprovalItem]
        do {
            // Astra P0 #3: Strictly online-only authoritative refresh directly from Home (ZERO silent cache fallback!).
            liveApprovals = try await syncCoordinator.refreshApprovalsOnlineOnly()
            approvals = liveApprovals
        } catch {
            let mapped = LiveFfiErrorMapper.map(error, defaultSession: boundSessionId)
            lastErrorMessage = mapped.localizedDescription
            lastReverificationFailureMessage = "鉴权后在线复核实时审批状态失败（拒绝使用本地缓存），已中止提交：\(mapped.localizedDescription)"
            showBannerMessage(lastReverificationFailureMessage!)
            return .failure(mapped)
        }

        guard let liveItem = liveApprovals.first(where: { $0.approvalId == capturedBinding.approvalId }) else {
            let msg = "鉴权期间审批单 \(capturedBinding.approvalId) 已不存在或被替换，已中止提交，请重新核对。"
            lastErrorMessage = msg
            lastReverificationFailureMessage = msg
            invalidateInspection(forApprovalId: capturedBinding.approvalId)
            showBannerMessage(msg)
            return .failure(.invalid(message: msg))
        }

        if let liveIdx = liveApprovals.firstIndex(where: { $0.approvalId == liveItem.approvalId }) {
            selectedIndex = liveIdx
        }

        if liveItem.parsedStatus.isTerminal {
            let msg = "鉴权期间该审批已变更状态为「\(liveItem.parsedStatus.displayLabel)」，已中止提交，请重新核对。"
            lastErrorMessage = msg
            lastReverificationFailureMessage = msg
            showBannerMessage(msg)
            return .failure(.versionConflict(
                currentRev: liveItem.policyGeneration,
                message: msg,
                decidedBy: liveItem.decidedBy,
                currentStatus: liveItem.parsedStatus.displayLabel
            ))
        }

        let postAuthNowMs = nowMsProvider()
        if liveItem.expiresAtMs <= postAuthNowMs || capturedBinding.expiresAtMs <= postAuthNowMs {
            let msg = "鉴权期间该审批已过期（expires_at_ms=\(liveItem.expiresAtMs)），已中止提交，请重新核对。"
            lastErrorMessage = msg
            lastReverificationFailureMessage = msg
            showBannerMessage(msg)
            return .failure(.invalid(message: msg))
        }

        let bindingMatches = (liveItem.boundSessionId == boundSessionId)
            && (liveItem.bindingSnapshot == capturedBinding)
            && (liveItem.verificationTrust == capturedTrust)
            && (liveItem.diffComplete == capturedDiffComplete)
            && (liveItem.testLogObject == capturedTestLog)
        guard bindingMatches else {
            let msg = "鉴权期间审批绑定字段（会话、策略代次、差异摘要、参数摘要或有效期）已发生变更，已中止提交，请重新审阅 Diff 与参数后再操作。"
            lastErrorMessage = msg
            lastReverificationFailureMessage = msg
            invalidateInspection(forApprovalId: capturedBinding.approvalId)
            showBannerMessage(msg)
            return .failure(.invalid(message: msg))
        }

        if verdict == .approve && !hasCompletedSelfVerifiedInspection(for: liveItem) {
            let msg = "鉴权后复核发现必要审批证据缺失或复核状态已失效，已中止提交。"
            lastErrorMessage = msg
            lastReverificationFailureMessage = msg
            showBannerMessage(msg)
            return .failure(.invalid(message: msg))
        }

        do {
            let updated = try await syncCoordinator.decideApproval(liveItem, verdict: verdict)
            lastCompletedApproval = updated
            lastConflictMessage = nil
            lastErrorMessage = nil
            lastReverificationFailureMessage = nil
            conflictBanner.isHidden = true
            approvals = syncCoordinator.pendingApprovals
            if let idx = approvals.firstIndex(where: { $0.approvalId == updated.approvalId }) {
                selectedIndex = idx
            }
            return .success(updated)
        } catch {
            let mapped = LiveFfiErrorMapper.map(error, defaultSession: liveItem.sessionId)
            lastErrorMessage = mapped.localizedDescription
            switch mapped {
            case .versionConflict(let rev, let msg, let decidedBy, let status):
                approvals = syncCoordinator.pendingApprovals
                let refreshedItem = approvals.first(where: { $0.approvalId == liveItem.approvalId })
                let winner = decidedBy ?? refreshedItem?.decidedBy ?? "其他设备"
                let finalStatus = status ?? refreshedItem?.parsedStatus.displayLabel ?? "已处理"
                let bannerText = "该审批已被其他设备处理（结果：\(finalStatus)，处理方：\(winner)，rev \(rev)）。已自动刷新最新状态，未重复提交。"
                lastConflictMessage = bannerText.isEmpty ? msg : bannerText
                showBannerMessage(lastConflictMessage ?? msg)
            case .permissionDenied(let msg):
                // P0-3: Show clear permission denied message without affecting device credentials or local data.
                showBannerMessage("权限不足：\(msg)（本机凭据与本地会话完好）")
            default:
                showBannerMessage(mapped.localizedDescription)
            }
            return .failure(mapped)
        }
    }

    private func showBannerMessage(_ message: String) {
        conflictLabel.text = message
        conflictBanner.isHidden = false
    }

    @objc private func tappedClose() {
        dismiss(animated: true)
    }

    @objc private func tappedRefresh() {
        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                self.approvals = try await self.syncCoordinator.refreshApprovals()
                self.renderCurrentState()
            } catch {
                self.lastErrorMessage = LiveFfiErrorMapper.map(error).localizedDescription
                self.renderCurrentState()
            }
        }
    }

    @objc private func selectorChanged() {
        selectedIndex = selectorControl.selectedSegmentIndex
        isMetadataExpanded = false
        conflictBanner.isHidden = true
        renderCurrentState()
    }

    @objc private func tappedApprove() {
        Task { @MainActor [weak self] in
            _ = await self?.performDecision(.approve)
        }
    }

    @objc private func tappedDeny() {
        Task { @MainActor [weak self] in
            _ = await self?.performDecision(.deny)
        }
    }

    /// Loads and visibly displays the verified full Diff object for `currentApproval` (Astra P0 #1, P0 #2).
    /// - Requires non-blank bound `session_id` (NEVER substitutes `syncCoordinator.activeSession`).
    /// - Requires a live presented `UINavigationController` + `UIWindow` so offscreen/unpresented/dismissed
    ///   viewers NEVER credit U4 human inspection.
    /// - Performs ONE single verified load (`autoLoadOnViewDidLoad: false`).
    @MainActor
    @discardableResult
    func inspectFullDiff() async -> DiffFetchState {
        guard let item = currentApproval else {
            return .failed(message: "当前无选中的审批项")
        }
        guard let targetSession = item.boundSessionId else {
            let msg = "审批记录缺失绑定的 session_id，无法执行完整 Diff 复核（禁止使用当前会话兜底）。"
            showBannerMessage(msg)
            renderCurrentState()
            return .failed(message: msg)
        }
        guard item.diffComplete else {
            let msg = "候选差异 Diff 不完整（diff_complete=false），无法通过完整 Diff 复核。"
            showBannerMessage(msg)
            return .failed(message: msg)
        }
        guard let diffSha = item.diffObjectSha256, !diffSha.isEmpty, let key = item.inspectionKey else {
            let msg = "该审批缺失独立的 diff_object_sha256 对象，无法完成完整 Diff 复核。"
            showBannerMessage(msg)
            return .failed(message: msg)
        }
        guard let nav = navigationController, isViewLoaded, view.window != nil, !isBeingDismissed, !isMovingFromParent else {
            let msg = "审批界面未在可见窗口中展示，无法记入完整 Diff 人工复核。"
            showBannerMessage(msg)
            return .failed(message: msg)
        }

        let expectedGen = syncCoordinator.currentGeneration(for: targetSession)
        lastOpenedDiffObjectSha256 = diffSha
        lastOpenedDiffSessionId = targetSession

        let viewer = DiffViewerViewController(
            title: "审批差异 · \(item.actionId)",
            objectSha256: diffSha,
            initialDiffText: nil,
            session: targetSession,
            expectedGeneration: expectedGen,
            autoLoadOnViewDidLoad: false,
            syncCoordinator: syncCoordinator
        )
        nav.pushViewController(viewer, animated: false)
        nav.view.layoutIfNeeded()
        viewer.loadViewIfNeeded()
        let state = await viewer.loadDiff()

        switch state {
        case .loaded(let content, _) where !content.isEmpty && viewer.renderedPlainText == content:
            guard viewer.isVisiblyPresented else {
                showBannerMessage("完整 Diff 视图未在可见窗口中展示或已被关闭，未通过复核。")
                return .failed(message: "Diff 视图不可见，未通过复核")
            }
            if currentApproval?.inspectionKey == key {
                inspectedDiffKeys.insert(key)
                renderCurrentState()
            }
        case .loaded:
            showBannerMessage("完整 Diff 对象为空或渲染不一致，未通过复核。")
        case .notCachedOffline:
            showBannerMessage("完整 Diff 对象暂不可用（离线未缓存），未通过复核。")
        case .failed(let message):
            showBannerMessage("完整 Diff 对象加载失败：\(message)")
        }
        return state
    }

    /// Loads and visibly displays the verified full Test Log object for `currentApproval` (Astra P0 #1, P0 #2).
    /// Requires non-blank bound `session_id`, live visible window presentation, and single verified load.
    @MainActor
    @discardableResult
    func inspectFullTestLog() async -> DiffFetchState {
        guard let item = currentApproval else {
            return .failed(message: "当前无选中的审批项")
        }
        guard let targetSession = item.boundSessionId else {
            let msg = "审批记录缺失绑定的 session_id，无法执行测试日志复核（禁止使用当前会话兜底）。"
            showBannerMessage(msg)
            renderCurrentState()
            return .failed(message: msg)
        }
        guard let logSha = item.testLogObject, !logSha.isEmpty, let key = item.inspectionKey else {
            let msg = "该审批缺失独立的 test_log_object 对象，无法完成测试日志复核。"
            showBannerMessage(msg)
            return .failed(message: msg)
        }
        guard let nav = navigationController, isViewLoaded, view.window != nil, !isBeingDismissed, !isMovingFromParent else {
            let msg = "审批界面未在可见窗口中展示，无法记入完整测试日志人工复核。"
            showBannerMessage(msg)
            return .failed(message: msg)
        }

        let expectedGen = syncCoordinator.currentGeneration(for: targetSession)
        lastOpenedTestLogObjectSha256 = logSha

        let viewer = DiffViewerViewController(
            title: "测试日志 · \(item.actionId)",
            objectSha256: logSha,
            initialDiffText: nil,
            session: targetSession,
            expectedGeneration: expectedGen,
            autoLoadOnViewDidLoad: false,
            syncCoordinator: syncCoordinator
        )
        nav.pushViewController(viewer, animated: false)
        nav.view.layoutIfNeeded()
        viewer.loadViewIfNeeded()
        let state = await viewer.loadDiff()

        switch state {
        case .loaded(let content, _) where !content.isEmpty && viewer.renderedPlainText == content:
            guard viewer.isVisiblyPresented else {
                showBannerMessage("完整测试日志视图未在可见窗口中展示或已被关闭，未通过复核。")
                return .failed(message: "测试日志视图不可见，未通过复核")
            }
            if currentApproval?.inspectionKey == key {
                inspectedTestLogKeys.insert(key)
                renderCurrentState()
            }
        case .loaded:
            showBannerMessage("完整测试日志对象为空或渲染不一致，未通过复核。")
        case .notCachedOffline:
            showBannerMessage("完整测试日志对象暂不可用（离线未缓存），未通过复核。")
        case .failed(let message):
            showBannerMessage("完整测试日志对象加载失败：\(message)")
        }
        return state
    }

    @objc func tappedOpenFullDiff() {
        Task { @MainActor [weak self] in
            _ = await self?.inspectFullDiff()
        }
    }

    @objc func tappedOpenTestLog() {
        Task { @MainActor [weak self] in
            _ = await self?.inspectFullTestLog()
        }
    }

    private func embed(_ child: UIView, in container: UIView, inset: CGFloat) {
        child.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(child)
        NSLayoutConstraint.activate([
            child.topAnchor.constraint(equalTo: container.topAnchor, constant: inset),
            child.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -inset),
            child.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: inset),
            child.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -inset),
        ])
    }
}
