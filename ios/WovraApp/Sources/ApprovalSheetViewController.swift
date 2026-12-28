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

    private let selectorControl = UISegmentedControl()
    private let detailCard = UIView()
    private let titleLabel = UILabel()
    private let statusBadge = UILabel()
    private let metaLabel = UILabel()
    private let expiryLabel = UILabel()
    private let summaryLabel = UILabel()
    private let diffPreviewTextView = UITextView()
    private let inspectionBar = UIStackView()
    private let openFullDiffButton = UIButton(type: .system)
    private let openTestLogButton = UIButton(type: .system)

    private let actionBar = UIStackView()
    private let denyButton = UIButton(type: .system)
    private let approveButton = UIButton(type: .system)
    private let emptyLabel = UILabel()

    private var approvals: [ApprovalItem]
    private var selectedIndex: Int = 0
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
        view.backgroundColor = .systemGroupedBackground

        navigationItem.leftBarButtonItem = UIBarButtonItem(
            title: "关闭",
            style: .plain,
            target: self,
            action: #selector(tappedClose)
        )
        navigationItem.rightBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .refresh,
            target: self,
            action: #selector(tappedRefresh)
        )

        setupUI()
        renderCurrentState()
        startCountdownTimer()
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        countdownTimer?.invalidate()
        countdownTimer = nil
    }

    private func setupUI() {
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(scrollView)

        contentStack.axis = .vertical
        contentStack.spacing = 12
        contentStack.translatesAutoresizingMaskIntoConstraints = false
        scrollView.addSubview(contentStack)

        offlineBanner.backgroundColor = UIColor.systemOrange.withAlphaComponent(0.16)
        offlineBanner.layer.cornerRadius = 10
        offlineBanner.layer.borderWidth = 1
        offlineBanner.layer.borderColor = UIColor.systemOrange.withAlphaComponent(0.6).cgColor
        offlineBanner.accessibilityIdentifier = "approval-offline-banner"

        offlineLabel.text = "审批仅支持在线处理 · 当前离线或未连接工作区主机，批准与拒绝已禁用。"
        offlineLabel.font = .systemFont(ofSize: 13, weight: .semibold)
        offlineLabel.textColor = .systemOrange
        offlineLabel.numberOfLines = 0
        embed(offlineLabel, in: offlineBanner, inset: 12)
        contentStack.addArrangedSubview(offlineBanner)

        selfVerifiedWarningBanner.backgroundColor = UIColor.systemYellow.withAlphaComponent(0.18)
        selfVerifiedWarningBanner.layer.cornerRadius = 10
        selfVerifiedWarningBanner.layer.borderWidth = 1.2
        selfVerifiedWarningBanner.layer.borderColor = UIColor.systemOrange.cgColor
        selfVerifiedWarningBanner.isHidden = true
        selfVerifiedWarningBanner.accessibilityIdentifier = "approval-u4-self-verified-banner"

        selfVerifiedWarningLabel.text = "⚠️ 单机自验降级（SelfVerifiedSingleHost）· 严禁无人值守合并/发布。批准前必须人工查看完整 Diff 与测试日志。"
        selfVerifiedWarningLabel.font = .systemFont(ofSize: 13, weight: .bold)
        selfVerifiedWarningLabel.textColor = .systemOrange
        selfVerifiedWarningLabel.numberOfLines = 0
        embed(selfVerifiedWarningLabel, in: selfVerifiedWarningBanner, inset: 12)
        contentStack.addArrangedSubview(selfVerifiedWarningBanner)

        conflictBanner.backgroundColor = UIColor.systemRed.withAlphaComponent(0.12)
        conflictBanner.layer.cornerRadius = 10
        conflictBanner.layer.borderWidth = 1
        conflictBanner.layer.borderColor = UIColor.systemRed.withAlphaComponent(0.5).cgColor
        conflictBanner.isHidden = true
        conflictBanner.accessibilityIdentifier = "approval-conflict-banner"

        conflictLabel.font = .systemFont(ofSize: 13, weight: .semibold)
        conflictLabel.textColor = .systemRed
        conflictLabel.numberOfLines = 0
        embed(conflictLabel, in: conflictBanner, inset: 12)
        contentStack.addArrangedSubview(conflictBanner)

        selectorControl.addTarget(self, action: #selector(selectorChanged), for: .valueChanged)
        contentStack.addArrangedSubview(selectorControl)

        detailCard.backgroundColor = .secondarySystemGroupedBackground
        detailCard.layer.cornerRadius = 12
        detailCard.layer.borderWidth = 0.5
        detailCard.layer.borderColor = UIColor.separator.cgColor

        titleLabel.font = .systemFont(ofSize: 17, weight: .bold)
        titleLabel.numberOfLines = 0
        titleLabel.accessibilityIdentifier = "approval-title-label"

        statusBadge.font = .monospacedSystemFont(ofSize: 12, weight: .semibold)
        statusBadge.textColor = .systemBlue
        statusBadge.accessibilityIdentifier = "approval-status-label"

        metaLabel.font = .monospacedSystemFont(ofSize: 11.5, weight: .regular)
        metaLabel.textColor = .secondaryLabel
        metaLabel.numberOfLines = 0

        expiryLabel.font = .monospacedSystemFont(ofSize: 12, weight: .semibold)
        expiryLabel.textColor = .systemOrange

        summaryLabel.font = .preferredFont(forTextStyle: .callout)
        summaryLabel.numberOfLines = 0

        diffPreviewTextView.isEditable = false
        diffPreviewTextView.backgroundColor = .systemBackground
        diffPreviewTextView.layer.cornerRadius = 8
        diffPreviewTextView.layer.borderWidth = 0.5
        diffPreviewTextView.layer.borderColor = UIColor.separator.cgColor
        diffPreviewTextView.heightAnchor.constraint(equalToConstant: 180).isActive = true

        var fullDiffCfg = UIButton.Configuration.tinted()
        fullDiffCfg.title = "全屏查看差异 Diff"
        fullDiffCfg.buttonSize = .small
        openFullDiffButton.configuration = fullDiffCfg
        openFullDiffButton.addTarget(self, action: #selector(tappedOpenFullDiff), for: .touchUpInside)
        openFullDiffButton.accessibilityIdentifier = "approval-open-diff-button"

        var testLogCfg = UIButton.Configuration.tinted()
        testLogCfg.title = "查看测试日志"
        testLogCfg.buttonSize = .small
        openTestLogButton.configuration = testLogCfg
        openTestLogButton.addTarget(self, action: #selector(tappedOpenTestLog), for: .touchUpInside)
        openTestLogButton.accessibilityIdentifier = "approval-open-test-log-button"
        openTestLogButton.isHidden = true

        inspectionBar.axis = .horizontal
        inspectionBar.distribution = .fillEqually
        inspectionBar.spacing = 8
        inspectionBar.addArrangedSubview(openFullDiffButton)
        inspectionBar.addArrangedSubview(openTestLogButton)

        let cardStack = UIStackView(arrangedSubviews: [
            titleLabel,
            statusBadge,
            metaLabel,
            expiryLabel,
            summaryLabel,
            diffPreviewTextView,
            inspectionBar,
        ])
        cardStack.axis = .vertical
        cardStack.spacing = 8
        embed(cardStack, in: detailCard, inset: 14)
        contentStack.addArrangedSubview(detailCard)

        emptyLabel.text = "当前暂无待处理审批。"
        emptyLabel.font = .systemFont(ofSize: 15)
        emptyLabel.textColor = .secondaryLabel
        emptyLabel.textAlignment = .center
        emptyLabel.isHidden = true
        contentStack.addArrangedSubview(emptyLabel)

        var denyCfg = UIButton.Configuration.filled()
        denyCfg.title = "拒绝"
        denyCfg.baseBackgroundColor = .systemRed
        denyCfg.cornerStyle = .large
        denyButton.configuration = denyCfg
        denyButton.addTarget(self, action: #selector(tappedDeny), for: .touchUpInside)
        denyButton.accessibilityIdentifier = "approval-deny-button"

        var approveCfg = UIButton.Configuration.filled()
        approveCfg.title = "鉴权并批准"
        approveCfg.baseBackgroundColor = .systemGreen
        approveCfg.cornerStyle = .large
        approveButton.configuration = approveCfg
        approveButton.addTarget(self, action: #selector(tappedApprove), for: .touchUpInside)
        approveButton.accessibilityIdentifier = "approval-approve-button"

        actionBar.axis = .horizontal
        actionBar.distribution = .fillEqually
        actionBar.spacing = 12
        actionBar.addArrangedSubview(denyButton)
        actionBar.addArrangedSubview(approveButton)
        actionBar.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(actionBar)

        NSLayoutConstraint.activate([
            scrollView.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            scrollView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            scrollView.bottomAnchor.constraint(equalTo: actionBar.topAnchor, constant: -10),

            contentStack.topAnchor.constraint(equalTo: scrollView.contentLayoutGuide.topAnchor, constant: 12),
            contentStack.bottomAnchor.constraint(equalTo: scrollView.contentLayoutGuide.bottomAnchor, constant: -16),
            contentStack.leadingAnchor.constraint(equalTo: scrollView.frameLayoutGuide.leadingAnchor, constant: 16),
            contentStack.trailingAnchor.constraint(equalTo: scrollView.frameLayoutGuide.trailingAnchor, constant: -16),

            actionBar.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 16),
            actionBar.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -16),
            actionBar.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -12),
            actionBar.heightAnchor.constraint(equalToConstant: 48),
        ])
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
            selectorControl.isHidden = false
            for (idx, item) in approvals.enumerated() {
                selectorControl.insertSegment(withTitle: "#\(idx + 1) \(item.parsedStatus.displayLabel)", at: idx, animated: false)
            }
            selectorControl.selectedSegmentIndex = min(selectedIndex, approvals.count - 1)
        } else {
            selectorControl.isHidden = true
        }

        guard let item = currentApproval else {
            detailCard.isHidden = true
            selfVerifiedWarningBanner.isHidden = true
            emptyLabel.isHidden = false
            approveButton.isEnabled = false
            denyButton.isEnabled = false
            return
        }

        detailCard.isHidden = false
        emptyLabel.isHidden = true
        selfVerifiedWarningBanner.isHidden = !item.requiresSelfVerifiedInspectionGate
        if item.requiresSelfVerifiedInspectionGate {
            let diffTag = hasInspectedFullDiff(for: item) ? "✓ 完整 Diff 已复核" : "○ 待加载完整 Diff"
            let logTag: String
            if let logSha = item.testLogObject, !logSha.isEmpty {
                logTag = hasInspectedFullTestLog(for: item) ? " · ✓ 完整测试日志已复核" : " · ○ 待加载完整测试日志"
            } else {
                logTag = " · ✗ 缺失测试日志对象（禁止批准）"
            }
            selfVerifiedWarningLabel.text = "⚠️ 单机自验降级（SelfVerifiedSingleHost）· 禁止无人值守发布，批准前须人工复核完整对象（\(diffTag)\(logTag)）。"
        }

        titleLabel.text = item.title
        let deciderSuffix = item.decidedBy.map { " · 处理方: \($0)" } ?? ""
        statusBadge.text = "状态：\(item.parsedStatus.displayLabel)\(deciderSuffix)"
        statusBadge.textColor = {
            switch item.parsedStatus {
            case .pending: return .systemBlue
            case .approved: return .systemGreen
            case .denied: return .systemRed
            case .expired, .unknown: return .secondaryLabel
            }
        }()

        let diffObjDisplay = item.diffObjectSha256 ?? "（缺失独立 Diff 对象）"
        let testLogDisplay = item.testLogObject ?? "（无）"
        let sendGenDisplay = item.sendGen.map(String.init) ?? "-"
        let sessionDisplay = item.boundSessionId ?? "（缺失绑定会话）"
        let binding = """
        approval_id: \(item.approvalId)
        session_id: \(sessionDisplay) | action_id: \(item.actionId) | task_id: \(item.taskId)
        effect_kind: \(item.effectKind.rawValue) | params_digest: \(item.paramsDigestHex)
        policy_generation: \(item.policyGeneration) | send_gen: \(sendGenDisplay)
        """
        let publishEvidence = """
        verification_trust: \(item.parsedVerificationTrust.displayLabel)
        diff_object_sha256: \(diffObjDisplay) (complete=\(item.diffComplete))
        test_log_object: \(testLogDisplay)
        """
        let isExternal = item.effectKind == .externalRemote
        metaLabel.text = isExternal ? binding : binding + "\n" + publishEvidence
        summaryLabel.text = item.summary

        if isExternal {
            diffPreviewTextView.attributedText = NSAttributedString(
                string: item.externalRequestJSON ?? "（缺失外部请求参数）",
                attributes: [.font: UIFont.monospacedSystemFont(ofSize: 13, weight: .regular), .foregroundColor: UIColor.label]
            )
        } else {
            let (formattedDiff, _) = DiffViewerViewController.formatUnifiedDiff(
                item.diffPreview.isEmpty ? "（无差异预览）" : item.diffPreview
            )
            diffPreviewTextView.attributedText = formattedDiff
        }
        inspectionBar.isHidden = isExternal
        let hasBoundSession = item.boundSessionId != nil
        openFullDiffButton.isEnabled = !isExternal && hasBoundSession && item.diffComplete && (item.diffObjectSha256?.isEmpty == false)
        openTestLogButton.isHidden = isExternal || (item.testLogObject?.isEmpty != false)
        openTestLogButton.isEnabled = hasBoundSession && !openTestLogButton.isHidden
        updateExpiryCountdown()

        let nowMs = nowMsProvider()
        let baseCanDecide = online && !isSubmitting && hasBoundSession && !item.parsedStatus.isTerminal && item.remainingSeconds(nowMs: nowMs) > 0
        let canApprove = baseCanDecide && hasCompletedSelfVerifiedInspection(for: item)
        approveButton.isEnabled = canApprove
        denyButton.isEnabled = baseCanDecide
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
        if item.parsedStatus.isTerminal {
            expiryLabel.text = "审批已终态（\(item.parsedStatus.displayLabel)），不可重复提交"
            expiryLabel.textColor = .secondaryLabel
        } else if rem <= 0 {
            expiryLabel.text = "审批已过期（0s），不可再提交"
            expiryLabel.textColor = .systemRed
            approveButton.isEnabled = false
            denyButton.isEnabled = false
        } else {
            let mins = rem / 60
            let secs = rem % 60
            expiryLabel.text = String(format: "到期倒计时：%02d:%02d", mins, secs)
            expiryLabel.textColor = rem < 30 ? .systemRed : .systemOrange
        }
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
