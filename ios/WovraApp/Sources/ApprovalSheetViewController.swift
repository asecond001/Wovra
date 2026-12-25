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
    private let openFullDiffButton = UIButton(type: .system)

    private let actionBar = UIStackView()
    private let denyButton = UIButton(type: .system)
    private let approveButton = UIButton(type: .system)
    private let emptyLabel = UILabel()

    private var approvals: [ApprovalItem]
    private var selectedIndex: Int = 0
    private var countdownTimer: Timer?
    private var isSubmitting = false

    private(set) var lastConflictMessage: String?
    private(set) var lastErrorMessage: String?
    private(set) var lastCompletedApproval: ApprovalItem?

    var isOfflineBannerVisible: Bool { !offlineBanner.isHidden }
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

        let cardStack = UIStackView(arrangedSubviews: [
            titleLabel,
            statusBadge,
            metaLabel,
            expiryLabel,
            summaryLabel,
            diffPreviewTextView,
            openFullDiffButton,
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
            emptyLabel.isHidden = false
            approveButton.isEnabled = false
            denyButton.isEnabled = false
            return
        }

        detailCard.isHidden = false
        emptyLabel.isHidden = true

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

        metaLabel.text = """
        approval_id: \(item.approvalId)
        action_id: \(item.actionId) | task_id: \(item.taskId)
        policy_generation: \(item.policyGeneration)
        params_digest: \(item.paramsDigestHex)
        """
        summaryLabel.text = item.summary

        let (formattedDiff, _) = DiffViewerViewController.formatUnifiedDiff(
            item.diffPreview.isEmpty ? "（无差异预览）" : item.diffPreview
        )
        diffPreviewTextView.attributedText = formattedDiff
        updateExpiryCountdown()

        let canDecide = online && !isSubmitting && !item.parsedStatus.isTerminal && item.remainingSeconds() > 0
        approveButton.isEnabled = canDecide
        denyButton.isEnabled = canDecide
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
        let rem = item.remainingSeconds()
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
        if item.parsedStatus.isTerminal || item.remainingSeconds() <= 0 {
            let err = SyncTransportError.invalid(message: "该审批已结束，不可重复提交")
            lastErrorMessage = err.localizedDescription
            renderCurrentState()
            return .failure(err)
        }

        // 3. Mandatory local device owner authentication (Gate 2 P0-9: NEVER degrade to alert confirm!)
        let actionText = verdict == .approve ? "批准" : "拒绝"
        let authOutcome = await authenticator.authenticate(
            reason: "确认\(actionText)敏感操作：\(item.title)（action:\(item.actionId)）",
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

        isSubmitting = true
        renderCurrentState()
        defer {
            isSubmitting = false
            renderCurrentState()
        }

        do {
            let updated = try await syncCoordinator.decideApproval(item, verdict: verdict)
            lastCompletedApproval = updated
            lastConflictMessage = nil
            lastErrorMessage = nil
            conflictBanner.isHidden = true
            approvals = syncCoordinator.pendingApprovals
            if let idx = approvals.firstIndex(where: { $0.approvalId == updated.approvalId }) {
                selectedIndex = idx
            }
            return .success(updated)
        } catch {
            let mapped = LiveFfiErrorMapper.map(error, defaultSession: syncCoordinator.activeSession)
            lastErrorMessage = mapped.localizedDescription
            switch mapped {
            case .versionConflict(let rev, let msg, let decidedBy, let status):
                approvals = syncCoordinator.pendingApprovals
                let refreshedItem = approvals.first(where: { $0.approvalId == item.approvalId })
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

    @objc private func tappedOpenFullDiff() {
        guard let item = currentApproval else { return }
        let viewer = DiffViewerViewController(
            title: "审批差异 · \(item.actionId)",
            objectSha256: item.paramsDigestHex,
            initialDiffText: item.diffPreview.isEmpty ? nil : item.diffPreview,
            session: syncCoordinator.activeSession,
            expectedGeneration: syncCoordinator.currentGeneration(for: syncCoordinator.activeSession),
            syncCoordinator: syncCoordinator
        )
        navigationController?.pushViewController(viewer, animated: true)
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
