import UIKit
import PhotosUI
import UniformTypeIdentifiers

/// Per-session composer state with a unified serial operation queue shared by BOTH
/// draft saves AND send/followUp, plus `consumedEditRevision` & `sendingEditRevision`
/// so already-sent text is NEVER written back as a draft (Gate 2 R3 P0-3, P0-5).
struct SessionComposerState {
    var draftText: String = ""
    var draftVersion: UInt64 = 0
    var localEditRevision: UInt64 = 0
    var persistedEditRevision: UInt64 = 0
    /// Highest `localEditRevision` already consumed by a committed send/followUp.
    var consumedEditRevision: UInt64 = 0
    /// Highest `localEditRevision` currently in-flight inside `submitComposerText()`.
    var sendingEditRevision: UInt64 = 0
    var debounceTask: Task<Void, Never>?
    /// Unified per-session serial queue for draft saves AND sends (R3 P0-5).
    var serialOperationTail: Task<Void, Never>?
    var pendingIntentCommandId: String?
    var pendingIntentTaskId: String?

    var hasUnsavedEdits: Bool {
        localEditRevision > max(persistedEditRevision, max(consumedEditRevision, sendingEditRevision))
    }
}

/// Main iOS UIKit timeline screen backed by `WovraReplicaHandle` via UniFFI (M0)
/// and `SyncCoordinator` for M2 / Gate 2 Round 2:
/// - P0-1: Identity generation freeze & full reset before re-pairing
/// - P0-2: Full-lifecycle real-time offline grant expiry lockout
/// - P0-3: Authentic empty authorized sessions state & re-grant recovery
/// - P0-4: Zero-writeback foreground clearing on session revocation
/// - P0-6: Per-session serial draft flush on switch/background + real transactional draftVersion
/// - P1-3: Confirmed task cancel via `cancelTask(taskId:expectedRev:...)` + task refresh on BlocksChanged
final class TimelineViewController: UIViewController {
    let service: ReplicaService
    let syncCoordinator: SyncCoordinator
    let workbenchService: WorkbenchService
    let launchMode: ReplicaLaunchMode
    private let heightCache = BlockHeightCache()

    private let metricsPanel = MetricsPanelView()
    private let syncBanner = UIView()
    private let syncStatusHalo = UIView()
    private let syncStatusDot = UIView()
    private let syncBannerLabel = UILabel()
    private let syncPendingBadge = UILabel()
    private let collectionView: UICollectionView
    private let refreshControl = UIRefreshControl()

    // Navigation title capsule
    private let navTitleButton = UIButton(type: .system)
    private let navSessionLabel = UILabel()
    private let navChevronIcon = UIImageView()
    private let navStatusDot = UIView()
    private let navStatusLabel = UILabel()
    private let approvalPillButton = UIButton(type: .system)

    // Production auth gate / empty authorized sessions overlay (P0-1, R2 P0-2, R2 P0-3)
    private let authGateView = UIView()
    private let authGateScrollView = UIScrollView()
    private let authGateContentContainer = UIView()
    private let authGateCard = UIView()
    private let authGateIconContainer = UIView()
    private let authGateIconView = UIImageView()
    private let authGateEyebrowLabel = UILabel()
    private let authGateTitleLabel = UILabel()
    private let authGateDetailLabel = UILabel()
    private let authGatePrimaryButton = UIButton(type: .system)

    // Confirmed formal tasks bar (P1-5, R2 P1-3)
    private let confirmedTasksBar = UIScrollView()
    private let confirmedTasksStack = UIStackView()
    private var confirmedTasksBarHeightConstraint: NSLayoutConstraint?

    private let composerBar = UIView()
    private let composerStatusStack = UIStackView()
    private let stagedAttachmentsScrollView = UIScrollView()
    private let stagedAttachmentsStack = UIStackView()
    private var stagedAttachmentsHeightConstraint: NSLayoutConstraint?
    private let composerCapsule = UIView()
    private let attachButton = AccessibleTouchButton(type: .system)
    private let composerPlaceholderLabel = UILabel()
    private let statusLabel = UILabel()
    private let modelSwitcherButton = AccessibleTouchButton(type: .system)
    private let modeBadge = AccessibleTouchButton(type: .system)
    let inputViewField = UITextView()
    private let sendButton = AccessibleTouchButton(type: .system)

    // Viewport-adaptive compact-height constraints (portrait vs landscape protection)
    private var portraitTopBarConstraints: [NSLayoutConstraint] = []
    private var compactTopBarConstraints: [NSLayoutConstraint] = []
    private var composerStatusTopConstraint: NSLayoutConstraint?
    private var composerCapsuleTopConstraint: NSLayoutConstraint?
    private var composerCapsuleBottomConstraint: NSLayoutConstraint?
    private var inputViewHeightConstraint: NSLayoutConstraint?
    private var lastCompactVerticalLayout: Bool?
    private weak var presentedMetricsSheet: MetricsSheetViewController?

    private enum ComposerStatusTone {
        case normal
        case accent
        case warning
        case error
    }
    private var currentStatusTone: ComposerStatusTone = .normal
    private var hasNonEmptyComposerText: Bool {
        !(inputViewField.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || !stagedAttachments.isEmpty
    }

    private var revokedOverlayView: RevokedLockoutView?
    private var approvalBarButton: UIBarButtonItem?
    private var sessionBarButton: UIBarButtonItem?
    private var gitBarButton: UIBarButtonItem?
    private var currentSyncState: SyncConnectionState = .offline(reason: nil)

    private(set) var activeProject: V2Project?
    private(set) var activeV2Session: V2Session?
    private(set) var stagedAttachments: [V2Attachment] = []
    private var uploadingAttachmentCount: Int = 0
    private var activeUploadTasks: [UUID: Task<Void, Never>] = [:]
    private var pendingPickerContext: (identityGeneration: UInt64, viewGeneration: UInt64, session: String)?
    private var attachmentsByTurnId: [String: [V2Attachment]] = [:]
    private var hasPresentedStartupProjectChooser = false

    private(set) var currentSession: String = ReplicaService.defaultSession
    private(set) var viewGeneration: UInt64 = 1
    private(set) var startupAuthState: StartupAuthorizationState?

    private(set) var blocks: [FfiBlock] = []
    private(set) var gaps: [FfiOrdRange] = []
    private(set) var bubbles: [FfiPendingBubble] = []
    private(set) var confirmedTasks: [SessionTaskRef] = []
    private(set) var items: [TimelineItem] = []

    private var composerStates: [String: SessionComposerState] = [:]
    private var revokedSessionsGuard: Set<String> = []
    private var isFrozenForIdentityChange = false

    /// Test hook: optional delay inserted before a CAS conflict retry so XCTest can
    /// deterministically inject revocation mid-retry (R3 P0-3).
    var simulatedCasConflictRetryDelayNs: UInt64 = 0
    private(set) var abortedDraftCasRetriesOnRevocation: Int = 0

    /// Exposed for automated XCTest verification of M2 / Gate 2 R2/R3 invariants.
    private(set) var lastDiskFullAlertMessage: String?
    private(set) var lastPermissionDeniedBanner: String?
    private(set) var lastCancelStatusMessage: String?
    private(set) var droppedStaleCallbackCount: Int = 0
    var isRevokedLockoutVisible: Bool { revokedOverlayView != nil }
    var isAuthGateVisible: Bool { !authGateView.isHidden }
    var authGateTitleText: String { authGateTitleLabel.text ?? "" }
    var syncBannerText: String { syncBannerLabel.text ?? "" }
    var isConfirmedTasksBarVisible: Bool { !confirmedTasksBar.isHidden }
    var activeFollowUpTargetTask: String? { followUpTargetTask }

    private var hasMoreAbove = true
    private var isLoadingPage = false
    private var followUpTargetTask: String?
    private var followUpExpectedRev: UInt64?

    init(
        service: ReplicaService? = nil,
        syncCoordinator: SyncCoordinator? = nil,
        launchMode: ReplicaLaunchMode? = nil
    ) {
        let resolvedService = service ?? ReplicaService()
        let resolvedCoordinator = syncCoordinator ?? SyncCoordinator(replicaService: resolvedService)
        self.service = resolvedService
        self.syncCoordinator = resolvedCoordinator
        self.workbenchService = WorkbenchService(transport: resolvedCoordinator.transport)
        if let explicitMode = launchMode {
            self.launchMode = explicitMode
        } else if service != nil && ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil {
            self.launchMode = .benchmarkSample
        } else {
            self.launchMode = ReplicaLaunchMode.defaultForProcess
        }

        let layout = UICollectionViewFlowLayout()
        layout.scrollDirection = .vertical
        layout.minimumLineSpacing = 0
        layout.sectionInset = UIEdgeInsets(top: 6, left: 0, bottom: 10, right: 0)
        self.collectionView = UICollectionView(frame: .zero, collectionViewLayout: layout)
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "Wovra"
        view.backgroundColor = WovraTheme.canvas
        if let navBar = navigationController?.navigationBar {
            SceneDelegate.configureNavigationBarAppearance(navBar)
        }

        setupNavigationBar()
        setupUI()
        updateNavTitle()
        updateAdaptiveBordersAndShadows()
        registerForTraitChanges([UITraitUserInterfaceStyle.self, UITraitVerticalSizeClass.self]) { (self: TimelineViewController, _) in
            self.updateAdaptiveBordersAndShadows()
            self.updateViewportAdaptiveLayout()
            if let navBar = self.navigationController?.navigationBar {
                SceneDelegate.configureNavigationBarAppearance(navBar)
            }
        }
        bindSyncCoordinator()
        MetricsTracker.shared.onUpdate = { [weak self] in
            self?.metricsPanel.refresh()
        }
        bootstrap()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        updateViewportAdaptiveLayout()
    }

    override func viewWillTransition(to size: CGSize, with coordinator: UIViewControllerTransitionCoordinator) {
        super.viewWillTransition(to: size, with: coordinator)
        updateViewportAdaptiveLayout(for: size)
        coordinator.animate(alongsideTransition: { _ in
            self.view.layoutIfNeeded()
        })
    }

    func setMetricsPanelExpanded(_ expanded: Bool) {
        updateViewportAdaptiveLayout()
        metricsPanel.setExpanded(expanded)
    }

    var isMetricsPanelExpanded: Bool { metricsPanel.isExpanded }

    func handleSceneWillEnterForeground() {
        Task { @MainActor [weak self] in
            await self?.syncCoordinator.handleSceneWillEnterForeground()
        }
    }

    func handleSceneDidBecomeActive() {
        syncCoordinator.handleSceneDidBecomeActive()
    }

    func handleSceneDidEnterBackground(onQuiesceComplete: (() -> Void)? = nil) {
        // R2 P0-6 & Astra P1 #7: Immediately flush any unsaved draft edits, then serialize
        // pre-quiesce drain + Rust quiesce under ONE shared background deadline on SyncCoordinator!
        flushUnsavedDraftImmediately(for: currentSession)
        syncCoordinator.handleSceneDidEnterBackground(
            preQuiesceDrain: { [weak self] in
                await self?.waitForAllPendingDraftSaves()
            },
            onComplete: onQuiesceComplete
        )
    }

    private func setupNavigationBar() {
        let symbolCfg = UIImage.SymbolConfiguration(pointSize: 15, weight: .medium)

        let sessionBtn = UIBarButtonItem(
            image: UIImage(systemName: "sidebar.left", withConfiguration: symbolCfg),
            style: .plain,
            target: self,
            action: #selector(tappedSwitchSession)
        )
        sessionBtn.accessibilityLabel = "项目与对话"
        sessionBtn.accessibilityIdentifier = "nav-session-button"
        sessionBarButton = sessionBtn
        navigationItem.leftBarButtonItem = sessionBtn

        // Clean two-line interactive project/conversation switcher title
        navTitleButton.addTarget(self, action: #selector(tappedSwitchSession), for: .touchUpInside)
        navTitleButton.accessibilityLabel = "切换项目或对话"

        navSessionLabel.font = .systemFont(ofSize: 15, weight: .semibold)
        navSessionLabel.textColor = .label
        navSessionLabel.lineBreakMode = .byTruncatingMiddle
        navSessionLabel.isUserInteractionEnabled = false

        let chevronCfg = UIImage.SymbolConfiguration(pointSize: 10, weight: .semibold)
        navChevronIcon.image = UIImage(systemName: "chevron.down", withConfiguration: chevronCfg)
        navChevronIcon.tintColor = .tertiaryLabel
        navChevronIcon.contentMode = .scaleAspectFit
        navChevronIcon.isUserInteractionEnabled = false

        let topTitleRow = UIStackView(arrangedSubviews: [navSessionLabel, navChevronIcon])
        topTitleRow.axis = .horizontal
        topTitleRow.alignment = .center
        topTitleRow.spacing = 4
        topTitleRow.isUserInteractionEnabled = false

        navStatusDot.layer.cornerRadius = 3
        navStatusDot.backgroundColor = WovraTheme.amber
        navStatusDot.isUserInteractionEnabled = false
        navStatusDot.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            navStatusDot.widthAnchor.constraint(equalToConstant: 6),
            navStatusDot.heightAnchor.constraint(equalToConstant: 6),
        ])

        navStatusLabel.font = .systemFont(ofSize: 11, weight: .medium)
        navStatusLabel.textColor = .secondaryLabel
        navStatusLabel.isUserInteractionEnabled = false

        let bottomStatusRow = UIStackView(arrangedSubviews: [navStatusDot, navStatusLabel])
        bottomStatusRow.axis = .horizontal
        bottomStatusRow.alignment = .center
        bottomStatusRow.spacing = 4
        bottomStatusRow.isUserInteractionEnabled = false

        let titleStack = UIStackView(arrangedSubviews: [topTitleRow, bottomStatusRow])
        titleStack.axis = .vertical
        titleStack.alignment = .center
        titleStack.spacing = 1
        titleStack.isUserInteractionEnabled = false
        titleStack.translatesAutoresizingMaskIntoConstraints = false

        navTitleButton.addSubview(titleStack)
        NSLayoutConstraint.activate([
            titleStack.topAnchor.constraint(equalTo: navTitleButton.topAnchor, constant: 2),
            titleStack.bottomAnchor.constraint(equalTo: navTitleButton.bottomAnchor, constant: -2),
            titleStack.leadingAnchor.constraint(equalTo: navTitleButton.leadingAnchor, constant: 8),
            titleStack.trailingAnchor.constraint(equalTo: navTitleButton.trailingAnchor, constant: -8),
        ])
        navigationItem.titleView = navTitleButton

        let pairBtn = UIBarButtonItem(
            image: UIImage(systemName: "qrcode.viewfinder", withConfiguration: symbolCfg),
            style: .plain,
            target: self,
            action: #selector(tappedPairing)
        )
        pairBtn.accessibilityLabel = "配对"
        pairBtn.accessibilityIdentifier = "nav-pairing-button"

        approvalPillButton.addTarget(self, action: #selector(tappedApprovals), for: .touchUpInside)
        approvalPillButton.accessibilityIdentifier = "nav-approvals-button"
        updateApprovalBadge(pendingCount: 0)
        let approvalBtn = UIBarButtonItem(customView: approvalPillButton)
        approvalBtn.title = "审批"
        approvalBtn.accessibilityIdentifier = "nav-approvals-button"
        approvalBarButton = approvalBtn

        let diffBtn = UIBarButtonItem(
            image: UIImage(systemName: "doc.text.magnifyingglass", withConfiguration: symbolCfg),
            style: .plain,
            target: self,
            action: #selector(tappedQuickDiff)
        )
        diffBtn.accessibilityLabel = "变更"
        diffBtn.accessibilityIdentifier = "nav-diff-button"

        let gitBtn = UIBarButtonItem(
            image: UIImage(systemName: "arrow.triangle.branch", withConfiguration: symbolCfg),
            style: .plain,
            target: self,
            action: #selector(tappedGitGithub)
        )
        gitBtn.accessibilityLabel = "Git 与工作树"
        gitBtn.accessibilityIdentifier = "nav-git-button"
        gitBarButton = gitBtn

        navigationItem.rightBarButtonItems = [pairBtn, approvalBtn, gitBtn, diffBtn]
    }

    private func updateApprovalBadge(pendingCount: Int) {
        var cfg = UIButton.Configuration.plain()
        cfg.cornerStyle = .capsule
        let imgCfg = UIImage.SymbolConfiguration(pointSize: 13.5, weight: .medium)
        cfg.image = UIImage(systemName: "checkmark.shield", withConfiguration: imgCfg)
        if pendingCount > 0 {
            cfg.baseForegroundColor = WovraTheme.amber
            cfg.background.backgroundColor = WovraTheme.amber.withAlphaComponent(0.15)
            cfg.imagePadding = 3
            cfg.contentInsets = NSDirectionalEdgeInsets(top: 4, leading: 7, bottom: 4, trailing: 7)
            cfg.attributedTitle = AttributedString(
                "\(pendingCount)",
                attributes: AttributeContainer([.font: UIFont.monospacedDigitSystemFont(ofSize: 12, weight: .bold)])
            )
            approvalBarButton?.title = "审批(\(pendingCount))"
            approvalPillButton.accessibilityLabel = "审批(\(pendingCount))"
        } else {
            cfg.baseForegroundColor = .label
            cfg.background.backgroundColor = .clear
            cfg.contentInsets = NSDirectionalEdgeInsets(top: 4, leading: 5, bottom: 4, trailing: 5)
            cfg.attributedTitle = nil
            approvalBarButton?.title = "审批"
            approvalPillButton.accessibilityLabel = "审批"
        }
        approvalPillButton.configuration = cfg
    }

    private func updateNavTitle() {
        let conversationTitle: String
        if let v2Sess = activeV2Session, !v2Sess.title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            conversationTitle = v2Sess.title
        } else {
            conversationTitle = currentSession == ReplicaService.defaultSession ? "新对话" : currentSession
        }
        title = conversationTitle
        navSessionLabel.text = conversationTitle

        let branchBadge: String? = {
            if let br = activeV2Session?.branchName, !br.isEmpty {
                return activeV2Session?.isWorktreeBound == true ? "工作树 · \(br)" : br
            }
            if let br = activeProject?.defaultBranch, !br.isEmpty {
                return br
            }
            return nil
        }()

        switch currentSyncState {
        case .online:
            navStatusDot.backgroundColor = WovraTheme.online
            if let proj = activeProject {
                navStatusLabel.text = [proj.name, branchBadge].compactMap { $0 }.joined(separator: " · ")
            } else {
                navStatusLabel.text = branchBadge ?? "已连接"
            }
        case .connecting:
            navStatusDot.backgroundColor = WovraTheme.accent
            navStatusLabel.text = "连接中"
        case .offline:
            navStatusDot.backgroundColor = WovraTheme.amber
            navStatusLabel.text = activeProject.map { "\($0.name) · 离线" } ?? "离线"
        case .unpaired:
            navStatusDot.backgroundColor = .tertiaryLabel
            navStatusLabel.text = "未配对"
        case .revoked:
            navStatusDot.backgroundColor = WovraTheme.danger
            navStatusLabel.text = "已撤权"
        }
        navTitleButton.sizeToFit()
        updateModelSwitcherTitle()
    }

    private func updateModelSwitcherTitle() {
        var cfg = UIButton.Configuration.tinted()
        cfg.cornerStyle = .capsule
        cfg.buttonSize = .mini
        cfg.baseForegroundColor = WovraTheme.accent
        cfg.baseBackgroundColor = WovraTheme.accent
        cfg.image = UIImage(
            systemName: "sparkles",
            withConfiguration: UIImage.SymbolConfiguration(pointSize: 10, weight: .semibold)
        )
        cfg.imagePadding = 4
        cfg.contentInsets = NSDirectionalEdgeInsets(top: 4, leading: 9, bottom: 4, trailing: 9)

        let labelText: String
        if let v2 = activeV2Session {
            let modelName = v2.model ?? v2.harness
            if let eff = v2.effort, !eff.isEmpty {
                labelText = "\(modelName) · \(WorkbenchLogic.effortDisplayLabel(eff))"
            } else {
                labelText = modelName
            }
        } else {
            labelText = "模型"
        }
        cfg.attributedTitle = AttributedString(
            labelText,
            attributes: AttributeContainer([.font: UIFont.systemFont(ofSize: 11, weight: .semibold)])
        )
        modelSwitcherButton.configuration = cfg
        modelSwitcherButton.isHidden = !syncCoordinator.isOnline || !workbenchService.isWorkbenchSupported
    }

    private func setupUI() {
        // Slim T3/Lody status capsule bar
        syncBanner.backgroundColor = WovraTheme.amber.withAlphaComponent(0.10)
        syncBanner.layer.cornerRadius = 15
        syncBanner.layer.cornerCurve = .continuous
        syncBanner.layer.borderWidth = 0.5
        syncBanner.translatesAutoresizingMaskIntoConstraints = false
        syncBanner.accessibilityIdentifier = "sync-status-banner"

        syncStatusHalo.backgroundColor = WovraTheme.amber.withAlphaComponent(0.22)
        syncStatusHalo.layer.cornerRadius = 6.5
        syncStatusHalo.translatesAutoresizingMaskIntoConstraints = false

        syncStatusDot.backgroundColor = WovraTheme.amber
        syncStatusDot.layer.cornerRadius = 3.5
        syncStatusDot.translatesAutoresizingMaskIntoConstraints = false

        syncBannerLabel.font = .systemFont(ofSize: 11.5, weight: .medium)
        syncBannerLabel.textColor = WovraTheme.amber
        syncBannerLabel.lineBreakMode = .byTruncatingTail
        syncBannerLabel.text = "离线 · 上次同步 从未同步 · 待发 0 条"
        syncBannerLabel.translatesAutoresizingMaskIntoConstraints = false
        syncBannerLabel.accessibilityIdentifier = "sync-status-banner-label"

        syncPendingBadge.font = .monospacedDigitSystemFont(ofSize: 10.5, weight: .semibold)
        syncPendingBadge.textColor = WovraTheme.pending
        syncPendingBadge.backgroundColor = WovraTheme.pending.withAlphaComponent(0.14)
        syncPendingBadge.textAlignment = .center
        syncPendingBadge.layer.cornerRadius = 9
        syncPendingBadge.layer.cornerCurve = .continuous
        syncPendingBadge.layer.masksToBounds = true
        syncPendingBadge.isHidden = true
        syncPendingBadge.translatesAutoresizingMaskIntoConstraints = false

        syncBanner.addSubview(syncStatusHalo)
        syncBanner.addSubview(syncStatusDot)
        syncBanner.addSubview(syncBannerLabel)
        syncBanner.addSubview(syncPendingBadge)
        view.addSubview(syncBanner)

        metricsPanel.translatesAutoresizingMaskIntoConstraints = false
        metricsPanel.onScrub = { [weak self] in self?.triggerScrub() }
        metricsPanel.onJumpToGap = { [weak self] in self?.pageUntilGapVisible() }
        metricsPanel.onRunPageBench = { [weak self] in self?.runTenPageBenchmark() }
        metricsPanel.onRequestSheetPresentation = { [weak self] shouldPresent in
            self?.handleMetricsSheetPresentation(shouldPresent)
        }
        metricsPanel.onDetailsUpdated = { [weak self] attributed in
            self?.presentedMetricsSheet?.updateDetails(attributed)
        }
        view.addSubview(metricsPanel)

        collectionView.backgroundColor = WovraTheme.canvas
        collectionView.alwaysBounceVertical = true
        collectionView.keyboardDismissMode = .interactive
        collectionView.dataSource = self
        collectionView.delegate = self
        collectionView.register(BlockCell.self, forCellWithReuseIdentifier: BlockCell.reuseId)
        collectionView.register(GapCell.self, forCellWithReuseIdentifier: GapCell.reuseId)
        collectionView.register(BubbleCell.self, forCellWithReuseIdentifier: BubbleCell.reuseId)
        collectionView.translatesAutoresizingMaskIntoConstraints = false
        collectionView.accessibilityIdentifier = "timeline-collection-view"

        refreshControl.tintColor = WovraTheme.accent
        refreshControl.addTarget(self, action: #selector(pulledToRefresh), for: .valueChanged)
        collectionView.refreshControl = refreshControl
        view.addSubview(collectionView)

        // T3/Lody high-craft scrollable Auth Gate empty state card (safe on landscape & short viewports)
        authGateView.backgroundColor = WovraTheme.canvas
        authGateView.isHidden = true
        authGateView.translatesAutoresizingMaskIntoConstraints = false
        authGateView.accessibilityIdentifier = "auth-gate-view"

        authGateScrollView.showsVerticalScrollIndicator = true
        authGateScrollView.alwaysBounceVertical = true
        authGateScrollView.translatesAutoresizingMaskIntoConstraints = false

        authGateContentContainer.translatesAutoresizingMaskIntoConstraints = false

        authGateCard.backgroundColor = WovraTheme.surface
        authGateCard.layer.cornerRadius = 24
        authGateCard.layer.cornerCurve = .continuous
        authGateCard.layer.borderWidth = 0.5
        authGateCard.translatesAutoresizingMaskIntoConstraints = false

        authGateIconContainer.backgroundColor = WovraTheme.accent.withAlphaComponent(0.12)
        authGateIconContainer.layer.cornerRadius = 20
        authGateIconContainer.layer.cornerCurve = .continuous
        authGateIconContainer.translatesAutoresizingMaskIntoConstraints = false

        let gateIconCfg = UIImage.SymbolConfiguration(pointSize: 28, weight: .semibold)
        authGateIconView.image = UIImage(systemName: "qrcode.viewfinder", withConfiguration: gateIconCfg)
        authGateIconView.tintColor = WovraTheme.accent
        authGateIconView.contentMode = .scaleAspectFit
        authGateIconView.translatesAutoresizingMaskIntoConstraints = false
        authGateIconContainer.addSubview(authGateIconView)

        authGateEyebrowLabel.font = .monospacedSystemFont(ofSize: 10.5, weight: .semibold)
        authGateEyebrowLabel.textColor = WovraTheme.accent
        authGateEyebrowLabel.textAlignment = .center
        authGateEyebrowLabel.text = "WORKSPACE ACCESS"

        authGateTitleLabel.font = .systemFont(ofSize: 20, weight: .bold)
        authGateTitleLabel.textColor = .label
        authGateTitleLabel.textAlignment = .center
        authGateTitleLabel.numberOfLines = 0

        authGateDetailLabel.font = .systemFont(ofSize: 14, weight: .regular)
        authGateDetailLabel.textColor = .secondaryLabel
        authGateDetailLabel.textAlignment = .center
        authGateDetailLabel.numberOfLines = 0

        var gateBtnCfg = UIButton.Configuration.filled()
        gateBtnCfg.title = "扫码配对工作区主机"
        gateBtnCfg.cornerStyle = .large
        gateBtnCfg.baseBackgroundColor = WovraTheme.accent
        gateBtnCfg.baseForegroundColor = .white
        gateBtnCfg.contentInsets = NSDirectionalEdgeInsets(top: 13, leading: 20, bottom: 13, trailing: 20)
        authGatePrimaryButton.configuration = gateBtnCfg
        authGatePrimaryButton.addTarget(self, action: #selector(tappedAuthGatePrimary), for: .touchUpInside)
        authGatePrimaryButton.translatesAutoresizingMaskIntoConstraints = false

        let gateStack = UIStackView(arrangedSubviews: [
            authGateIconContainer,
            authGateEyebrowLabel,
            authGateTitleLabel,
            authGateDetailLabel,
            authGatePrimaryButton,
        ])
        gateStack.axis = .vertical
        gateStack.spacing = 10
        gateStack.setCustomSpacing(14, after: authGateIconContainer)
        gateStack.setCustomSpacing(20, after: authGateDetailLabel)
        gateStack.alignment = .center
        gateStack.translatesAutoresizingMaskIntoConstraints = false

        authGateCard.addSubview(gateStack)
        authGateContentContainer.addSubview(authGateCard)
        authGateScrollView.addSubview(authGateContentContainer)
        authGateView.addSubview(authGateScrollView)
        view.addSubview(authGateView)

        // Confirmed formal tasks pill strip
        confirmedTasksBar.showsHorizontalScrollIndicator = false
        confirmedTasksBar.backgroundColor = WovraTheme.canvas
        confirmedTasksBar.isHidden = true
        confirmedTasksBar.translatesAutoresizingMaskIntoConstraints = false
        confirmedTasksBar.accessibilityIdentifier = "confirmed-tasks-bar"

        confirmedTasksStack.axis = .horizontal
        confirmedTasksStack.spacing = 10
        confirmedTasksStack.alignment = .center
        confirmedTasksStack.translatesAutoresizingMaskIntoConstraints = false
        confirmedTasksBar.addSubview(confirmedTasksStack)
        view.addSubview(confirmedTasksBar)

        // Floating rounded capsule composer dock (T3 Code / Lody iOS style)
        composerBar.backgroundColor = WovraTheme.canvas
        composerBar.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(composerBar)

        statusLabel.font = .systemFont(ofSize: 12, weight: .medium)
        statusLabel.textColor = WovraTheme.statusTextNormal
        statusLabel.numberOfLines = 2
        statusLabel.lineBreakMode = .byTruncatingTail
        statusLabel.text = "本地副本就绪 · 写入即落盘 (FULL + F_FULLFSYNC)"
        statusLabel.translatesAutoresizingMaskIntoConstraints = false
        statusLabel.accessibilityIdentifier = "composer-status-label"

        modeBadge.isHidden = true
        modeBadge.addTarget(self, action: #selector(clearFollowUpTarget), for: .touchUpInside)
        modeBadge.translatesAutoresizingMaskIntoConstraints = false

        modelSwitcherButton.isHidden = true
        modelSwitcherButton.addTarget(self, action: #selector(tappedModelPicker), for: .touchUpInside)
        modelSwitcherButton.accessibilityLabel = "选择模型"
        modelSwitcherButton.accessibilityIdentifier = "composer-model-button"
        modelSwitcherButton.translatesAutoresizingMaskIntoConstraints = false

        composerStatusStack.axis = .horizontal
        composerStatusStack.alignment = .center
        composerStatusStack.spacing = 8
        composerStatusStack.translatesAutoresizingMaskIntoConstraints = false
        composerStatusStack.addArrangedSubview(statusLabel)
        composerStatusStack.addArrangedSubview(modelSwitcherButton)
        composerStatusStack.addArrangedSubview(modeBadge)

        stagedAttachmentsScrollView.showsHorizontalScrollIndicator = false
        stagedAttachmentsScrollView.isHidden = true
        stagedAttachmentsScrollView.translatesAutoresizingMaskIntoConstraints = false
        stagedAttachmentsScrollView.accessibilityIdentifier = "staged-attachments-strip"

        stagedAttachmentsStack.axis = .horizontal
        stagedAttachmentsStack.spacing = 8
        stagedAttachmentsStack.alignment = .center
        stagedAttachmentsStack.translatesAutoresizingMaskIntoConstraints = false
        stagedAttachmentsScrollView.addSubview(stagedAttachmentsStack)

        composerCapsule.backgroundColor = WovraTheme.surface
        composerCapsule.layer.cornerRadius = 23
        composerCapsule.layer.cornerCurve = .continuous
        composerCapsule.layer.borderWidth = 0.5
        composerCapsule.translatesAutoresizingMaskIntoConstraints = false

        var attachCfg = UIButton.Configuration.plain()
        attachCfg.image = UIImage(
            systemName: "plus.circle.fill",
            withConfiguration: UIImage.SymbolConfiguration(pointSize: 20, weight: .medium)
        )
        attachCfg.baseForegroundColor = .secondaryLabel
        attachButton.configuration = attachCfg
        attachButton.accessibilityLabel = "添加附件"
        attachButton.accessibilityIdentifier = "composer-attach-button"
        attachButton.showsMenuAsPrimaryAction = true
        attachButton.menu = buildAttachmentMenu()
        attachButton.translatesAutoresizingMaskIntoConstraints = false

        inputViewField.font = .systemFont(ofSize: 15.5, weight: .regular)
        inputViewField.textColor = .label
        inputViewField.backgroundColor = .clear
        inputViewField.textContainerInset = UIEdgeInsets(top: 12, left: 10, bottom: 12, right: 4)
        inputViewField.delegate = self
        inputViewField.translatesAutoresizingMaskIntoConstraints = false
        inputViewField.accessibilityIdentifier = "composer-input"

        composerPlaceholderLabel.text = "给 Agent 发消息或追问…"
        composerPlaceholderLabel.font = .systemFont(ofSize: 15.5, weight: .regular)
        composerPlaceholderLabel.textColor = .placeholderText
        composerPlaceholderLabel.isUserInteractionEnabled = false
        composerPlaceholderLabel.translatesAutoresizingMaskIntoConstraints = false

        var sendCfg = UIButton.Configuration.filled()
        sendCfg.cornerStyle = .capsule
        sendCfg.background.backgroundInsets = NSDirectionalEdgeInsets(top: 5, leading: 5, bottom: 5, trailing: 5)
        sendCfg.image = UIImage(systemName: "arrow.up", withConfiguration: UIImage.SymbolConfiguration(pointSize: 14, weight: .bold))
        sendCfg.baseBackgroundColor = WovraTheme.accent
        sendCfg.baseForegroundColor = .white
        sendButton.configuration = sendCfg
        sendButton.configurationUpdateHandler = { [weak self] button in
            var cfg = button.configuration ?? UIButton.Configuration.filled()
            cfg.cornerStyle = .capsule
            cfg.background.backgroundInsets = NSDirectionalEdgeInsets(top: 5, leading: 5, bottom: 5, trailing: 5)
            if !button.isEnabled {
                cfg.baseBackgroundColor = .quaternarySystemFill
                cfg.baseForegroundColor = .tertiaryLabel
            } else if self?.hasNonEmptyComposerText == true {
                cfg.baseBackgroundColor = WovraTheme.accent
                cfg.baseForegroundColor = .white
            } else {
                cfg.baseBackgroundColor = WovraTheme.accent.withAlphaComponent(0.32)
                cfg.baseForegroundColor = UIColor.white.withAlphaComponent(0.90)
            }
            button.configuration = cfg
        }
        sendButton.addTarget(self, action: #selector(tappedSend), for: .touchUpInside)
        sendButton.accessibilityLabel = "发送"
        sendButton.translatesAutoresizingMaskIntoConstraints = false
        sendButton.accessibilityIdentifier = "composer-send-button"

        composerCapsule.addSubview(attachButton)
        composerCapsule.addSubview(inputViewField)
        composerCapsule.addSubview(composerPlaceholderLabel)
        composerCapsule.addSubview(sendButton)

        composerBar.addSubview(composerStatusStack)
        composerBar.addSubview(stagedAttachmentsScrollView)
        composerBar.addSubview(composerCapsule)

        let tasksBarHeight = confirmedTasksBar.heightAnchor.constraint(equalToConstant: 0)
        confirmedTasksBarHeightConstraint = tasksBarHeight

        let stagedHeight = stagedAttachmentsScrollView.heightAnchor.constraint(equalToConstant: 0)
        stagedAttachmentsHeightConstraint = stagedHeight

        let composerStatusTop = composerStatusStack.topAnchor.constraint(equalTo: composerBar.topAnchor, constant: 4)
        let composerCapsuleTop = composerCapsule.topAnchor.constraint(equalTo: stagedAttachmentsScrollView.bottomAnchor, constant: 5)
        let composerCapsuleBottom = composerCapsule.bottomAnchor.constraint(equalTo: composerBar.bottomAnchor, constant: -8)

        composerStatusTopConstraint = composerStatusTop
        composerCapsuleTopConstraint = composerCapsuleTop
        composerCapsuleBottomConstraint = composerCapsuleBottom

        portraitTopBarConstraints = [
            syncBanner.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 6),
            syncBanner.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 14),
            syncBanner.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -14),
            syncBanner.heightAnchor.constraint(equalToConstant: 30),

            metricsPanel.topAnchor.constraint(equalTo: syncBanner.bottomAnchor, constant: 4),
            metricsPanel.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor),
            metricsPanel.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor),

            collectionView.topAnchor.constraint(equalTo: metricsPanel.bottomAnchor),
            authGateView.topAnchor.constraint(equalTo: metricsPanel.bottomAnchor),
        ]

        compactTopBarConstraints = [
            syncBanner.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 1),
            syncBanner.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 14),
            syncBanner.heightAnchor.constraint(equalToConstant: 24),

            metricsPanel.centerYAnchor.constraint(equalTo: syncBanner.centerYAnchor),
            metricsPanel.leadingAnchor.constraint(equalTo: syncBanner.trailingAnchor, constant: 8),
            metricsPanel.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -14),
            metricsPanel.widthAnchor.constraint(equalToConstant: 296),

            collectionView.topAnchor.constraint(equalTo: syncBanner.bottomAnchor, constant: 2),
            authGateView.topAnchor.constraint(equalTo: syncBanner.bottomAnchor, constant: 2),
        ]

        let authCardCenterY = authGateCard.centerYAnchor.constraint(equalTo: authGateContentContainer.centerYAnchor)
        authCardCenterY.priority = .defaultHigh
        let authCardPreferredWidth = authGateCard.widthAnchor.constraint(equalTo: authGateContentContainer.widthAnchor, constant: -40)
        authCardPreferredWidth.priority = .defaultHigh

        NSLayoutConstraint.activate(portraitTopBarConstraints)
        NSLayoutConstraint.activate([
            syncStatusHalo.leadingAnchor.constraint(equalTo: syncBanner.leadingAnchor, constant: 10),
            syncStatusHalo.centerYAnchor.constraint(equalTo: syncBanner.centerYAnchor),
            syncStatusHalo.widthAnchor.constraint(equalToConstant: 13),
            syncStatusHalo.heightAnchor.constraint(equalToConstant: 13),

            syncStatusDot.centerXAnchor.constraint(equalTo: syncStatusHalo.centerXAnchor),
            syncStatusDot.centerYAnchor.constraint(equalTo: syncStatusHalo.centerYAnchor),
            syncStatusDot.widthAnchor.constraint(equalToConstant: 7),
            syncStatusDot.heightAnchor.constraint(equalToConstant: 7),

            syncBannerLabel.leadingAnchor.constraint(equalTo: syncStatusHalo.trailingAnchor, constant: 7),
            syncBannerLabel.centerYAnchor.constraint(equalTo: syncBanner.centerYAnchor),
            syncBannerLabel.trailingAnchor.constraint(lessThanOrEqualTo: syncPendingBadge.leadingAnchor, constant: -8),

            syncPendingBadge.trailingAnchor.constraint(equalTo: syncBanner.trailingAnchor, constant: -8),
            syncPendingBadge.centerYAnchor.constraint(equalTo: syncBanner.centerYAnchor),
            syncPendingBadge.heightAnchor.constraint(equalToConstant: 18),

            collectionView.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor),
            collectionView.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor),
            collectionView.bottomAnchor.constraint(equalTo: confirmedTasksBar.topAnchor),

            authGateView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            authGateView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            authGateView.bottomAnchor.constraint(equalTo: composerBar.topAnchor),

            authGateScrollView.topAnchor.constraint(equalTo: authGateView.topAnchor),
            authGateScrollView.bottomAnchor.constraint(equalTo: authGateView.bottomAnchor),
            authGateScrollView.leadingAnchor.constraint(equalTo: authGateView.safeAreaLayoutGuide.leadingAnchor),
            authGateScrollView.trailingAnchor.constraint(equalTo: authGateView.safeAreaLayoutGuide.trailingAnchor),

            authGateContentContainer.topAnchor.constraint(equalTo: authGateScrollView.contentLayoutGuide.topAnchor),
            authGateContentContainer.bottomAnchor.constraint(equalTo: authGateScrollView.contentLayoutGuide.bottomAnchor),
            authGateContentContainer.leadingAnchor.constraint(equalTo: authGateScrollView.contentLayoutGuide.leadingAnchor),
            authGateContentContainer.trailingAnchor.constraint(equalTo: authGateScrollView.contentLayoutGuide.trailingAnchor),
            authGateContentContainer.widthAnchor.constraint(equalTo: authGateScrollView.frameLayoutGuide.widthAnchor),
            authGateContentContainer.heightAnchor.constraint(greaterThanOrEqualTo: authGateScrollView.frameLayoutGuide.heightAnchor),

            authGateCard.centerXAnchor.constraint(equalTo: authGateContentContainer.centerXAnchor),
            authCardCenterY,
            authGateCard.topAnchor.constraint(greaterThanOrEqualTo: authGateContentContainer.topAnchor, constant: 14),
            authGateCard.bottomAnchor.constraint(lessThanOrEqualTo: authGateContentContainer.bottomAnchor, constant: -14),
            authGateCard.leadingAnchor.constraint(greaterThanOrEqualTo: authGateContentContainer.leadingAnchor, constant: 20),
            authGateCard.trailingAnchor.constraint(lessThanOrEqualTo: authGateContentContainer.trailingAnchor, constant: -20),
            authCardPreferredWidth,
            authGateCard.widthAnchor.constraint(lessThanOrEqualToConstant: 420),

            authGateIconContainer.widthAnchor.constraint(equalToConstant: 60),
            authGateIconContainer.heightAnchor.constraint(equalToConstant: 60),
            authGateIconView.centerXAnchor.constraint(equalTo: authGateIconContainer.centerXAnchor),
            authGateIconView.centerYAnchor.constraint(equalTo: authGateIconContainer.centerYAnchor),

            authGatePrimaryButton.widthAnchor.constraint(equalTo: gateStack.widthAnchor),
            authGatePrimaryButton.heightAnchor.constraint(equalToConstant: 46),

            gateStack.topAnchor.constraint(equalTo: authGateCard.topAnchor, constant: 24),
            gateStack.bottomAnchor.constraint(equalTo: authGateCard.bottomAnchor, constant: -22),
            gateStack.leadingAnchor.constraint(equalTo: authGateCard.leadingAnchor, constant: 22),
            gateStack.trailingAnchor.constraint(equalTo: authGateCard.trailingAnchor, constant: -22),

            confirmedTasksBar.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor),
            confirmedTasksBar.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor),
            confirmedTasksBar.bottomAnchor.constraint(equalTo: composerBar.topAnchor),
            tasksBarHeight,

            confirmedTasksStack.topAnchor.constraint(equalTo: confirmedTasksBar.contentLayoutGuide.topAnchor, constant: 3),
            confirmedTasksStack.bottomAnchor.constraint(equalTo: confirmedTasksBar.contentLayoutGuide.bottomAnchor, constant: -3),
            confirmedTasksStack.leadingAnchor.constraint(equalTo: confirmedTasksBar.contentLayoutGuide.leadingAnchor, constant: 14),
            confirmedTasksStack.trailingAnchor.constraint(equalTo: confirmedTasksBar.contentLayoutGuide.trailingAnchor, constant: -14),
            confirmedTasksStack.heightAnchor.constraint(equalToConstant: 44),

            composerBar.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            composerBar.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            composerBar.bottomAnchor.constraint(equalTo: view.keyboardLayoutGuide.topAnchor),

            composerStatusTop,
            composerStatusStack.leadingAnchor.constraint(equalTo: composerBar.safeAreaLayoutGuide.leadingAnchor, constant: 16),
            composerStatusStack.trailingAnchor.constraint(equalTo: composerBar.safeAreaLayoutGuide.trailingAnchor, constant: -14),

            stagedAttachmentsScrollView.topAnchor.constraint(equalTo: composerStatusStack.bottomAnchor, constant: 4),
            stagedAttachmentsScrollView.leadingAnchor.constraint(equalTo: composerBar.safeAreaLayoutGuide.leadingAnchor, constant: 14),
            stagedAttachmentsScrollView.trailingAnchor.constraint(equalTo: composerBar.safeAreaLayoutGuide.trailingAnchor, constant: -14),
            stagedHeight,

            stagedAttachmentsStack.topAnchor.constraint(equalTo: stagedAttachmentsScrollView.contentLayoutGuide.topAnchor),
            stagedAttachmentsStack.bottomAnchor.constraint(equalTo: stagedAttachmentsScrollView.contentLayoutGuide.bottomAnchor),
            stagedAttachmentsStack.leadingAnchor.constraint(equalTo: stagedAttachmentsScrollView.contentLayoutGuide.leadingAnchor),
            stagedAttachmentsStack.trailingAnchor.constraint(equalTo: stagedAttachmentsScrollView.contentLayoutGuide.trailingAnchor),
            stagedAttachmentsStack.heightAnchor.constraint(equalTo: stagedAttachmentsScrollView.frameLayoutGuide.heightAnchor),

            composerCapsuleTop,
            composerCapsule.leadingAnchor.constraint(equalTo: composerBar.safeAreaLayoutGuide.leadingAnchor, constant: 12),
            composerCapsule.trailingAnchor.constraint(equalTo: composerBar.safeAreaLayoutGuide.trailingAnchor, constant: -12),
            composerCapsuleBottom,

            attachButton.leadingAnchor.constraint(equalTo: composerCapsule.leadingAnchor, constant: 2),
            attachButton.centerYAnchor.constraint(equalTo: composerCapsule.centerYAnchor),
            attachButton.widthAnchor.constraint(equalToConstant: 40),
            attachButton.heightAnchor.constraint(equalToConstant: 44),

            inputViewField.topAnchor.constraint(equalTo: composerCapsule.topAnchor, constant: 1),
            inputViewField.bottomAnchor.constraint(equalTo: composerCapsule.bottomAnchor, constant: -1),
            inputViewField.leadingAnchor.constraint(equalTo: attachButton.trailingAnchor, constant: 0),
            {
                let h = inputViewField.heightAnchor.constraint(equalToConstant: 44)
                inputViewHeightConstraint = h
                return h
            }(),

            composerPlaceholderLabel.leadingAnchor.constraint(equalTo: inputViewField.leadingAnchor, constant: 15),
            composerPlaceholderLabel.centerYAnchor.constraint(equalTo: inputViewField.centerYAnchor),
            composerPlaceholderLabel.trailingAnchor.constraint(lessThanOrEqualTo: sendButton.leadingAnchor, constant: -6),

            sendButton.leadingAnchor.constraint(equalTo: inputViewField.trailingAnchor, constant: 2),
            sendButton.trailingAnchor.constraint(equalTo: composerCapsule.trailingAnchor, constant: -2),
            sendButton.centerYAnchor.constraint(equalTo: composerCapsule.centerYAnchor),
            sendButton.widthAnchor.constraint(equalToConstant: 44),
            sendButton.heightAnchor.constraint(equalToConstant: 44),
        ])

        syncPendingBadge.setContentCompressionResistancePriority(.required, for: .horizontal)
        syncBannerLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        modelSwitcherButton.setContentCompressionResistancePriority(.required, for: .horizontal)
        modelSwitcherButton.setContentHuggingPriority(.required, for: .horizontal)
        modeBadge.setContentCompressionResistancePriority(.required, for: .horizontal)
        modeBadge.setContentHuggingPriority(.required, for: .horizontal)
        statusLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        statusLabel.setContentHuggingPriority(.defaultLow, for: .horizontal)
    }

    private func handleMetricsSheetPresentation(_ shouldPresent: Bool) {
        if shouldPresent {
            guard presentedMetricsSheet == nil else { return }
            guard view.window != nil, presentedViewController == nil else { return }
            let sheetVC = MetricsSheetViewController(attributedDetails: metricsPanel.attributedDetailsText)
            sheetVC.onScrub = { [weak self] in self?.triggerScrub() }
            sheetVC.onJumpToGap = { [weak self] in self?.pageUntilGapVisible() }
            sheetVC.onRunPageBench = { [weak self] in self?.runTenPageBenchmark() }
            sheetVC.onDismissed = { [weak self] in
                self?.presentedMetricsSheet = nil
                self?.metricsPanel.setExpanded(false, notifySheet: false)
            }
            let nav = UINavigationController(rootViewController: sheetVC)
            SceneDelegate.configureNavigationBarAppearance(nav.navigationBar)
            if let sheet = nav.sheetPresentationController {
                sheet.detents = [.medium(), .large()]
                sheet.prefersGrabberVisible = true
                sheet.prefersEdgeAttachedInCompactHeight = true
                sheet.widthFollowsPreferredContentSizeWhenEdgeAttached = false
            }
            presentedMetricsSheet = sheetVC
            present(nav, animated: true)
        } else if let sheetVC = presentedMetricsSheet {
            presentedMetricsSheet = nil
            sheetVC.dismiss(animated: true)
        }
    }

    private func updateViewportAdaptiveLayout(for targetSize: CGSize? = nil) {
        let viewportHeight = targetSize?.height ?? view.bounds.height
        let viewportWidth = targetSize?.width ?? view.bounds.width
        guard viewportHeight > 0 else { return }

        let isCompactHeight = (traitCollection.verticalSizeClass == .compact) || (viewportHeight < 500)
        let useSideBySideTopBar = isCompactHeight && (viewportWidth >= 560)

        // Auto-collapse expanded telemetry when rotating from portrait/regular into compact landscape height.
        if let wasCompact = lastCompactVerticalLayout, !wasCompact && isCompactHeight && metricsPanel.isExpanded {
            metricsPanel.setExpanded(false, notifySheet: true)
        }
        // If rotating back to portrait while telemetry sheet is open, dismiss sheet cleanly.
        if let wasCompact = lastCompactVerticalLayout, wasCompact && !isCompactHeight, presentedMetricsSheet != nil {
            handleMetricsSheetPresentation(false)
            metricsPanel.setExpanded(false, notifySheet: false)
        }
        lastCompactVerticalLayout = isCompactHeight

        metricsPanel.prefersSheetPresentation = isCompactHeight

        if useSideBySideTopBar {
            NSLayoutConstraint.deactivate(portraitTopBarConstraints)
            NSLayoutConstraint.activate(compactTopBarConstraints)
            syncBanner.layer.cornerRadius = 12
        } else {
            NSLayoutConstraint.deactivate(compactTopBarConstraints)
            NSLayoutConstraint.activate(portraitTopBarConstraints)
            syncBanner.layer.cornerRadius = 15
        }

        composerStatusTopConstraint?.constant = isCompactHeight ? 1 : 4
        composerCapsuleTopConstraint?.constant = isCompactHeight ? 1 : 5
        composerCapsuleBottomConstraint?.constant = isCompactHeight ? -1 : -8
        inputViewHeightConstraint?.constant = isCompactHeight ? 40 : 44
        composerCapsule.layer.cornerRadius = isCompactHeight ? 21 : 23
        inputViewField.textContainerInset = isCompactHeight
            ? UIEdgeInsets(top: 10, left: 10, bottom: 10, right: 4)
            : UIEdgeInsets(top: 12, left: 10, bottom: 12, right: 4)

        if !confirmedTasksBar.isHidden {
            confirmedTasksBarHeightConstraint?.constant = isCompactHeight ? 44 : 50
        }

        let safeHeight = max(180, viewportHeight - view.safeAreaInsets.top - view.safeAreaInsets.bottom)
        let maxDetailsHeight: CGFloat = isCompactHeight ? 64 : min(152, max(80, safeHeight - 360))
        metricsPanel.updateMaxExpandedHeight(maxDetailsHeight, compact: useSideBySideTopBar)
    }

    private func setComposerStatus(_ text: String, tone: ComposerStatusTone = .normal) {
        currentStatusTone = tone
        statusLabel.text = text
        switch tone {
        case .normal:
            statusLabel.textColor = WovraTheme.statusTextNormal
        case .accent:
            statusLabel.textColor = WovraTheme.accent
        case .warning:
            statusLabel.textColor = WovraTheme.statusTextWarning
        case .error:
            statusLabel.textColor = WovraTheme.statusTextError
        }
    }

    private func restoreDefaultComposerStatus() {
        if !authGateView.isHidden {
            let title = authGateTitleLabel.text ?? ""
            if title.contains("离线授权已过期") {
                setComposerStatus("离线授权已过期 · 请联网重连并刷新授权", tone: .warning)
            } else if title.contains("在线复核") {
                setComposerStatus("需要在线复核 · 联网同步后自动恢复输入", tone: .warning)
            } else if title.contains("授权已撤销") {
                setComposerStatus("当前会话授权已撤销 · 输入已锁定", tone: .error)
            } else if title.contains("暂无授权会话") {
                setComposerStatus("暂无授权会话 · 待管理员恢复授权后刷新", tone: .normal)
            } else {
                setComposerStatus("未配对工作区主机 · 请先扫码配对", tone: .normal)
            }
        } else {
            setComposerStatus("本地副本就绪 · 写入即落盘 (FULL + F_FULLFSYNC)", tone: .normal)
        }
    }

    private func updateAdaptiveBordersAndShadows() {
        let isDark = traitCollection.userInterfaceStyle == .dark
        let hairline = WovraTheme.hairline.resolvedColor(with: traitCollection).cgColor

        composerCapsule.layer.borderColor = hairline
        composerCapsule.layer.shadowColor = UIColor.black.cgColor
        composerCapsule.layer.shadowOpacity = isDark ? 0.28 : 0.07
        composerCapsule.layer.shadowRadius = 12
        composerCapsule.layer.shadowOffset = CGSize(width: 0, height: 4)

        authGateCard.layer.borderColor = hairline
        authGateCard.layer.shadowColor = UIColor.black.cgColor
        authGateCard.layer.shadowOpacity = isDark ? 0.24 : 0.06
        authGateCard.layer.shadowRadius = 16
        authGateCard.layer.shadowOffset = CGSize(width: 0, height: 6)

        for chip in confirmedTasksStack.arrangedSubviews {
            if let pillBg = chip.viewWithTag(9001) {
                pillBg.layer.borderColor = hairline
            }
        }

        updateSyncBannerBorderColor()
    }

    private func updateSyncBannerBorderColor() {
        let tint: UIColor
        switch currentSyncState {
        case .online: tint = WovraTheme.online.withAlphaComponent(0.26)
        case .connecting: tint = WovraTheme.accent.withAlphaComponent(0.26)
        case .offline: tint = WovraTheme.amber.withAlphaComponent(0.28)
        case .unpaired: tint = WovraTheme.hairline
        case .revoked: tint = WovraTheme.danger.withAlphaComponent(0.32)
        }
        syncBanner.layer.borderColor = tint.resolvedColor(with: traitCollection).cgColor
    }

    private func updateComposerPlaceholder() {
        composerPlaceholderLabel.isHidden = !(inputViewField.text ?? "").isEmpty
        sendButton.setNeedsUpdateConfiguration()
    }

    private func configureModeBadge(title: String) {
        var cfg = UIButton.Configuration.tinted()
        cfg.cornerStyle = .capsule
        cfg.buttonSize = .mini
        cfg.baseForegroundColor = WovraTheme.pending
        cfg.baseBackgroundColor = WovraTheme.pending
        cfg.image = UIImage(systemName: "arrowshape.turn.up.left.fill", withConfiguration: UIImage.SymbolConfiguration(pointSize: 9.5, weight: .semibold))
        cfg.imagePadding = 4
        cfg.contentInsets = NSDirectionalEdgeInsets(top: 4, leading: 9, bottom: 4, trailing: 9)
        cfg.attributedTitle = AttributedString(
            title,
            attributes: AttributeContainer([.font: UIFont.systemFont(ofSize: 11, weight: .semibold)])
        )
        modeBadge.configuration = cfg
        modeBadge.isHidden = false
    }

    private func bindSyncCoordinator() {
        // R2 P0-1: Freeze & completely reset composer/session/child state BEFORE identity changes!
        syncCoordinator.onWillChangeIdentity = { [weak self] in
            self?.freezeAndResetForIdentityChange()
        }
        syncCoordinator.onDidChangeIdentity = { [weak self] _, _ in
            guard let self else { return }
            self.isFrozenForIdentityChange = false
            self.currentSession = ReplicaService.defaultSession
            self.viewGeneration = self.syncCoordinator.viewGeneration
            self.updateNavTitle()
            self.hideAuthGate()
        }

        // R2 P0-2: Real-time offline grant expiry lockout & online renewal unlock!
        syncCoordinator.onOfflineGrantExpired = { [weak self] _, _ in
            guard let self else { return }
            self.dismissTransientChildControllers()
            self.showAuthGate(
                title: "本机离线授权已过期",
                detail: "离线授权已超过有效期，已立即隐藏本地缓存正文并锁定本地读取。请联网重连工作区主机完成在线鉴权与权限对账后恢复。",
                buttonTitle: "联网重连并刷新授权"
            )
        }
        syncCoordinator.onOfflineGrantUnlocked = { [weak self] in
            guard let self else { return }
            if !self.syncCoordinator.hasNoAuthorizedSessions && !self.syncCoordinator.isReverifyRequiredLocked {
                self.hideAuthGate()
            }
        }

        // Gate 2 R6 P0-1: Recoverable online-reverification lock (NEVER wipes Keychain or local replica!).
        syncCoordinator.onReverifyRequired = { [weak self] reason in
            guard let self else { return }
            self.dismissTransientChildControllers()
            self.showAuthGate(
                title: "需要在线复核",
                detail: reason,
                buttonTitle: "联网同步并复核"
            )
        }
        syncCoordinator.onReverifyUnlocked = { [weak self] in
            guard let self else { return }
            if !self.syncCoordinator.isRevoked
                && !self.syncCoordinator.isOfflineGrantLocked
                && !self.syncCoordinator.hasNoAuthorizedSessions
                && !self.syncCoordinator.isSessionRevoked(self.currentSession) {
                self.hideAuthGate()
            }
        }

        // R2 P0-3: Explicit empty authorized sessions state (never fakes current session!).
        syncCoordinator.onNoAuthorizedSessions = { [weak self] in
            guard let self else { return }
            self.dismissTransientChildControllers()
            self.showAuthGate(
                title: "暂无授权会话",
                detail: "当前设备在此工作区暂无获准访问的会话。待管理员恢复会话授权后下拉刷新即可恢复展示。",
                buttonTitle: "刷新授权状态"
            )
        }

        // R3 P0-4: Authoritative re-authorization (same-name OR new session) syncs active session,
        // viewGeneration, revokedSessionsGuard, and unlocks composer cleanly!
        syncCoordinator.onActiveSessionSynchronized = { [weak self] syncedSession, newGen, reauthorized in
            guard let self else { return }
            for s in reauthorized {
                self.revokedSessionsGuard.remove(s)
            }
            self.revokedSessionsGuard.remove(syncedSession)
            let changedSession = (self.currentSession != syncedSession)
            self.currentSession = syncedSession
            self.viewGeneration = newGen
            self.updateNavTitle()

            if changedSession || reauthorized.contains(syncedSession) {
                self.heightCache.clear()
                self.clearFollowUpTarget()
                var state = self.composerStates[syncedSession] ?? SessionComposerState()
                if !state.hasUnsavedEdits {
                    self.inputViewField.text = state.draftText
                    self.updateComposerPlaceholder()
                }
                self.composerStates[syncedSession] = state
            }
            if !self.syncCoordinator.isRevoked
                && !self.syncCoordinator.isOfflineGrantLocked
                && !self.syncCoordinator.isReverifyRequiredLocked
                && !self.syncCoordinator.hasNoAuthorizedSessions {
                self.hideAuthGate()
            }
        }

        syncCoordinator.onStateChanged = { [weak self] state, status in
            guard let self else { return }
            self.renderSyncBanner(state: state, status: status)
            if state.isOnline {
                self.workbenchService.resetWorkbenchSupportOnReconnect()
                Task { @MainActor [weak self] in
                    await self?.refreshWorkbenchMetadata(presentStartupChooserIfNeeded: true)
                }
            }
        }
        syncCoordinator.onDataSynced = { [weak self] session, generation in
            guard let self else { return }
            guard !self.isFrozenForIdentityChange,
                  !self.syncCoordinator.isOfflineGrantLocked,
                  !self.syncCoordinator.isReverifyRequiredLocked,
                  !self.syncCoordinator.hasNoAuthorizedSessions else {
                return
            }
            guard generation == self.viewGeneration, session == self.currentSession else {
                self.droppedStaleCallbackCount += 1
                return
            }
            if !self.authGateView.isHidden && self.syncCoordinator.isOnline {
                self.hideAuthGate()
            }
            Task { @MainActor [weak self] in
                await self?.reloadCurrentSession(expectedGeneration: generation, scrollToBottom: false)
            }
        }
        syncCoordinator.onApprovalsUpdated = { [weak self] approvals in
            let pendingCount = approvals.filter { !$0.parsedStatus.isTerminal }.count
            self?.updateApprovalBadge(pendingCount: pendingCount)
        }
        syncCoordinator.onSessionTasksUpdated = { [weak self] session, tasks in
            guard let self, session == self.currentSession else { return }
            self.confirmedTasks = tasks
            self.renderConfirmedTasksBar()
        }

        // R2 P0-4: Synchronously clear foreground & input & block write-back BEFORE switching away!
        syncCoordinator.onWillRevokeSession = { [weak self] revokedSession, reason in
            self?.clearForegroundImmediatelyForRevokedSession(revokedSession, reason: reason)
        }
        // R7 P0-3: If Rust ignores a late lower-generation pending wipe (`staleIgnored = true`),
        // clear the tentative local `revokedSessionsGuard` so the already-committed N+1 session stays unlocked!
        syncCoordinator.onStalePendingWipeCleared = { [weak self] session in
            self?.revokedSessionsGuard.remove(session)
        }
        syncCoordinator.onSessionRevoked = { [weak self] revokedSession, fallbackSession, reason in
            guard let self else { return }
            self.setComposerStatus("会话 \(revokedSession) 授权已撤销（\(reason)）", tone: .error)
            if self.currentSession == revokedSession {
                if let fallback = fallbackSession {
                    Task { @MainActor [weak self] in
                        await self?.switchSession(to: fallback, skipPreservingOldSessionDraft: true)
                    }
                }
            }
        }
        syncCoordinator.onPermissionDenied = { [weak self] message in
            self?.lastPermissionDeniedBanner = message
            self?.setComposerStatus("权限不足：\(message)", tone: .error)
        }
        syncCoordinator.onTlsUntrusted = { [weak self] message in
            self?.setComposerStatus("TLS 证书不受信任：\(message)", tone: .error)
        }
        syncCoordinator.onRevoked = { [weak self] reason in
            self?.presentRevokedLockout(reason: reason)
        }
    }

    /// Gate 2 R2 P0-1: Synchronously freezes page, cancels ALL old draft save tasks, closes Diff/Approval sheets,
    /// and wipes composerStates/input/follow-up/items so old identity state NEVER leaks into the new identity!
    @MainActor
    private func cancelAllActiveUploads() {
        for task in activeUploadTasks.values {
            task.cancel()
        }
        activeUploadTasks.removeAll()
        pendingPickerContext = nil
        uploadingAttachmentCount = 0
    }

    @MainActor
    func freezeAndResetForIdentityChange() {
        isFrozenForIdentityChange = true
        dismissTransientChildControllers()
        cancelAllActiveUploads()
        workbenchService.resetCacheForIdentityChange()
        activeProject = nil
        activeV2Session = nil
        stagedAttachments.removeAll()
        attachmentsByTurnId.removeAll()
        hasPresentedStartupProjectChooser = false
        renderStagedAttachmentsStrip()

        for key in composerStates.keys {
            composerStates[key]?.debounceTask?.cancel()
            composerStates[key]?.serialOperationTail?.cancel()
        }
        composerStates.removeAll()
        revokedSessionsGuard.removeAll()

        clearFollowUpTarget()
        inputViewField.text = ""
        updateComposerPlaceholder()
        inputViewField.isEditable = false
        sendButton.isEnabled = false

        blocks.removeAll()
        gaps.removeAll()
        bubbles.removeAll()
        confirmedTasks.removeAll()
        items.removeAll()
        heightCache.clear()
        renderConfirmedTasksBar()
        collectionView.reloadData()
    }

    /// Gate 2 R2 P0-4: Clears revoked session foreground, input, follow-up target, and child views BEFORE switching
    /// and marks the session in `revokedSessionsGuard` so switching away NEVER writes revoked input back!
    @MainActor
    private func clearForegroundImmediatelyForRevokedSession(_ revokedSession: String, reason: String) {
        revokedSessionsGuard.insert(revokedSession)
        composerStates[revokedSession]?.debounceTask?.cancel()
        composerStates[revokedSession]?.serialOperationTail?.cancel()
        composerStates.removeValue(forKey: revokedSession)

        if currentSession == revokedSession {
            viewGeneration = syncCoordinator.viewGeneration
            dismissTransientChildControllers()
            cancelAllActiveUploads()
            clearFollowUpTarget()
            stagedAttachments.removeAll()
            attachmentsByTurnId.removeAll()
            renderStagedAttachmentsStrip()
            inputViewField.text = ""
            updateComposerPlaceholder()
            blocks.removeAll()
            gaps.removeAll()
            bubbles.removeAll()
            confirmedTasks.removeAll()
            items.removeAll()
            heightCache.clear()
            renderConfirmedTasksBar()
            collectionView.reloadData()
            setComposerStatus("会话 \(revokedSession) 授权已撤销（\(reason)）", tone: .error)
        }
    }

    private func dismissTransientChildControllers() {
        if let nav = navigationController, nav.topViewController !== self {
            nav.popToViewController(self, animated: false)
        }
        if let presented = presentedViewController, !(presented is UINavigationController && (presented as? UINavigationController)?.topViewController is PairingViewController) {
            presented.dismiss(animated: false)
        }
    }

    private func renderSyncBanner(state: SyncConnectionState, status: SyncStatusSnapshot) {
        currentSyncState = state
        let pending = max(status.pendingOutboxCount, UInt64(bubbles.count))
        let lastSync = syncCoordinator.formattedLastSyncTime()

        let accent: UIColor
        let bannerBg: UIColor
        let showHalo: Bool
        switch state {
        case .online:
            accent = WovraTheme.online
            bannerBg = WovraTheme.online.withAlphaComponent(0.10)
            showHalo = true
            syncBannerLabel.text = "在线 · 上次同步 \(lastSync) · 待发 \(pending) 条"
        case .connecting:
            accent = WovraTheme.accent
            bannerBg = WovraTheme.accent.withAlphaComponent(0.10)
            showHalo = true
            syncBannerLabel.text = "连接中 · 上次同步 \(lastSync) · 待发 \(pending) 条"
        case .offline(let reason):
            accent = WovraTheme.amber
            bannerBg = WovraTheme.amber.withAlphaComponent(0.10)
            showHalo = false
            let suffix = reason.map { " · \($0)" } ?? ""
            syncBannerLabel.text = "离线 · 上次同步 \(lastSync) · 待发 \(pending) 条\(suffix)"
        case .unpaired:
            accent = .secondaryLabel
            bannerBg = WovraTheme.surfaceSecondary
            showHalo = false
            syncBannerLabel.text = "离线 · 未配对主机 · 上次同步 \(lastSync) · 待发 \(pending) 条"
        case .revoked(let reason):
            accent = WovraTheme.danger
            bannerBg = WovraTheme.danger.withAlphaComponent(0.12)
            showHalo = false
            syncBannerLabel.text = "已撤权 · \(reason)"
        }

        syncBanner.backgroundColor = bannerBg
        syncBannerLabel.textColor = accent
        syncStatusDot.backgroundColor = accent
        syncStatusHalo.backgroundColor = accent.withAlphaComponent(showHalo ? 0.24 : 0.0)

        if pending > 0 {
            syncPendingBadge.text = "  \(pending) 待发  "
            syncPendingBadge.isHidden = false
        } else {
            syncPendingBadge.isHidden = true
        }

        updateSyncBannerBorderColor()
        updateNavTitle()
    }

    // MARK: - Cold-Start Bootstrap (P0-1, R2 P0-2)

    func bootstrap(completion: (() -> Void)? = nil) {
        let generation = viewGeneration
        let idGen = syncCoordinator.identityGeneration
        let targetSession = currentSession
        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let stats: FfiReplicaStats
                switch self.launchMode {
                case .production:
                    let auth = await self.syncCoordinator.prepareProductionStartup()
                    self.startupAuthState = auth
                    switch auth {
                    case .deviceRevoked(let reason):
                        self.presentRevokedLockout(reason: reason)
                        completion?()
                        return
                    case .needsPairing:
                        self.showAuthGate(
                            title: "尚未配对工作区主机",
                            detail: "生产模式不加载示例数据。请扫描受信桌面或无头主机生成的配对二维码以建立端到端 mTLS 连接。",
                            buttonTitle: "扫码配对工作区主机"
                        )
                        MetricsTracker.shared.markFirstRowInteractive()
                        completion?()
                        self.syncCoordinator.startAfterFirstFrame()
                        return
                    case .offlineGrantExpired:
                        self.showAuthGate(
                            title: "本机离线授权已过期",
                            detail: "为保护工作区数据，离线授权超时后已隐藏本地缓存正文。请联网重新连接工作区主机以刷新授权，或重新配对。",
                            buttonTitle: "联网重连并刷新授权"
                        )
                        MetricsTracker.shared.markFirstRowInteractive()
                        completion?()
                        self.syncCoordinator.startAfterFirstFrame()
                        return
                    case .reverifyRequired(_, let reason):
                        self.showAuthGate(
                            title: "需要在线复核",
                            detail: reason,
                            buttonTitle: "联网同步并复核"
                        )
                        MetricsTracker.shared.markFirstRowInteractive()
                        completion?()
                        self.syncCoordinator.startAfterFirstFrame()
                        return
                    case .authorized:
                        // Gate 2 R5 P0-1: Even when offline grant is valid, NEVER open or render a session
                        // that has been revoked or still has a pending revocation wipe!
                        if self.syncCoordinator.isSessionRevoked(targetSession) {
                            self.revokedSessionsGuard.insert(targetSession)
                            let reason = self.syncCoordinator.lastSessionRevokedNotice?.reason
                                ?? "该会话授权已撤销并已锁定，本地数据已完成或正在等待清理，离线期间不可查看旧内容。"
                            self.showSessionRevokedGate(session: targetSession, reason: reason)
                            MetricsTracker.shared.markFirstRowInteractive()
                            completion?()
                            self.syncCoordinator.startAfterFirstFrame()
                            return
                        }
                        stats = try await self.service.fetchStats(session: targetSession)
                    }
                case .benchmarkSample:
                    stats = try await self.service.openAndPrepare()
                }

                let postStartupGeneration = self.viewGeneration
                let ownerKey = self.syncCoordinator.currentOwnerStorageKey
                let pageRes = try await self.service.fetchPage(session: targetSession, before: nil, limit: 60, isInitial: true)
                let aux = try await self.service.fetchBubblesAndDraftSnapshot(session: targetSession)

                guard idGen == self.syncCoordinator.identityGeneration,
                      ownerKey == self.syncCoordinator.currentOwnerStorageKey,
                      postStartupGeneration == self.viewGeneration,
                      targetSession == self.currentSession else {
                    self.droppedStaleCallbackCount += 1
                    completion?()
                    return
                }

                self.hideAuthGate()
                self.blocks = pageRes.page.blocks
                self.gaps = pageRes.page.gaps
                self.bubbles = aux.bubbles
                self.hasMoreAbove = pageRes.page.hasMore

                var cState = self.composerStates[targetSession] ?? SessionComposerState()
                cState.draftVersion = aux.draft.version
                if !cState.hasUnsavedEdits && cState.localEditRevision == 0 {
                    cState.draftText = aux.draft.text ?? ""
                    self.inputViewField.text = cState.draftText
                    self.updateComposerPlaceholder()
                    if !cState.draftText.isEmpty {
                        self.setComposerStatus("已恢复本机草稿（\(cState.draftText.count) 字）", tone: .normal)
                    }
                }
                self.composerStates[targetSession] = cState

                self.rebuildItems()
                self.collectionView.reloadData()
                self.collectionView.layoutIfNeeded()
                self.scrollToBottom(animated: false)
                self.updateViewportAnchor()
                self.syncMetrics(stats: stats)
                self.syncCoordinator.updateLocalPendingOutboxCount(UInt64(aux.bubbles.count))
                MetricsTracker.shared.markFirstRowInteractive()
                completion?()

                self.syncCoordinator.startAfterFirstFrame()
            } catch {
                let mapped = LiveFfiErrorMapper.map(error, defaultSession: targetSession)
                if case .offlineGrantExpired(let exp, let gen, _) = mapped {
                    self.syncCoordinator.triggerOfflineGrantLockout(expiresAtMs: exp, policyGeneration: gen)
                } else if case .reverifyRequired(let msg) = mapped {
                    self.syncCoordinator.triggerReverifyRequiredLockout(reason: msg)
                    self.syncCoordinator.startAfterFirstFrame()
                } else if case .sessionLocked(let lockedSession, let msg) = mapped {
                    self.revokedSessionsGuard.insert(lockedSession)
                    self.showSessionRevokedGate(session: lockedSession, reason: msg)
                    self.syncCoordinator.startAfterFirstFrame()
                } else {
                    self.setComposerStatus("打开副本失败: \(mapped.localizedDescription)", tone: .error)
                }
                completion?()
            }
        }
    }

    private func showAuthGate(title: String, detail: String, buttonTitle: String) {
        blocks.removeAll()
        gaps.removeAll()
        bubbles.removeAll()
        confirmedTasks.removeAll()
        items.removeAll()
        collectionView.reloadData()
        renderConfirmedTasksBar()

        let iconName: String
        let accent: UIColor
        let eyebrow: String
        let buttonIcon: String
        if title.contains("离线授权已过期") {
            iconName = "clock.badge.exclamationmark"
            accent = WovraTheme.amber
            eyebrow = "OFFLINE GRANT EXPIRED"
            buttonIcon = "arrow.clockwise"
        } else if title.contains("在线复核") {
            iconName = "checkmark.shield"
            accent = WovraTheme.accent
            eyebrow = "VERIFICATION REQUIRED"
            buttonIcon = "arrow.triangle.2.circlepath"
        } else if title.contains("授权已撤销") {
            iconName = "hand.raised.slash"
            accent = WovraTheme.danger
            eyebrow = "SESSION REVOKED"
            buttonIcon = "arrow.clockwise"
        } else if title.contains("暂无授权会话") {
            iconName = "lock.doc"
            accent = .secondaryLabel
            eyebrow = "NO AUTHORIZED SESSIONS"
            buttonIcon = "arrow.clockwise"
        } else {
            iconName = "qrcode.viewfinder"
            accent = WovraTheme.accent
            eyebrow = "WORKSPACE PAIRING"
            buttonIcon = "qrcode.viewfinder"
        }

        let iconCfg = UIImage.SymbolConfiguration(pointSize: 28, weight: .semibold)
        authGateIconView.image = UIImage(systemName: iconName, withConfiguration: iconCfg)
        authGateIconView.tintColor = accent
        authGateIconContainer.backgroundColor = accent.withAlphaComponent(0.13)
        authGateEyebrowLabel.text = eyebrow
        authGateEyebrowLabel.textColor = accent

        authGateTitleLabel.text = title
        let detailParagraph = NSMutableParagraphStyle()
        detailParagraph.lineSpacing = 4.0
        detailParagraph.alignment = .center
        authGateDetailLabel.attributedText = NSAttributedString(
            string: detail,
            attributes: [
                .font: UIFont.systemFont(ofSize: 14, weight: .regular),
                .foregroundColor: UIColor.secondaryLabel,
                .paragraphStyle: detailParagraph,
            ]
        )

        var cfg = authGatePrimaryButton.configuration ?? UIButton.Configuration.filled()
        cfg.title = buttonTitle
        cfg.cornerStyle = .large
        cfg.baseBackgroundColor = (accent == .secondaryLabel) ? WovraTheme.accent : accent
        cfg.baseForegroundColor = .white
        cfg.image = UIImage(systemName: buttonIcon, withConfiguration: UIImage.SymbolConfiguration(pointSize: 14, weight: .semibold))
        cfg.imagePadding = 7
        cfg.attributedTitle = AttributedString(
            buttonTitle,
            attributes: AttributeContainer([.font: UIFont.systemFont(ofSize: 15, weight: .semibold)])
        )
        authGatePrimaryButton.configuration = cfg
        authGateView.isHidden = false
        authGateScrollView.setContentOffset(.zero, animated: false)
        inputViewField.text = ""
        updateComposerPlaceholder()
        inputViewField.isEditable = false
        sendButton.isEnabled = false
        if case .needsPairing = startupAuthState {
            syncCoordinator.updateLocalPendingOutboxCount(0)
            metricsPanel.refresh()
        }
        restoreDefaultComposerStatus()
    }

    private func hideAuthGate() {
        authGateView.isHidden = true
        if !syncCoordinator.isRevoked && !isFrozenForIdentityChange {
            inputViewField.isEditable = true
            sendButton.isEnabled = true
        }
        restoreDefaultComposerStatus()
    }

    private func showSessionRevokedGate(session: String, reason: String) {
        dismissTransientChildControllers()
        clearFollowUpTarget()
        showAuthGate(
            title: "会话 \(session) 授权已撤销",
            detail: reason.isEmpty
                ? "该会话授权已撤销并已锁定，本地缓存已完成或正在等待清理，离线期间不可查看旧内容。请联网刷新授权或切换至其他授权会话。"
                : reason,
            buttonTitle: "联网刷新授权"
        )
    }

    @objc private func tappedAuthGatePrimary() {
        if syncCoordinator.hasNoAuthorizedSessions || syncCoordinator.isSessionRevoked(currentSession) {
            Task { @MainActor [weak self] in
                _ = await self?.syncCoordinator.manualRefresh()
            }
            return
        }
        if syncCoordinator.isReverifyRequiredLocked || syncCoordinator.isOfflineGrantLocked || {
            if case .offlineGrantExpired = startupAuthState { return true }
            if case .reverifyRequired = startupAuthState { return true }
            return false
        }() {
            Task { @MainActor [weak self] in
                guard let self else { return }
                let status = await self.syncCoordinator.connectAndSync(reason: "refresh-reverify-or-grant")
                if status.connected
                    && !self.syncCoordinator.isOfflineGrantLocked
                    && !self.syncCoordinator.isReverifyRequiredLocked
                    && !self.syncCoordinator.hasNoAuthorizedSessions {
                    self.hideAuthGate()
                    await self.reloadCurrentSession(expectedGeneration: self.viewGeneration, scrollToBottom: true)
                } else if !self.syncCoordinator.isReverifyRequiredLocked {
                    self.tappedPairing()
                }
            }
        } else {
            tappedPairing()
        }
    }

    // MARK: - Session Switching with Zero-Drop Serial Draft Flush & Zero Revoked Write-Back (R2 P0-4, P0-6)

    @MainActor
    func switchSession(
        to newSession: String,
        simulatedFetchDelayNs: UInt64 = 0,
        skipPreservingOldSessionDraft: Bool = false
    ) async {
        guard !syncCoordinator.isRevoked, !isFrozenForIdentityChange else { return }
        let grantOk = await syncCoordinator.verifyOfflineGrantNow()
        guard grantOk else { return }

        let oldSession = currentSession
        let oldWasRevoked = skipPreservingOldSessionDraft || revokedSessionsGuard.contains(oldSession)

        if oldSession != newSession {
            cancelAllActiveUploads()
            stagedAttachments.removeAll()
            attachmentsByTurnId.removeAll()
            renderStagedAttachmentsStrip()
        }

        // R2 P0-4, R2 P0-6, R3 P0-5 & R4 P0-2:
        // - If oldSession was just revoked, NEVER write back its input to memory or disk!
        // - Programmatic disk refills NEVER count as user edits; flush ONLY genuine unsaved user edits
        //   (`hasUnsavedEdits` strictly excludes text already persisted, in-flight, or consumed by send!).
        if oldSession != newSession && !oldWasRevoked {
            if let oldState = composerStates[oldSession], oldState.hasUnsavedEdits {
                flushUnsavedDraftImmediately(for: oldSession)
            }
        }

        // Gate 2 R5 P0-1: Never clear `revokedSessionsGuard` or read SQLite for a session that is revoked / pending wipe!
        if syncCoordinator.isSessionRevoked(newSession) {
            revokedSessionsGuard.insert(newSession)
            currentSession = newSession
            viewGeneration = await syncCoordinator.switchSessionAndSubscribe(to: newSession)
            updateNavTitle()
            heightCache.clear()
            showSessionRevokedGate(
                session: newSession,
                reason: syncCoordinator.lastSessionRevokedNotice?.reason
                    ?? "该会话授权已撤销并已锁定，离线期间不可查看旧内容。"
            )
            return
        }

        revokedSessionsGuard.remove(newSession)
        currentSession = newSession
        let targetState = composerStates[newSession] ?? SessionComposerState()
        composerStates[newSession] = targetState
        // Immediately replace input box with newSession's latest in-memory draft (prevents A->B leakage!).
        inputViewField.text = targetState.draftText
        updateComposerPlaceholder()
        let capturedEditRev = targetState.localEditRevision

        viewGeneration = await syncCoordinator.switchSessionAndSubscribe(to: newSession)
        let myGeneration = viewGeneration
        updateNavTitle()
        heightCache.clear()
        clearFollowUpTarget()

        confirmedTasks = syncCoordinator.tasksForActiveSession()
        renderConfirmedTasksBar()

        if simulatedFetchDelayNs > 0 {
            try? await Task.sleep(nanoseconds: simulatedFetchDelayNs)
        }
        await reloadCurrentSession(
            expectedGeneration: myGeneration,
            scrollToBottom: true,
            capturedEditRevision: capturedEditRev
        )
    }

    @MainActor
    func reloadCurrentSession(
        expectedGeneration: UInt64,
        scrollToBottom shouldScroll: Bool,
        capturedEditRevision: UInt64? = nil
    ) async {
        guard !syncCoordinator.isRevoked, !isFrozenForIdentityChange else { return }
        let grantOk = await syncCoordinator.verifyOfflineGrantNow()
        guard grantOk else { return }
        guard expectedGeneration == viewGeneration else {
            droppedStaleCallbackCount += 1
            return
        }
        let targetSession = currentSession
        if syncCoordinator.isSessionRevoked(targetSession) {
            revokedSessionsGuard.insert(targetSession)
            showSessionRevokedGate(
                session: targetSession,
                reason: syncCoordinator.lastSessionRevokedNotice?.reason
                    ?? "该会话授权已撤销并已锁定，离线期间不可查看旧内容。"
            )
            return
        }
        let capturedIdGen = syncCoordinator.identityGeneration
        let capturedOwnerKey = syncCoordinator.currentOwnerStorageKey
        let expectedEditRev = capturedEditRevision ?? (composerStates[targetSession]?.localEditRevision ?? 0)
        do {
            let pageRes = try await service.fetchPage(session: targetSession, before: nil, limit: 60, isInitial: false)
            let aux = try await service.fetchBubblesAndDraftSnapshot(session: targetSession)
            guard capturedIdGen == syncCoordinator.identityGeneration,
                  capturedOwnerKey == syncCoordinator.currentOwnerStorageKey,
                  expectedGeneration == viewGeneration,
                  targetSession == currentSession else {
                droppedStaleCallbackCount += 1
                return
            }
            blocks = pageRes.page.blocks
            gaps = pageRes.page.gaps
            bubbles = aux.bubbles
            hasMoreAbove = pageRes.page.hasMore

            // R2 P0-6 & R4 P0-2:
            // - NEVER overwrite in-memory unsaved edits with older disk draft when switching back quickly!
            // - While a send is in-flight (`sendingEditRevision > 0`), NEVER let a pre-commit disk read
            //   overwrite the composer or count as a new user edit!
            // - Programmatic refill from disk updates `draftText` & `inputViewField.text` WITHOUT bumping `localEditRevision`.
            var state = composerStates[targetSession] ?? SessionComposerState()
            if state.sendingEditRevision == 0 && !state.hasUnsavedEdits && state.localEditRevision == expectedEditRev {
                state.draftVersion = aux.draft.version
                let diskDraft = aux.draft.text ?? ""
                state.draftText = diskDraft
                inputViewField.text = diskDraft
                updateComposerPlaceholder()
            } else {
                state.draftVersion = max(state.draftVersion, aux.draft.version)
            }
            composerStates[targetSession] = state

            confirmedTasks = syncCoordinator.tasksForActiveSession()
            renderConfirmedTasksBar()

            rebuildItems()
            collectionView.reloadData()
            collectionView.layoutIfNeeded()
            if shouldScroll {
                scrollToBottom(animated: false)
            }
            updateViewportAnchor()
            syncCoordinator.updateLocalPendingOutboxCount(UInt64(aux.bubbles.count))
            if let stats = try? await service.fetchStats(session: targetSession) {
                syncMetrics(stats: stats)
            }
            if syncCoordinator.isOnline && workbenchService.isWorkbenchSupported {
                Task { @MainActor [weak self] in
                    await self?.refreshSessionAttachments(sessionId: targetSession, expectedGeneration: expectedGeneration)
                }
            }
        } catch {
            guard capturedIdGen == syncCoordinator.identityGeneration,
                  expectedGeneration == viewGeneration else {
                droppedStaleCallbackCount += 1
                return
            }
            let mapped = LiveFfiErrorMapper.map(error, defaultSession: targetSession)
            if case .offlineGrantExpired(let exp, let gen, _) = mapped {
                syncCoordinator.triggerOfflineGrantLockout(expiresAtMs: exp, policyGeneration: gen)
            } else if case .reverifyRequired(let msg) = mapped {
                syncCoordinator.triggerReverifyRequiredLockout(reason: msg)
            } else if case .sessionLocked(let lockedSession, let msg) = mapped {
                revokedSessionsGuard.insert(lockedSession)
                showSessionRevokedGate(session: lockedSession, reason: msg)
            } else {
                setComposerStatus("刷新会话失败: \(mapped.localizedDescription)", tone: .error)
            }
        }
    }

    /// Waits for all queued per-session serial operations (draft saves & sends) to complete durably.
    @MainActor
    func waitForAllPendingDraftSaves() async {
        let sessions = Array(composerStates.keys)
        for s in sessions {
            if let state = composerStates[s], state.hasUnsavedEdits {
                flushUnsavedDraftImmediately(for: s)
            }
        }
        let tails = composerStates.values.compactMap(\.serialOperationTail)
        for tail in tails {
            await tail.value
        }
    }

    // MARK: - Confirmed Formal Task Bar (P1-5, R2 P1-3)

    private func renderConfirmedTasksBar() {
        confirmedTasksStack.arrangedSubviews.forEach { $0.removeFromSuperview() }
        let activeTasks = confirmedTasks.filter { !$0.isTerminal }
        guard !activeTasks.isEmpty else {
            confirmedTasksBar.isHidden = true
            confirmedTasksBarHeightConstraint?.constant = 0
            return
        }

        confirmedTasksBar.isHidden = false
        let isCompactHeight = (traitCollection.verticalSizeClass == .compact) || (view.bounds.height > 0 && view.bounds.height < 500)
        confirmedTasksBarHeightConstraint?.constant = isCompactHeight ? 44 : 50

        let hairline = WovraTheme.hairline.resolvedColor(with: traitCollection).cgColor
        for (idx, task) in activeTasks.enumerated() {
            // 44pt-tall container ensures real >=44x44pt non-overlapping hit targets while rendering a sleek 36pt visual pill.
            let chipContainer = UIView()
            chipContainer.translatesAutoresizingMaskIntoConstraints = false

            let pillBg = UIView()
            pillBg.tag = 9001
            pillBg.backgroundColor = WovraTheme.surface
            pillBg.layer.cornerRadius = 18
            pillBg.layer.cornerCurve = .continuous
            pillBg.layer.borderWidth = 0.5
            pillBg.layer.borderColor = hairline
            pillBg.isUserInteractionEnabled = false
            pillBg.translatesAutoresizingMaskIntoConstraints = false

            let dot = UIView()
            dot.backgroundColor = WovraTheme.online
            dot.layer.cornerRadius = 3
            dot.translatesAutoresizingMaskIntoConstraints = false

            let lbl = UILabel()
            lbl.font = .monospacedSystemFont(ofSize: 11, weight: .semibold)
            lbl.textColor = .label
            lbl.text = "\(task.taskId.prefix(12)) · \(task.state) · r\(task.rev)"

            let fuBtn = AccessibleTouchButton(type: .system)
            var fuCfg = UIButton.Configuration.tinted()
            fuCfg.cornerStyle = .capsule
            fuCfg.buttonSize = .mini
            fuCfg.baseForegroundColor = WovraTheme.accent
            fuCfg.baseBackgroundColor = WovraTheme.accent
            fuCfg.background.backgroundInsets = NSDirectionalEdgeInsets(top: 9, leading: 0, bottom: 9, trailing: 0)
            fuCfg.contentInsets = NSDirectionalEdgeInsets(top: 12, leading: 10, bottom: 12, trailing: 10)
            fuCfg.attributedTitle = AttributedString(
                "追问",
                attributes: AttributeContainer([.font: UIFont.systemFont(ofSize: 11, weight: .semibold)])
            )
            fuBtn.configuration = fuCfg
            fuBtn.tag = idx
            fuBtn.addTarget(self, action: #selector(tappedConfirmedTaskFollowUp(_:)), for: .touchUpInside)

            let cancelBtn = AccessibleTouchButton(type: .system)
            var cCfg = UIButton.Configuration.tinted()
            cCfg.cornerStyle = .capsule
            cCfg.buttonSize = .mini
            cCfg.baseForegroundColor = WovraTheme.danger
            cCfg.baseBackgroundColor = WovraTheme.danger
            cCfg.background.backgroundInsets = NSDirectionalEdgeInsets(top: 9, leading: 0, bottom: 9, trailing: 0)
            cCfg.contentInsets = NSDirectionalEdgeInsets(top: 12, leading: 10, bottom: 12, trailing: 10)
            cCfg.attributedTitle = AttributedString(
                "取消",
                attributes: AttributeContainer([.font: UIFont.systemFont(ofSize: 11, weight: .semibold)])
            )
            cancelBtn.configuration = cCfg
            cancelBtn.tag = idx
            cancelBtn.addTarget(self, action: #selector(tappedConfirmedTaskCancel(_:)), for: .touchUpInside)

            let row = UIStackView(arrangedSubviews: [dot, lbl, fuBtn, cancelBtn])
            row.axis = .horizontal
            row.spacing = 7
            row.setCustomSpacing(10, after: fuBtn)
            row.alignment = .center
            row.translatesAutoresizingMaskIntoConstraints = false

            chipContainer.addSubview(pillBg)
            chipContainer.addSubview(row)

            NSLayoutConstraint.activate([
                chipContainer.heightAnchor.constraint(equalToConstant: 44),

                pillBg.leadingAnchor.constraint(equalTo: chipContainer.leadingAnchor),
                pillBg.trailingAnchor.constraint(equalTo: chipContainer.trailingAnchor),
                pillBg.centerYAnchor.constraint(equalTo: chipContainer.centerYAnchor),
                pillBg.heightAnchor.constraint(equalToConstant: 36),

                dot.widthAnchor.constraint(equalToConstant: 6),
                dot.heightAnchor.constraint(equalToConstant: 6),

                fuBtn.heightAnchor.constraint(equalToConstant: 44),
                fuBtn.widthAnchor.constraint(greaterThanOrEqualToConstant: 48),
                cancelBtn.heightAnchor.constraint(equalToConstant: 44),
                cancelBtn.widthAnchor.constraint(greaterThanOrEqualToConstant: 48),

                row.topAnchor.constraint(equalTo: chipContainer.topAnchor),
                row.bottomAnchor.constraint(equalTo: chipContainer.bottomAnchor),
                row.leadingAnchor.constraint(equalTo: chipContainer.leadingAnchor, constant: 12),
                row.trailingAnchor.constraint(equalTo: chipContainer.trailingAnchor, constant: -6),
            ])

            confirmedTasksStack.addArrangedSubview(chipContainer)
        }
    }

    @objc private func tappedConfirmedTaskFollowUp(_ sender: UIButton) {
        let activeTasks = confirmedTasks.filter { !$0.isTerminal }
        guard sender.tag >= 0, sender.tag < activeTasks.count else { return }
        startFollowUpOnConfirmedTask(activeTasks[sender.tag])
    }

    @objc private func tappedConfirmedTaskCancel(_ sender: UIButton) {
        let activeTasks = confirmedTasks.filter { !$0.isTerminal }
        guard sender.tag >= 0, sender.tag < activeTasks.count else { return }
        let task = activeTasks[sender.tag]
        Task { @MainActor [weak self] in
            _ = await self?.cancelConfirmedTask(task)
        }
    }

    func startFollowUpOnConfirmedTask(_ task: SessionTaskRef) {
        guard !syncCoordinator.isRevoked, !isFrozenForIdentityChange else { return }
        if metricsPanel.isExpanded {
            metricsPanel.setExpanded(false)
        }
        followUpTargetTask = task.taskId
        followUpExpectedRev = task.rev
        configureModeBadge(title: "追问 \(task.taskId.prefix(12)) r\(task.rev) ✕")
        setComposerStatus("追问正式任务 · expected_rev=\(task.rev)", tone: .normal)
        inputViewField.becomeFirstResponder()
    }

    /// Gate 2 R2 P1-3: Cancels confirmed formal task (including Desktop-created tasks!) via `cancelTask(taskId:expectedRev:)`
    /// and reports authentic outcome (never fakes success on `.notFound`).
    @MainActor
    @discardableResult
    func cancelConfirmedTask(_ task: SessionTaskRef) async -> FfiCancelOutcome? {
        guard !syncCoordinator.isRevoked, !isFrozenForIdentityChange else { return nil }
        let targetSession = currentSession
        let targetGen = viewGeneration
        let idGen = syncCoordinator.identityGeneration
        do {
            let outcome = try await syncCoordinator.cancelConfirmedTask(task)
            guard idGen == syncCoordinator.identityGeneration,
                  targetGen == viewGeneration,
                  targetSession == currentSession else {
                droppedStaleCallbackCount += 1
                return outcome
            }
            let msg: String
            switch outcome {
            case .withdrawn:
                msg = "已撤回待发任务 (\(task.taskId.prefix(12)))"
            case .queued:
                msg = "已提交正式任务取消 (\(task.taskId.prefix(12)) r\(task.rev))"
            case .notFound:
                msg = "取消失败：未找到正式任务 \(task.taskId.prefix(12)) 或已终态"
            }
            lastCancelStatusMessage = msg
            setComposerStatus(msg, tone: outcome == .notFound ? .warning : .normal)
            confirmedTasks = syncCoordinator.tasksForActiveSession()
            renderConfirmedTasksBar()
            return outcome
        } catch {
            if idGen == syncCoordinator.identityGeneration && targetGen == viewGeneration {
                let mapped = LiveFfiErrorMapper.map(error, defaultSession: targetSession)
                let msg = "取消正式任务失败: \(mapped.localizedDescription)"
                lastCancelStatusMessage = msg
                setComposerStatus(msg, tone: .error)
            }
            return nil
        }
    }

    // MARK: - Pagination & Anchor Pinning (M0 Baseline + R2 P0-2 Offline Grant Guard)

    @discardableResult
    func loadOlderPage() async -> Double? {
        guard !syncCoordinator.isRevoked, !isFrozenForIdentityChange, !isLoadingPage, hasMoreAbove else { return nil }
        let grantOk = await syncCoordinator.verifyOfflineGrantNow()
        guard grantOk else { return nil }

        let earliestOrd = blocks.first?.ord
        let targetSession = currentSession
        let targetGeneration = viewGeneration
        let idGen = syncCoordinator.identityGeneration
        let ownerKey = syncCoordinator.currentOwnerStorageKey
        isLoadingPage = true
        defer { isLoadingPage = false }

        let totalStart = CFAbsoluteTimeGetCurrent()
        do {
            let res = try await service.fetchPage(session: targetSession, before: earliestOrd, limit: 60, isInitial: false)
            guard idGen == syncCoordinator.identityGeneration,
                  ownerKey == syncCoordinator.currentOwnerStorageKey,
                  targetGeneration == viewGeneration,
                  targetSession == currentSession else {
                droppedStaleCallbackCount += 1
                return nil
            }
            hasMoreAbove = res.page.hasMore
            guard !res.page.blocks.isEmpty || !res.page.gaps.isEmpty else { return nil }

            let anchor = captureTopVisibleAnchor()
            mergeOlder(blocks: res.page.blocks, gaps: res.page.gaps)
            rebuildItems()

            CATransaction.begin()
            CATransaction.setDisableActions(true)
            collectionView.reloadData()
            collectionView.layoutIfNeeded()

            var driftPt: Double = 0.0
            if let anchor,
               let newIndex = items.firstIndex(where: { $0.itemId == anchor.itemId }),
               let newAttrs = collectionView.layoutAttributesForItem(at: IndexPath(item: newIndex, section: 0)) {
                let targetOffsetY = newAttrs.frame.minY - anchor.visualY
                let maxOffsetY = max(0, collectionView.contentSize.height - collectionView.bounds.height)
                let clampedY = min(max(0, targetOffsetY), maxOffsetY)
                collectionView.contentOffset.y = clampedY
                let actualVisualY = newAttrs.frame.minY - collectionView.contentOffset.y
                driftPt = abs(Double(actualVisualY - anchor.visualY))
            }
            CATransaction.commit()

            let elapsedMs = (CFAbsoluteTimeGetCurrent() - totalStart) * 1000.0
            MetricsTracker.shared.recordPageUp(durationMs: elapsedMs, anchorDriftPt: driftPt)
            updateViewportAnchor()
            if let stats = try? await service.fetchStats(session: targetSession) {
                syncMetrics(stats: stats)
            }
            return driftPt
        } catch {
            let mapped = LiveFfiErrorMapper.map(error, defaultSession: targetSession)
            if case .offlineGrantExpired(let exp, let gen, _) = mapped {
                syncCoordinator.triggerOfflineGrantLockout(expiresAtMs: exp, policyGeneration: gen)
            } else {
                setComposerStatus("翻页失败: \(mapped.localizedDescription)", tone: .error)
            }
            return nil
        }
    }

    private func captureTopVisibleAnchor() -> (itemId: String, visualY: CGFloat)? {
        let visiblePaths = collectionView.indexPathsForVisibleItems.sorted()
        guard let firstPath = visiblePaths.first,
              firstPath.item < items.count,
              let attrs = collectionView.layoutAttributesForItem(at: firstPath) else {
            return nil
        }
        return (items[firstPath.item].itemId, attrs.frame.minY - collectionView.contentOffset.y)
    }

    private func mergeOlder(blocks older: [FfiBlock], gaps olderGaps: [FfiOrdRange]) {
        var byOrd: [UInt64: FfiBlock] = [:]
        for b in older { byOrd[b.ord] = b }
        for b in blocks { byOrd[b.ord] = b }
        blocks = byOrd.values.sorted { $0.ord < $1.ord }

        var gapMap: [UInt64: FfiOrdRange] = [:]
        for g in gaps { gapMap[g.start] = g }
        for g in olderGaps { gapMap[g.start] = g }
        gaps = gapMap.values.sorted { $0.start < $1.start }
    }

    private func rebuildItems() {
        var result: [TimelineItem] = []
        result.reserveCapacity(blocks.count + gaps.count + bubbles.count)

        let minLoaded = blocks.first?.ord ?? 0
        var gapIdx = 0
        let sortedGaps = gaps.sorted { $0.start < $1.start }

        for block in blocks {
            while gapIdx < sortedGaps.count && sortedGaps[gapIdx].end < block.ord {
                let g = sortedGaps[gapIdx]
                if g.end + 1 >= minLoaded {
                    result.append(.gap(g))
                }
                gapIdx += 1
            }
            result.append(.block(block))
        }
        while gapIdx < sortedGaps.count {
            let g = sortedGaps[gapIdx]
            if g.end + 1 >= minLoaded {
                result.append(.gap(g))
            }
            gapIdx += 1
        }
        for bubble in bubbles {
            result.append(.bubble(bubble))
        }
        items = result
    }

    private func scrollToBottom(animated: Bool) {
        guard !items.isEmpty else { return }
        let last = IndexPath(item: items.count - 1, section: 0)
        collectionView.scrollToItem(at: last, at: .bottom, animated: animated)
    }

    private func updateViewportAnchor() {
        let firstOrd = collectionView.indexPathsForVisibleItems
            .sorted()
            .compactMap { idx -> UInt64? in
                guard idx.item < items.count else { return nil }
                return items[idx.item].blockOrd
            }
            .first
        service.setViewport(session: currentSession, firstVisibleOrd: firstOrd)
    }

    private func syncMetrics(stats: FfiReplicaStats) {
        MetricsTracker.shared.updateCounts(
            loadedBlocks: blocks.count,
            heightCache: heightCache.count,
            presentBlocks: stats.presentBlocks,
            maxOrd: stats.maxOrd,
            gaps: stats.gapCount,
            dbBytes: stats.dbBytes,
            walBytes: stats.walBytes,
            shmBytes: stats.shmBytes
        )
    }

    // MARK: - Full-Window Device Revocation Lockout (P0-4)

    @MainActor
    func presentRevokedLockout(reason: String) {
        presentedViewController?.dismiss(animated: false)
        navigationController?.presentedViewController?.dismiss(animated: false)
        cancelAllActiveUploads()
        stagedAttachments.removeAll()
        attachmentsByTurnId.removeAll()
        renderStagedAttachmentsStrip()

        blocks.removeAll()
        gaps.removeAll()
        bubbles.removeAll()
        confirmedTasks.removeAll()
        items.removeAll()
        heightCache.clear()
        for key in composerStates.keys {
            composerStates[key]?.debounceTask?.cancel()
            composerStates[key]?.serialOperationTail?.cancel()
        }
        composerStates.removeAll()
        inputViewField.text = ""
        updateComposerPlaceholder()
        inputViewField.isEditable = false
        sendButton.isEnabled = false
        navigationItem.leftBarButtonItem?.isEnabled = false
        navigationItem.rightBarButtonItems?.forEach { $0.isEnabled = false }
        renderConfirmedTasksBar()
        collectionView.reloadData()

        let cleanupErr = syncCoordinator.lastRevocationCleanupError
        if let existing = revokedOverlayView {
            existing.configure(reason: reason, cleanupPendingError: cleanupErr)
            return
        }

        let overlay = RevokedLockoutView()
        overlay.configure(reason: reason, cleanupPendingError: cleanupErr)
        overlay.translatesAutoresizingMaskIntoConstraints = false
        overlay.onRepairTapped = { [weak self] in
            self?.beginRepairingAfterRevocation()
        }
        overlay.onRetryCleanupTapped = { [weak self] in
            Task { @MainActor [weak self] in
                guard let self else { return }
                let ok = await self.syncCoordinator.retryPendingRevocationCleanup()
                self.revokedOverlayView?.configure(
                    reason: reason,
                    cleanupPendingError: ok ? nil : self.syncCoordinator.lastRevocationCleanupError
                )
            }
        }

        let hostView = view.window ?? navigationController?.view ?? view!
        hostView.addSubview(overlay)
        NSLayoutConstraint.activate([
            overlay.topAnchor.constraint(equalTo: hostView.topAnchor),
            overlay.bottomAnchor.constraint(equalTo: hostView.bottomAnchor),
            overlay.leadingAnchor.constraint(equalTo: hostView.leadingAnchor),
            overlay.trailingAnchor.constraint(equalTo: hostView.trailingAnchor),
        ])
        revokedOverlayView = overlay
    }

    private func beginRepairingAfterRevocation() {
        syncCoordinator.resetAfterRevocationForRepairing()
        guard !syncCoordinator.isRevoked else { return }
        let pairingVC = PairingViewController(syncCoordinator: syncCoordinator)
        pairingVC.onPairingCompleted = { [weak self] _ in
            guard let self else { return }
            self.revokedOverlayView?.removeFromSuperview()
            self.revokedOverlayView = nil
            self.inputViewField.isEditable = true
            self.sendButton.isEnabled = true
            self.navigationItem.leftBarButtonItem?.isEnabled = true
            self.navigationItem.rightBarButtonItems?.forEach { $0.isEnabled = true }
            self.bootstrap()
        }
        let nav = UINavigationController(rootViewController: pairingVC)
        present(nav, animated: true)
    }

    // MARK: - Submit Composer Text (R3 P0-5 Unified Serial Queue + consumedEditRevision Guard)

    @MainActor
    @discardableResult
    func submitComposerText(simulatedSendDelayNs: UInt64 = 0) async -> Bool {
        guard !syncCoordinator.isRevoked, !isFrozenForIdentityChange else {
            setComposerStatus("当前状态禁止发送", tone: .error)
            return false
        }
        guard uploadingAttachmentCount == 0 else {
            setComposerStatus("附件正在上传，请稍候发送", tone: .warning)
            return false
        }
        let grantOk = await syncCoordinator.verifyOfflineGrantNow()
        guard grantOk else { return false }

        let rawText = inputViewField.text ?? ""
        let currentStaged = stagedAttachments
        let text = WorkbenchLogic.synthesizeAttachmentPrompt(text: rawText, attachments: currentStaged)
        guard !text.isEmpty else { return false }

        let targetSession = currentSession
        guard !revokedSessionsGuard.contains(targetSession), !syncCoordinator.isSessionRevoked(targetSession) else {
            setComposerStatus("当前会话授权已撤销，禁止发送", tone: .error)
            return false
        }
        let targetGeneration = viewGeneration
        let capturedIdGen = syncCoordinator.identityGeneration
        let capturedOwnerKey = syncCoordinator.currentOwnerStorageKey
        let targetTask = followUpTargetTask
        let targetExpectedRev = followUpExpectedRev

        var state = composerStates[targetSession] ?? SessionComposerState()
        state.debounceTask?.cancel()
        state.debounceTask = nil
        let capturedEditRev = state.localEditRevision
        // Mark this revision as currently in-flight for send so switching session / backgrounding
        // while send is in-flight NEVER flushes the being-sent text back as a draft! (R3 P0-5)
        state.sendingEditRevision = max(state.sendingEditRevision, capturedEditRev)

        let commandId: String
        if let existingCmd = state.pendingIntentCommandId {
            commandId = existingCmd
        } else {
            commandId = ReplicaService.makeCommandId(prefix: targetTask == nil ? "ios-cmd" : "ios-fu")
            state.pendingIntentCommandId = commandId
        }
        let taskId: String
        if let existingFollowUp = targetTask {
            taskId = existingFollowUp
        } else if let existingTask = state.pendingIntentTaskId {
            taskId = existingTask
        } else {
            taskId = ReplicaService.makeTaskId(prefix: "ios-task")
            state.pendingIntentTaskId = taskId
        }

        let prevTail = state.serialOperationTail
        var resultSuccess = false

        // Chain send onto the SAME per-session serial operation queue as draft saves! (R3 P0-5)
        let sendTask = Task { @MainActor [weak self] in
            if let prevTail {
                await prevTail.value
            }
            guard !Task.isCancelled, let self else { return }
            guard capturedIdGen == self.syncCoordinator.identityGeneration,
                  capturedOwnerKey == self.syncCoordinator.currentOwnerStorageKey,
                  targetSession == self.currentSession,
                  !self.syncCoordinator.isRevoked,
                  !self.revokedSessionsGuard.contains(targetSession),
                  !self.syncCoordinator.isSessionRevoked(targetSession),
                  self.uploadingAttachmentCount == 0 else {
                self.droppedStaleCallbackCount += 1
                return
            }

            if simulatedSendDelayNs > 0 {
                try? await Task.sleep(nanoseconds: simulatedSendDelayNs)
                guard !Task.isCancelled,
                      capturedIdGen == self.syncCoordinator.identityGeneration,
                      capturedOwnerKey == self.syncCoordinator.currentOwnerStorageKey,
                      !self.syncCoordinator.isRevoked,
                      !self.revokedSessionsGuard.contains(targetSession),
                      !self.syncCoordinator.isSessionRevoked(targetSession) else {
                    self.droppedStaleCallbackCount += 1
                    return
                }
            }

            let capturedDraftVersion = self.composerStates[targetSession]?.draftVersion ?? 0
            let stagedIdsToBind = currentStaged.map(\.attachmentId)
            var didBindAttachments = false
            do {
                var boundAttachments: [V2Attachment] = []
                if !stagedIdsToBind.isEmpty {
                    boundAttachments = try await self.workbenchService.bindTurnAttachments(
                        sessionId: targetSession,
                        turnId: commandId,
                        attachmentIds: stagedIdsToBind
                    )
                    didBindAttachments = true
                }

                let commitMs: Double
                let committedCommandId: String
                let authoritativeDraftVersion: UInt64

                if let task = targetTask {
                    let res = try await self.service.followUpWithDraftVersion(
                        session: targetSession,
                        task: task,
                        text: text,
                        expectedRev: targetExpectedRev,
                        expectedDraftVersion: capturedDraftVersion,
                        commandId: commandId
                    )
                    commitMs = res.commitMs
                    committedCommandId = res.bubble.commandId
                    authoritativeDraftVersion = res.draftVersion
                } else {
                    let res = try await self.service.sendWithDraftVersion(
                        session: targetSession,
                        task: taskId,
                        text: text,
                        expectedDraftVersion: capturedDraftVersion,
                        commandId: commandId
                    )
                    commitMs = res.commitMs
                    committedCommandId = res.bubble.commandId
                    authoritativeDraftVersion = res.draftVersion
                }

                resultSuccess = true

                if !boundAttachments.isEmpty {
                    self.attachmentsByTurnId[committedCommandId] = boundAttachments
                    if targetSession == self.currentSession {
                        self.stagedAttachments.removeAll { stagedIdsToBind.contains($0.attachmentId) }
                        self.renderStagedAttachmentsStrip()
                    }
                }

                guard capturedIdGen == self.syncCoordinator.identityGeneration,
                      capturedOwnerKey == self.syncCoordinator.currentOwnerStorageKey else {
                    self.droppedStaleCallbackCount += 1
                    return
                }

                var postState = self.composerStates[targetSession] ?? SessionComposerState()
                postState.pendingIntentCommandId = nil
                postState.pendingIntentTaskId = nil
                postState.draftVersion = authoritativeDraftVersion
                // Advance consumedEditRevision so NO stale save can EVER rewrite the sent text as draft! (R3 P0-5)
                postState.consumedEditRevision = max(postState.consumedEditRevision, capturedEditRev)
                if postState.sendingEditRevision == capturedEditRev {
                    postState.sendingEditRevision = 0
                }

                let inputUnmodified = (postState.localEditRevision == capturedEditRev)
                if inputUnmodified {
                    postState.draftText = ""
                    postState.persistedEditRevision = max(postState.persistedEditRevision, capturedEditRev)
                }
                self.composerStates[targetSession] = postState

                // R4 P0-2: Clear visible input whenever `targetSession` is currently displayed — EVEN IF
                // the user round-tripped A -> B -> A (which bumped `viewGeneration`) — provided NO newer
                // user edit occurred since send began!
                if targetSession == self.currentSession {
                    if inputUnmodified {
                        self.inputViewField.text = ""
                        self.updateComposerPlaceholder()
                    }
                    if targetGeneration == self.viewGeneration {
                        self.clearFollowUpTarget()
                    }
                    self.lastDiskFullAlertMessage = nil
                    self.setComposerStatus(
                        targetTask != nil
                            ? String(format: "追问已落盘 (%.2fms) · task:%@", commitMs, taskId)
                            : String(format: "待发气泡已落盘 (%.2fms) · %@", commitMs, committedCommandId),
                        tone: .normal
                    )

                    let liveViewGen = self.viewGeneration
                    let aux = try await self.service.fetchBubblesAndDraftSnapshot(session: targetSession)
                    if capturedIdGen == self.syncCoordinator.identityGeneration
                        && liveViewGen == self.viewGeneration
                        && targetSession == self.currentSession {
                        self.bubbles = aux.bubbles
                        self.rebuildItems()
                        self.collectionView.reloadData()
                        self.collectionView.layoutIfNeeded()
                        self.scrollToBottom(animated: true)
                        self.syncCoordinator.updateLocalPendingOutboxCount(UInt64(aux.bubbles.count))
                        if let stats = try? await self.service.fetchStats(session: targetSession) {
                            self.syncMetrics(stats: stats)
                        }
                    }
                } else {
                    self.droppedStaleCallbackCount += 1
                }

                if self.syncCoordinator.isOnline {
                    Task { @MainActor [weak self] in
                        _ = await self?.syncCoordinator.syncNow(reason: "after-send")
                    }
                }
            } catch {
                if didBindAttachments {
                    _ = try? await self.workbenchService.unbindTurnAttachments(
                        sessionId: targetSession,
                        turnId: commandId
                    )
                }
                if var failedState = self.composerStates[targetSession],
                   failedState.sendingEditRevision == capturedEditRev {
                    failedState.sendingEditRevision = 0
                    self.composerStates[targetSession] = failedState
                }
                guard capturedIdGen == self.syncCoordinator.identityGeneration else {
                    self.droppedStaleCallbackCount += 1
                    return
                }
                let mapped = LiveFfiErrorMapper.map(error, defaultSession: targetSession)
                switch mapped {
                case .diskFull(let detail):
                    let alertMsg = "本机存储空间不足，已保留输入框草稿内容不丢失。请清理存储空间后重试。\n(\(detail))"
                    self.lastDiskFullAlertMessage = alertMsg
                    if targetGeneration == self.viewGeneration && targetSession == self.currentSession {
                        self.setComposerStatus("本机空间不足 · 草稿已保留未丢失", tone: .error)
                        self.presentDiskFullAlert(message: alertMsg)
                    }
                case .offlineGrantExpired(let exp, let gen, _):
                    self.syncCoordinator.triggerOfflineGrantLockout(expiresAtMs: exp, policyGeneration: gen)
                case .reverifyRequired(let msg):
                    self.syncCoordinator.triggerReverifyRequiredLockout(reason: msg)
                case .deviceRevoked(let msg):
                    await self.syncCoordinator.handleDeviceRevocation(reason: msg)
                case .sessionLocked(let s, let msg):
                    await self.syncCoordinator.handleSessionRevocation(session: s, reason: msg)
                case .permissionDenied(let msg):
                    self.lastPermissionDeniedBanner = msg
                    if targetGeneration == self.viewGeneration && targetSession == self.currentSession {
                        self.setComposerStatus("权限不足（草稿已保留）：\(msg)", tone: .error)
                    }
                case .versionConflict(let currentRev, _, _, _):
                    if var liveState = self.composerStates[targetSession] {
                        liveState.draftVersion = currentRev
                        self.composerStates[targetSession] = liveState
                    }
                    if targetGeneration == self.viewGeneration && targetSession == self.currentSession {
                        self.setComposerStatus("草稿版本已更新（输入已保留），请重试发送", tone: .warning)
                    }
                default:
                    if targetGeneration == self.viewGeneration && targetSession == self.currentSession {
                        self.setComposerStatus("提交失败（输入已保留）: \(mapped.localizedDescription)", tone: .error)
                    }
                }
            }
        }

        state.serialOperationTail = sendTask
        composerStates[targetSession] = state
        await sendTask.value
        return resultSuccess
    }

    private func presentDiskFullAlert(message: String) {
        guard view.window != nil, presentedViewController == nil else { return }
        let alert = UIAlertController(
            title: "本机存储空间不足",
            message: message,
            preferredStyle: .alert
        )
        alert.addAction(UIAlertAction(title: "知道了", style: .default))
        present(alert, animated: true)
    }

    @objc private func tappedSend() {
        Task { @MainActor [weak self] in
            _ = await self?.submitComposerText()
        }
    }

    @objc private func pulledToRefresh() {
        Task { @MainActor [weak self] in
            guard let self else { return }
            _ = await self.syncCoordinator.manualRefresh()
            self.refreshControl.endRefreshing()
        }
    }

    @objc private func tappedPairing() {
        guard !syncCoordinator.isRevoked else { return }
        let vc = PairingViewController(syncCoordinator: syncCoordinator)
        vc.onPairingCompleted = { [weak self] _ in
            self?.hideAuthGate()
            self?.bootstrap()
        }
        let nav = UINavigationController(rootViewController: vc)
        present(nav, animated: true)
    }

    @objc private func tappedApprovals() {
        guard !syncCoordinator.isRevoked else { return }
        let vc = ApprovalSheetViewController(syncCoordinator: syncCoordinator)
        let nav = UINavigationController(rootViewController: vc)
        present(nav, animated: true)
    }

    @objc private func tappedQuickDiff() {
        guard !syncCoordinator.isRevoked else { return }
        if let diffBlock = blocks.last(where: { $0.supportsDiffViewer }) {
            openDiffViewer(for: diffBlock)
            return
        }
        let viewer = DiffViewerViewController(
            title: "代码 Diff",
            objectSha256: "sample-diff-sha256",
            initialDiffText: nil,
            session: currentSession,
            expectedGeneration: syncCoordinator.currentGeneration(for: currentSession),
            syncCoordinator: syncCoordinator
        )
        navigationController?.pushViewController(viewer, animated: true)
    }

    /// Gate 2 R2 P0-3: Returns authentic authorized session list; NEVER fakes `[currentSession]` when catalog is empty!
    func availableSessionsForSwitcher() -> [String] {
        if syncCoordinator.hasReceivedAuthorizedCatalog {
            return syncCoordinator.authorizedSessions
        }
        return syncCoordinator.authorizedSessions.isEmpty ? [currentSession] : syncCoordinator.authorizedSessions
    }

    @objc private func tappedSwitchSession() {
        guard !syncCoordinator.isRevoked else { return }
        presentProjectChooser(isStartup: false)
    }

    private func presentProjectChooser(isStartup: Bool) {
        guard !syncCoordinator.isRevoked else { return }
        if isStartup && (view.window == nil || presentedViewController != nil) {
            return
        }
        let chooser = ProjectChooserViewController(
            workbenchService: workbenchService,
            syncCoordinator: syncCoordinator,
            currentSessionId: currentSession,
            isStartupPresentation: isStartup
        )
        chooser.onSelectSession = { [weak self] project, session, sessionId in
            guard let self else { return }
            self.activeProject = project ?? self.workbenchService.project(forSessionId: sessionId)
            self.activeV2Session = session ?? self.workbenchService.session(for: sessionId)
            self.updateNavTitle()
            Task { @MainActor [weak self] in
                await self?.switchSession(to: sessionId)
            }
        }
        let nav = UINavigationController(rootViewController: chooser)
        if let sheet = nav.sheetPresentationController {
            sheet.detents = [.large()]
            sheet.prefersGrabberVisible = true
        }
        present(nav, animated: true)
    }

    @objc private func tappedGitGithub() {
        guard !syncCoordinator.isRevoked else { return }
        guard syncCoordinator.isOnline else {
            setComposerStatus("当前离线，Git 与 GitHub 功能需联网后使用", tone: .warning)
            return
        }
        guard let project = activeProject ?? workbenchService.projects.first else {
            Task { @MainActor [weak self] in
                guard let self else { return }
                await self.refreshWorkbenchMetadata(presentStartupChooserIfNeeded: false)
                if let resolved = self.activeProject ?? self.workbenchService.projects.first {
                    self.presentGitGithubSheet(for: resolved)
                } else {
                    self.setComposerStatus("当前暂无可用项目", tone: .warning)
                }
            }
            return
        }
        presentGitGithubSheet(for: project)
    }

    private func presentGitGithubSheet(for project: V2Project) {
        let vc = GitGithubViewController(
            workbenchService: workbenchService,
            syncCoordinator: syncCoordinator,
            project: project,
            session: activeV2Session,
            sessionId: currentSession
        )
        vc.onSessionUpdated = { [weak self] updated in
            guard let self, updated.sessionId == self.currentSession else { return }
            self.activeV2Session = updated
            self.updateNavTitle()
        }
        vc.onInsertIssueReference = { [weak self] refText in
            guard let self else { return }
            let existing = self.inputViewField.text ?? ""
            let next = existing.isEmpty ? refText : "\(existing) \(refText)"
            self.recordComposerEdit(next)
            self.inputViewField.becomeFirstResponder()
        }
        let nav = UINavigationController(rootViewController: vc)
        if let sheet = nav.sheetPresentationController {
            sheet.detents = [.large()]
            sheet.prefersGrabberVisible = true
        }
        present(nav, animated: true)
    }

    @objc private func tappedModelPicker() {
        guard !syncCoordinator.isRevoked, syncCoordinator.isOnline else { return }
        let harness = activeV2Session?.harness ?? activeProject?.defaultHarness ?? "antigravity"
        let model = activeV2Session?.model ?? activeProject?.defaultModel
        let effort = activeV2Session?.effort ?? activeProject?.defaultEffort
        let picker = ModelPickerViewController(
            workbenchService: workbenchService,
            sessionId: currentSession,
            currentHarness: harness,
            currentModel: model,
            currentEffort: effort
        )
        picker.onRuntimeSwitched = { [weak self] res in
            guard let self else { return }
            if res.session.sessionId == self.currentSession {
                self.activeV2Session = res.session
                self.updateNavTitle()
                self.setComposerStatus(res.`switch`.summary, tone: .accent)
            }
        }
        let nav = UINavigationController(rootViewController: picker)
        if let sheet = nav.sheetPresentationController {
            sheet.detents = [.medium(), .large()]
            sheet.prefersGrabberVisible = true
        }
        present(nav, animated: true)
    }

    @MainActor
    private func refreshWorkbenchMetadata(presentStartupChooserIfNeeded: Bool) async {
        guard syncCoordinator.isOnline, !syncCoordinator.isRevoked, workbenchService.isWorkbenchSupported else {
            return
        }
        let idGen = syncCoordinator.identityGeneration
        do {
            let (projects, sessions) = try await workbenchService.refreshProjectsAndSessions()
            guard idGen == syncCoordinator.identityGeneration else { return }
            if let matchedSess = sessions.first(where: { $0.sessionId == currentSession }) {
                activeV2Session = matchedSess
                activeProject = projects.first(where: { $0.projectId == matchedSess.projectId })
            } else if activeProject == nil, let firstProj = projects.first {
                activeProject = firstProj
            }
            updateNavTitle()
            await refreshSessionAttachments(sessionId: currentSession, expectedGeneration: viewGeneration)

            if presentStartupChooserIfNeeded
                && !hasPresentedStartupProjectChooser
                && launchMode == .production
                && !projects.isEmpty
                && authGateView.isHidden {
                hasPresentedStartupProjectChooser = true
                presentProjectChooser(isStartup: true)
            }
        } catch {
            // Silently tolerate standalone Homes without V2 workbench bridge.
            updateModelSwitcherTitle()
        }
    }

    @MainActor
    private func refreshSessionAttachments(sessionId: String, expectedGeneration: UInt64) async {
        guard syncCoordinator.isOnline, workbenchService.isWorkbenchSupported else { return }
        let idGen = syncCoordinator.identityGeneration
        do {
            let all = try await workbenchService.listAttachments(sessionId: sessionId, turnId: nil, stagedOnly: false)
            guard idGen == syncCoordinator.identityGeneration,
                  expectedGeneration == viewGeneration,
                  sessionId == currentSession else {
                return
            }
            stagedAttachments = all.filter { $0.turnId == nil }
            var byTurn: [String: [V2Attachment]] = [:]
            for att in all {
                if let tid = att.turnId, !tid.isEmpty {
                    byTurn[tid, default: []].append(att)
                }
            }
            attachmentsByTurnId = byTurn
            renderStagedAttachmentsStrip()
            heightCache.clear()
            collectionView.reloadData()
        } catch {
            // Non-fatal if session is not registered in V2Store yet.
        }
    }

    private func buildAttachmentMenu() -> UIMenu {
        let pickImage = UIAction(
            title: "上传图片",
            image: UIImage(systemName: "photo.on.rectangle")
        ) { [weak self] _ in
            self?.presentPhotoPicker()
        }
        let pickFile = UIAction(
            title: "上传文件",
            image: UIImage(systemName: "doc")
        ) { [weak self] _ in
            self?.presentDocumentPicker()
        }
        return UIMenu(title: "", children: [pickImage, pickFile])
    }

    private func presentPhotoPicker() {
        guard !syncCoordinator.isRevoked, !isFrozenForIdentityChange else { return }
        let remaining = WorkbenchLogic.maxAttachmentsPerTurn - stagedAttachments.count - uploadingAttachmentCount
        guard remaining > 0 else {
            setComposerStatus("每条消息最多添加 \(WorkbenchLogic.maxAttachmentsPerTurn) 个附件", tone: .warning)
            return
        }
        pendingPickerContext = (syncCoordinator.identityGeneration, viewGeneration, currentSession)
        var cfg = PHPickerConfiguration()
        cfg.selectionLimit = max(1, remaining)
        cfg.filter = .images
        let picker = PHPickerViewController(configuration: cfg)
        picker.delegate = self
        present(picker, animated: true)
    }

    private func presentDocumentPicker() {
        guard !syncCoordinator.isRevoked, !isFrozenForIdentityChange else { return }
        let remaining = WorkbenchLogic.maxAttachmentsPerTurn - stagedAttachments.count - uploadingAttachmentCount
        guard remaining > 0 else {
            setComposerStatus("每条消息最多添加 \(WorkbenchLogic.maxAttachmentsPerTurn) 个附件", tone: .warning)
            return
        }
        pendingPickerContext = (syncCoordinator.identityGeneration, viewGeneration, currentSession)
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.item], asCopy: true)
        picker.allowsMultipleSelection = true
        picker.delegate = self
        present(picker, animated: true)
    }

    @MainActor
    private func isContextCurrent(
        identityGeneration: UInt64,
        viewGeneration: UInt64,
        session: String
    ) -> Bool {
        identityGeneration == syncCoordinator.identityGeneration
            && viewGeneration == self.viewGeneration
            && session == currentSession
            && !syncCoordinator.isRevoked
            && !isFrozenForIdentityChange
            && !revokedSessionsGuard.contains(session)
    }

    @MainActor
    private func enqueueAttachmentUpload(
        filename: String,
        mimeType: String?,
        data: Data,
        capturedIdGen: UInt64,
        capturedViewGen: UInt64,
        targetSession: String
    ) {
        guard isContextCurrent(identityGeneration: capturedIdGen, viewGeneration: capturedViewGen, session: targetSession) else {
            return
        }
        let token = UUID()
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                self.activeUploadTasks.removeValue(forKey: token)
            }
            await self.uploadSelectedAttachment(
                filename: filename,
                mimeType: mimeType,
                data: data,
                capturedIdGen: capturedIdGen,
                capturedViewGen: capturedViewGen,
                targetSession: targetSession
            )
        }
        activeUploadTasks[token] = task
    }

    @MainActor
    private func uploadSelectedAttachment(
        filename: String,
        mimeType: String?,
        data: Data,
        capturedIdGen: UInt64,
        capturedViewGen: UInt64,
        targetSession: String
    ) async {
        guard isContextCurrent(identityGeneration: capturedIdGen, viewGeneration: capturedViewGen, session: targetSession) else {
            return
        }
        uploadingAttachmentCount += 1
        renderStagedAttachmentsStrip()
        defer {
            uploadingAttachmentCount = max(0, uploadingAttachmentCount - 1)
            renderStagedAttachmentsStrip()
        }
        do {
            try Task.checkCancellation()
            guard isContextCurrent(identityGeneration: capturedIdGen, viewGeneration: capturedViewGen, session: targetSession) else {
                return
            }
            let uploaded = try await workbenchService.uploadAttachment(
                sessionId: targetSession,
                filename: filename,
                mimeType: mimeType,
                data: data,
                currentStagedCount: stagedAttachments.count
            )
            try Task.checkCancellation()
            guard isContextCurrent(identityGeneration: capturedIdGen, viewGeneration: capturedViewGen, session: targetSession) else {
                return
            }
            if uploaded.isImage, let img = UIImage(data: data) {
                workbenchService.storeImagePreview(img, for: uploaded.sha256)
            }
            stagedAttachments.append(uploaded)
            renderStagedAttachmentsStrip()
            sendButton.setNeedsUpdateConfiguration()
        } catch is CancellationError {
            return
        } catch {
            guard isContextCurrent(identityGeneration: capturedIdGen, viewGeneration: capturedViewGen, session: targetSession) else {
                return
            }
            let mapped = LiveFfiErrorMapper.map(error)
            setComposerStatus("上传失败：\(mapped.localizedDescription)", tone: .error)
        }
    }

    private func renderStagedAttachmentsStrip() {
        stagedAttachmentsStack.arrangedSubviews.forEach { $0.removeFromSuperview() }
        guard !stagedAttachments.isEmpty || uploadingAttachmentCount > 0 else {
            stagedAttachmentsScrollView.isHidden = true
            stagedAttachmentsHeightConstraint?.constant = 0
            sendButton.setNeedsUpdateConfiguration()
            return
        }
        stagedAttachmentsScrollView.isHidden = false
        stagedAttachmentsHeightConstraint?.constant = 64

        for (index, att) in stagedAttachments.enumerated() {
            let wrapper = UIView()
            wrapper.translatesAutoresizingMaskIntoConstraints = false

            if att.isImage {
                let thumb = UIImageView()
                thumb.backgroundColor = WovraTheme.surfaceSecondary
                thumb.layer.cornerRadius = 10
                thumb.layer.cornerCurve = .continuous
                thumb.clipsToBounds = true
                thumb.contentMode = .scaleAspectFill
                thumb.translatesAutoresizingMaskIntoConstraints = false
                if let cached = workbenchService.cachedImagePreview(for: att.sha256) {
                    thumb.image = cached
                } else {
                    thumb.image = UIImage(systemName: "photo")
                    thumb.tintColor = .tertiaryLabel
                    thumb.contentMode = .center
                    Task { @MainActor [weak self, weak thumb] in
                        if let img = try? await self?.workbenchService.loadImagePreview(for: att) {
                            thumb?.contentMode = .scaleAspectFill
                            thumb?.image = img
                        }
                    }
                }
                wrapper.addSubview(thumb)
                NSLayoutConstraint.activate([
                    wrapper.widthAnchor.constraint(equalToConstant: 56),
                    wrapper.heightAnchor.constraint(equalToConstant: 56),
                    thumb.topAnchor.constraint(equalTo: wrapper.topAnchor, constant: 4),
                    thumb.bottomAnchor.constraint(equalTo: wrapper.bottomAnchor),
                    thumb.leadingAnchor.constraint(equalTo: wrapper.leadingAnchor),
                    thumb.trailingAnchor.constraint(equalTo: wrapper.trailingAnchor, constant: -4),
                ])
            } else {
                let chip = UIView()
                chip.backgroundColor = WovraTheme.surface
                chip.layer.cornerRadius = 10
                chip.layer.cornerCurve = .continuous
                chip.layer.borderWidth = 0.5
                chip.layer.borderColor = WovraTheme.hairline.resolvedColor(with: traitCollection).cgColor
                chip.translatesAutoresizingMaskIntoConstraints = false

                let nameLbl = UILabel()
                let shortName = att.filename.count > 16 ? String(att.filename.prefix(14)) + "…" : att.filename
                nameLbl.text = shortName
                nameLbl.font = .systemFont(ofSize: 12, weight: .medium)
                nameLbl.textColor = .label

                let sizeLbl = UILabel()
                sizeLbl.text = WorkbenchLogic.formatAttachmentSize(att.byteSize)
                sizeLbl.font = .systemFont(ofSize: 10.5)
                sizeLbl.textColor = .secondaryLabel

                let textStack = UIStackView(arrangedSubviews: [nameLbl, sizeLbl])
                textStack.axis = .vertical
                textStack.spacing = 1
                textStack.translatesAutoresizingMaskIntoConstraints = false
                chip.addSubview(textStack)
                wrapper.addSubview(chip)
                NSLayoutConstraint.activate([
                    wrapper.heightAnchor.constraint(equalToConstant: 52),
                    chip.topAnchor.constraint(equalTo: wrapper.topAnchor, constant: 4),
                    chip.bottomAnchor.constraint(equalTo: wrapper.bottomAnchor),
                    chip.leadingAnchor.constraint(equalTo: wrapper.leadingAnchor),
                    chip.trailingAnchor.constraint(equalTo: wrapper.trailingAnchor, constant: -6),
                    textStack.topAnchor.constraint(equalTo: chip.topAnchor, constant: 6),
                    textStack.bottomAnchor.constraint(equalTo: chip.bottomAnchor, constant: -6),
                    textStack.leadingAnchor.constraint(equalTo: chip.leadingAnchor, constant: 10),
                    textStack.trailingAnchor.constraint(equalTo: chip.trailingAnchor, constant: -14),
                ])
            }

            let removeBtn = UIButton(type: .system)
            removeBtn.tag = index
            removeBtn.setImage(
                UIImage(systemName: "xmark.circle.fill", withConfiguration: UIImage.SymbolConfiguration(pointSize: 15, weight: .bold)),
                for: .normal
            )
            removeBtn.tintColor = .secondaryLabel
            removeBtn.backgroundColor = WovraTheme.surface
            removeBtn.layer.cornerRadius = 9
            removeBtn.translatesAutoresizingMaskIntoConstraints = false
            removeBtn.addTarget(self, action: #selector(tappedRemoveStagedAttachment(_:)), for: .touchUpInside)
            wrapper.addSubview(removeBtn)
            NSLayoutConstraint.activate([
                removeBtn.topAnchor.constraint(equalTo: wrapper.topAnchor),
                removeBtn.trailingAnchor.constraint(equalTo: wrapper.trailingAnchor),
                removeBtn.widthAnchor.constraint(equalToConstant: 18),
                removeBtn.heightAnchor.constraint(equalToConstant: 18),
            ])

            stagedAttachmentsStack.addArrangedSubview(wrapper)
        }

        if uploadingAttachmentCount > 0 {
            let indicator = UIActivityIndicatorView(style: .medium)
            indicator.startAnimating()
            indicator.color = WovraTheme.accent
            stagedAttachmentsStack.addArrangedSubview(indicator)
        }
        sendButton.setNeedsUpdateConfiguration()
    }

    @objc private func tappedRemoveStagedAttachment(_ sender: UIButton) {
        guard sender.tag >= 0, sender.tag < stagedAttachments.count else { return }
        let att = stagedAttachments.remove(at: sender.tag)
        renderStagedAttachmentsStrip()
        Task { @MainActor [weak self] in
            do {
                try await self?.workbenchService.deleteStagedAttachment(attachmentId: att.attachmentId)
            } catch {
                // Re-insert if deletion failed on Home.
                self?.stagedAttachments.append(att)
                self?.renderStagedAttachmentsStrip()
                self?.setComposerStatus("移除附件失败：\(LiveFfiErrorMapper.map(error).localizedDescription)", tone: .error)
            }
        }
    }

    private func openAttachmentPreview(_ attachment: V2Attachment) {
        guard attachment.isImage else {
            setComposerStatus("\(attachment.filename) · \(WorkbenchLogic.formatAttachmentSize(attachment.byteSize))", tone: .normal)
            return
        }
        if let cached = workbenchService.cachedImagePreview(for: attachment.sha256) {
            presentImagePreview(cached, for: attachment)
            return
        }
        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let image = try await self.workbenchService.loadImagePreview(for: attachment)
                self.presentImagePreview(image, for: attachment)
            } catch {
                self.setComposerStatus("加载图片失败：\(LiveFfiErrorMapper.map(error).localizedDescription)", tone: .error)
            }
        }
    }

    private func presentImagePreview(_ image: UIImage, for attachment: V2Attachment) {
        let vc = ImagePreviewViewController(
            image: image,
            filename: attachment.filename,
            byteSize: attachment.byteSize
        )
        let nav = UINavigationController(rootViewController: vc)
        nav.modalPresentationStyle = .fullScreen
        present(nav, animated: true)
    }

    private func openDiffViewer(for block: FfiBlock) {
        let sha = block.referencedDiffSha256 ?? block.blockId
        let inlineDiff = block.hasInlineDiff ? block.text : nil
        let viewer = DiffViewerViewController(
            title: "Diff · #\(block.ord)",
            objectSha256: sha,
            initialDiffText: inlineDiff,
            session: currentSession,
            expectedGeneration: syncCoordinator.currentGeneration(for: currentSession),
            syncCoordinator: syncCoordinator
        )
        navigationController?.pushViewController(viewer, animated: true)
    }

    private func startFollowUp(on bubble: FfiPendingBubble) {
        guard !syncCoordinator.isRevoked else { return }
        if metricsPanel.isExpanded {
            metricsPanel.setExpanded(false)
        }
        followUpTargetTask = bubble.task
        followUpExpectedRev = bubble.taskRev > 0 ? bubble.taskRev : nil
        configureModeBadge(title: "追问 \(bubble.task.prefix(12)) ✕")
        setComposerStatus("追问前置待发任务 · 依赖 \(bubble.commandId.prefix(14))", tone: .normal)
        inputViewField.becomeFirstResponder()
    }

    @objc private func clearFollowUpTarget() {
        let wasFollowingUp = (followUpTargetTask != nil) || !modeBadge.isHidden
        followUpTargetTask = nil
        followUpExpectedRev = nil
        modeBadge.isHidden = true
        if wasFollowingUp {
            restoreDefaultComposerStatus()
        }
    }

    @MainActor
    @discardableResult
    func cancelBubble(_ bubble: FfiPendingBubble) async -> FfiCancelOutcome? {
        guard !syncCoordinator.isRevoked, !isFrozenForIdentityChange else { return nil }
        let targetSession = currentSession
        let targetGen = viewGeneration
        let idGen = syncCoordinator.identityGeneration
        do {
            let res = try await service.cancel(
                submitCommandId: bubble.commandId,
                cancelCommandId: ReplicaService.makeCommandId(prefix: "ios-cancel")
            )
            let desc: String
            switch res.outcome {
            case .withdrawn: desc = "已本机撤回（从未发出）"
            case .queued: desc = "已落盘取消指令（正在同步通知 Home）"
            case .notFound: desc = "未找到对应待发项"
            }
            if idGen == syncCoordinator.identityGeneration && targetGen == viewGeneration && targetSession == currentSession {
                setComposerStatus(String(format: "%@ · %.2fms", desc, res.commitMs), tone: res.outcome == .notFound ? .warning : .normal)
                let aux = try await service.fetchBubblesAndDraftSnapshot(session: targetSession)
                if idGen == syncCoordinator.identityGeneration && targetGen == viewGeneration && targetSession == currentSession {
                    bubbles = aux.bubbles
                    rebuildItems()
                    collectionView.reloadData()
                    syncCoordinator.updateLocalPendingOutboxCount(UInt64(aux.bubbles.count))
                    if let stats = try? await service.fetchStats(session: targetSession) {
                        syncMetrics(stats: stats)
                    }
                }
            }
            if res.outcome == .queued && syncCoordinator.isOnline {
                _ = await syncCoordinator.syncNow(reason: "after-cancel-bubble")
            }
            return res.outcome
        } catch {
            if idGen == syncCoordinator.identityGeneration && targetGen == viewGeneration {
                setComposerStatus("取消失败: \(error.localizedDescription)", tone: .error)
            }
            return nil
        }
    }

    private func triggerScrub() {
        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let res = try await self.service.scrub()
                self.setComposerStatus(
                    String(
                        format: "Scrub %@ (%.2fms) · WAL %llu→%lluB",
                        res.ok ? "成功" : "有读占用",
                        res.ms,
                        res.walBefore,
                        res.walAfter
                    ),
                    tone: res.ok ? .normal : .warning
                )
                if let stats = try? await self.service.fetchStats(session: self.currentSession) {
                    self.syncMetrics(stats: stats)
                }
            } catch {
                self.setComposerStatus("Scrub 失败: \(error.localizedDescription)", tone: .error)
            }
        }
    }

    private func pageUntilGapVisible() {
        Task { @MainActor [weak self] in
            guard let self else { return }
            var steps = 0
            while steps < 8 && !self.items.contains(where: { if case .gap = $0 { return true }; return false }) {
                let _ = await self.loadOlderPage()
                steps += 1
            }
            if let idx = self.items.firstIndex(where: { if case .gap = $0 { return true }; return false }) {
                self.collectionView.scrollToItem(at: IndexPath(item: idx, section: 0), at: .centeredVertically, animated: true)
                self.setComposerStatus("已定位显式缺页（上翻 \(steps) 页）", tone: .normal)
            }
        }
    }

    private func runTenPageBenchmark() {
        Task { @MainActor [weak self] in
            guard let self else { return }
            var maxDrift = 0.0
            var count = 0
            for _ in 0..<10 {
                if let drift = await self.loadOlderPage() {
                    maxDrift = max(maxDrift, drift)
                    count += 1
                } else {
                    break
                }
            }
            self.setComposerStatus(String(format: "连续翻页 %d 次完成 · 最大锚点偏移 %.2fpt", count, maxDrift), tone: .normal)
        }
    }
}

extension TimelineViewController: UICollectionViewDataSource, UICollectionViewDelegateFlowLayout {
    func collectionView(_ collectionView: UICollectionView, numberOfItemsInSection section: Int) -> Int {
        items.count
    }

    func collectionView(
        _ collectionView: UICollectionView,
        cellForItemAt indexPath: IndexPath
    ) -> UICollectionViewCell {
        switch items[indexPath.item] {
        case .block(let b):
            let cell = collectionView.dequeueReusableCell(withReuseIdentifier: BlockCell.reuseId, for: indexPath) as! BlockCell
            let blockAttachments = b.submitCommandId.flatMap { attachmentsByTurnId[$0] } ?? []
            cell.configure(
                with: b,
                attachments: blockAttachments,
                imageProvider: { [weak self] att in
                    self?.workbenchService.cachedImagePreview(for: att.sha256)
                },
                imageLoader: { [weak self] att, done in
                    Task { @MainActor [weak self] in
                        let img = try? await self?.workbenchService.loadImagePreview(for: att)
                        done(img)
                    }
                }
            )
            cell.onAttachmentTapped = { [weak self] att in
                self?.openAttachmentPreview(att)
            }
            return cell
        case .gap(let r):
            let cell = collectionView.dequeueReusableCell(withReuseIdentifier: GapCell.reuseId, for: indexPath) as! GapCell
            cell.configure(with: r)
            return cell
        case .bubble(let p):
            let cell = collectionView.dequeueReusableCell(withReuseIdentifier: BubbleCell.reuseId, for: indexPath) as! BubbleCell
            cell.configure(with: p)
            cell.onFollowUp = { [weak self] in self?.startFollowUp(on: p) }
            cell.onCancel = { [weak self] in
                Task { @MainActor [weak self] in
                    _ = await self?.cancelBubble(p)
                }
            }
            return cell
        }
    }

    func collectionView(_ collectionView: UICollectionView, didSelectItemAt indexPath: IndexPath) {
        guard indexPath.item < items.count else { return }
        if case .block(let block) = items[indexPath.item], block.supportsDiffViewer {
            openDiffViewer(for: block)
        }
    }

    func collectionView(
        _ collectionView: UICollectionView,
        layout collectionViewLayout: UICollectionViewLayout,
        sizeForItemAt indexPath: IndexPath
    ) -> CGSize {
        let width = collectionView.bounds.width
        let item = items[indexPath.item]
        let attCount: Int
        if case .block(let b) = item, let cid = b.submitCommandId {
            attCount = attachmentsByTurnId[cid]?.count ?? 0
        } else {
            attCount = 0
        }
        let height = heightCache.height(for: item, containerWidth: width, attachmentsCount: attCount)
        return CGSize(width: width, height: height)
    }

    func scrollViewDidScroll(_ scrollView: UIScrollView) {
        updateViewportAnchor()
        if scrollView.contentOffset.y < 320 && hasMoreAbove && !isLoadingPage && !blocks.isEmpty {
            Task { @MainActor [weak self] in
                _ = await self?.loadOlderPage()
            }
        }
    }
}

extension TimelineViewController: UITextViewDelegate {
    /// Programmatic / UI edit entry point updating per-session CAS state & debounced serial save (R2 P0-6).
    func recordComposerEdit(_ newText: String) {
        if inputViewField.text != newText {
            inputViewField.text = newText
        }
        updateComposerPlaceholder()
        handleComposerTextChanged(newText)
    }

    func textViewDidBeginEditing(_ textView: UITextView) {
        if metricsPanel.isExpanded {
            metricsPanel.setExpanded(false)
        }
    }

    func textViewDidChange(_ textView: UITextView) {
        updateComposerPlaceholder()
        handleComposerTextChanged(textView.text ?? "")
    }

    private func handleComposerTextChanged(_ text: String) {
        guard !syncCoordinator.isRevoked, !isFrozenForIdentityChange else { return }
        let targetSession = currentSession
        guard !revokedSessionsGuard.contains(targetSession) else { return }

        var state = composerStates[targetSession] ?? SessionComposerState()
        state.debounceTask?.cancel()
        state.draftText = text
        state.localEditRevision &+= 1
        state.pendingIntentCommandId = nil
        state.pendingIntentTaskId = nil
        let capturedIdGen = syncCoordinator.identityGeneration

        state.debounceTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 250_000_000)
            guard !Task.isCancelled, let self else { return }
            guard capturedIdGen == self.syncCoordinator.identityGeneration else { return }
            self.enqueueSerialDraftSave(for: targetSession)
        }
        composerStates[targetSession] = state
    }

    /// Gate 2 R2 P0-6: Cancels only the 250ms debounce timer and IMMEDIATELY enqueues the latest unsaved
    /// text into the session's serial save chain so session switch / backgrounding NEVER loses edits!
    private func flushUnsavedDraftImmediately(for session: String) {
        guard !revokedSessionsGuard.contains(session),
              !syncCoordinator.isRevoked,
              !isFrozenForIdentityChange,
              var state = composerStates[session],
              state.hasUnsavedEdits else {
            return
        }
        state.debounceTask?.cancel()
        state.debounceTask = nil
        composerStates[session] = state
        enqueueSerialDraftSave(for: session)
    }

    /// Gate 2 R3 P0-3 & P0-5: Serialized draft save sharing the same per-session queue as `submitComposerText()`.
    /// - Re-checks revocation/cancellation BEFORE every CAS attempt and retry (aborts immediately if revoked!).
    /// - Skips any save whose `targetEditRev <= consumedEditRevision` so sent text is NEVER written back as a draft!
    private func enqueueSerialDraftSave(for session: String) {
        guard !revokedSessionsGuard.contains(session),
              !syncCoordinator.isSessionRevoked(session),
              !syncCoordinator.isRevoked,
              !isFrozenForIdentityChange,
              var state = composerStates[session],
              state.hasUnsavedEdits else {
            return
        }

        let capturedIdGen = syncCoordinator.identityGeneration
        let capturedOwnerKey = syncCoordinator.currentOwnerStorageKey
        let prevTail = state.serialOperationTail

        let nextTask = Task { @MainActor [weak self] in
            if let prevTail {
                await prevTail.value
            }
            guard !Task.isCancelled, let self else { return }

            @MainActor
            func canStillPersist() -> (SessionComposerState, UInt64)? {
                guard !Task.isCancelled,
                      capturedIdGen == self.syncCoordinator.identityGeneration,
                      capturedOwnerKey == self.syncCoordinator.currentOwnerStorageKey,
                      !self.syncCoordinator.isRevoked,
                      !self.revokedSessionsGuard.contains(session),
                      !self.syncCoordinator.isSessionRevoked(session),
                      let live = self.composerStates[session],
                      live.hasUnsavedEdits else {
                    return nil
                }
                let targetRev = live.localEditRevision
                guard targetRev > live.consumedEditRevision,
                      targetRev > live.sendingEditRevision else {
                    return nil
                }
                return (live, targetRev)
            }

            guard let (initialLive, targetEditRev) = canStillPersist() else { return }
            let textToSave = initialLive.draftText
            var expectedVer = initialLive.draftVersion

            // Retry once on CAS version conflict — re-checking revocation & consumedEditRevision BEFORE retry! (R3 P0-3, P0-5)
            for attempt in 0..<2 {
                guard canStillPersist() != nil else {
                    if attempt > 0 && (self.syncCoordinator.isRevoked || self.revokedSessionsGuard.contains(session) || self.syncCoordinator.isSessionRevoked(session)) {
                        self.abortedDraftCasRetriesOnRevocation += 1
                    }
                    return
                }
                do {
                    let res = try await self.service.saveDraftCas(
                        session: session,
                        text: textToSave.isEmpty ? nil : textToSave,
                        expectedVersion: expectedVer
                    )
                    guard capturedIdGen == self.syncCoordinator.identityGeneration,
                          capturedOwnerKey == self.syncCoordinator.currentOwnerStorageKey,
                          !self.syncCoordinator.isRevoked,
                          !self.revokedSessionsGuard.contains(session),
                          !self.syncCoordinator.isSessionRevoked(session),
                          var updated = self.composerStates[session] else {
                        return
                    }
                    updated.draftVersion = res.version
                    updated.persistedEditRevision = max(updated.persistedEditRevision, targetEditRev)
                    self.composerStates[session] = updated

                    if session == self.currentSession && updated.localEditRevision == targetEditRev {
                        self.setComposerStatus(
                            textToSave.isEmpty
                                ? String(format: "草稿已清空 (%.2fms)", res.commitMs)
                                : String(format: "草稿已落盘 CAS v%llu (%.2fms)", res.version, res.commitMs),
                            tone: .normal
                        )
                    }
                    return
                } catch {
                    let mapped = LiveFfiErrorMapper.map(error, defaultSession: session)
                    if case .versionConflict(let currentRev, _, _, _) = mapped, attempt == 0 {
                        if self.simulatedCasConflictRetryDelayNs > 0 {
                            try? await Task.sleep(nanoseconds: self.simulatedCasConflictRetryDelayNs)
                        }
                        // R3 P0-3: Abort retry IMMEDIATELY if revoked during conflict window!
                        guard canStillPersist() != nil else {
                            if self.syncCoordinator.isRevoked || self.revokedSessionsGuard.contains(session) || self.syncCoordinator.isSessionRevoked(session) {
                                self.abortedDraftCasRetriesOnRevocation += 1
                            }
                            return
                        }
                        expectedVer = currentRev
                        if var updated = self.composerStates[session] {
                            updated.draftVersion = currentRev
                            self.composerStates[session] = updated
                        }
                        continue
                    }
                    guard capturedIdGen == self.syncCoordinator.identityGeneration,
                          session == self.currentSession else {
                        return
                    }
                    if case .diskFull(let detail) = mapped {
                        self.lastDiskFullAlertMessage = "本机存储空间不足，草稿保留在当前输入框中（\(detail)）"
                        self.setComposerStatus("本机空间不足 · 输入草稿已保留", tone: .error)
                    } else if case .offlineGrantExpired(let exp, let gen, _) = mapped {
                        self.syncCoordinator.triggerOfflineGrantLockout(expiresAtMs: exp, policyGeneration: gen)
                    } else if case .reverifyRequired(let msg) = mapped {
                        self.syncCoordinator.triggerReverifyRequiredLockout(reason: msg)
                    } else if case .sessionLocked(let s, let msg) = mapped {
                        await self.syncCoordinator.handleSessionRevocation(session: s, reason: msg)
                    } else {
                        self.setComposerStatus("草稿落盘失败: \(mapped.localizedDescription)", tone: .error)
                    }
                    return
                }
            }
        }
        state.serialOperationTail = nextTask
        composerStates[session] = state
    }

    /// Test helper for staging an uploaded attachment in XCTests without presenting PHPicker.
    @MainActor
    func stageAttachmentForTest(_ attachment: V2Attachment) {
        stagedAttachments.append(attachment)
        renderStagedAttachmentsStrip()
    }
}

extension TimelineViewController: PHPickerViewControllerDelegate {
    func picker(_ picker: PHPickerViewController, didFinishPicking results: [PHPickerResult]) {
        picker.dismiss(animated: true)
        let ctx = pendingPickerContext ?? (syncCoordinator.identityGeneration, viewGeneration, currentSession)
        pendingPickerContext = nil
        guard !results.isEmpty,
              isContextCurrent(identityGeneration: ctx.identityGeneration, viewGeneration: ctx.viewGeneration, session: ctx.session) else {
            return
        }
        for (idx, result) in results.enumerated() {
            let provider = result.itemProvider
            let suggestedName = provider.suggestedName ?? "photo-\(idx + 1)"
            guard provider.hasItemConformingToTypeIdentifier(UTType.image.identifier) else {
                setComposerStatus("所选项目不是受支持的图片格式", tone: .error)
                continue
            }
            provider.loadDataRepresentation(forTypeIdentifier: UTType.image.identifier) { [weak self] data, error in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    guard self.isContextCurrent(
                        identityGeneration: ctx.identityGeneration,
                        viewGeneration: ctx.viewGeneration,
                        session: ctx.session
                    ) else {
                        return
                    }
                    guard let data, error == nil else {
                        self.setComposerStatus("读取图片失败", tone: .error)
                        return
                    }
                    let ext = provider.registeredTypeIdentifiers.first.flatMap { UTType($0)?.preferredFilenameExtension } ?? "jpg"
                    let filename = suggestedName.contains(".") ? suggestedName : "\(suggestedName).\(ext)"
                    let mime = UTType(filenameExtension: ext)?.preferredMIMEType ?? "image/jpeg"
                    self.enqueueAttachmentUpload(
                        filename: filename,
                        mimeType: mime,
                        data: data,
                        capturedIdGen: ctx.identityGeneration,
                        capturedViewGen: ctx.viewGeneration,
                        targetSession: ctx.session
                    )
                }
            }
        }
    }
}

extension TimelineViewController: UIDocumentPickerDelegate {
    func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
        pendingPickerContext = nil
    }

    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        let ctx = pendingPickerContext ?? (syncCoordinator.identityGeneration, viewGeneration, currentSession)
        pendingPickerContext = nil
        guard !urls.isEmpty,
              isContextCurrent(identityGeneration: ctx.identityGeneration, viewGeneration: ctx.viewGeneration, session: ctx.session) else {
            return
        }
        let maxBytes = Int(WorkbenchLogic.maxAttachmentBytes)
        for url in urls {
            let filename = url.lastPathComponent
            let mime = UTType(filenameExtension: url.pathExtension)?.preferredMIMEType
            let token = UUID()
            let task = Task { @MainActor [weak self] in
                guard let self else { return }
                defer {
                    self.activeUploadTasks.removeValue(forKey: token)
                }
                guard self.isContextCurrent(
                    identityGeneration: ctx.identityGeneration,
                    viewGeneration: ctx.viewGeneration,
                    session: ctx.session
                ) else {
                    return
                }
                let readResult: Result<Data, Error> = await Task.detached(priority: .userInitiated) {
                    let scoped = url.startAccessingSecurityScopedResource()
                    defer {
                        if scoped { url.stopAccessingSecurityScopedResource() }
                    }
                    do {
                        if let values = try? url.resourceValues(forKeys: [.fileSizeKey]),
                           let fileSize = values.fileSize {
                            if fileSize == 0 {
                                return .failure(SyncTransportError.invalid(message: "不能上传空文件：\(filename)"))
                            }
                            if fileSize > maxBytes {
                                return .failure(SyncTransportError.invalid(message: "文件超过 20 MB 限制：\(filename)"))
                            }
                        }
                        let handle = try FileHandle(forReadingFrom: url)
                        defer { try? handle.close() }
                        let chunk = try handle.read(upToCount: maxBytes + 1) ?? Data()
                        if chunk.isEmpty {
                            return .failure(SyncTransportError.invalid(message: "不能上传空文件：\(filename)"))
                        }
                        if chunk.count > maxBytes {
                            return .failure(SyncTransportError.invalid(message: "文件超过 20 MB 限制：\(filename)"))
                        }
                        return .success(chunk)
                    } catch {
                        return .failure(error)
                    }
                }.value

                guard !Task.isCancelled,
                      self.isContextCurrent(
                          identityGeneration: ctx.identityGeneration,
                          viewGeneration: ctx.viewGeneration,
                          session: ctx.session
                      ) else {
                    return
                }
                switch readResult {
                case .success(let data):
                    await self.uploadSelectedAttachment(
                        filename: filename,
                        mimeType: mime,
                        data: data,
                        capturedIdGen: ctx.identityGeneration,
                        capturedViewGen: ctx.viewGeneration,
                        targetSession: ctx.session
                    )
                case .failure(let err):
                    let mapped = LiveFfiErrorMapper.map(err)
                    self.setComposerStatus("读取文件失败：\(mapped.localizedDescription)", tone: .error)
                }
            }
            activeUploadTasks[token] = task
        }
    }
}
