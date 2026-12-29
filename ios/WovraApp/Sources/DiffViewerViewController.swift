import UIKit

/// Represents a parsed file header offset inside a unified diff for quick jump navigation.
struct DiffFileAnchor: Equatable {
    let filePath: String
    let characterOffset: Int
}

/// M2 / Gate 2 Code Diff Viewer (ADR §4.1, §7 M2, Gate 2 P0-5):
/// - Monospace rendering with +/- line coloring and hunk highlights
/// - File header navigation pills to jump directly between files in multi-file diffs
/// - Strictly verifies `(sha256, session, generation)` on cache hits so diffs never leak across sessions or after revocation
/// - Explicitly shows "本机未保存（离线）" when uncached offline (never blank, never pretends complete)
final class DiffViewerViewController: UIViewController {
    private enum Palette {
        static let canvas = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.039, green: 0.043, blue: 0.055, alpha: 1.0)
                : UIColor(red: 0.961, green: 0.965, blue: 0.973, alpha: 1.0)
        }
        static let codeCanvas = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.047, green: 0.051, blue: 0.067, alpha: 1.0)
                : UIColor.white
        }
        static let barSurface = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.067, green: 0.075, blue: 0.094, alpha: 1.0)
                : UIColor(red: 0.973, green: 0.976, blue: 0.984, alpha: 1.0)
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
        static let border = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor.white.withAlphaComponent(0.09)
                : UIColor(red: 0.059, green: 0.090, blue: 0.165, alpha: 0.09)
        }
        static let primaryText = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.933, green: 0.941, blue: 0.957, alpha: 1.0)
                : UIColor(red: 0.059, green: 0.090, blue: 0.165, alpha: 1.0)
        }
        static let secondaryText = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.620, green: 0.647, blue: 0.698, alpha: 1.0)
                : UIColor(red: 0.278, green: 0.333, blue: 0.412, alpha: 1.0)
        }
        static let fileHeaderBg = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.114, green: 0.129, blue: 0.169, alpha: 1.0)
                : UIColor(red: 0.929, green: 0.945, blue: 0.969, alpha: 1.0)
        }
        static let metaLineBg = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.082, green: 0.094, blue: 0.122, alpha: 1.0)
                : UIColor(red: 0.961, green: 0.969, blue: 0.980, alpha: 1.0)
        }
        static let hunkText = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.506, green: 0.549, blue: 0.973, alpha: 1.0)
                : UIColor(red: 0.310, green: 0.275, blue: 0.898, alpha: 1.0)
        }
        static let hunkBg = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.388, green: 0.400, blue: 0.945, alpha: 0.15)
                : UIColor(red: 0.310, green: 0.275, blue: 0.898, alpha: 0.08)
        }
        static let addText = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.290, green: 0.871, blue: 0.502, alpha: 1.0)
                : UIColor(red: 0.082, green: 0.502, blue: 0.239, alpha: 1.0)
        }
        static let addBg = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.133, green: 0.773, blue: 0.369, alpha: 0.15)
                : UIColor(red: 0.086, green: 0.639, blue: 0.290, alpha: 0.10)
        }
        static let delText = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.973, green: 0.443, blue: 0.443, alpha: 1.0)
                : UIColor(red: 0.725, green: 0.110, blue: 0.110, alpha: 1.0)
        }
        static let delBg = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.937, green: 0.267, blue: 0.267, alpha: 0.16)
                : UIColor(red: 0.863, green: 0.149, blue: 0.149, alpha: 0.10)
        }
        static let accentBlue = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.376, green: 0.647, blue: 0.980, alpha: 1.0)
                : UIColor(red: 0.114, green: 0.306, blue: 0.847, alpha: 1.0)
        }
        static let accentAmber = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.984, green: 0.749, blue: 0.141, alpha: 1.0)
                : UIColor(red: 0.573, green: 0.251, blue: 0.055, alpha: 1.0)
        }
        static let accentRed = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.973, green: 0.443, blue: 0.443, alpha: 1.0)
                : UIColor(red: 0.725, green: 0.110, blue: 0.110, alpha: 1.0)
        }
        static let pillBg = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.106, green: 0.118, blue: 0.153, alpha: 1.0)
                : UIColor.white
        }
        static let pillSelectedBg = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.231, green: 0.510, blue: 0.965, alpha: 0.20)
                : UIColor(red: 0.145, green: 0.388, blue: 0.922, alpha: 0.10)
        }
    }

    private struct FileDiffStats {
        let added: Int
        let removed: Int
    }

    let objectSha256: String
    let session: String
    let expectedGeneration: UInt64?
    private let initialDiffText: String?
    private let syncCoordinator: SyncCoordinator
    private let autoLoadOnViewDidLoad: Bool
    private var activeLoadTask: Task<DiffFetchState, Never>?

    private let headerBar = UIScrollView()
    private let headerDivider = UIView()
    private let headerStack = UIStackView()
    private var headerBarHeightConstraint: NSLayoutConstraint?
    private var fileAnchorButtons: [UIButton] = []
    private var selectedAnchorIndex: Int = 0

    private let diffTextView = UITextView()
    private let emptyScrollView = UIScrollView()
    private let emptyCenteringContainer = UIView()
    private let emptyStateView = UIView()
    private let emptyIconCircle = UIView()
    private let emptyIconView = UIImageView()
    private let emptyTitleLabel = UILabel()
    private let emptyDetailBox = UIView()
    private let emptyDetailLabel = UILabel()
    private let retryButton = UIButton(type: .system)
    private let loadingIndicator = UIActivityIndicatorView(style: .large)

    private(set) var fileAnchors: [DiffFileAnchor] = []
    private(set) var currentFetchState: DiffFetchState?
    private(set) var renderedPlainText: String = ""

    init(
        title: String = "代码 Diff",
        objectSha256: String,
        initialDiffText: String? = nil,
        session: String = ReplicaService.defaultSession,
        expectedGeneration: UInt64? = nil,
        autoLoadOnViewDidLoad: Bool = true,
        syncCoordinator: SyncCoordinator
    ) {
        self.objectSha256 = objectSha256
        self.initialDiffText = initialDiffText
        self.session = session
        self.expectedGeneration = expectedGeneration
        self.autoLoadOnViewDidLoad = autoLoadOnViewDidLoad
        self.syncCoordinator = syncCoordinator
        super.init(nibName: nil, bundle: nil)
        self.title = title
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    /// True ONLY when this viewer is visibly mounted in a live window and not being dismissed
    /// (Astra P0 #2 — required before crediting U4 human inspection).
    @MainActor
    var isVisiblyPresented: Bool {
        guard isViewLoaded, view.window != nil, !isBeingDismissed, !isMovingFromParent else {
            return false
        }
        if let nav = navigationController, nav.isBeingDismissed || nav.view.window == nil {
            return false
        }
        return true
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = Palette.canvas
        configureNavigationAppearance()
        setupUI()
        if autoLoadOnViewDidLoad {
            Task { @MainActor [weak self] in
                await self?.loadDiff()
            }
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        refreshDynamicLayerColors()
    }

    override func traitCollectionDidChange(_ previousTraitCollection: UITraitCollection?) {
        super.traitCollectionDidChange(previousTraitCollection)
        if traitCollection.hasDifferentColorAppearance(comparedTo: previousTraitCollection) {
            refreshDynamicLayerColors()
            updateFilePillStyles()
        }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        if isBeingDismissed || isMovingFromParent {
            activeLoadTask?.cancel()
            activeLoadTask = nil
            renderedPlainText = ""
            fileAnchors = []
        }
    }

    private func configureNavigationAppearance() {
        let appearance = UINavigationBarAppearance()
        appearance.configureWithOpaqueBackground()
        appearance.backgroundColor = Palette.barSurface
        appearance.shadowColor = Palette.border
        appearance.titleTextAttributes = [
            .foregroundColor: Palette.primaryText,
            .font: UIFont.systemFont(ofSize: 15.5, weight: .semibold),
        ]
        navigationItem.standardAppearance = appearance
        navigationItem.scrollEdgeAppearance = appearance
        navigationItem.compactAppearance = appearance
    }

    private func setupUI() {
        headerBar.showsHorizontalScrollIndicator = false
        headerBar.backgroundColor = Palette.barSurface
        headerBar.isHidden = true
        headerBar.translatesAutoresizingMaskIntoConstraints = false

        headerDivider.backgroundColor = Palette.border
        headerDivider.isHidden = true
        headerDivider.translatesAutoresizingMaskIntoConstraints = false

        headerStack.axis = .horizontal
        headerStack.spacing = 8
        headerStack.alignment = .center
        headerStack.translatesAutoresizingMaskIntoConstraints = false
        headerBar.addSubview(headerStack)

        diffTextView.isEditable = false
        diffTextView.alwaysBounceVertical = true
        diffTextView.backgroundColor = Palette.codeCanvas
        diffTextView.textContainerInset = UIEdgeInsets(top: 14, left: 10, bottom: 28, right: 10)
        diffTextView.translatesAutoresizingMaskIntoConstraints = false
        diffTextView.accessibilityIdentifier = "diff-text-view"

        // Offline / Error Empty State Card inside scroll-safe safe-area container
        emptyScrollView.alwaysBounceVertical = true
        emptyScrollView.showsVerticalScrollIndicator = true
        emptyScrollView.isHidden = true
        emptyScrollView.translatesAutoresizingMaskIntoConstraints = false

        emptyCenteringContainer.translatesAutoresizingMaskIntoConstraints = false
        emptyScrollView.addSubview(emptyCenteringContainer)

        emptyStateView.backgroundColor = Palette.card
        emptyStateView.layer.cornerRadius = 20
        emptyStateView.layer.borderWidth = 1.0
        emptyStateView.layer.shadowColor = UIColor.black.cgColor
        emptyStateView.layer.shadowOffset = CGSize(width: 0, height: 4)
        emptyStateView.layer.shadowRadius = 14
        emptyStateView.isHidden = true
        emptyStateView.translatesAutoresizingMaskIntoConstraints = false
        emptyStateView.accessibilityIdentifier = "diff-offline-banner"
        emptyCenteringContainer.addSubview(emptyStateView)

        emptyIconCircle.layer.cornerRadius = 30
        emptyIconCircle.layer.borderWidth = 1.0
        emptyIconCircle.translatesAutoresizingMaskIntoConstraints = false

        let iconCfg = UIImage.SymbolConfiguration(pointSize: 25, weight: .semibold)
        emptyIconView.image = UIImage(systemName: "wifi.slash", withConfiguration: iconCfg)
        emptyIconView.tintColor = Palette.accentAmber
        emptyIconView.contentMode = .scaleAspectFit
        emptyIconView.translatesAutoresizingMaskIntoConstraints = false
        emptyIconCircle.addSubview(emptyIconView)

        NSLayoutConstraint.activate([
            emptyIconCircle.widthAnchor.constraint(equalToConstant: 60),
            emptyIconCircle.heightAnchor.constraint(equalToConstant: 60),
            emptyIconView.centerXAnchor.constraint(equalTo: emptyIconCircle.centerXAnchor),
            emptyIconView.centerYAnchor.constraint(equalTo: emptyIconCircle.centerYAnchor),
        ])

        emptyTitleLabel.text = "本机未保存（离线）"
        emptyTitleLabel.font = .systemFont(ofSize: 19, weight: .bold)
        emptyTitleLabel.textColor = Palette.primaryText
        emptyTitleLabel.textAlignment = .center
        emptyTitleLabel.accessibilityIdentifier = "diff-offline-title"

        emptyDetailBox.backgroundColor = Palette.codeSurface
        emptyDetailBox.layer.cornerRadius = 12
        emptyDetailBox.layer.borderWidth = 1.0
        emptyDetailBox.translatesAutoresizingMaskIntoConstraints = false

        emptyDetailLabel.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        emptyDetailLabel.textColor = Palette.secondaryText
        emptyDetailLabel.textAlignment = .left
        emptyDetailLabel.numberOfLines = 0
        emptyDetailLabel.translatesAutoresizingMaskIntoConstraints = false
        emptyDetailBox.addSubview(emptyDetailLabel)
        NSLayoutConstraint.activate([
            emptyDetailLabel.topAnchor.constraint(equalTo: emptyDetailBox.topAnchor, constant: 12),
            emptyDetailLabel.bottomAnchor.constraint(equalTo: emptyDetailBox.bottomAnchor, constant: -12),
            emptyDetailLabel.leadingAnchor.constraint(equalTo: emptyDetailBox.leadingAnchor, constant: 12),
            emptyDetailLabel.trailingAnchor.constraint(equalTo: emptyDetailBox.trailingAnchor, constant: -12),
        ])

        var retryCfg = UIButton.Configuration.filled()
        retryCfg.title = "联网后按需拉取"
        retryCfg.image = UIImage(
            systemName: "arrow.clockwise",
            withConfiguration: UIImage.SymbolConfiguration(pointSize: 14, weight: .semibold)
        )
        retryCfg.imagePadding = 7
        retryCfg.baseBackgroundColor = Palette.accentBlue
        retryCfg.baseForegroundColor = .white
        retryCfg.background.cornerRadius = 12
        retryCfg.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = UIFont.systemFont(ofSize: 14.5, weight: .semibold)
            return out
        }
        retryButton.configuration = retryCfg
        retryButton.addTarget(self, action: #selector(tappedRetry), for: .touchUpInside)
        retryButton.heightAnchor.constraint(equalToConstant: 44).isActive = true

        let iconWrapper = UIView()
        iconWrapper.addSubview(emptyIconCircle)
        NSLayoutConstraint.activate([
            emptyIconCircle.topAnchor.constraint(equalTo: iconWrapper.topAnchor),
            emptyIconCircle.bottomAnchor.constraint(equalTo: iconWrapper.bottomAnchor),
            emptyIconCircle.centerXAnchor.constraint(equalTo: iconWrapper.centerXAnchor),
        ])

        let emptyStack = UIStackView(arrangedSubviews: [
            iconWrapper,
            emptyTitleLabel,
            emptyDetailBox,
            retryButton,
        ])
        emptyStack.axis = .vertical
        emptyStack.spacing = 14
        emptyStack.alignment = .fill
        emptyStack.setCustomSpacing(18, after: emptyDetailBox)
        emptyStack.translatesAutoresizingMaskIntoConstraints = false
        emptyStateView.addSubview(emptyStack)

        loadingIndicator.hidesWhenStopped = true
        loadingIndicator.color = Palette.accentBlue
        loadingIndicator.translatesAutoresizingMaskIntoConstraints = false

        view.addSubview(headerBar)
        view.addSubview(headerDivider)
        view.addSubview(diffTextView)
        view.addSubview(emptyScrollView)
        view.addSubview(loadingIndicator)

        let heightConstraint = headerBar.heightAnchor.constraint(equalToConstant: 0)
        headerBarHeightConstraint = heightConstraint

        let emptyCenterY = emptyStateView.centerYAnchor.constraint(equalTo: emptyCenteringContainer.centerYAnchor)
        emptyCenterY.priority = .defaultHigh
        let emptyPreferredWidth = emptyStateView.widthAnchor.constraint(equalTo: emptyCenteringContainer.widthAnchor, constant: -48)
        emptyPreferredWidth.priority = UILayoutPriority(999)

        NSLayoutConstraint.activate([
            headerBar.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            headerBar.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            headerBar.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            heightConstraint,

            headerDivider.topAnchor.constraint(equalTo: headerBar.bottomAnchor),
            headerDivider.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            headerDivider.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            headerDivider.heightAnchor.constraint(equalToConstant: 0.5),

            headerStack.topAnchor.constraint(equalTo: headerBar.contentLayoutGuide.topAnchor, constant: 6),
            headerStack.bottomAnchor.constraint(equalTo: headerBar.contentLayoutGuide.bottomAnchor, constant: -6),
            headerStack.leadingAnchor.constraint(equalTo: headerBar.contentLayoutGuide.leadingAnchor, constant: 12),
            headerStack.trailingAnchor.constraint(equalTo: headerBar.contentLayoutGuide.trailingAnchor, constant: -12),
            headerStack.heightAnchor.constraint(equalToConstant: 44),

            diffTextView.topAnchor.constraint(equalTo: headerDivider.bottomAnchor),
            diffTextView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            diffTextView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            diffTextView.bottomAnchor.constraint(equalTo: view.bottomAnchor),

            emptyScrollView.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            emptyScrollView.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor),
            emptyScrollView.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor),
            emptyScrollView.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor),

            emptyCenteringContainer.topAnchor.constraint(equalTo: emptyScrollView.contentLayoutGuide.topAnchor),
            emptyCenteringContainer.bottomAnchor.constraint(equalTo: emptyScrollView.contentLayoutGuide.bottomAnchor),
            emptyCenteringContainer.leadingAnchor.constraint(equalTo: emptyScrollView.contentLayoutGuide.leadingAnchor),
            emptyCenteringContainer.trailingAnchor.constraint(equalTo: emptyScrollView.contentLayoutGuide.trailingAnchor),
            emptyCenteringContainer.widthAnchor.constraint(equalTo: emptyScrollView.frameLayoutGuide.widthAnchor),
            emptyCenteringContainer.heightAnchor.constraint(greaterThanOrEqualTo: emptyScrollView.frameLayoutGuide.heightAnchor),

            emptyStateView.centerXAnchor.constraint(equalTo: emptyCenteringContainer.centerXAnchor),
            emptyCenterY,
            emptyStateView.topAnchor.constraint(greaterThanOrEqualTo: emptyCenteringContainer.topAnchor, constant: 20),
            emptyStateView.bottomAnchor.constraint(lessThanOrEqualTo: emptyCenteringContainer.bottomAnchor, constant: -20),
            emptyStateView.leadingAnchor.constraint(greaterThanOrEqualTo: emptyCenteringContainer.leadingAnchor, constant: 24),
            emptyStateView.trailingAnchor.constraint(lessThanOrEqualTo: emptyCenteringContainer.trailingAnchor, constant: -24),
            emptyPreferredWidth,
            emptyStateView.widthAnchor.constraint(lessThanOrEqualToConstant: 520),

            emptyStack.topAnchor.constraint(equalTo: emptyStateView.topAnchor, constant: 24),
            emptyStack.bottomAnchor.constraint(equalTo: emptyStateView.bottomAnchor, constant: -22),
            emptyStack.leadingAnchor.constraint(equalTo: emptyStateView.leadingAnchor, constant: 20),
            emptyStack.trailingAnchor.constraint(equalTo: emptyStateView.trailingAnchor, constant: -20),

            loadingIndicator.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            loadingIndicator.centerYAnchor.constraint(equalTo: view.centerYAnchor),
        ])

        refreshDynamicLayerColors()
    }

    private func refreshDynamicLayerColors() {
        let tc = traitCollection
        emptyStateView.layer.borderColor = Palette.border.resolvedColor(with: tc).cgColor
        emptyStateView.layer.shadowOpacity = tc.userInterfaceStyle == .dark ? 0.0 : 0.06
        emptyDetailBox.layer.borderColor = Palette.border.resolvedColor(with: tc).cgColor
        let isFailure: Bool = {
            if case .failed = currentFetchState { return true }
            return false
        }()
        let badgeAccent = isFailure ? Palette.accentRed : Palette.accentAmber
        emptyIconCircle.backgroundColor = badgeAccent.withAlphaComponent(0.13)
        emptyIconCircle.layer.borderColor = badgeAccent.withAlphaComponent(0.28).resolvedColor(with: tc).cgColor
        emptyIconView.tintColor = badgeAccent
    }

    @MainActor
    @discardableResult
    func loadDiff() async -> DiffFetchState {
        if let existing = activeLoadTask {
            return await existing.value
        }

        let task = Task<DiffFetchState, Never> { @MainActor [weak self] in
            guard let self else {
                return .failed(message: "Diff 视图已释放")
            }
            guard self.isViewLoaded, !self.isBeingDismissed, !self.isMovingFromParent else {
                self.renderedPlainText = ""
                self.fileAnchors = []
                return .failed(message: "Diff 视图未加载或已关闭")
            }

            self.emptyScrollView.isHidden = true
            self.emptyStateView.isHidden = true
            self.diffTextView.isHidden = false
            self.loadingIndicator.startAnimating()

            let result = await self.syncCoordinator.fetchDiff(
                objectSha256: self.objectSha256,
                cachedText: self.initialDiffText,
                session: self.session,
                expectedGeneration: self.expectedGeneration
            )
            self.loadingIndicator.stopAnimating()

            // Astra P0 #2: Discard async load results if viewer was dismissed/popped while loading.
            guard !Task.isCancelled, self.isViewLoaded, !self.isBeingDismissed, !self.isMovingFromParent else {
                self.renderedPlainText = ""
                self.fileAnchors = []
                self.currentFetchState = nil
                return .failed(message: "Diff 视图在加载完成前已关闭")
            }

            self.currentFetchState = result
            switch result {
            case .loaded(let content, _):
                self.renderDiff(content)
            case .notCachedOffline(let sha):
                self.renderedPlainText = ""
                self.fileAnchors = []
                self.fileAnchorButtons = []
                self.setHeaderBarVisible(false)
                self.diffTextView.isHidden = true
                self.emptyScrollView.isHidden = false
                self.emptyStateView.isHidden = false
                let iconCfg = UIImage.SymbolConfiguration(pointSize: 25, weight: .semibold)
                self.emptyIconView.image = UIImage(systemName: "wifi.slash", withConfiguration: iconCfg)
                self.emptyTitleLabel.text = "本机未保存（离线）"
                self.setEmptyDetailText("""
                对象摘要: \(sha.prefix(16))…
                绑定会话: \(self.session) (gen \(self.syncCoordinator.currentGeneration(for: self.session)))
                上次同步: \(self.syncCoordinator.formattedLastSyncTime())

                当前处于离线状态，此 Diff 正文尚未缓存至本机；联机后可按需从 Home 拉取。
                """)
                self.refreshDynamicLayerColors()
            case .failed(let message):
                self.renderedPlainText = ""
                self.fileAnchors = []
                self.fileAnchorButtons = []
                self.setHeaderBarVisible(false)
                self.diffTextView.isHidden = true
                self.emptyScrollView.isHidden = false
                self.emptyStateView.isHidden = false
                let iconCfg = UIImage.SymbolConfiguration(pointSize: 25, weight: .semibold)
                self.emptyIconView.image = UIImage(systemName: "exclamationmark.triangle.fill", withConfiguration: iconCfg)
                self.emptyTitleLabel.text = "无法加载 Diff"
                self.setEmptyDetailText(message)
                self.refreshDynamicLayerColors()
            }
            return result
        }

        activeLoadTask = task
        let outcome = await task.value
        activeLoadTask = nil
        return outcome
    }

    private func setHeaderBarVisible(_ visible: Bool) {
        headerBar.isHidden = !visible
        headerDivider.isHidden = !visible
        headerBarHeightConstraint?.constant = visible ? 56 : 0
    }

    private func setEmptyDetailText(_ text: String) {
        let paragraph = NSMutableParagraphStyle()
        paragraph.lineSpacing = 4.0
        emptyDetailLabel.attributedText = NSAttributedString(
            string: text,
            attributes: [
                .font: UIFont.monospacedSystemFont(ofSize: 12, weight: .regular),
                .foregroundColor: Palette.secondaryText,
                .paragraphStyle: paragraph,
            ]
        )
    }

    private func renderDiff(_ diff: String) {
        renderedPlainText = diff
        let (attributed, anchors) = Self.formatUnifiedDiff(diff)
        fileAnchors = anchors
        selectedAnchorIndex = 0
        diffTextView.attributedText = attributed
        diffTextView.isHidden = false
        emptyScrollView.isHidden = true
        emptyStateView.isHidden = true

        headerStack.arrangedSubviews.forEach { $0.removeFromSuperview() }
        fileAnchorButtons = []

        if !anchors.isEmpty {
            let stats = Self.computeFileStats(diff: diff, anchors: anchors)
            setHeaderBarVisible(true)
            for (idx, anchor) in anchors.enumerated() {
                let btn = UIButton(type: .system)
                btn.tag = idx
                btn.heightAnchor.constraint(equalToConstant: 44).isActive = true
                btn.addTarget(self, action: #selector(tappedFileAnchor(_:)), for: .touchUpInside)
                let stat = idx < stats.count ? stats[idx] : FileDiffStats(added: 0, removed: 0)
                applyFilePillConfiguration(btn, anchor: anchor, stats: stat, selected: idx == selectedAnchorIndex)
                headerStack.addArrangedSubview(btn)
                fileAnchorButtons.append(btn)
            }
        } else {
            setHeaderBarVisible(false)
        }
    }

    private func applyFilePillConfiguration(
        _ button: UIButton,
        anchor: DiffFileAnchor,
        stats: FileDiffStats,
        selected: Bool
    ) {
        var cfg = UIButton.Configuration.filled()
        cfg.image = UIImage(
            systemName: "doc.text",
            withConfiguration: UIImage.SymbolConfiguration(pointSize: 11.5, weight: .semibold)
        )
        cfg.imagePadding = 5
        cfg.contentInsets = NSDirectionalEdgeInsets(top: 10, leading: 12, bottom: 10, trailing: 12)
        cfg.background.cornerRadius = 18
        cfg.background.strokeWidth = 1.0
        cfg.baseBackgroundColor = selected ? Palette.pillSelectedBg : Palette.pillBg
        cfg.baseForegroundColor = selected ? Palette.accentBlue : Palette.primaryText
        cfg.background.strokeColor = selected
            ? Palette.accentBlue.withAlphaComponent(0.45)
            : Palette.border

        let filename = (anchor.filePath as NSString).lastPathComponent
        let titleAttr = NSMutableAttributedString(
            string: filename,
            attributes: [
                .font: UIFont.systemFont(ofSize: 12.5, weight: selected ? .semibold : .medium),
                .foregroundColor: selected ? Palette.accentBlue : Palette.primaryText,
            ]
        )
        if stats.added > 0 || stats.removed > 0 {
            titleAttr.append(NSAttributedString(string: "  "))
            if stats.added > 0 {
                titleAttr.append(NSAttributedString(
                    string: "+\(stats.added)",
                    attributes: [
                        .font: UIFont.monospacedDigitSystemFont(ofSize: 11, weight: .bold),
                        .foregroundColor: Palette.addText,
                    ]
                ))
            }
            if stats.added > 0 && stats.removed > 0 {
                titleAttr.append(NSAttributedString(string: " "))
            }
            if stats.removed > 0 {
                titleAttr.append(NSAttributedString(
                    string: "-\(stats.removed)",
                    attributes: [
                        .font: UIFont.monospacedDigitSystemFont(ofSize: 11, weight: .bold),
                        .foregroundColor: Palette.delText,
                    ]
                ))
            }
        }
        cfg.attributedTitle = AttributedString(titleAttr)
        button.configuration = cfg
    }

    private func updateFilePillStyles() {
        guard !fileAnchors.isEmpty, fileAnchorButtons.count == fileAnchors.count else { return }
        let stats = Self.computeFileStats(diff: renderedPlainText, anchors: fileAnchors)
        for (idx, btn) in fileAnchorButtons.enumerated() {
            let stat = idx < stats.count ? stats[idx] : FileDiffStats(added: 0, removed: 0)
            applyFilePillConfiguration(btn, anchor: fileAnchors[idx], stats: stat, selected: idx == selectedAnchorIndex)
        }
    }

    private static func computeFileStats(diff: String, anchors: [DiffFileAnchor]) -> [FileDiffStats] {
        guard !anchors.isEmpty else { return [] }
        let nsDiff = diff as NSString
        var out: [FileDiffStats] = []
        out.reserveCapacity(anchors.count)
        for idx in 0..<anchors.count {
            let start = min(anchors[idx].characterOffset, nsDiff.length)
            let end = (idx + 1 < anchors.count)
                ? min(anchors[idx + 1].characterOffset, nsDiff.length)
                : nsDiff.length
            guard end > start else {
                out.append(FileDiffStats(added: 0, removed: 0))
                continue
            }
            let slice = nsDiff.substring(with: NSRange(location: start, length: end - start))
            var added = 0
            var removed = 0
            for rawLine in slice.split(separator: "\n", omittingEmptySubsequences: false) {
                if rawLine.hasPrefix("+") && !rawLine.hasPrefix("+++ ") {
                    added += 1
                } else if rawLine.hasPrefix("-") && !rawLine.hasPrefix("--- ") {
                    removed += 1
                }
            }
            out.append(FileDiffStats(added: added, removed: removed))
        }
        return out
    }

    @objc private func tappedFileAnchor(_ sender: UIButton) {
        guard sender.tag >= 0, sender.tag < fileAnchors.count else { return }
        selectedAnchorIndex = sender.tag
        updateFilePillStyles()
        let anchor = fileAnchors[sender.tag]
        let nsRange = NSRange(location: min(anchor.characterOffset, diffTextView.attributedText.length), length: 1)
        diffTextView.scrollRangeToVisible(nsRange)
    }

    @objc private func tappedRetry() {
        Task { @MainActor [weak self] in
            _ = await self?.loadDiff()
        }
    }

    static func formatUnifiedDiff(_ text: String) -> (NSAttributedString, [DiffFileAnchor]) {
        let baseFont = UIFont.monospacedSystemFont(ofSize: 11.8, weight: .regular)
        let mediumFont = UIFont.monospacedSystemFont(ofSize: 11.4, weight: .medium)
        let boldFont = UIFont.monospacedSystemFont(ofSize: 11.8, weight: .semibold)

        let bodyParagraph = NSMutableParagraphStyle()
        bodyParagraph.lineSpacing = 4.0

        let fileHeaderParagraph = NSMutableParagraphStyle()
        fileHeaderParagraph.lineSpacing = 4.0
        fileHeaderParagraph.paragraphSpacingBefore = 8.0

        let hunkParagraph = NSMutableParagraphStyle()
        hunkParagraph.lineSpacing = 4.0
        hunkParagraph.paragraphSpacingBefore = 3.0

        let result = NSMutableAttributedString()
        var anchors: [DiffFileAnchor] = []

        let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
        for (idx, rawLine) in lines.enumerated() {
            let line = String(rawLine)
            let suffix = (idx < lines.count - 1) ? "\n" : ""
            let fullLine = line + suffix
            let currentOffset = result.length

            var attrs: [NSAttributedString.Key: Any] = [
                .font: baseFont,
                .foregroundColor: Palette.primaryText,
                .paragraphStyle: bodyParagraph,
            ]

            if line.hasPrefix("diff --git ") {
                attrs[.font] = boldFont
                attrs[.foregroundColor] = Palette.primaryText
                attrs[.backgroundColor] = Palette.fileHeaderBg
                attrs[.paragraphStyle] = idx > 0 ? fileHeaderParagraph : bodyParagraph
                let parts = line.split(separator: " ")
                let rawPath = parts.last.map(String.init) ?? line
                let cleanPath = rawPath.hasPrefix("b/") ? String(rawPath.dropFirst(2)) : rawPath
                anchors.append(DiffFileAnchor(filePath: cleanPath, characterOffset: currentOffset))
            } else if line.hasPrefix("+++ ") || line.hasPrefix("--- ") || line.hasPrefix("index ") || line.hasPrefix("new file ") || line.hasPrefix("deleted file ") {
                attrs[.font] = mediumFont
                attrs[.foregroundColor] = Palette.secondaryText
                attrs[.backgroundColor] = Palette.metaLineBg
                if line.hasPrefix("+++ ") && anchors.isEmpty {
                    let rawPath = String(line.dropFirst(4)).trimmingCharacters(in: .whitespaces)
                    let cleanPath = rawPath.hasPrefix("b/") ? String(rawPath.dropFirst(2)) : rawPath
                    if cleanPath != "/dev/null" && !cleanPath.isEmpty {
                        anchors.append(DiffFileAnchor(filePath: cleanPath, characterOffset: currentOffset))
                    }
                }
            } else if line.hasPrefix("@@") {
                attrs[.font] = boldFont
                attrs[.foregroundColor] = Palette.hunkText
                attrs[.backgroundColor] = Palette.hunkBg
                attrs[.paragraphStyle] = hunkParagraph
            } else if line.hasPrefix("+") {
                attrs[.foregroundColor] = Palette.addText
                attrs[.backgroundColor] = Palette.addBg
            } else if line.hasPrefix("-") {
                attrs[.foregroundColor] = Palette.delText
                attrs[.backgroundColor] = Palette.delBg
            }

            result.append(NSAttributedString(string: fullLine, attributes: attrs))
        }

        return (result, anchors)
    }
}
