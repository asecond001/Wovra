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
    let objectSha256: String
    let session: String
    let expectedGeneration: UInt64?
    private let initialDiffText: String?
    private let syncCoordinator: SyncCoordinator

    private let headerBar = UIScrollView()
    private let headerStack = UIStackView()
    private let diffTextView = UITextView()
    private let emptyStateView = UIView()
    private let emptyTitleLabel = UILabel()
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
        syncCoordinator: SyncCoordinator
    ) {
        self.objectSha256 = objectSha256
        self.initialDiffText = initialDiffText
        self.session = session
        self.expectedGeneration = expectedGeneration
        self.syncCoordinator = syncCoordinator
        super.init(nibName: nil, bundle: nil)
        self.title = title
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        setupUI()
        Task { @MainActor [weak self] in
            await self?.loadDiff()
        }
    }

    private func setupUI() {
        headerBar.showsHorizontalScrollIndicator = false
        headerBar.backgroundColor = .secondarySystemBackground
        headerBar.layer.borderWidth = 0.5
        headerBar.layer.borderColor = UIColor.separator.cgColor
        headerBar.isHidden = true
        headerBar.translatesAutoresizingMaskIntoConstraints = false

        headerStack.axis = .horizontal
        headerStack.spacing = 8
        headerStack.alignment = .center
        headerStack.translatesAutoresizingMaskIntoConstraints = false
        headerBar.addSubview(headerStack)

        diffTextView.isEditable = false
        diffTextView.alwaysBounceVertical = true
        diffTextView.backgroundColor = .systemBackground
        diffTextView.textContainerInset = UIEdgeInsets(top: 12, left: 10, bottom: 20, right: 10)
        diffTextView.translatesAutoresizingMaskIntoConstraints = false
        diffTextView.accessibilityIdentifier = "diff-text-view"

        emptyStateView.backgroundColor = .secondarySystemGroupedBackground
        emptyStateView.layer.cornerRadius = 14
        emptyStateView.layer.borderWidth = 1.0
        emptyStateView.layer.borderColor = UIColor.systemOrange.withAlphaComponent(0.55).cgColor
        emptyStateView.isHidden = true
        emptyStateView.translatesAutoresizingMaskIntoConstraints = false
        emptyStateView.accessibilityIdentifier = "diff-offline-banner"

        let icon = UIImageView(image: UIImage(systemName: "wifi.slash"))
        icon.tintColor = .systemOrange
        icon.contentMode = .scaleAspectFit
        icon.heightAnchor.constraint(equalToConstant: 36).isActive = true

        emptyTitleLabel.text = "本机未保存（离线）"
        emptyTitleLabel.font = .systemFont(ofSize: 18, weight: .bold)
        emptyTitleLabel.textColor = .label
        emptyTitleLabel.textAlignment = .center
        emptyTitleLabel.accessibilityIdentifier = "diff-offline-title"

        emptyDetailLabel.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        emptyDetailLabel.textColor = .secondaryLabel
        emptyDetailLabel.textAlignment = .center
        emptyDetailLabel.numberOfLines = 0

        var retryCfg = UIButton.Configuration.tinted()
        retryCfg.title = "联网后按需拉取"
        retryButton.configuration = retryCfg
        retryButton.addTarget(self, action: #selector(tappedRetry), for: .touchUpInside)

        let emptyStack = UIStackView(arrangedSubviews: [icon, emptyTitleLabel, emptyDetailLabel, retryButton])
        emptyStack.axis = .vertical
        emptyStack.spacing = 10
        emptyStack.alignment = .center
        emptyStack.translatesAutoresizingMaskIntoConstraints = false
        emptyStateView.addSubview(emptyStack)

        loadingIndicator.hidesWhenStopped = true
        loadingIndicator.translatesAutoresizingMaskIntoConstraints = false

        view.addSubview(headerBar)
        view.addSubview(diffTextView)
        view.addSubview(emptyStateView)
        view.addSubview(loadingIndicator)

        NSLayoutConstraint.activate([
            headerBar.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            headerBar.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            headerBar.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            headerBar.heightAnchor.constraint(equalToConstant: 42),

            headerStack.topAnchor.constraint(equalTo: headerBar.contentLayoutGuide.topAnchor, constant: 6),
            headerStack.bottomAnchor.constraint(equalTo: headerBar.contentLayoutGuide.bottomAnchor, constant: -6),
            headerStack.leadingAnchor.constraint(equalTo: headerBar.contentLayoutGuide.leadingAnchor, constant: 12),
            headerStack.trailingAnchor.constraint(equalTo: headerBar.contentLayoutGuide.trailingAnchor, constant: -12),
            headerStack.heightAnchor.constraint(equalToConstant: 30),

            diffTextView.topAnchor.constraint(equalTo: headerBar.bottomAnchor),
            diffTextView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            diffTextView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            diffTextView.bottomAnchor.constraint(equalTo: view.bottomAnchor),

            emptyStateView.centerYAnchor.constraint(equalTo: view.safeAreaLayoutGuide.centerYAnchor),
            emptyStateView.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 24),
            emptyStateView.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -24),

            emptyStack.topAnchor.constraint(equalTo: emptyStateView.topAnchor, constant: 20),
            emptyStack.bottomAnchor.constraint(equalTo: emptyStateView.bottomAnchor, constant: -20),
            emptyStack.leadingAnchor.constraint(equalTo: emptyStateView.leadingAnchor, constant: 16),
            emptyStack.trailingAnchor.constraint(equalTo: emptyStateView.trailingAnchor, constant: -16),

            loadingIndicator.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            loadingIndicator.centerYAnchor.constraint(equalTo: view.centerYAnchor),
        ])
    }

    @MainActor
    @discardableResult
    func loadDiff() async -> DiffFetchState {
        emptyStateView.isHidden = true
        diffTextView.isHidden = false
        loadingIndicator.startAnimating()

        let result = await syncCoordinator.fetchDiff(
            objectSha256: objectSha256,
            cachedText: initialDiffText,
            session: session,
            expectedGeneration: expectedGeneration
        )
        loadingIndicator.stopAnimating()
        currentFetchState = result

        switch result {
        case .loaded(let content, _):
            renderDiff(content)
        case .notCachedOffline(let sha):
            renderedPlainText = ""
            fileAnchors = []
            headerBar.isHidden = true
            diffTextView.isHidden = true
            emptyStateView.isHidden = false
            emptyTitleLabel.text = "本机未保存（离线）"
            emptyDetailLabel.text = """
            对象摘要: \(sha.prefix(16))…
            会话: \(session) (gen \(syncCoordinator.currentGeneration(for: session)))
            上次同步: \(syncCoordinator.formattedLastSyncTime())
            当前处于离线状态，此 Diff 正文尚未缓存至本机；联机后可按需从 Home 拉取。
            """
        case .failed(let message):
            renderedPlainText = ""
            fileAnchors = []
            headerBar.isHidden = true
            diffTextView.isHidden = true
            emptyStateView.isHidden = false
            emptyTitleLabel.text = "无法加载 Diff"
            emptyDetailLabel.text = message
        }
        return result
    }

    private func renderDiff(_ diff: String) {
        renderedPlainText = diff
        let (attributed, anchors) = Self.formatUnifiedDiff(diff)
        fileAnchors = anchors
        diffTextView.attributedText = attributed
        diffTextView.isHidden = false
        emptyStateView.isHidden = true

        headerStack.arrangedSubviews.forEach { $0.removeFromSuperview() }
        if !anchors.isEmpty {
            headerBar.isHidden = false
            for (idx, anchor) in anchors.enumerated() {
                let btn = UIButton(type: .system)
                var cfg = UIButton.Configuration.tinted()
                cfg.title = (anchor.filePath as NSString).lastPathComponent
                cfg.buttonSize = .mini
                btn.configuration = cfg
                btn.tag = idx
                btn.addTarget(self, action: #selector(tappedFileAnchor(_:)), for: .touchUpInside)
                headerStack.addArrangedSubview(btn)
            }
        } else {
            headerBar.isHidden = true
        }
    }

    @objc private func tappedFileAnchor(_ sender: UIButton) {
        guard sender.tag >= 0, sender.tag < fileAnchors.count else { return }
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
        let baseFont = UIFont.monospacedSystemFont(ofSize: 12.5, weight: .regular)
        let boldFont = UIFont.monospacedSystemFont(ofSize: 12.5, weight: .bold)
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
                .foregroundColor: UIColor.label,
            ]

            if line.hasPrefix("diff --git ") {
                attrs[.font] = boldFont
                attrs[.backgroundColor] = UIColor.secondarySystemFill
                let parts = line.split(separator: " ")
                let rawPath = parts.last.map(String.init) ?? line
                let cleanPath = rawPath.hasPrefix("b/") ? String(rawPath.dropFirst(2)) : rawPath
                anchors.append(DiffFileAnchor(filePath: cleanPath, characterOffset: currentOffset))
            } else if line.hasPrefix("+++ ") || line.hasPrefix("--- ") {
                attrs[.font] = boldFont
                attrs[.foregroundColor] = UIColor.secondaryLabel
                attrs[.backgroundColor] = UIColor.tertiarySystemFill
                if line.hasPrefix("+++ ") && anchors.isEmpty {
                    let rawPath = String(line.dropFirst(4)).trimmingCharacters(in: .whitespaces)
                    let cleanPath = rawPath.hasPrefix("b/") ? String(rawPath.dropFirst(2)) : rawPath
                    if cleanPath != "/dev/null" && !cleanPath.isEmpty {
                        anchors.append(DiffFileAnchor(filePath: cleanPath, characterOffset: currentOffset))
                    }
                }
            } else if line.hasPrefix("@@") {
                attrs[.font] = boldFont
                attrs[.foregroundColor] = UIColor.systemIndigo
                attrs[.backgroundColor] = UIColor.systemIndigo.withAlphaComponent(0.12)
            } else if line.hasPrefix("+") {
                attrs[.foregroundColor] = UIColor.systemGreen
                attrs[.backgroundColor] = UIColor.systemGreen.withAlphaComponent(0.13)
            } else if line.hasPrefix("-") {
                attrs[.foregroundColor] = UIColor.systemRed
                attrs[.backgroundColor] = UIColor.systemRed.withAlphaComponent(0.13)
            }

            result.append(NSAttributedString(string: fullLine, attributes: attrs))
        }

        return (result, anchors)
    }
}
