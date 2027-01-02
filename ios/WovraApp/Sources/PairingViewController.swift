import UIKit
import AVFoundation

/// M2 Device Pairing screen (ADR §4.1, §6.1):
/// - Supports real-device QR camera scanning (`AVCaptureSession`) when camera permission & Info.plist usage string exist
/// - Supports manual paste of QR JSON payload for simulator, headless Home, and automated tests
/// - Displays Home public key fingerprint (`homeCertFp`), workspace name, and 6-digit verification `shortCode`
/// - Waits for user confirmation on trusted desktop before calling `finishPairing` and persisting identity to Keychain
final class PairingViewController: UIViewController {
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
        static let viewfinderBg = UIColor(red: 0.043, green: 0.051, blue: 0.071, alpha: 1.0)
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
        static let accentBlueFill = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.231, green: 0.510, blue: 0.965, alpha: 1.0)
                : UIColor(red: 0.114, green: 0.306, blue: 0.847, alpha: 1.0)
        }
        static let accentGreen = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.133, green: 0.773, blue: 0.369, alpha: 1.0)
                : UIColor(red: 0.082, green: 0.502, blue: 0.239, alpha: 1.0)
        }
        static let confirmFill = UIColor { trait in
            trait.userInterfaceStyle == .dark
                ? UIColor(red: 0.098, green: 0.588, blue: 0.286, alpha: 1.0)
                : UIColor(red: 0.086, green: 0.639, blue: 0.290, alpha: 1.0)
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
    }

    /// Lightweight 4-corner scanner viewfinder reticle that overlays the camera preview without obstructing it.
    private final class ReticleOverlayView: UIView {
        override init(frame: CGRect) {
            super.init(frame: frame)
            backgroundColor = .clear
            isUserInteractionEnabled = false
        }

        required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

        override func draw(_ rect: CGRect) {
            guard let ctx = UIGraphicsGetCurrentContext() else { return }
            let insetX: CGFloat = 18
            let insetY: CGFloat = 16
            let box = rect.insetBy(dx: insetX, dy: insetY)
            let cornerLen: CGFloat = 20

            ctx.setStrokeColor(UIColor(red: 0.376, green: 0.647, blue: 0.980, alpha: 0.85).cgColor)
            ctx.setLineWidth(2.5)
            ctx.setLineCap(.round)
            ctx.setLineJoin(.round)

            // Top-left
            ctx.move(to: CGPoint(x: box.minX, y: box.minY + cornerLen))
            ctx.addLine(to: CGPoint(x: box.minX, y: box.minY))
            ctx.addLine(to: CGPoint(x: box.minX + cornerLen, y: box.minY))

            // Top-right
            ctx.move(to: CGPoint(x: box.maxX - cornerLen, y: box.minY))
            ctx.addLine(to: CGPoint(x: box.maxX, y: box.minY))
            ctx.addLine(to: CGPoint(x: box.maxX, y: box.minY + cornerLen))

            // Bottom-left
            ctx.move(to: CGPoint(x: box.minX, y: box.maxY - cornerLen))
            ctx.addLine(to: CGPoint(x: box.minX, y: box.maxY))
            ctx.addLine(to: CGPoint(x: box.minX + cornerLen, y: box.maxY))

            // Bottom-right
            ctx.move(to: CGPoint(x: box.maxX - cornerLen, y: box.maxY))
            ctx.addLine(to: CGPoint(x: box.maxX, y: box.maxY))
            ctx.addLine(to: CGPoint(x: box.maxX, y: box.maxY - cornerLen))

            ctx.strokePath()
        }
    }

    private let syncCoordinator: SyncCoordinator
    private let deviceNameProvider: () -> String

    private let scrollView = UIScrollView()
    private let contentStack = UIStackView()

    // Step progress pills
    private let step1Pill = UIView()
    private let step1Label = UILabel()
    private let step2Pill = UIView()
    private let step2Label = UILabel()

    // Camera scanner container
    private let scannerCard = UIView()
    private let scannerPreviewContainer = UIView()
    private let reticleOverlay = ReticleOverlayView()
    private let scannerPlaceholderStack = UIStackView()
    private let scannerStatusLabel = UILabel()
    private let startScanButton = UIButton(type: .system)
    private var captureSession: AVCaptureSession?
    private var previewLayer: AVCaptureVideoPreviewLayer?

    // Manual QR JSON / Phase 4 Offer / Device Directory paste
    private let pasteCard = UIView()
    private let qrTextView = UITextView()
    private let qrPlaceholderLabel = UILabel()
    private let beginButton = UIButton(type: .system)

    // Phase 4 Pairing Offer / Device Directory discovery card
    private let discoveryCard = UIView()
    private let discoveryTitleLabel = UILabel()
    private let discoveryDetailLabel = UILabel()
    private let discoveryPairButton = UIButton(type: .system)
    private(set) var discoveredOffer: FfiPairingOffer?
    private(set) var discoveredDevices: [FfiDiscoveredDevice] = []
    private var lastDirectoryPayload: String?

    // Verification card (shown after `beginPairing`)
    private let verifyCard = UIView()
    private let workspaceBadge = UIView()
    private let workspaceLabel = UILabel()
    private let fingerprintBox = UIView()
    private let fingerprintLabel = UILabel()
    private let shortCodeBox = UIView()
    private let shortCodeLabel = UILabel()
    private let addrLabel = UILabel()
    private let expiryPill = UIView()
    private let expiryLabel = UILabel()
    private let keychainNoteBox = UIView()
    private let finishButton = UIButton(type: .system)

    // Feedback
    private let feedbackContainer = UIView()
    private let feedbackLabel = UILabel()
    private let spinner = UIActivityIndicatorView(style: .medium)

    private(set) var activeSession: PairingSessionInfo?
    private var savedPickup: (session: PairingSessionInfo, identity: PairedIdentity)?
    private(set) var pairedIdentity: PairedIdentity?
    private(set) var lastErrorMessage: String?

    var onPairingCompleted: ((PairedIdentity) -> Void)?

    init(
        syncCoordinator: SyncCoordinator,
        deviceNameProvider: @escaping () -> String = { UIDevice.current.name }
    ) {
        self.syncCoordinator = syncCoordinator
        self.deviceNameProvider = deviceNameProvider
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "配对工作区主机"
        view.backgroundColor = Palette.canvas
        configureNavigationAppearance()

        navigationItem.leftBarButtonItem = UIBarButtonItem(
            title: "关闭",
            style: .plain,
            target: self,
            action: #selector(tappedClose)
        )

        setupUI()
        updateStepProgress(step2Active: false)
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        stopCameraScanner()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = scannerPreviewContainer.bounds
        refreshDynamicLayerColors()
    }

    override func traitCollectionDidChange(_ previousTraitCollection: UITraitCollection?) {
        super.traitCollectionDidChange(previousTraitCollection)
        if traitCollection.hasDifferentColorAppearance(comparedTo: previousTraitCollection) {
            refreshDynamicLayerColors()
            updateStepProgress(step2Active: activeSession != nil)
        }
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
        scrollView.keyboardDismissMode = .interactive
        scrollView.showsVerticalScrollIndicator = false
        view.addSubview(scrollView)

        contentStack.axis = .vertical
        contentStack.spacing = 11
        contentStack.translatesAutoresizingMaskIntoConstraints = false
        scrollView.addSubview(contentStack)

        NSLayoutConstraint.activate([
            scrollView.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            scrollView.bottomAnchor.constraint(equalTo: view.keyboardLayoutGuide.topAnchor),
            scrollView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: view.trailingAnchor),

            contentStack.topAnchor.constraint(equalTo: scrollView.contentLayoutGuide.topAnchor, constant: 10),
            contentStack.bottomAnchor.constraint(equalTo: scrollView.contentLayoutGuide.bottomAnchor, constant: -24),
            contentStack.leadingAnchor.constraint(equalTo: scrollView.frameLayoutGuide.leadingAnchor, constant: 16),
            contentStack.trailingAnchor.constraint(equalTo: scrollView.frameLayoutGuide.trailingAnchor, constant: -16),
        ])

        // 0. Step Flow Header
        configureStepPill(step1Pill, label: step1Label, text: "1  扫码或粘贴邀请")
        configureStepPill(step2Pill, label: step2Label, text: "2  核对指纹与短码")
        let chevron = UIImageView(
            image: UIImage(
                systemName: "chevron.right",
                withConfiguration: UIImage.SymbolConfiguration(pointSize: 11, weight: .semibold)
            )
        )
        chevron.tintColor = Palette.secondaryText
        chevron.setContentHuggingPriority(.required, for: .horizontal)

        let stepsRow = UIStackView(arrangedSubviews: [step1Pill, chevron, step2Pill])
        stepsRow.axis = .horizontal
        stepsRow.spacing = 8
        stepsRow.alignment = .center
        stepsRow.distribution = .fill
        step1Pill.widthAnchor.constraint(equalTo: step2Pill.widthAnchor).isActive = true
        contentStack.addArrangedSubview(stepsRow)

        // 1. Camera QR Card
        styleCard(scannerCard)
        let scanStepBadge = makeSmallBadge(text: "STEP 1", tint: Palette.accentBlue)
        let scanHeader = UILabel()
        scanHeader.text = "相机扫码配对"
        scanHeader.font = .systemFont(ofSize: 16, weight: .bold)
        scanHeader.textColor = Palette.primaryText

        let scanHeaderRow = UIStackView(arrangedSubviews: [scanStepBadge, scanHeader, UIView()])
        scanHeaderRow.axis = .horizontal
        scanHeaderRow.spacing = 8
        scanHeaderRow.alignment = .center

        scannerPreviewContainer.backgroundColor = Palette.viewfinderBg
        scannerPreviewContainer.layer.cornerRadius = 14
        scannerPreviewContainer.layer.borderWidth = 1.0
        scannerPreviewContainer.clipsToBounds = true
        scannerPreviewContainer.heightAnchor.constraint(equalToConstant: 96).isActive = true

        reticleOverlay.translatesAutoresizingMaskIntoConstraints = false
        scannerPreviewContainer.addSubview(reticleOverlay)

        let viewfinderIcon = UIImageView(
            image: UIImage(
                systemName: "qrcode.viewfinder",
                withConfiguration: UIImage.SymbolConfiguration(pointSize: 30, weight: .light)
            )
        )
        viewfinderIcon.tintColor = UIColor(red: 0.376, green: 0.647, blue: 0.980, alpha: 0.85)
        viewfinderIcon.contentMode = .scaleAspectFit

        scannerStatusLabel.text = "点击下方按钮扫描桌面端或无头主机生成的单次邀请二维码（有效期 2 分钟）。"
        scannerStatusLabel.font = .systemFont(ofSize: 12.5, weight: .regular)
        scannerStatusLabel.textColor = UIColor(white: 0.78, alpha: 1.0)
        scannerStatusLabel.numberOfLines = 0
        scannerStatusLabel.textAlignment = .center

        scannerPlaceholderStack.axis = .vertical
        scannerPlaceholderStack.spacing = 8
        scannerPlaceholderStack.alignment = .center
        scannerPlaceholderStack.addArrangedSubview(viewfinderIcon)
        scannerPlaceholderStack.addArrangedSubview(scannerStatusLabel)
        scannerPlaceholderStack.translatesAutoresizingMaskIntoConstraints = false
        scannerPreviewContainer.addSubview(scannerPlaceholderStack)

        NSLayoutConstraint.activate([
            reticleOverlay.topAnchor.constraint(equalTo: scannerPreviewContainer.topAnchor),
            reticleOverlay.bottomAnchor.constraint(equalTo: scannerPreviewContainer.bottomAnchor),
            reticleOverlay.leadingAnchor.constraint(equalTo: scannerPreviewContainer.leadingAnchor),
            reticleOverlay.trailingAnchor.constraint(equalTo: scannerPreviewContainer.trailingAnchor),

            scannerPlaceholderStack.centerYAnchor.constraint(equalTo: scannerPreviewContainer.centerYAnchor),
            scannerPlaceholderStack.leadingAnchor.constraint(equalTo: scannerPreviewContainer.leadingAnchor, constant: 28),
            scannerPlaceholderStack.trailingAnchor.constraint(equalTo: scannerPreviewContainer.trailingAnchor, constant: -28),
        ])

        var scanBtnCfg = UIButton.Configuration.filled()
        scanBtnCfg.title = "打开相机扫描二维码"
        scanBtnCfg.image = UIImage(
            systemName: "qrcode.viewfinder",
            withConfiguration: UIImage.SymbolConfiguration(pointSize: 15, weight: .semibold)
        )
        scanBtnCfg.imagePadding = 7
        scanBtnCfg.baseBackgroundColor = Palette.accentBlueFill
        scanBtnCfg.baseForegroundColor = .white
        scanBtnCfg.background.cornerRadius = 12
        scanBtnCfg.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = UIFont.systemFont(ofSize: 14.5, weight: .semibold)
            return out
        }
        startScanButton.configuration = scanBtnCfg
        startScanButton.addTarget(self, action: #selector(tappedStartScan), for: .touchUpInside)
        startScanButton.heightAnchor.constraint(equalToConstant: 44).isActive = true

        let scanStack = UIStackView(arrangedSubviews: [scanHeaderRow, scannerPreviewContainer, startScanButton])
        scanStack.axis = .vertical
        scanStack.spacing = 10
        embed(scanStack, in: scannerCard, inset: 13)
        contentStack.addArrangedSubview(scannerCard)

        // 2. Manual Paste Card
        styleCard(pasteCard)
        let pasteIcon = UIImageView(
            image: UIImage(
                systemName: "doc.on.clipboard",
                withConfiguration: UIImage.SymbolConfiguration(pointSize: 14, weight: .semibold)
            )
        )
        pasteIcon.tintColor = Palette.accentBlue
        let pasteHeader = UILabel()
        pasteHeader.text = "粘贴 QR JSON 载荷"
        pasteHeader.font = .systemFont(ofSize: 15.5, weight: .bold)
        pasteHeader.textColor = Palette.primaryText
        let pasteTag = makeSmallBadge(text: "模拟器 / 终端", tint: Palette.secondaryText)

        let pasteHeaderRow = UIStackView(arrangedSubviews: [pasteIcon, pasteHeader, UIView(), pasteTag])
        pasteHeaderRow.axis = .horizontal
        pasteHeaderRow.spacing = 7
        pasteHeaderRow.alignment = .center

        qrTextView.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        qrTextView.textColor = Palette.primaryText
        qrTextView.backgroundColor = Palette.codeSurface
        qrTextView.layer.cornerRadius = 10
        qrTextView.layer.borderWidth = 1.0
        qrTextView.autocapitalizationType = .none
        qrTextView.autocorrectionType = .no
        qrTextView.textContainerInset = UIEdgeInsets(top: 10, left: 10, bottom: 10, right: 10)
        qrTextView.delegate = self
        qrTextView.heightAnchor.constraint(equalToConstant: 88).isActive = true
        qrTextView.accessibilityIdentifier = "pairing-qr-input"

        qrPlaceholderLabel.text = "粘贴桌面端生成的邀请 JSON（包含 home_cert_fp 与 pairing_id）…"
        qrPlaceholderLabel.font = .monospacedSystemFont(ofSize: 11.5, weight: .regular)
        qrPlaceholderLabel.textColor = Palette.secondaryText.withAlphaComponent(0.75)
        qrPlaceholderLabel.numberOfLines = 0
        qrPlaceholderLabel.translatesAutoresizingMaskIntoConstraints = false
        qrTextView.addSubview(qrPlaceholderLabel)
        NSLayoutConstraint.activate([
            qrPlaceholderLabel.topAnchor.constraint(equalTo: qrTextView.topAnchor, constant: 10),
            qrPlaceholderLabel.leadingAnchor.constraint(equalTo: qrTextView.leadingAnchor, constant: 14),
            qrPlaceholderLabel.trailingAnchor.constraint(equalTo: qrTextView.frameLayoutGuide.trailingAnchor, constant: -14),
        ])

        var beginCfg = UIButton.Configuration.filled()
        beginCfg.title = "校验指纹并生成 6 位核对短码"
        beginCfg.image = UIImage(
            systemName: "checkmark.seal",
            withConfiguration: UIImage.SymbolConfiguration(pointSize: 14.5, weight: .semibold)
        )
        beginCfg.imagePadding = 7
        beginCfg.baseBackgroundColor = Palette.accentBlueFill
        beginCfg.baseForegroundColor = .white
        beginCfg.background.cornerRadius = 12
        beginCfg.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = UIFont.systemFont(ofSize: 14.5, weight: .semibold)
            return out
        }
        beginButton.configuration = beginCfg
        beginButton.addTarget(self, action: #selector(tappedBeginPairing), for: .touchUpInside)
        beginButton.heightAnchor.constraint(equalToConstant: 46).isActive = true
        beginButton.accessibilityIdentifier = "pairing-begin-button"

        let pasteStack = UIStackView(arrangedSubviews: [pasteHeaderRow, qrTextView, beginButton])
        pasteStack.axis = .vertical
        pasteStack.spacing = 11
        embed(pasteStack, in: pasteCard)

        // 2b. Phase 4 Pairing Offer / Device Directory Discovery Card
        styleCard(discoveryCard)
        discoveryCard.isHidden = true
        discoveryCard.accessibilityIdentifier = "pairing-discovery-card"

        discoveryTitleLabel.font = .systemFont(ofSize: 15, weight: .semibold)
        discoveryTitleLabel.textColor = Palette.primaryText
        discoveryTitleLabel.numberOfLines = 0

        discoveryDetailLabel.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        discoveryDetailLabel.textColor = Palette.secondaryText
        discoveryDetailLabel.numberOfLines = 0

        var quickPairCfg = UIButton.Configuration.filled()
        quickPairCfg.title = "一键配对此设备"
        quickPairCfg.baseBackgroundColor = Palette.accentBlueFill
        quickPairCfg.baseForegroundColor = .white
        quickPairCfg.background.cornerRadius = 10
        discoveryPairButton.configuration = quickPairCfg
        discoveryPairButton.addTarget(self, action: #selector(tappedDiscoveredOfferPair), for: .touchUpInside)
        discoveryPairButton.heightAnchor.constraint(equalToConstant: 42).isActive = true

        let discoveryStack = UIStackView(arrangedSubviews: [discoveryTitleLabel, discoveryDetailLabel, discoveryPairButton])
        discoveryStack.axis = .vertical
        discoveryStack.spacing = 8
        embed(discoveryStack, in: discoveryCard, inset: 13)

        // 3. Verification Card (Hidden until `beginPairing` succeeds; placed right after Scanner Card so it is immediately visible)
        styleCard(verifyCard)
        verifyCard.isHidden = true
        verifyCard.accessibilityIdentifier = "pairing-verify-card"

        let verifyStepBadge = makeSmallBadge(text: "STEP 2", tint: Palette.accentGreen)
        let verifyHeader = UILabel()
        verifyHeader.text = "核对主机身份与 6 位短码"
        verifyHeader.font = .systemFont(ofSize: 16.5, weight: .bold)
        verifyHeader.textColor = Palette.primaryText

        let verifyHeaderRow = UIStackView(arrangedSubviews: [verifyStepBadge, verifyHeader, UIView()])
        verifyHeaderRow.axis = .horizontal
        verifyHeaderRow.spacing = 8
        verifyHeaderRow.alignment = .center

        // Workspace badge + label + address
        workspaceBadge.backgroundColor = Palette.accentBlue.withAlphaComponent(0.14)
        workspaceBadge.layer.cornerRadius = 10
        workspaceBadge.translatesAutoresizingMaskIntoConstraints = false
        let wsIcon = UIImageView(
            image: UIImage(
                systemName: "desktopcomputer",
                withConfiguration: UIImage.SymbolConfiguration(pointSize: 16, weight: .semibold)
            )
        )
        wsIcon.tintColor = Palette.accentBlue
        wsIcon.translatesAutoresizingMaskIntoConstraints = false
        workspaceBadge.addSubview(wsIcon)
        NSLayoutConstraint.activate([
            workspaceBadge.widthAnchor.constraint(equalToConstant: 36),
            workspaceBadge.heightAnchor.constraint(equalToConstant: 36),
            wsIcon.centerXAnchor.constraint(equalTo: workspaceBadge.centerXAnchor),
            wsIcon.centerYAnchor.constraint(equalTo: workspaceBadge.centerYAnchor),
        ])

        workspaceLabel.font = .systemFont(ofSize: 15, weight: .semibold)
        workspaceLabel.textColor = Palette.primaryText
        workspaceLabel.accessibilityIdentifier = "pairing-workspace-label"

        addrLabel.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        addrLabel.textColor = Palette.secondaryText
        addrLabel.numberOfLines = 0

        let wsTextStack = UIStackView(arrangedSubviews: [workspaceLabel, addrLabel])
        wsTextStack.axis = .vertical
        wsTextStack.spacing = 3

        let wsRow = UIStackView(arrangedSubviews: [workspaceBadge, wsTextStack])
        wsRow.axis = .horizontal
        wsRow.spacing = 11
        wsRow.alignment = .center

        // SHA-256 Fingerprint Box
        fingerprintBox.backgroundColor = Palette.codeSurface
        fingerprintBox.layer.cornerRadius = 11
        fingerprintBox.layer.borderWidth = 1.0

        let fpHeader = UILabel()
        fpHeader.text = "HOME 公钥指纹 · SHA-256"
        fpHeader.font = .monospacedSystemFont(ofSize: 10.5, weight: .semibold)
        fpHeader.textColor = Palette.secondaryText

        fingerprintLabel.font = .monospacedSystemFont(ofSize: 11.5, weight: .medium)
        fingerprintLabel.textColor = Palette.primaryText
        fingerprintLabel.numberOfLines = 0
        fingerprintLabel.accessibilityIdentifier = "pairing-fingerprint-label"

        let fpStack = UIStackView(arrangedSubviews: [fpHeader, fingerprintLabel])
        fpStack.axis = .vertical
        fpStack.spacing = 5
        embed(fpStack, in: fingerprintBox, inset: 12)

        // Hero 6-Digit Short Code Display Box
        shortCodeBox.backgroundColor = Palette.accentBlue.withAlphaComponent(0.10)
        shortCodeBox.layer.cornerRadius = 14
        shortCodeBox.layer.borderWidth = 1.2

        let shortCodeCaption = UILabel()
        shortCodeCaption.text = "请在桌面端确认以下 6 位核对短码一致"
        shortCodeCaption.font = .systemFont(ofSize: 11.5, weight: .medium)
        shortCodeCaption.textColor = Palette.accentBlue
        shortCodeCaption.textAlignment = .center

        shortCodeLabel.font = .monospacedDigitSystemFont(ofSize: 36, weight: .bold)
        shortCodeLabel.textColor = Palette.accentBlue
        shortCodeLabel.textAlignment = .center
        shortCodeLabel.accessibilityIdentifier = "pairing-shortcode-label"

        let shortCodeStack = UIStackView(arrangedSubviews: [shortCodeCaption, shortCodeLabel])
        shortCodeStack.axis = .vertical
        shortCodeStack.spacing = 2
        shortCodeStack.alignment = .center
        embed(shortCodeStack, in: shortCodeBox, inset: 10)

        // Expiry row
        expiryPill.backgroundColor = Palette.accentAmber.withAlphaComponent(0.11)
        expiryPill.layer.cornerRadius = 10
        expiryPill.layer.borderWidth = 1.0

        let expiryIcon = UIImageView(
            image: UIImage(
                systemName: "timer",
                withConfiguration: UIImage.SymbolConfiguration(pointSize: 13, weight: .semibold)
            )
        )
        expiryIcon.tintColor = Palette.accentAmber
        expiryIcon.setContentHuggingPriority(.required, for: .horizontal)

        expiryLabel.font = .monospacedDigitSystemFont(ofSize: 12.5, weight: .semibold)
        expiryLabel.textColor = Palette.accentAmber
        expiryLabel.numberOfLines = 0

        let expiryRow = UIStackView(arrangedSubviews: [expiryIcon, expiryLabel, UIView()])
        expiryRow.axis = .horizontal
        expiryRow.spacing = 7
        expiryRow.alignment = .center
        embed(expiryRow, in: expiryPill, inset: 10)

        // Keychain protection note
        keychainNoteBox.backgroundColor = Palette.codeSurface
        keychainNoteBox.layer.cornerRadius = 11
        keychainNoteBox.layer.borderWidth = 1.0

        let keyIcon = UIImageView(
            image: UIImage(
                systemName: "key.fill",
                withConfiguration: UIImage.SymbolConfiguration(pointSize: 13, weight: .semibold)
            )
        )
        keyIcon.tintColor = Palette.accentGreen
        keyIcon.setContentHuggingPriority(.required, for: .horizontal)
        keyIcon.setContentCompressionResistancePriority(.required, for: .horizontal)

        let hintLabel = UILabel()
        hintLabel.text = "私钥与签发后的设备证书将仅保存在本机系统钥匙串（AfterFirstUnlockThisDeviceOnly），绝不写入明文文件或 UserDefaults。"
        hintLabel.font = .systemFont(ofSize: 12, weight: .regular)
        hintLabel.textColor = Palette.secondaryText
        hintLabel.numberOfLines = 0

        let keychainRow = UIStackView(arrangedSubviews: [keyIcon, hintLabel])
        keychainRow.axis = .horizontal
        keychainRow.spacing = 9
        keychainRow.alignment = .top
        embed(keychainRow, in: keychainNoteBox, inset: 11)

        var finishCfg = UIButton.Configuration.filled()
        finishCfg.title = "桌面已确认短码 · 完成签发并存入钥匙串"
        finishCfg.image = UIImage(
            systemName: "checkmark.shield.fill",
            withConfiguration: UIImage.SymbolConfiguration(pointSize: 15.5, weight: .semibold)
        )
        finishCfg.imagePadding = 7
        finishCfg.baseBackgroundColor = Palette.confirmFill
        finishCfg.baseForegroundColor = .white
        finishCfg.background.cornerRadius = 14
        finishCfg.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = UIFont.systemFont(ofSize: 14.5, weight: .semibold)
            return out
        }
        finishButton.configuration = finishCfg
        finishButton.addTarget(self, action: #selector(tappedFinishPairing), for: .touchUpInside)
        finishButton.heightAnchor.constraint(equalToConstant: 46).isActive = true
        finishButton.accessibilityIdentifier = "pairing-finish-button"

        let verifyStack = UIStackView(arrangedSubviews: [
            verifyHeaderRow,
            wsRow,
            fingerprintBox,
            shortCodeBox,
            expiryPill,
            keychainNoteBox,
            finishButton,
        ])
        verifyStack.axis = .vertical
        verifyStack.spacing = 9
        embed(verifyStack, in: verifyCard, inset: 13)
        contentStack.addArrangedSubview(verifyCard)
        contentStack.addArrangedSubview(discoveryCard)
        contentStack.addArrangedSubview(pasteCard)

        // 4. Status & Spinner
        feedbackContainer.backgroundColor = Palette.card
        feedbackContainer.layer.cornerRadius = 12
        feedbackContainer.layer.borderWidth = 1.0
        feedbackContainer.isHidden = true

        spinner.hidesWhenStopped = true
        spinner.color = Palette.accentBlue
        feedbackLabel.font = .systemFont(ofSize: 12.5, weight: .medium)
        feedbackLabel.textColor = Palette.secondaryText
        feedbackLabel.numberOfLines = 0
        feedbackLabel.accessibilityIdentifier = "pairing-feedback-label"

        let statusRow = UIStackView(arrangedSubviews: [spinner, feedbackLabel])
        statusRow.axis = .horizontal
        statusRow.spacing = 8
        statusRow.alignment = .center
        embed(statusRow, in: feedbackContainer, inset: 12)
        contentStack.addArrangedSubview(feedbackContainer)

        refreshDynamicLayerColors()
    }

    private func configureStepPill(_ pill: UIView, label: UILabel, text: String) {
        pill.layer.cornerRadius = 10
        pill.layer.borderWidth = 1.0
        label.text = text
        label.font = .systemFont(ofSize: 12, weight: .semibold)
        label.textAlignment = .center
        label.translatesAutoresizingMaskIntoConstraints = false
        pill.addSubview(label)
        NSLayoutConstraint.activate([
            label.topAnchor.constraint(equalTo: pill.topAnchor, constant: 8),
            label.bottomAnchor.constraint(equalTo: pill.bottomAnchor, constant: -8),
            label.leadingAnchor.constraint(equalTo: pill.leadingAnchor, constant: 8),
            label.trailingAnchor.constraint(equalTo: pill.trailingAnchor, constant: -8),
        ])
    }

    private func updateStepProgress(step2Active: Bool) {
        let tc = traitCollection
        if step2Active {
            step1Pill.backgroundColor = Palette.accentGreen.withAlphaComponent(0.11)
            step1Pill.layer.borderColor = Palette.accentGreen.withAlphaComponent(0.32).resolvedColor(with: tc).cgColor
            step1Label.textColor = Palette.accentGreen
            step1Label.text = "✓  1  邀请已校验"

            step2Pill.backgroundColor = Palette.accentBlue.withAlphaComponent(0.14)
            step2Pill.layer.borderColor = Palette.accentBlue.withAlphaComponent(0.38).resolvedColor(with: tc).cgColor
            step2Label.textColor = Palette.accentBlue
            step2Label.text = "2  核对指纹与短码"
        } else {
            step1Pill.backgroundColor = Palette.accentBlue.withAlphaComponent(0.14)
            step1Pill.layer.borderColor = Palette.accentBlue.withAlphaComponent(0.38).resolvedColor(with: tc).cgColor
            step1Label.textColor = Palette.accentBlue
            step1Label.text = "1  扫码或粘贴邀请"

            step2Pill.backgroundColor = Palette.card
            step2Pill.layer.borderColor = Palette.border.resolvedColor(with: tc).cgColor
            step2Label.textColor = Palette.secondaryText
            step2Label.text = "2  核对指纹与短码"
        }
    }

    private func makeSmallBadge(text: String, tint: UIColor) -> UIView {
        let pill = UIView()
        pill.backgroundColor = tint.withAlphaComponent(0.13)
        pill.layer.cornerRadius = 6
        let lbl = UILabel()
        lbl.text = text
        lbl.font = .monospacedSystemFont(ofSize: 10.5, weight: .bold)
        lbl.textColor = tint
        lbl.translatesAutoresizingMaskIntoConstraints = false
        pill.addSubview(lbl)
        NSLayoutConstraint.activate([
            lbl.topAnchor.constraint(equalTo: pill.topAnchor, constant: 3),
            lbl.bottomAnchor.constraint(equalTo: pill.bottomAnchor, constant: -3),
            lbl.leadingAnchor.constraint(equalTo: pill.leadingAnchor, constant: 7),
            lbl.trailingAnchor.constraint(equalTo: pill.trailingAnchor, constant: -7),
        ])
        return pill
    }

    private func refreshDynamicLayerColors() {
        let tc = traitCollection
        let isDark = tc.userInterfaceStyle == .dark
        let cardBorder = Palette.border.resolvedColor(with: tc).cgColor
        let subtleBorder = Palette.subtleBorder.resolvedColor(with: tc).cgColor

        for card in [scannerCard, pasteCard, discoveryCard, feedbackContainer] {
            card.layer.borderColor = cardBorder
            card.layer.shadowOpacity = isDark ? 0.0 : 0.04
        }
        verifyCard.layer.borderColor = Palette.accentBlue.withAlphaComponent(0.30).resolvedColor(with: tc).cgColor
        verifyCard.layer.shadowOpacity = isDark ? 0.0 : 0.05

        scannerPreviewContainer.layer.borderColor = UIColor.white.withAlphaComponent(0.12).cgColor
        qrTextView.layer.borderColor = subtleBorder
        fingerprintBox.layer.borderColor = subtleBorder
        keychainNoteBox.layer.borderColor = subtleBorder
        shortCodeBox.layer.borderColor = Palette.accentBlue.withAlphaComponent(0.32).resolvedColor(with: tc).cgColor
        expiryPill.layer.borderColor = Palette.accentAmber.withAlphaComponent(0.28).resolvedColor(with: tc).cgColor
        updateStepProgress(step2Active: activeSession != nil)
    }

    // MARK: - Actions & Testable Entry Points

    @objc private func tappedClose() {
        stopCameraScanner()
        dismiss(animated: true)
    }

    @objc private func tappedStartScan() {
        // Guard against missing NSCameraUsageDescription to avoid TCC crash on physical devices.
        guard Bundle.main.object(forInfoDictionaryKey: "NSCameraUsageDescription") != nil else {
            scannerStatusLabel.text = "当前构建未配置相机权限说明（NSCameraUsageDescription），请使用下方粘贴 QR JSON 载荷完成配对。"
            return
        }
        guard let device = AVCaptureDevice.default(for: .video) else {
            scannerStatusLabel.text = "当前设备无可用相机（如模拟器），请使用下方手动粘贴 QR JSON 载荷。"
            return
        }

        let status = AVCaptureDevice.authorizationStatus(for: .video)
        switch status {
        case .authorized:
            startCameraSession(device: device)
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                DispatchQueue.main.async {
                    if granted {
                        self?.startCameraSession(device: device)
                    } else {
                        self?.scannerStatusLabel.text = "相机权限未授予，请使用下方粘贴 QR JSON 载荷。"
                    }
                }
            }
        default:
            scannerStatusLabel.text = "相机权限受限，请在系统设置中开启或使用下方粘贴 QR JSON 载荷。"
        }
    }

    private func startCameraSession(device: AVCaptureDevice) {
        stopCameraScanner()
        let session = AVCaptureSession()
        guard let input = try? AVCaptureDeviceInput(device: device), session.canAddInput(input) else {
            scannerStatusLabel.text = "无法初始化相机输入流，请改用手动粘贴 QR JSON。"
            return
        }
        session.addInput(input)

        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else {
            scannerStatusLabel.text = "无法配置二维码识别输出。"
            return
        }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
        output.metadataObjectTypes = [.qr]

        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = scannerPreviewContainer.bounds
        scannerPreviewContainer.layer.insertSublayer(layer, at: 0)
        scannerPreviewContainer.bringSubviewToFront(reticleOverlay)
        scannerPlaceholderStack.isHidden = true

        captureSession = session
        previewLayer = layer
        DispatchQueue.global(qos: .userInitiated).async {
            session.startRunning()
        }
    }

    private func stopCameraScanner() {
        captureSession?.stopRunning()
        captureSession = nil
        previewLayer?.removeFromSuperlayer()
        previewLayer = nil
        scannerPlaceholderStack.isHidden = false
    }

    @objc private func tappedBeginPairing() {
        let payload = qrTextView.text.trimmingCharacters(in: .whitespacesAndNewlines)
        Task { @MainActor [weak self] in
            guard let self else { return }
            if self.tryHandlePhase4DiscoveryInput(payload) {
                return
            }
            _ = try? await self.submitQrPayload(payload)
        }
    }

    @objc private func tappedDiscoveredOfferPair() {
        guard let offer = discoveredOffer else { return }
        Task { @MainActor [weak self] in
            _ = try? await self?.submitQrPayload(offer.qrPayload)
        }
    }

    /// Parses Phase 4 `PairingOffer` v1 JSON or `DeviceDirectory` JSON via UniFFI (`ffiParsePairingOffer`,
    /// `ffiParseDeviceDirectory`, `ffiFindOfferingHome`) for one-tap pairing discovery.
    /// Returns `true` when input was a DeviceDirectory JSON (listing devices without immediately pairing).
    @MainActor
    @discardableResult
    func tryHandlePhase4DiscoveryInput(_ rawPayload: String, nowMs: UInt64? = nil) -> Bool {
        let trimmed = rawPayload.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        let now = nowMs ?? UInt64(Date().timeIntervalSince1970 * 1000.0)

        if let devices = try? ffiParseDeviceDirectory(payload: trimmed), !devices.isEmpty {
            lastDirectoryPayload = trimmed
            discoveredDevices = devices
            let homes = devices.filter { $0.isHome && !$0.revoked }
            let summaryLines = homes.map { h in
                "\(h.displayName) · \(h.online ? "在线" : "离线") · \(h.platform)"
            }
            discoveryCard.isHidden = false
            discoveryTitleLabel.text = "已识别账号设备目录（\(homes.count) 台主机）"
            discoveryDetailLabel.text = summaryLines.isEmpty
                ? "目录中暂无可用主机设备"
                : summaryLines.joined(separator: "\n")
            discoveryPairButton.isHidden = (discoveredOffer == nil)
            setLoading(false, message: "已导入设备目录，请继续扫码或粘贴配对邀请。")
            return true
        }

        if let offer = try? ffiParsePairingOffer(payload: trimmed, nowMs: now) {
            discoveredOffer = offer
            var candidateName = offer.home?.displayName
            if candidateName == nil,
               let dir = lastDirectoryPayload,
               let acct = offer.accountId,
               let matched = try? ffiFindOfferingHome(
                   offerPayload: trimmed,
                   directoryPayload: dir,
                   accountId: acct,
                   nowMs: now
               ) {
                candidateName = matched.displayName
            }
            discoveryCard.isHidden = false
            let displayName = candidateName ?? offer.workspace
            discoveryTitleLabel.text = "已识别配对邀请：\(displayName)"
            var details = ["安全码：\(offer.securityCode)"]
            if offer.relayUrl != nil {
                details.append("支持中继与局域网直连")
            }
            discoveryDetailLabel.text = details.joined(separator: " · ")
            discoveryPairButton.isHidden = false
            return false
        }
        return false
    }

    @objc private func tappedFinishPairing() {
        Task { @MainActor [weak self] in
            _ = try? await self?.confirmShortCodeAndFinish()
        }
    }

    /// Step 1: Parse QR payload, verify Home public key fingerprint, and display 6-digit short code.
    @MainActor
    @discardableResult
    func submitQrPayload(_ qrPayload: String, deviceName: String? = nil) async throws -> PairingSessionInfo {
        let trimmed = qrPayload.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            let err = SyncTransportError.pairingFailed(message: "请先扫描二维码或粘贴邀请 JSON 载荷")
            showError(err)
            throw err
        }

        // If the user pasted a Phase 4 PairingOffer v1 JSON, unwrap its validated v2 QR payload while
        // displaying the discovered Home device & security code card.
        var effectiveQrPayload = trimmed
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        if let offer = try? ffiParsePairingOffer(payload: trimmed, nowMs: nowMs) {
            _ = tryHandlePhase4DiscoveryInput(trimmed, nowMs: nowMs)
            effectiveQrPayload = offer.qrPayload
        }

        setLoading(true, message: "正在校验 Home 公钥指纹并生成本机密钥…")
        do {
            let session = try await syncCoordinator.pairingProvider.beginPairing(
                qrPayload: effectiveQrPayload,
                deviceName: deviceName ?? deviceNameProvider()
            )
            activeSession = session
            lastErrorMessage = nil
            renderVerificationCard(for: session)
            setLoading(false, message: "指纹校验通过，请在受信桌面端确认 6 位短码：\(Self.formatShortCode(session.shortCode))")
            return session
        } catch {
            let mapped = LiveFfiErrorMapper.map(error)
            showError(mapped)
            throw mapped
        }
    }

    /// Step 2: Complete pairing after trusted desktop confirms the 6-digit short code and persist identity to Keychain.
    @MainActor
    @discardableResult
    func confirmShortCodeAndFinish() async throws -> PairedIdentity {
        guard let session = activeSession else {
            let err = SyncTransportError.pairingFailed(message: "请先解析邀请二维码并核对短码")
            showError(err)
            throw err
        }

        setLoading(true, message: "正在等待主机签发设备证书并写入系统钥匙串…")
        do {
            let identity: PairedIdentity
            if let saved = savedPickup, saved.session == session {
                identity = saved.identity
            } else {
                identity = try await syncCoordinator.pairingProvider.finishPairing(session: session)
                try await syncCoordinator.applyPairedIdentity(identity)
                savedPickup = (session, identity)
            }
            try await syncCoordinator.pairingProvider.acknowledgePairing(session: session)
            savedPickup = nil
            pairedIdentity = identity
            lastErrorMessage = nil
            setLoading(false, message: "配对完成！设备 \(identity.deviceId) 凭据已安全存入系统钥匙串。")
            onPairingCompleted?(identity)
            if presentingViewController != nil {
                dismiss(animated: true)
            }
            return identity
        } catch {
            let mapped = LiveFfiErrorMapper.map(error)
            showError(mapped)
            throw mapped
        }
    }

    private func renderVerificationCard(for session: PairingSessionInfo) {
        verifyCard.isHidden = false
        updateStepProgress(step2Active: true)

        workspaceLabel.text = "工作区：\(session.workspace)"
        fingerprintLabel.text = session.homeCertFp
        let formattedCode = Self.formatShortCode(session.shortCode)
        shortCodeLabel.attributedText = NSAttributedString(
            string: formattedCode,
            attributes: [
                .font: UIFont.monospacedDigitSystemFont(ofSize: 36, weight: .bold),
                .foregroundColor: Palette.accentBlue,
                .kern: 4.5,
            ]
        )
        addrLabel.text = "配对地址：\(session.pairingAddr)\n同步地址：\(session.syncAddr)"
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        let rem = session.expiresAtMs > nowMs ? (session.expiresAtMs - nowMs) / 1000 : 0
        let expiryDate = Date(timeIntervalSince1970: Double(session.expiresAtMs) / 1000.0)
        let clockFormatter = DateFormatter()
        clockFormatter.dateFormat = "HH:mm:ss"
        let clockStr = clockFormatter.string(from: expiryDate)
        expiryLabel.text = "邀请短码剩余约 \(rem) 秒（截止 \(clockStr)）"
        refreshDynamicLayerColors()
    }

    private func setLoading(_ loading: Bool, message: String) {
        beginButton.isEnabled = !loading
        finishButton.isEnabled = !loading
        feedbackContainer.isHidden = message.isEmpty && !loading
        feedbackLabel.textColor = Palette.secondaryText
        feedbackLabel.text = message
        if loading {
            spinner.startAnimating()
        } else {
            spinner.stopAnimating()
        }
    }

    private func showError(_ error: SyncTransportError) {
        spinner.stopAnimating()
        beginButton.isEnabled = true
        finishButton.isEnabled = true
        lastErrorMessage = error.localizedDescription
        feedbackContainer.isHidden = false
        feedbackLabel.textColor = Palette.accentRed
        feedbackLabel.text = error.localizedDescription
    }

    static func formatShortCode(_ code: String) -> String {
        let digits = code.trimmingCharacters(in: .whitespacesAndNewlines)
        if digits.count == 6 {
            let idx = digits.index(digits.startIndex, offsetBy: 3)
            return "\(digits[..<idx]) \(digits[idx...])"
        }
        return digits
    }

    private func styleCard(_ view: UIView) {
        view.backgroundColor = Palette.card
        view.layer.cornerRadius = 16
        view.layer.borderWidth = 1.0
        view.layer.shadowColor = UIColor.black.cgColor
        view.layer.shadowOffset = CGSize(width: 0, height: 2)
        view.layer.shadowRadius = 8
    }

    private func embed(_ child: UIView, in container: UIView, inset: CGFloat = 15) {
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

extension PairingViewController: UITextViewDelegate {
    func textViewDidChange(_ textView: UITextView) {
        qrPlaceholderLabel.isHidden = !textView.text.isEmpty
    }
}

extension PairingViewController: AVCaptureMetadataOutputObjectsDelegate {
    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard let readable = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              readable.type == .qr,
              let value = readable.stringValue,
              !value.isEmpty else {
            return
        }
        stopCameraScanner()
        qrTextView.text = value
        qrPlaceholderLabel.isHidden = true
        Task { @MainActor [weak self] in
            _ = try? await self?.submitQrPayload(value)
        }
    }
}
