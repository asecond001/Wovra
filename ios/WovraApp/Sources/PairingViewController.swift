import UIKit
import AVFoundation

/// M2 Device Pairing screen (ADR §4.1, §6.1):
/// - Supports real-device QR camera scanning (`AVCaptureSession`) when camera permission & Info.plist usage string exist
/// - Supports manual paste of QR JSON payload for simulator, headless Home, and automated tests
/// - Displays Home public key fingerprint (`homeCertFp`), workspace name, and 6-digit verification `shortCode`
/// - Waits for user confirmation on trusted desktop before calling `finishPairing` and persisting identity to Keychain
final class PairingViewController: UIViewController {
    private let syncCoordinator: SyncCoordinator
    private let deviceNameProvider: () -> String

    private let scrollView = UIScrollView()
    private let contentStack = UIStackView()

    // Camera scanner container
    private let scannerCard = UIView()
    private let scannerPreviewContainer = UIView()
    private let scannerStatusLabel = UILabel()
    private let startScanButton = UIButton(type: .system)
    private var captureSession: AVCaptureSession?
    private var previewLayer: AVCaptureVideoPreviewLayer?

    // Manual QR JSON paste
    private let qrTextView = UITextView()
    private let beginButton = UIButton(type: .system)

    // Verification card (shown after `beginPairing`)
    private let verifyCard = UIView()
    private let workspaceLabel = UILabel()
    private let fingerprintLabel = UILabel()
    private let shortCodeLabel = UILabel()
    private let addrLabel = UILabel()
    private let expiryLabel = UILabel()
    private let finishButton = UIButton(type: .system)

    // Feedback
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
        view.backgroundColor = .systemGroupedBackground

        navigationItem.leftBarButtonItem = UIBarButtonItem(
            title: "关闭",
            style: .plain,
            target: self,
            action: #selector(tappedClose)
        )

        setupUI()
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        stopCameraScanner()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = scannerPreviewContainer.bounds
    }

    private func setupUI() {
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        scrollView.keyboardDismissMode = .interactive
        view.addSubview(scrollView)

        contentStack.axis = .vertical
        contentStack.spacing = 16
        contentStack.translatesAutoresizingMaskIntoConstraints = false
        scrollView.addSubview(contentStack)

        NSLayoutConstraint.activate([
            scrollView.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            scrollView.bottomAnchor.constraint(equalTo: view.keyboardLayoutGuide.topAnchor),
            scrollView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: view.trailingAnchor),

            contentStack.topAnchor.constraint(equalTo: scrollView.contentLayoutGuide.topAnchor, constant: 16),
            contentStack.bottomAnchor.constraint(equalTo: scrollView.contentLayoutGuide.bottomAnchor, constant: -24),
            contentStack.leadingAnchor.constraint(equalTo: scrollView.frameLayoutGuide.leadingAnchor, constant: 16),
            contentStack.trailingAnchor.constraint(equalTo: scrollView.frameLayoutGuide.trailingAnchor, constant: -16),
        ])

        // 1. Camera QR Card
        styleCard(scannerCard)
        let scanHeader = UILabel()
        scanHeader.text = "方式一：相机扫码配对"
        scanHeader.font = .systemFont(ofSize: 15, weight: .semibold)

        scannerPreviewContainer.backgroundColor = .tertiarySystemBackground
        scannerPreviewContainer.layer.cornerRadius = 10
        scannerPreviewContainer.clipsToBounds = true
        scannerPreviewContainer.heightAnchor.constraint(equalToConstant: 150).isActive = true

        scannerStatusLabel.text = "点击下方按钮扫描桌面端 / 无头主机生成的单次邀请二维码（有效期 2 分钟）。"
        scannerStatusLabel.font = .systemFont(ofSize: 12.5)
        scannerStatusLabel.textColor = .secondaryLabel
        scannerStatusLabel.numberOfLines = 0
        scannerStatusLabel.textAlignment = .center
        scannerStatusLabel.translatesAutoresizingMaskIntoConstraints = false
        scannerPreviewContainer.addSubview(scannerStatusLabel)
        NSLayoutConstraint.activate([
            scannerStatusLabel.centerYAnchor.constraint(equalTo: scannerPreviewContainer.centerYAnchor),
            scannerStatusLabel.leadingAnchor.constraint(equalTo: scannerPreviewContainer.leadingAnchor, constant: 12),
            scannerStatusLabel.trailingAnchor.constraint(equalTo: scannerPreviewContainer.trailingAnchor, constant: -12),
        ])

        var scanBtnCfg = UIButton.Configuration.tinted()
        scanBtnCfg.title = "打开相机扫描二维码"
        scanBtnCfg.image = UIImage(systemName: "qrcode.viewfinder")
        scanBtnCfg.imagePadding = 6
        startScanButton.configuration = scanBtnCfg
        startScanButton.addTarget(self, action: #selector(tappedStartScan), for: .touchUpInside)

        let scanStack = UIStackView(arrangedSubviews: [scanHeader, scannerPreviewContainer, startScanButton])
        scanStack.axis = .vertical
        scanStack.spacing = 10
        embed(scanStack, in: scannerCard)
        contentStack.addArrangedSubview(scannerCard)

        // 2. Manual Paste Card
        let pasteCard = UIView()
        styleCard(pasteCard)
        let pasteHeader = UILabel()
        pasteHeader.text = "方式二：粘贴 QR JSON 载荷（模拟器 / 终端适用）"
        pasteHeader.font = .systemFont(ofSize: 15, weight: .semibold)

        qrTextView.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        qrTextView.backgroundColor = .systemBackground
        qrTextView.layer.cornerRadius = 8
        qrTextView.layer.borderWidth = 0.5
        qrTextView.layer.borderColor = UIColor.separator.cgColor
        qrTextView.autocapitalizationType = .none
        qrTextView.autocorrectionType = .no
        qrTextView.textContainerInset = UIEdgeInsets(top: 8, left: 8, bottom: 8, right: 8)
        qrTextView.heightAnchor.constraint(equalToConstant: 96).isActive = true
        qrTextView.accessibilityIdentifier = "pairing-qr-input"

        var beginCfg = UIButton.Configuration.filled()
        beginCfg.title = "校验指纹并生成 6 位核对短码"
        beginCfg.cornerStyle = .medium
        beginButton.configuration = beginCfg
        beginButton.addTarget(self, action: #selector(tappedBeginPairing), for: .touchUpInside)
        beginButton.accessibilityIdentifier = "pairing-begin-button"

        let pasteStack = UIStackView(arrangedSubviews: [pasteHeader, qrTextView, beginButton])
        pasteStack.axis = .vertical
        pasteStack.spacing = 10
        embed(pasteStack, in: pasteCard)
        contentStack.addArrangedSubview(pasteCard)

        // 3. Verification Card (Hidden until `beginPairing` succeeds)
        styleCard(verifyCard)
        verifyCard.isHidden = true
        verifyCard.accessibilityIdentifier = "pairing-verify-card"

        let verifyHeader = UILabel()
        verifyHeader.text = "核对主机身份与 6 位短码"
        verifyHeader.font = .systemFont(ofSize: 16, weight: .bold)

        workspaceLabel.font = .systemFont(ofSize: 14, weight: .semibold)
        workspaceLabel.accessibilityIdentifier = "pairing-workspace-label"

        fingerprintLabel.font = .monospacedSystemFont(ofSize: 11.5, weight: .regular)
        fingerprintLabel.textColor = .secondaryLabel
        fingerprintLabel.numberOfLines = 0
        fingerprintLabel.accessibilityIdentifier = "pairing-fingerprint-label"

        shortCodeLabel.font = .monospacedSystemFont(ofSize: 34, weight: .bold)
        shortCodeLabel.textColor = .systemBlue
        shortCodeLabel.textAlignment = .center
        shortCodeLabel.backgroundColor = UIColor.systemBlue.withAlphaComponent(0.10)
        shortCodeLabel.layer.cornerRadius = 10
        shortCodeLabel.clipsToBounds = true
        shortCodeLabel.heightAnchor.constraint(equalToConstant: 64).isActive = true
        shortCodeLabel.accessibilityIdentifier = "pairing-shortcode-label"

        addrLabel.font = .monospacedSystemFont(ofSize: 11.5, weight: .regular)
        addrLabel.textColor = .secondaryLabel
        addrLabel.numberOfLines = 0

        expiryLabel.font = .systemFont(ofSize: 12.5, weight: .medium)
        expiryLabel.textColor = .systemOrange
        expiryLabel.numberOfLines = 0

        let hintLabel = UILabel()
        hintLabel.text = "请在受信桌面端核对上方 6 位短码一致并确认授权。私钥与签发后的设备证书将仅保存在本机系统钥匙串（AfterFirstUnlockThisDeviceOnly），绝不写入明文文件或 UserDefaults。"
        hintLabel.font = .systemFont(ofSize: 12.5)
        hintLabel.textColor = .secondaryLabel
        hintLabel.numberOfLines = 0

        var finishCfg = UIButton.Configuration.filled()
        finishCfg.title = "桌面已确认短码 · 完成签发并存入钥匙串"
        finishCfg.baseBackgroundColor = .systemGreen
        finishCfg.cornerStyle = .medium
        finishButton.configuration = finishCfg
        finishButton.addTarget(self, action: #selector(tappedFinishPairing), for: .touchUpInside)
        finishButton.accessibilityIdentifier = "pairing-finish-button"

        let verifyStack = UIStackView(arrangedSubviews: [
            verifyHeader,
            workspaceLabel,
            fingerprintLabel,
            shortCodeLabel,
            addrLabel,
            expiryLabel,
            hintLabel,
            finishButton,
        ])
        verifyStack.axis = .vertical
        verifyStack.spacing = 10
        embed(verifyStack, in: verifyCard)
        contentStack.addArrangedSubview(verifyCard)

        // 4. Status & Spinner
        spinner.hidesWhenStopped = true
        feedbackLabel.font = .systemFont(ofSize: 13)
        feedbackLabel.textColor = .secondaryLabel
        feedbackLabel.numberOfLines = 0
        feedbackLabel.accessibilityIdentifier = "pairing-feedback-label"

        let statusRow = UIStackView(arrangedSubviews: [spinner, feedbackLabel])
        statusRow.axis = .horizontal
        statusRow.spacing = 8
        statusRow.alignment = .center
        contentStack.addArrangedSubview(statusRow)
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
        scannerPreviewContainer.layer.addSublayer(layer)
        scannerStatusLabel.isHidden = true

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
        scannerStatusLabel.isHidden = false
    }

    @objc private func tappedBeginPairing() {
        let payload = qrTextView.text.trimmingCharacters(in: .whitespacesAndNewlines)
        Task { @MainActor [weak self] in
            _ = try? await self?.submitQrPayload(payload)
        }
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

        setLoading(true, message: "正在校验 Home 公钥指纹并生成本机密钥…")
        do {
            let session = try await syncCoordinator.pairingProvider.beginPairing(
                qrPayload: trimmed,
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
        workspaceLabel.text = "工作区：\(session.workspace)"
        fingerprintLabel.text = "Home 公钥指纹 (SHA-256)：\n\(session.homeCertFp)"
        shortCodeLabel.text = Self.formatShortCode(session.shortCode)
        addrLabel.text = "配对地址：\(session.pairingAddr)\n同步地址：\(session.syncAddr)"
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        let rem = session.expiresAtMs > nowMs ? (session.expiresAtMs - nowMs) / 1000 : 0
        expiryLabel.text = "邀请短码剩余有效期：约 \(rem) 秒"
    }

    private func setLoading(_ loading: Bool, message: String) {
        beginButton.isEnabled = !loading
        finishButton.isEnabled = !loading
        feedbackLabel.textColor = .secondaryLabel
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
        feedbackLabel.textColor = .systemRed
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
        view.backgroundColor = .secondarySystemGroupedBackground
        view.layer.cornerRadius = 12
        view.layer.borderWidth = 0.5
        view.layer.borderColor = UIColor.separator.cgColor
    }

    private func embed(_ child: UIView, in container: UIView) {
        child.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(child)
        NSLayoutConstraint.activate([
            child.topAnchor.constraint(equalTo: container.topAnchor, constant: 14),
            child.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -14),
            child.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 14),
            child.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -14),
        ])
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
        Task { @MainActor [weak self] in
            _ = try? await self?.submitQrPayload(value)
        }
    }
}
