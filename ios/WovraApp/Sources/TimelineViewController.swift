import UIKit

/// Main iOS UIKit timeline screen backed by `WovraReplicaHandle` via UniFFI.
final class TimelineViewController: UIViewController {
    let service: ReplicaService
    private let heightCache = BlockHeightCache()

    private let metricsPanel = MetricsPanelView()
    private let collectionView: UICollectionView
    private let composerBar = UIView()
    private let statusLabel = UILabel()
    private let modeBadge = UIButton(type: .system)
    private let inputViewField = UITextView()
    private let sendButton = UIButton(type: .system)

    private(set) var blocks: [FfiBlock] = []
    private(set) var gaps: [FfiOrdRange] = []
    private(set) var bubbles: [FfiPendingBubble] = []
    private(set) var items: [TimelineItem] = []

    private var hasMoreAbove = true
    private var isLoadingPage = false
    private var followUpTargetTask: String?
    private var draftDebounceTask: Task<Void, Never>?

    init(service: ReplicaService = ReplicaService()) {
        self.service = service
        let layout = UICollectionViewFlowLayout()
        layout.scrollDirection = .vertical
        layout.minimumLineSpacing = 2
        layout.sectionInset = UIEdgeInsets(top: 6, left: 0, bottom: 12, right: 0)
        self.collectionView = UICollectionView(frame: .zero, collectionViewLayout: layout)
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "Wovra · session:main"
        view.backgroundColor = .systemGroupedBackground

        setupUI()
        MetricsTracker.shared.onUpdate = { [weak self] in
            self?.metricsPanel.refresh()
        }
        bootstrap()
    }

    private func setupUI() {
        metricsPanel.translatesAutoresizingMaskIntoConstraints = false
        metricsPanel.onScrub = { [weak self] in self?.triggerScrub() }
        metricsPanel.onJumpToGap = { [weak self] in self?.pageUntilGapVisible() }
        metricsPanel.onRunPageBench = { [weak self] in self?.runTenPageBenchmark() }
        view.addSubview(metricsPanel)

        collectionView.backgroundColor = .systemGroupedBackground
        collectionView.alwaysBounceVertical = true
        collectionView.keyboardDismissMode = .interactive
        collectionView.dataSource = self
        collectionView.delegate = self
        collectionView.register(BlockCell.self, forCellWithReuseIdentifier: BlockCell.reuseId)
        collectionView.register(GapCell.self, forCellWithReuseIdentifier: GapCell.reuseId)
        collectionView.register(BubbleCell.self, forCellWithReuseIdentifier: BubbleCell.reuseId)
        collectionView.translatesAutoresizingMaskIntoConstraints = false
        collectionView.accessibilityIdentifier = "timeline-collection-view"
        view.addSubview(collectionView)

        composerBar.backgroundColor = .secondarySystemBackground
        composerBar.layer.borderWidth = 0.5
        composerBar.layer.borderColor = UIColor.separator.cgColor
        composerBar.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(composerBar)

        statusLabel.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        statusLabel.textColor = .secondaryLabel
        statusLabel.text = "离线副本就绪 · 写入即落盘 (FULL + F_FULLFSYNC)"
        statusLabel.translatesAutoresizingMaskIntoConstraints = false
        statusLabel.accessibilityIdentifier = "composer-status-label"

        modeBadge.titleLabel?.font = .systemFont(ofSize: 11, weight: .semibold)
        modeBadge.isHidden = true
        modeBadge.addTarget(self, action: #selector(clearFollowUpTarget), for: .touchUpInside)
        modeBadge.translatesAutoresizingMaskIntoConstraints = false

        inputViewField.font = .preferredFont(forTextStyle: .body)
        inputViewField.backgroundColor = .systemBackground
        inputViewField.layer.cornerRadius = 10
        inputViewField.layer.borderWidth = 0.5
        inputViewField.layer.borderColor = UIColor.separator.cgColor
        inputViewField.textContainerInset = UIEdgeInsets(top: 8, left: 8, bottom: 8, right: 8)
        inputViewField.delegate = self
        inputViewField.translatesAutoresizingMaskIntoConstraints = false
        inputViewField.accessibilityIdentifier = "composer-input"

        var sendCfg = UIButton.Configuration.filled()
        sendCfg.title = "发送"
        sendCfg.cornerStyle = .medium
        sendButton.configuration = sendCfg
        sendButton.addTarget(self, action: #selector(tappedSend), for: .touchUpInside)
        sendButton.translatesAutoresizingMaskIntoConstraints = false
        sendButton.accessibilityIdentifier = "composer-send-button"

        composerBar.addSubview(statusLabel)
        composerBar.addSubview(modeBadge)
        composerBar.addSubview(inputViewField)
        composerBar.addSubview(sendButton)

        NSLayoutConstraint.activate([
            metricsPanel.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            metricsPanel.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            metricsPanel.trailingAnchor.constraint(equalTo: view.trailingAnchor),

            collectionView.topAnchor.constraint(equalTo: metricsPanel.bottomAnchor),
            collectionView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            collectionView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            collectionView.bottomAnchor.constraint(equalTo: composerBar.topAnchor),

            composerBar.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            composerBar.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            composerBar.bottomAnchor.constraint(equalTo: view.keyboardLayoutGuide.topAnchor),

            statusLabel.topAnchor.constraint(equalTo: composerBar.topAnchor, constant: 6),
            statusLabel.leadingAnchor.constraint(equalTo: composerBar.leadingAnchor, constant: 12),
            statusLabel.trailingAnchor.constraint(lessThanOrEqualTo: modeBadge.leadingAnchor, constant: -8),

            modeBadge.centerYAnchor.constraint(equalTo: statusLabel.centerYAnchor),
            modeBadge.trailingAnchor.constraint(equalTo: composerBar.trailingAnchor, constant: -12),

            inputViewField.topAnchor.constraint(equalTo: statusLabel.bottomAnchor, constant: 6),
            inputViewField.leadingAnchor.constraint(equalTo: composerBar.leadingAnchor, constant: 12),
            inputViewField.bottomAnchor.constraint(equalTo: composerBar.bottomAnchor, constant: -8),
            inputViewField.heightAnchor.constraint(equalToConstant: 42),

            sendButton.leadingAnchor.constraint(equalTo: inputViewField.trailingAnchor, constant: 8),
            sendButton.trailingAnchor.constraint(equalTo: composerBar.trailingAnchor, constant: -12),
            sendButton.centerYAnchor.constraint(equalTo: inputViewField.centerYAnchor),
            sendButton.widthAnchor.constraint(greaterThanOrEqualToConstant: 64),
        ])
    }

    func bootstrap(completion: (() -> Void)? = nil) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let stats = try await self.service.openAndPrepare()
                let pageRes = try await self.service.fetchPage(before: nil, limit: 60, isInitial: true)
                let aux = try await self.service.fetchBubblesAndDraft()

                self.blocks = pageRes.page.blocks
                self.gaps = pageRes.page.gaps
                self.bubbles = aux.bubbles
                self.hasMoreAbove = pageRes.page.hasMore
                if let savedDraft = aux.draft, !savedDraft.isEmpty {
                    self.inputViewField.text = savedDraft
                    self.statusLabel.text = "已恢复本机草稿（\(savedDraft.count) 字）"
                }

                self.rebuildItems()
                self.collectionView.reloadData()
                self.collectionView.layoutIfNeeded()
                self.scrollToBottom(animated: false)
                self.updateViewportAnchor()
                self.syncMetrics(stats: stats)
                MetricsTracker.shared.markFirstRowInteractive()
                completion?()
            } catch {
                self.statusLabel.text = "打开副本失败: \(error.localizedDescription)"
                completion?()
            }
        }
    }

    /// Loads the previous 60 blocks above the earliest currently loaded block,
    /// preserving the top-visible block's exact screen Y coordinate (`<= 2 pt`).
    @discardableResult
    func loadOlderPage() async -> Double? {
        guard !isLoadingPage, hasMoreAbove else { return nil }
        let earliestOrd = blocks.first?.ord
        isLoadingPage = true
        defer { isLoadingPage = false }

        let totalStart = CFAbsoluteTimeGetCurrent()
        do {
            let res = try await service.fetchPage(before: earliestOrd, limit: 60, isInitial: false)
            hasMoreAbove = res.page.hasMore
            guard !res.page.blocks.isEmpty || !res.page.gaps.isEmpty else { return nil }

            // 1. Capture exact visible anchor BEFORE inserting older items.
            let anchor = captureTopVisibleAnchor()

            // 2. Merge older blocks & explicit gaps (deduplicated, sorted ascending).
            mergeOlder(blocks: res.page.blocks, gaps: res.page.gaps)
            rebuildItems()

            // 3. Reload without animation and pin scroll offset to the anchor's new frame.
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
            if let stats = try? await service.fetchStats() {
                syncMetrics(stats: stats)
            }
            return driftPt
        } catch {
            statusLabel.text = "翻页失败: \(error.localizedDescription)"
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
                // Show gaps that are inside or immediately adjacent to the loaded window.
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
        service.setViewport(firstVisibleOrd: firstOrd)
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

    // MARK: - Actions

    @objc private func tappedSend() {
        let text = inputViewField.text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return }
        draftDebounceTask?.cancel()

        let targetTask = followUpTargetTask
        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let commitMs: Double
                if let task = targetTask {
                    let res = try await self.service.followUp(task: task, text: text)
                    commitMs = res.commitMs
                    self.statusLabel.text = String(format: "追问已落盘 (%.2fms) · task:%@", commitMs, task)
                } else {
                    let newTask = "ios-task-\(Int(Date().timeIntervalSince1970))"
                    let res = try await self.service.send(task: newTask, text: text)
                    commitMs = res.commitMs
                    self.statusLabel.text = String(format: "待发气泡已落盘 (%.2fms) · %@", commitMs, res.bubble.commandId)
                }
                self.inputViewField.text = ""
                self.clearFollowUpTarget()
                let aux = try await self.service.fetchBubblesAndDraft()
                self.bubbles = aux.bubbles
                self.rebuildItems()
                self.collectionView.reloadData()
                self.collectionView.layoutIfNeeded()
                self.scrollToBottom(animated: true)
                if let stats = try? await self.service.fetchStats() {
                    self.syncMetrics(stats: stats)
                }
            } catch {
                self.statusLabel.text = "提交失败（输入已保留）: \(error.localizedDescription)"
            }
        }
    }

    private func startFollowUp(on bubble: FfiPendingBubble) {
        followUpTargetTask = bubble.task
        modeBadge.setTitle("追问 \(bubble.task) ✕", for: .normal)
        modeBadge.isHidden = false
        inputViewField.becomeFirstResponder()
        statusLabel.text = "追问模式：绑定前置依赖 \(bubble.commandId)"
    }

    @objc private func clearFollowUpTarget() {
        followUpTargetTask = nil
        modeBadge.isHidden = true
    }

    private func cancelBubble(_ bubble: FfiPendingBubble) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let res = try await self.service.cancel(submitCommandId: bubble.commandId)
                let desc: String
                switch res.outcome {
                case .withdrawn: desc = "已本机撤回（从未发出）"
                case .queued: desc = "已落盘取消指令（等待 Home 确认）"
                case .notFound: desc = "未找到对应待发项"
                }
                self.statusLabel.text = String(format: "%@ · %.2fms", desc, res.commitMs)
                let aux = try await self.service.fetchBubblesAndDraft()
                self.bubbles = aux.bubbles
                self.rebuildItems()
                self.collectionView.reloadData()
                if let stats = try? await self.service.fetchStats() {
                    self.syncMetrics(stats: stats)
                }
            } catch {
                self.statusLabel.text = "取消失败: \(error.localizedDescription)"
            }
        }
    }

    private func triggerScrub() {
        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let res = try await self.service.scrub()
                self.statusLabel.text = String(
                    format: "Scrub %@ (%.2fms) · WAL %llu→%lluB",
                    res.ok ? "成功" : "有读占用",
                    res.ms,
                    res.walBefore,
                    res.walAfter
                )
                if let stats = try? await self.service.fetchStats() {
                    self.syncMetrics(stats: stats)
                }
            } catch {
                self.statusLabel.text = "Scrub 失败: \(error.localizedDescription)"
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
                self.statusLabel.text = "已定位显式缺页（上翻 \(steps) 页）"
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
            self.statusLabel.text = String(format: "连续翻页 %d 次完成 · 最大锚点偏移 %.2fpt", count, maxDrift)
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
            cell.configure(with: b)
            return cell
        case .gap(let r):
            let cell = collectionView.dequeueReusableCell(withReuseIdentifier: GapCell.reuseId, for: indexPath) as! GapCell
            cell.configure(with: r)
            return cell
        case .bubble(let p):
            let cell = collectionView.dequeueReusableCell(withReuseIdentifier: BubbleCell.reuseId, for: indexPath) as! BubbleCell
            cell.configure(with: p)
            cell.onFollowUp = { [weak self] in self?.startFollowUp(on: p) }
            cell.onCancel = { [weak self] in self?.cancelBubble(p) }
            return cell
        }
    }

    func collectionView(
        _ collectionView: UICollectionView,
        layout collectionViewLayout: UICollectionViewLayout,
        sizeForItemAt indexPath: IndexPath
    ) -> CGSize {
        let width = collectionView.bounds.width
        let height = heightCache.height(for: items[indexPath.item], containerWidth: width)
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
    func textViewDidChange(_ textView: UITextView) {
        let text = textView.text ?? ""
        draftDebounceTask?.cancel()
        draftDebounceTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 250_000_000)
            guard !Task.isCancelled, let self else { return }
            do {
                let ms = try await self.service.saveDraft(text: text.isEmpty ? nil : text)
                self.statusLabel.text = text.isEmpty
                    ? String(format: "草稿已清空 (%.2fms)", ms)
                    : String(format: "草稿已落盘 (%.2fms)", ms)
            } catch {
                self.statusLabel.text = "草稿落盘失败: \(error.localizedDescription)"
            }
        }
    }
}
