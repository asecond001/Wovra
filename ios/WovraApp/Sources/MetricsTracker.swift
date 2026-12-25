import Foundation
import os.signpost
import Darwin
import UIKit

/// Captures process launch timing, `os_signpost` intervals, and M0 + M2 live telemetry
/// displayed in the collapsible on-device metrics panel (target: iPhone 18 Pro Max).
final class MetricsTracker {
    static let shared = MetricsTracker()

    let signposter = OSSignposter(subsystem: "dev.wovra.ios", category: "PointsOfInterest")

    let processLaunchWallTime: TimeInterval
    let mainEntryMonotonic: CFTimeInterval
    private var sceneActivateMonotonic: CFTimeInterval = 0

    // Startup breakdown (milliseconds)
    private(set) var dbCopyMs: Double = 0
    private(set) var dbOpenMs: Double = 0
    private(set) var firstPageFfiMs: Double = 0
    private(set) var firstPageTotalMs: Double = 0
    private(set) var bubblesAndDraftMs: Double = 0
    private(set) var coldStartToFirstRowMs: Double = 0
    private(set) var processToFirstRowMs: Double = 0
    private(set) var warmResumeToInteractiveMs: Double = 0

    // Pagination & anchor pinning
    private(set) var pageUpDurationsMs: [Double] = []
    private(set) var anchorDriftsPt: [Double] = []

    // Outbox durability commits (FULL + F_FULLFSYNC)
    private(set) var outboxCommitDurationsMs: [Double] = []
    private(set) var draftCommitDurationsMs: [Double] = []

    // Scrub & file protection
    private(set) var lastScrubMs: Double?
    private(set) var lastScrubWalBeforeBytes: UInt64 = 0
    private(set) var lastScrubWalAfterBytes: UInt64 = 0
    private(set) var fileProtectionSummary: String = "checking"

    // Cache & DB stats
    private(set) var loadedBlocksCount: Int = 0
    private(set) var totalPresentBlocks: UInt64 = 0
    private(set) var maxOrd: UInt64 = 0
    private(set) var gapCount: UInt64 = 0
    private(set) var heightCacheCount: Int = 0
    private(set) var dbBytes: UInt64 = 0
    private(set) var walBytes: UInt64 = 0
    private(set) var shmBytes: UInt64 = 0

    // M2 Sync telemetry
    private(set) var syncStateLabel: String = "未配对"
    private(set) var syncConnectMs: Double = 0
    private(set) var syncCatchupMs: Double = 0
    private(set) var lastEventLatencyMs: Double = 0
    private(set) var lastSyncMs: UInt64 = 0
    private(set) var pendingOutboxCount: UInt64 = 0
    private(set) var reconnectCount: UInt64 = 0
    private(set) var syncBytesRx: UInt64 = 0
    private(set) var syncBytesTx: UInt64 = 0
    private(set) var lastSyncError: String?

    private var didRecordFirstRow = false
    var onUpdate: (() -> Void)?

    private init() {
        self.mainEntryMonotonic = CACurrentMediaTime()
        self.processLaunchWallTime = Self.readProcessStartWallTime() ?? Date().timeIntervalSince1970
    }

    func markSceneWillEnterForeground() {
        sceneActivateMonotonic = CACurrentMediaTime()
    }

    func markSceneDidBecomeInteractive() {
        guard sceneActivateMonotonic > 0 else { return }
        warmResumeToInteractiveMs = (CACurrentMediaTime() - sceneActivateMonotonic) * 1000.0
        sceneActivateMonotonic = 0
        notify()
    }

    func recordDbCopy(ms: Double) {
        dbCopyMs = ms
        notify()
    }

    func recordDbOpen(ms: Double) {
        dbOpenMs = ms
        notify()
    }

    func recordFirstPage(ffiMs: Double, totalMs: Double) {
        firstPageFfiMs = ffiMs
        firstPageTotalMs = totalMs
        notify()
    }

    func recordBubblesAndDraft(ms: Double) {
        bubblesAndDraftMs = ms
        notify()
    }

    func markFirstRowInteractive() {
        guard !didRecordFirstRow else { return }
        didRecordFirstRow = true
        let nowMono = CACurrentMediaTime()
        coldStartToFirstRowMs = (nowMono - mainEntryMonotonic) * 1000.0
        processToFirstRowMs = max(
            coldStartToFirstRowMs,
            (Date().timeIntervalSince1970 - processLaunchWallTime) * 1000.0
        )
        signposter.emitEvent("first_row_interactive")
        notify()
    }

    func recordPageUp(durationMs: Double, anchorDriftPt: Double) {
        pageUpDurationsMs.append(durationMs)
        anchorDriftsPt.append(anchorDriftPt)
        notify()
    }

    func recordOutboxCommit(ms: Double) {
        outboxCommitDurationsMs.append(ms)
        notify()
    }

    func recordDraftCommit(ms: Double) {
        draftCommitDurationsMs.append(ms)
        notify()
    }

    func recordScrub(ms: Double, walBefore: UInt64, walAfter: UInt64, protection: String) {
        lastScrubMs = ms
        lastScrubWalBeforeBytes = walBefore
        lastScrubWalAfterBytes = walAfter
        fileProtectionSummary = protection
        walBytes = walAfter
        notify()
    }

    func updateFileProtection(_ summary: String) {
        fileProtectionSummary = summary
        notify()
    }

    func recordSyncConnect(ms: Double) {
        syncConnectMs = ms
        notify()
    }

    func updateSyncStateLabel(_ label: String, lastError: String?) {
        syncStateLabel = label
        lastSyncError = lastError
        notify()
    }

    func updatePendingOutboxCount(_ count: UInt64) {
        pendingOutboxCount = count
        notify()
    }

    func recordSyncMetrics(
        status: SyncStatusSnapshot,
        metrics: SyncMetricsSnapshot,
        stateLabel: String,
        observedReconnects: UInt64,
        fallbackCatchupMs: Double
    ) {
        syncStateLabel = stateLabel
        if metrics.connectMs > 0 {
            syncConnectMs = metrics.connectMs
        }
        syncCatchupMs = metrics.catchupMs > 0 ? metrics.catchupMs : fallbackCatchupMs
        lastEventLatencyMs = metrics.lastEventLatencyMs
        lastSyncMs = status.lastSyncMs
        pendingOutboxCount = status.pendingOutboxCount
        reconnectCount = observedReconnects
        syncBytesRx = metrics.bytesRx
        syncBytesTx = metrics.bytesTx
        lastSyncError = status.lastError
        notify()
    }

    func updateCounts(
        loadedBlocks: Int,
        heightCache: Int,
        presentBlocks: UInt64,
        maxOrd: UInt64,
        gaps: UInt64,
        dbBytes: UInt64,
        walBytes: UInt64,
        shmBytes: UInt64
    ) {
        self.loadedBlocksCount = loadedBlocks
        self.heightCacheCount = heightCache
        self.totalPresentBlocks = presentBlocks
        self.maxOrd = maxOrd
        self.gapCount = gaps
        self.dbBytes = dbBytes
        self.walBytes = walBytes
        self.shmBytes = shmBytes
        notify()
    }

    var residentMemoryMiB: Double {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size) / 4
        let kerr: kern_return_t = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        guard kerr == KERN_SUCCESS else { return 0 }
        return Double(info.phys_footprint) / 1_048_576.0
    }

    var deviceLabel: String {
        var uts = utsname()
        uname(&uts)
        let machine = withUnsafePointer(to: &uts.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) }
        }
        return "\(UIDevice.current.model) (\(machine)) · iOS \(UIDevice.current.systemVersion)"
    }

    func percentile(_ values: [Double], p: Double) -> Double? {
        guard !values.isEmpty else { return nil }
        let sorted = values.sorted()
        let idx = min(sorted.count - 1, max(0, Int(ceil(p * Double(sorted.count))) - 1))
        return sorted[idx]
    }

    private func notify() {
        if Thread.isMainThread {
            onUpdate?()
        } else {
            DispatchQueue.main.async { [weak self] in
                self?.onUpdate?()
            }
        }
    }

    private static func readProcessStartWallTime() -> TimeInterval? {
        var kinfo = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        let ok = sysctl(&mib, UInt32(mib.count), &kinfo, &size, nil, 0)
        guard ok == 0 else { return nil }
        let tv = kinfo.kp_proc.p_starttime
        return TimeInterval(tv.tv_sec) + TimeInterval(tv.tv_usec) / 1_000_000.0
    }
}
