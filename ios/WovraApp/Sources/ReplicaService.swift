import Foundation
import os.signpost

enum ReplicaBootstrapError: LocalizedError {
    case bundledSampleMissing

    var errorDescription: String? {
        switch self {
        case .bundledSampleMissing:
            return "Bundled 100k sample database (wovra-sample-100k.db) is missing from the app bundle."
        }
    }
}

/// Off-main-thread facade around `WovraReplicaHandle` enforcing:
/// - dedicated background read/write queues (never blocks main thread),
/// - iOS file protection on `.db`, `-wal`, and `-shm`,
/// - `os_signpost` instrumentation for startup, pagination, outbox commits and scrub.
final class ReplicaService {
    static let defaultSession = "main"
    static let defaultWorkspace = "w1"
    static let bundledSampleName = "wovra-sample-100k"

    private let readQueue = DispatchQueue(label: "dev.wovra.replica.read", qos: .userInitiated)
    private let writeQueue = DispatchQueue(label: "dev.wovra.replica.write", qos: .userInitiated)

    private var handle: WovraReplicaHandle?
    let databaseURL: URL

    init(databaseURL: URL? = nil) {
        if let custom = databaseURL {
            self.databaseURL = custom
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            let dir = appSupport.appendingPathComponent("Wovra", isDirectory: true)
            self.databaseURL = dir.appendingPathComponent("replica.db")
        }
    }

    func openAndPrepare(resetFromBundle: Bool = false) async throws -> FfiReplicaStats {
        try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "ReplicaService.openAndPrepare must never run on main thread")
                let tracker = MetricsTracker.shared
                let sp = tracker.signposter
                do {
                    let fm = FileManager.default
                    let dir = self.databaseURL.deletingLastPathComponent()
                    try fm.createDirectory(at: dir, withIntermediateDirectories: true)
                    try? fm.setAttributes(
                        [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                        ofItemAtPath: dir.path
                    )

                    let copyStart = CFAbsoluteTimeGetCurrent()
                    if resetFromBundle || !fm.fileExists(atPath: self.databaseURL.path) {
                        for suffix in ["", "-wal", "-shm"] {
                            let target = URL(fileURLWithPath: self.databaseURL.path + suffix)
                            if fm.fileExists(atPath: target.path) {
                                try? fm.removeItem(at: target)
                            }
                        }
                        if let bundled = Bundle.main.url(forResource: Self.bundledSampleName, withExtension: "db") {
                            try fm.copyItem(at: bundled, to: self.databaseURL)
                        } else if !fm.fileExists(atPath: self.databaseURL.path) {
                            throw ReplicaBootstrapError.bundledSampleMissing
                        }
                    }
                    let copyMs = (CFAbsoluteTimeGetCurrent() - copyStart) * 1000.0
                    tracker.recordDbCopy(ms: copyMs)

                    self.applyFileProtectionToDatabaseFiles()

                    let openState = sp.beginInterval("db_open")
                    let openStart = CFAbsoluteTimeGetCurrent()
                    let h = try WovraReplicaHandle.open(
                        path: self.databaseURL.path,
                        workspace: Self.defaultWorkspace
                    )
                    let openMs = (CFAbsoluteTimeGetCurrent() - openStart) * 1000.0
                    sp.endInterval("db_open", openState)
                    self.handle = h
                    tracker.recordDbOpen(ms: openMs)

                    let protection = self.applyFileProtectionToDatabaseFiles()
                    tracker.updateFileProtection(protection)

                    let stats = try h.stats(session: Self.defaultSession)
                    cont.resume(returning: stats)
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
    }

    func fetchPage(
        session: String = ReplicaService.defaultSession,
        before: UInt64?,
        limit: UInt32 = 60,
        isInitial: Bool = false
    ) async throws -> (page: FfiPage, ffiMs: Double, totalMs: Double) {
        let wallStart = CFAbsoluteTimeGetCurrent()
        return try await withCheckedThrowingContinuation { cont in
            readQueue.async {
                assert(!Thread.isMainThread, "ReplicaService.fetchPage must never run on main thread")
                guard let h = self.handle else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                let sp = MetricsTracker.shared.signposter
                let interval = sp.beginInterval(isInitial ? "first_page" : "page_up")
                do {
                    let ffiStart = CFAbsoluteTimeGetCurrent()
                    let page = try h.page(session: session, before: before, limit: limit)
                    let ffiMs = (CFAbsoluteTimeGetCurrent() - ffiStart) * 1000.0
                    sp.endInterval(isInitial ? "first_page" : "page_up", interval)
                    let totalMs = (CFAbsoluteTimeGetCurrent() - wallStart) * 1000.0
                    if isInitial {
                        MetricsTracker.shared.recordFirstPage(ffiMs: ffiMs, totalMs: totalMs)
                    }
                    cont.resume(returning: (page, ffiMs, totalMs))
                } catch {
                    sp.endInterval(isInitial ? "first_page" : "page_up", interval)
                    cont.resume(throwing: error)
                }
            }
        }
    }

    func fetchBubblesAndDraft(
        session: String = ReplicaService.defaultSession
    ) async throws -> (bubbles: [FfiPendingBubble], draft: String?) {
        try await withCheckedThrowingContinuation { cont in
            readQueue.async {
                assert(!Thread.isMainThread, "fetchBubblesAndDraft must never run on main thread")
                guard let h = self.handle else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                let t0 = CFAbsoluteTimeGetCurrent()
                do {
                    let bubbles = try h.bubbles(session: session)
                    let draft = try h.draft(session: session)
                    MetricsTracker.shared.recordBubblesAndDraft(ms: (CFAbsoluteTimeGetCurrent() - t0) * 1000.0)
                    cont.resume(returning: (bubbles, draft))
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
    }

    func setViewport(session: String = ReplicaService.defaultSession, firstVisibleOrd: UInt64?) {
        readQueue.async { [weak self] in
            self?.handle?.setViewport(session: session, firstVisibleOrd: firstVisibleOrd)
        }
    }

    func saveDraft(session: String = ReplicaService.defaultSession, text: String?) async throws -> Double {
        try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "saveDraft must never run on main thread")
                guard let h = self.handle else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                let sp = MetricsTracker.shared.signposter
                let state = sp.beginInterval("save_draft")
                let t0 = CFAbsoluteTimeGetCurrent()
                do {
                    try h.saveDraft(session: session, text: text)
                    let ms = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
                    sp.endInterval("save_draft", state)
                    MetricsTracker.shared.recordDraftCommit(ms: ms)
                    cont.resume(returning: ms)
                } catch {
                    sp.endInterval("save_draft", state)
                    cont.resume(throwing: error)
                }
            }
        }
    }

    func send(
        session: String = ReplicaService.defaultSession,
        task: String,
        text: String,
        commandId: String = "ios-cmd-\(UUID().uuidString.prefix(8))"
    ) async throws -> (bubble: FfiPendingBubble, commitMs: Double) {
        try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "send must never run on main thread")
                guard let h = self.handle else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                let sp = MetricsTracker.shared.signposter
                let state = sp.beginInterval("outbox_commit")
                let t0 = CFAbsoluteTimeGetCurrent()
                do {
                    let bubble = try h.send(req: FfiSendRequest(
                        commandId: commandId,
                        session: session,
                        task: task,
                        text: text,
                        budgetUnits: 10,
                        pinnedRunner: "",
                        retrySafe: true
                    ))
                    let ms = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
                    sp.endInterval("outbox_commit", state)
                    MetricsTracker.shared.recordOutboxCommit(ms: ms)
                    _ = self.applyFileProtectionToDatabaseFiles()
                    cont.resume(returning: (bubble, ms))
                } catch {
                    sp.endInterval("outbox_commit", state)
                    cont.resume(throwing: error)
                }
            }
        }
    }

    func followUp(
        session: String = ReplicaService.defaultSession,
        task: String,
        text: String,
        expectedRev: UInt64? = nil,
        commandId: String = "ios-fu-\(UUID().uuidString.prefix(8))"
    ) async throws -> (bubble: FfiPendingBubble, commitMs: Double) {
        try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "followUp must never run on main thread")
                guard let h = self.handle else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                let sp = MetricsTracker.shared.signposter
                let state = sp.beginInterval("outbox_commit")
                let t0 = CFAbsoluteTimeGetCurrent()
                do {
                    let bubble = try h.followUp(req: FfiFollowUpRequest(
                        commandId: commandId,
                        session: session,
                        task: task,
                        expectedRev: expectedRev,
                        text: text
                    ))
                    let ms = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
                    sp.endInterval("outbox_commit", state)
                    MetricsTracker.shared.recordOutboxCommit(ms: ms)
                    cont.resume(returning: (bubble, ms))
                } catch {
                    sp.endInterval("outbox_commit", state)
                    cont.resume(throwing: error)
                }
            }
        }
    }

    func cancel(
        submitCommandId: String,
        cancelCommandId: String = "ios-cancel-\(UUID().uuidString.prefix(8))"
    ) async throws -> (outcome: FfiCancelOutcome, commitMs: Double) {
        try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "cancel must never run on main thread")
                guard let h = self.handle else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                let t0 = CFAbsoluteTimeGetCurrent()
                do {
                    let outcome = try h.cancel(
                        submitCommandId: submitCommandId,
                        cancelCommandId: cancelCommandId
                    )
                    let ms = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
                    MetricsTracker.shared.recordOutboxCommit(ms: ms)
                    cont.resume(returning: (outcome, ms))
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
    }

    func scrub() async throws -> (ok: Bool, ms: Double, walBefore: UInt64, walAfter: UInt64, protection: String) {
        try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "scrub must never run on main thread")
                guard let h = self.handle else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                let sp = MetricsTracker.shared.signposter
                let state = sp.beginInterval("scrub_wal")
                do {
                    let beforeStats = try h.stats(session: Self.defaultSession)
                    let t0 = CFAbsoluteTimeGetCurrent()
                    let ok = try h.scrub()
                    let ms = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
                    sp.endInterval("scrub_wal", state)
                    let protection = self.applyFileProtectionToDatabaseFiles()
                    let afterStats = try h.stats(session: Self.defaultSession)
                    MetricsTracker.shared.recordScrub(
                        ms: ms,
                        walBefore: beforeStats.walBytes,
                        walAfter: afterStats.walBytes,
                        protection: protection
                    )
                    cont.resume(returning: (ok, ms, beforeStats.walBytes, afterStats.walBytes, protection))
                } catch {
                    sp.endInterval("scrub_wal", state)
                    cont.resume(throwing: error)
                }
            }
        }
    }

    func fetchStats(session: String = ReplicaService.defaultSession) async throws -> FfiReplicaStats {
        try await withCheckedThrowingContinuation { cont in
            readQueue.async {
                guard let h = self.handle else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                do {
                    cont.resume(returning: try h.stats(session: session))
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
    }

    /// Applies `completeUntilFirstUserAuthentication` to DB, WAL and SHM files
    /// and returns a human-readable verification string.
    @discardableResult
    func applyFileProtectionToDatabaseFiles() -> String {
        let fm = FileManager.default
        let targetProtection = FileProtectionType.completeUntilFirstUserAuthentication
        var protectedCount = 0
        var existingCount = 0
        for suffix in ["", "-wal", "-shm"] {
            let path = databaseURL.path + suffix
            guard fm.fileExists(atPath: path) else { continue }
            existingCount += 1
            try? fm.setAttributes([.protectionKey: targetProtection], ofItemAtPath: path)
            if let attrs = try? fm.attributesOfItem(atPath: path),
               let actual = attrs[.protectionKey] as? FileProtectionType,
               actual == targetProtection || actual == .complete {
                protectedCount += 1
            }
        }
        return "Protected \(protectedCount)/\(existingCount) (DB/WAL/SHM)"
    }
}
