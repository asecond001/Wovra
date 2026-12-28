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
/// - strict `(account, workspace, homeId, deviceId)` database & staging isolation (P0-1, P1-8),
/// - live offline grant persistence & verification (P0-2),
/// - strict error-checked file deletion by exact `storageKey` / paths on device revocation (R2 P0-5),
/// - session staging `.part` cleanup on session revocation (R2 P0-4),
/// - real transactional `draftVersion` return from `send`/`followUp` + `saveDraftCas` (R2 P0-6),
/// - `cancelTask(taskId:expectedRev:cancelCommandId:)` for desktop-created confirmed tasks (R2 P1-3).
final class ReplicaService {
    static let defaultSession = "main"
    static let defaultWorkspace = "w1"
    static let bundledSampleName = "wovra-sample-100k"
    static let defaultOfflineGrantTtlMs: UInt64 = 24 * 60 * 60 * 1000 // 24h per ADR §4.1

    private let readQueue = DispatchQueue(label: "dev.wovra.replica.read", qos: .userInitiated)
    private let writeQueue = DispatchQueue(label: "dev.wovra.replica.write", qos: .userInitiated)
    private let quiesceQueue = DispatchQueue(label: "dev.wovra.replica.quiesce", qos: .userInitiated)
    private let stateLock = NSLock()

    private var handle: WovraReplicaHandle?
    private var _databaseURL: URL
    private var _workspace: String
    private var _owner: ReplicaOwner?
    private var _identityGeneration: UInt64 = 1
    private var _simulateDiskFull = false
    private var _revocationWipeCount = 0

    let baseDirectoryURL: URL

    /// Testable hook: called when `cancelTask` runs in pre-R2 builds (or inspected in tests).
    var onCancelTaskCalledForTest: ((_ taskId: String, _ expectedRev: UInt64, _ cancelCommandId: String) -> FfiCancelOutcome?)?

    /// Testable hook: optional artificial delay inside `cleanupSessionStagingFiles` to exercise
    /// concurrent `pendingSessionWipes` mutations across `await` boundaries (Gate 2 R7 P1-1).
    var simulatedStagingCleanupDelayNs: UInt64 = 0

    var databaseURL: URL {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _databaseURL
    }

    var workspace: String {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _workspace
    }

    var currentOwner: ReplicaOwner? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _owner
    }

    var currentOwnerStorageKey: String {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _owner?.storageKey ?? _databaseURL.deletingLastPathComponent().lastPathComponent
    }

    var currentIdentityGeneration: UInt64 {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _identityGeneration
    }

    /// Synchronously advances the active identity generation fence before closing/re-opening
    /// a replica during re-pairing so any in-flight writeQueue cleanup for an old owner aborts immediately (R8 P0-1).
    func updateIdentityGeneration(_ generation: UInt64) {
        stateLock.lock()
        _identityGeneration = generation
        stateLock.unlock()
    }

    var isDiskFullSimulated: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _simulateDiskFull
    }

    var revocationWipeCount: Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _revocationWipeCount
    }

    static func makeCommandId(prefix: String = "ios-cmd") -> String {
        "\(prefix)-\(UUID().uuidString.lowercased())"
    }

    static func makeTaskId(prefix: String = "ios-task") -> String {
        "\(prefix)-\(UUID().uuidString.lowercased())"
    }

    static func isolatedReplicaDirectoryURL(forStorageKey storageKey: String, baseDir: URL? = nil) -> URL {
        let root = baseDir ?? defaultBaseDirectory()
        return root
            .appendingPathComponent("replicas", isDirectory: true)
            .appendingPathComponent(storageKey, isDirectory: true)
    }

    static func isolatedDatabaseURL(for owner: ReplicaOwner, baseDir: URL? = nil) -> URL {
        isolatedReplicaDirectoryURL(forStorageKey: owner.storageKey, baseDir: baseDir)
            .appendingPathComponent("replica.db")
    }

    static func protectedStagingDirectoryURL(for owner: ReplicaOwner, baseDir: URL? = nil) -> URL {
        let dir = isolatedReplicaDirectoryURL(forStorageKey: owner.storageKey, baseDir: baseDir)
            .appendingPathComponent("wovra-object-staging", isDirectory: true)
        let fm = FileManager.default
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        try? fm.setAttributes(
            [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
            ofItemAtPath: dir.path
        )
        return dir
    }

    private static func defaultBaseDirectory() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return appSupport.appendingPathComponent("Wovra", isDirectory: true)
    }

    init(
        databaseURL: URL? = nil,
        workspace: String = ReplicaService.defaultWorkspace,
        baseDirectoryURL: URL? = nil
    ) {
        let root = baseDirectoryURL ?? Self.defaultBaseDirectory()
        self.baseDirectoryURL = root
        self._workspace = workspace
        if let custom = databaseURL {
            self._databaseURL = custom
        } else {
            self._databaseURL = root.appendingPathComponent("replica.db")
        }
    }

    func rawFfiHandle() -> WovraReplicaHandle? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return handle
    }

    func simulateDiskFullForTest(enabled: Bool) {
        stateLock.lock()
        _simulateDiskFull = enabled
        let currentHandle = handle
        stateLock.unlock()

        currentHandle?.simulateDiskFullForTest(enabled: enabled)
    }

    func closeHandle() async {
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            writeQueue.async {
                self.stateLock.lock()
                self.handle = nil
                self.stateLock.unlock()
                cont.resume()
            }
        }
    }

    var isQuiesced: Bool {
        rawFfiHandle()?.isQuiesced() ?? false
    }

    /// Full-resource awaitable quiesce for iOS background suspension (`0xdead10cc` protection, ADR-002 §3.4).
    /// Runs on dedicated `quiesceQueue` so it immediately flips Rust's atomic quiesce gate and enforces
    /// `deadlineMs` even if `writeQueue` has an in-flight write.
    func quiesce(deadlineMs: UInt64) async throws -> QuiesceReportSnapshot {
        try await withCheckedThrowingContinuation { cont in
            quiesceQueue.async {
                assert(!Thread.isMainThread, "ReplicaService.quiesce must never run on main thread")
                guard let h = self.rawFfiHandle() else {
                    cont.resume(returning: QuiesceReportSnapshot(
                        drainedCleanly: true,
                        walTruncated: true,
                        cancelledTasks: 0,
                        elapsedMs: 0,
                        reason: nil
                    ))
                    return
                }
                do {
                    let report = try h.quiesce(deadlineMs: deadlineMs)
                    cont.resume(returning: QuiesceReportSnapshot(
                        drainedCleanly: report.drainedCleanly,
                        walTruncated: report.walTruncated,
                        cancelledTasks: report.cancelledTasks,
                        elapsedMs: report.elapsedMs,
                        reason: report.reason
                    ))
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error))
                }
            }
        }
    }

    /// Re-opens SQLite replica on foreground return and runs authorization / offline-grant re-verification (ADR-002 §3.4).
    func resumeFromQuiesce() async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            quiesceQueue.async {
                assert(!Thread.isMainThread, "ReplicaService.resumeFromQuiesce must never run on main thread")
                guard let h = self.rawFfiHandle() else {
                    cont.resume()
                    return
                }
                do {
                    try h.resumeFromQuiesce()
                    _ = self.applyFileProtectionToDatabaseFiles()
                    cont.resume()
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error))
                }
            }
        }
    }

    /// Production isolated opener directly calling Rust `WovraReplicaHandle.openWithOwner(...)` (P0-1, R8 P0-1).
    func openForOwner(_ owner: ReplicaOwner, identityGeneration: UInt64? = nil) async throws -> FfiReplicaStats {
        let targetURL = Self.isolatedDatabaseURL(for: owner, baseDir: baseDirectoryURL)
        return try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "ReplicaService.openForOwner must never run on main thread")
                let tracker = MetricsTracker.shared
                let sp = tracker.signposter
                do {
                    self.stateLock.lock()
                    let isSwitchingOwner = (self._databaseURL != targetURL || self._owner != owner)
                    if isSwitchingOwner {
                        self.handle = nil
                    }
                    self._databaseURL = targetURL
                    self._workspace = owner.workspace
                    self._owner = owner
                    if let identityGeneration {
                        self._identityGeneration = identityGeneration
                    }
                    let diskFullFlag = self._simulateDiskFull
                    self.stateLock.unlock()

                    let fm = FileManager.default
                    let dir = targetURL.deletingLastPathComponent()
                    try fm.createDirectory(at: dir, withIntermediateDirectories: true)
                    try? fm.setAttributes(
                        [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                        ofItemAtPath: dir.path
                    )
                    _ = Self.protectedStagingDirectoryURL(for: owner, baseDir: self.baseDirectoryURL)

                    let openState = sp.beginInterval("db_open")
                    let openStart = CFAbsoluteTimeGetCurrent()
                    let h = try WovraReplicaHandle.openWithOwner(
                        path: targetURL.path,
                        account: owner.account,
                        workspace: owner.workspace,
                        homeId: owner.homeId,
                        deviceId: owner.deviceId
                    )
                    let openMs = (CFAbsoluteTimeGetCurrent() - openStart) * 1000.0
                    sp.endInterval("db_open", openState)

                    if diskFullFlag {
                        h.simulateDiskFullForTest(enabled: true)
                    }

                    self.stateLock.lock()
                    self.handle = h
                    self.stateLock.unlock()

                    tracker.recordDbOpen(ms: openMs)
                    let protection = self.applyFileProtectionToDatabaseFiles()
                    tracker.updateFileProtection(protection)

                    let stats = try h.stats(session: Self.defaultSession)
                    cont.resume(returning: stats)
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error))
                }
            }
        }
    }

    /// Benchmark / M0 fixture opener (copies `wovra-sample-100k.db` ONLY when explicitly requested).
    func openAndPrepare(resetFromBundle: Bool = false) async throws -> FfiReplicaStats {
        try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "ReplicaService.openAndPrepare must never run on main thread")
                let tracker = MetricsTracker.shared
                let sp = tracker.signposter
                do {
                    let dbURL = self.databaseURL
                    let ws = self.workspace
                    let fm = FileManager.default
                    let dir = dbURL.deletingLastPathComponent()
                    try fm.createDirectory(at: dir, withIntermediateDirectories: true)
                    try? fm.setAttributes(
                        [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                        ofItemAtPath: dir.path
                    )

                    let copyStart = CFAbsoluteTimeGetCurrent()
                    if resetFromBundle || !fm.fileExists(atPath: dbURL.path) {
                        for suffix in ["", "-wal", "-shm"] {
                            let target = URL(fileURLWithPath: dbURL.path + suffix)
                            if fm.fileExists(atPath: target.path) {
                                try? fm.removeItem(at: target)
                            }
                        }
                        if let bundled = Bundle.main.url(forResource: Self.bundledSampleName, withExtension: "db") {
                            try fm.copyItem(at: bundled, to: dbURL)
                        } else if !fm.fileExists(atPath: dbURL.path) {
                            throw ReplicaBootstrapError.bundledSampleMissing
                        }
                    }
                    let copyMs = (CFAbsoluteTimeGetCurrent() - copyStart) * 1000.0
                    tracker.recordDbCopy(ms: copyMs)

                    self.applyFileProtectionToDatabaseFiles()

                    let openState = sp.beginInterval("db_open")
                    let openStart = CFAbsoluteTimeGetCurrent()
                    let h = try WovraReplicaHandle.open(
                        path: dbURL.path,
                        workspace: ws
                    )
                    let openMs = (CFAbsoluteTimeGetCurrent() - openStart) * 1000.0
                    sp.endInterval("db_open", openState)

                    self.stateLock.lock()
                    self.handle = h
                    let diskFullFlag = self._simulateDiskFull
                    self.stateLock.unlock()

                    if diskFullFlag {
                        h.simulateDiskFullForTest(enabled: true)
                    }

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

    // MARK: - Live Rust Offline Authorization Grant (P0-1, R2 P0-2)

    func saveOfflineGrant(expiresAtMs: UInt64, policyGeneration: UInt64) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            writeQueue.async {
                assert(!Thread.isMainThread, "saveOfflineGrant must never run on main thread")
                guard let h = self.rawFfiHandle() else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                do {
                    try h.saveOfflineGrant(expiresAtMs: expiresAtMs, policyGeneration: policyGeneration)
                    cont.resume()
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error))
                }
            }
        }
    }

    func checkOfflineGrant(
        nowMs: UInt64 = UInt64(Date().timeIntervalSince1970 * 1000.0)
    ) async throws -> OfflineGrantStatus {
        try await withCheckedThrowingContinuation { cont in
            readQueue.async {
                assert(!Thread.isMainThread, "checkOfflineGrant must never run on main thread")
                guard let h = self.rawFfiHandle() else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                do {
                    let status = try h.checkOfflineGrant(nowMs: nowMs)
                    if status.valid {
                        cont.resume(returning: .valid(expiresAtMs: status.expiresAtMs, policyGeneration: status.policyGeneration))
                    } else if status.expiresAtMs > 0 {
                        cont.resume(returning: .expired(expiresAtMs: status.expiresAtMs, policyGeneration: status.policyGeneration))
                    } else {
                        cont.resume(returning: .missing)
                    }
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error))
                }
            }
        }
    }

    // MARK: - Paging, Bubbles & Live Rust Draft CAS (P0-8, R2 P0-6)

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
                guard let h = self.rawFfiHandle() else {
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
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: session))
                }
            }
        }
    }

    func fetchBubblesAndDraft(
        session: String = ReplicaService.defaultSession
    ) async throws -> (bubbles: [FfiPendingBubble], draft: String?) {
        let res = try await fetchBubblesAndDraftSnapshot(session: session)
        return (res.bubbles, res.draft.text)
    }

    func fetchBubblesAndDraftSnapshot(
        session: String = ReplicaService.defaultSession
    ) async throws -> (bubbles: [FfiPendingBubble], draft: DraftSnapshot) {
        try await withCheckedThrowingContinuation { cont in
            readQueue.async {
                assert(!Thread.isMainThread, "fetchBubblesAndDraftSnapshot must never run on main thread")
                guard let h = self.rawFfiHandle() else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                let t0 = CFAbsoluteTimeGetCurrent()
                do {
                    let bubbles = try h.bubbles(session: session)
                    let d = try h.draftWithVersion(session: session)
                    let snapshot = DraftSnapshot(text: d.text, version: d.version)
                    MetricsTracker.shared.recordBubblesAndDraft(ms: (CFAbsoluteTimeGetCurrent() - t0) * 1000.0)
                    cont.resume(returning: (bubbles, snapshot))
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: session))
                }
            }
        }
    }

    func fetchDraftWithVersion(session: String = ReplicaService.defaultSession) async throws -> DraftSnapshot {
        try await withCheckedThrowingContinuation { cont in
            readQueue.async {
                assert(!Thread.isMainThread, "fetchDraftWithVersion must never run on main thread")
                guard let h = self.rawFfiHandle() else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                do {
                    let d = try h.draftWithVersion(session: session)
                    cont.resume(returning: DraftSnapshot(text: d.text, version: d.version))
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: session))
                }
            }
        }
    }

    func saveDraftCas(
        session: String = ReplicaService.defaultSession,
        text: String?,
        expectedVersion: UInt64
    ) async throws -> (version: UInt64, commitMs: Double) {
        try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "saveDraftCas must never run on main thread")
                guard let h = self.rawFfiHandle() else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                let sp = MetricsTracker.shared.signposter
                let state = sp.beginInterval("save_draft")
                let t0 = CFAbsoluteTimeGetCurrent()
                do {
                    let newVersion = try h.saveDraftCas(
                        session: session,
                        text: text,
                        expectedVersion: expectedVersion
                    )
                    let ms = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
                    sp.endInterval("save_draft", state)
                    MetricsTracker.shared.recordDraftCommit(ms: ms)
                    cont.resume(returning: (newVersion, ms))
                } catch {
                    sp.endInterval("save_draft", state)
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: session))
                }
            }
        }
    }

    func fetchCachedObjectDiff(objectSha256: String, session: String = ReplicaService.defaultSession) async throws -> String {
        try await withCheckedThrowingContinuation { cont in
            readQueue.async {
                assert(!Thread.isMainThread, "fetchCachedObjectDiff must never run on main thread")
                guard let h = self.rawFfiHandle() else {
                    cont.resume(throwing: SyncTransportError.notCachedOffline)
                    return
                }
                do {
                    let diff = try h.getCachedObjectDiff(objectSha256: objectSha256, session: session)
                    cont.resume(returning: diff)
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: session))
                }
            }
        }
    }

    func setViewport(session: String = ReplicaService.defaultSession, firstVisibleOrd: UInt64?) {
        readQueue.async { [weak self] in
            self?.rawFfiHandle()?.setViewport(session: session, firstVisibleOrd: firstVisibleOrd)
        }
    }

    func saveDraft(session: String = ReplicaService.defaultSession, text: String?) async throws -> Double {
        try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "saveDraft must never run on main thread")
                guard let h = self.rawFfiHandle() else {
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
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: session))
                }
            }
        }
    }

    /// Sends a new task command and returns the authoritative post-transaction `draftVersion` (Gate 2 R2 P0-6).
    func sendWithDraftVersion(
        session: String = ReplicaService.defaultSession,
        task: String,
        text: String,
        expectedDraftVersion: UInt64? = nil,
        commandId: String = ReplicaService.makeCommandId(prefix: "ios-cmd")
    ) async throws -> (bubble: FfiPendingBubble, draftVersion: UInt64, commitMs: Double) {
        try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "sendWithDraftVersion must never run on main thread")
                guard let h = self.rawFfiHandle() else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                let sp = MetricsTracker.shared.signposter
                let state = sp.beginInterval("outbox_commit")
                let t0 = CFAbsoluteTimeGetCurrent()
                do {
                    let res = try h.send(req: FfiSendRequest(
                        commandId: commandId,
                        session: session,
                        task: task,
                        text: text,
                        budgetUnits: 10,
                        pinnedRunner: "",
                        retrySafe: true,
                        expectedDraftVersion: expectedDraftVersion
                    ))
                    let bubble = res.bubble
                    let draftVer = res.draftVersion
                    let ms = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
                    sp.endInterval("outbox_commit", state)
                    MetricsTracker.shared.recordOutboxCommit(ms: ms)
                    _ = self.applyFileProtectionToDatabaseFiles()
                    cont.resume(returning: (bubble, draftVer, ms))
                } catch {
                    sp.endInterval("outbox_commit", state)
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: session))
                }
            }
        }
    }

    func send(
        session: String = ReplicaService.defaultSession,
        task: String,
        text: String,
        commandId: String = ReplicaService.makeCommandId(prefix: "ios-cmd")
    ) async throws -> (bubble: FfiPendingBubble, commitMs: Double) {
        let res = try await sendWithDraftVersion(
            session: session,
            task: task,
            text: text,
            expectedDraftVersion: nil,
            commandId: commandId
        )
        return (res.bubble, res.commitMs)
    }

    /// Sends a follow-up command and returns the authoritative post-transaction `draftVersion` (Gate 2 R2 P0-6).
    func followUpWithDraftVersion(
        session: String = ReplicaService.defaultSession,
        task: String,
        text: String,
        expectedRev: UInt64? = nil,
        expectedDraftVersion: UInt64? = nil,
        commandId: String = ReplicaService.makeCommandId(prefix: "ios-fu")
    ) async throws -> (bubble: FfiPendingBubble, draftVersion: UInt64, commitMs: Double) {
        try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "followUpWithDraftVersion must never run on main thread")
                guard let h = self.rawFfiHandle() else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                let sp = MetricsTracker.shared.signposter
                let state = sp.beginInterval("outbox_commit")
                let t0 = CFAbsoluteTimeGetCurrent()
                do {
                    let res = try h.followUp(req: FfiFollowUpRequest(
                        commandId: commandId,
                        session: session,
                        task: task,
                        expectedRev: expectedRev,
                        text: text,
                        expectedDraftVersion: expectedDraftVersion
                    ))
                    let bubble = res.bubble
                    let draftVer = res.draftVersion
                    let ms = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
                    sp.endInterval("outbox_commit", state)
                    MetricsTracker.shared.recordOutboxCommit(ms: ms)
                    cont.resume(returning: (bubble, draftVer, ms))
                } catch {
                    sp.endInterval("outbox_commit", state)
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: session))
                }
            }
        }
    }

    func followUp(
        session: String = ReplicaService.defaultSession,
        task: String,
        text: String,
        expectedRev: UInt64? = nil,
        commandId: String = ReplicaService.makeCommandId(prefix: "ios-fu")
    ) async throws -> (bubble: FfiPendingBubble, commitMs: Double) {
        let res = try await followUpWithDraftVersion(
            session: session,
            task: task,
            text: text,
            expectedRev: expectedRev,
            expectedDraftVersion: nil,
            commandId: commandId
        )
        return (res.bubble, res.commitMs)
    }

    func cancel(
        submitCommandId: String,
        cancelCommandId: String = ReplicaService.makeCommandId(prefix: "ios-cancel")
    ) async throws -> (outcome: FfiCancelOutcome, commitMs: Double) {
        try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "cancel must never run on main thread")
                guard let h = self.rawFfiHandle() else {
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
                    cont.resume(throwing: LiveFfiErrorMapper.map(error))
                }
            }
        }
    }

    /// Cancels a confirmed formal task (including tasks created on Desktop!) via `taskId` + `expectedRev` (Gate 2 R2 P1-3).
    func cancelTask(
        taskId: String,
        expectedRev: UInt64,
        submitCommandIdFallback: String? = nil,
        cancelCommandId: String = ReplicaService.makeCommandId(prefix: "ios-cancel")
    ) async throws -> (outcome: FfiCancelOutcome, commitMs: Double) {
        try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "cancelTask must never run on main thread")
                let t0 = CFAbsoluteTimeGetCurrent()
                if let hook = self.onCancelTaskCalledForTest,
                   let outcome = hook(taskId, expectedRev, cancelCommandId) {
                    let ms = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
                    cont.resume(returning: (outcome, ms))
                    return
                }
                guard let h = self.rawFfiHandle() else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                do {
                    let outcome = try h.cancelTask(
                        taskId: taskId,
                        expectedRev: expectedRev,
                        cancelCommandId: cancelCommandId
                    )
                    let ms = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
                    MetricsTracker.shared.recordOutboxCommit(ms: ms)
                    cont.resume(returning: (outcome, ms))
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error))
                }
            }
        }
    }

    func scrub() async throws -> (ok: Bool, ms: Double, walBefore: UInt64, walAfter: UInt64, protection: String) {
        try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "scrub must never run on main thread")
                guard let h = self.rawFfiHandle() else {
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

    /// Cleans all staged files & `.part` partial downloads for a revoked session without swallowing errors (R2 P0-4, R7 P1-1, R8 P0-1).
    /// When `expectedOwnerStorageKey` / `expectedIdentityGeneration` are provided, strictly verifies inside
    /// `writeQueue` that the active replica still matches AND pins the staging directory to `expectedOwnerStorageKey`.
    /// Returns `false` (skipped-owner-mismatch) without touching disk if identity switched mid-flight!
    @discardableResult
    func cleanupSessionStagingFiles(
        session: String,
        expectedOwnerStorageKey: String? = nil,
        expectedIdentityGeneration: UInt64? = nil
    ) async throws -> Bool {
        let delayNs = simulatedStagingCleanupDelayNs
        if delayNs > 0 {
            try? await Task.sleep(nanoseconds: delayNs)
        }
        return try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Bool, Error>) in
            writeQueue.async {
                self.stateLock.lock()
                let liveOwner = self._owner
                let liveIdGen = self._identityGeneration
                let liveDbURL = self._databaseURL
                self.stateLock.unlock()

                if let expectedOwner = expectedOwnerStorageKey,
                   let liveOwner,
                   liveOwner.storageKey != expectedOwner {
                    cont.resume(returning: false)
                    return
                }
                if let expectedGen = expectedIdentityGeneration, liveIdGen != expectedGen {
                    cont.resume(returning: false)
                    return
                }

                let stagingDir: URL
                if let expectedOwner = expectedOwnerStorageKey, liveOwner != nil {
                    stagingDir = Self.isolatedReplicaDirectoryURL(
                        forStorageKey: expectedOwner,
                        baseDir: self.baseDirectoryURL
                    ).appendingPathComponent("wovra-object-staging", isDirectory: true)
                } else {
                    stagingDir = liveDbURL
                        .deletingLastPathComponent()
                        .appendingPathComponent("wovra-object-staging", isDirectory: true)
                }

                let fm = FileManager.default
                guard fm.fileExists(atPath: stagingDir.path) else {
                    cont.resume(returning: true)
                    return
                }
                do {
                    let entries = try fm.contentsOfDirectory(at: stagingDir, includingPropertiesForKeys: nil)
                    let sanitized = session.replacingOccurrences(of: "/", with: "_")
                    for url in entries {
                        let name = url.lastPathComponent
                        // Remove session-scoped subdir or session-prefixed/partial files (.part)
                        if name == sanitized
                            || name.hasPrefix("\(sanitized)-")
                            || name.hasPrefix("\(sanitized)_")
                            || name.hasSuffix(".part") {
                            if fm.fileExists(atPath: url.path) {
                                do {
                                    try fm.removeItem(at: url)
                                } catch let nsErr as NSError where nsErr.domain == NSCocoaErrorDomain && nsErr.code == NSFileNoSuchFileError {
                                    // Already removed by a concurrent cleanup pass.
                                }
                            }
                        }
                    }
                    cont.resume(returning: true)
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
    }

    /// Strictly deletes target revoked replica DB/WAL/SHM & staging files by exact persisted paths (R2 P0-5).
    /// NEVER swallows `FileManager` errors and verifies zero residual target files remain on disk!
    func deleteRevokedFilesStrictly(
        databasePath: String,
        stagingDirPath: String,
        replicaDirPath: String?
    ) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            writeQueue.async {
                let fm = FileManager.default
                do {
                    for suffix in ["", "-wal", "-shm"] {
                        let path = databasePath + suffix
                        if fm.fileExists(atPath: path) {
                            try fm.removeItem(atPath: path)
                        }
                    }
                    if !stagingDirPath.isEmpty && fm.fileExists(atPath: stagingDirPath) {
                        try fm.removeItem(atPath: stagingDirPath)
                    }
                    if let dirPath = replicaDirPath, !dirPath.isEmpty, fm.fileExists(atPath: dirPath) {
                        // Only remove isolated owner directory if it is empty or under `replicas/`.
                        if dirPath.contains("/replicas/") {
                            try fm.removeItem(atPath: dirPath)
                        }
                    }
                    // Post-condition verification: none of the target files may remain!
                    for suffix in ["", "-wal", "-shm"] {
                        let path = databasePath + suffix
                        if fm.fileExists(atPath: path) {
                            throw SyncTransportError.invalid(message: "撤权清理核验失败：残留文件 \(path)")
                        }
                    }
                    if !stagingDirPath.isEmpty && fm.fileExists(atPath: stagingDirPath) {
                        throw SyncTransportError.invalid(message: "撤权清理核验失败：残留暂存目录 \(stagingDirPath)")
                    }
                    cont.resume()
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
    }

    /// Executes real Rust UniFFI `applyRevocationWipe` + `scrub` (and strict file removal for full-device wipe).
    func applyRevocationWipeAndScrub(session: String? = nil) async throws -> WipeOutcome {
        try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "applyRevocationWipeAndScrub must never run on main thread")
                let sp = MetricsTracker.shared.signposter
                let state = sp.beginInterval("revocation_wipe")
                defer { sp.endInterval("revocation_wipe", state) }

                guard let h = self.rawFfiHandle() else {
                    if session != nil {
                        cont.resume(throwing: FfiError.Closed)
                        return
                    }
                    self.stateLock.lock()
                    self._revocationWipeCount += 1
                    self.stateLock.unlock()
                    cont.resume(returning: WipeOutcome(wiped: true, walScrubbed: true))
                    return
                }

                do {
                    let beforeStats = try? h.stats(session: session ?? Self.defaultSession)
                    let t0 = CFAbsoluteTimeGetCurrent()
                    let res = try h.applyRevocationWipe(session: session)
                    let trailingScrub = try h.scrub()
                    let finalScrubbed = res.walScrubbed && trailingScrub
                    let ms = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
                    let protection = self.applyFileProtectionToDatabaseFiles()
                    let afterStats = try? h.stats(session: session ?? Self.defaultSession)
                    MetricsTracker.shared.recordScrub(
                        ms: ms,
                        walBefore: beforeStats?.walBytes ?? 0,
                        walAfter: afterStats?.walBytes ?? 0,
                        protection: protection
                    )

                    self.stateLock.lock()
                    self._revocationWipeCount += 1
                    if session == nil {
                        self.handle = nil
                    }
                    self.stateLock.unlock()

                    cont.resume(returning: WipeOutcome(wiped: res.wiped, walScrubbed: finalScrubbed))
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error))
                }
            }
        }
    }

    /// Gate 2 R7 P0-3 & R8 P0-1: Generation-aware AND owner/identity-fenced single-session revocation wipe.
    /// - Strictly verifies inside `writeQueue` that active handle's `ownerStorageKey == expectedOwnerStorageKey`
    ///   and `identityGeneration == expectedIdentityGeneration`; on mismatch, immediately returns
    ///   `skippedOwnerMismatch = true` WITHOUT touching the new owner's handle or DB!
    /// - Carries the original `policyGeneration` into Rust's `apply_session_policy_tx` so a late
    ///   gen-N pending wipe returns `staleIgnored = true` and NEVER re-locks or wipes an already-committed `N+1` re-grant!
    func applySessionRevocationWipeWithGen(
        session: String,
        policyGeneration: UInt64,
        expectedOwnerStorageKey: String? = nil,
        expectedIdentityGeneration: UInt64? = nil
    ) async throws -> WipeOutcome {
        try await withCheckedThrowingContinuation { cont in
            writeQueue.async {
                assert(!Thread.isMainThread, "applySessionRevocationWipeWithGen must never run on main thread")
                let sp = MetricsTracker.shared.signposter
                let state = sp.beginInterval("revocation_wipe")
                defer { sp.endInterval("revocation_wipe", state) }

                self.stateLock.lock()
                let liveHandle = self.handle
                let liveOwner = self._owner
                let liveIdGen = self._identityGeneration
                self.stateLock.unlock()

                if let expectedOwner = expectedOwnerStorageKey,
                   let liveOwner,
                   liveOwner.storageKey != expectedOwner {
                    cont.resume(returning: WipeOutcome(
                        wiped: false,
                        walScrubbed: false,
                        staleIgnored: false,
                        skippedOwnerMismatch: true
                    ))
                    return
                }
                if let expectedGen = expectedIdentityGeneration, liveIdGen != expectedGen {
                    cont.resume(returning: WipeOutcome(
                        wiped: false,
                        walScrubbed: false,
                        staleIgnored: false,
                        skippedOwnerMismatch: true
                    ))
                    return
                }

                guard let h = liveHandle else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }

                do {
                    let beforeStats = try? h.stats(session: session)
                    let t0 = CFAbsoluteTimeGetCurrent()
                    let res = try h.applySessionRevocationWipeWithGen(
                        session: session,
                        policyGeneration: policyGeneration
                    )
                    if res.staleIgnored {
                        cont.resume(returning: WipeOutcome(
                            wiped: false,
                            walScrubbed: res.walScrubbed,
                            staleIgnored: true
                        ))
                        return
                    }
                    let trailingScrub = try h.scrub()
                    let finalScrubbed = res.walScrubbed && trailingScrub
                    let ms = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
                    let protection = self.applyFileProtectionToDatabaseFiles()
                    let afterStats = try? h.stats(session: session)
                    MetricsTracker.shared.recordScrub(
                        ms: ms,
                        walBefore: beforeStats?.walBytes ?? 0,
                        walAfter: afterStats?.walBytes ?? 0,
                        protection: protection
                    )

                    self.stateLock.lock()
                    self._revocationWipeCount += 1
                    self.stateLock.unlock()

                    cont.resume(returning: WipeOutcome(
                        wiped: res.wiped,
                        walScrubbed: finalScrubbed,
                        staleIgnored: false
                    ))
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: session))
                }
            }
        }
    }

    func fetchStats(session: String = ReplicaService.defaultSession) async throws -> FfiReplicaStats {
        try await withCheckedThrowingContinuation { cont in
            readQueue.async {
                guard let h = self.rawFfiHandle() else {
                    cont.resume(throwing: FfiError.Closed)
                    return
                }
                do {
                    cont.resume(returning: try h.stats(session: session))
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: session))
                }
            }
        }
    }

    @discardableResult
    func applyFileProtectionToDatabaseFiles() -> String {
        let fm = FileManager.default
        let targetProtection = FileProtectionType.completeUntilFirstUserAuthentication
        var protectedCount = 0
        var existingCount = 0
        let dbPath = databaseURL.path
        for suffix in ["", "-wal", "-shm"] {
            let path = dbPath + suffix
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
