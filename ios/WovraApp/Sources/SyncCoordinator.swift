import Foundation
import os.signpost

/// Persisted cleanup tracking with exact `ownerStorageKey` and filesystem paths so
/// interrupted full-device revocation cleans the EXACT original replica/WAL/SHM/staging/Keychain
/// even after a crash restart with no open handle — NEVER swallowing deletion errors (R2 P0-5).
struct RevocationCleanupRecord: Codable, Equatable {
    var reason: String
    var ownerStorageKey: String
    var replicaDirPath: String
    var databasePath: String
    var stagingDirPath: String
    var keychainDeletePending: Bool
    var dbWipePending: Bool
    var walScrubPending: Bool
    var diskFilesDeletePending: Bool

    var isPending: Bool {
        keychainDeletePending || dbWipePending || walScrubPending || diskFilesDeletePending
    }
}

/// Composite identity key for a persisted single-session pending wipe (Gate 2 R7 P1-1).
/// All mutations across `await` boundaries are serialized and re-looked-up strictly by this key —
/// NEVER by a pre-`await` array index!
struct PendingSessionWipeKey: Hashable, Equatable, Sendable {
    let ownerStorageKey: String
    let session: String
    let policyGeneration: UInt64
}

/// Persisted per-session revocation wipe record indexed by `(ownerStorageKey, session, policyGeneration)`
/// so a single-session revocation that fails under low disk space (`DiskFull`) or crashes before SQLite
/// commits NEVER exposes stale cached content on offline cold restart (Gate 2 R5 P0-1, R7 P0-3/P1-1).
struct PendingSessionWipeRecord: Codable, Equatable {
    var ownerStorageKey: String
    var session: String
    var policyGeneration: UInt64
    var reason: String
    var dbWipePending: Bool
    var stagingCleanupPending: Bool

    var key: PendingSessionWipeKey {
        PendingSessionWipeKey(
            ownerStorageKey: ownerStorageKey,
            session: session,
            policyGeneration: policyGeneration
        )
    }

    var isPending: Bool {
        dbWipePending || stagingCleanupPending
    }
}

/// Coordinates M2 / Gate 2 Round 2 sync, pairing identity isolation (P0-1),
/// full-lifecycle offline grant expiry lockout (P0-2), authentic empty session catalog &
/// reconciliation/re-grant recovery (P0-3), zero-writeback session revocation + staging cleanup (P0-4),
/// crash-safe exact-path device revocation cleanup (P0-5), confirmed task cancel (P1-3),
/// and automatic exponential-backoff reconnect on Home restart even when Wi-Fi path is unchanged (P1-5).
@MainActor
final class SyncCoordinator {
    let replicaService: ReplicaService
    let identityStore: IdentityStore
    let pairingProvider: WovraPairingProvider
    let transport: WovraSyncTransport
    let networkObserver: NetworkPathObserving

    /// Injectable monotonic wall-clock milliseconds provider for deterministic offline grant expiry tests (R2 P0-2).
    var nowMsProvider: () -> UInt64 = {
        UInt64(Date().timeIntervalSince1970 * 1000.0)
    }

    private(set) var activeSession: String = ReplicaService.defaultSession
    private(set) var identity: PairedIdentity?
    private(set) var activeOwner: ReplicaOwner?
    private(set) var connectionState: SyncConnectionState = .unpaired
    private(set) var lastStatus: SyncStatusSnapshot = .empty
    private(set) var lastMetrics: SyncMetricsSnapshot = .zero
    private(set) var pendingApprovals: [ApprovalItem] = []

    /// Incremented on every identity change / re-pairing so stale callbacks from old identities are rejected (R2 P0-1).
    private(set) var identityGeneration: UInt64 = 1

    /// Monotonically incremented on every session switch so stale async UI callbacks are discarded.
    private(set) var viewGeneration: UInt64 = 1

    /// Dynamically populated from authoritative `FfiSessionDirectory` (R3 P0-1).
    private(set) var authorizedSessions: [String] = []
    private(set) var sessionAccessAllMode: Bool = false
    private(set) var hasReceivedAuthorizedCatalog: Bool = false
    /// Tracks explicitly revoked sessions so authoritative re-grant can detect & restore them cleanly (R3 P0-4).
    private(set) var revokedSessions: Set<String> = []
    var hasNoAuthorizedSessions: Bool {
        hasReceivedAuthorizedCatalog && !sessionAccessAllMode && authorizedSessions.isEmpty
    }

    func isSessionRevoked(_ session: String) -> Bool {
        revokedSessions.contains(session) || hasPendingSessionWipe(for: session)
    }

    func hasPendingSessionWipe(for session: String, storageKey: String? = nil) -> Bool {
        let key = storageKey ?? currentOwnerStorageKey
        return pendingSessionWipes.contains {
            $0.ownerStorageKey == key && $0.session == session && $0.isPending
        }
    }

    func pendingSessionWipes(forStorageKey storageKey: String) -> [PendingSessionWipeRecord] {
        pendingSessionWipes.filter { $0.ownerStorageKey == storageKey && $0.isPending }
    }

    /// Track all sessions previously cached locally so offline scope narrowing reconciles & purges them on reconnect (R2 P0-3).
    private var knownLocalSessions: Set<String> = [ReplicaService.defaultSession]

    /// Confirmed formal tasks per session from `listSessionTasks(session:)` (P1-5, R2 P1-3).
    private(set) var sessionTasks: [String: [SessionTaskRef]] = [:]

    /// Per-session content generation for `(sha256, session, generation)` diff cache fencing (P0-5).
    private(set) var sessionGenerations: [String: UInt64] = [:]

    /// Latest authoritative policy generation applied per session (and globally) to drop stale `sessionRevoked` events (R4 P1-1).
    private(set) var authoritativePolicyGenerationBySession: [String: UInt64] = [:]
    private(set) var latestAuthoritativePolicyGeneration: UInt64 = 0
    private(set) var ignoredStaleSessionRevocationCount: Int = 0

    /// Real-time offline grant tracking (R2 P0-2).
    private(set) var offlineGrantExpiresAtMs: UInt64 = 0
    private(set) var offlineGrantPolicyGeneration: UInt64 = 0
    private(set) var isOfflineGrantLocked: Bool = false
    private var enforceOfflineGrantInLifecycle: Bool = false

    /// Recoverable online-reverification fail-closed lock (Gate 2 R6 P0-1).
    /// Triggered by `FfiError.ReverifyRequired` or failure to persist `pendingSessionWipes`.
    /// Pauses local reads/writes until online sync succeeds — NEVER wipes Keychain or local replica!
    private(set) var isReverifyRequiredLocked: Bool = false
    private(set) var reverifyRequiredReason: String?

    /// Optional test hook to inject write failures when persisting `pendingSessionWipes` (R6 P0-1).
    var pendingSessionWipesWriterForTest: ((_ data: Data, _ url: URL) throws -> Void)?

    /// Tracks total observed reconnects (including interface switches AND Home-restart backoff reconnects).
    private(set) var observedReconnectCount: UInt64 = 0
    private(set) var autoReconnectAttemptCount: UInt64 = 0
    private(set) var incompleteSyncRetryCount: UInt64 = 0
    private(set) var proactiveGrantRenewalCount: UInt64 = 0

    /// Background quiesce & foreground resume lifecycle state (ADR-002 §3.4).
    static let defaultBackgroundQuiesceDeadlineMs: UInt64 = 4_000
    var backgroundQuiesceDeadlineMs: UInt64 = SyncCoordinator.defaultBackgroundQuiesceDeadlineMs
    private var isQuiescedBacking: Bool = false
    private var quiescedViaTransport: Bool = false
    private(set) var lastQuiesceReport: QuiesceReportSnapshot?
    private(set) var quiesceCount: Int = 0
    private(set) var resumeFromQuiesceCount: Int = 0
    private(set) var lastResumeFromQuiesceError: String?
    /// Serialized tail for ALL background/foreground/active lifecycle transitions (Astra P1 #7).
    private var lifecycleTransitionTail: Task<Void, Never>?
    private var lifecycleTransitionTailToken: UUID?

    var isQuiesced: Bool {
        isQuiescedBacking
    }

    /// Proactive online renewal lead time before offline grant expires (default 60s; configurable in tests — R3 P1-1).
    var offlineGrantRenewalLeadMs: UInt64 = 60_000

    /// Non-destructive user-facing error states (P0-3: NEVER trigger device wipe).
    private(set) var lastPermissionDeniedMessage: String?
    private(set) var lastTlsUntrustedMessage: String?
    private(set) var lastSessionRevokedNotice: (session: String, reason: String)?

    /// Pending cleanup trackers (never swallow errors — P0-4, P0-5, R5 P0-1 & R7 P1-1).
    private(set) var pendingRevocationCleanup: RevocationCleanupRecord?
    private(set) var lastRevocationCleanupError: String?
    private(set) var pendingSessionWipes: [PendingSessionWipeRecord] = []
    private(set) var lastSessionWipeError: String?
    private(set) var stalePendingWipesIgnoredCount: Int = 0
    private(set) var skippedOwnerMismatchWipeCount: Int = 0
    private(set) var lastSessionStagingCleanupError: String?
    private var pendingWipeSerialTails: [PendingSessionWipeKey: Task<Void, Never>] = [:]

    /// In-memory diff cache strictly keyed by `(sha256, session, generation)` (P0-5).
    private var diffCache: [DiffCacheKey: String] = [:]

    private var hasStarted = false
    private var activeSyncTask: Task<SyncStatusSnapshot, Never>?
    private var eventPollingTask: Task<Void, Never>?
    private var offlineGrantTimerTask: Task<Void, Never>?
    private var autoReconnectTask: Task<Void, Never>?
    private var lastNetworkState: NetworkPathState
    private var isConnectedToTransport = false
    private let revocationMarkerURL: URL
    let pendingSessionWipesURL: URL

    /// Foreground `pollEvents()` cadence in nanoseconds (default 500 ms).
    var foregroundEventPollIntervalNs: UInt64 = 500_000_000

    /// Exponential backoff schedule in milliseconds when Home drops/restarts on unchanged Wi-Fi (R2 P1-5).
    var reconnectBackoffScheduleMs: [UInt64] = [500, 1_000, 2_000, 4_000, 8_000, 15_000]

    // Callbacks for UI layer
    var onWillChangeIdentity: (() -> Void)?
    var onDidChangeIdentity: ((_ newIdentity: PairedIdentity, _ newIdentityGen: UInt64) -> Void)?
    var onOfflineGrantExpired: ((_ expiresAtMs: UInt64, _ policyGeneration: UInt64) -> Void)?
    var onOfflineGrantUnlocked: (() -> Void)?
    var onReverifyRequired: ((_ reason: String) -> Void)?
    var onReverifyUnlocked: (() -> Void)?
    var onStateChanged: ((SyncConnectionState, SyncStatusSnapshot) -> Void)?
    var onDataSynced: ((_ session: String, _ generation: UInt64) -> Void)?
    var onApprovalsUpdated: (([ApprovalItem]) -> Void)?
    var onAuthorizedSessionsUpdated: (([String]) -> Void)?
    var onActiveSessionSynchronized: ((_ session: String, _ newViewGeneration: UInt64, _ reauthorizedSessions: [String]) -> Void)?
    var onNoAuthorizedSessions: (() -> Void)?
    var onSessionTasksUpdated: ((_ session: String, _ tasks: [SessionTaskRef]) -> Void)?
    var onWillRevokeSession: ((_ session: String, _ reason: String) -> Void)?
    var onStalePendingWipeCleared: ((_ session: String) -> Void)?
    var onSessionRevoked: ((_ session: String, _ fallbackSession: String?, _ reason: String) -> Void)?
    var onPermissionDenied: ((_ message: String) -> Void)?
    var onTlsUntrusted: ((_ message: String) -> Void)?
    var onRevoked: ((_ reason: String) -> Void)?

    var isOnline: Bool {
        connectionState.isOnline && lastNetworkState.isReachable && !connectionState.isRevoked
    }

    var isRevoked: Bool {
        connectionState.isRevoked
    }

    var currentOwnerStorageKey: String {
        activeOwner?.storageKey ?? replicaService.currentOwnerStorageKey
    }

    init(
        replicaService: ReplicaService,
        identityStore: IdentityStore = KeychainIdentityStore(),
        pairingProvider: WovraPairingProvider = LiveFfiPairingProvider(),
        transport: WovraSyncTransport = LiveFfiSyncTransport(),
        networkObserver: NetworkPathObserving = LiveNetworkPathObserver(),
        revocationMarkerURL: URL? = nil,
        pendingSessionWipesURL: URL? = nil
    ) {
        self.replicaService = replicaService
        self.identityStore = identityStore
        self.pairingProvider = pairingProvider
        self.transport = transport
        self.networkObserver = networkObserver
        self.lastNetworkState = networkObserver.currentState
        self.revocationMarkerURL = revocationMarkerURL
            ?? replicaService.baseDirectoryURL.appendingPathComponent("revocation-cleanup-state.json")
        self.pendingSessionWipesURL = pendingSessionWipesURL
            ?? replicaService.baseDirectoryURL.appendingPathComponent("pending-session-wipes.json")
    }

    deinit {
        eventPollingTask?.cancel()
        offlineGrantTimerTask?.cancel()
        autoReconnectTask?.cancel()
    }

    // MARK: - Production Startup Authorization & Exact Crash-Recovery Cleanup (P0-1, P0-2, P0-5)

    func prepareProductionStartup(nowMs: UInt64? = nil) async -> StartupAuthorizationState {
        let now = nowMs ?? nowMsProvider()
        enforceOfflineGrantInLifecycle = true

        // 1. P0-5: Recover & strictly execute any interrupted full-device revocation cleanup by exact persisted storageKey!
        if let pending = loadRevocationMarker() {
            pendingRevocationCleanup = pending
            let cleaned = await retryPendingRevocationCleanup()
            updateState(.revoked(reason: pending.reason))
            onRevoked?(pending.reason)
            _ = cleaned
            return .deviceRevoked(reason: pending.reason)
        }

        // 2. Load paired identity from Keychain.
        guard let stored = try? identityStore.load() else {
            identity = nil
            activeOwner = nil
            updateState(.unpaired)
            return .needsPairing
        }

        identity = stored
        let owner = ReplicaOwner(identity: stored)
        activeOwner = owner

        // 2b. R5 P0-1: Load persisted per-session pending wipes BEFORE opening or exposing any session!
        // Immediately lock all pending sessions in memory & UI so even an offline cold restart with a
        // valid offline grant can NEVER display stale content from a session whose wipe failed under DiskFull.
        pendingSessionWipes = loadPendingSessionWipes()
        let ownerPendingSessionWipes = pendingSessionWipes(forStorageKey: owner.storageKey)
        for pendingRec in ownerPendingSessionWipes {
            revokedSessions.insert(pendingRec.session)
            if pendingRec.policyGeneration > 0 {
                authoritativePolicyGenerationBySession[pendingRec.session] = max(
                    authoritativePolicyGenerationBySession[pendingRec.session] ?? 0,
                    pendingRec.policyGeneration
                )
                latestAuthoritativePolicyGeneration = max(latestAuthoritativePolicyGeneration, pendingRec.policyGeneration)
            }
            sessionGenerations[pendingRec.session] = (sessionGenerations[pendingRec.session] ?? 0) + 1
            invalidateDiffCache(forSession: pendingRec.session)
            authorizedSessions.removeAll { $0 == pendingRec.session }
            knownLocalSessions.remove(pendingRec.session)
            lastSessionRevokedNotice = (pendingRec.session, pendingRec.reason)
            if activeSession == pendingRec.session {
                viewGeneration &+= 1
            }
            onWillRevokeSession?(pendingRec.session, pendingRec.reason)
        }

        // 3. Open isolated replica for `(account, workspace, homeId, deviceId)`,
        //    retry any persisted single-session wipes BEFORE checking offline grant, then verify grant.
        let startupIdGen = identityGeneration
        replicaService.updateIdentityGeneration(startupIdGen)
        do {
            _ = try await replicaService.openForOwner(owner, identityGeneration: startupIdGen)
            if !ownerPendingSessionWipes.isEmpty {
                await retryPendingSessionWipes(
                    forOwnerStorageKey: owner.storageKey,
                    expectedIdentityGeneration: startupIdGen
                )
            }
            if isReverifyRequiredLocked {
                return .reverifyRequired(
                    owner: owner,
                    reason: reverifyRequiredReason ?? "需要在线复核本地状态，请联网同步后恢复。"
                )
            }
            let grant = try await replicaService.checkOfflineGrant(nowMs: now)
            switch grant {
            case .valid(let expiresAtMs, let policyGen):
                offlineGrantExpiresAtMs = expiresAtMs
                offlineGrantPolicyGeneration = policyGen
                isOfflineGrantLocked = false
                scheduleOfflineGrantExpiryCheck()
                return .authorized(owner: owner, grant: grant)
            case .expired(let expiresAtMs, let policyGen):
                offlineGrantExpiresAtMs = expiresAtMs
                offlineGrantPolicyGeneration = policyGen
                isOfflineGrantLocked = true
                return .offlineGrantExpired(owner: owner, expiresAtMs: expiresAtMs, policyGeneration: policyGen)
            case .missing:
                offlineGrantExpiresAtMs = 0
                offlineGrantPolicyGeneration = 0
                isOfflineGrantLocked = true
                return .offlineGrantExpired(owner: owner, expiresAtMs: 0, policyGeneration: 0)
            }
        } catch {
            let mapped = LiveFfiErrorMapper.map(error)
            if case .deviceRevoked(let msg) = mapped {
                await handleDeviceRevocation(reason: msg)
                return .deviceRevoked(reason: msg)
            }
            if case .reverifyRequired(let msg) = mapped {
                triggerReverifyRequiredLockout(reason: msg)
                return .reverifyRequired(owner: owner, reason: reverifyRequiredReason ?? msg)
            }
            isOfflineGrantLocked = true
            return .offlineGrantExpired(owner: owner, expiresAtMs: 0, policyGeneration: 0)
        }
    }

    func startAfterFirstFrame() {
        guard !hasStarted else { return }
        hasStarted = true

        if let pending = loadRevocationMarker() {
            pendingRevocationCleanup = pending
            updateState(.revoked(reason: pending.reason))
            onRevoked?(pending.reason)
            Task { @MainActor [weak self] in
                await self?.retryPendingRevocationCleanup()
            }
            return
        }

        networkObserver.onChange = { [weak self] nextPath in
            Task { @MainActor [weak self] in
                await self?.handleNetworkPathChange(nextPath)
            }
        }
        networkObserver.start()
        lastNetworkState = networkObserver.currentState

        if let stored = try? identityStore.load() {
            identity = stored
            activeOwner = ReplicaOwner(identity: stored)
            if !lastNetworkState.isReachable {
                updateState(.offline(reason: "无网络连接（飞行模式/断网）"))
                scheduleOfflineGrantExpiryCheck()
            } else {
                Task { @MainActor [weak self] in
                    await self?.connectAndSync(reason: "startup")
                }
            }
        } else {
            identity = nil
            activeOwner = nil
            updateState(.unpaired)
        }
    }

    /// Synchronously appends a transition onto the FIFO lifecycle queue on `@MainActor` so even
    /// back-to-back `didEnterBackground` -> `willEnterForeground` -> `didBecomeActive` calls on the
    /// same RunLoop tick execute strictly in arrival order (Astra P1 #7).
    @discardableResult
    private func enqueueLifecycleTransitionTask(
        _ operation: @escaping @MainActor () async -> Void
    ) -> Task<Void, Never> {
        let prev = lifecycleTransitionTail
        let token = UUID()
        lifecycleTransitionTailToken = token
        let task = Task { @MainActor [weak self] in
            if let prev {
                await prev.value
            }
            await operation()
            if self?.lifecycleTransitionTailToken == token {
                self?.lifecycleTransitionTail = nil
            }
        }
        lifecycleTransitionTail = task
        return task
    }

    /// Serializes ALL background (`didEnterBackground`) and foreground (`willEnterForeground` /
    /// `didBecomeActive`) transitions strictly in arrival order (Astra P1 #7).
    @discardableResult
    func enqueueLifecycleTransition<T>(
        _ operation: @escaping @MainActor () async -> T
    ) async -> T {
        var resultBox: T?
        let task = enqueueLifecycleTransitionTask {
            resultBox = await operation()
        }
        await task.value
        return resultBox!
    }

    /// Awaits all currently queued background/foreground lifecycle transitions (useful in tests).
    func waitForPendingLifecycleTransitions() async {
        while let tail = lifecycleTransitionTail {
            await tail.value
        }
    }

    func handleSceneWillEnterForeground() async {
        await enqueueLifecycleTransition { [weak self] in
            guard let self else { return }
            if self.isQuiescedBacking {
                await self.resumeFromBackgroundQuiesceInternal()
            } else {
                _ = await self.verifyOfflineGrantNow()
            }
        }
    }

    func handleSceneDidBecomeActive() {
        if let pending = pendingRevocationCleanup, pending.isPending {
            Task { @MainActor [weak self] in
                await self?.retryPendingRevocationCleanup()
            }
            return
        }
        // R2 P0-2, R2 P0-4, R5 P0-1, R7 P1-1, R9 P0-1 & Astra P1 #7:
        // Synchronously enqueue behind any in-flight background quiesce / foreground resume transition
        // so rapid background -> foreground -> active transitions NEVER race or leave coordinator/replica stuck quiesced!
        enqueueLifecycleTransitionTask { [weak self] in
            guard let self else { return }
            if self.isQuiescedBacking {
                await self.resumeFromBackgroundQuiesceInternal()
            }
            // Astra P1 #7: If resumeFromQuiesce() failed (e.g. pending drain guard still held),
            // keep coordinator in quiesced state and do NOT start foreground polling/sync until
            // a subsequent foreground/active retry succeeds!
            guard !self.isQuiescedBacking else {
                return
            }
            let fgOwnerKey = self.currentOwnerStorageKey
            let fgIdGen = self.identityGeneration
            if !self.pendingSessionWipes(forStorageKey: fgOwnerKey).isEmpty {
                await self.retryPendingSessionWipes(
                    forOwnerStorageKey: fgOwnerKey,
                    expectedIdentityGeneration: fgIdGen
                )
            }
            guard self.identityGeneration == fgIdGen && self.currentOwnerStorageKey == fgOwnerKey else {
                self.skippedOwnerMismatchWipeCount += 1
                return
            }
            _ = await self.verifyOfflineGrantNow()
            guard self.identityGeneration == fgIdGen && self.currentOwnerStorageKey == fgOwnerKey else {
                return
            }
            guard self.hasStarted, !self.isRevoked, self.identity != nil else { return }
            self.startForegroundEventPolling()
            if self.lastNetworkState.isReachable {
                await self.syncNow(reason: "foreground")
            }
        }
    }

    func stopBackgroundTimersForSuspension() {
        stopForegroundEventPolling()
        stopAutoReconnectLoop()
        stopOfflineGrantTimer()
    }

    /// Serialized background entry with one shared deadline spanning pre-quiesce drain and Rust
    /// `quiesce(deadlineMs:)` (Astra P1 #7).
    func handleSceneDidEnterBackground(
        preQuiesceDrain: (@MainActor () async -> Void)? = nil,
        onComplete: (() -> Void)? = nil
    ) {
        let sharedDeadline = Date().addingTimeInterval(Double(backgroundQuiesceDeadlineMs) / 1000.0)
        stopBackgroundTimersForSuspension()
        enqueueLifecycleTransitionTask { [weak self] in
            defer { onComplete?() }
            guard let self else { return }
            if let preQuiesceDrain {
                await preQuiesceDrain()
            }
            let remainingSec = sharedDeadline.timeIntervalSinceNow
            let remainingMs: UInt64 = remainingSec > 0 ? max(1, UInt64(remainingSec * 1000.0)) : 0
            _ = await self.quiesceForBackgroundInternal(deadlineMs: remainingMs)
        }
    }

    /// Full-resource awaitable quiesce for iOS background suspension (`0xdead10cc` protection, ADR-002 §3.4).
    @discardableResult
    func quiesceForBackground(deadlineMs: UInt64? = nil) async -> QuiesceReportSnapshot? {
        let dl = deadlineMs ?? backgroundQuiesceDeadlineMs
        return await enqueueLifecycleTransition { [weak self] in
            guard let self else { return nil }
            return await self.quiesceForBackgroundInternal(deadlineMs: dl)
        }
    }

    private func quiesceForBackgroundInternal(deadlineMs: UInt64) async -> QuiesceReportSnapshot? {
        let sharedDeadline = Date().addingTimeInterval(Double(deadlineMs) / 1000.0)
        stopBackgroundTimersForSuspension()

        // Let any in-flight security revocation wipe finish committing before quiescing & truncating WAL.
        let inFlightWipes = Array(pendingWipeSerialTails.values)
        for wipeTask in inFlightWipes {
            await wipeTask.value
        }

        let remainingSec = sharedDeadline.timeIntervalSinceNow
        let remainingMs: UInt64 = remainingSec > 0 ? max(1, UInt64(remainingSec * 1000.0)) : 0

        let useTransportQuiesce = isConnectedToTransport || quiescedViaTransport
        do {
            let report: QuiesceReportSnapshot
            if useTransportQuiesce {
                report = try await transport.quiesce(deadlineMs: remainingMs)
                // Ensure local ReplicaService is also quiesced when running under a mock transport.
                if !replicaService.isQuiesced {
                    let rem2 = sharedDeadline.timeIntervalSinceNow
                    let rem2Ms: UInt64 = rem2 > 0 ? max(1, UInt64(rem2 * 1000.0)) : 0
                    _ = try await replicaService.quiesce(deadlineMs: rem2Ms)
                }
            } else {
                report = try await replicaService.quiesce(deadlineMs: remainingMs)
            }
            // Astra Round-3 P1 #4: Preserve `quiescedViaTransport = true` across repeated background
            // callbacks until transport resume actually succeeds or explicit teardown occurs!
            quiescedViaTransport = quiescedViaTransport || useTransportQuiesce
            isQuiescedBacking = true
            isConnectedToTransport = false
            lastQuiesceReport = report
            quiesceCount += 1
            return report
        } catch {
            quiescedViaTransport = quiescedViaTransport || useTransportQuiesce
            isQuiescedBacking = true
            isConnectedToTransport = false
            let fallback = QuiesceReportSnapshot(
                drainedCleanly: false,
                walTruncated: false,
                cancelledTasks: 0,
                elapsedMs: 0,
                reason: LiveFfiErrorMapper.map(error).localizedDescription
            )
            lastQuiesceReport = fallback
            quiesceCount += 1
            return fallback
        }
    }

    /// Re-opens local SQLite replica and re-verifies authorization / offline grant on foreground return (ADR-002 §3.4).
    func resumeFromBackgroundQuiesce() async {
        await enqueueLifecycleTransition { [weak self] in
            await self?.resumeFromBackgroundQuiesceInternal()
        }
    }

    private func resumeFromBackgroundQuiesceInternal() async {
        guard isQuiescedBacking else {
            _ = await verifyOfflineGrantNow()
            return
        }
        let usedTransport = quiescedViaTransport
        do {
            if usedTransport {
                try await transport.resumeFromQuiesce()
                if replicaService.isQuiesced {
                    try await replicaService.resumeFromQuiesce()
                }
            } else {
                try await replicaService.resumeFromQuiesce()
            }
            guard !replicaService.isQuiesced else {
                lastResumeFromQuiesceError = "replica remained quiesced after resume attempt"
                return
            }
            quiescedViaTransport = false
            isQuiescedBacking = false
            lastResumeFromQuiesceError = nil
            resumeFromQuiesceCount += 1
            _ = await verifyOfflineGrantNow()
        } catch {
            let mapped = LiveFfiErrorMapper.map(error, defaultSession: activeSession)
            switch mapped {
            case .invalid, .quiesced:
                // Astra P1 #7: Do NOT clear `quiescedViaTransport` or `isQuiescedBacking` when
                // `resumeFromQuiesce()` fails (e.g. Rust refused reopen because a drain/lock guard
                // is still active). Retain pending quiesced state so subsequent foreground/active
                // callbacks retry `resumeFromQuiesce()` + re-verification cleanly!
                lastResumeFromQuiesceError = mapped.localizedDescription
                return
            case .deviceRevoked(let msg):
                quiescedViaTransport = false
                isQuiescedBacking = false
                lastResumeFromQuiesceError = nil
                resumeFromQuiesceCount += 1
                await handleDeviceRevocation(reason: msg)
            case .reverifyRequired(let msg):
                if replicaService.isQuiesced {
                    try? await replicaService.resumeFromQuiesce()
                }
                guard !replicaService.isQuiesced else {
                    lastResumeFromQuiesceError = mapped.localizedDescription
                    return
                }
                quiescedViaTransport = false
                isQuiescedBacking = false
                lastResumeFromQuiesceError = nil
                resumeFromQuiesceCount += 1
                triggerReverifyRequiredLockout(reason: msg)
            case .offlineGrantExpired(let exp, let gen, _):
                if replicaService.isQuiesced {
                    try? await replicaService.resumeFromQuiesce()
                }
                guard !replicaService.isQuiesced else {
                    lastResumeFromQuiesceError = mapped.localizedDescription
                    return
                }
                quiescedViaTransport = false
                isQuiescedBacking = false
                lastResumeFromQuiesceError = nil
                resumeFromQuiesceCount += 1
                triggerOfflineGrantLockout(
                    expiresAtMs: exp > 0 ? exp : offlineGrantExpiresAtMs,
                    policyGeneration: gen > 0 ? gen : offlineGrantPolicyGeneration
                )
            case .network:
                if replicaService.isQuiesced {
                    do {
                        try await replicaService.resumeFromQuiesce()
                    } catch {
                        lastResumeFromQuiesceError = LiveFfiErrorMapper.map(error, defaultSession: activeSession).localizedDescription
                        return
                    }
                }
                guard !replicaService.isQuiesced else {
                    lastResumeFromQuiesceError = mapped.localizedDescription
                    return
                }
                quiescedViaTransport = false
                isQuiescedBacking = false
                lastResumeFromQuiesceError = nil
                resumeFromQuiesceCount += 1
                _ = await verifyOfflineGrantNow()
            default:
                lastResumeFromQuiesceError = mapped.localizedDescription
                return
            }
        }
    }

    // MARK: - Real-Time Offline Grant Expiry Enforcement (Gate 2 R2 P0-2)

    /// Re-verifies offline grant right now (called by timer, foreground resume, and before local reads/writes).
    /// Gate 2 R3 P1-1: When online and approaching/past expiry, proactively triggers online renewal WITHOUT
    /// interrupting reads/writes; locks ONLY when offline or when online renewal explicitly fails past expiry!
    @discardableResult
    func verifyOfflineGrantNow() async -> Bool {
        guard !isRevoked else { return false }
        if isReverifyRequiredLocked {
            return false
        }
        guard enforceOfflineGrantInLifecycle else { return true }
        let now = nowMsProvider()

        if isOnline {
            if offlineGrantExpiresAtMs > 0 && now + offlineGrantRenewalLeadMs >= offlineGrantExpiresAtMs {
                proactiveGrantRenewalCount += 1
                let renewed = await syncNow(reason: "proactive-grant-renewal")
                if renewed.connected && renewed.outcome == .complete && !isOfflineGrantLocked {
                    return true
                }
                if now >= offlineGrantExpiresAtMs {
                    triggerOfflineGrantLockout(
                        expiresAtMs: offlineGrantExpiresAtMs,
                        policyGeneration: offlineGrantPolicyGeneration
                    )
                    return false
                }
            }
            return !isOfflineGrantLocked
        }

        if offlineGrantExpiresAtMs > 0 && now >= offlineGrantExpiresAtMs {
            triggerOfflineGrantLockout(expiresAtMs: offlineGrantExpiresAtMs, policyGeneration: offlineGrantPolicyGeneration)
            return false
        }
        if let status = try? await replicaService.checkOfflineGrant(nowMs: now) {
            switch status {
            case .valid(let exp, let gen):
                offlineGrantExpiresAtMs = exp
                offlineGrantPolicyGeneration = gen
                return true
            case .expired(let exp, let gen):
                triggerOfflineGrantLockout(expiresAtMs: exp, policyGeneration: gen)
                return false
            case .missing:
                if identity != nil {
                    triggerOfflineGrantLockout(expiresAtMs: 0, policyGeneration: 0)
                    return false
                }
            }
        }
        return !isOfflineGrantLocked
    }

    func triggerOfflineGrantLockout(expiresAtMs: UInt64, policyGeneration: UInt64) {
        offlineGrantExpiresAtMs = expiresAtMs
        offlineGrantPolicyGeneration = policyGeneration
        isOfflineGrantLocked = true
        stopOfflineGrantTimer()
        onOfflineGrantExpired?(expiresAtMs, policyGeneration)
    }

    /// Gate 2 R6 P0-1: Recoverable fail-closed lock for `FfiError.ReverifyRequired` or
    /// `pendingSessionWipes` persistence failure. Pauses local reads/writes until online sync succeeds —
    /// NEVER triggers `handleDeviceRevocation` and NEVER wipes Keychain or local replica!
    func triggerReverifyRequiredLockout(reason: String) {
        guard !isRevoked else { return }
        let finalReason = reason.isEmpty
            ? "需要在线复核本地状态，已暂停本地访问；请联网同步后恢复。"
            : reason
        isReverifyRequiredLocked = true
        reverifyRequiredReason = finalReason
        onReverifyRequired?(finalReason)
    }

    private func scheduleOfflineGrantExpiryCheck() {
        stopOfflineGrantTimer()
        guard enforceOfflineGrantInLifecycle, !isRevoked, offlineGrantExpiresAtMs > 0 else { return }

        offlineGrantTimerTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                guard let self, !self.isRevoked else { break }
                if self.isOfflineGrantLocked { break }
                let now = self.nowMsProvider()

                if self.isOnline {
                    // R3 P1-1: Proactively renew BEFORE/AT 24h expiry while online!
                    if now + self.offlineGrantRenewalLeadMs >= self.offlineGrantExpiresAtMs {
                        self.proactiveGrantRenewalCount += 1
                        let renewed = await self.syncNow(reason: "proactive-grant-renewal")
                        if renewed.connected && renewed.outcome == .complete && self.offlineGrantExpiresAtMs > self.nowMsProvider() {
                            continue
                        }
                        if self.nowMsProvider() >= self.offlineGrantExpiresAtMs {
                            self.triggerOfflineGrantLockout(
                                expiresAtMs: self.offlineGrantExpiresAtMs,
                                policyGeneration: self.offlineGrantPolicyGeneration
                            )
                            break
                        }
                    }
                    let targetRenewAt = self.offlineGrantExpiresAtMs > self.offlineGrantRenewalLeadMs
                        ? (self.offlineGrantExpiresAtMs - self.offlineGrantRenewalLeadMs)
                        : self.offlineGrantExpiresAtMs
                    let remainingMs = targetRenewAt > now ? (targetRenewAt - now) : 50
                    let sleepMs = max(10, min(remainingMs, 30_000))
                    try? await Task.sleep(nanoseconds: sleepMs * 1_000_000)
                } else {
                    if now >= self.offlineGrantExpiresAtMs {
                        self.triggerOfflineGrantLockout(
                            expiresAtMs: self.offlineGrantExpiresAtMs,
                            policyGeneration: self.offlineGrantPolicyGeneration
                        )
                        break
                    }
                    let remainingMs = self.offlineGrantExpiresAtMs > now ? (self.offlineGrantExpiresAtMs - now) : 0
                    let sleepMs = max(10, min(remainingMs, 30_000))
                    try? await Task.sleep(nanoseconds: sleepMs * 1_000_000)
                }
            }
        }
    }

    private func stopOfflineGrantTimer() {
        offlineGrantTimerTask?.cancel()
        offlineGrantTimerTask = nil
    }

    /// Manually configures offline grant deadline & starts the live timer (useful for tests & runtime updates).
    func setOfflineGrantDeadline(expiresAtMs: UInt64, policyGeneration: UInt64) async throws {
        enforceOfflineGrantInLifecycle = true
        try await replicaService.saveOfflineGrant(expiresAtMs: expiresAtMs, policyGeneration: policyGeneration)
        offlineGrantExpiresAtMs = expiresAtMs
        offlineGrantPolicyGeneration = policyGeneration
        let now = nowMsProvider()
        if now >= expiresAtMs && !isOnline {
            triggerOfflineGrantLockout(expiresAtMs: expiresAtMs, policyGeneration: policyGeneration)
        } else {
            isOfflineGrantLocked = false
            scheduleOfflineGrantExpiryCheck()
        }
    }

    @discardableResult
    func manualRefresh() async -> SyncStatusSnapshot {
        await syncNow(reason: "manual-refresh")
    }

    // MARK: - Session Switching & Real Subscription Update (P1-3)

    @discardableResult
    func switchSession(to newSession: String) -> UInt64 {
        activeSession = newSession
        knownLocalSessions.insert(newSession)
        viewGeneration &+= 1
        let gen = viewGeneration

        if isConnectedToTransport && !isRevoked {
            Task { @MainActor [weak self] in
                guard let self else { return }
                do {
                    try await self.transport.setActiveSession(newSession)
                    await self.refreshSessionTasks(for: newSession)
                } catch {
                    await self.handleTransportError(error, contextSession: newSession)
                }
            }
        }
        return gen
    }

    @discardableResult
    func switchSessionAndSubscribe(to newSession: String) async -> UInt64 {
        activeSession = newSession
        knownLocalSessions.insert(newSession)
        viewGeneration &+= 1
        let gen = viewGeneration

        if isConnectedToTransport && !isRevoked {
            do {
                try await transport.setActiveSession(newSession)
                await refreshSessionTasks(for: newSession)
            } catch {
                await handleTransportError(error, contextSession: newSession)
            }
        }
        return gen
    }

    // MARK: - Pairing & Clean Identity Generation Isolation (Gate 2 R2 P0-1)

    /// Freezes UI & invalidates all in-flight work before switching paired identity.
    func applyPairedIdentity(
        _ newIdentity: PairedIdentity,
        openIsolatedReplica: Bool = true
    ) async throws {
        let newOwner = ReplicaOwner(identity: newIdentity)

        // 1. Synchronously freeze UI, advance identityGeneration fence on BOTH coordinator AND ReplicaService,
        //    cancel all old session draft tasks, and clear composer/follow-up/child views FIRST! (R2 P0-1, R8 P0-1)
        identityGeneration &+= 1
        let nextIdGen = identityGeneration
        replicaService.updateIdentityGeneration(nextIdGen)
        viewGeneration &+= 1
        onWillChangeIdentity?()

        stopForegroundEventPolling()
        stopAutoReconnectLoop()
        stopOfflineGrantTimer()
        await transport.disconnect()
        isConnectedToTransport = false
        quiescedViaTransport = false

        diffCache.removeAll()
        pendingApprovals.removeAll()
        authorizedSessions.removeAll()
        sessionAccessAllMode = false
        hasReceivedAuthorizedCatalog = false
        revokedSessions.removeAll()
        sessionTasks.removeAll()
        sessionGenerations.removeAll()
        authoritativePolicyGenerationBySession.removeAll()
        latestAuthoritativePolicyGeneration = 0
        knownLocalSessions = [ReplicaService.defaultSession]
        activeSession = ReplicaService.defaultSession
        isOfflineGrantLocked = false
        isReverifyRequiredLocked = false
        reverifyRequiredReason = nil
        lastPermissionDeniedMessage = nil
        lastTlsUntrustedMessage = nil
        lastSessionRevokedNotice = nil
        lastSessionWipeError = nil
        lastSessionStagingCleanupError = nil
        clearRevocationMarker()
        pendingRevocationCleanup = nil

        await replicaService.closeHandle()

        try identityStore.save(newIdentity)
        identity = newIdentity
        activeOwner = newOwner

        if openIsolatedReplica {
            enforceOfflineGrantInLifecycle = true
            pendingSessionWipes = loadPendingSessionWipes()
            let newOwnerPending = pendingSessionWipes(forStorageKey: newOwner.storageKey)
            for rec in newOwnerPending {
                revokedSessions.insert(rec.session)
                onWillRevokeSession?(rec.session, rec.reason)
            }
            _ = try await replicaService.openForOwner(newOwner, identityGeneration: nextIdGen)
            if !newOwnerPending.isEmpty {
                await retryPendingSessionWipes(
                    forOwnerStorageKey: newOwner.storageKey,
                    expectedIdentityGeneration: nextIdGen
                )
            }
            let nowMs = nowMsProvider()
            let exp = nowMs + ReplicaService.defaultOfflineGrantTtlMs
            try? await replicaService.saveOfflineGrant(expiresAtMs: exp, policyGeneration: 1)
            offlineGrantExpiresAtMs = exp
            offlineGrantPolicyGeneration = 1
            scheduleOfflineGrantExpiryCheck()
        }

        onDidChangeIdentity?(newIdentity, identityGeneration)

        if !lastNetworkState.isReachable {
            updateState(.offline(reason: "已配对，等待网络连接"))
            return
        }
        await connectAndSync(reason: "paired")
    }

    // MARK: - Network Path Transitions & Auto-Reconnect Backoff (Gate 2 R2 P1-5)

    func handleNetworkPathChange(_ nextPath: NetworkPathState) async {
        let previous = lastNetworkState
        lastNetworkState = nextPath

        guard !isRevoked else { return }

        if !nextPath.isReachable {
            stopForegroundEventPolling()
            stopAutoReconnectLoop()
            if isConnectedToTransport {
                await transport.disconnect()
                isConnectedToTransport = false
            }
            if identity != nil {
                updateState(.offline(reason: "无网络连接（飞行模式/断网）"))
                scheduleOfflineGrantExpiryCheck()
            } else {
                updateState(.unpaired)
            }
            return
        }

        let switchedInterface = previous.isReachable && previous.interfaceDescription != nextPath.interfaceDescription
        let recoveredFromOffline = !previous.isReachable && nextPath.isReachable

        if identity == nil {
            if let stored = try? identityStore.load() {
                identity = stored
                activeOwner = ReplicaOwner(identity: stored)
            }
        }
        guard identity != nil else {
            updateState(.unpaired)
            return
        }

        if switchedInterface || recoveredFromOffline {
            if switchedInterface && isConnectedToTransport {
                stopForegroundEventPolling()
                await transport.disconnect()
                isConnectedToTransport = false
            }
            observedReconnectCount += 1
            await connectAndSync(reason: switchedInterface ? "interface-switch(\(nextPath.interfaceDescription))" : "network-recovered")
        }
    }

    /// Background exponential-backoff reconnect loop for when Home restarts/drops while Wi-Fi path stays unchanged (R2 P1-5).
    private func scheduleAutoReconnectLoop() {
        guard autoReconnectTask == nil, !isRevoked, identity != nil, lastNetworkState.isReachable else { return }
        let schedule = reconnectBackoffScheduleMs
        autoReconnectTask = Task { @MainActor [weak self] in
            var attempt = 0
            while !Task.isCancelled {
                guard let self, !self.isRevoked, self.identity != nil, self.lastNetworkState.isReachable else { break }
                if self.isOnline && self.isConnectedToTransport && self.lastStatus.outcome == .complete { break }

                let delayMs = schedule[min(attempt, max(0, schedule.count - 1))]
                try? await Task.sleep(nanoseconds: delayMs * 1_000_000)
                guard !Task.isCancelled, !self.isRevoked, self.lastNetworkState.isReachable else { break }

                attempt += 1
                self.autoReconnectAttemptCount += 1
                if !self.isConnectedToTransport {
                    self.observedReconnectCount += 1
                }

                if self.isConnectedToTransport {
                    do {
                        let status = try await self.transport.reconnectIfNeeded()
                        if status.revoked {
                            await self.handleDeviceRevocation(reason: status.lastError ?? "主机已撤回此设备授权")
                            break
                        }
                        if status.connected && status.outcome == .complete {
                            let ok = await self.finalizeOnlineSyncSuccess(
                                status: status,
                                targetSession: self.activeSession,
                                targetGeneration: self.viewGeneration,
                                catchupMs: 0
                            )
                            if ok { break }
                        } else if status.connected && status.outcome == .incomplete {
                            self.handleIncompleteSync(status: status)
                        }
                    } catch {
                        await self.handleTransportError(error, contextSession: self.activeSession)
                    }
                } else {
                    let status = await self.connectAndSync(reason: "auto-reconnect-attempt-\(attempt)")
                    if status.connected && status.outcome == .complete && self.lastStatus.outcome == .complete {
                        break
                    }
                }
            }
            self?.autoReconnectTask = nil
        }
    }

    private func stopAutoReconnectLoop() {
        autoReconnectTask?.cancel()
        autoReconnectTask = nil
    }

    // MARK: - Connect & Sync

    @discardableResult
    func connectAndSync(reason: String) async -> SyncStatusSnapshot {
        guard !isRevoked else { return lastStatus }
        if identity == nil {
            if let stored = try? identityStore.load() {
                identity = stored
                activeOwner = ReplicaOwner(identity: stored)
            }
        }
        guard let identity else {
            updateState(.unpaired)
            return lastStatus
        }
        guard lastNetworkState.isReachable else {
            updateState(.offline(reason: "无网络连接（飞行模式/断网）"))
            return lastStatus
        }

        if let inFlight = activeSyncTask {
            _ = await inFlight.value
            if isRevoked { return lastStatus }
        }

        let owner = activeOwner ?? ReplicaOwner(identity: identity)
        activeOwner = owner
        let stagingDir = ReplicaService.protectedStagingDirectoryURL(
            for: owner,
            baseDir: replicaService.baseDirectoryURL
        )

        let sp = MetricsTracker.shared.signposter
        let connectInterval = sp.beginInterval("sync_connect")
        let connectStart = CFAbsoluteTimeGetCurrent()

        updateState(.connecting)
        do {
            try await transport.connect(
                replicaService: replicaService,
                identity: identity,
                activeSession: activeSession,
                stagingDir: stagingDir
            )
            isConnectedToTransport = true
            let connectMs = (CFAbsoluteTimeGetCurrent() - connectStart) * 1000.0
            sp.endInterval("sync_connect", connectInterval)
            MetricsTracker.shared.recordSyncConnect(ms: connectMs)
            startForegroundEventPolling()
            return await syncNow(reason: reason)
        } catch {
            sp.endInterval("sync_connect", connectInterval)
            isConnectedToTransport = false
            await handleTransportError(error, contextSession: activeSession)
            return lastStatus
        }
    }

    @discardableResult
    func syncNow(reason: String) async -> SyncStatusSnapshot {
        guard !isRevoked else { return lastStatus }
        if identity == nil {
            if let stored = try? identityStore.load() {
                identity = stored
                activeOwner = ReplicaOwner(identity: stored)
            }
        }
        guard identity != nil else {
            updateState(.unpaired)
            return lastStatus
        }
        guard lastNetworkState.isReachable else {
            updateState(.offline(reason: "无网络连接（飞行模式/断网）"))
            return lastStatus
        }
        if let inFlight = activeSyncTask {
            _ = await inFlight.value
            if isRevoked { return lastStatus }
        }
        if !isConnectedToTransport {
            return await connectAndSync(reason: reason)
        }

        let task = Task<SyncStatusSnapshot, Never> { @MainActor [weak self] in
            guard let self else { return .empty }
            return await self.performSyncOnce(reason: reason)
        }
        activeSyncTask = task
        let result = await task.value
        if activeSyncTask == task {
            activeSyncTask = nil
        }
        return result
    }

    private func performSyncOnce(reason: String) async -> SyncStatusSnapshot {
        let targetSession = activeSession
        let targetGeneration = viewGeneration
        let sp = MetricsTracker.shared.signposter
        let interval = sp.beginInterval("sync_catchup")
        let t0 = CFAbsoluteTimeGetCurrent()

        do {
            let status = try await transport.syncOnce()
            let catchupMs = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
            sp.endInterval("sync_catchup", interval)

            if status.revoked {
                await handleDeviceRevocation(reason: status.lastError ?? "主机已撤回此设备授权")
                return status
            }

            // R3 P1-2: Respect `FfiSyncOutcome` — NEVER treat `.incomplete` or `.failed` as sync-complete!
            if status.connected && status.outcome == .complete {
                _ = await finalizeOnlineSyncSuccess(
                    status: status,
                    targetSession: targetSession,
                    targetGeneration: targetGeneration,
                    catchupMs: catchupMs
                )
            } else if status.connected && status.outcome == .incomplete {
                handleIncompleteSync(status: status)
            } else {
                lastStatus = status
                isConnectedToTransport = false
                updateState(.offline(reason: status.lastError))
                if lastNetworkState.isReachable {
                    scheduleAutoReconnectLoop()
                }
            }
            return lastStatus
        } catch {
            sp.endInterval("sync_catchup", interval)
            await handleTransportError(error, contextSession: targetSession)
            return lastStatus
        }
    }

    private func handleIncompleteSync(status: SyncStatusSnapshot) {
        incompleteSyncRetryCount += 1
        let msg = status.lastError ?? "同步未完成（尚有未确认待发或增量缺口），正在后台自动重试"
        lastStatus = SyncStatusSnapshot(
            connected: status.connected,
            revoked: false,
            outcome: .incomplete,
            lastSyncMs: lastStatus.lastSyncMs,
            homeId: status.homeId.isEmpty ? lastStatus.homeId : status.homeId,
            homeEpoch: status.homeEpoch,
            policyGeneration: status.policyGeneration,
            pendingOutboxCount: status.pendingOutboxCount,
            lastError: msg,
            sessionDirectory: nil
        )
        MetricsTracker.shared.updateSyncStateLabel("同步中(未完成)", lastError: msg)
        onStateChanged?(connectionState, lastStatus)
        if lastNetworkState.isReachable && !isRevoked {
            scheduleAutoReconnectLoop()
        }
    }

    /// Reconciles authoritative `SessionDirectorySnapshot` (R3 P0-1, P0-4) BEFORE renewing offline grant (P0-2).
    /// Returns `true` iff directory verification succeeded and sync completed cleanly.
    @discardableResult
    private func finalizeOnlineSyncSuccess(
        status: SyncStatusSnapshot,
        targetSession: String,
        targetGeneration: UInt64,
        catchupMs: Double
    ) async -> Bool {
        // 1. R3 P0-1: Obtain authoritative `SessionDirectorySnapshot` from same sync turn (or throwing RPC).
        //    If missing/failed, NEVER infer revocation, NEVER wipe, NEVER renew offline grant!
        let directory: SessionDirectorySnapshot
        if let embedded = status.sessionDirectory {
            directory = embedded
        } else {
            do {
                directory = try await transport.authorizedSessionDirectory()
            } catch {
                let mapped = LiveFfiErrorMapper.map(error, defaultSession: targetSession)
                if case .deviceRevoked(let msg) = mapped {
                    await handleDeviceRevocation(reason: msg)
                    return false
                }
                if case .reverifyRequired(let msg) = mapped {
                    triggerReverifyRequiredLockout(reason: msg)
                    return false
                }
                handleIncompleteSync(status: SyncStatusSnapshot(
                    connected: status.connected,
                    revoked: false,
                    outcome: .incomplete,
                    lastSyncMs: status.lastSyncMs,
                    homeId: status.homeId,
                    homeEpoch: status.homeEpoch,
                    policyGeneration: status.policyGeneration,
                    pendingOutboxCount: status.pendingOutboxCount,
                    lastError: "目录查询失败（未清理本地数据，待重试）：\(mapped.localizedDescription)",
                    sessionDirectory: nil
                ))
                return false
            }
        }

        stopAutoReconnectLoop()
        lastStatus = SyncStatusSnapshot(
            connected: status.connected,
            revoked: false,
            outcome: .complete,
            lastSyncMs: status.lastSyncMs,
            homeId: status.homeId,
            homeEpoch: status.homeEpoch,
            policyGeneration: max(status.policyGeneration, directory.policyGeneration),
            pendingOutboxCount: status.pendingOutboxCount,
            lastError: nil,
            sessionDirectory: directory
        )
        let metrics = await transport.currentMetrics()
        lastMetrics = metrics
        MetricsTracker.shared.recordSyncMetrics(
            status: lastStatus,
            metrics: metrics,
            stateLabel: "在线",
            observedReconnects: max(observedReconnectCount, metrics.reconnectCount),
            fallbackCatchupMs: catchupMs
        )
        updateState(.online)

        // 2. R3 P0-1, P0-4 & R4 P1-1: Reconcile session directory & record authoritative policyGeneration!
        let previousAuthorized = Set(authorizedSessions)
        hasReceivedAuthorizedCatalog = true
        sessionAccessAllMode = directory.allSessions
        let dirGen = max(status.policyGeneration, directory.policyGeneration)
        latestAuthoritativePolicyGeneration = max(latestAuthoritativePolicyGeneration, dirGen)

        var reauthorized: [String] = []
        var anyReauthorizationCommitFailed = false
        // Honor explicit Rust-reported revoked & reauthorized sessions first (R3 P0-1, P0-4, R6 P0-2).
        for explicitRevoked in directory.revokedSessions {
            await reconcileRevokedSession(
                session: explicitRevoked,
                policyGeneration: dirGen,
                reason: "主机同步目录已撤销该会话授权",
                switchToFallback: false
            )
        }
        for explicitReauth in directory.reauthorizedSessions {
            let committed = await completeReauthorizationAfterRustCommit(
                session: explicitReauth,
                atPolicyGeneration: dirGen
            )
            if committed {
                revokedSessions.remove(explicitReauth)
                reauthorized.append(explicitReauth)
                sessionGenerations[explicitReauth] = (sessionGenerations[explicitReauth] ?? 0) + 1
                authoritativePolicyGenerationBySession[explicitReauth] = max(authoritativePolicyGenerationBySession[explicitReauth] ?? 0, dirGen)
            } else {
                anyReauthorizationCommitFailed = true
            }
        }

        if directory.allSessions {
            // `All` mode: NEVER delete local sessions that Home hasn't created yet!
            for prevRevoked in Array(revokedSessions) {
                let committed = await completeReauthorizationAfterRustCommit(
                    session: prevRevoked,
                    atPolicyGeneration: dirGen
                )
                guard committed else {
                    anyReauthorizationCommitFailed = true
                    continue
                }
                revokedSessions.remove(prevRevoked)
                if !reauthorized.contains(prevRevoked) {
                    reauthorized.append(prevRevoked)
                }
                sessionGenerations[prevRevoked] = (sessionGenerations[prevRevoked] ?? 0) + 1
            }
            knownLocalSessions.formUnion(directory.sessions.filter { !isSessionRevoked($0) })
            authorizedSessions = Array(Set(directory.sessions).union(knownLocalSessions).filter { !isSessionRevoked($0) }).sorted()
            for s in authorizedSessions {
                authoritativePolicyGenerationBySession[s] = max(authoritativePolicyGenerationBySession[s] ?? 0, dirGen)
            }
            onAuthorizedSessionsUpdated?(authorizedSessions)
        } else {
            // `Only` mode: strictly revoke ONLY sessions excluded from authoritative allow-list.
            let allowedSet = Set(directory.sessions)
            let previouslyKnown = knownLocalSessions.union(previousAuthorized)
            let revokedWhileOffline = previouslyKnown.subtracting(allowedSet).subtracting(Set(directory.revokedSessions))

            for revokedSession in revokedWhileOffline {
                await reconcileRevokedSession(
                    session: revokedSession,
                    policyGeneration: dirGen,
                    reason: "离线期间该会话授权已收回",
                    switchToFallback: false
                )
            }

            // Detect sessions re-authorized (same-name OR newly granted after revocation)!
            // R6 P0-2: Only clear `pendingSessionWipes` & unlock AFTER Rust confirms prior-gen cleanup committed!
            var effectiveAllowed: [String] = []
            for allowed in directory.sessions {
                if hasPendingSessionWipe(for: allowed, storageKey: currentOwnerStorageKey) || revokedSessions.contains(allowed) {
                    let committed = await completeReauthorizationAfterRustCommit(
                        session: allowed,
                        atPolicyGeneration: dirGen
                    )
                    guard committed else {
                        anyReauthorizationCommitFailed = true
                        continue
                    }
                }
                effectiveAllowed.append(allowed)
                authoritativePolicyGenerationBySession[allowed] = max(authoritativePolicyGenerationBySession[allowed] ?? 0, dirGen)
                if revokedSessions.remove(allowed) != nil || !previousAuthorized.contains(allowed) {
                    if !reauthorized.contains(allowed) {
                        reauthorized.append(allowed)
                    }
                    sessionGenerations[allowed] = (sessionGenerations[allowed] ?? 0) + 1
                }
            }

            authorizedSessions = effectiveAllowed
            let effectiveAllowedSet = Set(effectiveAllowed)
            knownLocalSessions = knownLocalSessions.intersection(effectiveAllowedSet).union(effectiveAllowedSet)
            onAuthorizedSessionsUpdated?(effectiveAllowed)
        }

        // Synchronize active session, viewGeneration, and edit guards with UI (R3 P0-4)!
        if hasNoAuthorizedSessions {
            onNoAuthorizedSessions?()
        } else if (!directory.allows(activeSession) || isSessionRevoked(activeSession)),
                  let first = authorizedSessions.first(where: { !isSessionRevoked($0) }) {
            // Active session was revoked -> switch to newly authorized session (e.g., main -> B).
            let newGen = await switchSessionAndSubscribe(to: first)
            onActiveSessionSynchronized?(first, newGen, reauthorized)
        } else if reauthorized.contains(activeSession) {
            // Same-name re-authorization (e.g., main -> revoked -> main): bump viewGeneration, re-subscribe & unlock UI!
            let newGen = await switchSessionAndSubscribe(to: activeSession)
            onActiveSessionSynchronized?(activeSession, newGen, reauthorized)
        } else if !reauthorized.isEmpty {
            onActiveSessionSynchronized?(activeSession, viewGeneration, reauthorized)
        }

        // 3. Renew offline grant & unlock ONLY after complete sync + directory verification + Rust cleanup commit succeeded!
        if !anyReauthorizationCommitFailed && !isRevoked {
            let nowMs = nowMsProvider()
            let newExpiresAtMs = nowMs + ReplicaService.defaultOfflineGrantTtlMs
            let policyGen = max(1, lastStatus.policyGeneration)
            try? await replicaService.saveOfflineGrant(expiresAtMs: newExpiresAtMs, policyGeneration: policyGen)
            offlineGrantExpiresAtMs = newExpiresAtMs
            offlineGrantPolicyGeneration = policyGen
            if isOfflineGrantLocked {
                isOfflineGrantLocked = false
                onOfflineGrantUnlocked?()
            }
            if isReverifyRequiredLocked {
                isReverifyRequiredLocked = false
                reverifyRequiredReason = nil
                onReverifyUnlocked?()
            }
            scheduleOfflineGrantExpiryCheck()
        }

        // 4. Refresh formal confirmed tasks & approvals, then drain queued control/data events.
        if !hasNoAuthorizedSessions {
            await refreshSessionTasks(for: activeSession)
        }
        if let approvals = try? await transport.listApprovals() {
            pendingApprovals = approvals
            onApprovalsUpdated?(approvals)
        }
        await pollEventsNow()

        if !isRevoked && !hasNoAuthorizedSessions {
            let reloadGen = (activeSession == targetSession) ? targetGeneration : viewGeneration
            onDataSynced?(activeSession, reloadGen)
        }
        return true
    }

    // MARK: - Foreground Real-Time Event Polling (P0-4, P1-3, R2 P1-5)

    func startForegroundEventPolling() {
        guard eventPollingTask == nil, !isRevoked else { return }
        let intervalNs = foregroundEventPollIntervalNs
        eventPollingTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: intervalNs)
                guard !Task.isCancelled, let self else { break }
                if self.isRevoked { break }
                if self.isConnectedToTransport && self.lastNetworkState.isReachable {
                    await self.pollEventsNow()
                }
            }
        }
    }

    func stopForegroundEventPolling() {
        eventPollingTask?.cancel()
        eventPollingTask = nil
    }

    func pollEventsNow(maxEvents: UInt32 = 32) async {
        guard !isRevoked, isConnectedToTransport else { return }
        do {
            let events = try await transport.pollEvents(maxEvents: maxEvents)
            guard !events.isEmpty else { return }

            // Priority 1 (R3 P0-2): DeviceRevoked ALWAYS preempts the entire batch immediately.
            for event in events {
                if case .deviceRevoked(let reason) = event {
                    await handleDeviceRevocation(reason: reason)
                    return
                }
            }

            // Priority 2 (R3 P0-2): Process ALL SessionRevoked events in this batch BEFORE handling `.disconnected`!
            // NEVER early-return on `.disconnected` and drop a sibling revocation in the same batch!
            let disconnectedReason: String? = events.compactMap {
                if case .disconnected(let r) = $0 { return r }
                return nil
            }.first

            for event in events {
                if case .sessionRevoked(let session, let eventPolicyGen, let reason) = event {
                    // R4 P1-1: Drop stale sessionRevoked events whose policyGeneration predates
                    // an already-applied authoritative re-authorization directory for this session!
                    let knownGen = max(
                        authoritativePolicyGenerationBySession[session] ?? 0,
                        latestAuthoritativePolicyGeneration
                    )
                    if eventPolicyGen > 0 && eventPolicyGen < knownGen {
                        ignoredStaleSessionRevocationCount += 1
                        continue
                    }
                    await reconcileRevokedSession(
                        session: session,
                        policyGeneration: eventPolicyGen,
                        reason: reason,
                        switchToFallback: true,
                        allowNetworkDirectoryLookup: disconnectedReason == nil
                    )
                }
            }

            // Priority 3: Now handle Disconnected control event & start automatic backoff reconnect.
            if let reason = disconnectedReason {
                isConnectedToTransport = false
                updateState(.offline(reason: reason.isEmpty ? "主机连接已断开，正在自动重连" : reason))
                if lastNetworkState.isReachable {
                    scheduleAutoReconnectLoop()
                }
                return
            }

            // Priority 4: Incremental blocks, approvals, outbox & confirmed tasks (R2 P1-3: BlocksChanged refreshes tasks too!).
            var sessionsToReload = Set<String>()
            var shouldRefreshApprovals = false
            var sessionsForTasks = Set<String>()

            for event in events {
                switch event {
                case .blocksChanged(let session, _, let generation):
                    let prevGen = sessionGenerations[session] ?? 0
                    if generation > prevGen {
                        sessionGenerations[session] = generation
                        invalidateDiffCache(forSession: session, olderThanGeneration: generation)
                    }
                    sessionsToReload.insert(session)
                    sessionsForTasks.insert(session)
                case .approvalsUpdated:
                    shouldRefreshApprovals = true
                case .outboxUpdated(let session):
                    sessionsToReload.insert(session)
                    sessionsForTasks.insert(session)
                case .deviceRevoked, .sessionRevoked, .disconnected:
                    break
                }
            }

            if shouldRefreshApprovals, let list = try? await transport.listApprovals() {
                pendingApprovals = list
                onApprovalsUpdated?(list)
            }
            for s in sessionsForTasks {
                await refreshSessionTasks(for: s)
            }
            if sessionsToReload.contains(activeSession) && !hasNoAuthorizedSessions {
                onDataSynced?(activeSession, viewGeneration)
            }
        } catch {
            await handleTransportError(error, contextSession: activeSession)
        }
    }

    // MARK: - Formal Confirmed Task Queries & Cancel (Gate 2 R2 P1-3)

    func refreshSessionTasks(for session: String) async {
        guard !isRevoked, isConnectedToTransport else { return }
        if let tasks = try? await transport.listSessionTasks(session: session) {
            sessionTasks[session] = tasks
            onSessionTasksUpdated?(session, tasks)
        }
    }

    func tasksForActiveSession() -> [SessionTaskRef] {
        sessionTasks[activeSession] ?? []
    }

    /// Cancels a confirmed formal task (including Desktop-created tasks!) via `cancelTask(taskId:expectedRev:cancelCommandId:)`
    /// and immediately wakes `syncNow()` + refreshes formal task state when online (Gate 2 R2 P1-3).
    func cancelConfirmedTask(_ task: SessionTaskRef) async throws -> FfiCancelOutcome {
        guard !isRevoked else {
            throw SyncTransportError.deviceRevoked(message: "设备已撤权，禁止取消任务")
        }
        let valid = await verifyOfflineGrantNow()
        guard valid else {
            throw SyncTransportError.offlineGrantExpired(expiresAtMs: offlineGrantExpiresAtMs, policyGeneration: offlineGrantPolicyGeneration)
        }
        let res = try await replicaService.cancelTask(
            taskId: task.taskId,
            expectedRev: task.rev,
            submitCommandIdFallback: task.submitCommandId,
            cancelCommandId: ReplicaService.makeCommandId(prefix: "ios-cancel")
        )
        if res.outcome == .queued && isOnline {
            _ = await syncNow(reason: "after-cancel-confirmed-task")
            await refreshSessionTasks(for: activeSession)
        }
        return res.outcome
    }

    // MARK: - Approvals (Strictly Online-Only + PermissionDenied Isolation)

    func refreshApprovals() async throws -> [ApprovalItem] {
        guard !isRevoked else {
            throw SyncTransportError.deviceRevoked(message: "设备已撤权，禁止审批操作")
        }
        guard isOnline, isConnectedToTransport else {
            throw SyncTransportError.onlineOnly
        }
        do {
            let list = try await transport.listApprovals()
            pendingApprovals = list
            onApprovalsUpdated?(list)
            return list
        } catch {
            let mapped = LiveFfiErrorMapper.map(error, defaultSession: activeSession)
            await handleTransportError(mapped, contextSession: activeSession, preserveConnectionOnDenied: true)
            throw mapped
        }
    }

    /// Strictly online-only authoritative approval refresh directly from Home (Astra P0 #3).
    /// NEVER falls back to local cache on network failure.
    func refreshApprovalsOnlineOnly() async throws -> [ApprovalItem] {
        guard !isRevoked else {
            throw SyncTransportError.deviceRevoked(message: "设备已撤权，禁止审批操作")
        }
        guard isOnline, isConnectedToTransport else {
            throw SyncTransportError.onlineOnly
        }
        do {
            let list = try await transport.fetchApprovalsOnlineOnly()
            pendingApprovals = list
            onApprovalsUpdated?(list)
            return list
        } catch {
            let mapped = LiveFfiErrorMapper.map(error, defaultSession: activeSession)
            await handleTransportError(mapped, contextSession: activeSession, preserveConnectionOnDenied: true)
            throw mapped
        }
    }

    func decideApproval(_ approval: ApprovalItem, verdict: ApprovalVerdict) async throws -> ApprovalItem {
        guard !isRevoked else {
            throw SyncTransportError.deviceRevoked(message: "设备已撤权，禁止审批操作")
        }
        // Astra Round-3 P0 #1: Fail closed on missing/blank bound `session_id` for BOTH approve & deny
        // directly in SyncCoordinator BEFORE invoking transport submission!
        guard let boundSessionId = approval.boundSessionId else {
            throw SyncTransportError.invalid(
                message: "审批记录缺失绑定的 session_id，拒绝提交 Decide（禁止使用当前会话兜底）。"
            )
        }
        guard isOnline, isConnectedToTransport else {
            throw SyncTransportError.onlineOnly
        }
        do {
            let updated = try await transport.decideApproval(approval: approval, verdict: verdict)
            if let idx = pendingApprovals.firstIndex(where: { $0.approvalId == updated.approvalId }) {
                pendingApprovals[idx] = updated
            } else {
                pendingApprovals.append(updated)
            }
            onApprovalsUpdated?(pendingApprovals)
            return updated
        } catch {
            let mapped = LiveFfiErrorMapper.map(error, defaultSession: boundSessionId)
            switch mapped {
            case .deviceRevoked(let msg):
                await handleDeviceRevocation(reason: msg)
                throw mapped
            case .permissionDenied(let msg):
                lastPermissionDeniedMessage = msg
                onPermissionDenied?(msg)
                throw mapped
            case .sessionLocked(let session, let msg):
                await handleSessionRevocation(session: session, reason: msg)
                throw mapped
            case .tlsUntrusted(let msg):
                await handleTlsUntrusted(message: msg)
                throw mapped
            case .reverifyRequired(let msg):
                triggerReverifyRequiredLockout(reason: msg)
                throw mapped
            case .versionConflict:
                if let refreshed = try? await transport.listApprovals() {
                    pendingApprovals = refreshed
                    onApprovalsUpdated?(refreshed)
                }
                throw mapped
            default:
                throw mapped
            }
        }
    }

    // MARK: - On-Demand Diff Loading with (sha256, session, generation) Fencing (P0-5)

    func currentGeneration(for session: String) -> UInt64 {
        sessionGenerations[session] ?? lastStatus.policyGeneration
    }

    func cacheDiff(objectSha256: String, session: String, generation: UInt64? = nil, content: String) {
        let gen = generation ?? currentGeneration(for: session)
        let key = DiffCacheKey(sha256: objectSha256, session: session, generation: gen)
        diffCache[key] = content
    }

    func invalidateDiffCache(forSession session: String, olderThanGeneration minGen: UInt64? = nil) {
        diffCache = diffCache.filter { key, _ in
            guard key.session == session else { return true }
            if let minGen {
                return key.generation >= minGen
            }
            return false
        }
    }

    /// Fetches a SHA-256 verified full object (Diff or Test Log) from Rust cache or Home,
    /// NEVER substituting an unverified preview snippet (Astra P0 #2).
    func fetchVerifiedObject(
        objectSha256: String,
        session: String? = nil,
        expectedGeneration: UInt64? = nil
    ) async -> DiffFetchState {
        await fetchDiff(
            objectSha256: objectSha256,
            cachedText: nil,
            session: session,
            expectedGeneration: expectedGeneration
        )
    }

    func fetchDiff(
        objectSha256: String,
        cachedText: String? = nil,
        session: String? = nil,
        expectedGeneration: UInt64? = nil
    ) async -> DiffFetchState {
        if isRevoked {
            return .failed(message: "设备已撤权，无法查看内容")
        }
        if isReverifyRequiredLocked {
            return .failed(message: "需要在线复核：\(reverifyRequiredReason ?? "请联网同步后查看")")
        }
        let grantValid = await verifyOfflineGrantNow()
        if !grantValid {
            return .failed(message: "本机离线授权已过期，请联网重连后查看")
        }
        let targetSession = session ?? activeSession
        if isSessionRevoked(targetSession) {
            return .failed(message: "会话 \(targetSession) 授权已撤销并锁定，无法查看内容")
        }
        let targetGen = expectedGeneration ?? currentGeneration(for: targetSession)
        let cacheKey = DiffCacheKey(sha256: objectSha256, session: targetSession, generation: targetGen)

        if let mem = diffCache[cacheKey], !mem.isEmpty {
            return .loaded(content: mem, fromCache: true)
        }

        if let localCached = try? await replicaService.fetchCachedObjectDiff(
            objectSha256: objectSha256,
            session: targetSession
        ), !localCached.isEmpty {
            if currentGeneration(for: targetSession) == targetGen {
                diffCache[cacheKey] = localCached
                return .loaded(content: localCached, fromCache: true)
            }
        }

        // Astra P0 #2: NEVER cache an unverified preview snippet under `diffCache[cacheKey]`!
        // Only return `cachedText` directly when no verified remote object fetch is requested (e.g. inline timeline block).
        if let cachedText, !cachedText.isEmpty {
            let liveGen = currentGeneration(for: targetSession)
            if expectedGeneration == nil || expectedGeneration == liveGen {
                return .loaded(content: cachedText, fromCache: true)
            }
        }

        guard isOnline, isConnectedToTransport else {
            return .notCachedOffline(objectSha256: objectSha256)
        }

        do {
            let content = try await transport.fetchObjectDiff(
                objectSha256: objectSha256,
                session: targetSession
            )
            if !isRevoked && currentGeneration(for: targetSession) == targetGen {
                diffCache[cacheKey] = content
            }
            return .loaded(content: content, fromCache: false)
        } catch {
            let mapped = LiveFfiErrorMapper.map(error, defaultSession: targetSession)
            switch mapped {
            case .notCachedOffline, .network:
                return .notCachedOffline(objectSha256: objectSha256)
            case .offlineGrantExpired(let exp, let gen, _):
                triggerOfflineGrantLockout(expiresAtMs: exp, policyGeneration: gen)
                return .failed(message: mapped.localizedDescription)
            case .reverifyRequired(let msg):
                triggerReverifyRequiredLockout(reason: msg)
                return .failed(message: mapped.localizedDescription)
            case .deviceRevoked(let msg):
                await handleDeviceRevocation(reason: msg)
                return .failed(message: mapped.localizedDescription)
            case .sessionLocked(let lockedSession, let msg):
                await handleSessionRevocation(session: lockedSession, reason: msg)
                return .failed(message: mapped.localizedDescription)
            case .permissionDenied(let msg):
                lastPermissionDeniedMessage = msg
                onPermissionDenied?(msg)
                return .failed(message: mapped.localizedDescription)
            default:
                return .failed(message: mapped.localizedDescription)
            }
        }
    }

    // MARK: - Error Classification Handlers (P0-3, P0-4, P0-5, P1-5)

    private func handleTransportError(
        _ error: Error,
        contextSession: String,
        preserveConnectionOnDenied: Bool = false
    ) async {
        let mapped = LiveFfiErrorMapper.map(error, defaultSession: contextSession)
        switch mapped {
        case .deviceRevoked(let msg):
            await handleDeviceRevocation(reason: msg)
        case .permissionDenied(let msg):
            lastPermissionDeniedMessage = msg
            onPermissionDenied?(msg)
        case .sessionLocked(let session, let msg):
            await handleSessionRevocation(session: session, reason: msg)
        case .tlsUntrusted(let msg):
            await handleTlsUntrusted(message: msg)
        case .offlineGrantExpired(let exp, let gen, _):
            triggerOfflineGrantLockout(expiresAtMs: exp, policyGeneration: gen)
        case .reverifyRequired(let msg):
            triggerReverifyRequiredLockout(reason: msg)
        default:
            if !preserveConnectionOnDenied {
                isConnectedToTransport = false
                let fallbackStatus = SyncStatusSnapshot(
                    connected: false,
                    revoked: false,
                    lastSyncMs: lastStatus.lastSyncMs,
                    homeId: lastStatus.homeId,
                    homeEpoch: lastStatus.homeEpoch,
                    policyGeneration: lastStatus.policyGeneration,
                    pendingOutboxCount: lastStatus.pendingOutboxCount,
                    lastError: mapped.localizedDescription
                )
                lastStatus = fallbackStatus
                updateState(.offline(reason: mapped.localizedDescription))
                // R2 P1-5: If Wi-Fi/cellular is still reachable (e.g., Home daemon restarted), start backoff reconnect!
                if lastNetworkState.isReachable && identity != nil && !isRevoked {
                    scheduleAutoReconnectLoop()
                }
            }
        }
    }

    private func handleTlsUntrusted(message: String) async {
        stopForegroundEventPolling()
        stopAutoReconnectLoop()
        await transport.disconnect()
        isConnectedToTransport = false
        lastTlsUntrustedMessage = message
        updateState(.offline(reason: "TLS 证书不受信任：\(message)"))
        onTlsUntrusted?(message)
    }

    /// Targeted single-session revocation (Gate 2 R2 P0-4):
    /// 1. Synchronously notifies UI (`onWillRevokeSession`) FIRST to clear foreground input/views & block write-back!
    /// 2. Purges diff cache, tasks, SQLite session projection, AND session staging/partial `.part` files (with retry on failure!).
    /// 3. Switches cleanly to remaining authorized session (or explicit empty state) without touching Keychain or other sessions.
    func handleSessionRevocation(session: String, policyGeneration: UInt64 = 0, reason: String) async {
        let knownGen = max(
            authoritativePolicyGenerationBySession[session] ?? 0,
            latestAuthoritativePolicyGeneration
        )
        if policyGeneration > 0 && policyGeneration < knownGen {
            ignoredStaleSessionRevocationCount += 1
            return
        }
        await reconcileRevokedSession(
            session: session,
            policyGeneration: policyGeneration,
            reason: reason,
            switchToFallback: true,
            allowNetworkDirectoryLookup: true
        )
    }

    private func reconcileRevokedSession(
        session: String,
        policyGeneration: UInt64 = 0,
        reason: String,
        switchToFallback: Bool,
        allowNetworkDirectoryLookup: Bool = true
    ) async {
        guard !isRevoked else { return }
        if policyGeneration > 0 {
            authoritativePolicyGenerationBySession[session] = max(
                authoritativePolicyGenerationBySession[session] ?? 0,
                policyGeneration
            )
            latestAuthoritativePolicyGeneration = max(latestAuthoritativePolicyGeneration, policyGeneration)
        }
        let finalReason = reason.isEmpty ? "会话 \(session) 授权已撤销" : reason
        lastSessionRevokedNotice = (session, finalReason)
        revokedSessions.insert(session)

        // STEP 0 (Gate 2 R5 P0-1, R8 P0-1): Persist pending single-session wipe record indexed by
        // `(ownerStorageKey, session, policyGeneration)` BEFORE attempting SQLite wipe so a DiskFull
        // failure or crash before DB commit ALWAYS keeps the session locked & retried on offline cold start!
        let storageKey = currentOwnerStorageKey
        let capturedIdGen = identityGeneration
        upsertPendingSessionWipe(
            ownerStorageKey: storageKey,
            session: session,
            policyGeneration: policyGeneration,
            reason: finalReason
        )

        // STEP 1 (R2 P0-4 / R3 P0-2): Synchronously bump viewGeneration & clear foreground UI/input/Diff/Approvals FIRST!
        if activeSession == session {
            viewGeneration &+= 1
        }
        onWillRevokeSession?(session, finalReason)

        sessionGenerations[session] = (sessionGenerations[session] ?? 0) + 1
        invalidateDiffCache(forSession: session)
        sessionTasks.removeValue(forKey: session)
        authorizedSessions.removeAll { $0 == session }
        knownLocalSessions.remove(session)

        // STEP 2 (Gate 2 R5 P0-1, R7 P0-3/P1-1, R8 P0-1): Wipe ONLY this single session in SQLite using its exact
        // `(ownerStorageKey, session, policyGeneration)` key + identityGeneration fence — NEVER swallow errors!
        let wipeKey = PendingSessionWipeKey(
            ownerStorageKey: storageKey,
            session: session,
            policyGeneration: policyGeneration
        )
        await executePendingSessionWipe(forKey: wipeKey, expectedIdentityGeneration: capturedIdGen)

        guard identityGeneration == capturedIdGen && currentOwnerStorageKey == storageKey else {
            return
        }

        if switchToFallback {
            let fallback: String?
            if activeSession == session {
                if allowNetworkDirectoryLookup, let dir = try? await transport.authorizedSessionDirectory() {
                    hasReceivedAuthorizedCatalog = true
                    sessionAccessAllMode = dir.allSessions
                    authorizedSessions = dir.sessions.filter { $0 != session && !isSessionRevoked($0) }
                }
                fallback = authorizedSessions.first { !isSessionRevoked($0) }
                if let fallback {
                    _ = await switchSessionAndSubscribe(to: fallback)
                } else {
                    onNoAuthorizedSessions?()
                }
            } else {
                fallback = activeSession
            }
            onAuthorizedSessionsUpdated?(authorizedSessions)
            onSessionRevoked?(session, fallback, finalReason)
        }
    }

    // MARK: - Persisted Per-Session Wipe Recovery (Gate 2 R5 P0-1, R7 P0-3 & P1-1)

    /// Serializes operations for a specific `(ownerStorageKey, session, policyGeneration)` composite key
    /// so concurrent retries and re-authorizations never race or corrupt array state across `await`.
    private func runSerializedForPendingWipeKey<T>(
        _ key: PendingSessionWipeKey,
        operation: @escaping @MainActor () async -> T
    ) async -> T {
        let prevTail = pendingWipeSerialTails[key]
        var resultBox: T?
        let task = Task { @MainActor in
            if let prevTail {
                await prevTail.value
            }
            resultBox = await operation()
        }
        pendingWipeSerialTails[key] = task
        await task.value
        if pendingWipeSerialTails[key] == task {
            pendingWipeSerialTails.removeValue(forKey: key)
        }
        return resultBox!
    }

    private func findPendingWipeIndex(for key: PendingSessionWipeKey) -> Int? {
        pendingSessionWipes.firstIndex { $0.key == key }
    }

    /// Returns true iff an authoritative directory at `policyGeneration` is strictly newer than any
    /// still-pending revocation wipe for `(currentOwnerStorageKey, session)`.
    private func canReauthorizeSession(_ session: String, atPolicyGeneration dirGen: UInt64) -> Bool {
        let key = currentOwnerStorageKey
        let matching = pendingSessionWipes.filter {
            $0.ownerStorageKey == key && $0.session == session && $0.isPending
        }
        guard !matching.isEmpty else { return true }
        return matching.allSatisfy { dirGen > $0.policyGeneration }
    }

    /// Gate 2 R6 P0-2 & R7 P1-1: Before clearing an uncommitted `PendingSessionWipeRecord` on re-authorization,
    /// wait for Rust to confirm its single-transaction "clean prior generation then unlock" succeeded
    /// (AND clean any pending session staging `.part` files).
    /// NEVER caches array indices across `await`; every post-`await` mutation re-looks-up by exact composite key!
    private func completeReauthorizationAfterRustCommit(
        session: String,
        atPolicyGeneration dirGen: UInt64
    ) async -> Bool {
        let ownerKey = currentOwnerStorageKey
        let capturedIdGen = identityGeneration
        guard canReauthorizeSession(session, atPolicyGeneration: dirGen) else {
            await executePendingSessionWipe(
                ownerStorageKey: ownerKey,
                session: session,
                expectedIdentityGeneration: capturedIdGen
            )
            return false
        }
        let targetKeys = pendingSessionWipes
            .filter { $0.ownerStorageKey == ownerKey && $0.session == session && $0.isPending && $0.policyGeneration < dirGen }
            .map(\.key)
        guard !targetKeys.isEmpty else {
            return true
        }

        // 1. Wait for Rust/transport confirmation that atomic prior-gen wipe + unlock actually committed!
        do {
            try await transport.confirmReauthorizationCommitted(session: session, policyGeneration: dirGen)
        } catch {
            guard identityGeneration == capturedIdGen && currentOwnerStorageKey == ownerKey else {
                skippedOwnerMismatchWipeCount += 1
                return false
            }
            let mapped = LiveFfiErrorMapper.map(error, defaultSession: session)
            lastSessionWipeError = "会话 \(session) 重授旧代清理尚未提交：\(mapped.localizedDescription)"
            switch mapped {
            case .deviceRevoked(let msg):
                await handleDeviceRevocation(reason: msg)
            case .reverifyRequired(let msg):
                triggerReverifyRequiredLockout(reason: msg)
            default:
                break
            }
            return false
        }

        guard identityGeneration == capturedIdGen && currentOwnerStorageKey == ownerKey else {
            skippedOwnerMismatchWipeCount += 1
            return false
        }

        // 2. For each composite key, serialize staging cleanup + removal WITHOUT reusing any pre-`await` index!
        for wipeKey in targetKeys {
            guard identityGeneration == capturedIdGen && currentOwnerStorageKey == ownerKey else {
                skippedOwnerMismatchWipeCount += 1
                return false
            }
            let cleared = await runSerializedForPendingWipeKey(wipeKey) { () async -> Bool in
                guard self.identityGeneration == capturedIdGen && self.currentOwnerStorageKey == ownerKey else {
                    self.skippedOwnerMismatchWipeCount += 1
                    return false
                }
                guard let current = self.pendingSessionWipes.first(where: { $0.key == wipeKey }) else {
                    // Already removed cleanly by a concurrent retry/cleanup pass.
                    return true
                }
                if current.stagingCleanupPending {
                    do {
                        let cleaned = try await self.replicaService.cleanupSessionStagingFiles(
                            session: session,
                            expectedOwnerStorageKey: ownerKey,
                            expectedIdentityGeneration: capturedIdGen
                        )
                        guard cleaned && self.identityGeneration == capturedIdGen && self.currentOwnerStorageKey == ownerKey else {
                            self.skippedOwnerMismatchWipeCount += 1
                            return false
                        }
                        // Re-lookup strictly by composite key AFTER `await` (NEVER reuse a cached index!).
                        if let liveIdx = self.findPendingWipeIndex(for: wipeKey) {
                            self.pendingSessionWipes[liveIdx].stagingCleanupPending = false
                        }
                    } catch {
                        guard self.identityGeneration == capturedIdGen && self.currentOwnerStorageKey == ownerKey else {
                            self.skippedOwnerMismatchWipeCount += 1
                            return false
                        }
                        self.lastSessionStagingCleanupError = error.localizedDescription
                        self.lastSessionWipeError = "会话 \(session) 重授前暂存清理失败：\(error.localizedDescription)"
                        self.savePendingSessionWipes()
                        return false
                    }
                }
                guard self.identityGeneration == capturedIdGen && self.currentOwnerStorageKey == ownerKey else {
                    self.skippedOwnerMismatchWipeCount += 1
                    return false
                }
                // Re-lookup strictly by composite key AFTER `await` and remove only this committed entry!
                if let liveIdx = self.findPendingWipeIndex(for: wipeKey) {
                    self.pendingSessionWipes.remove(at: liveIdx)
                    self.savePendingSessionWipes()
                }
                return true
            }
            if !cleared {
                return false
            }
        }

        lastSessionWipeError = nil
        return true
    }

    private func upsertPendingSessionWipe(
        ownerStorageKey: String,
        session: String,
        policyGeneration: UInt64,
        reason: String
    ) {
        let targetKey = PendingSessionWipeKey(
            ownerStorageKey: ownerStorageKey,
            session: session,
            policyGeneration: policyGeneration
        )
        // Drop strictly older lower-generation entries for the same `(ownerStorageKey, session)`
        // so each `(ownerStorageKey, session, policyGeneration)` composite key stays unique & monotonic.
        pendingSessionWipes.removeAll {
            $0.ownerStorageKey == ownerStorageKey
                && $0.session == session
                && $0.policyGeneration < policyGeneration
        }
        if let idx = findPendingWipeIndex(for: targetKey) {
            pendingSessionWipes[idx].reason = reason
            pendingSessionWipes[idx].dbWipePending = true
            pendingSessionWipes[idx].stagingCleanupPending = true
        } else {
            pendingSessionWipes.append(PendingSessionWipeRecord(
                ownerStorageKey: ownerStorageKey,
                session: session,
                policyGeneration: policyGeneration,
                reason: reason,
                dbWipePending: true,
                stagingCleanupPending: true
            ))
        }
        savePendingSessionWipes()
    }

    private func clearPendingSessionWipes(
        forOwnerStorageKey ownerStorageKey: String,
        session: String? = nil,
        strictlyBelowPolicyGeneration maxGen: UInt64? = nil
    ) {
        let beforeCount = pendingSessionWipes.count
        pendingSessionWipes.removeAll { rec in
            guard rec.ownerStorageKey == ownerStorageKey else { return false }
            if let session, rec.session != session { return false }
            if let maxGen {
                return rec.policyGeneration < maxGen
            }
            return true
        }
        if pendingSessionWipes.count != beforeCount {
            savePendingSessionWipes()
        }
    }

    /// Executes all pending wipe records matching `(ownerStorageKey, session)` sequentially by composite key.
    @discardableResult
    func executePendingSessionWipe(
        ownerStorageKey: String,
        session: String,
        expectedIdentityGeneration: UInt64? = nil
    ) async -> Bool {
        let capturedIdGen = expectedIdentityGeneration ?? identityGeneration
        let matchingKeys = pendingSessionWipes
            .filter { $0.ownerStorageKey == ownerStorageKey && $0.session == session && $0.isPending }
            .map(\.key)
        var allOK = true
        for key in matchingKeys {
            guard identityGeneration == capturedIdGen && currentOwnerStorageKey == ownerStorageKey else {
                skippedOwnerMismatchWipeCount += 1
                return false
            }
            let ok = await executePendingSessionWipe(forKey: key, expectedIdentityGeneration: capturedIdGen)
            if !ok { allOK = false }
        }
        return allOK
    }

    /// Gate 2 R7 P0-3, P1-1 & R8 P0-1:
    /// - Serializes execution per `(ownerStorageKey, session, policyGeneration)` composite key.
    /// - Strictly enforces `ownerStorageKey` AND `identityGeneration` fence BEFORE and AFTER every `await`,
    ///   and forwards both into `ReplicaService`'s `writeQueue` — on re-pairing A -> B, aborts immediately
    ///   (`skippedOwnerMismatch`), leaves A's pending record intact on disk, and NEVER touches B!
    /// - Replays DB wipe via generation-aware `applySessionRevocationWipeWithGen(...)`.
    /// - Re-looks-up by exact composite key after EVERY `await` (zero stale array indices!).
    @discardableResult
    func executePendingSessionWipe(
        forKey key: PendingSessionWipeKey,
        expectedIdentityGeneration: UInt64? = nil
    ) async -> Bool {
        let capturedIdGen = expectedIdentityGeneration ?? identityGeneration
        return await runSerializedForPendingWipeKey(key) { () async -> Bool in
            @MainActor
            func isStillExpectedOwner() -> Bool {
                self.identityGeneration == capturedIdGen
                    && self.currentOwnerStorageKey == key.ownerStorageKey
            }

            guard isStillExpectedOwner() else {
                self.skippedOwnerMismatchWipeCount += 1
                return false
            }
            guard let snapshot = self.pendingSessionWipes.first(where: { $0.key == key }) else {
                return true
            }

            var errors: [String] = []

            if snapshot.dbWipePending {
                do {
                    let outcome = try await self.replicaService.applySessionRevocationWipeWithGen(
                        session: snapshot.session,
                        policyGeneration: snapshot.policyGeneration,
                        expectedOwnerStorageKey: key.ownerStorageKey,
                        expectedIdentityGeneration: capturedIdGen
                    )
                    if outcome.skippedOwnerMismatch || !isStillExpectedOwner() {
                        // R8 P0-1: Identity switched mid-flight -> leave old owner's record untouched & abort!
                        self.skippedOwnerMismatchWipeCount += 1
                        return false
                    }
                    if outcome.staleIgnored {
                        // R7 P0-3: Rust already committed a higher re-authorization (`N+1`).
                        // Clear ONLY this stale local pending record; NEVER lock or wipe the session!
                        self.stalePendingWipesIgnoredCount += 1
                        if let liveIdx = self.findPendingWipeIndex(for: key) {
                            self.pendingSessionWipes.remove(at: liveIdx)
                            self.savePendingSessionWipes()
                        }
                        if !self.hasPendingSessionWipe(for: snapshot.session, storageKey: snapshot.ownerStorageKey) {
                            self.revokedSessions.remove(snapshot.session)
                            self.onStalePendingWipeCleared?(snapshot.session)
                        }
                        self.lastSessionWipeError = nil
                        return true
                    }
                    if outcome.isComplete {
                        if let liveIdx = self.findPendingWipeIndex(for: key) {
                            self.pendingSessionWipes[liveIdx].dbWipePending = false
                        }
                    } else {
                        errors.append("会话 \(snapshot.session) 副本擦除未彻底完成 (wiped=\(outcome.wiped), walScrubbed=\(outcome.walScrubbed))")
                    }
                } catch {
                    if !isStillExpectedOwner() {
                        self.skippedOwnerMismatchWipeCount += 1
                        return false
                    }
                    errors.append("会话 \(snapshot.session) 副本擦除失败: \(error.localizedDescription)")
                }
            }

            guard isStillExpectedOwner() else {
                self.skippedOwnerMismatchWipeCount += 1
                return false
            }

            let stillNeedsStaging = self.pendingSessionWipes.first(where: { $0.key == key })?.stagingCleanupPending ?? false
            if stillNeedsStaging {
                do {
                    let cleaned = try await self.replicaService.cleanupSessionStagingFiles(
                        session: snapshot.session,
                        expectedOwnerStorageKey: key.ownerStorageKey,
                        expectedIdentityGeneration: capturedIdGen
                    )
                    if !cleaned || !isStillExpectedOwner() {
                        self.skippedOwnerMismatchWipeCount += 1
                        return false
                    }
                    if let liveIdx = self.findPendingWipeIndex(for: key) {
                        self.pendingSessionWipes[liveIdx].stagingCleanupPending = false
                    }
                } catch {
                    if !isStillExpectedOwner() {
                        self.skippedOwnerMismatchWipeCount += 1
                        return false
                    }
                    self.lastSessionStagingCleanupError = error.localizedDescription
                    errors.append("会话 \(snapshot.session) 暂存清理失败: \(error.localizedDescription)")
                }
            }

            guard isStillExpectedOwner() else {
                self.skippedOwnerMismatchWipeCount += 1
                return false
            }

            // Re-lookup strictly by composite key AFTER all `await`s before committing or removing!
            if let liveIdx = self.findPendingWipeIndex(for: key) {
                if !self.pendingSessionWipes[liveIdx].isPending {
                    self.pendingSessionWipes.remove(at: liveIdx)
                }
                self.savePendingSessionWipes()
            }

            if errors.isEmpty {
                self.lastSessionWipeError = nil
                return true
            } else {
                self.lastSessionWipeError = errors.joined(separator: "；")
                return false
            }
        }
    }

    @discardableResult
    func retryPendingSessionWipes(
        forOwnerStorageKey ownerStorageKey: String? = nil,
        expectedIdentityGeneration: UInt64? = nil
    ) async -> Bool {
        let key = ownerStorageKey ?? currentOwnerStorageKey
        let capturedIdGen = expectedIdentityGeneration ?? identityGeneration
        let targetKeys = pendingSessionWipes
            .filter { $0.ownerStorageKey == key && $0.isPending }
            .map(\.key)
        var allCleared = true
        for wipeKey in targetKeys {
            // R8 P0-1: Re-check identity & owner BEFORE every record in the retry loop!
            // If identity switched from A -> B while record #1 was awaiting staging cleanup,
            // abort immediately without touching record #2 (`A/main`) against B's handle!
            guard identityGeneration == capturedIdGen && currentOwnerStorageKey == key else {
                skippedOwnerMismatchWipeCount += 1
                return false
            }
            let ok = await executePendingSessionWipe(
                forKey: wipeKey,
                expectedIdentityGeneration: capturedIdGen
            )
            if !ok {
                allCleared = false
            }
        }
        return allCleared
    }

    /// Test helper: injects a persisted pending session wipe record directly to test crash-before-delete
    /// recovery (R7 P0-3) and concurrent mutation safety (R7 P1-1).
    func persistPendingSessionWipeForTest(_ record: PendingSessionWipeRecord) {
        pendingSessionWipes.removeAll { $0.key == record.key }
        pendingSessionWipes.append(record)
        savePendingSessionWipes()
    }

    /// Gate 2 R6 P0-1: NEVER silently swallow persistence failures when saving `pendingSessionWipes`.
    /// If persisting fails (e.g., storage full or I/O error), immediately enter fail-closed recoverable
    /// `ReverifyRequired` lock WITHOUT deleting Keychain credentials or local replica!
    private func savePendingSessionWipes() {
        let fm = FileManager.default
        if pendingSessionWipes.isEmpty {
            if fm.fileExists(atPath: pendingSessionWipesURL.path) {
                do {
                    try fm.removeItem(at: pendingSessionWipesURL)
                } catch {
                    lastSessionWipeError = "待清理记录删除失败：\(error.localizedDescription)"
                    triggerReverifyRequiredLockout(
                        reason: "待清理记录状态同步失败（需要在线复核）：\(error.localizedDescription)"
                    )
                }
            }
            return
        }

        do {
            let dir = pendingSessionWipesURL.deletingLastPathComponent()
            try fm.createDirectory(at: dir, withIntermediateDirectories: true)
            let data = try JSONEncoder().encode(pendingSessionWipes)
            if let customWriter = pendingSessionWipesWriterForTest {
                try customWriter(data, pendingSessionWipesURL)
            } else {
                do {
                    try data.write(to: pendingSessionWipesURL, options: .atomic)
                } catch {
                    // Fallback to direct in-place write if atomic temp creation fails under low space;
                    // do NOT swallow if direct write also fails!
                    try data.write(to: pendingSessionWipesURL, options: [])
                }
                try? fm.setAttributes(
                    [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                    ofItemAtPath: pendingSessionWipesURL.path
                )
            }
        } catch {
            lastSessionWipeError = "待清理记录持久化失败：\(error.localizedDescription)"
            triggerReverifyRequiredLockout(
                reason: "无法持久化单会话待清理记录，已暂停本地访问；请释放空间并联网复核（\(error.localizedDescription)）。"
            )
        }
    }

    private func loadPendingSessionWipes() -> [PendingSessionWipeRecord] {
        guard let data = try? Data(contentsOf: pendingSessionWipesURL),
              let decoded = try? JSONDecoder().decode([PendingSessionWipeRecord].self, from: data) else {
            return []
        }
        return decoded.filter(\.isPending)
    }

    /// Full-device revocation lockout & exact-path wipe (Gate 2 R2 P0-5):
    /// Persists exact `ownerStorageKey`, `replicaDirPath`, `databasePath`, and `stagingDirPath` BEFORE cleanup
    /// so crash-restart recovery cleans the exact target files even without an open handle and NEVER swallows errors!
    func handleDeviceRevocation(reason: String) async {
        let finalReason = reason.isEmpty ? "主机已撤回此设备授权" : reason
        stopForegroundEventPolling()
        stopAutoReconnectLoop()
        stopOfflineGrantTimer()
        updateState(.revoked(reason: finalReason))

        let storageKey = currentOwnerStorageKey
        let dbPath = replicaService.databaseURL.path
        let replicaDirPath = replicaService.databaseURL.deletingLastPathComponent().path
        let stagingDirPath = replicaService.databaseURL
            .deletingLastPathComponent()
            .appendingPathComponent("wovra-object-staging", isDirectory: true).path

        var record = RevocationCleanupRecord(
            reason: finalReason,
            ownerStorageKey: storageKey,
            replicaDirPath: replicaDirPath,
            databasePath: dbPath,
            stagingDirPath: stagingDirPath,
            keychainDeletePending: true,
            dbWipePending: true,
            walScrubPending: true,
            diskFilesDeletePending: true
        )
        pendingRevocationCleanup = record
        saveRevocationMarker(record)

        await transport.disconnect()
        isConnectedToTransport = false
        quiescedViaTransport = false
        identity = nil
        activeOwner = nil
        pendingApprovals = []
        authorizedSessions = []
        hasReceivedAuthorizedCatalog = false
        sessionTasks.removeAll()
        sessionGenerations.removeAll()
        diffCache.removeAll()
        isOfflineGrantLocked = false

        lastStatus = SyncStatusSnapshot(
            connected: false,
            revoked: true,
            lastSyncMs: lastStatus.lastSyncMs,
            homeId: lastStatus.homeId,
            homeEpoch: lastStatus.homeEpoch,
            policyGeneration: lastStatus.policyGeneration,
            pendingOutboxCount: 0,
            lastError: finalReason
        )
        MetricsTracker.shared.recordSyncMetrics(
            status: lastStatus,
            metrics: lastMetrics,
            stateLabel: "已撤权",
            observedReconnects: observedReconnectCount,
            fallbackCatchupMs: 0
        )

        onApprovalsUpdated?([])
        onAuthorizedSessionsUpdated?([])
        onRevoked?(finalReason)

        record = await executeRevocationCleanup(record)
        pendingRevocationCleanup = record.isPending ? record : nil
        if record.isPending {
            saveRevocationMarker(record)
        } else {
            clearRevocationMarker()
            clearPendingSessionWipes(forOwnerStorageKey: record.ownerStorageKey)
        }
    }

    @discardableResult
    func retryPendingRevocationCleanup() async -> Bool {
        guard var record = pendingRevocationCleanup ?? loadRevocationMarker() else {
            return true
        }
        record = await executeRevocationCleanup(record)
        if record.isPending {
            pendingRevocationCleanup = record
            saveRevocationMarker(record)
            return false
        } else {
            pendingRevocationCleanup = nil
            lastRevocationCleanupError = nil
            clearRevocationMarker()
            clearPendingSessionWipes(forOwnerStorageKey: record.ownerStorageKey)
            return true
        }
    }

    private func executeRevocationCleanup(_ initial: RevocationCleanupRecord) async -> RevocationCleanupRecord {
        var record = initial
        var errors: [String] = []

        // 1. Keychain credential deletion (strictly verified).
        if record.keychainDeletePending {
            do {
                try identityStore.delete()
                if !identityStore.hasIdentity() {
                    record.keychainDeletePending = false
                } else {
                    errors.append("钥匙串凭据删除后仍存在，待重试")
                }
            } catch {
                errors.append("钥匙串删除失败: \(error.localizedDescription)")
            }
        }

        // 2. If a handle is currently open, run Rust wipe + scrub before removing disk files.
        if record.dbWipePending || record.walScrubPending {
            if replicaService.rawFfiHandle() != nil {
                do {
                    let outcome = try await replicaService.applyRevocationWipeAndScrub(session: nil)
                    record.dbWipePending = !outcome.wiped
                    record.walScrubPending = !outcome.walScrubbed
                    if !outcome.isComplete {
                        errors.append("本地副本擦除未彻底完成 (wiped=\(outcome.wiped), walScrubbed=\(outcome.walScrubbed))")
                    }
                } catch {
                    errors.append("本地副本擦除失败: \(error.localizedDescription)")
                }
            } else {
                // Crash-restart recovery with no open handle: disk files will be strictly deleted below!
                record.dbWipePending = false
                record.walScrubPending = false
            }
        }

        // 3. Strictly delete exact persisted DB/WAL/SHM & staging directory by `storageKey` / paths (NEVER swallow errors!).
        if record.diskFilesDeletePending {
            do {
                try await replicaService.deleteRevokedFilesStrictly(
                    databasePath: record.databasePath,
                    stagingDirPath: record.stagingDirPath,
                    replicaDirPath: record.replicaDirPath
                )
                record.diskFilesDeletePending = false
            } catch {
                errors.append("原副本及暂存文件删除失败: \(error.localizedDescription)")
            }
        }

        lastRevocationCleanupError = errors.isEmpty ? nil : errors.joined(separator: "；")
        return record
    }

    func persistRevocationCleanupRecordForTest(_ record: RevocationCleanupRecord) {
        pendingRevocationCleanup = record
        saveRevocationMarker(record)
    }

    private func saveRevocationMarker(_ record: RevocationCleanupRecord) {
        let dir = revocationMarkerURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        if let data = try? JSONEncoder().encode(record) {
            try? data.write(to: revocationMarkerURL, options: .atomic)
            try? FileManager.default.setAttributes(
                [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                ofItemAtPath: revocationMarkerURL.path
            )
        }
    }

    private func loadRevocationMarker() -> RevocationCleanupRecord? {
        guard let data = try? Data(contentsOf: revocationMarkerURL),
              let record = try? JSONDecoder().decode(RevocationCleanupRecord.self, from: data) else {
            return nil
        }
        return record
    }

    private func clearRevocationMarker() {
        try? FileManager.default.removeItem(at: revocationMarkerURL)
    }

    func resetAfterRevocationForRepairing() {
        guard isRevoked else { return }
        if let pending = pendingRevocationCleanup, pending.isPending {
            return
        }
        clearRevocationMarker()
        updateState(.unpaired)
    }

    func handleRevocation(reason: String) async {
        await handleDeviceRevocation(reason: reason)
    }

    func updateLocalPendingOutboxCount(_ count: UInt64) {
        lastStatus = SyncStatusSnapshot(
            connected: lastStatus.connected,
            revoked: lastStatus.revoked,
            lastSyncMs: lastStatus.lastSyncMs,
            homeId: lastStatus.homeId,
            homeEpoch: lastStatus.homeEpoch,
            policyGeneration: lastStatus.policyGeneration,
            pendingOutboxCount: count,
            lastError: lastStatus.lastError
        )
        MetricsTracker.shared.updatePendingOutboxCount(count)
        onStateChanged?(connectionState, lastStatus)
    }

    func formattedLastSyncTime() -> String {
        guard lastStatus.lastSyncMs > 0 else { return "从未同步" }
        let date = Date(timeIntervalSince1970: Double(lastStatus.lastSyncMs) / 1000.0)
        let fmt = DateFormatter()
        fmt.dateFormat = "HH:mm:ss"
        return fmt.string(from: date)
    }

    private func updateState(_ next: SyncConnectionState) {
        connectionState = next
        MetricsTracker.shared.updateSyncStateLabel(next.badgeText, lastError: lastStatus.lastError)
        onStateChanged?(next, lastStatus)
    }
}
