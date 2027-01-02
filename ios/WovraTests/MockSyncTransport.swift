import Foundation
import UIKit
@testable import Wovra

final class MockNetworkPathObserver: NetworkPathObserving {
    private(set) var currentState: NetworkPathState
    var onChange: ((NetworkPathState) -> Void)?
    private(set) var isStarted = false

    init(initialState: NetworkPathState = .satisfiedWifi) {
        self.currentState = initialState
    }

    func start() {
        isStarted = true
    }

    func stop() {
        isStarted = false
    }

    func emit(_ next: NetworkPathState) {
        currentState = next
        onChange?(next)
    }
}

final class MockLocalAuthenticator: LocalAuthenticator {
    var outcome: LocalAuthOutcome = .authenticated
    /// Optional hook executed during `authenticate(...)` to simulate live approval mutations
    /// or clock advance occurring while the Face ID / Touch ID sheet is open (ADR-002 §2.5 #3).
    var onAuthenticate: (() async -> Void)?
    private(set) var promptCount: Int = 0
    private(set) var lastReason: String?

    @MainActor
    func authenticate(reason: String, presentingFrom viewController: UIViewController) async -> LocalAuthOutcome {
        promptCount += 1
        lastReason = reason
        if let hook = onAuthenticate {
            await hook()
        }
        return outcome
    }
}

/// Fault-injectable wrapper around `IdentityStore` to verify Gate 2 P0-4 revocation cleanup retry.
final class FaultInjectableIdentityStore: IdentityStore {
    private let inner: IdentityStore
    var failDeleteOnce = false
    private(set) var deleteAttempts = 0

    init(inner: IdentityStore) {
        self.inner = inner
    }

    func save(_ identity: PairedIdentity) throws {
        try inner.save(identity)
    }

    func load() throws -> PairedIdentity? {
        try inner.load()
    }

    func delete() throws {
        deleteAttempts += 1
        if failDeleteOnce {
            failDeleteOnce = false
            throw KeychainStoreError.osStatus(errSecInteractionNotAllowed)
        }
        try inner.delete()
    }

    func hasIdentity() -> Bool {
        inner.hasIdentity()
    }
}

final class MockPairingProvider: WovraPairingProvider {
    var shouldFailBeginWith: SyncTransportError?
    var shouldFailFinishWith: SyncTransportError?
    private(set) var beginCallCount = 0
    private(set) var finishCallCount = 0

    func beginPairing(qrPayload: String, deviceName: String) async throws -> PairingSessionInfo {
        beginCallCount += 1
        if let err = shouldFailBeginWith { throw err }
        guard let data = qrPayload.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let workspace = json["workspace"] as? String,
              let fp = json["home_cert_fp"] as? String else {
            throw SyncTransportError.pairingFailed(message: "二维码 JSON 载荷无效")
        }
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        return PairingSessionInfo(
            pairingId: json["pairing_id"] as? String ?? "pair-test-1",
            workspace: workspace,
            homeCertFp: fp,
            shortCode: json["short_code"] as? String ?? "482915",
            pairingAddr: json["pairing_addr"] as? String ?? "192.168.1.10:9443",
            syncAddr: json["sync_addr"] as? String ?? "192.168.1.10:9444",
            clientKeyPem: "-----BEGIN PRIVATE KEY-----\nMOCK-KEY-\(deviceName)\n-----END PRIVATE KEY-----",
            expiresAtMs: nowMs + 120_000
        )
    }

    func finishPairing(session: PairingSessionInfo) async throws -> PairedIdentity {
        finishCallCount += 1
        if let err = shouldFailFinishWith { throw err }
        return PairedIdentity(
            workspace: session.workspace,
            deviceId: "ios-iphone18pm-\(session.pairingId)",
            homeCertPem: "-----BEGIN CERTIFICATE-----\nMOCK-HOME-CERT\n-----END CERTIFICATE-----",
            clientCertPem: "-----BEGIN CERTIFICATE-----\nMOCK-CLIENT-CERT\n-----END CERTIFICATE-----",
            clientKeyPem: session.clientKeyPem,
            syncAddr: session.syncAddr,
            homeCertFp: session.homeCertFp
        )
    }
}

/// Deterministic mock transport for M2 & Gate 2 XCTest coverage:
/// supports offline/online toggles, reconnect counting, stagingDir verification,
/// dynamic `authorizedSessions`, `setActiveSession`, `pollEvents`, `listSessionTasks`,
/// `PermissionDenied`, `TlsUntrusted`, `SessionLocked`, `DeviceRevoked`, `VersionConflict`, and diffs.
final class MockSyncTransport: WovraSyncTransport {
    private(set) var connectCount = 0
    private(set) var syncOnceCount = 0
    private(set) var disconnectCount = 0
    private(set) var quiesceCount = 0
    private(set) var resumeFromQuiesceCount = 0
    private(set) var onlineApprovalsFetchCount = 0
    private(set) var lastQuiesceDeadlineMs: UInt64?
    var nextQuiesceReport: QuiesceReportSnapshot?
    var simulatedQuiesceDelayNs: UInt64 = 0
    var failResumeFromQuiesceError: SyncTransportError?
    var failOnlineApprovalsRefreshError: SyncTransportError?
    private(set) var decideCallCount = 0
    private(set) var diffFetchCount = 0
    private(set) var setActiveSessionCalls: [String] = []
    private(set) var lastStagingDir: URL?
    private(set) var connectedIdentity: PairedIdentity?
    private(set) var connectedSession: String?

    var isReachable = true
    var failConnectError: SyncTransportError?
    var failSyncError: SyncTransportError?
    var failDecideError: SyncTransportError?
    var failAuthorizedSessionsError: SyncTransportError?
    var failReconnectAttemptsRemaining: Int = 0
    /// Optional per-session error or handler for `confirmReauthorizationCommitted` (Gate 2 R6 P0-2).
    var failReauthorizationCommitErrorBySession: [String: SyncTransportError] = [:]
    var onConfirmReauthorizationCommit: ((_ session: String, _ policyGeneration: UInt64) async throws -> Void)?
    private(set) var confirmReauthorizationCommitCalls: [(session: String, policyGeneration: UInt64)] = []
    var simulateRevokedOnNextSync = false
    var simulatedRevokedReason = "管理员在桌面端撤销了此 iPhone 授权"

    var sessions: [String] = ["main", "backend", "ios-release"]
    var allSessionsMode: Bool = false
    var directoryPolicyGeneration: UInt64 = 7
    /// Optional queue of outcomes for successive `syncOnce` / `reconnectIfNeeded` calls (R3 P1-2).
    var syncOutcomesQueue: [SyncOutcome] = []
    var queuedEvents: [SyncEvent] = []
    var tasksBySession: [String: [SessionTaskRef]] = [:]
    var approvals: [ApprovalItem] = []
    var concurrentConflictByApprovalId: [String: (rev: UInt64, winnerDevice: String, winnerStatus: String)] = [:]
    var remoteDiffs: [String: String] = [:]
    var workbenchRpcHandler: ((_ method: String, _ paramsJson: String) async throws -> String)?
    private(set) var workbenchRpcCalls: [(method: String, paramsJson: String)] = []

    var pendingOutboxAfterSync: UInt64 = 0
    var flushedOutboxLog: [String] = []
    var simulatedCatchupMs: Double = 18.4
    var simulatedConnectMs: Double = 12.6
    var bytesRx: UInt64 = 4096
    var bytesTx: UInt64 = 1024

    private weak var connectedReplica: ReplicaService?
    private var lastSyncMs: UInt64 = 0
    private var isConnected = false

    func connect(
        replicaService: ReplicaService,
        identity: PairedIdentity,
        activeSession: String,
        stagingDir: URL
    ) async throws {
        connectCount += 1
        lastStagingDir = stagingDir
        if failReconnectAttemptsRemaining > 0 {
            failReconnectAttemptsRemaining -= 1
            throw SyncTransportError.network(message: "Home 正在重启，暂不可达")
        }
        if let err = failConnectError { throw err }
        guard isReachable else {
            throw SyncTransportError.network(message: "Home 主机不可达")
        }
        connectedReplica = replicaService
        connectedIdentity = identity
        connectedSession = activeSession
        isConnected = true
    }

    func setActiveSession(_ session: String) async throws {
        setActiveSessionCalls.append(session)
        connectedSession = session
    }

    func authorizedSessionDirectory() async throws -> SessionDirectorySnapshot {
        if let err = failAuthorizedSessionsError { throw err }
        return SessionDirectorySnapshot(
            allSessions: allSessionsMode,
            sessions: sessions,
            policyGeneration: directoryPolicyGeneration
        )
    }

    func reconnectIfNeeded() async throws -> SyncStatusSnapshot {
        if failReconnectAttemptsRemaining > 0 {
            failReconnectAttemptsRemaining -= 1
            throw SyncTransportError.network(message: "Home 正在重启，暂不可达")
        }
        guard isReachable else {
            throw SyncTransportError.network(message: "Home 主机不可达")
        }
        isConnected = true
        return try await syncOnce()
    }

    func pollEvents(maxEvents: UInt32) async throws -> [SyncEvent] {
        // Real Rust FfiSyncHandle.pollEvents drains already-enqueued high-priority control events
        // (including `.disconnected` + `.sessionRevoked`) even after the socket drops!
        guard isConnected || !queuedEvents.isEmpty else { return [] }
        let limit = Int(maxEvents)
        if queuedEvents.count <= limit {
            let drained = queuedEvents
            queuedEvents.removeAll()
            return drained
        }
        let slice = Array(queuedEvents.prefix(limit))
        queuedEvents.removeFirst(limit)
        return slice
    }

    func listSessionTasks(session: String) async throws -> [SessionTaskRef] {
        tasksBySession[session] ?? []
    }

    func syncOnce() async throws -> SyncStatusSnapshot {
        syncOnceCount += 1
        if simulateRevokedOnNextSync {
            throw SyncTransportError.deviceRevoked(message: simulatedRevokedReason)
        }
        if let err = failSyncError { throw err }
        guard isReachable, isConnected else {
            throw SyncTransportError.network(message: "当前处于离线/断网状态")
        }

        if let replica = connectedReplica,
           let aux = try? await replica.fetchBubblesAndDraft(session: connectedSession ?? ReplicaService.defaultSession) {
            for b in aux.bubbles where !flushedOutboxLog.contains(b.commandId) {
                flushedOutboxLog.append(b.commandId)
            }
        }

        lastSyncMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        let outcome = syncOutcomesQueue.isEmpty ? SyncOutcome.complete : syncOutcomesQueue.removeFirst()
        let dir: SessionDirectorySnapshot?
        if outcome == .complete && failAuthorizedSessionsError == nil {
            dir = SessionDirectorySnapshot(
                allSessions: allSessionsMode,
                sessions: sessions,
                policyGeneration: directoryPolicyGeneration
            )
        } else {
            dir = nil
        }
        return SyncStatusSnapshot(
            connected: true,
            revoked: false,
            outcome: outcome,
            lastSyncMs: lastSyncMs,
            homeId: "home-lan-1",
            homeEpoch: 3,
            policyGeneration: directoryPolicyGeneration,
            pendingOutboxCount: outcome == .complete ? pendingOutboxAfterSync : max(1, pendingOutboxAfterSync),
            lastError: outcome == .incomplete ? "同步尚未收齐全部增量与回执" : nil,
            sessionDirectory: dir
        )
    }

    func currentStatus() async -> SyncStatusSnapshot {
        SyncStatusSnapshot(
            connected: isConnected && isReachable,
            revoked: simulateRevokedOnNextSync,
            lastSyncMs: lastSyncMs,
            homeId: "home-lan-1",
            homeEpoch: 3,
            policyGeneration: 7,
            pendingOutboxCount: pendingOutboxAfterSync,
            lastError: nil
        )
    }

    func currentMetrics() async -> SyncMetricsSnapshot {
        SyncMetricsSnapshot(
            connectMs: simulatedConnectMs,
            catchupMs: simulatedCatchupMs,
            lastEventLatencyMs: 24.0,
            bytesRx: bytesRx,
            bytesTx: bytesTx,
            reconnectCount: UInt64(max(0, connectCount - 1))
        )
    }

    func listApprovals() async throws -> [ApprovalItem] {
        guard isConnected && isReachable else {
            throw SyncTransportError.onlineOnly
        }
        return approvals
    }

    func fetchApprovalsOnlineOnly() async throws -> [ApprovalItem] {
        onlineApprovalsFetchCount += 1
        if let err = failOnlineApprovalsRefreshError {
            throw err
        }
        guard isConnected && isReachable else {
            throw SyncTransportError.onlineOnly
        }
        return approvals
    }

    func decideApproval(approval: ApprovalItem, verdict: ApprovalVerdict) async throws -> ApprovalItem {
        decideCallCount += 1
        guard isConnected && isReachable else {
            throw SyncTransportError.onlineOnly
        }
        if let err = failDecideError {
            throw err
        }
        if let conflict = concurrentConflictByApprovalId[approval.approvalId] {
            let winnerItem = ApprovalItem(
                approvalId: approval.approvalId,
                taskId: approval.taskId,
                actionId: approval.actionId,
                sessionId: approval.sessionId,
                title: approval.title,
                summary: approval.summary,
                diffPreview: approval.diffPreview,
                paramsDigestHex: approval.paramsDigestHex,
                policyGeneration: approval.policyGeneration,
                effectKind: approval.effectKind,
                externalRequestJSON: approval.externalRequestJSON,
                diffObjectSha256: approval.diffObjectSha256,
                diffComplete: approval.diffComplete,
                verificationTrust: approval.verificationTrust,
                testLogObject: approval.testLogObject,
                sendGen: approval.sendGen,
                expiresAtMs: approval.expiresAtMs,
                status: conflict.winnerStatus,
                decidedBy: conflict.winnerDevice
            )
            if let idx = approvals.firstIndex(where: { $0.approvalId == approval.approvalId }) {
                approvals[idx] = winnerItem
            }
            throw SyncTransportError.versionConflict(
                currentRev: conflict.rev,
                message: "already decided by \(conflict.winnerDevice)",
                decidedBy: conflict.winnerDevice,
                currentStatus: winnerItem.parsedStatus.displayLabel
            )
        }

        let newStatus = (verdict == .approve) ? "approved" : "denied"
        let updated = ApprovalItem(
            approvalId: approval.approvalId,
            taskId: approval.taskId,
            actionId: approval.actionId,
            sessionId: approval.sessionId,
            title: approval.title,
            summary: approval.summary,
            diffPreview: approval.diffPreview,
            paramsDigestHex: approval.paramsDigestHex,
            policyGeneration: approval.policyGeneration,
            effectKind: approval.effectKind,
            externalRequestJSON: approval.externalRequestJSON,
            diffObjectSha256: approval.diffObjectSha256,
            diffComplete: approval.diffComplete,
            verificationTrust: approval.verificationTrust,
            testLogObject: approval.testLogObject,
            sendGen: approval.sendGen,
            expiresAtMs: approval.expiresAtMs,
            status: newStatus,
            decidedBy: connectedIdentity?.deviceId ?? "ios-device"
        )
        if let idx = approvals.firstIndex(where: { $0.approvalId == approval.approvalId }) {
            approvals[idx] = updated
        } else {
            approvals.append(updated)
        }
        return updated
    }

    func fetchObjectDiff(objectSha256: String, session: String) async throws -> String {
        diffFetchCount += 1
        guard isConnected && isReachable else {
            throw SyncTransportError.notCachedOffline
        }
        guard let diff = remoteDiffs[objectSha256] else {
            throw SyncTransportError.notCachedOffline
        }
        return diff
    }

    func workbenchRpc(method: String, paramsJson: String) async throws -> String {
        workbenchRpcCalls.append((method, paramsJson))
        guard isConnected && isReachable else {
            throw SyncTransportError.onlineOnly
        }
        if let handler = workbenchRpcHandler {
            return try await handler(method, paramsJson)
        }
        throw SyncTransportError.invalid(message: "未配置 Mock workbenchRpcHandler: \(method)")
    }

    func confirmReauthorizationCommitted(session: String, policyGeneration: UInt64) async throws {
        confirmReauthorizationCommitCalls.append((session, policyGeneration))
        if let err = failReauthorizationCommitErrorBySession[session] {
            throw err
        }
        if let handler = onConfirmReauthorizationCommit {
            try await handler(session, policyGeneration)
        }
    }

    func quiesce(deadlineMs: UInt64) async throws -> QuiesceReportSnapshot {
        quiesceCount += 1
        lastQuiesceDeadlineMs = deadlineMs
        if simulatedQuiesceDelayNs > 0 {
            try? await Task.sleep(nanoseconds: simulatedQuiesceDelayNs)
        }
        isConnected = false
        if let custom = nextQuiesceReport {
            return custom
        }
        return QuiesceReportSnapshot(
            drainedCleanly: true,
            walTruncated: true,
            cancelledTasks: 1,
            elapsedMs: 1,
            reason: nil
        )
    }

    func resumeFromQuiesce() async throws {
        resumeFromQuiesceCount += 1
        if let err = failResumeFromQuiesceError {
            throw err
        }
        if isReachable {
            isConnected = true
        }
    }

    func disconnect() async {
        disconnectCount += 1
        isConnected = false
    }
}
