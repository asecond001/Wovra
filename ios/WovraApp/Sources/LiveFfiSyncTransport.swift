import Foundation

private enum RelayTrust {
    static func bundledCA() throws -> String? {
        if let override = ProcessInfo.processInfo.environment["WOVRA_RELAY_CA_FILE"] {
            return try String(contentsOfFile: override, encoding: .utf8)
        }
        guard let resource = Bundle.main.url(forResource: "WovraRelayCA", withExtension: "pem") else {
            return nil
        }
        return try String(contentsOf: resource, encoding: .utf8)
    }
}

/// Production UniFFI pairing provider directly invoking Rust `wovra-net` / `wovra-ffi`
/// (`ffiPairBegin` and `ffiPairFinish`) off the main thread.
final class LiveFfiPairingProvider: WovraPairingProvider {
    private let queue = DispatchQueue(label: "dev.wovra.ffi.pairing", qos: .userInitiated)

    func beginPairing(qrPayload: String, deviceName: String) async throws -> PairingSessionInfo {
        try await withCheckedThrowingContinuation { cont in
            queue.async {
                assert(!Thread.isMainThread, "LiveFfiPairingProvider.beginPairing must never run on main thread")
                do {
                    let qr = (try? JSONSerialization.jsonObject(with: Data(qrPayload.utf8))) as? [String: Any]
                    let version2 = (qr?["v"] as? Int) == 2
                    let s = try version2
                        ? ffiPairBeginV2(qrPayload: qrPayload, deviceName: deviceName, relayCaPem: RelayTrust.bundledCA())
                        : ffiPairBegin(qrPayload: qrPayload, deviceName: deviceName)
                    cont.resume(returning: PairingSessionInfo(
                        pairingId: s.pairingId,
                        workspace: s.workspace,
                        homeCertFp: s.homeCertFp,
                        shortCode: s.shortCode,
                        pairingAddr: s.pairingAddr,
                        syncAddr: s.syncAddr,
                        clientKeyPem: s.clientKeyPem,
                        expiresAtMs: s.expiresAtMs,
                        receiptAckRequired: version2,
                        relay: s.relay
                    ))
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error))
                }
            }
        }
    }

    func finishPairing(session: PairingSessionInfo) async throws -> PairedIdentity {
        try await withCheckedThrowingContinuation { cont in
            queue.async {
                assert(!Thread.isMainThread, "LiveFfiPairingProvider.finishPairing must never run on main thread")
                do {
                    let ffiSession = Self.nativeSession(session)
                    let id: FfiPairedIdentity
                    let routeTicket: String?
                    if session.receiptAckRequired {
                        let credentials = try ffiPairPickupV2(session: ffiSession, relayCaPem: RelayTrust.bundledCA())
                        id = credentials.identity
                        routeTicket = credentials.deviceRouteTicket
                    } else {
                        id = try ffiPairFinish(session: ffiSession)
                        routeTicket = nil
                    }
                    cont.resume(returning: PairedIdentity(
                        workspace: id.workspace,
                        deviceId: id.deviceId,
                        homeCertPem: id.homeCertPem,
                        clientCertPem: id.clientCertPem,
                        clientKeyPem: id.clientKeyPem,
                        syncAddr: id.syncAddr,
                        homeCertFp: id.homeCertFp,
                        deviceRouteTicket: routeTicket,
                        relayURL: id.relay?.relayUrl,
                        relayHomeRouteID: id.relay?.homeRouteId
                    ))
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error))
                }
            }
        }
    }

    func acknowledgePairing(session: PairingSessionInfo) async throws {
        guard session.receiptAckRequired else { return }
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            queue.async {
                do {
                    try ffiPairAckV2(session: Self.nativeSession(session), relayCaPem: RelayTrust.bundledCA())
                    cont.resume()
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error))
                }
            }
        }
    }

    private static func nativeSession(_ session: PairingSessionInfo) -> FfiPairingSession {
        FfiPairingSession(
            pairingId: session.pairingId,
            workspace: session.workspace,
            homeCertFp: session.homeCertFp,
            shortCode: session.shortCode,
            pairingAddr: session.pairingAddr,
            syncAddr: session.syncAddr,
            clientKeyPem: session.clientKeyPem,
            expiresAtMs: session.expiresAtMs,
            relay: session.relay
        )
    }

}

/// Production UniFFI sync transport directly wrapping `FfiSyncHandle`.
/// - All FFI calls run on a dedicated background serial queue, never blocking UIKit main thread.
/// - Passes a Data-Protected `wovra-object-staging/` directory on connect (P1-8).
/// - Returns real `authorizedSessions()` without faking current session on empty catalog (R2 P0-3).
/// - Supports `reconnectIfNeeded()` & `.disconnected` control events for Home-restart recovery (R2 P1-5).
final class LiveFfiSyncTransport: WovraSyncTransport {
    private let queue = DispatchQueue(label: "dev.wovra.ffi.sync", qos: .userInitiated)
    private let handleLock = NSLock()
    private var _syncHandle: FfiSyncHandle?
    private var _clientHandle: WovraReplicaHandle?
    private var _activeSessionName: String = ReplicaService.defaultSession
    private var _lastStagingDirURL: URL?

    var lastStagingDirURL: URL? {
        handleLock.lock()
        defer { handleLock.unlock() }
        return _lastStagingDirURL
    }

    private func snapshotHandles() -> (sync: FfiSyncHandle?, client: WovraReplicaHandle?, activeSession: String) {
        handleLock.lock()
        defer { handleLock.unlock() }
        return (_syncHandle, _clientHandle, _activeSessionName)
    }

    private func updateHandles(sync: FfiSyncHandle?, client: WovraReplicaHandle?, activeSession: String? = nil, stagingDir: URL? = nil) {
        handleLock.lock()
        _syncHandle = sync
        _clientHandle = client
        if let activeSession {
            _activeSessionName = activeSession
        }
        if let stagingDir {
            _lastStagingDirURL = stagingDir
        }
        handleLock.unlock()
    }

    func connect(
        replicaService: ReplicaService,
        identity: PairedIdentity,
        activeSession: String,
        stagingDir: URL
    ) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            queue.async {
                assert(!Thread.isMainThread, "LiveFfiSyncTransport.connect must never run on main thread")
                do {
                    guard let client = replicaService.rawFfiHandle() else {
                        throw SyncTransportError.invalid(message: "本地副本尚未打开")
                    }
                    let fm = FileManager.default
                    try fm.createDirectory(at: stagingDir, withIntermediateDirectories: true)
                    try? fm.setAttributes(
                        [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                        ofItemAtPath: stagingDir.path
                    )

                    let prev = self.snapshotHandles().sync
                    prev?.disconnect()

                    let relay: FfiRelayCredential?
                    if let url = identity.relayURL, let route = identity.relayHomeRouteID,
                       let ticket = identity.deviceRouteTicket {
                        relay = FfiRelayCredential(relayUrl: url, homeRouteId: route, ticket: ticket)
                    } else {
                        relay = nil
                    }
                    let ffiIdentity = FfiPairedIdentity(
                        workspace: identity.workspace,
                        deviceId: identity.deviceId,
                        homeCertPem: identity.homeCertPem,
                        clientCertPem: identity.clientCertPem,
                        clientKeyPem: identity.clientKeyPem,
                        syncAddr: identity.syncAddr,
                        homeCertFp: identity.homeCertFp,
                        relay: relay,
                        relayCaPem: try RelayTrust.bundledCA()
                    )
                    let newSync = try FfiSyncHandle.connect(
                        client: client,
                        identity: ffiIdentity,
                        activeSession: activeSession,
                        stagingDir: stagingDir.path
                    )
                    self.updateHandles(
                        sync: newSync,
                        client: client,
                        activeSession: activeSession,
                        stagingDir: stagingDir
                    )
                    cont.resume()
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: activeSession))
                }
            }
        }
    }

    func setActiveSession(_ session: String) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            queue.async {
                self.handleLock.lock()
                self._activeSessionName = session
                let handle = self._syncHandle
                self.handleLock.unlock()
                guard let handle else {
                    cont.resume()
                    return
                }
                do {
                    try handle.setActiveSession(session: session)
                    cont.resume()
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: session))
                }
            }
        }
    }

    /// Gate 2 R3 P0-1: Queries Rust's throwing `getSessionDirectory()` (never swallows errors into `[]`).
    func authorizedSessionDirectory() async throws -> SessionDirectorySnapshot {
        try await withCheckedThrowingContinuation { cont in
            queue.async {
                let snap = self.snapshotHandles()
                guard let handle = snap.sync else {
                    cont.resume(throwing: SyncTransportError.network(message: "同步连接尚未建立，无法查询授权会话目录"))
                    return
                }
                do {
                    let dir = try handle.getSessionDirectory()
                    cont.resume(returning: Self.mapDirectory(dir))
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: snap.activeSession))
                }
            }
        }
    }

    func pollEvents(maxEvents: UInt32) async throws -> [SyncEvent] {
        try await withCheckedThrowingContinuation { cont in
            queue.async {
                guard let handle = self.snapshotHandles().sync else {
                    cont.resume(returning: [])
                    return
                }
                let events = handle.pollEvents(maxEvents: maxEvents).map(Self.mapEvent)
                cont.resume(returning: events)
            }
        }
    }

    func listSessionTasks(session: String) async throws -> [SessionTaskRef] {
        try await withCheckedThrowingContinuation { cont in
            queue.async {
                guard let handle = self.snapshotHandles().sync else {
                    cont.resume(returning: [])
                    return
                }
                let tasks = handle.listSessionTasks(session: session).map { t in
                    SessionTaskRef(
                        taskId: t.taskId,
                        rev: t.rev,
                        state: t.state,
                        submitCommandId: t.submitCommandId
                    )
                }
                cont.resume(returning: tasks)
            }
        }
    }

    func syncOnce() async throws -> SyncStatusSnapshot {
        try await withCheckedThrowingContinuation { cont in
            queue.async {
                let snap = self.snapshotHandles()
                guard let handle = snap.sync else {
                    cont.resume(throwing: SyncTransportError.network(message: "同步连接尚未建立"))
                    return
                }
                do {
                    let s = try handle.syncOnce()
                    cont.resume(returning: Self.mapStatus(s))
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: snap.activeSession))
                }
            }
        }
    }

    func reconnectIfNeeded() async throws -> SyncStatusSnapshot {
        try await withCheckedThrowingContinuation { cont in
            queue.async {
                let snap = self.snapshotHandles()
                guard let handle = snap.sync else {
                    cont.resume(throwing: SyncTransportError.network(message: "同步连接尚未建立"))
                    return
                }
                do {
                    let s = try handle.reconnectIfNeeded()
                    cont.resume(returning: Self.mapStatus(s))
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: snap.activeSession))
                }
            }
        }
    }

    func currentStatus() async -> SyncStatusSnapshot {
        await withCheckedContinuation { cont in
            queue.async {
                if let handle = self.snapshotHandles().sync {
                    cont.resume(returning: Self.mapStatus(handle.status()))
                } else {
                    cont.resume(returning: .empty)
                }
            }
        }
    }

    func currentMetrics() async -> SyncMetricsSnapshot {
        await withCheckedContinuation { cont in
            queue.async {
                if let handle = self.snapshotHandles().sync {
                    let m = handle.metrics()
                    cont.resume(returning: SyncMetricsSnapshot(
                        connectMs: Double(m.connectMs),
                        catchupMs: Double(m.catchupMs),
                        lastEventLatencyMs: Double(m.lastEventLatencyMs),
                        bytesRx: m.bytesRx,
                        bytesTx: m.bytesTx,
                        reconnectCount: m.reconnectCount
                    ))
                } else {
                    cont.resume(returning: .zero)
                }
            }
        }
    }

    func listApprovals() async throws -> [ApprovalItem] {
        try await withCheckedThrowingContinuation { cont in
            queue.async {
                let snap = self.snapshotHandles()
                guard let handle = snap.sync else {
                    cont.resume(throwing: SyncTransportError.onlineOnly)
                    return
                }
                do {
                    let list = try handle.listApprovals().map(Self.mapApproval)
                    cont.resume(returning: list)
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: snap.activeSession))
                }
            }
        }
    }

    /// Strictly online-only authoritative approval refresh directly over mTLS HTTPS `/v1/approvals`
    /// (Astra P0 #3: NEVER silently falls back to local cache).
    func fetchApprovalsOnlineOnly() async throws -> [ApprovalItem] {
        try await withCheckedThrowingContinuation { cont in
            queue.async {
                let snap = self.snapshotHandles()
                guard let handle = snap.sync else {
                    cont.resume(throwing: SyncTransportError.onlineOnly)
                    return
                }
                do {
                    let list = try handle.fetchApprovalsOnlineOnly().map(Self.mapApproval)
                    cont.resume(returning: list)
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: snap.activeSession))
                }
            }
        }
    }

    func decideApproval(approval: ApprovalItem, verdict: ApprovalVerdict) async throws -> ApprovalItem {
        // Astra Round-3 P0 #1: Fail closed on missing/blank bound `session_id` for BOTH approve & deny
        // directly in LiveFfiSyncTransport BEFORE invoking FFI Decide!
        guard let boundSessionId = approval.boundSessionId else {
            throw SyncTransportError.invalid(
                message: "审批记录缺失绑定的 session_id，拒绝调用 FFI Decide。"
            )
        }
        return try await withCheckedThrowingContinuation { cont in
            queue.async {
                let snap = self.snapshotHandles()
                guard let handle = snap.sync else {
                    cont.resume(throwing: SyncTransportError.onlineOnly)
                    return
                }
                do {
                    let ffiVerdict: FfiApprovalVerdict = (verdict == .approve) ? .approve : .deny
                    let updated = try handle.decideApproval(
                        approvalId: approval.approvalId,
                        actionId: approval.actionId,
                        paramsDigestHex: approval.paramsDigestHex,
                        policyGeneration: approval.policyGeneration,
                        verdict: ffiVerdict
                    )
                    cont.resume(returning: Self.mapApproval(updated))
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: boundSessionId))
                }
            }
        }
    }

    func fetchObjectDiff(objectSha256: String, session: String) async throws -> String {
        try await withCheckedThrowingContinuation { cont in
            queue.async {
                guard let handle = self.snapshotHandles().sync else {
                    cont.resume(throwing: SyncTransportError.notCachedOffline)
                    return
                }
                do {
                    let diff = try handle.fetchObjectDiff(objectSha256: objectSha256, session: session)
                    cont.resume(returning: diff)
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: session))
                }
            }
        }
    }

    func workbenchRpc(method: String, paramsJson: String) async throws -> String {
        try await withCheckedThrowingContinuation { cont in
            queue.async {
                assert(!Thread.isMainThread, "LiveFfiSyncTransport.workbenchRpc must never run on main thread")
                let snap = self.snapshotHandles()
                guard let handle = snap.sync else {
                    cont.resume(throwing: SyncTransportError.onlineOnly)
                    return
                }
                do {
                    let result = try handle.workbenchRpc(method: method, paramsJson: paramsJson)
                    cont.resume(returning: result)
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: snap.activeSession))
                }
            }
        }
    }

    func confirmReauthorizationCommitted(session: String, policyGeneration: UInt64) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            queue.async {
                let snap = self.snapshotHandles()
                guard let handle = snap.sync, let client = snap.client else {
                    cont.resume(throwing: SyncTransportError.network(message: "同步连接未就绪"))
                    return
                }
                do {
                    let dir = try handle.getSessionDirectory()
                    let allowed = (dir.mode == .all || dir.sessions.contains(session))
                        && !dir.revokedSessions.contains(session)
                    guard dir.policyGeneration >= policyGeneration && allowed else {
                        cont.resume(throwing: SyncTransportError.reverifyRequired(
                            message: "Rust 尚未确认会话 \(session) 在代次 \(policyGeneration) 的重授清理提交"
                        ))
                        return
                    }
                    // Verify on the real Rust WovraReplicaHandle that single-transaction old-gen cleanup + unlock
                    // has actually committed (throws SessionLocked / ReverifyRequired / DiskFull if uncommitted!).
                    _ = try client.page(session: session, before: nil, limit: 1)
                    cont.resume()
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: session))
                }
            }
        }
    }

    func quiesce(deadlineMs: UInt64) async throws -> QuiesceReportSnapshot {
        try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                assert(!Thread.isMainThread, "LiveFfiSyncTransport.quiesce must never run on main thread")
                let snap = self.snapshotHandles()
                do {
                    let report: QuiesceReport
                    if let handle = snap.sync {
                        report = try handle.quiesce(deadlineMs: deadlineMs)
                    } else if let client = snap.client {
                        report = try client.quiesce(deadlineMs: deadlineMs)
                    } else {
                        cont.resume(returning: QuiesceReportSnapshot(
                            drainedCleanly: true,
                            walTruncated: true,
                            cancelledTasks: 0,
                            elapsedMs: 0,
                            reason: nil
                        ))
                        return
                    }
                    cont.resume(returning: QuiesceReportSnapshot(
                        drainedCleanly: report.drainedCleanly,
                        walTruncated: report.walTruncated,
                        cancelledTasks: report.cancelledTasks,
                        elapsedMs: report.elapsedMs,
                        reason: report.reason
                    ))
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: snap.activeSession))
                }
            }
        }
    }

    func resumeFromQuiesce() async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            queue.async {
                assert(!Thread.isMainThread, "LiveFfiSyncTransport.resumeFromQuiesce must never run on main thread")
                let snap = self.snapshotHandles()
                do {
                    if let handle = snap.sync {
                        try handle.resumeFromQuiesce()
                    } else if let client = snap.client {
                        try client.resumeFromQuiesce()
                    }
                    cont.resume()
                } catch {
                    cont.resume(throwing: LiveFfiErrorMapper.map(error, defaultSession: snap.activeSession))
                }
            }
        }
    }

    func disconnect() async {
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            queue.async {
                let prev = self.snapshotHandles().sync
                self.updateHandles(sync: nil, client: nil)
                prev?.disconnect()
                cont.resume()
            }
        }
    }

    private static func mapOutcome(_ o: FfiSyncOutcome) -> SyncOutcome {
        switch o {
        case .complete: return .complete
        case .incomplete: return .incomplete
        case .failed: return .failed
        }
    }

    private static func mapDirectory(_ d: FfiSessionDirectory) -> SessionDirectorySnapshot {
        SessionDirectorySnapshot(
            allSessions: d.mode == .all,
            sessions: d.sessions,
            policyGeneration: d.policyGeneration,
            revokedSessions: d.revokedSessions,
            reauthorizedSessions: d.reauthorizedSessions
        )
    }

    /// Maps `FfiSyncStatus` directly reusing the authoritative `sessionDirectory` verified
    /// by Rust during the same `syncOnce()` / `reconnectIfNeeded()` turn — ZERO secondary RPCs! (R3 P0-1, P1-2)
    private static func mapStatus(_ s: FfiSyncStatus) -> SyncStatusSnapshot {
        let outcome = mapOutcome(s.outcome)
        let directory = s.sessionDirectory.map(mapDirectory)
        return SyncStatusSnapshot(
            connected: s.connected,
            revoked: s.revoked,
            outcome: outcome,
            lastSyncMs: s.lastSyncMs,
            homeId: s.homeId,
            homeEpoch: s.homeEpoch,
            policyGeneration: s.policyGeneration,
            pendingOutboxCount: s.pendingOutboxCount,
            lastError: s.lastError,
            sessionDirectory: directory
        )
    }

    private static func mapApproval(_ a: FfiApproval) -> ApprovalItem {
        ApprovalItem(
            approvalId: a.approvalId,
            taskId: a.taskId,
            actionId: a.actionId,
            sessionId: a.sessionId,
            title: a.title,
            summary: a.summary,
            diffPreview: a.diffPreview,
            paramsDigestHex: a.paramsDigestHex,
            policyGeneration: a.policyGeneration,
            effectKind: ApprovalEffectKind(rawValue: a.effectKind) ?? .unknown,
            externalRequestJSON: a.externalRequestJson,
            diffObjectSha256: a.diffObjectSha256,
            diffComplete: a.diffComplete,
            verificationTrust: a.verificationTrust,
            testLogObject: a.testLogObject,
            sendGen: a.sendGen,
            expiresAtMs: a.expiresAtMs,
            status: a.status,
            decidedBy: a.decidedBy
        )
    }

    private static func mapEvent(_ e: FfiSyncEvent) -> SyncEvent {
        switch e {
        case .blocksChanged(let session, let maxOrd, let generation):
            return .blocksChanged(session: session, maxOrd: maxOrd, generation: generation)
        case .sessionRevoked(let session, let reason, let policyGeneration):
            return .sessionRevoked(session: session, policyGeneration: policyGeneration, reason: reason)
        case .deviceRevoked(let reason):
            return .deviceRevoked(reason: reason)
        case .disconnected(let reason):
            return .disconnected(reason: reason)
        case .approvalsUpdated:
            return .approvalsUpdated
        case .outboxUpdated(let session):
            return .outboxUpdated(session: session)
        }
    }
}

/// Centralized mapping from UniFFI `FfiError` & Foundation storage errors to `SyncTransportError`.
/// Strictly isolates `PermissionDenied`, `SessionLocked`, `TlsUntrusted`, `OfflineGrantExpired`, and `DeviceRevoked`.
enum LiveFfiErrorMapper {
    static func map(_ error: Error, defaultSession: String = ReplicaService.defaultSession) -> SyncTransportError {
        if let syncErr = error as? SyncTransportError {
            return syncErr
        }
        if let ffiErr = error as? FfiError {
            switch ffiErr {
            case .OfflineGrantExpired(let message):
                return .offlineGrantExpired(expiresAtMs: 0, policyGeneration: 0, message: message)
            case .PermissionDenied(let message):
                return .permissionDenied(message: message)
            case .SessionLocked(let session):
                return .sessionLocked(session: session, message: "会话 \(session) 已被锁定")
            case .TlsUntrusted(let message):
                return .tlsUntrusted(message: message)
            case .DeviceRevoked(let message):
                return .deviceRevoked(message: message)
            case .ReverifyRequired(let message):
                return .reverifyRequired(message: message)
            case .DiskFull(let message):
                return .diskFull(message: message)
            case .Network(let message):
                return .network(message: message)
            case .PairingFailed(let message):
                return .pairingFailed(message: message)
            case .VersionConflict(let currentRev, let message):
                return .versionConflict(currentRev: currentRev, message: message)
            case .NotCachedOffline:
                return .notCachedOffline
            case .Quiesced:
                return .quiesced
            case .OnlineOnly:
                return .onlineOnly
            case .Locked:
                return .sessionLocked(session: defaultSession, message: "会话已锁定")
            case .Storage(let message):
                if isDiskFullMessage(message) {
                    return .diskFull(message: message)
                }
                return .invalid(message: message)
            case .Corrupt(let message), .Invalid(let message):
                return .invalid(message: message)
            case .NewerVersion(let found, let supported):
                return .invalid(message: "数据库版本 \(found) 高于客户端支持版本 \(supported)")
            case .IdReused:
                return .invalid(message: "命令 ID 重复且内容不一致")
            case .Closed:
                return .invalid(message: "本地副本写入队列已关闭")
            }
        }
        let ns = error as NSError
        if ns.domain == NSCocoaErrorDomain && ns.code == NSFileWriteOutOfSpaceError {
            return .diskFull(message: ns.localizedDescription)
        }
        if ns.domain == NSPOSIXErrorDomain && ns.code == Int(ENOSPC) {
            return .diskFull(message: ns.localizedDescription)
        }
        if isDiskFullMessage(error.localizedDescription) {
            return .diskFull(message: error.localizedDescription)
        }
        return .invalid(message: error.localizedDescription)
    }

    static func isDiskFullMessage(_ message: String) -> Bool {
        let lower = message.lowercased()
        return lower.contains("disk full")
            || lower.contains("database or disk is full")
            || lower.contains("no space left")
            || lower.contains("enospc")
            || lower.contains("sqlite_full")
    }
}
