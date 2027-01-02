import Foundation
import Network
import CryptoKit

// MARK: - Domain Errors (Gate 2 P0-3 Strict Taxonomy + R2 P0-2 OfflineGrantExpired)

/// Unified M2 / Gate 2 sync, pairing, approval, authorization, and storage error type.
/// CRITICAL SECURITY INVARIANT (P0-3, R6 P0-1):
/// - ONLY `.deviceRevoked` may trigger full-device revocation lockout, Keychain deletion, and full replica wipe.
/// - `.permissionDenied`, `.sessionLocked`, `.tlsUntrusted`, `.offlineGrantExpired`, and `.reverifyRequired`
///   NEVER wipe Keychain or unrelated sessions.
enum SyncTransportError: Error, LocalizedError, Equatable {
    case permissionDenied(message: String)
    case sessionLocked(session: String, message: String)
    case tlsUntrusted(message: String)
    case deviceRevoked(message: String)
    case reverifyRequired(message: String)
    case diskFull(message: String)
    case network(message: String)
    case pairingFailed(message: String)
    case versionConflict(currentRev: UInt64, message: String, decidedBy: String? = nil, currentStatus: String? = nil)
    case notCachedOffline
    case onlineOnly
    case offlineGrantExpired(expiresAtMs: UInt64, policyGeneration: UInt64, message: String? = nil)
    case authUnavailable(message: String)
    case authCancelled
    case quiesced
    case notPaired
    case invalid(message: String)

    var errorDescription: String? {
        switch self {
        case .permissionDenied(let message):
            return message.isEmpty ? "当前设备无权执行该操作（权限不足）。" : "权限不足：\(message)"
        case .sessionLocked(let session, let message):
            return message.isEmpty ? "会话 \(session) 已被锁定或撤销访问权限。" : "会话 \(session) 已锁定：\(message)"
        case .tlsUntrusted(let message):
            return message.isEmpty ? "主机 TLS 证书或指纹不受信任，已拒绝连接。" : "TLS 证书不受信任：\(message)"
        case .deviceRevoked(let message):
            return message.isEmpty ? "此设备已被工作区主机撤权。" : "设备已撤权：\(message)"
        case .reverifyRequired(let message):
            return message.isEmpty ? "需要在线复核本地状态，请联网同步后恢复。" : "需要在线复核：\(message)"
        case .diskFull(let message):
            return message.isEmpty ? "本机存储空间不足，无法写入本地副本。" : "本机存储空间不足：\(message)"
        case .network(let message):
            return message.isEmpty ? "网络连接不可用。" : "网络错误：\(message)"
        case .pairingFailed(let message):
            return message.isEmpty ? "设备配对失败。" : "配对失败：\(message)"
        case .versionConflict(let rev, let message, let decidedBy, let status):
            var detail = "该审批已被其他设备处理"
            if let status, !status.isEmpty {
                detail += "（状态：\(status)"
                if let decidedBy, !decidedBy.isEmpty {
                    detail += "，处理人：\(decidedBy)"
                }
                detail += "）"
            } else if !message.isEmpty {
                detail += "（\(message)）"
            }
            return "\(detail) · rev \(rev)"
        case .notCachedOffline:
            return "本机未保存（离线）"
        case .onlineOnly:
            return "审批仅支持在线处理"
        case .offlineGrantExpired(_, _, let msg):
            return msg ?? "本机离线授权已过期，请联网重连主机以刷新授权。"
        case .authUnavailable(let message):
            return message.isEmpty ? "此设备未启用生物识别或锁屏密码，禁止执行审批。" : message
        case .authCancelled:
            return "已取消本机身份验证"
        case .quiesced:
            return "应用正在后台静默休眠，回到前台后自动恢复"
        case .notPaired:
            return "尚未配对工作区主机"
        case .invalid(let message):
            return message
        }
    }
}

// MARK: - Replica Launch Mode & Identity Owner (Gate 2 P0-1)

enum ReplicaLaunchMode: Equatable, Sendable {
    /// Production app launch: never loads bundled 100k sample DB; enforces identity-isolated DB & offline grant check.
    case production
    /// Explicit benchmark/test fixture mode (only via `--wovra-benchmark-sample` launch arg or XCTest).
    case benchmarkSample

    static var defaultForProcess: ReplicaLaunchMode {
        let args = ProcessInfo.processInfo.arguments
        if args.contains("--wovra-benchmark-sample") {
            return .benchmarkSample
        }
        return .production
    }
}

/// Canonical owner tuple `(account, workspace, homeId, deviceId)` isolating local SQLite replicas
/// across different accounts, workspaces, Homes (even sharing the same workspace name), and devices.
struct ReplicaOwner: Codable, Equatable, Hashable, Sendable {
    let account: String
    let workspace: String
    let homeId: String
    let deviceId: String

    init(account: String = "default", workspace: String, homeId: String, deviceId: String) {
        self.account = account.isEmpty ? "default" : account
        self.workspace = workspace
        self.homeId = homeId
        self.deviceId = deviceId
    }

    init(identity: PairedIdentity, account: String = "default") {
        let stableHomeId = identity.homeCertFp.isEmpty ? identity.syncAddr : identity.homeCertFp
        self.init(
            account: account,
            workspace: identity.workspace,
            homeId: stableHomeId,
            deviceId: identity.deviceId
        )
    }

    /// Collision-free filesystem slug for isolated replica & staging directories.
    var storageKey: String {
        let canonical = "\(account)\u{1F}\(workspace)\u{1F}\(homeId)\u{1F}\(deviceId)"
        let digest = SHA256.hash(data: Data(canonical.utf8))
        return digest.prefix(16).map { String(format: "%02x", $0) }.joined()
    }
}

enum OfflineGrantStatus: Equatable, Sendable {
    case valid(expiresAtMs: UInt64, policyGeneration: UInt64)
    case expired(expiresAtMs: UInt64, policyGeneration: UInt64)
    case missing
}

enum StartupAuthorizationState: Equatable, Sendable {
    case authorized(owner: ReplicaOwner, grant: OfflineGrantStatus)
    case needsPairing
    case offlineGrantExpired(owner: ReplicaOwner, expiresAtMs: UInt64, policyGeneration: UInt64)
    case reverifyRequired(owner: ReplicaOwner, reason: String)
    case deviceRevoked(reason: String)
}

struct WipeOutcome: Equatable, Sendable {
    let wiped: Bool
    let walScrubbed: Bool
    /// True when Rust ignored a late lower-generation pending session wipe because a higher
    /// authoritative re-authorization (`N+1`) has already committed (Gate 2 R7 P0-3).
    let staleIgnored: Bool
    /// True when the active replica handle switched to a different `ownerStorageKey` / `identityGeneration`
    /// (e.g., re-pairing A -> B during an in-flight wipe), so the stale cleanup aborted cleanly without
    /// touching the new owner's handle, DB, or staging directory (Gate 2 R8 P0-1).
    let skippedOwnerMismatch: Bool

    init(
        wiped: Bool,
        walScrubbed: Bool,
        staleIgnored: Bool = false,
        skippedOwnerMismatch: Bool = false
    ) {
        self.wiped = wiped
        self.walScrubbed = walScrubbed
        self.staleIgnored = staleIgnored
        self.skippedOwnerMismatch = skippedOwnerMismatch
    }

    var isComplete: Bool { !skippedOwnerMismatch && (staleIgnored || (wiped && walScrubbed)) }
}

struct DraftSnapshot: Equatable, Sendable {
    let text: String?
    let version: UInt64
}

struct SessionTaskRef: Equatable, Sendable {
    let taskId: String
    let rev: UInt64
    let state: String
    let submitCommandId: String

    var isTerminal: Bool {
        switch state.lowercased() {
        case "succeeded", "failed", "cancelled", "canceled":
            return true
        default:
            return false
        }
    }
}

struct DiffCacheKey: Hashable, Equatable, Sendable {
    let sha256: String
    let session: String
    let generation: UInt64
}

/// High-priority foreground sync events returned by `pollEvents` (Gate 2 R4: `sessionRevoked` carries `policyGeneration`).
enum SyncEvent: Equatable, Sendable {
    case blocksChanged(session: String, maxOrd: UInt64, generation: UInt64)
    case sessionRevoked(session: String, policyGeneration: UInt64 = 0, reason: String = "")
    case deviceRevoked(reason: String)
    case disconnected(reason: String)
    case approvalsUpdated
    case outboxUpdated(session: String)
}

// MARK: - Pairing & Identity Models

struct PairingSessionInfo: Equatable, Sendable {
    let pairingId: String
    let workspace: String
    let homeCertFp: String
    let shortCode: String
    let pairingAddr: String
    let syncAddr: String
    let clientKeyPem: String
    let expiresAtMs: UInt64
    var receiptAckRequired = false
    var relay: FfiRelayCredential? = nil
}

struct PairedIdentity: Codable, Equatable, Sendable {
    let workspace: String
    let deviceId: String
    let homeCertPem: String
    let clientCertPem: String
    let clientKeyPem: String
    let syncAddr: String
    let homeCertFp: String
    var deviceRouteTicket: String? = nil
    var relayURL: String? = nil
    var relayHomeRouteID: String? = nil
}

// MARK: - Approval Models

enum ApprovalVerdict: String, Equatable, Sendable {
    case approve
    case deny
}

enum ApprovalStatus: Equatable, Sendable {
    case pending
    case approved
    case denied
    case expired
    case unknown(String)

    init(rawStatus: String) {
        switch rawStatus.lowercased() {
        case "pending", "waiting_approval", "waitingapproval":
            self = .pending
        case "approved", "authorized":
            self = .approved
        case "denied", "rejected":
            self = .denied
        case "expired":
            self = .expired
        default:
            self = .unknown(rawStatus)
        }
    }

    var displayLabel: String {
        switch self {
        case .pending: return "待审批"
        case .approved: return "已批准"
        case .denied: return "已拒绝"
        case .expired: return "已过期"
        case .unknown(let raw): return raw
        }
    }

    var isTerminal: Bool {
        switch self {
        case .pending: return false
        case .approved, .denied, .expired, .unknown: return true
        }
    }
}

struct QuiesceReportSnapshot: Equatable, Sendable {
    let drainedCleanly: Bool
    let walTruncated: Bool
    let cancelledTasks: UInt32
    let elapsedMs: UInt64
    let reason: String?
}

enum VerificationTrust: String, Equatable, Sendable {
    case independentVerified = "independent_verified"
    case selfVerifiedSingleHost = "self_verified_single_host"

    /// Fail-closed parsing (ADR-002 U4 / Astra P0 #1):
    /// ONLY explicit `"independent_verified"` yields `.independentVerified`.
    /// Empty, missing, or unknown values ALWAYS fail closed to `.selfVerifiedSingleHost`.
    init(rawTrust: String) {
        switch rawTrust.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "independent_verified", "independentverified":
            self = .independentVerified
        default:
            self = .selfVerifiedSingleHost
        }
    }

    var isSelfVerifiedSingleHost: Bool {
        self == .selfVerifiedSingleHost
    }

    var displayLabel: String {
        switch self {
        case .independentVerified:
            return "独立双机验证（IndependentVerified）"
        case .selfVerifiedSingleHost:
            return "单机自验降级（SelfVerifiedSingleHost）"
        }
    }
}

/// Immutable approval identity & payload binding captured BEFORE `LAContext.evaluatePolicy(...)`
/// and strictly re-verified AFTER biometric authentication returns (ADR-002 §2.5 #3).
struct ApprovalBindingSnapshot: Equatable, Sendable {
    let approvalId: String
    let actionId: String
    let sessionId: String
    let policyGeneration: UInt64
    let effectKind: ApprovalEffectKind
    let externalRequestJSON: String?
    let diffObjectSha256: String?
    let paramsDigestHex: String
    let expiresAtMs: UInt64
}

enum ApprovalEffectKind: String, Equatable, Sendable {
    case externalRemote = "external_remote"
    case gitPublish = "git_publish"
    case unknown
}

/// Immutable inspection key binding U4 Diff & Test Log inspection credit strictly to the exact
/// approval snapshot `(approvalId, sessionId, policyGeneration, diffObjectSha256, testLogObject, expiresAtMs)`
/// (Astra P0 #1, P0 #2). Any change to any field immediately invalidates prior inspection credit.
struct ApprovalInspectionKey: Hashable, Equatable, Sendable {
    let approvalId: String
    let sessionId: String
    let policyGeneration: UInt64
    let diffObjectSha256: String
    let testLogObject: String?
    let expiresAtMs: UInt64
}

struct ApprovalItem: Equatable, Sendable {
    let approvalId: String
    let taskId: String
    let actionId: String
    let sessionId: String
    let title: String
    let summary: String
    let diffPreview: String
    let paramsDigestHex: String
    let policyGeneration: UInt64
    let effectKind: ApprovalEffectKind
    let externalRequestJSON: String?
    let diffObjectSha256: String?
    let diffComplete: Bool
    let verificationTrust: String
    let testLogObject: String?
    let sendGen: UInt64?
    let expiresAtMs: UInt64
    let status: String
    let decidedBy: String?

    init(
        approvalId: String,
        taskId: String,
        actionId: String,
        sessionId: String = ReplicaService.defaultSession,
        title: String,
        summary: String,
        diffPreview: String,
        paramsDigestHex: String,
        policyGeneration: UInt64,
        effectKind: ApprovalEffectKind = .unknown,
        externalRequestJSON: String? = nil,
        diffObjectSha256: String? = nil,
        diffComplete: Bool = false,
        verificationTrust: String = VerificationTrust.selfVerifiedSingleHost.rawValue,
        testLogObject: String? = nil,
        sendGen: UInt64? = nil,
        expiresAtMs: UInt64,
        status: String,
        decidedBy: String?
    ) {
        self.approvalId = approvalId
        self.taskId = taskId
        self.actionId = actionId
        self.sessionId = sessionId
        self.title = title
        self.summary = summary
        self.diffPreview = diffPreview
        self.paramsDigestHex = paramsDigestHex
        self.policyGeneration = policyGeneration
        self.effectKind = effectKind
        self.externalRequestJSON = externalRequestJSON
        self.diffObjectSha256 = diffObjectSha256
        self.diffComplete = diffComplete
        self.verificationTrust = verificationTrust
        self.testLogObject = testLogObject
        self.sendGen = sendGen
        self.expiresAtMs = expiresAtMs
        self.status = status
        self.decidedBy = decidedBy
    }

    var parsedStatus: ApprovalStatus {
        ApprovalStatus(rawStatus: status)
    }

    var parsedVerificationTrust: VerificationTrust {
        effectKind == .unknown ? .selfVerifiedSingleHost : VerificationTrust(rawTrust: verificationTrust)
    }

    var requiresSelfVerifiedInspectionGate: Bool {
        effectKind != .externalRemote && parsedVerificationTrust.isSelfVerifiedSingleHost
    }

    /// Non-blank bound `session_id` required for all inspection, auth, and `Decide` paths (Astra P0 #1).
    /// NEVER substitute `activeSession` when this is `nil`.
    var boundSessionId: String? {
        let trimmed = sessionId.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    var hasRequiredPublishEvidence: Bool {
        guard effectKind != .externalRemote, boundSessionId != nil else {
            return false
        }
        guard diffComplete, let diffSha = diffObjectSha256, !diffSha.isEmpty else {
            return false
        }
        return testLogObject?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
    }

    var hasRequiredApprovalEvidence: Bool {
        guard effectKind == .externalRemote else { return hasRequiredPublishEvidence }
        guard boundSessionId != nil, policyGeneration > 0,
              let request = externalRequestJSON,
              let review = (try? JSONSerialization.jsonObject(with: Data(request.utf8))) as? [String: Any],
              let method = review["method"] as? String, ["POST", "PUT", "PATCH", "DELETE"].contains(method),
              let target = review["target"] as? String,
              let url = URLComponents(string: target), ["http", "https"].contains(url.scheme ?? ""),
              let host = url.host, !host.isEmpty,
              review["body"] is String || review["body"] is [UInt8]
        else {
            return false
        }
        let bytes = paramsDigestHex.utf8
        return bytes.count == 64 && bytes.allSatisfy { (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }
    }

    var inspectionKey: ApprovalInspectionKey? {
        guard effectKind != .externalRemote, let sid = boundSessionId, let diffSha = diffObjectSha256, !diffSha.isEmpty else {
            return nil
        }
        return ApprovalInspectionKey(
            approvalId: approvalId,
            sessionId: sid,
            policyGeneration: policyGeneration,
            diffObjectSha256: diffSha,
            testLogObject: testLogObject,
            expiresAtMs: expiresAtMs
        )
    }

    var bindingSnapshot: ApprovalBindingSnapshot {
        ApprovalBindingSnapshot(
            approvalId: approvalId,
            actionId: actionId,
            sessionId: boundSessionId ?? "",
            policyGeneration: policyGeneration,
            effectKind: effectKind,
            externalRequestJSON: externalRequestJSON,
            diffObjectSha256: diffObjectSha256,
            paramsDigestHex: paramsDigestHex,
            expiresAtMs: expiresAtMs
        )
    }

    func remainingSeconds(nowMs: UInt64 = UInt64(Date().timeIntervalSince1970 * 1000.0)) -> Int64 {
        if expiresAtMs <= nowMs { return 0 }
        return Int64((expiresAtMs - nowMs) / 1000)
    }
}

// MARK: - Sync Status & Metrics

/// Authoritative session access directory returned directly in `FfiSyncStatus.sessionDirectory`
/// or `FfiSyncHandle.getSessionDirectory()` (Gate 2 R3 P0-1, P0-4).
struct SessionDirectorySnapshot: Equatable, Sendable {
    let allSessions: Bool
    let sessions: [String]
    let policyGeneration: UInt64
    let revokedSessions: [String]
    let reauthorizedSessions: [String]

    init(
        allSessions: Bool,
        sessions: [String],
        policyGeneration: UInt64,
        revokedSessions: [String] = [],
        reauthorizedSessions: [String] = []
    ) {
        self.allSessions = allSessions
        self.sessions = sessions
        self.policyGeneration = policyGeneration
        self.revokedSessions = revokedSessions
        self.reauthorizedSessions = reauthorizedSessions
    }

    func allows(_ session: String) -> Bool {
        allSessions || sessions.contains(session)
    }
}

/// Sync turn completeness outcome mirrored from `FfiSyncOutcome` (Gate 2 R3 P1-2).
enum SyncOutcome: Equatable, Sendable {
    case complete
    case incomplete
    case failed
}

struct SyncStatusSnapshot: Equatable, Sendable {
    let connected: Bool
    let revoked: Bool
    let outcome: SyncOutcome
    let lastSyncMs: UInt64
    let homeId: String
    let homeEpoch: UInt64
    let policyGeneration: UInt64
    let pendingOutboxCount: UInt64
    let lastError: String?
    let sessionDirectory: SessionDirectorySnapshot?

    init(
        connected: Bool,
        revoked: Bool,
        outcome: SyncOutcome = .complete,
        lastSyncMs: UInt64,
        homeId: String,
        homeEpoch: UInt64,
        policyGeneration: UInt64,
        pendingOutboxCount: UInt64,
        lastError: String?,
        sessionDirectory: SessionDirectorySnapshot? = nil
    ) {
        self.connected = connected
        self.revoked = revoked
        self.outcome = outcome
        self.lastSyncMs = lastSyncMs
        self.homeId = homeId
        self.homeEpoch = homeEpoch
        self.policyGeneration = policyGeneration
        self.pendingOutboxCount = pendingOutboxCount
        self.lastError = lastError
        self.sessionDirectory = sessionDirectory
    }

    static let empty = SyncStatusSnapshot(
        connected: false,
        revoked: false,
        outcome: .incomplete,
        lastSyncMs: 0,
        homeId: "",
        homeEpoch: 0,
        policyGeneration: 0,
        pendingOutboxCount: 0,
        lastError: nil,
        sessionDirectory: nil
    )
}

struct SyncMetricsSnapshot: Equatable, Sendable {
    let connectMs: Double
    let catchupMs: Double
    let lastEventLatencyMs: Double
    let bytesRx: UInt64
    let bytesTx: UInt64
    let reconnectCount: UInt64

    static let zero = SyncMetricsSnapshot(
        connectMs: 0,
        catchupMs: 0,
        lastEventLatencyMs: 0,
        bytesRx: 0,
        bytesTx: 0,
        reconnectCount: 0
    )
}

enum SyncConnectionState: Equatable, Sendable {
    case unpaired
    case connecting
    case online
    case offline(reason: String?)
    case revoked(reason: String)

    var badgeText: String {
        switch self {
        case .unpaired: return "未配对"
        case .connecting: return "连接中"
        case .online: return "在线"
        case .offline: return "离线"
        case .revoked: return "已撤权"
        }
    }

    var isOnline: Bool {
        if case .online = self { return true }
        return false
    }

    var isRevoked: Bool {
        if case .revoked = self { return true }
        return false
    }
}

// MARK: - Diff Fetch Result

enum DiffFetchState: Equatable, Sendable {
    case loaded(content: String, fromCache: Bool)
    case notCachedOffline(objectSha256: String)
    case failed(message: String)
}

// MARK: - Transport & Pairing Protocols

protocol WovraPairingProvider: AnyObject {
    func beginPairing(qrPayload: String, deviceName: String) async throws -> PairingSessionInfo
    func finishPairing(session: PairingSessionInfo) async throws -> PairedIdentity
    func acknowledgePairing(session: PairingSessionInfo) async throws
}

extension WovraPairingProvider {
    func acknowledgePairing(session: PairingSessionInfo) async throws {}
}

protocol WovraSyncTransport: AnyObject {
    func connect(replicaService: ReplicaService, identity: PairedIdentity, activeSession: String, stagingDir: URL) async throws
    func setActiveSession(_ session: String) async throws
    /// Returns the authoritative session access directory (`allSessions`, `sessions`, `policyGeneration`).
    /// Throws on transport/protocol error — NEVER swallows errors into an empty array (Gate 2 R3 P0-1).
    func authorizedSessionDirectory() async throws -> SessionDirectorySnapshot
    func pollEvents(maxEvents: UInt32) async throws -> [SyncEvent]
    func listSessionTasks(session: String) async throws -> [SessionTaskRef]
    func syncOnce() async throws -> SyncStatusSnapshot
    func reconnectIfNeeded() async throws -> SyncStatusSnapshot
    func currentStatus() async -> SyncStatusSnapshot
    func currentMetrics() async -> SyncMetricsSnapshot
    func listApprovals() async throws -> [ApprovalItem]
    /// Strictly online-only authoritative approval refresh (NEVER falls back to local cache, Astra P0 #3).
    func fetchApprovalsOnlineOnly() async throws -> [ApprovalItem]
    func decideApproval(approval: ApprovalItem, verdict: ApprovalVerdict) async throws -> ApprovalItem
    func fetchObjectDiff(objectSha256: String, session: String) async throws -> String
    /// Invokes an allowlisted `v2.*` workbench RPC on Home over mTLS 1.3 (`POST /v1/workbench/rpc`).
    func workbenchRpc(method: String, paramsJson: String) async throws -> String
    /// Confirms that the Rust/transport side has durably committed prior-generation cleanup and unlock
    /// for a re-authorized session before Swift clears `pendingSessionWipes` (Gate 2 R6 P0-2).
    func confirmReauthorizationCommitted(session: String, policyGeneration: UInt64) async throws
    /// Full-resource awaitable quiesce for iOS background suspension (`0xdead10cc` protection, ADR-002 §3.4).
    func quiesce(deadlineMs: UInt64) async throws -> QuiesceReportSnapshot
    /// Re-opens local replica & reconnects sync with authorization re-verification on foreground resume.
    func resumeFromQuiesce() async throws
    func disconnect() async
}

// MARK: - Network Reachability Observation

struct NetworkPathState: Equatable, Sendable {
    let isReachable: Bool
    let interfaceDescription: String

    static let satisfiedWifi = NetworkPathState(isReachable: true, interfaceDescription: "wifi")
    static let satisfiedCellular = NetworkPathState(isReachable: true, interfaceDescription: "cellular")
    static let unsatisfied = NetworkPathState(isReachable: false, interfaceDescription: "none")
}

protocol NetworkPathObserving: AnyObject {
    var currentState: NetworkPathState { get }
    var onChange: ((NetworkPathState) -> Void)? { get set }
    func start()
    func stop()
}

final class LiveNetworkPathObserver: NetworkPathObserving {
    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "dev.wovra.net.pathmonitor", qos: .utility)
    private let lock = NSLock()
    private var _state: NetworkPathState = .satisfiedWifi
    private var isStarted = false

    var onChange: ((NetworkPathState) -> Void)?

    var currentState: NetworkPathState {
        lock.lock()
        defer { lock.unlock() }
        return _state
    }

    func start() {
        lock.lock()
        if isStarted {
            lock.unlock()
            return
        }
        isStarted = true
        lock.unlock()

        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let next = Self.translate(path)
            self.lock.lock()
            let changed = next != self._state
            self._state = next
            self.lock.unlock()
            if changed {
                self.onChange?(next)
            }
        }
        monitor.start(queue: queue)
    }

    func stop() {
        lock.lock()
        guard isStarted else {
            lock.unlock()
            return
        }
        isStarted = false
        lock.unlock()
        monitor.cancel()
    }

    private static func translate(_ path: NWPath) -> NetworkPathState {
        let reachable = path.status == .satisfied
        let iface: String
        if !reachable {
            iface = "none"
        } else if path.usesInterfaceType(.wifi) {
            iface = "wifi"
        } else if path.usesInterfaceType(.wiredEthernet) {
            iface = "ethernet"
        } else if path.usesInterfaceType(.cellular) {
            iface = "cellular"
        } else if path.usesInterfaceType(.loopback) {
            iface = "loopback"
        } else {
            iface = "other"
        }
        return NetworkPathState(isReachable: reachable, interfaceDescription: iface)
    }
}
