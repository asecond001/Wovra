import Foundation
import UIKit
import CryptoKit

/// Typed workbench RPC service over mTLS 1.3 (`POST /v1/workbench/rpc`) with:
/// - Transparent 1 MiB chunked upload & read for attachments up to 20 MiB
/// - Generation fencing so switching projects/conversations discards stale responses
/// - Per-identity `UserDefaults` persistence for last opened project & conversation
/// - Byte-budgeted `NSCache` (32 MiB) for decoded attachment image previews
@MainActor
final class WorkbenchService {
    private let transport: WovraSyncTransport
    private let userDefaults: UserDefaults
    private let decoder = JSONDecoder()

    /// Byte-budgeted image preview cache (32 MiB) keyed by attachment sha256.
    private let imageCache: NSCache<NSString, UIImage> = {
        let cache = NSCache<NSString, UIImage>()
        cache.totalCostLimit = 32 * 1024 * 1024
        cache.countLimit = 80
        return cache
    }()

    /// Monotonically bumped on context switches to fence async UI updates.
    private(set) var requestGeneration: UInt64 = 1

    /// Cached snapshot of projects & sessions fetched from Home.
    private(set) var projects: [V2Project] = []
    private(set) var sessions: [V2Session] = []
    private(set) var runtimeCatalog: V2RuntimeCatalog?
    private(set) var isWorkbenchSupported: Bool = true

    init(transport: WovraSyncTransport, userDefaults: UserDefaults = .standard) {
        self.transport = transport
        self.userDefaults = userDefaults
    }

    @discardableResult
    func advanceGeneration() -> UInt64 {
        requestGeneration &+= 1
        return requestGeneration
    }

    func resetCacheForIdentityChange() {
        advanceGeneration()
        projects.removeAll()
        sessions.removeAll()
        runtimeCatalog = nil
        imageCache.removeAllObjects()
        isWorkbenchSupported = true
    }

    /// Re-enables workbench probing on reconnect/upgrade so a Home that gained V2 support is discovered.
    func resetWorkbenchSupportOnReconnect() {
        isWorkbenchSupported = true
    }

    // MARK: - Last Project / Conversation Persistence (Scoped by workspace, homeId, deviceId)

    private func scopeKey(owner: ReplicaOwner) -> String {
        let raw = "\(owner.workspace)\u{1F}\(owner.homeId)\u{1F}\(owner.deviceId)"
        let digest = SHA256.hash(data: Data(raw.utf8))
        return digest.prefix(12).map { String(format: "%02x", $0) }.joined()
    }

    func lastProjectId(for owner: ReplicaOwner?) -> String? {
        guard let owner else { return nil }
        return userDefaults.string(forKey: "wovra.lastProject.\(scopeKey(owner: owner))")
    }

    func setLastProjectId(_ projectId: String, for owner: ReplicaOwner?) {
        guard let owner else { return }
        userDefaults.set(projectId, forKey: "wovra.lastProject.\(scopeKey(owner: owner))")
    }

    func lastSessionMap(for owner: ReplicaOwner?) -> [String: String] {
        guard let owner else { return [:] }
        return (userDefaults.dictionary(forKey: "wovra.lastSessions.\(scopeKey(owner: owner))") as? [String: String]) ?? [:]
    }

    func setLastSessionId(_ sessionId: String, projectId: String, for owner: ReplicaOwner?) {
        guard let owner else { return }
        var map = lastSessionMap(for: owner)
        map[projectId] = sessionId
        userDefaults.set(map, forKey: "wovra.lastSessions.\(scopeKey(owner: owner))")
    }

    // MARK: - Generic RPC Dispatch

    private func callRpc<T: Decodable>(_ method: String, params: [String: Any] = [:], as type: T.Type) async throws -> T {
        let data = try JSONSerialization.data(withJSONObject: params, options: [])
        let paramsJson = String(data: data, encoding: .utf8) ?? "{}"
        do {
            let raw = try await transport.workbenchRpc(method: method, paramsJson: paramsJson)
            isWorkbenchSupported = true
            guard let responseData = raw.data(using: .utf8) else {
                throw SyncTransportError.invalid(message: "无法解析服务端响应（\(method)）")
            }
            return try decoder.decode(T.self, from: responseData)
        } catch let err as SyncTransportError {
            if case .invalid(let msg) = err, msg.contains("not enabled") || msg.contains("UNSUPPORTED") {
                isWorkbenchSupported = false
            }
            throw err
        }
    }

    // MARK: - Projects & Conversations

    private struct ProjectListEnvelope: Decodable {
        let projects: [V2Project]
    }

    private struct SessionListEnvelope: Decodable {
        let sessions: [V2Session]
    }

    private struct SessionSingleEnvelope: Decodable {
        let session: V2Session
    }

    func listProjects(includeArchived: Bool = false) async throws -> [V2Project] {
        let gen = requestGeneration
        let env = try await callRpc(
            "v2.project.list",
            params: ["include_archived": includeArchived],
            as: ProjectListEnvelope.self
        )
        if gen == requestGeneration {
            projects = env.projects
        }
        return env.projects
    }

    func listSessions(projectId: String? = nil, includeArchived: Bool = false) async throws -> [V2Session] {
        let gen = requestGeneration
        var params: [String: Any] = ["include_archived": includeArchived]
        if let projectId {
            params["project_id"] = projectId
        }
        let env = try await callRpc("v2.session.list", params: params, as: SessionListEnvelope.self)
        if gen == requestGeneration {
            if projectId == nil {
                sessions = env.sessions
            } else {
                let others = sessions.filter { $0.projectId != projectId }
                sessions = others + env.sessions
            }
        }
        return env.sessions
    }

    func refreshProjectsAndSessions() async throws -> (projects: [V2Project], sessions: [V2Session]) {
        let gen = requestGeneration
        async let fetchedProjects = listProjects(includeArchived: false)
        async let fetchedSessions = listSessions(projectId: nil, includeArchived: false)
        let (p, s) = try await (fetchedProjects, fetchedSessions)
        if gen == requestGeneration {
            projects = p
            sessions = s
        }
        return (p, s)
    }

    func createSession(
        projectId: String,
        title: String? = nil,
        branchName: String? = nil
    ) async throws -> V2Session {
        let gen = requestGeneration
        var params: [String: Any] = ["project_id": projectId]
        if let title, !title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            params["title"] = title.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if let branchName, !branchName.isEmpty {
            params["branch_name"] = branchName
        }
        let env = try await callRpc("v2.session.create", params: params, as: SessionSingleEnvelope.self)
        if gen == requestGeneration {
            sessions.removeAll { $0.sessionId == env.session.sessionId }
            sessions.insert(env.session, at: 0)
        }
        return env.session
    }

    func session(for sessionId: String) -> V2Session? {
        sessions.first { $0.sessionId == sessionId }
    }

    func project(for projectId: String) -> V2Project? {
        projects.first { $0.projectId == projectId }
    }

    func project(forSessionId sessionId: String) -> V2Project? {
        guard let sess = session(for: sessionId) else { return nil }
        return project(for: sess.projectId)
    }

    // MARK: - Model / Harness Catalog & Runtime Hot-Switch

    func listCatalog() async throws -> V2RuntimeCatalog {
        let gen = requestGeneration
        let catalog = try await callRpc("v2.catalog.list", params: [:], as: V2RuntimeCatalog.self)
        if gen == requestGeneration {
            runtimeCatalog = catalog
        }
        return catalog
    }

    func switchRuntime(
        sessionId: String,
        harness: String,
        model: String,
        effort: String?
    ) async throws -> V2SwitchRuntimeResult {
        let gen = requestGeneration
        var params: [String: Any] = [
            "session_id": sessionId,
            "harness": harness,
            "model": model,
        ]
        if let effort, !effort.isEmpty {
            params["effort"] = effort
        }
        let res = try await callRpc("v2.session.switch_runtime", params: params, as: V2SwitchRuntimeResult.self)
        if gen == requestGeneration, let idx = sessions.firstIndex(where: { $0.sessionId == res.session.sessionId }) {
            sessions[idx] = res.session
        }
        return res
    }

    // MARK: - Turns & Attachments

    private struct AttachmentSingleEnvelope: Decodable {
        let attachment: V2Attachment
    }

    private struct AttachmentListEnvelope: Decodable {
        let attachments: [V2Attachment]
    }

    private struct AttachmentDeleteEnvelope: Decodable {
        let attachmentId: String
        let deleted: Bool
        enum CodingKeys: String, CodingKey {
            case attachmentId = "attachment_id"
            case deleted
        }
    }

    private struct AttachmentUnbindEnvelope: Decodable {
        let unbound: Int
    }

    func listTurns(sessionId: String, limit: Int = 50) async throws -> V2TurnList {
        try await callRpc(
            "v2.turn.list",
            params: ["session_id": sessionId, "limit": limit],
            as: V2TurnList.self
        )
    }

    func listAttachments(sessionId: String, turnId: String? = nil, stagedOnly: Bool = false) async throws -> [V2Attachment] {
        var params: [String: Any] = [
            "session_id": sessionId,
            "staged_only": stagedOnly,
        ]
        if let turnId {
            params["turn_id"] = turnId
        }
        let env = try await callRpc("v2.attachment.list", params: params, as: AttachmentListEnvelope.self)
        return env.attachments
    }

    /// Uploads an attachment transparently using direct upload (`<= 1 MiB`) or 1 MiB chunked upload (`> 1 MiB` up to `20 MiB`).
    func uploadAttachment(
        sessionId: String,
        filename: String,
        mimeType: String?,
        data: Data,
        currentStagedCount: Int
    ) async throws -> V2Attachment {
        try WorkbenchLogic.validateAttachment(
            filename: filename,
            byteSize: UInt64(data.count),
            currentStagedCount: currentStagedCount
        )

        if UInt64(data.count) <= WorkbenchLogic.directUploadThresholdBytes {
            var params: [String: Any] = [
                "session_id": sessionId,
                "filename": filename,
                "data_b64": data.base64EncodedString(),
            ]
            if let mimeType { params["mime_type"] = mimeType }
            let env = try await callRpc("v2.attachment.upload", params: params, as: AttachmentSingleEnvelope.self)
            return env.attachment
        }

        // Chunked upload for payloads > 1 MiB (fits safely inside 2 MiB `/v1/workbench/rpc` body cap).
        var beginParams: [String: Any] = [
            "session_id": sessionId,
            "filename": filename,
            "total_bytes": data.count,
        ]
        if let mimeType { beginParams["mime_type"] = mimeType }
        let begin = try await callRpc("v2.attachment.upload_begin", params: beginParams, as: V2UploadBeginResult.self)

        let chunkSize = max(64 * 1024, min(begin.chunkSize, WorkbenchLogic.chunkSizeBytes))
        var offset = 0
        while offset < data.count {
            let end = min(offset + chunkSize, data.count)
            let slice = data[offset..<end]
            _ = try await callRpc(
                "v2.attachment.upload_chunk",
                params: [
                    "upload_id": begin.uploadId,
                    "offset": offset,
                    "data_b64": slice.base64EncodedString(),
                ],
                as: V2UploadChunkResult.self
            )
            offset = end
        }

        let sha256Hex = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let finish = try await callRpc(
            "v2.attachment.upload_finish",
            params: [
                "upload_id": begin.uploadId,
                "expected_sha256": sha256Hex,
            ],
            as: AttachmentSingleEnvelope.self
        )
        return finish.attachment
    }

    func deleteStagedAttachment(attachmentId: String) async throws {
        _ = try await callRpc(
            "v2.attachment.delete",
            params: ["attachment_id": attachmentId],
            as: AttachmentDeleteEnvelope.self
        )
    }

    func bindTurnAttachments(sessionId: String, turnId: String, attachmentIds: [String]) async throws -> [V2Attachment] {
        guard !attachmentIds.isEmpty else { return [] }
        let env = try await callRpc(
            "v2.attachment.bind_turn",
            params: [
                "session_id": sessionId,
                "turn_id": turnId,
                "attachment_ids": attachmentIds,
            ],
            as: AttachmentListEnvelope.self
        )
        return env.attachments
    }

    @discardableResult
    func unbindTurnAttachments(sessionId: String, turnId: String) async throws -> Int {
        let env = try await callRpc(
            "v2.attachment.unbind_turn",
            params: [
                "session_id": sessionId,
                "turn_id": turnId,
            ],
            as: AttachmentUnbindEnvelope.self
        )
        return env.unbound
    }

    /// Reads an entire attachment via bounded 1 MiB chunks with cancellation, stall, and 20 MiB cap guards.
    func readAttachmentData(attachmentId: String) async throws -> (attachment: V2Attachment, data: Data) {
        var offset: UInt64 = 0
        var buffer = Data()
        var latestMeta: V2Attachment?
        let maxBytes = Int(WorkbenchLogic.maxAttachmentBytes)
        while true {
            try Task.checkCancellation()
            let chunk = try await callRpc(
                "v2.attachment.read",
                params: [
                    "attachment_id": attachmentId,
                    "offset": offset,
                    "limit": WorkbenchLogic.chunkSizeBytes,
                ],
                as: V2AttachmentReadChunk.self
            )
            try Task.checkCancellation()
            if chunk.totalBytes > WorkbenchLogic.maxAttachmentBytes {
                throw SyncTransportError.invalid(message: "附件超过 20 MB 大小限制")
            }
            latestMeta = chunk.attachment
            guard let decoded = Data(base64Encoded: chunk.dataB64) else {
                throw SyncTransportError.invalid(message: "附件数据解码失败")
            }
            guard buffer.count + decoded.count <= maxBytes else {
                throw SyncTransportError.invalid(message: "附件超过 20 MB 大小限制")
            }
            buffer.append(decoded)
            if chunk.eof {
                break
            }
            if chunk.nextOffset <= offset {
                throw SyncTransportError.invalid(message: "附件读取中断")
            }
            offset = chunk.nextOffset
        }
        guard let meta = latestMeta else {
            throw SyncTransportError.invalid(message: "附件读取失败")
        }
        return (meta, buffer)
    }

    func cachedImagePreview(for sha256: String) -> UIImage? {
        imageCache.object(forKey: sha256 as NSString)
    }

    func storeImagePreview(_ image: UIImage, for sha256: String) {
        let pixelBytes = Int(image.size.width * image.scale * image.size.height * image.scale * 4)
        imageCache.setObject(image, forKey: sha256 as NSString, cost: max(1, pixelBytes))
    }

    func loadImagePreview(for attachment: V2Attachment) async throws -> UIImage {
        if let cached = cachedImagePreview(for: attachment.sha256) {
            return cached
        }
        let (_, data) = try await readAttachmentData(attachmentId: attachment.attachmentId)
        guard let image = UIImage(data: data) else {
            throw SyncTransportError.invalid(message: "无法解码图片预览")
        }
        storeImagePreview(image, for: attachment.sha256)
        return image
    }

    // MARK: - Git Worktrees & Git Actions

    private struct WorktreeListEnvelope: Decodable {
        let projectId: String
        let worktrees: [V2GitWorktree]
        enum CodingKeys: String, CodingKey {
            case projectId = "project_id"
            case worktrees
        }
    }

    func projectGitStatus(projectId: String, sessionId: String? = nil) async throws -> V2ProjectGitStatusResponse {
        var params: [String: Any] = ["project_id": projectId]
        if let sessionId { params["session_id"] = sessionId }
        return try await callRpc("v2.project.git_status", params: params, as: V2ProjectGitStatusResponse.self)
    }

    func listWorktrees(projectId: String) async throws -> [V2GitWorktree] {
        let env = try await callRpc(
            "v2.git.worktree.list",
            params: ["project_id": projectId],
            as: WorktreeListEnvelope.self
        )
        return env.worktrees
    }

    func createWorktree(
        projectId: String,
        branchName: String,
        baseRef: String? = nil,
        createBranch: Bool = true,
        sessionId: String? = nil
    ) async throws -> V2GitWorktreeCreateResult {
        if let err = WorkbenchLogic.validateBranchName(branchName) {
            throw SyncTransportError.invalid(message: err)
        }
        let gen = requestGeneration
        var params: [String: Any] = [
            "project_id": projectId,
            "branch_name": branchName,
            "create_branch": createBranch,
        ]
        if let baseRef, !baseRef.isEmpty { params["base_ref"] = baseRef }
        if let sessionId { params["session_id"] = sessionId }
        let res = try await callRpc("v2.git.worktree.create", params: params, as: V2GitWorktreeCreateResult.self)
        if gen == requestGeneration,
           let updated = res.session,
           let idx = sessions.firstIndex(where: { $0.sessionId == updated.sessionId }) {
            sessions[idx] = updated
        }
        return res
    }

    func createWorktreeSession(
        projectId: String,
        branchName: String,
        baseRef: String? = nil,
        title: String? = nil
    ) async throws -> V2GitWorktreeCreateResult {
        if let err = WorkbenchLogic.validateBranchName(branchName) {
            throw SyncTransportError.invalid(message: err)
        }
        let gen = requestGeneration
        var params: [String: Any] = [
            "project_id": projectId,
            "branch_name": branchName,
        ]
        if let baseRef, !baseRef.isEmpty { params["base_ref"] = baseRef }
        if let title, !title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            params["title"] = title.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let res = try await callRpc(
            "v2.git.worktree.create_session",
            params: params,
            as: V2GitWorktreeCreateResult.self
        )
        if gen == requestGeneration, let created = res.session {
            if let idx = sessions.firstIndex(where: { $0.sessionId == created.sessionId }) {
                sessions[idx] = created
            } else {
                sessions.insert(created, at: 0)
            }
        }
        return res
    }

    func removeWorktree(
        projectId: String,
        worktreePath: String,
        force: Bool = false,
        deleteBranch: Bool = false
    ) async throws -> V2GitWorktreeRemoveResult {
        try await callRpc(
            "v2.git.worktree.remove",
            params: [
                "project_id": projectId,
                "worktree_path": worktreePath,
                "force": force,
                "delete_branch": deleteBranch,
            ],
            as: V2GitWorktreeRemoveResult.self
        )
    }

    func bindSessionWorktree(sessionId: String, worktreePath: String?) async throws -> V2GitWorktreeBindResult {
        let gen = requestGeneration
        let params: [String: Any] = [
            "session_id": sessionId,
            "worktree_path": worktreePath as Any? ?? NSNull(),
        ]
        let res = try await callRpc("v2.git.worktree.bind_session", params: params, as: V2GitWorktreeBindResult.self)
        if gen == requestGeneration, let idx = sessions.firstIndex(where: { $0.sessionId == res.session.sessionId }) {
            sessions[idx] = res.session
        }
        return res
    }

    func listBranches(projectId: String, sessionId: String? = nil) async throws -> V2GitBranchesResult {
        var params: [String: Any] = ["project_id": projectId]
        if let sessionId { params["session_id"] = sessionId }
        return try await callRpc("v2.git.branches", params: params, as: V2GitBranchesResult.self)
    }

    func gitCheckout(
        projectId: String,
        sessionId: String? = nil,
        branch: String,
        create: Bool = false,
        baseRef: String? = nil
    ) async throws -> V2GitCheckoutResult {
        if let err = WorkbenchLogic.validateBranchName(branch) {
            throw SyncTransportError.invalid(message: err)
        }
        var params: [String: Any] = [
            "project_id": projectId,
            "branch": branch,
            "create": create,
        ]
        if let sessionId { params["session_id"] = sessionId }
        if let baseRef, !baseRef.isEmpty { params["base_ref"] = baseRef }
        return try await callRpc("v2.git.checkout", params: params, as: V2GitCheckoutResult.self)
    }

    func gitCommit(
        projectId: String,
        sessionId: String? = nil,
        message: String,
        stageAll: Bool
    ) async throws -> V2GitCommitResult {
        let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw SyncTransportError.invalid(message: "提交说明不能为空")
        }
        var params: [String: Any] = [
            "project_id": projectId,
            "message": trimmed,
            "stage_all": stageAll,
        ]
        if let sessionId { params["session_id"] = sessionId }
        return try await callRpc("v2.git.commit", params: params, as: V2GitCommitResult.self)
    }

    func gitPush(
        projectId: String,
        sessionId: String? = nil,
        remote: String? = nil,
        setUpstream: Bool = true
    ) async throws -> V2GitPushResult {
        var params: [String: Any] = [
            "project_id": projectId,
            "set_upstream": setUpstream,
        ]
        if let sessionId { params["session_id"] = sessionId }
        if let remote, !remote.isEmpty { params["remote"] = remote }
        return try await callRpc("v2.git.push", params: params, as: V2GitPushResult.self)
    }

    func gitPull(projectId: String, sessionId: String? = nil) async throws -> V2GitPullResult {
        var params: [String: Any] = ["project_id": projectId]
        if let sessionId { params["session_id"] = sessionId }
        return try await callRpc("v2.git.pull", params: params, as: V2GitPullResult.self)
    }

    // MARK: - GitHub Workflows

    func githubStatus(projectId: String, sessionId: String? = nil) async throws -> V2GithubStatus {
        var params: [String: Any] = ["project_id": projectId]
        if let sessionId { params["session_id"] = sessionId }
        return try await callRpc("v2.github.status", params: params, as: V2GithubStatus.self)
    }

    func listPullRequests(projectId: String, state: String = "open", limit: Int = 30) async throws -> V2GithubPrListResult {
        try await callRpc(
            "v2.github.pr.list",
            params: ["project_id": projectId, "state": state, "limit": limit],
            as: V2GithubPrListResult.self
        )
    }

    func createPullRequest(
        projectId: String,
        sessionId: String? = nil,
        title: String,
        body: String,
        base: String? = nil,
        draft: Bool = false,
        pushFirst: Bool = false
    ) async throws -> V2GithubPrCreateResult {
        let trimmedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedTitle.isEmpty else {
            throw SyncTransportError.invalid(message: "PR 标题不能为空")
        }
        var params: [String: Any] = [
            "project_id": projectId,
            "title": trimmedTitle,
            "body": body,
            "draft": draft,
            "push_first": pushFirst,
        ]
        if let sessionId { params["session_id"] = sessionId }
        if let base, !base.isEmpty { params["base"] = base }
        return try await callRpc("v2.github.pr.create", params: params, as: V2GithubPrCreateResult.self)
    }

    func mergePullRequest(
        projectId: String,
        number: Int,
        method: V2GithubMergeMethod,
        deleteBranch: Bool,
        headSha: String
    ) async throws -> V2GithubPrMergeResult {
        let sha = headSha.trimmingCharacters(in: .whitespacesAndNewlines)
        guard sha.count == 40 else {
            throw SyncTransportError.invalid(message: "合并 PR 必须提供完整的 40 位 head_sha")
        }
        return try await callRpc(
            "v2.github.pr.merge",
            params: [
                "project_id": projectId,
                "number": number,
                "method": method.rawValue,
                "delete_branch": deleteBranch,
                "head_sha": sha,
            ],
            as: V2GithubPrMergeResult.self
        )
    }

    func checkoutPullRequest(
        projectId: String,
        number: Int,
        asWorktree: Bool = true,
        sessionId: String? = nil
    ) async throws -> V2GithubPrCheckoutResult {
        let gen = requestGeneration
        var params: [String: Any] = [
            "project_id": projectId,
            "number": number,
            "as_worktree": asWorktree,
        ]
        if let sessionId { params["session_id"] = sessionId }
        let res = try await callRpc("v2.github.pr.checkout", params: params, as: V2GithubPrCheckoutResult.self)
        if gen == requestGeneration,
           let updated = res.session,
           let idx = sessions.firstIndex(where: { $0.sessionId == updated.sessionId }) {
            sessions[idx] = updated
        }
        return res
    }

    func listIssues(projectId: String, state: String = "open", limit: Int = 30) async throws -> V2GithubIssueListResult {
        try await callRpc(
            "v2.github.issue.list",
            params: ["project_id": projectId, "state": state, "limit": limit],
            as: V2GithubIssueListResult.self
        )
    }

    func getChecks(projectId: String, prNumber: Int? = nil, sessionId: String? = nil) async throws -> V2GithubChecksResult {
        var params: [String: Any] = ["project_id": projectId]
        if let prNumber { params["pr_number"] = prNumber }
        if let sessionId { params["session_id"] = sessionId }
        return try await callRpc("v2.github.checks", params: params, as: V2GithubChecksResult.self)
    }
}
