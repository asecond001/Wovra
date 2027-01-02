import Foundation
import UIKit

// MARK: - V2 Workbench Models (Desktop Parity)

struct V2Project: Codable, Equatable, Hashable, Sendable {
    let projectId: String
    let name: String
    let repoPath: String
    let gitRoot: String?
    let defaultBranch: String?
    let repoIdentity: String?
    let sensitivity: String
    let subscriptionMode: String
    let defaultHarness: String
    let defaultModel: String?
    let defaultEffort: String?
    let sortOrder: Int64
    let collapsed: Bool
    let archived: Bool
    let version: UInt64
    let policyVersion: UInt64?
    let createdAtMs: UInt64
    let updatedAtMs: UInt64

    var isHighSensitivity: Bool {
        sensitivity == "high_sensitivity"
    }

    enum CodingKeys: String, CodingKey {
        case projectId = "project_id"
        case name
        case repoPath = "repo_path"
        case gitRoot = "git_root"
        case defaultBranch = "default_branch"
        case repoIdentity = "repo_identity"
        case sensitivity
        case subscriptionMode = "subscription_mode"
        case defaultHarness = "default_harness"
        case defaultModel = "default_model"
        case defaultEffort = "default_effort"
        case sortOrder = "sort_order"
        case collapsed
        case archived
        case version
        case policyVersion = "policy_version"
        case createdAtMs = "created_at_ms"
        case updatedAtMs = "updated_at_ms"
    }
}

struct V2Session: Codable, Equatable, Hashable, Sendable {
    let sessionId: String
    let projectId: String
    let title: String
    let harness: String
    let model: String?
    let effort: String?
    let branchName: String?
    let worktreePath: String?
    let status: String
    let importedFrom: String?
    let externalSessionId: String?
    let archived: Bool
    let version: UInt64
    let runtimeVersion: UInt64
    let createdAtMs: UInt64
    let updatedAtMs: UInt64
    let lastTurnAtMs: UInt64?

    var isWorktreeBound: Bool {
        guard let wp = worktreePath?.trimmingCharacters(in: .whitespacesAndNewlines) else { return false }
        return !wp.isEmpty
    }

    enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case projectId = "project_id"
        case title
        case harness
        case model
        case effort
        case branchName = "branch_name"
        case worktreePath = "worktree_path"
        case status
        case importedFrom = "imported_from"
        case externalSessionId = "external_session_id"
        case archived
        case version
        case runtimeVersion = "runtime_version"
        case createdAtMs = "created_at_ms"
        case updatedAtMs = "updated_at_ms"
        case lastTurnAtMs = "last_turn_at_ms"
    }
}

struct V2GitSnapshot: Codable, Equatable, Sendable {
    let isGitRepo: Bool
    let gitRoot: String?
    let branch: String?
    let headSha: String?
    let unbornHead: Bool?
    let repoIdentity: String?
    let statusOk: Bool?
    let statusError: String?
    let statusShort: [String]
    let diffStat: String
    let changedFiles: [String]
    let untrackedFiles: [String]?
    let totalChangedCount: Int?
    let totalUntrackedCount: Int?
    let truncated: Bool?

    var totalDirtyCount: Int {
        (totalChangedCount ?? changedFiles.count) + (totalUntrackedCount ?? (untrackedFiles?.count ?? 0))
    }

    enum CodingKeys: String, CodingKey {
        case isGitRepo = "is_git_repo"
        case gitRoot = "git_root"
        case branch
        case headSha = "head_sha"
        case unbornHead = "unborn_head"
        case repoIdentity = "repo_identity"
        case statusOk = "status_ok"
        case statusError = "status_error"
        case statusShort = "status_short"
        case diffStat = "diff_stat"
        case changedFiles = "changed_files"
        case untrackedFiles = "untracked_files"
        case totalChangedCount = "total_changed_count"
        case totalUntrackedCount = "total_untracked_count"
        case truncated
    }
}

struct V2ProjectGitStatusResponse: Codable, Equatable, Sendable {
    let projectId: String
    let workDir: String?
    let git: V2GitSnapshot

    enum CodingKeys: String, CodingKey {
        case projectId = "project_id"
        case workDir = "work_dir"
        case git
    }
}

struct V2GitWorktree: Codable, Equatable, Sendable {
    let path: String
    let headSha: String?
    let branch: String?
    let detached: Bool
    let bare: Bool
    let locked: Bool
    let prunable: Bool
    let isMain: Bool
    let isManaged: Bool
    let isTeam: Bool
    let dirty: Bool
    let dirtyCount: Int
    let dirtyUnknown: Bool
    let linkedSessionIds: [String]

    enum CodingKeys: String, CodingKey {
        case path
        case headSha = "head_sha"
        case branch
        case detached
        case bare
        case locked
        case prunable
        case isMain = "is_main"
        case isManaged = "is_managed"
        case isTeam = "is_team"
        case dirty
        case dirtyCount = "dirty_count"
        case dirtyUnknown = "dirty_unknown"
        case linkedSessionIds = "linked_session_ids"
    }
}

struct V2GitWorktreeCreateResult: Codable, Equatable, Sendable {
    let projectId: String
    let worktree: V2GitWorktree
    let session: V2Session?
    let git: V2GitSnapshot

    enum CodingKeys: String, CodingKey {
        case projectId = "project_id"
        case worktree
        case session
        case git
    }
}

struct V2GitWorktreeRemoveResult: Codable, Equatable, Sendable {
    let projectId: String
    let removed: Bool
    let worktreePath: String
    let unboundSessionIds: [String]
    let branchDeleted: Bool
    let branchDeleteError: String?

    enum CodingKeys: String, CodingKey {
        case projectId = "project_id"
        case removed
        case worktreePath = "worktree_path"
        case unboundSessionIds = "unbound_session_ids"
        case branchDeleted = "branch_deleted"
        case branchDeleteError = "branch_delete_error"
    }
}

struct V2GitWorktreeBindResult: Codable, Equatable, Sendable {
    let session: V2Session
    let workDir: String
    let git: V2GitSnapshot

    enum CodingKeys: String, CodingKey {
        case session
        case workDir = "work_dir"
        case git
    }
}

struct V2GitBranch: Codable, Equatable, Sendable {
    let name: String
    let isRemote: Bool
    let isCurrent: Bool
    let upstream: String?
    let ahead: Int
    let behind: Int
    let worktreePath: String?

    enum CodingKeys: String, CodingKey {
        case name
        case isRemote = "is_remote"
        case isCurrent = "is_current"
        case upstream
        case ahead
        case behind
        case worktreePath = "worktree_path"
    }
}

struct V2GitBranchesResult: Codable, Equatable, Sendable {
    let projectId: String
    let workDir: String
    let current: String?
    let branches: [V2GitBranch]

    enum CodingKeys: String, CodingKey {
        case projectId = "project_id"
        case workDir = "work_dir"
        case current
        case branches
    }
}

struct V2GitCheckoutResult: Codable, Equatable, Sendable {
    let projectId: String
    let workDir: String
    let branch: String?
    let git: V2GitSnapshot

    enum CodingKeys: String, CodingKey {
        case projectId = "project_id"
        case workDir = "work_dir"
        case branch
        case git
    }
}

struct V2GitCommitResult: Codable, Equatable, Sendable {
    let projectId: String
    let workDir: String
    let commitSha: String
    let branch: String?
    let git: V2GitSnapshot

    enum CodingKeys: String, CodingKey {
        case projectId = "project_id"
        case workDir = "work_dir"
        case commitSha = "commit_sha"
        case branch
        case git
    }
}

struct V2GitPushResult: Codable, Equatable, Sendable {
    let ok: Bool
    let projectId: String
    let workDir: String
    let remote: String
    let branch: String
    let output: String
    let git: V2GitSnapshot

    enum CodingKeys: String, CodingKey {
        case ok
        case projectId = "project_id"
        case workDir = "work_dir"
        case remote
        case branch
        case output
        case git
    }
}

struct V2GitPullResult: Codable, Equatable, Sendable {
    let ok: Bool
    let projectId: String
    let workDir: String
    let output: String
    let git: V2GitSnapshot

    enum CodingKeys: String, CodingKey {
        case ok
        case projectId = "project_id"
        case workDir = "work_dir"
        case output
        case git
    }
}

// MARK: - GitHub Models

enum V2GithubMergeMethod: String, CaseIterable, Codable, Sendable {
    case squash
    case merge
    case rebase

    var displayLabel: String {
        switch self {
        case .squash: return "压缩合并 (squash)"
        case .merge: return "普通合并 (merge)"
        case .rebase: return "变基合并 (rebase)"
        }
    }
}

struct V2GithubChecksSummary: Codable, Equatable, Sendable {
    let total: Int
    let passed: Int
    let failed: Int
    let pending: Int
}

struct V2GithubCheckRun: Codable, Equatable, Sendable {
    let name: String
    let status: String
    let conclusion: String?
    let detailsUrl: String?

    enum CodingKeys: String, CodingKey {
        case name
        case status
        case conclusion
        case detailsUrl = "details_url"
    }
}

struct V2GithubPrSummary: Codable, Equatable, Sendable {
    let number: Int
    let title: String
    let url: String
    let state: String
    let isDraft: Bool
    let baseRef: String
    let headRef: String
    let headSha: String?
    let mergeable: String
    let reviewDecision: String?
    let author: String?
    let updatedAt: String?
    let checksSummary: V2GithubChecksSummary

    enum CodingKeys: String, CodingKey {
        case number
        case title
        case url
        case state
        case isDraft = "is_draft"
        case baseRef = "base_ref"
        case headRef = "head_ref"
        case headSha = "head_sha"
        case mergeable
        case reviewDecision = "review_decision"
        case author
        case updatedAt = "updated_at"
        case checksSummary = "checks_summary"
    }
}

struct V2GithubStatus: Codable, Equatable, Sendable {
    let projectId: String
    let ghInstalled: Bool
    let ghAuthenticated: Bool
    let repoSlug: String?
    let currentBranch: String?
    let currentPr: V2GithubPrSummary?
    let error: String?

    enum CodingKeys: String, CodingKey {
        case projectId = "project_id"
        case ghInstalled = "gh_installed"
        case ghAuthenticated = "gh_authenticated"
        case repoSlug = "repo_slug"
        case currentBranch = "current_branch"
        case currentPr = "current_pr"
        case error
    }
}

struct V2GithubPrListResult: Codable, Equatable, Sendable {
    let projectId: String
    let repoSlug: String?
    let prs: [V2GithubPrSummary]

    enum CodingKeys: String, CodingKey {
        case projectId = "project_id"
        case repoSlug = "repo_slug"
        case prs
    }
}

struct V2GithubPrCreateResult: Codable, Equatable, Sendable {
    let url: String
    let pr: V2GithubPrSummary?
}

struct V2GithubPrMergeResult: Codable, Equatable, Sendable {
    let merged: Bool
    let number: Int
    let method: String
    let output: String
}

struct V2GithubPrCheckoutResult: Codable, Equatable, Sendable {
    let prNumber: Int
    let branch: String?
    let worktreePath: String?
    let session: V2Session?
    let git: V2GitSnapshot

    enum CodingKeys: String, CodingKey {
        case prNumber = "pr_number"
        case branch
        case worktreePath = "worktree_path"
        case session
        case git
    }
}

struct V2GithubIssueSummary: Codable, Equatable, Sendable {
    let number: Int
    let title: String
    let url: String
    let state: String
    let author: String?
    let labels: [String]
    let updatedAt: String?

    enum CodingKeys: String, CodingKey {
        case number
        case title
        case url
        case state
        case author
        case labels
        case updatedAt = "updated_at"
    }
}

struct V2GithubIssueListResult: Codable, Equatable, Sendable {
    let projectId: String
    let repoSlug: String?
    let issues: [V2GithubIssueSummary]

    enum CodingKeys: String, CodingKey {
        case projectId = "project_id"
        case repoSlug = "repo_slug"
        case issues
    }
}

struct V2GithubChecksResult: Codable, Equatable, Sendable {
    let prNumber: Int?
    let url: String?
    let summary: V2GithubChecksSummary
    let checks: [V2GithubCheckRun]

    enum CodingKeys: String, CodingKey {
        case prNumber = "pr_number"
        case url
        case summary
        case checks
    }
}

// MARK: - Attachment & Turn Models

struct V2Attachment: Codable, Equatable, Hashable, Sendable {
    let attachmentId: String
    let sessionId: String
    let projectId: String
    let turnId: String?
    let filename: String
    let mimeType: String
    let byteSize: UInt64
    let sha256: String
    let isImage: Bool
    let width: UInt32?
    let height: UInt32?
    let createdAtMs: UInt64

    enum CodingKeys: String, CodingKey {
        case attachmentId = "attachment_id"
        case sessionId = "session_id"
        case projectId = "project_id"
        case turnId = "turn_id"
        case filename
        case mimeType = "mime_type"
        case byteSize = "byte_size"
        case sha256
        case isImage = "is_image"
        case width
        case height
        case createdAtMs = "created_at_ms"
    }
}

struct V2UploadBeginResult: Codable, Equatable, Sendable {
    let uploadId: String
    let chunkSize: Int

    enum CodingKeys: String, CodingKey {
        case uploadId = "upload_id"
        case chunkSize = "chunk_size"
    }
}

struct V2UploadChunkResult: Codable, Equatable, Sendable {
    let uploadId: String
    let receivedBytes: UInt64
    let totalBytes: UInt64

    enum CodingKeys: String, CodingKey {
        case uploadId = "upload_id"
        case receivedBytes = "received_bytes"
        case totalBytes = "total_bytes"
    }
}

struct V2AttachmentReadChunk: Codable, Equatable, Sendable {
    let attachment: V2Attachment
    let dataB64: String
    let offset: UInt64
    let nextOffset: UInt64
    let totalBytes: UInt64
    let eof: Bool

    enum CodingKeys: String, CodingKey {
        case attachment
        case dataB64 = "data_b64"
        case offset
        case nextOffset = "next_offset"
        case totalBytes = "total_bytes"
        case eof
    }
}

struct V2Turn: Codable, Equatable, Sendable {
    let turnId: String
    let sessionId: String
    let ord: UInt64
    let prompt: String
    let status: String
    let harness: String?
    let model: String?
    let effort: String?
    let summary: String
    let createdAtMs: UInt64
    let finishedAtMs: UInt64?
    let attachments: [V2Attachment]?

    enum CodingKeys: String, CodingKey {
        case turnId = "turn_id"
        case sessionId = "session_id"
        case ord
        case prompt
        case status
        case harness
        case model
        case effort
        case summary
        case createdAtMs = "created_at_ms"
        case finishedAtMs = "finished_at_ms"
        case attachments
    }
}

struct V2TurnList: Codable, Equatable, Sendable {
    let sessionId: String
    let turns: [V2Turn]
    let hasMore: Bool
    let runsLocally: Bool
    let handoffPending: Bool

    enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case turns
        case hasMore = "has_more"
        case runsLocally = "runs_locally"
        case handoffPending = "handoff_pending"
    }
}

// MARK: - Model / Harness Catalog Models

struct V2HarnessDescriptor: Codable, Equatable, Sendable {
    let id: String
    let displayName: String
    let installed: Bool
    let authenticated: Bool
    let supportsSteer: Bool
    let supportsStreaming: Bool
    let defaultModel: String?

    enum CodingKeys: String, CodingKey {
        case id
        case displayName = "display_name"
        case installed
        case authenticated
        case supportsSteer = "supports_steer"
        case supportsStreaming = "supports_streaming"
        case defaultModel = "default_model"
    }
}

struct V2ModelDescriptor: Codable, Equatable, Sendable {
    let harness: String
    let modelId: String
    let displayName: String
    let supportsThinking: Bool
    let effortLevels: [String]
    let defaultEffort: String?
    let contextWindow: UInt64?
    let supportsVision: Bool
    let supportsSteer: Bool
    let available: Bool
    let unavailableReason: String?
    let verification: String

    enum CodingKeys: String, CodingKey {
        case harness
        case modelId = "model_id"
        case displayName = "display_name"
        case supportsThinking = "supports_thinking"
        case effortLevels = "effort_levels"
        case defaultEffort = "default_effort"
        case contextWindow = "context_window"
        case supportsVision = "supports_vision"
        case supportsSteer = "supports_steer"
        case available
        case unavailableReason = "unavailable_reason"
        case verification
    }
}

struct V2ModelAlias: Codable, Equatable, Sendable {
    let alias: String
    let harness: String
    let modelId: String
    let effort: String?
    let description: String
    let builtin: Bool
    let updatedAtMs: UInt64

    enum CodingKeys: String, CodingKey {
        case alias
        case harness
        case modelId = "model_id"
        case effort
        case description
        case builtin
        case updatedAtMs = "updated_at_ms"
    }
}

struct V2RuntimeCatalog: Codable, Equatable, Sendable {
    let harnesses: [V2HarnessDescriptor]
    let models: [V2ModelDescriptor]
    let aliases: [V2ModelAlias]
}

struct V2SessionSwitch: Codable, Equatable, Sendable {
    let id: Int64
    let sessionId: String
    let fromHarness: String
    let fromModel: String?
    let fromEffort: String?
    let toHarness: String
    let toModel: String?
    let toEffort: String?
    let switchKind: String
    let freshSessionRequired: Bool
    let handoffId: String?
    let changedFilesCount: Int
    let summary: String
    let createdAtMs: UInt64

    enum CodingKeys: String, CodingKey {
        case id
        case sessionId = "session_id"
        case fromHarness = "from_harness"
        case fromModel = "from_model"
        case fromEffort = "from_effort"
        case toHarness = "to_harness"
        case toModel = "to_model"
        case toEffort = "to_effort"
        case switchKind = "switch_kind"
        case freshSessionRequired = "fresh_session_required"
        case handoffId = "handoff_id"
        case changedFilesCount = "changed_files_count"
        case summary
        case createdAtMs = "created_at_ms"
    }
}

struct V2SwitchRuntimeResult: Codable, Equatable, Sendable {
    let session: V2Session
    let `switch`: V2SessionSwitch
}

// MARK: - Pure Logic Helpers (Desktop Parity)

enum WorkbenchLogic {
    static let maxAttachmentsPerTurn: Int = 10
    static let maxAttachmentBytes: UInt64 = 20 * 1024 * 1024
    static let directUploadThresholdBytes: UInt64 = 1024 * 1024
    static let chunkSizeBytes: Int = 1024 * 1024

    struct RankedProject: Equatable, Sendable {
        let project: V2Project
        let sessionCount: Int
        let latestActivityMs: UInt64
        let isLastOpened: Bool
    }

    /// Ranks non-archived projects for the startup Project Chooser, promoting `lastProjectId`
    /// to the top and ordering remaining projects by latest conversation activity / update time.
    static func rankStartupProjects(
        projects: [V2Project],
        sessions: [V2Session],
        lastProjectId: String?
    ) -> [RankedProject] {
        let activeSessions = sessions.filter { !$0.archived }
        var countByProject: [String: Int] = [:]
        var latestByProject: [String: UInt64] = [:]
        for s in activeSessions {
            countByProject[s.projectId, default: 0] += 1
            let ts = max(s.lastTurnAtMs ?? 0, s.updatedAtMs)
            latestByProject[s.projectId] = max(latestByProject[s.projectId] ?? 0, ts)
        }

        let activeProjects = projects.filter { !$0.archived }
        let items = activeProjects.map { p in
            RankedProject(
                project: p,
                sessionCount: countByProject[p.projectId] ?? 0,
                latestActivityMs: max(latestByProject[p.projectId] ?? 0, p.updatedAtMs),
                isLastOpened: lastProjectId == p.projectId
            )
        }

        return items.sorted { lhs, rhs in
            if lhs.isLastOpened != rhs.isLastOpened { return lhs.isLastOpened }
            if lhs.latestActivityMs != rhs.latestActivityMs { return lhs.latestActivityMs > rhs.latestActivityMs }
            if lhs.project.sortOrder != rhs.project.sortOrder { return lhs.project.sortOrder < rhs.project.sortOrder }
            return lhs.project.name.localizedCaseInsensitiveCompare(rhs.project.name) == .orderedAscending
        }
    }

    /// Shortens local repository paths for compact display (`/Users/alice/Projects/Wovra` -> `~/Projects/Wovra`).
    static func shortenProjectPath(_ rawPath: String) -> String {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let normalized = trimmed.replacingOccurrences(of: "\\", with: "/")
        let components = normalized.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        var shortened = normalized
        if components.count >= 2 && (components[0] == "Users" || components[0] == "home") {
            let tail = components.dropFirst(2).joined(separator: "/")
            shortened = tail.isEmpty ? "~" : "~/\(tail)"
        }
        if shortened.count <= 44 {
            return shortened
        }
        let parts = shortened.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        if parts.count >= 4 {
            return "\(parts[0])/…/\(parts[parts.count - 2])/\(parts[parts.count - 1])"
        }
        return shortened
    }

    /// Picks the target conversation when entering a project:
    /// prefers the last opened non-archived conversation in that project, else the most recently active one.
    static func pickTargetSessionForProject(
        projectId: String,
        sessions: [V2Session],
        lastSessionIdByProject: [String: String]
    ) -> V2Session? {
        let candidates = sessions.filter { $0.projectId == projectId && !$0.archived }
        guard !candidates.isEmpty else { return nil }
        if let preferredId = lastSessionIdByProject[projectId],
           let match = candidates.first(where: { $0.sessionId == preferredId }) {
            return match
        }
        return candidates.max { a, b in
            let tsA = max(a.lastTurnAtMs ?? 0, a.updatedAtMs)
            let tsB = max(b.lastTurnAtMs ?? 0, b.updatedAtMs)
            if tsA != tsB { return tsA < tsB }
            return a.createdAtMs < b.createdAtMs
        }
    }

    static func formatAttachmentSize(_ bytes: UInt64) -> String {
        if bytes < 1024 {
            return "\(bytes) B"
        }
        let kb = Double(bytes) / 1024.0
        if kb < 1024.0 {
            return String(format: "%.1f KB", kb)
        }
        let mb = kb / 1024.0
        return String(format: "%.1f MB", mb)
    }

    /// Validates an attachment before upload (non-empty, `<= 20 MiB`, total staged `< 10`).
    static func validateAttachment(filename: String, byteSize: UInt64, currentStagedCount: Int) throws {
        let name = filename.trimmingCharacters(in: .whitespacesAndNewlines)
        if name.isEmpty {
            throw SyncTransportError.invalid(message: "文件名不能为空")
        }
        if byteSize == 0 {
            throw SyncTransportError.invalid(message: "不能上传空文件：\(name)")
        }
        if byteSize > maxAttachmentBytes {
            throw SyncTransportError.invalid(message: "文件超过 20 MB 限制：\(name)")
        }
        if currentStagedCount >= maxAttachmentsPerTurn {
            throw SyncTransportError.invalid(message: "单条消息最多附加 \(maxAttachmentsPerTurn) 个文件")
        }
    }

    /// Synthesizes prompt text when sending attachments with an empty text box.
    static func synthesizeAttachmentPrompt(text: String, attachments: [V2Attachment]) -> String {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            return trimmed
        }
        guard !attachments.isEmpty else { return "" }
        let names = attachments.map(\.filename).joined(separator: ", ")
        return "[附件: \(names)]"
    }

    /// Strict client-side Git branch name validation matching `wovrad/src/git_github.rs`.
    static func validateBranchName(_ raw: String) -> String? {
        let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if name.isEmpty || name != raw || name.count > 200 {
            return "分支名不能为空或包含首尾空白"
        }
        if name.hasPrefix("-")
            || name.hasPrefix("/")
            || name.hasSuffix("/")
            || name.hasSuffix(".")
            || name.hasSuffix(".lock")
            || name == "HEAD"
            || name == "@"
            || name.contains("..")
            || name.contains("//")
            || name.contains("@{")
            || name.contains("\\")
            || name.contains(" ")
            || name.contains("~")
            || name.contains("^")
            || name.contains(":")
            || name.contains("?")
            || name.contains("*")
            || name.contains("[")
            || name.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7f }) {
            return "分支名包含非法字符或格式：\(raw)"
        }
        return nil
    }

    /// Strictly allows only `https://github.com/...` URLs before opening externally.
    static func isSafeGitHubUrl(_ rawUrl: String) -> Bool {
        guard let comps = URLComponents(string: rawUrl.trimmingCharacters(in: .whitespacesAndNewlines)),
              comps.scheme?.lowercased() == "https",
              comps.host?.lowercased() == "github.com",
              comps.user == nil,
              comps.password == nil,
              !comps.path.isEmpty,
              comps.path != "/" else {
            return false
        }
        return true
    }

    static func effortDisplayLabel(_ effort: String) -> String {
        switch effort.lowercased() {
        case "none": return "关闭"
        case "low": return "低"
        case "medium": return "中"
        case "high": return "高"
        case "xhigh": return "极高"
        case "max": return "最大"
        default: return effort
        }
    }

    /// Derives the Git remote name from a branch's upstream ref (e.g. `"upstream/feat"` -> `"upstream"`),
    /// falling back to `"origin"` when no upstream remote is configured.
    static func resolvePushRemote(upstream: String?) -> String {
        guard let raw = upstream?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return "origin"
        }
        guard let slashIdx = raw.firstIndex(of: "/") else {
            return "origin"
        }
        let candidate = String(raw[..<slashIdx]).trimmingCharacters(in: .whitespacesAndNewlines)
        return candidate.isEmpty ? "origin" : candidate
    }

    /// Maps GitHub check run status/conclusion to concise Chinese without raw enum strings.
    static func checkConclusionDisplayLabel(status: String, conclusion: String?) -> String {
        if let conclusion = conclusion?.trimmingCharacters(in: .whitespacesAndNewlines), !conclusion.isEmpty {
            switch conclusion.uppercased() {
            case "SUCCESS": return "通过"
            case "FAILURE", "TIMED_OUT", "STARTUP_FAILURE", "ACTION_REQUIRED": return "失败"
            case "CANCELLED": return "已取消"
            case "SKIPPED", "NEUTRAL", "STALE": return "已跳过"
            default: return "已完成"
            }
        }
        switch status.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() {
        case "COMPLETED": return "已完成"
        case "QUEUED", "WAITING", "PENDING": return "排队中"
        default: return "进行中"
        }
    }
}

// MARK: - Safety Rule #9 Confirmation Builders

struct SafetyConfirmationPayload: Equatable, Sendable {
    let title: String
    let message: String
    let confirmActionTitle: String
    let isDestructive: Bool
}

enum WorkbenchConfirmations {
    static func worktreeRemove(
        repoName: String,
        worktree: V2GitWorktree,
        force: Bool,
        deleteBranch: Bool
    ) -> SafetyConfirmationPayload {
        let branchLabel = worktree.branch ?? "游离 HEAD"
        var lines: [String] = [
            "项目：\(repoName)",
            "路径：\(WorkbenchLogic.shortenProjectPath(worktree.path))",
            "分支：\(branchLabel)",
        ]
        if worktree.dirtyUnknown {
            lines.append("未提交变更：状态未知")
        } else if worktree.dirtyCount > 0 {
            lines.append("未提交变更：\(worktree.dirtyCount) 项")
        }
        if !worktree.linkedSessionIds.isEmpty {
            lines.append("关联对话：\(worktree.linkedSessionIds.count) 个将恢复为主目录")
        }
        var effects: [String] = ["删除该工作树目录"]
        if force {
            effects.append("强制丢弃未提交改动")
        }
        if deleteBranch, let br = worktree.branch {
            effects.append("删除本地分支 \(br)")
        }
        lines.append("后果：\(effects.joined(separator: "，"))，此操作不可撤销。")
        return SafetyConfirmationPayload(
            title: force ? "强制删除工作树" : "删除工作树",
            message: lines.joined(separator: "\n"),
            confirmActionTitle: force ? "强制删除" : "删除工作树",
            isDestructive: true
        )
    }

    static func gitPush(
        repoName: String,
        branch: String,
        remote: String,
        aheadCount: Int?
    ) -> SafetyConfirmationPayload {
        var lines = [
            "项目：\(repoName)",
            "目标远端：\(remote)",
            "推送分支：\(branch)",
        ]
        if let ahead = aheadCount {
            lines.append("待推送提交：\(ahead) 个")
        }
        lines.append("后果：将本地提交发布至远端仓库，可能触发远端检查或协作变更。")
        return SafetyConfirmationPayload(
            title: "推送到远端",
            message: lines.joined(separator: "\n"),
            confirmActionTitle: "确认推送",
            isDestructive: false
        )
    }

    static func prCreateWithPush(
        repoName: String,
        headBranch: String,
        baseBranch: String,
        title: String,
        isDraft: Bool
    ) -> SafetyConfirmationPayload {
        let lines = [
            "项目：\(repoName)",
            "推送并创建：\(headBranch) → \(baseBranch)",
            "PR 标题：\(title)",
            "类型：\(isDraft ? "草稿 PR" : "正式 PR")",
            "后果：会先将当前分支推送至远端，再在 GitHub 创建 PR。",
        ]
        return SafetyConfirmationPayload(
            title: "推送并创建 PR",
            message: lines.joined(separator: "\n"),
            confirmActionTitle: "推送并创建",
            isDestructive: false
        )
    }

    static func prMerge(
        repoName: String,
        pr: V2GithubPrSummary,
        method: V2GithubMergeMethod,
        deleteBranch: Bool
    ) throws -> SafetyConfirmationPayload {
        guard let headSha = pr.headSha?.trimmingCharacters(in: .whitespacesAndNewlines),
              headSha.count == 40 else {
            throw SyncTransportError.invalid(message: "缺少完整的提交哈希，无法安全合并 PR #\(pr.number)")
        }
        let shortSha = String(headSha.prefix(10))
        var lines = [
            "仓库：\(repoName)",
            "PR：#\(pr.number) \(pr.title)",
            "分支：\(pr.headRef) → \(pr.baseRef)",
            "提交校验：\(shortSha) (\(headSha))",
            "合并方式：\(method.displayLabel)",
        ]
        if deleteBranch {
            lines.append("附加操作：合并后删除远端源分支 \(pr.headRef)")
        }
        lines.append("后果：将按校验的提交哈希合并至 \(pr.baseRef)，若远端提交已变化将拒绝合并。")
        return SafetyConfirmationPayload(
            title: "合并 PR #\(pr.number)",
            message: lines.joined(separator: "\n"),
            confirmActionTitle: "确认合并",
            isDestructive: true
        )
    }
}

// MARK: - Lightweight Rich Markdown Renderer (Pure Foundation, Light/Dark Adaptive)

enum MarkdownAttributedRenderer {
    static let bodyFont = UIFont.systemFont(ofSize: 14.5, weight: .regular)
    static let boldFont = UIFont.systemFont(ofSize: 14.5, weight: .semibold)
    static let italicFont = UIFont.italicSystemFont(ofSize: 14.5)
    static let boldItalicFont: UIFont = {
        let desc = UIFont.systemFont(ofSize: 14.5).fontDescriptor.withSymbolicTraits([.traitBold, .traitItalic])
        return desc.map { UIFont(descriptor: $0, size: 14.5) } ?? UIFont.systemFont(ofSize: 14.5, weight: .semibold)
    }()
    static let inlineCodeFont = UIFont.monospacedSystemFont(ofSize: 13, weight: .regular)
    static let codeBlockFont = UIFont.monospacedSystemFont(ofSize: 12.5, weight: .regular)

    static let inlineCodeBg = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor.white.withAlphaComponent(0.10)
            : UIColor.black.withAlphaComponent(0.06)
    }

    static let codeBlockBg = UIColor { tc in
        tc.userInterfaceStyle == .dark
            ? UIColor(red: 0.055, green: 0.063, blue: 0.086, alpha: 1.0)
            : UIColor(red: 0.945, green: 0.953, blue: 0.969, alpha: 1.0)
    }

    static func render(_ markdown: String, textColor: UIColor = .label) -> NSAttributedString {
        let normalized = markdown.replacingOccurrences(of: "\r\n", with: "\n")
        let lines = normalized.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        let result = NSMutableAttributedString()

        var inCodeFence = false
        var codeBuffer: [String] = []

        func appendNewlineIfNeeded() {
            if result.length > 0 {
                result.append(NSAttributedString(string: "\n", attributes: [.font: bodyFont]))
            }
        }

        func flushCodeBlock() {
            guard !codeBuffer.isEmpty else { return }
            appendNewlineIfNeeded()
            let p = NSMutableParagraphStyle()
            p.lineSpacing = 2.5
            p.firstLineHeadIndent = 8
            p.headIndent = 8
            p.tailIndent = -8
            p.paragraphSpacingBefore = 4
            p.paragraphSpacing = 6
            let blockText = codeBuffer.joined(separator: "\n")
            result.append(NSAttributedString(
                string: blockText,
                attributes: [
                    .font: codeBlockFont,
                    .foregroundColor: textColor,
                    .backgroundColor: codeBlockBg,
                    .paragraphStyle: p,
                ]
            ))
            codeBuffer.removeAll()
        }

        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("```") {
                if inCodeFence {
                    flushCodeBlock()
                    inCodeFence = false
                } else {
                    inCodeFence = true
                }
                continue
            }

            if inCodeFence {
                codeBuffer.append(line)
                continue
            }

            appendNewlineIfNeeded()

            if let heading = parseHeading(line) {
                let p = NSMutableParagraphStyle()
                p.lineSpacing = 3
                p.paragraphSpacingBefore = 4
                p.paragraphSpacing = 3
                let size: CGFloat = heading.level == 1 ? 18 : (heading.level == 2 ? 16.5 : 15.5)
                let font = UIFont.systemFont(ofSize: size, weight: .bold)
                result.append(renderInline(heading.text, baseFont: font, textColor: textColor, paragraph: p))
            } else if let bullet = parseBullet(line) {
                let p = NSMutableParagraphStyle()
                p.lineSpacing = 3.2
                p.firstLineHeadIndent = 6
                p.headIndent = 20
                let prefix = NSAttributedString(
                    string: "\(bullet.marker) ",
                    attributes: [
                        .font: boldFont,
                        .foregroundColor: WovraTheme.accent,
                        .paragraphStyle: p,
                    ]
                )
                result.append(prefix)
                result.append(renderInline(bullet.content, baseFont: bodyFont, textColor: textColor, paragraph: p))
            } else {
                let p = NSMutableParagraphStyle()
                p.lineSpacing = 3.5
                result.append(renderInline(line, baseFont: bodyFont, textColor: textColor, paragraph: p))
            }
        }

        if inCodeFence {
            flushCodeBlock()
        }

        return result
    }

    private static func parseHeading(_ line: String) -> (level: Int, text: String)? {
        var hashes = 0
        for ch in line {
            if ch == "#" { hashes += 1 } else { break }
        }
        guard (1...6).contains(hashes) else { return nil }
        let restIdx = line.index(line.startIndex, offsetBy: hashes)
        guard restIdx < line.endIndex, line[restIdx] == " " else { return nil }
        let text = String(line[line.index(after: restIdx)...]).trimmingCharacters(in: .whitespaces)
        return (min(hashes, 3), text)
    }

    private static func parseBullet(_ line: String) -> (marker: String, content: String)? {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("- ") || trimmed.hasPrefix("* ") {
            return ("•", String(trimmed.dropFirst(2)))
        }
        if let dotRange = trimmed.range(of: ". ") {
            let prefix = trimmed[..<dotRange.lowerBound]
            if !prefix.isEmpty && prefix.count <= 3 && prefix.allSatisfy(\.isNumber) {
                return ("\(prefix).", String(trimmed[dotRange.upperBound...]))
            }
        }
        return nil
    }

    private static func renderInline(
        _ text: String,
        baseFont: UIFont,
        textColor: UIColor,
        paragraph: NSParagraphStyle
    ) -> NSAttributedString {
        let out = NSMutableAttributedString()
        let chars = Array(text)
        let n = chars.count
        var i = 0
        var plain = ""

        func flushPlain() {
            guard !plain.isEmpty else { return }
            out.append(NSAttributedString(
                string: plain,
                attributes: [
                    .font: baseFont,
                    .foregroundColor: textColor,
                    .paragraphStyle: paragraph,
                ]
            ))
            plain.removeAll(keepingCapacity: true)
        }

        while i < n {
            // Inline code: `...`
            if chars[i] == "`" {
                var j = i + 1
                while j < n && chars[j] != "`" { j += 1 }
                if j < n && j > i + 1 {
                    flushPlain()
                    let code = String(chars[(i + 1)..<j])
                    out.append(NSAttributedString(
                        string: " \(code) ",
                        attributes: [
                            .font: inlineCodeFont,
                            .foregroundColor: textColor,
                            .backgroundColor: inlineCodeBg,
                            .paragraphStyle: paragraph,
                        ]
                    ))
                    i = j + 1
                    continue
                }
            }

            // Bold + Italic: ***...***
            if i + 2 < n && chars[i] == "*" && chars[i + 1] == "*" && chars[i + 2] == "*" {
                if let end = findClosing(chars, from: i + 3, marker: "***") {
                    flushPlain()
                    let content = String(chars[(i + 3)..<end])
                    out.append(NSAttributedString(
                        string: content,
                        attributes: [
                            .font: boldItalicFont,
                            .foregroundColor: textColor,
                            .paragraphStyle: paragraph,
                        ]
                    ))
                    i = end + 3
                    continue
                }
            }

            // Bold: **...**
            if i + 1 < n && chars[i] == "*" && chars[i + 1] == "*" {
                if let end = findClosing(chars, from: i + 2, marker: "**") {
                    flushPlain()
                    let content = String(chars[(i + 2)..<end])
                    out.append(NSAttributedString(
                        string: content,
                        attributes: [
                            .font: boldFont,
                            .foregroundColor: textColor,
                            .paragraphStyle: paragraph,
                        ]
                    ))
                    i = end + 2
                    continue
                }
            }

            // Italic: *...*
            if chars[i] == "*" && (i + 1 < n && chars[i + 1] != " ") {
                if let end = findClosing(chars, from: i + 1, marker: "*"), end > i + 1 {
                    flushPlain()
                    let content = String(chars[(i + 1)..<end])
                    out.append(NSAttributedString(
                        string: content,
                        attributes: [
                            .font: italicFont,
                            .foregroundColor: textColor,
                            .paragraphStyle: paragraph,
                        ]
                    ))
                    i = end + 1
                    continue
                }
            }

            plain.append(chars[i])
            i += 1
        }
        flushPlain()
        return out
    }

    private static func findClosing(_ chars: [Character], from start: Int, marker: String) -> Int? {
        let m = Array(marker)
        let mLen = m.count
        guard start + mLen <= chars.count else { return nil }
        var idx = start
        while idx + mLen <= chars.count {
            var matched = true
            for k in 0..<mLen {
                if chars[idx + k] != m[k] {
                    matched = false
                    break
                }
            }
            if matched { return idx }
            idx += 1
        }
        return nil
    }
}
