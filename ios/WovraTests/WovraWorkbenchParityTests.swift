import XCTest
import UIKit
@testable import Wovra

private final class StubIdentityStore: IdentityStore {
    private var stored: PairedIdentity?
    init(initial: PairedIdentity? = nil) { self.stored = initial }
    func save(_ identity: PairedIdentity) throws { stored = identity }
    func load() throws -> PairedIdentity? { stored }
    func delete() throws { stored = nil }
    func hasIdentity() -> Bool { stored != nil }
}

final class WovraWorkbenchParityTests: XCTestCase {

    // MARK: - Helpers

    private func makeProject(
        id: String,
        name: String,
        path: String = "/Users/tester/Projects/Wovra",
        updatedAtMs: UInt64 = 1_000,
        sortOrder: Int64 = 0,
        archived: Bool = false
    ) -> V2Project {
        V2Project(
            projectId: id,
            name: name,
            repoPath: path,
            gitRoot: path,
            defaultBranch: "main",
            repoIdentity: "git-\(id)",
            sensitivity: "standard",
            subscriptionMode: "smooth_attended",
            defaultHarness: "antigravity",
            defaultModel: "gemini-4-neon-high",
            defaultEffort: "high",
            sortOrder: sortOrder,
            collapsed: false,
            archived: archived,
            version: 1,
            policyVersion: 1,
            createdAtMs: 500,
            updatedAtMs: updatedAtMs
        )
    }

    private func makeSession(
        id: String,
        projectId: String,
        title: String,
        updatedAtMs: UInt64 = 1_000,
        lastTurnAtMs: UInt64? = nil,
        archived: Bool = false
    ) -> V2Session {
        V2Session(
            sessionId: id,
            projectId: projectId,
            title: title,
            harness: "antigravity",
            model: "gemini-4-neon-high",
            effort: "high",
            branchName: "main",
            worktreePath: nil,
            status: "idle",
            importedFrom: nil,
            externalSessionId: nil,
            archived: archived,
            version: 1,
            runtimeVersion: 1,
            createdAtMs: 500,
            updatedAtMs: updatedAtMs,
            lastTurnAtMs: lastTurnAtMs
        )
    }

    // MARK: - 1. Project Ranking, Path Shortening, Target Session Picking

    func testStartupProjectRankingPromotesLastProjectAndOrdersByActivity() {
        let pA = makeProject(id: "p-a", name: "Alpha", updatedAtMs: 1_000)
        let pB = makeProject(id: "p-b", name: "Beta", updatedAtMs: 2_000)
        let pC = makeProject(id: "p-c", name: "Gamma", updatedAtMs: 500)
        let pArchived = makeProject(id: "p-z", name: "Archived", updatedAtMs: 9_999, archived: true)

        let sessions = [
            makeSession(id: "s1", projectId: "p-a", title: "Old", updatedAtMs: 1_100, lastTurnAtMs: 5_000),
            makeSession(id: "s2", projectId: "p-a", title: "Second", updatedAtMs: 1_200),
            makeSession(id: "s3", projectId: "p-b", title: "Beta Chat", updatedAtMs: 2_500, lastTurnAtMs: 3_000),
        ]

        let ranked = WorkbenchLogic.rankStartupProjects(
            projects: [pA, pB, pC, pArchived],
            sessions: sessions,
            lastProjectId: "p-c"
        )

        XCTAssertEqual(ranked.map(\.project.projectId), ["p-c", "p-a", "p-b"])
        XCTAssertTrue(ranked[0].isLastOpened)
        XCTAssertEqual(ranked[1].sessionCount, 2)
        XCTAssertEqual(ranked[1].latestActivityMs, 5_000)
        XCTAssertEqual(ranked[2].sessionCount, 1)
    }

    func testShortenProjectPath() {
        XCTAssertEqual(
            WorkbenchLogic.shortenProjectPath("/Users/alice/Projects/Wovra"),
            "~/Projects/Wovra"
        )
        let longPath = "/Users/alice/workspace/organization/very-long-sub-folder/services/wovra-mobile"
        let shortened = WorkbenchLogic.shortenProjectPath(longPath)
        XCTAssertTrue(shortened.hasPrefix("~/…/"))
        XCTAssertTrue(shortened.hasSuffix("services/wovra-mobile"))
    }

    func testPickTargetSessionPrefersLastOpenedThenMostRecent() {
        let s1 = makeSession(id: "s1", projectId: "p1", title: "Older", updatedAtMs: 1_000, lastTurnAtMs: 1_500)
        let s2 = makeSession(id: "s2", projectId: "p1", title: "Newer", updatedAtMs: 2_000, lastTurnAtMs: 4_000)
        let sArch = makeSession(id: "s3", projectId: "p1", title: "Archived", updatedAtMs: 9_000, archived: true)

        let pickedLast = WorkbenchLogic.pickTargetSessionForProject(
            projectId: "p1",
            sessions: [s1, s2, sArch],
            lastSessionIdByProject: ["p1": "s1"]
        )
        XCTAssertEqual(pickedLast?.sessionId, "s1")

        let pickedRecent = WorkbenchLogic.pickTargetSessionForProject(
            projectId: "p1",
            sessions: [s1, s2, sArch],
            lastSessionIdByProject: ["p1": "s3"] // archived must be ignored
        )
        XCTAssertEqual(pickedRecent?.sessionId, "s2")
    }

    // MARK: - 2. Branch Validation & Safety Rule #9 Confirmations

    func testBranchValidationAndSafeGitHubUrl() {
        XCTAssertNil(WorkbenchLogic.validateBranchName("feat/ios-parity"))
        XCTAssertNotNil(WorkbenchLogic.validateBranchName(""))
        XCTAssertNotNil(WorkbenchLogic.validateBranchName("-leading-dash"))
        XCTAssertNotNil(WorkbenchLogic.validateBranchName("bad..branch"))
        XCTAssertNotNil(WorkbenchLogic.validateBranchName("has space"))
        XCTAssertNotNil(WorkbenchLogic.validateBranchName("HEAD"))
        XCTAssertNotNil(WorkbenchLogic.validateBranchName("branch.lock"))

        XCTAssertTrue(WorkbenchLogic.isSafeGitHubUrl("https://github.com/wovra/Wovra/pull/42"))
        XCTAssertFalse(WorkbenchLogic.isSafeGitHubUrl("http://github.com/wovra/Wovra/pull/42"))
        XCTAssertFalse(WorkbenchLogic.isSafeGitHubUrl("https://evil.example.com/wovra/Wovra"))
        XCTAssertFalse(WorkbenchLogic.isSafeGitHubUrl("javascript:alert(1)"))
    }

    func testSafetyConfirmationPayloadsIncludeRequiredTargetsAndConsequences() throws {
        let wt = V2GitWorktree(
            path: "/Users/alice/wovra-wt/feat-ios",
            headSha: String(repeating: "a", count: 40),
            branch: "feat/ios",
            detached: false,
            bare: false,
            locked: false,
            prunable: false,
            isMain: false,
            isManaged: true,
            isTeam: false,
            dirty: true,
            dirtyCount: 3,
            dirtyUnknown: false,
            linkedSessionIds: ["s1"]
        )
        let wtConfirm = WorkbenchConfirmations.worktreeRemove(
            repoName: "Wovra",
            worktree: wt,
            force: true,
            deleteBranch: true
        )
        XCTAssertTrue(wtConfirm.isDestructive)
        XCTAssertTrue(wtConfirm.message.contains("Wovra"))
        XCTAssertTrue(wtConfirm.message.contains("feat/ios"))
        XCTAssertTrue(wtConfirm.message.contains("3 项"))
        XCTAssertTrue(wtConfirm.message.contains("强制丢弃"))

        let pushConfirm = WorkbenchConfirmations.gitPush(
            repoName: "wovra/Wovra",
            branch: "feat/ios",
            remote: "origin",
            aheadCount: 2
        )
        XCTAssertTrue(pushConfirm.message.contains("wovra/Wovra"))
        XCTAssertTrue(pushConfirm.message.contains("origin"))
        XCTAssertTrue(pushConfirm.message.contains("feat/ios"))
        XCTAssertTrue(pushConfirm.message.contains("2 个"))

        let validSha = String(repeating: "f", count: 40)
        let prValid = V2GithubPrSummary(
            number: 88,
            title: "iOS Parity",
            url: "https://github.com/wovra/Wovra/pull/88",
            state: "OPEN",
            isDraft: false,
            baseRef: "main",
            headRef: "feat/ios",
            headSha: validSha,
            mergeable: "MERGEABLE",
            reviewDecision: "APPROVED",
            author: "alice",
            updatedAt: nil,
            checksSummary: V2GithubChecksSummary(total: 2, passed: 2, failed: 0, pending: 0)
        )
        let mergeConfirm = try WorkbenchConfirmations.prMerge(
            repoName: "wovra/Wovra",
            pr: prValid,
            method: .squash,
            deleteBranch: true
        )
        XCTAssertTrue(mergeConfirm.isDestructive)
        XCTAssertTrue(mergeConfirm.message.contains("#88"))
        XCTAssertTrue(mergeConfirm.message.contains(validSha))
        XCTAssertTrue(mergeConfirm.message.contains("squash"))
        XCTAssertTrue(mergeConfirm.message.contains("main"))

        let prMissingSha = V2GithubPrSummary(
            number: 89,
            title: "Missing SHA",
            url: "https://github.com/wovra/Wovra/pull/89",
            state: "OPEN",
            isDraft: false,
            baseRef: "main",
            headRef: "feat/x",
            headSha: nil,
            mergeable: "UNKNOWN",
            reviewDecision: nil,
            author: nil,
            updatedAt: nil,
            checksSummary: V2GithubChecksSummary(total: 0, passed: 0, failed: 0, pending: 0)
        )
        XCTAssertThrowsError(try WorkbenchConfirmations.prMerge(
            repoName: "wovra/Wovra",
            pr: prMissingSha,
            method: .squash,
            deleteBranch: false
        ))
    }

    // MARK: - 3. Attachment Validation, Chunked Upload/Read, Turn Bind/Unbind Rollback

    func testAttachmentValidationAndPromptSynthesis() {
        XCTAssertThrowsError(try WorkbenchLogic.validateAttachment(filename: "empty.txt", byteSize: 0, currentStagedCount: 0))
        XCTAssertThrowsError(try WorkbenchLogic.validateAttachment(filename: "huge.bin", byteSize: 21 * 1024 * 1024, currentStagedCount: 0))
        XCTAssertThrowsError(try WorkbenchLogic.validateAttachment(filename: "11th.txt", byteSize: 100, currentStagedCount: 10))
        XCTAssertNoThrow(try WorkbenchLogic.validateAttachment(filename: "ok.png", byteSize: 1024, currentStagedCount: 9))

        let att = V2Attachment(
            attachmentId: "att-1",
            sessionId: "main",
            projectId: "p1",
            turnId: nil,
            filename: "diagram.png",
            mimeType: "image/png",
            byteSize: 2048,
            sha256: String(repeating: "a", count: 64),
            isImage: true,
            width: 100,
            height: 100,
            createdAtMs: 1_000
        )
        XCTAssertEqual(WorkbenchLogic.synthesizeAttachmentPrompt(text: "   ", attachments: [att]), "[附件: diagram.png]")
        XCTAssertEqual(WorkbenchLogic.synthesizeAttachmentPrompt(text: "看看这个图", attachments: [att]), "看看这个图")
        XCTAssertEqual(WorkbenchLogic.formatAttachmentSize(512), "512 B")
        XCTAssertEqual(WorkbenchLogic.formatAttachmentSize(2048), "2.0 KB")
        XCTAssertEqual(WorkbenchLogic.formatAttachmentSize(3 * 1024 * 1024), "3.0 MB")
    }

    @MainActor
    func testChunkedAttachmentUploadAndReadOverMockTransport() async throws {
        let transport = MockSyncTransport()
        let service = ReplicaService()
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        let id = PairedIdentity(
            workspace: "ws",
            deviceId: "ios-1",
            homeCertPem: "",
            clientCertPem: "",
            clientKeyPem: "",
            syncAddr: "127.0.0.1:9444",
            homeCertFp: "fp"
        )
        try await transport.connect(replicaService: service, identity: id, activeSession: "main", stagingDir: tmpDir)

        var uploadedBuffer = Data()
        var chunkCount = 0
        let sampleAttachmentJson: [String: Any] = [
            "attachment_id": "att-chunk-1",
            "session_id": "main",
            "project_id": "p1",
            "turn_id": NSNull(),
            "filename": "big.bin",
            "mime_type": "application/octet-stream",
            "byte_size": 1_500_000,
            "sha256": String(repeating: "b", count: 64),
            "is_image": false,
            "width": NSNull(),
            "height": NSNull(),
            "created_at_ms": 1234,
        ]

        transport.workbenchRpcHandler = { method, paramsJson in
            let params = (try? JSONSerialization.jsonObject(with: Data(paramsJson.utf8)) as? [String: Any]) ?? [:]
            switch method {
            case "v2.attachment.upload_begin":
                let resp: [String: Any] = ["upload_id": "up-1", "chunk_size": 1_048_576]
                return String(data: try JSONSerialization.data(withJSONObject: resp), encoding: .utf8)!
            case "v2.attachment.upload_chunk":
                chunkCount += 1
                let b64 = params["data_b64"] as? String ?? ""
                uploadedBuffer.append(Data(base64Encoded: b64)!)
                let resp: [String: Any] = [
                    "upload_id": "up-1",
                    "received_bytes": uploadedBuffer.count,
                    "total_bytes": 1_500_000,
                ]
                return String(data: try JSONSerialization.data(withJSONObject: resp), encoding: .utf8)!
            case "v2.attachment.upload_finish":
                let resp: [String: Any] = ["attachment": sampleAttachmentJson]
                return String(data: try JSONSerialization.data(withJSONObject: resp), encoding: .utf8)!
            case "v2.attachment.read":
                let offset = params["offset"] as? Int ?? 0
                let limit = params["limit"] as? Int ?? 1_048_576
                let end = min(offset + limit, uploadedBuffer.count)
                let slice = uploadedBuffer[offset..<end]
                let resp: [String: Any] = [
                    "attachment": sampleAttachmentJson,
                    "data_b64": slice.base64EncodedString(),
                    "offset": offset,
                    "next_offset": end,
                    "total_bytes": uploadedBuffer.count,
                    "eof": end >= uploadedBuffer.count,
                ]
                return String(data: try JSONSerialization.data(withJSONObject: resp), encoding: .utf8)!
            default:
                throw SyncTransportError.invalid(message: "unexpected \(method)")
            }
        }

        let wb = WorkbenchService(transport: transport)
        let payload = Data((0..<1_500_000).map { UInt8($0 & 0xFF) })
        let uploaded = try await wb.uploadAttachment(
            sessionId: "main",
            filename: "big.bin",
            mimeType: "application/octet-stream",
            data: payload,
            currentStagedCount: 0
        )
        XCTAssertEqual(uploaded.attachmentId, "att-chunk-1")
        XCTAssertEqual(chunkCount, 2, "1.5 MB payload must split into two 1 MiB chunks")
        XCTAssertEqual(uploadedBuffer, payload)

        let (_, downloaded) = try await wb.readAttachmentData(attachmentId: "att-chunk-1")
        XCTAssertEqual(downloaded, payload)
    }

    @MainActor
    func testAttachmentBindRollsBackWithUnbindWhenSendFails() async throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        let replicaService = ReplicaService(baseDirectoryURL: tmpDir)
        let owner = ReplicaOwner(workspace: "ws-att", homeId: "home-att", deviceId: "ios-att")
        _ = try await replicaService.openForOwner(owner)

        let transport = MockSyncTransport()
        let id = PairedIdentity(
            workspace: "ws-att",
            deviceId: "ios-att",
            homeCertPem: "",
            clientCertPem: "",
            clientKeyPem: "",
            syncAddr: "127.0.0.1:9444",
            homeCertFp: "home-att"
        )
        try await transport.connect(replicaService: replicaService, identity: id, activeSession: "main", stagingDir: tmpDir)

        var boundTurnIds: [String] = []
        var unboundTurnIds: [String] = []
        transport.workbenchRpcHandler = { method, paramsJson in
            let params = (try? JSONSerialization.jsonObject(with: Data(paramsJson.utf8)) as? [String: Any]) ?? [:]
            if method == "v2.attachment.bind_turn" {
                let tid = params["turn_id"] as? String ?? ""
                boundTurnIds.append(tid)
                let resp: [String: Any] = ["attachments": [[
                    "attachment_id": "att-rb-1",
                    "session_id": "main",
                    "project_id": "p1",
                    "turn_id": tid,
                    "filename": "doc.pdf",
                    "mime_type": "application/pdf",
                    "byte_size": 512,
                    "sha256": String(repeating: "c", count: 64),
                    "is_image": false,
                    "width": NSNull(),
                    "height": NSNull(),
                    "created_at_ms": 1_000,
                ]]]
                return String(data: try JSONSerialization.data(withJSONObject: resp), encoding: .utf8)!
            }
            if method == "v2.attachment.unbind_turn" {
                unboundTurnIds.append(params["turn_id"] as? String ?? "")
                return #"{"unbound":1}"#
            }
            return "{}"
        }

        let coordinator = SyncCoordinator(
            replicaService: replicaService,
            identityStore: StubIdentityStore(initial: id),
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: MockNetworkPathObserver()
        )
        let vc = TimelineViewController(service: replicaService, syncCoordinator: coordinator, launchMode: .benchmarkSample)
        _ = vc.view

        // Stage an attachment with empty text box and force DiskFull so send fails after bind_turn!
        let att = V2Attachment(
            attachmentId: "att-rb-1",
            sessionId: "main",
            projectId: "p1",
            turnId: nil,
            filename: "doc.pdf",
            mimeType: "application/pdf",
            byteSize: 512,
            sha256: String(repeating: "c", count: 64),
            isImage: false,
            width: nil,
            height: nil,
            createdAtMs: 1_000
        )
        vc.stageAttachmentForTest(att)
        replicaService.rawFfiHandle()?.simulateDiskFullForTest(enabled: true)

        let ok = await vc.submitComposerText()
        XCTAssertFalse(ok)
        XCTAssertEqual(boundTurnIds.count, 1)
        XCTAssertEqual(unboundTurnIds, boundTurnIds, "Failed send MUST unbind turn attachments")
        XCTAssertEqual(vc.stagedAttachments.count, 1, "Staged attachment must remain in composer on failure")
    }

    // MARK: - 4. Model Switching via WorkbenchService

    @MainActor
    func testModelSwitchUpdatesCachedSession() async throws {
        let transport = MockSyncTransport()
        let service = ReplicaService()
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        let id = PairedIdentity(
            workspace: "ws",
            deviceId: "ios-m",
            homeCertPem: "",
            clientCertPem: "",
            clientKeyPem: "",
            syncAddr: "127.0.0.1:9444",
            homeCertFp: "fp"
        )
        try await transport.connect(replicaService: service, identity: id, activeSession: "s1", stagingDir: tmpDir)

        transport.workbenchRpcHandler = { method, _ in
            switch method {
            case "v2.session.switch_runtime":
                return """
                {
                  "session": {
                    "session_id": "s1",
                    "project_id": "p1",
                    "title": "Chat",
                    "harness": "claude",
                    "model": "claude-opus-4-6",
                    "effort": "high",
                    "branch_name": "main",
                    "worktree_path": null,
                    "status": "idle",
                    "imported_from": null,
                    "external_session_id": null,
                    "archived": false,
                    "version": 2,
                    "runtime_version": 2,
                    "created_at_ms": 100,
                    "updated_at_ms": 200,
                    "last_turn_at_ms": null
                  },
                  "switch": {
                    "id": 1,
                    "session_id": "s1",
                    "from_harness": "antigravity",
                    "from_model": "gemini-4-neon-high",
                    "from_effort": "high",
                    "to_harness": "claude",
                    "to_model": "claude-opus-4-6",
                    "to_effort": "high",
                    "switch_kind": "harness_handoff",
                    "fresh_session_required": true,
                    "handoff_id": "ho-1",
                    "changed_files_count": 0,
                    "summary": "已切换至 claude · claude-opus-4-6 (high)",
                    "created_at_ms": 200
                  }
                }
                """
            default:
                return "{}"
            }
        }

        let wb = WorkbenchService(transport: transport)
        let res = try await wb.switchRuntime(sessionId: "s1", harness: "claude", model: "claude-opus-4-6", effort: "high")
        XCTAssertEqual(res.session.harness, "claude")
        XCTAssertEqual(res.session.model, "claude-opus-4-6")
        XCTAssertEqual(res.session.effort, "high")
        XCTAssertEqual(res.`switch`.switchKind, "harness_handoff")
    }

    // MARK: - 5. Rich Markdown Rendering & Phase 4 Pairing Offer Parsing

    func testMarkdownRendererFormatsHeadingsCodeBoldItalicAndBullets() {
        let md = """
        # 标题一
        这是一段 **加粗** 和 *斜体* 以及 `inline_code` 文本。
        - 第一项
        - 第二项
        ```swift
        let x = 42
        ```
        """
        let attr = MarkdownAttributedRenderer.render(md)
        XCTAssertTrue(attr.string.contains("标题一"))
        XCTAssertTrue(attr.string.contains("加粗"))
        XCTAssertTrue(attr.string.contains("inline_code"))
        XCTAssertTrue(attr.string.contains("• 第一项"))
        XCTAssertTrue(attr.string.contains("let x = 42"))
        XCTAssertFalse(attr.string.contains("```"), "Fence markers should be stripped")
    }

    func testPhase4PairingOfferAndDirectoryParsingViaUniFFI() throws {
        let nowMs: UInt64 = 1_700_000_000_000
        let fp = String(repeating: "a", count: 64)
        let qrV2: [String: Any] = [
            "v": 2,
            "workspace_id": "ws-phase4",
            "endpoints": [
                "pairing_addr": "192.168.1.20:9443",
                "sync_addr": "192.168.1.20:9444",
            ],
            "home_cert_fp": fp,
            "invite_token": "tok-1234567890abcdef",
            "expires_at_ms": nowMs + 60_000,
        ]
        let qrJson = String(data: try JSONSerialization.data(withJSONObject: qrV2), encoding: .utf8)!
        let offer = try ffiParsePairingOffer(payload: qrJson, nowMs: nowMs)
        XCTAssertEqual(offer.workspace, "ws-phase4")
        XCTAssertEqual(offer.homeCertFp, fp)
        XCTAssertFalse(offer.securityCode.isEmpty)
    }

    // MARK: - 6. Regression Tests (Stale Generation, Read Stall/Oversize, Remote Resolution)

    @MainActor
    func testWorkbenchServiceDropsStaleGenerationCacheWrites() async throws {
        let transport = MockSyncTransport()
        let service = ReplicaService()
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        let id = PairedIdentity(
            workspace: "ws-stale",
            deviceId: "ios-stale",
            homeCertPem: "",
            clientCertPem: "",
            clientKeyPem: "",
            syncAddr: "127.0.0.1:9444",
            homeCertFp: "fp-stale"
        )
        try await transport.connect(replicaService: service, identity: id, activeSession: "s1", stagingDir: tmpDir)

        let wb = WorkbenchService(transport: transport)
        transport.workbenchRpcHandler = { method, _ in
            // Simulate an identity reset occurring while RPC is in flight!
            await MainActor.run {
                wb.resetCacheForIdentityChange()
            }
            if method == "v2.project.list" {
                return """
                {"projects":[{"project_id":"p-old","name":"Old","repo_path":"/tmp/old","git_root":"/tmp/old","default_branch":"main","repo_identity":null,"sensitivity":"standard","subscription_mode":"smooth_attended","default_harness":"antigravity","default_model":null,"default_effort":null,"sort_order":0,"collapsed":false,"archived":false,"version":1,"policy_version":1,"created_at_ms":1,"updated_at_ms":1}]}
                """
            }
            return #"{"sessions":[]}"#
        }

        _ = try await wb.listProjects()
        XCTAssertTrue(wb.projects.isEmpty, "Stale listProjects response after generation bump MUST NOT mutate cache")
    }

    @MainActor
    func testReadAttachmentRejectsStallAndOversizeChunks() async throws {
        let transport = MockSyncTransport()
        let service = ReplicaService()
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        let id = PairedIdentity(
            workspace: "ws-read",
            deviceId: "ios-read",
            homeCertPem: "",
            clientCertPem: "",
            clientKeyPem: "",
            syncAddr: "127.0.0.1:9444",
            homeCertFp: "fp-read"
        )
        try await transport.connect(replicaService: service, identity: id, activeSession: "s1", stagingDir: tmpDir)

        let attJson: [String: Any] = [
            "attachment_id": "att-bad",
            "session_id": "s1",
            "project_id": "p1",
            "turn_id": NSNull(),
            "filename": "bad.bin",
            "mime_type": "application/octet-stream",
            "byte_size": 100,
            "sha256": String(repeating: "d", count: 64),
            "is_image": false,
            "width": NSNull(),
            "height": NSNull(),
            "created_at_ms": 1_000,
        ]

        // 1. Stalled offset (!eof && next_offset <= offset) must throw, NOT silently truncate!
        transport.workbenchRpcHandler = { _, _ in
            let resp: [String: Any] = [
                "attachment": attJson,
                "data_b64": Data("abc".utf8).base64EncodedString(),
                "offset": 0,
                "next_offset": 0,
                "total_bytes": 100,
                "eof": false,
            ]
            return String(data: try JSONSerialization.data(withJSONObject: resp), encoding: .utf8)!
        }
        let wb = WorkbenchService(transport: transport)
        do {
            _ = try await wb.readAttachmentData(attachmentId: "att-bad")
            XCTFail("Expected stalled readAttachmentData to throw")
        } catch let err as SyncTransportError {
            XCTAssertTrue(err.localizedDescription.contains("中断"))
        }

        // 2. Oversize (> 20 MiB) must be rejected immediately!
        transport.workbenchRpcHandler = { _, _ in
            let resp: [String: Any] = [
                "attachment": attJson,
                "data_b64": Data("abc".utf8).base64EncodedString(),
                "offset": 0,
                "next_offset": 3,
                "total_bytes": 25 * 1024 * 1024,
                "eof": true,
            ]
            return String(data: try JSONSerialization.data(withJSONObject: resp), encoding: .utf8)!
        }
        do {
            _ = try await wb.readAttachmentData(attachmentId: "att-bad")
            XCTFail("Expected oversize readAttachmentData to throw")
        } catch let err as SyncTransportError {
            XCTAssertTrue(err.localizedDescription.contains("20 MB"))
        }
    }

    func testResolvePushRemoteAndCheckConclusionLabels() {
        XCTAssertEqual(WorkbenchLogic.resolvePushRemote(upstream: "upstream/feat/ios"), "upstream")
        XCTAssertEqual(WorkbenchLogic.resolvePushRemote(upstream: "origin/main"), "origin")
        XCTAssertEqual(WorkbenchLogic.resolvePushRemote(upstream: nil), "origin")
        XCTAssertEqual(WorkbenchLogic.resolvePushRemote(upstream: ""), "origin")
        XCTAssertEqual(WorkbenchLogic.resolvePushRemote(upstream: "no-slash"), "origin")

        XCTAssertEqual(WorkbenchLogic.checkConclusionDisplayLabel(status: "COMPLETED", conclusion: "SUCCESS"), "通过")
        XCTAssertEqual(WorkbenchLogic.checkConclusionDisplayLabel(status: "COMPLETED", conclusion: "FAILURE"), "失败")
        XCTAssertEqual(WorkbenchLogic.checkConclusionDisplayLabel(status: "IN_PROGRESS", conclusion: nil), "进行中")
    }

    @MainActor
    func testAtomicCreateWorktreeSessionAndRestrictedDeviceHidesCreationRows() async throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        let replicaService = ReplicaService(baseDirectoryURL: tmpDir)
        let owner = ReplicaOwner(workspace: "ws-wt", homeId: "home-wt", deviceId: "ios-wt")
        _ = try await replicaService.openForOwner(owner)

        let transport = MockSyncTransport()
        let id = PairedIdentity(
            workspace: "ws-wt",
            deviceId: "ios-wt",
            homeCertPem: "",
            clientCertPem: "",
            clientKeyPem: "",
            syncAddr: "127.0.0.1:9444",
            homeCertFp: "home-wt"
        )
        try await transport.connect(replicaService: replicaService, identity: id, activeSession: "s1", stagingDir: tmpDir)

        var seenMethods: [String] = []
        transport.workbenchRpcHandler = { method, _ in
            seenMethods.append(method)
            switch method {
            case "v2.git.worktree.create_session":
                return """
                {
                  "project_id": "p1",
                  "worktree": {
                    "path": "/tmp/chat-worktrees/p1/feat-atomic",
                    "head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "branch": "feat/atomic",
                    "detached": false,
                    "bare": false,
                    "locked": false,
                    "prunable": false,
                    "is_main": false,
                    "is_managed": true,
                    "is_team": false,
                    "dirty": false,
                    "dirty_count": 0,
                    "dirty_unknown": false,
                    "linked_session_ids": ["s-atomic"]
                  },
                  "session": {
                    "session_id": "s-atomic",
                    "project_id": "p1",
                    "title": "Atomic Chat",
                    "harness": "antigravity",
                    "model": "gemini-4-neon-high",
                    "effort": "high",
                    "branch_name": "feat/atomic",
                    "worktree_path": "/tmp/chat-worktrees/p1/feat-atomic",
                    "status": "idle",
                    "imported_from": null,
                    "external_session_id": null,
                    "archived": false,
                    "version": 2,
                    "runtime_version": 0,
                    "created_at_ms": 100,
                    "updated_at_ms": 200,
                    "last_turn_at_ms": null
                  },
                  "git": {
                    "is_git_repo": true,
                    "git_root": "/tmp/wovra",
                    "branch": "feat/atomic",
                    "head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "unborn_head": false,
                    "repo_identity": "git-p1",
                    "status_ok": true,
                    "status_error": null,
                    "status_short": [],
                    "diff_stat": "",
                    "changed_files": [],
                    "untracked_files": [],
                    "total_changed_count": 0,
                    "total_untracked_count": 0,
                    "truncated": false
                  }
                }
                """
            case "v2.project.list":
                return """
                {"projects":[{"project_id":"p1","name":"Wovra","repo_path":"/tmp/wovra","git_root":"/tmp/wovra","default_branch":"main","repo_identity":null,"sensitivity":"standard","subscription_mode":"smooth_attended","default_harness":"antigravity","default_model":null,"default_effort":null,"sort_order":0,"collapsed":false,"archived":false,"version":1,"policy_version":1,"created_at_ms":1,"updated_at_ms":1}]}
                """
            case "v2.session.list":
                return """
                {"sessions":[{"session_id":"s1","project_id":"p1","title":"Main Chat","harness":"antigravity","model":null,"effort":null,"branch_name":"main","worktree_path":null,"status":"idle","imported_from":null,"external_session_id":null,"archived":false,"version":1,"runtime_version":0,"created_at_ms":1,"updated_at_ms":1,"last_turn_at_ms":null}]}
                """
            default:
                return "{}"
            }
        }

        // 1. Atomic worktree session creation sends a single `v2.git.worktree.create_session` RPC.
        let wb = WorkbenchService(transport: transport)
        let res = try await wb.createWorktreeSession(
            projectId: "p1",
            branchName: "feat/atomic",
            title: "Atomic Chat"
        )
        XCTAssertEqual(seenMethods, ["v2.git.worktree.create_session"])
        XCTAssertEqual(res.session?.sessionId, "s-atomic")
        XCTAssertEqual(wb.sessions.first?.sessionId, "s-atomic")

        // 2. Restricted (`Access::Only`, sessionAccessAllMode == false) ProjectChooser hides creation rows.
        _ = try await wb.refreshProjectsAndSessions()
        let coordinator = SyncCoordinator(
            replicaService: replicaService,
            identityStore: StubIdentityStore(initial: id),
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: MockNetworkPathObserver()
        )
        XCTAssertFalse(coordinator.sessionAccessAllMode)
        let chooser = ProjectChooserViewController(
            workbenchService: wb,
            syncCoordinator: coordinator,
            currentSessionId: "s1",
            isStartupPresentation: false
        )
        chooser.loadViewIfNeeded()
        // Section 0 is expanded by default (current session s1 is in p1).
        // With 1 session and sessionAccessAllMode == false, rows must be 1 (header) + 1 (session) = 2 (NO creation rows!).
        let tableView = chooser.view.subviews.compactMap { $0 as? UITableView }.first
        XCTAssertNotNil(tableView)
        XCTAssertEqual(tableView?.numberOfRows(inSection: 0), 2, "Restricted device must hide creation action rows")
    }
}
