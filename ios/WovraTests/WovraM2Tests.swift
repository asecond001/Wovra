import CryptoKit
import XCTest
import UIKit
import SQLite3
@testable import Wovra

final class WovraM2Tests: XCTestCase {
    private func makeIsolatedBaseDir() -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("wovra-m2-test-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func makeIsolatedDBURL() -> URL {
        makeIsolatedBaseDir().appendingPathComponent("replica.db")
    }

    private func makeIsolatedKeychainStore() -> KeychainIdentityStore {
        let store = KeychainIdentityStore(
            service: "com.asecond.wovra.test.\(UUID().uuidString)",
            account: "test-device"
        )
        try? store.delete()
        return store
    }

    private func sampleIdentity(
        workspace: String = "w1",
        homeCertFp: String = "sha256:ab12cd34ef567890",
        deviceId: String = "iphone-18pm-01"
    ) -> PairedIdentity {
        PairedIdentity(
            workspace: workspace,
            deviceId: deviceId,
            homeCertPem: "-----BEGIN CERTIFICATE-----\nHOME\n-----END CERTIFICATE-----",
            clientCertPem: "-----BEGIN CERTIFICATE-----\nCLIENT\n-----END CERTIFICATE-----",
            clientKeyPem: "-----BEGIN PRIVATE KEY-----\nSECRET-CLIENT-KEY\n-----END PRIVATE KEY-----",
            syncAddr: "192.168.1.20:9444",
            homeCertFp: homeCertFp
        )
    }

    private func sampleApproval(
        id: String = "apr-1",
        expiresInSeconds: TimeInterval = 300,
        status: String = "pending"
    ) -> ApprovalItem {
        let expiresMs = UInt64((Date().timeIntervalSince1970 + expiresInSeconds) * 1000.0)
        return ApprovalItem(
            approvalId: id,
            taskId: "task-9",
            actionId: "git-push-main",
            sessionId: "main",
            title: "推送分支 main 至远端仓库",
            summary: "将已验证的 2 个提交推送至 origin/main",
            diffPreview: """
            diff --git a/Sources/API.swift b/Sources/API.swift
            --- a/Sources/API.swift
            +++ b/Sources/API.swift
            @@ -1,3 +1,4 @@
             struct API {
            -    let version = 1
            +    let version = 2
            +    let strictMode = true
             }
            """,
            paramsDigestHex: "9f86d081884c7d659a2feaa0c55ad015",
            policyGeneration: 4,
            effectKind: .gitPublish,
            diffObjectSha256: String(repeating: "c", count: 64),
            diffComplete: true,
            verificationTrust: VerificationTrust.independentVerified.rawValue,
            testLogObject: String(repeating: "d", count: 64),
            sendGen: 1,
            expiresAtMs: expiresMs,
            status: status,
            decidedBy: nil
        )
    }

    // MARK: - 1. Pairing Short Code Verification & Keychain Storage / Deletion

    @MainActor
    func testPairingShortCodeVerificationAndKeychainStorageAndDeletion() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }

        let service = ReplicaService(baseDirectoryURL: baseDir)
        let pairingProvider = MockPairingProvider()
        let transport = MockSyncTransport()
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coordinator = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: pairingProvider,
            transport: transport,
            networkObserver: net
        )

        let vc = PairingViewController(syncCoordinator: coordinator, deviceNameProvider: { "iPhone 18 Pro Max" })
        vc.loadViewIfNeeded()

        let qrPayload = """
        {"pairing_id":"p-901","workspace":"ws-alpha","home_cert_fp":"sha256:998877665544","short_code":"739204","pairing_addr":"192.168.1.8:9443","sync_addr":"192.168.1.8:9444"}
        """
        let session = try await vc.submitQrPayload(qrPayload)
        XCTAssertEqual(session.workspace, "ws-alpha")
        XCTAssertEqual(session.homeCertFp, "sha256:998877665544")
        XCTAssertEqual(session.shortCode, "739204")
        XCTAssertEqual(PairingViewController.formatShortCode(session.shortCode), "739 204")

        // Finish after trusted desktop confirms 6-digit short code -> opens isolated ws-alpha replica & saves Keychain
        let paired = try await vc.confirmShortCodeAndFinish()
        XCTAssertEqual(paired.workspace, "ws-alpha")
        XCTAssertEqual(service.workspace, "ws-alpha")
        XCTAssertTrue(keychain.hasIdentity())

        // Verify stagingDir was passed with iOS FileProtection (Gate 2 P1-8)
        XCTAssertNotNil(transport.lastStagingDir)
        XCTAssertEqual(transport.lastStagingDir?.lastPathComponent, "wovra-object-staging")

        // Verify persisted in Keychain and NEVER in UserDefaults
        let loaded = try keychain.load()
        XCTAssertEqual(loaded, paired)
        for (_, value) in UserDefaults.standard.dictionaryRepresentation() {
            let desc = String(describing: value)
            XCTAssertFalse(desc.contains("MOCK-KEY-"), "Private key must NEVER be written to UserDefaults")
            XCTAssertFalse(desc.contains("MOCK-CLIENT-CERT"), "Client cert must NEVER be written to UserDefaults")
        }

        // Verify Keychain deletion cleans credentials completely
        try keychain.delete()
        XCTAssertFalse(keychain.hasIdentity())
        XCTAssertNil(try keychain.load())
    }

    // MARK: - 2. Offline Send + FollowUp + Cancel -> Process Kill Restart -> Reconnect Sync

    @MainActor
    func testOfflineSendFollowUpCancelThenRestartRecoveryAndReconnectSync() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service1 = ReplicaService(databaseURL: dbURL)
        _ = try await service1.openAndPrepare(resetFromBundle: true)

        let net1 = MockNetworkPathObserver(initialState: .unsatisfied)
        let transport1 = MockSyncTransport()
        transport1.isReachable = false

        let coord1 = SyncCoordinator(
            replicaService: service1,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport1,
            networkObserver: net1
        )
        coord1.startAfterFirstFrame()
        XCTAssertFalse(coord1.isOnline)

        let send1 = try await service1.send(task: "task-offline-1", text: "离线派单：重构接口层", commandId: "cmd-off-1")
        XCTAssertEqual(send1.bubble.state, .saved)
        let fu1 = try await service1.followUp(task: "task-offline-1", text: "只修改接口层", commandId: "cmd-off-2")
        XCTAssertEqual(fu1.bubble.dependsOn, "cmd-off-1")

        _ = try await service1.send(task: "task-offline-2", text: "误发任务", commandId: "cmd-off-3")
        let cancelRes = try await service1.cancel(submitCommandId: "cmd-off-3", cancelCommandId: "cmd-cancel-3")
        XCTAssertEqual(cancelRes.outcome, .withdrawn)

        // Simulate process kill & restart from same SQLite DB + Keychain
        let service2 = ReplicaService(databaseURL: dbURL)
        _ = try await service2.openAndPrepare(resetFromBundle: false)
        let recovered = try await service2.fetchBubblesAndDraft()
        XCTAssertEqual(recovered.bubbles.count, 2)
        XCTAssertEqual(recovered.bubbles.map(\.commandId), ["cmd-off-1", "cmd-off-2"])

        let net2 = MockNetworkPathObserver(initialState: .unsatisfied)
        let transport2 = MockSyncTransport()
        transport2.isReachable = false
        let coord2 = SyncCoordinator(
            replicaService: service2,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport2,
            networkObserver: net2
        )
        coord2.startAfterFirstFrame()
        XCTAssertFalse(coord2.isOnline)

        // Exit Airplane mode -> reconnect & outbox flush
        transport2.isReachable = true
        await coord2.handleNetworkPathChange(.satisfiedWifi)

        XCTAssertTrue(coord2.isOnline)
        XCTAssertEqual(transport2.connectCount, 1)
        XCTAssertEqual(transport2.syncOnceCount, 1)
        XCTAssertEqual(transport2.flushedOutboxLog, ["cmd-off-1", "cmd-off-2"])
    }

    // MARK: - 3. Network Switch Reconnect & Fast Session Switch Drops Stale Callbacks

    @MainActor
    func testNetworkSwitchReconnectAndFastSessionSwitchDropsStaleCallbacks() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(databaseURL: dbURL)
        let transport = MockSyncTransport()
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coordinator = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )

        let vc = TimelineViewController(service: service, syncCoordinator: coordinator, launchMode: .benchmarkSample)
        let window = UIWindow(frame: CGRect(x: 0, y: 0, width: 440, height: 956))
        window.rootViewController = UINavigationController(rootViewController: vc)
        window.makeKeyAndVisible()
        vc.loadViewIfNeeded()

        let exp = expectation(description: "bootstrap")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)

        _ = await coordinator.connectAndSync(reason: "initial")
        let connectsBeforeSwitch = transport.connectCount
        let disconnectsBeforeSwitch = transport.disconnectCount

        await coordinator.handleNetworkPathChange(.satisfiedCellular)
        XCTAssertEqual(transport.disconnectCount, disconnectsBeforeSwitch + 1)
        XCTAssertEqual(transport.connectCount, connectsBeforeSwitch + 1)
        XCTAssertGreaterThanOrEqual(coordinator.observedReconnectCount, 1)

        // P1-3: Dynamic session catalog reflects transport.authorizedSessions()
        XCTAssertEqual(vc.availableSessionsForSwitcher(), ["main", "backend", "ios-release"])

        let genBefore = vc.viewGeneration
        let slowTask = Task { @MainActor in
            await vc.switchSession(to: "backend", simulatedFetchDelayNs: 150_000_000)
        }
        try await Task.sleep(nanoseconds: 20_000_000)
        await vc.switchSession(to: "ios-release")
        await slowTask.value

        XCTAssertEqual(vc.currentSession, "ios-release")
        XCTAssertTrue(transport.setActiveSessionCalls.contains("ios-release"), "Real setActiveSession must be invoked on switch")
        XCTAssertGreaterThan(vc.viewGeneration, genBefore + 1)
        XCTAssertGreaterThanOrEqual(vc.droppedStaleCallbackCount, 1)

        let droppedBefore = vc.droppedStaleCallbackCount
        coordinator.onDataSynced?("main", genBefore)
        XCTAssertEqual(vc.droppedStaleCallbackCount, droppedBefore + 1)
    }

    // MARK: - 4. Online Approval: OnlineOnly + Auth Failure Guard (P0-9) + Concurrent VersionConflict

    @MainActor
    func testExternalApprovalReviewsCanonicalRequestAndRechecksItAfterAuthentication() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }
        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        let identity = sampleIdentity()
        try keychain.save(identity)

        let service = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await service.openForOwner(ReplicaOwner(identity: identity))
        let transport = MockSyncTransport()
        let coordinator = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: MockNetworkPathObserver(initialState: .satisfiedWifi)
        )
        _ = await coordinator.connectAndSync(reason: "external-approval-evidence")

        let expires = UInt64(Date().addingTimeInterval(60).timeIntervalSince1970 * 1000)
        let digest = String(repeating: "a", count: 64)
        let request = #"{"method":"POST","target":"https://example.net/hooks","body":"first"}"#
        func approval(
            kind: ApprovalEffectKind = .externalRemote, details: String? = request,
            hash: String = digest, policy: UInt64 = 7, session: String = "main"
        ) -> ApprovalItem {
            ApprovalItem(
                approvalId: "apr-external", taskId: "external-task", actionId: "effect-one",
                sessionId: session, title: "Send external request", summary: "Review the request",
                diffPreview: "", paramsDigestHex: hash, policyGeneration: policy, effectKind: kind,
                externalRequestJSON: details, expiresAtMs: expires, status: "pending", decidedBy: nil
            )
        }

        for item in [
            approval(kind: .gitPublish), approval(kind: .unknown), approval(details: nil),
            approval(details: "  "), approval(details: "{}"), approval(hash: ""),
            approval(policy: 0), approval(session: " "),
        ] {
            XCTAssertFalse(item.hasRequiredApprovalEvidence)
        }
        for kind in [ApprovalEffectKind.unknown, .gitPublish] {
            let missingLog = ApprovalItem(
                approvalId: "legacy", taskId: "task-legacy", actionId: "legacy-action", sessionId: "main",
                title: "Publish approval", summary: "", diffPreview: "", paramsDigestHex: digest,
                policyGeneration: 7, effectKind: kind, diffObjectSha256: digest, diffComplete: true,
                verificationTrust: VerificationTrust.independentVerified.rawValue,
                expiresAtMs: expires, status: "pending", decidedBy: nil
            )
            XCTAssertFalse(missingLog.hasRequiredApprovalEvidence, "Publish evidence requires a U4 test log")
        }
        let eligible = approval()
        XCTAssertTrue(eligible.hasRequiredApprovalEvidence)
        XCTAssertFalse(eligible.requiresSelfVerifiedInspectionGate)

        transport.approvals = [eligible]
        let auth = MockLocalAuthenticator()
        let sheet = ApprovalSheetViewController(syncCoordinator: coordinator, approvals: [eligible], authenticator: auth)
        sheet.loadViewIfNeeded()
        auth.onAuthenticate = {
            transport.approvals = [approval(details: request.replacingOccurrences(of: "first", with: "changed"))]
        }
        guard case .failure = await sheet.performDecision(.approve) else {
            return XCTFail("Changed canonical request must invalidate biometric approval")
        }
        XCTAssertEqual(transport.decideCallCount, 0)

        auth.onAuthenticate = nil
        transport.approvals = [eligible]
        _ = try await coordinator.refreshApprovals()
        sheet.refreshFromCoordinatorState()
        guard case .success(let decided) = await sheet.performDecision(.approve) else {
            return XCTFail("A canonical ExternalRemote request is reviewable without Git evidence")
        }
        XCTAssertEqual(decided.effectKind, .externalRemote)
        XCTAssertEqual(decided.externalRequestJSON, request)
        XCTAssertEqual(transport.decideCallCount, 1)
    }

    func testRelayCABundleIsPackagedWithTheApplication() throws {
        let resource = try XCTUnwrap(Bundle(for: AppDelegate.self).url(forResource: "WovraRelayCA", withExtension: "pem"))
        let caBundle = try String(contentsOf: resource, encoding: .utf8)
        XCTAssertTrue(caBundle.contains("Bundle of CA Root Certificates"))
        XCTAssertGreaterThan(caBundle.components(separatedBy: "-----BEGIN CERTIFICATE-----").count, 100)
    }

    @MainActor
    func testOnlineApprovalEnforcesOnlineOnlyAuthGuardAndHandlesConcurrentVersionConflict() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(databaseURL: dbURL)
        _ = try await service.openAndPrepare(resetFromBundle: true)

        let transport = MockSyncTransport()
        let approval = sampleApproval(id: "apr-race-1")
        transport.approvals = [approval]
        let net = MockNetworkPathObserver(initialState: .unsatisfied)
        transport.isReachable = false

        let coordinator = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )
        coordinator.startAfterFirstFrame()

        let auth = MockLocalAuthenticator()
        let sheet = ApprovalSheetViewController(
            syncCoordinator: coordinator,
            approvals: [approval],
            authenticator: auth
        )
        sheet.loadViewIfNeeded()

        // 1. Offline: Approve/Deny disabled, returns .onlineOnly
        XCTAssertTrue(sheet.isOfflineBannerVisible)
        XCTAssertFalse(sheet.areDecisionButtonsEnabled)
        let offlineRes = await sheet.performDecision(.approve)
        if case .failure(let err) = offlineRes {
            XCTAssertEqual(err, .onlineOnly)
        } else {
            XCTFail("Expected .onlineOnly when approving offline")
        }
        XCTAssertEqual(auth.promptCount, 0)
        XCTAssertEqual(transport.decideCallCount, 0)

        // 2. Come online -> Gate 2 P0-9: If biometrics/passcode unavailable or cancelled, MUST NOT send Decide!
        transport.isReachable = true
        await coordinator.handleNetworkPathChange(.satisfiedWifi)
        sheet.refreshFromCoordinatorState()

        auth.outcome = .unavailable(reason: "未设置设备锁屏密码")
        let unavailableRes = await sheet.performDecision(.approve)
        if case .failure(let err) = unavailableRes {
            if case .authUnavailable = err { /* expected */ } else { XCTFail("Expected .authUnavailable, got \(err)") }
        } else {
            XCTFail("Approval MUST be forbidden when local device owner auth is unavailable")
        }
        XCTAssertEqual(transport.decideCallCount, 0, "Must never call decideApproval when auth is unavailable")

        auth.outcome = .cancelled
        let cancelledRes = await sheet.performDecision(.approve)
        if case .failure(let err) = cancelledRes {
            XCTAssertEqual(err, .authCancelled)
        } else {
            XCTFail("Approval MUST be aborted when auth is cancelled")
        }
        XCTAssertEqual(transport.decideCallCount, 0, "Must never call decideApproval when auth is cancelled")

        // 3. Auth succeeds -> concurrent desktop approval triggers VersionConflict
        auth.outcome = .authenticated
        transport.concurrentConflictByApprovalId[approval.approvalId] = (
            rev: 5,
            winnerDevice: "mac-desktop-01",
            winnerStatus: "approved"
        )
        let conflictRes = await sheet.performDecision(.approve)
        if case .failure(let err) = conflictRes {
            if case .versionConflict(let rev, _, let decidedBy, _) = err {
                XCTAssertEqual(rev, 5)
                XCTAssertEqual(decidedBy, "mac-desktop-01")
            } else {
                XCTFail("Expected .versionConflict, got \(err)")
            }
        } else {
            XCTFail("Expected version conflict failure")
        }

        XCTAssertTrue(sheet.lastConflictMessage?.contains("该审批已被其他设备处理") == true)
        XCTAssertEqual(sheet.currentApproval?.parsedStatus, .approved)
        XCTAssertFalse(sheet.areDecisionButtonsEnabled)

        // Duplicate submit blocked locally
        let secondAttempt = await sheet.performDecision(.deny)
        if case .failure = secondAttempt {
            XCTAssertEqual(transport.decideCallCount, 1)
        } else {
            XCTFail("Expected duplicate submission to be rejected")
        }
    }

    // MARK: - 5. Gate 2 P0-3: PermissionDenied & TlsUntrusted MUST NOT Wipe Keychain or Local Data!

    @MainActor
    func testPermissionDeniedAndTlsUntrustedPreserveKeychainAndLocalData() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        let id = sampleIdentity()
        try keychain.save(id)

        let service = ReplicaService(databaseURL: dbURL)
        _ = try await service.openAndPrepare(resetFromBundle: true)

        let transport = MockSyncTransport()
        let approval = sampleApproval(id: "apr-perm-1")
        transport.approvals = [approval]
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coordinator = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )
        _ = await coordinator.connectAndSync(reason: "setup")

        // A `read+submit` device without approval role clicks Approve -> Home returns PermissionDenied
        transport.failDecideError = .permissionDenied(message: "device role read+submit lacks approve capability")
        let auth = MockLocalAuthenticator()
        let sheet = ApprovalSheetViewController(syncCoordinator: coordinator, approvals: [approval], authenticator: auth)
        sheet.loadViewIfNeeded()

        let res = await sheet.performDecision(.approve)
        if case .failure(let err) = res {
            if case .permissionDenied = err { /* expected */ } else { XCTFail("Expected .permissionDenied, got \(err)") }
        } else {
            XCTFail("Expected PermissionDenied error")
        }

        // CRITICAL P0-3 ASSERTIONS: NOT revoked, Keychain 100% intact, local 100k DB 100% intact!
        XCTAssertFalse(coordinator.isRevoked)
        XCTAssertTrue(keychain.hasIdentity())
        XCTAssertEqual(try keychain.load(), id)
        XCTAssertEqual(service.revocationWipeCount, 0)
        let statsAfterDenied = try await service.fetchStats(session: "main")
        XCTAssertEqual(statsAfterDenied.presentBlocks, 99_970)

        // TlsUntrusted on reconnect MUST NOT wipe Keychain or DB either!
        transport.failSyncError = .tlsUntrusted(message: "home cert fingerprint mismatch")
        _ = await coordinator.syncNow(reason: "tls-check")
        XCTAssertFalse(coordinator.isRevoked)
        XCTAssertNotNil(coordinator.lastTlsUntrustedMessage)
        XCTAssertTrue(keychain.hasIdentity())
        XCTAssertEqual(service.revocationWipeCount, 0)
    }

    // MARK: - 6. Gate 2 P0-4: Foreground pollEvents DeviceRevoked + Cleanup Retry + Targeted SessionRevoked

    @MainActor
    func testForegroundPollEventsSessionRevokedAndDeviceRevokedWithCleanupRetry() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }
        let dbURL = baseDir.appendingPathComponent("replica.db")

        let realKeychain = makeIsolatedKeychainStore()
        defer { try? realKeychain.delete() }
        let faultKeychain = FaultInjectableIdentityStore(inner: realKeychain)
        try faultKeychain.save(sampleIdentity())

        let service = ReplicaService(databaseURL: dbURL, baseDirectoryURL: baseDir)
        let transport = MockSyncTransport()
        transport.sessions = ["main", "secret-session"]
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coordinator = SyncCoordinator(
            replicaService: service,
            identityStore: faultKeychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )

        let vc = TimelineViewController(service: service, syncCoordinator: coordinator, launchMode: .benchmarkSample)
        let window = UIWindow(frame: CGRect(x: 0, y: 0, width: 440, height: 956))
        window.rootViewController = UINavigationController(rootViewController: vc)
        window.makeKeyAndVisible()
        vc.loadViewIfNeeded()

        let exp = expectation(description: "bootstrap")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)
        _ = await coordinator.connectAndSync(reason: "pre-events")

        // Part A: Targeted SessionRevoked on "secret-session" -> preserves Keychain & "main"!
        await vc.switchSession(to: "secret-session")
        transport.sessions = ["main"]
        transport.queuedEvents = [.sessionRevoked(session: "secret-session", reason: "narrowed scope")]
        await coordinator.pollEventsNow()

        XCTAssertFalse(coordinator.isRevoked, "Single session revocation must NOT lock whole device")
        XCTAssertTrue(faultKeychain.hasIdentity(), "Single session revocation must NOT delete Keychain")
        XCTAssertEqual(coordinator.activeSession, "main", "Must switch to remaining authorized session")
        XCTAssertFalse(coordinator.authorizedSessions.contains("secret-session"))

        // Part B: Foreground idle DeviceRevoked via pollEvents with simulated Keychain delete failure -> persists retry!
        faultKeychain.failDeleteOnce = true
        transport.queuedEvents = [.deviceRevoked(reason: "桌面端实时撤销设备")]
        await coordinator.pollEventsNow()

        XCTAssertTrue(coordinator.isRevoked)
        XCTAssertTrue(vc.isRevokedLockoutVisible)
        XCTAssertTrue(vc.blocks.isEmpty)
        XCTAssertTrue(vc.items.isEmpty)
        XCTAssertNotNil(coordinator.pendingRevocationCleanup, "Failed Keychain deletion must be recorded for retry, never swallowed")
        XCTAssertEqual(coordinator.pendingRevocationCleanup?.keychainDeletePending, true)

        // Retry cleanup -> completes cleanly!
        let retriedOK = await coordinator.retryPendingRevocationCleanup()
        XCTAssertTrue(retriedOK)
        XCTAssertNil(coordinator.pendingRevocationCleanup)
        XCTAssertFalse(faultKeychain.hasIdentity())
        XCTAssertGreaterThanOrEqual(service.revocationWipeCount, 1)
    }

    // MARK: - 7. Gate 2 P0-1: Production Identity Isolation, Offline Grant Expiry & Home Switch

    @MainActor
    func testProductionStartupAuthGateOwnerIsolationAndOfflineGrantExpiry() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }

        // 1. Production mode with NO paired identity -> shows auth gate, NEVER loads 100k sample DB
        let service = ReplicaService(baseDirectoryURL: baseDir)
        let transport = MockSyncTransport()
        let net = MockNetworkPathObserver(initialState: .unsatisfied)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )
        let vc = TimelineViewController(service: service, syncCoordinator: coord, launchMode: .production)
        vc.loadViewIfNeeded()
        let expUnpaired = expectation(description: "unpaired-bootstrap")
        vc.bootstrap { expUnpaired.fulfill() }
        await fulfillment(of: [expUnpaired], timeout: 5.0)

        XCTAssertEqual(vc.startupAuthState, .needsPairing)
        XCTAssertTrue(vc.isAuthGateVisible)
        XCTAssertTrue(vc.blocks.isEmpty, "Production launch must NEVER leak bundled 100k sample blocks")

        // 2. Pair Home A (workspace "w1", fp "home-A") and write an offline outbox bubble
        let idHomeA = sampleIdentity(workspace: "w1", homeCertFp: "sha256:home-a-1111", deviceId: "dev-a")
        try await coord.applyPairedIdentity(idHomeA)
        let pathA = service.databaseURL
        _ = try await service.send(session: "main", task: ReplicaService.makeTaskId(), text: "Home A private task")
        let bubblesA = try await service.fetchBubblesAndDraft(session: "main").bubbles
        XCTAssertEqual(bubblesA.count, 1)

        // 3. Re-pair Home B with SAME workspace name "w1" but DIFFERENT homeCertFp -> strictly isolated DB, 0 old bubbles!
        let idHomeB = sampleIdentity(workspace: "w1", homeCertFp: "sha256:home-b-2222", deviceId: "dev-b")
        try await coord.applyPairedIdentity(idHomeB)
        let pathB = service.databaseURL
        XCTAssertNotEqual(pathA, pathB, "Two different Homes with same workspace name MUST use isolated SQLite DBs")
        let bubblesB = try await service.fetchBubblesAndDraft(session: "main").bubbles
        XCTAssertTrue(bubblesB.isEmpty, "Old Home A outbox must NEVER replay into Home B")

        // 4. Expire offline grant -> production startup MUST block cached view with .offlineGrantExpired
        try await service.saveOfflineGrant(expiresAtMs: 1_000, policyGeneration: 2)
        let startupExpired = await coord.prepareProductionStartup(nowMs: 2_000)
        if case .offlineGrantExpired(_, let expMs, let gen) = startupExpired {
            XCTAssertEqual(expMs, 1_000)
            XCTAssertEqual(gen, 2)
        } else {
            XCTFail("Expected .offlineGrantExpired, got \(startupExpired)")
        }
    }

    // MARK: - 8. Gate 2 P0-5: Diff Cache Strictly Keyed by (sha256, session, generation)

    @MainActor
    func testDiffCacheEnforcesSessionAndGenerationIsolation() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(databaseURL: dbURL)
        _ = try await service.openAndPrepare(resetFromBundle: true)

        let transport = MockSyncTransport()
        let diffSha = "deadbeef00112233445566778899aabb"
        let diffV1 = """
        diff --git a/Sources/SyncCoordinator.swift b/Sources/SyncCoordinator.swift
        --- a/Sources/SyncCoordinator.swift
        +++ b/Sources/SyncCoordinator.swift
        @@ -1,2 +1,2 @@
        -let v = 1
        +let v = 2
        """
        transport.remoteDiffs[diffSha] = diffV1
        transport.isReachable = false

        let net = MockNetworkPathObserver(initialState: .unsatisfied)
        let coordinator = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )
        coordinator.startAfterFirstFrame()

        // Offline uncached -> explicit "本机未保存（离线）"
        let viewerA = DiffViewerViewController(
            title: "Diff A",
            objectSha256: diffSha,
            initialDiffText: nil,
            session: "session-a",
            syncCoordinator: coordinator
        )
        viewerA.loadViewIfNeeded()
        let offlineDiff = await viewerA.loadDiff()
        XCTAssertEqual(offlineDiff, .notCachedOffline(objectSha256: diffSha))

        // Online fetch caches under (diffSha, session-a, gen)
        transport.isReachable = true
        await coordinator.handleNetworkPathChange(.satisfiedWifi)
        let onlineDiff = await viewerA.loadDiff()
        XCTAssertEqual(onlineDiff, .loaded(content: diffV1, fromCache: false))
        XCTAssertEqual(transport.diffFetchCount, 1)

        // Same session + same generation hits cache
        let cachedDiff = await viewerA.loadDiff()
        XCTAssertEqual(cachedDiff, .loaded(content: diffV1, fromCache: true))
        XCTAssertEqual(transport.diffFetchCount, 1)

        // Go offline -> DIFFERENT session ("session-b") with SAME sha MUST NOT hit session-a's cache!
        transport.isReachable = false
        await coordinator.handleNetworkPathChange(.unsatisfied)
        let crossSessionRes = await coordinator.fetchDiff(objectSha256: diffSha, session: "session-b")
        XCTAssertEqual(crossSessionRes, .notCachedOffline(objectSha256: diffSha), "Diff cache must NEVER leak across sessions")

        // Generation advance on session-a invalidates old cached entry!
        transport.isReachable = true
        await coordinator.handleNetworkPathChange(.satisfiedWifi)
        transport.queuedEvents = [.blocksChanged(session: "session-a", maxOrd: 101, generation: 99)]
        await coordinator.pollEventsNow()

        transport.isReachable = false
        await coordinator.handleNetworkPathChange(.unsatisfied)
        let postGenRes = await coordinator.fetchDiff(objectSha256: diffSha, session: "session-a")
        XCTAssertEqual(postGenRes, .notCachedOffline(objectSha256: diffSha), "Stale generation diff cache must be invalidated")
    }

    // MARK: - 9. Gate 2 P0-8 & P1-6: Per-Session Draft Isolation, In-Flight Edit Preservation & Same-ms UUIDs

    @MainActor
    func testPerSessionDraftIsolationInFlightEditPreservationAndSameMsUUIDs() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let service = ReplicaService(databaseURL: dbURL)
        let coordinator = SyncCoordinator(
            replicaService: service,
            identityStore: makeIsolatedKeychainStore(),
            pairingProvider: MockPairingProvider(),
            transport: MockSyncTransport(),
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        )

        let vc = TimelineViewController(service: service, syncCoordinator: coordinator, launchMode: .benchmarkSample)
        vc.loadViewIfNeeded()
        let exp = expectation(description: "bootstrap")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)

        // 1. P0-8: Draft in Session A MUST NOT leak into Session B on switch!
        vc.recordComposerEdit("仅属于会话 A 的草稿")
        await vc.switchSession(to: "session-b")
        XCTAssertEqual(vc.currentSession, "session-b")
        XCTAssertEqual(vc.inputViewField.text, "", "Session A draft must be cleared/swapped immediately on switch to Session B")

        // Switch back to main -> Session A draft restored
        await vc.switchSession(to: "main")
        XCTAssertEqual(vc.inputViewField.text, "仅属于会话 A 的草稿")

        // 2. P0-8: User edits composer while send is in-flight -> send completion MUST NOT clear newer text!
        let inFlightSend = Task { @MainActor in
            await vc.submitComposerText(simulatedSendDelayNs: 120_000_000)
        }
        try await Task.sleep(nanoseconds: 25_000_000)
        vc.recordComposerEdit("发送期间用户输入的新草稿")
        let sendResult = await inFlightSend.value
        XCTAssertTrue(sendResult)
        XCTAssertEqual(vc.inputViewField.text, "发送期间用户输入的新草稿", "In-flight send must NEVER wipe newer user edits")

        // 3. P1-6: Two consecutive rapid sends allocate distinct full UUID task/command IDs (zero same-second collisions)
        vc.recordComposerEdit("同毫秒任务 1")
        let sentRapid1 = await vc.submitComposerText()
        XCTAssertTrue(sentRapid1)
        vc.recordComposerEdit("同毫秒任务 2")
        let sentRapid2 = await vc.submitComposerText()
        XCTAssertTrue(sentRapid2)

        let bubbles = try await service.fetchBubblesAndDraft(session: "main").bubbles
        XCTAssertGreaterThanOrEqual(bubbles.count, 3)
        let taskIds = Set(bubbles.map(\.task))
        let cmdIds = Set(bubbles.map(\.commandId))
        XCTAssertEqual(taskIds.count, bubbles.count, "Every independent send must get a unique full UUID taskId")
        XCTAssertEqual(cmdIds.count, bubbles.count, "Every independent send must get a unique full UUID commandId")
        for tid in taskIds {
            XCTAssertGreaterThanOrEqual(tid.count, 40, "Task ID must use full UUID, not truncated/timestamp")
        }
    }

    // MARK: - 10. Gate 2 P1-5: Confirmed Formal Task Follow-Up & Cancel + Immediate Online Sync

    @MainActor
    func testConfirmedFormalTaskFollowUpAndCancelTriggerImmediateSync() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(databaseURL: dbURL)
        let transport = MockSyncTransport()
        let confirmed = SessionTaskRef(
            taskId: "ios-task-confirmed-uuid-001",
            rev: 4,
            state: "Running",
            submitCommandId: "ios-cmd-confirmed-001"
        )
        transport.tasksBySession["main"] = [confirmed]
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coordinator = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )

        let vc = TimelineViewController(service: service, syncCoordinator: coordinator, launchMode: .benchmarkSample)
        vc.loadViewIfNeeded()
        let exp = expectation(description: "bootstrap")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)

        _ = await coordinator.connectAndSync(reason: "load-confirmed-tasks")
        XCTAssertEqual(vc.confirmedTasks, [confirmed])
        XCTAssertTrue(vc.isConfirmedTasksBarVisible, "Confirmed task bar must expose Follow-Up & Cancel even with 0 pending bubbles")

        // 1. Follow-up on confirmed formal task attaches expectedRev=4
        vc.startFollowUpOnConfirmedTask(confirmed)
        vc.recordComposerEdit("追加指令给已确认任务")
        let sentFollowUp = await vc.submitComposerText()
        XCTAssertTrue(sentFollowUp)
        let bubbles = try await service.fetchBubblesAndDraft(session: "main").bubbles
        XCTAssertEqual(bubbles.last?.task, confirmed.taskId)

        // 2. R2 P1-3: Desktop creates a new formal task -> BlocksChanged refreshes formal task bar!
        let desktopTask = SessionTaskRef(
            taskId: "desktop-task-uuid-7777",
            rev: 7,
            state: "Running",
            submitCommandId: "desktop-cmd-7777"
        )
        transport.tasksBySession["main"] = [confirmed, desktopTask]
        transport.queuedEvents = [.blocksChanged(session: "main", maxOrd: 100_005, generation: 9)]
        await coordinator.pollEventsNow()
        XCTAssertTrue(vc.confirmedTasks.contains(desktopTask), "BlocksChanged must refresh formal confirmed tasks from Desktop")

        // 3. Phone cancels the Desktop-created formal task via cancelTask(taskId:expectedRev:cancelCommandId:)
        var cancelledTaskIds: [(String, UInt64)] = []
        service.onCancelTaskCalledForTest = { taskId, expectedRev, _ in
            cancelledTaskIds.append((taskId, expectedRev))
            // Simulate Home advancing task to Cancelled on next sync
            transport.tasksBySession["main"] = [
                confirmed,
                SessionTaskRef(taskId: taskId, rev: expectedRev + 1, state: "Cancelled", submitCommandId: desktopTask.submitCommandId),
            ]
            return .queued
        }

        let syncsBeforeCancel = transport.syncOnceCount
        let cancelOutcome = await vc.cancelConfirmedTask(desktopTask)
        XCTAssertEqual(cancelOutcome, .queued, "Desktop-created task cancel must succeed via cancelTask, not NotFound")
        XCTAssertEqual(cancelledTaskIds.first?.0, desktopTask.taskId)
        XCTAssertEqual(cancelledTaskIds.first?.1, 7)
        XCTAssertGreaterThan(transport.syncOnceCount, syncsBeforeCancel, "Online cancel must trigger immediate syncOnce()")
        XCTAssertEqual(
            vc.confirmedTasks.first(where: { $0.taskId == desktopTask.taskId })?.state,
            "Cancelled",
            "Confirmed task state must advance to Cancelled after sync"
        )
    }

    // MARK: - 11. Disk Full Preserves Composer Draft & Displays Warning

    @MainActor
    func testDiskFullPreservesComposerDraftAndShowsWarning() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let service = ReplicaService(databaseURL: dbURL)
        let coordinator = SyncCoordinator(
            replicaService: service,
            identityStore: makeIsolatedKeychainStore(),
            pairingProvider: MockPairingProvider(),
            transport: MockSyncTransport(),
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        )

        let vc = TimelineViewController(service: service, syncCoordinator: coordinator, launchMode: .benchmarkSample)
        vc.loadViewIfNeeded()

        let exp = expectation(description: "bootstrap")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)

        let importantDraft = "重要需求：千万不要在磁盘满时丢掉这段草稿"
        vc.recordComposerEdit(importantDraft)
        service.simulateDiskFullForTest(enabled: true)

        let ok = await vc.submitComposerText()
        XCTAssertFalse(ok)
        XCTAssertEqual(vc.inputViewField.text, importantDraft, "Composer draft MUST be preserved intact on DiskFull")
        XCTAssertNotNil(vc.lastDiskFullAlertMessage)

        // Retrying after disk recovery reuses the same intent ID and succeeds cleanly!
        service.simulateDiskFullForTest(enabled: false)
        let okAfterRecovery = await vc.submitComposerText()
        XCTAssertTrue(okAfterRecovery)
        XCTAssertEqual(vc.inputViewField.text, "")
        XCTAssertEqual(vc.bubbles.count, 1)
    }

    // MARK: - 12. Metrics Panel Tracks M2 Sync Telemetry & Info.plist Permissions Check

    @MainActor
    func testMetricsPanelAndInfoPlistPrivacyPermissions() {
        let status = SyncStatusSnapshot(
            connected: true,
            revoked: false,
            lastSyncMs: UInt64(Date().timeIntervalSince1970 * 1000.0),
            homeId: "home-1",
            homeEpoch: 2,
            policyGeneration: 3,
            pendingOutboxCount: 2,
            lastError: nil
        )
        let metrics = SyncMetricsSnapshot(
            connectMs: 14.5,
            catchupMs: 22.8,
            lastEventLatencyMs: 19.0,
            bytesRx: 8192,
            bytesTx: 2048,
            reconnectCount: 3
        )
        MetricsTracker.shared.recordSyncMetrics(
            status: status,
            metrics: metrics,
            stateLabel: "在线",
            observedReconnects: 3,
            fallbackCatchupMs: 22.8
        )

        let panel = MetricsPanelView()
        panel.refresh()
        XCTAssertTrue(panel.detailsText.contains("M2 同步: 状态 在线"))
        XCTAssertTrue(panel.detailsText.contains("连接 14.5ms"))
        XCTAssertTrue(panel.detailsText.contains("追平 22.8ms"))
        XCTAssertTrue(panel.detailsText.contains("待发箱 2 条"))
        XCTAssertTrue(panel.detailsText.contains("切网重连 3 次"))

        // Gate 2 P0-9: Verify required Info.plist privacy declarations & encryption flag in host app bundle
        let info = Bundle.main.infoDictionary ?? [:]
        XCTAssertNotNil(info["NSCameraUsageDescription"], "NSCameraUsageDescription must be declared")
        XCTAssertNotNil(info["NSFaceIDUsageDescription"], "NSFaceIDUsageDescription must be declared")
        XCTAssertNotNil(info["NSLocalNetworkUsageDescription"], "NSLocalNetworkUsageDescription must be declared")
        XCTAssertEqual(info["ITSAppUsesNonExemptEncryption"] as? Bool, false)
    }

    // MARK: - 13. Gate 2 P1-9: Real Non-Mock UniFFI Bridge Tests (Owner Isolation, Draft CAS, DiskFull, RevocationWipe, Error Mapping)

    func testRealFfiReplicaSimulateDiskFullDraftCasAndApplyRevocationWipe() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }
        let dbURL = baseDir.appendingPathComponent("replica.db")

        // 1. Open real Rust WovraReplicaHandle via bundled 100k DB
        let service = ReplicaService(databaseURL: dbURL, baseDirectoryURL: baseDir)
        let initialStats = try await service.openAndPrepare(resetFromBundle: true)
        XCTAssertEqual(initialStats.presentBlocks, 99_970)

        guard let rawHandle = service.rawFfiHandle() else {
            XCTFail("Expected live WovraReplicaHandle after openAndPrepare")
            return
        }

        // 2. Real Rust simulateDiskFullForTest(true) -> FfiError.DiskFull
        rawHandle.simulateDiskFullForTest(enabled: true)
        XCTAssertThrowsError(try rawHandle.saveDraft(session: "main", text: "disk-full-draft")) { err in
            if case FfiError.DiskFull = err { /* expected */ } else { XCTFail("Expected FfiError.DiskFull, got \(err)") }
        }
        rawHandle.simulateDiskFullForTest(enabled: false)

        // 3. Draft CAS rejects stale version and accepts current version (P0-8)
        let initialDraft = try await service.fetchDraftWithVersion(session: "main")
        let saved1 = try await service.saveDraftCas(session: "main", text: "v1 draft", expectedVersion: initialDraft.version)
        XCTAssertEqual(saved1.version, initialDraft.version + 1)
        do {
            _ = try await service.saveDraftCas(session: "main", text: "stale overwrite", expectedVersion: initialDraft.version)
            XCTFail("Expected versionConflict on stale draft CAS")
        } catch let err as SyncTransportError {
            if case .versionConflict = err { /* expected */ } else { XCTFail("Expected .versionConflict, got \(err)") }
        }
        XCTAssertEqual(try rawHandle.draft(session: "main"), "v1 draft")

        // 4. Real Rust getCachedObjectDiff returns FfiError.NotCachedOffline
        XCTAssertThrowsError(try rawHandle.getCachedObjectDiff(objectSha256: "0000111122223333", session: "main")) { err in
            if case FfiError.NotCachedOffline = err { /* expected */ } else { XCTFail("Expected FfiError.NotCachedOffline, got \(err)") }
        }

        // 5. Real Rust applyRevocationWipe + scrub wipes session & leaves 0-byte WAL
        let outcome = try await service.applyRevocationWipeAndScrub(session: "main")
        XCTAssertTrue(outcome.isComplete)
        let afterStats = try rawHandle.stats(session: "main")
        XCTAssertEqual(afterStats.presentBlocks, 0)
        XCTAssertEqual(afterStats.walBytes, 0)

        // 6. Real Rust ffiPairBegin via LiveFfiPairingProvider links & rejects malformed QR
        let livePairing = LiveFfiPairingProvider()
        do {
            _ = try await livePairing.beginPairing(qrPayload: "{invalid-qr", deviceName: "iPhone 18 Pro Max")
            XCTFail("Expected pairingFailed")
        } catch let err as SyncTransportError {
            if case .pairingFailed = err { /* expected */ } else { XCTFail("Expected .pairingFailed, got \(err)") }
        }

        // 7. Error mapper strictly isolates PermissionDenied / SessionLocked / TlsUntrusted / DeviceRevoked (P0-3)
        let mappedLocked = LiveFfiErrorMapper.map(FfiError.Locked, defaultSession: "s-only")
        if case .sessionLocked(let s, _) = mappedLocked {
            XCTAssertEqual(s, "s-only")
        } else {
            XCTFail("FfiError.Locked must map to .sessionLocked, NOT .deviceRevoked! Got \(mappedLocked)")
        }
        if case .permissionDenied = LiveFfiErrorMapper.map(FfiError.PermissionDenied(message: "no approve")) {
            // expected
        } else {
            XCTFail("Expected .permissionDenied")
        }
        if case .sessionLocked(let s, _) = LiveFfiErrorMapper.map(FfiError.SessionLocked(session: "s-revoked")) {
            XCTAssertEqual(s, "s-revoked")
        } else {
            XCTFail("Expected .sessionLocked(s-revoked)")
        }
        if case .tlsUntrusted = LiveFfiErrorMapper.map(FfiError.TlsUntrusted(message: "bad fp")) {
            // expected
        } else {
            XCTFail("Expected .tlsUntrusted")
        }
        if case .deviceRevoked = LiveFfiErrorMapper.map(FfiError.DeviceRevoked(message: "revoked")) {
            // expected
        } else {
            XCTFail("Expected .deviceRevoked")
        }
        if case .offlineGrantExpired = LiveFfiErrorMapper.map(FfiError.OfflineGrantExpired(message: "expired")) {
            // expected
        } else {
            XCTFail("Expected .offlineGrantExpired")
        }

        // 8. Real Rust openWithOwner + saveOfflineGrant / checkOfflineGrant + owner mismatch rejection + cancelTask (R2 P0-1, P0-2, P1-3)
        let ownerPath = baseDir.appendingPathComponent("owner-isolated.db").path
        let owned = try WovraReplicaHandle.openWithOwner(
            path: ownerPath,
            account: "acc-1",
            workspace: "ws-prod",
            homeId: "home-fp-1",
            deviceId: "iphone-18pm"
        )
        let farFutureMs = UInt64(Date().timeIntervalSince1970 * 1000.0) + 3_600_000
        try owned.saveOfflineGrant(expiresAtMs: farFutureMs, policyGeneration: 5)
        let validGrant = try owned.checkOfflineGrant(nowMs: farFutureMs - 1_000)
        XCTAssertTrue(validGrant.valid)
        XCTAssertEqual(validGrant.policyGeneration, 5)

        // Real Rust cancelTask(taskId:expectedRev:cancelCommandId:) queues cancel for remote Desktop task!
        let cancelOutcome = try owned.cancelTask(
            taskId: "desktop-created-task-uuid-1",
            expectedRev: 3,
            cancelCommandId: ReplicaService.makeCommandId(prefix: "ios-cancel")
        )
        XCTAssertEqual(cancelOutcome, .queued)

        // Real Rust send with empty draft does NOT spuriously bump draftVersion when draft was already nil!
        let preDraft = try owned.draftWithVersion(session: "empty-s")
        let queued = try owned.send(req: FfiSendRequest(
            commandId: ReplicaService.makeCommandId(),
            session: "empty-s",
            task: ReplicaService.makeTaskId(),
            text: "direct send without draft",
            budgetUnits: 1,
            pinnedRunner: "",
            retrySafe: true,
            expectedDraftVersion: preDraft.version
        ))
        XCTAssertEqual(queued.draftVersion, preDraft.version)

        let expiredGrant = try owned.checkOfflineGrant(nowMs: farFutureMs + 10_000)
        XCTAssertFalse(expiredGrant.valid)
        XCTAssertEqual(expiredGrant.expiresAtMs, farFutureMs)

        // Opening the same DB path with a different Home ID MUST be rejected by Rust ownership enforcement!
        XCTAssertThrowsError(try WovraReplicaHandle.openWithOwner(
            path: ownerPath,
            account: "acc-1",
            workspace: "ws-prod",
            homeId: "home-fp-DIFFERENT",
            deviceId: "iphone-18pm"
        ))
    }

    // MARK: - 14. Gate 2 R2 P0-1: Re-pairing Freezes & Resets Identity Generation (Zero Draft/FollowUp Leakage)

    @MainActor
    func testRepairingFreezesAndClearsDraftAndFollowUpTargetWithoutLeakingToNewIdentity() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }

        let service = ReplicaService(baseDirectoryURL: baseDir)
        let transport = MockSyncTransport()
        let net = MockNetworkPathObserver(initialState: .unsatisfied)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )

        let idA = sampleIdentity(workspace: "w1", homeCertFp: "sha256:home-A-orig", deviceId: "dev-A")
        try await coord.applyPairedIdentity(idA)

        let vc = TimelineViewController(service: service, syncCoordinator: coord, launchMode: .production)
        vc.loadViewIfNeeded()
        let exp = expectation(description: "boot-A")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 5.0)

        // User edits draft & selects a follow-up target on Identity A ("main")
        vc.recordComposerEdit("属于身份 A 的机密草稿")
        vc.startFollowUpOnConfirmedTask(SessionTaskRef(taskId: "task-from-A", rev: 2, state: "Running", submitCommandId: "cmd-A"))
        XCTAssertEqual(vc.inputViewField.text, "属于身份 A 的机密草稿")
        XCTAssertEqual(vc.activeFollowUpTargetTask, "task-from-A")

        let idGenBefore = coord.identityGeneration

        // Re-pair to Identity B (different Home, same workspace "w1", clean empty "main")
        let idB = sampleIdentity(workspace: "w1", homeCertFp: "sha256:home-B-new", deviceId: "dev-B")
        try await coord.applyPairedIdentity(idB)
        try await Task.sleep(nanoseconds: 300_000_000) // Wait past old 250ms debounce to prove old task was cancelled!

        XCTAssertGreaterThan(coord.identityGeneration, idGenBefore)
        XCTAssertEqual(vc.inputViewField.text, "", "Identity A draft MUST NOT remain in composer after re-pairing to B")
        XCTAssertNil(vc.activeFollowUpTargetTask, "Identity A follow-up target MUST be cleared on re-pairing")
        let draftInB = try await service.fetchDraftWithVersion(session: "main")
        XCTAssertNil(draftInB.text, "Identity B database MUST NOT receive Identity A's cancelled debounced draft")
        let bubblesInB = try await service.fetchBubblesAndDraft(session: "main").bubbles
        XCTAssertTrue(bubblesInB.isEmpty)
    }

    // MARK: - 15. Gate 2 R2 P0-2: Real-Time Offline Grant Expiry Locks Screen & Blocks Local Paging

    @MainActor
    func testOfflineGrantRealTimeExpiryLocksScreenAndBlocksLocalPagingUntilOnlineRenewal() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }

        let service = ReplicaService(baseDirectoryURL: baseDir)
        let transport = MockSyncTransport()
        transport.isReachable = false
        let net = MockNetworkPathObserver(initialState: .unsatisfied)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )

        var fakeNowMs: UInt64 = UInt64(Date().timeIntervalSince1970 * 1000.0)
        coord.nowMsProvider = { fakeNowMs }

        try await coord.applyPairedIdentity(sampleIdentity())
        // Grant expires 500ms after real wall-clock now so initial Rust reads succeed, then expires cleanly!
        try await coord.setOfflineGrantDeadline(expiresAtMs: fakeNowMs + 500, policyGeneration: 3)

        let vc = TimelineViewController(service: service, syncCoordinator: coord, launchMode: .production)
        vc.loadViewIfNeeded()
        let exp = expectation(description: "boot-valid-grant")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 5.0)
        XCTAssertFalse(vc.isAuthGateVisible, "Valid offline grant should allow viewing")

        // Advance clock past offline grant expiry while in Airplane mode (no user action, then foreground resume)
        fakeNowMs += 1_000
        let stillValid = await coord.verifyOfflineGrantNow()
        XCTAssertFalse(stillValid)
        XCTAssertTrue(coord.isOfflineGrantLocked)
        XCTAssertTrue(vc.isAuthGateVisible, "Screen MUST immediately lock when offline grant crosses deadline")
        XCTAssertTrue(vc.authGateTitleText.contains("离线授权已过期"))
        XCTAssertTrue(vc.blocks.isEmpty)

        // Local paging must be refused while locked
        let drift = await vc.loadOlderPage()
        XCTAssertNil(drift, "Local paging MUST be rejected once offline grant expires")

        // Come online -> online auth & reconciliation succeeds -> grant renews & unlocks!
        transport.isReachable = true
        await coord.handleNetworkPathChange(.satisfiedWifi)
        XCTAssertFalse(coord.isOfflineGrantLocked)
        XCTAssertFalse(vc.isAuthGateVisible, "Online auth + reconciliation should renew grant and unlock")
    }

    // MARK: - 16. Gate 2 R2 P0-3: Authentic Empty Authorized Sessions & Re-grant Recovery

    @MainActor
    func testEmptyAuthorizedSessionsShowsEmptyStateAndRecoversOnRegrant() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(databaseURL: dbURL)
        let transport = MockSyncTransport()
        transport.sessions = [] // Empty authorized catalog from Home!
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )

        let vc = TimelineViewController(service: service, syncCoordinator: coord, launchMode: .benchmarkSample)
        vc.loadViewIfNeeded()
        let exp = expectation(description: "boot-empty-catalog")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)

        _ = await coord.connectAndSync(reason: "empty-catalog")
        XCTAssertTrue(coord.hasNoAuthorizedSessions)
        XCTAssertEqual(vc.availableSessionsForSwitcher(), [], "Empty authorizedSessions MUST NOT fall back to current session")
        XCTAssertTrue(vc.isAuthGateVisible)
        XCTAssertEqual(vc.authGateTitleText, "暂无授权会话")

        // Admin re-grants "main" -> next sync recovers & unlocks view
        transport.sessions = ["main"]
        _ = await coord.syncNow(reason: "regranted")
        XCTAssertFalse(coord.hasNoAuthorizedSessions)
        XCTAssertEqual(vc.availableSessionsForSwitcher(), ["main"])
        XCTAssertFalse(vc.isAuthGateVisible)
    }

    // MARK: - 17. Gate 2 R2 P0-4: Session Revocation Clears Input Without Write-Back + Cleans Staging .part Files

    @MainActor
    func testSessionRevocationClearsInputWithoutWriteBackAndRemovesStagingPartFiles() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }
        let dbURL = baseDir.appendingPathComponent("replica.db")

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(databaseURL: dbURL, baseDirectoryURL: baseDir)
        let transport = MockSyncTransport()
        transport.sessions = ["main", "session-a"]
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )

        let vc = TimelineViewController(service: service, syncCoordinator: coord, launchMode: .benchmarkSample)
        vc.loadViewIfNeeded()
        let exp = expectation(description: "boot-r2-p04")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)
        _ = await coord.connectAndSync(reason: "init")

        // Switch to session-a, cache a diff, create a staging .part file, and edit input
        await vc.switchSession(to: "session-a")
        coord.cacheDiff(objectSha256: "sha-a", session: "session-a", content: "+secret line")
        let stagingDir = dbURL.deletingLastPathComponent().appendingPathComponent("wovra-object-staging", isDirectory: true)
        try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)
        let partFile = stagingDir.appendingPathComponent("session-a-obj.part")
        try Data("partial download".utf8).write(to: partFile)
        XCTAssertTrue(FileManager.default.fileExists(atPath: partFile.path))

        vc.recordComposerEdit("绝不能被回存的 session-a 草稿")

        // Revoke session-a online while keeping "main"
        transport.sessions = ["main"]
        transport.queuedEvents = [.sessionRevoked(session: "session-a", reason: "narrowed")]
        await coord.pollEventsNow()
        try await Task.sleep(nanoseconds: 300_000_000)

        XCTAssertFalse(coord.isRevoked, "Keychain & device must remain intact")
        XCTAssertTrue(keychain.hasIdentity())
        XCTAssertEqual(vc.currentSession, "main")
        XCTAssertEqual(vc.inputViewField.text, "", "Revoked session-a input must NEVER leak into main")
        XCTAssertFalse(FileManager.default.fileExists(atPath: partFile.path), "Session-a .part staging file must be deleted")

        // Verify session-a's draft was NEVER written back to SQLite!
        let diskDraftA = try await service.fetchDraftWithVersion(session: "session-a")
        XCTAssertNil(diskDraftA.text, "Revoked session-a input must NEVER be written back to disk")
    }

    // MARK: - 18. Gate 2 R2 P0-5: Crash-Restart Device Revocation Recovery Cleans Exact StorageKey With No Handle

    @MainActor
    func testCrashRestartDeviceRevocationRecoveryCleansExactStorageKeyWithNoOpenHandle() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        let revokedId = sampleIdentity(workspace: "w1", homeCertFp: "sha256:revoked-home", deviceId: "dev-revoked")
        try keychain.save(revokedId)

        let revokedOwner = ReplicaOwner(identity: revokedId)
        let otherOwner = ReplicaOwner(workspace: "w2", homeId: "sha256:other-home", deviceId: "dev-other")

        // Populate files for BOTH revokedOwner and an unrelated otherOwner
        let revokedDB = ReplicaService.isolatedDatabaseURL(for: revokedOwner, baseDir: baseDir)
        let revokedDir = revokedDB.deletingLastPathComponent()
        let revokedStaging = ReplicaService.protectedStagingDirectoryURL(for: revokedOwner, baseDir: baseDir)
        try FileManager.default.createDirectory(at: revokedDir, withIntermediateDirectories: true)
        try Data("db".utf8).write(to: revokedDB)
        try Data("wal".utf8).write(to: URL(fileURLWithPath: revokedDB.path + "-wal"))
        try Data("shm".utf8).write(to: URL(fileURLWithPath: revokedDB.path + "-shm"))
        try Data("part".utf8).write(to: revokedStaging.appendingPathComponent("chunk.part"))

        let otherDB = ReplicaService.isolatedDatabaseURL(for: otherOwner, baseDir: baseDir)
        try FileManager.default.createDirectory(at: otherDB.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("other-db".utf8).write(to: otherDB)

        // Simulate crash after writing RevocationCleanupRecord (fresh ReplicaService has NO open handle!)
        let freshService = ReplicaService(baseDirectoryURL: baseDir)
        XCTAssertNil(freshService.rawFfiHandle())
        let freshCoord = SyncCoordinator(
            replicaService: freshService,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: MockSyncTransport(),
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        )
        freshCoord.persistRevocationCleanupRecordForTest(RevocationCleanupRecord(
            reason: "崩溃前收到整机撤权",
            ownerStorageKey: revokedOwner.storageKey,
            replicaDirPath: revokedDir.path,
            databasePath: revokedDB.path,
            stagingDirPath: revokedStaging.path,
            keychainDeletePending: true,
            dbWipePending: true,
            walScrubPending: true,
            diskFilesDeletePending: true
        ))

        let startup = await freshCoord.prepareProductionStartup()
        if case .deviceRevoked = startup { /* expected */ } else { XCTFail("Expected .deviceRevoked, got \(startup)") }

        // Exact revoked files & Keychain MUST be completely gone, while otherOwner is untouched!
        XCTAssertFalse(keychain.hasIdentity())
        XCTAssertNil(freshCoord.pendingRevocationCleanup)
        XCTAssertFalse(FileManager.default.fileExists(atPath: revokedDB.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: revokedDB.path + "-wal"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: revokedDB.path + "-shm"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: revokedStaging.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: otherDB.path), "Unrelated owner directory must NEVER be deleted")
    }

    // MARK: - 19. Gate 2 R2 P0-6: Fast Session Switch (<250ms) Preserves Draft on Disk & Empty-Draft Send Version Consistency

    @MainActor
    func testFastSessionSwitchBefore250msPreservesEditsOnDiskAndEmptyDraftSendHasNoVersionDrift() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let service = ReplicaService(databaseURL: dbURL)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: makeIsolatedKeychainStore(),
            pairingProvider: MockPairingProvider(),
            transport: MockSyncTransport(),
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        )

        let vc = TimelineViewController(service: service, syncCoordinator: coord, launchMode: .benchmarkSample)
        vc.loadViewIfNeeded()
        let exp = expectation(description: "boot-r2-p06")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)

        // 1. Save "旧" durably, then edit to "旧+新" and switch A -> B -> A within < 250ms!
        vc.recordComposerEdit("旧")
        await vc.waitForAllPendingDraftSaves()

        vc.recordComposerEdit("旧+新")
        await vc.switchSession(to: "session-b") // immediate flush queued (< 250ms)!
        await vc.switchSession(to: "main")      // immediately back to A!
        XCTAssertEqual(vc.inputViewField.text, "旧+新", "Switching back to A must keep latest unsaved edit, not overwrite with stale '旧'")
        await vc.waitForAllPendingDraftSaves()

        // Close & reopen fresh client from disk -> verify disk strictly equals "旧+新"!
        await service.closeHandle()
        let reopened = ReplicaService(databaseURL: dbURL)
        _ = try await reopened.openAndPrepare(resetFromBundle: false)
        let persisted = try await reopened.fetchDraftWithVersion(session: "main")
        XCTAssertEqual(persisted.text, "旧+新", "Disk draft after fast A->B->A switch must strictly equal '旧+新'")

        // 2. Empty-draft send followed immediately by edit & CAS save must have ZERO version drift!
        let vc2 = TimelineViewController(service: reopened, syncCoordinator: SyncCoordinator(
            replicaService: reopened,
            identityStore: makeIsolatedKeychainStore(),
            pairingProvider: MockPairingProvider(),
            transport: MockSyncTransport(),
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        ), launchMode: .benchmarkSample)
        vc2.loadViewIfNeeded()
        let exp2 = expectation(description: "boot-vc2")
        vc2.bootstrap { exp2.fulfill() }
        await fulfillment(of: [exp2], timeout: 10.0)

        // Switch to clean session with nil draft on disk, send directly (without waiting for debounce), then edit & save!
        await vc2.switchSession(to: "clean-session")
        vc2.inputViewField.text = "无草稿直接发送"
        let sentOK = await vc2.submitComposerText()
        XCTAssertTrue(sentOK)

        vc2.recordComposerEdit("发送后立刻编辑的新草稿")
        await vc2.waitForAllPendingDraftSaves()
        let savedAfterSend = try await reopened.fetchDraftWithVersion(session: "clean-session")
        XCTAssertEqual(savedAfterSend.text, "发送后立刻编辑的新草稿")
    }

    // MARK: - 20. Gate 2 R2 P1-5: Unchanged Wi-Fi Home Restart Auto Backoff Reconnect & Outbox Flush

    @MainActor
    func testHomeRestartOnUnchangedWifiTriggersAutoBackoffReconnectAndFlushesOutbox() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(databaseURL: dbURL)
        _ = try await service.openAndPrepare(resetFromBundle: true)

        let transport = MockSyncTransport()
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )
        coord.reconnectBackoffScheduleMs = [20, 40, 80]

        _ = await coord.connectAndSync(reason: "initial-wifi")
        XCTAssertTrue(coord.isOnline)

        // Queue a local outbox command, then simulate Home restarting while Wi-Fi path stays unchanged!
        _ = try await service.send(session: "main", task: ReplicaService.makeTaskId(), text: "Home 重启期间排队派单", commandId: "cmd-home-restart-1")
        transport.failReconnectAttemptsRemaining = 1 // 1st backoff attempt fails (Home booting), 2nd succeeds!
        transport.queuedEvents = [.disconnected(reason: "home daemon restarting")]

        // Poll receives `.disconnected` -> triggers automatic background backoff reconnect (NO NWPathMonitor change, NO manual refresh!)
        await coord.pollEventsNow()
        XCTAssertFalse(coord.isOnline)

        // Wait for exponential backoff reconnect loop (20ms + 40ms + buffer)
        try await Task.sleep(nanoseconds: 250_000_000)

        XCTAssertTrue(coord.isOnline, "Coordinator MUST auto-reconnect after Home restart even when Wi-Fi path did not change")
        XCTAssertGreaterThanOrEqual(coord.autoReconnectAttemptCount, 2)
        XCTAssertTrue(transport.flushedOutboxLog.contains("cmd-home-restart-1"), "Queued outbox command must be flushed automatically after reconnect")
    }

    // MARK: - 21. Gate 2 R3 P0-1: Directory Query Failure & All Mode MUST NEVER Wipe Local Drafts/Outbox

    @MainActor
    func testDirectoryQueryFailureAndAllModeNeverWipeLocalDraftsOrOutbox() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(databaseURL: dbURL)
        _ = try await service.openAndPrepare(resetFromBundle: true)
        _ = try await service.saveDraft(session: "main", text: "重要草稿不可误删")
        _ = try await service.send(session: "local-uncreated", task: ReplicaService.makeTaskId(), text: "本地新建会话待发任务")
        _ = try await service.saveDraft(session: "local-uncreated", text: "本地新建会话草稿")

        let transport = MockSyncTransport()
        transport.failAuthorizedSessionsError = .network(message: "directory query timed out")
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )
        coord.reconnectBackoffScheduleMs = [5_000]

        // Part A: Directory query failure -> sync is incomplete, ZERO wipes, disk draft & outbox 100% intact!
        let statusFailedDir = await coord.connectAndSync(reason: "dir-fail")
        XCTAssertEqual(statusFailedDir.outcome, .incomplete)
        XCTAssertEqual(service.revocationWipeCount, 0, "Directory failure must NEVER trigger revocation wipe")
        let mainDraftAfterFail = try await service.fetchDraftWithVersion(session: "main").text
        XCTAssertEqual(mainDraftAfterFail, "重要草稿不可误删")

        // Part B: `All` mode (`allSessions = true`) where Home only lists ["main"] MUST NOT delete "local-uncreated"!
        transport.failAuthorizedSessionsError = nil
        transport.allSessionsMode = true
        transport.sessions = ["main"]
        _ = coord.switchSession(to: "local-uncreated")
        let statusAll = await coord.syncNow(reason: "all-mode-sync")
        XCTAssertEqual(statusAll.outcome, .complete)
        XCTAssertEqual(service.revocationWipeCount, 0, "All mode must NEVER wipe local sessions absent from Home list")
        let localDraftAfterAll = try await service.fetchDraftWithVersion(session: "local-uncreated").text
        let localBubblesAfterAll = try await service.fetchBubblesAndDraft(session: "local-uncreated").bubbles.count
        XCTAssertEqual(localDraftAfterAll, "本地新建会话草稿")
        XCTAssertEqual(localBubblesAfterAll, 1)
    }

    // MARK: - 22. Gate 2 R3 P0-2: Same-Batch [disconnected, sessionRevoked] & [sessionRevoked, disconnected] Both Clear UI/Cache

    @MainActor
    func testPollEventsProcessesRevocationBeforeDisconnectedInBothOrders() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(databaseURL: dbURL)
        let transport = MockSyncTransport()
        transport.sessions = ["main", "s-rev-1", "s-rev-2"]
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )
        coord.reconnectBackoffScheduleMs = [5_000]

        let vc = TimelineViewController(service: service, syncCoordinator: coord, launchMode: .benchmarkSample)
        vc.loadViewIfNeeded()
        let exp = expectation(description: "boot-r3-p02")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)
        _ = await coord.connectAndSync(reason: "init")

        // Order 1: [.disconnected, .sessionRevoked] — disconnected arrives FIRST in same batch!
        await vc.switchSession(to: "s-rev-1")
        coord.cacheDiff(objectSha256: "sha-rev-1", session: "s-rev-1", content: "+secret1")
        vc.recordComposerEdit("不可残留的 s-rev-1 输入")
        transport.isReachable = false
        transport.queuedEvents = [
            .disconnected(reason: "drop-before-revoke"),
            .sessionRevoked(session: "s-rev-1", reason: "revoked-in-same-batch"),
        ]
        await coord.pollEventsNow()

        XCTAssertTrue(coord.isSessionRevoked("s-rev-1"), "SessionRevoked MUST be processed even when .disconnected appears earlier in the batch")
        XCTAssertEqual(vc.inputViewField.text, "", "Input for s-rev-1 must be cleared immediately")
        let diff1 = await coord.fetchDiff(objectSha256: "sha-rev-1", session: "s-rev-1")
        if case .failed = diff1 { /* expected: revoked session diff is purged & blocked */ } else {
            XCTFail("Diff cache for revoked s-rev-1 must be purged and blocked, got \(diff1)")
        }

        // Order 2: reconnect, then [.sessionRevoked, .disconnected]
        transport.isReachable = true
        transport.sessions = ["main", "s-rev-2"]
        _ = await coord.connectAndSync(reason: "reconn")
        await vc.switchSession(to: "s-rev-2")
        coord.cacheDiff(objectSha256: "sha-rev-2", session: "s-rev-2", content: "+secret2")
        vc.recordComposerEdit("不可残留的 s-rev-2 输入")
        transport.isReachable = false
        transport.queuedEvents = [
            .sessionRevoked(session: "s-rev-2", reason: "revoked-first"),
            .disconnected(reason: "drop-after-revoke"),
        ]
        await coord.pollEventsNow()

        XCTAssertTrue(coord.isSessionRevoked("s-rev-2"))
        XCTAssertEqual(vc.inputViewField.text, "")
        let diff2 = await coord.fetchDiff(objectSha256: "sha-rev-2", session: "s-rev-2")
        if case .failed = diff2 { /* expected: revoked session diff is purged & blocked */ } else {
            XCTFail("Diff cache for revoked s-rev-2 must be purged and blocked, got \(diff2)")
        }
    }

    // MARK: - 23. Gate 2 R3 P0-3: In-Flight Draft CAS Conflict Retry Aborts Immediately Upon Revocation (Zero Disk Residue)

    @MainActor
    func testInFlightDraftCasConflictRetryAbortsOnRevocationLeavingZeroDiskResidue() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(databaseURL: dbURL)
        let transport = MockSyncTransport()
        transport.sessions = ["main", "s-cas"]
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )

        let vc = TimelineViewController(service: service, syncCoordinator: coord, launchMode: .benchmarkSample)
        vc.loadViewIfNeeded()
        let exp = expectation(description: "boot-r3-p03")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)
        _ = await coord.connectAndSync(reason: "init")

        await vc.switchSession(to: "s-cas")
        // Advance disk draft version behind UI's back so UI's next saveDraftCas hits VersionConflict -> retry path!
        _ = try await service.saveDraft(session: "s-cas", text: "external-bump")
        vc.simulatedCasConflictRetryDelayNs = 150_000_000
        vc.recordComposerEdit("撤权冲突重试绝不可落盘")

        // Trigger immediate flush via backgrounding, then revoke s-cas DURING the CAS conflict retry window!
        vc.handleSceneDidEnterBackground()
        try await Task.sleep(nanoseconds: 30_000_000)
        transport.sessions = ["main"]
        await coord.handleSessionRevocation(session: "s-cas", reason: "revoked mid CAS retry")
        try await Task.sleep(nanoseconds: 200_000_000)

        // Close & reopen fresh client from disk -> verify zero draft residue for s-cas!
        await service.closeHandle()
        let reopened = ReplicaService(databaseURL: dbURL)
        _ = try await reopened.openAndPrepare(resetFromBundle: false)
        let diskDraft = try await reopened.fetchDraftWithVersion(session: "s-cas")
        XCTAssertNil(diskDraft.text, "Aborted CAS conflict retry after revocation MUST leave zero draft residue on disk")
    }

    // MARK: - 24. Gate 2 R3 P0-4: Authoritative Re-authorization (Same-Name & Renamed) Unlocks Real Editing & Disk Persistence

    @MainActor
    func testAuthoritativeReauthorizationSameNameAndNewNameUnlockEditAndPersistOnDisk() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(databaseURL: dbURL)
        let transport = MockSyncTransport()
        transport.sessions = ["main"]
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )

        let vc = TimelineViewController(service: service, syncCoordinator: coord, launchMode: .benchmarkSample)
        vc.loadViewIfNeeded()
        let exp = expectation(description: "boot-r3-p04")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)
        _ = await coord.connectAndSync(reason: "init")

        // Case A: Same-name re-grant (`main` -> revoked [] -> re-authorized `main`)
        transport.sessions = []
        _ = await coord.syncNow(reason: "revoke-main")
        XCTAssertTrue(vc.isAuthGateVisible)

        let genBeforeRegrant = vc.viewGeneration
        // Mirror real Rust `wovra-net` (`client.unlock_session("main")`) on the test SQLite file
        // before MockSyncTransport reports authoritative re-authorization of `main`.
        await service.closeHandle()
        try unlockSessionFeedInTestSQLite(dbURL: dbURL, session: "main")
        _ = try await service.openAndPrepare(resetFromBundle: false)

        transport.directoryPolicyGeneration += 1
        transport.sessions = ["main"]
        _ = await coord.syncNow(reason: "regrant-main")
        XCTAssertFalse(vc.isAuthGateVisible)
        XCTAssertEqual(vc.currentSession, "main")
        XCTAssertGreaterThan(vc.viewGeneration, genBeforeRegrant)

        // Stale pre-regrant callback must still be dropped!
        let droppedBefore = vc.droppedStaleCallbackCount
        coord.onDataSynced?("main", genBeforeRegrant)
        XCTAssertEqual(vc.droppedStaleCallbackCount, droppedBefore + 1)

        // Real UI edit + save on re-granted `main` -> independently reopen from disk BEFORE revoking `main`! (R4 P1-1)
        vc.recordComposerEdit("同名重授 main 后的真实草稿")
        await vc.waitForAllPendingDraftSaves()

        await service.closeHandle()
        let verifyMainReopen = ReplicaService(databaseURL: dbURL)
        _ = try await verifyMainReopen.openAndPrepare(resetFromBundle: false)
        let persistedMain = try await verifyMainReopen.fetchDraftWithVersion(session: "main").text
        XCTAssertEqual(persistedMain, "同名重授 main 后的真实草稿", "Re-granted main edit MUST persist durably on disk before switching away")
        await verifyMainReopen.closeHandle()
        _ = try await service.openAndPrepare(resetFromBundle: false)

        // Case B: Renamed re-grant (`main` revoked -> newly authorized `session-b`)
        transport.directoryPolicyGeneration += 1
        transport.sessions = ["session-b"]
        _ = await coord.syncNow(reason: "switch-to-b")
        XCTAssertFalse(vc.isAuthGateVisible)
        XCTAssertEqual(vc.currentSession, "session-b")

        vc.recordComposerEdit("异名重授 session-b 后的真实草稿")
        await vc.waitForAllPendingDraftSaves()

        // Close & reopen fresh client from disk -> verify persisted draft in session-b!
        await service.closeHandle()
        let reopened = ReplicaService(databaseURL: dbURL)
        _ = try await reopened.openAndPrepare(resetFromBundle: false)
        let persistedSessionB = try await reopened.fetchDraftWithVersion(session: "session-b").text
        XCTAssertEqual(persistedSessionB, "异名重授 session-b 后的真实草稿")
    }

    // MARK: - 25. Gate 2 R3 P0-5: Unified Serial Queue & consumedEditRevision Prevent Sent Text From Writing Back as Draft

    @MainActor
    func testSendBeforeDebounceThenSwitchOrBackgroundNeverWritesSentTextBackAsDraft() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let service = ReplicaService(databaseURL: dbURL)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: makeIsolatedKeychainStore(),
            pairingProvider: MockPairingProvider(),
            transport: MockSyncTransport(),
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        )

        let vc = TimelineViewController(service: service, syncCoordinator: coord, launchMode: .benchmarkSample)
        vc.loadViewIfNeeded()
        let exp = expectation(description: "boot-r3-p05")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)

        // Part A: Type text (before 250ms debounce fires) -> tap Send -> while send is in-flight, switch to B & background!
        vc.recordComposerEdit("未防抖即发送的原文")
        let sendTaskA = Task { @MainActor in
            await vc.submitComposerText(simulatedSendDelayNs: 120_000_000)
        }
        try await Task.sleep(nanoseconds: 25_000_000)
        await vc.switchSession(to: "session-b")
        vc.handleSceneDidEnterBackground()

        let sentA = await sendTaskA.value
        XCTAssertTrue(sentA)
        await vc.waitForAllPendingDraftSaves()

        // Reopen from disk -> assert ONLY 1 outbox bubble AND zero sent text written back to draft!
        await service.closeHandle()
        let reopened1 = ReplicaService(databaseURL: dbURL)
        _ = try await reopened1.openAndPrepare(resetFromBundle: false)
        let aux1 = try await reopened1.fetchBubblesAndDraftSnapshot(session: "main")
        XCTAssertEqual(aux1.bubbles.count, 1)
        XCTAssertEqual(aux1.bubbles.first?.text, "未防抖即发送的原文")
        XCTAssertNil(aux1.draft.text, "Already-sent text MUST NEVER be written back as a draft on switch/background")

        // Part B: Type -> tap Send -> while in-flight, type NEW follow-up draft -> new text MUST persist!
        let vc2 = TimelineViewController(service: reopened1, syncCoordinator: SyncCoordinator(
            replicaService: reopened1,
            identityStore: makeIsolatedKeychainStore(),
            pairingProvider: MockPairingProvider(),
            transport: MockSyncTransport(),
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        ), launchMode: .benchmarkSample)
        vc2.loadViewIfNeeded()
        let exp2 = expectation(description: "boot-r3-p05-b")
        vc2.bootstrap { exp2.fulfill() }
        await fulfillment(of: [exp2], timeout: 10.0)

        vc2.recordComposerEdit("第二条发送原文")
        let sendTaskB = Task { @MainActor in
            await vc2.submitComposerText(simulatedSendDelayNs: 120_000_000)
        }
        try await Task.sleep(nanoseconds: 25_000_000)
        vc2.recordComposerEdit("发送后追加的新字")
        vc2.handleSceneDidEnterBackground()

        let sentB = await sendTaskB.value
        XCTAssertTrue(sentB)
        await vc2.waitForAllPendingDraftSaves()

        await reopened1.closeHandle()
        let reopened2 = ReplicaService(databaseURL: dbURL)
        _ = try await reopened2.openAndPrepare(resetFromBundle: false)
        let aux2 = try await reopened2.fetchBubblesAndDraftSnapshot(session: "main")
        XCTAssertEqual(aux2.bubbles.count, 2)
        XCTAssertEqual(aux2.draft.text, "发送后追加的新字", "Post-send edits with higher editRevision MUST persist durably")
    }

    // MARK: - 26. Gate 2 R3 P1-1: Online Device Proactively Renews 24h Offline Grant Without Interrupting Reads

    @MainActor
    func testOnlineDeviceProactivelyRenewsOfflineGrantAcross24hWithoutLockout() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }

        let service = ReplicaService(baseDirectoryURL: baseDir)
        let transport = MockSyncTransport()
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )
        var fakeNowMs: UInt64 = UInt64(Date().timeIntervalSince1970 * 1000.0)
        coord.nowMsProvider = { fakeNowMs }
        coord.offlineGrantRenewalLeadMs = 60_000

        try await coord.applyPairedIdentity(sampleIdentity())
        let initialExp = coord.offlineGrantExpiresAtMs
        XCTAssertTrue(coord.isOnline)
        XCTAssertGreaterThan(initialExp, fakeNowMs)

        // Advance clock to within renewal lead window of 24h deadline while staying online!
        fakeNowMs = initialExp - 10_000
        let stillAuthorized = await coord.verifyOfflineGrantNow()
        XCTAssertTrue(stillAuthorized, "Online device must proactively renew grant without locking out")
        XCTAssertFalse(coord.isOfflineGrantLocked)
        XCTAssertGreaterThanOrEqual(coord.proactiveGrantRenewalCount, 1)
        XCTAssertGreaterThan(coord.offlineGrantExpiresAtMs, initialExp, "Grant deadline must extend by another 24h")
    }

    // MARK: - 27. Gate 2 R3 P1-2: Incomplete Sync Outcome Does Not Misreport Complete & Auto-Retries Until Complete

    @MainActor
    func testIncompleteSyncOutcomeDoesNotRenewGrantAndAutoRetriesUntilComplete() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }

        let service = ReplicaService(baseDirectoryURL: baseDir)
        let transport = MockSyncTransport()
        transport.syncOutcomesQueue = [.incomplete, .complete]
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )
        coord.reconnectBackoffScheduleMs = [30, 60]

        // Start paired with an expired grant so we can prove `.incomplete` does NOT unlock/renew!
        try keychain.save(sampleIdentity())
        _ = try await service.openForOwner(ReplicaOwner(identity: sampleIdentity()))
        try await coord.setOfflineGrantDeadline(expiresAtMs: 1_000, policyGeneration: 1)
        XCTAssertTrue(coord.isOfflineGrantLocked)

        let firstStatus = await coord.connectAndSync(reason: "first-incomplete")
        XCTAssertEqual(firstStatus.outcome, .incomplete)
        XCTAssertTrue(coord.isOfflineGrantLocked, "Incomplete sync MUST NOT renew/unlock expired offline grant")
        XCTAssertGreaterThanOrEqual(coord.incompleteSyncRetryCount, 1)

        // Automatic background retry runs and receives `.complete` -> unlocks & finishes cleanly!
        try await Task.sleep(nanoseconds: 200_000_000)
        XCTAssertEqual(coord.lastStatus.outcome, .complete)
        XCTAssertFalse(coord.isOfflineGrantLocked, "Subsequent complete sync must renew grant & unlock")
    }

    // MARK: - 28. Gate 2 R4 P0-2: In-Flight Send + A -> B -> A Round-Trip Never Rewrites Sent Text & Preserves on Failure

    @MainActor
    func testInFlightSendRoundTripABANeverRewritesSentTextAsDraftAndPreservesOnFailure() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let service = ReplicaService(databaseURL: dbURL)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: makeIsolatedKeychainStore(),
            pairingProvider: MockPairingProvider(),
            transport: MockSyncTransport(),
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        )

        let vc = TimelineViewController(service: service, syncCoordinator: coord, launchMode: .benchmarkSample)
        vc.loadViewIfNeeded()
        let exp = expectation(description: "boot-r4-p02")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)

        // Part A: Persist draft in A ("main") -> offline delayed send -> round-trip A -> B -> A while in-flight ->
        //         wait for send completion -> switch to B -> reopen disk -> ONLY 1 bubble & ZERO draft residue!
        vc.recordComposerEdit("往返发送原文")
        await vc.waitForAllPendingDraftSaves()

        let sendTask = Task { @MainActor in
            await vc.submitComposerText(simulatedSendDelayNs: 160_000_000)
        }
        try await Task.sleep(nanoseconds: 25_000_000)
        await vc.switchSession(to: "session-b")
        await vc.switchSession(to: "main") // reloads A from disk while send is STILL in-flight!

        let sentOK = await sendTask.value
        XCTAssertTrue(sentOK)
        XCTAssertEqual(vc.inputViewField.text, "", "Visible input box on A must be cleared after in-flight send succeeds even after A->B->A round-trip")

        await vc.switchSession(to: "session-b")
        await vc.waitForAllPendingDraftSaves()

        await service.closeHandle()
        let reopened = ReplicaService(databaseURL: dbURL)
        _ = try await reopened.openAndPrepare(resetFromBundle: false)
        let aux = try await reopened.fetchBubblesAndDraftSnapshot(session: "main")
        XCTAssertEqual(aux.bubbles.count, 1)
        XCTAssertEqual(aux.bubbles.first?.text, "往返发送原文")
        XCTAssertNil(aux.draft.text, "Sent text MUST NOT be written back to disk as a draft after A->B->A round-trip")

        // Part B: Same A -> B -> A round-trip when send FAILS (DiskFull) -> draft MUST be preserved untouched!
        let vcFail = TimelineViewController(service: reopened, syncCoordinator: SyncCoordinator(
            replicaService: reopened,
            identityStore: makeIsolatedKeychainStore(),
            pairingProvider: MockPairingProvider(),
            transport: MockSyncTransport(),
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        ), launchMode: .benchmarkSample)
        vcFail.loadViewIfNeeded()
        let expFail = expectation(description: "boot-r4-p02-fail")
        vcFail.bootstrap { expFail.fulfill() }
        await fulfillment(of: [expFail], timeout: 10.0)

        vcFail.recordComposerEdit("往返失败必须保留")
        await vcFail.waitForAllPendingDraftSaves()
        reopened.simulateDiskFullForTest(enabled: true)

        let failSendTask = Task { @MainActor in
            await vcFail.submitComposerText(simulatedSendDelayNs: 140_000_000)
        }
        try await Task.sleep(nanoseconds: 25_000_000)
        await vcFail.switchSession(to: "session-b")
        await vcFail.switchSession(to: "main")

        let failedResult = await failSendTask.value
        XCTAssertFalse(failedResult)
        XCTAssertEqual(vcFail.inputViewField.text, "往返失败必须保留", "Failed send during A->B->A round-trip must preserve composer text")
        reopened.simulateDiskFullForTest(enabled: false)
        let diskAfterFail = try await reopened.fetchDraftWithVersion(session: "main").text
        XCTAssertEqual(diskAfterFail, "往返失败必须保留", "Failed send must keep persisted draft intact on disk")
    }

    // MARK: - 29. Gate 2 R4 P1-1: Stale Lower-PolicyGeneration SessionRevoked Event Ignored After Authoritative Re-grant

    @MainActor
    func testStaleSessionRevokedEventIgnoredAfterHigherGenerationReauthorization() async throws {
        let dbURL = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: dbURL.deletingLastPathComponent()) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(databaseURL: dbURL)
        let transport = MockSyncTransport()
        transport.directoryPolicyGeneration = 10
        transport.sessions = ["main", "session-a"]
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )

        let vc = TimelineViewController(service: service, syncCoordinator: coord, launchMode: .benchmarkSample)
        vc.loadViewIfNeeded()
        let exp = expectation(description: "boot-r4-p11")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)

        // Home authoritatively authorizes session-a at policyGeneration = 10
        _ = await coord.connectAndSync(reason: "auth-gen-10")
        await vc.switchSession(to: "session-a")
        vc.recordComposerEdit("高代次重授后的有效输入")
        XCTAssertEqual(coord.latestAuthoritativePolicyGeneration, 10)

        // Stale revocation event from earlier policyGeneration = 8 arrives via pollEvents -> MUST be ignored!
        transport.queuedEvents = [.sessionRevoked(session: "session-a", policyGeneration: 8, reason: "stale revoke gen 8")]
        await coord.pollEventsNow()

        XCTAssertEqual(coord.ignoredStaleSessionRevocationCount, 1, "Stale sessionRevoked(gen 8 < gen 10) MUST be ignored")
        XCTAssertFalse(coord.isSessionRevoked("session-a"), "Re-authorized session-a MUST stay unlocked")
        XCTAssertEqual(vc.currentSession, "session-a")
        XCTAssertEqual(vc.inputViewField.text, "高代次重授后的有效输入", "Input on re-authorized session-a must be untouched")
    }

    // MARK: - 30. Gate 2 R4 P1-2: Real Non-Mock Rust FFI — Expired Grant Stays Locked After Incomplete Sync & Cold Reopen

    @MainActor
    func testRealFfiExpiredGrantRemainsLockedAfterIncompleteSyncAndColdReopen() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        let id = sampleIdentity(workspace: "ws-r4", homeCertFp: "sha256:home-r4-real", deviceId: "dev-r4")
        try keychain.save(id)
        let owner = ReplicaOwner(identity: id)

        // 1. Open REAL Rust WovraReplicaHandle with an expired offline grant persisted in SQLite
        let service1 = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await service1.openForOwner(owner)
        let pastMs = UInt64(Date().timeIntervalSince1970 * 1000.0) - 60_000
        try await service1.saveOfflineGrant(expiresAtMs: pastMs, policyGeneration: 2)

        let transport1 = MockSyncTransport()
        transport1.syncOutcomesQueue = [.incomplete]
        let coord1 = SyncCoordinator(
            replicaService: service1,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport1,
            networkObserver: MockNetworkPathObserver(initialState: .satisfiedWifi)
        )
        coord1.reconnectBackoffScheduleMs = [5_000]

        let boot1 = await coord1.prepareProductionStartup()
        if case .offlineGrantExpired = boot1 { /* expected */ } else { XCTFail("Expected .offlineGrantExpired, got \(boot1)") }

        // 2. Sync returns .incomplete -> MUST NOT commit renewed grant to Rust SQLite!
        let incStatus = await coord1.connectAndSync(reason: "incomplete-sync")
        XCTAssertEqual(incStatus.outcome, .incomplete)
        XCTAssertTrue(coord1.isOfflineGrantLocked)

        // 3. Simulate force-kill & cold offline reopen with brand-new ReplicaService & SyncCoordinator!
        await service1.closeHandle()
        let service2 = ReplicaService(baseDirectoryURL: baseDir)
        let coord2 = SyncCoordinator(
            replicaService: service2,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: MockSyncTransport(),
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        )

        let boot2 = await coord2.prepareProductionStartup()
        if case .offlineGrantExpired(_, let expMs, let gen) = boot2 {
            XCTAssertEqual(expMs, pastMs)
            XCTAssertEqual(gen, 2)
        } else {
            XCTFail("Real Rust SQLite grant MUST remain expired after incomplete sync & cold reopen, got \(boot2)")
        }

        // Verify real Rust WovraReplicaHandle itself rejects local page() with FfiError.OfflineGrantExpired!
        guard let rawHandle = service2.rawFfiHandle() else {
            XCTFail("Expected open real WovraReplicaHandle")
            return
        }
        XCTAssertThrowsError(try rawHandle.page(session: "main", before: nil, limit: 20)) { err in
            if case FfiError.OfflineGrantExpired = err { /* expected real Rust enforcement */ } else {
                XCTFail("Expected real Rust FfiError.OfflineGrantExpired, got \(err)")
            }
        }
    }

    // MARK: - 31. Gate 2 R5 P0-1: Real Non-Mock Rust FFI — Low-Disk Single-Session Revocation Persists Pending Wipe & Locks/Cleans on Offline Cold Restart

    @MainActor
    func testRealFfiLowDiskSessionRevocationPersistsPendingWipeAndLocksAndCleansOnOfflineColdRestart() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        let id = sampleIdentity(workspace: "ws-r5", homeCertFp: "sha256:home-r5-real", deviceId: "dev-r5")
        try keychain.save(id)
        let owner = ReplicaOwner(identity: id)

        // 1. Open REAL Rust isolated replica with a valid 24h offline grant, real draft, outbox bubble, and staging `.part` file in `main`!
        let service1 = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await service1.openForOwner(owner)
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        let validExpMs = nowMs + ReplicaService.defaultOfflineGrantTtlMs
        try await service1.saveOfflineGrant(expiresAtMs: validExpMs, policyGeneration: 3)

        let queued = try await service1.send(
            session: "main",
            task: ReplicaService.makeTaskId(),
            text: "撤权前已入队敏感任务",
            commandId: ReplicaService.makeCommandId()
        )
        XCTAssertEqual(queued.bubble.text, "撤权前已入队敏感任务")
        _ = try await service1.saveDraft(session: "main", text: "撤权前本地敏感草稿")

        let stagingDir = ReplicaService.protectedStagingDirectoryURL(for: owner, baseDir: baseDir)
        let stagedPartFile = stagingDir.appendingPathComponent("main-diff-abc.part")
        try Data("partial-secret-diff".utf8).write(to: stagedPartFile)
        XCTAssertTrue(FileManager.default.fileExists(atPath: stagedPartFile.path))

        let transport1 = MockSyncTransport()
        transport1.directoryPolicyGeneration = 3
        transport1.sessions = ["main"]
        let coord1 = SyncCoordinator(
            replicaService: service1,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport1,
            networkObserver: MockNetworkPathObserver(initialState: .satisfiedWifi)
        )
        let vc1 = TimelineViewController(service: service1, syncCoordinator: coord1, launchMode: .production)
        vc1.loadViewIfNeeded()
        let exp1 = expectation(description: "boot-r5-p01-initial")
        vc1.bootstrap { exp1.fulfill() }
        await fulfillment(of: [exp1], timeout: 10.0)

        XCTAssertFalse(vc1.isAuthGateVisible)
        XCTAssertEqual(vc1.bubbles.count, 1)
        XCTAssertEqual(vc1.inputViewField.text, "撤权前本地敏感草稿")

        _ = await coord1.connectAndSync(reason: "r5-online")

        // 2. Simulate DiskFull -> receive `sessionRevoked("main", policyGeneration: 4)` while SQLite wipe fails!
        service1.simulateDiskFullForTest(enabled: true)
        transport1.queuedEvents = [
            .sessionRevoked(session: "main", policyGeneration: 4, reason: "low-disk session revoke")
        ]
        await coord1.pollEventsNow()

        XCTAssertTrue(coord1.isSessionRevoked("main"), "UI & coordinator must lock `main` immediately even on DiskFull")
        XCTAssertTrue(coord1.hasPendingSessionWipe(for: "main", storageKey: owner.storageKey), "Pending single-session wipe must be persisted when DiskFull fails DB wipe")
        XCTAssertNotNil(coord1.lastSessionWipeError, "Single-session wipe failure MUST NOT be silently swallowed")
        XCTAssertEqual(vc1.inputViewField.text, "")
        XCTAssertTrue(vc1.bubbles.isEmpty)
        XCTAssertTrue(FileManager.default.fileExists(atPath: coord1.pendingSessionWipesURL.path))

        // 3. Simulate force-kill BEFORE SQLite wipe commits!
        await service1.closeHandle()

        // 4A. Cold offline restart while DiskFull STILL persists -> `main` MUST stay locked and unreadable, pending wipe retained!
        let serviceStillFull = ReplicaService(baseDirectoryURL: baseDir)
        serviceStillFull.simulateDiskFullForTest(enabled: true)
        let coordStillFull = SyncCoordinator(
            replicaService: serviceStillFull,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: MockSyncTransport(),
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        )
        let vcStillFull = TimelineViewController(service: serviceStillFull, syncCoordinator: coordStillFull, launchMode: .production)
        vcStillFull.loadViewIfNeeded()
        let expStillFull = expectation(description: "boot-r5-p01-still-full")
        vcStillFull.bootstrap { expStillFull.fulfill() }
        await fulfillment(of: [expStillFull], timeout: 10.0)

        XCTAssertTrue(vcStillFull.isAuthGateVisible, "Offline cold start with pending session wipe MUST lock UI even while offline grant is valid")
        XCTAssertTrue(vcStillFull.bubbles.isEmpty)
        XCTAssertEqual(vcStillFull.inputViewField.text, "")
        XCTAssertTrue(coordStillFull.isSessionRevoked("main"))
        XCTAssertTrue(coordStillFull.hasPendingSessionWipe(for: "main", storageKey: owner.storageKey), "Pending wipe must remain persisted when retry still hits DiskFull")
        let blockedDiff = await coordStillFull.fetchDiff(objectSha256: "sha-secret", session: "main")
        if case .failed = blockedDiff { /* expected */ } else {
            XCTFail("Pending-wipe revoked session must fail diff access offline, got \(blockedDiff)")
        }
        await serviceStillFull.closeHandle()

        // 4B. Space recovers (`simulateDiskFull = false`), device STAYS OFFLINE, cold-restart!
        //     `main` MUST immediately stay locked/unreadable AND complete SQLite wipe + WAL scrub + staging cleanup!
        let service2 = ReplicaService(baseDirectoryURL: baseDir)
        let coord2 = SyncCoordinator(
            replicaService: service2,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: MockSyncTransport(),
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        )
        let vc2 = TimelineViewController(service: service2, syncCoordinator: coord2, launchMode: .production)
        vc2.loadViewIfNeeded()
        let exp2 = expectation(description: "boot-r5-p01-recovered-offline")
        vc2.bootstrap { exp2.fulfill() }
        await fulfillment(of: [exp2], timeout: 10.0)

        XCTAssertTrue(vc2.isAuthGateVisible, "`main` MUST remain locked on offline cold start after space recovers")
        XCTAssertTrue(vc2.blocks.isEmpty)
        XCTAssertTrue(vc2.bubbles.isEmpty)
        XCTAssertEqual(vc2.inputViewField.text, "")
        XCTAssertTrue(coord2.isSessionRevoked("main"), "`main` MUST stay revoked offline until higher-gen online re-grant")
        XCTAssertFalse(coord2.hasPendingSessionWipe(for: "main", storageKey: owner.storageKey), "Pending session wipe record must be cleared once SQLite wipe & staging cleanup succeed")
        XCTAssertFalse(FileManager.default.fileExists(atPath: stagedPartFile.path), "Revoked session staging `.part` file must be removed")

        // Verify on the REAL Rust WovraReplicaHandle that `main` is wiped, locked (`SessionLocked`), and WAL scrubbed to 0 bytes!
        guard let rawHandle2 = service2.rawFfiHandle() else {
            XCTFail("Expected open real WovraReplicaHandle after cold start")
            return
        }
        XCTAssertThrowsError(try rawHandle2.page(session: "main", before: nil, limit: 20)) { err in
            if case FfiError.SessionLocked = err { /* expected */ } else {
                XCTFail("Expected real Rust FfiError.SessionLocked after offline cold-start wipe, got \(err)")
            }
        }
        XCTAssertNil(try? rawHandle2.draft(session: "main"), "Revoked session draft must be wiped on disk")
        XCTAssertEqual((try? rawHandle2.bubbles(session: "main"))?.count ?? 0, 0, "Revoked session bubbles must be wiped on disk")
        let statsAfterWipe = try rawHandle2.stats(session: "main")
        XCTAssertEqual(statsAfterWipe.walBytes, 0, "WAL must be scrubbed to 0 bytes after offline cold-start session wipe")

        // Switching to `main` offline must still keep it locked!
        await vc2.switchSession(to: "main")
        XCTAssertTrue(vc2.isAuthGateVisible)
        XCTAssertEqual(vc2.inputViewField.text, "")

        // 5. Second cold offline restart (after pending marker cleared) MUST ALSO keep `main` locked via real Rust SQLite `SessionLocked`!
        await service2.closeHandle()
        let service3 = ReplicaService(baseDirectoryURL: baseDir)
        let coord3 = SyncCoordinator(
            replicaService: service3,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: MockSyncTransport(),
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        )
        let vc3 = TimelineViewController(service: service3, syncCoordinator: coord3, launchMode: .production)
        vc3.loadViewIfNeeded()
        let exp3 = expectation(description: "boot-r5-p01-second-offline-restart")
        vc3.bootstrap { exp3.fulfill() }
        await fulfillment(of: [exp3], timeout: 10.0)

        XCTAssertTrue(vc3.isAuthGateVisible, "Second offline cold restart MUST stay locked via persisted Rust SQLite SessionLocked state")
        XCTAssertTrue(vc3.bubbles.isEmpty)
        XCTAssertEqual(vc3.inputViewField.text, "")
    }

    // MARK: - 32. Gate 2 R6 P0-1: ReverifyRequired & PendingWipe Write Failure Lock Local Access Without Wiping Keychain/Replica & Recover Online

    @MainActor
    func testReverifyRequiredAndPendingWipeWriteFailureLockLocalReadsWithoutWipingKeychainAndRecoverOnline() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        let id = sampleIdentity(workspace: "ws-r6-reverify", homeCertFp: "sha256:home-r6-reverify", deviceId: "dev-r6-reverify")
        try keychain.save(id)
        let owner = ReplicaOwner(identity: id)

        let service = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await service.openForOwner(owner)
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        try await service.saveOfflineGrant(expiresAtMs: nowMs + ReplicaService.defaultOfflineGrantTtlMs, policyGeneration: 2)
        _ = try await service.saveDraft(session: "main", text: "复核前有效草稿")
        let dbPath = service.databaseURL.path

        let transport = MockSyncTransport()
        transport.directoryPolicyGeneration = 2
        transport.sessions = ["main", "session-b"]
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )

        let vc = TimelineViewController(service: service, syncCoordinator: coord, launchMode: .production)
        vc.loadViewIfNeeded()
        let exp = expectation(description: "boot-r6-p01")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)
        _ = await coord.connectAndSync(reason: "init-r6")

        // Part A: Live UniFFI `FfiError.ReverifyRequired` maps directly to `.reverifyRequired` (NEVER `.deviceRevoked`),
        //         and hitting `.reverifyRequired` engages recoverable online-reverification lock WITHOUT wiping Keychain or replica!
        XCTAssertEqual(
            LiveFfiErrorMapper.map(FfiError.ReverifyRequired(message: "sidecar capacity exceeded")),
            .reverifyRequired(message: "sidecar capacity exceeded")
        )
        transport.failSyncError = .reverifyRequired(message: "侧车元数据容量上限，需在线复核")
        _ = await coord.syncNow(reason: "hit-reverify")

        XCTAssertTrue(coord.isReverifyRequiredLocked, "ReverifyRequired MUST engage fail-closed recoverable lock")
        XCTAssertFalse(coord.isRevoked, "ReverifyRequired MUST NEVER trigger full-device revocation")
        XCTAssertFalse(vc.isRevokedLockoutVisible)
        XCTAssertTrue(vc.isAuthGateVisible)
        XCTAssertEqual(vc.authGateTitleText, "需要在线复核")
        XCTAssertTrue(keychain.hasIdentity(), "ReverifyRequired MUST NEVER delete Keychain identity")
        XCTAssertTrue(FileManager.default.fileExists(atPath: dbPath), "ReverifyRequired MUST NEVER delete replica DB")
        let diffWhileLocked = await coord.fetchDiff(objectSha256: "sha-any", session: "main")
        if case .failed = diffWhileLocked { /* expected: local reads paused */ } else {
            XCTFail("Local diff access must be paused while ReverifyRequired lock is active, got \(diffWhileLocked)")
        }

        // Recover online sync -> lock clears and local access returns cleanly!
        transport.failSyncError = nil
        let recovered = await coord.syncNow(reason: "reverify-recovered")
        XCTAssertTrue(recovered.connected)
        XCTAssertFalse(coord.isReverifyRequiredLocked, "Successful online sync MUST clear ReverifyRequired lock")
        XCTAssertFalse(vc.isAuthGateVisible)
        XCTAssertTrue(keychain.hasIdentity())

        // Part B: Fallback `pendingSessionWipes` persistence failure MUST NOT be silently swallowed ->
        //         MUST fail-closed into `ReverifyRequired` WITHOUT deleting Keychain or replica DB!
        coord.pendingSessionWipesWriterForTest = { _, _ in
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOSPC), userInfo: [NSLocalizedDescriptionKey: "No space left on device"])
        }
        service.simulateDiskFullForTest(enabled: true)
        await coord.handleSessionRevocation(session: "session-b", policyGeneration: 3, reason: "revoke under write failure")

        XCTAssertTrue(coord.isReverifyRequiredLocked, "Failure to persist pendingSessionWipes MUST engage fail-closed ReverifyRequired lock")
        XCTAssertFalse(coord.isRevoked, "Persistence failure MUST NEVER trigger full-device wipe")
        XCTAssertTrue(keychain.hasIdentity(), "Persistence failure MUST preserve Keychain identity")
        XCTAssertTrue(FileManager.default.fileExists(atPath: dbPath), "Persistence failure MUST preserve replica DB")
        XCTAssertTrue(vc.isAuthGateVisible)
        XCTAssertEqual(vc.authGateTitleText, "需要在线复核")

        // Once disk space recovers & online sync succeeds (without re-granting revoked session-b) -> recovers cleanly!
        coord.pendingSessionWipesWriterForTest = nil
        service.simulateDiskFullForTest(enabled: false)
        _ = await coord.retryPendingSessionWipes(forOwnerStorageKey: owner.storageKey)
        transport.directoryPolicyGeneration = 3
        transport.sessions = ["main"]
        _ = await coord.syncNow(reason: "reverify-after-space-recovered")
        XCTAssertFalse(coord.isReverifyRequiredLocked)
        XCTAssertFalse(vc.isAuthGateVisible)
    }

    // MARK: - 33. Gate 2 R6 P0-2: Uncommitted pendingSessionWipes Retained Until Rust Confirms Prior-Gen Cleanup + Unlock

    @MainActor
    func testPendingSessionWipesRetainedOnReauthorizationUntilRustConfirmsPriorGenCleanupCommitted() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        let id = sampleIdentity(workspace: "ws-r6-p02", homeCertFp: "sha256:home-r6-p02", deviceId: "dev-r6-p02")
        try keychain.save(id)
        let owner = ReplicaOwner(identity: id)

        let service = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await service.openForOwner(owner)
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        try await service.saveOfflineGrant(expiresAtMs: nowMs + ReplicaService.defaultOfflineGrantTtlMs, policyGeneration: 4)
        _ = try await service.saveDraft(session: "main", text: "旧代敏感草稿-必须先清理")

        let transport = MockSyncTransport()
        transport.directoryPolicyGeneration = 4
        transport.sessions = ["main"]
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: MockNetworkPathObserver(initialState: .satisfiedWifi)
        )

        let vc = TimelineViewController(service: service, syncCoordinator: coord, launchMode: .production)
        vc.loadViewIfNeeded()
        let exp = expectation(description: "boot-r6-p02")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)
        _ = await coord.connectAndSync(reason: "init-r6-p02")

        // 1. Revoke `main` at policyGeneration = 5 under DiskFull -> SQLite wipe FAILS, pendingSessionWipes persisted!
        service.simulateDiskFullForTest(enabled: true)
        transport.queuedEvents = [.sessionRevoked(session: "main", policyGeneration: 5, reason: "disk full revoke")]
        await coord.pollEventsNow()
        XCTAssertTrue(coord.hasPendingSessionWipe(for: "main", storageKey: owner.storageKey))
        XCTAssertTrue(coord.isSessionRevoked("main"))

        // 2. Home re-authorizes `main` at higher policyGeneration = 6, BUT Rust atomic cleanup+unlock FAILS (`DiskFull`)!
        //    -> `pendingSessionWipes` MUST NOT be prematurely cleared and `main` MUST stay locked!
        transport.directoryPolicyGeneration = 6
        transport.sessions = ["main"]
        transport.failReauthorizationCommitErrorBySession["main"] = .diskFull(message: "cleanup-then-unlock transaction failed: SQLITE_FULL")
        _ = await coord.syncNow(reason: "regrant-before-rust-commit")

        XCTAssertTrue(coord.hasPendingSessionWipe(for: "main", storageKey: owner.storageKey), "Uncommitted pendingSessionWipes MUST NOT be cleared when Rust cleanup/unlock fails")
        XCTAssertTrue(coord.isSessionRevoked("main"), "`main` MUST stay locked while prior-gen cleanup is uncommitted")
        XCTAssertTrue(vc.isAuthGateVisible)
        XCTAssertNotNil(coord.lastSessionWipeError)

        // 3. Disk space recovers -> next sync: Rust confirms single-transaction prior-gen wipe + unlock succeeded!
        service.simulateDiskFullForTest(enabled: false)
        transport.failReauthorizationCommitErrorBySession.removeAll()
        let dbURL = service.databaseURL
        transport.onConfirmReauthorizationCommit = { [weak self] session, _ in
            // Mirror real Rust atomic "wipe old generation then unlock" transaction before returning success!
            _ = try await service.applyRevocationWipeAndScrub(session: session)
            await service.closeHandle()
            try self?.unlockSessionFeedInTestSQLite(dbURL: dbURL, session: session)
            _ = try await service.openForOwner(owner)
        }

        _ = await coord.syncNow(reason: "regrant-after-rust-commit")

        XCTAssertFalse(coord.hasPendingSessionWipe(for: "main", storageKey: owner.storageKey), "pendingSessionWipes MUST be cleared ONLY after Rust confirms prior-gen cleanup + unlock committed")
        XCTAssertFalse(coord.isSessionRevoked("main"), "`main` must unlock cleanly after confirmed cleanup + re-grant")
        XCTAssertFalse(vc.isAuthGateVisible)
        // Confirm old-generation sensitive draft is completely wiped on disk!
        let draftAfterCommit = try await service.fetchDraftWithVersion(session: "main").text
        XCTAssertNil(draftAfterCommit, "Old-generation draft must have been wiped before re-grant unlocked `main`")
    }

    // MARK: - 34. Gate 2 R7 P0-3: Real Non-Mock Rust FFI — Late Gen-N Pending Wipe Returns staleIgnored & Preserves Committed Gen-(N+1) Re-grant

    @MainActor
    func testRealFfiStalePendingWipeGenNIsIgnoredAfterCommittedGenNPlus1Reauthorization() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        let id = sampleIdentity(workspace: "ws-r7-p03", homeCertFp: "sha256:home-r7-p03", deviceId: "dev-r7-p03")
        try keychain.save(id)
        let owner = ReplicaOwner(identity: id)

        // 1. Seed real Rust isolated replica with committed N+1 (gen=6) re-authorization & valid gen-6 draft in `main`.
        let service1 = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await service1.openForOwner(owner)
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        try await service1.saveOfflineGrant(expiresAtMs: nowMs + ReplicaService.defaultOfflineGrantTtlMs, policyGeneration: 6)
        _ = try await service1.saveDraft(session: "main", text: "第6代重授后的最新有效草稿")
        let dbURL = service1.databaseURL
        await service1.closeHandle()

        // Record committed `applied_gen = 6, completed_gen = 6, locked = 0` in SQLite `session_policy_state`
        // (mirroring Rust's single-transaction N+1 re-authorization commit before an abrupt crash).
        try seedCommittedSessionPolicyInTestSQLite(dbURL: dbURL, session: "main", appliedGen: 6, completedGen: 6, locked: false)

        // 2. Persist a stale gen-N (policyGeneration = 5) `PendingSessionWipeRecord` on disk
        //    (simulating crash AFTER Rust committed gen 6, BEFORE Swift deleted the old gen-5 pending record!).
        let coordSeeder = SyncCoordinator(
            replicaService: ReplicaService(baseDirectoryURL: baseDir),
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: MockSyncTransport(),
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        )
        coordSeeder.persistPendingSessionWipeForTest(PendingSessionWipeRecord(
            ownerStorageKey: owner.storageKey,
            session: "main",
            policyGeneration: 5,
            reason: "stale gen-5 revoke before gen-6 regrant",
            dbWipePending: true,
            stagingCleanupPending: true
        ))

        // 3. Cold-start offline with a fresh ReplicaService + SyncCoordinator + TimelineViewController!
        let service2 = ReplicaService(baseDirectoryURL: baseDir)
        let coord2 = SyncCoordinator(
            replicaService: service2,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: MockSyncTransport(),
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        )
        let vc2 = TimelineViewController(service: service2, syncCoordinator: coord2, launchMode: .production)
        vc2.loadViewIfNeeded()
        let exp2 = expectation(description: "boot-r7-p03-cold-start")
        vc2.bootstrap { exp2.fulfill() }
        await fulfillment(of: [exp2], timeout: 10.0)

        XCTAssertFalse(coord2.hasPendingSessionWipe(for: "main", storageKey: owner.storageKey), "Stale gen-5 pending record must be cleared")
        XCTAssertEqual(coord2.stalePendingWipesIgnoredCount, 1, "Real Rust FFI MUST return staleIgnored = true for gen-5 wipe after gen-6 commit")
        XCTAssertFalse(coord2.isSessionRevoked("main"), "Committed N+1 (gen-6) session MUST NOT be re-locked by stale gen-5 pending wipe")
        XCTAssertFalse(vc2.isAuthGateVisible, "UI MUST remain unlocked for committed N+1 session")
        XCTAssertEqual(vc2.inputViewField.text, "第6代重授后的最新有效草稿", "N+1 draft MUST remain completely intact")
        guard let rawHandle2 = service2.rawFfiHandle() else {
            XCTFail("Expected open real WovraReplicaHandle")
            return
        }
        _ = try rawHandle2.page(session: "main", before: nil, limit: 20)
        XCTAssertEqual(try rawHandle2.draft(session: "main"), "第6代重授后的最新有效草稿")
    }

    // MARK: - 35. Gate 2 R7 P1-1: Concurrent Pending Wipe Retry + Delayed Staging Cleanup Never Crash or Corrupt Sibling Session

    @MainActor
    func testConcurrentPendingSessionWipesRetryAndDelayedStagingCleanupNeverCrashOrCorruptSiblingSession() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        let id = sampleIdentity(workspace: "ws-r7-p11", homeCertFp: "sha256:home-r7-p11", deviceId: "dev-r7-p11")
        try keychain.save(id)
        let owner = ReplicaOwner(identity: id)

        let service = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await service.openForOwner(owner)
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        try await service.saveOfflineGrant(expiresAtMs: nowMs + ReplicaService.defaultOfflineGrantTtlMs, policyGeneration: 5)

        // Create staging `.part` files for both session-a and sibling session-b
        let stagingDir = ReplicaService.protectedStagingDirectoryURL(for: owner, baseDir: baseDir)
        let partA = stagingDir.appendingPathComponent("session-a-chunk.part")
        try Data("a-chunk".utf8).write(to: partA)

        let transport = MockSyncTransport()
        transport.directoryPolicyGeneration = 6
        transport.sessions = ["main", "session-a"] // re-authorizing session-a at gen 6 while session-b remains revoked!
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: MockNetworkPathObserver(initialState: .satisfiedWifi)
        )
        _ = await coord.connectAndSync(reason: "init-r7-p11")

        // Seed TWO pending wipe records: index 0 = session-a (gen 5), index 1 = sibling session-b (gen 7, kept pending under DiskFull/higher gen).
        // When session-a is concurrently removed while delayed staging cleanup awaits, index 1 shifts to index 0 —
        // proving zero out-of-bounds crash AND zero corruption of sibling session-b's record!
        let siblingRecord = PendingSessionWipeRecord(
            ownerStorageKey: owner.storageKey,
            session: "session-b",
            policyGeneration: 7,
            reason: "sibling-must-stay-intact",
            dbWipePending: true,
            stagingCleanupPending: true
        )
        coord.persistPendingSessionWipeForTest(PendingSessionWipeRecord(
            ownerStorageKey: owner.storageKey,
            session: "session-a",
            policyGeneration: 5,
            reason: "session-a-gen5",
            dbWipePending: false,
            stagingCleanupPending: true
        ))
        coord.persistPendingSessionWipeForTest(siblingRecord)

        // Inject 120ms artificial delay into `cleanupSessionStagingFiles` to widen the `await` window!
        service.simulatedStagingCleanupDelayNs = 120_000_000
        // Keep DiskFull enabled only for session-b's DB wipe? Instead, run concurrent re-auth on session-a
        // AND direct `executePendingSessionWipe` on session-a's exact key + sibling inspection simultaneously!
        let keyA = PendingSessionWipeKey(ownerStorageKey: owner.storageKey, session: "session-a", policyGeneration: 5)

        async let syncRegrant = coord.syncNow(reason: "concurrent-regrant-a")
        async let concurrentRetryA = coord.executePendingSessionWipe(forKey: keyA)
        async let secondConcurrentRetryA = coord.executePendingSessionWipe(forKey: keyA)

        _ = await syncRegrant
        let retryOk1 = await concurrentRetryA
        let retryOk2 = await secondConcurrentRetryA

        XCTAssertTrue(retryOk1)
        XCTAssertTrue(retryOk2)
        XCTAssertFalse(coord.hasPendingSessionWipe(for: "session-a", storageKey: owner.storageKey), "session-a pending record must be cleanly removed")
        XCTAssertFalse(coord.isSessionRevoked("session-a"))

        // Sibling session-b record MUST remain 100% intact (untouched by session-a's concurrent index shift!)
        let remainingB = coord.pendingSessionWipes.first {
            $0.ownerStorageKey == owner.storageKey && $0.session == "session-b"
        }
        XCTAssertEqual(remainingB, siblingRecord, "Sibling session-b pending wipe record MUST NOT be mutated or corrupted across concurrent awaits")
    }

    // MARK: - 36. Gate 2 R8 P0-1: Re-pairing A -> B Mid-Pending-Wipe Loop NEVER Touches B/main & Preserves A's Unfinished Record

    @MainActor
    func testRepairingMidPendingSessionWipeLoopNeverTouchesNewIdentitySameNamedSessionAndPreservesOldPendingRecords() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }

        let idA = sampleIdentity(workspace: "w1", homeCertFp: "sha256:home-r8-identity-A", deviceId: "dev-r8-A")
        let idB = sampleIdentity(workspace: "w1", homeCertFp: "sha256:home-r8-identity-B", deviceId: "dev-r8-B")
        let ownerA = ReplicaOwner(identity: idA)
        let ownerB = ReplicaOwner(identity: idB)

        // 1. Pre-seed Identity B's real Rust isolated replica with `main` at lower gen = 2, valid draft, and staging file.
        let seederB = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await seederB.openForOwner(ownerB)
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        try await seederB.saveOfflineGrant(expiresAtMs: nowMs + ReplicaService.defaultOfflineGrantTtlMs, policyGeneration: 2)
        _ = try await seederB.saveDraft(session: "main", text: "属于身份 B 的重要草稿-绝不可被 A 误擦")
        let dbURLB = seederB.databaseURL
        await seederB.closeHandle()
        try seedCommittedSessionPolicyInTestSQLite(dbURL: dbURLB, session: "main", appliedGen: 2, completedGen: 2, locked: false)

        let stagingDirB = ReplicaService.protectedStagingDirectoryURL(for: ownerB, baseDir: baseDir)
        let stagingFileB = stagingDirB.appendingPathComponent("main-b-active.part")
        try Data("identity-b-staging".utf8).write(to: stagingFileB)
        XCTAssertTrue(FileManager.default.fileExists(atPath: stagingFileB.path))

        // 2. Start active coordinator paired to Identity A with TWO pending wipe records for A:
        //    - Record 1 (`s-delay`, gen 10): hits 160ms simulatedStagingCleanupDelayNs
        //    - Record 2 (`main`, gen 10 > B's gen 2!): would wipe & lock B/main if not fenced by ownerStorageKey + identityGeneration!
        try keychain.save(idA)
        let service = ReplicaService(baseDirectoryURL: baseDir)
        let transport = MockSyncTransport()
        transport.sessions = ["main"]
        transport.directoryPolicyGeneration = 2
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        )
        let startupA = await coord.prepareProductionStartup()
        if case .offlineGrantExpired = startupA {
            try await service.saveOfflineGrant(expiresAtMs: nowMs + ReplicaService.defaultOfflineGrantTtlMs, policyGeneration: 10)
        }
        let genA = coord.identityGeneration

        let stagingDirA = ReplicaService.protectedStagingDirectoryURL(for: ownerA, baseDir: baseDir)
        try Data("a-delay-chunk".utf8).write(to: stagingDirA.appendingPathComponent("s-delay-1.part"))

        let pendingA1 = PendingSessionWipeRecord(
            ownerStorageKey: ownerA.storageKey,
            session: "s-delay",
            policyGeneration: 10,
            reason: "A-delay-record",
            dbWipePending: false,
            stagingCleanupPending: true
        )
        let pendingA2Main = PendingSessionWipeRecord(
            ownerStorageKey: ownerA.storageKey,
            session: "main",
            policyGeneration: 10,
            reason: "A-main-gen10-must-never-touch-B",
            dbWipePending: true,
            stagingCleanupPending: true
        )
        coord.persistPendingSessionWipeForTest(pendingA1)
        coord.persistPendingSessionWipeForTest(pendingA2Main)

        // 3. Inject delay on Record 1 -> start A's retry loop -> re-pair to Identity B mid-flight!
        service.simulatedStagingCleanupDelayNs = 160_000_000
        let staleRetryTaskA = Task { @MainActor in
            await coord.retryPendingSessionWipes(
                forOwnerStorageKey: ownerA.storageKey,
                expectedIdentityGeneration: genA
            )
        }
        try await Task.sleep(nanoseconds: 30_000_000)

        try await coord.applyPairedIdentity(idB)
        let retryAResult = await staleRetryTaskA.value
        service.simulatedStagingCleanupDelayNs = 0

        XCTAssertFalse(retryAResult, "Old A retry loop MUST abort with false after re-pairing to B")
        XCTAssertGreaterThanOrEqual(coord.skippedOwnerMismatchWipeCount, 1, "Owner/identity mismatch guard MUST trigger")

        // 4. Direct ReplicaService writeQueue fence check: stale A call against active B handle returns skippedOwnerMismatch!
        let directStaleOutcome = try await service.applySessionRevocationWipeWithGen(
            session: "main",
            policyGeneration: 10,
            expectedOwnerStorageKey: ownerA.storageKey,
            expectedIdentityGeneration: genA
        )
        XCTAssertTrue(directStaleOutcome.skippedOwnerMismatch, "ReplicaService writeQueue MUST reject stale owner wipe without touching B")
        XCTAssertFalse(directStaleOutcome.wiped)

        // 5. Verify Identity B's `main` is 100% UNLOCKED & INTACT (draft, page read, staging file untouched)!
        XCTAssertEqual(coord.currentOwnerStorageKey, ownerB.storageKey)
        XCTAssertFalse(coord.isSessionRevoked("main"), "Identity B's `main` MUST stay unlocked")
        guard let rawHandleB = service.rawFfiHandle() else {
            XCTFail("Expected open real WovraReplicaHandle for Identity B")
            return
        }
        _ = try rawHandleB.page(session: "main", before: nil, limit: 20)
        XCTAssertEqual(try rawHandleB.draft(session: "main"), "属于身份 B 的重要草稿-绝不可被 A 误擦", "Identity B's `main` draft MUST remain 100% intact")
        XCTAssertTrue(FileManager.default.fileExists(atPath: stagingFileB.path), "Identity B's staging file MUST NOT be deleted by stale A cleanup")

        // 6. Verify Identity A's unfinished `A/main` pending record is STILL preserved for when A is switched back!
        XCTAssertTrue(
            coord.hasPendingSessionWipe(for: "main", storageKey: ownerA.storageKey),
            "Identity A's unfinished `main` pending wipe record MUST remain preserved on disk"
        )
        let savedRecordA2 = coord.pendingSessionWipes.first {
            $0.ownerStorageKey == ownerA.storageKey && $0.session == "main"
        }
        XCTAssertEqual(savedRecordA2, pendingA2Main, "Identity A's pending record must remain unmodified until A is active again")
    }

    // MARK: - 37. Gate 2 R9 P0-1: Failed A/main Staging Cleanup + Foreground Retry + Re-pair to B + B Foreground NEVER Deletes B/main Staging

    @MainActor
    func testFailedSessionStagingCleanupRetryAcrossForegroundAndRepairingNeverDeletesNewIdentitySameNamedStaging() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }

        let idA = sampleIdentity(workspace: "w1", homeCertFp: "sha256:home-r9-identity-A", deviceId: "dev-r9-A")
        let idB = sampleIdentity(workspace: "w1", homeCertFp: "sha256:home-r9-identity-B", deviceId: "dev-r9-B")
        let ownerA = ReplicaOwner(identity: idA)
        let ownerB = ReplicaOwner(identity: idB)

        // 1. Pre-seed Identity B's isolated replica & staging files for `main` (dir + `.part`).
        let seederB = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await seederB.openForOwner(ownerB)
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        try await seederB.saveOfflineGrant(expiresAtMs: nowMs + ReplicaService.defaultOfflineGrantTtlMs, policyGeneration: 2)
        _ = try await seederB.saveDraft(session: "main", text: "身份 B 的 main 草稿与暂存绝不可被误删")
        let dbURLB = seederB.databaseURL
        await seederB.closeHandle()
        try seedCommittedSessionPolicyInTestSQLite(dbURL: dbURLB, session: "main", appliedGen: 2, completedGen: 2, locked: false)

        let stagingDirB = ReplicaService.protectedStagingDirectoryURL(for: ownerB, baseDir: baseDir)
        let stagingSubdirB = stagingDirB.appendingPathComponent("main", isDirectory: true)
        try FileManager.default.createDirectory(at: stagingSubdirB, withIntermediateDirectories: true)
        let stagingDirPartB = stagingSubdirB.appendingPathComponent("chunk.part")
        let stagingFlatPartB = stagingDirB.appendingPathComponent("main-b-live.part")
        try Data("b-dir-chunk".utf8).write(to: stagingDirPartB)
        try Data("b-flat-chunk".utf8).write(to: stagingFlatPartB)
        XCTAssertTrue(FileManager.default.fileExists(atPath: stagingDirPartB.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: stagingFlatPartB.path))

        // 2. Start paired to Identity A, create A/main `.part`, and make `stagingDirA` read-only (0o555)
        //    so A/main's FIRST staging cleanup genuinely throws an error!
        try keychain.save(idA)
        let service = ReplicaService(baseDirectoryURL: baseDir)
        let transport = MockSyncTransport()
        transport.sessions = ["main"]
        transport.directoryPolicyGeneration = 2
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: MockNetworkPathObserver(initialState: .unsatisfied)
        )
        _ = await coord.prepareProductionStartup()
        try await service.saveOfflineGrant(expiresAtMs: nowMs + ReplicaService.defaultOfflineGrantTtlMs, policyGeneration: 10)

        let stagingDirA = ReplicaService.protectedStagingDirectoryURL(for: ownerA, baseDir: baseDir)
        let stagingPartA = stagingDirA.appendingPathComponent("main-a-secret.part")
        try Data("a-secret-chunk".utf8).write(to: stagingPartA)
        try FileManager.default.setAttributes([.posixPermissions: 0o555], ofItemAtPath: stagingDirA.path)
        defer {
            try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: stagingDirA.path)
        }

        // Revoke A/main -> DB wipe succeeds, staging cleanup THROWS -> stays pending in composite-key `pendingSessionWipes`!
        await coord.handleSessionRevocation(session: "main", policyGeneration: 10, reason: "A-main-revoked-staging-fail")
        XCTAssertNotNil(coord.lastSessionStagingCleanupError, "A/main first staging cleanup must record thrown error")
        let pendingAfterFail = coord.pendingSessionWipes.first {
            $0.ownerStorageKey == ownerA.storageKey && $0.session == "main" && $0.policyGeneration == 10
        }
        XCTAssertNotNil(pendingAfterFail, "Failed A/main staging cleanup must remain persisted in composite-key pendingSessionWipes")
        XCTAssertEqual(pendingAfterFail?.stagingCleanupPending, true)

        // 3. Restore write permission on A's staging dir, inject delay into staging cleanup,
        //    trigger A foreground retry, AND re-pair to Identity B mid-flight!
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: stagingDirA.path)
        service.simulatedStagingCleanupDelayNs = 160_000_000
        coord.handleSceneDidBecomeActive()
        try await Task.sleep(nanoseconds: 30_000_000)

        try await coord.applyPairedIdentity(idB)
        service.simulatedStagingCleanupDelayNs = 0

        // 4. Bring Identity B to foreground and let all foreground Tasks finish!
        coord.handleSceneDidBecomeActive()
        try await Task.sleep(nanoseconds: 250_000_000)

        // 5. Verify B's `main` staging files & DB are 100% INTACT and A's pending record is 100% PRESERVED!
        XCTAssertEqual(coord.currentOwnerStorageKey, ownerB.storageKey)
        XCTAssertFalse(coord.isSessionRevoked("main"), "Identity B's `main` MUST stay unlocked")
        XCTAssertTrue(FileManager.default.fileExists(atPath: stagingDirPartB.path), "Identity B's main/chunk.part MUST NOT be deleted by stale A retry")
        XCTAssertTrue(FileManager.default.fileExists(atPath: stagingFlatPartB.path), "Identity B's main-b-live.part MUST NOT be deleted by stale A retry")
        guard let rawHandleB = service.rawFfiHandle() else {
            XCTFail("Expected open real WovraReplicaHandle for Identity B")
            return
        }
        _ = try rawHandleB.page(session: "main", before: nil, limit: 20)
        XCTAssertEqual(try rawHandleB.draft(session: "main"), "身份 B 的 main 草稿与暂存绝不可被误删")

        let preservedRecordA = coord.pendingSessionWipes.first {
            $0.ownerStorageKey == ownerA.storageKey && $0.session == "main" && $0.policyGeneration == 10
        }
        XCTAssertNotNil(preservedRecordA, "Identity A's pending wipe record MUST remain preserved for when A is switched back")
        XCTAssertEqual(preservedRecordA?.stagingCleanupPending, true)
    }

    // MARK: - 38. M6-2b (ADR-002 §2.5 #3): Post-LAContext Re-Verification Rejects Changed Binding or Expiry

    @MainActor
    func testPostLAContextReverificationRejectsBindingMutationAndExpiryDuringAuth() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(baseDirectoryURL: baseDir)
        let owner = ReplicaOwner(identity: sampleIdentity())
        _ = try await service.openForOwner(owner)

        let baseNowMs: UInt64 = 1_750_000_000_000
        let diffShaV1 = String(repeating: "a", count: 64)
        let diffShaV2 = String(repeating: "b", count: 64)
        let paramsDigestV1 = String(repeating: "1", count: 64)
        let paramsDigestV2 = String(repeating: "2", count: 64)

        let baseApproval = ApprovalItem(
            approvalId: "apr-post-la-1",
            taskId: "task-post-la",
            actionId: "git-publish",
            sessionId: "release-ios",
            title: "Publish Release Candidate",
            summary: "Publish verified candidate to refs/heads/wovra/rc1",
            diffPreview: "+let release = true\n",
            paramsDigestHex: paramsDigestV1,
            policyGeneration: 12,
            effectKind: .gitPublish,
            diffObjectSha256: diffShaV1,
            diffComplete: true,
            verificationTrust: VerificationTrust.independentVerified.rawValue,
            testLogObject: String(repeating: "c", count: 64),
            sendGen: 1,
            expiresAtMs: baseNowMs + 60_000,
            status: "pending",
            decidedBy: nil
        )

        let transport = MockSyncTransport()
        transport.sessions = ["main", "release-ios"]
        transport.approvals = [baseApproval]
        let net = MockNetworkPathObserver(initialState: .satisfiedWifi)
        let coordinator = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: net
        )
        coordinator.nowMsProvider = { baseNowMs }
        _ = await coordinator.connectAndSync(reason: "post-la-test")

        var currentClockMs = baseNowMs
        let auth = MockLocalAuthenticator()
        let sheet = ApprovalSheetViewController(
            syncCoordinator: coordinator,
            approvals: [baseApproval],
            authenticator: auth
        )
        sheet.nowMsProvider = { currentClockMs }
        sheet.loadViewIfNeeded()

        // Case 1: diff_object_sha256 mutated during FaceID/TouchID prompt -> MUST abort without calling Decide!
        auth.onAuthenticate = {
            transport.approvals = [
                ApprovalItem(
                    approvalId: baseApproval.approvalId,
                    taskId: baseApproval.taskId,
                    actionId: baseApproval.actionId,
                    sessionId: baseApproval.sessionId,
                    title: baseApproval.title,
                    summary: baseApproval.summary,
                    diffPreview: baseApproval.diffPreview,
                    paramsDigestHex: baseApproval.paramsDigestHex,
                    policyGeneration: baseApproval.policyGeneration,
                    effectKind: .gitPublish,
                    diffObjectSha256: diffShaV2,
                    diffComplete: true,
                    verificationTrust: baseApproval.verificationTrust,
                    testLogObject: baseApproval.testLogObject,
                    sendGen: 1,
                    expiresAtMs: baseApproval.expiresAtMs,
                    status: "pending",
                    decidedBy: nil
                )
            ]
        }
        let diffChangedRes = await sheet.performDecision(.approve)
        if case .failure = diffChangedRes {
            XCTAssertEqual(transport.decideCallCount, 0, "Must NEVER issue Decide when diff_object_sha256 changed during LAContext")
            XCTAssertNotNil(sheet.lastReverificationFailureMessage)
        } else {
            XCTFail("Expected post-LAContext re-verification failure on diff_object_sha256 mutation")
        }

        // Case 2: policy_generation mutated during FaceID/TouchID prompt -> MUST abort!
        transport.approvals = [baseApproval]
        sheet.refreshFromCoordinatorState()
        _ = try await coordinator.refreshApprovals()
        sheet.refreshFromCoordinatorState()
        auth.onAuthenticate = {
            transport.approvals = [
                ApprovalItem(
                    approvalId: baseApproval.approvalId,
                    taskId: baseApproval.taskId,
                    actionId: baseApproval.actionId,
                    sessionId: baseApproval.sessionId,
                    title: baseApproval.title,
                    summary: baseApproval.summary,
                    diffPreview: baseApproval.diffPreview,
                    paramsDigestHex: baseApproval.paramsDigestHex,
                    policyGeneration: baseApproval.policyGeneration + 1,
                    effectKind: .gitPublish,
                    diffObjectSha256: baseApproval.diffObjectSha256,
                    diffComplete: true,
                    verificationTrust: baseApproval.verificationTrust,
                    testLogObject: baseApproval.testLogObject,
                    sendGen: 1,
                    expiresAtMs: baseApproval.expiresAtMs,
                    status: "pending",
                    decidedBy: nil
                )
            ]
        }
        let genChangedRes = await sheet.performDecision(.approve)
        if case .failure = genChangedRes {
            XCTAssertEqual(transport.decideCallCount, 0, "Must NEVER issue Decide when policy_generation changed during LAContext")
        } else {
            XCTFail("Expected post-LAContext re-verification failure on policy_generation mutation")
        }

        // Case 3: params_digest mutated during FaceID/TouchID prompt -> MUST abort!
        transport.approvals = [baseApproval]
        _ = try await coordinator.refreshApprovals()
        sheet.refreshFromCoordinatorState()
        auth.onAuthenticate = {
            transport.approvals = [
                ApprovalItem(
                    approvalId: baseApproval.approvalId,
                    taskId: baseApproval.taskId,
                    actionId: baseApproval.actionId,
                    sessionId: baseApproval.sessionId,
                    title: baseApproval.title,
                    summary: baseApproval.summary,
                    diffPreview: baseApproval.diffPreview,
                    paramsDigestHex: paramsDigestV2,
                    policyGeneration: baseApproval.policyGeneration,
                    effectKind: .gitPublish,
                    diffObjectSha256: baseApproval.diffObjectSha256,
                    diffComplete: true,
                    verificationTrust: baseApproval.verificationTrust,
                    testLogObject: baseApproval.testLogObject,
                    sendGen: 1,
                    expiresAtMs: baseApproval.expiresAtMs,
                    status: "pending",
                    decidedBy: nil
                )
            ]
        }
        let digestChangedRes = await sheet.performDecision(.approve)
        if case .failure = digestChangedRes {
            XCTAssertEqual(transport.decideCallCount, 0, "Must NEVER issue Decide when params_digest changed during LAContext")
        } else {
            XCTFail("Expected post-LAContext re-verification failure on params_digest mutation")
        }

        // Case 4: Approval expires DURING FaceID/TouchID prompt -> MUST abort!
        transport.approvals = [baseApproval]
        _ = try await coordinator.refreshApprovals()
        sheet.refreshFromCoordinatorState()
        auth.onAuthenticate = {
            currentClockMs = baseApproval.expiresAtMs + 1
        }
        let expiredDuringAuthRes = await sheet.performDecision(.approve)
        if case .failure = expiredDuringAuthRes {
            XCTAssertEqual(transport.decideCallCount, 0, "Must NEVER issue Decide when approval expired during LAContext")
        } else {
            XCTFail("Expected post-LAContext re-verification failure on expiry during LAContext")
        }

        // Case 5: Unchanged & unexpired -> succeeds cleanly!
        currentClockMs = baseNowMs + 5_000
        transport.approvals = [baseApproval]
        _ = try await coordinator.refreshApprovals()
        sheet.refreshFromCoordinatorState()
        auth.onAuthenticate = nil
        let okRes = await sheet.performDecision(.approve)
        if case .success(let decided) = okRes {
            XCTAssertEqual(decided.parsedStatus, .approved)
            XCTAssertEqual(transport.decideCallCount, 1)
        } else {
            XCTFail("Expected approval to succeed when binding unchanged & unexpired, got \(okRes)")
        }
    }

    // MARK: - 39. M6-2b (ADR-002 U4 & §2.5 #3): Real diff_object_sha256 / session_id & SelfVerifiedSingleHost Gate

    @MainActor
    func testApprovalU4SelfVerifiedSingleHostWarningAndDiffTestLogInspectionGate() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await service.openForOwner(ReplicaOwner(identity: sampleIdentity()))

        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        let realDiffSha = String(repeating: "d", count: 64)
        let realTestLogSha = String(repeating: "e", count: 64)
        let paramsDigest = String(repeating: "9", count: 64)

        let selfVerifiedApproval = ApprovalItem(
            approvalId: "apr-u4-mac-1",
            taskId: "task-u4-mac",
            actionId: "publish-ios-u4",
            sessionId: "mac-xcode-session",
            title: "Publish Single-Mac Self-Verified Build",
            summary: "MBP single-host verification passed; manual inspection required.",
            diffPreview: "+func verified() {}\n",
            paramsDigestHex: paramsDigest,
            policyGeneration: 8,
            effectKind: .gitPublish,
            diffObjectSha256: realDiffSha,
            diffComplete: true,
            verificationTrust: VerificationTrust.selfVerifiedSingleHost.rawValue,
            testLogObject: realTestLogSha,
            sendGen: 2,
            expiresAtMs: nowMs + 300_000,
            status: "pending",
            decidedBy: nil
        )

        let transport = MockSyncTransport()
        transport.sessions = ["main", "mac-xcode-session"]
        transport.approvals = [selfVerifiedApproval]
        transport.remoteDiffs[realDiffSha] = "+func verified() {}\n"
        transport.remoteDiffs[realTestLogSha] = "Test Suite Passed (42 tests)\n"
        let coordinator = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: MockNetworkPathObserver(initialState: .satisfiedWifi)
        )
        _ = await coordinator.connectAndSync(reason: "u4-test")

        let auth = MockLocalAuthenticator()
        let sheet = ApprovalSheetViewController(
            syncCoordinator: coordinator,
            approvals: [selfVerifiedApproval],
            authenticator: auth
        )
        let nav = UINavigationController(rootViewController: sheet)
        let window = UIWindow(frame: CGRect(x: 0, y: 0, width: 390, height: 844))
        window.rootViewController = nav
        window.makeKeyAndVisible()
        nav.view.layoutIfNeeded()
        sheet.loadViewIfNeeded()

        // 1. U4 warning badge visible; Approve disabled until Diff + test log inspected; Deny stays enabled!
        XCTAssertTrue(sheet.isSelfVerifiedWarningVisible)
        XCTAssertFalse(sheet.isApproveButtonEnabled, "Approve must be gated until Diff & test log are inspected for SelfVerifiedSingleHost")
        XCTAssertTrue(sheet.isDenyButtonEnabled, "Deny must remain enabled even before inspection")

        let blockedApprove = await sheet.performDecision(.approve)
        if case .failure = blockedApprove {
            XCTAssertEqual(auth.promptCount, 0, "Inspection gate must block BEFORE LAContext")
            XCTAssertEqual(transport.decideCallCount, 0)
        } else {
            XCTFail("Approve must be blocked before inspecting Diff & test log")
        }

        // 2. Load & display verified full diff -> verifies single verified load, real diff_object_sha256 & item.sessionId!
        let diffState = await sheet.inspectFullDiff()
        if case .loaded(let content, _) = diffState {
            XCTAssertTrue(content.contains("func verified"))
        } else {
            XCTFail("Expected verified full diff to load, got \(diffState)")
        }
        XCTAssertEqual(transport.diffFetchCount, 1, "inspectFullDiff must perform a single deduplicated load")
        XCTAssertEqual(sheet.lastOpenedDiffObjectSha256, realDiffSha)
        XCTAssertNotEqual(sheet.lastOpenedDiffObjectSha256, paramsDigest)
        XCTAssertEqual(sheet.lastOpenedDiffSessionId, "mac-xcode-session")
        XCTAssertFalse(sheet.isApproveButtonEnabled, "Approve must still require full test log inspection")
        nav.popToRootViewController(animated: false)
        nav.view.layoutIfNeeded()

        // 3. Load & display verified full test log -> unlocks Approve!
        let logState = await sheet.inspectFullTestLog()
        if case .loaded(let content, _) = logState {
            XCTAssertTrue(content.contains("42 tests"))
        } else {
            XCTFail("Expected verified full test log to load, got \(logState)")
        }
        XCTAssertEqual(transport.diffFetchCount, 2, "inspectFullTestLog must perform a single deduplicated load")
        XCTAssertEqual(sheet.lastOpenedTestLogObjectSha256, realTestLogSha)
        XCTAssertTrue(sheet.isApproveButtonEnabled)
        nav.popToRootViewController(animated: false)
        nav.view.layoutIfNeeded()

        let approvedRes = await sheet.performDecision(.approve)
        if case .success(let updated) = approvedRes {
            XCTAssertEqual(updated.parsedStatus, .approved)
            XCTAssertEqual(auth.promptCount, 1)
            XCTAssertEqual(transport.decideCallCount, 1)
        } else {
            XCTFail("Expected U4 approval to succeed after verified full Diff + test log inspection, got \(approvedRes)")
        }
    }

    // MARK: - 41. Astra P0 #1 & P0 #2: Missing/Unavailable Full Diff or Test Log Keeps Approve Disabled & Snapshot Change Invalidates Inspection

    @MainActor
    func testU4InspectionGateRejectsUnavailableFullDiffOrTestLogAndInvalidatesOnSnapshotChange() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await service.openForOwner(ReplicaOwner(identity: sampleIdentity()))

        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        let realDiffSha = String(repeating: "4", count: 64)
        let realTestLogSha = String(repeating: "5", count: 64)
        let paramsDigest = String(repeating: "6", count: 64)

        // 1. Fail-closed defaults (P0 #1): missing metadata defaults to diffComplete=false & selfVerifiedSingleHost -> Approve blocked!
        let missingEvidence = ApprovalItem(
            approvalId: "apr-missing-v2",
            taskId: "t-missing",
            actionId: "publish-missing",
            sessionId: "main",
            title: "Missing V2 Evidence",
            summary: "No structured V2 evidence",
            diffPreview: "+preview snippet must NOT satisfy full diff requirement",
            paramsDigestHex: paramsDigest,
            policyGeneration: 3,
            effectKind: .gitPublish,
            expiresAtMs: nowMs + 300_000,
            status: "pending",
            decidedBy: nil
        )
        XCTAssertFalse(missingEvidence.diffComplete)
        XCTAssertTrue(missingEvidence.requiresSelfVerifiedInspectionGate)
        XCTAssertFalse(missingEvidence.hasRequiredPublishEvidence)

        // 2. U4 approval with diffPreview present, but remote full diff & test log initially UNAVAILABLE!
        let u4Item = ApprovalItem(
            approvalId: "apr-u4-unavail",
            taskId: "t-u4-unavail",
            actionId: "publish-u4-unavail",
            sessionId: "mac-session",
            title: "U4 Unavailable Full Objects",
            summary: "Full diff & test log not yet available",
            diffPreview: "+truncated preview snippet\n",
            paramsDigestHex: paramsDigest,
            policyGeneration: 5,
            effectKind: .gitPublish,
            diffObjectSha256: realDiffSha,
            diffComplete: true,
            verificationTrust: VerificationTrust.selfVerifiedSingleHost.rawValue,
            testLogObject: realTestLogSha,
            sendGen: 1,
            expiresAtMs: nowMs + 300_000,
            status: "pending",
            decidedBy: nil
        )

        let transport = MockSyncTransport()
        transport.sessions = ["main", "mac-session"]
        transport.approvals = [u4Item]
        // Note: transport.remoteDiffs is intentionally EMPTY!
        let coordinator = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: MockNetworkPathObserver(initialState: .satisfiedWifi)
        )
        _ = await coordinator.connectAndSync(reason: "u4-unavail-test")

        let auth = MockLocalAuthenticator()
        let sheet = ApprovalSheetViewController(
            syncCoordinator: coordinator,
            approvals: [u4Item],
            authenticator: auth
        )
        let nav = UINavigationController(rootViewController: sheet)
        let window = UIWindow(frame: CGRect(x: 0, y: 0, width: 390, height: 844))
        window.rootViewController = nav
        window.makeKeyAndVisible()
        nav.view.layoutIfNeeded()
        sheet.loadViewIfNeeded()

        // Tapping/running inspectFullDiff when full diff is unavailable MUST NOT accept diffPreview or credit inspection!
        let failedDiff = await sheet.inspectFullDiff()
        XCTAssertEqual(failedDiff, .notCachedOffline(objectSha256: realDiffSha))
        XCTAssertFalse(sheet.hasInspectedFullDiff(for: u4Item))
        XCTAssertFalse(sheet.isApproveButtonEnabled)
        nav.popToRootViewController(animated: false)
        nav.view.layoutIfNeeded()

        // Tapping/running inspectFullTestLog when full test log is unavailable MUST NOT credit inspection!
        let failedLog = await sheet.inspectFullTestLog()
        XCTAssertEqual(failedLog, .notCachedOffline(objectSha256: realTestLogSha))
        XCTAssertFalse(sheet.hasInspectedFullTestLog(for: u4Item))
        XCTAssertFalse(sheet.isApproveButtonEnabled)
        nav.popToRootViewController(animated: false)
        nav.view.layoutIfNeeded()

        let blocked1 = await sheet.performDecision(.approve)
        if case .failure = blocked1 {
            XCTAssertEqual(auth.promptCount, 0)
            XCTAssertEqual(transport.decideCallCount, 0)
        } else {
            XCTFail("Approve MUST remain blocked when full diff / test log failed to load")
        }

        // Now make ONLY full diff available (test log still missing) -> Approve STILL disabled & 0 Decide!
        transport.remoteDiffs[realDiffSha] = "diff --git a/Full.swift b/Full.swift\n+let verifiedFull = true\n"
        let loadedDiff = await sheet.inspectFullDiff()
        if case .loaded = loadedDiff { /* ok */ } else { XCTFail("Expected full diff loaded, got \(loadedDiff)") }
        XCTAssertTrue(sheet.hasInspectedFullDiff(for: u4Item))
        XCTAssertFalse(sheet.hasInspectedFullTestLog(for: u4Item))
        XCTAssertFalse(sheet.isApproveButtonEnabled, "Approve MUST stay disabled while full test log is unavailable")
        nav.popToRootViewController(animated: false)
        nav.view.layoutIfNeeded()

        let blocked2 = await sheet.performDecision(.approve)
        if case .failure = blocked2 {
            XCTAssertEqual(transport.decideCallCount, 0)
        } else {
            XCTFail("Approve MUST stay blocked until full test log also loads")
        }

        // Now make full test log available -> both inspected -> Approve enables!
        transport.remoteDiffs[realTestLogSha] = "All 45 tests passed\n"
        let loadedLog = await sheet.inspectFullTestLog()
        if case .loaded = loadedLog { /* ok */ } else { XCTFail("Expected full test log loaded, got \(loadedLog)") }
        XCTAssertTrue(sheet.isApproveButtonEnabled)
        nav.popToRootViewController(animated: false)
        nav.view.layoutIfNeeded()

        // Mutate policyGeneration on the same approvalId -> immutable ApprovalInspectionKey MUST invalidate prior inspection!
        let bumpedGenItem = ApprovalItem(
            approvalId: u4Item.approvalId,
            taskId: u4Item.taskId,
            actionId: u4Item.actionId,
            sessionId: u4Item.sessionId,
            title: u4Item.title,
            summary: u4Item.summary,
            diffPreview: u4Item.diffPreview,
            paramsDigestHex: u4Item.paramsDigestHex,
            policyGeneration: u4Item.policyGeneration + 1,
            effectKind: .gitPublish,
            diffObjectSha256: u4Item.diffObjectSha256,
            diffComplete: true,
            verificationTrust: u4Item.verificationTrust,
            testLogObject: u4Item.testLogObject,
            sendGen: 1,
            expiresAtMs: u4Item.expiresAtMs,
            status: "pending",
            decidedBy: nil
        )
        transport.approvals = [bumpedGenItem]
        _ = try await coordinator.refreshApprovalsOnlineOnly()
        sheet.refreshFromCoordinatorState()
        XCTAssertFalse(sheet.hasInspectedFullDiff(for: bumpedGenItem), "Policy generation change MUST invalidate Diff inspection credit")
        XCTAssertFalse(sheet.hasInspectedFullTestLog(for: bumpedGenItem), "Policy generation change MUST invalidate Test Log inspection credit")
        XCTAssertFalse(sheet.isApproveButtonEnabled, "Approve MUST re-lock after snapshot change")
    }

    // MARK: - 42. Astra P0 #3: Post-LAContext Online-Only Refresh Failure Aborts Decide Even When Stale Cache Matches

    @MainActor
    func testPostLAContextOnlineRefreshFailureAbortsDecideEvenWhenStaleCacheMatches() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await service.openForOwner(ReplicaOwner(identity: sampleIdentity()))

        let approval = sampleApproval(id: "apr-online-only-reverify")
        let transport = MockSyncTransport()
        transport.approvals = [approval]
        let coordinator = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: MockNetworkPathObserver(initialState: .satisfiedWifi)
        )
        _ = await coordinator.connectAndSync(reason: "online-only-reverify")
        XCTAssertEqual(coordinator.pendingApprovals, [approval], "Stale cache holds matching approval")

        let auth = MockLocalAuthenticator()
        auth.onAuthenticate = {
            // Live Home HTTPS /v1/approvals fails right as biometric auth finishes, while stale cache still matches!
            transport.failOnlineApprovalsRefreshError = .network(message: "Home /v1/approvals unreachable")
        }

        let sheet = ApprovalSheetViewController(
            syncCoordinator: coordinator,
            approvals: [approval],
            authenticator: auth
        )
        sheet.loadViewIfNeeded()

        let res = await sheet.performDecision(.approve)
        if case .failure(let err) = res {
            if case .network = err { /* expected */ } else {
                XCTFail("Expected .network error on online-only post-LAContext refresh failure, got \(err)")
            }
        } else {
            XCTFail("Must NEVER submit Decide when online-only post-LAContext refresh fails")
        }
        XCTAssertEqual(transport.onlineApprovalsFetchCount, 1)
        XCTAssertEqual(transport.decideCallCount, 0, "Zero Decide requests may be sent when authoritative online refresh fails")
        XCTAssertNotNil(sheet.lastReverificationFailureMessage)
    }

    // MARK: - 43. Astra P1 #7: Serialized Background/Foreground Transitions (Foreground at 80ms During 300ms Quiesce)

    @MainActor
    func testSerializedBackgroundQuiesce300msWithForegroundAndActiveAt80msEndsUnquiescedAndReverified() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        let id = sampleIdentity(workspace: "w1", homeCertFp: "sha256:home-p1-7-serial", deviceId: "dev-p1-7")
        try keychain.save(id)
        let owner = ReplicaOwner(identity: id)

        let service = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await service.openForOwner(owner)
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        try await service.saveOfflineGrant(expiresAtMs: nowMs + ReplicaService.defaultOfflineGrantTtlMs, policyGeneration: 4)
        _ = try await service.saveDraft(session: "main", text: "before rapid bg->fg race")

        let transport = MockSyncTransport()
        transport.simulatedQuiesceDelayNs = 300_000_000 // 300ms delayed background quiesce
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: MockNetworkPathObserver(initialState: .satisfiedWifi)
        )
        let startup = await coord.prepareProductionStartup(nowMs: nowMs)
        if case .authorized = startup { /* ok */ } else {
            XCTFail("Expected .authorized startup, got \(startup)")
        }
        _ = await coord.connectAndSync(reason: "p1-7-initial")

        // t=0ms: Enter background (starts 300ms delayed quiesce)
        coord.handleSceneDidEnterBackground()

        // t=80ms: Rapid foreground + becomeActive arrives WHILE 300ms quiesce is still in progress!
        try await Task.sleep(nanoseconds: 80_000_000)
        let fgTask = Task { @MainActor in
            await coord.handleSceneWillEnterForeground()
        }
        coord.handleSceneDidBecomeActive()

        await fgTask.value
        await coord.waitForPendingLifecycleTransitions()

        // Both coordinator and Rust replica MUST finish unquiesced, reopened, and re-verified!
        XCTAssertFalse(coord.isQuiesced, "Coordinator must NOT remain stuck quiesced after foreground arrived during 300ms quiesce")
        XCTAssertFalse(service.isQuiesced, "Rust replica must NOT remain stuck quiesced after foreground arrived during 300ms quiesce")
        XCTAssertEqual(transport.quiesceCount, 1)
        XCTAssertEqual(transport.resumeFromQuiesceCount, 1)
        XCTAssertEqual(coord.quiesceCount, 1)
        XCTAssertEqual(coord.resumeFromQuiesceCount, 1)
        XCTAssertFalse(coord.isOfflineGrantLocked)

        // Verify live Rust replica accepts reads & writes after serialized resume!
        let reopenedDraft = try await service.fetchDraftWithVersion(session: "main")
        XCTAssertEqual(reopenedDraft.text, "before rapid bg->fg race")
        _ = try await service.saveDraft(session: "main", text: "active write after rapid bg->fg")
        let updatedDraft = try await service.fetchDraftWithVersion(session: "main")
        XCTAssertEqual(updatedDraft.text, "active write after rapid bg->fg")
    }

    // MARK: - 40. M6-2b (ADR-002 §3.4): Background Quiesce & Foreground Resume Lifecycle

    @MainActor
    func testBackgroundQuiesceRejectsWritesTruncatesWalAndForegroundResumeReverifiesGrant() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        let id = sampleIdentity(workspace: "w1", homeCertFp: "sha256:home-quiesce-ios", deviceId: "dev-quiesce")
        try keychain.save(id)
        let owner = ReplicaOwner(identity: id)

        let service = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await service.openForOwner(owner)
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        try await service.saveOfflineGrant(expiresAtMs: nowMs + ReplicaService.defaultOfflineGrantTtlMs, policyGeneration: 3)
        _ = try await service.saveDraft(session: "main", text: "draft persisted before quiesce")

        let transport = MockSyncTransport()
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: MockNetworkPathObserver(initialState: .satisfiedWifi)
        )
        let startup = await coord.prepareProductionStartup(nowMs: nowMs)
        if case .authorized = startup { /* expected */ } else {
            XCTFail("Expected .authorized startup, got \(startup)")
        }
        _ = await coord.connectAndSync(reason: "pre-quiesce")

        // 1. Enter background -> quiesce(deadlineMs:) drains cleanly, truncates WAL, and rejects writes with .quiesced!
        let report = await coord.quiesceForBackground(deadlineMs: 2_000)
        XCTAssertNotNil(report)
        XCTAssertEqual(report?.drainedCleanly, true)
        XCTAssertEqual(report?.walTruncated, true)
        XCTAssertTrue(coord.isQuiesced)
        XCTAssertTrue(service.isQuiesced)
        XCTAssertEqual(transport.quiesceCount, 1)
        XCTAssertNotNil(transport.lastQuiesceDeadlineMs)
        XCTAssertGreaterThan(transport.lastQuiesceDeadlineMs ?? 0, 0)
        XCTAssertLessThanOrEqual(transport.lastQuiesceDeadlineMs ?? UInt64.max, 2_000)

        do {
            _ = try await service.saveDraft(session: "main", text: "must fail while quiesced")
            XCTFail("Expected SyncTransportError.quiesced while quiesced")
        } catch let err as SyncTransportError {
            XCTAssertEqual(err, .quiesced)
        }

        // 2. Return to foreground -> resumeFromQuiesce() re-opens cleanly and preserves draft!
        await coord.handleSceneWillEnterForeground()
        XCTAssertFalse(coord.isQuiesced)
        XCTAssertFalse(service.isQuiesced)
        XCTAssertEqual(coord.resumeFromQuiesceCount, 1)
        XCTAssertEqual(transport.resumeFromQuiesceCount, 1)
        let draftAfterResume = try await service.fetchDraftWithVersion(session: "main")
        XCTAssertEqual(draftAfterResume.text, "draft persisted before quiesce")

        // 3. Expire offline grant -> background quiesce -> foreground resume offline -> locks fail-closed!
        try await service.saveOfflineGrant(expiresAtMs: 5_000, policyGeneration: 3)
        transport.isReachable = false
        await coord.handleNetworkPathChange(.unsatisfied)
        _ = await coord.quiesceForBackground(deadlineMs: 2_000)
        XCTAssertTrue(coord.isQuiesced)

        await coord.handleSceneWillEnterForeground()
        XCTAssertFalse(coord.isQuiesced)
        XCTAssertTrue(coord.isOfflineGrantLocked, "Foreground resume must re-verify offline grant and lock when expired")
    }

    // MARK: - 44. Astra Round-2 P0 #1: Empty/Blank session_id Refuses Inspection, Auth & Decide (NEVER Substitutes activeSession)

    @MainActor
    func testApprovalWithEmptySessionIdRefusesInspectionAuthAndDecideWithoutActiveSessionFallback() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await service.openForOwner(ReplicaOwner(identity: sampleIdentity()))

        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        let validDiffSha = String(repeating: "7", count: 64)
        let blankSessionApproval = ApprovalItem(
            approvalId: "apr-empty-session",
            taskId: "t-empty-session",
            actionId: "publish-release",
            sessionId: "   ",
            title: "Independent Approval Missing Bound Session",
            summary: "Valid diff & independent trust, but blank session_id",
            diffPreview: "+valid diff preview\n",
            paramsDigestHex: String(repeating: "8", count: 64),
            policyGeneration: 6,
            effectKind: .gitPublish,
            diffObjectSha256: validDiffSha,
            diffComplete: true,
            verificationTrust: VerificationTrust.independentVerified.rawValue,
            testLogObject: String(repeating: "9", count: 64),
            sendGen: 1,
            expiresAtMs: nowMs + 300_000,
            status: "pending",
            decidedBy: nil
        )
        XCTAssertNil(blankSessionApproval.boundSessionId)
        XCTAssertFalse(blankSessionApproval.hasRequiredPublishEvidence, "Empty/blank session_id MUST fail evidence check")
        XCTAssertNil(blankSessionApproval.inspectionKey)

        let transport = MockSyncTransport()
        transport.approvals = [blankSessionApproval]
        transport.remoteDiffs[validDiffSha] = "+valid diff\n"
        let coordinator = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: MockNetworkPathObserver(initialState: .satisfiedWifi)
        )
        _ = await coordinator.connectAndSync(reason: "empty-session-test")

        let auth = MockLocalAuthenticator()
        let sheet = ApprovalSheetViewController(
            syncCoordinator: coordinator,
            approvals: [blankSessionApproval],
            authenticator: auth
        )
        let nav = UINavigationController(rootViewController: sheet)
        let window = UIWindow(frame: CGRect(x: 0, y: 0, width: 390, height: 844))
        window.rootViewController = nav
        window.makeKeyAndVisible()
        nav.view.layoutIfNeeded()
        sheet.loadViewIfNeeded()

        XCTAssertFalse(sheet.isApproveButtonEnabled, "Approve must be disabled when session_id is blank")
        XCTAssertFalse(sheet.isDenyButtonEnabled, "Deny must be disabled when session_id is blank")

        let inspectRes = await sheet.inspectFullDiff()
        if case .failed = inspectRes { /* expected */ } else {
            XCTFail("inspectFullDiff MUST refuse blank session_id instead of substituting activeSession, got \(inspectRes)")
        }
        XCTAssertNil(sheet.lastOpenedDiffSessionId)
        XCTAssertEqual(transport.diffFetchCount, 0)

        let approveRes = await sheet.performDecision(.approve)
        if case .failure = approveRes { /* expected */ } else {
            XCTFail("performDecision(.approve) MUST fail when session_id is blank")
        }
        let denyRes = await sheet.performDecision(.deny)
        if case .failure = denyRes { /* expected */ } else {
            XCTFail("performDecision(.deny) MUST fail when session_id is blank")
        }
        XCTAssertEqual(auth.promptCount, 0, "Blank session_id must fail BEFORE LAContext")
        XCTAssertEqual(transport.decideCallCount, 0, "Zero Decide requests may be sent for blank session_id")

        // Astra Round-3 P0 #1: Calling `SyncCoordinator.decideApproval` DIRECTLY (bypassing ApprovalSheetViewController)
        // with whitespace-only sessionId MUST fail closed for BOTH approve and deny with ZERO transport calls!
        for verdict in [ApprovalVerdict.approve, ApprovalVerdict.deny] {
            do {
                _ = try await coordinator.decideApproval(blankSessionApproval, verdict: verdict)
                XCTFail("coordinator.decideApproval(\(verdict)) MUST reject whitespace-only sessionId")
            } catch let err as SyncTransportError {
                if case .invalid = err { /* expected */ } else {
                    XCTFail("Expected .invalid error from coordinator.decideApproval, got \(err)")
                }
            }
        }
        XCTAssertEqual(transport.decideCallCount, 0, "Direct coordinator.decideApproval MUST send ZERO Decide calls for blank session_id")

        // Also verify `LiveFfiSyncTransport.decideApproval` fails closed with `.invalid` (BEFORE checking sync handle)!
        let liveTransport = LiveFfiSyncTransport()
        for verdict in [ApprovalVerdict.approve, ApprovalVerdict.deny] {
            do {
                _ = try await liveTransport.decideApproval(approval: blankSessionApproval, verdict: verdict)
                XCTFail("LiveFfiSyncTransport.decideApproval(\(verdict)) MUST reject whitespace-only sessionId")
            } catch let err as SyncTransportError {
                if case .invalid = err { /* expected */ } else {
                    XCTFail("Expected .invalid error from LiveFfiSyncTransport.decideApproval, got \(err)")
                }
            }
        }
    }

    // MARK: - 45. Astra Round-2 P0 #2: Offscreen/Unpresented Sheet Without NavigationController/Window NEVER Credits U4 Inspection

    @MainActor
    func testUnpresentedApprovalSheetWithoutWindowNeverCreditsU4InspectionOrSendsDecide() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        try keychain.save(sampleIdentity())

        let service = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await service.openForOwner(ReplicaOwner(identity: sampleIdentity()))

        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        let diffSha = String(repeating: "a", count: 64)
        let testLogSha = String(repeating: "b", count: 64)
        let u4Approval = ApprovalItem(
            approvalId: "apr-u4-offscreen",
            taskId: "t-u4-offscreen",
            actionId: "publish-offscreen",
            sessionId: "mac-session",
            title: "U4 Offscreen Inspection Test",
            summary: "Both full objects exist remotely, but sheet is NOT presented in any UIWindow",
            diffPreview: "+preview\n",
            paramsDigestHex: String(repeating: "9", count: 64),
            policyGeneration: 8,
            effectKind: .gitPublish,
            diffObjectSha256: diffSha,
            diffComplete: true,
            verificationTrust: VerificationTrust.selfVerifiedSingleHost.rawValue,
            testLogObject: testLogSha,
            sendGen: 1,
            expiresAtMs: nowMs + 300_000,
            status: "pending",
            decidedBy: nil
        )

        let transport = MockSyncTransport()
        transport.sessions = ["main", "mac-session"]
        transport.approvals = [u4Approval]
        transport.remoteDiffs[diffSha] = "diff --git a/A.swift b/A.swift\n+let x = 1\n"
        transport.remoteDiffs[testLogSha] = "42 tests passed\n"
        let coordinator = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: MockNetworkPathObserver(initialState: .satisfiedWifi)
        )
        _ = await coordinator.connectAndSync(reason: "u4-offscreen-test")

        let auth = MockLocalAuthenticator()
        // Intentionally NOT embedded in UINavigationController and NOT mounted in any UIWindow!
        let offscreenSheet = ApprovalSheetViewController(
            syncCoordinator: coordinator,
            approvals: [u4Approval],
            authenticator: auth
        )
        offscreenSheet.loadViewIfNeeded()
        XCTAssertNil(offscreenSheet.navigationController)
        XCTAssertNil(offscreenSheet.view.window)

        let diffRes = await offscreenSheet.inspectFullDiff()
        if case .failed = diffRes { /* expected */ } else {
            XCTFail("Offscreen inspectFullDiff MUST NOT credit U4 inspection, got \(diffRes)")
        }
        let logRes = await offscreenSheet.inspectFullTestLog()
        if case .failed = logRes { /* expected */ } else {
            XCTFail("Offscreen inspectFullTestLog MUST NOT credit U4 inspection, got \(logRes)")
        }

        XCTAssertFalse(offscreenSheet.hasInspectedFullDiff(for: u4Approval))
        XCTAssertFalse(offscreenSheet.hasInspectedFullTestLog(for: u4Approval))
        XCTAssertFalse(offscreenSheet.isApproveButtonEnabled)
        XCTAssertEqual(transport.diffFetchCount, 0)

        let decideRes = await offscreenSheet.performDecision(.approve)
        if case .failure = decideRes { /* expected */ } else {
            XCTFail("Offscreen sheet MUST NOT approve without visible on-screen inspection")
        }
        XCTAssertEqual(auth.promptCount, 0)
        XCTAssertEqual(transport.decideCallCount, 0)
    }

    // MARK: - 46. Astra Round-2 P1 #7: Failed resumeFromQuiesce Retains Pending Quiesced State & Retries on Next Foreground/Active

    @MainActor
    func testFailedResumeFromQuiesceRetainsQuiescedStateAndRetriesOnNextForegroundActive() async throws {
        let baseDir = makeIsolatedBaseDir()
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let keychain = makeIsolatedKeychainStore()
        defer { try? keychain.delete() }
        let id = sampleIdentity(workspace: "w1", homeCertFp: "sha256:home-p1-7-retry", deviceId: "dev-p1-7-retry")
        try keychain.save(id)
        let owner = ReplicaOwner(identity: id)

        let service = ReplicaService(baseDirectoryURL: baseDir)
        _ = try await service.openForOwner(owner)
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        try await service.saveOfflineGrant(expiresAtMs: nowMs + ReplicaService.defaultOfflineGrantTtlMs, policyGeneration: 5)
        _ = try await service.saveDraft(session: "main", text: "draft before retryable resume")

        let transport = MockSyncTransport()
        let coord = SyncCoordinator(
            replicaService: service,
            identityStore: keychain,
            pairingProvider: MockPairingProvider(),
            transport: transport,
            networkObserver: MockNetworkPathObserver(initialState: .satisfiedWifi)
        )
        let startup = await coord.prepareProductionStartup(nowMs: nowMs)
        if case .authorized = startup { /* expected */ } else {
            XCTFail("Expected .authorized startup, got \(startup)")
        }
        _ = await coord.connectAndSync(reason: "p1-7-retry-initial")

        // 1. Background quiesce
        _ = await coord.quiesceForBackground(deadlineMs: 2_000)
        XCTAssertTrue(coord.isQuiesced)
        XCTAssertTrue(service.isQuiesced)

        // 2. Simulate held drain guard causing first foreground resumeFromQuiesce() to fail!
        transport.failResumeFromQuiesceError = .invalid(
            message: "cannot resume from quiesce while drain/locks are still active"
        )
        await coord.handleSceneWillEnterForeground()

        // Coordinator & replica MUST stay quiesced (NEVER clear quiesced state on failure!).
        XCTAssertTrue(coord.isQuiesced, "Failed resumeFromQuiesce MUST retain isQuiesced=true for retry")
        XCTAssertTrue(service.isQuiesced, "Replica must remain quiesced while guard is held")
        XCTAssertEqual(coord.resumeFromQuiesceCount, 0)
        XCTAssertEqual(transport.resumeFromQuiesceCount, 1)
        XCTAssertNotNil(coord.lastResumeFromQuiesceError)

        // 2b. Astra Round-3 P1 #4: An extra background callback while still quiesced (when `isConnectedToTransport == false`)
        //     MUST preserve `quiescedViaTransport = true` so the next foreground/active STILL retries transport resume!
        coord.handleSceneDidEnterBackground()
        await coord.waitForPendingLifecycleTransitions()
        XCTAssertTrue(coord.isQuiesced)
        XCTAssertEqual(transport.quiesceCount, 2, "Repeated background while quiescedViaTransport=true must continue routing through transport")

        // 3. Release drain guard -> next foreground/active callback cleanly retries transport.resumeFromQuiesce() & re-verifies!
        transport.failResumeFromQuiesceError = nil
        coord.handleSceneDidBecomeActive()
        await coord.waitForPendingLifecycleTransitions()

        XCTAssertFalse(coord.isQuiesced, "Retry on next foreground/active must un-quiesce coordinator")
        XCTAssertFalse(service.isQuiesced, "Retry on next foreground/active must reopen Rust replica")
        XCTAssertEqual(coord.resumeFromQuiesceCount, 1)
        XCTAssertEqual(transport.resumeFromQuiesceCount, 2, "Must execute TWO transport resume attempts across failed fg + extra bg + retry active")
        XCTAssertNil(coord.lastResumeFromQuiesceError)
        XCTAssertFalse(coord.isOfflineGrantLocked)

        // Verify replica is live and writable again after retry!
        let draft = try await service.fetchDraftWithVersion(session: "main")
        XCTAssertEqual(draft.text, "draft before retryable resume")
        _ = try await service.saveDraft(session: "main", text: "draft saved after resume retry")
        let updated = try await service.fetchDraftWithVersion(session: "main")
        XCTAssertEqual(updated.text, "draft saved after resume retry")
    }

    private func seedCommittedSessionPolicyInTestSQLite(
        dbURL: URL,
        session: String,
        appliedGen: UInt64,
        completedGen: UInt64,
        locked: Bool
    ) throws {
        var db: OpaquePointer?
        guard sqlite3_open(dbURL.path, &db) == SQLITE_OK, let db else {
            throw NSError(domain: "WovraTestSQLite", code: 10)
        }
        defer { sqlite3_close(db) }
        sqlite3_busy_timeout(db, 5000)
        let sql = """
        INSERT OR REPLACE INTO session_policy_state
        (session, applied_gen, completed_gen, pending_wipe_before_gen, locked)
        VALUES (?, ?, ?, 0, ?);
        """
        var stmt: OpaquePointer?
        let rc = sqlite3_prepare_v2(db, sql, -1, &stmt, nil)
        guard rc == SQLITE_OK, let stmt else {
            let msg = String(cString: sqlite3_errmsg(db))
            throw NSError(domain: "WovraTestSQLite", code: 11, userInfo: [NSLocalizedDescriptionKey: "rc=\(rc) msg=\(msg)"])
        }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_text(stmt, 1, (session as NSString).utf8String, -1, nil)
        sqlite3_bind_int64(stmt, 2, Int64(appliedGen))
        sqlite3_bind_int64(stmt, 3, Int64(completedGen))
        sqlite3_bind_int64(stmt, 4, locked ? 1 : 0)
        let stepRc = sqlite3_step(stmt)
        guard stepRc == SQLITE_DONE else {
            let msg = String(cString: sqlite3_errmsg(db))
            throw NSError(domain: "WovraTestSQLite", code: 12, userInfo: [NSLocalizedDescriptionKey: "stepRc=\(stepRc) msg=\(msg)"])
        }
    }

    /// Test-only helper mirroring `wovra-net/src/client.rs`'s atomic `apply_session_policy` unlock
    /// (`feed.locked = 0` + `session_policy_state.locked = 0`) when `MockSyncTransport` simulates
    /// authoritative Home re-grant of a previously revoked session.
    private func unlockSessionFeedInTestSQLite(dbURL: URL, session: String) throws {
        var db: OpaquePointer?
        guard sqlite3_open(dbURL.path, &db) == SQLITE_OK, let db else {
            throw NSError(domain: "WovraTestSQLite", code: 1)
        }
        defer { sqlite3_close(db) }
        sqlite3_busy_timeout(db, 5000)
        let sql = "UPDATE feed SET locked = 0 WHERE name = ?;"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw NSError(domain: "WovraTestSQLite", code: 2)
        }
        defer { sqlite3_finalize(stmt) }
        let feedName = "session:\(session)"
        sqlite3_bind_text(stmt, 1, (feedName as NSString).utf8String, -1, nil)
        guard sqlite3_step(stmt) == SQLITE_DONE else {
            throw NSError(domain: "WovraTestSQLite", code: 3)
        }

        // Also clear R6 `session_policy_state.locked` & `pending_wipe_before_gen` when present.
        let policySql = "UPDATE session_policy_state SET locked = 0, pending_wipe_before_gen = 0 WHERE session = ?;"
        var policyStmt: OpaquePointer?
        if sqlite3_prepare_v2(db, policySql, -1, &policyStmt, nil) == SQLITE_OK, let policyStmt {
            defer { sqlite3_finalize(policyStmt) }
            sqlite3_bind_text(policyStmt, 1, (session as NSString).utf8String, -1, nil)
            _ = sqlite3_step(policyStmt)
        }
    }
}

/// Calls the functions of the Rust core that read what the desktop writes about devices and pairing.
final class WovraDiscoveryFfiTests: XCTestCase {
    private let nowMs: UInt64 = 1_000
    private let expiresAtMs: UInt64 = 121_000
    private let certFp = String(repeating: "ab12", count: 16)
    private let inviteToken = "one-time-invite"

    private func key(_ byte: UInt8) -> Data { Data(repeating: byte, count: 32) }

    private func base64url(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// The relay knows a Home by the digest of its key.
    private func route(_ key: Data) -> String {
        SHA256.hash(data: key).map { String(format: "%02x", $0) }.joined()
    }

    private func json(_ object: [String: Any]) throws -> String {
        try XCTUnwrap(String(data: JSONSerialization.data(withJSONObject: object), encoding: .utf8))
    }

    private func home(_ changes: [String: Any] = [:]) -> [String: Any] {
        [
            "device_id": "mac-1",
            "display_name": "工作室 Mac",
            "platform": "macos",
            "role": "embedded_home",
            "online": true,
            "last_seen_ms": 1_700_000_000_000 as UInt64,
            "lan_addrs": ["192.168.1.4:7443", "[fd00::1]:7443"],
            "relay_ticket_id": "ticket-1",
            "ed25519_pubkey": base64url(key(7)),
            "revoked": false,
        ].merging(changes) { $1 }
    }

    private func phone() -> [String: Any] {
        ["device_id": "phone-1", "display_name": "iPhone", "platform": "ios", "role": "ios_companion"]
    }

    private func qr(relay: Bool = true, _ changes: [String: Any] = [:]) -> [String: Any] {
        var endpoints: [String: Any] = ["pairing_addr": "192.168.1.4:7444", "sync_addr": "192.168.1.4:7443"]
        var qr: [String: Any] = [
            "v": 2,
            "workspace_id": "w1",
            "home_cert_fp": certFp,
            "invite_token": inviteToken,
            "expires_at_ms": expiresAtMs,
        ]
        if relay {
            endpoints["relay"] = ["relay_url": "wss://relay.example", "home_route_id": route(key(7))]
            qr["pairing_route_ticket"] = "one-time-route"
        }
        qr["endpoints"] = endpoints
        return qr.merging(changes) { $1 }
    }

    private func offer(_ changes: [String: Any] = [:]) throws -> String {
        let offer: [String: Any] = [
            "v": 1, "kind": "wovra.pairing_offer", "account_id": "acc-1", "home": home(), "qr": qr(),
        ]
        return try json(offer.merging(changes) { $1 })
    }

    private func directory(_ devices: [[String: Any]], v: Int = 1) throws -> String {
        try json(["v": v, "devices": devices])
    }

    /// Refused by the core, without repeating the one-time tickets.
    private func assertRefused<T>(
        _ what: String, file: StaticString = #filePath, line: UInt = #line, _ call: () throws -> T
    ) {
        XCTAssertThrowsError(try call(), what, file: file, line: line) { error in
            XCTAssertTrue(error is FfiError, "\(what): \(error)", file: file, line: line)
            let text = "\(error) \(error.localizedDescription)"
            XCTAssertFalse(text.contains(inviteToken), what, file: file, line: line)
            XCTAssertFalse(text.contains("one-time-route"), what, file: file, line: line)
        }
    }

    func testPairingOfferIsReadCompletely() throws {
        let read = try ffiParsePairingOffer(payload: "  \(offer())\n", nowMs: nowMs)
        XCTAssertEqual(read.workspace, "w1")
        XCTAssertEqual(read.accountId, "acc-1")
        XCTAssertEqual(read.homeCertFp, certFp)
        XCTAssertEqual(read.securityCode, "AB12-AB12-AB12-AB12-AB12")
        XCTAssertEqual(read.pairingAddr, "192.168.1.4:7444")
        XCTAssertEqual(read.syncAddr, "192.168.1.4:7443")
        XCTAssertEqual(read.relayUrl, "wss://relay.example")
        XCTAssertEqual(read.expiresAtMs, expiresAtMs)
        let shown = try XCTUnwrap(read.home)
        XCTAssertEqual(shown.deviceId, "mac-1")
        XCTAssertEqual(shown.displayName, "工作室 Mac")
        XCTAssertTrue(shown.isHome)

        // What is handed on to the pairing is the QR itself, with its tickets.
        let handedOn = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(read.qrPayload.utf8)) as? NSDictionary
        )
        XCTAssertEqual(handedOn, qr() as NSDictionary)
    }

    func testPlainQrWithoutRelayIsReadToo() throws {
        let read = try ffiParsePairingOffer(payload: json(qr(relay: false)), nowMs: nowMs)
        XCTAssertNil(read.home)
        XCTAssertNil(read.accountId)
        XCTAssertNil(read.relayUrl)
        XCTAssertEqual(read.syncAddr, "192.168.1.4:7443")
        XCTAssertEqual(read.homeCertFp, certFp)
    }

    func testPairingOfferIsRefusedOnceExpired() throws {
        let text = try offer()
        XCTAssertNoThrow(try ffiParsePairingOffer(payload: text, nowMs: expiresAtMs - 1))
        assertRefused("expired") { try ffiParsePairingOffer(payload: text, nowMs: expiresAtMs) }
    }

    func testMalformedPairingOffersAreRefused() throws {
        let good = try offer()
        let bad: [(String, String)] = [
            ("empty", ""),
            ("no JSON", "https://example.com"),
            ("cut off", String(good.dropLast(2))),
            ("another kind", try offer(["kind": "something.else"])),
            ("another version", try offer(["v": 2])),
            ("no QR", try offer(["qr": NSNull()])),
            ("ticket of another type", try offer(["qr": qr(["invite_token": [inviteToken]])])),
            ("bad fingerprint", try offer(["qr": qr(["home_cert_fp": "ab12"])])),
            ("offered by a phone", try offer(["home": home(["role": "ios_companion"])])),
            ("route of another Home", try offer(["home": home(["ed25519_pubkey": base64url(key(8))])])),
            ("relay without its ticket", try offer(["qr": qr(["pairing_route_ticket": NSNull()])])),
        ]
        for (what, text) in bad {
            assertRefused(what) { try ffiParsePairingOffer(payload: text, nowMs: nowMs) }
        }
    }

    func testDeviceDirectoryIsReadCompletely() throws {
        let listed = try ffiParseDeviceDirectory(payload: directory([
            home(), phone(), home(["device_id": "old", "role": "standalone_home", "platform": "beos", "revoked": true]),
        ]))
        XCTAssertEqual(listed.map(\.deviceId), ["mac-1", "phone-1", "old"])
        XCTAssertEqual(listed[0], FfiDiscoveredDevice(
            deviceId: "mac-1", displayName: "工作室 Mac", platform: "macos", role: "embedded_home",
            isHome: true, online: true, lastSeenMs: 1_700_000_000_000,
            lanAddrs: ["192.168.1.4:7443", "[fd00::1]:7443"], relayTicketId: "ticket-1",
            ed25519Pubkey: base64url(key(7)), revoked: false
        ))
        // What a device does not say is not made up.
        XCTAssertEqual(listed[1], FfiDiscoveredDevice(
            deviceId: "phone-1", displayName: "iPhone", platform: "ios", role: "ios_companion",
            isHome: false, online: false, lastSeenMs: nil, lanAddrs: [], relayTicketId: nil,
            ed25519Pubkey: nil, revoked: false
        ))
        XCTAssertEqual([listed[2].role, listed[2].platform], ["standalone_home", "unknown"])
        XCTAssertTrue(listed[2].isHome && listed[2].revoked)
        XCTAssertEqual(try ffiParseDeviceDirectory(payload: directory([])), [])
    }

    func testInvalidDeviceDirectoriesAreRefused() throws {
        let bad: [(String, String)] = [
            ("empty", ""),
            ("no JSON", "<html>"),
            ("no devices", #"{"v":1}"#),
            ("another version", try directory([], v: 2)),
            ("no name", try directory([home(["display_name": " "])])),
            ("control character", try directory([home(["display_name": "a\u{1b}[2J"])])),
            ("bad id", try directory([home(["device_id": "../mac"])])),
            ("bad address", try directory([home(["lan_addrs": ["http://evil/"]])])),
            ("short key", try directory([home(["ed25519_pubkey": "AAAA"])])),
            ("unknown role", try directory([home(["role": "admin"])])),
            ("too many", try directory(Array(repeating: phone(), count: 257))),
        ]
        for (what, text) in bad {
            assertRefused(what) { try ffiParseDeviceDirectory(payload: text) }
        }
    }

    func testOfferingHomeIsFoundInTheDirectoryOfItsAccount() throws {
        func find(_ devices: [[String: Any]], as account: String = "acc-1", _ text: String? = nil) throws
            -> FfiDiscoveredDevice?
        {
            try ffiFindOfferingHome(
                offerPayload: text ?? offer(), directoryPayload: directory(devices), accountId: account, nowMs: nowMs
            )
        }
        let other = home(["device_id": "mac-2", "ed25519_pubkey": base64url(key(8))])

        // The directory decides what is shown, the key which Home it is.
        let listed = home(["display_name": "Renamed", "online": true])
        let found = try XCTUnwrap(find([phone(), other, listed]))
        XCTAssertEqual(found.deviceId, "mac-1")
        XCTAssertEqual(found.displayName, "Renamed")
        XCTAssertTrue(found.online && found.isHome && !found.revoked)

        XCTAssertNil(try find([listed], as: "acc-2"), "another account")
        XCTAssertNil(try find([home(["revoked": true])]), "revoked")
        XCTAssertEqual(try find([home(["revoked": true]), listed])?.displayName, "Renamed", "paired again")
        XCTAssertNil(try find([other]), "another key")
        XCTAssertNil(try find([home(["ed25519_pubkey": NSNull()])]), "the same name proves nothing")
        XCTAssertNil(try find([home(["role": "paired_remote"])]), "no Home any more")
        XCTAssertNil(try find([]))
        XCTAssertNil(try find([listed], json(qr())), "a plain QR does not say whose it is")

        let text = try offer()
        let devices = try directory([listed])
        assertRefused("expired offer") {
            try ffiFindOfferingHome(
                offerPayload: text, directoryPayload: devices, accountId: "acc-1", nowMs: expiresAtMs
            )
        }
        assertRefused("invalid directory") {
            try ffiFindOfferingHome(offerPayload: text, directoryPayload: "{}", accountId: "acc-1", nowMs: nowMs)
        }
    }
}
