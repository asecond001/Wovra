import XCTest
import UIKit
@testable import Wovra

final class WovraTests: XCTestCase {
    private func makeIsolatedDBURL() -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("wovra-test-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("replica.db")
    }

    func test100kReplicaOpenPagingExplicitGapAndScrub() async throws {
        let url = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }

        let service = ReplicaService(databaseURL: url)
        let stats = try await service.openAndPrepare(resetFromBundle: true)
        XCTAssertEqual(stats.maxOrd, 100_000)
        XCTAssertEqual(stats.presentBlocks, 99_970)
        XCTAssertEqual(stats.gapCount, 1)

        // Tail 60 blocks
        let tail = try await service.fetchPage(before: nil, limit: 60, isInitial: true)
        XCTAssertEqual(tail.page.blocks.count, 60)
        XCTAssertEqual(tail.page.blocks.last?.ord, 100_000)
        XCTAssertEqual(tail.page.blocks.first?.ord, 99_941)
        XCTAssertTrue(tail.page.hasMore)

        // Page 2 up: 99881..=99940
        let p2 = try await service.fetchPage(before: tail.page.blocks.first?.ord, limit: 60)
        XCTAssertEqual(p2.page.blocks.count, 60)
        XCTAssertEqual(p2.page.blocks.first?.ord, 99_881)

        // Page 3 up crosses the explicit gap [99851..=99880]
        let p3 = try await service.fetchPage(before: p2.page.blocks.first?.ord, limit: 60)
        XCTAssertEqual(p3.page.blocks.count, 60)
        XCTAssertEqual(p3.page.blocks.last?.ord, 99_850)
        XCTAssertTrue(
            p3.page.gaps.contains(FfiOrdRange(start: 99_851, end: 99_880)),
            "explicit gap 99851..=99880 must be reported, got \(p3.page.gaps)"
        )

        // Draft + Send + FollowUp + Cancel durability
        _ = try await service.saveDraft(text: "offline draft")
        let aux0 = try await service.fetchBubblesAndDraft()
        XCTAssertEqual(aux0.draft, "offline draft")

        let sent = try await service.send(task: "t-ios-1", text: "build test", commandId: "cmd-ios-1")
        XCTAssertEqual(sent.bubble.state, .saved)
        let fu = try await service.followUp(task: "t-ios-1", text: "only api", commandId: "cmd-ios-2")
        XCTAssertEqual(fu.bubble.dependsOn, "cmd-ios-1")

        let aux1 = try await service.fetchBubblesAndDraft()
        XCTAssertNil(aux1.draft)
        XCTAssertEqual(aux1.bubbles.count, 2)

        let cancelled = try await service.cancel(submitCommandId: "cmd-ios-1", cancelCommandId: "cancel-ios-1")
        XCTAssertEqual(cancelled.outcome, .withdrawn)
        let aux2 = try await service.fetchBubblesAndDraft()
        XCTAssertTrue(aux2.bubbles.isEmpty)

        // Scrub + FileProtection verification
        let scrubRes = try await service.scrub()
        XCTAssertTrue(scrubRes.ok)
        XCTAssertEqual(scrubRes.walAfter, 0)
        XCTAssertTrue(scrubRes.protection.contains("Protected"))

        print(
            String(
                format: "WOVRA_IOS_BENCH db_open=%.2fms tail60_ffi=%.2fms p2_ffi=%.2fms p3_ffi=%.2fms send_full=%.2fms scrub=%.2fms",
                MetricsTracker.shared.dbOpenMs,
                tail.ffiMs,
                p2.ffiMs,
                p3.ffiMs,
                sent.commitMs,
                scrubRes.ms
            )
        )
    }

    @MainActor
    func testTimelineAnchorPinningUnderPrependOnIPhone18ProMaxDimensions() async throws {
        let url = makeIsolatedDBURL()
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }

        let service = ReplicaService(databaseURL: url)
        let vc = TimelineViewController(service: service)
        // iPhone 18 Pro Max logical viewport dimensions (440 x 956 pt)
        let window = UIWindow(frame: CGRect(x: 0, y: 0, width: 440, height: 956))
        window.rootViewController = UINavigationController(rootViewController: vc)
        window.makeKeyAndVisible()
        vc.loadViewIfNeeded()

        let exp = expectation(description: "bootstrap")
        vc.bootstrap { exp.fulfill() }
        await fulfillment(of: [exp], timeout: 10.0)

        XCTAssertEqual(vc.blocks.count, 60)

        // Perform 5 consecutive upward pages and assert <= 2.0 pt anchor drift on every page.
        var maxDrift = 0.0
        for _ in 0..<5 {
            let drift = await vc.loadOlderPage()
            XCTAssertNotNil(drift)
            if let drift {
                maxDrift = max(maxDrift, drift)
                XCTAssertLessThanOrEqual(drift, 2.0, "anchor drift \(drift) pt exceeded 2 pt budget")
            }
        }
        XCTAssertTrue(
            vc.items.contains(where: { if case .gap(let r) = $0 { return r.start == 99_851 && r.end == 99_880 }; return false }),
            "explicit gap cell must appear in timeline items"
        )
        print(String(format: "WOVRA_IOS_UI_BENCH loaded_blocks=%d max_anchor_drift=%.4fpt cold_start=%.2fms", vc.blocks.count, maxDrift, MetricsTracker.shared.coldStartToFirstRowMs))
    }

    func testOpenDistinguishesCorruptDatabase() {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("wovra-bad-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let corruptURL = dir.appendingPathComponent("corrupt.db")
        try? Data("not-a-sqlite-file".utf8).write(to: corruptURL)

        XCTAssertThrowsError(try WovraReplicaHandle.open(path: corruptURL.path, workspace: "w1")) { error in
            if case FfiError.Corrupt = error {
                // expected
            } else {
                XCTFail("Expected FfiError.Corrupt, got \(error)")
            }
        }
    }
}
