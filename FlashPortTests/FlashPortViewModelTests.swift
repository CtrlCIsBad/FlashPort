import XCTest
@testable import FlashPort

@MainActor
final class FlashPortViewModelTests: XCTestCase {
    private final class ValidationProbe: @unchecked Sendable {
        private let lock = NSLock()
        private var activeCalls = 0
        private var maximumConcurrentCalls = 0
        private var observedOffMainThread = false

        func beginCall() {
            lock.lock()
            activeCalls += 1
            maximumConcurrentCalls = max(maximumConcurrentCalls, activeCalls)
            observedOffMainThread = observedOffMainThread || !Thread.isMainThread
            lock.unlock()
        }

        func endCall() {
            lock.lock()
            activeCalls -= 1
            lock.unlock()
        }

        var maxConcurrentCalls: Int {
            lock.lock()
            defer { lock.unlock() }
            return maximumConcurrentCalls
        }

        var ranOffMainThread: Bool {
            lock.lock()
            defer { lock.unlock() }
            return observedOffMainThread
        }
    }

    private final class StubISOInspector: ISOInspecting, @unchecked Sendable {
        var onValidate: ((URL) throws -> ISOSelectedFileMetadata)?
        var onInspect: ((ISOSelectedFileMetadata, InspectionCancellationToken, @escaping @Sendable (ISOInspectionStage) -> Void) -> ISOInspectionReport)?

        func validateSelectedISO(at url: URL) throws -> ISOSelectedFileMetadata {
            if let onValidate {
                return try onValidate(url)
            }
            return ISOSelectedFileMetadata(
                url: url,
                filename: url.lastPathComponent,
                exactByteCount: 40_960,
                providerLabel: nil,
                cloudClassification: .local,
                requiresDownload: false
            )
        }

        func inspectISO(
            metadata: ISOSelectedFileMetadata,
            cancellation: InspectionCancellationToken,
            onStageChange: @escaping @Sendable (ISOInspectionStage) -> Void
        ) -> ISOInspectionReport {
            if let onInspect {
                return onInspect(metadata, cancellation, onStageChange)
            }
            return ISOInspectionReport(
                filename: metadata.filename,
                providerLabel: metadata.providerLabel,
                expectedByteCount: metadata.exactByteCount,
                bytesRead: metadata.exactByteCount ?? 0,
                sha256Hex: String(repeating: "a", count: 64),
                structuralReport: nil,
                outcome: .completed,
                errorDescription: nil,
                warnings: []
            )
        }
    }

    func testValidationRunsOffMainThreadAndStaleSelectionDoesNotOverwriteNewerSelection() async throws {
        let stub = StubISOInspector()
        let firstValidationStarted = expectation(description: "First validation started")
        let allowFirstValidationToFinish = DispatchSemaphore(value: 0)
        let secondInspectionFinished = expectation(description: "Second inspection finished")
        let validationProbe = ValidationProbe()

        stub.onValidate = { url in
            validationProbe.beginCall()
            defer { validationProbe.endCall() }
            if url.lastPathComponent == "first.iso" {
                firstValidationStarted.fulfill()
                allowFirstValidationToFinish.wait()
            }
            return ISOSelectedFileMetadata(
                url: url,
                filename: url.lastPathComponent,
                exactByteCount: 40_960,
                providerLabel: nil,
                cloudClassification: .local,
                requiresDownload: false
            )
        }

        stub.onInspect = { metadata, _, _ in
            if metadata.filename == "second.iso" {
                secondInspectionFinished.fulfill()
            }
            return ISOInspectionReport(
                filename: metadata.filename,
                providerLabel: nil,
                expectedByteCount: 40_960,
                bytesRead: 40_960,
                sha256Hex: metadata.filename == "second.iso" ? String(repeating: "2", count: 64) : String(repeating: "1", count: 64),
                structuralReport: nil,
                outcome: .completed,
                errorDescription: nil,
                warnings: []
            )
        }

        let viewModel = FlashPortViewModel(isoInspector: stub)
        viewModel.handlePickedISO(URL(fileURLWithPath: "/tmp/first.iso"))
        await fulfillment(of: [firstValidationStarted], timeout: 2.0)

        // User picks a newer ISO before first validation completes
        let secondURL = URL(fileURLWithPath: "/tmp/second.iso")
        viewModel.handlePickedISO(secondURL)
        XCTAssertEqual(viewModel.isoStage, .validatingSelection)
        try await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertEqual(validationProbe.maxConcurrentCalls, 1)

        // A synchronous provider lookup cannot be interrupted. The new validation
        // waits for its completion, then runs serially on the validation actor.
        allowFirstValidationToFinish.signal()
        await fulfillment(of: [secondInspectionFinished], timeout: 2.0)

        // Allow main actor tasks to settle
        try await Task.sleep(nanoseconds: 100_000_000)

        XCTAssertTrue(validationProbe.ranOffMainThread)
        XCTAssertEqual(validationProbe.maxConcurrentCalls, 1)
        XCTAssertEqual(viewModel.selectedISOMetadata?.filename, "second.iso")
        XCTAssertEqual(viewModel.selectedISOMetadata?.url, secondURL)
        XCTAssertEqual(viewModel.isoReport?.filename, "second.iso")
        XCTAssertEqual(viewModel.isoStage, .complete)
    }

    func testCancelDuringInspectionImmediatelyTransitionsToCancelledWithNoDigest() async throws {
        let stub = StubISOInspector()
        let inspectionStarted = expectation(description: "Inspection started")
        let allowInspectionToExit = DispatchSemaphore(value: 0)

        stub.onInspect = { metadata, token, onStageChange in
            onStageChange(.inspecting(bytesRead: 1024, totalBytes: 40_960))
            inspectionStarted.fulfill()
            allowInspectionToExit.wait()
            return ISOInspectionReport(
                filename: metadata.filename,
                providerLabel: nil,
                expectedByteCount: 40_960,
                bytesRead: token.isCancelled ? 1024 : 40_960,
                sha256Hex: token.isCancelled ? nil : String(repeating: "f", count: 64),
                structuralReport: nil,
                outcome: token.isCancelled ? .cancelled : .completed,
                errorDescription: token.isCancelled ? FlashPortError.inspectionCancelled.localizedDescription : nil,
                warnings: []
            )
        }

        let viewModel = FlashPortViewModel(isoInspector: stub)
        viewModel.handlePickedISO(URL(fileURLWithPath: "/tmp/cancel.iso"))
        await fulfillment(of: [inspectionStarted], timeout: 2.0)

        viewModel.cancelISOInspection()
        XCTAssertEqual(viewModel.isoStage, .cancelled)
        XCTAssertNil(viewModel.isoReport?.sha256Hex)

        allowInspectionToExit.signal()
        try await Task.sleep(nanoseconds: 100_000_000)

        XCTAssertEqual(viewModel.isoStage, .cancelled)
        XCTAssertNil(viewModel.isoReport?.sha256Hex)
    }
}
