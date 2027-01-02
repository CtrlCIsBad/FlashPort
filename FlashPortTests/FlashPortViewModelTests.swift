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
        private let lock = NSLock()
        private var inspections = 0
        var inspectionCount: Int { lock.lock(); defer { lock.unlock() }; return inspections }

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
            lock.lock(); inspections += 1; lock.unlock()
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

    private final class ISOStageCallbackBox: @unchecked Sendable {
        private let lock = NSLock()
        private var callback: (@Sendable (ISOInspectionStage) -> Void)?

        func set(_ callback: @escaping @Sendable (ISOInspectionStage) -> Void) {
            lock.lock(); self.callback = callback; lock.unlock()
        }

        func send(_ stage: ISOInspectionStage) {
            lock.lock(); let current = callback; lock.unlock()
            current?(stage)
        }
    }

    private final class DestinationInspectorStub: DestinationVolumeInspecting, @unchecked Sendable {
        typealias Handler = @Sendable (SelectedDestination, InspectionCancellationToken) throws -> DestinationVolumeMetadata
        private let lock = NSLock()
        private var currentHandler: Handler
        private var calls = 0

        init(handler: @escaping Handler) { currentHandler = handler }
        var callCount: Int { lock.lock(); defer { lock.unlock() }; return calls }
        func setHandler(_ handler: @escaping Handler) { lock.lock(); currentHandler = handler; lock.unlock() }

        func inspect(_ destination: SelectedDestination,
                     cancellation: InspectionCancellationToken) throws -> DestinationVolumeMetadata {
            lock.lock()
            calls += 1
            let handler = currentHandler
            lock.unlock()
            return try handler(destination, cancellation)
        }
    }

    private final class CompatibilityPlannerStub: CompatibilityPlanning, @unchecked Sendable {
        typealias Handler = @Sendable (ISOCompatibilitySourceAnalysis, DestinationVolumeMetadata,
                                        InspectionCancellationToken) -> CompatibilityPlanPair
        private let handler: Handler
        private let lock = NSLock()
        private var calls = 0
        init(handler: @escaping Handler) { self.handler = handler }
        var callCount: Int { lock.lock(); defer { lock.unlock() }; return calls }
        func calculate(source: ISOCompatibilitySourceAnalysis, destination: DestinationVolumeMetadata,
                       cancellation: InspectionCancellationToken) -> CompatibilityPlanPair {
            lock.lock(); calls += 1; lock.unlock()
            return handler(source, destination, cancellation)
        }
    }

    private final class ExtractionServiceStub: ProductionExtracting, @unchecked Sendable {
        typealias Handler = @Sendable (ISOSelectedFileMetadata, SelectedDestination, String,
            InspectionCancellationToken, (@Sendable (ExtractionProgressSnapshot) -> Void)?) -> ProductionExtractionReport
        private let lock = NSLock()
        private let handler: Handler
        private var calls = 0
        private var ranOffMain = false
        private var digest: String?
        private var cancelCalls = 0
        init(handler: @escaping Handler) { self.handler = handler }
        func extract(source: ISOSelectedFileMetadata, destination: SelectedDestination,
                     expectedInspectionSHA256: String, cancellation: InspectionCancellationToken,
                     onProgress: (@Sendable (ExtractionProgressSnapshot) -> Void)?) -> ProductionExtractionReport {
            lock.lock()
            calls += 1
            ranOffMain = !Thread.isMainThread
            digest = expectedInspectionSHA256
            lock.unlock()
            return handler(source, destination, expectedInspectionSHA256, cancellation, onProgress)
        }
        func cancelActiveOperation() { lock.lock(); cancelCalls += 1; lock.unlock() }
        var callCount: Int { lock.lock(); defer { lock.unlock() }; return calls }
        var didRunOffMain: Bool { lock.lock(); defer { lock.unlock() }; return ranOffMain }
        var lastDigest: String? { lock.lock(); defer { lock.unlock() }; return digest }
        var cancellationCallCount: Int { lock.lock(); defer { lock.unlock() }; return cancelCalls }
    }

    private final class ProgressCallbackBox: @unchecked Sendable {
        private let lock = NSLock()
        private var value: (@Sendable (ExtractionProgressSnapshot) -> Void)?
        func set(_ callback: (@Sendable (ExtractionProgressSnapshot) -> Void)?) { lock.lock(); value = callback; lock.unlock() }
        func send(_ snapshot: ExtractionProgressSnapshot) { lock.lock(); let callback = value; lock.unlock(); callback?(snapshot) }
    }

    private final class LockedCallCounter: @unchecked Sendable {
        private let lock = NSLock()
        private var value = 0
        func next() -> Int { lock.lock(); defer { lock.unlock() }; value += 1; return value }
    }

    private final class ExpectationBox: @unchecked Sendable {
        let value: XCTestExpectation
        init(_ value: XCTestExpectation) { self.value = value }
        func fulfill() { value.fulfill() }
    }

    private struct TestSecurity: SecurityScopedAccessing {
        func startAccessing(_ url: URL) -> Bool { true }
        func stopAccessing(_ url: URL) {}
    }

    private struct TestAccessor: CoordinatedFileAccessing {
        func verifyDirectoryAccessible(_ directoryURL: URL) throws {}
        func fileExists(at fileURL: URL) -> Bool { false }
        func writeNewFile(_ data: Data, to fileURL: URL) throws { XCTFail("Test selection must not write.") }
        func readFile(at fileURL: URL) throws -> Data { XCTFail("Test selection must not read."); return Data() }
        func deleteFile(at fileURL: URL) throws { XCTFail("Test selection must not delete.") }
    }

    private struct RejectingDestinationAccessor: CoordinatedFileAccessing {
        func verifyDirectoryAccessible(_ directoryURL: URL) throws {
            throw NSError(domain: "DestinationValidation", code: 13,
                          userInfo: [NSLocalizedDescriptionKey: "injected destination validation failure"])
        }
        func fileExists(at fileURL: URL) -> Bool { false }
        func writeNewFile(_ data: Data, to fileURL: URL) throws { throw NSError(domain: "unused", code: 1) }
        func readFile(at fileURL: URL) throws -> Data { throw NSError(domain: "unused", code: 1) }
        func deleteFile(at fileURL: URL) throws { throw NSError(domain: "unused", code: 1) }
    }

    nonisolated private static func destinationMetadata(label: String? = "TEST") -> DestinationVolumeMetadata {
        DestinationVolumeMetadata(filesystemType: "FAT32", availableCapacity: 100_000,
            isReadOnly: false, isInternal: false, isRemovable: true, isLocal: true,
            isVolumeRoot: true, supportsCaseSensitiveNames: true,
            providerStatus: .notConfirmedUbiquitous, verifiedBootVisibleLabel: label)
    }

    nonisolated private static func sourceAnalysis(boot: BootConfigurationAnalysis? = nil,
                                os: OSIdentificationResult? = nil,
                                candidates: [EFIBootCandidate]? = nil) -> ISOCompatibilitySourceAnalysis {
        let efiPath = "EFI/BOOT/BOOTX64.EFI"
        let pe = EFIPEValidation(isValidPE: true, status: .success, imageKind: .application,
            architecture: .x64, machine: 0x8664, subsystem: 10, optionalHeaderMagic: 0x20b,
            message: "PE structure validated")
        let candidate = EFIBootCandidate(path: efiPath, isRemovableMediaPath: true, elToritoEntry: nil,
            peValidation: pe, filenameArchitecture: .x64, architectureMismatch: false,
            isAmbiguousPathMatch: false, evidenceKind: .removableMediaPath,
            failureStatus: nil, failureMessage: nil)
        let emptyBoot = BootConfigurationAnalysis(dependencies: [], issues: [], filesScanned: 1,
            bytesRead: 0, limitsExceeded: [], isPotentialOnly: true, isComplete: true)
        let unknownOS = OSIdentificationResult(family: .unknown, distribution: .unknown, version: nil,
            confidence: .low, supportingEvidence: [], conflictingEvidence: [], isComplete: true, issues: [])
        return ISOCompatibilitySourceAnalysis(
            inventory: CompatibilitySourceInventory(filesystem: .iso9660(view: .rockRidge),
                enumerationStatus: .success,
                entries: [.init(path: efiPath, kind: .regularFile, logicalSize: 1_024)],
                isViewDegraded: false, viewDiagnostics: []),
            isoEnumerationStatus: .success, udfEnumerationStatus: .incomplete,
            diagnostics: [], volumeIdentifier: "SOURCE",
            elTorito: ElToritoAnalysis(entries: [], status: .success, message: nil),
            efiCandidates: candidates ?? [candidate], efiDiscoveryStatus: .success,
            bootConfigurationStatus: .success, osIdentificationStatus: .success,
            bootConfiguration: boot ?? emptyBoot, osIdentification: os ?? unknownOS)
    }

    nonisolated private static func completedReport(_ metadata: ISOSelectedFileMetadata,
                                 source: ISOCompatibilitySourceAnalysis) -> ISOInspectionReport {
        ISOInspectionReport(filename: metadata.filename, providerLabel: metadata.providerLabel,
            expectedByteCount: metadata.exactByteCount, bytesRead: metadata.exactByteCount ?? 0,
            sha256Hex: String(repeating: "a", count: 64), structuralReport: nil,
            outcome: .completed, errorDescription: nil, warnings: [], compatibilitySourceAnalysis: source)
    }

    nonisolated private static func markedPlanPair(_ marker: String) -> CompatibilityPlanPair {
        let finding = CompatibilityFinding(id: marker, kind: .enumeration, disposition: .warning,
            message: marker, path: nil, expression: nil)
        return CompatibilityPlanPair(
            generic: CompatibilityPlan(outcome: .unverified, requiredStorageBytes: nil,
                findings: [finding], requiredActions: [], bootEvidence: [], isComplete: false,
                successfulBootGuaranteed: false, secureBootTrustValidated: false),
            gentoo: GentooCompatibilityPlan(outcome: .unverified, proposals: [], findings: [finding],
                requiredActions: [], isComplete: false, successfulBootGuaranteed: false))
    }

    nonisolated private static func extractionReport(_ outcome: ExtractionTerminalOutcome,
                                  bytes: UInt64 = 0, files: UInt64 = 0,
                                  cleanup: ExtractionCleanupOutcome = .notRequired,
                                  cancelled: Bool = false) -> ProductionExtractionReport {
        let failure: ExtractionFailure? = outcome == .failed || outcome == .incompleteCleanup
            ? ExtractionFailure(code: .destinationWrite, message: "injected extraction result") : nil
        let verification: ExtractionVerificationOutcome = outcome == .succeeded
            ? .passed(ExtractionVerificationEvidence()) : .notStarted
        let result = try! ExtractionResult(outcome: outcome, bytesWritten: bytes, filesCompleted: files,
            verification: verification, cleanup: cleanup, failure: failure,
            cancellationRequested: cancelled)
        return ProductionExtractionReport(operationID: UUID(), outcome: outcome, result: result,
            preflight: nil, message: failure?.message)
    }

    nonisolated private static func makeRunner() -> StorageRoundTripRunner {
        StorageRoundTripRunner(securityAccess: TestSecurity(), fileAccessor: TestAccessor())
    }

    private func waitUntil(_ predicate: @MainActor () -> Bool) async throws {
        for _ in 0..<100 {
            if predicate() { return }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTFail("Timed out waiting for asynchronous view-model state.")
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
        defer { allowInspectionToExit.signal() }
        let progressCallback = ISOStageCallbackBox()

        stub.onInspect = { metadata, token, onStageChange in
            progressCallback.set(onStageChange)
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
        progressCallback.send(.inspecting(bytesRead: 20_000, totalBytes: 40_960))
        try await Task.sleep(nanoseconds: 30_000_000)
        XCTAssertEqual(viewModel.isoStage, .cancelled,
                       "A queued progress callback after cancellation must not restore an inspecting stage.")

        allowInspectionToExit.signal()
        try await Task.sleep(nanoseconds: 100_000_000)

        XCTAssertEqual(viewModel.isoStage, .cancelled)
        XCTAssertNil(viewModel.isoReport?.sha256Hex)
    }

    func testCancelledISOProgressCallbackIsIgnoredDuringRetry() async throws {
        let stub = StubISOInspector()
        let callCounter = LockedCallCounter()
        let retryStarted = expectation(description: "Retry inspection started")
        let allowRetryToExit = DispatchSemaphore(value: 0)
        defer { allowRetryToExit.signal() }
        let progressCallback = ISOStageCallbackBox()
        stub.onInspect = { metadata, token, onStageChange in
            let call = callCounter.next()
            progressCallback.set(onStageChange)
            if call == 2 {
                retryStarted.fulfill()
                allowRetryToExit.wait()
            }
            return ISOInspectionReport(filename: metadata.filename, providerLabel: nil,
                expectedByteCount: metadata.exactByteCount,
                bytesRead: token.isCancelled ? 0 : metadata.exactByteCount ?? 0,
                sha256Hex: token.isCancelled ? nil : String(repeating: "e", count: 64),
                structuralReport: nil, outcome: token.isCancelled ? .cancelled : .completed,
                errorDescription: token.isCancelled ? FlashPortError.inspectionCancelled.localizedDescription : nil,
                warnings: [])
        }
        let viewModel = FlashPortViewModel(isoInspector: stub)
        viewModel.handlePickedISO(URL(fileURLWithPath: "/tmp/retry-progress.iso"))
        try await waitUntil { viewModel.isoStage == .complete && !viewModel.isOperationActive }
        viewModel.retryISOInspection()
        await fulfillment(of: [retryStarted], timeout: 2)

        viewModel.cancelISOInspection()
        progressCallback.send(.inspecting(bytesRead: 30_000, totalBytes: 40_960))
        try await Task.sleep(nanoseconds: 30_000_000)
        XCTAssertEqual(viewModel.isoStage, .cancelled,
                       "Retry progress delivered after cancellation must be ignored.")

        allowRetryToExit.signal()
        try await waitUntil { !viewModel.isOperationActive }
        XCTAssertEqual(viewModel.isoStage, .cancelled)
    }

    func testSourceAnalysisIsAvailableWithoutDestinationAndUnknownOSStaysGeneric() async throws {
        let stub = StubISOInspector()
        stub.onInspect = { metadata, _, _ in
            Self.completedReport(metadata, source: Self.sourceAnalysis())
        }
        let destinationInspector = DestinationInspectorStub { _, _ in Self.destinationMetadata() }
        let viewModel = FlashPortViewModel(runner: Self.makeRunner(), isoInspector: stub,
                                           destinationInspector: destinationInspector)
        viewModel.handlePickedISO(URL(fileURLWithPath: "/tmp/source-only.iso"))
        try await waitUntil { viewModel.isoReport != nil }

        XCTAssertNotNil(viewModel.compatibilitySourceAnalysis)
        XCTAssertEqual(viewModel.compatibilitySourceAnalysis?.osIdentification?.distribution, .unknown)
        XCTAssertNil(viewModel.compatibilityPlan)
        XCTAssertEqual(destinationInspector.callCount, 0)
        XCTAssertEqual(stub.inspectionCount, 1)
    }

    func testDestinationReplacementRecalculatesFromOneSourceInspection() async throws {
        let boot = BootConfigurationAnalysis(dependencies: [.init(sourcePath: "boot/grub/grub.cfg", lineNumber: 4,
            originalExpression: "search -l SOURCE", type: .filesystemLabel, literalValue: "SOURCE", resolution: .literal)],
            issues: [], filesScanned: 1, bytesRead: 32, limitsExceeded: [], isPotentialOnly: true, isComplete: true)
        let source = Self.sourceAnalysis(boot: boot)
        let iso = StubISOInspector()
        iso.onInspect = { metadata, _, _ in Self.completedReport(metadata, source: source) }
        let destinations = DestinationInspectorStub { selected, _ in
            DestinationVolumeMetadata(filesystemType: "FAT32", volumeName: "Reported \(selected.displayName)",
                availableCapacity: 100_000, isReadOnly: false, isInternal: false, isLocal: true,
                isVolumeRoot: true, supportsCaseSensitiveNames: true, providerStatus: .notConfirmedUbiquitous,
                verifiedBootVisibleLabel: selected.displayName.uppercased())
        }
        let viewModel = FlashPortViewModel(runner: Self.makeRunner(), isoInspector: iso, destinationInspector: destinations)
        viewModel.handlePickedISO(URL(fileURLWithPath: "/tmp/recalc.iso"))
        try await waitUntil { viewModel.isoReport != nil }

        viewModel.handlePickedFolder(URL(fileURLWithPath: "/tmp/first", isDirectory: true))
        try await waitUntil { viewModel.destinationMetadata?.verifiedBootVisibleLabel == "FIRST" && viewModel.compatibilityPlan != nil }
        XCTAssertTrue(viewModel.compatibilityPlan?.findings.contains { $0.message.contains("FIRST") } == true)
        XCTAssertEqual(iso.inspectionCount, 1)

        viewModel.handlePickedFolder(URL(fileURLWithPath: "/tmp/second", isDirectory: true))
        try await waitUntil { viewModel.destinationMetadata?.verifiedBootVisibleLabel == "SECOND" && viewModel.compatibilityPlan != nil && !viewModel.compatibilityPlanning }
        XCTAssertTrue(viewModel.compatibilityPlan?.findings.contains { $0.message.contains("SECOND") } == true)
        XCTAssertEqual(destinations.callCount, 2)
        XCTAssertEqual(iso.inspectionCount, 1, "Destination changes must not reopen or rehash the source ISO.")
    }

    func testGentooProposalsKeepGenericRequiredActionsVisible() async throws {
        let sourceLabel = "Gentoo-amd64-20261206"
        let boot = BootConfigurationAnalysis(dependencies: [
            .init(sourcePath: "boot/grub/grub.cfg", lineNumber: 7,
                  originalExpression: "search --no-floppy --set=root -l \"\(sourceLabel)\"",
                  type: .filesystemLabel, literalValue: sourceLabel, resolution: .literal),
            .init(sourcePath: "boot/grub/grub.cfg", lineNumber: 12,
                  originalExpression: "linux /boot/gentoo root=live:CDLABEL=\(sourceLabel) rd.live.ram=1 speakup",
                  type: .liveMediaLabel, literalValue: sourceLabel, resolution: .literal)
        ], issues: [], filesScanned: 1, bytesRead: 256, limitsExceeded: [],
           isPotentialOnly: true, isComplete: true)
        let gentoo = OSIdentificationResult(family: .linux, distribution: .gentoo, version: nil,
            confidence: .high,
            supportingEvidence: [.init(source: ".disk/info", description: "Gentoo"),
                                 .init(source: "boot/grub/grub.cfg", description: "Gentoo boot entries")],
            conflictingEvidence: [], isComplete: true, issues: [])
        let source = Self.sourceAnalysis(boot: boot, os: gentoo)
        let iso = StubISOInspector()
        iso.onInspect = { metadata, _, _ in Self.completedReport(metadata, source: source) }
        let destinationInspector = DestinationInspectorStub { _, _ in Self.destinationMetadata(label: "TEST") }
        let viewModel = FlashPortViewModel(runner: Self.makeRunner(), isoInspector: iso,
                                           destinationInspector: destinationInspector)
        viewModel.handlePickedISO(URL(fileURLWithPath: "/tmp/gentoo.iso"))
        try await waitUntil { viewModel.isoReport != nil }
        viewModel.handlePickedFolder(URL(fileURLWithPath: "/tmp/gentoo-target", isDirectory: true))
        try await waitUntil { viewModel.gentooCompatibilityPlan?.proposals.count == 2 }

        XCTAssertTrue(viewModel.compatibilityPlan?.requiredActions.contains { $0.kind == .resolveBootDependency } == true)
        XCTAssertEqual(viewModel.gentooCompatibilityPlan?.proposals.map(\.dependencyKind).count, 2)
        XCTAssertFalse(viewModel.gentooCompatibilityPlan?.successfulBootGuaranteed ?? true)
    }

    func testStaleBackgroundPlanningResultCannotOverwriteNewerConfirmedLabelPlan() async throws {
        let slowStarted = expectation(description: "Initial background plan started")
        let slowStartedBox = ExpectationBox(slowStarted)
        let releaseSlow = DispatchSemaphore(value: 0)
        let planner = CompatibilityPlannerStub { _, destination, _ in
            if destination.userConfirmedBootVisibleLabel == nil {
                slowStartedBox.fulfill()
                releaseSlow.wait()
                return Self.markedPlanPair("stale-label-plan")
            }
            return Self.markedPlanPair("new-label-plan")
        }
        let iso = StubISOInspector()
        iso.onInspect = { metadata, _, _ in
            Self.completedReport(metadata, source: Self.sourceAnalysis())
        }
        let destinations = DestinationInspectorStub { _, _ in
            Self.destinationMetadata(label: nil)
        }
        let viewModel = FlashPortViewModel(runner: Self.makeRunner(), isoInspector: iso,
            destinationInspector: destinations, compatibilityPlanner: planner)
        viewModel.handlePickedISO(URL(fileURLWithPath: "/tmp/planning.iso"))
        try await waitUntil { viewModel.isoReport != nil }
        viewModel.handlePickedFolder(URL(fileURLWithPath: "/tmp/planning-destination", isDirectory: true))
        await fulfillment(of: [slowStarted], timeout: 2)
        XCTAssertTrue(viewModel.compatibilityPlanning)

        viewModel.destinationLabelInput = "USER-LABEL"
        viewModel.confirmDestinationLabelInput()
        XCTAssertTrue(viewModel.compatibilityPlanning)
        XCTAssertTrue(viewModel.isCompatibilityWorkerActive,
                      "Replacement planning must wait for the current planner worker to return.")
        XCTAssertEqual(planner.callCount, 1)
        XCTAssertNil(viewModel.compatibilityPlan)
        releaseSlow.signal()
        try await waitUntil { viewModel.compatibilityPlan?.findings.first?.id == "new-label-plan" && !viewModel.compatibilityPlanning }
        try await Task.sleep(nanoseconds: 50_000_000)

        XCTAssertEqual(viewModel.compatibilityPlan?.findings.first?.id, "new-label-plan")
        XCTAssertEqual(planner.callCount, 2)
        XCTAssertFalse(viewModel.compatibilityPlanning)
    }

    func testStaleDestinationMetadataResultCannotReplaceNewerSelection() async throws {
        let firstStarted = expectation(description: "Slow destination inspection started")
        let firstStartedBox = ExpectationBox(firstStarted)
        let releaseFirst = DispatchSemaphore(value: 0)
        let destinationInspector = DestinationInspectorStub { selected, _ in
            if selected.displayName == "slow" {
                firstStartedBox.fulfill()
                releaseFirst.wait()
                return Self.destinationMetadata(label: "SLOW")
            }
            return Self.destinationMetadata(label: "FAST")
        }
        let viewModel = FlashPortViewModel(runner: Self.makeRunner(), destinationInspector: destinationInspector)
        viewModel.handlePickedFolder(URL(fileURLWithPath: "/tmp/slow", isDirectory: true))
        await fulfillment(of: [firstStarted], timeout: 2)
        viewModel.handlePickedFolder(URL(fileURLWithPath: "/tmp/fast", isDirectory: true))
        XCTAssertTrue(viewModel.isOperationActive)
        XCTAssertEqual(destinationInspector.callCount, 1, "The newer metadata read waits for the actual prior worker to return.")
        releaseFirst.signal()
        try await waitUntil { viewModel.destinationMetadata?.verifiedBootVisibleLabel == "FAST" }
        try await Task.sleep(nanoseconds: 50_000_000)

        XCTAssertEqual(viewModel.selectedDestination?.displayName, "fast")
        XCTAssertEqual(viewModel.destinationMetadata?.verifiedBootVisibleLabel, "FAST")
        XCTAssertEqual(destinationInspector.callCount, 2)
    }

    func testDestinationInspectionFailureCanBeRetried() async throws {
        let counter = LockedCallCounter()
        let destinationInspector = DestinationInspectorStub { _, _ in
            let current = counter.next()
            if current == 1 { throw NSError(domain: "DestinationProvider", code: 257) }
            return Self.destinationMetadata(label: "RETRY")
        }
        let viewModel = FlashPortViewModel(runner: Self.makeRunner(), destinationInspector: destinationInspector)
        viewModel.handlePickedFolder(URL(fileURLWithPath: "/tmp/retry", isDirectory: true))
        try await waitUntil { viewModel.destinationMetadataError != nil }
        XCTAssertEqual(viewModel.selectedDestination?.url.path, "/tmp/retry",
                       "A metadata-only failure must preserve the validated destination.")
        XCTAssertNil(viewModel.destinationMetadata)
        XCTAssertNil(viewModel.destinationSelectionError)
        viewModel.retryDestinationMetadataInspection()
        try await waitUntil { viewModel.destinationMetadata?.verifiedBootVisibleLabel == "RETRY" }
        XCTAssertNil(viewModel.destinationMetadataError)
        XCTAssertEqual(destinationInspector.callCount, 2)
    }

    func testDestinationValidationFailureIsSeparateFromMetadataFailure() async throws {
        let destinationInspector = DestinationInspectorStub { _, _ in
            Self.destinationMetadata(label: "SHOULD-NOT-BE-READ")
        }
        let runner = StorageRoundTripRunner(securityAccess: TestSecurity(),
                                            fileAccessor: RejectingDestinationAccessor())
        let viewModel = FlashPortViewModel(runner: runner, destinationInspector: destinationInspector)
        viewModel.handlePickedFolder(URL(fileURLWithPath: "/tmp/rejected", isDirectory: true))
        try await waitUntil { viewModel.destinationSelectionError != nil && !viewModel.isOperationActive }

        XCTAssertNil(viewModel.selectedDestination)
        XCTAssertNil(viewModel.destinationMetadata)
        XCTAssertNil(viewModel.destinationMetadataError)
        XCTAssertTrue(viewModel.destinationSelectionError?.contains("injected destination validation failure") == true)
        XCTAssertEqual(destinationInspector.callCount, 0)
    }

    func testUserConfirmedLabelKeepsUnverifiedProvenanceAndAmbiguousEFIIsActionable() async throws {
        let boot = BootConfigurationAnalysis(dependencies: [.init(sourcePath: "boot/grub/grub.cfg", lineNumber: 1,
            originalExpression: "search -l SOURCE", type: .filesystemLabel, literalValue: "SOURCE", resolution: .literal)],
            issues: [], filesScanned: 1, bytesRead: 20, limitsExceeded: [], isPotentialOnly: true, isComplete: true)
        let ambiguous = EFIBootCandidate(path: "EFI/BOOT/BOOTX64.EFI", isRemovableMediaPath: true, elToritoEntry: nil,
            peValidation: nil, filenameArchitecture: .x64, architectureMismatch: false,
            isAmbiguousPathMatch: true, evidenceKind: .removableMediaPath,
            failureStatus: .unsupported, failureMessage: "Ambiguous path")
        let source = Self.sourceAnalysis(boot: boot, candidates: [ambiguous])
        let iso = StubISOInspector()
        iso.onInspect = { metadata, _, _ in Self.completedReport(metadata, source: source) }
        let destinations = DestinationInspectorStub { _, _ in
            DestinationVolumeMetadata(filesystemType: "FAT32", volumeName: "Display only",
                availableCapacity: 100_000, isReadOnly: false, isInternal: false, isLocal: true,
                isVolumeRoot: true, providerStatus: .notConfirmedUbiquitous)
        }
        let viewModel = FlashPortViewModel(runner: Self.makeRunner(), isoInspector: iso, destinationInspector: destinations)
        viewModel.handlePickedISO(URL(fileURLWithPath: "/tmp/label.iso"))
        try await waitUntil { viewModel.isoReport != nil }
        viewModel.handlePickedFolder(URL(fileURLWithPath: "/tmp/label-destination", isDirectory: true))
        try await waitUntil { viewModel.destinationMetadata != nil && viewModel.compatibilityPlan != nil }
        XCTAssertNil(viewModel.destinationMetadata?.verifiedBootVisibleLabel)
        XCTAssertTrue(viewModel.compatibilityPlan?.findings.contains { $0.id == "efi-path-ambiguous-0" } == true)

        viewModel.destinationLabelInput = "USER-ASSERTED"
        viewModel.confirmDestinationLabelInput()
        try await waitUntil { viewModel.compatibilityPlan?.findings.contains { $0.message.contains("not been independently verified") } == true }
        XCTAssertNil(viewModel.destinationMetadata?.verifiedBootVisibleLabel)
        XCTAssertEqual(viewModel.destinationMetadata?.userConfirmedBootVisibleLabel, "USER-ASSERTED")
        XCTAssertTrue(viewModel.compatibilityPlan?.findings.contains { $0.message.contains("not been independently verified") } == true)
        XCTAssertTrue(viewModel.compatibilityPlan?.requiredActions.contains { $0.kind == .verifyDestinationLabel } == true)
    }

    func testExtractionRequiresFreshConfirmationAndAllPrerequisites() async throws {
        let service = ExtractionServiceStub { _, _, _, _, _ in Self.extractionReport(.succeeded) }
        let empty = FlashPortViewModel(runner: Self.makeRunner(), extractionService: service)
        empty.requestExtractionConfirmation()
        empty.confirmExtraction()
        XCTAssertFalse(empty.isShowingExtractionConfirmation)
        XCTAssertEqual(service.callCount, 0)

        let ready = try await makeExtractionViewModel(service: service)
        ready.confirmExtraction()
        XCTAssertEqual(service.callCount, 0, "Calling confirm without a visible, current confirmation must not start the service.")
        ready.requestExtractionConfirmation()
        XCTAssertTrue(ready.isShowingExtractionConfirmation)
        ready.cancelExtractionConfirmation()
        ready.confirmExtraction()
        XCTAssertEqual(service.callCount, 0)
        ready.requestExtractionConfirmation()
        ready.confirmExtraction()
        try await waitUntil { ready.extractionReport != nil && !ready.isOperationActive }
        XCTAssertEqual(service.callCount, 1)
        XCTAssertEqual(service.lastDigest, String(repeating: "a", count: 64))
        XCTAssertTrue(service.didRunOffMain)
        ready.handlePickedFolder(URL(fileURLWithPath: "/tmp/m3-target-after", isDirectory: true))
        XCTAssertNil(ready.extractionReport)
        XCTAssertNil(ready.extractionProgress)
        XCTAssertEqual(ready.extractionStage, .idle)
    }

    private func makeExtractionViewModel(service: ProductionExtracting) async throws -> FlashPortViewModel {
        let iso = StubISOInspector()
        iso.onInspect = { metadata, _, _ in Self.completedReport(metadata, source: Self.sourceAnalysis()) }
        let planner = CompatibilityPlannerStub { _, _, _ in Self.markedPlanPair("ready-plan") }
        let viewModel = FlashPortViewModel(runner: Self.makeRunner(), isoInspector: iso,
            destinationInspector: DestinationInspectorStub { _, _ in Self.destinationMetadata() },
            compatibilityPlanner: planner, extractionService: service)
        viewModel.handlePickedISO(URL(fileURLWithPath: "/tmp/m3-source.iso"))
        try await waitUntil { viewModel.isoReport != nil && !viewModel.isOperationActive }
        viewModel.handlePickedFolder(URL(fileURLWithPath: "/tmp/m3-target", isDirectory: true))
        try await waitUntil { viewModel.selectedDestination != nil && viewModel.destinationMetadata != nil
            && !viewModel.compatibilityPlanning && !viewModel.isOperationActive }
        return viewModel
    }

    func testConfirmationIsInvalidatedBySourceOrDestinationReselection() async throws {
        let service = ExtractionServiceStub { _, _, _, _, _ in Self.extractionReport(.succeeded) }
        let viewModel = try await makeExtractionViewModel(service: service)
        viewModel.requestExtractionConfirmation()
        XCTAssertTrue(viewModel.isShowingExtractionConfirmation)
        viewModel.handlePickedFolder(URL(fileURLWithPath: "/tmp/new-target", isDirectory: true))
        viewModel.confirmExtraction()
        XCTAssertFalse(viewModel.isShowingExtractionConfirmation)
        try await waitUntil { viewModel.selectedDestination?.url.path == "/tmp/new-target"
            && !viewModel.isOperationActive }
        XCTAssertEqual(service.callCount, 0)

        viewModel.requestExtractionConfirmation()
        viewModel.handlePickedISO(URL(fileURLWithPath: "/tmp/new-source.iso"))
        viewModel.confirmExtraction()
        XCTAssertEqual(service.callCount, 0)
        try await waitUntil { viewModel.isoReport?.filename == "new-source.iso" && !viewModel.isOperationActive }
    }

    func testExtractionCancellationRetainsOperationAdmissionUntilWorkerReturns() async throws {
        let started = expectation(description: "Extraction worker entered")
        let startedBox = ExpectationBox(started)
        let release = DispatchSemaphore(value: 0)
        let service = ExtractionServiceStub { _, _, _, token, _ in
            startedBox.fulfill()
            release.wait()
            return Self.extractionReport(.cancelled, bytes: 12_345, files: 1,
                cleanup: .completed(removedPartialFileCount: 2), cancelled: token.isCancelled)
        }
        let viewModel = try await makeExtractionViewModel(service: service)
        viewModel.requestExtractionConfirmation()
        viewModel.confirmExtraction()
        await fulfillment(of: [started], timeout: 2)
        viewModel.cancelExtraction()
        XCTAssertTrue(viewModel.extractionCancellationRequested)
        XCTAssertEqual(viewModel.extractionStage, .cancelling)
        XCTAssertTrue(viewModel.isOperationActive)
        viewModel.runUSBAccessTest()
        viewModel.requestDiagnosticProbe()
        viewModel.handlePickedFolder(URL(fileURLWithPath: "/tmp/must-not-replace", isDirectory: true))
        viewModel.handlePickedISO(URL(fileURLWithPath: "/tmp/must-not-replace.iso"))
        XCTAssertTrue(viewModel.isOperationActive, "M0 must not start while cancelled extraction is still cleaning up.")
        XCTAssertFalse(viewModel.isShowingProbeConfirmation)
        XCTAssertEqual(viewModel.selectedDestination?.url.path, "/tmp/m3-target")
        XCTAssertEqual(viewModel.selectedISOMetadata?.filename, "m3-source.iso")
        release.signal()
        try await waitUntil { viewModel.extractionReport != nil && !viewModel.isOperationActive }
        XCTAssertEqual(viewModel.extractionReport?.outcome, .cancelled)
        XCTAssertEqual(viewModel.extractionReport?.result?.bytesWritten, 12_345)
        XCTAssertEqual(service.cancellationCallCount, 1)
    }

    func testTerminalProgressCannotUnlockOrPublishSuccessBeforeServiceReturns() async throws {
        let started = expectation(description: "Terminal callback sent")
        let startedBox = ExpectationBox(started)
        let release = DispatchSemaphore(value: 0)
        let callbackBox = ProgressCallbackBox()
        let service = ExtractionServiceStub { _, _, _, _, callback in
            callbackBox.set(callback)
            callback?(try! ExtractionProgressSnapshot(stage: .completed, processedBytes: 50,
                totalBytes: 50, processedFiles: 1, totalFiles: 1))
            startedBox.fulfill()
            release.wait()
            return Self.extractionReport(.failed, bytes: 50, files: 1,
                cleanup: .completed(removedPartialFileCount: 1))
        }
        let viewModel = try await makeExtractionViewModel(service: service)
        viewModel.requestExtractionConfirmation()
        viewModel.confirmExtraction()
        await fulfillment(of: [started], timeout: 2)
        try await Task.sleep(nanoseconds: 30_000_000)
        XCTAssertNil(viewModel.extractionReport)
        XCTAssertTrue(viewModel.isOperationActive)
        XCTAssertNotEqual(viewModel.extractionStage, .completed)
        release.signal()
        try await waitUntil { viewModel.extractionReport != nil && !viewModel.isOperationActive }
        XCTAssertEqual(viewModel.extractionReport?.outcome, .failed)
        XCTAssertEqual(viewModel.extractionStage, .failed)
        callbackBox.send(try ExtractionProgressSnapshot(stage: .extracting, processedBytes: 1, totalBytes: 50))
        try await Task.sleep(nanoseconds: 30_000_000)
        XCTAssertEqual(viewModel.extractionStage, .failed, "Late progress must not regress a terminal result.")
    }

    func testExtractionFailureAndIncompleteCleanupRemainVisible() async throws {
        for (outcome, cleanup) in [
            (ExtractionTerminalOutcome.failed, ExtractionCleanupOutcome.completed(removedPartialFileCount: 1)),
            (.incompleteCleanup, .incomplete(removedPartialFileCount: 1,
                remainingPartialFileCount: nil, message: "One owned file could not be safely removed."))
        ] {
            let service = ExtractionServiceStub { _, _, _, _, _ in
                Self.extractionReport(outcome, bytes: 64, files: 0, cleanup: cleanup)
            }
            let viewModel = try await makeExtractionViewModel(service: service)
            viewModel.requestExtractionConfirmation()
            viewModel.confirmExtraction()
            try await waitUntil { viewModel.extractionReport != nil && !viewModel.isOperationActive }
            XCTAssertEqual(viewModel.extractionReport?.outcome, outcome)
            XCTAssertEqual(viewModel.extractionReport?.result?.cleanup, cleanup)
            XCTAssertEqual(viewModel.extractionReport?.result?.bytesWritten, 64)
        }
    }

    func testPickerCallbacksAreBoundToTheirPresentationRequest() async throws {
        let service = ExtractionServiceStub { _, _, _, _, _ in Self.extractionReport(.succeeded) }
        let viewModel = FlashPortViewModel(runner: Self.makeRunner(), isoInspector: StubISOInspector(), extractionService: service)
        viewModel.openISOFilePicker()
        let firstRequest = try XCTUnwrap(viewModel.isoPickerRequestID)
        viewModel.handleISOPickerCancelled(requestID: UUID())
        XCTAssertTrue(viewModel.isShowingISOFilePicker)
        viewModel.handlePickedISO(URL(fileURLWithPath: "/tmp/stale.iso"), requestID: UUID())
        XCTAssertNil(viewModel.selectedISOMetadata)
        viewModel.handlePickedISO(URL(fileURLWithPath: "/tmp/current.iso"), requestID: firstRequest)
        try await waitUntil { viewModel.isoReport != nil && !viewModel.isOperationActive }
        XCTAssertEqual(viewModel.selectedISOMetadata?.filename, "current.iso")
    }

    func testRejectedFolderSelectionDismissesCurrentPickerAndConsumesRequestID() async throws {
        let started = expectation(description: "Extraction worker entered")
        let startedBox = ExpectationBox(started)
        let release = DispatchSemaphore(value: 0)
        defer { release.signal() }
        let service = ExtractionServiceStub { _, _, _, _, _ in
            startedBox.fulfill()
            release.wait()
            return Self.extractionReport(.succeeded)
        }
        let viewModel = try await makeExtractionViewModel(service: service)
        let originalDestination = viewModel.selectedDestination?.url

        viewModel.openFolderPicker()
        let pickerRequest = try XCTUnwrap(viewModel.folderPickerRequestID)
        XCTAssertTrue(viewModel.isShowingFolderPicker)
        viewModel.handlePickerCancelled(requestID: UUID())
        XCTAssertTrue(viewModel.isShowingFolderPicker,
                      "A stale folder-picker cancellation must not dismiss the current presentation.")
        viewModel.requestExtractionConfirmation()
        viewModel.confirmExtraction()
        await fulfillment(of: [started], timeout: 2)

        viewModel.handlePickedFolder(URL(fileURLWithPath: "/tmp/rejected-during-extraction", isDirectory: true),
                                     requestID: pickerRequest)
        XCTAssertFalse(viewModel.isShowingFolderPicker,
                       "A current picker must dismiss even when the operation gate rejects its selection.")
        XCTAssertNil(viewModel.folderPickerRequestID)
        XCTAssertEqual(viewModel.selectedDestination?.url, originalDestination)

        viewModel.handlePickedFolder(URL(fileURLWithPath: "/tmp/stale-after-rejection", isDirectory: true),
                                     requestID: pickerRequest)
        XCTAssertEqual(viewModel.selectedDestination?.url, originalDestination,
                       "A callback from the consumed picker request must remain stale.")
        release.signal()
        try await waitUntil { viewModel.extractionReport != nil && !viewModel.isOperationActive }
    }
}
