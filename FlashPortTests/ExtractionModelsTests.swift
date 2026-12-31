import XCTest
@testable import FlashPort

final class ExtractionModelsTests: XCTestCase {
    func testResourceLimitsAreValidatedAndChunkSizeIsBounded() throws {
        XCTAssertEqual(ExtractionResourceLimits.standard.maximumSourceChunkBytes, 64 * 1024)

        var valid = ISOFilesystemLimits.default
        valid.maximumReadBytes = 32 * 1024
        XCTAssertEqual(try ExtractionResourceLimits(filesystemLimits: valid).maximumSourceChunkBytes, 32 * 1024)

        var tooLarge = ISOFilesystemLimits.default
        tooLarge.maximumReadBytes = 64 * 1024 + 1
        XCTAssertThrowsError(try ExtractionResourceLimits(filesystemLimits: tooLarge)) {
            XCTAssertEqual($0 as? ExtractionModelError, .invalidResourceLimits)
        }

        var zeroEntries = ISOFilesystemLimits.default
        zeroEntries.maximumEntryCount = 0
        XCTAssertThrowsError(try ExtractionResourceLimits(filesystemLimits: zeroEntries))

        var invalidMetadataBudget = ISOFilesystemLimits.default
        invalidMetadataBudget.maximumMetadataBytes = 0
        XCTAssertThrowsError(try ExtractionResourceLimits(filesystemLimits: invalidMetadataBudget))

        var invalidExtentBudget = ISOFilesystemLimits.default
        invalidExtentBudget.maximumExtentCount = 0
        XCTAssertThrowsError(try ExtractionResourceLimits(filesystemLimits: invalidExtentBudget))
    }

    func testRequestValidatesPathsInventoryAndCheckedLogicalByteTotals() throws {
        let empty = try ExtractionRequest(inventory: [])
        XCTAssertEqual(empty.totalLogicalFileBytes, 0)
        XCTAssertTrue(empty.inventory.isEmpty)

        let request = try ExtractionRequest(inventory: [
            .init(path: "boot", kind: .directory, logicalSizeBytes: 0),
            .init(path: "boot/kernel", kind: .regularFile, logicalSizeBytes: 10),
            .init(path: "zero", kind: .regularFile, logicalSizeBytes: 0)
        ])
        XCTAssertEqual(request.totalLogicalFileBytes, 10)

        XCTAssertThrowsError(try ExtractionRelativePath("../escape"))
        XCTAssertThrowsError(try ExtractionRelativePath("/absolute"))
        XCTAssertThrowsError(try ExtractionRelativePath("a//b"))
        XCTAssertThrowsError(try ExtractionRelativePath("a/"))
        XCTAssertThrowsError(try ExtractionRelativePath("a\\b"))
        XCTAssertThrowsError(try ExtractionRelativePath("a:b"))
        XCTAssertThrowsError(try ExtractionRelativePath("a/\u{0085}b"))
        XCTAssertThrowsError(try ExtractionRelativePath("a/\u{0000}b"))
        XCTAssertThrowsError(try ExtractionInventoryEntry(path: "dir", kind: .directory, logicalSizeBytes: 1))
        XCTAssertThrowsError(try ExtractionRequest(inventory: [
            .init(path: "same", kind: .regularFile, logicalSizeBytes: 0),
            .init(path: "same", kind: .regularFile, logicalSizeBytes: 0)
        ])) { XCTAssertEqual($0 as? ExtractionModelError, .duplicatePath) }

        XCTAssertThrowsError(try ExtractionRequest(inventory: [
            .init(path: "huge", kind: .regularFile, logicalSizeBytes: UInt64.max),
            .init(path: "one", kind: .regularFile, logicalSizeBytes: 1)
        ])) { XCTAssertEqual($0 as? ExtractionModelError, .arithmeticOverflow) }
    }

    func testRequestEnforcesConfiguredInventoryPathDepthAndPathLengthLimits() throws {
        var small = ISOFilesystemLimits.default
        small.maximumEntryCount = 1
        let entry = try ExtractionInventoryEntry(path: "a", kind: .regularFile, logicalSizeBytes: 0)
        XCTAssertThrowsError(try ExtractionRequest(inventory: [entry, entry],
            limits: ExtractionResourceLimits(filesystemLimits: small))) {
            XCTAssertEqual($0 as? ExtractionModelError, .inventoryExceedsLimit)
        }

        small.maximumEntryCount = 10
        small.maximumDepth = 1
        let tooDeep = try ExtractionInventoryEntry(path: "a/b", kind: .regularFile, logicalSizeBytes: 0)
        XCTAssertThrowsError(try ExtractionRequest(inventory: [tooDeep],
            limits: ExtractionResourceLimits(filesystemLimits: small))) {
            XCTAssertEqual($0 as? ExtractionModelError, .pathExceedsLimits)
        }

        small.maximumDepth = 10
        small.maximumPathLength = 2
        let tooLong = try ExtractionInventoryEntry(path: "abc", kind: .regularFile, logicalSizeBytes: 0)
        XCTAssertThrowsError(try ExtractionRequest(inventory: [tooLong],
            limits: ExtractionResourceLimits(filesystemLimits: small))) {
            XCTAssertEqual($0 as? ExtractionModelError, .pathExceedsLimits)
        }
    }

    func testCentralInventoryValidationOrdersParentsAndPreservesSourceNames() throws {
        let sessionID = UUID()
        let entries = try [
            extractionEntry(sessionID, "boot/loader/loader.conf", .regularFile, 7),
            extractionEntry(sessionID, "boot/kernel", .regularFile, 11),
            extractionEntry(sessionID, "boot/loader", .directory, 0),
            extractionEntry(sessionID, "boot", .directory, 0)
        ]
        let source = ExtractionSourceInventory(entries: entries, totalLogicalFileBytes: 18,
            filesystemKind: .iso9660(.rockRidge), diagnostics: [])
        let validated = try ExtractionInventoryValidator.validate(source, limits: .standard,
            cancellation: InspectionCancellationToken())
        XCTAssertEqual(validated.sessionID, sessionID)
        XCTAssertEqual(validated.filesystemKind, .iso9660(.rockRidge))
        XCTAssertEqual(validated.totalLogicalFileBytes, 18)
        XCTAssertEqual(validated.entries.map(\.entry.path.value), [
            "boot", "boot/kernel", "boot/loader", "boot/loader/loader.conf"
        ])
        XCTAssertEqual(validated.entries.map(\.identifier.sessionID), Array(repeating: sessionID, count: 4))
    }

    func testCentralInventoryValidationRejectsPathCollisionsAndTreeConflicts() throws {
        let sessionID = UUID()
        assertValidationFailure([
            try extractionEntry(sessionID, "same", .regularFile, 1),
            try extractionEntry(sessionID, "same", .regularFile, 1)
        ], .duplicatePath)
        assertValidationFailure([
            try extractionEntry(sessionID, "same", .directory, 0),
            try extractionEntry(sessionID, "same", .regularFile, 0)
        ], .fileDirectoryConflict)
        assertValidationFailure([
            try extractionEntry(sessionID, "Boot/one", .regularFile, 0),
            try extractionEntry(sessionID, "boot/two", .regularFile, 0),
            try extractionEntry(sessionID, "Boot", .directory, 0),
            try extractionEntry(sessionID, "boot", .directory, 0)
        ], .pathCollision)
        assertValidationFailure([
            try extractionEntry(sessionID, "café", .regularFile, 0),
            try extractionEntry(sessionID, "cafe\u{301}", .regularFile, 0)
        ], .pathCollision)
        assertValidationFailure([
            try extractionEntry(sessionID, "parent", .regularFile, 0),
            try extractionEntry(sessionID, "parent/child", .regularFile, 0)
        ], .ancestorIsFile)
        assertValidationFailure([
            try extractionEntry(sessionID, "missing/child", .regularFile, 0)
        ], .missingParentDirectory)
    }

    func testCentralInventoryValidationRejectsUnsupportedTypesAndConfiguredLimits() throws {
        let sessionID = UUID()
        assertValidationFailure([
            try extractionEntry(sessionID, "link", .symbolicLink, 0)
        ], .unsupportedEntryType)

        var pathLimited = ISOFilesystemLimits.default
        pathLimited.maximumPathLength = 4
        let limits = try ExtractionResourceLimits(filesystemLimits: pathLimited)
        let pathSource = ExtractionSourceInventory(entries: [
            try extractionEntry(sessionID, "long-name", .regularFile, 0)
        ], totalLogicalFileBytes: 0, filesystemKind: .udf, diagnostics: [])
        XCTAssertThrowsError(try ExtractionInventoryValidator.validate(pathSource, limits: limits,
            cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionInventoryValidationError, .pathExceedsLimits)
        }

        var depthLimited = ISOFilesystemLimits.default
        depthLimited.maximumDepth = 1
        let shallowLimits = try ExtractionResourceLimits(filesystemLimits: depthLimited)
        let deepSource = ExtractionSourceInventory(entries: [
            try extractionEntry(sessionID, "one/two", .regularFile, 0)
        ], totalLogicalFileBytes: 0, filesystemKind: .udf, diagnostics: [])
        XCTAssertThrowsError(try ExtractionInventoryValidator.validate(deepSource, limits: shallowLimits,
            cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionInventoryValidationError, .pathExceedsLimits)
        }

        var metadataLimited = ISOFilesystemLimits.default
        metadataLimited.maximumMetadataBytes = 1
        let smallBudget = try ExtractionResourceLimits(filesystemLimits: metadataLimited)
        XCTAssertThrowsError(try ExtractionInventoryValidator.validate(pathSource, limits: smallBudget,
            cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionInventoryValidationError, .resourceLimitExceeded)
        }

        var countLimited = ISOFilesystemLimits.default
        countLimited.maximumEntryCount = 1
        let entryLimit = try ExtractionResourceLimits(filesystemLimits: countLimited)
        let tooMany = ExtractionSourceInventory(entries: [
            try extractionEntry(sessionID, "one", .regularFile, 0),
            try extractionEntry(sessionID, "two", .regularFile, 0)
        ], totalLogicalFileBytes: 0, filesystemKind: .iso9660(.primary), diagnostics: [])
        XCTAssertThrowsError(try ExtractionInventoryValidator.validate(tooMany, limits: entryLimit,
            cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionInventoryValidationError, .resourceLimitExceeded)
        }
    }

    func testCentralInventoryValidationChecksCancellationTotalsAndEmptyInventory() throws {
        let sessionID = UUID()
        let empty = ExtractionSourceInventory(entries: [], totalLogicalFileBytes: 0,
            filesystemKind: .udf, diagnostics: [])
        XCTAssertTrue(try ExtractionInventoryValidator.validate(empty, limits: .standard,
            cancellation: InspectionCancellationToken(), sessionID: sessionID).entries.isEmpty)
        let cancelled = InspectionCancellationToken()
        cancelled.cancel()
        XCTAssertThrowsError(try ExtractionInventoryValidator.validate(empty, limits: .standard,
            cancellation: cancelled)) {
            XCTAssertEqual($0 as? ExtractionInventoryValidationError, .cancelled)
        }

        assertValidationFailure([
            try extractionEntry(sessionID, "huge-a", .regularFile, UInt64.max),
            try extractionEntry(sessionID, "huge-b", .regularFile, 1)
        ], .arithmeticOverflow)
        let mismatched = ExtractionSourceInventory(entries: [
            try extractionEntry(sessionID, "one", .regularFile, 1)
        ], totalLogicalFileBytes: 2, filesystemKind: .iso9660(.primary), diagnostics: [])
        XCTAssertThrowsError(try ExtractionInventoryValidator.validate(mismatched, limits: .standard,
            cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionInventoryValidationError, .inconsistentSourceInventory)
        }
        let foreign = ExtractionSourceInventory(entries: [
            try extractionEntry(sessionID, "owner", .regularFile, 0),
            try extractionEntry(UUID(), "foreign", .regularFile, 0)
        ], totalLogicalFileBytes: 0, filesystemKind: .udf, diagnostics: [])
        XCTAssertThrowsError(try ExtractionInventoryValidator.validate(foreign, limits: .standard,
            cancellation: InspectionCancellationToken(), sessionID: sessionID)) {
            XCTAssertEqual($0 as? ExtractionInventoryValidationError, .foreignOrStaleIdentifier)
        }
    }

    private func extractionEntry(_ sessionID: UUID, _ path: String, _ kind: ExtractionEntryKind,
                                 _ bytes: UInt64) throws -> ExtractionSourceInventoryEntry {
        ExtractionSourceInventoryEntry(identifier: ExtractionEntryIdentifier(sessionID: sessionID),
            entry: try ExtractionInventoryEntry(path: path, kind: kind, logicalSizeBytes: bytes))
    }

    private func assertValidationFailure(_ entries: [ExtractionSourceInventoryEntry],
                                         _ expected: ExtractionInventoryValidationError,
                                         file: StaticString = #filePath, line: UInt = #line) {
        let total = entries.reduce(UInt64(0)) { partial, value in
            guard value.entry.kind == .regularFile else { return partial }
            let (sum, overflow) = partial.addingReportingOverflow(value.entry.logicalSizeBytes)
            return overflow ? UInt64.max : sum
        }
        let source = ExtractionSourceInventory(entries: entries, totalLogicalFileBytes: total,
            filesystemKind: .iso9660(.primary), diagnostics: [])
        XCTAssertThrowsError(try ExtractionInventoryValidator.validate(source, limits: .standard,
            cancellation: InspectionCancellationToken()), file: file, line: line) {
            XCTAssertEqual($0 as? ExtractionInventoryValidationError, expected, file: file, line: line)
        }
    }

    func testProgressHandlesZeroUnknownAndFiniteTotals() throws {
        let empty = try ExtractionProgressSnapshot(stage: .preflight, totalBytes: 0, totalFiles: 0)
        XCTAssertEqual(empty.fractionCompleted ?? -1, 1)
        XCTAssertEqual(empty.estimatedSecondsRemaining, 0)

        let unknown = try ExtractionProgressSnapshot(stage: .extracting, processedBytes: 42)
        XCTAssertNil(unknown.fractionCompleted)
        XCTAssertNil(unknown.estimatedSecondsRemaining)

        let measured = try ExtractionProgressSnapshot(stage: .extracting, processedBytes: 25, totalBytes: 100,
            processedFiles: 1, totalFiles: 4, currentRelativePath: try ExtractionRelativePath("boot/kernel"),
            measuredBytesPerSecond: 25)
        XCTAssertEqual(measured.fractionCompleted ?? -1, 0.25, accuracy: 0.000_001)
        XCTAssertEqual(measured.measuredBytesPerSecond ?? -1, 25)
        XCTAssertEqual(measured.estimatedSecondsRemaining ?? -1, 3)
        XCTAssertEqual(measured.currentRelativePath?.value, "boot/kernel")

        XCTAssertThrowsError(try ExtractionProgressSnapshot(stage: .extracting, processedBytes: 2, totalBytes: 1)) {
            XCTAssertEqual($0 as? ExtractionModelError, .progressExceedsTotal)
        }
        XCTAssertThrowsError(try ExtractionProgressSnapshot(stage: .extracting, processedFiles: 2, totalFiles: 1))
    }

    func testInvalidThroughputIsIgnored() throws {
        for rate in [Double.nan, Double.infinity, -1] {
            let progress = try ExtractionProgressSnapshot(stage: .extracting, totalBytes: 100,
                                                          measuredBytesPerSecond: rate)
            XCTAssertNil(progress.measuredBytesPerSecond)
            XCTAssertNil(progress.estimatedSecondsRemaining)
        }
    }

    func testVerificationPolicyAlwaysRequiresCoreChecks() {
        let defaultPolicy = ExtractionVerificationPolicy.standard
        XCTAssertTrue(defaultPolicy.validatesByteCounts)
        XCTAssertTrue(defaultPolicy.computesIncrementalSHA256)
        XCTAssertFalse(defaultPolicy.readsBackDestination)
        XCTAssertFalse(defaultPolicy.verifiesFullSourceSHA256)

        let extended = ExtractionVerificationPolicy(destinationReadback: true, fullSourceSHA256: true)
        XCTAssertTrue(extended.validatesByteCounts)
        XCTAssertTrue(extended.computesIncrementalSHA256)
        XCTAssertTrue(extended.readsBackDestination)
        XCTAssertTrue(extended.verifiesFullSourceSHA256)
    }

    func testTerminalOutcomesAndCleanupDoNotOverstateRemoval() throws {
        let verified = ExtractionVerificationOutcome.passed(.init())
        let success = try ExtractionResult(outcome: .succeeded, bytesWritten: 12, filesCompleted: 1,
            verification: verified, cleanup: .notRequired)
        XCTAssertEqual(success.outcome, .succeeded)

        let cancelled = try ExtractionResult(outcome: .cancelled, bytesWritten: 4, filesCompleted: 0,
            verification: .notStarted, cleanup: .completed(removedPartialFileCount: 1), cancellationRequested: true)
        XCTAssertEqual(cancelled.outcome, .cancelled)

        let failure = ExtractionFailure(code: .sourceRead, message: "Read failed")
        let failed = try ExtractionResult(outcome: .failed, bytesWritten: 0, filesCompleted: 0,
            verification: .notStarted, cleanup: .notAttempted, failure: failure)
        XCTAssertEqual(failed.failure?.code, .sourceRead)
        let failedWhileCancellationRequested = try ExtractionResult(outcome: .failed,
            bytesWritten: 0, filesCompleted: 0, verification: .notStarted,
            cleanup: .completed(removedPartialFileCount: 0), failure: failure,
            cancellationRequested: true)
        XCTAssertEqual(failedWhileCancellationRequested.failure?.code, .sourceRead)
        XCTAssertTrue(failedWhileCancellationRequested.cancellationRequested)

        let cleanup = ExtractionCleanupOutcome.incomplete(removedPartialFileCount: 2,
            remainingPartialFileCount: nil, message: "Some files may remain")
        XCTAssertTrue(cleanup.isIncomplete)
        let incomplete = try ExtractionResult(outcome: .incompleteCleanup, bytesWritten: 4, filesCompleted: 0,
            verification: .notStarted, cleanup: cleanup, cancellationRequested: true)
        XCTAssertEqual(incomplete.outcome, .incompleteCleanup)
        XCTAssertThrowsError(try ExtractionResult(outcome: .succeeded, bytesWritten: 0, filesCompleted: 0,
            verification: .notStarted, cleanup: .notRequired)) {
            XCTAssertEqual($0 as? ExtractionModelError, .inconsistentResult)
        }
        XCTAssertThrowsError(try ExtractionResult(outcome: .cancelled, bytesWritten: 0, filesCompleted: 0,
            verification: .notStarted, cleanup: .notRequired))
    }

    func testZeroByteInventoryUsesFileProgress() throws {
        let progress = try ExtractionProgressSnapshot(
            stage: .extracting,
            totalBytes: 0,
            processedFiles: 2,
            totalFiles: 10
        )
        XCTAssertEqual(progress.fractionCompleted ?? -1, 0.2, accuracy: 0.000_001)
    }

    func testOperationLifecycleRejectsOverlapAndCancellationKeepsLeaseUntilFinish() throws {
        let lifecycle = ExtractionOperationLifecycle()
        let token = InspectionCancellationToken()
        let lease = try lifecycle.begin(cancellation: token)
        XCTAssertThrowsError(try lifecycle.begin()) { error in
            XCTAssertEqual(error as? ExtractionOperationLifecycle.AdmissionError, .operationAlreadyActive)
        }
        lifecycle.cancel(lease)
        XCTAssertTrue(token.isCancelled)
        XCTAssertTrue(lifecycle.isActive)
        XCTAssertThrowsError(try lifecycle.begin())
        lifecycle.finish(lease)
        XCTAssertFalse(lifecycle.isActive)
        let nextLease = try lifecycle.begin()
        lifecycle.finish(nextLease)
    }

    func testSuccessRejectsFailedOptionalVerification() {
        for evidence in [
            ExtractionVerificationEvidence(destinationReadbackValidated: false),
            ExtractionVerificationEvidence(fullSourceSHA256Validated: false)
        ] {
            XCTAssertThrowsError(try ExtractionResult(
                outcome: .succeeded,
                bytesWritten: 12,
                filesCompleted: 1,
                verification: .passed(evidence),
                cleanup: .notRequired
            )) {
                XCTAssertEqual($0 as? ExtractionModelError, .inconsistentResult)
            }
        }
    }

    func testSuccessRejectsContradictoryCleanup() {
        for cleanup in [
            ExtractionCleanupOutcome.notAttempted,
            .completed(removedPartialFileCount: 1)
        ] {
            XCTAssertThrowsError(try ExtractionResult(
                outcome: .succeeded,
                bytesWritten: 12,
                filesCompleted: 1,
                verification: .passed(.init()),
                cleanup: cleanup
            ))
        }
    }

    func testIncompleteCleanupRequiresFailureOrCancellation() {
        XCTAssertThrowsError(try ExtractionResult(
            outcome: .incompleteCleanup,
            bytesWritten: 4,
            filesCompleted: 0,
            verification: .notStarted,
            cleanup: .incomplete(
                removedPartialFileCount: 0,
                remainingPartialFileCount: 1,
                message: "File remains"
            )
        ))
    }

    func testOperationStagesIdentifyTerminalStates() {
        XCTAssertEqual(ExtractionOperationStage.allCases, [
            .idle, .preparing, .preflight, .extracting, .verifying, .finalizing,
            .cancelling, .cleaningUp, .completed, .cancelled, .failed
        ])
        XCTAssertTrue(ExtractionOperationStage.completed.isTerminal)
        XCTAssertTrue(ExtractionOperationStage.cancelled.isTerminal)
        XCTAssertTrue(ExtractionOperationStage.failed.isTerminal)
        XCTAssertFalse(ExtractionOperationStage.cleaningUp.isTerminal)
    }
}
