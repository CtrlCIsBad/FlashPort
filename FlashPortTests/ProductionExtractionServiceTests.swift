import XCTest
import CryptoKit
@testable import FlashPort

final class ProductionExtractionServiceTests: XCTestCase {
    func testCallerConstructedPreflightWithMatchingUUIDsCannotIssueAuthorization() throws {
        let operationID = UUID(), sourceID = UUID(), destinationID = UUID()
        let inventory = ExtractionReadyInventory(sessionID: sourceID, validationID: UUID(), entries: [],
            totalLogicalFileBytes: 0, filesystemKind: .udf)
        let report = ExtractionPreflightReport(isWriteReady: true, inventory: inventory,
            requiredAllocatedBytes: 1, availableCapacityBytes: 2, issues: [],
            destinationSessionID: destinationID, operationID: operationID,
            sourceSessionID: sourceID, sourceValidationID: inventory.validationID)
        XCTAssertFalse(report.isAuthenticallyIssued)
        let lifecycle = ExtractionOperationLifecycle()
        let lease = try lifecycle.begin(operationID: operationID)
        XCTAssertNil(lifecycle.authorize(lease, preflight: report))
        lifecycle.finish(lease)
        let staleInventoryReport = ExtractionPreflightReport(isWriteReady: true, inventory: inventory,
            requiredAllocatedBytes: 1, availableCapacityBytes: 2, issues: [],
            destinationSessionID: destinationID, operationID: operationID,
            sourceSessionID: sourceID, sourceValidationID: UUID())
        XCTAssertFalse(staleInventoryReport.isAuthenticallyIssued)
    }

    func testOpenedFileIdentityDetectsTruncationAndPathReplacement() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".iso")
        try Data(repeating: 0x31, count: 4096).write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        let reader = try FileHandleChunkReader(fileURL: url, expectedByteCount: nil)
        let initial = try XCTUnwrap(reader.currentSourceIdentity)
        Thread.sleep(forTimeInterval: 0.01)
        let metadataWriter = try FileHandle(forWritingTo: url)
        try metadataWriter.seek(toOffset: 0)
        try metadataWriter.write(contentsOf: Data([0x32]))
        try metadataWriter.close()
        let metadataChanged = try XCTUnwrap(reader.currentSourceIdentity)
        XCTAssertNotEqual(metadataChanged, initial)
        XCTAssertEqual(metadataChanged.byteCount, initial.byteCount)
        let writer = try FileHandle(forWritingTo: url)
        try writer.truncate(atOffset: 1024)
        try writer.close()
        let truncated = try XCTUnwrap(reader.currentSourceIdentity)
        XCTAssertNotEqual(truncated, initial)
        XCTAssertEqual(truncated.byteCount, 1024)
        try Data(repeating: 0x32, count: 1024).write(to: url, options: .atomic)
        XCTAssertNil(reader.currentSourceIdentity, "Path replacement must not be confused with the still-open original descriptor.")
        reader.close()
    }

    private final class Scope: SecurityScopedAccessing, @unchecked Sendable {
        private let lock = NSLock()
        private(set) var starts = 0
        private(set) var stops = 0
        func startAccessing(_ url: URL) -> Bool { lock.lock(); starts += 1; lock.unlock(); return true }
        func stopAccessing(_ url: URL) { lock.lock(); stops += 1; lock.unlock() }
    }

    private struct Inspector: DestinationVolumeInspecting {
        func inspect(_ destination: SelectedDestination,
                     cancellation: InspectionCancellationToken) throws -> DestinationVolumeMetadata {
            DestinationVolumeMetadata(filesystemType: "APFS", availableCapacity: 256 * 1024 * 1024,
                reportedMaximumFileSize: 1_099_511_627_776,
                isReadOnly: false, isInternal: false, isRemovable: true, isLocal: true,
                isVolumeRoot: true, providerStatus: .notConfirmedUbiquitous)
        }
    }

    private struct CancellingAvailability: ISOExtractionSourcePreparing {
        let cancellation: InspectionCancellationToken
        func ensureExtractionSourceAvailable(_ metadata: ISOSelectedFileMetadata,
                                             cancellation: InspectionCancellationToken) throws -> Bool {
            self.cancellation.cancel()
            return true
        }
    }

    private struct Available: ISOExtractionSourcePreparing {
        func ensureExtractionSourceAvailable(_ metadata: ISOSelectedFileMetadata,
                                             cancellation: InspectionCancellationToken) throws -> Bool { true }
    }

    private struct FailingAvailability: ISOExtractionSourcePreparing {
        func ensureExtractionSourceAvailable(_ metadata: ISOSelectedFileMetadata,
                                             cancellation: InspectionCancellationToken) throws -> Bool {
            throw NSError(domain: "test.source", code: 17,
                          userInfo: [NSLocalizedDescriptionKey: "injected availability failure"])
        }
    }

    private final class Coordinator: ISOFileCoordinating, @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0
        var errorAfterAccessor: NSError?
        var afterAccessor: (() -> Void)?
        var coordinationCount: Int { lock.lock(); defer { lock.unlock() }; return count }
        func coordinateReadingItem(at url: URL, accessor: (URL) -> Void) -> NSError? {
            lock.lock(); count += 1; lock.unlock()
            accessor(url)
            afterAccessor?()
            return errorAfterAccessor
        }
        func cancel() {}
    }

    private final class Reader: ByteChunkReading {
        let data: Data
        let currentSourceIdentity: ExtractionSourceIdentity?
        let delayPerChunk: TimeInterval
        private var position = 0
        init(data: Data, identity: ExtractionSourceIdentity, delayPerChunk: TimeInterval = 0) {
            self.data = data; currentSourceIdentity = identity; self.delayPerChunk = delayPerChunk
        }
        var expectedByteCount: UInt64? { UInt64(data.count) }
        func readNextChunk(maxLength: Int) throws -> Data {
            if delayPerChunk > 0 { Thread.sleep(forTimeInterval: delayPerChunk) }
            let end = min(data.count, position + maxLength)
            let chunk = data.subdata(in: position..<end)
            position = end
            return chunk
        }
        func readSlice(at offset: UInt64, length: Int) throws -> Data? {
            if delayPerChunk > 0 { Thread.sleep(forTimeInterval: delayPerChunk) }
            guard offset <= UInt64(data.count), UInt64(length) <= UInt64(data.count) - offset else { return nil }
            return data.subdata(in: Int(offset)..<(Int(offset) + length))
        }
        func close() {}
    }

    private final class OutcomeBox: @unchecked Sendable {
        private let lock = NSLock()
        private var value: ExtractionTerminalOutcome?
        func claim() -> Bool {
            lock.lock(); defer { lock.unlock() }
            guard value == nil else { return false }
            value = .failed
            return true
        }
        func setIfEmpty(_ newValue: ExtractionTerminalOutcome) {
            lock.lock(); defer { lock.unlock() }
            value = newValue
        }
        var current: ExtractionTerminalOutcome? { lock.lock(); defer { lock.unlock() }; return value }
    }

    private final class ProgressBox: @unchecked Sendable {
        private let lock = NSLock()
        private var values: [ExtractionProgressSnapshot] = []
        func append(_ snapshot: ExtractionProgressSnapshot) { lock.lock(); values.append(snapshot); lock.unlock() }
        var snapshots: [ExtractionProgressSnapshot] {
            lock.lock(); defer { lock.unlock() }
            return values
        }
    }

    func testCancellationDuringPreparationBalancesSourceScope() throws {
        let sourceURL = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".iso")
        try Data([0]).write(to: sourceURL)
        defer { try? FileManager.default.removeItem(at: sourceURL) }
        let scope = Scope()
        let cancellation = InspectionCancellationToken()
        let service = ProductionExtractionService(security: scope,
            sourceAvailability: CancellingAvailability(cancellation: cancellation))
        let source = ISOSelectedFileMetadata(url: sourceURL, filename: sourceURL.lastPathComponent,
            exactByteCount: 1, providerLabel: nil, cloudClassification: .local, requiresDownload: false)
        let destination = SelectedDestination(url: FileManager.default.temporaryDirectory, displayName: "test")
        let report = service.extract(source: source, destination: destination,
            expectedInspectionSHA256: String(repeating: "0", count: 64), cancellation: cancellation)
        XCTAssertEqual(report.outcome, .cancelled)
        XCTAssertEqual(scope.starts, 1)
        XCTAssertEqual(scope.stops, 1)
        XCTAssertFalse(service.isOperationActive)
    }

    func testSourceScopeIsReleasedExactlyOnceAfterFailure() throws {
        let sourceURL = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".iso")
        try Data([0]).write(to: sourceURL)
        defer { try? FileManager.default.removeItem(at: sourceURL) }
        let sourceScope = Scope()
        let service = ProductionExtractionService(security: sourceScope, sourceAvailability: FailingAvailability())
        let source = ISOSelectedFileMetadata(url: sourceURL, filename: sourceURL.lastPathComponent,
            exactByteCount: 1, providerLabel: nil, cloudClassification: .local, requiresDownload: false)
        let destination = SelectedDestination(url: FileManager.default.temporaryDirectory, displayName: "test")
        let report = service.extract(source: source, destination: destination,
                                     expectedInspectionSHA256: String(repeating: "0", count: 64))
        XCTAssertEqual(report.outcome, .failed)
        XCTAssertEqual(sourceScope.starts, 1)
        XCTAssertEqual(sourceScope.stops, 1)
    }

    func testInjectedSuccessfulLifecycleBalancesScopeAndRejectsReentrantStart() throws {
        let sourceURL = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".iso")
        try Data("selection placeholder".utf8).write(to: sourceURL)
        defer { try? FileManager.default.removeItem(at: sourceURL) }
        let payload = Data(repeating: 0x5a, count: 1_500_000)
        let image = makeImage(payload: payload)
        let sourceScope = Scope()
        let destinationScope = Scope()
        let coordinator = Coordinator()
        let service = ProductionExtractionService(security: sourceScope,
            sourceCoordinatorFactory: { coordinator }, destinationInspector: Inspector(),
            sourceReaderFactory: { url in
                let path = url.resolvingSymlinksInPath().standardizedFileURL.path
                let identity = ExtractionSourceIdentity(opaqueIdentifier: "injected-source",
                    byteCount: UInt64(image.count), deviceIdentifier: "injected-device",
                    fileIdentifier: "injected-file", modificationIdentifier: "stable-test-metadata",
                    resolvedPath: path)
                return Reader(data: image, identity: identity, delayPerChunk: 0.006)
            }, destinationSessionFactory: { selected, cancellation in
                try ExtractionDestinationSession(destination: selected, securityAccess: destinationScope,
                    cancellation: cancellation)
            })
        let destinationURL = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: destinationURL, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: destinationURL) }
        let selectedSource = ISOSelectedFileMetadata(url: sourceURL, filename: sourceURL.lastPathComponent,
            exactByteCount: UInt64(image.count), providerLabel: nil, cloudClassification: .local, requiresDownload: false)
        let selectedDestination = SelectedDestination(url: destinationURL, displayName: "test")
        let nestedOutcome = OutcomeBox()
        let progress = ProgressBox()
        let expectedDigest = sha256Hex(image)
        let report = service.extract(source: selectedSource, destination: selectedDestination,
                                     expectedInspectionSHA256: expectedDigest) { snapshot in
            progress.append(snapshot)
            if nestedOutcome.claim() {
                nestedOutcome.setIfEmpty(service.extract(source: selectedSource, destination: selectedDestination,
                    expectedInspectionSHA256: expectedDigest).outcome)
            }
        }
        XCTAssertEqual(report.outcome, .succeeded, report.message ?? "")
        XCTAssertEqual(nestedOutcome.current, .failed)
        let snapshots = progress.snapshots
        XCTAssertEqual(snapshots.filter { $0.stage.isTerminal }.count, 1)
        XCTAssertEqual(snapshots.last?.stage, .completed)
        XCTAssertEqual(snapshots.last?.processedBytes, UInt64(payload.count))
        XCTAssertEqual(snapshots.last?.processedFiles, 2)
        XCTAssertTrue(snapshots.allSatisfy {
            $0.processedBytes <= UInt64(payload.count)
        })
        XCTAssertEqual(sourceScope.starts, 1)
        XCTAssertEqual(sourceScope.stops, 1)
        XCTAssertEqual(destinationScope.starts, 1)
        XCTAssertEqual(destinationScope.stops, 1)
        XCTAssertEqual(coordinator.coordinationCount, 1)
        XCTAssertFalse(service.isOperationActive)
        XCTAssertEqual(try Data(contentsOf: destinationURL.appendingPathComponent("payload.bin")), payload)
        XCTAssertEqual(try Data(contentsOf: destinationURL.appendingPathComponent("empty.bin")), Data())
        var isDirectory: ObjCBool = false
        XCTAssertTrue(FileManager.default.fileExists(atPath: destinationURL.appendingPathComponent("empty-dir").path,
                                                     isDirectory: &isDirectory))
        XCTAssertTrue(isDirectory.boolValue)
        XCTAssertEqual(report.result?.filesCompleted, 2)
    }

    func testCoordinatorErrorAfterSuccessfulAccessorRollsBackEngineOwnedEntries() throws {
        let coordinator = Coordinator()
        coordinator.errorAfterAccessor = NSError(domain: "test.coordinator", code: 29,
            userInfo: [NSLocalizedDescriptionKey: "injected post-accessor coordination error"])
        let fixture = try makeServiceFixture(coordinator: coordinator)
        defer { fixture.remove() }
        let report = fixture.service.extract(source: fixture.source, destination: fixture.destination,
                                             expectedInspectionSHA256: fixture.sourceSHA256)
        XCTAssertEqual(report.outcome, .failed)
        XCTAssertEqual(report.result?.failure?.code, .sourceRead)
        XCTAssertEqual(report.result?.bytesWritten, UInt64(fixture.payload.count))
        XCTAssertEqual(report.result?.filesCompleted, 2)
        XCTAssertFalse(report.result?.cleanup.isIncomplete ?? true)
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: fixture.root.path).isEmpty)
        XCTAssertEqual(fixture.sourceScope.starts, 1)
        XCTAssertEqual(fixture.sourceScope.stops, 1)
        XCTAssertEqual(fixture.destinationScope.starts, 1)
        XCTAssertEqual(fixture.destinationScope.stops, 1)
    }

    func testFreshDigestMismatchFailsBeforeCreatingExtractedEntries() throws {
        let fixture = try makeServiceFixture(coordinator: Coordinator())
        defer { fixture.remove() }
        let report = fixture.service.extract(source: fixture.source, destination: fixture.destination,
            expectedInspectionSHA256: String(repeating: "f", count: 64))
        XCTAssertEqual(report.outcome, .failed)
        XCTAssertEqual(report.result?.failure?.code, .sourceChanged)
        XCTAssertEqual(report.result?.bytesWritten, 0)
        XCTAssertEqual(report.result?.filesCompleted, 0)
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: fixture.root.path).isEmpty)
        XCTAssertEqual(fixture.sourceScope.starts, 1)
        XCTAssertEqual(fixture.sourceScope.stops, 1)
    }

    func testPostEngineCancellationRollsBackBeforeReportingCancelled() throws {
        let coordinator = Coordinator()
        let cancellation = InspectionCancellationToken()
        coordinator.afterAccessor = { cancellation.cancel() }
        let fixture = try makeServiceFixture(coordinator: coordinator)
        defer { fixture.remove() }
        let report = fixture.service.extract(source: fixture.source, destination: fixture.destination,
            expectedInspectionSHA256: fixture.sourceSHA256, cancellation: cancellation)
        XCTAssertEqual(report.outcome, .cancelled)
        XCTAssertEqual(report.result?.bytesWritten, UInt64(fixture.payload.count))
        XCTAssertEqual(report.result?.filesCompleted, 2)
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: fixture.root.path).isEmpty)
        XCTAssertEqual(fixture.sourceScope.starts, fixture.sourceScope.stops)
        XCTAssertEqual(fixture.destinationScope.starts, fixture.destinationScope.stops)
    }

    func testPostEngineRollbackReportsReplacedOwnedEntryAsIncomplete() throws {
        let coordinator = Coordinator()
        let fixture = try makeServiceFixture(coordinator: coordinator)
        coordinator.errorAfterAccessor = NSError(domain: "test.coordinator", code: 31,
            userInfo: [NSLocalizedDescriptionKey: "force cleanup after accessor"])
        coordinator.afterAccessor = {
            let path = fixture.root.appendingPathComponent("payload.bin")
            let replacement = fixture.root.appendingPathComponent("replacement.tmp")
            try? Data("replacement-owned-by-someone-else".utf8).write(to: replacement)
            try? FileManager.default.removeItem(at: path)
            try? FileManager.default.moveItem(at: replacement, to: path)
        }
        defer { fixture.remove() }
        let report = fixture.service.extract(source: fixture.source, destination: fixture.destination,
                                             expectedInspectionSHA256: fixture.sourceSHA256)
        XCTAssertEqual(report.outcome, .incompleteCleanup)
        XCTAssertTrue(report.result?.cleanup.isIncomplete ?? false)
        XCTAssertEqual(report.result?.failure?.code, .sourceRead)
        XCTAssertEqual(report.result?.bytesWritten, UInt64(fixture.payload.count))
        XCTAssertEqual(report.result?.filesCompleted, 2)
        XCTAssertEqual(try Data(contentsOf: fixture.root.appendingPathComponent("payload.bin")),
                       Data("replacement-owned-by-someone-else".utf8))
        XCTAssertEqual(fixture.sourceScope.starts, fixture.sourceScope.stops)
        XCTAssertEqual(fixture.destinationScope.starts, fixture.destinationScope.stops)
    }

    private struct ServiceFixture {
        let service: ProductionExtractionService
        let source: ISOSelectedFileMetadata
        let destination: SelectedDestination
        let root: URL
        let sourceURL: URL
        let payload: Data
        let sourceSHA256: String
        let sourceScope: Scope
        let destinationScope: Scope
        func remove() {
            try? FileManager.default.removeItem(at: root)
            try? FileManager.default.removeItem(at: sourceURL)
        }
    }

    private func makeServiceFixture(coordinator: Coordinator) throws -> ServiceFixture {
        let sourceURL = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".iso")
        try Data("selected source placeholder".utf8).write(to: sourceURL)
        let payload = Data(repeating: 0x63, count: 256_000)
        let image = makeImage(payload: payload)
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        let sourceScope = Scope(), destinationScope = Scope()
        let service = ProductionExtractionService(security: sourceScope,
            sourceCoordinatorFactory: { coordinator }, sourceAvailability: Available(),
            destinationInspector: Inspector(),
            sourceReaderFactory: { url in
                let path = url.resolvingSymlinksInPath().standardizedFileURL.path
                let identity = ExtractionSourceIdentity(opaqueIdentifier: "postflight-source",
                    byteCount: UInt64(image.count), deviceIdentifier: "postflight-device",
                    fileIdentifier: "postflight-file", modificationIdentifier: "stable-postflight",
                    resolvedPath: path)
                return Reader(data: image, identity: identity, delayPerChunk: 0.003)
            }, destinationSessionFactory: { selected, cancellation in
                try ExtractionDestinationSession(destination: selected, securityAccess: destinationScope,
                    cancellation: cancellation)
            })
        let selectedSource = ISOSelectedFileMetadata(url: sourceURL, filename: sourceURL.lastPathComponent,
            exactByteCount: UInt64(image.count), providerLabel: nil, cloudClassification: .local, requiresDownload: false)
        return ServiceFixture(service: service, source: selectedSource,
            destination: SelectedDestination(url: root, displayName: "test"), root: root,
            sourceURL: sourceURL, payload: payload, sourceSHA256: sha256Hex(image),
            sourceScope: sourceScope, destinationScope: destinationScope)
    }

    private func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private func makeImage(payload: Data) -> Data {
        let block = 2048
        let sectors = max(100, 26 + (payload.count + block - 1) / block)
        var data = Data(count: sectors * block)
        let pvd = 16 * block
        data[pvd] = 1
        data.replaceSubrange((pvd + 1)..<(pvd + 6), with: Data("CD001".utf8))
        data[pvd + 6] = 1
        data.replaceSubrange((pvd + 40)..<(pvd + 48), with: Data("SERVICE ".utf8))
        put32(UInt32(sectors), &data, pvd + 80); put32BE(UInt32(sectors), &data, pvd + 84)
        put16(1, &data, pvd + 120); put16BE(1, &data, pvd + 122)
        put16(1, &data, pvd + 124); put16BE(1, &data, pvd + 126)
        put16(2048, &data, pvd + 128); put16BE(2048, &data, pvd + 130)
        put32(1, &data, pvd + 132); put32BE(1, &data, pvd + 136)
        data[pvd + 156] = 34; put32(20, &data, pvd + 158); put32BE(20, &data, pvd + 162)
        put32(2048, &data, pvd + 166); put32BE(2048, &data, pvd + 170)
        data[pvd + 181] = 2; put16(1, &data, pvd + 184); put16BE(1, &data, pvd + 186)
        data[pvd + 188] = 1; data[pvd + 189] = 0; data[pvd + 881] = 1
        let records = record([0], lba: 20, size: 2048, flags: 2) + record([1], lba: 20, size: 2048, flags: 2)
            + record(Array("empty-dir".utf8), lba: 21, size: 2048, flags: 2)
            + record(Array("empty.bin;1".utf8), lba: 24, size: 0)
            + record(Array("payload.bin;1".utf8), lba: 24, size: UInt32(payload.count))
        data.replaceSubrange((20 * block)..<(20 * block + records.count), with: records)
        let emptyDirectoryRecords = record([0], lba: 21, size: 2048, flags: 2)
            + record([1], lba: 20, size: 2048, flags: 2)
        data.replaceSubrange((21 * block)..<(21 * block + emptyDirectoryRecords.count), with: emptyDirectoryRecords)
        data.replaceSubrange((24 * block)..<(24 * block + payload.count), with: payload)
        let term = 17 * block; data[term] = 255
        data.replaceSubrange((term + 1)..<(term + 6), with: Data("CD001".utf8)); data[term + 6] = 1
        return data
    }

    private func record(_ identifier: [UInt8], lba: UInt32, size: UInt32, flags: UInt8 = 0) -> Data {
        let length = 33 + identifier.count + (identifier.count % 2 == 0 ? 1 : 0)
        var result = Data(count: length); result[0] = UInt8(length)
        put32(lba, &result, 2); put32BE(lba, &result, 6); put32(size, &result, 10); put32BE(size, &result, 14)
        result[25] = flags; put16(1, &result, 28); put16BE(1, &result, 30); result[32] = UInt8(identifier.count)
        result.replaceSubrange(33..<(33 + identifier.count), with: Data(identifier))
        return result
    }
    private func put16(_ value: UInt16, _ data: inout Data, _ o: Int) { data[o] = UInt8(truncatingIfNeeded: value); data[o + 1] = UInt8(truncatingIfNeeded: value >> 8) }
    private func put16BE(_ value: UInt16, _ data: inout Data, _ o: Int) { data[o] = UInt8(truncatingIfNeeded: value >> 8); data[o + 1] = UInt8(truncatingIfNeeded: value) }
    private func put32(_ value: UInt32, _ data: inout Data, _ o: Int) { for i in 0..<4 { data[o + i] = UInt8((value >> (8 * i)) & 255) } }
    private func put32BE(_ value: UInt32, _ data: inout Data, _ o: Int) { for i in 0..<4 { data[o + i] = UInt8((value >> (8 * (3 - i))) & 255) } }
}
