import XCTest
@testable import FlashPort

final class ExtractionPreflightTests: XCTestCase {
    private let block = 2048
    private final class Reader: ByteChunkReading {
        let data: Data
        init(_ data: Data) { self.data = data }
        var expectedByteCount: UInt64? { UInt64(data.count) }
        func readNextChunk(maxLength: Int) throws -> Data { Data() }
        func readSlice(at offset: UInt64, length: Int) throws -> Data? {
            guard offset <= UInt64(data.count), UInt64(length) <= UInt64(data.count) - offset else { return nil }
            return data.subdata(in: Int(offset)..<(Int(offset) + length))
        }
        func close() {}
    }
    private func source(_ image: Data) throws -> ExtractionSourceSession {
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let session = try ExtractionSourceSession(reader: Reader(image), report: report, totalByteCount: UInt64(image.count))
        XCTAssertEqual(session.enumerate(cancellation: InspectionCancellationToken()).status, .success)
        return session
    }
    private func uncommittedSource(_ image: Data) throws -> ExtractionSourceSession {
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        return try ExtractionSourceSession(reader: Reader(image), report: report, totalByteCount: UInt64(image.count))
    }
    private func image(fileName: String = "payload.bin;1") -> Data {
        var data = Data(count: 100 * block)
        let pvd = 16 * block
        data[pvd] = 1; data.replaceSubrange((pvd + 1)..<(pvd + 6), with: Data("CD001".utf8)); data[pvd + 6] = 1
        data.replaceSubrange((pvd + 40)..<(pvd + 48), with: Data("SOURCE  ".utf8))
        put32(100, &data, pvd + 80); put32BE(100, &data, pvd + 84)
        put16(1, &data, pvd + 120); put16BE(1, &data, pvd + 122)
        put16(1, &data, pvd + 124); put16BE(1, &data, pvd + 126)
        put16(2048, &data, pvd + 128); put16BE(2048, &data, pvd + 130)
        put32(1, &data, pvd + 132); put32BE(1, &data, pvd + 136)
        data[pvd + 156] = 34; put32(20, &data, pvd + 158); put32BE(20, &data, pvd + 162)
        put32(2048, &data, pvd + 166); put32BE(2048, &data, pvd + 170)
        data[pvd + 181] = 2; put16(1, &data, pvd + 184); put16BE(1, &data, pvd + 186)
        data[pvd + 188] = 1; data[pvd + 189] = 0; data[pvd + 881] = 1
        let records = record([0], lba: 20, size: 2048, flags: 2) + record([1], lba: 20, size: 2048, flags: 2)
            + record(Array(fileName.utf8), lba: 24, size: 5)
        data.replaceSubrange((20 * block)..<(20 * block + records.count), with: records)
        data.replaceSubrange((24 * block)..<(24 * block + 5), with: Data("abcde".utf8))
        let term = 17 * block; data[term] = 255; data.replaceSubrange((term + 1)..<(term + 6), with: Data("CD001".utf8)); data[term + 6] = 1
        return data
    }
    private func record(_ identifier: [UInt8], lba: UInt32, size: UInt32, flags: UInt8 = 0) -> Data {
        let length = 33 + identifier.count + (identifier.count % 2 == 0 ? 1 : 0)
        var result = Data(count: length); result[0] = UInt8(length)
        put32(lba, &result, 2); put32BE(lba, &result, 6); put32(size, &result, 10); put32BE(size, &result, 14)
        result[25] = flags; put16(1, &result, 28); put16BE(1, &result, 30); result[32] = UInt8(identifier.count)
        result.replaceSubrange(33..<(33 + identifier.count), with: Data(identifier)); return result
    }
    private func metadata() -> DestinationVolumeMetadata {
        DestinationVolumeMetadata(filesystemType: "FAT32", availableCapacity: 128 * 1024 * 1024,
            isReadOnly: false, isInternal: false, isLocal: true,
            isVolumeRoot: true, providerStatus: .notConfirmedUbiquitous)
    }
    private func put16(_ value: UInt16, _ data: inout Data, _ o: Int) { data[o] = UInt8(truncatingIfNeeded: value); data[o + 1] = UInt8(truncatingIfNeeded: value >> 8) }
    private func put16BE(_ value: UInt16, _ data: inout Data, _ o: Int) { data[o] = UInt8(truncatingIfNeeded: value >> 8); data[o + 1] = UInt8(truncatingIfNeeded: value) }
    private func put32(_ value: UInt32, _ data: inout Data, _ o: Int) { for i in 0..<4 { data[o + i] = UInt8((value >> (8 * i)) & 255) } }
    private func put32BE(_ value: UInt32, _ data: inout Data, _ o: Int) { for i in 0..<4 { data[o + i] = UInt8((value >> (8 * (3 - i))) & 255) } }

    func testCompleteInventoryStillBlocksWithoutSessionBoundSourceIdentity() throws {
        let sourceSession = try source(image())
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let destination = try ExtractionDestinationSession(destination: SelectedDestination(url: root.resolvingSymlinksInPath(), displayName: "test"))
        let probe = ExtractionProbeReport(outcome: .passed, progress: "test evidence", diagnostics: [],
                                          destinationSessionID: destination.sessionID)
        let report = ExtractionPreflight.evaluate(source: sourceSession, sourceURL: URL(fileURLWithPath: "/source/image.iso"),
            destination: destination, metadata: metadata(), probeReport: probe)
        XCTAssertFalse(report.isWriteReady, report.issues.map(\.message).joined(separator: "\n"))
        XCTAssertTrue(report.issues.contains { $0.kind == .sourceIdentityUnverified })
        XCTAssertNil(report.inventory)
        XCTAssertNil(report.requiredAllocatedBytes)
        let staleProbe = ExtractionProbeReport(outcome: .passed, progress: "old evidence", diagnostics: [], destinationSessionID: UUID())
        let stale = ExtractionPreflight.evaluate(source: sourceSession, sourceURL: URL(fileURLWithPath: "/source/image.iso"),
            destination: destination, metadata: metadata(), probeReport: staleProbe)
        XCTAssertFalse(stale.isWriteReady)
        XCTAssertTrue(stale.issues.contains { $0.kind == .writeCapabilityUnverified })
        destination.invalidate()
    }

    func testUnknownInternalMetadataRequiresIndependentRemovableEvidence() throws {
        let sourceSession = try source(image())
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let destination = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"))
        let unknownInternal = DestinationVolumeMetadata(filesystemType: "FAT32", availableCapacity: 128 * 1024 * 1024,
            isReadOnly: false, isInternal: nil, isRemovable: true, isLocal: true,
            isVolumeRoot: true, providerStatus: .notConfirmedUbiquitous)
        let withRemovableEvidence = ExtractionPreflight.evaluate(source: sourceSession,
            sourceURL: URL(fileURLWithPath: "/source/image.iso"), destination: destination,
            metadata: unknownInternal)
        XCTAssertFalse(withRemovableEvidence.issues.contains { $0.kind == .providerUncertain })

        let unknownWithoutEvidence = DestinationVolumeMetadata(filesystemType: "FAT32", availableCapacity: 128 * 1024 * 1024,
            isReadOnly: false, isInternal: nil, isLocal: true,
            isVolumeRoot: true, providerStatus: .notConfirmedUbiquitous)
        let withoutRemovableEvidence = ExtractionPreflight.evaluate(source: sourceSession,
            sourceURL: URL(fileURLWithPath: "/source/image.iso"), destination: destination,
            metadata: unknownWithoutEvidence)
        XCTAssertTrue(withoutRemovableEvidence.issues.contains { $0.kind == .providerUncertain })
        destination.invalidate()
    }

    func testUnknownAllocationReadOnlyRootAndSourceOverlapBlockReadiness() throws {
        let sourceSession = try source(image())
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let destination = try ExtractionDestinationSession(destination: SelectedDestination(url: root.resolvingSymlinksInPath(), displayName: "test"))
        let unknown = DestinationVolumeMetadata(filesystemType: "FAT32", availableCapacity: 100_000_000,
            isReadOnly: true, isInternal: false, isLocal: true, isVolumeRoot: false, providerStatus: .unavailable)
        let report = ExtractionPreflight.evaluate(source: sourceSession, sourceURL: root.appendingPathComponent("image.iso"),
            destination: destination, metadata: unknown)
        XCTAssertFalse(report.isWriteReady)
        XCTAssertTrue(report.issues.contains { $0.kind == .sourceDestinationOverlap })
        XCTAssertTrue(report.issues.contains { $0.kind == .readOnly })
        XCTAssertTrue(report.issues.contains { $0.kind == .destinationNotRoot })
        XCTAssertTrue(report.issues.contains { $0.kind == .providerUncertain })
        destination.invalidate()
    }

    func testFatMaximumFileSizeAndExistingPlannedPathAreReported() throws {
        XCTAssertEqual(ExtractionPreflight.fatMaximumFileSize, 4_294_967_295)
        let sourceSession = try source(image())
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        try Data("do not overwrite".utf8).write(to: root.appendingPathComponent("payload.bin"))
        defer { try? FileManager.default.removeItem(at: root) }
        let destination = try ExtractionDestinationSession(destination: SelectedDestination(url: root.resolvingSymlinksInPath(), displayName: "test"))
        let report = ExtractionPreflight.evaluate(source: sourceSession, sourceURL: URL(fileURLWithPath: "/source/image.iso"), destination: destination,
            metadata: DestinationVolumeMetadata(filesystemType: "FAT32", availableCapacity: 128 * 1024 * 1024,
                reportedMaximumFileSize: 4, isReadOnly: false,
                isInternal: false, isLocal: true, isVolumeRoot: true, providerStatus: .notConfirmedUbiquitous))
        XCTAssertFalse(report.isWriteReady)
        XCTAssertTrue(report.issues.contains { $0.kind == .fileTooLarge })
        XCTAssertTrue(report.issues.contains { $0.kind == .existingPath })
        XCTAssertNil(report.inventory)
        destination.invalidate()
    }

    func testCancellationDoesNotPublishAnInventory() throws {
        let sourceSession = try source(image())
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let destination = try ExtractionDestinationSession(destination: SelectedDestination(url: root.resolvingSymlinksInPath(), displayName: "test"))
        let token = InspectionCancellationToken(); token.cancel()
        let report = ExtractionPreflight.evaluate(source: sourceSession, sourceURL: URL(fileURLWithPath: "/source/image.iso"), destination: destination,
                                                  metadata: metadata(), cancellation: token)
        XCTAssertFalse(report.isWriteReady)
        XCTAssertNil(report.inventory)
        XCTAssertTrue(report.issues.contains { $0.kind == .cancelled })
        destination.invalidate()
    }

    func testUnknownAllocationUnitAndInsufficientCapacityBlockStrictReadiness() throws {
        let sourceSession = try source(image())
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let destination = try ExtractionDestinationSession(destination: SelectedDestination(url: root.resolvingSymlinksInPath(), displayName: "test"))
        let unknownDestination = try ExtractionDestinationSession(destination: SelectedDestination(url: root.resolvingSymlinksInPath(), displayName: "test"),
            operations: ExtractionDestinationSessionTests.FailingMkdirOperations(reportsUnknownAllocationUnit: true))
        let unknownUnit = DestinationVolumeMetadata(filesystemType: "exFAT", availableCapacity: 100_000_000,
            isReadOnly: false, isInternal: false, isLocal: true, isVolumeRoot: true, providerStatus: .notConfirmedUbiquitous)
        let unknownReport = ExtractionPreflight.evaluate(source: sourceSession, sourceURL: URL(fileURLWithPath: "/source/image.iso"),
            destination: unknownDestination, metadata: unknownUnit)
        XCTAssertFalse(unknownReport.isWriteReady)
        XCTAssertTrue(unknownReport.issues.contains { $0.kind == .allocationUnitUnknown })
        unknownDestination.invalidate()
        let lowCapacity = DestinationVolumeMetadata(filesystemType: "FAT32", availableCapacity: 1024,
            isReadOnly: false, isInternal: false, isLocal: true,
            isVolumeRoot: true, providerStatus: .notConfirmedUbiquitous)
        let capacityReport = ExtractionPreflight.evaluate(source: sourceSession, sourceURL: URL(fileURLWithPath: "/source/image.iso"),
            destination: destination, metadata: lowCapacity)
        XCTAssertFalse(capacityReport.isWriteReady)
        XCTAssertTrue(capacityReport.issues.contains { $0.kind == .capacityInsufficient })
        let insufficientMetadata = DestinationVolumeMetadata(filesystemType: "FAT32", availableCapacity: 1024,
            isReadOnly: false, isInternal: false, isLocal: true,
            isVolumeRoot: true, providerStatus: .notConfirmedUbiquitous)
        let insufficient = ExtractionPreflight.evaluate(source: sourceSession, sourceURL: URL(fileURLWithPath: "/source/image.iso"),
            destination: destination, metadata: insufficientMetadata)
        XCTAssertFalse(insufficient.isWriteReady)
        XCTAssertTrue(insufficient.issues.contains { $0.kind == .capacityInsufficient })
        XCTAssertNil(insufficient.inventory)
        destination.invalidate()
    }

    func testUnsafeWindowsPortableComponentIsRejected() throws {
        let sourceSession = try source(image(fileName: "bad?.txt;1"))
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let destination = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"))
        let report = ExtractionPreflight.evaluate(source: sourceSession, sourceURL: URL(fileURLWithPath: "/source/image.iso"), destination: destination, metadata: metadata())
        XCTAssertFalse(report.isWriteReady)
        XCTAssertTrue(report.issues.contains { $0.kind == .unsafeDestinationName })
        XCTAssertNil(report.inventory)
        destination.invalidate()
    }

    func testMalformedPartialSourceInventoryIsNeverPublished() throws {
        var malformed = image()
        put32(150, &malformed, 20 * block + 68 + 2)
        put32BE(150, &malformed, 20 * block + 68 + 6)
        let sourceSession = try uncommittedSource(malformed)
        XCTAssertEqual(sourceSession.enumerate(cancellation: InspectionCancellationToken()).status, .malformed)
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let destination = try ExtractionDestinationSession(destination: SelectedDestination(url: root.resolvingSymlinksInPath(), displayName: "test"))
        let report = ExtractionPreflight.evaluate(source: sourceSession, sourceURL: URL(fileURLWithPath: "/source/image.iso"), destination: destination, metadata: metadata())
        XCTAssertFalse(report.isWriteReady)
        XCTAssertNil(report.inventory)
        XCTAssertNil(report.requiredAllocatedBytes)
        XCTAssertTrue(report.issues.contains { $0.kind == .sourceEnumeration })
        destination.invalidate()
    }
}


