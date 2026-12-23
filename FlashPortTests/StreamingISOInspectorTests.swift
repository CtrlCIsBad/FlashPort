import CryptoKit
import XCTest
@testable import FlashPort

final class StreamingISOInspectorTests: XCTestCase {
    private final class ProgressRecorder: @unchecked Sendable {
        struct Event: Equatable, Sendable {
            let bytesRead: UInt64
            let totalBytes: UInt64?
        }

        private let lock = NSLock()
        private var recordedEvents: [Event] = []

        func record(bytesRead: UInt64, totalBytes: UInt64?) {
            lock.lock()
            recordedEvents.append(Event(bytesRead: bytesRead, totalBytes: totalBytes))
            lock.unlock()
        }

        var events: [Event] {
            lock.lock()
            defer { lock.unlock() }
            return recordedEvents
        }
    }

    private final class MockChunkReader: ByteChunkReading {
        let expectedByteCount: UInt64?
        private let totalStreamBytes: UInt64
        private let fillByte: UInt8
        private let customData: Data?
        private let failAfterBytes: UInt64?
        private let injectedError: Error
        private let cancelAfterChunks: Int?
        private let tokenToCancel: InspectionCancellationToken?

        private var offset: UInt64 = 0
        private var chunksRead = 0
        private(set) var sliceReadOffsets: [UInt64] = []
        private(set) var isClosed = false

        init(
            data: Data,
            expectedByteCount: UInt64? = nil,
            failAfterBytes: UInt64? = nil,
            injectedError: Error = FlashPortError.fileReadFailed(reason: "Injected I/O error"),
            cancelAfterChunks: Int? = nil,
            tokenToCancel: InspectionCancellationToken? = nil
        ) {
            self.customData = data
            self.totalStreamBytes = UInt64(data.count)
            self.fillByte = 0
            self.expectedByteCount = expectedByteCount ?? UInt64(data.count)
            self.failAfterBytes = failAfterBytes
            self.injectedError = injectedError
            self.cancelAfterChunks = cancelAfterChunks
            self.tokenToCancel = tokenToCancel
        }

        /// Simulates a large logical input without allocating the entire buffer in memory.
        init(
            logicalByteCount: UInt64,
            fillByte: UInt8,
            expectedByteCount: UInt64? = nil
        ) {
            self.customData = nil
            self.totalStreamBytes = logicalByteCount
            self.fillByte = fillByte
            self.expectedByteCount = expectedByteCount ?? logicalByteCount
            self.failAfterBytes = nil
            self.injectedError = FlashPortError.fileReadFailed(reason: "Unused")
            self.cancelAfterChunks = nil
            self.tokenToCancel = nil
        }

        func readNextChunk(maxLength: Int) throws -> Data {
            if let failAfterBytes, offset >= failAfterBytes {
                throw injectedError
            }

            if offset >= totalStreamBytes {
                return Data()
            }

            let remaining = totalStreamBytes - offset
            let count = Int(min(UInt64(maxLength), remaining))

            let chunk: Data
            if let customData {
                let start = Int(offset)
                chunk = customData.subdata(in: start..<(start + count))
            } else {
                chunk = Data(repeating: fillByte, count: count)
            }

            offset += UInt64(count)
            chunksRead += 1

            if let cancelAfterChunks, chunksRead >= cancelAfterChunks {
                tokenToCancel?.cancel()
            }

            return chunk
        }

        func readSlice(at sliceOffset: UInt64, length: Int) throws -> Data? {
            sliceReadOffsets.append(sliceOffset)
            guard let customData, sliceOffset + UInt64(length) <= UInt64(customData.count) else {
                return nil
            }
            let start = Int(sliceOffset)
            return customData.subdata(in: start..<(start + length))
        }

        func close() {
            isClosed = true
        }
    }

    private final class MockSecurityAccess: SecurityScopedAccessing, @unchecked Sendable {
        var allow = true
        private(set) var startCount = 0
        private(set) var stopCount = 0
        private(set) var startedURLs: [URL] = []
        private(set) var stoppedURLs: [URL] = []
        private(set) var activeURLs = Set<URL>()

        func startAccessing(_ url: URL) -> Bool {
            startCount += 1
            startedURLs.append(url)
            if allow { activeURLs.insert(url) }
            return allow
        }

        func stopAccessing(_ url: URL) {
            stopCount += 1
            stoppedURLs.append(url)
            activeURLs.remove(url)
        }

        func isActive(_ url: URL) -> Bool { activeURLs.contains(url) }
    }

    private final class MockISOFileCoordinator: ISOFileCoordinating, @unchecked Sendable {
        let accessorURL: URL
        let executesAccessor: Bool
        let coordinationError: NSError?
        let onCoordinate: (URL) -> Void
        let onAccessor: (URL) -> Void

        init(
            accessorURL: URL,
            executesAccessor: Bool = true,
            coordinationError: NSError? = nil,
            onCoordinate: @escaping (URL) -> Void,
            onAccessor: @escaping (URL) -> Void = { _ in }
        ) {
            self.accessorURL = accessorURL
            self.executesAccessor = executesAccessor
            self.coordinationError = coordinationError
            self.onCoordinate = onCoordinate
            self.onAccessor = onAccessor
        }

        func coordinateReadingItem(at url: URL, accessor: (URL) -> Void) -> NSError? {
            onCoordinate(url)
            if executesAccessor {
                onAccessor(accessorURL)
                accessor(accessorURL)
            }
            return coordinationError
        }

        func cancel() {}
    }

    private final class MockISOFileDownloader: ISOFileDownloading, @unchecked Sendable {
        let states: [ISOCloudDownloadState]
        let onRequest: (URL) -> Void
        let onStateRead: (URL, Int) -> Void
        private(set) var requestCount = 0
        private(set) var stateReadCount = 0
        private(set) var latestState: ISOCloudDownloadState?

        init(
            states: [ISOCloudDownloadState],
            onRequest: @escaping (URL) -> Void = { _ in },
            onStateRead: @escaping (URL, Int) -> Void = { _, _ in }
        ) {
            self.states = states
            self.onRequest = onRequest
            self.onStateRead = onStateRead
        }

        func requestDownload(at url: URL) throws {
            requestCount += 1
            onRequest(url)
        }

        func downloadState(at url: URL) throws -> ISOCloudDownloadState {
            stateReadCount += 1
            guard !states.isEmpty else { return .unavailable }
            let index = min(stateReadCount - 1, states.count - 1)
            let state = states[index]
            latestState = state
            onStateRead(url, stateReadCount)
            return state
        }
    }

    private struct MockISOFileMetadataReader: ISOFileMetadataReading {
        let iCloudMetadataUnavailable: Bool
        let volumeMetadataUnavailable: Bool
        var fileTypeMetadataUnavailable = false
        var fileTypeStatusUnavailable = false
        var reportsPackage = false
        var iCloudStatusUnavailable = false
        var iCloudClassificationOverride: ISOCloudClassification?

        func fileTypeValues(for url: URL) throws -> ISOFileTypeMetadata {
            if reportsPackage {
                return ISOFileTypeMetadata(isDirectory: false, isPackage: true, isRegularFile: false)
            }
            if fileTypeMetadataUnavailable {
                throw NSError(
                    domain: NSCocoaErrorDomain,
                    code: NSFileReadNoPermissionError,
                    userInfo: [NSLocalizedDescriptionKey: "File type metadata unavailable"]
                )
            }
            if fileTypeStatusUnavailable {
                return ISOFileTypeMetadata()
            }
            return try SystemISOFileMetadataReader().fileTypeValues(for: url)
        }

        func iCloudValues(for url: URL) throws -> ISOFileICloudMetadata {
            if iCloudMetadataUnavailable {
                throw NSError(
                    domain: NSCocoaErrorDomain,
                    code: NSFileReadNoPermissionError,
                    userInfo: [NSLocalizedDescriptionKey: "Optional iCloud metadata unavailable"]
                )
            }
            if iCloudStatusUnavailable {
                return ISOFileICloudMetadata(classification: .unknown, downloadingStatus: nil)
            }
            if let iCloudClassificationOverride {
                return ISOFileICloudMetadata(
                    classification: iCloudClassificationOverride,
                    downloadingStatus: nil
                )
            }
            return try SystemISOFileMetadataReader().iCloudValues(for: url)
        }

        func volumeValues(for url: URL) throws -> URLResourceValues {
            if volumeMetadataUnavailable {
                throw NSError(
                    domain: NSCocoaErrorDomain,
                    code: NSFileReadNoPermissionError,
                    userInfo: [NSLocalizedDescriptionKey: "Optional volume metadata unavailable"]
                )
            }
            return try SystemISOFileMetadataReader().volumeValues(for: url)
        }
    }

    private final class MockISOFileReadProbe: ISOFileReadProbing, @unchecked Sendable {
        let error: Error?
        private(set) var probedURL: URL?

        init(error: Error? = nil) {
            self.error = error
        }

        func probe(at url: URL) throws {
            probedURL = url
            if let error { throw error }
        }
    }

    func testStreamingSHA256MatchesKnownASCIIVectorAcrossTinyChunkBoundaries() {
        let data = Data("abc".utf8)
        let reader = MockChunkReader(data: data)
        let token = InspectionCancellationToken()

        let progressEvents = ProgressRecorder()
        let report = StreamingISOInspector.inspect(
            reader: reader,
            filename: "abc.iso",
            providerLabel: nil,
            cancellation: token,
            chunkSize: 1
        ) { bytesRead, _ in
            progressEvents.record(bytesRead: bytesRead, totalBytes: nil)
        }

        XCTAssertEqual(report.outcome, .completed)
        XCTAssertEqual(
            report.sha256Hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        )
        XCTAssertEqual(report.bytesRead, 3)
        XCTAssertEqual(progressEvents.events.map(\.bytesRead), [0, 1, 2, 3])
        XCTAssertTrue(reader.isClosed)
    }

    func testEndToEndSourceAnalysisSelectsISOViewAndIgnoresMalformedUnrelatedMBRForFilesystemReading() throws {
        var image = makeCompatibilityISOFixture()
        // A malformed MBR finding is independent of the valid ISO 9660 descriptor sequence.
        image[510] = 0x55
        image[511] = 0xAA
        image[446] = 0x42
        image[450] = 0x83
        writeUInt32LE(1, into: &image, at: 454)
        writeUInt32LE(10, into: &image, at: 458)

        let reader = MockChunkReader(data: image)
        let report = StreamingISOInspector.inspect(reader: reader, filename: "integration.iso",
            providerLabel: nil, cancellation: InspectionCancellationToken())

        XCTAssertEqual(report.outcome, .completed)
        XCTAssertNotNil(report.sha256Hex)
        XCTAssertEqual(report.structuralReport?.findings.first { $0.kind == .mbr }?.status, .malformedOrTruncated)
        let source = try XCTUnwrap(report.compatibilitySourceAnalysis)
        XCTAssertEqual(source.inventory.enumerationStatus, .success)
        XCTAssertEqual(source.inventory.filesystem, .iso9660(view: .primary))
        XCTAssertEqual(source.isoEnumerationStatus, .success)
        XCTAssertNil(source.udfEnumerationStatus, "UDF enumeration is skipped after selecting the complete ISO view.")
        XCTAssertFalse(reader.sliceReadOffsets.contains(UInt64(256 * 2048)), "The UDF anchor must not be read after ISO selection.")
        XCTAssertTrue(source.efiCandidates.isEmpty)
        XCTAssertEqual(source.osIdentification?.distribution, .unknown)
        XCTAssertTrue(reader.isClosed)
    }

    func testStreamingLargeLogicalInputDoesNotBufferWholeFileAndComputesExactDigest() {
        let logicalBytes: UInt64 = 12_000_000 // ~11.4 MiB logical stream
        let reader = MockChunkReader(logicalByteCount: logicalBytes, fillByte: 0x5A)
        let token = InspectionCancellationToken()

        let reportedTotals = ProgressRecorder()
        let report = StreamingISOInspector.inspect(
            reader: reader,
            filename: "large.iso",
            providerLabel: nil,
            cancellation: token,
            chunkSize: 524_288
        ) { bytesRead, totalBytes in
            reportedTotals.record(bytesRead: bytesRead, totalBytes: totalBytes)
        }

        // Compute expected SHA-256 independently
        var expectedHasher = SHA256()
        let block = Data(repeating: 0x5A, count: 1_000_000)
        for _ in 0..<12 {
            expectedHasher.update(data: block)
        }
        let expectedHex = expectedHasher.finalize().map { String(format: "%02x", $0) }.joined()

        XCTAssertEqual(report.outcome, .completed)
        XCTAssertEqual(report.bytesRead, logicalBytes)
        XCTAssertEqual(report.sha256Hex, expectedHex)
        XCTAssertTrue(reportedTotals.events.allSatisfy { $0.totalBytes == logicalBytes })
        XCTAssertEqual(reportedTotals.events.first?.bytesRead, 0)
        XCTAssertEqual(reportedTotals.events.last?.bytesRead, logicalBytes)
        XCTAssertEqual(report.structuralReport?.inspectedHeaderBytes, ISOStructureParser.recommendedHeaderWindowBytes)
        XCTAssertTrue(reader.isClosed)
    }

    func testEmptyInputFailsWithNoFinalDigest() {
        let reader = MockChunkReader(data: Data())
        let token = InspectionCancellationToken()

        let report = StreamingISOInspector.inspect(
            reader: reader,
            filename: "empty.iso",
            providerLabel: nil,
            cancellation: token
        )

        XCTAssertEqual(report.outcome, .failed)
        XCTAssertNil(report.sha256Hex)
        XCTAssertEqual(report.bytesRead, 0)
        XCTAssertEqual(report.structuralReport?.overallStatus, .malformedOrTruncated)
        XCTAssertTrue(reader.isClosed)
    }

    func testCancellationStopsStreamAndProducesNoFinalDigest() {
        let data = PayloadGenerator.makeDeterministicPayload(byteCount: 65_536)
        let token = InspectionCancellationToken()
        let reader = MockChunkReader(
            data: data,
            cancelAfterChunks: 2,
            tokenToCancel: token
        )

        let report = StreamingISOInspector.inspect(
            reader: reader,
            filename: "cancelled.iso",
            providerLabel: nil,
            cancellation: token,
            chunkSize: 4096
        )

        XCTAssertEqual(report.outcome, .cancelled)
        XCTAssertNil(report.sha256Hex)
        XCTAssertLessThan(report.bytesRead, UInt64(data.count))
        XCTAssertTrue(reader.isClosed)
    }

    func testInjectedReadFailureProducesNoFinalDigest() {
        let data = PayloadGenerator.makeDeterministicPayload(byteCount: 32_768)
        let token = InspectionCancellationToken()
        let reader = MockChunkReader(
            data: data,
            failAfterBytes: 8192,
            injectedError: NSError(domain: NSPOSIXErrorDomain, code: Int(EIO))
        )

        let report = StreamingISOInspector.inspect(
            reader: reader,
            filename: "disconnect.iso",
            providerLabel: nil,
            cancellation: token,
            chunkSize: 4096
        )

        XCTAssertEqual(report.outcome, .failed)
        XCTAssertNil(report.sha256Hex)
        XCTAssertEqual(report.bytesRead, 8192)
        XCTAssertNotNil(report.errorDescription)
        XCTAssertTrue(reader.isClosed)
    }

    func testIncompleteShortReadFailsWithoutPublishingDigest() {
        let partialData = PayloadGenerator.makeDeterministicPayload(byteCount: 4096)
        let reader = MockChunkReader(data: partialData, expectedByteCount: 8192)
        let token = InspectionCancellationToken()

        let report = StreamingISOInspector.inspect(
            reader: reader,
            filename: "short.iso",
            providerLabel: nil,
            cancellation: token,
            chunkSize: 1024
        )

        XCTAssertEqual(report.outcome, .failed)
        XCTAssertNil(report.sha256Hex)
        XCTAssertEqual(report.bytesRead, 4096)
        XCTAssertTrue(report.errorDescription?.contains("Incomplete read") == true)
        XCTAssertTrue(reader.isClosed)
    }

    func testSystemISOInspectionServiceValidatesAndInspectsLocalISOFile() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FlashPortM1Tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let isoURL = tempDir.appendingPathComponent("sample.iso", isDirectory: false)
        var isoBytes = Data(count: 40_960)
        isoBytes[32_768] = 1
        isoBytes.replaceSubrange(32_769..<32_774, with: Data("CD001".utf8))
        isoBytes[32_774] = 1
        var volumeIdentifier = Data(repeating: 0x20, count: 32)
        let volumeIdentifierText = Data("FLASHPORT_TEST".utf8)
        volumeIdentifier.replaceSubrange(0..<volumeIdentifierText.count, with: volumeIdentifierText)
        isoBytes.replaceSubrange(32_808..<32_840, with: volumeIdentifier)
        // Volume space size = 20 blocks (LSB + MSB)
        isoBytes[32_768 + 80] = 20
        isoBytes[32_768 + 87] = 20
        // Volume set size = 1, volume sequence = 1 (LSB + MSB)
        isoBytes[32_768 + 120] = 1
        isoBytes[32_768 + 123] = 1
        isoBytes[32_768 + 124] = 1
        isoBytes[32_768 + 127] = 1
        // Logical block size = 2048 (LSB + MSB)
        isoBytes[32_768 + 128] = 0x00
        isoBytes[32_768 + 129] = 0x08
        isoBytes[32_768 + 130] = 0x08
        isoBytes[32_768 + 131] = 0x00
        writeUInt32LE(10, into: &isoBytes, at: 32_768 + 132)
        writeUInt32BE(10, into: &isoBytes, at: 32_768 + 136)
        // Root directory record minimum length + File Structure Version
        isoBytes[32_768 + 156] = 34
        writeUInt32LE(1, into: &isoBytes, at: 32_768 + 158)
        writeUInt32BE(1, into: &isoBytes, at: 32_768 + 162)
        writeUInt32LE(2048, into: &isoBytes, at: 32_768 + 166)
        writeUInt32BE(2048, into: &isoBytes, at: 32_768 + 170)
        isoBytes[32_768 + 181] = 0x02
        writeUInt16LE(1, into: &isoBytes, at: 32_768 + 184)
        writeUInt16BE(1, into: &isoBytes, at: 32_768 + 186)
        isoBytes[32_768 + 188] = 1
        isoBytes[32_768 + 189] = 0
        isoBytes[32_768 + 881] = 1
        isoBytes[34_816] = 255
        isoBytes.replaceSubrange(34_817..<34_822, with: Data("CD001".utf8))
        isoBytes[34_822] = 1
        try isoBytes.write(to: isoURL)

        let badFileURL = tempDir.appendingPathComponent("notes.txt", isDirectory: false)
        try Data("not an iso".utf8).write(to: badFileURL)

        let security = MockSecurityAccess()
        let downloader = MockISOFileDownloader(states: [])
        let service = SystemISOInspectionService(
            securityAccess: security,
            fileDownloader: downloader,
            metadataReader: MockISOFileMetadataReader(
                iCloudMetadataUnavailable: false,
                volumeMetadataUnavailable: false,
                iCloudClassificationOverride: .local
            )
        )

        // Reject unsupported file type
        XCTAssertThrowsError(try service.validateSelectedISO(at: badFileURL)) { error in
            if case FlashPortError.unsupportedFileType = error {
                // Expected
            } else {
                XCTFail("Expected unsupportedFileType, got \(error)")
            }
        }

        // Validate and inspect .iso
        let metadata = try service.validateSelectedISO(at: isoURL)
        XCTAssertEqual(metadata.filename, "sample.iso")
        XCTAssertNil(metadata.exactByteCount)
        XCTAssertFalse(metadata.requiresDownload)

        let report = service.inspectISO(
            metadata: metadata,
            cancellation: InspectionCancellationToken(),
            onStageChange: { stage in
                if case .inspecting = stage {
                    XCTAssertTrue(security.isActive(isoURL), "Security scope must remain active while bytes are read")
                }
            }
        )

        XCTAssertEqual(report.outcome, .completed)
        XCTAssertEqual(report.sha256Hex, IntegrityVerifier.sha256Hex(for: isoBytes))
        XCTAssertEqual(report.structuralReport?.overallStatus, .recognized)
        // Security scope balanced across validate bad (1) + validate iso (1) + inspect (1)
        XCTAssertEqual(security.startCount, 3)
        XCTAssertEqual(security.stopCount, 3)
        XCTAssertEqual(downloader.requestCount, 0)
        XCTAssertEqual(downloader.stateReadCount, 0)
        XCTAssertEqual(metadata.cloudClassification, .local)
    }

    func testUnavailableCloudStatusDuringSelectionIsNotTreatedAsDownloaded() {
        XCTAssertTrue(
            SystemISOInspectionService.requiresDownload(isCloudBacked: true, status: nil),
            "A missing initial status must be treated as requiring download-state verification."
        )
        XCTAssertFalse(SystemISOInspectionService.requiresDownload(isCloudBacked: false, status: nil))
        XCTAssertFalse(SystemISOInspectionService.requiresDownload(isCloudBacked: true, status: .current))
        XCTAssertFalse(SystemISOInspectionService.requiresDownload(isCloudBacked: true, status: .downloaded))
    }

    func testValidationSucceedsWhenOptionalVolumeMetadataIsUnavailable() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FlashPortOptionalVolume-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let isoURL = tempDir.appendingPathComponent("volume-unavailable.iso")
        let bytes = Data("valid local ISO selection".utf8)
        try bytes.write(to: isoURL)

        let service = SystemISOInspectionService(
            securityAccess: MockSecurityAccess(),
            metadataReader: MockISOFileMetadataReader(
                iCloudMetadataUnavailable: false,
                volumeMetadataUnavailable: true
            )
        )

        let metadata = try service.validateSelectedISO(at: isoURL)

        XCTAssertEqual(metadata.url, isoURL)
        XCTAssertEqual(metadata.filename, isoURL.lastPathComponent)
        XCTAssertNil(metadata.exactByteCount)
        XCTAssertNil(metadata.providerLabel)
    }

    func testValidationDoesNotTreatUnavailableICloudMetadataAsConfirmedLocal() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FlashPortOptionalICloud-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let isoURL = tempDir.appendingPathComponent("icloud-unavailable.iso")
        let bytes = Data("valid local ISO selection".utf8)
        try bytes.write(to: isoURL)

        let security = MockSecurityAccess()
        let service = SystemISOInspectionService(
            securityAccess: security,
            metadataReader: MockISOFileMetadataReader(
                iCloudMetadataUnavailable: true,
                volumeMetadataUnavailable: false
            )
        )

        XCTAssertThrowsError(try service.validateSelectedISO(at: isoURL)) { error in
            guard let flashError = error as? FlashPortError,
                  case .fileReadFailed(let reason) = flashError else {
                return XCTFail("Expected optional iCloud metadata failure, got \(error)")
            }
            XCTAssertTrue(reason.contains("Optional iCloud metadata unavailable"))
        }
        XCTAssertEqual(security.startedURLs, [isoURL])
        XCTAssertEqual(security.stoppedURLs, [isoURL])
        XCTAssertFalse(security.isActive(isoURL))
    }

    func testValidationRejectsKnownDirectoryWithISOExtension() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FlashPortInvalidISOSelection-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let directoryURL = tempDir.appendingPathComponent("directory.iso", isDirectory: true)
        try FileManager.default.createDirectory(at: directoryURL, withIntermediateDirectories: true)
        let service = SystemISOInspectionService(securityAccess: MockSecurityAccess())

        XCTAssertThrowsError(try service.validateSelectedISO(at: directoryURL)) { error in
            guard case FlashPortError.unsupportedFileType = error else {
                return XCTFail("Expected unsupportedFileType for an ISO-named directory, got \(error)")
            }
        }
    }

    func testValidationRejectsKnownPackageWithISOExtension() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FlashPortInvalidPackageSelection-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let packageURL = tempDir.appendingPathComponent("package.iso")
        try Data("readable content".utf8).write(to: packageURL)
        let service = SystemISOInspectionService(
            securityAccess: MockSecurityAccess(),
            metadataReader: MockISOFileMetadataReader(
                iCloudMetadataUnavailable: false,
                volumeMetadataUnavailable: false,
                reportsPackage: true
            )
        )

        XCTAssertThrowsError(try service.validateSelectedISO(at: packageURL)) { error in
            guard case FlashPortError.unsupportedFileType = error else {
                return XCTFail("Expected unsupportedFileType for an ISO-named package, got \(error)")
            }
        }
    }

    func testValidationFailsClearlyWhenFileTypeCannotBeEstablished() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FlashPortUnknownFileType-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let isoURL = tempDir.appendingPathComponent("unknown-type.iso")
        try Data("readable content".utf8).write(to: isoURL)
        let service = SystemISOInspectionService(
            securityAccess: MockSecurityAccess(),
            metadataReader: MockISOFileMetadataReader(
                iCloudMetadataUnavailable: false,
                volumeMetadataUnavailable: false,
                fileTypeStatusUnavailable: true
            )
        )

        XCTAssertThrowsError(try service.validateSelectedISO(at: isoURL)) { error in
            guard case FlashPortError.providerUnavailable(let reason) = error else {
                return XCTFail("Expected providerUnavailable when file type is unknown, got \(error)")
            }
            XCTAssertTrue(reason.contains("could not confirm"))
        }
    }

    func testValidationContinuesToICloudMetadataWhenFileTypeLookupFailsAfterSuccessfulProbe() {
        let pickedURL = URL(fileURLWithPath: "/provider/metadata-unavailable.iso")
        let coordinatedURL = URL(fileURLWithPath: "/coordinated/metadata-unavailable.iso")
        let security = MockSecurityAccess()
        let probe = MockISOFileReadProbe()
        let coordinator = MockISOFileCoordinator(accessorURL: coordinatedURL, onCoordinate: { _ in })
        let service = SystemISOInspectionService(
            securityAccess: security,
            coordinatorFactory: { coordinator },
            metadataReader: MockISOFileMetadataReader(
                iCloudMetadataUnavailable: true,
                volumeMetadataUnavailable: false,
                fileTypeMetadataUnavailable: true
            ),
            readProbe: probe
        )

        XCTAssertThrowsError(try service.validateSelectedISO(at: pickedURL)) { error in
            guard case FlashPortError.fileReadFailed(let reason) = error else {
                return XCTFail("Expected the subsequent iCloud metadata failure, got \(error)")
            }
            XCTAssertTrue(reason.contains("Optional iCloud metadata unavailable"))
            XCTAssertFalse(reason.contains("File type metadata unavailable"))
        }
        XCTAssertEqual(probe.probedURL, coordinatedURL)
        XCTAssertEqual(security.startedURLs, [pickedURL])
        XCTAssertEqual(security.stoppedURLs, [pickedURL])
        XCTAssertFalse(security.isActive(pickedURL))
    }

    func testValidationAcceptsUnknownICloudClassificationAfterSuccessfulReadProbe() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FlashPortUnknownICloudStatus-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let isoURL = tempDir.appendingPathComponent("unknown-cloud-status.iso")
        try Data("readable content".utf8).write(to: isoURL)
        let service = SystemISOInspectionService(
            securityAccess: MockSecurityAccess(),
            metadataReader: MockISOFileMetadataReader(
                iCloudMetadataUnavailable: false,
                volumeMetadataUnavailable: false,
                iCloudStatusUnavailable: true
            )
        )

        let metadata = try service.validateSelectedISO(at: isoURL)

        XCTAssertEqual(metadata.cloudClassification, .unknown)
        XCTAssertTrue(metadata.requiresDownload)
        XCTAssertNil(metadata.providerLabel)
    }

    func testValidationOpensCoordinatedURLAndRetainsPickedURL() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FlashPortValidationCoordination-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let pickedURL = tempDir.appendingPathComponent("picked.iso")
        let coordinatedURL = tempDir.appendingPathComponent("coordinated.iso")
        let coordinatedBytes = Data("metadata from coordinated file".utf8)
        try coordinatedBytes.write(to: coordinatedURL)

        let security = MockSecurityAccess()
        var coordinatedInput: URL?
        var wasScopedDuringCoordination = false
        var accessorURL: URL?
        var wasScopedDuringAccessor = false
        let coordinator = MockISOFileCoordinator(
            accessorURL: coordinatedURL,
            onCoordinate: { url in
                coordinatedInput = url
                wasScopedDuringCoordination = security.isActive(pickedURL)
            },
            onAccessor: { url in
                accessorURL = url
                wasScopedDuringAccessor = security.isActive(pickedURL)
            }
        )
        let service = SystemISOInspectionService(
            securityAccess: security,
            coordinatorFactory: { coordinator }
        )

        let metadata = try service.validateSelectedISO(at: pickedURL)

        XCTAssertEqual(coordinatedInput, pickedURL)
        XCTAssertEqual(accessorURL, coordinatedURL)
        XCTAssertNil(metadata.exactByteCount)
        XCTAssertEqual(metadata.url, pickedURL)
        XCTAssertTrue(wasScopedDuringCoordination)
        XCTAssertTrue(wasScopedDuringAccessor)
        XCTAssertEqual(security.startedURLs, [pickedURL])
        XCTAssertEqual(security.stoppedURLs, [pickedURL])
        XCTAssertFalse(security.isActive(pickedURL))
    }

    func testValidationMapsCoordinatorErrorAndReleasesSecurityScope() {
        let pickedURL = URL(fileURLWithPath: "/provider/coordinator-error.iso")
        let coordinationError = NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(EIO),
            userInfo: [NSLocalizedDescriptionKey: "coordinated metadata read failed"]
        )
        let security = MockSecurityAccess()
        let coordinator = MockISOFileCoordinator(
            accessorURL: pickedURL,
            executesAccessor: false,
            coordinationError: coordinationError,
            onCoordinate: { _ in }
        )
        let service = SystemISOInspectionService(
            securityAccess: security,
            coordinatorFactory: { coordinator }
        )

        XCTAssertThrowsError(try service.validateSelectedISO(at: pickedURL)) { error in
            XCTAssertEqual(
                error as? FlashPortError,
                .fileReadFailed(reason: "coordinated metadata read failed (\(NSPOSIXErrorDomain) code \(Int(EIO)))")
            )
        }
        XCTAssertEqual(security.startedURLs, [pickedURL])
        XCTAssertEqual(security.stoppedURLs, [pickedURL])
        XCTAssertFalse(security.isActive(pickedURL))
    }

    func testValidationFailsWhenCoordinatorDoesNotInvokeAccessorAndReleasesScope() {
        let pickedURL = URL(fileURLWithPath: "/provider/no-accessor.iso")
        let security = MockSecurityAccess()
        let coordinator = MockISOFileCoordinator(
            accessorURL: pickedURL,
            executesAccessor: false,
            onCoordinate: { _ in }
        )
        let service = SystemISOInspectionService(
            securityAccess: security,
            coordinatorFactory: { coordinator }
        )

        XCTAssertThrowsError(try service.validateSelectedISO(at: pickedURL)) { error in
            XCTAssertEqual(
                error as? FlashPortError,
                .fileReadFailed(reason: "File coordination completed without readable ISO metadata.")
            )
        }
        XCTAssertEqual(security.startedURLs, [pickedURL])
        XCTAssertEqual(security.stoppedURLs, [pickedURL])
        XCTAssertFalse(security.isActive(pickedURL))
    }

    func testValidationMapsPermissionDeniedReadProbe() {
        let pickedURL = URL(fileURLWithPath: "/provider/permission-denied.iso")
        let coordinatedURL = URL(fileURLWithPath: "/coordinated/permission-denied.iso")
        let probeError = NSError(
            domain: NSCocoaErrorDomain,
            code: NSFileReadNoPermissionError,
            userInfo: [NSLocalizedDescriptionKey: "Read permission denied during probe"]
        )
        let security = MockSecurityAccess()
        let probe = MockISOFileReadProbe(error: probeError)
        let coordinator = MockISOFileCoordinator(accessorURL: coordinatedURL, onCoordinate: { _ in })
        let service = SystemISOInspectionService(
            securityAccess: security,
            coordinatorFactory: { coordinator },
            metadataReader: MockISOFileMetadataReader(
                iCloudMetadataUnavailable: false,
                volumeMetadataUnavailable: false,
                fileTypeMetadataUnavailable: true
            ),
            readProbe: probe
        )

        XCTAssertThrowsError(try service.validateSelectedISO(at: pickedURL)) { error in
            guard let flashError = error as? FlashPortError,
                  case .fileReadFailed(let reason) = flashError else {
                return XCTFail("Expected a mapped read-permission error, got \(error)")
            }
            XCTAssertTrue(reason.contains("Read permission denied during probe"))
            XCTAssertTrue(reason.contains(NSCocoaErrorDomain))
            XCTAssertTrue(reason.contains("code \(NSFileReadNoPermissionError)"))
        }
        XCTAssertEqual(probe.probedURL, coordinatedURL)
        XCTAssertEqual(security.startedURLs, [pickedURL])
        XCTAssertEqual(security.stoppedURLs, [pickedURL])
        XCTAssertFalse(security.isActive(pickedURL))
    }

    func testValidationPreservesProbeErrorWhenFileTypeMetadataFailsAndReleasesScope() {
        let pickedURL = URL(fileURLWithPath: "/provider/probe-failure.iso")
        let coordinatedURL = URL(fileURLWithPath: "/coordinated/probe-failure.iso")
        let probeError = NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(EIO),
            userInfo: [NSLocalizedDescriptionKey: "Injected probe failure"]
        )
        let security = MockSecurityAccess()
        let probe = MockISOFileReadProbe(error: probeError)
        let coordinator = MockISOFileCoordinator(accessorURL: coordinatedURL, onCoordinate: { _ in })
        let service = SystemISOInspectionService(
            securityAccess: security,
            coordinatorFactory: { coordinator },
            metadataReader: MockISOFileMetadataReader(
                iCloudMetadataUnavailable: false,
                volumeMetadataUnavailable: false,
                fileTypeMetadataUnavailable: true
            ),
            readProbe: probe
        )

        XCTAssertThrowsError(try service.validateSelectedISO(at: pickedURL)) { error in
            guard let flashError = error as? FlashPortError,
                  case .fileReadFailed(let reason) = flashError else {
                return XCTFail("Expected a mapped probe failure, got \(error)")
            }
            XCTAssertTrue(reason.contains("Injected probe failure"))
        }
        XCTAssertEqual(probe.probedURL, coordinatedURL)
        XCTAssertEqual(security.startCount, 1)
        XCTAssertEqual(security.stopCount, 1)
        XCTAssertFalse(security.isActive(pickedURL))
    }

    func testInspectionUsesPickerURLForScopeAndReadsOnlyCoordinatedURL() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FlashPortCoordination-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let pickedURL = tempDir.appendingPathComponent("picked.iso")
        let coordinatedURL = tempDir.appendingPathComponent("coordinated.iso")
        let bytes = Data("coordinated read target".utf8)
        try Data("must not be opened".utf8).write(to: pickedURL)
        try bytes.write(to: coordinatedURL)

        let security = MockSecurityAccess()
        var coordinatedInput: URL?
        var wasScopedDuringCoordination = false
        let coordinator = MockISOFileCoordinator(accessorURL: coordinatedURL) { url in
            coordinatedInput = url
            wasScopedDuringCoordination = security.isActive(pickedURL)
        }
        let service = SystemISOInspectionService(
            securityAccess: security,
            coordinatorFactory: { coordinator }
        )
        let metadata = ISOSelectedFileMetadata(
            url: pickedURL,
            filename: pickedURL.lastPathComponent,
            exactByteCount: UInt64(bytes.count),
            providerLabel: "Files",
            cloudClassification: .local,
            requiresDownload: false
        )

        let report = service.inspectISO(
            metadata: metadata,
            cancellation: InspectionCancellationToken(),
            onStageChange: { stage in
                if case .inspecting = stage {
                    XCTAssertTrue(security.isActive(pickedURL), "Security scope must remain active while bytes are read")
                }
            }
        )

        XCTAssertEqual(report.outcome, .completed)
        XCTAssertEqual(report.bytesRead, UInt64(bytes.count))
        XCTAssertEqual(security.startedURLs, [pickedURL])
        XCTAssertEqual(security.stoppedURLs, [pickedURL])
        XCTAssertEqual(coordinatedInput, pickedURL)
        XCTAssertTrue(wasScopedDuringCoordination)
        XCTAssertFalse(security.isActive(pickedURL))
    }

    func testInspectionScopeFailureNamesTheSelectedISO() {
        let pickedURL = URL(fileURLWithPath: "/provider/selected.iso")
        let security = MockSecurityAccess()
        security.allow = false
        let service = SystemISOInspectionService(securityAccess: security)
        let metadata = ISOSelectedFileMetadata(
            url: pickedURL,
            filename: "selected.iso",
            exactByteCount: nil,
            providerLabel: nil,
            cloudClassification: .local,
            requiresDownload: false
        )

        let report = service.inspectISO(
            metadata: metadata,
            cancellation: InspectionCancellationToken(),
            onStageChange: { _ in }
        )

        XCTAssertEqual(report.outcome, .failed)
        XCTAssertTrue(report.errorDescription?.contains("selected.iso") == true)
        XCTAssertFalse(report.errorDescription?.contains("\"inspection\"") == true)
        XCTAssertEqual(security.stopCount, 0)
    }

    func testSystemSecurityAccessAcceptsURLsAlreadyInsideAppContainer() throws {
        let appLocalDirectory = URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
            .appendingPathComponent("FlashPortSecurityScope-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: appLocalDirectory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: appLocalDirectory) }

        let localFile = appLocalDirectory.appendingPathComponent("local.iso")
        try Data("local file".utf8).write(to: localFile)

        let security = SystemSecurityScopedAccess()
        XCTAssertTrue(security.startAccessing(localFile))
        XCTAssertNoThrow(security.stopAccessing(localFile))
    }

    func testInspectionRechecksCloudStatusAndWaitsForDownloadBeforeRead() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FlashPortCloudRequest-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let pickedURL = tempDir.appendingPathComponent("cloud.iso")
        let bytes = Data("cloud-backed file".utf8)
        try bytes.write(to: pickedURL)

        var events: [String] = []
        let security = MockSecurityAccess()
        var scopeWasActiveThroughout = true
        let downloader = MockISOFileDownloader(
            states: [.notDownloaded, .notDownloaded, .notDownloaded, .downloaded],
            onRequest: { url in
                XCTAssertEqual(url, pickedURL)
                scopeWasActiveThroughout = scopeWasActiveThroughout && security.isActive(pickedURL)
                events.append("request")
            },
            onStateRead: { url, attempt in
                XCTAssertEqual(url, pickedURL)
                scopeWasActiveThroughout = scopeWasActiveThroughout && security.isActive(pickedURL)
                events.append("status-\(attempt)")
            }
        )
        let coordinator = MockISOFileCoordinator(accessorURL: pickedURL) { url in
            XCTAssertEqual(url, pickedURL)
            scopeWasActiveThroughout = scopeWasActiveThroughout && security.isActive(pickedURL)
            XCTAssertEqual(downloader.latestState, .downloaded)
            events.append("coordinate")
        }
        let service = SystemISOInspectionService(
            securityAccess: security,
            coordinatorFactory: { coordinator },
            fileDownloader: downloader,
            cloudDownloadTimeout: 1,
            cloudDownloadPollInterval: 0.01
        )
        let metadata = ISOSelectedFileMetadata(
            url: pickedURL,
            filename: pickedURL.lastPathComponent,
            exactByteCount: UInt64(bytes.count),
            providerLabel: "iCloud Drive",
            cloudClassification: .cloud,
            requiresDownload: false
        )

        let report = service.inspectISO(
            metadata: metadata,
            cancellation: InspectionCancellationToken(),
            onStageChange: { stage in
                if case .inspecting = stage {
                    XCTAssertTrue(security.isActive(pickedURL), "Security scope must remain active during cloud-backed streaming")
                }
            }
        )

        XCTAssertEqual(report.outcome, .completed)
        XCTAssertEqual(events, ["status-1", "request", "status-2", "status-3", "status-4", "coordinate"])
        XCTAssertEqual(downloader.requestCount, 1)
        XCTAssertEqual(downloader.stateReadCount, 4)
        XCTAssertTrue(scopeWasActiveThroughout)
        XCTAssertEqual(security.stopCount, 1)
        XCTAssertFalse(security.isActive(pickedURL))
    }

    func testCloudDownloadFailurePreventsReadAndReportsProviderError() {
        let pickedURL = URL(fileURLWithPath: "/provider/cloud.iso")
        let security = MockSecurityAccess()
        let downloader = MockISOFileDownloader(states: [.notDownloaded, .failed("network unavailable")])
        var coordinationStarted = false
        let coordinator = MockISOFileCoordinator(accessorURL: pickedURL) { _ in
            coordinationStarted = true
        }
        let service = SystemISOInspectionService(
            securityAccess: security,
            coordinatorFactory: { coordinator },
            fileDownloader: downloader,
            cloudDownloadTimeout: 0.1,
            cloudDownloadPollInterval: 0.01
        )
        let metadata = ISOSelectedFileMetadata(
            url: pickedURL,
            filename: "cloud.iso",
            exactByteCount: nil,
            providerLabel: "iCloud Drive",
            cloudClassification: .cloud,
            requiresDownload: true
        )

        let report = service.inspectISO(
            metadata: metadata,
            cancellation: InspectionCancellationToken(),
            onStageChange: { _ in }
        )

        XCTAssertEqual(report.outcome, .failed)
        XCTAssertNil(report.sha256Hex)
        XCTAssertTrue(report.errorDescription?.contains("network unavailable") == true)
        XCTAssertFalse(coordinationStarted)
        XCTAssertEqual(security.stopCount, 1)
    }

    func testConfirmedCloudWithUnavailableStatusPreventsRead() {
        let pickedURL = URL(fileURLWithPath: "/provider/unknown-status.iso")
        let downloader = MockISOFileDownloader(states: [.unavailable])
        var coordinationStarted = false
        let coordinator = MockISOFileCoordinator(accessorURL: pickedURL) { _ in
            coordinationStarted = true
        }
        let security = MockSecurityAccess()
        let service = SystemISOInspectionService(
            securityAccess: security,
            coordinatorFactory: { coordinator },
            fileDownloader: downloader
        )
        let metadata = ISOSelectedFileMetadata(
            url: pickedURL,
            filename: "unknown-status.iso",
            exactByteCount: nil,
            providerLabel: "iCloud Drive",
            cloudClassification: .cloud,
            requiresDownload: true
        )

        let report = service.inspectISO(
            metadata: metadata,
            cancellation: InspectionCancellationToken(),
            onStageChange: { _ in }
        )

        XCTAssertEqual(report.outcome, .failed)
        XCTAssertNil(report.sha256Hex)
        XCTAssertTrue(report.errorDescription?.contains("current iCloud download status") == true)
        XCTAssertEqual(downloader.requestCount, 0)
        XCTAssertFalse(coordinationStarted)
        XCTAssertEqual(security.stopCount, 1)
    }

    func testUnknownLocalFileWithUnavailableDownloadStatusFallsBackToCoordinatedRead() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FlashPortUnknownLocalUnavailable-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let pickedURL = tempDir.appendingPathComponent("unknown-local.iso")
        try Data("readable local file".utf8).write(to: pickedURL)
        let downloader = MockISOFileDownloader(states: [.unavailable])
        var coordinationStarted = false
        let coordinator = MockISOFileCoordinator(accessorURL: pickedURL) { _ in
            coordinationStarted = true
        }
        let service = SystemISOInspectionService(
            coordinatorFactory: { coordinator },
            fileDownloader: downloader
        )
        let metadata = ISOSelectedFileMetadata(
            url: pickedURL,
            filename: pickedURL.lastPathComponent,
            exactByteCount: nil,
            providerLabel: nil,
            cloudClassification: .unknown,
            requiresDownload: true
        )

        let report = service.inspectISO(
            metadata: metadata,
            cancellation: InspectionCancellationToken(),
            onStageChange: { _ in }
        )

        XCTAssertEqual(report.outcome, .completed)
        XCTAssertEqual(downloader.stateReadCount, 1)
        XCTAssertTrue(coordinationStarted)
        XCTAssertNil(metadata.providerLabel)
    }

    func testUnknownClassificationWithConfirmedDownloadFailurePreventsRead() {
        let pickedURL = URL(fileURLWithPath: "/provider/unknown-failed.iso")
        let downloader = MockISOFileDownloader(states: [.failed("download was rejected")])
        var coordinationStarted = false
        let coordinator = MockISOFileCoordinator(accessorURL: pickedURL) { _ in
            coordinationStarted = true
        }
        let service = SystemISOInspectionService(
            coordinatorFactory: { coordinator },
            fileDownloader: downloader
        )
        let metadata = ISOSelectedFileMetadata(
            url: pickedURL,
            filename: pickedURL.lastPathComponent,
            exactByteCount: nil,
            providerLabel: nil,
            cloudClassification: .unknown,
            requiresDownload: true
        )

        let report = service.inspectISO(
            metadata: metadata,
            cancellation: InspectionCancellationToken(),
            onStageChange: { _ in }
        )

        XCTAssertEqual(report.outcome, .failed)
        XCTAssertNil(report.sha256Hex)
        XCTAssertTrue(report.errorDescription?.contains("download was rejected") == true)
        XCTAssertFalse(coordinationStarted)
        XCTAssertEqual(downloader.requestCount, 0)
    }

    func testUnknownClassificationChecksDownloadStateBeforeStreaming() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FlashPortUnknownCloudCurrent-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let pickedURL = tempDir.appendingPathComponent("unknown-current.iso")
        try Data("unknown but readable".utf8).write(to: pickedURL)
        var events: [String] = []
        let downloader = MockISOFileDownloader(
            states: [.current],
            onStateRead: { _, _ in events.append("status") }
        )
        let coordinator = MockISOFileCoordinator(accessorURL: pickedURL) { _ in events.append("coordinate") }
        let service = SystemISOInspectionService(
            coordinatorFactory: { coordinator },
            fileDownloader: downloader
        )
        let metadata = ISOSelectedFileMetadata(
            url: pickedURL,
            filename: pickedURL.lastPathComponent,
            exactByteCount: nil,
            providerLabel: nil,
            cloudClassification: .unknown,
            requiresDownload: true
        )

        let report = service.inspectISO(
            metadata: metadata,
            cancellation: InspectionCancellationToken(),
            onStageChange: { _ in }
        )

        XCTAssertEqual(report.outcome, .completed)
        XCTAssertEqual(events, ["status", "coordinate"])
        XCTAssertEqual(downloader.stateReadCount, 1)
        XCTAssertNil(metadata.providerLabel)
    }

    func testUnknownClassificationRequestsAndWaitsForDownload() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FlashPortUnknownCloudDownload-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let pickedURL = tempDir.appendingPathComponent("unknown-download.iso")
        try Data("downloaded unknown provider file".utf8).write(to: pickedURL)
        var events: [String] = []
        let downloader = MockISOFileDownloader(
            states: [.notDownloaded, .notDownloaded, .downloaded],
            onRequest: { _ in events.append("request") },
            onStateRead: { _, _ in events.append("status") }
        )
        let coordinator = MockISOFileCoordinator(accessorURL: pickedURL) { _ in events.append("coordinate") }
        let service = SystemISOInspectionService(
            coordinatorFactory: { coordinator },
            fileDownloader: downloader,
            cloudDownloadTimeout: 1,
            cloudDownloadPollInterval: 0.01
        )
        let metadata = ISOSelectedFileMetadata(
            url: pickedURL,
            filename: pickedURL.lastPathComponent,
            exactByteCount: nil,
            providerLabel: nil,
            cloudClassification: .unknown,
            requiresDownload: true
        )

        let report = service.inspectISO(
            metadata: metadata,
            cancellation: InspectionCancellationToken(),
            onStageChange: { _ in }
        )

        XCTAssertEqual(report.outcome, .completed)
        XCTAssertEqual(events, ["status", "request", "status", "status", "coordinate"])
        XCTAssertEqual(downloader.requestCount, 1)
        XCTAssertEqual(downloader.stateReadCount, 3)
    }

    func testCancellationWhileWaitingForCloudDownloadPreventsCoordinatedRead() {
        let pickedURL = URL(fileURLWithPath: "/provider/cloud.iso")
        let token = InspectionCancellationToken()
        let downloader = MockISOFileDownloader(
            states: [.notDownloaded],
            onStateRead: { _, attempt in
                if attempt == 2 { token.cancel() }
            }
        )
        var coordinationStarted = false
        let coordinator = MockISOFileCoordinator(accessorURL: pickedURL) { _ in
            coordinationStarted = true
        }
        let security = MockSecurityAccess()
        let service = SystemISOInspectionService(
            securityAccess: security,
            coordinatorFactory: { coordinator },
            fileDownloader: downloader,
            cloudDownloadTimeout: 1,
            cloudDownloadPollInterval: 0.01
        )
        let metadata = ISOSelectedFileMetadata(
            url: pickedURL,
            filename: "cloud.iso",
            exactByteCount: nil,
            providerLabel: "iCloud Drive",
            cloudClassification: .cloud,
            requiresDownload: true
        )

        let report = service.inspectISO(metadata: metadata, cancellation: token, onStageChange: { _ in })

        XCTAssertEqual(report.outcome, .cancelled)
        XCTAssertNil(report.sha256Hex)
        XCTAssertFalse(coordinationStarted)
        XCTAssertEqual(security.stopCount, 1)
    }

    func testCloudDownloadWaitHasFiniteTimeoutAndNeverStartsRead() {
        let pickedURL = URL(fileURLWithPath: "/provider/stalled.iso")
        let downloader = MockISOFileDownloader(states: [.notDownloaded])
        var coordinationStarted = false
        let coordinator = MockISOFileCoordinator(accessorURL: pickedURL) { _ in
            coordinationStarted = true
        }
        let service = SystemISOInspectionService(
            securityAccess: MockSecurityAccess(),
            coordinatorFactory: { coordinator },
            fileDownloader: downloader,
            cloudDownloadTimeout: 0.03,
            cloudDownloadPollInterval: 0.01
        )
        let metadata = ISOSelectedFileMetadata(
            url: pickedURL,
            filename: "stalled.iso",
            exactByteCount: nil,
            providerLabel: "iCloud Drive",
            cloudClassification: .cloud,
            requiresDownload: true
        )

        let report = service.inspectISO(
            metadata: metadata,
            cancellation: InspectionCancellationToken(),
            onStageChange: { _ in }
        )

        XCTAssertEqual(report.outcome, .failed)
        XCTAssertNil(report.sha256Hex)
        XCTAssertTrue(report.errorDescription?.contains("Timed out waiting") == true)
        XCTAssertFalse(coordinationStarted)
    }

    func testAlreadyDownloadedCloudISODoesNotRequestAnotherDownload() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FlashPortDownloadedCloud-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let pickedURL = tempDir.appendingPathComponent("downloaded.iso")
        let bytes = Data("already local".utf8)
        try bytes.write(to: pickedURL)

        let downloader = MockISOFileDownloader(states: [.current])
        let coordinator = MockISOFileCoordinator(accessorURL: pickedURL) { _ in }
        let service = SystemISOInspectionService(
            securityAccess: MockSecurityAccess(),
            coordinatorFactory: { coordinator },
            fileDownloader: downloader
        )
        let metadata = ISOSelectedFileMetadata(
            url: pickedURL,
            filename: pickedURL.lastPathComponent,
            exactByteCount: UInt64(bytes.count),
            providerLabel: "iCloud Drive",
            cloudClassification: .cloud,
            requiresDownload: true
        )

        let report = service.inspectISO(
            metadata: metadata,
            cancellation: InspectionCancellationToken(),
            onStageChange: { _ in }
        )

        XCTAssertEqual(report.outcome, .completed)
        XCTAssertEqual(report.bytesRead, UInt64(bytes.count))
        XCTAssertEqual(downloader.requestCount, 0)
        XCTAssertEqual(downloader.stateReadCount, 1)
    }

    func testUnknownSizeSmallFileEmitsFinalProgressCallback() {
        final class UnknownSizeReader: ByteChunkReading {
            let expectedByteCount: UInt64? = nil
            private let payload: Data
            private var offset = 0

            init(payload: Data) {
                self.payload = payload
            }

            func readNextChunk(maxLength: Int) throws -> Data {
                guard offset < payload.count else { return Data() }
                let end = min(payload.count, offset + maxLength)
                let slice = payload.subdata(in: offset..<end)
                offset = end
                return slice
            }

            func readSlice(at offset: UInt64, length: Int) throws -> Data? { nil }
            func close() {}
        }

        let payload = PayloadGenerator.makeDeterministicPayload(byteCount: 16_384)
        let progressReads = ProgressRecorder()

        let report = StreamingISOInspector.inspect(
            reader: UnknownSizeReader(payload: payload),
            filename: "unknown-size.iso",
            providerLabel: nil,
            cancellation: InspectionCancellationToken(),
            chunkSize: 4096
        ) { bytesRead, totalBytes in
            progressReads.record(bytesRead: bytesRead, totalBytes: totalBytes)
        }

        XCTAssertEqual(report.outcome, .completed)
        XCTAssertEqual(report.bytesRead, 16_384)
        XCTAssertTrue(progressReads.events.allSatisfy { $0.totalBytes == nil })
        XCTAssertEqual(progressReads.events.first?.bytesRead, 0)
        XCTAssertEqual(progressReads.events.last?.bytesRead, 16_384)
    }

    func testOversizedChunkFromReaderFailsWithoutPublishingDigest() {
        final class OversizedChunkReader: ByteChunkReading {
            let expectedByteCount: UInt64? = 1024
            private(set) var isClosed = false

            func readNextChunk(maxLength: Int) throws -> Data {
                Data(count: maxLength + 1)
            }

            func readSlice(at offset: UInt64, length: Int) throws -> Data? { nil }
            func close() { isClosed = true }
        }

        let reader = OversizedChunkReader()
        let report = StreamingISOInspector.inspect(
            reader: reader,
            filename: "oversized.iso",
            providerLabel: nil,
            cancellation: InspectionCancellationToken(),
            chunkSize: 256
        )

        XCTAssertEqual(report.outcome, .failed)
        XCTAssertNil(report.sha256Hex)
        XCTAssertTrue(report.errorDescription?.contains("exceeding requested chunk limit") == true)
        XCTAssertTrue(reader.isClosed)
    }

    private func writeUInt16LE(_ value: UInt16, into data: inout Data, at offset: Int) {
        data[offset] = UInt8(value & 0xFF)
        data[offset + 1] = UInt8((value >> 8) & 0xFF)
    }

    private func makeCompatibilityISOFixture() -> Data {
        let block = 2048
        let volumeSectors = 300
        var data = Data(count: volumeSectors * block)
        let pvd = 16 * block
        data[pvd] = 1
        data.replaceSubrange((pvd + 1)..<(pvd + 6), with: Data("CD001".utf8))
        data[pvd + 6] = 1
        var identifier = Data(repeating: 0x20, count: 32)
        identifier.replaceSubrange(0..<8, with: Data("INTEGISO".utf8))
        data.replaceSubrange((pvd + 40)..<(pvd + 72), with: identifier)
        writeUInt32LE(UInt32(volumeSectors), into: &data, at: pvd + 80)
        writeUInt32BE(UInt32(volumeSectors), into: &data, at: pvd + 84)
        writeUInt16LE(1, into: &data, at: pvd + 120)
        writeUInt16BE(1, into: &data, at: pvd + 122)
        writeUInt16LE(1, into: &data, at: pvd + 124)
        writeUInt16BE(1, into: &data, at: pvd + 126)
        writeUInt16LE(2048, into: &data, at: pvd + 128)
        writeUInt16BE(2048, into: &data, at: pvd + 130)
        writeUInt32LE(1, into: &data, at: pvd + 132)
        writeUInt32BE(1, into: &data, at: pvd + 136)
        data[pvd + 156] = 34
        writeUInt32LE(20, into: &data, at: pvd + 158)
        writeUInt32BE(20, into: &data, at: pvd + 162)
        writeUInt32LE(2048, into: &data, at: pvd + 166)
        writeUInt32BE(2048, into: &data, at: pvd + 170)
        data[pvd + 181] = 2
        writeUInt16LE(1, into: &data, at: pvd + 184)
        writeUInt16BE(1, into: &data, at: pvd + 186)
        data[pvd + 188] = 1
        data[pvd + 189] = 0
        data[pvd + 881] = 1
        let terminator = 17 * block
        data[terminator] = 255
        data.replaceSubrange((terminator + 1)..<(terminator + 6), with: Data("CD001".utf8))
        data[terminator + 6] = 1
        let root = 20 * block
        data.replaceSubrange(root..<(root + 34), with: makeDirectoryRecord(identifier: 0))
        data.replaceSubrange((root + 34)..<(root + 68), with: makeDirectoryRecord(identifier: 1))
        return data
    }

    private func makeDirectoryRecord(identifier: UInt8) -> Data {
        var record = Data(count: 34)
        record[0] = 34
        writeUInt32LE(20, into: &record, at: 2)
        writeUInt32BE(20, into: &record, at: 6)
        writeUInt32LE(2048, into: &record, at: 10)
        writeUInt32BE(2048, into: &record, at: 14)
        record[25] = 2
        writeUInt16LE(1, into: &record, at: 28)
        writeUInt16BE(1, into: &record, at: 30)
        record[32] = 1
        record[33] = identifier
        return record
    }

    private func writeUInt16BE(_ value: UInt16, into data: inout Data, at offset: Int) {
        data[offset] = UInt8((value >> 8) & 0xFF)
        data[offset + 1] = UInt8(value & 0xFF)
    }

    private func writeUInt32LE(_ value: UInt32, into data: inout Data, at offset: Int) {
        data[offset] = UInt8(value & 0xFF)
        data[offset + 1] = UInt8((value >> 8) & 0xFF)
        data[offset + 2] = UInt8((value >> 16) & 0xFF)
        data[offset + 3] = UInt8((value >> 24) & 0xFF)
    }

    private func writeUInt32BE(_ value: UInt32, into data: inout Data, at offset: Int) {
        data[offset] = UInt8((value >> 24) & 0xFF)
        data[offset + 1] = UInt8((value >> 16) & 0xFF)
        data[offset + 2] = UInt8((value >> 8) & 0xFF)
        data[offset + 3] = UInt8(value & 0xFF)
    }
}
