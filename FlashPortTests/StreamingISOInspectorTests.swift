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

        func startAccessing(_ url: URL) -> Bool {
            startCount += 1
            return allow
        }

        func stopAccessing(_ url: URL) {
            stopCount += 1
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
        let service = SystemISOInspectionService(securityAccess: security)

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
        XCTAssertEqual(metadata.exactByteCount, 40_960)

        let report = service.inspectISO(
            metadata: metadata,
            cancellation: InspectionCancellationToken(),
            onStageChange: { _ in }
        )

        XCTAssertEqual(report.outcome, .completed)
        XCTAssertEqual(report.sha256Hex, IntegrityVerifier.sha256Hex(for: isoBytes))
        XCTAssertEqual(report.structuralReport?.overallStatus, .recognized)
        // Security scope balanced across validate bad (1) + validate iso (1) + inspect (1)
        XCTAssertEqual(security.startCount, 3)
        XCTAssertEqual(security.stopCount, 3)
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
