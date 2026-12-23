import Foundation
import XCTest
@testable import FlashPort

final class UDFDescriptorParserTests: XCTestCase {
    private let sectorSize = 2048
    private let lastSector = 639
    private let main = 32
    private let reserve = 64
    private let integrity = 96
    private let partitionStart = 300
    private let partitionBlocks = 80
    private let fileSetBlock = 5
    private let partitionNumber: UInt16 = 0x1234
    private let logicalName: [UInt8] = [16, 0x00, 0x41, 0x6c, 0x34]

    private final class SliceReader: ByteChunkReading {
        let data: [UInt8]
        var slices: [(offset: UInt64, length: Int)] = []
        var sequentialReads = 0
        var closed = false
        var advertisedSize: UInt64?
        var failAt: UInt64?
        var throwAt: UInt64?
        var onSlice: (() -> Void)?

        init(_ data: [UInt8]) {
            self.data = data
            advertisedSize = UInt64(data.count)
        }

        var expectedByteCount: UInt64? { advertisedSize }
        func readNextChunk(maxLength: Int) throws -> Data {
            sequentialReads += 1
            return Data()
        }

        func readSlice(at offset: UInt64, length: Int) throws -> Data? {
            slices.append((offset, length))
            onSlice?()
            if offset == throwAt { throw CocoaError(.fileReadUnknown) }
            guard let start = Int(exactly: offset), start <= data.count,
                  length >= 0, length <= data.count - start else { return nil }
            if offset == failAt { return Data(data[start..<(start + length)].dropLast()) }
            // Supply a Data slice with a nonzero start index.
            var wrapped = Data([0])
            wrapped.append(contentsOf: data[start..<(start + length)])
            return wrapped.dropFirst()
        }

        func close() { closed = true }
    }

    func testReadsUDF102MetadataWithoutSequentialReadsOrClosingReader() throws {
        let reader = SliceReader(makeImage())
        let result = UDFDescriptorParser(reader: reader).parse(cancellation: InspectionCancellationToken())
        XCTAssertEqual(result.status, .success, result.message ?? "")
        let discovery = try XCTUnwrap(result.value)
        XCTAssertEqual(discovery.anchorSector, 256)
        XCTAssertEqual(discovery.descriptorSequenceSector, fixtureUInt32(main))
        XCTAssertFalse(discovery.usedReserveSequence)
        XCTAssertEqual(discovery.metadata.volumeIdentifier, "Café")
        XCTAssertEqual(discovery.metadata.volumeSetIdentifier, "SET")
        XCTAssertEqual(discovery.metadata.logicalVolumeIdentifier, "A水")
        XCTAssertEqual(discovery.metadata.revision, 0x0102)
        XCTAssertEqual(discovery.metadata.minimumReadRevision, 0x0102)
        XCTAssertEqual(discovery.metadata.logicalBlockSize, 2048)
        XCTAssertTrue(discovery.metadata.isIntegrityClosed)
        XCTAssertEqual(discovery.metadata.partition.number, partitionNumber)
        XCTAssertEqual(discovery.metadata.partition.startSector, fixtureUInt32(partitionStart))
        let fileSet = discovery.metadata.fileSet
        XCTAssertEqual(fileSet.identifier, "FILES")
        XCTAssertEqual(fileSet.descriptorLogicalBlock, fixtureUInt32(fileSetBlock))
        XCTAssertEqual(fileSet.sequenceExtent.partitionReferenceIndex, 0)
        XCTAssertEqual(fileSet.sequenceExtent.byteOffset, UInt64((partitionStart + fileSetBlock) * sectorSize))
        XCTAssertEqual(fileSet.rootDirectoryICB.logicalBlockAddress, 6)
        XCTAssertFalse(reader.slices.contains { $0.offset == UInt64((partitionStart + 6) * sectorSize) })
        XCTAssertEqual(reader.sequentialReads, 0)
        XCTAssertFalse(reader.closed)
    }

    func testAlternateAnchorsAndReserveRecoveryReportActualSource() throws {
        for anchor in [lastSector - 256, lastSector] {
            var image = makeImage(anchors: [anchor])
            image[main * sectorSize + 4] ^= 1
            let result = parse(image)
            let value = try XCTUnwrap(result.value, result.message ?? "")
            XCTAssertEqual(value.anchorSector, fixtureUInt32(anchor))
            XCTAssertEqual(value.descriptorSequenceSector, fixtureUInt32(reserve))
            XCTAssertTrue(value.usedReserveSequence)
            XCTAssertTrue(value.diagnostics.contains { $0.contains("main sequence") && $0.contains("checksum") })
        }
    }

    func testBadMainExtentDoesNotInvalidateReserveAndLaterMainIsPreferred() throws {
        var image = makeImage(anchors: [256, lastSector])
        put32(UInt32.max, at: 256 * sectorSize + 20, in: &image)
        retag(256, in: &image)
        let value = try XCTUnwrap(parse(image).value)
        XCTAssertEqual(value.anchorSector, fixtureUInt32(lastSector))
        XCTAssertFalse(value.usedReserveSequence)
        XCTAssertTrue(value.diagnostics.contains { $0.contains("extends past the image") })
    }

    func testValidCopiesWithDifferentMetadataConflict() {
        var image = makeImage()
        put32(2, at: (reserve + 1) * sectorSize + 184, in: &image)
        retag(reserve + 1, in: &image)
        assertFailure(parse(image), .malformed, "Conflicting UDF volume metadata")
    }

    func testEmptyVolumeDescriptorPointerIsMalformed() {
        var image = makeImage()
        for start in [main, reserve] {
            let sector = start + 4
            clear(sector, in: &image)
            put32(50, at: sector * sectorSize + 16, in: &image)
            seal(3, sector: sector, in: &image)
        }
        assertFailure(parse(image), .malformed, "empty continuation extent")
    }

    func testConflictingPrevailingDescriptorBodiesAreRejected() {
        var image = makeImage()
        image[reserve * sectorSize + 344] ^= 1
        retag(reserve, in: &image)
        assertFailure(parse(image), .malformed, "Conflicting UDF volume metadata")
    }

    func testCopySpecificSequenceNumbersDoNotConflict() {
        var image = makeImage()
        put32(50, at: reserve * sectorSize + 16, in: &image)
        retag(reserve, in: &image)
        XCTAssertEqual(parse(image).status, .success)
    }

    func testMainAndReserveMayNotReuseTheSameExtent() {
        var image = makeImage()
        put32(fixtureUInt32(main), at: 256 * sectorSize + 28, in: &image)
        retag(256, in: &image)
        assertFailure(parse(image), .malformed, "sequence extents overlap")
    }

    func testPrevailingDescriptorWinsRegardlessOfPhysicalOrder() throws {
        var image = makeImage()
        for start in [main, reserve] {
            for (sector, number) in [(start + 1, 12), (start + 4, 5)] {
                writePartition(at: sector, sequence: fixtureUInt32(number),
                               blocks: number == 12 ? fixtureUInt32(partitionBlocks) : 1, in: &image)
            }
            writeTerminator(at: start + 5, in: &image)
        }
        let value = try XCTUnwrap(parse(image).value)
        XCTAssertEqual(value.metadata.partition.blockCount, fixtureUInt32(partitionBlocks))
    }

    func testSameSequenceNumberWithDifferentBodiesIsMalformed() {
        var image = makeImage()
        for start in [main, reserve] {
            writePartition(at: start + 4, sequence: 2, blocks: 79, in: &image)
            writeTerminator(at: start + 5, in: &image)
        }
        assertFailure(parse(image), .malformed, "share sequence number 2")
    }

    func testVariableSizeDescriptorUsesNextSectorBoundaryAfterItsLastByte() {
        var image = makeImage()
        for start in [main, reserve] {
            let space = start + 3
            put32(260, at: space * sectorSize + 20, in: &image)
            clear(start + 4, in: &image)
            seal(7, sector: space, size: 24 + 260 * 8, in: &image)
            writeTerminator(at: start + 5, in: &image)
        }
        XCTAssertEqual(parse(image).status, .success)
    }

    func testBoundedVolumeDescriptorPointerAndMissingTerminator() {
        var image = makeImage()
        clear(main + 4, in: &image)
        let pointer = (main + 4) * sectorSize
        put32(50, at: pointer + 16, in: &image)
        put32(fixtureUInt32(sectorSize), at: pointer + 20, in: &image)
        put32(112, at: pointer + 24, in: &image)
        seal(3, sector: main + 4, in: &image)
        writeTerminator(at: 112, in: &image)
        XCTAssertEqual(parse(image).status, .success)
        var limits = ISOFilesystemLimits.default
        limits.maximumExtentCount = 1
        let recovered = parse(image, limits: limits)
        XCTAssertEqual(recovered.value?.usedReserveSequence, true)
        XCTAssertTrue(recovered.value?.diagnostics.contains { $0.contains("extent limit") } == true)

        put32(fixtureUInt32(main), at: pointer + 24, in: &image)
        retag(main + 4, in: &image)
        XCTAssertEqual(parse(image).value?.usedReserveSequence, true)

        image = makeImage()
        for start in [main, reserve] {
            for index in 4..<16 {
                let sector = start + index
                clear(sector, in: &image)
                put32(fixtureUInt32(index + 1), at: sector * sectorSize + 16, in: &image)
                seal(4, sector: sector, in: &image)
            }
        }
        assertFailure(parse(image), .malformed, "no terminator")
    }

    func testZeroSectorTerminatesAndInvalidTerminatorDoesNot() {
        var image = makeImage()
        clear(main + 4, in: &image)
        clear(reserve + 4, in: &image)
        XCTAssertEqual(parse(image).status, .success)
        for start in [main, reserve] {
            image[(start + 4) * sectorSize + 511] = 1
            seal(8, sector: start + 4, in: &image)
        }
        assertFailure(parse(image), .malformed, "terminating descriptor reserved bytes")
    }

    func testTagLocationVersionAndChecksumValidation() {
        var image = makeImage(anchors: [256])
        seal(2, sector: 256, location: 257, in: &image)
        assertFailure(parse(image), .malformed, "tag location")

        image = makeImage(anchors: [256])
        image[256 * sectorSize + 4] ^= 1
        assertFailure(parse(image), .malformed, "tag checksum")

        image = makeImage(anchors: [256])
        seal(2, sector: 256, version: 9, in: &image)
        assertFailure(parse(image), .unsupported, "tag version")

        image = makeImage()
        seal(256, sector: partitionStart + fileSetBlock, in: &image)
        assertFailure(parse(image), .malformed, "tag location")
    }

    func testCRCRejectsCorruptionAndBothShortAndPaddedCoverage() {
        var image = makeImage()
        for start in [main, reserve] { image[(start + 2) * sectorSize + 444] ^= 1 }
        assertFailure(parse(image), .malformed, "descriptor CRC")

        for size in [440, 445, 447, 512] {
            image = makeImage()
            for start in [main, reserve] { seal(6, sector: start + 2, size: size, in: &image) }
            assertFailure(parse(image), .malformed, "CRC coverage")
        }
        image = makeImage()
        for start in [main, reserve] { seal(8, sector: start + 4, size: 16, in: &image) }
        assertFailure(parse(image), .malformed, "CRC coverage")
    }

    func testCRCMatchesECMAExample() {
        // ECMA-167 7.2.6 example, portable fixture CRC implementation.
        let bytes: [UInt8] = [0x70, 0x6a, 0x77]
        XCTAssertEqual(crc(bytes[...]), 0x3299)
    }

    func testPartitionMapNumbersAndUnsupportedLayouts() {
        let cases: [(Int, UInt16, ISOFilesystemReadStatus, String)] = [
            (442, 0x0100, .unsupported, "another volume"),
            (444, 0x3412, .malformed, "missing physical partition"),
            (256, partitionNumber, .malformed, "partition map index"),
            (440, 0x0602, .unsupported, "Type 1"),
            (440, 0x0501, .malformed, "map length"),
            (268, 2, .unsupported, "one UDF partition map"),
            (212, 4096, .unsupported, "2048-byte UDF logical blocks")
        ]
        for (offset, value, status, message) in cases {
            var image = makeImage()
            for start in [main, reserve] {
                put16(value, at: (start + 2) * sectorSize + offset, in: &image)
                retag(start + 2, size: 446, in: &image)
            }
            assertFailure(parse(image), status, message)
        }
    }

    func testFileSetExtentTypeLengthAndFullPartitionBounds() {
        let cases: [(UInt32, UInt32, String)] = [
            (0x4000_0800, 5, "type or length"),
            (0x8000_0800, 5, "type or length"),
            (0xc000_0800, 5, "type or length"),
            (511, 5, "type or length"),
            (512, 5, "type or length"),
            (4096, fixtureUInt32(partitionBlocks - 1), "partition bounds"),
            (2048, UInt32.max, "partition bounds")
        ]
        for (length, address, message) in cases {
            var image = makeImage()
            for start in [main, reserve] {
                let base = (start + 2) * sectorSize
                put32(length, at: base + 248, in: &image)
                put32(address, at: base + 252, in: &image)
                retag(start + 2, size: 446, in: &image)
            }
            assertFailure(parse(image), .malformed, message)
        }

        var image = makeImage()
        for start in [main, reserve] {
            put32(UInt32.max, at: (start + 1) * sectorSize + 192, in: &image)
            retag(start + 1, in: &image)
        }
        assertFailure(parse(image), .malformed, "image bounds")
    }

    func testUsesDomainAndIntegrityRevisionFieldsEvenWithMisleadingLabels() {
        var image = makeImage()
        for start in [main, reserve] {
            writeDString([8] + Array("UDF 9.99".utf8), at: start * sectorSize + 24, size: 32, in: &image)
            retag(start, in: &image)
        }
        XCTAssertEqual(parse(image).value?.metadata.revision, 0x0102)
        for start in [main, reserve] {
            put16(0x0150, at: (start + 2) * sectorSize + 240, in: &image)
            retag(start + 2, size: 446, in: &image)
        }
        assertFailure(parse(image), .unsupported, "domain revision")

        image = makeImage()
        put16(0x0201, at: integrity * sectorSize + 128, in: &image)
        retag(integrity, size: 134, in: &image)
        assertFailure(parse(image), .unsupported, "integrity descriptor requires")

        image = makeImage()
        for start in [main, reserve] {
            image[(start + 2) * sectorSize + 217] = 0
            retag(start + 2, size: 446, in: &image)
        }
        assertFailure(parse(image), .unsupported, "OSTA UDF domain")
    }

    func testRejectsMalformedDStrings() {
        let malformed: [[UInt8]] = [[9, 65], [16, 65], [16, 0xd8, 0x00], [16, 0xfe, 0xff], [8, 0]]
        for encoded in malformed {
            var image = makeImage()
            for start in [main, reserve] {
                writeDString(encoded, at: start * sectorSize + 24, size: 32, in: &image)
                retag(start, in: &image)
            }
            assertFailure(parse(image), .malformed, "d-string")
        }
        let invalidLengthsAndPadding: [(Int, UInt8)] = [(31, 32), (12, 1), (31, 0)]
        for (offset, value) in invalidLengthsAndPadding {
            var image = makeImage()
            for start in [main, reserve] {
                image[start * sectorSize + 24 + offset] = value
                retag(start, in: &image)
            }
            assertFailure(parse(image), .malformed, "d-string length or padding")
        }
    }

    func testTruncatedUnknownAndFailingReaders() {
        let image = makeImage()
        assertFailure(parse(Array(image.dropLast())), .incomplete, "complete UDF sector layout")
        let reader = SliceReader(image)
        reader.advertisedSize = nil
        let parser = UDFDescriptorParser(reader: reader)
        assertFailure(parser.parse(cancellation: InspectionCancellationToken()), .incomplete, "image length")
        XCTAssertTrue(reader.slices.isEmpty)
        reader.advertisedSize = UInt64(image.count)
        reader.failAt = UInt64((partitionStart + fileSetBlock) * sectorSize)
        assertFailure(parser.parse(cancellation: InspectionCancellationToken()), .incomplete, "incomplete slice")
        reader.throwAt = reader.failAt
        assertFailure(parser.parse(cancellation: InspectionCancellationToken()), .ioFailure, "")
    }

    func testCancellationBeforeAndDuringSliceReading() {
        let reader = SliceReader(makeImage())
        let parser = UDFDescriptorParser(reader: reader)
        let cancelled = InspectionCancellationToken()
        cancelled.cancel()
        XCTAssertEqual(parser.parse(cancellation: cancelled).status, .cancelled)
        XCTAssertTrue(reader.slices.isEmpty)

        let token = InspectionCancellationToken()
        reader.onSlice = { token.cancel() }
        reader.throwAt = UInt64(256 * sectorSize)
        XCTAssertEqual(parser.parse(cancellation: token).status, .cancelled)
        XCTAssertEqual(reader.slices.count, 1)
    }

    func testSmallSliceLimitAndAggregateBudgetAcrossAnchorsAndCopies() {
        var limits = ISOFilesystemLimits.default
        limits.maximumReadBytes = 701
        var reader = SliceReader(makeImage())
        var parser = UDFDescriptorParser(reader: reader, limits: limits)
        XCTAssertEqual(parser.parse(cancellation: InspectionCancellationToken()).status, .success)
        XCTAssertTrue(reader.slices.allSatisfy { (1...701).contains($0.length) })

        limits.maximumReadBytes = 100_000
        limits.maximumMetadataBytes = UInt64(10 * sectorSize)
        var image = makeImage(anchors: [256, lastSector])
        image[main * sectorSize + 4] ^= 1
        reader = SliceReader(image)
        parser = UDFDescriptorParser(reader: reader, limits: limits)
        assertFailure(parser.parse(cancellation: InspectionCancellationToken()), .unsupported, "aggregate UDF metadata byte limit")
        XCTAssertEqual(reader.slices.reduce(0) { $0 + $1.length }, 10 * sectorSize)
        XCTAssertTrue(reader.slices.allSatisfy { $0.length <= 64 * 1024 })
    }

    private func parse(_ image: [UInt8], limits: ISOFilesystemLimits = .default) -> ISOFilesystemReadResult<UDFVolumeDiscovery> {
        UDFDescriptorParser(reader: SliceReader(image), limits: limits).parse(cancellation: InspectionCancellationToken())
    }

    private func assertFailure(_ result: ISOFilesystemReadResult<UDFVolumeDiscovery>,
                               _ status: ISOFilesystemReadStatus, _ diagnostic: String,
                               file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(result.status, status, result.message ?? "", file: file, line: line)
        XCTAssertNil(result.value, file: file, line: line)
        if !diagnostic.isEmpty {
            XCTAssertTrue(result.message?.contains(diagnostic) == true, result.message ?? "", file: file, line: line)
        }
    }

    private func makeImage(anchors: [Int] = [256]) -> [UInt8] {
        var image = [UInt8](repeating: 0, count: (lastSector + 1) * sectorSize)
        for anchor in anchors {
            let base = anchor * sectorSize
            put32(fixtureUInt32(16 * sectorSize), at: base + 16, in: &image)
            put32(fixtureUInt32(main), at: base + 20, in: &image)
            put32(fixtureUInt32(16 * sectorSize), at: base + 24, in: &image)
            put32(fixtureUInt32(reserve), at: base + 28, in: &image)
            seal(2, sector: anchor, in: &image)
        }
        for start in [main, reserve] {
            let primary = start * sectorSize
            put32(1, at: primary + 16, in: &image)
            writeDString([8, 67, 97, 102, 233], at: primary + 24, size: 32, in: &image)
            put16(1, at: primary + 56, in: &image)
            put16(1, at: primary + 58, in: &image)
            writeDString([8] + Array("SET".utf8), at: primary + 72, size: 128, in: &image)
            writeCS0(at: primary + 200, in: &image)
            seal(1, sector: start, in: &image)

            writePartition(at: start + 1, sequence: 2, blocks: fixtureUInt32(partitionBlocks), in: &image)

            let logical = (start + 2) * sectorSize
            put32(3, at: logical + 16, in: &image)
            writeCS0(at: logical + 20, in: &image)
            writeDString(logicalName, at: logical + 84, size: 128, in: &image)
            put32(fixtureUInt32(sectorSize), at: logical + 212, in: &image)
            writeDomain(at: logical + 216, in: &image)
            put32(fixtureUInt32(sectorSize), at: logical + 248, in: &image)
            put32(fixtureUInt32(fileSetBlock), at: logical + 252, in: &image)
            put32(6, at: logical + 264, in: &image)
            put32(1, at: logical + 268, in: &image)
            put32(fixtureUInt32(2 * sectorSize), at: logical + 432, in: &image)
            put32(fixtureUInt32(integrity), at: logical + 436, in: &image)
            image[logical + 440] = 1
            image[logical + 441] = 6
            put16(1, at: logical + 442, in: &image)
            put16(partitionNumber, at: logical + 444, in: &image)
            seal(6, sector: start + 2, size: 446, in: &image)

            put32(4, at: (start + 3) * sectorSize + 16, in: &image)
            seal(7, sector: start + 3, size: 24, in: &image)
            writeTerminator(at: start + 4, in: &image)
        }
        let lvid = integrity * sectorSize
        put32(1, at: lvid + 28, in: &image)
        put32(1, at: lvid + 72, in: &image)
        put32(46, at: lvid + 76, in: &image)
        put32(fixtureUInt32(partitionBlocks), at: lvid + 84, in: &image)
        put16(0x0102, at: lvid + 128, in: &image)
        put16(0x0102, at: lvid + 130, in: &image)
        put16(0x0102, at: lvid + 132, in: &image)
        seal(9, sector: integrity, size: 134, in: &image)
        writeTerminator(at: integrity + 1, in: &image)

        let fileSet = (partitionStart + fileSetBlock) * sectorSize
        writeCS0(at: fileSet + 48, in: &image)
        writeDString(logicalName, at: fileSet + 112, size: 128, in: &image)
        writeCS0(at: fileSet + 240, in: &image)
        writeDString([8] + Array("FILES".utf8), at: fileSet + 304, size: 32, in: &image)
        put32(fixtureUInt32(sectorSize), at: fileSet + 400, in: &image)
        put32(6, at: fileSet + 404, in: &image)
        writeDomain(at: fileSet + 416, in: &image)
        seal(256, sector: partitionStart + fileSetBlock, location: fixtureUInt32(fileSetBlock), in: &image)
        return image
    }

    private func writePartition(at sector: Int, sequence: UInt32, blocks: UInt32, in image: inout [UInt8]) {
        clear(sector, in: &image)
        let base = sector * sectorSize
        put32(sequence, at: base + 16, in: &image)
        put16(1, at: base + 20, in: &image)
        put16(partitionNumber, at: base + 22, in: &image)
        writeASCII("+NSR02", at: base + 25, in: &image)
        put32(1, at: base + 184, in: &image)
        put32(fixtureUInt32(partitionStart), at: base + 188, in: &image)
        put32(blocks, at: base + 192, in: &image)
        seal(5, sector: sector, in: &image)
    }

    private func writeTerminator(at sector: Int, in image: inout [UInt8]) {
        clear(sector, in: &image)
        seal(8, sector: sector, in: &image)
    }

    private func clear(_ sector: Int, in image: inout [UInt8]) {
        let start = sector * sectorSize
        image.replaceSubrange(start..<(start + sectorSize), with: repeatElement(UInt8(0), count: sectorSize))
    }

    private func writeCS0(at offset: Int, in image: inout [UInt8]) {
        writeASCII("OSTA Compressed Unicode", at: offset + 1, in: &image)
    }

    private func writeDomain(at offset: Int, in image: inout [UInt8]) {
        writeASCII("*OSTA UDF Compliant", at: offset + 1, in: &image)
        put16(0x0102, at: offset + 24, in: &image)
    }

    private func writeASCII(_ string: String, at offset: Int, in image: inout [UInt8]) {
        image.replaceSubrange(offset..<(offset + string.utf8.count), with: string.utf8)
    }

    private func writeDString(_ encoded: [UInt8], at offset: Int, size: Int, in image: inout [UInt8]) {
        guard let length = UInt8(exactly: encoded.count), encoded.count < size else {
            XCTFail("Invalid fixture d-string length")
            return
        }
        image.replaceSubrange(offset..<(offset + size), with: repeatElement(UInt8(0), count: size))
        image.replaceSubrange(offset..<(offset + encoded.count), with: encoded)
        image[offset + size - 1] = length
    }

    private func seal(_ id: UInt16, sector: Int, size: Int = 512, location: UInt32? = nil,
                      version: UInt16 = 2, in image: inout [UInt8]) {
        let base = sector * sectorSize
        put16(id, at: base, in: &image)
        put16(version, at: base + 2, in: &image)
        put16(1, at: base + 6, in: &image)
        guard let defaultLocation = UInt32(exactly: sector) else {
            XCTFail("Invalid fixture tag location")
            return
        }
        put32(location ?? defaultLocation, at: base + 12, in: &image)
        retag(sector, size: size, in: &image)
    }

    private func retag(_ sector: Int, size: Int = 512, in image: inout [UInt8]) {
        let base = sector * sectorSize
        guard let length = UInt16(exactly: size - 16) else {
            XCTFail("Invalid fixture CRC coverage")
            return
        }
        let checksum = crc(image[(base + 16)..<(base + size)])
        put16(checksum, at: base + 8, in: &image)
        put16(length, at: base + 10, in: &image)
        image[base + 4] = 0
        image[base + 4] = image[base..<(base + 16)].reduce(0, &+)
    }

    private func crc(_ bytes: ArraySlice<UInt8>) -> UInt16 {
        var register: UInt32 = 0
        for byte in bytes {
            for bit in (0..<8).reversed() {
                let feedback = ((register >> 15) ^ (UInt32(byte) >> bit)) & 1
                register = (register << 1) & 0xffff
                if feedback == 1 { register ^= 0x1021 }
            }
        }
        return UInt16(truncatingIfNeeded: register)
    }

    private func put16(_ value: UInt16, at offset: Int, in image: inout [UInt8]) {
        image[offset] = UInt8(truncatingIfNeeded: value & 0xff)
        image[offset + 1] = UInt8(truncatingIfNeeded: value >> 8)
    }

    private func put32(_ value: UInt32, at offset: Int, in image: inout [UInt8]) {
        put16(UInt16(truncatingIfNeeded: value & 0xffff), at: offset, in: &image)
        put16(UInt16(truncatingIfNeeded: value >> 16), at: offset + 2, in: &image)
    }

    private func fixtureUInt32(_ value: Int, file: StaticString = #filePath, line: UInt = #line) -> UInt32 {
        guard let converted = UInt32(exactly: value) else {
            XCTFail("Fixture value does not fit in a UInt32", file: file, line: line)
            return 0
        }
        return converted
    }
}
