import Foundation
import XCTest
@testable import FlashPort

final class UDFFilesystemReaderTests: XCTestCase {
    private let blockSize = 2048
    private let partitionStart = 4

    private final class Reader: ByteChunkReading {
        let image: [UInt8]
        var reads: [(UInt64, Int)] = []
        var truncateAt: UInt64?
        var onRead: (() -> Void)?
        var advertisedLength: UInt64?
        var distantPayload: (offset: UInt64, bytes: [UInt8])?
        var shortReadOffsets = Set<UInt64>()
        var failingOffsets = Set<UInt64>()
        var replacements: [UInt64: Data] = [:]

        init(_ image: [UInt8]) { self.image = image }
        var expectedByteCount: UInt64? { advertisedLength ?? UInt64(image.count) }
        func readNextChunk(maxLength: Int) throws -> Data {
            XCTFail("UDF traversal must use slice reads")
            return Data()
        }
        func close() { XCTFail("UDF traversal must leave its borrowed reader open") }
        func readSlice(at offset: UInt64, length: Int) throws -> Data? {
            reads.append((offset, length))
            onRead?()
            if failingOffsets.contains(offset) { throw CocoaError(.fileReadUnknown) }
            if let replacement = replacements[offset] {
                return replacement.count <= length ? replacement : Data(replacement.prefix(length))
            }
            if let payload = distantPayload, offset >= payload.offset,
               let start = Int(exactly: offset - payload.offset), start <= payload.bytes.count,
               length <= payload.bytes.count - start {
                return Data(payload.bytes[start..<(start + length)])
            }
            guard let start = Int(exactly: offset), start <= image.count,
                  length <= image.count - start else { return nil }
            let shortBy = shortReadOffsets.contains(offset) || offset == truncateAt ? 1 : 0
            let end = start + length - (shortBy > 0 && length > 0 ? 1 : 0)
            return (Data([0]) + Data(image[start..<end])).dropFirst()
        }
    }

    func testNestedDirectoriesAndRegularFileHardLinks() throws {
        let reader = Reader(makeImage())
        let result = walk(reader)
        XCTAssertEqual(result.status, .success, result.message ?? "")
        let entries = try XCTUnwrap(result.value)
        XCTAssertEqual(Set(entries.map(\.pathString)), ["child", "file;1", "alias", "child/水"])
        let file = try XCTUnwrap(entries.first { $0.pathString == "file;1" })
        let alias = try XCTUnwrap(entries.first { $0.pathString == "alias" })
        XCTAssertEqual(file.icb, alias.icb)
        XCTAssertEqual(file.allocation, .recorded([extent(8, length: 3)]))
        XCTAssertEqual(file.logicalSize, 3)
        let nested = try XCTUnwrap(entries.first { $0.pathString == "child/水" })
        XCTAssertEqual(nested.allocation, .embedded(byteOffset: diskOffset(4) + 176, byteLength: 2))
        XCTAssertFalse(reader.reads.contains { $0.0 == self.diskOffset(8) }, "Regular file payload must remain unread")
    }

    func testDirectoryPaddingAndFIDCrossingNoncontiguousExtentBoundary() {
        var image = makeImage()
        let parent = fid([], block: 6, child: 1, flags: 0x0a)
        let middle = fid([8] + Array(repeating: 65, count: 250), block: 6, child: 4, implementation: 1692)
        XCTAssertEqual(parent.count + middle.count, 2024)
        let crossing = fid([8, 88], block: 6, child: 4)
        let after = fid([8, 89], block: 9, child: 4)
        let data = parent + middle + crossing + after
        place(Array(data.prefix(2048)), at: 6, in: &image)
        place(Array(data.dropFirst(2048)), at: 9, in: &image)
        let remainder = UInt32(clamping: data.count - 2048)
        place(fe(block: 2, type: 4, layout: 1, size: UInt64(data.count),
                 allocation: longAD(6, length: 2048) + longAD(9, length: remainder)), at: 2, in: &image)
        XCTAssertEqual(walk(Reader(image)).value?.filter { $0.path.count == 2 && $0.path.first == "child" }.count, 3)

        let next = fid([8, 90], block: 7, child: 4)
        place(parent + Array(repeating: 0, count: 2048 - parent.count), at: 6, in: &image)
        place(next, at: 7, in: &image)
        place(fe(block: 2, type: 4, layout: 0, size: UInt64(2048 + next.count),
                 allocation: shortAD(6, length: 2048) + shortAD(7, length: UInt32(clamping: next.count))),
              at: 2, in: &image)
        XCTAssertTrue(walk(Reader(image)).value?.contains { $0.pathString == "child/Z" } == true)
    }

    func testUnsafeMalformedAndDuplicateNames() {
        let invalidNames: [[UInt8]] = [[8, 46, 46], [8, 47], [16, 0xd8, 0], [16, 0], [8, 0], [12, 65]]
        for name in invalidNames {
            var image = makeImage()
            writeRoot([fid(name, block: 1, child: 3)], in: &image)
            assertFailure(walk(Reader(image)), .malformed)
        }
        var image = makeImage()
        writeRoot([fid([8, 65], block: 1, child: 3), fid([16, 0, 65], block: 1, child: 4)], in: &image)
        assertFailure(walk(Reader(image)), .malformed, "Duplicate name")
    }

    func testDirectoryCyclesAndFileTypeDisagreement() {
        var image = makeImage()
        writeRoot([fid([8, 65], block: 1, child: 1, flags: 2)], in: &image)
        assertFailure(walk(Reader(image)), .malformed, "cycle")
        writeRoot([fid([8, 65], block: 1, child: 3, flags: 2)], in: &image)
        assertFailure(walk(Reader(image)), .malformed, "disagree")
    }

    func testParentIdentifierMustPointToTheContainingDirectory() {
        var image = makeImage()
        let badParent = fid([], block: 6, child: 2, flags: 0x0a)
        place(badParent, at: 6, in: &image)
        assertFailure(walk(Reader(image)), .malformed, "parent directory identifier")
    }

    func testEmptyRecordedFileWithZeroLengthAllocationDescriptor() {
        var image = makeImage()
        place(fe(block: 3, type: 5, layout: 0, allocation: shortAD(0, length: 0)), at: 3, in: &image)
        let file = walk(Reader(image)).value?.first { $0.pathString == "file;1" }
        XCTAssertEqual(file?.logicalSize, 0)
        XCTAssertEqual(file?.allocation, .recorded([]))
    }

    func testZeroLengthAllocationDescriptorTrailingData() {
        for layout: UInt16 in [0, 1] {
            var image = makeImage()
            let recorded = layout == 0
                ? shortAD(8, length: 3)
                : longAD(8, length: 3)
            let zero = layout == 0
                ? shortAD(0, length: 0)
                : longAD(0, length: 0)

            place(fe(block: 3, type: 5, layout: layout, size: 3,
                     allocation: recorded + zero + zero),
                  at: 3, in: &image)
            XCTAssertEqual(walk(Reader(image)).status, .success)

            place(fe(block: 3, type: 5, layout: layout, size: 3,
                     allocation: recorded + zero + recorded),
                  at: 3, in: &image)
            assertFailure(walk(Reader(image)), .malformed,
                          "zero-length allocation descriptor")
        }
    }

    func testMalformedDescriptorsAndBounds() {
        var image = makeImage()
        image[Int(diskOffset(1)) + 4] ^= 1
        assertFailure(walk(Reader(image)), .malformed, "checksum")

        image = makeImage()
        image[Int(diskOffset(3)) + 80] ^= 1
        assertFailure(walk(Reader(image)), .malformed, "descriptor CRC")

        image = makeImage()
        writeRoot([fid([8, 65], block: 5, child: 3)], in: &image)
        assertFailure(walk(Reader(image)), .malformed, "tag location")
        writeRoot([fid([8, 65], block: 1, child: 99)], in: &image)
        assertFailure(walk(Reader(image)), .malformed, "partition bounds")

        var identifier = fid([8, 65], block: 1, child: 3)
        put(34, at: 36, width: 2, in: &identifier)
        seal(257, block: 1, in: &identifier)
        writeRoot([identifier], in: &image)
        assertFailure(walk(Reader(image)), .malformed, "record length")

        identifier = fid([8, 65, 66], block: 1, child: 3)
        identifier[identifier.count - 1] = 1
        seal(257, block: 1, in: &identifier)
        writeRoot([identifier], in: &image)
        assertFailure(walk(Reader(image)), .malformed, "padding")

        image = makeImage()
        var file = fe(block: 3, type: 5, layout: 1, size: 3, allocation: longAD(8, length: 3))
        put(16, at: 10, width: 2, in: &file)
        checksum(in: &file)
        place(file, at: 3, in: &image)
        assertFailure(walk(Reader(image)), .malformed, "CRC coverage")
        place(fe(block: 3, type: 5, layout: 1, size: 3, allocation: longAD(8, length: 3, reference: 9)),
              at: 3, in: &image)
        assertFailure(walk(Reader(image)), .malformed, "partition reference")
    }

    func testUnsupportedLiveEntriesFailTheWholeTraversal() {
        let cases: [(UInt8, UInt16, UInt16, UInt16, String)] = [
            (5, 0, 4, 266, "Extended File Entries"),
            (5, 0, 4096, 261, "strategy"),
            (12, 0, 4, 261, "symbolic links"),
            (6, 0, 4, 261, "special file"),
            (5, 2, 4, 261, "allocation descriptor layout")
        ]
        for (type, layout, strategy, tag, message) in cases {
            var image = makeImage()
            place(fe(block: 3, type: type, layout: layout, strategy: strategy, tag: tag), at: 3, in: &image)
            assertFailure(walk(Reader(image)), .unsupported, message)
        }
        let extentTypes: [UInt32] = [0x4000_0000, 0x8000_0000]
        for flag in extentTypes {
            var image = makeImage()
            place(fe(block: 2, type: 4, layout: 0, size: 4, allocation: shortAD(8, length: flag | 4)),
                  at: 2, in: &image)
            assertFailure(walk(Reader(image)), .unsupported, "extents")
        }
        var image = makeImage()
        place(fe(block: 3, type: 5, layout: 0, size: 3, allocation: shortAD(8, length: 0xc000_0003)),
              at: 3, in: &image)
        assertFailure(walk(Reader(image)), .malformed, "continuation extent size")
    }

    func testShortContinuationChainAndCrossExtentRead() throws {
        var image = makeImage()
        place(fe(block: 3, type: 5, layout: 0, size: 2051,
                 allocation: shortAD(8, length: 2048) + shortAD(10, length: 0xc000_0800)), at: 3, in: &image)
        place(aed(block: 10, allocation: shortAD(11, length: 0xc000_0800)), at: 10, in: &image)
        place(aed(block: 11, allocation: shortAD(9, length: 3) + shortAD(0, length: 0)), at: 11, in: &image)
        place(Array(repeating: 0x31, count: 2048), at: 8, in: &image)
        place([0x41, 0x42, 0x43], at: 9, in: &image)
        let reader = Reader(image)
        let fs = filesystem(reader)
        let file = try entry(fs)
        XCTAssertEqual(file.allocation, .recorded([extent(8, length: 2048), extent(9, length: 3)]))
        reader.reads.removeAll()
        let result = fs.readFileRange(file, offset: 2046, length: 5, cancellation: InspectionCancellationToken())
        XCTAssertEqual(result.value, Data([0x31, 0x31, 0x41, 0x42, 0x43]))
        XCTAssertEqual(reader.reads.map { $0.1 }, [2, 3])
    }

    func testLongContinuationForDirectoryAndSparseFile() throws {
        var image = makeImage()
        let directoryLength = fid([], block: 6, child: 1, flags: 0x0a).count
            + fid([16, 0x6c, 0x34], block: 6, child: 4).count
        place(fe(block: 2, type: 4, layout: 1, size: UInt64(directoryLength),
                 allocation: longAD(10, length: 0xc000_0800)), at: 2, in: &image)
        place(aed(block: 10, allocation: longAD(6, length: UInt32(clamping: directoryLength))), at: 10, in: &image)
        place(fe(block: 3, type: 5, layout: 1, size: 6147,
                 allocation: longAD(8, length: 2048) + longAD(11, length: 0xc000_0800)), at: 3, in: &image)
        let table = longAD(7, length: 0x4000_0800) + longAD(0, length: 0x8000_0800) + longAD(9, length: 3)
        place(aed(block: 11, allocation: table), at: 11, in: &image)
        place(Array(repeating: 0x51, count: 2048), at: 8, in: &image)
        place(Array(repeating: 0xff, count: 2048), at: 7, in: &image)
        place([0x61, 0x62, 0x63], at: 9, in: &image)
        let reader = Reader(image)
        let fs = filesystem(reader)
        let file = try entry(fs)
        XCTAssertEqual(file.allocation, .extents([.recorded(extent(8, length: 2048)),
                                                   .allocatedButUnrecorded(extent(7, length: 2048)),
                                                   .unallocated(byteLength: 2048), .recorded(extent(9, length: 3))]))
        XCTAssertTrue(walk(reader).value?.contains { $0.pathString == "child/水" } == true)
        reader.reads.removeAll()
        let result = fs.readFileRange(file, offset: 2047, length: 4100, cancellation: InspectionCancellationToken())
        XCTAssertEqual(result.value, Data([0x51] + Array(repeating: 0, count: 4096) + [0x61, 0x62, 0x63]))
        XCTAssertEqual(reader.reads.map { $0.0 }, [diskOffset(8) + 2047, diskOffset(9)])
        reader.reads.removeAll()
        XCTAssertEqual(fs.readFileRange(file, offset: 4095, length: 2, cancellation: InspectionCancellationToken()).value,
                       Data([0, 0]))
        XCTAssertTrue(reader.reads.isEmpty)
    }

    func testContinuationValidationAndLimits() {
        var image = makeImage()
        place(fe(block: 3, type: 5, layout: 1, size: 3, allocation: longAD(11, length: 0xc000_0800)), at: 3, in: &image)
        let correct = aed(block: 11, allocation: longAD(8, length: 3))
        let badCases: [(record: [UInt8], message: String)] = [
            (aed(block: 11, allocation: longAD(11, length: 0xc000_0800)), "cycle"),
            (aed(block: 10, allocation: longAD(8, length: 3)), "tag location"),
            (aed(block: 11, allocation: longAD(8, length: 3), previous: 3), "fields or length"),
            (aed(block: 11, allocation: [0]), "Misaligned"),
            (aed(block: 11, allocation: longAD(15, length: 0xc000_0800)), "partition bounds"),
            (aed(block: 11, allocation: longAD(10, length: 0xc000_0800, reference: 7)), "partition reference"),
            (aed(block: 11, allocation: longAD(10, length: 0xc000_0800) + longAD(8, length: 3)), "placement")
        ]
        for (record, message) in badCases {
            place(record, at: 11, in: &image)
            assertFailure(walk(Reader(image)), .malformed, message)
        }
        var badCRC = correct
        badCRC[8] ^= 1
        checksum(in: &badCRC)
        place(badCRC, at: 11, in: &image)
        assertFailure(walk(Reader(image)), .malformed, "descriptor CRC")
        var badCoverage = correct
        seal(258, block: 11, in: &badCoverage)
        place(badCoverage, at: 11, in: &image)
        assertFailure(walk(Reader(image)), .malformed, "CRC coverage")
        var badChecksum = correct
        badChecksum[4] ^= 1
        place(badChecksum, at: 11, in: &image)
        assertFailure(walk(Reader(image)), .malformed, "checksum")
        var badLength = correct
        put(2048, at: 20, width: 4, in: &badLength)
        seal(258, block: 11, crcEnd: 24, in: &badLength)
        place(badLength, at: 11, in: &image)
        assertFailure(walk(Reader(image)), .malformed, "fields or length")

        place(correct, at: 11, in: &image)
        let truncated = Reader(image)
        truncated.truncateAt = diskOffset(11)
        assertFailure(walk(truncated), .incomplete, "incomplete slice")
        let cancellation = InspectionCancellationToken()
        let cancelling = Reader(image)
        cancelling.onRead = { [weak reader = cancelling] in
            if reader?.reads.last?.0 == self.diskOffset(11) { cancellation.cancel() }
        }
        assertFailure(walk(cancelling, cancellation: cancellation), .cancelled)
        var limits = ISOFilesystemLimits.default
        limits.maximumUDFAllocationContinuationDepth = 0
        assertFailure(walk(Reader(image), limits: limits), .unsupported, "continuation depth")
        limits = .default
        limits.maximumExtentCount = 1
        assertFailure(walk(Reader(image), limits: limits), .unsupported, "extent limit")
        limits = .default
        limits.maximumMetadataBytes = 3 * 2048
        assertFailure(walk(Reader(image), limits: limits), .unsupported, "metadata budget")
    }

    func testReadsPastFourGiBWithSparseBackingReader() throws {
        let holeLength: UInt32 = 0x3fff_f800
        let fileBlock: UInt32 = 2_200_000
        let fileOffset = UInt64(holeLength) * 5
        var image = makeImage()
        let holes = Array(repeating: shortAD(0, length: 0x8000_0000 | holeLength), count: 5).flatMap { $0 }
        place(fe(block: 3, type: 5, layout: 0, size: fileOffset + 3,
                 allocation: holes + shortAD(fileBlock, length: 3)), at: 3, in: &image)
        let reader = Reader(image)
        reader.advertisedLength = diskOffset(Int(fileBlock) + 1)
        reader.distantPayload = (diskOffset(Int(fileBlock)), [1, 2, 3])
        let fs = filesystem(reader, partitionBlocks: fileBlock + 1)
        let file = try entry(fs)
        XCTAssertGreaterThan(file.logicalSize, UInt64(UInt32.max))
        reader.reads.removeAll()
        let result = fs.readFileRange(file, offset: fileOffset - 2, length: 5, cancellation: InspectionCancellationToken())
        XCTAssertEqual(result.value, Data([0, 0, 1, 2, 3]))
        XCTAssertEqual(reader.reads.map { $0.0 }, [diskOffset(Int(fileBlock))])
    }

    func testEmbeddedReadsAndFileRangeFailures() throws {
        let reader = Reader(makeImage())
        let fs = filesystem(reader)
        let embedded = try entry(fs, path: "child/水")
        let file = try entry(fs)
        let token = InspectionCancellationToken()
        XCTAssertEqual(fs.readFileRange(embedded, offset: 1, length: 1, cancellation: token).value, Data([2]))
        XCTAssertEqual(fs.readFileRange(file, offset: 3, length: 0, cancellation: token).value, Data())
        reader.reads.removeAll()
        XCTAssertEqual(fs.readFileRange(file, offset: UInt64.max, length: 2, cancellation: token).status, .malformed)
        XCTAssertEqual(fs.readFileRange(file, offset: 2, length: 2, cancellation: token).status, .malformed)
        XCTAssertEqual(fs.readFileRange(file, offset: 0, length: -1, cancellation: token).status, .unsupported)
        XCTAssertEqual(fs.readFileRange(file, offset: 0, length: 65_537, cancellation: token).status, .unsupported)
        let forged = UDFRecordedExtent(partitionReferenceIndex: 0, logicalBlockAddress: 8, byteLength: 3, byteOffset: 0)
        let invalid = UDFFilesystemEntry(path: file.path, type: .regularFile, icb: file.icb, logicalSize: 3,
                                         allocation: .recorded([forged]))
        XCTAssertEqual(fs.readFileRange(invalid, offset: 0, length: 1, cancellation: token).status, .malformed)
        let invalidTail = UDFFilesystemEntry(path: file.path, type: .regularFile, icb: file.icb, logicalSize: 3,
                                             allocation: .extents([.recorded(extent(8, length: 3)),
                                                                   .allocatedButUnrecorded(extent(12, length: 2048))]))
        XCTAssertEqual(fs.readFileRange(invalidTail, offset: 0, length: 1, cancellation: token).status, .malformed)
        XCTAssertTrue(reader.reads.isEmpty)
        let forgedEmbedded = UDFFilesystemEntry(path: embedded.path, type: .regularFile, icb: embedded.icb,
                                                logicalSize: 2, allocation: .embedded(byteOffset: diskOffset(4) + 180, byteLength: 2))
        XCTAssertEqual(fs.readFileRange(forgedEmbedded, offset: 0, length: 1, cancellation: token).status, .malformed)
        reader.truncateAt = diskOffset(8)
        XCTAssertEqual(fs.readFileRange(file, offset: 0, length: 3, cancellation: token).status, .incomplete)
        reader.onRead = { token.cancel() }
        XCTAssertEqual(fs.readFileRange(file, offset: 0, length: 3, cancellation: token).status, .cancelled)
    }

    func testPreallocatedFileTailDoesNotExtendLogicalEOF() throws {
        var image = makeImage()
        let table = shortAD(8, length: 3) + shortAD(9, length: 0x4000_0800)
        place(fe(block: 3, type: 5, layout: 0, size: 3, allocation: table), at: 3, in: &image)
        place([1, 2, 3], at: 8, in: &image)
        let reader = Reader(image)
        var limits = ISOFilesystemLimits.default
        limits.maximumReadBytes = 2
        let fs = filesystem(reader, limits: limits)
        let file = try entry(fs)
        reader.reads.removeAll()
        let token = InspectionCancellationToken()
        XCTAssertEqual(fs.readFileRange(file, offset: 1, length: 2, cancellation: token).value, Data([2, 3]))
        XCTAssertEqual(fs.readFileRange(file, offset: 3, length: 1, cancellation: token).status, .malformed)
        XCTAssertEqual(fs.readFileRange(file, offset: 0, length: 3, cancellation: token).status, .unsupported)
        XCTAssertEqual(reader.reads.map { $0.0 }, [diskOffset(8) + 1])
    }

    func testTruncationCancellationAndResourceLimits() {
        let image = makeImage()
        let reader = Reader(image)
        reader.truncateAt = diskOffset(6)
        assertFailure(walk(reader), .incomplete, "incomplete slice")
        assertFailure(walk(Reader(Array(image.dropLast()))), .incomplete, "partition")
        let cancellation = InspectionCancellationToken()
        let cancellingReader = Reader(image)
        cancellingReader.onRead = { cancellation.cancel() }
        assertFailure(walk(cancellingReader, cancellation: cancellation), .cancelled)
        XCTAssertEqual(cancellingReader.reads.count, 1)
        assertFailure(walk(cancellingReader, cancellation: cancellation), .cancelled)
        XCTAssertEqual(cancellingReader.reads.count, 1)

        var limits = ISOFilesystemLimits.default
        limits.maximumReadBytes = 191
        let limitedReader = Reader(image)
        XCTAssertEqual(walk(limitedReader, limits: limits).status, .success)
        XCTAssertTrue(limitedReader.reads.allSatisfy { $0.1 <= 191 })
        limits.maximumMetadataBytes = 2048
        assertFailure(walk(Reader(image), limits: limits), .unsupported, "metadata budget")
        limits = .default
        limits.maximumDepth = 1
        assertFailure(walk(Reader(image), limits: limits), .unsupported, "depth limit")
        limits = .default
        limits.maximumEntryCount = 3
        assertFailure(walk(Reader(image), limits: limits), .unsupported, "entry limit")
        limits = .default
        limits.maximumExtentCount = 0
        assertFailure(walk(Reader(image), limits: limits), .unsupported, "extent limit")
        limits = .default
        limits.maximumPathLength = 4
        assertFailure(walk(Reader(image), limits: limits), .unsupported, "path length")
    }

    func testTrustedUDFSessionStreamsRecordedEmbeddedAndEmptyFiles() throws {
        var image = makeImage()
        place([0x41, 0x42, 0x43], at: 8, in: &image)
        writeRoot([
            fid([8] + Array("child".utf8), block: 1, child: 2, flags: 2),
            fid([8] + Array("file;1".utf8), block: 1, child: 3),
            fid([8] + Array("alias".utf8), block: 1, child: 3),
            fid([8] + Array("empty".utf8), block: 1, child: 5)
        ], in: &image)
        place(fe(block: 5, type: 5, layout: 3, size: 0), at: 5, in: &image)
        let reader = Reader(image)
        let session = try ExtractionSourceSession(reader: reader, udfVolume: udfVolume(),
                                                  totalByteCount: UInt64(image.count))
        let inventory = try XCTUnwrap(session.enumerate(cancellation: InspectionCancellationToken()).value)
        XCTAssertEqual(inventory.filesystemKind, .udf)
        XCTAssertNil(inventory.filesystemView)
        let extractionReady = try XCTUnwrap(session.validatedExtractionInventory(
            cancellation: InspectionCancellationToken()).value)
        let readyPaths = extractionReady.entries.map(\.entry.path.value)
        XCTAssertLessThan(try XCTUnwrap(readyPaths.firstIndex(of: "child")),
                          try XCTUnwrap(readyPaths.firstIndex(of: "child/水")))
        let recorded = try XCTUnwrap(inventory.entries.first { $0.entry.path.value == "file;1" })
        let embedded = try XCTUnwrap(inventory.entries.first { $0.entry.path.value == "child/水" })
        let empty = try XCTUnwrap(inventory.entries.first { $0.entry.path.value == "empty" })

        let recordedCursor = try session.makeFileCursor(for: recorded.identifier,
                                                        cancellation: InspectionCancellationToken())
        XCTAssertEqual(try recordedCursor.readNext(maximumBytes: 2, cancellation: InspectionCancellationToken()).data,
                       Data([0x41, 0x42]))
        let recordedTail = try recordedCursor.readNext(maximumBytes: 2, cancellation: InspectionCancellationToken())
        XCTAssertEqual(recordedTail.data, Data([0x43]))
        XCTAssertTrue(recordedTail.isEOF)

        let embeddedCursor = try session.makeFileCursor(for: embedded.identifier,
                                                        cancellation: InspectionCancellationToken())
        XCTAssertEqual(try embeddedCursor.readNext(cancellation: InspectionCancellationToken()).data, Data([1, 2]))
        let emptyCursor = try session.makeFileCursor(for: empty.identifier,
                                                     cancellation: InspectionCancellationToken())
        let emptyEOF = try emptyCursor.readNext(cancellation: InspectionCancellationToken())
        XCTAssertEqual(emptyEOF.data, Data())
        XCTAssertTrue(emptyEOF.isEOF)
        XCTAssertTrue(reader.reads.allSatisfy { $0.1 <= 64 * 1024 })
    }

    func testUDFEnumerationStopsWhenEntryValidationRejects() throws {
        let image = makeImage()
        let reader = Reader(image)
        let filesystem = UDFFilesystemReader(
            reader: reader,
            volume: udfVolume(),
            totalByteCount: UInt64(image.count),
            limits: .default
        )

        var visited = 0
        let result = filesystem.enumerateEntries(
            cancellation: InspectionCancellationToken()
        ) { _ in
            visited += 1
            throw ISOFilesystemFailure(.unsupported,
                "Test inventory budget exceeded.")
        }

        XCTAssertEqual(visited, 1)
        XCTAssertEqual(result.status, .unsupported)
        XCTAssertNil(result.value)
    }

    func testTrustedUDFCursorStreamsSparseFragmentedAndContinuationAllocations() throws {
        var image = makeImage()
        let table = shortAD(8, length: 2048) + shortAD(10, length: 0xc000_0800)
        place(fe(block: 3, type: 5, layout: 0, size: 6147, allocation: table), at: 3, in: &image)
        place(aed(block: 10, allocation: shortAD(7, length: 0x4000_0800)
                  + shortAD(0, length: 0x8000_0800) + shortAD(9, length: 3)), at: 10, in: &image)
        place(Array(repeating: 0x51, count: 2048), at: 8, in: &image)
        place(Array(repeating: 0xff, count: 2048), at: 7, in: &image)
        place([0x61, 0x62, 0x63], at: 9, in: &image)
        let reader = Reader(image)
        let session = try ExtractionSourceSession(reader: reader, udfVolume: udfVolume(),
                                                  totalByteCount: UInt64(image.count))
        let inventory = try XCTUnwrap(session.enumerate(cancellation: InspectionCancellationToken()).value)
        let file = try XCTUnwrap(inventory.entries.first { $0.entry.path.value == "file;1" })
        let cursor = try session.makeFileCursor(for: file.identifier, cancellation: InspectionCancellationToken())
        let first = try cursor.readNext(maximumBytes: 2050, cancellation: InspectionCancellationToken())
        let second = try cursor.readNext(maximumBytes: 2048, cancellation: InspectionCancellationToken())
        let third = try cursor.readNext(maximumBytes: 2048, cancellation: InspectionCancellationToken())
        let last = try cursor.readNext(maximumBytes: 1, cancellation: InspectionCancellationToken())
        XCTAssertEqual(first.data, Data(repeating: 0x51, count: 2048) + Data([0, 0]))
        XCTAssertEqual(second.data, Data(repeating: 0, count: 2048))
        XCTAssertEqual(third.data, Data(repeating: 0, count: 2046) + Data([0x61, 0x62]))
        XCTAssertEqual(last.data, Data([0x63]))
        XCTAssertTrue(last.isEOF)
        XCTAssertTrue(reader.reads.allSatisfy { $0.1 <= 64 * 1024 })
    }

    func testUDFSessionRejectsForeignNonRegularAndMalformedOriginEntries() throws {
        let image = makeImage()
        let reader = Reader(image)
        let first = try ExtractionSourceSession(reader: reader, udfVolume: udfVolume(), totalByteCount: UInt64(image.count))
        let second = try ExtractionSourceSession(reader: Reader(image), udfVolume: udfVolume(), totalByteCount: UInt64(image.count))
        let firstInventory = try XCTUnwrap(first.enumerate(cancellation: InspectionCancellationToken()).value)
        let secondInventory = try XCTUnwrap(second.enumerate(cancellation: InspectionCancellationToken()).value)
        let regular = try XCTUnwrap(firstInventory.entries.first { $0.entry.path.value == "file;1" })
        let foreign = try XCTUnwrap(secondInventory.entries.first { $0.entry.path.value == "file;1" })
        XCTAssertThrowsError(try first.makeFileCursor(for: foreign.identifier, cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionSourceSessionError, .foreignEntryIdentifier)
        }
        let fabricated = ExtractionEntryIdentifier(sessionID: first.sessionID, value: UUID())
        XCTAssertThrowsError(try first.makeFileCursor(for: fabricated, cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionSourceSessionError, .unknownEntryIdentifier)
        }
        let directory = try XCTUnwrap(firstInventory.entries.first { $0.entry.path.value == "child" })
        XCTAssertThrowsError(try first.makeFileCursor(for: directory.identifier, cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionSourceSessionError, .unsupportedEntryType)
        }
        let fileEntryOffset = Int(diskOffset(3))
        var corrupted = Array(image[fileEntryOffset..<(fileEntryOffset + 2048)])
        corrupted[8] ^= 1
        reader.replacements[diskOffset(3)] = Data(corrupted)
        XCTAssertThrowsError(try first.makeFileCursor(for: regular.identifier, cancellation: InspectionCancellationToken())) {
            guard let sessionError = $0 as? ExtractionSourceSessionError,
                  case .fileEntryRejected(.malformed, _) = sessionError else {
                return XCTFail("Expected a malformed originating File Entry, got \($0)")
            }
        }
        first.invalidate()
        XCTAssertThrowsError(try first.makeFileCursor(for: regular.identifier, cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionSourceSessionError, .invalidated)
        }
    }

    func testUDFSessionShortReadCancellationLimitsAndPermanentInvalidation() throws {
        var image = makeImage()
        place([1, 2, 3], at: 8, in: &image)
        let reader = Reader(image)
        let session = try ExtractionSourceSession(reader: reader, udfVolume: udfVolume(), totalByteCount: UInt64(image.count),
            sourceIdentity: ExtractionSourceIdentity(opaqueIdentifier: "udf-source", byteCount: UInt64(image.count)))
        let inventory = try XCTUnwrap(session.enumerate(cancellation: InspectionCancellationToken()).value)
        let file = try XCTUnwrap(inventory.entries.first { $0.entry.path.value == "file;1" })
        let cursor = try session.makeFileCursor(for: file.identifier, cancellation: InspectionCancellationToken())
        XCTAssertThrowsError(try cursor.readNext(maximumBytes: 65 * 1024, cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionCursorError, .invalidChunkSize)
        }
        reader.failingOffsets.insert(diskOffset(8))
        XCTAssertThrowsError(try cursor.readNext(maximumBytes: 3, cancellation: InspectionCancellationToken())) {
            guard let cursorError = $0 as? ExtractionCursorError, case .sourceRead = cursorError else {
                return XCTFail("Expected a UDF source read failure, got \($0)")
            }
        }
        XCTAssertEqual(cursor.currentLogicalOffset ?? UInt64.max, 0)
        reader.failingOffsets.removeAll()
        reader.shortReadOffsets.insert(diskOffset(8))
        XCTAssertThrowsError(try cursor.readNext(maximumBytes: 3, cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionCursorError, .shortRead)
        }
        XCTAssertEqual(cursor.currentLogicalOffset ?? UInt64.max, 0, "A failed read must not advance cursor state.")
        reader.shortReadOffsets.removeAll()
        let cancelled = InspectionCancellationToken()
        reader.onRead = { cancelled.cancel() }
        XCTAssertThrowsError(try cursor.readNext(maximumBytes: 3, cancellation: cancelled)) {
            XCTAssertEqual($0 as? ExtractionCursorError, .cancelled)
        }
        XCTAssertEqual(cursor.currentLogicalOffset ?? UInt64.max, 0)
        reader.onRead = nil
        XCTAssertEqual(try cursor.readNext(maximumBytes: 3, cancellation: InspectionCancellationToken()).data,
                       Data([1, 2, 3]))
        reader.advertisedLength = UInt64(image.count - 1)
        XCTAssertThrowsError(try cursor.readNext(cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionCursorError, .sourceChanged)
        }
        XCTAssertThrowsError(try cursor.readNext(cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionCursorError, .sessionInvalidated)
        }

        let identitySession = try ExtractionSourceSession(reader: Reader(image), udfVolume: udfVolume(),
            totalByteCount: UInt64(image.count), sourceIdentity: ExtractionSourceIdentity(opaqueIdentifier: "udf-a"))
        XCTAssertEqual(identitySession.enumerate(cancellation: InspectionCancellationToken()).status, .success)
        XCTAssertThrowsError(try identitySession.validateSourceIdentity(
            ExtractionSourceIdentity(opaqueIdentifier: "udf-b", byteCount: UInt64(image.count)))) {
            XCTAssertEqual($0 as? ExtractionSourceSessionError, .sourceIdentityChanged)
        }

        var fsLimits = ISOFilesystemLimits.default
        fsLimits.maximumEntryCount = 3
        let limited = try ExtractionSourceSession(reader: Reader(image), udfVolume: udfVolume(),
            totalByteCount: UInt64(image.count), limits: try ExtractionResourceLimits(filesystemLimits: fsLimits))
        let rejected = limited.enumerate(cancellation: InspectionCancellationToken())
        XCTAssertEqual(rejected.status, .unsupported)
        XCTAssertNil(rejected.value)

        let damagedReader = Reader(image)
        var damagedFileEntry = Array(image[Int(diskOffset(3))..<(Int(diskOffset(3)) + 2048)])
        damagedFileEntry[8] ^= 1
        damagedReader.replacements[diskOffset(3)] = Data(damagedFileEntry)
        let damagedSession = try ExtractionSourceSession(reader: damagedReader, udfVolume: udfVolume(),
                                                         totalByteCount: UInt64(image.count))
        let failed = damagedSession.enumerate(cancellation: InspectionCancellationToken())
        XCTAssertEqual(failed.status, .malformed)
        XCTAssertNil(failed.value, "A failed UDF traversal must not expose identifiers collected before failure.")

        let truncatedReader = Reader(image)
        truncatedReader.advertisedLength = UInt64(image.count - 1)
        let truncatedSession = try ExtractionSourceSession(reader: truncatedReader, udfVolume: udfVolume(),
                                                            totalByteCount: UInt64(image.count))
        let truncated = truncatedSession.enumerate(cancellation: InspectionCancellationToken())
        XCTAssertEqual(truncated.status, .incomplete)
        XCTAssertNil(truncated.value)
    }

    private func walk(_ reader: Reader, limits: ISOFilesystemLimits = .default,
                      cancellation: InspectionCancellationToken = InspectionCancellationToken())
        -> ISOFilesystemReadResult<[UDFFilesystemEntry]> {
        filesystem(reader, limits: limits).enumerateEntries(cancellation: cancellation)
    }

    private func filesystem(_ reader: Reader, limits: ISOFilesystemLimits = .default,
                            partitionBlocks: UInt32 = 12) -> UDFFilesystemReader {
        UDFFilesystemReader(reader: reader, volume: udfVolume(partitionBlocks: partitionBlocks), limits: limits)
    }

    private func udfVolume(partitionBlocks: UInt32 = 12) -> UDFVolumeMetadata {
        let partition = UDFPhysicalPartition(number: 7, volumeSequenceNumber: 1, startSector: 4,
                                             blockCount: partitionBlocks, accessType: 1)
        let set = UDFFileSetMetadata(identifier: "test", sequenceExtent: extent(0, length: 2048),
                                     descriptorLogicalBlock: 0, rootDirectoryICB: extent(1, length: 2048))
        let volume = UDFVolumeMetadata(volumeIdentifier: "test", volumeSetIdentifier: "test", logicalVolumeIdentifier: "test",
                                       logicalBlockSize: 2048, revision: 0x0102, minimumReadRevision: 0x0102,
                                       isIntegrityClosed: true, partition: partition, fileSet: set)
        return volume
    }

    private func entry(_ filesystem: UDFFilesystemReader, path: String = "file;1") throws -> UDFFilesystemEntry {
        let result = filesystem.enumerateEntries(cancellation: InspectionCancellationToken())
        return try XCTUnwrap(result.value?.first { $0.pathString == path }, result.message ?? "")
    }

    private func assertFailure(_ result: ISOFilesystemReadResult<[UDFFilesystemEntry]>, _ status: ISOFilesystemReadStatus,
                               _ message: String = "", file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(result.status, status, result.message ?? "", file: file, line: line)
        XCTAssertNil(result.value, file: file, line: line)
        if !message.isEmpty {
            XCTAssertTrue(result.message?.contains(message) == true, result.message ?? "", file: file, line: line)
        }
    }

    private func makeImage() -> [UInt8] {
        var image = [UInt8](repeating: 0, count: 16 * blockSize)
        writeRoot([
            fid([8] + Array("child".utf8), block: 1, child: 2, flags: 2),
            fid([8] + Array("file;1".utf8), block: 1, child: 3),
            fid([8] + Array("alias".utf8), block: 1, child: 3),
            fid([8] + Array("alias".utf8), block: 1, child: 0, flags: 4, icbLength: 0)
        ], in: &image)
        let nested = fid([], block: 6, child: 1, flags: 0x0a) + fid([16, 0x6c, 0x34], block: 6, child: 4)
        let length = UInt32(clamping: nested.count)
        place(fe(block: 2, type: 4, layout: 0, size: UInt64(length), allocation: shortAD(6, length: length)), at: 2, in: &image)
        place(nested, at: 6, in: &image)
        place(fe(block: 3, type: 5, layout: 1, size: 3, allocation: longAD(8, length: 3)), at: 3, in: &image)
        place(fe(block: 4, type: 5, layout: 3, size: 2, allocation: [1, 2]), at: 4, in: &image)
        return image
    }

    private func writeRoot(_ children: [[UInt8]], in image: inout [UInt8]) {
        var data = fid([], block: 1, child: 1, flags: 0x0a)
        children.forEach { data.append(contentsOf: $0) }
        place(fe(block: 1, type: 4, layout: 3, size: UInt64(data.count), allocation: data), at: 1, in: &image)
    }

    private func diskOffset(_ block: Int) -> UInt64 { UInt64((partitionStart + block) * blockSize) }

    private func extent(_ block: UInt32, length: UInt32) -> UDFRecordedExtent {
        UDFRecordedExtent(partitionReferenceIndex: 0, logicalBlockAddress: block, byteLength: length,
                          byteOffset: diskOffset(Int(block)))
    }

    private func place(_ bytes: [UInt8], at block: Int, in image: inout [UInt8]) {
        let start = Int(diskOffset(block))
        image.replaceSubrange(start..<(start + bytes.count), with: bytes)
    }

    private func fe(block: UInt32, type: UInt8, layout: UInt16, strategy: UInt16 = 4, tag: UInt16 = 261,
                    size: UInt64 = 0, allocation: [UInt8] = []) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 176)
        put(UInt32(strategy), at: 20, width: 2, in: &bytes)
        put(1, at: 24, width: 2, in: &bytes)
        bytes[27] = type
        put(UInt32(layout), at: 34, width: 2, in: &bytes)
        put(UInt32(truncatingIfNeeded: size), at: 56, width: 4, in: &bytes)
        put(UInt32(truncatingIfNeeded: size >> 32), at: 60, width: 4, in: &bytes)
        put(UInt32(clamping: allocation.count), at: 172, width: 4, in: &bytes)
        bytes.append(contentsOf: allocation)
        seal(tag, block: block, in: &bytes)
        return bytes
    }

    private func aed(block: UInt32, allocation: [UInt8], previous: UInt32 = 0) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 24)
        put(previous, at: 16, width: 4, in: &bytes)
        put(UInt32(clamping: allocation.count), at: 20, width: 4, in: &bytes)
        bytes.append(contentsOf: allocation)
        seal(258, block: block, crcEnd: 24, in: &bytes)
        return bytes
    }

    private func fid(_ name: [UInt8], block: UInt32, child: UInt32, flags: UInt8 = 0,
                     icbLength: UInt32 = 2048, implementation: Int = 0) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 38 + implementation)
        bytes[16] = 1
        bytes[18] = flags
        bytes[19] = UInt8(clamping: name.count)
        bytes.replaceSubrange(20..<36, with: longAD(child, length: icbLength))
        put(UInt32(clamping: implementation), at: 36, width: 2, in: &bytes)
        bytes.append(contentsOf: name)
        while !bytes.count.isMultiple(of: 4) { bytes.append(0) }
        seal(257, block: block, in: &bytes)
        return bytes
    }

    private func shortAD(_ block: UInt32, length: UInt32) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 8)
        put(length, at: 0, width: 4, in: &bytes)
        put(block, at: 4, width: 4, in: &bytes)
        return bytes
    }

    private func longAD(_ block: UInt32, length: UInt32, reference: UInt16 = 0) -> [UInt8] {
        var bytes = shortAD(block, length: length) + [UInt8](repeating: 0, count: 8)
        put(UInt32(reference), at: 8, width: 2, in: &bytes)
        return bytes
    }

    private func seal(_ tag: UInt16, block: UInt32, crcEnd: Int? = nil, in bytes: inout [UInt8]) {
        put(UInt32(tag), at: 0, width: 2, in: &bytes)
        bytes[2] = 2
        put(block, at: 12, width: 4, in: &bytes)
        let end = crcEnd ?? bytes.count
        put(UInt32(clamping: end - 16), at: 10, width: 2, in: &bytes)
        var crc: UInt16 = 0
        for byte in bytes[16..<end] {
            crc ^= UInt16(byte) << 8
            for _ in 0..<8 { crc = (crc << 1) ^ (crc & 0x8000 == 0 ? 0 : 0x1021) }
        }
        put(UInt32(crc), at: 8, width: 2, in: &bytes)
        checksum(in: &bytes)
    }

    private func checksum(in bytes: inout [UInt8]) {
        bytes[4] = 0
        bytes[4] = bytes.prefix(16).reduce(0, &+)
    }

    private func put(_ value: UInt32, at offset: Int, width: Int, in bytes: inout [UInt8]) {
        for index in 0..<width { bytes[offset + index] = UInt8(truncatingIfNeeded: value >> (8 * index)) }
    }
}
