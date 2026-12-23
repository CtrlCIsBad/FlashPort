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

        init(_ image: [UInt8]) { self.image = image }
        var expectedByteCount: UInt64? { UInt64(image.count) }
        func readNextChunk(maxLength: Int) throws -> Data {
            XCTFail("UDF traversal must use slice reads")
            return Data()
        }
        func close() { XCTFail("UDF traversal must leave its borrowed reader open") }
        func readSlice(at offset: UInt64, length: Int) throws -> Data? {
            reads.append((offset, length))
            onRead?()
            guard let start = Int(exactly: offset), start <= image.count,
                  length <= image.count - start else { return nil }
            let end = start + length - (offset == truncateAt ? 1 : 0)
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
        place(fe(block: 2, type: 4, layout: 1, size: UInt32(clamping: data.count),
                 allocation: longAD(6, length: 2048) + longAD(9, length: remainder)), at: 2, in: &image)
        XCTAssertEqual(walk(Reader(image)).value?.filter { $0.path.count == 2 && $0.path.first == "child" }.count, 3)

        let next = fid([8, 90], block: 7, child: 4)
        place(parent + Array(repeating: 0, count: 2048 - parent.count), at: 6, in: &image)
        place(next, at: 7, in: &image)
        place(fe(block: 2, type: 4, layout: 0, size: UInt32(clamping: 2048 + next.count),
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
        let extentTypes: [UInt32] = [0x4000_0000, 0x8000_0000, 0xc000_0000]
        for flag in extentTypes {
            var image = makeImage()
            place(fe(block: 3, type: 5, layout: 0, size: 3, allocation: shortAD(8, length: flag | 3)),
                  at: 3, in: &image)
            assertFailure(walk(Reader(image)), .unsupported, "extents")
        }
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

    private func walk(_ reader: Reader, limits: ISOFilesystemLimits = .default,
                      cancellation: InspectionCancellationToken = InspectionCancellationToken())
        -> ISOFilesystemReadResult<[UDFFilesystemEntry]> {
        let partition = UDFPhysicalPartition(number: 7, volumeSequenceNumber: 1, startSector: 4, blockCount: 12, accessType: 1)
        let set = UDFFileSetMetadata(identifier: "test", sequenceExtent: extent(0, length: 2048),
                                     descriptorLogicalBlock: 0, rootDirectoryICB: extent(1, length: 2048))
        let volume = UDFVolumeMetadata(volumeIdentifier: "test", volumeSetIdentifier: "test", logicalVolumeIdentifier: "test",
                                       logicalBlockSize: 2048, revision: 0x0102, minimumReadRevision: 0x0102,
                                       isIntegrityClosed: true, partition: partition, fileSet: set)
        return UDFFilesystemReader(reader: reader, volume: volume, limits: limits).enumerateEntries(cancellation: cancellation)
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
        place(fe(block: 2, type: 4, layout: 0, size: length, allocation: shortAD(6, length: length)), at: 2, in: &image)
        place(nested, at: 6, in: &image)
        place(fe(block: 3, type: 5, layout: 1, size: 3, allocation: longAD(8, length: 3)), at: 3, in: &image)
        place(fe(block: 4, type: 5, layout: 3, size: 2, allocation: [1, 2]), at: 4, in: &image)
        return image
    }

    private func writeRoot(_ children: [[UInt8]], in image: inout [UInt8]) {
        var data = fid([], block: 1, child: 1, flags: 0x0a)
        children.forEach { data.append(contentsOf: $0) }
        place(fe(block: 1, type: 4, layout: 3, size: UInt32(clamping: data.count), allocation: data), at: 1, in: &image)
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
                    size: UInt32 = 0, allocation: [UInt8] = []) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 176)
        put(UInt32(strategy), at: 20, width: 2, in: &bytes)
        put(1, at: 24, width: 2, in: &bytes)
        bytes[27] = type
        put(UInt32(layout), at: 34, width: 2, in: &bytes)
        put(size, at: 56, width: 4, in: &bytes)
        put(UInt32(clamping: allocation.count), at: 172, width: 4, in: &bytes)
        bytes.append(contentsOf: allocation)
        seal(tag, block: block, in: &bytes)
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

    private func seal(_ tag: UInt16, block: UInt32, in bytes: inout [UInt8]) {
        put(UInt32(tag), at: 0, width: 2, in: &bytes)
        bytes[2] = 2
        put(block, at: 12, width: 4, in: &bytes)
        put(UInt32(clamping: bytes.count - 16), at: 10, width: 2, in: &bytes)
        var crc: UInt16 = 0
        for byte in bytes.dropFirst(16) {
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
