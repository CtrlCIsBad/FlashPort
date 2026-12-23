import XCTest
@testable import FlashPort

final class ElToritoCatalogParserTests: XCTestCase {
    private final class Reader: ByteChunkReading {
        let data: Data
        var sliceReads = 0
        var sequentialReads = 0
        var closeCalls = 0
        var expectedByteCount: UInt64? { UInt64(data.count) }
        init(_ data: Data) { self.data = data }
        func readNextChunk(maxLength: Int) throws -> Data { sequentialReads += 1; return Data() }
        func readSlice(at offset: UInt64, length: Int) throws -> Data? {
            sliceReads += 1
            guard offset <= UInt64(data.count), UInt64(length) <= UInt64(data.count) - offset else { return nil }
            return data.subdata(in: Int(offset)..<Int(offset) + length)
        }
        func close() { closeCalls += 1 }
    }
    func testBIOSInitialAndEFISectionEntriesWithPlatformChange() {
        let image = fixture()
        let result = ElToritoCatalogParser.parse(catalogLBA: 20, reader: Reader(image), totalByteCount: UInt64(image.count))
        XCTAssertEqual(result.status, .success, result.message ?? "")
        XCTAssertEqual(result.value?.entries.count, 3)
        XCTAssertEqual(result.value?.entries[0].platform, .x86)
        XCTAssertEqual(result.value?.entries[0].bootableFlagSet, true)
        XCTAssertEqual(result.value?.entries[1].platform, .efi)
        XCTAssertEqual(result.value?.entries[2].platform, .powerPC)
        XCTAssertEqual(result.value?.entries[1].bootableFlagSet, true)
    }
    func testValidationFieldsAndSectionOrderingAreRejected() {
        for mutate in [0, 1, 2, 3, 4] {
            var image = fixture()
            let index = 20 * 2048 + [0, 30, 2, 3, 32][mutate]
            image[index] ^= 1
            XCTAssertNotEqual(ElToritoCatalogParser.parse(catalogLBA: 20, reader: Reader(image), totalByteCount: UInt64(image.count)).status, .success)
        }
        var image = fixture()
        image[20 * 2048 + 64] = 0x90
        image[20 * 2048 + 66] = 0xff
        XCTAssertNotEqual(ElToritoCatalogParser.parse(catalogLBA: 20, reader: Reader(image), totalByteCount: UInt64(image.count)).status, .success)
    }
    func testBoundsCancellationAndLimits() {
        let image = fixture()
        XCTAssertEqual(ElToritoCatalogParser.parse(catalogLBA: 90, reader: Reader(image), totalByteCount: UInt64(image.count)).status, .malformed)
        let token = InspectionCancellationToken(); token.cancel()
        XCTAssertEqual(ElToritoCatalogParser.parse(catalogLBA: 20, reader: Reader(image), totalByteCount: UInt64(image.count), cancellation: token).status, .cancelled)
        var limits = ISOFilesystemLimits.default; limits.maximumReadBytes = 32
        XCTAssertEqual(ElToritoCatalogParser.parse(catalogLBA: 20, reader: Reader(image), totalByteCount: UInt64(image.count), limits: limits).status, .success)
        XCTAssertEqual(ElToritoCatalogParser.parse(catalogLBA: 20, reader: Reader(Data(image.prefix(20 * 2048 + 48))), totalByteCount: UInt64(20 * 2048 + 48)).status, .incomplete)
    }
    func testInitialOnlyCatalogAndBorrowedReader() {
        var image = fixture()
        let base = 20 * 2048
        image.replaceSubrange(
            (base + 64)..<(base + 192),
            with: Data(repeating: 0, count: 128)
        )
        let reader = Reader(image)
        let result = ElToritoCatalogParser.parse(
            catalogLBA: 20, reader: reader,
            totalByteCount: UInt64(image.count)
        )
        XCTAssertEqual(result.status, .success)
        XCTAssertEqual(result.value?.entries.count, 1)
        XCTAssertEqual(reader.sliceReads, 3)
        XCTAssertEqual(reader.sequentialReads, 0)
        XCTAssertEqual(reader.closeCalls, 0)
    }

    func testBoundedReadsAndMetadataBudget() {
        let image = fixture()
        let reader = Reader(image)
        var limits = ISOFilesystemLimits.default
        limits.maximumReadBytes = 32
        let result = ElToritoCatalogParser.parse(
            catalogLBA: 20, reader: reader,
            totalByteCount: UInt64(image.count),
            limits: limits
        )
        XCTAssertEqual(result.status, .success)
        XCTAssertEqual(reader.sliceReads, 6)
        XCTAssertEqual(reader.sequentialReads, 0)
        XCTAssertEqual(reader.closeCalls, 0)

        limits.maximumMetadataBytes = 64
        XCTAssertEqual(ElToritoCatalogParser.parse(
            catalogLBA: 20, reader: Reader(image),
            totalByteCount: UInt64(image.count),
            limits: limits
        ).status, .incomplete)
    }

    func testMissingFinalSection() {
        var image = fixture()
        image[20 * 2048 + 128] = 0x90
        XCTAssertEqual(ElToritoCatalogParser.parse(
            catalogLBA: 20, reader: Reader(image),
            totalByteCount: UInt64(image.count)
        ).status, .incomplete)
    }

    func testSystemTypeAndLoadSegment() {
        var image = fixture()
        let offset = 20 * 2048 + 96
        image[offset + 2] = 0x34
        image[offset + 3] = 0x12
        image[offset + 4] = 0x83
        let result = ElToritoCatalogParser.parse(
            catalogLBA: 20, reader: Reader(image),
            totalByteCount: UInt64(image.count)
        )
        XCTAssertEqual(result.status, .success)
        XCTAssertEqual(result.value?.entries[1].loadSegment, 0x1234)
        XCTAssertEqual(result.value?.entries[1].systemType, 0x83)
    }

    func testReservedByteAndUnsupportedExtension() {
        let offset = 20 * 2048 + 96
        var image = fixture()
        image[offset + 5] = 1
        XCTAssertEqual(ElToritoCatalogParser.parse(
            catalogLBA: 20, reader: Reader(image),
            totalByteCount: UInt64(image.count)
        ).status, .malformed)

        image = fixture()
        image[offset + 1] = 0x20
        XCTAssertEqual(ElToritoCatalogParser.parse(
            catalogLBA: 20, reader: Reader(image),
            totalByteCount: UInt64(image.count)
        ).status, .unsupported)
    }

    func testBootImageLoadRangeExceedsImage() {
        var image = fixture()
        let offset = 20 * 2048 + 32
        image[offset + 8] = 63
        image[offset + 6] = 5
        XCTAssertEqual(ElToritoCatalogParser.parse(
            catalogLBA: 20, reader: Reader(image),
            totalByteCount: UInt64(image.count)
        ).status, .malformed)
    }

    private func fixture() -> Data {
        var image = Data(repeating: 0, count: 64 * 2048)
        let base = 20 * 2048
        var validation = Data(repeating: 0, count: 32)
        validation[0] = 1; validation[1] = 0; validation[30] = 0x55; validation[31] = 0xaa
        var sum: UInt16 = 0
        for i in stride(from: 0, to: 32, by: 2) { sum &+= UInt16(validation[i]) | UInt16(validation[i + 1]) << 8 }
        let checksum = 0 &- sum
        validation[28] = UInt8(checksum & 0xff); validation[29] = UInt8(checksum >> 8)
        image.replaceSubrange(base..<(base + 32), with: validation)
        image.replaceSubrange((base + 32)..<(base + 64), with: entry(indicator: 0x88, media: 0, lba: 30))
        var section = Data(repeating: 0, count: 32); section[0] = 0x90; section[1] = 0xef; section[2] = 1
        image.replaceSubrange((base + 64)..<(base + 96), with: section)
        image.replaceSubrange((base + 96)..<(base + 128), with: entry(indicator: 0x88, media: 0, lba: 31))
        section = Data(repeating: 0, count: 32); section[0] = 0x91; section[1] = 1; section[2] = 1
        image.replaceSubrange((base + 128)..<(base + 160), with: section)
        image.replaceSubrange((base + 160)..<(base + 192), with: entry(indicator: 0, media: 0, lba: 0))
        return image
    }
    private func entry(indicator: UInt8, media: UInt8, lba: UInt32) -> Data {
        var d = Data(repeating: 0, count: 32); d[0] = indicator; d[1] = media
        d[6] = 4; d[8] = UInt8(lba & 255); d[9] = UInt8((lba >> 8) & 255)
        d[10] = UInt8((lba >> 16) & 255); d[11] = UInt8(lba >> 24)
        return d
    }
}
