import XCTest
@testable import FlashPort

final class ISO9660FilesystemReaderTests: XCTestCase {
    private let block = 2048
    private let imageSize = 100 * 2048

    private final class SliceReader: ByteChunkReading {
        let bytes: Data
        var slices: [(UInt64, Int)] = []
        var sequentialReads = 0
        var onSlice: (() -> Void)?
        var returnsNonzeroStartIndex = false
        init(_ bytes: Data) { self.bytes = bytes }
        var expectedByteCount: UInt64? { UInt64(bytes.count) }
        func readNextChunk(maxLength: Int) throws -> Data { sequentialReads += 1; return Data() }
        func readSlice(at offset: UInt64, length: Int) throws -> Data? {
            slices.append((offset, length))
            onSlice?()
            guard offset <= UInt64(bytes.count), UInt64(length) <= UInt64(bytes.count) - offset else { return nil }
            let value = bytes.subdata(in: Int(offset)..<Int(offset) + length)
            if returnsNonzeroStartIndex {
                var wrapped = Data([0])
                wrapped.append(value)
                return wrapped.dropFirst()
            }
            return value
        }
        func close() {}
    }

    private final class SparseReader: ByteChunkReading {
        let directoryImage: Data
        let byteCount: UInt64
        let firstStart: UInt64
        let firstEnd: UInt64
        let secondStart: UInt64
        var slices: [(UInt64, Int)] = []
        init(image: Data, byteCount: UInt64, firstStart: UInt64, firstLength: UInt64, secondStart: UInt64) {
            directoryImage = image; self.byteCount = byteCount; self.firstStart = firstStart
            firstEnd = firstStart + firstLength; self.secondStart = secondStart
        }
        var expectedByteCount: UInt64? { byteCount }
        func readNextChunk(maxLength: Int) throws -> Data { Data() }
        func readSlice(at offset: UInt64, length: Int) throws -> Data? {
            slices.append((offset, length))
            let (end, overflow) = offset.addingReportingOverflow(UInt64(length))
            guard !overflow, end <= byteCount else { return nil }
            if offset <= UInt64(directoryImage.count), end <= UInt64(directoryImage.count) {
                return directoryImage.subdata(in: Int(offset)..<Int(end))
            }
            if offset >= firstStart, end <= firstEnd { return Data(repeating: 0x11, count: length) }
            if offset >= secondStart { return Data(repeating: 0x22, count: length) }
            return nil
        }
        func close() {}
    }

    func testTraversesNestedDirectoriesAndSkipsCurrentParentAndSectorPadding() throws {
        var image = makeImage()
        var nested = Data()
        nested.append(record(id: [0], lba: 22, size: 2048, flags: 2))
        nested.append(record(id: [1], lba: 20, size: 2048, flags: 2))
        nested.append(record(id: Array("INNER.TXT;1".utf8), lba: 24, size: 3))
        image.replaceSubrange((22 * block)..<(22 * block + nested.count), with: nested)
        let root = record(id: [0], lba: 20, size: 2048, flags: 2)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
            + record(id: Array("SUBDIR".utf8), lba: 22, size: 2048, flags: 2)
            + record(id: Array("ROOT.TXT;2".utf8), lba: 23, size: 2)
        image.replaceSubrange((20 * block)..<(20 * block + root.count), with: root)
        let reader = SliceReader(image)
        let (fs, token) = try filesystem(reader, image)
        var entries: [ISO9660FilesystemEntry] = []
        let result = fs.enumerateEntries(cancellation: token) { entries.append($0) }
        XCTAssertEqual(result.status, .success)
        XCTAssertEqual(entries.map(\.pathString), ["SUBDIR", "SUBDIR/INNER.TXT", "ROOT.TXT"])
        XCTAssertEqual(entries.last?.path.first?.originalIdentifier, "ROOT.TXT;2")
        XCTAssertEqual(reader.sequentialReads, 0)
        XCTAssertTrue(reader.slices.allSatisfy { $0.1 <= 64 * 1024 })
    }

    func testTraversalContinuesAcrossMultipleDirectorySectors() throws {
        var image = makeImage()
        setRootLength(4096, in: &image)
        let firstSector = record(id: [0], lba: 20, size: 4096, flags: 2)
            + record(id: [1], lba: 20, size: 4096, flags: 2)
        image.replaceSubrange((20 * block)..<(20 * block + firstSector.count), with: firstSector)
        let secondSectorEntry = record(id: Array("SECOND.TXT;1".utf8), lba: 24, size: 1)
        image.replaceSubrange((21 * block)..<(21 * block + secondSectorEntry.count), with: secondSectorEntry)
        let reader = SliceReader(image)
        let (fs, token) = try filesystem(reader, image)
        var entries: [ISO9660FilesystemEntry] = []
        XCTAssertEqual(fs.enumerateEntries(cancellation: token) { entries.append($0) }.status, .success)
        XCTAssertEqual(entries.map(\.pathString), ["SECOND.TXT"])
        XCTAssertTrue(reader.slices.contains { $0.0 == UInt64(20 * block) })
        XCTAssertTrue(reader.slices.contains { $0.0 == UInt64(21 * block) })
    }

    func testDirectoryParsingSupportsDataWithNonzeroStartIndex() throws {
        var image = makeImage()
        let directory = record(id: [0], lba: 20, size: 2048, flags: 2)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
            + record(id: Array("INDEXED.TXT".utf8), lba: 24, size: 1)
        image.replaceSubrange((20 * block)..<(20 * block + directory.count), with: directory)
        let reader = SliceReader(image)
        reader.returnsNonzeroStartIndex = true
        let sample = try XCTUnwrap(reader.readSlice(at: UInt64(20 * block), length: 2048))
        XCTAssertEqual(sample.startIndex, 1)
        let (fs, token) = try filesystem(reader, image)
        var entries: [ISO9660FilesystemEntry] = []
        XCTAssertEqual(fs.enumerateEntries(cancellation: token) { entries.append($0) }.status, .success)
        XCTAssertEqual(entries.first?.pathString, "INDEXED.TXT")
    }

    func testStructuredPVDRequiresValidTerminatedISOSequenceButNotValidMBR() throws {
        let validImage = makeImage()
        let valid = ISOStructureParser.parse(headerData: validImage, totalByteCount: UInt64(validImage.count))
        XCTAssertEqual(valid.primaryVolumeDescriptor?.volumeIdentifier, "TESTVOL")
        XCTAssertEqual(valid.primaryVolumeDescriptor?.rootDirectoryExtendedAttributeBlocks, 0)

        var validRootAttribute = validImage
        validRootAttribute[32_768 + 157] = 1
        let withRootAttribute = ISOStructureParser.parse(headerData: validRootAttribute, totalByteCount: UInt64(validRootAttribute.count))
        XCTAssertEqual(withRootAttribute.findings.first { $0.kind == .iso9660 }?.status, .recognized)
        XCTAssertEqual(withRootAttribute.primaryVolumeDescriptor?.rootDirectoryExtendedAttributeBlocks, 1)

        var malformedMBR = validImage
        malformedMBR[446] = 1
        malformedMBR[450] = 0x83
        put32(1, &malformedMBR, 454); put32(10, &malformedMBR, 458)
        malformedMBR[510] = 0x55; malformedMBR[511] = 0xaa
        let independent = ISOStructureParser.parse(headerData: malformedMBR, totalByteCount: UInt64(malformedMBR.count))
        XCTAssertEqual(independent.findings.first { $0.kind == .mbr }?.status, .malformedOrTruncated)
        XCTAssertNotNil(independent.primaryVolumeDescriptor)

        var malformedGPT = validImage
        malformedGPT.replaceSubrange(512..<520, with: Data("EFI PART".utf8))
        let gptIndependent = ISOStructureParser.parse(headerData: malformedGPT, totalByteCount: UInt64(malformedGPT.count))
        XCTAssertEqual(gptIndependent.findings.first { $0.kind == .gpt }?.status, .malformedOrTruncated)
        XCTAssertNotNil(gptIndependent.primaryVolumeDescriptor)

        var unterminated = validImage
        unterminated.replaceSubrange(34_816..<36_864, with: Data(count: 2048))
        XCTAssertNil(ISOStructureParser.parse(headerData: unterminated, totalByteCount: UInt64(unterminated.count)).primaryVolumeDescriptor)

        var badRootBounds = validImage
        put32(21, &badRootBounds, 32_768 + 80); put32BE(21, &badRootBounds, 32_768 + 84)
        badRootBounds[32_768 + 157] = 1
        let outOfBoundsRoot = ISOStructureParser.parse(headerData: badRootBounds, totalByteCount: UInt64(badRootBounds.count))
        XCTAssertEqual(outOfBoundsRoot.findings.first { $0.kind == .iso9660 }?.status, .malformedOrTruncated)
        XCTAssertNil(outOfBoundsRoot.primaryVolumeDescriptor)
    }

    func testReadRangeRejectsInconsistentOrOutOfBoundsCallerSuppliedExtentsBeforeReading() throws {
        let image = makeImage()
        let reader = SliceReader(image)
        let volume = try XCTUnwrap(ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count)).primaryVolumeDescriptor)
        let fs = ISO9660FilesystemReader(reader: reader, volume: volume, totalByteCount: UInt64(image.count))
        let component = try ISO9660PathComponent(identifier: "CALLER")
        let token = InspectionCancellationToken()
        let badCases: [(ISO9660FilesystemEntry, ISOFilesystemReadStatus)] = [
            (ISO9660FilesystemEntry(path: [component], type: .regularFile, logicalSize: 2,
                                    extents: [ISO9660Extent(logicalBlockAddress: 24, byteOffset: 24 * 2048, byteLength: 1, extendedAttributeBlockCount: 0)]), .malformed),
            (ISO9660FilesystemEntry(path: [component], type: .regularFile, logicalSize: 1,
                                    extents: [ISO9660Extent(logicalBlockAddress: 24, byteOffset: 25 * 2048, byteLength: 1, extendedAttributeBlockCount: 0)]), .malformed),
            (ISO9660FilesystemEntry(path: [component], type: .regularFile, logicalSize: UInt64.max,
                                    extents: [ISO9660Extent(logicalBlockAddress: 1, byteOffset: 2048, byteLength: UInt64.max, extendedAttributeBlockCount: 0)]), .malformed),
            (ISO9660FilesystemEntry(path: [component], type: .regularFile, logicalSize: 2049,
                                    extents: [ISO9660Extent(logicalBlockAddress: 99, byteOffset: 99 * 2048, byteLength: 2049, extendedAttributeBlockCount: 0)]), .malformed),
            (ISO9660FilesystemEntry(path: [component], type: .regularFile, logicalSize: 1, extents: []), .malformed)
        ]
        for (entry, expected) in badCases {
            let before = reader.slices.count
            XCTAssertEqual(fs.readFileRange(entry, offset: 0, length: 1, cancellation: token).status, expected)
            XCTAssertEqual(reader.slices.count, before, "Invalid extent metadata must fail before any read.")
        }
        let shortSource = ISO9660FilesystemReader(reader: reader, volume: volume, totalByteCount: UInt64(image.count - 1))
        let sourceBoundEntry = ISO9660FilesystemEntry(path: [component], type: .regularFile, logicalSize: 2048,
                                                       extents: [ISO9660Extent(logicalBlockAddress: 99, byteOffset: 99 * 2048,
                                                                               byteLength: 2048, extendedAttributeBlockCount: 0)])
        let beforeShortRead = reader.slices.count
        XCTAssertEqual(shortSource.readFileRange(sourceBoundEntry, offset: 0, length: 1, cancellation: token).status, .incomplete)
        XCTAssertEqual(reader.slices.count, beforeShortRead)
        let extentLimited = ISO9660FilesystemReader(reader: reader, volume: volume, totalByteCount: UInt64(image.count),
                                                    limits: ISOFilesystemLimits(maximumDepth: 128, maximumEntryCount: 100_000,
                                                                                maximumMetadataBytes: 16 * 1024 * 1024,
                                                                                maximumExtentCount: 0, maximumPathLength: 4096,
                                                                                maximumReadBytes: 64 * 1024))
        XCTAssertEqual(extentLimited.readFileRange(
            ISO9660FilesystemEntry(path: [component], type: .regularFile, logicalSize: 0,
                                   extents: [ISO9660Extent(logicalBlockAddress: 24, byteOffset: 24 * 2048, byteLength: 0, extendedAttributeBlockCount: 0)]),
            offset: 0, length: 0, cancellation: token).status, .unsupported)
        let validEmpty = ISO9660FilesystemEntry(path: [component], type: .regularFile, logicalSize: 0,
                                                 extents: [ISO9660Extent(logicalBlockAddress: 24, byteOffset: 24 * 2048, byteLength: 0, extendedAttributeBlockCount: 0)])
        XCTAssertEqual(fs.readFileRange(validEmpty, offset: UInt64.max, length: 1, cancellation: token).status, .malformed)
    }

    func testDirectorySectorLimitAndMetadataBudgetAreCheckedBeforeReads() throws {
        let image = makeImage()
        let volume = try XCTUnwrap(ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count)).primaryVolumeDescriptor)
        let token = InspectionCancellationToken()
        var tooSmall = ISOFilesystemLimits.default
        tooSmall.maximumReadBytes = 1024
        let smallReader = SliceReader(image)
        XCTAssertEqual(ISO9660FilesystemReader(reader: smallReader, volume: volume, totalByteCount: UInt64(image.count), limits: tooSmall)
            .enumerateEntries(cancellation: token) { _ in }.status, .unsupported)
        XCTAssertTrue(smallReader.slices.isEmpty)

        var tooLittleMetadata = ISOFilesystemLimits.default
        tooLittleMetadata.maximumMetadataBytes = 2047
        let metadataReader = SliceReader(image)
        XCTAssertEqual(ISO9660FilesystemReader(reader: metadataReader, volume: volume, totalByteCount: UInt64(image.count), limits: tooLittleMetadata)
            .enumerateEntries(cancellation: token) { _ in }.status, .unsupported)
        XCTAssertTrue(metadataReader.slices.isEmpty)
    }

    func testEmptyAndMultiExtentFilesAndRangeAcrossExtents() throws {
        var image = makeImage()
        let records = record(id: [0], lba: 20, size: 2048, flags: 2)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
            + record(id: Array("EMPTY".utf8), lba: 24, size: 0)
            + record(id: Array("JOINED.BIN;1".utf8), lba: 25, size: 3, flags: 0x80)
            + record(id: Array("JOINED.BIN;1".utf8), lba: 26, size: 4)
        image.replaceSubrange((20 * block)..<(20 * block + records.count), with: records)
        image.replaceSubrange((25 * block)..<(25 * block + 3), with: Data([1, 2, 3]))
        image.replaceSubrange((26 * block)..<(26 * block + 4), with: Data([4, 5, 6, 7]))
        let reader = SliceReader(image)
        let (fs, token) = try filesystem(reader, image)
        var entries: [ISO9660FilesystemEntry] = []
        XCTAssertEqual(fs.enumerateEntries(cancellation: token) { entries.append($0) }.status, .success)
        XCTAssertEqual(entries[0].logicalSize, 0)
        XCTAssertEqual(entries[1].logicalSize, 7)
        XCTAssertEqual(entries[1].extents.count, 2)
        XCTAssertEqual(fs.readFileRange(entries[1], offset: 2, length: 4, cancellation: token).value, Data([3, 4, 5, 6]))
        var extentLimits = ISOFilesystemLimits.default
        extentLimits.maximumExtentCount = 1
        XCTAssertEqual(ISO9660FilesystemReader(reader: reader, volume: try XCTUnwrap(ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count)).primaryVolumeDescriptor), totalByteCount: UInt64(image.count), limits: extentLimits)
            .enumerateEntries(cancellation: token) { _ in }.status, .unsupported)
    }

    func testSparseMultiExtentFileExceedsFourGiBAndReadsAcrossLargeOffset() throws {
        var image = makeImage()
        put32(3_000_000, &image, 32_768 + 80)
        put32BE(3_000_000, &image, 32_768 + 84)
        let segmentLength: UInt32 = 2_147_483_648
        let secondSegmentLength = segmentLength + 4_096
        let secondLBA: UInt32 = 1_100_000
        let records = record(id: [0], lba: 20, size: 2048, flags: 2)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
            + record(id: Array("HUGE.BIN;1".utf8), lba: 25, size: segmentLength, flags: 0x80)
            + record(id: Array("HUGE.BIN;1".utf8), lba: secondLBA, size: secondSegmentLength)
        image.replaceSubrange((20 * block)..<(20 * block + records.count), with: records)
        let total = UInt64(6_500_000_000)
        let firstStart = UInt64(25 * block)
        let secondStart = UInt64(secondLBA) * UInt64(block)
        let reader = SparseReader(image: image, byteCount: total, firstStart: firstStart,
                                  firstLength: UInt64(segmentLength), secondStart: secondStart)
        let volume = try XCTUnwrap(ISOStructureParser.parse(headerData: image, totalByteCount: total).primaryVolumeDescriptor)
        let fs = ISO9660FilesystemReader(reader: reader, volume: volume, totalByteCount: total)
        var entries: [ISO9660FilesystemEntry] = []
        XCTAssertEqual(fs.enumerateEntries(cancellation: InspectionCancellationToken()) { entries.append($0) }.status, .success)
        let huge = try XCTUnwrap(entries.first)
        let fourGiB = UInt64(1) << 32
        XCTAssertEqual(huge.logicalSize, 4_294_971_392)
        XCTAssertGreaterThan(huge.logicalSize, fourGiB)
        XCTAssertEqual(huge.extents.count, 2)
        let token = InspectionCancellationToken()
        let result = fs.readFileRange(huge, offset: UInt64(segmentLength) - 3, length: 6, cancellation: token)
        XCTAssertEqual(result.status, .success)
        XCTAssertEqual(result.value, Data([0x11, 0x11, 0x11, 0x22, 0x22, 0x22]))
        let aboveFourGiB = fs.readFileRange(huge, offset: fourGiB, length: 4, cancellation: token)
        XCTAssertEqual(aboveFourGiB.status, .success)
        XCTAssertEqual(aboveFourGiB.value, Data([0x22, 0x22, 0x22, 0x22]))
        XCTAssertTrue(reader.slices.suffix(2).allSatisfy { $0.1 <= 64 * 1024 })
    }

    func testExtendedAttributeBlocksAreSkippedForDataExtent() throws {
        var image = makeImage()
        let record = record(id: [0], lba: 20, size: 2048, flags: 2)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
            + record(id: Array("DATA".utf8), lba: 24, size: 2, attributes: 1)
        image.replaceSubrange((20 * block)..<(20 * block + record.count), with: record)
        image.replaceSubrange((25 * block)..<(25 * block + 2), with: Data([8, 9]))
        let reader = SliceReader(image)
        let (fs, token) = try filesystem(reader, image)
        var entries: [ISO9660FilesystemEntry] = []
        XCTAssertEqual(fs.enumerateEntries(cancellation: token) { entries.append($0) }.status, .success)
        XCTAssertEqual(entries.first?.extents.first?.byteOffset, UInt64(25 * block))
        XCTAssertEqual(fs.readFileRange(entries[0], offset: 0, length: 2, cancellation: token).value, Data([8, 9]))
    }

    func testMalformedEndianPaddingAndRecordBoundaryAreRejected() throws {
        for corrupt in ["endian", "padding", "length", "sectorPadding"] {
            var image = makeImage()
            var rec = record(id: Array("FILE".utf8), lba: 24, size: 1)
            if corrupt == "endian" { rec[6] ^= 1 }
            if corrupt == "padding" { rec[37] = 7 }
            if corrupt == "length" { rec[0] = 33 }
            var dir = record(id: [0], lba: 20, size: 2048, flags: 2) + record(id: [1], lba: 20, size: 2048, flags: 2)
            if corrupt == "sectorPadding" {
                image[20 * block + dir.count + 1] = 1
            } else {
                dir.append(rec)
            }
            image.replaceSubrange((20 * block)..<(20 * block + dir.count), with: dir)
            let (fs, token) = try filesystem(SliceReader(image), image)
            XCTAssertEqual(fs.enumerateEntries(cancellation: token) { _ in }.status, .malformed, corrupt)
        }
    }

    func testRejectsOddLengthDirectoryRecords() throws {
        var image = makeImage()
        var odd = record(id: Array("ODD".utf8), lba: 24, size: 1)
        odd[0] = 35
        let directory = record(id: [0], lba: 20, size: 2048, flags: 2)
            + record(id: [1], lba: 20, size: 2048, flags: 2) + odd
        image.replaceSubrange((20 * block)..<(20 * block + directory.count), with: directory)
        let (fs, token) = try filesystem(SliceReader(image), image)
        let result = fs.enumerateEntries(cancellation: token) { _ in }
        XCTAssertEqual(result.status, .malformed)
        XCTAssertTrue(result.message?.contains("length must be even") == true)
    }

    func testMultiExtentSectionsRequireConsistentSemanticFlagsButAllowProtectionToDiffer() throws {
        for differingFlag in [UInt8(0x01), 0x02, 0x04, 0x08, 0x20] {
            var image = makeImage()
            let records = record(id: [0], lba: 20, size: 2048, flags: 2)
                + record(id: [1], lba: 20, size: 2048, flags: 2)
                + record(id: Array("SECTIONS.BIN;1".utf8), lba: 24, size: 1, flags: 0x80)
                + record(id: Array("SECTIONS.BIN;1".utf8), lba: 25, size: 1, flags: differingFlag)
            image.replaceSubrange((20 * block)..<(20 * block + records.count), with: records)
            let (fs, token) = try filesystem(SliceReader(image), image)
            XCTAssertEqual(fs.enumerateEntries(cancellation: token) { _ in }.status, .malformed,
                           "Changed flag 0x\(String(differingFlag, radix: 16)) must be rejected.")
        }

        var protectedSection = makeImage()
        let protectedRecords = record(id: [0], lba: 20, size: 2048, flags: 2)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
            + record(id: Array("PROTECTED.BIN;1".utf8), lba: 24, size: 1, flags: 0x90)
            + record(id: Array("PROTECTED.BIN;1".utf8), lba: 25, size: 1)
        protectedSection.replaceSubrange((20 * block)..<(20 * block + protectedRecords.count), with: protectedRecords)
        let (protectedFS, protectedToken) = try filesystem(SliceReader(protectedSection), protectedSection)
        let protectedResult = protectedFS.enumerateEntries(cancellation: protectedToken) { _ in }
        XCTAssertEqual(protectedResult.status, .unsupported)
        XCTAssertTrue(protectedResult.message?.contains("Protected ISO files") == true)

        var associated = makeImage()
        let associatedRecords = record(id: [0], lba: 20, size: 2048, flags: 2)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
            + record(id: Array("ASSOCIATED.BIN;1".utf8), lba: 24, size: 1, flags: 0x04)
        associated.replaceSubrange((20 * block)..<(20 * block + associatedRecords.count), with: associatedRecords)
        let (associatedFS, associatedToken) = try filesystem(SliceReader(associated), associated)
        let associatedResult = associatedFS.enumerateEntries(cancellation: associatedToken) { _ in }
        XCTAssertEqual(associatedResult.status, .unsupported)
        XCTAssertTrue(associatedResult.message?.contains("Associated ISO files") == true)
    }

    func testCurrentAndParentRecordsMustAppearOnceInInitialPositions() throws {
        let dot = record(id: [0], lba: 20, size: 2048, flags: 2)
        let parent = record(id: [1], lba: 20, size: 2048, flags: 2)
        let file = record(id: Array("ENTRY.TXT;1".utf8), lba: 24, size: 1)
        let cases: [(String, Data)] = [
            ("missing current", parent + file),
            ("missing parent", dot + file),
            ("duplicated current", dot + dot + parent + file),
            ("duplicated parent", dot + parent + parent + file),
            ("parent before current", parent + dot + file),
            ("parent after file", dot + parent + file + parent)
        ]
        for (name, contents) in cases {
            var image = makeImage()
            image.replaceSubrange((20 * block)..<(20 * block + contents.count), with: contents)
            let (fs, token) = try filesystem(SliceReader(image), image)
            XCTAssertEqual(fs.enumerateEntries(cancellation: token) { _ in }.status, .malformed, name)
        }
    }

    func testOutOfBoundsUnsafeDuplicateCycleAndIncompleteMultiExtentAreRejected() throws {
        let cases: [(String, [Data], ISOFilesystemReadStatus)] = [
            ("bounds", [record(id: Array("BAD".utf8), lba: 99, size: 4096)], .malformed),
            ("unsafe", [record(id: Array("../X".utf8), lba: 24, size: 1)], .malformed),
            ("duplicate", [record(id: Array("NAME;1".utf8), lba: 24, size: 1), record(id: Array("NAME;2".utf8), lba: 25, size: 1)], .malformed),
            ("cycle", [record(id: Array("LOOP".utf8), lba: 20, size: 2048, flags: 2)], .malformed),
            ("multi", [record(id: Array("PART".utf8), lba: 24, size: 1, flags: 0x80)], .incomplete)
        ]
        for (name, entries, expected) in cases {
            var image = makeImage()
            let directory = record(id: [0], lba: 20, size: 2048, flags: 2) + record(id: [1], lba: 20, size: 2048, flags: 2) + entries.reduce(into: Data()) { $0.append($1) }
            image.replaceSubrange((20 * block)..<(20 * block + directory.count), with: directory)
            let (fs, token) = try filesystem(SliceReader(image), image)
            XCTAssertEqual(fs.enumerateEntries(cancellation: token) { _ in }.status, expected, name)
        }
    }

    func testLimitsCancellationAndTruncatedReadsAreReported() throws {
        var image = makeImage()
        let recs = record(id: [0], lba: 20, size: 2048, flags: 2) + record(id: [1], lba: 20, size: 2048, flags: 2)
            + record(id: Array("FILE".utf8), lba: 24, size: 1)
        image.replaceSubrange((20 * block)..<(20 * block + recs.count), with: recs)
        let (reader, parsed, token) = try details(image)
        var limits = ISOFilesystemLimits.default
        limits.maximumEntryCount = 0
        XCTAssertEqual(ISO9660FilesystemReader(reader: reader, volume: parsed, totalByteCount: UInt64(image.count), limits: limits)
            .enumerateEntries(cancellation: token) { _ in }.status, .unsupported)
        let cancelled = InspectionCancellationToken(); cancelled.cancel()
        XCTAssertEqual(ISO9660FilesystemReader(reader: reader, volume: parsed, totalByteCount: UInt64(image.count))
            .enumerateEntries(cancellation: cancelled) { _ in }.status, .cancelled)

        let duringReadToken = InspectionCancellationToken()
        let cancellingReader = SliceReader(image)
        cancellingReader.onSlice = { duringReadToken.cancel() }
        var callbacksAfterReadCancellation = 0
        XCTAssertEqual(ISO9660FilesystemReader(reader: cancellingReader, volume: parsed, totalByteCount: UInt64(image.count))
            .enumerateEntries(cancellation: duringReadToken) { _ in callbacksAfterReadCancellation += 1 }.status, .cancelled)
        XCTAssertEqual(callbacksAfterReadCancellation, 0)

        let afterCallbackToken = InspectionCancellationToken()
        var callbacksBeforeCancel = 0
        XCTAssertEqual(ISO9660FilesystemReader(reader: SliceReader(image), volume: parsed, totalByteCount: UInt64(image.count))
            .enumerateEntries(cancellation: afterCallbackToken) { _ in
                callbacksBeforeCancel += 1
                afterCallbackToken.cancel()
            }.status, .cancelled)
        XCTAssertEqual(callbacksBeforeCancel, 1)

        var pathLimits = ISOFilesystemLimits.default
        pathLimits.maximumPathLength = 3
        XCTAssertEqual(ISO9660FilesystemReader(reader: reader, volume: parsed, totalByteCount: UInt64(image.count), limits: pathLimits)
            .enumerateEntries(cancellation: token) { _ in }.status, .unsupported)
        var metadataLimits = ISOFilesystemLimits.default
        metadataLimits.maximumMetadataBytes = 0
        XCTAssertEqual(ISO9660FilesystemReader(reader: reader, volume: parsed, totalByteCount: UInt64(image.count), limits: metadataLimits)
            .enumerateEntries(cancellation: token) { _ in }.status, .unsupported)

        let file = ISO9660FilesystemEntry(path: [try ISO9660PathComponent(identifier: "FILE")], type: .regularFile,
                                          logicalSize: 1, extents: [ISO9660Extent(logicalBlockAddress: 99, byteOffset: UInt64(image.count + 1), byteLength: 1, extendedAttributeBlockCount: 0)])
        XCTAssertEqual(ISO9660FilesystemReader(reader: reader, volume: parsed, totalByteCount: UInt64(image.count))
            .readFileRange(file, offset: 0, length: 1, cancellation: token).status, .malformed)
        XCTAssertEqual(ISO9660FilesystemReader(reader: reader, volume: parsed, totalByteCount: UInt64(image.count))
            .readFileRange(file, offset: 0, length: 65 * 1024, cancellation: token).status, .unsupported)
    }

    func testMultiVolumeAndInterleavedLayoutsAreExplicitlyUnsupported() throws {
        var multi = makeImage()
        put16(2, &multi, 32_768 + 120); put16BE(2, &multi, 32_768 + 122)
        let (multiFS, token) = try filesystem(SliceReader(multi), multi)
        XCTAssertEqual(multiFS.enumerateEntries(cancellation: token) { _ in }.status, .unsupported)

        var interleaved = makeImage()
        var directory = record(id: [0], lba: 20, size: 2048, flags: 2)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
            + record(id: Array("FILE".utf8), lba: 24, size: 1)
        directory[68 + 26] = 1 // file-unit size in final record
        interleaved.replaceSubrange((20 * block)..<(20 * block + directory.count), with: directory)
        let (interleaveFS, interleaveToken) = try filesystem(SliceReader(interleaved), interleaved)
        XCTAssertEqual(interleaveFS.enumerateEntries(cancellation: interleaveToken) { _ in }.status, .unsupported)
    }

    func testRepeatedDirectoryOffsetWithDifferentLengthAndInvalidSpecialRecordsFail() throws {
        var cycleImage = makeImage()
        let child = record(id: Array("ALIAS".utf8), lba: 20, size: 1024, flags: 2)
        let cycleDirectory = record(id: [0], lba: 20, size: 2048, flags: 2)
            + record(id: [1], lba: 20, size: 2048, flags: 2) + child
        cycleImage.replaceSubrange((20 * block)..<(20 * block + cycleDirectory.count), with: cycleDirectory)
        let (cycleFS, cycleToken) = try filesystem(SliceReader(cycleImage), cycleImage)
        XCTAssertEqual(cycleFS.enumerateEntries(cancellation: cycleToken) { _ in }.status, .malformed)

        var invalidFlags = makeImage()
        var dot = record(id: [0], lba: 20, size: 2048, flags: 2)
        dot[25] = 0
        let badFlagRecords = dot + record(id: [1], lba: 20, size: 2048, flags: 2)
        invalidFlags.replaceSubrange((20 * block)..<(20 * block + badFlagRecords.count), with: badFlagRecords)
        let (flagsFS, flagsToken) = try filesystem(SliceReader(invalidFlags), invalidFlags)
        XCTAssertEqual(flagsFS.enumerateEntries(cancellation: flagsToken) { _ in }.status, .malformed)

        var wrongVolume = makeImage()
        let wrongVolumeRecords = record(id: [0], lba: 20, size: 2048, flags: 2)
            + record(id: [1], lba: 20, size: 2048, flags: 2, sequence: 2)
        wrongVolume.replaceSubrange((20 * block)..<(20 * block + wrongVolumeRecords.count), with: wrongVolumeRecords)
        let (volumeFS, volumeToken) = try filesystem(SliceReader(wrongVolume), wrongVolume)
        XCTAssertEqual(volumeFS.enumerateEntries(cancellation: volumeToken) { _ in }.status, .unsupported)

        var interrupted = makeImage()
        let interruptedRecords = record(id: [0], lba: 20, size: 2048, flags: 2)
            + record(id: Array("PENDING".utf8), lba: 24, size: 2048, flags: 0x80)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
        interrupted.replaceSubrange((20 * block)..<(20 * block + interruptedRecords.count), with: interruptedRecords)
        let (interruptedFS, interruptedToken) = try filesystem(SliceReader(interrupted), interrupted)
        XCTAssertEqual(interruptedFS.enumerateEntries(cancellation: interruptedToken) { _ in }.status, .malformed)

        var zeroDirectory = makeImage()
        let zeroRecords = record(id: [0], lba: 20, size: 2048, flags: 2)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
            + record(id: Array("EMPTYDIR".utf8), lba: 24, size: 0, flags: 2)
        zeroDirectory.replaceSubrange((20 * block)..<(20 * block + zeroRecords.count), with: zeroRecords)
        let (zeroFS, zeroToken) = try filesystem(SliceReader(zeroDirectory), zeroDirectory)
        XCTAssertEqual(zeroFS.enumerateEntries(cancellation: zeroToken) { _ in }.status, .malformed)

        var interleavedSpecial = makeImage()
        var dotWithInterleave = record(id: [0], lba: 20, size: 2048, flags: 2)
        dotWithInterleave[26] = 1
        let interleavedSpecialRecords = dotWithInterleave + record(id: [1], lba: 20, size: 2048, flags: 2)
        interleavedSpecial.replaceSubrange((20 * block)..<(20 * block + interleavedSpecialRecords.count), with: interleavedSpecialRecords)
        let (specialFS, specialToken) = try filesystem(SliceReader(interleavedSpecial), interleavedSpecial)
        XCTAssertEqual(specialFS.enumerateEntries(cancellation: specialToken) { _ in }.status, .unsupported)

        let emptyRoot = ISO9660PrimaryVolumeDescriptor(
            volumeIdentifier: "TESTVOL", volumeSpaceSizeInBlocks: 100, volumeSetSize: 1,
            volumeSequenceNumber: 1, logicalBlockSize: 2048, rootDirectoryExtentLBA: 20,
            rootDirectoryDataLength: 0, rootDirectoryExtendedAttributeBlocks: 0
        )
        XCTAssertEqual(ISO9660FilesystemReader(reader: SliceReader(makeImage()), volume: emptyRoot, totalByteCount: UInt64(imageSize))
            .enumerateEntries(cancellation: InspectionCancellationToken()) { _ in }.status, .malformed)
    }

    private func filesystem(_ reader: SliceReader, _ image: Data) throws -> (ISO9660FilesystemReader, InspectionCancellationToken) {
        let (_, volume, token) = try details(image, reader: reader)
        return (ISO9660FilesystemReader(reader: reader, volume: volume, totalByteCount: UInt64(image.count)), token)
    }

    private func details(_ image: Data, reader supplied: SliceReader? = nil) throws -> (SliceReader, ISO9660PrimaryVolumeDescriptor, InspectionCancellationToken) {
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let volume = try XCTUnwrap(report.primaryVolumeDescriptor)
        return (supplied ?? SliceReader(image), volume, InspectionCancellationToken())
    }

    private func makeImage() -> Data {
        var image = Data(count: imageSize)
        let pvd = 32_768
        image[pvd] = 1; image.replaceSubrange((pvd + 1)..<(pvd + 6), with: Data("CD001".utf8)); image[pvd + 6] = 1
        image.replaceSubrange((pvd + 40)..<(pvd + 48), with: Data("TESTVOL ".utf8))
        put32(100, &image, pvd + 80); put32BE(100, &image, pvd + 84)
        put16(1, &image, pvd + 120); put16BE(1, &image, pvd + 122)
        put16(1, &image, pvd + 124); put16BE(1, &image, pvd + 126)
        put16(2048, &image, pvd + 128); put16BE(2048, &image, pvd + 130)
        put32(1, &image, pvd + 132); put32BE(1, &image, pvd + 136)
        image[pvd + 156] = 34
        image[pvd + 157] = 0
        put32(20, &image, pvd + 158); put32BE(20, &image, pvd + 162)
        put32(2048, &image, pvd + 166); put32BE(2048, &image, pvd + 170)
        image[pvd + 181] = 2
        put16(1, &image, pvd + 184); put16BE(1, &image, pvd + 186)
        image[pvd + 188] = 1; image[pvd + 189] = 0; image[pvd + 881] = 1
        let term = pvd + 2048
        image[term] = 255; image.replaceSubrange((term + 1)..<(term + 6), with: Data("CD001".utf8)); image[term + 6] = 1
        return image
    }

    private func record(id: [UInt8], lba: UInt32, size: UInt32, flags: UInt8 = 0, attributes: UInt8 = 0, sequence: UInt16 = 1) -> Data {
        let length = 33 + id.count + (id.count % 2 == 0 ? 1 : 0)
        var d = Data(count: length)
        d[0] = UInt8(length); d[1] = attributes
        put32(lba, &d, 2); put32BE(lba, &d, 6); put32(size, &d, 10); put32BE(size, &d, 14)
        d[25] = flags; put16(sequence, &d, 28); put16BE(sequence, &d, 30); d[32] = UInt8(id.count)
        d.replaceSubrange(33..<(33 + id.count), with: Data(id))
        return d
    }
    private func put16(_ n: UInt16, _ d: inout Data, _ i: Int) { d[i] = UInt8(n & 255); d[i + 1] = UInt8(n >> 8) }
    private func put16BE(_ n: UInt16, _ d: inout Data, _ i: Int) { d[i] = UInt8(n >> 8); d[i + 1] = UInt8(n & 255) }
    private func put32(_ n: UInt32, _ d: inout Data, _ i: Int) { for b in 0..<4 { d[i + b] = UInt8((n >> (8 * b)) & 255) } }
    private func put32BE(_ n: UInt32, _ d: inout Data, _ i: Int) { for b in 0..<4 { d[i + b] = UInt8((n >> (8 * (3 - b))) & 255) } }
    private func setRootLength(_ length: UInt32, in image: inout Data) {
        put32(length, &image, 32_768 + 166)
        put32BE(length, &image, 32_768 + 170)
    }
}
