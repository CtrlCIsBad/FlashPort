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

    func testRockRidgeSelectionAlternateNamesAndSymbolicLinks() throws {
        var image = makeImage()
        let sp = Data([0x53, 0x50, 7, 1, 0xbe, 0xef, 2])
        let er = Data([0x45, 0x52, 18, 1, 10, 0, 0, 1]) + Data("RRIP_1991A".utf8)
        let st = Data([0x53, 0x54, 4, 1])
        let rootSystemUse = sp + er + st
        let pvdOffset = 32_768
        var svd = Data(image[pvdOffset..<(pvdOffset + block)])
        svd[0] = 2
        svd.replaceSubrange(88..<91, with: Data("%/E".utf8))
        put32(21, &svd, 158); put32BE(21, &svd, 162)
        image.replaceSubrange((pvdOffset + block)..<(pvdOffset + 2 * block), with: svd)
        let terminator = pvdOffset + 2 * block
        image[terminator] = 255
        image.replaceSubrange((terminator + 1)..<(terminator + 6), with: Data("CD001".utf8))
        image[terminator + 6] = 1
        let dot = record(id: [0], lba: 20, size: 2048, flags: 2, systemUse: rootSystemUse)
        let parent = record(id: [1], lba: 20, size: 2048, flags: 2)
        let nm = Data([0x4e, 0x4d, 10, 1, 1]) + Data("Long ".utf8)
            + Data([0x4e, 0x4d, 9, 1, 0]) + Data("Name".utf8)
        let linkName = Data([0x4e, 0x4d, 9, 1, 0]) + Data("LINK".utf8)
        let sl = Data([0x53, 0x4c, 17, 1, 0, 0x04, 0, 1, 3]) + Data("tar".utf8)
            + Data([0, 3]) + Data("get".utf8)
        let px = posixModeEntry(0xa1ff)
        let contents = dot + parent
            + record(id: Array("LONGNA~1;1".utf8), lba: 24, size: 1, systemUse: Data([0xaa, 0xbb]) + nm)
            + record(id: Array("LINK;1".utf8), lba: 25, size: 7, systemUse: Data([0xaa, 0xbb]) + linkName + sl + px)
        image.replaceSubrange((20 * block)..<(20 * block + contents.count), with: contents)
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(report.supplementaryVolumeDescriptors.first?.status, .success)
        let reader = SliceReader(image)
        let fs = try ISO9660FilesystemReader(reader: reader, report: report, totalByteCount: UInt64(image.count))
        var entries: [ISO9660FilesystemEntry] = []
        let result = fs.enumerateEntries(cancellation: InspectionCancellationToken()) { entries.append($0) }
        XCTAssertEqual(result.status, .success, result.message ?? "")
        XCTAssertEqual(result.selection?.view, .rockRidge)
        XCTAssertEqual(entries.map(\.pathString), ["Long Name", "LINK"])
        XCTAssertEqual(entries.last?.type, .symbolicLink)
        XCTAssertEqual(entries.last?.symbolicLinkTarget, "../target")
        XCTAssertEqual(entries.last?.posixMetadata?.mode, 0xa1ff)
        XCTAssertEqual(entries.last?.posixMetadata?.linkCount, 1)
        XCTAssertEqual(fs.readFileRange(entries.last!, offset: 0, length: 1, cancellation: InspectionCancellationToken()).status, .unsupported)
    }

    func testRockRidgeMultiExtentSectionsPreserveAndValidatePXMetadata() throws {
        let px = posixMetadataEntry(mode: 0x81a4, linkCount: 2, userID: 501, groupID: 20, serialNumber: 77)
        let nm = Data([0x4e, 0x4d, 12, 1, 0]) + Data("ARCHIVE".utf8)
        let image = rockRidgeMultiExtentImage(firstSystemUse: px + nm, secondSystemUse: px + nm)
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let fs = try ISO9660FilesystemReader(reader: SliceReader(image), report: report,
                                             totalByteCount: UInt64(image.count))
        var entries: [ISO9660FilesystemEntry] = []
        let result = fs.enumerateEntries(cancellation: InspectionCancellationToken()) { entries.append($0) }
        XCTAssertEqual(result.status, .success, result.message ?? "")
        let entry = try XCTUnwrap(entries.first)
        XCTAssertEqual(entry.pathString, "ARCHIVE")
        XCTAssertEqual(entry.logicalSize, 3)
        XCTAssertEqual(entry.extents.count, 2)
        XCTAssertEqual(entry.posixMetadata, ISO9660POSIXMetadata(
            mode: 0x81a4, linkCount: 2, userID: 501, groupID: 20, serialNumber: 77))

        let conflictingPX = posixMetadataEntry(mode: 0x81a4, linkCount: 2, userID: 502, groupID: 20, serialNumber: 77)
        let mismatched = rockRidgeMultiExtentImage(firstSystemUse: px + nm, secondSystemUse: conflictingPX + nm)
        let mismatchReport = ISOStructureParser.parse(headerData: mismatched, totalByteCount: UInt64(mismatched.count))
        let mismatchFS = try ISO9660FilesystemReader(reader: SliceReader(mismatched), report: mismatchReport,
                                                      totalByteCount: UInt64(mismatched.count))
        XCTAssertEqual(mismatchFS.enumerateEntries(cancellation: InspectionCancellationToken()) { _ in }.status, .malformed)

        let sl = Data([0x53, 0x4c, 8, 1, 0, 0, 1, 0x78])
        let incompatibleEntries: [(String, Data, ISOFilesystemReadStatus)] = [
            ("SL", sl, .malformed),
            ("CL", suspLink(signature: "CL", lba: 30), .malformed),
            ("PL", suspLink(signature: "PL", lba: 20), .malformed),
            ("RE", Data([0x52, 0x45, 4, 1]), .malformed),
            ("PX special type", posixMetadataEntry(mode: 0x1180, linkCount: 1, userID: 0, groupID: 0, serialNumber: 1), .unsupported),
            ("PN device metadata", deviceNumberEntry(major: 1, minor: 2), .unsupported)
        ]
        for (name, systemUse, expectedStatus) in incompatibleEntries {
            let malformed = rockRidgeMultiExtentImage(firstSystemUse: px + nm, secondSystemUse: systemUse)
            let malformedReport = ISOStructureParser.parse(headerData: malformed, totalByteCount: UInt64(malformed.count))
            let malformedFS = try ISO9660FilesystemReader(reader: SliceReader(malformed), report: malformedReport,
                                                            totalByteCount: UInt64(malformed.count))
            XCTAssertEqual(malformedFS.enumerateEntries(cancellation: InspectionCancellationToken()) { _ in }.status,
                           expectedStatus, name)
        }
    }

    func testRockRidgeSLJoinsUTF8FragmentsAndValidatesRootAndEmptyComponents() throws {
        let image = makeImage()
        let (reader, volume, token) = try details(image)
        let splitUTF8 = Data([0x53, 0x4c, 16, 1, 0, 0x04, 0, 1, 4])
            + Data([0x63, 0x61, 0x66, 0xc3]) + Data([0, 1, 0xa9])
        var budget: UInt64 = 0
        let link = try ISO9660SUSPParser.parse(systemUse: Array(splitUTF8), skip: 0, reader: reader, volume: volume,
            totalByteCount: UInt64(image.count), limits: .default, metadataBytes: &budget, cancellation: token)
        XCTAssertEqual(link.symbolicLinkTarget, "../café")

        let absolute = Data([0x53, 0x4c, 10, 1, 0, 0x08, 0, 0, 1, 0x78])
        budget = 0
        let rootLink = try ISO9660SUSPParser.parse(systemUse: Array(absolute), skip: 0, reader: reader, volume: volume,
            totalByteCount: UInt64(image.count), limits: .default, metadataBytes: &budget, cancellation: token)
        XCTAssertEqual(rootLink.symbolicLinkTarget, "/x")

        let rootAfterComponent = Data([0x53, 0x4c, 10, 1, 0, 0, 1, 0x78, 0x08, 0])
        XCTAssertThrowsError(try ISO9660SUSPParser.parse(systemUse: Array(rootAfterComponent), skip: 0, reader: reader,
            volume: volume, totalByteCount: UInt64(image.count), limits: .default,
            metadataBytes: &budget, cancellation: token)) { error in
            XCTAssertEqual((error as? ISOFilesystemFailure)?.status, .malformed)
        }
        let emptyComponent = Data([0x53, 0x4c, 7, 1, 0, 0, 0])
        XCTAssertThrowsError(try ISO9660SUSPParser.parse(systemUse: Array(emptyComponent), skip: 0, reader: reader,
            volume: volume, totalByteCount: UInt64(image.count), limits: .default,
            metadataBytes: &budget, cancellation: token)) { error in
            XCTAssertEqual((error as? ISOFilesystemFailure)?.status, .malformed)
        }
        let incompleteUTF8 = Data([0x53, 0x4c, 8, 1, 0, 1, 1, 0xc3])
        XCTAssertThrowsError(try ISO9660SUSPParser.parse(systemUse: Array(incompleteUTF8), skip: 0, reader: reader,
            volume: volume, totalByteCount: UInt64(image.count), limits: .default,
            metadataBytes: &budget, cancellation: token)) { error in
            XCTAssertEqual((error as? ISOFilesystemFailure)?.status, .incomplete)
        }
    }

    func testSUSPContinuationCycleIsMalformedAndUnknownFallbackIsExplicit() throws {
        var image = makeImage()
        let sp = Data([0x53, 0x50, 7, 1, 0xbe, 0xef, 0])
        let er = Data([0x45, 0x52, 18, 1, 10, 0, 0, 1]) + Data("RRIP_1991A".utf8)
        let root = record(id: [0], lba: 20, size: 2048, flags: 2, systemUse: sp + er)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
        let ce = suspCE(block: 25, offset: 0, length: 28)
        let child = record(id: Array("FILE;1".utf8), lba: 24, size: 1, systemUse: ce)
        image.replaceSubrange((20 * block)..<(20 * block + root.count + child.count), with: root + child)
        image.replaceSubrange((25 * block)..<(25 * block + ce.count), with: ce)
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let fs = try ISO9660FilesystemReader(reader: SliceReader(image), report: report, totalByteCount: UInt64(image.count))
        XCTAssertEqual(fs.enumerateEntries(cancellation: InspectionCancellationToken()) { _ in }.status, .malformed)

        var noExtension = makeImage()
        let ordinaryRoot = record(id: [0], lba: 20, size: 2048, flags: 2)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
        noExtension.replaceSubrange(
            (20 * block)..<(20 * block + ordinaryRoot.count),
            with: ordinaryRoot
        )
        let (ordinary, token) = try filesystem(SliceReader(noExtension), noExtension)
        let fallback = ordinary.enumerateEntries(cancellation: token) { _ in }
        XCTAssertEqual(fallback.status, .success)
        XCTAssertEqual(fallback.selection?.view, .primary)
        XCTAssertFalse(fallback.selection?.isDegraded ?? true)

        var unsupportedSUSP = makeImage()
        let unsupportedSP = Data([0x53, 0x50, 7, 1, 0xbe, 0xef, 0])
        let unsupportedER = Data([0x45, 0x52, 13, 1, 5, 0, 0, 1]) + Data("OTHER".utf8)
        let records = record(id: [0], lba: 20, size: 2048, flags: 2, systemUse: unsupportedSP + unsupportedER)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
        unsupportedSUSP.replaceSubrange((20 * block)..<(20 * block + records.count), with: records)
        let unsupportedReport = ISOStructureParser.parse(headerData: unsupportedSUSP,
                                                         totalByteCount: UInt64(unsupportedSUSP.count))
        let unsupportedFS = try ISO9660FilesystemReader(reader: SliceReader(unsupportedSUSP), report: unsupportedReport,
            totalByteCount: UInt64(unsupportedSUSP.count))
        let unsupportedSelection = unsupportedFS.enumerateEntries(cancellation: InspectionCancellationToken()) { _ in }
        XCTAssertEqual(unsupportedSelection.status, .success)
        XCTAssertEqual(unsupportedSelection.selection?.view, .primary)
        XCTAssertTrue(unsupportedSelection.selection?.isDegraded ?? false)
        XCTAssertEqual(unsupportedSelection.selection?.extensionIssues.first?.status, .unsupported)
    }

    func testJolietViewUsesSeparateUnicodeDirectoryTreeAndMalformedSVDFallsBackExplicitly() throws {
        var image = makeImage()
        let pvd = 32_768
        var svd = Data(image[pvd..<(pvd + block)])
        svd[0] = 2
        svd.replaceSubrange(88..<91, with: Array("%/E".utf8))
        put32(21, &svd, 158); put32BE(21, &svd, 162)
        image.replaceSubrange((pvd + block)..<(pvd + 2 * block), with: svd)
        let term = pvd + 2 * block
        image[term] = 255; image.replaceSubrange((term + 1)..<(term + 6), with: Data("CD001".utf8)); image[term + 6] = 1
        let primary = record(id: [0], lba: 20, size: 2048, flags: 2)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
            + record(id: Array("PRIMARY.TXT;1".utf8), lba: 24, size: 1)
        let joliet = record(id: [0], lba: 21, size: 2048, flags: 2)
            + record(id: [1], lba: 21, size: 2048, flags: 2)
            + record(id: [0x03, 0xa9, 0, 0x2e, 0, 0x54, 0, 0x58, 0, 0x54, 0, 0x3b, 0, 0x31], lba: 26, size: 1)
        image.replaceSubrange((20 * block)..<(20 * block + primary.count), with: primary)
        image.replaceSubrange((21 * block)..<(21 * block + joliet.count), with: joliet)
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(report.supplementaryVolumeDescriptors.first?.status, .success)
        let fs = try ISO9660FilesystemReader(reader: SliceReader(image), report: report, totalByteCount: UInt64(image.count))
        var entries: [ISO9660FilesystemEntry] = []
        let selected = fs.enumerateEntries(cancellation: InspectionCancellationToken()) { entries.append($0) }
        XCTAssertEqual(selected.status, .success, selected.message ?? "")
        XCTAssertEqual(selected.selection?.view, .joliet)
        XCTAssertEqual(entries.map(\.pathString), ["Ω.TXT"])

        var malformed = image
        put32(99, &malformed, pvd + block + 80) // mismatch the copied big-endian volume size
        let malformedReport = ISOStructureParser.parse(headerData: malformed, totalByteCount: UInt64(malformed.count))
        XCTAssertNotEqual(malformedReport.supplementaryVolumeDescriptors.first?.status, .success)
        let fallbackFS = try ISO9660FilesystemReader(reader: SliceReader(malformed), report: malformedReport, totalByteCount: UInt64(malformed.count))
        let fallback = fallbackFS.enumerateEntries(cancellation: InspectionCancellationToken()) { _ in }
        XCTAssertEqual(fallback.selection?.view, .primary)
        XCTAssertTrue(fallback.selection?.isDegraded ?? false)
        XCTAssertEqual(fallback.selection?.extensionIssues.first?.status, .malformed)
    }

    func testSUSPContinuationReadLimitsCancellationAndMalformedEntries() throws {
        let image = makeImage()
        let (reader, volume, token) = try details(image)
        let continuedName = Data([0x4e, 0x4d, 6, 1, 0]) + Data("x".utf8)
        let ce = suspCE(block: 25, offset: 0, length: UInt32(continuedName.count))
        var mutableImage = image
        mutableImage.replaceSubrange((25 * block)..<(25 * block + continuedName.count), with: continuedName)
        let continuationReader = SliceReader(mutableImage)
        var budget: UInt64 = 0
        let attributes = try ISO9660SUSPParser.parse(systemUse: Array(ce), skip: 0, reader: continuationReader,
            volume: volume, totalByteCount: UInt64(mutableImage.count), limits: .default,
            metadataBytes: &budget, cancellation: token)
        XCTAssertEqual(attributes.alternateName, "x")
        XCTAssertEqual(budget, UInt64(continuedName.count))

        let lastNamePart = Data([0x4e, 0x4d, 7, 1, 0]) + Data("ng".utf8)
        mutableImage.replaceSubrange((25 * block)..<(25 * block + lastNamePart.count), with: lastNamePart)
        let nameAndContinuation = Data([0x4e, 0x4d, 7, 1, 1]) + Data("Lo".utf8)
            + suspCE(block: 25, offset: 0, length: UInt32(lastNamePart.count))
        budget = 0
        let joinedName = try ISO9660SUSPParser.parse(systemUse: Array(nameAndContinuation), skip: 0,
            reader: SliceReader(mutableImage), volume: volume, totalByteCount: UInt64(mutableImage.count),
            limits: .default, metadataBytes: &budget, cancellation: token)
        XCTAssertEqual(joinedName.alternateName, "Long")

        let truncatedBytes = Data(mutableImage.prefix(25 * block + continuedName.count - 1))
        let truncatedReader = SliceReader(truncatedBytes)
        budget = 0
        XCTAssertThrowsError(try ISO9660SUSPParser.parse(systemUse: Array(ce), skip: 0, reader: truncatedReader,
            volume: volume, totalByteCount: UInt64(truncatedBytes.count), limits: .default,
            metadataBytes: &budget, cancellation: token)) { error in
            XCTAssertEqual((error as? ISOFilesystemFailure)?.status, .incomplete)
        }

        var shallow = ISOFilesystemLimits.default
        shallow.maximumSUSPContinuationDepth = 0
        budget = 0
        XCTAssertThrowsError(try ISO9660SUSPParser.parse(systemUse: Array(ce), skip: 0, reader: continuationReader,
            volume: volume, totalByteCount: UInt64(mutableImage.count), limits: shallow,
            metadataBytes: &budget, cancellation: token)) { error in
            XCTAssertEqual((error as? ISOFilesystemFailure)?.status, .unsupported)
        }
        var tinyBudget = ISOFilesystemLimits.default
        tinyBudget.maximumMetadataBytes = UInt64(continuedName.count - 1)
        budget = 0
        XCTAssertThrowsError(try ISO9660SUSPParser.parse(systemUse: Array(ce), skip: 0, reader: continuationReader,
            volume: volume, totalByteCount: UInt64(mutableImage.count), limits: tinyBudget,
            metadataBytes: &budget, cancellation: token)) { error in
            XCTAssertEqual((error as? ISOFilesystemFailure)?.status, .unsupported)
        }
        let cancelled = InspectionCancellationToken(); cancelled.cancel()
        XCTAssertThrowsError(try ISO9660SUSPParser.parse(systemUse: Array(ce), skip: 0, reader: continuationReader,
            volume: volume, totalByteCount: UInt64(mutableImage.count), limits: .default,
            metadataBytes: &budget, cancellation: cancelled)) { error in
            XCTAssertEqual((error as? ISOFilesystemFailure)?.status, .cancelled)
        }
        let badVersion = Data([0x53, 0x54, 4, 2])
        XCTAssertThrowsError(try ISO9660SUSPParser.parse(systemUse: Array(badVersion), skip: 0, reader: reader,
            volume: volume, totalByteCount: UInt64(image.count), limits: .default,
            metadataBytes: &budget, cancellation: token))
        let badCE = suspCE(block: 25, offset: 0, length: 1).enumerated().map { index, byte in index == 11 ? byte ^ 0xff : byte }
        XCTAssertThrowsError(try ISO9660SUSPParser.parse(systemUse: badCE, skip: 0, reader: reader,
            volume: volume, totalByteCount: UInt64(image.count), limits: .default,
            metadataBytes: &budget, cancellation: token))
    }

    func testSUSPRootIndicatorAfterCDROMXAPrefixSetsRootAndChildSkips() throws {
        let image = makeImage()
        let (reader, volume, token) = try details(image)
        let xa = Data([0x58, 0x41]) + Data(repeating: 0, count: 12)
        let sp = Data([0x53, 0x50, 7, 1, 0xbe, 0xef, 14])
        let er = Data([0x45, 0x52, 18, 1, 10, 0, 0, 1]) + Data("RRIP_1991A".utf8)
        var metadata: UInt64 = 0
        let context = try ISO9660SUSPParser.detectRockRidge(systemUse: Array(xa + sp + er), reader: reader,
            volume: volume, totalByteCount: UInt64(image.count), limits: .default,
            metadataBytes: &metadata, cancellation: token)
        XCTAssertTrue(context.isRockRidge)
        XCTAssertEqual(context.skip, 14)
        XCTAssertEqual(context.rootSystemUseSkip, 21)
    }

    func testAAIPALIsRecognizedAndValidatedInSUSP110CompatibilityMode() throws {
        let image = makeImage()
        let (reader, volume, token) = try details(image)
        let al = aaipEntry(flags: 0, components: [(0, Array("user.note".utf8)), (0, Array("value".utf8))])
        var budget: UInt64 = 0
        let attributes = try ISO9660SUSPParser.parse(systemUse: Array(al), skip: 0, reader: reader,
            volume: volume, totalByteCount: UInt64(image.count), limits: .default,
            metadataBytes: &budget, cancellation: token,
            aaipContext: .susp110Compatibility(extensionSequenceCount: 1))
        XCTAssertTrue(attributes.hasUnpreservedAAIPMetadata)

        let unknown = Data([0x5a, 0x5a, 4, 1])
        XCTAssertThrowsError(try ISO9660SUSPParser.parse(systemUse: Array(unknown), skip: 0, reader: reader,
            volume: volume, totalByteCount: UInt64(image.count), limits: .default,
            metadataBytes: &budget, cancellation: token,
            aaipContext: .susp110Compatibility(extensionSequenceCount: 1))) { error in
            XCTAssertEqual((error as? ISOFilesystemFailure)?.status, .unsupported)
        }
        let unannouncedAfterES = Data([0x45, 0x53, 5, 1, 0]) + al
        budget = 0
        XCTAssertThrowsError(try ISO9660SUSPParser.parse(systemUse: Array(unannouncedAfterES), skip: 0, reader: reader,
            volume: volume, totalByteCount: UInt64(image.count), limits: .default,
            metadataBytes: &budget, cancellation: token,
            aaipContext: .susp110Compatibility(extensionSequenceCount: 1))) { error in
            XCTAssertEqual((error as? ISOFilesystemFailure)?.status, .unsupported)
        }
    }

    func testAAIPLogicalComponentHeadersAndPayloadsMayCrossALBoundaries() throws {
        let image = makeImage()
        let (reader, volume, token) = try details(image)
        let components = Data([0, 4]) + Data("name".utf8) + Data([0, 5]) + Data("value".utf8)
        let splitHeader = aaipField(flags: 1, payload: [0])
            + aaipField(flags: 0, payload: Array(components.dropFirst()))
        let splitPayload = aaipField(flags: 1, payload: [0, 4, 0x6e, 0x61])
            + aaipField(flags: 0, payload: [0x6d, 0x65, 0, 5] + Array("value".utf8))
        for systemUse in [splitHeader, splitPayload] {
            var budget: UInt64 = 0
            let attributes = try ISO9660SUSPParser.parse(systemUse: Array(systemUse), skip: 0, reader: reader,
                volume: volume, totalByteCount: UInt64(image.count), limits: .default,
                metadataBytes: &budget, cancellation: token,
                aaipContext: .susp110Compatibility(extensionSequenceCount: 1))
            XCTAssertTrue(attributes.hasUnpreservedAAIPMetadata)
        }
    }

    func testAAIPALContinuationAcrossCEAndAnnouncedExtensionContext() throws {
        var image = makeImage()
        let (reader, volume, token) = try details(image)
        let continuation = aaipField(flags: 0, payload: Array("me".utf8) + [0, 5] + Array("value".utf8))
        image.replaceSubrange((25 * block)..<(25 * block + continuation.count), with: continuation)
        let updatedReader = SliceReader(image)
        let firstAL = aaipField(flags: 1, payload: [0, 4] + Array("na".utf8))
        let ce = suspCE(block: 25, offset: 0, length: UInt32(continuation.count))
        let erRR = Data([0x45, 0x52, 18, 1, 10, 0, 0, 1]) + Data("RRIP_1991A".utf8)
        let erAAIP = Data([0x45, 0x52, 17, 1, 9, 0, 0, 1]) + Data("AAIP_0200".utf8)
        let esAAIP = Data([0x45, 0x53, 5, 1, 1])
        var budget: UInt64 = 0
        let attributes = try ISO9660SUSPParser.parse(systemUse: Array(erRR + erAAIP + esAAIP + firstAL + ce),
            skip: 0, reader: updatedReader, volume: volume, totalByteCount: UInt64(image.count),
            limits: .default, metadataBytes: &budget, cancellation: token,
            aaipContext: .announced(sequenceNumber: 1, extensionSequenceCount: 2))
        XCTAssertTrue(attributes.hasUnpreservedAAIPMetadata)
        XCTAssertEqual(budget, UInt64(continuation.count))

        let wrongES = Data([0x45, 0x53, 5, 1, 0])
        budget = 0
        XCTAssertThrowsError(try ISO9660SUSPParser.parse(systemUse: Array(erRR + erAAIP + wrongES + aaipEntry(flags: 0,
            components: [(0, Array("name".utf8)), (0, Array("value".utf8))])), skip: 0, reader: reader,
            volume: volume, totalByteCount: UInt64(image.count), limits: .default,
            metadataBytes: &budget, cancellation: token,
            aaipContext: .announced(sequenceNumber: 1, extensionSequenceCount: 2))) { error in
            XCTAssertEqual((error as? ISOFilesystemFailure)?.status, .unsupported)
        }
        let invalidSequences: [UInt8] = [2, 255]
        for invalidSequence in invalidSequences {
            var invalidBudget: UInt64 = 0
            let invalidES = Data([0x45, 0x53, 5, 1, invalidSequence])
            XCTAssertThrowsError(try ISO9660SUSPParser.parse(systemUse: Array(invalidES), skip: 0, reader: reader,
                volume: volume, totalByteCount: UInt64(image.count), limits: .default,
                metadataBytes: &invalidBudget, cancellation: token,
                aaipContext: .announced(sequenceNumber: 1, extensionSequenceCount: 2))) { error in
                XCTAssertEqual((error as? ISOFilesystemFailure)?.status, .malformed)
            }
        }
    }

    func testMalformedAAIPLengthVersionFlagsPairsAndContinuationAreRejected() throws {
        let image = makeImage()
        let (reader, volume, token) = try details(image)
        let valid = aaipEntry(flags: 0, components: [(0, Array("name".utf8)), (0, Array("value".utf8))])
        var fixtures: [Data] = []
        fixtures.append(Data([0x41, 0x4c, 4, 1]))
        var badVersion = valid; badVersion[3] = 2; fixtures.append(badVersion)
        var badFlags = valid; badFlags[4] = 0x80; fixtures.append(badFlags)
        fixtures.append(aaipField(flags: 0, payload: [2, 0]))
        fixtures.append(aaipEntry(flags: 0, components: [(0, Array("name".utf8))]))
        fixtures.append(aaipEntry(flags: 1, components: [(0, Array("name".utf8)), (0, Array("value".utf8))]))
        fixtures.append(aaipField(flags: 0, payload: [0]))
        for bytes in fixtures {
            var budget: UInt64 = 0
            XCTAssertThrowsError(try ISO9660SUSPParser.parse(systemUse: Array(bytes), skip: 0, reader: reader,
                volume: volume, totalByteCount: UInt64(image.count), limits: .default,
                metadataBytes: &budget, cancellation: token,
                aaipContext: .susp110Compatibility(extensionSequenceCount: 1)))
        }
    }

    func testRockRidgeEnumerationWithAAIPMetadataRemainsCompleteAndNonDegraded() throws {
        var image = makeImage()
        let sp = Data([0x53, 0x50, 7, 1, 0xbe, 0xef, 0])
        let er = Data([0x45, 0x52, 18, 1, 10, 0, 0, 1]) + Data("RRIP_1991A".utf8)
        let al = aaipEntry(flags: 0, components: [(0, Array("user.acl".utf8)), (0, Array([0x01, 0x02]))])
        let root = record(id: [0], lba: 20, size: 2048, flags: 2, systemUse: sp + er + al)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
            + record(id: Array("FILE;1".utf8), lba: 24, size: 1, systemUse: al)
        image.replaceSubrange((20 * block)..<(20 * block + root.count), with: root)
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let fs = try ISO9660FilesystemReader(reader: SliceReader(image), report: report,
            totalByteCount: UInt64(image.count))
        var entries: [ISO9660FilesystemEntry] = []
        let result = fs.enumerateEntries(cancellation: InspectionCancellationToken()) { entries.append($0) }
        XCTAssertEqual(result.status, .success, result.message ?? "")
        XCTAssertEqual(result.selection?.view, .rockRidge)
        XCTAssertFalse(result.selection?.isDegraded ?? true)
        XCTAssertTrue(result.selection?.diagnostics.contains(where: { $0.contains("AAIP ACL and extended-attribute metadata was recognized but is not preserved") }) ?? false)
        XCTAssertEqual(entries.map(\.pathString), ["FILE"])
    }

    func testRockRidgeEnumerationWithAnnouncedAAIPRequiresMatchingES() throws {
        var image = makeImage()
        let sp = Data([0x53, 0x50, 7, 1, 0xbe, 0xef, 0])
        let erRR = Data([0x45, 0x52, 18, 1, 10, 0, 0, 1]) + Data("RRIP_1991A".utf8)
        let erAAIP = Data([0x45, 0x52, 17, 1, 9, 0, 0, 1]) + Data("AAIP_0200".utf8)
        let esRR = Data([0x45, 0x53, 5, 1, 0])
        let esAAIP = Data([0x45, 0x53, 5, 1, 1])
        let rr = Data([0x52, 0x52, 5, 1, 0])
        let al = aaipEntry(flags: 0, components: [(0, Array("user.note".utf8)), (0, Array("value".utf8))])
        let rootUse = sp + erRR + erAAIP + esRR + rr + esAAIP + al
        let root = record(id: [0], lba: 20, size: 2048, flags: 2, systemUse: rootUse)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
            + record(id: Array("FILE;1".utf8), lba: 24, size: 1, systemUse: esAAIP + al)
        image.replaceSubrange((20 * block)..<(20 * block + root.count), with: root)
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let fs = try ISO9660FilesystemReader(reader: SliceReader(image), report: report,
            totalByteCount: UInt64(image.count))
        let result = fs.enumerateEntries(cancellation: InspectionCancellationToken()) { _ in }
        XCTAssertEqual(result.status, .success, result.message ?? "")
        XCTAssertEqual(result.selection?.view, .rockRidge)
        XCTAssertFalse(result.selection?.isDegraded ?? true)
        XCTAssertTrue(result.selection?.diagnostics.contains(where: { $0.contains("AAIP ACL and extended-attribute metadata was recognized but is not preserved") }) ?? false)
    }

    func testRockRidgeRelocationAndUnsupportedSpecialFileAreExplicit() throws {
        var image = makeImage()
        let sp = Data([0x53, 0x50, 7, 1, 0xbe, 0xef, 0])
        let er = Data([0x45, 0x52, 18, 1, 10, 0, 0, 1]) + Data("RRIP_1991A".utf8)
        let rootDot = record(id: [0], lba: 20, size: 2048, flags: 2, systemUse: sp + er)
        let rootParent = record(id: [1], lba: 20, size: 2048, flags: 2)
        let cl = suspLink(signature: "CL", lba: 30)
        let re = Data([0x52, 0x45, 4, 1])
        let rootChildren = record(id: Array("MOVED".utf8), lba: 30, size: 0, flags: 2, systemUse: cl)
            + record(id: Array("HIDDEN".utf8), lba: 30, size: 2048, flags: 2, systemUse: re)
        image.replaceSubrange((20 * block)..<(20 * block + rootDot.count + rootParent.count + rootChildren.count),
                              with: rootDot + rootParent + rootChildren)
        let moved = record(id: [0], lba: 30, size: 2048, flags: 2)
            + record(id: [1], lba: 30, size: 2048, flags: 2, systemUse: suspLink(signature: "PL", lba: 20))
            + record(id: Array("DATA;1".utf8), lba: 32, size: 1)
        image.replaceSubrange((30 * block)..<(30 * block + moved.count), with: moved)
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let fs = try ISO9660FilesystemReader(reader: SliceReader(image), report: report, totalByteCount: UInt64(image.count))
        var entries: [ISO9660FilesystemEntry] = []
        let result = fs.enumerateEntries(cancellation: InspectionCancellationToken()) { entries.append($0) }
        XCTAssertEqual(result.status, .success, result.message ?? "")
        XCTAssertEqual(result.selection?.view, .rockRidge)
        XCTAssertEqual(entries.map(\.pathString), ["MOVED", "MOVED/DATA"])

        var unsupportedImage = makeImage()
        let plainRoot = record(id: [0], lba: 20, size: 2048, flags: 2, systemUse: sp + er)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
            + record(id: Array("FIFO".utf8), lba: 24, size: 0, systemUse: posixModeEntry(0x1000 | 0x180))
        unsupportedImage.replaceSubrange((20 * block)..<(20 * block + plainRoot.count), with: plainRoot)
        let unsupportedReport = ISOStructureParser.parse(headerData: unsupportedImage, totalByteCount: UInt64(unsupportedImage.count))
        let unsupportedFS = try ISO9660FilesystemReader(reader: SliceReader(unsupportedImage), report: unsupportedReport,
                                                         totalByteCount: UInt64(unsupportedImage.count))
        XCTAssertEqual(unsupportedFS.enumerateEntries(cancellation: InspectionCancellationToken()) { _ in }.status, .unsupported)
    }

    func testRockRidgeRelocationRejectsOrphanedConflictingAndIncorrectLinks() throws {
        let cases: [(String, UInt32?, UInt32?, UInt32, Bool)] = [
            ("orphan RE", nil, 30, 20, false),
            ("missing RE", 30, nil, 20, false),
            ("CL and RE target mismatch", 30, 31, 20, false),
            ("PL does not identify logical CL parent", 30, 30, 21, false),
            ("CL and RE conflict on one record", 30, 30, 20, true)
        ]
        for (name, childTarget, relocatedTarget, parentTarget, sameRecord) in cases {
            let image = rockRidgeRelocationImage(clTarget: childTarget, reTarget: relocatedTarget,
                                                 parentTarget: parentTarget, combineCLAndRE: sameRecord)
            let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
            let fs = try ISO9660FilesystemReader(reader: SliceReader(image), report: report,
                                                 totalByteCount: UInt64(image.count))
            XCTAssertEqual(fs.enumerateEntries(cancellation: InspectionCancellationToken()) { _ in }.status,
                           .malformed, name)
        }
    }

    func testRockRidgeUnsafeAlternateNameAndJolietNormalizedCollisionAreRejected() throws {
        var image = makeImage()
        let sp = Data([0x53, 0x50, 7, 1, 0xbe, 0xef, 0])
        let er = Data([0x45, 0x52, 18, 1, 10, 0, 0, 1]) + Data("RRIP_1991A".utf8)
        let unsafeNM = Data([0x4e, 0x4d, 12, 1, 0]) + Data("../evil".utf8)
        let root = record(id: [0], lba: 20, size: 2048, flags: 2, systemUse: sp + er)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
            + record(id: Array("SAFE;1".utf8), lba: 24, size: 1, systemUse: unsafeNM)
        image.replaceSubrange((20 * block)..<(20 * block + root.count), with: root)
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let fs = try ISO9660FilesystemReader(reader: SliceReader(image), report: report, totalByteCount: UInt64(image.count))
        XCTAssertEqual(fs.enumerateEntries(cancellation: InspectionCancellationToken()) { _ in }.status, .malformed)

        var collision = makeImage()
        let pvd = 32_768
        var svd = Data(collision[pvd..<(pvd + block)])
        svd[0] = 2; svd.replaceSubrange(88..<91, with: Data("%/E".utf8))
        put32(21, &svd, 158); put32BE(21, &svd, 162)
        collision.replaceSubrange((pvd + block)..<(pvd + 2 * block), with: svd)
        let term = pvd + 2 * block
        collision[term] = 255; collision.replaceSubrange((term + 1)..<(term + 6), with: Data("CD001".utf8)); collision[term + 6] = 1
        let directory = record(id: [0], lba: 21, size: 2048, flags: 2) + record(id: [1], lba: 21, size: 2048, flags: 2)
            + record(id: Array("FILE;1".utf8).flatMap { [0, $0] }, lba: 27, size: 1)
            + record(id: Array("file;2".utf8).flatMap { [0, $0] }, lba: 28, size: 1)
        collision.replaceSubrange((21 * block)..<(21 * block + directory.count), with: directory)
        let collisionReport = ISOStructureParser.parse(headerData: collision, totalByteCount: UInt64(collision.count))
        let collisionFS = try ISO9660FilesystemReader(reader: SliceReader(collision), report: collisionReport,
                                                       totalByteCount: UInt64(collision.count))
        XCTAssertEqual(collisionFS.enumerateEntries(cancellation: InspectionCancellationToken()) { _ in }.status, .malformed)

        var malformedEncoding = collision
        malformedEncoding[21 * block + 68 + 32] = 3
        malformedEncoding[21 * block + 68 + 33] = 0
        malformedEncoding[21 * block + 68 + 34] = 0x41
        malformedEncoding[21 * block + 68 + 35] = 0
        let malformedEncodingReport = ISOStructureParser.parse(headerData: malformedEncoding,
                                                                totalByteCount: UInt64(malformedEncoding.count))
        let malformedEncodingFS = try ISO9660FilesystemReader(reader: SliceReader(malformedEncoding),
            report: malformedEncodingReport, totalByteCount: UInt64(malformedEncoding.count))
        XCTAssertEqual(malformedEncodingFS.enumerateEntries(cancellation: InspectionCancellationToken()) { _ in }.status, .malformed)
    }

    private func suspLink(signature: String, lba: UInt32) -> Data {
        let signatureBytes = Array(signature.utf8)
        var value = Data([signatureBytes[0], signatureBytes[1], 12, 1])
        appendBoth32(lba, to: &value)
        return value
    }
    private func posixModeEntry(_ mode: UInt32) -> Data {
        posixMetadataEntry(mode: mode, linkCount: 1, userID: 0, groupID: 0, serialNumber: 1)
    }
    private func posixMetadataEntry(mode: UInt32, linkCount: UInt32, userID: UInt32,
                                    groupID: UInt32, serialNumber: UInt32) -> Data {
        var value = Data([0x50, 0x58, 44, 1])
        for field in [mode, linkCount, userID, groupID, serialNumber] { appendBoth32(field, to: &value) }
        return value
    }
    private func deviceNumberEntry(major: UInt32, minor: UInt32) -> Data {
        var value = Data([0x50, 0x4e, 20, 1])
        appendBoth32(major, to: &value); appendBoth32(minor, to: &value)
        return value
    }
    private func rockRidgeMultiExtentImage(firstSystemUse: Data, secondSystemUse: Data) -> Data {
        var image = makeImage()
        let sp = Data([0x53, 0x50, 7, 1, 0xbe, 0xef, 0])
        let er = Data([0x45, 0x52, 18, 1, 10, 0, 0, 1]) + Data("RRIP_1991A".utf8)
        let root = record(id: [0], lba: 20, size: 2048, flags: 2, systemUse: sp + er)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
            + record(id: Array("FILE;1".utf8), lba: 24, size: 1, flags: 0x80, systemUse: firstSystemUse)
            + record(id: Array("FILE;1".utf8), lba: 25, size: 2, systemUse: secondSystemUse)
        image.replaceSubrange((20 * block)..<(20 * block + root.count), with: root)
        return image
    }
    private func rockRidgeRelocationImage(clTarget: UInt32?, reTarget: UInt32?, parentTarget: UInt32,
                                          combineCLAndRE: Bool = false) -> Data {
        var image = makeImage()
        let sp = Data([0x53, 0x50, 7, 1, 0xbe, 0xef, 0])
        let er = Data([0x45, 0x52, 18, 1, 10, 0, 0, 1]) + Data("RRIP_1991A".utf8)
        let dot = record(id: [0], lba: 20, size: 2048, flags: 2, systemUse: sp + er)
        let parent = record(id: [1], lba: 20, size: 2048, flags: 2)
        var children = Data()
        if combineCLAndRE {
            children.append(record(id: Array("BOTH".utf8), lba: 30, size: 2048, flags: 2,
                                   systemUse: suspLink(signature: "CL", lba: 30) + Data([0x52, 0x45, 4, 1])))
        } else {
            if let clTarget {
                children.append(record(id: Array("MOVED".utf8), lba: 30, size: 0, flags: 2,
                                       systemUse: suspLink(signature: "CL", lba: clTarget)))
            }
            if let reTarget {
                children.append(record(id: Array("HIDDEN".utf8), lba: reTarget, size: 2048, flags: 2,
                                       systemUse: Data([0x52, 0x45, 4, 1])))
            }
        }
        let root = dot + parent + children
        image.replaceSubrange((20 * block)..<(20 * block + root.count), with: root)
        let moved = record(id: [0], lba: 30, size: 2048, flags: 2)
            + record(id: [1], lba: 30, size: 2048, flags: 2,
                     systemUse: suspLink(signature: "PL", lba: parentTarget))
        image.replaceSubrange((30 * block)..<(30 * block + moved.count), with: moved)
        return image
    }

    private func suspCE(block: UInt32, offset: UInt32, length: UInt32) -> Data {
        var entry = Data([0x43, 0x45, 28, 1])
        appendBoth32(block, to: &entry); appendBoth32(offset, to: &entry); appendBoth32(length, to: &entry)
        return entry
    }
    private func appendBoth32(_ value: UInt32, to data: inout Data) {
        var little = Data(count: 4); put32(value, &little, 0)
        var big = Data(count: 4); put32BE(value, &big, 0)
        data.append(little); data.append(big)
    }

    private func aaipEntry(flags: UInt8, components: [(UInt8, [UInt8])]) -> Data {
        var payload = Data()
        for (componentFlags, bytes) in components {
            payload.append(componentFlags)
            payload.append(UInt8(bytes.count))
            payload.append(contentsOf: bytes)
        }
        return aaipField(flags: flags, payload: Array(payload))
    }

    private func aaipField(flags: UInt8, payload: [UInt8]) -> Data {
        var data = Data([0x41, 0x4c, 0, 1, flags])
        data.append(contentsOf: payload)
        data[2] = UInt8(data.count)
        return data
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

    private func record(id: [UInt8], lba: UInt32, size: UInt32, flags: UInt8 = 0, attributes: UInt8 = 0,
                        sequence: UInt16 = 1, systemUse: Data = Data()) -> Data {
        let baseLength = 33 + id.count + (id.count % 2 == 0 ? 1 : 0)
        let rawLength = baseLength + systemUse.count
        let length = rawLength + (rawLength % 2)
        var d = Data(count: length)
        d[0] = UInt8(length); d[1] = attributes
        put32(lba, &d, 2); put32BE(lba, &d, 6); put32(size, &d, 10); put32BE(size, &d, 14)
        d[25] = flags; put16(sequence, &d, 28); put16BE(sequence, &d, 30); d[32] = UInt8(id.count)
        d.replaceSubrange(33..<(33 + id.count), with: Data(id))
        if !systemUse.isEmpty { d.replaceSubrange(baseLength..<(baseLength + systemUse.count), with: systemUse) }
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
