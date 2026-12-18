import XCTest
@testable import FlashPort

final class ISOStructureParserTests: XCTestCase {
    func testRecognizesValidISO9660PrimaryVolumeDescriptorAndTerminator() {
        var image = Data(count: 40_960)
        writeISO9660PVD(
            into: &image,
            at: 32_768,
            volumeID: "FLASHPORT_TEST_VOL",
            systemID: "LINUX",
            spaceBlocks: 20,
            blockSize: 2048
        )
        writeISO9660Terminator(into: &image, at: 34_816)

        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))

        XCTAssertEqual(report.overallStatus, .recognized)
        let iso = report.findings.first { $0.kind == .iso9660 }
        XCTAssertEqual(iso?.status, .recognized)
        XCTAssertTrue(iso?.details.contains("Volume Identifier: FLASHPORT_TEST_VOL") == true)
        XCTAssertTrue(iso?.details.contains("Logical Block Size: 2048 bytes") == true)
    }

    func testRecognizesUDFAndISO9660Bridge() {
        var image = Data(count: 49_152)
        writeISO9660PVD(into: &image, at: 32_768, volumeID: "WIN_HYBRID", systemID: "", spaceBlocks: 24, blockSize: 2048)
        writeISO9660Terminator(into: &image, at: 34_816)
        writeUDFDescriptor(into: &image, at: 36_864, identifier: "BEA01")
        writeUDFDescriptor(into: &image, at: 38_912, identifier: "NSR02")
        writeUDFDescriptor(into: &image, at: 40_960, identifier: "TEA01")

        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))

        XCTAssertEqual(report.overallStatus, .recognized)
        XCTAssertEqual(report.findings.first { $0.kind == .iso9660 }?.status, .recognized)
        XCTAssertEqual(report.findings.first { $0.kind == .udf }?.status, .recognized)
    }

    func testElToritoAbsenceRequiresCompleteISO9660Sequence() {
        var image = Data(count: 40_960)
        writeISO9660PVD(into: &image, at: 32_768, volumeID: "NO_BOOT_RECORD", systemID: "", spaceBlocks: 20, blockSize: 2048)
        writeISO9660Terminator(into: &image, at: 34_816)
        let complete = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let absent = complete.findings.first { $0.kind == .elTorito }
        XCTAssertEqual(absent?.status, .notDetected)
        XCTAssertTrue(absent?.summary.contains("not detected in the inspected") == true)

        let incomplete = ISOStructureParser.parse(
            headerData: Data(image.prefix(34_816)), totalByteCount: UInt64(image.count)
        )
        XCTAssertEqual(incomplete.findings.first { $0.kind == .elTorito }?.status, .incomplete)

        image[32_768 + 6] = 2
        let malformed = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(malformed.findings.first { $0.kind == .elTorito }?.status, .incomplete)
    }

    func testUDFRecognizesBothNSRVersions() {
        for nsr in ["NSR02", "NSR03"] {
            var image = Data(count: 40_960)
            for (index, identifier) in ["BEA01", nsr, "TEA01"].enumerated() {
                writeUDFDescriptor(into: &image, at: 32_768 + index * 2048, identifier: identifier)
            }
            let finding = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
                .findings.first { $0.kind == .udf }
            XCTAssertEqual(finding?.status, .recognized, nsr)
        }
    }

    func testUDFRecognizesLegacyBridgeWithEmbeddedCDROMDescriptor() {
        var image = Data(count: 49_152)
        writeISO9660PVD(into: &image, at: 32_768, volumeID: "BRIDGE", systemID: "", spaceBlocks: 24, blockSize: 2048)
        writeISO9660Terminator(into: &image, at: 34_816)
        writeUDFDescriptor(into: &image, at: 36_864, identifier: "BEA01")
        writeUDFDescriptor(into: &image, at: 38_912, identifier: "NSR02")
        writeISO9660PVD(into: &image, at: 40_960, volumeID: "BRIDGE", systemID: "", spaceBlocks: 24, blockSize: 2048)
        writeUDFDescriptor(into: &image, at: 43_008, identifier: "TEA01")

        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(report.findings.first { $0.kind == .iso9660 }?.status, .recognized)
        XCTAssertEqual(report.findings.first { $0.kind == .udf }?.status, .recognized)
        XCTAssertEqual(report.findings.first { $0.kind == .elTorito }?.status, .notDetected)
    }

    func testUDFAcceptsDefinedEmbeddedCD001TypeAndVersionPairs() {
        let pairs: [(UInt8, UInt8)] = [(0, 1), (1, 1), (2, 1), (2, 2), (3, 1), (255, 1)]
        for (type, version) in pairs {
            var image = Data(count: 40_960)
            writeUDFDescriptor(into: &image, at: 32_768, identifier: "BEA01")
            writeUDFDescriptor(into: &image, at: 34_816, identifier: "NSR03")
            image[36_864] = type
            image.replaceSubrange(36_865..<36_870, with: Data("CD001".utf8))
            image[36_870] = version
            writeUDFDescriptor(into: &image, at: 38_912, identifier: "TEA01")

            let finding = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
                .findings.first { $0.kind == .udf }
            XCTAssertEqual(finding?.status, .recognized, "Type \(type), version \(version)")
        }
    }

    func testUDFRejectsInvalidEmbeddedCD001TypeAndVersionPairs() {
        let pairs: [(UInt8, UInt8)] = [(4, 1), (254, 1), (0, 2), (1, 2), (2, 0), (2, 3), (3, 2), (255, 2)]
        for (type, version) in pairs {
            var image = Data(count: 40_960)
            writeUDFDescriptor(into: &image, at: 32_768, identifier: "BEA01")
            writeUDFDescriptor(into: &image, at: 34_816, identifier: "NSR02")
            image[36_864] = type
            image.replaceSubrange(36_865..<36_870, with: Data("CD001".utf8))
            image[36_870] = version
            writeUDFDescriptor(into: &image, at: 38_912, identifier: "TEA01")

            let finding = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
                .findings.first { $0.kind == .udf }
            XCTAssertEqual(finding?.status, .malformedOrTruncated, "Type \(type), version \(version)")
            XCTAssertTrue(finding?.summary.contains("invalid type \(type) or version \(version)") == true)
        }
    }

    func testUDFRejectsInvalidOrderAndDuplicateDescriptors() {
        let sequences = [
            ["NSR02", "BEA01", "TEA01"],
            ["BEA01", "TEA01"],
            ["BEA01", "BEA01", "NSR03", "TEA01"],
            ["BEA01", "NSR02", "NSR03", "TEA01"],
            ["BEA01", "NSR03", "TEA01", "TEA01"],
            ["BOOT2", "BEA01", "NSR03", "TEA01"]
        ]
        for sequence in sequences {
            var image = Data(count: 49_152)
            for (index, identifier) in sequence.enumerated() {
                writeUDFDescriptor(into: &image, at: 32_768 + index * 2048, identifier: identifier)
            }
            let finding = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
                .findings.first { $0.kind == .udf }
            XCTAssertEqual(finding?.status, .malformedOrTruncated, sequence.joined(separator: ", "))
        }
    }

    func testUDFReportsTruncationAndHeaderWindowExhaustionAsIncomplete() {
        var image = Data(count: 40_960)
        writeUDFDescriptor(into: &image, at: 32_768, identifier: "BEA01")
        writeUDFDescriptor(into: &image, at: 34_816, identifier: "NSR03")
        writeUDFDescriptor(into: &image, at: 36_864, identifier: "TEA01")

        let truncated = Data(image.prefix(34_816 + 100))
        let eof = ISOStructureParser.parse(headerData: truncated, totalByteCount: UInt64(truncated.count))
            .findings.first { $0.kind == .udf }
        XCTAssertEqual(eof?.status, .incomplete)
        XCTAssertTrue(eof?.summary.contains("truncated at EOF") == true)

        let window = ISOStructureParser.parse(
            headerData: Data(image.prefix(36_864)), totalByteCount: UInt64(image.count)
        ).findings.first { $0.kind == .udf }
        XCTAssertEqual(window?.status, .incomplete)
        XCTAssertTrue(window?.summary.contains("scanned header window") == true)
    }

    func testISO9660DescriptorAfterTerminatorRemainsMalformed() {
        var image = Data(count: 40_960)
        writeISO9660PVD(into: &image, at: 32_768, volumeID: "AFTER_TERM", systemID: "", spaceBlocks: 20, blockSize: 2048)
        writeISO9660Terminator(into: &image, at: 34_816)
        image[36_864] = 2
        image.replaceSubrange(36_865..<36_870, with: Data("CD001".utf8))
        image[36_870] = 1

        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(report.findings.first { $0.kind == .iso9660 }?.status, .malformedOrTruncated)
    }

    func testElToritoCatalogCanBeReadOutsideCapturedHeaderWindow() {
        // Test remote Boot Catalog beyond scanned header window using bootCatalogReader
        var header = Data(count: 40_960)
        writeISO9660PVD(into: &header, at: 32_768, volumeID: "BOOT_TEST", systemID: "", spaceBlocks: 500, blockSize: 2048)
        writeElToritoBootRecord(into: &header, at: 34_816, catalogLBA: 100)
        writeISO9660Terminator(into: &header, at: 36_864)

        let remoteCatalog = makeValidElToritoCatalog()
        let report = ISOStructureParser.parse(
            headerData: header,
            totalByteCount: 1_024_000,
            bootCatalogReader: { offset, length in
                XCTAssertEqual(offset, 204_800)
                XCTAssertEqual(length, 64)
                return remoteCatalog
            }
        )

        XCTAssertEqual(report.overallStatus, .recognized)
        let elTorito = report.findings.first { $0.kind == .elTorito }
        XCTAssertEqual(elTorito?.status, .recognized)
        XCTAssertTrue(elTorito?.details.contains("Validation Entry: Valid (checksum 0x0000)") == true)
        XCTAssertTrue(elTorito?.limitationNote.contains("does not establish bootability") == true)
    }

    func testElToritoRejectsUnsupportedPlatformID() {
        var image = Data(count: 45_056)
        writeISO9660PVD(into: &image, at: 32_768, volumeID: "BAD_PLATFORM", systemID: "", spaceBlocks: 22, blockSize: 2048)
        writeElToritoBootRecord(into: &image, at: 34_816, catalogLBA: 19)
        writeISO9660Terminator(into: &image, at: 36_864)
        image.replaceSubrange(38_912..<(38_912 + 64), with: makeValidElToritoCatalog(platformID: 0x7F))

        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(report.findings.first { $0.kind == .elTorito }?.status, .malformedOrTruncated)
    }

    func testElToritoRejectsOutOfBoundsBootImageReference() {
        var image = Data(count: 45_056)
        writeISO9660PVD(into: &image, at: 32_768, volumeID: "BOOT_OOB", systemID: "", spaceBlocks: 22, blockSize: 2048)
        writeElToritoBootRecord(into: &image, at: 34_816, catalogLBA: 19)
        writeISO9660Terminator(into: &image, at: 36_864)
        var catalog = makeValidElToritoCatalog()
        writeUInt32LE(UInt32.max, into: &catalog, at: 42)
        image.replaceSubrange(38_912..<(38_912 + 64), with: catalog)

        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(report.findings.first { $0.kind == .elTorito }?.status, .malformedOrTruncated)
    }

    func testElToritoAcceptsNonBootableInitialEntryWithoutClaimingBootability() {
        var image = Data(count: 45_056)
        writeISO9660PVD(into: &image, at: 32_768, volumeID: "NO_BOOT_ENTRY", systemID: "", spaceBlocks: 22, blockSize: 2048)
        writeElToritoBootRecord(into: &image, at: 34_816, catalogLBA: 19)
        writeISO9660Terminator(into: &image, at: 36_864)
        image.replaceSubrange(38_912..<(38_912 + 64), with: makeValidElToritoCatalog(bootIndicator: 0x00))

        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let finding = report.findings.first { $0.kind == .elTorito }
        XCTAssertEqual(finding?.status, .recognized)
        XCTAssertTrue(finding?.details.contains("Initial Entry Boot Flag: 0x00") == true)
        XCTAssertTrue(finding?.limitationNote.contains("does not establish bootability") == true)
    }

    func testDetectsMalformedElToritoBootCatalogChecksum() {
        var header = Data(count: 45_056)
        writeISO9660PVD(into: &header, at: 32_768, volumeID: "BAD_ET", systemID: "", spaceBlocks: 22, blockSize: 2048)
        writeElToritoBootRecord(into: &header, at: 34_816, catalogLBA: 19)
        writeISO9660Terminator(into: &header, at: 36_864)

        var badCatalog = makeValidElToritoCatalog()
        badCatalog[2] ^= 0xFF // Corrupt checksum
        header.replaceSubrange(38_912..<(38_912 + 64), with: badCatalog)

        let report = ISOStructureParser.parse(headerData: header, totalByteCount: UInt64(header.count))

        XCTAssertEqual(report.overallStatus, .malformedOrTruncated)
        XCTAssertEqual(report.findings.first { $0.kind == .elTorito }?.status, .malformedOrTruncated)
    }

    func testElToritoRejectsInvalidInitialEntryReservedByte() {
        var image = Data(count: 45_056)
        writeISO9660PVD(into: &image, at: 32_768, volumeID: "BAD_ET_ENTRY", systemID: "", spaceBlocks: 22, blockSize: 2048)
        writeElToritoBootRecord(into: &image, at: 34_816, catalogLBA: 19)
        writeISO9660Terminator(into: &image, at: 36_864)
        var catalog = makeValidElToritoCatalog()
        catalog[37] = 1 // Reserved byte in the Initial/Default Entry
        image.replaceSubrange(38_912..<(38_912 + 64), with: catalog)

        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(report.findings.first { $0.kind == .elTorito }?.status, .malformedOrTruncated)
    }

    func testRecognizesProtectiveMBRAndValidGPTHeader() {
        var image = Data(count: 40_960)
        // Protective MBR (type 0xEE) at offset 0..<512
        image[446] = 0x00
        image[446 + 4] = 0xEE
        writeUInt32LE(1, into: &image, at: 446 + 8)
        writeUInt32LE(79, into: &image, at: 446 + 12)
        image[510] = 0x55
        image[511] = 0xAA

        // Valid GPT header at offset 512
        writeValidGPTHeader(into: &image, at: 512, partitionCount: 128)

        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))

        XCTAssertEqual(report.overallStatus, .recognized)
        XCTAssertEqual(report.findings.first { $0.kind == .mbr }?.status, .recognized)
        XCTAssertEqual(report.findings.first { $0.kind == .gpt }?.status, .recognized)
        let gpt = report.findings.first { $0.kind == .gpt }
        XCTAssertTrue(gpt?.details.contains("Partition Array: 128 entries (CRC32 valid)") == true)
        XCTAssertTrue(gpt?.details.contains("Populated Partitions: 0") == true)
        XCTAssertTrue(gpt?.limitationNote.contains("backup GPT") == true)
    }

    func testProtectiveExtentMayOverlapOrdinaryHybridPartition() {
        var image = Data(count: 40_960)
        image[446 + 4] = 0xEE
        writeUInt32LE(1, into: &image, at: 446 + 8)
        writeUInt32LE(79, into: &image, at: 446 + 12)
        let hybrid = 446 + 16
        image[hybrid + 4] = 0x07
        writeUInt32LE(34, into: &image, at: hybrid + 8)
        writeUInt32LE(20, into: &image, at: hybrid + 12)
        image[510] = 0x55
        image[511] = 0xAA

        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(report.findings.first { $0.kind == .mbr }?.status, .recognized)
    }

    func testFlagsCorruptGPTHeaderCRC32AsMalformed() {
        var image = Data(count: 40_960)
        writeValidGPTHeader(into: &image, at: 512, partitionCount: 128)
        image[512 + 80] ^= 0x01 // Mutate after CRC computation

        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))

        XCTAssertEqual(report.overallStatus, .malformedOrTruncated)
        XCTAssertEqual(report.findings.first { $0.kind == .gpt }?.status, .malformedOrTruncated)
    }

    func testGPTValidatesPopulatedEntriesThroughBoundedSlices() {
        var image = Data(count: 40_960)
        writeValidGPTHeader(into: &image, at: 512, partitionCount: 128)
        writeGPTEntry(into: &image, index: 0, guid: 1, first: 34, last: 40)
        writeGPTEntry(into: &image, index: 1, guid: 2, first: 41, last: 70)
        sealGPTArray(in: &image)

        var requests: [(UInt64, Int)] = []
        let report = ISOStructureParser.parse(
            headerData: Data(image.prefix(1024)),
            totalByteCount: UInt64(image.count),
            gptArrayReader: { offset, length in
                requests.append((offset, length))
                return image.subdata(in: Int(offset)..<(Int(offset) + length))
            }
        )
        let finding = report.findings.first { $0.kind == .gpt }
        XCTAssertEqual(finding?.status, .recognized)
        XCTAssertTrue(finding?.details.contains("Populated Partitions: 2") == true)
        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(requests.first?.0, 1024)
        XCTAssertEqual(requests.first?.1, 16_384)
    }

    func testGPTRejectsArrayCRCMismatch() {
        var image = Data(count: 40_960)
        writeValidGPTHeader(into: &image, at: 512, partitionCount: 128)
        image[1024 + 100] ^= 1 // An unused entry still participates in the CRC.
        let finding = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
            .findings.first { $0.kind == .gpt }
        XCTAssertEqual(finding?.status, .malformedOrTruncated)
        XCTAssertTrue(finding?.summary.contains("partition-array CRC32 mismatch") == true)
    }

    func testGPTReportsTruncatedArraySlice() {
        var image = Data(count: 40_960)
        writeValidGPTHeader(into: &image, at: 512, partitionCount: 128)
        let report = ISOStructureParser.parse(
            headerData: Data(image.prefix(1024)),
            totalByteCount: UInt64(image.count),
            gptArrayReader: { _, length in Data(count: length - 1) }
        )
        let finding = report.findings.first { $0.kind == .gpt }
        XCTAssertEqual(finding?.status, .malformedOrTruncated)
        XCTAssertTrue(finding?.summary.contains("truncated") == true)
    }

    func testGPTRejectsMalformedAndOutOfRangeEntries() {
        for (guid, first, last) in [(UInt8(0), UInt64(34), UInt64(40)), (1, 40, 34), (1, 33, 40), (1, 34, 71), (1, 34, UInt64.max)] {
            var image = Data(count: 40_960)
            writeValidGPTHeader(into: &image, at: 512, partitionCount: 128)
            writeGPTEntry(into: &image, index: 0, guid: guid, first: first, last: last)
            sealGPTArray(in: &image)
            let finding = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
                .findings.first { $0.kind == .gpt }
            XCTAssertEqual(finding?.status, .malformedOrTruncated, "GUID \(guid), range \(first)...\(last)")
        }
    }

    func testGPTRejectsDuplicateGUIDsAndOverlappingPartitions() {
        for duplicate in [true, false] {
            var image = Data(count: 40_960)
            writeValidGPTHeader(into: &image, at: 512, partitionCount: 128)
            writeGPTEntry(into: &image, index: 0, guid: 1, first: 34, last: 45)
            writeGPTEntry(into: &image, index: 1, guid: duplicate ? 1 : 2, first: 45, last: 50)
            sealGPTArray(in: &image)
            let finding = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
                .findings.first { $0.kind == .gpt }
            XCTAssertEqual(finding?.status, .malformedOrTruncated)
            XCTAssertTrue(finding?.summary.contains(duplicate ? "duplicate unique GUIDs" : "overlap") == true)
        }
    }

    func testUnknownNonEmptyImageIsReportedAsUnknown() {
        let image = Data(repeating: 0x00, count: 40_960)
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))

        XCTAssertEqual(report.overallStatus, .unknown)
        XCTAssertTrue(report.findings.isEmpty)
        XCTAssertFalse(report.warnings.isEmpty)
    }

    func testEmptyAndTruncatedInputsAreReportedSafely() {
        let emptyReport = ISOStructureParser.parse(headerData: Data(), totalByteCount: 0)
        XCTAssertEqual(emptyReport.overallStatus, .malformedOrTruncated)

        let truncatedReport = ISOStructureParser.parse(headerData: Data(count: 33_000), totalByteCount: 33_000)
        XCTAssertEqual(truncatedReport.overallStatus, .malformedOrTruncated)
        XCTAssertFalse(truncatedReport.warnings.isEmpty)
    }

    // MARK: - Priority 1 Regression Tests (El Torito)

    func testElToritoWithoutReadableCatalogIsIncompleteNotRecognized() {
        var header = Data(count: 40_960)
        writeISO9660PVD(into: &header, at: 32_768, volumeID: "ET_NO_READER", systemID: "", spaceBlocks: 500, blockSize: 2048)
        writeElToritoBootRecord(into: &header, at: 34_816, catalogLBA: 100)
        writeISO9660Terminator(into: &header, at: 36_864)

        let report = ISOStructureParser.parse(headerData: header, totalByteCount: 1_024_000, bootCatalogReader: nil)
        let elTorito = report.findings.first { $0.kind == .elTorito }
        XCTAssertEqual(elTorito?.status, .incomplete)
    }

    func testElToritoWithThrowingOrShortCatalogReaderIsIncomplete() {
        var header = Data(count: 40_960)
        writeISO9660PVD(into: &header, at: 32_768, volumeID: "ET_SHORT", systemID: "", spaceBlocks: 500, blockSize: 2048)
        writeElToritoBootRecord(into: &header, at: 34_816, catalogLBA: 100)
        writeISO9660Terminator(into: &header, at: 36_864)

        let throwingReport = ISOStructureParser.parse(
            headerData: header,
            totalByteCount: 1_024_000,
            bootCatalogReader: { _, _ in throw FlashPortError.fileReadFailed(reason: "unreadable") }
        )
        XCTAssertEqual(throwingReport.findings.first { $0.kind == .elTorito }?.status, .incomplete)

        let shortReport = ISOStructureParser.parse(
            headerData: header,
            totalByteCount: 1_024_000,
            bootCatalogReader: { _, _ in Data(count: 16) }
        )
        XCTAssertEqual(shortReport.findings.first { $0.kind == .elTorito }?.status, .incomplete)
    }

    func testElToritoOutOfBoundsCatalogPointerIsMalformed() {
        var header = Data(count: 40_960)
        writeISO9660PVD(into: &header, at: 32_768, volumeID: "ET_OOB", systemID: "", spaceBlocks: 20, blockSize: 2048)
        writeElToritoBootRecord(into: &header, at: 34_816, catalogLBA: 500)
        writeISO9660Terminator(into: &header, at: 36_864)

        let report = ISOStructureParser.parse(headerData: header, totalByteCount: UInt64(header.count))
        XCTAssertEqual(report.overallStatus, .malformedOrTruncated)
        XCTAssertEqual(report.findings.first { $0.kind == .elTorito }?.status, .malformedOrTruncated)
    }

    // MARK: - Priority 2 Regression Tests (MBR)

    func testMBRReportsMalformedEntryEvenWhenNoValidEntriesExist() {
        var image = Data(count: 40_960)
        // Invalid status byte 0x01 with populated type & sector count
        image[446] = 0x01
        image[446 + 4] = 0x83
        writeUInt32LE(1, into: &image, at: 446 + 8)
        writeUInt32LE(10, into: &image, at: 446 + 12)
        image[510] = 0x55
        image[511] = 0xAA

        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(report.overallStatus, .malformedOrTruncated)
        XCTAssertEqual(report.findings.first { $0.kind == .mbr }?.status, .malformedOrTruncated)
    }

    func testMBRRejectsOutOfBoundsAndOverflowingPartitionExtent() {
        var image = Data(count: 40_960) // 80 512-byte sectors
        image[446] = 0x80
        image[446 + 4] = 0x83
        writeUInt32LE(10, into: &image, at: 446 + 8)
        writeUInt32LE(200, into: &image, at: 446 + 12) // Exceeds 80 sectors
        image[510] = 0x55
        image[511] = 0xAA

        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(report.overallStatus, .malformedOrTruncated)
        XCTAssertEqual(report.findings.first { $0.kind == .mbr }?.status, .malformedOrTruncated)

        // Overflowing LBA + sectorCount
        writeUInt32LE(UInt32.max - 5, into: &image, at: 446 + 8)
        writeUInt32LE(100, into: &image, at: 446 + 12)
        let overflowReport = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(overflowReport.overallStatus, .malformedOrTruncated)
        XCTAssertEqual(overflowReport.findings.first { $0.kind == .mbr }?.status, .malformedOrTruncated)
    }

    func testMBRRejectsZeroStartAndOverlappingPartitions() {
        var image = Data(count: 40_960)
        // A populated entry cannot begin at the MBR itself (LBA 0).
        image[446 + 4] = 0x83
        writeUInt32LE(0, into: &image, at: 446 + 8)
        writeUInt32LE(10, into: &image, at: 446 + 12)
        image[510] = 0x55
        image[511] = 0xAA
        let zeroStartReport = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(zeroStartReport.findings.first { $0.kind == .mbr }?.status, .malformedOrTruncated)

        // Two otherwise valid entries overlap in LBA space.
        writeUInt32LE(1, into: &image, at: 446 + 8)
        writeUInt32LE(10, into: &image, at: 446 + 12)
        let second = 446 + 16
        image[second + 4] = 0x83
        writeUInt32LE(5, into: &image, at: second + 8)
        writeUInt32LE(10, into: &image, at: second + 12)
        let overlapReport = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(overlapReport.findings.first { $0.kind == .mbr }?.status, .malformedOrTruncated)
    }

    // MARK: - Priority 3 Regression Tests (ISO 9660)

    func testISO9660PVDWithoutTerminatorIsNotFullyRecognized() {
        var image = Data(count: 34_816) // Ends immediately after PVD without terminator
        writeISO9660PVD(into: &image, at: 32_768, volumeID: "NO_TERM", systemID: "", spaceBlocks: 17, blockSize: 2048)

        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let iso = report.findings.first { $0.kind == .iso9660 }
        XCTAssertNotEqual(iso?.status, .recognized)
        XCTAssertEqual(iso?.status, .malformedOrTruncated)
        XCTAssertEqual(report.overallStatus, .malformedOrTruncated)
    }

    func testISO9660TerminatorWithoutPrimaryVolumeDescriptorIsMalformed() {
        var image = Data(count: 34_816)
        writeISO9660Terminator(into: &image, at: 32_768)
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(report.findings.first { $0.kind == .iso9660 }?.status, .malformedOrTruncated)
    }

    func testISO9660RejectsMissingVolumeIdentifierAndZeroPathTableSize() {
        var image = Data(count: 40_960)
        writeISO9660PVD(into: &image, at: 32_768, volumeID: "REQUIRED", systemID: "", spaceBlocks: 20, blockSize: 2048)
        writeISO9660Terminator(into: &image, at: 34_816)
        for index in 32_808..<32_840 { image[index] = 0x20 }
        let missingIdentifier = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(missingIdentifier.findings.first { $0.kind == .iso9660 }?.status, .malformedOrTruncated)

        writeISO9660PVD(into: &image, at: 32_768, volumeID: "REQUIRED", systemID: "", spaceBlocks: 20, blockSize: 2048)
        writeISO9660Terminator(into: &image, at: 34_816)
        for index in 32_900..<32_908 { image[index] = 0 }
        for index in 32_908..<32_912 { image[index] = 0 }
        let zeroPathTableSize = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(zeroPathTableSize.findings.first { $0.kind == .iso9660 }?.status, .malformedOrTruncated)
    }

    func testISO9660RejectsMismatchedBothEndianAndMissingPVDFields() {
        var image = Data(count: 40_960)
        writeISO9660PVD(into: &image, at: 32_768, volumeID: "BAD_PVD", systemID: "", spaceBlocks: 20, blockSize: 2048)
        writeISO9660Terminator(into: &image, at: 34_816)
        // Corrupt root directory record length (must be >= 34)
        image[32_768 + 156] = 0

        let badRootReport = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(badRootReport.overallStatus, .malformedOrTruncated)
        XCTAssertEqual(badRootReport.findings.first { $0.kind == .iso9660 }?.status, .malformedOrTruncated)

        // Restore root record length, corrupt path table MSB
        image[32_768 + 156] = 34
        image[32_768 + 136] ^= 0xFF
        let badEndianReport = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(badEndianReport.overallStatus, .malformedOrTruncated)
        XCTAssertEqual(badEndianReport.findings.first { $0.kind == .iso9660 }?.status, .malformedOrTruncated)

        image[32_768 + 136] ^= 0xFF
        image[32_768 + 181] = 0 // Root record must identify a directory
        let badRootRecordReport = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(badRootRecordReport.findings.first { $0.kind == .iso9660 }?.status, .malformedOrTruncated)
    }

    func testGPTRejectsInvalidHeaderReservedFieldEvenWithCorrectCRC() {
        var image = Data(count: 40_960)
        writeValidGPTHeader(into: &image, at: 512, partitionCount: 128)
        image[512 + 20] = 1
        image[512 + 16] = 0
        image[512 + 17] = 0
        image[512 + 18] = 0
        image[512 + 19] = 0
        let crc = computeCRC32(Array(image[512..<(512 + 92)]))
        writeUInt32LE(crc, into: &image, at: 512 + 16)

        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(report.findings.first { $0.kind == .gpt }?.status, .malformedOrTruncated)
    }

    func testGPTHeaderAt2048OffsetWithLargerHeaderSizeIsRecognized() {
        var image = Data(count: 40_960)
        image.replaceSubrange(2048..<(2048 + 8), with: Data("EFI PART".utf8))
        writeUInt32LE(0x0001_0000, into: &image, at: 2048 + 8)
        writeUInt32LE(1024, into: &image, at: 2048 + 12) // Valid for 2048-byte sector GPT
        writeUInt32LE(0, into: &image, at: 2048 + 16)
        writeUInt64LE(1, into: &image, at: 2048 + 24)
        writeUInt64LE(19, into: &image, at: 2048 + 32)
        writeUInt64LE(4, into: &image, at: 2048 + 40)
        writeUInt64LE(15, into: &image, at: 2048 + 48)
        writeUInt64LE(2, into: &image, at: 2048 + 72)
        image[2048 + 56] = 1 // Non-zero disk GUID
        writeUInt32LE(4, into: &image, at: 2048 + 80)
        writeUInt32LE(128, into: &image, at: 2048 + 84)
        writeUInt32LE(computeCRC32(Array(image[4096..<4608])), into: &image, at: 2048 + 88)
        let crc = computeCRC32(Array(image[2048..<(2048 + 1024)]))
        writeUInt32LE(crc, into: &image, at: 2048 + 16)

        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertEqual(report.overallStatus, .recognized)
        XCTAssertEqual(report.findings.first { $0.kind == .gpt }?.status, .recognized)
    }

    // MARK: - Fixture Builders

    private func writeISO9660PVD(
        into data: inout Data,
        at offset: Int,
        volumeID: String,
        systemID: String,
        spaceBlocks: UInt32,
        blockSize: UInt16
    ) {
        data[offset] = 1
        data.replaceSubrange((offset + 1)..<(offset + 6), with: Data("CD001".utf8))
        data[offset + 6] = 1

        let sysBytes = Array(systemID.utf8.prefix(32))
        for i in 0..<32 {
            data[offset + 8 + i] = i < sysBytes.count ? sysBytes[i] : 0x20
        }

        let volBytes = Array(volumeID.utf8.prefix(32))
        for i in 0..<32 {
            data[offset + 40 + i] = i < volBytes.count ? volBytes[i] : 0x20
        }

        writeUInt32LE(spaceBlocks, into: &data, at: offset + 80)
        writeUInt32BE(spaceBlocks, into: &data, at: offset + 84)
        writeUInt16LE(1, into: &data, at: offset + 120)
        writeUInt16BE(1, into: &data, at: offset + 122)
        writeUInt16LE(1, into: &data, at: offset + 124)
        writeUInt16BE(1, into: &data, at: offset + 126)
        writeUInt16LE(blockSize, into: &data, at: offset + 128)
        writeUInt16BE(blockSize, into: &data, at: offset + 130)
        writeUInt32LE(10, into: &data, at: offset + 132)
        writeUInt32BE(10, into: &data, at: offset + 136)
        data[offset + 156] = 34 // Root Directory Record minimum length
        writeUInt32LE(1, into: &data, at: offset + 158)
        writeUInt32BE(1, into: &data, at: offset + 162)
        writeUInt32LE(UInt32(blockSize), into: &data, at: offset + 166)
        writeUInt32BE(UInt32(blockSize), into: &data, at: offset + 170)
        data[offset + 181] = 0x02 // Directory flag
        writeUInt16LE(1, into: &data, at: offset + 184)
        writeUInt16BE(1, into: &data, at: offset + 186)
        data[offset + 188] = 1
        data[offset + 189] = 0 // Root directory identifier
        data[offset + 881] = 1 // File Structure Version
    }

    private func writeISO9660Terminator(into data: inout Data, at offset: Int) {
        data[offset] = 255
        data.replaceSubrange((offset + 1)..<(offset + 6), with: Data("CD001".utf8))
        data[offset + 6] = 1
    }

    private func writeElToritoBootRecord(into data: inout Data, at offset: Int, catalogLBA: UInt32) {
        data[offset] = 0
        data.replaceSubrange((offset + 1)..<(offset + 6), with: Data("CD001".utf8))
        data[offset + 6] = 1
        let idBytes = Array("EL TORITO SPECIFICATION".utf8)
        data.replaceSubrange((offset + 7)..<(offset + 7 + idBytes.count), with: idBytes)
        writeUInt32LE(catalogLBA, into: &data, at: offset + 71)
    }

    private func writeUDFDescriptor(into data: inout Data, at offset: Int, identifier: String) {
        data[offset] = 0
        data.replaceSubrange((offset + 1)..<(offset + 6), with: Data(identifier.utf8))
        data[offset + 6] = 1
    }

    private func makeValidElToritoCatalog(platformID: UInt8 = 0x00, bootIndicator: UInt8 = 0x88) -> Data {
        var catalog = Data(count: 64)
        catalog[0] = 0x01 // Validation Entry header ID
        catalog[1] = platformID
        catalog[30] = 0x55
        catalog[31] = 0xAA
        // Compute checksum word at bytes 28..29 so sum of 16 UInt16 words == 0
        var sum: UInt16 = 0
        for i in stride(from: 0, to: 32, by: 2) where i != 28 {
            let word = UInt16(catalog[i]) | (UInt16(catalog[i + 1]) << 8)
            sum &+= word
        }
        let checksum = (~sum) &+ 1
        catalog[28] = UInt8(checksum & 0xFF)
        catalog[29] = UInt8((checksum >> 8) & 0xFF)
        catalog[32] = bootIndicator
        catalog[38] = 4 // Number of 512-byte virtual sectors to load
        writeUInt32LE(1, into: &catalog, at: 40) // Load RBA
        return catalog
    }

    private func writeGPTEntry(into data: inout Data, index: Int, guid: UInt8, first: UInt64, last: UInt64) {
        let offset = 1024 + index * 128
        data[offset] = 1 // Nonzero type GUID
        data[offset + 16] = guid
        writeUInt64LE(first, into: &data, at: offset + 32)
        writeUInt64LE(last, into: &data, at: offset + 40)
    }

    private func sealGPTArray(in data: inout Data) {
        let crc = computeCRC32(Array(data[1024..<17_408]))
        writeUInt32LE(crc, into: &data, at: 512 + 88)
        writeUInt32LE(0, into: &data, at: 512 + 16)
        let headerCRC = computeCRC32(Array(data[512..<604]))
        writeUInt32LE(headerCRC, into: &data, at: 512 + 16)
    }

    private func writeValidGPTHeader(into data: inout Data, at offset: Int, partitionCount: UInt32) {
        data.replaceSubrange(offset..<(offset + 8), with: Data("EFI PART".utf8))
        writeUInt32LE(0x0001_0000, into: &data, at: offset + 8)
        writeUInt32LE(92, into: &data, at: offset + 12)
        writeUInt32LE(0, into: &data, at: offset + 16)
        writeUInt32LE(partitionCount, into: &data, at: offset + 80)
        writeUInt32LE(128, into: &data, at: offset + 84)
        writeUInt64LE(1, into: &data, at: offset + 24)
        writeUInt64LE(79, into: &data, at: offset + 32)
        writeUInt64LE(34, into: &data, at: offset + 40)
        writeUInt64LE(70, into: &data, at: offset + 48)
        data[offset + 56] = 1 // Non-zero disk GUID
        writeUInt64LE(2, into: &data, at: offset + 72)
        let arrayStart = offset * 2
        let arrayEnd = arrayStart + Int(partitionCount) * 128
        writeUInt32LE(computeCRC32(Array(data[arrayStart..<arrayEnd])), into: &data, at: offset + 88)

        let headerSlice = Array(data[offset..<(offset + 92)])
        let crc = computeCRC32(headerSlice)
        writeUInt32LE(crc, into: &data, at: offset + 16)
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

    private func writeUInt64LE(_ value: UInt64, into data: inout Data, at offset: Int) {
        for index in 0..<8 {
            data[offset + index] = UInt8((value >> (index * 8)) & 0xFF)
        }
    }

    private func computeCRC32(_ bytes: [UInt8]) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in bytes {
            crc ^= UInt32(byte)
            for _ in 0..<8 {
                let mask = (crc & 1) == 1 ? UInt32(0xEDB8_8320) : 0
                crc = (crc >> 1) ^ mask
            }
        }
        return ~crc
    }
}
