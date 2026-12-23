import Foundation

/// Deterministic, bounds-checked, read-only parser for common optical/hybrid ISO
/// volume and partition headers. Signatures are treated only as structural evidence,
/// never as proof of a complete, bootable, or OS-compatible image.
enum ISOStructureParser {
    /// Minimum header prefix size needed to scan System Area (32 KiB) plus up to
    /// 64 volume/recognition descriptors (128 KiB).
    static let recommendedHeaderWindowBytes = 163_840 // 160 KiB
    private static let sectorSize = 2048
    private static let systemAreaBytes = 32_768
    private static let maxDescriptorsToScan = 64

    static func parse(
        headerData: Data,
        totalByteCount: UInt64,
        bootCatalogReader: ((UInt64, Int) throws -> Data?)? = nil,
        gptArrayReader: ((UInt64, Int) throws -> Data?)? = nil
    ) -> ISOStructuralReport {
        let bytes = [UInt8](headerData)
        var findings: [ISOStructureFinding] = []
        var warnings: [String] = []

        if totalByteCount == 0 || bytes.isEmpty {
            return ISOStructuralReport(
                overallStatus: .malformedOrTruncated,
                findings: [],
                warnings: ["The file is empty (0 bytes) and contains no ISO structures."],
                inspectedHeaderBytes: bytes.count,
                primaryVolumeDescriptor: nil,
                supplementaryVolumeDescriptors: [],
                elToritoCatalogLBA: nil
            )
        }

        // 1. Inspect ISO 9660 & UDF Volume Descriptor / Volume Recognition Sequence at 0x8000
        let volumeScan = inspectVolumeDescriptors(
            bytes: bytes,
            totalByteCount: totalByteCount,
            bootCatalogReader: bootCatalogReader
        )
        findings.append(contentsOf: volumeScan.findings)
        warnings.append(contentsOf: volumeScan.warnings)

        // 2. Inspect System Area for Hybrid MBR / Protective MBR at offset 0..<512
        if let mbrFinding = inspectMBR(bytes: bytes, totalByteCount: totalByteCount) {
            findings.append(mbrFinding)
        }

        // 3. Inspect GPT header at LBA 1 (offset 512 for 512-byte sectors, or 2048 for 2048-byte sectors)
        if let gptFinding = inspectGPT(bytes: bytes, totalByteCount: totalByteCount, arrayReader: gptArrayReader) {
            findings.append(gptFinding)
        }

        let hasMalformed = findings.contains { $0.status == .malformedOrTruncated }
        let hasIncomplete = findings.contains { $0.status == .incomplete }
        let hasRecognized = findings.contains { $0.status == .recognized }

        let overallStatus: ISOOverallStatus
        if hasMalformed {
            overallStatus = .malformedOrTruncated
        } else if hasRecognized || hasIncomplete {
            overallStatus = .recognized
        } else {
            if totalByteCount < UInt64(systemAreaBytes + sectorSize) {
                warnings.append(
                    "File is smaller than 34,816 bytes (ISO 9660 System Area + first Volume Descriptor) and has no recognized partition header."
                )
                overallStatus = .malformedOrTruncated
            } else {
                warnings.append(
                    "No ISO 9660, UDF, MBR, or GPT headers were recognized in the inspected header region."
                )
                overallStatus = .unknown
            }
        }

        let hasValidatedISODescriptorSequence = findings.contains {
            $0.kind == .iso9660 && $0.status == .recognized
        }

        return ISOStructuralReport(
            overallStatus: overallStatus,
            findings: findings,
            warnings: warnings,
            inspectedHeaderBytes: bytes.count,
            primaryVolumeDescriptor: hasValidatedISODescriptorSequence ? volumeScan.primaryVolumeDescriptor : nil,
            supplementaryVolumeDescriptors: volumeScan.supplementaryVolumeDescriptors,
            elToritoCatalogLBA: volumeScan.elToritoCatalogLBA
        )
    }

    // MARK: - ISO 9660 / El Torito / UDF at 0x8000

    private static func inspectVolumeDescriptors(
        bytes: [UInt8],
        totalByteCount: UInt64,
        bootCatalogReader: ((UInt64, Int) throws -> Data?)?
    ) -> (findings: [ISOStructureFinding], warnings: [String], primaryVolumeDescriptor: ISO9660PrimaryVolumeDescriptor?, supplementaryVolumeDescriptors: [ISO9660SupplementaryVolumeDescriptor], elToritoCatalogLBA: UInt32?) {
        var findings: [ISOStructureFinding] = []
        var warnings: [String] = []

        guard totalByteCount >= UInt64(systemAreaBytes + sectorSize) else {
            if totalByteCount > UInt64(systemAreaBytes) {
                warnings.append("Volume descriptor area at offset 32,768 is truncated.")
            }
            return (findings, warnings, nil, [], nil)
        }

        guard bytes.count >= systemAreaBytes + sectorSize else {
            warnings.append("Header buffer was too short to inspect offset 32,768.")
            return (findings, warnings, nil, [], nil)
        }

        var sawISO9660PVD = false
        var sawISODescriptor = false
        var sawISO9660Terminator = false
        var isoMalformedReason: String?
        var isoIncompleteReason: String?
        var isoDetails: [String] = []
        var primaryVolumeDescriptor: ISO9660PrimaryVolumeDescriptor?
        var supplementaryVolumeDescriptors: [ISO9660SupplementaryVolumeDescriptor] = []
        var elToritoCatalogLBA: UInt32?
        var elToritoCount = 0

        var udfIdentifiers: [String] = []
        var udfMalformedReason: String?
        var udfIncompleteReason: String?
        var udfStarted = false
        var udfHasNSR = false
        var udfEnded = false

        var sectorIndex = 0
        while sectorIndex < maxDescriptorsToScan {
            let offset = systemAreaBytes + sectorIndex * sectorSize
            let offset64 = UInt64(offset)
            guard offset64 < totalByteCount else {
                if udfStarted && !udfEnded {
                    udfIncompleteReason = "UDF Volume Recognition Sequence ended at EOF before TEA01."
                }
                if sawISO9660PVD && !sawISO9660Terminator && isoMalformedReason == nil {
                    isoMalformedReason = "ISO 9660 descriptor sequence ended at EOF before reaching a Volume Descriptor Set Terminator."
                }
                break
            }

            if offset64 + UInt64(sectorSize) > totalByteCount {
                if udfStarted && !udfEnded {
                    udfIncompleteReason = "UDF Volume Recognition descriptor at offset \(offset) is truncated at EOF."
                }
                if sawISO9660PVD || !udfIdentifiers.isEmpty {
                    let msg = "Descriptor at offset \(offset) is truncated at EOF."
                    if sawISO9660PVD && !sawISO9660Terminator {
                        isoMalformedReason = msg
                    } else {
                        warnings.append(msg)
                    }
                }
                break
            }

            if offset + sectorSize > bytes.count {
                if udfStarted && !udfEnded {
                    udfIncompleteReason = "UDF Volume Recognition Sequence exceeded the scanned header window before TEA01."
                }
                if sawISO9660PVD && !sawISO9660Terminator && isoMalformedReason == nil {
                    isoIncompleteReason = "ISO 9660 descriptor sequence exceeded scanned header window before reaching a Volume Descriptor Set Terminator."
                }
                break
            }

            let descType = bytes[offset]
            let stdId = asciiString(bytes: bytes, start: offset + 1, length: 5)
            let version = bytes[offset + 6]

            let udfIdentifiersSet = ["BEA01", "NSR02", "NSR03", "TEA01", "BOOT2"]
            if udfEnded && !udfIdentifiersSet.contains(stdId) { break }

            if stdId == "CD001" && udfStarted && !udfEnded {
                // Older bridge media can include a CD-ROM descriptor in the extended area.
                // ECMA-119 permits version 2 for type 2 enhanced descriptors.
                let validVersion = descType == 2 ? (version == 1 || version == 2) : version == 1
                let validType = descType == 0 || descType == 1 || descType == 2
                    || descType == 3 || descType == 255
                if !validType || !validVersion {
                    udfMalformedReason = "Embedded CD-ROM descriptor has invalid type \(descType) or version \(version)."
                    break
                }
            } else if stdId == "CD001" {
                if sawISO9660Terminator {
                    isoMalformedReason = "ISO 9660 descriptor found after the Volume Descriptor Set Terminator."
                    break
                }
                sawISODescriptor = true
                guard version == 1 else {
                    isoMalformedReason = "Unsupported ISO 9660 descriptor version (\(version)) at offset \(offset)."
                    break
                }

                switch descType {
                case 0:
                    let bootSystemID = trimmedASCII(bytes: bytes, start: offset + 7, length: 32)
                    if bootSystemID.hasPrefix("EL TORITO SPECIFICATION") {
                        elToritoCount += 1
                        if elToritoCatalogLBA == nil {
                            elToritoCatalogLBA = readUInt32LE(bytes: bytes, offset: offset + 71)
                        }
                    }
                case 1:
                    if !sawISO9660PVD {
                        sawISO9660PVD = true
                        primaryVolumeDescriptor = validatePrimaryVolumeDescriptor(
                            bytes: bytes,
                            offset: offset,
                            totalByteCount: totalByteCount,
                            details: &isoDetails,
                            malformedReason: &isoMalformedReason
                        )
                    }
                case 2:
                    isoDetails.append("Supplementary Volume Descriptor present (e.g., Joliet).")
                    let escapeBytes = Array(bytes[(offset + 88)..<(offset + 91)])
                    let escape = String(bytes: escapeBytes, encoding: .ascii) ?? ""
                    if ["%/@", "%/C", "%/E"].contains(escape) {
                        var supplementaryDetails: [String] = []
                        var supplementaryMalformedReason: String?
                        let metadata = validatePrimaryVolumeDescriptor(
                            bytes: bytes,
                            offset: offset,
                            totalByteCount: totalByteCount,
                            details: &supplementaryDetails,
                            malformedReason: &supplementaryMalformedReason
                        )
                        supplementaryVolumeDescriptors.append(
                            ISO9660SupplementaryVolumeDescriptor(
                                escapeSequence: escape,
                                status: metadata == nil ? .malformed : .success,
                                metadata: metadata,
                                message: supplementaryMalformedReason
                            )
                        )
                    } else {
                        supplementaryVolumeDescriptors.append(
                            ISO9660SupplementaryVolumeDescriptor(
                                escapeSequence: escape,
                                status: .unsupported,
                                metadata: nil,
                                message: escape.hasPrefix("%/")
                                    ? "Supplementary volume descriptor uses an unsupported escape sequence."
                                    : "Supplementary volume descriptor has no recognized Joliet escape sequence."
                            )
                        )
                    }
                case 255:
                    sawISO9660Terminator = true
                default:
                    break
                }
            } else if udfIdentifiersSet.contains(stdId) {
                if sawISO9660PVD && !sawISO9660Terminator && isoMalformedReason == nil {
                    isoMalformedReason = "ISO 9660 descriptor sequence transitioned to UDF without a Volume Descriptor Set Terminator."
                }
                if descType != 0 || version != 1 {
                    udfMalformedReason = "UDF Volume Recognition descriptor \"\(stdId)\" has invalid type or version."
                    break
                }
                udfIdentifiers.append(stdId)
                if udfEnded {
                    udfMalformedReason = "UDF Volume Recognition Sequence contains a second extended area or descriptor after TEA01."
                    break
                }
                switch stdId {
                case "BEA01":
                    if udfStarted {
                        udfMalformedReason = "UDF Volume Recognition Sequence contains a duplicate BEA01."
                    }
                    udfStarted = true
                case "NSR02", "NSR03":
                    if !udfStarted || udfHasNSR {
                        udfMalformedReason = "UDF NSR descriptor must occur exactly once inside the extended area."
                    }
                    udfHasNSR = true
                case "TEA01":
                    if !udfStarted || !udfHasNSR {
                        udfMalformedReason = "UDF TEA01 must follow an NSR descriptor inside the extended area."
                    }
                    udfEnded = true
                case "BOOT2":
                    if !udfStarted {
                        udfMalformedReason = "UDF BOOT2 must occur inside the extended area."
                    }
                default:
                    break
                }
                if udfMalformedReason != nil { break }
            } else {
                if udfStarted && !udfEnded {
                    udfIncompleteReason = "UDF Volume Recognition Sequence ended at offset \(offset) before TEA01."
                }
                if sawISO9660PVD && !sawISO9660Terminator && isoMalformedReason == nil {
                    isoMalformedReason = "ISO 9660 descriptor sequence ended at offset \(offset) without a Volume Descriptor Set Terminator."
                }
                break
            }

            sectorIndex += 1
        }

        if sawISODescriptor && !sawISO9660PVD && sawISO9660Terminator && isoMalformedReason == nil {
            isoMalformedReason = "ISO 9660 descriptor sequence reached its terminator without the required Primary Volume Descriptor."
        }

        if sawISODescriptor && !sawISO9660PVD && !sawISO9660Terminator && isoIncompleteReason == nil && isoMalformedReason == nil {
            isoIncompleteReason = "ISO 9660 descriptors were found, but the required Primary Volume Descriptor and descriptor terminator were not both validated."
        }

        if sawISO9660PVD && !sawISO9660Terminator && isoMalformedReason == nil && isoIncompleteReason == nil {
            isoIncompleteReason = "ISO 9660 Primary Volume Descriptor found without a Volume Descriptor Set Terminator within \(maxDescriptorsToScan) sectors."
        }
        if udfStarted && !udfEnded && udfMalformedReason == nil && udfIncompleteReason == nil {
            udfIncompleteReason = "UDF Volume Recognition Sequence exceeded the scan limit before TEA01."
        }

        if sawISO9660PVD || sawISODescriptor || isoMalformedReason != nil || isoIncompleteReason != nil {
            let status: ISOStructureFinding.FindingStatus
            let summary: String
            if let isoMalformedReason {
                status = .malformedOrTruncated
                summary = isoMalformedReason
            } else if let isoIncompleteReason {
                status = .incomplete
                summary = isoIncompleteReason
                warnings.append(isoIncompleteReason)
            } else if sawISO9660PVD {
                status = .recognized
                summary = "Primary Volume Descriptor and Terminator validated."
            } else {
                status = .incomplete
                summary = isoIncompleteReason ?? "ISO 9660 Primary Volume Descriptor was not found."
            }

            findings.append(
                ISOStructureFinding(
                    id: "iso9660",
                    kind: .iso9660,
                    status: status,
                    summary: summary,
                    details: isoDetails,
                    limitationNote: "ISO 9660 descriptor match only; does not verify directory tree integrity or OS compatibility."
                )
            )
        }

        if elToritoCount > 0, let catalogLBA = elToritoCatalogLBA {
            findings.append(
                inspectElTorito(
                    catalogLBA: catalogLBA,
                    bytes: bytes,
                    totalByteCount: totalByteCount,
                    bootCatalogReader: bootCatalogReader
                )
            )
        } else if sawISODescriptor {
            let complete = sawISO9660PVD && sawISO9660Terminator
                && isoMalformedReason == nil && isoIncompleteReason == nil
            findings.append(
                ISOStructureFinding(
                    id: "elTorito", kind: .elTorito,
                    status: complete ? .notDetected : .incomplete,
                    summary: complete
                        ? "El Torito Boot Record was not detected in the inspected ISO 9660 descriptor sequence."
                        : "El Torito presence could not be determined from the incomplete or malformed ISO 9660 descriptor sequence.",
                    details: [],
                    limitationNote: "This finding does not establish bootability."
                )
            )
        }

        if !udfIdentifiers.isEmpty || udfMalformedReason != nil {
            let status: ISOStructureFinding.FindingStatus
            let summary: String
            if let udfMalformedReason {
                status = .malformedOrTruncated
                summary = udfMalformedReason
            } else if udfStarted && udfHasNSR && udfEnded {
                status = .recognized
                summary = "UDF Volume Recognition Sequence validated (BEA01 -> NSR -> TEA01)."
            } else {
                status = .incomplete
                summary = udfIncompleteReason ?? "Partial UDF Volume Recognition descriptors detected (\(udfIdentifiers.joined(separator: ", ")))."
            }

            findings.append(
                ISOStructureFinding(
                    id: "udf",
                    kind: .udf,
                    status: status,
                    summary: summary,
                    details: ["VRS Descriptors: \(udfIdentifiers.joined(separator: " -> "))"],
                    limitationNote: "Volume Recognition Sequence check only; does not parse UDF anchor pointers or file entries."
                )
            )
        }

        return (findings, warnings, primaryVolumeDescriptor, supplementaryVolumeDescriptors, elToritoCatalogLBA)
    }

    private static func validatePrimaryVolumeDescriptor(
        bytes: [UInt8],
        offset: Int,
        totalByteCount: UInt64,
        details: inout [String],
        malformedReason: inout String?
    ) -> ISO9660PrimaryVolumeDescriptor? {
        let volumeID = trimmedASCII(bytes: bytes, start: offset + 40, length: 32)
        let systemID = trimmedASCII(bytes: bytes, start: offset + 8, length: 32)

        if !volumeID.isEmpty {
            details.append("Volume Identifier: \(volumeID)")
        } else {
            malformedReason = "Primary Volume Descriptor is missing its required Volume Identifier."
            return nil
        }
        if !systemID.isEmpty {
            details.append("System Identifier: \(systemID)")
        }

        guard let spaceLSB = readUInt32LE(bytes: bytes, offset: offset + 80),
              let spaceMSB = readUInt32BE(bytes: bytes, offset: offset + 84),
              let volSetLSB = readUInt16LE(bytes: bytes, offset: offset + 120),
              let volSetMSB = readUInt16BE(bytes: bytes, offset: offset + 122),
              let volSeqLSB = readUInt16LE(bytes: bytes, offset: offset + 124),
              let volSeqMSB = readUInt16BE(bytes: bytes, offset: offset + 126),
              let blockLSB = readUInt16LE(bytes: bytes, offset: offset + 128),
              let blockMSB = readUInt16BE(bytes: bytes, offset: offset + 130),
              let pathTableLSB = readUInt32LE(bytes: bytes, offset: offset + 132),
              let pathTableMSB = readUInt32BE(bytes: bytes, offset: offset + 136) else {
            malformedReason = "Primary Volume Descriptor at offset \(offset) is truncated."
            return nil
        }

        if blockLSB != blockMSB || blockLSB != UInt16(sectorSize) {
            malformedReason = "Primary Volume Descriptor has invalid logical block size (\(blockLSB)/\(blockMSB))."
            return nil
        }
        details.append("Logical Block Size: \(blockLSB) bytes")

        if spaceLSB != spaceMSB || spaceLSB == 0 {
            malformedReason = "Primary Volume Descriptor has invalid volume space size (\(spaceLSB)/\(spaceMSB))."
            return nil
        }

        if volSetLSB != volSetMSB || volSetLSB == 0 {
            malformedReason = "Primary Volume Descriptor has invalid volume set size (\(volSetLSB)/\(volSetMSB))."
            return nil
        }

        if volSeqLSB != volSeqMSB || volSeqLSB == 0 || volSeqLSB > volSetLSB {
            malformedReason = "Primary Volume Descriptor has invalid volume sequence number (\(volSeqLSB)/\(volSeqMSB))."
            return nil
        }

        if pathTableLSB != pathTableMSB {
            malformedReason = "Primary Volume Descriptor has mismatched both-endian path table size (\(pathTableLSB) vs \(pathTableMSB))."
            return nil
        }
        if pathTableLSB == 0 {
            malformedReason = "Primary Volume Descriptor has a zero Path Table Size."
            return nil
        }

        let rootRecordLength = bytes[offset + 156]
        if rootRecordLength < 34 {
            malformedReason = "Primary Volume Descriptor has invalid root directory record length (\(rootRecordLength))."
            return nil
        }

        guard let rootExtentLE = readUInt32LE(bytes: bytes, offset: offset + 158),
              let rootExtentBE = readUInt32BE(bytes: bytes, offset: offset + 162),
              let rootLengthLE = readUInt32LE(bytes: bytes, offset: offset + 166),
              let rootLengthBE = readUInt32BE(bytes: bytes, offset: offset + 170),
              let rootVolumeSequenceLE = readUInt16LE(bytes: bytes, offset: offset + 184),
              let rootVolumeSequenceBE = readUInt16BE(bytes: bytes, offset: offset + 186) else {
            malformedReason = "Primary Volume Descriptor root directory record is truncated."
            return nil
        }

        let rootFlags = bytes[offset + 181]
        let rootIdentifierLength = bytes[offset + 188]
        let rootIdentifier = bytes[offset + 189]
        if rootExtentLE != rootExtentBE || rootLengthLE != rootLengthBE
            || rootVolumeSequenceLE != rootVolumeSequenceBE
            || rootVolumeSequenceLE != volSeqLSB
            || rootIdentifierLength != 1 || rootIdentifier != 0
            || (rootFlags & 0x02) == 0 {
            malformedReason = "Primary Volume Descriptor root directory record has inconsistent both-endian fields or invalid directory identifier/flags."
            return nil
        }

        let fileStructureVersion = bytes[offset + 881]
        if fileStructureVersion != 1 {
            malformedReason = "Primary Volume Descriptor has unsupported file structure version (\(fileStructureVersion))."
            return nil
        }

        let (logicalSize, overflow) = UInt64(spaceLSB).multipliedReportingOverflow(by: UInt64(blockLSB))
        if overflow {
            malformedReason = "Primary Volume Descriptor volume space overflows 64-bit byte count."
            return nil
        }

        let attributeBlocks = UInt64(bytes[offset + 157])
        let (rootDataStartBlock, attributeOverflow) = UInt64(rootExtentLE).addingReportingOverflow(attributeBlocks)
        let roundedLength = UInt64(rootLengthLE).addingReportingOverflow(UInt64(blockLSB) - 1)
        if roundedLength.overflow {
            malformedReason = "Primary Volume Descriptor root directory length overflows 64-bit block rounding."
            return nil
        }
        let rootDataBlockCount = roundedLength.partialValue / UInt64(blockLSB)
        let (rootEndBlock, rootOverflow) = rootDataStartBlock.addingReportingOverflow(rootDataBlockCount)
        if attributeOverflow || rootOverflow || rootLengthLE == 0 || rootEndBlock > UInt64(spaceLSB) {
            malformedReason = "Primary Volume Descriptor root directory extent exceeds the declared volume space."
            return nil
        }

        details.append("PVD Volume Space: \(spaceLSB) blocks (\(logicalSize) bytes)")
        if logicalSize > totalByteCount {
            malformedReason = "ISO 9660 PVD volume space (\(logicalSize) bytes) exceeds file size (\(totalByteCount) bytes)."
            return nil
        }
        return ISO9660PrimaryVolumeDescriptor(
            volumeIdentifier: volumeID,
            volumeSpaceSizeInBlocks: spaceLSB,
            volumeSetSize: volSetLSB,
            volumeSequenceNumber: volSeqLSB,
            logicalBlockSize: blockLSB,
            rootDirectoryExtentLBA: rootExtentLE,
            rootDirectoryDataLength: rootLengthLE,
            rootDirectoryExtendedAttributeBlocks: bytes[offset + 157]
        )
    }

    private static func inspectElTorito(
        catalogLBA: UInt32,
        bytes: [UInt8],
        totalByteCount: UInt64,
        bootCatalogReader: ((UInt64, Int) throws -> Data?)?
    ) -> ISOStructureFinding {
        let (catalogOffset, mulOverflow) = UInt64(catalogLBA).multipliedReportingOverflow(by: UInt64(sectorSize))
        let (catalogEnd, addOverflow) = catalogOffset.addingReportingOverflow(64)

        var details = ["Boot Catalog LBA: \(catalogLBA) (offset \(catalogOffset))"]

        guard !mulOverflow, !addOverflow, catalogEnd <= totalByteCount else {
            return ISOStructureFinding(
                id: "elTorito",
                kind: .elTorito,
                status: .malformedOrTruncated,
                summary: "El Torito Boot Catalog pointer (LBA \(catalogLBA)) is out of file bounds (\(totalByteCount) bytes).",
                details: details,
                limitationNote: "Structural indicator only; does not confirm image bootability."
            )
        }

        let catalogBytes: [UInt8]
        if catalogEnd <= UInt64(bytes.count) {
            let start = Int(catalogOffset)
            catalogBytes = Array(bytes[start..<(start + 64)])
        } else if let bootCatalogReader {
            do {
                guard let data = try bootCatalogReader(catalogOffset, 64), data.count >= 64 else {
                    return ISOStructureFinding(
                        id: "elTorito",
                        kind: .elTorito,
                        status: .incomplete,
                        summary: "El Torito Boot Record detected, but Boot Catalog sector could not be read in full.",
                        details: details,
                        limitationNote: "Boot Catalog was unavailable or truncated during readback; validation could not be completed."
                    )
                }
                catalogBytes = [UInt8](data.prefix(64))
            } catch {
                return ISOStructureFinding(
                    id: "elTorito",
                    kind: .elTorito,
                    status: .incomplete,
                    summary: "El Torito Boot Record detected, but reading Boot Catalog failed: \(error.localizedDescription)",
                    details: details,
                    limitationNote: "Boot Catalog could not be read; El Torito entry remains unvalidated."
                )
            }
        } else {
            details.append("Boot Catalog sector lies beyond scanned header prefix and no catalog reader was provided.")
            return ISOStructureFinding(
                id: "elTorito",
                kind: .elTorito,
                status: .incomplete,
                summary: "El Torito Boot Record detected, but Boot Catalog was not available to validate.",
                details: details,
                limitationNote: "Boot Catalog could not be read; El Torito entry remains unvalidated."
            )
        }

        let headerID = catalogBytes[0]
        let platformID = catalogBytes[1]
        let reservedByte = catalogBytes[2]
        let key55 = catalogBytes[30]
        let keyAA = catalogBytes[31]
        var wordSum: UInt16 = 0
        for idx in stride(from: 0, to: 32, by: 2) {
            if let word = readUInt16LE(bytes: catalogBytes, offset: idx) {
                wordSum &+= word
            }
        }

        let validEntry = (headerID == 0x01
            && [0x00, 0x01, 0x02, 0xEF].contains(platformID)
            && reservedByte == 0
            && key55 == 0x55
            && keyAA == 0xAA
            && wordSum == 0)
        guard validEntry else {
            return ISOStructureFinding(
                id: "elTorito",
                kind: .elTorito,
                status: .malformedOrTruncated,
                summary: "El Torito Boot Catalog Validation Entry has an unsupported platform, reserved field, signature, or checksum.",
                details: details,
                limitationNote: "Structural indicator only; does not confirm image bootability."
            )
        }

        let bootIndicator = catalogBytes[32]
        let mediaType = catalogBytes[33]
        let initialReserved = catalogBytes[37] != 0
        let loadRBA = readUInt32LE(bytes: catalogBytes, offset: 40) ?? 0
        let initialSectorCount = readUInt16LE(bytes: catalogBytes, offset: 38) ?? 0
        let (bootImageOffset, bootImageOffsetOverflow) = UInt64(loadRBA).multipliedReportingOverflow(by: UInt64(sectorSize))
        let (bootImageBytes, bootImageSizeOverflow) = UInt64(initialSectorCount).multipliedReportingOverflow(by: 512)
        let (bootImageEnd, bootImageEndOverflow) = bootImageOffset.addingReportingOverflow(bootImageBytes)
        guard (bootIndicator == 0x00 || bootIndicator == 0x88),
              mediaType <= 4,
              !initialReserved,
              (bootIndicator != 0x88 || (loadRBA > 0
                && initialSectorCount > 0
                && !bootImageOffsetOverflow
                && !bootImageSizeOverflow
                && !bootImageEndOverflow
                && bootImageEnd <= totalByteCount)) else {
            return ISOStructureFinding(
                id: "elTorito",
                kind: .elTorito,
                status: .malformedOrTruncated,
                summary: "El Torito Initial/Default Entry has an invalid boot indicator, media type, reserved field, or boot image pointer.",
                details: details,
                limitationNote: "Structural indicator only; does not confirm boot payload integrity or bootability."
            )
        }
        details.append("Validation Entry: Valid (checksum 0x0000)")
        details.append(String(format: "Platform ID: 0x%02X", platformID))
        details.append("Initial Entry Boot Flag: \(bootIndicator == 0x88 ? "0x88 (bootable flag set)" : String(format: "0x%02X", bootIndicator))")

        return ISOStructureFinding(
            id: "elTorito",
            kind: .elTorito,
            status: .recognized,
            summary: "El Torito Boot Record and Boot Catalog Validation Entry validated.",
            details: details,
            limitationNote: "Catalog structure only; a valid catalog does not establish bootability or validate the boot payload or target hardware compatibility."
        )
    }

    // MARK: - MBR / Hybrid Partition Table at offset 0..<512

    private static func inspectMBR(bytes: [UInt8], totalByteCount: UInt64) -> ISOStructureFinding? {
        guard bytes.count >= 512 else { return nil }
        guard bytes[510] == 0x55 && bytes[511] == 0xAA else { return nil }

        var validEntries: [String] = []
        var malformedEntries: [String] = []
        var ordinaryExtents: [(slot: Int, start: UInt64, end: UInt64)] = []
        var hasProtectiveGPT = false

        for slot in 0..<4 {
            let entryOffset = 446 + slot * 16
            let status = bytes[entryOffset]
            let partType = bytes[entryOffset + 4]
            let startLBA = readUInt32LE(bytes: bytes, offset: entryOffset + 8) ?? 0
            let sectorCount = readUInt32LE(bytes: bytes, offset: entryOffset + 12) ?? 0

            if status == 0x00 && partType == 0x00 && startLBA == 0 && sectorCount == 0 {
                continue
            }

            if status != 0x00 && status != 0x80 {
                malformedEntries.append(String(format: "Entry \(slot + 1): invalid boot status byte 0x%02X", status))
                continue
            }

            if partType == 0x00 || sectorCount == 0 {
                malformedEntries.append(
                    String(format: "Entry \(slot + 1): populated entry has missing type (0x%02X) or zero sector count (\(sectorCount))", partType)
                )
                continue
            }

            if startLBA == 0 {
                malformedEntries.append("Entry \(slot + 1): populated partition starts at reserved LBA 0.")
                continue
            }

            let (endLBA, lbaOverflow) = UInt64(startLBA).addingReportingOverflow(UInt64(sectorCount))
            let (byteEnd, byteOverflow) = endLBA.multipliedReportingOverflow(by: 512)
            if lbaOverflow || byteOverflow || byteEnd > totalByteCount {
                malformedEntries.append(
                    "Entry \(slot + 1): extent (LBA \(startLBA) + \(sectorCount) sectors) exceeds image size (\(totalByteCount) bytes)"
                )
                continue
            }

            if partType == 0xEE {
                hasProtectiveGPT = true
            } else {
                ordinaryExtents.append((slot, UInt64(startLBA), endLBA))
            }
            validEntries.append(
                String(format: "Entry %d: type 0x%02X, LBA %u, sectors %u", slot + 1, partType, startLBA, sectorCount)
            )
        }

        // A protective 0xEE extent intentionally covers the disk and overlaps
        // ordinary mirrored entries in a valid hybrid MBR. Only compare ordinary
        // primary partitions against each other.
        for i in ordinaryExtents.indices {
            for j in ordinaryExtents.indices where j > i {
                if ordinaryExtents[i].start < ordinaryExtents[j].end
                    && ordinaryExtents[j].start < ordinaryExtents[i].end {
                    malformedEntries.append("Entries \(ordinaryExtents[i].slot + 1) and \(ordinaryExtents[j].slot + 1): ordinary partition extents overlap.")
                }
            }
        }

        if validEntries.isEmpty && malformedEntries.isEmpty {
            return nil
        }

        if !malformedEntries.isEmpty {
            return ISOStructureFinding(
                id: "mbr",
                kind: .mbr,
                status: .malformedOrTruncated,
                summary: "MBR signature (0x55AA) present, but one or more partition entries are malformed or out of bounds.",
                details: malformedEntries + validEntries,
                limitationNote: "Partition entry inspection only; does not validate filesystem contents or bootability."
            )
        }

        let summary = hasProtectiveGPT
            ? "Protective MBR (0xEE) detected in System Area."
            : "Hybrid MBR partition table detected (\(validEntries.count) active/populated entries)."

        return ISOStructureFinding(
            id: "mbr",
            kind: .mbr,
            status: .recognized,
            summary: summary,
            details: validEntries,
            limitationNote: "Hybrid/Protective MBR header indicator only; does not prove bootability or target OS support."
        )
    }

    // MARK: - GPT Header at offset 512 or 2048

    private static func inspectGPT(
        bytes: [UInt8],
        totalByteCount: UInt64,
        arrayReader: ((UInt64, Int) throws -> Data?)?
    ) -> ISOStructureFinding? {
        for candidateOffset in [512, 2048] {
            guard candidateOffset + 8 <= bytes.count else { continue }
            guard asciiString(bytes: bytes, start: candidateOffset, length: 8) == "EFI PART" else {
                continue
            }

            guard candidateOffset + 92 <= bytes.count else {
                return ISOStructureFinding(
                    id: "gpt",
                    kind: .gpt,
                    status: .malformedOrTruncated,
                    summary: "GPT signature found at offset \(candidateOffset), but header is truncated.",
                    details: [],
                    limitationNote: "GPT header checks only; partition-array entries and contents are not validated; bootability is not determined."
                )
            }

            let revision = readUInt32LE(bytes: bytes, offset: candidateOffset + 8) ?? 0
            let headerSize = Int(readUInt32LE(bytes: bytes, offset: candidateOffset + 12) ?? 0)
            let expectedCRC = readUInt32LE(bytes: bytes, offset: candidateOffset + 16) ?? 0
            let currentLBA = readUInt64LE(bytes: bytes, offset: candidateOffset + 24) ?? 0
            let backupLBA = readUInt64LE(bytes: bytes, offset: candidateOffset + 32) ?? 0
            let firstUsableLBA = readUInt64LE(bytes: bytes, offset: candidateOffset + 40) ?? 0
            let lastUsableLBA = readUInt64LE(bytes: bytes, offset: candidateOffset + 48) ?? 0
            let entriesLBA = readUInt64LE(bytes: bytes, offset: candidateOffset + 72) ?? 0
            let partitionCount = readUInt32LE(bytes: bytes, offset: candidateOffset + 80) ?? 0
            let partitionEntrySize = readUInt32LE(bytes: bytes, offset: candidateOffset + 84) ?? 0
            let expectedArrayCRC = readUInt32LE(bytes: bytes, offset: candidateOffset + 88) ?? 0
            let reserved = readUInt32LE(bytes: bytes, offset: candidateOffset + 20) ?? 1
            let hasDiskGUID = bytes[(candidateOffset + 56)..<(candidateOffset + 72)].contains { $0 != 0 }
            let sectorSize = UInt64(candidateOffset)
            let imageSectors = totalByteCount / sectorSize
            let maxHeaderSize = candidateOffset == 512 ? 512 : 2048

            guard headerSize >= 92, headerSize <= maxHeaderSize, candidateOffset + headerSize <= bytes.count else {
                return ISOStructureFinding(
                    id: "gpt",
                    kind: .gpt,
                    status: .malformedOrTruncated,
                    summary: "GPT header at offset \(candidateOffset) has invalid or truncated header size (\(headerSize)).",
                    details: [],
                    limitationNote: "GPT header checks only; partition-array entries and contents are not validated; bootability is not determined."
                )
            }

            guard revision == 0x0001_0000,
                  currentLBA == 1,
                  backupLBA > currentLBA,
                  imageSectors > 1,
                  backupLBA == imageSectors - 1,
                  firstUsableLBA >= 2,
                  firstUsableLBA <= lastUsableLBA,
                  lastUsableLBA < imageSectors,
                  reserved == 0,
                  hasDiskGUID,
                  partitionCount > 0,
                  partitionEntrySize >= 128,
                  partitionEntrySize % 8 == 0,
                  entriesLBA > 1 else {
                return ISOStructureFinding(
                    id: "gpt",
                    kind: .gpt,
                    status: .malformedOrTruncated,
                    summary: "GPT header contains invalid revision, LBA ranges, or partition-entry dimensions.",
                    details: ["Header Offset: \(candidateOffset)"],
                    limitationNote: "GPT header checks only; partition-array entries and contents are not validated; bootability is not determined."
                )
            }

            let (entryArrayBytes, countOverflow) = UInt64(partitionCount).multipliedReportingOverflow(by: UInt64(partitionEntrySize))
            let (entryArraySectorsPlus, roundOverflow) = entryArrayBytes.addingReportingOverflow(sectorSize - 1)
            let entryArraySectors = roundOverflow ? 0 : entryArraySectorsPlus / sectorSize
            let (entryArrayEndLBA, arrayOverflow) = entriesLBA.addingReportingOverflow(entryArraySectors)
            guard !countOverflow, !roundOverflow, !arrayOverflow,
                  entryArraySectors > 0,
                  entryArrayEndLBA <= imageSectors,
                  entryArrayEndLBA <= backupLBA,
                  (entryArrayEndLBA <= firstUsableLBA || entriesLBA > lastUsableLBA) else {
                return ISOStructureFinding(
                    id: "gpt",
                    kind: .gpt,
                    status: .malformedOrTruncated,
                    summary: "GPT partition-entry array has invalid dimensions or lies outside the image/usable range.",
                    details: ["Header Offset: \(candidateOffset)"],
                    limitationNote: "GPT header checks only; partition-array entries and contents are not validated; bootability is not determined."
                )
            }

            var headerCopy = Array(bytes[candidateOffset..<(candidateOffset + headerSize)])
            headerCopy[16] = 0
            headerCopy[17] = 0
            headerCopy[18] = 0
            headerCopy[19] = 0
            let computedCRC = crc32(headerCopy)

            guard computedCRC == expectedCRC else {
                return ISOStructureFinding(
                    id: "gpt",
                    kind: .gpt,
                    status: .malformedOrTruncated,
                    summary: String(format: "GPT header CRC32 mismatch (expected 0x%08X, computed 0x%08X).", expectedCRC, computedCRC),
                    details: ["Header Offset: \(candidateOffset)"],
                    limitationNote: "GPT header checks only; partition-array entries and contents are not validated; bootability is not determined."
                )
            }

            return inspectGPTArray(
                bytes: bytes,
                arrayReader: arrayReader,
                headerOffset: candidateOffset,
                headerSize: headerSize,
                revision: revision,
                currentLBA: currentLBA,
                backupLBA: backupLBA,
                firstUsableLBA: firstUsableLBA,
                lastUsableLBA: lastUsableLBA,
                entriesLBA: entriesLBA,
                sectorSize: sectorSize,
                partitionCount: partitionCount,
                entrySize: partitionEntrySize,
                arrayBytes: entryArrayBytes,
                expectedCRC: expectedArrayCRC
            )
        }

        return nil
    }

    private static func inspectGPTArray(
        bytes: [UInt8],
        arrayReader: ((UInt64, Int) throws -> Data?)?,
        headerOffset: Int,
        headerSize: Int,
        revision: UInt32,
        currentLBA: UInt64,
        backupLBA: UInt64,
        firstUsableLBA: UInt64,
        lastUsableLBA: UInt64,
        entriesLBA: UInt64,
        sectorSize: UInt64,
        partitionCount: UInt32,
        entrySize: UInt32,
        arrayBytes: UInt64,
        expectedCRC: UInt32
    ) -> ISOStructureFinding {
        let limitation = "Primary GPT entries only; partition contents and backup GPT are not validated; bootability is not determined."
        func finding(_ status: ISOStructureFinding.FindingStatus, _ summary: String) -> ISOStructureFinding {
            ISOStructureFinding(
                id: "gpt", kind: .gpt, status: status, summary: summary,
                details: ["Header Offset: \(headerOffset)", "Partition Entry Size: \(entrySize) bytes"],
                limitationNote: limitation
            )
        }

        // Bound both slice size and the GUID/range sets independently of untrusted header values.
        let maxEntries: UInt32 = 16_384
        let maxArrayBytes: UInt64 = 16 * 1024 * 1024
        let sliceLimit = 64 * 1024
        guard partitionCount <= maxEntries, arrayBytes <= maxArrayBytes,
              entrySize <= UInt32(sliceLimit) else {
            return finding(.incomplete, "GPT partition array exceeds the inspection limits.")
        }
        let (arrayOffset, offsetOverflow) = entriesLBA.multipliedReportingOverflow(by: sectorSize)
        guard !offsetOverflow else {
            return finding(.malformedOrTruncated, "GPT partition-array offset overflows.")
        }

        let size = Int(entrySize)
        let entriesPerSlice = max(1, sliceLimit / size)
        var processed = 0
        var crc: UInt32 = 0xFFFF_FFFF
        var uniqueGUIDs = Set<Data>()
        var ranges: [(first: UInt64, last: UInt64)] = []
        while processed < Int(partitionCount) {
            let count = min(entriesPerSlice, Int(partitionCount) - processed)
            let length = count * size
            let (offset, overflow) = arrayOffset.addingReportingOverflow(UInt64(processed * size))
            let (end, endOverflow) = offset.addingReportingOverflow(UInt64(length))
            guard !overflow, !endOverflow else {
                return finding(.malformedOrTruncated, "GPT partition-array offset overflows.")
            }
            let chunk: [UInt8]
            if end <= UInt64(bytes.count) {
                chunk = Array(bytes[Int(offset)..<Int(end)])
            } else {
                guard let arrayReader else {
                    return finding(.incomplete, "GPT partition array is outside the captured header and no slice reader is available.")
                }
                do {
                    guard let data = try arrayReader(offset, length) else {
                        return finding(.incomplete, "GPT partition array could not be read.")
                    }
                    guard data.count == length else {
                        return finding(.malformedOrTruncated, "GPT partition array is truncated.")
                    }
                    chunk = Array(data)
                } catch {
                    return finding(.incomplete, "GPT partition-array read failed.")
                }
            }
            crc = updateCRC32(crc, bytes: chunk)
            for index in 0..<count {
                let start = index * size
                let typeGUID = chunk[start..<(start + 16)]
                if !typeGUID.contains(where: { $0 != 0 }) { continue }
                let uniqueGUID = Data(chunk[(start + 16)..<(start + 32)])
                guard uniqueGUID.contains(where: { $0 != 0 }) else {
                    return finding(.malformedOrTruncated, "GPT partition entry has a zero unique GUID.")
                }
                guard uniqueGUIDs.insert(uniqueGUID).inserted else {
                    return finding(.malformedOrTruncated, "GPT partition entries have duplicate unique GUIDs.")
                }
                guard let first = readUInt64LE(bytes: chunk, offset: start + 32),
                      let last = readUInt64LE(bytes: chunk, offset: start + 40),
                      first <= last, first >= firstUsableLBA, last <= lastUsableLBA else {
                    return finding(.malformedOrTruncated, "GPT partition entry has an invalid or out-of-range LBA interval.")
                }
                ranges.append((first, last))
            }
            processed += count
        }
        let computedCRC = ~crc
        guard computedCRC == expectedCRC else {
            return finding(.malformedOrTruncated, String(
                format: "GPT partition-array CRC32 mismatch (expected 0x%08X, computed 0x%08X).",
                expectedCRC, computedCRC
            ))
        }
        ranges.sort { $0.first < $1.first }
        for index in ranges.indices.dropFirst() {
            if ranges[index].first <= ranges[index - 1].last {
                return finding(.malformedOrTruncated, "GPT partition entries overlap.")
            }
        }
        return ISOStructureFinding(
            id: "gpt", kind: .gpt, status: .recognized,
            summary: "GPT header and primary partition array validated at offset \(headerOffset).",
            details: [
                String(format: "Revision: 0x%08X", revision),
                "Header Size: \(headerSize) bytes (CRC32 valid)",
                "Partition Array: \(partitionCount) entries (CRC32 valid)",
                "Populated Partitions: \(ranges.count)",
                "Partition Entry Size: \(entrySize) bytes",
                "Current / Backup LBA: \(currentLBA) / \(backupLBA)"
            ],
            limitationNote: limitation
        )
    }

    // MARK: - Safe Binary Helpers

    private static func asciiString(bytes: [UInt8], start: Int, length: Int) -> String {
        guard start >= 0, length >= 0, start + length <= bytes.count else { return "" }
        return String(bytes: bytes[start..<(start + length)], encoding: .ascii) ?? ""
    }

    private static func trimmedASCII(bytes: [UInt8], start: Int, length: Int) -> String {
        let raw = asciiString(bytes: bytes, start: start, length: length)
        return raw.trimmingCharacters(in: CharacterSet.whitespaces.union(CharacterSet(charactersIn: "\0")))
    }

    private static func readUInt16LE(bytes: [UInt8], offset: Int) -> UInt16? {
        guard offset >= 0, offset + 2 <= bytes.count else { return nil }
        return UInt16(bytes[offset]) | (UInt16(bytes[offset + 1]) << 8)
    }

    private static func readUInt16BE(bytes: [UInt8], offset: Int) -> UInt16? {
        guard offset >= 0, offset + 2 <= bytes.count else { return nil }
        return (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }

    private static func readUInt32LE(bytes: [UInt8], offset: Int) -> UInt32? {
        guard offset >= 0, offset + 4 <= bytes.count else { return nil }
        return UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24)
    }

    private static func readUInt32BE(bytes: [UInt8], offset: Int) -> UInt32? {
        guard offset >= 0, offset + 4 <= bytes.count else { return nil }
        return (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }

    private static func readUInt64LE(bytes: [UInt8], offset: Int) -> UInt64? {
        guard offset >= 0, offset + 8 <= bytes.count else { return nil }
        var value: UInt64 = 0
        for index in 0..<8 {
            value |= UInt64(bytes[offset + index]) << (index * 8)
        }
        return value
    }

    /// Standard IEEE 802.3 CRC-32 used by GPT headers.
    private static func crc32(_ bytes: [UInt8]) -> UInt32 {
        ~updateCRC32(0xFFFF_FFFF, bytes: bytes)
    }

    private static func updateCRC32(_ initial: UInt32, bytes: [UInt8]) -> UInt32 {
        var crc = initial
        for byte in bytes {
            crc ^= UInt32(byte)
            for _ in 0..<8 {
                let mask = (crc & 1) == 1 ? UInt32(0xEDB8_8320) : 0
                crc = (crc >> 1) ^ mask
            }
        }
        return crc
    }
}
