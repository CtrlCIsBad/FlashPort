import Foundation

struct ISO9660SUSPContext {
    let isPresent: Bool
    let skip: Int
    let rootSystemUseSkip: Int
    let isRockRidge: Bool
    let aaipContext: ISO9660AAIPContext
    let hasUnpreservedAAIPMetadata: Bool

    init(isPresent: Bool, skip: Int, rootSystemUseSkip: Int, isRockRidge: Bool,
         aaipContext: ISO9660AAIPContext = .disabled,
         hasUnpreservedAAIPMetadata: Bool = false) {
        self.isPresent = isPresent
        self.skip = skip
        self.rootSystemUseSkip = rootSystemUseSkip
        self.isRockRidge = isRockRidge
        self.aaipContext = aaipContext
        self.hasUnpreservedAAIPMetadata = hasUnpreservedAAIPMetadata
    }
}

enum ISO9660AAIPContext {
    case disabled
    case susp110Compatibility(extensionSequenceCount: Int)
    case announced(sequenceNumber: UInt8, extensionSequenceCount: Int)
    case rootIdentification
}

struct ISO9660RockRidgeAttributes {
    var alternateName: String?
    var posixMode: UInt32?
    var posixMetadata: ISO9660POSIXMetadata?
    var hasDeviceNumber: Bool = false
    var symbolicLinkTarget: String?
    var childLinkLBA: UInt32?
    var parentLinkLBA: UInt32?
    var isRelocated: Bool = false
    var rockRidgeFlags: UInt8?
    var extensionIdentifiers = Set<String>()
    var hasUnpreservedAAIPMetadata = false
}

/// Bounded reader for SUSP system-use data and CE continuation areas.
enum ISO9660SUSPParser {
    static func detectRockRidge(
        systemUse: [UInt8], reader: ByteChunkReading, volume: ISO9660PrimaryVolumeDescriptor,
        totalByteCount: UInt64, limits: ISOFilesystemLimits, metadataBytes: inout UInt64,
        cancellation: InspectionCancellationToken
    ) throws -> ISO9660SUSPContext {
        guard !systemUse.isEmpty else { return ISO9660SUSPContext(isPresent: false, skip: 0, rootSystemUseSkip: 0, isRockRidge: false) }
        let hasXA = systemUse.count >= 2 && systemUse[0] == 0x58 && systemUse[1] == 0x41
        let spOffset = hasXA ? 14 : 0
        guard systemUse.count >= spOffset + 2,
              systemUse[spOffset] == 0x53, systemUse[spOffset + 1] == 0x50 else {
            return ISO9660SUSPContext(isPresent: false, skip: 0, rootSystemUseSkip: 0, isRockRidge: false)
        }
        guard systemUse.count >= spOffset + 7, systemUse[spOffset + 2] == 7, systemUse[spOffset + 3] == 1,
              systemUse[spOffset + 4] == 0xbe, systemUse[spOffset + 5] == 0xef else {
            throw ISOFilesystemFailure(.malformed, "Malformed SUSP SP entry.")
        }
        let skip = Int(systemUse[spOffset + 6])
        var state = ContinuationState()
        var entries = EntryState()
        try parseEntries(
            Array(systemUse.dropFirst(spOffset + 7)), depth: 0, reader: reader, volume: volume,
            totalByteCount: totalByteCount, limits: limits, metadataBytes: &metadataBytes,
            cancellation: cancellation, state: &state, entries: &entries,
            aaipContext: .rootIdentification
        )
        let attributes = try finish(entries)
        let aaipSequence = entries.extensionIdentifiersOrdered.firstIndex(of: "AAIP_0200")
            .flatMap { UInt8(exactly: $0) }
        let isRockRidge = attributes.extensionIdentifiers.contains("RRIP_1991A")
            || attributes.extensionIdentifiers.contains("IEEE_P1282")
        // SUSP 1.10 compatibility mode has no AAIP ER/ES announcement. AL is
        // nevertheless defined there when it accompanies a Rock Ridge view.
        guard entries.extensionIdentifiersOrdered.count <= Int(UInt8.max) + 1 else {
            throw ISOFilesystemFailure(.unsupported, "SUSP extension sequence count exceeds the supported range.")
        }
        if aaipSequence != nil && !isRockRidge {
            throw ISOFilesystemFailure(.malformed, "AAIP was announced without a Rock Ridge extension.")
        }
        let extensionSequenceCount = entries.extensionIdentifiersOrdered.count
        let aaipContext: ISO9660AAIPContext = aaipSequence.map {
            .announced(sequenceNumber: $0, extensionSequenceCount: extensionSequenceCount)
        } ?? (isRockRidge ? .susp110Compatibility(extensionSequenceCount: extensionSequenceCount) : .disabled)
        return ISO9660SUSPContext(
            isPresent: true,
            skip: skip,
            rootSystemUseSkip: spOffset + 7,
            isRockRidge: isRockRidge,
            aaipContext: aaipContext,
            hasUnpreservedAAIPMetadata: attributes.hasUnpreservedAAIPMetadata
        )
    }

    static func parse(
        systemUse: [UInt8], skip: Int, allowSP: Bool = false,
        reader: ByteChunkReading, volume: ISO9660PrimaryVolumeDescriptor,
        totalByteCount: UInt64, limits: ISOFilesystemLimits, metadataBytes: inout UInt64,
        cancellation: InspectionCancellationToken,
        aaipContext: ISO9660AAIPContext = .disabled
    ) throws -> ISO9660RockRidgeAttributes {
        guard skip >= 0 else { throw ISOFilesystemFailure(.malformed, "SUSP skip value is negative.") }
        if skip >= systemUse.count { return ISO9660RockRidgeAttributes() }
        var state = ContinuationState()
        var entries = EntryState()
        try parseEntries(
            Array(systemUse.dropFirst(skip)), depth: 0, allowSP: allowSP, reader: reader,
            volume: volume, totalByteCount: totalByteCount, limits: limits,
            metadataBytes: &metadataBytes, cancellation: cancellation, state: &state, entries: &entries,
            aaipContext: aaipContext
        )
        return try finish(entries)
    }

    private struct ContinuationState {
        var visited = Set<String>()
    }

    private struct EntryState {
        var attributes = ISO9660RockRidgeAttributes()
        var nmBuffer: [UInt8] = []
        var nmStarted = false
        var nmContinues = false
        var slComponents: [String] = []
        var slPendingComponentBytes: [UInt8] = []
        var slStarted = false
        var slContinues = false
        var slAbsolute = false
        var extensionIdentifiersOrdered: [String] = []
        var extensionSequenceNumber: UInt8?
        var aaipListStarted = false
        var aaipListFinished = false
        var aaipListContinues = false
        var aaipPayload: [UInt8] = []
        var aaipSawUnannouncedRootEntry = false
        var sawExtensionSequenceEntry = false
    }

    private static func parseEntries(
        _ bytes: [UInt8], depth: Int, allowSP: Bool = false,
        reader: ByteChunkReading, volume: ISO9660PrimaryVolumeDescriptor,
        totalByteCount: UInt64, limits: ISOFilesystemLimits, metadataBytes: inout UInt64,
        cancellation: InspectionCancellationToken, state: inout ContinuationState,
        entries: inout EntryState, aaipContext: ISO9660AAIPContext
    ) throws {
        guard depth <= limits.maximumSUSPContinuationDepth else {
            throw ISOFilesystemFailure(.unsupported, "SUSP continuation depth limit exceeded.")
        }
        var cursor = 0

        while cursor < bytes.count {
            if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "SUSP parsing was cancelled.") }
            if bytes[cursor] == 0 {
                guard bytes[cursor...].allSatisfy({ $0 == 0 }) else {
                    throw ISOFilesystemFailure(.malformed, "Nonzero bytes follow SUSP zero padding.")
                }
                break
            }
            guard cursor + 4 <= bytes.count else { throw ISOFilesystemFailure(.malformed, "Truncated SUSP entry header.") }
            let signature = String(bytes: bytes[cursor..<(cursor + 2)], encoding: .ascii) ?? ""
            let length = Int(bytes[cursor + 2])
            let version = bytes[cursor + 3]
            guard length >= 4, cursor + length <= bytes.count else {
                throw ISOFilesystemFailure(.malformed, "SUSP entry length is invalid or truncated.")
            }
            guard version == 1 else { throw ISOFilesystemFailure(.unsupported, "Unsupported SUSP entry version (\(version)).") }
            if entries.nmContinues && signature != "NM" && signature != "CE" {
                throw ISOFilesystemFailure(.malformed, "Rock Ridge NM continuation is interrupted by another SUSP entry.")
            }
            if entries.slContinues && signature != "SL" && signature != "CE" {
                throw ISOFilesystemFailure(.malformed, "Rock Ridge SL continuation is interrupted by another SUSP entry.")
            }
            if entries.aaipListContinues && signature != "AL" && signature != "CE" {
                throw ISOFilesystemFailure(.malformed, "AAIP AL continuation is interrupted by another SUSP entry.")
            }
            let entry = Array(bytes[cursor..<(cursor + length)])
            switch signature {
            case "SP":
                guard allowSP, length == 7, entry[4] == 0xbe, entry[5] == 0xef else {
                    throw ISOFilesystemFailure(.malformed, "Unexpected or malformed SUSP SP entry.")
                }
            case "ER":
                guard length >= 8 else { throw ISOFilesystemFailure(.malformed, "SUSP ER entry is too short.") }
                let idLength = Int(entry[4]), descriptionLength = Int(entry[5]), sourceLength = Int(entry[6])
                let (total, overflow) = 8.addingReportingOverflow(idLength + descriptionLength + sourceLength)
                guard !overflow, total == length else { throw ISOFilesystemFailure(.malformed, "SUSP ER string lengths are inconsistent.") }
                guard entry[7] == 1 else { throw ISOFilesystemFailure(.unsupported, "Unsupported SUSP extension revision.") }
                let id = String(bytes: entry[8..<(8 + idLength)], encoding: .ascii)
                guard let id, !id.isEmpty else { throw ISOFilesystemFailure(.malformed, "SUSP ER extension identifier is invalid.") }
                entries.attributes.extensionIdentifiers.insert(id)
                entries.extensionIdentifiersOrdered.append(id)
            case "ES":
                guard length == 5 else {
                    throw ISOFilesystemFailure(.malformed, "SUSP ES entry has an invalid length.")
                }
                let extensionCount: Int
                switch aaipContext {
                case .disabled:
                    throw ISOFilesystemFailure(.unsupported, "SUSP ES appears without a supported extension context.")
                case .susp110Compatibility(let count), .announced(_, let count):
                    extensionCount = count
                case .rootIdentification:
                    guard entries.extensionIdentifiersOrdered.count <= Int(UInt8.max) + 1 else {
                        throw ISOFilesystemFailure(.unsupported, "SUSP extension sequence count exceeds the supported range.")
                    }
                    extensionCount = entries.extensionIdentifiersOrdered.count
                }
                // SUSP assigns ES numbers in ER order starting at zero.
                guard Int(entry[4]) < extensionCount else {
                    throw ISOFilesystemFailure(.malformed, "SUSP ES refers to an extension sequence that was not announced.")
                }
                entries.extensionSequenceNumber = entry[4]
                entries.sawExtensionSequenceEntry = true
            case "AL":
                guard length >= 6 else { throw ISOFilesystemFailure(.malformed, "AAIP AL entry has no component-area byte.") }
                guard !entries.aaipListFinished else {
                    throw ISOFilesystemFailure(.malformed, "AAIP AL data appears after its list was terminated.")
                }
                let allowed: Bool
                switch aaipContext {
                case .disabled:
                    allowed = false
                case .susp110Compatibility(_):
                    allowed = entries.extensionSequenceNumber == nil
                    if allowed { entries.aaipSawUnannouncedRootEntry = true }
                case .announced(let sequenceNumber, _):
                    allowed = entries.extensionSequenceNumber == sequenceNumber
                case .rootIdentification:
                    if let aaipIndex = entries.extensionIdentifiersOrdered.firstIndex(of: "AAIP_0200"),
                       let sequenceNumber = UInt8(exactly: aaipIndex) {
                        allowed = entries.extensionSequenceNumber == sequenceNumber
                    } else {
                        // Legacy SUSP 1.10 images omit ER and ES for AAIP.
                        allowed = entries.extensionSequenceNumber == nil
                        if allowed { entries.aaipSawUnannouncedRootEntry = true }
                    }
                }
                guard allowed else {
                    throw ISOFilesystemFailure(.unsupported, "AAIP AL entry is not selected by a supported AAIP extension sequence.")
                }
                let flags = entry[4]
                guard flags & 0xfe == 0 else {
                    throw ISOFilesystemFailure(.unsupported, "AAIP AL entry uses unsupported flags.")
                }
                entries.aaipListStarted = true
                let (newPayloadCount, payloadOverflow) = entries.aaipPayload.count.addingReportingOverflow(length - 5)
                guard !payloadOverflow, UInt64(newPayloadCount) <= limits.maximumMetadataBytes else {
                    throw ISOFilesystemFailure(.unsupported, "AAIP logical payload exceeds the metadata byte limit.")
                }
                entries.aaipPayload.append(contentsOf: entry[5..<length])
                entries.aaipListContinues = flags & 0x01 != 0
                if !entries.aaipListContinues {
                    try validateAAIPPayload(entries.aaipPayload, limits: limits, cancellation: cancellation)
                    entries.aaipListFinished = true
                    entries.attributes.hasUnpreservedAAIPMetadata = true
                }
            case "RR":
                guard length == 5, entries.attributes.rockRidgeFlags == nil else {
                    throw ISOFilesystemFailure(.malformed, "Rock Ridge RR marker has an invalid length or is duplicated.")
                }
                entries.attributes.rockRidgeFlags = entry[4]
            case "PN":
                guard length == 20, both32(entry, 4) != nil, both32(entry, 12) != nil else {
                    throw ISOFilesystemFailure(.malformed, "Rock Ridge PN entry has invalid length or both-endian device numbers.")
                }
                entries.attributes.hasDeviceNumber = true
            case "TF":
                guard length >= 5 else { throw ISOFilesystemFailure(.malformed, "Rock Ridge TF entry is too short.") }
                let flags = entry[4]
                var timestampCount = 0
                for bit in 0..<7 where flags & UInt8(1 << bit) != 0 { timestampCount += 1 }
                let timestampLength = flags & 0x80 == 0 ? 7 : 17
                guard 5 + timestampCount * timestampLength == length else {
                    throw ISOFilesystemFailure(.malformed, "Rock Ridge TF timestamp flags do not match the entry length.")
                }
            case "PD":
                guard length >= 4, entry[4...].allSatisfy({ $0 == 0 }) else {
                    throw ISOFilesystemFailure(.malformed, "SUSP PD padding entry contains invalid data.")
                }
            case "CE":
                guard length == 28,
                      let block = both32(entry, 4), let offset = both32(entry, 12), let areaLength = both32(entry, 20) else {
                    throw ISOFilesystemFailure(.malformed, "SUSP CE entry has invalid length or both-endian fields.")
                }
                let continuation = try readContinuation(
                    block: block, offset: offset, length: areaLength, depth: depth + 1,
                    reader: reader, volume: volume, totalByteCount: totalByteCount, limits: limits,
                    metadataBytes: &metadataBytes, cancellation: cancellation, state: &state
                )
                try parseEntries(continuation, depth: depth + 1, reader: reader, volume: volume,
                                 totalByteCount: totalByteCount, limits: limits, metadataBytes: &metadataBytes,
                                 cancellation: cancellation, state: &state, entries: &entries,
                                 aaipContext: aaipContext)
            case "ST":
                guard length == 4 else { throw ISOFilesystemFailure(.malformed, "SUSP ST entry must be four bytes.") }
                cursor += length
                return
            case "NM":
                guard length >= 5 else { throw ISOFilesystemFailure(.malformed, "Rock Ridge NM entry is too short.") }
                guard !entries.nmStarted || entries.nmContinues else {
                    throw ISOFilesystemFailure(.malformed, "Duplicate Rock Ridge NM entry without a continuation flag.")
                }
                let flags = entry[4]
                guard flags & 0xf8 == 0 else { throw ISOFilesystemFailure(.unsupported, "Unsupported Rock Ridge NM flags.") }
                guard !(flags & 0x02 != 0 && flags & 0x04 != 0),
                      (flags & 0x06 == 0 || length == 5),
                      !(flags & 0x06 != 0 && flags & 0x01 != 0) else {
                    throw ISOFilesystemFailure(.malformed, "Rock Ridge NM special-name flags are inconsistent.")
                }
                if !entries.nmStarted {
                    if flags & 0x02 != 0 { entries.nmBuffer = Array(".".utf8) }
                    else if flags & 0x04 != 0 { entries.nmBuffer = Array("..".utf8) }
                    else { entries.nmBuffer = Array(entry[5..<length]) }
                    entries.nmStarted = true
                } else {
                    entries.nmBuffer.append(contentsOf: entry[5..<length])
                }
                entries.nmContinues = flags & 0x01 != 0
            case "PX":
                guard length == 36 || length == 44,
                      let mode = both32(entry, 4), let linkCount = both32(entry, 12),
                      let userID = both32(entry, 20), let groupID = both32(entry, 28),
                      (length == 36 || both32(entry, 36) != nil) else {
                    throw ISOFilesystemFailure(.malformed, "Rock Ridge PX entry has invalid length or both-endian fields.")
                }
                if let prior = entries.attributes.posixMode, prior != mode {
                    throw ISOFilesystemFailure(.malformed, "Conflicting Rock Ridge PX entries.")
                }
                let metadata = ISO9660POSIXMetadata(
                    mode: mode, linkCount: linkCount, userID: userID, groupID: groupID,
                    serialNumber: length == 44 ? both32(entry, 36) : nil
                )
                if let prior = entries.attributes.posixMetadata, prior != metadata {
                    throw ISOFilesystemFailure(.malformed, "Conflicting Rock Ridge PX metadata.")
                }
                entries.attributes.posixMode = mode
                entries.attributes.posixMetadata = metadata
            case "SL":
                guard length >= 5 else { throw ISOFilesystemFailure(.malformed, "Rock Ridge SL entry is too short.") }
                guard !entries.slStarted || entries.slContinues else {
                    throw ISOFilesystemFailure(.malformed, "Duplicate Rock Ridge SL entry without a continuation flag.")
                }
                entries.slStarted = true
                let flags = entry[4]
                guard flags & 0xfe == 0 else { throw ISOFilesystemFailure(.unsupported, "Unsupported Rock Ridge SL flags.") }
                var part = 5
                while part < length {
                    guard part + 2 <= length else { throw ISOFilesystemFailure(.malformed, "Truncated Rock Ridge SL component.") }
                    let componentFlags = entry[part]
                    let componentLength = Int(entry[part + 1])
                    part += 2
                    guard part + componentLength <= length else { throw ISOFilesystemFailure(.malformed, "Rock Ridge SL component length exceeds its entry.") }
                    let bytes = Array(entry[part..<(part + componentLength)])
                    part += componentLength
                    let componentKind = componentFlags & 0xfe
                    switch componentKind {
                    case 0x08:
                        guard componentLength == 0, !entries.slAbsolute, entries.slComponents.isEmpty,
                              entries.slPendingComponentBytes.isEmpty, componentFlags & 1 == 0 else {
                            throw ISOFilesystemFailure(.malformed, "Rock Ridge SL root component must begin an absolute target.")
                        }
                        entries.slAbsolute = true
                    case 0x02:
                        guard componentLength == 0, entries.slPendingComponentBytes.isEmpty, componentFlags & 1 == 0 else { throw ISOFilesystemFailure(.malformed, "Invalid Rock Ridge SL current component.") }
                        entries.slComponents.append(".")
                    case 0x04:
                        guard componentLength == 0, entries.slPendingComponentBytes.isEmpty, componentFlags & 1 == 0 else { throw ISOFilesystemFailure(.malformed, "Invalid Rock Ridge SL parent component.") }
                        entries.slComponents.append("..")
                    case 0:
                        guard componentLength > 0 else {
                            throw ISOFilesystemFailure(.malformed, "Rock Ridge SL ordinary component is empty.")
                        }
                        entries.slPendingComponentBytes.append(contentsOf: bytes)
                        if componentFlags & 0x01 == 0 {
                            guard let text = String(bytes: entries.slPendingComponentBytes, encoding: .utf8),
                                  !text.isEmpty, text != ".", text != "..",
                                  !text.unicodeScalars.contains(where: {
                                      $0.value == 0 || $0.value < 0x20 || $0.value == 0x7f
                                          || $0.value == 0x2f || $0.value == 0x5c || $0.value == 0x3a
                                  }) else {
                                throw ISOFilesystemFailure(.malformed, "Rock Ridge SL component is invalid UTF-8 or unsafe.")
                            }
                            entries.slComponents.append(text)
                            entries.slPendingComponentBytes.removeAll(keepingCapacity: true)
                        }
                    default:
                        throw ISOFilesystemFailure(.unsupported, "Unsupported Rock Ridge SL component flags.")
                    }
                }
                entries.slContinues = flags & 0x01 != 0
            case "CL", "PL":
                guard length == 12, let lba = both32(entry, 4) else {
                    throw ISOFilesystemFailure(.malformed, "Rock Ridge \(signature) entry has invalid both-endian data.")
                }
                if signature == "CL" {
                    guard entries.attributes.childLinkLBA == nil else { throw ISOFilesystemFailure(.malformed, "Duplicate Rock Ridge CL entry.") }
                    entries.attributes.childLinkLBA = lba
                } else {
                    guard entries.attributes.parentLinkLBA == nil else { throw ISOFilesystemFailure(.malformed, "Duplicate Rock Ridge PL entry.") }
                    entries.attributes.parentLinkLBA = lba
                }
            case "RE":
                guard length == 4, !entries.attributes.isRelocated else { throw ISOFilesystemFailure(.malformed, "Invalid or duplicate Rock Ridge RE entry.") }
                entries.attributes.isRelocated = true
            default:
                throw ISOFilesystemFailure(.unsupported, "Unsupported SUSP entry \(signature).")
            }
            cursor += length
        }
    }

    private static func finish(_ state: EntryState) throws -> ISO9660RockRidgeAttributes {
        let nmBuffer = state.nmBuffer, nmStarted = state.nmStarted, nmContinues = state.nmContinues
        let slComponents = state.slComponents, slPendingComponentBytes = state.slPendingComponentBytes
        let slContinues = state.slContinues, slAbsolute = state.slAbsolute
        var result = state.attributes
        if nmContinues { throw ISOFilesystemFailure(.incomplete, "Rock Ridge NM name continuation is incomplete.") }
        if state.aaipSawUnannouncedRootEntry,
           (state.attributes.extensionIdentifiers.contains("AAIP_0200") || state.sawExtensionSequenceEntry) {
            throw ISOFilesystemFailure(.malformed, "Announced AAIP metadata is missing its matching SUSP ES sequence selection.")
        }
        if state.aaipListContinues {
            throw ISOFilesystemFailure(.incomplete, "AAIP AL metadata continuation is incomplete.")
        }
        if nmStarted {
            guard let name = String(bytes: nmBuffer, encoding: .utf8) else {
                throw ISOFilesystemFailure(.malformed, "Rock Ridge NM name is invalid UTF-8.")
            }
            if name != "." && name != ".." {
                _ = try ISO9660PathComponent(identifier: name, normalizeVersionSuffix: false)
            }
            result.alternateName = name
        }
        if slContinues || !slPendingComponentBytes.isEmpty {
            throw ISOFilesystemFailure(.incomplete, "Rock Ridge SL target continuation is incomplete.")
        }
        if state.slStarted && slComponents.isEmpty && !slAbsolute {
            throw ISOFilesystemFailure(.malformed, "Rock Ridge SL target has no components.")
        }
        if !slComponents.isEmpty || slAbsolute {
            result.symbolicLinkTarget = (slAbsolute ? "/" : "") + slComponents.joined(separator: "/")
        }
        if state.aaipListStarted && !state.aaipListFinished {
            throw ISOFilesystemFailure(.incomplete, "AAIP AL metadata list has no terminating entry.")
        }
        return result
    }

    private static func validateAAIPPayload(_ payload: [UInt8], limits: ISOFilesystemLimits,
                                            cancellation: InspectionCancellationToken) throws {
        var cursor = 0
        var componentCount = 0
        var componentRecordCount = 0
        var componentContinues = false
        while cursor < payload.count {
            if cancellation.isCancelled {
                throw ISOFilesystemFailure(.cancelled, "AAIP payload validation was cancelled.")
            }
            guard cursor + 2 <= payload.count else {
                throw ISOFilesystemFailure(.incomplete, "AAIP logical payload ends inside a component header.")
            }
            componentRecordCount += 1
            guard componentRecordCount <= limits.maximumEntryCount else {
                throw ISOFilesystemFailure(.unsupported, "AAIP component record limit exceeded.")
            }
            let flags = payload[cursor]
            let componentLength = Int(payload[cursor + 1])
            cursor += 2
            guard flags & 0xfe == 0 else {
                throw ISOFilesystemFailure(.unsupported, "AAIP component uses unsupported flags.")
            }
            guard componentLength <= payload.count - cursor else {
                throw ISOFilesystemFailure(.incomplete, "AAIP logical payload ends inside a component value.")
            }
            let isName = componentCount % 2 == 0
            if isName && payload[cursor..<(cursor + componentLength)].contains(0) {
                throw ISOFilesystemFailure(.malformed, "AAIP attribute names cannot contain NUL bytes.")
            }
            cursor += componentLength
            componentContinues = flags & 0x01 != 0
            if !componentContinues { componentCount += 1 }
        }
        guard !componentContinues else {
            throw ISOFilesystemFailure(.incomplete, "AAIP logical payload ends during a continued component.")
        }
        guard componentCount > 0, componentCount % 2 == 0 else {
            throw ISOFilesystemFailure(.malformed, "AAIP AL list must contain complete name/value pairs.")
        }
    }

    private static func readContinuation(
        block: UInt32, offset: UInt32, length: UInt32, depth: Int,
        reader: ByteChunkReading, volume: ISO9660PrimaryVolumeDescriptor,
        totalByteCount: UInt64, limits: ISOFilesystemLimits, metadataBytes: inout UInt64,
        cancellation: InspectionCancellationToken, state: inout ContinuationState
    ) throws -> [UInt8] {
        guard depth <= limits.maximumSUSPContinuationDepth else {
            throw ISOFilesystemFailure(.unsupported, "SUSP continuation depth limit exceeded.")
        }
        guard offset < 2048, length > 0 else { throw ISOFilesystemFailure(.malformed, "SUSP CE offset or area length is invalid.") }
        let (base, baseOverflow) = UInt64(block).multipliedReportingOverflow(by: 2048)
        let (start, startOverflow) = base.addingReportingOverflow(UInt64(offset))
        let (end, endOverflow) = start.addingReportingOverflow(UInt64(length))
        let volumeBytes = UInt64(volume.volumeSpaceSizeInBlocks).multipliedReportingOverflow(by: 2048)
        guard !baseOverflow, !startOverflow, !endOverflow, !volumeBytes.overflow,
              end <= volumeBytes.partialValue else {
            throw ISOFilesystemFailure(.malformed, "SUSP CE continuation range exceeds volume bounds or overflows.")
        }
        let sourceLimit = min(totalByteCount, reader.expectedByteCount ?? totalByteCount)
        guard end <= sourceLimit else { throw ISOFilesystemFailure(.incomplete, "SUSP CE continuation range exceeds available source data.") }
        let key = "\(start):\(length)"
        guard state.visited.count < limits.maximumEntryCount else {
            throw ISOFilesystemFailure(.unsupported, "SUSP continuation reference limit exceeded.")
        }
        guard state.visited.insert(key).inserted else { throw ISOFilesystemFailure(.malformed, "SUSP CE continuation cycle detected.") }
        let (newBudget, budgetOverflow) = metadataBytes.addingReportingOverflow(UInt64(length))
        guard !budgetOverflow, newBudget <= limits.maximumMetadataBytes else {
            throw ISOFilesystemFailure(.unsupported, "SUSP continuation metadata byte limit exceeded.")
        }
        metadataBytes = newBudget
        let readLimit = min(max(0, limits.maximumReadBytes), 64 * 1024)
        guard readLimit > 0 else { throw ISOFilesystemFailure(.unsupported, "Configured read limit cannot read SUSP continuation data.") }
        var result: [UInt8] = []
        result.reserveCapacity(Int(length))
        var cursor: UInt64 = 0
        while cursor < UInt64(length) {
            if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "SUSP continuation read was cancelled.") }
            let count = Int(min(UInt64(readLimit), UInt64(length) - cursor))
            let (readOffset, overflow) = start.addingReportingOverflow(cursor)
            guard !overflow else { throw ISOFilesystemFailure(.malformed, "SUSP continuation read offset overflowed.") }
            guard let data = try reader.readSlice(at: readOffset, length: count), data.count == count else {
                throw ISOFilesystemFailure(.incomplete, "SUSP continuation data was truncated.")
            }
            if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "SUSP continuation read was cancelled.") }
            result.append(contentsOf: data)
            cursor += UInt64(count)
        }
        return result
    }

    private static func both32(_ bytes: [UInt8], _ offset: Int) -> UInt32? {
        guard offset + 8 <= bytes.count else { return nil }
        let little = UInt32(bytes[offset]) | UInt32(bytes[offset + 1]) << 8
            | UInt32(bytes[offset + 2]) << 16 | UInt32(bytes[offset + 3]) << 24
        let big = UInt32(bytes[offset + 4]) << 24 | UInt32(bytes[offset + 5]) << 16
            | UInt32(bytes[offset + 6]) << 8 | UInt32(bytes[offset + 7])
        return little == big ? little : nil
    }
}
