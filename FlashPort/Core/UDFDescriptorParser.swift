import Foundation

/// Reads UDF volume metadata from bounded random-access slices of a borrowed reader.
struct UDFDescriptorParser {
    private static let blockSize: UInt32 = 2048
    private static let revision: UInt16 = 0x0102
    private static let maximumExtentLength: UInt32 = 0x3fff_f800
    private static let ostaCharacterSet = Array("OSTA Compressed Unicode".utf8)
    private static let ostaDomain = Array("*OSTA UDF Compliant".utf8)

    private let reader: ByteChunkReading
    private let totalByteCount: UInt64?
    private let limits: ISOFilesystemLimits

    init(reader: ByteChunkReading, totalByteCount: UInt64? = nil, limits: ISOFilesystemLimits = .default) {
        self.reader = reader
        self.totalByteCount = totalByteCount
        self.limits = limits
    }

    func parse(cancellation: InspectionCancellationToken) -> ISOFilesystemReadResult<UDFVolumeDiscovery> {
        do {
            try Self.checkCancellation(cancellation)
            guard let byteCount = totalByteCount ?? reader.expectedByteCount else {
                throw ISOFilesystemFailure(.incomplete, "UDF anchor discovery requires an image length.")
            }
            let sectorSize = UInt64(Self.blockSize)
            guard byteCount % sectorSize == 0, byteCount / sectorSize > 256 else {
                throw ISOFilesystemFailure(.incomplete, "The image does not contain a complete UDF sector layout.")
            }
            let sectorCount = byteCount / sectorSize
            guard let lastSector = UInt32(exactly: sectorCount - 1) else {
                throw ISOFilesystemFailure(.unsupported, "The UDF volume exceeds 32-bit sector addressing.")
            }
            guard limits.maximumReadBytes > 0, limits.maximumExtentCount > 0 else {
                throw ISOFilesystemFailure(.unsupported, "The configured UDF read or extent limit is zero.")
            }
            var reads = MetadataReads(reader: reader, byteCount: byteCount, limits: limits,
                                      cancellation: cancellation)
            let result = try discover(lastSector: lastSector, reads: &reads)
            try Self.checkCancellation(cancellation)
            return .success(result)
        } catch Stop.metadataBudget {
            return .failure(.unsupported, "The aggregate UDF metadata byte limit was exceeded.")
        } catch let failure as ISOFilesystemFailure {
            return .failure(failure.status, failure.message)
        } catch {
            return .failure(.ioFailure, error.localizedDescription)
        }
    }

    private struct Candidate {
        let metadata: UDFVolumeMetadata
        let anchor: UInt32
        let sequence: UInt32
        let reserve: Bool
        let extents: [Range<UInt64>]
        let descriptorBodies: [Kind: [UInt8]]
    }

    private func discover(lastSector: UInt32, reads: inout MetadataReads) throws -> UDFVolumeDiscovery {
        var visitedAnchors = Set<UInt32>()
        var selected: Candidate?
        var failures: [ISOFilesystemFailure] = []
        var diagnostics: [String] = []

        for anchor in [256, lastSector - 256, lastSector] where visitedAnchors.insert(anchor).inserted {
            let descriptor: Descriptor
            do {
                guard let value = try readDescriptor(sector: UInt64(anchor), end: UInt64(anchor) + 1,
                                                     location: UInt64(anchor), reads: &reads) else {
                    diagnostics.append("Anchor sector \(anchor) is unrecorded.")
                    continue
                }
                guard value.kind == .anchor else { throw malformed("Expected an anchor descriptor.") }
                descriptor = value
            } catch let failure as ISOFilesystemFailure where failure.status != .cancelled {
                failures.append(failure)
                diagnostics.append("Anchor sector \(anchor): \(failure.message)")
                continue
            }

            var mainExtents: [Range<UInt64>] = []
            for reserve in [false, true] {
                let label = reserve ? "reserve" : "main"
                let candidate: Candidate
                do {
                    let offset = reserve ? 24 : 16
                    guard let extent = try volumeExtent(descriptor.bytes, at: offset, reads: reads) else {
                        throw malformed("The \(label) volume descriptor sequence extent is missing.")
                    }
                    guard extent.upperBound - extent.lowerBound >= 16 else {
                        throw malformed("The \(label) volume descriptor sequence extent is shorter than 16 sectors.")
                    }
                    let sequence = try readVolumeSequence(extent, reads: &reads)
                    let metadata = try readVolumeMetadata(sequence, reads: &reads)
                    candidate = Candidate(metadata: metadata, anchor: anchor, sequence: descriptor.bytes.u32(offset + 4),
                                          reserve: reserve, extents: sequence.extents,
                                          descriptorBodies: sequence.prevailing.mapValues {
                                              Array($0.bytes.storage.dropFirst(20))
                                          })
                } catch let failure as ISOFilesystemFailure where failure.status != .cancelled {
                    failures.append(failure)
                    diagnostics.append("Anchor sector \(anchor), \(label) sequence: \(failure.message)")
                    continue
                }

                if reserve {
                    guard !candidate.extents.contains(where: { extent in
                        mainExtents.contains(where: { $0.overlaps(extent) })
                    }) else {
                        throw malformed("Main and reserve UDF descriptor sequence extents overlap at anchor sector \(anchor).")
                    }
                } else {
                    mainExtents = candidate.extents
                }
                if let selected,
                   selected.metadata != candidate.metadata ||
                   selected.descriptorBodies != candidate.descriptorBodies {
                    throw malformed("Conflicting UDF volume metadata at anchor sectors \(selected.anchor) and \(anchor) (\(label) sequence).")
                }
                if selected == nil || (selected?.reserve == true && !reserve) {
                    selected = candidate
                }
            }
        }

        guard let selected else {
            let status = [ISOFilesystemReadStatus.unsupported, .ioFailure, .incomplete, .malformed]
                .first { status in failures.contains { $0.status == status } } ?? .malformed
            let message = diagnostics.isEmpty ? "No UDF anchor was found." : diagnostics.joined(separator: " ")
            throw ISOFilesystemFailure(status, message)
        }
        if selected.reserve {
            diagnostics.append("Recovered UDF metadata from the reserve sequence at anchor sector \(selected.anchor).")
        }
        return UDFVolumeDiscovery(metadata: selected.metadata, anchorSector: selected.anchor,
                                  descriptorSequenceSector: selected.sequence, usedReserveSequence: selected.reserve,
                                  diagnostics: diagnostics)
    }

    // ECMA-167 3/8.4: descriptors begin at sector boundaries, including after
    // a variable-length descriptor that occupies more than one sector.
    private struct VolumeSequence {
        var extents: [Range<UInt64>] = []
        var prevailing: [Kind: Descriptor] = [:]
    }

    private func readVolumeSequence(_ initialExtent: Range<UInt64>,
                                    reads: inout MetadataReads) throws -> VolumeSequence {
        var result = VolumeSequence()
        var bySequenceNumber: [UInt32: Descriptor] = [:]
        var next: Range<UInt64>? = initialExtent
        while let extent = next {
            try enter(extent, in: &result.extents)
            next = nil
            var sector = extent.lowerBound
            while sector < extent.upperBound {
                guard let descriptor = try readDescriptor(sector: sector, end: extent.upperBound,
                                                          location: sector, reads: &reads) else {
                    break
                }
                if descriptor.kind == .terminator { break }
                let bytes = descriptor.bytes
                let number: UInt32
                switch descriptor.kind {
                case .primary, .partition, .logical, .unallocated, .implementation, .pointer:
                    number = bytes.u32(16)
                default:
                    throw malformed("Unexpected descriptor in a UDF volume descriptor sequence.")
                }
                if let previous = bySequenceNumber[number] {
                    guard previous.kind == descriptor.kind, previous.bytes.body == bytes.body else {
                        throw malformed("Conflicting UDF descriptors share sequence number \(number).")
                    }
                } else {
                    bySequenceNumber[number] = descriptor
                }
                if descriptor.kind == .pointer {
                    guard let continuation = try volumeExtent(bytes, at: 20, reads: reads) else {
                        throw malformed("A UDF Volume Descriptor Pointer has an empty continuation extent.")
                    }
                    next = continuation
                    break
                }
                try selectPrevailing(descriptor, in: &result.prevailing)
                sector += descriptor.blockCount
            }
            guard sector < extent.upperBound else {
                throw malformed("The UDF volume descriptor sequence has no terminator.")
            }
        }
        return result
    }

    private func selectPrevailing(_ descriptor: Descriptor, in prevailing: inout [Kind: Descriptor]) throws {
        let kind = descriptor.kind
        guard kind != .implementation else { return }
        if let previous = prevailing[kind] {
            let a = previous.bytes
            let b = descriptor.bytes
            // ECMA-167 groups prevailing descriptors by identity before sequence number.
            switch kind {
            case .primary:
                guard a[24..<56] == b[24..<56], a[72..<200] == b[72..<200] else {
                    throw unsupported("Multiple primary volume identities are outside the supported UDF layout.")
                }
            case .logical:
                guard a[20..<212] == b[20..<212] else {
                    throw unsupported("Multiple logical volumes are outside the supported UDF layout.")
                }
            case .partition:
                guard a.u16(22) == b.u16(22) else {
                    throw unsupported("Multiple physical partitions are outside the supported UDF layout.")
                }
            case .unallocated:
                guard a[20..<a.storage.count] == b[20..<b.storage.count] else {
                    throw malformed("Conflicting UDF unallocated space descriptors.")
                }
            default: break
            }
            guard b.u32(16) > a.u32(16) else { return }
        }
        prevailing[kind] = descriptor
    }

    private func readVolumeMetadata(_ sequence: VolumeSequence,
                                    reads: inout MetadataReads) throws -> UDFVolumeMetadata {
        guard let primary = sequence.prevailing[.primary]?.bytes,
              let logical = sequence.prevailing[.logical]?.bytes,
              let physical = sequence.prevailing[.partition]?.bytes else {
            throw malformed("The UDF sequence is missing a primary, logical, or partition descriptor.")
        }
        let revision = try domainRevision(logical, at: 216)
        guard revision == Self.revision else {
            throw unsupported("Unsupported UDF domain revision \(String(revision, radix: 16)).")
        }
        let blockSize = logical.u32(212)
        guard blockSize == Self.blockSize else {
            throw unsupported("Only 2048-byte UDF logical blocks are supported.")
        }
        guard primary.u16(56) == 1, primary.u16(58) == 1 else {
            throw unsupported("Only a single-volume UDF volume set is supported.")
        }
        try requireCS0(primary, at: 200)
        try requireCS0(logical, at: 20)
        let volumeID = try dString(primary[24..<56])
        let volumeSetID = try dString(primary[72..<200])
        let logicalID = try dString(logical[84..<212])
        guard !logicalID.isEmpty else { throw malformed("The UDF logical volume identifier is empty.") }
        let partition = try physicalPartition(physical, map: logical, reads: reads)
        let extent = try recordedExtent(logical, at: 248, in: partition)
        guard let integrity = try volumeExtent(logical, at: 432, reads: reads) else {
            throw malformed("The UDF logical volume integrity sequence is missing.")
        }
        let integrityMetadata = try readIntegritySequence(integrity, reads: &reads)
        let fileSet = try readFileSet(extent, partition: partition, logicalID: logical[84..<212], reads: &reads)
        return UDFVolumeMetadata(volumeIdentifier: volumeID, volumeSetIdentifier: volumeSetID,
                                 logicalVolumeIdentifier: logicalID, logicalBlockSize: blockSize,
                                 revision: revision, minimumReadRevision: integrityMetadata.minimumReadRevision,
                                 isIntegrityClosed: integrityMetadata.isClosed,
                                 partition: partition, fileSet: fileSet)
    }

    private func physicalPartition(_ physical: Bytes, map: Bytes, reads: MetadataReads) throws -> UDFPhysicalPartition {
        let tableLength = map.u32(264)
        let count = map.u32(268)
        guard count > 0, UInt64(count) * 2 <= UInt64(tableLength) else {
            throw malformed("Invalid UDF partition map count or table length.")
        }
        guard count == 1 else { throw unsupported("Only one UDF partition map is supported.") }
        // The CRC-validated table is at least two bytes long.
        let mapLength = map[441]
        guard UInt32(mapLength) == tableLength else {
            throw malformed("The UDF partition map length does not match its table.")
        }
        guard map[440] == 1 else { throw unsupported("Only a UDF Type 1 physical partition map is supported.") }
        guard mapLength == 6 else { throw malformed("A UDF Type 1 partition map must be six bytes long.") }
        let volume = map.u16(442)
        let number = map.u16(444)
        guard volume == 1 else { throw unsupported("The UDF partition map references another volume.") }
        guard number == physical.u16(22) else {
            throw malformed("The UDF partition map references a missing physical partition.")
        }
        guard physical.u16(20) & 1 == 1 else {
            throw malformed("The UDF partition map references an unallocated physical partition.")
        }
        guard physical.matchesPadded(Array("+NSR02".utf8), in: 25..<48) else {
            throw unsupported("The UDF physical partition does not declare NSR02 contents.")
        }
        let accessType = physical.u32(184)
        guard (1...4).contains(accessType) else { throw unsupported("Unsupported UDF partition access type.") }
        let start = physical.u32(188)
        let blocks = physical.u32(192)
        guard blocks > 0, UInt64(start) + UInt64(blocks) <= reads.sectorCount else {
            throw malformed("The UDF physical partition exceeds the image bounds or is empty.")
        }
        return UDFPhysicalPartition(number: number, volumeSequenceNumber: volume,
                                    startSector: start, blockCount: blocks, accessType: accessType)
    }

    private func readIntegritySequence(_ initial: Range<UInt64>,
                                       reads: inout MetadataReads) throws -> (minimumReadRevision: UInt16, isClosed: Bool) {
        var visited: [Range<UInt64>] = []
        var next: Range<UInt64>? = initial
        var prevailing: Bytes?
        while let extent = next {
            try enter(extent, in: &visited)
            next = nil
            var sector = extent.lowerBound
            while sector < extent.upperBound {
                guard let descriptor = try readDescriptor(sector: sector, end: extent.upperBound,
                                                          location: sector, reads: &reads) else { break }
                if descriptor.kind == .terminator { break }
                guard descriptor.kind == .integrity else {
                    throw malformed("Unexpected UDF logical volume integrity descriptor.")
                }
                prevailing = descriptor.bytes
                next = try volumeExtent(descriptor.bytes, at: 32, reads: reads)
                if next != nil { break }
                sector += descriptor.blockCount
            }
            // Unlike the volume descriptor sequence, the integrity extent can
            // consist entirely of recorded integrity descriptors.
        }
        guard let prevailing, prevailing.u32(72) == 1, prevailing.u32(76) >= 46,
              prevailing.u32(28) <= 1 else {
            throw malformed("Invalid or missing prevailing UDF logical volume integrity information.")
        }
        // 80-byte fixed prefix, two four-byte tables for the single map,
        // then the minimum read revision at byte 40 of the implementation use.
        let minimum = prevailing.u16(128)
        guard Self.isRevision(minimum) else { throw malformed("Invalid UDF minimum read revision.") }
        guard minimum <= Self.revision else {
            throw unsupported("The integrity descriptor requires UDF revision \(String(minimum, radix: 16)).")
        }
        return (minimum, prevailing.u32(28) == 1)
    }

    private func readFileSet(_ extent: UDFRecordedExtent, partition: UDFPhysicalPartition,
                             logicalID: ArraySlice<UInt8>, reads: inout MetadataReads) throws -> UDFFileSetMetadata {
        let blockSize = UInt64(Self.blockSize)
        let start = extent.byteOffset / blockSize
        let end = start + UInt64(extent.byteLength) / blockSize
        var prevailing: Descriptor?
        var byNumber: [UInt32: Descriptor] = [:]
        for sector in start..<end {
            let location = sector - UInt64(partition.startSector)
            guard let descriptor = try readDescriptor(sector: sector, end: end, location: location,
                                                      reads: &reads) else { break }
            if descriptor.kind == .terminator { break }
            guard descriptor.kind == .fileSet else { throw malformed("Expected a UDF File Set Descriptor.") }
            let bytes = descriptor.bytes
            guard bytes.u32(40) == 0, bytes.u32(448) == 0 else {
                throw unsupported("Multiple or continued UDF file sets are outside the supported layout.")
            }
            let number = bytes.u32(44)
            if let previous = byNumber[number], previous.bytes.body != bytes.body {
                throw malformed("Conflicting UDF File Set Descriptors share descriptor number \(number).")
            }
            byNumber[number] = descriptor
            if let current = prevailing, current.bytes.u32(44) >= number { continue }
            prevailing = descriptor
        }
        guard let prevailing else { throw malformed("The UDF file set extent contains no File Set Descriptor.") }
        let bytes = prevailing.bytes
        try requireCS0(bytes, at: 48)
        try requireCS0(bytes, at: 240)
        guard bytes[112..<240] == logicalID else {
            throw malformed("The UDF File Set Descriptor identifies a different logical volume.")
        }
        guard try domainRevision(bytes, at: 416) == Self.revision else {
            throw unsupported("Unsupported UDF File Set Descriptor domain revision.")
        }
        let identifier = try dString(bytes[304..<336])
        let root = try recordedExtent(bytes, at: 400, in: partition)
        return UDFFileSetMetadata(identifier: identifier, sequenceExtent: extent,
                                  descriptorLogicalBlock: bytes.u32(12), rootDirectoryICB: root)
    }

    private func recordedExtent(_ bytes: Bytes, at offset: Int, in partition: UDFPhysicalPartition) throws -> UDFRecordedExtent {
        let length = bytes.u32(offset)
        let block = bytes.u32(offset + 4)
        let reference = bytes.u16(offset + 8)
        guard length >> 30 == 0, length > 0, length <= Self.maximumExtentLength,
              length % Self.blockSize == 0 else {
            throw malformed("The UDF metadata extent has an invalid type or length.")
        }
        guard reference == 0 else {
            throw malformed("The UDF metadata extent references an invalid partition map index.")
        }
        let blockSize = UInt64(Self.blockSize)
        let relativeOffset = UInt64(block) * blockSize
        let partitionLength = UInt64(partition.blockCount) * blockSize
        guard relativeOffset + UInt64(length) <= partitionLength else {
            throw malformed("The UDF metadata extent exceeds the physical partition bounds.")
        }
        return UDFRecordedExtent(partitionReferenceIndex: reference, logicalBlockAddress: block,
                                 byteLength: length, byteOffset: UInt64(partition.startSector) * blockSize + relativeOffset)
    }

    private func volumeExtent(_ bytes: Bytes, at offset: Int,
                              reads: MetadataReads) throws -> Range<UInt64>? {
        let length = bytes.u32(offset)
        let start = UInt64(bytes.u32(offset + 4))
        if length == 0 {
            guard start == 0 else { throw malformed("An empty UDF extent has a nonzero location.") }
            return nil
        }
        let sectorSize = Self.blockSize
        guard length <= Self.maximumExtentLength, length % sectorSize == 0 else {
            throw malformed("Invalid UDF volume extent length or alignment.")
        }
        let end = start + UInt64(length / sectorSize)
        guard end <= reads.sectorCount else {
            throw ISOFilesystemFailure(.incomplete, "A UDF volume extent extends past the image.")
        }
        return start..<end
    }

    private func enter(_ extent: Range<UInt64>, in visited: inout [Range<UInt64>]) throws {
        guard visited.count < limits.maximumExtentCount else {
            throw unsupported("The UDF descriptor sequence extent limit was exceeded.")
        }
        guard !visited.contains(where: { $0.overlaps(extent) }) else {
            throw malformed("A UDF descriptor sequence loops or overlaps itself.")
        }
        visited.append(extent)
    }

    private enum Kind: UInt16 {
        case primary = 1, anchor, pointer, implementation, partition, logical, unallocated, terminator, integrity
        case fileSet = 256
    }

    private struct Descriptor {
        let kind: Kind
        let bytes: Bytes
        let blockCount: UInt64
    }

    /// ECMA-167 3/7.2 and 4/7.2. The tag is always in the first sector.
    /// Only bytes inside the descriptor's validated CRC coverage are returned.
    private func readDescriptor(sector: UInt64, end: UInt64, location: UInt64,
                                reads: inout MetadataReads) throws -> Descriptor? {
        // Callers bound sector and end by the image's 32-bit sector address space.
        let offset = sector * UInt64(Self.blockSize)
        guard sector < end else { throw malformed("Invalid UDF descriptor sector bounds.") }
        var data = try reads.read(offset: offset, length: Int(Self.blockSize))
        if data.allSatisfy({ $0 == 0 }) { return nil }
        let prefix = Bytes(storage: data)
        try Self.validateTag(prefix, location: location, context: "sector \(sector)")
        guard let kind = Kind(rawValue: prefix.u16(0)) else {
            throw unsupported("Unsupported UDF descriptor tag identifier \(prefix.u16(0)) at sector \(sector).")
        }
        let size = try descriptorSize(kind, prefix: prefix)
        guard size - 16 == UInt64(prefix.u16(10)) else {
            throw malformed("Invalid UDF descriptor CRC coverage at sector \(sector).")
        }
        let blockSize = UInt64(Self.blockSize)
        let blocks = (size + blockSize - 1) / blockSize
        guard blocks <= end - sector, let descriptorLength = Int(exactly: size) else {
            throw malformed("The UDF descriptor at sector \(sector) exceeds its extent.")
        }
        if descriptorLength > data.count {
            let tail = try reads.read(offset: offset + UInt64(data.count), length: descriptorLength - data.count)
            data.append(contentsOf: tail)
        }
        let body = data[16..<descriptorLength]
        guard Self.crc16(body) == prefix.u16(8) else {
            throw malformed("Invalid UDF descriptor CRC at sector \(sector).")
        }
        if kind == .terminator, !body.allSatisfy({ $0 == 0 }) {
            throw malformed("Nonzero UDF terminating descriptor reserved bytes at sector \(sector).")
        }
        return Descriptor(kind: kind, bytes: Bytes(storage: Array(data.prefix(descriptorLength))), blockCount: blocks)
    }

    static func validateTag(_ prefix: Bytes, location: UInt64, context: String) throws {
        guard prefix.storage.count >= 16 else {
            throw ISOFilesystemFailure(.malformed, "Truncated UDF tag at \(context).")
        }
        var checksum: UInt8 = 0
        for index in 0..<16 where index != 4 {
            checksum &+= prefix[index]
        }
        guard checksum == prefix[4], prefix[5] == 0 else {
            throw ISOFilesystemFailure(.malformed, "Invalid UDF tag checksum or reserved byte at \(context).")
        }
        guard UInt64(prefix.u32(12)) == location else {
            throw ISOFilesystemFailure(.malformed, "Invalid UDF tag location at \(context).")
        }
        let version = prefix.u16(2)
        guard version == 2 || version == 3 else {
            throw ISOFilesystemFailure(.unsupported, "Unsupported UDF descriptor tag version \(version) at \(context).")
        }
    }

    private func descriptorSize(_ kind: Kind, prefix: Bytes) throws -> UInt64 {
        // Widen the UInt32 on-disc counts before performing any arithmetic.
        switch kind {
        case .logical:
            guard prefix.storage.count >= 440 else { throw malformed("Incomplete UDF logical volume descriptor.") }
            return 440 + UInt64(prefix.u32(264))
        case .unallocated:
            guard prefix.storage.count >= 24 else { throw malformed("Incomplete UDF unallocated space descriptor.") }
            return 24 + 8 * UInt64(prefix.u32(20))
        case .integrity:
            guard prefix.storage.count >= 80 else { throw malformed("Incomplete UDF integrity descriptor.") }
            return 80 + 8 * UInt64(prefix.u32(72)) + UInt64(prefix.u32(76))
        default:
            return 512
        }
    }

    static func crc16(_ bytes: ArraySlice<UInt8>) -> UInt16 {
        var crc: UInt16 = 0
        for byte in bytes {
            crc ^= UInt16(byte) << 8
            for _ in 0..<8 {
                let polynomial: UInt16 = (crc & 0x8000) == 0 ? 0 : 0x1021
                crc = (crc << 1) ^ polynomial
            }
        }
        return crc
    }

    private func domainRevision(_ bytes: Bytes, at offset: Int) throws -> UInt16 {
        guard bytes.matchesPadded(Self.ostaDomain, in: (offset + 1)..<(offset + 24)) else {
            throw unsupported("The UDF descriptor does not declare the OSTA UDF domain.")
        }
        let value = bytes.u16(offset + 24)
        guard Self.isRevision(value) else { throw malformed("Invalid UDF domain revision.") }
        return value
    }

    private static func isRevision(_ value: UInt16) -> Bool {
        value != 0 && [0, 4, 8, 12].allSatisfy { ((value >> $0) & 0xf) <= 9 }
    }

    private func requireCS0(_ bytes: Bytes, at offset: Int) throws {
        guard bytes[offset] == 0, bytes.matchesPadded(Self.ostaCharacterSet, in: (offset + 1)..<(offset + 64)) else {
            throw unsupported("Unsupported UDF descriptor character set.")
        }
    }

    private func dString(_ field: ArraySlice<UInt8>) throws -> String {
        guard let lengthByte = field.last else { throw malformed("Missing UDF d-string.") }
        let length = Int(lengthByte)
        guard length < field.count, field.dropFirst(length).dropLast().allSatisfy({ $0 == 0 }) else {
            throw malformed("Invalid UDF d-string length or padding.")
        }
        if length == 0 { return "" }
        return try Self.decodeCS0(field.prefix(length), field: "d-string")
    }

    static func decodeCS0(_ encoded: ArraySlice<UInt8>, field: String) throws -> String {
        let characters = encoded.dropFirst()
        var scalars = String.UnicodeScalarView()
        switch encoded.first {
        case .some(8) where !characters.isEmpty:
            for byte in characters {
                guard byte != 0 else { throw ISOFilesystemFailure(.malformed, "A UDF \(field) contains a null character.") }
                scalars.append(UnicodeScalar(byte))
            }
        case .some(16) where !characters.isEmpty && characters.count.isMultiple(of: 2):
            for index in stride(from: characters.startIndex, to: characters.endIndex, by: 2) {
                let value = UInt16(characters[index]) << 8 | UInt16(characters[index + 1])
                guard value != 0, value != 0xfeff, value != 0xfffe, value != 0xffff,
                      let scalar = UnicodeScalar(value) else {
                    throw ISOFilesystemFailure(.malformed, "A UDF \(field) contains an invalid OSTA Unicode character.")
                }
                scalars.append(scalar)
            }
        default:
            throw ISOFilesystemFailure(.malformed, "Invalid UDF \(field) compression ID or character length.")
        }
        return String(scalars)
    }

    struct Bytes {
        let storage: [UInt8]
        var body: ArraySlice<UInt8> { storage.dropFirst(16) }

        subscript(_ index: Int) -> UInt8 { storage[index] }
        subscript(_ range: Range<Int>) -> ArraySlice<UInt8> { storage[range] }

        func u16(_ index: Int) -> UInt16 {
            UInt16(storage[index]) | UInt16(storage[index + 1]) << 8
        }

        func u32(_ index: Int) -> UInt32 {
            UInt32(u16(index)) | UInt32(u16(index + 2)) << 16
        }

        func matchesPadded(_ expected: [UInt8], in range: Range<Int>) -> Bool {
            let field = storage[range]
            return field.starts(with: expected) && field.dropFirst(expected.count).allSatisfy { $0 == 0 }
        }
    }

    enum Stop: Error { case metadataBudget }

    struct MetadataReads {
        let reader: ByteChunkReading
        let byteCount: UInt64
        let limits: ISOFilesystemLimits
        let cancellation: InspectionCancellationToken
        private var metadataBytes: UInt64 = 0

        var sectorCount: UInt64 { byteCount / UInt64(UDFDescriptorParser.blockSize) }

        init(reader: ByteChunkReading, byteCount: UInt64, limits: ISOFilesystemLimits,
             cancellation: InspectionCancellationToken) {
            self.reader = reader
            self.byteCount = byteCount
            self.limits = limits
            self.cancellation = cancellation
        }

        mutating func read(offset: UInt64, length: Int, chargeMetadata: Bool = true) throws -> [UInt8] {
            try UDFDescriptorParser.checkCancellation(cancellation)
            guard let bytes = UInt64(exactly: length), offset <= byteCount, bytes <= byteCount - offset else {
                throw ISOFilesystemFailure(.incomplete, "A UDF metadata read exceeds the image bounds.")
            }
            if chargeMetadata {
                let (reserved, overflow) = metadataBytes.addingReportingOverflow(bytes)
                guard !overflow, reserved <= limits.maximumMetadataBytes else { throw Stop.metadataBudget }
                metadataBytes = reserved
            }
            let limit = min(limits.maximumReadBytes, 64 * 1024)
            var result: [UInt8] = []
            result.reserveCapacity(length)
            while result.count < length {
                try UDFDescriptorParser.checkCancellation(cancellation)
                let request = min(limit, length - result.count)
                let slice: Data?
                do {
                    slice = try reader.readSlice(at: offset + UInt64(result.count), length: request)
                } catch {
                    try UDFDescriptorParser.checkCancellation(cancellation)
                    throw ISOFilesystemFailure(.ioFailure, error.localizedDescription)
                }
                try UDFDescriptorParser.checkCancellation(cancellation)
                guard let slice, slice.count == request else {
                    throw ISOFilesystemFailure(.incomplete, "The UDF metadata read returned an incomplete slice.")
                }
                result.append(contentsOf: slice)
            }
            return result
        }
    }

    static func checkCancellation(_ cancellation: InspectionCancellationToken) throws {
        if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "UDF metadata parsing was cancelled.") }
    }

    private func malformed(_ message: String) -> ISOFilesystemFailure {
        ISOFilesystemFailure(.malformed, message)
    }

    private func unsupported(_ message: String) -> ISOFilesystemFailure {
        ISOFilesystemFailure(.unsupported, message)
    }
}
