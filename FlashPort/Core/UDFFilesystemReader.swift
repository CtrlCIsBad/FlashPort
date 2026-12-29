import Foundation

/// Enumerates the UDF view using volume metadata validated by UDFDescriptorParser.
struct UDFFilesystemReader {
    private typealias Bytes = UDFDescriptorParser.Bytes
    private typealias MetadataReads = UDFDescriptorParser.MetadataReads
    private let reader: ByteChunkReading
    private let volume: UDFVolumeMetadata
    private let totalByteCount: UInt64?
    private let limits: ISOFilesystemLimits
    private let blockSize = 2048

    init(reader: ByteChunkReading, volume: UDFVolumeMetadata, totalByteCount: UInt64? = nil,
         limits: ISOFilesystemLimits = .default) {
        self.reader = reader
        self.volume = volume
        self.totalByteCount = totalByteCount
        self.limits = limits
    }

    /// A failed traversal returns no entries. The root itself is omitted.
    func enumerateEntries(
        cancellation: InspectionCancellationToken,
        validateEntry: (UDFFilesystemEntry) throws -> Void = { _ in }
    ) -> ISOFilesystemReadResult<[UDFFilesystemEntry]> {
        do {
            guard limits.maximumDepth >= 0, limits.maximumEntryCount >= 0 else {
                throw unsupported("Invalid UDF traversal limits.")
            }
            var reads = try makeReads(cancellation)
            let entries = try walk(reads: &reads, validateEntry: validateEntry)
            try UDFDescriptorParser.checkCancellation(cancellation)
            return .success(entries)
        } catch UDFDescriptorParser.Stop.metadataBudget {
            return .failure(.unsupported, "The UDF directory traversal metadata budget was exceeded.")
        } catch let failure as ISOFilesystemFailure {
            return .failure(failure.status, failure.message)
        } catch {
            return .failure(.ioFailure, error.localizedDescription)
        }
    }

    private func makeReads(_ cancellation: InspectionCancellationToken) throws -> MetadataReads {
        try UDFDescriptorParser.checkCancellation(cancellation)
        guard let byteCount = totalByteCount ?? reader.expectedByteCount else {
            throw ISOFilesystemFailure(.incomplete, "UDF reading requires an image length.")
        }
        guard volume.revision == 0x0102, volume.minimumReadRevision <= 0x0102,
              volume.logicalBlockSize == 2048, volume.partition.volumeSequenceNumber == 1,
              limits.maximumReadBytes > 0 else {
            throw unsupported("UDF reading requires revision 1.02, a single physical partition with 2048-byte blocks and a positive read limit.")
        }
        let partitionEnd = (UInt64(volume.partition.startSector) + UInt64(volume.partition.blockCount)) * UInt64(blockSize)
        guard partitionEnd <= byteCount else {
            throw ISOFilesystemFailure(.incomplete, "The UDF partition extends beyond the image.")
        }
        return MetadataReads(reader: reader, byteCount: byteCount, limits: limits, cancellation: cancellation)
    }

    /// Reads up to the configured read limit and at most 64 KiB of a regular file.
    func readFileRange(_ entry: UDFFilesystemEntry, offset: UInt64, length: Int,
                       cancellation: InspectionCancellationToken) -> ISOFilesystemReadResult<Data> {
        do {
            var reads = try makeReads(cancellation)
            guard entry.type == .regularFile else { throw unsupported("Only regular UDF files support range reads.") }
            guard length >= 0, length <= min(limits.maximumReadBytes, 64 * 1024) else {
                throw unsupported("The requested UDF range exceeds the configured read limit.")
            }
            guard offset <= entry.logicalSize, UInt64(length) <= entry.logicalSize - offset else {
                throw malformed("The requested UDF range exceeds the logical file size.")
            }
            try validatePhysicalExtent(entry.icb)
            guard entry.icb.byteLength == UInt32(blockSize) else { throw malformed("Invalid UDF file ICB length.") }
            let data = try readValidatedRange(entry, offset: offset, length: length, reads: &reads)
            try UDFDescriptorParser.checkCancellation(cancellation)
            return .success(data)
        } catch UDFDescriptorParser.Stop.metadataBudget {
            return .failure(.unsupported, "The UDF file metadata budget was exceeded.")
        } catch let failure as ISOFilesystemFailure {
            return .failure(failure.status, failure.message)
        } catch {
            return .failure(.ioFailure, error.localizedDescription)
        }
    }

    /// Re-reads and validates the originating File Entry before an extraction cursor is
    /// issued. The entry must match the complete parsed type, size and allocation layout;
    /// callers cannot use this hook to validate caller-invented physical extents.
    func validateFileForExtraction(_ entry: UDFFilesystemEntry,
                                   cancellation: InspectionCancellationToken) -> ISOFilesystemReadResult<Void> {
        do {
            var reads = try makeReads(cancellation)
            guard entry.type == .regularFile else {
                throw unsupported("Only regular UDF files can be opened for extraction.")
            }
            try validatePhysicalExtent(entry.icb)
            guard entry.icb.byteLength == UInt32(blockSize) else {
                throw malformed("Invalid UDF file ICB length.")
            }
            let source = try readFileEntry(entry.icb, reads: &reads)
            guard source.type == entry.type, source.size == entry.logicalSize,
                  source.allocation == entry.allocation else {
                throw malformed("The UDF extraction entry disagrees with its originating File Entry.")
            }
            if case let .embedded(start, count) = source.allocation {
                let minimum = entry.icb.byteOffset + 176
                let end = entry.icb.byteOffset + UInt64(entry.icb.byteLength)
                guard start >= minimum, start <= end, (start - minimum).isMultiple(of: 4),
                      UInt64(count) == entry.logicalSize, UInt64(count) <= end - start else {
                    throw malformed("Invalid UDF embedded file allocation.")
                }
            }
            try UDFDescriptorParser.checkCancellation(cancellation)
            return .success(())
        } catch UDFDescriptorParser.Stop.metadataBudget {
            return .failure(.unsupported, "The UDF file metadata budget was exceeded.")
        } catch let failure as ISOFilesystemFailure {
            return .failure(failure.status, failure.message)
        } catch {
            return .failure(.ioFailure, error.localizedDescription)
        }
    }

    private func readValidatedRange(_ entry: UDFFilesystemEntry, offset: UInt64, length: Int,
                                    reads: inout MetadataReads) throws -> Data {
        let extents: [UDFAllocationExtent]
        switch entry.allocation {
        case let .embedded(start, count):
            let minimum = entry.icb.byteOffset + 176
            let end = entry.icb.byteOffset + UInt64(entry.icb.byteLength)
            guard start >= minimum, start <= end, (start - minimum).isMultiple(of: 4),
                  UInt64(count) == entry.logicalSize, UInt64(count) <= end - start else {
                throw malformed("Invalid UDF embedded file allocation.")
            }
            // Confirm that the supplied offset and length describe the actual embedded data field.
            let file = try readFileEntry(entry.icb, reads: &reads)
            guard file.type == .regularFile, file.allocation == entry.allocation else {
                throw malformed("The supplied UDF embedded allocation disagrees with its File Entry.")
            }
            return Data(file.embedded[Int(offset)..<(Int(offset) + length)])
        case let .recorded(recorded):
            guard recorded.count <= limits.maximumExtentCount else { throw unsupported("The UDF extent limit was exceeded.") }
            extents = recorded.map(UDFAllocationExtent.recorded)
        case let .extents(ordered):
            extents = ordered
        }
        try validateAllocation(extents, size: entry.logicalSize, cancellation: reads.cancellation)
        var output = Data()
        output.reserveCapacity(length)
        var skip = offset
        var remaining = length
        for extent in extents where remaining > 0 {
            try UDFDescriptorParser.checkCancellation(reads.cancellation)
            let count = UInt64(extent.byteLength)
            if skip >= count {
                skip -= count
                continue
            }
            let take = Int(min(UInt64(remaining), count - skip))
            if case let .recorded(physical) = extent {
                let bytes = try reads.read(offset: physical.byteOffset + skip, length: take, chargeMetadata: false)
                output.append(contentsOf: bytes)
            } else {
                output.append(contentsOf: repeatElement(UInt8(0), count: take))
            }
            remaining -= take
            skip = 0
        }
        guard remaining == 0 else { throw malformed("The UDF extents do not cover the requested range.") }
        return output
    }

    private struct FileEntry {
        let type: UDFEntryType
        let size: UInt64
        let allocation: UDFFileAllocation
        let embedded: [UInt8]
    }

    private struct Directory {
        let path: [String]
        let icb: UDFRecordedExtent
        let parent: UDFRecordedExtent
        let entry: FileEntry
    }

    private func walk(
        reads: inout MetadataReads,
        validateEntry: (UDFFilesystemEntry) throws -> Void
    ) throws -> [UDFFilesystemEntry] {
        let root = volume.fileSet.rootDirectoryICB
        let checkedRoot = try recordedExtent(length: root.byteLength, block: root.logicalBlockAddress,
                                             reference: root.partitionReferenceIndex)
        guard root == checkedRoot else { throw malformed("The UDF root ICB byte offset is inconsistent.") }
        let rootEntry = try readFileEntry(root, reads: &reads)
        guard rootEntry.type == .directory else { throw malformed("The UDF root ICB is not a directory.") }
        var pending = [Directory(path: [], icb: root, parent: root, entry: rootEntry)]
        var directoryBlocks: Set<UInt32> = [root.logicalBlockAddress]
        var entries: [UDFFilesystemEntry] = []
        while let directory = pending.popLast() {
            let children = try directoryIdentifiers(directory, remainingEntries: limits.maximumEntryCount - entries.count,
                                                    reads: &reads)
            var subdirectories: [Directory] = []
            for child in children {
                let path = directory.path + [child.name]
                guard path.count <= limits.maximumDepth else { throw unsupported("The UDF depth limit was exceeded.") }
                guard path.joined(separator: "/").utf8.count <= limits.maximumPathLength else {
                    throw unsupported("The UDF path length limit was exceeded.")
                }
                let entry = try readFileEntry(child.icb, reads: &reads)
                guard (entry.type == .directory) == child.isDirectory else {
                    throw malformed("The UDF file identifier and ICB disagree on the entry type.")
                }
                let inventoryEntry = UDFFilesystemEntry(
                    path: path, type: entry.type, icb: child.icb,
                    logicalSize: entry.size, allocation: entry.allocation
                )
                try validateEntry(inventoryEntry)

                if entry.type == .directory {
                    guard directoryBlocks.insert(child.icb.logicalBlockAddress).inserted else {
                        throw malformed("A UDF directory cycle or repeated directory ICB was found.")
                    }
                    subdirectories.append(Directory(path: path, icb: child.icb, parent: directory.icb, entry: entry))
                }
                entries.append(inventoryEntry)
            }
            pending.append(contentsOf: subdirectories.reversed())
        }
        return entries
    }

    private func readFileEntry(_ icb: UDFRecordedExtent, reads: inout MetadataReads) throws -> FileEntry {
        guard icb.byteLength == UInt32(blockSize) else {
            throw unsupported("Only single-block UDF ICB extents are supported.")
        }
        let bytes = Bytes(storage: try reads.read(offset: icb.byteOffset, length: blockSize))
        try UDFDescriptorParser.validateTag(bytes, location: UInt64(icb.logicalBlockAddress), context: "file entry")
        switch bytes.u16(0) {
        case 261: break
        case 266: throw unsupported("UDF Extended File Entries are unsupported.")
        default: throw malformed("Expected a UDF File Entry descriptor.")
        }
        let eaLength = UInt64(bytes.u32(168))
        let adLength = UInt64(bytes.u32(172))
        let end = 176 + eaLength + adLength
        guard eaLength.isMultiple(of: 4), end <= UInt64(blockSize) else {
            throw malformed("Invalid UDF File Entry attribute or allocation length.")
        }
        try validateCRC(bytes, length: Int(end))
        guard bytes.u16(20) == 4 else { throw unsupported("Unsupported UDF ICB strategy.") }
        guard bytes.u32(16) == 0, bytes.u16(22) == 0, bytes.u16(24) == 1, bytes[26] == 0 else {
            throw malformed("Invalid UDF strategy type 4 ICB fields.")
        }
        let type: UDFEntryType
        switch bytes[27] {
        case 4: type = .directory
        case 5: type = .regularFile
        case 12: throw unsupported("UDF symbolic links are unsupported.")
        default: throw unsupported("Unsupported UDF special file type \(bytes[27]).")
        }
        let size = UInt64(bytes.u32(56)) | (UInt64(bytes.u32(60)) << 32)
        let start = 176 + Int(eaLength)
        let layout = bytes.u16(34) & 7
        if layout == 3 {
            guard size == adLength else { throw malformed("The UDF embedded data length disagrees with the file size.") }
            let allocation = UDFFileAllocation.embedded(byteOffset: icb.byteOffset + UInt64(start),
                                                        byteLength: bytes.u32(172))
            let embedded = Array(bytes[start..<Int(end)])
            return FileEntry(type: type, size: size, allocation: allocation, embedded: embedded)
        }
        guard layout == 0 || layout == 1 else { throw unsupported("Unsupported UDF allocation descriptor layout.") }
        let extents = try readAllocationTable(bytes[start..<Int(end)], long: layout == 1, icb: icb, reads: &reads)
        let recorded = extents.compactMap { extent -> UDFRecordedExtent? in
            if case let .recorded(physical) = extent { return physical }
            return nil
        }
        if type == .directory, recorded.count != extents.count {
            throw unsupported("UDF directories with unrecorded extents are unsupported.")
        }
        try validateAllocation(extents, size: size, cancellation: reads.cancellation)
        let allocation: UDFFileAllocation = recorded.count == extents.count ? .recorded(recorded) : .extents(extents)
        return FileEntry(type: type, size: size, allocation: allocation, embedded: [])
    }

    private func readAllocationTable(_ initial: ArraySlice<UInt8>, long: Bool, icb: UDFRecordedExtent,
                                     reads: inout MetadataReads) throws -> [UDFAllocationExtent] {
        let width = long ? 16 : 8
        var table = Bytes(storage: Array(initial))
        var seen: Set<UInt32> = [icb.logicalBlockAddress]
        var descriptorCount = 0
        var extents: [UDFAllocationExtent] = []
        while true {
            let end = table.storage.count
            guard end.isMultiple(of: width) else { throw malformed("Misaligned UDF allocation descriptor table.") }
            var continuation: UDFRecordedExtent?
            for offset in stride(from: 0, to: end, by: width) {
                try UDFDescriptorParser.checkCancellation(reads.cancellation)
                let field = table.u32(offset)
                let length = field & 0x3fff_ffff
                let block = table.u32(offset + 4)
                let reference = long ? table.u16(offset + 8) : icb.partitionReferenceIndex
                if length == 0 {
                    guard table[offset..<end].allSatisfy({ $0 == 0 }) else {
                        throw malformed("Invalid UDF zero-length allocation descriptor.")
                    }
                    break
                }
                guard descriptorCount < limits.maximumExtentCount else {
                    throw unsupported("The UDF extent limit was exceeded.")
                }
                descriptorCount += 1
                guard reference == 0 else { throw malformed("Invalid UDF allocation partition reference.") }
                switch field >> 30 {
                case 0:
                    extents.append(.recorded(try recordedExtent(length: length, block: block, reference: reference)))
                case 1:
                    extents.append(.allocatedButUnrecorded(try recordedExtent(length: length, block: block, reference: reference)))
                case 2:
                    extents.append(.unallocated(byteLength: length))
                default:
                    guard length == UInt32(blockSize), table[(offset + width)..<end].allSatisfy({ $0 == 0 }) else {
                        throw malformed("Invalid UDF continuation extent size or placement.")
                    }
                    continuation = try recordedExtent(length: length, block: block, reference: reference)
                }
                if continuation != nil { break }
            }
            guard let continuation else { return extents }
            guard !seen.contains(continuation.logicalBlockAddress) else { throw malformed("UDF allocation continuation cycle.") }
            guard seen.count - 1 < limits.maximumUDFAllocationContinuationDepth else {
                throw unsupported("The UDF allocation continuation depth limit was exceeded.")
            }
            seen.insert(continuation.logicalBlockAddress)
            table = try readContinuation(continuation, reads: &reads)
        }
    }

    private func readContinuation(_ extent: UDFRecordedExtent, reads: inout MetadataReads) throws -> Bytes {
        let bytes = Bytes(storage: try reads.read(offset: extent.byteOffset, length: Int(extent.byteLength)))
        try UDFDescriptorParser.validateTag(bytes, location: UInt64(extent.logicalBlockAddress), context: "allocation extent")
        guard bytes.u16(0) == 258 else { throw malformed("Expected a UDF Allocation Extent Descriptor.") }
        // UDF 1.02 §2.3.11 requires a zero Previous Allocation Extent Location.
        let length = UInt64(bytes.u32(20))
        guard bytes.u32(16) == 0, length > 0, length <= UInt64(extent.byteLength) - 24 else {
            throw malformed("Invalid UDF Allocation Extent Descriptor fields or length.")
        }
        // UDF 1.02 lists the AED as 24 bytes (§5.1). ECMA-167 4/12 places
        // the allocation descriptors after that header, outside its CRC.
        try validateCRC(bytes, length: 24)
        let end = 24 + Int(length)
        return Bytes(storage: Array(bytes[24..<end]))
    }

    private func validateAllocation(_ extents: [UDFAllocationExtent], size: UInt64,
                                    cancellation: InspectionCancellationToken) throws {
        guard extents.count <= limits.maximumExtentCount else { throw unsupported("The UDF extent limit was exceeded.") }
        var remaining = size
        for extent in extents {
            try UDFDescriptorParser.checkCancellation(cancellation)
            let length = extent.byteLength
            guard length > 0, length <= 0x3fff_f800 else { throw malformed("Invalid UDF allocation extent length.") }
            switch extent {
            case let .recorded(physical), let .allocatedButUnrecorded(physical):
                try validatePhysicalExtent(physical)
            case .unallocated: break
            }
            // ECMA-167 4/12.1 permits a preallocated, unrecorded tail after the file body.
            if remaining == 0, case .allocatedButUnrecorded = extent, length.isMultiple(of: UInt32(blockSize)) {
                continue
            }
            guard UInt64(length) <= remaining else { throw malformed("The UDF allocation lengths disagree with the file size.") }
            remaining -= UInt64(length)
            guard remaining == 0 || length.isMultiple(of: UInt32(blockSize)) else {
                throw malformed("A non-final UDF allocation extent is not block aligned.")
            }
        }
        guard remaining == 0 else { throw malformed("The UDF allocation lengths disagree with the file size.") }
    }

    private func validatePhysicalExtent(_ extent: UDFRecordedExtent) throws {
        let expected = try recordedExtent(length: extent.byteLength, block: extent.logicalBlockAddress,
                                          reference: extent.partitionReferenceIndex)
        guard extent == expected else { throw malformed("The supplied UDF allocation byte offset is inconsistent.") }
    }

    private struct Identifier {
        let name: String
        let isDirectory: Bool
        let icb: UDFRecordedExtent
    }

    private func directoryIdentifiers(_ directory: Directory, remainingEntries: Int,
                                      reads: inout MetadataReads) throws -> [Identifier] {
        guard directory.entry.size.isMultiple(of: 4) else {
            throw malformed("The UDF directory data length is not aligned.")
        }
        var data = directory.entry.embedded
        var segments: [(start: Int, block: UInt32)] = [(0, directory.icb.logicalBlockAddress)]
        var embeddedOffset = 0
        switch directory.entry.allocation {
        case let .recorded(extents):
            segments.removeAll()
            for extent in extents {
                guard let length = Int(exactly: extent.byteLength), length <= Int.max - data.count else {
                    throw unsupported("The UDF directory size exceeds addressable memory.")
                }
                segments.append((data.count, extent.logicalBlockAddress))
                let chunk = try reads.read(offset: extent.byteOffset, length: length)
                data.append(contentsOf: chunk)
            }
        case let .embedded(offset, _):
            embeddedOffset = Int(offset - directory.icb.byteOffset)
        case .extents:
            throw unsupported("UDF directories with unrecorded extents are unsupported.")
        }
        var cursor = 0
        var segment = 0
        var parentSeen = false
        var names: Set<String> = []
        var children: [Identifier] = []
        while cursor < data.count {
            try UDFDescriptorParser.checkCancellation(reads.cancellation)
            while segment + 1 < segments.count, segments[segment + 1].start <= cursor { segment += 1 }
            let withinExtent = cursor - segments[segment].start + embeddedOffset
            let location = UInt64(segments[segment].block) + UInt64(withinExtent / blockSize)
            let blockRemainder = min(blockSize - withinExtent % blockSize, data.count - cursor)
            if data[cursor] == 0, data[cursor..<(cursor + blockRemainder)].allSatisfy({ $0 == 0 }) {
                cursor += blockRemainder
                continue
            }
            guard data.count - cursor >= 38 else { throw malformed("Truncated UDF File Identifier Descriptor.") }
            let header = Bytes(storage: Array(data[cursor..<(cursor + 38)]))
            try UDFDescriptorParser.validateTag(header, location: location, context: "file identifier")
            guard header.u16(0) == 257, header.u16(16) == 1 else {
                throw malformed("Invalid UDF file identifier tag or file version.")
            }
            let implementationLength = Int(header.u16(36))
            let nameStart = 38 + implementationLength
            let nameEnd = nameStart + Int(header[19])
            let length = (nameEnd + 3) & ~3
            guard implementationLength == 0 || (implementationLength >= 32 && implementationLength.isMultiple(of: 4)),
                  length <= blockSize, length <= data.count - cursor else {
                throw malformed("Invalid UDF file identifier record length or alignment.")
            }
            let record = Bytes(storage: Array(data[cursor..<(cursor + length)]))
            cursor += length
            try validateCRC(record, length: length)
            guard record[nameEnd..<length].allSatisfy({ $0 == 0 }) else {
                throw malformed("Nonzero UDF file identifier padding.")
            }
            let flags = record[18]
            if flags & 0x04 != 0 { continue }
            guard flags & 0xf0 == 0 else { throw unsupported("Unsupported UDF file identifier characteristics.") }
            let icb = try recordedExtent(length: record.u32(20), block: record.u32(24), reference: record.u16(28))
            let isDirectory = flags & 0x02 != 0
            if flags & 0x08 != 0 {
                guard !parentSeen, isDirectory, nameStart == nameEnd, icb == directory.parent else {
                    throw malformed("Invalid or duplicate UDF parent directory identifier.")
                }
                parentSeen = true
                continue
            }
            let name = try UDFDescriptorParser.decodeCS0(record[nameStart..<nameEnd], field: "filename")
            _ = try ISO9660PathComponent(identifier: name, normalizeVersionSuffix: false)
            guard names.insert(name).inserted else { throw malformed("Duplicate name in a UDF directory.") }
            guard children.count < remainingEntries else { throw unsupported("The UDF entry limit was exceeded.") }
            children.append(Identifier(name: name, isDirectory: isDirectory, icb: icb))
        }
        guard parentSeen else { throw malformed("The UDF directory has no parent identifier.") }
        return children
    }

    private func recordedExtent(length: UInt32, block: UInt32, reference: UInt16) throws -> UDFRecordedExtent {
        guard length >> 30 == 0 else { throw unsupported("The UDF extent is not recorded and allocated.") }
        guard reference == 0, length > 0, length <= 0x3fff_f800 else {
            throw malformed("Invalid UDF extent length or partition reference.")
        }
        let relativeOffset = UInt64(block) * UInt64(blockSize)
        guard relativeOffset + UInt64(length) <= UInt64(volume.partition.blockCount) * UInt64(blockSize) else {
            throw malformed("The UDF extent exceeds the partition bounds.")
        }
        let byteOffset = UInt64(volume.partition.startSector) * UInt64(blockSize) + relativeOffset
        return UDFRecordedExtent(partitionReferenceIndex: reference, logicalBlockAddress: block,
                                 byteLength: length, byteOffset: byteOffset)
    }

    private func validateCRC(_ bytes: Bytes, length: Int) throws {
        guard Int(bytes.u16(10)) == length - 16 else {
            throw malformed("Invalid UDF descriptor CRC coverage.")
        }
        guard UDFDescriptorParser.crc16(bytes[16..<length]) == bytes.u16(8) else {
            throw malformed("Invalid UDF descriptor CRC.")
        }
    }

    private func malformed(_ message: String) -> ISOFilesystemFailure { ISOFilesystemFailure(.malformed, message) }
    private func unsupported(_ message: String) -> ISOFilesystemFailure { ISOFilesystemFailure(.unsupported, message) }
}
