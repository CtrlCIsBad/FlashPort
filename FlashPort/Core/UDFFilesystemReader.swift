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
    func enumerateEntries(cancellation: InspectionCancellationToken) -> ISOFilesystemReadResult<[UDFFilesystemEntry]> {
        do {
            try UDFDescriptorParser.checkCancellation(cancellation)
            guard let byteCount = totalByteCount ?? reader.expectedByteCount else {
                throw ISOFilesystemFailure(.incomplete, "UDF traversal requires an image length.")
            }
            guard volume.revision == 0x0102, volume.logicalBlockSize == 2048, limits.maximumReadBytes > 0 else {
                throw unsupported("UDF traversal requires revision 1.02, 2048-byte blocks and a positive read limit.")
            }
            guard limits.maximumDepth >= 0, limits.maximumEntryCount >= 0 else {
                throw unsupported("Invalid UDF traversal limits.")
            }
            let partitionEnd = (UInt64(volume.partition.startSector) + UInt64(volume.partition.blockCount)) * UInt64(blockSize)
            guard partitionEnd <= byteCount else {
                throw ISOFilesystemFailure(.incomplete, "The UDF partition extends beyond the image.")
            }
            var reads = MetadataReads(reader: reader, byteCount: byteCount, limits: limits, cancellation: cancellation)
            let entries = try walk(reads: &reads)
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

    private func walk(reads: inout MetadataReads) throws -> [UDFFilesystemEntry] {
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
                if entry.type == .directory {
                    guard directoryBlocks.insert(child.icb.logicalBlockAddress).inserted else {
                        throw malformed("A UDF directory cycle or repeated directory ICB was found.")
                    }
                    subdirectories.append(Directory(path: path, icb: child.icb, parent: directory.icb, entry: entry))
                }
                entries.append(UDFFilesystemEntry(path: path, type: entry.type, icb: child.icb,
                                                  logicalSize: entry.size, allocation: entry.allocation))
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
            let embedded = type == .directory ? Array(bytes[start..<Int(end)]) : []
            return FileEntry(type: type, size: size, allocation: allocation, embedded: embedded)
        }
        guard layout == 0 || layout == 1 else { throw unsupported("Unsupported UDF allocation descriptor layout.") }
        let strideLength = layout == 0 ? 8 : 16
        guard Int(adLength).isMultiple(of: strideLength) else {
            throw malformed("Misaligned UDF allocation descriptor table.")
        }
        guard Int(adLength) / strideLength <= limits.maximumExtentCount else {
            throw unsupported("The UDF extent limit was exceeded.")
        }
        var extents: [UDFRecordedExtent] = []
        var allocated: UInt64 = 0
        for offset in stride(from: start, to: Int(end), by: strideLength) {
            let length = bytes.u32(offset)
            let isFinal = offset + strideLength == Int(end)
            if length == 0, isFinal, bytes[offset..<(offset + strideLength)].allSatisfy({ $0 == 0 }) {
                break // A zero-length descriptor specifies no extent.
            }
            guard length >> 30 == 0 else {
                throw unsupported("UDF unrecorded, sparse and continuation extents are unsupported.")
            }
            guard isFinal || length.isMultiple(of: UInt32(blockSize)) else {
                throw malformed("A non-final UDF allocation extent is not block aligned.")
            }
            let reference = layout == 0 ? icb.partitionReferenceIndex : bytes.u16(offset + 8)
            let extent = try recordedExtent(length: length, block: bytes.u32(offset + 4), reference: reference)
            allocated += UInt64(extent.byteLength)
            extents.append(extent)
        }
        // At most one block of descriptors, each with a 30-bit length, fits in a File Entry.
        guard allocated == size else { throw malformed("The UDF allocation lengths disagree with the file size.") }
        return FileEntry(type: type, size: size, allocation: .recorded(extents), embedded: [])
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
