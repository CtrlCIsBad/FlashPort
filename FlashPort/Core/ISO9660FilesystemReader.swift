import Foundation

/// Read-only ISO 9660 directory enumerator. It borrows the supplied reader and
/// accesses only bounded slices; it never closes it or performs sequential reads.
final class ISO9660FilesystemReader {
    private let reader: ByteChunkReading
    private let volume: ISO9660PrimaryVolumeDescriptor
    private let totalByteCount: UInt64
    private let limits: ISOFilesystemLimits
    private let blockSize: UInt64 = 2048
    private let sliceLimit = 64 * 1024

    private var maximumSliceRead: Int { min(max(0, limits.maximumReadBytes), sliceLimit) }

    init(reader: ByteChunkReading, volume: ISO9660PrimaryVolumeDescriptor,
         totalByteCount: UInt64, limits: ISOFilesystemLimits = .default) {
        self.reader = reader
        self.volume = volume
        self.totalByteCount = totalByteCount
        self.limits = limits
    }

    /// Entries are delivered as validated records are encountered. A failure may
    /// follow already-delivered entries; callers should use the returned status.
    func enumerateEntries(cancellation: InspectionCancellationToken,
                          onEntry: (ISO9660FilesystemEntry) -> Void) -> ISOFilesystemReadResult<Int> {
        if cancellation.isCancelled { return .failure(.cancelled, "ISO filesystem traversal was cancelled.") }
        guard volume.logicalBlockSize == 2048 else {
            return .failure(.unsupported, "Only 2048-byte ISO logical blocks are supported.")
        }
        guard volume.volumeSetSize == 1 && volume.volumeSequenceNumber == 1 else {
            return .failure(.unsupported, "Multi-volume ISO 9660 layouts are not supported.")
        }
        guard maximumSliceRead >= Int(blockSize) else {
            return .failure(.unsupported, "Configured read limit is smaller than one ISO directory sector.")
        }
        guard volume.rootDirectoryDataLength > 0 else {
            return .failure(.malformed, "ISO root directory has zero length.")
        }
        var state = WalkState()
        do {
            let root = try makeExtent(lba: volume.rootDirectoryExtentLBA,
                                      length: UInt64(volume.rootDirectoryDataLength),
                                      attributeBlocks: volume.rootDirectoryExtendedAttributeBlocks)
            state.visitedDirectories[root.byteOffset] = root.byteLength
            try walkDirectory(extents: [root], path: [], depth: 0, state: &state,
                              cancellation: cancellation, onEntry: onEntry)
            if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "ISO filesystem traversal was cancelled.") }
            return .success(state.entryCount)
        } catch let failure as ISOFilesystemFailure {
            return .failure(failure.status, failure.message)
        } catch {
            return .failure(.ioFailure, error.localizedDescription)
        }
    }

    /// Reads at most the configured cap (and never more than 64 KiB) from a
    /// regular file, joining data across its ordered extents as needed.
    func readFileRange(_ entry: ISO9660FilesystemEntry, offset: UInt64, length: Int,
                       cancellation: InspectionCancellationToken) -> ISOFilesystemReadResult<Data> {
        if cancellation.isCancelled { return .failure(.cancelled, "ISO filesystem read was cancelled.") }
        guard entry.type == .regularFile else {
            return .failure(.unsupported, "A directory cannot be read as file data.")
        }
        guard volume.logicalBlockSize == 2048, volume.volumeSetSize == 1, volume.volumeSequenceNumber == 1 else {
            return .failure(.unsupported, "File range reading requires a single-volume 2048-byte ISO 9660 layout.")
        }
        guard length >= 0, length <= maximumSliceRead else {
            return .failure(.unsupported, "Requested read exceeds the configured per-read limit.")
        }
        let validation = validateFileExtents(entry.extents, logicalSize: entry.logicalSize)
        guard validation.status == .success else {
            return .failure(validation.status, validation.message ?? "File extents are invalid.")
        }
        let (end, overflow) = offset.addingReportingOverflow(UInt64(length))
        guard !overflow, end <= entry.logicalSize else {
            return .failure(.malformed, "Requested file range exceeds the logical file size.")
        }
        if cancellation.isCancelled { return .failure(.cancelled, "ISO filesystem read was cancelled.") }
        if length == 0 { return .success(Data()) }

        var output = Data()
        output.reserveCapacity(length)
        var filePosition = offset
        var remaining = UInt64(length)
        do {
            for extent in entry.extents {
                if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "ISO filesystem read was cancelled.") }
                if filePosition >= extent.byteLength {
                    filePosition -= extent.byteLength
                    continue
                }
                let take = min(remaining, extent.byteLength - filePosition)
                let (physical, addOverflow) = extent.byteOffset.addingReportingOverflow(filePosition)
                let (physicalEnd, endOverflow) = physical.addingReportingOverflow(take)
                let available = availableSourceByteCount
                let volumeBytes = volumeByteCount
                guard !addOverflow, !endOverflow, physicalEnd <= volumeBytes else {
                    throw ISOFilesystemFailure(.malformed, "Extent range arithmetic overflowed or exceeds declared volume bounds.")
                }
                guard physicalEnd <= available else {
                    throw ISOFilesystemFailure(.incomplete, "File data range exceeds the available source bounds.")
                }
                let maybeSlice = try reader.readSlice(at: physical, length: Int(take))
                if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "ISO filesystem read was cancelled.") }
                guard let slice = maybeSlice, slice.count == Int(take) else {
                    throw ISOFilesystemFailure(.incomplete, "File data extent was truncated during range reading.")
                }
                output.append(slice)
                remaining -= take
                filePosition = 0
                if remaining == 0 { break }
            }
            guard remaining == 0 else { throw ISOFilesystemFailure(.incomplete, "File extents do not cover the requested range.") }
            return .success(output)
        } catch let failure as ISOFilesystemFailure {
            return .failure(failure.status, failure.message)
        } catch {
            return .failure(cancellation.isCancelled ? .cancelled : .ioFailure,
                            cancellation.isCancelled ? "ISO filesystem read was cancelled." : error.localizedDescription)
        }
    }

    private struct WalkState {
        var entryCount = 0
        var metadataBytes: UInt64 = 0
        var visitedDirectories: [UInt64: UInt64] = [:]
    }

    private struct ParsedRecord {
        let identifier: String?
        let specialIdentifier: UInt8?
        let type: ISO9660EntryType
        let multiExtent: Bool
        let extent: ISO9660Extent
        let volumeSequence: UInt16
        let flags: UInt8
        let fileUnitSize: UInt8
        let interleaveGap: UInt8
    }

    private struct PendingFile {
        let identifier: String
        let component: ISO9660PathComponent
        var extents: [ISO9660Extent]
        var size: UInt64
        let consistencyFlags: UInt8
        var unsupportedFlags: UInt8
    }

    private var volumeByteCount: UInt64 { UInt64(volume.volumeSpaceSizeInBlocks) * blockSize }
    private var availableSourceByteCount: UInt64 { min(totalByteCount, reader.expectedByteCount ?? totalByteCount) }

    private func walkDirectory(extents: [ISO9660Extent], path: [ISO9660PathComponent], depth: Int,
                               state: inout WalkState, cancellation: InspectionCancellationToken,
                               onEntry: (ISO9660FilesystemEntry) -> Void) throws {
        if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "ISO filesystem traversal was cancelled.") }
        guard depth <= limits.maximumDepth else { throw ISOFilesystemFailure(.unsupported, "ISO directory depth limit exceeded.") }
        guard extents.count == 1 else { throw ISOFilesystemFailure(.unsupported, "Multi-extent directories are not supported.") }
        let extent = extents[0]
        guard extent.byteLength > 0 else { throw ISOFilesystemFailure(.malformed, "ISO directory has zero length.") }
        var cursor: UInt64 = 0
        var pending: PendingFile?
        var childNames = Set<String>()
        var specialRecordCount = 0
        while cursor < extent.byteLength {
            if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "ISO filesystem traversal was cancelled.") }
            let withinBlock = cursor % blockSize
            let availableInBlock = blockSize - withinBlock
            let request = Int(min(availableInBlock, extent.byteLength - cursor))
            guard request > 0, request <= sliceLimit else { throw ISOFilesystemFailure(.malformed, "Invalid directory read range.") }
            guard request <= maximumSliceRead else { throw ISOFilesystemFailure(.unsupported, "Directory sector exceeds the configured read limit.") }
            let (readOffset, addOverflow) = extent.byteOffset.addingReportingOverflow(cursor)
            let (readEnd, endOverflow) = readOffset.addingReportingOverflow(UInt64(request))
            guard !addOverflow, !endOverflow, readEnd <= volumeByteCount else {
                throw ISOFilesystemFailure(.malformed, "Directory read range exceeds declared volume bounds.")
            }
            guard readEnd <= availableSourceByteCount else {
                throw ISOFilesystemFailure(.incomplete, "Directory read range exceeds available source bounds.")
            }
            let (reservedMetadata, metadataOverflow) = state.metadataBytes.addingReportingOverflow(UInt64(request))
            guard !metadataOverflow, reservedMetadata <= limits.maximumMetadataBytes else {
                throw ISOFilesystemFailure(.unsupported, "ISO metadata byte limit would be exceeded by the next directory read.")
            }
            let data: [UInt8]
            do {
                let maybeSlice = try reader.readSlice(at: readOffset, length: request)
                if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "ISO filesystem traversal was cancelled.") }
                guard let slice = maybeSlice, slice.count == request else {
                    throw ISOFilesystemFailure(.incomplete, "Directory data was truncated during reading.")
                }
                data = Array(slice)
            } catch let failure as ISOFilesystemFailure { throw failure }
            catch { throw ISOFilesystemFailure(cancellation.isCancelled ? .cancelled : .ioFailure,
                                                cancellation.isCancelled ? "ISO filesystem traversal was cancelled." : error.localizedDescription) }
            state.metadataBytes = reservedMetadata

            var local = 0
            while local < data.count {
                if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "ISO filesystem traversal was cancelled.") }
                let recordLength = Int(data[local])
                if recordLength == 0 {
                    guard specialRecordCount == 2 else {
                        throw ISOFilesystemFailure(.malformed, "Directory is missing its initial current/parent records before sector padding.")
                    }
                    guard data[local...].allSatisfy({ $0 == 0 }) else {
                        throw ISOFilesystemFailure(.malformed, "Nonzero bytes follow zero-length directory sector padding.")
                    }
                    cursor += UInt64(data.count - local)
                    local = data.count
                    continue
                }
                guard recordLength >= 34, recordLength <= data.count - local,
                      local + recordLength <= data.count else {
                    throw ISOFilesystemFailure(.malformed, "Directory record is truncated or crosses a logical-sector boundary.")
                }
                let record = try parseRecord(data, start: local, length: recordLength)
                local += recordLength
                cursor += UInt64(recordLength)
                if record.flags & 0x60 != 0 {
                    throw ISOFilesystemFailure(.malformed, "Directory record contains reserved flag bits.")
                }
                if record.fileUnitSize != 0 || record.interleaveGap != 0 {
                    throw ISOFilesystemFailure(.unsupported, "Interleaved ISO directory entries are not supported.")
                }
                guard record.volumeSequence == volume.volumeSequenceNumber else {
                    throw ISOFilesystemFailure(.unsupported, "Directory entry references a different volume sequence.")
                }
                if let specialIdentifier = record.specialIdentifier {
                    guard record.flags == 0x02, !record.multiExtent else {
                        throw ISOFilesystemFailure(.malformed, "Current/parent directory record has invalid flags.")
                    }
                    guard pending == nil else {
                        throw ISOFilesystemFailure(.malformed, "Current/parent directory record interrupts a multi-extent file sequence.")
                    }
                    let expectedIdentifier: UInt8 = specialRecordCount == 0 ? 0 : 1
                    guard specialRecordCount < 2, specialIdentifier == expectedIdentifier else {
                        throw ISOFilesystemFailure(.malformed, "Current and parent directory records are missing, duplicated, or misplaced.")
                    }
                    specialRecordCount += 1
                    continue
                }
                guard let identifier = record.identifier else {
                    throw ISOFilesystemFailure(.malformed, "Directory record has no usable identifier.")
                }
                guard specialRecordCount == 2 else {
                    throw ISOFilesystemFailure(.malformed, "Directory is missing its initial current/parent records.")
                }
                let type = record.type
                if let current = pending {
                    guard type == .regularFile, current.identifier == identifier else {
                        throw ISOFilesystemFailure(.malformed, "Multi-extent file sections are not consecutive or have inconsistent identity/flags.")
                    }
                    try append(record.extent, flags: record.flags, to: &pending)
                    if !record.multiExtent, let completed = pending {
                        pending = nil
                        try validateSupportedFileFlags(completed.unsupportedFlags)
                        try emit(type: .regularFile, component: completed.component, extents: completed.extents,
                                 size: completed.size, path: path, depth: depth, siblingNames: &childNames, state: &state,
                                 cancellation: cancellation, onEntry: onEntry)
                    }
                    continue
                }
                if type == .directory && record.multiExtent {
                    throw ISOFilesystemFailure(.unsupported, "Multi-extent directories are not supported.")
                }
                let component = try ISO9660PathComponent(identifier: identifier)
                if type == .regularFile && record.multiExtent {
                    pending = PendingFile(identifier: identifier, component: component, extents: [record.extent],
                                          // 0x0f contains the identity/interpretation flags; protection (0x10)
                                          // is tracked separately and the multi-extent bit (0x80) terminates the run.
                                          size: record.extent.byteLength, consistencyFlags: record.flags & 0x0f,
                                          unsupportedFlags: record.flags & 0x1d)
                    continue
                }
                try validateSupportedFileFlags(record.flags)
                try emit(type: type, component: component, extents: [record.extent], size: record.extent.byteLength,
                         path: path, depth: depth, siblingNames: &childNames, state: &state, cancellation: cancellation, onEntry: onEntry)
            }
            if local == data.count && data.count == 0 { break }
        }
        if pending != nil { throw ISOFilesystemFailure(.incomplete, "Directory ended before a multi-extent file sequence was completed.") }
        guard specialRecordCount == 2 else {
            throw ISOFilesystemFailure(.malformed, "Directory is missing its initial current/parent records.")
        }
    }

    private func emit(type: ISO9660EntryType, component: ISO9660PathComponent, extents: [ISO9660Extent], size: UInt64,
                      path: [ISO9660PathComponent], depth: Int, siblingNames: inout Set<String>, state: inout WalkState,
                      cancellation: InspectionCancellationToken, onEntry: (ISO9660FilesystemEntry) -> Void) throws {
        guard extents.count <= limits.maximumExtentCount else { throw ISOFilesystemFailure(.unsupported, "ISO extent count limit exceeded.") }
        let fullPath = path + [component]
        let pathText = fullPath.map(\.normalizedIdentifier).joined(separator: "/")
        guard pathText.utf8.count <= limits.maximumPathLength else { throw ISOFilesystemFailure(.unsupported, "ISO path length limit exceeded.") }
        let key = component.normalizedIdentifier.lowercased()
        guard siblingNames.insert(key).inserted else { throw ISOFilesystemFailure(.malformed, "Duplicate normalized ISO path: \(pathText).") }
        guard state.entryCount < limits.maximumEntryCount else { throw ISOFilesystemFailure(.unsupported, "ISO entry count limit exceeded.") }
        state.entryCount += 1
        let entry = ISO9660FilesystemEntry(path: fullPath, type: type, logicalSize: size, extents: extents)
        if type == .directory {
            guard extents[0].byteLength > 0 else { throw ISOFilesystemFailure(.malformed, "ISO directory \(pathText) has zero length.") }
            if let priorLength = state.visitedDirectories[extents[0].byteOffset] {
                let reason = priorLength == extents[0].byteLength
                    ? "ISO directory cycle detected at \(pathText)."
                    : "ISO directory data offset is repeated with an inconsistent length at \(pathText)."
                throw ISOFilesystemFailure(.malformed, reason)
            }
            state.visitedDirectories[extents[0].byteOffset] = extents[0].byteLength
        }
        onEntry(entry)
        if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "ISO filesystem traversal was cancelled.") }
        if type == .directory {
            try walkDirectory(extents: extents, path: fullPath, depth: depth + 1, state: &state,
                              cancellation: cancellation, onEntry: onEntry)
        }
    }

    private func append(_ extent: ISO9660Extent, flags: UInt8, to pending: inout PendingFile?) throws {
        guard var value = pending else { throw ISOFilesystemFailure(.malformed, "Invalid multi-extent state.") }
        guard flags & 0x0f == value.consistencyFlags else {
            throw ISOFilesystemFailure(.malformed, "Multi-extent file sections have inconsistent existence, directory, associated-file, or record flags.")
        }
        guard value.extents.count < limits.maximumExtentCount else { throw ISOFilesystemFailure(.unsupported, "ISO extent count limit exceeded.") }
        let (size, overflow) = value.size.addingReportingOverflow(extent.byteLength)
        guard !overflow else { throw ISOFilesystemFailure(.malformed, "Multi-extent file size overflowed.") }
        value.size = size
        value.extents.append(extent)
        value.unsupportedFlags |= flags & 0x1d
        pending = value
    }

    private func validateSupportedFileFlags(_ flags: UInt8) throws {
        if flags & 0x01 != 0 {
            throw ISOFilesystemFailure(.unsupported, "ISO entries marked as non-existent are not supported.")
        }
        if flags & 0x04 != 0 {
            throw ISOFilesystemFailure(.unsupported, "Associated ISO files are not supported.")
        }
        if flags & 0x08 != 0 {
            throw ISOFilesystemFailure(.unsupported, "Record-structured ISO files are not supported.")
        }
        if flags & 0x10 != 0 {
            throw ISOFilesystemFailure(.unsupported, "Protected ISO files are not supported.")
        }
    }

    private func validateFileExtents(_ extents: [ISO9660Extent], logicalSize: UInt64) -> ISOFilesystemReadResult<Void> {
        guard !extents.isEmpty else { return .failure(.malformed, "Regular file has no extents.") }
        guard extents.count <= limits.maximumExtentCount else {
            return .failure(.unsupported, "ISO extent count limit exceeded.")
        }
        let available = availableSourceByteCount
        let volumeBytes = volumeByteCount
        var summedLength: UInt64 = 0
        var exceedsAvailableSource = false
        for extent in extents {
            let (base, baseOverflow) = UInt64(extent.logicalBlockAddress).multipliedReportingOverflow(by: blockSize)
            let (attributeBytes, attributeOverflow) = UInt64(extent.extendedAttributeBlockCount).multipliedReportingOverflow(by: blockSize)
            let (expectedOffset, offsetOverflow) = base.addingReportingOverflow(attributeBytes)
            let (physicalEnd, endOverflow) = extent.byteOffset.addingReportingOverflow(extent.byteLength)
            let (newTotal, sumOverflow) = summedLength.addingReportingOverflow(extent.byteLength)
            guard !baseOverflow, !attributeOverflow, !offsetOverflow, !endOverflow, !sumOverflow,
                  expectedOffset == extent.byteOffset else {
                return .failure(.malformed, "File extent has inconsistent offsets or overflowing arithmetic.")
            }
            guard physicalEnd <= volumeBytes else {
                return .failure(.malformed, "File extent exceeds declared volume bounds.")
            }
            if physicalEnd > totalByteCount || physicalEnd > available { exceedsAvailableSource = true }
            summedLength = newTotal
        }
        guard summedLength == logicalSize else {
            return .failure(.malformed, "File logical size does not match the sum of its extents.")
        }
        guard !exceedsAvailableSource else { return .failure(.incomplete, "File extent exceeds available source bounds.") }
        return .success(())
    }

    private func parseRecord(_ bytes: [UInt8], start: Int, length: Int) throws -> ParsedRecord {
        guard length >= 34 else { throw ISOFilesystemFailure(.malformed, "Directory record is shorter than the fixed fields.") }
        guard length % 2 == 0 else { throw ISOFilesystemFailure(.malformed, "ISO directory record length must be even.") }
        let attrLength = bytes[start + 1]
        guard let extentLE = le32(bytes, start + 2), let extentBE = be32(bytes, start + 6),
              let sizeLE = le32(bytes, start + 10), let sizeBE = be32(bytes, start + 14),
              let sequenceLE = le16(bytes, start + 28), let sequenceBE = be16(bytes, start + 30) else {
            throw ISOFilesystemFailure(.malformed, "Directory record both-endian field is truncated.")
        }
        guard extentLE == extentBE, sizeLE == sizeBE, sequenceLE == sequenceBE else {
            throw ISOFilesystemFailure(.malformed, "Directory record has mismatched both-endian fields.")
        }
        let idLength = Int(bytes[start + 32])
        let idStart = start + 33
        guard idLength > 0, idStart + idLength <= start + length else {
            throw ISOFilesystemFailure(.malformed, "Directory record identifier length is invalid.")
        }
        let padding = idLength % 2 == 0 ? 1 : 0
        guard idStart + idLength + padding <= start + length else {
            throw ISOFilesystemFailure(.malformed, "Directory record identifier padding is missing.")
        }
        if padding == 1, bytes[idStart + idLength] != 0 {
            throw ISOFilesystemFailure(.malformed, "Directory record identifier padding is nonzero.")
        }
        let identifierBytes = Array(bytes[idStart..<(idStart + idLength)])
        let identifier: String?
        let specialIdentifier: UInt8?
        if idLength == 1 && (identifierBytes[0] == 0 || identifierBytes[0] == 1) {
            identifier = nil
            specialIdentifier = identifierBytes[0]
        } else {
            guard identifierBytes.allSatisfy({ $0 >= 0x20 && $0 <= 0x7e }) else {
                throw ISOFilesystemFailure(.unsupported, "Non-ASCII ISO identifiers are not supported.")
            }
            identifier = String(bytes: identifierBytes, encoding: .ascii)
            specialIdentifier = nil
        }
        let flags = bytes[start + 25]
        let isDirectory = flags & 0x02 != 0
        guard flags & 0x80 == 0 || !isDirectory else {
            throw ISOFilesystemFailure(.unsupported, "Multi-extent directories are not supported.")
        }
        if specialIdentifier != nil, flags != 0x02 {
            throw ISOFilesystemFailure(.malformed, "Current/parent directory record has invalid flags.")
        }
        if isDirectory && sizeLE == 0 {
            throw ISOFilesystemFailure(.malformed, "ISO directory record has zero length.")
        }
        let extent = try makeExtent(lba: extentLE, length: UInt64(sizeLE), attributeBlocks: attrLength)
        return ParsedRecord(identifier: identifier, specialIdentifier: specialIdentifier,
                            type: isDirectory ? .directory : .regularFile,
                            multiExtent: flags & 0x80 != 0, extent: extent,
                            volumeSequence: sequenceLE, flags: flags,
                            fileUnitSize: bytes[start + 26], interleaveGap: bytes[start + 27])
    }

    private func makeExtent(lba: UInt32, length: UInt64, attributeBlocks: UInt8) throws -> ISO9660Extent {
        let (base, mulOverflow) = UInt64(lba).multipliedReportingOverflow(by: blockSize)
        let (attributes, attrOverflow) = UInt64(attributeBlocks).multipliedReportingOverflow(by: blockSize)
        let (offset, addOverflow) = base.addingReportingOverflow(attributes)
        let (end, endOverflow) = offset.addingReportingOverflow(length)
        let volumeBytes = UInt64(volume.volumeSpaceSizeInBlocks).multipliedReportingOverflow(by: blockSize)
        guard !mulOverflow, !attrOverflow, !addOverflow, !endOverflow,
              !volumeBytes.overflow, end <= volumeBytes.partialValue else {
            throw ISOFilesystemFailure(.malformed, "ISO extent is outside declared volume bounds or arithmetic overflowed.")
        }
        guard end <= totalByteCount, end <= availableSourceByteCount else {
            throw ISOFilesystemFailure(.incomplete, "ISO extent extends beyond the available file data.")
        }
        return ISO9660Extent(logicalBlockAddress: lba, byteOffset: offset, byteLength: length,
                             extendedAttributeBlockCount: attributeBlocks)
    }

    private func le16(_ d: [UInt8], _ i: Int) -> UInt16? { guard i + 1 < d.count else { return nil }; return UInt16(d[i]) | UInt16(d[i + 1]) << 8 }
    private func be16(_ d: [UInt8], _ i: Int) -> UInt16? { guard i + 1 < d.count else { return nil }; return UInt16(d[i]) << 8 | UInt16(d[i + 1]) }
    private func le32(_ d: [UInt8], _ i: Int) -> UInt32? {
        guard i + 3 < d.count else { return nil }
        return UInt32(d[i]) | UInt32(d[i + 1]) << 8 | UInt32(d[i + 2]) << 16 | UInt32(d[i + 3]) << 24
    }
    private func be32(_ d: [UInt8], _ i: Int) -> UInt32? {
        guard i + 3 < d.count else { return nil }
        return UInt32(d[i]) << 24 | UInt32(d[i + 1]) << 16 | UInt32(d[i + 2]) << 8 | UInt32(d[i + 3])
    }
}
