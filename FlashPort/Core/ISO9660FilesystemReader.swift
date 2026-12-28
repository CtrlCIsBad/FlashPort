import Foundation

/// Read-only ISO 9660 directory enumerator. It borrows the supplied reader and
/// accesses only bounded slices; it never closes it or performs sequential reads.
final class ISO9660FilesystemReader {
    private let reader: ByteChunkReading
    private let volume: ISO9660PrimaryVolumeDescriptor
    private let supplementaryVolumeDescriptors: [ISO9660SupplementaryVolumeDescriptor]
    private let totalByteCount: UInt64
    private let limits: ISOFilesystemLimits
    private let blockSize: UInt64 = 2048
    private let sliceLimit = 64 * 1024
    private var activeVolume: ISO9660PrimaryVolumeDescriptor
    private var activeView: ISO9660FilesystemViewKind = .primary
    private var suspContext = ISO9660SUSPContext(isPresent: false, skip: 0, rootSystemUseSkip: 0, isRockRidge: false)

    private var maximumSliceRead: Int { min(max(0, limits.maximumReadBytes), sliceLimit) }

    init(reader: ByteChunkReading, volume: ISO9660PrimaryVolumeDescriptor,
         totalByteCount: UInt64, limits: ISOFilesystemLimits = .default,
         supplementaryVolumeDescriptors: [ISO9660SupplementaryVolumeDescriptor] = []) {
        self.reader = reader
        self.volume = volume
        self.activeVolume = volume
        self.supplementaryVolumeDescriptors = supplementaryVolumeDescriptors
        self.totalByteCount = totalByteCount
        self.limits = limits
    }

    convenience init(reader: ByteChunkReading, report: ISOStructuralReport,
         totalByteCount: UInt64, limits: ISOFilesystemLimits = .default) throws {
        guard let volume = report.primaryVolumeDescriptor else {
            throw ISOFilesystemFailure(.incomplete, "A validated primary ISO 9660 descriptor is required.")
        }
        self.init(reader: reader, volume: volume, totalByteCount: totalByteCount, limits: limits,
                  supplementaryVolumeDescriptors: report.supplementaryVolumeDescriptors)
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
            let selection = try selectFilesystemView(state: &state, cancellation: cancellation)
            activeVolume = selection.volume
            activeView = selection.selection.view
            suspContext = selection.susp
            guard activeVolume.logicalBlockSize == 2048 else {
                throw ISOFilesystemFailure(.unsupported, "Only 2048-byte ISO logical blocks are supported in the selected filesystem view.")
            }
            guard activeVolume.volumeSetSize == 1 && activeVolume.volumeSequenceNumber == 1 else {
                throw ISOFilesystemFailure(.unsupported, "Multi-volume filesystem views are not supported.")
            }
            let root = try makeExtent(lba: activeVolume.rootDirectoryExtentLBA,
                                      length: UInt64(activeVolume.rootDirectoryDataLength),
                                      attributeBlocks: activeVolume.rootDirectoryExtendedAttributeBlocks,
                                      volume: activeVolume)
            state.visitedDirectories[root.byteOffset] = root.byteLength
            try walkDirectory(extents: [root], path: [], depth: 0, state: &state,
                              cancellation: cancellation, onEntry: onEntry, expectedParentLBA: nil)
            try validateRelocationRelationships(state)
            if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "ISO filesystem traversal was cancelled.") }
            var finalSelection = selection.selection
            if state.hasUnpreservedAAIPMetadata {
                finalSelection = ISO9660FilesystemViewSelection(
                    view: finalSelection.view,
                    diagnostics: finalSelection.diagnostics + [
                        "AAIP ACL and extended-attribute metadata was recognized but is not preserved by this read-only filesystem view."
                    ],
                    isDegraded: finalSelection.isDegraded,
                    extensionIssues: finalSelection.extensionIssues
                )
            }
            return .success(state.entryCount, selection: finalSelection)
        } catch let failure as ISOFilesystemFailure {
            return .failure(failure.status, failure.message)
        } catch {
            return .failure(.ioFailure, error.localizedDescription)
        }
    }

    private struct SelectedView {
        let volume: ISO9660PrimaryVolumeDescriptor
        let susp: ISO9660SUSPContext
        let selection: ISO9660FilesystemViewSelection
    }

    private func selectFilesystemView(state: inout WalkState,
                                      cancellation: InspectionCancellationToken) throws -> SelectedView {
        let root = try makeExtent(lba: volume.rootDirectoryExtentLBA,
                                  length: UInt64(volume.rootDirectoryDataLength),
                                  attributeBlocks: volume.rootDirectoryExtendedAttributeBlocks,
                                  volume: volume)
        let rootOffset = root.byteOffset
        let probeLength = min(blockSize, root.byteLength)
        let budget = probeLength
        guard maximumSliceRead >= Int(blockSize) else {
            throw ISOFilesystemFailure(.unsupported, "Configured read limit is smaller than one ISO directory sector.")
        }
        guard budget <= limits.maximumMetadataBytes else {
            throw ISOFilesystemFailure(.unsupported, "ISO metadata byte limit cannot accommodate root directory identification.")
        }
        let (rootEnd, rootOverflow) = rootOffset.addingReportingOverflow(probeLength)
        guard !rootOverflow, rootEnd <= min(totalByteCount, reader.expectedByteCount ?? totalByteCount) else {
            throw ISOFilesystemFailure(.incomplete, "Root directory data is unavailable for filesystem identification.")
        }
        if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "ISO filesystem selection was cancelled.") }
        guard let rootData = try reader.readSlice(at: rootOffset, length: Int(probeLength)), rootData.count == Int(probeLength) else {
            throw ISOFilesystemFailure(.incomplete, "Root directory data is truncated during filesystem identification.")
        }
        if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "ISO filesystem selection was cancelled.") }
        state.metadataBytes = budget
        let bytes = Array(rootData)
        let firstLength = Int(bytes[0])
        guard firstLength >= 34, firstLength <= bytes.count else {
            throw ISOFilesystemFailure(.malformed, "Root directory current record is invalid during filesystem identification.")
        }
        let rootRecord = try parseRecord(bytes, start: 0, length: firstLength, volume: volume, view: .primary)
        guard rootRecord.specialIdentifier == 0, rootRecord.type == .directory, rootRecord.flags == 0x02 else {
            throw ISOFilesystemFailure(.malformed, "Root directory does not begin with a valid current-directory record.")
        }
        var diagnostics: [String] = []
        var extensionIssues: [ISO9660FilesystemExtensionIssue] = []
        var degraded = false
        var selectedSUSP = ISO9660SUSPContext(isPresent: false, skip: 0, rootSystemUseSkip: 0, isRockRidge: false)
        do {
            selectedSUSP = try ISO9660SUSPParser.detectRockRidge(
                systemUse: rootRecord.systemUse, reader: reader, volume: volume,
                totalByteCount: totalByteCount, limits: limits, metadataBytes: &state.metadataBytes,
                cancellation: cancellation
            )
        } catch let failure as ISOFilesystemFailure {
            if failure.status == .cancelled { throw failure }
            diagnostics.append("Rock Ridge identification failed: \(failure.message)")
            extensionIssues.append(ISO9660FilesystemExtensionIssue(extensionName: "Rock Ridge", status: failure.status, message: failure.message))
            degraded = true
        }
        for descriptor in supplementaryVolumeDescriptors where descriptor.status != .success {
            let message = descriptor.message ?? "A supplementary volume descriptor is unavailable or unsupported."
            diagnostics.append(message)
            extensionIssues.append(ISO9660FilesystemExtensionIssue(extensionName: "Joliet", status: descriptor.status, message: message))
            degraded = true
        }
        if selectedSUSP.isPresent && !selectedSUSP.isRockRidge {
            let message = "SUSP is present but no supported Rock Ridge extension was identified; no Rock Ridge view was selected."
            diagnostics.append(message)
            extensionIssues.append(ISO9660FilesystemExtensionIssue(extensionName: "Rock Ridge", status: .unsupported, message: message))
            degraded = true
        }
        if selectedSUSP.isRockRidge {
            return SelectedView(volume: volume, susp: selectedSUSP,
                                selection: ISO9660FilesystemViewSelection(view: .rockRidge, diagnostics: diagnostics,
                                    isDegraded: degraded, extensionIssues: extensionIssues))
        }
        let validJoliet = supplementaryVolumeDescriptors
            .filter { $0.status == .success && $0.metadata != nil && ["%/E", "%/C", "%/@"].contains($0.escapeSequence) }
            .sorted { jolietRank($0.escapeSequence) > jolietRank($1.escapeSequence) }
        if let joliet = validJoliet.first, let metadata = joliet.metadata {
            return SelectedView(volume: metadata, susp: selectedSUSP,
                                selection: ISO9660FilesystemViewSelection(view: .joliet, diagnostics: diagnostics,
                                    isDegraded: degraded, extensionIssues: extensionIssues))
        }
        if supplementaryVolumeDescriptors.contains(where: { $0.status != .success }) {
            diagnostics.append("Using the primary ISO 9660 view because no valid supported Joliet descriptor is available.")
        }
        return SelectedView(volume: volume, susp: selectedSUSP,
                            selection: ISO9660FilesystemViewSelection(view: .primary, diagnostics: diagnostics,
                                isDegraded: degraded, extensionIssues: extensionIssues))
    }

    private func jolietRank(_ escape: String) -> Int {
        switch escape { case "%/E": return 3; case "%/C": return 2; case "%/@": return 1; default: return 0 }
    }

    /// Reads at most the configured cap (and never more than 64 KiB) from a
    /// regular file, joining data across its ordered extents as needed.
    func readFileRange(_ entry: ISO9660FilesystemEntry, offset: UInt64, length: Int,
                       cancellation: InspectionCancellationToken) -> ISOFilesystemReadResult<Data> {
        if cancellation.isCancelled { return .failure(.cancelled, "ISO filesystem read was cancelled.") }
        guard entry.type == .regularFile else {
            return .failure(.unsupported, "Only regular files can be read as file data; directories and symbolic links are not followed.")
        }
        let entryVolume = entry.sourceVolume ?? volume
        guard entryVolume.logicalBlockSize == 2048, entryVolume.volumeSetSize == 1, entryVolume.volumeSequenceNumber == 1 else {
            return .failure(.unsupported, "File range reading requires a single-volume 2048-byte ISO 9660 layout.")
        }
        guard length >= 0, length <= maximumSliceRead else {
            return .failure(.unsupported, "Requested read exceeds the configured per-read limit.")
        }
        let validation = validateFileExtents(entry.extents, logicalSize: entry.logicalSize, volume: entryVolume)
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
                let volumeBytes = UInt64(entryVolume.volumeSpaceSizeInBlocks) * blockSize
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
        var relocationLinks: [UInt32: UInt32] = [:]
        var relocatedRecords: [UInt32: UInt64] = [:]
        var resolvedRelocations: [UInt32: UInt64] = [:]
        var hasUnpreservedAAIPMetadata = false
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
        let systemUse: [UInt8]
    }

    private struct PendingFile {
        let identifier: String
        var component: ISO9660PathComponent
        var alternateName: String?
        var posixMetadata: ISO9660POSIXMetadata?
        var extents: [ISO9660Extent]
        var size: UInt64
        let consistencyFlags: UInt8
        var unsupportedFlags: UInt8
    }

    private var volumeByteCount: UInt64 { UInt64(activeVolume.volumeSpaceSizeInBlocks) * blockSize }
    private var availableSourceByteCount: UInt64 { min(totalByteCount, reader.expectedByteCount ?? totalByteCount) }

    private func walkDirectory(extents: [ISO9660Extent], path: [ISO9660PathComponent], depth: Int,
                               state: inout WalkState, cancellation: InspectionCancellationToken,
                               onEntry: (ISO9660FilesystemEntry) -> Void,
                               expectedParentLBA: UInt32?) throws {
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
                let record = try parseRecord(data, start: local, length: recordLength, volume: activeVolume, view: activeView)
                local += recordLength
                cursor += UInt64(recordLength)
                if record.flags & 0x60 != 0 {
                    throw ISOFilesystemFailure(.malformed, "Directory record contains reserved flag bits.")
                }
                if record.fileUnitSize != 0 || record.interleaveGap != 0 {
                    throw ISOFilesystemFailure(.unsupported, "Interleaved ISO directory entries are not supported.")
                }
                guard record.volumeSequence == activeVolume.volumeSequenceNumber else {
                    throw ISOFilesystemFailure(.unsupported, "Directory entry references a different volume sequence.")
                }
                if let specialIdentifier = record.specialIdentifier {
                    var specialAttributes = ISO9660RockRidgeAttributes()
                    if activeView == .rockRidge, suspContext.isPresent {
                        let rootIndicator = specialIdentifier == 0 && depth == 0
                        specialAttributes = try ISO9660SUSPParser.parse(systemUse: record.systemUse,
                            skip: rootIndicator ? suspContext.rootSystemUseSkip : suspContext.skip,
                            reader: reader, volume: activeVolume,
                            totalByteCount: totalByteCount, limits: limits,
                            metadataBytes: &state.metadataBytes, cancellation: cancellation,
                            aaipContext: suspContext.aaipContext)
                        state.hasUnpreservedAAIPMetadata = state.hasUnpreservedAAIPMetadata
                            || specialAttributes.hasUnpreservedAAIPMetadata
                    }
                    if specialIdentifier == 1, let expectedParentLBA {
                        guard specialAttributes.parentLinkLBA == expectedParentLBA else {
                            throw ISOFilesystemFailure(.malformed, "Rock Ridge relocated directory has a missing or incorrect PL parent link.")
                        }
                    } else if specialAttributes.parentLinkLBA != nil {
                        throw ISOFilesystemFailure(.malformed, "Rock Ridge PL appears without a matching CL logical parent.")
                    }
                    if specialAttributes.childLinkLBA != nil || specialAttributes.isRelocated
                        || specialAttributes.symbolicLinkTarget != nil || specialAttributes.hasDeviceNumber {
                        throw ISOFilesystemFailure(.malformed, "Rock Ridge relocation or special-file metadata appears on a current/parent record.")
                    }
                    if let mode = specialAttributes.posixMode, mode & 0xf000 != 0x4000 {
                        throw ISOFilesystemFailure(.malformed, "Rock Ridge PX metadata on a current/parent record is not a directory.")
                    }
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
                var rr = ISO9660RockRidgeAttributes()
                if activeView == .rockRidge, suspContext.isPresent {
                    rr = try ISO9660SUSPParser.parse(systemUse: record.systemUse, skip: suspContext.skip,
                                                     reader: reader, volume: activeVolume, totalByteCount: totalByteCount,
                                                     limits: limits, metadataBytes: &state.metadataBytes,
                                                     cancellation: cancellation, aaipContext: suspContext.aaipContext)
                    state.hasUnpreservedAAIPMetadata = state.hasUnpreservedAAIPMetadata
                        || rr.hasUnpreservedAAIPMetadata
                }
                try validateRockRidgeAttributes(type: type, multiExtent: record.multiExtent, attributes: rr)
                if rr.isRelocated {
                    guard pending == nil else { throw ISOFilesystemFailure(.malformed, "Rock Ridge RE interrupts a pending multi-extent file sequence.") }
                    guard record.extent.byteLength > 0 else { throw ISOFilesystemFailure(.malformed, "Rock Ridge RE marks a zero-length directory.") }
                    guard state.relocatedRecords[record.extent.logicalBlockAddress] == nil else {
                        throw ISOFilesystemFailure(.malformed, "Multiple Rock Ridge RE records identify the same relocated directory.")
                    }
                    state.relocatedRecords[record.extent.logicalBlockAddress] = record.extent.byteLength
                    continue
                }
                if let current = pending {
                    guard type == .regularFile, current.identifier == identifier else {
                        throw ISOFilesystemFailure(.malformed, "Multi-extent file sections are not consecutive or have inconsistent identity/flags.")
                    }
                    try append(record.extent, flags: record.flags, attributes: rr, to: &pending)
                    if !record.multiExtent, let completed = pending {
                        pending = nil
                        try validateSupportedFileFlags(completed.unsupportedFlags)
                        try emit(type: .regularFile, component: completed.component, extents: completed.extents,
                                 size: completed.size, path: path, depth: depth, siblingNames: &childNames, state: &state,
                                 cancellation: cancellation, onEntry: onEntry, posixMode: completed.posixMetadata?.mode,
                                 posixMetadata: completed.posixMetadata)
                    }
                    continue
                }
                if type == .directory && record.multiExtent {
                    throw ISOFilesystemFailure(.unsupported, "Multi-extent directories are not supported.")
                }
                let visibleIdentifier = rr.alternateName ?? identifier
                let component = try ISO9660PathComponent(identifier: visibleIdentifier,
                    normalizeVersionSuffix: activeView != .rockRidge || rr.alternateName == nil)
                if type == .regularFile && record.multiExtent {
                    pending = PendingFile(identifier: identifier, component: component,
                                          alternateName: rr.alternateName, posixMetadata: rr.posixMetadata,
                                          extents: [record.extent],
                                          // 0x0f contains the identity/interpretation flags; protection (0x10)
                                          // is tracked separately and the multi-extent bit (0x80) terminates the run.
                                          size: record.extent.byteLength, consistencyFlags: record.flags & 0x0f,
                                          unsupportedFlags: record.flags & 0x1d)
                    continue
                }
                try validateSupportedFileFlags(record.flags)
                if let mode = rr.posixMode {
                    let fileType = mode & 0xf000
                    let expected: UInt32 = type == .directory ? 0x4000 : (rr.symbolicLinkTarget != nil ? 0xa000 : 0x8000)
                    guard fileType == expected else {
                        throw ISOFilesystemFailure(.unsupported, "Rock Ridge PX identifies an unsupported or inconsistent special file type.")
                    }
                }
                if type == .directory, record.extent.byteLength == 0, rr.childLinkLBA == nil {
                    throw ISOFilesystemFailure(.malformed, "ISO directory has zero length and no Rock Ridge relocation target.")
                }
                let entryExtent: ISO9660Extent
                if let childLBA = rr.childLinkLBA {
                    guard childLBA < activeVolume.volumeSpaceSizeInBlocks else {
                        throw ISOFilesystemFailure(.malformed, "Rock Ridge CL target is outside the declared volume.")
                    }
                    guard state.relocationLinks[childLBA] == nil else {
                        throw ISOFilesystemFailure(.malformed, "Rock Ridge CL target is referenced more than once.")
                    }
                    state.relocationLinks[childLBA] = extents[0].logicalBlockAddress
                    entryExtent = try relocatedDirectoryExtent(lba: childLBA, state: &state, cancellation: cancellation)
                    state.resolvedRelocations[childLBA] = entryExtent.byteLength
                } else { entryExtent = record.extent }
                let emittedType: ISO9660EntryType = rr.symbolicLinkTarget == nil ? type : .symbolicLink
                guard rr.symbolicLinkTarget == nil || type == .regularFile else {
                    throw ISOFilesystemFailure(.malformed, "Rock Ridge SL is attached to a non-regular ISO directory record.")
                }
                try emit(type: emittedType, component: component, extents: [entryExtent], size: entryExtent.byteLength,
                         path: path, depth: depth, siblingNames: &childNames, state: &state, cancellation: cancellation,
                         onEntry: onEntry, symbolicLinkTarget: rr.symbolicLinkTarget, posixMode: rr.posixMode,
                         posixMetadata: rr.posixMetadata,
                         parentDirectoryLBA: rr.childLinkLBA == nil ? nil : extents[0].logicalBlockAddress)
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
                      cancellation: InspectionCancellationToken, onEntry: (ISO9660FilesystemEntry) -> Void,
                      symbolicLinkTarget: String? = nil, posixMode: UInt32? = nil,
                      posixMetadata: ISO9660POSIXMetadata? = nil,
                      parentDirectoryLBA: UInt32? = nil) throws {
        guard extents.count <= limits.maximumExtentCount else { throw ISOFilesystemFailure(.unsupported, "ISO extent count limit exceeded.") }
        let fullPath = path + [component]
        let pathText = fullPath.map(\.normalizedIdentifier).joined(separator: "/")
        guard pathText.utf8.count <= limits.maximumPathLength else { throw ISOFilesystemFailure(.unsupported, "ISO path length limit exceeded.") }
        let key = component.normalizedIdentifier.lowercased()
        guard siblingNames.insert(key).inserted else { throw ISOFilesystemFailure(.malformed, "Duplicate normalized ISO path: \(pathText).") }
        guard state.entryCount < limits.maximumEntryCount else { throw ISOFilesystemFailure(.unsupported, "ISO entry count limit exceeded.") }
        state.entryCount += 1
        let entry = ISO9660FilesystemEntry(path: fullPath, type: type, logicalSize: size, extents: extents,
                                           symbolicLinkTarget: symbolicLinkTarget, posixMode: posixMode,
                                           posixMetadata: posixMetadata,
                                           sourceVolume: activeVolume)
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
                              cancellation: cancellation, onEntry: onEntry, expectedParentLBA: parentDirectoryLBA)
        }
    }

    private func relocatedDirectoryExtent(lba: UInt32, state: inout WalkState,
                                          cancellation: InspectionCancellationToken) throws -> ISO9660Extent {
        let (offset, overflow) = UInt64(lba).multipliedReportingOverflow(by: blockSize)
        let (end, endOverflow) = offset.addingReportingOverflow(blockSize)
        let (budget, budgetOverflow) = state.metadataBytes.addingReportingOverflow(blockSize)
        guard !overflow, !endOverflow, end <= volumeByteCount else {
            throw ISOFilesystemFailure(.malformed, "Rock Ridge CL target is outside volume bounds.")
        }
        guard end <= availableSourceByteCount else { throw ISOFilesystemFailure(.incomplete, "Rock Ridge CL target is truncated.") }
        guard !budgetOverflow, budget <= limits.maximumMetadataBytes else {
            throw ISOFilesystemFailure(.unsupported, "ISO metadata byte limit exceeded while resolving a Rock Ridge CL target.")
        }
        guard maximumSliceRead >= Int(blockSize) else {
            throw ISOFilesystemFailure(.unsupported, "Configured read limit cannot resolve a Rock Ridge CL target.")
        }
        if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "Rock Ridge relocation resolution was cancelled.") }
        guard let data = try reader.readSlice(at: offset, length: Int(blockSize)), data.count == Int(blockSize) else {
            throw ISOFilesystemFailure(.incomplete, "Rock Ridge CL target directory record is truncated.")
        }
        if cancellation.isCancelled { throw ISOFilesystemFailure(.cancelled, "Rock Ridge relocation resolution was cancelled.") }
        state.metadataBytes = budget
        let bytes = Array(data)
        let length = Int(bytes[0])
        guard length >= 34, length <= bytes.count else { throw ISOFilesystemFailure(.malformed, "Rock Ridge CL target has an invalid current directory record.") }
        let dot = try parseRecord(bytes, start: 0, length: length, volume: activeVolume, view: activeView)
        guard dot.specialIdentifier == 0, dot.type == .directory, dot.extent.logicalBlockAddress == lba,
              dot.extent.byteLength > 0 else {
            throw ISOFilesystemFailure(.malformed, "Rock Ridge CL target does not identify a nonempty directory.")
        }
        return dot.extent
    }

    private func append(_ extent: ISO9660Extent, flags: UInt8, attributes: ISO9660RockRidgeAttributes,
                        to pending: inout PendingFile?) throws {
        guard var value = pending else { throw ISOFilesystemFailure(.malformed, "Invalid multi-extent state.") }
        guard attributes.symbolicLinkTarget == nil, attributes.childLinkLBA == nil,
              attributes.parentLinkLBA == nil, !attributes.isRelocated, !attributes.hasDeviceNumber else {
            throw ISOFilesystemFailure(.malformed, "Rock Ridge SL, CL, PL, RE, or device metadata is incompatible with a multi-extent file.")
        }
        if let mode = attributes.posixMode, mode & 0xf000 != 0x8000 {
            throw ISOFilesystemFailure(.malformed, "Multi-extent file section has incompatible Rock Ridge PX file type metadata.")
        }
        guard flags & 0x0f == value.consistencyFlags else {
            throw ISOFilesystemFailure(.malformed, "Multi-extent file sections have inconsistent existence, directory, associated-file, or record flags.")
        }
        guard value.extents.count < limits.maximumExtentCount else { throw ISOFilesystemFailure(.unsupported, "ISO extent count limit exceeded.") }
        let (size, overflow) = value.size.addingReportingOverflow(extent.byteLength)
        guard !overflow else { throw ISOFilesystemFailure(.malformed, "Multi-extent file size overflowed.") }
        if let alternateName = attributes.alternateName {
            guard value.alternateName == nil || value.alternateName == alternateName else {
                throw ISOFilesystemFailure(.malformed, "Multi-extent file sections have inconsistent Rock Ridge NM names.")
            }
            value.alternateName = alternateName
            value.component = try ISO9660PathComponent(identifier: alternateName, normalizeVersionSuffix: false)
        }
        if let posixMetadata = attributes.posixMetadata {
            guard value.posixMetadata == nil || value.posixMetadata == posixMetadata else {
                throw ISOFilesystemFailure(.malformed, "Multi-extent file sections have inconsistent Rock Ridge PX metadata.")
            }
            value.posixMetadata = posixMetadata
        }
        value.size = size
        value.extents.append(extent)
        value.unsupportedFlags |= flags & 0x1d
        pending = value
    }

    private func validateRockRidgeAttributes(type: ISO9660EntryType, multiExtent: Bool,
                                             attributes: ISO9660RockRidgeAttributes) throws {
        guard attributes.parentLinkLBA == nil else {
            throw ISOFilesystemFailure(.malformed, "Rock Ridge PL appears outside a parent directory record.")
        }
        if attributes.hasDeviceNumber {
            throw ISOFilesystemFailure(.unsupported, "Rock Ridge device-number metadata identifies an unsupported special file.")
        }
        if attributes.childLinkLBA != nil, type != .directory {
            throw ISOFilesystemFailure(.malformed, "Rock Ridge CL appears on a non-directory entry.")
        }
        if attributes.isRelocated, (type != .directory || multiExtent || attributes.childLinkLBA != nil) {
            throw ISOFilesystemFailure(.malformed, "Rock Ridge RE is incompatible with this directory record.")
        }
        if attributes.symbolicLinkTarget != nil,
           (type != .regularFile || multiExtent || attributes.childLinkLBA != nil || attributes.isRelocated) {
            throw ISOFilesystemFailure(.malformed, "Rock Ridge SL is incompatible with this directory record.")
        }
        if let mode = attributes.posixMode {
            switch mode & 0xf000 {
            case 0x8000:
                guard type == .regularFile, attributes.symbolicLinkTarget == nil else {
                    throw ISOFilesystemFailure(.malformed, "Rock Ridge PX regular-file mode conflicts with other entry metadata.")
                }
            case 0x4000:
                guard type == .directory, attributes.symbolicLinkTarget == nil else {
                    throw ISOFilesystemFailure(.malformed, "Rock Ridge PX directory mode conflicts with other entry metadata.")
                }
            case 0xa000:
                guard type == .regularFile, attributes.symbolicLinkTarget != nil, !multiExtent else {
                    throw ISOFilesystemFailure(.malformed, "Rock Ridge PX symbolic-link mode requires one compatible SL entry.")
                }
            default:
                throw ISOFilesystemFailure(.unsupported, "Rock Ridge PX identifies an unsupported special file type.")
            }
        }
    }

    private func validateRelocationRelationships(_ state: WalkState) throws {
        let linkedTargets = Set(state.relocationLinks.keys)
        let relocatedTargets = Set(state.relocatedRecords.keys)
        let resolvedTargets = Set(state.resolvedRelocations.keys)
        guard linkedTargets == relocatedTargets, linkedTargets == resolvedTargets else {
            throw ISOFilesystemFailure(.malformed, "Rock Ridge CL and RE relocation records are orphaned or inconsistent.")
        }
        for target in linkedTargets {
            guard state.relocatedRecords[target] == state.resolvedRelocations[target] else {
                throw ISOFilesystemFailure(.malformed, "Rock Ridge CL target length conflicts with its RE directory record.")
            }
        }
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

    private func validateFileExtents(_ extents: [ISO9660Extent], logicalSize: UInt64,
                                     volume selectedVolume: ISO9660PrimaryVolumeDescriptor) -> ISOFilesystemReadResult<Void> {
        guard !extents.isEmpty else { return .failure(.malformed, "Regular file has no extents.") }
        guard extents.count <= limits.maximumExtentCount else {
            return .failure(.unsupported, "ISO extent count limit exceeded.")
        }
        let available = availableSourceByteCount
        let volumeBytes = UInt64(selectedVolume.volumeSpaceSizeInBlocks) * blockSize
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

    private func parseRecord(_ bytes: [UInt8], start: Int, length: Int,
                             volume selectedVolume: ISO9660PrimaryVolumeDescriptor,
                             view: ISO9660FilesystemViewKind) throws -> ParsedRecord {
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
        } else if view == .joliet {
            guard idLength % 2 == 0 else { throw ISOFilesystemFailure(.malformed, "Joliet identifier has an odd UCS-2 byte length.") }
            var scalars = String.UnicodeScalarView()
            var i = 0
            while i < identifierBytes.count {
                let value = UInt16(identifierBytes[i]) << 8 | UInt16(identifierBytes[i + 1])
                guard !(0xd800...0xdfff).contains(value), value != 0, value >= 0x20, value != 0x7f,
                      let scalar = UnicodeScalar(UInt32(value)) else {
                    throw ISOFilesystemFailure(.malformed, "Joliet identifier contains invalid UCS-2 encoding or control characters.")
                }
                scalars.append(scalar); i += 2
            }
            identifier = String(scalars)
            specialIdentifier = nil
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
        let extent = try makeExtent(lba: extentLE, length: UInt64(sizeLE), attributeBlocks: attrLength, volume: selectedVolume)
        let systemUseStart = idStart + idLength + padding
        guard systemUseStart <= start + length else { throw ISOFilesystemFailure(.malformed, "Directory record system-use area begins beyond its end.") }
        return ParsedRecord(identifier: identifier, specialIdentifier: specialIdentifier,
                            type: isDirectory ? .directory : .regularFile,
                            multiExtent: flags & 0x80 != 0, extent: extent,
                            volumeSequence: sequenceLE, flags: flags,
                            fileUnitSize: bytes[start + 26], interleaveGap: bytes[start + 27],
                            systemUse: Array(bytes[systemUseStart..<(start + length)]))
    }

    private func makeExtent(lba: UInt32, length: UInt64, attributeBlocks: UInt8,
                            volume selectedVolume: ISO9660PrimaryVolumeDescriptor? = nil) throws -> ISO9660Extent {
        let (base, mulOverflow) = UInt64(lba).multipliedReportingOverflow(by: blockSize)
        let (attributes, attrOverflow) = UInt64(attributeBlocks).multipliedReportingOverflow(by: blockSize)
        let (offset, addOverflow) = base.addingReportingOverflow(attributes)
        let (end, endOverflow) = offset.addingReportingOverflow(length)
        let volumeBytes = UInt64((selectedVolume ?? activeVolume).volumeSpaceSizeInBlocks).multipliedReportingOverflow(by: blockSize)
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
