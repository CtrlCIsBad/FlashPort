import Foundation

enum ExtractionReaderOwnership: Equatable, Sendable {
    /// The session calls `close()` exactly once when invalidated or deinitialized.
    case session
    /// The caller retains reader ownership; invalidating this session never closes it.
    case caller
}

struct ExtractionEntryIdentifier: Hashable, Sendable {
    let sessionID: UUID
    fileprivate let value: UUID

    init(sessionID: UUID, value: UUID = UUID()) {
        self.sessionID = sessionID
        self.value = value
    }
}

struct ExtractionCursorIdentifier: Hashable, Sendable {
    fileprivate let value: UUID

    fileprivate init() {
        value = UUID()
    }
}

struct ExtractionSourceInventoryEntry: Equatable, Sendable {
    let identifier: ExtractionEntryIdentifier
    let entry: ExtractionInventoryEntry
}

struct ExtractionSourceInventory: Equatable, Sendable {
    let entries: [ExtractionSourceInventoryEntry]
    let totalLogicalFileBytes: UInt64
    let filesystemView: ISO9660FilesystemViewKind
    let diagnostics: [String]
}

/// Caller-provided identity/length evidence for later coordinated lifecycle checks.
/// It is metadata consistency evidence only and does not establish cryptographic immutability.
struct ExtractionSourceIdentity: Equatable, Sendable {
    let opaqueIdentifier: String?
    let byteCount: UInt64?

    init(opaqueIdentifier: String? = nil, byteCount: UInt64? = nil) {
        self.opaqueIdentifier = opaqueIdentifier
        self.byteCount = byteCount
    }
}

enum ExtractionSourceSessionError: Error, Equatable, Sendable {
    case invalidated
    case enumerationNotCommitted
    case foreignEntryIdentifier
    case unknownEntryIdentifier
    case sourceIdentityChanged
    case unsupportedEntryType
    case cursorLimitExceeded
    case fileEntryRejected(ISOFilesystemReadStatus, String)
}

/// A single operation-scoped owner of one random-access source and one coherent ISO view.
/// Every filesystem and cursor read is serialized by the session lock. No reader is closed
/// unless ownership was explicitly transferred with `.session`.
final class ExtractionSourceSession {
    private enum State: Equatable { case active, invalidated }
    private struct CursorState {
        let entryID: UUID
        let logicalSize: UInt64
        var logicalPosition: UInt64 = 0
        var extentIndex = 0
        var extentOffset: UInt64 = 0
        var extentLogicalStart: UInt64 = 0
    }

    private let lock = NSLock()
    let sessionID = UUID()
    private let reader: ByteChunkReading
    private let filesystemReader: ISO9660FilesystemReader
    private let totalByteCount: UInt64
    private let limits: ExtractionResourceLimits
    private let ownership: ExtractionReaderOwnership
    private let initialIdentity: ExtractionSourceIdentity?
    private var state: State = .active
    private var didCloseReader = false
    private var hasEnumerated = false
    private var committedInventory: ExtractionSourceInventory?
    private var committedSelection: ISO9660FilesystemViewSelection?
    private var committedFiles: [UUID: ISO9660FilesystemEntry] = [:]
    private var cursorStates: [UUID: CursorState] = [:]
    private var enumerationFailure: (ISOFilesystemReadStatus, String)?

    init(reader: ByteChunkReading, report: ISOStructuralReport, totalByteCount: UInt64,
         limits: ExtractionResourceLimits = .standard, ownership: ExtractionReaderOwnership = .caller,
         sourceIdentity: ExtractionSourceIdentity? = nil) throws {
        self.reader = reader
        self.totalByteCount = totalByteCount
        self.limits = limits
        self.ownership = ownership
        self.initialIdentity = sourceIdentity
        self.filesystemReader = try ISO9660FilesystemReader(reader: reader, report: report,
            totalByteCount: totalByteCount, limits: limits.filesystemLimits)
    }

    deinit { invalidate() }

    /// Enumerates once. Callback entries remain private until the reader returns success,
    /// the selected view's final validation passes, and the complete inventory validates.
    func enumerate(cancellation: InspectionCancellationToken) -> ISOFilesystemReadResult<ExtractionSourceInventory> {
        lock.lock()
        defer { lock.unlock() }
        guard state == .active else { return .failure(.incomplete, "Extraction source session is invalidated.") }
        if cancellation.isCancelled {
            if enumerationFailure?.0 == .cancelled, let failure = enumerationFailure {
                return .failure(failure.0, failure.1)
            }
            if !hasEnumerated && committedInventory == nil {
                hasEnumerated = true
                let message = "Extraction inventory was cancelled."
                enumerationFailure = (.cancelled, message)
                return .failure(.cancelled, message)
            }
            return .failure(.cancelled, "Extraction inventory request was cancelled.")
        }
        if let enumerationFailure { return .failure(enumerationFailure.0, enumerationFailure.1) }
        if let committedInventory { return .success(committedInventory, selection: committedSelection) }
        guard !hasEnumerated else { return .failure(.incomplete, "Extraction inventory was not committed.") }
        hasEnumerated = true

        var filesystemEntries: [ISO9660FilesystemEntry] = []
        var metadataBytes: UInt64 = 0
        var budgetExceeded = false
        let result = filesystemReader.enumerateEntries(cancellation: cancellation) { entry in
            guard !budgetExceeded else { return }
            guard let entryCost = Self.estimatedRetainedMetadataBytes(for: entry) else {
                budgetExceeded = true
                return
            }
            let (next, totalOverflow) = metadataBytes.addingReportingOverflow(entryCost)
            if totalOverflow || next > self.limits.maximumMetadataMemoryBytes
                || filesystemEntries.count >= self.limits.maximumInventoryEntries {
                budgetExceeded = true
                return
            }
            metadataBytes = next
            filesystemEntries.append(entry)
        }
        guard result.status == .success else {
            let message = result.message ?? "ISO filesystem enumeration did not complete."
            enumerationFailure = (result.status, message)
            return .failure(result.status, message)
        }
        guard !budgetExceeded else {
            let failure = (ISOFilesystemReadStatus.unsupported, "Extraction inventory resource limit was exceeded.")
            enumerationFailure = failure
            return .failure(failure.0, failure.1)
        }
        guard !cancellation.isCancelled else {
            let message = "Extraction inventory was cancelled before commit."
            enumerationFailure = (.cancelled, message)
            return .failure(.cancelled, message)
        }
        guard let selectionCost = Self.estimatedRetainedMetadataBytes(for: result.selection),
              let nextMetadataBytes = Self.checkedAdd(metadataBytes, selectionCost),
              nextMetadataBytes <= limits.maximumMetadataMemoryBytes else {
            let failure = (ISOFilesystemReadStatus.unsupported,
                "Extraction inventory metadata estimate exceeds the configured budget.")
            enumerationFailure = failure
            return .failure(failure.0, failure.1)
        }

        do {
            var modelEntries: [ExtractionInventoryEntry] = []
            modelEntries.reserveCapacity(filesystemEntries.count)
            for entry in filesystemEntries {
                let path = try ExtractionRelativePath(entry.pathString)
                let kind: ExtractionEntryKind
                let size: UInt64
                switch entry.type {
                case .directory:
                    kind = .directory
                    size = 0
                case .symbolicLink:
                    kind = .symbolicLink
                    size = entry.logicalSize
                case .regularFile where entry.symbolicLinkTarget != nil:
                    kind = .symbolicLink
                    size = entry.logicalSize
                case .regularFile:
                    kind = .regularFile
                    size = entry.logicalSize
                }
                modelEntries.append(try ExtractionInventoryEntry(path: path, kind: kind, logicalSizeBytes: size))
            }
            let request = try ExtractionRequest(inventory: modelEntries, limits: limits)
            guard let view = result.selection?.view else {
                throw ISOFilesystemFailure(.incomplete, "ISO filesystem selection was not committed.")
            }
            let identifiers = filesystemEntries.map { _ in ExtractionEntryIdentifier(sessionID: sessionID) }
            var internalFiles: [UUID: ISO9660FilesystemEntry] = [:]
            var publicEntries: [ExtractionSourceInventoryEntry] = []
            internalFiles.reserveCapacity(filesystemEntries.count)
            publicEntries.reserveCapacity(filesystemEntries.count)
            for index in filesystemEntries.indices {
                let identifier = identifiers[index]
                internalFiles[identifier.value] = filesystemEntries[index]
                publicEntries.append(ExtractionSourceInventoryEntry(identifier: identifier, entry: request.inventory[index]))
            }
            let inventory = ExtractionSourceInventory(entries: publicEntries,
                totalLogicalFileBytes: request.totalLogicalFileBytes, filesystemView: view,
                diagnostics: result.selection?.diagnostics ?? [])
            guard state == .active, !cancellation.isCancelled else {
                let status: ISOFilesystemReadStatus = cancellation.isCancelled ? .cancelled : .incomplete
                let message = cancellation.isCancelled
                    ? "Extraction inventory was cancelled before commit."
                    : "Extraction source session was invalidated."
                enumerationFailure = (status, message)
                return .failure(status, message)
            }
            committedFiles = internalFiles
            committedInventory = inventory
            committedSelection = result.selection
            if cancellation.isCancelled {
                committedFiles.removeAll(keepingCapacity: false)
                committedInventory = nil
                committedSelection = nil
                let message = "Extraction inventory was cancelled before publication."
                enumerationFailure = (.cancelled, message)
                return .failure(.cancelled, message)
            }
            return .success(inventory, selection: result.selection)
        } catch let failure as ISOFilesystemFailure {
            enumerationFailure = (failure.status, failure.message)
            return .failure(failure.status, failure.message)
        } catch let error as ExtractionModelError {
            let status: ISOFilesystemReadStatus = error == .pathExceedsLimits || error == .inventoryExceedsLimit
                ? .unsupported : .malformed
            let message = "Validated ISO inventory was rejected: \(error)."
            enumerationFailure = (status, message)
            return .failure(status, message)
        } catch {
            let message = "Validated ISO inventory could not be represented safely."
            enumerationFailure = (.malformed, message)
            return .failure(.malformed, message)
        }
    }

    func makeFileCursor(for identifier: ExtractionEntryIdentifier,
                        cancellation: InspectionCancellationToken) throws -> ExtractionFileCursor {
        lock.lock()
        var closeReaderAfterUnlock = false
        defer {
            lock.unlock()
            if closeReaderAfterUnlock { reader.close() }
        }
        guard state == .active else { throw ExtractionSourceSessionError.invalidated }
        guard committedInventory != nil else { throw ExtractionSourceSessionError.enumerationNotCommitted }
        guard identifier.sessionID == sessionID else { throw ExtractionSourceSessionError.foreignEntryIdentifier }
        guard let entry = committedFiles[identifier.value] else { throw ExtractionSourceSessionError.unknownEntryIdentifier }
        guard entry.type == .regularFile, entry.symbolicLinkTarget == nil else {
            throw ExtractionSourceSessionError.unsupportedEntryType
        }
        if cancellation.isCancelled { throw ExtractionCursorError.cancelled }
        let validation = filesystemReader.readFileRange(entry, offset: 0, length: 0, cancellation: cancellation)
        guard validation.status == .success else {
            if validation.status == .cancelled { throw ExtractionCursorError.cancelled }
            if validation.status == .incomplete {
                closeReaderAfterUnlock = invalidateLocked()
                throw ExtractionSourceSessionError.sourceIdentityChanged
            }
            throw ExtractionSourceSessionError.fileEntryRejected(validation.status,
                validation.message ?? "File extent validation failed.")
        }
        guard state == .active else { throw ExtractionSourceSessionError.invalidated }
        guard cursorStates.count < limits.maximumInventoryEntries else {
            throw ExtractionSourceSessionError.cursorLimitExceeded
        }
        let cursorIdentifier = ExtractionCursorIdentifier()
        cursorStates[cursorIdentifier.value] = CursorState(entryID: identifier.value, logicalSize: entry.logicalSize)
        return ExtractionFileCursor(session: self, identifier: cursorIdentifier)
    }

    /// Compares public lifecycle metadata before a later coordinated read phase. A match
    /// is useful for detecting replacement/length changes but is not a content hash.
    func validateSourceIdentity(_ current: ExtractionSourceIdentity) throws {
        lock.lock()
        var closeReaderAfterUnlock = false
        defer {
            lock.unlock()
            if closeReaderAfterUnlock { reader.close() }
        }
        guard state == .active else { throw ExtractionSourceSessionError.invalidated }
        if let initialIdentity {
            if let original = initialIdentity.opaqueIdentifier {
                guard let currentIdentifier = current.opaqueIdentifier, currentIdentifier == original else {
                    closeReaderAfterUnlock = invalidateLocked()
                    throw ExtractionSourceSessionError.sourceIdentityChanged
                }
            }
            if let originalLength = initialIdentity.byteCount {
                guard let currentLength = current.byteCount, currentLength == originalLength else {
                    closeReaderAfterUnlock = invalidateLocked()
                    throw ExtractionSourceSessionError.sourceIdentityChanged
                }
            }
        }
        if let currentLength = current.byteCount, currentLength != totalByteCount {
            closeReaderAfterUnlock = invalidateLocked()
            throw ExtractionSourceSessionError.sourceIdentityChanged
        }
    }

    func invalidate() {
        lock.lock()
        let closeReaderAfterUnlock = invalidateLocked()
        lock.unlock()
        if closeReaderAfterUnlock { reader.close() }
    }

    /// Caller must already hold `lock`; the returned flag tells the caller to close the
    /// transferred reader after unlocking, avoiding callback/deinit lock re-entry.
    private func invalidateLocked() -> Bool {
        guard state == .active else { return false }
        state = .invalidated
        committedFiles.removeAll(keepingCapacity: false)
        cursorStates.removeAll(keepingCapacity: false)
        committedInventory = nil
        if ownership == .session && !didCloseReader {
            didCloseReader = true
            return true
        }
        return false
    }

    func readNext(identifier: ExtractionCursorIdentifier, maximumBytes: Int?,
                  cancellation: InspectionCancellationToken) throws -> ExtractionCursorChunk {
        lock.lock()
        var closeReaderAfterUnlock = false
        defer {
            lock.unlock()
            if closeReaderAfterUnlock { reader.close() }
        }
        guard state == .active else { throw ExtractionCursorError.sessionInvalidated }
        guard var cursor = cursorStates[identifier.value],
              let entry = committedFiles[cursor.entryID], cursor.logicalSize == entry.logicalSize else {
            throw ExtractionCursorError.unknownEntry
        }
        let requestedBytes = maximumBytes ?? limits.maximumSourceChunkBytes
        let chunkLimit = min(limits.maximumSourceChunkBytes, 64 * 1024)
        guard requestedBytes > 0, requestedBytes <= chunkLimit else {
            throw ExtractionCursorError.invalidChunkSize
        }
        guard !cancellation.isCancelled else { throw ExtractionCursorError.cancelled }
        try requireCurrentReaderLengthLocked(closeAfterUnlock: &closeReaderAfterUnlock)
        guard cursor.logicalPosition <= entry.logicalSize,
              cursor.extentIndex >= 0, cursor.extentIndex <= entry.extents.count else {
            throw ExtractionCursorError.invalidExtentCoverage
        }
        let (expectedPosition, positionOverflow) = cursor.extentLogicalStart.addingReportingOverflow(cursor.extentOffset)
        guard !positionOverflow, expectedPosition == cursor.logicalPosition,
              cursor.extentLogicalStart <= entry.logicalSize else {
            throw ExtractionCursorError.invalidExtentCoverage
        }
        if cursor.logicalPosition == entry.logicalSize {
            return ExtractionCursorChunk(logicalOffset: cursor.logicalPosition, data: Data(), isEOF: true)
        }

        var output = Data()
        output.reserveCapacity(requestedBytes)
        var remaining = min(UInt64(requestedBytes), entry.logicalSize - cursor.logicalPosition)
        let availableSource = min(totalByteCount, reader.expectedByteCount ?? totalByteCount)
        let selectedVolume = entry.sourceVolume
        guard let selectedVolume else { throw ExtractionCursorError.sourceChanged }
        let (volumeBytes, volumeOverflow) = UInt64(selectedVolume.volumeSpaceSizeInBlocks)
            .multipliedReportingOverflow(by: 2048)
        guard !volumeOverflow else { throw ExtractionCursorError.invalidExtentCoverage }

        while remaining > 0 {
            guard !cancellation.isCancelled else { throw ExtractionCursorError.cancelled }
            try requireCurrentReaderLengthLocked(closeAfterUnlock: &closeReaderAfterUnlock)
            while cursor.extentIndex < entry.extents.count
                && cursor.extentOffset == entry.extents[cursor.extentIndex].byteLength {
                let (nextStart, startOverflow) = cursor.extentLogicalStart
                    .addingReportingOverflow(entry.extents[cursor.extentIndex].byteLength)
                guard !startOverflow else { throw ExtractionCursorError.invalidExtentCoverage }
                cursor.extentLogicalStart = nextStart
                cursor.extentIndex += 1
                cursor.extentOffset = 0
            }
            guard cursor.extentIndex < entry.extents.count else { throw ExtractionCursorError.invalidExtentCoverage }
            let extent = entry.extents[cursor.extentIndex]
            guard cursor.extentOffset <= extent.byteLength else { throw ExtractionCursorError.invalidExtentCoverage }
            let take = min(remaining, extent.byteLength - cursor.extentOffset)
            guard take > 0, take <= UInt64(requestedBytes) else { throw ExtractionCursorError.invalidExtentCoverage }
            let (physical, addOverflow) = extent.byteOffset.addingReportingOverflow(cursor.extentOffset)
            let (physicalEnd, endOverflow) = physical.addingReportingOverflow(take)
            guard !addOverflow, !endOverflow, physicalEnd <= volumeBytes, physicalEnd <= availableSource else {
                throw ExtractionCursorError.sourceChanged
            }
            let slice: Data?
            do { slice = try reader.readSlice(at: physical, length: Int(take)) }
            catch {
                try requireCurrentReaderLengthLocked(closeAfterUnlock: &closeReaderAfterUnlock)
                throw cancellation.isCancelled ? ExtractionCursorError.cancelled : ExtractionCursorError.sourceRead(error.localizedDescription)
            }
            try requireCurrentReaderLengthLocked(closeAfterUnlock: &closeReaderAfterUnlock)
            guard !cancellation.isCancelled else { throw ExtractionCursorError.cancelled }
            guard let slice, slice.count == Int(take) else { throw ExtractionCursorError.shortRead }
            output.append(slice)
            let (nextExtentOffset, extentOverflow) = cursor.extentOffset.addingReportingOverflow(take)
            let (nextPosition, positionOverflow) = cursor.logicalPosition.addingReportingOverflow(take)
            guard !extentOverflow, !positionOverflow else { throw ExtractionCursorError.invalidExtentCoverage }
            cursor.extentOffset = nextExtentOffset
            cursor.logicalPosition = nextPosition
            let (nextRemaining, remainingUnderflow) = remaining.subtractingReportingOverflow(take)
            guard !remainingUnderflow else { throw ExtractionCursorError.invalidExtentCoverage }
            remaining = nextRemaining
        }
        let (startPosition, startUnderflow) = cursor.logicalPosition.subtractingReportingOverflow(UInt64(output.count))
        guard !startUnderflow else { throw ExtractionCursorError.invalidExtentCoverage }
        let chunk = ExtractionCursorChunk(logicalOffset: startPosition,
            data: output, isEOF: cursor.logicalPosition == entry.logicalSize)
        cursorStates[identifier.value] = cursor
        return chunk
    }

    func releaseCursor(_ identifier: ExtractionCursorIdentifier) {
        lock.lock()
        defer { lock.unlock() }
        cursorStates.removeValue(forKey: identifier.value)
    }

    func cursorLogicalSize(_ identifier: ExtractionCursorIdentifier) -> UInt64? {
        lock.lock()
        defer { lock.unlock() }
        guard state == .active else { return nil }
        return cursorStates[identifier.value]?.logicalSize
    }

    func cursorLogicalPosition(_ identifier: ExtractionCursorIdentifier) -> UInt64? {
        lock.lock()
        defer { lock.unlock() }
        guard state == .active else { return nil }
        return cursorStates[identifier.value]?.logicalPosition
    }

    private func requireCurrentReaderLengthLocked(closeAfterUnlock: inout Bool) throws {
        if let current = reader.expectedByteCount, current != totalByteCount {
            closeAfterUnlock = invalidateLocked()
            throw ExtractionCursorError.sourceChanged
        }
    }

    private static func estimatedRetainedMetadataBytes(for entry: ISO9660FilesystemEntry) -> UInt64? {
        // Deliberately conservative estimate for the retained ISO entry plus the public
        // inventory copy, path strings/components, UUID/dictionary slots and array capacity.
        // It bounds inventory accounting but is not an exact process-memory measurement.
        var total: UInt64 = 256
        func multiplied(_ value: UInt64, by factor: UInt64) -> UInt64? {
            let (product, overflow) = value.multipliedReportingOverflow(by: factor)
            return overflow ? nil : product
        }
        for component in entry.path {
            let (componentBytes, componentOverflow) = UInt64(component.originalIdentifier.utf8.count)
                .addingReportingOverflow(UInt64(component.normalizedIdentifier.utf8.count))
            guard !componentOverflow, let names = multiplied(componentBytes, by: 3),
                  let nextNames = checkedAdd(total, names),
                  let nextComponent = checkedAdd(nextNames, 96) else { return nil }
            total = nextComponent
        }
        guard let withPath = checkedAdd(total, UInt64(entry.pathString.utf8.count)),
              let extentBytes = multiplied(UInt64(entry.extents.count), by: 128),
              let withExtents = checkedAdd(withPath, extentBytes) else { return nil }
        total = withExtents
        if let target = entry.symbolicLinkTarget {
            guard let targetBytes = multiplied(UInt64(target.utf8.count), by: 2),
                  let next = checkedAdd(total, targetBytes) else { return nil }
            total = next
        }
        if entry.posixMetadata != nil {
            guard let next = checkedAdd(total, 128) else { return nil }
            total = next
        }
        if let sourceVolume = entry.sourceVolume {
            guard let volumeNameBytes = multiplied(UInt64(sourceVolume.volumeIdentifier.utf8.count), by: 2),
                  let withVolumeName = checkedAdd(total, volumeNameBytes),
                  let next = checkedAdd(withVolumeName, 128) else { return nil }
            total = next
        }
        return total
    }

    private static func estimatedRetainedMetadataBytes(for selection: ISO9660FilesystemViewSelection?) -> UInt64? {
        guard let selection else { return 0 }
        var total: UInt64 = 128
        for diagnostic in selection.diagnostics {
            guard let bytes = checkedAdd(UInt64(diagnostic.utf8.count), 96),
                  let next = checkedAdd(total, bytes) else { return nil }
            total = next
        }
        for issue in selection.extensionIssues {
            let name = UInt64(issue.extensionName.utf8.count)
            let message = UInt64(issue.message.utf8.count)
            guard let textBytes = checkedAdd(name, message),
                  let bytes = checkedAdd(textBytes, 128),
                  let next = checkedAdd(total, bytes) else { return nil }
            total = next
        }
        return total
    }

    private static func checkedAdd(_ lhs: UInt64, _ rhs: UInt64) -> UInt64? {
        let (sum, overflow) = lhs.addingReportingOverflow(rhs)
        return overflow ? nil : sum
    }
}
