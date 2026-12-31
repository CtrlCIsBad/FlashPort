import CryptoKit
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
    let filesystemKind: ExtractionSourceFilesystemKind
    /// Present only for ISO 9660/Rock Ridge/Joliet inventories.
    var filesystemView: ISO9660FilesystemViewKind? {
        guard case let .iso9660(view) = filesystemKind else { return nil }
        return view
    }
    let diagnostics: [String]

    init(entries: [ExtractionSourceInventoryEntry], totalLogicalFileBytes: UInt64,
         filesystemView: ISO9660FilesystemViewKind, diagnostics: [String]) {
        self.init(entries: entries, totalLogicalFileBytes: totalLogicalFileBytes,
                  filesystemKind: .iso9660(filesystemView), diagnostics: diagnostics)
    }

    init(entries: [ExtractionSourceInventoryEntry], totalLogicalFileBytes: UInt64,
         filesystemKind: ExtractionSourceFilesystemKind, diagnostics: [String]) {
        self.entries = entries
        self.totalLogicalFileBytes = totalLogicalFileBytes
        self.filesystemKind = filesystemKind
        self.diagnostics = diagnostics
    }
}

enum ExtractionSourceFilesystemKind: Equatable, Sendable {
    case iso9660(ISO9660FilesystemViewKind)
    case udf
}

/// Caller-provided identity/length evidence for later coordinated lifecycle checks.
/// It is metadata consistency evidence only and does not establish cryptographic immutability.
struct ExtractionSourceIdentity: Equatable, Sendable {
    let opaqueIdentifier: String?
    let byteCount: UInt64?
    let deviceIdentifier: String?
    let fileIdentifier: String?
    let modificationIdentifier: String?
    let resolvedPath: String?

    init(opaqueIdentifier: String? = nil, byteCount: UInt64? = nil,
         deviceIdentifier: String? = nil, fileIdentifier: String? = nil,
         modificationIdentifier: String? = nil, resolvedPath: String? = nil) {
        self.opaqueIdentifier = opaqueIdentifier
        self.byteCount = byteCount
        self.deviceIdentifier = deviceIdentifier
        self.fileIdentifier = fileIdentifier
        self.modificationIdentifier = modificationIdentifier
        self.resolvedPath = resolvedPath
    }

    var isFreshOpenedObjectEvidence: Bool {
        byteCount != nil && deviceIdentifier != nil && fileIdentifier != nil
            && modificationIdentifier != nil && resolvedPath != nil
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

/// A single operation-scoped owner of one random-access source and one validated filesystem view.
/// Every filesystem and cursor read is serialized by the session lock. No reader is closed
/// unless ownership was explicitly transferred with `.session`.
final class ExtractionSourceSession {
    private enum State: Equatable { case active, invalidated }
    private struct CursorState {
        let entryID: UUID
        let sourcePath: ExtractionRelativePath
        let logicalSize: UInt64
        var logicalPosition: UInt64 = 0
        var extentIndex = 0
        var extentOffset: UInt64 = 0
        var extentLogicalStart: UInt64 = 0
    }

    private let lock = NSLock()
    let sessionID = UUID()
    private let reader: ByteChunkReading
    private enum FilesystemReader {
        case iso9660(ISO9660FilesystemReader)
        case udf(UDFFilesystemReader)
    }
    private let filesystemReader: FilesystemReader
    private let sourceFilesystemKind: ExtractionSourceFilesystemKind
    private let sourceDiagnostics: [String]
    private let totalByteCount: UInt64
    private let limits: ExtractionResourceLimits
    var maximumCursorChunkBytes: Int { min(limits.maximumSourceChunkBytes, 64 * 1024) }
    private let ownership: ExtractionReaderOwnership
    let sourceIdentity: ExtractionSourceIdentity?
    private var state: State = .active
    private var didCloseReader = false
    private var hasEnumerated = false
    private var committedInventory: ExtractionSourceInventory?
    private var validatedInventoryID: UUID?
    private var validatedInventorySnapshot: ExtractionReadyInventory?
    private var committedSelection: ISO9660FilesystemViewSelection?
    private enum TrustedFile {
        case iso9660(ISO9660FilesystemEntry)
        case udf(UDFFilesystemEntry)

        var logicalSize: UInt64 {
            switch self {
            case let .iso9660(entry): return entry.logicalSize
            case let .udf(entry): return entry.logicalSize
            }
        }
        var isRegularFile: Bool {
            switch self {
            case let .iso9660(entry): return entry.type == .regularFile && entry.symbolicLinkTarget == nil
            case let .udf(entry): return entry.type == .regularFile
            }
        }
    }
    private struct CursorExtent {
        let byteLength: UInt64
        let sourceOffset: UInt64?
    }
    private var committedFiles: [UUID: TrustedFile] = [:]
    private var cursorStates: [UUID: CursorState] = [:]
    private var enumerationFailure: (ISOFilesystemReadStatus, String)?

    init(reader: ByteChunkReading, report: ISOStructuralReport, totalByteCount: UInt64,
         limits: ExtractionResourceLimits = .standard, ownership: ExtractionReaderOwnership = .caller,
         sourceIdentity: ExtractionSourceIdentity? = nil) throws {
        self.reader = reader
        self.totalByteCount = totalByteCount
        self.limits = limits
        self.ownership = ownership
        self.sourceIdentity = sourceIdentity ?? reader.currentSourceIdentity
        self.filesystemReader = .iso9660(try ISO9660FilesystemReader(reader: reader, report: report,
            totalByteCount: totalByteCount, limits: limits.filesystemLimits))
        self.sourceFilesystemKind = .iso9660(.primary)
        self.sourceDiagnostics = []
    }

    /// Creates a trusted UDF source session from already validated UDF volume metadata.
    /// The same reader is used for enumeration, allocation validation and cursor reads.
    init(reader: ByteChunkReading, udfVolume: UDFVolumeMetadata, totalByteCount: UInt64,
         limits: ExtractionResourceLimits = .standard, ownership: ExtractionReaderOwnership = .caller,
         sourceIdentity: ExtractionSourceIdentity? = nil) throws {
        self.reader = reader
        self.totalByteCount = totalByteCount
        self.limits = limits
        self.ownership = ownership
        self.sourceIdentity = sourceIdentity ?? reader.currentSourceIdentity
        self.filesystemReader = .udf(UDFFilesystemReader(reader: reader, volume: udfVolume,
            totalByteCount: totalByteCount, limits: limits.filesystemLimits))
        self.sourceFilesystemKind = .udf
        self.sourceDiagnostics = []
    }

    init(reader: ByteChunkReading, udfDiscovery: UDFVolumeDiscovery, totalByteCount: UInt64,
         limits: ExtractionResourceLimits = .standard, ownership: ExtractionReaderOwnership = .caller,
         sourceIdentity: ExtractionSourceIdentity? = nil) throws {
        self.reader = reader
        self.totalByteCount = totalByteCount
        self.limits = limits
        self.ownership = ownership
        self.sourceIdentity = sourceIdentity ?? reader.currentSourceIdentity
        self.filesystemReader = .udf(UDFFilesystemReader(reader: reader, volume: udfDiscovery.metadata,
            totalByteCount: totalByteCount, limits: limits.filesystemLimits))
        self.sourceFilesystemKind = .udf
        self.sourceDiagnostics = udfDiscovery.diagnostics
    }

    deinit { invalidate() }

    /// Enumerates once. Callback entries remain private until the reader returns success,
    /// the selected view's final validation passes, and the complete inventory validates.
    func enumerate(cancellation: InspectionCancellationToken) -> ISOFilesystemReadResult<ExtractionSourceInventory> {
        lock.lock()
        var closeReaderAfterUnlock = false
        defer {
            lock.unlock()
            if closeReaderAfterUnlock { reader.close() }
        }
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
        if let currentLength = reader.expectedByteCount, currentLength != totalByteCount {
            closeReaderAfterUnlock = invalidateLocked()
            let message = "The source length changed before filesystem enumeration."
            enumerationFailure = (.incomplete, message)
            return .failure(.incomplete, message)
        }
        if let initialLength = sourceIdentity?.byteCount, initialLength != totalByteCount {
            closeReaderAfterUnlock = invalidateLocked()
            let message = "The source length differs from the session identity before enumeration."
            enumerationFailure = (.incomplete, message)
            return .failure(.incomplete, message)
        }
        if let enumerationFailure { return .failure(enumerationFailure.0, enumerationFailure.1) }
        if let committedInventory { return .success(committedInventory, selection: committedSelection) }
        guard !hasEnumerated else { return .failure(.incomplete, "Extraction inventory was not committed.") }
        hasEnumerated = true

        var filesystemEntries: [TrustedFile] = []
        var isoSelection: ISO9660FilesystemViewSelection?
        var metadataBytes: UInt64 = 0
        var budgetExceeded = false
        if sourceFilesystemKind == .udf {
            guard let diagnosticCost = Self.estimatedRetainedMetadataBytes(for: sourceDiagnostics),
                  diagnosticCost <= limits.maximumMetadataMemoryBytes else {
                let failure = (ISOFilesystemReadStatus.unsupported, "UDF discovery diagnostics exceed the extraction inventory metadata budget.")
                enumerationFailure = failure
                return .failure(failure.0, failure.1)
            }
            metadataBytes = diagnosticCost
        }
        let result: ISOFilesystemReadStatus
        let resultMessage: String?
        switch filesystemReader {
        case let .iso9660(reader):
            let isoResult = reader.enumerateEntries(cancellation: cancellation) { entry in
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
                filesystemEntries.append(.iso9660(entry))
            }
            result = isoResult.status
            resultMessage = isoResult.message
            isoSelection = isoResult.selection
        case let .udf(reader):
            var retainedEntryCount = 0
            let udfResult = reader.enumerateEntries(cancellation: cancellation) { entry in
                guard let entryCost = Self.estimatedRetainedMetadataBytes(for: entry) else {
                    throw ISOFilesystemFailure(.unsupported,
                        "UDF inventory metadata estimate overflowed.")
                }
                let (next, overflow) = metadataBytes.addingReportingOverflow(entryCost)
                guard !overflow,
                      next <= self.limits.maximumMetadataMemoryBytes,
                      retainedEntryCount < self.limits.maximumInventoryEntries else {
                    throw ISOFilesystemFailure(.unsupported,
                        "UDF extraction inventory resource limit was exceeded.")
                }
                metadataBytes = next
                retainedEntryCount += 1
            }
            result = udfResult.status
            resultMessage = udfResult.message
            guard udfResult.status == .success else { break }
            guard let entries = udfResult.value else {
                let message = "UDF enumeration reported success without a complete entry inventory."
                enumerationFailure = (.incomplete, message)
                return .failure(.incomplete, message)
            }
            filesystemEntries = entries.map { .udf($0) }
        }
        guard result == .success else {
            let message = resultMessage ?? "Filesystem enumeration did not complete."
            enumerationFailure = (result, message)
            return .failure(result, message)
        }
        guard sourceFilesystemKind == .udf || isoSelection?.isDegraded == false else {
            let message = isoSelection == nil
                ? "ISO filesystem selection was not committed."
                : "The selected ISO filesystem view is degraded and cannot be used for extraction."
            enumerationFailure = (.unsupported, message)
            return .failure(.unsupported, message)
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
        guard let selectionCost = Self.estimatedRetainedMetadataBytes(for: isoSelection),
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
            for trustedFile in filesystemEntries {
                modelEntries.append(try Self.inventoryEntry(for: trustedFile))
            }
            let request = try ExtractionRequest(inventory: modelEntries, limits: limits)
            if case .iso9660 = sourceFilesystemKind, isoSelection?.view == nil {
                throw ISOFilesystemFailure(.incomplete, "ISO filesystem selection was not committed.")
            }
            let identifiers = filesystemEntries.map { _ in ExtractionEntryIdentifier(sessionID: sessionID) }
            var internalFiles: [UUID: TrustedFile] = [:]
            var publicEntries: [ExtractionSourceInventoryEntry] = []
            internalFiles.reserveCapacity(filesystemEntries.count)
            publicEntries.reserveCapacity(filesystemEntries.count)
            for index in filesystemEntries.indices {
                let identifier = identifiers[index]
                internalFiles[identifier.value] = filesystemEntries[index]
                publicEntries.append(ExtractionSourceInventoryEntry(identifier: identifier, entry: request.inventory[index]))
            }
            let committedFilesystemKind: ExtractionSourceFilesystemKind
            if case .iso9660 = sourceFilesystemKind {
                guard let view = isoSelection?.view else {
                    throw ISOFilesystemFailure(.incomplete, "ISO filesystem selection was not committed.")
                }
                committedFilesystemKind = .iso9660(view)
            } else {
                committedFilesystemKind = .udf
            }
            let inventory = ExtractionSourceInventory(entries: publicEntries,
                totalLogicalFileBytes: request.totalLogicalFileBytes, filesystemKind: committedFilesystemKind,
                diagnostics: (isoSelection?.diagnostics ?? []) + (sourceFilesystemKind == .udf ? sourceDiagnostics : []))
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
            committedSelection = isoSelection
            if cancellation.isCancelled {
                committedFiles.removeAll(keepingCapacity: false)
                committedInventory = nil
                committedSelection = nil
                let message = "Extraction inventory was cancelled before publication."
                enumerationFailure = (.cancelled, message)
                return .failure(.cancelled, message)
            }
            return .success(inventory, selection: isoSelection)
        } catch let failure as ISOFilesystemFailure {
            enumerationFailure = (failure.status, failure.message)
            return .failure(failure.status, failure.message)
        } catch let error as ExtractionModelError {
            let status: ISOFilesystemReadStatus = error == .pathExceedsLimits || error == .inventoryExceedsLimit
                ? .unsupported : .malformed
            let message = "Validated filesystem inventory was rejected: \(error)."
            enumerationFailure = (status, message)
            return .failure(status, message)
        } catch {
            let message = "Validated filesystem inventory could not be represented safely."
            enumerationFailure = (.malformed, message)
            return .failure(.malformed, message)
        }
    }

    /// Returns a fully validated immutable extraction view only from this active session's
    /// committed inventory and private entry table.
    func validatedExtractionInventory(cancellation: InspectionCancellationToken)
        -> ISOFilesystemReadResult<ExtractionReadyInventory> {
        lock.lock()
        var closeReaderAfterUnlock = false
        defer {
            lock.unlock()
            if closeReaderAfterUnlock { reader.close() }
        }
        guard state == .active else {
            return .failure(.incomplete, ExtractionInventoryValidationError.sourceNotCommitted.message)
        }
        guard !cancellation.isCancelled else {
            return .failure(.cancelled, ExtractionInventoryValidationError.cancelled.message)
        }
        do {
            try requireCurrentReaderLengthLocked(closeAfterUnlock: &closeReaderAfterUnlock)
        } catch {
            return .failure(.incomplete, "The source length changed before extraction inventory validation.")
        }
        if let enumerationFailure {
            return .failure(enumerationFailure.0, enumerationFailure.1)
        }
        guard let inventory = committedInventory else {
            return .failure(.incomplete, ExtractionInventoryValidationError.sourceNotCommitted.message)
        }
        if case .iso9660 = inventory.filesystemKind, committedSelection?.isDegraded == true {
            return .failure(.unsupported, ExtractionInventoryValidationError.degradedSource.message)
        }
        guard inventory.entries.count == committedFiles.count else {
            return .failure(.malformed, ExtractionInventoryValidationError.inconsistentSourceInventory.message)
        }
        var seenIdentifiers = Set<UUID>()
        for sourceEntry in inventory.entries {
            guard !cancellation.isCancelled else {
                return .failure(.cancelled, ExtractionInventoryValidationError.cancelled.message)
            }
            guard sourceEntry.identifier.sessionID == sessionID,
                  seenIdentifiers.insert(sourceEntry.identifier.value).inserted,
                  let trustedFile = committedFiles[sourceEntry.identifier.value],
                  let trustedEntry = try? Self.inventoryEntry(for: trustedFile),
                  trustedEntry == sourceEntry.entry else {
                return .failure(.incomplete, ExtractionInventoryValidationError.foreignOrStaleIdentifier.message)
            }
        }
        do {
            let validated = try ExtractionInventoryValidator.validate(inventory, limits: limits,
                                                                       cancellation: cancellation,
                                                                       sessionID: sessionID)
            guard state == .active, !cancellation.isCancelled else {
                let error = cancellation.isCancelled
                    ? ExtractionInventoryValidationError.cancelled
                    : ExtractionInventoryValidationError.sourceNotCommitted
                return .failure(error.status, error.message)
            }
            do {
                try requireCurrentReaderLengthLocked(closeAfterUnlock: &closeReaderAfterUnlock)
            } catch {
                return .failure(.incomplete, "The source length changed during extraction inventory validation.")
            }
            validatedInventoryID = validated.validationID
            validatedInventorySnapshot = validated
            return .success(validated, selection: committedSelection)
        } catch let error as ExtractionInventoryValidationError {
            return .failure(error.status, error.message)
        } catch {
            return .failure(.malformed, "Extraction inventory validation failed safely.")
        }
    }

    private static func inventoryEntry(for trustedFile: TrustedFile) throws -> ExtractionInventoryEntry {
        let path: String
        let kind: ExtractionEntryKind
        let size: UInt64
        switch trustedFile {
        case let .iso9660(entry):
            path = entry.pathString
            switch entry.type {
            case .directory: kind = .directory; size = 0
            case .symbolicLink: kind = .symbolicLink; size = entry.logicalSize
            case .regularFile where entry.symbolicLinkTarget != nil:
                kind = .symbolicLink; size = entry.logicalSize
            case .regularFile: kind = .regularFile; size = entry.logicalSize
            }
        case let .udf(entry):
            path = entry.pathString
            kind = entry.type == .directory ? .directory : .regularFile
            size = entry.type == .directory ? 0 : entry.logicalSize
        }
        return try ExtractionInventoryEntry(path: path, kind: kind, logicalSizeBytes: size,
            maximumPathDepth: Int.max, maximumPathLength: Int.max)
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
        guard entry.isRegularFile else {
            throw ExtractionSourceSessionError.unsupportedEntryType
        }
        if cancellation.isCancelled { throw ExtractionCursorError.cancelled }
        try requireCurrentReaderLengthLocked(closeAfterUnlock: &closeReaderAfterUnlock)
        let validation: (ISOFilesystemReadStatus, String?)
        switch (filesystemReader, entry) {
        case let (.iso9660(filesystem), .iso9660(isoEntry)):
            let result = filesystem.readFileRange(isoEntry, offset: 0, length: 0, cancellation: cancellation)
            validation = (result.status, result.message)
        case let (.udf(filesystem), .udf(udfEntry)):
            let result = filesystem.validateFileForExtraction(udfEntry, cancellation: cancellation)
            validation = (result.status, result.message)
        default:
            throw ExtractionSourceSessionError.unknownEntryIdentifier
        }
        guard validation.0 == .success else {
            if validation.0 == .cancelled { throw ExtractionCursorError.cancelled }
            if validation.0 == .incomplete {
                closeReaderAfterUnlock = invalidateLocked()
                throw ExtractionSourceSessionError.sourceIdentityChanged
            }
            throw ExtractionSourceSessionError.fileEntryRejected(validation.0,
                validation.1 ?? "File extent validation failed.")
        }
        guard state == .active else { throw ExtractionSourceSessionError.invalidated }
        guard cursorStates.count < limits.maximumInventoryEntries else {
            throw ExtractionSourceSessionError.cursorLimitExceeded
        }
        let cursorIdentifier = ExtractionCursorIdentifier()
        guard Self.cursorExtentCount(for: entry) <= limits.maximumExtentCount else {
            throw ExtractionSourceSessionError.fileEntryRejected(.unsupported,
                "The extraction entry exceeds the configured extent limit.")
        }
        let trustedInventoryEntry = try Self.inventoryEntry(for: entry)
        cursorStates[cursorIdentifier.value] = CursorState(entryID: identifier.value,
            sourcePath: trustedInventoryEntry.path, logicalSize: entry.logicalSize)
        return ExtractionFileCursor(session: self, identifier: cursorIdentifier)
    }

    /// Checks the complete immutable inventory authorization once at operation start. Equality
    /// is intentionally performed here, not once per file; subsequent cursor checks use the
    /// session-owned validation token and identifier table.
    func authorizes(_ inventory: ExtractionReadyInventory) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard state == .active, inventory.sessionID == sessionID,
              validatedInventoryID == inventory.validationID,
              let validatedInventorySnapshot else { return false }
        return validatedInventorySnapshot == inventory
    }

    func isValidationCurrent(_ validationID: UUID) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return state == .active && validatedInventoryID == validationID
    }

    /// Rechecks the length exposed by the already-open source reader while validating the same
    /// successful inventory token. A mismatch permanently invalidates the session; transferred
    /// reader ownership is closed only after releasing the session lock.
    func validateCurrentInventory(_ inventory: ExtractionReadyInventory) throws {
        lock.lock()
        var closeReaderAfterUnlock = false
        defer {
            lock.unlock()
            if closeReaderAfterUnlock { reader.close() }
        }
        guard state == .active, inventory.sessionID == sessionID,
              validatedInventoryID == inventory.validationID,
              validatedInventorySnapshot != nil else {
            throw ExtractionSourceSessionError.invalidated
        }
        do {
            try requireCurrentReaderLengthLocked(closeAfterUnlock: &closeReaderAfterUnlock)
        } catch {
            throw ExtractionSourceSessionError.sourceIdentityChanged
        }
    }

    /// Computes a bounded full-source digest through the already-open reader. It is
    /// consistency evidence for the requested verification policy, not an immutability claim.
    func fullSourceSHA256(cancellation: InspectionCancellationToken) throws -> String {
        lock.lock()
        var closeReaderAfterUnlock = false
        defer {
            lock.unlock()
            if closeReaderAfterUnlock { reader.close() }
        }
        guard state == .active else { throw ExtractionSourceSessionError.invalidated }
        var hasher = SHA256()
        var offset: UInt64 = 0
        let chunkLimit = min(limits.maximumSourceChunkBytes, 512 * 1024)
        while offset < totalByteCount {
            guard !cancellation.isCancelled else { throw ExtractionCursorError.cancelled }
            try requireCurrentReaderLengthLocked(closeAfterUnlock: &closeReaderAfterUnlock)
            let count = Int(min(UInt64(chunkLimit), totalByteCount - offset))
            guard let data = try reader.readSlice(at: offset, length: count), data.count == count else {
                throw ExtractionCursorError.shortRead
            }
            hasher.update(data: data)
            offset += UInt64(count)
        }
        try requireCurrentReaderLengthLocked(closeAfterUnlock: &closeReaderAfterUnlock)
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    func cursorSourcePath(_ identifier: ExtractionCursorIdentifier) -> ExtractionRelativePath? {
        lock.lock(); defer { lock.unlock() }
        guard state == .active, let cursor = cursorStates[identifier.value],
              let entry = committedFiles[cursor.entryID], entry.isRegularFile,
              entry.logicalSize == cursor.logicalSize else { return nil }
        return cursor.sourcePath
    }

    func cursorSourceIdentifier(_ identifier: ExtractionCursorIdentifier) -> ExtractionEntryIdentifier? {
        lock.lock(); defer { lock.unlock() }
        guard state == .active, let cursor = cursorStates[identifier.value],
              committedFiles[cursor.entryID] != nil else { return nil }
        return ExtractionEntryIdentifier(sessionID: sessionID, value: cursor.entryID)
    }

    func cursorIsAuthorized(_ identifier: ExtractionCursorIdentifier, validationID: UUID) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard state == .active, validatedInventoryID == validationID,
              let cursor = cursorStates[identifier.value], let entry = committedFiles[cursor.entryID],
              entry.isRegularFile, entry.logicalSize == cursor.logicalSize else { return false }
        return true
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
        if let original = sourceIdentity {
            if original.isFreshOpenedObjectEvidence {
                guard current == original else {
                    closeReaderAfterUnlock = invalidateLocked()
                    throw ExtractionSourceSessionError.sourceIdentityChanged
                }
            } else {
                if let originalIdentifier = original.opaqueIdentifier,
                   current.opaqueIdentifier != originalIdentifier {
                    closeReaderAfterUnlock = invalidateLocked()
                    throw ExtractionSourceSessionError.sourceIdentityChanged
                }
                if let originalLength = original.byteCount, current.byteCount != originalLength {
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
        validatedInventoryID = nil
        validatedInventorySnapshot = nil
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
        let extentCount = Self.cursorExtentCount(for: entry)
        guard cursor.logicalPosition <= entry.logicalSize,
              cursor.extentIndex >= 0, cursor.extentIndex <= extentCount else {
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
        let sourceUpperBound: UInt64
        switch entry {
        case let .iso9660(isoEntry):
            guard let selectedVolume = isoEntry.sourceVolume else { throw ExtractionCursorError.sourceChanged }
            let (volumeBytes, overflow) = UInt64(selectedVolume.volumeSpaceSizeInBlocks)
                .multipliedReportingOverflow(by: 2048)
            guard !overflow else { throw ExtractionCursorError.invalidExtentCoverage }
            sourceUpperBound = min(volumeBytes, availableSource)
        case .udf:
            sourceUpperBound = availableSource
        }

        while remaining > 0 {
            guard !cancellation.isCancelled else { throw ExtractionCursorError.cancelled }
            try requireCurrentReaderLengthLocked(closeAfterUnlock: &closeReaderAfterUnlock)
            while cursor.extentIndex < extentCount,
                  let currentExtent = Self.cursorExtent(for: entry, at: cursor.extentIndex),
                  cursor.extentOffset == currentExtent.byteLength {
                let (nextStart, startOverflow) = cursor.extentLogicalStart.addingReportingOverflow(currentExtent.byteLength)
                guard !startOverflow else { throw ExtractionCursorError.invalidExtentCoverage }
                cursor.extentLogicalStart = nextStart
                cursor.extentIndex += 1
                cursor.extentOffset = 0
            }
            guard cursor.extentIndex < extentCount,
                  let extent = Self.cursorExtent(for: entry, at: cursor.extentIndex) else {
                throw ExtractionCursorError.invalidExtentCoverage
            }
            guard cursor.extentOffset <= extent.byteLength else { throw ExtractionCursorError.invalidExtentCoverage }
            let take = min(remaining, extent.byteLength - cursor.extentOffset)
            guard take > 0, take <= UInt64(requestedBytes) else { throw ExtractionCursorError.invalidExtentCoverage }
            if let extentOffset = extent.sourceOffset {
                let (physical, addOverflow) = extentOffset.addingReportingOverflow(cursor.extentOffset)
                let (physicalEnd, endOverflow) = physical.addingReportingOverflow(take)
                guard !addOverflow, !endOverflow, physicalEnd <= sourceUpperBound else {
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
            } else {
                guard !cancellation.isCancelled else { throw ExtractionCursorError.cancelled }
                guard let zeroCount = Int(exactly: take) else { throw ExtractionCursorError.invalidExtentCoverage }
                output.append(contentsOf: repeatElement(UInt8(0), count: zeroCount))
            }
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
        if let original = sourceIdentity, original.isFreshOpenedObjectEvidence {
            guard let current = reader.currentSourceIdentity, current == original else {
                closeAfterUnlock = invalidateLocked()
                throw ExtractionCursorError.sourceChanged
            }
        }
        if let current = reader.expectedByteCount, current != totalByteCount {
            closeAfterUnlock = invalidateLocked()
            throw ExtractionCursorError.sourceChanged
        }
    }

    private static func cursorExtentCount(for file: TrustedFile) -> Int {
        switch file {
        case let .iso9660(entry): return entry.extents.count
        case let .udf(entry):
            switch entry.allocation {
            case .embedded: return 1
            case let .recorded(extents): return extents.count
            case let .extents(extents): return extents.count
            }
        }
    }

    /// O(1) lookup at the session-owned current extent index. The cursor never rescans
    /// earlier extents as it advances.
    private static func cursorExtent(for file: TrustedFile, at index: Int) -> CursorExtent? {
        guard index >= 0 else { return nil }
        switch file {
        case let .iso9660(entry):
            guard entry.extents.indices.contains(index) else { return nil }
            let extent = entry.extents[index]
            return CursorExtent(byteLength: extent.byteLength, sourceOffset: extent.byteOffset)
        case let .udf(entry):
            switch entry.allocation {
            case let .embedded(byteOffset, byteLength):
                guard index == 0 else { return nil }
                return CursorExtent(byteLength: UInt64(byteLength), sourceOffset: byteOffset)
            case let .recorded(extents):
                guard extents.indices.contains(index) else { return nil }
                let extent = extents[index]
                return CursorExtent(byteLength: UInt64(extent.byteLength), sourceOffset: extent.byteOffset)
            case let .extents(extents):
                guard extents.indices.contains(index) else { return nil }
                switch extents[index] {
                case let .recorded(extent):
                    return CursorExtent(byteLength: UInt64(extent.byteLength), sourceOffset: extent.byteOffset)
                case let .allocatedButUnrecorded(extent):
                    return CursorExtent(byteLength: UInt64(extent.byteLength), sourceOffset: nil)
                case let .unallocated(length):
                    return CursorExtent(byteLength: UInt64(length), sourceOffset: nil)
                }
            }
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

    private static func estimatedRetainedMetadataBytes(for entry: UDFFilesystemEntry) -> UInt64? {
        // Conservative estimate covering retained UDF path components, allocation arrays,
        // ICB/provenance fields, internal dictionary storage and the public inventory copy.
        // This is an estimated metadata budget, not an exact process-memory limit.
        var total: UInt64 = 320
        for component in entry.path {
            guard let text = checkedAdd(UInt64(component.utf8.count), 96),
                  let next = checkedAdd(total, text) else { return nil }
            total = next
        }
        guard let pathBytes = checkedAdd(UInt64(entry.pathString.utf8.count), 96),
              let withPath = checkedAdd(total, pathBytes) else { return nil }
        total = withPath
        let extentCount: UInt64
        switch entry.allocation {
        case .embedded:
            extentCount = 1
            guard let next = checkedAdd(total, 64) else { return nil }
            total = next
        case let .recorded(extents):
            extentCount = UInt64(extents.count)
        case let .extents(extents):
            extentCount = UInt64(extents.count)
        }
        let (extentCost, overflow) = extentCount.multipliedReportingOverflow(by: 144)
        guard !overflow, let next = checkedAdd(total, extentCost) else { return nil }
        return next
    }

    private static func estimatedRetainedMetadataBytes(for diagnostics: [String]) -> UInt64? {
        var total: UInt64 = 128
        for diagnostic in diagnostics {
            guard let cost = checkedAdd(UInt64(diagnostic.utf8.count), 96),
                  let next = checkedAdd(total, cost) else { return nil }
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
