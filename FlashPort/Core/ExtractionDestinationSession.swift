import CryptoKit
import Foundation
#if canImport(Darwin)
import Darwin
#endif

enum ExtractionDestinationError: Error, Equatable, Sendable {
    case accessDenied
    case coordination(domain: String, code: Int, message: String)
    case cancelled
    case invalidated
    case unsafePath(String)
    case rootReplaced
    case mountChanged(String)
    case occupied(String)
    case unsupported(String)
    case system(operation: String, relativePath: String?, code: Int32, message: String)
    case cleanupIncomplete(String)
}

struct ExtractionProbeReport: Equatable, Sendable {
    enum Outcome: String, Equatable, Sendable { case passed, failed, cancelled, cleanupIncomplete }
    enum FailureKind: String, Equatable, Sendable {
        case unsupportedCapability, permissionFailure, conflict, readOnly, insufficientSpace, possibleDeviceLoss, ioFailure
    }
    let outcome: Outcome
    let progress: String
    let diagnostics: [String]
    let failureKind: FailureKind?
    let destinationSessionID: UUID?
    var copyableDiagnostics: String { diagnostics.joined(separator: "\n") }

    init(outcome: Outcome, progress: String, diagnostics: [String], failureKind: FailureKind? = nil,
         destinationSessionID: UUID? = nil) {
        self.outcome = outcome
        self.progress = progress
        self.diagnostics = diagnostics
        self.failureKind = failureKind
        self.destinationSessionID = destinationSessionID
    }
}

enum ExtractionDestinationCoordinationMode: Sendable, Equatable { case read, write }
protocol ExtractionDestinationCoordinating: Sendable {
    func coordinate(_ url: URL, mode: ExtractionDestinationCoordinationMode, accessor: (URL) -> Void) -> NSError?
    func cancel()
    func freshCoordinatorForCleanup() -> ExtractionDestinationCoordinating
}
extension ExtractionDestinationCoordinating {
    func freshCoordinatorForCleanup() -> ExtractionDestinationCoordinating { self }
}

final class SystemExtractionDestinationCoordinator: ExtractionDestinationCoordinating, @unchecked Sendable {
    private let coordinator = NSFileCoordinator(filePresenter: nil)
    func coordinate(_ url: URL, mode: ExtractionDestinationCoordinationMode, accessor: (URL) -> Void) -> NSError? {
        var error: NSError?
        switch mode {
        case .read:
            coordinator.coordinate(readingItemAt: url, options: [], error: &error, byAccessor: accessor)
        case .write:
            coordinator.coordinate(writingItemAt: url, options: .forMerging, error: &error, byAccessor: accessor)
        }
        return error
    }
    func cancel() { coordinator.cancel() }
    func freshCoordinatorForCleanup() -> ExtractionDestinationCoordinating { SystemExtractionDestinationCoordinator() }
}

/// Narrow descriptor operations keep descriptors private to the session and permit focused syscall-failure tests.
protocol ExtractionDestinationFileOperations: Sendable {
    func openRoot(_ path: String) -> Int32
    func close(_ descriptor: Int32)
    func closeChecked(_ descriptor: Int32) -> Int32
    func statDescriptor(_ descriptor: Int32, _ value: inout stat) -> Int32
    func statVolume(_ descriptor: Int32, _ value: inout statvfs) -> Int32
    func openDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32
    func openFileReadOnly(_ name: String, relativeTo descriptor: Int32) -> Int32
    func statEntry(_ name: String, relativeTo descriptor: Int32, _ value: inout stat) -> Int32
    func createDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32
    func createExclusiveFile(_ name: String, relativeTo descriptor: Int32) -> Int32
    func write(_ descriptor: Int32, bytes: UnsafeRawPointer, count: Int) -> Int
    func synchronize(_ descriptor: Int32) -> Int32
    func read(_ descriptor: Int32, bytes: UnsafeMutableRawPointer, count: Int) -> Int
    func removeFile(_ name: String, relativeTo descriptor: Int32) -> Int32
    func removeDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32
}
extension ExtractionDestinationFileOperations {
    func closeChecked(_ descriptor: Int32) -> Int32 { close(descriptor); return 0 }
}

struct SystemExtractionDestinationFileOperations: ExtractionDestinationFileOperations {
    func openRoot(_ path: String) -> Int32 {
        #if canImport(Darwin)
        return open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        #else
        return -1
        #endif
    }
    func close(_ descriptor: Int32) {
        _ = closeChecked(descriptor)
    }
    func closeChecked(_ descriptor: Int32) -> Int32 {
        #if canImport(Darwin)
        return Darwin.close(descriptor)
        #else
        return -1
        #endif
    }
    func statDescriptor(_ descriptor: Int32, _ value: inout stat) -> Int32 {
        #if canImport(Darwin)
        return fstat(descriptor, &value)
        #else
        return -1
        #endif
    }
    func statVolume(_ descriptor: Int32, _ value: inout statvfs) -> Int32 {
        #if canImport(Darwin)
        return fstatvfs(descriptor, &value)
        #else
        return -1
        #endif
    }
    func openDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32 {
        #if canImport(Darwin)
        return name.withCString { openat(descriptor, $0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) }
        #else
        return -1
        #endif
    }
    func openFileReadOnly(_ name: String, relativeTo descriptor: Int32) -> Int32 {
        #if canImport(Darwin)
        return name.withCString { openat(descriptor, $0, O_RDONLY | O_NOFOLLOW | O_CLOEXEC) }
        #else
        return -1
        #endif
    }
    func statEntry(_ name: String, relativeTo descriptor: Int32, _ value: inout stat) -> Int32 {
        #if canImport(Darwin)
        return name.withCString { fstatat(descriptor, $0, &value, AT_SYMLINK_NOFOLLOW) }
        #else
        return -1
        #endif
    }
    func createDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32 {
        #if canImport(Darwin)
        return name.withCString { mkdirat(descriptor, $0, mode_t(S_IRWXU)) }
        #else
        return -1
        #endif
    }
    func createExclusiveFile(_ name: String, relativeTo descriptor: Int32) -> Int32 {
        #if canImport(Darwin)
        return name.withCString { openat(descriptor, $0, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(S_IRUSR | S_IWUSR)) }
        #else
        return -1
        #endif
    }
    func write(_ descriptor: Int32, bytes: UnsafeRawPointer, count: Int) -> Int {
        #if canImport(Darwin)
        return Darwin.write(descriptor, bytes, count)
        #else
        return -1
        #endif
    }
    func synchronize(_ descriptor: Int32) -> Int32 {
        #if canImport(Darwin)
        return fsync(descriptor)
        #else
        return -1
        #endif
    }
    func read(_ descriptor: Int32, bytes: UnsafeMutableRawPointer, count: Int) -> Int {
        #if canImport(Darwin)
        return Darwin.read(descriptor, bytes, count)
        #else
        return -1
        #endif
    }
    func removeFile(_ name: String, relativeTo descriptor: Int32) -> Int32 {
        #if canImport(Darwin)
        return name.withCString { unlinkat(descriptor, $0, 0) }
        #else
        return -1
        #endif
    }
    func removeDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32 {
        #if canImport(Darwin)
        return name.withCString { unlinkat(descriptor, $0, AT_REMOVEDIR) }
        #else
        return -1
        #endif
    }
}

/// One serialized, security-scoped destination operation. Descriptors exist only inside a
/// coordinated accessor; no descriptor or unrestricted write capability escapes this type.
final class ExtractionDestinationSession {
    private struct Identity: Equatable { let device: dev_t; let inode: ino_t }
    private let lock = NSLock()
    private let operationCondition = NSCondition()
    private var operationInProgress = false
    private let destination: SelectedDestination
    private let security: SecurityScopedAccessing
    private let coordinator: ExtractionDestinationCoordinating
    private let operations: ExtractionDestinationFileOperations
    private var identity: Identity?
    private var active = true
    /// After an ordinary operation failure, only identity-checked cleanup is allowed.
    private var cleanupOnly = false
    private var didStopScope = false
    let sessionID = UUID()
    var destinationURL: URL { destination.url }

    init(destination: SelectedDestination,
         securityAccess: SecurityScopedAccessing = SystemSecurityScopedAccess(),
         coordinator: ExtractionDestinationCoordinating = SystemExtractionDestinationCoordinator(),
         operations: ExtractionDestinationFileOperations = SystemExtractionDestinationFileOperations(),
         cancellation: InspectionCancellationToken = InspectionCancellationToken()) throws {
        self.destination = destination
        self.security = securityAccess
        self.coordinator = coordinator
        self.operations = operations
        guard destination.url.isFileURL else { throw ExtractionDestinationError.unsupported("Destination is not a local file URL.") }
        guard securityAccess.startAccessing(destination.url) else { throw ExtractionDestinationError.accessDenied }
        do {
            guard !cancellation.isCancelled else { throw ExtractionDestinationError.cancelled }
            let cancellationRegistration = cancellation.addCancelHandler { [coordinator] in coordinator.cancel() }
            defer { cancellation.removeCancelHandler(cancellationRegistration) }
            let found: Identity? = try Self.coordinate(destination.url, coordinator: coordinator, cancellation: cancellation) { url in
                let fd = try Self.openRoot(url, operations: operations, relativePath: "")
                defer { operations.close(fd) }
                var info = stat()
                try Self.check(operations.statDescriptor(fd, &info), operation: "fstat", path: nil)
                guard (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR) else { throw ExtractionDestinationError.unsupported("Selected destination is not a directory.") }
                return Identity(device: info.st_dev, inode: info.st_ino)
            }
            guard let found else { throw ExtractionDestinationError.coordination(domain: "FlashPort", code: 0, message: "Directory accessor was not entered.") }
            identity = found
        } catch {
            securityAccess.stopAccessing(destination.url)
            didStopScope = true
            throw error
        }
    }

    deinit { invalidate() }

    func invalidate() {
        operationCondition.lock()
        while operationInProgress { operationCondition.wait() }
        operationInProgress = true
        operationCondition.unlock()
        defer {
            operationCondition.lock()
            operationInProgress = false
            operationCondition.broadcast()
            operationCondition.unlock()
        }
        lock.lock()
        let stop = active && !didStopScope
        active = false
        if stop { didStopScope = true }
        lock.unlock()
        if stop { security.stopAccessing(destination.url) }
    }

    func existingPlannedPaths(_ paths: [ExtractionRelativePath], cancellation: InspectionCancellationToken) throws -> [String] {
        try withRoot(mode: .read, cancellation: cancellation) { root in
            var rootInfo = stat()
            try Self.check(operations.statDescriptor(root, &rootInfo), operation: "fstat", path: nil)
            var existing: [String] = []
            for path in paths {
                if cancellation.isCancelled { throw ExtractionDestinationError.cancelled }
                var parent = root
                var ownsParent = false
                defer { if ownsParent { operations.close(parent) } }
                for (index, component) in path.components.enumerated() {
                    guard Self.isSafeComponent(component) else { throw ExtractionDestinationError.unsafePath(path.value) }
                    var info = stat()
                    let result = operations.statEntry(component, relativeTo: parent, &info)
                    let statError = errno
                    if result != 0 {
                        if statError == ENOENT { break }
                        throw Self.system("fstatat", path.value, statError)
                    }
                    guard (info.st_mode & mode_t(S_IFMT)) != mode_t(S_IFLNK) else { throw ExtractionDestinationError.unsafePath(path.value) }
                    guard info.st_dev == rootInfo.st_dev else { throw ExtractionDestinationError.mountChanged(path.value) }
                    if index == path.components.count - 1 { existing.append(path.value); break }
                    guard (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR) else { throw ExtractionDestinationError.unsafePath(path.value) }
                    let next = try Self.openDirectory(component, relativeTo: parent, operations: operations, path: path.value)
                    var openedInfo = stat()
                    do {
                        try Self.check(operations.statDescriptor(next, &openedInfo), operation: "fstat", path: path.value)
                        guard openedInfo.st_dev == rootInfo.st_dev else { throw ExtractionDestinationError.mountChanged(path.value) }
                        guard openedInfo.st_ino == info.st_ino else { throw ExtractionDestinationError.rootReplaced }
                    } catch {
                        operations.close(next)
                        throw error
                    }
                    if ownsParent { operations.close(parent) }
                    parent = next
                    ownsParent = true
                }
            }
            return existing
        }
    }

    /// Streams one regular file under a single coordinated root window. No descriptor escapes
    /// this method, and each source chunk remains bounded by `maximumChunkBytes`.
    func writeSequentialFile(at path: ExtractionRelativePath, expectedByteCount: UInt64,
                             journal: ExtractionOwnershipJournal, maximumChunkBytes: Int,
                             maximumPathDepth: Int, maximumPathLength: Int,
                             cancellation: InspectionCancellationToken,
                             onBytesWritten: ((UInt64) -> Void)? = nil,
                             nextChunk: () throws -> ExtractionCursorChunk) throws -> ExtractionWrittenFile {
        guard journal.destinationSessionID == sessionID else { throw ExtractionDestinationError.invalidated }
        guard maximumChunkBytes > 0, maximumChunkBytes <= 64 * 1024 else {
            throw ExtractionDestinationError.unsupported("Source chunk limit must be between 1 byte and 64 KiB.")
        }
        guard !path.components.isEmpty, path.depth <= maximumPathDepth, path.utf8Length <= maximumPathLength,
              path.components.allSatisfy(Self.isSafeComponent) else {
            throw ExtractionDestinationError.unsafePath(path.value)
        }
        return try withRoot(mode: .write, cancellation: cancellation) { root in
            var rootInfo = stat()
            try Self.check(operations.statDescriptor(root, &rootInfo), operation: "fstat", path: nil)
            let parentResult = try openOrCreateOwnedParent(path.components, root: root, rootDevice: rootInfo.st_dev,
                journal: journal, cancellation: cancellation)
            let parent = parentResult.descriptor
            defer { if parentResult.ownsDescriptor { operations.close(parent) } }
            let leaf = path.components[path.components.count - 1]
            guard Self.isSafeComponent(leaf) else { throw ExtractionDestinationError.unsafePath(path.value) }
            let recordID = try journal.reserve(path: path, kind: .regularFile, expectedByteCount: expectedByteCount)
            let descriptor = operations.createExclusiveFile(leaf, relativeTo: parent)
            let createError = errno
            guard descriptor >= 0 else {
                if createError == EINTR { try journal.markUncertain(recordID) }
                else { try journal.markNotCreated(recordID) }
                throw Self.system("openat(O_CREAT|O_EXCL|O_NOFOLLOW)", path.value, createError)
            }
            var fileDescriptor: Int32? = descriptor
            do {
                try journal.markCreated(recordID)
                let initialFileState = try Self.validatedFileState(descriptor: descriptor, parent: parent, leaf: leaf,
                    rootDevice: rootInfo.st_dev, path: path.value, operations: operations)
                try journal.markProvisional(recordID, identity: initialFileState.identity, bytesWritten: 0)

                var written: UInt64 = 0
                var hasher = SHA256()
                var reachedEOF = false
                while !reachedEOF {
                    if cancellation.isCancelled { throw ExtractionDestinationError.cancelled }
                    let chunk = try nextChunk()
                    guard chunk.logicalOffset == written, chunk.data.count <= maximumChunkBytes,
                          chunk.data.count > 0 || chunk.isEOF else {
                        throw ExtractionDestinationError.system(operation: "source cursor contract", relativePath: path.value,
                            code: EIO, message: "Source returned an empty, oversized, or non-sequential chunk.")
                    }
                    let (nextWritten, overflow) = written.addingReportingOverflow(UInt64(chunk.data.count))
                    guard !overflow, nextWritten <= expectedByteCount else {
                        throw ExtractionDestinationError.system(operation: "byte count", relativePath: path.value,
                            code: EOVERFLOW, message: "Source bytes exceed the declared file size.")
                    }
                    var offset = 0
                    while offset < chunk.data.count {
                        if cancellation.isCancelled { throw ExtractionDestinationError.cancelled }
                        let result = chunk.data.withUnsafeBytes { raw -> Int in
                            guard let base = raw.baseAddress else { return -1 }
                            return operations.write(descriptor, bytes: base.advanced(by: offset), count: chunk.data.count - offset)
                        }
                        let writeError = result < 0 ? errno : 0
                        if result < 0 && writeError == EINTR { continue }
                        guard result > 0, result <= chunk.data.count - offset else {
                            throw Self.system("write", path.value, result == 0 ? EIO : (result < 0 ? writeError : EIO))
                        }
                        offset += result
                        // Keep the journal's partial byte count current even if the next
                        // write call fails before the source chunk has been fully consumed.
                        let partialWritten = written + UInt64(offset)
                        try journal.updateBytesWritten(recordID, bytesWritten: partialWritten)
                        onBytesWritten?(partialWritten)
                    }
                    if !chunk.data.isEmpty { hasher.update(data: chunk.data) }
                    written = nextWritten
                    try journal.updateBytesWritten(recordID, bytesWritten: written)
                    onBytesWritten?(written)
                    reachedEOF = chunk.isEOF
                }
                guard written == expectedByteCount else {
                    throw ExtractionDestinationError.system(operation: "byte count", relativePath: path.value,
                        code: EIO, message: "Source ended before the declared file size.")
                }
                if cancellation.isCancelled { throw ExtractionDestinationError.cancelled }
                while true {
                    if cancellation.isCancelled { throw ExtractionDestinationError.cancelled }
                    let syncResult = operations.synchronize(descriptor)
                    let syncError = syncResult == 0 ? 0 : errno
                    if syncResult != 0 && syncError == EINTR { continue }
                    guard syncResult == 0 else { throw Self.system("fsync", path.value, syncError) }
                    break
                }
                // FAT-family files may receive a new inode at sync. Accept the transition only
                // when fstat on this still-open descriptor agrees with a no-follow fstatat.
                let synchronizedFileState = try Self.validatedFileState(descriptor: descriptor, parent: parent,
                    leaf: leaf, rootDevice: rootInfo.st_dev, expectedSize: expectedByteCount,
                    path: path.value, operations: operations)
                try journal.markSynchronized(recordID, identity: synchronizedFileState.identity,
                                             bytesWritten: synchronizedFileState.byteCount)
                let closeResult = operations.closeChecked(descriptor)
                let closeError = closeResult == 0 ? 0 : errno
                fileDescriptor = nil
                guard closeResult == 0 else { throw Self.system("close", path.value, closeError) }
                let digest = hasher.finalize().map { String(format: "%02x", $0) }.joined()
                return ExtractionWrittenFile(path: path, byteCount: written, incrementalSHA256: digest,
                                             isIndependentReadbackVerification: false)
            } catch {
                if let stillOpen = fileDescriptor {
                    let record = journal.record(at: path)
                    let recordedBytes = record?.bytesWritten ?? 0
                    if synchronizeFailurePath(descriptor: stillOpen, path: path, journal: journal,
                                              recordedByteCount: recordedBytes) {
                        do {
                            let current = try Self.validatedFileState(descriptor: stillOpen, parent: parent,
                                leaf: leaf, rootDevice: rootInfo.st_dev, expectedSize: recordedBytes,
                                path: path.value, operations: operations)
                            if let previous = record.flatMap({ Self.identity(from: $0.state) }),
                               previous != current.identity {
                                journal.recordDiagnostic("Failure-path synchronization confirmed an identity transition at \(path.value): device=\(previous.device), inode=\(previous.inode) to device=\(current.identity.device), inode=\(current.identity.inode); partial bytes=\(current.byteCount).")
                            } else {
                                journal.recordDiagnostic("Failure-path synchronization confirmed descriptor/path ownership at \(path.value); partial bytes=\(current.byteCount).")
                            }
                            try journal.markProvisional(recordID, identity: current.identity,
                                                        bytesWritten: current.byteCount)
                        } catch {
                            journal.recordDiagnostic("Failure-path identity validation failed; ownership remains uncertain: \(String(describing: error))")
                            try? journal.markUncertain(recordID)
                        }
                    } else {
                        try? journal.markUncertain(recordID)
                    }
                    let closeResult = operations.closeChecked(stillOpen)
                    let closeError = closeResult == 0 ? 0 : errno
                    fileDescriptor = nil
                    if closeResult != 0 {
                        throw ExtractionDestinationError.system(operation: "close after failure", relativePath: path.value,
                            code: closeError, message: "Original operation failed (\(String(describing: error))); close also failed.")
                    }
                }
                throw error
            }
        }
    }

    /// A failure path must flush the operation-owned descriptor even when the caller's
    /// cancellation token is already cancelled. Repeated interruption is bounded so a
    /// broken provider cannot hold cleanup forever.
    private func synchronizeFailurePath(descriptor: Int32, path: ExtractionRelativePath,
                                        journal: ExtractionOwnershipJournal,
                                        recordedByteCount: UInt64) -> Bool {
        journal.recordDiagnostic("Failure-path synchronization started for \(path.value); recorded partial bytes=\(recordedByteCount).")
        var interruptedAttempts = 0
        while interruptedAttempts < 16 {
            let result = operations.synchronize(descriptor)
            let syncError = result == 0 ? 0 : errno
            if result == 0 {
                journal.recordDiagnostic("Failure-path fsync succeeded after \(interruptedAttempts) EINTR retry(s).")
                return true
            }
            if syncError == EINTR {
                interruptedAttempts += 1
                continue
            }
            journal.recordDiagnostic("Failure-path fsync failed with errno \(syncError); ownership identity was not refreshed.")
            return false
        }
        journal.recordDiagnostic("Failure-path fsync remained interrupted after 16 attempts; ownership identity was not refreshed.")
        return false
    }

    /// Exclusively creates and journals one inventory directory. Existing directories are never
    /// adopted; parent directories must already be journaled by this extraction operation.
    func createOwnedDirectory(at path: ExtractionRelativePath, journal: ExtractionOwnershipJournal,
                              maximumPathDepth: Int, maximumPathLength: Int,
                              cancellation: InspectionCancellationToken) throws {
        guard journal.destinationSessionID == sessionID else { throw ExtractionDestinationError.invalidated }
        guard !path.components.isEmpty, path.depth <= maximumPathDepth, path.utf8Length <= maximumPathLength,
              path.components.allSatisfy(Self.isSafeComponent) else {
            throw ExtractionDestinationError.unsafePath(path.value)
        }
        try withRoot(mode: .write, cancellation: cancellation) { root in
            if cancellation.isCancelled { throw ExtractionDestinationError.cancelled }
            var rootInfo = stat()
            try Self.check(operations.statDescriptor(root, &rootInfo), operation: "fstat", path: nil)
            let parentResult = try openOrCreateOwnedParent(path.components, root: root, rootDevice: rootInfo.st_dev,
                journal: journal, cancellation: cancellation)
            let parent = parentResult.descriptor
            var ownsParent = parentResult.ownsDescriptor
            defer { if ownsParent { operations.close(parent) } }
            let leaf = path.components[path.components.count - 1]
            guard Self.isSafeComponent(leaf), journal.record(at: path) == nil else {
                throw ExtractionDestinationError.occupied(path.value)
            }
            let recordID = try journal.reserve(path: path, kind: .directory)
            let createResult = operations.createDirectory(leaf, relativeTo: parent)
            let createError = createResult == 0 ? 0 : errno
            guard createResult == 0 else {
                if createError == EINTR { try journal.markUncertain(recordID) }
                else { try journal.markNotCreated(recordID) }
                throw Self.system("mkdirat", path.value, createError)
            }
            try journal.markCreated(recordID)
            var entryInfo = stat()
            let statResult = operations.statEntry(leaf, relativeTo: parent, &entryInfo)
            let statError = statResult == 0 ? 0 : errno
            guard statResult == 0, entryInfo.st_dev == rootInfo.st_dev,
                  (entryInfo.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR) else {
                try? journal.markUncertain(recordID)
                throw statResult == 0 ? ExtractionDestinationError.mountChanged(path.value)
                    : Self.system("fstatat created directory", path.value, statError)
            }
            let identity = ExtractionOwnedIdentity(device: UInt64(entryInfo.st_dev), inode: UInt64(entryInfo.st_ino))
            try journal.markProvisional(recordID, identity: identity)

            let opened = try Self.openDirectory(leaf, relativeTo: parent, operations: operations, path: path.value)
            var openedInfo = stat()
            let openedResult = operations.statDescriptor(opened, &openedInfo)
            let openedError = openedResult == 0 ? 0 : errno
            guard openedResult == 0, openedInfo.st_dev == entryInfo.st_dev, openedInfo.st_ino == entryInfo.st_ino,
                  (openedInfo.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR) else {
                operations.close(opened)
                try? journal.markUncertain(recordID)
                throw openedResult == 0 ? ExtractionDestinationError.rootReplaced
                    : Self.system("fstat opened created directory", path.value, openedError)
            }
            let closeResult = operations.closeChecked(opened)
            let closeError = closeResult == 0 ? 0 : errno
            guard closeResult == 0 else { throw Self.system("close created directory", path.value, closeError) }
            if ownsParent {
                let parentCloseResult = operations.closeChecked(parent)
                let parentCloseError = parentCloseResult == 0 ? 0 : errno
                ownsParent = false
                guard parentCloseResult == 0 else { throw Self.system("close directory parent", path.value, parentCloseError) }
            }
        }
    }

    /// Removes only journaled operation-owned entries, in reverse creation order. Cancellation
    /// is deliberately ignored here. This does not provide atomic protection from hostile renames.
    func cleanupOwnedEntries(using journal: ExtractionOwnershipJournal) -> ExtractionCleanupOutcome {
        guard journal.destinationSessionID == sessionID else {
            return .incomplete(removedPartialFileCount: 0, remainingPartialFileCount: nil,
                message: "Ownership journal does not belong to this destination session; no cleanup was attempted.")
        }
        let records = journal.snapshot()
        let candidates = records.filter { $0.state != .notCreated && $0.state != .removed }
        guard !candidates.isEmpty else { return .completed(removedPartialFileCount: 0) }
        var removedFiles: UInt64 = 0
        var issues: [String] = []
        var issueCount = 0
        func recordIssue(_ message: String) {
            issueCount += 1
            journal.recordDiagnostic("Cleanup: \(message)")
            if issues.count < 64 { issues.append(String(message.prefix(512))) }
        }
        do {
            try withRoot(mode: .write, cancellation: InspectionCancellationToken(), cleanup: true) { root in
                var rootInfo = stat()
                try Self.check(operations.statDescriptor(root, &rootInfo), operation: "fstat", path: nil)
                for record in candidates.reversed() {
                    guard Self.isSafeComponent(record.path.components.last ?? "") else {
                        recordIssue("Unsafe journal path was left untouched: \(record.path.value)")
                        continue
                    }
                    let identity: ExtractionOwnedIdentity
                    switch record.state {
                    case .provisional(let value), .synchronized(let value): identity = value
                    case .creationPending, .ownershipUncertain:
                        recordIssue("Ownership is uncertain; entry was left untouched: \(record.path.value)")
                        continue
                    case .notCreated, .removed: continue
                    }
                    let parent: (descriptor: Int32, ownsDescriptor: Bool)
                    do {
                        parent = try openExistingParent(record.path.components, root: root,
                            rootDevice: rootInfo.st_dev, journal: journal)
                    } catch {
                        recordIssue("Owned parent identity could not be re-established: \(record.path.value)")
                        continue
                    }
                    defer { if parent.ownsDescriptor { operations.close(parent.descriptor) } }
                    let leaf = record.path.components[record.path.components.count - 1]
                    var entryInfo = stat()
                    let statResult = operations.statEntry(leaf, relativeTo: parent.descriptor, &entryInfo)
                    let statError = errno
                    if statResult != 0 && statError == ENOENT {
                        try journal.markRemoved(record.id)
                        continue
                    }
                    guard statResult == 0, entryInfo.st_dev == rootInfo.st_dev,
                          ExtractionOwnedIdentity(device: UInt64(entryInfo.st_dev), inode: UInt64(entryInfo.st_ino)) == identity,
                          (entryInfo.st_mode & mode_t(S_IFMT)) == (record.kind == .directory ? mode_t(S_IFDIR) : mode_t(S_IFREG)) else {
                        recordIssue("Entry identity or type changed; entry was left untouched: \(record.path.value)")
                        continue
                    }
                    if record.kind == .directory {
                        var finalInfo = stat()
                        let finalResult = operations.statEntry(leaf, relativeTo: parent.descriptor, &finalInfo)
                        let finalError = finalResult == 0 ? 0 : errno
                        guard finalResult == 0, finalError == 0,
                              ExtractionOwnedIdentity(device: UInt64(finalInfo.st_dev), inode: UInt64(finalInfo.st_ino)) == identity,
                              (finalInfo.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR) else {
                            recordIssue("Directory identity changed before removal: \(record.path.value)")
                            continue
                        }
                    } else {
                        var finalInfo = stat()
                        let finalResult = operations.statEntry(leaf, relativeTo: parent.descriptor, &finalInfo)
                        let finalError = finalResult == 0 ? 0 : errno
                        guard finalResult == 0, finalError == 0,
                              ExtractionOwnedIdentity(device: UInt64(finalInfo.st_dev), inode: UInt64(finalInfo.st_ino)) == identity,
                              (finalInfo.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG) else {
                            recordIssue("File identity changed immediately before removal: \(record.path.value)")
                            continue
                        }
                    }
                    let removeResult = record.kind == .directory
                        ? operations.removeDirectory(leaf, relativeTo: parent.descriptor)
                        : operations.removeFile(leaf, relativeTo: parent.descriptor)
                    let removeError = removeResult == 0 ? 0 : errno
                    guard removeResult == 0 else {
                        recordIssue("Removal failed for \(record.path.value) (errno \(removeError)); entry was not recursively removed.")
                        continue
                    }
                    var absentInfo = stat()
                    let absentResult = operations.statEntry(leaf, relativeTo: parent.descriptor, &absentInfo)
                    let absentError = errno
                    guard absentResult != 0, absentError == ENOENT else {
                        recordIssue("Removal could not be verified for \(record.path.value).")
                        continue
                    }
                    try journal.markRemoved(record.id)
                    if record.kind == .regularFile { removedFiles += 1 }
                }
            }
        } catch {
            recordIssue("Coordinated cleanup failed: \(String(describing: error))")
        }
        if issueCount > issues.count {
            issues.append("\(issueCount - issues.count) additional cleanup issue(s) were recorded in the ownership journal.")
        }
        if issues.isEmpty { return .completed(removedPartialFileCount: removedFiles) }
        let remainingFiles = journal.snapshot().filter { $0.kind == .regularFile && $0.state != .removed && $0.state != .notCreated }.count
        let recentDiagnostics = journal.diagnosticSnapshot().suffix(4).joined(separator: "; ")
        let detail = issues.joined(separator: "; ")
        let message = recentDiagnostics.isEmpty ? detail : "\(detail); ownership diagnostics: \(recentDiagnostics)"
        return .incomplete(removedPartialFileCount: removedFiles, remainingPartialFileCount: UInt64(remainingFiles),
            message: String(decoding: message.utf8.prefix(8 * 1024), as: UTF8.self))
    }

    private func openOrCreateOwnedParent(_ components: [String], root: Int32, rootDevice: dev_t,
                                         journal: ExtractionOwnershipJournal,
                                         cancellation: InspectionCancellationToken) throws -> (descriptor: Int32, ownsDescriptor: Bool) {
        guard components.count > 1 else { return (root, false) }
        var current = root
        var ownsCurrent = false
        func closeCurrent() {
            guard ownsCurrent else { return }
            operations.close(current)
            ownsCurrent = false
        }
        defer { closeCurrent() }
        var prefix: [String] = []
        for component in components.dropLast() {
            if cancellation.isCancelled { throw ExtractionDestinationError.cancelled }
            guard Self.isSafeComponent(component) else { throw ExtractionDestinationError.unsafePath(component) }
            prefix.append(component)
            let prefixPath = try ExtractionRelativePath(prefix.joined(separator: "/"))
            var info = stat()
            let statResult = operations.statEntry(component, relativeTo: current, &info)
            let statError = errno
            let journalRecord = journal.record(at: prefixPath)
            if statResult != 0 && statError == ENOENT {
                if journalRecord != nil {
                    throw ExtractionDestinationError.cleanupIncomplete("Previously owned parent disappeared: \(prefixPath.value)")
                }
                let recordID = try journal.reserve(path: prefixPath, kind: .directory)
                let created = operations.createDirectory(component, relativeTo: current)
                let createError = created == 0 ? 0 : errno
                guard created == 0 else {
                    if createError == EINTR { try journal.markUncertain(recordID) }
                    else { try journal.markNotCreated(recordID) }
                    throw Self.system("mkdirat", prefixPath.value, createError)
                }
                try journal.markCreated(recordID)
                let entryResult = operations.statEntry(component, relativeTo: current, &info)
                let entryError = entryResult == 0 ? 0 : errno
                guard entryResult == 0, info.st_dev == rootDevice,
                      (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR) else {
                    try? journal.markUncertain(recordID)
                    throw entryResult == 0 ? ExtractionDestinationError.mountChanged(prefixPath.value)
                        : Self.system("fstatat after mkdirat", prefixPath.value, entryError)
                }
                let identity = ExtractionOwnedIdentity(device: UInt64(info.st_dev), inode: UInt64(info.st_ino))
                try journal.markProvisional(recordID, identity: identity)
                let opened = try Self.openDirectory(component, relativeTo: current, operations: operations, path: prefixPath.value)
                var openedInfo = stat()
                let openedResult = operations.statDescriptor(opened, &openedInfo)
                let openedError = openedResult == 0 ? 0 : errno
                guard openedResult == 0, openedInfo.st_dev == info.st_dev, openedInfo.st_ino == info.st_ino else {
                    operations.close(opened)
                    try? journal.markUncertain(recordID)
                    throw openedResult == 0 ? ExtractionDestinationError.rootReplaced
                        : Self.system("fstat opened directory", prefixPath.value, openedError)
                }
                closeCurrent()
                current = opened
                ownsCurrent = true
                continue
            }
            guard statResult == 0, let journalRecord,
                  journalRecord.kind == .directory,
                  let expected = Self.identity(from: journalRecord.state),
                  expected == ExtractionOwnedIdentity(device: UInt64(info.st_dev), inode: UInt64(info.st_ino)),
                  info.st_dev == rootDevice, (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR) else {
                if statResult == 0 { throw ExtractionDestinationError.occupied(prefixPath.value) }
                throw Self.system("fstatat parent", prefixPath.value, statError)
            }
            let opened = try Self.openDirectory(component, relativeTo: current, operations: operations, path: prefixPath.value)
            var openedInfo = stat()
            let openedResult = operations.statDescriptor(opened, &openedInfo)
            let openedError = openedResult == 0 ? 0 : errno
            guard openedResult == 0, openedInfo.st_dev == info.st_dev, openedInfo.st_ino == info.st_ino else {
                operations.close(opened)
                throw openedResult == 0 ? ExtractionDestinationError.rootReplaced
                    : Self.system("fstat opened owned directory", prefixPath.value, openedError)
            }
            closeCurrent()
            current = opened
            ownsCurrent = true
        }
        let result = (current, ownsCurrent)
        ownsCurrent = false
        return result
    }

    private func openExistingParent(_ components: [String], root: Int32, rootDevice: dev_t,
                                    journal: ExtractionOwnershipJournal) throws -> (descriptor: Int32, ownsDescriptor: Bool) {
        guard components.count > 1 else { return (root, false) }
        var current = root
        var ownsCurrent = false
        func closeCurrent() {
            guard ownsCurrent else { return }
            operations.close(current)
            ownsCurrent = false
        }
        defer { closeCurrent() }
        var prefix: [String] = []
        for component in components.dropLast() {
            guard Self.isSafeComponent(component) else { throw ExtractionDestinationError.unsafePath(component) }
            prefix.append(component)
            let prefixPath = try ExtractionRelativePath(prefix.joined(separator: "/"))
            guard let record = journal.record(at: prefixPath), record.kind == .directory,
                  let expected = Self.identity(from: record.state) else {
                throw ExtractionDestinationError.cleanupIncomplete("Parent ownership is unavailable: \(prefixPath.value)")
            }
            var entryInfo = stat()
            let statResult = operations.statEntry(component, relativeTo: current, &entryInfo)
            let statError = statResult == 0 ? 0 : errno
            guard statResult == 0, entryInfo.st_dev == rootDevice,
                  ExtractionOwnedIdentity(device: UInt64(entryInfo.st_dev), inode: UInt64(entryInfo.st_ino)) == expected,
                  (entryInfo.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR) else {
                throw statResult == 0 ? ExtractionDestinationError.cleanupIncomplete("Parent identity changed: \(prefixPath.value)")
                    : Self.system("fstatat cleanup parent", prefixPath.value, statError)
            }
            let opened = try Self.openDirectory(component, relativeTo: current, operations: operations, path: prefixPath.value)
            var openedInfo = stat()
            let openedResult = operations.statDescriptor(opened, &openedInfo)
            let openedError = openedResult == 0 ? 0 : errno
            guard openedResult == 0, openedInfo.st_dev == entryInfo.st_dev, openedInfo.st_ino == entryInfo.st_ino else {
                operations.close(opened)
                throw openedResult == 0 ? ExtractionDestinationError.cleanupIncomplete("Opened cleanup parent identity changed.")
                    : Self.system("fstat cleanup parent", prefixPath.value, openedError)
            }
            closeCurrent()
            current = opened
            ownsCurrent = true
        }
        let result = (current, ownsCurrent)
        ownsCurrent = false
        return result
    }

    private static func identity(from state: ExtractionOwnershipState) -> ExtractionOwnedIdentity? {
        switch state {
        case .provisional(let identity), .synchronized(let identity): return identity
        case .creationPending, .ownershipUncertain, .notCreated, .removed: return nil
        }
    }

    private static func validatedFileState(descriptor: Int32, parent: Int32, leaf: String, rootDevice: dev_t,
                                           expectedSize: UInt64? = nil, path: String,
                                           operations: ExtractionDestinationFileOperations) throws
        -> (identity: ExtractionOwnedIdentity, byteCount: UInt64) {
        guard isSafeComponent(leaf) else { throw ExtractionDestinationError.unsafePath(path) }
        var descriptorInfo = stat()
        let descriptorResult = operations.statDescriptor(descriptor, &descriptorInfo)
        let descriptorError = descriptorResult == 0 ? 0 : errno
        guard descriptorResult == 0 else { throw system("fstat", path, descriptorError) }
        var entryInfo = stat()
        let entryResult = operations.statEntry(leaf, relativeTo: parent, &entryInfo)
        let entryError = entryResult == 0 ? 0 : errno
        guard entryResult == 0 else { throw system("fstatat", path, entryError) }
        let descriptorIdentity = ExtractionOwnedIdentity(device: UInt64(descriptorInfo.st_dev), inode: UInt64(descriptorInfo.st_ino))
        let entryIdentity = ExtractionOwnedIdentity(device: UInt64(entryInfo.st_dev), inode: UInt64(entryInfo.st_ino))
        guard descriptorInfo.st_dev == rootDevice, entryInfo.st_dev == rootDevice,
              descriptorIdentity == entryIdentity,
              (descriptorInfo.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG),
              (entryInfo.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG) else {
            throw ExtractionDestinationError.cleanupIncomplete("Open file and no-follow directory entry do not prove the same owned regular file.")
        }
        guard descriptorInfo.st_size >= 0, entryInfo.st_size >= 0,
              descriptorInfo.st_size == entryInfo.st_size else {
            throw ExtractionDestinationError.cleanupIncomplete("Open file and no-follow directory entry do not prove the same actual byte count.")
        }
        let actualByteCount = UInt64(descriptorInfo.st_size)
        if let expectedSize {
            guard actualByteCount == expectedSize else {
                throw ExtractionDestinationError.system(operation: "file size validation", relativePath: path,
                    code: EIO, message: "Open file and no-follow entry sizes do not equal the expected byte count.")
            }
        }
        return (descriptorIdentity, actualByteCount)
    }

    /// Reads the POSIX minimum allocation unit from the coordinated root descriptor.
    /// `f_bsize` is intentionally not used because it describes preferred I/O length.
    func credibleAllocationUnitSize(cancellation: InspectionCancellationToken) throws -> UInt64? {
        try withRoot(mode: .read, cancellation: cancellation) { root in
            var values = statvfs()
            try Self.check(operations.statVolume(root, &values), operation: "fstatvfs", path: nil)
            let raw = UInt64(values.f_frsize)
            guard raw >= 512, raw <= 16 * 1024 * 1024, raw.nonzeroBitCount == 1 else { return nil }
            return raw
        }
    }

    /// Returns the device identity observed from this session's coordinated root.
    /// A later mismatch is reported by `withRoot` before any descriptor-relative work.
    func freshRootDeviceIdentifier(cancellation: InspectionCancellationToken) throws -> String {
        try withRoot(mode: .read, cancellation: cancellation) { root in
            var info = stat()
            try Self.check(operations.statDescriptor(root, &info), operation: "fstat", path: nil)
            return String(info.st_dev)
        }
    }

    /// Independently reads an operation-owned file through no-follow descriptors and
    /// compares its byte count and SHA-256 with the streaming writer's source digest.
    func verifyWrittenFile(at path: ExtractionRelativePath, expectedByteCount: UInt64,
                           expectedSHA256: String, journal: ExtractionOwnershipJournal,
                           cancellation: InspectionCancellationToken) throws -> Bool {
        guard journal.destinationSessionID == sessionID,
              let record = journal.record(at: path), record.kind == .regularFile,
              let expectedIdentity = Self.identity(from: record.state) else { return false }
        return try withRoot(mode: .read, cancellation: cancellation) { root in
            var rootInfo = stat()
            try Self.check(operations.statDescriptor(root, &rootInfo), operation: "fstat", path: nil)
            let parent = try openExistingParent(path.components, root: root,
                rootDevice: rootInfo.st_dev, journal: journal)
            defer { if parent.ownsDescriptor { operations.close(parent.descriptor) } }
            let leaf = path.components[path.components.count - 1]
            var named = stat()
            try Self.check(operations.statEntry(leaf, relativeTo: parent.descriptor, &named), operation: "fstatat", path: path.value)
            guard named.st_dev == rootInfo.st_dev,
                  ExtractionOwnedIdentity(device: UInt64(named.st_dev), inode: UInt64(named.st_ino)) == expectedIdentity,
                  (named.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG), named.st_size >= 0,
                  UInt64(named.st_size) == expectedByteCount else { return false }
            let descriptor = operations.openFileReadOnly(leaf, relativeTo: parent.descriptor)
            let openError = descriptor < 0 ? errno : 0
            guard descriptor >= 0 else { throw Self.system("openat verification", path.value, openError) }
            defer { operations.close(descriptor) }
            var opened = stat()
            try Self.check(operations.statDescriptor(descriptor, &opened), operation: "fstat verification", path: path.value)
            guard opened.st_dev == named.st_dev, opened.st_ino == named.st_ino,
                  (opened.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG) else { return false }
            var hasher = SHA256()
            var buffer = [UInt8](repeating: 0, count: 64 * 1024)
            var readBytes: UInt64 = 0
            while readBytes < expectedByteCount {
                if cancellation.isCancelled { throw ExtractionDestinationError.cancelled }
                let request = Int(min(UInt64(buffer.count), expectedByteCount - readBytes))
                let count = buffer.withUnsafeMutableBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return -1 }
                    return operations.read(descriptor, bytes: base, count: request)
                }
                let readError = count < 0 ? errno : 0
                if count < 0 && readError == EINTR { continue }
                guard count > 0, count <= request else {
                    throw Self.system("readback verification", path.value, count == 0 ? EIO : readError)
                }
                hasher.update(data: Data(buffer[0..<count]))
                readBytes += UInt64(count)
            }
            var finalOpened = stat()
            try Self.check(operations.statDescriptor(descriptor, &finalOpened), operation: "fstat after verification", path: path.value)
            var finalNamed = stat()
            try Self.check(operations.statEntry(leaf, relativeTo: parent.descriptor, &finalNamed), operation: "fstatat after verification", path: path.value)
            guard finalOpened.st_dev == opened.st_dev, finalOpened.st_ino == opened.st_ino,
                  finalNamed.st_dev == opened.st_dev, finalNamed.st_ino == opened.st_ino,
                  finalOpened.st_size >= 0, UInt64(finalOpened.st_size) == expectedByteCount,
                  finalOpened.st_mtimespec.tv_sec == opened.st_mtimespec.tv_sec,
                  finalOpened.st_mtimespec.tv_nsec == opened.st_mtimespec.tv_nsec,
                  finalOpened.st_ctimespec.tv_sec == opened.st_ctimespec.tv_sec,
                  finalOpened.st_ctimespec.tv_nsec == opened.st_ctimespec.tv_nsec else { return false }
            let actualSHA256 = hasher.finalize().map { String(format: "%02x", $0) }.joined()
            return actualSHA256 == expectedSHA256
        }
    }

    func runDiagnosticProbe(metadata: DestinationVolumeMetadata, cancellation: InspectionCancellationToken,
                            progress: (@Sendable (String) -> Void)? = nil) -> ExtractionProbeReport {
        var logs: [String] = []
        func log(_ value: String) { logs.append(value); progress?(value) }
        if metadata.isReadOnly == true {
            let message = "Destination volume metadata reports read-only storage; no probe entries were created."
            return ExtractionProbeReport(outcome: .failed, progress: message, diagnostics: [message], failureKind: .readOnly,
                                         destinationSessionID: sessionID)
        }
        var directory: (String, Identity)?
        var file: (String, Identity)?
        var unverifiedCreatedDirectory: String?
        var unverifiedCreatedFile: String?
        var cleanupIssue: String?
        do {
            log("Opening and identifying selected destination. Filesystem classification: \(metadata.filesystemKind.rawValue); reported type: \(metadata.filesystemType ?? "unknown"); available capacity: \(metadata.availableCapacity.map { String($0) } ?? "unknown"); read-only: \(metadata.isReadOnly.map { $0 ? "true" : "false" } ?? "unknown"); local: \(metadata.isLocal.map { $0 ? "true" : "false" } ?? "unknown"); internal: \(metadata.isInternal.map { $0 ? "true" : "false" } ?? "unknown"); provider: \(String(describing: metadata.providerStatus)).")
            if cancellation.isCancelled { throw ExtractionDestinationError.cancelled }
            let name = "flashport-probe-" + UUID().uuidString.lowercased()
            try withRoot(mode: .write, cancellation: cancellation) { root in
                guard Self.isSafeComponent(name) else { throw ExtractionDestinationError.unsafePath(name) }
                guard operations.createDirectory(name, relativeTo: root) == 0 else { throw Self.system("mkdirat", name, errno) }
                unverifiedCreatedDirectory = name
                var rootInfo = stat()
                try Self.check(operations.statDescriptor(root, &rootInfo), operation: "fstat", path: nil)
                var info = stat()
                try Self.check(operations.statEntry(name, relativeTo: root, &info), operation: "fstatat", path: name)
                guard (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR), info.st_dev == rootInfo.st_dev else {
                    throw ExtractionDestinationError.cleanupIncomplete("Created probe directory identity or mount changed.")
                }
                directory = (name, Identity(device: info.st_dev, inode: info.st_ino))
                unverifiedCreatedDirectory = nil
            }
            log("Created a unique, owned diagnostic directory.")
            if cancellation.isCancelled { throw ExtractionDestinationError.cancelled }
            try withRoot(mode: .write, cancellation: cancellation) { root in
                guard let directory else { throw ExtractionDestinationError.invalidated }
                let dirFD = try Self.openDirectory(directory.0, relativeTo: root, operations: operations, path: directory.0)
                defer { operations.close(dirFD) }
                var openedDirectory = stat()
                try Self.check(operations.statDescriptor(dirFD, &openedDirectory), operation: "fstat", path: directory.0)
                guard Identity(device: openedDirectory.st_dev, inode: openedDirectory.st_ino) == directory.1 else {
                    throw ExtractionDestinationError.cleanupIncomplete("Probe directory identity changed before file creation.")
                }
                let fileName = "probe.bin"
                let fd = try Self.createFile(fileName, relativeTo: dirFD, operations: operations)
                defer { operations.close(fd) }
                unverifiedCreatedFile = directory.0 + "/" + fileName
                var info = stat()
                try Self.check(operations.statDescriptor(fd, &info), operation: "fstat", path: directory.0 + "/" + fileName)
                var rootInfo = stat()
                try Self.check(operations.statDescriptor(root, &rootInfo), operation: "fstat", path: nil)
                guard (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG), info.st_dev == rootInfo.st_dev else {
                    throw ExtractionDestinationError.cleanupIncomplete("Created probe file type or device did not match the selected volume.")
                }
                file = (fileName, Identity(device: info.st_dev, inode: info.st_ino))
                unverifiedCreatedFile = nil
                log("Created file identity: device=\(info.st_dev), inode=\(info.st_ino), size=\(info.st_size).")
                let bytes = Data((0..<4096).map { UInt8(($0 * 37 + 11) & 0xff) })
                var written = 0
                while written < bytes.count {
                    let result = bytes.withUnsafeBytes { raw -> Int in
                        guard let base = raw.baseAddress else { return -1 }
                        return operations.write(fd, bytes: base.advanced(by: written), count: bytes.count - written)
                    }
                    guard result > 0 else { throw Self.system("write", directory.0 + "/" + fileName, errno) }
                    written += result
                }
                try Self.check(operations.synchronize(fd), operation: "fsync", path: directory.0 + "/" + fileName)

                var synchronizedInfo = stat()
                try Self.check(
                    operations.statDescriptor(fd, &synchronizedInfo),
                    operation: "fstat after fsync",
                    path: directory.0 + "/" + fileName
                )
                log("Synchronized file identity: device=\(synchronizedInfo.st_dev), inode=\(synchronizedInfo.st_ino), size=\(synchronizedInfo.st_size).")

                guard synchronizedInfo.st_dev == info.st_dev,
                      (synchronizedInfo.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG) else {
                    throw ExtractionDestinationError.cleanupIncomplete("Synchronized probe file metadata was unexpected.")
                }

                guard synchronizedInfo.st_size == 4096 else {
                    throw ExtractionDestinationError.cleanupIncomplete("Synchronized probe file did not have the expected 4 KiB length.")
                }

                var synchronizedEntry = stat()
                try Self.check(
                    operations.statEntry(fileName, relativeTo: dirFD, &synchronizedEntry),
                    operation: "fstatat after fsync",
                    path: directory.0 + "/" + fileName
                )
                log("Synchronized path identity: device=\(synchronizedEntry.st_dev), inode=\(synchronizedEntry.st_ino), size=\(synchronizedEntry.st_size).")

                guard synchronizedEntry.st_dev == synchronizedInfo.st_dev,
                      synchronizedEntry.st_ino == synchronizedInfo.st_ino,
                      (synchronizedEntry.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG),
                      synchronizedEntry.st_size == 4096 else {
                    throw ExtractionDestinationError.cleanupIncomplete("Synchronized probe path did not match the open file.")
                }

                file = (
                    fileName,
                    Identity(
                        device: synchronizedInfo.st_dev,
                        inode: synchronizedInfo.st_ino
                    )
                )
                // A second exclusive create must fail with EEXIST and never replace the owned file.
                let duplicate = operations.createExclusiveFile(fileName, relativeTo: dirFD)
                let duplicateError = errno
                if duplicate >= 0 { operations.close(duplicate); throw ExtractionDestinationError.occupied(directory.0 + "/" + fileName) }
                guard duplicateError == EEXIST else { throw Self.system("openat(O_EXCL)", directory.0 + "/" + fileName, duplicateError) }
                if metadata.filesystemKind == .fat || metadata.filesystemKind == .fat32 || metadata.filesystemKind == .exFAT {
                    guard Self.isSafeComponent("PROBE.BIN") else { throw ExtractionDestinationError.unsafePath("PROBE.BIN") }
                    let variant = operations.createExclusiveFile("PROBE.BIN", relativeTo: dirFD)
                    let variantError = errno
                    if variant >= 0 {
                        var variantInfo = stat()
                        let statResult = operations.statDescriptor(variant, &variantInfo)
                        let statError = errno
                        operations.close(variant)
                        guard statResult == 0 else {
                            throw Self.system("fstat", directory.0 + "/PROBE.BIN", statError)
                        }
                        guard (variantInfo.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG),
                              variantInfo.st_dev == openedDirectory.st_dev else {
                            throw ExtractionDestinationError.cleanupIncomplete("Case-variant probe file type or device was unexpected.")
                        }
                        var onDisk = stat()
                        guard Self.isSafeComponent("PROBE.BIN") else { throw ExtractionDestinationError.unsafePath("PROBE.BIN") }
                        try Self.check(operations.statEntry("PROBE.BIN", relativeTo: dirFD, &onDisk),
                                       operation: "fstatat", path: directory.0 + "/PROBE.BIN")
                        guard onDisk.st_dev == variantInfo.st_dev, onDisk.st_ino == variantInfo.st_ino,
                              Self.isSafeComponent("PROBE.BIN"),
                              operations.removeFile("PROBE.BIN", relativeTo: dirFD) == 0 else {
                            throw ExtractionDestinationError.cleanupIncomplete("Case-variant probe ownership could not be established; the entry was left untouched.")
                        }
                        throw ExtractionDestinationError.unsupported("Case-variant exclusive creation unexpectedly succeeded for a FAT-family destination.")
                    }
                    guard variantError == EEXIST else { throw Self.system("case-variant openat(O_EXCL)", directory.0 + "/PROBE.BIN", variantError) }
                    log("FAT-family case-variant exclusive creation correctly reported a conflict.")
                }
            }
            log("Verified exclusive creation and duplicate conflict behavior.")
            if cancellation.isCancelled { throw ExtractionDestinationError.cancelled }
            try withRoot(mode: .read, cancellation: cancellation) { root in
                guard let directory, let file else { throw ExtractionDestinationError.invalidated }
                let dirFD = try Self.openDirectory(directory.0, relativeTo: root, operations: operations, path: directory.0)
                defer { operations.close(dirFD) }
                var openedDirectory = stat()
                try Self.check(operations.statDescriptor(dirFD, &openedDirectory), operation: "fstat", path: directory.0)
                guard Identity(device: openedDirectory.st_dev, inode: openedDirectory.st_ino) == directory.1 else {
                    throw ExtractionDestinationError.cleanupIncomplete("Probe directory identity changed before readback.")
                }
                let fd = try Self.openDirectoryFile(file.0, relativeTo: dirFD, operations: operations, path: directory.0 + "/" + file.0)
                defer { operations.close(fd) }
                var openedFile = stat()
                try Self.check(operations.statDescriptor(fd, &openedFile), operation: "fstat", path: directory.0 + "/" + file.0)
                log("Reopened file identity: device=\(openedFile.st_dev), inode=\(openedFile.st_ino), size=\(openedFile.st_size).")
                guard Identity(device: openedFile.st_dev, inode: openedFile.st_ino) == file.1,
                      openedFile.st_dev == openedDirectory.st_dev,
                      (openedFile.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG) else {
                    throw ExtractionDestinationError.cleanupIncomplete("Probe file identity changed before readback.")
                }
                guard openedFile.st_size == 4096 else {
                    throw ExtractionDestinationError.system(operation: "readback length", relativePath: directory.0 + "/" + file.0,
                                                            code: EIO, message: "Probe file did not have exactly 4 KiB length.")
                }
                var bytes = [UInt8](repeating: 0, count: 4096)
                var count = 0
                while count < bytes.count {
                    let result = bytes.withUnsafeMutableBytes { raw -> Int in
                        guard let base = raw.baseAddress else { return -1 }
                        return operations.read(fd, bytes: base.advanced(by: count), count: 4096 - count)
                    }
                    guard result > 0 else { throw Self.system("read", directory.0 + "/" + file.0, result == 0 ? EIO : errno) }
                    count += result
                }
                var extra = [UInt8](repeating: 0, count: 1)
                let extraResult = extra.withUnsafeMutableBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return -1 }
                    return operations.read(fd, bytes: base, count: 1)
                }
                guard extraResult == 0 else {
                    if extraResult < 0 { let code = errno; throw Self.system("read(readback length)", directory.0 + "/" + file.0, code) }
                    throw ExtractionDestinationError.system(operation: "readback length", relativePath: directory.0 + "/" + file.0,
                                                            code: EIO, message: "Probe file exceeded the exact 4 KiB length.")
                }
                let expected = (0..<4096).map { UInt8(($0 * 37 + 11) & 0xff) }
                guard bytes == expected else { throw ExtractionDestinationError.system(operation: "readback", relativePath: directory.0 + "/" + file.0, code: EIO, message: "Probe bytes did not match exactly.") }
            }
            log("Reopened the probe file and verified all 4 KiB.")
        } catch {
            let message = Self.describe(error)
            log("Probe stopped: \(message)")
            cleanupIssue = cleanupOwned(directory: directory, file: file)
            if directory == nil, unverifiedCreatedDirectory != nil {
                cleanupIssue = "A newly created probe directory could not be identified securely and was left untouched."
            }
            if unverifiedCreatedFile != nil {
                cleanupIssue = "A newly created probe file could not be identified securely; it was left untouched."
            }
            if let cleanupIssue { log("Cleanup incomplete: \(cleanupIssue)") }
            let outcome: ExtractionProbeReport.Outcome = cleanupIssue == nil
                ? ((error as? ExtractionDestinationError) == .cancelled ? .cancelled : .failed) : .cleanupIncomplete
            return ExtractionProbeReport(outcome: outcome, progress: message, diagnostics: logs,
                failureKind: (error as? ExtractionDestinationError) == .cancelled ? nil : Self.failureKind(error),
                destinationSessionID: sessionID)
        }
        if cancellation.isCancelled {
            cleanupIssue = cleanupOwned(directory: directory, file: file)
            log("Probe cancellation was requested after readback; cleanup completed before the session ended.")
            if let cleanupIssue {
                log("Cleanup incomplete: \(cleanupIssue)")
                return ExtractionProbeReport(outcome: .cleanupIncomplete, progress: cleanupIssue, diagnostics: logs,
                                             destinationSessionID: sessionID)
            }
            return ExtractionProbeReport(outcome: .cancelled, progress: "Probe cancelled after safe cleanup.", diagnostics: logs,
                                         destinationSessionID: sessionID)
        }
        cleanupIssue = cleanupOwned(directory: directory, file: file)
        if let cleanupIssue {
            log("Cleanup incomplete: \(cleanupIssue)")
            return ExtractionProbeReport(outcome: .cleanupIncomplete, progress: cleanupIssue, diagnostics: logs,
                                         destinationSessionID: sessionID)
        }
        log("Removed only owned probe entries and verified their absence.")
        return ExtractionProbeReport(outcome: .passed, progress: "Diagnostic probe completed; no boot or extraction capability is implied.",
                                     diagnostics: logs, destinationSessionID: sessionID)
    }

    private func cleanupOwned(directory: (String, Identity)?, file: (String, Identity)?) -> String? {
        guard let directory else { return nil }
        do {
            try withRoot(mode: .write, cancellation: InspectionCancellationToken(), cleanup: true) { root in
                guard Self.isSafeComponent(directory.0) else { throw ExtractionDestinationError.unsafePath(directory.0) }
                var dirInfo = stat()
                guard operations.statEntry(directory.0, relativeTo: root, &dirInfo) == 0,
                      Identity(device: dirInfo.st_dev, inode: dirInfo.st_ino) == directory.1,
                      (dirInfo.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR) else {
                    throw ExtractionDestinationError.cleanupIncomplete("Probe directory ownership could not be re-established; it was left untouched.")
                }
                let dirFD = try Self.openDirectory(directory.0, relativeTo: root, operations: operations, path: directory.0)
                defer { operations.close(dirFD) }
                var openedDirectory = stat()
                try Self.check(operations.statDescriptor(dirFD, &openedDirectory), operation: "fstat", path: directory.0)
                guard Identity(device: openedDirectory.st_dev, inode: openedDirectory.st_ino) == directory.1 else {
                    throw ExtractionDestinationError.cleanupIncomplete("Probe directory identity changed during cleanup; it was left untouched.")
                }
                if let file {
                    guard Self.isSafeComponent(file.0) else { throw ExtractionDestinationError.unsafePath(directory.0 + "/" + file.0) }
                    var fileInfo = stat()
                    let fileStat = operations.statEntry(file.0, relativeTo: dirFD, &fileInfo)
                    let fileStatError = errno
                    if fileStat == 0 {
                        guard Identity(device: fileInfo.st_dev, inode: fileInfo.st_ino) == file.1,
                              (fileInfo.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG) else {
                            throw ExtractionDestinationError.cleanupIncomplete("Probe file ownership changed; the entry was left untouched.")
                        }
                        guard operations.removeFile(file.0, relativeTo: dirFD) == 0 else { throw Self.system("unlinkat", directory.0 + "/" + file.0, errno) }
                    } else if fileStatError != ENOENT { throw Self.system("fstatat", directory.0 + "/" + file.0, fileStatError) }
                }
                // Recheck the name-to-inode relationship immediately before rmdir. This narrows
                // races but cannot make unlinkat conditional on an inode identity atomically.
                // A hostile concurrent rename in the gap remains outside this API's guarantee.
                guard Self.isSafeComponent(directory.0) else { throw ExtractionDestinationError.unsafePath(directory.0) }
                var finalDirectoryInfo = stat()
                let finalStat = operations.statEntry(directory.0, relativeTo: root, &finalDirectoryInfo)
                guard finalStat == 0,
                      Identity(device: finalDirectoryInfo.st_dev, inode: finalDirectoryInfo.st_ino) == directory.1,
                      (finalDirectoryInfo.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR) else {
                    throw ExtractionDestinationError.cleanupIncomplete("Probe directory ownership changed immediately before removal; it was left untouched.")
                }
                guard operations.removeDirectory(directory.0, relativeTo: root) == 0 else { throw Self.system("unlinkat(AT_REMOVEDIR)", directory.0, errno) }
                var absent = stat()
                guard operations.statEntry(directory.0, relativeTo: root, &absent) != 0, errno == ENOENT else {
                    throw ExtractionDestinationError.cleanupIncomplete("Probe directory absence could not be verified.")
                }
            }
            return nil
        } catch { return Self.describe(error) }
    }

    private func withRoot<T>(mode: ExtractionDestinationCoordinationMode, cancellation: InspectionCancellationToken,
                             cleanup: Bool = false,
                             _ body: (Int32) throws -> T) throws -> T {
        operationCondition.lock()
        while operationInProgress { operationCondition.wait() }
        operationInProgress = true
        operationCondition.unlock()
        defer {
            operationCondition.lock()
            operationInProgress = false
            operationCondition.broadcast()
            operationCondition.unlock()
        }
        lock.lock()
        var stopScope = false
        defer {
            lock.unlock()
            if stopScope { security.stopAccessing(destination.url) }
        }
        guard active else { throw ExtractionDestinationError.invalidated }
        if cleanupOnly && mode == .write && !cleanup { throw ExtractionDestinationError.invalidated }
        if cancellation.isCancelled { throw ExtractionDestinationError.cancelled }
        var value: T?
        var captured: Error?
        let activeCoordinator = cleanup ? coordinator.freshCoordinatorForCleanup() : coordinator
        let cancellationRegistration = cancellation.addCancelHandler { [activeCoordinator] in activeCoordinator.cancel() }
        defer { cancellation.removeCancelHandler(cancellationRegistration) }
        lock.unlock()
        let coordinationError = activeCoordinator.coordinate(destination.url, mode: mode) { coordinatedURL in
            do {
                if cancellation.isCancelled { throw ExtractionDestinationError.cancelled }
                let fd = try Self.openRoot(coordinatedURL, operations: operations, relativePath: nil)
                var operationError: Error?
                var result: T?
                do {
                    var info = stat()
                    try Self.check(operations.statDescriptor(fd, &info), operation: "fstat", path: nil)
                    let observed = Identity(device: info.st_dev, inode: info.st_ino)
                    if let expected = identity, expected.device != observed.device { throw ExtractionDestinationError.mountChanged(".") }
                    guard observed == identity else { throw ExtractionDestinationError.rootReplaced }
                    result = try body(fd)
                } catch { operationError = error }
                let closeResult = operations.closeChecked(fd)
                let closeError = closeResult == 0 ? 0 : errno
                if let operationError {
                    if closeResult != 0 {
                        captured = ExtractionDestinationError.system(operation: "close root after failure", relativePath: nil,
                            code: closeError, message: "Original operation failed (\(String(describing: operationError))); root close also failed.")
                    } else { captured = operationError }
                } else if closeResult != 0 {
                    captured = Self.system("close root", nil, closeError)
                } else { value = result }
            } catch { captured = error }
        }
        lock.lock()
        if cancellation.isCancelled { throw ExtractionDestinationError.cancelled }
        if let coordinationError {
            active = false
            if !didStopScope { didStopScope = true; stopScope = true }
            let description = Self.sanitizeCoordinationDescription(coordinationError, url: destination.url)
            throw ExtractionDestinationError.coordination(domain: coordinationError.domain, code: coordinationError.code, message: description)
        }
        if let captured {
            let destinationError = captured as? ExtractionDestinationError
            let isTerminal: Bool
            if let destinationError {
                switch destinationError {
                case .rootReplaced, .mountChanged(_), .unsafePath(_), .coordination(_, _, _): isTerminal = true
                case .system(_, _, let code, _) where code == EACCES || code == EPERM || code == EROFS || code == ENODEV || code == ENXIO:
                    isTerminal = true
                default: isTerminal = false
                }
            } else {
                isTerminal = false
            }
            if isTerminal {
                active = false
                if !didStopScope { didStopScope = true; stopScope = true }
            } else if destinationError != .cancelled {
                cleanupOnly = true
            }
            throw captured
        }
        guard let value else {
            active = false
            if !didStopScope { didStopScope = true; stopScope = true }
            throw ExtractionDestinationError.coordination(domain: "FlashPort", code: 0, message: "Coordinated accessor did not run.")
        }
        return value
    }

    private static func coordinate<T>(_ url: URL, coordinator: ExtractionDestinationCoordinating,
                                      cancellation: InspectionCancellationToken, body: (URL) throws -> T) throws -> T? {
        let mode: ExtractionDestinationCoordinationMode = .read
        var value: T?
        var captured: Error?
        let error = coordinator.coordinate(url, mode: mode) { supplied in
            do { if cancellation.isCancelled { throw ExtractionDestinationError.cancelled }; value = try body(supplied) }
            catch let caught { captured = caught }
        }
        if cancellation.isCancelled { throw ExtractionDestinationError.cancelled }
        if let error {
            let description = sanitizeCoordinationDescription(error, url: url)
            throw ExtractionDestinationError.coordination(domain: error.domain, code: error.code, message: description)
        }
        if let captured { throw captured }
        return value
    }

    private static func openRoot(_ url: URL, operations: ExtractionDestinationFileOperations, relativePath: String?) throws -> Int32 {
        let fd = operations.openRoot(url.path)
        guard fd >= 0 else { throw system("open(O_DIRECTORY|O_NOFOLLOW)", relativePath, errno) }
        return fd
    }
    private static func openDirectory(_ name: String, relativeTo parent: Int32, operations: ExtractionDestinationFileOperations, path: String) throws -> Int32 {
        guard isSafeComponent(name) else { throw ExtractionDestinationError.unsafePath(path) }
        let fd = operations.openDirectory(name, relativeTo: parent)
        guard fd >= 0 else { throw system("openat(O_DIRECTORY|O_NOFOLLOW)", path, errno) }
        var info = stat()
        do { try check(operations.statDescriptor(fd, &info), operation: "fstat", path: path) }
        catch { operations.close(fd); throw error }
        return fd
    }
    private static func openDirectoryFile(_ name: String, relativeTo parent: Int32, operations: ExtractionDestinationFileOperations, path: String) throws -> Int32 {
        guard isSafeComponent(name) else { throw ExtractionDestinationError.unsafePath(path) }
        let fd = operations.openFileReadOnly(name, relativeTo: parent)
        guard fd >= 0 else { throw system("openat(O_NOFOLLOW)", path, errno) }
        return fd
    }
    private static func createFile(_ name: String, relativeTo parent: Int32, operations: ExtractionDestinationFileOperations) throws -> Int32 {
        guard isSafeComponent(name) else { throw ExtractionDestinationError.unsafePath(name) }
        let fd = operations.createExclusiveFile(name, relativeTo: parent)
        guard fd >= 0 else { throw system("openat(O_CREAT|O_EXCL|O_NOFOLLOW)", name, errno) }
        return fd
    }
    static func isSafeDestinationComponent(_ value: String) -> Bool { isSafeComponent(value) }
    private static func isSafeComponent(_ value: String) -> Bool {
        guard !value.isEmpty, value != ".", value != ".." else { return false }
        // Inspect scalar values directly: Character membership can hide a forbidden scalar in a
        // multi-scalar grapheme. Include common Unicode slash/colon lookalikes conservatively.
        let forbiddenSeparators: Set<UInt32> = [0x002f, 0x005c, 0x003a, 0x2044, 0x2215, 0x29f8,
                                                0xfe68, 0xfe6a, 0xff0f, 0xff3c, 0xff1a]
        return !value.unicodeScalars.contains { scalar in
            forbiddenSeparators.contains(scalar.value) || scalar.value == 0 || scalar.value < 0x20 ||
                (0x7f...0x9f).contains(scalar.value) || scalar.properties.generalCategory == .lineSeparator ||
                scalar.properties.generalCategory == .paragraphSeparator
        }
    }
    private static func check(_ result: Int32, operation: String, path: String?) throws {
        guard result == 0 else { throw system(operation, path, errno) }
    }
    private static func system(_ operation: String, _ path: String?, _ code: Int32) -> ExtractionDestinationError {
        ExtractionDestinationError.system(operation: operation, relativePath: path, code: code,
                                          message: String(cString: strerror(code)))
    }
    private static func sanitizeCoordinationDescription(_ error: NSError, url: URL) -> String {
        func redact(_ value: String) -> String {
            var safe = value.replacingOccurrences(of: url.path, with: "<selected destination>")
            let component = url.lastPathComponent
            if !component.isEmpty { safe = safe.replacingOccurrences(of: component, with: "<destination>") }
            return safe
        }
        var result = redact(error.localizedDescription)
        if let underlying = error.userInfo[NSUnderlyingErrorKey] as? NSError {
            result += "; underlying \(underlying.domain) code \(underlying.code): \(redact(underlying.localizedDescription))"
        }
        return result
    }
    private static func describe(_ error: Error) -> String {
        if let error = error as? ExtractionDestinationError {
            switch error {
            case .system(let operation, let path, let code, let message): return "\(operation) failed (errno \(code)) at \(path ?? "."): \(message)"
            case .coordination(let domain, let code, let message): return "Coordination failed (\(domain) code \(code)): \(message)"
            default: return String(describing: error)
            }
        }
        return String(describing: error)
    }

    static func failureKind(_ error: Error) -> ExtractionProbeReport.FailureKind {
        guard let error = error as? ExtractionDestinationError else { return .ioFailure }
        switch error {
        case .accessDenied: return .permissionFailure
        case .unsupported(_): return .unsupportedCapability
        case .occupied(_): return .conflict
        case .rootReplaced, .mountChanged(_): return .possibleDeviceLoss
        case .system(_, _, let code, _):
            if code == EACCES || code == EPERM { return .permissionFailure }
            if code == EEXIST { return .conflict }
            if code == ENOSPC { return .insufficientSpace }
            if code == EROFS { return .readOnly }
            if code == EOPNOTSUPP || code == ENOTSUP { return .unsupportedCapability }
            if code == ENODEV || code == ENXIO { return .possibleDeviceLoss }
            return .ioFailure
        case .coordination(let domain, let code, _):
            if domain == NSCocoaErrorDomain && code == 257 { return .permissionFailure }
            return .ioFailure
        case .unsafePath(_): return .unsupportedCapability
        case .cancelled, .invalidated, .cleanupIncomplete(_): return .ioFailure
        }
    }
}
