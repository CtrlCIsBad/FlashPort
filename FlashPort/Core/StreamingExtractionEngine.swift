import Foundation

protocol ExtractionMonotonicClock {
    /// A monotonic time value in seconds. Wall-clock dates must not be used here.
    func now() -> TimeInterval
}

struct SystemExtractionMonotonicClock: ExtractionMonotonicClock {
    func now() -> TimeInterval { ProcessInfo.processInfo.systemUptime }
}

enum StreamingExtractionEngineError: Error, Equatable {
    case operationInProgress
    case operationAlreadyUsed
}

/// Runs exactly one complete, preflight-authorized inventory against one source and destination
/// session. The validated inventory is already in deterministic parents-first order. This engine
/// does not bypass preflight's source/destination identity blocker and does not perform readback.
final class StreamingExtractionEngine {
    private enum State { case ready, running, finished }

    private let stateLock = NSLock()
    private var state: State = .ready
    private let source: ExtractionSourceSession
    private let inventory: ExtractionReadyInventory
    private let preflight: ExtractionPreflightReport
    private let destination: ExtractionDestinationSession
    private let authorization: ExtractionOperationLifecycle.Authorization?
    private let expectedSourceSHA256: String?
    private let limits: ExtractionResourceLimits
    private let verificationPolicy: ExtractionVerificationPolicy
    private let clock: ExtractionMonotonicClock
    private let minimumProgressInterval: TimeInterval
    private let writer: ExtractionFileWriter
    private var producedSuccessfulResult = false
    private var postSuccessRollbackStarted = false

    init(source: ExtractionSourceSession, inventory: ExtractionReadyInventory,
         preflight: ExtractionPreflightReport, destination: ExtractionDestinationSession,
         authorization: ExtractionOperationLifecycle.Authorization? = nil,
         limits: ExtractionResourceLimits = .standard,
         verificationPolicy: ExtractionVerificationPolicy = .standard,
         expectedSourceSHA256: String? = nil,
         clock: ExtractionMonotonicClock = SystemExtractionMonotonicClock(),
         minimumProgressInterval: TimeInterval = 0.1) {
        self.source = source
        self.inventory = inventory
        self.preflight = preflight
        self.destination = destination
        self.authorization = authorization
        self.expectedSourceSHA256 = expectedSourceSHA256
        self.limits = limits
        self.verificationPolicy = verificationPolicy
        self.clock = clock
        self.minimumProgressInterval = minimumProgressInterval.isFinite && minimumProgressInterval >= 0
            ? minimumProgressInterval : 0.1
        self.writer = ExtractionFileWriter(destination: destination, limits: limits)
    }

    func run(cancellation: InspectionCancellationToken = InspectionCancellationToken(),
             progress: ((ExtractionProgressSnapshot) -> Void)? = nil,
             progressDelivery suppliedProgressDelivery: ExtractionProgressDelivery? = nil,
             deferTerminalProgress: Bool = false,
             fileCompleted: ((ExtractionWrittenFile) -> Void)? = nil) throws -> ExtractionResult {
        try beginOperation()
        let ownsProgressDelivery = suppliedProgressDelivery == nil
        let progressDelivery = suppliedProgressDelivery ?? ExtractionProgressDelivery { snapshot in progress?(snapshot) }
        defer {
            if ownsProgressDelivery { progressDelivery.finishAndWait() }
            stateLock.lock()
            state = .finished
            stateLock.unlock()
        }

        let startedAt = clock.now()
        var lastEmittedAt = startedAt
        var processedBytes: UInt64 = 0
        var processedFiles: UInt64 = 0
        var progressTotalFiles: UInt64?
        var currentPath: ExtractionRelativePath?
        var cleanupLifecycleNotified = false

        func emit(_ stage: ExtractionOperationStage, terminal: Bool = false) {
            let now = clock.now()
            let elapsed = now.isFinite && startedAt.isFinite ? max(0, now - startedAt) : 0
            if !terminal, now.isFinite, lastEmittedAt.isFinite,
               now - lastEmittedAt < minimumProgressInterval { return }
            let rate = elapsed > 0 ? Double(processedBytes) / elapsed : nil
            if let snapshot = try? ExtractionProgressSnapshot(stage: stage,
                processedBytes: processedBytes, totalBytes: inventory.totalLogicalFileBytes,
                processedFiles: processedFiles, totalFiles: progressTotalFiles,
                currentRelativePath: currentPath, elapsedSeconds: elapsed,
                measuredBytesPerSecond: rate) {
                if !(deferTerminalProgress && stage.isTerminal) { progressDelivery.submit(snapshot) }
            }
            if now.isFinite { lastEmittedAt = max(lastEmittedAt, now) }
        }

        func notifyCleanup(_ cancellationRequested: Bool, cleanupRequired: Bool = true) {
            guard !cleanupLifecycleNotified else { return }
            if cancellationRequested { emit(.cancelling, terminal: true) }
            if cleanupRequired { emit(.cleaningUp, terminal: true) }
            cleanupLifecycleNotified = true
        }

        func cleanOwnedEntries(_ cancellationRequested: Bool) -> ExtractionCleanupOutcome {
            notifyCleanup(cancellationRequested)
            return writer.cleanup()
        }

        emit(.preparing, terminal: true)
        if cancellation.isCancelled {
            notifyCleanup(true, cleanupRequired: false)
            return try cancelledResult(bytes: 0, files: 0, cleanup: .notRequired,
                                       emit: emit)
        }

        emit(.preflight)
        guard preflight.isWriteReady, preflight.issues.isEmpty,
              preflight.destinationSessionID == destination.sessionID,
              let preflightInventory = preflight.inventory, preflightInventory == inventory,
              preflight.requiredAllocatedBytes != nil,
              source.authorizes(inventory),
              authorization?.matches(preflight, inventory: inventory, destination: destination) == true else {
            let failure = ExtractionFailure(code: .invalidSource,
                message: "The source inventory or destination preflight is stale, mismatched, incomplete, or unauthorized.")
            let result = try ExtractionResult(outcome: .failed, bytesWritten: 0, filesCompleted: 0,
                verification: .notStarted, cleanup: .notAttempted, failure: failure)
            emit(.failed, terminal: true)
            return result
        }

        guard verificationPolicy.validatesByteCounts, verificationPolicy.computesIncrementalSHA256,
              !verificationPolicy.verifiesFullSourceSHA256 || Self.isSHA256HexDigest(expectedSourceSHA256 ?? "") else {
            let failure = ExtractionFailure(code: .verificationMismatch,
                message: "The requested verification policy is missing mandatory checks or a valid full-source digest.")
            let result = try ExtractionResult(outcome: .failed, bytesWritten: 0, filesCompleted: 0,
                verification: .notStarted, cleanup: .notAttempted, failure: failure)
            emit(.failed, terminal: true)
            return result
        }

        let expectedFileCount: UInt64
        do {
            expectedFileCount = try validateInventoryTotalsAndOrder()
            progressTotalFiles = expectedFileCount
        } catch {
            let failure = ExtractionFailure(code: .invalidSource, message: String(describing: error))
            let result = try ExtractionResult(outcome: .failed, bytesWritten: 0, filesCompleted: 0,
                verification: .notStarted, cleanup: .notAttempted, failure: failure)
            emit(.failed, terminal: true)
            return result
        }

        do {
            for item in inventory.entries {
                if cancellation.isCancelled {
                    return try cancelledResult(bytes: processedBytes, files: processedFiles,
                        cleanup: cleanOwnedEntries(true), emit: emit)
                }
                do { try source.validateCurrentInventory(inventory) }
                catch {
                    throw EngineFailure(code: .sourceChanged,
                        message: "Source length or inventory authorization changed before the next destination entry.", path: item.entry.path)
                }
                currentPath = item.entry.path
                emit(.extracting)

                switch item.entry.kind {
                case .directory:
                    try destination.createOwnedDirectory(at: item.entry.path, journal: writer.journal,
                        maximumPathDepth: limits.maximumPathDepth, maximumPathLength: limits.maximumPathLength,
                        cancellation: cancellation)

                case .regularFile:
                    let cursor = try source.makeFileCursor(for: item.identifier, cancellation: cancellation)
                    guard cursor.sourceRelativePath == item.entry.path,
                          cursor.logicalSizeBytes == item.entry.logicalSizeBytes else {
                        throw EngineFailure(code: .invalidSource, message: "Trusted cursor metadata does not match the validated inventory.", path: item.entry.path)
                    }
                    let fileStart = processedBytes
                    let (fileEnd, endOverflow) = fileStart.addingReportingOverflow(item.entry.logicalSizeBytes)
                    guard !endOverflow, fileEnd <= inventory.totalLogicalFileBytes else {
                        throw EngineFailure(code: .verificationMismatch, message: "Cumulative file byte count overflowed or exceeded the validated total.", path: item.entry.path)
                    }
                    var progressOverflow = false
                    let written = try writer.writeFile(at: item.entry.path, from: cursor,
                        preflight: preflight, cancellation: cancellation,
                        onBytesWritten: { fileBytes in
                            let (absolute, overflow) = fileStart.addingReportingOverflow(fileBytes)
                            if overflow || absolute > self.inventory.totalLogicalFileBytes {
                                progressOverflow = true
                                return
                            }
                            processedBytes = absolute
                            // submit() only queues/coalesces; client callbacks run on the
                            // delivery queue, never synchronously in the destination syscall.
                            emit(.extracting)
                        },
                        onCleanup: { isCancelling in
                            notifyCleanup(isCancelling || cancellation.isCancelled)
                        })
                    guard !progressOverflow, written.byteCount == item.entry.logicalSizeBytes,
                          cursor.currentLogicalOffset == item.entry.logicalSizeBytes,
                          Self.isSHA256HexDigest(written.incrementalSHA256),
                          !written.isIndependentReadbackVerification else {
                        throw EngineFailure(code: .verificationMismatch,
                            message: "File byte count, cursor EOF, or incremental digest evidence did not match.", path: item.entry.path)
                    }
                    guard processedBytes == fileEnd else {
                        throw EngineFailure(code: .verificationMismatch,
                            message: "Progress byte count did not match the completed file size.", path: item.entry.path)
                    }
                    if verificationPolicy.readsBackDestination {
                        guard try writer.verifyDestinationReadback(of: written, cancellation: cancellation) else {
                            throw EngineFailure(code: .verificationMismatch,
                                message: "Destination readback did not match the streamed file digest.", path: item.entry.path)
                        }
                    }
                    fileCompleted?(written)
                    let (nextFiles, fileCountOverflow) = processedFiles.addingReportingOverflow(1)
                    guard !fileCountOverflow else {
                        throw EngineFailure(code: .verificationMismatch, message: "Completed file count overflowed.", path: item.entry.path)
                    }
                    processedFiles = nextFiles
                    emit(.extracting)

                case .symbolicLink:
                    throw EngineFailure(code: .invalidSource, message: "Validated extraction inventory contains an unsupported symbolic link.", path: item.entry.path)
                }
            }

            if cancellation.isCancelled {
                return try cancelledResult(bytes: processedBytes, files: processedFiles,
                    cleanup: cleanOwnedEntries(true), emit: emit)
            }
            emit(.verifying)
            guard processedBytes == inventory.totalLogicalFileBytes, processedFiles == expectedFileCount else {
                throw EngineFailure(code: .verificationMismatch,
                    message: "Completed byte or file totals do not match the validated inventory.", path: currentPath)
            }
            if cancellation.isCancelled {
                return try cancelledResult(bytes: processedBytes, files: processedFiles,
                    cleanup: cleanOwnedEntries(true), emit: emit)
            }
            do { try source.validateCurrentInventory(inventory) }
            catch {
                throw EngineFailure(code: .sourceChanged,
                    message: "Source length or inventory authorization changed after the final file read.", path: currentPath)
            }
            var fullSourceSHA256Validated: Bool?
            if verificationPolicy.verifiesFullSourceSHA256 {
                let observedHash: String
                do { observedHash = try source.fullSourceSHA256(cancellation: cancellation) }
                catch {
                    if cancellation.isCancelled || (error as? ExtractionCursorError) == .cancelled {
                        return try cancelledResult(bytes: processedBytes, files: processedFiles,
                            cleanup: cleanOwnedEntries(true), emit: emit)
                    }
                    throw EngineFailure(code: .sourceRead,
                        message: "Final full-source SHA-256 read failed: \(String(describing: error))", path: currentPath)
                }
                guard observedHash == expectedSourceSHA256 else {
                    throw EngineFailure(code: .verificationMismatch,
                        message: "Final full-source SHA-256 did not match fresh source inspection.", path: currentPath)
                }
                fullSourceSHA256Validated = true
            }
            emit(.finalizing)
            if cancellation.isCancelled {
                return try cancelledResult(bytes: processedBytes, files: processedFiles,
                    cleanup: cleanOwnedEntries(true), emit: emit)
            }
            do { try source.validateCurrentInventory(inventory) }
            catch {
                throw EngineFailure(code: .sourceChanged,
                    message: "Source length or inventory authorization changed during finalization.", path: currentPath)
            }
            let success = try ExtractionResult(outcome: .succeeded,
                bytesWritten: processedBytes, filesCompleted: processedFiles,
                verification: .passed(ExtractionVerificationEvidence(
                    destinationReadbackValidated: verificationPolicy.readsBackDestination ? true : nil,
                    fullSourceSHA256Validated: fullSourceSHA256Validated)), cleanup: .notRequired)
            stateLock.lock()
            producedSuccessfulResult = true
            stateLock.unlock()
            emit(.completed, terminal: true)
            return success
        } catch let writerError as ExtractionFileWriterError {
            let cleanup: ExtractionCleanupOutcome
            let failure: ExtractionFailure?
            let wasCancelled: Bool
            switch writerError {
            case .cancelled(let outcome):
                cleanup = outcome
                failure = nil
                wasCancelled = true
            case .failed(let code, let path, let message, let outcome):
                cleanup = outcome
                failure = ExtractionFailure(code: code, message: message, relativePath: path)
                wasCancelled = false
            case .cleanupIncomplete(let cancellationRequested, let code, let path, let message, let outcome):
                cleanup = outcome
                failure = code.map { ExtractionFailure(code: $0, message: message, relativePath: path) }
                wasCancelled = cancellationRequested
            }
            return try terminalResult(bytes: processedBytes, files: processedFiles, cleanup: cleanup,
                failure: failure, cancelled: wasCancelled, emit: emit)
        } catch let failure as EngineFailure {
            let cleanup = cleanOwnedEntries(cancellation.isCancelled)
            return try terminalResult(bytes: processedBytes, files: processedFiles, cleanup: cleanup,
                failure: ExtractionFailure(code: failure.code, message: failure.message, relativePath: failure.path),
                cancelled: cancellation.isCancelled, emit: emit)
        } catch let sourceError as ExtractionSourceSessionError {
            let cleanup = cleanOwnedEntries(cancellation.isCancelled)
            let cancelled = cancellation.isCancelled
            let failure = cancelled ? nil : ExtractionFailure(code: .sourceRead, message: String(describing: sourceError), relativePath: currentPath)
            return try terminalResult(bytes: processedBytes, files: processedFiles, cleanup: cleanup,
                failure: failure, cancelled: cancelled, emit: emit)
        } catch let cursorError as ExtractionCursorError {
            let cleanup = cleanOwnedEntries(cancellation.isCancelled || cursorError == .cancelled)
            let cancelled = cancellation.isCancelled || cursorError == .cancelled
            let failure = cancelled ? nil : ExtractionFailure(code: .sourceRead,
                message: String(describing: cursorError), relativePath: currentPath)
            return try terminalResult(bytes: processedBytes, files: processedFiles, cleanup: cleanup,
                failure: failure, cancelled: cancelled, emit: emit)
        } catch let destinationError as ExtractionDestinationError {
            let cleanup = cleanOwnedEntries(cancellation.isCancelled || destinationError == .cancelled)
            let cancelled = cancellation.isCancelled || destinationError == .cancelled
            let code: ExtractionFailureCode
            if case .unsafePath(_) = destinationError { code = .unsafePath }
            else { code = .destinationWrite }
            let failure = cancelled ? nil : ExtractionFailure(code: code,
                message: String(describing: destinationError), relativePath: currentPath)
            return try terminalResult(bytes: processedBytes, files: processedFiles, cleanup: cleanup,
                failure: failure, cancelled: cancelled, emit: emit)
        } catch let journalError as ExtractionOwnershipJournalError {
            let cleanup = cleanOwnedEntries(cancellation.isCancelled)
            let code: ExtractionFailureCode = journalError == .resourceLimitExceeded ? .resourceLimitExceeded : .destinationWrite
            let failure = ExtractionFailure(code: code, message: String(describing: journalError), relativePath: currentPath)
            return try terminalResult(bytes: processedBytes, files: processedFiles, cleanup: cleanup,
                failure: failure, cancelled: false, emit: emit)
        } catch {
            let cleanup = cleanOwnedEntries(cancellation.isCancelled)
            let cancelled = cancellation.isCancelled
            let failure = cancelled ? nil : ExtractionFailure(code: .destinationWrite,
                message: String(describing: error), relativePath: currentPath)
            return try terminalResult(bytes: processedBytes, files: processedFiles, cleanup: cleanup,
                failure: failure, cancelled: cancelled, emit: emit)
        }
    }

    private struct EngineFailure: Error {
        let code: ExtractionFailureCode
        let message: String
        let path: ExtractionRelativePath?
    }

    private func beginOperation() throws {
        stateLock.lock(); defer { stateLock.unlock() }
        switch state {
        case .ready: state = .running
        case .running: throw StreamingExtractionEngineError.operationInProgress
        case .finished: throw StreamingExtractionEngineError.operationAlreadyUsed
        }
    }

    /// The service may learn that source coordination failed after `run()` already returned
    /// success. In that case only this engine-owned journal is authorized for rollback.
    /// Cleanup is attempted once and is deliberately independent of the operation token.
    func rollbackAfterSuccessfulRun() -> ExtractionCleanupOutcome {
        stateLock.lock()
        guard state == .finished, producedSuccessfulResult, !postSuccessRollbackStarted else {
            stateLock.unlock()
            return .incomplete(removedPartialFileCount: 0, remainingPartialFileCount: nil,
                message: "Post-extraction rollback was unavailable or had already been attempted.")
        }
        postSuccessRollbackStarted = true
        stateLock.unlock()
        return writer.cleanup()
    }

    private func validateInventoryTotalsAndOrder() throws -> UInt64 {
        guard inventory.entries.count <= limits.maximumInventoryEntries else {
            throw EngineFailure(code: .resourceLimitExceeded, message: "Validated inventory exceeds configured entry limits.", path: nil)
        }
        var bytes: UInt64 = 0
        var files: UInt64 = 0
        var previous: ExtractionRelativePath?
        for item in inventory.entries {
            let path = item.entry.path
            guard path.depth > 0, path.depth <= limits.maximumPathDepth,
                  path.utf8Length <= limits.maximumPathLength else {
                throw EngineFailure(code: .unsafePath, message: "Validated inventory path exceeds extraction limits.", path: path)
            }
            if let previous {
                let ordered = previous.depth < path.depth ||
                    (previous.depth == path.depth && !path.value.utf8.lexicographicallyPrecedes(previous.value.utf8))
                guard ordered else {
                    throw EngineFailure(code: .invalidSource, message: "Validated inventory is not in deterministic parents-first order.", path: path)
                }
            }
            previous = path
            switch item.entry.kind {
            case .directory:
                guard item.entry.logicalSizeBytes == 0 else {
                    throw EngineFailure(code: .invalidSource, message: "Directory inventory entry has a nonzero logical size.", path: path)
                }
            case .regularFile:
                let (nextBytes, bytesOverflow) = bytes.addingReportingOverflow(item.entry.logicalSizeBytes)
                let (nextFiles, filesOverflow) = files.addingReportingOverflow(1)
                guard !bytesOverflow, !filesOverflow else {
                    throw EngineFailure(code: .verificationMismatch, message: "Validated file totals overflowed.", path: path)
                }
                bytes = nextBytes
                files = nextFiles
            case .symbolicLink:
                throw EngineFailure(code: .invalidSource, message: "Symbolic links cannot be extracted as regular files.", path: path)
            }
        }
        guard bytes == inventory.totalLogicalFileBytes else {
            throw EngineFailure(code: .invalidSource, message: "Validated inventory byte total is inconsistent.", path: nil)
        }
        return files
    }

    private static func isSHA256HexDigest(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy {
            (0x30...0x39).contains($0) || (0x61...0x66).contains($0)
        }
    }

    private func terminalResult(bytes: UInt64, files: UInt64, cleanup: ExtractionCleanupOutcome,
                                failure: ExtractionFailure?, cancelled: Bool,
                                emit: (ExtractionOperationStage, Bool) -> Void) throws -> ExtractionResult {
        if cleanup.isIncomplete {
            let result = try ExtractionResult(outcome: .incompleteCleanup, bytesWritten: bytes,
                filesCompleted: files, verification: .notStarted, cleanup: cleanup,
                failure: failure, cancellationRequested: cancelled)
            emit(.failed, true)
            return result
        }
        if let failure {
            let result = try ExtractionResult(outcome: .failed, bytesWritten: bytes, filesCompleted: files,
                verification: .notStarted, cleanup: cleanup, failure: failure,
                cancellationRequested: cancelled)
            emit(.failed, true)
            return result
        }
        if cancelled {
            let result = try ExtractionResult(outcome: .cancelled, bytesWritten: bytes,
                filesCompleted: files, verification: .notStarted, cleanup: cleanup,
                cancellationRequested: true)
            emit(.cancelled, true)
            return result
        }
        let result = try ExtractionResult(outcome: .failed, bytesWritten: bytes, filesCompleted: files,
            verification: .notStarted, cleanup: cleanup,
            failure: ExtractionFailure(code: .other, message: "Extraction failed without a failure detail."))
        emit(.failed, true)
        return result
    }

    private func cancelledResult(bytes: UInt64, files: UInt64, cleanup: ExtractionCleanupOutcome,
                                 emit: (ExtractionOperationStage, Bool) -> Void) throws -> ExtractionResult {
        try terminalResult(bytes: bytes, files: files, cleanup: cleanup, failure: nil,
                           cancelled: true, emit: emit)
    }
}
