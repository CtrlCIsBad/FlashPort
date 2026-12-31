import CryptoKit
import Foundation

struct ExtractionWrittenFile: Equatable, Sendable {
    let path: ExtractionRelativePath
    let byteCount: UInt64
    let incrementalSHA256: String
    /// False: this digest describes source chunks accepted by the writer, not destination readback.
    let isIndependentReadbackVerification: Bool
}

enum ExtractionFileWriterError: Error, Equatable, Sendable {
    case cancelled(cleanup: ExtractionCleanupOutcome)
    case failed(code: ExtractionFailureCode, path: ExtractionRelativePath, message: String,
                cleanup: ExtractionCleanupOutcome)
    case cleanupIncomplete(cancellationRequested: Bool, code: ExtractionFailureCode?, path: ExtractionRelativePath,
                           message: String, cleanup: ExtractionCleanupOutcome)
}

/// Writes one trusted source cursor at a time through the active descriptor-relative destination
/// session. This primitive does not make a source/destination pair eligible: integration must
/// still require current successful preflight, source identity, and operation-bound authorization.
/// This is not a full extraction engine or persistent recovery journal.
final class ExtractionFileWriter {
    private let destination: ExtractionDestinationSession
    private let limits: ExtractionResourceLimits
    let journal: ExtractionOwnershipJournal

    init(destination: ExtractionDestinationSession, limits: ExtractionResourceLimits = .standard,
         journal: ExtractionOwnershipJournal? = nil) {
        self.destination = destination
        self.limits = limits
        self.journal = journal ?? ExtractionOwnershipJournal(limits: limits, destinationSessionID: destination.sessionID)
    }

    func writeFile(at path: ExtractionRelativePath, from cursor: ExtractionFileCursor,
                   preflight: ExtractionPreflightReport,
                   cancellation: InspectionCancellationToken,
                   onBytesWritten: ((UInt64) -> Void)? = nil,
                   onCleanup: ((Bool) -> Void)? = nil) throws -> ExtractionWrittenFile {
        guard journal.destinationSessionID == destination.sessionID else {
            throw ExtractionFileWriterError.failed(code: .destinationUnavailable, path: path,
                message: "Ownership journal does not belong to this active destination session.", cleanup: .notAttempted)
        }
        guard path.depth > 0, path.depth <= limits.maximumPathDepth,
              path.utf8Length <= limits.maximumPathLength else {
            return try fail(.resourceLimitExceeded, path, "Destination path exceeds configured limits.",
                            cancellation: cancellation, onCleanup: onCleanup)
        }
        guard preflight.isWriteReady, preflight.destinationSessionID == destination.sessionID,
              let validatedInventory = preflight.inventory,
              preflight.requiredAllocatedBytes != nil else {
            return try fail(.invalidSource, path,
                "A successful preflight bound to this destination session is required before writing.",
                cancellation: cancellation, onCleanup: onCleanup)
        }
        guard let expected = cursor.logicalSizeBytes else {
            return try fail(.sourceRead, path, "Source cursor is no longer available.",
                            cancellation: cancellation, onCleanup: onCleanup)
        }
        guard let sourceIdentifier = cursor.sourceEntryIdentifier,
              cursor.sourceSessionID == validatedInventory.sessionID,
              validatedInventory.contains(sourceIdentifier),
              cursor.isAuthorized(by: validatedInventory.validationID),
              cursor.sourceRelativePath == path else {
            return try fail(.invalidSource, path,
                "Cursor, validated inventory, and destination path are not from the same successful source validation.",
                cancellation: cancellation, onCleanup: onCleanup)
        }
        let chunkBytes = min(limits.maximumSourceChunkBytes, cursor.maximumChunkBytes, 64 * 1024)
        do {
            return try destination.writeSequentialFile(at: path, expectedByteCount: expected,
                journal: journal, maximumChunkBytes: chunkBytes,
                maximumPathDepth: limits.maximumPathDepth, maximumPathLength: limits.maximumPathLength,
                cancellation: cancellation, onBytesWritten: onBytesWritten) {
                    try cursor.readNext(maximumBytes: chunkBytes,
                                        cancellation: cancellation)
                }
        } catch {
            let isCancellation = (error as? ExtractionDestinationError) == .cancelled ||
                (error as? ExtractionCursorError) == .cancelled || cancellation.isCancelled
            onCleanup?(isCancellation)
            let cleanup = destination.cleanupOwnedEntries(using: journal)
            let code: ExtractionFailureCode
            if (error as? ExtractionDestinationError) == .cancelled || (error as? ExtractionCursorError) == .cancelled {
                if cleanup.isIncomplete {
                    throw ExtractionFileWriterError.cleanupIncomplete(
                        cancellationRequested: true,
                        code: nil,
                        path: path,
                        message: String(describing: error),
                        cleanup: cleanup)
                }
                throw ExtractionFileWriterError.cancelled(cleanup: cleanup)
            } else if error is ExtractionCursorError || error is ExtractionSourceSessionError {
                code = .sourceRead
            } else if let destinationError = error as? ExtractionDestinationError,
                      case .unsafePath(_) = destinationError {
                code = .unsafePath
            } else if let journalError = error as? ExtractionOwnershipJournalError,
                      journalError == .resourceLimitExceeded {
                code = .resourceLimitExceeded
            } else {
                code = .destinationWrite
            }
            let message = String(describing: error)
            if cleanup.isIncomplete {
                throw ExtractionFileWriterError.cleanupIncomplete(cancellationRequested: cancellation.isCancelled,
                    code: cancellation.isCancelled ? nil : code, path: path, message: message, cleanup: cleanup)
            }
            if cancellation.isCancelled {
                throw ExtractionFileWriterError.cancelled(cleanup: cleanup)
            }
            throw ExtractionFileWriterError.failed(code: code, path: path, message: message, cleanup: cleanup)
        }
    }

    func cleanup() -> ExtractionCleanupOutcome {
        guard journal.destinationSessionID == destination.sessionID else {
            return .incomplete(removedPartialFileCount: 0, remainingPartialFileCount: nil,
                message: "Ownership journal belongs to a different destination session; no cleanup was attempted.")
        }
        return destination.cleanupOwnedEntries(using: journal)
    }

    func verifyDestinationReadback(of written: ExtractionWrittenFile,
                                   cancellation: InspectionCancellationToken) throws -> Bool {
        guard !written.isIndependentReadbackVerification else { return false }
        return try destination.verifyWrittenFile(at: written.path, expectedByteCount: written.byteCount,
            expectedSHA256: written.incrementalSHA256, journal: journal, cancellation: cancellation)
    }

    private func fail(_ code: ExtractionFailureCode, _ path: ExtractionRelativePath, _ message: String,
                      cancellation: InspectionCancellationToken,
                      onCleanup: ((Bool) -> Void)?) throws -> ExtractionWrittenFile {
        onCleanup?(cancellation.isCancelled)
        let cleanup = destination.cleanupOwnedEntries(using: journal)
        if cleanup.isIncomplete {
            throw ExtractionFileWriterError.cleanupIncomplete(cancellationRequested: cancellation.isCancelled,
                code: cancellation.isCancelled ? nil : code, path: path, message: message, cleanup: cleanup)
        }
        if cancellation.isCancelled { throw ExtractionFileWriterError.cancelled(cleanup: cleanup) }
        throw ExtractionFileWriterError.failed(code: code, path: path, message: message, cleanup: cleanup)
    }
}
