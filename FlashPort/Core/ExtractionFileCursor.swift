import Foundation

enum ExtractionCursorError: Error, Equatable, Sendable {
    case invalidChunkSize
    case cancelled
    case sessionInvalidated
    case unknownEntry
    case shortRead
    case sourceChanged
    case invalidExtentCoverage
    case sourceRead(String)
}

struct ExtractionCursorChunk: Equatable, Sendable {
    let logicalOffset: UInt64
    let data: Data
    /// True when this chunk reaches logical EOF. A zero-byte file returns an empty EOF chunk.
    let isEOF: Bool
}

/// Sequential bounded reader for one session-validated regular file. Cursor position,
/// extent index, logical size and read limits are owned by the session, so callers cannot
/// supply alternate physical ranges or mutate cursor progress. The source lock serializes
/// all cursors sharing the same reader.
final class ExtractionFileCursor {
    private let session: ExtractionSourceSession
    private let identifier: ExtractionCursorIdentifier

    init(session: ExtractionSourceSession, identifier: ExtractionCursorIdentifier) {
        self.session = session
        self.identifier = identifier
    }

    deinit {
        session.releaseCursor(identifier)
    }

    var logicalSizeBytes: UInt64? { session.cursorLogicalSize(identifier) }
    var currentLogicalOffset: UInt64? { session.cursorLogicalPosition(identifier) }
    var sourceSessionID: UUID { session.sessionID }
    var maximumChunkBytes: Int { session.maximumCursorChunkBytes }
    var sourceRelativePath: ExtractionRelativePath? { session.cursorSourcePath(identifier) }
    var sourceEntryIdentifier: ExtractionEntryIdentifier? { session.cursorSourceIdentifier(identifier) }
    func isAuthorized(by validationID: UUID) -> Bool { session.cursorIsAuthorized(identifier, validationID: validationID) }

    func readNext(maximumBytes: Int? = nil,
                  cancellation: InspectionCancellationToken) throws -> ExtractionCursorChunk {
        try session.readNext(identifier: identifier, maximumBytes: maximumBytes, cancellation: cancellation)
    }
}
