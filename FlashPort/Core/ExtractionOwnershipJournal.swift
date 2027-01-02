import Foundation

enum ExtractionOwnedEntryKind: String, Equatable, Sendable { case directory, regularFile }

struct ExtractionOwnedIdentity: Equatable, Sendable {
    let device: UInt64
    let inode: UInt64
}

enum ExtractionOwnershipState: Equatable, Sendable {
    case creationPending
    case ownershipUncertain
    case provisional(ExtractionOwnedIdentity)
    case synchronized(ExtractionOwnedIdentity)
    case notCreated
    case removed
}

struct ExtractionOwnershipRecord: Equatable, Sendable {
    let id: UUID
    let path: ExtractionRelativePath
    let kind: ExtractionOwnedEntryKind
    let expectedByteCount: UInt64
    let bytesWritten: UInt64
    let state: ExtractionOwnershipState
}

enum ExtractionOwnershipJournalError: Error, Equatable, Sendable {
    case resourceLimitExceeded
    case duplicatePath
    case unknownRecord
    case invalidTransition
}

/// Operation-local, bounded ownership evidence. Its metadata charge is a conservative estimate,
/// not an exact process-memory limit. It is intentionally in-memory only; it does not provide
/// persistent crash recovery. Every successful creation reserves a record first.
final class ExtractionOwnershipJournal: @unchecked Sendable {
    private struct MutableRecord {
        let id: UUID
        let path: ExtractionRelativePath
        let kind: ExtractionOwnedEntryKind
        let expectedByteCount: UInt64
        var bytesWritten: UInt64
        var state: ExtractionOwnershipState

        var snapshot: ExtractionOwnershipRecord {
            ExtractionOwnershipRecord(id: id, path: path, kind: kind,
                expectedByteCount: expectedByteCount, bytesWritten: bytesWritten, state: state)
        }
    }

    private let lock = NSLock()
    private let limits: ExtractionResourceLimits
    let destinationSessionID: UUID?
    private var records: [MutableRecord] = []
    private var indicesByPath: [String: Int] = [:]
    private var indicesByID: [UUID: Int] = [:]
    private var estimatedMetadataBytes: UInt64 = 0
    private var diagnostics: [String] = []
    private var diagnosticsOverflowRecorded = false

    private static let maximumDiagnosticCount = 64
    private static let maximumDiagnosticMessageBytes = 512

    init(limits: ExtractionResourceLimits = .standard, destinationSessionID: UUID? = nil) {
        self.limits = limits
        self.destinationSessionID = destinationSessionID
    }

    func snapshot() -> [ExtractionOwnershipRecord] {
        lock.lock(); defer { lock.unlock() }
        return records.map(\.snapshot)
    }

    /// Keeps a bounded operation-local trail of ownership and cleanup evidence.
    /// Diagnostic messages are capped at 512 UTF-8 bytes and 64 entries.
    func recordDiagnostic(_ message: String) {
        var boundedBytes = message.utf8.prefix(Self.maximumDiagnosticMessageBytes)
        while String(bytes: boundedBytes, encoding: .utf8) == nil {
            boundedBytes = boundedBytes.dropLast()
        }
        let boundedMessage = String(decoding: boundedBytes, as: UTF8.self)
        lock.lock(); defer { lock.unlock() }
        if diagnostics.count < Self.maximumDiagnosticCount {
            diagnostics.append(boundedMessage)
        } else if !diagnosticsOverflowRecorded {
            diagnostics[Self.maximumDiagnosticCount - 1] = "Additional ownership diagnostics omitted at the bounded limit."
            diagnosticsOverflowRecorded = true
        }
    }

    func diagnosticSnapshot() -> [String] {
        lock.lock(); defer { lock.unlock() }
        return diagnostics
    }

    func record(at path: ExtractionRelativePath) -> ExtractionOwnershipRecord? {
        lock.lock(); defer { lock.unlock() }
        guard let index = indicesByPath[path.value] else { return nil }
        return records[index].snapshot
    }

    func reserve(path: ExtractionRelativePath, kind: ExtractionOwnedEntryKind,
                 expectedByteCount: UInt64 = 0) throws -> UUID {
        lock.lock(); defer { lock.unlock() }
        guard indicesByPath[path.value] == nil else { throw ExtractionOwnershipJournalError.duplicatePath }
        guard records.count < limits.maximumInventoryEntries,
              path.depth <= limits.maximumPathDepth, path.utf8Length <= limits.maximumPathLength else {
            throw ExtractionOwnershipJournalError.resourceLimitExceeded
        }
        let (pathCharge, pathOverflow) = UInt64(path.utf8Length).multipliedReportingOverflow(by: 3)
        let (charge, chargeOverflow) = pathCharge.addingReportingOverflow(320)
        let (nextBytes, totalOverflow) = estimatedMetadataBytes.addingReportingOverflow(charge)
        guard !pathOverflow, !chargeOverflow, !totalOverflow, nextBytes <= limits.maximumMetadataMemoryBytes else {
            throw ExtractionOwnershipJournalError.resourceLimitExceeded
        }
        let id = UUID()
        indicesByPath[path.value] = records.count
        indicesByID[id] = records.count
        records.append(MutableRecord(id: id, path: path, kind: kind,
            expectedByteCount: expectedByteCount, bytesWritten: 0, state: .creationPending))
        estimatedMetadataBytes = nextBytes
        return id
    }

    func markCreated(_ id: UUID) throws { try update(id) { record in
        guard record.state == .creationPending else { throw ExtractionOwnershipJournalError.invalidTransition }
        record.state = .ownershipUncertain
    } }

    func markNotCreated(_ id: UUID) throws { try update(id) { record in
        guard record.state == .creationPending else { throw ExtractionOwnershipJournalError.invalidTransition }
        record.state = .notCreated
    } }

    func markUncertain(_ id: UUID) throws { try update(id) { record in
        guard record.state != .notCreated, record.state != .removed else {
            throw ExtractionOwnershipJournalError.invalidTransition
        }
        record.state = .ownershipUncertain
    } }

    func markProvisional(_ id: UUID, identity: ExtractionOwnedIdentity, bytesWritten: UInt64? = nil) throws {
        try update(id) { record in
            guard record.kind == .regularFile || record.kind == .directory else {
                throw ExtractionOwnershipJournalError.invalidTransition
            }
            guard record.state != .notCreated, record.state != .removed else {
                throw ExtractionOwnershipJournalError.invalidTransition
            }
            if let bytesWritten { record.bytesWritten = bytesWritten }
            record.state = .provisional(identity)
        }
    }

    func markSynchronized(_ id: UUID, identity: ExtractionOwnedIdentity, bytesWritten: UInt64) throws {
        try update(id) { record in
            guard record.kind == .regularFile,
                  Self.isOwned(record.state), bytesWritten == record.expectedByteCount else {
                throw ExtractionOwnershipJournalError.invalidTransition
            }
            record.bytesWritten = bytesWritten
            record.state = .synchronized(identity)
        }
    }

    func updateBytesWritten(_ id: UUID, bytesWritten: UInt64) throws {
        try update(id) { record in
            guard record.kind == .regularFile, Self.isOwned(record.state),
                  bytesWritten <= record.expectedByteCount else {
                throw ExtractionOwnershipJournalError.invalidTransition
            }
            record.bytesWritten = bytesWritten
        }
    }

    func markRemoved(_ id: UUID) throws { try update(id) { record in
        guard record.state != .creationPending else { throw ExtractionOwnershipJournalError.invalidTransition }
        record.state = .removed
    } }

    private static func isOwned(_ state: ExtractionOwnershipState) -> Bool {
        switch state {
        case .provisional, .synchronized: return true
        case .creationPending, .ownershipUncertain, .notCreated, .removed: return false
        }
    }

    private func update(_ id: UUID, body: (inout MutableRecord) throws -> Void) throws {
        lock.lock(); defer { lock.unlock() }
        guard let index = indicesByID[id] else {
            throw ExtractionOwnershipJournalError.unknownRecord
        }
        try body(&records[index])
    }
}
