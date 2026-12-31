import Foundation

enum ExtractionInventoryValidationError: Error, Equatable, Sendable {
    case cancelled
    case sourceNotCommitted
    case degradedSource
    case foreignOrStaleIdentifier
    case unsafePath
    case pathExceedsLimits
    case duplicatePath
    case pathCollision
    case fileDirectoryConflict
    case ancestorIsFile
    case missingParentDirectory
    case unsupportedEntryType
    case resourceLimitExceeded
    case arithmeticOverflow
    case inconsistentSourceInventory

    var status: ISOFilesystemReadStatus {
        switch self {
        case .cancelled: return .cancelled
        case .sourceNotCommitted, .foreignOrStaleIdentifier: return .incomplete
        case .degradedSource, .pathExceedsLimits, .unsupportedEntryType, .resourceLimitExceeded: return .unsupported
        case .unsafePath, .duplicatePath, .pathCollision, .fileDirectoryConflict,
             .ancestorIsFile, .missingParentDirectory,
             .arithmeticOverflow, .inconsistentSourceInventory: return .malformed
        }
    }

    var message: String {
        switch self {
        case .cancelled: return "Extraction inventory validation was cancelled."
        case .sourceNotCommitted: return "No complete trusted source inventory has been committed."
        case .degradedSource: return "A degraded filesystem view cannot be used for extraction."
        case .foreignOrStaleIdentifier: return "The inventory contains a foreign, stale, or unrecognized source entry identifier."
        case .unsafePath: return "The source contains an unsafe extraction path."
        case .pathExceedsLimits: return "A source path exceeds the configured extraction path limits."
        case .duplicatePath: return "The source contains an exact duplicate extraction path."
        case .pathCollision: return "The source contains paths that collide after case folding or Unicode normalization."
        case .fileDirectoryConflict: return "The same extraction path is used for both a file and a directory."
        case .ancestorIsFile: return "A regular file is an ancestor of another extraction path."
        case .missingParentDirectory: return "A source entry has no explicitly enumerated parent directory."
        case .unsupportedEntryType: return "The source contains a symbolic link or unsupported entry type."
        case .resourceLimitExceeded: return "The extraction inventory exceeds a configured resource limit."
        case .arithmeticOverflow: return "The extraction inventory byte total overflowed."
        case .inconsistentSourceInventory: return "The committed source inventory is internally inconsistent."
        }
    }
}

struct ExtractionReadyInventoryEntry: Equatable, Sendable {
    let identifier: ExtractionEntryIdentifier
    let entry: ExtractionInventoryEntry
}

/// An immutable, fully validated view of entries committed by one source session.
/// It contains no physical extents; only the owning session can resolve its identifiers.
struct ExtractionReadyInventory: Equatable, Sendable {
    let sessionID: UUID
    /// Fresh token issued by one successful validation pass; stale copies cannot authorize cursors.
    let validationID: UUID
    let entries: [ExtractionReadyInventoryEntry]
    let totalLogicalFileBytes: UInt64
    let filesystemKind: ExtractionSourceFilesystemKind
    private let identifiers: Set<ExtractionEntryIdentifier>

    init(sessionID: UUID, validationID: UUID, entries: [ExtractionReadyInventoryEntry],
         totalLogicalFileBytes: UInt64, filesystemKind: ExtractionSourceFilesystemKind) {
        self.sessionID = sessionID
        self.validationID = validationID
        self.entries = entries
        self.totalLogicalFileBytes = totalLogicalFileBytes
        self.filesystemKind = filesystemKind
        self.identifiers = Set(entries.map(\.identifier))
    }

    func contains(_ identifier: ExtractionEntryIdentifier) -> Bool {
        identifiers.contains(identifier)
    }
}

/// Central path, namespace, arithmetic and resource validation for a committed source view.
/// The trie keeps validation linear in the total number of path components.
enum ExtractionInventoryValidator {
    private struct TrieNode {
        var children: [String: Int] = [:]
        var originalComponent: Data?
        var kind: ExtractionEntryKind?
    }

    static func validate(_ source: ExtractionSourceInventory, limits: ExtractionResourceLimits,
                         cancellation: InspectionCancellationToken,
                         sessionID expectedSessionID: UUID? = nil) throws -> ExtractionReadyInventory {
        guard !cancellation.isCancelled else { throw ExtractionInventoryValidationError.cancelled }
        guard source.entries.count <= limits.maximumInventoryEntries else {
            throw ExtractionInventoryValidationError.resourceLimitExceeded
        }
        guard let ownerID = expectedSessionID ?? source.entries.first?.identifier.sessionID else {
            throw ExtractionInventoryValidationError.sourceNotCommitted
        }

        var retainedEstimate: UInt64 = 0
        func charge(_ amount: UInt64) throws {
            let (next, overflow) = retainedEstimate.addingReportingOverflow(amount)
            guard !overflow, next <= limits.maximumMetadataMemoryBytes else {
                throw ExtractionInventoryValidationError.resourceLimitExceeded
            }
            retainedEstimate = next
        }

        // Account for both the temporary ordering index and the retained O(1) identifier set.
        let (indexBytes, indexOverflow) = UInt64(source.entries.count).multipliedReportingOverflow(by: 48)
        guard !indexOverflow else { throw ExtractionInventoryValidationError.arithmeticOverflow }
        try charge(indexBytes)
        var cancelledDuringSort = false
        let orderedIndices = source.entries.indices.sorted { lhs, rhs in
            if cancellation.isCancelled { cancelledDuringSort = true }
            let left = source.entries[lhs].entry.path
            let right = source.entries[rhs].entry.path
            if left.depth != right.depth { return left.depth < right.depth }
            if left.value.utf8.elementsEqual(right.value.utf8) {
                return source.entries[lhs].entry.kind.rawValue < source.entries[rhs].entry.kind.rawValue
            }
            return left.value.utf8.lexicographicallyPrecedes(right.value.utf8)
        }
        if cancelledDuringSort { throw ExtractionInventoryValidationError.cancelled }
        try checkCancellation(cancellation)

        var nodes = [TrieNode()]
        var exactPaths: [Data: ExtractionEntryKind] = [:]
        var validatedEntries: [ExtractionReadyInventoryEntry] = []
        validatedEntries.reserveCapacity(source.entries.count)
        var totalLogicalBytes: UInt64 = 0

        for sourceIndex in orderedIndices {
            try checkCancellation(cancellation)
            let sourceEntry = source.entries[sourceIndex]
            guard sourceEntry.identifier.sessionID == ownerID else {
                throw ExtractionInventoryValidationError.foreignOrStaleIdentifier
            }
            let originalPath = sourceEntry.entry.path.value
            let path: ExtractionRelativePath
            do {
                path = try ExtractionRelativePath(originalPath,
                    maximumDepth: limits.maximumPathDepth, maximumUTF8Bytes: limits.maximumPathLength)
            } catch let error as ExtractionModelError {
                if error == .pathExceedsLimits { throw ExtractionInventoryValidationError.pathExceedsLimits }
                throw ExtractionInventoryValidationError.unsafePath
            } catch {
                throw ExtractionInventoryValidationError.unsafePath
            }
            guard path.components.count == sourceEntry.entry.path.components.count,
                  path.value.utf8.elementsEqual(sourceEntry.entry.path.value.utf8) else {
                throw ExtractionInventoryValidationError.unsafePath
            }
            guard sourceEntry.entry.kind != .symbolicLink else {
                throw ExtractionInventoryValidationError.unsupportedEntryType
            }
            if sourceEntry.entry.kind == .directory, sourceEntry.entry.logicalSizeBytes != 0 {
                throw ExtractionInventoryValidationError.inconsistentSourceInventory
            }

            let (pathEstimate, pathOverflow) = UInt64(path.utf8Length).multipliedReportingOverflow(by: 3)
            guard !pathOverflow else { throw ExtractionInventoryValidationError.arithmeticOverflow }
            let (entryEstimate, entryOverflow) = pathEstimate.addingReportingOverflow(320)
            guard !entryOverflow else { throw ExtractionInventoryValidationError.arithmeticOverflow }
            try charge(entryEstimate)

            let exactKey = Data(path.value.utf8)
            if let previousKind = exactPaths[exactKey] {
                if previousKind != sourceEntry.entry.kind {
                    throw ExtractionInventoryValidationError.fileDirectoryConflict
                }
                throw ExtractionInventoryValidationError.duplicatePath
            }
            exactPaths[exactKey] = sourceEntry.entry.kind

            var nodeIndex = 0
            var parentNodeIndex: Int?
            for (componentIndex, component) in path.components.enumerated() {
                try checkCancellation(cancellation)
                if nodes[nodeIndex].kind == .regularFile {
                    throw ExtractionInventoryValidationError.ancestorIsFile
                }
                let componentBytes = Data(component.utf8)
                let canonicalKey = component.precomposedStringWithCanonicalMapping
                    .folding(options: [.caseInsensitive], locale: Locale(identifier: "en_US_POSIX"))
                let childIndex: Int
                if let existingIndex = nodes[nodeIndex].children[canonicalKey] {
                    guard let existingBytes = nodes[existingIndex].originalComponent,
                          existingBytes == componentBytes else {
                        if componentIndex == path.components.count - 1,
                           let existingKind = nodes[existingIndex].kind,
                           existingKind != sourceEntry.entry.kind {
                            throw ExtractionInventoryValidationError.fileDirectoryConflict
                        }
                        throw ExtractionInventoryValidationError.pathCollision
                    }
                    childIndex = existingIndex
                } else {
                    let (componentCost, componentOverflow) = UInt64(componentBytes.count)
                        .multipliedReportingOverflow(by: 3)
                    guard !componentOverflow else { throw ExtractionInventoryValidationError.arithmeticOverflow }
                    let (nodeCost, nodeOverflow) = componentCost.addingReportingOverflow(192)
                    guard !nodeOverflow else { throw ExtractionInventoryValidationError.arithmeticOverflow }
                    try charge(nodeCost)
                    childIndex = nodes.count
                    nodes.append(TrieNode(children: [:], originalComponent: componentBytes, kind: nil))
                    nodes[nodeIndex].children[canonicalKey] = childIndex
                }
                if componentIndex == path.components.count - 1 { parentNodeIndex = nodeIndex }
                nodeIndex = childIndex
            }

            if let existingKind = nodes[nodeIndex].kind {
                if existingKind != sourceEntry.entry.kind {
                    throw ExtractionInventoryValidationError.fileDirectoryConflict
                }
                throw ExtractionInventoryValidationError.pathCollision
            }
            if path.depth > 1 {
                guard let parentNodeIndex else { throw ExtractionInventoryValidationError.inconsistentSourceInventory }
                guard nodes[parentNodeIndex].kind == .directory else {
                    throw nodes[parentNodeIndex].kind == .regularFile
                        ? ExtractionInventoryValidationError.ancestorIsFile
                        : ExtractionInventoryValidationError.missingParentDirectory
                }
            }
            nodes[nodeIndex].kind = sourceEntry.entry.kind

            if sourceEntry.entry.kind == .regularFile {
                let (sum, overflow) = totalLogicalBytes.addingReportingOverflow(sourceEntry.entry.logicalSizeBytes)
                guard !overflow else { throw ExtractionInventoryValidationError.arithmeticOverflow }
                totalLogicalBytes = sum
            }
            validatedEntries.append(ExtractionReadyInventoryEntry(identifier: sourceEntry.identifier,
                entry: try ExtractionInventoryEntry(path: path, kind: sourceEntry.entry.kind,
                                                logicalSizeBytes: sourceEntry.entry.logicalSizeBytes)))
        }

        try checkCancellation(cancellation)
        guard totalLogicalBytes == source.totalLogicalFileBytes else {
            throw ExtractionInventoryValidationError.inconsistentSourceInventory
        }
        return ExtractionReadyInventory(sessionID: ownerID, validationID: UUID(), entries: validatedEntries, totalLogicalFileBytes: totalLogicalBytes,
                                         filesystemKind: source.filesystemKind)
    }

    private static func checkCancellation(_ cancellation: InspectionCancellationToken) throws {
        if cancellation.isCancelled { throw ExtractionInventoryValidationError.cancelled }
    }
}
