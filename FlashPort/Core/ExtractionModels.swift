import Foundation

enum ExtractionModelError: Error, Equatable, Sendable {
    case invalidResourceLimits
    case invalidRelativePath
    case pathExceedsLimits
    case inventoryExceedsLimit
    case duplicatePath
    case directoryHasNonzeroSize
    case arithmeticOverflow
    case progressExceedsTotal
    case inconsistentResult
}

enum ExtractionOperationStage: String, CaseIterable, Equatable, Sendable {
    case idle
    case preparing
    case preflight
    case extracting
    case verifying
    case finalizing
    case cancelling
    case cleaningUp
    case completed
    case cancelled
    case failed

    var isTerminal: Bool {
        self == .completed || self == .cancelled || self == .failed
    }
}

struct ExtractionRelativePath: Equatable, Hashable, Sendable {
    let value: String
    let components: [String]
    var depth: Int { components.count }
    var utf8Length: Int { value.utf8.count }

    init(_ value: String, maximumDepth: Int = 1_024, maximumUTF8Bytes: Int = 32_768) throws {
        let pieces = value.split(separator: "/", omittingEmptySubsequences: false)
        guard !value.isEmpty, !value.hasPrefix("/"), !value.hasSuffix("/"),
              !value.contains("\\"), !value.contains(":"),
              pieces.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }),
              !value.unicodeScalars.contains(where: {
                  $0.value <= 0x1f || (0x7f...0x9f).contains($0.value)
              }) else {
            throw ExtractionModelError.invalidRelativePath
        }
        guard maximumDepth > 0, maximumUTF8Bytes > 0,
              value.utf8.count <= maximumUTF8Bytes, pieces.count <= maximumDepth else {
            throw ExtractionModelError.pathExceedsLimits
        }
        self.value = value
        self.components = pieces.map(String.init)
    }
}

enum ExtractionEntryKind: String, Equatable, Sendable {
    case directory
    case regularFile
    case symbolicLink
}

struct ExtractionInventoryEntry: Equatable, Sendable {
    let path: ExtractionRelativePath
    let kind: ExtractionEntryKind
    let logicalSizeBytes: UInt64

    init(path: ExtractionRelativePath, kind: ExtractionEntryKind, logicalSizeBytes: UInt64) throws {
        guard kind != .directory || logicalSizeBytes == 0 else {
            throw ExtractionModelError.directoryHasNonzeroSize
        }
        self.path = path
        self.kind = kind
        self.logicalSizeBytes = logicalSizeBytes
    }

    init(path: String, kind: ExtractionEntryKind, logicalSizeBytes: UInt64,
         maximumPathDepth: Int = 1_024, maximumPathLength: Int = 32_768) throws {
        try self.init(path: ExtractionRelativePath(path, maximumDepth: maximumPathDepth,
                                                   maximumUTF8Bytes: maximumPathLength),
                      kind: kind, logicalSizeBytes: logicalSizeBytes)
    }
}

/// Extraction-specific bounds wrap the shared filesystem limits so both readers use
/// the same safe defaults and no physical extents become extraction inputs.
struct ExtractionResourceLimits: Equatable, Sendable {
    let filesystemLimits: ISOFilesystemLimits

    var maximumInventoryEntries: Int { filesystemLimits.maximumEntryCount }
    /// Conservative inventory-metadata estimate; this is not an exact process-memory limit.
    var maximumMetadataMemoryBytes: UInt64 { filesystemLimits.maximumMetadataBytes }
    var maximumPathDepth: Int { filesystemLimits.maximumDepth }
    var maximumPathLength: Int { filesystemLimits.maximumPathLength }
    var maximumExtentCount: Int { filesystemLimits.maximumExtentCount }
    var maximumSourceChunkBytes: Int { filesystemLimits.maximumReadBytes }

    init(filesystemLimits: ISOFilesystemLimits) throws {
        guard Self.isValid(filesystemLimits) else { throw ExtractionModelError.invalidResourceLimits }
        self.filesystemLimits = filesystemLimits
    }

    static let standard = ExtractionResourceLimits(uncheckedFilesystemLimits: .default)

    private init(uncheckedFilesystemLimits filesystemLimits: ISOFilesystemLimits) {
        self.filesystemLimits = filesystemLimits
    }

    private static func isValid(_ limits: ISOFilesystemLimits) -> Bool {
        (1...1_000_000).contains(limits.maximumEntryCount)
            && (UInt64(1)...UInt64(1_073_741_824)).contains(limits.maximumMetadataBytes)
            && (1...1_024).contains(limits.maximumDepth)
            && (1...32_768).contains(limits.maximumPathLength)
            && (1...1_000_000).contains(limits.maximumExtentCount)
            && (1...(64 * 1024)).contains(limits.maximumReadBytes)
    }
}

struct ExtractionVerificationPolicy: Equatable, Sendable {
    let validatesByteCounts: Bool
    let computesIncrementalSHA256: Bool
    let readsBackDestination: Bool
    let verifiesFullSourceSHA256: Bool

    init(destinationReadback: Bool = false, fullSourceSHA256: Bool = false) {
        validatesByteCounts = true
        computesIncrementalSHA256 = true
        readsBackDestination = destinationReadback
        verifiesFullSourceSHA256 = fullSourceSHA256
    }

    static let standard = ExtractionVerificationPolicy()
}

struct ExtractionRequest: Equatable, Sendable {
    let inventory: [ExtractionInventoryEntry]
    let limits: ExtractionResourceLimits
    let verificationPolicy: ExtractionVerificationPolicy
    let totalLogicalFileBytes: UInt64

    init(inventory: [ExtractionInventoryEntry], limits: ExtractionResourceLimits = .standard,
         verificationPolicy: ExtractionVerificationPolicy = .standard) throws {
        guard inventory.count <= limits.maximumInventoryEntries else {
            throw ExtractionModelError.inventoryExceedsLimit
        }
        var paths = Set<ExtractionRelativePath>()
        var total: UInt64 = 0
        for entry in inventory {
            guard entry.path.depth <= limits.maximumPathDepth,
                  entry.path.utf8Length <= limits.maximumPathLength else {
                throw ExtractionModelError.pathExceedsLimits
            }
            guard paths.insert(entry.path).inserted else { throw ExtractionModelError.duplicatePath }
            if entry.kind == .regularFile {
                let (sum, overflow) = total.addingReportingOverflow(entry.logicalSizeBytes)
                guard !overflow else { throw ExtractionModelError.arithmeticOverflow }
                total = sum
            }
        }
        self.inventory = inventory
        self.limits = limits
        self.verificationPolicy = verificationPolicy
        self.totalLogicalFileBytes = total
    }
}

struct ExtractionProgressSnapshot: Equatable, Sendable {
    let stage: ExtractionOperationStage
    let processedBytes: UInt64
    let totalBytes: UInt64?
    let processedFiles: UInt64
    let totalFiles: UInt64?
    let currentRelativePath: ExtractionRelativePath?
    let elapsedSeconds: TimeInterval
    let measuredBytesPerSecond: Double?
    let estimatedSecondsRemaining: Double?

    var fractionCompleted: Double? {
        if let totalBytes, totalBytes > 0 {
            return min(1, Double(processedBytes) / Double(totalBytes))
        }
        if let totalFiles {
            return totalFiles == 0 ? 1 : min(1, Double(processedFiles) / Double(totalFiles))
        }
        return totalBytes == 0 ? 1 : nil
    }

    init(stage: ExtractionOperationStage, processedBytes: UInt64 = 0, totalBytes: UInt64? = nil,
         processedFiles: UInt64 = 0, totalFiles: UInt64? = nil,
         currentRelativePath: ExtractionRelativePath? = nil, elapsedSeconds: TimeInterval = 0,
         measuredBytesPerSecond: Double? = nil) throws {
        guard totalBytes.map({ processedBytes <= $0 }) ?? true,
              totalFiles.map({ processedFiles <= $0 }) ?? true else {
            throw ExtractionModelError.progressExceedsTotal
        }
        self.stage = stage
        self.processedBytes = processedBytes
        self.totalBytes = totalBytes
        self.processedFiles = processedFiles
        self.totalFiles = totalFiles
        self.currentRelativePath = currentRelativePath
        self.elapsedSeconds = elapsedSeconds.isFinite && elapsedSeconds >= 0 ? elapsedSeconds : 0
        let usableRate = measuredBytesPerSecond.flatMap { $0.isFinite && $0 >= 0 ? $0 : nil }
        self.measuredBytesPerSecond = usableRate
        if let totalBytes, let usableRate, usableRate > 0 {
            let remaining = totalBytes - processedBytes
            let estimate = Double(remaining) / usableRate
            self.estimatedSecondsRemaining = estimate.isFinite ? estimate : nil
        } else if let totalBytes, totalBytes == processedBytes {
            self.estimatedSecondsRemaining = 0
        } else {
            self.estimatedSecondsRemaining = nil
        }
    }
}

enum ExtractionFailureCode: String, Equatable, Sendable {
    case invalidSource
    case sourceChanged
    case sourceRead
    case destinationUnavailable
    case destinationWrite
    case resourceLimitExceeded
    case unsafePath
    case verificationMismatch
    case other
}

struct ExtractionFailure: Equatable, Sendable {
    let code: ExtractionFailureCode
    let message: String
    let relativePath: ExtractionRelativePath?

    init(code: ExtractionFailureCode, message: String, relativePath: ExtractionRelativePath? = nil) {
        self.code = code
        self.message = message
        self.relativePath = relativePath
    }
}

struct ExtractionVerificationEvidence: Equatable, Sendable {
    let byteCountsValidated: Bool
    let incrementalSHA256Validated: Bool
    let destinationReadbackValidated: Bool?
    let fullSourceSHA256Validated: Bool?

    init(destinationReadbackValidated: Bool? = nil, fullSourceSHA256Validated: Bool? = nil) {
        byteCountsValidated = true
        incrementalSHA256Validated = true
        self.destinationReadbackValidated = destinationReadbackValidated
        self.fullSourceSHA256Validated = fullSourceSHA256Validated
    }
}

enum ExtractionVerificationOutcome: Equatable, Sendable {
    case notStarted
    case passed(ExtractionVerificationEvidence)
    case failed(ExtractionFailure)
}

enum ExtractionCleanupOutcome: Equatable, Sendable {
    case notRequired
    case notAttempted
    case completed(removedPartialFileCount: UInt64)
    case incomplete(removedPartialFileCount: UInt64, remainingPartialFileCount: UInt64?, message: String)

    var isIncomplete: Bool {
        if case .incomplete = self { return true }
        return false
    }
}

enum ExtractionTerminalOutcome: String, Equatable, Sendable {
    case succeeded
    case cancelled
    case failed
    case incompleteCleanup
}

struct ExtractionResult: Equatable, Sendable {
    let outcome: ExtractionTerminalOutcome
    let bytesWritten: UInt64
    let filesCompleted: UInt64
    let verification: ExtractionVerificationOutcome
    let cleanup: ExtractionCleanupOutcome
    let failure: ExtractionFailure?
    let cancellationRequested: Bool

    init(outcome: ExtractionTerminalOutcome, bytesWritten: UInt64, filesCompleted: UInt64,
         verification: ExtractionVerificationOutcome, cleanup: ExtractionCleanupOutcome,
         failure: ExtractionFailure? = nil, cancellationRequested: Bool = false) throws {
        let valid: Bool
        switch outcome {
        case .succeeded:
            if case .passed(let evidence) = verification {
                valid = failure == nil
                    && !cancellationRequested
                    && cleanup == .notRequired
                    && evidence.byteCountsValidated
                    && evidence.incrementalSHA256Validated
                    && evidence.destinationReadbackValidated != false
                    && evidence.fullSourceSHA256Validated != false
            } else { valid = false }
        case .cancelled:
            valid = failure == nil && cancellationRequested && !cleanup.isIncomplete
        case .failed:
            // Preserve a concurrent cancellation request alongside the original failure when
            // failure occurred first and cleanup completed safely.
            valid = failure != nil && !cleanup.isIncomplete
        case .incompleteCleanup:
            valid = cleanup.isIncomplete
                && (failure != nil || cancellationRequested)
        }
        guard valid else { throw ExtractionModelError.inconsistentResult }
        self.outcome = outcome
        self.bytesWritten = bytesWritten
        self.filesCompleted = filesCompleted
        self.verification = verification
        self.cleanup = cleanup
        self.failure = failure
        self.cancellationRequested = cancellationRequested
    }
}
