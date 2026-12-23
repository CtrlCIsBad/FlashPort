import Foundation

/// Live execution state for M1 read-only ISO selection and inspection.
enum ISOInspectionStage: Equatable, Sendable {
    case idle
    case validatingSelection
    case waitingForProvider
    case inspecting(bytesRead: UInt64, totalBytes: UInt64?)
    case analyzing
    case complete
    case cancelled
    case failed

    var isRunning: Bool {
        switch self {
        case .validatingSelection, .waitingForProvider, .inspecting, .analyzing:
            return true
        case .idle, .complete, .cancelled, .failed:
            return false
        }
    }

    var statusText: String {
        switch self {
        case .idle:
            return "No ISO inspection has been run."
        case .validatingSelection:
            return "Validating selected file..."
        case .waitingForProvider:
            return "Waiting for file provider / materialization..."
        case .inspecting(let bytesRead, let totalBytes):
            if let totalBytes, totalBytes > 0 {
                let pct = min(100, Int((Double(bytesRead) / Double(totalBytes)) * 100.0))
                return "Inspecting and hashing (\(pct)%)..."
            }
            return "Inspecting and hashing..."
        case .complete:
            return "Inspection complete."
        case .analyzing:
            return "Analyzing filesystem and boot configuration evidence..."
        case .cancelled:
            return "Inspection cancelled. No final SHA-256 digest was produced."
        case .failed:
            return "Inspection incomplete or failed."
        }
    }
}

/// Overall classification of read-only structural checks for an inspected file.
enum ISOOverallStatus: String, Equatable, Sendable {
    case recognized
    case unknown
    case malformedOrTruncated

    var displayTitle: String {
        switch self {
        case .recognized:
            return "Recognized Image Structures"
        case .unknown:
            return "Unknown / Unrecognized Format"
        case .malformedOrTruncated:
            return "Malformed or Truncated Structure"
        }
    }
}

/// Individual structural indicator checked by `ISOStructureParser`.
struct ISOStructureFinding: Equatable, Identifiable, Sendable {
    enum StructureKind: String, Equatable, Sendable {
        case iso9660
        case elTorito
        case udf
        case mbr
        case gpt

        var displayName: String {
            switch self {
            case .iso9660: return "ISO 9660 (ECMA-119)"
            case .elTorito: return "El Torito Boot Record"
            case .udf: return "UDF (ECMA-167)"
            case .mbr: return "MBR / Hybrid Partition Table"
            case .gpt: return "GUID Partition Table (GPT)"
            }
        }
    }

    enum FindingStatus: String, Equatable, Sendable {
        case recognized
        case notDetected
        case incomplete
        case malformedOrTruncated

        var label: String {
            switch self {
            case .recognized: return "Recognized"
            case .notDetected: return "Not detected"
            case .incomplete: return "Incomplete"
            case .malformedOrTruncated: return "Malformed / Truncated"
            }
        }
    }

    let id: String
    let kind: StructureKind
    let status: FindingStatus
    let summary: String
    let details: [String]
    let limitationNote: String
}

/// Aggregated structural inspection output for a bounded prefix of an ISO image.
struct ISOStructuralReport: Equatable, Sendable {
    let overallStatus: ISOOverallStatus
    let findings: [ISOStructureFinding]
    let warnings: [String]
    let inspectedHeaderBytes: Int
    let primaryVolumeDescriptor: ISO9660PrimaryVolumeDescriptor?
    let supplementaryVolumeDescriptors: [ISO9660SupplementaryVolumeDescriptor]
    let elToritoCatalogLBA: UInt32?

    init(overallStatus: ISOOverallStatus, findings: [ISOStructureFinding], warnings: [String],
         inspectedHeaderBytes: Int, primaryVolumeDescriptor: ISO9660PrimaryVolumeDescriptor?,
         supplementaryVolumeDescriptors: [ISO9660SupplementaryVolumeDescriptor], elToritoCatalogLBA: UInt32? = nil) {
        self.overallStatus = overallStatus
        self.findings = findings
        self.warnings = warnings
        self.inspectedHeaderBytes = inspectedHeaderBytes
        self.primaryVolumeDescriptor = primaryVolumeDescriptor
        self.supplementaryVolumeDescriptors = supplementaryVolumeDescriptors
        self.elToritoCatalogLBA = elToritoCatalogLBA
    }
}

enum ISOCloudClassification: Equatable, Sendable {
    case local
    case cloud
    case unknown
}

/// Safe user-facing metadata for a selected ISO file (never includes private paths).
struct ISOSelectedFileMetadata: Equatable, Sendable {
    let url: URL
    let filename: String
    let exactByteCount: UInt64?
    let providerLabel: String?
    let cloudClassification: ISOCloudClassification
    let requiresDownload: Bool
}

/// Final outcome of an M1 read-only ISO inspection run.
struct ISOInspectionReport: Equatable, Sendable {
    enum Outcome: Equatable, Sendable {
        case completed
        case cancelled
        case failed
    }

    let filename: String
    let providerLabel: String?
    let expectedByteCount: UInt64?
    let bytesRead: UInt64
    let sha256Hex: String?
    let structuralReport: ISOStructuralReport?
    let outcome: Outcome
    let errorDescription: String?
    let warnings: [String]
    let compatibilitySourceAnalysis: ISOCompatibilitySourceAnalysis?

    init(filename: String, providerLabel: String?, expectedByteCount: UInt64?, bytesRead: UInt64,
         sha256Hex: String?, structuralReport: ISOStructuralReport?, outcome: Outcome,
         errorDescription: String?, warnings: [String],
         compatibilitySourceAnalysis: ISOCompatibilitySourceAnalysis? = nil) {
        self.filename = filename
        self.providerLabel = providerLabel
        self.expectedByteCount = expectedByteCount
        self.bytesRead = bytesRead
        self.sha256Hex = sha256Hex
        self.structuralReport = structuralReport
        self.outcome = outcome
        self.errorDescription = errorDescription
        self.warnings = warnings
        self.compatibilitySourceAnalysis = compatibilitySourceAnalysis
    }
}
