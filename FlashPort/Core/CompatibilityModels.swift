import Foundation

enum CompatibilityOutcome: String, Equatable, Sendable {
    case compatibleCandidate
    case adaptableCandidate
    case actionRequired
    case unverified
    case unsupported
    case invalidImage
    case cancelled
}

enum CompatibilityFindingKind: String, Equatable, Sendable {
    case sourceFilesystem
    case enumeration
    case opticalBootEvidence
    case usbBootEvidence
    case efiArchitecture
    case bootDependency
    case destinationFilesystem
    case capacity
    case fileSizeLimit
    case pathCollision
    case unsupportedEntry
    case destinationState
    case providerUncertainty
    case osIdentification
}

enum CompatibilityFindingDisposition: String, Equatable, Sendable {
    case blocker
    case warning
    case requiredAction
    case information
}

struct CompatibilityFinding: Equatable, Sendable, Identifiable {
    let id: String
    let kind: CompatibilityFindingKind
    let disposition: CompatibilityFindingDisposition
    let message: String
    let path: String?
    let expression: String?
}

enum CompatibilityActionKind: String, Equatable, Sendable {
    case verifyDestinationLabel
    case updateRecognizedBootDependency
    case resolveBootDependency
    case resolvePathCollision
    case provideCapacityInformation
    case chooseSuitableFilesystem
    case handleOversizedFile
    case investigateIncompleteEvidence
    case reviewDestinationState
}

struct CompatibilityRequiredAction: Equatable, Sendable, Identifiable {
    let id: String
    let kind: CompatibilityActionKind
    let description: String
    let path: String?
    let expression: String?
}

enum CompatibilitySourceFilesystem: Equatable, Sendable {
    case iso9660(view: ISO9660FilesystemViewKind?)
    case udf
}

enum CompatibilitySourceEntryKind: Equatable, Sendable {
    case regularFile
    case directory
    case symbolicLink
    case unsupported
}

struct CompatibilitySourceEntry: Equatable, Sendable {
    let path: String
    let kind: CompatibilitySourceEntryKind
    let logicalSize: UInt64
}

struct CompatibilitySourceInventory: Equatable, Sendable {
    let filesystem: CompatibilitySourceFilesystem
    let enumerationStatus: ISOFilesystemReadStatus
    let entries: [CompatibilitySourceEntry]
    let isViewDegraded: Bool
    let viewDiagnostics: [String]

    static func iso9660(entries: [ISO9660FilesystemEntry], status: ISOFilesystemReadStatus,
                        selection: ISO9660FilesystemViewSelection? = nil) -> Self {
        Self(
            filesystem: .iso9660(view: selection?.view),
            enumerationStatus: status,
            entries: entries.map {
                CompatibilitySourceEntry(path: $0.pathString,
                    kind: $0.type == .regularFile ? .regularFile : ($0.type == .directory ? .directory : .symbolicLink),
                    logicalSize: $0.logicalSize)
            },
            isViewDegraded: selection?.isDegraded ?? false,
            viewDiagnostics: selection?.diagnostics ?? []
        )
    }

    static func udf(entries: [UDFFilesystemEntry], status: ISOFilesystemReadStatus) -> Self {
        Self(filesystem: .udf, enumerationStatus: status, entries: entries.map {
            CompatibilitySourceEntry(path: $0.pathString,
                kind: $0.type == .regularFile ? .regularFile : .directory,
                logicalSize: $0.logicalSize)
        }, isViewDegraded: false, viewDiagnostics: [])
    }
}

/// Immutable analysis products captured while the caller-owned coordinated reader is valid.
/// No filesystem reader or source URL is retained here, so destination changes can be planned
/// again without reopening or hashing the ISO.
struct ISOCompatibilitySourceAnalysis: Equatable, Sendable {
    let inventory: CompatibilitySourceInventory
    let isoEnumerationStatus: ISOFilesystemReadStatus
    /// Nil means UDF filesystem enumeration was intentionally skipped after a complete ISO view.
    let udfEnumerationStatus: ISOFilesystemReadStatus?
    let diagnostics: [String]
    let volumeIdentifier: String?
    let elTorito: ElToritoAnalysis
    let efiCandidates: [EFIBootCandidate]
    let efiDiscoveryStatus: ISOFilesystemReadStatus
    let bootConfigurationStatus: ISOFilesystemReadStatus
    let osIdentificationStatus: ISOFilesystemReadStatus
    let bootConfiguration: BootConfigurationAnalysis?
    let osIdentification: OSIdentificationResult?

    func compatibilityPlan(for destination: DestinationVolumeMetadata,
                           cancellation: InspectionCancellationToken = InspectionCancellationToken()) -> CompatibilityPlan {
        CompatibilityEngine.evaluate(.init(source: inventory, elTorito: elTorito,
            efiCandidates: efiCandidates, efiDiscoveryStatus: efiDiscoveryStatus,
            bootConfiguration: bootConfiguration, osIdentification: osIdentification,
            bootConfigurationStatus: bootConfigurationStatus, osIdentificationStatus: osIdentificationStatus,
            destination: destination), cancellation: cancellation)
    }

    func gentooPlan(genericPlan: CompatibilityPlan, destination: DestinationVolumeMetadata,
                    cancellation: InspectionCancellationToken = InspectionCancellationToken()) -> GentooCompatibilityPlan {
        GentooCompatibilityProfile.evaluate(genericPlan: genericPlan, osIdentification: osIdentification,
            bootConfiguration: bootConfiguration, destination: destination, cancellation: cancellation)
    }
}

struct CompatibilityPlanPair: Equatable, Sendable {
    let generic: CompatibilityPlan
    let gentoo: GentooCompatibilityPlan
}

protocol CompatibilityPlanning: Sendable {
    func calculate(source: ISOCompatibilitySourceAnalysis, destination: DestinationVolumeMetadata,
                   cancellation: InspectionCancellationToken) -> CompatibilityPlanPair
}

struct SystemCompatibilityPlanner: CompatibilityPlanning {
    func calculate(source: ISOCompatibilitySourceAnalysis, destination: DestinationVolumeMetadata,
                   cancellation: InspectionCancellationToken) -> CompatibilityPlanPair {
        let generic = source.compatibilityPlan(for: destination, cancellation: cancellation)
        let gentoo = source.gentooPlan(genericPlan: generic, destination: destination, cancellation: cancellation)
        return CompatibilityPlanPair(generic: generic, gentoo: gentoo)
    }
}

enum CompatibilityBootEvidence: Equatable, Sendable {
    case opticalBIOS(platform: ElToritoPlatform, bootableFlagSet: Bool)
    case opticalOtherPlatform(platform: ElToritoPlatform, bootableFlagSet: Bool)
    case opticalEFI(bootableFlagSet: Bool)
    case usbRemovableEFIPath(path: String, architecture: EFIArchitecture, peValidated: Bool, imageKind: EFIImageKind?)
    case usbBIOSConfiguration(paths: [String])
    case unavailable(String)
}

struct CompatibilityRequest: Sendable {
    let source: CompatibilitySourceInventory
    let elTorito: ElToritoAnalysis?
    let efiDiscoveryStatus: ISOFilesystemReadStatus?
    let efiCandidates: [EFIBootCandidate]
    let bootConfiguration: BootConfigurationAnalysis?
    let osIdentification: OSIdentificationResult?
    let bootConfigurationStatus: ISOFilesystemReadStatus?
    let osIdentificationStatus: ISOFilesystemReadStatus?
    let destination: DestinationVolumeMetadata

    init(source: CompatibilitySourceInventory, elTorito: ElToritoAnalysis? = nil,
         efiCandidates: [EFIBootCandidate] = [], efiDiscoveryStatus: ISOFilesystemReadStatus? = nil,
         bootConfiguration: BootConfigurationAnalysis? = nil,
         osIdentification: OSIdentificationResult? = nil,
         bootConfigurationStatus: ISOFilesystemReadStatus? = nil,
         osIdentificationStatus: ISOFilesystemReadStatus? = nil,
         destination: DestinationVolumeMetadata) {
        self.source = source
        self.elTorito = elTorito
        self.efiDiscoveryStatus = efiDiscoveryStatus ?? (efiCandidates.isEmpty ? nil : .success)
        self.efiCandidates = efiCandidates
        self.bootConfiguration = bootConfiguration
        self.osIdentification = osIdentification
        self.bootConfigurationStatus = bootConfigurationStatus
        self.osIdentificationStatus = osIdentificationStatus
        self.destination = destination
    }
}

struct CompatibilityPlan: Equatable, Sendable {
    let outcome: CompatibilityOutcome
    let requiredStorageBytes: UInt64?
    let findings: [CompatibilityFinding]
    let requiredActions: [CompatibilityRequiredAction]
    let bootEvidence: [CompatibilityBootEvidence]
    let isComplete: Bool
    /// A structural plan cannot establish execution success or Secure Boot trust.
    let successfulBootGuaranteed: Bool
    let secureBootTrustValidated: Bool
}

enum GentooCompatibilityOutcome: String, Equatable, Sendable {
    case noGentooProfile
    case matchingLabels
    case correctionProposalsAvailable
    case requiredAction
    case unverified
    case cancelled
}

enum GentooLabelDependencyKind: String, Equatable, Sendable { case grubSearchLabel, kernelLiveCDLabel }

enum GentooDestinationLabelProvenance: String, Equatable, Sendable {
    case independentlyVerified
    case userConfirmed
}

struct GentooCorrectionProposal: Equatable, Sendable, Identifiable {
    let id: String
    let path: String
    let lineNumber: Int
    let dependencyKind: GentooLabelDependencyKind
    let currentLabel: String
    let targetDestinationLabel: String
    let destinationLabelProvenance: GentooDestinationLabelProvenance
    /// The exact recognized token from the source expression, not a global replacement string.
    let recognizedExpression: String
    /// A targeted token proposal; all surrounding arguments and line content are preserved.
    let proposedExpression: String

    /// A user-confirmed label is never exposed through this verified-only accessor.
    var verifiedDestinationLabel: String? {
        destinationLabelProvenance == .independentlyVerified ? targetDestinationLabel : nil
    }
}

struct GentooCompatibilityPlan: Equatable, Sendable {
    let outcome: GentooCompatibilityOutcome
    let proposals: [GentooCorrectionProposal]
    let findings: [CompatibilityFinding]
    let requiredActions: [CompatibilityRequiredAction]
    let isComplete: Bool
    let successfulBootGuaranteed: Bool
}
