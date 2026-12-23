import Foundation

enum DestinationFilesystemKind: String, Equatable, Sendable {
    case fat32
    case fat
    case exFAT
    case ntfs
    case apfs
    case hfsPlus
    case other
    case unknown
}

enum DestinationProviderStatus: Equatable, Sendable {
    case confirmedUbiquitous
    /// The item is not reported as ubiquitous; other document-provider backing is still possible.
    case notConfirmedUbiquitous
    case unavailable
}

enum DestinationMaximumFileSizeProvenance: String, Equatable, Sendable {
    case reported
    case derived
    case reportedAndDerived
}

/// Foundation-reported properties for the volume associated with the selected destination URL.
/// For provider-backed URLs these may describe provider backing storage. They do not prove an
/// external-device identity, and names are not treated as boot-visible filesystem labels.
struct DestinationVolumeMetadata: Equatable, Sendable {
    let filesystemType: String?
    let formatDescription: String?
    let filesystemKind: DestinationFilesystemKind
    let volumeName: String?
    let localizedName: String?
    let availableCapacity: UInt64?
    let totalCapacity: UInt64?
    let reportedMaximumFileSize: UInt64?
    let derivedMaximumFileSize: UInt64?
    let isReadOnly: Bool?
    let isInternal: Bool?
    let isRemovable: Bool?
    let isLocal: Bool?
    let isVolumeRoot: Bool?
    let supportsCaseSensitiveNames: Bool?
    let supportsSymbolicLinks: Bool?
    let providerStatus: DestinationProviderStatus
    /// No value is inferred from a folder name, display name, or opaque volume identifier.
    let verifiedBootVisibleLabel: String?
    /// A label explicitly asserted by the user. It is never treated as filesystem-verified.
    let userConfirmedBootVisibleLabel: String?
    let unavailableProperties: [String]
    let propertyFailures: [String]

    /// The tightest known constraint; the ISO size limit is never substituted for it.
    var effectiveMaximumFileSize: UInt64? {
        [reportedMaximumFileSize, derivedMaximumFileSize].compactMap { $0 }.min()
    }

    var effectiveMaximumFileSizeProvenance: DestinationMaximumFileSizeProvenance? {
        switch (reportedMaximumFileSize, derivedMaximumFileSize) {
        case (.some, .some): return .reportedAndDerived
        case (.some, .none): return .reported
        case (.none, .some): return .derived
        case (.none, .none): return nil
        }
    }

    /// `verifiedBootVisibleLabel` must come from an independent filesystem-label verification,
    /// never from either reported volume name or the selected folder name.
    init(
        filesystemType: String? = nil,
        formatDescription: String? = nil,
        volumeName: String? = nil,
        localizedName: String? = nil,
        availableCapacity: UInt64? = nil,
        totalCapacity: UInt64? = nil,
        reportedMaximumFileSize: UInt64? = nil,
        isReadOnly: Bool? = nil,
        isInternal: Bool? = nil,
        isRemovable: Bool? = nil,
        isLocal: Bool? = nil,
        isVolumeRoot: Bool? = nil,
        supportsCaseSensitiveNames: Bool? = nil,
        supportsSymbolicLinks: Bool? = nil,
        providerStatus: DestinationProviderStatus = .unavailable,
        verifiedBootVisibleLabel: String? = nil,
        userConfirmedBootVisibleLabel: String? = nil,
        unavailableProperties: [String] = [],
        propertyFailures: [String] = []
    ) {
        self.filesystemType = filesystemType
        self.formatDescription = formatDescription
        self.filesystemKind = Self.classify(filesystemType: filesystemType, description: formatDescription)
        self.volumeName = volumeName
        self.localizedName = localizedName
        self.availableCapacity = availableCapacity
        self.totalCapacity = totalCapacity
        self.reportedMaximumFileSize = reportedMaximumFileSize
        self.derivedMaximumFileSize = self.filesystemKind == .fat32 ? 4_294_967_295 : nil
        self.isReadOnly = isReadOnly
        self.isInternal = isInternal
        self.isRemovable = isRemovable
        self.isLocal = isLocal
        self.isVolumeRoot = isVolumeRoot
        self.supportsCaseSensitiveNames = supportsCaseSensitiveNames
        self.supportsSymbolicLinks = supportsSymbolicLinks
        self.providerStatus = providerStatus
        self.verifiedBootVisibleLabel = verifiedBootVisibleLabel?.isEmpty == false ? verifiedBootVisibleLabel : nil
        self.userConfirmedBootVisibleLabel = userConfirmedBootVisibleLabel?.isEmpty == false ? userConfirmedBootVisibleLabel : nil
        self.unavailableProperties = unavailableProperties
        self.propertyFailures = propertyFailures
    }

    func confirmingBootVisibleLabel(_ label: String?) -> DestinationVolumeMetadata {
        DestinationVolumeMetadata(filesystemType: filesystemType, formatDescription: formatDescription,
            volumeName: volumeName, localizedName: localizedName, availableCapacity: availableCapacity,
            totalCapacity: totalCapacity, reportedMaximumFileSize: reportedMaximumFileSize,
            isReadOnly: isReadOnly, isInternal: isInternal, isRemovable: isRemovable, isLocal: isLocal,
            isVolumeRoot: isVolumeRoot, supportsCaseSensitiveNames: supportsCaseSensitiveNames,
            supportsSymbolicLinks: supportsSymbolicLinks, providerStatus: providerStatus,
            verifiedBootVisibleLabel: verifiedBootVisibleLabel, userConfirmedBootVisibleLabel: label,
            unavailableProperties: unavailableProperties, propertyFailures: propertyFailures)
    }

    private static func classify(filesystemType: String?, description: String?) -> DestinationFilesystemKind {
        func classifyValue(_ raw: String?) -> DestinationFilesystemKind {
            guard let value = raw?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
                  !value.isEmpty else { return .unknown }

            if value.contains("exfat") { return .exFAT }
            if value.contains("fat32") || value.contains("fat-32") { return .fat32 }
            if value.contains("ntfs") { return .ntfs }
            if value.contains("apfs") { return .apfs }
            if value.contains("hfs+") || value.contains("hfs plus") ||
                value.contains("jhfs") || value.contains("hfsx") ||
                value.contains("mac os extended") { return .hfsPlus }
            if value == "msdos" || value == "fat" ||
                value.contains("ms-dos") || value.contains("fat filesystem") ||
                value == "fat12" || value == "fat16" { return .fat }
            return .other
        }

        let type = classifyValue(filesystemType)
        let format = classifyValue(description)

        if type == format { return type }
        if type == .unknown { return format }
        if format == .unknown { return type }
        if format == .other { return type }
        if type == .other { return .unknown }

        if (type == .fat && format == .fat32) ||
            (type == .fat32 && format == .fat) {
            return .fat32
        }

        return .unknown
    }
}

struct DestinationVolumeInspectionReport: Equatable, Sendable {
    enum Outcome: Equatable, Sendable { case completed, cancelled, failed }

    let destination: SelectedDestination
    let metadata: DestinationVolumeMetadata?
    let outcome: Outcome
    let errorDescription: String?
}

enum DestinationVolumeInspectionError: Error, Equatable, Sendable {
    case accessDenied
    case destinationUnavailable(String)
    case notDirectory
    case coordinationFailed(String)
    case cancelled
}
