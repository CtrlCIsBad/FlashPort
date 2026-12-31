import Foundation

struct DestinationVolumeResourceSnapshot: Sendable {
    var filesystemType: String?
    var formatDescription: String?
    var volumeName: String?
    var localizedName: String?
    var availableCapacity: UInt64?
    var totalCapacity: UInt64?
    var maximumFileSize: UInt64?
    var isReadOnly: Bool?
    var isInternal: Bool?
    var isRemovable: Bool?
    var isLocal: Bool?
    var isVolumeRoot: Bool?
    var supportsCaseSensitiveNames: Bool?
    var supportsSymbolicLinks: Bool?
    var isUbiquitous: Bool?
    var unavailableProperties: [String] = []
    var propertyFailures: [String] = []

    func metadata() -> DestinationVolumeMetadata {
        DestinationVolumeMetadata(
            filesystemType: filesystemType,
            formatDescription: formatDescription,
            volumeName: volumeName,
            localizedName: localizedName,
            availableCapacity: availableCapacity,
            totalCapacity: totalCapacity,
            reportedMaximumFileSize: maximumFileSize,
            isReadOnly: isReadOnly,
            isInternal: isInternal,
            isRemovable: isRemovable,
            isLocal: isLocal,
            isVolumeRoot: isVolumeRoot,
            supportsCaseSensitiveNames: supportsCaseSensitiveNames,
            supportsSymbolicLinks: supportsSymbolicLinks,
            providerStatus: isUbiquitous.map { $0 ? .confirmedUbiquitous : .notConfirmedUbiquitous } ?? .unavailable,
            unavailableProperties: unavailableProperties,
            propertyFailures: propertyFailures
        )
    }
}

protocol DestinationVolumeResourceReading: Sendable {
    func readVolumeValues(at url: URL, cancellation: InspectionCancellationToken) throws -> DestinationVolumeResourceSnapshot
}

struct SystemDestinationVolumeResourceReader: DestinationVolumeResourceReading {
    func readVolumeValues(at url: URL, cancellation: InspectionCancellationToken) throws -> DestinationVolumeResourceSnapshot {
        var snapshot = DestinationVolumeResourceSnapshot()
        func query<T>(_ name: String, key: URLResourceKey, extract: (URLResourceValues) -> T?) throws -> T? {
            guard !cancellation.isCancelled else { throw DestinationVolumeInspectionError.cancelled }
            do {
                let values = try url.resourceValues(forKeys: [key])
                guard let value = extract(values) else { snapshot.unavailableProperties.append(name); return nil }
                return value
            } catch {
                if cancellation.isCancelled { throw DestinationVolumeInspectionError.cancelled }
                snapshot.unavailableProperties.append(name)
                let nsError = error as NSError
                snapshot.propertyFailures.append("\(name): \(nsError.localizedDescription) (\(nsError.domain) code \(nsError.code))")
                return nil
            }
        }
        if #available(iOS 16.4, *) {
            snapshot.filesystemType = try query("filesystemType", key: .volumeTypeNameKey) { $0.volumeTypeName }
        } else {
            snapshot.unavailableProperties.append("filesystemType")
        }
        snapshot.formatDescription = try query("formatDescription", key: .volumeLocalizedFormatDescriptionKey) { $0.volumeLocalizedFormatDescription }
        snapshot.volumeName = try query("volumeName", key: .volumeNameKey) { $0.volumeName }
        snapshot.localizedName = try query("localizedName", key: .volumeLocalizedNameKey) { $0.volumeLocalizedName }
        snapshot.availableCapacity = try query("availableCapacity", key: .volumeAvailableCapacityKey) { $0.volumeAvailableCapacity.flatMap { $0 >= 0 ? UInt64($0) : nil } }
        snapshot.totalCapacity = try query("totalCapacity", key: .volumeTotalCapacityKey) { $0.volumeTotalCapacity.flatMap { $0 >= 0 ? UInt64($0) : nil } }
        snapshot.maximumFileSize = try query("maximumFileSize", key: .volumeMaximumFileSizeKey) { $0.volumeMaximumFileSize.flatMap { $0 >= 0 ? UInt64($0) : nil } }
        snapshot.isReadOnly = try query("isReadOnly", key: .volumeIsReadOnlyKey) { $0.volumeIsReadOnly }
        snapshot.isInternal = try query("isInternal", key: .volumeIsInternalKey) { $0.volumeIsInternal }
        snapshot.isRemovable = try query("isRemovable", key: .volumeIsRemovableKey) { $0.volumeIsRemovable }
        snapshot.isLocal = try query("isLocal", key: .volumeIsLocalKey) { $0.volumeIsLocal }
        snapshot.isVolumeRoot = try query("isVolumeRoot", key: .isVolumeKey) { $0.isVolume }
        snapshot.supportsCaseSensitiveNames = try query("supportsCaseSensitiveNames", key: .volumeSupportsCaseSensitiveNamesKey) { $0.volumeSupportsCaseSensitiveNames }
        snapshot.supportsSymbolicLinks = try query("supportsSymbolicLinks", key: .volumeSupportsSymbolicLinksKey) { $0.volumeSupportsSymbolicLinks }
        snapshot.isUbiquitous = try query("isUbiquitous", key: .isUbiquitousItemKey) { $0.isUbiquitousItem }
        return snapshot
    }
}

/// Reads metadata under the same security-scope and coordinated-read lifetime as destination validation.
protocol DestinationVolumeInspecting: Sendable {
    func inspect(_ destination: SelectedDestination,
                 cancellation: InspectionCancellationToken) throws -> DestinationVolumeMetadata
}

struct DestinationVolumeInspectionService: DestinationVolumeInspecting, Sendable {
    private let securityAccess: SecurityScopedAccessing
    private let fileAccessor: CoordinatedFileAccessing
    private let coordinatorFactory: @Sendable () -> ISOFileCoordinating
    private let resourceReader: DestinationVolumeResourceReading

    init(
        securityAccess: SecurityScopedAccessing = SystemSecurityScopedAccess(),
        fileAccessor: CoordinatedFileAccessing = SystemCoordinatedFileAccessor(),
        coordinatorFactory: @escaping @Sendable () -> ISOFileCoordinating = { SystemISOFileCoordinator() },
        resourceReader: DestinationVolumeResourceReading = SystemDestinationVolumeResourceReader()
    ) {
        self.securityAccess = securityAccess
        self.fileAccessor = fileAccessor
        self.coordinatorFactory = coordinatorFactory
        self.resourceReader = resourceReader
    }

    func inspect(_ destination: SelectedDestination, cancellation: InspectionCancellationToken = InspectionCancellationToken()) throws -> DestinationVolumeMetadata {
        guard !cancellation.isCancelled else { throw DestinationVolumeInspectionError.cancelled }
        guard securityAccess.startAccessing(destination.url) else { throw DestinationVolumeInspectionError.accessDenied }
        defer { securityAccess.stopAccessing(destination.url) }

        let coordinator = coordinatorFactory()
        let cancellationRegistration = cancellation.addCancelHandler { coordinator.cancel() }
        defer { cancellation.removeCancelHandler(cancellationRegistration) }

        var metadata: DestinationVolumeMetadata?
        var accessorError: Error?
        let coordinationError = coordinator.coordinateReadingItem(at: destination.url) { coordinatedURL in
            do {
                guard !cancellation.isCancelled else { throw DestinationVolumeInspectionError.cancelled }
                try fileAccessor.verifyDirectoryAccessible(coordinatedURL)
                guard !cancellation.isCancelled else { throw DestinationVolumeInspectionError.cancelled }
                metadata = try resourceReader.readVolumeValues(at: coordinatedURL, cancellation: cancellation).metadata()
            } catch {
                accessorError = error
            }
        }
        if cancellation.isCancelled { throw DestinationVolumeInspectionError.cancelled }
        if let coordinationError {
            throw DestinationVolumeInspectionError.coordinationFailed("\(coordinationError.localizedDescription) (\(coordinationError.domain) code \(coordinationError.code))")
        }
        if let accessorError { throw Self.mapAccessorError(accessorError) }
        guard let metadata else { throw DestinationVolumeInspectionError.destinationUnavailable("Coordinated metadata accessor did not run.") }
        return metadata
    }

    private static func mapAccessorError(_ error: Error) -> DestinationVolumeInspectionError {
        if let error = error as? DestinationVolumeInspectionError { return error }
        if let error = error as? FlashPortError {
            switch error {
            case .destinationNotDirectory: return .notDirectory
            case .destinationUnavailable(let reason): return .destinationUnavailable(reason)
            default: return .destinationUnavailable(error.localizedDescription)
            }
        }
        return .destinationUnavailable(FlashPortError.mapSystemError(error, operation: "destination metadata").localizedDescription)
    }
}
