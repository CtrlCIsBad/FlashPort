import XCTest
@testable import FlashPort

final class DestinationVolumeInspectionServiceTests: XCTestCase {
    private final class Security: SecurityScopedAccessing, @unchecked Sendable {
        var grants = true
        private(set) var starts = 0
        private(set) var stops = 0
        func startAccessing(_ url: URL) -> Bool { starts += 1; return grants }
        func stopAccessing(_ url: URL) { stops += 1 }
    }

    private final class Coordinator: ISOFileCoordinating, @unchecked Sendable {
        var error: NSError?
        var invokesAccessor = true
        var coordinatedURL: URL?
        var coordinatedURLOverride: URL?
        var onCoordinate: (() -> Void)?
        private(set) var cancelled = false
        func coordinateReadingItem(at url: URL, accessor: (URL) -> Void) -> NSError? {
            onCoordinate?()
            if invokesAccessor {
                let actualURL = coordinatedURLOverride ?? url
                coordinatedURL = actualURL
                accessor(actualURL)
            }
            return error
        }
        func cancel() { cancelled = true }
    }

    private final class Reader: DestinationVolumeResourceReading, @unchecked Sendable {
        let snapshot: DestinationVolumeResourceSnapshot
        let error: Error?
        private(set) var lastReadURL: URL?
        func readVolumeValues(at url: URL, cancellation: InspectionCancellationToken) throws -> DestinationVolumeResourceSnapshot {
            if cancellation.isCancelled { throw DestinationVolumeInspectionError.cancelled }
            if let error { throw error }
            lastReadURL = url
            return snapshot
        }

        init(snapshot: DestinationVolumeResourceSnapshot, error: Error?) {
            self.snapshot = snapshot
            self.error = error
        }
    }

    private struct DirectoryAccessor: CoordinatedFileAccessing {
        var error: Error?
        func verifyDirectoryAccessible(_ directoryURL: URL) throws { if let error { throw error } }
        func fileExists(at fileURL: URL) -> Bool { false }
        func writeNewFile(_ data: Data, to fileURL: URL) throws { XCTFail("metadata inspection must not write") }
        func readFile(at fileURL: URL) throws -> Data { XCTFail("metadata inspection must not read file contents"); return Data() }
        func deleteFile(at fileURL: URL) throws { XCTFail("metadata inspection must not delete") }
    }

    private func destination() -> SelectedDestination {
        SelectedDestination(url: URL(fileURLWithPath: "/provider/selected", isDirectory: true), displayName: "Selected")
    }

    private func inspect(_ snapshot: DestinationVolumeResourceSnapshot, security: Security = Security(), coordinator: Coordinator = Coordinator(), accessor: DirectoryAccessor = DirectoryAccessor()) throws -> DestinationVolumeMetadata {
        try DestinationVolumeInspectionService(
            securityAccess: security,
            fileAccessor: accessor,
            coordinatorFactory: { coordinator },
            resourceReader: Reader(snapshot: snapshot, error: nil)
        ).inspect(destination())
    }

    func testKnownFilesystemsAreClassifiedConservativelyAndFAT32LimitIsDerived() throws {
        let fat32 = try inspect(DestinationVolumeResourceSnapshot(filesystemType: "FAT32", maximumFileSize: 123))
        XCTAssertEqual(fat32.filesystemKind, .fat32)
        XCTAssertEqual(fat32.reportedMaximumFileSize, 123)
        XCTAssertEqual(fat32.derivedMaximumFileSize, 4_294_967_295)
        XCTAssertNil(fat32.verifiedBootVisibleLabel)

        XCTAssertEqual(try inspect(.init(filesystemType: "msdos")).filesystemKind, .fat)
        XCTAssertEqual(try inspect(.init(filesystemType: "exFAT")).filesystemKind, .exFAT)
        XCTAssertEqual(try inspect(.init(filesystemType: "ntfs")).filesystemKind, .ntfs)
        XCTAssertEqual(try inspect(.init(filesystemType: "apfs")).filesystemKind, .apfs)
        XCTAssertEqual(try inspect(.init(filesystemType: "hfs+")).filesystemKind, .hfsPlus)
        XCTAssertEqual(try inspect(.init(filesystemType: "unrecognized")).filesystemKind, .other)
        XCTAssertEqual(try inspect(.init()).filesystemKind, .unknown)
    }

    func testGenericFATPreservesReportedFileSizeLimit() throws {
        let metadata = try inspect(.init(
            filesystemType: "msdos",
            maximumFileSize: 4_294_967_295))

        XCTAssertEqual(metadata.filesystemKind, .fat)
        XCTAssertEqual(metadata.reportedMaximumFileSize, 4_294_967_295)
        XCTAssertNil(metadata.derivedMaximumFileSize)
        XCTAssertEqual(metadata.effectiveMaximumFileSize, 4_294_967_295)
        XCTAssertEqual(metadata.effectiveMaximumFileSizeProvenance, .reported)
        XCTAssertNil(metadata.verifiedBootVisibleLabel)
    }

    func testCombinedFilesystemDescriptionsAndConflictingMetadata() throws {
        XCTAssertEqual(try inspect(.init(filesystemType: "msdos", formatDescription: "FAT")).filesystemKind, .fat)
        XCTAssertEqual(try inspect(.init(filesystemType: "msdos", formatDescription: "MS-DOS (FAT32)")).filesystemKind, .fat32)
        XCTAssertEqual(try inspect(.init(filesystemType: " ", formatDescription: "")).filesystemKind, .unknown)
        XCTAssertEqual(try inspect(.init(filesystemType: "ntfs", formatDescription: "FAT32")).filesystemKind, .unknown)
        XCTAssertNil(try inspect(.init(filesystemType: "ntfs", formatDescription: "FAT32")).derivedMaximumFileSize)
    }

    func testPartialMetadataAndUnknownValuesArePreservedWithoutFabrication() throws {
        let metadata = try inspect(.init(filesystemType: "msdos", volumeName: "Reported", availableCapacity: 4096, isReadOnly: true, unavailableProperties: ["totalCapacity"]))
        XCTAssertEqual(metadata.filesystemKind, .fat)
        XCTAssertEqual(metadata.volumeName, "Reported")
        XCTAssertEqual(metadata.availableCapacity, 4096)
        XCTAssertNil(metadata.totalCapacity)
        XCTAssertNil(metadata.isInternal)
        XCTAssertNil(metadata.derivedMaximumFileSize)
        XCTAssertEqual(metadata.unavailableProperties, ["totalCapacity"])
        XCTAssertNil(metadata.verifiedBootVisibleLabel)
        XCTAssertTrue(metadata.isReadOnly == true)
        XCTAssertEqual(metadata.providerStatus, .unavailable)
    }

    func testProviderStatusAndVolumePropertiesAreNotPresentedAsConfirmedExternalDrive() throws {
        let metadata = try inspect(.init(filesystemType: "apfs", volumeName: "Container", isInternal: true, isRemovable: false, isUbiquitous: true))
        XCTAssertEqual(metadata.providerStatus, .confirmedUbiquitous)
        XCTAssertEqual(metadata.isInternal, true)
        XCTAssertEqual(metadata.isRemovable, false)
        XCTAssertNil(metadata.verifiedBootVisibleLabel)

        let reportedLocal = try inspect(.init(isUbiquitous: false))
        XCTAssertEqual(reportedLocal.providerStatus, .notConfirmedUbiquitous)
    }

    func testCoordinatedReadUsesOriginalScopeAndReleasesAfterSuccess() throws {
        let security = Security()
        let coordinator = Coordinator()
        let coordinatedURL = URL(fileURLWithPath: "/coordinated/root", isDirectory: true)
        coordinator.coordinatedURLOverride = coordinatedURL
        let selected = destination()
        let reader = Reader(snapshot: .init(filesystemType: "FAT32"), error: nil)
        let service = DestinationVolumeInspectionService(
            securityAccess: security, fileAccessor: DirectoryAccessor(), coordinatorFactory: { coordinator },
            resourceReader: reader
        )
        XCTAssertEqual(try service.inspect(selected).filesystemKind, .fat32)
        XCTAssertEqual(security.starts, 1)
        XCTAssertEqual(security.stops, 1)
        XCTAssertEqual(coordinator.coordinatedURL, coordinatedURL)
        XCTAssertEqual(reader.lastReadURL, coordinatedURL)
    }

    func testDeniedAccessAndProviderCoordinationErrorsAreReportedAndScopeBalanced() {
        let deniedSecurity = Security(); deniedSecurity.grants = false
        let denied = DestinationVolumeInspectionService(securityAccess: deniedSecurity, fileAccessor: DirectoryAccessor(), coordinatorFactory: { Coordinator() }, resourceReader: Reader(snapshot: .init(), error: nil))
        XCTAssertThrowsError(try denied.inspect(destination())) { XCTAssertEqual($0 as? DestinationVolumeInspectionError, .accessDenied) }
        XCTAssertEqual(deniedSecurity.starts, 1); XCTAssertEqual(deniedSecurity.stops, 0)

        let security = Security()
        let coordinator = Coordinator()
        coordinator.error = NSError(domain: "Provider", code: 257, userInfo: [NSLocalizedDescriptionKey: "Unavailable"])
        let service = DestinationVolumeInspectionService(securityAccess: security, fileAccessor: DirectoryAccessor(), coordinatorFactory: { coordinator }, resourceReader: Reader(snapshot: .init(), error: nil))
        XCTAssertThrowsError(try service.inspect(destination())) { error in
            guard let inspectionError = error as? DestinationVolumeInspectionError,
                  case .coordinationFailed(let detail) = inspectionError else {
                return XCTFail("Expected coordination failure, got \(error)")
            }
            XCTAssertTrue(detail.contains("Provider"))
            XCTAssertTrue(detail.contains("257"))
        }
        XCTAssertEqual(security.starts, 1); XCTAssertEqual(security.stops, 1)
    }

    func testProviderResourceFailureIsReturnedAsAnEssentialInspectionError() {
        let security = Security()
        let providerError = NSError(domain: "TestFileProvider", code: 257, userInfo: [NSLocalizedDescriptionKey: "Metadata unavailable"])
        let service = DestinationVolumeInspectionService(
            securityAccess: security, fileAccessor: DirectoryAccessor(), coordinatorFactory: { Coordinator() },
            resourceReader: Reader(snapshot: .init(), error: providerError)
        )
        XCTAssertThrowsError(try service.inspect(destination())) { error in
            guard let inspectionError = error as? DestinationVolumeInspectionError,
                  case .destinationUnavailable(let detail) = inspectionError else {
                return XCTFail("Expected mapped provider failure, got \(error)")
            }
            XCTAssertTrue(detail.contains("TestFileProvider"))
            XCTAssertTrue(detail.contains("257"))
        }
        XCTAssertEqual(security.stops, 1)
    }

    func testEssentialDirectoryValidationFailureDoesNotBecomeOptionalMetadataFailure() {
        let security = Security()
        let service = DestinationVolumeInspectionService(
            securityAccess: security,
            fileAccessor: DirectoryAccessor(error: FlashPortError.destinationNotDirectory),
            coordinatorFactory: { Coordinator() }, resourceReader: Reader(snapshot: .init(), error: nil)
        )
        XCTAssertThrowsError(try service.inspect(destination())) { XCTAssertEqual($0 as? DestinationVolumeInspectionError, .notDirectory) }
        XCTAssertEqual(security.stops, 1)
    }

    func testCancellationBeforeAndDuringCoordinationReleasesScope() {
        let alreadyCancelled = InspectionCancellationToken(); alreadyCancelled.cancel()
        let security = Security()
        let service = DestinationVolumeInspectionService(securityAccess: security, fileAccessor: DirectoryAccessor(), coordinatorFactory: { Coordinator() }, resourceReader: Reader(snapshot: .init(), error: nil))
        XCTAssertThrowsError(try service.inspect(destination(), cancellation: alreadyCancelled))
        XCTAssertEqual(security.starts, 0); XCTAssertEqual(security.stops, 0)

        let duringSecurity = Security()
        let coordinator = Coordinator()
        let token = InspectionCancellationToken()
        coordinator.onCoordinate = { token.cancel() }
        let during = DestinationVolumeInspectionService(securityAccess: duringSecurity, fileAccessor: DirectoryAccessor(), coordinatorFactory: { coordinator }, resourceReader: Reader(snapshot: .init(), error: nil))
        XCTAssertThrowsError(try during.inspect(destination(), cancellation: token)) { XCTAssertEqual($0 as? DestinationVolumeInspectionError, .cancelled) }
        XCTAssertEqual(duringSecurity.starts, 1); XCTAssertEqual(duringSecurity.stops, 1)
        XCTAssertTrue(coordinator.cancelled)
    }

    func testMissingOptionalResourceValuesStayNilAndDoNotFailInspection() throws {
        let metadata = try inspect(.init(unavailableProperties: ["filesystemType", "volumeName", "availableCapacity", "totalCapacity", "maximumFileSize", "isReadOnly"]))
        XCTAssertEqual(metadata.filesystemKind, .unknown)
        XCTAssertNil(metadata.volumeName)
        XCTAssertNil(metadata.availableCapacity)
        XCTAssertNil(metadata.isReadOnly)
        XCTAssertEqual(metadata.unavailableProperties.count, 6)
    }
}
