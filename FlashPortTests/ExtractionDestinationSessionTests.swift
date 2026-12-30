import XCTest
@testable import FlashPort
#if canImport(Darwin)
import Darwin
#endif

final class ExtractionDestinationSessionTests: XCTestCase {
    private final class Security: SecurityScopedAccessing, @unchecked Sendable {
        private let lock = NSLock()
        private(set) var starts = 0
        private(set) var stops = 0
        func startAccessing(_ url: URL) -> Bool { lock.lock(); defer { lock.unlock() }; starts += 1; return true }
        func stopAccessing(_ url: URL) { lock.lock(); defer { lock.unlock() }; stops += 1 }
    }
    private final class Coordinator: ExtractionDestinationCoordinating, @unchecked Sendable {
        private(set) var coordinatedURLs: [URL] = []
        private(set) var cancelled = false
        var injectedError: NSError?
        func coordinate(_ url: URL, mode: ExtractionDestinationCoordinationMode, accessor: (URL) -> Void) -> NSError? {
            coordinatedURLs.append(url)
            if let injectedError { return injectedError }
            accessor(url)
            return nil
        }
        func cancel() { cancelled = true }
    }
    struct FailingMkdirOperations: ExtractionDestinationFileOperations {
        private let base = SystemExtractionDestinationFileOperations()
        private let reportsUnknownAllocationUnit: Bool
        init(reportsUnknownAllocationUnit: Bool = false) { self.reportsUnknownAllocationUnit = reportsUnknownAllocationUnit }
        func openRoot(_ path: String) -> Int32 { base.openRoot(path) }
        func close(_ descriptor: Int32) { base.close(descriptor) }
        func statDescriptor(_ descriptor: Int32, _ value: inout stat) -> Int32 { base.statDescriptor(descriptor, &value) }
        func statVolume(_ descriptor: Int32, _ value: inout statvfs) -> Int32 {
            if reportsUnknownAllocationUnit { value = statvfs(); value.f_frsize = 0; return 0 }
            return base.statVolume(descriptor, &value)
        }
        func openDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32 { base.openDirectory(name, relativeTo: descriptor) }
        func openFileReadOnly(_ name: String, relativeTo descriptor: Int32) -> Int32 { base.openFileReadOnly(name, relativeTo: descriptor) }
        func statEntry(_ name: String, relativeTo descriptor: Int32, _ value: inout stat) -> Int32 { base.statEntry(name, relativeTo: descriptor, &value) }
        func createDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32 {
            #if canImport(Darwin)
            errno = EACCES
            #endif
            return -1
        }
        func createExclusiveFile(_ name: String, relativeTo descriptor: Int32) -> Int32 { base.createExclusiveFile(name, relativeTo: descriptor) }
        func write(_ descriptor: Int32, bytes: UnsafeRawPointer, count: Int) -> Int { base.write(descriptor, bytes: bytes, count: count) }
        func synchronize(_ descriptor: Int32) -> Int32 { base.synchronize(descriptor) }
        func read(_ descriptor: Int32, bytes: UnsafeMutableRawPointer, count: Int) -> Int { base.read(descriptor, bytes: bytes, count: count) }
        func removeFile(_ name: String, relativeTo descriptor: Int32) -> Int32 { base.removeFile(name, relativeTo: descriptor) }
        func removeDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32 { base.removeDirectory(name, relativeTo: descriptor) }
    }
    private final class ProbeOperations: ExtractionDestinationFileOperations, @unchecked Sendable {
        enum WriteMode: Equatable { case fail, appendExtraByte }
        private let base = SystemExtractionDestinationFileOperations()
        private let mode: WriteMode
        private let lock = NSLock()
        private var openDescriptors = 0
        private var appended = false
        init(_ mode: WriteMode) { self.mode = mode }
        var outstandingDescriptors: Int { lock.lock(); defer { lock.unlock() }; return openDescriptors }
        private func track(_ fd: Int32) -> Int32 {
            if fd >= 0 { lock.lock(); openDescriptors += 1; lock.unlock() }
            return fd
        }
        func openRoot(_ path: String) -> Int32 { track(base.openRoot(path)) }
        func close(_ descriptor: Int32) { base.close(descriptor); lock.lock(); openDescriptors -= 1; lock.unlock() }
        func statDescriptor(_ descriptor: Int32, _ value: inout stat) -> Int32 { base.statDescriptor(descriptor, &value) }
        func statVolume(_ descriptor: Int32, _ value: inout statvfs) -> Int32 { base.statVolume(descriptor, &value) }
        func openDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32 { track(base.openDirectory(name, relativeTo: descriptor)) }
        func openFileReadOnly(_ name: String, relativeTo descriptor: Int32) -> Int32 { track(base.openFileReadOnly(name, relativeTo: descriptor)) }
        func statEntry(_ name: String, relativeTo descriptor: Int32, _ value: inout stat) -> Int32 { base.statEntry(name, relativeTo: descriptor, &value) }
        func createDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32 { base.createDirectory(name, relativeTo: descriptor) }
        func createExclusiveFile(_ name: String, relativeTo descriptor: Int32) -> Int32 { track(base.createExclusiveFile(name, relativeTo: descriptor)) }
        func write(_ descriptor: Int32, bytes: UnsafeRawPointer, count: Int) -> Int {
            if mode == .fail {
                #if canImport(Darwin)
                errno = EIO
                #endif
                return -1
            }
            let result = base.write(descriptor, bytes: bytes, count: count)
            lock.lock()
            let shouldAppend = result > 0 && !appended
            if shouldAppend { appended = true }
            lock.unlock()
            if shouldAppend {
                var extra: UInt8 = 0x7f
                withUnsafeBytes(of: &extra) { raw in
                    if let address = raw.baseAddress { _ = base.write(descriptor, bytes: address, count: 1) }
                }
            }
            return result
        }
        func synchronize(_ descriptor: Int32) -> Int32 { base.synchronize(descriptor) }
        func read(_ descriptor: Int32, bytes: UnsafeMutableRawPointer, count: Int) -> Int { base.read(descriptor, bytes: bytes, count: count) }
        func removeFile(_ name: String, relativeTo descriptor: Int32) -> Int32 { base.removeFile(name, relativeTo: descriptor) }
        func removeDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32 { base.removeDirectory(name, relativeTo: descriptor) }
    }
    private func temporaryDirectory() throws -> URL {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("FlashPort-Dest-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        return root
    }
    private func selected(_ url: URL) -> SelectedDestination {
        SelectedDestination(url: url.resolvingSymlinksInPath(), displayName: "Temporary test folder")
    }

    func testDiagnosticProbeUsesExclusiveCreationVerifiesReadbackAndCleansOnlyOwnedEntries() throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let security = Security()
        let coordinator = Coordinator()
        let session = try ExtractionDestinationSession(destination: selected(root), securityAccess: security, coordinator: coordinator)
        let metadata = DestinationVolumeMetadata(filesystemType: "APFS", isReadOnly: false, isInternal: false, isLocal: true, isVolumeRoot: true)
        let result = session.runDiagnosticProbe(metadata: metadata, cancellation: InspectionCancellationToken())
        XCTAssertEqual(result.outcome, .passed, result.copyableDiagnostics)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: root.path), [])
        XCTAssertGreaterThanOrEqual(coordinator.coordinatedURLs.count, 4)
        session.invalidate()
        XCTAssertEqual(security.starts, 1)
        XCTAssertEqual(security.stops, 1)
    }

    func testExistingPathsAndDanglingSymlinksAreDetectedWithoutFollowingThem() throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let existing = root.appendingPathComponent("taken.txt")
        try Data("preserve".utf8).write(to: existing)
        let symlink = root.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(atPath: symlink.path, withDestinationPath: "missing-target")
        let session = try ExtractionDestinationSession(destination: selected(root))
        let paths = [try ExtractionRelativePath("taken.txt"), try ExtractionRelativePath("link/child")]
        XCTAssertThrowsError(try session.existingPlannedPaths(paths, cancellation: InspectionCancellationToken()))
        XCTAssertEqual(try Data(contentsOf: existing), Data("preserve".utf8))
    }

    func testDestinationReplacementIsRejectedAndScopeIsBalanced() throws {
        let parent = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: parent) }
        let root = parent.appendingPathComponent("selected", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        let security = Security()
        let session = try ExtractionDestinationSession(destination: selected(root), securityAccess: security)
        let moved = parent.appendingPathComponent("old", isDirectory: true)
        try FileManager.default.moveItem(at: root, to: moved)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        XCTAssertThrowsError(try session.existingPlannedPaths([try ExtractionRelativePath("new.txt")], cancellation: InspectionCancellationToken()))
        session.invalidate()
        XCTAssertEqual(security.starts, 1)
        XCTAssertEqual(security.stops, 1)
    }

    func testCancellationAndInvalidationAreExplicit() throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let security = Security()
        let session = try ExtractionDestinationSession(destination: selected(root), securityAccess: security)
        let token = InspectionCancellationToken(); token.cancel()
        XCTAssertThrowsError(try session.existingPlannedPaths([try ExtractionRelativePath("file")], cancellation: token)) {
            XCTAssertEqual($0 as? ExtractionDestinationError, .cancelled)
        }
        let cancelledProbe = session.runDiagnosticProbe(metadata: DestinationVolumeMetadata(filesystemType: "FAT32"), cancellation: token)
        XCTAssertEqual(cancelledProbe.outcome, .cancelled)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: root.path), [])
        session.invalidate()
        XCTAssertEqual(security.stops, 1)
        XCTAssertThrowsError(try session.existingPlannedPaths([], cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionDestinationError, .invalidated)
        }
    }

    func testCoordinationFailureReleasesSecurityScopeExactlyOnce() throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let security = Security()
        let coordinator = Coordinator()
        coordinator.injectedError = NSError(domain: "test.coordination", code: 257)
        XCTAssertThrowsError(try ExtractionDestinationSession(destination: selected(root), securityAccess: security,
                                                               coordinator: coordinator))
        XCTAssertEqual(security.starts, 1)
        XCTAssertEqual(security.stops, 1)
    }

    func testInjectedSyscallPermissionFailureIsReportedAndScopeStopsOnce() throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let security = Security()
        let session = try ExtractionDestinationSession(destination: selected(root), securityAccess: security,
                                                       operations: FailingMkdirOperations())
        let metadata = DestinationVolumeMetadata(filesystemType: "FAT32", isReadOnly: false, isInternal: false,
            isLocal: true, isVolumeRoot: true, providerStatus: .notConfirmedUbiquitous)
        let report = session.runDiagnosticProbe(metadata: metadata, cancellation: InspectionCancellationToken())
        XCTAssertEqual(report.outcome, .failed)
        XCTAssertEqual(report.failureKind, .permissionFailure)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: root.path), [])
        session.invalidate()
        XCTAssertEqual(security.starts, 1)
        XCTAssertEqual(security.stops, 1)
    }

    func testFATProbeExercisesCaseVariantExclusiveCreationAndAlwaysCleansUp() throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let session = try ExtractionDestinationSession(destination: selected(root))
        let metadata = DestinationVolumeMetadata(filesystemType: "FAT32", isReadOnly: false, isInternal: false,
            isLocal: true, isVolumeRoot: true, providerStatus: .notConfirmedUbiquitous)
        let result = session.runDiagnosticProbe(metadata: metadata, cancellation: InspectionCancellationToken())
        XCTAssertNotEqual(result.outcome, .cleanupIncomplete, result.copyableDiagnostics)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: root.path), [])
        XCTAssertTrue(result.copyableDiagnostics.contains("case-variant") || result.failureKind == .unsupportedCapability)
        session.invalidate()
    }

    func testOrdinaryWriteFailureAllowsOnlyOwnedCleanupAndBalancesResources() throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let security = Security()
        let operations = ProbeOperations(.fail)
        let session = try ExtractionDestinationSession(destination: selected(root), securityAccess: security, operations: operations)
        let metadata = DestinationVolumeMetadata(filesystemType: "APFS", isReadOnly: false, isInternal: false,
            isLocal: true, isVolumeRoot: true, providerStatus: .notConfirmedUbiquitous)
        let report = session.runDiagnosticProbe(metadata: metadata, cancellation: InspectionCancellationToken())
        XCTAssertEqual(report.outcome, .failed, report.copyableDiagnostics)
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
        XCTAssertEqual(operations.outstandingDescriptors, 0)
        XCTAssertEqual(security.stops, 0, "Security scope must remain active through ownership-checked cleanup.")
        let retry = session.runDiagnosticProbe(metadata: metadata, cancellation: InspectionCancellationToken())
        XCTAssertNotEqual(retry.outcome, .passed, "A failed session must not permit general writes after cleanup.")
        session.invalidate()
        XCTAssertEqual(security.starts, 1)
        XCTAssertEqual(security.stops, 1)
        XCTAssertEqual(operations.outstandingDescriptors, 0)
    }

    func testOversizedReadbackIsRejectedAndOwnedEntriesAreCleaned() throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let operations = ProbeOperations(.appendExtraByte)
        let session = try ExtractionDestinationSession(destination: selected(root), operations: operations)
        let metadata = DestinationVolumeMetadata(filesystemType: "APFS", isReadOnly: false, isInternal: false,
            isLocal: true, isVolumeRoot: true, providerStatus: .notConfirmedUbiquitous)
        let report = session.runDiagnosticProbe(metadata: metadata, cancellation: InspectionCancellationToken())
        XCTAssertEqual(report.outcome, .failed, report.copyableDiagnostics)
        XCTAssertTrue(report.copyableDiagnostics.contains("4 KiB length"))
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
        XCTAssertEqual(operations.outstandingDescriptors, 0)
        session.invalidate()
    }

    func testUnicodeSlashLookalikesAndScalarSeparatorsAreRejected() {
        XCTAssertFalse(ExtractionDestinationSession.isSafeDestinationComponent("payload\u{2215}child"))
        XCTAssertFalse(ExtractionDestinationSession.isSafeDestinationComponent("payload\u{FF0F}child"))
        XCTAssertFalse(ExtractionDestinationSession.isSafeDestinationComponent("name\u{0000}suffix"))
        XCTAssertFalse(ExtractionDestinationSession.isSafeDestinationComponent(".."))
        XCTAssertTrue(ExtractionDestinationSession.isSafeDestinationComponent("safe-name_1"))
    }
}
