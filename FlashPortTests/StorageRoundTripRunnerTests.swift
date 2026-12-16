import XCTest
@testable import FlashPort

final class StorageRoundTripRunnerTests: XCTestCase {
    private final class MockSecurityScopedAccess: SecurityScopedAccessing, @unchecked Sendable {
        var shouldGrantAccess = true
        private(set) var startCount = 0
        private(set) var stopCount = 0

        func startAccessing(_ url: URL) -> Bool {
            startCount += 1
            return shouldGrantAccess
        }

        func stopAccessing(_ url: URL) {
            stopCount += 1
        }
    }

    private final class MockCoordinatedFileAccessor: CoordinatedFileAccessing, @unchecked Sendable {
        var verifyError: Error?
        var writeError: Error?
        var readError: Error?
        var deleteError: Error?
        var existingFilenames: Set<String> = []
        var readTransform: ((Data) -> Data)?
        private(set) var writtenFiles: [URL: Data] = [:]
        private(set) var deletedFiles: [URL] = []

        func verifyDirectoryAccessible(_ directoryURL: URL) throws {
            if let verifyError { throw verifyError }
        }

        func fileExists(at fileURL: URL) -> Bool {
            existingFilenames.contains(fileURL.lastPathComponent) || writtenFiles[fileURL] != nil
        }

        func writeNewFile(_ data: Data, to fileURL: URL) throws {
            if let writeError { throw writeError }
            if fileExists(at: fileURL) {
                throw FlashPortError.fileAlreadyExists(filename: fileURL.lastPathComponent)
            }
            writtenFiles[fileURL] = data
        }

        func readFile(at fileURL: URL) throws -> Data {
            if let readError { throw readError }
            guard let data = writtenFiles[fileURL] else {
                throw FlashPortError.readbackFailed(reason: "Missing written file")
            }
            return readTransform?(data) ?? data
        }

        func deleteFile(at fileURL: URL) throws {
            if let deleteError { throw deleteError }
            writtenFiles.removeValue(forKey: fileURL)
            deletedFiles.append(fileURL)
        }
    }

    func testEndToEndRoundTripPassesWithRealLocalTemporaryDirectory() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FlashPortM0Tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let existingUserFile = tempDir.appendingPathComponent("user_keep.txt", isDirectory: false)
        try Data("do-not-touch".utf8).write(to: existingUserFile)

        let security = MockSecurityScopedAccess()
        let accessor = SystemCoordinatedFileAccessor()
        let runner = StorageRoundTripRunner(
            securityAccess: security,
            fileAccessor: accessor,
            payloadByteCount: 16_384
        )

        let report = await runner.runTest(in: tempDir, destinationName: "TempVolume")

        XCTAssertTrue(report.passed)
        XCTAssertTrue(report.byteCountsMatch)
        XCTAssertTrue(report.hashesMatch)
        XCTAssertEqual(report.originalByteCount, 16_384)
        XCTAssertEqual(report.retrievedByteCount, 16_384)
        XCTAssertEqual(report.originalSHA256, report.retrievedSHA256)
        XCTAssertNil(report.errorDescription)
        XCTAssertEqual(security.startCount, 1)
        XCTAssertEqual(security.stopCount, 1)

        // Existing user files remain untouched
        XCTAssertEqual(try Data(contentsOf: existingUserFile), Data("do-not-touch".utf8))

        // Explicit deletion deletes only the generated test file
        let writtenURL = try XCTUnwrap(report.writtenFileURL)
        XCTAssertTrue(FileManager.default.fileExists(atPath: writtenURL.path))
        try runner.deleteTestFile(at: writtenURL, inside: tempDir)
        XCTAssertFalse(FileManager.default.fileExists(atPath: writtenURL.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: existingUserFile.path))
    }

    func testFailsGracefullyWhenSecurityScopedAccessIsDenied() async {
        let security = MockSecurityScopedAccess()
        security.shouldGrantAccess = false
        let accessor = MockCoordinatedFileAccessor()
        let runner = StorageRoundTripRunner(
            securityAccess: security,
            fileAccessor: accessor,
            payloadByteCount: 1024
        )

        let folderURL = URL(fileURLWithPath: "/Volumes/MockUSB", isDirectory: true)
        let report = await runner.runTest(in: folderURL, destinationName: "MockUSB")

        XCTAssertFalse(report.passed)
        XCTAssertEqual(security.startCount, 1)
        XCTAssertEqual(security.stopCount, 0)
        XCTAssertTrue(report.errorDescription?.contains("security-scoped access") == true)
    }

    func testFailsWhenReadbackReturnsCorruptedData() async {
        let security = MockSecurityScopedAccess()
        let accessor = MockCoordinatedFileAccessor()
        accessor.readTransform = { data in
            var modified = data
            modified[0] ^= 0xFF
            return modified
        }
        let runner = StorageRoundTripRunner(
            securityAccess: security,
            fileAccessor: accessor,
            payloadByteCount: 1024
        )

        let folderURL = URL(fileURLWithPath: "/Volumes/MockUSB", isDirectory: true)
        let report = await runner.runTest(in: folderURL, destinationName: "MockUSB")

        XCTAssertFalse(report.passed)
        XCTAssertTrue(report.byteCountsMatch)
        XCTAssertFalse(report.hashesMatch)
        XCTAssertTrue(report.errorDescription?.contains("SHA-256 mismatch") == true)
        XCTAssertEqual(security.stopCount, 1)
    }

    func testFailsWhenReadbackIsTruncated() async {
        let security = MockSecurityScopedAccess()
        let accessor = MockCoordinatedFileAccessor()
        accessor.readTransform = { data in
            Data(data.prefix(512))
        }
        let runner = StorageRoundTripRunner(
            securityAccess: security,
            fileAccessor: accessor,
            payloadByteCount: 1024
        )

        let folderURL = URL(fileURLWithPath: "/Volumes/MockUSB", isDirectory: true)
        let report = await runner.runTest(in: folderURL, destinationName: "MockUSB")

        XCTAssertFalse(report.passed)
        XCTAssertFalse(report.byteCountsMatch)
        XCTAssertFalse(report.hashesMatch)
        XCTAssertEqual(report.retrievedByteCount, 512)
        XCTAssertTrue(report.errorDescription?.contains("Byte count mismatch") == true)
    }

    func testDoesNotOverwriteExistingFileWithSameTimestampName() async {
        let security = MockSecurityScopedAccess()
        let accessor = MockCoordinatedFileAccessor()
        let fixedDate = Date(timeIntervalSince1970: 1_765_817_101.000)
        let collidingName = TestFilenameGenerator.makeFilename(date: fixedDate)
        accessor.existingFilenames.insert(collidingName)

        let runner = StorageRoundTripRunner(
            securityAccess: security,
            fileAccessor: accessor,
            payloadByteCount: 1024
        )

        let folderURL = URL(fileURLWithPath: "/Volumes/MockUSB", isDirectory: true)
        let report = await runner.runTest(in: folderURL, destinationName: "MockUSB", date: fixedDate)

        XCTAssertTrue(report.passed)
        XCTAssertNotEqual(report.generatedFilename, collidingName)
        XCTAssertTrue(report.generatedFilename.hasPrefix("FlashPort_M0_Test_20251215_164501_000_"))
    }

    func testRefusesToDeleteNonTestFile() {
        let security = MockSecurityScopedAccess()
        let accessor = MockCoordinatedFileAccessor()
        let runner = StorageRoundTripRunner(securityAccess: security, fileAccessor: accessor)

        let folderURL = URL(fileURLWithPath: "/Volumes/MockUSB", isDirectory: true)
        let nonTestFile = folderURL.appendingPathComponent("important_user_file.dat", isDirectory: false)

        XCTAssertThrowsError(try runner.deleteTestFile(at: nonTestFile, inside: folderURL)) { error in
            XCTAssertEqual(
                error as? FlashPortError,
                .unsafeDeleteTarget(filename: "important_user_file.dat")
            )
        }
        XCTAssertTrue(accessor.deletedFiles.isEmpty)
    }
}
