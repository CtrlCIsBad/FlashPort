import Foundation

/// Abstracts security-scoped resource activation so core storage logic can be tested
/// independently of iOS document-picker sandbox tokens.
protocol SecurityScopedAccessing: Sendable {
    func startAccessing(_ url: URL) -> Bool
    func stopAccessing(_ url: URL)
}

/// Abstracts coordinated file I/O operations on a destination folder.
protocol CoordinatedFileAccessing: Sendable {
    func verifyDirectoryAccessible(_ directoryURL: URL) throws
    func fileExists(at fileURL: URL) -> Bool
    func writeNewFile(_ data: Data, to fileURL: URL) throws
    func readFile(at fileURL: URL) throws -> Data
    func deleteFile(at fileURL: URL) throws
}

/// Executes the FlashPort M0 round-trip verification test (Stages B, C, and D) and
/// validates destination accessibility and safe explicit cleanup.
struct StorageRoundTripRunner: Sendable {
    private let securityAccess: SecurityScopedAccessing
    private let fileAccessor: CoordinatedFileAccessing
    private let payloadByteCount: Int

    init(
        securityAccess: SecurityScopedAccessing,
        fileAccessor: CoordinatedFileAccessing,
        payloadByteCount: Int = PayloadGenerator.defaultByteCount
    ) {
        self.securityAccess = securityAccess
        self.fileAccessor = fileAccessor
        self.payloadByteCount = payloadByteCount
    }

    /// Confirms that the selected folder is accessible right after user selection.
    func validateDestination(_ folderURL: URL) throws -> SelectedDestination {
        let name = Self.resolveDisplayName(for: folderURL)
        guard securityAccess.startAccessing(folderURL) else {
            throw FlashPortError.securityScopeAccessDenied(folderName: name)
        }
        defer { securityAccess.stopAccessing(folderURL) }

        try fileAccessor.verifyDirectoryAccessible(folderURL)
        return SelectedDestination(url: folderURL, displayName: Self.resolveDisplayName(for: folderURL))
    }

    /// Runs the full M0 test: deterministic payload generation, non-overwriting write,
    /// readback, byte-count comparison, and SHA-256 verification.
    func runTest(
        in folderURL: URL,
        destinationName: String? = nil,
        date: Date = Date(),
        onStageChange: (@Sendable (StorageTestStage) async -> Void)? = nil
    ) async -> StorageTestReport {
        let resolvedName = destinationName ?? Self.resolveDisplayName(for: folderURL)
        await onStageChange?(.generatingPayload)
        let payload = PayloadGenerator.makeDeterministicPayload(byteCount: payloadByteCount)
        let originalHash = IntegrityVerifier.sha256Hex(for: payload)

        await onStageChange?(.checkingDestination)
        guard securityAccess.startAccessing(folderURL) else {
            let error = FlashPortError.securityScopeAccessDenied(folderName: resolvedName)
            await onStageChange?(.failed)
            return Self.failureReport(
                destinationName: resolvedName,
                generatedFilename: TestFilenameGenerator.makeFilename(date: date),
                writtenFileURL: nil,
                originalByteCount: payload.count,
                originalSHA256: originalHash,
                error: error,
                executedAt: date
            )
        }
        defer { securityAccess.stopAccessing(folderURL) }

        var targetURL: URL?
        var chosenFilename = TestFilenameGenerator.makeFilename(date: date)

        do {
            try fileAccessor.verifyDirectoryAccessible(folderURL)

            chosenFilename = try resolveUniqueFilename(in: folderURL, date: date)
            let candidateURL = folderURL.appendingPathComponent(chosenFilename, isDirectory: false)

            await onStageChange?(.writingFile)
            try fileAccessor.writeNewFile(payload, to: candidateURL)
            targetURL = candidateURL

            await onStageChange?(.readingBack)
            let retrievedData = try fileAccessor.readFile(at: candidateURL)

            await onStageChange?(.verifyingIntegrity)
            let integrity = IntegrityVerifier.verify(original: payload, retrieved: retrievedData)

            if !integrity.byteCountsMatch {
                let error = FlashPortError.byteCountMismatch(
                    expected: integrity.originalByteCount,
                    actual: integrity.retrievedByteCount
                )
                await onStageChange?(.failed)
                return StorageTestReport(
                    destinationName: resolvedName,
                    generatedFilename: chosenFilename,
                    writtenFileURL: candidateURL,
                    originalByteCount: integrity.originalByteCount,
                    retrievedByteCount: integrity.retrievedByteCount,
                    originalSHA256: integrity.originalSHA256,
                    retrievedSHA256: integrity.retrievedSHA256,
                    byteCountsMatch: false,
                    hashesMatch: integrity.hashesMatch,
                    passed: false,
                    errorDescription: error.localizedDescription,
                    executedAt: date
                )
            }

            if !integrity.hashesMatch {
                let error = FlashPortError.hashMismatch(
                    expected: integrity.originalSHA256,
                    actual: integrity.retrievedSHA256
                )
                await onStageChange?(.failed)
                return StorageTestReport(
                    destinationName: resolvedName,
                    generatedFilename: chosenFilename,
                    writtenFileURL: candidateURL,
                    originalByteCount: integrity.originalByteCount,
                    retrievedByteCount: integrity.retrievedByteCount,
                    originalSHA256: integrity.originalSHA256,
                    retrievedSHA256: integrity.retrievedSHA256,
                    byteCountsMatch: true,
                    hashesMatch: false,
                    passed: false,
                    errorDescription: error.localizedDescription,
                    executedAt: date
                )
            }

            await onStageChange?(.passed)
            return StorageTestReport(
                destinationName: resolvedName,
                generatedFilename: chosenFilename,
                writtenFileURL: candidateURL,
                originalByteCount: integrity.originalByteCount,
                retrievedByteCount: integrity.retrievedByteCount,
                originalSHA256: integrity.originalSHA256,
                retrievedSHA256: integrity.retrievedSHA256,
                byteCountsMatch: true,
                hashesMatch: true,
                passed: true,
                errorDescription: nil,
                executedAt: date
            )
        } catch {
            let mapped = FlashPortError.mapSystemError(error, operation: "storage test")
            await onStageChange?(.failed)
            return Self.failureReport(
                destinationName: resolvedName,
                generatedFilename: chosenFilename,
                writtenFileURL: targetURL,
                originalByteCount: payload.count,
                originalSHA256: originalHash,
                error: mapped,
                executedAt: date
            )
        }
    }

    /// Explicitly deletes only the generated M0 test file inside `folderURL`.
    func deleteTestFile(at fileURL: URL, inside folderURL: URL) throws {
        let filename = fileURL.lastPathComponent
        guard TestFilenameGenerator.isValidGeneratedTestFilename(filename) else {
            throw FlashPortError.unsafeDeleteTarget(filename: filename)
        }

        let normalizedParent = fileURL.standardizedFileURL.deletingLastPathComponent().path
        let normalizedFolder = folderURL.standardizedFileURL.path
        guard normalizedParent == normalizedFolder else {
            throw FlashPortError.unsafeDeleteTarget(filename: filename)
        }

        let folderName = Self.resolveDisplayName(for: folderURL)
        guard securityAccess.startAccessing(folderURL) else {
            throw FlashPortError.securityScopeAccessDenied(folderName: folderName)
        }
        defer { securityAccess.stopAccessing(folderURL) }

        try fileAccessor.verifyDirectoryAccessible(folderURL)
        try fileAccessor.deleteFile(at: fileURL)
    }

    private func resolveUniqueFilename(in folderURL: URL, date: Date) throws -> String {
        let primary = TestFilenameGenerator.makeFilename(date: date)
        if !fileAccessor.fileExists(at: folderURL.appendingPathComponent(primary, isDirectory: false)) {
            return primary
        }

        let suffix = String(UUID().uuidString.prefix(8))
        let disambiguated = TestFilenameGenerator.makeFilename(date: date, disambiguator: suffix)
        if !fileAccessor.fileExists(at: folderURL.appendingPathComponent(disambiguated, isDirectory: false)) {
            return disambiguated
        }

        throw FlashPortError.fileAlreadyExists(filename: disambiguated)
    }

    static func resolveDisplayName(for url: URL) -> String {
        if let values = try? url.resourceValues(forKeys: [.localizedNameKey, .volumeNameKey]),
           let localizedName = values.localizedName,
           !localizedName.isEmpty {
            if let volumeName = values.volumeName,
               !volumeName.isEmpty,
               volumeName != localizedName {
                return "\(localizedName) (\(volumeName))"
            }
            return localizedName
        }

        let fallback = url.lastPathComponent
        return fallback.isEmpty ? url.path : fallback
    }

    private static func failureReport(
        destinationName: String,
        generatedFilename: String,
        writtenFileURL: URL?,
        originalByteCount: Int,
        originalSHA256: String,
        error: FlashPortError,
        executedAt: Date
    ) -> StorageTestReport {
        StorageTestReport(
            destinationName: destinationName,
            generatedFilename: generatedFilename,
            writtenFileURL: writtenFileURL,
            originalByteCount: originalByteCount,
            retrievedByteCount: nil,
            originalSHA256: originalSHA256,
            retrievedSHA256: nil,
            byteCountsMatch: false,
            hashesMatch: false,
            passed: false,
            errorDescription: error.localizedDescription,
            executedAt: executedAt
        )
    }
}
