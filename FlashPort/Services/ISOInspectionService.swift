import Foundation
import UniformTypeIdentifiers

/// Coordinates M1 read-only ISO validation, security-scoped access,
/// `NSFileCoordinator` reading, and chunked `FileHandle` streaming.
protocol ISOInspecting: Sendable {
    func validateSelectedISO(at url: URL) throws -> ISOSelectedFileMetadata
    func inspectISO(
        metadata: ISOSelectedFileMetadata,
        cancellation: InspectionCancellationToken,
        onStageChange: @escaping @Sendable (ISOInspectionStage) -> Void
    ) -> ISOInspectionReport
}

/// Chunked `FileHandle` reader keeping peak memory bounded while streaming multi-gigabyte ISOs.
final class FileHandleChunkReader: ByteChunkReading {
    private let handle: FileHandle
    private var isClosed = false
    let expectedByteCount: UInt64?

    init(fileURL: URL, expectedByteCount: UInt64?) throws {
        self.handle = try FileHandle(forReadingFrom: fileURL)
        self.expectedByteCount = expectedByteCount
    }

    func readNextChunk(maxLength: Int) throws -> Data {
        guard !isClosed else { return Data() }
        return try handle.read(upToCount: maxLength) ?? Data()
    }

    func readSlice(at offset: UInt64, length: Int) throws -> Data? {
        guard !isClosed, length > 0 else { return nil }
        let currentOffset = try handle.offset()
        defer { try? handle.seek(toOffset: currentOffset) }
        try handle.seek(toOffset: offset)
        return try handle.read(upToCount: length)
    }

    func close() {
        guard !isClosed else { return }
        isClosed = true
        try? handle.close()
    }

    deinit {
        close()
    }
}

/// Production implementation of `ISOInspecting` using public Foundation and UniformTypeIdentifiers APIs.
struct SystemISOInspectionService: ISOInspecting {
    private let securityAccess: SecurityScopedAccessing

    init(securityAccess: SecurityScopedAccessing = SystemSecurityScopedAccess()) {
        self.securityAccess = securityAccess
    }

    func validateSelectedISO(at url: URL) throws -> ISOSelectedFileMetadata {
        let fallbackFilename = url.lastPathComponent.isEmpty ? "Selected File" : url.lastPathComponent

        guard securityAccess.startAccessing(url) else {
            throw FlashPortError.securityScopeAccessDenied(folderName: fallbackFilename)
        }
        defer { securityAccess.stopAccessing(url) }

        let keys: Set<URLResourceKey> = [
            .localizedNameKey,
            .isDirectoryKey,
            .isPackageKey,
            .isRegularFileKey,
            .contentTypeKey,
            .fileSizeKey,
            .isUbiquitousItemKey,
            .ubiquitousItemDownloadingStatusKey,
            .volumeLocalizedNameKey,
            .volumeIsRemovableKey
        ]

        let values: URLResourceValues
        do {
            values = try url.resourceValues(forKeys: keys)
        } catch {
            throw FlashPortError.mapSystemError(error, operation: "inspection")
        }

        let filename = (values.localizedName?.isEmpty == false ? values.localizedName : nil) ?? fallbackFilename

        if values.isDirectory == true || values.isPackage == true || values.isRegularFile == false {
            throw FlashPortError.unsupportedFileType(
                filename: filename,
                detail: "Selected item is not a regular file; please select a single .iso file."
            )
        }

        let pathExtension = url.pathExtension.lowercased()
        let isoUTType = UTType(filenameExtension: "iso")
        let conformsToISO = isoUTType.map { values.contentType?.conforms(to: $0) == true } ?? false

        guard pathExtension == "iso" || conformsToISO else {
            let typeLabel = values.contentType?.preferredFilenameExtension ?? (pathExtension.isEmpty ? "unknown type" : ".\(pathExtension)")
            throw FlashPortError.unsupportedFileType(
                filename: filename,
                detail: "Expected an .iso file (got \(typeLabel))."
            )
        }

        let isCloudBacked = values.isUbiquitousItem == true
        let requiresDownload = isCloudBacked && values.ubiquitousItemDownloadingStatus == .notDownloaded

        let exactByteCount: UInt64? = {
            if let size = values.fileSize, size >= 0 {
                return UInt64(size)
            }
            return nil
        }()

        let providerLabel: String? = {
            if isCloudBacked {
                return "iCloud Drive"
            }
            if values.volumeIsRemovable == true,
               let volumeName = values.volumeLocalizedName,
               !volumeName.isEmpty {
                return volumeName
            }
            return nil
        }()

        return ISOSelectedFileMetadata(
            url: url,
            filename: filename,
            exactByteCount: exactByteCount,
            providerLabel: providerLabel,
            isCloudBacked: isCloudBacked,
            requiresDownload: requiresDownload
        )
    }

    func inspectISO(
        metadata: ISOSelectedFileMetadata,
        cancellation: InspectionCancellationToken,
        onStageChange: @escaping @Sendable (ISOInspectionStage) -> Void
    ) -> ISOInspectionReport {
        guard securityAccess.startAccessing(metadata.url) else {
            let error = FlashPortError.securityScopeAccessDenied(folderName: metadata.filename)
            onStageChange(.failed)
            return ISOInspectionReport(
                filename: metadata.filename,
                providerLabel: metadata.providerLabel,
                expectedByteCount: metadata.exactByteCount,
                bytesRead: 0,
                sha256Hex: nil,
                structuralReport: nil,
                outcome: .failed,
                errorDescription: error.localizedDescription,
                warnings: []
            )
        }
        defer { securityAccess.stopAccessing(metadata.url) }

        if cancellation.isCancelled {
            onStageChange(.cancelled)
            return ISOInspectionReport(
                filename: metadata.filename,
                providerLabel: metadata.providerLabel,
                expectedByteCount: metadata.exactByteCount,
                bytesRead: 0,
                sha256Hex: nil,
                structuralReport: nil,
                outcome: .cancelled,
                errorDescription: FlashPortError.inspectionCancelled.localizedDescription,
                warnings: []
            )
        }

        onStageChange(.waitingForProvider)

        let coordinator = NSFileCoordinator(filePresenter: nil)
        cancellation.setCancelHandler {
            coordinator.cancel()
        }
        defer {
            cancellation.setCancelHandler(nil)
        }

        var coordinatorError: NSError?
        var report: ISOInspectionReport?

        coordinator.coordinate(readingItemAt: metadata.url, options: [], error: &coordinatorError) { coordinatedURL in
            if cancellation.isCancelled {
                report = ISOInspectionReport(
                    filename: metadata.filename,
                    providerLabel: metadata.providerLabel,
                    expectedByteCount: metadata.exactByteCount,
                    bytesRead: 0,
                    sha256Hex: nil,
                    structuralReport: nil,
                    outcome: .cancelled,
                    errorDescription: FlashPortError.inspectionCancelled.localizedDescription,
                    warnings: []
                )
                return
            }

            let resolvedSize = Self.resolveByteSize(for: coordinatedURL) ?? metadata.exactByteCount

            do {
                let reader = try FileHandleChunkReader(
                    fileURL: coordinatedURL,
                    expectedByteCount: resolvedSize
                )
                report = StreamingISOInspector.inspect(
                    reader: reader,
                    filename: metadata.filename,
                    providerLabel: metadata.providerLabel,
                    cancellation: cancellation
                ) { bytesRead, totalBytes in
                    onStageChange(.inspecting(bytesRead: bytesRead, totalBytes: totalBytes))
                }
            } catch {
                let mapped = FlashPortError.mapSystemError(error, operation: "inspection")
                report = ISOInspectionReport(
                    filename: metadata.filename,
                    providerLabel: metadata.providerLabel,
                    expectedByteCount: resolvedSize,
                    bytesRead: 0,
                    sha256Hex: nil,
                    structuralReport: nil,
                    outcome: .failed,
                    errorDescription: mapped.localizedDescription,
                    warnings: []
                )
            }
        }

        if cancellation.isCancelled || (coordinatorError?.domain == NSCocoaErrorDomain && coordinatorError?.code == NSUserCancelledError) {
            onStageChange(.cancelled)
            return ISOInspectionReport(
                filename: metadata.filename,
                providerLabel: metadata.providerLabel,
                expectedByteCount: metadata.exactByteCount,
                bytesRead: report?.bytesRead ?? 0,
                sha256Hex: nil,
                structuralReport: nil,
                outcome: .cancelled,
                errorDescription: FlashPortError.inspectionCancelled.localizedDescription,
                warnings: []
            )
        }

        if let coordinatorError {
            let mapped = FlashPortError.mapSystemError(coordinatorError, operation: "inspection")
            onStageChange(.failed)
            return ISOInspectionReport(
                filename: metadata.filename,
                providerLabel: metadata.providerLabel,
                expectedByteCount: metadata.exactByteCount,
                bytesRead: 0,
                sha256Hex: nil,
                structuralReport: nil,
                outcome: .failed,
                errorDescription: mapped.localizedDescription,
                warnings: []
            )
        }

        guard let finalReport = report else {
            let error = FlashPortError.fileReadFailed(reason: "File coordination completed without a readable stream.")
            onStageChange(.failed)
            return ISOInspectionReport(
                filename: metadata.filename,
                providerLabel: metadata.providerLabel,
                expectedByteCount: metadata.exactByteCount,
                bytesRead: 0,
                sha256Hex: nil,
                structuralReport: nil,
                outcome: .failed,
                errorDescription: error.localizedDescription,
                warnings: []
            )
        }

        switch finalReport.outcome {
        case .completed:
            onStageChange(.complete)
        case .cancelled:
            onStageChange(.cancelled)
        case .failed:
            onStageChange(.failed)
        }

        return finalReport
    }

    private static func resolveByteSize(for url: URL) -> UInt64? {
        if let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
           let sizeNumber = attrs[.size] as? NSNumber {
            return sizeNumber.uint64Value
        }
        if let values = try? url.resourceValues(forKeys: [.fileSizeKey]),
           let size = values.fileSize, size >= 0 {
            return UInt64(size)
        }
        return nil
    }
}
