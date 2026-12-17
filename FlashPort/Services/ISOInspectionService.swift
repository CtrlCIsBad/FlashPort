import Foundation
import UniformTypeIdentifiers

/// Bounded, synchronized storage for sanitized ISO inspection diagnostics.
final class ISOInspectionDiagnosticLog: @unchecked Sendable {
    struct Snapshot: Sendable {
        let contents: String
        let count: Int
    }

    static let shared = ISOInspectionDiagnosticLog()

    private let lock = NSLock()
    private var messages: [String] = []
    private let maximumMessages = 500
    private let maximumMessageBytes = 4 * 1024
    private let maximumTotalBytes = 256 * 1024

    private init() {}

    func append(_ message: String) {
        lock.lock()
        defer { lock.unlock() }

        messages.append(Self.truncated(message, maximumBytes: maximumMessageBytes))
        while messages.count > maximumMessages || Self.totalByteCount(of: messages) > maximumTotalBytes {
            messages.removeFirst()
        }
    }

    var contents: String {
        lock.lock()
        defer { lock.unlock() }
        return messages.joined(separator: "\n")
    }

    var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return messages.count
    }

    func snapshot() -> Snapshot {
        lock.lock()
        defer { lock.unlock() }
        return Snapshot(contents: messages.joined(separator: "\n"), count: messages.count)
    }

    private static func truncated(_ message: String, maximumBytes: Int) -> String {
        var result = String()
        result.reserveCapacity(maximumBytes)
        var byteCount = 0

        for scalar in message.unicodeScalars {
            let scalarByteCount = scalar.utf8.count
            guard byteCount + scalarByteCount <= maximumBytes else { break }
            result.unicodeScalars.append(scalar)
            byteCount += scalarByteCount
        }
        return result
    }

    private static func totalByteCount(of messages: [String]) -> Int {
        messages.reduce(max(0, messages.count - 1)) { $0 + $1.utf8.count }
    }
}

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

protocol ISOFileCoordinating: Sendable {
    func coordinateReadingItem(at url: URL, accessor: (URL) -> Void) -> NSError?
    func cancel()
}

protocol ISOFileDownloading: Sendable {
    func requestDownload(at url: URL) throws
    func downloadState(at url: URL) throws -> ISOCloudDownloadState
}

protocol ISOFileMetadataReading: Sendable {
    func essentialValues(for url: URL) throws -> URLResourceValues
    func iCloudValues(for url: URL) throws -> URLResourceValues
    func volumeValues(for url: URL) throws -> URLResourceValues
}

struct SystemISOFileMetadataReader: ISOFileMetadataReading {
    func essentialValues(for url: URL) throws -> URLResourceValues {
        try url.resourceValues(forKeys: [
            .localizedNameKey,
            .isDirectoryKey,
            .isPackageKey,
            .isRegularFileKey,
            .contentTypeKey,
            .fileSizeKey
        ])
    }

    func iCloudValues(for url: URL) throws -> URLResourceValues {
        try url.resourceValues(forKeys: [
            .isUbiquitousItemKey,
            .ubiquitousItemDownloadingStatusKey
        ])
    }

    func volumeValues(for url: URL) throws -> URLResourceValues {
        try url.resourceValues(forKeys: [
            .volumeLocalizedNameKey,
            .volumeIsRemovableKey
        ])
    }
}

private struct CoordinatedISOResourceValues {
    let essential: URLResourceValues
    let iCloud: URLResourceValues?
    let volume: URLResourceValues?
}

enum ISOCloudDownloadState: Equatable, Sendable {
    case notDownloaded
    case downloaded
    case current
    case failed(String)
    case unavailable
}

private struct SystemISOFileDownloader: ISOFileDownloading {
    func requestDownload(at url: URL) throws {
        try FileManager.default.startDownloadingUbiquitousItem(at: url)
    }

    func downloadState(at url: URL) throws -> ISOCloudDownloadState {
        var refreshedURL = url
        refreshedURL.removeCachedResourceValue(forKey: .ubiquitousItemDownloadingStatusKey)
        refreshedURL.removeCachedResourceValue(forKey: .ubiquitousItemDownloadingErrorKey)
        let values = try refreshedURL.resourceValues(forKeys: [
            .ubiquitousItemDownloadingStatusKey,
            .ubiquitousItemDownloadingErrorKey
        ])
        if let error = values.ubiquitousItemDownloadingError {
            return .failed("\(error.localizedDescription) (\(error.domain) code \(error.code))")
        }
        guard let status = values.ubiquitousItemDownloadingStatus else { return .unavailable }
        switch status {
        case .notDownloaded: return .notDownloaded
        case .downloaded: return .downloaded
        case .current: return .current
        default: return .unavailable
        }
    }
}

private final class SystemISOFileCoordinator: ISOFileCoordinating, @unchecked Sendable {
    private let coordinator = NSFileCoordinator(filePresenter: nil)

    func coordinateReadingItem(at url: URL, accessor: (URL) -> Void) -> NSError? {
        var error: NSError?
        coordinator.coordinate(readingItemAt: url, options: [], error: &error, byAccessor: accessor)
        return error
    }

    func cancel() {
        coordinator.cancel()
    }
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
    private let coordinatorFactory: @Sendable () -> ISOFileCoordinating
    private let fileDownloader: ISOFileDownloading
    private let metadataReader: ISOFileMetadataReading
    private let cloudDownloadTimeout: TimeInterval
    private let cloudDownloadPollInterval: TimeInterval

    init(
        securityAccess: SecurityScopedAccessing = SystemSecurityScopedAccess(),
        coordinatorFactory: @escaping @Sendable () -> ISOFileCoordinating = { SystemISOFileCoordinator() },
        fileDownloader: ISOFileDownloading = SystemISOFileDownloader(),
        metadataReader: ISOFileMetadataReading = SystemISOFileMetadataReader(),
        cloudDownloadTimeout: TimeInterval = 30 * 60,
        cloudDownloadPollInterval: TimeInterval = 0.25
    ) {
        self.securityAccess = securityAccess
        self.coordinatorFactory = coordinatorFactory
        self.fileDownloader = fileDownloader
        self.metadataReader = metadataReader
        self.cloudDownloadTimeout = max(0, cloudDownloadTimeout)
        self.cloudDownloadPollInterval = max(0.01, cloudDownloadPollInterval)
    }

    func validateSelectedISO(at url: URL) throws -> ISOSelectedFileMetadata {
        Self.emitDiagnostic("[ISOInspection] selection validation began")
        let fallbackFilename = url.lastPathComponent.isEmpty ? "Selected File" : url.lastPathComponent
        let accessStarted = securityAccess.startAccessing(url)
        Self.emitDiagnostic("[ISOInspection] validation startAccessing succeeded=\(accessStarted)")
        Self.logURL("validation original URL", url)

        guard accessStarted else {
            Self.emitDiagnostic("[ISOInspection] validation security-scope acquisition failed")
            throw FlashPortError.isoSecurityScopeAccessDenied(filename: fallbackFilename)
        }
        defer { securityAccess.stopAccessing(url) }

        var coordinatedURLForDiagnostics: URL?
        var metadataResult: Result<CoordinatedISOResourceValues, Error>?
        let coordinator = coordinatorFactory()

        Self.emitDiagnostic("[ISOInspection] before validation coordinateReadingItem")
        let coordinatorError = coordinator.coordinateReadingItem(at: url) { coordinatedURL in
            coordinatedURLForDiagnostics = coordinatedURL
            Self.emitDiagnostic("[ISOInspection] validation coordination accessor entered=true")
            Self.logURL("validation coordinated URL", coordinatedURL)
            Self.emitDiagnostic("[ISOInspection] before essential validation resourceValues")
            do {
                let essentialValues = try metadataReader.essentialValues(for: coordinatedURL)
                Self.emitDiagnostic("[ISOInspection] after essential validation resourceValues succeeded")

                let iCloudValues: URLResourceValues?
                do {
                    iCloudValues = try metadataReader.iCloudValues(for: coordinatedURL)
                } catch {
                    iCloudValues = nil
                    Self.logNSError("optional iCloud metadata unavailable during validation", error: error, urls: [url, coordinatedURL])
                }

                let volumeValues: URLResourceValues?
                do {
                    volumeValues = try metadataReader.volumeValues(for: coordinatedURL)
                } catch {
                    volumeValues = nil
                    Self.logNSError("optional volume metadata unavailable during validation", error: error, urls: [url, coordinatedURL])
                }

                metadataResult = .success(CoordinatedISOResourceValues(
                    essential: essentialValues,
                    iCloud: iCloudValues,
                    volume: volumeValues
                ))
            } catch {
                metadataResult = .failure(error)
                Self.logNSError(
                    "essential validation resourceValues failed",
                    error: error,
                    urls: [url, coordinatedURL]
                )
            }
        }
        Self.emitDiagnostic("[ISOInspection] after validation coordinateReadingItem")

        if let coordinatorError {
            Self.logNSError(
                "validation NSFileCoordinator returned an error",
                error: coordinatorError,
                urls: [url, coordinatedURLForDiagnostics].compactMap { $0 }
            )
            throw FlashPortError.mapSystemError(coordinatorError, operation: "inspection")
        }

        guard let metadataResult else {
            let error = FlashPortError.fileReadFailed(
                reason: "File coordination completed without readable ISO metadata."
            )
            Self.emitDiagnostic("[ISOInspection] validation coordination completed without metadata")
            throw error
        }

        let resourceValues: CoordinatedISOResourceValues
        do {
            resourceValues = try metadataResult.get()
        } catch {
            throw FlashPortError.mapSystemError(error, operation: "inspection")
        }
        let values = resourceValues.essential
        let iCloudValues = resourceValues.iCloud
        let volumeValues = resourceValues.volume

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

        let isCloudBacked = iCloudValues?.isUbiquitousItem == true
        let requiresDownload = Self.requiresDownload(
            isCloudBacked: isCloudBacked,
            status: iCloudValues?.ubiquitousItemDownloadingStatus
        )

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
            if volumeValues?.volumeIsRemovable == true,
               let volumeName = volumeValues?.volumeLocalizedName,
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
        let accessStarted = securityAccess.startAccessing(metadata.url)
        Self.emitDiagnostic("[ISOInspection] startAccessing succeeded=\(accessStarted)")
        Self.logURL("original URL", metadata.url)

        guard accessStarted else {
            let error = FlashPortError.isoSecurityScopeAccessDenied(filename: metadata.filename)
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

        let coordinator = coordinatorFactory()
        cancellation.setCancelHandler {
            coordinator.cancel()
        }
        defer {
            cancellation.setCancelHandler(nil)
        }

        var report: ISOInspectionReport?

        if metadata.isCloudBacked {
            do {
                guard try ensureCloudFileAvailable(at: metadata.url, cancellation: cancellation) else {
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
            } catch {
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
                let mapped = FlashPortError.mapSystemError(error, operation: "inspection")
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
        }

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

        Self.emitDiagnostic("[ISOInspection] before coordinateReadingItem")
        let coordinatorError = coordinator.coordinateReadingItem(at: metadata.url) { coordinatedURL in
            Self.emitDiagnostic("[ISOInspection] coordination accessor entered=true")
            Self.logURL("coordinated URL", coordinatedURL)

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
                Self.emitDiagnostic("[ISOInspection] before FileHandleChunkReader initialization")
                let reader: FileHandleChunkReader
                do {
                    reader = try FileHandleChunkReader(
                        fileURL: coordinatedURL,
                        expectedByteCount: resolvedSize
                    )
                } catch {
                    Self.logNSError(
                        "FileHandleChunkReader initialization failed",
                        error: error,
                        urls: [metadata.url, coordinatedURL]
                    )
                    throw error
                }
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
        Self.emitDiagnostic("[ISOInspection] after coordinateReadingItem")
        if let coordinatorError {
            Self.logNSError(
                "NSFileCoordinator returned an error",
                error: coordinatorError,
                urls: [metadata.url]
            )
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

    private static func logURL(_ label: String, _ url: URL) {
        emitDiagnostic(
            "[ISOInspection] \(label): scheme=\(url.scheme ?? "<none>"), " +
            "path=\(redactedPath(for: url)), isFileURL=\(url.isFileURL)"
        )
    }

    private static func redactedPath(for url: URL) -> String {
        let pathExtension = url.pathExtension
        let filename = pathExtension.isEmpty ? "<redacted>" : "<redacted>.\(pathExtension)"
        return "/…/\(filename)"
    }

    private static func logNSError(_ label: String, error: Error, urls: [URL]) {
        let nsError = error as NSError
        let description = sanitize(nsError.localizedDescription, urls: urls)
        var underlyingDescription = "<none>"
        if let underlying = nsError.userInfo[NSUnderlyingErrorKey] as? NSError {
            underlyingDescription = "\(underlying.domain) code \(underlying.code): " +
                sanitize(underlying.localizedDescription, urls: urls)
        }
        emitDiagnostic(
            "[ISOInspection] \(label): domain=\(nsError.domain), code=\(nsError.code), " +
            "description=\(description), underlying=\(underlyingDescription)"
        )
    }

    private static func sanitize(_ text: String, urls: [URL]) -> String {
        var result = text.replacingOccurrences(
            of: NSHomeDirectory(),
            with: "<app-container>"
        )
        for url in urls where !url.path.isEmpty {
            result = result.replacingOccurrences(of: url.path, with: redactedPath(for: url))
            let filename = url.lastPathComponent
            if !filename.isEmpty {
                result = result.replacingOccurrences(of: filename, with: "<redacted-filename>")
            }
        }
        return result
    }

    private static func emitDiagnostic(_ message: String) {
        ISOInspectionDiagnosticLog.shared.append(message)
        print(message)
    }

    private func waitForCloudDownload(
        at url: URL,
        cancellation: InspectionCancellationToken
    ) throws -> Bool {
        let deadline = ProcessInfo.processInfo.systemUptime + cloudDownloadTimeout
        while true {
            if cancellation.isCancelled { return false }

            let state = try fileDownloader.downloadState(at: url)
            if cancellation.isCancelled { return false }

            switch state {
            case .downloaded, .current:
                return true
            case .failed(let reason):
                throw FlashPortError.providerUnavailable(reason: "iCloud download failed: \(reason)")
            case .unavailable:
                throw FlashPortError.providerUnavailable(
                    reason: "The file provider did not report an iCloud download status for the selected ISO."
                )
            case .notDownloaded:
                break
            }

            let remaining = deadline - ProcessInfo.processInfo.systemUptime
            guard remaining > 0 else {
                throw FlashPortError.providerUnavailable(
                    reason: "Timed out waiting for the selected ISO to finish downloading from iCloud."
                )
            }
            Thread.sleep(forTimeInterval: min(cloudDownloadPollInterval, remaining))
        }
    }

    static func requiresDownload(
        isCloudBacked: Bool,
        status: URLUbiquitousItemDownloadingStatus?
    ) -> Bool {
        guard isCloudBacked else { return false }
        return status != .downloaded && status != .current
    }

    private func ensureCloudFileAvailable(
        at url: URL,
        cancellation: InspectionCancellationToken
    ) throws -> Bool {
        if cancellation.isCancelled { return false }

        switch try fileDownloader.downloadState(at: url) {
        case .downloaded, .current:
            return !cancellation.isCancelled
        case .notDownloaded:
            try fileDownloader.requestDownload(at: url)
            return try waitForCloudDownload(at: url, cancellation: cancellation)
        case .failed(let reason):
            throw FlashPortError.providerUnavailable(reason: "iCloud download failed: \(reason)")
        case .unavailable:
            throw FlashPortError.providerUnavailable(
                reason: "The file provider did not report the selected ISO's current iCloud download status."
            )
        }
    }
}
