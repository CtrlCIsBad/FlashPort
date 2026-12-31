import CryptoKit
import Foundation

/// Abstracts chunked sequential reading plus optional bounded slice reads so
/// large-ISO streaming and error/cancellation paths can be unit tested without disk files.
protocol ByteChunkReading {
    var expectedByteCount: UInt64? { get }
    /// Fresh evidence from the opened object, when the reader can provide it.
    var currentSourceIdentity: ExtractionSourceIdentity? { get }
    func readNextChunk(maxLength: Int) throws -> Data
    func readSlice(at offset: UInt64, length: Int) throws -> Data?
    func close()
}

extension ByteChunkReading {
    var currentSourceIdentity: ExtractionSourceIdentity? { nil }
}

/// Thread-safe cancellation flag with an optional hook for cancelling an in-flight
/// `NSFileCoordinator` wait on cloud-backed file providers.
final class InspectionCancellationToken: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false
    private let legacyHandlerID = UUID()
    private var cancelHandlers: [UUID: () -> Void] = [:]

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    func setCancelHandler(_ handler: (() -> Void)?) {
        lock.lock()
        let alreadyCancelled = cancelled
        cancelHandlers.removeValue(forKey: legacyHandlerID)
        if !alreadyCancelled, let handler { cancelHandlers[legacyHandlerID] = handler }
        lock.unlock()

        if alreadyCancelled, let handler { handler() }
    }

    @discardableResult
    func addCancelHandler(_ handler: @escaping () -> Void) -> UUID {
        let id = UUID()
        lock.lock()
        let alreadyCancelled = cancelled
        if !alreadyCancelled { cancelHandlers[id] = handler }
        lock.unlock()
        if alreadyCancelled { handler() }
        return id
    }

    func removeCancelHandler(_ id: UUID) {
        lock.lock()
        cancelHandlers.removeValue(forKey: id)
        lock.unlock()
    }

    func cancel() {
        lock.lock()
        cancelled = true
        let handlers = Array(cancelHandlers.values)
        cancelHandlers.removeAll(keepingCapacity: false)
        lock.unlock()

        handlers.forEach { $0() }
    }
}

/// Streams a file in fixed-size chunks, computes a full-file SHA-256 digest using
/// `CryptoKit.SHA256`, captures only a bounded header window, and parses structural markers.
enum StreamingISOInspector {
    /// 512 KiB chunks keep peak memory minimal even for multi-gigabyte ISOs.
    static let defaultChunkSize = 524_288

    static func inspect(
        reader: ByteChunkReading,
        filename: String,
        providerLabel: String?,
        cancellation: InspectionCancellationToken,
        chunkSize: Int = defaultChunkSize,
        onProgress: (@Sendable (UInt64, UInt64?) -> Void)? = nil,
        onAnalysisStarted: @Sendable () -> Void = {}
    ) -> ISOInspectionReport {
        defer { reader.close() }

        let effectiveChunkSize = max(1, chunkSize)
        let expectedBytes = reader.expectedByteCount
        let progressInterval: UInt64 = (expectedBytes ?? UInt64.max) > 1_048_576 ? 4_194_304 : 0
        var lastReportedBytes: UInt64 = 0
        var hasher = SHA256()
        var totalBytesRead: UInt64 = 0
        var headerBuffer = Data()
        headerBuffer.reserveCapacity(ISOStructureParser.recommendedHeaderWindowBytes)

        onProgress?(0, expectedBytes)

        while true {
            if cancellation.isCancelled {
                return incompleteReport(
                    filename: filename,
                    providerLabel: providerLabel,
                    expectedByteCount: expectedBytes,
                    bytesRead: totalBytesRead,
                    outcome: .cancelled,
                    errorDescription: FlashPortError.inspectionCancelled.localizedDescription
                )
            }

            let chunk: Data
            do {
                chunk = try autoreleasepool {
                    try reader.readNextChunk(maxLength: effectiveChunkSize)
                }
            } catch {
                if cancellation.isCancelled {
                    return incompleteReport(
                        filename: filename,
                        providerLabel: providerLabel,
                        expectedByteCount: expectedBytes,
                        bytesRead: totalBytesRead,
                        outcome: .cancelled,
                        errorDescription: FlashPortError.inspectionCancelled.localizedDescription
                    )
                }
                let mapped = FlashPortError.mapSystemError(error, operation: "inspection")
                return incompleteReport(
                    filename: filename,
                    providerLabel: providerLabel,
                    expectedByteCount: expectedBytes,
                    bytesRead: totalBytesRead,
                    outcome: .failed,
                    errorDescription: mapped.localizedDescription
                )
            }

            if chunk.isEmpty {
                break
            }

            if chunk.count > effectiveChunkSize {
                return incompleteReport(
                    filename: filename,
                    providerLabel: providerLabel,
                    expectedByteCount: expectedBytes,
                    bytesRead: totalBytesRead,
                    outcome: .failed,
                    errorDescription: FlashPortError.fileReadFailed(
                        reason: "Reader returned \(chunk.count) bytes, exceeding requested chunk limit of \(effectiveChunkSize) bytes."
                    ).localizedDescription
                )
            }

            let (nextTotalBytesRead, byteCountOverflow) = totalBytesRead.addingReportingOverflow(UInt64(chunk.count))
            guard !byteCountOverflow else {
                return incompleteReport(
                    filename: filename,
                    providerLabel: providerLabel,
                    expectedByteCount: expectedBytes,
                    bytesRead: totalBytesRead,
                    outcome: .failed,
                    errorDescription: FlashPortError.fileReadFailed(reason: "Stream byte count exceeded the supported 64-bit range.").localizedDescription
                )
            }

            hasher.update(data: chunk)

            if headerBuffer.count < ISOStructureParser.recommendedHeaderWindowBytes {
                let remaining = ISOStructureParser.recommendedHeaderWindowBytes - headerBuffer.count
                headerBuffer.append(chunk.prefix(remaining))
            }

            totalBytesRead = nextTotalBytesRead
            if totalBytesRead - lastReportedBytes >= progressInterval || totalBytesRead == expectedBytes {
                lastReportedBytes = totalBytesRead
                onProgress?(totalBytesRead, expectedBytes)
            }
        }

        if cancellation.isCancelled {
            return incompleteReport(
                filename: filename,
                providerLabel: providerLabel,
                expectedByteCount: expectedBytes,
                bytesRead: totalBytesRead,
                outcome: .cancelled,
                errorDescription: FlashPortError.inspectionCancelled.localizedDescription
            )
        }

        if totalBytesRead == 0 {
            let emptyStructure = ISOStructureParser.parse(headerData: Data(), totalByteCount: 0)
            return ISOInspectionReport(
                filename: filename,
                providerLabel: providerLabel,
                expectedByteCount: expectedBytes,
                bytesRead: 0,
                sha256Hex: nil,
                structuralReport: emptyStructure,
                outcome: .failed,
                errorDescription: FlashPortError.emptyFile(filename: filename).localizedDescription,
                warnings: emptyStructure.warnings
            )
        }

        if let expectedBytes, totalBytesRead != expectedBytes {
            let error = FlashPortError.incompleteRead(expected: expectedBytes, actual: totalBytesRead)
            return incompleteReport(
                filename: filename,
                providerLabel: providerLabel,
                expectedByteCount: expectedBytes,
                bytesRead: totalBytesRead,
                outcome: .failed,
                errorDescription: error.localizedDescription
            )
        }

        if totalBytesRead > lastReportedBytes {
            lastReportedBytes = totalBytesRead
            onProgress?(totalBytesRead, expectedBytes)
        }

        let structuralReport = ISOStructureParser.parse(
            headerData: headerBuffer,
            totalByteCount: totalBytesRead,
            bootCatalogReader: { offset, length in
                try reader.readSlice(at: offset, length: length)
            },
            gptArrayReader: { offset, length in
                try reader.readSlice(at: offset, length: length)
            }
        )

        if cancellation.isCancelled {
            return incompleteReport(
                filename: filename,
                providerLabel: providerLabel,
                expectedByteCount: expectedBytes,
                bytesRead: totalBytesRead,
                outcome: .cancelled,
                errorDescription: FlashPortError.inspectionCancelled.localizedDescription
            )
        }

        onAnalysisStarted()
        let compatibilitySourceAnalysis = CompatibilityEngine.analyzeSource(
            reader: reader, structuralReport: structuralReport, totalByteCount: totalBytesRead,
            cancellation: cancellation)

        if cancellation.isCancelled || compatibilitySourceAnalysis.efiDiscoveryStatus == .cancelled
            || compatibilitySourceAnalysis.inventory.enumerationStatus == .cancelled
            || compatibilitySourceAnalysis.elTorito.status == .cancelled
            || compatibilitySourceAnalysis.bootConfigurationStatus == .cancelled
            || compatibilitySourceAnalysis.osIdentificationStatus == .cancelled {
            return incompleteReport(
                filename: filename, providerLabel: providerLabel, expectedByteCount: expectedBytes,
                bytesRead: totalBytesRead, outcome: .cancelled,
                errorDescription: FlashPortError.inspectionCancelled.localizedDescription)
        }

        let digest = hasher.finalize()
        let sha256Hex = digest.map { String(format: "%02x", $0) }.joined()

        return ISOInspectionReport(
            filename: filename,
            providerLabel: providerLabel,
            expectedByteCount: expectedBytes ?? totalBytesRead,
            bytesRead: totalBytesRead,
            sha256Hex: sha256Hex,
            structuralReport: structuralReport,
            outcome: .completed,
            errorDescription: nil,
            warnings: structuralReport.warnings,
            compatibilitySourceAnalysis: compatibilitySourceAnalysis
        )
    }

    private static func incompleteReport(
        filename: String,
        providerLabel: String?,
        expectedByteCount: UInt64?,
        bytesRead: UInt64,
        outcome: ISOInspectionReport.Outcome,
        errorDescription: String?
    ) -> ISOInspectionReport {
        ISOInspectionReport(
            filename: filename,
            providerLabel: providerLabel,
            expectedByteCount: expectedByteCount,
            bytesRead: bytesRead,
            sha256Hex: nil,
            structuralReport: nil,
            outcome: outcome,
            errorDescription: errorDescription,
            warnings: []
        )
    }
}
