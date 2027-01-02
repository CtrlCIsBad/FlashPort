import Foundation

struct ProductionExtractionReport: Sendable {
    let operationID: UUID
    let outcome: ExtractionTerminalOutcome
    let result: ExtractionResult?
    let preflight: ExtractionPreflightReport?
    let message: String?
}

protocol ProductionExtracting: Sendable {
    func extract(source: ISOSelectedFileMetadata, destination: SelectedDestination,
                 expectedInspectionSHA256: String,
                 cancellation: InspectionCancellationToken,
                 onProgress: (@Sendable (ExtractionProgressSnapshot) -> Void)?) -> ProductionExtractionReport
    func cancelActiveOperation()
}

/// Production operation coordinator. Source identity and inventory preparation happen
/// against one opened, coordinated source. StreamingExtractionEngine owns all ordered
/// destination creation, streaming, verification, cancellation, and rollback work.
final class ProductionExtractionService: ProductionExtracting, @unchecked Sendable {
    private final class BorrowedReader: ByteChunkReading {
        let base: ByteChunkReading
        init(_ base: ByteChunkReading) { self.base = base }
        var expectedByteCount: UInt64? { base.expectedByteCount }
        var currentSourceIdentity: ExtractionSourceIdentity? { base.currentSourceIdentity }
        func readNextChunk(maxLength: Int) throws -> Data { try base.readNextChunk(maxLength: maxLength) }
        func readSlice(at offset: UInt64, length: Int) throws -> Data? { try base.readSlice(at: offset, length: length) }
        func close() {}
    }

    private let lifecycle: ExtractionOperationLifecycle
    private let security: SecurityScopedAccessing
    private let sourceCoordinatorFactory: @Sendable () -> ISOFileCoordinating
    private let sourceAvailability: ISOExtractionSourcePreparing
    private let destinationInspector: DestinationVolumeInspecting
    private let sourceReaderFactory: @Sendable (URL) throws -> ByteChunkReading
    private let destinationSessionFactory: @Sendable (SelectedDestination, InspectionCancellationToken) throws -> ExtractionDestinationSession
    private let limits: ExtractionResourceLimits
    private let verificationPolicy: ExtractionVerificationPolicy

    init(lifecycle: ExtractionOperationLifecycle = ExtractionOperationLifecycle(),
         security: SecurityScopedAccessing = SystemSecurityScopedAccess(),
         sourceCoordinatorFactory: @escaping @Sendable () -> ISOFileCoordinating = { SystemISOFileCoordinator() },
         sourceAvailability: ISOExtractionSourcePreparing = SystemISOInspectionService(),
         destinationInspector: DestinationVolumeInspecting = DestinationVolumeInspectionService(),
         sourceReaderFactory: @escaping @Sendable (URL) throws -> ByteChunkReading = { try FileHandleChunkReader(fileURL: $0, expectedByteCount: nil) },
         destinationSessionFactory: @escaping @Sendable (SelectedDestination, InspectionCancellationToken) throws -> ExtractionDestinationSession = { try ExtractionDestinationSession(destination: $0, cancellation: $1) },
         limits: ExtractionResourceLimits = .standard,
         verificationPolicy: ExtractionVerificationPolicy = .standard) {
        self.lifecycle = lifecycle
        self.security = security
        self.sourceCoordinatorFactory = sourceCoordinatorFactory
        self.sourceAvailability = sourceAvailability
        self.destinationInspector = destinationInspector
        self.sourceReaderFactory = sourceReaderFactory
        self.destinationSessionFactory = destinationSessionFactory
        self.limits = limits
        self.verificationPolicy = verificationPolicy
    }

    var isOperationActive: Bool { lifecycle.isActive }
    func cancelActiveOperation() { lifecycle.cancelActive() }

    static func authorizationMatches(_ authorization: ExtractionOperationLifecycle.Authorization,
                                     report: ExtractionPreflightReport, inventory: ExtractionReadyInventory,
                                     source: ExtractionSourceSession, destination: ExtractionDestinationSession) -> Bool {
        authorization.matches(report, inventory: inventory, destination: destination)
            && source.authorizes(inventory)
    }

    func extract(source selectedSource: ISOSelectedFileMetadata, destination selectedDestination: SelectedDestination,
                 expectedInspectionSHA256: String,
                 cancellation: InspectionCancellationToken = InspectionCancellationToken(),
                 onProgress: (@Sendable (ExtractionProgressSnapshot) -> Void)? = nil) -> ProductionExtractionReport {
        let operationID = UUID()
        let lease: ExtractionOperationLifecycle.Lease
        do { lease = try lifecycle.begin(operationID: operationID, cancellation: cancellation) }
        catch {
            return ProductionExtractionReport(operationID: operationID, outcome: .failed, result: nil,
                preflight: nil, message: "Another extraction operation is active.")
        }
        let delivery = ExtractionProgressDelivery { snapshot in onProgress?(snapshot) }
        // Keep admission until queued progress, including the terminal event, has been handled.
        defer {
            delivery.finishAndWait()
            lifecycle.finish(lease)
        }

        var destination: ExtractionDestinationSession?
        var engine: StreamingExtractionEngine?
        var preflight: ExtractionPreflightReport?
        var sourceScopeHeld = false
        var engineResult: ExtractionResult?
        var failureMessage: String?
        var phase: ExtractionOperationStage = .preparing
        var preparationCleanup: ExtractionCleanupOutcome = .notRequired

        func emit(_ stage: ExtractionOperationStage) {
            phase = stage
            if let snapshot = try? ExtractionProgressSnapshot(stage: stage) { delivery.submit(snapshot) }
        }

        do {
            emit(.preparing)
            guard selectedSource.url.isFileURL, selectedDestination.url.isFileURL else {
                throw ServiceFailure(code: .invalidSource, "Source and destination must be local file URLs.")
            }
            guard security.startAccessing(selectedSource.url) else {
                throw ServiceFailure(code: .sourceRead, "Source security-scoped access was denied.")
            }
            sourceScopeHeld = true
            guard !cancellation.isCancelled else { throw ExtractionDestinationError.cancelled }
            guard try sourceAvailability.ensureExtractionSourceAvailable(selectedSource, cancellation: cancellation) else {
                throw ExtractionDestinationError.cancelled
            }

            let destinationSession = try destinationSessionFactory(selectedDestination, cancellation)
            destination = destinationSession
            emit(.preflight)
            let metadata = try destinationInspector.inspect(selectedDestination, cancellation: cancellation)
            let probe = destinationSession.runDiagnosticProbe(metadata: metadata, cancellation: cancellation)
            if probe.outcome == .cleanupIncomplete {
                preparationCleanup = .incomplete(removedPartialFileCount: 0,
                    remainingPartialFileCount: nil,
                    message: probe.diagnostics.joined(separator: " "))
            }
            guard !cancellation.isCancelled else { throw ExtractionDestinationError.cancelled }

            let coordinator = sourceCoordinatorFactory()
            let cancellationRegistration = cancellation.addCancelHandler { coordinator.cancel() }
            defer { cancellation.removeCancelHandler(cancellationRegistration) }
            var coordinationError: NSError?
            var accessorError: Error?
            coordinationError = coordinator.coordinateReadingItem(at: selectedSource.url) { coordinatedURL in
                do {
                    guard !cancellation.isCancelled else { throw ExtractionDestinationError.cancelled }
                    let reader = try sourceReaderFactory(coordinatedURL)
                    guard let identity = reader.currentSourceIdentity, identity.isFreshOpenedObjectEvidence,
                          let byteCount = identity.byteCount, byteCount > 0 else {
                        reader.close()
                        throw ServiceFailure(code: .sourceRead, "Fresh identity and length from the opened source are unavailable.")
                    }
                    if let selectedByteCount = selectedSource.exactByteCount, selectedByteCount != byteCount {
                        reader.close()
                        throw ServiceFailure(code: .sourceRead, "The selected source length changed before extraction.")
                    }
                    let inspection = StreamingISOInspector.inspect(reader: BorrowedReader(reader),
                        filename: selectedSource.filename, providerLabel: selectedSource.providerLabel,
                        cancellation: cancellation)
                    guard inspection.outcome == .completed, inspection.bytesRead == byteCount,
                          reader.currentSourceIdentity == identity, let structural = inspection.structuralReport else {
                        reader.close()
                        throw ServiceFailure(code: .sourceRead,
                            inspection.errorDescription ?? "Fresh source inspection failed or the opened file changed.")
                    }
                    guard let freshlyInspectedSHA256 = inspection.sha256Hex,
                          Self.isSHA256HexDigest(expectedInspectionSHA256),
                          freshlyInspectedSHA256.caseInsensitiveCompare(expectedInspectionSHA256) == .orderedSame else {
                        reader.close()
                        throw ServiceFailure(code: .sourceChanged,
                            "The freshly inspected source SHA-256 does not match the completed M1 inspection.")
                    }

                    let sourceSession: ExtractionSourceSession
                    if structural.primaryVolumeDescriptor == nil,
                       structural.findings.contains(where: { $0.kind == .udf && $0.status == .recognized }) {
                        let discovered = UDFDescriptorParser(reader: reader, totalByteCount: byteCount,
                            limits: limits.filesystemLimits).parse(cancellation: cancellation)
                        guard discovered.status == .success, let udf = discovered.value else {
                            reader.close()
                            throw ServiceFailure(code: .sourceRead, discovered.message ?? "Fresh UDF discovery failed.")
                        }
                        sourceSession = try ExtractionSourceSession(reader: reader, udfDiscovery: udf,
                            totalByteCount: byteCount, limits: limits, ownership: .session, sourceIdentity: identity)
                    } else {
                        sourceSession = try ExtractionSourceSession(reader: reader, report: structural,
                            totalByteCount: byteCount, limits: limits, ownership: .session, sourceIdentity: identity)
                    }
                    defer { sourceSession.invalidate() }
                    let enumerated = sourceSession.enumerate(cancellation: cancellation)
                    guard enumerated.status == .success else {
                        throw ServiceFailure(code: .invalidSource, enumerated.message ?? "Trusted source enumeration failed.")
                    }
                    emit(.preflight)
                    let preflightReport = ExtractionPreflight.evaluate(source: sourceSession,
                        sourceURL: selectedSource.url, destination: destinationSession,
                        metadata: metadata, probeReport: probe, operationID: operationID,
                        cancellation: cancellation)
                    preflight = preflightReport
                    guard preflightReport.isWriteReady, preflightReport.issues.isEmpty,
                          let inventory = preflightReport.inventory,
                          let authorization = lifecycle.authorize(lease, preflight: preflightReport),
                          Self.authorizationMatches(authorization, report: preflightReport,
                              inventory: inventory, source: sourceSession, destination: destinationSession) else {
                        throw ServiceFailure(code: preflightFailureCode(preflightReport),
                            preflightReport.issues.map(\.message).joined(separator: " "))
                    }
                    let activeEngine = StreamingExtractionEngine(source: sourceSession, inventory: inventory,
                        preflight: preflightReport, destination: destinationSession,
                        authorization: authorization, limits: limits,
                        verificationPolicy: verificationPolicy,
                        expectedSourceSHA256: inspection.sha256Hex)
                    engine = activeEngine
                    engineResult = try activeEngine.run(cancellation: cancellation,
                        progressDelivery: delivery, deferTerminalProgress: true)
                } catch { accessorError = error }
            }
            if let accessorError { throw accessorError }
            if let coordinationError {
                throw ServiceFailure(code: .sourceRead,
                    "Source coordination failed: \(coordinationError.localizedDescription) (\(coordinationError.domain) code \(coordinationError.code)).")
            }
            guard !cancellation.isCancelled else { throw ExtractionDestinationError.cancelled }
            guard let result = engineResult else {
                throw ServiceFailure(code: .sourceRead, "Coordinated source accessor did not complete the operation.")
            }
            destinationSession.invalidate()
            destination = nil
            selfReleaseSourceScopeIfNeeded(url: selectedSource.url, held: &sourceScopeHeld)
            let terminalSnapshot = makeTerminalSnapshot(result, inventory: preflight?.inventory)
            delivery.submit(terminalSnapshot)
            return ProductionExtractionReport(operationID: operationID, outcome: result.outcome,
                result: result, preflight: preflight, message: result.failure?.message)
        } catch {
            failureMessage = String(describing: error)
            let result: ExtractionResult
            if let completedResult = engineResult, completedResult.outcome == .succeeded,
               let engine {
                let rollbackIsCancellation = cancellation.isCancelled ||
                    (error as? ExtractionDestinationError) == .cancelled
                if rollbackIsCancellation {
                    delivery.submit(makeOperationSnapshot(.cancelling, result: completedResult,
                                                          inventory: preflight?.inventory))
                }
                delivery.submit(makeOperationSnapshot(.cleaningUp, result: completedResult,
                                                      inventory: preflight?.inventory))
                let cleanup = engine.rollbackAfterSuccessfulRun()
                result = postEngineFailureResult(completedResult, error: error,
                    cancellation: cancellation, cleanup: cleanup)
            } else if let engineResult {
                // The engine already owns failure/cancellation rollback and its evidence.
                result = engineResult
            } else {
                result = setupFailureResult(error: error, cancellation: cancellation,
                    phase: phase, cleanup: preparationCleanup)
            }
            if let destination {
                destination.invalidate()
            }
            selfReleaseSourceScopeIfNeeded(url: selectedSource.url, held: &sourceScopeHeld)
            delivery.submit(makeTerminalSnapshot(result, inventory: preflight?.inventory))
            return ProductionExtractionReport(operationID: operationID, outcome: result.outcome,
                result: result, preflight: preflight, message: failureMessage ?? result.failure?.message)
        }
    }

    private struct ServiceFailure: Error {
        let code: ExtractionFailureCode
        let message: String
        init(code: ExtractionFailureCode, _ message: String) { self.code = code; self.message = message }
    }

    private static func isSHA256HexDigest(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy {
            (0x30...0x39).contains($0) || (0x41...0x46).contains($0) || (0x61...0x66).contains($0)
        }
    }

    private func selfReleaseSourceScopeIfNeeded(url: URL, held: inout Bool) {
        guard held else { return }
        security.stopAccessing(url)
        held = false
    }

    private func postEngineFailureResult(_ engineResult: ExtractionResult, error: Error,
                                         cancellation: InspectionCancellationToken,
                                         cleanup: ExtractionCleanupOutcome) -> ExtractionResult {
        let cancelled = cancellation.isCancelled || (error as? ExtractionDestinationError) == .cancelled
        let failure: ExtractionFailure? = cancelled ? nil : {
            if let serviceFailure = error as? ServiceFailure {
                return ExtractionFailure(code: serviceFailure.code, message: serviceFailure.message)
            }
            if let destinationError = error as? ExtractionDestinationError {
                return ExtractionFailure(code: .sourceRead, message: String(describing: destinationError))
            }
            return ExtractionFailure(code: .sourceRead, message: String(describing: error))
        }()
        let outcome: ExtractionTerminalOutcome = cleanup.isIncomplete
            ? .incompleteCleanup : (cancelled ? .cancelled : .failed)
        return (try? ExtractionResult(outcome: outcome,
            bytesWritten: engineResult.bytesWritten, filesCompleted: engineResult.filesCompleted,
            verification: engineResult.verification, cleanup: cleanup, failure: failure,
            cancellationRequested: cancelled)) ?? (try! ExtractionResult(outcome: .incompleteCleanup,
                bytesWritten: engineResult.bytesWritten, filesCompleted: engineResult.filesCompleted,
                verification: .notStarted,
                cleanup: .incomplete(removedPartialFileCount: 0, remainingPartialFileCount: nil,
                    message: "Post-extraction rollback result could not be represented."),
                failure: failure, cancellationRequested: cancelled))
    }

    private func preflightFailureCode(_ report: ExtractionPreflightReport) -> ExtractionFailureCode {
        if report.issues.contains(where: { $0.kind == .sourceIdentityUnverified || $0.kind == .staleInventory }) { return .invalidSource }
        if report.issues.contains(where: { $0.kind == .cancelled }) { return .other }
        if report.issues.contains(where: { $0.kind == .writeCapabilityUnverified || $0.kind == .providerUncertain }) { return .destinationUnavailable }
        return .destinationUnavailable
    }

    private func setupFailureResult(error: Error, cancellation: InspectionCancellationToken,
                                    phase: ExtractionOperationStage,
                                    cleanup: ExtractionCleanupOutcome) -> ExtractionResult {
        let wasCancelled = cancellation.isCancelled || (error as? ExtractionDestinationError) == .cancelled
        let failure: ExtractionFailure? = wasCancelled ? nil : {
            if let serviceFailure = error as? ServiceFailure {
                return ExtractionFailure(code: serviceFailure.code, message: serviceFailure.message)
            }
            if let destinationError = error as? ExtractionDestinationError {
                return ExtractionFailure(code: destinationError == .accessDenied ? .destinationUnavailable : .destinationWrite,
                    message: String(describing: destinationError))
            }
            return ExtractionFailure(code: phase == .preparing ? .sourceRead : .destinationUnavailable,
                message: String(describing: error))
        }()
        let outcome: ExtractionTerminalOutcome = cleanup.isIncomplete
            ? .incompleteCleanup : (wasCancelled ? .cancelled : .failed)
        return (try? ExtractionResult(outcome: outcome, bytesWritten: 0, filesCompleted: 0,
            verification: .notStarted, cleanup: cleanup, failure: failure,
            cancellationRequested: wasCancelled)) ?? (try! ExtractionResult(outcome: .failed,
                bytesWritten: 0, filesCompleted: 0, verification: .notStarted,
                cleanup: .notAttempted, failure: ExtractionFailure(code: .other, message: "Operation result was inconsistent.")))
    }

    private func makeTerminalSnapshot(_ result: ExtractionResult,
                                      inventory: ExtractionReadyInventory?) -> ExtractionProgressSnapshot {
        let stage: ExtractionOperationStage
        switch result.outcome {
        case .succeeded: stage = .completed
        case .cancelled: stage = .cancelled
        case .failed, .incompleteCleanup: stage = .failed
        }
        return makeOperationSnapshot(stage, result: result, inventory: inventory)
    }

    private func makeOperationSnapshot(_ stage: ExtractionOperationStage,
                                       result: ExtractionResult,
                                       inventory: ExtractionReadyInventory?) -> ExtractionProgressSnapshot {
        return (try? ExtractionProgressSnapshot(stage: stage, processedBytes: result.bytesWritten,
            totalBytes: inventory?.totalLogicalFileBytes, processedFiles: result.filesCompleted,
            totalFiles: inventory.map { UInt64($0.entries.filter { $0.entry.kind == .regularFile }.count) }))
            ?? (try! ExtractionProgressSnapshot(stage: stage))
    }

}
