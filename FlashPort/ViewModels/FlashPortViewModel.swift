import Foundation
import SwiftUI

/// Serializes synchronous provider metadata calls. An active provider call cannot be
/// safely interrupted; queued obsolete requests are skipped, and security-scope
/// cleanup remains the inspection service's responsibility.
private actor ISOSelectionValidationQueue {
    private let inspector: ISOInspecting

    init(inspector: ISOInspecting) {
        self.inspector = inspector
    }

    func validate(at url: URL, cancellation: InspectionCancellationToken) throws -> ISOSelectedFileMetadata {
        guard !cancellation.isCancelled else { throw CancellationError() }
        return try inspector.validateSelectedISO(at: url)
    }
}

private enum DestinationInspectionTaskResult: Sendable {
    case success(SelectedDestination, DestinationVolumeMetadata)
    case metadataFailure(SelectedDestination, String)
    case validationFailure(String)
}

private enum ExclusiveViewModelOperation: Equatable {
    case storageTest
    case deleteTestFile
    case diagnosticProbe
    case isoInspection
    case destinationInspection
    case compatibilityPlanning
    case extraction
}

/// The service already coalesces progress. This relay adds a second bounded handoff so
/// a busy MainActor retains at most one pending UI snapshot.
private final class ExtractionProgressRelay: @unchecked Sendable {
    private let lock = NSLock()
    private var latest: ExtractionProgressSnapshot?
    private var scheduled = false
    private let update: @MainActor (ExtractionProgressSnapshot) -> Void

    init(update: @escaping @MainActor (ExtractionProgressSnapshot) -> Void) { self.update = update }

    func report(_ value: ExtractionProgressSnapshot) {
        lock.lock()
        latest = value
        let shouldSchedule = !scheduled
        if shouldSchedule { scheduled = true }
        lock.unlock()
        guard shouldSchedule else { return }
        Task { @MainActor [weak self] in self?.deliverLatest() }
    }

    @MainActor private func deliverLatest() {
        lock.lock()
        let value = latest
        latest = nil
        scheduled = false
        lock.unlock()
        if let value { update(value) }
    }
}

@MainActor
private final class StorageTestStageReporter {
    private let update: @MainActor (StorageTestStage) -> Void

    init(update: @escaping @MainActor (StorageTestStage) -> Void) {
        self.update = update
    }

    func report(_ stage: StorageTestStage) {
        update(stage)
    }
}

@MainActor
private final class DiagnosticProbeProgressReporter {
    private let update: @MainActor (String) -> Void
    init(update: @escaping @MainActor (String) -> Void) { self.update = update }
    func report(_ value: String) { update(value) }
}

/// Coordinates FlashPort M0 USB verification and M1 read-only ISO inspection
/// for the SwiftUI presentation layer.
@MainActor
final class FlashPortViewModel: ObservableObject {
    // MARK: - M0 USB Access State
    @Published var isShowingFolderPicker = false
    @Published private(set) var selectedDestination: SelectedDestination?
    @Published private(set) var stage: StorageTestStage = .idle
    @Published private(set) var report: StorageTestReport?
    @Published private(set) var statusError: String?
    @Published private(set) var deletedFilename: String?
    @Published var isShowingDeleteConfirmation = false
    @Published var isShowingProbeConfirmation = false
    @Published private(set) var isDiagnosticProbeRunning = false
    @Published private(set) var diagnosticProbeProgress: String?
    @Published private(set) var diagnosticProbeReport: ExtractionProbeReport?

    // MARK: - M1 ISO Selection & Inspection State
    @Published var isShowingISOFilePicker = false
    @Published private(set) var selectedISOMetadata: ISOSelectedFileMetadata?
    @Published private(set) var isoStage: ISOInspectionStage = .idle
    @Published private(set) var isoReport: ISOInspectionReport?
    @Published private(set) var isoError: String?
    @Published private(set) var compatibilitySourceAnalysis: ISOCompatibilitySourceAnalysis?
    @Published private(set) var compatibilityPlan: CompatibilityPlan?
    @Published private(set) var gentooCompatibilityPlan: GentooCompatibilityPlan?
    @Published private(set) var compatibilityPlanning = false

    // MARK: - M3 Extraction State
    @Published var isShowingExtractionConfirmation = false
    @Published private(set) var extractionStage: ExtractionOperationStage = .idle
    @Published private(set) var extractionProgress: ExtractionProgressSnapshot?
    @Published private(set) var extractionCancellationRequested = false
    @Published private(set) var extractionReport: ProductionExtractionReport?

    // Destination metadata is intentionally separate from M0's folder-access proof.
    @Published private(set) var destinationMetadata: DestinationVolumeMetadata?
    @Published private(set) var destinationMetadataIsLoading = false
    @Published private(set) var destinationMetadataError: String?
    @Published private(set) var destinationSelectionError: String?
    @Published var destinationLabelInput = ""

    private let runner: StorageRoundTripRunner
    private let isoInspector: ISOInspecting
    private let isoValidationQueue: ISOSelectionValidationQueue
    private let destinationInspector: DestinationVolumeInspecting
    private let compatibilityPlanner: CompatibilityPlanning
    private let extractionService: ProductionExtracting
    private var activeOperationID: UUID?
    private var activeOperation: ExclusiveViewModelOperation?
    private var pendingISOURL: URL?
    private var pendingDestinationURL: URL?
    private var compatibilityRecalculationPending = false
    private(set) var folderPickerRequestID: UUID?
    private(set) var isoPickerRequestID: UUID?
    private var confirmedExtractionSelection: (source: URL, destination: URL,
                                                sourceGeneration: UInt64, destinationGeneration: UInt64)?
    private var sourceSelectionGeneration: UInt64 = 0
    private var destinationSelectionGeneration: UInt64 = 0
    private var isoSelectionGeneration: UInt64 = 0
    private var isoValidationTask: Task<Void, Never>?
    private var isoValidationCancellationToken: InspectionCancellationToken?
    private var isoCancellationToken: InspectionCancellationToken?
    private var isoInspectionTask: Task<Void, Never>?
    private var destinationInspectionGeneration: UInt64 = 0
    private var destinationInspectionTask: Task<Void, Never>?
    private var destinationCancellationToken: InspectionCancellationToken?
    private var compatibilityPlanningGeneration: UInt64 = 0
    private var compatibilityPlanningTask: Task<Void, Never>?
    private var compatibilityPlanningToken: InspectionCancellationToken?
    private var diagnosticProbeToken: InspectionCancellationToken?
    private var diagnosticProbeTask: Task<Void, Never>?
    private var diagnosticProbeGeneration: UInt64 = 0
    private var extractionToken: InspectionCancellationToken?
    private var extractionTask: Task<Void, Never>?

    init(
        runner: StorageRoundTripRunner = StorageRoundTripRunner(
            securityAccess: SystemSecurityScopedAccess(),
            fileAccessor: SystemCoordinatedFileAccessor()
        ),
        isoInspector: ISOInspecting = SystemISOInspectionService(),
        destinationInspector: DestinationVolumeInspecting = DestinationVolumeInspectionService(),
        compatibilityPlanner: CompatibilityPlanning = SystemCompatibilityPlanner(),
        extractionService: ProductionExtracting = ProductionExtractionService()
    ) {
        self.runner = runner
        self.isoInspector = isoInspector
        self.isoValidationQueue = ISOSelectionValidationQueue(inspector: isoInspector)
        self.destinationInspector = destinationInspector
        self.compatibilityPlanner = compatibilityPlanner
        self.extractionService = extractionService
    }

    var isOperationActive: Bool { activeOperationID != nil }
    var isExtractionRunning: Bool { activeOperation == .extraction }
    var isCompatibilityWorkerActive: Bool { activeOperation == .compatibilityPlanning }
    var canStartDestinationSelection: Bool {
        activeOperationID == nil || activeOperation == .destinationInspection || activeOperation == .compatibilityPlanning
    }
    var canStartISOSelection: Bool { activeOperationID == nil || activeOperation == .isoInspection }
    var canRequestExtractionConfirmation: Bool {
        !isOperationActive && selectedISOMetadata != nil && selectedDestination != nil
            && isoStage == .complete && isoReport?.sha256Hex != nil
    }

    var extractionReadinessReasons: [String] {
        var reasons: [String] = []
        if selectedISOMetadata == nil || isoStage != .complete { reasons.append("Complete ISO inspection first.") }
        if isoReport?.sha256Hex == nil { reasons.append("A completed M1 SHA-256 digest is required.") }
        if selectedDestination == nil { reasons.append("Select a destination volume root.") }
        if isOperationActive { reasons.append("Another operation is still running or cleaning up.") }
        return reasons
    }

    private func beginOperation(_ operation: ExclusiveViewModelOperation) -> UUID? {
        guard activeOperationID == nil else { return nil }
        let id = UUID()
        activeOperationID = id
        activeOperation = operation
        return id
    }

    private func finishOperation(_ id: UUID) {
        guard activeOperationID == id else { return }
        switch activeOperation {
        case .some(.isoInspection):
            isoValidationTask = nil
            isoInspectionTask = nil
            isoValidationCancellationToken = nil
            isoCancellationToken = nil
        case .some(.destinationInspection):
            destinationInspectionTask = nil
            destinationCancellationToken = nil
            destinationMetadataIsLoading = false
        case .some(.compatibilityPlanning):
            compatibilityPlanningTask = nil
            compatibilityPlanningToken = nil
        case .some(.diagnosticProbe):
            diagnosticProbeTask = nil
            diagnosticProbeToken = nil
            isDiagnosticProbeRunning = false
        case .some(.extraction):
            extractionTask = nil
            extractionToken = nil
        case .some(.storageTest), .some(.deleteTestFile), .none:
            break
        }
        activeOperationID = nil
        activeOperation = nil
        if let url = pendingISOURL {
            pendingISOURL = nil
            startISOOperation(for: url, generation: isoSelectionGeneration)
            return
        }
        if let url = pendingDestinationURL {
            pendingDestinationURL = nil
            startDestinationInspection(for: url, generation: destinationInspectionGeneration)
            return
        }
        if compatibilityRecalculationPending {
            compatibilityRecalculationPending = false
            recalculateCompatibility()
        }
    }

    // MARK: - M0 Actions

    var canRunTest: Bool {
        selectedDestination != nil && !stage.isRunning && !isDiagnosticProbeRunning && !isOperationActive
    }

    var canDeleteGeneratedFile: Bool {
        guard let report,
              report.writtenFileURL != nil,
              selectedDestination != nil,
              !isDiagnosticProbeRunning,
              !stage.isRunning,
              !isOperationActive,
              deletedFilename != report.generatedFilename else {
            return false
        }
        return true
    }

    func openFolderPicker() {
        guard canStartDestinationSelection else { return }
        statusError = nil
        folderPickerRequestID = UUID()
        isShowingFolderPicker = true
    }

    func handlePickedFolder(_ url: URL, requestID: UUID? = nil) {
        if let requestID {
            guard requestID == folderPickerRequestID else { return }
        }
        folderPickerRequestID = nil
        isShowingFolderPicker = false
        guard activeOperation != .extraction, canStartDestinationSelection else { return }
        destinationGenerationDidChange()
        diagnosticProbeGeneration &+= 1
        diagnosticProbeReport = nil
        diagnosticProbeProgress = nil
        statusError = nil
        deletedFilename = nil
        report = nil
        stage = .idle
        selectedDestination = nil
        resetDestinationInspectionState()
        if activeOperation == .destinationInspection || activeOperation == .compatibilityPlanning {
            if activeOperation == .destinationInspection { destinationCancellationToken?.cancel() }
            else { cancelCompatibilityWorkerForReplacement() }
            pendingDestinationURL = url
            destinationMetadataIsLoading = true
            return
        }
        startDestinationInspection(for: url, generation: destinationInspectionGeneration)
    }

    func handlePickerCancelled(requestID: UUID? = nil) {
        if let requestID {
            guard requestID == folderPickerRequestID else { return }
            folderPickerRequestID = nil
        }
        isShowingFolderPicker = false
    }

    func runUSBAccessTest() {
        guard let operationID = beginOperation(.storageTest) else { return }
        guard let destination = selectedDestination else {
            statusError = FlashPortError.noDestinationSelected.localizedDescription
            stage = .failed
            finishOperation(operationID)
            return
        }
        guard !stage.isRunning, !isDiagnosticProbeRunning else { finishOperation(operationID); return }

        statusError = nil
        deletedFilename = nil
        report = nil
        stage = .checkingDestination

        let runner = self.runner
        let stageReporter = StorageTestStageReporter { [weak self] newStage in
            guard let self, self.activeOperationID == operationID else { return }
            self.stage = newStage
        }
        Task { [weak self] in
            let result = await Task.detached(priority: .userInitiated) {
                await runner.runTest(
                    in: destination.url,
                    destinationName: destination.displayName
                ) { newStage in
                    await stageReporter.report(newStage)
                }
            }.value

            guard let self else { return }
            guard self.activeOperationID == operationID else { return }
            self.report = result
            self.stage = result.passed ? .passed : .failed
            self.statusError = result.errorDescription
            self.finishOperation(operationID)
        }
    }

    func requestDiagnosticProbe() {
        guard selectedDestination != nil, destinationMetadata != nil,
              !isDiagnosticProbeRunning, !stage.isRunning, !isOperationActive else { return }
        isShowingProbeConfirmation = true
    }

    func cancelDiagnosticProbe() {
        diagnosticProbeToken?.cancel()
        diagnosticProbeProgress = "Cancellation requested; waiting for coordinated cleanup to finish."
    }

    func confirmDiagnosticProbe() {
        guard isShowingProbeConfirmation else { return }
        isShowingProbeConfirmation = false
        guard let destination = selectedDestination, let metadata = destinationMetadata,
              !isDiagnosticProbeRunning, !stage.isRunning,
              let operationID = beginOperation(.diagnosticProbe) else { return }
        isDiagnosticProbeRunning = true
        diagnosticProbeReport = nil
        diagnosticProbeProgress = "Starting diagnostic probe…"
        let token = InspectionCancellationToken()
        diagnosticProbeToken = token
        diagnosticProbeGeneration &+= 1
        let generation = diagnosticProbeGeneration
        let progressReporter = DiagnosticProbeProgressReporter { [weak self] text in
            guard let self, self.diagnosticProbeGeneration == generation,
                  self.diagnosticProbeToken === token, self.isDiagnosticProbeRunning,
                  !token.isCancelled else { return }
            self.diagnosticProbeProgress = text
        }
        diagnosticProbeTask = Task { [weak self] in
            let result = await Task.detached(priority: .userInitiated) { () -> ExtractionProbeReport in
                do {
                    let session = try ExtractionDestinationSession(destination: destination, cancellation: token)
                    defer { session.invalidate() }
                    return session.runDiagnosticProbe(metadata: metadata, cancellation: token) { text in
                        Task { @MainActor in progressReporter.report(text) }
                    }
                } catch {
                    let cancelled = (error as? ExtractionDestinationError) == .cancelled
                    return ExtractionProbeReport(outcome: cancelled ? .cancelled : .failed, progress: String(describing: error),
                                                 diagnostics: ["Probe could not start: \(String(describing: error))"],
                                                 failureKind: cancelled ? nil : ExtractionDestinationSession.failureKind(error))
                }
            }.value
            guard let self, self.diagnosticProbeGeneration == generation,
                  self.diagnosticProbeToken === token, self.activeOperationID == operationID else { return }
            self.diagnosticProbeTask = nil
            self.diagnosticProbeToken = nil
            self.isDiagnosticProbeRunning = false
            self.diagnosticProbeReport = result
            self.diagnosticProbeProgress = result.progress
            self.finishOperation(operationID)
        }
    }

    func requestDeleteGeneratedTestFile() {
        guard canDeleteGeneratedFile else { return }
        isShowingDeleteConfirmation = true
    }

    func confirmDeleteGeneratedTestFile() {
        isShowingDeleteConfirmation = false
        guard let operationID = beginOperation(.deleteTestFile) else { return }
        defer { finishOperation(operationID) }
        guard !isDiagnosticProbeRunning else { return }
        guard let destination = selectedDestination,
              let fileURL = report?.writtenFileURL else {
            statusError = FlashPortError.noTestFileToDelete.localizedDescription
            return
        }

        do {
            try runner.deleteTestFile(at: fileURL, inside: destination.url)
            deletedFilename = fileURL.lastPathComponent
            statusError = nil
        } catch {
            statusError = FlashPortError.mapSystemError(error, operation: "delete").localizedDescription
        }
    }

    // MARK: - M1 Actions

    var canSelectISO: Bool {
        !isOperationActive
    }

    var canRetryISOInspection: Bool {
        selectedISOMetadata != nil && !isoStage.isRunning && !isOperationActive
            && (isoStage == .cancelled || isoStage == .failed)
    }

    func openISOFilePicker() {
        guard canSelectISO else { return }
        isoPickerRequestID = UUID()
        isShowingISOFilePicker = true
    }

    func handleISOPickerCancelled(requestID: UUID? = nil) {
        if let requestID {
            guard requestID == isoPickerRequestID else { return }
            isoPickerRequestID = nil
        }
        isShowingISOFilePicker = false
    }

    func handlePickedISO(_ url: URL, requestID: UUID? = nil) {
        if let requestID {
            guard requestID == isoPickerRequestID else { return }
            isoPickerRequestID = nil
        }
        isShowingISOFilePicker = false
        guard activeOperationID == nil || activeOperation == .isoInspection else { return }
        invalidateExtractionConfirmation()
        sourceSelectionGeneration &+= 1
        isoSelectionGeneration &+= 1
        resetExtractionState()
        let generation = isoSelectionGeneration

        selectedISOMetadata = nil
        isoError = nil
        isoReport = nil
        compatibilitySourceAnalysis = nil
        compatibilityPlan = nil
        gentooCompatibilityPlan = nil
        isoStage = .validatingSelection
        if activeOperation == .isoInspection {
            isoValidationCancellationToken?.cancel()
            isoCancellationToken?.cancel()
            pendingISOURL = url
            return
        }
        startISOOperation(for: url, generation: generation)
    }

    func retryISOInspection() {
        guard let metadata = selectedISOMetadata, !isoStage.isRunning, activeOperationID == nil else { return }
        startISOInspection(for: metadata, generation: isoSelectionGeneration)
    }

    func retryDestinationMetadataInspection() {
        guard let destination = selectedDestination, !destinationMetadataIsLoading, activeOperationID == nil else { return }
        destinationGenerationDidChange()
        startDestinationInspection(for: destination.url, generation: destinationInspectionGeneration)
    }

    /// Stores an explicitly user-asserted label separately. It may inform conditional,
    /// read-only Gentoo proposals but never satisfies independent verification requirements.
    func confirmDestinationLabelInput() {
        guard (activeOperationID == nil || activeOperation == .compatibilityPlanning),
              let destinationMetadata else { return }
        let value = destinationLabelInput.trimmingCharacters(in: .whitespacesAndNewlines)
        destinationLabelInput = value
        self.destinationMetadata = destinationMetadata.confirmingBootVisibleLabel(value.isEmpty ? nil : value)
        recalculateCompatibility()
    }

    func cancelCompatibilityPlanning() {
        guard activeOperation == .compatibilityPlanning || compatibilityRecalculationPending else { return }
        compatibilityPlanningGeneration &+= 1
        compatibilityPlanningToken?.cancel()
        compatibilityRecalculationPending = false
        compatibilityPlanning = false
        compatibilityPlan = nil
        gentooCompatibilityPlan = nil
    }

    func retryCompatibilityPlanning() {
        guard activeOperationID == nil else { return }
        recalculateCompatibility()
    }

    func cancelISOInspection() {
        guard isoStage.isRunning else { return }
        isoValidationCancellationToken?.cancel()
        isoCancellationToken?.cancel()
        pendingISOURL = nil
        isoStage = .cancelled
        isoError = FlashPortError.inspectionCancelled.localizedDescription
        isoReport = nil
        compatibilitySourceAnalysis = nil
        compatibilityPlan = nil
        gentooCompatibilityPlan = nil
    }

    private func startISOOperation(for url: URL, generation: UInt64) {
        guard let operationID = beginOperation(.isoInspection) else { return }
        let token = InspectionCancellationToken()
        isoValidationCancellationToken = token
        isoCancellationToken = token
        let queue = isoValidationQueue
        let inspector = isoInspector
        isoValidationTask = Task { [weak self] in
            guard let self else { return }
            defer { self.finishOperation(operationID) }
            do {
                let metadata = try await queue.validate(at: url, cancellation: token)
                guard self.activeOperationID == operationID,
                      self.isoSelectionGeneration == generation, !token.isCancelled else { return }
                self.selectedISOMetadata = metadata
                self.isoValidationCancellationToken = nil
                self.isoStage = .waitingForProvider
                let result = await Task.detached(priority: .userInitiated) {
                    inspector.inspectISO(metadata: metadata, cancellation: token) { [weak self] updatedStage in
                        Task { @MainActor [weak self] in
                            guard let self, self.activeOperationID == operationID,
                                  self.isoSelectionGeneration == generation,
                                  self.isoCancellationToken === token,
                                  !token.isCancelled else { return }
                            self.isoStage = updatedStage
                        }
                    }
                }.value
                guard self.activeOperationID == operationID,
                      self.isoSelectionGeneration == generation else { return }
                self.isoValidationTask = nil
                self.isoInspectionTask = nil
                self.isoCancellationToken = nil
                if token.isCancelled {
                    self.isoStage = .cancelled
                    self.isoError = result.errorDescription ?? FlashPortError.inspectionCancelled.localizedDescription
                    self.isoReport = nil
                    return
                }
                self.isoReport = result
                self.compatibilitySourceAnalysis = result.compatibilitySourceAnalysis
                switch result.outcome {
                case .completed:
                    self.isoStage = .complete
                    self.isoError = nil
                    self.compatibilityRecalculationPending = true
                case .cancelled:
                    self.isoStage = .cancelled
                    self.isoError = result.errorDescription
                    self.compatibilityPlan = nil
                    self.gentooCompatibilityPlan = nil
                case .failed:
                    self.isoStage = .failed
                    self.isoError = result.errorDescription
                    self.compatibilityPlan = nil
                    self.gentooCompatibilityPlan = nil
                }
            } catch is CancellationError {
                if self.activeOperationID == operationID,
                   self.isoSelectionGeneration == generation, self.isoStage != .cancelled {
                    self.isoStage = .cancelled
                    self.isoError = FlashPortError.inspectionCancelled.localizedDescription
                }
                if self.activeOperationID == operationID, self.isoSelectionGeneration == generation {
                    self.isoValidationCancellationToken = nil
                    self.isoCancellationToken = nil
                    self.isoValidationTask = nil
                    self.isoInspectionTask = nil
                }
            } catch {
                guard self.activeOperationID == operationID,
                      self.isoSelectionGeneration == generation else { return }
                self.isoValidationTask = nil
                self.isoInspectionTask = nil
                self.isoValidationCancellationToken = nil
                self.isoCancellationToken = nil
                if !token.isCancelled {
                    self.selectedISOMetadata = nil
                    self.isoReport = nil
                    self.isoStage = .failed
                    self.isoError = FlashPortError.mapSystemError(error, operation: "inspection").localizedDescription
                }
            }
        }
    }

    private func startISOInspection(for metadata: ISOSelectedFileMetadata, generation: UInt64) {
        guard let operationID = beginOperation(.isoInspection) else { return }
        isoError = nil
        isoReport = nil
        compatibilitySourceAnalysis = nil
        compatibilityPlan = nil
        gentooCompatibilityPlan = nil
        isoStage = .waitingForProvider

        let token = InspectionCancellationToken()
        isoCancellationToken = token
        let inspector = self.isoInspector

        isoInspectionTask = Task { [weak self] in
            guard let self else { return }
            defer { self.finishOperation(operationID) }
            let result = await Task.detached(priority: .userInitiated) {
                inspector.inspectISO(
                    metadata: metadata,
                    cancellation: token
                ) { [weak self] updatedStage in
                    Task { @MainActor [weak self] in
                        guard let self, self.activeOperationID == operationID,
                              self.isoSelectionGeneration == generation,
                              self.isoCancellationToken === token,
                              !token.isCancelled else {
                            return
                        }
                        self.isoStage = updatedStage
                    }
                }
            }.value

            guard self.activeOperationID == operationID,
                  self.isoSelectionGeneration == generation,
                  self.isoCancellationToken === token else {
                return
            }
            self.isoCancellationToken = nil
            self.isoInspectionTask = nil
            if token.isCancelled {
                self.isoStage = .cancelled
                self.isoError = result.errorDescription ?? FlashPortError.inspectionCancelled.localizedDescription
                self.isoReport = nil
                self.compatibilitySourceAnalysis = nil
                self.compatibilityPlan = nil
                self.gentooCompatibilityPlan = nil
                return
            }
            self.isoReport = result
            self.compatibilitySourceAnalysis = result.compatibilitySourceAnalysis

            switch result.outcome {
            case .completed:
                self.isoStage = .complete
                self.isoError = nil
                self.compatibilityRecalculationPending = true
            case .cancelled:
                self.isoStage = .cancelled
                self.isoError = result.errorDescription
                self.compatibilityPlan = nil
                self.gentooCompatibilityPlan = nil
            case .failed:
                self.isoStage = .failed
                self.isoError = result.errorDescription
                self.compatibilityPlan = nil
                self.gentooCompatibilityPlan = nil
            }
        }
    }

    private func destinationGenerationDidChange() {
        destinationInspectionGeneration &+= 1
        destinationSelectionGeneration &+= 1
        destinationCancellationToken?.cancel()
        compatibilityRecalculationPending = false
        destinationMetadata = nil
        destinationMetadataError = nil
        destinationSelectionError = nil
        destinationLabelInput = ""
        compatibilityPlan = nil
        gentooCompatibilityPlan = nil
        invalidateExtractionConfirmation()
        resetExtractionState()
    }

    private func resetDestinationInspectionState() {
        destinationMetadataIsLoading = false
        destinationMetadataError = nil
        destinationSelectionError = nil
        destinationLabelInput = ""
    }

    private func startDestinationInspection(for url: URL, generation: UInt64) {
        guard let operationID = beginOperation(.destinationInspection) else { return }
        let token = InspectionCancellationToken()
        destinationCancellationToken = token
        destinationMetadataIsLoading = true
        let inspector = destinationInspector
        let runner = self.runner
        destinationInspectionTask = Task { [weak self] in
            guard let self else { return }
            defer { self.finishOperation(operationID) }
            let result: DestinationInspectionTaskResult = await Task.detached(priority: .utility) {
                let destination: SelectedDestination
                do {
                    destination = try runner.validateDestination(url)
                } catch {
                    return .validationFailure(error.localizedDescription)
                }
                do {
                    return .success(destination, try inspector.inspect(destination, cancellation: token))
                } catch {
                    return .metadataFailure(destination, error.localizedDescription)
                }
            }.value
            guard self.activeOperationID == operationID,
                  self.destinationInspectionGeneration == generation,
                  self.destinationCancellationToken === token else { return }
            self.destinationInspectionTask = nil
            self.destinationCancellationToken = nil
            self.destinationMetadataIsLoading = false
            switch result {
            case .success(let destination, let metadata):
                self.selectedDestination = destination
                self.destinationMetadata = metadata
                self.destinationMetadataError = nil
                self.destinationSelectionError = nil
                self.compatibilityRecalculationPending = true
            case .metadataFailure(let destination, let message):
                self.selectedDestination = destination
                self.destinationMetadata = nil
                self.destinationMetadataError = message
                self.destinationSelectionError = nil
            case .validationFailure(let message):
                self.selectedDestination = nil
                self.destinationMetadata = nil
                self.destinationMetadataError = nil
                self.destinationSelectionError = message
            }
        }
    }

    private func recalculateCompatibility() {
        compatibilityPlanningGeneration &+= 1
        compatibilityPlanningToken?.cancel()
        guard let source = compatibilitySourceAnalysis, let destinationMetadata else {
            compatibilityPlanning = false
            compatibilityPlan = nil
            gentooCompatibilityPlan = nil
            compatibilityRecalculationPending = false
            return
        }
        compatibilityRecalculationPending = true
        compatibilityPlanning = true
        compatibilityPlan = nil
        gentooCompatibilityPlan = nil
        guard activeOperationID == nil else { return }
        startCompatibilityPlanning(source: source, destination: destinationMetadata,
                                   generation: compatibilityPlanningGeneration)
    }

    private func startCompatibilityPlanning(source: ISOCompatibilitySourceAnalysis,
                                            destination: DestinationVolumeMetadata,
                                            generation: UInt64) {
        guard let operationID = beginOperation(.compatibilityPlanning) else { return }
        let token = InspectionCancellationToken()
        compatibilityPlanningToken = token
        let planner = compatibilityPlanner
        compatibilityPlanning = true
        compatibilityPlan = nil
        gentooCompatibilityPlan = nil
        compatibilityRecalculationPending = false
        compatibilityPlanningTask = Task { [weak self] in
            guard let self else { return }
            defer { self.finishOperation(operationID) }
            let result = await Task.detached(priority: .userInitiated) {
                planner.calculate(source: source, destination: destination, cancellation: token)
            }.value
            guard self.activeOperationID == operationID, self.compatibilityPlanningGeneration == generation,
                  self.compatibilityPlanningToken === token, !Task.isCancelled else { return }
            self.compatibilityPlanningTask = nil
            self.compatibilityPlanningToken = nil
            self.compatibilityPlanning = false
            self.compatibilityPlan = result.generic
            self.gentooCompatibilityPlan = result.gentoo
        }
    }

    private func cancelCompatibilityWorkerForReplacement() {
        compatibilityPlanningGeneration &+= 1
        compatibilityPlanningToken?.cancel()
        compatibilityRecalculationPending = false
        compatibilityPlanning = false
        compatibilityPlan = nil
        gentooCompatibilityPlan = nil
    }

    // MARK: - M3 Extraction

    func requestExtractionConfirmation() {
        guard canRequestExtractionConfirmation,
              let source = selectedISOMetadata?.url,
              let destination = selectedDestination?.url else { return }
        confirmedExtractionSelection = (source, destination,
            sourceSelectionGeneration, destinationSelectionGeneration)
        isShowingExtractionConfirmation = true
    }

    func cancelExtractionConfirmation() {
        isShowingExtractionConfirmation = false
        confirmedExtractionSelection = nil
    }

    func confirmExtraction() {
        isShowingExtractionConfirmation = false
        guard let confirmed = confirmedExtractionSelection,
              confirmed.sourceGeneration == sourceSelectionGeneration,
              confirmed.destinationGeneration == destinationSelectionGeneration,
              confirmed.source == selectedISOMetadata?.url,
              confirmed.destination == selectedDestination?.url,
              let source = selectedISOMetadata, let destination = selectedDestination,
              let sourceDigest = isoReport?.sha256Hex, canRequestExtractionConfirmation,
              let operationID = beginOperation(.extraction) else {
            confirmedExtractionSelection = nil
            return
        }
        confirmedExtractionSelection = nil
        extractionCancellationRequested = false
        extractionProgress = nil
        extractionReport = nil
        extractionStage = .preparing
        let token = InspectionCancellationToken()
        extractionToken = token
        extractionGeneration &+= 1
        let generation = extractionGeneration
        let service = extractionService
        let relay = ExtractionProgressRelay { [weak self] snapshot in
            guard let self, self.activeOperationID == operationID,
                  self.extractionGeneration == generation else { return }
            self.consumeExtractionProgress(snapshot)
        }
        extractionTask = Task { [weak self] in
            guard let self else { return }
            let result = await Task.detached(priority: .userInitiated) {
                service.extract(source: source, destination: destination,
                    expectedInspectionSHA256: sourceDigest, cancellation: token,
                    onProgress: { relay.report($0) })
            }.value
            guard self.activeOperationID == operationID,
                  self.extractionGeneration == generation else { return }
            self.extractionTask = nil
            self.extractionToken = nil
            self.extractionReport = result
            self.extractionCancellationRequested = result.result?.cancellationRequested ?? token.isCancelled
            switch result.outcome {
            case .succeeded: self.extractionStage = .completed
            case .cancelled: self.extractionStage = .cancelled
            case .failed, .incompleteCleanup: self.extractionStage = .failed
            }
            self.finishOperation(operationID)
        }
    }

    func cancelExtraction() {
        guard activeOperation == .extraction, let token = extractionToken else { return }
        extractionCancellationRequested = true
        extractionStage = .cancelling
        token.cancel()
        extractionService.cancelActiveOperation()
    }

    private var extractionGeneration: UInt64 = 0

    private func consumeExtractionProgress(_ snapshot: ExtractionProgressSnapshot) {
        guard activeOperation == .extraction, !snapshot.stage.isTerminal else { return }
        if extractionCancellationRequested,
           snapshot.stage != .cancelling && snapshot.stage != .cleaningUp { return }
        if isStageRegression(from: extractionStage, to: snapshot.stage) { return }
        extractionProgress = snapshot
        extractionStage = snapshot.stage
    }

    private func isStageRegression(from current: ExtractionOperationStage,
                                   to next: ExtractionOperationStage) -> Bool {
        let rank: [ExtractionOperationStage: Int] = [
            .idle: 0, .preparing: 1, .preflight: 2, .extracting: 3, .verifying: 4,
            .finalizing: 5, .cancelling: 6, .cleaningUp: 7, .completed: 8,
            .cancelled: 8, .failed: 8
        ]
        return (rank[next] ?? 0) < (rank[current] ?? 0)
    }

    private func invalidateExtractionConfirmation() {
        confirmedExtractionSelection = nil
        isShowingExtractionConfirmation = false
    }

    private func resetExtractionState() {
        extractionGeneration &+= 1
        extractionToken?.cancel()
        extractionToken = nil
        extractionTask = nil
        extractionCancellationRequested = false
        extractionProgress = nil
        extractionReport = nil
        extractionStage = .idle
    }
}
