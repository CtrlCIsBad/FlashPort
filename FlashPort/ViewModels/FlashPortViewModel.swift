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
    case success(DestinationVolumeMetadata)
    case failure(String)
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

    // Destination metadata is intentionally separate from M0's folder-access proof.
    @Published private(set) var destinationMetadata: DestinationVolumeMetadata?
    @Published private(set) var destinationMetadataIsLoading = false
    @Published private(set) var destinationMetadataError: String?
    @Published var destinationLabelInput = ""

    private let runner: StorageRoundTripRunner
    private let isoInspector: ISOInspecting
    private let isoValidationQueue: ISOSelectionValidationQueue
    private let destinationInspector: DestinationVolumeInspecting
    private let compatibilityPlanner: CompatibilityPlanning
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

    init(
        runner: StorageRoundTripRunner = StorageRoundTripRunner(
            securityAccess: SystemSecurityScopedAccess(),
            fileAccessor: SystemCoordinatedFileAccessor()
        ),
        isoInspector: ISOInspecting = SystemISOInspectionService(),
        destinationInspector: DestinationVolumeInspecting = DestinationVolumeInspectionService(),
        compatibilityPlanner: CompatibilityPlanning = SystemCompatibilityPlanner()
    ) {
        self.runner = runner
        self.isoInspector = isoInspector
        self.isoValidationQueue = ISOSelectionValidationQueue(inspector: isoInspector)
        self.destinationInspector = destinationInspector
        self.compatibilityPlanner = compatibilityPlanner
    }

    // MARK: - M0 Actions

    var canRunTest: Bool {
        selectedDestination != nil && !stage.isRunning && !isDiagnosticProbeRunning
    }

    var canDeleteGeneratedFile: Bool {
        guard let report,
              report.writtenFileURL != nil,
              selectedDestination != nil,
              !isDiagnosticProbeRunning,
              !stage.isRunning,
              deletedFilename != report.generatedFilename else {
            return false
        }
        return true
    }

    func openFolderPicker() {
        guard !isDiagnosticProbeRunning else { return }
        statusError = nil
        isShowingFolderPicker = true
    }

    func handlePickedFolder(_ url: URL) {
        guard !isDiagnosticProbeRunning else { return }
        diagnosticProbeGeneration &+= 1
        diagnosticProbeReport = nil
        diagnosticProbeProgress = nil
        isShowingFolderPicker = false
        statusError = nil
        deletedFilename = nil

        do {
            let validated = try runner.validateDestination(url)
            selectedDestination = validated
            stage = .idle
            report = nil
            resetDestinationInspection()
            inspectDestinationMetadata(for: validated)
        } catch {
            selectedDestination = nil
            report = nil
            resetDestinationInspection()
            stage = .failed
            statusError = FlashPortError.mapSystemError(error, operation: "folder selection").localizedDescription
        }
    }

    func handlePickerCancelled() {
        isShowingFolderPicker = false
    }

    func runUSBAccessTest() {
        guard !isDiagnosticProbeRunning else { return }
        guard let destination = selectedDestination else {
            statusError = FlashPortError.noDestinationSelected.localizedDescription
            stage = .failed
            return
        }
        guard !stage.isRunning else { return }

        statusError = nil
        deletedFilename = nil
        report = nil
        stage = .checkingDestination

        let runner = self.runner
        let stageReporter = StorageTestStageReporter { [weak self] newStage in
            self?.stage = newStage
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
            self.report = result
            self.stage = result.passed ? .passed : .failed
            self.statusError = result.errorDescription
        }
    }

    func requestDiagnosticProbe() {
        guard selectedDestination != nil, destinationMetadata != nil,
              !isDiagnosticProbeRunning, !stage.isRunning else { return }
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
              !isDiagnosticProbeRunning, !stage.isRunning else { return }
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
                  self.diagnosticProbeToken === token else { return }
            self.diagnosticProbeTask = nil
            self.diagnosticProbeToken = nil
            self.isDiagnosticProbeRunning = false
            self.diagnosticProbeReport = result
            self.diagnosticProbeProgress = result.progress
        }
    }

    func requestDeleteGeneratedTestFile() {
        guard canDeleteGeneratedFile else { return }
        isShowingDeleteConfirmation = true
    }

    func confirmDeleteGeneratedTestFile() {
        isShowingDeleteConfirmation = false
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
        !isoStage.isRunning
    }

    var canRetryISOInspection: Bool {
        selectedISOMetadata != nil && !isoStage.isRunning && (isoStage == .cancelled || isoStage == .failed)
    }

    func openISOFilePicker() {
        guard canSelectISO else { return }
        isShowingISOFilePicker = true
    }

    func handleISOPickerCancelled() {
        isShowingISOFilePicker = false
    }

    func handlePickedISO(_ url: URL) {
        isShowingISOFilePicker = false
        resetActiveISOOperations()
        let generation = isoSelectionGeneration

        selectedISOMetadata = nil
        isoError = nil
        isoReport = nil
        compatibilitySourceAnalysis = nil
        compatibilityPlan = nil
        gentooCompatibilityPlan = nil
        isoStage = .validatingSelection

        let validationToken = InspectionCancellationToken()
        isoValidationCancellationToken = validationToken
        let validationQueue = self.isoValidationQueue
        isoValidationTask = Task { [weak self] in
            do {
                let metadata = try await validationQueue.validate(at: url, cancellation: validationToken)

                guard let self,
                      self.isoSelectionGeneration == generation,
                      self.isoValidationCancellationToken === validationToken,
                      !Task.isCancelled else { return }
                self.isoValidationCancellationToken = nil
                self.isoValidationTask = nil
                self.selectedISOMetadata = metadata
                self.startISOInspection(for: metadata, generation: generation)
            } catch is CancellationError {
                // Superseded or cancelled; leave newer state intact.
            } catch {
                guard let self,
                      self.isoSelectionGeneration == generation,
                      self.isoValidationCancellationToken === validationToken,
                      !Task.isCancelled else { return }
                self.isoValidationCancellationToken = nil
                self.isoValidationTask = nil
                self.selectedISOMetadata = nil
                self.isoReport = nil
                self.isoStage = .failed
                self.isoError = FlashPortError.mapSystemError(error, operation: "inspection").localizedDescription
            }
        }
    }

    func retryISOInspection() {
        guard let metadata = selectedISOMetadata, !isoStage.isRunning else { return }
        resetActiveISOOperations()
        startISOInspection(for: metadata, generation: isoSelectionGeneration)
    }

    func retryDestinationMetadataInspection() {
        guard let destination = selectedDestination, !destinationMetadataIsLoading else { return }
        resetDestinationInspection()
        inspectDestinationMetadata(for: destination)
    }

    /// Stores an explicitly user-asserted label separately. It may inform conditional,
    /// read-only Gentoo proposals but never satisfies independent verification requirements.
    func confirmDestinationLabelInput() {
        guard let destinationMetadata else { return }
        let value = destinationLabelInput.trimmingCharacters(in: .whitespacesAndNewlines)
        destinationLabelInput = value
        self.destinationMetadata = destinationMetadata.confirmingBootVisibleLabel(value.isEmpty ? nil : value)
        recalculateCompatibility()
    }

    func cancelCompatibilityPlanning() {
        compatibilityPlanningGeneration &+= 1
        compatibilityPlanningToken?.cancel()
        compatibilityPlanningToken = nil
        compatibilityPlanningTask?.cancel()
        compatibilityPlanningTask = nil
        compatibilityPlanning = false
        compatibilityPlan = nil
        gentooCompatibilityPlan = nil
    }

    func retryCompatibilityPlanning() {
        recalculateCompatibility()
    }

    func cancelISOInspection() {
        guard isoStage.isRunning else { return }
        resetActiveISOOperations()
        isoStage = .cancelled
        isoError = FlashPortError.inspectionCancelled.localizedDescription
        isoReport = nil
        compatibilitySourceAnalysis = nil
        compatibilityPlan = nil
        gentooCompatibilityPlan = nil
    }

    private func resetActiveISOOperations() {
        isoSelectionGeneration &+= 1
        isoValidationCancellationToken?.cancel()
        isoValidationCancellationToken = nil
        isoValidationTask?.cancel()
        isoValidationTask = nil
        isoCancellationToken?.cancel()
        isoCancellationToken = nil
        isoInspectionTask?.cancel()
        isoInspectionTask = nil
        cancelCompatibilityPlanning()
    }

    private func startISOInspection(for metadata: ISOSelectedFileMetadata, generation: UInt64) {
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
            let result = await Task.detached(priority: .userInitiated) {
                inspector.inspectISO(
                    metadata: metadata,
                    cancellation: token
                ) { [weak self] updatedStage in
                    Task { @MainActor [weak self] in
                        guard let self,
                              self.isoSelectionGeneration == generation,
                              self.isoCancellationToken === token else {
                            return
                        }
                        self.isoStage = updatedStage
                    }
                }
            }.value

            guard let self,
                  self.isoSelectionGeneration == generation,
                  self.isoCancellationToken === token else {
                return
            }
            self.isoCancellationToken = nil
            self.isoInspectionTask = nil
            self.isoReport = result
            self.compatibilitySourceAnalysis = result.compatibilitySourceAnalysis

            switch result.outcome {
            case .completed:
                self.isoStage = .complete
                self.isoError = nil
                self.recalculateCompatibility()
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

    private func resetDestinationInspection() {
        destinationInspectionGeneration &+= 1
        destinationCancellationToken?.cancel()
        destinationCancellationToken = nil
        destinationInspectionTask?.cancel()
        destinationInspectionTask = nil
        destinationMetadata = nil
        destinationMetadataIsLoading = false
        destinationMetadataError = nil
        destinationLabelInput = ""
        recalculateCompatibility()
    }

    private func inspectDestinationMetadata(for destination: SelectedDestination) {
        let generation = destinationInspectionGeneration
        let token = InspectionCancellationToken()
        destinationCancellationToken = token
        destinationMetadataIsLoading = true
        let inspector = destinationInspector
        destinationInspectionTask = Task { [weak self] in
            let result: DestinationInspectionTaskResult = await Task.detached(priority: .utility) {
                do {
                    return .success(try inspector.inspect(destination, cancellation: token))
                } catch {
                    return .failure(error.localizedDescription)
                }
            }.value
            guard let self, self.destinationInspectionGeneration == generation,
                  self.destinationCancellationToken === token, !Task.isCancelled else { return }
            self.destinationInspectionTask = nil
            self.destinationCancellationToken = nil
            self.destinationMetadataIsLoading = false
            switch result {
            case .success(let metadata):
                self.destinationMetadata = metadata
                self.destinationMetadataError = nil
                self.recalculateCompatibility()
            case .failure(let message):
                self.destinationMetadata = nil
                self.destinationMetadataError = message
                self.recalculateCompatibility()
            }
        }
    }

    private func recalculateCompatibility() {
        compatibilityPlanningGeneration &+= 1
        compatibilityPlanningToken?.cancel()
        compatibilityPlanningTask?.cancel()
        compatibilityPlanningToken = nil
        compatibilityPlanningTask = nil
        guard let source = compatibilitySourceAnalysis, let destinationMetadata else {
            compatibilityPlanning = false
            compatibilityPlan = nil
            gentooCompatibilityPlan = nil
            return
        }
        let generation = compatibilityPlanningGeneration
        let token = InspectionCancellationToken()
        compatibilityPlanningToken = token
        let planner = compatibilityPlanner
        compatibilityPlanning = true
        compatibilityPlan = nil
        gentooCompatibilityPlan = nil
        compatibilityPlanningTask = Task { [weak self] in
            let destination = destinationMetadata
            let result = await Task.detached(priority: .userInitiated) {
                planner.calculate(source: source, destination: destination, cancellation: token)
            }.value
            guard let self, self.compatibilityPlanningGeneration == generation,
                  self.compatibilityPlanningToken === token, !Task.isCancelled else { return }
            self.compatibilityPlanningTask = nil
            self.compatibilityPlanningToken = nil
            self.compatibilityPlanning = false
            self.compatibilityPlan = result.generic
            self.gentooCompatibilityPlan = result.gentoo
        }
    }
}
