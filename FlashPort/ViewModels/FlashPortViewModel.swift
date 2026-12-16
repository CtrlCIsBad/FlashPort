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

    // MARK: - M1 ISO Selection & Inspection State
    @Published var isShowingISOFilePicker = false
    @Published private(set) var selectedISOMetadata: ISOSelectedFileMetadata?
    @Published private(set) var isoStage: ISOInspectionStage = .idle
    @Published private(set) var isoReport: ISOInspectionReport?
    @Published private(set) var isoError: String?

    private let runner: StorageRoundTripRunner
    private let isoInspector: ISOInspecting
    private let isoValidationQueue: ISOSelectionValidationQueue
    private var isoSelectionGeneration: UInt64 = 0
    private var isoValidationTask: Task<Void, Never>?
    private var isoValidationCancellationToken: InspectionCancellationToken?
    private var isoCancellationToken: InspectionCancellationToken?
    private var isoInspectionTask: Task<Void, Never>?

    init(
        runner: StorageRoundTripRunner = StorageRoundTripRunner(
            securityAccess: SystemSecurityScopedAccess(),
            fileAccessor: SystemCoordinatedFileAccessor()
        ),
        isoInspector: ISOInspecting = SystemISOInspectionService()
    ) {
        self.runner = runner
        self.isoInspector = isoInspector
        self.isoValidationQueue = ISOSelectionValidationQueue(inspector: isoInspector)
    }

    // MARK: - M0 Actions

    var canRunTest: Bool {
        selectedDestination != nil && !stage.isRunning
    }

    var canDeleteGeneratedFile: Bool {
        guard let report,
              report.writtenFileURL != nil,
              selectedDestination != nil,
              !stage.isRunning,
              deletedFilename != report.generatedFilename else {
            return false
        }
        return true
    }

    func openFolderPicker() {
        statusError = nil
        isShowingFolderPicker = true
    }

    func handlePickedFolder(_ url: URL) {
        isShowingFolderPicker = false
        statusError = nil
        deletedFilename = nil

        do {
            let validated = try runner.validateDestination(url)
            selectedDestination = validated
            stage = .idle
            report = nil
        } catch {
            selectedDestination = nil
            report = nil
            stage = .failed
            statusError = FlashPortError.mapSystemError(error, operation: "folder selection").localizedDescription
        }
    }

    func handlePickerCancelled() {
        isShowingFolderPicker = false
    }

    func runUSBAccessTest() {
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

    func requestDeleteGeneratedTestFile() {
        guard canDeleteGeneratedFile else { return }
        isShowingDeleteConfirmation = true
    }

    func confirmDeleteGeneratedTestFile() {
        isShowingDeleteConfirmation = false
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

    func cancelISOInspection() {
        guard isoStage.isRunning else { return }
        resetActiveISOOperations()
        isoStage = .cancelled
        isoError = FlashPortError.inspectionCancelled.localizedDescription
        isoReport = nil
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
    }

    private func startISOInspection(for metadata: ISOSelectedFileMetadata, generation: UInt64) {
        isoError = nil
        isoReport = nil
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

            switch result.outcome {
            case .completed:
                self.isoStage = .complete
                self.isoError = nil
            case .cancelled:
                self.isoStage = .cancelled
                self.isoError = result.errorDescription
            case .failed:
                self.isoStage = .failed
                self.isoError = result.errorDescription
            }
        }
    }
}
