import Foundation
import SwiftUI

/// Coordinates FlashPort M0 folder selection, USB write/readback verification,
/// and explicit test-file cleanup for the SwiftUI presentation layer.
@MainActor
final class FlashPortViewModel: ObservableObject {
    @Published var isShowingFolderPicker = false
    @Published private(set) var selectedDestination: SelectedDestination?
    @Published private(set) var stage: StorageTestStage = .idle
    @Published private(set) var report: StorageTestReport?
    @Published private(set) var statusError: String?
    @Published private(set) var deletedFilename: String?
    @Published var isShowingDeleteConfirmation = false

    private let runner: StorageRoundTripRunner

    init(
        runner: StorageRoundTripRunner = StorageRoundTripRunner(
            securityAccess: SystemSecurityScopedAccess(),
            fileAccessor: SystemCoordinatedFileAccessor()
        )
    ) {
        self.runner = runner
    }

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
        Task { [weak self] in
            let result = await Task.detached(priority: .userInitiated) {
                await runner.runTest(
                    in: destination.url,
                    destinationName: destination.displayName
                ) { [weak self] newStage in
                    await MainActor.run {
                        self?.stage = newStage
                    }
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
}
