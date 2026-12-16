import SwiftUI

struct ContentView: View {
    @StateObject private var viewModel = FlashPortViewModel()

    var body: some View {
        NavigationStack {
            List {
                brandingSection
                destinationSection
                executionSection
                if let report = viewModel.report {
                    resultSummarySection(report: report)
                    technicalDetailsSection(report: report)
                    cleanupSection(report: report)
                } else if let statusError = viewModel.statusError {
                    errorSection(message: statusError)
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("FlashPort")
            .sheet(isPresented: $viewModel.isShowingFolderPicker) {
                FolderPicker(
                    onSelect: { url in
                        viewModel.handlePickedFolder(url)
                    },
                    onCancel: {
                        viewModel.handlePickerCancelled()
                    }
                )
            }
            .alert("Delete Generated Test File?", isPresented: $viewModel.isShowingDeleteConfirmation) {
                Button("Delete", role: .destructive) {
                    viewModel.confirmDeleteGeneratedTestFile()
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                if let filename = viewModel.report?.generatedFilename {
                    Text("This will permanently remove only \"\(filename)\" from the selected destination folder. No other files will be touched.")
                }
            }
        }
    }

    private var brandingSection: some View {
        Section {
            HStack(spacing: 12) {
                Image(systemName: "externaldrive.badge.checkmark")
                    .font(.system(size: 28, weight: .semibold))
                    .foregroundStyle(.tint)
                    .frame(width: 40, height: 40)

                VStack(alignment: .leading, spacing: 4) {
                    Text("FlashPort — Milestone M0")
                        .font(.headline)
                    Text("Native iOS USB Storage Proof of Feasibility")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 4)

            Text("Verifies that iOS can obtain user-authorized access to an external USB folder, write a deterministic 1 MiB test file without overwriting existing files, read it back, and confirm byte count and SHA-256 integrity.")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
    }

    private var destinationSection: some View {
        Section("1. External USB Destination") {
            Button {
                viewModel.openFolderPicker()
            } label: {
                Label("Select USB Drive Folder", systemImage: "folder.badge.plus")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .disabled(viewModel.stage.isRunning)

            if let destination = viewModel.selectedDestination {
                LabeledContent("Selected Destination", value: destination.displayName)
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                    Text("Folder confirmed accessible via security-scoped URL.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } else {
                HStack(spacing: 8) {
                    Image(systemName: "info.circle")
                        .foregroundStyle(.secondary)
                    Text("Connect a USB drive, then tap above to select a destination folder in Files.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private var executionSection: some View {
        Section("2. USB Access & Integrity Test") {
            Button {
                viewModel.runUSBAccessTest()
            } label: {
                Label("Run USB Access Test", systemImage: "play.circle.fill")
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .disabled(!viewModel.canRunTest)

            HStack(spacing: 10) {
                if viewModel.stage.isRunning {
                    ProgressView()
                        .controlSize(.small)
                }
                Text(viewModel.stage.statusText)
                    .font(.footnote)
                    .foregroundStyle(viewModel.stage == .failed ? .red : .secondary)
            }
        }
    }

    private func resultSummarySection(report: StorageTestReport) -> some View {
        Section("3. Test Result") {
            HStack {
                Label(
                    report.passed ? "PASS" : "FAIL",
                    systemImage: report.passed ? "checkmark.seal.fill" : "xmark.octagon.fill"
                )
                .font(.title3.weight(.bold))
                .foregroundStyle(report.passed ? .green : .red)

                Spacer()

                Text(report.passed ? "Integrity Verified" : "Verification Failed")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .padding(.vertical, 2)

            if let errorMessage = viewModel.statusError ?? report.errorDescription {
                Text(errorMessage)
                    .font(.footnote)
                    .foregroundStyle(.red)
                    .textSelection(.enabled)
            }
        }
    }

    private func technicalDetailsSection(report: StorageTestReport) -> some View {
        Section("Technical Details") {
            detailRow("Destination Name", value: report.destinationName)
            detailRow("Generated Filename", value: report.generatedFilename)
            detailRow("Original File Size", value: formatByteCount(report.originalByteCount))
            detailRow(
                "Retrieved File Size",
                value: report.retrievedByteCount.map(formatByteCount) ?? "Unavailable"
            )
            detailRow("Byte Count Match", value: report.byteCountsMatch ? "Match" : "Mismatch")
            detailRow("Original SHA-256", value: report.originalSHA256, monospaced: true)
            detailRow(
                "Retrieved SHA-256",
                value: report.retrievedSHA256 ?? "Unavailable",
                monospaced: true
            )
            detailRow("Hash Comparison", value: report.hashesMatch ? "Match" : "Mismatch")
        }
    }

    private func cleanupSection(report: StorageTestReport) -> some View {
        Section("Cleanup (Explicit User Action)") {
            Button(role: .destructive) {
                viewModel.requestDeleteGeneratedTestFile()
            } label: {
                Label("Delete Generated Test File", systemImage: "trash")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .disabled(!viewModel.canDeleteGeneratedFile)

            if let deletedFilename = viewModel.deletedFilename,
               deletedFilename == report.generatedFilename {
                Text("Deleted \"\(deletedFilename)\".")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else {
                Text("Only removes \"\(report.generatedFilename)\". Existing drive files are never modified.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func errorSection(message: String) -> some View {
        Section("Error") {
            Text(message)
                .font(.footnote)
                .foregroundStyle(.red)
                .textSelection(.enabled)
        }
    }

    private func detailRow(_ title: String, value: String, monospaced: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(monospaced ? .caption.monospaced() : .subheadline)
                .textSelection(.enabled)
        }
        .padding(.vertical, 2)
    }

    private func formatByteCount(_ count: Int) -> String {
        let formattedBytes = ByteCountFormatter.string(fromByteCount: Int64(count), countStyle: .binary)
        return "\(count) bytes (\(formattedBytes))"
    }
}
