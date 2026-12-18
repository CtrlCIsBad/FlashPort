import SwiftUI
import UIKit

struct ContentView: View {
    @StateObject private var viewModel = FlashPortViewModel()
    @State private var diagnosticEntryCount = 0
    @State private var diagnosticCopyMessage: String?

    var body: some View {
        NavigationStack {
            List {
                brandingSection
                isoSelectionSection
                if let isoReport = viewModel.isoReport {
                    isoResultSection(report: isoReport)
                } else if let isoError = viewModel.isoError {
                    isoErrorSection(message: isoError)
                }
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
            .task {
                let diagnosticLog = ISOInspectionDiagnosticLog.shared
                while !Task.isCancelled {
                    diagnosticEntryCount = diagnosticLog.count
                    do {
                        try await Task.sleep(nanoseconds: 500_000_000)
                    } catch {
                        return
                    }
                }
            }
        }
    }

    // MARK: - Header

    private var brandingSection: some View {
        Section {
            HStack(spacing: 12) {
                Image(systemName: "externaldrive.badge.checkmark")
                    .font(.system(size: 28, weight: .semibold))
                    .foregroundStyle(.tint)
                    .frame(width: 40, height: 40)

                VStack(alignment: .leading, spacing: 4) {
                    Text("FlashPort — M0 & M1")
                        .font(.headline)
                    Text("USB Access & Read-Only ISO Inspection")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 4)

            Text("Inspect an ISO image read-only from Files (metadata, streamed SHA-256, and basic header structures) or run the M0 external USB write/readback verification.")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
    }

    // MARK: - M1: ISO Selection & Read-Only Inspection

    private var isoSelectionSection: some View {
        Section("M1: ISO Selection & Read-Only Inspection") {
            Button {
                viewModel.openISOFilePicker()
            } label: {
                Label("Select ISO Image", systemImage: "opticaldisc")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .disabled(!viewModel.canSelectISO)
            .sheet(isPresented: $viewModel.isShowingISOFilePicker) {
                ISOFilePicker(
                    onSelect: { url in
                        viewModel.handlePickedISO(url)
                    },
                    onCancel: {
                        viewModel.handleISOPickerCancelled()
                    }
                )
            }

            if let metadata = viewModel.selectedISOMetadata {
                detailRow("Selected ISO", value: metadata.filename)

                if let exactBytes = metadata.exactByteCount {
                    detailRow("File Size", value: formatByteCount(exactBytes))
                } else {
                    detailRow("File Size", value: "Pending file provider")
                }

                if let provider = metadata.providerLabel {
                    detailRow("Source Location", value: provider)
                }
            } else {
                Text("Opens a .iso file in place without duplicating it. Files are never modified.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }

            isoProgressView

            if viewModel.isoStage.isRunning {
                Button(role: .destructive) {
                    viewModel.cancelISOInspection()
                } label: {
                    Label("Cancel Inspection", systemImage: "xmark.circle")
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else if viewModel.canRetryISOInspection {
                Button {
                    viewModel.retryISOInspection()
                } label: {
                    Label("Retry Inspection", systemImage: "arrow.clockwise")
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }

            Button {
                let diagnosticLog = ISOInspectionDiagnosticLog.shared
                let snapshot = diagnosticLog.snapshot()
                diagnosticEntryCount = snapshot.count
                if snapshot.contents.isEmpty {
                    diagnosticCopyMessage = "No ISO diagnostics recorded yet."
                } else {
                    UIPasteboard.general.string = snapshot.contents
                    diagnosticCopyMessage = "Diagnostics copied."
                }
            } label: {
                Label("Copy Diagnostics", systemImage: "doc.on.doc")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            Text("Diagnostic entries: \(diagnosticEntryCount)")
                .font(.caption2)
                .foregroundStyle(.secondary)

            if let diagnosticCopyMessage {
                Text(diagnosticCopyMessage)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            Text("Copied diagnostics use redacted file paths and names.")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var isoProgressView: some View {
        switch viewModel.isoStage {
        case .idle:
            EmptyView()
        case .validatingSelection, .waitingForProvider:
            HStack(spacing: 10) {
                ProgressView()
                    .controlSize(.small)
                Text(viewModel.isoStage.statusText)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        case .inspecting(let bytesRead, let totalBytes):
            VStack(alignment: .leading, spacing: 6) {
                if let totalBytes, totalBytes > 0 {
                    ProgressView(value: Double(bytesRead), total: Double(totalBytes))
                    Text("\(viewModel.isoStage.statusText) — \(formatByteCount(bytesRead)) of \(formatByteCount(totalBytes))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ProgressView()
                        .controlSize(.small)
                    Text("\(viewModel.isoStage.statusText) — \(formatByteCount(bytesRead)) read")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 2)
        case .complete:
            HStack(spacing: 8) {
                Image(systemName: "checkmark.circle.fill")
                    .foregroundStyle(.green)
                Text(viewModel.isoStage.statusText)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        case .cancelled:
            HStack(spacing: 8) {
                Image(systemName: "slash.circle.fill")
                    .foregroundStyle(.orange)
                Text(viewModel.isoStage.statusText)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        case .failed:
            HStack(spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                Text(viewModel.isoStage.statusText)
                    .font(.footnote)
                    .foregroundStyle(.red)
            }
        }
    }

    @ViewBuilder
    private func isoResultSection(report: ISOInspectionReport) -> some View {
        Section("M1: Inspection Findings") {
            detailRow("Bytes Read", value: formatByteCount(report.bytesRead))

            if report.outcome == .completed, let sha256 = report.sha256Hex {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Full-File SHA-256")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(sha256)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                    Text("Identifier for the bytes read; compare against a trusted reference checksum to verify authenticity.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 2)
            }

            if let errorDescription = report.errorDescription {
                Text(errorDescription)
                    .font(.footnote)
                    .foregroundStyle(report.outcome == .cancelled ? .orange : .red)
                    .textSelection(.enabled)
            }

            if let structure = report.structuralReport {
                detailRow("Structural Classification", value: structure.overallStatus.displayTitle)

                ForEach(structure.findings) { finding in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(finding.kind.displayName)
                                .font(.subheadline.weight(.semibold))
                            Spacer()
                            Text(finding.status.label)
                                .font(.caption.weight(.medium))
                                .foregroundStyle(colorForFinding(finding.status))
                        }
                        Text(finding.summary)
                            .font(.footnote)
                        ForEach(finding.details, id: \.self) { detail in
                            Text("• \(detail)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                        Text(finding.limitationNote)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 3)
                }
            }

            if !report.warnings.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Warnings")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.orange)
                    ForEach(report.warnings, id: \.self) { warning in
                        Text("• \(warning)")
                            .font(.footnote)
                            .foregroundStyle(.orange)
                            .textSelection(.enabled)
                    }
                }
                .padding(.vertical, 2)
            }
        }
    }

    private func isoErrorSection(message: String) -> some View {
        Section("M1: Inspection Error") {
            Text(message)
                .font(.footnote)
                .foregroundStyle(.red)
                .textSelection(.enabled)
        }
    }

    // MARK: - M0: USB Access Proof of Feasibility

    private var destinationSection: some View {
        Section("M0: External USB Destination") {
            Button {
                viewModel.openFolderPicker()
            } label: {
                Label("Select USB Drive Folder", systemImage: "folder.badge.plus")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .disabled(viewModel.stage.isRunning)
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
        Section("M0: USB Access & Integrity Test") {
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
        Section("M0: Test Result") {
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
        Section("M0: Technical Details") {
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
        Section("M0: Cleanup (Explicit User Action)") {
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
        Section("M0: Error") {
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

    private func colorForFinding(_ status: ISOStructureFinding.FindingStatus) -> Color {
        switch status {
        case .recognized: return .green
        case .notDetected: return .secondary
        case .incomplete: return .orange
        case .malformedOrTruncated: return .red
        }
    }

    private func formatByteCount(_ count: Int) -> String {
        formatByteCount(UInt64(max(0, count)))
    }

    private func formatByteCount(_ count: UInt64) -> String {
        let formattedBytes = ByteCountFormatter.string(
            fromByteCount: Int64(min(count, UInt64(Int64.max))),
            countStyle: .binary
        )
        return "\(count) bytes (\(formattedBytes))"
    }
}
