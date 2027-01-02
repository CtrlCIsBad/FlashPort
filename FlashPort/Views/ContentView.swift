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
                if let analysis = viewModel.compatibilitySourceAnalysis {
                    compatibilitySection(analysis: analysis, plan: viewModel.compatibilityPlan,
                                        gentooPlan: viewModel.gentooCompatibilityPlan)
                }
                destinationSection
                extractionSection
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
            .confirmationDialog("Run Temporary Destination Probe?", isPresented: $viewModel.isShowingProbeConfirmation) {
                Button("Run Probe", role: .destructive) { viewModel.confirmDiagnosticProbe() }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("FlashPort will temporarily create a unique probe folder and a 4 KiB file, verify exclusive creation and readback, then remove only entries it can prove it created. This writes briefly to the selected destination. It does not extract or format the drive and does not prove that the ISO will boot.")
            }
            .confirmationDialog("Confirm File Extraction?", isPresented: $viewModel.isShowingExtractionConfirmation) {
                Button("Extract Files", role: .destructive) { viewModel.confirmExtraction() }
                Button("Cancel", role: .cancel) { viewModel.cancelExtractionConfirmation() }
            } message: {
                Text("FlashPort will perform a fresh destination preflight and then create extracted files exclusively; existing files are never overwritten or adopted. Preflight includes temporary probe writes. Cancellation triggers cleanup of entries owned by this operation when ownership can be proven; uncertain cleanup is reported and may leave files behind. No formatting is performed, and extraction does not guarantee that the result will boot.")
            }
            .onChange(of: viewModel.selectedDestination) { _ in
                diagnosticCopyMessage = nil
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
                    Text("FlashPort — M0 through M3")
                        .font(.headline)
                    Text("USB access, ISO analysis & guarded extraction")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 4)

            Text("Inspect ISO filesystem and boot evidence read-only, review destination requirements, run the M0 USB access test, or extract files after fresh preflight and explicit confirmation.")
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
                    requestID: viewModel.isoPickerRequestID ?? UUID(),
                    onSelect: { url, requestID in
                        viewModel.handlePickedISO(url, requestID: requestID)
                    },
                    onCancel: { requestID in
                        viewModel.handleISOPickerCancelled(requestID: requestID)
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
        case .analyzing:
            HStack(spacing: 10) {
                ProgressView().controlSize(.small)
                Text(viewModel.isoStage.statusText)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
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

    private func compatibilitySection(analysis: ISOCompatibilitySourceAnalysis,
                                     plan: CompatibilityPlan?,
                                     gentooPlan: GentooCompatibilityPlan?) -> some View {
        Section("M2: Compatibility Review") {
            if let os = analysis.osIdentification {
                LabeledContent("Operating system", value: osName(os.distribution))
                if let version = os.version { LabeledContent("Reported version", value: version) }
                LabeledContent("Identification confidence", value: confidenceName(os.confidence))
                if !os.isComplete { statusText("OS identification is incomplete; version or distribution remains unverified.", color: .orange) }
                ForEach(os.conflictingEvidence.indices, id: \.self) { index in
                    Text("Conflicting evidence: \(os.conflictingEvidence[index].source) — \(os.conflictingEvidence[index].description)")
                        .font(.caption).foregroundStyle(.orange)
                }
            } else {
                LabeledContent("Operating system", value: "Not identified")
                LabeledContent("Identification status", value: readStatusName(analysis.osIdentificationStatus))
                statusText("Unknown identification does not by itself mean the image is unsupported.", color: .secondary)
            }

            LabeledContent("Selected filesystem", value: filesystemName(analysis.inventory.filesystem))
            LabeledContent("Filesystem enumeration", value: readStatusName(analysis.inventory.enumerationStatus))
            LabeledContent("ISO 9660 view", value: readStatusName(analysis.isoEnumerationStatus))
            LabeledContent("UDF view", value: analysis.udfEnumerationStatus.map { readStatusName($0) } ?? "Skipped (complete ISO view selected)")
            if analysis.inventory.isViewDegraded {
                statusText("The selected ISO filesystem view is degraded.", color: .orange)
            }

            if !analysis.elTorito.entries.isEmpty {
                Text("Optical boot evidence")
                    .font(.subheadline.weight(.semibold))
                ForEach(Array(analysis.elTorito.entries.enumerated()), id: \.offset) { item in
                    let entry = item.element
                    Text("• \(entry.platform.displayName) entry; \(entry.bootableFlagSet ? "bootable flag set" : "bootable flag not set"). This is optical evidence only.")
                        .font(.footnote)
                }
            } else {
                LabeledContent("Optical boot evidence", value: readStatusName(analysis.elTorito.status))
            }

            Text("USB boot evidence")
                .font(.subheadline.weight(.semibold))
            LabeledContent("EFI removable-path scan", value: readStatusName(analysis.efiDiscoveryStatus))
            if !analysis.efiCandidates.contains(where: { $0.isRemovableMediaPath }) {
                Text("No BIOS USB bootloader validation is implemented by this analysis. Kernel path mentions alone are not BIOS USB evidence.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            let removableCandidates = analysis.efiCandidates.filter { $0.isRemovableMediaPath }
            if removableCandidates.isEmpty {
                Text("No validated removable-media EFI path candidate was found. Optical evidence does not establish USB compatibility.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            ForEach(Array(removableCandidates.enumerated()), id: \.offset) { item in
                let candidate = item.element
                VStack(alignment: .leading, spacing: 3) {
                    Text(candidate.path ?? "EFI path unavailable")
                        .font(.footnote.monospaced())
                    Text("\(architectureName(candidate.peValidation?.architecture ?? candidate.filenameArchitecture ?? .unknown)) · \(candidateStatus(candidate))")
                        .font(.caption).foregroundStyle(candidate.failureStatus == nil && candidate.peValidation?.isValidPE == true ? Color.secondary : Color.orange)
                    if candidate.isAmbiguousPathMatch { statusText("Multiple entries match this firmware path.", color: .orange) }
                    if let failure = candidate.failureMessage { Text(failure).font(.caption).foregroundStyle(.orange) }
                }
            }
            let embeddedCandidates = analysis.efiCandidates.filter { $0.evidenceKind == .elToritoEmbeddedImage }
            if !embeddedCandidates.isEmpty {
                Text("\(embeddedCandidates.count) embedded EFI El Torito image candidate(s); payload executables were not validated through this evidence.")
                    .font(.footnote).foregroundStyle(.secondary)
            }

            if let boot = analysis.bootConfiguration {
                LabeledContent("Boot configuration files", value: "\(boot.filesScanned) scanned · \(boot.isComplete ? "complete" : "incomplete")")
                ForEach(Array(boot.dependencies.enumerated()), id: \.offset) { item in
                    let dependency = item.element
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(dependency.type.userLabel): \(dependency.literalValue ?? "Unresolved")")
                            .font(.footnote)
                        Text("\(dependency.sourcePath):\(dependency.lineNumber) · \(dependency.resolution.userLabel)")
                            .font(.caption).foregroundStyle(.secondary)
                        Text(dependency.originalExpression)
                            .font(.caption2.monospaced()).foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                    .padding(.vertical, 2)
                }
                ForEach(Array(boot.issues.enumerated()), id: \.offset) { item in
                    let issue = item.element
                    statusText("\(issue.path): \(issue.message)", color: .orange)
                }
                ForEach(boot.limitsExceeded, id: \.self) { limit in statusText(limit, color: .orange) }
            } else {
                statusText("Boot configuration analysis: \(readStatusName(analysis.bootConfigurationStatus)).", color: .orange)
            }

            if let metadata = viewModel.destinationMetadata {
                Text("Destination")
                    .font(.subheadline.weight(.semibold))
                LabeledContent("Classified filesystem", value: destinationFilesystemName(metadata.filesystemKind))
                LabeledContent("Filesystem", value: metadata.filesystemType ?? "Unknown")
                LabeledContent("Available capacity", value: metadata.availableCapacity.map(formatByteCount) ?? "Unknown")
                LabeledContent("Effective maximum individual file", value: metadata.effectiveMaximumFileSize.map(formatByteCount) ?? "Unknown")
                if let provenance = metadata.effectiveMaximumFileSizeProvenance {
                    Text("File-size limit: \(maximumFileSizeProvenanceName(provenance)).")
                        .font(.caption).foregroundStyle(.secondary)
                }
                LabeledContent("Read-only status", value: metadata.isReadOnly.map { $0 ? "Reported read-only" : "Not reported read-only" } ?? "Unknown")
                LabeledContent("Selected folder", value: metadata.isVolumeRoot.map { $0 ? "Volume root" : "Not the volume root" } ?? "Root status unknown")
                LabeledContent("Volume context", value: destinationContextName(metadata))
                LabeledContent("Verified boot-visible label", value: metadata.verifiedBootVisibleLabel ?? "Unavailable")
                if let userLabel = metadata.userConfirmedBootVisibleLabel {
                    statusText("User-confirmed label: \(userLabel). It is not filesystem-verified.", color: .orange)
                }
                if metadata.providerStatus != .notConfirmedUbiquitous {
                    statusText("Volume values may describe provider backing storage rather than an external drive.", color: .orange)
                }
                if !metadata.propertyFailures.isEmpty || !metadata.unavailableProperties.isEmpty {
                    DisclosureGroup("Destination metadata details") {
                        ForEach(Array(metadata.propertyFailures.enumerated()), id: \.offset) { item in
                            Text(item.element).font(.caption).foregroundStyle(.secondary)
                        }
                        if !metadata.unavailableProperties.isEmpty {
                            Text("Unavailable properties: \(metadata.unavailableProperties.joined(separator: ", "))")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
                LabeledContent("Logical file storage requirement", value: plan?.requiredStorageBytes.map(formatByteCount) ?? "Unavailable or incomplete")
            } else if viewModel.destinationMetadataIsLoading {
                ProgressView("Inspecting destination metadata…")
            } else if let error = viewModel.destinationMetadataError {
                statusText("Destination metadata unavailable: \(error)", color: .orange)
                Button("Retry destination inspection") { viewModel.retryDestinationMetadataInspection() }
            } else {
                Text("Select a destination to calculate destination-dependent requirements. Source analysis is available without one.")
                    .font(.footnote).foregroundStyle(.secondary)
            }

            if let plan {
                HStack(spacing: 8) {
                    Image(systemName: outcomeSymbol(plan.outcome))
                    Text(outcomeName(plan.outcome)).font(.headline)
                }
                .foregroundStyle(outcomeColor(plan.outcome))
                Text("This is a structural planning result, not a guarantee that the image will boot or pass Secure Boot.")
                    .font(.caption).foregroundStyle(.secondary)

                if !plan.findings.isEmpty {
                    DisclosureGroup("Findings (\(plan.findings.count))") {
                        ForEach(plan.findings) { finding in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(finding.message).font(.footnote)
                                if let path = finding.path { Text(path).font(.caption.monospaced()).foregroundStyle(.secondary) }
                                if let expression = finding.expression { Text(expression).font(.caption2.monospaced()).foregroundStyle(.secondary) }
                            }.padding(.vertical, 3)
                        }
                    }
                }
                if !plan.requiredActions.isEmpty {
                    DisclosureGroup("Required actions (\(plan.requiredActions.count))") {
                        ForEach(plan.requiredActions) { action in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(action.description).font(.footnote)
                                if let path = action.path { Text(path).font(.caption.monospaced()).foregroundStyle(.secondary) }
                            }.padding(.vertical, 2)
                        }
                    }
                }
            } else if viewModel.compatibilityPlanning {
                ProgressView("Calculating compatibility plan…")
                Button("Cancel compatibility planning", role: .destructive) {
                    viewModel.cancelCompatibilityPlanning()
                }
                .disabled(!viewModel.isCompatibilityWorkerActive)
            } else if viewModel.compatibilitySourceAnalysis != nil && viewModel.destinationMetadata != nil {
                Text("Compatibility planning was cancelled or has not completed.")
                    .font(.footnote).foregroundStyle(.secondary)
                Button("Retry compatibility planning") { viewModel.retryCompatibilityPlanning() }
                    .disabled(viewModel.isOperationActive)
            } else {
                Text("Compatibility outcome is pending destination inspection.")
                    .font(.footnote).foregroundStyle(.secondary)
            }

            if let gentooPlan, gentooPlan.outcome != .noGentooProfile {
                DisclosureGroup("Gentoo profile · \(gentooOutcomeName(gentooPlan.outcome))") {
                    Text(gentooPlan.isComplete ? "Profile analysis complete." : "Profile analysis is conditional or incomplete.")
                        .font(.caption).foregroundStyle(gentooPlan.isComplete ? Color.secondary : Color.orange)
                    ForEach(gentooPlan.findings.filter { $0.id.hasPrefix("gentoo-") }) { finding in
                        Text(finding.message).font(.footnote).foregroundStyle(finding.disposition == .requiredAction ? Color.orange : Color.secondary)
                    }
                    ForEach(gentooPlan.requiredActions) { action in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(action.description).font(.footnote)
                            if let path = action.path { Text(path).font(.caption.monospaced()).foregroundStyle(.secondary) }
                        }
                    }
                    ForEach(gentooPlan.proposals) { proposal in
                        VStack(alignment: .leading, spacing: 3) {
                            Text("\(proposal.path):\(proposal.lineNumber)").font(.caption.monospaced())
                            Text(proposal.recognizedExpression).font(.caption.monospaced())
                            Text("Proposed: \(proposal.proposedExpression)").font(.caption.monospaced())
                            Text("Target label: \(proposal.targetDestinationLabel) (\(gentooLabelProvenanceName(proposal.destinationLabelProvenance))) · proposal only; not applied")
                                .font(.caption2).foregroundStyle(.orange)
                        }.padding(.vertical, 3)
                    }
                }
            }

            if analysis.inventory.isViewDegraded || !analysis.diagnostics.isEmpty {
                DisclosureGroup("Filesystem analysis details") {
                    ForEach(Array(analysis.diagnostics.enumerated()), id: \.offset) { item in
                        Text(item.element).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                }
            }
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
            .disabled(!viewModel.canStartDestinationSelection || viewModel.stage.isRunning || viewModel.isDiagnosticProbeRunning)
            .sheet(isPresented: $viewModel.isShowingFolderPicker) {
                FolderPicker(
                    requestID: viewModel.folderPickerRequestID ?? UUID(),
                    onSelect: { url, requestID in
                        viewModel.handlePickedFolder(url, requestID: requestID)
                    },
                    onCancel: { requestID in
                        viewModel.handlePickerCancelled(requestID: requestID)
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
                if viewModel.destinationMetadataIsLoading {
                    ProgressView("Inspecting volume metadata…")
                }
                if let metadata = viewModel.destinationMetadata {
                    LabeledContent("Classified filesystem", value: destinationFilesystemName(metadata.filesystemKind))
                    LabeledContent("Filesystem", value: metadata.filesystemType ?? "Unknown")
                    LabeledContent("Available capacity", value: metadata.availableCapacity.map(formatByteCount) ?? "Unknown")
                    LabeledContent("Effective maximum individual file", value: metadata.effectiveMaximumFileSize.map(formatByteCount) ?? "Unknown")
                    if let provenance = metadata.effectiveMaximumFileSizeProvenance {
                        Text("File-size limit: \(maximumFileSizeProvenanceName(provenance)).")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    LabeledContent("Volume root", value: metadata.isVolumeRoot.map { $0 ? "Yes" : "No" } ?? "Unknown")
                    if let name = metadata.volumeName {
                        LabeledContent("Reported volume name", value: name)
                    }
                    LabeledContent("Verified boot-visible label", value: metadata.verifiedBootVisibleLabel ?? "Not available")
                    if let confirmed = metadata.userConfirmedBootVisibleLabel {
                        statusText("User-confirmed label: \(confirmed). This is not filesystem-verified.", color: .orange)
                    }
                    if metadata.verifiedBootVisibleLabel == nil {
                        TextField("Boot-visible label (optional)", text: $viewModel.destinationLabelInput)
                            .textInputAutocapitalization(.characters)
                            .autocorrectionDisabled()
                            .disabled(viewModel.isOperationActive && !viewModel.isCompatibilityWorkerActive)
                        Button("Use this as a user-confirmed label") {
                            viewModel.confirmDestinationLabelInput()
                        }
                        .disabled(viewModel.isOperationActive && !viewModel.isCompatibilityWorkerActive)
                        Text("Your input remains an assumption; it will not be presented as a verified filesystem label.")
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                }
                if let metadataError = viewModel.destinationMetadataError {
                    statusText("Volume metadata unavailable: \(metadataError)", color: .orange)
                    Button("Retry volume inspection") { viewModel.retryDestinationMetadataInspection() }
                }
                Button(viewModel.isDiagnosticProbeRunning ? "Cancel Feasibility Probe" : "Run Diagnostic Feasibility Probe") {
                    if viewModel.isDiagnosticProbeRunning { viewModel.cancelDiagnosticProbe() }
                    else { viewModel.requestDiagnosticProbe() }
                }
                .disabled((viewModel.isOperationActive && !viewModel.isDiagnosticProbeRunning) || viewModel.stage.isRunning || viewModel.selectedDestination == nil ||
                          (!viewModel.isDiagnosticProbeRunning && viewModel.destinationMetadata == nil))
                if viewModel.isDiagnosticProbeRunning { ProgressView().controlSize(.small) }
                if let progress = viewModel.diagnosticProbeProgress {
                    Text(progress).font(.footnote).foregroundStyle(.secondary)
                }
                if let probe = viewModel.diagnosticProbeReport {
                    statusText("Probe outcome: \(probe.outcome.rawValue)", color: probe.outcome == .passed ? .green : .orange)
                    if let failure = probe.failureKind { Text("Failure category: \(failure.rawValue)").font(.caption).foregroundStyle(.secondary) }
                    Button("Copy Probe Diagnostics") {
                        UIPasteboard.general.string = probe.copyableDiagnostics
                        diagnosticCopyMessage = "Probe diagnostics copied."
                    }
                    if let diagnosticCopyMessage { Text(diagnosticCopyMessage).font(.caption).foregroundStyle(.secondary) }
                }
            } else if let selectionError = viewModel.destinationSelectionError {
                statusText("Destination selection failed: \(selectionError)", color: .orange)
                Text("Select a destination folder again after correcting the access problem.")
                    .font(.footnote).foregroundStyle(.secondary)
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

    private var extractionSection: some View {
        Section("M3: File Extraction") {
            if let source = viewModel.selectedISOMetadata {
                detailRow("Source", value: source.filename)
            } else {
                detailRow("Source", value: "No inspected ISO selected")
            }
            if let destination = viewModel.selectedDestination {
                detailRow("Destination", value: destination.displayName)
            } else {
                detailRow("Destination", value: "No destination selected")
            }

            if viewModel.extractionReadinessReasons.isEmpty {
                statusText("M1 inspection and destination selection are ready. Fresh production preflight remains authoritative.", color: .secondary)
            } else {
                ForEach(Array(viewModel.extractionReadinessReasons.enumerated()), id: \.offset) { item in
                    Text(item.element).font(.footnote).foregroundStyle(.secondary)
                }
            }

            if viewModel.isExtractionRunning {
                HStack {
                    ProgressView().controlSize(.small)
                    Text("\(viewModel.extractionStage.rawValue)")
                        .font(.footnote)
                    Spacer()
                    if viewModel.extractionCancellationRequested {
                        Text("Cancellation requested")
                            .font(.caption).foregroundStyle(.orange)
                    }
                }
                if let progress = viewModel.extractionProgress {
                    if let fraction = progress.fractionCompleted {
                        ProgressView(value: fraction)
                    } else {
                        ProgressView()
                    }
                    if let total = progress.totalBytes {
                        detailRow("Bytes written", value: "\(formatByteCount(progress.processedBytes)) of \(formatByteCount(total))")
                    } else {
                        detailRow("Bytes written", value: formatByteCount(progress.processedBytes))
                    }
                    if let totalFiles = progress.totalFiles {
                        detailRow("Files", value: "\(progress.processedFiles) of \(totalFiles)")
                    } else {
                        detailRow("Files completed", value: String(progress.processedFiles))
                    }
                    if let rate = progress.measuredBytesPerSecond {
                        detailRow("Throughput", value: String(format: "%.1f MB/s", rate / 1_000_000))
                    }
                    if let eta = progress.estimatedSecondsRemaining, eta.isFinite, eta >= 0 {
                        detailRow("Estimated time remaining", value: String(format: "%.0f s", eta))
                    }
                    if let path = progress.currentRelativePath {
                        detailRow("Current path", value: path.value)
                    }
                }
                Button("Cancel Extraction", role: .destructive) { viewModel.cancelExtraction() }
                    .disabled(viewModel.extractionCancellationRequested)
            } else {
                Button("Prepare and Extract Files") { viewModel.requestExtractionConfirmation() }
                    .disabled(!viewModel.canRequestExtractionConfirmation)
            }

            if let report = viewModel.extractionReport, let result = report.result {
                statusText("Outcome: \(report.outcome.rawValue)",
                           color: report.outcome == .succeeded ? .green : .orange)
                detailRow("Bytes written before cleanup", value: formatByteCount(result.bytesWritten))
                detailRow("Files completed before cleanup", value: String(result.filesCompleted))
                if let message = report.message { Text(message).font(.footnote).foregroundStyle(.secondary).textSelection(.enabled) }
                if let preflight = report.preflight {
                    ForEach(Array(preflight.issues.enumerated()), id: \.offset) { item in
                        Text("\(item.element.severity.rawValue): \(item.element.message)")
                            .font(.caption).foregroundStyle(item.element.severity == .blocking ? .red : .secondary)
                    }
                }
                switch result.verification {
                case .notStarted:
                    detailRow("Verification", value: "Not completed")
                case .failed(let failure):
                    detailRow("Verification", value: "Failed: \(failure.message)")
                case .passed(let evidence):
                    detailRow("Byte counts", value: evidence.byteCountsValidated ? "Validated" : "Not validated")
                    detailRow("Incremental source SHA-256", value: evidence.incrementalSHA256Validated
                              ? "Validated while streaming; not independent destination readback" : "Not validated")
                    detailRow("Destination readback", value: evidence.destinationReadbackValidated.map { $0 ? "Validated" : "Failed" } ?? "Not performed")
                    detailRow("Full source SHA-256", value: evidence.fullSourceSHA256Validated.map { $0 ? "Validated" : "Failed" } ?? "Not performed")
                }
                switch result.cleanup {
                case .notRequired:
                    detailRow("Cleanup", value: "Not required")
                case .notAttempted:
                    detailRow("Cleanup", value: "Not attempted")
                case .completed(let removed):
                    detailRow("Cleanup", value: "Completed; removed \(removed) operation-owned entries")
                case .incomplete(let removed, let remaining, let message):
                    detailRow("Cleanup", value: "Incomplete; removed \(removed) entries; \(remaining.map { String($0) } ?? "unknown") file(s) may remain")
                    Text(message).font(.caption).foregroundStyle(.orange).textSelection(.enabled)
                }
            } else if let report = viewModel.extractionReport, let message = report.message {
                statusText("Outcome: \(report.outcome.rawValue) — \(message)", color: .orange)
            }
            Text("Extraction eligibility is separate from boot compatibility. Existing files are never overwritten; no format or boot guarantee is made.")
                .font(.caption2).foregroundStyle(.secondary)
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

    private func statusText(_ text: String, color: Color) -> some View {
        Text(text).font(.caption).foregroundStyle(color)
    }

    private func osName(_ distribution: OSDistribution) -> String {
        switch distribution {
        case .gentoo: return "Gentoo Linux"
        case .ubuntu: return "Ubuntu"
        case .linuxMint: return "Linux Mint"
        case .debian: return "Debian"
        case .fedora: return "Fedora"
        case .archLinux: return "Arch Linux"
        case .windows: return "Windows installation media"
        case .windowsPE: return "Windows PE"
        case .unknown: return "Unknown or custom"
        }
    }

    private func confidenceName(_ confidence: OSIdentificationConfidence) -> String {
        switch confidence { case .high: return "High"; case .medium: return "Moderate"; case .low: return "Low" }
    }

    private func filesystemName(_ filesystem: CompatibilitySourceFilesystem) -> String {
        switch filesystem {
        case .udf: return "UDF"
        case .iso9660(let view):
            guard let view else { return "ISO 9660 view not selected" }
            switch view { case .primary: return "ISO 9660"; case .rockRidge: return "Rock Ridge"; case .joliet: return "Joliet" }
        }
    }

    private func destinationFilesystemName(_ kind: DestinationFilesystemKind) -> String {
        switch kind {
        case .fat32: return "FAT32"
        case .fat: return "FAT (variant not established)"
        case .exFAT: return "exFAT"
        case .ntfs: return "NTFS"
        case .apfs: return "APFS"
        case .hfsPlus: return "HFS+"
        case .other: return "Other"
        case .unknown: return "Unknown"
        }
    }

    private func maximumFileSizeProvenanceName(_ provenance: DestinationMaximumFileSizeProvenance) -> String {
        switch provenance {
        case .reported: return "reported by Foundation"
        case .derived: return "derived from FAT32's known file-size constraint"
        case .reportedAndDerived: return "the tighter of Foundation-reported and FAT32-derived constraints"
        }
    }

    private func gentooLabelProvenanceName(_ provenance: GentooDestinationLabelProvenance) -> String {
        switch provenance {
        case .independentlyVerified: return "independently verified"
        case .userConfirmed: return "user-confirmed, not independently verified"
        }
    }

    private func gentooOutcomeName(_ outcome: GentooCompatibilityOutcome) -> String {
        switch outcome {
        case .noGentooProfile: return "not applicable"
        case .matchingLabels: return "labels match"
        case .correctionProposalsAvailable: return "conditional proposals available"
        case .requiredAction: return "action required"
        case .unverified: return "unverified"
        case .cancelled: return "cancelled"
        }
    }

    private func readStatusName(_ status: ISOFilesystemReadStatus) -> String {
        switch status {
        case .success: return "Complete"
        case .malformed: return "Malformed"
        case .unsupported: return "Unsupported layout"
        case .incomplete: return "Incomplete"
        case .cancelled: return "Cancelled"
        case .ioFailure: return "Read failed"
        }
    }

    private func architectureName(_ architecture: EFIArchitecture) -> String {
        switch architecture {
        case .ia32: return "32-bit x86"
        case .x64: return "x86-64"
        case .arm: return "32-bit ARM"
        case .arm64: return "ARM64"
        case .riscv64: return "RISC-V 64-bit"
        case .unknown: return "Unknown architecture"
        }
    }

    private func candidateStatus(_ candidate: EFIBootCandidate) -> String {
        if candidate.architectureMismatch { return "Filename and PE architecture mismatch" }
        if let validation = candidate.peValidation, validation.isValidPE {
            return validation.imageKind == .application ? "PE/COFF application structure validated" : "PE/COFF driver structure validated"
        }
        return candidate.failureStatus.map(readStatusName) ?? "PE/COFF not validated"
    }

    private func destinationContextName(_ metadata: DestinationVolumeMetadata) -> String {
        if metadata.providerStatus != .notConfirmedUbiquitous { return "Provider context uncertain" }
        if metadata.isInternal == true { return "Internal volume (not treated as external)" }
        if metadata.isLocal == false { return "Non-local volume" }
        if metadata.isRemovable == true { return "Reported removable media; USB is not established" }
        if metadata.isInternal == false && metadata.isLocal == true { return "Local non-internal volume" }
        return "External-device status unverified"
    }

    private func outcomeName(_ outcome: CompatibilityOutcome) -> String {
        switch outcome {
        case .compatibleCandidate: return "Candidate appears compatible on inspected evidence"
        case .adaptableCandidate: return "Adaptation may be possible"
        case .actionRequired: return "Action required"
        case .unverified: return "Evidence incomplete or unverified"
        case .unsupported: return "Unsupported layout or entry type"
        case .invalidImage: return "Invalid image structure"
        case .cancelled: return "Analysis cancelled"
        }
    }

    private func outcomeSymbol(_ outcome: CompatibilityOutcome) -> String {
        switch outcome {
        case .compatibleCandidate: return "checkmark.circle"
        case .adaptableCandidate: return "wrench.and.screwdriver"
        case .actionRequired: return "exclamationmark.circle"
        case .unverified: return "questionmark.circle"
        case .unsupported, .invalidImage: return "xmark.octagon"
        case .cancelled: return "slash.circle"
        }
    }

    private func outcomeColor(_ outcome: CompatibilityOutcome) -> Color {
        switch outcome {
        case .compatibleCandidate: return .green
        case .adaptableCandidate, .actionRequired: return .orange
        case .unverified, .cancelled: return .secondary
        case .unsupported, .invalidImage: return .red
        }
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
