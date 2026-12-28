import XCTest
@testable import FlashPort

final class GentooCompatibilityProfileTests: XCTestCase {
    private let sourceLabel = "Gentoo-amd64-20261206"

    private func destination(label: String? = "TEST", filesystem: String = "FAT32",
                             reportedName: String? = "Unverified display name") -> DestinationVolumeMetadata {
        DestinationVolumeMetadata(filesystemType: filesystem, volumeName: reportedName,
            availableCapacity: 10_000, isReadOnly: false, isInternal: false, isLocal: true, isVolumeRoot: true,
            supportsCaseSensitiveNames: true, providerStatus: .notConfirmedUbiquitous,
            verifiedBootVisibleLabel: label)
    }

    private func os(_ distribution: OSDistribution = .gentoo, complete: Bool = true) -> OSIdentificationResult {
        OSIdentificationResult(family: distribution == .gentoo ? .linux : .unknown, distribution: distribution,
            version: nil, confidence: .high, supportingEvidence: [
                .init(source: ".disk/info", description: "Gentoo"),
                .init(source: "boot/grub/grub.cfg", description: "Gentoo boot configuration")
            ],
            conflictingEvidence: [], isComplete: complete, issues: [])
    }

    private func dependency(path: String, line: Int, expression: String, type: BootDependencyType,
                            value: String?, resolution: BootDependencyResolution = .literal) -> BootConfigurationDependency {
        BootConfigurationDependency(sourcePath: path, lineNumber: line, originalExpression: expression,
                                    type: type, literalValue: value, resolution: resolution)
    }

    private func analysis(_ dependencies: [BootConfigurationDependency], complete: Bool = true) -> BootConfigurationAnalysis {
        BootConfigurationAnalysis(dependencies: dependencies, issues: [], filesScanned: 2, bytesRead: 400,
                                  limitsExceeded: [], isPotentialOnly: true, isComplete: complete)
    }

    private func genericPlan(_ boot: BootConfigurationAnalysis, destination: DestinationVolumeMetadata) -> CompatibilityPlan {
        let source = CompatibilitySourceInventory(filesystem: .iso9660(view: .rockRidge),
            enumerationStatus: .success, entries: [
                .init(path: "boot/gentoo", kind: .regularFile, logicalSize: 1_024),
                .init(path: "EFI/BOOT/BOOTX64.EFI", kind: .regularFile, logicalSize: 512)
            ], isViewDegraded: false, viewDiagnostics: [])
        let bios = ElToritoAnalysis(entries: [], status: .success, message: nil)
        let pe = EFIPEValidation(isValidPE: true, status: .success, imageKind: .application,
            architecture: .x64, machine: 0x8664, subsystem: 10, optionalHeaderMagic: 0x20b, message: "validated")
        let candidate = EFIBootCandidate(path: "EFI/BOOT/BOOTX64.EFI", isRemovableMediaPath: true,
            elToritoEntry: nil, peValidation: pe, filenameArchitecture: .x64, architectureMismatch: false,
            isAmbiguousPathMatch: false, evidenceKind: .removableMediaPath, failureStatus: nil, failureMessage: nil)
        return CompatibilityEngine.evaluate(.init(source: source, elTorito: bios, efiCandidates: [candidate], bootConfiguration: boot,
            osIdentification: os(), destination: destination))
    }

    private func labelDependencies(searchPath: String = "boot/grub/grub.cfg") -> [BootConfigurationDependency] {
        [
            dependency(path: searchPath, line: 7,
                expression: "search --no-floppy --set=root -l \"\(sourceLabel)\"",
                type: .filesystemLabel, value: sourceLabel),
            dependency(path: searchPath, line: 12,
                expression: "linux /boot/gentoo root=live:CDLABEL=\(sourceLabel) quiet console=tty0",
                type: .liveMediaLabel, value: sourceLabel)
        ]
    }

    func testGentooLiveCDSearchAndKernelLabelsProducePreciseTargetedProposals() throws {
        let boot = analysis(labelDependencies())
        let destination = destination(label: "TEST")
        let generic = genericPlan(boot, destination: destination)
        XCTAssertEqual(generic.outcome, .actionRequired)
        XCTAssertTrue(generic.requiredActions.contains { $0.kind == .resolveBootDependency })
        XCTAssertFalse(generic.requiredActions.contains { $0.kind == .updateRecognizedBootDependency })
        let plan = GentooCompatibilityProfile.evaluate(genericPlan: generic,
            osIdentification: os(), bootConfiguration: boot, destination: destination)
        XCTAssertEqual(plan.outcome, .correctionProposalsAvailable)
        XCTAssertEqual(plan.proposals.count, 2)
        let search = try XCTUnwrap(plan.proposals.first { $0.dependencyKind == .grubSearchLabel })
        XCTAssertEqual(search.path, "boot/grub/grub.cfg")
        XCTAssertEqual(search.lineNumber, 7)
        XCTAssertEqual(search.currentLabel, sourceLabel)
        XCTAssertEqual(search.verifiedDestinationLabel, Optional("TEST"))
        XCTAssertEqual(search.recognizedExpression, "\"\(sourceLabel)\"")
        XCTAssertEqual(search.proposedExpression, "\"TEST\"")
        let kernel = try XCTUnwrap(plan.proposals.first { $0.dependencyKind == .kernelLiveCDLabel })
        XCTAssertEqual(kernel.recognizedExpression, "root=live:CDLABEL=\(sourceLabel)")
        XCTAssertEqual(kernel.proposedExpression, "root=live:CDLABEL=TEST")
        XCTAssertFalse(plan.successfulBootGuaranteed)
        XCTAssertEqual(boot.dependencies[1].originalExpression,
                       "linux /boot/gentoo root=live:CDLABEL=\(sourceLabel) quiet console=tty0")
        XCTAssertTrue(plan.proposals.allSatisfy { $0.path == "boot/grub/grub.cfg" })
    }

    func testUserConfirmedLabelProducesConditionalProposalsAndKeepsVerificationAction() {
        let boot = analysis(labelDependencies())
        let destination = destination(label: nil).confirmingBootVisibleLabel("TEST")
        let baseline = genericPlan(boot, destination: destination)
        let unrelatedAction = CompatibilityRequiredAction(id: "unrelated-capacity-review",
            kind: .provideCapacityInformation, description: "Review the unrelated capacity requirement.",
            path: nil, expression: nil)
        let generic = CompatibilityPlan(outcome: baseline.outcome, requiredStorageBytes: baseline.requiredStorageBytes,
            findings: baseline.findings, requiredActions: baseline.requiredActions + [unrelatedAction],
            bootEvidence: baseline.bootEvidence, isComplete: baseline.isComplete,
            successfulBootGuaranteed: baseline.successfulBootGuaranteed,
            secureBootTrustValidated: baseline.secureBootTrustValidated)
        let plan = GentooCompatibilityProfile.evaluate(genericPlan: generic,
            osIdentification: os(), bootConfiguration: boot, destination: destination)

        XCTAssertEqual(plan.outcome, .correctionProposalsAvailable)
        XCTAssertEqual(plan.proposals.count, 2)
        XCTAssertTrue(plan.proposals.allSatisfy { $0.destinationLabelProvenance == .userConfirmed })
        XCTAssertTrue(plan.proposals.allSatisfy { $0.targetDestinationLabel == "TEST" && $0.verifiedDestinationLabel == nil })
        XCTAssertEqual(plan.requiredActions.filter { $0.kind == .verifyDestinationLabel }.map(\.id),
                       ["verify-boot-label-\(sourceLabel)"])
        XCTAssertTrue(plan.requiredActions.contains { $0.id == "unrelated-capacity-review" })
        XCTAssertFalse(plan.isComplete)
        XCTAssertFalse(plan.successfulBootGuaranteed)
        XCTAssertNil(destination.verifiedBootVisibleLabel)
    }

    func testRequiredGentooLabelFixtureFlowsThroughExistingBootConfigurationAnalyzer() throws {
        let source = """
        search --no-floppy --set=root -l \(sourceLabel)
        linux /boot/gentoo root=live:CDLABEL=\(sourceLabel) quiet console=tty0
        """
        let result = BootConfigurationAnalyzer.analyzeSources(
            [.text(path: "boot/grub/grub.cfg", text: source)],
            cancellation: InspectionCancellationToken())
        XCTAssertEqual(result.status, .success)
        let boot = try XCTUnwrap(result.value)
        XCTAssertTrue(boot.isComplete)
        XCTAssertEqual(boot.dependencies.first { $0.type == .filesystemLabel }?.literalValue, "Gentoo-amd64-20261206")
        XCTAssertEqual(boot.dependencies.first { $0.type == .liveMediaLabel }?.literalValue, "Gentoo-amd64-20261206")

        let destination = destination(label: "TEST")
        let plan = GentooCompatibilityProfile.evaluate(genericPlan: genericPlan(boot, destination: destination),
            osIdentification: os(), bootConfiguration: boot, destination: destination)
        XCTAssertEqual(plan.outcome, .correctionProposalsAvailable)
        XCTAssertEqual(Set(plan.proposals.map(\.proposedExpression)), ["TEST", "root=live:CDLABEL=TEST"])
    }

    func testRecognizedBootEntriesAcrossGrubLocationsAreAllCovered() {
        let paths = ["boot/grub/grub.cfg", "efi/boot/grub.cfg", "grub.cfg"]
        let deps = paths.flatMap { labelDependencies(searchPath: $0) }
        let boot = analysis(deps)
        let destination = destination(label: "TEST")
        let plan = GentooCompatibilityProfile.evaluate(genericPlan: genericPlan(boot, destination: destination),
            osIdentification: os(), bootConfiguration: boot, destination: destination)
        XCTAssertEqual(plan.outcome, .correctionProposalsAvailable)
        XCTAssertEqual(plan.proposals.count, 6)
        XCTAssertEqual(Set(plan.proposals.map(\.path)), Set(paths))
    }

    func testMatchingVerifiedLabelNeedsNoCorrection() {
        let boot = analysis(labelDependencies())
        let destination = destination(label: sourceLabel, filesystem: "exFAT")
        let plan = GentooCompatibilityProfile.evaluate(genericPlan: genericPlan(boot, destination: destination),
            osIdentification: os(), bootConfiguration: boot, destination: destination)
        XCTAssertEqual(plan.outcome, .matchingLabels)
        XCTAssertTrue(plan.proposals.isEmpty)
    }

    func testReportedVolumeNameNeverReplacesUnavailableVerifiedLabel() {
        let boot = analysis(labelDependencies())
        let destination = destination(label: nil, reportedName: sourceLabel)
        let plan = GentooCompatibilityProfile.evaluate(genericPlan: genericPlan(boot, destination: destination),
            osIdentification: os(), bootConfiguration: boot, destination: destination)
        XCTAssertEqual(plan.outcome, .requiredAction)
        XCTAssertTrue(plan.proposals.isEmpty)
        XCTAssertEqual(plan.requiredActions.filter { $0.kind == .verifyDestinationLabel }.map(\.id),
                       ["verify-boot-label-\(sourceLabel)"])
        XCTAssertTrue(plan.findings.contains { $0.id == "gentoo-destination-label-unverified" })
    }

    func testAmbiguousDynamicUnsupportedAndConflictingExpressionsCannotBeAutoCorrected() {
        let ambiguous = dependency(path: "grub.cfg", line: 3, expression: "search -l $label",
                                  type: .filesystemLabel, value: nil, resolution: .ambiguous)
        let dynamic = dependency(path: "grub.cfg", line: 4, expression: "linux root=live:CDLABEL=$label",
                                type: .liveMediaLabel, value: nil, resolution: .dynamic)
        let unsupported = dependency(path: "grub.cfg", line: 6, expression: "search --unknown-option value",
                                     type: .filesystemLabel, value: nil, resolution: .unsupported)
        let boot = analysis([ambiguous, dynamic, unsupported], complete: false)
        let destination = destination(label: "TEST")
        let plan = GentooCompatibilityProfile.evaluate(genericPlan: genericPlan(boot, destination: destination),
            osIdentification: os(), bootConfiguration: boot, destination: destination)
        XCTAssertEqual(plan.outcome, .requiredAction)
        XCTAssertTrue(plan.proposals.isEmpty)

        let conflicts = analysis([
            dependency(path: "grub.cfg", line: 1, expression: "search -l First", type: .filesystemLabel, value: "First"),
            dependency(path: "grub.cfg", line: 2, expression: "linux root=live:CDLABEL=Second", type: .liveMediaLabel, value: "Second")
        ])
        let conflictPlan = GentooCompatibilityProfile.evaluate(genericPlan: genericPlan(conflicts, destination: destination),
            osIdentification: os(), bootConfiguration: conflicts, destination: destination)
        XCTAssertEqual(conflictPlan.outcome, .requiredAction)
        XCTAssertTrue(conflictPlan.proposals.isEmpty)
    }

    func testGenericFATAllowsConditionalGentooLabelProposals() {
        let boot = analysis(labelDependencies())
        let destination = destination(label: nil, filesystem: "msdos")
            .confirmingBootVisibleLabel("TEST")

        XCTAssertEqual(destination.filesystemKind, .fat)

        let plan = GentooCompatibilityProfile.evaluate(
            genericPlan: genericPlan(boot, destination: destination),
            osIdentification: os(), bootConfiguration: boot,
            destination: destination)

        XCTAssertEqual(plan.outcome, .correctionProposalsAvailable)
        XCTAssertEqual(plan.proposals.count, 2)
        XCTAssertTrue(plan.proposals.allSatisfy {
            $0.destinationLabelProvenance == .userConfirmed
        })
        XCTAssertTrue(plan.requiredActions.contains {
            $0.kind == .verifyDestinationLabel
        })
        XCTAssertFalse(plan.successfulBootGuaranteed)
    }

    func testGenericFATRejectsOverlongDestinationLabel() {
        let boot = analysis(labelDependencies())
        let destination = destination(
            label: "LABEL-TOO-LONG", filesystem: "msdos")

        XCTAssertEqual(destination.filesystemKind, .fat)

        let plan = GentooCompatibilityProfile.evaluate(
            genericPlan: genericPlan(boot, destination: destination),
            osIdentification: os(), bootConfiguration: boot,
            destination: destination)

        XCTAssertEqual(plan.outcome, .requiredAction)
        XCTAssertTrue(plan.proposals.isEmpty)
        XCTAssertTrue(plan.findings.contains {
            $0.id == "gentoo-fat32-label-invalid"
        })
    }

    func testFAT32LabelLimitIsEnforcedForProposedDestinationLabel() {
        let boot = analysis(labelDependencies())
        let destination = destination(label: "LABEL-TOO-LONG", filesystem: "FAT32")
        let plan = GentooCompatibilityProfile.evaluate(genericPlan: genericPlan(boot, destination: destination),
            osIdentification: os(), bootConfiguration: boot, destination: destination)
        XCTAssertEqual(plan.outcome, .requiredAction)
        XCTAssertTrue(plan.proposals.isEmpty)
        XCTAssertTrue(plan.findings.contains { $0.id == "gentoo-fat32-label-invalid" })
    }

    func testProfileDoesNotRunForOtherDistributionOrUncorroboratedCDLABELPattern() {
        let boot = analysis(labelDependencies())
        let destination = destination(label: "TEST")
        let other = GentooCompatibilityProfile.evaluate(genericPlan: genericPlan(boot, destination: destination),
            osIdentification: os(.ubuntu), bootConfiguration: boot, destination: destination)
        XCTAssertEqual(other.outcome, .noGentooProfile)

        let unknown = OSIdentificationResult(family: .unknown, distribution: .unknown, version: nil,
            confidence: .low, supportingEvidence: [], conflictingEvidence: [], isComplete: true, issues: [])
        let pattern = GentooCompatibilityProfile.evaluate(genericPlan: genericPlan(boot, destination: destination),
            osIdentification: unknown, bootConfiguration: boot, destination: destination)
        XCTAssertEqual(pattern.outcome, .noGentooProfile)
        XCTAssertTrue(pattern.proposals.isEmpty)
    }

    func testIncompleteOrAmbiguousBootAnalysisWithholdsGentooProposalsAndPreservesOtherActions() {
        let boot = analysis(labelDependencies(), complete: false)
        let generic = genericPlan(boot, destination: destination(label: "TEST"))
        let unrelated = CompatibilityRequiredAction(id: "unrelated", kind: .reviewDestinationState,
            description: "Keep this action", path: nil, expression: nil)
        let planWithAction = CompatibilityPlan(outcome: generic.outcome, requiredStorageBytes: generic.requiredStorageBytes,
            findings: generic.findings, requiredActions: generic.requiredActions + [unrelated],
            bootEvidence: generic.bootEvidence, isComplete: false, successfulBootGuaranteed: false, secureBootTrustValidated: false)
        let result = GentooCompatibilityProfile.evaluate(genericPlan: planWithAction, osIdentification: os(),
            bootConfiguration: boot, destination: destination(label: "TEST"))
        XCTAssertTrue(result.proposals.isEmpty)
        XCTAssertEqual(result.outcome, .requiredAction)
        XCTAssertTrue(result.requiredActions.contains { $0.id == "unrelated" })
    }

    func testUnsafeVerifiedLabelCannotBeInsertedIntoCorrectionTokens() {
        let boot = analysis(labelDependencies())
        let result = GentooCompatibilityProfile.evaluate(genericPlan: genericPlan(boot, destination: destination(label: "TEST!")),
            osIdentification: os(), bootConfiguration: boot, destination: destination(label: "TEST!"))
        XCTAssertTrue(result.proposals.isEmpty)
        XCTAssertTrue(result.requiredActions.contains { $0.id == "gentoo-destination-label-unsafe" })
    }

    func testAmbiguousTargetTokensAreNotRewritten() {
        let dependency = dependency(path: "boot/grub/grub.cfg", line: 8,
            expression: "search -l First --label=First", type: .filesystemLabel, value: "First")
        let boot = analysis([dependency])
        let result = GentooCompatibilityProfile.evaluate(genericPlan: genericPlan(boot, destination: destination()),
            osIdentification: os(), bootConfiguration: boot, destination: destination())
        XCTAssertTrue(result.proposals.isEmpty)
        XCTAssertTrue(result.requiredActions.contains { $0.id.contains("gentoo-target-unrecognized") })
    }

    func testLiveCDCachedAndAccessibilityTokensPreserveUnrelatedArguments() {
        let expressions = [
            "linux /boot/gentoo root=live:CDLABEL=\(sourceLabel) rd.live.ram=1 quiet",
            "linux /boot/cached root=live:CDLABEL=\(sourceLabel) cached=1",
            "linux /boot/accessibility root=live:CDLABEL=\(sourceLabel) speakup.synth=soft"
        ]
        let dependencies = expressions.enumerated().map { index, expression in
            dependency(path: "boot/grub/grub.cfg", line: index + 1, expression: expression,
                       type: .liveMediaLabel, value: sourceLabel)
        } + (0..<3).map { index in
            dependency(path: "boot/grub/grub.cfg", line: index + 10,
                expression: "search --no-floppy --set=root -l \(sourceLabel)",
                type: .filesystemLabel, value: sourceLabel)
        }
        let boot = analysis(dependencies)
        let result = GentooCompatibilityProfile.evaluate(genericPlan: genericPlan(boot, destination: destination()),
            osIdentification: os(), bootConfiguration: boot, destination: destination())
        XCTAssertEqual(result.proposals.count, 6)
        XCTAssertEqual(Set(result.proposals.map(\.proposedExpression)), ["TEST", "root=live:CDLABEL=TEST"])
        XCTAssertTrue(result.proposals.allSatisfy {
            switch $0.dependencyKind {
            case .grubSearchLabel:
                return $0.recognizedExpression == sourceLabel
            case .kernelLiveCDLabel:
                return $0.recognizedExpression == "root=live:CDLABEL=\(sourceLabel)"
            }
        })
        XCTAssertEqual(result.proposals.filter { $0.dependencyKind == .kernelLiveCDLabel }.count, 3)
        XCTAssertTrue(dependencies[0].originalExpression.contains("rd.live.ram=1"))
        XCTAssertTrue(dependencies[2].originalExpression.contains("speakup.synth=soft"))
    }

    func testSixGentooOccurrencesKeepEvidenceAndProposalsWithOneVerification() {
        let dependencies = [12, 18, 24].flatMap { line in
            [
                dependency(path: "boot/grub/grub.cfg", line: line,
                    expression: "search --no-floppy --set=root -l \(sourceLabel)",
                    type: .filesystemLabel, value: sourceLabel),
                dependency(path: "boot/grub/grub.cfg", line: line + 1,
                    expression: "linux /boot/gentoo root=live:CDLABEL=\(sourceLabel) quiet",
                    type: .liveMediaLabel, value: sourceLabel)
            ]
        }
        let boot = analysis(dependencies)
        let unverified = DestinationVolumeMetadata(filesystemType: "FAT32",
            availableCapacity: 10_000, isReadOnly: false, isInternal: nil, isLocal: true,
            isVolumeRoot: true, supportsCaseSensitiveNames: true, providerStatus: .notConfirmedUbiquitous)
        let metadata = unverified.confirmingBootVisibleLabel("TEST")
        for destination in [unverified, metadata] {
            let generic = genericPlan(boot, destination: destination)
            let plan = GentooCompatibilityProfile.evaluate(genericPlan: generic, osIdentification: os(),
                bootConfiguration: boot, destination: destination)
            let expectedID = "verify-boot-label-\(sourceLabel)"
            XCTAssertEqual(generic.requiredActions.filter { $0.kind == .verifyDestinationLabel }.map(\.id), [expectedID])
            XCTAssertEqual(plan.requiredActions.filter { $0.kind == .verifyDestinationLabel }.map(\.id), [expectedID])
            let evidence = generic.findings.filter { $0.id.hasPrefix("dependency-") }
            XCTAssertEqual(evidence.count, 6)
            XCTAssertEqual(plan.findings.filter { $0.id.hasPrefix("dependency-") }, evidence)
            XCTAssertEqual(generic.requiredActions.filter { $0.id == "verify-external-destination" }.count, 1)
            XCTAssertEqual(plan.requiredActions.filter { $0.id == "verify-external-destination" }.count, 1)
            XCTAssertFalse(plan.isComplete)
            XCTAssertFalse(plan.successfulBootGuaranteed)
            if destination.userConfirmedBootVisibleLabel == nil {
                XCTAssertEqual(plan.outcome, .requiredAction)
                XCTAssertTrue(plan.proposals.isEmpty)
            } else {
                XCTAssertEqual(plan.outcome, .correctionProposalsAvailable)
                XCTAssertEqual(plan.proposals.count, 6)
                XCTAssertEqual(Set(plan.proposals.map { "\($0.path):\($0.lineNumber)" }),
                               Set(dependencies.map { "\($0.sourcePath):\($0.lineNumber)" }))
                XCTAssertTrue(plan.proposals.allSatisfy {
                    $0.destinationLabelProvenance == .userConfirmed &&
                    $0.targetDestinationLabel == "TEST" && $0.verifiedDestinationLabel == nil
                })
                XCTAssertEqual(plan.requiredActions.filter { $0.kind == .updateRecognizedBootDependency }.count, 1)
            }
        }
    }

    func testDistinctUnrecognizedLabelRequirementAndConflictingGentooLabelsStayActionable() {
        let other = dependency(path: "other.cfg", line: 8, expression: "boot=LABEL=OTHER",
            type: .bootLabel, value: "OTHER")
        let metadata = destination(label: nil).confirmingBootVisibleLabel("TEST")
        let boot = analysis(labelDependencies() + [other])
        let result = GentooCompatibilityProfile.evaluate(genericPlan: genericPlan(boot, destination: metadata),
            osIdentification: os(), bootConfiguration: boot, destination: metadata)
        XCTAssertEqual(result.proposals.count, 2)
        XCTAssertEqual(result.requiredActions.filter { $0.kind == .verifyDestinationLabel }.map(\.id),
                       ["verify-boot-label-\(sourceLabel)", "verify-boot-label-OTHER"])

        let conflicting = dependency(path: "grub.cfg", line: 21, expression: "search -l OTHER",
            type: .filesystemLabel, value: "OTHER")
        let conflictBoot = analysis(labelDependencies() + [conflicting])
        let conflict = GentooCompatibilityProfile.evaluate(genericPlan: genericPlan(conflictBoot, destination: metadata),
            osIdentification: os(), bootConfiguration: conflictBoot, destination: metadata)
        XCTAssertEqual(conflict.outcome, .requiredAction)
        XCTAssertTrue(conflict.proposals.isEmpty)
        XCTAssertEqual(conflict.requiredActions.filter { $0.kind == .verifyDestinationLabel }.map(\.id),
                       ["verify-boot-label-\(sourceLabel)", "verify-boot-label-OTHER"])
        XCTAssertTrue(conflict.requiredActions.contains { $0.id == "gentoo-label-unresolved" })
    }

    func testUnrelatedVerificationDoesNotSuppressGentooVerificationFallback() {
        let boot = analysis(labelDependencies())
        let unverified = destination(label: nil)
        let other = CompatibilityRequiredAction(id: "unrelated-label-safety", kind: .verifyDestinationLabel,
            description: "Retain an unrelated label requirement.", path: nil, expression: nil)
        for metadata in [unverified, unverified.confirmingBootVisibleLabel("TEST"),
                         unverified.confirmingBootVisibleLabel("TEST!"),
                         unverified.confirmingBootVisibleLabel("LABEL-TOO-LONG")] {
            let base = genericPlan(boot, destination: metadata)
            let partial = CompatibilityPlan(outcome: base.outcome, requiredStorageBytes: base.requiredStorageBytes,
                findings: base.findings, requiredActions: base.requiredActions.filter {
                    $0.id != "verify-boot-label-\(sourceLabel)"
                } + [other], bootEvidence: base.bootEvidence, isComplete: false,
                successfulBootGuaranteed: false, secureBootTrustValidated: false)
            let result = GentooCompatibilityProfile.evaluate(genericPlan: partial, osIdentification: os(),
                bootConfiguration: boot, destination: metadata)
            XCTAssertEqual(result.requiredActions.filter { $0.id == "verify-boot-label-\(sourceLabel)" }.count, 1)
            XCTAssertTrue(result.requiredActions.contains(other))
            XCTAssertFalse(result.isComplete)
            if metadata.userConfirmedBootVisibleLabel == "TEST!" {
                XCTAssertTrue(result.proposals.isEmpty)
                XCTAssertTrue(result.requiredActions.contains { $0.id == "gentoo-destination-label-unsafe" })
            } else if metadata.userConfirmedBootVisibleLabel == "LABEL-TOO-LONG" {
                XCTAssertTrue(result.proposals.isEmpty)
                XCTAssertTrue(result.requiredActions.contains { $0.id == "gentoo-fat32-label-invalid" })
            }
        }
    }

    func testVerifiedGentooProposalsRemoveOnlyCoveredMismatchActions() {
        let relevant = labelDependencies()
        let unrelated = [
            dependency(path: "other.cfg", line: 3, expression: "boot=LABEL=\(sourceLabel)",
                       type: .bootLabel, value: sourceLabel),
            dependency(path: "other.cfg", line: 4, expression: "inst.stage2=hd:LABEL=OTHER",
                       type: .stage2Label, value: "OTHER"),
            dependency(path: "grub.cfg", line: 5, expression: "chainloader /missing.efi",
                       type: .fileExistence, value: "/missing.efi")
        ]
        let boot = analysis(relevant + unrelated)
        let metadata = destination(label: "TEST")
        let generic = genericPlan(boot, destination: metadata)
        let result = GentooCompatibilityProfile.evaluate(genericPlan: generic, osIdentification: os(),
            bootConfiguration: boot, destination: metadata)

        XCTAssertEqual(result.outcome, .correctionProposalsAvailable)
        XCTAssertEqual(result.proposals.count, 2)
        XCTAssertTrue(result.proposals.allSatisfy { $0.verifiedDestinationLabel == "TEST" })
        let correctedIDs = Set(relevant.map {
            "dependency-\($0.sourcePath)-\($0.lineNumber)-\($0.type.rawValue)-\($0.literalValue ?? "")"
        })
        XCTAssertEqual(generic.requiredActions.filter { correctedIDs.contains($0.id) }.count, 2)
        XCTAssertTrue(result.requiredActions.allSatisfy { !correctedIDs.contains($0.id) })
        for action in generic.requiredActions where !correctedIDs.contains(action.id) {
            XCTAssertTrue(result.requiredActions.contains(action))
        }
        XCTAssertEqual(result.requiredActions.filter { $0.kind == .resolveBootDependency }.count, 3)
        XCTAssertTrue(result.requiredActions.allSatisfy { $0.kind != .verifyDestinationLabel })
        XCTAssertEqual(result.requiredActions.filter { $0.kind == .updateRecognizedBootDependency }.count, 1)
        XCTAssertFalse(result.successfulBootGuaranteed)
    }

    func testMatchingUserConfirmedLabelStillRequiresIndependentVerification() {
        let boot = analysis(labelDependencies())
        let metadata = destination(label: nil, filesystem: "exFAT").confirmingBootVisibleLabel(sourceLabel)
        let result = GentooCompatibilityProfile.evaluate(genericPlan: genericPlan(boot, destination: metadata),
            osIdentification: os(), bootConfiguration: boot, destination: metadata)

        XCTAssertEqual(result.outcome, .matchingLabels)
        XCTAssertTrue(result.proposals.isEmpty)
        XCTAssertEqual(result.requiredActions.filter { $0.kind == .verifyDestinationLabel }.map(\.id),
                       ["verify-boot-label-\(sourceLabel)"])
        XCTAssertFalse(result.isComplete)
        XCTAssertFalse(result.successfulBootGuaranteed)
    }

    func testCancellationPropagatesWithoutProducingProposals() {
        let token = InspectionCancellationToken(); token.cancel()
        let boot = analysis(labelDependencies())
        let destination = destination(label: "TEST")
        let plan = GentooCompatibilityProfile.evaluate(genericPlan: genericPlan(boot, destination: destination),
            osIdentification: os(), bootConfiguration: boot, destination: destination, cancellation: token)
        XCTAssertEqual(plan.outcome, .cancelled)
        XCTAssertTrue(plan.proposals.isEmpty)
    }
}
