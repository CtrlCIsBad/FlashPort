import XCTest
@testable import FlashPort

final class CompatibilityEngineTests: XCTestCase {
    private func destination(filesystem: String? = "FAT32", capacity: UInt64? = 10_000,
                            maximumFile: UInt64? = nil, readOnly: Bool? = false,
                            caseSensitive: Bool? = true, provider: DestinationProviderStatus = .notConfirmedUbiquitous,
                            label: String? = "TEST", root: Bool? = true) -> DestinationVolumeMetadata {
        DestinationVolumeMetadata(filesystemType: filesystem, availableCapacity: capacity,
                                  reportedMaximumFileSize: maximumFile, isReadOnly: readOnly,
                                  isInternal: false, isLocal: true,
                                  isVolumeRoot: root, supportsCaseSensitiveNames: caseSensitive,
                                  providerStatus: provider, verifiedBootVisibleLabel: label)
    }

    private func source(_ entries: [CompatibilitySourceEntry], status: ISOFilesystemReadStatus = .success,
                        degraded: Bool = false) -> CompatibilitySourceInventory {
        CompatibilitySourceInventory(filesystem: .iso9660(view: .rockRidge), enumerationStatus: status,
                                     entries: entries, isViewDegraded: degraded,
                                     viewDiagnostics: degraded ? ["Rock Ridge view incomplete"] : [])
    }

    private var emptyBoot: BootConfigurationAnalysis {
        BootConfigurationAnalysis(dependencies: [], issues: [], filesScanned: 1, bytesRead: 0,
                                  limitsExceeded: [], isPotentialOnly: true, isComplete: true)
    }

    private func efiCandidate(architecture: EFIArchitecture = .x64, mismatch: Bool = false,
                              path: String = "EFI/BOOT/BOOTX64.EFI",
                              imageKind: EFIImageKind = .application) -> EFIBootCandidate {
        let pe = EFIPEValidation(isValidPE: true, status: .success, imageKind: imageKind,
                                 architecture: architecture, machine: 0x8664, subsystem: 10,
                                 optionalHeaderMagic: 0x20b, message: "validated")
        return EFIBootCandidate(path: path, isRemovableMediaPath: true, elToritoEntry: nil,
                                peValidation: pe, filenameArchitecture: .x64, architectureMismatch: mismatch,
                                isAmbiguousPathMatch: false, evidenceKind: .removableMediaPath,
                                failureStatus: nil, failureMessage: nil)
    }

    private var opticalBIOS: ElToritoAnalysis {
        ElToritoAnalysis(entries: [ElToritoBootEntry(platform: .x86, systemType: 0, bootableFlagSet: true,
            emulation: .none, loadSegment: 0, sectorCount: 4, imageLBA: 30, catalogEntryOffset: 32, isInitialEntry: true)],
            status: .success, message: nil)
    }

    func testKnownEvidenceProducesCandidateWithoutGuaranteeingBootOrSecureBoot() {
        let plan = CompatibilityEngine.evaluate(.init(
            source: source([.init(path: "kernel", kind: .regularFile, logicalSize: 400),
                             .init(path: "EFI/BOOT/BOOTX64.EFI", kind: .regularFile, logicalSize: 600)]),
            elTorito: opticalBIOS, efiCandidates: [efiCandidate()], efiDiscoveryStatus: .success,
            bootConfiguration: emptyBoot,
            osIdentification: OSIdentificationResult(family: .unknown, distribution: .unknown, version: nil,
                confidence: .low, supportingEvidence: [], conflictingEvidence: [], isComplete: true, issues: []),
            destination: destination(root: true)))
        XCTAssertEqual(plan.outcome, .compatibleCandidate)
        XCTAssertEqual(plan.requiredStorageBytes, 1_000)
        XCTAssertFalse(plan.successfulBootGuaranteed)
        XCTAssertFalse(plan.secureBootTrustValidated)
        XCTAssertTrue(plan.findings.contains { $0.id == "optical-only" })
    }

    func testUnknownOSAloneDoesNotMakeImageUnsupported() {
        let plan = CompatibilityEngine.evaluate(.init(source: source([]), elTorito: opticalBIOS,
            efiCandidates: [efiCandidate()], bootConfiguration: emptyBoot,
            osIdentification: OSIdentificationResult(family: .unknown, distribution: .unknown, version: nil,
                confidence: .low, supportingEvidence: [], conflictingEvidence: [], isComplete: true, issues: []),
            destination: destination()))
        XCTAssertNotEqual(plan.outcome, .unsupported)
        XCTAssertTrue(plan.findings.contains { $0.id == "os-unknown" })
    }

    func testIncompleteBootAndOSAnalyzerStatusesPropagateIntoCompatibilityPlan() {
        let unknown = OSIdentificationResult(family: .unknown, distribution: .unknown, version: nil,
            confidence: .low, supportingEvidence: [], conflictingEvidence: [], isComplete: true, issues: [])
        let plan = CompatibilityEngine.evaluate(.init(
            source: source([.init(path: "EFI/BOOT/BOOTX64.EFI", kind: .regularFile, logicalSize: 10)]),
            elTorito: opticalBIOS, efiCandidates: [efiCandidate()], efiDiscoveryStatus: .success,
            bootConfiguration: emptyBoot, osIdentification: unknown,
            bootConfigurationStatus: .ioFailure, osIdentificationStatus: .incomplete,
            destination: destination(root: true)))

        XCTAssertFalse(plan.isComplete)
        XCTAssertEqual(plan.outcome, .unverified)
        XCTAssertTrue(plan.findings.contains { $0.id.hasPrefix("boot-config-status-") })
        XCTAssertTrue(plan.findings.contains { $0.id.hasPrefix("os-identification-status-") })
        XCTAssertTrue(plan.findings.contains { $0.id == "os-unknown" }, "A successfully returned unknown OS remains generic evidence.")
    }

    func testOpticalEvidenceDoesNotEstablishUSBCompatibility() {
        let plan = CompatibilityEngine.evaluate(.init(source: source([]), elTorito: opticalBIOS,
            bootConfiguration: emptyBoot, destination: destination()))
        XCTAssertEqual(plan.outcome, .unverified)
        XCTAssertTrue(plan.findings.contains { $0.id == "optical-only" })
        XCTAssertTrue(plan.findings.contains { $0.id == "usb-evidence-unverified" })
    }

    func testIncompleteAndDegradedEnumerationRemainUnverifiedOrActionRequired() {
        let plan = CompatibilityEngine.evaluate(.init(source: source([
            .init(path: "EFI/BOOT/BOOTX64.EFI", kind: .regularFile, logicalSize: 0)], status: .incomplete, degraded: true),
            elTorito: opticalBIOS, efiCandidates: [efiCandidate()], bootConfiguration: emptyBoot,
            destination: destination()))
        XCTAssertEqual(plan.outcome, .unverified)
        XCTAssertNotEqual(plan.outcome, .unsupported)
        XCTAssertFalse(plan.isComplete)
        XCTAssertTrue(plan.findings.contains { $0.id == "degraded-view" })
    }

    func testLogicalStorageOverflowIsInvalidAndNeverWraps() {
        let plan = CompatibilityEngine.evaluate(.init(source: source([
            .init(path: "a", kind: .regularFile, logicalSize: UInt64.max),
            .init(path: "b", kind: .regularFile, logicalSize: 1)]), elTorito: opticalBIOS,
            efiCandidates: [efiCandidate()], bootConfiguration: emptyBoot, destination: destination()))
        XCTAssertEqual(plan.outcome, .invalidImage)
        XCTAssertNil(plan.requiredStorageBytes)
        XCTAssertTrue(plan.findings.contains { $0.id == "size-overflow" })
    }

    func testFAT32PerFileLimitAndWindowsWIMActionAreReported() {
        let plan = CompatibilityEngine.evaluate(.init(source: source([
            .init(path: "sources/install.wim", kind: .regularFile, logicalSize: 4_294_967_296),
            .init(path: "EFI/BOOT/BOOTX64.EFI", kind: .regularFile, logicalSize: 0)]),
            elTorito: opticalBIOS, efiCandidates: [efiCandidate()], bootConfiguration: emptyBoot,
            osIdentification: OSIdentificationResult(family: .windows, distribution: .windows, version: nil,
                confidence: .high, supportingEvidence: [], conflictingEvidence: [], isComplete: true, issues: []),
            destination: destination(capacity: 5_000_000_000, root: true)))
        XCTAssertTrue(plan.requiredActions.contains { $0.kind == .handleOversizedFile && $0.description.contains("splitting") })
        XCTAssertTrue(plan.findings.contains { $0.kind == .fileSizeLimit })
    }

    func testGenericFATAndExFATFirmwareAssessmentRemainDistinct() {
        for filesystem in ["FAT32", "msdos", "exFAT"] {
            let plan = CompatibilityEngine.evaluate(.init(
                source: source([
                    .init(path: "EFI/BOOT/BOOTX64.EFI",
                          kind: .regularFile, logicalSize: 600)
                ]),
                elTorito: opticalBIOS,
                efiCandidates: [efiCandidate()],
                efiDiscoveryStatus: .success,
                bootConfiguration: emptyBoot,
                osIdentification: OSIdentificationResult(
                    family: .unknown, distribution: .unknown,
                    version: nil, confidence: .low,
                    supportingEvidence: [], conflictingEvidence: [],
                    isComplete: true, issues: []),
                destination: destination(
                    filesystem: filesystem,
                    maximumFile: 4_294_967_295)))

            XCTAssertEqual(plan.findings.contains {
                $0.id == "destination-firmware-fs-unverified"
            }, filesystem == "exFAT")

            XCTAssertFalse(plan.successfulBootGuaranteed)
            XCTAssertFalse(plan.secureBootTrustValidated)
        }
    }

    func testEffectiveDestinationFileLimitRetainsReportedAndDerivedProvenance() {
        let metadata = DestinationVolumeMetadata(filesystemType: "FAT32", reportedMaximumFileSize: 5_000_000_000)
        XCTAssertEqual(metadata.filesystemKind, .fat32)
        XCTAssertEqual(metadata.effectiveMaximumFileSize, 4_294_967_295)
        XCTAssertEqual(metadata.effectiveMaximumFileSizeProvenance, .reportedAndDerived)

        let reportedOnly = DestinationVolumeMetadata(filesystemType: "exFAT", reportedMaximumFileSize: 9_000_000_000)
        XCTAssertEqual(reportedOnly.effectiveMaximumFileSize, 9_000_000_000)
        XCTAssertEqual(reportedOnly.effectiveMaximumFileSizeProvenance, .reported)
    }

    func testReadOnlyUnknownCapacityAndUnknownFilesystemRequireAction() {
        let plan = CompatibilityEngine.evaluate(.init(source: source([]), elTorito: opticalBIOS,
            efiCandidates: [efiCandidate()], bootConfiguration: emptyBoot,
            destination: destination(filesystem: nil, capacity: nil, readOnly: true, provider: .unavailable, label: nil)))
        XCTAssertEqual(plan.outcome, .actionRequired)
        XCTAssertTrue(plan.requiredActions.contains { $0.kind == .chooseSuitableFilesystem })
        XCTAssertTrue(plan.requiredActions.contains { $0.kind == .provideCapacityInformation })
        XCTAssertTrue(plan.findings.contains { $0.id == "destination-read-only" })
        XCTAssertTrue(plan.findings.contains { $0.id == "provider-volume-context" })
    }

    func testProviderBackingAndReportedNamesAreNotUsedAsVerifiedLabels() {
        let metadata = DestinationVolumeMetadata(filesystemType: "FAT32", volumeName: "Pretty Name",
            localizedName: "Visible Name", availableCapacity: 10_000, isReadOnly: false,
            providerStatus: .confirmedUbiquitous)
        let boot = BootConfigurationAnalysis(dependencies: [.init(sourcePath: "grub.cfg", lineNumber: 2,
            originalExpression: "search -l Required", type: .filesystemLabel, literalValue: "Required", resolution: .literal)],
            issues: [], filesScanned: 1, bytesRead: 20, limitsExceeded: [], isPotentialOnly: true, isComplete: true)
        let plan = CompatibilityEngine.evaluate(.init(source: source([]), elTorito: opticalBIOS,
            efiCandidates: [efiCandidate()], bootConfiguration: boot, destination: metadata))
        XCTAssertNil(metadata.verifiedBootVisibleLabel)
        XCTAssertTrue(plan.requiredActions.contains { $0.kind == .verifyDestinationLabel })
        XCTAssertTrue(plan.findings.contains { $0.id == "provider-volume-context" })
        XCTAssertEqual(plan.outcome, .actionRequired)
        XCTAssertNotEqual(plan.outcome, .adaptableCandidate)
    }

    func testRepeatedUnverifiedLabelRequirementsShareActionsButKeepIndividualFindings() {
        let requiredLabel = "Gentoo-amd64-20261217"
        let dependencies = (0..<3).flatMap { index -> [BootConfigurationDependency] in
            [
                .init(sourcePath: "boot/grub/grub.cfg", lineNumber: index * 2 + 1,
                      originalExpression: "search -l \(requiredLabel)", type: .filesystemLabel,
                      literalValue: requiredLabel, resolution: .literal),
                .init(sourcePath: "boot/grub/grub.cfg", lineNumber: index * 2 + 2,
                      originalExpression: "linux /boot/gentoo root=live:CDLABEL=\(requiredLabel)",
                      type: .liveMediaLabel, literalValue: requiredLabel, resolution: .literal)
            ]
        } + [
            .init(sourcePath: "other.cfg", lineNumber: 1, originalExpression: "boot=LABEL=Other",
                  type: .bootLabel, literalValue: "Other", resolution: .literal),
            .init(sourcePath: "other.cfg", lineNumber: 2, originalExpression: "inst.stage2=hd:LABEL=other",
                  type: .stage2Label, literalValue: "other", resolution: .literal),
            .init(sourcePath: "other.cfg", lineNumber: 3, originalExpression: "search -l $label",
                  type: .filesystemLabel, literalValue: nil, resolution: .dynamic)
        ]
        let boot = BootConfigurationAnalysis(dependencies: dependencies, issues: [],
            filesScanned: 2, bytesRead: 300, limitsExceeded: [], isPotentialOnly: true, isComplete: false)
        let metadata = DestinationVolumeMetadata(filesystemType: "FAT32", volumeName: requiredLabel,
            availableCapacity: 10_000, isReadOnly: false, isVolumeRoot: true,
            supportsCaseSensitiveNames: true, providerStatus: .notConfirmedUbiquitous)
            .confirmingBootVisibleLabel("TEST")
        let plan = CompatibilityEngine.evaluate(.init(source: source([]), bootConfiguration: boot,
            destination: metadata))

        let verification = plan.requiredActions.filter { $0.kind == .verifyDestinationLabel }
        XCTAssertEqual(verification.map(\.id), ["verify-boot-label-\(requiredLabel)",
            "verify-boot-label-Other", "verify-boot-label-other"])
        XCTAssertTrue(verification.allSatisfy { $0.path == nil && $0.expression == nil })
        XCTAssertTrue(verification.first?.description.contains(requiredLabel) == true)
        let evidence = plan.findings.filter { $0.id.hasPrefix("dependency-") }
        XCTAssertEqual(evidence.count, dependencies.count)
        for dependency in dependencies {
            let id = "dependency-\(dependency.sourcePath)-\(dependency.lineNumber)-\(dependency.type.rawValue)-\(dependency.literalValue ?? String(describing: dependency.resolution))"
            XCTAssertTrue(evidence.contains {
                $0.id == id && $0.path == dependency.sourcePath &&
                $0.expression == dependency.originalExpression && $0.disposition == .requiredAction
            })
        }
        XCTAssertTrue(plan.requiredActions.contains { $0.id == "verify-external-destination" })
        XCTAssertTrue(plan.requiredActions.contains {
            $0.kind == .resolveBootDependency && $0.expression == "search -l $label"
        })
        XCTAssertNil(metadata.verifiedBootVisibleLabel)
        XCTAssertEqual(plan.outcome, .actionRequired)
        XCTAssertFalse(plan.isComplete)
        XCTAssertFalse(plan.successfulBootGuaranteed)
    }

    func testVerifiedLabelMismatchActionsAndFATSafetyRemainSeparate() {
        let dependencies: [BootConfigurationDependency] = [
            .init(sourcePath: "grub.cfg", lineNumber: 1, originalExpression: "search -l LIVE",
                  type: .filesystemLabel, literalValue: "LIVE", resolution: .literal),
            .init(sourcePath: "grub.cfg", lineNumber: 2, originalExpression: "linux /kernel root=live:CDLABEL=LIVE",
                  type: .liveMediaLabel, literalValue: "LIVE", resolution: .literal)
        ]
        let boot = BootConfigurationAnalysis(dependencies: dependencies, issues: [], filesScanned: 1,
            bytesRead: 100, limitsExceeded: [], isPotentialOnly: true, isComplete: true)
        let plan = CompatibilityEngine.evaluate(.init(source: source([]), bootConfiguration: boot,
            destination: destination(label: "LABEL-TOO-LONG")))

        XCTAssertEqual(plan.requiredActions.filter { $0.kind == .verifyDestinationLabel }.map(\.id),
                       ["fat32-label-too-long"])
        XCTAssertEqual(plan.requiredActions.filter { $0.kind == .resolveBootDependency }.map(\.id),
                       ["dependency-grub.cfg-1-filesystemLabel-LIVE",
                        "dependency-grub.cfg-2-liveMediaLabel-LIVE"])
        XCTAssertEqual(plan.findings.filter { $0.id.hasPrefix("dependency-") }.count, 2)
        XCTAssertEqual(plan.outcome, .actionRequired)
        XCTAssertFalse(plan.successfulBootGuaranteed)
    }

    func testArchitectureMismatchAndCaseInsensitivePathCollisionAreActionable() {
        let plan = CompatibilityEngine.evaluate(.init(source: source([
            .init(path: "EFI/BOOT/BOOTX64.EFI", kind: .regularFile, logicalSize: 10),
            .init(path: "efi/boot/bootx64.efi", kind: .regularFile, logicalSize: 10)]),
            elTorito: opticalBIOS, efiCandidates: [efiCandidate(architecture: .arm64, mismatch: true)],
            bootConfiguration: emptyBoot, destination: destination(caseSensitive: false)))
        XCTAssertTrue(plan.findings.contains { $0.kind == .pathCollision })
        XCTAssertTrue(plan.findings.contains { $0.kind == .efiArchitecture })
        XCTAssertTrue(plan.requiredActions.contains { $0.kind == .resolvePathCollision })
    }

    func testEFIPathAndValidPEDriverAreNotTreatedAsApplicationEvidence() {
        let plan = CompatibilityEngine.evaluate(.init(source: source([
            .init(path: "EFI/BOOT/BOOTX64.EFI", kind: .regularFile, logicalSize: 32)]), elTorito: opticalBIOS,
            efiCandidates: [efiCandidate(imageKind: .bootServiceDriver)], bootConfiguration: emptyBoot,
            destination: destination()))
        XCTAssertTrue(plan.findings.contains { $0.id == "efi-candidate-not-application-0" })
        XCTAssertFalse(plan.isComplete)
        XCTAssertEqual(plan.outcome, .unverified)
    }

    func testLiteralKernelInitrdEFIPathsAndDeviceIdentifiersAreEvaluated() {
        let boot = BootConfigurationAnalysis(dependencies: [
            .init(sourcePath: "grub.cfg", lineNumber: 1, originalExpression: "linux /boot/vmlinuz",
                  type: .kernelPath, literalValue: "/boot/vmlinuz", resolution: .literal),
            .init(sourcePath: "grub.cfg", lineNumber: 2, originalExpression: "initrd /boot/initrd",
                  type: .initrdPath, literalValue: "/boot/initrd", resolution: .literal),
            .init(sourcePath: "grub.cfg", lineNumber: 3, originalExpression: "efi /EFI/BOOT/BOOTX64.EFI",
                  type: .efiPath, literalValue: "/EFI/BOOT/BOOTX64.EFI", resolution: .literal),
            .init(sourcePath: "grub.cfg", lineNumber: 4, originalExpression: "root=PARTUUID=abc",
                  type: .partitionUUID, literalValue: "abc", resolution: .literal),
            .init(sourcePath: "grub.cfg", lineNumber: 5, originalExpression: "root=/dev/sda2",
                  type: .rootDevice, literalValue: "/dev/sda2", resolution: .literal)
        ], issues: [], filesScanned: 1, bytesRead: 120, limitsExceeded: [], isPotentialOnly: true, isComplete: true)
        let plan = CompatibilityEngine.evaluate(.init(source: source([
            .init(path: "boot/vmlinuz", kind: .regularFile, logicalSize: 200),
            .init(path: "boot/initrd", kind: .regularFile, logicalSize: 300),
            .init(path: "EFI/BOOT/BOOTX64.EFI", kind: .regularFile, logicalSize: 500)]),
            elTorito: opticalBIOS, efiCandidates: [efiCandidate()], bootConfiguration: boot,
            destination: destination()))
        XCTAssertTrue(plan.findings.contains { $0.message.contains("Referenced source path /boot/vmlinuz is present") })
        XCTAssertTrue(plan.findings.contains { $0.message.contains("Referenced source path /boot/initrd is present") })
        XCTAssertTrue(plan.findings.contains { $0.message.contains("Referenced source path /EFI/BOOT/BOOTX64.EFI is present") })
        XCTAssertEqual(plan.findings.filter { $0.id.contains("partitionUUID") || $0.id.contains("rootDevice") }.count, 2)
        XCTAssertEqual(plan.requiredActions.filter { $0.kind == .resolveBootDependency }.count, 2)
    }

    func testVolumeAndDeviceTraitsAreReportedWithoutUSBOrWriteClaims() {
        let metadata = DestinationVolumeMetadata(filesystemType: "FAT32", availableCapacity: 10_000,
            isReadOnly: false, isInternal: true, isRemovable: true, isLocal: true, isVolumeRoot: true,
            supportsCaseSensitiveNames: false, providerStatus: .notConfirmedUbiquitous,
            verifiedBootVisibleLabel: "TEST")
        let plan = CompatibilityEngine.evaluate(.init(source: source([]), elTorito: opticalBIOS,
            efiCandidates: [efiCandidate()], bootConfiguration: emptyBoot, destination: metadata))
        XCTAssertTrue(plan.findings.contains { $0.id == "volume-root" })
        XCTAssertTrue(plan.findings.contains { $0.message.contains("does not establish that it is USB") })
        XCTAssertTrue(plan.findings.contains { $0.message.contains("not reported read-only") && $0.message.contains("does not establish") })
        XCTAssertTrue(plan.findings.contains { $0.message.contains("internal-bus volume") })
        XCTAssertTrue(plan.findings.contains { $0.id == "destination-local" })
    }

    func testUnsupportedEntryTypesAndBootDependenciesAreNotSilentlyAccepted() {
        let boot = BootConfigurationAnalysis(dependencies: [
            .init(sourcePath: "grub.cfg", lineNumber: 5, originalExpression: "linux /missing root=UUID=abc",
                  type: .kernelPath, literalValue: "/missing", resolution: .literal),
            .init(sourcePath: "grub.cfg", lineNumber: 5, originalExpression: "root=UUID=abc",
                  type: .filesystemUUID, literalValue: "abc", resolution: .literal),
            .init(sourcePath: "grub.cfg", lineNumber: 8, originalExpression: "source $next",
                  type: .configurationReference, literalValue: nil, resolution: .dynamic)],
            issues: [], filesScanned: 1, bytesRead: 40, limitsExceeded: [], isPotentialOnly: true, isComplete: false)
        let plan = CompatibilityEngine.evaluate(.init(source: source([
            .init(path: "unsafe", kind: .symbolicLink, logicalSize: 12)]), elTorito: opticalBIOS,
            efiCandidates: [efiCandidate()], bootConfiguration: boot, destination: destination()))
        XCTAssertEqual(plan.outcome, .unsupported)
        XCTAssertTrue(plan.findings.contains { $0.kind == .unsupportedEntry })
        XCTAssertTrue(plan.findings.contains { $0.kind == .bootDependency && $0.disposition == .requiredAction })
    }

    func testCancellationIsReturnedAsCancelledOutcome() {
        let token = InspectionCancellationToken(); token.cancel()
        let plan = CompatibilityEngine.evaluate(.init(source: source([]), destination: destination()), cancellation: token)
        XCTAssertEqual(plan.outcome, .cancelled)
    }

    func testExplicitNonRootRequiresActionAndUnknownRootIsUnverified() {
        let nonRoot = CompatibilityEngine.evaluate(.init(source: source([]), destination: destination(root: false)))
        XCTAssertEqual(nonRoot.outcome, .actionRequired)
        XCTAssertTrue(nonRoot.requiredActions.contains { $0.id == "select-volume-root" })
        let unknown = CompatibilityEngine.evaluate(.init(source: source([]), destination: destination(root: nil)))
        XCTAssertEqual(unknown.outcome, .unverified)
        XCTAssertTrue(unknown.findings.contains { $0.id == "volume-root-unknown" })
        XCTAssertFalse(unknown.requiredActions.contains { $0.id == "select-volume-root" })
    }

    func testInternalNonlocalAndProviderUncertainDestinationsCannotBeCompatible() {
        for metadata in [
            DestinationVolumeMetadata(filesystemType: "FAT32", availableCapacity: 10_000, isReadOnly: false,
                isInternal: true, isLocal: true, isVolumeRoot: true, providerStatus: .notConfirmedUbiquitous),
            DestinationVolumeMetadata(filesystemType: "FAT32", availableCapacity: 10_000, isReadOnly: false,
                isInternal: false, isLocal: false, isVolumeRoot: true, providerStatus: .notConfirmedUbiquitous),
            DestinationVolumeMetadata(filesystemType: "FAT32", availableCapacity: 10_000, isReadOnly: false,
                isInternal: false, isLocal: true, isVolumeRoot: true, providerStatus: .confirmedUbiquitous)
        ] {
            let plan = CompatibilityEngine.evaluate(.init(source: source([]), destination: metadata))
            XCTAssertNotEqual(plan.outcome, .compatibleCandidate)
            XCTAssertNotEqual(plan.outcome, .adaptableCandidate)
        }
    }

    func testKernelPathMentionAloneDoesNotEstablishUSBBIOSEvidence() {
        let boot = BootConfigurationAnalysis(dependencies: [
            .init(sourcePath: "grub.cfg", lineNumber: 1, originalExpression: "linux /boot/vmlinuz",
                  type: .kernelPath, literalValue: "/boot/vmlinuz", resolution: .literal)
        ], issues: [], filesScanned: 1, bytesRead: 20, limitsExceeded: [], isPotentialOnly: true, isComplete: true)
        let plan = CompatibilityEngine.evaluate(.init(source: source([
            .init(path: "boot/vmlinuz", kind: .regularFile, logicalSize: 1)]),
            bootConfiguration: boot, destination: destination(root: true)))
        XCTAssertFalse(plan.bootEvidence.contains { evidence in
            if case .usbBIOSConfiguration = evidence { return true }
            return false
        })
        XCTAssertTrue(plan.findings.contains { $0.id == "usb-evidence-unverified" })
    }

    func testIncompleteFailedUnsupportedMalformedAndDegradedInventoriesHaveNoCompleteSize() {
        for status in [ISOFilesystemReadStatus.incomplete, .ioFailure, .unsupported, .malformed] {
            let plan = CompatibilityEngine.evaluate(.init(source: source([
                .init(path: "partial", kind: .regularFile, logicalSize: 10)], status: status), destination: destination(root: true)))
            XCTAssertNil(plan.requiredStorageBytes)
            XCTAssertFalse(plan.findings.contains { $0.message.contains("Logical source files total 10 bytes") })
        }
        let degraded = CompatibilityEngine.evaluate(.init(source: source([
            .init(path: "partial", kind: .regularFile, logicalSize: 10)], degraded: true), destination: destination(root: true)))
        XCTAssertNil(degraded.requiredStorageBytes)
    }

    func testPathCollisionRequiresResolutionAndCannotBeAdaptable() {
        let plan = CompatibilityEngine.evaluate(.init(source: source([
            .init(path: "A", kind: .regularFile, logicalSize: 1), .init(path: "a", kind: .regularFile, logicalSize: 1)]),
            destination: destination(caseSensitive: false, root: true)))
        XCTAssertEqual(plan.outcome, .actionRequired)
        XCTAssertTrue(plan.requiredActions.contains { $0.kind == .resolvePathCollision })
    }

    func testPathDependenciesRequireExpectedEntryTypesAndRootIsExplicit() {
        let boot = BootConfigurationAnalysis(dependencies: [
            .init(sourcePath: "grub.cfg", lineNumber: 1, originalExpression: "linux /dir",
                  type: .kernelPath, literalValue: "/dir", resolution: .literal),
            .init(sourcePath: "grub.cfg", lineNumber: 2, originalExpression: "rd.live.dir=/",
                  type: .liveDirectory, literalValue: "/", resolution: .literal),
            .init(sourcePath: "grub.cfg", lineNumber: 3, originalExpression: "initrd /dir",
                  type: .initrdPath, literalValue: "/dir", resolution: .literal),
            .init(sourcePath: "grub.cfg", lineNumber: 4, originalExpression: "efi /dir",
                  type: .efiPath, literalValue: "/dir", resolution: .literal),
            .init(sourcePath: "grub.cfg", lineNumber: 5, originalExpression: "rd.live.squashimg=/dir",
                  type: .squashImage, literalValue: "/dir", resolution: .literal),
            .init(sourcePath: "grub.cfg", lineNumber: 6, originalExpression: "rd.live.dir=/file",
                  type: .liveDirectory, literalValue: "/file", resolution: .literal)
        ], issues: [], filesScanned: 1, bytesRead: 20, limitsExceeded: [], isPotentialOnly: true, isComplete: true)
        let plan = CompatibilityEngine.evaluate(.init(source: source([
            .init(path: "dir", kind: .directory, logicalSize: 0),
            .init(path: "file", kind: .regularFile, logicalSize: 1)]), bootConfiguration: boot, destination: destination(root: true)))
        XCTAssertEqual(plan.findings.filter { $0.message.contains("entry type does not match") }.count, 5)
        XCTAssertTrue(plan.findings.contains { $0.message.contains("filesystem root") })
    }

    func testEFIPathRequiresRealUniqueRegularInventoryEntryAndRemovablePathEvidence() {
        let noInventory = CompatibilityEngine.evaluate(.init(source: source([]), efiCandidates: [efiCandidate()],
            bootConfiguration: emptyBoot, destination: destination(root: true)))
        XCTAssertFalse(noInventory.bootEvidence.contains { evidence in
            if case .usbRemovableEFIPath = evidence { return true }
            return false
        })
        let nonRemovable = EFIBootCandidate(path: "EFI/BOOT/BOOTX64.EFI", isRemovableMediaPath: false,
            elToritoEntry: nil, peValidation: nil, filenameArchitecture: .x64, architectureMismatch: false,
            isAmbiguousPathMatch: false, evidenceKind: .removableMediaPath, failureStatus: nil, failureMessage: nil)
        let plan = CompatibilityEngine.evaluate(.init(source: source([
            .init(path: "EFI/BOOT/BOOTX64.EFI", kind: .regularFile, logicalSize: 20)]), efiCandidates: [nonRemovable],
            bootConfiguration: emptyBoot, destination: destination(root: true)))
        XCTAssertFalse(plan.bootEvidence.contains { evidence in
            if case .usbRemovableEFIPath = evidence { return true }
            return false
        })
    }

    func testOnlyRecognizedWindowsInstallWIMGetsSplittingRecommendation() {
        let os = OSIdentificationResult(family: .windows, distribution: .windows, version: nil,
            confidence: .high, supportingEvidence: [], conflictingEvidence: [], isComplete: true, issues: [])
        let files = ["sources/install.esd", "sources/install.swm", "other.wim"].map {
            CompatibilitySourceEntry(path: $0, kind: .regularFile, logicalSize: 4_294_967_296)
        }
        let plan = CompatibilityEngine.evaluate(.init(source: source(files), osIdentification: os,
            destination: destination(root: true)))
        XCTAssertFalse(plan.requiredActions.contains { $0.description.localizedCaseInsensitiveContains("splitting") })
    }
}
