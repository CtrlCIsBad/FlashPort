import Foundation

enum CompatibilityEngine {
    private static let maximumInventoryEntries = 100_000

    /// Builds source-only evidence while the borrowed, coordinated reader remains open.
    /// ISO view selection is delegated to ISO9660FilesystemReader; UDF is an independent
    /// fallback view and its entries are never merged with ISO entries.
    static func analyzeSource(reader: ByteChunkReading, structuralReport: ISOStructuralReport,
                              totalByteCount: UInt64, cancellation: InspectionCancellationToken) -> ISOCompatibilitySourceAnalysis {
        var isoEntries: [ISO9660FilesystemEntry] = []
        var isoReader: ISO9660FilesystemReader?
        let isoResult: ISOFilesystemReadResult<Int>
        if structuralReport.primaryVolumeDescriptor != nil,
           let created = try? ISO9660FilesystemReader(reader: reader, report: structuralReport,
                                                       totalByteCount: totalByteCount) {
            isoReader = created
            isoResult = created.enumerateEntries(cancellation: cancellation) { isoEntries.append($0) }
        } else {
            isoResult = .failure(.incomplete, "No validated ISO 9660 primary volume descriptor is available.")
        }

        var udfEntries: [UDFFilesystemEntry] = []
        var udfDiscovery: ISOFilesystemReadResult<UDFVolumeDiscovery>?
        var udfEnumerationStatus: ISOFilesystemReadStatus?
        var udfReader: UDFFilesystemReader?
        let selectedIsISO = isoResult.status == .success
        if !selectedIsISO {
            let discovery = UDFDescriptorParser(reader: reader, totalByteCount: totalByteCount).parse(cancellation: cancellation)
            udfDiscovery = discovery
            udfEnumerationStatus = discovery.status
            if let volume = discovery.value?.metadata, discovery.status == .success {
                let created = UDFFilesystemReader(reader: reader, volume: volume, totalByteCount: totalByteCount)
                udfReader = created
                let result = created.enumerateEntries(cancellation: cancellation)
                udfEnumerationStatus = result.status
                udfEntries = result.value ?? []
            }
            if cancellation.isCancelled { udfEnumerationStatus = .cancelled }
        }
        let selectedIsUDF = !selectedIsISO && udfEnumerationStatus == .success
        let inventory: CompatibilitySourceInventory
        var diagnostics: [String] = []
        var volumeIdentifier: String?
        if selectedIsISO {
            inventory = .iso9660(entries: isoEntries, status: isoResult.status, selection: isoResult.selection)
            diagnostics.append(contentsOf: isoResult.selection?.diagnostics ?? [])
            diagnostics.append("UDF filesystem enumeration was skipped because a complete ISO view was selected.")
        } else if selectedIsUDF {
            inventory = .udf(entries: udfEntries, status: udfEnumerationStatus ?? .success)
            diagnostics.append("Selected the independent UDF filesystem view because ISO 9660 enumeration did not complete.")
            diagnostics.append("ISO 9660 view: \(isoResult.message ?? String(describing: isoResult.status))")
            diagnostics.append(contentsOf: udfDiscovery?.value?.diagnostics ?? [])
        } else if structuralReport.primaryVolumeDescriptor != nil {
            inventory = .iso9660(entries: isoEntries, status: isoResult.status, selection: isoResult.selection)
            diagnostics.append("ISO 9660 view: \(isoResult.message ?? String(describing: isoResult.status))")
            diagnostics.append("UDF view: \(udfDiscovery?.message ?? String(describing: udfEnumerationStatus))")
        } else if udfReader != nil, let volume = udfDiscovery?.value?.metadata {
            // Keep an incomplete/malformed UDF attempt identified as UDF; do not relabel it
            // as ISO or silently discard its partially enumerated entries.
            inventory = .udf(entries: udfEntries, status: udfEnumerationStatus ?? .incomplete)
            diagnostics.append("UDF filesystem view did not complete: \(udfDiscovery?.message ?? String(describing: udfEnumerationStatus))")
            diagnostics.append(contentsOf: udfDiscovery?.value?.diagnostics ?? [])
            volumeIdentifier = volume.volumeIdentifier
        } else {
            let attemptedStatus = udfEnumerationStatus ?? udfDiscovery?.status
            let status: ISOFilesystemReadStatus
            if cancellation.isCancelled { status = .cancelled }
            else if attemptedStatus == .malformed { status = .malformed }
            else if attemptedStatus == .unsupported { status = .unsupported }
            else { status = .incomplete }
            inventory = .init(filesystem: .iso9660(view: nil), enumerationStatus: status, entries: [],
                              isViewDegraded: false, viewDiagnostics: [])
            diagnostics.append("No supported complete ISO 9660 or UDF filesystem view was selected.")
            diagnostics.append("ISO 9660 view: \(isoResult.message ?? String(describing: isoResult.status))")
            diagnostics.append("UDF view: \(udfDiscovery?.message ?? String(describing: udfEnumerationStatus))")
        }

        let elTorito: ElToritoAnalysis
        let elToritoFinding = structuralReport.findings.first { $0.kind == .elTorito }
        if let catalogLBA = structuralReport.elToritoCatalogLBA, elToritoFinding?.status == .recognized {
            let parsed = ElToritoCatalogParser.parse(catalogLBA: catalogLBA, reader: reader,
                totalByteCount: totalByteCount, cancellation: cancellation)
            elTorito = parsed.value ?? ElToritoAnalysis(entries: [], status: parsed.status, message: parsed.message)
        } else {
            let status: ISOFilesystemReadStatus
            switch elToritoFinding?.status {
            case .recognized, .notDetected: status = .success
            case .incomplete: status = .incomplete
            case .malformedOrTruncated: status = .malformed
            case nil: status = .incomplete
            }
            elTorito = ElToritoAnalysis(entries: [], status: status, message: elToritoFinding?.summary)
        }

        var efiCandidates: [EFIBootCandidate] = []
        var efiStatus: ISOFilesystemReadStatus = .incomplete
        var bootConfiguration: BootConfigurationAnalysis?
        var osIdentification: OSIdentificationResult?
        var bootConfigurationStatus: ISOFilesystemReadStatus = .incomplete
        var osIdentificationStatus: ISOFilesystemReadStatus = .incomplete
        if selectedIsISO, let isoReader {
            efiStatus = .success
            let efi = EFIBootloaderInspector.discover(isoEntries: isoEntries, reader: isoReader,
                elTorito: elTorito, cancellation: cancellation)
            efiStatus = efi.status
            efiCandidates = efi.value ?? []
            let boot = BootConfigurationAnalyzer.analyzeISO(entries: isoEntries, reader: isoReader, cancellation: cancellation)
            bootConfiguration = boot.value
            bootConfigurationStatus = boot.status
            volumeIdentifier = isoEntries.lazy.compactMap { $0.sourceVolume?.volumeIdentifier }.first
                ?? structuralReport.primaryVolumeDescriptor?.volumeIdentifier
            let identified = OSIdentificationAnalyzer.analyzeISO(entries: isoEntries, reader: isoReader,
                volumeIdentifier: volumeIdentifier, bootConfiguration: boot.value, cancellation: cancellation)
            osIdentification = identified.value
            osIdentificationStatus = identified.status
        } else if selectedIsUDF, let udfReader, let volume = udfDiscovery?.value?.metadata {
            let efi = EFIBootloaderInspector.discover(udfEntries: udfEntries, reader: udfReader,
                elTorito: elTorito, cancellation: cancellation)
            efiStatus = efi.status
            efiCandidates = efi.value ?? []
            let boot = BootConfigurationAnalyzer.analyzeUDF(entries: udfEntries, reader: udfReader, cancellation: cancellation)
            bootConfiguration = boot.value
            bootConfigurationStatus = boot.status
            volumeIdentifier = volume.volumeIdentifier
            let identified = OSIdentificationAnalyzer.analyzeUDF(entries: udfEntries, reader: udfReader,
                volumeIdentifier: volumeIdentifier, bootConfiguration: boot.value, cancellation: cancellation)
            osIdentification = identified.value
            osIdentificationStatus = identified.status
        }
        if cancellation.isCancelled {
            efiStatus = .cancelled
        }

        return ISOCompatibilitySourceAnalysis(inventory: inventory,
            isoEnumerationStatus: isoResult.status, udfEnumerationStatus: udfEnumerationStatus,
            diagnostics: diagnostics, volumeIdentifier: volumeIdentifier, elTorito: elTorito,
            efiCandidates: efiCandidates, efiDiscoveryStatus: efiStatus,
            bootConfigurationStatus: bootConfigurationStatus, osIdentificationStatus: osIdentificationStatus,
            bootConfiguration: bootConfiguration, osIdentification: osIdentification)
    }

    static func inspectISO(reader: ISO9660FilesystemReader, destination: DestinationVolumeMetadata,
                           elTorito: ElToritoAnalysis? = nil, efiCandidates: [EFIBootCandidate] = [],
                           efiDiscoveryStatus: ISOFilesystemReadStatus? = nil,
                           bootConfiguration: BootConfigurationAnalysis? = nil,
                           osIdentification: OSIdentificationResult? = nil,
                           cancellation: InspectionCancellationToken = InspectionCancellationToken()) -> CompatibilityPlan {
        var entries: [ISO9660FilesystemEntry] = []
        let enumeration = reader.enumerateEntries(cancellation: cancellation) { entries.append($0) }
        let source = CompatibilitySourceInventory.iso9660(entries: entries, status: enumeration.status,
                                                           selection: enumeration.selection)
        return evaluate(.init(source: source, elTorito: elTorito, efiCandidates: efiCandidates,
                              efiDiscoveryStatus: efiDiscoveryStatus,
                              bootConfiguration: bootConfiguration, osIdentification: osIdentification,
                              destination: destination), cancellation: cancellation)
    }

    static func inspectUDF(reader: UDFFilesystemReader, destination: DestinationVolumeMetadata,
                           elTorito: ElToritoAnalysis? = nil, efiCandidates: [EFIBootCandidate] = [],
                           efiDiscoveryStatus: ISOFilesystemReadStatus? = nil,
                           bootConfiguration: BootConfigurationAnalysis? = nil,
                           osIdentification: OSIdentificationResult? = nil,
                           cancellation: InspectionCancellationToken = InspectionCancellationToken()) -> CompatibilityPlan {
        let enumeration = reader.enumerateEntries(cancellation: cancellation)
        let source = CompatibilitySourceInventory.udf(entries: enumeration.value ?? [], status: enumeration.status)
        return evaluate(.init(source: source, elTorito: elTorito, efiCandidates: efiCandidates,
                              efiDiscoveryStatus: efiDiscoveryStatus,
                              bootConfiguration: bootConfiguration, osIdentification: osIdentification,
                              destination: destination), cancellation: cancellation)
    }

    static func evaluate(_ request: CompatibilityRequest,
                         cancellation: InspectionCancellationToken = InspectionCancellationToken()) -> CompatibilityPlan {
        var findings: [CompatibilityFinding] = []
        var actions: [CompatibilityRequiredAction] = []
        var evidence: [CompatibilityBootEvidence] = []
        var isComplete = true
        var invalid = false
        var unsupported = false
        var hasUSBPathEvidence = false
        var totalIncomplete = false
        var sourceEnumerationComplete = request.source.enumerationStatus == .success && !request.source.isViewDegraded
        var findingsByID = Set<String>()
        var actionsByID = Set<String>()
        let inventoryLimitExceeded = request.source.entries.count > maximumInventoryEntries
        let sourceEntries = request.source.entries.prefix(maximumInventoryEntries)

        func finding(_ id: String, _ kind: CompatibilityFindingKind, _ disposition: CompatibilityFindingDisposition,
                     _ message: String, path: String? = nil, expression: String? = nil) {
            if findingsByID.insert(id).inserted {
                findings.append(.init(id: id, kind: kind, disposition: disposition, message: message,
                                      path: path, expression: expression))
            }
        }
        func action(_ id: String, _ kind: CompatibilityActionKind, _ description: String,
                    path: String? = nil, expression: String? = nil) {
            if actionsByID.insert(id).inserted {
                actions.append(.init(id: id, kind: kind, description: description, path: path, expression: expression))
            }
        }

        if cancellation.isCancelled { return cancelledPlan() }
        if inventoryLimitExceeded {
            finding("inventory-entry-limit", .enumeration, .warning,
                    "Source inventory exceeds the planner's 100,000-entry processing limit; totals and collisions are incomplete.")
            isComplete = false
            sourceEnumerationComplete = false
        }
        switch request.source.enumerationStatus {
        case .success:
            finding("source-readable", .sourceFilesystem, .information, "The selected ISO 9660 or UDF reader completed source enumeration.")
        case .malformed:
            finding("source-malformed", .sourceFilesystem, .blocker, "Source filesystem structure is malformed.")
            invalid = true; isComplete = false
        case .unsupported:
            finding("source-unsupported", .sourceFilesystem, .blocker, "The source filesystem contains an unsupported layout or feature.")
            unsupported = true; isComplete = false
        case .incomplete:
            finding("source-incomplete", .enumeration, .warning, "Source enumeration was incomplete; compatibility remains unverified.")
            isComplete = false
        case .ioFailure:
            finding("source-io", .enumeration, .warning, "The source filesystem could not be fully read.")
            isComplete = false
        case .cancelled:
            return cancelledPlan()
        }
        if request.source.isViewDegraded {
            finding("degraded-view", .sourceFilesystem, .warning,
                    "The selected filesystem view is degraded: " + request.source.viewDiagnostics.joined(separator: " "))
            isComplete = false
            sourceEnumerationComplete = false
        }

        var total: UInt64 = 0
        var totalOverflow = false
        var byPath: [String: [CompatibilitySourceEntry]] = [:]
        for (index, entry) in sourceEntries.enumerated() {
            if index % 256 == 0 && cancellation.isCancelled { return cancelledPlan() }
            if entry.path.utf8.count > 4_096 {
                finding("path-length-\(index)", .unsupportedEntry, .blocker,
                        "A source entry path exceeds the supported 4,096-byte planning limit.")
                unsupported = true
                isComplete = false
                totalIncomplete = true
                sourceEnumerationComplete = false
                continue
            }
            let key = normalizedPath(entry.path)
            byPath[key, default: []].append(entry)
            if entry.kind == .regularFile {
                let (next, overflow) = total.addingReportingOverflow(entry.logicalSize)
                if overflow { totalOverflow = true } else { total = next }
            } else if entry.kind == .symbolicLink || entry.kind == .unsupported {
                finding("unsupported-entry-\(key)", .unsupportedEntry, .blocker,
                        "The source contains an entry type whose destination behavior is not established.", path: entry.path)
                unsupported = true
            }
        }
        if totalOverflow {
            finding("size-overflow", .capacity, .blocker, "Logical file-size accumulation overflowed; storage requirements cannot be represented.")
            invalid = true; isComplete = false
        }

        let sensitive = request.destination.supportsCaseSensitiveNames
        for (index, key) in byPath.keys.sorted().enumerated() {
            if index % 256 == 0 && cancellation.isCancelled { return cancelledPlan() }
            guard let matches = byPath[key], matches.count > 1 else { continue }
            finding("duplicate-source-path-\(key)", .pathCollision, .requiredAction,
                    "Multiple source entries normalize to the same destination path.", path: matches.first?.path)
            action("resolve-path-\(key)", .resolvePathCollision,
                   "Resolve the colliding source paths before preparing this destination.", path: matches.first?.path)
        }
        if sensitive == false || sensitive == nil {
            var folded: [String: [CompatibilitySourceEntry]] = [:]
            for (index, entry) in sourceEntries.enumerated() {
                if index % 256 == 0 && cancellation.isCancelled { return cancelledPlan() }
                folded[normalizedPath(entry.path).lowercased(), default: []].append(entry)
            }
            if sensitive == false {
                for (index, key) in folded.keys.sorted().enumerated() {
                    if index % 256 == 0 && cancellation.isCancelled { return cancelledPlan() }
                    guard let matches = folded[key], matches.count > 1 else { continue }
                    guard Set(matches.map({ normalizedPath($0.path) })).count > 1 else { continue }
                    finding("case-path-collision-\(key)", .pathCollision, .requiredAction,
                            "Names differing only by case collide on the reported case-insensitive destination.", path: matches.first?.path)
                    action("resolve-case-path-\(key)", .resolvePathCollision,
                           "Resolve case-only destination path collisions before preparation.", path: matches.first?.path)
                }
            } else {
                var possibleCollision = false
                for (index, key) in folded.keys.sorted().enumerated() {
                    if index % 256 == 0 && cancellation.isCancelled { return cancelledPlan() }
                    guard let matches = folded[key] else { continue }
                    if Set(matches.map({ normalizedPath($0.path) })).count > 1 { possibleCollision = true; break }
                }
                if possibleCollision {
                    finding("unknown-case-collision", .pathCollision, .warning,
                            "Case-only path collisions cannot be evaluated because destination case sensitivity is unknown.")
                    action("verify-case-sensitivity", .reviewDestinationState,
                           "Verify destination case behavior before preparation.")
                    isComplete = false
                }
            }
        }
        // Collisions always need an explicit resolution; they are not an adaptation proposal.

        switch request.destination.filesystemKind {
        case .unknown:
            finding("destination-fs-unknown", .destinationFilesystem, .requiredAction,
                    "Destination filesystem type is unknown; filesystem and firmware suitability cannot be evaluated.")
            action("choose-filesystem", .chooseSuitableFilesystem, "Verify the destination filesystem and its intended firmware support.")
            isComplete = false
        case .other:
            finding("destination-fs-other", .destinationFilesystem, .warning,
                    "The reported destination filesystem is not classified by this planner.")
            action("review-filesystem", .chooseSuitableFilesystem, "Confirm the filesystem's file-size and firmware behavior before preparation.")
            isComplete = false
        case .fat32, .fat, .exFAT, .ntfs, .apfs, .hfsPlus:
            finding("destination-fs-\(request.destination.filesystemKind.rawValue)", .destinationFilesystem, .information,
                    "Destination filesystem was reported as \(request.destination.filesystemKind.rawValue); this is not a firmware compatibility guarantee.")
            if request.destination.filesystemKind != .fat32 && request.destination.filesystemKind != .fat {
                finding("destination-firmware-fs-unverified", .destinationFilesystem, .warning,
                        "Firmware support for this destination filesystem is implementation-dependent and was not verified.")
                isComplete = false
            }
        }
        if request.destination.isReadOnly == true {
            finding("destination-read-only", .destinationState, .requiredAction, "The destination volume is reported read-only.")
            action("resolve-read-only", .reviewDestinationState, "Select a destination that can accept the planned files.")
        } else if request.destination.isReadOnly == nil {
            finding("destination-read-only-unknown", .destinationState, .warning,
                    "The volume's read-only status is unavailable; writable access has not been established.")
            action("verify-writable", .reviewDestinationState, "Verify destination access before any later preparation step.")
            isComplete = false
        } else {
            finding("destination-read-only-false", .destinationState, .information,
                    "The volume is not reported read-only; this does not establish that writes will succeed.")
        }
        if request.destination.isVolumeRoot == true {
            finding("volume-root", .destinationState, .warning,
                    "The selected folder is reported as the volume root. This plan does not create or write anything.")
        } else if request.destination.isVolumeRoot == nil {
            finding("volume-root-unknown", .destinationState, .warning,
                    "Whether the selected folder is the volume root is unavailable.")
            isComplete = false
        } else {
            finding("volume-not-root", .destinationState, .requiredAction,
                    "The selected destination is explicitly not the volume root.")
            action("select-volume-root", .reviewDestinationState,
                   "Select the destination volume root before preparation.")
        }
        if let removable = request.destination.isRemovable {
            finding("destination-removable", .destinationState, .information,
                    removable ? "Foundation reports removable media; this does not establish that it is USB." : "Foundation does not report the volume as removable.")
        } else {
            finding("destination-removable-unknown", .destinationState, .information,
                    "Volume removability is unknown; no USB classification is inferred.")
        }
        if let internalVolume = request.destination.isInternal {
            finding("destination-internal", .destinationState, .information,
                    internalVolume ? "Foundation reports an internal-bus volume; it is not treated as an external drive." : "Foundation does not report an internal-bus connection.")
        } else {
            finding("destination-internal-unknown", .destinationState, .information,
                    "Internal-bus status is unknown; no external-device identity is inferred.")
        }
        if let localVolume = request.destination.isLocal {
            finding("destination-local", .destinationState, .information,
                    localVolume ? "Foundation reports a local-device volume." : "Foundation reports a non-local volume; provider and network behavior may apply.")
        } else {
            finding("destination-local-unknown", .destinationState, .information,
                    "Local-device status is unknown.")
        }
        if request.destination.providerStatus != .notConfirmedUbiquitous {
            finding("provider-volume-context", .providerUncertainty, .warning,
                    "Provider-backed volume values may describe backing storage; they are not proof of an external drive.")
            isComplete = false
            action("verify-provider-destination", .reviewDestinationState,
                   "Verify that this destination represents the intended external volume rather than provider backing storage.")
        }
        if request.destination.isInternal == true || request.destination.isLocal == false {
            finding("destination-not-confirmed-external", .destinationState, .requiredAction,
                    "Destination metadata identifies internal or non-local storage; an external destination is not established.")
            action("verify-external-destination", .reviewDestinationState,
                   "Select and verify the intended external destination volume.")
            isComplete = false
        } else if request.destination.isInternal == nil || request.destination.isLocal == nil {
            finding("destination-externality-unknown", .destinationState, .warning,
                    "External destination status is unknown.")
            action("verify-external-destination", .reviewDestinationState,
                   "Verify the intended external destination volume.")
            isComplete = false
        }
        if request.destination.verifiedBootVisibleLabel == nil {
            finding("verified-label-unknown", .destinationFilesystem, .information,
                    "No verified boot-visible filesystem label was supplied. Reported names are not substituted.")
        }
        if request.destination.filesystemKind == .fat32,
           let label = request.destination.verifiedBootVisibleLabel, label.utf8.count > 11 {
            finding("fat32-label-too-long", .destinationFilesystem, .requiredAction,
                    "The verified destination label exceeds FAT32's 11-byte volume-label field.")
            action("fat32-label-too-long", .verifyDestinationLabel,
                   "Choose and verify a FAT32-compatible volume label no longer than 11 bytes.")
        }

        if sourceEnumerationComplete && !totalOverflow {
            let maximums = [request.destination.reportedMaximumFileSize, request.destination.derivedMaximumFileSize].compactMap { $0 }
            let maximumFileSize = maximums.min()
            if maximumFileSize == nil {
                finding("maximum-file-size-unknown", .fileSizeLimit, .warning,
                        "The destination's maximum individual file size is unavailable; oversized files cannot be ruled out.")
                isComplete = false
            }
            for entry in sourceEntries where entry.kind == .regularFile {
                if cancellation.isCancelled { return cancelledPlan() }
                guard let maximumFileSize, entry.logicalSize > maximumFileSize else { continue }
                let lowerPath = normalizedPath(entry.path).lowercased()
                let isWindowsInstallWIM = request.osIdentification?.distribution == .windows
                    && lowerPath == "sources/install.wim"
                let detail = isWindowsInstallWIM
                    ? "Windows installation image \(entry.path) exceeds the known per-file limit; future WIM splitting support would be required."
                    : "File \(entry.path) exceeds the known destination maximum individual file size."
                finding("file-too-large-\(normalizedPath(entry.path))", .fileSizeLimit, .requiredAction, detail, path: entry.path)
                action("handle-file-too-large-\(normalizedPath(entry.path))", .handleOversizedFile,
                       isWindowsInstallWIM ? "A separate WIM splitting workflow may be required for this recognized Windows installation image; splitting is not implemented." : "Choose a destination with a sufficient individual file-size limit.", path: entry.path)
            }
            if let available = request.destination.availableCapacity {
                if total > available {
                    finding("capacity-insufficient", .capacity, .requiredAction,
                            "Logical source files require \(total) bytes, more than the reported \(available) bytes available.")
                    action("capacity-insufficient", .provideCapacityInformation, "Select or free enough destination capacity for \(total) bytes.")
                } else {
                    finding("capacity-sufficient-reported", .capacity, .information,
                            "Logical source file sizes total \(total) bytes; reported available capacity is \(available) bytes.")
                }
            } else {
                finding("capacity-unknown", .capacity, .requiredAction,
                        "Available destination capacity is unknown; logical source file sizes total \(total) bytes.")
                action("capacity-unknown", .provideCapacityInformation, "Verify that the destination has at least \(total) bytes available.")
                isComplete = false
            }
        } else {
            finding("capacity-inventory-incomplete", .capacity, .warning,
                    "Required storage cannot be calculated because source enumeration is incomplete or its logical size overflowed.")
        }

        if let analysis = request.elTorito {
            if analysis.status == .cancelled { return cancelledPlan() }
            for (index, entry) in analysis.entries.enumerated() {
                if index % 256 == 0 && cancellation.isCancelled { return cancelledPlan() }
                if entry.platform == .efi {
                    evidence.append(.opticalEFI(bootableFlagSet: entry.bootableFlagSet))
                } else if entry.platform == .x86 {
                    evidence.append(.opticalBIOS(platform: entry.platform, bootableFlagSet: entry.bootableFlagSet))
                } else {
                    evidence.append(.opticalOtherPlatform(platform: entry.platform, bootableFlagSet: entry.bootableFlagSet))
                }
            }
            if analysis.status != .success {
                finding("el-torito-status", .opticalBootEvidence, .warning,
                        analysis.message ?? "El Torito analysis is \(analysis.status); this concerns optical boot evidence only.")
                isComplete = false
            } else if !analysis.entries.isEmpty {
                finding("optical-only", .opticalBootEvidence, .information,
                        "El Torito entries are optical boot evidence and do not establish USB compatibility or successful execution.")
            }
        } else {
            evidence.append(.unavailable("El Torito analysis was not supplied."))
            finding("el-torito-unavailable", .opticalBootEvidence, .warning,
                    "Optical El Torito evidence was not analyzed.")
            isComplete = false
        }
        if let status = request.efiDiscoveryStatus {
            if status == .cancelled { return cancelledPlan() }
            if status != .success {
                finding("efi-discovery-status", .usbBootEvidence, .warning,
                        "EFI candidate discovery returned \(status).")
                isComplete = false
            }
        } else {
            finding("efi-discovery-unavailable", .usbBootEvidence, .warning,
                    "EFI removable-media path discovery was not supplied.")
            isComplete = false
        }
        if request.efiCandidates.isEmpty {
            evidence.append(.unavailable("EFI filesystem-path analysis supplied no candidate."))
        }
        for (index, candidate) in request.efiCandidates.enumerated() {
            if cancellation.isCancelled { return cancelledPlan() }
            if candidate.evidenceKind == .elToritoEmbeddedImage {
                evidence.append(.opticalEFI(bootableFlagSet: candidate.elToritoEntry?.bootableFlagSet ?? false))
                finding("efi-embedded-\(index)", .opticalBootEvidence, .information,
                        "An EFI El Torito embedded-image entry is present; its payload has not thereby been verified as an EFI executable.")
                continue
            }
            guard candidate.isRemovableMediaPath, let path = candidate.path else {
                finding("efi-candidate-path-unconfirmed-\(index)", .usbBootEvidence, .warning,
                        "This EFI candidate does not provide removable-media filesystem path evidence.", path: candidate.path)
                isComplete = false
                continue
            }
            let candidateKey = normalizedPath(path)
            guard let inventoryMatches = byPath[candidateKey], inventoryMatches.count == 1,
                  inventoryMatches[0].kind == .regularFile else {
                finding("efi-candidate-inventory-\(index)", .usbBootEvidence, .requiredAction,
                        "EFI removable-media path does not resolve to one unique regular file in the selected source inventory.", path: path)
                action("efi-candidate-inventory-\(index)", .resolveBootDependency,
                       "Resolve the EFI candidate against a unique regular file in the selected filesystem view.", path: path)
                isComplete = false
                continue
            }
            let peValid = candidate.peValidation?.isValidPE == true
            evidence.append(.usbRemovableEFIPath(path: path,
                architecture: candidate.peValidation?.architecture ?? candidate.filenameArchitecture ?? .unknown,
                peValidated: peValid, imageKind: candidate.peValidation?.imageKind))
            if candidate.isAmbiguousPathMatch {
                finding("efi-path-ambiguous-\(index)", .pathCollision, .requiredAction,
                        "Multiple entries match a UEFI removable-media path.", path: path)
                action("efi-path-ambiguous-\(index)", .resolvePathCollision, "Resolve the ambiguous EFI path candidate.", path: path)
            }
            hasUSBPathEvidence = true
            if candidate.architectureMismatch {
                finding("efi-architecture-mismatch-\(index)", .efiArchitecture, .requiredAction,
                        "EFI filename architecture and validated PE machine architecture disagree.", path: path)
                action("efi-architecture-mismatch-\(index)", .resolveBootDependency, "Resolve the EFI filename and executable architecture mismatch.", path: path)
            } else if peValid && candidate.peValidation?.architecture == .unknown {
                finding("efi-architecture-unknown-\(index)", .efiArchitecture, .warning,
                        "PE structure is present, but the machine architecture is unknown.", path: path)
                action("efi-architecture-unknown-\(index)", .resolveBootDependency,
                       "Verify support for the unknown EFI machine architecture.", path: path)
                isComplete = false
            } else if peValid && candidate.peValidation?.imageKind != .application {
                finding("efi-candidate-not-application-\(index)", .usbBootEvidence, .warning,
                        "The EFI candidate is a driver rather than a validated EFI application entry point.", path: path)
                isComplete = false
            } else if peValid {
                finding("efi-pe-validated-\(index)", .usbBootEvidence, .information,
                        "A UEFI removable-media path and PE/COFF structure were recognized; execution and trust are not established.", path: path)
            } else if let status = candidate.failureStatus {
                if status == .cancelled { return cancelledPlan() }
                finding("efi-candidate-failure-\(index)", .usbBootEvidence, .warning,
                        candidate.failureMessage ?? "EFI candidate validation returned \(status).", path: path)
                isComplete = false
            } else {
                finding("efi-candidate-unverified-\(index)", .usbBootEvidence, .warning,
                        "EFI path evidence is present without validated PE/COFF structure.", path: path)
                isComplete = false
            }
        }

        if cancellation.isCancelled { return cancelledPlan() }
        func recordAnalyzerStatus(_ status: ISOFilesystemReadStatus?, id: String, name: String) -> Bool {
            guard let status else { return true }
            if status == .cancelled { return false }
            guard status == .success else {
                finding("\(id)-status-\(String(describing: status))", .enumeration, .warning,
                        "\(name) analysis did not complete successfully (\(status)); compatibility evidence remains unverified.")
                isComplete = false
                return true
            }
            return true
        }
        if !recordAnalyzerStatus(request.bootConfigurationStatus, id: "boot-config", name: "Boot configuration")
            || !recordAnalyzerStatus(request.osIdentificationStatus, id: "os-identification", name: "OS identification") {
            return cancelledPlan()
        }
        if request.bootConfigurationStatus == .success && request.bootConfiguration == nil {
            finding("boot-config-success-without-result", .bootDependency, .warning,
                    "Boot configuration analysis reported success without an analysis result.")
            isComplete = false
        }
        if request.osIdentificationStatus == .success && request.osIdentification == nil {
            finding("os-identification-success-without-result", .osIdentification, .warning,
                    "OS identification reported success without an analysis result.")
            isComplete = false
        }

        if let boot = request.bootConfiguration {
            if !boot.isComplete {
                finding("boot-config-incomplete", .bootDependency, .warning,
                        "Boot configuration analysis contains incomplete or unresolved evidence.")
                isComplete = false
            }
            for (index, dependency) in boot.dependencies.enumerated() {
                if index % 256 == 0 && cancellation.isCancelled { return cancelledPlan() }
                evaluate(dependency, sourceEntries: byPath, destination: request.destination,
                         finding: { id, kind, disposition, message, path, expression in
                             finding(id, kind, disposition, message, path: path, expression: expression)
                         },
                         action: { id, kind, description, path, expression in
                             action(id, kind, description, path: path, expression: expression)
                         }, isComplete: &isComplete)
            }
            if !boot.limitsExceeded.isEmpty {
                for (index, limit) in boot.limitsExceeded.enumerated() {
                    finding("boot-limit-\(index)", .bootDependency, .warning, limit)
                }
                isComplete = false
            }
        } else {
            finding("boot-config-missing", .bootDependency, .warning,
                    "Boot configuration dependency analysis was not supplied.")
            isComplete = false
        }
        if !hasUSBPathEvidence {
            finding("usb-evidence-unverified", .usbBootEvidence, .warning,
                    "No unique EFI removable-media filesystem-path evidence was supplied. Optical entries and kernel path mentions do not substitute for it.")
            isComplete = false
        }
        if let os = request.osIdentification {
            if os.distribution == .unknown {
                finding("os-unknown", .osIdentification, .information,
                        "OS identification is unknown; unknown identity alone is not an incompatibility finding.")
            }
            if !os.isComplete {
                finding("os-identification-incomplete", .osIdentification, .warning,
                        "OS identification evidence is incomplete; distribution and version remain unverified.")
                isComplete = false
            }
            if !os.conflictingEvidence.isEmpty {
                finding("os-identification-conflict", .osIdentification, .warning,
                        "OS identification contains conflicting evidence; no OS-specific compatibility conclusion is made.")
                isComplete = false
            }
        }

        if cancellation.isCancelled { return cancelledPlan() }

        let outcome: CompatibilityOutcome
        if invalid { outcome = .invalidImage }
        else if unsupported { outcome = .unsupported }
        else if !actions.isEmpty { outcome = .actionRequired }
        else if !isComplete { outcome = .unverified }
        else { outcome = .compatibleCandidate }
        return CompatibilityPlan(outcome: outcome, requiredStorageBytes: totalOverflow || inventoryLimitExceeded || totalIncomplete || !sourceEnumerationComplete ? nil : total,
                                 findings: findings, requiredActions: actions, bootEvidence: evidence,
                                 isComplete: isComplete, successfulBootGuaranteed: false, secureBootTrustValidated: false)
    }

    /// Keep evidence and verified mismatches tied to individual expressions, including
    /// those that a distribution-specific profile can safely replace with proposals.
    static func bootDependencyID(_ dependency: BootConfigurationDependency) -> String {
        "dependency-\(dependency.sourcePath)-\(dependency.lineNumber)-\(dependency.type.rawValue)-\(dependency.literalValue ?? String(describing: dependency.resolution))"
    }

    /// A plan has one destination. Identical literal requirements share a verification
    /// action, but distinct label values and filesystem safety actions remain separate.
    static func bootLabelVerificationAction(for requiredLabel: String) -> CompatibilityRequiredAction {
        .init(id: "verify-boot-label-\(requiredLabel)", kind: .verifyDestinationLabel,
              description: "Independently verify the destination's boot-visible filesystem label to assess boot expressions requiring \(requiredLabel).",
              path: nil, expression: nil)
    }

    private static func evaluate(
        _ dependency: BootConfigurationDependency,
        sourceEntries: [String: [CompatibilitySourceEntry]], destination: DestinationVolumeMetadata,
        finding: (String, CompatibilityFindingKind, CompatibilityFindingDisposition, String, String?, String?) -> Void,
        action: (String, CompatibilityActionKind, String, String?, String?) -> Void,
        isComplete: inout Bool
    ) {
        let id = bootDependencyID(dependency)
        guard dependency.resolution == .literal, let value = dependency.literalValue, !value.isEmpty else {
            finding(id, .bootDependency, .requiredAction,
                    "Boot dependency is \(dependency.resolution); it cannot be resolved as a literal.", dependency.sourcePath, dependency.originalExpression)
            action(id, .resolveBootDependency, "Resolve this dynamic, ambiguous, or unsupported dependency.", dependency.sourcePath, dependency.originalExpression)
            isComplete = false
            return
        }
        switch dependency.type {
        case .filesystemLabel, .liveMediaLabel, .bootLabel, .stage2Label:
            guard let verified = destination.verifiedBootVisibleLabel else {
                let userProvidedDetail = destination.userConfirmedBootVisibleLabel.map {
                    " A user-confirmed label is recorded as \($0), but it has not been independently verified from the filesystem."
                } ?? ""
                finding(id, .bootDependency, .requiredAction,
                        "Required label \(value) cannot be checked because no verified destination boot-visible label is available.\(userProvidedDetail)", dependency.sourcePath, dependency.originalExpression)
                let verification = bootLabelVerificationAction(for: value)
                action(verification.id, verification.kind, verification.description, verification.path, verification.expression)
                isComplete = false
                return
            }
            if value != verified {
                finding(id, .bootDependency, .requiredAction,
                        "Boot configuration requires label \(value), while the verified destination label is \(verified).", dependency.sourcePath, dependency.originalExpression)
                action(id, .resolveBootDependency,
                       "Review the required label mismatch. A supported profile must establish a concrete correction before adaptation can be proposed.",
                       dependency.sourcePath, dependency.originalExpression)
            } else {
                finding(id, .bootDependency, .information, "Required boot label matches the verified destination label.", dependency.sourcePath, dependency.originalExpression)
            }
        case .filesystemUUID, .partitionUUID, .rootDevice:
            finding(id, .bootDependency, .requiredAction,
                    "Literal device or identifier dependency \(value) cannot be verified from the supplied destination metadata.", dependency.sourcePath, dependency.originalExpression)
            action(id, .resolveBootDependency, "Verify the target filesystem UUID, partition UUID, or device mapping.", dependency.sourcePath, dependency.originalExpression)
            isComplete = false
        case .kernelPath, .initrdPath, .efiPath, .fileExistence, .liveDirectory, .squashImage:
            if dependency.type == .liveDirectory && (value == "/" || value == "" || value == ".") {
                finding(id, .bootDependency, .information,
                        "The live-directory dependency explicitly refers to the filesystem root.", dependency.sourcePath, dependency.originalExpression)
                return
            }
            let key = normalizedPath(value)
            guard let matches = sourceEntries[key], matches.count == 1 else {
                finding(id, .bootDependency, .requiredAction,
                        matchesMissingMessage(value, entries: sourceEntries[key]), dependency.sourcePath, dependency.originalExpression)
                action(id, .resolveBootDependency, "Verify the referenced source path and any destination path transformation.", dependency.sourcePath, dependency.originalExpression)
                isComplete = false
                return
            }
            let expectedType: CompatibilitySourceEntryKind?
            switch dependency.type {
            case .kernelPath, .initrdPath, .efiPath, .squashImage: expectedType = .regularFile
            case .liveDirectory: expectedType = .directory
            case .fileExistence: expectedType = nil
            default: expectedType = nil
            }
            if let expectedType, matches[0].kind != expectedType {
                finding(id, .bootDependency, .requiredAction,
                        "Referenced path \(value) exists, but its entry type does not match the dependency.", dependency.sourcePath, dependency.originalExpression)
                action(id, .resolveBootDependency,
                       "Resolve the referenced path to the required \(expectedType == .directory ? "directory" : "regular file").",
                       dependency.sourcePath, dependency.originalExpression)
                isComplete = false
                return
            }
            finding(id, .bootDependency, .information, "Referenced source path \(value) is present in the enumerated filesystem view.", dependency.sourcePath, dependency.originalExpression)
        case .configurationReference:
            finding(id, .bootDependency, .requiredAction,
                    "Configuration include/reference \(value) is not recursively analyzed.", dependency.sourcePath, dependency.originalExpression)
            action(id, .resolveBootDependency, "Review the referenced configuration file explicitly.", dependency.sourcePath, dependency.originalExpression)
            isComplete = false
        }
    }

    private static func matchesMissingMessage(_ value: String, entries: [CompatibilitySourceEntry]?) -> String {
        if let entries, entries.count > 1 { return "Referenced path \(value) is ambiguous in the enumerated source view." }
        return "Referenced path \(value) was not found in the enumerated source view."
    }

    private static func normalizedPath(_ path: String) -> String {
        var value = path.replacingOccurrences(of: "\\", with: "/")
        while value.hasPrefix("/") { value.removeFirst() }
        return value
    }

    private static func cancelledPlan() -> CompatibilityPlan {
        CompatibilityPlan(outcome: .cancelled, requiredStorageBytes: nil,
                          findings: [.init(id: "cancelled", kind: .enumeration, disposition: .warning,
                                           message: "Compatibility planning was cancelled.", path: nil, expression: nil)],
                          requiredActions: [], bootEvidence: [], isComplete: false,
                          successfulBootGuaranteed: false, secureBootTrustValidated: false)
    }
}
