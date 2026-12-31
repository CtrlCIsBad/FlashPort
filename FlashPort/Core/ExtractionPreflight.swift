import Foundation

enum ExtractionPreflightSeverity: String, Equatable, Sendable { case blocking, warning, information }
enum ExtractionPreflightIssueKind: String, Equatable, Sendable {
    case sourceEnumeration, staleInventory, sourceDestinationOverlap, destinationNotRoot, providerUncertain
    case unsupportedFilesystem, readOnly, unknownCriticalMetadata, existingPath, unsafeDestinationName
    case fileTooLarge, capacityInsufficient, allocationUnitUnknown, arithmeticOverflow, cancelled, writeCapabilityUnverified
    case sourceIdentityUnverified
}
struct ExtractionPreflightIssue: Equatable, Sendable {
    let kind: ExtractionPreflightIssueKind
    let severity: ExtractionPreflightSeverity
    let message: String
    let path: String?
}
struct ExtractionPreflightReport: Equatable, Sendable {
    let isWriteReady: Bool
    let inventory: ExtractionReadyInventory?
    let requiredAllocatedBytes: UInt64?
    let availableCapacityBytes: UInt64?
    let issues: [ExtractionPreflightIssue]
    /// Present only for an affirmative report and binds its diagnostic probe evidence to the
    /// destination session that was actually checked.
    let destinationSessionID: UUID?
    let operationID: UUID?
    let sourceSessionID: UUID?
    let sourceValidationID: UUID?
    private let issuanceSeal: UUID?

    init(isWriteReady: Bool, inventory: ExtractionReadyInventory?, requiredAllocatedBytes: UInt64?,
         availableCapacityBytes: UInt64?, issues: [ExtractionPreflightIssue], destinationSessionID: UUID? = nil,
         operationID: UUID? = nil, sourceSessionID: UUID? = nil, sourceValidationID: UUID? = nil) {
        self.isWriteReady = isWriteReady
        self.inventory = inventory
        self.requiredAllocatedBytes = requiredAllocatedBytes
        self.availableCapacityBytes = availableCapacityBytes
        self.issues = issues
        self.destinationSessionID = destinationSessionID
        self.operationID = operationID
        self.sourceSessionID = sourceSessionID
        self.sourceValidationID = sourceValidationID
        self.issuanceSeal = nil
    }

    fileprivate init(isWriteReady: Bool, inventory: ExtractionReadyInventory?, requiredAllocatedBytes: UInt64?,
                     availableCapacityBytes: UInt64?, issues: [ExtractionPreflightIssue], destinationSessionID: UUID?,
                     operationID: UUID, sourceSessionID: UUID, sourceValidationID: UUID, issuanceSeal: UUID) {
        self.isWriteReady = isWriteReady
        self.inventory = inventory
        self.requiredAllocatedBytes = requiredAllocatedBytes
        self.availableCapacityBytes = availableCapacityBytes
        self.issues = issues
        self.destinationSessionID = destinationSessionID
        self.operationID = operationID
        self.sourceSessionID = sourceSessionID
        self.sourceValidationID = sourceValidationID
        self.issuanceSeal = issuanceSeal
    }

    var isAuthenticallyIssued: Bool { issuanceSeal != nil }
}

/// Read-only check against a complete trusted source inventory and a descriptor-based destination session.
/// Its capacity estimate is not a reservation and cannot guarantee future free space. A diagnostic
/// probe is session-specific evidence only; actual extraction must obtain fresh evidence bound to
/// the extraction operation's source and destination sessions.
enum ExtractionPreflight {
    static let fatMaximumFileSize: UInt64 = 4_294_967_295
    static let reserveFloorBytes: UInt64 = 16 * 1024 * 1024

    static func evaluate(source: ExtractionSourceSession, sourceURL: URL, destination: ExtractionDestinationSession,
                         metadata: DestinationVolumeMetadata, probeReport: ExtractionProbeReport? = nil,
                         operationID: UUID? = nil,
                         cancellation: InspectionCancellationToken = InspectionCancellationToken())
        -> ExtractionPreflightReport {
        var issues: [ExtractionPreflightIssue] = []
        func block(_ kind: ExtractionPreflightIssueKind, _ message: String, _ path: String? = nil) {
            issues.append(ExtractionPreflightIssue(kind: kind, severity: .blocking, message: message, path: path))
        }
        guard !cancellation.isCancelled else {
            block(.cancelled, "Preflight was cancelled.")
            return ExtractionPreflightReport(isWriteReady: false, inventory: nil, requiredAllocatedBytes: nil,
                                             availableCapacityBytes: metadata.availableCapacity, issues: issues)
        }
        let sourceIdentity = source.sourceIdentity
        let destinationDevice: String?
        do { destinationDevice = try destination.freshRootDeviceIdentifier(cancellation: cancellation) }
        catch { destinationDevice = nil }
        if let sourceIdentity, sourceIdentity.isFreshOpenedObjectEvidence,
           sourceURL.isFileURL,
           sourceURL.resolvingSymlinksInPath().standardizedFileURL.path == sourceIdentity.resolvedPath,
           let sourceDevice = sourceIdentity.deviceIdentifier, let destinationDevice {
            if sourceDevice == destinationDevice || overlaps(sourceURL, destination.destinationURL) {
                block(.sourceDestinationOverlap, "The opened ISO resides on or overlaps the selected destination volume.")
            }
        } else {
            block(.sourceIdentityUnverified, "Fresh identity from the opened source and active destination root could not be compared.")
            if sourceURL.isFileURL && overlaps(sourceURL, destination.destinationURL) {
                block(.sourceDestinationOverlap, "The selected destination overlaps the ISO source path.")
            }
        }
        if operationID == nil { block(.writeCapabilityUnverified, "Preflight is not bound to an active extraction operation.") }
        if metadata.isVolumeRoot == false { block(.destinationNotRoot, "Select the destination volume root; extraction into a subfolder is not supported.") }
        else if metadata.isVolumeRoot == nil { block(.unknownCriticalMetadata, "The selected location is not confirmed to be the volume root.") }
        if metadata.isReadOnly == true { block(.readOnly, "The destination volume is reported read-only.") }
        else if metadata.isReadOnly == nil { block(.unknownCriticalMetadata, "Destination write capability is unknown.") }
        if probeReport?.outcome != .passed || probeReport?.destinationSessionID != destination.sessionID {
            block(.writeCapabilityUnverified, "A successful feasibility probe for this active destination session is required; read-only metadata does not prove that writes succeed.")
        }
        if metadata.providerStatus == .confirmedUbiquitous || metadata.providerStatus == .unavailable {
            block(.providerUncertain, "Provider-backed storage identity is uncertain; backing-storage metadata is not accepted as destination-volume evidence.")
        }
        // Some removable USB filesystems do not report volumeIsInternal. Treat that
        // uncertainty as acceptable only when independent metadata says the volume is
        // local and removable; unknown must never itself be interpreted as external.
        let externalityEstablished = metadata.isInternal == false
            || (metadata.isInternal == nil && metadata.isRemovable == true)
        if !externalityEstablished || metadata.isLocal != true {
            block(.providerUncertain, "The destination is not confirmed local and external/removable.")
        }
        guard [.fat32, .fat, .exFAT, .ntfs, .apfs, .hfsPlus].contains(metadata.filesystemKind) else {
            block(.unsupportedFilesystem, "The destination filesystem is not in the supported removable-media preflight profile.")
            return ExtractionPreflightReport(isWriteReady: false, inventory: nil, requiredAllocatedBytes: nil,
                                             availableCapacityBytes: metadata.availableCapacity, issues: issues)
        }
        guard let available = metadata.availableCapacity else { block(.unknownCriticalMetadata, "Available destination capacity is unknown.") ; return ExtractionPreflightReport(isWriteReady: false, inventory: nil, requiredAllocatedBytes: nil, availableCapacityBytes: nil, issues: issues) }
        let unit: UInt64?
        do { unit = try destination.credibleAllocationUnitSize(cancellation: cancellation) }
        catch {
            let cancelled = (error as? ExtractionDestinationError) == .cancelled
            block(cancelled ? .cancelled : .allocationUnitUnknown,
                  "Destination allocation-unit evidence could not be read safely.")
            return ExtractionPreflightReport(isWriteReady: false, inventory: nil, requiredAllocatedBytes: nil,
                                             availableCapacityBytes: available, issues: issues)
        }
        guard let unit, unit >= 512, unit <= 16 * 1024 * 1024, unit.nonzeroBitCount == 1 else {
            block(.allocationUnitUnknown, "A credible destination allocation-unit size is unavailable; allocated storage cannot be estimated safely.")
            return ExtractionPreflightReport(isWriteReady: false, inventory: nil, requiredAllocatedBytes: nil,
                                             availableCapacityBytes: available, issues: issues)
        }
        guard !cancellation.isCancelled else {
            block(.cancelled, "Preflight was cancelled.")
            return ExtractionPreflightReport(isWriteReady: false, inventory: nil, requiredAllocatedBytes: nil, availableCapacityBytes: available, issues: issues)
        }
        let sourceResult = source.validatedExtractionInventory(cancellation: cancellation)
        guard sourceResult.status == .success, let inventory = sourceResult.value else {
            block(sourceResult.status == .cancelled ? .cancelled : .sourceEnumeration,
                  sourceResult.message ?? "Source enumeration did not produce a complete trusted inventory.")
            return ExtractionPreflightReport(isWriteReady: false, inventory: nil, requiredAllocatedBytes: nil,
                                             availableCapacityBytes: available, issues: issues)
        }
        guard inventory.sessionID == source.sessionID else {
            block(.staleInventory, "The extraction inventory does not belong to the active source session.")
            return ExtractionPreflightReport(isWriteReady: false, inventory: nil, requiredAllocatedBytes: nil,
                                             availableCapacityBytes: available, issues: issues)
        }

        var total: UInt64 = 0
        var directoryCount: UInt64 = 1 // the destination root directory also needs entries/cluster space
        var directoryEntryOverhead: UInt64 = 0
        var valid = true
        for item in inventory.entries {
            if cancellation.isCancelled { block(.cancelled, "Preflight was cancelled."); valid = false; break }
            let entry = item.entry
            guard validateDestinationPath(entry.path, kind: entry.kind, filesystem: metadata.filesystemKind) else {
                block(.unsafeDestinationName, "The source path cannot be represented safely on the destination.", entry.path.value)
                valid = false
                continue
            }
            let leafUnits = UInt64(entry.path.components.last?.utf16.count ?? 0)
            let directoryRecords: UInt64
            switch metadata.filesystemKind {
            case .fat, .fat32:
                directoryRecords = (leafUnits + 12) / 13 + 1 // LFN records plus short entry
            case .exFAT:
                directoryRecords = 2 + (leafUnits + 14) / 15 // primary, stream extension and name records
            default:
                directoryRecords = 8 // conservative directory bookkeeping estimate
            }
            let (entryBytes, entryMulOverflow) = directoryRecords.multipliedReportingOverflow(by: 32)
            let (nextEntryOverhead, entryAddOverflow) = directoryEntryOverhead.addingReportingOverflow(entryBytes)
            if entryMulOverflow || entryAddOverflow {
                block(.arithmeticOverflow, "Directory-entry overhead estimate overflowed.", entry.path.value)
                valid = false
                break
            }
            directoryEntryOverhead = nextEntryOverhead
            if entry.kind == .directory {
                let (nextCount, overflow) = directoryCount.addingReportingOverflow(1)
                if overflow { block(.arithmeticOverflow, "Directory count overflowed."); valid = false; break }
                directoryCount = nextCount
                continue
            }
            let maxFile = metadata.filesystemKind == .fat32 || metadata.filesystemKind == .fat
                ? min(metadata.effectiveMaximumFileSize ?? fatMaximumFileSize, fatMaximumFileSize)
                : metadata.effectiveMaximumFileSize
            if let maxFile, entry.logicalSizeBytes > maxFile {
                block(.fileTooLarge, "File exceeds the destination's effective maximum individual file size.", entry.path.value)
                valid = false
            } else if maxFile == nil {
                block(.unknownCriticalMetadata, "Maximum individual file size is unknown.", entry.path.value)
                valid = false
            }
            guard let rounded = roundedUp(entry.logicalSizeBytes, to: unit) else {
                block(.arithmeticOverflow, "Allocated-size estimate overflowed.", entry.path.value)
                valid = false
                continue
            }
            let (next, overflow) = total.addingReportingOverflow(rounded)
            guard !overflow else { block(.arithmeticOverflow, "Total allocated-size estimate overflowed."); valid = false; break }
            total = next
        }
        let directoryCharge = max(UInt64(4096), unit)
        guard let roundedDirectoryCharge = roundedUp(directoryCharge, to: unit),
              let roundedEntryOverhead = roundedUp(directoryEntryOverhead, to: unit) else {
            block(.arithmeticOverflow, "Directory-entry overhead estimate overflowed.")
            return ExtractionPreflightReport(isWriteReady: false, inventory: nil, requiredAllocatedBytes: nil,
                                             availableCapacityBytes: available, issues: issues)
        }
        let dirOverhead = directoryCount.multipliedReportingOverflow(by: roundedDirectoryCharge)
        if dirOverhead.overflow { block(.arithmeticOverflow, "Directory-entry overhead estimate overflowed."); valid = false }
        else {
            let (withDirectories, directoryAddOverflow) = total.addingReportingOverflow(dirOverhead.partialValue)
            let (next, entriesAddOverflow) = withDirectories.addingReportingOverflow(roundedEntryOverhead)
            if directoryAddOverflow || entriesAddOverflow { block(.arithmeticOverflow, "Allocated-size estimate overflowed."); valid = false } else { total = next }
        }
        if valid && !cancellation.isCancelled {
            let reserve = max(reserveFloorBytes, available / 20)
            let (required, overflow) = total.addingReportingOverflow(reserve)
            if overflow { block(.arithmeticOverflow, "Capacity reserve estimate overflowed."); valid = false }
            else if required > available { block(.capacityInsufficient, "Estimated allocated storage plus reserve exceeds available destination capacity."); valid = false }
            else { total = required }
        }
        if !cancellation.isCancelled {
            do {
                let occupied = try destination.existingPlannedPaths(inventory.entries.map(\.entry.path), cancellation: cancellation)
                if !occupied.isEmpty { block(.existingPath, "Planned destination paths already exist and will not be adopted or overwritten: \(occupied.prefix(8).joined(separator: ", ")).") ; valid = false }
            } catch {
                let wasCancelled = (error as? ExtractionDestinationError) == .cancelled
                block(wasCancelled ? .cancelled : .existingPath,
                      "Destination path preflight failed safely: \(String(describing: error))")
                valid = false
            }
        }
        if cancellation.isCancelled {
            block(.cancelled, "Preflight was cancelled before it could publish a result.")
            valid = false
        }
        let ready = valid && issues.isEmpty
        if ready, let operationID {
            return ExtractionPreflightReport(isWriteReady: true, inventory: inventory,
                requiredAllocatedBytes: total, availableCapacityBytes: available, issues: issues,
                destinationSessionID: destination.sessionID, operationID: operationID,
                sourceSessionID: source.sessionID, sourceValidationID: inventory.validationID,
                issuanceSeal: UUID())
        }
        return ExtractionPreflightReport(isWriteReady: false, inventory: nil,
            requiredAllocatedBytes: nil, availableCapacityBytes: available, issues: issues)
    }

    private static func overlaps(_ source: URL, _ destination: URL) -> Bool {
        let src = source.standardizedFileURL.path
        let dst = destination.standardizedFileURL.path
        return src == dst || src.hasPrefix(dst.hasSuffix("/") ? dst : dst + "/") || dst.hasPrefix(src.hasSuffix("/") ? src : src + "/")
    }

    private static func roundedUp(_ value: UInt64, to unit: UInt64) -> UInt64? {
        guard unit > 0 else { return nil }
        if value == 0 { return 0 }
        let (plus, addOverflow) = value.addingReportingOverflow(unit - 1)
        guard !addOverflow else { return nil }
        let (rounded, multiplyOverflow) = (plus / unit).multipliedReportingOverflow(by: unit)
        return multiplyOverflow ? nil : rounded
    }

    private static func validateDestinationPath(_ path: ExtractionRelativePath, kind: ExtractionEntryKind,
                                                filesystem: DestinationFilesystemKind) -> Bool {
        let reserved: Set<String> = ["CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"]
        for component in path.components {
            guard component.utf16.count <= 255, !component.hasSuffix("."), !component.hasSuffix(" "),
                  !component.unicodeScalars.contains(where: { $0.value < 0x20 || (0x7f...0x9f).contains($0.value) }),
                  !component.contains(where: { "<>:\"|?*".contains($0) }) else { return false }
            let stem = String(component.split(separator: ".", maxSplits: 1, omittingEmptySubsequences: false).first ?? "").uppercased()
            if reserved.contains(stem) { return false }
            if filesystem == .fat32 || filesystem == .fat || filesystem == .exFAT {
                guard !component.contains("/") && !component.contains("\\") else { return false }
            }
        }
        return kind == .directory || kind == .regularFile
    }
}
