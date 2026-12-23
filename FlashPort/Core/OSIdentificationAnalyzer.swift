import Foundation

enum OSIdentificationAnalyzer {
    static let perFileLimit = 64 * 1024
    static let aggregateLimit = 256 * 1024

    struct File {
        let path: String
        let size: UInt64
        let read: (UInt64, Int) -> ISOFilesystemReadResult<Data>
    }

    private enum Kind: Equatable { case metadata, repository, layout, boot, volume }
    private struct Signal {
        let distribution: OSDistribution
        let kind: Kind
        let evidence: OSIdentificationEvidence
        let version: String?

        init(_ distribution: OSDistribution, _ kind: Kind, source: String, detail: String, version: String? = nil) {
            self.distribution = distribution
            self.kind = kind
            self.evidence = .init(source: source, description: detail)
            self.version = version
        }
    }

    static func analyzeISO(entries: [ISO9660FilesystemEntry], reader: ISO9660FilesystemReader,
                           volumeIdentifier: String?, bootConfiguration: BootConfigurationAnalysis? = nil,
                           cancellation: InspectionCancellationToken = InspectionCancellationToken()) -> ISOFilesystemReadResult<OSIdentificationResult> {
        analyze(entries, volumeIdentifier: volumeIdentifier, boot: bootConfiguration, cancellation: cancellation) { entry in
            guard entry.type == .regularFile else { return nil }
            return File(path: entry.pathString, size: entry.logicalSize) { offset, length in
                reader.readFileRange(entry, offset: offset, length: length, cancellation: cancellation)
            }
        }
    }

    static func analyzeUDF(entries: [UDFFilesystemEntry], reader: UDFFilesystemReader,
                           volumeIdentifier: String?, bootConfiguration: BootConfigurationAnalysis? = nil,
                           cancellation: InspectionCancellationToken = InspectionCancellationToken()) -> ISOFilesystemReadResult<OSIdentificationResult> {
        analyze(entries, volumeIdentifier: volumeIdentifier, boot: bootConfiguration, cancellation: cancellation) { entry in
            guard entry.type == .regularFile else { return nil }
            return File(path: entry.pathString, size: entry.logicalSize) { offset, length in
                reader.readFileRange(entry, offset: offset, length: length, cancellation: cancellation)
            }
        }
    }

    static func analyzeFiles(_ files: [File], volumeIdentifier: String? = nil,
                             bootConfiguration: BootConfigurationAnalysis? = nil,
                             cancellation: InspectionCancellationToken = InspectionCancellationToken()) -> ISOFilesystemReadResult<OSIdentificationResult> {
        analyze(files, volumeIdentifier: volumeIdentifier, boot: bootConfiguration, cancellation: cancellation) { $0 }
    }

    private static func analyze<Entry>(_ entries: [Entry], volumeIdentifier: String?, boot: BootConfigurationAnalysis?,
                                       cancellation: InspectionCancellationToken,
                                       fileFor: (Entry) -> File?) -> ISOFilesystemReadResult<OSIdentificationResult> {
        var inventory: [String: File] = [:]
        var collisions: Set<String> = []
        for entry in entries {
            if cancellation.isCancelled { return cancelled() }
            guard let file = fileFor(entry) else { continue }
            let path = file.path.hasPrefix("/") ? String(file.path.dropFirst()) : file.path
            let key = path.lowercased()
            guard metadataPath(key) || layoutPath(key) else { continue }
            if inventory[key] != nil { collisions.insert(key) }
            else { inventory[key] = file }
        }
        if cancellation.isCancelled { return cancelled() }

        var signals: [Signal] = []
        var issues: [BootConfigurationFileIssue] = []
        var otherProducts: [OSIdentificationEvidence] = []
        var requested = 0
        var metadataFiles = 0
        for key in inventory.keys.sorted() {
            if cancellation.isCancelled { return cancelled() }
            guard let file = inventory[key] else { continue }
            if collisions.contains(key) {
                issues.append(.init(path: file.path, status: .unsupported, message: "Ambiguous OS marker path."))
                inventory.removeValue(forKey: key)
                continue
            }
            guard metadataPath(key) else { continue }
            metadataFiles += 1
            if metadataFiles > 128 {
                if metadataFiles == 129 {
                    issues.append(.init(path: file.path, status: .unsupported, message: "OS metadata file count exceeds 128."))
                }
                continue
            }
            guard file.size <= UInt64(perFileLimit) else {
                issues.append(.init(path: file.path, status: .unsupported, message: "OS metadata file exceeds 64 KiB."))
                continue
            }
            let count = Int(file.size)
            guard count <= aggregateLimit - requested else {
                issues.append(.init(path: file.path, status: .incomplete, message: "OS metadata exceeds the remaining 256 KiB read budget."))
                continue
            }
            let result: ISOFilesystemReadResult<Data>
            if count == 0 { result = .success(Data()) }
            else {
                requested += count
                result = file.read(0, count)
            }
            if cancellation.isCancelled || result.status == .cancelled { return cancelled() }
            guard result.status == .success, let data = result.value, data.count == count else {
                issues.append(.init(path: file.path, status: result.status == .success ? .incomplete : result.status,
                                    message: result.message ?? "OS metadata read was short."))
                continue
            }
            do {
                guard var text = String(data: data, encoding: .utf8), !text.contains("\0") else {
                    throw MetadataError("Expected UTF-8 text without NUL characters.")
                }
                if text.hasPrefix("\u{feff}") { text.removeFirst() }
                let records = try parseMetadata(text, path: key, cancellation: cancellation)
                if cancellation.isCancelled { return cancelled() }
                for record in records {
                    if key.hasPrefix("dists/") {
                        if product(record.name) == .debian {
                            signals.append(.init(.debian, .repository, source: file.path, detail: "Debian repository origin."))
                        }
                    } else if let distribution = product(record.name) {
                        signals.append(.init(distribution, .metadata, source: file.path, detail: record.name, version: record.version))
                    } else {
                        otherProducts.append(.init(source: file.path, description: String(record.name.prefix(160))))
                    }
                }
            } catch let error as MetadataError {
                issues.append(.init(path: file.path, status: .malformed, message: error.message))
            } catch {
                return .failure(.ioFailure, "OS metadata parsing failed.")
            }
        }

        signals.append(contentsOf: layoutSignals(inventory, ambiguousInstallImage: !installImages.isDisjoint(with: collisions)))
        if let volumeIdentifier, let distribution = hint(volumeIdentifier) {
            signals.append(.init(distribution, .volume, source: "Volume identifier", detail: volumeIdentifier))
        }
        if let boot {
            if !boot.isComplete {
                issues.append(.init(path: "Boot configuration", status: .incomplete, message: "Boot configuration analysis is incomplete."))
            }
            var reported: Set<OSDistribution> = []
            for dependency in boot.dependencies {
                if cancellation.isCancelled { return cancelled() }
                guard dependency.resolution == .literal, let value = dependency.literalValue else { continue }
                let match: (OSDistribution, String)?
                switch dependency.type {
                case .bootLabel:
                    match = hint(value) == .archLinux ? (.archLinux, "boot label") : nil
                case .filesystemLabel, .liveMediaLabel, .stage2Label:
                    match = hint(value).map { ($0, "boot label") }
                case .kernelPath:
                    let path = value.hasPrefix("/") ? String(value.dropFirst()).lowercased() : value.lowercased()
                    if (inventory[path]?.size ?? 0) == 0 { match = nil }
                    else if path.hasPrefix("arch/boot/") { match = (.archLinux, "listed Arch kernel path") }
                    else if path == "boot/gentoo" || path == "isolinux/gentoo" { match = (.gentoo, "listed Gentoo kernel path") }
                    else { match = nil }
                default:
                    match = nil
                }
                if let (distribution, detail) = match, reported.insert(distribution).inserted {
                    signals.append(.init(distribution, .boot, source: dependency.sourcePath,
                                         detail: "Line \(dependency.lineNumber): \(detail) \(value)"))
                }
            }
        }

        let groups = Dictionary(grouping: signals, by: \.distribution)
        let claimed = Set(signals.filter { $0.kind == .metadata }.map(\.distribution))
        let corroborated = groups.filter { distribution, evidence in
            let kinds = evidence.map(\.kind)
            if distribution == .windows || distribution == .windowsPE { return evidence.count >= 2 }
            if kinds.contains(.metadata) {
                return kinds.contains(.layout) || kinds.contains(.boot) || kinds.contains(.volume)
                    || kinds.contains(.repository)
            }
            if distribution == .debian && kinds.contains(.repository) {
                return kinds.contains(.layout) && (kinds.contains(.boot) || kinds.contains(.volume))
            }
            if distribution == .archLinux && kinds.contains(.layout) && kinds.contains(.volume) { return true }
            return (distribution == .gentoo || distribution == .archLinux) && kinds.contains(.layout) && kinds.contains(.boot)
        }
        let credible = claimed.union(corroborated.keys)
        var conflicts: [OSIdentificationEvidence] = []
        let selected: OSDistribution
        if credible.count > 1 || (!credible.isEmpty && !otherProducts.isEmpty) {
            selected = .unknown
            conflicts = signals.filter { credible.contains($0.distribution) }.map(\.evidence) + otherProducts
            issues.append(.init(path: "OS evidence", status: .unsupported, message: "Conflicting OS identities."))
        } else {
            selected = corroborated.keys.first ?? .unknown
            if selected != .unknown {
                // A reused label may disagree with a credible identity.
                conflicts = signals.filter {
                    $0.distribution != selected && $0.kind != .layout && $0.kind != .repository
                        && !(selected == .windowsPE && $0.distribution == .windows && $0.kind == .volume)
                }.map(\.evidence)
            }
        }

        let supporting = selected == .unknown
            ? signals.map(\.evidence).filter { !conflicts.contains($0) } + (credible.isEmpty ? otherProducts : [])
            : (groups[selected] ?? []).map(\.evidence)
        let selectedSignals = groups[selected] ?? []
        let versions = Set(selectedSignals.compactMap(\.version))
        if versions.count > 1 {
            conflicts += selectedSignals.filter { $0.version != nil }.map(\.evidence)
            issues.append(.init(path: "OS version", status: .unsupported, message: "Release metadata declares conflicting versions."))
        }
        let family: OSFamily
        switch selected {
        case .windows, .windowsPE: family = .windows
        case .unknown: family = .unknown
        default: family = .linux
        }
        let confidence: OSIdentificationConfidence
        if selected == .unknown { confidence = .low }
        else if issues.isEmpty && conflicts.isEmpty && selectedSignals.contains(where: { $0.kind == .metadata })
            && selectedSignals.contains(where: { $0.kind == .layout }) { confidence = .high }
        else { confidence = .medium }

        if cancellation.isCancelled { return cancelled() }
        return .success(.init(family: family, distribution: selected, version: versions.count == 1 ? versions.first : nil,
                              confidence: confidence, supportingEvidence: supporting, conflictingEvidence: conflicts,
                              isComplete: issues.isEmpty, issues: issues))
    }

    private static func cancelled() -> ISOFilesystemReadResult<OSIdentificationResult> {
        .failure(.cancelled, "OS identification cancelled.")
    }

    private static func metadataPath(_ path: String) -> Bool {
        if path == ".disk/info" || path == ".treeinfo" { return true }
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        return parts.count == 3 && parts[0] == "dists" && !parts[1].isEmpty && parts[2] == "release"
    }

    private static let installImages: Set<String> = ["sources/install.wim", "sources/install.esd", "sources/install.swm"]
    private static let windowsBootFiles: Set<String> = ["boot/bcd", "efi/microsoft/boot/bcd", "bootmgr", "bootmgr.efi"]
    private static func layoutPath(_ path: String) -> Bool {
        path == "livecd" || path == "image.squashfs" || path == "sources/boot.wim"
            || installImages.contains(path) || windowsBootFiles.contains(path)
            || path.hasPrefix("casper/") || path.hasPrefix("liveos/") || path.hasPrefix("arch/")
            || path.hasPrefix("install.amd/") || path.hasPrefix("install.386/")
            || path.hasPrefix("live/") || path.hasPrefix("images/pxeboot/")
            || path == "boot/gentoo" || path == "isolinux/gentoo"
    }

    private static func layoutSignals(_ inventory: [String: File], ambiguousInstallImage: Bool) -> [Signal] {
        let keys = inventory.keys.sorted()
        func first(_ predicate: (String) -> Bool) -> String? {
            keys.first { key in (inventory[key]?.size ?? 0) > 0 && predicate(key) }
        }
        var signals: [Signal] = []
        func add(_ distribution: OSDistribution, _ key: String) {
            if let file = inventory[key] {
                signals.append(.init(distribution, .layout, source: file.path, detail: "Recognized media layout marker."))
            }
        }

        if let casper = first({ $0.hasPrefix("casper/") }) {
            add(.ubuntu, casper)
            add(.linuxMint, casper)
        }
        if let key = first({ $0.hasPrefix("install.amd/") || $0.hasPrefix("install.386/") || $0.hasPrefix("live/") }) {
            add(.debian, key)
        }
        if let key = first({ $0.hasPrefix("liveos/") || $0.hasPrefix("images/pxeboot/") }) {
            add(.fedora, key)
        }
        if let key = first({ $0.hasPrefix("arch/boot/") }),
           let payload = first({ $0.hasPrefix("arch/") && $0.hasSuffix("/airootfs.sfs") }) {
            add(.archLinux, key)
            add(.archLinux, payload)
        }
        if inventory["livecd"] != nil,
           let payload = first({ $0 == "image.squashfs" || $0 == "boot/gentoo" || $0 == "isolinux/gentoo" }) {
            add(.gentoo, "livecd")
            add(.gentoo, payload)
        }
        if let boot = first({ $0 == "sources/boot.wim" }) {
            let install = first { installImages.contains($0) }
            let bootSupport = first { windowsBootFiles.contains($0) }
            if let install {
                add(.windows, boot)
                add(.windows, install)
                if let bootSupport { add(.windows, bootSupport) }
            } else if let bootSupport, !ambiguousInstallImage {
                add(.windowsPE, boot)
                add(.windowsPE, bootSupport)
            }
        }
        return signals
    }

    private static let productNames: [(String, OSDistribution)] = [
        ("linux mint", .linuxMint), ("arch linux", .archLinux), ("gentoo", .gentoo),
        ("ubuntu", .ubuntu), ("debian", .debian), ("fedora", .fedora)
    ]

    private static func product(_ name: String) -> OSDistribution? {
        let lower = name.lowercased()
        return productNames.first { prefix, _ in
            lower == prefix || lower.hasPrefix(prefix + " ") || lower.hasPrefix(prefix + "-")
        }?.1
    }

    private static func hint(_ label: String) -> OSDistribution? {
        let value = label.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalized = value.replacingOccurrences(of: "_", with: " ")
        if let distribution = product(normalized) { return distribution }
        if value.range(of: #"(?i)^ARCH_[0-9]{6}$"#, options: .regularExpression) != nil { return .archLinux }
        if value.lowercased() == "linuxmint" || value.lowercased().hasPrefix("linuxmint-") { return .linuxMint }
        if value.lowercased().hasPrefix("windows ") || value.lowercased() == "windows" { return .windows }
        return nil
    }

    private struct MetadataError: Error {
        let message: String
        init(_ message: String) { self.message = message }
    }

    private struct ProductRecord {
        let name: String
        let version: String?
    }

    private static func explicitVersion(_ value: String) -> String? {
        value.range(of: #"^[0-9]{1,8}(\.[0-9]{1,8}){0,3}$"#, options: .regularExpression) == nil ? nil : value
    }

    private static func parseMetadata(_ text: String, path: String,
                                      cancellation: InspectionCancellationToken) throws -> [ProductRecord] {
        let normalized = text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
        let lines = normalized.split(separator: "\n")
        if path == ".disk/info" {
            guard let first = lines.lazy.map({ $0.trimmingCharacters(in: .whitespaces) }).first(where: { !$0.isEmpty }) else {
                throw MetadataError("Empty .disk/info.")
            }
            let candidates = ["Debian GNU/Linux", "Gentoo Linux"] + productNames.map(\.0)
            let name = candidates.first {
                first.lowercased() == $0.lowercased() || first.lowercased().hasPrefix($0.lowercased() + " ")
            }
            guard let name else { return [.init(name: first, version: nil)] }
            let suffix = first.dropFirst(name.count).split(whereSeparator: \.isWhitespace)
            let version = suffix.first.flatMap { explicitVersion(String($0)) }
            return [.init(name: name, version: version)]
        }

        var fields: [String: String] = [:]
        var section: String?
        let tree = path == ".treeinfo"
        for raw in lines {
            if cancellation.isCancelled { return [] }
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }
            if tree && line.hasPrefix("[") {
                guard line.hasSuffix("]"), line.count > 2 else { throw MetadataError("Invalid .treeinfo section.") }
                section = String(line.dropFirst().dropLast()).lowercased()
                continue
            }
            if tree && section != "release" && section != "general" {
                guard section != nil else { throw MetadataError("Missing .treeinfo section.") }
                continue
            }
            if !tree && (raw.hasPrefix(" ") || raw.hasPrefix("\t")) { continue }
            let parts = line.split(separator: tree ? "=" : ":", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else { throw MetadataError("Invalid release metadata field.") }
            let key = parts[0].trimmingCharacters(in: .whitespaces).lowercased()
            let value = parts[1].trimmingCharacters(in: .whitespaces)
            let field = section.map { "\($0).\(key)" } ?? key
            let identityFields: Set<String> = ["release.name", "release.version", "general.family", "general.version", "origin", "version"]
            guard identityFields.contains(field) else { continue }
            guard !value.isEmpty else { throw MetadataError("Empty identity or version field in release metadata.") }
            if let prior = fields[field], prior != value { throw MetadataError("Conflicting duplicate field in release metadata.") }
            fields[field] = value
        }
        var products: [ProductRecord] = []
        if tree {
            for (section, key) in [("release", "name"), ("general", "family")] {
                if let name = fields["\(section).\(key)"] {
                    products.append(.init(name: name, version: fields["\(section).version"].flatMap(explicitVersion)))
                }
            }
        } else if let origin = fields["origin"] {
            products.append(.init(name: origin, version: fields["version"].flatMap(explicitVersion)))
        }
        guard !products.isEmpty else { throw MetadataError("Release metadata lacks a product identity.") }
        return products
    }
}
