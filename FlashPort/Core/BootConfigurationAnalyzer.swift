import Foundation

enum BootConfigurationAnalyzer {
    static let perFileLimit = 256 * 1024
    static let aggregateLimit: UInt64 = 4 * 1024 * 1024
    static let fileLimit = 128
    static let lineLimit = 16 * 1024

    private enum Format: Equatable { case grub, syslinux, bls }
    private enum GrubBlock: Equatable { case menuentry, platformConditional }
    private struct Source {
        let path: String
        let size: UInt64
        let read: (UInt64, Int) -> ISOFilesystemReadResult<Data>
    }

    static func analyzeSources(_ sources: [BootConfigurationAnalyzerTestSource], cancellation: InspectionCancellationToken,
                               onRead: ((Int) -> Void)? = nil) -> ISOFilesystemReadResult<BootConfigurationAnalysis> {
        analyze(sources, cancellation: cancellation) { source in
            Source(path: source.path, size: source.declaredSize, read: { offset, length in
                onRead?(length)
                guard let data = source.data else { return .failure(.ioFailure, "Synthetic provider failure.") }
                return .success(data.subdata(in: Int(offset)..<(Int(offset) + length)))
            })
        }
    }

    static func analyzeISO(entries: [ISO9660FilesystemEntry], reader: ISO9660FilesystemReader,
                           cancellation: InspectionCancellationToken = InspectionCancellationToken()) -> ISOFilesystemReadResult<BootConfigurationAnalysis> {
        analyze(entries, cancellation: cancellation) { entry in
            guard entry.type == .regularFile else { return nil }
            return Source(path: entry.pathString, size: entry.logicalSize, read: { offset, length in
                reader.readFileRange(entry, offset: offset, length: length, cancellation: cancellation)
            })
        }
    }

    static func analyzeUDF(entries: [UDFFilesystemEntry], reader: UDFFilesystemReader,
                           cancellation: InspectionCancellationToken = InspectionCancellationToken()) -> ISOFilesystemReadResult<BootConfigurationAnalysis> {
        analyze(entries, cancellation: cancellation) { entry in
            guard entry.type == .regularFile else { return nil }
            return Source(path: entry.pathString, size: entry.logicalSize, read: { offset, length in
                reader.readFileRange(entry, offset: offset, length: length, cancellation: cancellation)
            })
        }
    }

    private static func analyze<Entry>(_ entries: [Entry], cancellation: InspectionCancellationToken,
                                       sourceFor: (Entry) -> Source?) -> ISOFilesystemReadResult<BootConfigurationAnalysis> {
        var dependencies: [BootConfigurationDependency] = []
        var issues: [BootConfigurationFileIssue] = []
        var limits: [String] = []
        var bytesRequested: UInt64 = 0
        var bytesRead: UInt64 = 0
        var scanned = 0
        var selected: [(Source, String, Format)] = []
        var seen: Set<String> = []
        var ambiguous: Set<String> = []
        var exceededFileCount = false

        for entry in entries {
            if cancellation.isCancelled { return cancelled() }
            guard let source = sourceFor(entry) else { continue }
            let key = (source.path.hasPrefix("/") ? String(source.path.dropFirst()) : source.path).lowercased()
            guard let format = format(for: key) else { continue }
            if selected.count < fileLimit {
                if !seen.insert(key).inserted { ambiguous.insert(key) }
                selected.append((source, key, format))
            } else {
                exceededFileCount = true
                if seen.contains(key) { ambiguous.insert(key) }
            }
        }
        if exceededFileCount { limits.append("Configuration file count exceeded 128.") }

        for (source, key, format) in selected {
            if cancellation.isCancelled { return cancelled() }
            let isAmbiguous = ambiguous.contains(key)
            if isAmbiguous {
                issues.append(.init(path: source.path, status: .unsupported, message: "Ambiguous configuration path."))
            }
            if source.size > UInt64(perFileLimit) {
                limits.append("\(source.path): file exceeds 256 KiB.")
                continue
            }
            guard source.size <= aggregateLimit - bytesRequested else {
                if !limits.contains("Aggregate configuration read budget exceeded 4 MiB.") {
                    limits.append("Aggregate configuration read budget exceeded 4 MiB.")
                }
                issues.append(.init(path: source.path, status: .incomplete, message: "File exceeds the remaining aggregate read budget."))
                continue
            }
            var buffer = Data()
            var failed = false
            while UInt64(buffer.count) < source.size {
                if cancellation.isCancelled { return cancelled() }
                let offset = UInt64(buffer.count)
                let count = Int(min(64 * 1024, source.size - offset))
                let result = source.read(offset, count)
                if cancellation.isCancelled || result.status == .cancelled { return cancelled() }
                // Count attempted reads, including short or failed requests.
                bytesRequested += UInt64(count)
                bytesRead += UInt64(min(count, result.value?.count ?? 0))
                guard result.status == .success, let chunk = result.value, chunk.count == count else {
                    issues.append(.init(path: source.path, status: result.status == .success ? .incomplete : result.status,
                                        message: result.message ?? "Configuration read was short."))
                    failed = true
                    break
                }
                buffer.append(chunk)
            }
            scanned += 1
            if failed { continue }
            guard let text = String(data: buffer, encoding: .utf8) else {
                issues.append(.init(path: source.path, status: .malformed, message: "Configuration is not valid UTF-8."))
                continue
            }
            guard parse(text, source: source.path, format: format, ambiguous: isAmbiguous, cancellation: cancellation,
                        dependencies: &dependencies, issues: &issues, limits: &limits) else { return cancelled() }
        }

        if cancellation.isCancelled { return cancelled() }
        return .success(.init(dependencies: dependencies, issues: issues, filesScanned: scanned,
                              bytesRead: bytesRead, limitsExceeded: limits, isPotentialOnly: true,
                              isComplete: issues.isEmpty && limits.isEmpty && dependencies.allSatisfy { $0.resolution == .literal }))
    }

    private static func cancelled() -> ISOFilesystemReadResult<BootConfigurationAnalysis> {
        .failure(.cancelled, "Boot configuration analysis cancelled.")
    }

    private static func format(for path: String) -> Format? {
        switch path {
        case "boot/grub/grub.cfg", "efi/boot/grub.cfg", "grub.cfg": return .grub
        case "isolinux/isolinux.cfg", "syslinux/syslinux.cfg", "boot/syslinux/syslinux.cfg", "syslinux.cfg":
            return .syslinux
        default:
            let parts = path.split(separator: "/", omittingEmptySubsequences: false)
            if parts.count == 3, parts[0] == "loader", parts[1] == "entries",
               parts[2].count > 5, parts[2].hasSuffix(".conf") { return .bls }
            return nil
        }
    }

    private struct Word {
        var value = ""
        var dynamic = false
    }

    /// Lexes one logical line across physical lines. Quoting and token boundaries
    /// survive a continuation, including while discarding an oversized line.
    private struct LogicalLine {
        var words: [Word] = []
        var raw = ""
        var byteCount = 0
        var quote: Character?
        var escaped = false
        var word = Word()
        var inWord = false
        var unsupported = false
        var hasNUL = false

        mutating func finishWord() {
            if inWord && byteCount <= BootConfigurationAnalyzer.lineLimit { words.append(word) }
            word = Word()
            inWord = false
        }

        mutating func consume(_ physical: String, cancellation: InspectionCancellationToken) -> Bool {
            byteCount += physical.utf8.count
            // Allow space for the continuation marker until we know whether it is escaped.
            let keep = byteCount <= BootConfigurationAnalyzer.lineLimit + 1
            if keep { raw += physical }
            for (index, character) in physical.enumerated() {
                if index % 256 == 0 && cancellation.isCancelled { return false }
                if character == "\0" { hasNUL = true }
                if escaped {
                    // In double quotes only the shell escape characters lose the backslash.
                    if keep {
                        if quote == "\"" && !"\\\"$\u{60}".contains(character) { word.value.append("\\") }
                        word.value.append(character)
                    }
                    escaped = false
                    inWord = true
                } else if character == "\\" && quote != "'" {
                    escaped = true
                } else if let active = quote {
                    if character == active { quote = nil }
                    else {
                        if active == "\"" && (character == "$" || character == "\u{60}") { word.dynamic = true }
                        if keep { word.value.append(character) }
                    }
                } else {
                    if character == "#" && !inWord { break }
                    if character.isWhitespace { finishWord(); continue }
                    inWord = true
                    if character == "'" || character == "\"" { quote = character; continue }
                    if ";|&<>".contains(character) { unsupported = true }
                    if "$\u{60}*?[".contains(character) { word.dynamic = true }
                    if keep { word.value.append(character) }
                }
            }
            if escaped {
                if keep { raw.removeLast() }
                escaped = false
                byteCount -= 1
                return true
            }
            finishWord()
            return false
        }
    }

    private static func parse(_ text: String, source: String, format: Format, ambiguous: Bool,
                              cancellation: InspectionCancellationToken,
                              dependencies: inout [BootConfigurationDependency],
                              issues: inout [BootConfigurationFileIssue], limits: inout [String]) -> Bool {
        let withoutBOM = text.hasPrefix("\u{feff}") ? String(text.dropFirst()) : text
        let normalized = withoutBOM.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
        var physicalLines = normalized.components(separatedBy: "\n")
        if normalized.hasSuffix("\n") { physicalLines.removeLast() }
        var logical = LogicalLine()
        var startLine = 1
        var continued = false
        var grubBlocks: [GrubBlock] = []
        for (index, physical) in physicalLines.enumerated() {
            if cancellation.isCancelled { return false }
            if !continued { startLine = index + 1 }
            continued = logical.consume(physical, cancellation: cancellation)
            if cancellation.isCancelled { return false }
            if continued { continue }
            if logical.byteCount > lineLimit {
                limits.append("\(source):\(startLine): logical line exceeds 16 KiB.")
            } else if logical.quote != nil || logical.hasNUL {
                issues.append(.init(path: source, status: .malformed, message: "Line \(startLine): unterminated quote or NUL character."))
            } else if !logical.words.isEmpty {
                let context = LineContext(source: source, number: startLine, expression: logical.raw, ambiguous: ambiguous)
                var handled = false
                var controlStatus: ISOFilesystemReadStatus?
                if format == .grub {
                    let command = logical.words[0].value
                    if isSupportedPlatformConditional(logical.raw) {
                        grubBlocks.append(.platformConditional)
                        handled = true
                    } else if command == "if" {
                        handled = true
                        controlStatus = .unsupported
                    } else if command == "fi" {
                        handled = true
                        if logical.words.count == 1, !logical.unsupported,
                           grubBlocks.last == .platformConditional {
                            grubBlocks.removeLast()
                        } else {
                            controlStatus = .malformed
                        }
                    } else if command == "menuentry" || command == "submenu" {
                        handled = true
                        if opensGrubMenuBlock(logical.raw, words: logical.words), !logical.unsupported {
                            grubBlocks.append(.menuentry)
                        } else {
                            controlStatus = .unsupported
                        }
                    } else if command == "}" {
                        handled = true
                        if logical.words.count == 1, !logical.unsupported,
                           grubBlocks.last == .menuentry {
                            grubBlocks.removeLast()
                        } else {
                            controlStatus = .malformed
                        }
                    }
                }
                if handled {
                    if let controlStatus {
                        let message = controlStatus == .malformed
                            ? "Line \(startLine): unbalanced GRUB control block."
                            : "Line \(startLine): unsupported or invalid GRUB control syntax."
                        issues.append(.init(path: source, status: controlStatus, message: message))
                    }
                } else if logical.unsupported || !parseLine(logical.words, format: format, context: context, into: &dependencies) {
                    issues.append(.init(path: source, status: .unsupported, message: "Line \(startLine): unsupported or invalid configuration syntax."))
                }
            }
            logical = LogicalLine()
        }
        if continued {
            if logical.byteCount > lineLimit { limits.append("\(source):\(startLine): logical line exceeds 16 KiB.") }
            issues.append(.init(path: source, status: .malformed, message: "Line \(startLine): dangling continuation."))
        }
        if !grubBlocks.isEmpty {
            issues.append(.init(path: source, status: .malformed, message: "GRUB menuentry or platform conditional block is not closed."))
        }
        return !cancellation.isCancelled
    }

    private static func isSupportedPlatformConditional(_ raw: String) -> Bool {
        let pattern = #"^\s*if\s+\[\s*"x\$grub_platform"\s*=\s*x(?:pc|efi)\s*\];\s*then\s*$"#
        return raw.range(of: pattern, options: .regularExpression) != nil
    }

    private static func opensGrubMenuBlock(_ raw: String, words: [Word]) -> Bool {
        guard words.count >= 3,
              words.allSatisfy({ !$0.dynamic }),
              !words[1].value.isEmpty,
              words.last?.value == "{" else { return false }

        let arguments = Array(words.dropFirst(2).dropLast())
        var index = 0
        while index < arguments.count {
            guard arguments[index].value == "--class",
                  index + 1 < arguments.count else { return false }

            let value = arguments[index + 1].value
            guard !value.isEmpty,
                  !value.hasPrefix("-"),
                  !value.contains("{"),
                  !value.contains("}") else { return false }
            index += 2
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasSuffix("{") else { return false }
        let beforeBrace = trimmed.dropLast().last
        return beforeBrace?.isWhitespace == true
    }

    private struct LineContext {
        let source: String
        let number: Int
        let expression: String
        let ambiguous: Bool

        func add(_ type: BootDependencyType, _ word: Word, into out: inout [BootConfigurationDependency]) {
            let resolution: BootDependencyResolution
            if ambiguous { resolution = .ambiguous }
            else if type == .configurationReference { resolution = .unsupported }
            else { resolution = word.dynamic ? .dynamic : .literal }
            out.append(.init(sourcePath: source, lineNumber: number, originalExpression: expression,
                             type: type, literalValue: resolution == .literal ? word.value : nil, resolution: resolution))
        }
    }

    private static func parseLine(_ words: [Word], format: Format, context: LineContext,
                                  into out: inout [BootConfigurationDependency]) -> Bool {
        let args = words.dropFirst()
        guard !words[0].dynamic else { return false }
        let command = format == .syslinux ? words[0].value.lowercased() : words[0].value

        func paths(_ type: BootDependencyType, multiple: Bool = false) -> Bool {
            guard !args.isEmpty, multiple || args.count == 1, args.allSatisfy({ !$0.value.isEmpty }) else { return false }
            for arg in args { context.add(type, arg, into: &out) }
            return true
        }

        switch (format, command) {
        case (.grub, "search"), (.grub, "search.fs_label"), (.grub, "search.fs_uuid"), (.grub, "search.file"):
            guard let (type, target) = search(command, args: Array(args)) else { return false }
            context.add(type, target, into: &out)
        case (.grub, "linux"), (.grub, "linuxefi"), (.grub, "linux16"):
            guard let kernel = args.first, !kernel.value.isEmpty, !kernel.value.hasPrefix("-") else { return false }
            context.add(.kernelPath, kernel, into: &out)
            return parseArguments(args.dropFirst(), context: context, into: &out)
        case (.grub, "initrd"), (.grub, "initrdefi"), (.grub, "initrd16"):
            return paths(.initrdPath, multiple: true)
        case (.grub, "chainloader"):
            guard args.count == 1, let path = args.first,
                  isSafeGRUBPath(path.value),
                  !path.value.contains("$("), !path.value.contains("`") else { return false }
            context.add(.fileExistence, path, into: &out)
        case (.grub, "terminal_output"):
            let supportedOutputs: Set<String> = ["console", "gfxterm", "serial", "vga_text", "mda_text", "morse", "spkmodem"]
            guard !args.isEmpty, args.allSatisfy({ !($0.dynamic) && supportedOutputs.contains($0.value) }) else { return false }
        case (.grub, "source"), (.grub, "configfile"), (.syslinux, "include"), (.syslinux, "config"):
            return paths(.configurationReference)
        case (.syslinux, "append"):
            return parseArguments(args, context: context, into: &out)
        case (.bls, "options"):
            return parseArguments(args, context: context, into: &out)
        case (.syslinux, "kernel"), (.syslinux, "linux"), (.bls, "linux"):
            return paths(.kernelPath)
        case (.syslinux, "initrd"):
            let images = args.flatMap { word in
                word.value.split(separator: ",", omittingEmptySubsequences: false)
                    .map { Word(value: String($0), dynamic: word.dynamic) }
            }
            guard !images.isEmpty, images.allSatisfy({ !$0.value.isEmpty }) else { return false }
            for image in images { context.add(.initrdPath, image, into: &out) }
        case (.bls, "initrd"): return paths(.initrdPath)
        case (.bls, "efi"): return paths(.efiPath)
        case (.grub, "menuentry"), (.grub, "submenu"), (.grub, "}"),
             (.grub, "set"), (.grub, "insmod"), (.grub, "echo"),
             (.syslinux, "label"), (.syslinux, "menu"), (.syslinux, "default"),
             (.syslinux, "prompt"), (.syslinux, "timeout"), (.syslinux, "ui"),
             (.bls, "title"), (.bls, "version"), (.bls, "machine-id"), (.bls, "sort-key"),
             (.bls, "architecture"):
            break
        default: return false
        }
        return true
    }

    private static func isSafeGRUBPath(_ path: String) -> Bool {
        guard !path.isEmpty, !path.hasPrefix("-"), !path.hasPrefix("+"),
              !path.contains("("), !path.contains(")"), !path.contains("\\"),
              !path.contains(":"), !path.contains(";") else { return false }
        return !path.split(separator: "/", omittingEmptySubsequences: false).contains("..")
    }

    private static func search(_ command: String, args: [Word]) -> (BootDependencyType, Word)? {
        let aliases: [String: BootDependencyType] = [
            "search.fs_label": .filesystemLabel, "search.fs_uuid": .filesystemUUID, "search.file": .fileExistence
        ]
        if let type = aliases[command] {
            // Direct commands accept NAME [VARIABLE] [HINTS], in that order.
            guard let target = args.first, !target.value.isEmpty,
                  args.allSatisfy({ !$0.value.isEmpty && !$0.value.hasPrefix("-") }) else { return nil }
            return (type, target)
        }

        let modes: [String: BootDependencyType] = [
            "--label": .filesystemLabel, "-l": .filesystemLabel, "--fs-uuid": .filesystemUUID,
            "-u": .filesystemUUID, "--file": .fileExistence, "-f": .fileExistence
        ]
        let hints: Set<String> = ["-h", "--hint", "--hint-bios", "--hint-efi", "--hint-baremetal",
                                  "--hint-ieee1275", "--hint-arc"]
        let flags: Set<String> = ["-n", "--no-floppy", "--efidisk-only", "--cryptodisk-only"]
        var mode: BootDependencyType?
        var target: Word?
        var index = 0
        var optionsEnded = false
        while index < args.count {
            let word = args[index]
            index += 1
            if !optionsEnded && word.value == "--" && !word.dynamic { optionsEnded = true; continue }
            if !optionsEnded && word.value.hasPrefix("-") {
                let pieces = word.value.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                let option = String(pieces[0])
                let value = pieces.count == 2 ? String(pieces[1]) : nil
                if let type = modes[option] {
                    guard value == nil, mode == nil, !word.dynamic else { return nil }
                    mode = type
                } else if flags.contains(option) {
                    guard value == nil, !word.dynamic else { return nil }
                } else if hints.contains(option) || option == "--set" || option == "-s" {
                    if let value {
                        guard !value.isEmpty else { return nil }
                    } else if index < args.count && !args[index].value.hasPrefix("-") {
                        guard !args[index].value.isEmpty else { return nil }
                        index += 1
                    } else if hints.contains(option) { return nil }
                } else { return nil }
            } else {
                guard target == nil, !word.value.isEmpty else { return nil }
                target = word
            }
        }
        guard let mode, let target else { return nil }
        return (mode, target)
    }

    private static let assignmentPrefixes: [(String, BootDependencyType)] = [
        ("root=live:cdlabel=", .liveMediaLabel), ("root=live:label=", .liveMediaLabel),
        ("root=live:uuid=", .filesystemUUID), ("root=label=", .filesystemLabel),
        ("root=uuid=", .filesystemUUID), ("root=partuuid=", .partitionUUID),
        ("archisolabel=", .bootLabel), ("inst.stage2=hd:label=", .stage2Label),
        ("rd.live.dir=", .liveDirectory), ("rd.live.squashimg=", .squashImage),
        ("initrd=", .initrdPath)
    ]

    private static func parseArguments(_ args: ArraySlice<Word>, context: LineContext,
                                       into out: inout [BootConfigurationDependency]) -> Bool {
        var valid = true
        for word in args {
            let lower = word.value.lowercased()
            if let (prefix, type) = assignmentPrefixes.first(where: { lower.hasPrefix($0.0) }) {
                let value = String(word.value.dropFirst(prefix.count))
                guard !value.isEmpty else { valid = false; continue }
                if type == .initrdPath {
                    let images = value.split(separator: ",", omittingEmptySubsequences: false)
                    guard images.allSatisfy({ !$0.isEmpty }) else { valid = false; continue }
                    for image in images {
                        context.add(type, Word(value: String(image), dynamic: word.dynamic), into: &out)
                    }
                } else {
                    context.add(type, Word(value: value, dynamic: word.dynamic), into: &out)
                }
                continue
            }

            let root = lower.hasPrefix("root=")
            let device = root ? String(word.value.dropFirst(5)) : word.value
            let deviceLower = device.lowercased()
            let identifiers: [(String, BootDependencyType)] = [
                ("/dev/disk/by-label/", .filesystemLabel), ("/dev/disk/by-uuid/", .filesystemUUID),
                ("/dev/disk/by-partuuid/", .partitionUUID)
            ]
            if let (prefix, type) = identifiers.first(where: { deviceLower.hasPrefix($0.0) }) {
                let identifier = String(device.dropFirst(prefix.count))
                guard !identifier.isEmpty else { valid = false; continue }
                context.add(type, Word(value: identifier, dynamic: word.dynamic), into: &out)
            } else if root && (deviceLower.hasPrefix("/dev/") || word.dynamic) {
                guard !device.isEmpty, deviceLower != "/dev/" else { valid = false; continue }
                context.add(.rootDevice, Word(value: device, dynamic: word.dynamic), into: &out)
            } else if root {
                valid = false
            }
        }
        return valid
    }
}
