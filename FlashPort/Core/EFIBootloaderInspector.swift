import Foundation

/// Bounded PE/COFF header validator. It borrows the range reader and never
/// interprets a valid image as proof of bootability or Secure Boot trust.
enum EFIBootloaderInspector {
    typealias RangeReader = (_ offset: UInt64, _ length: Int) -> ISOFilesystemReadResult<Data>
    static let headerBudget = 64 * 1024

    static func inspect(fileSize: UInt64, cancellation: InspectionCancellationToken = InspectionCancellationToken(),
                        read: RangeReader) -> ISOFilesystemReadResult<EFIPEValidation> {
        var consumed: UInt64 = 0
        func boundedRead(_ offset: UInt64, _ length: Int) throws -> [UInt8] {
            try check(cancellation)
            let (end, overflow) = offset.addingReportingOverflow(UInt64(length))
            guard !overflow, end <= fileSize else { throw ISOFilesystemFailure(.incomplete, "PE header range is outside the executable.") }
            guard length >= 0, length <= headerBudget,
                  consumed <= UInt64(headerBudget - length) else {
                throw ISOFilesystemFailure(.unsupported, "PE header read budget exceeded.")
            }
            consumed += UInt64(length)
            let result = read(offset, length)
            guard result.status == .success, let data = result.value, data.count == length else {
                throw ISOFilesystemFailure(result.status == .success ? .incomplete : result.status,
                                           result.message ?? "PE header read was short.")
            }
            return Array(data)
        }
        do {
            try check(cancellation)
            let dos = try boundedRead(0, 64)
            guard dos[0] == 0x4d, dos[1] == 0x5a else { throw ISOFilesystemFailure(.malformed, "EFI candidate does not have an MZ header.") }
            let peOffset = UInt64(u32(dos, 0x3c))
            let (coffEnd, overflow) = peOffset.addingReportingOverflow(24)
            guard !overflow, peOffset >= 64, coffEnd <= fileSize else { throw ISOFilesystemFailure(.malformed, "PE header offset is invalid or outside the file.") }
            let headers = try boundedRead(peOffset, 24)
            guard headers[0..<4].elementsEqual([0x50, 0x45, 0, 0]) else { throw ISOFilesystemFailure(.malformed, "PE signature is invalid.") }
            let machine = u16(headers, 4), sectionCount = Int(u16(headers, 6)), optionalSize = Int(u16(headers, 20))
            guard sectionCount > 0, sectionCount <= 96, optionalSize <= 4096 else {
                throw ISOFilesystemFailure(.malformed, "PE section count or optional-header size is invalid.")
            }
            guard optionalSize >= 2 else { throw ISOFilesystemFailure(.malformed, "PE optional header is too small to contain its magic.") }
            let optionalOffset = peOffset + 24
            let optional = try boundedRead(optionalOffset, optionalSize)
            let magic = u16(optional, 0)
            guard magic == 0x10b || magic == 0x20b else { throw ISOFilesystemFailure(.malformed, "PE optional-header magic is invalid.") }
            let minimumOptionalSize = magic == 0x10b ? 96 : 112
            guard optionalSize >= minimumOptionalSize else { throw ISOFilesystemFailure(.malformed, "PE optional header is shorter than the PE32/PE32+ minimum.") }
            let subsystem = u16(optional, 68)
            guard subsystem == 10 || subsystem == 11 || subsystem == 12 else {
                throw ISOFilesystemFailure(.unsupported, "PE subsystem is not an EFI application or driver.")
            }
            let architecture: EFIArchitecture
            let expectedMagic: UInt16
            switch machine { case 0x014c: architecture = .ia32; expectedMagic = 0x10b
            case 0x8664: architecture = .x64; expectedMagic = 0x20b
            case 0x01c0, 0x01c2, 0x01c4: architecture = .arm; expectedMagic = 0x10b
            case 0xaa64: architecture = .arm64; expectedMagic = 0x20b
            case 0x5064: architecture = .riscv64; expectedMagic = 0x20b
            default: architecture = .unknown; expectedMagic = magic }
            guard architecture == .unknown || magic == expectedMagic else { throw ISOFilesystemFailure(.malformed, "PE machine and optional-header format are inconsistent.") }
            let directoryCountOffset = magic == 0x10b ? 92 : 108
            let directoryOffset = magic == 0x10b ? 96 : 112
            let directoryCount = u32(optional, directoryCountOffset)
            guard directoryCount <= 16,
                  directoryOffset + Int(directoryCount) * 8 <= optionalSize else {
                throw ISOFilesystemFailure(.malformed, "PE declared data-directory table exceeds the optional header.")
            }
            let tableOffset = optionalOffset + UInt64(optionalSize)
            let (tableBytes, tableOverflow) = UInt64(sectionCount).multipliedReportingOverflow(by: 40)
            let (tableEnd, endOverflow) = tableOffset.addingReportingOverflow(tableBytes)
            guard !tableOverflow, !endOverflow, tableEnd <= fileSize else { throw ISOFilesystemFailure(.malformed, "PE section table exceeds file bounds.") }
            let sectionData = try boundedRead(tableOffset, Int(tableBytes))
            for index in 0..<sectionCount {
                let start = index * 40
                let rawSize = UInt64(u32(sectionData, start + 16))
                let rawPointer = UInt64(u32(sectionData, start + 20))
                if rawSize > 0 {
                    let (rawEnd, rawOverflow) = rawPointer.addingReportingOverflow(rawSize)
                    guard !rawOverflow, rawPointer >= tableEnd, rawEnd <= fileSize else { throw ISOFilesystemFailure(.malformed, "PE section raw-data range exceeds executable bounds.") }
                }
            }
            try check(cancellation)
            let kind: EFIImageKind = subsystem == 10 ? .application : (subsystem == 11 ? .bootServiceDriver : (subsystem == 12 ? .runtimeDriver : .otherDriver))
            let result = EFIPEValidation(isValidPE: true, status: architecture == .unknown ? .unsupported : .success,
                imageKind: kind, architecture: architecture, machine: machine, subsystem: subsystem,
                optionalHeaderMagic: magic, message: architecture == .unknown ? "PE structure is valid; machine architecture is unsupported." : "PE/COFF structure validated.")
            return architecture == .unknown ? ISOFilesystemReadResult(status: .unsupported, value: result, message: result.message, selection: nil) : .success(result)
        } catch let failure as ISOFilesystemFailure {
            return .failure(failure.status, failure.message)
        }
        catch { return .failure(.ioFailure, "PE header read failed: \(error.localizedDescription)") }
    }

    static func removableMediaArchitecture(for path: String) -> EFIArchitecture? {
        var normalized = path.replacingOccurrences(of: "/", with: "\\").uppercased()
        if !normalized.hasPrefix("\\") { normalized = "\\" + normalized }
        let names: [String: EFIArchitecture] = ["\\EFI\\BOOT\\BOOTIA32.EFI": .ia32,
            "\\EFI\\BOOT\\BOOTX64.EFI": .x64, "\\EFI\\BOOT\\BOOTARM.EFI": .arm,
            "\\EFI\\BOOT\\BOOTAA64.EFI": .arm64, "\\EFI\\BOOT\\BOOTRISCV64.EFI": .riscv64]
        return names[normalized]
    }

    static func discover(paths: [String], cancellation: InspectionCancellationToken = InspectionCancellationToken(),
                         inspect: (String) -> ISOFilesystemReadResult<EFIPEValidation>) -> ISOFilesystemReadResult<[EFIBootCandidate]> {
        do {
            try check(cancellation)
            let candidates = try paths.compactMap { path -> (String, EFIArchitecture)? in
                try check(cancellation)
                guard let arch = removableMediaArchitecture(for: path) else { return nil }; return (path, arch)
            }
            let groups = Dictionary(grouping: candidates, by: { $0.1 })
            var result: [EFIBootCandidate] = []
            for (path, architecture) in candidates {
                try check(cancellation)
                let pe = inspect(path)
                let mismatch = pe.value.map { $0.architecture != .unknown && $0.architecture != architecture } ?? false
                result.append(EFIBootCandidate(path: path, isRemovableMediaPath: true, elToritoEntry: nil,
                    peValidation: pe.value, filenameArchitecture: architecture, architectureMismatch: mismatch,
                    isAmbiguousPathMatch: (groups[architecture]?.count ?? 0) > 1,
                    evidenceKind: .removableMediaPath, failureStatus: pe.status == .success ? nil : pe.status,
                    failureMessage: pe.status == .success ? nil : pe.message))
                if pe.status == .cancelled { throw ISOFilesystemFailure(.cancelled, pe.message ?? "EFI candidate inspection cancelled.") }
            }
            try check(cancellation)
            return .success(result)
        } catch let failure as ISOFilesystemFailure {
            return .failure(failure.status, failure.message)
        } catch {
            return .failure(.ioFailure, "EFI discovery failed: \(error.localizedDescription)")
        }
    }

    static func embeddedEFIEntries(from analysis: ElToritoAnalysis) -> [EFIBootCandidate] {
        analysis.entries.filter { $0.platform == .efi && $0.bootableFlagSet }.map { entry in
            EFIBootCandidate(path: nil, isRemovableMediaPath: false, elToritoEntry: entry,
                peValidation: nil, filenameArchitecture: nil, architectureMismatch: false,
                isAmbiguousPathMatch: false, evidenceKind: .elToritoEmbeddedImage,
                failureStatus: nil, failureMessage: nil)
        }
    }

    static func discover(isoEntries: [ISO9660FilesystemEntry], reader: ISO9660FilesystemReader,
                         elTorito: ElToritoAnalysis? = nil,
                         cancellation: InspectionCancellationToken = InspectionCancellationToken()) -> ISOFilesystemReadResult<[EFIBootCandidate]> {
        let paths = isoEntries.filter { $0.type == .regularFile }.map(\.pathString)
        let discovered = discover(paths: paths, cancellation: cancellation) { path in
            guard let entry = isoEntries.first(where: { $0.pathString == path }) else { return .failure(.malformed, "EFI path candidate disappeared.") }
            return inspect(fileSize: entry.logicalSize, cancellation: cancellation) { offset, length in
                reader.readFileRange(entry, offset: offset, length: length, cancellation: cancellation)
            }
        }
        guard discovered.status == .success else { return discovered }
        return .success((discovered.value ?? []) + embeddedEFIEntries(from: elTorito ?? ElToritoAnalysis(entries: [], status: .incomplete, message: nil)))
    }
    static func discover(udfEntries: [UDFFilesystemEntry], reader: UDFFilesystemReader,
                         elTorito: ElToritoAnalysis? = nil,
                         cancellation: InspectionCancellationToken = InspectionCancellationToken()) -> ISOFilesystemReadResult<[EFIBootCandidate]> {
        if cancellation.isCancelled {
            return .failure(.cancelled, "EFI discovery cancelled.")
        }

        let files = udfEntries.filter { $0.type == .regularFile }
        let paths = files.map(\.pathString)
        let discovered = discover(paths: paths, cancellation: cancellation) { path in
            guard let entry = files.first(where: { $0.pathString == path }) else {
                return .failure(.malformed, "EFI path candidate disappeared.")
            }
            return inspect(fileSize: entry.logicalSize, cancellation: cancellation) { offset, length in
                reader.readFileRange(entry, offset: offset, length: length, cancellation: cancellation)
            }
        }

        guard discovered.status == .success else { return discovered }
        if cancellation.isCancelled {
            return .failure(.cancelled, "EFI discovery cancelled.")
        }

        let embedded = elTorito.map { embeddedEFIEntries(from: $0) } ?? []
        return .success((discovered.value ?? []) + embedded)
    }

    private static func check(_ token: InspectionCancellationToken) throws { if token.isCancelled { throw ISOFilesystemFailure(.cancelled, "PE inspection cancelled.") } }
    private static func u16(_ b: [UInt8], _ i: Int) -> UInt16 { UInt16(b[i]) | UInt16(b[i + 1]) << 8 }
    private static func u32(_ b: [UInt8], _ i: Int) -> UInt32 { UInt32(b[i]) | UInt32(b[i+1]) << 8 | UInt32(b[i+2]) << 16 | UInt32(b[i+3]) << 24 }
}
