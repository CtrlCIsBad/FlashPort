import Foundation

/// Parses an El Torito catalog from a borrowed random-access reader. Results are
/// structural evidence only; they do not establish that any payload will boot.
enum ElToritoCatalogParser {
    static let catalogByteLimit = 64 * 1024
    static let entryLimit = 512
    private static let blockSize: UInt64 = 2048

    static func parse(catalogLBA: UInt32, reader: ByteChunkReading, totalByteCount: UInt64,
                      limits: ISOFilesystemLimits = .default,
                      cancellation: InspectionCancellationToken = InspectionCancellationToken()) -> ISOFilesystemReadResult<ElToritoAnalysis> {
        do {
            guard min(limits.maximumReadBytes, 64 * 1024) >= 32 else {
                throw ISOFilesystemFailure(.unsupported, "Configured read limit cannot hold a catalog entry.")
            }
            let (base, overflow) = UInt64(catalogLBA).multipliedReportingOverflow(by: blockSize)
            guard !overflow, base < totalByteCount else { throw ISOFilesystemFailure(.malformed, "El Torito catalog address is outside image bounds.") }
            let scanLimit = min(catalogByteLimit, Int(min(limits.maximumMetadataBytes, UInt64(catalogByteLimit))),
                                Int(min(totalByteCount - base, UInt64(catalogByteLimit))))
            guard scanLimit >= 64 else { throw ISOFilesystemFailure(.incomplete, "El Torito catalog does not contain the validation and initial entries.") }
            func readEntry(at cursor: Int) throws -> [UInt8] {
                try check(cancellation)
                guard cursor >= 0, cursor <= scanLimit - 32 else {
                    throw ISOFilesystemFailure(.incomplete, "El Torito catalog bounds or metadata budget exhausted.")
                }
                guard let chunk = try reader.readSlice(
                    at: base + UInt64(cursor), length: 32
                ), chunk.count == 32 else {
                    throw ISOFilesystemFailure(.incomplete, "El Torito catalog read was truncated.")
                }
                return Array(chunk)
            }

            let validation = try readEntry(at: 0)
            guard validation[0] == 1, validation[2] == 0, validation[3] == 0,
                  validation[30] == 0x55, validation[31] == 0xaa else {
                throw ISOFilesystemFailure(.malformed, "El Torito validation entry has an invalid header, reserved bytes, or key.")
            }
            var sum: UInt16 = 0
            for i in stride(from: 0, to: 32, by: 2) { sum &+= u16(validation, i) }
            guard sum == 0 else { throw ISOFilesystemFailure(.malformed, "El Torito validation checksum is invalid.") }
            let initialPlatform = validation[1]
            var entries: [ElToritoBootEntry] = []
            try appendEntry(try readEntry(at: 32), platform: initialPlatform, offset: base + 32,
                            initial: true, totalByteCount: totalByteCount, to: &entries)
            var cursor = 64
            var sawSection = false
            var sawFinalSection = false
            catalogLoop: while true {
                try check(cancellation)
                let item = try readEntry(at: cursor)
                if item.allSatisfy({ $0 == 0 }) {
                    guard !sawSection || sawFinalSection else { throw ISOFilesystemFailure(.incomplete, "El Torito catalog has no final section header.") }
                    break
                }
                switch item[0] {
                case 0x90, 0x91:
                    guard !sawFinalSection else { throw ISOFilesystemFailure(.malformed, "El Torito section appears after final section.") }
                    let count = Int(u16(item, 2))
                    guard count > 0, count <= entryLimit - entries.count else {
                        throw ISOFilesystemFailure(.malformed, "El Torito section entry count is zero or exceeds limits.")
                    }
                    sawSection = true
                    if item[0] == 0x91 { sawFinalSection = true }
                    let platform = item[1]
                    cursor += 32
                    guard cursor + count * 32 <= scanLimit else {
                        throw ISOFilesystemFailure(.incomplete, "El Torito section entries are truncated.")
                    }
                    for _ in 0..<count {
                        try check(cancellation)
                        let entry = try readEntry(at: cursor)
                        guard entry[0] != 0x90, entry[0] != 0x91 else {
                            throw ISOFilesystemFailure(.malformed, "El Torito section header occurs before its declared entries are complete.")
                        }
                        guard entry[0] != 0x44 else { throw ISOFilesystemFailure(.unsupported, "El Torito section extensions are unsupported.") }
                        try appendEntry(entry, platform: platform, offset: base + UInt64(cursor), initial: false,
                                        totalByteCount: totalByteCount, to: &entries)
                        cursor += 32
                    }
                    if item[0] == 0x91 { break catalogLoop }
                case 0x44:
                    throw ISOFilesystemFailure(.unsupported, "El Torito section extensions are unsupported.")
                default:
                    throw ISOFilesystemFailure(.malformed, "Unexpected El Torito catalog entry ordering.")
                }
            }
            guard !sawSection || sawFinalSection else { throw ISOFilesystemFailure(.incomplete, "El Torito catalog section sequence is not terminated by a final section header.") }
            return .success(ElToritoAnalysis(entries: entries, status: .success, message: nil))
        } catch let failure as ISOFilesystemFailure { return .failure(failure.status, failure.message) }
        catch { return .failure(.ioFailure, "El Torito catalog read failed: \(error.localizedDescription)") }
    }

    private static func appendEntry(_ b: [UInt8], platform: UInt8, offset: UInt64, initial: Bool,
                                    totalByteCount: UInt64, to entries: inout [ElToritoBootEntry]) throws {
        guard b.count == 32 else { throw ISOFilesystemFailure(.incomplete, "El Torito entry is truncated.") }
        guard [0x00, 0x01, 0x02, 0xef].contains(platform) else {
            throw ISOFilesystemFailure(.unsupported, String(format: "El Torito platform 0x%02X is unsupported.", platform))
        }
        guard b[0] == 0 || b[0] == 0x88 else { throw ISOFilesystemFailure(.malformed, "El Torito boot indicator is invalid.") }
        if !initial && b[1] & 0x20 != 0 {
            throw ISOFilesystemFailure(.unsupported, "El Torito section entry extensions are unsupported.")
        }
        guard b[1] & 0xf0 == 0, b[1] & 0x0f <= 4 else {
            throw ISOFilesystemFailure(.malformed, "El Torito emulation mode or reserved bits are invalid.")
        }
        if b[5] != 0 || (initial && b[12...31].contains(where: { $0 != 0 })) {
            throw ISOFilesystemFailure(.malformed, "El Torito entry reserved bytes are nonzero.")
        }
        if !initial {
            let criteria = b[12]
            guard criteria == 0 || criteria == 1 else { throw ISOFilesystemFailure(.unsupported, "El Torito selection criteria type is unsupported.") }

        }
        let media = b[1] & 0x0f
        let lba = u32(b, 8), count = u16(b, 6)
        if b[0] == 0x88 {
            let (start, overflow) = UInt64(lba).multipliedReportingOverflow(by: blockSize)
            let sectors512 = UInt64(count)
            let (loadedBytes, loadOverflow) = sectors512.multipliedReportingOverflow(by: 512)
            let (end, endOverflow) = start.addingReportingOverflow(loadedBytes)
            if platform == 0xef {
                guard media == 0 else { throw ISOFilesystemFailure(.malformed, "UEFI El Torito entries must use no-emulation mode.") }
                guard !overflow, start < totalByteCount else { throw ISOFilesystemFailure(.malformed, "EFI system partition start is outside image bounds.") }
                if count > 1 { guard !loadOverflow, !endOverflow, end <= totalByteCount else { throw ISOFilesystemFailure(.malformed, "Declared EFI system partition range is outside image bounds.") } }
            } else {
                guard !overflow, start < totalByteCount else { throw ISOFilesystemFailure(.malformed, "El Torito boot image LBA is outside image bounds.") }
                if count > 0 { guard !loadOverflow, !endOverflow, end <= totalByteCount else { throw ISOFilesystemFailure(.malformed, "El Torito initial load range is outside image bounds.") } }
            }
        }

        let p: ElToritoPlatform
        switch platform { case 0: p = .x86; case 1: p = .powerPC; case 2: p = .mac; case 0xef: p = .efi; default: p = .unknown(platform) }
        let emulation: ElToritoEmulation
        switch media { case 0: emulation = .none; case 1: emulation = .floppy1_2MB; case 2: emulation = .floppy1_44MB; case 3: emulation = .floppy2_88MB; case 4: emulation = .hardDisk; default: emulation = .unknown(media) }
        entries.append(ElToritoBootEntry(platform: p, systemType: b[4], bootableFlagSet: b[0] == 0x88,
            emulation: emulation, loadSegment: u16(b, 2), sectorCount: count, imageLBA: lba,
            catalogEntryOffset: offset, isInitialEntry: initial))
    }
    private static func u16(_ b: [UInt8], _ i: Int) -> UInt16 { UInt16(b[i]) | UInt16(b[i + 1]) << 8 }
    private static func u32(_ b: [UInt8], _ i: Int) -> UInt32 { UInt32(b[i]) | UInt32(b[i+1]) << 8 | UInt32(b[i+2]) << 16 | UInt32(b[i+3]) << 24 }
    private static func check(_ token: InspectionCancellationToken) throws {
        if token.isCancelled { throw ISOFilesystemFailure(.cancelled, "El Torito catalog analysis was cancelled.") }
    }
}
