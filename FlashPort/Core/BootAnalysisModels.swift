import Foundation

enum ElToritoPlatform: Equatable, Sendable { case x86, powerPC, mac, efi, unknown(UInt8) }
extension ElToritoPlatform {
    var displayName: String {
        switch self {
        case .x86: return "BIOS x86"
        case .powerPC: return "PowerPC"
        case .mac: return "Mac"
        case .efi: return "EFI"
        case .unknown(let value): return "Unknown platform (\(value))"
        }
    }
}
enum ElToritoEmulation: Equatable, Sendable { case none, floppy1_2MB, floppy1_44MB, floppy2_88MB, hardDisk, unknown(UInt8) }
struct ElToritoBootEntry: Equatable, Sendable {
    let platform: ElToritoPlatform
    let systemType: UInt8
    let bootableFlagSet: Bool
    let emulation: ElToritoEmulation
    let loadSegment: UInt16
    let sectorCount: UInt16
    let imageLBA: UInt32
    let catalogEntryOffset: UInt64
    let isInitialEntry: Bool
}
enum EFIArchitecture: String, Equatable, Sendable { case ia32, x64, arm, arm64, riscv64, unknown }
struct EFIPEValidation: Equatable, Sendable {
    let isValidPE: Bool
    let status: ISOFilesystemReadStatus
    let imageKind: EFIImageKind?
    let architecture: EFIArchitecture
    let machine: UInt16?
    let subsystem: UInt16?
    let optionalHeaderMagic: UInt16?
    let message: String
}
enum EFIImageKind: Equatable, Sendable { case application, bootServiceDriver, runtimeDriver, otherDriver }
struct EFIBootCandidate: Equatable, Sendable {
    let path: String?
    let isRemovableMediaPath: Bool
    let elToritoEntry: ElToritoBootEntry?
    let peValidation: EFIPEValidation?
    let filenameArchitecture: EFIArchitecture?
    let architectureMismatch: Bool
    let isAmbiguousPathMatch: Bool
    let evidenceKind: EFIBootEvidenceKind
    let failureStatus: ISOFilesystemReadStatus?
    let failureMessage: String?
}
enum EFIBootEvidenceKind: Equatable, Sendable { case removableMediaPath, elToritoEmbeddedImage }
struct ElToritoAnalysis: Equatable, Sendable {
    let entries: [ElToritoBootEntry]
    let status: ISOFilesystemReadStatus
    let message: String?
}
