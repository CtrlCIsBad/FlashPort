import Foundation

/// PVD fields already validated by `ISOStructureParser`; offsets are volume-relative.
struct ISO9660PrimaryVolumeDescriptor: Equatable, Sendable {
    let volumeIdentifier: String
    let volumeSpaceSizeInBlocks: UInt32
    let volumeSetSize: UInt16
    let volumeSequenceNumber: UInt16
    let logicalBlockSize: UInt16
    let rootDirectoryExtentLBA: UInt32
    let rootDirectoryDataLength: UInt32
    let rootDirectoryExtendedAttributeBlocks: UInt8
}

struct ISO9660PathComponent: Equatable, Hashable, Sendable {
    let originalIdentifier: String
    let normalizedIdentifier: String

    init(identifier: String) throws {
        guard !identifier.isEmpty, identifier != ".", identifier != "..",
              !identifier.unicodeScalars.contains(where: {
                  $0.value == 0 || $0.value < 0x20 || $0.value == 0x7f
                      || $0.value == 0x2f || $0.value == 0x5c || $0.value == 0x3a
              }) else {
            throw ISOFilesystemFailure(.malformed, "ISO directory record contains an unsafe path component.")
        }
        originalIdentifier = identifier
        if let semicolon = identifier.lastIndex(of: ";"), semicolon < identifier.index(before: identifier.endIndex) {
            let suffix = identifier[identifier.index(after: semicolon)...]
            normalizedIdentifier = suffix.utf8.allSatisfy { $0 >= 48 && $0 <= 57 }
                ? String(identifier[..<semicolon]) : identifier
        } else {
            normalizedIdentifier = identifier
        }
        guard !normalizedIdentifier.isEmpty, normalizedIdentifier != ".", normalizedIdentifier != "..",
              !normalizedIdentifier.contains("/"), !normalizedIdentifier.contains("\\") else {
            throw ISOFilesystemFailure(.malformed, "ISO directory record normalizes to an empty path component.")
        }
    }
}

enum ISO9660EntryType: Equatable, Sendable { case directory, regularFile }

struct ISO9660Extent: Equatable, Sendable {
    let logicalBlockAddress: UInt32
    let byteOffset: UInt64
    let byteLength: UInt64
    let extendedAttributeBlockCount: UInt8
}

struct ISO9660FilesystemEntry: Equatable, Sendable {
    let path: [ISO9660PathComponent]
    let type: ISO9660EntryType
    let logicalSize: UInt64
    let extents: [ISO9660Extent]

    var pathString: String { path.map(\.normalizedIdentifier).joined(separator: "/") }
}

enum ISOFilesystemReadStatus: Equatable, Sendable {
    case success, malformed, unsupported, incomplete, cancelled, ioFailure
}

struct ISOFilesystemReadResult<Value> {
    let status: ISOFilesystemReadStatus
    let value: Value?
    let message: String?

    static func success(_ value: Value) -> Self { .init(status: .success, value: value, message: nil) }
    static func failure(_ status: ISOFilesystemReadStatus, _ message: String) -> Self {
        .init(status: status, value: nil, message: message)
    }
}

struct ISOFilesystemLimits: Equatable, Sendable {
    var maximumDepth = 128
    var maximumEntryCount = 100_000
    var maximumMetadataBytes: UInt64 = 16 * 1024 * 1024
    var maximumExtentCount = 4_096
    var maximumPathLength = 4_096
    var maximumReadBytes = 64 * 1024

    static let `default` = ISOFilesystemLimits()
}

struct ISOFilesystemFailure: Error {
    let status: ISOFilesystemReadStatus
    let message: String
    init(_ status: ISOFilesystemReadStatus, _ message: String) { self.status = status; self.message = message }
}
