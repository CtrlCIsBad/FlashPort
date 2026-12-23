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

struct ISO9660SupplementaryVolumeDescriptor: Equatable, Sendable {
    let escapeSequence: String
    let status: ISOFilesystemReadStatus
    let metadata: ISO9660PrimaryVolumeDescriptor?
    let message: String?
}

struct ISO9660PathComponent: Equatable, Hashable, Sendable {
    let originalIdentifier: String
    let normalizedIdentifier: String

    init(identifier: String, normalizeVersionSuffix: Bool = true) throws {
        guard !identifier.isEmpty, identifier != ".", identifier != "..",
              !identifier.unicodeScalars.contains(where: {
                  $0.value == 0 || $0.value < 0x20 || $0.value == 0x7f
                      || $0.value == 0x2f || $0.value == 0x5c || $0.value == 0x3a
              }) else {
            throw ISOFilesystemFailure(.malformed, "ISO directory record contains an unsafe path component.")
        }
        originalIdentifier = identifier
        if normalizeVersionSuffix,
           let semicolon = identifier.lastIndex(of: ";"), semicolon < identifier.index(before: identifier.endIndex) {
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

enum ISO9660EntryType: Equatable, Sendable { case directory, regularFile, symbolicLink }

enum ISO9660FilesystemViewKind: Equatable, Sendable { case primary, rockRidge, joliet }

struct ISO9660FilesystemExtensionIssue: Equatable, Sendable {
    let extensionName: String
    let status: ISOFilesystemReadStatus
    let message: String
}

struct ISO9660FilesystemViewSelection: Equatable, Sendable {
    let view: ISO9660FilesystemViewKind
    let diagnostics: [String]
    let extensionIssues: [ISO9660FilesystemExtensionIssue]
    let isDegraded: Bool

    init(view: ISO9660FilesystemViewKind, diagnostics: [String], isDegraded: Bool,
         extensionIssues: [ISO9660FilesystemExtensionIssue] = []) {
        self.view = view
        self.diagnostics = diagnostics
        self.extensionIssues = extensionIssues
        self.isDegraded = isDegraded
    }
}

struct ISO9660Extent: Equatable, Sendable {
    let logicalBlockAddress: UInt32
    let byteOffset: UInt64
    let byteLength: UInt64
    let extendedAttributeBlockCount: UInt8
}

struct ISO9660POSIXMetadata: Equatable, Sendable {
    let mode: UInt32
    let linkCount: UInt32
    let userID: UInt32
    let groupID: UInt32
    let serialNumber: UInt32?
}

struct ISO9660FilesystemEntry: Equatable, Sendable {
    let path: [ISO9660PathComponent]
    let type: ISO9660EntryType
    let logicalSize: UInt64
    let extents: [ISO9660Extent]
    let symbolicLinkTarget: String?
    let posixMode: UInt32?
    let posixMetadata: ISO9660POSIXMetadata?
    let sourceVolume: ISO9660PrimaryVolumeDescriptor?

    init(path: [ISO9660PathComponent], type: ISO9660EntryType, logicalSize: UInt64,
         extents: [ISO9660Extent], symbolicLinkTarget: String? = nil, posixMode: UInt32? = nil,
         posixMetadata: ISO9660POSIXMetadata? = nil,
         sourceVolume: ISO9660PrimaryVolumeDescriptor? = nil) {
        self.path = path
        self.type = type
        self.logicalSize = logicalSize
        self.extents = extents
        self.symbolicLinkTarget = symbolicLinkTarget
        self.posixMode = posixMetadata?.mode ?? posixMode
        self.posixMetadata = posixMetadata
        self.sourceVolume = sourceVolume
    }

    var pathString: String { path.map(\.normalizedIdentifier).joined(separator: "/") }
}

enum ISOFilesystemReadStatus: Equatable, Sendable {
    case success, malformed, unsupported, incomplete, cancelled, ioFailure
}

struct ISOFilesystemReadResult<Value> {
    let status: ISOFilesystemReadStatus
    let value: Value?
    let message: String?
    let selection: ISO9660FilesystemViewSelection?

    static func success(_ value: Value, selection: ISO9660FilesystemViewSelection? = nil) -> Self {
        .init(status: .success, value: value, message: nil, selection: selection)
    }
    static func failure(_ status: ISOFilesystemReadStatus, _ message: String) -> Self {
        .init(status: status, value: nil, message: message, selection: nil)
    }
}

struct ISOFilesystemLimits: Equatable, Sendable {
    var maximumDepth = 128
    var maximumEntryCount = 100_000
    var maximumMetadataBytes: UInt64 = 16 * 1024 * 1024
    var maximumExtentCount = 4_096
    var maximumPathLength = 4_096
    var maximumReadBytes = 64 * 1024
    var maximumSUSPContinuationDepth = 8
    var maximumUDFAllocationContinuationDepth = 128

    static let `default` = ISOFilesystemLimits()
}

struct ISOFilesystemFailure: Error {
    let status: ISOFilesystemReadStatus
    let message: String
    init(_ status: ISOFilesystemReadStatus, _ message: String) { self.status = status; self.message = message }
}
