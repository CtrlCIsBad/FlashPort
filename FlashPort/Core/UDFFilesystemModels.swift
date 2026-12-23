import Foundation

struct UDFPhysicalPartition: Equatable, Sendable {
    let number: UInt16
    let volumeSequenceNumber: UInt16
    let startSector: UInt32
    let blockCount: UInt32
    let accessType: UInt32
}

struct UDFRecordedExtent: Equatable, Sendable {
    /// Zero-based index into the logical volume's partition map table.
    let partitionReferenceIndex: UInt16
    let logicalBlockAddress: UInt32
    let byteLength: UInt32
    let byteOffset: UInt64
}

struct UDFFileSetMetadata: Equatable, Sendable {
    let identifier: String
    let sequenceExtent: UDFRecordedExtent
    let descriptorLogicalBlock: UInt32
    let rootDirectoryICB: UDFRecordedExtent
}

struct UDFVolumeMetadata: Equatable, Sendable {
    let volumeIdentifier: String
    let volumeSetIdentifier: String
    let logicalVolumeIdentifier: String
    let logicalBlockSize: UInt32
    /// Binary-coded decimal value from the OSTA domain identifier suffix.
    let revision: UInt16
    let minimumReadRevision: UInt16
    let isIntegrityClosed: Bool
    let partition: UDFPhysicalPartition
    let fileSet: UDFFileSetMetadata
}

struct UDFVolumeDiscovery: Equatable, Sendable {
    let metadata: UDFVolumeMetadata
    let anchorSector: UInt32
    let descriptorSequenceSector: UInt32
    let usedReserveSequence: Bool
    let diagnostics: [String]
}

enum UDFEntryType: Equatable, Sendable {
    case regularFile, directory
}

enum UDFFileAllocation: Equatable, Sendable {
    case embedded(byteOffset: UInt64, byteLength: UInt32)
    case recorded([UDFRecordedExtent])
    case extents([UDFAllocationExtent])
}

enum UDFAllocationExtent: Equatable, Sendable {
    case recorded(UDFRecordedExtent)
    case allocatedButUnrecorded(UDFRecordedExtent)
    case unallocated(byteLength: UInt32)

    var byteLength: UInt32 {
        switch self {
        case let .recorded(extent), let .allocatedButUnrecorded(extent): return extent.byteLength
        case let .unallocated(length): return length
        }
    }
}

struct UDFFilesystemEntry: Equatable, Sendable {
    let path: [String]
    let type: UDFEntryType
    let icb: UDFRecordedExtent
    let logicalSize: UInt64
    let allocation: UDFFileAllocation

    var pathString: String { path.joined(separator: "/") }
}
