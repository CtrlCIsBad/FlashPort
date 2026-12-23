import Foundation

enum BootDependencyType: String, Equatable, Sendable {
    case filesystemLabel, filesystemUUID, partitionUUID, rootDevice, liveMediaLabel, bootLabel, stage2Label, liveDirectory, squashImage
    case fileExistence, kernelPath, initrdPath, efiPath, configurationReference
}
enum BootDependencyResolution: Equatable, Sendable { case literal, dynamic, ambiguous, unsupported }
struct BootConfigurationDependency: Equatable, Sendable {
    let sourcePath: String
    let lineNumber: Int
    let originalExpression: String
    let type: BootDependencyType
    let literalValue: String?
    let resolution: BootDependencyResolution
}
struct BootConfigurationFileIssue: Equatable, Sendable {
    let path: String
    let status: ISOFilesystemReadStatus
    let message: String
}
struct BootConfigurationAnalysis: Equatable, Sendable {
    let dependencies: [BootConfigurationDependency]
    let issues: [BootConfigurationFileIssue]
    let filesScanned: Int
    let bytesRead: UInt64
    let limitsExceeded: [String]
    let isPotentialOnly: Bool
    /// Whether the candidate scan finished without unresolved evidence or read and parse issues.
    let isComplete: Bool
}
struct BootConfigurationAnalyzerTestSource {
    let path: String
    let data: Data?
    var declaredSize: UInt64 { UInt64(data?.count ?? 1) }
    static func text(path: String, text: String) -> Self { Self(path: path, data: Data(text.utf8)) }
    static func failure(path: String) -> Self { Self(path: path, data: nil) }
}
