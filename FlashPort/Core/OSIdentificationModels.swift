import Foundation

enum OSFamily: String, Equatable, Sendable { case linux, windows, unknown }
enum OSDistribution: String, Equatable, Sendable {
    case gentoo, ubuntu, linuxMint, debian, fedora, archLinux, windows, windowsPE, unknown
}
enum OSIdentificationConfidence: String, Equatable, Sendable { case low, medium, high }
struct OSIdentificationEvidence: Equatable, Sendable {
    let source: String
    let description: String
}
struct OSIdentificationResult: Equatable, Sendable {
    let family: OSFamily
    let distribution: OSDistribution
    let version: String?
    let confidence: OSIdentificationConfidence
    let supportingEvidence: [OSIdentificationEvidence]
    let conflictingEvidence: [OSIdentificationEvidence]
    let isComplete: Bool
    let issues: [BootConfigurationFileIssue]
}
