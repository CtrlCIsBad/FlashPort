import Foundation

/// Live execution stage of the M0 external USB storage verification test.
enum StorageTestStage: String, Equatable, Sendable {
    case idle
    case checkingDestination
    case generatingPayload
    case writingFile
    case readingBack
    case verifyingIntegrity
    case passed
    case failed

    var statusText: String {
        switch self {
        case .idle:
            return "Ready to run M0 USB access test."
        case .checkingDestination:
            return "Checking selected destination accessibility..."
        case .generatingPayload:
            return "Generating deterministic 1 MiB test payload..."
        case .writingFile:
            return "Writing test file to external folder..."
        case .readingBack:
            return "Reopening and reading back test file..."
        case .verifyingIntegrity:
            return "Verifying byte count and SHA-256 digest..."
        case .passed:
            return "PASS — External write, readback, and SHA-256 verification succeeded."
        case .failed:
            return "FAIL — External storage verification did not pass."
        }
    }

    var isRunning: Bool {
        switch self {
        case .checkingDestination, .generatingPayload, .writingFile, .readingBack, .verifyingIntegrity:
            return true
        case .idle, .passed, .failed:
            return false
        }
    }
}

/// User-selected external destination folder.
struct SelectedDestination: Equatable, Sendable {
    let url: URL
    let displayName: String
}

/// Complete technical report produced by a single M0 test run.
struct StorageTestReport: Equatable, Sendable {
    let destinationName: String
    let generatedFilename: String
    let writtenFileURL: URL?
    let originalByteCount: Int
    let retrievedByteCount: Int?
    let originalSHA256: String
    let retrievedSHA256: String?
    let byteCountsMatch: Bool
    let hashesMatch: Bool
    let passed: Bool
    let errorDescription: String?
    let executedAt: Date
}
