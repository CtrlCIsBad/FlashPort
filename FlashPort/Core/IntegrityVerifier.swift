import CryptoKit
import Foundation

/// Outcome of comparing an original test payload against the bytes read back from storage.
struct IntegrityResult: Equatable, Sendable {
    let originalByteCount: Int
    let retrievedByteCount: Int
    let originalSHA256: String
    let retrievedSHA256: String
    let byteCountsMatch: Bool
    let hashesMatch: Bool
    let passed: Bool
}

/// Computes SHA-256 digests and verifies exact byte-count and cryptographic hash equality.
enum IntegrityVerifier {
    /// Returns the lowercase 64-character hexadecimal SHA-256 digest of `data`.
    static func sha256Hex(for data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// Compares `original` and `retrieved` payloads by byte count and SHA-256 digest.
    static func verify(original: Data, retrieved: Data) -> IntegrityResult {
        let originalHash = sha256Hex(for: original)
        let retrievedHash = sha256Hex(for: retrieved)
        let byteCountsMatch = original.count == retrieved.count
        let hashesMatch = originalHash == retrievedHash

        return IntegrityResult(
            originalByteCount: original.count,
            retrievedByteCount: retrieved.count,
            originalSHA256: originalHash,
            retrievedSHA256: retrievedHash,
            byteCountsMatch: byteCountsMatch,
            hashesMatch: hashesMatch,
            passed: byteCountsMatch && hashesMatch
        )
    }
}
