import Foundation

/// Generates a deterministic binary payload for verifying end-to-end external storage writes
/// and readbacks without depending on random or all-zero buffers.
enum PayloadGenerator {
    /// Exact 1 MiB (1,048,576 bytes) default payload size for M0 verification.
    static let defaultByteCount: Int = 1_048_576
    static let defaultSeed: UInt64 = 0x464C_4153_4850_3030 // "FLASHP00"

    private static let headerBytes = Array("FLASHPORT-M0-TEST-V1\n".utf8)

    /// Produces a deterministic `Data` buffer of `byteCount` bytes using an ASCII header
    /// followed by a SplitMix64-derived byte stream.
    static func makeDeterministicPayload(
        byteCount: Int = defaultByteCount,
        seed: UInt64 = defaultSeed
    ) -> Data {
        guard byteCount > 0 else {
            return Data()
        }

        var buffer = [UInt8](repeating: 0, count: byteCount)

        let headerCount = min(headerBytes.count, byteCount)
        for index in 0..<headerCount {
            buffer[index] = headerBytes[index]
        }

        var state = seed
        var index = headerCount
        while index < byteCount {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            z = z ^ (z >> 31)

            for shift in stride(from: 0, to: 64, by: 8) where index < byteCount {
                buffer[index] = UInt8(truncatingIfNeeded: z >> shift)
                index += 1
            }
        }

        return Data(buffer)
    }
}
