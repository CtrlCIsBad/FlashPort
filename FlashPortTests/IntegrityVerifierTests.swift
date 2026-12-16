import XCTest
@testable import FlashPort

final class IntegrityVerifierTests: XCTestCase {
    func testSHA256MatchesKnownEmptyVector() {
        let hash = IntegrityVerifier.sha256Hex(for: Data())
        XCTAssertEqual(
            hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
    }

    func testSHA256MatchesKnownASCIIVector() {
        let data = Data("abc".utf8)
        let hash = IntegrityVerifier.sha256Hex(for: data)
        XCTAssertEqual(
            hash,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        )
    }

    func testVerifyPassesWhenByteCountsAndHashesMatch() {
        let original = PayloadGenerator.makeDeterministicPayload(byteCount: 65_536)
        let retrieved = Data(original)

        let result = IntegrityVerifier.verify(original: original, retrieved: retrieved)

        XCTAssertTrue(result.byteCountsMatch)
        XCTAssertTrue(result.hashesMatch)
        XCTAssertTrue(result.passed)
        XCTAssertEqual(result.originalByteCount, 65_536)
        XCTAssertEqual(result.retrievedByteCount, 65_536)
        XCTAssertEqual(result.originalSHA256, result.retrievedSHA256)
    }

    func testVerifyFailsWhenSingleByteIsCorrupted() {
        let original = PayloadGenerator.makeDeterministicPayload(byteCount: 8192)
        var corrupted = original
        corrupted[4000] ^= 0x01

        let result = IntegrityVerifier.verify(original: original, retrieved: corrupted)

        XCTAssertTrue(result.byteCountsMatch)
        XCTAssertFalse(result.hashesMatch)
        XCTAssertFalse(result.passed)
        XCTAssertNotEqual(result.originalSHA256, result.retrievedSHA256)
    }

    func testVerifyFailsWhenByteCountDiffers() {
        let original = PayloadGenerator.makeDeterministicPayload(byteCount: 8192)
        let truncated = original.prefix(4096)

        let result = IntegrityVerifier.verify(original: original, retrieved: Data(truncated))

        XCTAssertFalse(result.byteCountsMatch)
        XCTAssertFalse(result.hashesMatch)
        XCTAssertFalse(result.passed)
        XCTAssertEqual(result.originalByteCount, 8192)
        XCTAssertEqual(result.retrievedByteCount, 4096)
    }
}
