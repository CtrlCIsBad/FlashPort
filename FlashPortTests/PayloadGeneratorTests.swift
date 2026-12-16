import XCTest
@testable import FlashPort

final class PayloadGeneratorTests: XCTestCase {
    func testDefaultPayloadIsExactOneMiB() {
        let data = PayloadGenerator.makeDeterministicPayload()
        XCTAssertEqual(data.count, 1_048_576)
    }

    func testPayloadGenerationIsDeterministicForSameSeedAndSize() {
        let first = PayloadGenerator.makeDeterministicPayload(byteCount: 4096)
        let second = PayloadGenerator.makeDeterministicPayload(byteCount: 4096)
        XCTAssertEqual(first, second)
    }

    func testPayloadContainsExpectedHeaderPrefix() {
        let data = PayloadGenerator.makeDeterministicPayload(byteCount: 256)
        let prefixData = data.prefix(21)
        XCTAssertEqual(String(data: prefixData, encoding: .utf8), "FLASHPORT-M0-TEST-V1\n")
    }

    func testDifferentSeedsProduceDifferentPayloads() {
        let first = PayloadGenerator.makeDeterministicPayload(byteCount: 1024, seed: 1)
        let second = PayloadGenerator.makeDeterministicPayload(byteCount: 1024, seed: 2)
        XCTAssertNotEqual(first, second)
    }

    func testZeroOrNegativeByteCountReturnsEmptyData() {
        XCTAssertTrue(PayloadGenerator.makeDeterministicPayload(byteCount: 0).isEmpty)
        XCTAssertTrue(PayloadGenerator.makeDeterministicPayload(byteCount: -10).isEmpty)
    }
}
