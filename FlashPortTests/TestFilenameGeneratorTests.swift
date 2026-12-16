import XCTest
@testable import FlashPort

final class TestFilenameGeneratorTests: XCTestCase {
    func testFilenameUsesExpectedPrefixTimestampAndExtension() {
        let fixedDate = Date(timeIntervalSince1970: 1_765_817_101.250) // 2025-12-15T16:45:01.250Z
        let filename = TestFilenameGenerator.makeFilename(date: fixedDate)

        XCTAssertEqual(filename, "FlashPort_M0_Test_20251215_164501_250.bin")
        XCTAssertTrue(TestFilenameGenerator.isValidGeneratedTestFilename(filename))
    }

    func testFilenameIncludesSanitizedDisambiguatorWhenProvided() {
        let fixedDate = Date(timeIntervalSince1970: 1_765_817_101.000)
        let filename = TestFilenameGenerator.makeFilename(date: fixedDate, disambiguator: "AB12/..")

        XCTAssertEqual(filename, "FlashPort_M0_Test_20251215_164501_000_AB12.bin")
        XCTAssertTrue(TestFilenameGenerator.isValidGeneratedTestFilename(filename))
    }

    func testDistinctDatesGenerateDistinctFilenames() {
        let first = TestFilenameGenerator.makeFilename(date: Date(timeIntervalSince1970: 1000.001))
        let second = TestFilenameGenerator.makeFilename(date: Date(timeIntervalSince1970: 1000.002))

        XCTAssertNotEqual(first, second)
    }

    func testDeleteFilenameValidatorRejectsNonTestFilesAndTraversal() {
        XCTAssertFalse(TestFilenameGenerator.isValidGeneratedTestFilename("important.iso"))
        XCTAssertFalse(TestFilenameGenerator.isValidGeneratedTestFilename("FlashPort_M0_Test_.bin"))
        XCTAssertFalse(TestFilenameGenerator.isValidGeneratedTestFilename("../FlashPort_M0_Test_20251215_164501_000.bin"))
        XCTAssertFalse(TestFilenameGenerator.isValidGeneratedTestFilename("sub/FlashPort_M0_Test_20251215_164501_000.bin"))
    }
}
