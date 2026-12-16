import XCTest
@testable import FlashPort

final class FlashPortErrorTests: XCTestCase {
    func testMapsCocoaNoPermissionToSecurityScopeError() {
        let nsError = NSError(domain: NSCocoaErrorDomain, code: NSFileWriteNoPermissionError)
        let mapped = FlashPortError.mapSystemError(nsError, operation: "USBDrive")

        XCTAssertEqual(mapped, .securityScopeAccessDenied(folderName: "USBDrive"))
        XCTAssertNotNil(mapped.errorDescription)
    }

    func testMapsCocoaFileExistsToFileAlreadyExists() {
        let nsError = NSError(domain: NSCocoaErrorDomain, code: NSFileWriteFileExistsError)
        let mapped = FlashPortError.mapSystemError(nsError, operation: "FlashPort_M0_Test.bin")

        XCTAssertEqual(mapped, .fileAlreadyExists(filename: "FlashPort_M0_Test.bin"))
    }

    func testMapsPOSIXNoSuchDeviceToDestinationUnavailable() {
        let nsError = NSError(domain: NSPOSIXErrorDomain, code: Int(ENXIO))
        let mapped = FlashPortError.mapSystemError(nsError, operation: "write")

        if case .destinationUnavailable(let reason) = mapped {
            XCTAssertTrue(reason.contains("NSPOSIXErrorDomain"))
        } else {
            XCTFail("Expected destinationUnavailable, got \(mapped)")
        }
    }

    func testPreservesExistingFlashPortError() {
        let original = FlashPortError.byteCountMismatch(expected: 100, actual: 50)
        let mapped = FlashPortError.mapSystemError(original, operation: "read")
        XCTAssertEqual(mapped, original)
    }

    func testMapsProviderAndCancellationErrorsOnlyForInspection() {
        let cancelled = NSError(domain: NSCocoaErrorDomain, code: NSUserCancelledError)
        XCTAssertEqual(FlashPortError.mapSystemError(cancelled, operation: "inspection"), .inspectionCancelled)
        guard case .readbackFailed = FlashPortError.mapSystemError(cancelled, operation: "read") else {
            return XCTFail("M0 read errors should retain the M0 readback error mapping")
        }

        let unavailable = NSError(domain: NSCocoaErrorDomain, code: NSUbiquitousFileUnavailableError)
        guard case .providerUnavailable = FlashPortError.mapSystemError(unavailable, operation: "inspection") else {
            return XCTFail("Expected providerUnavailable for ISO inspection")
        }
    }
}
