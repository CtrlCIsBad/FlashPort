import XCTest
@testable import FlashPort

final class FlashPortErrorTests: XCTestCase {
    func testMapsCocoaNoPermissionToSecurityScopeError() {
        let nsError = NSError(domain: NSCocoaErrorDomain, code: NSFileWriteNoPermissionError)
        let mapped = FlashPortError.mapSystemError(nsError, operation: "USBDrive")

        XCTAssertEqual(mapped, .securityScopeAccessDenied(folderName: "USBDrive"))
        XCTAssertNotNil(mapped.errorDescription)
    }

    func testInspectionPermissionErrorsPreserveUnderlyingSystemDetails() {
        let cocoaError = NSError(
            domain: NSCocoaErrorDomain,
            code: NSFileReadNoPermissionError,
            userInfo: [NSLocalizedDescriptionKey: "File provider denied the read"]
        )
        let cocoaMapped = FlashPortError.mapSystemError(cocoaError, operation: "inspection")
        guard case .fileReadFailed(let cocoaReason) = cocoaMapped else {
            return XCTFail("Expected a diagnostic read failure, got \(cocoaMapped)")
        }
        XCTAssertTrue(cocoaReason.contains("File provider denied the read"))
        XCTAssertTrue(cocoaReason.contains(NSCocoaErrorDomain))

        let posixError = NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(EACCES),
            userInfo: [NSLocalizedDescriptionKey: "Permission denied by provider"]
        )
        let posixMapped = FlashPortError.mapSystemError(posixError, operation: "inspection")
        guard case .fileReadFailed(let posixReason) = posixMapped else {
            return XCTFail("Expected a diagnostic read failure, got \(posixMapped)")
        }
        XCTAssertTrue(posixReason.contains("Permission denied by provider"))
        XCTAssertTrue(posixReason.contains(NSPOSIXErrorDomain))

        let ioError = NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(EIO),
            userInfo: [NSLocalizedDescriptionKey: "Provider read failed"]
        )
        let ioMapped = FlashPortError.mapSystemError(ioError, operation: "inspection")
        guard case .fileReadFailed(let ioReason) = ioMapped else {
            return XCTFail("Expected an ISO read failure, got \(ioMapped)")
        }
        XCTAssertTrue(ioReason.contains("Provider read failed"))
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
