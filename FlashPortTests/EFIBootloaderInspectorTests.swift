import XCTest
@testable import FlashPort

final class EFIBootloaderInspectorTests: XCTestCase {
    func testSupportedArchitecturesAndEFIApplication() {
        for (machine, magic, architecture) in [(UInt16(0x14c), UInt16(0x10b), EFIArchitecture.ia32),
             (0x8664, 0x20b, .x64), (0x1c0, 0x10b, .arm), (0xaa64, 0x20b, .arm64), (0x5064, 0x20b, .riscv64)] {
            let data = pe(machine: machine, magic: magic, subsystem: 10)
            let result = EFIBootloaderInspector.inspect(fileSize: UInt64(data.count)) { offset, length in
                .success(data.subdata(in: Int(offset)..<(Int(offset) + length)))
            }
            XCTAssertEqual(result.status, .success, result.message ?? "")
            XCTAssertEqual(result.value?.architecture, architecture)
            XCTAssertEqual(result.value?.imageKind, .application)
        }
    }
    func testMalformedAndTruncatedPEAndDriverClassification() {
        var invalid = pe(machine: 0x8664, magic: 0x20b, subsystem: 10); invalid[0] = 0
        XCTAssertEqual(EFIBootloaderInspector.inspect(fileSize: UInt64(invalid.count)) { o,n in .success(invalid.subdata(in: Int(o)..<Int(o)+n)) }.status, .malformed)
        let truncated = Data([0x4d, 0x5a])
        XCTAssertEqual(EFIBootloaderInspector.inspect(fileSize: UInt64(truncated.count)) { o,n in
            let start = min(Int(o), truncated.count); return .success(Data(truncated[start..<min(start+n, truncated.count)]))
        }.status, .incomplete)
        let driver = pe(machine: 0xaa64, magic: 0x20b, subsystem: 11)
        let result = EFIBootloaderInspector.inspect(fileSize: UInt64(driver.count)) { o,n in .success(driver.subdata(in: Int(o)..<Int(o)+n)) }
        XCTAssertEqual(result.value?.imageKind, .bootServiceDriver)
    }
    func testPathMatchingMismatchAmbiguityCancellationAndOwnership() {
        XCTAssertEqual(EFIBootloaderInspector.removableMediaArchitecture(for: "efi/boot/bootx64.efi"), .x64)
        XCTAssertNil(EFIBootloaderInspector.removableMediaArchitecture(for: "EFI/BOOT/BOOTX64.EFI.bak"))
        let data = pe(machine: 0xaa64, magic: 0x20b, subsystem: 10)
        let found = EFIBootloaderInspector.discover(paths: ["EFI/BOOT/BOOTX64.EFI", "\\EFI\\BOOT\\BOOTX64.EFI"]) { _ in
            .success(EFIPEValidation(isValidPE: true, status: .success, imageKind: .application, architecture: .arm64,
                machine: 0xaa64, subsystem: 10, optionalHeaderMagic: 0x20b, message: "ok"))
        }
        XCTAssertTrue(found.value?.allSatisfy(\.isAmbiguousPathMatch) ?? false)
        XCTAssertTrue(found.value?.allSatisfy(\.architectureMismatch) ?? false)
        let token = InspectionCancellationToken(); token.cancel()
        XCTAssertEqual(EFIBootloaderInspector.inspect(fileSize: UInt64(data.count), cancellation: token) { _,_ in .success(data) }.status, .cancelled)
    }
    func testInvalidSectionRanges() {
        for pointer: UInt16 in [0, 128, 510] {
            var data = pe(machine: 0x8664, magic: 0x20b, subsystem: 10)
            let table = 0x98 + 0xf0
            data[table + 20] = UInt8(pointer & 255)
            data[table + 21] = UInt8(pointer >> 8)

            let result = EFIBootloaderInspector.inspect(fileSize: UInt64(data.count)) { o, n in
                .success(data.subdata(in: Int(o)..<(Int(o) + n)))
            }
            XCTAssertEqual(result.status, .malformed)
        }
    }

    func testUnsupportedArchitecturePreservesMetadata() {
        let data = pe(machine: 0xffff, magic: 0x20b, subsystem: 10)
        let result = EFIBootloaderInspector.inspect(fileSize: UInt64(data.count)) { o, n in
            .success(data.subdata(in: Int(o)..<(Int(o) + n)))
        }
        XCTAssertEqual(result.status, .unsupported)
        XCTAssertEqual(result.value?.machine, 0xffff)
        XCTAssertEqual(result.value?.architecture, .unknown)
    }

    func testMalformedCandidateDoesNotHideValidCandidate() {
        let found = EFIBootloaderInspector.discover(
            paths: ["EFI/BOOT/BOOTX64.EFI", "EFI/BOOT/BOOTAA64.EFI"]
        ) { path in
            if path.contains("X64") {
                return .failure(.malformed, "Invalid executable")
            }
            return .success(EFIPEValidation(
                isValidPE: true, status: .success,
                imageKind: .application, architecture: .arm64,
                machine: 0xaa64, subsystem: 10,
                optionalHeaderMagic: 0x20b, message: "ok"
            ))
        }
        XCTAssertEqual(found.status, .success)
        XCTAssertEqual(found.value?.count, 2)
        XCTAssertEqual(found.value?.first?.failureStatus, .malformed)
        XCTAssertEqual(found.value?.last?.peValidation?.architecture, .arm64)
    }

    func testCancelledEmptyDiscovery() {
        let token = InspectionCancellationToken()
        token.cancel()
        let result = EFIBootloaderInspector.discover(
            paths: [], cancellation: token
        ) { _ in
            XCTFail("Unexpected candidate inspection")
            return .failure(.malformed, "Unexpected candidate")
        }
        XCTAssertEqual(result.status, .cancelled)
    }

    private func pe(machine: UInt16, magic: UInt16, subsystem: UInt16) -> Data {
        var d = Data(repeating: 0, count: 512); d[0] = 0x4d; d[1] = 0x5a; d[0x3c] = 0x80
        d[0x80] = 0x50; d[0x81] = 0x45
        d[0x84] = UInt8(machine & 255); d[0x85] = UInt8(machine >> 8); d[0x86] = 1
        d[0x94] = 0xf0; d[0x95] = 0
        d[0x98] = UInt8(magic & 255); d[0x99] = UInt8(magic >> 8)
        let dirCount = magic == 0x10b ? 92 : 108
        d[0x98 + dirCount] = 0
        d[0x98 + 68] = UInt8(subsystem & 255); d[0x98 + 69] = UInt8(subsystem >> 8)
        let table = 0x98 + 0xf0
        d[table + 16] = 0x10; d[table + 20] = 0xc0; d[table + 21] = 0x01
        return d
    }
}
