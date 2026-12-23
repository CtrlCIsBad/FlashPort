import XCTest
@testable import FlashPort

final class OSIdentificationAnalyzerTests: XCTestCase {
    private typealias File = OSIdentificationAnalyzer.File

    func testDebianUbuntuMintAndFedoraMedia() throws {
        let cases: [(String, String, String, OSDistribution, String)] = [
            (".disk/info", "Ubuntu 24.04.2 LTS \"Noble Numbat\" - Release amd64", "casper/filesystem.squashfs", .ubuntu, "24.04.2"),
            (".disk/info", "Linux Mint 22.1 \"Xia\" - Release amd64", "casper/vmlinuz", .linuxMint, "22.1"),
            (".disk/info", "Debian GNU/Linux 12.9.0 \"Bookworm\" - Official amd64 NETINST", "install.amd/vmlinuz", .debian, "12.9.0"),
            (".treeinfo", "[release]\r\nname = Fedora\r\nversion = 42\r\n[base_product]\r\nname = Debian", "LiveOS/squashfs.img", .fedora, "42")
        ]
        for (path, metadata, layout, distribution, version) in cases {
            let result = try identify([text(path, "\u{feff}" + metadata), marker(layout)])
            XCTAssertEqual(result.distribution, distribution)
            XCTAssertEqual(result.family, .linux)
            XCTAssertEqual(result.version, version)
            XCTAssertEqual(result.confidence, .high)
            XCTAssertTrue(result.isComplete)
            XCTAssertTrue(result.conflictingEvidence.isEmpty)
            XCTAssertEqual(Set(result.supportingEvidence.map(\.source)), [path, layout])
        }
    }

    func testLegacyFedoraTreeinfoUsesStructuredFields() throws {
        let result = try identify([
            text(".treeinfo", "[general]\nfamily = Fedora-Server\nversion = 41\n[stage2]\nmainimage = images/install.img"),
            marker("images/pxeboot/vmlinuz")
        ])
        XCTAssertEqual(result.distribution, .fedora)
        XCTAssertEqual(result.version, "41")
        let misleading = try identify([text(".treeinfo", "[general]\nfamily = Custom Linux\n[stage2]\nmainimage = Fedora-42.img"),
                                       marker("LiveOS/squashfs.img")])
        XCTAssertEqual(misleading.distribution, .unknown)
        XCTAssertNil(misleading.version)
    }

    func testGentooEmptyMarkerWithBootAndArchWithoutReleaseFile() throws {
        let gentoo = try identify([marker("livecd", size: 0), marker("image.squashfs"), marker("boot/gentoo")],
                                  boot: boot("linux /boot/gentoo root=live:CDLABEL=Gentoo-amd64"))
        XCTAssertEqual(gentoo.distribution, .gentoo)
        XCTAssertEqual(gentoo.confidence, .medium)
        XCTAssertNil(gentoo.version)
        XCTAssertTrue(gentoo.supportingEvidence.contains { $0.source == "livecd" })

        let archFiles = [marker("arch/boot/x86_64/vmlinuz-linux"), marker("arch/x86_64/airootfs.sfs")]
        let arch = try identify(archFiles, label: "ARCH_202504",
                                boot: boot("linux /arch/boot/x86_64/vmlinuz-linux archisobasedir=arch"))
        XCTAssertEqual(arch.distribution, .archLinux)
        XCTAssertEqual(arch.confidence, .medium)
        XCTAssertNil(arch.version)
        let archWithoutBoot = try identify(archFiles, label: "ARCH_202504")
        XCTAssertEqual(archWithoutBoot.distribution, .archLinux)
        XCTAssertEqual(archWithoutBoot.confidence, .medium)
        XCTAssertEqual(try identify([text("arch/release", "Arch Linux 2025.04.01")]).distribution, .unknown)
        XCTAssertEqual(try identify([marker("livecd", size: 0)], label: "Gentoo").distribution, .unknown)
    }

    func testWindowsInstallerAndGenericPEUseLayoutWithoutReadingBinaries() throws {
        let bootFiles = [marker("SOURCES/BOOT.WIM"), marker("boot/bcd")]
        for path in ["sources/install.wim", "sources/install.esd", "sources/install.swm"] {
            let windows = try identify(bootFiles + [marker(path)], label: "Windows 11")
            XCTAssertEqual(windows.family, .windows)
            XCTAssertEqual(windows.distribution, .windows)
            XCTAssertEqual(windows.confidence, .medium)
            XCTAssertNil(windows.version)
            XCTAssertTrue(windows.supportingEvidence.contains { $0.source == path })
        }
        let pe = try identify(bootFiles, label: "Windows 11")
        XCTAssertEqual(pe.distribution, .windowsPE)
        XCTAssertNil(pe.version)
        XCTAssertTrue(pe.conflictingEvidence.isEmpty)
        XCTAssertEqual(try identify([marker("sources/boot.wim")]).distribution, .unknown)
        XCTAssertEqual(try identify([marker("sources/install.wim")]).distribution, .unknown)
        XCTAssertEqual(try identify([marker("backup/sources/boot.wim"), marker("backup/sources/install.wim")]).distribution, .unknown)
    }

    func testUnknownCustomAndMisleadingLabels() throws {
        let absent = try identify([], label: "Ubuntu 24.04")
        XCTAssertEqual(absent.distribution, .unknown)
        XCTAssertEqual(absent.family, .unknown)
        XCTAssertEqual(absent.confidence, .low)
        XCTAssertTrue(absent.isComplete)
        XCTAssertEqual(try identify([marker("casper/vmlinuz")], label: "Ubuntu").distribution, .unknown)
        XCTAssertEqual(try identify([text(".disk/info", "Custom rescue image based on Ubuntu")],
                                    label: "Ubuntu").distribution, .unknown)
        XCTAssertEqual(try identify([text(".disk/info", "Ubuntu 24.04")]).distribution, .unknown)
        let mint = try identify([text(".disk/info", "Linux Mint 22.1 Ubuntu base"), marker("casper/vmlinuz")], label: "Ubuntu")
        XCTAssertEqual(mint.distribution, .linuxMint)
        XCTAssertEqual(mint.confidence, .medium)
        XCTAssertEqual(mint.conflictingEvidence.map(\.source), ["Volume identifier"])
    }

    func testRepositoryOriginAndIncompleteBootEvidence() throws {
        let result = try identify([
            text("dists/bookworm/Release", "Origin: Debian\nVersion: 12.9\nSHA256:\n deadbeef 12 Packages.gz"),
            marker("install.amd/vmlinuz")
        ], label: "Debian", boot: boot("source /other.cfg\nlinux /install.amd/vmlinuz root=LABEL=Debian"))
        XCTAssertEqual(result.distribution, .debian)
        XCTAssertNil(result.version)
        XCTAssertFalse(result.isComplete)
        XCTAssertEqual(result.issues.map(\.status), [.incomplete])
    }

    func testConflictingIdentitiesAndVersions() throws {
        let conflict = try identify([text(".disk/info", "Ubuntu 24.04"),
                                     text(".treeinfo", "[general]\nfamily = Fedora\nversion = 42"),
                                     marker("casper/vmlinuz"), marker("LiveOS/squashfs.img")])
        XCTAssertEqual(conflict.distribution, .unknown)
        XCTAssertFalse(conflict.isComplete)
        XCTAssertNil(conflict.version)
        XCTAssertTrue(conflict.conflictingEvidence.contains { $0.source == ".disk/info" })
        XCTAssertTrue(conflict.conflictingEvidence.contains { $0.source == ".treeinfo" })

        let versions = try identify([text(".treeinfo", "[release]\nname = Fedora\nversion = 42\n[general]\nfamily = Fedora\nversion = 41"),
                                     marker("LiveOS/squashfs.img")])
        XCTAssertEqual(versions.distribution, .fedora)
        XCTAssertNil(versions.version)
        XCTAssertFalse(versions.isComplete)
        XCTAssertEqual(versions.confidence, .medium)
    }

    func testAmbiguityMalformedMetadataAndMixedReadFailures() throws {
        let ambiguous = try identify([marker(".disk/info"), marker("/.DISK/INFO"), marker("casper/vmlinuz")])
        XCTAssertEqual(ambiguous.distribution, .unknown)
        XCTAssertEqual(ambiguous.issues.map(\.status), [.unsupported])
        XCTAssertFalse(ambiguous.isComplete)
        let peAmbiguity = try identify([marker("sources/install.wim"), marker("SOURCES/INSTALL.WIM"),
                                       marker("bootmgr"), marker("sources/boot.wim")])
        XCTAssertEqual(peAmbiguity.distribution, .unknown)

        let invalid = File(path: ".treeinfo", size: 1) { _, _ in .success(Data([0xff])) }
        let failure = File(path: "dists/a/Release", size: 12) { _, _ in .failure(.ioFailure, "Provider failed.") }
        let short = File(path: "dists/b/Release", size: 16) { _, _ in .success(Data([0x41])) }
        let mixed = try identify([text(".disk/info", "Debian GNU/Linux 12.9.0"), marker("install.amd/vmlinuz"),
                                  invalid, failure, short])
        XCTAssertEqual(mixed.distribution, .debian)
        XCTAssertEqual(mixed.version, "12.9.0")
        XCTAssertEqual(mixed.confidence, .medium)
        XCTAssertEqual(mixed.issues.map(\.status), [.malformed, .ioFailure, .incomplete])
        XCTAssertFalse(mixed.isComplete)
        let malformed = try identify([text(".treeinfo", "[release]\nname = Fedora\nname = Debian")])
        XCTAssertEqual(malformed.issues.first?.status, .malformed)
    }

    func testPerFileAndAggregateLimitsChargeAttemptedReads() throws {
        var requests: [Int] = []
        let files = (0..<5).map { index in
            File(path: "dists/suite\(index)/Release", size: UInt64(OSIdentificationAnalyzer.perFileLimit)) { offset, count in
                XCTAssertEqual(offset, 0)
                requests.append(count)
                return .failure(.ioFailure, "Provider failed.")
            }
        }
        let result = try identify(files + [marker(".disk/info", size: UInt64(OSIdentificationAnalyzer.perFileLimit + 1))])
        XCTAssertEqual(requests, Array(repeating: 64 * 1024, count: 4))
        XCTAssertEqual(result.issues.map(\.status), [.unsupported, .ioFailure, .ioFailure, .ioFailure, .ioFailure, .incomplete])
        XCTAssertFalse(result.isComplete)
    }

    func testCancellationBeforeDiscoveryAndDuringRead() {
        let alreadyCancelled = InspectionCancellationToken()
        alreadyCancelled.cancel()
        XCTAssertEqual(OSIdentificationAnalyzer.analyzeFiles([], cancellation: alreadyCancelled).status, .cancelled)

        let cancellation = InspectionCancellationToken()
        let file = File(path: ".disk/info", size: 1) { _, _ in
            cancellation.cancel()
            return .success(Data([0x41]))
        }
        let result = OSIdentificationAnalyzer.analyzeFiles([file], cancellation: cancellation)
        XCTAssertEqual(result.status, .cancelled)
        XCTAssertNil(result.value)
    }

    private func identify(_ files: [File], label: String? = nil,
                          boot: BootConfigurationAnalysis? = nil) throws -> OSIdentificationResult {
        let result = OSIdentificationAnalyzer.analyzeFiles(files, volumeIdentifier: label, bootConfiguration: boot)
        XCTAssertEqual(result.status, .success, result.message ?? "")
        return try XCTUnwrap(result.value)
    }

    private func text(_ path: String, _ value: String) -> File {
        let data = Data(value.utf8)
        return File(path: path, size: UInt64(data.count)) { offset, count in
            XCTAssertEqual(offset, 0)
            XCTAssertEqual(count, data.count)
            return .success(data)
        }
    }

    private func marker(_ path: String, size: UInt64 = 2048) -> File {
        File(path: path, size: size) { _, _ in
            XCTFail("Layout marker should not be read: \(path)")
            return .failure(.ioFailure, "Layout marker read.")
        }
    }

    private func boot(_ config: String) throws -> BootConfigurationAnalysis {
        let result = BootConfigurationAnalyzer.analyzeSources([.text(path: "grub.cfg", text: config)],
                                                              cancellation: InspectionCancellationToken())
        return try XCTUnwrap(result.value)
    }
}
