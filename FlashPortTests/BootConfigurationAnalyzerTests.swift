import XCTest
@testable import FlashPort

final class BootConfigurationAnalyzerTests: XCTestCase {
    func testGentooSearchAndLiveLabel() throws {
        let result = try analyze([.text(path: "boot/grub/grub.cfg", text: """
            search --no-floppy -l --set=root 'Gentoo Live' # root=LABEL=ignored
            linux /boot/gentoo root=live:CDLABEL=Gentoo
            linuxefi /v root=UUID=abcd
            """)])
        XCTAssertEqual(result.dependencies.map(\.type), [.filesystemLabel, .kernelPath, .liveMediaLabel, .kernelPath, .filesystemUUID])
        XCTAssertEqual(result.dependencies.map(\.literalValue), ["Gentoo Live", "/boot/gentoo", "Gentoo", "/v", "abcd"])
        XCTAssertTrue(result.isComplete)
        XCTAssertTrue(result.isPotentialOnly)
    }

    func testActualGentooGrubMenuAndFirmwareBranchesAreAnalyzedCompletely() throws {
        let result = try analyze([.text(path: "boot/grub/grub.cfg", text: #"""
            terminal_output gfxterm
            submenu 'Gentoo LiveCD' {
              menuentry 'LiveCD' {
                search --no-floppy -l --set=root 'Gentoo-amd64-20261206'
                linux /boot/gentoo root=live:CDLABEL=Gentoo-amd64-20261206
              }
              menuentry 'Cached' {
                search --no-floppy -l --set=root 'Gentoo-amd64-20261206'
                linux /boot/gentoo-cached root=live:CDLABEL=Gentoo-amd64-20261206
              }
              menuentry 'Accessibility' {
                search --no-floppy -l --set=root 'Gentoo-amd64-20261206'
                linux /boot/gentoo-accessibility root=live:CDLABEL=Gentoo-amd64-20261206 speakup=soft
              }
            }
            submenu 'Firmware tools' {
              menuentry 'Memtest' {
                if [ "x$grub_platform" = xpc ]; then
                  linux16 /boot/memtest.bin
                fi
                if [ "x$grub_platform" = xefi ]; then
                  chainloader "/memtest.efi64"
                fi
              }
            }
            """#)])
        XCTAssertTrue(result.isComplete, "\(result.issues.map(\.message))")
        XCTAssertTrue(result.issues.isEmpty)
        let labels = result.dependencies.filter { $0.type == .filesystemLabel || $0.type == .liveMediaLabel }
        XCTAssertEqual(labels.count, 6)
        XCTAssertEqual(labels.map(\.literalValue), Array(repeating: "Gentoo-amd64-20261206", count: 6))
        XCTAssertTrue(result.dependencies.contains { $0.type == .kernelPath && $0.literalValue == "/boot/memtest.bin" })
        XCTAssertTrue(result.dependencies.contains { $0.type == .fileExistence && $0.literalValue == "/memtest.efi64" })
    }

    func testGentooDecember17Configuration() throws {
        let result = try analyze([.text(path: "boot/grub/grub.cfg", text: #"""
            set default=0
            set gfxpayload=keep
            set timeout=10
            insmod all_video
            insmod png
            insmod gfxterm
            terminal_output gfxterm
            set gfxmode=auto
            set theme=/boot/grub/themes/gentoo_frosted/theme.txt

            menuentry 'Boot LiveCD (kernel: gentoo)' --class gnu-linux --class os {
               search --no-floppy --set=root -l Gentoo-amd64-20261217
               linux /boot/gentoo dokeymap nodhcp root=live:CDLABEL=Gentoo-amd64-20261217 rd.live.dir=/ rd.live.squashimg=image.squashfs cdroot
               initrd /boot/gentoo.igz
            }

            menuentry 'Boot LiveCD (kernel: gentoo) (cached)' --class gnu-linux --class os {
               search --no-floppy --set=root -l Gentoo-amd64-20261217
               linux /boot/gentoo dokeymap nodhcp root=live:CDLABEL=Gentoo-amd64-20261217 rd.live.dir=/ rd.live.squashimg=image.squashfs cdroot rd.live.ram=1
              initrd /boot/gentoo.igz
            }

            menuentry 'Boot LiveCD (kernel: gentoo) (accessibility)' --class gnu-linux --class os {
              search --no-floppy --set=root -l Gentoo-amd64-20261217
              linux /boot/gentoo dokeymap nodhcp root=live:CDLABEL=Gentoo-amd64-20261217 rd.live.dir=/ rd.live.squashimg=image.squashfs cdroot dospeakup
               initrd /boot/gentoo.igz
            }

            if [ "x$grub_platform" = xpc ]; then
              menuentry "Memtest86+ 64bit BIOS" {
                linux "/memtest64.bios"
              }
            fi
            if [ "x$grub_platform" = xefi ]; then
              menuentry "Memtest86+ 64bit UEFI" {
                chainloader "/memtest.efi64"
              }
            fi
            """#)])

        XCTAssertTrue(result.isComplete, "\(result.issues.map(\.message))")
        XCTAssertTrue(result.issues.isEmpty)

        let labels = result.dependencies.filter {
            $0.type == .filesystemLabel || $0.type == .liveMediaLabel
        }

        XCTAssertEqual(labels.count, 6)
        XCTAssertEqual(labels.map(\.literalValue),
                       Array(repeating: "Gentoo-amd64-20261217", count: 6))
        XCTAssertEqual(labels.map(\.lineNumber), [12, 13, 18, 19, 24, 25])

        XCTAssertEqual(result.dependencies.filter {
            $0.type == .initrdPath
        }.count, 3)

        XCTAssertTrue(result.dependencies.contains {
            $0.type == .kernelPath && $0.literalValue == "/memtest64.bios"
        })

        XCTAssertTrue(result.dependencies.contains {
            $0.type == .fileExistence && $0.literalValue == "/memtest.efi64"
        })
    }

    func testGRUBUnsupportedMenuHeadersRemainIncomplete() throws {
        let headers = [
            #"menuentry "$dynamic" {"#,
            "menuentry '' {",
            "menuentry 'Test' --unknown value {",
            "menuentry 'Test' --class {"
        ]

        for header in headers {
            let result = try analyze([
                .text(path: "grub.cfg", text: header + "\n}")
            ])
            XCTAssertFalse(result.isComplete, header)
            XCTAssertTrue(result.issues.contains {
                $0.status == .unsupported
            }, header)
        }
    }


    func testGRUBPlatformConditionsMustBeExactAndBalanced() throws {
        let unclosed = try analyze([.text(path: "grub.cfg", text: #"""
            if [ "x$grub_platform" = xpc ]; then
            search -l BIOS
            """#)])
        XCTAssertFalse(unclosed.isComplete)
        XCTAssertEqual(unclosed.issues.last?.status, .malformed)

        let unsupportedExpression = try analyze([.text(path: "grub.cfg", text: #"""
            if [ "$grub_platform" = xpc ]; then
            search -l BIOS
            fi
            """#)])
        XCTAssertFalse(unsupportedExpression.isComplete)
        XCTAssertTrue(unsupportedExpression.issues.contains { $0.status == .unsupported })

        let unmatchedFi = try analyze([.text(path: "grub.cfg", text: "fi")])
        XCTAssertEqual(unmatchedFi.issues.first?.status, .malformed)
    }

    func testGRUBChainloaderDynamicAndUnsupportedPathsRemainUnresolved() throws {
        let dynamic = try analyze([.text(path: "grub.cfg", text: "chainloader \"$memtest\"")])
        XCTAssertFalse(dynamic.isComplete)
        XCTAssertEqual(dynamic.dependencies.map(\.type), [.fileExistence])
        XCTAssertNil(dynamic.dependencies.first?.literalValue)
        XCTAssertEqual(dynamic.dependencies.first?.resolution, .dynamic)

        let commandSubstitution = try analyze([.text(path: "grub.cfg", text: "chainloader \"$(load_memtest)\"")])
        XCTAssertFalse(commandSubstitution.isComplete)
        XCTAssertTrue(commandSubstitution.issues.contains { $0.status == .unsupported })
        XCTAssertTrue(commandSubstitution.dependencies.isEmpty)

        let traversal = try analyze([.text(path: "grub.cfg", text: "chainloader ../memtest.efi")])
        XCTAssertFalse(traversal.isComplete)
        XCTAssertTrue(traversal.issues.contains { $0.status == .unsupported })
    }

    func testExactPrefixesAndDeviceClassification() throws {
        let result = try analyze([.text(path: "grub.cfg", text: """
            linux16 /v root=LABEL=A=B root=live:LABEL=Live root=live:UUID=abc root=PARTUUID=part inst.stage2=hd:LABEL=Install
            linux /v root=/dev/disk/by-label/Disk root=/dev/disk/by-uuid/uuid root=/dev/disk/by-partuuid/pid root=/dev/sda1
            linux /v /dev/disk/by-label/Standalone archisolabel=Arch rd.live.dir=LiveOS rd.live.squashimg=a.img root=UUID= root=/dev/disk/by-label/
            """)])
        let arguments = result.dependencies.filter { $0.type != .kernelPath }
        XCTAssertEqual(arguments.map(\.type), [
            .filesystemLabel, .liveMediaLabel, .filesystemUUID, .partitionUUID, .stage2Label,
            .filesystemLabel, .filesystemUUID, .partitionUUID, .rootDevice, .filesystemLabel,
            .bootLabel, .liveDirectory, .squashImage
        ])
        XCTAssertEqual(arguments.map(\.literalValue), [
            "A=B", "Live", "abc", "part", "Install", "Disk", "uuid", "pid", "/dev/sda1",
            "Standalone", "Arch", "LiveOS", "a.img"
        ])
        XCTAssertFalse(result.isComplete)
    }

    func testSearchOptionsAliasesAndInvalidTargets() throws {
        let result = try analyze([.text(path: "grub.cfg", text: """
            search -u --set root --hint hd0,gpt1 --hint-efi=hd1,gpt1 MyUUID
            search -l --set --no-floppy Label
            search --label LabelAfter --set=root --hint-bios hd0,msdos1
            search --file -- /marker
            search.fs_label 'Space Label' root hd0,gpt1
            search.fs_uuid id
            search.file /file
            search -l --hint hd0 --set=root "$label"
            search -l --set=root
            search -l --hint hd0
            search -l --hint --no-floppy MissingHint
            search -l -u Conflicting
            search -l One Two
            search -l --unknown Argument
            search -l ""
            search.fs_uuid
            """)])
        XCTAssertEqual(result.dependencies.map(\.type), [
            .filesystemUUID, .filesystemLabel, .filesystemLabel, .fileExistence, .filesystemLabel,
            .filesystemUUID, .fileExistence, .filesystemLabel
        ])
        XCTAssertEqual(result.dependencies.map(\.literalValue), ["MyUUID", "Label", "LabelAfter", "/marker", "Space Label", "id", "/file", nil])
        XCTAssertEqual(result.dependencies.last?.resolution, .dynamic)
        XCTAssertEqual(result.issues.count, 8)
        XCTAssertFalse(result.isComplete)
    }

    func testFormatIsolationPathsAndUnresolvedReferences() throws {
        let result = try analyze([
            .text(path: "isolinux/isolinux.cfg", text: """
                LABEL Gentoo
                KERNEL /vmlinuz
                INITRD /early.img,/initrd.img
                APPEND initrd=/extra.img root=PARTUUID=123 archisolabel=arch
                INCLUDE other.cfg
                options root=LABEL=WrongFormat
                """),
            .text(path: "loader/entries/linux.conf", text: """
                title Test
                options root=LABEL='Live Disk'
                linux /vmlinuz
                initrd /initrd.img
                efi /EFI/BOOT/BOOTX64.EFI
                APPEND root=LABEL=WrongFormat
                """),
            .text(path: "loader/entries/sub/linux.conf", text: "options root=LABEL=Nested"),
            .text(path: "loader/entries/.conf", text: "options root=LABEL=Unnamed"),
            .text(path: "EFI/BOOT/grub.cfg", text: "source $prefix/more.cfg\nconfigfile /other.cfg\noptions root=LABEL=WrongFormat")
        ])
        XCTAssertEqual(result.filesScanned, 3)
        XCTAssertEqual(result.dependencies.map(\.type), [
            .kernelPath, .initrdPath, .initrdPath, .initrdPath, .partitionUUID, .bootLabel, .configurationReference,
            .filesystemLabel, .kernelPath, .initrdPath, .efiPath, .configurationReference, .configurationReference
        ])
        XCTAssertEqual(result.dependencies.map(\.literalValue), [
            "/vmlinuz", "/early.img", "/initrd.img", "/extra.img", "123", "arch", nil,
            "Live Disk", "/vmlinuz", "/initrd.img", "/EFI/BOOT/BOOTX64.EFI", nil, nil
        ])
        XCTAssertEqual(result.dependencies.filter { $0.type == .configurationReference }.map(\.resolution),
                       [.unsupported, .unsupported, .unsupported])
        XCTAssertEqual(result.issues.count, 3)
        XCTAssertFalse(result.isComplete)

        let includeOnly = try analyze([.text(path: "grub.cfg", text: "source /another.cfg")])
        XCTAssertFalse(includeOnly.isComplete)
    }

    func testContinuationsQuotingEscapesAndPhysicalLines() throws {
        let text = [
            "\u{feff}search -l 'Gentoo \\ Disk'",
            "linux /v root=LABEL=\"Long\\",
            " Label\" \\",
            "rd.live.dir=Live\\ Dir # comment \\",
            "search -l tail\\\\",
            "search -l escaped\\#hash",
            "search -l 'literal$variable'",
            "search -l \"\\$literal\"",
            "search -l \"$dynamic\"",
            "search -l \"unterminated",
            "search -l one; search -l two",
            "search -l dangling\\"
        ].joined(separator: "\r\n") + "\r\n"
        let result = try analyze([.text(path: "grub.cfg", text: text)])
        XCTAssertEqual(result.dependencies.map(\.literalValue), [
            "Gentoo \\ Disk", "/v", "Long Label", "Live Dir", "tail\\", "escaped#hash",
            "literal$variable", "$literal", nil
        ])
        XCTAssertEqual(result.dependencies.map(\.lineNumber), [1, 2, 2, 2, 5, 6, 7, 8, 9])
        XCTAssertTrue(result.dependencies[2].originalExpression.contains("root=LABEL=\"Long Label\""))
        XCTAssertEqual(result.issues.map(\.status), [.malformed, .unsupported, .malformed])
        XCTAssertFalse(result.isComplete)
        let danglingAtEOF = try analyze([.text(path: "grub.cfg", text: "search -l dangling\\")])
        XCTAssertTrue(danglingAtEOF.dependencies.isEmpty)
        XCTAssertEqual(danglingAtEOF.issues.first?.status, .malformed)
    }

    func testOversizedLogicalLineDiscardsAllItsFragments() throws {
        let huge = String(repeating: "a", count: BootConfigurationAnalyzer.lineLimit)
        let text = "search -l \(huge)\\\nsearch -l hidden\\\nsearch -l alsoHidden\nsearch -l visible"
        let result = try analyze([.text(path: "grub.cfg", text: text)])
        XCTAssertEqual(result.dependencies.map(\.literalValue), ["visible"])
        XCTAssertEqual(result.dependencies.map(\.lineNumber), [4])
        XCTAssertEqual(result.limitsExceeded.count, 1)
        XCTAssertFalse(result.isComplete)
    }

    func testAmbiguityAndReadFailuresPreserveOtherFindings() throws {
        let result = try analyze([
            .text(path: "grub.cfg", text: "search -l One"),
            .text(path: "/GRUB.CFG", text: "search -l Two"),
            .failure(path: "syslinux.cfg"),
            .init(path: "isolinux/isolinux.cfg", data: Data([0xff])),
            .text(path: "loader/entries/good.conf", text: "options root=LABEL=Good")
        ])
        XCTAssertEqual(result.dependencies.map(\.literalValue), [nil, nil, "Good"])
        XCTAssertEqual(result.dependencies.map(\.resolution), [.ambiguous, .ambiguous, .literal])
        XCTAssertEqual(result.issues.map(\.status), [.unsupported, .unsupported, .ioFailure, .malformed])
        XCTAssertFalse(result.isComplete)
    }

    func testFileSizeAndCountLimits() throws {
        let oversized = BootConfigurationAnalyzerTestSource(
            path: "loader/entries/large.conf",
            data: Data(repeating: 32, count: BootConfigurationAnalyzer.perFileLimit + 1)
        )
        let sources = [oversized] + (0..<BootConfigurationAnalyzer.fileLimit).map {
            BootConfigurationAnalyzerTestSource.text(path: "loader/entries/\($0).conf", text: "options root=LABEL=\($0)")
        }
        let result = try analyze(sources)
        XCTAssertEqual(result.filesScanned, 127)
        XCTAssertEqual(result.dependencies.last?.literalValue, "126")
        XCTAssertEqual(result.limitsExceeded.count, 2)
        XCTAssertFalse(result.isComplete)
    }

    func testAggregateBudgetNeverParsesAPartialFile() throws {
        var fullFile = Data("options root=LABEL=Good\n".utf8)
        while fullFile.count + 1024 <= BootConfigurationAnalyzer.perFileLimit {
            fullFile.append(35)
            fullFile.append(Data(repeating: 32, count: 1022))
            fullFile.append(10)
        }
        let remaining = BootConfigurationAnalyzer.perFileLimit - fullFile.count
        fullFile.append(35)
        fullFile.append(Data(repeating: 32, count: remaining - 1))
        let sources = (0..<16).map { index in
            BootConfigurationAnalyzerTestSource(path: "loader/entries/\(index).conf",
                                                 data: index == 15 ? Data(fullFile.dropLast(64)) : fullFile)
        }
        let late = BootConfigurationAnalyzerTestSource.text(path: "loader/entries/late.conf",
                                                           text: "options root=LABEL=MustNotParse\n#" + String(repeating: " ", count: 100))
        let result = try analyze(sources + [late])
        XCTAssertEqual(result.dependencies.map(\.literalValue), Array(repeating: "Good", count: 16))
        XCTAssertEqual(result.bytesRead, BootConfigurationAnalyzer.aggregateLimit - 64)
        XCTAssertEqual(result.issues.last?.status, .incomplete)
        XCTAssertEqual(result.limitsExceeded.count, 1)
        XCTAssertFalse(result.isComplete)
    }

    func testCancellationIncludingEmptyDiscovery() {
        let token = InspectionCancellationToken()
        token.cancel()
        let inputs: [[BootConfigurationAnalyzerTestSource]] = [[], [.failure(path: "syslinux.cfg")]]
        for sources in inputs {
            let result = BootConfigurationAnalyzer.analyzeSources(sources, cancellation: token)
            XCTAssertEqual(result.status, .cancelled)
            XCTAssertNil(result.value)
        }
    }

    func testCancellationDuringBoundedReadStopsAnalysis() {
        let token = InspectionCancellationToken()
        let first = BootConfigurationAnalyzerTestSource.text(path: "grub.cfg", text: "search -l First")
        let second = BootConfigurationAnalyzerTestSource(path: "syslinux.cfg", data: Data(repeating: 32, count: 100_000))
        var requestSizes: [Int] = []
        let result = BootConfigurationAnalyzer.analyzeSources([first, second], cancellation: token) { length in
            requestSizes.append(length)
            if requestSizes.count == 2 { token.cancel() }
        }
        XCTAssertEqual(requestSizes, [15, 65_536])
        XCTAssertEqual(result.status, .cancelled)
        XCTAssertNil(result.value)
    }

    private func analyze(_ sources: [BootConfigurationAnalyzerTestSource]) throws -> BootConfigurationAnalysis {
        let result = BootConfigurationAnalyzer.analyzeSources(sources, cancellation: InspectionCancellationToken())
        XCTAssertEqual(result.status, .success, result.message ?? "")
        return try XCTUnwrap(result.value)
    }
}
