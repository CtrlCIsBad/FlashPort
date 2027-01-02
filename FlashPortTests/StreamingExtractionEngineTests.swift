import CryptoKit
import Foundation
import XCTest
@testable import FlashPort
#if canImport(Darwin)
import Darwin
#endif

final class StreamingExtractionEngineTests: XCTestCase {
    private let block = 2048

    private struct FileFixture {
        let path: String
        let data: Data
    }

    private final class Reader: ByteChunkReading {
        let data: Data
        let failingOffsets: Set<UInt64>
        private(set) var reportedByteCount: UInt64?
        init(_ data: Data, failingOffsets: Set<UInt64> = []) {
            self.data = data
            self.failingOffsets = failingOffsets
        }
        var expectedByteCount: UInt64? { reportedByteCount ?? UInt64(data.count) }
        var currentSourceIdentity: ExtractionSourceIdentity? {
            ExtractionSourceIdentity(opaqueIdentifier: "engine-test-source", byteCount: UInt64(data.count),
                deviceIdentifier: "engine-test-device", fileIdentifier: "engine-test-inode",
                modificationIdentifier: "engine-test-metadata", resolvedPath: "/engine-test/source.iso")
        }
        func changeReportedByteCount(_ value: UInt64) { reportedByteCount = value }
        func readNextChunk(maxLength: Int) throws -> Data { Data() }
        func readSlice(at offset: UInt64, length: Int) throws -> Data? {
            guard !failingOffsets.contains(offset), offset <= UInt64(data.count),
                  UInt64(length) <= UInt64(data.count) - offset else { return nil }
            return data.subdata(in: Int(offset)..<(Int(offset) + length))
        }
        func close() {}
    }

    private final class Coordinator: ExtractionDestinationCoordinating, @unchecked Sendable {
        func coordinate(_ url: URL, mode: ExtractionDestinationCoordinationMode,
                        accessor: (URL) -> Void) -> NSError? {
            accessor(url)
            return nil
        }
        func cancel() {}
    }

    private final class Clock: ExtractionMonotonicClock {
        private var value: TimeInterval = 0
        func now() -> TimeInterval { value += 0.25; return value }
    }

    private final class Operations: ExtractionDestinationFileOperations, @unchecked Sendable {
        private let base = SystemExtractionDestinationFileOperations()
        private let lock = NSLock()
        private let failAfterPartialWrite: Bool
        private let failEntryStat: Bool
        private var extractionFaultsEnabled = false
        private var didPartialWrite = false
        private var didFailWrite = false

        init(failAfterPartialWrite: Bool = false, failEntryStat: Bool = false) {
            self.failAfterPartialWrite = failAfterPartialWrite
            self.failEntryStat = failEntryStat
        }
        func enableExtractionFaults() {
            lock.lock()
            extractionFaultsEnabled = true
            lock.unlock()
        }

        private var faultsEnabled: Bool {
            lock.lock()
            defer { lock.unlock() }
            return extractionFaultsEnabled
        }

        func openRoot(_ path: String) -> Int32 { base.openRoot(path) }
        func close(_ descriptor: Int32) { base.close(descriptor) }
        func closeChecked(_ descriptor: Int32) -> Int32 { base.closeChecked(descriptor) }
        func statDescriptor(_ descriptor: Int32, _ value: inout stat) -> Int32 { base.statDescriptor(descriptor, &value) }
        func statVolume(_ descriptor: Int32, _ value: inout statvfs) -> Int32 { base.statVolume(descriptor, &value) }
        func openDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32 { base.openDirectory(name, relativeTo: descriptor) }
        func openFileReadOnly(_ name: String, relativeTo descriptor: Int32) -> Int32 { base.openFileReadOnly(name, relativeTo: descriptor) }
        func statEntry(_ name: String, relativeTo descriptor: Int32, _ value: inout stat) -> Int32 {
            if faultsEnabled && failEntryStat && name == "alpha.bin" {
                #if canImport(Darwin)
                errno = EIO
                #endif
                return -1
            }
            return base.statEntry(name, relativeTo: descriptor, &value)
        }
        func createDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32 { base.createDirectory(name, relativeTo: descriptor) }
        func createExclusiveFile(_ name: String, relativeTo descriptor: Int32) -> Int32 { base.createExclusiveFile(name, relativeTo: descriptor) }
        func write(_ descriptor: Int32, bytes: UnsafeRawPointer, count: Int) -> Int {
            guard faultsEnabled && failAfterPartialWrite else { return base.write(descriptor, bytes: bytes, count: count) }
            lock.lock()
            if !didPartialWrite {
                didPartialWrite = true
                lock.unlock()
                return base.write(descriptor, bytes: bytes, count: min(3, count))
            }
            didFailWrite = true
            lock.unlock()
            #if canImport(Darwin)
            errno = ENOSPC
            #endif
            return -1
        }
        func synchronize(_ descriptor: Int32) -> Int32 { base.synchronize(descriptor) }
        func read(_ descriptor: Int32, bytes: UnsafeMutableRawPointer, count: Int) -> Int { base.read(descriptor, bytes: bytes, count: count) }
        func removeFile(_ name: String, relativeTo descriptor: Int32) -> Int32 { base.removeFile(name, relativeTo: descriptor) }
        func removeDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32 { base.removeDirectory(name, relativeTo: descriptor) }
    }

    private func temporaryDirectory() throws -> URL {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("FlashPort-Engine-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        return root
    }

    private func makeSource(files: [FileFixture], directories: [String] = [],
                            maximumReadBytes: Int = 4096,
                            failingOffsets: Set<UInt64> = []) throws
        -> (ExtractionSourceSession, ExtractionReadyInventory, Reader) {
        var fsLimits = ISOFilesystemLimits.default
        fsLimits.maximumReadBytes = maximumReadBytes
        let limits = try ExtractionResourceLimits(filesystemLimits: fsLimits)
        var allDirectories = Set(directories)
        for file in files {
            let components = try ExtractionRelativePath(file.path).components
            if components.count > 1 {
                for count in 1..<components.count { allDirectories.insert(components.prefix(count).joined(separator: "/")) }
            }
        }
        let sortedDirectories = allDirectories.sorted {
            let left = $0.split(separator: "/").count, right = $1.split(separator: "/").count
            return left == right ? $0 < $1 : left < right
        }
        let directoryLBA = Dictionary(uniqueKeysWithValues: sortedDirectories.enumerated().map { ($0.element, UInt32(21 + $0.offset)) })
        var nextFileLBA: UInt32 = UInt32(21 + sortedDirectories.count + 4)
        var fileLBAs: [String: UInt32] = [:]
        for file in files.sorted(by: { $0.path < $1.path }) {
            fileLBAs[file.path] = nextFileLBA
            let sectors = max(1, (file.data.count + block - 1) / block)
            nextFileLBA += UInt32(sectors)
        }
        let sectors = max(Int(nextFileLBA + 8), 80)
        var image = Data(count: sectors * block)
        let pvd = 16 * block
        image[pvd] = 1
        image.replaceSubrange((pvd + 1)..<(pvd + 6), with: Data("CD001".utf8))
        image[pvd + 6] = 1
        image.replaceSubrange((pvd + 40)..<(pvd + 48), with: Data("ENGINE  ".utf8))
        put32(UInt32(sectors), &image, pvd + 80); put32BE(UInt32(sectors), &image, pvd + 84)
        put16(1, &image, pvd + 120); put16BE(1, &image, pvd + 122)
        put16(1, &image, pvd + 124); put16BE(1, &image, pvd + 126)
        put16(UInt16(block), &image, pvd + 128); put16BE(UInt16(block), &image, pvd + 130)
        put32(1, &image, pvd + 132); put32BE(1, &image, pvd + 136)
        image[pvd + 156] = 34
        put32(20, &image, pvd + 158); put32BE(20, &image, pvd + 162)
        put32(UInt32(block), &image, pvd + 166); put32BE(UInt32(block), &image, pvd + 170)
        image[pvd + 181] = 2
        put16(1, &image, pvd + 184); put16BE(1, &image, pvd + 186)
        image[pvd + 188] = 1; image[pvd + 189] = 0; image[pvd + 881] = 1

        func parentPath(_ path: String) -> String {
            guard let slash = path.lastIndex(of: "/") else { return "" }
            return String(path[..<slash])
        }
        func record(_ identifier: [UInt8], lba: UInt32, size: UInt32, directory: Bool = false) -> Data {
            let length = 33 + identifier.count + (identifier.count % 2 == 0 ? 1 : 0)
            var data = Data(count: length); data[0] = UInt8(length)
            put32(lba, &data, 2); put32BE(lba, &data, 6)
            put32(size, &data, 10); put32BE(size, &data, 14)
            data[25] = directory ? 2 : 0
            put16(1, &data, 28); put16BE(1, &data, 30)
            data[32] = UInt8(identifier.count)
            data.replaceSubrange(33..<(33 + identifier.count), with: Data(identifier))
            return data
        }
        func appendChildren(of parent: String, to data: inout Data) {
            let parentLBA = parent.isEmpty ? UInt32(20) : directoryLBA[parent]!
            data += record([0], lba: parentLBA, size: UInt32(block), directory: true)
            let parentParent = parent.isEmpty ? "" : parentPath(parent)
            let parentParentLBA = parentParent.isEmpty ? UInt32(20) : directoryLBA[parentParent]!
            data += record([1], lba: parentParentLBA, size: UInt32(block), directory: true)
            for directory in sortedDirectories where parentPath(directory) == parent {
                let name = directory.split(separator: "/").last.map(String.init) ?? directory
                data += record(Array(name.utf8), lba: directoryLBA[directory]!, size: UInt32(block), directory: true)
            }
            for file in files where parentPath(file.path) == parent {
                let name = file.path.split(separator: "/").last.map(String.init) ?? file.path
                let identifier = Array(name.utf8) + [0x3b, 0x31]
                data += record(identifier, lba: fileLBAs[file.path]!, size: UInt32(file.data.count))
            }
        }
        var rootRecords = Data(); appendChildren(of: "", to: &rootRecords)
        image.replaceSubrange((20 * block)..<(20 * block + rootRecords.count), with: rootRecords)
        for directory in sortedDirectories {
            var contents = Data(); appendChildren(of: directory, to: &contents)
            let lba = Int(directoryLBA[directory]!)
            image.replaceSubrange((lba * block)..<(lba * block + contents.count), with: contents)
        }
        for file in files {
            let lba = Int(fileLBAs[file.path]!)
            if !file.data.isEmpty { image.replaceSubrange((lba * block)..<(lba * block + file.data.count), with: file.data) }
        }
        let terminator = 17 * block
        image[terminator] = 255
        image.replaceSubrange((terminator + 1)..<(terminator + 6), with: Data("CD001".utf8))
        image[terminator + 6] = 1
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let reader = Reader(image, failingOffsets: failingOffsets)
        let source = try ExtractionSourceSession(reader: reader,
            report: report, totalByteCount: UInt64(image.count), limits: limits)
        let enumerated = source.enumerate(cancellation: InspectionCancellationToken())
        XCTAssertEqual(enumerated.status, .success, enumerated.message ?? "")
        let validated = source.validatedExtractionInventory(cancellation: InspectionCancellationToken())
        XCTAssertEqual(validated.status, .success, validated.message ?? "")
        return (source, try XCTUnwrap(validated.value), reader)
    }

    private func destination(at root: URL, operations: ExtractionDestinationFileOperations = SystemExtractionDestinationFileOperations()) throws -> ExtractionDestinationSession {
        try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "engine-test"),
            coordinator: Coordinator(), operations: operations)
    }

    private func preflight(_ source: ExtractionSourceSession, destination: ExtractionDestinationSession,
                           operationID: UUID = UUID()) -> ExtractionPreflightReport {
        let metadata = DestinationVolumeMetadata(filesystemType: "APFS", availableCapacity: UInt64.max,
            reportedMaximumFileSize: UInt64.max, isReadOnly: false, isInternal: false,
            isRemovable: true, isLocal: true, isVolumeRoot: true,
            providerStatus: .notConfirmedUbiquitous)
        let probe = destination.runDiagnosticProbe(metadata: metadata, cancellation: InspectionCancellationToken())
        return ExtractionPreflight.evaluate(source: source,
            sourceURL: URL(fileURLWithPath: "/engine-test/source.iso"), destination: destination,
            metadata: metadata, probeReport: probe, operationID: operationID)
    }

    private func engine(source: ExtractionSourceSession, inventory: ExtractionReadyInventory,
                        destination: ExtractionDestinationSession, policy: ExtractionVerificationPolicy = .standard,
                        expectedSourceSHA256: String? = nil,
                        clock: ExtractionMonotonicClock = Clock(), progressInterval: TimeInterval = 0) -> StreamingExtractionEngine {
        let wasCurrent = source.isValidationCurrent(inventory.validationID)
        let report = preflight(source, destination: destination)
        if wasCurrent { XCTAssertTrue(report.isWriteReady, "Preflight issues: \(report.issues)") }
        let lifecycle = ExtractionOperationLifecycle()
        let lease = try? lifecycle.begin(operationID: report.operationID)
        let authorization = lease.flatMap { lifecycle.authorize($0, preflight: report) }
        return StreamingExtractionEngine(source: source, inventory: report.inventory ?? inventory,
            preflight: report, destination: destination, authorization: authorization,
            verificationPolicy: policy, expectedSourceSHA256: expectedSourceSHA256,
            clock: clock, minimumProgressInterval: progressInterval)
    }

    private func put16(_ value: UInt16, _ data: inout Data, _ offset: Int) {
        data[offset] = UInt8(truncatingIfNeeded: value); data[offset + 1] = UInt8(truncatingIfNeeded: value >> 8)
    }
    private func put16BE(_ value: UInt16, _ data: inout Data, _ offset: Int) {
        data[offset] = UInt8(truncatingIfNeeded: value >> 8); data[offset + 1] = UInt8(truncatingIfNeeded: value)
    }
    private func put32(_ value: UInt32, _ data: inout Data, _ offset: Int) {
        for index in 0..<4 { data[offset + index] = UInt8((value >> (index * 8)) & 0xff) }
    }
    private func put32BE(_ value: UInt32, _ data: inout Data, _ offset: Int) {
        for index in 0..<4 { data[offset + index] = UInt8((value >> ((3 - index) * 8)) & 0xff) }
    }

    func testSuccessfulNestedMultiFileExtractionWithEmptyDirectoryAndFile() throws {
        let alpha = Data((0..<12_000).map { UInt8($0 & 0xff) })
        let beta = Data("beta".utf8)
        let (source, inventory, _) = try makeSource(files: [
            FileFixture(path: "nested/alpha.bin", data: alpha),
            FileFixture(path: "nested/empty.bin", data: Data()),
            FileFixture(path: "beta.bin", data: beta)
        ], directories: ["empty-dir"], maximumReadBytes: 4096)
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let destination = try destination(at: root)
        let engine = engine(source: source, inventory: inventory, destination: destination)
        var snapshots: [ExtractionProgressSnapshot] = []
        var digests: [ExtractionWrittenFile] = []
        let result = try engine.run(progress: { snapshots.append($0) }, fileCompleted: { digests.append($0) })
        XCTAssertEqual(result.outcome, .succeeded)
        XCTAssertEqual(result.bytesWritten, UInt64(alpha.count + beta.count))
        XCTAssertEqual(result.filesCompleted, 3)
        XCTAssertTrue(try FileManager.default.fileExists(atPath: root.appendingPathComponent("empty-dir").path))
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent("nested/alpha.bin")), alpha)
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent("nested/empty.bin")), Data())
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent("beta.bin")), beta)
        XCTAssertTrue(snapshots.contains { $0.measuredBytesPerSecond != nil })
        XCTAssertTrue(snapshots.contains { $0.estimatedSecondsRemaining != nil })
        XCTAssertTrue(snapshots.contains { $0.elapsedSeconds > 0 })
        let finalSnapshot = try XCTUnwrap(snapshots.last)
        XCTAssertEqual(finalSnapshot.stage, .completed)
        XCTAssertEqual(finalSnapshot.processedBytes, result.bytesWritten)
        XCTAssertEqual(finalSnapshot.processedFiles, result.filesCompleted)
        for pair in zip(snapshots, snapshots.dropFirst()) {
            XCTAssertLessThanOrEqual(pair.0.processedBytes, pair.1.processedBytes)
            XCTAssertLessThanOrEqual(pair.0.processedFiles, pair.1.processedFiles)
            XCTAssertLessThanOrEqual(pair.0.elapsedSeconds, pair.1.elapsedSeconds)
        }
        let alphaDigest = try XCTUnwrap(digests.first { $0.path.value == "nested/alpha.bin" })
        XCTAssertEqual(alphaDigest.incrementalSHA256,
            SHA256.hash(data: alpha).map { String(format: "%02x", $0) }.joined())
        XCTAssertFalse(alphaDigest.isIndependentReadbackVerification)
        guard case .passed(let evidence) = result.verification else { return XCTFail("Expected verification evidence") }
        XCTAssertTrue(evidence.byteCountsValidated)
        XCTAssertTrue(evidence.incrementalSHA256Validated)
        XCTAssertNil(evidence.destinationReadbackValidated)
        XCTAssertNil(evidence.fullSourceSHA256Validated)
        source.invalidate(); destination.invalidate()
    }

    func testDeterministicMidFileProgress() throws {
        let payload = Data(repeating: 0x5a, count: 12_000)
        let (source, inventory, _) = try makeSource(
            files: [FileFixture(path: "alpha.bin", data: payload)],
            maximumReadBytes: 4096)
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let destination = try destination(at: root)
        defer { source.invalidate(); destination.invalidate() }

        let extractionEngine = engine(
            source: source,
            inventory: inventory,
            destination: destination,
            clock: Clock(),
            progressInterval: 0.1)

        var snapshots: [ExtractionProgressSnapshot] = []
        let result = try extractionEngine.run(
            progress: { snapshots.append($0) })

        XCTAssertEqual(result.outcome, .succeeded)
        XCTAssertTrue(snapshots.contains {
            $0.stage == .extracting &&
            $0.processedBytes > 0 &&
            $0.processedBytes < UInt64(payload.count) &&
            $0.processedFiles == 0
        }, "Expected progress before the first file completed")

        let final = try XCTUnwrap(snapshots.last)
        XCTAssertEqual(final.stage, .completed)
        XCTAssertEqual(final.processedBytes, UInt64(payload.count))
        XCTAssertEqual(final.processedFiles, 1)
        XCTAssertEqual(
            try Data(contentsOf: root.appendingPathComponent("alpha.bin")),
            payload)
    }

    func testProgressCallbackCanReenterDestinationAfterStreaming() throws {
        let payload = Data((0..<8000).map { UInt8($0 & 0xff) })
        let (source, inventory, _) = try makeSource(files: [FileFixture(path: "alpha.bin", data: payload)])
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let destination = try destination(at: root)
        let token = InspectionCancellationToken()
        var didReenter = false
        let result = try engine(source: source, inventory: inventory, destination: destination).run(
            cancellation: token, progress: { snapshot in
                guard snapshot.processedBytes > 0, !didReenter else { return }
                do {
                    _ = try destination.credibleAllocationUnitSize(cancellation: token)
                    didReenter = true
                } catch {
                    XCTFail("Reentrant progress callback failed: \(error)")
                }
            })
        XCTAssertEqual(result.outcome, .succeeded)
        XCTAssertTrue(didReenter)
        source.invalidate(); destination.invalidate()
    }

    func testEmptyInventoryCompletesWithZeroTotals() throws {
        let (source, inventory, _) = try makeSource(files: [])
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let destination = try destination(at: root)
        var snapshots: [ExtractionProgressSnapshot] = []
        let result = try engine(source: source, inventory: inventory, destination: destination).run(
            progress: { snapshots.append($0) })
        XCTAssertEqual(result.outcome, .succeeded)
        XCTAssertEqual(result.bytesWritten, 0)
        XCTAssertEqual(result.filesCompleted, 0)
        let finalSnapshot = try XCTUnwrap(snapshots.last)
        XCTAssertEqual(finalSnapshot.totalBytes, 0)
        XCTAssertEqual(finalSnapshot.totalFiles, 0)
        XCTAssertEqual(finalSnapshot.fractionCompleted, 1.0)
        source.invalidate(); destination.invalidate()
    }

    func testCancellationBeforeWritingLeavesDestinationUntouched() throws {
        let (source, inventory, _) = try makeSource(files: [FileFixture(path: "alpha.bin", data: Data("x".utf8))])
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let destination = try destination(at: root)
        let token = InspectionCancellationToken(); token.cancel()
        let result = try engine(source: source, inventory: inventory, destination: destination).run(cancellation: token)
        XCTAssertEqual(result.outcome, .cancelled)
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
        source.invalidate(); destination.invalidate()
    }

    func testCancellationAfterMultipleCompletedFilesCleansWholeOperation() throws {
        let (source, inventory, _) = try makeSource(files: [
            FileFixture(path: "a.bin", data: Data("a".utf8)),
            FileFixture(path: "b.bin", data: Data("b".utf8)),
            FileFixture(path: "c.bin", data: Data("c".utf8))
        ])
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let destination = try destination(at: root)
        let token = InspectionCancellationToken()
        let engine = engine(source: source, inventory: inventory, destination: destination, progressInterval: 0)
        var completedFiles = 0
        var finalStage: ExtractionOperationStage?
        let result = try engine.run(cancellation: token, progress: { snapshot in
            finalStage = snapshot.stage
        }, fileCompleted: { _ in
            completedFiles += 1
            if completedFiles == 2 {
                token.cancel()
            }
        })
        XCTAssertEqual(completedFiles, 2)
        XCTAssertEqual(finalStage, .cancelled)
        XCTAssertEqual(result.outcome, .cancelled)
        XCTAssertEqual(result.filesCompleted, 2)
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
        source.invalidate(); destination.invalidate()
    }

    func testSourceReadFailureAndENOSPCRollbackOperationOwnedEntries() throws {
        let payload = Data((0..<12_000).map { UInt8($0 & 0xff) })
        let failingOffset = UInt64(27 * block)
        let (source, inventory, _) = try makeSource(files: [
            FileFixture(path: "alpha.bin", data: Data("first".utf8)),
            FileFixture(path: "nested/beta.bin", data: payload)
        ], failingOffsets: [failingOffset])
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let destination = try destination(at: root)
        var finalStage: ExtractionOperationStage?
        let result = try engine(source: source, inventory: inventory, destination: destination).run(progress: { snapshot in
            finalStage = snapshot.stage
        })
        XCTAssertEqual(result.outcome, .failed)
        XCTAssertEqual(result.failure?.code, .sourceRead)
        XCTAssertEqual(finalStage, .failed)
        XCTAssertFalse(result.cleanup.isIncomplete)
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
        source.invalidate(); destination.invalidate()

        let (writeSource, writeInventory, _) = try makeSource(files: [FileFixture(path: "alpha.bin", data: payload)])
        let secondRoot = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: secondRoot) }
        let operations = Operations(failAfterPartialWrite: true)
        let writeDestination = try self.destination(at: secondRoot, operations: operations)
        let writeEngine = engine(source: writeSource, inventory: writeInventory,
            destination: writeDestination)
        operations.enableExtractionFaults()
        let writeResult = try writeEngine.run()
        XCTAssertEqual(writeResult.outcome, .failed)
        XCTAssertEqual(writeResult.failure?.code, .destinationWrite)
        XCTAssertFalse(writeResult.cleanup.isIncomplete)
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: secondRoot.path).isEmpty)
        writeSource.invalidate(); writeDestination.invalidate()
    }

    func testIncompleteCleanupLeavesUnrelatedEntryAndReportsIt() throws {
        let (source, inventory, _) = try makeSource(files: [FileFixture(path: "alpha.bin", data: Data("data".utf8))])
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        try Data("unrelated".utf8).write(to: root.appendingPathComponent("keep.txt"))
        let operations = Operations(failEntryStat: true)
        let destination = try destination(at: root, operations: operations)
        let extractionEngine = engine(source: source, inventory: inventory, destination: destination)
        operations.enableExtractionFaults()
        let result = try extractionEngine.run()
        XCTAssertEqual(result.outcome, .incompleteCleanup)
        XCTAssertTrue(result.cleanup.isIncomplete)
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent("keep.txt")), Data("unrelated".utf8))
        source.invalidate(); destination.invalidate()
    }

    func testFabricatedAndStaleAuthorizationFailWhileReadbackPolicySucceeds() throws {
        let (source, inventory, _) = try makeSource(files: [FileFixture(path: "alpha.bin", data: Data("x".utf8))])
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let destination = try destination(at: root)
        let fakeOperationID = UUID()
        let fabricated = ExtractionPreflightReport(isWriteReady: true, inventory: inventory,
            requiredAllocatedBytes: inventory.totalLogicalFileBytes, availableCapacityBytes: UInt64.max,
            issues: [], destinationSessionID: destination.sessionID, operationID: fakeOperationID,
            sourceSessionID: source.sessionID, sourceValidationID: inventory.validationID)
        let mismatch = StreamingExtractionEngine(source: source, inventory: inventory,
            preflight: fabricated, destination: destination)
        XCTAssertEqual(try mismatch.run().outcome, .failed)
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)

        let readbackPolicy = ExtractionVerificationPolicy(destinationReadback: true)
        let readback = engine(source: source, inventory: inventory, destination: destination, policy: readbackPolicy)
        let readbackResult = try readback.run()
        XCTAssertEqual(readbackResult.outcome, .succeeded)
        guard case .passed(let evidence) = readbackResult.verification else { return XCTFail("Expected verification evidence") }
        XCTAssertEqual(evidence.destinationReadbackValidated, true)
        source.invalidate()
        let staleRoot = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: staleRoot) }
        let staleDestination = try self.destination(at: staleRoot)
        let stale = engine(source: source, inventory: inventory, destination: staleDestination)
        let staleResult = try stale.run()
        XCTAssertEqual(staleResult.outcome, .failed)
        XCTAssertEqual(staleResult.failure?.code, .invalidSource)
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: staleRoot.path).isEmpty)
        destination.invalidate(); staleDestination.invalidate()
    }

    func testSourceLengthChangeAfterFinalReadInvalidatesAndRollsBack() throws {
        let payload = Data((0..<9000).map { UInt8($0 & 0xff) })
        let (source, inventory, reader) = try makeSource(files: [FileFixture(path: "alpha.bin", data: payload)])
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let destination = try destination(at: root)
        let engine = engine(source: source, inventory: inventory, destination: destination)
        let result = try engine.run(fileCompleted: { _ in
            reader.changeReportedByteCount(UInt64(payload.count + 1))
        })
        XCTAssertEqual(result.outcome, .failed)
        XCTAssertEqual(result.failure?.code, .sourceChanged)
        XCTAssertFalse(source.isValidationCurrent(inventory.validationID))
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
        source.invalidate(); destination.invalidate()
    }

    func testEngineRejectsOverlappingAndRepeatedExecution() throws {
        let (source, inventory, _) = try makeSource(files: [])
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let destination = try destination(at: root)
        let engine = engine(source: source, inventory: inventory, destination: destination)
        var overlappingError: StreamingExtractionEngineError?
        let result = try engine.run(progress: { snapshot in
            guard snapshot.stage == .completed, overlappingError == nil else { return }
            do { _ = try engine.run() }
            catch let error as StreamingExtractionEngineError { overlappingError = error }
            catch { XCTFail("Unexpected nested execution error: \(error)") }
        })
        XCTAssertEqual(result.outcome, .succeeded)
        XCTAssertEqual(overlappingError, .operationInProgress)
        XCTAssertThrowsError(try engine.run()) { error in
            XCTAssertEqual(error as? StreamingExtractionEngineError, .operationAlreadyUsed)
        }
        source.invalidate(); destination.invalidate()
    }
}
