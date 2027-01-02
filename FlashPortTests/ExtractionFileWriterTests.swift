import CryptoKit
import XCTest
@testable import FlashPort
#if canImport(Darwin)
import Darwin
#endif

final class ExtractionFileWriterTests: XCTestCase {
    private let block = 2048

    private final class Reader: ByteChunkReading {
        let data: Data
        init(_ data: Data) { self.data = data }
        var expectedByteCount: UInt64? { UInt64(data.count) }
        func readNextChunk(maxLength: Int) throws -> Data { Data() }
        func readSlice(at offset: UInt64, length: Int) throws -> Data? {
            guard offset <= UInt64(data.count), UInt64(length) <= UInt64(data.count) - offset else { return nil }
            return data.subdata(in: Int(offset)..<(Int(offset) + length))
        }
        func close() {}
    }

    private final class Security: SecurityScopedAccessing, @unchecked Sendable {
        private let lock = NSLock()
        private var startCount = 0
        private var stopCount = 0
        var starts: Int { lock.lock(); defer { lock.unlock() }; return startCount }
        var stops: Int { lock.lock(); defer { lock.unlock() }; return stopCount }
        func startAccessing(_ url: URL) -> Bool { lock.lock(); startCount += 1; lock.unlock(); return true }
        func stopAccessing(_ url: URL) { lock.lock(); stopCount += 1; lock.unlock() }
    }

    private final class Coordinator: ExtractionDestinationCoordinating, @unchecked Sendable {
        func coordinate(_ url: URL, mode: ExtractionDestinationCoordinationMode, accessor: (URL) -> Void) -> NSError? {
            accessor(url); return nil
        }
        func cancel() {}
    }

    private final class Operations: ExtractionDestinationFileOperations, @unchecked Sendable {
        enum WriteMode: Equatable { case normal, partial, partialThenNoSpace, eintrOnce, zeroOnce, noSpace }
        private let base = SystemExtractionDestinationFileOperations()
        private let lock = NSLock()
        private let writeMode: WriteMode
        private let failSync: Bool
        private let failClose: Bool
        private let transitionInode: Bool
        private let failFileStat: Bool
        private let syncInterruptCount: Int
        private let transitionOnFailedSync: Bool
        private let cancelOnSyncCall: Int?
        private let cancellationDuringSync: InspectionCancellationToken?
        private let cancellationAfterCreate: InspectionCancellationToken?
        private var descriptors = Set<Int32>()
        private var fileDescriptor: Int32?
        private var didInterrupt = false
        private var didReturnZero = false
        private var didPartialWrite = false
        private var didCancel = false
        private var isSynchronized = false
        private var syncCalls = 0
        private var removals: [String] = []

        init(writeMode: WriteMode = .normal, failSync: Bool = false, failClose: Bool = false,
             transitionInode: Bool = false, failFileStat: Bool = false,
             syncInterruptCount: Int = 0, transitionOnFailedSync: Bool = false,
             cancelOnSyncCall: Int? = nil,
             cancellationDuringSync: InspectionCancellationToken? = nil,
             cancellationAfterCreate: InspectionCancellationToken? = nil) {
            self.writeMode = writeMode; self.failSync = failSync; self.failClose = failClose
            self.transitionInode = transitionInode; self.failFileStat = failFileStat
            self.syncInterruptCount = syncInterruptCount; self.cancelOnSyncCall = cancelOnSyncCall
            self.transitionOnFailedSync = transitionOnFailedSync
            self.cancellationDuringSync = cancellationDuringSync
            self.cancellationAfterCreate = cancellationAfterCreate
        }
        var outstandingDescriptors: Int { lock.lock(); defer { lock.unlock() }; return descriptors.count }
        var removalOrder: [String] { lock.lock(); defer { lock.unlock() }; return removals }
        var synchronizeCallCount: Int { lock.lock(); defer { lock.unlock() }; return syncCalls }
        private func track(_ descriptor: Int32) -> Int32 {
            if descriptor >= 0 { lock.lock(); descriptors.insert(descriptor); lock.unlock() }
            return descriptor
        }
        func openRoot(_ path: String) -> Int32 { track(base.openRoot(path)) }
        func close(_ descriptor: Int32) { _ = closeChecked(descriptor) }
        func closeChecked(_ descriptor: Int32) -> Int32 {
            base.close(descriptor)
            lock.lock()
            let shouldFail = failClose && descriptor == fileDescriptor
            descriptors.remove(descriptor)
            lock.unlock()
            if shouldFail {
                #if canImport(Darwin)
                errno = EIO
                #endif
                return -1
            }
            return 0
        }
        func statDescriptor(_ descriptor: Int32, _ value: inout stat) -> Int32 {
            let result = base.statDescriptor(descriptor, &value)
            lock.lock()
            let isTarget = descriptor == fileDescriptor
            let synced = isSynchronized
            lock.unlock()
            if result == 0 && transitionInode && isTarget {
                value.st_ino = ino_t(synced ? 91 : UInt64.max - 52)
            }
            return result
        }
        func statVolume(_ descriptor: Int32, _ value: inout statvfs) -> Int32 { base.statVolume(descriptor, &value) }
        func openDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32 { track(base.openDirectory(name, relativeTo: descriptor)) }
        func openFileReadOnly(_ name: String, relativeTo descriptor: Int32) -> Int32 { track(base.openFileReadOnly(name, relativeTo: descriptor)) }
        func statEntry(_ name: String, relativeTo descriptor: Int32, _ value: inout stat) -> Int32 {
            if failFileStat && name == "payload.bin" {
                #if canImport(Darwin)
                errno = EIO
                #endif
                return -1
            }
            let result = base.statEntry(name, relativeTo: descriptor, &value)
            lock.lock(); let synced = isSynchronized; lock.unlock()
            if result == 0 && transitionInode && name == "payload.bin" {
                value.st_ino = ino_t(synced ? 91 : UInt64.max - 52)
            }
            return result
        }
        func createDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32 { base.createDirectory(name, relativeTo: descriptor) }
        func createExclusiveFile(_ name: String, relativeTo descriptor: Int32) -> Int32 {
            let result = track(base.createExclusiveFile(name, relativeTo: descriptor))
            if result >= 0 && name == "payload.bin" {
                lock.lock()
                fileDescriptor = result
                let shouldCancel = !didCancel && cancellationAfterCreate != nil
                if shouldCancel { didCancel = true }
                lock.unlock()
                if shouldCancel, let cancellationAfterCreate {
                    cancellationAfterCreate.cancel()
                }
            }
            return result
        }
        func write(_ descriptor: Int32, bytes: UnsafeRawPointer, count: Int) -> Int {
            switch writeMode {
            case .normal: return base.write(descriptor, bytes: bytes, count: count)
            case .partial: return base.write(descriptor, bytes: bytes, count: min(count, 3))
            case .partialThenNoSpace:
                lock.lock(); let shouldWrite = !didPartialWrite; didPartialWrite = true; lock.unlock()
                if shouldWrite { return base.write(descriptor, bytes: bytes, count: min(count, 3)) }
                #if canImport(Darwin)
                errno = ENOSPC
                #endif
                return -1
            case .eintrOnce:
                lock.lock(); let shouldInterrupt = !didInterrupt; didInterrupt = true; lock.unlock()
                if shouldInterrupt {
                    #if canImport(Darwin)
                    errno = EINTR
                    #endif
                    return -1
                }
                return base.write(descriptor, bytes: bytes, count: count)
            case .zeroOnce:
                lock.lock(); let shouldReturnZero = !didReturnZero; didReturnZero = true; lock.unlock()
                if shouldReturnZero { return 0 }
                return base.write(descriptor, bytes: bytes, count: count)
            case .noSpace:
                #if canImport(Darwin)
                errno = ENOSPC
                #endif
                return -1
            }
        }
        func synchronize(_ descriptor: Int32) -> Int32 {
            lock.lock()
            syncCalls += 1
            let call = syncCalls
            let shouldInterrupt = call <= syncInterruptCount
            let shouldCancel = call == cancelOnSyncCall
            lock.unlock()
            if shouldCancel { cancellationDuringSync?.cancel() }
            if shouldInterrupt {
                #if canImport(Darwin)
                errno = EINTR
                #endif
                return -1
            }
            if failSync {
                if transitionOnFailedSync { lock.lock(); isSynchronized = true; lock.unlock() }
                #if canImport(Darwin)
                errno = EIO
                #endif
                return -1
            }
            let result = base.synchronize(descriptor)
            if result == 0 { lock.lock(); isSynchronized = true; lock.unlock() }
            return result
        }
        func read(_ descriptor: Int32, bytes: UnsafeMutableRawPointer, count: Int) -> Int { base.read(descriptor, bytes: bytes, count: count) }
        func removeFile(_ name: String, relativeTo descriptor: Int32) -> Int32 {
            let result = base.removeFile(name, relativeTo: descriptor)
            if result == 0 { lock.lock(); removals.append("file:\(name)"); lock.unlock() }
            return result
        }
        func removeDirectory(_ name: String, relativeTo descriptor: Int32) -> Int32 {
            let result = base.removeDirectory(name, relativeTo: descriptor)
            if result == 0 { lock.lock(); removals.append("directory:\(name)"); lock.unlock() }
            return result
        }
    }

    private func temporaryDirectory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("FlashPort-Writer-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
        return url
    }

    private func source(_ bytes: Data, maximumReadBytes: Int = 2048,
                        relativePath: String = "payload.bin") throws -> (ExtractionFileCursor, ExtractionResourceLimits, ExtractionReadyInventory) {
        var filesystemLimits = ISOFilesystemLimits.default
        filesystemLimits.maximumReadBytes = maximumReadBytes
        let limits = try ExtractionResourceLimits(filesystemLimits: filesystemLimits)
        var image = Data(count: 100 * block)
        let pvd = 16 * block
        image[pvd] = 1; image.replaceSubrange((pvd + 1)..<(pvd + 6), with: Data("CD001".utf8)); image[pvd + 6] = 1
        image.replaceSubrange((pvd + 40)..<(pvd + 48), with: Data("SOURCE  ".utf8))
        put32(100, &image, pvd + 80); put32BE(100, &image, pvd + 84)
        put16(1, &image, pvd + 120); put16BE(1, &image, pvd + 122)
        put16(1, &image, pvd + 124); put16BE(1, &image, pvd + 126)
        put16(2048, &image, pvd + 128); put16BE(2048, &image, pvd + 130)
        put32(1, &image, pvd + 132); put32BE(1, &image, pvd + 136)
        image[pvd + 156] = 34; put32(20, &image, pvd + 158); put32BE(20, &image, pvd + 162)
        put32(2048, &image, pvd + 166); put32BE(2048, &image, pvd + 170)
        image[pvd + 181] = 2; put16(1, &image, pvd + 184); put16BE(1, &image, pvd + 186)
        image[pvd + 188] = 1; image[pvd + 189] = 0; image[pvd + 881] = 1
        let sourcePath = try ExtractionRelativePath(relativePath)
        let directories = Array(sourcePath.components.dropLast())
        let fileIdentifier = Array((sourcePath.components.last ?? "payload.bin").utf8) + [0x3b, 0x31]
        var rootRecords = record([0], lba: 20, size: 2048, flags: 2)
            + record([1], lba: 20, size: 2048, flags: 2)
        if directories.isEmpty {
            rootRecords += record(fileIdentifier, lba: 24, size: UInt32(bytes.count))
        } else {
            rootRecords += record(Array(directories[0].utf8), lba: 28, size: 2048, flags: 2)
            for index in directories.indices {
                let directoryLBA = UInt32(28 + index)
                let parentLBA = index == 0 ? UInt32(20) : UInt32(27 + index)
                var records = record([0], lba: directoryLBA, size: 2048, flags: 2)
                    + record([1], lba: parentLBA, size: 2048, flags: 2)
                if index + 1 < directories.count {
                    records += record(Array(directories[index + 1].utf8), lba: directoryLBA + 1, size: 2048, flags: 2)
                } else {
                    records += record(fileIdentifier, lba: 24, size: UInt32(bytes.count))
                }
                let offset = Int(directoryLBA) * block
                image.replaceSubrange(offset..<(offset + records.count), with: records)
            }
        }
        image.replaceSubrange((20 * block)..<(20 * block + rootRecords.count), with: rootRecords)
        image.replaceSubrange((24 * block)..<(24 * block + bytes.count), with: bytes)
        let term = 17 * block
        image[term] = 255; image.replaceSubrange((term + 1)..<(term + 6), with: Data("CD001".utf8)); image[term + 6] = 1
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let session = try ExtractionSourceSession(reader: Reader(image), report: report, totalByteCount: UInt64(image.count), limits: limits)
        let inventoryResult = session.enumerate(cancellation: InspectionCancellationToken())
        XCTAssertEqual(inventoryResult.status, .success, inventoryResult.message ?? "")
        let inventory = try XCTUnwrap(inventoryResult.value)
        let item = try XCTUnwrap(inventory.entries.first { $0.entry.kind == .regularFile })
        XCTAssertEqual(item.entry.path.value, relativePath)
        let validatedResult = session.validatedExtractionInventory(cancellation: InspectionCancellationToken())
        XCTAssertEqual(validatedResult.status, .success, validatedResult.message ?? "")
        let readyInventory = try XCTUnwrap(validatedResult.value)
        return (try session.makeFileCursor(for: item.identifier, cancellation: InspectionCancellationToken()), limits, readyInventory)
    }

    /// Supplies an affirmative gate only inside writer tests. Production reports are issued by
    /// ExtractionPreflight and remain blocked until source identity integration is available.
    private func testPreflight(_ inventory: ExtractionReadyInventory,
                               destination: ExtractionDestinationSession) -> ExtractionPreflightReport {
        ExtractionPreflightReport(isWriteReady: true, inventory: inventory,
            requiredAllocatedBytes: inventory.totalLogicalFileBytes, availableCapacityBytes: UInt64.max,
            issues: [], destinationSessionID: destination.sessionID)
    }

    private func record(_ id: [UInt8], lba: UInt32, size: UInt32, flags: UInt8 = 0) -> Data {
        let length = 33 + id.count + (id.count % 2 == 0 ? 1 : 0)
        var data = Data(count: length); data[0] = UInt8(length)
        put32(lba, &data, 2); put32BE(lba, &data, 6)
        put32(size, &data, 10); put32BE(size, &data, 14)
        data[25] = flags; put16(1, &data, 28); put16BE(1, &data, 30); data[32] = UInt8(id.count)
        data.replaceSubrange(33..<(33 + id.count), with: Data(id)); return data
    }
    private func put16(_ value: UInt16, _ data: inout Data, _ offset: Int) { data[offset] = UInt8(truncatingIfNeeded: value); data[offset + 1] = UInt8(truncatingIfNeeded: value >> 8) }
    private func put16BE(_ value: UInt16, _ data: inout Data, _ offset: Int) { data[offset] = UInt8(truncatingIfNeeded: value >> 8); data[offset + 1] = UInt8(truncatingIfNeeded: value) }
    private func put32(_ value: UInt32, _ data: inout Data, _ offset: Int) { for index in 0..<4 { data[offset + index] = UInt8((value >> (8 * index)) & 0xff) } }
    private func put32BE(_ value: UInt32, _ data: inout Data, _ offset: Int) { for index in 0..<4 { data[offset + index] = UInt8((value >> (8 * (3 - index))) & 0xff) } }

    func testWritesMultipleBoundedChunksWithIncrementalSHA256AndOwnedCleanup() throws {
        let content = Data((0..<5000).map { UInt8($0 % 256) })
        let (cursor, limits, inventory) = try source(content, maximumReadBytes: 2048, relativePath: "nested/deep/payload.bin")
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let operations = Operations(writeMode: .partial)
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            coordinator: Coordinator(), operations: operations)
        let writer = ExtractionFileWriter(destination: session, limits: limits)
        let path = try ExtractionRelativePath("nested/deep/payload.bin")
        let result = try writer.writeFile(at: path, from: cursor, preflight: testPreflight(inventory, destination: session),
            cancellation: InspectionCancellationToken())
        XCTAssertEqual(result.byteCount, UInt64(content.count))
        XCTAssertEqual(result.incrementalSHA256, SHA256.hash(data: content).map { String(format: "%02x", $0) }.joined())
        XCTAssertFalse(result.isIndependentReadbackVerification)
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent(path.value)), content)
        XCTAssertEqual(writer.cleanup(), .completed(removedPartialFileCount: 1))
        XCTAssertEqual(operations.removalOrder, ["file:payload.bin", "directory:deep", "directory:nested"])
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
        XCTAssertEqual(operations.outstandingDescriptors, 0)
        session.invalidate()
    }

    func testEmptyFileAndFATFamilyProvisionalInodeTransition() throws {
        let (cursor, limits, inventory) = try source(Data())
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let operations = Operations(transitionInode: true)
        let security = Security()
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            securityAccess: security, coordinator: Coordinator(), operations: operations)
        let writer = ExtractionFileWriter(destination: session, limits: limits)
        let path = try ExtractionRelativePath("payload.bin")
        let result = try writer.writeFile(at: path, from: cursor, preflight: testPreflight(inventory, destination: session),
            cancellation: InspectionCancellationToken())
        XCTAssertEqual(result.byteCount, 0)
        XCTAssertEqual(result.incrementalSHA256, SHA256.hash(data: Data()).map { String(format: "%02x", $0) }.joined())
        let record = try XCTUnwrap(writer.journal.record(at: path))
        guard case .synchronized(let identity) = record.state else { return XCTFail("Expected synchronized ownership evidence.") }
        XCTAssertEqual(identity.inode, 91, "The post-fsync identity may legitimately differ from the provisional FAT-family inode.")
        XCTAssertEqual(writer.cleanup(), .completed(removedPartialFileCount: 1))
        XCTAssertEqual(operations.outstandingDescriptors, 0)
        session.invalidate()
        XCTAssertEqual(security.starts, 1); XCTAssertEqual(security.stops, 1)
    }

    func testEINTRIsRetriedAndZeroProgressAndENOSPCAreFailuresWithCleanup() throws {
        for mode in [Operations.WriteMode.eintrOnce, .zeroOnce, .noSpace] {
            let content = Data("writer data".utf8)
            let (cursor, limits, inventory) = try source(content)
            let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
            let operations = Operations(writeMode: mode)
            let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
                coordinator: Coordinator(), operations: operations)
            let writer = ExtractionFileWriter(destination: session, limits: limits)
            let path = try ExtractionRelativePath("payload.bin")
            do {
                let written = try writer.writeFile(at: path, from: cursor, preflight: testPreflight(inventory, destination: session),
                    cancellation: InspectionCancellationToken())
                XCTAssertEqual(mode, .eintrOnce)
                XCTAssertEqual(written.byteCount, UInt64(content.count))
            } catch let error as ExtractionFileWriterError {
                XCTAssertNotEqual(mode, .eintrOnce)
                if mode == .noSpace { XCTAssertTrue(String(describing: error).contains("28") || String(describing: error).contains("ENOSPC")) }
                XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
            }
            XCTAssertEqual(operations.outstandingDescriptors, 0)
            session.invalidate()
        }
    }

    func testPartiallyWrittenFileCanBeProvenThroughLiveDescriptorForCleanup() throws {
        let (cursor, limits, inventory) = try source(Data("partial ownership".utf8))
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let operations = Operations(writeMode: .partialThenNoSpace, transitionInode: true)
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            coordinator: Coordinator(), operations: operations)
        let writer = ExtractionFileWriter(destination: session, limits: limits)
        XCTAssertThrowsError(try writer.writeFile(at: ExtractionRelativePath("payload.bin"), from: cursor,
            preflight: testPreflight(inventory, destination: session),
            cancellation: InspectionCancellationToken())) { error in
            guard case let ExtractionFileWriterError.failed(_, _, _, cleanup) = error else { return XCTFail("Expected ENOSPC") }
            XCTAssertFalse(cleanup.isIncomplete, "Matching fstat and no-follow fstatat evidence should permit cleanup.")
        }
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
        XCTAssertEqual(operations.synchronizeCallCount, 1,
                       "Failure cleanup must fsync before refreshing a FAT-family identity transition.")
        XCTAssertTrue(writer.journal.diagnosticSnapshot().contains { $0.contains("identity transition") })
        XCTAssertTrue(writer.journal.diagnosticSnapshot().contains { $0.contains("partial bytes=3") })
        XCTAssertEqual(operations.outstandingDescriptors, 0)
        session.invalidate()
    }

    func testCancellationMidFileSynchronizesAndRefreshesFATIdentityBeforeCleanup() throws {
        let token = InspectionCancellationToken()
        let content = Data("cancel after a partial write".utf8)
        let (cursor, limits, inventory) = try source(content)
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let unrelated = root.appendingPathComponent("keep.txt")
        try Data("unrelated".utf8).write(to: unrelated)
        let operations = Operations(writeMode: .partial, transitionInode: true)
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            coordinator: Coordinator(), operations: operations)
        let writer = ExtractionFileWriter(destination: session, limits: limits)

        XCTAssertThrowsError(try writer.writeFile(at: ExtractionRelativePath("payload.bin"), from: cursor,
            preflight: testPreflight(inventory, destination: session), cancellation: token,
            onBytesWritten: { _ in token.cancel() })) { error in
            guard case let ExtractionFileWriterError.cancelled(cleanup) = error else {
                return XCTFail("Expected cancellation after the first partial write.")
            }
            XCTAssertEqual(cleanup, .completed(removedPartialFileCount: 1))
        }
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).contains("keep.txt"))
        XCTAssertEqual(try Data(contentsOf: unrelated), Data("unrelated".utf8))
        XCTAssertTrue(writer.journal.diagnosticSnapshot().contains { $0.contains("fsync succeeded") })
        XCTAssertTrue(writer.journal.diagnosticSnapshot().contains { $0.contains("identity transition") })
        XCTAssertEqual(operations.synchronizeCallCount, 1)
        XCTAssertEqual(operations.outstandingDescriptors, 0)
        session.invalidate()
    }

    func testFailurePathSynchronizationFailureLeavesTransitionedEntryUntouched() throws {
        let content = Data("sync failure leaves uncertain ownership".utf8)
        let (cursor, limits, inventory) = try source(content)
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let unrelated = root.appendingPathComponent("keep.txt")
        try Data("unrelated".utf8).write(to: unrelated)
        let operations = Operations(failSync: true, transitionInode: true, transitionOnFailedSync: true)
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            coordinator: Coordinator(), operations: operations)
        let writer = ExtractionFileWriter(destination: session, limits: limits)

        XCTAssertThrowsError(try writer.writeFile(at: ExtractionRelativePath("payload.bin"), from: cursor,
            preflight: testPreflight(inventory, destination: session),
            cancellation: InspectionCancellationToken())) { error in
            guard case let ExtractionFileWriterError.cleanupIncomplete(_, code, _, message, cleanup) = error else {
                return XCTFail("A failed sync with a possible FAT inode transition must retain incomplete cleanup.")
            }
            XCTAssertEqual(code, .destinationWrite)
            XCTAssertTrue(message.contains("fsync"), message)
            XCTAssertTrue(cleanup.isIncomplete)
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: root.appendingPathComponent("payload.bin").path))
        XCTAssertEqual(try Data(contentsOf: unrelated), Data("unrelated".utf8))
        XCTAssertTrue(writer.journal.diagnosticSnapshot().contains { $0.contains("fsync failed") })
        XCTAssertEqual(operations.synchronizeCallCount, 2,
                       "The original sync and one independent failure-path sync are both attempted.")
        XCTAssertEqual(operations.outstandingDescriptors, 0)
        session.invalidate()
    }

    func testFailurePathRefreshDoesNotAdoptReplacedDirectoryEntry() throws {
        let token = InspectionCancellationToken()
        let content = Data("replace while descriptor remains open".utf8)
        let (cursor, limits, inventory) = try source(content)
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let unrelated = root.appendingPathComponent("keep.txt")
        try Data("unrelated".utf8).write(to: unrelated)
        let replacement = Data("replacement not owned by extraction".utf8)
        let operations = Operations(writeMode: .partial)
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            coordinator: Coordinator(), operations: operations)
        let writer = ExtractionFileWriter(destination: session, limits: limits)
        var replacementError: Error?

        XCTAssertThrowsError(try writer.writeFile(at: ExtractionRelativePath("payload.bin"), from: cursor,
            preflight: testPreflight(inventory, destination: session), cancellation: token,
            onBytesWritten: { _ in
                guard !token.isCancelled else { return }
                do {
                    let path = root.appendingPathComponent("payload.bin")
                    try FileManager.default.removeItem(at: path)
                    try replacement.write(to: path)
                } catch {
                    replacementError = error
                }
                token.cancel()
            })) { error in
            guard case let ExtractionFileWriterError.cleanupIncomplete(cancelled, _, _, _, cleanup) = error else {
                return XCTFail("Replacement must remain unowned and produce incomplete cleanup.")
            }
            XCTAssertTrue(cancelled)
            XCTAssertTrue(cleanup.isIncomplete)
        }
        XCTAssertNil(replacementError)
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent("payload.bin")), replacement)
        XCTAssertEqual(try Data(contentsOf: unrelated), Data("unrelated".utf8))
        XCTAssertTrue(writer.journal.diagnosticSnapshot().contains { $0.contains("identity validation failed") })
        XCTAssertEqual(operations.outstandingDescriptors, 0)
        session.invalidate()
    }

    func testCloseFailureIsReportedAndOwnedFileIsCleaned() throws {
        let content = Data("close failure path".utf8)
        let (cursor, limits, inventory) = try source(content)
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let operations = Operations(failClose: true)
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            coordinator: Coordinator(), operations: operations)
        let writer = ExtractionFileWriter(destination: session, limits: limits)
        XCTAssertThrowsError(try writer.writeFile(at: ExtractionRelativePath("payload.bin"), from: cursor,
            preflight: testPreflight(inventory, destination: session),
            cancellation: InspectionCancellationToken())) { error in
            guard case let ExtractionFileWriterError.failed(_, _, message, cleanup) = error else {
                return XCTFail("Expected a close failure.")
            }
            XCTAssertTrue(message.contains("close"), message)
            XCTAssertFalse(cleanup.isIncomplete)
        }
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
        XCTAssertEqual(operations.outstandingDescriptors, 0)
        session.invalidate()
    }

    func testCreationOwnershipUncertaintyLeavesPartialFileUntouched() throws {
        let (cursor, limits, inventory) = try source(Data("owned".utf8))
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let operations = Operations(failFileStat: true)
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            coordinator: Coordinator(), operations: operations)
        let writer = ExtractionFileWriter(destination: session, limits: limits)
        XCTAssertThrowsError(try writer.writeFile(at: ExtractionRelativePath("payload.bin"), from: cursor,
            preflight: testPreflight(inventory, destination: session),
            cancellation: InspectionCancellationToken())) { error in
            guard case let ExtractionFileWriterError.cleanupIncomplete(_, _, _, _, cleanup) = error else {
                return XCTFail("Uncertain ownership must be reported as incomplete cleanup.")
            }
            XCTAssertTrue(cleanup.isIncomplete)
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: root.appendingPathComponent("payload.bin").path))
        XCTAssertEqual(operations.outstandingDescriptors, 0)
        session.invalidate()
    }

    func testCancellationWithIncompleteCleanupPreservesBothOutcomes() throws {
        let token = InspectionCancellationToken()
        let (cursor, limits, inventory) = try source(Data("owned".utf8))
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let operations = Operations(failFileStat: true, cancellationAfterCreate: token)
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            coordinator: Coordinator(), operations: operations)
        let writer = ExtractionFileWriter(destination: session, limits: limits)
        XCTAssertThrowsError(try writer.writeFile(at: ExtractionRelativePath("payload.bin"), from: cursor,
            preflight: testPreflight(inventory, destination: session), cancellation: token)) { error in
            guard case let ExtractionFileWriterError.cleanupIncomplete(cancellationRequested, code, _, _, cleanup) = error else {
                return XCTFail("Cancellation with uncertain ownership must report incomplete cleanup.")
            }
            XCTAssertTrue(cancellationRequested)
            XCTAssertNil(code)
            XCTAssertTrue(cleanup.isIncomplete)
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: root.appendingPathComponent("payload.bin").path))
        XCTAssertEqual(operations.outstandingDescriptors, 0)
        session.invalidate()
    }

    func testCancellationStopsSuccessFsyncRetriesButFailurePathStillFlushes() throws {
        let token = InspectionCancellationToken()
        let (cursor, limits, inventory) = try source(Data("sync".utf8))
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let operations = Operations(syncInterruptCount: 4, cancelOnSyncCall: 1, cancellationDuringSync: token)
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            coordinator: Coordinator(), operations: operations)
        let writer = ExtractionFileWriter(destination: session, limits: limits)
        XCTAssertThrowsError(try writer.writeFile(at: ExtractionRelativePath("payload.bin"), from: cursor,
            preflight: testPreflight(inventory, destination: session), cancellation: token)) { error in
            guard case let ExtractionFileWriterError.cancelled(cleanup) = error else {
                return XCTFail("Expected cancellation during fsync retry.")
            }
            XCTAssertFalse(cleanup.isIncomplete)
        }
        XCTAssertEqual(operations.synchronizeCallCount, 5,
                       "The cancelled success path stops after its first EINTR; uncancelled failure cleanup retries until fsync succeeds.")
        XCTAssertTrue(writer.journal.diagnosticSnapshot().contains { $0.contains("fsync succeeded after 3 EINTR retry") })
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
        XCTAssertEqual(operations.outstandingDescriptors, 0)
        session.invalidate()
    }

    func testWriterRejectsCursorOutsidePreflightInventory() throws {
        let (cursor, limits, inventory) = try source(Data("source".utf8))
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            coordinator: Coordinator())
        let writer = ExtractionFileWriter(destination: session, limits: limits)
        let inventoryWithoutCursor = ExtractionReadyInventory(sessionID: inventory.sessionID,
            validationID: inventory.validationID, entries: [], totalLogicalFileBytes: 0,
            filesystemKind: inventory.filesystemKind)
        let report = testPreflight(inventoryWithoutCursor, destination: session)
        XCTAssertThrowsError(try writer.writeFile(at: ExtractionRelativePath("payload.bin"), from: cursor,
            preflight: report, cancellation: InspectionCancellationToken())) { error in
            guard case let ExtractionFileWriterError.failed(code, _, _, _) = error else {
                return XCTFail("Expected cursor authorization failure.")
            }
            XCTAssertEqual(code, .invalidSource)
        }
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
        session.invalidate()
    }

    func testOwnershipDiagnosticsRemainBounded() {
        let journal = ExtractionOwnershipJournal()
        let oversized = String(repeating: "é", count: 1_000)
        for index in 0..<100 {
            journal.recordDiagnostic("entry \(index): \(oversized)")
        }
        let diagnostics = journal.diagnosticSnapshot()
        XCTAssertEqual(diagnostics.count, 64)
        XCTAssertTrue(diagnostics.allSatisfy { $0.utf8.count <= 512 })
        XCTAssertTrue(diagnostics.last?.contains("omitted at the bounded limit") == true)
    }

    func testCleanupLeavesReplacedSymlinkUntouched() throws {
        let (cursor, limits, inventory) = try source(Data("owned".utf8))
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            coordinator: Coordinator())
        let writer = ExtractionFileWriter(destination: session, limits: limits)
        let path = try ExtractionRelativePath("payload.bin")
        _ = try writer.writeFile(at: path, from: cursor, preflight: testPreflight(inventory, destination: session),
            cancellation: InspectionCancellationToken())
        try FileManager.default.removeItem(at: root.appendingPathComponent(path.value))
        try FileManager.default.createSymbolicLink(atPath: root.appendingPathComponent(path.value).path, withDestinationPath: "unrelated")
        XCTAssertTrue(writer.cleanup().isIncomplete)
        let values = try root.appendingPathComponent(path.value).resourceValues(forKeys: [.isSymbolicLinkKey])
        XCTAssertEqual(values.isSymbolicLink, true)
        session.invalidate()
    }

    func testCleanupDoesNotRecursivelyRemoveUnrelatedDirectoryContents() throws {
        let (cursor, limits, inventory) = try source(Data("owned".utf8), relativePath: "nested/payload.bin")
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            coordinator: Coordinator())
        let writer = ExtractionFileWriter(destination: session, limits: limits)
        let path = try ExtractionRelativePath("nested/payload.bin")
        _ = try writer.writeFile(at: path, from: cursor, preflight: testPreflight(inventory, destination: session),
            cancellation: InspectionCancellationToken())
        let unrelated = root.appendingPathComponent("nested/keep.txt")
        try Data("leave me".utf8).write(to: unrelated)
        let cleanup = writer.cleanup()
        XCTAssertTrue(cleanup.isIncomplete)
        XCTAssertEqual(try Data(contentsOf: unrelated), Data("leave me".utf8))
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent(path.value).path))
        session.invalidate()
    }

    func testDeclaredByteCountMustMatchCursorEOF() throws {
        for payload in [Data("abc".utf8), Data("a".utf8)] {
            let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
            let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
                coordinator: Coordinator())
            let journal = ExtractionOwnershipJournal(destinationSessionID: session.sessionID)
            let path = try ExtractionRelativePath("payload.bin")
            XCTAssertThrowsError(try session.writeSequentialFile(at: path, expectedByteCount: 2, journal: journal,
                maximumChunkBytes: 4, maximumPathDepth: 12, maximumPathLength: 1024,
                cancellation: InspectionCancellationToken()) {
                    ExtractionCursorChunk(logicalOffset: 0, data: payload, isEOF: true)
                })
            XCTAssertFalse(session.cleanupOwnedEntries(using: journal).isIncomplete)
            XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent(path.value).path))
            session.invalidate()
        }
    }

    func testCancellationAfterExclusiveCreationCleansOwnedPartialFile() throws {
        let token = InspectionCancellationToken()
        let (cursor, limits, inventory) = try source(Data("cancel me".utf8))
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let operations = Operations(cancellationAfterCreate: token)
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            coordinator: Coordinator(), operations: operations)
        let writer = ExtractionFileWriter(destination: session, limits: limits)
        XCTAssertThrowsError(try writer.writeFile(at: ExtractionRelativePath("payload.bin"), from: cursor,
            preflight: testPreflight(inventory, destination: session), cancellation: token)) { error in
            guard case let ExtractionFileWriterError.cancelled(cleanup) = error else { return XCTFail("Expected cancellation") }
            XCTAssertFalse(cleanup.isIncomplete)
        }
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
        XCTAssertEqual(operations.outstandingDescriptors, 0)
        session.invalidate()
    }

    func testExclusiveCreationConflictNeverAdoptsOrChangesExistingFile() throws {
        let (cursor, limits, inventory) = try source(Data("source".utf8))
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let existing = root.appendingPathComponent("payload.bin")
        try Data("keep".utf8).write(to: existing)
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            coordinator: Coordinator())
        let writer = ExtractionFileWriter(destination: session, limits: limits)
        XCTAssertThrowsError(try writer.writeFile(at: ExtractionRelativePath("payload.bin"), from: cursor,
            preflight: testPreflight(inventory, destination: session),
            cancellation: InspectionCancellationToken()))
        XCTAssertEqual(try Data(contentsOf: existing), Data("keep".utf8))
        XCTAssertEqual(writer.journal.snapshot().last?.state, .notCreated)
        XCTAssertEqual(writer.cleanup(), .completed(removedPartialFileCount: 0))
        session.invalidate()
    }

    func testWriterRequiresSuccessfulPreflightBoundToItsDestinationSession() throws {
        let (cursor, limits, inventory) = try source(Data("source".utf8))
        let root = try temporaryDirectory(); defer { try? FileManager.default.removeItem(at: root) }
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            coordinator: Coordinator())
        let writer = ExtractionFileWriter(destination: session, limits: limits)
        let blocked = ExtractionPreflightReport(isWriteReady: false, inventory: nil,
            requiredAllocatedBytes: nil, availableCapacityBytes: nil, issues: [], destinationSessionID: session.sessionID)
        let foreign = ExtractionPreflightReport(isWriteReady: true, inventory: inventory,
            requiredAllocatedBytes: inventory.totalLogicalFileBytes, availableCapacityBytes: UInt64.max,
            issues: [], destinationSessionID: UUID())
        for report in [blocked, foreign] {
            XCTAssertThrowsError(try writer.writeFile(at: ExtractionRelativePath("payload.bin"), from: cursor,
                preflight: report, cancellation: InspectionCancellationToken())) { error in
                guard case let ExtractionFileWriterError.failed(code, _, _, cleanup) = error else {
                    return XCTFail("Expected preflight refusal")
                }
                XCTAssertEqual(code, .invalidSource)
                XCTAssertEqual(cleanup, .completed(removedPartialFileCount: 0))
            }
        }
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
        session.invalidate()
    }

    func testJournalResourceLimitIsExplicitAndRetainsPriorRecords() throws {
        var filesystemLimits = ISOFilesystemLimits.default
        filesystemLimits.maximumEntryCount = 1
        let limits = try ExtractionResourceLimits(filesystemLimits: filesystemLimits)
        let journal = ExtractionOwnershipJournal(limits: limits, destinationSessionID: UUID())
        let first = try ExtractionRelativePath("first")
        _ = try journal.reserve(path: first, kind: .directory)
        XCTAssertThrowsError(try journal.reserve(path: ExtractionRelativePath("second"), kind: .regularFile))
        XCTAssertEqual(journal.snapshot().count, 1)
        XCTAssertEqual(journal.snapshot().first?.path, first)
    }

    func testChangedDestinationIdentityMakesRecoveryFailClosed() throws {
        let parent = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: parent) }
        let root = parent.appendingPathComponent("selected", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        let (cursor, limits, inventory) = try source(Data("source".utf8))
        let session = try ExtractionDestinationSession(destination: SelectedDestination(url: root, displayName: "test"),
            coordinator: Coordinator())
        let writer = ExtractionFileWriter(destination: session, limits: limits)
        _ = try writer.writeFile(at: ExtractionRelativePath("payload.bin"), from: cursor,
            preflight: testPreflight(inventory, destination: session), cancellation: InspectionCancellationToken())
        let original = parent.appendingPathComponent("original", isDirectory: true)
        try FileManager.default.moveItem(at: root, to: original)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        XCTAssertTrue(writer.cleanup().isIncomplete)
        XCTAssertTrue(FileManager.default.fileExists(atPath: original.appendingPathComponent("payload.bin").path))
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty)
        session.invalidate()
    }
}
