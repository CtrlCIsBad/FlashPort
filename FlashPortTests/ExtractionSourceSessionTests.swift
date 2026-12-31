import XCTest
@testable import FlashPort

final class ExtractionSourceSessionTests: XCTestCase {
    private let block = 2048

    private final class SliceReader: ByteChunkReading {
        let data: Data
        var expectedOverride: UInt64?
        var identityOverride: ExtractionSourceIdentity?
        var requests: [(UInt64, Int)] = []
        var shortReadOffsets = Set<UInt64>()
        var failingOffsets = Set<UInt64>()
        var closeCount = 0

        init(_ data: Data, expectedByteCount: UInt64? = nil) {
            self.data = data
            expectedOverride = expectedByteCount
        }
        var expectedByteCount: UInt64? { expectedOverride ?? UInt64(data.count) }
        var currentSourceIdentity: ExtractionSourceIdentity? { identityOverride }
        func readNextChunk(maxLength: Int) throws -> Data { Data() }
        func readSlice(at offset: UInt64, length: Int) throws -> Data? {
            requests.append((offset, length))
            if failingOffsets.contains(offset) { throw TestReadError.injected }
            guard offset <= UInt64(data.count), UInt64(length) <= UInt64(data.count) - offset else { return nil }
            let actualLength = shortReadOffsets.contains(offset) && length > 0 ? length - 1 : length
            return data.subdata(in: Int(offset)..<(Int(offset) + actualLength))
        }
        func close() { closeCount += 1 }
    }

    private enum TestReadError: Error { case injected }

    func testStreamsSingleMultiExtentAndEmptyFilesSequentially() throws {
        let image = makeImage()
        let reader = SliceReader(image)
        let session = try makeSession(image, reader: reader)
        let inventoryResult = session.enumerate(cancellation: InspectionCancellationToken())
        XCTAssertEqual(inventoryResult.status, .success, inventoryResult.message ?? "")
        let inventory = try XCTUnwrap(inventoryResult.value)
        let single = try XCTUnwrap(inventory.entries.first { $0.entry.path.value == "single.bin" })
        let multi = try XCTUnwrap(inventory.entries.first { $0.entry.path.value == "multi.bin" })
        let empty = try XCTUnwrap(inventory.entries.first { $0.entry.path.value == "empty.bin" })

        let beforeCursorValidation = reader.requests.count
        let singleCursor = try session.makeFileCursor(for: single.identifier, cancellation: InspectionCancellationToken())
        XCTAssertEqual(reader.requests.count, beforeCursorValidation, "Extent preflight must not read file payload bytes.")
        let first = try singleCursor.readNext(maximumBytes: 2, cancellation: InspectionCancellationToken())
        let second = try singleCursor.readNext(maximumBytes: 3, cancellation: InspectionCancellationToken())
        XCTAssertEqual(reader.requests.count - beforeCursorValidation, 2,
            "Each sequential chunk should read only its requested range, without re-reading earlier extents.")
        XCTAssertEqual(first.data, Data("ab".utf8))
        XCTAssertFalse(first.isEOF)
        XCTAssertEqual(second.data, Data("cde".utf8))
        XCTAssertTrue(second.isEOF)
        XCTAssertTrue(try singleCursor.readNext(cancellation: InspectionCancellationToken()).isEOF)

        let multiCursor = try session.makeFileCursor(for: multi.identifier, cancellation: InspectionCancellationToken())
        let crossing = try multiCursor.readNext(maximumBytes: 4, cancellation: InspectionCancellationToken())
        let rest = try multiCursor.readNext(maximumBytes: 4, cancellation: InspectionCancellationToken())
        XCTAssertEqual(crossing.data, Data("1234".utf8))
        XCTAssertEqual(rest.data, Data("567".utf8))
        XCTAssertTrue(rest.isEOF)

        let emptyCursor = try session.makeFileCursor(for: empty.identifier, cancellation: InspectionCancellationToken())
        let eof = try emptyCursor.readNext(cancellation: InspectionCancellationToken())
        XCTAssertEqual(eof.data, Data())
        XCTAssertTrue(eof.isEOF)
        XCTAssertEqual(emptyCursor.currentLogicalOffset ?? UInt64.max, 0)
        XCTAssertTrue(reader.requests.allSatisfy { $0.1 <= 64 * 1024 })
    }

    func testForeignUnknownAndInvalidatedIdentifiersAreRejected() throws {
        let image = makeImage()
        let first = try makeSession(image)
        let second = try makeSession(image)
        let firstInventory = try XCTUnwrap(first.enumerate(cancellation: InspectionCancellationToken()).value)
        let secondInventory = try XCTUnwrap(second.enumerate(cancellation: InspectionCancellationToken()).value)
        let identifier = try XCTUnwrap(firstInventory.entries.first { $0.entry.kind == .regularFile }?.identifier)
        let foreignIdentifier = try XCTUnwrap(secondInventory.entries.first { $0.entry.kind == .regularFile }?.identifier)

        XCTAssertThrowsError(try first.makeFileCursor(for: foreignIdentifier, cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionSourceSessionError, .foreignEntryIdentifier)
        }
        // A foreign session's opaque token cannot select any physical extent here.
        XCTAssertThrowsError(try second.makeFileCursor(for: identifier, cancellation: InspectionCancellationToken()))
        let unknownIdentifier = ExtractionEntryIdentifier(sessionID: first.sessionID, value: UUID())
        XCTAssertThrowsError(try first.makeFileCursor(for: unknownIdentifier, cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionSourceSessionError, .unknownEntryIdentifier)
        }
        let liveCursor = try first.makeFileCursor(for: identifier, cancellation: InspectionCancellationToken())
        first.invalidate()
        XCTAssertThrowsError(try first.makeFileCursor(for: identifier, cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionSourceSessionError, .invalidated)
        }
        XCTAssertThrowsError(try liveCursor.readNext(cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionCursorError, .sessionInvalidated)
        }
    }

    func testFailedEnumerationDoesNotExposePartialIdentifiers() throws {
        var image = makeImage()
        // The first file is valid and collected; the following file starts outside the volume.
        let secondFileRecord = 20 * block + 68 + 46
        put32(100, &image, secondFileRecord + 2)
        put32BE(100, &image, secondFileRecord + 6)
        let session = try makeSession(image)
        let result = session.enumerate(cancellation: InspectionCancellationToken())
        XCTAssertEqual(result.status, .malformed)
        XCTAssertNil(result.value)
    }

    func testCancelledAndOutOfBoundsEnumerationDoNotCommitIdentifiers() throws {
        let cancelledSession = try makeSession(makeImage())
        let cancelled = InspectionCancellationToken(); cancelled.cancel()
        let cancelledResult = cancelledSession.enumerate(cancellation: cancelled)
        XCTAssertEqual(cancelledResult.status, .cancelled)
        XCTAssertNil(cancelledResult.value)
        let retryAfterInitialCancellation = cancelledSession.enumerate(cancellation: InspectionCancellationToken())
        XCTAssertEqual(retryAfterInitialCancellation.status, .cancelled)
        XCTAssertNil(retryAfterInitialCancellation.value)

        let cachedSession = try makeSession(makeImage())
        XCTAssertEqual(cachedSession.enumerate(cancellation: InspectionCancellationToken()).status, .success)
        let cancelledCached = InspectionCancellationToken(); cancelledCached.cancel()
        XCTAssertEqual(cachedSession.enumerate(cancellation: cancelledCached).status, .cancelled)
        XCTAssertEqual(cachedSession.enumerate(cancellation: InspectionCancellationToken()).status, .success)

        var outOfBoundsImage = makeImage()
        // The first regular file record begins after the two 34-byte root special records.
        put32(100, &outOfBoundsImage, 20 * block + 68 + 2)
        put32BE(100, &outOfBoundsImage, 20 * block + 68 + 6)
        let invalidSession = try makeSession(outOfBoundsImage)
        let invalid = invalidSession.enumerate(cancellation: InspectionCancellationToken())
        XCTAssertEqual(invalid.status, .malformed)
        XCTAssertNil(invalid.value)
    }

    func testExtractionReadyInventoryRequiresCommitAndPreservesTrustedIdentifiers() throws {
        let image = makeImage(includeDirectory: true)
        let session = try makeSession(image)
        XCTAssertEqual(session.validatedExtractionInventory(cancellation: InspectionCancellationToken()).status, .incomplete)

        let cancelledSession = try makeSession(makeImage())
        let cancelledToken = InspectionCancellationToken()
        cancelledToken.cancel()
        XCTAssertEqual(cancelledSession.enumerate(cancellation: cancelledToken).status, .cancelled)
        XCTAssertEqual(cancelledSession.validatedExtractionInventory(cancellation: InspectionCancellationToken()).status,
                       .cancelled)

        let source = try XCTUnwrap(session.enumerate(cancellation: InspectionCancellationToken()).value)
        let validated = session.validatedExtractionInventory(cancellation: InspectionCancellationToken())
        XCTAssertEqual(validated.status, .success, validated.message ?? "")
        let ready = try XCTUnwrap(validated.value)
        XCTAssertEqual(ready.totalLogicalFileBytes, source.totalLogicalFileBytes)
        XCTAssertEqual(Set(ready.entries.map(\.identifier)), Set(source.entries.map(\.identifier)))
        let paths = ready.entries.map(\.entry.path.value)
        XCTAssertEqual(paths, paths.sorted(), "Root entries should have deterministic source-path ordering.")

        let cancelled = InspectionCancellationToken()
        cancelled.cancel()
        XCTAssertEqual(session.validatedExtractionInventory(cancellation: cancelled).status, .cancelled)
        session.invalidate()
        XCTAssertEqual(session.validatedExtractionInventory(cancellation: InspectionCancellationToken()).status, .incomplete)
    }

    func testReadyInventoryRejectsChangedSourceLength() throws {
        let image = makeImage()
        let reader = SliceReader(image)
        let report = ISOStructureParser.parse(
            headerData: image, totalByteCount: UInt64(image.count))
        let session = try ExtractionSourceSession(
            reader: reader, report: report,
            totalByteCount: UInt64(image.count))

        XCTAssertEqual(session.enumerate(
            cancellation: InspectionCancellationToken()).status, .success)

        reader.expectedOverride = UInt64(image.count) - 1

        let result = session.validatedExtractionInventory(
            cancellation: InspectionCancellationToken())
        XCTAssertEqual(result.status, .incomplete)
        XCTAssertNil(result.value)

        XCTAssertEqual(session.enumerate(
            cancellation: InspectionCancellationToken()).status, .incomplete)
    }

    func testDegradedISOViewIsNeverCommittedForExtraction() throws {
        var image = makeImage(joliet: true)
        let supplementaryOffset = 32_768 + block
        put16(4096, &image, supplementaryOffset + 128)
        put16BE(4096, &image, supplementaryOffset + 130)
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        XCTAssertTrue(report.supplementaryVolumeDescriptors.contains { $0.status == .malformed })
        let session = try ExtractionSourceSession(reader: SliceReader(image), report: report,
                                                  totalByteCount: UInt64(image.count))
        let result = session.enumerate(cancellation: InspectionCancellationToken())
        XCTAssertEqual(result.status, .unsupported)
        XCTAssertNil(result.value)
        XCTAssertEqual(session.validatedExtractionInventory(cancellation: InspectionCancellationToken()).status, .unsupported)
    }

    func testInventoryLimitDiscardsCollectedEntries() throws {
        var filesystemLimits = ISOFilesystemLimits.default
        filesystemLimits.maximumEntryCount = 2
        let limits = try ExtractionResourceLimits(filesystemLimits: filesystemLimits)
        let image = makeImage()
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let session = try ExtractionSourceSession(reader: SliceReader(image), report: report,
            totalByteCount: UInt64(image.count), limits: limits)
        let result = session.enumerate(cancellation: InspectionCancellationToken())
        XCTAssertEqual(result.status, .unsupported)
        XCTAssertNil(result.value)
    }

    func testRetainedExtentMetadataCanExhaustInventoryBudgetBeforeEntryRetention() throws {
        var filesystemLimits = ISOFilesystemLimits.default
        filesystemLimits.maximumMetadataBytes = 4_096
        let limits = try ExtractionResourceLimits(filesystemLimits: filesystemLimits)
        let image = makeManyExtentImage(count: 32)
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let session = try ExtractionSourceSession(reader: SliceReader(image), report: report,
            totalByteCount: UInt64(image.count), limits: limits)
        let result = session.enumerate(cancellation: InspectionCancellationToken())
        XCTAssertEqual(result.status, .unsupported)
        XCTAssertNil(result.value, "Extent-array metadata must be budgeted before publishing the inventory entry.")
    }

    func testTruncatedSourceAndShortReadsDoNotBecomeEOF() throws {
        let image = makeImage()
        // A truncated source must not produce an inventory.
        let initiallyTruncatedReader = SliceReader(image, expectedByteCount: UInt64(24 * block + 4))
        let initiallyTruncatedSession = try makeSession(image, reader: initiallyTruncatedReader)
        let initialResult = initiallyTruncatedSession.enumerate(cancellation: InspectionCancellationToken())
        XCTAssertEqual(initialResult.status, .incomplete)
        XCTAssertNil(initialResult.value)

        // A source shortened after successful enumeration must invalidate cursors.
        let truncatedReader = SliceReader(image)
        let truncatedSession = try makeSession(image, reader: truncatedReader)
        let truncatedInventory = try XCTUnwrap(truncatedSession.enumerate(cancellation: InspectionCancellationToken()).value)
        let single = try XCTUnwrap(truncatedInventory.entries.first { $0.entry.path.value == "single.bin" })
        truncatedReader.expectedOverride = UInt64(24 * block + 4)
        XCTAssertThrowsError(try truncatedSession.makeFileCursor(for: single.identifier,
            cancellation: InspectionCancellationToken())) { error in
            XCTAssertEqual(error as? ExtractionCursorError, .sourceChanged)
        }
        XCTAssertThrowsError(try truncatedSession.makeFileCursor(for: single.identifier,
            cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionSourceSessionError, .invalidated)
        }

        let shortReader = SliceReader(image)
        shortReader.shortReadOffsets.insert(UInt64(24 * block))
        let shortSession = try makeSession(image, reader: shortReader)
        let shortInventory = try XCTUnwrap(shortSession.enumerate(cancellation: InspectionCancellationToken()).value)
        let shortEntry = try XCTUnwrap(shortInventory.entries.first { $0.entry.path.value == "single.bin" })
        let cursor = try shortSession.makeFileCursor(for: shortEntry.identifier, cancellation: InspectionCancellationToken())
        XCTAssertThrowsError(try cursor.readNext(cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionCursorError, .shortRead)
        }
    }

    func testCancellationIOFailureChunkBoundsAndSourceIdentity() throws {
        let image = makeImage()
        let reader = SliceReader(image)
        let session = try makeSession(image, reader: reader,
            sourceIdentity: ExtractionSourceIdentity(opaqueIdentifier: "picked-file", byteCount: UInt64(image.count)))
        let inventory = try XCTUnwrap(session.enumerate(cancellation: InspectionCancellationToken()).value)
        let entry = try XCTUnwrap(inventory.entries.first { $0.entry.path.value == "single.bin" })
        let cursor = try session.makeFileCursor(for: entry.identifier, cancellation: InspectionCancellationToken())
        XCTAssertThrowsError(try cursor.readNext(maximumBytes: 0, cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionCursorError, .invalidChunkSize)
        }
        XCTAssertThrowsError(try cursor.readNext(maximumBytes: -1, cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionCursorError, .invalidChunkSize)
        }
        XCTAssertThrowsError(try cursor.readNext(maximumBytes: 64 * 1024 + 1,
            cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionCursorError, .invalidChunkSize)
        }
        let cancelled = InspectionCancellationToken(); cancelled.cancel()
        XCTAssertThrowsError(try cursor.readNext(cancellation: cancelled)) {
            XCTAssertEqual($0 as? ExtractionCursorError, .cancelled)
        }
        reader.failingOffsets.insert(UInt64(24 * block))
        XCTAssertThrowsError(try cursor.readNext(cancellation: InspectionCancellationToken())) {
            guard let cursorError = $0 as? ExtractionCursorError,
                  case .sourceRead = cursorError else { return XCTFail("Expected source I/O failure") }
        }
        XCTAssertThrowsError(try session.validateSourceIdentity(.init(opaqueIdentifier: "replacement", byteCount: UInt64(image.count)))) {
            XCTAssertEqual($0 as? ExtractionSourceSessionError, .sourceIdentityChanged)
        }
    }

    func testIdentityMismatchPermanentlyInvalidatesCursorsAndClosesOwnedReaderOnce() throws {
        let image = makeImage()
        let reader = SliceReader(image)
        let session = try makeSession(image, reader: reader, ownership: .session,
            sourceIdentity: ExtractionSourceIdentity(opaqueIdentifier: "original", byteCount: UInt64(image.count)))
        let inventory = try XCTUnwrap(session.enumerate(cancellation: InspectionCancellationToken()).value)
        let entry = try XCTUnwrap(inventory.entries.first { $0.entry.path.value == "single.bin" })
        let cursor = try session.makeFileCursor(for: entry.identifier, cancellation: InspectionCancellationToken())

        XCTAssertThrowsError(try session.validateSourceIdentity(.init(opaqueIdentifier: "replacement", byteCount: UInt64(image.count)))) {
            XCTAssertEqual($0 as? ExtractionSourceSessionError, .sourceIdentityChanged)
        }
        XCTAssertEqual(reader.closeCount, 1)
        XCTAssertThrowsError(try cursor.readNext(cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionCursorError, .sessionInvalidated)
        }
        XCTAssertThrowsError(try session.validateSourceIdentity(.init(opaqueIdentifier: "original", byteCount: UInt64(image.count)))) {
            XCTAssertEqual($0 as? ExtractionSourceSessionError, .invalidated)
        }
        session.invalidate()
        XCTAssertEqual(reader.closeCount, 1)

        let lengthReader = SliceReader(image)
        let lengthSession = try makeSession(image, reader: lengthReader, ownership: .session)
        let lengthInventory = try XCTUnwrap(lengthSession.enumerate(cancellation: InspectionCancellationToken()).value)
        let lengthEntry = try XCTUnwrap(lengthInventory.entries.first { $0.entry.path.value == "single.bin" })
        let lengthCursor = try lengthSession.makeFileCursor(for: lengthEntry.identifier, cancellation: InspectionCancellationToken())
        lengthReader.expectedOverride = UInt64(image.count - 1)
        XCTAssertThrowsError(try lengthCursor.readNext(cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionCursorError, .sourceChanged)
        }
        XCTAssertThrowsError(try lengthCursor.readNext(cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionCursorError, .sessionInvalidated)
        }
        XCTAssertEqual(lengthReader.closeCount, 1)
    }

    func testFreshOpenedIdentityDetectsMetadataChangeEvenWhenLengthIsUnchanged() throws {
        let image = makeImage()
        let initial = ExtractionSourceIdentity(opaqueIdentifier: "dev:1 inode:10 mtime:1",
            byteCount: UInt64(image.count), deviceIdentifier: "1", fileIdentifier: "10",
            modificationIdentifier: "1", resolvedPath: "/source/image.iso")
        let reader = SliceReader(image)
        reader.identityOverride = initial
        let session = try makeSession(image, reader: reader, ownership: .session, sourceIdentity: initial)
        let inventory = try XCTUnwrap(session.enumerate(cancellation: InspectionCancellationToken()).value)
        let entry = try XCTUnwrap(inventory.entries.first { $0.entry.path.value == "single.bin" })
        let cursor = try session.makeFileCursor(for: entry.identifier, cancellation: InspectionCancellationToken())
        reader.identityOverride = ExtractionSourceIdentity(opaqueIdentifier: "dev:1 inode:10 mtime:2",
            byteCount: UInt64(image.count), deviceIdentifier: "1", fileIdentifier: "10",
            modificationIdentifier: "2", resolvedPath: "/source/image.iso")
        XCTAssertThrowsError(try cursor.readNext(cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionCursorError, .sourceChanged)
        }
        XCTAssertThrowsError(try session.validateSourceIdentity(reader.currentSourceIdentity!)) {
            XCTAssertEqual($0 as? ExtractionSourceSessionError, .invalidated)
        }
        XCTAssertEqual(reader.closeCount, 1)
    }

    func testReleasedCursorsDoNotExhaustSessionCursorLimit() throws {
        var filesystemLimits = ISOFilesystemLimits.default
        filesystemLimits.maximumEntryCount = 4
        let limits = try ExtractionResourceLimits(filesystemLimits: filesystemLimits)

        let image = makeImage()
        let report = ISOStructureParser.parse(
            headerData: image,
            totalByteCount: UInt64(image.count)
        )
        let session = try ExtractionSourceSession(
            reader: SliceReader(image),
            report: report,
            totalByteCount: UInt64(image.count),
            limits: limits
        )

        let inventory = try XCTUnwrap(
            session.enumerate(cancellation: InspectionCancellationToken()).value
        )
        let entry = try XCTUnwrap(
            inventory.entries.first { $0.entry.path.value == "single.bin" }
        )

        for _ in 0..<10 {
            var cursor: ExtractionFileCursor? = try session.makeFileCursor(
                for: entry.identifier,
                cancellation: InspectionCancellationToken()
            )
            XCTAssertNotNil(cursor)
            cursor = nil
        }
    }

    func testFailedCrossExtentReadDoesNotAdvanceCursorState() throws {
        let image = makeImage()
        let reader = SliceReader(image)
        let session = try makeSession(image, reader: reader)
        let inventory = try XCTUnwrap(session.enumerate(cancellation: InspectionCancellationToken()).value)
        let multi = try XCTUnwrap(inventory.entries.first { $0.entry.path.value == "multi.bin" })
        let cursor = try session.makeFileCursor(for: multi.identifier, cancellation: InspectionCancellationToken())
        reader.failingOffsets.insert(UInt64(26 * block))

        XCTAssertThrowsError(try cursor.readNext(maximumBytes: 4, cancellation: InspectionCancellationToken())) {
            guard let cursorError = $0 as? ExtractionCursorError,
                  case .sourceRead = cursorError else { return XCTFail("Expected second extent read failure") }
        }
        XCTAssertEqual(cursor.currentLogicalOffset ?? UInt64.max, 0)
        reader.failingOffsets.remove(UInt64(26 * block))
        let retried = try cursor.readNext(maximumBytes: 4, cancellation: InspectionCancellationToken())
        XCTAssertEqual(retried.logicalOffset, 0)
        XCTAssertEqual(retried.data, Data("1234".utf8))
        XCTAssertEqual(cursor.currentLogicalOffset ?? UInt64.max, 4)
    }

    func testDirectoryEntriesAreNotAcceptedByFileCursorAndOwnershipIsExplicit() throws {
        let image = makeImage(includeDirectory: true)
        let borrowedReader = SliceReader(image)
        let borrowed = try makeSession(image, reader: borrowedReader)
        let inventory = try XCTUnwrap(borrowed.enumerate(cancellation: InspectionCancellationToken()).value)
        let directory = try XCTUnwrap(inventory.entries.first { $0.entry.kind == .directory })
        XCTAssertThrowsError(try borrowed.makeFileCursor(for: directory.identifier, cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionSourceSessionError, .unsupportedEntryType)
        }
        borrowed.invalidate()
        XCTAssertEqual(borrowedReader.closeCount, 0)

        let ownedReader = SliceReader(image)
        let owned = try makeSession(image, reader: ownedReader, ownership: .session)
        owned.invalidate()
        owned.invalidate()
        XCTAssertEqual(ownedReader.closeCount, 1)
    }

    func testSymbolicLinkEntriesAreInventoriedButNeverOpenedAsFiles() throws {
        let image = makeImage(symbolicLink: true)
        let session = try makeSession(image)
        let inventory = try XCTUnwrap(session.enumerate(cancellation: InspectionCancellationToken()).value)
        let link = try XCTUnwrap(inventory.entries.first { $0.entry.kind == .symbolicLink })
        XCTAssertThrowsError(try session.makeFileCursor(for: link.identifier, cancellation: InspectionCancellationToken())) {
            XCTAssertEqual($0 as? ExtractionSourceSessionError, .unsupportedEntryType)
        }
        let validated = session.validatedExtractionInventory(cancellation: InspectionCancellationToken())
        XCTAssertEqual(validated.status, .unsupported)
        XCTAssertNil(validated.value)
    }

    func testCoherentJolietSelectionIsPreservedBySessionInventory() throws {
        let image = makeImage(joliet: true)
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let session = try ExtractionSourceSession(reader: SliceReader(image), report: report,
            totalByteCount: UInt64(image.count))
        let result = session.enumerate(cancellation: InspectionCancellationToken())
        XCTAssertEqual(result.status, .success, result.message ?? "")
        XCTAssertEqual(result.value?.filesystemView, .joliet)
        XCTAssertEqual(result.value?.entries.map(\.entry.path.value), ["JOLIET.TXT"])
    }

    func testCoherentRockRidgeSelectionIsPreservedBySessionInventory() throws {
        let image = makeImage(rockRidge: true)
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        let session = try ExtractionSourceSession(reader: SliceReader(image), report: report,
            totalByteCount: UInt64(image.count))
        let result = session.enumerate(cancellation: InspectionCancellationToken())
        XCTAssertEqual(result.status, .success, result.message ?? "")
        XCTAssertEqual(result.value?.filesystemView, .rockRidge)
        XCTAssertTrue(result.value?.entries.contains { $0.entry.path.value == "single.bin" } ?? false)
    }

    private func makeSession(_ image: Data, reader: SliceReader? = nil,
                             ownership: ExtractionReaderOwnership = .caller,
                             sourceIdentity: ExtractionSourceIdentity? = nil) throws -> ExtractionSourceSession {
        let report = ISOStructureParser.parse(headerData: image, totalByteCount: UInt64(image.count))
        return try ExtractionSourceSession(reader: reader ?? SliceReader(image), report: report,
            totalByteCount: UInt64(image.count), ownership: ownership, sourceIdentity: sourceIdentity)
    }

    private func makeImage(includeDirectory: Bool = false, joliet: Bool = false, rockRidge: Bool = false,
                           symbolicLink: Bool = false) -> Data {
        var image = Data(count: 100 * block)
        writePVD(into: &image, offset: 32_768, rootLBA: 20, volumeBlocks: 100)
        let terminatorOffset = 32_768 + (joliet ? 2 : 1) * block
        if joliet {
            writePVD(into: &image, offset: 32_768 + block, rootLBA: 21, volumeBlocks: 100, type: 2)
            image.replaceSubrange((32_768 + block + 88)..<(32_768 + block + 91), with: Data("%/E".utf8))
            let primaryRoot = record(id: [0], lba: 20, size: 2048, flags: 2)
                + record(id: [1], lba: 20, size: 2048, flags: 2)
            image.replaceSubrange((20 * block)..<(20 * block + primaryRoot.count), with: primaryRoot)
            let name = [0, 0x4a, 0, 0x4f, 0, 0x4c, 0, 0x49, 0, 0x45, 0, 0x54, 0, 0x2e, 0, 0x54, 0, 0x58, 0, 0x54, 0, 0x3b, 0, 0x31] as [UInt8]
            let root = record(id: [0], lba: 21, size: 2048, flags: 2)
                + record(id: [1], lba: 21, size: 2048, flags: 2)
                + record(id: name, lba: 30, size: 4)
            image.replaceSubrange((21 * block)..<(21 * block + root.count), with: root)
            image.replaceSubrange((30 * block)..<(30 * block + 4), with: Data("jolt".utf8))
        } else {
            let rootSystemUse: Data
            if rockRidge || symbolicLink {
                rootSystemUse = Data([0x53, 0x50, 7, 1, 0xbe, 0xef, 0])
                    + Data([0x45, 0x52, 18, 1, 10, 0, 0, 1]) + Data("RRIP_1991A".utf8)
            } else { rootSystemUse = Data() }
            var root = record(id: [0], lba: 20, size: 2048, flags: 2, systemUse: rootSystemUse)
                + record(id: [1], lba: 20, size: 2048, flags: 2)
                + record(id: Array("single.bin;1".utf8), lba: 24, size: 5)
                + record(id: Array("multi.bin;1".utf8), lba: 25, size: 3, flags: 0x80)
                + record(id: Array("multi.bin;1".utf8), lba: 26, size: 4)
                + record(id: Array("empty.bin;1".utf8), lba: 27, size: 0)
            if includeDirectory { root += record(id: Array("folder".utf8), lba: 28, size: 2048, flags: 2) }
            if symbolicLink {
                let sl = Data([0x53, 0x4c, 8, 1, 0, 0, 1, 0x78])
                root += record(id: Array("link;1".utf8), lba: 29, size: 1, systemUse: sl)
            }
            image.replaceSubrange((20 * block)..<(20 * block + root.count), with: root)
            if includeDirectory {
                let child = record(id: [0], lba: 28, size: 2048, flags: 2)
                    + record(id: [1], lba: 20, size: 2048, flags: 2)
                image.replaceSubrange((28 * block)..<(28 * block + child.count), with: child)
            }
            image.replaceSubrange((24 * block)..<(24 * block + 5), with: Data("abcde".utf8))
            image.replaceSubrange((25 * block)..<(25 * block + 3), with: Data("123".utf8))
            image.replaceSubrange((26 * block)..<(26 * block + 4), with: Data("4567".utf8))
        }
        image[terminatorOffset] = 255
        image.replaceSubrange((terminatorOffset + 1)..<(terminatorOffset + 6), with: Data("CD001".utf8))
        image[terminatorOffset + 6] = 1
        return image
    }

    private func makeManyExtentImage(count: Int) -> Data {
        var image = Data(count: 100 * block)
        writePVD(into: &image, offset: 32_768, rootLBA: 20, volumeBlocks: 100)
        var root = record(id: [0], lba: 20, size: 2048, flags: 2)
            + record(id: [1], lba: 20, size: 2048, flags: 2)
        for index in 0..<count {
            let flags: UInt8 = index == count - 1 ? 0 : 0x80
            root += record(id: Array("parts.bin;1".utf8), lba: UInt32(30 + index), size: 1, flags: flags)
        }
        image.replaceSubrange((20 * block)..<(20 * block + root.count), with: root)
        let term = 32_768 + block
        image[term] = 255
        image.replaceSubrange((term + 1)..<(term + 6), with: Data("CD001".utf8))
        image[term + 6] = 1
        return image
    }

    private func writePVD(into image: inout Data, offset: Int, rootLBA: UInt32,
                          volumeBlocks: UInt32, type: UInt8 = 1) {
        image[offset] = type
        image.replaceSubrange((offset + 1)..<(offset + 6), with: Data("CD001".utf8))
        image[offset + 6] = 1
        image.replaceSubrange((offset + 40)..<(offset + 48), with: Data("TESTVOL ".utf8))
        put32(volumeBlocks, &image, offset + 80); put32BE(volumeBlocks, &image, offset + 84)
        put16(1, &image, offset + 120); put16BE(1, &image, offset + 122)
        put16(1, &image, offset + 124); put16BE(1, &image, offset + 126)
        put16(2048, &image, offset + 128); put16BE(2048, &image, offset + 130)
        put32(1, &image, offset + 132); put32BE(1, &image, offset + 136)
        image[offset + 156] = 34
        put32(rootLBA, &image, offset + 158); put32BE(rootLBA, &image, offset + 162)
        put32(2048, &image, offset + 166); put32BE(2048, &image, offset + 170)
        image[offset + 181] = 2
        put16(1, &image, offset + 184); put16BE(1, &image, offset + 186)
        image[offset + 188] = 1; image[offset + 189] = 0; image[offset + 881] = 1
    }

    private func record(id: [UInt8], lba: UInt32, size: UInt32, flags: UInt8 = 0,
                        systemUse: Data = Data()) -> Data {
        let baseLength = 33 + id.count + (id.count % 2 == 0 ? 1 : 0)
        let rawLength = baseLength + systemUse.count
        let length = rawLength + (rawLength % 2)
        var data = Data(count: length)
        data[0] = UInt8(length)
        put32(lba, &data, 2); put32BE(lba, &data, 6)
        put32(size, &data, 10); put32BE(size, &data, 14)
        data[25] = flags
        put16(1, &data, 28); put16BE(1, &data, 30)
        data[32] = UInt8(id.count)
        data.replaceSubrange(33..<(33 + id.count), with: Data(id))
        if !systemUse.isEmpty { data.replaceSubrange(baseLength..<(baseLength + systemUse.count), with: systemUse) }
        return data
    }

    private func put16(_ value: UInt16, _ data: inout Data, _ offset: Int) {
        data[offset] = UInt8(value & 0xff); data[offset + 1] = UInt8(value >> 8)
    }
    private func put16BE(_ value: UInt16, _ data: inout Data, _ offset: Int) {
        data[offset] = UInt8(value >> 8); data[offset + 1] = UInt8(value & 0xff)
    }
    private func put32(_ value: UInt32, _ data: inout Data, _ offset: Int) {
        for index in 0..<4 { data[offset + index] = UInt8((value >> (8 * index)) & 0xff) }
    }
    private func put32BE(_ value: UInt32, _ data: inout Data, _ offset: Int) {
        for index in 0..<4 { data[offset + index] = UInt8((value >> (8 * (3 - index))) & 0xff) }
    }
}
