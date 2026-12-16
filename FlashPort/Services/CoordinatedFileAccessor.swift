import Foundation

/// Production implementation of `CoordinatedFileAccessing` using `NSFileCoordinator`
/// and `FileManager` for safe, non-overwriting I/O with external File Provider volumes.
struct SystemCoordinatedFileAccessor: CoordinatedFileAccessing {
    func verifyDirectoryAccessible(_ directoryURL: URL) throws {
        do {
            let reachable = try directoryURL.checkResourceIsReachable()
            guard reachable else {
                throw FlashPortError.destinationUnavailable(reason: "Directory is not reachable.")
            }
        } catch {
            throw FlashPortError.mapSystemError(error, operation: "destination check")
        }

        var isDirectory: ObjCBool = false
        let exists = FileManager.default.fileExists(atPath: directoryURL.path, isDirectory: &isDirectory)
        if !exists {
            throw FlashPortError.destinationUnavailable(reason: "Folder no longer exists at \(directoryURL.lastPathComponent).")
        }
        if !isDirectory.boolValue {
            throw FlashPortError.destinationNotDirectory
        }
    }

    func fileExists(at fileURL: URL) -> Bool {
        FileManager.default.fileExists(atPath: fileURL.path)
    }

    func writeNewFile(_ data: Data, to fileURL: URL) throws {
        let coordinator = NSFileCoordinator(filePresenter: nil)
        var coordinatorError: NSError?
        var writeError: Error?

        coordinator.coordinate(writingItemAt: fileURL, options: [], error: &coordinatorError) { coordinatedURL in
            do {
                if FileManager.default.fileExists(atPath: coordinatedURL.path) {
                    writeError = FlashPortError.fileAlreadyExists(filename: coordinatedURL.lastPathComponent)
                    return
                }
                try data.write(to: coordinatedURL, options: [.withoutOverwriting])
            } catch {
                writeError = FlashPortError.mapSystemError(error, operation: "write")
            }
        }

        if let coordinatorError {
            throw FlashPortError.coordinationFailed(
                operation: "write",
                reason: "\(coordinatorError.localizedDescription) (\(coordinatorError.domain) code \(coordinatorError.code))"
            )
        }
        if let writeError {
            throw writeError
        }
    }

    func readFile(at fileURL: URL) throws -> Data {
        let coordinator = NSFileCoordinator(filePresenter: nil)
        var coordinatorError: NSError?
        var readError: Error?
        var readData: Data?

        coordinator.coordinate(readingItemAt: fileURL, options: [], error: &coordinatorError) { coordinatedURL in
            do {
                readData = try Data(contentsOf: coordinatedURL, options: [.uncached])
            } catch {
                readError = FlashPortError.mapSystemError(error, operation: "read")
            }
        }

        if let coordinatorError {
            throw FlashPortError.coordinationFailed(
                operation: "read",
                reason: "\(coordinatorError.localizedDescription) (\(coordinatorError.domain) code \(coordinatorError.code))"
            )
        }
        if let readError {
            throw readError
        }
        guard let readData else {
            throw FlashPortError.readbackFailed(reason: "Coordinated read returned no data.")
        }
        return readData
    }

    func deleteFile(at fileURL: URL) throws {
        let coordinator = NSFileCoordinator(filePresenter: nil)
        var coordinatorError: NSError?
        var deleteError: Error?

        coordinator.coordinate(writingItemAt: fileURL, options: .forDeleting, error: &coordinatorError) { coordinatedURL in
            do {
                try FileManager.default.removeItem(at: coordinatedURL)
            } catch {
                deleteError = FlashPortError.mapSystemError(error, operation: "delete")
            }
        }

        if let coordinatorError {
            throw FlashPortError.coordinationFailed(
                operation: "delete",
                reason: "\(coordinatorError.localizedDescription) (\(coordinatorError.domain) code \(coordinatorError.code))"
            )
        }
        if let deleteError {
            throw deleteError
        }
    }
}
