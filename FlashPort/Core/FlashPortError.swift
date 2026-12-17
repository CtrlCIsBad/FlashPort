import Foundation

/// Errors raised during FlashPort M0 USB folder selection, coordinated I/O,
/// integrity verification, and explicit test-file cleanup.
enum FlashPortError: LocalizedError, Equatable, Sendable {
    case noDestinationSelected
    case securityScopeAccessDenied(folderName: String)
    case isoSecurityScopeAccessDenied(filename: String)
    case destinationUnavailable(reason: String)
    case destinationNotDirectory
    case fileAlreadyExists(filename: String)
    case coordinationFailed(operation: String, reason: String)
    case writeFailed(reason: String)
    case readbackFailed(reason: String)
    case byteCountMismatch(expected: Int, actual: Int)
    case hashMismatch(expected: String, actual: String)
    case deleteFailed(reason: String)
    case unsafeDeleteTarget(filename: String)
    case noTestFileToDelete
    case unsupportedFileType(filename: String, detail: String)
    case emptyFile(filename: String)
    case fileReadFailed(reason: String)
    case incompleteRead(expected: UInt64, actual: UInt64)
    case inspectionCancelled
    case providerUnavailable(reason: String)

    var errorDescription: String? {
        switch self {
        case .noDestinationSelected:
            return "No destination folder is selected. Tap \"Select USB Drive Folder\" first."
        case .securityScopeAccessDenied(let folderName):
            return "iOS denied security-scoped access to \"\(folderName)\". Permission may have been revoked or the USB drive was disconnected. Please re-select the folder."
        case .isoSecurityScopeAccessDenied(let filename):
            return "Could not obtain permission to read the selected ISO \"\(filename)\". Re-select it in Files and check that its storage provider is available."
        case .destinationUnavailable(let reason):
            return "The selected folder is unavailable (USB drive may be disconnected or unmounted): \(reason)"
        case .destinationNotDirectory:
            return "The selected item is not a folder."
        case .fileAlreadyExists(let filename):
            return "Refused to overwrite existing file \"\(filename)\"."
        case .coordinationFailed(let operation, let reason):
            return "Coordinated file \(operation) failed: \(reason)"
        case .writeFailed(let reason):
            return "Failed to write test file to external storage: \(reason)"
        case .readbackFailed(let reason):
            return "Failed to read back test file from external storage: \(reason)"
        case .byteCountMismatch(let expected, let actual):
            return "Byte count mismatch: expected \(expected) bytes, retrieved \(actual) bytes."
        case .hashMismatch(let expected, let actual):
            return "SHA-256 mismatch: expected \(expected), retrieved \(actual)."
        case .deleteFailed(let reason):
            return "Failed to delete test file: \(reason)"
        case .unsafeDeleteTarget(let filename):
            return "Refused to delete \"\(filename)\" because it does not match a FlashPort M0 test file inside the selected destination."
        case .noTestFileToDelete:
            return "There is no generated M0 test file to delete."
        case .unsupportedFileType(let filename, let detail):
            return "Unsupported file \"\(filename)\": \(detail)"
        case .emptyFile(let filename):
            return "The selected file \"\(filename)\" is empty (0 bytes) and cannot be a valid ISO image."
        case .fileReadFailed(let reason):
            return "Failed to read the selected ISO file: \(reason)"
        case .incompleteRead(let expected, let actual):
            return "Incomplete read: expected \(expected) bytes, but read \(actual) bytes before EOF."
        case .inspectionCancelled:
            return "ISO inspection was cancelled before completion."
        case .providerUnavailable(let reason):
            return "The file provider is offline, unavailable, or unable to materialize this file: \(reason)"
        }
    }

    /// Maps Foundation/POSIX file system errors into explicit FlashPortError cases,
    /// preserving the underlying OS detail for diagnostics.
    static func mapSystemError(_ error: Error, operation: String) -> FlashPortError {
        if let existing = error as? FlashPortError {
            return existing
        }

        let nsError = error as NSError
        let detail = "\(nsError.localizedDescription) (\(nsError.domain) code \(nsError.code))"

        if nsError.domain == NSCocoaErrorDomain {
            switch nsError.code {
            case NSUserCancelledError where operation == "inspection":
                return .inspectionCancelled
            case NSUbiquitousFileUnavailableError where operation == "inspection":
                return .providerUnavailable(reason: detail)
            case NSFileNoSuchFileError, NSFileReadNoSuchFileError:
                if operation == "inspection" {
                    return .fileReadFailed(reason: detail)
                }
                return .destinationUnavailable(reason: detail)
            case NSFileReadNoPermissionError where operation == "inspection":
                return .fileReadFailed(reason: "Read permission was denied by the file provider: \(detail)")
            case NSFileReadNoPermissionError, NSFileWriteNoPermissionError:
                return .securityScopeAccessDenied(folderName: operation)
            case NSFileWriteFileExistsError:
                return .fileAlreadyExists(filename: operation)
            default:
                break
            }
        }

        if nsError.domain == NSPOSIXErrorDomain {
            switch nsError.code {
            case Int(ENOENT), Int(ENXIO), Int(EIO):
                if operation == "inspection" {
                    return .fileReadFailed(reason: detail)
                }
                return .destinationUnavailable(reason: detail)
            case Int(EACCES), Int(EPERM):
                if operation == "inspection" {
                    return .fileReadFailed(reason: "Read permission was denied by the file provider: \(detail)")
                }
                return .securityScopeAccessDenied(folderName: operation)
            case Int(EEXIST):
                return .fileAlreadyExists(filename: operation)
            default:
                break
            }
        }

        switch operation {
        case "write":
            return .writeFailed(reason: detail)
        case "read":
            return .readbackFailed(reason: detail)
        case "delete":
            return .deleteFailed(reason: detail)
        default:
            return .destinationUnavailable(reason: detail)
        }
    }
}
