import Foundation

/// Production implementation of `SecurityScopedAccessing` backed by Foundation's
/// `URL.startAccessingSecurityScopedResource()` and `stopAccessingSecurityScopedResource()`.
struct SystemSecurityScopedAccess: SecurityScopedAccessing {
    func startAccessing(_ url: URL) -> Bool {
        url.startAccessingSecurityScopedResource()
    }

    func stopAccessing(_ url: URL) {
        url.stopAccessingSecurityScopedResource()
    }
}
