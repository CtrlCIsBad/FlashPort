import Foundation

/// Production implementation of `SecurityScopedAccessing` backed by Foundation's
/// `URL.startAccessingSecurityScopedResource()` and `stopAccessingSecurityScopedResource()`.
struct SystemSecurityScopedAccess: SecurityScopedAccessing {
    func startAccessing(_ url: URL) -> Bool {
        // Items already inside this app's container need no sandbox extension.
        // Calling startAccessing for those URLs can return false even though the
        // app has ordinary read access to them.
        if Self.isInAppContainer(url) { return true }
        return url.startAccessingSecurityScopedResource()
    }

    func stopAccessing(_ url: URL) {
        guard !Self.isInAppContainer(url) else { return }
        url.stopAccessingSecurityScopedResource()
    }

    private static func isInAppContainer(_ url: URL) -> Bool {
        guard url.isFileURL else { return false }
        let home = URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
            .resolvingSymlinksInPath()
            .standardizedFileURL.path
        let candidate = url.resolvingSymlinksInPath().standardizedFileURL.path
        return candidate == home || candidate.hasPrefix(home.hasSuffix("/") ? home : home + "/")
    }
}
