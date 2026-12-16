import Foundation

/// Generates unique, filesystem-safe test filenames matching `FlashPort_M0_Test_<timestamp>.bin`
/// and validates filenames before any explicit cleanup action.
enum TestFilenameGenerator {
    static let prefix = "FlashPort_M0_Test_"
    static let fileExtension = "bin"

    private static func makeTimestampFormatter() -> DateFormatter {
        let formatter = DateFormatter()
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyyyMMdd_HHmmss_SSS"
        return formatter
    }

    /// Builds a filename of the form `FlashPort_M0_Test_<timestamp>.bin` (with an optional
    /// disambiguator suffix if a collision check requires one).
    static func makeFilename(date: Date = Date(), disambiguator: String? = nil) -> String {
        let timestamp = makeTimestampFormatter().string(from: date)
        if let disambiguator, !disambiguator.isEmpty {
            let sanitized = disambiguator.filter { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" }
            if !sanitized.isEmpty {
                return "\(prefix)\(timestamp)_\(sanitized).\(fileExtension)"
            }
        }
        return "\(prefix)\(timestamp).\(fileExtension)"
    }

    /// Validates that `filename` is a bare filename created by FlashPort M0 and contains no
    /// path traversal or unexpected pattern before permitting explicit deletion.
    static func isValidGeneratedTestFilename(_ filename: String) -> Bool {
        guard !filename.contains("/"),
              !filename.contains("\\"),
              !filename.contains(".."),
              filename.hasPrefix(prefix),
              filename.hasSuffix(".\(fileExtension)") else {
            return false
        }

        let middleStart = filename.index(filename.startIndex, offsetBy: prefix.count)
        let middleEnd = filename.index(filename.endIndex, offsetBy: -(fileExtension.count + 1))
        guard middleStart < middleEnd else {
            return false
        }

        let timestampPart = filename[middleStart..<middleEnd]
        return timestampPart.allSatisfy { $0.isNumber || $0 == "_" || $0.isLetter || $0 == "-" }
    }
}
