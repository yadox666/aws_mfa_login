import Foundation
import OSLog

enum AppLogger {
    private static let subsystem = Bundle.main.bundleIdentifier ?? "AWSMFALogin"
    private static let oslog = Logger(subsystem: subsystem, category: "default")

    static func debug(_ message: String) {
        oslog.debug("\(message, privacy: .public)")
    }

    static func info(_ message: String) {
        oslog.info("\(message, privacy: .public)")
        appendFile(level: "INFO", message: message)
    }

    static func warning(_ message: String) {
        oslog.warning("\(message, privacy: .public)")
        appendFile(level: "WARN", message: message)
    }

    static func error(_ message: String) {
        oslog.error("\(message, privacy: .public)")
        appendFile(level: "ERROR", message: message)
    }

    private static func appendFile(level: String, message: String) {
        let formatter = ISO8601DateFormatter()
        let line = "\(formatter.string(from: Date())) \(level) \(message)\n"
        guard let data = line.data(using: .utf8) else { return }
        let url = MFAConstants.logDirectoryURL().appendingPathComponent(
            "aws_mfa_\(Self.dayStamp()).log"
        )
        if !FileManager.default.fileExists(atPath: url.path) {
            FileManager.default.createFile(atPath: url.path, contents: nil)
        }
        if let handle = try? FileHandle(forWritingTo: url) {
            handle.seekToEndOfFile()
            handle.write(data)
            try? handle.close()
        }
    }

    private static func dayStamp() -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(secondsFromGMT: 0)
        f.dateFormat = "yyyyMMdd"
        return f.string(from: Date())
    }
}
