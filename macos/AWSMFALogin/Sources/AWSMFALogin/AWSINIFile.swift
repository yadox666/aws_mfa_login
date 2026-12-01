import Foundation

/// Minimal AWS-style INI reader/writer (sections `[name]`, keys `k = v`), preserving section/key order.
struct AWSINIFile: Sendable {
    private(set) var sections: [(name: String, keys: [(key: String, value: String)])]

    init() {
        sections = []
    }

    init(contents: String) {
        var result: [(String, [(String, String)])] = []
        var currentName: String?
        var currentKeys: [(String, String)] = []

        func flush() {
            if let name = currentName {
                result.append((name, currentKeys))
            }
            currentName = nil
            currentKeys = []
        }

        for rawLine in contents.split(whereSeparator: \.isNewline) {
            let line = String(rawLine).trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") {
                continue
            }
            if line.hasPrefix("[") && line.hasSuffix("]") {
                flush()
                let inner = line.dropFirst().dropLast()
                currentName = String(inner).trimmingCharacters(in: .whitespaces)
                currentKeys = []
                continue
            }
            guard let name = currentName else { continue }
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = String(line[..<eq]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            if !key.isEmpty {
                currentKeys.append((key, value))
            }
            _ = name
        }
        flush()
        sections = result
    }

    func mergedKeys(section name: String) -> [String: String] {
        guard let pair = sections.first(where: { $0.name == name }) else { return [:] }
        return Dictionary(uniqueKeysWithValues: pair.keys.map { ($0.key, $0.value) })
    }

    mutating func setSection(_ name: String, merge incoming: [String: String]) {
        guard !incoming.isEmpty else { return }
        if let idx = sections.firstIndex(where: { $0.name == name }) {
            var keys = sections[idx].keys
            var positions = Dictionary(uniqueKeysWithValues: keys.enumerated().map { ($0.element.key, $0.offset) })
            for (k, v) in incoming {
                if let i = positions[k] {
                    keys[i].value = v
                } else {
                    keys.append((k, v))
                    positions[k] = keys.count - 1
                }
            }
            sections[idx].keys = keys
        } else {
            let sortedKeys = incoming.keys.sorted().map { ($0, incoming[$0]!) }
            sections.append((name, sortedKeys))
        }
    }

    mutating func removeKeys(section name: String, keys remove: Set<String>) {
        guard let idx = sections.firstIndex(where: { $0.name == name }) else { return }
        sections[idx].keys.removeAll { remove.contains($0.key) }
    }

    /// Remove an entire section by name (no-op if it doesn't exist). Returns `true`
    /// when a section was actually removed so callers can report accurately.
    @discardableResult
    mutating func removeSection(_ name: String) -> Bool {
        let before = sections.count
        sections.removeAll { $0.name == name }
        return sections.count != before
    }

    /// True when a section with `name` exists.
    func hasSection(_ name: String) -> Bool {
        sections.contains { $0.name == name }
    }

    func rendered() -> String {
        var out = ""
        for (i, section) in sections.enumerated() {
            if i > 0 { out += "\n" }
            out += "[\(section.name)]\n"
            for (k, v) in section.keys {
                out += "\(k) = \(v)\n"
            }
        }
        return out
    }

    static func load(url: URL) throws -> AWSINIFile {
        guard FileManager.default.fileExists(atPath: url.path) else {
            return AWSINIFile()
        }
        let data = try Data(contentsOf: url)
        let text = String(decoding: data, as: UTF8.self)
        return AWSINIFile(contents: text)
    }

    func saveAtomic(to url: URL) throws {
        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let tmp = dir.appendingPathComponent(".aws-mfa-login-\(UUID().uuidString).tmp")
        try rendered().write(to: tmp, atomically: true, encoding: .utf8)
        if FileManager.default.fileExists(atPath: url.path) {
            try FileManager.default.removeItem(at: url)
        }
        try FileManager.default.moveItem(at: tmp, to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}
