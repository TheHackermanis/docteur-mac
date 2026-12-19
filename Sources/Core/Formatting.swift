import CryptoKit
import Foundation

enum Formatting {
    static func bytes(_ count: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: max(0, count), countStyle: .file)
    }

    static func memoryBytes(_ count: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(min(count, UInt64(Int64.max))), countStyle: .memory)
    }

    static func bytesPerSecond(_ bytesPerSec: Double) -> String {
        let clamped = max(0, Int64(bytesPerSec))
        return "\(ByteCountFormatter.string(fromByteCount: clamped, countStyle: .file))/s"
    }

    static func percent(_ value: Double, decimals: Int = 0) -> String {
        let clamped = max(0, min(999.9, value))
        return String(format: "%.\(decimals)f %%", clamped)
    }

    static func watts(_ value: Double) -> String {
        String(format: "%.1f W", max(0, value))
    }

    static func celsius(_ value: Double) -> String {
        String(format: "%.1f °C", value)
    }

    static func duration(minutes: Int) -> String {
        if minutes <= 0 { return "—" }
        let hours = minutes / 60
        let mins = minutes % 60
        if hours > 0 {
            return "\(hours)h \(String(format: "%02d", mins))"
        }
        return "\(mins) min"
    }

    static func uptime(seconds: TimeInterval) -> String {
        let totalMinutes = Int(max(0, seconds)) / 60
        let days = totalMinutes / (60 * 24)
        let hours = (totalMinutes % (60 * 24)) / 60
        let mins = totalMinutes % 60
        if days > 0 {
            return "\(days)j \(hours)h \(mins)m"
        } else if hours > 0 {
            return "\(hours)h \(mins)m"
        }
        return "\(mins) min"
    }

    static func shortDate(_ date: Date) -> String {
        date.formatted(date: .abbreviated, time: .shortened)
    }

    static func relativeDate(_ date: Date) -> String {
        let formatter = RelativeDateTimeFormatter()
        formatter.locale = Locale(identifier: "fr_FR")
        formatter.unitsStyle = .abbreviated
        return formatter.localizedString(for: date, relativeTo: Date())
    }

    static func sha256Hex(of data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    static func sha256Hex(ofFileAt url: URL, maxBytes: Int? = nil) -> String? {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        var hasher = SHA256()
        var totalRead = 0
        let chunkSize = 256 * 1024
        while true {
            let remaining = maxBytes.map { $0 - totalRead } ?? chunkSize
            if remaining <= 0 { break }
            let toRead = min(chunkSize, remaining)
            guard let chunk = try? handle.read(upToCount: toRead), !chunk.isEmpty else { break }
            hasher.update(data: chunk)
            totalRead += chunk.count
        }
        let digest = hasher.finalize()
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
