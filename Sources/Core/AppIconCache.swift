import AppKit
import Foundation

@MainActor
final class AppIconCache {
    static let shared = AppIconCache()
    private var cache: [String: NSImage] = [:]

    func icon(forExecutablePath path: String) -> NSImage {
        let resolvedPath = resolveAppBundlePath(from: path) ?? path
        if let existing = cache[resolvedPath] {
            return existing
        }
        let img = NSWorkspace.shared.icon(forFile: resolvedPath)
        img.size = NSSize(width: 32, height: 32)
        if cache.count > 250 {
            cache.removeAll(keepingCapacity: true)
        }
        cache[resolvedPath] = img
        return img
    }

    private func resolveAppBundlePath(from path: String) -> String? {
        guard let range = path.range(of: ".app/") else {
            return path.hasSuffix(".app") ? path : nil
        }
        return String(path[..<range.upperBound].dropLast())
    }
}
