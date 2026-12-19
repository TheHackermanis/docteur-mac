import Foundation

enum DiskInfoService {
    static func fetchSummary(includeFolderBreakdown: Bool = true) async -> DiskUsageSummary {
        let rootValues = await Task.detached(priority: .utility) {
            let rootURL = URL(fileURLWithPath: "/")
            let keys: Set<URLResourceKey> = [
                .volumeTotalCapacityKey,
                .volumeAvailableCapacityForImportantUsageKey,
                .volumeAvailableCapacityKey,
            ]
            let values = try? rootURL.resourceValues(forKeys: keys)
            let total = Int64(values?.volumeTotalCapacity ?? 0)
            let available = Int64(values?.volumeAvailableCapacityForImportantUsage ?? Int64(values?.volumeAvailableCapacity ?? 0))
            let used = max(0, total - available)
            return (total, available, used)
        }.value

        guard includeFolderBreakdown else {
            return DiskUsageSummary(
                totalBytes: rootValues.0,
                availableBytes: rootValues.1,
                usedBytes: rootValues.2,
                folderBreakdown: []
            )
        }

        let home = FileManager.default.homeDirectoryForCurrentUser
        let targets: [(String, URL)] = [
            ("Bibliothèque (~/Library)", home.appendingPathComponent("Library")),
            ("Applications", URL(fileURLWithPath: "/Applications")),
            ("Téléchargements", home.appendingPathComponent("Downloads")),
            ("Documents", home.appendingPathComponent("Documents")),
            ("Bureau", home.appendingPathComponent("Desktop")),
            ("Images", home.appendingPathComponent("Pictures")),
            ("Vidéos", home.appendingPathComponent("Movies")),
            ("Musique", home.appendingPathComponent("Music")),
        ]
        let existingTargets = targets.filter { FileManager.default.fileExists(atPath: $0.1.path) }
        let args = ["-sk"] + existingTargets.map { $0.1.path }
        let duResult = await ShellRunner.run(executable: "/usr/bin/du", arguments: args, timeoutSeconds: 18)

        var sizeByPath: [String: Int64] = [:]
        for line in duResult.stdout.split(separator: "\n") {
            let parts = line.split(maxSplits: 1, omittingEmptySubsequences: true, whereSeparator: \.isWhitespace)
            if parts.count == 2, let kb = Int64(parts[0]) {
                sizeByPath[String(parts[1])] = kb * 1024
            }
        }

        let folders = existingTargets.compactMap { name, url -> FolderSizeItem? in
            guard let size = sizeByPath[url.path], size > 0 else { return nil }
            return FolderSizeItem(name: name, url: url, sizeBytes: size)
        }.sorted { $0.sizeBytes > $1.sizeBytes }

        return DiskUsageSummary(
            totalBytes: rootValues.0,
            availableBytes: rootValues.1,
            usedBytes: rootValues.2,
            folderBreakdown: folders
        )
    }

    static func directorySize(url: URL) -> Int64 {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: url.path, isDirectory: &isDir) else { return 0 }
        if !isDir.boolValue {
            let vals = try? url.resourceValues(forKeys: [.totalFileAllocatedSizeKey, .fileSizeKey])
            return Int64(vals?.totalFileAllocatedSize ?? vals?.fileSize ?? 0)
        }

        let keys: [URLResourceKey] = [.totalFileAllocatedSizeKey, .fileSizeKey, .isRegularFileKey, .isSymbolicLinkKey]
        guard let enumerator = fm.enumerator(
            at: url,
            includingPropertiesForKeys: keys,
            options: [.skipsHiddenFiles]
        ) else { return 0 }

        var total: Int64 = 0
        for case let fileURL as URL in enumerator {
            guard let vals = try? fileURL.resourceValues(forKeys: Set(keys)),
                  vals.isSymbolicLink != true,
                  vals.isRegularFile == true else { continue }
            total += Int64(vals.totalFileAllocatedSize ?? vals.fileSize ?? 0)
        }
        return total
    }
}
