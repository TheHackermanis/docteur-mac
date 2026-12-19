import Foundation

@MainActor
@Observable
final class JunkCleanerService {
    private(set) var diskSummary = DiskUsageSummary.empty
    private(set) var junkCategories: [JunkCategoryGroup] = []
    private(set) var largeFiles: [LargeFileItem] = []
    private(set) var duplicateGroups: [DuplicateGroup] = []

    private(set) var isScanningJunk = false
    private(set) var isCleaningJunk = false
    private(set) var isScanningLargeFiles = false
    private(set) var isScanningDuplicates = false
    private(set) var lastCleanReport: String?

    var totalJunkBytes: Int64 {
        junkCategories.reduce(0) { $0 + $1.totalBytes }
    }

    var selectedJunkBytes: Int64 {
        junkCategories.reduce(0) { $0 + $1.selectedBytes }
    }

    func refreshDiskOnly() async {
        diskSummary = await DiskInfoService.fetchSummary(includeFolderBreakdown: false)
    }

    func loadDiskBreakdownIfNeeded() async {
        if diskSummary.folderBreakdown.isEmpty {
            diskSummary = await DiskInfoService.fetchSummary(includeFolderBreakdown: true)
        }
    }

    func scanJunk() async {
        guard !isScanningJunk else { return }
        isScanningJunk = true
        lastCleanReport = nil
        defer { isScanningJunk = false }

        async let summaryTask = DiskInfoService.fetchSummary()
        async let groupsTask = Task.detached(priority: .userInitiated) {
            Self.collectJunkCategories()
        }.value

        let (summary, groups) = await (summaryTask, groupsTask)
        diskSummary = summary
        junkCategories = groups
    }

    func toggleCategory(_ kind: JunkCategoryKind, selected: Bool) {
        guard let idx = junkCategories.firstIndex(where: { $0.kind == kind }) else { return }
        for itemIdx in junkCategories[idx].items.indices {
            junkCategories[idx].items[itemIdx].isSelected = selected
        }
    }

    func toggleItem(category: JunkCategoryKind, itemID: UUID, selected: Bool) {
        guard let catIdx = junkCategories.firstIndex(where: { $0.kind == category }),
              let itemIdx = junkCategories[catIdx].items.firstIndex(where: { $0.id == itemID }) else { return }
        junkCategories[catIdx].items[itemIdx].isSelected = selected
    }

    func toggleExpanded(_ kind: JunkCategoryKind) {
        guard let idx = junkCategories.firstIndex(where: { $0.kind == kind }) else { return }
        junkCategories[idx].isExpanded.toggle()
    }

    func cleanSelectedJunk() async {
        guard !isCleaningJunk else { return }
        isCleaningJunk = true
        defer { isCleaningJunk = false }

        let selectedItems = junkCategories.flatMap(\.items).filter(\.isSelected)
        let report = await Task.detached(priority: .userInitiated) {
            var reclaimed: Int64 = 0
            var removedCount = 0
            var skippedCount = 0
            let fm = FileManager.default

            for item in selectedItems {
                do {
                    if item.isInsideTrash {
                        try fm.removeItem(at: item.url)
                    } else {
                        try fm.trashItem(at: item.url, resultingItemURL: nil)
                    }
                    reclaimed += item.sizeBytes
                    removedCount += 1
                } catch {
                    skippedCount += 1
                }
            }
            return (reclaimed, removedCount, skippedCount)
        }.value

        if report.2 > 0 {
            lastCleanReport = "\(Formatting.bytes(report.0)) libérés (\(report.1) éléments nettoyés, \(report.2) verrouillés ignorés)."
        } else {
            lastCleanReport = "\(Formatting.bytes(report.0)) libérés avec succès (\(report.1) éléments)."
        }

        await scanJunk()
    }

    func scanLargeFiles(minSizeBytes: Int64 = 100 * 1024 * 1024, includeLibrary: Bool = false) async {
        guard !isScanningLargeFiles else { return }
        isScanningLargeFiles = true
        defer { isScanningLargeFiles = false }

        largeFiles = await Task.detached(priority: .userInitiated) {
            Self.collectLargeFiles(minSizeBytes: minSizeBytes, includeLibrary: includeLibrary)
        }.value
    }

    private nonisolated static func collectLargeFiles(minSizeBytes: Int64, includeLibrary: Bool) -> [LargeFileItem] {
        let home = FileManager.default.homeDirectoryForCurrentUser
        let fm = FileManager.default
        let keys: [URLResourceKey] = [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey, .contentModificationDateKey]
        guard let enumerator = fm.enumerator(
            at: home,
            includingPropertiesForKeys: keys,
            options: [.skipsPackageDescendants, .skipsHiddenFiles]
        ) else { return [] }

        var results: [LargeFileItem] = []
        for case let fileURL as URL in enumerator {
            if !includeLibrary && fileURL.path.hasPrefix(home.appendingPathComponent("Library").path) {
                enumerator.skipDescendants()
                continue
            }
            guard let vals = try? fileURL.resourceValues(forKeys: Set(keys)),
                  vals.isSymbolicLink != true,
                  vals.isRegularFile == true,
                  let size = vals.fileSize,
                  Int64(size) >= minSizeBytes else {
                continue
            }

            results.append(LargeFileItem(
                name: fileURL.lastPathComponent,
                url: fileURL,
                sizeBytes: Int64(size),
                modifiedAt: vals.contentModificationDate ?? Date(),
                kind: classifyFileKind(url: fileURL)
            ))
        }
        return results.sorted { $0.sizeBytes > $1.sizeBytes }
    }

    func trashLargeFile(_ item: LargeFileItem) async {
        do {
            try FileManager.default.trashItem(at: item.url, resultingItemURL: nil)
            largeFiles.removeAll { $0.id == item.id }
            await refreshDiskOnly()
        } catch {}
    }

    func scanDuplicates(in roots: [URL]) async {
        guard !isScanningDuplicates else { return }
        isScanningDuplicates = true
        defer { isScanningDuplicates = false }

        duplicateGroups = await Task.detached(priority: .userInitiated) {
            Self.collectDuplicates(in: roots)
        }.value
    }

    private nonisolated static func collectDuplicates(in roots: [URL]) -> [DuplicateGroup] {
        let fm = FileManager.default
        let keys: [URLResourceKey] = [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey, .contentModificationDateKey]
        var bySize: [Int64: [(url: URL, date: Date)]] = [:]

        for root in roots {
            guard let enumerator = fm.enumerator(
                at: root,
                includingPropertiesForKeys: keys,
                options: [.skipsPackageDescendants, .skipsHiddenFiles]
            ) else { continue }
            for case let url as URL in enumerator {
                guard let vals = try? url.resourceValues(forKeys: Set(keys)),
                      vals.isSymbolicLink != true,
                      vals.isRegularFile == true,
                      let size = vals.fileSize,
                      Int64(size) >= 1_048_576 else { continue }
                bySize[Int64(size), default: []].append((url, vals.contentModificationDate ?? Date()))
            }
        }

        // Stage 2: Partial hash (first 8KB + last 8KB)
        var byPartial: [String: [(url: URL, date: Date, size: Int64)]] = [:]
        for (size, items) in bySize where items.count > 1 {
            for item in items {
                if let pHash = partialHash(url: item.url, fileSize: size) {
                    byPartial["\(size)_\(pHash)", default: []].append((item.url, item.date, size))
                }
            }
        }

        // Stage 3: Full SHA-256
        var byFullHash: [String: [(url: URL, date: Date, size: Int64)]] = [:]
        for (_, items) in byPartial where items.count > 1 {
            for item in items {
                if let full = Formatting.sha256Hex(ofFileAt: item.url) {
                    byFullHash[full, default: []].append(item)
                }
            }
        }

        var groups: [DuplicateGroup] = []
        for (hash, items) in byFullHash where items.count > 1 {
            let sorted = items.sorted { $0.date < $1.date }
            let entries = sorted.enumerated().map { idx, item in
                DuplicateFileEntry(
                    url: item.url,
                    modifiedAt: item.date,
                    isOriginal: idx == 0,
                    isSelectedForTrash: idx != 0
                )
            }
            groups.append(DuplicateGroup(
                sha256: hash,
                fileSize: sorted[0].size,
                entries: entries
            ))
        }
        return groups.sorted { $0.reclaimableBytes > $1.reclaimableBytes }
    }

    func toggleDuplicateSelection(groupID: UUID, entryID: UUID, selected: Bool) {
        guard let gIdx = duplicateGroups.firstIndex(where: { $0.id == groupID }),
              let eIdx = duplicateGroups[gIdx].entries.firstIndex(where: { $0.id == entryID }) else { return }
        duplicateGroups[gIdx].entries[eIdx].isSelectedForTrash = selected
    }

    func trashSelectedDuplicates() async {
        let fm = FileManager.default
        for gIdx in duplicateGroups.indices.reversed() {
            for entry in duplicateGroups[gIdx].entries where entry.isSelectedForTrash {
                try? fm.trashItem(at: entry.url, resultingItemURL: nil)
            }
            duplicateGroups[gIdx].entries.removeAll { $0.isSelectedForTrash }
            if duplicateGroups[gIdx].entries.count <= 1 {
                duplicateGroups.remove(at: gIdx)
            }
        }
        await refreshDiskOnly()
    }

    // MARK: - Private Collectors

    private nonisolated static func collectJunkCategories() -> [JunkCategoryGroup] {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser

        let protectedCachePrefixes = [
            "com.apple.HomeKit",
            "com.apple.bird",
            "CloudKit",
            "com.apple.Safari",
            "com.apple.containermanagerd",
            "FamilyCircle",
            "DocteurMac",
        ]

        // 1. App Caches
        var appCacheItems: [JunkItem] = []
        let cachesDir = home.appendingPathComponent("Library/Caches")
        if let children = try? fm.contentsOfDirectory(at: cachesDir, includingPropertiesForKeys: nil) {
            for child in children {
                let name = child.lastPathComponent
                if protectedCachePrefixes.contains(where: { name.hasPrefix($0) }) { continue }
                let size = DiskInfoService.directorySize(url: child)
                if size >= 256 * 1024 {
                    appCacheItems.append(JunkItem(
                        name: name,
                        url: child,
                        sizeBytes: size,
                        category: .appCaches,
                        isSelected: true,
                        isInsideTrash: false
                    ))
                }
            }
        }

        // 2. Logs & Crash Reports
        var logItems: [JunkItem] = []
        let logsDir = home.appendingPathComponent("Library/Logs")
        if let children = try? fm.contentsOfDirectory(at: logsDir, includingPropertiesForKeys: nil) {
            for child in children {
                let size = DiskInfoService.directorySize(url: child)
                if size >= 64 * 1024 {
                    logItems.append(JunkItem(
                        name: child.lastPathComponent,
                        url: child,
                        sizeBytes: size,
                        category: .logsAndCrashes,
                        isSelected: true,
                        isInsideTrash: false
                    ))
                }
            }
        }

        // 3. Trash
        var trashItems: [JunkItem] = []
        let trashDir = home.appendingPathComponent(".Trash")
        if let children = try? fm.contentsOfDirectory(at: trashDir, includingPropertiesForKeys: nil) {
            for child in children {
                let size = DiskInfoService.directorySize(url: child)
                if size > 0 {
                    trashItems.append(JunkItem(
                        name: child.lastPathComponent,
                        url: child,
                        sizeBytes: size,
                        category: .trash,
                        isSelected: false,
                        isInsideTrash: true
                    ))
                }
            }
        }

        // 4. Old Installers (> 14 days)
        var installerItems: [JunkItem] = []
        let downloadsDir = home.appendingPathComponent("Downloads")
        let cutoff = Date().addingTimeInterval(-14 * 86400)
        if let children = try? fm.contentsOfDirectory(at: downloadsDir, includingPropertiesForKeys: [.contentModificationDateKey, .fileSizeKey]) {
            for child in children {
                let ext = child.pathExtension.lowercased()
                guard ["dmg", "pkg", "iso"].contains(ext) else { continue }
                let vals = try? child.resourceValues(forKeys: [.contentModificationDateKey, .fileSizeKey])
                let mod = vals?.contentModificationDate ?? Date()
                if mod < cutoff {
                    let size = Int64(vals?.fileSize ?? 0)
                    if size > 0 {
                        installerItems.append(JunkItem(
                            name: child.lastPathComponent,
                            url: child,
                            sizeBytes: size,
                            category: .oldInstallers,
                            isSelected: true,
                            isInsideTrash: false
                        ))
                    }
                }
            }
        }

        // 5. Developer Caches
        let devPaths: [(String, URL)] = [
            ("Xcode DerivedData", home.appendingPathComponent("Library/Developer/Xcode/DerivedData")),
            ("Simulateurs iOS (Caches)", home.appendingPathComponent("Library/Developer/CoreSimulator/Caches")),
            ("Homebrew Cache", home.appendingPathComponent("Library/Caches/Homebrew")),
            ("npm Cache", home.appendingPathComponent(".npm/_cacache")),
            ("pip Cache", home.appendingPathComponent(".cache/pip")),
            ("uv Cache", home.appendingPathComponent(".cache/uv")),
            ("Cargo Registry Cache", home.appendingPathComponent(".cargo/registry/cache")),
        ]
        var devItems: [JunkItem] = []
        for (label, url) in devPaths where fm.fileExists(atPath: url.path) {
            let size = DiskInfoService.directorySize(url: url)
            if size >= 1024 * 1024 {
                devItems.append(JunkItem(
                    name: label,
                    url: url,
                    sizeBytes: size,
                    category: .developerCaches,
                    isSelected: false,
                    isInsideTrash: false
                ))
            }
        }

        // 6. Browser Caches
        let browserPaths: [(String, URL)] = [
            ("Google Chrome (Cache)", home.appendingPathComponent("Library/Caches/Google/Chrome")),
            ("Brave Browser (Cache)", home.appendingPathComponent("Library/Caches/BraveSoftware/Brave-Browser")),
            ("Arc (Cache)", home.appendingPathComponent("Library/Caches/company.thebrowser.Browser")),
            ("Microsoft Edge (Cache)", home.appendingPathComponent("Library/Caches/Microsoft Edge")),
            ("Firefox (Cache)", home.appendingPathComponent("Library/Caches/Firefox")),
        ]
        var browserItems: [JunkItem] = []
        for (label, url) in browserPaths where fm.fileExists(atPath: url.path) {
            let size = DiskInfoService.directorySize(url: url)
            if size >= 1024 * 1024 {
                browserItems.append(JunkItem(
                    name: label,
                    url: url,
                    sizeBytes: size,
                    category: .browserCaches,
                    isSelected: true,
                    isInsideTrash: false
                ))
            }
        }

        // 7. Mail Downloads
        var mailItems: [JunkItem] = []
        let mailDir = home.appendingPathComponent("Library/Containers/com.apple.mail/Data/Library/Mail Downloads")
        if fm.fileExists(atPath: mailDir.path) {
            let size = DiskInfoService.directorySize(url: mailDir)
            if size >= 512 * 1024 {
                mailItems.append(JunkItem(
                    name: "Téléchargements Apple Mail",
                    url: mailDir,
                    sizeBytes: size,
                    category: .mailDownloads,
                    isSelected: false,
                    isInsideTrash: false
                ))
            }
        }

        let groups = [
            JunkCategoryGroup(kind: .appCaches, items: appCacheItems.sorted { $0.sizeBytes > $1.sizeBytes }),
            JunkCategoryGroup(kind: .browserCaches, items: browserItems.sorted { $0.sizeBytes > $1.sizeBytes }),
            JunkCategoryGroup(kind: .logsAndCrashes, items: logItems.sorted { $0.sizeBytes > $1.sizeBytes }),
            JunkCategoryGroup(kind: .oldInstallers, items: installerItems.sorted { $0.sizeBytes > $1.sizeBytes }),
            JunkCategoryGroup(kind: .developerCaches, items: devItems.sorted { $0.sizeBytes > $1.sizeBytes }),
            JunkCategoryGroup(kind: .trash, items: trashItems.sorted { $0.sizeBytes > $1.sizeBytes }),
            JunkCategoryGroup(kind: .mailDownloads, items: mailItems),
        ]
        return groups.filter { !$0.items.isEmpty }
    }

    private nonisolated static func classifyFileKind(url: URL) -> LargeFileKind {
        let ext = url.pathExtension.lowercased()
        if ["mp4", "mov", "mkv", "avi", "webm", "m4v"].contains(ext) { return .video }
        if ["dmg", "iso", "img", "pkg"].contains(ext) { return .diskImage }
        if ["zip", "tar", "gz", "7z", "rar", "xz"].contains(ext) { return .archive }
        if ["pdf", "pages", "key", "numbers", "docx", "xlsx", "pptx"].contains(ext) { return .document }
        return .other
    }

    private nonisolated static func partialHash(url: URL, fileSize: Int64) -> String? {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        let head = (try? handle.read(upToCount: 8192)) ?? Data()
        var combined = head
        if fileSize > 16384 {
            try? handle.seek(toOffset: UInt64(fileSize - 8192))
            if let tail = try? handle.read(upToCount: 8192) {
                combined.append(tail)
            }
        }
        return Formatting.sha256Hex(of: combined)
    }
}
