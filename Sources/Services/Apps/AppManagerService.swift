import Foundation

@MainActor
@Observable
final class AppManagerService {
    private(set) var installedApps: [InstalledAppItem] = []
    private(set) var orphans: [OrphanLeftoverItem] = []
    private(set) var startupItems: [StartupItem] = []
    private(set) var isScanning = false
    private(set) var lastActionMessage: String?

    func scanAll() async {
        guard !isScanning else { return }
        isScanning = true
        lastActionMessage = nil
        defer { isScanning = false }

        async let appsTask = Task.detached(priority: .userInitiated) {
            Self.collectInstalledApps()
        }.value
        async let startupTask = Task.detached(priority: .userInitiated) {
            Self.collectStartupItems()
        }.value

        let (apps, startups) = await (appsTask, startupTask)
        installedApps = apps
        startupItems = startups
        orphans = await Task.detached(priority: .utility) {
            Self.collectOrphans(installedApps: apps)
        }.value
    }

    func toggleAssociatedFile(appID: String, fileID: UUID, selected: Bool) {
        guard let aIdx = installedApps.firstIndex(where: { $0.id == appID }),
              let fIdx = installedApps[aIdx].associatedFiles.firstIndex(where: { $0.id == fileID }) else { return }
        installedApps[aIdx].associatedFiles[fIdx].isSelected = selected
    }

    func uninstallApp(_ app: InstalledAppItem) async {
        let fm = FileManager.default
        var reclaimed: Int64 = 0
        var removedCount = 0

        if (try? fm.trashItem(at: app.appURL, resultingItemURL: nil)) != nil {
            reclaimed += app.appSizeBytes
            removedCount += 1
        }
        for file in app.associatedFiles where file.isSelected {
            if (try? fm.trashItem(at: file.url, resultingItemURL: nil)) != nil {
                reclaimed += file.sizeBytes
                removedCount += 1
            }
        }

        lastActionMessage = "\(app.name) déplacé vers la Corbeille (\(Formatting.bytes(reclaimed)), \(removedCount) éléments)."
        installedApps.removeAll { $0.id == app.id }
    }

    func toggleOrphan(_ orphanID: UUID, selected: Bool) {
        guard let idx = orphans.firstIndex(where: { $0.id == orphanID }) else { return }
        orphans[idx].isSelected = selected
    }

    func cleanSelectedOrphans() async {
        let fm = FileManager.default
        let targets = orphans.filter(\.isSelected)
        var reclaimed: Int64 = 0
        for item in targets {
            if (try? fm.trashItem(at: item.url, resultingItemURL: nil)) != nil {
                reclaimed += item.sizeBytes
            }
        }
        orphans.removeAll { $0.isSelected }
        lastActionMessage = "\(Formatting.bytes(reclaimed)) de résidus déplacés vers la Corbeille."
    }

    func toggleStartupAgent(_ item: StartupItem) async {
        guard item.isUserAgent, let plistURL = item.plistURL else { return }
        let uid = getuid()
        let action = item.isEnabled ? "bootout" : "bootstrap"
        _ = await ShellRunner.run(executable: "/bin/launchctl", arguments: [action, "gui/\(uid)", plistURL.path])

        // Update plist Disabled flag cleanly so state persists across reboots
        if let data = try? Data(contentsOf: plistURL),
           var dict = try? PropertyListSerialization.propertyList(from: data, options: .mutableContainersAndLeaves, format: nil) as? [String: Any] {
            dict["Disabled"] = item.isEnabled
            if let updated = try? PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0) {
                try? updated.write(to: plistURL, options: .atomic)
            }
        }

        if let idx = startupItems.firstIndex(where: { $0.id == item.id }) {
            startupItems[idx].isEnabled.toggle()
        }
    }

    // MARK: - Collectors

    private nonisolated static func collectInstalledApps() -> [InstalledAppItem] {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser
        let roots = [
            URL(fileURLWithPath: "/Applications"),
            home.appendingPathComponent("Applications"),
        ]

        var apps: [InstalledAppItem] = []
        for root in roots {
            guard let items = try? fm.contentsOfDirectory(at: root, includingPropertiesForKeys: nil) else { continue }
            for url in items where url.pathExtension == "app" {
                let bundle = Bundle(url: url)
                let bundleID = bundle?.bundleIdentifier
                let version = (bundle?.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "—"
                let name = (bundle?.infoDictionary?["CFBundleDisplayName"] as? String)
                    ?? (bundle?.infoDictionary?["CFBundleName"] as? String)
                    ?? url.deletingPathExtension().lastPathComponent
                let size = DiskInfoService.directorySize(url: url)
                let sig = CodeSignatureVerifier.verify(url: url)
                let lastOpened = mdItemLastUsedDate(url: url)
                let associated = findAssociatedFiles(name: name, bundleID: bundleID, home: home)

                apps.append(InstalledAppItem(
                    id: url.path,
                    name: name,
                    bundleIdentifier: bundleID,
                    version: version,
                    appURL: url,
                    appSizeBytes: size,
                    lastOpenedDate: lastOpened,
                    signatureStatus: sig,
                    associatedFiles: associated
                ))
            }
        }
        return apps.sorted { $0.appSizeBytes > $1.appSizeBytes }
    }

    private nonisolated static func findAssociatedFiles(name: String, bundleID: String?, home: URL) -> [AppAssociatedFile] {
        let fm = FileManager.default
        let searchPlaces: [(label: String, dir: URL)] = [
            ("Application Support", home.appendingPathComponent("Library/Application Support")),
            ("Caches", home.appendingPathComponent("Library/Caches")),
            ("Préférences", home.appendingPathComponent("Library/Preferences")),
            ("Conteneurs", home.appendingPathComponent("Library/Containers")),
            ("État sauvegardé", home.appendingPathComponent("Library/Saved Application State")),
            ("HTTPStorages", home.appendingPathComponent("Library/HTTPStorages")),
            ("Journaux", home.appendingPathComponent("Library/Logs")),
        ]

        var found: [AppAssociatedFile] = []
        let cleanName = name.lowercased()

        for (label, dir) in searchPlaces {
            guard let children = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) else { continue }
            for child in children {
                let childName = child.lastPathComponent
                let lowerChild = childName.lowercased()
                let matchesBundle = bundleID.map { lowerChild.contains($0.lowercased()) } ?? false
                let matchesName = cleanName.count >= 4 && lowerChild == cleanName
                if matchesBundle || matchesName {
                    let size = DiskInfoService.directorySize(url: child)
                    found.append(AppAssociatedFile(
                        url: child,
                        locationLabel: label,
                        sizeBytes: size,
                        isSelected: true
                    ))
                }
            }
        }
        return found.sorted { $0.sizeBytes > $1.sizeBytes }
    }

    private nonisolated static func collectOrphans(installedApps: [InstalledAppItem]) -> [OrphanLeftoverItem] {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser
        let installedIDs = Set(installedApps.compactMap { $0.bundleIdentifier?.lowercased() })
        let installedNames = Set(installedApps.map { $0.name.lowercased() })

        let places: [(label: String, dir: URL)] = [
            ("Application Support", home.appendingPathComponent("Library/Application Support")),
            ("Caches", home.appendingPathComponent("Library/Caches")),
            ("Conteneurs", home.appendingPathComponent("Library/Containers")),
        ]

        let safePrefixes = ["com.apple.", "apple", "group.com.apple.", "com.docteurmac", "docteurmac", "google", "microsoft", "adobe"]
        var results: [OrphanLeftoverItem] = []

        for (label, dir) in places {
            guard let children = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) else { continue }
            for child in children {
                let folderName = child.lastPathComponent
                let lower = folderName.lowercased()
                // Only inspect reverse-DNS folders to avoid false positives
                guard lower.contains(".") else { continue }
                if safePrefixes.contains(where: { lower.hasPrefix($0) }) { continue }

                let matchesInstalledID = installedIDs.contains { lower == $0 || lower.hasPrefix($0) }
                let matchesName = installedNames.contains { $0.count >= 4 && lower.contains($0) }
                if !matchesInstalledID && !matchesName {
                    let size = DiskInfoService.directorySize(url: child)
                    if size >= 512 * 1024 {
                        results.append(OrphanLeftoverItem(
                            name: folderName,
                            url: child,
                            locationLabel: label,
                            sizeBytes: size,
                            isSelected: true
                        ))
                    }
                }
            }
        }
        return results.sorted { $0.sizeBytes > $1.sizeBytes }
    }

    private nonisolated static func collectStartupItems() -> [StartupItem] {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser
        let dirs: [(label: String, url: URL, isUser: Bool)] = [
            ("Agent Utilisateur", home.appendingPathComponent("Library/LaunchAgents"), true),
            ("Agent Système", URL(fileURLWithPath: "/Library/LaunchAgents"), false),
            ("Daemon Système", URL(fileURLWithPath: "/Library/LaunchDaemons"), false),
        ]

        var items: [StartupItem] = []
        for (sourceLabel, dir, isUser) in dirs {
            guard let files = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) else { continue }
            for file in files where file.pathExtension == "plist" {
                guard let data = try? Data(contentsOf: file),
                      let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else { continue }
                let label = (plist["Label"] as? String) ?? file.deletingPathExtension().lastPathComponent
                let disabled = (plist["Disabled"] as? Bool) ?? false
                let exe = (plist["Program"] as? String) ?? (plist["ProgramArguments"] as? [String])?.first
                let sig = exe.map { CodeSignatureVerifier.verify(url: URL(fileURLWithPath: $0)) } ?? .notApplicable
                items.append(StartupItem(
                    label: label,
                    sourceLabel: sourceLabel,
                    plistURL: file,
                    executablePath: exe,
                    isUserAgent: isUser,
                    isEnabled: !disabled,
                    signatureStatus: sig
                ))
            }
        }
        return items.sorted { $0.label.lowercased() < $1.label.lowercased() }
    }

    private nonisolated static func mdItemLastUsedDate(url: URL) -> Date? {
        guard let item = MDItemCreateWithURL(kCFAllocatorDefault, url as CFURL),
              let date = MDItemCopyAttribute(item, kMDItemLastUsedDate) as? Date else {
            return nil
        }
        return date
    }
}
