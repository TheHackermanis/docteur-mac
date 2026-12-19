import AppKit
import Foundation

@MainActor
@Observable
final class AntivirusEngine {
    private(set) var isScanning = false
    private(set) var currentMode: AntivirusScanMode = .quick
    private(set) var scannedFiles = 0
    private(set) var totalDiscoveredFiles = 0
    private(set) var currentFilePath = ""
    private(set) var filesPerSecond: Double = 0
    private(set) var elapsedSeconds: Double = 0
    private(set) var detections: [ThreatDetection] = []
    private(set) var persistenceEntries: [PersistenceEntry] = []
    private(set) var history: [ScanHistoryEntry] = []
    private(set) var lastScanDate: Date?

    private(set) var yaraLoaded = false
    private(set) var xprotectVersion = "—"
    private(set) var xprotectRuleCount = 0
    private(set) var customRuleCount = 0

    let yaraEngine: YARAEngine
    let quarantine: QuarantineManager
    let shield: RealtimeShield

    private var activeScanTask: Task<Void, Never>?
    private let historyKey = "DocteurMac.AntivirusHistory"

    init(quarantine: QuarantineManager, shield: RealtimeShield) {
        self.yaraEngine = YARAEngine(loadSystemXProtect: false)
        self.quarantine = quarantine
        self.shield = shield
        self.shield.attach(engine: self)
        loadHistory()
    }

    func warmUpRules() async {
        guard !yaraLoaded else { return }
        let engine = yaraEngine
        await Task.detached(priority: .utility) {
            engine.loadSystemRules()
        }.value
        xprotectVersion = yaraEngine.xprotectVersion
        xprotectRuleCount = yaraEngine.xprotectRuleCount
        customRuleCount = yaraEngine.customRuleCount
        yaraLoaded = true
    }

    func startScan(mode: AntivirusScanMode, customTargets: [URL] = []) {
        activeScanTask?.cancel()
        currentMode = mode
        isScanning = true
        scannedFiles = 0
        totalDiscoveredFiles = 0
        currentFilePath = ""
        filesPerSecond = 0
        elapsedSeconds = 0
        detections = []

        activeScanTask = Task { [weak self] in
            guard let self else { return }
            await self.warmUpRules()
            let start = Date()

            if mode == .persistence {
                self.currentFilePath = "Audit des LaunchAgents, shell et extensions..."
                let entries = await PersistenceAuditor.auditAll(yaraEngine: self.yaraEngine)
                if !Task.isCancelled {
                    self.persistenceEntries = entries
                    self.lastScanDate = Date()
                    self.elapsedSeconds = Date().timeIntervalSince(start)
                    self.recordHistory(
                        modeTitle: mode.title,
                        scannedCount: entries.count,
                        threatCount: entries.filter { $0.riskSeverity >= .warning }.count,
                        duration: self.elapsedSeconds
                    )
                }
                self.isScanning = false
                return
            }

            let roots = self.targetRoots(for: mode, customTargets: customTargets)
            self.currentFilePath = "Énumération des fichiers et processus actifs..."
            let runningExecutableURLs = (mode == .quick || mode == .full) ? Self.collectRunningExecutableURLs() : []
            let files = await Task.detached(priority: .userInitiated) {
                var list = Self.enumerateFiles(in: roots, maxDepth: mode == .full ? 9 : 6)
                var seen = Set(list.map(\.path))
                for url in runningExecutableURLs where !seen.contains(url.path) {
                    seen.insert(url.path)
                    list.append(url)
                }
                return list
            }.value

            if Task.isCancelled {
                self.isScanning = false
                return
            }

            self.totalDiscoveredFiles = files.count
            let exclusions = self.quarantine.exclusions
            let vaultPath = self.quarantine.vaultDirectory.path
            let engine = self.yaraEngine
            let maxWorkers = max(2, min(8, ProcessInfo.processInfo.activeProcessorCount))

            await withTaskGroup(of: (URL, ThreatDetection?).self) { group in
                var iterator = files.makeIterator()
                for _ in 0..<maxWorkers {
                    if let next = iterator.next() {
                        group.addTask {
                            let threat = Self.analyzeFile(
                                url: next,
                                yaraEngine: engine,
                                exclusions: exclusions,
                                vaultPath: vaultPath
                            )
                            return (next, threat)
                        }
                    }
                }

                for await (url, threat) in group {
                    if Task.isCancelled {
                        group.cancelAll()
                        break
                    }
                    self.scannedFiles += 1
                    self.currentFilePath = url.path
                    let elapsed = max(0.05, Date().timeIntervalSince(start))
                    self.elapsedSeconds = elapsed
                    self.filesPerSecond = Double(self.scannedFiles) / elapsed
                    if let threat {
                        self.detections.append(threat)
                    }
                    if let next = iterator.next() {
                        group.addTask {
                            let nextThreat = Self.analyzeFile(
                                url: next,
                                yaraEngine: engine,
                                exclusions: exclusions,
                                vaultPath: vaultPath
                            )
                            return (next, nextThreat)
                        }
                    }
                }
            }

            // Also refresh persistence entries during Quick & Full scans
            if !Task.isCancelled && (mode == .quick || mode == .full) {
                self.persistenceEntries = await PersistenceAuditor.auditAll(yaraEngine: self.yaraEngine)
            }

            if !Task.isCancelled {
                self.lastScanDate = Date()
                self.elapsedSeconds = Date().timeIntervalSince(start)
                self.recordHistory(
                    modeTitle: mode.title,
                    scannedCount: self.scannedFiles,
                    threatCount: self.detections.count,
                    duration: self.elapsedSeconds
                )
            }
            self.isScanning = false
        }
    }

    func cancelScan() {
        activeScanTask?.cancel()
        activeScanTask = nil
        isScanning = false
    }

    func refreshPersistenceOnly() async {
        await warmUpRules()
        persistenceEntries = await PersistenceAuditor.auditAll(yaraEngine: yaraEngine)
    }

    func scanSingleFile(url: URL) async -> ThreatDetection? {
        await warmUpRules()
        let exclusions = quarantine.exclusions
        let vaultPath = quarantine.vaultDirectory.path
        let engine = yaraEngine
        return await Task.detached(priority: .utility) {
            Self.analyzeFile(url: url, yaraEngine: engine, exclusions: exclusions, vaultPath: vaultPath)
        }.value
    }

    func recordRealtimeDetection(_ threat: ThreatDetection) {
        if !detections.contains(where: { $0.fileURL == threat.fileURL && $0.sha256 == threat.sha256 }) {
            detections.insert(threat, at: 0)
        }
    }

    func quarantineDetection(_ threat: ThreatDetection) throws {
        _ = try quarantine.quarantine(fileURL: threat.fileURL, threat: threat)
        detections.removeAll { $0.id == threat.id }
    }

    func excludeDetection(_ threat: ThreatDetection) {
        quarantine.addExclusion(
            path: threat.fileURL.path,
            sha256: threat.sha256,
            reason: "Exclu par l'utilisateur (\(threat.threatName))"
        )
        detections.removeAll { $0.id == threat.id }
    }

    func runEICARSelfTest() async {
        await warmUpRules()
        let testURL = URL(fileURLWithPath: "/tmp/docteur-mac-eicar-test.txt")
        let eicarData = Data(ThreatDatabase.eicarSignature.utf8)
        try? eicarData.write(to: testURL, options: .atomic)
        if let threat = await scanSingleFile(url: testURL) {
            detections.removeAll { $0.fileURL == testURL }
            detections.insert(threat, at: 0)
        }
    }

    // MARK: - Internal scanning helpers

    private func targetRoots(for mode: AntivirusScanMode, customTargets: [URL]) -> [URL] {
        let home = FileManager.default.homeDirectoryForCurrentUser
        switch mode {
        case .quick:
            return [
                home.appendingPathComponent("Downloads"),
                home.appendingPathComponent("Desktop"),
                home.appendingPathComponent("Library/LaunchAgents"),
                URL(fileURLWithPath: "/Library/LaunchAgents"),
                URL(fileURLWithPath: "/Library/LaunchDaemons"),
                URL(fileURLWithPath: "/tmp"),
            ]
        case .full:
            return [
                URL(fileURLWithPath: "/Applications"),
                home.appendingPathComponent("Applications"),
                home.appendingPathComponent("Downloads"),
                home.appendingPathComponent("Desktop"),
                home.appendingPathComponent("Documents"),
                home.appendingPathComponent("Library/LaunchAgents"),
                home.appendingPathComponent("Library/Application Support"),
                URL(fileURLWithPath: "/Library/LaunchAgents"),
                URL(fileURLWithPath: "/Library/LaunchDaemons"),
                URL(fileURLWithPath: "/tmp"),
            ]
        case .persistence:
            return []
        case .custom:
            return customTargets
        }
    }

    private nonisolated static func collectRunningExecutableURLs() -> [URL] {
        var urls: [URL] = []
        for app in NSWorkspace.shared.runningApplications {
            guard let execURL = app.executableURL else { continue }
            let path = execURL.path
            if path.hasPrefix("/System/") || path.contains("Docteur Mac.app") { continue }
            urls.append(execURL)
        }
        return urls
    }

    private nonisolated static func enumerateFiles(in roots: [URL], maxDepth: Int) -> [URL] {
        let fm = FileManager.default
        var collected: [URL] = []
        let keys: [URLResourceKey] = [.isRegularFileKey, .isDirectoryKey, .isSymbolicLinkKey, .fileSizeKey]

        for root in roots {
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: root.path, isDirectory: &isDir) else { continue }
            if !isDir.boolValue {
                collected.append(root)
                continue
            }

            guard let enumerator = fm.enumerator(
                at: root,
                includingPropertiesForKeys: keys,
                options: [.skipsPackageDescendants]
            ) else { continue }

            while let item = enumerator.nextObject() as? URL {
                if enumerator.level > maxDepth {
                    enumerator.skipDescendants()
                    continue
                }
                if item.path.contains("Docteur Mac.app") || item.path.contains("DocteurMac/Quarantine") {
                    enumerator.skipDescendants()
                    continue
                }
                guard let values = try? item.resourceValues(forKeys: Set(keys)),
                      values.isSymbolicLink != true else { continue }

                if item.pathExtension == "app" {
                    // Scan main executable inside .app bundle
                    if let bundle = Bundle(url: item), let execURL = bundle.executableURL {
                        collected.append(execURL)
                    }
                    continue
                }

                if values.isRegularFile == true {
                    let size = Int64(values.fileSize ?? 0)
                    if size > 0 && size <= 64 * 1024 * 1024 {
                        collected.append(item)
                    }
                }
            }
        }
        return collected
    }

    private nonisolated static func analyzeFile(
        url: URL,
        yaraEngine: YARAEngine,
        exclusions: [ExclusionRule],
        vaultPath: String
    ) -> ThreatDetection? {
        let path = url.path
        if path.hasPrefix(vaultPath) || path.contains("Docteur Mac.app") {
            return nil
        }

        for rule in exclusions {
            if let rulePath = rule.path, path == rulePath || path.hasPrefix(rulePath + "/") {
                return nil
            }
        }

        guard let attrs = try? FileManager.default.attributesOfItem(atPath: path),
              let fileSize = attrs[.size] as? Int64,
              fileSize > 0 else {
            return nil
        }

        // Read up to 16 MB for signature/YARA scanning
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        let readLimit = min(Int(fileSize), 16 * 1024 * 1024)
        guard let data = try? handle.read(upToCount: readLimit), !data.isEmpty else {
            try? handle.close()
            return nil
        }
        try? handle.close()

        let sha256: String
        if fileSize <= Int64(readLimit) {
            sha256 = Formatting.sha256Hex(of: data)
        } else {
            sha256 = Formatting.sha256Hex(ofFileAt: url) ?? Formatting.sha256Hex(of: data)
        }
        if exclusions.contains(where: { $0.sha256 == sha256 }) {
            return nil
        }

        let fileKind = YARAFileKind.detect(data: data, url: url)
        let isMachO = fileKind == .macho

        // 1. Heuristic & Known-Hash Database
        let heuristicMatches = ThreatDatabase.evaluate(fileURL: url, data: data, sha256: sha256, isMachO: isMachO)
        if let top = heuristicMatches.first {
            let sig = isMachO ? CodeSignatureVerifier.verify(url: url) : .notApplicable
            return ThreatDetection(
                fileURL: url,
                threatName: top.threatName,
                category: top.category,
                engine: top.engine,
                severity: top.severity,
                sha256: sha256,
                fileSize: fileSize,
                matchedIndicators: top.indicators,
                signatureStatus: sig,
                isQuarantinedAttribute: CodeSignatureVerifier.hasQuarantineAttribute(url: url),
                explanation: top.explanation
            )
        }

        // 2. Native YARA + Apple XProtect Rules (including O(1) SHA-256 index)
        let yaraHits = yaraEngine.scan(data: data, fileKind: fileKind, fileSize: fileSize, sha256: sha256)
        if let first = yaraHits.first {
            let sig = isMachO ? CodeSignatureVerifier.verify(url: url) : .notApplicable
            return ThreatDetection(
                fileURL: url,
                threatName: first.description,
                category: "Signature \(first.source)",
                engine: first.source,
                severity: .critical,
                sha256: sha256,
                fileSize: fileSize,
                matchedIndicators: first.matchedStrings.isEmpty ? [first.ruleName] : first.matchedStrings,
                signatureStatus: sig,
                isQuarantinedAttribute: CodeSignatureVerifier.hasQuarantineAttribute(url: url),
                explanation: "Correspondance avec la règle \(first.ruleName) (\(first.source))."
            )
        }

        // 3. Tampered or unsigned quarantined executable in risky folders
        if isMachO {
            let sig = CodeSignatureVerifier.verify(url: url)
            let isQuarantined = CodeSignatureVerifier.hasQuarantineAttribute(url: url)
            if case .invalidOrTampered = sig {
                return ThreatDetection(
                    fileURL: url,
                    threatName: "MacOS.Binary.TamperedSignature",
                    category: "Intégrité compromise",
                    engine: "Security.framework",
                    severity: .critical,
                    sha256: sha256,
                    fileSize: fileSize,
                    matchedIndicators: [sig.label],
                    signatureStatus: sig,
                    isQuarantinedAttribute: isQuarantined,
                    explanation: "Ce binaire a été modifié après sa signature cryptographique."
                )
            }
            if sig == .unsigned && isQuarantined &&
                (path.contains("/Downloads/") || path.contains("/Desktop/") || path.hasPrefix("/tmp/") || path.hasPrefix("/private/tmp/")) {
                return ThreatDetection(
                    fileURL: url,
                    threatName: "MacOS.Unsigned.QuarantinedBinary",
                    category: "Exécutable non signé",
                    engine: "Security.framework",
                    severity: .warning,
                    sha256: sha256,
                    fileSize: fileSize,
                    matchedIndicators: ["Binaire Mach-O non signé", "Attribut com.apple.quarantine présent"],
                    signatureStatus: sig,
                    isQuarantinedAttribute: true,
                    explanation: "Exécutable non signé téléchargé depuis Internet. Vérifiez sa provenance avant exécution."
                )
            }
        }

        return nil
    }

    private func recordHistory(modeTitle: String, scannedCount: Int, threatCount: Int, duration: Double) {
        let entry = ScanHistoryEntry(
            id: UUID(),
            date: Date(),
            modeTitle: modeTitle,
            scannedCount: scannedCount,
            threatCount: threatCount,
            durationSeconds: duration
        )
        history.insert(entry, at: 0)
        if history.count > 25 {
            history.removeLast(history.count - 25)
        }
        if let data = try? JSONEncoder().encode(history) {
            UserDefaults.standard.set(data, forKey: historyKey)
        }
    }

    private func loadHistory() {
        if let data = UserDefaults.standard.data(forKey: historyKey),
           let decoded = try? JSONDecoder().decode([ScanHistoryEntry].self, from: data) {
            history = decoded
        }
    }
}
