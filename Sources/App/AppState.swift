import Foundation
import ServiceManagement
import SwiftUI

@MainActor
@Observable
final class AppState {
    var selectedSection: NavigationSection = .dashboard
    var antivirusTab: AntivirusSubTab = .scan
    var isInspectorPresented = false
    var selectedThreatForInspector: ThreatDetection?
    var selectedProcessForInspector: ProcessEntry?
    var selectedAppForInspector: InstalledAppItem?

    // Menu Bar customization (persisted in UserDefaults)
    var showMenuBarExtra: Bool {
        didSet { UserDefaults.standard.set(showMenuBarExtra, forKey: Keys.showMenuBarExtra) }
    }
    var enabledStripMetrics: Set<MenuBarStripMetric> {
        didSet { saveSet(enabledStripMetrics, forKey: Keys.stripMetrics) }
    }
    var enabledPopoverModules: [MenuBarModule] {
        didSet { saveArray(enabledPopoverModules, forKey: Keys.popoverModules) }
    }
    var realtimeShieldEnabled: Bool {
        didSet {
            UserDefaults.standard.set(realtimeShieldEnabled, forKey: Keys.shieldEnabled)
            if realtimeShieldEnabled {
                realtimeShield.start()
            } else {
                realtimeShield.stop()
            }
        }
    }
    var refreshIntervalSeconds: Double {
        didSet {
            UserDefaults.standard.set(refreshIntervalSeconds, forKey: Keys.refreshInterval)
            systemAnalyst.refreshIntervalSeconds = refreshIntervalSeconds
        }
    }

    // Core services
    let quarantineManager: QuarantineManager
    let realtimeShield: RealtimeShield
    let antivirus: AntivirusEngine
    let securityPosture: SecurityPostureService
    let systemAnalyst: SystemAnalystService
    let junkCleaner: JunkCleanerService
    let appManager: AppManagerService
    let networkDoctor: NetworkDoctorService

    var isRunningFullCheckup = false

    private enum Keys {
        static let showMenuBarExtra = "DocteurMac.ShowMenuBarExtra"
        static let stripMetrics = "DocteurMac.StripMetrics"
        static let popoverModules = "DocteurMac.PopoverModules"
        static let shieldEnabled = "DocteurMac.ShieldEnabled"
        static let refreshInterval = "DocteurMac.RefreshInterval"
    }

    init() {
        let quarantine = QuarantineManager()
        let shield = RealtimeShield()
        self.quarantineManager = quarantine
        self.realtimeShield = shield
        self.antivirus = AntivirusEngine(quarantine: quarantine, shield: shield)
        self.securityPosture = SecurityPostureService()
        self.systemAnalyst = SystemAnalystService()
        self.junkCleaner = JunkCleanerService()
        self.appManager = AppManagerService()
        self.networkDoctor = NetworkDoctorService()

        let defaults = UserDefaults.standard
        if defaults.object(forKey: Keys.showMenuBarExtra) == nil {
            self.showMenuBarExtra = true
        } else {
            self.showMenuBarExtra = defaults.bool(forKey: Keys.showMenuBarExtra)
        }

        if let data = defaults.data(forKey: Keys.stripMetrics),
           let decoded = try? JSONDecoder().decode([MenuBarStripMetric].self, from: data) {
            self.enabledStripMetrics = Set(decoded)
        } else {
            self.enabledStripMetrics = [.cpu, .ram]
        }

        if let data = defaults.data(forKey: Keys.popoverModules),
           let decoded = try? JSONDecoder().decode([MenuBarModule].self, from: data),
           !decoded.isEmpty {
            self.enabledPopoverModules = decoded
        } else {
            self.enabledPopoverModules = MenuBarModule.allCases
        }

        if defaults.object(forKey: Keys.shieldEnabled) == nil {
            self.realtimeShieldEnabled = true
        } else {
            self.realtimeShieldEnabled = defaults.bool(forKey: Keys.shieldEnabled)
        }

        let savedInterval = defaults.double(forKey: Keys.refreshInterval)
        self.refreshIntervalSeconds = savedInterval >= 1.0 ? savedInterval : 2.0
        self.systemAnalyst.refreshIntervalSeconds = self.refreshIntervalSeconds
    }

    func bootstrap() async {
        systemAnalyst.startMonitoring()
        networkDoctor.startMonitoring()
        if realtimeShieldEnabled {
            realtimeShield.start()
        }
        async let rulesTask: Void = antivirus.warmUpRules()
        async let postureTask: Void = securityPosture.refresh()
        async let diskTask: Void = junkCleaner.refreshDiskOnly()
        _ = await (rulesTask, postureTask, diskTask)
    }

    func runFullCheckup() async {
        guard !isRunningFullCheckup else { return }
        isRunningFullCheckup = true
        defer { isRunningFullCheckup = false }

        antivirus.startScan(mode: .quick)
        async let postureTask: Void = securityPosture.refresh()
        async let junkTask: Void = junkCleaner.scanJunk()
        async let sysTask: Void = systemAnalyst.refreshNow()
        _ = await (postureTask, junkTask, sysTask)
    }

    // MARK: - Overall Health Score (0...100)

    var healthScore: Int {
        var score = 100
        let criticalThreats = antivirus.detections.filter { $0.severity == .critical }.count
        let warningThreats = antivirus.detections.filter { $0.severity == .warning }.count
        score -= min(50, criticalThreats * 25 + warningThreats * 10)

        let disabledCriticalPosture = securityPosture.items.filter { !$0.isEnabled && $0.severity == .critical }.count
        let disabledWarnPosture = securityPosture.items.filter { !$0.isEnabled && $0.severity == .warning }.count
        score -= disabledCriticalPosture * 15 + disabledWarnPosture * 5

        switch systemAnalyst.memory.pressure {
        case .critical: score -= 18
        case .elevated: score -= 8
        case .normal: break
        }

        if systemAnalyst.cpu.totalUsagePercent > 85 { score -= 10 }
        if systemAnalyst.battery.isPresent && systemAnalyst.battery.healthPercent < 80 { score -= 8 }
        if junkCleaner.totalJunkBytes > 5 * 1024 * 1024 * 1024 { score -= 5 }

        return max(0, min(100, score))
    }

    var healthSeverity: Severity {
        if !antivirus.detections.isEmpty || healthScore < 60 { return .critical }
        if healthScore < 85 { return .warning }
        return .safe
    }

    // MARK: - Menu Bar Helpers

    func toggleStripMetric(_ metric: MenuBarStripMetric) {
        if enabledStripMetrics.contains(metric) {
            enabledStripMetrics.remove(metric)
        } else {
            enabledStripMetrics.insert(metric)
        }
    }

    func togglePopoverModule(_ module: MenuBarModule) {
        if let idx = enabledPopoverModules.firstIndex(of: module) {
            enabledPopoverModules.remove(at: idx)
        } else {
            enabledPopoverModules.append(module)
        }
    }

    func movePopoverModule(_ module: MenuBarModule, direction: Int) {
        guard let idx = enabledPopoverModules.firstIndex(of: module) else { return }
        let target = idx + direction
        guard target >= 0 && target < enabledPopoverModules.count else { return }
        enabledPopoverModules.swapAt(idx, target)
    }

    var launchAtLoginEnabled: Bool {
        SMAppService.mainApp.status == .enabled
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
        } catch {}
    }

    func generateDiagnosticReport() -> String {
        var lines: [String] = []
        lines.append("# Bilan Docteur Mac")
        lines.append("Date : \(Formatting.shortDate(Date()))")
        lines.append("Score de santé : \(healthScore) / 100")
        lines.append("Machine : \(systemAnalyst.cpu.brandString) · \(Formatting.memoryBytes(systemAnalyst.memory.totalBytes)) RAM · En ligne depuis \(Formatting.uptime(seconds: systemAnalyst.cpu.uptimeSeconds))")
        lines.append("")
        lines.append("## Antivirus & Sécurité")
        lines.append("- Bouclier temps réel : \(realtimeShield.isActive ? "Actif" : "Désactivé")")
        lines.append("- Signatures Apple XProtect : v\(antivirus.xprotectVersion) (\(antivirus.xprotectRuleCount) règles + \(antivirus.customRuleCount) règles Docteur Mac)")
        lines.append("- Menaces actives : \(antivirus.detections.count)")
        for d in antivirus.detections {
            lines.append("  - [\(d.severity.label)] \(d.threatName) — \(d.fileURL.path) (SHA-256: \(d.sha256))")
        }
        for p in securityPosture.items {
            lines.append("- \(p.title) : \(p.statusText)")
        }
        lines.append("")
        lines.append("## Système & Batterie")
        lines.append("- Verdict : \(systemAnalyst.verdict.headline) — \(systemAnalyst.verdict.explanation)")
        lines.append("- CPU : \(Formatting.percent(systemAnalyst.cpu.totalUsagePercent)) (Load \(String(format: "%.2f", systemAnalyst.cpu.loadAverage1m)))")
        lines.append("- RAM : \(Formatting.memoryBytes(systemAnalyst.memory.usedBytes)) / \(Formatting.memoryBytes(systemAnalyst.memory.totalBytes)) (Swap \(Formatting.memoryBytes(systemAnalyst.memory.swapUsedBytes)))")
        if systemAnalyst.battery.isPresent {
            lines.append("- Batterie : \(systemAnalyst.battery.chargePercent)% · Santé \(Formatting.percent(systemAnalyst.battery.healthPercent)) · \(systemAnalyst.battery.cycleCount) cycles · \(Formatting.watts(systemAnalyst.battery.powerWatts))")
        }
        lines.append("")
        lines.append("## Stockage")
        lines.append("- Disponible : \(Formatting.bytes(junkCleaner.diskSummary.availableBytes)) / \(Formatting.bytes(junkCleaner.diskSummary.totalBytes))")
        lines.append("- Fichiers inutiles repérés : \(Formatting.bytes(junkCleaner.totalJunkBytes))")
        return lines.joined(separator: "\n")
    }

    private func saveSet<T: Codable>(_ set: Set<T>, forKey key: String) {
        if let data = try? JSONEncoder().encode(Array(set)) {
            UserDefaults.standard.set(data, forKey: key)
        }
    }

    private func saveArray<T: Codable>(_ array: [T], forKey key: String) {
        if let data = try? JSONEncoder().encode(array) {
            UserDefaults.standard.set(data, forKey: key)
        }
    }
}
