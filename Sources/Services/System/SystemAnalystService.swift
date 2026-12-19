import Foundation

@MainActor
@Observable
final class SystemAnalystService {
    private(set) var cpu = CPUSample.empty
    private(set) var memory = MemorySample.empty
    private(set) var battery = BatterySample.unavailable
    private(set) var thermalState: ProcessInfo.ThermalState = .nominal
    private(set) var processes: [ProcessEntry] = []
    private(set) var appGroups: [AppGroupEntry] = []

    private(set) var cpuHistory: [TelemetryPoint] = []
    private(set) var memoryHistory: [TelemetryPoint] = []
    private(set) var batteryWattsHistory: [TelemetryPoint] = []

    private(set) var verdict = BottleneckVerdict(
        severity: .safe,
        headline: "Analyse du système en cours…",
        explanation: "Collecte des premières mesures CPU, mémoire et batterie.",
        primaryCulpritName: nil,
        primaryCulpritPID: nil,
        primaryCulpritBundleID: nil
    )

    private let cpuMonitor = CPUMonitor()
    private var samplingTask: Task<Void, Never>?
    var refreshIntervalSeconds: Double = 2.0

    func startMonitoring() {
        guard samplingTask == nil else { return }
        samplingTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { break }
                await self.refreshNow()
                let interval = max(1.0, self.refreshIntervalSeconds)
                try? await Task.sleep(for: .seconds(interval))
            }
        }
    }

    func stopMonitoring() {
        samplingTask?.cancel()
        samplingTask = nil
    }

    func refreshNow() async {
        let cpuMon = cpuMonitor
        async let sysSnap: (CPUSample, MemorySample, BatterySample) = Task.detached(priority: .utility) {
            (cpuMon.sample(), MemoryMonitor.sample(), BatteryMonitor.sample())
        }.value
        async let procSnap = ProcessMonitor.fetchProcesses()

        let (sys, procs) = await (sysSnap, procSnap)
        let now = Date()

        self.cpu = sys.0
        self.memory = sys.1
        self.battery = sys.2
        self.thermalState = ProcessInfo.processInfo.thermalState
        self.processes = procs.processes
        self.appGroups = procs.groups

        appendHistory(&cpuHistory, point: TelemetryPoint(timestamp: now, value: cpu.totalUsagePercent))
        appendHistory(&memoryHistory, point: TelemetryPoint(timestamp: now, value: memory.usedPercent))
        if battery.isPresent {
            appendHistory(&batteryWattsHistory, point: TelemetryPoint(timestamp: now, value: battery.powerWatts))
        }

        self.verdict = computeVerdict()
    }

    private func appendHistory(_ array: inout [TelemetryPoint], point: TelemetryPoint) {
        array.append(point)
        if array.count > 60 {
            array.removeFirst(array.count - 60)
        }
    }

    private func computeVerdict() -> BottleneckVerdict {
        let topCPUGroup = appGroups.max { $0.totalCPUPercent < $1.totalCPUPercent }
        let topMemGroup = appGroups.max { $0.totalMemoryBytes < $1.totalMemoryBytes }

        if thermalState == .serious || thermalState == .critical {
            return BottleneckVerdict(
                severity: .critical,
                headline: "Surchauffe détectée (bridage thermique)",
                explanation: "Le Mac réduit sa fréquence pour refroidir. \(topCPUGroup.map { "\($0.displayName) sollicite le plus le processeur (\(Formatting.percent($0.totalCPUPercent)))." } ?? "")",
                primaryCulpritName: topCPUGroup?.displayName,
                primaryCulpritPID: topCPUGroup?.primaryPID,
                primaryCulpritBundleID: topCPUGroup?.bundleIdentifier
            )
        }

        if memory.pressure == .critical {
            let memName = topMemGroup?.displayName ?? "Une application"
            let memSize = topMemGroup.map { Formatting.memoryBytes($0.totalMemoryBytes) } ?? ""
            return BottleneckVerdict(
                severity: .critical,
                headline: "Saturation mémoire & Swap élevé (\(Formatting.memoryBytes(memory.swapUsedBytes)))",
                explanation: "La RAM est saturée et macOS utilise le SSD comme mémoire d'appoint. \(memName) occupe \(memSize).",
                primaryCulpritName: topMemGroup?.displayName,
                primaryCulpritPID: topMemGroup?.primaryPID,
                primaryCulpritBundleID: topMemGroup?.bundleIdentifier
            )
        }

        if cpu.totalUsagePercent > 78, let culprit = topCPUGroup {
            return BottleneckVerdict(
                severity: .warning,
                headline: "Forte charge processeur (\(Formatting.percent(cpu.totalUsagePercent)))",
                explanation: "\(culprit.displayName) consomme \(Formatting.percent(culprit.totalCPUPercent)) de CPU (\(culprit.processCount) processus).",
                primaryCulpritName: culprit.displayName,
                primaryCulpritPID: culprit.primaryPID,
                primaryCulpritBundleID: culprit.bundleIdentifier
            )
        }

        if battery.isPresent && !battery.externalConnected && battery.powerWatts > 16.0, let culprit = topCPUGroup {
            return BottleneckVerdict(
                severity: .warning,
                headline: "Consommation batterie élevée (\(Formatting.watts(battery.powerWatts)))",
                explanation: "\(culprit.displayName) tire fortement sur l'énergie en ce moment.",
                primaryCulpritName: culprit.displayName,
                primaryCulpritPID: culprit.primaryPID,
                primaryCulpritBundleID: culprit.bundleIdentifier
            )
        }

        if memory.pressure == .elevated {
            return BottleneckVerdict(
                severity: .warning,
                headline: "Pression mémoire modérée",
                explanation: "Swap utilisé : \(Formatting.memoryBytes(memory.swapUsedBytes)). \(topMemGroup.map { "\($0.displayName) est le plus gourmand (\(Formatting.memoryBytes($0.totalMemoryBytes)))." } ?? "")",
                primaryCulpritName: topMemGroup?.displayName,
                primaryCulpritPID: topMemGroup?.primaryPID,
                primaryCulpritBundleID: topMemGroup?.bundleIdentifier
            )
        }

        return BottleneckVerdict(
            severity: .safe,
            headline: "Votre Mac fonctionne de façon fluide",
            explanation: "CPU à \(Formatting.percent(cpu.totalUsagePercent)), pression mémoire \(memory.pressure.rawValue.lowercased())\(battery.isPresent ? ", consommation \(Formatting.watts(battery.powerWatts))" : "").",
            primaryCulpritName: nil,
            primaryCulpritPID: nil,
            primaryCulpritBundleID: nil
        )
    }
}
