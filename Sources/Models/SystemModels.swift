import AppKit
import Foundation

struct CPUSample: Sendable {
    let userPercent: Double
    let systemPercent: Double
    let idlePercent: Double
    let loadAverage1m: Double
    let loadAverage5m: Double
    let loadAverage15m: Double
    let coreCount: Int
    let brandString: String
    let uptimeSeconds: TimeInterval

    var totalUsagePercent: Double {
        min(100, max(0, userPercent + systemPercent))
    }

    static let empty = CPUSample(
        userPercent: 0,
        systemPercent: 0,
        idlePercent: 100,
        loadAverage1m: 0,
        loadAverage5m: 0,
        loadAverage15m: 0,
        coreCount: ProcessInfo.processInfo.activeProcessorCount,
        brandString: "Apple Silicon",
        uptimeSeconds: 0
    )
}

enum MemoryPressureLevel: String, Sendable {
    case normal = "Normale"
    case elevated = "Élevée"
    case critical = "Critique"

    var severity: Severity {
        switch self {
        case .normal: .safe
        case .elevated: .warning
        case .critical: .critical
        }
    }
}

struct MemorySample: Sendable {
    let totalBytes: UInt64
    let appBytes: UInt64
    let wiredBytes: UInt64
    let compressedBytes: UInt64
    let cachedBytes: UInt64
    let freeBytes: UInt64
    let swapUsedBytes: UInt64
    let swapTotalBytes: UInt64
    let pressure: MemoryPressureLevel

    var usedBytes: UInt64 {
        appBytes + wiredBytes + compressedBytes
    }

    var usedFraction: Double {
        guard totalBytes > 0 else { return 0 }
        return min(1.0, Double(usedBytes) / Double(totalBytes))
    }

    var usedPercent: Double {
        usedFraction * 100.0
    }

    static let empty = MemorySample(
        totalBytes: ProcessInfo.processInfo.physicalMemory,
        appBytes: 0,
        wiredBytes: 0,
        compressedBytes: 0,
        cachedBytes: 0,
        freeBytes: ProcessInfo.processInfo.physicalMemory,
        swapUsedBytes: 0,
        swapTotalBytes: 0,
        pressure: .normal
    )
}

struct BatterySample: Sendable {
    let isPresent: Bool
    let chargePercent: Int
    let isCharging: Bool
    let externalConnected: Bool
    let cycleCount: Int
    let designCycleCount: Int
    let healthPercent: Double
    let designCapacityMah: Int
    let currentMaxCapacityMah: Int
    let powerWatts: Double
    let temperatureCelsius: Double?
    let timeRemainingMinutes: Int

    var healthSeverity: Severity {
        if !isPresent { return .safe }
        if healthPercent < 75 { return .critical }
        if healthPercent < 85 { return .warning }
        return .safe
    }

    static let unavailable = BatterySample(
        isPresent: false,
        chargePercent: 100,
        isCharging: false,
        externalConnected: true,
        cycleCount: 0,
        designCycleCount: 1000,
        healthPercent: 100,
        designCapacityMah: 0,
        currentMaxCapacityMah: 0,
        powerWatts: 0,
        temperatureCelsius: nil,
        timeRemainingMinutes: 0
    )
}

struct ProcessEntry: Identifiable, Hashable, Sendable {
    let pid: Int32
    let ppid: Int32
    let name: String
    let executablePath: String
    let bundleIdentifier: String?
    let user: String
    let cpuPercent: Double
    let memoryBytes: UInt64
    let isApp: Bool

    var id: Int32 { pid }

    var energyImpactScore: Double {
        cpuPercent + (Double(memoryBytes) / (1024 * 1024 * 512)) * 2.0
    }
}

struct AppGroupEntry: Identifiable, Hashable, Sendable {
    let id: String
    let displayName: String
    let bundleIdentifier: String?
    let primaryPID: Int32
    let executablePath: String
    let processCount: Int
    let totalCPUPercent: Double
    let totalMemoryBytes: UInt64
    let childPIDs: [Int32]

    var energyImpactScore: Double {
        totalCPUPercent + (Double(totalMemoryBytes) / (1024 * 1024 * 512)) * 2.0
    }
}

struct TelemetryPoint: Identifiable, Sendable {
    let id = UUID()
    let timestamp: Date
    let value: Double
}

struct BottleneckVerdict: Sendable {
    let severity: Severity
    let headline: String
    let explanation: String
    let primaryCulpritName: String?
    let primaryCulpritPID: Int32?
    let primaryCulpritBundleID: String?
}
