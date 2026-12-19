import Foundation
import IOKit

enum BatteryMonitor {
    static func sample() -> BatterySample {
        let matching = IOServiceMatching("AppleSmartBattery")
        let service = IOServiceGetMatchingService(kIOMainPortDefault, matching)
        guard service != IO_OBJECT_NULL else {
            return .unavailable
        }
        defer { IOObjectRelease(service) }

        var propsCF: Unmanaged<CFMutableDictionary>?
        let kr = IORegistryEntryCreateCFProperties(service, &propsCF, kCFAllocatorDefault, 0)
        guard kr == KERN_SUCCESS, let props = propsCF?.takeRetainedValue() as? [String: Any] else {
            return .unavailable
        }

        let batteryData = props["BatteryData"] as? [String: Any] ?? [:]
        let telemetry = props["PowerTelemetryData"] as? [String: Any] ?? [:]

        let currentCapacity = (props["CurrentCapacity"] as? Int)
            ?? (batteryData["CurrentCapacity"] as? Int)
            ?? 0
        let isCharging = (props["IsCharging"] as? Bool) ?? false
        let externalConnected = (props["ExternalConnected"] as? Bool) ?? false
        let cycleCount = (props["CycleCount"] as? Int) ?? 0
        let designCycleCount = (props["DesignCycleCount9C"] as? Int) ?? 1000

        let designCapacity = (batteryData["DesignCapacity"] as? Int)
            ?? (props["DesignCapacity"] as? Int)
            ?? 0
        let rawMaxCapacity = (batteryData["AppleRawMaxCapacity"] as? Int)
            ?? (batteryData["FullChargeCapacity"] as? Int)
            ?? (props["AppleRawMaxCapacity"] as? Int)
            ?? designCapacity

        let healthPercent: Double
        if designCapacity > 0 && rawMaxCapacity > 0 {
            healthPercent = min(100.0, Double(rawMaxCapacity) / Double(designCapacity) * 100.0)
        } else {
            healthPercent = 100.0
        }

        let voltageMv = (props["AppleRawBatteryVoltage"] as? Int) ?? (props["Voltage"] as? Int) ?? 0
        let rawAmperage = props["InstantAmperage"] as? UInt64 ?? 0
        let signedAmperageMa = Int64(bitPattern: rawAmperage)

        let powerWatts: Double
        if let sysLoadMw = telemetry["SystemLoad"] as? Int, sysLoadMw > 0 {
            powerWatts = Double(sysLoadMw) / 1000.0
        } else if voltageMv > 0 {
            powerWatts = abs(Double(voltageMv) * Double(signedAmperageMa)) / 1_000_000.0
        } else {
            powerWatts = 0
        }

        var tempCelsius: Double?
        if let rawDataTemp = (batteryData["Temperature"] as? Int) ?? (batteryData["VirtualTemperature"] as? Int),
           (100...9500).contains(rawDataTemp) {
            tempCelsius = Double(rawDataTemp) / 100.0
        } else if let rawTemp = props["Temperature"] as? Int, rawTemp > 0 {
            if (27315...36000).contains(rawTemp) {
                tempCelsius = (Double(rawTemp) / 100.0) - 273.15
            } else if (2731...3600).contains(rawTemp) {
                tempCelsius = (Double(rawTemp) / 10.0) - 273.15
            } else if (100...9500).contains(rawTemp) {
                tempCelsius = Double(rawTemp) / 100.0
            }
        }

        let avgTimeToEmpty = (batteryData["AvgTimeToEmpty"] as? Int)
            ?? (props["AvgTimeToEmpty"] as? Int)
            ?? 0
        let timeRemaining = (avgTimeToEmpty > 0 && avgTimeToEmpty < 6000) ? avgTimeToEmpty : 0

        return BatterySample(
            isPresent: true,
            chargePercent: max(0, min(100, currentCapacity)),
            isCharging: isCharging,
            externalConnected: externalConnected,
            cycleCount: cycleCount,
            designCycleCount: designCycleCount,
            healthPercent: healthPercent,
            designCapacityMah: designCapacity,
            currentMaxCapacityMah: rawMaxCapacity,
            powerWatts: powerWatts,
            temperatureCelsius: tempCelsius,
            timeRemainingMinutes: timeRemaining
        )
    }
}
