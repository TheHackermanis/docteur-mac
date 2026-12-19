import SwiftUI

struct MenuBarLabelView: View {
    @Environment(AppState.self) private var appState

    var body: some View {
        HStack(spacing: 5) {
            Image(systemName: iconName)
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(iconTint)

            if !stripText.isEmpty {
                Text(stripText)
                    .font(.caption.monospacedDigit().weight(.medium))
            }
        }
    }

    private var iconName: String {
        if !appState.antivirus.detections.isEmpty {
            return "exclamationmark.shield.fill"
        }
        return appState.realtimeShield.isActive ? "stethoscope" : "shield.slash"
    }

    private var iconTint: Color {
        if !appState.antivirus.detections.isEmpty {
            return DoctorPalette.crimson
        }
        if appState.healthSeverity == .warning {
            return DoctorPalette.amber
        }
        return .primary
    }

    private var stripText: String {
        var parts: [String] = []
        let order: [MenuBarStripMetric] = [.cpu, .ram, .battery, .disk, .network, .shield]
        for metric in order where appState.enabledStripMetrics.contains(metric) {
            switch metric {
            case .cpu:
                parts.append("CPU \(Int(appState.systemAnalyst.cpu.totalUsagePercent.rounded()))%")
            case .ram:
                parts.append("RAM \(Int(appState.systemAnalyst.memory.usedPercent.rounded()))%")
            case .battery:
                if appState.systemAnalyst.battery.isPresent {
                    parts.append("\(appState.systemAnalyst.battery.chargePercent)%")
                }
            case .disk:
                parts.append(Formatting.bytes(appState.junkCleaner.diskSummary.availableBytes))
            case .network:
                parts.append("↓\(Formatting.bytesPerSecond(appState.networkDoctor.throughput.downloadBytesPerSec))")
            case .shield:
                parts.append(appState.realtimeShield.isActive ? "OK" : "Off")
            }
        }
        return parts.joined(separator: " · ")
    }
}
