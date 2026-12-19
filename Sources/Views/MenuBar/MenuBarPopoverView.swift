import AppKit
import SwiftUI

struct MenuBarPopoverView: View {
    @Environment(AppState.self) private var appState
    let openMainWindow: () -> Void

    @State private var isCustomizing = false

    var body: some View {
        @Bindable var state = appState

        VStack(alignment: .leading, spacing: 0) {
            // Header
            HStack(spacing: 10) {
                StatusDot(severity: appState.healthSeverity, size: 8)
                Text("Docteur Mac")
                    .font(.headline)
                Text("· \(appState.healthScore)/100")
                    .font(.subheadline.monospacedDigit())
                    .foregroundStyle(.secondary)
                Spacer()
                Button(isCustomizing ? "Terminer" : "Personnaliser") {
                    withAnimation(.easeOut(duration: 0.18)) {
                        isCustomizing.toggle()
                    }
                }
                .controlSize(.small)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)

            Divider()

            if isCustomizing {
                customizationPanel
                Divider()
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(Array(appState.enabledPopoverModules.enumerated()), id: \.element.id) { idx, module in
                            moduleView(module)
                                .padding(.horizontal, 14)
                                .padding(.vertical, 10)
                            if idx < appState.enabledPopoverModules.count - 1 {
                                Divider()
                            }
                        }

                        if appState.enabledPopoverModules.isEmpty {
                            Text("Aucun module affiché. Cliquez sur Personnaliser pour choisir vos indicateurs.")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                                .padding(14)
                        }
                    }
                }
                .frame(maxHeight: 420)
                Divider()
            }

            // Footer actions
            HStack {
                Button("Ouvrir Docteur Mac") {
                    openMainWindow()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)

                Spacer()

                SettingsLink {
                    Text("Réglages…")
                }
                .controlSize(.small)

                Button("Quitter") {
                    NSApp.terminate(nil)
                }
                .controlSize(.small)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
        }
        .frame(width: 345)
    }

    @ViewBuilder
    private func moduleView(_ module: MenuBarModule) -> some View {
        @Bindable var state = appState
        switch module {
        case .antivirusShield:
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Label("Bouclier Antivirus", systemImage: "checkmark.shield")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    Toggle("", isOn: $state.realtimeShieldEnabled)
                        .toggleStyle(.switch)
                        .controlSize(.mini)
                        .labelsHidden()
                }
                HStack {
                    StatusDotText(
                        text: appState.antivirus.detections.isEmpty
                            ? (appState.realtimeShield.isActive ? "Protection active · 0 menace" : "Bouclier désactivé")
                            : "\(appState.antivirus.detections.count) menace(s) détectée(s)",
                        severity: !appState.antivirus.detections.isEmpty ? .critical : (appState.realtimeShield.isActive ? .safe : .warning),
                        font: .caption
                    )
                    Spacer()
                    Button("Analyse rapide") {
                        appState.antivirusTab = .scan
                        appState.selectedSection = .antivirus
                        appState.antivirus.startScan(mode: .quick)
                        openMainWindow()
                    }
                    .controlSize(.mini)
                }
            }

        case .cpuAndMemory:
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Label("Processeur & Mémoire", systemImage: "cpu")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    Text("CPU \(Formatting.percent(appState.systemAnalyst.cpu.totalUsagePercent)) · RAM \(Formatting.percent(appState.systemAnalyst.memory.usedPercent))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                InlineMeterBar(
                    fraction: appState.systemAnalyst.memory.usedFraction,
                    tint: appState.systemAnalyst.memory.pressure.severity.color,
                    height: 4
                )
                if let topApp = appState.systemAnalyst.appGroups.first {
                    HStack {
                        Text("Plus gourmand : \(topApp.displayName) (\(Formatting.percent(topApp.totalCPUPercent, decimals: 0)) CPU)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                        Spacer()
                        Button("Quitter") {
                            _ = ProcessMonitor.quitApp(bundleIdentifier: topApp.bundleIdentifier, pid: topApp.primaryPID)
                            Task { await appState.systemAnalyst.refreshNow() }
                        }
                        .controlSize(.mini)
                        Button("Ouvrir") {
                            appState.selectedSection = .system
                            openMainWindow()
                        }
                        .controlSize(.mini)
                    }
                }
            }

        case .battery:
            let batt = appState.systemAnalyst.battery
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Label("Batterie", systemImage: "battery.75percent")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    if batt.isPresent {
                        Text("\(batt.chargePercent) % · \(Formatting.watts(batt.powerWatts))")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    } else {
                        Text("Secteur")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                if batt.isPresent {
                    HStack {
                        Text("Santé \(Formatting.percent(batt.healthPercent)) · \(batt.cycleCount) cycles")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        if batt.timeRemainingMinutes > 0 && !batt.externalConnected {
                            Text(Formatting.duration(minutes: batt.timeRemainingMinutes))
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }

        case .storageCleaner:
            let disk = appState.junkCleaner.diskSummary
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Label("Stockage & Éboueur", systemImage: "internaldrive")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    Text("\(Formatting.bytes(disk.availableBytes)) libre")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                InlineMeterBar(fraction: disk.usedFraction, tint: DoctorPalette.cobalt, height: 4)
                HStack {
                    Text(appState.junkCleaner.totalJunkBytes > 0
                         ? "\(Formatting.bytes(appState.junkCleaner.totalJunkBytes)) nettoyables"
                         : "Espace total : \(Formatting.bytes(disk.totalBytes))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Éboueur") {
                        appState.selectedSection = .cleaner
                        openMainWindow()
                    }
                    .controlSize(.mini)
                }
            }

        case .networkLive:
            let net = appState.networkDoctor.throughput
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Label("Réseau", systemImage: "network")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    Text("↓ \(Formatting.bytesPerSecond(net.downloadBytesPerSec)) · ↑ \(Formatting.bytesPerSecond(net.uploadBytesPerSec))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                HStack {
                    Text("\(appState.networkDoctor.connections.count) connexions TCP · \(net.activeInterface)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Détails") {
                        appState.selectedSection = .network
                        openMainWindow()
                    }
                    .controlSize(.mini)
                }
            }
        }
    }

    private var customizationPanel: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Afficher dans la barre en haut")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)

                ForEach(MenuBarStripMetric.allCases) { metric in
                    Toggle(metric.title, isOn: Binding(
                        get: { appState.enabledStripMetrics.contains(metric) },
                        set: { _ in appState.toggleStripMetric(metric) }
                    ))
                    .controlSize(.small)
                }

                Divider()

                Text("Afficher dans ce menu rapide")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)

                ForEach(MenuBarModule.allCases) { module in
                    Toggle(module.title, isOn: Binding(
                        get: { appState.enabledPopoverModules.contains(module) },
                        set: { _ in appState.togglePopoverModule(module) }
                    ))
                    .controlSize(.small)
                }
            }
            .padding(14)
        }
        .frame(maxHeight: 360)
    }
}
