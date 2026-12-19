import AppKit
import Charts
import SwiftUI

struct SystemAnalystView: View {
    @Environment(AppState.self) private var appState

    enum ProcessViewMode: String, CaseIterable, Identifiable {
        case byApp = "Par application"
        case allProcesses = "Tous les processus"
        var id: String { rawValue }
    }

    @State private var viewMode: ProcessViewMode = .byApp
    @State private var searchText = ""
    @State private var processToForceQuit: (name: String, pid: Int32)?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                verdictStrip
                Divider()
                telemetryRow
                Divider()
                batteryAndThermalRow
                Divider()
                processSection
            }
            .padding(24)
        }
        .searchable(text: $searchText, prompt: "Filtrer un processus ou une app")
        .confirmationDialog(
            "Forcer à quitter \(processToForceQuit?.name ?? "") ?",
            isPresented: Binding(
                get: { processToForceQuit != nil },
                set: { if !$0 { processToForceQuit = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Forcer à quitter", role: .destructive) {
                if let target = processToForceQuit {
                    _ = ProcessMonitor.forceQuit(pid: target.pid)
                    Task { await appState.systemAnalyst.refreshNow() }
                }
                processToForceQuit = nil
            }
            Button("Annuler", role: .cancel) {
                processToForceQuit = nil
            }
        } message: {
            Text("Les données non enregistrées dans ce processus seront perdues.")
        }
    }

    private var verdictStrip: some View {
        let verdict = appState.systemAnalyst.verdict
        return HStack(alignment: .center, spacing: 14) {
            StatusDot(severity: verdict.severity, size: 10)
            VStack(alignment: .leading, spacing: 2) {
                Text(verdict.headline)
                    .font(.title3.weight(.semibold))
                Text(verdict.explanation)
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if let culpritPID = verdict.primaryCulpritPID, let culpritName = verdict.primaryCulpritName {
                Button("Quitter \(culpritName)") {
                    _ = ProcessMonitor.quitApp(bundleIdentifier: nil, pid: culpritPID)
                    Task { await appState.systemAnalyst.refreshNow() }
                }
                .controlSize(.small)
            }
        }
    }

    private var telemetryRow: some View {
        HStack(alignment: .top, spacing: 24) {
            // CPU Chart & Breakdown
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .firstTextBaseline) {
                    Text("Processeur")
                        .font(.headline)
                    Spacer()
                    Text(Formatting.percent(appState.systemAnalyst.cpu.totalUsagePercent))
                        .font(.title2.weight(.semibold).monospacedDigit())
                }

                Chart(appState.systemAnalyst.cpuHistory) { point in
                    AreaMark(
                        x: .value("Temps", point.timestamp),
                        y: .value("CPU", point.value)
                    )
                    .foregroundStyle(DoctorPalette.cobalt.opacity(0.18))
                    LineMark(
                        x: .value("Temps", point.timestamp),
                        y: .value("CPU", point.value)
                    )
                    .foregroundStyle(DoctorPalette.cobalt)
                }
                .chartYScale(domain: 0...100)
                .chartXAxis(.hidden)
                .frame(height: 95)

                HStack(spacing: 16) {
                    Text("Utilisateur \(Formatting.percent(appState.systemAnalyst.cpu.userPercent, decimals: 1))")
                    Text("Système \(Formatting.percent(appState.systemAnalyst.cpu.systemPercent, decimals: 1))")
                    Spacer()
                    Text("Charge \(String(format: "%.2f", appState.systemAnalyst.cpu.loadAverage1m))")
                }
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity)

            Divider()

            // Memory Chart & Breakdown
            VStack(alignment: .leading, spacing: 10) {
                let mem = appState.systemAnalyst.memory
                HStack(alignment: .firstTextBaseline) {
                    Text("Mémoire (RAM)")
                        .font(.headline)
                    Spacer()
                    Text("\(Formatting.memoryBytes(mem.usedBytes)) / \(Formatting.memoryBytes(mem.totalBytes))")
                        .font(.title3.weight(.semibold).monospacedDigit())
                }

                Chart(appState.systemAnalyst.memoryHistory) { point in
                    AreaMark(
                        x: .value("Temps", point.timestamp),
                        y: .value("RAM", point.value)
                    )
                    .foregroundStyle(mem.pressure.severity.color.opacity(0.18))
                    LineMark(
                        x: .value("Temps", point.timestamp),
                        y: .value("RAM", point.value)
                    )
                    .foregroundStyle(mem.pressure.severity.color)
                }
                .chartYScale(domain: 0...100)
                .chartXAxis(.hidden)
                .frame(height: 95)

                HStack(spacing: 14) {
                    Text("Apps \(Formatting.memoryBytes(mem.appBytes))")
                    Text("Compressée \(Formatting.memoryBytes(mem.compressedBytes))")
                    Spacer()
                    Text("Swap \(Formatting.memoryBytes(mem.swapUsedBytes))")
                        .foregroundStyle(mem.swapUsedBytes > 1024 * 1024 * 1024 ? DoctorPalette.amber : .secondary)
                }
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity)
        }
    }

    private var batteryAndThermalRow: some View {
        let batt = appState.systemAnalyst.battery
        return HStack(alignment: .top, spacing: 24) {
            VStack(alignment: .leading, spacing: 8) {
                Text("Batterie & Énergie")
                    .font(.headline)

                if batt.isPresent {
                    HStack(spacing: 24) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(batt.chargePercent) %")
                                .font(.title2.weight(.semibold).monospacedDigit())
                            Text(batt.isCharging ? "En charge" : (batt.externalConnected ? "Sur secteur" : "Sur batterie"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        VStack(alignment: .leading, spacing: 2) {
                            Text(Formatting.watts(batt.powerWatts))
                                .font(.title3.weight(.medium).monospacedDigit())
                            Text("Puissance instantanée")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(Formatting.percent(batt.healthPercent))")
                                .font(.title3.weight(.medium).monospacedDigit())
                                .foregroundStyle(batt.healthSeverity.color)
                            Text("Santé (\(batt.currentMaxCapacityMah) / \(batt.designCapacityMah) mAh)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(batt.cycleCount) / \(batt.designCycleCount)")
                                .font(.title3.weight(.medium).monospacedDigit())
                            Text("Cycles")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        if let temp = batt.temperatureCelsius {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(Formatting.celsius(temp))
                                    .font(.title3.weight(.medium).monospacedDigit())
                                Text("Température")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        if batt.timeRemainingMinutes > 0 && !batt.externalConnected {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(Formatting.duration(minutes: batt.timeRemainingMinutes))
                                    .font(.title3.weight(.medium).monospacedDigit())
                                Text("Autonomie estimée")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                } else {
                    Text("Mac alimenté sur secteur (aucune batterie interne détectée).")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }

            Spacer()

            VStack(alignment: .trailing, spacing: 4) {
                Text("État thermique")
                    .font(.headline)
                StatusDotText(text: thermalLabel, severity: thermalSeverity)
            }
        }
    }

    private var processSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                SectionHeaderView(
                    title: "Activité des processus",
                    subtitle: "Identifiez ce qui consomme le processeur, la RAM ou l'autonomie."
                )
                Spacer()
                Picker("Affichage", selection: $viewMode) {
                    ForEach(ProcessViewMode.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 280)
            }

            if viewMode == .byApp {
                let filtered = filteredAppGroups
                VStack(spacing: 0) {
                    ForEach(filtered.prefix(30)) { group in
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 1) {
                                Text(group.displayName)
                                    .font(.body.weight(.medium))
                                Text("\(group.processCount) processus · PID \(group.primaryPID)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text("CPU \(Formatting.percent(group.totalCPUPercent, decimals: 1))")
                                .font(.callout.monospacedDigit())
                                .foregroundStyle(group.totalCPUPercent > 40 ? DoctorPalette.amber : .primary)
                                .frame(width: 90, alignment: .trailing)

                            Text(Formatting.memoryBytes(group.totalMemoryBytes))
                                .font(.callout.monospacedDigit())
                                .frame(width: 85, alignment: .trailing)

                            Button("Quitter") {
                                _ = ProcessMonitor.quitApp(bundleIdentifier: group.bundleIdentifier, pid: group.primaryPID)
                                Task { await appState.systemAnalyst.refreshNow() }
                            }
                            .controlSize(.small)

                            Button("Inspecter") {
                                if let match = appState.systemAnalyst.processes.first(where: { $0.pid == group.primaryPID }) {
                                    appState.selectedProcessForInspector = match
                                    appState.isInspectorPresented = true
                                }
                            }
                            .controlSize(.small)
                        }
                        .padding(.vertical, 7)
                        .contextMenu {
                            Button("Révéler dans le Finder") {
                                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: group.executablePath)])
                            }
                            Button("Quitter") {
                                _ = ProcessMonitor.quitApp(bundleIdentifier: group.bundleIdentifier, pid: group.primaryPID)
                            }
                            Button("Forcer à quitter", role: .destructive) {
                                processToForceQuit = (group.displayName, group.primaryPID)
                            }
                        }
                        Divider()
                    }
                }
            } else {
                let filtered = filteredProcesses
                VStack(spacing: 0) {
                    ForEach(filtered.prefix(60)) { proc in
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 1) {
                                Text(proc.name)
                                    .font(.callout.weight(.medium))
                                Text("PID \(proc.pid) · \(proc.user)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(Formatting.percent(proc.cpuPercent, decimals: 1))
                                .font(.callout.monospacedDigit())
                                .frame(width: 75, alignment: .trailing)
                            Text(Formatting.memoryBytes(proc.memoryBytes))
                                .font(.callout.monospacedDigit())
                                .frame(width: 85, alignment: .trailing)
                            Button("Inspecter") {
                                appState.selectedProcessForInspector = proc
                                appState.isInspectorPresented = true
                            }
                            .controlSize(.mini)
                        }
                        .padding(.vertical, 5)
                        .contextMenu {
                            Button("Révéler dans le Finder") {
                                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: proc.executablePath)])
                            }
                            Button("Forcer à quitter", role: .destructive) {
                                processToForceQuit = (proc.name, proc.pid)
                            }
                        }
                        Divider()
                    }
                }
            }
        }
    }

    private var filteredAppGroups: [AppGroupEntry] {
        guard !searchText.isEmpty else { return appState.systemAnalyst.appGroups }
        let q = searchText.lowercased()
        return appState.systemAnalyst.appGroups.filter { $0.displayName.lowercased().contains(q) }
    }

    private var filteredProcesses: [ProcessEntry] {
        guard !searchText.isEmpty else { return appState.systemAnalyst.processes }
        let q = searchText.lowercased()
        return appState.systemAnalyst.processes.filter {
            $0.name.lowercased().contains(q) || $0.executablePath.lowercased().contains(q)
        }
    }

    private var thermalLabel: String {
        switch appState.systemAnalyst.thermalState {
        case .nominal: "Normal"
        case .fair: "Tiède"
        case .serious: "Élevé"
        case .critical: "Critique"
        @unknown default: "Normal"
        }
    }

    private var thermalSeverity: Severity {
        switch appState.systemAnalyst.thermalState {
        case .nominal: .safe
        case .fair: .info
        case .serious: .warning
        case .critical: .critical
        @unknown default: .safe
        }
    }
}
