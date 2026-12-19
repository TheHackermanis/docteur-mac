import SwiftUI

struct MainWindowView: View {
    @Environment(AppState.self) private var appState
    @State private var isMenuBarPopoverPresented = false

    var body: some View {
        @Bindable var state = appState

        NavigationSplitView {
            List(selection: $state.selectedSection) {
                Section("Diagnostic") {
                    ForEach(NavigationSection.allCases.filter(\.isDiagnosticGroup)) { section in
                        sidebarRow(section)
                            .tag(section)
                    }
                }
                Section("Outils") {
                    ForEach(NavigationSection.allCases.filter { !$0.isDiagnosticGroup }) { section in
                        sidebarRow(section)
                            .tag(section)
                    }
                }
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 205, ideal: 230, max: 270)
        } detail: {
            detailContent
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .navigationTitle(appState.selectedSection.title)
                .toolbar {
                    ToolbarItemGroup(placement: .primaryAction) {
                        Button("Barre des menus", systemImage: "menubar.rectangle") {
                            isMenuBarPopoverPresented.toggle()
                        }
                        .popover(isPresented: $isMenuBarPopoverPresented, arrowEdge: .bottom) {
                            menuBarQuickConfigPopover
                        }

                        if appState.isInspectorPresented {
                            Button("Inspecteur", systemImage: "sidebar.right") {
                                appState.isInspectorPresented.toggle()
                            }
                        }
                    }
                }
        }
        .inspector(isPresented: $state.isInspectorPresented) {
            inspectorContent
                .inspectorColumnWidth(min: 280, ideal: 320, max: 380)
        }
    }

    @ViewBuilder
    private func sidebarRow(_ section: NavigationSection) -> some View {
        HStack(spacing: 8) {
            Label(section.title, systemImage: section.systemImage)
            Spacer(minLength: 6)
            sidebarTrailingMetric(for: section)
        }
    }

    @ViewBuilder
    private func sidebarTrailingMetric(for section: NavigationSection) -> some View {
        switch section {
        case .dashboard:
            Text("\(appState.healthScore)")
                .font(.caption.monospacedDigit().weight(.medium))
                .foregroundStyle(appState.healthSeverity.color)
        case .antivirus:
            if !appState.antivirus.detections.isEmpty {
                HStack(spacing: 4) {
                    StatusDot(severity: .critical, size: 6)
                    Text("\(appState.antivirus.detections.count)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(DoctorPalette.crimson)
                }
            } else {
                StatusDot(severity: appState.realtimeShield.isActive ? .safe : .warning, size: 6)
            }
        case .system:
            Text(Formatting.percent(appState.systemAnalyst.cpu.totalUsagePercent))
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
        case .cleaner:
            if appState.junkCleaner.totalJunkBytes > 0 {
                Text(Formatting.bytes(appState.junkCleaner.totalJunkBytes))
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        case .apps:
            if !appState.appManager.orphans.isEmpty {
                Text("\(appState.appManager.orphans.count)")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        case .network:
            Text(Formatting.bytesPerSecond(appState.networkDoctor.throughput.downloadBytesPerSec))
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
        }
    }

    private var menuBarQuickConfigPopover: some View {
        @Bindable var state = appState
        return VStack(alignment: .leading, spacing: 12) {
            Toggle("Afficher dans la barre des menus", isOn: $state.showMenuBarExtra)
                .font(.headline)

            Divider()

            Text("Indicateurs en haut de l'écran")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            ForEach(MenuBarStripMetric.allCases) { metric in
                Toggle(metric.title, isOn: Binding(
                    get: { appState.enabledStripMetrics.contains(metric) },
                    set: { _ in appState.toggleStripMetric(metric) }
                ))
                .controlSize(.small)
                .disabled(!appState.showMenuBarExtra)
            }

            Divider()

            Text("Modules du menu déroulant")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            ForEach(MenuBarModule.allCases) { module in
                Toggle(module.title, isOn: Binding(
                    get: { appState.enabledPopoverModules.contains(module) },
                    set: { _ in appState.togglePopoverModule(module) }
                ))
                .controlSize(.small)
                .disabled(!appState.showMenuBarExtra)
            }
        }
        .padding(16)
        .frame(width: 280)
    }

    @ViewBuilder
    private var detailContent: some View {
        switch appState.selectedSection {
        case .dashboard:
            DashboardView()
        case .antivirus:
            AntivirusView()
        case .system:
            SystemAnalystView()
        case .cleaner:
            CleanerView()
        case .apps:
            AppManagerView()
        case .network:
            NetworkDoctorView()
        }
    }

    @ViewBuilder
    private var inspectorContent: some View {
        if let threat = appState.selectedThreatForInspector, appState.selectedSection == .antivirus {
            ThreatInspectorView(threat: threat)
        } else if let process = appState.selectedProcessForInspector, appState.selectedSection == .system {
            ProcessInspectorView(process: process)
        } else if let app = appState.selectedAppForInspector, appState.selectedSection == .apps {
            AppInspectorView(app: app)
        } else {
            ContentUnavailableView(
                "Aucun élément sélectionné",
                systemImage: "sidebar.right",
                description: Text("Sélectionnez une détection, un processus ou une application pour voir ses détails.")
            )
        }
    }
}
