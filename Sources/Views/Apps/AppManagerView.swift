import AppKit
import SwiftUI

struct AppManagerView: View {
    @Environment(AppState.self) private var appState

    enum AppTab: String, CaseIterable, Identifiable {
        case uninstaller = "Désinstalleur propre"
        case orphans = "Résidus orphelins"
        case startup = "Ouverture & Agents"
        var id: String { rawValue }
    }

    @State private var selectedTab: AppTab = .uninstaller
    @State private var searchText = ""

    var body: some View {
        VStack(spacing: 0) {
            if let message = appState.appManager.lastActionMessage {
                HStack {
                    StatusDotText(text: message, severity: .safe)
                    Spacer()
                }
                .padding(.horizontal, 24)
                .padding(.vertical, 8)
                Divider()
            }
            tabContent
        }
        .searchable(text: $searchText, prompt: "Rechercher une application ou un agent")
        .toolbar {
            ToolbarItem(placement: .principal) {
                Picker("Section Applications", selection: $selectedTab) {
                    ForEach(AppTab.allCases) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
            }
            ToolbarItem(placement: .primaryAction) {
                Button("Actualiser", systemImage: "arrow.clockwise") {
                    Task { await appState.appManager.scanAll() }
                }
                .disabled(appState.appManager.isScanning)
            }
        }
        .task {
            if appState.appManager.installedApps.isEmpty {
                await appState.appManager.scanAll()
            }
        }
    }

    @ViewBuilder
    private var tabContent: some View {
        switch selectedTab {
        case .uninstaller: uninstallerView
        case .orphans: orphansView
        case .startup: startupView
        }
    }

    private var uninstallerView: some View {
        let filtered = appState.appManager.installedApps.filter {
            searchText.isEmpty || $0.name.localizedCaseInsensitiveContains(searchText)
        }
        return Group {
            if appState.appManager.isScanning && appState.appManager.installedApps.isEmpty {
                ProgressView("Inventaire des applications et de leurs fichiers associés…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Table(filtered) {
                    TableColumn("Application") { app in
                        HStack(spacing: 10) {
                            Image(nsImage: AppIconCache.shared.icon(forExecutablePath: app.appURL.path))
                                .resizable()
                                .frame(width: 24, height: 24)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(app.name).font(.callout.weight(.medium))
                                Text(app.bundleIdentifier ?? app.appURL.path)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    TableColumn("Version") { app in
                        Text(app.version).foregroundStyle(.secondary)
                    }.width(80)
                    TableColumn("Taille totale") { app in
                        Text(Formatting.bytes(app.totalReclaimableBytes)).font(.callout.monospacedDigit())
                    }.width(95)
                    TableColumn("Dernière ouverture") { app in
                        Text(app.lastOpenedDate.map { Formatting.relativeDate($0) } ?? "Inconnue")
                            .foregroundStyle(.secondary)
                    }.width(120)
                    TableColumn("") { app in
                        Button("Inspecter / Désinstaller") {
                            appState.selectedAppForInspector = app
                            appState.isInspectorPresented = true
                        }
                        .controlSize(.small)
                    }.width(160)
                }
            }
        }
    }

    private var orphansView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    SectionHeaderView(
                        title: "Résidus d'applications supprimées",
                        subtitle: "Dossiers oubliés dans ~/Library après la suppression d'anciennes apps."
                    )
                    Spacer()
                    let selectedTotal = appState.appManager.orphans.filter(\.isSelected).reduce(0) { $0 + $1.sizeBytes }
                    if selectedTotal > 0 {
                        Button("Nettoyer \(Formatting.bytes(selectedTotal))") {
                            Task { await appState.appManager.cleanSelectedOrphans() }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }

                if appState.appManager.orphans.isEmpty {
                    ContentUnavailableView(
                        "Aucun résidu orphelin détecté",
                        systemImage: "sparkles",
                        description: Text("Tous vos dossiers de support correspondent à des applications installées.")
                    )
                    .frame(minHeight: 180)
                } else {
                    ForEach(appState.appManager.orphans) { item in
                        HStack(spacing: 10) {
                            Toggle("", isOn: Binding(
                                get: { item.isSelected },
                                set: { appState.appManager.toggleOrphan(item.id, selected: $0) }
                            ))
                            .labelsHidden()
                            VStack(alignment: .leading, spacing: 1) {
                                Text(item.name).font(.callout.weight(.medium))
                                Text("\(item.locationLabel) · \(item.url.path)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(Formatting.bytes(item.sizeBytes))
                                .font(.callout.monospacedDigit())
                            Button("Révéler") {
                                NSWorkspace.shared.activateFileViewerSelecting([item.url])
                            }
                            .controlSize(.mini)
                        }
                        .padding(.vertical, 4)
                        Divider()
                    }
                }
            }
            .padding(24)
        }
    }

    private var startupView: some View {
        let filtered = appState.appManager.startupItems.filter {
            searchText.isEmpty || $0.label.localizedCaseInsensitiveContains(searchText)
        }
        return Table(filtered) {
            TableColumn("Agent") { item in
                Text(item.label).font(.callout.weight(.medium))
            }
            TableColumn("Portée") { item in
                Text(item.sourceLabel).foregroundStyle(.secondary)
            }.width(135)
            TableColumn("Signature") { item in
                StatusDotText(text: item.signatureStatus.label, severity: item.signatureStatus.severity)
            }.width(180)
            TableColumn("État") { item in
                if item.isUserAgent {
                    Toggle("", isOn: Binding(
                        get: { item.isEnabled },
                        set: { _ in
                            Task { await appState.appManager.toggleStartupAgent(item) }
                        }
                    ))
                    .toggleStyle(.switch)
                    .labelsHidden()
                } else {
                    Text(item.isEnabled ? "Actif" : "Désactivé")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }.width(75)
        }
    }
}
