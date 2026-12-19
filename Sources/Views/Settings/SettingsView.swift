import SwiftUI

struct SettingsView: View {
    @Environment(AppState.self) private var appState

    var body: some View {
        TabView {
            menuBarTab
                .tabItem {
                    Label("Barre des menus", systemImage: "menubar.rectangle")
                }

            antivirusTab
                .tabItem {
                    Label("Antivirus", systemImage: "checkmark.shield")
                }

            generalTab
                .tabItem {
                    Label("Général", systemImage: "gearshape")
                }
        }
        .frame(width: 480, height: 390)
    }

    private var menuBarTab: some View {
        @Bindable var state = appState
        return Form {
            Section {
                Toggle("Afficher Docteur Mac dans la barre des menus", isOn: $state.showMenuBarExtra)
            }

            Section("Indicateurs visibles en haut de l'écran") {
                ForEach(MenuBarStripMetric.allCases) { metric in
                    Toggle(metric.title, isOn: Binding(
                        get: { appState.enabledStripMetrics.contains(metric) },
                        set: { _ in appState.toggleStripMetric(metric) }
                    ))
                }
            }

            Section("Modules du menu déroulant (ordre et visibilité)") {
                ForEach(MenuBarModule.allCases) { module in
                    HStack {
                        Toggle(module.title, isOn: Binding(
                            get: { appState.enabledPopoverModules.contains(module) },
                            set: { _ in appState.togglePopoverModule(module) }
                        ))
                        Spacer()
                        if appState.enabledPopoverModules.contains(module) {
                            Button {
                                appState.movePopoverModule(module, direction: -1)
                            } label: {
                                Image(systemName: "chevron.up")
                            }
                            .buttonStyle(.borderless)
                            Button {
                                appState.movePopoverModule(module, direction: 1)
                            } label: {
                                Image(systemName: "chevron.down")
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    private var antivirusTab: some View {
        @Bindable var state = appState
        return Form {
            Section("Protection") {
                Toggle("Bouclier temps réel (FSEvents)", isOn: $state.realtimeShieldEnabled)
                LabeledContent("Base Apple XProtect", value: "v\(appState.antivirus.xprotectVersion) (\(appState.antivirus.xprotectRuleCount) règles)")
                LabeledContent("Règles Docteur Mac", value: "\(appState.antivirus.customRuleCount) règles")
            }

            Section("Exclusions (\(appState.quarantineManager.exclusions.count))") {
                if appState.quarantineManager.exclusions.isEmpty {
                    Text("Aucune exclusion enregistrée.")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(appState.quarantineManager.exclusions) { rule in
                        HStack {
                            Text(rule.path ?? rule.sha256 ?? "Exclusion")
                                .font(.caption.monospaced())
                                .lineLimit(1)
                            Spacer()
                            Button("Retirer") {
                                appState.quarantineManager.removeExclusion(id: rule.id)
                            }
                            .controlSize(.small)
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    private var generalTab: some View {
        @Bindable var state = appState
        return Form {
            Section("Démarrage") {
                Toggle("Lancer Docteur Mac à l'ouverture de session", isOn: Binding(
                    get: { appState.launchAtLoginEnabled },
                    set: { appState.setLaunchAtLogin($0) }
                ))
            }

            Section("Télémétrie") {
                Picker("Fréquence d'actualisation", selection: $state.refreshIntervalSeconds) {
                    Text("Toutes les 1 seconde").tag(1.0)
                    Text("Toutes les 2 secondes").tag(2.0)
                    Text("Toutes les 5 secondes").tag(5.0)
                }
            }
        }
        .formStyle(.grouped)
    }
}
