import SwiftUI

@main
struct DocteurMacApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var appState = AppState()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        Window("Docteur Mac", id: "main") {
            MainWindowView()
                .environment(appState)
                .task {
                    appDelegate.appState = appState
                    await appState.bootstrap()
                }
        }
        .defaultSize(width: 1120, height: 740)
        .windowStyle(.titleBar)
        .windowToolbarStyle(.unified)
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandMenu("Diagnostic") {
                Button("Bilan complet") {
                    Task { await appState.runFullCheckup() }
                }
                .keyboardShortcut("R", modifiers: [.command])

                Button("Analyse antivirus rapide") {
                    appState.selectedSection = .antivirus
                    appState.antivirus.startScan(mode: .quick)
                }
                .keyboardShortcut("S", modifiers: [.command, .option])

                Divider()

                ForEach(Array(NavigationSection.allCases.enumerated()), id: \.element.id) { index, section in
                    Button(section.title) {
                        appState.selectedSection = section
                    }
                    .keyboardShortcut(KeyEquivalent(Character("\(index + 1)")), modifiers: .command)
                }
            }
            CommandGroup(after: .toolbar) {
                Button(appState.isInspectorPresented ? "Masquer l'inspecteur" : "Afficher l'inspecteur") {
                    appState.isInspectorPresented.toggle()
                }
                .keyboardShortcut("I", modifiers: [.command, .option])
            }
        }

        MenuBarExtra(isInserted: $appState.showMenuBarExtra) {
            MenuBarPopoverView(openMainWindow: {
                openWindow(id: "main")
                NSApp.activate(ignoringOtherApps: true)
            })
            .environment(appState)
        } label: {
            MenuBarLabelView()
                .environment(appState)
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView()
                .environment(appState)
        }
    }
}
