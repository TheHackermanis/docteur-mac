import AppKit
import SwiftUI

struct AppInspectorView: View {
    let app: InstalledAppItem
    @Environment(AppState.self) private var appState
    @State private var confirmUninstall = false

    private var liveApp: InstalledAppItem {
        appState.appManager.installedApps.first(where: { $0.id == app.id }) ?? app
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text(liveApp.name)
                    .font(.headline)
                Text(liveApp.bundleIdentifier ?? liveApp.appURL.path)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)

                Divider()

                MetricRow(label: "Version", value: liveApp.version)
                MetricRow(label: "App (.app)", value: Formatting.bytes(liveApp.appSizeBytes))
                MetricRow(label: "Total récupérable", value: Formatting.bytes(liveApp.totalReclaimableBytes))
                MetricRow(label: "Signature", value: liveApp.signatureStatus.label, severity: liveApp.signatureStatus.severity)

                if !liveApp.associatedFiles.isEmpty {
                    Divider()
                    Text("Fichiers associés (\(liveApp.associatedFiles.count))")
                        .font(.subheadline.weight(.semibold))
                    ForEach(liveApp.associatedFiles) { file in
                        HStack(spacing: 8) {
                            Toggle("", isOn: Binding(
                                get: { file.isSelected },
                                set: { appState.appManager.toggleAssociatedFile(appID: liveApp.id, fileID: file.id, selected: $0) }
                            ))
                            .labelsHidden()
                            VStack(alignment: .leading, spacing: 1) {
                                Text(file.locationLabel)
                                    .font(.caption.weight(.medium))
                                Text(file.url.lastPathComponent)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(Formatting.bytes(file.sizeBytes))
                                .font(.caption.monospacedDigit())
                        }
                    }
                }

                Divider()

                Button("Désinstaller proprement", role: .destructive) {
                    confirmUninstall = true
                }
                .buttonStyle(.borderedProminent)
                .tint(DoctorPalette.crimson)
                .frame(maxWidth: .infinity)

                Button("Révéler dans le Finder") {
                    NSWorkspace.shared.activateFileViewerSelecting([liveApp.appURL])
                }
                .frame(maxWidth: .infinity)
            }
            .padding(16)
        }
        .confirmationDialog(
            "Désinstaller \(liveApp.name) ?",
            isPresented: $confirmUninstall,
            titleVisibility: .visible
        ) {
            Button("Déplacer vers la Corbeille (\(Formatting.bytes(liveApp.totalReclaimableBytes)))", role: .destructive) {
                Task {
                    await appState.appManager.uninstallApp(liveApp)
                    appState.selectedAppForInspector = nil
                    appState.isInspectorPresented = false
                }
            }
            Button("Annuler", role: .cancel) {}
        }
    }
}
