import AppKit
import SwiftUI

struct ThreatInspectorView: View {
    let threat: ThreatDetection
    @Environment(AppState.self) private var appState

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(spacing: 8) {
                    StatusDot(severity: threat.severity, size: 9)
                    Text(threat.threatName)
                        .font(.headline)
                }
                Text(threat.explanation)
                    .font(.callout)
                    .foregroundStyle(.secondary)

                Divider()

                Group {
                    MetricRow(label: "Moteur", value: threat.engine)
                    MetricRow(label: "Catégorie", value: threat.category)
                    MetricRow(label: "Taille", value: Formatting.bytes(threat.fileSize))
                    MetricRow(label: "Signature", value: threat.signatureStatus.label, severity: threat.signatureStatus.severity)
                    MetricRow(label: "Quarantaine macOS", value: threat.isQuarantinedAttribute ? "Téléchargé (oui)" : "Non")
                }

                Divider()

                VStack(alignment: .leading, spacing: 4) {
                    Text("Emplacement")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Text(threat.fileURL.path)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("SHA-256")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Text(threat.sha256)
                        .font(.caption2.monospaced())
                        .textSelection(.enabled)
                }

                if !threat.matchedIndicators.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Indicateurs détectés")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        ForEach(threat.matchedIndicators, id: \.self) { indicator in
                            Text("• \(indicator)")
                                .font(.caption)
                                .foregroundStyle(.primary)
                        }
                    }
                }

                Divider()

                VStack(spacing: 8) {
                    Button("Mettre en quarantaine") {
                        try? appState.antivirus.quarantineDetection(threat)
                        appState.selectedThreatForInspector = nil
                        appState.isInspectorPresented = false
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(DoctorPalette.crimson)
                    .frame(maxWidth: .infinity)

                    Button("Révéler dans le Finder") {
                        NSWorkspace.shared.activateFileViewerSelecting([threat.fileURL])
                    }
                    .frame(maxWidth: .infinity)

                    if let vtURL = URL(string: "https://www.virustotal.com/gui/file/\(threat.sha256)") {
                        Link("Vérifier le hash sur VirusTotal", destination: vtURL)
                            .font(.callout)
                    }
                }
            }
            .padding(16)
        }
    }
}
