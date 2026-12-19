import AppKit
import SwiftUI

struct ProcessInspectorView: View {
    let process: ProcessEntry
    @State private var signature: CodeSignatureStatus = .notApplicable

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text(process.name)
                    .font(.headline)
                Text(process.executablePath)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)

                Divider()

                MetricRow(label: "PID", value: "\(process.pid)")
                MetricRow(label: "Parent PID", value: "\(process.ppid)")
                MetricRow(label: "Utilisateur", value: process.user)
                MetricRow(label: "CPU", value: Formatting.percent(process.cpuPercent, decimals: 1))
                MetricRow(label: "Mémoire", value: Formatting.memoryBytes(process.memoryBytes))
                MetricRow(label: "Signature", value: signature.label, severity: signature.severity)

                Divider()

                Button("Révéler dans le Finder") {
                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: process.executablePath)])
                }
                .frame(maxWidth: .infinity)

                Button("Forcer à quitter", role: .destructive) {
                    _ = ProcessMonitor.forceQuit(pid: process.pid)
                }
                .frame(maxWidth: .infinity)
            }
            .padding(16)
        }
        .task(id: process.pid) {
            let url = URL(fileURLWithPath: process.executablePath)
            signature = await Task.detached(priority: .utility) {
                CodeSignatureVerifier.verify(url: url)
            }.value
        }
    }
}
