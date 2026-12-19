import Charts
import SwiftUI

struct NetworkDoctorView: View {
    @Environment(AppState.self) private var appState
    @State private var searchText = ""
    @State private var clipboardCleared = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                throughputRow
                Divider()
                dnsAndPrivacyRow
                Divider()
                connectionsSection
            }
            .padding(24)
        }
        .searchable(text: $searchText, prompt: "Filtrer par processus ou adresse")
    }

    private var throughputRow: some View {
        let net = appState.networkDoctor.throughput
        return VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                SectionHeaderView(
                    title: "Débit réseau en direct",
                    subtitle: "Interface \(net.activeInterface)\(net.localIP.map { " · IP locale \($0)" } ?? "")"
                )
                Spacer()
                HStack(spacing: 20) {
                    VStack(alignment: .trailing) {
                        Text("↓ \(Formatting.bytesPerSecond(net.downloadBytesPerSec))")
                            .font(.title3.weight(.semibold).monospacedDigit())
                            .foregroundStyle(DoctorPalette.cobalt)
                        Text("Réception")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    VStack(alignment: .trailing) {
                        Text("↑ \(Formatting.bytesPerSecond(net.uploadBytesPerSec))")
                            .font(.title3.weight(.semibold).monospacedDigit())
                            .foregroundStyle(DoctorPalette.healthy)
                        Text("Envoi")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }

            Chart {
                ForEach(appState.networkDoctor.downloadHistory) { point in
                    LineMark(
                        x: .value("Temps", point.timestamp),
                        y: .value("Ko/s", point.value),
                        series: .value("Flux", "Réception")
                    )
                    .foregroundStyle(DoctorPalette.cobalt)
                }
                ForEach(appState.networkDoctor.uploadHistory) { point in
                    LineMark(
                        x: .value("Temps", point.timestamp),
                        y: .value("Ko/s", point.value),
                        series: .value("Flux", "Envoi")
                    )
                    .foregroundStyle(DoctorPalette.healthy)
                }
            }
            .chartXAxis(.hidden)
            .frame(height: 110)
        }
    }

    private var dnsAndPrivacyRow: some View {
        HStack(alignment: .top, spacing: 24) {
            VStack(alignment: .leading, spacing: 8) {
                Text("Serveurs DNS & Latence")
                    .font(.headline)
                if appState.networkDoctor.dnsServers.isEmpty {
                    Text("Mesure de latence en cours…")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(appState.networkDoctor.dnsServers) { dns in
                        HStack {
                            StatusDot(severity: dns.isReachable ? .safe : .critical)
                            Text(dns.address)
                                .font(.callout.monospaced())
                            Spacer()
                            Text(dns.latencyMs.map { String(format: "%.0f ms", $0) } ?? "Injoignable")
                                .font(.callout.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Divider()

            VStack(alignment: .leading, spacing: 8) {
                Text("Confidentialité rapide")
                    .font(.headline)
                Text("Effacez immédiatement les données sensibles copiées dans le presse-papiers macOS.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                HStack {
                    Button("Vider le presse-papiers") {
                        appState.networkDoctor.clearClipboard()
                        clipboardCleared = true
                    }
                    if clipboardCleared {
                        StatusDotText(text: "Vidé", severity: .safe, font: .caption)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var connectionsSection: some View {
        let filtered = appState.networkDoctor.connections.filter {
            searchText.isEmpty
                || $0.processName.localizedCaseInsensitiveContains(searchText)
                || $0.remoteEndpoint.localizedCaseInsensitiveContains(searchText)
        }
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                SectionHeaderView(
                    title: "Connexions TCP actives (\(filtered.count))",
                    subtitle: "Processus connectés au réseau ou en écoute de port."
                )
                Spacer()
                Button("Actualiser") {
                    Task { await appState.networkDoctor.refreshConnectionsAndDNS() }
                }
                .controlSize(.small)
            }

            VStack(spacing: 0) {
                ForEach(filtered.prefix(50)) { conn in
                    HStack(spacing: 12) {
                        Text(conn.processName)
                            .font(.callout.weight(.medium))
                            .frame(width: 140, alignment: .leading)
                        Text("PID \(conn.pid)")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .frame(width: 65, alignment: .leading)
                        Text(conn.localEndpoint)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                        Text("→")
                            .foregroundStyle(.tertiary)
                        Text(conn.remoteEndpoint)
                            .font(.caption.monospaced())
                            .lineLimit(1)
                        Spacer()
                        Text(conn.state)
                            .font(.caption)
                            .foregroundStyle(conn.state == "LISTEN" ? DoctorPalette.amber : .secondary)
                    }
                    .padding(.vertical, 5)
                    Divider()
                }
            }
        }
    }
}
