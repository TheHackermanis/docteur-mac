import AppKit
import SwiftUI

struct DashboardView: View {
    @Environment(AppState.self) private var appState

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 28) {
                heroSummarySection
                Divider()
                fourPillarStrip
                Divider()
                prescriptionSection
            }
            .padding(28)
        }
    }

    private var heroSummarySection: some View {
        HStack(alignment: .center, spacing: 24) {
            ZStack {
                Circle()
                    .stroke(Color.primary.opacity(0.08), lineWidth: 8)
                Circle()
                    .trim(from: 0, to: CGFloat(appState.healthScore) / 100.0)
                    .stroke(
                        appState.healthSeverity.color,
                        style: StrokeStyle(lineWidth: 8, lineCap: .round)
                    )
                    .rotationEffect(.degrees(-90))
                    .animation(.easeOut(duration: 0.45), value: appState.healthScore)

                VStack(spacing: 0) {
                    Text("\(appState.healthScore)")
                        .font(.system(size: 28, weight: .semibold, design: .rounded).monospacedDigit())
                    Text("/ 100")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .frame(width: 92, height: 92)

            VStack(alignment: .leading, spacing: 6) {
                Text(headlineText)
                    .font(.title2.weight(.semibold))
                Text(subtitleText)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                Text("\(appState.systemAnalyst.cpu.brandString) · \(Formatting.memoryBytes(appState.systemAnalyst.memory.totalBytes)) RAM · En ligne depuis \(Formatting.uptime(seconds: appState.systemAnalyst.cpu.uptimeSeconds))")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }

            Spacer(minLength: 16)

            HStack(spacing: 10) {
                Button("Exporter…", systemImage: "square.and.arrow.up") {
                    exportReport()
                }
                .controlSize(.large)

                Button {
                    Task { await appState.runFullCheckup() }
                } label: {
                    if appState.isRunningFullCheckup || appState.antivirus.isScanning {
                        HStack(spacing: 8) {
                            ProgressView()
                                .controlSize(.small)
                            Text("Analyse en cours…")
                        }
                    } else {
                        Label("Lancer un bilan complet", systemImage: "stethoscope")
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(appState.isRunningFullCheckup)
            }
        }
    }

    private var fourPillarStrip: some View {
        HStack(alignment: .top, spacing: 0) {
            pillarColumn(
                title: "Sécurité",
                value: appState.antivirus.detections.isEmpty
                    ? (appState.realtimeShield.isActive ? "Protégé" : "Bouclier coupé")
                    : "\(appState.antivirus.detections.count) alerte(s)",
                detail: appState.antivirus.yaraLoaded
                    ? "\(appState.antivirus.xprotectRuleCount + appState.antivirus.customRuleCount) règles actives"
                    : "Chargement XProtect…",
                severity: !appState.antivirus.detections.isEmpty ? .critical : (appState.realtimeShield.isActive ? .safe : .warning),
                target: .antivirus
            )

            Divider().padding(.horizontal, 16)

            pillarColumn(
                title: "Performance",
                value: "CPU \(Formatting.percent(appState.systemAnalyst.cpu.totalUsagePercent))",
                detail: "RAM \(Formatting.percent(appState.systemAnalyst.memory.usedPercent)) · Pression \(appState.systemAnalyst.memory.pressure.rawValue.lowercased())",
                severity: appState.systemAnalyst.memory.pressure.severity,
                target: .system
            )

            Divider().padding(.horizontal, 16)

            pillarColumn(
                title: "Batterie",
                value: appState.systemAnalyst.battery.isPresent
                    ? "\(appState.systemAnalyst.battery.chargePercent) %"
                    : "Secteur",
                detail: appState.systemAnalyst.battery.isPresent
                    ? "Santé \(Formatting.percent(appState.systemAnalyst.battery.healthPercent)) · \(appState.systemAnalyst.battery.cycleCount) cycles"
                    : "Aucune batterie interne",
                severity: appState.systemAnalyst.battery.healthSeverity,
                target: .system
            )

            Divider().padding(.horizontal, 16)

            pillarColumn(
                title: "Stockage",
                value: "\(Formatting.bytes(appState.junkCleaner.diskSummary.availableBytes)) libre",
                detail: appState.junkCleaner.totalJunkBytes > 0
                    ? "\(Formatting.bytes(appState.junkCleaner.totalJunkBytes)) récupérables"
                    : "Sur \(Formatting.bytes(appState.junkCleaner.diskSummary.totalBytes))",
                severity: appState.junkCleaner.totalJunkBytes > 4 * 1024 * 1024 * 1024 ? .warning : .safe,
                target: .cleaner
            )
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func pillarColumn(
        title: String,
        value: String,
        detail: String,
        severity: Severity,
        target: NavigationSection
    ) -> some View {
        Button {
            appState.selectedSection = target
        } label: {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 6) {
                    StatusDot(severity: severity)
                    Text(title)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Text(value)
                    .font(.title3.weight(.semibold).monospacedDigit())
                    .foregroundStyle(.primary)
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private var prescriptionSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            SectionHeaderView(
                title: "Ordonnance du Docteur",
                subtitle: "Points d'attention prioritaires et actions directes pour votre Mac."
            )

            let items = buildPrescriptions()
            VStack(spacing: 0) {
                ForEach(Array(items.enumerated()), id: \.element.id) { idx, item in
                    HStack(alignment: .center, spacing: 12) {
                        StatusDot(severity: item.severity)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.title)
                                .font(.body.weight(.medium))
                            Text(item.detail)
                                .font(.callout)
                                .foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 12)
                        if let actionLabel = item.actionTitle {
                            Button(actionLabel) {
                                item.action()
                            }
                            .controlSize(.small)
                        }
                    }
                    .padding(.vertical, 10)

                    if idx < items.count - 1 {
                        Divider()
                    }
                }
            }
        }
    }

    private var headlineText: String {
        if !appState.antivirus.detections.isEmpty {
            return "\(appState.antivirus.detections.count) menace(s) détectée(s)"
        }
        switch appState.healthScore {
        case 85...100: return "Votre Mac est en excellente santé"
        case 65..<85: return "Quelques réglages ou nettoyages recommandés"
        default: return "Intervention recommandée sur votre Mac"
        }
    }

    private var subtitleText: String {
        if let firstThreat = appState.antivirus.detections.first {
            return "Menace prioritaire : \(firstThreat.threatName) dans \(firstThreat.fileName)."
        }
        return appState.systemAnalyst.verdict.headline
    }

    private struct PrescriptionItem: Identifiable {
        let id: String
        let severity: Severity
        let title: String
        let detail: String
        let actionTitle: String?
        let action: () -> Void
    }

    private func buildPrescriptions() -> [PrescriptionItem] {
        var list: [PrescriptionItem] = []

        for threat in appState.antivirus.detections {
            list.append(PrescriptionItem(
                id: "threat-\(threat.id.uuidString)",
                severity: threat.severity,
                title: "Menace : \(threat.threatName) (\(threat.fileName))",
                detail: threat.explanation,
                actionTitle: "Mettre en quarantaine",
                action: {
                    try? appState.antivirus.quarantineDetection(threat)
                }
            ))
        }

        if !appState.realtimeShield.isActive {
            list.append(PrescriptionItem(
                id: "shield-off",
                severity: .warning,
                title: "Bouclier temps réel désactivé",
                detail: "Les nouveaux téléchargements et agents ne sont pas inspectés automatiquement.",
                actionTitle: "Activer le bouclier",
                action: {
                    appState.realtimeShieldEnabled = true
                }
            ))
        }

        if appState.systemAnalyst.verdict.severity >= .warning {
            list.append(PrescriptionItem(
                id: "sys-verdict",
                severity: appState.systemAnalyst.verdict.severity,
                title: appState.systemAnalyst.verdict.headline,
                detail: appState.systemAnalyst.verdict.explanation,
                actionTitle: "Voir les processus",
                action: {
                    appState.selectedSection = .system
                }
            ))
        }

        if appState.junkCleaner.totalJunkBytes > 200 * 1024 * 1024 {
            list.append(PrescriptionItem(
                id: "junk-reclaim",
                severity: .info,
                title: "\(Formatting.bytes(appState.junkCleaner.totalJunkBytes)) de fichiers inutiles repérés",
                detail: "Caches d'applications, journaux et anciens installateurs nettoyables sans risque.",
                actionTitle: "Ouvrir l'Éboueur",
                action: {
                    appState.selectedSection = .cleaner
                }
            ))
        } else if appState.junkCleaner.junkCategories.isEmpty {
            list.append(PrescriptionItem(
                id: "junk-scan-prompt",
                severity: .info,
                title: "Inspection de l'Éboueur non encore effectuée",
                detail: "Analysez vos caches, journaux et anciens installateurs pour libérer de l'espace SSD.",
                actionTitle: "Analyser le disque",
                action: {
                    appState.selectedSection = .cleaner
                    Task { await appState.junkCleaner.scanJunk() }
                }
            ))
        }

        for item in appState.securityPosture.items where !item.isEnabled {
            list.append(PrescriptionItem(
                id: "posture-\(item.id)",
                severity: item.severity,
                title: "\(item.title) désactivé",
                detail: item.remediation ?? item.explanation,
                actionTitle: "Voir Sécurité",
                action: {
                    appState.antivirusTab = .posture
                    appState.selectedSection = .antivirus
                }
            ))
        }

        if list.isEmpty {
            list.append(PrescriptionItem(
                id: "all-good",
                severity: .safe,
                title: "Aucune anomalie détectée",
                detail: "Le bouclier temps réel, la mémoire, la batterie et les protections macOS sont au vert.",
                actionTitle: nil,
                action: {}
            ))
        }

        return list
    }

    private func exportReport() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Bilan-Docteur-Mac.md"
        panel.allowedContentTypes = [.plainText]
        if panel.runModal() == .OK, let url = panel.url {
            let report = appState.generateDiagnosticReport()
            try? report.write(to: url, atomically: true, encoding: .utf8)
        }
    }
}
