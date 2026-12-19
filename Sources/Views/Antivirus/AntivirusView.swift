import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct AntivirusView: View {
    @Environment(AppState.self) private var appState

    enum SubTab: String, CaseIterable, Identifiable {
        case scan = "Analyse"
        case shield = "Bouclier temps réel"
        case persistence = "Persistance"
        case quarantine = "Quarantaine"
        case posture = "Sécurité macOS"
        var id: String { rawValue }
    }

    @State private var selectedTab: SubTab = .scan
    @State private var selectedDetectionID: ThreatDetection.ID?
    @State private var isDropTargeted = false
    @State private var persistenceFilter: Severity? = nil
    @State private var errorMessage: String?

    var body: some View {
        VStack(spacing: 0) {
            tabContent
        }
        .toolbar {
            ToolbarItem(placement: .principal) {
                Picker("Section Antivirus", selection: $selectedTab) {
                    ForEach(SubTab.allCases) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
            }
        }
        .alert("Erreur", isPresented: Binding(
            get: { errorMessage != nil },
            set: { if !$0 { errorMessage = nil } }
        )) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(errorMessage ?? "")
        }
    }

    @ViewBuilder
    private var tabContent: some View {
        switch selectedTab {
        case .scan: scanView
        case .shield: shieldView
        case .persistence: persistenceView
        case .quarantine: quarantineView
        case .posture: postureView
        }
    }

    // MARK: - 1. Analyse

    private var scanView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                HStack(alignment: .firstTextBaseline) {
                    SectionHeaderView(
                        title: "Moteur Antivirus Multi-Couches",
                        subtitle: appState.antivirus.yaraLoaded
                            ? "XProtect v\(appState.antivirus.xprotectVersion) (\(appState.antivirus.xprotectRuleCount) règles Apple) + \(appState.antivirus.customRuleCount) règles Docteur Mac + Heuristique & Signatures."
                            : "Chargement des signatures XProtect en cours…"
                    )
                    Spacer()
                    Button("Tester le bouclier (EICAR)") {
                        Task { await appState.antivirus.runEICARSelfTest() }
                    }
                    .controlSize(.small)
                    .help("Crée un fichier test EICAR inoffensif dans /tmp et lance la détection.")
                }

                // Scan Mode Bar
                HStack(spacing: 12) {
                    ForEach(AntivirusScanMode.allCases) { mode in
                        Button {
                            if mode == .custom {
                                pickCustomFolderAndScan()
                            } else {
                                appState.antivirus.startScan(mode: mode)
                            }
                        } label: {
                            VStack(alignment: .leading, spacing: 4) {
                                Label(mode.title, systemImage: mode.systemImage)
                                    .font(.headline)
                                Text(mode.subtitle)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(2)
                                    .multilineTextAlignment(.leading)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(12)
                            .background(
                                RoundedRectangle(cornerRadius: 8)
                                    .fill(Color(nsColor: .controlBackgroundColor))
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 8)
                                    .stroke(Color.primary.opacity(0.08), lineWidth: 1)
                            )
                        }
                        .buttonStyle(.plain)
                        .disabled(appState.antivirus.isScanning)
                    }
                }

                // Drag & Drop Zone
                HStack(spacing: 12) {
                    Image(systemName: "arrow.down.doc")
                        .foregroundStyle(isDropTargeted ? DoctorPalette.cobalt : .secondary)
                    Text(isDropTargeted
                         ? "Relâchez pour analyser immédiatement"
                         : "Glissez un fichier, un .dmg ou un dossier ici pour une analyse ciblée")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
                .background(
                    RoundedRectangle(cornerRadius: 8)
                        .strokeBorder(
                            isDropTargeted ? DoctorPalette.cobalt : Color.primary.opacity(0.15),
                            style: StrokeStyle(lineWidth: 1, dash: [5, 4])
                        )
                )
                .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
                    handleDrop(providers: providers)
                }

                // Live Progress
                if appState.antivirus.isScanning {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("Analyse : \(appState.antivirus.currentMode.title)")
                                .font(.headline)
                            Spacer()
                            Text("\(appState.antivirus.scannedFiles) / \(max(appState.antivirus.scannedFiles, appState.antivirus.totalDiscoveredFiles)) fichiers · \(Int(appState.antivirus.filesPerSecond)) fich./s")
                                .font(.callout.monospacedDigit())
                                .foregroundStyle(.secondary)
                            Button("Annuler", role: .destructive) {
                                appState.antivirus.cancelScan()
                            }
                            .controlSize(.small)
                        }
                        let progress = appState.antivirus.totalDiscoveredFiles > 0
                            ? Double(appState.antivirus.scannedFiles) / Double(appState.antivirus.totalDiscoveredFiles)
                            : 0.1
                        InlineMeterBar(fraction: progress, tint: DoctorPalette.cobalt)
                        Text(appState.antivirus.currentFilePath)
                            .font(.caption.monospaced())
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .padding(.vertical, 4)
                }

                Divider()

                // Detections
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text("Détections (\(appState.antivirus.detections.count))")
                            .font(.headline)
                        Spacer()
                        if let lastDate = appState.antivirus.lastScanDate {
                            Text("Dernière analyse : \(Formatting.relativeDate(lastDate))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }

                    if appState.antivirus.detections.isEmpty {
                        ContentUnavailableView(
                            "Aucune menace détectée",
                            systemImage: "checkmark.shield",
                            description: Text("Lancez une analyse rapide ou utilisez « Tester le bouclier (EICAR) » pour vérifier la détection.")
                        )
                        .frame(minHeight: 160)
                    } else {
                        detectionsList
                    }
                }

                if !appState.antivirus.history.isEmpty {
                    Divider()
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Historique récent")
                            .font(.headline)
                        ForEach(appState.antivirus.history.prefix(5)) { entry in
                            HStack {
                                StatusDot(severity: entry.threatCount > 0 ? .warning : .safe)
                                Text(entry.modeTitle)
                                    .font(.callout.weight(.medium))
                                Text("· \(entry.scannedCount) éléments en \(String(format: "%.1f", entry.durationSeconds))s")
                                    .font(.callout)
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Text(entry.threatCount == 0 ? "Aucune menace" : "\(entry.threatCount) alerte(s)")
                                    .font(.callout.monospacedDigit())
                                    .foregroundStyle(entry.threatCount > 0 ? DoctorPalette.crimson : .secondary)
                                Text(Formatting.relativeDate(entry.date))
                                    .font(.caption)
                                    .foregroundStyle(.tertiary)
                            }
                            .padding(.vertical, 3)
                        }
                    }
                }
            }
            .padding(24)
        }
    }

    private var detectionsList: some View {
        VStack(spacing: 0) {
            ForEach(appState.antivirus.detections) { threat in
                HStack(alignment: .center, spacing: 12) {
                    StatusDot(severity: threat.severity)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 8) {
                            Text(threat.threatName)
                                .font(.body.weight(.semibold))
                            Text("· \(threat.category)")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                        }
                        Text(threat.fileURL.path)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    Spacer(minLength: 12)
                    Button("Inspecter") {
                        appState.selectedThreatForInspector = threat
                        appState.isInspectorPresented = true
                    }
                    .controlSize(.small)

                    Button("Quarantaine") {
                        do {
                            try appState.antivirus.quarantineDetection(threat)
                            if appState.selectedThreatForInspector?.id == threat.id {
                                appState.selectedThreatForInspector = nil
                                appState.isInspectorPresented = false
                            }
                        } catch {
                            errorMessage = error.localizedDescription
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(DoctorPalette.crimson)
                    .controlSize(.small)

                    Button("Exclure") {
                        appState.antivirus.excludeDetection(threat)
                    }
                    .controlSize(.small)
                }
                .padding(.vertical, 10)
                Divider()
            }
        }
    }

    // MARK: - 2. Bouclier temps réel

    private var shieldView: some View {
        @Bindable var state = appState
        return ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack {
                    SectionHeaderView(
                        title: "Bouclier temps réel (FSEvents)",
                        subtitle: "Surveille automatiquement les nouveaux fichiers dans vos dossiers critiques sans ralentir le Mac."
                    )
                    Spacer()
                    Toggle("Actif", isOn: $state.realtimeShieldEnabled)
                        .toggleStyle(.switch)
                }

                Divider()

                VStack(alignment: .leading, spacing: 6) {
                    Text("Dossiers surveillés")
                        .font(.headline)
                    ForEach(appState.realtimeShield.monitoredDirectories, id: \.path) { dir in
                        HStack(spacing: 8) {
                            StatusDot(severity: appState.realtimeShield.isActive ? .safe : .info)
                            Text(dir.path)
                                .font(.callout.monospaced())
                            Spacer()
                        }
                        .padding(.vertical, 2)
                    }
                }

                Divider()

                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("Journal d'activité en direct")
                            .font(.headline)
                        Spacer()
                        Text("\(appState.realtimeShield.scannedCount) fichier(s) inspecté(s)")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }

                    if appState.realtimeShield.events.isEmpty {
                        ContentUnavailableView(
                            "En attente d'événements",
                            systemImage: "eye",
                            description: Text("Chaque fichier téléchargé ou ajouté dans les dossiers surveillés apparaîtra ici.")
                        )
                        .frame(minHeight: 160)
                    } else {
                        ForEach(appState.realtimeShield.events) { event in
                            HStack(spacing: 10) {
                                StatusDot(severity: event.verdict)
                                Text(event.fileURL.lastPathComponent)
                                    .font(.callout.weight(.medium))
                                Text(event.summary)
                                    .font(.callout)
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Text(Formatting.relativeDate(event.timestamp))
                                    .font(.caption)
                                    .foregroundStyle(.tertiary)
                            }
                            .padding(.vertical, 4)
                            Divider()
                        }
                    }
                }
            }
            .padding(24)
        }
    }

    // MARK: - 3. Persistance

    private var persistenceView: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                SectionHeaderView(
                    title: "Audit de persistance macOS",
                    subtitle: "LaunchAgents, LaunchDaemons, profils shell, /etc/hosts et extensions navigateurs."
                )
                Spacer()
                Button("Actualiser") {
                    Task { await appState.antivirus.refreshPersistenceOnly() }
                }
            }
            .padding(20)

            Divider()

            if appState.antivirus.persistenceEntries.isEmpty {
                ContentUnavailableView(
                    "Aucun audit chargé",
                    systemImage: "list.bullet.rectangle",
                    description: Text("Cliquez sur Actualiser pour auditer tous les points de persistance du Mac.")
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .task {
                    await appState.antivirus.refreshPersistenceOnly()
                }
            } else {
                Table(appState.antivirus.persistenceEntries) {
                    TableColumn("État") { entry in
                        StatusDotText(text: entry.riskSeverity.label, severity: entry.riskSeverity)
                    }
                    .width(95)

                    TableColumn("Nom") { entry in
                        Text(entry.name)
                            .font(.callout.weight(.medium))
                    }
                    .width(min: 180, ideal: 240)

                    TableColumn("Type") { entry in
                        Text(entry.kind.rawValue)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    .width(155)

                    TableColumn("Signature") { entry in
                        Text(entry.signatureStatus.label)
                            .font(.callout)
                            .foregroundStyle(entry.signatureStatus.severity == .critical ? DoctorPalette.crimson : .secondary)
                    }
                    .width(160)

                    TableColumn("Diagnostic") { entry in
                        Text(entry.riskReason)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }

                    TableColumn("") { entry in
                        Button("Révéler") {
                            NSWorkspace.shared.activateFileViewerSelecting([entry.sourceURL])
                        }
                        .controlSize(.mini)
                    }
                    .width(75)
                }
            }
        }
    }

    // MARK: - 4. Quarantaine

    private var quarantineView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                SectionHeaderView(
                    title: "Coffre de quarantaine chiffré (AES-256)",
                    subtitle: "Les fichiers mis en quarantaine sont chiffrés et rendus inertes. Ils ne peuvent plus s'exécuter."
                )

                if appState.quarantineManager.records.isEmpty {
                    ContentUnavailableView(
                        "Quarantaine vide",
                        systemImage: "lock.shield",
                        description: Text("Aucune menace isolée pour le moment.")
                    )
                    .frame(minHeight: 150)
                } else {
                    ForEach(appState.quarantineManager.records) { record in
                        HStack(spacing: 12) {
                            StatusDot(severity: .warning)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("\(record.fileName) — \(record.threatName)")
                                    .font(.body.weight(.medium))
                                Text("Origine : \(record.originalPath) · \(Formatting.bytes(record.fileSize)) · \(Formatting.shortDate(record.quarantinedAt))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Restaurer") {
                                try? appState.quarantineManager.restore(record: record)
                            }
                            .controlSize(.small)
                            Button("Supprimer", role: .destructive) {
                                appState.quarantineManager.permanentlyDelete(record: record)
                            }
                            .controlSize(.small)
                        }
                        .padding(.vertical, 6)
                        Divider()
                    }
                }

                Divider()

                SectionHeaderView(
                    title: "Exclusions (\(appState.quarantineManager.exclusions.count))",
                    subtitle: "Fichiers et empreintes ignorés lors des analyses."
                )

                if appState.quarantineManager.exclusions.isEmpty {
                    Text("Aucune exclusion configurée.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(appState.quarantineManager.exclusions) { rule in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(rule.path ?? rule.sha256 ?? "Règle")
                                    .font(.callout.monospaced())
                                Text(rule.reason)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Retirer") {
                                appState.quarantineManager.removeExclusion(id: rule.id)
                            }
                            .controlSize(.small)
                        }
                        .padding(.vertical, 4)
                        Divider()
                    }
                }
            }
            .padding(24)
        }
    }

    // MARK: - 5. Sécurité macOS

    private var postureView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    SectionHeaderView(
                        title: "Protections natives macOS",
                        subtitle: "Vérification en direct des défenses système Apple."
                    )
                    Spacer()
                    Button("Vérifier") {
                        Task { await appState.securityPosture.refresh() }
                    }
                }

                Divider()

                ForEach(appState.securityPosture.items) { item in
                    HStack(alignment: .top, spacing: 12) {
                        StatusDot(severity: item.severity)
                            .padding(.top, 5)
                        VStack(alignment: .leading, spacing: 3) {
                            HStack {
                                Text(item.title)
                                    .font(.body.weight(.semibold))
                                Spacer()
                                Text(item.statusText)
                                    .font(.callout.weight(.medium))
                                    .foregroundStyle(item.severity.color)
                            }
                            Text(item.explanation)
                                .font(.callout)
                                .foregroundStyle(.secondary)
                            if let remediation = item.remediation {
                                Text("Action : \(remediation)")
                                    .font(.caption)
                                    .foregroundStyle(DoctorPalette.amber)
                            }
                        }
                    }
                    .padding(.vertical, 6)
                    Divider()
                }
            }
            .padding(24)
        }
    }

    // MARK: - Helpers

    private func pickCustomFolderAndScan() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true
        panel.prompt = "Analyser"
        if panel.runModal() == .OK, !panel.urls.isEmpty {
            appState.antivirus.startScan(mode: .custom, customTargets: panel.urls)
        }
    }

    private func handleDrop(providers: [NSItemProvider]) -> Bool {
        var urls: [URL] = []
        let group = DispatchGroup()
        for provider in providers where provider.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) {
            group.enter()
            provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
                if let data = item as? Data, let url = URL(dataRepresentation: data, relativeTo: nil) {
                    urls.append(url)
                }
                group.leave()
            }
        }
        group.notify(queue: .main) {
            if !urls.isEmpty {
                appState.antivirus.startScan(mode: .custom, customTargets: urls)
            }
        }
        return true
    }
}
