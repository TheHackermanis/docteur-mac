import AppKit
import SwiftUI

struct CleanerView: View {
    @Environment(AppState.self) private var appState

    enum CleanerTab: String, CaseIterable, Identifiable {
        case junk = "Nettoyage rapide"
        case largeFiles = "Gros fichiers"
        case duplicates = "Doublons"
        var id: String { rawValue }
    }

    @State private var selectedTab: CleanerTab = .junk
    @State private var largeThresholdMB: Int64 = 100
    @State private var largeKindFilter: LargeFileKind = .all
    @State private var confirmClean = false

    var body: some View {
        VStack(spacing: 0) {
            diskHeaderStrip
                .padding(.horizontal, 24)
                .padding(.vertical, 16)
            Divider()
            tabContent
        }
        .toolbar {
            ToolbarItem(placement: .principal) {
                Picker("Mode Éboueur", selection: $selectedTab) {
                    ForEach(CleanerTab.allCases) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
            }
        }
        .task {
            await appState.junkCleaner.loadDiskBreakdownIfNeeded()
        }
    }

    private var diskHeaderStrip: some View {
        let disk = appState.junkCleaner.diskSummary
        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                Text("Disque Macintosh HD")
                    .font(.headline)
                Spacer()
                Text("\(Formatting.bytes(disk.availableBytes)) disponibles sur \(Formatting.bytes(disk.totalBytes))")
                    .font(.callout.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            InlineMeterBar(
                fraction: disk.usedFraction,
                tint: disk.usedFraction > 0.88 ? DoctorPalette.crimson : DoctorPalette.cobalt,
                height: 7
            )
            if !disk.folderBreakdown.isEmpty {
                HStack(spacing: 16) {
                    ForEach(disk.folderBreakdown.prefix(5)) { folder in
                        Text("\(folder.name) : \(Formatting.bytes(folder.sizeBytes))")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var tabContent: some View {
        switch selectedTab {
        case .junk: junkView
        case .largeFiles: largeFilesView
        case .duplicates: duplicatesView
        }
    }

    private var junkView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    SectionHeaderView(
                        title: "Fichiers inutiles et caches",
                        subtitle: "Sélectionnez les catégories à envoyer vers la Corbeille."
                    )
                    Spacer()
                    Button("Analyser") {
                        Task { await appState.junkCleaner.scanJunk() }
                    }
                    .disabled(appState.junkCleaner.isScanningJunk)

                    if appState.junkCleaner.selectedJunkBytes > 0 {
                        Button("Nettoyer \(Formatting.bytes(appState.junkCleaner.selectedJunkBytes))") {
                            confirmClean = true
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(appState.junkCleaner.isCleaningJunk)
                    }
                }

                if let report = appState.junkCleaner.lastCleanReport {
                    StatusDotText(text: report, severity: .safe)
                }

                if appState.junkCleaner.isScanningJunk {
                    ProgressView("Analyse des caches, journaux et installateurs…")
                        .padding(.vertical, 24)
                } else if appState.junkCleaner.junkCategories.isEmpty {
                    ContentUnavailableView(
                        "Prêt pour l'analyse",
                        systemImage: "trash",
                        description: Text("Cliquez sur Analyser pour repérer les caches, journaux et anciens installateurs.")
                    )
                    .frame(minHeight: 200)
                } else {
                    VStack(spacing: 0) {
                        ForEach(appState.junkCleaner.junkCategories) { group in
                            VStack(alignment: .leading, spacing: 0) {
                                HStack(spacing: 10) {
                                    Toggle("", isOn: Binding(
                                        get: { group.allSelected },
                                        set: { appState.junkCleaner.toggleCategory(group.kind, selected: $0) }
                                    ))
                                    .labelsHidden()

                                    Image(systemName: group.kind.systemImage)
                                        .foregroundStyle(.secondary)
                                        .frame(width: 20)

                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(group.kind.title)
                                            .font(.body.weight(.medium))
                                        Text(group.kind.explanation)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }

                                    Spacer()

                                    Text(Formatting.bytes(group.totalBytes))
                                        .font(.body.monospacedDigit().weight(.medium))

                                    Button {
                                        appState.junkCleaner.toggleExpanded(group.kind)
                                    } label: {
                                        Image(systemName: group.isExpanded ? "chevron.up" : "chevron.down")
                                    }
                                    .buttonStyle(.plain)
                                }
                                .padding(.vertical, 10)

                                if group.isExpanded {
                                    ForEach(group.items) { item in
                                        HStack(spacing: 10) {
                                            Spacer().frame(width: 26)
                                            Toggle("", isOn: Binding(
                                                get: { item.isSelected },
                                                set: { appState.junkCleaner.toggleItem(category: group.kind, itemID: item.id, selected: $0) }
                                            ))
                                            .labelsHidden()
                                            Text(item.name)
                                                .font(.callout)
                                            Spacer()
                                            Text(Formatting.bytes(item.sizeBytes))
                                                .font(.callout.monospacedDigit())
                                                .foregroundStyle(.secondary)
                                            Button("Révéler") {
                                                NSWorkspace.shared.activateFileViewerSelecting([item.url])
                                            }
                                            .controlSize(.mini)
                                        }
                                        .padding(.vertical, 4)
                                    }
                                }
                                Divider()
                            }
                        }
                    }
                }
            }
            .padding(24)
        }
        .confirmationDialog(
            "Nettoyer \(Formatting.bytes(appState.junkCleaner.selectedJunkBytes)) ?",
            isPresented: $confirmClean,
            titleVisibility: .visible
        ) {
            Button("Nettoyer la sélection", role: .destructive) {
                Task { await appState.junkCleaner.cleanSelectedJunk() }
            }
            Button("Annuler", role: .cancel) {}
        } message: {
            Text("Les éléments sélectionnés seront déplacés vers la Corbeille (les éléments déjà dans la Corbeille seront supprimés).")
        }
    }

    private var largeFilesView: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Picker("Seuil", selection: $largeThresholdMB) {
                    Text("≥ 50 Mo").tag(Int64(50))
                    Text("≥ 100 Mo").tag(Int64(100))
                    Text("≥ 250 Mo").tag(Int64(250))
                    Text("≥ 500 Mo").tag(Int64(500))
                }
                .frame(width: 140)

                Picker("Type", selection: $largeKindFilter) {
                    ForEach(LargeFileKind.allCases) { kind in
                        Text(kind.rawValue).tag(kind)
                    }
                }
                .frame(width: 160)

                Spacer()

                Button("Rechercher") {
                    Task { await appState.junkCleaner.scanLargeFiles(minSizeBytes: largeThresholdMB * 1024 * 1024) }
                }
                .disabled(appState.junkCleaner.isScanningLargeFiles)
            }
            .padding(16)

            Divider()

            let filtered = appState.junkCleaner.largeFiles.filter {
                largeKindFilter == .all || $0.kind == largeKindFilter
            }

            if appState.junkCleaner.isScanningLargeFiles {
                ProgressView("Recherche des gros fichiers…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if filtered.isEmpty {
                ContentUnavailableView(
                    "Aucun gros fichier listé",
                    systemImage: "doc.badge.ellipsis",
                    description: Text("Cliquez sur Rechercher pour scanner votre dossier personnel.")
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Table(filtered) {
                    TableColumn("Fichier") { item in
                        Text(item.name).font(.callout.weight(.medium))
                    }
                    TableColumn("Catégorie") { item in
                        Text(item.kind.rawValue).foregroundStyle(.secondary)
                    }.width(120)
                    TableColumn("Taille") { item in
                        Text(Formatting.bytes(item.sizeBytes)).font(.callout.monospacedDigit())
                    }.width(95)
                    TableColumn("Modifié") { item in
                        Text(Formatting.relativeDate(item.modifiedAt)).foregroundStyle(.secondary)
                    }.width(110)
                    TableColumn("") { item in
                        HStack(spacing: 6) {
                            Button("Révéler") {
                                NSWorkspace.shared.activateFileViewerSelecting([item.url])
                            }
                            .controlSize(.mini)
                            Button("Corbeille", role: .destructive) {
                                Task { await appState.junkCleaner.trashLargeFile(item) }
                            }
                            .controlSize(.mini)
                        }
                    }.width(145)
                }
            }
        }
    }

    private var duplicatesView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    SectionHeaderView(
                        title: "Détecteur de doublons (SHA-256)",
                        subtitle: "Analyse Téléchargements, Documents et Bureau. Conserve automatiquement la copie la plus ancienne."
                    )
                    Spacer()
                    Button("Scanner les doublons") {
                        let home = FileManager.default.homeDirectoryForCurrentUser
                        let targets = [
                            home.appendingPathComponent("Downloads"),
                            home.appendingPathComponent("Documents"),
                            home.appendingPathComponent("Desktop"),
                        ]
                        Task { await appState.junkCleaner.scanDuplicates(in: targets) }
                    }
                    .disabled(appState.junkCleaner.isScanningDuplicates)

                    let reclaim = appState.junkCleaner.duplicateGroups.reduce(0) { $0 + $1.reclaimableBytes }
                    if reclaim > 0 {
                        Button("Supprimer les doublons (\(Formatting.bytes(reclaim)))") {
                            Task { await appState.junkCleaner.trashSelectedDuplicates() }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }

                if appState.junkCleaner.isScanningDuplicates {
                    ProgressView("Comparaison par taille et empreinte SHA-256…")
                        .padding(.vertical, 24)
                } else if appState.junkCleaner.duplicateGroups.isEmpty {
                    ContentUnavailableView(
                        "Aucun doublon affiché",
                        systemImage: "doc.on.doc",
                        description: Text("Lancez une analyse pour repérer les fichiers identiques au bit près.")
                    )
                    .frame(minHeight: 180)
                } else {
                    ForEach(appState.junkCleaner.duplicateGroups) { group in
                        VStack(alignment: .leading, spacing: 6) {
                            Text("\(group.entries.first?.url.lastPathComponent ?? "Fichier") · \(Formatting.bytes(group.fileSize)) chacun")
                                .font(.body.weight(.semibold))
                            ForEach(group.entries) { entry in
                                HStack(spacing: 10) {
                                    Toggle("", isOn: Binding(
                                        get: { entry.isSelectedForTrash },
                                        set: { appState.junkCleaner.toggleDuplicateSelection(groupID: group.id, entryID: entry.id, selected: $0) }
                                    ))
                                    .labelsHidden()
                                    .disabled(entry.isOriginal)

                                    Text(entry.url.path)
                                        .font(.caption.monospaced())
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    Spacer()
                                    if entry.isOriginal {
                                        Text("Original conservé")
                                            .font(.caption)
                                            .foregroundStyle(DoctorPalette.healthy)
                                    }
                                }
                            }
                        }
                        .padding(.vertical, 8)
                        Divider()
                    }
                }
            }
            .padding(24)
        }
    }
}
