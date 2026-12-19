import Foundation

struct DiskUsageSummary: Sendable {
    let totalBytes: Int64
    let availableBytes: Int64
    let usedBytes: Int64
    let folderBreakdown: [FolderSizeItem]

    var usedFraction: Double {
        guard totalBytes > 0 else { return 0 }
        return min(1.0, Double(usedBytes) / Double(totalBytes))
    }

    static let empty = DiskUsageSummary(totalBytes: 0, availableBytes: 0, usedBytes: 0, folderBreakdown: [])
}

struct FolderSizeItem: Identifiable, Hashable, Sendable {
    let id = UUID()
    let name: String
    let url: URL
    let sizeBytes: Int64
}

enum JunkCategoryKind: String, CaseIterable, Identifiable, Sendable {
    case appCaches
    case logsAndCrashes
    case trash
    case oldInstallers
    case developerCaches
    case browserCaches
    case mailDownloads

    var id: String { rawValue }

    var title: String {
        switch self {
        case .appCaches: "Caches d'applications"
        case .logsAndCrashes: "Journaux & Rapports de crash"
        case .trash: "Corbeille"
        case .oldInstallers: "Installateurs anciens (.dmg / .pkg)"
        case .developerCaches: "Caches Développeur (Xcode, npm, Homebrew)"
        case .browserCaches: "Caches Navigateurs"
        case .mailDownloads: "Pièces jointes Mail en cache"
        }
    }

    var systemImage: String {
        switch self {
        case .appCaches: "square.grid.2x2"
        case .logsAndCrashes: "doc.text.magnifyingglass"
        case .trash: "trash"
        case .oldInstallers: "opticaldiscdrive"
        case .developerCaches: "hammer"
        case .browserCaches: "safari"
        case .mailDownloads: "envelope"
        }
    }

    var explanation: String {
        switch self {
        case .appCaches: "Fichiers temporaires recréés automatiquement au besoin par vos applications."
        case .logsAndCrashes: "Anciens journaux système et rapports d'erreurs."
        case .trash: "Éléments déjà mis à la corbeille qui occupent encore le SSD."
        case .oldInstallers: "Images disque et paquets d'installation téléchargés depuis plus de 14 jours."
        case .developerCaches: "DerivedData Xcode, simulateurs et caches de gestionnaires de paquets."
        case .browserCaches: "Caches disque de Chrome, Brave, Arc, Edge et Firefox."
        case .mailDownloads: "Copies locales de pièces jointes déjà ouvertes dans Mail."
        }
    }
}

struct JunkItem: Identifiable, Hashable, Sendable {
    let id = UUID()
    let name: String
    let url: URL
    let sizeBytes: Int64
    let category: JunkCategoryKind
    var isSelected: Bool
    let isInsideTrash: Bool
}

struct JunkCategoryGroup: Identifiable, Sendable {
    let kind: JunkCategoryKind
    var items: [JunkItem]
    var isExpanded: Bool = false

    var id: JunkCategoryKind { kind }

    var totalBytes: Int64 {
        items.reduce(0) { $0 + $1.sizeBytes }
    }

    var selectedBytes: Int64 {
        items.filter(\.isSelected).reduce(0) { $0 + $1.sizeBytes }
    }

    var allSelected: Bool {
        !items.isEmpty && items.allSatisfy(\.isSelected)
    }
}

enum LargeFileKind: String, CaseIterable, Identifiable, Sendable {
    case all = "Tous"
    case video = "Vidéos"
    case diskImage = "Images disque"
    case archive = "Archives"
    case document = "Documents"
    case other = "Autres"

    var id: String { rawValue }
}

struct LargeFileItem: Identifiable, Hashable, Sendable {
    let id = UUID()
    let name: String
    let url: URL
    let sizeBytes: Int64
    let modifiedAt: Date
    let kind: LargeFileKind
}

struct DuplicateFileEntry: Identifiable, Hashable, Sendable {
    let id = UUID()
    let url: URL
    let modifiedAt: Date
    let isOriginal: Bool
    var isSelectedForTrash: Bool
}

struct DuplicateGroup: Identifiable, Sendable {
    let id = UUID()
    let sha256: String
    let fileSize: Int64
    var entries: [DuplicateFileEntry]

    var reclaimableBytes: Int64 {
        Int64(entries.filter(\.isSelectedForTrash).count) * fileSize
    }
}
