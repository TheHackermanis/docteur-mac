import Foundation

enum NavigationSection: String, CaseIterable, Identifiable, Codable, Sendable {
    case dashboard
    case antivirus
    case system
    case cleaner
    case apps
    case network

    var id: String { rawValue }

    var title: String {
        switch self {
        case .dashboard: "Bilan"
        case .antivirus: "Antivirus"
        case .system: "Système"
        case .cleaner: "Éboueur"
        case .apps: "Applications"
        case .network: "Réseau"
        }
    }

    var systemImage: String {
        switch self {
        case .dashboard: "stethoscope"
        case .antivirus: "checkmark.shield"
        case .system: "cpu"
        case .cleaner: "trash"
        case .apps: "square.stack.3d.up"
        case .network: "network"
        }
    }

    var isDiagnosticGroup: Bool {
        switch self {
        case .dashboard, .antivirus, .system: true
        case .cleaner, .apps, .network: false
        }
    }
}

enum MenuBarStripMetric: String, CaseIterable, Identifiable, Codable, Sendable {
    case cpu
    case ram
    case battery
    case disk
    case network
    case shield

    var id: String { rawValue }

    var title: String {
        switch self {
        case .cpu: "Processeur (% CPU)"
        case .ram: "Mémoire (RAM)"
        case .battery: "Batterie (%)"
        case .disk: "Disque libre"
        case .network: "Débit réseau"
        case .shield: "État du bouclier"
        }
    }

    var shortLabel: String {
        switch self {
        case .cpu: "CPU"
        case .ram: "RAM"
        case .battery: "Bat."
        case .disk: "SSD"
        case .network: "Rés."
        case .shield: "Bouclier"
        }
    }
}

enum MenuBarModule: String, CaseIterable, Identifiable, Codable, Sendable {
    case antivirusShield
    case cpuAndMemory
    case battery
    case storageCleaner
    case networkLive

    var id: String { rawValue }

    var title: String {
        switch self {
        case .antivirusShield: "Bouclier Antivirus"
        case .cpuAndMemory: "Processeur & Mémoire"
        case .battery: "Batterie & Énergie"
        case .storageCleaner: "Stockage & Éboueur"
        case .networkLive: "Activité Réseau"
        }
    }

    var systemImage: String {
        switch self {
        case .antivirusShield: "checkmark.shield"
        case .cpuAndMemory: "cpu"
        case .battery: "battery.75percent"
        case .storageCleaner: "internaldrive"
        case .networkLive: "network"
        }
    }
}
