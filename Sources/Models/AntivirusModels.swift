import Foundation

enum AntivirusSubTab: String, CaseIterable, Identifiable, Sendable {
    case scan = "Analyse"
    case shield = "Bouclier temps réel"
    case persistence = "Persistance"
    case quarantine = "Quarantaine"
    case posture = "Sécurité macOS"
    var id: String { rawValue }
}

enum AntivirusScanMode: String, CaseIterable, Identifiable, Sendable {
    case quick
    case full
    case persistence
    case custom

    var id: String { rawValue }

    var title: String {
        switch self {
        case .quick: "Analyse rapide"
        case .full: "Analyse complète"
        case .persistence: "Persistance"
        case .custom: "Dossier ciblé"
        }
    }

    var subtitle: String {
        switch self {
        case .quick: "Téléchargements, Bureau, /tmp, agents de démarrage, processus actifs"
        case .full: "Applications, dossier utilisateur complet, agents et zones sensibles"
        case .persistence: "LaunchAgents, LaunchDaemons, cron, shell RC, extensions, hosts"
        case .custom: "Glissez un dossier ou choisissez une cible précise"
        }
    }

    var systemImage: String {
        switch self {
        case .quick: "bolt.shield"
        case .full: "shield.lefthalf.filled"
        case .persistence: "list.bullet.rectangle"
        case .custom: "folder.badge.questionmark"
        }
    }
}

enum CodeSignatureStatus: Equatable, Hashable, Sendable {
    case appleSigned
    case developerIDSigned(teamName: String, teamID: String)
    case adHocSigned
    case unsigned
    case invalidOrTampered(Int32)
    case notApplicable

    var label: String {
        switch self {
        case .appleSigned: "Signé Apple"
        case .developerIDSigned(let teamName, _): "Développeur : \(teamName)"
        case .adHocSigned: "Signature ad-hoc"
        case .unsigned: "Non signé"
        case .invalidOrTampered(let code): "Signature invalide (\(code))"
        case .notApplicable: "Non applicable"
        }
    }

    var severity: Severity {
        switch self {
        case .appleSigned, .developerIDSigned, .notApplicable: .safe
        case .adHocSigned, .unsigned: .warning
        case .invalidOrTampered: .critical
        }
    }
}

struct ThreatDetection: Identifiable, Hashable, Sendable {
    let id: UUID
    let fileURL: URL
    let threatName: String
    let category: String
    let engine: String
    let severity: Severity
    let sha256: String
    let fileSize: Int64
    let matchedIndicators: [String]
    let signatureStatus: CodeSignatureStatus
    let isQuarantinedAttribute: Bool
    let detectedAt: Date
    let explanation: String

    init(
        id: UUID = UUID(),
        fileURL: URL,
        threatName: String,
        category: String,
        engine: String,
        severity: Severity,
        sha256: String,
        fileSize: Int64,
        matchedIndicators: [String],
        signatureStatus: CodeSignatureStatus,
        isQuarantinedAttribute: Bool,
        detectedAt: Date = Date(),
        explanation: String
    ) {
        self.id = id
        self.fileURL = fileURL
        self.threatName = threatName
        self.category = category
        self.engine = engine
        self.severity = severity
        self.sha256 = sha256
        self.fileSize = fileSize
        self.matchedIndicators = matchedIndicators
        self.signatureStatus = signatureStatus
        self.isQuarantinedAttribute = isQuarantinedAttribute
        self.detectedAt = detectedAt
        self.explanation = explanation
    }

    var fileName: String { fileURL.lastPathComponent }
}

struct QuarantineRecord: Identifiable, Codable, Hashable, Sendable {
    let id: UUID
    let originalPath: String
    let fileName: String
    let threatName: String
    let category: String
    let sha256: String
    let fileSize: Int64
    let encryptedFileName: String
    let quarantinedAt: Date
}

struct ExclusionRule: Identifiable, Codable, Hashable, Sendable {
    let id: UUID
    let path: String?
    let sha256: String?
    let reason: String
    let createdAt: Date
}

enum PersistenceKind: String, CaseIterable, Sendable {
    case launchAgentUser = "LaunchAgent Utilisateur"
    case launchAgentSystem = "LaunchAgent Système"
    case launchDaemon = "LaunchDaemon"
    case cron = "Tâche Cron"
    case shellProfile = "Script Shell"
    case browserExtension = "Extension Navigateur"
    case hostsFile = "Fichier /etc/hosts"
}

struct PersistenceEntry: Identifiable, Hashable, Sendable {
    let id: UUID
    let name: String
    let kind: PersistenceKind
    let sourceURL: URL
    let targetExecutable: String?
    let signatureStatus: CodeSignatureStatus
    let riskSeverity: Severity
    let riskReason: String
    let isEnabled: Bool
}

struct ShieldEvent: Identifiable, Hashable, Sendable {
    let id: UUID
    let timestamp: Date
    let fileURL: URL
    let verdict: Severity
    let summary: String
}

struct SecurityPostureItem: Identifiable, Hashable, Sendable {
    let id: String
    let title: String
    let isEnabled: Bool
    let severity: Severity
    let statusText: String
    let explanation: String
    let remediation: String?
}

struct ScanHistoryEntry: Identifiable, Codable, Hashable, Sendable {
    let id: UUID
    let date: Date
    let modeTitle: String
    let scannedCount: Int
    let threatCount: Int
    let durationSeconds: Double
}
