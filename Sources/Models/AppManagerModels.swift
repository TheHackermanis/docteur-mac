import Foundation

struct AppAssociatedFile: Identifiable, Hashable, Sendable {
    let id = UUID()
    let url: URL
    let locationLabel: String
    let sizeBytes: Int64
    var isSelected: Bool = true
}

struct InstalledAppItem: Identifiable, Hashable, Sendable {
    let id: String
    let name: String
    let bundleIdentifier: String?
    let version: String
    let appURL: URL
    let appSizeBytes: Int64
    let lastOpenedDate: Date?
    let signatureStatus: CodeSignatureStatus
    var associatedFiles: [AppAssociatedFile]

    var totalReclaimableBytes: Int64 {
        appSizeBytes + associatedFiles.filter(\.isSelected).reduce(0) { $0 + $1.sizeBytes }
    }
}

struct OrphanLeftoverItem: Identifiable, Hashable, Sendable {
    let id = UUID()
    let name: String
    let url: URL
    let locationLabel: String
    let sizeBytes: Int64
    var isSelected: Bool = true
}

struct StartupItem: Identifiable, Hashable, Sendable {
    let id = UUID()
    let label: String
    let sourceLabel: String
    let plistURL: URL?
    let executablePath: String?
    let isUserAgent: Bool
    var isEnabled: Bool
    let signatureStatus: CodeSignatureStatus
}
