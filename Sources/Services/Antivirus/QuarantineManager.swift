import CryptoKit
import Foundation

@MainActor
@Observable
final class QuarantineManager {
    private(set) var records: [QuarantineRecord] = []
    private(set) var exclusions: [ExclusionRule] = []

    let vaultDirectory: URL
    private let manifestURL: URL
    private let exclusionsURL: URL
    private let keyURL: URL

    init(baseDirectory: URL? = nil) {
        let appSupport = baseDirectory ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("DocteurMac", isDirectory: true)
        self.vaultDirectory = appSupport.appendingPathComponent("Quarantine", isDirectory: true)
        self.manifestURL = appSupport.appendingPathComponent("quarantine-manifest.json")
        self.exclusionsURL = appSupport.appendingPathComponent("exclusions.json")
        self.keyURL = appSupport.appendingPathComponent(".vault.key")

        try? FileManager.default.createDirectory(at: vaultDirectory, withIntermediateDirectories: true)
        loadState()
    }

    func quarantine(fileURL: URL, threat: ThreatDetection) throws -> QuarantineRecord {
        let data = try Data(contentsOf: fileURL)
        let key = try loadOrCreateKey()
        let sealed = try AES.GCM.seal(data, using: key)
        guard let combined = sealed.combined else {
            throw NSError(domain: "DocteurMac.Quarantine", code: 1, userInfo: [NSLocalizedDescriptionKey: "Impossible de chiffrer le fichier."])
        }

        let id = UUID()
        let encryptedFileName = "\(id.uuidString).dmquarantine"
        let destURL = vaultDirectory.appendingPathComponent(encryptedFileName)
        try combined.write(to: destURL, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o400], ofItemAtPath: destURL.path)

        try FileManager.default.removeItem(at: fileURL)

        let record = QuarantineRecord(
            id: id,
            originalPath: fileURL.path,
            fileName: fileURL.lastPathComponent,
            threatName: threat.threatName,
            category: threat.category,
            sha256: threat.sha256,
            fileSize: threat.fileSize,
            encryptedFileName: encryptedFileName,
            quarantinedAt: Date()
        )
        records.insert(record, at: 0)
        saveManifest()
        return record
    }

    func restore(record: QuarantineRecord) throws {
        let encryptedURL = vaultDirectory.appendingPathComponent(record.encryptedFileName)
        let combined = try Data(contentsOf: encryptedURL)
        let key = try loadOrCreateKey()
        let box = try AES.GCM.SealedBox(combined: combined)
        let plaintext = try AES.GCM.open(box, using: key)

        let restoreURL = URL(fileURLWithPath: record.originalPath)
        try FileManager.default.createDirectory(at: restoreURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try plaintext.write(to: restoreURL, options: .atomic)

        try? FileManager.default.removeItem(at: encryptedURL)
        records.removeAll { $0.id == record.id }
        saveManifest()
    }

    func permanentlyDelete(record: QuarantineRecord) {
        let encryptedURL = vaultDirectory.appendingPathComponent(record.encryptedFileName)
        try? FileManager.default.removeItem(at: encryptedURL)
        records.removeAll { $0.id == record.id }
        saveManifest()
    }

    func addExclusion(path: String?, sha256: String?, reason: String) {
        let rule = ExclusionRule(
            id: UUID(),
            path: path,
            sha256: sha256,
            reason: reason,
            createdAt: Date()
        )
        exclusions.insert(rule, at: 0)
        saveExclusions()
    }

    func removeExclusion(id: UUID) {
        exclusions.removeAll { $0.id == id }
        saveExclusions()
    }

    func isExcluded(path: String, sha256: String?) -> Bool {
        exclusions.contains { rule in
            if let rulePath = rule.path, path == rulePath || path.hasPrefix(rulePath + "/") {
                return true
            }
            if let sha256, let ruleHash = rule.sha256, sha256 == ruleHash {
                return true
            }
            return false
        }
    }

    private func loadOrCreateKey() throws -> SymmetricKey {
        if let existing = try? Data(contentsOf: keyURL), existing.count == 32 {
            return SymmetricKey(data: existing)
        }
        let newKey = SymmetricKey(size: .bits256)
        let raw = newKey.withUnsafeBytes { Data($0) }
        try raw.write(to: keyURL, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: keyURL.path)
        return newKey
    }

    private func loadState() {
        if let data = try? Data(contentsOf: manifestURL),
           let decoded = try? JSONDecoder().decode([QuarantineRecord].self, from: data) {
            records = decoded
        }
        if let data = try? Data(contentsOf: exclusionsURL),
           let decoded = try? JSONDecoder().decode([ExclusionRule].self, from: data) {
            exclusions = decoded
        }
    }

    private func saveManifest() {
        if let data = try? JSONEncoder().encode(records) {
            try? data.write(to: manifestURL, options: .atomic)
        }
    }

    private func saveExclusions() {
        if let data = try? JSONEncoder().encode(exclusions) {
            try? data.write(to: exclusionsURL, options: .atomic)
        }
    }
}
