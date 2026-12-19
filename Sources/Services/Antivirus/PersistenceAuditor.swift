import Foundation

enum PersistenceAuditor {
    static func auditAll(yaraEngine: YARAEngine) async -> [PersistenceEntry] {
        async let syncEntries = Task.detached(priority: .userInitiated) {
            var entries: [PersistenceEntry] = []
            entries.append(contentsOf: auditLaunchDirectories(yaraEngine: yaraEngine))
            entries.append(contentsOf: auditShellProfiles())
            entries.append(contentsOf: auditHostsFile())
            entries.append(contentsOf: auditBrowserExtensions())
            return entries
        }.value
        async let cronEntries = auditCronJobs()
        let combined = await syncEntries + cronEntries
        return combined.sorted { $0.riskSeverity > $1.riskSeverity }
    }

    private static func auditCronJobs() async -> [PersistenceEntry] {
        let result = await ShellRunner.run(executable: "/usr/bin/crontab", arguments: ["-l"], timeoutSeconds: 4)
        guard result.exitCode == 0 else { return [] }
        var entries: [PersistenceEntry] = []
        for raw in result.stdout.split(separator: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let lower = line.lowercased()
            let suspicious = lower.contains("curl ") || lower.contains("wget ") || lower.contains("base64")
                || lower.contains("/tmp/") || lower.contains("osascript") || lower.contains("/dev/tcp")
            entries.append(PersistenceEntry(
                id: UUID(),
                name: String(line.prefix(48)),
                kind: .cron,
                sourceURL: URL(fileURLWithPath: "/usr/bin/crontab"),
                targetExecutable: line,
                signatureStatus: .notApplicable,
                riskSeverity: suspicious ? .critical : .info,
                riskReason: suspicious
                    ? "Tâche cron contenant une commande potentiellement dangereuse."
                    : "Tâche cron planifiée : \(line)",
                isEnabled: true
            ))
        }
        return entries
    }

    private static func auditLaunchDirectories(yaraEngine: YARAEngine) -> [PersistenceEntry] {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser.path
        let targets: [(path: String, kind: PersistenceKind)] = [
            ("\(home)/Library/LaunchAgents", .launchAgentUser),
            ("/Library/LaunchAgents", .launchAgentSystem),
            ("/Library/LaunchDaemons", .launchDaemon),
        ]

        var results: [PersistenceEntry] = []
        for (dirPath, kind) in targets {
            let dirURL = URL(fileURLWithPath: dirPath)
            guard let files = try? fm.contentsOfDirectory(at: dirURL, includingPropertiesForKeys: nil) else { continue }
            for fileURL in files where fileURL.pathExtension == "plist" {
                results.append(inspectLaunchPlist(url: fileURL, kind: kind, yaraEngine: yaraEngine))
            }
        }
        return results
    }

    private static func inspectLaunchPlist(url: URL, kind: PersistenceKind, yaraEngine: YARAEngine) -> PersistenceEntry {
        guard let data = try? Data(contentsOf: url),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            return PersistenceEntry(
                id: UUID(),
                name: url.lastPathComponent,
                kind: kind,
                sourceURL: url,
                targetExecutable: nil,
                signatureStatus: .unsigned,
                riskSeverity: .warning,
                riskReason: "Impossible de lire le fichier plist.",
                isEnabled: true
            )
        }

        let label = (plist["Label"] as? String) ?? url.deletingPathExtension().lastPathComponent
        let disabled = (plist["Disabled"] as? Bool) ?? false
        let programArgs = plist["ProgramArguments"] as? [String]
        let executable = (plist["Program"] as? String) ?? programArgs?.first
        let fullCommand = ([plist["Program"] as? String].compactMap { $0 } + (programArgs ?? [])).joined(separator: " ")

        var severity: Severity = .safe
        var reason = "Agent vérifié."
        var sigStatus: CodeSignatureStatus = .notApplicable

        if let exe = executable {
            let exeURL = URL(fileURLWithPath: exe)
            if FileManager.default.fileExists(atPath: exe) {
                sigStatus = CodeSignatureVerifier.verify(url: exeURL)
                if case .invalidOrTampered = sigStatus {
                    severity = .critical
                    reason = "Le binaire cible possède une signature invalide ou altérée."
                } else if exe.hasPrefix("/tmp/") || exe.hasPrefix("/private/tmp/") || exe.contains("/.") {
                    severity = .critical
                    reason = "Exécution depuis un dossier temporaire ou caché (\(exe))."
                } else if sigStatus == .unsigned && !exe.hasPrefix("/bin/") && !exe.hasPrefix("/usr/bin/") {
                    severity = .warning
                    reason = "Binaire cible non signé."
                }
            } else {
                severity = .info
                reason = "Binaire cible introuvable (orphelin)."
            }
        }

        // Check shell/script inline persistence tricks
        let lowerCmd = fullCommand.lowercased()
        if lowerCmd.contains("curl ") || lowerCmd.contains("base64") || lowerCmd.contains("osascript -e") || lowerCmd.contains("/dev/tcp") {
            severity = .critical
            reason = "Commande suspecte détectée dans les arguments de lancement."
        }

        // Run YARA/heuristics on plist + target if small
        if let target = executable,
           FileManager.default.fileExists(atPath: target),
           let targetData = try? Data(contentsOf: URL(fileURLWithPath: target)),
           targetData.count <= 4 * 1024 * 1024 {
            let kindFile = YARAFileKind.detect(data: targetData, url: URL(fileURLWithPath: target))
            let yaraHits = yaraEngine.scan(data: targetData, fileKind: kindFile, fileSize: Int64(targetData.count))
            if let first = yaraHits.first {
                severity = .critical
                reason = "Signature détectée : \(first.description)"
            }
        }

        return PersistenceEntry(
            id: UUID(),
            name: label,
            kind: kind,
            sourceURL: url,
            targetExecutable: executable,
            signatureStatus: sigStatus,
            riskSeverity: severity,
            riskReason: reason,
            isEnabled: !disabled
        )
    }

    private static func auditShellProfiles() -> [PersistenceEntry] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let profiles = [".zshrc", ".zprofile", ".bashrc", ".bash_profile"]
        var results: [PersistenceEntry] = []

        for name in profiles {
            let url = URL(fileURLWithPath: "\(home)/\(name)")
            guard let content = try? String(contentsOf: url, encoding: .utf8) else { continue }
            let lower = content.lowercased()

            var severity: Severity = .safe
            var reason = "Profil shell sain."

            if lower.contains("dyld_insert_libraries") {
                severity = .critical
                reason = "Injection DYLD_INSERT_LIBRARIES détectée."
            } else if (lower.contains("curl ") && lower.contains("| sh")) || lower.contains("base64 -d") {
                severity = .critical
                reason = "Téléchargement ou décodage exécuté automatiquement à l'ouverture du terminal."
            } else if lower.contains("alias sudo=") {
                severity = .critical
                reason = "Détournement potentiel de la commande sudo (alias sudo=)."
            }

            results.append(PersistenceEntry(
                id: UUID(),
                name: name,
                kind: .shellProfile,
                sourceURL: url,
                targetExecutable: nil,
                signatureStatus: .notApplicable,
                riskSeverity: severity,
                riskReason: reason,
                isEnabled: true
            ))
        }
        return results
    }

    private static func auditHostsFile() -> [PersistenceEntry] {
        let url = URL(fileURLWithPath: "/etc/hosts")
        guard let content = try? String(contentsOf: url, encoding: .utf8) else { return [] }
        var suspiciousHosts: [String] = []

        let watchedDomains = ["apple.com", "icloud.com", "virustotal.com", "malwarebytes.com", "google.com", "github.com"]
        for rawLine in content.split(separator: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let parts = line.split(whereSeparator: \.isWhitespace)
            guard parts.count >= 2 else { continue }
            let ip = String(parts[0])
            let host = String(parts[1]).lowercased()
            if ip != "127.0.0.1" && ip != "::1" && ip != "0.0.0.0" {
                if watchedDomains.contains(where: { host.contains($0) }) {
                    suspiciousHosts.append("\(host) -> \(ip)")
                }
            }
        }

        return [PersistenceEntry(
            id: UUID(),
            name: "/etc/hosts",
            kind: .hostsFile,
            sourceURL: url,
            targetExecutable: nil,
            signatureStatus: .notApplicable,
            riskSeverity: suspiciousHosts.isEmpty ? .safe : .warning,
            riskReason: suspiciousHosts.isEmpty
                ? "Aucune redirection suspecte."
                : "Redirections détectées : \(suspiciousHosts.joined(separator: ", "))",
            isEnabled: true
        )]
    }

    private static func auditBrowserExtensions() -> [PersistenceEntry] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let browserRoots: [(name: String, path: String)] = [
            ("Chrome", "\(home)/Library/Application Support/Google/Chrome/Default/Extensions"),
            ("Brave", "\(home)/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions"),
            ("Arc", "\(home)/Library/Application Support/Arc/User Data/Default/Extensions"),
            ("Edge", "\(home)/Library/Application Support/Microsoft Edge/Default/Extensions"),
        ]

        var results: [PersistenceEntry] = []
        let fm = FileManager.default
        for (browser, rootPath) in browserRoots {
            let rootURL = URL(fileURLWithPath: rootPath)
            guard let extIDs = try? fm.contentsOfDirectory(at: rootURL, includingPropertiesForKeys: nil) else { continue }
            for extDir in extIDs where extDir.hasDirectoryPath {
                guard let versions = try? fm.contentsOfDirectory(at: extDir, includingPropertiesForKeys: nil),
                      let latest = versions.first(where: { $0.hasDirectoryPath }) else { continue }
                let manifestURL = latest.appendingPathComponent("manifest.json")
                guard let data = try? Data(contentsOf: manifestURL),
                      let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { continue }
                let rawName = (json["name"] as? String) ?? extDir.lastPathComponent
                let displayName = rawName.hasPrefix("__MSG_") ? "\(browser) · \(extDir.lastPathComponent.prefix(12))" : "\(browser) · \(rawName)"
                let permissions = (json["permissions"] as? [String]) ?? []
                let hasBroadAccess = permissions.contains("<all_urls>") || permissions.contains("webRequestBlocking")

                results.append(PersistenceEntry(
                    id: UUID(),
                    name: displayName,
                    kind: .browserExtension,
                    sourceURL: latest,
                    targetExecutable: nil,
                    signatureStatus: .notApplicable,
                    riskSeverity: hasBroadAccess ? .info : .safe,
                    riskReason: hasBroadAccess
                        ? "Accès étendu aux sites web (<all_urls> / webRequest)."
                        : "Permissions standards.",
                    isEnabled: true
                ))
            }
        }
        return results
    }
}
