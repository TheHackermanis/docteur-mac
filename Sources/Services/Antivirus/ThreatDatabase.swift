import Foundation

struct HeuristicMatch: Sendable {
    let threatName: String
    let category: String
    let engine: String
    let severity: Severity
    let indicators: [String]
    let explanation: String
}

enum ThreatDatabase {
    static let eicarSignature = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    static let eicarSHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

    // Known documented macOS malware SHA-256 hashes (AMOS, Shlayer, Silver Sparrow, Adload samples)
    static let knownMaliciousHashes: [String: (name: String, category: String)] = [
        eicarSHA256: ("EICAR-Test-File", "Fichier de test Antivirus"),
        "b3e28c6b532f4f8e1a2b3f74d3b06b34b09996d544f08d6c2c344a0c35a36c4f": ("OSX.SilverSparrow", "Dropper / Backdoor"),
        "698709123a6f45e961665e329f64935a8c4e4a5b5a8e4b6447c32d33b84f07b1": ("OSX.AtomicStealer.AMOS", "Infostealer"),
        "4f91b3a17284b445b2f8d22e362225368d0d0d111a91f1b529c2b2f5a91636a9": ("OSX.Shlayer.Dropper", "Adware / Dropper"),
        "e4b52a7074f133b44406e2e49675405f9982909356757690f5a301f53650f23b": ("OSX.XCSSET.Variant", "Trojan Xcode"),
    ]

    static func evaluate(fileURL: URL, data: Data, sha256: String, isMachO: Bool) -> [HeuristicMatch] {
        var matches: [HeuristicMatch] = []

        if let known = knownMaliciousHashes[sha256] {
            matches.append(
                HeuristicMatch(
                    threatName: known.name,
                    category: known.category,
                    engine: "Signature SHA-256",
                    severity: .critical,
                    indicators: ["SHA-256: \(sha256)"],
                    explanation: "Empreinte cryptographique correspondant exactement à une menace macOS documentée."
                )
            )
            return matches
        }

        // EICAR substring check (handles trailing whitespace/newline)
        if data.count <= 256,
           let text = String(data: data, encoding: .ascii),
           text.contains(eicarSignature) {
            matches.append(
                HeuristicMatch(
                    threatName: "EICAR-Test-File",
                    category: "Fichier de test Antivirus",
                    engine: "Signature EICAR",
                    severity: .critical,
                    indicators: ["EICAR-STANDARD-ANTIVIRUS-TEST-FILE"],
                    explanation: "Signature standard EICAR utilisée pour vérifier que la détection antivirus est active."
                )
            )
            return matches
        }

        // Script & text-based behavioral heuristics (limit to files <= 2 MB)
        if !isMachO && data.count <= 2 * 1024 * 1024,
           let text = extractSearchableText(from: data) {
            let lower = text.lowercased()

            // 1. macOS Infostealers (AMOS / Poseidon / Banshee / MacStealer patterns)
            let stealerMarkers = [
                ("display dialog", "Faux prompt mot de passe"),
                ("with hidden answer", "Saisie masquée AppleScript"),
                ("login.keychain", "Accès au Trousseau macOS"),
                ("cookies.binarycookies", "Vol de cookies Safari"),
                ("metamask", "Cible portefeuille MetaMask"),
                ("exodus", "Cible portefeuille Exodus"),
                ("electrum", "Cible portefeuille Electrum"),
                ("tdata", "Cible session Telegram"),
                ("do shell script", "Exécution shell via AppleScript"),
                ("curl -x", "Exfiltration HTTP"),
                ("zip -r", "Compression de données avant envoi"),
            ]
            let stealerHits = stealerMarkers.filter { lower.contains($0.0) }.map(\.1)
            let hasCriticalStealerCombo =
                (lower.contains("display dialog") && lower.contains("hidden answer") && lower.contains("do shell script"))
                || stealerHits.count >= 4

            if hasCriticalStealerCombo {
                matches.append(
                    HeuristicMatch(
                        threatName: "MacOS.Infostealer.Heuristic",
                        category: "Infostealer (Vol de données)",
                        engine: "Heuristique comportementale",
                        severity: .critical,
                        indicators: Array(stealerHits.prefix(6)),
                        explanation: "Combinaison caractéristique d'un infostealer macOS (faux prompt mot de passe, accès trousseau ou portefeuilles crypto)."
                    )
                )
            }

            // 2. Dropper / Quarantine bypass
            let hasCurlPipe = (lower.contains("curl ") || lower.contains("wget ")) &&
                (lower.contains("| sh") || lower.contains("| bash") || lower.contains("| zsh") || lower.contains("|sh") || lower.contains("|bash"))
            let hasQuarantineBypass = lower.contains("xattr -d com.apple.quarantine") || lower.contains("xattr -c ")
            let hasBase64Exec = (lower.contains("base64 -d") || lower.contains("base64 --decode")) &&
                (lower.contains("| sh") || lower.contains("| bash") || lower.contains("eval "))

            if (hasCurlPipe && hasQuarantineBypass) || (hasBase64Exec && hasQuarantineBypass) || (hasCurlPipe && hasBase64Exec) {
                var hits: [String] = []
                if hasCurlPipe { hits.append("Téléchargement exécuté directement en shell") }
                if hasQuarantineBypass { hits.append("Suppression de la quarantaine Gatekeeper (xattr)") }
                if hasBase64Exec { hits.append("Décodage et exécution de charge obfusquée en Base64") }

                matches.append(
                    HeuristicMatch(
                        threatName: "MacOS.Dropper.Obfuscated",
                        category: "Dropper / Script obfusqué",
                        engine: "Heuristique comportementale",
                        severity: .critical,
                        indicators: hits,
                        explanation: "Ce script télécharge ou décode une charge utile tout en contournant la quarantaine macOS."
                    )
                )
            }

            // 3. Reverse Shell
            let reverseShellPatterns = [
                "/dev/tcp/",
                "bash -i >& /dev/tcp",
                "nc -e /bin/sh",
                "nc -e /bin/bash",
                "pty.spawn(\"/bin/sh\")",
                "pty.spawn('/bin/sh')",
                "os.dup2(s.fileno()",
            ]
            let shellHits = reverseShellPatterns.filter { lower.contains($0.lowercased()) }
            if !shellHits.isEmpty {
                matches.append(
                    HeuristicMatch(
                        threatName: "MacOS.ReverseShell.Generic",
                        category: "Accès distant / Backdoor",
                        engine: "Heuristique réseau",
                        severity: .critical,
                        indicators: shellHits,
                        explanation: "Contient une commande d'ouverture de shell distant (reverse shell)."
                    )
                )
            }

            // 4. Cryptominer
            let minerMarkers = ["stratum+tcp://", "stratum+ssl://", "xmrig", "cryptonight", "donate-level"]
            let minerHits = minerMarkers.filter { lower.contains($0) }
            if minerHits.count >= 2 {
                matches.append(
                    HeuristicMatch(
                        threatName: "MacOS.Miner.XMRig",
                        category: "Mineur de cryptomonnaie",
                        engine: "Heuristique mineur",
                        severity: .warning,
                        indicators: minerHits,
                        explanation: "Indicateurs de minage de cryptomonnaie non sollicité (protocole Stratum / XMRig)."
                    )
                )
            }
        }

        // 5. High-entropy hidden Mach-O in staging areas (/tmp or LaunchAgents)
        if isMachO {
            let path = fileURL.path
            let isHidden = fileURL.lastPathComponent.hasPrefix(".")
            let isSuspiciousStaging = path.hasPrefix("/tmp/") || path.hasPrefix("/private/tmp/") || path.contains("/LaunchAgents/")
            if isHidden && isSuspiciousStaging {
                let entropy = shannonEntropy(of: data.prefix(262_144))
                if entropy > 7.45 {
                    matches.append(
                        HeuristicMatch(
                            threatName: "MacOS.Suspicious.HiddenPackedBinary",
                            category: "Binaire caché suspect",
                            engine: "Analyse entropie & emplacement",
                            severity: .warning,
                            indicators: [
                                "Fichier caché dans \(fileURL.deletingLastPathComponent().lastPathComponent)",
                                String(format: "Entropie Shannon élevée : %.2f / 8.0", entropy),
                            ],
                            explanation: "Un exécutable Mach-O caché et fortement chiffré/compressé réside dans un dossier temporaire ou de démarrage."
                        )
                    )
                }
            }
        }

        return matches
    }

    private static func extractSearchableText(from data: Data) -> String? {
        if let utf8 = String(data: data, encoding: .utf8) {
            return utf8
        }
        if let latin1 = String(data: data, encoding: .isoLatin1) {
            return latin1
        }
        return nil
    }

    static func shannonEntropy(of data: Data) -> Double {
        guard !data.isEmpty else { return 0 }
        var counts = [Int](repeating: 0, count: 256)
        for byte in data {
            counts[Int(byte)] += 1
        }
        let total = Double(data.count)
        var entropy = 0.0
        for count in counts where count > 0 {
            let p = Double(count) / total
            entropy -= p * log2(p)
        }
        return entropy
    }
}
