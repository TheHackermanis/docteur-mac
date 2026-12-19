import Foundation

@MainActor
@Observable
final class SecurityPostureService {
    private(set) var items: [SecurityPostureItem] = []
    private(set) var isChecking = false
    private(set) var lastChecked: Date?

    func refresh() async {
        guard !isChecking else { return }
        isChecking = true
        defer {
            isChecking = false
            lastChecked = Date()
        }

        async let xprotectTask = ShellRunner.run(executable: "/usr/bin/xprotect", arguments: ["version"])
        async let xprotectStatusTask = ShellRunner.run(executable: "/usr/bin/xprotect", arguments: ["status"])
        async let sipTask = ShellRunner.run(executable: "/usr/bin/csrutil", arguments: ["status"])
        async let gkTask = ShellRunner.run(executable: "/usr/sbin/spctl", arguments: ["--status"])
        async let fvTask = ShellRunner.run(executable: "/usr/bin/fdesetup", arguments: ["status"])
        async let fwTask = ShellRunner.run(executable: "/usr/libexec/ApplicationFirewall/socketfilterfw", arguments: ["--getglobalstate"])
        async let stealthTask = ShellRunner.run(executable: "/usr/libexec/ApplicationFirewall/socketfilterfw", arguments: ["--getstealthmode"])

        let (xpVer, xpStatus, sip, gk, fv, fw, stealth) = await (
            xprotectTask, xprotectStatusTask, sipTask, gkTask, fvTask, fwTask, stealthTask
        )

        var list: [SecurityPostureItem] = []

        // 1. XProtect
        let xpEnabled = xpStatus.stdout.lowercased().contains("enabled")
        let verLine = xpVer.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        list.append(SecurityPostureItem(
            id: "xprotect",
            title: "Apple XProtect",
            isEnabled: xpEnabled,
            severity: xpEnabled ? .safe : .warning,
            statusText: verLine.isEmpty ? (xpEnabled ? "Actif" : "Inactif") : verLine.components(separatedBy: "Installed:").first?.trimmingCharacters(in: .whitespaces) ?? "Actif",
            explanation: "Moteur natif Apple de blocage des malwares connus au lancement et en arrière-plan.",
            remediation: xpEnabled ? nil : "Activez les mises à jour de sécurité dans Réglages Système > Général > Mise à jour de logiciels."
        ))

        // 2. SIP
        let sipEnabled = sip.stdout.lowercased().contains("enabled")
        list.append(SecurityPostureItem(
            id: "sip",
            title: "System Integrity Protection (SIP)",
            isEnabled: sipEnabled,
            severity: sipEnabled ? .safe : .critical,
            statusText: sipEnabled ? "Activé" : "Désactivé",
            explanation: "Empêche tout processus, même root, de modifier les fichiers protégés de macOS.",
            remediation: sipEnabled ? nil : "Redémarrez en mode Récupération et exécutez `csrutil enable` dans Terminal."
        ))

        // 3. Gatekeeper
        let gkEnabled = gk.stdout.lowercased().contains("enabled") || gk.stderr.lowercased().contains("enabled")
        list.append(SecurityPostureItem(
            id: "gatekeeper",
            title: "Gatekeeper",
            isEnabled: gkEnabled,
            severity: gkEnabled ? .safe : .critical,
            statusText: gkEnabled ? "Activé" : "Désactivé",
            explanation: "Vérifie la signature et la notarisation Apple des applications téléchargées.",
            remediation: gkEnabled ? nil : "Réactivez Gatekeeper via `sudo spctl --master-enable`."
        ))

        // 4. FileVault
        let fvEnabled = fv.stdout.lowercased().contains("filevault is on")
        list.append(SecurityPostureItem(
            id: "filevault",
            title: "Chiffrement FileVault",
            isEnabled: fvEnabled,
            severity: fvEnabled ? .safe : .warning,
            statusText: fvEnabled ? "Activé" : "Désactivé",
            explanation: "Chiffre l'intégralité du SSD pour protéger vos données en cas de perte ou de vol.",
            remediation: fvEnabled ? nil : "Activez FileVault dans Réglages Système > Confidentialité et sécurité."
        ))

        // 5. Firewall
        let fwEnabled = fw.stdout.lowercased().contains("enabled") || fw.stdout.contains("State = 1")
        list.append(SecurityPostureItem(
            id: "firewall",
            title: "Pare-feu applicatif",
            isEnabled: fwEnabled,
            severity: fwEnabled ? .safe : .warning,
            statusText: fwEnabled ? "Activé" : "Désactivé",
            explanation: "Filtre les connexions réseau entrantes vers vos applications.",
            remediation: fwEnabled ? nil : "Activez le pare-feu dans Réglages Système > Réseau > Coupe-feu."
        ))

        // 6. Stealth Mode
        let stealthEnabled = stealth.stdout.lowercased().contains("enabled")
        list.append(SecurityPostureItem(
            id: "stealth",
            title: "Mode furtif (Stealth)",
            isEnabled: stealthEnabled,
            severity: stealthEnabled ? .safe : .info,
            statusText: stealthEnabled ? "Activé" : "Désactivé",
            explanation: "Empêche le Mac de répondre aux pings et scans de ports non sollicités sur le réseau.",
            remediation: stealthEnabled ? nil : "Activez le mode furtif dans Réglages Système > Réseau > Coupe-feu > Options."
        ))

        items = list
    }
}
