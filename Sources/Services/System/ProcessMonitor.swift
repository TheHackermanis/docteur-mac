import AppKit
import Foundation

enum ProcessMonitor {
    static func fetchProcesses() async -> (processes: [ProcessEntry], groups: [AppGroupEntry]) {
        let runningApps = await MainActor.run {
            NSWorkspace.shared.runningApplications.map { app in
                (
                    pid: app.processIdentifier,
                    name: app.localizedName ?? "",
                    bundleID: app.bundleIdentifier,
                    bundleURL: app.bundleURL?.path
                )
            }
        }

        let result = await ShellRunner.run(
            executable: "/bin/ps",
            arguments: ["-Ao", "pid=,ppid=,pcpu=,rss=,user=,comm="],
            timeoutSeconds: 6
        )

        guard result.exitCode == 0 else { return ([], []) }

        var appByPID: [Int32: (name: String, bundleID: String?)] = [:]
        for app in runningApps {
            appByPID[app.pid] = (app.name, app.bundleID)
        }

        var entries: [ProcessEntry] = []
        for rawLine in result.stdout.split(separator: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }

            // Parse first 5 whitespace-separated fields, then remainder is comm
            let parts = line.split(maxSplits: 5, omittingEmptySubsequences: true, whereSeparator: \.isWhitespace)
            guard parts.count == 6,
                  let pid = Int32(parts[0]),
                  let ppid = Int32(parts[1]),
                  let cpu = Double(parts[2].replacingOccurrences(of: ",", with: ".")),
                  let rssKB = UInt64(parts[3]) else {
                continue
            }
            let user = String(parts[4])
            let comm = String(parts[5])
            let appInfo = appByPID[pid]
            let execName = URL(fileURLWithPath: comm).lastPathComponent
            let displayName = (appInfo?.name.isEmpty == false) ? appInfo!.name : execName

            entries.append(ProcessEntry(
                pid: pid,
                ppid: ppid,
                name: displayName,
                executablePath: comm,
                bundleIdentifier: appInfo?.bundleID,
                user: user,
                cpuPercent: cpu,
                memoryBytes: rssKB * 1024,
                isApp: appInfo != nil || comm.contains(".app/Contents/MacOS/")
            ))
        }

        // Group helper processes into parent .app bundles
        var grouped: [String: (
            displayName: String,
            bundleID: String?,
            primaryPID: Int32,
            execPath: String,
            count: Int,
            cpu: Double,
            mem: UInt64,
            pids: [Int32]
        )] = [:]

        for entry in entries {
            let groupKey = inferAppGroupName(for: entry)
            if var existing = grouped[groupKey] {
                existing.count += 1
                existing.cpu += entry.cpuPercent
                existing.mem += entry.memoryBytes
                existing.pids.append(entry.pid)
                if entry.bundleIdentifier != nil {
                    existing.primaryPID = entry.pid
                    existing.bundleID = entry.bundleIdentifier
                }
                grouped[groupKey] = existing
            } else {
                grouped[groupKey] = (
                    displayName: groupKey,
                    bundleID: entry.bundleIdentifier,
                    primaryPID: entry.pid,
                    execPath: entry.executablePath,
                    count: 1,
                    cpu: entry.cpuPercent,
                    mem: entry.memoryBytes,
                    pids: [entry.pid]
                )
            }
        }

        let appGroups = grouped.map { key, val in
            AppGroupEntry(
                id: key,
                displayName: val.displayName,
                bundleIdentifier: val.bundleID,
                primaryPID: val.primaryPID,
                executablePath: val.execPath,
                processCount: val.count,
                totalCPUPercent: val.cpu,
                totalMemoryBytes: val.mem,
                childPIDs: val.pids
            )
        }
        .sorted { $0.energyImpactScore > $1.energyImpactScore }

        return (entries.sorted { $0.cpuPercent > $1.cpuPercent }, appGroups)
    }

    private static func inferAppGroupName(for entry: ProcessEntry) -> String {
        let path = entry.executablePath
        // e.g. /Applications/Google Chrome.app/Contents/Frameworks/... -> "Google Chrome"
        if let firstAppRange = path.range(of: ".app/") {
            let prefix = String(path[..<firstAppRange.lowerBound])
            if let lastSlash = prefix.lastIndex(of: "/") {
                let appName = String(prefix[prefix.index(after: lastSlash)...])
                if !appName.isEmpty { return appName }
            }
        }
        return entry.name
    }

    @MainActor
    static func quitApp(bundleIdentifier: String?, pid: Int32) -> Bool {
        if let bundleIdentifier,
           let app = NSWorkspace.shared.runningApplications.first(where: { $0.bundleIdentifier == bundleIdentifier }) {
            return app.terminate()
        }
        if let app = NSRunningApplication(processIdentifier: pid) {
            return app.terminate()
        }
        return kill(pid, SIGTERM) == 0
    }

    static func forceQuit(pid: Int32) -> Bool {
        kill(pid, SIGKILL) == 0
    }
}
