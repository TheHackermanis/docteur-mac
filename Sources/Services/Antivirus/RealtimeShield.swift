import CoreServices
import Foundation
import UserNotifications

@MainActor
@Observable
final class RealtimeShield {
    private(set) var isActive = false
    private(set) var events: [ShieldEvent] = []
    private(set) var scannedCount = 0

    let monitoredDirectories: [URL]
    private var streamRef: FSEventStreamRef?
    private var debounceTasks: [String: Task<Void, Never>] = [:]
    private weak var engine: AntivirusEngine?

    init() {
        let home = FileManager.default.homeDirectoryForCurrentUser
        self.monitoredDirectories = [
            home.appendingPathComponent("Downloads"),
            home.appendingPathComponent("Desktop"),
            home.appendingPathComponent("Library/LaunchAgents"),
            URL(fileURLWithPath: "/tmp"),
        ]
    }

    func attach(engine: AntivirusEngine) {
        self.engine = engine
    }

    func start() {
        guard !isActive else { return }
        let paths = monitoredDirectories.map(\.path) as CFArray
        var context = FSEventStreamContext(
            version: 0,
            info: Unmanaged.passUnretained(self).toOpaque(),
            retain: nil,
            release: nil,
            copyDescription: nil
        )

        let callback: FSEventStreamCallback = { _, clientInfo, numEvents, eventPaths, eventFlags, _ in
            guard let clientInfo else { return }
            let shield = Unmanaged<RealtimeShield>.fromOpaque(clientInfo).takeUnretainedValue()
            guard let paths = unsafeBitCast(eventPaths, to: NSArray.self) as? [String] else { return }
            for idx in 0..<numEvents {
                let path = paths[idx]
                let flags = eventFlags[idx]
                let isFileEvent = (flags & UInt32(kFSEventStreamEventFlagItemIsFile)) != 0
                let isRemoved = (flags & UInt32(kFSEventStreamEventFlagItemRemoved)) != 0
                guard isFileEvent && !isRemoved else { continue }
                Task { @MainActor in
                    shield.scheduleScan(forPath: path)
                }
            }
        }

        let flags = FSEventStreamCreateFlags(
            kFSEventStreamCreateFlagUseCFTypes |
            kFSEventStreamCreateFlagFileEvents |
            kFSEventStreamCreateFlagNoDefer
        )

        guard let stream = FSEventStreamCreate(
            kCFAllocatorDefault,
            callback,
            &context,
            paths,
            FSEventStreamEventId(kFSEventStreamEventIdSinceNow),
            0.5,
            flags
        ) else {
            return
        }

        FSEventStreamSetDispatchQueue(stream, DispatchQueue.global(qos: .utility))
        FSEventStreamStart(stream)
        streamRef = stream
        isActive = true

        if Bundle.main.bundleIdentifier != nil {
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        }
    }

    func stop() {
        guard isActive else { return }
        if let streamRef {
            FSEventStreamStop(streamRef)
            FSEventStreamInvalidate(streamRef)
            FSEventStreamRelease(streamRef)
        }
        streamRef = nil
        for (_, task) in debounceTasks {
            task.cancel()
        }
        debounceTasks.removeAll()
        isActive = false
    }

    private func scheduleScan(forPath path: String) {
        let url = URL(fileURLWithPath: path)
        let ext = url.pathExtension.lowercased()
        if ["crdownload", "download", "part", "tmp", "dmquarantine"].contains(ext) { return }
        if path.contains("DocteurMac/Quarantine") { return }

        debounceTasks[path]?.cancel()
        debounceTasks[path] = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(700))
            guard !Task.isCancelled, let self, let engine = self.engine else { return }
            self.debounceTasks[path] = nil
            await self.performSingleFileScan(url: url, engine: engine)
        }
    }

    private func performSingleFileScan(url: URL, engine: AntivirusEngine) async {
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        scannedCount += 1
        if let threat = await engine.scanSingleFile(url: url) {
            engine.recordRealtimeDetection(threat)
            events.insert(
                ShieldEvent(
                    id: UUID(),
                    timestamp: Date(),
                    fileURL: url,
                    verdict: threat.severity,
                    summary: "Menace détectée : \(threat.threatName)"
                ),
                at: 0
            )
            postNotification(for: threat)
        } else {
            events.insert(
                ShieldEvent(
                    id: UUID(),
                    timestamp: Date(),
                    fileURL: url,
                    verdict: .safe,
                    summary: "Analysé · Sain"
                ),
                at: 0
            )
        }
        if events.count > 200 {
            events.removeLast(events.count - 200)
        }
    }

    private func postNotification(for threat: ThreatDetection) {
        guard Bundle.main.bundleIdentifier != nil else { return }
        let content = UNMutableNotificationContent()
        content.title = "Docteur Mac — Menace détectée"
        content.body = "\(threat.fileName) : \(threat.threatName) (\(threat.category))"
        content.sound = .default
        let request = UNNotificationRequest(identifier: threat.id.uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request)
    }
}
