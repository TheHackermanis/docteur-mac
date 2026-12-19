import AppKit
import Darwin
import Foundation
import Network
import os

@MainActor
@Observable
final class NetworkDoctorService {
    private(set) var throughput = NetworkThroughputSample.empty
    private(set) var downloadHistory: [TelemetryPoint] = []
    private(set) var uploadHistory: [TelemetryPoint] = []
    private(set) var connections: [NetworkConnectionItem] = []
    private(set) var dnsServers: [DNSServerStatus] = []
    private(set) var isRefreshingConnections = false

    private var prevInBytes: UInt64 = 0
    private var prevOutBytes: UInt64 = 0
    private var prevTimestamp: Date?
    private var monitorTask: Task<Void, Never>?

    func startMonitoring() {
        guard monitorTask == nil else { return }
        monitorTask = Task { [weak self] in
            var tick = 0
            while !Task.isCancelled {
                guard let self else { break }
                self.sampleThroughput()
                if tick % 3 == 0 {
                    await self.refreshConnectionsAndDNS()
                }
                tick += 1
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    func stopMonitoring() {
        monitorTask?.cancel()
        monitorTask = nil
    }

    func refreshConnectionsAndDNS() async {
        guard !isRefreshingConnections else { return }
        isRefreshingConnections = true
        defer { isRefreshingConnections = false }

        async let connTask = Self.fetchTCPConnections()
        async let dnsTask = Self.fetchDNSAndLatency()
        let (conns, dns) = await (connTask, dnsTask)
        connections = conns
        dnsServers = dns
    }

    func clearClipboard() {
        NSPasteboard.general.clearContents()
    }

    private func sampleThroughput() {
        let stats = Self.readInterfaceBytes()
        let now = Date()
        var dlRate = 0.0
        var ulRate = 0.0

        if let prevTime = prevTimestamp {
            let dt = max(0.2, now.timeIntervalSince(prevTime))
            if stats.inBytes >= prevInBytes {
                dlRate = Double(stats.inBytes - prevInBytes) / dt
            }
            if stats.outBytes >= prevOutBytes {
                ulRate = Double(stats.outBytes - prevOutBytes) / dt
            }
        }

        prevInBytes = stats.inBytes
        prevOutBytes = stats.outBytes
        prevTimestamp = now

        throughput = NetworkThroughputSample(
            downloadBytesPerSec: dlRate,
            uploadBytesPerSec: ulRate,
            activeInterface: stats.interfaceName,
            localIP: stats.localIP
        )

        downloadHistory.append(TelemetryPoint(timestamp: now, value: dlRate / 1024.0))
        uploadHistory.append(TelemetryPoint(timestamp: now, value: ulRate / 1024.0))
        if downloadHistory.count > 60 { downloadHistory.removeFirst(downloadHistory.count - 60) }
        if uploadHistory.count > 60 { uploadHistory.removeFirst(uploadHistory.count - 60) }
    }

    private nonisolated static func readInterfaceBytes() -> (inBytes: UInt64, outBytes: UInt64, interfaceName: String, localIP: String?) {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let firstAddr = ifaddr else {
            return (0, 0, "en0", nil)
        }
        defer { freeifaddrs(firstAddr) }

        var totalIn: UInt64 = 0
        var totalOut: UInt64 = 0
        var primaryName = "en0"
        var localIP: String?

        var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = ptr {
            let addr = current.pointee
            let name = String(cString: addr.ifa_name)
            if name.hasPrefix("en") || name.hasPrefix("utun") {
                if let sa = addr.ifa_addr {
                    if sa.pointee.sa_family == UInt8(AF_LINK), let dataPtr = addr.ifa_data {
                        let ifData = dataPtr.assumingMemoryBound(to: if_data.self).pointee
                        totalIn &+= UInt64(ifData.ifi_ibytes)
                        totalOut &+= UInt64(ifData.ifi_obytes)
                        if name.hasPrefix("en") && ifData.ifi_ibytes > 0 {
                            primaryName = name
                        }
                    } else if sa.pointee.sa_family == UInt8(AF_INET) && name.hasPrefix("en") && localIP == nil {
                        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                        if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                            localIP = String(cString: host)
                        }
                    }
                }
            }
            ptr = addr.ifa_next
        }
        return (totalIn, totalOut, primaryName, localIP)
    }

    private nonisolated static func fetchTCPConnections() async -> [NetworkConnectionItem] {
        let result = await ShellRunner.run(executable: "/usr/sbin/lsof", arguments: ["-nP", "-iTCP"], timeoutSeconds: 8)
        guard result.exitCode == 0 else { return [] }

        var items: [NetworkConnectionItem] = []
        for rawLine in result.stdout.split(separator: "\n").dropFirst() {
            let cols = rawLine.split(omittingEmptySubsequences: true, whereSeparator: \.isWhitespace)
            guard cols.count >= 9, let pid = Int32(cols[1]) else { continue }
            let processName = String(cols[0]).replacingOccurrences(of: "\\x20", with: " ")
            let proto = String(cols[7])
            let endpointRaw = String(cols[8])
            let stateRaw = cols.count >= 10
                ? String(cols[9]).trimmingCharacters(in: CharacterSet(charactersIn: "()"))
                : "ACTIVE"

            let parts = endpointRaw.components(separatedBy: "->")
            let local = parts.first ?? endpointRaw
            let remote = parts.count > 1 ? parts[1] : "Écoute locale"

            items.append(NetworkConnectionItem(
                processName: processName,
                pid: pid,
                protocolName: proto,
                localEndpoint: local,
                remoteEndpoint: remote,
                state: stateRaw
            ))
        }
        return items
    }

    private nonisolated static func fetchDNSAndLatency() async -> [DNSServerStatus] {
        let dnsOut = await ShellRunner.run(executable: "/usr/sbin/scutil", arguments: ["--dns"], timeoutSeconds: 5)
        var servers: [String] = []
        for line in dnsOut.stdout.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("nameserver[") {
                if let colon = trimmed.firstIndex(of: ":") {
                    let ip = String(trimmed[trimmed.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
                    if !servers.contains(ip) {
                        servers.append(ip)
                    }
                }
            }
        }
        if servers.isEmpty {
            servers = ["1.1.1.1", "8.8.8.8"]
        }

        var statuses: [DNSServerStatus] = []
        for ip in servers.prefix(4) {
            var latency = await measureTCPLatency(host: ip, port: 443)
            if latency == nil {
                latency = await measureTCPLatency(host: ip, port: 53)
            }
            statuses.append(DNSServerStatus(
                address: ip,
                latencyMs: latency,
                isReachable: latency != nil
            ))
        }
        return statuses
    }

    private nonisolated static func measureTCPLatency(host: String, port: UInt16) async -> Double? {
        await withCheckedContinuation { continuation in
            let endpointHost = NWEndpoint.Host(host)
            guard let nwPort = NWEndpoint.Port(rawValue: port) else {
                continuation.resume(returning: nil)
                return
            }
            let conn = NWConnection(host: endpointHost, port: nwPort, using: .tcp)
            let start = Date()
            let finished = OSAllocatedUnfairLock(initialState: false)

            let complete: @Sendable (Double?) -> Void = { val in
                let shouldResume = finished.withLock { flag -> Bool in
                    guard !flag else { return false }
                    flag = true
                    return true
                }
                if shouldResume {
                    conn.cancel()
                    continuation.resume(returning: val)
                }
            }

            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    complete(Date().timeIntervalSince(start) * 1000.0)
                case .failed:
                    complete(nil)
                default:
                    break
                }
            }

            conn.start(queue: DispatchQueue.global(qos: .utility))
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 1.5) {
                complete(nil)
            }
        }
    }
}
