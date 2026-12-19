import Foundation

struct NetworkThroughputSample: Sendable {
    let downloadBytesPerSec: Double
    let uploadBytesPerSec: Double
    let activeInterface: String
    let localIP: String?

    static let empty = NetworkThroughputSample(
        downloadBytesPerSec: 0,
        uploadBytesPerSec: 0,
        activeInterface: "en0",
        localIP: nil
    )
}

struct NetworkConnectionItem: Identifiable, Hashable, Sendable {
    let id = UUID()
    let processName: String
    let pid: Int32
    let protocolName: String
    let localEndpoint: String
    let remoteEndpoint: String
    let state: String
}

struct DNSServerStatus: Identifiable, Hashable, Sendable {
    let id = UUID()
    let address: String
    let latencyMs: Double?
    let isReachable: Bool
}
