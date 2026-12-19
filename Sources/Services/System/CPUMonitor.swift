import Darwin
import Foundation

final class CPUMonitor: @unchecked Sendable {
    private var previousTicks: [UInt64] = []
    private let brandString: String
    private let coreCount: Int

    init() {
        self.brandString = Self.readSysctlString("machdep.cpu.brand_string") ?? "Apple Silicon"
        self.coreCount = ProcessInfo.processInfo.activeProcessorCount
    }

    func sample() -> CPUSample {
        var numCPUs: natural_t = 0
        var cpuInfo: processor_info_array_t?
        var numCPUInfo: mach_msg_type_number_t = 0

        let status = host_processor_info(
            mach_host_self(),
            PROCESSOR_CPU_LOAD_INFO,
            &numCPUs,
            &cpuInfo,
            &numCPUInfo
        )

        var userPct = 0.0
        var sysPct = 0.0
        var idlePct = 100.0

        if status == KERN_SUCCESS, let info = cpuInfo {
            let count = Int(numCPUs) * Int(CPU_STATE_MAX)
            var currentTicks: [UInt64] = []
            currentTicks.reserveCapacity(count)
            for i in 0..<count {
                currentTicks.append(UInt64(bitPattern: Int64(info[i])))
            }

            let size = vm_size_t(numCPUInfo) * vm_size_t(MemoryLayout<integer_t>.stride)
            vm_deallocate(mach_task_self_, vm_address_t(bitPattern: info), size)

            if previousTicks.count == currentTicks.count && !currentTicks.isEmpty {
                var totalUser: UInt64 = 0
                var totalSys: UInt64 = 0
                var totalIdle: UInt64 = 0
                var totalNice: UInt64 = 0

                for core in 0..<Int(numCPUs) {
                    let base = core * Int(CPU_STATE_MAX)
                    let dUser = currentTicks[base + Int(CPU_STATE_USER)] &- previousTicks[base + Int(CPU_STATE_USER)]
                    let dSys = currentTicks[base + Int(CPU_STATE_SYSTEM)] &- previousTicks[base + Int(CPU_STATE_SYSTEM)]
                    let dIdle = currentTicks[base + Int(CPU_STATE_IDLE)] &- previousTicks[base + Int(CPU_STATE_IDLE)]
                    let dNice = currentTicks[base + Int(CPU_STATE_NICE)] &- previousTicks[base + Int(CPU_STATE_NICE)]
                    totalUser &+= dUser
                    totalSys &+= dSys
                    totalIdle &+= dIdle
                    totalNice &+= dNice
                }

                let total = Double(totalUser + totalSys + totalIdle + totalNice)
                if total > 0 {
                    userPct = Double(totalUser + totalNice) / total * 100.0
                    sysPct = Double(totalSys) / total * 100.0
                    idlePct = Double(totalIdle) / total * 100.0
                }
            }
            previousTicks = currentTicks
        }

        var loadAvg = [Double](repeating: 0, count: 3)
        getloadavg(&loadAvg, 3)

        return CPUSample(
            userPercent: userPct,
            systemPercent: sysPct,
            idlePercent: idlePct,
            loadAverage1m: loadAvg[0],
            loadAverage5m: loadAvg[1],
            loadAverage15m: loadAvg[2],
            coreCount: coreCount,
            brandString: brandString,
            uptimeSeconds: Self.readUptime()
        )
    }

    private static func readSysctlString(_ name: String) -> String? {
        var size = 0
        sysctlbyname(name, nil, &size, nil, 0)
        guard size > 0 else { return nil }
        var buffer = [CChar](repeating: 0, count: size)
        guard sysctlbyname(name, &buffer, &size, nil, 0) == 0 else { return nil }
        return String(cString: buffer)
    }

    private static func readUptime() -> TimeInterval {
        var boottime = timeval()
        var size = MemoryLayout<timeval>.stride
        var mib: [Int32] = [CTL_KERN, KERN_BOOTTIME]
        guard sysctl(&mib, 2, &boottime, &size, nil, 0) == 0 else { return 0 }
        let bootDate = Date(timeIntervalSince1970: TimeInterval(boottime.tv_sec) + TimeInterval(boottime.tv_usec) / 1_000_000)
        return Date().timeIntervalSince(bootDate)
    }
}
