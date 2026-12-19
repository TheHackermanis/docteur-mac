import Darwin
import Foundation

enum MemoryMonitor {
    static func sample() -> MemorySample {
        let total = ProcessInfo.processInfo.physicalMemory
        var pageSize: vm_size_t = 0
        host_page_size(mach_host_self(), &pageSize)
        let pageBytes = UInt64(pageSize > 0 ? pageSize : vm_size_t(getpagesize()))

        var vmStats = vm_statistics64_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<vm_statistics64_data_t>.stride / MemoryLayout<integer_t>.stride)

        let status = withUnsafeMutablePointer(to: &vmStats) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                host_statistics64(mach_host_self(), HOST_VM_INFO64, $0, &count)
            }
        }

        guard status == KERN_SUCCESS else {
            return MemorySample.empty
        }

        let active = UInt64(vmStats.active_count) * pageBytes
        let inactive = UInt64(vmStats.inactive_count) * pageBytes
        let wired = UInt64(vmStats.wire_count) * pageBytes
        let compressed = UInt64(vmStats.compressor_page_count) * pageBytes
        let purgeable = UInt64(vmStats.purgeable_count) * pageBytes
        let external = UInt64(vmStats.external_page_count) * pageBytes
        let free = UInt64(vmStats.free_count) * pageBytes

        let cached = external + purgeable
        let app = (active + inactive) > external ? (active + inactive - external) : active

        var swapUsage = xsw_usage()
        var swapSize = MemoryLayout<xsw_usage>.stride
        sysctlbyname("vm.swapusage", &swapUsage, &swapSize, nil, 0)

        let usedFraction = total > 0 ? Double(app + wired + compressed) / Double(total) : 0
        let pressure: MemoryPressureLevel
        if swapUsage.xsu_used > 2 * 1024 * 1024 * 1024 || usedFraction > 0.88 {
            pressure = .critical
        } else if swapUsage.xsu_used > 512 * 1024 * 1024 || usedFraction > 0.75 {
            pressure = .elevated
        } else {
            pressure = .normal
        }

        return MemorySample(
            totalBytes: total,
            appBytes: app,
            wiredBytes: wired,
            compressedBytes: compressed,
            cachedBytes: cached,
            freeBytes: free,
            swapUsedBytes: UInt64(swapUsage.xsu_used),
            swapTotalBytes: UInt64(swapUsage.xsu_total),
            pressure: pressure
        )
    }
}
