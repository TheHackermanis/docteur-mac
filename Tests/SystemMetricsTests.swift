import XCTest
@testable import Docteur_Mac

final class SystemMetricsTests: XCTestCase {
    func testCPUMemoryBatteryDiskMonitors() async {
        let cpuMon = CPUMonitor()
        _ = cpuMon.sample()
        try? await Task.sleep(for: .milliseconds(150))
        let cpu = cpuMon.sample()
        XCTAssertGreaterThan(cpu.coreCount, 0)
        XCTAssertFalse(cpu.brandString.isEmpty)

        let mem = MemoryMonitor.sample()
        XCTAssertGreaterThan(mem.totalBytes, 0)
        XCTAssertGreaterThan(mem.usedBytes, 0)

        let batt = BatteryMonitor.sample()
        if batt.isPresent {
            XCTAssertGreaterThanOrEqual(batt.chargePercent, 0)
            XCTAssertLessThanOrEqual(batt.chargePercent, 100)
            XCTAssertGreaterThan(batt.healthPercent, 0)
            if let temp = batt.temperatureCelsius {
                XCTAssertGreaterThanOrEqual(temp, 5.0)
                XCTAssertLessThanOrEqual(temp, 75.0)
            }
        }

        let disk = await DiskInfoService.fetchSummary(includeFolderBreakdown: false)
        XCTAssertGreaterThan(disk.totalBytes, 0)
        XCTAssertGreaterThan(disk.availableBytes, 0)
    }
}
