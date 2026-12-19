import XCTest
@testable import Docteur_Mac

final class QuarantineManagerTests: XCTestCase {
    @MainActor
    func testQuarantineEncryptsRemovesAndRestores() throws {
        let tempRoot = FileManager.default.temporaryDirectory.appendingPathComponent("dm-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let manager = QuarantineManager(baseDirectory: tempRoot.appendingPathComponent("vault"))
        let sampleURL = tempRoot.appendingPathComponent("sample-eicar.txt")
        let originalData = Data(ThreatDatabase.eicarSignature.utf8)
        try originalData.write(to: sampleURL)

        let threat = ThreatDetection(
            fileURL: sampleURL,
            threatName: "EICAR-Test-File",
            category: "Test",
            engine: "UnitTest",
            severity: .critical,
            sha256: Formatting.sha256Hex(of: originalData),
            fileSize: Int64(originalData.count),
            matchedIndicators: ["EICAR"],
            signatureStatus: .notApplicable,
            isQuarantinedAttribute: false,
            explanation: "Test"
        )

        let record = try manager.quarantine(fileURL: sampleURL, threat: threat)
        XCTAssertFalse(FileManager.default.fileExists(atPath: sampleURL.path))
        XCTAssertEqual(manager.records.count, 1)

        // Ensure encrypted file on disk does NOT contain plaintext EICAR
        let encURL = manager.vaultDirectory.appendingPathComponent(record.encryptedFileName)
        let encData = try Data(contentsOf: encURL)
        XCTAssertNil(encData.range(of: originalData))

        try manager.restore(record: record)
        XCTAssertTrue(FileManager.default.fileExists(atPath: sampleURL.path))
        XCTAssertEqual(try Data(contentsOf: sampleURL), originalData)
        XCTAssertTrue(manager.records.isEmpty)
    }
}
