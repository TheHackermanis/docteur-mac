import Foundation
import os

struct ShellResult: Sendable {
    let exitCode: Int32
    let stdout: String
    let stderr: String
}

enum ShellRunner {
    static func run(
        executable: String,
        arguments: [String] = [],
        timeoutSeconds: TimeInterval = 15
    ) async -> ShellResult {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: executable)
                process.arguments = arguments

                let outPipe = Pipe()
                let errPipe = Pipe()
                process.standardOutput = outPipe
                process.standardError = errPipe

                let resumed = OSAllocatedUnfairLock(initialState: false)
                let finish: @Sendable (ShellResult) -> Void = { result in
                    let shouldResume = resumed.withLock { flag -> Bool in
                        guard !flag else { return false }
                        flag = true
                        return true
                    }
                    if shouldResume {
                        continuation.resume(returning: result)
                    }
                }

                let timeoutWork = DispatchWorkItem {
                    if process.isRunning {
                        process.terminate()
                    }
                    finish(ShellResult(exitCode: -1, stdout: "", stderr: "Timeout"))
                }
                DispatchQueue.global(qos: .utility).asyncAfter(
                    deadline: .now() + timeoutSeconds,
                    execute: timeoutWork
                )

                do {
                    try process.run()
                    let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
                    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                    process.waitUntilExit()
                    timeoutWork.cancel()

                    let stdout = String(data: outData, encoding: .utf8) ?? ""
                    let stderr = String(data: errData, encoding: .utf8) ?? ""
                    finish(ShellResult(exitCode: process.terminationStatus, stdout: stdout, stderr: stderr))
                } catch {
                    timeoutWork.cancel()
                    finish(ShellResult(exitCode: -1, stdout: "", stderr: error.localizedDescription))
                }
            }
        }
    }
}
