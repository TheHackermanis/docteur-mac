import Foundation
import Security

enum CodeSignatureVerifier {
    static func verify(url: URL) -> CodeSignatureStatus {
        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode)
        guard createStatus == errSecSuccess, let code = staticCode else {
            if createStatus == errSecCSUnsigned {
                return .unsigned
            }
            return .notApplicable
        }

        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures)
        let validStatus = SecStaticCodeCheckValidity(code, flags, nil)

        var infoCF: CFDictionary?
        let infoStatus = SecCodeCopySigningInformation(
            code,
            SecCSFlags(rawValue: kSecCSSigningInformation),
            &infoCF
        )
        let info = (infoCF as? [String: Any]) ?? [:]

        if validStatus != errSecSuccess {
            if validStatus == errSecCSUnsigned {
                return .unsigned
            }
            return .invalidOrTampered(validStatus)
        }

        guard infoStatus == errSecSuccess else {
            return .unsigned
        }

        let flagsValue = info[kSecCodeInfoFlags as String] as? UInt32 ?? 0
        let isAdHoc = (flagsValue & 0x0002) != 0

        if let teamID = info[kSecCodeInfoTeamIdentifier as String] as? String, !teamID.isEmpty {
            let teamName = extractCommonName(from: info) ?? teamID
            return .developerIDSigned(teamName: teamName, teamID: teamID)
        }

        if let identifier = info[kSecCodeInfoIdentifier as String] as? String,
           identifier.hasPrefix("com.apple."),
           !isAdHoc {
            return .appleSigned
        }

        if isAdHoc {
            return .adHocSigned
        }

        if let certs = info[kSecCodeInfoCertificates as String] as? [SecCertificate], !certs.isEmpty {
            var commonName: CFString?
            if SecCertificateCopyCommonName(certs[0], &commonName) == errSecSuccess,
               let name = commonName as String? {
                if name.contains("Apple") || name.contains("Software Signing") {
                    return .appleSigned
                }
                return .developerIDSigned(teamName: name, teamID: "")
            }
        }

        return .adHocSigned
    }

    static func hasQuarantineAttribute(url: URL) -> Bool {
        let size = getxattr(url.path, "com.apple.quarantine", nil, 0, 0, XATTR_NOFOLLOW)
        return size > 0
    }

    private static func extractCommonName(from info: [String: Any]) -> String? {
        guard let certs = info[kSecCodeInfoCertificates as String] as? [SecCertificate],
              let first = certs.first else {
            return nil
        }
        var commonName: CFString?
        guard SecCertificateCopyCommonName(first, &commonName) == errSecSuccess,
              let name = commonName as String? else {
            return nil
        }
        return name
            .replacingOccurrences(of: "Developer ID Application: ", with: "")
            .replacingOccurrences(of: "Apple Development: ", with: "")
    }
}
