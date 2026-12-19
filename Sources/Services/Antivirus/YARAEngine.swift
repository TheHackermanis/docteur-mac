import Foundation

enum YARAFileKind: Sendable {
    case macho
    case pe
    case script
    case osaCompiled
    case other

    static func detect(data: Data, url: URL) -> YARAFileKind {
        if data.count >= 4 {
            let magic = data.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
            if magic == 0xfeedface || magic == 0xcefaedfe || magic == 0xfeedfacf ||
                magic == 0xcffaedfe || magic == 0xcafebabe || magic == 0xbebafeca {
                return .macho
            }
            if data[0] == 0x4d && data[1] == 0x5a { // MZ
                return .pe
            }
            if data[0] == 0x23 && data[1] == 0x21 { // #!
                return .script
            }
            if let prefix = String(data: data.prefix(8), encoding: .ascii),
               prefix.hasPrefix("FasdUAS") || prefix.hasPrefix("JsOsaDAS") {
                return .osaCompiled
            }
        }
        let ext = url.pathExtension.lowercased()
        if ["sh", "zsh", "bash", "py", "rb", "pl", "scpt", "applescript", "js", "command"].contains(ext) {
            return .script
        }
        return .other
    }
}

struct YARAMatchResult: Sendable {
    let ruleName: String
    let description: String
    let source: String
    let matchedStrings: [String]
}

final class YARAEngine: @unchecked Sendable {
    enum RequiredKind {
        case any
        case macho
        case pe
        case osa
    }

    enum StringPattern {
        case literal(bytes: Data, wideBytes: Data?, nocase: Bool, fullword: Bool)
        case hex(tokens: [HexToken], anchor: Data?)
        case regex(NSRegularExpression)
    }

    enum HexToken {
        case byte(UInt8)
        case masked(value: UInt8, mask: UInt8)
        case wildcard
        case jump(min: Int, max: Int)
        case alternation([[HexToken]])
    }

    struct StringDef {
        let identifier: String
        let pattern: StringPattern
    }

    struct CompiledRule {
        let name: String
        let description: String
        let source: String
        let isPrivate: Bool
        let requiredKind: RequiredKind
        let maxFileSize: Int64?
        let strings: [StringDef]
        let condition: String
    }

    struct PlistMatchRule {
        let description: String
        let patterns: [Data]
        let matchAll: Bool
    }

    private(set) var rules: [CompiledRule] = []
    private(set) var plistRules: [PlistMatchRule] = []
    private(set) var xprotectSHA256Index: [String: (ruleName: String, description: String)] = [:]
    private(set) var xprotectVersion: String = "—"

    var xprotectHashCount: Int {
        xprotectSHA256Index.count
    }

    var xprotectRuleCount: Int {
        rules.filter { $0.source.hasPrefix("XProtect") && !$0.isPrivate }.count + plistRules.count + xprotectSHA256Index.count
    }

    var customRuleCount: Int {
        rules.filter { $0.source == "DocteurMac" && !$0.isPrivate }.count
    }

    var totalRuleCount: Int {
        xprotectRuleCount + customRuleCount
    }

    init(loadSystemXProtect: Bool = true) {
        if loadSystemXProtect {
            loadSystemRules()
        }
        loadBuiltInRules()
    }

    func addCompiledRules(_ extra: [CompiledRule]) {
        rules.append(contentsOf: extra)
    }

    func loadSystemRules() {
        let basePath = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources"
        let yaraPath = "\(basePath)/XProtect.yara"
        let scriptsPath = "\(basePath)/XPScripts.yr"
        let plistPath = "\(basePath)/XProtect.plist"
        let metaPath = "\(basePath)/XProtect.meta.plist"

        if let metaDict = NSDictionary(contentsOfFile: metaPath) as? [String: Any],
           let ver = metaDict["Version"] {
            xprotectVersion = "\(ver)"
        }

        if let content = try? String(contentsOfFile: yaraPath, encoding: .utf8) {
            let parsed = Self.parseYARASource(content, source: "XProtect.yara")
            for rule in parsed {
                let hashes = Self.extractSHA256Hashes(from: rule.condition)
                if !hashes.isEmpty {
                    let desc = rule.description.isEmpty ? rule.name : rule.description
                    for h in hashes {
                        xprotectSHA256Index[h] = (ruleName: rule.name, description: desc)
                    }
                }
            }
            rules.append(contentsOf: parsed)
        }
        if let content = try? String(contentsOfFile: scriptsPath, encoding: .utf8) {
            let parsed = Self.parseYARASource(content, source: "XProtect.Scripts")
            rules.append(contentsOf: parsed)
        }
        if let plistData = try? Data(contentsOf: URL(fileURLWithPath: plistPath)),
           let items = try? PropertyListSerialization.propertyList(from: plistData, format: nil) as? [[String: Any]] {
            plistRules = Self.parseXProtectPlist(items)
        }
    }

    private func loadBuiltInRules() {
        let builtInYara = """
        rule DocteurMac_EICAR_Test
        {
            meta:
                description = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
            strings:
                $eicar = "X5O!P%@AP[4\\\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
            condition:
                $eicar
        }

        rule DocteurMac_AMOS_AppleScript_Stealer
        {
            meta:
                description = "MacOS.AtomicStealer.AppleScript"
            strings:
                $s1 = "display dialog" nocase
                $s2 = "with hidden answer" nocase
                $s3 = "do shell script" nocase
                $k1 = "login.keychain" nocase
                $k2 = "Cookies.binarycookies" nocase
                $k3 = "MetaMask" nocase
                $k4 = "Exodus" nocase
            condition:
                filesize < 2MB and $s1 and $s2 and $s3 and (1 of ($k*))
        }

        rule DocteurMac_Curl_Quarantine_Dropper
        {
            meta:
                description = "MacOS.Dropper.QuarantineBypass"
            strings:
                $c1 = "curl " nocase
                $c2 = "xattr -d com.apple.quarantine" nocase
                $c3 = "| sh" nocase
                $c4 = "| bash" nocase
                $c5 = "chmod +x" nocase
            condition:
                filesize < 1MB and $c1 and $c2 and ($c3 or $c4 or $c5)
        }
        """
        rules.append(contentsOf: Self.parseYARASource(builtInYara, source: "DocteurMac"))
    }

    private final class ScanBuffer {
        let data: Data
        private var cachedText: String?
        private var didDecodeText = false

        init(data: Data) {
            self.data = data
        }

        var text: String? {
            if !didDecodeText {
                didDecodeText = true
                cachedText = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1)
            }
            return cachedText
        }
    }

    func scan(data: Data, fileKind: YARAFileKind, fileSize: Int64, sha256: String? = nil) -> [YARAMatchResult] {
        var hits: [YARAMatchResult] = []

        if let sha256 = sha256?.lowercased(), let hashMatch = xprotectSHA256Index[sha256] {
            hits.append(
                YARAMatchResult(
                    ruleName: hashMatch.ruleName,
                    description: hashMatch.description,
                    source: "XProtect.yara",
                    matchedStrings: ["SHA-256: \(sha256)"]
                )
            )
            return hits
        }

        let buffer = ScanBuffer(data: data)
        let isMachO = fileKind == .macho
        let isPE = fileKind == .pe
        let isOSA = fileKind == .osaCompiled

        for rule in rules where !rule.isPrivate {
            if let maxSize = rule.maxFileSize, fileSize > maxSize {
                continue
            }
            switch rule.requiredKind {
            case .any: break
            case .macho: if !isMachO { continue }
            case .pe: if !isPE { continue }
            case .osa: if !isOSA { continue }
            }

            if let matched = evaluate(rule: rule, buffer: buffer, fileKind: fileKind, fileSize: fileSize) {
                hits.append(matched)
            }
        }

        if isMachO {
            for plistRule in plistRules {
                var matchedCount = 0
                for pattern in plistRule.patterns where data.range(of: pattern) != nil {
                    matchedCount += 1
                    if !plistRule.matchAll { break }
                }
                let triggered = plistRule.matchAll
                    ? (matchedCount == plistRule.patterns.count && !plistRule.patterns.isEmpty)
                    : (matchedCount > 0)
                if triggered {
                    hits.append(
                        YARAMatchResult(
                            ruleName: "XProtect_\(plistRule.description)",
                            description: plistRule.description,
                            source: "XProtect.plist",
                            matchedStrings: ["Signature hexadécimale XProtect"]
                        )
                    )
                }
            }
        }

        return hits
    }

    // MARK: - Evaluation

    private func evaluate(rule: CompiledRule, buffer: ScanBuffer, fileKind: YARAFileKind, fileSize: Int64) -> YARAMatchResult? {
        // Quick pre-check for rules without strings (pure header rules)
        var counts: [String: Int] = [:]
        var firstOffsets: [String: Int] = [:]
        var matchedNames: [String] = []

        // Lazily evaluate string matches only if referenced
        let lowerCondition = rule.condition.lowercased()
        let needsCounts = lowerCondition.contains("#")

        for s in rule.strings {
            let matchInfo = matchString(s.pattern, in: buffer, countAll: needsCounts)
            counts[s.identifier] = matchInfo.count
            if let first = matchInfo.firstOffset {
                firstOffsets[s.identifier] = first
                matchedNames.append(s.identifier)
            }
        }

        let context = ConditionContext(
            data: buffer.data,
            fileKind: fileKind,
            fileSize: fileSize,
            strings: rule.strings,
            counts: counts,
            firstOffsets: firstOffsets
        )

        if ConditionEvaluator.evaluate(rule.condition, context: context) {
            return YARAMatchResult(
                ruleName: rule.name,
                description: rule.description.isEmpty ? rule.name : rule.description,
                source: rule.source,
                matchedStrings: matchedNames
            )
        }
        return nil
    }

    private func matchString(_ pattern: StringPattern, in buffer: ScanBuffer, countAll: Bool) -> (count: Int, firstOffset: Int?) {
        let data = buffer.data
        switch pattern {
        case .literal(let bytes, let wideBytes, let nocase, let fullword):
            guard !bytes.isEmpty else { return (0, nil) }
            var total = 0
            var first: Int?

            let searchVariants: [Data] = [bytes, wideBytes].compactMap { $0 }
            for variant in searchVariants {
                if nocase {
                    if variant.allSatisfy({ $0 < 0x80 }) {
                        let res = findASCIICaseInsensitive(needle: variant, in: data, fullword: fullword, countAll: countAll)
                        if res.count > 0 {
                            if first == nil { first = res.firstOffset }
                            total += res.count
                            if !countAll { return (total, first) }
                        }
                    } else if let str = String(data: variant, encoding: .utf8),
                              let hay = buffer.text {
                        var range = hay.startIndex..<hay.endIndex
                        while let found = hay.range(of: str, options: .caseInsensitive, range: range) {
                            let offset = hay.distance(from: hay.startIndex, to: found.lowerBound)
                            if first == nil { first = offset }
                            total += 1
                            if !countAll { return (total, first) }
                            range = found.upperBound..<hay.endIndex
                        }
                    }
                } else {
                    var offset = data.startIndex
                    while offset < data.endIndex,
                          let found = data.range(of: variant, in: offset..<data.endIndex) {
                        if fullword && !isFullword(in: data, range: found) {
                            offset = found.upperBound
                            continue
                        }
                        if first == nil { first = found.lowerBound }
                        total += 1
                        if !countAll { return (total, first) }
                        offset = found.upperBound
                    }
                }
            }
            return (total, first)

        case .hex(let tokens, let anchor):
            if let anchor, !anchor.isEmpty {
                var searchStart = data.startIndex
                var total = 0
                var first: Int?
                while searchStart < data.endIndex,
                      let found = data.range(of: anchor, in: searchStart..<data.endIndex) {
                    // Check full token sequence around candidate area
                    let windowStart = max(0, found.lowerBound - 64)
                    if let matchedStart = matchHexTokens(tokens, in: data, from: windowStart, limitTo: found.lowerBound) {
                        if first == nil { first = matchedStart }
                        total += 1
                        if !countAll { return (total, first) }
                    }
                    searchStart = found.upperBound
                }
                return (total, first)
            } else {
                var total = 0
                var first: Int?
                for idx in 0..<data.count {
                    if matchHexTokensAt(tokens, tokenIndex: 0, in: data, dataIndex: idx) {
                        if first == nil { first = idx }
                        total += 1
                        if !countAll { return (total, first) }
                    }
                }
                return (total, first)
            }

        case .regex(let regex):
            guard let text = buffer.text else {
                return (0, nil)
            }
            let range = NSRange(text.startIndex..<text.endIndex, in: text)
            if countAll {
                let matches = regex.matches(in: text, range: range)
                return (matches.count, matches.first?.range.location)
            } else if let firstMatch = regex.firstMatch(in: text, range: range) {
                return (1, firstMatch.range.location)
            }
            return (0, nil)
        }
    }

    private func findASCIICaseInsensitive(needle: Data, in haystack: Data, fullword: Bool, countAll: Bool) -> (count: Int, firstOffset: Int?) {
        let nCount = needle.count
        let hCount = haystack.count
        guard nCount > 0 && hCount >= nCount else { return (0, nil) }

        @inline(__always)
        func toLower(_ b: UInt8) -> UInt8 {
            (b >= 0x41 && b <= 0x5a) ? (b &+ 32) : b
        }

        let needleLower = needle.map(toLower)
        let firstByte = needleLower[0]
        var total = 0
        var firstOffset: Int?

        return haystack.withUnsafeBytes { rawHay in
            guard let ptr = rawHay.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return (0, nil)
            }
            var i = 0
            let limit = hCount - nCount
            while i <= limit {
                if toLower(ptr[i]) == firstByte {
                    var matched = true
                    for j in 1..<nCount {
                        if toLower(ptr[i + j]) != needleLower[j] {
                            matched = false
                            break
                        }
                    }
                    if matched {
                        let range = i..<(i + nCount)
                        if !fullword || isFullword(in: haystack, range: range) {
                            if firstOffset == nil { firstOffset = i }
                            total += 1
                            if !countAll { return (total, firstOffset) }
                            i += nCount
                            continue
                        }
                    }
                }
                i += 1
            }
            return (total, firstOffset)
        }
    }

    private func isFullword(in data: Data, range: Range<Data.Index>) -> Bool {
        func isWordByte(_ b: UInt8) -> Bool {
            (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) || b == 0x5f
        }
        if range.lowerBound > data.startIndex {
            let prev = data[data.index(before: range.lowerBound)]
            if isWordByte(prev) { return false }
        }
        if range.upperBound < data.endIndex {
            let next = data[range.upperBound]
            if isWordByte(next) { return false }
        }
        return true
    }

    private func matchHexTokens(_ tokens: [HexToken], in data: Data, from start: Int, limitTo anchorIndex: Int) -> Int? {
        for candidate in start...anchorIndex {
            if matchHexTokensAt(tokens, tokenIndex: 0, in: data, dataIndex: candidate) {
                return candidate
            }
        }
        return nil
    }

    private func matchHexTokensAt(_ tokens: [HexToken], tokenIndex: Int, in data: Data, dataIndex: Int) -> Bool {
        if tokenIndex >= tokens.count { return true }
        let token = tokens[tokenIndex]
        switch token {
        case .byte(let b):
            guard dataIndex < data.count, data[dataIndex] == b else { return false }
            return matchHexTokensAt(tokens, tokenIndex: tokenIndex + 1, in: data, dataIndex: dataIndex + 1)
        case .masked(let val, let mask):
            guard dataIndex < data.count, (data[dataIndex] & mask) == val else { return false }
            return matchHexTokensAt(tokens, tokenIndex: tokenIndex + 1, in: data, dataIndex: dataIndex + 1)
        case .wildcard:
            guard dataIndex < data.count else { return false }
            return matchHexTokensAt(tokens, tokenIndex: tokenIndex + 1, in: data, dataIndex: dataIndex + 1)
        case .jump(let minJump, let maxJump):
            for step in minJump...maxJump {
                if dataIndex + step <= data.count,
                   matchHexTokensAt(tokens, tokenIndex: tokenIndex + 1, in: data, dataIndex: dataIndex + step) {
                    return true
                }
            }
            return false
        case .alternation(let branches):
            for branch in branches {
                let combined = branch + Array(tokens.dropFirst(tokenIndex + 1))
                if matchHexTokensAt(combined, tokenIndex: 0, in: data, dataIndex: dataIndex) {
                    return true
                }
            }
            return false
        }
    }

    // MARK: - Parsing

    static func parseYARASource(_ source: String, source name: String) -> [CompiledRule] {
        var result: [CompiledRule] = []
        let cleaned = stripComments(source)
        let chars = Array(cleaned)
        var i = 0

        while i < chars.count {
            // Look for "private rule " or "rule "
            let isPrivate: Bool
            if matchesKeyword(chars, at: i, keyword: "private rule ") {
                isPrivate = true
                i += "private rule ".count
            } else if matchesKeyword(chars, at: i, keyword: "rule ") && (i == 0 || chars[i - 1].isWhitespace) {
                isPrivate = false
                i += "rule ".count
            } else {
                i += 1
                continue
            }

            while i < chars.count && chars[i].isWhitespace { i += 1 }
            let nameStart = i
            while i < chars.count && (chars[i].isLetter || chars[i].isNumber || chars[i] == "_") { i += 1 }
            let ruleName = String(chars[nameStart..<i])

            while i < chars.count && chars[i] != "{" { i += 1 }
            guard i < chars.count else { break }
            i += 1 // skip '{'

            let bodyStart = i
            var depth = 1
            var inQuote = false
            var inRegex = false
            var escaped = false
            while i < chars.count && depth > 0 {
                let ch = chars[i]
                if escaped {
                    escaped = false
                } else if ch == "\\" && (inQuote || inRegex) {
                    escaped = true
                } else if ch == "\"" && !inRegex {
                    inQuote.toggle()
                } else if ch == "/" && !inQuote {
                    if inRegex {
                        inRegex = false
                    } else if i > 0 {
                        // Regex literal starts after '=' or whitespace following '='
                        var back = i - 1
                        while back > bodyStart && chars[back].isWhitespace { back -= 1 }
                        if chars[back] == "=" {
                            inRegex = true
                        }
                    }
                } else if !inQuote && !inRegex {
                    if ch == "{" { depth += 1 }
                    else if ch == "}" { depth -= 1 }
                }
                i += 1
            }

            let bodyEnd = max(bodyStart, i - 1)
            let body = String(chars[bodyStart..<bodyEnd])
            if let compiled = compileRule(name: ruleName, isPrivate: isPrivate, body: body, source: name) {
                result.append(compiled)
            }
        }
        return result
    }

    private static func matchesKeyword(_ chars: [Character], at index: Int, keyword: String) -> Bool {
        let keyChars = Array(keyword)
        guard index + keyChars.count <= chars.count else { return false }
        for k in 0..<keyChars.count where chars[index + k] != keyChars[k] {
            return false
        }
        return true
    }

    private static func stripComments(_ input: String) -> String {
        var out = ""
        out.reserveCapacity(input.count)
        let chars = Array(input)
        var i = 0
        var inQuote = false
        var inRegex = false
        var escaped = false

        while i < chars.count {
            let c = chars[i]
            if escaped {
                out.append(c)
                escaped = false
                i += 1
                continue
            }
            if c == "\\" && (inQuote || inRegex) {
                out.append(c)
                escaped = true
                i += 1
                continue
            }
            if c == "\"" && !inRegex {
                inQuote.toggle()
                out.append(c)
                i += 1
                continue
            }
            if !inQuote && c == "/" {
                if inRegex {
                    inRegex = false
                    out.append(c)
                    i += 1
                    continue
                } else if i + 1 < chars.count && chars[i + 1] == "/" {
                    while i < chars.count && chars[i] != "\n" { i += 1 }
                    continue
                } else if i + 1 < chars.count && chars[i + 1] == "*" {
                    i += 2
                    while i + 1 < chars.count && !(chars[i] == "*" && chars[i + 1] == "/") { i += 1 }
                    i += 2
                    continue
                } else {
                    var back = i - 1
                    while back >= 0 && chars[back].isWhitespace { back -= 1 }
                    if back >= 0 && chars[back] == "=" {
                        inRegex = true
                    }
                }
            }
            out.append(c)
            i += 1
        }
        return out
    }

    private static func compileRule(name: String, isPrivate: Bool, body: String, source: String) -> CompiledRule? {
        let sections = splitSections(body)
        let metaText = sections["meta"] ?? ""
        let stringsText = sections["strings"] ?? ""
        let conditionText = (sections["condition"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)

        let description = parseDescription(from: metaText)
        let stringDefs = parseStrings(from: stringsText)
        let requiredKind = inferRequiredKind(from: conditionText)
        let maxFileSize = inferMaxFileSize(from: conditionText)

        return CompiledRule(
            name: name,
            description: description,
            source: source,
            isPrivate: isPrivate,
            requiredKind: requiredKind,
            maxFileSize: maxFileSize,
            strings: stringDefs,
            condition: conditionText
        )
    }

    private static func splitSections(_ body: String) -> [String: String] {
        var result: [String: String] = [:]
        let markers = ["meta:", "strings:", "condition:"]
        var found: [(key: String, range: Range<String.Index>)] = []

        for marker in markers {
            if let range = body.range(of: marker) {
                let key = String(marker.dropLast())
                found.append((key, range))
            }
        }
        found.sort { $0.range.lowerBound < $1.range.lowerBound }

        for idx in found.indices {
            let start = found[idx].range.upperBound
            let end = idx + 1 < found.count ? found[idx + 1].range.lowerBound : body.endIndex
            result[found[idx].key] = String(body[start..<end])
        }
        return result
    }

    private static func parseDescription(from meta: String) -> String {
        for line in meta.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("description"),
               let eq = trimmed.firstIndex(of: "=") {
                let rhs = trimmed[trimmed.index(after: eq)...].trimmingCharacters(in: .whitespaces)
                return rhs.trimmingCharacters(in: CharacterSet(charactersIn: "\""))
            }
        }
        return ""
    }

    private static func parseStrings(from text: String) -> [StringDef] {
        var defs: [StringDef] = []
        let lines = text.split(separator: "\n")
        var currentLine = ""

        func flushLine(_ raw: String) {
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard line.hasPrefix("$"), let eqIdx = line.firstIndex(of: "=") else { return }
            let identifier = String(line[..<eqIdx]).trimmingCharacters(in: .whitespaces)
            let rhs = String(line[line.index(after: eqIdx)...]).trimmingCharacters(in: .whitespaces)

            if rhs.hasPrefix("\"") {
                if let (strBytes, modifiers) = parseQuotedString(rhs) {
                    let nocase = modifiers.contains("nocase")
                    let fullword = modifiers.contains("fullword")
                    let isWide = modifiers.contains("wide")
                    let isAscii = modifiers.contains("ascii") || !isWide
                    let asciiBytes = isAscii ? strBytes : Data()
                    let wideBytes: Data? = isWide ? makeWideUTF16(from: strBytes) : nil
                    let primary = asciiBytes.isEmpty ? (wideBytes ?? strBytes) : asciiBytes
                    defs.append(StringDef(
                        identifier: identifier,
                        pattern: .literal(bytes: primary, wideBytes: isAscii ? wideBytes : nil, nocase: nocase, fullword: fullword)
                    ))
                }
            } else if rhs.hasPrefix("{") {
                if let hexBody = extractBraceBlock(rhs) {
                    let tokens = parseHexTokens(hexBody)
                    let anchor = longestLiteralAnchor(in: tokens)
                    defs.append(StringDef(identifier: identifier, pattern: .hex(tokens: tokens, anchor: anchor)))
                }
            } else if rhs.hasPrefix("/") {
                if let regex = parseRegexLiteral(rhs) {
                    defs.append(StringDef(identifier: identifier, pattern: .regex(regex)))
                }
            }
        }

        var insideBrace = false
        for rawLine in lines {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }
            if !insideBrace && trimmed.hasPrefix("$") {
                if !currentLine.isEmpty { flushLine(currentLine) }
                currentLine = String(rawLine)
                if trimmed.contains("= {") && !trimmed.contains("}") {
                    insideBrace = true
                }
            } else {
                currentLine += "\n" + rawLine
                if insideBrace && trimmed.contains("}") {
                    insideBrace = false
                }
            }
        }
        if !currentLine.isEmpty { flushLine(currentLine) }
        return defs
    }

    private static func parseQuotedString(_ rhs: String) -> (Data, Set<String>)? {
        let chars = Array(rhs)
        guard chars.first == "\"" else { return nil }
        var bytes: [UInt8] = []
        var i = 1
        while i < chars.count {
            let c = chars[i]
            if c == "\"" {
                i += 1
                break
            } else if c == "\\" && i + 1 < chars.count {
                let next = chars[i + 1]
                switch next {
                case "n": bytes.append(0x0a); i += 2
                case "r": bytes.append(0x0d); i += 2
                case "t": bytes.append(0x09); i += 2
                case "\\": bytes.append(0x5c); i += 2
                case "\"": bytes.append(0x22); i += 2
                case "x" where i + 3 < chars.count:
                    let hex = String([chars[i + 2], chars[i + 3]])
                    if let val = UInt8(hex, radix: 16) {
                        bytes.append(val)
                        i += 4
                    } else {
                        bytes.append(contentsOf: String(c).utf8)
                        i += 1
                    }
                default:
                    bytes.append(contentsOf: String(next).utf8)
                    i += 2
                }
            } else {
                bytes.append(contentsOf: String(c).utf8)
                i += 1
            }
        }
        let remainder = i < chars.count ? String(chars[i...]) : ""
        let mods = Set(remainder.split(whereSeparator: \.isWhitespace).map { String($0).lowercased() })
        return (Data(bytes), mods)
    }

    private static func makeWideUTF16(from ascii: Data) -> Data {
        var wide = Data()
        wide.reserveCapacity(ascii.count * 2)
        for b in ascii {
            wide.append(b)
            wide.append(0x00)
        }
        return wide
    }

    private static func extractBraceBlock(_ rhs: String) -> String? {
        guard let open = rhs.firstIndex(of: "{"),
              let close = rhs.lastIndex(of: "}") else { return nil }
        return String(rhs[rhs.index(after: open)..<close])
    }

    private static func parseHexTokens(_ body: String) -> [HexToken] {
        var tokens: [HexToken] = []
        let chars = Array(body)
        var i = 0

        while i < chars.count {
            let c = chars[i]
            if c.isWhitespace {
                i += 1
                continue
            }
            if c == "[" {
                var j = i + 1
                while j < chars.count && chars[j] != "]" { j += 1 }
                let rangeStr = String(chars[(i + 1)..<j]).trimmingCharacters(in: .whitespaces)
                if let dash = rangeStr.firstIndex(of: "-") {
                    let lo = Int(rangeStr[..<dash].trimmingCharacters(in: .whitespaces)) ?? 0
                    let hi = Int(rangeStr[rangeStr.index(after: dash)...].trimmingCharacters(in: .whitespaces)) ?? lo
                    tokens.append(.jump(min: max(0, lo), max: max(lo, hi)))
                } else if let exact = Int(rangeStr) {
                    tokens.append(.jump(min: exact, max: exact))
                }
                i = j + 1
                continue
            }
            if c == "(" {
                var j = i + 1
                var depth = 1
                while j < chars.count && depth > 0 {
                    if chars[j] == "(" { depth += 1 }
                    else if chars[j] == ")" { depth -= 1 }
                    j += 1
                }
                let inner = String(chars[(i + 1)..<max(i + 1, j - 1)])
                let branches = inner.split(separator: "|").map { parseHexTokens(String($0)) }
                tokens.append(.alternation(branches))
                i = j
                continue
            }
            if i + 1 < chars.count {
                let pair = String([c, chars[i + 1]])
                if pair == "??" {
                    tokens.append(.wildcard)
                    i += 2
                    continue
                } else if pair.contains("?") {
                    let hiNibble = c == "?" ? UInt8(0) : (UInt8(String(c), radix: 16) ?? 0) << 4
                    let loNibble = chars[i + 1] == "?" ? UInt8(0) : (UInt8(String(chars[i + 1]), radix: 16) ?? 0)
                    let mask: UInt8 = (c == "?" ? 0x00 : 0xf0) | (chars[i + 1] == "?" ? 0x00 : 0x0f)
                    tokens.append(.masked(value: hiNibble | loNibble, mask: mask))
                    i += 2
                    continue
                } else if let b = UInt8(pair, radix: 16) {
                    tokens.append(.byte(b))
                    i += 2
                    continue
                }
            }
            i += 1
        }
        return tokens
    }

    private static func longestLiteralAnchor(in tokens: [HexToken]) -> Data? {
        var best = Data()
        var current = Data()
        for token in tokens {
            if case .byte(let b) = token {
                current.append(b)
                if current.count > best.count { best = current }
            } else {
                current = Data()
            }
        }
        return best.count >= 2 ? best : nil
    }

    private static func parseRegexLiteral(_ rhs: String) -> NSRegularExpression? {
        let chars = Array(rhs)
        guard chars.first == "/" else { return nil }
        var i = 1
        var escaped = false
        var pattern = ""
        while i < chars.count {
            let c = chars[i]
            if escaped {
                pattern.append(c)
                escaped = false
            } else if c == "\\" {
                pattern.append(c)
                escaped = true
            } else if c == "/" {
                i += 1
                break
            } else {
                pattern.append(c)
            }
            i += 1
        }
        let remainder = i < chars.count ? String(chars[i...]).lowercased() : ""
        var options: NSRegularExpression.Options = []
        if remainder.contains("i") || remainder.contains("nocase") { options.insert(.caseInsensitive) }
        if remainder.contains("s") { options.insert(.dotMatchesLineSeparators) }
        return try? NSRegularExpression(pattern: pattern, options: options)
    }

    private static func extractSHA256Hashes(from condition: String) -> [String] {
        guard condition.contains("hash.sha256") else { return [] }
        guard let regex = try? NSRegularExpression(pattern: #""([0-9a-fA-F]{64})""#) else { return [] }
        let range = NSRange(condition.startIndex..<condition.endIndex, in: condition)
        return regex.matches(in: condition, range: range).compactMap { match in
            guard let r = Range(match.range(at: 1), in: condition) else { return nil }
            return String(condition[r]).lowercased()
        }
    }

    private static func inferRequiredKind(from condition: String) -> RequiredKind {
        let tokens = condition.split { !$0.isLetter && !$0.isNumber && $0 != "_" }.map(String.init)
        if tokens.contains("Macho") || tokens.contains("Dylib") || tokens.contains("_golang_macho") {
            return .macho
        }
        if tokens.contains("PE") { return .pe }
        if tokens.contains("OSACompiled") || tokens.contains("OSACompiledJXA") { return .osa }
        return .any
    }

    private static func inferMaxFileSize(from condition: String) -> Int64? {
        guard let range = condition.range(of: #"filesize\s*<\s*(\d+)\s*(KB|MB)?"#, options: .regularExpression) else {
            return nil
        }
        let snippet = String(condition[range]).uppercased()
        let digits = snippet.filter(\.isNumber)
        guard let val = Int64(digits) else { return nil }
        if snippet.contains("MB") { return val * 1024 * 1024 }
        if snippet.contains("KB") { return val * 1024 }
        return val
    }

    private static func parseXProtectPlist(_ items: [[String: Any]]) -> [PlistMatchRule] {
        var result: [PlistMatchRule] = []
        for item in items {
            guard let desc = item["Description"] as? String,
                  let matches = item["Matches"] as? [[String: Any]] else { continue }
            let matchType = (item["MatchType"] as? String) ?? "MatchAll"
            var hexPatterns: [Data] = []
            for match in matches {
                if let hexStr = match["Pattern"] as? String,
                   let data = dataFromHex(hexStr), !data.isEmpty {
                    hexPatterns.append(data)
                }
            }
            if !hexPatterns.isEmpty {
                result.append(PlistMatchRule(
                    description: desc,
                    patterns: hexPatterns,
                    matchAll: matchType != "MatchAny"
                ))
            }
        }
        return result
    }

    private static func dataFromHex(_ hex: String) -> Data? {
        let clean = hex.filter { $0.isHexDigit }
        guard clean.count >= 8 && clean.count % 2 == 0 else { return nil }
        var data = Data(capacity: clean.count / 2)
        var idx = clean.startIndex
        while idx < clean.endIndex {
            let next = clean.index(idx, offsetBy: 2)
            guard let byte = UInt8(clean[idx..<next], radix: 16) else { return nil }
            data.append(byte)
            idx = next
        }
        return data
    }
}

// MARK: - Condition Evaluator

private struct ConditionContext {
    let data: Data
    let fileKind: YARAFileKind
    let fileSize: Int64
    let strings: [YARAEngine.StringDef]
    let counts: [String: Int]
    let firstOffsets: [String: Int]
}

private enum ConditionEvaluator {
    static func evaluate(_ expression: String, context: ConditionContext) -> Bool {
        let tokens = tokenize(expression)
        var index = 0
        return parseOr(tokens, index: &index, context: context)
    }

    private static func tokenize(_ expr: String) -> [String] {
        var tokens: [String] = []
        let chars = Array(expr)
        var i = 0
        while i < chars.count {
            let c = chars[i]
            if c.isWhitespace {
                i += 1
                continue
            }
            if "()".contains(c) {
                tokens.append(String(c))
                i += 1
                continue
            }
            if i + 1 < chars.count {
                let two = String([c, chars[i + 1]])
                if ["==", "!=", "<=", ">="].contains(two) {
                    tokens.append(two)
                    i += 2
                    continue
                }
            }
            if "<>+-".contains(c) {
                tokens.append(String(c))
                i += 1
                continue
            }
            var word = ""
            while i < chars.count && !chars[i].isWhitespace && !"()<>+-".contains(chars[i]) {
                word.append(chars[i])
                i += 1
            }
            tokens.append(word)
        }
        return tokens
    }

    private static func parseOr(_ tokens: [String], index: inout Int, context: ConditionContext) -> Bool {
        var lhs = parseAnd(tokens, index: &index, context: context)
        while index < tokens.count && tokens[index].lowercased() == "or" {
            index += 1
            let rhs = parseAnd(tokens, index: &index, context: context)
            lhs = lhs || rhs
        }
        return lhs
    }

    private static func parseAnd(_ tokens: [String], index: inout Int, context: ConditionContext) -> Bool {
        var lhs = parseUnary(tokens, index: &index, context: context)
        while index < tokens.count && tokens[index].lowercased() == "and" {
            index += 1
            let rhs = parseUnary(tokens, index: &index, context: context)
            lhs = lhs && rhs
        }
        return lhs
    }

    private static func parseUnary(_ tokens: [String], index: inout Int, context: ConditionContext) -> Bool {
        if index < tokens.count && tokens[index].lowercased() == "not" {
            index += 1
            return !parseUnary(tokens, index: &index, context: context)
        }
        return parsePrimary(tokens, index: &index, context: context)
    }

    private static func parsePrimary(_ tokens: [String], index: inout Int, context: ConditionContext) -> Bool {
        guard index < tokens.count else { return false }
        let tok = tokens[index]

        if tok == "(" {
            index += 1
            let val = parseOr(tokens, index: &index, context: context)
            if index < tokens.count && tokens[index] == ")" { index += 1 }
            return val
        }

        // Quantifiers: `all of them`, `any of them`, `2 of ($a*)`, `1 of ($a1, $a2)`
        let lower = tok.lowercased()
        if (lower == "all" || lower == "any" || Int(tok) != nil),
           index + 1 < tokens.count,
           tokens[index + 1].lowercased() == "of" {
            let neededKind = lower
            index += 2
            var targetIDs: [String] = []
            if index < tokens.count && tokens[index].lowercased() == "them" {
                targetIDs = context.strings.map(\.identifier)
                index += 1
            } else if index < tokens.count && tokens[index] == "(" {
                index += 1
                while index < tokens.count && tokens[index] != ")" {
                    let item = tokens[index].replacingOccurrences(of: ",", with: "")
                    if item.hasSuffix("*") {
                        let prefix = String(item.dropLast())
                        targetIDs.append(contentsOf: context.strings.map(\.identifier).filter { $0.hasPrefix(prefix) })
                    } else if item.hasPrefix("$") {
                        targetIDs.append(item)
                    }
                    index += 1
                }
                if index < tokens.count && tokens[index] == ")" { index += 1 }
            }
            let matchedCount = targetIDs.filter { (context.counts[$0] ?? 0) > 0 }.count
            if neededKind == "all" {
                return !targetIDs.isEmpty && matchedCount == targetIDs.count
            } else if neededKind == "any" {
                return matchedCount > 0
            } else if let n = Int(neededKind) {
                return matchedCount >= n
            }
            return false
        }

        // filesize comparisons
        if lower == "filesize", index + 2 < tokens.count {
            let op = tokens[index + 1]
            let sizeVal = parseSizeLiteral(tokens[index + 2])
            index += 3
            switch op {
            case "<": return context.fileSize < sizeVal
            case "<=": return context.fileSize <= sizeVal
            case ">": return context.fileSize > sizeVal
            case ">=": return context.fileSize >= sizeVal
            case "==": return context.fileSize == sizeVal
            default: return false
            }
        }

        // String count `#id > N`
        if tok.hasPrefix("#"), index + 2 < tokens.count {
            let id = "$" + tok.dropFirst()
            let op = tokens[index + 1]
            let rhs = Int(tokens[index + 2]) ?? 0
            let cnt = context.counts[id] ?? 0
            index += 3
            switch op {
            case ">": return cnt > rhs
            case ">=": return cnt >= rhs
            case "==": return cnt == rhs
            case "<": return cnt < rhs
            case "<=": return cnt <= rhs
            default: return false
            }
        }

        // String identifier `$a` or `$a at 0`
        if tok.hasPrefix("$") {
            index += 1
            if index + 1 < tokens.count && tokens[index].lowercased() == "at" {
                index += 1
                let offsetExpr = parseOffset(tokens, index: &index, context: context)
                return context.firstOffsets[tok] == offsetExpr
            }
            return (context.counts[tok] ?? 0) > 0
        }

        // Private rule references
        index += 1
        switch tok {
        case "Macho", "Dylib", "_golang_macho":
            return context.fileKind == .macho
        case "PE":
            return context.fileKind == .pe
        case "Shebang":
            return context.fileKind == .script
        case "OSACompiled", "OSACompiledJXA":
            return context.fileKind == .osaCompiled
        default:
            // Skip unknown function-style expressions safely (e.g. uint32(0) == ...)
            while index < tokens.count && !["and", "or", ")"].contains(tokens[index].lowercased()) {
                index += 1
            }
            return false
        }
    }

    private static func parseOffset(_ tokens: [String], index: inout Int, context: ConditionContext) -> Int? {
        guard index < tokens.count else { return nil }
        if tokens[index] == "(", index + 4 < tokens.count,
           tokens[index + 1].lowercased() == "filesize",
           tokens[index + 2] == "-",
           let delta = Int(tokens[index + 3]) {
            index += 5
            return Int(context.fileSize) - delta
        }
        let val = Int(tokens[index])
        index += 1
        return val
    }

    private static func parseSizeLiteral(_ token: String) -> Int64 {
        let upper = token.uppercased()
        let digits = upper.filter(\.isNumber)
        let num = Int64(digits) ?? 0
        if upper.hasSuffix("MB") { return num * 1024 * 1024 }
        if upper.hasSuffix("KB") { return num * 1024 }
        return num
    }
}
