import CoreGraphics
import CoreImage
import Foundation
import ImageIO
import Vision

/// Parsed TOTP configuration extracted from `otpauth://totp/...`, `otpauth-migration://...`,
/// or a raw RFC 4648 Base32 secret.
public struct ParsedOTPConfig: Sendable, Equatable {
    public let secret: String
    /// Canonical value to persist in an `.otp` field (raw Base32 for default SHA1/6/30 with no
    /// issuer/account, or full canonical `otpauth://totp/...` URI preserving algorithm, digits,
    /// period, issuer, and account, `F868`).
    public let storedValue: String
    public let issuer: String?
    public let account: String?
    public let useSha256: Bool
    public let period: UInt64
    public let digits: Int

    public init(
        secret: String,
        storedValue: String? = nil,
        issuer: String? = nil,
        account: String? = nil,
        useSha256: Bool = false,
        period: UInt64 = 30,
        digits: Int = 6
    ) {
        self.secret = secret
        self.storedValue = storedValue ?? secret
        self.issuer = issuer
        self.account = account
        self.useSha256 = useSha256
        self.period = period
        self.digits = digits
    }
}

/// Offline parser for `otpauth://totp/...`, Google Authenticator `otpauth-migration://offline?data=...`,
/// embedded links inside pasted paragraphs, and raw Base32 TOTP secrets.
public enum OTPAuthParser {
    private static let maxInputLength = 4096

    private static func isStandaloneScheme(_ trimmed: String, prefixLower: String) -> Bool {
        trimmed.lowercased().hasPrefix(prefixLower)
            && trimmed.rangeOfCharacter(from: .whitespacesAndNewlines) == nil
    }

    /// Strict single-entry parser for interactive OTP imports (clipboard, QR scan, screen
    /// capture, drag-and-drop, manual field input, browser capture). Delegates directly to Rust
    /// core's `parse_single_otp_import` (`F854`) so conflicting query params, multi-account
    /// Google migration URIs, and surrounding prose are rejected uniformly across platforms.
    public static func parseSingleImport(_ raw: String) -> ParsedOTPConfig? {
        RustCryptoCore.parseSingleOtpImport(raw)
    }

    public static func parse(_ raw: String) -> ParsedOTPConfig? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= maxInputLength else { return nil }

        // Standalone URIs (e.g. `issuer=O'Reilly&algorithm=SHA256&digits=8`) must be parsed in
        // full without pasted-prose delimiter truncation (`'` / `)` / `]`, `F444`).
        if isStandaloneScheme(trimmed, prefixLower: "otpauth://") {
            return parseOtpAuthURI(trimmed)
        }
        if isStandaloneScheme(trimmed, prefixLower: "otpauth-migration://") {
            return parseGoogleMigrationURI(trimmed)
        }
        if let uri = extractEmbeddedScheme(trimmed, prefixLower: "otpauth://") {
            return parseOtpAuthURI(uri)
        }
        if let mig = extractEmbeddedScheme(trimmed, prefixLower: "otpauth-migration://") {
            return parseGoogleMigrationURI(mig)
        }
        guard let normalized = normalizeAndValidateBase32(trimmed) else { return nil }
        return ParsedOTPConfig(secret: normalized)
    }

    private static func countOtpSchemes(in lower: String) -> Int {
        func count(_ needle: String) -> Int {
            var total = 0
            var searchStart = lower.startIndex
            while let range = lower.range(of: needle, range: searchStart..<lower.endIndex) {
                total += 1
                searchStart = range.upperBound
            }
            return total
        }
        return count("otpauth://") + count("otpauth-migration://")
    }

    private static func parseLosslessSingleLine(_ line: String) -> [ParsedOTPConfig]? {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let lower = trimmed.lowercased()
        let schemeCount = countOtpSchemes(in: lower)
        if schemeCount > 1 {
            let tokens = trimmed.split(whereSeparator: \.isWhitespace).map(String.init)
            guard tokens.count >= schemeCount else { return nil }
            var out: [ParsedOTPConfig] = []
            out.reserveCapacity(tokens.count)
            for token in tokens {
                let tokenLow = token.lowercased()
                guard countOtpSchemes(in: tokenLow) == 1 else { return nil }
                if tokenLow.hasPrefix("otpauth-migration://") {
                    guard let entries = parseGoogleMigrationURIAllLossless(token), !entries.isEmpty else {
                        return nil
                    }
                    out.append(contentsOf: entries)
                } else if tokenLow.hasPrefix("otpauth://") {
                    guard let entry = parseOtpAuthURI(token) else { return nil }
                    out.append(entry)
                } else {
                    return nil
                }
            }
            return out.isEmpty ? nil : out
        }
        if schemeCount == 1 {
            // Strict lossless contract (`F577`/`F595`): NEVER fall back to lossy embedded-URI
            // extraction or allow trailing whitespace/tab + second Base32 seed!
            guard trimmed.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else { return nil }
            if lower.hasPrefix("otpauth-migration://") {
                return parseGoogleMigrationURIAllLossless(trimmed)
            }
            if lower.hasPrefix("otpauth://") {
                return parseOtpAuthURI(trimmed).map { [$0] }
            }
            return nil
        }
        guard !lower.contains("://"), let normalized = normalizeAndValidateBase32(trimmed) else {
            return nil
        }
        return [ParsedOTPConfig(secret: normalized)]
    }

    /// Losslessly parses one or more TOTP entries (`F351`/`F444`/`F577`/`F578`).
    /// Splits CR/LF/CRLF multi-line values and multi-account `otpauth-migration://` URIs strictly
    /// so every seed is accounted for — returning `nil` if ANY line or entry is invalid, HOTP,
    /// or prefixed with extra text rather than silently matching a subset during shred verification.
    public static func parseAllLossless(_ raw: String) -> [ParsedOTPConfig]? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= maxInputLength else { return nil }

        // Split on Unicode scalars (`\n` / `\r`) so CRLF (`\r\n`, a single Swift Character grapheme
        // cluster) ALWAYS splits into separate lines (`F594`), matching Rust `totp.rs`!
        let lines = trimmed.unicodeScalars
            .split(whereSeparator: { $0 == "\n" || $0 == "\r" })
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !lines.isEmpty else { return nil }
        if lines.count == 1 {
            return parseLosslessSingleLine(lines[0])
        }
        var out: [ParsedOTPConfig] = []
        out.reserveCapacity(lines.count)
        for line in lines {
            guard let parsed = parseLosslessSingleLine(line), !parsed.isEmpty else {
                return nil
            }
            out.append(contentsOf: parsed)
        }
        return out.isEmpty ? nil : out
    }

    private static func extractEmbeddedScheme(_ input: String, prefixLower: String) -> String? {
        let lower = input.lowercased()
        guard let range = lower.range(of: prefixLower) else { return nil }
        let startOffset = lower.distance(from: lower.startIndex, to: range.lowerBound)
        let startIndex = input.index(input.startIndex, offsetBy: startOffset)
        let tail = input[startIndex...]
        let stopSet = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "\"'<>)]"))
        if let stopRange = tail.rangeOfCharacter(from: stopSet) {
            return String(tail[..<stopRange.lowerBound])
        }
        return String(tail)
    }

    private static func parseOtpAuthURI(_ uri: String) -> ParsedOTPConfig? {
        guard uri.lowercased().hasPrefix("otpauth://totp/"),
              let components = URLComponents(string: uri)
        else {
            return nil
        }

        let queryItems = components.queryItems ?? []
        var rawSecret: String?
        var queryIssuer: String?
        var useSha256 = false
        var period: UInt64 = 30
        var digits = 6

        for item in queryItems {
            let key = item.name.lowercased()
            let val = (item.value ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            switch key {
            case "secret":
                rawSecret = val
            case "issuer":
                if !val.isEmpty { queryIssuer = val }
            case "algorithm":
                let alg = val.uppercased()
                if alg.isEmpty || alg == "SHA1" || alg == "SHA-1" {
                    useSha256 = false
                } else if alg == "SHA256" || alg == "SHA-256" {
                    useSha256 = true
                } else {
                    return nil
                }
            case "period":
                guard let p = UInt64(val), p >= 1, p <= 300 else { return nil }
                period = p
            case "digits":
                guard let d = Int(val), d == 6 || d == 8 else { return nil }
                digits = d
            default:
                break
            }
        }

        guard let rawSecret, let secret = normalizeAndValidateBase32(rawSecret) else {
            return nil
        }

        let rawLabel = components.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let (labelIssuer, account) = splitLabel(rawLabel)
        return ParsedOTPConfig(
            secret: secret,
            issuer: queryIssuer ?? labelIssuer,
            account: account,
            useSha256: useSha256,
            period: period,
            digits: digits
        )
    }

    /// The core's rule (`parse_google_migration_uri_all` in `core/crypto/src/totp.rs`), read off
    /// the query as it is written: `data` spelled with escapes (`%64ata`) is the payload to some
    /// readers and nothing to others, and an empty `data` beside a real one is a second value.
    /// Such a link has no single meaning.
    private static func googleMigrationQueryIsAmbiguous(_ uri: String) -> Bool {
        guard let mark = uri.firstIndex(of: "?") else { return false }
        var sawEmpty = false
        var sawValue = false
        for pair in uri[uri.index(after: mark)...].split(separator: "&", omittingEmptySubsequences: false) {
            let equals = pair.firstIndex(of: "=")
            let name = equals.map { pair[..<$0] } ?? pair
            guard name.lowercased() == "data" else {
                let spaced = name.replacingOccurrences(of: "+", with: " ")
                let decoded = (spaced.removingPercentEncoding ?? spaced)
                    .trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if decoded == "data" { return true }
                continue
            }
            let value = equals.map { String(pair[pair.index(after: $0)...]) } ?? ""
            if (value.removingPercentEncoding ?? value).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                sawEmpty = true
            } else {
                sawValue = true
            }
        }
        return sawEmpty && sawValue
    }

    private static func parseGoogleMigrationURIAllLossless(_ uri: String) -> [ParsedOTPConfig]? {
        guard !googleMigrationQueryIsAmbiguous(uri),
              let components = URLComponents(string: uri),
              let queryItems = components.queryItems else {
            return nil
        }
        // Reject ambiguous multiple distinct `data=` query payloads (`F631`, matching Rust `totp.rs`)
        // so lossless migration preserves the full raw URI instead of silently dropping payload A or B!
        var distinctData: [String] = []
        for item in queryItems where item.name.lowercased() == "data" {
            let trimmed = (item.value ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            if !distinctData.contains(trimmed) {
                distinctData.append(trimmed)
            }
        }
        guard distinctData.count == 1, let b64Raw = distinctData.first else {
            return nil
        }
        var norm = b64Raw
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
            .replacingOccurrences(of: " ", with: "+")
        let rem = norm.count % 4
        if rem > 0 { norm += String(repeating: "=", count: 4 - rem) }
        guard let payload = Data(base64Encoded: norm) else { return nil }

        let bytes = [UInt8](payload)
        var pos = 0
        var results: [ParsedOTPConfig] = []
        while pos < bytes.count {
            guard let tag = readVarint(bytes, &pos) else { return nil }
            let field = tag >> 3
            let wire = tag & 7
            if field == 1 && wire == 2 {
                guard let entry = readBytes(bytes, &pos),
                      let parsed = parseMigrationEntry(entry) else {
                    return nil
                }
                results.append(parsed)
            } else if !skipField(bytes, &pos, wire: wire) {
                return nil
            }
        }
        return results.isEmpty ? nil : results
    }

    private static func parseGoogleMigrationURI(_ uri: String) -> ParsedOTPConfig? {
        guard let components = URLComponents(string: uri),
              let b64Raw = components.queryItems?.first(where: { $0.name.lowercased() == "data" })?.value
        else {
            return nil
        }
        var norm = b64Raw
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
            .replacingOccurrences(of: " ", with: "+")
        let rem = norm.count % 4
        if rem > 0 { norm += String(repeating: "=", count: 4 - rem) }
        guard let payload = Data(base64Encoded: norm) else { return nil }

        let bytes = [UInt8](payload)
        var pos = 0
        while pos < bytes.count {
            guard let tag = readVarint(bytes, &pos) else { break }
            let field = tag >> 3
            let wire = tag & 7
            if field == 1 && wire == 2 {
                guard let entry = readBytes(bytes, &pos) else { break }
                if let parsed = parseMigrationEntry(entry) {
                    return parsed
                }
            } else if !skipField(bytes, &pos, wire: wire) {
                break
            }
        }
        return nil
    }

    private static func parseMigrationEntry(_ entry: [UInt8]) -> ParsedOTPConfig? {
        var pos = 0
        var secretData: [UInt8]?
        var name: String?
        var issuer: String?
        var useSha256 = false
        var digits = 6
        var otpType: UInt64 = 2

        while pos < entry.count {
            guard let tag = readVarint(entry, &pos) else { return nil }
            let field = tag >> 3
            let wire = tag & 7
            switch (field, wire) {
            case (1, 2):
                secretData = readBytes(entry, &pos)
            case (2, 2):
                guard let b = readBytes(entry, &pos) else { return nil }
                if let s = String(bytes: b, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !s.isEmpty {
                    name = s
                }
            case (3, 2):
                guard let b = readBytes(entry, &pos) else { return nil }
                if let s = String(bytes: b, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !s.isEmpty {
                    issuer = s
                }
            case (4, 0):
                guard let v = readVarint(entry, &pos) else { return nil }
                if v == 2 { useSha256 = true }
                else if v != 0 && v != 1 { return nil }
            case (5, 0):
                guard let v = readVarint(entry, &pos) else { return nil }
                // Google Authenticator protobuf DigitCount: 0=unspecified(6), 1=SIX(6), 2=EIGHT(8);
                // reject unsupported digit enums so lossless export preserves raw URI (`F435`).
                if v == 0 || v == 1 { digits = 6 }
                else if v == 2 { digits = 8 }
                else { return nil }
            case (6, 0):
                guard let v = readVarint(entry, &pos) else { return nil }
                otpType = v
            default:
                if !skipField(entry, &pos, wire: wire) { return nil }
            }
        }

        // OtpType: 0=unspecified(TOTP), 1=HOTP (unsupported), 2=TOTP; reject unknown enum values (`F435`).
        guard (otpType == 0 || otpType == 2), let raw = secretData, let encoded = encodeBase32(raw),
              let valid = normalizeAndValidateBase32(encoded)
        else {
            return nil
        }
        let (lblIssuer, lblAccount) = splitLabel(name ?? "")
        return ParsedOTPConfig(
            secret: valid,
            issuer: issuer ?? lblIssuer,
            account: lblAccount,
            useSha256: useSha256,
            period: 30,
            digits: digits
        )
    }

    private static func splitLabel(_ label: String) -> (String?, String?) {
        let trimmed = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return (nil, nil) }
        if let colon = trimmed.firstIndex(of: ":") {
            let iss = trimmed[..<colon].trimmingCharacters(in: .whitespacesAndNewlines)
            let acc = trimmed[trimmed.index(after: colon)...].trimmingCharacters(in: .whitespacesAndNewlines)
            return (iss.isEmpty ? nil : iss, acc.isEmpty ? nil : acc)
        }
        return (nil, trimmed)
    }

    private static func normalizeAndValidateBase32(_ raw: String) -> String? {
        let stripped = raw
            .uppercased()
            .filter { !$0.isWhitespace && $0 != "-" && $0 != "=" }
        guard !stripped.isEmpty else { return nil }
        guard (try? RustCryptoCore.computeTotp(base32Secret: stripped)) != nil else {
            return nil
        }
        return stripped
    }

    private static func encodeBase32(_ bytes: [UInt8]) -> String? {
        guard bytes.count >= 10, bytes.count <= 128 else { return nil }
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var out = ""
        var buf: UInt32 = 0
        var bits = 0
        for b in bytes {
            buf = (buf << 8) | UInt32(b)
            bits += 8
            while bits >= 5 {
                bits -= 5
                out.append(alphabet[Int((buf >> bits) & 0x1f)])
            }
        }
        if bits > 0 {
            out.append(alphabet[Int((buf << (5 - bits)) & 0x1f)])
        }
        return out
    }

    private static func readVarint(_ data: [UInt8], _ pos: inout Int) -> UInt64? {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        while shift < 64 && pos < data.count {
            let b = data[pos]
            pos += 1
            result |= UInt64(b & 0x7f) << shift
            if (b & 0x80) == 0 { return result }
            shift += 7
        }
        return nil
    }

    private static func readBytes(_ data: [UInt8], _ pos: inout Int) -> [UInt8]? {
        guard let len64 = readVarint(data, &pos),
              let len = Int(exactly: len64),
              len >= 0,
              len <= data.count - pos
        else { return nil }
        let slice = Array(data[pos..<(pos + len)])
        pos += len
        return slice
    }

    private static func skipField(_ data: [UInt8], _ pos: inout Int, wire: UInt64) -> Bool {
        switch wire {
        case 0: return readVarint(data, &pos) != nil
        case 1: guard data.count - pos >= 8 else { return false }; pos += 8; return true
        case 2: return readBytes(data, &pos) != nil
        case 5: guard data.count - pos >= 4 else { return false }; pos += 4; return true
        default: return false
        }
    }
}

/// Offline QR Code decoder backed by Apple Vision (`VNDetectBarcodesRequest`) with CoreImage
/// `CIDetectorTypeQRCode` fallback. Works identically on iOS and macOS with zero network calls.
public enum AppleQRImageDecoder {
    public static func decodeQRPayloads(from cgImage: CGImage) -> [String] {
        var results: [String] = []

        // 1. Apple Vision (handles rotated, dark-mode, perspective-skewed & screen-captured QR codes)
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
        if (try? handler.perform([request])) != nil,
           let observations = request.results {
            for obs in observations {
                if let payload = obs.payloadStringValue, !payload.isEmpty {
                    results.append(payload)
                }
            }
        }

        // 2. CoreImage fallback
        if results.isEmpty,
           let detector = CIDetector(
               ofType: CIDetectorTypeQRCode,
               context: nil,
               options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]
           ) {
            let ciImage = CIImage(cgImage: cgImage)
            for feature in detector.features(in: ciImage) {
                if let qr = feature as? CIQRCodeFeature, let msg = qr.messageString, !msg.isEmpty {
                    results.append(msg)
                }
            }
        }

        return results
    }

    public static func decodeOTP(from cgImage: CGImage) -> ParsedOTPConfig? {
        for payload in decodeQRPayloads(from: cgImage) {
            if let parsed = OTPAuthParser.parseSingleImport(payload) {
                return parsed
            }
        }
        return nil
    }

    public static func decodeOTP(fromImageData data: Data) -> ParsedOTPConfig? {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let cgImage = CGImageSourceCreateImageAtIndex(source, 0, nil)
        else {
            return nil
        }
        return decodeOTP(from: cgImage)
    }
}
