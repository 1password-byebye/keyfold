import CoreGraphics
import CoreImage
import Foundation
import ImageIO
import Vision

/// Parsed TOTP configuration extracted from `otpauth://totp/...`, `otpauth-migration://...`,
/// or a raw RFC 4648 Base32 secret.
public struct ParsedOTPConfig: Sendable, Equatable {
    public let secret: String
    public let issuer: String?
    public let account: String?
    public let useSha256: Bool
    public let period: UInt64
    public let digits: Int

    public init(
        secret: String,
        issuer: String? = nil,
        account: String? = nil,
        useSha256: Bool = false,
        period: UInt64 = 30,
        digits: Int = 6
    ) {
        self.secret = secret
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

    public static func parse(_ raw: String) -> ParsedOTPConfig? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= maxInputLength else { return nil }

        if let uri = extractEmbeddedScheme(trimmed, prefixLower: "otpauth://") {
            return parseOtpAuthURI(uri)
        }
        if let mig = extractEmbeddedScheme(trimmed, prefixLower: "otpauth-migration://") {
            return parseGoogleMigrationURI(mig)
        }
        guard let normalized = normalizeAndValidateBase32(trimmed) else { return nil }
        return ParsedOTPConfig(secret: normalized)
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
                if let b = readBytes(entry, &pos),
                   let s = String(bytes: b, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !s.isEmpty {
                    name = s
                }
            case (3, 2):
                if let b = readBytes(entry, &pos),
                   let s = String(bytes: b, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !s.isEmpty {
                    issuer = s
                }
            case (4, 0):
                guard let v = readVarint(entry, &pos) else { return nil }
                if v == 2 { useSha256 = true }
                else if v != 0 && v != 1 { return nil }
            case (5, 0):
                guard let v = readVarint(entry, &pos) else { return nil }
                digits = (v == 2) ? 8 : 6
            case (6, 0):
                guard let v = readVarint(entry, &pos) else { return nil }
                otpType = v
            default:
                if !skipField(entry, &pos, wire: wire) { return nil }
            }
        }

        guard otpType != 1, let raw = secretData, let encoded = encodeBase32(raw),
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
              pos + len <= data.count
        else { return nil }
        let slice = Array(data[pos..<(pos + len)])
        pos += len
        return slice
    }

    private static func skipField(_ data: [UInt8], _ pos: inout Int, wire: UInt64) -> Bool {
        switch wire {
        case 0: return readVarint(data, &pos) != nil
        case 1: guard pos + 8 <= data.count else { return false }; pos += 8; return true
        case 2: return readBytes(data, &pos) != nil
        case 5: guard pos + 4 <= data.count else { return false }; pos += 4; return true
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
            if let parsed = OTPAuthParser.parse(payload) {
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
