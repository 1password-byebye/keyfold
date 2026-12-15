import KeyfoldCore
import SwiftUI

/// Item emblem shown in lists, favorites and detail headers. Never fetches remote favicons.
///
/// One visual language for every row:
/// - Known platforms: the platform's own mark in a single color on a neutral tile.
/// - Other websites: an initial-letter tile; its tone is derived from the title so it stays stable.
/// - Developer items: a tinted tile with an outline symbol, so the type reads at a glance.
public struct PlatformLogoView: View {
    public let domains: [String]
    public let domain: String
    public let title: String
    public let size: CGFloat
    public let itemKind: VaultItemKind

    public init(domains: [String], title: String, size: CGFloat = 44, itemKind: VaultItemKind = .login) {
        let cleaned = domains.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty }
        self.domains = cleaned
        self.domain = cleaned.first ?? ""
        self.title = title
        self.size = size
        self.itemKind = itemKind
    }

    public init(domain: String, title: String, size: CGFloat = 44, itemKind: VaultItemKind = .login) {
        let cleaned = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        self.domains = cleaned.isEmpty ? [] : [cleaned]
        self.domain = cleaned
        self.title = title
        self.size = size
        self.itemKind = itemKind
    }

    private enum Emblem {
        case brand(BrandMark)
        case microsoft
        case symbol(String)
        case monogram(String, KeyfoldMonogramTone)
    }

    private var emblem: Emblem {
        switch itemKind {
        case .apiCredential: return .symbol("key.horizontal")
        case .server: return .symbol("terminal")
        case .database: return .symbol("cylinder.split.1x2")
        case .secureNote: return .symbol("doc.text")
        case .login:
            for d in domains {
                if let mark = BrandMark.match(domain: d) { return .brand(mark) }
                if BrandMark.matchesHost(d, anyOf: ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"]) {
                    return .microsoft
                }
            }
            if domains.contains(where: { $0.hasPrefix("nas.") || $0.hasSuffix(".arpa") || BrandMark.matchesHost($0, anyOf: ["synology.com", "synology.me", "quickconnect.to"]) }) {
                return .symbol("server.rack")
            }
            if domains.contains(where: { $0.hasPrefix("corp.") || $0.hasPrefix("sso.") || $0.hasSuffix(".internal") }) {
                return .symbol("briefcase")
            }
            let seed = title.isEmpty ? domain : title
            guard let initial = Self.initial(of: seed) else { return .symbol("globe") }
            return .monogram(initial, KeyfoldMonogramTone.stable(for: seed))
        }
    }

    private var cornerRadius: CGFloat { size * 0.295 }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        ZStack {
            switch emblem {
            case .brand(let mark):
                shape.fill(Indigo21.logoTile)
                    .overlay(shape.strokeBorder(Indigo21.line, lineWidth: 0.75))
                BrandGlyphShape(path: mark.path)
                    .fill(mark.color)
                    .frame(width: size * 0.54, height: size * 0.54)
            case .microsoft:
                shape.fill(Indigo21.logoTile)
                    .overlay(shape.strokeBorder(Indigo21.line, lineWidth: 0.75))
                microsoftMark
                    .frame(width: size * 0.46, height: size * 0.46)
            case .symbol(let name):
                shape.fill(Indigo21.tint)
                Image(systemName: name)
                    .font(.system(size: size * 0.42, weight: .medium))
                    .foregroundStyle(Indigo21.brand)
            case .monogram(let letter, let tone):
                shape.fill(tone.background)
                Text(letter)
                    .font(.system(size: size * 0.44, weight: .semibold, design: .rounded))
                    .foregroundStyle(tone.foreground)
                    .minimumScaleFactor(0.6)
            }
        }
        .frame(width: size, height: size)
        .shadow(color: Indigo21.brandShadow.opacity(size >= 60 ? 0.08 : 0), radius: size >= 60 ? 12 : 0, y: size >= 60 ? 4 : 0)
        .accessibilityHidden(true)
    }

    private var microsoftMark: some View {
        let gap = max(1.5, size * 0.035)
        return VStack(spacing: gap) {
            HStack(spacing: gap) { Indigo21.ink; Indigo21.ink }
            HStack(spacing: gap) { Indigo21.ink; Indigo21.ink }
        }
        .opacity(0.86)
    }

    /// First visible character: Latin letters uppercased, CJK kept as-is.
    static func initial(of text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let first = trimmed.first(where: { $0.isLetter || $0.isNumber }) else { return nil }
        return String(first).uppercased()
    }
}

/// Six muted tones for initial-letter tiles; each pair keeps ≥ 5:1 contrast in light and dark.
public enum KeyfoldMonogramTone: Int, CaseIterable, Sendable {
    case cobalt, teal, violet, amber, rose, slate

    /// Stable across launches (unlike `hashValue`), so a site keeps its color.
    public static func stable(for seed: String) -> KeyfoldMonogramTone {
        let sum = seed.lowercased().unicodeScalars.reduce(UInt32(7)) { ($0 &* 31) &+ $1.value }
        return allCases[Int(sum % UInt32(allCases.count))]
    }

    public var background: Color {
        switch self {
        case .cobalt: return Indigo21.tint
        case .teal: return Indigo21.adaptive(light: "#DCF3EF", dark: "#0D2B28")
        case .violet: return Indigo21.adaptive(light: "#EEE9FD", dark: "#221A42")
        case .amber: return Indigo21.adaptive(light: "#FCEFD9", dark: "#33240C")
        case .rose: return Indigo21.adaptive(light: "#FDE7EB", dark: "#3A1620")
        case .slate: return Indigo21.tray
        }
    }

    public var foreground: Color {
        switch self {
        case .cobalt: return Indigo21.brand
        case .teal: return Indigo21.adaptive(light: "#0B6E63", dark: "#5ED3C3")
        case .violet: return Indigo21.adaptive(light: "#5A3FC0", dark: "#B7A4FF")
        case .amber: return Indigo21.adaptive(light: "#8A5300", dark: "#FFC266")
        case .rose: return Indigo21.adaptive(light: "#B0213D", dark: "#FF8FA2")
        case .slate: return Indigo21.sub
        }
    }
}

/// Single-color platform marks. Path data: Simple Icons (CC0-1.0), pre-converted to absolute
/// M/L/C/Z commands in a 24×24 box. Trademarks belong to their owners.
enum BrandMark: CaseIterable {
    case github, google, apple, figma, dropbox, notion, cloudflare

    static func matchesHost(_ host: String, anyOf targets: [String]) -> Bool {
        for t in targets {
            if host == t || host.hasSuffix("." + t) { return true }
        }
        return false
    }

    static func match(domain: String) -> BrandMark? {
        if matchesHost(domain, anyOf: ["github.com"]) { return .github }
        if matchesHost(domain, anyOf: ["google.com", "gmail.com"]) { return .google }
        if matchesHost(domain, anyOf: ["apple.com", "icloud.com", "me.com"]) { return .apple }
        if matchesHost(domain, anyOf: ["figma.com"]) { return .figma }
        if matchesHost(domain, anyOf: ["dropbox.com"]) { return .dropbox }
        if matchesHost(domain, anyOf: ["notion.so", "notion.com"]) { return .notion }
        if matchesHost(domain, anyOf: ["cloudflare.com"]) { return .cloudflare }
        return nil
    }

    /// Brand hue where it reads on both tiles; near-black marks follow the ink color instead.
    var color: Color {
        switch self {
        case .github, .apple, .notion: return Indigo21.ink
        case .google: return Color(hex: "#4285F4")
        case .figma: return Color(hex: "#F24E1E")
        case .dropbox: return Indigo21.adaptive(light: "#0061FF", dark: "#3D86FF")
        case .cloudflare: return Color(hex: "#F38020")
        }
    }

    var path: Path {
        switch self {
        case .github: return Self.githubPath
        case .google: return Self.googlePath
        case .apple: return Self.applePath
        case .figma: return Self.figmaPath
        case .dropbox: return Self.dropboxPath
        case .notion: return Self.notionPath
        case .cloudflare: return Self.cloudflarePath
        }
    }

    private static let githubPath = BrandGlyphShape.parse("M 12 0.297 C 5.37 0.297 0 5.67 0 12.297 C 0 17.6 3.438 22.097 8.205 23.682 C 8.805 23.795 9.025 23.424 9.025 23.105 C 9.025 22.82 9.015 22.065 9.01 21.065 C 5.672 21.789 4.968 19.455 4.968 19.455 C 4.422 18.07 3.633 17.7 3.633 17.7 C 2.546 16.956 3.717 16.971 3.717 16.971 C 4.922 17.055 5.555 18.207 5.555 18.207 C 6.625 20.042 8.364 19.512 9.05 19.205 C 9.158 18.429 9.467 17.9 9.81 17.6 C 7.145 17.3 4.344 16.268 4.344 11.67 C 4.344 10.36 4.809 9.29 5.579 8.45 C 5.444 8.147 5.039 6.927 5.684 5.274 C 5.684 5.274 6.689 4.952 8.984 6.504 C 9.944 6.237 10.964 6.105 11.984 6.099 C 13.004 6.105 14.024 6.237 14.984 6.504 C 17.264 4.952 18.269 5.274 18.269 5.274 C 18.914 6.927 18.509 8.147 18.389 8.45 C 19.154 9.29 19.619 10.36 19.619 11.67 C 19.619 16.28 16.814 17.295 14.144 17.59 C 14.564 17.95 14.954 18.686 14.954 19.81 C 14.954 21.416 14.939 22.706 14.939 23.096 C 14.939 23.411 15.149 23.786 15.764 23.666 C 20.565 22.092 24 17.592 24 12.297 C 24 5.67 18.627 0.297 12 0.297")
    private static let googlePath = BrandGlyphShape.parse("M 12.48 10.92 L 12.48 14.2 L 20.32 14.2 C 20.08 16.04 19.467 17.387 18.533 18.333 C 17.386 19.48 15.6 20.733 12.48 20.733 C 7.653 20.733 3.88 16.84 3.88 12.013 C 3.88 7.186 7.653 3.293 12.48 3.293 C 15.08 3.293 16.987 4.32 18.387 5.64 L 20.694 3.333 C 18.747 1.44 16.133 0 12.48 0 C 5.867 0 0.307 5.387 0.307 12 C 0.307 18.613 5.867 24 12.48 24 C 16.053 24 18.747 22.827 20.853 20.64 C 23.013 18.48 23.693 15.427 23.693 12.973 C 23.693 12.213 23.64 11.506 23.52 10.92 L 12.48 10.92 Z")
    private static let applePath = BrandGlyphShape.parse("M 12.152 6.896 C 11.204 6.896 9.737 5.818 8.192 5.856 C 6.152 5.883 4.282 7.039 3.231 8.87 C 1.114 12.545 2.685 17.973 4.75 20.96 C 5.763 22.414 6.958 24.05 8.542 23.999 C 10.062 23.934 10.632 23.012 12.477 23.012 C 14.308 23.012 14.827 23.999 16.437 23.96 C 18.074 23.934 19.113 22.48 20.113 21.012 C 21.269 19.324 21.749 17.687 21.775 17.597 C 21.736 17.584 18.593 16.376 18.555 12.74 C 18.529 9.7 21.035 8.246 21.152 8.181 C 19.723 6.091 17.529 5.857 16.762 5.805 C 14.762 5.649 13.087 6.895 12.152 6.895 Z M 15.53 3.83 C 16.373 2.818 16.93 1.403 16.775 0 C 15.568 0.052 14.113 0.805 13.243 1.818 C 12.463 2.714 11.789 4.156 11.97 5.532 C 13.308 5.636 14.685 4.844 15.529 3.831")
    private static let figmaPath = BrandGlyphShape.parse("M 15.852 8.981 L 11.264 8.981 L 11.264 0 L 15.852 0 C 18.328 0 20.342 2.014 20.342 4.49 C 20.342 6.966 18.328 8.981 15.852 8.981 Z M 12.735 7.51 L 15.852 7.51 C 17.517 7.51 18.871 6.155 18.871 4.491 C 18.871 2.827 17.516 1.472 15.852 1.472 L 12.735 1.472 L 12.735 7.51 Z M 12.735 8.981 L 8.148 8.981 C 5.672 8.981 3.658 6.967 3.658 4.491 C 3.658 2.015 5.672 0 8.148 0 L 12.736 0 L 12.736 8.981 Z M 8.148 1.471 C 6.483 1.471 5.129 2.826 5.129 4.49 C 5.129 6.154 6.483 7.51 8.148 7.51 L 11.265 7.51 L 11.265 1.471 L 8.148 1.471 Z M 12.735 16.49 L 8.148 16.49 C 5.672 16.49 3.658 14.476 3.658 12 C 3.658 9.524 5.672 7.51 8.148 7.51 L 12.736 7.51 L 12.736 16.49 Z M 8.148 8.981 C 6.483 8.981 5.129 10.336 5.129 12 C 5.129 13.664 6.484 15.019 8.148 15.019 L 11.265 15.019 L 11.265 8.981 L 8.148 8.981 Z M 8.172 24 C 5.683 24 3.657 21.986 3.657 19.51 C 3.657 17.034 5.671 15.02 8.147 15.02 L 12.735 15.02 L 12.735 19.461 C 12.735 21.964 10.688 24 8.172 24 Z M 8.148 16.49 C 6.482 16.492 5.131 17.843 5.129 19.509 C 5.129 21.174 6.494 22.528 8.173 22.528 C 9.878 22.528 11.266 21.152 11.266 19.46 L 11.266 16.49 L 8.148 16.49 Z M 15.852 16.49 L 15.754 16.49 C 13.278 16.49 11.264 14.476 11.264 12 C 11.264 9.524 13.278 7.51 15.754 7.51 L 15.852 7.51 C 18.328 7.51 20.342 9.524 20.342 12 C 20.342 14.476 18.328 16.49 15.852 16.49 Z M 15.755 8.981 C 14.09 8.981 12.736 10.336 12.736 12 C 12.736 13.664 14.091 15.019 15.755 15.019 L 15.853 15.019 C 17.518 15.019 18.872 13.664 18.872 12 C 18.872 10.336 17.517 8.981 15.853 8.981 L 15.755 8.981 Z")
    private static let dropboxPath = BrandGlyphShape.parse("M 6 1.807 L 0 5.629 L 6 9.451 L 12.001 5.629 L 6 1.807 Z M 18 1.807 L 12 5.629 L 18 9.451 L 24 5.629 L 18 1.807 Z M 0 13.274 L 6 17.096 L 12.001 13.274 L 6 9.452 L 0 13.274 Z M 18 9.452 L 12 13.274 L 18 17.096 L 24 13.274 L 18 9.452 Z M 6 18.371 L 12.001 22.193 L 18.001 18.371 L 12.001 14.549 L 6 18.371 Z")
    private static let notionPath = BrandGlyphShape.parse("M 4.459 4.208 C 5.205 4.814 5.485 4.768 6.887 4.674 L 20.102 3.881 C 20.382 3.881 20.149 3.601 20.056 3.555 L 17.86 1.968 C 17.44 1.642 16.879 1.268 15.805 1.361 L 3.01 2.295 C 2.544 2.341 2.45 2.575 2.636 2.761 Z M 5.252 7.288 L 5.252 21.192 C 5.252 21.939 5.625 22.219 6.466 22.172 L 20.989 21.332 C 21.83 21.286 21.924 20.772 21.924 20.165 L 21.924 6.354 C 21.924 5.748 21.691 5.421 21.176 5.467 L 5.999 6.354 C 5.439 6.401 5.252 6.681 5.252 7.287 Z M 19.589 8.033 C 19.682 8.453 19.589 8.873 19.169 8.921 L 18.469 9.061 L 18.469 19.325 C 17.861 19.652 17.301 19.839 16.834 19.839 C 16.086 19.839 15.899 19.605 15.339 18.906 L 10.762 11.72 L 10.762 18.672 L 12.21 19 C 12.21 19 12.21 19.84 11.042 19.84 L 7.82 20.026 C 7.727 19.84 7.82 19.373 8.147 19.28 L 8.987 19.047 L 8.987 9.854 L 7.822 9.76 C 7.728 9.34 7.962 8.734 8.615 8.687 L 12.071 8.454 L 16.835 15.733 L 16.835 9.293 L 15.62 9.154 C 15.527 8.64 15.9 8.267 16.367 8.221 Z M 1.936 1.035 L 15.246 0.055 C 16.88 -0.085 17.301 0.008 18.328 0.755 L 22.577 3.741 C 23.277 4.254 23.511 4.394 23.511 4.954 L 23.511 21.332 C 23.511 22.358 23.138 22.966 21.831 23.058 L 6.373 23.992 C 5.393 24.039 4.925 23.899 4.411 23.245 L 1.282 19.185 C 0.722 18.438 0.489 17.879 0.489 17.225 L 0.489 2.667 C 0.489 1.828 0.863 1.127 1.936 1.035 Z")
    private static let cloudflarePath = BrandGlyphShape.parse("M 16.509 16.845 C 16.656 16.338 16.6 15.874 16.354 15.529 C 16.129 15.213 15.749 15.03 15.292 15.009 L 6.633 14.897 C 6.579 14.897 6.529 14.87 6.499 14.825 C 6.471 14.783 6.464 14.727 6.478 14.67 C 6.506 14.586 6.591 14.521 6.682 14.514 L 15.418 14.401 C 16.453 14.353 17.578 13.515 17.972 12.488 L 18.471 11.186 C 18.492 11.13 18.5 11.074 18.485 11.019 C 17.923 8.472 15.65 6.573 12.935 6.573 C 10.432 6.573 8.307 8.191 7.548 10.435 C 7.055 10.069 6.429 9.872 5.754 9.936 C 4.551 10.055 3.587 11.019 3.468 12.221 C 3.439 12.531 3.461 12.834 3.531 13.115 C 1.568 13.171 0 14.775 0 16.752 C 0 16.927 0.014 17.104 0.035 17.279 C 0.049 17.362 0.12 17.427 0.204 17.427 L 16.186 17.427 C 16.276 17.427 16.361 17.362 16.389 17.272 L 16.509 16.845 Z M 19.266 11.281 C 19.188 11.281 19.104 11.281 19.027 11.293 C 18.971 11.293 18.922 11.334 18.9 11.39 L 18.563 12.565 C 18.415 13.071 18.471 13.535 18.717 13.881 C 18.942 14.197 19.322 14.379 19.779 14.4 L 21.623 14.514 C 21.679 14.514 21.728 14.54 21.756 14.584 C 21.784 14.627 21.791 14.691 21.777 14.74 C 21.749 14.824 21.664 14.889 21.573 14.896 L 19.652 15.008 C 18.611 15.057 17.494 15.895 17.1 16.922 L 16.959 17.28 C 16.931 17.352 16.98 17.422 17.058 17.422 L 23.655 17.422 C 23.732 17.422 23.803 17.373 23.824 17.296 C 23.937 16.888 24 16.459 24 16.016 C 24 13.413 21.875 11.289 19.266 11.289")
}

/// Scales a 24×24 glyph path into the proposed rect, keeping its aspect ratio.
struct BrandGlyphShape: Shape {
    let path: Path

    func path(in rect: CGRect) -> Path {
        let scale = min(rect.width, rect.height) / 24
        let transform = CGAffineTransform(translationX: rect.midX - 12 * scale, y: rect.midY - 12 * scale)
            .scaledBy(x: scale, y: scale)
        return path.applying(transform)
    }

    /// Parses the absolute `M x y`, `L x y`, `C x1 y1 x2 y2 x y`, `Z` subset produced offline.
    static func parse(_ data: String) -> Path {
        var path = Path()
        var command: Character = "M"
        var numbers: [CGFloat] = []
        func flush() {
            switch command {
            case "M" where numbers.count == 2:
                path.move(to: CGPoint(x: numbers[0], y: numbers[1]))
            case "L" where numbers.count == 2:
                path.addLine(to: CGPoint(x: numbers[0], y: numbers[1]))
            case "C" where numbers.count == 6:
                path.addCurve(
                    to: CGPoint(x: numbers[4], y: numbers[5]),
                    control1: CGPoint(x: numbers[0], y: numbers[1]),
                    control2: CGPoint(x: numbers[2], y: numbers[3])
                )
            default:
                break
            }
            numbers.removeAll(keepingCapacity: true)
        }
        for token in data.split(separator: " ") {
            if let c = token.first, token.count == 1, "MLCZ".contains(c) {
                flush()
                command = c
                if c == "Z" { path.closeSubpath() }
            } else if let value = Double(token) {
                numbers.append(CGFloat(value))
            }
        }
        flush()
        return path
    }
}
