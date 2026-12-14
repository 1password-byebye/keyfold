import KeyfoldCore
import SwiftUI
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

/// Keyfold iOS · 21 号靛蓝 Design Tokens (`docs/design/ios/tokens.css`).
public enum Indigo21 {
    public static let brandBase = Color(hex: "#3E5176")
    public static let brandRim = Color(hex: "#7586A7")
    public static let brandShadow = Color(hex: "#324260")
    public static let brandMid = Color(hex: "#B2C2DF")
    public static let brandPale = Color(hex: "#DBE1EC")

    public static let brand = adaptive(light: "#3A4B6D", dark: "#BBCAE7")
    public static let action = adaptive(light: "#3E5176", dark: "#60769D")
    public static let press = adaptive(light: "#324260", dark: "#4F6181")
    public static let card = adaptive(light: "#FFFFFD", dark: "#20252D")
    public static let tint = adaptive(light: "#D9E0EC", dark: "#333944")
    public static let wash = adaptive(light: "#E9ECF1", dark: "#1C222E")
    public static let bloom = adaptive(light: "#C8D3E6", dark: "#252F41")
    public static let wave = adaptive(light: "#65779A", dark: "#93A3C3")
    public static let bg = adaptive(light: "#F4F5F8", dark: "#14171D")
    public static let tray = adaptive(light: "#E9EAEE", dark: "#272D36")
    public static let line = adaptive(light: "#E1E3E7", dark: "#363D48")
    public static let ink = adaptive(light: "#222C3D", dark: "#E9ECF0")
    public static let sub = adaptive(light: "#5B5F5F", dark: "#B1B8BE")
    public static let muted = adaptive(light: "#636767", dark: "#A0A6AD")
    public static let hint = adaptive(light: "#969C9D", dark: "#7E898E")

    public static let ok = adaptive(light: "#087567", dark: "#60D6BE")
    public static let okBg = adaptive(light: "#E0F5EF", dark: "#113B39")
    public static let pending = adaptive(light: "#A45908", dark: "#FFC06A")
    public static let pendingBg = adaptive(light: "#FFF0D9", dark: "#402F1E")
    public static let danger = adaptive(light: "#C32B41", dark: "#FF8994")
    public static let dangerBg = adaptive(light: "#FFEAED", dark: "#48232E")
    public static let gold = adaptive(light: "#FFB21B", dark: "#FFBF44")

    public static let gutter: CGFloat = 20
    public static let cardRadius: CGFloat = 22

    private static func adaptive(light: String, dark: String) -> Color {
        #if canImport(UIKit)
        Color(UIColor { traits in
            traits.userInterfaceStyle == .dark ? UIColor(hex: dark) : UIColor(hex: light)
        })
        #elseif canImport(AppKit)
        Color(NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            return NSColor(hex: isDark ? dark : light)
        })
        #else
        Color(hex: light)
        #endif
    }
}

public extension Color {
    init(hex: String) {
        let cleaned = hex.trimmingCharacters(in: CharacterSet.alphanumerics.inverted)
        var int: UInt64 = 0
        Scanner(string: cleaned).scanHexInt64(&int)
        let r = Double((int >> 16) & 0xFF) / 255.0
        let g = Double((int >> 8) & 0xFF) / 255.0
        let b = Double(int & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: 1.0)
    }
}

#if canImport(UIKit)
private extension UIColor {
    convenience init(hex: String) {
        let cleaned = hex.trimmingCharacters(in: CharacterSet.alphanumerics.inverted)
        var int: UInt64 = 0
        Scanner(string: cleaned).scanHexInt64(&int)
        let r = CGFloat((int >> 16) & 0xFF) / 255.0
        let g = CGFloat((int >> 8) & 0xFF) / 255.0
        let b = CGFloat(int & 0xFF) / 255.0
        self.init(red: r, green: g, blue: b, alpha: 1.0)
    }
}
#elseif canImport(AppKit)
private extension NSColor {
    convenience init(hex: String) {
        let cleaned = hex.trimmingCharacters(in: CharacterSet.alphanumerics.inverted)
        var int: UInt64 = 0
        Scanner(string: cleaned).scanHexInt64(&int)
        let r = CGFloat((int >> 16) & 0xFF) / 255.0
        let g = CGFloat((int >> 8) & 0xFF) / 255.0
        let b = CGFloat(int & 0xFF) / 255.0
        self.init(srgbRed: r, green: g, blue: b, alpha: 1.0)
    }
}
#endif

// MARK: - Brand Artwork (`docs/design/ios/assets/fold.svg` & `mark.svg`)

/// Subtle curved fine wave lines echoing the folds in the keyhole mark (`art.js`).
public struct EtchedWavesView: View {
    public let opacity: Double

    public init(opacity: Double = 0.08) {
        self.opacity = opacity
    }

    public var body: some View {
        Canvas { context, size in
            let sx = size.width / 402.0
            let sy = size.height / 238.0
            for i in 0..<28 {
                let f = CGFloat(i)
                var path = Path()
                path.move(to: CGPoint(x: -20 * sx, y: (56 + f * 3.8) * sy))
                path.addCurve(
                    to: CGPoint(x: 424 * sx, y: (12 + f * 4.6) * sy),
                    control1: CGPoint(x: 120 * sx, y: (45 + f * 6.7) * sy),
                    control2: CGPoint(x: 190 * sx, y: (235 - f * 2.6) * sy)
                )
                context.stroke(path, with: .color(Indigo21.wave.opacity(opacity)), lineWidth: 0.75)
            }
        }
        .allowsHitTesting(false)
    }
}

/// 3-layer isometric folded keyhole artwork matching `assets/fold.svg`.
public struct KeyfoldFoldArtwork: View {
    public let width: CGFloat

    public init(width: CGFloat = 148) {
        self.width = width
    }

    public var body: some View {
        Canvas { context, size in
            let sx = size.width / 300.0
            let sy = size.height / 286.0

            func diamondFace(dy: CGFloat) -> Path {
                var p = Path()
                p.move(to: CGPoint(x: 133 * sx, y: (16 + dy) * sy))
                p.addQuadCurve(to: CGPoint(x: 167 * sx, y: (16 + dy) * sy), control: CGPoint(x: 150 * sx, y: (6 + dy) * sy))
                p.addLine(to: CGPoint(x: 257 * sx, y: (68 + dy) * sy))
                p.addQuadCurve(to: CGPoint(x: 257 * sx, y: (93 + dy) * sy), control: CGPoint(x: 278 * sx, y: (80 + dy) * sy))
                p.addLine(to: CGPoint(x: 167 * sx, y: (145 + dy) * sy))
                p.addQuadCurve(to: CGPoint(x: 133 * sx, y: (145 + dy) * sy), control: CGPoint(x: 150 * sx, y: (155 + dy) * sy))
                p.addLine(to: CGPoint(x: 43 * sx, y: (93 + dy) * sy))
                p.addQuadCurve(to: CGPoint(x: 43 * sx, y: (68 + dy) * sy), control: CGPoint(x: 22 * sx, y: (80 + dy) * sy))
                p.closeSubpath()
                return p
            }

            func diamondSide(dy: CGFloat) -> Path {
                var p = Path()
                p.move(to: CGPoint(x: 32.5 * sx, y: (80.5 + dy) * sy))
                p.addQuadCurve(to: CGPoint(x: 43 * sx, y: (93 + dy) * sy), control: CGPoint(x: 32.5 * sx, y: (87 + dy) * sy))
                p.addLine(to: CGPoint(x: 133 * sx, y: (145 + dy) * sy))
                p.addQuadCurve(to: CGPoint(x: 167 * sx, y: (145 + dy) * sy), control: CGPoint(x: 150 * sx, y: (155 + dy) * sy))
                p.addLine(to: CGPoint(x: 257 * sx, y: (93 + dy) * sy))
                p.addQuadCurve(to: CGPoint(x: 267.5 * sx, y: (80.5 + dy) * sy), control: CGPoint(x: 267.5 * sx, y: (86 + dy) * sy))
                p.addLine(to: CGPoint(x: 267.5 * sx, y: (91 + dy) * sy))
                p.addQuadCurve(to: CGPoint(x: 257 * sx, y: (104 + dy) * sy), control: CGPoint(x: 267.5 * sx, y: (98 + dy) * sy))
                p.addLine(to: CGPoint(x: 167 * sx, y: (156 + dy) * sy))
                p.addQuadCurve(to: CGPoint(x: 133 * sx, y: (156 + dy) * sy), control: CGPoint(x: 150 * sx, y: (166 + dy) * sy))
                p.addLine(to: CGPoint(x: 43 * sx, y: (104 + dy) * sy))
                p.addQuadCurve(to: CGPoint(x: 32.5 * sx, y: (91 + dy) * sy), control: CGPoint(x: 32.5 * sx, y: (98 + dy) * sy))
                p.closeSubpath()
                return p
            }

            // Ground shadow
            let shadowOval = Path(ellipseIn: CGRect(x: 69 * sx, y: 230 * sy, width: 162 * sx, height: 26 * sy))
            context.fill(shadowOval, with: .color(Color(hex: "#2F425F").opacity(0.18)))

            // Bottom layer (porcelain)
            context.fill(diamondSide(dy: 107), with: .color(Color(hex: "#9EAFCD")))
            context.fill(
                diamondFace(dy: 107),
                with: .linearGradient(
                    Gradient(colors: [Color(hex: "#FFFDF8"), Color(hex: "#DCE2ED")]),
                    startPoint: CGPoint(x: 40 * sx, y: 120 * sy),
                    endPoint: CGPoint(x: 220 * sx, y: 260 * sy)
                )
            )
            context.stroke(diamondFace(dy: 107), with: .color(.white.opacity(0.85)), lineWidth: 1.5)

            // Middle layer (ice indigo)
            context.fill(diamondSide(dy: 60), with: .color(Color(hex: "#798BAC")))
            context.fill(
                diamondFace(dy: 60),
                with: .linearGradient(
                    Gradient(colors: [Color(hex: "#B2C2DF"), Color(hex: "#899ABA")]),
                    startPoint: CGPoint(x: 40 * sx, y: 70 * sy),
                    endPoint: CGPoint(x: 220 * sx, y: 210 * sy)
                )
            )
            context.stroke(diamondFace(dy: 60), with: .color(.white.opacity(0.45)), lineWidth: 1.4)

            // Top layer (Indigo 21)
            context.fill(
                diamondSide(dy: 13),
                with: .linearGradient(
                    Gradient(colors: [Color(hex: "#3E5176"), Color(hex: "#2F425F"), Color(hex: "#384B6D")]),
                    startPoint: CGPoint(x: 32 * sx, y: 100 * sy),
                    endPoint: CGPoint(x: 268 * sx, y: 100 * sy)
                )
            )
            context.fill(
                diamondFace(dy: 13),
                with: .linearGradient(
                    Gradient(colors: [Color(hex: "#637598"), Color(hex: "#3E5176"), Color(hex: "#394C6F")]),
                    startPoint: CGPoint(x: 80 * sx, y: 20 * sy),
                    endPoint: CGPoint(x: 220 * sx, y: 165 * sy)
                )
            )
            context.stroke(diamondFace(dy: 13), with: .color(.white.opacity(0.42)), lineWidth: 1.4)

            // White keyhole on top face
            var key = Path()
            let dy: CGFloat = 13
            key.move(to: CGPoint(x: 134 * sx, y: (83 + dy) * sy))
            key.addCurve(
                to: CGPoint(x: 131 * sx, y: (52 + dy) * sy),
                control1: CGPoint(x: 112 * sx, y: (75 + dy) * sy),
                control2: CGPoint(x: 114 * sx, y: (59 + dy) * sy)
            )
            key.addCurve(
                to: CGPoint(x: 178 * sx, y: (58 + dy) * sy),
                control1: CGPoint(x: 146 * sx, y: (45 + dy) * sy),
                control2: CGPoint(x: 168 * sx, y: (48 + dy) * sy)
            )
            key.addCurve(
                to: CGPoint(x: 166 * sx, y: (83 + dy) * sy),
                control1: CGPoint(x: 186 * sx, y: (66 + dy) * sy),
                control2: CGPoint(x: 182 * sx, y: (77 + dy) * sy)
            )
            key.addLine(to: CGPoint(x: 178 * sx, y: (104 + dy) * sy))
            key.addQuadCurve(to: CGPoint(x: 173 * sx, y: (109 + dy) * sy), control: CGPoint(x: 180 * sx, y: (109 + dy) * sy))
            key.addLine(to: CGPoint(x: 127 * sx, y: (109 + dy) * sy))
            key.addQuadCurve(to: CGPoint(x: 122 * sx, y: (104 + dy) * sy), control: CGPoint(x: 120 * sx, y: (109 + dy) * sy))
            key.closeSubpath()

            var keyShadow = key
            keyShadow = keyShadow.applying(CGAffineTransform(translationX: 0, y: 2.5 * sy))
            context.fill(keyShadow, with: .color(Color(hex: "#55688B")))
            context.fill(key, with: .color(Color(hex: "#FFFDF8")))
        }
        .frame(width: width, height: width * (286.0 / 300.0))
        .shadow(color: Indigo21.brandBase.opacity(0.16), radius: 14, y: 10)
    }
}

/// Compact 3-layer brand mark (`assets/mark.svg`) for sheets, emergency card, and sync art.
public struct KeyfoldCompactMark: View {
    public let size: CGFloat
    public let monochromeWhite: Bool

    public init(size: CGFloat = 26, monochromeWhite: Bool = false) {
        self.size = size
        self.monochromeWhite = monochromeWhite
    }

    public var body: some View {
        Canvas { context, sz in
            let s = sz.width / 40.0
            func chevronBand(y: CGFloat) -> Path {
                var p = Path()
                p.move(to: CGPoint(x: 3 * s, y: y * s))
                p.addLine(to: CGPoint(x: 20 * s, y: (y + 9.5) * s))
                p.addLine(to: CGPoint(x: 37 * s, y: y * s))
                p.addLine(to: CGPoint(x: 37 * s, y: (y + 3.2) * s))
                p.addLine(to: CGPoint(x: 20 * s, y: (y + 12.7) * s))
                p.addLine(to: CGPoint(x: 3 * s, y: (y + 3.2) * s))
                p.closeSubpath()
                return p
            }

            context.fill(chevronBand(y: 24), with: .color(monochromeWhite ? .white.opacity(0.65) : Color(hex: "#A3ABBD")))
            context.fill(chevronBand(y: 17), with: .color(monochromeWhite ? .white.opacity(0.82) : Color(hex: "#6C7A97")))

            var top = Path()
            top.move(to: CGPoint(x: 20 * s, y: 2 * s))
            top.addLine(to: CGPoint(x: 37 * s, y: 12 * s))
            top.addLine(to: CGPoint(x: 20 * s, y: 22 * s))
            top.addLine(to: CGPoint(x: 3 * s, y: 12 * s))
            top.closeSubpath()
            if monochromeWhite {
                context.fill(top, with: .color(.white))
            } else {
                context.fill(
                    top,
                    with: .linearGradient(
                        Gradient(colors: [Color(hex: "#808DA5"), Color(hex: "#3C4F72")]),
                        startPoint: .zero,
                        endPoint: CGPoint(x: 20 * s, y: 24 * s)
                    )
                )
            }

            // Keyhole dot
            let head = Path(ellipseIn: CGRect(x: 16.5 * s, y: 8.5 * s, width: 7 * s, height: 4.5 * s))
            var stem = Path()
            stem.move(to: CGPoint(x: 18 * s, y: 12 * s))
            stem.addLine(to: CGPoint(x: 22 * s, y: 12 * s))
            stem.addLine(to: CGPoint(x: 23.5 * s, y: 15.8 * s))
            stem.addLine(to: CGPoint(x: 16.5 * s, y: 15.8 * s))
            stem.closeSubpath()
            let keyColor: Color = monochromeWhite ? Indigo21.brandBase : .white
            context.fill(head, with: .color(keyColor))
            context.fill(stem, with: .color(keyColor))
        }
        .frame(width: size, height: size)
    }
}

// MARK: - Ambient Screen Backgrounds

public struct AmbientLockBackground: View {
    public init() {}

    public var body: some View {
        ZStack {
            LinearGradient(
                colors: [Indigo21.wash, Indigo21.bg, Indigo21.card],
                startPoint: .top,
                endPoint: .bottom
            )
            RadialGradient(
                colors: [Indigo21.bloom.opacity(0.85), .clear],
                center: UnitPoint(x: 0.84, y: 0.11),
                startRadius: 10,
                endRadius: 320
            )
            RadialGradient(
                colors: [Indigo21.wash.opacity(0.9), .clear],
                center: UnitPoint(x: 0.05, y: 0.2),
                startRadius: 10,
                endRadius: 280
            )
        }
        .ignoresSafeArea()
    }
}

// MARK: - Core Indigo 21 Components (`screens.css`)

public struct IdentityAvatarView: View {
    public let glyph: IdentityGlyph
    public let size: CGFloat

    public init(glyph: IdentityGlyph, size: CGFloat = 32) {
        self.glyph = glyph
        self.size = size
    }

    public var body: some View {
        ZStack {
            Circle()
                .fill(
                    LinearGradient(
                        colors: [Indigo21.brandRim, Indigo21.action],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
            Image(systemName: glyph.sfSymbol)
                .font(.system(size: size * 0.48, weight: .semibold))
                .foregroundStyle(.white)
        }
        .frame(width: size, height: size)
    }
}

public struct IdentityCapsuleButton: View {
    public let profile: IdentityProfile
    public let action: () -> Void

    public init(profile: IdentityProfile, action: @escaping () -> Void) {
        self.profile = profile
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                IdentityAvatarView(glyph: profile.glyph, size: 32)
                Text(profile.displayName)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(Indigo21.ink)
                    .lineLimit(1)
                Image(systemName: "chevron.down")
                    .font(.system(size: 11, weight: .bold))
                    .foregroundStyle(Indigo21.sub)
            }
            .padding(.leading, 6)
            .padding(.trailing, 14)
            .frame(height: 44)
            .background(Indigo21.card.opacity(0.92), in: Capsule())
            .overlay(Capsule().stroke(Indigo21.line.opacity(0.65), lineWidth: 0.75))
            .shadow(color: Color.black.opacity(0.05), radius: 8, y: 3)
        }
        .buttonStyle(.plain)
    }
}

public struct IndigoRoundButton: View {
    public let systemImage: String
    public let filledBrand: Bool
    public let tint: Color?
    public let action: () -> Void

    public init(
        systemImage: String,
        filledBrand: Bool = false,
        tint: Color? = nil,
        action: @escaping () -> Void
    ) {
        self.systemImage = systemImage
        self.filledBrand = filledBrand
        self.tint = tint
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            Image(systemName: systemImage)
                .font(.system(size: 18, weight: .semibold))
                .foregroundStyle(filledBrand ? .white : (tint ?? Indigo21.ink))
                .frame(width: 44, height: 44)
                .background(
                    filledBrand ? Indigo21.action : Indigo21.card.opacity(0.92),
                    in: Circle()
                )
                .overlay(
                    Circle().stroke(filledBrand ? Color.white.opacity(0.22) : Indigo21.line.opacity(0.65), lineWidth: 0.75)
                )
                .shadow(color: (filledBrand ? Indigo21.brandBase : Color.black).opacity(0.08), radius: 8, y: 3)
        }
        .buttonStyle(.plain)
    }
}

public struct IndigoPrimaryButton: View {
    public let title: String
    public let systemImage: String?
    public let isLoading: Bool
    public let disabled: Bool
    public let action: () -> Void

    public init(
        _ title: String,
        systemImage: String? = nil,
        isLoading: Bool = false,
        disabled: Bool = false,
        action: @escaping () -> Void
    ) {
        self.title = title
        self.systemImage = systemImage
        self.isLoading = isLoading
        self.disabled = disabled
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            HStack(spacing: 9) {
                if isLoading {
                    ProgressView().tint(.white)
                } else if let systemImage {
                    Image(systemName: systemImage)
                        .font(.system(size: 19, weight: .medium))
                }
                Text(title)
                    .font(.system(size: 17, weight: .semibold))
            }
            .foregroundStyle(.white)
            .frame(maxWidth: .infinity)
            .frame(minHeight: 54)
            .background(Indigo21.action, in: Capsule())
            .overlay(Capsule().stroke(Color.white.opacity(0.2), lineWidth: 0.8))
            .shadow(color: Indigo21.brandBase.opacity(0.18), radius: 10, y: 5)
        }
        .buttonStyle(.plain)
        .disabled(disabled || isLoading)
        .opacity((disabled || isLoading) ? 0.45 : 1.0)
    }
}

public struct IndigoSecondaryButton: View {
    public let title: String
    public let systemImage: String?
    public let isDestructive: Bool
    public let isCardStyle: Bool
    public let action: () -> Void

    public init(
        _ title: String,
        systemImage: String? = nil,
        isDestructive: Bool = false,
        isCardStyle: Bool = false,
        action: @escaping () -> Void
    ) {
        self.title = title
        self.systemImage = systemImage
        self.isDestructive = isDestructive
        self.isCardStyle = isCardStyle
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                if let systemImage {
                    Image(systemName: systemImage)
                        .font(.system(size: 17, weight: .semibold))
                }
                Text(title)
                    .font(.system(size: 17, weight: .semibold))
            }
            .foregroundStyle(isDestructive ? Indigo21.danger : Indigo21.brand)
            .frame(maxWidth: .infinity)
            .frame(minHeight: 54)
            .background(
                isDestructive ? Indigo21.dangerBg : (isCardStyle ? Indigo21.card : Indigo21.tint),
                in: RoundedRectangle(cornerRadius: isCardStyle ? 20 : 28, style: .continuous)
            )
            .shadow(color: isCardStyle ? Color.black.opacity(0.04) : .clear, radius: 8, y: 2)
        }
        .buttonStyle(.plain)
    }
}

public struct GroupedCard<Content: View>: View {
    private let content: Content

    public init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    public var body: some View {
        VStack(spacing: 0) {
            content
        }
        .background(Indigo21.card, in: RoundedRectangle(cornerRadius: Indigo21.cardRadius, style: .continuous))
        .shadow(color: Color.black.opacity(0.04), radius: 10, y: 2)
    }
}

public struct InsetDivider: View {
    public let leading: CGFloat

    public init(leading: CGFloat = 18) {
        self.leading = leading
    }

    public var body: some View {
        Rectangle()
            .fill(Indigo21.line.opacity(0.85))
            .frame(height: 0.65)
            .padding(.leading, leading)
    }
}

public enum CalloutTone {
    case brand, ok, pending, danger, neutral

    var foreground: Color {
        switch self {
        case .brand: return Indigo21.brand
        case .ok: return Indigo21.ok
        case .pending: return Indigo21.pending
        case .danger: return Indigo21.danger
        case .neutral: return Indigo21.sub
        }
    }

    var background: Color {
        switch self {
        case .brand: return Indigo21.tint
        case .ok: return Indigo21.okBg
        case .pending: return Indigo21.pendingBg
        case .danger: return Indigo21.dangerBg
        case .neutral: return Indigo21.tray
        }
    }
}

public struct DesignCallout: View {
    public let icon: String
    public let title: String
    public let message: String?
    public let tone: CalloutTone

    public init(icon: String, title: String, message: String? = nil, tone: CalloutTone = .brand) {
        self.icon = icon
        self.title = title
        self.message = message
        self.tone = tone
    }

    public var body: some View {
        HStack(alignment: .top, spacing: 11) {
            Image(systemName: icon)
                .font(.system(size: 19, weight: .semibold))
                .foregroundStyle(tone.foreground)
                .padding(.top, 1)
            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(tone.foreground)
                if let message, !message.isEmpty {
                    Text(message)
                        .font(.system(size: 14))
                        .foregroundStyle(Indigo21.sub)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(16)
        .background(tone.background, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
    }
}

/// Dynamic OTP card matching `vault-light.png` / `edit-account-light.png` / `fields-light.png`.
public struct OTPHeroCard: View {
    public let caption: String
    public let codeFormatted: String
    public let remainingSeconds: UInt32
    public let embedded: Bool
    public let onCopy: () -> Void

    public init(
        caption: String = "动态验证码",
        codeFormatted: String,
        remainingSeconds: UInt32,
        embedded: Bool = false,
        onCopy: @escaping () -> Void
    ) {
        let trimmed = caption.trimmingCharacters(in: .whitespacesAndNewlines)
        self.caption = (trimmed.isEmpty || trimmed == "一次性密码") ? "动态验证码" : trimmed
        self.codeFormatted = codeFormatted
        self.remainingSeconds = remainingSeconds
        self.embedded = embedded
        self.onCopy = onCopy
    }

    public var body: some View {
        Button(action: onCopy) {
            ZStack {
                LinearGradient(
                    colors: [Indigo21.tint.opacity(0.9), Indigo21.wash],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                )
                EtchedWavesView(opacity: 0.065)

                HStack(spacing: 16) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(caption)
                            .font(.system(size: 14))
                            .foregroundStyle(Indigo21.sub)
                        Text(codeFormatted)
                            .font(.system(size: embedded ? 28 : 31, weight: .bold, design: .rounded))
                            .monospacedDigit()
                            .tracking(1.2)
                            .foregroundStyle(Indigo21.brand)
                    }
                    Spacer()

                    ZStack {
                        Circle()
                            .stroke(Indigo21.brand.opacity(0.18), lineWidth: 3.2)
                        Circle()
                            .trim(from: 0, to: CGFloat(remainingSeconds) / 30.0)
                            .stroke(Indigo21.brand, style: StrokeStyle(lineWidth: 3.2, lineCap: .round))
                            .rotationEffect(.degrees(-90))
                        Text("\(remainingSeconds)")
                            .font(.system(size: 13, weight: .bold))
                            .monospacedDigit()
                            .foregroundStyle(Indigo21.brand)
                    }
                    .frame(width: 39, height: 39)

                    Image(systemName: "doc.on.doc")
                        .font(.system(size: 18, weight: .medium))
                        .foregroundStyle(Indigo21.brand)
                }
                .padding(.horizontal, 19)
                .padding(.vertical, embedded ? 13 : 16)
            }
            .frame(minHeight: embedded ? 88 : 96)
            .clipShape(RoundedRectangle(cornerRadius: embedded ? 0 : Indigo21.cardRadius, style: .continuous))
        }
        .buttonStyle(.plain)
    }
}

/// Crisp rounded-square badge for all 8 custom `ExtraFieldType`s, using a shield-with-`?`
/// composite for `.question` matching `docs/design/ios/fields.js`.
public struct ExtraFieldIconBadge: View {
    public let type: ExtraFieldType
    public let size: CGFloat
    public let cornerRadius: CGFloat

    public init(type: ExtraFieldType, size: CGFloat = 35, cornerRadius: CGFloat = 11) {
        self.type = type
        self.size = size
        self.cornerRadius = cornerRadius
    }

    public var body: some View {
        Group {
            if type == .question {
                ZStack {
                    Image(systemName: "shield")
                        .font(.system(size: size * 0.50, weight: .medium))
                    Text("?")
                        .font(.system(size: size * 0.28, weight: .bold, design: .rounded))
                        .offset(y: -0.5)
                }
            } else {
                Image(systemName: type.sfSymbol)
                    .font(.system(size: size * 0.45, weight: .medium))
            }
        }
        .foregroundStyle(Indigo21.brand)
        .frame(width: size, height: size)
        .background(Indigo21.tint.opacity(0.78), in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
    }
}

/// Indigo 21 dark-gradient Emergency Kit card matching `flows.js` (`key-card`).
public struct EmergencyKeyCardView: View {
    public let profileName: String
    public let groups: [String]
    public let highlightThirdGroup: Bool

    public init(profileName: String, groups: [String], highlightThirdGroup: Bool = true) {
        self.profileName = profileName
        self.groups = groups
        self.highlightThirdGroup = highlightThirdGroup
    }

    public var body: some View {
        ZStack {
            LinearGradient(
                colors: [Indigo21.brandBase, Indigo21.brandShadow, Color(hex: "#26334C")],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
            EtchedWavesView(opacity: 0.14)

            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 7) {
                    KeyfoldCompactMark(size: 26, monochromeWhite: true)
                    Text("Keyfold")
                        .font(.system(size: 20, weight: .semibold))
                        .foregroundStyle(.white)
                    Spacer()
                    Text("离线应急卡")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(.white.opacity(0.92))
                }

                HStack {
                    Text(profileName)
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(.white)
                    Spacer()
                    Text("256-bit Secret Key")
                        .font(.system(size: 12))
                        .foregroundStyle(.white.opacity(0.78))
                }

                LazyVGrid(
                    columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 4),
                    spacing: 9
                ) {
                    ForEach(Array(groups.enumerated()), id: \.offset) { idx, grp in
                        let isSample = highlightThirdGroup && idx == 2
                        Text(grp)
                            .font(.system(size: 15, weight: .semibold, design: .monospaced))
                            .tracking(0.8)
                            .foregroundStyle(isSample ? Indigo21.brandShadow : .white)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 3)
                            .background(isSample ? Color.white : Color.clear, in: RoundedRectangle(cornerRadius: 6))
                    }
                }

                Text("共 \(groups.count) 组 · 含 24 位 SHA-256 校验码")
                    .font(.system(size: 12))
                    .foregroundStyle(.white.opacity(0.82))
            }
            .padding(20)
        }
        .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
        .shadow(color: Indigo21.brandBase.opacity(0.2), radius: 14, y: 8)
    }
}

/// Tilted mini-device sync artwork (`flows.js` `syncArt`).
public struct SyncDeviceArtView: View {
    public let isServerTarget: Bool

    public init(isServerTarget: Bool = false) {
        self.isServerTarget = isServerTarget
    }

    public var body: some View {
        ZStack {
            EtchedWavesView(opacity: 0.16)
                .frame(height: 150)

            HStack(spacing: 12) {
                // Tilted mini iPhone
                ZStack {
                    RoundedRectangle(cornerRadius: 13, style: .continuous)
                        .fill(LinearGradient(colors: [Indigo21.brandPale, Indigo21.brandMid, Indigo21.brandRim, Indigo21.action], startPoint: .topLeading, endPoint: .bottomTrailing))
                        .overlay(RoundedRectangle(cornerRadius: 13, style: .continuous).stroke(Color.white.opacity(0.7), lineWidth: 1.5))
                    VStack {
                        Capsule()
                            .fill(Indigo21.brandShadow)
                            .frame(width: 16, height: 4)
                            .padding(.top, 6)
                        Spacer()
                    }
                    KeyfoldCompactMark(size: 26, monochromeWhite: true)
                }
                .frame(width: 52, height: 100)
                .rotationEffect(.degrees(-8))
                .shadow(color: Indigo21.brandBase.opacity(0.18), radius: 12, y: 8)

                // Dotted joiner with Indigo sync orb
                HStack(spacing: 6) {
                    dottedLine
                    ZStack {
                        Circle()
                            .fill(Indigo21.action)
                            .overlay(Circle().stroke(Color.white.opacity(0.45), lineWidth: 1))
                        Image(systemName: "arrow.triangle.2.circlepath")
                            .font(.system(size: 17, weight: .semibold))
                            .foregroundStyle(.white)
                    }
                    .frame(width: 42, height: 42)
                    .shadow(color: Indigo21.brandBase.opacity(0.22), radius: 10, y: 4)
                    dottedLine
                }

                // Tilted mini Mac or 4-bay Synology NAS
                if isServerTarget {
                    ZStack {
                        RoundedRectangle(cornerRadius: 17, style: .continuous)
                            .fill(LinearGradient(colors: [Indigo21.brandPale, Indigo21.brandMid, Indigo21.action], startPoint: .topLeading, endPoint: .bottomTrailing))
                            .overlay(RoundedRectangle(cornerRadius: 17, style: .continuous).stroke(Color.white.opacity(0.7), lineWidth: 1.5))
                        HStack(spacing: 6) {
                            ForEach(0..<4, id: \.self) { _ in
                                RoundedRectangle(cornerRadius: 5, style: .continuous)
                                    .fill(LinearGradient(colors: [Indigo21.action, Indigo21.brandMid], startPoint: .bottom, endPoint: .top))
                                    .overlay(
                                        Circle().fill(.white).frame(width: 4, height: 4).padding(.top, 8),
                                        alignment: .top
                                    )
                                    .overlay(RoundedRectangle(cornerRadius: 5).stroke(Color.white.opacity(0.65), lineWidth: 0.8))
                            }
                        }
                        .padding(11)
                    }
                    .frame(width: 100, height: 87)
                    .rotationEffect(.degrees(5))
                    .shadow(color: Indigo21.brandBase.opacity(0.18), radius: 12, y: 8)
                } else {
                    VStack(spacing: 0) {
                        ZStack {
                            RoundedRectangle(cornerRadius: 9, style: .continuous)
                                .fill(LinearGradient(colors: [Indigo21.brandPale, Indigo21.brandMid, Indigo21.brandRim, Indigo21.action], startPoint: .topLeading, endPoint: .bottomTrailing))
                                .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).stroke(Color.white.opacity(0.7), lineWidth: 1.5))
                            KeyfoldCompactMark(size: 36, monochromeWhite: true)
                        }
                        .frame(width: 112, height: 74)
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .fill(LinearGradient(colors: [.white, Indigo21.brandMid], startPoint: .top, endPoint: .bottom))
                            .frame(width: 132, height: 7)
                    }
                    .rotationEffect(.degrees(5))
                    .shadow(color: Indigo21.brandBase.opacity(0.18), radius: 12, y: 8)
                }
            }
        }
        .frame(height: 136)
    }

    private var dottedLine: some View {
        HStack(spacing: 4) {
            ForEach(0..<3, id: \.self) { _ in
                Circle()
                    .fill(Indigo21.wave.opacity(0.7))
                    .frame(width: 3.5, height: 3.5)
            }
        }
    }
}

/// Compact inline sync status button placed on the right of the `保险库` large title (`vault-light.png`).
public struct InlineSyncStatusLink: View {
    public let state: HonestSyncState
    public let action: () -> Void

    public init(state: HonestSyncState, action: @escaping () -> Void) {
        self.state = state
        self.action = action
    }

    private var info: (icon: String, text: String, color: Color) {
        switch state {
        case .hubUnverified:
            return ("cloud", "群晖已同步 · 未独立核验", Indigo21.pending)
        case .p2pVerified:
            return ("checkmark.shield", "已与 Mac 直连核验", Indigo21.ok)
        case .localOnly:
            return ("iphone", "仅保存在本机", Indigo21.sub)
        case .queued:
            return ("arrow.triangle.2.circlepath", "本机有更改待同步", Indigo21.pending)
        case .hubOffline:
            return ("cloud", "群晖离线 · 已保存到本机", Indigo21.pending)
        case .historyGapPaused:
            return ("exclamationmark.triangle", "历史记录不完整 · 同步已暂停", Indigo21.danger)
        case .concurrentConflict:
            return ("exclamationmark.triangle", "存在冲突 · 两个版本均已保留", Indigo21.danger)
        }
    }

    public var body: some View {
        let meta = info
        Button(action: action) {
            HStack(spacing: 4) {
                Image(systemName: meta.icon)
                    .font(.system(size: 13, weight: .medium))
                Text(meta.text)
                    .font(.system(size: 13, weight: .medium))
                    .lineLimit(1)
                Image(systemName: "chevron.right")
                    .font(.system(size: 10, weight: .bold))
            }
            .foregroundStyle(meta.color)
        }
        .buttonStyle(.plain)
    }
}

/// Floating pill toast matching `.toast` in `screens.css`.
public struct DesignToastBanner: View {
    public let text: String

    public init(_ text: String) {
        self.text = text
    }

    public var body: some View {
        Text(text)
            .font(.system(size: 14, weight: .medium))
            .foregroundStyle(.white)
            .padding(.horizontal, 18)
            .padding(.vertical, 12)
            .background(Color(hex: "#141D33").opacity(0.94), in: Capsule())
            .shadow(color: Color.black.opacity(0.18), radius: 14, y: 6)
            .transition(.move(edge: .bottom).combined(with: .opacity))
    }
}
