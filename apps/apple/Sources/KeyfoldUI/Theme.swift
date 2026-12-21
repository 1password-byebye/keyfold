import ImageIO
import KeyfoldCore
import SwiftUI
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

enum KeyfoldAppearance: String {
    case system, light, dark
    static let preference = "app.keyfold.appearance"

    var colorScheme: ColorScheme? {
        switch self {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }
}

/// Keyfold design tokens · 钥孔蓝 (Keyhole Cobalt).
///
/// Every color comes from the app icon: ice-porcelain ground, fingerprint navy ink and the
/// cobalt keyhole. Cobalt marks what can be tapped; the navy hero gradient is reserved for the
/// one-time-code and emergency-kit cards.
///
/// The type keeps its historical `Indigo21` name so existing call sites pick up the new palette.
public enum Indigo21 {
    // Fixed brand colors (identical in light and dark).
    public static let brandBase = Color(hex: "#1B3459")   // fingerprint navy (mid)
    public static let brandRim = Color(hex: "#53678D")    // fingerprint navy (light end)
    public static let brandShadow = Color(hex: "#0D1B38") // fingerprint navy (deep end)
    public static let brandMid = Color(hex: "#B6CCEF")    // porcelain (deep end)
    public static let brandPale = Color(hex: "#DCE8FC")   // porcelain (mid)
    public static let keyhole = Color(hex: "#1865FA")     // keyhole cobalt

    /// Accent used for tinted text, icons and links.
    public static let brand = adaptive(light: "#1556E0", dark: "#7AA9FF")
    /// Accent fill for primary buttons and selected controls (white text ≥ 4.5:1).
    public static let action = adaptive(light: "#1865FA", dark: "#2A68FA")
    public static let press = adaptive(light: "#1250D6", dark: "#2158E0")
    public static let card = adaptive(light: "#FFFFFF", dark: "#10151F")
    /// Soft accent background for chips, icon tiles and secondary buttons.
    public static let tint = adaptive(light: "#E6EDFF", dark: "#132449")
    public static let wash = adaptive(light: "#EDF1F8", dark: "#0B111C")
    public static let bloom = adaptive(light: "#D9E5FD", dark: "#0F1C3A")
    /// Fingerprint-ridge line color for decorative artwork.
    public static let wave = adaptive(light: "#1B3459", dark: "#7AA9FF")
    public static let bg = adaptive(light: "#F2F4F8", dark: "#05080F")
    /// Neutral fill for text fields and inactive tracks.
    public static let tray = adaptive(light: "#E8ECF3", dark: "#1A2130")
    /// Neutral tile behind single-color platform marks; one step above `card` in dark mode.
    public static let logoTile = adaptive(light: "#FFFFFF", dark: "#1A2130")
    public static let line = adaptive(light: "#E1E5ED", dark: "#232B3B", highContrastLight: "#B9C1D0", highContrastDark: "#46516A")
    public static let ink = adaptive(light: "#0B1733", dark: "#EEF2FA")
    public static let sub = adaptive(light: "#586480", dark: "#98A3BB", highContrastLight: "#3E4964", highContrastDark: "#C3CBDC")
    public static let muted = adaptive(light: "#5F6B86", dark: "#8E99B2", highContrastLight: "#3E4964", highContrastDark: "#C3CBDC")
    public static let hint = adaptive(light: "#848EA3", dark: "#646F87", highContrastLight: "#5F6B86", highContrastDark: "#98A3BB")

    public static let ok = adaptive(light: "#0B7A4F", dark: "#3DD68C")
    public static let okBg = adaptive(light: "#DFF5EA", dark: "#0E2E21")
    public static let pending = adaptive(light: "#975800", dark: "#FFB547")
    public static let pendingBg = adaptive(light: "#FFF1D9", dark: "#33240C")
    public static let danger = adaptive(light: "#C41E3A", dark: "#FF6B7E")
    public static let dangerBg = adaptive(light: "#FFE7EA", dark: "#3A1620")
    public static let gold = adaptive(light: "#F2A20C", dark: "#FFC24A")

    // Hero surfaces (one-time code, emergency kit): fingerprint navy → cobalt.
    public static let heroStart = adaptive(light: "#0D1B38", dark: "#0F1E42")
    public static let heroMid = adaptive(light: "#1B3459", dark: "#173470")
    public static let heroEnd = adaptive(light: "#2D4A7C", dark: "#2556CC")
    /// Countdown ring on hero surfaces.
    public static let ring = adaptive(light: "#6FA6FF", dark: "#A9C8FF")
    /// Soft cobalt halo behind the brand icon.
    public static let glow = adaptive(light: "#1865FA", dark: "#2A68FA")

    public static var heroGradient: LinearGradient {
        LinearGradient(colors: [heroStart, heroMid, heroEnd], startPoint: .topLeading, endPoint: .bottomTrailing)
    }

    public static let gutter: CGFloat = 20
    public static let cardRadius: CGFloat = 22

    static func adaptive(
        light: String,
        dark: String,
        highContrastLight: String? = nil,
        highContrastDark: String? = nil
    ) -> Color {
        #if canImport(UIKit)
        Color(UIColor { traits in
            let isDark = traits.userInterfaceStyle == .dark
            let isHighContrast = traits.accessibilityContrast == .high
            let hex = isDark
                ? (isHighContrast ? (highContrastDark ?? dark) : dark)
                : (isHighContrast ? (highContrastLight ?? light) : light)
            return UIColor(hex: hex)
        })
        #elseif canImport(AppKit)
        Color(NSColor(name: nil) { appearance in
            let match = appearance.bestMatch(from: [
                .aqua, .darkAqua, .accessibilityHighContrastAqua, .accessibilityHighContrastDarkAqua,
            ])
            let hex: String
            switch match {
            case .darkAqua: hex = dark
            case .accessibilityHighContrastDarkAqua: hex = highContrastDark ?? dark
            case .accessibilityHighContrastAqua: hex = highContrastLight ?? light
            default: hex = light
            }
            return NSColor(hex: hex)
        })
        #else
        Color(hex: light)
        #endif
    }
}

// MARK: - Icons
//
// Keyfold icon rules:
// - SF Symbols only, one color per icon, outline by default. Filled variants mark state
//   (favorite, selected, verified) or sit on solid color (avatars, primary buttons).
// - Icons that head a row live in a `KeyfoldIconTile`: tinted squircle, radius = 0.295 × size,
//   the same ratio as `PlatformLogoView`, so every row in a list lines up.

/// Rounded-square icon tile used at the start of settings, sync and info rows.
public struct KeyfoldIconTile: View {
    public let systemName: String
    public let size: CGFloat
    public let tone: CalloutTone

    public init(_ systemName: String, size: CGFloat = 34, tone: CalloutTone = .brand) {
        self.systemName = systemName
        self.size = size
        self.tone = tone
    }

    public var body: some View {
        Image(systemName: systemName)
            .font(.system(size: size * 0.45, weight: .medium))
            .symbolRenderingMode(.monochrome)
            .foregroundStyle(tone.foreground)
            .frame(width: size, height: size)
            .background(tone.background, in: RoundedRectangle(cornerRadius: size * 0.295, style: .continuous))
            .accessibilityHidden(true)
    }
}

// MARK: - Glass

public extension View {
    /// Liquid Glass on iOS 26 / macOS 26 and later; a translucent material with a hairline
    /// edge on earlier systems.
    @ViewBuilder
    func keyfoldGlass<S: Shape>(in shape: S, interactive: Bool = false) -> some View {
        if #available(iOS 26.0, macOS 26.0, *) {
            self.glassEffect(interactive ? .regular.interactive() : .regular, in: shape)
        } else {
            self
                .background(.ultraThinMaterial, in: shape)
                .background(Indigo21.card.opacity(0.55), in: shape)
                .overlay(shape.stroke(Indigo21.line.opacity(0.7), lineWidth: 0.75))
                .shadow(color: Indigo21.brandShadow.opacity(0.08), radius: 14, y: 5)
        }
    }
}

// MARK: - Fingerprint ridges

/// Broken concentric arcs echoing the fingerprint in the app icon. Used behind the brand icon
/// and inside the navy hero cards.
public struct FingerprintRidgesView: View {
    public let color: Color
    public let rings: Int
    public let lineWidth: CGFloat
    /// Ring radius as a fraction of the shorter side.
    public let innerRadius: CGFloat
    public let spacing: CGFloat

    public init(
        color: Color = Indigo21.wave.opacity(0.17),
        rings: Int = 10,
        lineWidth: CGFloat = 1.4,
        innerRadius: CGFloat = 0.17,
        spacing: CGFloat = 0.04
    ) {
        self.color = color
        self.rings = rings
        self.lineWidth = lineWidth
        self.innerRadius = innerRadius
        self.spacing = spacing
    }

    public var body: some View {
        Canvas { context, size in
            let side = min(size.width, size.height)
            let half = side / 2
            let center = CGPoint(x: size.width / 2, y: size.height / 2)
            for i in 0..<rings {
                let radius = side * (innerRadius + CGFloat(i) * spacing)
                // Stop before the frame edge so rings never get clipped into straight lines.
                guard radius < half - lineWidth else { break }
                let start = Double((i * 41) % 360)
                let fade = 1.0 - Double(radius / half) * 0.85
                // Two long ridges per ring with gaps, like a fingerprint line breaking.
                for (from, sweep) in [(0.0, 201.0), (226.0, 97.0)] {
                    var path = Path()
                    path.addArc(
                        center: center,
                        radius: radius,
                        startAngle: .degrees(start + from),
                        endAngle: .degrees(start + from + sweep),
                        clockwise: false
                    )
                    context.stroke(
                        path,
                        with: .color(color.opacity(fade)),
                        style: StrokeStyle(lineWidth: lineWidth, lineCap: .round)
                    )
                }
            }
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

/// The app icon floating over fingerprint ridges and a soft cobalt halo.
public struct KeyfoldHeroArt: View {
    public let iconSize: CGFloat
    public let height: CGFloat

    public init(iconSize: CGFloat = 112, height: CGFloat = 300) {
        self.iconSize = iconSize
        self.height = height
    }

    public var body: some View {
        ZStack {
            FingerprintRidgesView(rings: 12, innerRadius: iconSize * 0.62 / height, spacing: 13.5 / height)
            Circle()
                .fill(RadialGradient(
                    colors: [Indigo21.glow.opacity(0.22), Indigo21.glow.opacity(0)],
                    center: .center,
                    startRadius: 4,
                    endRadius: iconSize * 0.95
                ))
                .frame(width: iconSize * 2, height: iconSize * 2)
            KeyfoldBrandIcon(width: iconSize)
        }
        .frame(height: height)
        .frame(maxWidth: .infinity)
        .accessibilityHidden(true)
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

// MARK: - Keyfold brand

/// Subtle etched lines behind the brand artwork.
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

/// The full-color tile and the white knockout share the same two optical sizes.
public struct KeyfoldCompactMark: View {
    public let size: CGFloat
    public let monochromeWhite: Bool

    // SwiftPM bundles these PNGs as files. SwiftUI's named image lookup can
    // return an empty image for package resources outside an asset catalog.
    private static func load(_ name: String) -> Image {
        guard let url = Bundle.module.url(forResource: name, withExtension: "png"),
              let source = CGImageSourceCreateWithURL(url as CFURL, nil),
              let image = CGImageSourceCreateImageAtIndex(source, 0, nil) else {
            assertionFailure("Missing Keyfold artwork: \(name)")
            return Image(systemName: "lock.fill")
        }
        return Image(decorative: image, scale: 1)
    }

    private static let icon = load("keyfold_icon")
    private static let smallIcon = load("keyfold_icon_small")
    private static let mark = load("keyfold_mark")
    private static let smallMark = load("keyfold_mark_small")

    public init(size: CGFloat = 26, monochromeWhite: Bool = false) {
        self.size = size
        self.monochromeWhite = monochromeWhite
    }

    private var artwork: Image {
        if monochromeWhite { return size <= 24 ? Self.smallMark : Self.mark }
        return size <= 24 ? Self.smallIcon : Self.icon
    }

    public var body: some View {
        artwork
            .renderingMode(monochromeWhite ? .template : .original)
            .resizable()
            .scaledToFit()
            .frame(width: size, height: size)
            .foregroundStyle(.white)
    }
}

public struct KeyfoldBrandIcon: View {
    public let width: CGFloat

    public init(width: CGFloat = 148) {
        self.width = width
    }

    public var body: some View {
        KeyfoldCompactMark(size: width)
            .shadow(color: Indigo21.brandShadow.opacity(0.22), radius: width * 0.1, y: width * 0.07)
    }
}

// MARK: - Ambient Screen Backgrounds

public struct AmbientLockBackground: View {
    public init() {}

    public var body: some View {
        ZStack {
            Indigo21.bg
            RadialGradient(
                colors: [Indigo21.bloom.opacity(0.9), Indigo21.bloom.opacity(0)],
                center: UnitPoint(x: 0.5, y: 0.22),
                startRadius: 10,
                endRadius: 360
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
                        colors: [Indigo21.heroEnd, Indigo21.heroStart],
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
            .contentShape(Capsule())
            .keyfoldGlass(in: Capsule(), interactive: true)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(profile.displayName)
        .accessibilityHint(kfTr("auth.switchIdentity"))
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
            if filledBrand {
                Image(systemName: systemImage)
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(.white)
                    .frame(width: 44, height: 44)
                    .background(Indigo21.action, in: Circle())
                    .shadow(color: Indigo21.action.opacity(0.35), radius: 8, y: 3)
            } else {
                Image(systemName: systemImage)
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(tint ?? Indigo21.ink)
                    .frame(width: 44, height: 44)
                    .contentShape(Circle())
                    .keyfoldGlass(in: Circle(), interactive: true)
            }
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
            .frame(minHeight: 56)
            .background(Indigo21.action, in: Capsule())
            .overlay(Capsule().strokeBorder(Color.white.opacity(0.16), lineWidth: 0.8))
            .shadow(color: Indigo21.action.opacity(0.32), radius: 14, y: 7)
            .contentShape(Capsule())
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

    /// The display refreshes on a timer. Copy from the field at tap time, including
    /// its URI algorithm, digit count and period, even if the last timer tick was late.
    public init(
        field: ExtraField,
        displayed: TotpOutput,
        embedded: Bool = false,
        onCopy: @escaping (String) -> Void
    ) {
        self.init(
            caption: field.label.isEmpty ? kfTr("otp.labelDefault") : field.label,
            codeFormatted: displayed.formatted,
            remainingSeconds: displayed.remainingSeconds,
            embedded: embedded
        ) {
            guard let current = try? RustCryptoCore.computeTotp(base32Secret: field.value) else { return }
            onCopy(current.digits)
        }
    }

    /// The last five seconds turn the ring amber so a code about to expire isn't copied by mistake.
    private var isExpiring: Bool { remainingSeconds <= 5 }

    public var body: some View {
        Button(action: onCopy) {
                HStack(spacing: 14) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(caption)
                            .font(.system(size: 14))
                            .foregroundStyle(embedded ? Indigo21.sub : .white.opacity(0.72))
                        Text(codeFormatted)
                            .font(.system(size: embedded ? 28 : 34, weight: .bold, design: .rounded))
                            .monospacedDigit()
                            .tracking(1.6)
                            .foregroundStyle(embedded ? Indigo21.brand : .white)
                            .contentTransition(.numericText())
                    }
                    Spacer()

                    let ringColor = isExpiring ? Indigo21.pending : (embedded ? Indigo21.brand : Indigo21.ring)
                    ZStack {
                        Circle()
                            .stroke(embedded ? Indigo21.brand.opacity(0.18) : .white.opacity(0.18), lineWidth: 3.2)
                        Circle()
                            .trim(from: 0, to: CGFloat(remainingSeconds) / 30.0)
                            .stroke(ringColor, style: StrokeStyle(lineWidth: 3.2, lineCap: .round))
                            .rotationEffect(.degrees(-90))
                            .animation(.linear(duration: 1), value: remainingSeconds)
                        Text("\(remainingSeconds)")
                            .font(.system(size: 13.5, weight: .bold))
                            .monospacedDigit()
                            .foregroundStyle(isExpiring ? Indigo21.pending : (embedded ? Indigo21.brand : .white))
                    }
                    .frame(width: 42, height: 42)

                    Image(systemName: "doc.on.doc")
                        .font(.system(size: 17, weight: .medium))
                        .foregroundStyle(embedded ? Indigo21.brand : .white)
                        .frame(width: 40, height: 40)
                        .background(embedded ? Color.clear : .white.opacity(0.14), in: Circle())
                }
                .padding(.horizontal, 18)
                .padding(.vertical, embedded ? 13 : 16)
            .frame(minHeight: embedded ? 88 : 100)
            .background(alignment: .topTrailing) {
                if !embedded {
                    FingerprintRidgesView(color: .white.opacity(0.13), rings: 9, lineWidth: 1.3, innerRadius: 0.1, spacing: 0.045)
                        .frame(width: 320, height: 320)
                        .offset(x: 110, y: -120)
                }
            }
            .background {
                if embedded {
                    LinearGradient(
                        colors: [Indigo21.tint.opacity(0.9), Indigo21.wash],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                } else {
                    Indigo21.heroGradient
                }
            }
            .clipShape(RoundedRectangle(cornerRadius: embedded ? 0 : Indigo21.cardRadius, style: .continuous))
            .shadow(color: embedded ? .clear : Indigo21.heroStart.opacity(0.28), radius: 16, y: 8)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(caption) \(codeFormatted.map { String($0) }.joined(separator: " "))")
        .accessibilityValue("\(remainingSeconds)s")
        .accessibilityHint(kfTr("chrome.copyTotp"))
        .accessibilityAddTraits(.isButton)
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
            Indigo21.heroGradient
            Color.clear.overlay(alignment: .topTrailing) {
                FingerprintRidgesView(color: .white.opacity(0.12), rings: 10, lineWidth: 1.3, innerRadius: 0.1, spacing: 0.045)
                    .frame(width: 300, height: 300)
                    .offset(x: 120, y: -120)
            }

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
                    Text("应急卡密钥")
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

                Text("共 \(groups.count) 组，请按顺序抄写")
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
            return ("cloud", "已同步到群晖，待与其他设备核对", Indigo21.pending)
        case .p2pVerified(let peer, _):
            return ("checkmark.shield", "已与 \(peer) 核对", Indigo21.ok)
        case .peerDeliveredPendingUnlock(let peer, _):
            return ("lock.shield", kfTr("sync.state.peerDeliveredPeer", ["peer": peer]), Indigo21.pending)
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
            HStack(spacing: 7) {
                Circle()
                    .fill(meta.color)
                    .frame(width: 8, height: 8)
                    .background(Circle().fill(meta.color.opacity(0.18)).frame(width: 14, height: 14))
                    .frame(width: 14, height: 14)
                Text(meta.text)
                    .font(.system(size: 14, weight: .medium))
                    .foregroundStyle(Indigo21.sub)
                    .lineLimit(1)
                Image(systemName: "chevron.right")
                    .font(.system(size: 10, weight: .bold))
                    .foregroundStyle(Indigo21.hint)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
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
            .background(Indigo21.brandShadow.opacity(0.94), in: Capsule())
            .shadow(color: Color.black.opacity(0.18), radius: 14, y: 6)
            .transition(.move(edge: .bottom).combined(with: .opacity))
    }
}

// MARK: - Import in progress

/// Covers a window while a migration import owns the vault (`VaultController.isImportInProgress`).
/// Editing is refused during an import, so the controls that would be refused are put out of
/// reach instead of failing one by one. Locking stays possible and ends the import.
public struct ImportInProgressOverlay: View {
    let onLock: () -> Void

    public init(onLock: @escaping () -> Void) {
        self.onLock = onLock
    }

    public var body: some View {
        ZStack {
            // Opaque enough to read as "busy", and hit-testable so nothing below is reached.
            Indigo21.bg.opacity(0.96).ignoresSafeArea()

            VStack(spacing: 14) {
                ProgressView()
                    .controlSize(.large)
                Text(kfTr("migrate.committing"))
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundStyle(Indigo21.ink)
                Text(kfTr("migrate.busy"))
                    .font(.system(size: 13))
                    .foregroundStyle(Indigo21.sub)
                    .multilineTextAlignment(.center)
                Button(kfTr("app.lock"), action: onLock)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(Indigo21.brand)
                    .buttonStyle(.plain)
                    .padding(.top, 10)
            }
            .padding(32)
        }
        .accessibilityAddTraits(.isModal)
    }
}

private struct BlockedWhileImporting: ViewModifier {
    @ObservedObject var vault: VaultController

    func body(content: Content) -> some View {
        content.overlay {
            if vault.isImportInProgress {
                ImportInProgressOverlay { vault.lockCurrentSession() }
                    .transition(.opacity)
            }
        }
    }
}

public extension View {
    /// Covers this view for as long as an import owns `vault`. Put it on every root a user
    /// can reach during an import: the app's root view, and a sheet that starts an import.
    func blockedWhileImporting(_ vault: VaultController) -> some View {
        modifier(BlockedWhileImporting(vault: vault))
    }
}

