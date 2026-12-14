import KeyfoldCore
import SwiftUI

// Keyfold Design System components and brand artwork.
// Tokens (colours, type, spacing, radius, sizes, elevation, motion) live in the generated
// `DesignTokens.swift`; the rules are in docs/design-system.md.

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

// MARK: - Interaction

/// Press feedback shared by tappable Keyfold surfaces (scale on touch, dim on desktop).
public struct KFPressStyle: ButtonStyle {
    public init() {}

    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed && KFDensity.current == .comfortable ? 0.98 : 1)
            .opacity(configuration.isPressed ? 0.85 : 1)
            .animation(KFMotion.quick, value: configuration.isPressed)
    }
}

/// Button sizes (`controlLg / controlMd / controlSm`).
public enum KFControlSize: Sendable {
    case large, medium, small

    var height: CGFloat {
        switch self {
        case .large: return KFSize.controlLg
        case .medium: return KFSize.controlMd
        case .small: return KFSize.controlSm
        }
    }

    var font: Font {
        switch self {
        case .large, .medium: return .kf(.headline)
        case .small: return .kf(.callout, weight: .semibold)
        }
    }

    var iconSize: CGFloat { self == .small ? KFSize.iconSm : KFSize.iconMd }
}

private struct KFFilledButtonStyle: ButtonStyle {
    let fill: Color
    let pressedFill: Color
    let foreground: Color
    let stroke: Color?
    let size: KFControlSize
    let fullWidth: Bool

    func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous)
        configuration.label
            .font(size.font)
            .foregroundStyle(foreground)
            .lineLimit(1)
            .padding(.horizontal, size == .small ? KFSpace.s12 : KFSpace.s16)
            .frame(maxWidth: fullWidth ? .infinity : nil, minHeight: size.height)
            .background(configuration.isPressed ? pressedFill : fill, in: shape)
            .overlay {
                if let stroke {
                    shape.strokeBorder(stroke, lineWidth: KFSize.hairline)
                }
            }
            .contentShape(shape)
            .scaleEffect(configuration.isPressed && KFDensity.current == .comfortable ? 0.98 : 1)
            .animation(KFMotion.quick, value: configuration.isPressed)
    }
}

// MARK: - Identity

public struct IdentityAvatarView: View {
    public let glyph: IdentityGlyph
    public let size: CGFloat

    public init(glyph: IdentityGlyph, size: CGFloat = KFSize.avatarMd) {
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
                .font(.system(size: size * 0.46, weight: .semibold))
                .foregroundStyle(Indigo21.onAction)
        }
        .frame(width: size, height: size)
    }
}

/// Identity switcher capsule used in the vault top bar and on the unlock screen.
public struct IdentityCapsuleButton: View {
    public let profile: IdentityProfile
    public let action: () -> Void

    public init(profile: IdentityProfile, action: @escaping () -> Void) {
        self.profile = profile
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            HStack(spacing: KFSpace.s8) {
                IdentityAvatarView(glyph: profile.glyph, size: KFSize.avatarSm)
                Text(profile.displayName)
                    .font(.kf(.headline))
                    .foregroundStyle(Indigo21.ink)
                    .lineLimit(1)
                Image(systemName: "chevron.down")
                    .font(.kf(.caption, weight: .bold))
                    .foregroundStyle(Indigo21.muted)
            }
            .padding(.leading, KFSpace.s6)
            .padding(.trailing, KFSpace.s12)
            .frame(height: KFSize.controlMd)
            .background(Indigo21.card, in: Capsule())
            .overlay(Capsule().strokeBorder(Indigo21.line, lineWidth: KFSize.hairline))
            .kfShadow(.e1)
            .contentShape(Capsule())
        }
        .buttonStyle(KFPressStyle())
    }
}

// MARK: - Buttons

/// Circular icon button (`iconButton`). `filledBrand` = the one accent action of a top bar.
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
                .font(.system(size: KFSize.iconMd, weight: .semibold))
                .foregroundStyle(filledBrand ? Indigo21.onAction : (tint ?? Indigo21.ink))
                .frame(width: KFSize.iconButton, height: KFSize.iconButton)
                .background(filledBrand ? Indigo21.action : Indigo21.card, in: Circle())
                .overlay(Circle().strokeBorder(filledBrand ? Color.clear : Indigo21.line, lineWidth: KFSize.hairline))
                .kfShadow(.e1)
                .contentShape(Circle())
        }
        .buttonStyle(KFPressStyle())
    }
}

/// Primary action: `action` fill, `headline` label, `md` radius. One per screen.
public struct IndigoPrimaryButton: View {
    public let title: String
    public let systemImage: String?
    public let isLoading: Bool
    public let disabled: Bool
    public let isDestructive: Bool
    public let size: KFControlSize
    public let fullWidth: Bool
    public let action: () -> Void

    public init(
        _ title: String,
        systemImage: String? = nil,
        isLoading: Bool = false,
        disabled: Bool = false,
        isDestructive: Bool = false,
        size: KFControlSize = .large,
        fullWidth: Bool = true,
        action: @escaping () -> Void
    ) {
        self.title = title
        self.systemImage = systemImage
        self.isLoading = isLoading
        self.disabled = disabled
        self.isDestructive = isDestructive
        self.size = size
        self.fullWidth = fullWidth
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            HStack(spacing: KFLayout.inlineGap) {
                if isLoading {
                    ProgressView()
                        .controlSize(.small)
                        .tint(Indigo21.onAction)
                } else if let systemImage {
                    Image(systemName: systemImage)
                        .font(.system(size: size.iconSize, weight: .semibold))
                }
                Text(title)
            }
        }
        .buttonStyle(
            KFFilledButtonStyle(
                fill: isDestructive ? Indigo21.danger : Indigo21.action,
                pressedFill: isDestructive ? Indigo21.danger.opacity(0.85) : Indigo21.press,
                foreground: Indigo21.onAction,
                stroke: nil,
                size: size,
                fullWidth: fullWidth
            )
        )
        .disabled(disabled || isLoading)
        .opacity((disabled || isLoading) ? 0.4 : 1.0)
    }
}

/// Secondary action: `tint` fill + `brand` label. `isCardStyle` = card fill + hairline for tinted backgrounds.
public struct IndigoSecondaryButton: View {
    public let title: String
    public let systemImage: String?
    public let isDestructive: Bool
    public let isCardStyle: Bool
    public let size: KFControlSize
    public let fullWidth: Bool
    public let disabled: Bool
    public let action: () -> Void

    public init(
        _ title: String,
        systemImage: String? = nil,
        isDestructive: Bool = false,
        isCardStyle: Bool = false,
        size: KFControlSize = .large,
        fullWidth: Bool = true,
        disabled: Bool = false,
        action: @escaping () -> Void
    ) {
        self.title = title
        self.systemImage = systemImage
        self.isDestructive = isDestructive
        self.isCardStyle = isCardStyle
        self.size = size
        self.fullWidth = fullWidth
        self.disabled = disabled
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            HStack(spacing: KFLayout.inlineGap) {
                if let systemImage {
                    Image(systemName: systemImage)
                        .font(.system(size: size.iconSize, weight: .semibold))
                }
                Text(title)
            }
        }
        .buttonStyle(
            KFFilledButtonStyle(
                fill: isDestructive ? Indigo21.dangerBg : (isCardStyle ? Indigo21.card : Indigo21.tint),
                pressedFill: isDestructive ? Indigo21.dangerBg.opacity(0.7) : (isCardStyle ? Indigo21.wash : Indigo21.bloom),
                foreground: isDestructive ? Indigo21.danger : Indigo21.brand,
                stroke: isCardStyle ? Indigo21.line : nil,
                size: size,
                fullWidth: fullWidth
            )
        )
        .disabled(disabled)
        .opacity(disabled ? 0.4 : 1.0)
    }
}

public enum KFTextButtonTone: Sendable {
    case brand, neutral, danger

    var color: Color {
        switch self {
        case .brand: return Indigo21.brand
        case .neutral: return Indigo21.sub
        case .danger: return Indigo21.danger
        }
    }
}

/// Tertiary / link button: no fill, semibold label, hit area ≥ `controlSm`.
public struct KFTextButton: View {
    public let title: String
    public let systemImage: String?
    public let tone: KFTextButtonTone
    public let style: KFTextStyle
    public let action: () -> Void

    public init(
        _ title: String,
        systemImage: String? = nil,
        tone: KFTextButtonTone = .brand,
        style: KFTextStyle = .callout,
        action: @escaping () -> Void
    ) {
        self.title = title
        self.systemImage = systemImage
        self.tone = tone
        self.style = style
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            HStack(spacing: KFSpace.s4) {
                if let systemImage {
                    Image(systemName: systemImage)
                        .font(.kf(style, weight: .semibold))
                }
                Text(title)
                    .font(.kf(style, weight: .semibold))
            }
            .foregroundStyle(tone.color)
            .frame(minHeight: KFSize.controlSm)
            .contentShape(Rectangle())
        }
        .buttonStyle(KFPressStyle())
    }
}

/// 32pt (28 on Mac) circular close button for sheet headers.
public struct KFCloseButton: View {
    public let action: () -> Void

    public init(action: @escaping () -> Void) {
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            Image(systemName: "xmark")
                .font(.system(size: KFSize.iconSm * 0.85, weight: .bold))
                .foregroundStyle(Indigo21.sub)
                .frame(width: KFSize.controlSm, height: KFSize.controlSm)
                .background(Indigo21.tray, in: Circle())
                .contentShape(Circle())
        }
        .buttonStyle(KFPressStyle())
        .accessibilityLabel("关闭")
    }
}

// MARK: - Headers

/// Section header: `section` title + optional count + trailing text action.
public struct KFSectionHeader: View {
    public let title: String
    public let count: Int?
    public let actionTitle: String?
    public let actionSystemImage: String?
    public let action: (() -> Void)?

    public init(
        _ title: String,
        count: Int? = nil,
        actionTitle: String? = nil,
        actionSystemImage: String? = nil,
        action: (() -> Void)? = nil
    ) {
        self.title = title
        self.count = count
        self.actionTitle = actionTitle
        self.actionSystemImage = actionSystemImage
        self.action = action
    }

    public var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: KFSpace.s8) {
            Text(title)
                .kfText(.section)
                .foregroundStyle(Indigo21.ink)
            if let count {
                Text("\(count)")
                    .font(.kf(.callout, weight: .medium))
                    .monospacedDigit()
                    .foregroundStyle(Indigo21.muted)
            }
            Spacer(minLength: KFSpace.s8)
            if let action, actionTitle != nil || actionSystemImage != nil {
                Button(action: action) {
                    HStack(spacing: KFSpace.s4) {
                        if let actionSystemImage {
                            Image(systemName: actionSystemImage)
                                .font(.kf(.footnote, weight: .semibold))
                        }
                        if let actionTitle {
                            Text(actionTitle)
                                .font(.kf(.callout, weight: .semibold))
                        }
                    }
                    .foregroundStyle(Indigo21.brand)
                    .contentShape(Rectangle())
                }
                .buttonStyle(KFPressStyle())
            }
        }
    }
}

/// Sheet / dialog header: `section` title, optional `callout` subtitle, close button.
public struct KFSheetHeader: View {
    public let title: String
    public let subtitle: String?
    public let onClose: (() -> Void)?

    public init(_ title: String, subtitle: String? = nil, onClose: (() -> Void)? = nil) {
        self.title = title
        self.subtitle = subtitle
        self.onClose = onClose
    }

    public var body: some View {
        HStack(alignment: .top, spacing: KFSpace.s12) {
            VStack(alignment: .leading, spacing: KFSpace.s4) {
                Text(title)
                    .kfText(.section)
                    .foregroundStyle(Indigo21.ink)
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .kfText(.callout)
                        .foregroundStyle(Indigo21.sub)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 0)
            if let onClose {
                KFCloseButton(action: onClose)
            }
        }
    }
}

// MARK: - Surfaces

/// Card / grouped list: `card` fill, `lg` radius, hairline border, e1.
public struct GroupedCard<Content: View>: View {
    private let padding: CGFloat
    private let content: Content

    public init(padding: CGFloat = 0, @ViewBuilder content: () -> Content) {
        self.padding = padding
        self.content = content()
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous)
        VStack(spacing: 0) {
            content
        }
        .padding(padding)
        .background(Indigo21.card, in: shape)
        .overlay(shape.strokeBorder(Indigo21.line, lineWidth: KFSize.hairline))
        .clipShape(shape)
        .kfShadow(.e1)
    }
}

/// Hairline divider inset to the text column of a list row.
public struct InsetDivider: View {
    public let leading: CGFloat

    public init(leading: CGFloat = KFLayout.rowPaddingH) {
        self.leading = leading
    }

    /// Inset that lines up with the title of a row whose leading icon / logo is `size` wide.
    public init(leadingIcon size: CGFloat, gap: CGFloat = KFSpace.s12) {
        self.leading = KFLayout.rowPaddingH + size + gap
    }

    public var body: some View {
        Rectangle()
            .fill(Indigo21.line)
            .frame(height: KFSize.hairline)
            .padding(.leading, leading)
    }
}

/// Standard list row: optional leading view, `headline` title, `callout` subtitle, trailing view, chevron.
public struct KFRow<Leading: View, Trailing: View>: View {
    public let title: String
    public let subtitle: String?
    public let showsChevron: Bool
    private let leading: Leading
    private let trailing: Trailing

    public init(
        _ title: String,
        subtitle: String? = nil,
        showsChevron: Bool = false,
        @ViewBuilder leading: () -> Leading,
        @ViewBuilder trailing: () -> Trailing
    ) {
        self.title = title
        self.subtitle = subtitle
        self.showsChevron = showsChevron
        self.leading = leading()
        self.trailing = trailing()
    }

    public var body: some View {
        HStack(spacing: KFSpace.s12) {
            leading
            VStack(alignment: .leading, spacing: KFSpace.s2) {
                Text(title)
                    .font(.kf(.headline))
                    .foregroundStyle(Indigo21.ink)
                    .lineLimit(1)
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.kf(KFDensity.current == .compact ? .footnote : .callout))
                        .foregroundStyle(Indigo21.sub)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: KFSpace.s8)
            trailing
            if showsChevron {
                Image(systemName: "chevron.right")
                    .font(.kf(.footnote, weight: .semibold))
                    .foregroundStyle(Indigo21.hint)
            }
        }
        .padding(.horizontal, KFLayout.rowPaddingH)
        .padding(.vertical, KFLayout.rowPaddingV)
        .frame(minHeight: KFSize.listRowMin)
        .contentShape(Rectangle())
    }
}

public extension KFRow where Leading == EmptyView, Trailing == EmptyView {
    init(_ title: String, subtitle: String? = nil, showsChevron: Bool = false) {
        self.init(title, subtitle: subtitle, showsChevron: showsChevron, leading: { EmptyView() }, trailing: { EmptyView() })
    }
}

public extension KFRow where Trailing == EmptyView {
    init(_ title: String, subtitle: String? = nil, showsChevron: Bool = false, @ViewBuilder leading: () -> Leading) {
        self.init(title, subtitle: subtitle, showsChevron: showsChevron, leading: leading, trailing: { EmptyView() })
    }
}

public extension KFRow where Leading == EmptyView {
    init(_ title: String, subtitle: String? = nil, showsChevron: Bool = false, @ViewBuilder trailing: () -> Trailing) {
        self.init(title, subtitle: subtitle, showsChevron: showsChevron, leading: { EmptyView() }, trailing: trailing)
    }
}

// MARK: - Callouts, pills, chips

public enum CalloutTone: Sendable {
    case brand, ok, pending, danger, neutral

    public var foreground: Color {
        switch self {
        case .brand: return Indigo21.brand
        case .ok: return Indigo21.ok
        case .pending: return Indigo21.pending
        case .danger: return Indigo21.danger
        case .neutral: return Indigo21.sub
        }
    }

    public var background: Color {
        switch self {
        case .brand: return Indigo21.tint
        case .ok: return Indigo21.okBg
        case .pending: return Indigo21.pendingBg
        case .danger: return Indigo21.dangerBg
        case .neutral: return Indigo21.tray
        }
    }
}

/// Inline notice: tone background, `md` radius, `body` semibold title + `callout` message.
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
        HStack(alignment: .top, spacing: KFSpace.s12) {
            Image(systemName: icon)
                .font(.system(size: KFSize.iconMd, weight: .semibold))
                .foregroundStyle(tone.foreground)
                .frame(width: KFSize.iconLg)
            VStack(alignment: .leading, spacing: KFSpace.s4) {
                Text(title)
                    .kfText(.body, weight: .semibold)
                    .foregroundStyle(tone.foreground)
                    .fixedSize(horizontal: false, vertical: true)
                if let message, !message.isEmpty {
                    Text(message)
                        .kfText(.callout)
                        .foregroundStyle(Indigo21.sub)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(kfDensity(16, 12))
        .background(tone.background, in: RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous))
    }
}

/// Status pill: `caption` semibold on a tone background.
public struct KFPill: View {
    public let text: String
    public let tone: CalloutTone
    public let systemImage: String?

    public init(_ text: String, tone: CalloutTone = .brand, systemImage: String? = nil) {
        self.text = text
        self.tone = tone
        self.systemImage = systemImage
    }

    public var body: some View {
        HStack(spacing: KFSpace.s4) {
            if let systemImage {
                Image(systemName: systemImage)
                    .font(.kf(.caption, weight: .bold))
            }
            Text(text)
                .font(.kf(.caption, weight: .semibold))
                .lineLimit(1)
        }
        .foregroundStyle(tone.foreground)
        .padding(.horizontal, kfDensity(10, 8))
        .padding(.vertical, kfDensity(4, 3))
        .background(tone.background, in: Capsule())
    }
}

/// Numeric badge (`micro`) — e.g. account count on a favourite tile.
public struct KFCountBadge: View {
    public let count: Int

    public init(_ count: Int) {
        self.count = count
    }

    public var body: some View {
        Text("\(count)")
            .font(.kf(.micro))
            .monospacedDigit()
            .foregroundStyle(Indigo21.onAction)
            .padding(.horizontal, KFSpace.s4)
            .frame(minWidth: 18, minHeight: 18)
            .background(Indigo21.action, in: Capsule())
            .overlay(Capsule().strokeBorder(Indigo21.card, lineWidth: 2))
    }
}

/// Filter chip (`controlSm`): card + hairline when idle, `action` fill when active.
public struct KFChip: View {
    public let title: String
    public let systemImage: String?
    public let isActive: Bool
    public let action: () -> Void

    public init(_ title: String, systemImage: String? = nil, isActive: Bool, action: @escaping () -> Void) {
        self.title = title
        self.systemImage = systemImage
        self.isActive = isActive
        self.action = action
    }

    public var body: some View {
        let role: KFTextStyle = KFDensity.current == .compact ? .footnote : .callout
        Button(action: action) {
            HStack(spacing: KFSpace.s6) {
                if let systemImage {
                    Image(systemName: systemImage)
                        .font(.kf(role, weight: .semibold))
                }
                Text(title)
                    .font(.kf(role, weight: .medium))
                    .lineLimit(1)
            }
            .foregroundStyle(isActive ? Indigo21.onAction : Indigo21.brand)
            .padding(.horizontal, KFSpace.s12)
            .frame(height: KFSize.controlSm)
            .background(isActive ? Indigo21.action : Indigo21.card, in: Capsule())
            .overlay(Capsule().strokeBorder(isActive ? Color.clear : Indigo21.line, lineWidth: KFSize.hairline))
            .contentShape(Capsule())
            .animation(KFMotion.quick, value: isActive)
        }
        .buttonStyle(KFPressStyle())
    }
}

// MARK: - Inputs

/// Field label above a control: `footnote` semibold, `muted`.
public struct KFFieldLabel: View {
    public let text: String

    public init(_ text: String) {
        self.text = text
    }

    public var body: some View {
        Text(text)
            .font(.kf(.footnote, weight: .semibold))
            .foregroundStyle(Indigo21.muted)
    }
}

public extension View {
    /// Text-input chrome: card fill, `lineStrong` border (action when focused, danger on error), `md` radius.
    func kfInputChrome(focused: Bool = false, error: Bool = false, size: KFControlSize = .medium) -> some View {
        let shape = RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous)
        let stroke = error ? Indigo21.danger : (focused ? Indigo21.action : Indigo21.lineStrong)
        return self
            .font(.kf(.body))
            .foregroundStyle(Indigo21.ink)
            .padding(.horizontal, kfDensity(14, 12))
            .frame(minHeight: size.height)
            .background(Indigo21.card, in: shape)
            .overlay(shape.strokeBorder(stroke, lineWidth: focused || error ? 1.5 : 1))
    }
}

/// Search field: `tray` fill, magnifier, clear button.
public struct KFSearchField: View {
    public let placeholder: String
    @Binding public var text: String

    public init(_ placeholder: String, text: Binding<String>) {
        self.placeholder = placeholder
        self._text = text
    }

    public var body: some View {
        HStack(spacing: KFSpace.s8) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: KFSize.iconMd * 0.85, weight: .medium))
                .foregroundStyle(Indigo21.sub)
            TextField(placeholder, text: $text)
                .textFieldStyle(.plain)
                .font(.kf(.body))
                .foregroundStyle(Indigo21.ink)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                #endif
            if !text.isEmpty {
                Button {
                    text = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: KFSize.iconMd * 0.85))
                        .foregroundStyle(Indigo21.hint)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("清除")
            }
        }
        .padding(.horizontal, KFSpace.s12)
        .frame(height: KFSize.controlMd)
        .background(Indigo21.tray, in: RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous))
    }
}

// MARK: - Empty state & code

public struct KFEmptyState: View {
    public let systemImage: String
    public let title: String
    public let message: String?
    public let actionTitle: String?
    public let action: (() -> Void)?

    public init(
        systemImage: String,
        title: String,
        message: String? = nil,
        actionTitle: String? = nil,
        action: (() -> Void)? = nil
    ) {
        self.systemImage = systemImage
        self.title = title
        self.message = message
        self.actionTitle = actionTitle
        self.action = action
    }

    public var body: some View {
        VStack(spacing: KFSpace.s8) {
            Image(systemName: systemImage)
                .font(.system(size: kfDensity(40, 32), weight: .light))
                .foregroundStyle(Indigo21.brand)
                .padding(.bottom, KFSpace.s8)
            Text(title)
                .kfText(.section)
                .foregroundStyle(Indigo21.ink)
                .multilineTextAlignment(.center)
            if let message, !message.isEmpty {
                Text(message)
                    .kfText(.callout)
                    .foregroundStyle(Indigo21.sub)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 280)
            }
            if let actionTitle, let action {
                KFTextButton(actionTitle, systemImage: "plus", style: .body, action: action)
                    .padding(.top, KFSpace.s4)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, KFSpace.s48)
    }
}

/// Monospaced block for commands, public keys and IDs.
public struct KFCodeBlock: View {
    public let text: String

    public init(_ text: String) {
        self.text = text
    }

    public var body: some View {
        Text(text)
            .kfText(.code)
            .foregroundStyle(Indigo21.codeInk)
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, KFSpace.s16)
            .padding(.vertical, KFSpace.s12)
            .background(Indigo21.codeBg, in: RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous))
    }
}

// MARK: - Icon tiles & selection

/// Leading icon tile for option / settings rows: tone-tinted square (logo radius) or circle, `iconMd`-proportioned glyph.
public struct KFSymbolTile: View {
    public let systemImage: String
    public let size: CGFloat
    public let tone: CalloutTone
    public let circular: Bool
    public let background: Color?

    public init(
        systemImage: String,
        size: CGFloat = KFSize.logoSm,
        tone: CalloutTone = .brand,
        circular: Bool = false,
        background: Color? = nil
    ) {
        self.systemImage = systemImage
        self.size = size
        self.tone = tone
        self.circular = circular
        self.background = background
    }

    public var body: some View {
        let fill = background ?? tone.background
        Image(systemName: systemImage)
            .font(.system(size: min(KFSize.iconMd, size * 0.5), weight: .semibold))
            .foregroundStyle(tone.foreground)
            .frame(width: size, height: size)
            .background {
                if circular {
                    Circle().fill(fill)
                } else {
                    RoundedRectangle(cornerRadius: KFRadius.logo(size), style: .continuous).fill(fill)
                }
            }
    }
}

/// Radio-style selection indicator: filled brand check when selected, hint ring otherwise (`iconLg` box).
public struct KFSelectionMark: View {
    public let isSelected: Bool

    public init(isSelected: Bool) {
        self.isSelected = isSelected
    }

    public var body: some View {
        Group {
            if isSelected {
                Image(systemName: "checkmark.circle.fill")
                    .font(.system(size: KFSize.iconLg))
                    .foregroundStyle(Indigo21.brand)
            } else {
                Circle()
                    .strokeBorder(Indigo21.hint, lineWidth: 1.5)
                    .frame(width: KFSize.iconLg - KFSpace.s4, height: KFSize.iconLg - KFSpace.s4)
            }
        }
        .frame(width: KFSize.iconLg, height: KFSize.iconLg)
    }
}

// MARK: - OTP

/// One-time code card: `wash` surface, `otp` digits, countdown ring; whole card copies the code.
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

    private var urgent: Bool { remainingSeconds <= 5 }

    public var body: some View {
        let accent = urgent ? Indigo21.danger : Indigo21.brand
        let ring = kfDensity(40, 32)
        Button(action: onCopy) {
            HStack(spacing: KFSpace.s16) {
                VStack(alignment: .leading, spacing: KFSpace.s2) {
                    Text(caption)
                        .font(.kf(.footnote))
                        .foregroundStyle(Indigo21.muted)
                    Text(codeFormatted)
                        .kfText(.otp)
                        .foregroundStyle(accent)
                        .contentTransition(.numericText())
                }
                Spacer(minLength: KFSpace.s8)

                ZStack {
                    Circle()
                        .stroke(accent.opacity(0.16), lineWidth: 3)
                    Circle()
                        .trim(from: 0, to: CGFloat(remainingSeconds) / 30.0)
                        .stroke(accent, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                        .rotationEffect(.degrees(-90))
                        .animation(KFMotion.standard, value: remainingSeconds)
                    Text("\(remainingSeconds)")
                        .font(.kf(.micro))
                        .monospacedDigit()
                        .foregroundStyle(accent)
                }
                .frame(width: ring, height: ring)

                Image(systemName: "doc.on.doc")
                    .font(.system(size: KFSize.iconMd, weight: .medium))
                    .foregroundStyle(Indigo21.brand)
            }
            .padding(.horizontal, KFLayout.cardPadding)
            .padding(.vertical, embedded ? KFSpace.s12 : KFSpace.s16)
            .background {
                ZStack {
                    Indigo21.wash
                    EtchedWavesView(opacity: 0.05)
                }
            }
            .clipShape(RoundedRectangle(cornerRadius: embedded ? 0 : KFRadius.lg, style: .continuous))
            .contentShape(Rectangle())
        }
        .buttonStyle(KFPressStyle())
        .accessibilityLabel("\(caption) \(codeFormatted)，剩余 \(remainingSeconds) 秒，轻点复制")
    }
}

/// Rounded-square badge for the 8 custom `ExtraFieldType`s (shield + `?` for `.question`).
public struct ExtraFieldIconBadge: View {
    public let type: ExtraFieldType
    public let size: CGFloat
    public let cornerRadius: CGFloat

    public init(type: ExtraFieldType, size: CGFloat = KFSize.logoSm, cornerRadius: CGFloat? = nil) {
        self.type = type
        self.size = size
        self.cornerRadius = cornerRadius ?? KFRadius.logo(size)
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
        .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
    }
}

/// Offline Emergency Kit card (brand gradient, `secret` groups in a 4-column grid).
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

            VStack(alignment: .leading, spacing: KFSpace.s12) {
                HStack(spacing: KFSpace.s8) {
                    KeyfoldCompactMark(size: KFSize.iconLg, monochromeWhite: true)
                    Text("Keyfold")
                        .font(.kf(.headline))
                        .foregroundStyle(.white)
                    Spacer()
                    Text("离线应急卡")
                        .font(.kf(.footnote, weight: .medium))
                        .foregroundStyle(.white.opacity(0.9))
                }

                HStack(alignment: .firstTextBaseline) {
                    Text(profileName)
                        .font(.kf(.body, weight: .semibold))
                        .foregroundStyle(.white)
                    Spacer()
                    Text("256-bit Secret Key")
                        .font(.kf(.caption))
                        .foregroundStyle(.white.opacity(0.78))
                }

                LazyVGrid(
                    columns: Array(repeating: GridItem(.flexible(), spacing: KFSpace.s8), count: 4),
                    spacing: KFSpace.s8
                ) {
                    ForEach(Array(groups.enumerated()), id: \.offset) { idx, grp in
                        let isSample = highlightThirdGroup && idx == 2
                        Text(grp)
                            .kfText(.secret)
                            .foregroundStyle(isSample ? Indigo21.brandShadow : .white)
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, KFSpace.s6)
                            .background(
                                isSample ? Color.white : Color.white.opacity(0.12),
                                in: RoundedRectangle(cornerRadius: KFRadius.xs, style: .continuous)
                            )
                    }
                }

                Text("共 \(groups.count) 组 · 含 24 位 SHA-256 校验码")
                    .font(.kf(.footnote))
                    .foregroundStyle(.white.opacity(0.8))
            }
            .padding(KFSpace.s20)
        }
        .clipShape(RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous))
        .kfShadow(.e2, tint: Indigo21.brandBase)
    }
}

// MARK: - Sync status & toast

/// Compact honest sync status link placed beside a large title.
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
            HStack(spacing: KFSpace.s4) {
                Image(systemName: meta.icon)
                    .font(.kf(.footnote, weight: .semibold))
                Text(meta.text)
                    .font(.kf(.footnote, weight: .medium))
                    .lineLimit(1)
                Image(systemName: "chevron.right")
                    .font(.kf(.micro))
            }
            .foregroundStyle(meta.color)
            .contentShape(Rectangle())
        }
        .buttonStyle(KFPressStyle())
    }
}

/// Floating toast: `inverse` capsule, e2.
public struct DesignToastBanner: View {
    public let text: String

    public init(_ text: String) {
        self.text = text
    }

    public var body: some View {
        Text(text)
            .font(.kf(KFDensity.current == .compact ? .footnote : .callout, weight: .medium))
            .foregroundStyle(Indigo21.onInverse)
            .multilineTextAlignment(.center)
            .padding(.horizontal, kfDensity(18, 16))
            .padding(.vertical, kfDensity(12, 8))
            .background(Indigo21.inverse, in: Capsule())
            .kfShadow(.e2)
            .padding(.horizontal, KFLayout.gutter)
            .transition(.move(edge: .bottom).combined(with: .opacity))
    }
}

// MARK: - Sync artwork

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

