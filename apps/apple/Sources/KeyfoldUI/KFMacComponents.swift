import KeyfoldCore
import SwiftUI

// Compositions shared by the Mac shell, the sync flows and the onboarding flows
// (Keyfold Design System §5.3 / §8). They only combine tokens from `DesignTokens.swift`
// and primitives from `Theme.swift`; no new values are introduced here.

// MARK: - Flow metrics

/// Bottom insets for the scrollable flow screens that may sit above the floating tab bar.
enum KFFlowInset {
    /// Scroll content bottom padding: clears the floating tab bar on phones, one gutter on desktop.
    static var scrollBottom: CGFloat {
        KFDensity.current == .compact ? KFLayout.gutter : KFLayout.tabBarClearance
    }

    /// Toast offset from the bottom edge when the floating tab bar may be visible.
    static var toastAboveTabBar: CGFloat { KFLayout.tabBarHeight + KFSpace.s24 }

    /// Toast offset from the bottom edge inside sheets / full-screen flows.
    static var toast: CGFloat { KFSpace.s24 }
}

// MARK: - Auth hero

/// Auth-page hero (spec §5.3): artwork → 16 → `hero` wordmark → 8 → `body·sub` tagline.
struct KFAuthHero: View {
    let title: String
    let tagline: String
    let artWidth: CGFloat
    let showsWaves: Bool

    init(title: String, tagline: String, artWidth: CGFloat, showsWaves: Bool = false) {
        self.title = title
        self.tagline = tagline
        self.artWidth = artWidth
        self.showsWaves = showsWaves
    }

    var body: some View {
        VStack(spacing: 0) {
            ZStack {
                if showsWaves {
                    EtchedWavesView(opacity: 0.075)
                        .frame(height: artWidth * 1.5)
                }
                KeyfoldFoldArtwork(width: artWidth)
            }
            .frame(height: artWidth)
            .padding(.bottom, KFSpace.s16)

            Text(title)
                .kfText(.hero)
                .foregroundStyle(Indigo21.ink)

            Text(tagline)
                .kfText(.body)
                .foregroundStyle(Indigo21.sub)
                .multilineTextAlignment(.center)
                .padding(.top, KFSpace.s8)
        }
    }
}

// MARK: - Navigation

/// In-content navigation bar for pushed flow screens: round back button, centred `headline` title.
struct KFNavBar<Trailing: View>: View {
    let title: String
    let onBack: (() -> Void)?
    private let trailing: Trailing

    init(_ title: String, onBack: (() -> Void)?, @ViewBuilder trailing: () -> Trailing) {
        self.title = title
        self.onBack = onBack
        self.trailing = trailing()
    }

    var body: some View {
        ZStack {
            Text(title)
                .font(.kf(.headline))
                .foregroundStyle(Indigo21.ink)
                .lineLimit(1)
                .padding(.horizontal, KFSize.iconButton + KFLayout.inlineGap)

            HStack(spacing: KFLayout.inlineGap) {
                if let onBack {
                    IndigoRoundButton(systemImage: "chevron.left", action: onBack)
                }
                Spacer(minLength: 0)
                trailing
            }
        }
        .frame(height: KFLayout.toolbarHeight)
    }
}

extension KFNavBar where Trailing == EmptyView {
    init(_ title: String, onBack: (() -> Void)?) {
        self.init(title, onBack: onBack) { EmptyView() }
    }
}

/// Step / page intro: `title` heading + `body·sub` description, 8 apart.
struct KFPageIntro: View {
    let title: String
    let subtitle: String?

    init(_ title: String, subtitle: String? = nil) {
        self.title = title
        self.subtitle = subtitle
    }

    var body: some View {
        VStack(alignment: .leading, spacing: KFSpace.s8) {
            Text(title)
                .kfText(.title)
                .foregroundStyle(Indigo21.ink)
                .fixedSize(horizontal: false, vertical: true)
            if let subtitle, !subtitle.isEmpty {
                Text(subtitle)
                    .kfText(.body)
                    .foregroundStyle(Indigo21.sub)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

// MARK: - Rows

/// Rounded-square icon plate (`sm` radius) for leading row icons.
struct KFIconTile: View {
    let systemImage: String
    let tone: CalloutTone
    let size: CGFloat

    init(_ systemImage: String, tone: CalloutTone = .brand, size: CGFloat = KFSize.logoSm) {
        self.systemImage = systemImage
        self.tone = tone
        self.size = size
    }

    var body: some View {
        Image(systemName: systemImage)
            .font(.system(size: size >= KFSize.logoMd ? KFSize.iconMd : KFSize.iconSm, weight: .medium))
            .foregroundStyle(tone.foreground)
            .frame(width: size, height: size)
            .background(tone.background, in: RoundedRectangle(cornerRadius: KFRadius.sm, style: .continuous))
    }
}

/// Label / value row inside a grouped card: `body·sub` label, `body` (or `code`) value.
struct KFKeyValueRow: View {
    let label: String
    let value: String
    let monospaced: Bool
    let valueColor: Color

    init(_ label: String, value: String, monospaced: Bool = false, valueColor: Color = Indigo21.ink) {
        self.label = label
        self.value = value
        self.monospaced = monospaced
        self.valueColor = valueColor
    }

    var body: some View {
        HStack(spacing: KFSpace.s12) {
            Text(label)
                .font(.kf(.body))
                .foregroundStyle(Indigo21.sub)
                .lineLimit(1)
            Spacer(minLength: KFSpace.s8)
            Text(value)
                .font(.kf(monospaced ? .code : .body))
                .monospacedDigit()
                .foregroundStyle(valueColor)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
        }
        .padding(.horizontal, KFLayout.rowPaddingH)
        .padding(.vertical, KFLayout.rowPaddingV)
        .frame(minHeight: KFSize.controlLg)
    }
}

/// Labelled input row inside a grouped form card: `KFFieldLabel` → 6 → control.
struct KFFormRow<Content: View>: View {
    let label: String
    private let content: Content

    init(_ label: String, @ViewBuilder content: () -> Content) {
        self.label = label
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
            KFFieldLabel(label)
            content
                .textFieldStyle(.plain)
                .foregroundStyle(Indigo21.ink)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, KFLayout.rowPaddingH)
        .padding(.vertical, KFLayout.rowPaddingV)
    }
}

// MARK: - Buttons

/// Button chrome for `NavigationLink` labels, matching `IndigoPrimaryButton` / `IndigoSecondaryButton`.
struct KFButtonLabel: View {
    enum Variant {
        case primary, secondary
    }

    let title: String
    let systemImage: String?
    let variant: Variant
    let size: KFControlSize

    init(_ title: String, systemImage: String? = nil, variant: Variant = .primary, size: KFControlSize = .large) {
        self.title = title
        self.systemImage = systemImage
        self.variant = variant
        self.size = size
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous)
        HStack(spacing: KFLayout.inlineGap) {
            if let systemImage {
                Image(systemName: systemImage)
                    .font(.system(size: size.iconSize, weight: .semibold))
            }
            Text(title)
        }
        .font(size.font)
        .foregroundStyle(variant == .primary ? Indigo21.onAction : Indigo21.brand)
        .lineLimit(1)
        .padding(.horizontal, KFSpace.s16)
        .frame(maxWidth: .infinity, minHeight: size.height)
        .background(variant == .primary ? Indigo21.action : Indigo21.tint, in: shape)
        .contentShape(shape)
    }
}

/// Borderless inline icon action (copy / reveal) with a `controlSm` hit area.
struct KFGhostIconButton: View {
    let systemImage: String
    let tint: Color
    let action: () -> Void

    init(_ systemImage: String, tint: Color = Indigo21.brand, action: @escaping () -> Void) {
        self.systemImage = systemImage
        self.tint = tint
        self.action = action
    }

    var body: some View {
        Button(action: action) {
            Image(systemName: systemImage)
                .font(.system(size: KFSize.iconMd, weight: .medium))
                .foregroundStyle(tint)
                .frame(width: KFSize.controlSm, height: KFSize.controlSm)
                .contentShape(Rectangle())
        }
        .buttonStyle(KFPressStyle())
    }
}

// MARK: - macOS detail pane

#if os(macOS)
/// Desktop detail pane (spec §5.3): `paneGutter` padding, `contentMaxWidth` column, `sectionGap` rhythm.
struct KFMacDetailPane<Content: View>: View {
    private let content: Content

    init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KFLayout.sectionGap) {
                content
            }
            .frame(maxWidth: KFLayout.contentMaxWidth, alignment: .leading)
            .padding(KFLayout.paneGutter)
            .frame(maxWidth: .infinity)
        }
        .background(Indigo21.bg)
    }
}

/// Detail-pane title block: `largeTitle` + optional `body·sub` description + trailing actions.
struct KFMacPaneHeader<Trailing: View>: View {
    let title: String
    let subtitle: String?
    private let trailing: Trailing

    init(_ title: String, subtitle: String? = nil, @ViewBuilder trailing: () -> Trailing) {
        self.title = title
        self.subtitle = subtitle
        self.trailing = trailing()
    }

    var body: some View {
        HStack(alignment: .top, spacing: KFSpace.s16) {
            VStack(alignment: .leading, spacing: KFSpace.s4) {
                Text(title)
                    .kfText(.largeTitle)
                    .foregroundStyle(Indigo21.ink)
                    .fixedSize(horizontal: false, vertical: true)
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .kfText(.body)
                        .foregroundStyle(Indigo21.sub)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 0)
            trailing
        }
    }
}

extension KFMacPaneHeader where Trailing == EmptyView {
    init(_ title: String, subtitle: String? = nil) {
        self.init(title, subtitle: subtitle) { EmptyView() }
    }
}
#endif
