import KeyfoldCore
import SwiftUI

/// Local offline platform & developer item emblems preserving original brand colors (`docs/design/ios/art.js`).
/// Never fetches remote favicons over the network.
public struct PlatformLogoView: View {
    public let domain: String
    public let title: String
    public let size: CGFloat
    public let itemKind: VaultItemKind

    public init(domain: String, title: String, size: CGFloat = KFSize.logoMd, itemKind: VaultItemKind = .login) {
        self.domain = domain.lowercased()
        self.title = title
        self.size = size
        self.itemKind = itemKind
    }

    private enum BrandKind {
        case github, google, apple, figma, dropbox, notion, cloudflare, microsoft, server, work, generic
        case devApi, devServer, devDatabase, devNote
    }

    private var kind: BrandKind {
        switch itemKind {
        case .apiCredential: return .devApi
        case .server: return .devServer
        case .database: return .devDatabase
        case .secureNote: return .devNote
        case .login:
            if domain.contains("github.com") { return .github }
            if domain.contains("google.com") { return .google }
            if domain.contains("apple.com") { return .apple }
            if domain.contains("figma.com") { return .figma }
            if domain.contains("dropbox.com") { return .dropbox }
            if domain.contains("notion.so") { return .notion }
            if domain.contains("cloudflare.com") { return .cloudflare }
            if domain.contains("microsoft") || domain.contains("live.com") { return .microsoft }
            if domain.contains("nas.") || domain.hasSuffix(".arpa") || domain.contains("synology") { return .server }
            if domain.contains("corp.") || domain.contains("sso.") { return .work }
            return .generic
        }
    }

    private var cornerRadius: CGFloat {
        KFRadius.logo(size)
    }

    public var body: some View {
        ZStack {
            // Third-party brand marks sit on a white tile (artwork exception) so their own colours stay accurate.
            RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                .fill(isBrandCard ? Color.white : Indigo21.tint)
                .overlay(
                    RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                        .strokeBorder(isBrandCard ? Indigo21.line : .clear, lineWidth: KFSize.hairline)
                )

            glyphView
                .frame(width: size * 0.68, height: size * 0.68)
        }
        .frame(width: size, height: size)
        .modifier(LogoElevation(isLarge: size >= KFSize.logoLg))
    }

    private var isBrandCard: Bool {
        switch kind {
        case .generic, .server, .work, .devApi, .devServer, .devDatabase, .devNote: return false
        default: return true
        }
    }

    @ViewBuilder
    private var glyphView: some View {
        switch kind {
        case .github:
            Canvas { ctx, sz in
                let s = sz.width / 40.0
                let circle = Path(ellipseIn: CGRect(x: 2 * s, y: 2 * s, width: 36 * s, height: 36 * s))
                ctx.fill(circle, with: .color(Color(hex: "#191B22")))
                // Crisp Octocat silhouette cutout
                let head = Path(ellipseIn: CGRect(x: 10 * s, y: 12 * s, width: 20 * s, height: 15.5 * s))
                ctx.fill(head, with: .color(.white))
                var earL = Path()
                earL.move(to: CGPoint(x: 11 * s, y: 16 * s))
                earL.addLine(to: CGPoint(x: 12 * s, y: 9.5 * s))
                earL.addLine(to: CGPoint(x: 17 * s, y: 13 * s))
                earL.closeSubpath()
                ctx.fill(earL, with: .color(.white))
                var earR = Path()
                earR.move(to: CGPoint(x: 29 * s, y: 16 * s))
                earR.addLine(to: CGPoint(x: 28 * s, y: 9.5 * s))
                earR.addLine(to: CGPoint(x: 23 * s, y: 13 * s))
                earR.closeSubpath()
                ctx.fill(earR, with: .color(.white))
                let body = Path(roundedRect: CGRect(x: 15.2 * s, y: 25.5 * s, width: 9.6 * s, height: 12.5 * s), cornerRadius: 3 * s)
                ctx.fill(body, with: .color(.white))
            }

        case .google:
            ZStack {
                Circle()
                    .trim(from: 0.0, to: 0.25)
                    .stroke(Color(hex: "#4285F4"), style: StrokeStyle(lineWidth: size * 0.14, lineCap: .butt))
                Circle()
                    .trim(from: 0.25, to: 0.50)
                    .stroke(Color(hex: "#34A853"), style: StrokeStyle(lineWidth: size * 0.14, lineCap: .butt))
                Circle()
                    .trim(from: 0.50, to: 0.72)
                    .stroke(Color(hex: "#FBBC05"), style: StrokeStyle(lineWidth: size * 0.14, lineCap: .butt))
                Circle()
                    .trim(from: 0.72, to: 0.94)
                    .stroke(Color(hex: "#EA4335"), style: StrokeStyle(lineWidth: size * 0.14, lineCap: .butt))
                Rectangle()
                    .fill(Color(hex: "#4285F4"))
                    .frame(width: size * 0.28, height: size * 0.12)
                    .offset(x: size * 0.11)
            }
            .padding(size * 0.08)

        case .apple:
            Image(systemName: "apple.logo")
                .resizable()
                .scaledToFit()
                .foregroundStyle(Color(hex: "#101114"))
                .padding(size * 0.04)

        case .figma:
            VStack(spacing: 0) {
                HStack(spacing: 0) {
                    UnevenRoundedRectangle(topLeadingRadius: 99, bottomLeadingRadius: 99)
                        .fill(Color(hex: "#F24E1E"))
                    UnevenRoundedRectangle(bottomTrailingRadius: 99, topTrailingRadius: 99)
                        .fill(Color(hex: "#FF7262"))
                }
                HStack(spacing: 0) {
                    UnevenRoundedRectangle(topLeadingRadius: 99, bottomLeadingRadius: 99)
                        .fill(Color(hex: "#A259FF"))
                    Circle()
                        .fill(Color(hex: "#1ABCFE"))
                }
                HStack(spacing: 0) {
                    UnevenRoundedRectangle(topLeadingRadius: 99, bottomLeadingRadius: 99, bottomTrailingRadius: 99)
                        .fill(Color(hex: "#0ACF83"))
                    Color.clear
                }
            }
            .frame(width: size * 0.42, height: size * 0.62)

        case .dropbox:
            Image(systemName: "shippingbox.fill")
                .resizable()
                .scaledToFit()
                .foregroundStyle(Color(hex: "#0660FF"))
                .padding(size * 0.05)

        case .notion:
            ZStack {
                RoundedRectangle(cornerRadius: size * 0.12, style: .continuous)
                    .stroke(Color(hex: "#17191E"), lineWidth: max(1.6, size * 0.045))
                Text("N")
                    .font(.system(size: size * 0.42, weight: .black, design: .serif))
                    .foregroundStyle(Color(hex: "#17191E"))
            }
            .padding(size * 0.04)

        case .cloudflare:
            Image(systemName: "cloud.fill")
                .resizable()
                .scaledToFit()
                .foregroundStyle(
                    LinearGradient(
                        colors: [Color(hex: "#FFB343"), Color(hex: "#F38020")],
                        startPoint: .topTrailing,
                        endPoint: .bottomLeading
                    )
                )
                .padding(size * 0.04)

        case .microsoft:
            VStack(spacing: max(1.5, size * 0.04)) {
                HStack(spacing: max(1.5, size * 0.04)) {
                    Color(hex: "#F25022")
                    Color(hex: "#7FBA00")
                }
                HStack(spacing: max(1.5, size * 0.04)) {
                    Color(hex: "#00A4EF")
                    Color(hex: "#FFB900")
                }
            }
            .padding(size * 0.07)

        case .server:
            Image(systemName: "server.rack")
                .font(.system(size: size * 0.44, weight: .medium))
                .foregroundStyle(Indigo21.brand)

        case .work:
            Image(systemName: "briefcase.fill")
                .font(.system(size: size * 0.42, weight: .medium))
                .foregroundStyle(Indigo21.brand)

        case .generic:
            Image(systemName: "globe")
                .font(.system(size: size * 0.45, weight: .medium))
                .foregroundStyle(Indigo21.brand)

        case .devApi:
            Image(systemName: "key.horizontal.fill")
                .font(.system(size: size * 0.42, weight: .semibold))
                .foregroundStyle(Indigo21.brand)

        case .devServer:
            Image(systemName: "terminal.fill")
                .font(.system(size: size * 0.40, weight: .semibold))
                .foregroundStyle(Indigo21.ok)

        case .devDatabase:
            Image(systemName: "cylinder.split.1x2.fill")
                .font(.system(size: size * 0.42, weight: .semibold))
                .foregroundStyle(Indigo21.pending)

        case .devNote:
            Image(systemName: "doc.text.fill")
                .font(.system(size: size * 0.42, weight: .semibold))
                .foregroundStyle(Indigo21.brand)
        }
    }
}

/// Large emblems (detail headers) float on e1; list-size logos rely on their tile / hairline only.
private struct LogoElevation: ViewModifier {
    let isLarge: Bool

    func body(content: Content) -> some View {
        if isLarge {
            content.kfShadow(.e1, tint: Indigo21.brandShadow)
        } else {
            content
        }
    }
}
