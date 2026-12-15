import KeyfoldCore
import SwiftUI

/// AutoFill Preview Tab matching `03 填充前选择账号` (`accounts-light.png` / `edit-account-light.png`)
/// and lookalike-domain block (`flows.js` `webPreview`).
public struct AutofillPreviewView: View {
    @ObservedObject var vault: VaultController
    let onReturnHome: () -> Void
    let onSwitchIdentity: () -> Void

    @State private var simulateBlockedLookalike: Bool = false
    @State private var selectedAccountID: UUID?
    @State private var filledUsername: String?

    public init(
        vault: VaultController,
        onReturnHome: @escaping () -> Void,
        onSwitchIdentity: @escaping () -> Void
    ) {
        self.vault = vault
        self.onReturnHome = onReturnHome
        self.onSwitchIdentity = onSwitchIdentity
    }

    private var targetDomain: String {
        // Default to github.com if present; otherwise pick the first platform in the active vault.
        if !vault.accounts(forDomain: "github.com").isEmpty {
            return "github.com"
        }
        return vault.platformGroups().first(where: { $0.itemKind == .login && !$0.allDomains.isEmpty })?.allDomains.first ?? "github.com"
    }

    private var matchingAccounts: [LoginItem] {
        vault.accounts(forDomain: targetDomain)
    }

    private var activeSelectionID: UUID? {
        if let selectedAccountID, matchingAccounts.contains(where: { $0.id == selectedAccountID }) {
            return selectedAccountID
        }
        return matchingAccounts.first?.id
    }

    public var body: some View {
        ZStack {
            Indigo21.bg.ignoresSafeArea()

            if let filledUsername {
                filledSuccessView(username: filledUsername)
            } else {
                // Simulated Safari Login Backdrop
                VStack(spacing: 18) {
                    // Address bar + quick lookalike toggle
                    HStack(spacing: 8) {
                        HStack(spacing: 6) {
                            Image(systemName: "lock.fill")
                                .font(.system(size: 12))
                            Text(simulateBlockedLookalike ? "\(targetDomain.split(separator: ".").first ?? "github").example" : targetDomain)
                                .font(.system(size: 15, weight: .medium))
                        }
                        .foregroundStyle(simulateBlockedLookalike ? Indigo21.danger : Indigo21.ink)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(Indigo21.card, in: Capsule())

                        Button(simulateBlockedLookalike ? "返回原网站" : "试试相似网址") {
                            withAnimation { simulateBlockedLookalike.toggle() }
                        }
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(simulateBlockedLookalike ? Indigo21.ok : Indigo21.danger)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                        .background(Indigo21.card, in: Capsule())
                        .buttonStyle(.plain)
                    }
                    .padding(.horizontal, 20)
                    .padding(.top, 10)

                    VStack(spacing: 14) {
                        PlatformLogoView(domain: targetDomain, title: matchingAccounts.first?.title ?? "GitHub", size: 62)
                        Text("Sign in to \(matchingAccounts.first?.title ?? "GitHub")")
                            .font(.system(size: 22, weight: .medium))
                            .foregroundStyle(Indigo21.ink.opacity(0.65))
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Username or email address").font(.caption).foregroundStyle(Indigo21.sub)
                            RoundedRectangle(cornerRadius: 10).fill(Indigo21.card).frame(height: 38)
                                .overlay(RoundedRectangle(cornerRadius: 10).stroke(Indigo21.hint.opacity(0.5)))
                            Text("Password").font(.caption).foregroundStyle(Indigo21.sub).padding(.top, 6)
                            RoundedRectangle(cornerRadius: 10).fill(Indigo21.card).frame(height: 38)
                                .overlay(RoundedRectangle(cornerRadius: 10).stroke(Indigo21.hint.opacity(0.5)))
                        }
                    }
                    .padding(.horizontal, 28)
                    .opacity(0.45)

                    Spacer()
                }

                // Dim shade
                Color(hex: "#090F21").opacity(0.28)
                    .ignoresSafeArea()

                // Docked Keyfold AutoFill Bottom Sheet
                VStack(spacing: 0) {
                    Spacer()

                    VStack(spacing: 0) {
                        Capsule()
                            .fill(Indigo21.hint.opacity(0.75))
                            .frame(width: 38, height: 5)
                            .padding(.top, 8)
                            .padding(.bottom, 10)

                        HStack(spacing: 6) {
                            KeyfoldCompactMark(size: 24)
                            Text("Keyfold")
                                .font(.system(size: 18, weight: .semibold))
                                .foregroundStyle(Indigo21.ink)
                            Spacer()
                            Button(action: onReturnHome) {
                                Image(systemName: "xmark")
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundStyle(Indigo21.sub)
                                    .frame(width: 32, height: 32)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.bottom, 12)

                        if simulateBlockedLookalike {
                            blockedSheetContent
                        } else if !matchingAccounts.isEmpty {
                            matchedSheetContent
                        } else {
                            emptyMatchSheetContent
                        }
                    }
                    .padding(.horizontal, Indigo21.gutter)
                    .padding(.bottom, 20)
                    .background {
                        UnevenRoundedRectangle(topLeadingRadius: 32, topTrailingRadius: 32)
                            .fill(Indigo21.bg)
                            .ignoresSafeArea(edges: .bottom)
                    }
                    .shadow(color: Color.black.opacity(0.16), radius: 24, y: -8)
                }
            }
        }
    }

    private var matchedSheetContent: some View {
        VStack(spacing: 0) {
            Text("选择 \(matchingAccounts.first?.title ?? "GitHub") 账号")
                .font(.system(size: 24, weight: .bold))
                .foregroundStyle(Indigo21.ink)

            HStack(spacing: 5) {
                Image(systemName: "checkmark.shield")
                    .font(.system(size: 16, weight: .semibold))
                Text("域名安全匹配 · \(targetDomain)")
                    .font(.system(size: 15, weight: .medium))
            }
            .foregroundStyle(Indigo21.ok)
            .padding(.top, 6)
            .padding(.bottom, 18)

            ScrollView {
                GroupedCard {
                    ForEach(Array(matchingAccounts.enumerated()), id: \.element.id) { idx, acc in
                        let isPicked = acc.id == activeSelectionID
                        if idx > 0 { InsetDivider(leading: 63) }
                        Button {
                            // Temporary pick does NOT mutate default account (`README.md`).
                            selectedAccountID = acc.id
                        } label: {
                            HStack(spacing: 11) {
                                ZStack {
                                    Circle().fill(Indigo21.tint)
                                    Image(systemName: "person")
                                        .font(.system(size: 16, weight: .medium))
                                        .foregroundStyle(Indigo21.brand)
                                }
                                .frame(width: 38, height: 38)

                                VStack(alignment: .leading, spacing: 2) {
                                    if idx == 0 {
                                        Text("默认账号")
                                            .font(.system(size: 12.5, weight: .medium))
                                            .foregroundStyle(Indigo21.brand)
                                    }
                                    Text(acc.accountLabel)
                                        .font(.system(size: 15.5, weight: .semibold))
                                        .foregroundStyle(Indigo21.ink)
                                }
                                Spacer()
                                if isPicked {
                                    Image(systemName: "checkmark.circle.fill")
                                        .font(.system(size: 22))
                                        .foregroundStyle(Indigo21.brand)
                                } else {
                                    Circle().stroke(Indigo21.hint, lineWidth: 1.7).frame(width: 20, height: 20)
                                }
                            }
                            .padding(.horizontal, 14)
                            .padding(.vertical, 12)
                            .background(isPicked ? Indigo21.tint.opacity(0.45) : .clear)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .frame(maxHeight: 220)

            if let profile = vault.activeProfile {
                HStack(spacing: 7) {
                    IdentityAvatarView(glyph: profile.glyph, size: 22)
                    Text(profile.displayName)
                        .font(.system(size: 14))
                        .foregroundStyle(Indigo21.sub)
                }
                .padding(.vertical, 16)
            }

            IndigoPrimaryButton("使用 Face ID 填充", systemImage: "faceid") {
                if let picked = matchingAccounts.first(where: { $0.id == activeSelectionID }) {
                    vault.markAccountUsed(picked.id)
                    withAnimation { filledUsername = picked.username }
                }
            }
        }
    }

    private var blockedSheetContent: some View {
        VStack(spacing: 14) {
            ZStack {
                Circle().fill(Indigo21.dangerBg)
                Image(systemName: "nosign")
                    .font(.system(size: 34, weight: .semibold))
                    .foregroundStyle(Indigo21.danger)
            }
            .frame(width: 76, height: 76)

            Text("已阻止自动填充")
                .font(.system(size: 24, weight: .bold))
                .foregroundStyle(Indigo21.ink)

            Text("当前网站与保存的域名不一致，请核对网址。")
                .font(.system(size: 15))
                .foregroundStyle(Indigo21.sub)

            GroupedCard {
                HStack {
                    Text("当前网站").font(.system(size: 15)).foregroundStyle(Indigo21.sub)
                    Spacer()
                    Text("\(targetDomain.split(separator: ".").first ?? "github").example")
                        .font(.system(size: 15, weight: .bold))
                        .foregroundStyle(Indigo21.danger)
                }
                .padding(.horizontal, 16).frame(minHeight: 54)
                InsetDivider()
                HStack {
                    Text("保存的域名").font(.system(size: 15)).foregroundStyle(Indigo21.sub)
                    Spacer()
                    Text(targetDomain).font(.system(size: 15)).foregroundStyle(Indigo21.ink)
                }
                .padding(.horizontal, 16).frame(minHeight: 54)
            }

            IndigoSecondaryButton("返回原网站") {
                withAnimation { simulateBlockedLookalike = false }
            }
        }
    }

    private var emptyMatchSheetContent: some View {
        VStack(spacing: 14) {
            Text("没有匹配的登录信息")
                .font(.system(size: 22, weight: .bold))
                .foregroundStyle(Indigo21.ink)
            Text("当前身份「\(vault.activeProfile?.displayName ?? "")」没有保存 \(targetDomain) 的密码。只会列出当前身份下域名安全匹配的账号。")
                .font(.system(size: 14.5))
                .foregroundStyle(Indigo21.sub)
                .multilineTextAlignment(.center)
            IndigoSecondaryButton("切换身份", action: onSwitchIdentity)
        }
        .padding(.vertical, 10)
    }

    private func filledSuccessView(username: String) -> some View {
        VStack(spacing: 14) {
            Spacer()
            ZStack {
                Circle().fill(Indigo21.okBg)
                Image(systemName: "checkmark.circle.fill")
                    .font(.system(size: 48))
                    .foregroundStyle(Indigo21.ok)
            }
            .frame(width: 82, height: 82)
            Text("已填充至 \(targetDomain)")
                .font(.system(size: 24, weight: .bold))
                .foregroundStyle(Indigo21.ink)
            Text(username)
                .font(.system(size: 16, weight: .medium))
                .foregroundStyle(Indigo21.sub)
            Spacer()
            IndigoPrimaryButton(kfTr("app.done")) {
                filledUsername = nil
                onReturnHome()
            }
            .padding(.horizontal, Indigo21.gutter)
            .padding(.bottom, 20)
        }
    }
}
