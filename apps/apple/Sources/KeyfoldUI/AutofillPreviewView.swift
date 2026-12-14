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
        return vault.platformGroups().first?.domain ?? "github.com"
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
                VStack(spacing: KFSpace.s20) {
                    // Address bar + quick lookalike toggle
                    HStack(spacing: KFSpace.s8) {
                        HStack(spacing: KFSpace.s6) {
                            Image(systemName: "lock.fill")
                                .font(.kf(.caption))
                            Text(simulateBlockedLookalike ? "\(targetDomain.split(separator: ".").first ?? "github").example" : targetDomain)
                                .font(.kf(.callout, weight: .medium))
                        }
                        .foregroundStyle(simulateBlockedLookalike ? Indigo21.danger : Indigo21.ink)
                        .frame(maxWidth: .infinity)
                        .frame(height: KFSize.controlSm + KFSpace.s8)
                        .background(Indigo21.card, in: Capsule())

                        Button(simulateBlockedLookalike ? "正常域名" : "测钓鱼拦截") {
                            withAnimation(KFMotion.standard) { simulateBlockedLookalike.toggle() }
                        }
                        .font(.kf(.caption, weight: .semibold))
                        .foregroundStyle(simulateBlockedLookalike ? Indigo21.ok : Indigo21.danger)
                        .padding(.horizontal, KFSpace.s12)
                        .frame(height: KFSize.controlSm)
                        .background(Indigo21.card, in: Capsule())
                        .buttonStyle(.plain)
                    }
                    .padding(.horizontal, KFLayout.gutter)
                    .padding(.top, KFSpace.s12)

                    // Illustrative third-party sign-in page (not Keyfold UI) — kept deliberately muted.
                    VStack(spacing: KFSpace.s16) {
                        PlatformLogoView(domain: targetDomain, title: matchingAccounts.first?.title ?? "GitHub", size: KFSize.logoLg)
                        Text("Sign in to \(matchingAccounts.first?.title ?? "GitHub")")
                            .kfText(.title, weight: .medium)
                            .foregroundStyle(Indigo21.ink.opacity(0.65))
                        VStack(alignment: .leading, spacing: KFSpace.s8) {
                            Text("Username or email address").font(.kf(.caption)).foregroundStyle(Indigo21.sub)
                            RoundedRectangle(cornerRadius: KFRadius.sm).fill(Indigo21.card).frame(height: KFSize.controlMd)
                                .overlay(RoundedRectangle(cornerRadius: KFRadius.sm).strokeBorder(Indigo21.lineStrong, lineWidth: 1))
                            Text("Password").font(.kf(.caption)).foregroundStyle(Indigo21.sub).padding(.top, KFSpace.s6)
                            RoundedRectangle(cornerRadius: KFRadius.sm).fill(Indigo21.card).frame(height: KFSize.controlMd)
                                .overlay(RoundedRectangle(cornerRadius: KFRadius.sm).strokeBorder(Indigo21.lineStrong, lineWidth: 1))
                        }
                    }
                    .padding(.horizontal, KFSpace.s32)
                    .opacity(0.45)

                    Spacer()
                }

                // Dim shade
                Indigo21.scrim
                    .ignoresSafeArea()

                // Docked Keyfold AutoFill Bottom Sheet
                VStack(spacing: 0) {
                    Spacer()

                    VStack(spacing: 0) {
                        Capsule()
                            .fill(Indigo21.hint)
                            .frame(width: KFSpace.s40, height: KFSpace.s6)
                            .padding(.top, KFSpace.s8)
                            .padding(.bottom, KFSpace.s12)

                        HStack(spacing: KFSpace.s8) {
                            KeyfoldCompactMark(size: KFSize.avatarSm)
                            Text("Keyfold")
                                .font(.kf(.headline))
                                .foregroundStyle(Indigo21.ink)
                            Spacer()
                            KFCloseButton(action: onReturnHome)
                        }
                        .padding(.bottom, KFSpace.s16)

                        if simulateBlockedLookalike {
                            blockedSheetContent
                        } else if !matchingAccounts.isEmpty {
                            matchedSheetContent
                        } else {
                            emptyMatchSheetContent
                        }
                    }
                    .padding(.horizontal, KFLayout.gutter)
                    .padding(.bottom, KFLayout.tabBarClearance) // leave room above floating glass pill tabbar
                    .frame(maxWidth: KFLayout.contentMaxWidth)
                    .background {
                        UnevenRoundedRectangle(topLeadingRadius: KFRadius.xl, topTrailingRadius: KFRadius.xl)
                            .fill(Indigo21.bg)
                            .ignoresSafeArea(edges: .bottom)
                    }
                    .kfShadow(.e3)
                }
            }
        }
    }

    private var matchedSheetContent: some View {
        VStack(spacing: 0) {
            Text("选择 \(matchingAccounts.first?.title ?? "GitHub") 账号")
                .kfText(.title)
                .foregroundStyle(Indigo21.ink)
                .multilineTextAlignment(.center)

            HStack(spacing: KFSpace.s6) {
                Image(systemName: "checkmark.shield")
                    .font(.kf(.callout, weight: .semibold))
                Text("域名完全匹配 · \(targetDomain)")
                    .font(.kf(.callout, weight: .medium))
            }
            .foregroundStyle(Indigo21.ok)
            .padding(.top, KFSpace.s8)
            .padding(.bottom, KFSpace.s20)

            ScrollView {
                GroupedCard {
                    ForEach(Array(matchingAccounts.enumerated()), id: \.element.id) { idx, acc in
                        let isPicked = acc.id == activeSelectionID
                        if idx > 0 { InsetDivider(leadingIcon: KFSize.avatarMd) }
                        Button {
                            // Temporary pick does NOT mutate default account (`README.md`).
                            selectedAccountID = acc.id
                        } label: {
                            HStack(spacing: KFSpace.s12) {
                                KFSymbolTile(systemImage: "person", size: KFSize.avatarMd, circular: true)

                                VStack(alignment: .leading, spacing: KFSpace.s2) {
                                    if idx == 0 {
                                        Text("默认账号")
                                            .font(.kf(.caption))
                                            .foregroundStyle(Indigo21.brand)
                                    }
                                    Text(acc.username)
                                        .font(.kf(.headline))
                                        .foregroundStyle(Indigo21.ink)
                                        .lineLimit(1)
                                }
                                Spacer()
                                KFSelectionMark(isSelected: isPicked)
                            }
                            .padding(.horizontal, KFLayout.rowPaddingH)
                            .padding(.vertical, KFLayout.rowPaddingV)
                            .frame(minHeight: KFSize.listRowMin)
                            .background(isPicked ? Indigo21.tint.opacity(0.45) : .clear)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .frame(maxHeight: 220)

            if let profile = vault.activeProfile {
                HStack(spacing: KFSpace.s8) {
                    IdentityAvatarView(glyph: profile.glyph, size: KFSize.avatarSm)
                    Text(profile.displayName)
                        .font(.kf(.callout))
                        .foregroundStyle(Indigo21.sub)
                }
                .padding(.vertical, KFSpace.s16)
            }

            IndigoPrimaryButton("使用 Face ID 填充", systemImage: "faceid") {
                if let picked = matchingAccounts.first(where: { $0.id == activeSelectionID }) {
                    vault.markAccountUsed(picked.id)
                    withAnimation(KFMotion.enter) { filledUsername = picked.username }
                }
            }
        }
    }

    private var blockedSheetContent: some View {
        VStack(spacing: KFSpace.s12) {
            Image(systemName: "nosign")
                .font(.system(size: KFSize.logoSm, weight: .semibold))
                .foregroundStyle(Indigo21.danger)
                .frame(width: 76, height: 76)
                .background(Indigo21.dangerBg, in: Circle())

            Text("已阻止自动填充")
                .kfText(.title)
                .foregroundStyle(Indigo21.ink)
                .padding(.top, KFSpace.s4)

            Text("当前网站与保存的域名不一致，请核对网址。")
                .kfText(.callout)
                .foregroundStyle(Indigo21.sub)
                .multilineTextAlignment(.center)

            GroupedCard {
                HStack {
                    Text("当前网站").font(.kf(.callout)).foregroundStyle(Indigo21.sub)
                    Spacer()
                    Text("\(targetDomain.split(separator: ".").first ?? "github").example")
                        .font(.kf(.callout, weight: .semibold))
                        .foregroundStyle(Indigo21.danger)
                }
                .padding(.horizontal, KFLayout.rowPaddingH).frame(minHeight: KFSize.controlLg)
                InsetDivider()
                HStack {
                    Text("保存的域名").font(.kf(.callout)).foregroundStyle(Indigo21.sub)
                    Spacer()
                    Text(targetDomain).font(.kf(.callout, weight: .medium)).foregroundStyle(Indigo21.ink)
                }
                .padding(.horizontal, KFLayout.rowPaddingH).frame(minHeight: KFSize.controlLg)
            }
            .padding(.top, KFSpace.s4)

            IndigoSecondaryButton("返回正常域名") {
                withAnimation(KFMotion.standard) { simulateBlockedLookalike = false }
            }
            .padding(.top, KFSpace.s4)
        }
    }

    private var emptyMatchSheetContent: some View {
        VStack(spacing: KFSpace.s12) {
            Text("没有匹配的登录信息")
                .kfText(.title)
                .foregroundStyle(Indigo21.ink)
            Text("当前身份「\(vault.activeProfile?.displayName ?? "")」没有保存 \(targetDomain) 的密码。其他身份与子域名不会混入候选列表。")
                .kfText(.callout)
                .foregroundStyle(Indigo21.sub)
                .multilineTextAlignment(.center)
            IndigoSecondaryButton("切换身份", action: onSwitchIdentity)
                .padding(.top, KFSpace.s8)
        }
        .padding(.vertical, KFSpace.s12)
    }

    private func filledSuccessView(username: String) -> some View {
        VStack(spacing: KFSpace.s12) {
            Spacer()
            Image(systemName: "checkmark.circle.fill")
                .font(.system(size: KFSize.logoMd + KFSpace.s8))
                .foregroundStyle(Indigo21.ok)
                .frame(width: 80, height: 80)
                .background(Indigo21.okBg, in: Circle())
            Text("已填充至 \(targetDomain)")
                .kfText(.title)
                .foregroundStyle(Indigo21.ink)
                .padding(.top, KFSpace.s8)
            Text(username)
                .font(.kf(.body, weight: .medium))
                .foregroundStyle(Indigo21.sub)
            Spacer()
            IndigoPrimaryButton("返回保险库") {
                filledUsername = nil
                onReturnHome()
            }
            .padding(.horizontal, KFLayout.gutter)
            .padding(.bottom, KFLayout.tabBarClearance)
            .frame(maxWidth: KFLayout.contentMaxWidth)
        }
    }
}
