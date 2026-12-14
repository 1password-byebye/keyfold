import KeyfoldCore
import SwiftUI

/// Identity & Security Tab matching `docs/design/ios/flows.js` (`screens['identity-settings']`).
public struct IdentitySettingsView: View {
    @ObservedObject var vault: VaultController
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared
    let onAddNewIdentity: () -> Void

    @State private var showSwitcher: Bool = false
    @State private var showEmergencyGate: Bool = false
    @State private var emergencyGroups: [String] = []
    @State private var showEmergencyCard: Bool = false

    public init(vault: VaultController, onAddNewIdentity: @escaping () -> Void) {
        self.vault = vault
        self.onAddNewIdentity = onAddNewIdentity
    }

    public var body: some View {
        NavigationStack {
            ZStack {
                Indigo21.bg.ignoresSafeArea()

                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        HStack(spacing: KFLayout.inlineGap) {
                            if let profile = vault.activeProfile {
                                IdentityCapsuleButton(profile: profile) { showSwitcher = true }
                            }
                            Spacer()
                            IndigoRoundButton(systemImage: "lock") { vault.lockCurrentSession() }
                        }
                        .padding(.top, KFSpace.s4)

                        Text(kfTr("win.securityTitle"))
                            .kfText(.largeTitle)
                            .foregroundStyle(Indigo21.ink)
                            .padding(.top, KFSpace.s16)

                        if let profile = vault.activeProfile {
                            VStack(spacing: KFSpace.s8) {
                                IdentityAvatarView(glyph: profile.glyph, size: KFSize.logoLg)
                                Text(profile.displayName)
                                    .kfText(.section)
                                    .foregroundStyle(Indigo21.ink)
                                Text("第 \(profile.keyGeneration) 代密钥 · \(profile.shortSpaceID)")
                                    .font(.kf(.footnote).monospaced())
                                    .foregroundStyle(Indigo21.sub)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.top, KFSpace.s24)
                            .padding(.bottom, KFSpace.s24)

                            GroupedCard {
                                Button {
                                    showSwitcher = true
                                } label: {
                                    settingsRow(
                                        icon: "person.crop.circle",
                                        title: "管理本机身份",
                                        subtitle: "\(vault.profiles.count) 个独立身份"
                                    )
                                }
                                .buttonStyle(.plain)

                                InsetDivider(leadingIcon: KFSize.logoSm)

                                NavigationLink {
                                    TrustedDevicesView(vault: vault)
                                } label: {
                                    settingsRow(
                                        icon: "laptopcomputer",
                                        title: "已授权设备",
                                        subtitle: profile.trustedPeers.isEmpty ? "此 iPhone" : "iPhone、\(profile.trustedPeers[0].name)"
                                    )
                                }
                                .buttonStyle(.plain)
                            }

                            KFSectionHeader(kfTr("autofill.sectionTitle"))
                                .padding(.top, KFLayout.sectionGap)
                                .padding(.bottom, KFLayout.sectionHeaderGap)

                            AutoFillSettingsCard(vault: vault)

                            KFSectionHeader("保护与恢复")
                                .padding(.top, KFLayout.sectionGap)
                                .padding(.bottom, KFLayout.sectionHeaderGap)

                            GroupedCard {
                                NavigationLink {
                                    ChangeMasterPasswordView(vault: vault)
                                } label: {
                                    settingsRow(icon: "key", title: kfTr("auth.changePassword"), subtitle: nil)
                                }
                                .buttonStyle(.plain)

                                InsetDivider(leadingIcon: KFSize.logoSm)

                                Button {
                                    showEmergencyGate = true
                                } label: {
                                    settingsRow(icon: "creditcard", title: kfTr("auth.emergencyKit"), subtitle: nil)
                                }
                                .buttonStyle(.plain)

                                InsetDivider(leadingIcon: KFSize.logoSm)

                                KeyfoldLanguageSettingsRow()

                                InsetDivider(leadingIcon: KFSize.logoSm)

                                Button {
                                    vault.isPrivacyShieldActive = true
                                } label: {
                                    settingsRow(icon: "eye.slash", title: "预览后台遮挡", subtitle: nil)
                                }
                                .buttonStyle(.plain)
                            }

                            SupportLinks().padding(.top, KFLayout.stackGap)

                            IndigoSecondaryButton(kfTr("app.lockNow"), systemImage: "lock") {
                                vault.lockCurrentSession()
                            }
                            .padding(.top, KFLayout.sectionGap)
                        }
                    }
                    .padding(.horizontal, KFLayout.gutter)
                    .padding(.bottom, KFLayout.tabBarClearance)
                    .frame(maxWidth: KFLayout.contentMaxWidth)
                    .frame(maxWidth: .infinity)
                }
            }
            #if os(iOS)
            .toolbar(.hidden, for: .navigationBar)
            #endif
            .sheet(isPresented: $showSwitcher) {
                IdentitySwitcherSheet(
                    vault: vault,
                    isFromUnlockScreen: false,
                    onAddNewIdentity: {
                        showSwitcher = false
                        onAddNewIdentity()
                    }
                )
                .presentationDetents([.medium, .large])
                .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $showEmergencyGate) {
                EmergencyAuthGateSheet {
                    showEmergencyGate = false
                    if let groups = try? vault.loadEmergencyKitGroupsForActiveProfile() {
                        emergencyGroups = groups
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) {
                            showEmergencyCard = true
                        }
                    }
                }
                .presentationDetents([.height(260)])
                .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $showEmergencyCard) {
                EmergencyCardSheet(
                    profileName: vault.activeProfile?.displayName ?? "",
                    groups: emergencyGroups
                )
                .presentationDetents([.large])
                .presentationDragIndicator(.visible)
            }
        }
    }

    private func settingsRow(icon: String, title: String, subtitle: String?) -> some View {
        HStack(spacing: KFSpace.s12) {
            KFSymbolTile(systemImage: icon)
            VStack(alignment: .leading, spacing: KFSpace.s2) {
                Text(title).font(.kf(.body, weight: .medium)).foregroundStyle(Indigo21.ink)
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle).font(.kf(.footnote)).foregroundStyle(Indigo21.sub)
                }
            }
            Spacer()
            Image(systemName: "chevron.right")
                .font(.kf(.footnote, weight: .semibold))
                .foregroundStyle(Indigo21.hint)
        }
        .padding(.horizontal, KFLayout.rowPaddingH)
        .padding(.vertical, KFLayout.rowPaddingV)
        .frame(minHeight: KFSize.listRowMin)
        .contentShape(Rectangle())
    }
}

private struct EmergencyAuthGateSheet: View {
    let onVerified: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: KFLayout.formGap) {
            KFSheetHeader("本机身份验证", subtitle: "查看应急卡前，请先确认当前身份。", onClose: { dismiss() })

            IndigoPrimaryButton("使用 Face ID 继续", systemImage: "faceid", action: onVerified)
                .padding(.top, KFSpace.s8)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, KFLayout.gutter)
        .padding(.top, KFSpace.s20)
        .background(Indigo21.bg.ignoresSafeArea())
    }
}

private struct EmergencyCardSheet: View {
    let profileName: String
    let groups: [String]
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: KFLayout.formGap) {
            KFSheetHeader("离线应急卡", onClose: { dismiss() })

            EmergencyKeyCardView(profileName: profileName, groups: groups, highlightThirdGroup: false)

            Text("请将应急卡与主密码和完整加密备份分开保存。")
                .kfText(.footnote)
                .foregroundStyle(Indigo21.sub)

            IndigoPrimaryButton("完成") { dismiss() }
                .padding(.top, KFSpace.s8)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, KFLayout.gutter)
        .padding(.top, KFSpace.s20)
        .background(Indigo21.bg.ignoresSafeArea())
    }
}
