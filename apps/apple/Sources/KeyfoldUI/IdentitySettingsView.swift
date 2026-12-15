import KeyfoldCore
import SwiftUI

/// Identity & Security Tab matching `docs/design/ios/flows.js` (`screens['identity-settings']`).
public struct IdentitySettingsView: View {
    @ObservedObject var vault: VaultController
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared
    let onAddNewIdentity: () -> Void

    @State private var showSwitcher: Bool = false
    @State private var showVaultManager: Bool = false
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
                        HStack {
                            if let profile = vault.activeProfile {
                                IdentityCapsuleButton(profile: profile) { showSwitcher = true }
                            }
                            Spacer()
                            IndigoRoundButton(systemImage: "lock") { vault.lockCurrentSession() }
                        }
                        .padding(.top, 4)

                        Text(kfTr("win.securityTitle"))
                            .font(.system(size: 34, weight: .bold))
                            .tracking(-0.9)
                            .foregroundStyle(Indigo21.ink)
                            .padding(.top, 12)

                        if let profile = vault.activeProfile {
                            VStack(spacing: 8) {
                                IdentityAvatarView(glyph: profile.glyph, size: 58)
                                Text(profile.displayName)
                                    .font(.system(size: 19, weight: .semibold))
                                    .foregroundStyle(Indigo21.ink)
                                Text("同步空间 ID · \(profile.shortSpaceID)")
                                    .font(.system(size: 13.5, design: .monospaced))
                                    .foregroundStyle(Indigo21.sub)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 18)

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

                                InsetDivider(leading: 62)

                                Button {
                                    showVaultManager = true
                                } label: {
                                    settingsRow(
                                        icon: "lock.rectangle.stack",
                                        title: kfTr("vault.manage"),
                                        subtitle: kfTr("vault.countSub", ["count": "\(vault.vaults.count)"])
                                    )
                                }
                                .buttonStyle(.plain)

                                InsetDivider(leading: 62)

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

                            Text(kfTr("autofill.sectionTitle"))
                                .font(.system(size: 19, weight: .semibold))
                                .foregroundStyle(Indigo21.ink)
                                .padding(.top, 22)
                                .padding(.bottom, 12)

                            AutoFillSettingsCard(vault: vault)

                            Text("保护与恢复")
                                .font(.system(size: 19, weight: .semibold))
                                .foregroundStyle(Indigo21.ink)
                                .padding(.top, 22)
                                .padding(.bottom, 12)

                            GroupedCard {
                                NavigationLink {
                                    ChangeMasterPasswordView(vault: vault)
                                } label: {
                                    settingsRow(icon: "key", title: kfTr("auth.changePassword"), subtitle: nil)
                                }
                                .buttonStyle(.plain)

                                InsetDivider(leading: 62)

                                Button {
                                    showEmergencyGate = true
                                } label: {
                                    settingsRow(icon: "creditcard", title: kfTr("auth.emergencyKit"), subtitle: nil)
                                }
                                .buttonStyle(.plain)

                                InsetDivider(leading: 62)

                                KeyfoldLanguageSettingsRow()

                                InsetDivider(leading: 62)

                                Button {
                                    vault.isPrivacyShieldActive = true
                                } label: {
                                    settingsRow(icon: "eye.slash", title: "预览后台遮挡", subtitle: nil)
                                }
                                .buttonStyle(.plain)
                            }

                            SupportLinks().padding(.top, 12)

                            IndigoSecondaryButton(kfTr("app.lockNow"), systemImage: "lock") {
                                vault.lockCurrentSession()
                            }
                            .padding(.top, 16)
                        }
                    }
                    .padding(.horizontal, Indigo21.gutter)
                    .padding(.bottom, 114)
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
            .sheet(isPresented: $showVaultManager) {
                VaultManagerSheet(vault: vault)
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
                    vault: vault,
                    profileName: vault.activeProfile?.displayName ?? "",
                    groups: emergencyGroups
                )
                .presentationDetents([.large])
                .presentationDragIndicator(.visible)
            }
        }
    }

    private func settingsRow(icon: String, title: String, subtitle: String?) -> some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .font(.system(size: 16, weight: .medium))
                .foregroundStyle(Indigo21.brand)
                .frame(width: 34, height: 34)
                .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.system(size: 16, weight: .medium)).foregroundStyle(Indigo21.ink)
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle).font(.system(size: 13.5)).foregroundStyle(Indigo21.sub)
                }
            }
            Spacer()
            Image(systemName: "chevron.right")
                .font(.system(size: 12, weight: .bold))
                .foregroundStyle(Indigo21.hint)
        }
        .padding(.horizontal, 16)
        .frame(minHeight: 58)
        .contentShape(Rectangle())
    }
}

private struct EmergencyAuthGateSheet: View {
    let onVerified: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Text("本机身份验证").font(.system(size: 19, weight: .semibold)).foregroundStyle(Indigo21.ink)
                Spacer()
                Button { dismiss() } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(Indigo21.sub)
                        .frame(width: 32, height: 32)
                        .background(Indigo21.tray, in: Circle())
                }
                .buttonStyle(.plain)
            }

            Text("查看应急卡前，请先确认当前身份。")
                .font(.system(size: 15))
                .foregroundStyle(Indigo21.sub)

            IndigoPrimaryButton("使用 Face ID 继续", systemImage: "faceid", action: onVerified)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Indigo21.gutter)
        .padding(.top, 20)
        .background(Indigo21.bg.ignoresSafeArea())
    }
}

private struct EmergencyCardSheet: View {
    @ObservedObject var vault: VaultController
    let profileName: String
    let groups: [String]
    @Environment(\.dismiss) private var dismiss
    @State private var feedbackMessage: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    Text("离线应急卡").font(.system(size: 19, weight: .semibold)).foregroundStyle(Indigo21.ink)
                    Spacer()
                    Button { dismiss() } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(Indigo21.sub)
                            .frame(width: 32, height: 32)
                            .background(Indigo21.tray, in: Circle())
                    }
                    .buttonStyle(.plain)
                }

                EmergencyKeyCardView(profileName: profileName, groups: groups, highlightThirdGroup: false)

                if let payload = try? vault.loadEmergencyKitPayloadForActiveProfile() {
                    EmergencyKitExportActionsBar(payload: payload) { msg in
                        feedbackMessage = msg
                    }

                    if vault.hasEmergencyKitItemInVault() {
                        Label(kfTr("kit.storedInVaultBadge"), systemImage: "checkmark.shield.fill")
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(Indigo21.ok)
                    } else {
                        Button {
                            do {
                                _ = try vault.saveEmergencyKitToDefaultVault()
                                feedbackMessage = kfTr("kit.storedInVaultToast")
                            } catch {
                                feedbackMessage = error.localizedDescription
                            }
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: "lock.doc")
                                Text(kfTr("kit.storeInVaultBtn"))
                            }
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(Indigo21.brand)
                            .frame(maxWidth: .infinity)
                            .frame(height: 44)
                            .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .stroke(Indigo21.line, lineWidth: 1)
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }

                if let feedbackMessage {
                    Text(feedbackMessage)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(Indigo21.ok)
                }

                Text("请将应急卡与主密码和完整加密备份分开保存。")
                    .font(.system(size: 14))
                    .foregroundStyle(Indigo21.sub)

                IndigoPrimaryButton("完成") { dismiss() }
            }
            .padding(.horizontal, Indigo21.gutter)
            .padding(.top, 20)
            .padding(.bottom, 28)
        }
        .background(Indigo21.bg.ignoresSafeArea())
    }
}
