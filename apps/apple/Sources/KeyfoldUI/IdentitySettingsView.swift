import KeyfoldCore
import SwiftUI

/// Security tab: identity card on top, then identity & devices, AutoFill (including the
/// preview that used to be its own tab) and protection & recovery.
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
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    if let profile = vault.activeProfile {
                        identityCard(profile)
                            .padding(.top, 8)

                        sectionHeader(kfTr("ui.sectionIdentityDevices"))
                        GroupedCard {
                            Button {
                                showSwitcher = true
                            } label: {
                                settingsRow(icon: "person.2", title: "本机身份", value: "\(vault.profiles.count)")
                            }
                            .buttonStyle(.plain)

                            InsetDivider(leading: 62)

                            Button {
                                showVaultManager = true
                            } label: {
                                settingsRow(
                                    icon: "square.stack",
                                    title: kfTr("vault.manage"),
                                    value: kfTr("vault.countSub", ["count": "\(vault.vaults.count)"])
                                )
                            }
                            .buttonStyle(.plain)

                            InsetDivider(leading: 62)

                            NavigationLink {
                                TrustedDevicesView(vault: vault)
                            } label: {
                                settingsRow(
                                    icon: "laptopcomputer.and.iphone",
                                    title: "已授权设备",
                                    value: "\(profile.trustedPeers.count + 1)"
                                )
                            }
                            .buttonStyle(.plain)
                        }

                        sectionHeader(kfTr("autofill.sectionTitle"))
                        AutoFillSettingsCard(vault: vault)
                        GroupedCard {
                            NavigationLink {
                                AutofillPreviewScreen(vault: vault, onSwitchIdentity: { showSwitcher = true })
                            } label: {
                                settingsRow(icon: "key.viewfinder", title: kfTr("ui.autofillPreview"), value: nil)
                            }
                            .buttonStyle(.plain)

                            #if os(iOS)
                            InsetDivider(leading: 62)
                            NavigationLink {
                                MobileMigrationCenterView(vault: vault)
                            } label: {
                                settingsRow(icon: "arrow.left.arrow.right.circle", title: kfTr("migrate.navTitle"), value: kfTr("passkey.badge"))
                            }
                            .buttonStyle(.plain)
                            #endif
                        }
                        .padding(.top, 10)

                        sectionHeader("保护与恢复")
                        GroupedCard {
                            NavigationLink {
                                ChangeMasterPasswordView(vault: vault)
                            } label: {
                                settingsRow(icon: "lock.rotation", title: kfTr("auth.changePassword"), value: nil)
                            }
                            .buttonStyle(.plain)

                            InsetDivider(leading: 62)

                            Button {
                                showEmergencyGate = true
                            } label: {
                                settingsRow(icon: "doc.text", title: kfTr("auth.emergencyKit"), value: nil)
                            }
                            .buttonStyle(.plain)

                            InsetDivider(leading: 62)

                            Button {
                                vault.isPrivacyShieldActive = true
                            } label: {
                                settingsRow(icon: "eye.slash", title: "预览后台遮挡", value: nil)
                            }
                            .buttonStyle(.plain)

                            InsetDivider(leading: 62)

                            KeyfoldLanguageSettingsRow()
                        }

                        IndigoSecondaryButton(kfTr("app.lockNow"), systemImage: "lock") {
                            vault.lockCurrentSession()
                        }
                        .padding(.top, 24)

                        SupportLinks().padding(.top, 8)
                    }
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.bottom, 28)
            }
            .background(Indigo21.bg.ignoresSafeArea())
            .navigationTitle(kfTr("ui.tabSecurity"))
            #if os(iOS)
            .navigationBarTitleDisplayMode(.large)
            #endif
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        vault.lockCurrentSession()
                    } label: {
                        Image(systemName: "lock")
                    }
                    .accessibilityLabel(kfTr("app.lockNow"))
                }
            }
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

    private func identityCard(_ profile: IdentityProfile) -> some View {
        HStack(spacing: 14) {
            IdentityAvatarView(glyph: profile.glyph, size: 58)
            VStack(alignment: .leading, spacing: 3) {
                Text(profile.displayName)
                    .font(.system(size: 20, weight: .bold))
                    .foregroundStyle(Indigo21.ink)
                    .lineLimit(1)
                Text(profile.shortSpaceID)
                    .font(.system(size: 13, design: .monospaced))
                    .foregroundStyle(Indigo21.sub)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                    .accessibilityLabel("\(kfTr("ui.syncSpaceID")) \(profile.shortSpaceID)")
            }
            Spacer(minLength: 8)
            Button {
                showSwitcher = true
            } label: {
                Text(kfTr("auth.switchIdentity"))
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(Indigo21.brand)
                    .padding(.horizontal, 12)
                    .frame(height: 32)
                    .background(Indigo21.tint, in: Capsule())
            }
            .buttonStyle(.plain)
        }
        .padding(16)
        .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 24, style: .continuous))
        .shadow(color: Indigo21.brandShadow.opacity(0.04), radius: 8, y: 2)
    }

    private func sectionHeader(_ title: String) -> some View {
        Text(title)
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(Indigo21.sub)
            .padding(.horizontal, 6)
            .padding(.top, 26)
            .padding(.bottom, 8)
    }

    private func settingsRow(icon: String, title: String, value: String?) -> some View {
        HStack(spacing: 12) {
            KeyfoldIconTile(icon)
            Text(title)
                .font(.system(size: 16.5, weight: .medium))
                .foregroundStyle(Indigo21.ink)
                .lineLimit(1)
            Spacer(minLength: 8)
            if let value, !value.isEmpty {
                Text(value)
                    .font(.system(size: 15))
                    .foregroundStyle(Indigo21.sub)
                    .lineLimit(1)
            }
            Image(systemName: "chevron.right")
                .font(.system(size: 12, weight: .bold))
                .foregroundStyle(Indigo21.hint)
        }
        .padding(.horizontal, 16)
        .frame(minHeight: 56)
        .contentShape(Rectangle())
    }
}

/// AutoFill preview pushed from the Security tab; "back to home" simply pops.
private struct AutofillPreviewScreen: View {
    @ObservedObject var vault: VaultController
    let onSwitchIdentity: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        AutofillPreviewView(vault: vault, onReturnHome: { dismiss() }, onSwitchIdentity: onSwitchIdentity)
            .navigationTitle(kfTr("ui.autofillPreview"))
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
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
