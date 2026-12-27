import KeyfoldCore
import SwiftUI
#if os(iOS)
import LocalAuthentication
import UIKit
#endif

/// Settings stays in the main tab view. Each subsection pushes into this stack.
public struct IdentitySettingsView: View {
    @ObservedObject var vault: VaultController
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared
    @Binding var openSync: Bool
    let onAddNewIdentity: () -> Void
    let onReceiveIdentity: () -> Void
    @State private var showSwitcher = false
    @State private var autoFillEnabled: Bool?

    public init(vault: VaultController, openSync: Binding<Bool>, onAddNewIdentity: @escaping () -> Void,
                onReceiveIdentity: @escaping () -> Void) {
        self.vault = vault
        self._openSync = openSync
        self.onAddNewIdentity = onAddNewIdentity
        self.onReceiveIdentity = onReceiveIdentity
    }

    public var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                HStack {
                    Text(kfTr("settings.title")).font(.largeTitle.bold())
                        .foregroundStyle(Indigo21.ink).accessibilityAddTraits(.isHeader)
                    Spacer()
                    IndigoRoundButton(systemImage: "lock") { vault.lockCurrentSession() }
                        .accessibilityLabel(kfTr("app.lockNow"))
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.vertical, 9)
                .frame(maxWidth: 680)

                SettingsBody {
                    if let profile = vault.activeProfile {
                        identityCard(profile)
                        SettingsGroup(title: kfTr("settings.preferences")) {
                            MobileSettingsLink(icon: "slider.horizontal.3", title: kfTr("settings.general"),
                                         value: kfTr("settings.generalHint")) {
                                GeneralSettingsView(vault: vault)
                            }
                            InsetDivider(leading: 62)
                            MobileSettingsLink(icon: "key", title: kfTr("autofill.fillPassword"),
                                         value: autoFillEnabled.map { kfTr($0 ? "autofill.enabled" : "autofill.disabled") },
                                         valueColor: autoFillEnabled == true ? Indigo21.ok : Indigo21.sub) {
                                fillPage
                            }
                        }
                        SettingsGroup(title: kfTr("settings.syncSecurity")) {
                            Button { openSync = true } label: {
                                SettingsRow(icon: "arrow.triangle.2.circlepath", title: kfTr("win.navSyncCenter"),
                                            value: profile.syncDisplayTitle(short: true))
                            }
                            .buttonStyle(.plain)
                            InsetDivider(leading: 62)
                            MobileSettingsLink(icon: "checkmark.shield", title: kfTr("win.securityTitle"),
                                         value: vault.quickMode != 0 ? kfTr("quick.title") : kfTr("auth.masterPassword")) {
                                IdentitySecurityView(vault: vault, onReceiveIdentity: onReceiveIdentity)
                            }
                        }
                        SettingsGroup(title: kfTr("settings.data")) {
                            MobileSettingsLink(icon: "square.stack", title: kfTr("vault.manage"),
                                         value: kfTr("settings.vaultCount", ["count": "\(vault.vaults.count)"])) {
                                VaultManagerSheet(vault: vault, embedded: true)
                                    .mobileDetail(kfTr("vault.manage"), vault: vault)
                            }
                            #if os(iOS)
                            InsetDivider(leading: 62)
                            MobileSettingsLink(icon: "arrow.left.arrow.right", title: kfTr("settings.migration"),
                                         value: kfTr("settings.transfer")) {
                                MobileMigrationCenterView(vault: vault)
                                    .mobileDetail(kfTr("settings.migration"), vault: vault)
                            }
                            #endif
                        }
                    }
                }
            }
            .background(Indigo21.bg.ignoresSafeArea())
            .mobileDock(vault: vault)
            #if os(iOS)
            .toolbar(.hidden, for: .navigationBar)
            #endif
            .navigationDestination(isPresented: $openSync) {
                SyncHubView(vault: vault, onReceiveIdentity: onReceiveIdentity)
            }
            .task {
                vault.refreshBiometricQuickUnlockFlag()
                autoFillEnabled = await AutoFillIdentitySync.isSystemAutoFillEnabled()
            }
        }
        .sheet(isPresented: $showSwitcher) {
            IdentitySwitcherSheet(vault: vault, isFromUnlockScreen: false) {
                showSwitcher = false
                onAddNewIdentity()
            }
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
        }
    }

    private var fillPage: some View {
        SettingsBody {
            AutoFillSettingsCard(vault: vault)
            GroupedCard {
                MobileSettingsLink(icon: "key.viewfinder", title: kfTr("ui.autofillPreview")) {
                    AutofillPreviewScreen(vault: vault, onSwitchIdentity: { showSwitcher = true })
                        .mobileDetail(kfTr("ui.autofillPreview"), vault: vault)
                }
            }
        }
        .mobileDetail(kfTr("autofill.fillPassword"), vault: vault)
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
}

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

@MainActor var mobileDeviceName: String {
    #if os(iOS)
    UIDevice.current.model
    #else
    "Mac"
    #endif
}

var biometricName: String {
    #if os(iOS)
    let context = LAContext()
    _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    switch context.biometryType {
    case .faceID: return "Face ID"
    case .touchID: return "Touch ID"
    default: break
    }
    return kfTr("settings.biometric")
    #else
    return "Touch ID"
    #endif
}

private struct GeneralSettingsView: View {
    @ObservedObject var vault: VaultController
    @AppStorage(KeyfoldAppearance.preference) private var appearance = KeyfoldAppearance.system

    var body: some View {
        SettingsBody {
            GroupedCard {
                KeyfoldLanguageSettingsRow()
                InsetDivider(leading: 62)
                HStack(spacing: 12) {
                    KeyfoldIconTile("circle.lefthalf.filled")
                    Text(kfTr("settings.appearance")).font(.system(size: 16, weight: .medium))
                        .foregroundStyle(Indigo21.ink)
                    Spacer()
                    Picker(kfTr("settings.appearance"), selection: $appearance) {
                        Text(kfTr("lang.system")).tag(KeyfoldAppearance.system)
                        Text(kfTr("settings.light")).tag(KeyfoldAppearance.light)
                        Text(kfTr("settings.dark")).tag(KeyfoldAppearance.dark)
                    }
                    .labelsHidden().pickerStyle(.menu)
                }
                .frame(minHeight: 58)
                .padding(.horizontal, 16)
            }
            SupportLinks()
        }
        .mobileDetail(kfTr("settings.general"), vault: vault)
    }
}

struct IdentitySecurityView: View {
    @ObservedObject var vault: VaultController
    let onReceiveIdentity: () -> Void
    @State private var previewShield = false

    var body: some View {
        SettingsBody {
            if let profile = vault.activeProfile {
                DeviceUnlockSettings(vault: vault)
                SettingsGroup(title: kfTr("settings.protection")) {
                    MobileSettingsLink(
                        icon: "lock.rotation", title: kfTr("auth.changePassword"),
                        subtitle: vault.shouldReplaceMasterPassword ? kfTr("masterPassword.weakNow") : nil
                    ) {
                        ChangeMasterPasswordView(vault: vault)
                    }
                    InsetDivider(leading: 62)
                    Button { previewShield = true } label: {
                        SettingsRow(icon: "eye.slash", title: kfTr("settings.shield"))
                    }
                    .buttonStyle(.plain)
                }

                SettingsGroup(title: kfTr("settings.recovery")) {
                    NavigationLink {
                        EmergencyKitDetail(vault: vault)
                            .mobileDetail(kfTr("settings.kit"), vault: vault)
                    } label: { RecoveryCardLabel() }
                    .buttonStyle(.plain)
                }

                BackupSettings(vault: vault)

                SettingsGroup(title: kfTr("settings.devices"),
                              value: kfTr("settings.deviceCount", ["count": "\(profile.trustedPeers.count + 1)"])) {
                    MobileSettingsLink(icon: "iphone", title: mobileDeviceName, value: kfTr("settings.current")) {
                        TrustedDevicesView(vault: vault)
                    }
                    InsetDivider(leading: 62)
                    MobileSettingsLink(icon: "arrow.triangle.2.circlepath", title: kfTr(vault.hasLocalRecords ? "sync.pairTabSend" : "auth.receivePairing")) {
                        SyncHubView(vault: vault, onReceiveIdentity: onReceiveIdentity)
                    }
                }

                IndigoSecondaryButton(kfTr("app.lockNow"), systemImage: "lock") {
                    vault.lockCurrentSession()
                }
            }
        }
        .mobileDetail(kfTr("win.securityTitle"), vault: vault)
        .overlay {
            if previewShield {
                PrivacyShieldScreen(preview: true) { previewShield = false }
                    .ignoresSafeArea()
            }
        }
        #if os(iOS)
        .toolbar(previewShield ? .hidden : .visible, for: .navigationBar)
        #endif
    }
}

private struct EmergencyKitDetail: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var verifying = false
    @State private var failed = false
    @State private var payload: EmergencyKitDocumentPayload?
    @State private var feedbackMessage: String?

    var body: some View {
        SettingsBody {
            if let payload {
                EmergencyKeyCardView(profileName: payload.profileName, groups: payload.groups, highlightThirdGroup: false)
                EmergencyKitExportActionsBar(payload: payload) { feedbackMessage = $0 }
                if vault.hasEmergencyKitItemInVault() {
                    Label(kfTr("kit.storedInVaultBadge"), systemImage: "checkmark.shield.fill")
                        .font(.subheadline).foregroundStyle(Indigo21.ok)
                } else {
                    IndigoSecondaryButton(kfTr("kit.storeInVaultBtn"), systemImage: "lock.doc") {
                        do {
                            _ = try vault.saveEmergencyKitToDefaultVault()
                            feedbackMessage = kfTr("kit.storedInVaultToast")
                        } catch {
                            feedbackMessage = error.localizedDescription
                        }
                    }
                }
                if let feedbackMessage { Text(feedbackMessage).font(.footnote) }
                Text(kfTr("kit.storeInVaultSub")).font(.footnote).foregroundStyle(Indigo21.sub)
                IndigoPrimaryButton(kfTr("app.close")) { dismiss() }
            } else {
                Text(kfTr("settings.verifyHint")).foregroundStyle(Indigo21.sub)
                SecureField(kfTr("auth.masterPassword"), text: $password)
                    .textFieldStyle(.plain).padding()
                    .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 16))
                    .disabled(verifying)
                if failed { Text(kfTr("settings.verifyFailed")).foregroundStyle(Indigo21.danger) }
                IndigoPrimaryButton(kfTr("settings.verify"), systemImage: "lock",
                                    isLoading: verifying, disabled: password.isEmpty || verifying) {
                    verifying = true
                }
            }
        }
        .task(id: verifying) {
            guard verifying else { return }
            defer {
                password = ""
                verifying = false
            }
            payload = await vault.verifiedEmergencyKit(masterPassword: password)
            failed = payload == nil
        }
        .onDisappear {
            payload = nil
            password = ""
            verifying = false
        }
    }
}
