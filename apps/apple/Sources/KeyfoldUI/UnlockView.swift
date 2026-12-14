import KeyfoldCore
import SwiftUI

/// Matches `01 解锁保险库` in `docs/design/ios/previews/vault-light.png` & `vault-dark.png`.
public struct UnlockView: View {
    @ObservedObject var vault: VaultController
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared
    let onAddIdentity: () -> Void

    @State private var masterPassword: String = ""
    @State private var revealPassword: Bool = false
    @State private var showIdentitySwitcher: Bool = false

    public init(vault: VaultController, onAddIdentity: @escaping () -> Void) {
        self.vault = vault
        self.onAddIdentity = onAddIdentity
    }

    public var body: some View {
        ZStack {
            AmbientLockBackground()

            VStack(spacing: 0) {
                HStack {
                    Spacer()
                    KeyfoldLanguageMenuButton()
                }
                .padding(.top, KFSpace.s8)

                Spacer(minLength: KFSpace.s16)

                // Brand fold art with subtle etched sky waves
                ZStack {
                    EtchedWavesView(opacity: 0.075)
                        .frame(height: 220)
                    KeyfoldFoldArtwork(width: 144)
                }
                .frame(height: 156)

                Text("Keyfold")
                    .kfText(.hero)
                    .foregroundStyle(Indigo21.ink)
                    .padding(.top, KFSpace.s16)

                Text(kfTr("app.tagline"))
                    .kfText(.body)
                    .foregroundStyle(Indigo21.sub)
                    .multilineTextAlignment(.center)
                    .padding(.top, KFSpace.s8)

                if let active = vault.activeProfile {
                    IdentityCapsuleButton(profile: active) {
                        showIdentitySwitcher = true
                    }
                    .padding(.top, KFSpace.s32)
                    .padding(.bottom, KFSpace.s16)

                    // Unlock password input (`controlLg`)
                    HStack(spacing: KFSpace.s12) {
                        Image(systemName: "key")
                            .font(.system(size: KFSize.iconMd, weight: .medium))
                            .foregroundStyle(Indigo21.sub)

                        Group {
                            if revealPassword {
                                TextField(kfTr("auth.masterPasswordPlaceholder"), text: $masterPassword)
                                    .font(.kf(.body).monospaced())
                                    #if os(iOS)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    #endif
                            } else {
                                SecureField(kfTr("auth.masterPasswordPlaceholder"), text: $masterPassword)
                                    .font(.kf(.body))
                            }
                        }
                        .foregroundStyle(Indigo21.ink)
                        .onSubmit {
                            Task { await performUnlock() }
                        }

                        Button {
                            revealPassword.toggle()
                        } label: {
                            Image(systemName: revealPassword ? "eye.slash" : "eye")
                                .font(.system(size: KFSize.iconMd, weight: .medium))
                                .foregroundStyle(Indigo21.sub)
                                .frame(width: KFSize.iconButton, height: KFSize.iconButton)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.leading, KFSpace.s16)
                    .padding(.trailing, KFSpace.s4)
                    .frame(height: KFSize.controlLg)
                    .background(Indigo21.card, in: RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous)
                            .strokeBorder(Indigo21.lineStrong, lineWidth: 1)
                    )
                    .kfShadow(.e1)

                    if let err = vault.lastErrorMessage {
                        Text(err)
                            .kfText(.footnote)
                            .foregroundStyle(Indigo21.danger)
                            .multilineTextAlignment(.center)
                            .padding(.top, KFLayout.fieldGap)
                    }

                    if vault.biometricQuickUnlockEnabled {
                        IndigoPrimaryButton(
                            kfTr("autofill.unlockWithBiometry"),
                            systemImage: "faceid",
                            isLoading: vault.isBusy
                        ) {
                            Task {
                                let ok = await vault.unlockSelectedIdentityWithBiometry()
                                if ok { masterPassword = "" }
                            }
                        }
                        .padding(.top, KFSpace.s16)

                        // Biometry is the primary path; the password button steps down to secondary.
                        IndigoSecondaryButton(
                            kfTr("auth.unlockBtn"),
                            systemImage: "lock.open",
                            disabled: vault.isBusy || !vault.hasLocalSecretKey(for: active)
                        ) {
                            Task { await performUnlock() }
                        }
                        .padding(.top, KFSpace.s12)
                    } else {
                        IndigoPrimaryButton(
                            kfTr("auth.unlockBtn"),
                            systemImage: "lock.open",
                            isLoading: vault.isBusy,
                            disabled: !vault.hasLocalSecretKey(for: active)
                        ) {
                            Task { await performUnlock() }
                        }
                        .padding(.top, KFSpace.s16)
                    }
                }

                KFTextButton(kfTr("auth.createNew"), action: onAddIdentity)
                    .padding(.top, KFSpace.s16)

                Spacer(minLength: KFSpace.s24)

                HStack(spacing: KFSpace.s6) {
                    Image(systemName: "lock")
                        .font(.kf(.footnote, weight: .semibold))
                    Text("仅在本机解锁，主密码不会上传")
                        .font(.kf(.footnote))
                }
                .foregroundStyle(Indigo21.muted)
                .padding(.bottom, KFSpace.s16)
            }
            .padding(.horizontal, KFSpace.s24)
            .frame(maxWidth: KFLayout.authMaxWidth + KFSpace.s48)
            .frame(maxWidth: .infinity)
        }
        .sheet(isPresented: $showIdentitySwitcher) {
            IdentitySwitcherSheet(
                vault: vault,
                isFromUnlockScreen: true,
                onAddNewIdentity: {
                    showIdentitySwitcher = false
                    onAddIdentity()
                }
            )
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
        }
    }

    private func performUnlock() async {
        let ok = await vault.unlockSelectedIdentity(masterPassword: masterPassword)
        if ok {
            masterPassword = ""
        }
    }
}
