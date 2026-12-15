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
                .padding(.top, 8)

                Spacer(minLength: 16)

                // Brand icon with subtle etched sky waves
                ZStack {
                    EtchedWavesView(opacity: 0.075)
                        .frame(height: 220)
                    KeyfoldBrandIcon(width: 146)
                }
                .frame(height: 158)

                Text("Keyfold")
                    .font(.system(size: 41, weight: .bold))
                    .tracking(-1.5)
                    .foregroundStyle(Indigo21.ink)
                    .padding(.top, 10)

                Text(kfTr("app.tagline"))
                    .font(.system(size: 16))
                    .foregroundStyle(Indigo21.sub)
                    .padding(.top, 6)

                if let active = vault.activeProfile {
                    IdentityCapsuleButton(profile: active) {
                        showIdentitySwitcher = true
                    }
                    .padding(.top, 44)
                    .padding(.bottom, 20)

                    // Glass unlock password input (`unlock-input`)
                    HStack(spacing: 12) {
                        Image(systemName: "key")
                            .font(.system(size: 19, weight: .medium))
                            .foregroundStyle(Indigo21.sub)

                        Group {
                            if revealPassword {
                                TextField(kfTr("auth.masterPasswordPlaceholder"), text: $masterPassword)
                                    .font(.system(size: 16, design: .monospaced))
                                    #if os(iOS)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    #endif
                            } else {
                                SecureField(kfTr("auth.masterPasswordPlaceholder"), text: $masterPassword)
                                    .font(.system(size: 18))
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
                                .font(.system(size: 18, weight: .medium))
                                .foregroundStyle(Indigo21.sub)
                                .frame(width: 36, height: 36)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.leading, 19)
                    .padding(.trailing, 10)
                    .frame(height: 57)
                    .background(Indigo21.card.opacity(0.92), in: RoundedRectangle(cornerRadius: 19, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 19, style: .continuous)
                            .stroke(Indigo21.line.opacity(0.75), lineWidth: 0.8)
                    )
                    .shadow(color: Color.black.opacity(0.05), radius: 10, y: 3)

                    if let err = vault.lastErrorMessage {
                        Text(err)
                            .font(.system(size: 13.5))
                            .foregroundStyle(Indigo21.danger)
                            .multilineTextAlignment(.center)
                            .padding(.top, 10)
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
                        .padding(.top, 16)
                    }

                    IndigoPrimaryButton(
                        kfTr("auth.unlockBtn"),
                        systemImage: "lock.open",
                        isLoading: vault.isBusy,
                        disabled: !vault.hasLocalSecretKey(for: active)
                    ) {
                        Task { await performUnlock() }
                    }
                    .padding(.top, vault.biometricQuickUnlockEnabled ? 10 : 16)

                    if active.syncWhileLocked && (active.unverifiedLockedObjectCount > 0 || !active.trustedPeers.isEmpty || active.synologyHub?.isApprovedByDSM == true) {
                        VStack(spacing: 8) {
                            HStack(spacing: 6) {
                                Image(systemName: active.unverifiedLockedObjectCount > 0 ? "arrow.down.circle.fill" : "lock.shield")
                                    .font(.system(size: 13, weight: .semibold))
                                Text(
                                    active.unverifiedLockedObjectCount > 0
                                        ? kfTr("sync.lockedWaitingBadge", ["count": String(active.unverifiedLockedObjectCount)])
                                        : kfTr("sync.lockedStandby")
                                )
                                .font(.system(size: 12.5, weight: .medium))
                            }
                            .foregroundStyle(active.unverifiedLockedObjectCount > 0 ? Indigo21.ok : Indigo21.brand)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background((active.unverifiedLockedObjectCount > 0 ? Indigo21.okBg : Indigo21.tint), in: Capsule())

                            if active.synologyHub?.isApprovedByDSM == true {
                                Button {
                                    Task { _ = await vault.syncSynologyHubWhileLocked(profileID: active.id) }
                                } label: {
                                    HStack(spacing: 5) {
                                        if vault.isSyncing {
                                            ProgressView().controlSize(.mini)
                                        } else {
                                            Image(systemName: "arrow.triangle.2.circlepath")
                                                .font(.system(size: 12, weight: .semibold))
                                        }
                                        Text(kfTr("sync.lockedSyncHubBtn"))
                                            .font(.system(size: 13, weight: .semibold))
                                    }
                                    .foregroundStyle(Indigo21.brand)
                                }
                                .buttonStyle(.plain)
                                .disabled(vault.isSyncing)
                            }

                            if let notice = vault.lockedSyncNotice {
                                Text(notice)
                                    .font(.system(size: 12))
                                    .foregroundStyle(Indigo21.sub)
                                    .multilineTextAlignment(.center)
                            }
                        }
                        .padding(.top, 14)
                    }
                }

                Button(kfTr("auth.createNew"), action: onAddIdentity)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(Indigo21.brand)
                    .padding(.top, 18)

                Spacer(minLength: 24)

                HStack(spacing: 5) {
                    Image(systemName: "lock")
                        .font(.system(size: 12, weight: .semibold))
                    Text(kfTr("auth.unlockSubtitle"))
                        .font(.system(size: 13))
                }
                .foregroundStyle(Indigo21.muted)
                .padding(.bottom, 14)
            }
            .padding(.horizontal, 30)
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
