import KeyfoldCore
import SwiftUI

/// Unlock: fingerprint-ridge hero, the identity being unlocked, and exactly one primary action.
/// With biometrics on, Face ID is the action and the master password folds behind a text link;
/// otherwise the password field itself (with an inline submit) is the action.
public struct UnlockView: View {
    @ObservedObject var vault: VaultController
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared
    let onAddIdentity: () -> Void
    let onStartRecovery: () -> Void

    @State private var masterPassword: String = ""
    @State private var revealPassword: Bool = false
    @State private var showIdentitySwitcher: Bool = false
    @State private var usePasswordInstead: Bool = false
    @FocusState private var passwordFocused: Bool

    public init(vault: VaultController, onAddIdentity: @escaping () -> Void, onStartRecovery: @escaping () -> Void) {
        self.vault = vault
        self.onAddIdentity = onAddIdentity
        self.onStartRecovery = onStartRecovery
    }

    private var showsPasswordField: Bool {
        !vault.biometricQuickUnlockEnabled || usePasswordInstead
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

                Spacer(minLength: 8)

                KeyfoldHeroArt(iconSize: 104, height: 250)

                Text("Keyfold")
                    .font(.system(size: 34, weight: .heavy))
                    .tracking(-1)
                    .foregroundStyle(Indigo21.ink)
                    .padding(.top, 4)

                Text(kfTr("app.tagline"))
                    .font(.system(size: 16))
                    .foregroundStyle(Indigo21.sub)
                    .padding(.top, 4)

                Spacer(minLength: 24)

                if let active = vault.activeProfile {
                    IdentityCapsuleButton(profile: active) {
                        showIdentitySwitcher = true
                    }
                    .padding(.bottom, 18)

                    if vault.quickMode != 0 && !vault.biometricQuickUnlockEnabled && vault.lastErrorMessage == nil {
                        Text(kfTr("quick.expired")).font(.footnote).foregroundStyle(Indigo21.sub)
                    }
                    if showsPasswordField {
                        passwordField(canSubmit: vault.hasLocalSecretKey(for: active))
                            .transition(.move(edge: .bottom).combined(with: .opacity))
                    } else {
                        IndigoPrimaryButton(
                            vault.quickLabel,
                            systemImage: vault.quickMode == 1 ? "faceid" : "lock.open",
                            isLoading: vault.isBusy
                        ) {
                            Task {
                                let ok = await vault.unlockSelectedIdentityWithBiometry()
                                if ok { masterPassword = "" }
                            }
                        }
                    }

                    if let err = vault.lastErrorMessage {
                        Text(err)
                            .font(.system(size: 13.5))
                            .foregroundStyle(Indigo21.danger)
                            .multilineTextAlignment(.center)
                            .padding(.top, 10)
                    }

                    VStack(spacing: 0) {
                        if vault.biometricQuickUnlockEnabled {
                            Button {
                                withAnimation(.snappy) {
                                    usePasswordInstead.toggle()
                                }
                                passwordFocused = usePasswordInstead
                            } label: {
                                Text(usePasswordInstead ? vault.quickLabel : kfTr("ui.useMasterPassword"))
                                    .frame(minHeight: 40)
                            }
                        }
                        HStack(spacing: 18) {
                            Button(kfTr("auth.createNew"), action: onAddIdentity)
                            Text("·").foregroundStyle(Indigo21.hint).accessibilityHidden(true)
                            Button(kfTr("backup.restore"), action: onStartRecovery)
                        }
                        .frame(minHeight: 40)
                    }
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(Indigo21.brand)
                    .buttonStyle(.plain)
                    .padding(.top, 8)

                    lockedSyncStatus(active)
                } else {
                    Button(kfTr("auth.createNew"), action: onAddIdentity)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(Indigo21.brand)
                        .frame(minHeight: 44)
                }

                Spacer(minLength: 16)

                HStack(spacing: 5) {
                    Image(systemName: "lock")
                        .font(.system(size: 12, weight: .semibold))
                    Text(kfTr("auth.unlockSubtitle"))
                        .font(.system(size: 13))
                }
                .foregroundStyle(Indigo21.muted)
                .multilineTextAlignment(.center)
                .padding(.bottom, 14)
            }
            .padding(.horizontal, 28)
            .frame(maxWidth: 520)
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

    /// Locked-state blind sync: what arrived while locked and, for an approved Synology hub,
    /// a manual pull. Sits under the unlock links so the single primary action stays on top.
    @ViewBuilder
    private func lockedSyncStatus(_ active: IdentityProfile) -> some View {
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

    private func passwordField(canSubmit: Bool) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "key")
                .font(.system(size: 18, weight: .medium))
                .foregroundStyle(Indigo21.sub)
                .accessibilityHidden(true)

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
                        .font(.system(size: 17))
                }
            }
            .foregroundStyle(Indigo21.ink)
            .focused($passwordFocused)
            .submitLabel(.go)
            .onSubmit {
                Task { await performUnlock() }
            }

            Button {
                revealPassword.toggle()
            } label: {
                Image(systemName: revealPassword ? "eye.slash" : "eye")
                    .font(.system(size: 17, weight: .medium))
                    .foregroundStyle(Indigo21.sub)
                    .frame(width: 36, height: 44)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(revealPassword ? kfTr("app.hide") : kfTr("app.show"))

            Button {
                Task { await performUnlock() }
            } label: {
                ZStack {
                    if vault.isBusy {
                        ProgressView().tint(.white)
                    } else {
                        Image(systemName: "arrow.right")
                            .font(.system(size: 17, weight: .bold))
                            .foregroundStyle(.white)
                    }
                }
                .frame(width: 44, height: 44)
                .background(Indigo21.action, in: Circle())
                .shadow(color: Indigo21.action.opacity(0.3), radius: 8, y: 3)
                .opacity(canSubmit && !masterPassword.isEmpty ? 1 : 0.45)
            }
            .buttonStyle(.plain)
            .disabled(!canSubmit || masterPassword.isEmpty || vault.isBusy)
            .accessibilityLabel(kfTr("auth.unlockBtn"))
        }
        .padding(.leading, 18)
        .padding(.trailing, 7)
        .frame(height: 58)
        .keyfoldGlass(in: RoundedRectangle(cornerRadius: 22, style: .continuous))
    }

    private func performUnlock() async {
        let ok = await vault.unlockSelectedIdentity(masterPassword: masterPassword)
        if ok {
            masterPassword = ""
        }
    }
}
