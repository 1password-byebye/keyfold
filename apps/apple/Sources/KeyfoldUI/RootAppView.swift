import KeyfoldCore
import SwiftUI

/// Settings follows Vault. Search has its own button beside the two tabs.
public enum KeyfoldTab: Hashable, CaseIterable {
    case vault, settings, search
}

/// Top-level iOS app shell: system `TabView` (Liquid Glass on iOS 26+) and automatic Privacy Shield.
public struct KeyfoldRootView: View {
    @StateObject private var vault: VaultController
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared
    @Environment(\.scenePhase) private var scenePhase

    @AppStorage(KeyfoldAppearance.preference) private var appearance = KeyfoldAppearance.system
    @State private var openPairedSync = false
    @State private var selectedTab: KeyfoldTab = .vault
    @State private var showWelcomeOverride: Bool = false
    @State private var showCreateWizard: Bool = false
    @State private var showImportPairing: Bool = false
    @State private var showImportRecovery: Bool = false

    public init(vault: VaultController = VaultController(), initialTab: KeyfoldTab = .vault) {
        _vault = StateObject(wrappedValue: vault)
        _selectedTab = State(initialValue: initialTab)
    }

    public var body: some View {
        ZStack {
            contentView

            if vault.isPrivacyShieldActive {
                PrivacyShieldScreen {
                    vault.isPrivacyShieldActive = false
                }
                .transition(.opacity)
                .zIndex(50)
            }
        }
        .blockedWhileImporting(vault)
        .exportsBackups(of: vault)
        .sheet(isPresented: $showCreateWizard) {
            CreateIdentityWizardView(
                vault: vault,
                onCancel: { showCreateWizard = false },
                onCompleted: {
                    showCreateWizard = false
                    showWelcomeOverride = false
                    selectedTab = .vault
                }
            )
            .interactiveDismissDisabled()
        }
        .sheet(isPresented: $showImportPairing) {
            ReceiveIdentityView(vault: vault)
        }
        .sheet(isPresented: $showImportRecovery) {
            RecoveryView(vault: vault) {
                showWelcomeOverride = false
                selectedTab = .vault
            }
        }
        .preferredColorScheme(appearance.colorScheme)
        .environment(\.locale, i18n.effectiveFoundationLocale)
        .handleKeyfoldCredentialExchange(vault: vault)
        .task(id: vault.hasLANPeers ? vault.activeProfile?.id : nil) { await vault.prepareForLANSync() }
        .task(id: vault.lockedPassiveSyncKey) { await vault.prepareLockedPassiveSync() }
        .onChange(of: vault.lastPairedNotice) { _, notice in
            if notice != nil {
                showWelcomeOverride = false
                selectedTab = .settings
                openPairedSync = true
            }
        }
        .onChange(of: scenePhase) { _, newPhase in
            switch newPhase {
            case .inactive:
                if vault.isUnlocked {
                    vault.isPrivacyShieldActive = true
                }
            case .background:
                if showImportPairing {
                    vault.cancelReceivingPairing()
                    showImportPairing = false
                }
                if vault.isUnlocked || vault.isBusy {
                    vault.lockCurrentSession()
                    vault.isPrivacyShieldActive = true
                }
            case .active:
                vault.refreshBiometricQuickUnlockFlag()
                if !vault.isUnlocked {
                    vault.isPrivacyShieldActive = false
                }
            @unknown default:
                break
            }
        }
    }

    private func receiveIdentity() {
        showImportPairing = true
    }

    @ViewBuilder
    private var contentView: some View {
        if vault.profiles.isEmpty || showWelcomeOverride {
            WelcomeView(
                vault: vault,
                onCreateNew: { showCreateWizard = true },
                onStartPairing: receiveIdentity,
                onStartRecovery: { showImportRecovery = true },
                onGoUnlock: { showWelcomeOverride = false }
            )
        } else if !vault.isUnlocked {
            UnlockView(
                vault: vault,
                onAddIdentity: { showWelcomeOverride = true },
                onStartRecovery: { showImportRecovery = true }
            )
        } else {
            TabView(selection: $selectedTab) {
                Tab(kfTr("ui.tabVault"), systemImage: "key", value: KeyfoldTab.vault) {
                    VaultHomeView(
                        vault: vault,
                        onReceiveIdentity: receiveIdentity,
                        onAddNewIdentity: { showWelcomeOverride = true }
                    )
                }
                Tab(kfTr("settings.title"), systemImage: "gearshape", value: KeyfoldTab.settings) {
                    IdentitySettingsView(
                        vault: vault,
                        openSync: $openPairedSync,
                        onAddNewIdentity: { showWelcomeOverride = true },
                        onReceiveIdentity: receiveIdentity
                    )
                }
                Tab(kfTr("app.search"), systemImage: "magnifyingglass", value: KeyfoldTab.search) {
                    VaultSearchView(vault: vault)
                }
            }
            .environment(\.mobileSelection, $selectedTab)
            .id(vault.unlockSessionID)
            .tint(Indigo21.brand)
        }
    }
}

/// Privacy Shield Curtain matching `flows.js` (`screens.privacy`).
struct PrivacyShieldScreen: View {
    var preview = false
    let onReturn: () -> Void

    var body: some View {
        ZStack {
            AmbientLockBackground()

            VStack(spacing: 10) {
                Spacer()
                KeyfoldHeroArt(iconSize: 116, height: 300)
                Text("Keyfold")
                    .font(.system(size: 34, weight: .heavy))
                    .tracking(-1.2)
                    .foregroundStyle(Indigo21.ink)
                HStack(spacing: 5) {
                    Image(systemName: "lock")
                        .font(.system(size: 13, weight: .semibold))
                    Text(preview ? kfTr("settings.shield") : "保险库已锁定")
                        .font(.system(size: 15))
                }
                .foregroundStyle(Indigo21.sub)
                Spacer()
                Button(preview ? kfTr("settings.previewDone") : "返回解锁", action: onReturn)
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(Indigo21.brand)
                    .padding(.bottom, 26)
                    .buttonStyle(.plain)
            }
        }
    }
}

extension EnvironmentValues {
    @Entry var mobileSelection: Binding<KeyfoldTab>? = nil
}

extension View {
    /// Attach to the first screen in each stack so a push naturally replaces the dock.
    func mobileDock(vault: VaultController) -> some View {
        #if os(iOS)
        self.toolbar(.hidden, for: .tabBar)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                MobileDock(alerts: vault.conflicts.count + (vault.activeProfile?.missingParentHex == nil ? 0 : 1))
            }
        #else
        self
        #endif
    }
}

#if os(iOS)
private struct MobileDock: View {
    @Environment(\.mobileSelection) private var selection
    let alerts: Int

    var body: some View {
        if let selection {
            HStack(spacing: 12) {
                HStack(spacing: 0) {
                    tab(.vault, icon: "key", title: kfTr("ui.tabVault"), selection: selection)
                    tab(.settings, icon: "gearshape", title: kfTr("settings.title"), selection: selection)
                }
                .padding(5)
                .keyfoldGlass(in: Capsule())

                let active = selection.wrappedValue == .search
                Button { selection.wrappedValue = .search } label: {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 24, weight: .semibold))
                        .foregroundStyle(active ? Indigo21.brand : Indigo21.ink)
                        .frame(width: 64, height: 64)
                        .background(active ? Indigo21.tint : .clear, in: Circle())
                        .contentShape(Circle())
                        .keyfoldGlass(in: Circle(), interactive: true)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(kfTr("app.search"))
                .accessibilityAddTraits(active ? .isSelected : [])
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 5)
            .frame(maxWidth: 460)
            .frame(maxWidth: .infinity)
        }
    }

    private func tab(_ target: KeyfoldTab, icon: String, title: String, selection: Binding<KeyfoldTab>) -> some View {
        let active = selection.wrappedValue == target
        let badge = target == .settings && alerts > 0
        return Button { selection.wrappedValue = target } label: {
            VStack(spacing: 3) {
                Image(systemName: icon).font(.system(size: 21, weight: .medium))
                    .overlay(alignment: .topTrailing) {
                        if badge { Circle().fill(Indigo21.danger).frame(width: 9, height: 9).offset(x: 5, y: -2) }
                    }
                Text(title).font(.system(size: 11.5, weight: .semibold))
                    .lineLimit(1).minimumScaleFactor(0.75)
            }
            .foregroundStyle(active ? Indigo21.brand : Indigo21.ink)
            .frame(maxWidth: .infinity, minHeight: 54)
            .background(active ? Indigo21.tint : .clear, in: Capsule())
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityValue(badge ? "\(alerts)" : "")
        .accessibilityAddTraits(active ? .isSelected : [])
    }
}
#endif
