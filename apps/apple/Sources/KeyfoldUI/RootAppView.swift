import KeyfoldCore
import SwiftUI

/// Top-level tabs. AutoFill preview lives under Security; search is the system search tab,
/// which iOS 26 and later shows as a separate glass button beside the tab bar.
public enum KeyfoldTab: Hashable, CaseIterable {
    case vault
    case sync
    case security
    case search

    var title: String {
        switch self {
        case .vault: return kfTr("ui.tabVault")
        case .sync: return kfTr("sync.tab")
        case .security: return kfTr("ui.tabSecurity")
        case .search: return kfTr("app.search")
        }
    }

    var symbol: String {
        switch self {
        case .vault: return "key"
        case .sync: return "arrow.triangle.2.circlepath"
        case .security: return "lock.shield"
        case .search: return "magnifyingglass"
        }
    }
}

/// Top-level iOS app shell: system `TabView` (Liquid Glass on iOS 26+) and automatic Privacy Shield.
public struct KeyfoldRootView: View {
    @StateObject private var vault: VaultController
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared
    @Environment(\.scenePhase) private var scenePhase

    @State private var selectedTab: KeyfoldTab = .vault
    @State private var showWelcomeOverride: Bool = false
    @State private var showCreateWizard: Bool = false
    @State private var showImportPairing: Bool = false
    @State private var showImportRecovery: Bool = false
    @State private var showIdentitySwitcher: Bool = false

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
            RecoveryView(vault: vault)
        }
        .sheet(isPresented: $showIdentitySwitcher) {
            IdentitySwitcherSheet(
                vault: vault,
                isFromUnlockScreen: false,
                onAddNewIdentity: {
                    showIdentitySwitcher = false
                    showWelcomeOverride = true
                }
            )
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
        }
        .environment(\.locale, i18n.effectiveFoundationLocale)
        .handleKeyfoldCredentialExchange(vault: vault)
        .task(id: vault.hasLANPeers ? vault.activeProfile?.id : nil) { await vault.prepareForLANSync() }
        .task(id: vault.lockedPassiveSyncKey) { await vault.prepareLockedPassiveSync() }
        .onChange(of: vault.lastPairedNotice) { _, notice in
            if notice != nil {
                showWelcomeOverride = false
                selectedTab = .sync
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
                if vault.isUnlocked {
                    vault.lockCurrentSession()
                    vault.isPrivacyShieldActive = true
                }
            case .active:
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
                onAddIdentity: { showWelcomeOverride = true }
            )
        } else {
            TabView(selection: $selectedTab) {
                Tab(KeyfoldTab.vault.title, systemImage: KeyfoldTab.vault.symbol, value: KeyfoldTab.vault) {
                    VaultHomeView(
                        vault: vault,
                        onOpenSyncTab: { selectedTab = .sync },
                        onAddNewIdentity: { showWelcomeOverride = true }
                    )
                }
                Tab(KeyfoldTab.sync.title, systemImage: KeyfoldTab.sync.symbol, value: KeyfoldTab.sync) {
                    SyncHubView(
                        vault: vault,
                        onAddNewIdentity: { showWelcomeOverride = true },
                        onReceiveIdentity: receiveIdentity
                    )
                }
                Tab(KeyfoldTab.security.title, systemImage: KeyfoldTab.security.symbol, value: KeyfoldTab.security) {
                    IdentitySettingsView(
                        vault: vault,
                        onAddNewIdentity: { showWelcomeOverride = true }
                    )
                }
                Tab(value: KeyfoldTab.search, role: .search) {
                    VaultSearchView(vault: vault)
                }
            }
            .tint(Indigo21.brand)
        }
    }
}

/// Privacy Shield Curtain matching `flows.js` (`screens.privacy`).
private struct PrivacyShieldScreen: View {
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
                    Text("保险库已锁定")
                        .font(.system(size: 15))
                }
                .foregroundStyle(Indigo21.sub)
                Spacer()
                Button("返回解锁", action: onReturn)
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(Indigo21.brand)
                    .padding(.bottom, 26)
                    .buttonStyle(.plain)
            }
        }
    }
}
