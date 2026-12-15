import KeyfoldCore
import SwiftUI

public enum KeyfoldTab: Int, CaseIterable {
    case vault = 0
    case sync = 1
    case autofill = 2
    case security = 3

    var title: String {
        switch self {
        case .vault: return kfTr("app.allItems")
        case .sync: return kfTr("sync.tab")
        case .autofill: return kfTr("chrome.tabSite")
        case .security: return kfTr("win.navSecurity")
        }
    }

    var symbol: String {
        switch self {
        case .vault: return "lock.rectangle.stack"
        case .sync: return "arrow.triangle.2.circlepath"
        case .autofill: return "key.viewfinder"
        case .security: return "person.crop.circle"
        }
    }
}

/// Top-level iOS App shell matching `docs/design/ios/` (21 号靛蓝) with custom floating
/// glass pill tabbar (`vault-light.png` / `vault-dark.png`) and automatic Privacy Shield.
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

    public init(vault: VaultController = VaultController()) {
        _vault = StateObject(wrappedValue: vault)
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
            ZStack(alignment: .bottom) {
                Group {
                    switch selectedTab {
                    case .vault:
                        VaultHomeView(
                            vault: vault,
                            onOpenSyncTab: { selectedTab = .sync },
                            onAddNewIdentity: { showWelcomeOverride = true }
                        )
                    case .sync:
                        SyncHubView(
                            vault: vault,
                            onAddNewIdentity: { showWelcomeOverride = true },
                            onReceiveIdentity: receiveIdentity
                        )
                    case .autofill:
                        AutofillPreviewView(
                            vault: vault,
                            onReturnHome: { selectedTab = .vault },
                            onSwitchIdentity: { showIdentitySwitcher = true }
                        )
                    case .security:
                        IdentitySettingsView(
                            vault: vault,
                            onAddNewIdentity: { showWelcomeOverride = true }
                        )
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)

                // Floating Glass Pill TabBar (`tabbar` in `screens.css`)
                FloatingGlassTabBar(selectedTab: $selectedTab)
                    .padding(.horizontal, 16)
                    .padding(.bottom, 6)
            }
        }
    }
}

private struct FloatingGlassTabBar: View {
    @Binding var selectedTab: KeyfoldTab
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared

    var body: some View {
        HStack(spacing: 4) {
            ForEach(KeyfoldTab.allCases, id: \.self) { tab in
                let isSelected = selectedTab == tab
                Button {
                    selectedTab = tab
                } label: {
                    VStack(spacing: 3) {
                        Image(systemName: tab.symbol)
                            .font(.system(size: 19, weight: isSelected ? .semibold : .regular))
                        Text(tab.title)
                            .font(.system(size: 11, weight: isSelected ? .semibold : .medium))
                    }
                    .foregroundStyle(isSelected ? Indigo21.brand : Indigo21.sub)
                    .frame(maxWidth: .infinity)
                    .frame(height: 55)
                    .background(isSelected ? Indigo21.tint : Color.clear, in: Capsule())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(5)
        .background(.ultraThinMaterial, in: Capsule())
        .background(Indigo21.card.opacity(0.62), in: Capsule())
        .overlay(Capsule().stroke(Indigo21.line.opacity(0.55), lineWidth: 0.75))
        .shadow(color: Color(hex: "#0B235B").opacity(0.11), radius: 22, y: 8)
    }
}

/// Privacy Shield Curtain matching `flows.js` (`screens.privacy`).
private struct PrivacyShieldScreen: View {
    let onReturn: () -> Void

    var body: some View {
        ZStack {
            AmbientLockBackground()
            EtchedWavesView(opacity: 0.08)

            VStack(spacing: 10) {
                Spacer()
                KeyfoldBrandIcon(width: 126)
                Text("Keyfold")
                    .font(.system(size: 32, weight: .bold))
                    .tracking(-1.0)
                    .foregroundStyle(Indigo21.ink)
                    .padding(.top, 8)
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
