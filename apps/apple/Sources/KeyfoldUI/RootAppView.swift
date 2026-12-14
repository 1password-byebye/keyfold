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
        case .sync: return kfTr("sync.lanTitle").components(separatedBy: " ").first ?? kfTr("win.navSync")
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
            NavigationStack {
                FaceToFacePairingView(vault: vault)
            }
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
        .onChange(of: scenePhase) { _, newPhase in
            switch newPhase {
            case .inactive:
                if vault.isUnlocked {
                    vault.isPrivacyShieldActive = true
                }
            case .background:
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

    @ViewBuilder
    private var contentView: some View {
        if vault.profiles.isEmpty || showWelcomeOverride {
            WelcomeView(
                vault: vault,
                onCreateNew: { showCreateWizard = true },
                onStartPairing: { showImportPairing = true },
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
                            onAddNewIdentity: { showWelcomeOverride = true }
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

                // Floating pill tab bar (spec §8)
                FloatingGlassTabBar(selectedTab: $selectedTab)
                    .padding(.horizontal, KFSpace.s16)
                    .padding(.bottom, KFSpace.s8)
            }
        }
    }
}

private struct FloatingGlassTabBar: View {
    @Binding var selectedTab: KeyfoldTab
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared

    var body: some View {
        HStack(spacing: KFSpace.s4) {
            ForEach(KeyfoldTab.allCases, id: \.self) { tab in
                let isSelected = selectedTab == tab
                Button {
                    withAnimation(KFMotion.quick) { selectedTab = tab }
                } label: {
                    VStack(spacing: KFSpace.s2) {
                        // SF Symbols at point size `iconMd` fill the `iconLg` box.
                        Image(systemName: tab.symbol)
                            .symbolVariant(isSelected ? .fill : .none)
                            .font(.system(size: KFSize.iconMd, weight: isSelected ? .semibold : .medium))
                            .frame(height: KFSize.iconLg)
                        Text(tab.title)
                            .font(.kf(.micro))
                            .lineLimit(1)
                    }
                    .foregroundStyle(isSelected ? Indigo21.brand : Indigo21.muted)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(isSelected ? Indigo21.tint : Color.clear, in: Capsule())
                    .contentShape(Capsule())
                }
                .buttonStyle(KFPressStyle())
            }
        }
        .padding(KFSpace.s6)
        .frame(height: KFLayout.tabBarHeight)
        .frame(maxWidth: KFLayout.contentMaxWidth)
        .background(Indigo21.card.opacity(0.96), in: Capsule())
        .overlay(Capsule().strokeBorder(Indigo21.line, lineWidth: KFSize.hairline))
        .kfShadow(.e2, tint: Indigo21.brandShadow)
    }
}

/// Privacy Shield Curtain matching `flows.js` (`screens.privacy`).
private struct PrivacyShieldScreen: View {
    let onReturn: () -> Void

    var body: some View {
        ZStack {
            AmbientLockBackground()
            EtchedWavesView(opacity: 0.08)

            VStack(spacing: 0) {
                Spacer()
                KeyfoldFoldArtwork(width: 128)
                Text("Keyfold")
                    .kfText(.hero)
                    .foregroundStyle(Indigo21.ink)
                    .padding(.top, KFSpace.s16)
                HStack(spacing: KFSpace.s6) {
                    Image(systemName: "lock")
                        .font(.kf(.callout, weight: .semibold))
                    Text("保险库已锁定")
                        .font(.kf(.callout))
                }
                .foregroundStyle(Indigo21.sub)
                .padding(.top, KFSpace.s8)
                Spacer()
                KFTextButton("返回解锁", style: .body, action: onReturn)
                    .padding(.bottom, KFSpace.s24)
            }
            .padding(.horizontal, KFLayout.gutter)
        }
    }
}
