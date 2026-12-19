#if os(macOS)
import AppKit
import Combine
import KeyfoldCore
import SwiftUI

public enum MacSidebarItem: Hashable, Sendable {
    case allPlatforms
    case favorites
    case multiAccount
    case vault(UUID)
    case logins
    case apiCredentials
    case servers
    case databases
    case secureNotes
    case archive
    case recentlyDeleted
    case conflicts
    case syncCenter
    case browserExtension
    case cliAgent
    case migration
    case identitySecurity
}

/// Native macOS 3-column desktop shell styled strictly in Indigo 21 (`docs/design/ios/`),
/// backed by the shared Rust `keyfold-crypto` + `keyfold-sync` core, Bonjour LAN direct sync,
/// Synology/Self-hosted `keyfold-syncd` sync, and a side-by-side 2-parent conflict merge workbench.
public struct KeyfoldMacRootView: View {
    @ObservedObject var vault: VaultController
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared

    @State private var sidebarSelection: MacSidebarItem? = .allPlatforms
    @State private var extensionBrowser = MacExtensionBrowser.preferred
    @State private var selectedDomain: String?
    @State private var selectedAccountID: UUID?
    @State private var selectedArchivedID: UUID?
    @State private var selectedDeletedID: UUID?
    @State private var searchText: String = ""
    @State private var sortOrder: VaultSortOrder = .recent

    @State private var pendingMoveToTrashItem: LoginItem?
    @State private var pendingPermanentDeleteItem: LoginItem?
    @State private var showEmptyTrashConfirm: Bool = false

    @State private var showCreateWizard: Bool = false
    @State private var showReceiveIdentity = false
    @State private var showAuthorizeDevice = false
    @State private var showRecoverySheet: Bool = false
    @State private var showAddLoginSheet: Bool = false
    @State private var addToPlatformTarget: (title: String, domains: [String])?
    @State private var editingAccount: LoginItem?
    @State private var showCreateVaultSheet: Bool = false
    @State private var editingVault: VaultRecord?
    @State private var deletingVault: VaultRecord?
    @State private var showChangePasswordSheet: Bool = false
    @State private var showEmergencyKitSheet: Bool = false
    @State private var showSynologyBindSheet: Bool = false
    @State private var toastMessage: String?
    @ObservedObject private var browserBridge = MacBrowserBridge.shared
    @State private var browserPrompt: MacBrowserBridge.Prompt?
    @ObservedObject private var cliBridge = MacCLIBridge.shared
    @State private var cliPrompt: CLIApprovalPrompt?

    public init(vault: VaultController) {
        self.vault = vault
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            Group {
                if vault.profiles.isEmpty {
                    macWelcomeScreen
                } else if !vault.isUnlocked {
                    macUnlockScreen
                } else {
                    macWorkspaceSplitView
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            if let toastMessage {
                DesignToastBanner(toastMessage)
                    .padding(.bottom, 22)
            }
        }
        .background(Indigo21.bg)
        .blockedWhileImporting(vault)
        .environment(\.locale, i18n.effectiveFoundationLocale)
        .onAppear {
            browserBridge.start(vault, origins: MacExtensionRegistration.allowedOrigins)
            cliBridge.start(vault)
        }
        .onChange(of: vault.isUnlocked) { _, unlocked in
            if !unlocked {
                browserBridge.invalidate()
                cliBridge.invalidateAllOnLockOrSleep()
            }
        }
        .onChange(of: vault.selectedProfileID) { _, _ in
            cliBridge.invalidateAllOnLockOrSleep()
        }
        .onReceive(browserBridge.$pending) { browserPrompt = $0 }
        .onReceive(cliBridge.$pendingApproval) { cliPrompt = $0 }
        .sheet(item: $browserPrompt) { prompt in
            MacBrowserPrompt(prompt: prompt) { allow in
                do { try browserBridge.decide(prompt, allow: allow) }
                catch { showToast(kfTr("extension.registerFailed")) }
            }
        }
        .sheet(item: $cliPrompt) { prompt in
            MacCLIApprovalSheet(prompt: prompt, bridge: cliBridge)
        }
        .sheet(isPresented: $showCreateWizard) {
            CreateIdentityWizardView(
                vault: vault,
                onCancel: { showCreateWizard = false },
                onCompleted: {
                    showCreateWizard = false
                    sidebarSelection = .allPlatforms
                    showToast(kfTr("auth.created"))
                }
            )
            .frame(minWidth: 520, minHeight: 620)
        }
        .sheet(isPresented: $showReceiveIdentity) {
            ReceiveIdentityView(vault: vault)
        }
        .sheet(isPresented: $showAuthorizeDevice) {
            AuthorizeDeviceView(vault: vault)
        }
        .sheet(isPresented: $showRecoverySheet) {
            RecoveryView(vault: vault)
                .frame(minWidth: 520, minHeight: 600)
        }
        .sheet(isPresented: $showAddLoginSheet) {
            AddLoginItemView(vault: vault, mode: .newLogin, initialVaultID: selectedVaultFilterID)
                .frame(minWidth: 540, minHeight: 640)
        }
        .sheet(isPresented: $showCreateVaultSheet) {
            VaultEditorSheet(vault: vault) { created in
                sidebarSelection = .vault(created.id)
                showToast(kfTr("vault.createdToast", ["name": created.name]))
            }
            .frame(minWidth: 480, minHeight: 560)
        }
        .sheet(item: $editingVault) { target in
            VaultEditorSheet(vault: vault, editingVault: target) { updated in
                showToast(kfTr("vault.updatedToast", ["name": updated.name]))
            }
            .frame(minWidth: 480, minHeight: 560)
        }
        .sheet(item: $deletingVault) { target in
            DeleteVaultSheet(vault: vault, targetVault: target) { deletedName in
                if case .vault(target.id) = sidebarSelection {
                    sidebarSelection = .allPlatforms
                }
                showToast(kfTr("vault.deletedToast", ["name": deletedName]))
            }
            .frame(minWidth: 480, minHeight: 420)
        }
        .sheet(isPresented: Binding(
            get: { addToPlatformTarget != nil },
            set: { if !$0 { addToPlatformTarget = nil } }
        )) {
            if let target = addToPlatformTarget {
                AddLoginItemView(vault: vault, mode: .addToPlatform(title: target.title, domains: target.domains))
                    .frame(minWidth: 540, minHeight: 640)
            }
        }
        .sheet(item: $editingAccount) { item in
            AddLoginItemView(vault: vault, mode: .editAccount(item))
                .frame(minWidth: 540, minHeight: 640)
        }
        .sheet(isPresented: $showChangePasswordSheet) {
            ChangeMasterPasswordView(vault: vault)
                .frame(minWidth: 500, minHeight: 540)
        }
        .sheet(isPresented: $showEmergencyKitSheet) {
            MacEmergencyKitSheet(vault: vault)
                .frame(minWidth: 520, minHeight: 460)
        }
        .sheet(isPresented: $showSynologyBindSheet) {
            NavigationStack {
                SynologyBindView(vault: vault)
            }
            .frame(minWidth: 520, minHeight: 620)
        }
        .onReceive(NotificationCenter.default.publisher(for: .keyfoldMacNewLogin)) { _ in
            if vault.isUnlocked { showAddLoginSheet = true }
        }
        .onReceive(NotificationCenter.default.publisher(for: .keyfoldMacSyncNow)) { _ in
            guard vault.isUnlocked else { return }
            sidebarSelection = .syncCenter
            if vault.activeProfile?.synologyHub?.isApprovedByDSM == true {
                Task { await vault.runSynologyAsyncSync() }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: .keyfoldMacCreateIdentity)) { _ in
            showCreateWizard = true
        }
        .onReceive(NotificationCenter.default.publisher(for: .keyfoldMacOpenMigration)) { _ in
            if vault.isUnlocked { sidebarSelection = .migration }
        }
        .handleKeyfoldCredentialExchange(vault: vault)
        .task(id: vault.hasLANPeers ? vault.activeProfile?.id : nil) { await vault.prepareForLANSync() }
        .task(id: vault.lockedPassiveSyncKey) { await vault.prepareLockedPassiveSync() }
        .onChange(of: vault.lastPairedNotice) { _, notice in
            if notice != nil {
                unlockPassword = ""
                sidebarSelection = .syncCenter
            }
        }
        .onChange(of: sidebarSelection) { _, next in
            if case let .vault(vid) = next {
                vault.selectedVaultID = vid
            } else {
                vault.selectedVaultID = nil
            }
        }
        .alert(
            kfTr("item.moveToTrashTitle"),
            isPresented: Binding(
                get: { pendingMoveToTrashItem != nil },
                set: { if !$0 { pendingMoveToTrashItem = nil } }
            ),
            presenting: pendingMoveToTrashItem
        ) { target in
            Button(kfTr("item.moveToTrashConfirm"), role: .destructive) {
                do {
                    try vault.deleteItem(target.id)
                    if selectedAccountID == target.id { selectedAccountID = nil }
                    if selectedArchivedID == target.id { selectedArchivedID = nil }
                    showToast(kfTr("item.movedToTrashToast", ["title": target.title]))
                } catch {
                    showToast(error.localizedDescription)
                }
            }
            Button(kfTr("app.cancel"), role: .cancel) {}
        } message: { target in
            Text(kfTr("item.moveToTrashMsg", ["title": target.title]))
        }
        .alert(
            kfTr("item.permanentDeleteTitle"),
            isPresented: Binding(
                get: { pendingPermanentDeleteItem != nil },
                set: { if !$0 { pendingPermanentDeleteItem = nil } }
            ),
            presenting: pendingPermanentDeleteItem
        ) { target in
            Button(kfTr("item.permanentDelete"), role: .destructive) {
                do {
                    try vault.permanentlyDeleteItem(target.id)
                    if selectedDeletedID == target.id { selectedDeletedID = nil }
                    showToast(kfTr("item.permanentDeletedToast", ["title": target.title]))
                } catch {
                    showToast(error.localizedDescription)
                }
            }
            Button(kfTr("app.cancel"), role: .cancel) {}
        } message: { target in
            Text(kfTr("item.permanentDeleteMsg", ["title": target.title]))
        }
        .alert(kfTr("item.emptyTrashTitle"), isPresented: $showEmptyTrashConfirm) {
            Button(kfTr("item.permanentDelete"), role: .destructive) {
                do {
                    let count = try vault.emptyRecentlyDeleted()
                    selectedDeletedID = nil
                    showToast(kfTr("item.emptiedTrashToast", ["count": "\(count)"]))
                } catch {
                    showToast(error.localizedDescription)
                }
            }
            Button(kfTr("app.cancel"), role: .cancel) {}
        } message: {
            Text(kfTr("item.emptyTrashMsg", ["count": "\(vault.deletedItems.count)"]))
        }
    }

    private func receiveIdentity() {
        showReceiveIdentity = true
    }

    // MARK: - 1. Desktop Welcome & Unlock Screens

    private var macWelcomeScreen: some View {
        ZStack {
            AmbientLockBackground()
            VStack {
                HStack {
                    Spacer()
                    KeyfoldLanguageMenuButton()
                }
                .padding(20)
                Spacer()
            }
            VStack(spacing: 0) {
                KeyfoldBrandIcon(width: 146)
                    .padding(.bottom, 16)

                Text(kfTr("app.name"))
                    .font(.system(size: 38, weight: .bold))
                    .tracking(-1.0)
                    .foregroundStyle(Indigo21.ink)

                Text(kfTr("app.tagline"))
                    .font(.system(size: 16))
                    .foregroundStyle(Indigo21.sub)
                    .padding(.top, 4)

                Text(kfTr("auth.welcomeMeta"))
                    .font(.system(size: 14))
                    .foregroundStyle(Indigo21.muted)
                    .padding(.top, 12)
                    .padding(.bottom, 28)

                VStack(spacing: 12) {
                    IndigoPrimaryButton(kfTr("auth.createFirst")) {
                        showCreateWizard = true
                    }
                    IndigoSecondaryButton(kfTr("auth.receivePairing"), action: receiveIdentity)
                    Button(kfTr("auth.recoverOffline")) {
                        showRecoverySheet = true
                    }
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(Indigo21.brand)
                    .buttonStyle(.plain)
                    .padding(.top, 6)
                }
                .frame(maxWidth: 380)
                SupportLinks().padding(.top, 12)
            }
            .padding(40)
        }
    }

    @State private var unlockPassword: String = ""
    @State private var revealUnlockPassword: Bool = false

    private var macUnlockScreen: some View {
        ZStack {
            AmbientLockBackground()
            VStack {
                HStack {
                    Spacer()
                    KeyfoldLanguageMenuButton()
                }
                .padding(20)
                Spacer()
            }
            VStack(spacing: 0) {
                KeyfoldBrandIcon(width: 136)
                    .padding(.bottom, 14)

                Text(kfTr("app.name"))
                    .font(.system(size: 36, weight: .bold))
                    .tracking(-0.9)
                    .foregroundStyle(Indigo21.ink)

                Text(kfTr("app.tagline"))
                    .font(.system(size: 15.5))
                    .foregroundStyle(Indigo21.sub)
                    .padding(.top, 3)

                if let active = vault.activeProfile {
                    Menu {
                        ForEach(vault.profiles) { profile in
                            Button {
                                unlockPassword = ""
                                vault.switchIdentity(to: profile.id)
                            } label: {
                                Label(profile.displayName, systemImage: profile.glyph.sfSymbol)
                            }
                        }
                        Divider()
                        Button("创建新身份…") { showCreateWizard = true }
                        Button(kfTr("auth.receivePairing"), action: receiveIdentity)
                    } label: {
                        HStack(spacing: 8) {
                            IdentityAvatarView(glyph: active.glyph, size: 26)
                            Text(active.displayName)
                                .font(.system(size: 15, weight: .semibold))
                                .foregroundStyle(Indigo21.ink)
                            Image(systemName: "chevron.down")
                                .font(.system(size: 11, weight: .bold))
                                .foregroundStyle(Indigo21.sub)
                        }
                        .padding(.leading, 6)
                        .padding(.trailing, 14)
                        .frame(height: 38)
                        .background(Indigo21.card, in: Capsule())
                        .overlay(Capsule().stroke(Indigo21.line, lineWidth: 0.8))
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                    .padding(.top, 22)
                    .padding(.bottom, 16)

                    VStack(spacing: 12) {
                        HStack(spacing: 10) {
                            Image(systemName: "key")
                                .foregroundStyle(Indigo21.sub)
                            Group {
                                if revealUnlockPassword {
                                    TextField("输入主密码，按回车键解锁", text: $unlockPassword)
                                } else {
                                    SecureField("输入主密码，按回车键解锁", text: $unlockPassword)
                                }
                            }
                            .textFieldStyle(.plain)
                            .font(.system(size: 15.5))
                            .foregroundStyle(Indigo21.ink)
                            .onSubmit { Task { await performMacUnlock() } }

                            Button {
                                revealUnlockPassword.toggle()
                            } label: {
                                Image(systemName: revealUnlockPassword ? "eye.slash" : "eye")
                                    .foregroundStyle(Indigo21.sub)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.horizontal, 16)
                        .frame(height: 50)
                        .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 15, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 15, style: .continuous).stroke(Indigo21.line, lineWidth: 1))

                        if let err = vault.lastErrorMessage {
                            Text(err)
                                .font(.system(size: 13))
                                .foregroundStyle(Indigo21.danger)
                                .multilineTextAlignment(.center)
                        }

                        if let notice = vault.lastPairedNotice {
                            DesignCallout(icon: "checkmark.shield", title: notice, tone: .ok)
                        }

                        if vault.biometricQuickUnlockEnabled {
                            IndigoPrimaryButton(
                                kfTr("autofill.unlockWithBiometry"),
                                systemImage: "touchid",
                                isLoading: vault.isBusy
                            ) {
                                Task {
                                    let ok = await vault.unlockSelectedIdentityWithBiometry()
                                    if ok {
                                        unlockPassword = ""
                                        selectedDomain = vault.platformGroups(sortOrder: sortOrder).first?.domain
                                    }
                                }
                            }
                        }

                        IndigoPrimaryButton(kfTr("auth.unlockBtn"), systemImage: "lock.open", isLoading: vault.isBusy) {
                            Task { await performMacUnlock() }
                        }

                        if active.syncWhileLocked && (active.unverifiedLockedObjectCount > 0 || !active.trustedPeers.isEmpty || active.synologyHub?.isApprovedByDSM == true) {
                            VStack(spacing: 6) {
                                HStack(spacing: 6) {
                                    Image(systemName: active.unverifiedLockedObjectCount > 0 ? "arrow.down.circle.fill" : "lock.shield")
                                        .font(.system(size: 12.5, weight: .semibold))
                                    Text(
                                        active.unverifiedLockedObjectCount > 0
                                            ? kfTr("sync.lockedWaitingBadge", ["count": String(active.unverifiedLockedObjectCount)])
                                            : kfTr("sync.lockedStandby")
                                    )
                                    .font(.system(size: 12.5, weight: .medium))
                                }
                                .foregroundStyle(active.unverifiedLockedObjectCount > 0 ? Indigo21.ok : Indigo21.brand)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 5)
                                .background((active.unverifiedLockedObjectCount > 0 ? Indigo21.okBg : Indigo21.tint), in: Capsule())

                                if active.synologyHub?.isApprovedByDSM == true {
                                    Button {
                                        Task { _ = await vault.syncSynologyHubWhileLocked(profileID: active.id) }
                                    } label: {
                                        HStack(spacing: 5) {
                                            Image(systemName: "arrow.triangle.2.circlepath")
                                                .font(.system(size: 11.5, weight: .semibold))
                                            Text(kfTr("sync.lockedSyncHubBtn"))
                                                .font(.system(size: 12.5, weight: .semibold))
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
                            .padding(.top, 4)
                        }

                        HStack(spacing: 20) {
                            Button("创建其他身份") { showCreateWizard = true }
                                .buttonStyle(.plain)
                                .foregroundStyle(Indigo21.brand)
                            Button(kfTr("auth.receivePairing"), action: receiveIdentity)
                                .buttonStyle(.plain)
                                .foregroundStyle(Indigo21.brand)
                            Button("应急卡恢复") { showRecoverySheet = true }
                                .buttonStyle(.plain)
                                .foregroundStyle(Indigo21.sub)
                        }
                        .font(.system(size: 13.5, weight: .semibold))
                        .padding(.top, 6)
                    }
                    .frame(maxWidth: 370)
                }

                HStack(spacing: 6) {
                    Image(systemName: "lock")
                    Text(kfTr("auth.unlockSubtitle"))
                }
                .font(.system(size: 12.5))
                .foregroundStyle(Indigo21.muted)
                .padding(.top, 26)
            }
            .padding(40)
        }
    }

    private func performMacUnlock() async {
        let pwd = unlockPassword
        let ok = await vault.unlockSelectedIdentity(masterPassword: pwd)
        if ok {
            unlockPassword = ""
            selectedDomain = vault.platformGroups(sortOrder: sortOrder).first?.domain
        }
    }

    // MARK: - 2. Main 3-Column macOS Workspace (`NavigationSplitView`)

    private var selectedVaultFilterID: UUID? {
        if case let .vault(vid) = sidebarSelection {
            return vid
        }
        return nil
    }

    private var filteredPlatforms: [PlatformGroup] {
        switch sidebarSelection {
        case .favorites:
            return vault.platformGroups(matching: searchText, sortOrder: sortOrder).filter(\.isFavorite)
        case .multiAccount:
            return vault.platformGroups(matching: searchText, sortOrder: sortOrder).filter(\.isMultiAccount)
        case let .vault(vid):
            return vault.platformGroups(matching: searchText, sortOrder: sortOrder, vaultID: vid)
        case .logins:
            return vault.platformGroups(matching: searchText, sortOrder: sortOrder, kindFilter: .login)
        case .apiCredentials:
            return vault.platformGroups(matching: searchText, sortOrder: sortOrder, kindFilter: .apiCredential)
        case .servers:
            return vault.platformGroups(matching: searchText, sortOrder: sortOrder, kindFilter: .server)
        case .databases:
            return vault.platformGroups(matching: searchText, sortOrder: sortOrder, kindFilter: .database)
        case .secureNotes:
            return vault.platformGroups(matching: searchText, sortOrder: sortOrder, kindFilter: .secureNote)
        default:
            return vault.platformGroups(matching: searchText, sortOrder: sortOrder)
        }
    }

    private var macWorkspaceSplitView: some View {
        NavigationSplitView {
            macSidebar
                .navigationSplitViewColumnWidth(min: 225, ideal: 248, max: 280)
        } content: {
            macMiddleColumn
                .navigationSplitViewColumnWidth(min: 265, ideal: 295, max: 350)
        } detail: {
            macDetailColumn
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    showAddLoginSheet = true
                } label: {
                    Label("新建账号", systemImage: "plus")
                }
                .help("添加登录信息 (⌘N)")

                Button {
                    sidebarSelection = .syncCenter
                } label: {
                    Label("同步中心", systemImage: "arrow.triangle.2.circlepath")
                }
                .help("打开同步中心 (⌘⇧S)")

                Button {
                    vault.lockCurrentSession()
                } label: {
                    Label("锁定", systemImage: "lock")
                }
                .help("\(kfTr("app.lockNow")) (⌘L)")
            }
        }
    }

    // MARK: Sidebar (Column 1)

    private var macSidebar: some View {
        VStack(spacing: 0) {
            // Identity Switcher Header
            if let active = vault.activeProfile {
                Menu {
                    ForEach(vault.profiles) { p in
                        Button {
                            vault.switchIdentity(to: p.id)
                        } label: {
                            Label(
                                p.id == active.id ? "\(p.displayName)（当前）" : p.displayName,
                                systemImage: p.glyph.sfSymbol
                            )
                        }
                    }
                    Divider()
                    Button("创建新身份…") { showCreateWizard = true }
                    Button(kfTr("auth.receivePairing"), action: receiveIdentity)
                    if vault.hasLocalRecords {
                        Button(kfTr("sync.pairTabSend")) { showAuthorizeDevice = true }
                    }
                    Divider()
                    Button("立即锁定保险库") { vault.lockCurrentSession() }
                } label: {
                    HStack(spacing: 10) {
                        IdentityAvatarView(glyph: active.glyph, size: 34)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(active.displayName)
                                .font(.system(size: 14, weight: .bold))
                                .foregroundStyle(Indigo21.ink)
                                .lineLimit(1)
                            Text(active.shortSpaceID)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(Indigo21.sub)
                        }
                        Spacer()
                        Image(systemName: "chevron.up.chevron.down")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundStyle(Indigo21.sub)
                    }
                    .padding(10)
                    .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 13, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 13, style: .continuous).stroke(Indigo21.line, lineWidth: 0.8))
                }
                .menuStyle(.borderlessButton)
                .padding(.horizontal, 12)
                .padding(.top, 12)
                .padding(.bottom, 10)
            }

            List(selection: $sidebarSelection) {
                Section(kfTr("vault.allVaults")) {
                    sidebarRow(.allPlatforms, title: kfTr("app.allItems"), icon: "key", count: vault.platformGroups().count)
                    sidebarRow(.favorites, title: "个人收藏", icon: "star.fill", count: vault.favoritePlatforms.count)
                    sidebarRow(.multiAccount, title: "多账号平台", icon: "person.2.fill", count: vault.platformGroups().filter(\.isMultiAccount).count)

                    HStack {
                        Label("版本冲突", systemImage: "arrow.triangle.branch")
                            .foregroundStyle(vault.conflicts.isEmpty ? Indigo21.ink : Indigo21.danger)
                        Spacer()
                        if !vault.conflicts.isEmpty {
                            Text("\(vault.conflicts.count)")
                                .font(.system(size: 11, weight: .bold))
                                .foregroundStyle(.white)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Indigo21.danger, in: Capsule())
                        }
                    }
                    .tag(MacSidebarItem.conflicts)
                }

                Section {
                    ForEach(vault.vaults) { v in
                        HStack(spacing: 8) {
                            VaultIconBadge(icon: v.icon, color: v.color, size: 22)
                            Text(v.name)
                                .lineLimit(1)
                            if v.isDefault && vault.vaults.count > 1 {
                                Text(kfTr("vault.defaultBadge"))
                                    .font(.system(size: 9.5, weight: .bold))
                                    .foregroundStyle(Indigo21.brand)
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 1.5)
                                    .background(Indigo21.tint, in: Capsule())
                            }
                            Spacer()
                            let cnt = vault.itemCount(inVault: v.id)
                            if cnt > 0 {
                                Text("\(cnt)")
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(Indigo21.sub)
                            }
                        }
                        .tag(MacSidebarItem.vault(v.id))
                        .contextMenu {
                            Button(kfTr("vault.edit")) {
                                editingVault = v
                            }
                            if !v.isDefault {
                                Button(kfTr("vault.setAsDefault")) {
                                    if (try? vault.updateVault(id: v.id, name: v.name, icon: v.icon, color: v.color, notes: v.notes, isDefault: true)) != nil {
                                        showToast(kfTr("vault.updatedToast", ["name": v.name]))
                                    }
                                }
                            }
                            if vault.vaults.count > 1 {
                                Divider()
                                Button(kfTr("vault.deleteTitle"), role: .destructive) {
                                    deletingVault = v
                                }
                            }
                        }
                    }

                    Button {
                        showCreateVaultSheet = true
                    } label: {
                        Label(kfTr("vault.create"), systemImage: "plus.circle")
                            .foregroundStyle(Indigo21.brand)
                    }
                    .buttonStyle(.plain)
                } header: {
                    HStack {
                        Text(kfTr("vault.sectionTitle"))
                        Spacer()
                        Button {
                            showCreateVaultSheet = true
                        } label: {
                            Image(systemName: "plus")
                                .font(.system(size: 11, weight: .bold))
                                .foregroundStyle(Indigo21.brand)
                        }
                        .buttonStyle(.plain)
                        .help(kfTr("vault.create"))
                    }
                }

                Section("按类型") {
                    sidebarRow(.logins, title: "网站登录", icon: VaultItemKind.login.sfSymbol, count: vault.platformGroups(kindFilter: .login).count)
                    sidebarRow(.apiCredentials, title: "API 密钥 / AK-SK", icon: VaultItemKind.apiCredential.sfSymbol, count: vault.items.filter { $0.itemKind == .apiCredential }.count)
                    sidebarRow(.servers, title: "服务器 / SSH", icon: VaultItemKind.server.sfSymbol, count: vault.items.filter { $0.itemKind == .server }.count)
                    sidebarRow(.databases, title: "数据库", icon: VaultItemKind.database.sfSymbol, count: vault.items.filter { $0.itemKind == .database }.count)
                    sidebarRow(.secureNotes, title: "安全笔记", icon: VaultItemKind.secureNote.sfSymbol, count: vault.items.filter { $0.itemKind == .secureNote }.count)
                }

                Section(kfTr("item.organizeSection")) {
                    sidebarRow(.archive, title: kfTr("item.archived"), icon: "archivebox", count: vault.archivedItems.count)
                    sidebarRow(.recentlyDeleted, title: kfTr("item.recentlyDeleted"), icon: "trash", count: vault.deletedItems.count)
                }

                Section("同步与安全") {
                    Label(kfTr("sync.tab"), systemImage: "arrow.triangle.2.circlepath")
                        .tag(MacSidebarItem.syncCenter)
                    Label(kfTr("win.navChromeBridge"), systemImage: "puzzlepiece.extension")
                        .tag(MacSidebarItem.browserExtension)
                    Label(kfTr("cli.navTitle"), systemImage: "terminal")
                        .tag(MacSidebarItem.cliAgent)
                    Label(kfTr("migrate.navTitle"), systemImage: "square.and.arrow.down.on.square")
                        .tag(MacSidebarItem.migration)
                    Label(kfTr("win.navSecurity"), systemImage: "checkmark.shield")
                        .tag(MacSidebarItem.identitySecurity)
                }
            }
            .listStyle(.sidebar)

            // Bottom Honest Sync Status Card
            if let profile = vault.activeProfile {
                VStack(alignment: .leading, spacing: 8) {
                    InlineSyncStatusLink(state: profile.honestSyncState) {
                        sidebarSelection = profile.hasConflict ? .conflicts : .syncCenter
                    }
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 13, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 13, style: .continuous).stroke(Indigo21.line, lineWidth: 0.8))
                .padding(12)
            }
        }
        .background(Indigo21.bg)
    }

    private func sidebarRow(_ item: MacSidebarItem, title: String, icon: String, count: Int) -> some View {
        HStack {
            Label(title, systemImage: icon)
            Spacer()
            if count > 0 {
                Text("\(count)")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Indigo21.sub)
            }
        }
        .tag(item)
    }

    // MARK: Middle Column (Column 2)

    @ViewBuilder
    private var macMiddleColumn: some View {
        switch sidebarSelection {
        case .archive:
            macArchivedListColumn
        case .recentlyDeleted:
            macDeletedListColumn
        case .conflicts:
            macConflictListColumn
        case .syncCenter:
            macSyncSummaryColumn
        case .browserExtension:
            MacBrowserList(selection: $extensionBrowser)
        case .cliAgent:
            macSecuritySummaryColumn
        case .migration:
            macSecuritySummaryColumn
        case .identitySecurity:
            macSecuritySummaryColumn
        default:
            macPlatformListColumn
        }
    }

    private var macPlatformListColumn: some View {
        VStack(spacing: 0) {
            if let vid = selectedVaultFilterID, let currentVault = vault.vault(for: vid) {
                HStack(spacing: 10) {
                    VaultIconBadge(icon: currentVault.icon, color: currentVault.color, size: 32)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(currentVault.name)
                                .font(.system(size: 14.5, weight: .bold))
                                .foregroundStyle(Indigo21.ink)
                                .lineLimit(1)
                            if currentVault.isDefault {
                                Text(kfTr("vault.defaultBadge"))
                                    .font(.system(size: 10, weight: .bold))
                                    .foregroundStyle(Indigo21.brand)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Indigo21.tint, in: Capsule())
                            }
                        }
                        Text(currentVault.notes.isEmpty
                             ? kfTr("vault.itemCount", ["count": "\(vault.itemCount(inVault: currentVault.id))"])
                             : currentVault.notes)
                            .font(.system(size: 11.5))
                            .foregroundStyle(Indigo21.sub)
                            .lineLimit(1)
                    }
                    Spacer()
                    Button {
                        editingVault = currentVault
                    } label: {
                        Image(systemName: "pencil")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(Indigo21.brand)
                            .frame(width: 26, height: 26)
                            .background(Indigo21.tint, in: Circle())
                    }
                    .buttonStyle(.plain)
                    .help(kfTr("vault.edit"))

                    if vault.vaults.count > 1 {
                        Button {
                            deletingVault = currentVault
                        } label: {
                            Image(systemName: "trash")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(Indigo21.danger)
                                .frame(width: 26, height: 26)
                                .background(Indigo21.dangerBg, in: Circle())
                        }
                        .buttonStyle(.plain)
                        .help(kfTr("vault.deleteTitle"))
                    }
                }
                .padding(.horizontal, 12)
                .padding(.top, 12)
                .padding(.bottom, 4)
            }

            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 13))
                        .foregroundStyle(Indigo21.muted)
                    TextField("搜索网站、AK、服务器或数据库", text: $searchText)
                        .textFieldStyle(.plain)
                        .font(.system(size: 13.5))
                }
                .padding(.horizontal, 10)
                .frame(height: 34)
                .background(Indigo21.tray, in: RoundedRectangle(cornerRadius: 10, style: .continuous))

                Picker("", selection: $sortOrder) {
                    ForEach(VaultSortOrder.allCases, id: \.self) { order in
                        Text(order.shortLabel).tag(order)
                    }
                }
                .labelsHidden()
                .frame(width: 82)
            }
            .padding(12)

            Divider()

            let groups = filteredPlatforms
            if groups.isEmpty {
                VStack(spacing: 12) {
                    Spacer()
                    Image(systemName: "key.fill")
                        .font(.system(size: 32))
                        .foregroundStyle(Indigo21.brandPale)
                    Text(searchText.isEmpty ? "这个分类还没有记录" : "没有找到匹配的记录")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)
                    if searchText.isEmpty {
                        HStack(spacing: 8) {
                            Button(kfTr("app.add")) { showAddLoginSheet = true }
                                .buttonStyle(.borderedProminent)
                                .tint(Indigo21.action)
                            Button(kfTr("migrate.navTitle")) { sidebarSelection = .migration }
                                .buttonStyle(.bordered)
                        }
                    }
                    Spacer()
                }
                .padding(20)
            } else {
                ScrollView {
                    LazyVStack(spacing: 4) {
                        ForEach(groups) { group in
                            let isSelected = selectedDomain == group.domain
                            let hasConflict = vault.conflicts.contains(where: { $0.domain == group.domain })
                            Button {
                                selectedDomain = group.domain
                                selectedAccountID = group.primaryAccount.id
                            } label: {
                                HStack(spacing: 11) {
                                    PlatformLogoView(domains: group.allDomains, title: group.title, size: 38, itemKind: group.itemKind)
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 5) {
                                            Text(group.title)
                                                .font(.system(size: 14.5, weight: .semibold))
                                                .foregroundStyle(Indigo21.ink)
                                                .lineLimit(1)
                                            if group.isFavorite {
                                                Image(systemName: "star.fill")
                                                    .font(.system(size: 10))
                                                    .foregroundStyle(Color(hex: "#F5B82E"))
                                            }
                                            if hasConflict {
                                                Circle().fill(Indigo21.danger).frame(width: 7, height: 7)
                                            }
                                        }
                                        Text(group.isMultiAccount ? group.displayDomain : group.primaryAccount.subtitleText)
                                            .font(.system(size: 12.5))
                                            .foregroundStyle(Indigo21.sub)
                                            .lineLimit(1)
                                    }
                                    Spacer()
                                    if group.isMultiAccount {
                                        Text("\(group.accounts.count) 个账号")
                                            .font(.system(size: 11, weight: .semibold))
                                            .foregroundStyle(Indigo21.brand)
                                            .padding(.horizontal, 8)
                                            .padding(.vertical, 3)
                                            .background(Indigo21.tint, in: Capsule())
                                    } else if group.itemKind != .login {
                                        Text(group.itemKind.shortTitle)
                                            .font(.system(size: 10.5, weight: .semibold))
                                            .foregroundStyle(Indigo21.brand)
                                            .padding(.horizontal, 7)
                                            .padding(.vertical, 3)
                                            .background(Indigo21.tint, in: Capsule())
                                    }
                                }
                                .padding(.horizontal, 12)
                                .padding(.vertical, 9)
                                .background(
                                    isSelected ? Indigo21.tint : Color.clear,
                                    in: RoundedRectangle(cornerRadius: 12, style: .continuous)
                                )
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .contextMenu {
                                if group.isMultiAccount {
                                    // One submenu per account, so a single account can be
                                    // edited, archived or deleted without opening the platform.
                                    ForEach(group.accounts) { acc in
                                        Menu(acc.accountLabel) {
                                            listRowActions(for: acc, in: group)
                                        }
                                    }
                                } else {
                                    listRowActions(for: group.primaryAccount, in: group)
                                }
                                if group.itemKind == .login {
                                    Divider()
                                    Button {
                                        addToPlatformTarget = (group.primaryAccount.title, group.primaryAccount.domains)
                                    } label: {
                                        Label(kfTr("account.add"), systemImage: "plus")
                                    }
                                }
                            }
                        }
                    }
                    .padding(10)
                }
            }
        }
        .background(Indigo21.bg)
    }

    /// Edit / archive / delete for one account, shared by the platform list's context menus.
    @ViewBuilder
    private func listRowActions(for target: LoginItem, in group: PlatformGroup) -> some View {
        Button {
            selectedDomain = group.domain
            selectedAccountID = target.id
            editingAccount = target
        } label: {
            Label(kfTr("app.edit"), systemImage: "pencil")
        }
        Button {
            archiveAccount(target)
        } label: {
            Label(kfTr("item.archive"), systemImage: "archivebox")
        }
        Button(role: .destructive) {
            pendingMoveToTrashItem = target
        } label: {
            Label(kfTr("app.delete"), systemImage: "trash")
        }
    }

    private func archiveAccount(_ item: LoginItem) {
        do {
            _ = try vault.archiveItem(item.id)
            if selectedAccountID == item.id { selectedAccountID = nil }
            showToast(kfTr("item.archivedToast", ["title": item.title]))
        } catch {
            showToast(error.localizedDescription)
        }
    }

    private var filteredArchivedItems: [LoginItem] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return vault.archivedItems }
        return vault.archivedItems.filter { item in
            item.title.lowercased().contains(q)
                || item.username.lowercased().contains(q)
                || item.domains.contains(where: { $0.lowercased().contains(q) })
                || item.subtitleText.lowercased().contains(q)
        }
    }

    private var filteredDeletedItems: [LoginItem] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return vault.deletedItems }
        return vault.deletedItems.filter { item in
            item.title.lowercased().contains(q)
                || item.username.lowercased().contains(q)
                || item.domains.contains(where: { $0.lowercased().contains(q) })
                || item.subtitleText.lowercased().contains(q)
        }
    }

    private var macArchivedListColumn: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 13))
                        .foregroundStyle(Indigo21.muted)
                    TextField(kfTr("win.searchPlaceholder"), text: $searchText)
                        .textFieldStyle(.plain)
                        .font(.system(size: 13.5))
                }
                .padding(.horizontal, 10)
                .frame(height: 34)
                .background(Indigo21.tray, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }
            .padding(12)

            Divider()

            let list = filteredArchivedItems
            if vault.archivedItems.isEmpty {
                Spacer()
                ArchivedEmptyStateView()
                Spacer()
            } else if list.isEmpty {
                VStack(spacing: 10) {
                    Spacer()
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 28))
                        .foregroundStyle(Indigo21.brandPale)
                    Text(kfTr("ui.searchEmpty"))
                        .font(.system(size: 14.5, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)
                    Spacer()
                }
                .padding(20)
            } else {
                ScrollView {
                    LazyVStack(spacing: 4) {
                        ForEach(list) { item in
                            let isSelected = (selectedArchivedID ?? list.first?.id) == item.id
                            Button {
                                selectedArchivedID = item.id
                            } label: {
                                HStack(spacing: 11) {
                                    PlatformLogoView(domains: item.domains, title: item.title, size: 38, itemKind: item.itemKind)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(item.title)
                                            .font(.system(size: 14.5, weight: .semibold))
                                            .foregroundStyle(Indigo21.ink)
                                            .lineLimit(1)
                                        Text(item.subtitleText.isEmpty ? item.displayDomainsSummary : item.subtitleText)
                                            .font(.system(size: 12.5))
                                            .foregroundStyle(Indigo21.sub)
                                            .lineLimit(1)
                                    }
                                    Spacer()
                                }
                                .padding(.horizontal, 12)
                                .padding(.vertical, 9)
                                .background(
                                    isSelected ? Indigo21.tint : Color.clear,
                                    in: RoundedRectangle(cornerRadius: 12, style: .continuous)
                                )
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .contextMenu {
                                Button {
                                    if (try? vault.unarchiveItem(item.id)) != nil {
                                        if selectedArchivedID == item.id { selectedArchivedID = nil }
                                        showToast(kfTr("item.unarchivedToast", ["title": item.title]))
                                    }
                                } label: {
                                    Label(kfTr("item.unarchive"), systemImage: "arrow.uturn.backward")
                                }
                                Button(role: .destructive) {
                                    pendingMoveToTrashItem = item
                                } label: {
                                    Label(kfTr("app.delete"), systemImage: "trash")
                                }
                            }
                        }
                    }
                    .padding(10)
                }
            }
        }
        .background(Indigo21.bg)
    }

    private var macDeletedListColumn: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 13))
                        .foregroundStyle(Indigo21.muted)
                    TextField(kfTr("win.searchPlaceholder"), text: $searchText)
                        .textFieldStyle(.plain)
                        .font(.system(size: 13.5))
                }
                .padding(.horizontal, 10)
                .frame(height: 34)
                .background(Indigo21.tray, in: RoundedRectangle(cornerRadius: 10, style: .continuous))

                if !vault.deletedItems.isEmpty {
                    Button(kfTr("item.emptyTrash"), role: .destructive) {
                        showEmptyTrashConfirm = true
                    }
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(Indigo21.danger)
                    .buttonStyle(.bordered)
                }
            }
            .padding(12)

            if !vault.deletedItems.isEmpty {
                Text(kfTr("item.recentlyDeletedNotice"))
                    .font(.system(size: 11.5))
                    .foregroundStyle(Indigo21.sub)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 14)
                    .padding(.bottom, 8)
            }

            Divider()

            let list = filteredDeletedItems
            if vault.deletedItems.isEmpty {
                Spacer()
                RecentlyDeletedEmptyStateView()
                Spacer()
            } else if list.isEmpty {
                VStack(spacing: 10) {
                    Spacer()
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 28))
                        .foregroundStyle(Indigo21.brandPale)
                    Text(kfTr("ui.searchEmpty"))
                        .font(.system(size: 14.5, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)
                    Spacer()
                }
                .padding(20)
            } else {
                ScrollView {
                    LazyVStack(spacing: 4) {
                        ForEach(list) { item in
                            let isSelected = (selectedDeletedID ?? list.first?.id) == item.id
                            let days = item.daysRemainingInRecentlyDeleted()
                            Button {
                                selectedDeletedID = item.id
                            } label: {
                                HStack(spacing: 11) {
                                    PlatformLogoView(domains: item.domains, title: item.title, size: 38, itemKind: item.itemKind)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(item.title)
                                            .font(.system(size: 14.5, weight: .semibold))
                                            .foregroundStyle(Indigo21.ink)
                                            .lineLimit(1)
                                        Text(item.subtitleText.isEmpty ? item.displayDomainsSummary : item.subtitleText)
                                            .font(.system(size: 12.5))
                                            .foregroundStyle(Indigo21.sub)
                                            .lineLimit(1)
                                    }
                                    Spacer()
                                    Text(kfTr("item.daysRemaining", ["days": "\(days)"]))
                                        .font(.system(size: 10.5, weight: .semibold))
                                        .foregroundStyle(days <= 3 ? Indigo21.danger : Indigo21.sub)
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 3)
                                        .background((days <= 3 ? Indigo21.dangerBg : Indigo21.tray), in: Capsule())
                                }
                                .padding(.horizontal, 12)
                                .padding(.vertical, 9)
                                .background(
                                    isSelected ? Indigo21.tint : Color.clear,
                                    in: RoundedRectangle(cornerRadius: 12, style: .continuous)
                                )
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .contextMenu {
                                Button {
                                    if (try? vault.restoreDeletedItem(item.id)) != nil {
                                        if selectedDeletedID == item.id { selectedDeletedID = nil }
                                        showToast(kfTr("item.restoredToast", ["title": item.title]))
                                    }
                                } label: {
                                    Label(kfTr("item.restore"), systemImage: "arrow.uturn.backward")
                                }
                                Button(role: .destructive) {
                                    pendingPermanentDeleteItem = item
                                } label: {
                                    Label(kfTr("item.permanentDelete"), systemImage: "trash.slash")
                                }
                            }
                        }
                    }
                    .padding(10)
                }
            }
        }
        .background(Indigo21.bg)
    }

    private var macConflictListColumn: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(kfTr("sync.conflictsTitle"))
                    .font(.system(size: 16, weight: .bold))
                    .foregroundStyle(Indigo21.ink)
                Spacer()
                Button(kfTr("sync.conflictsDemo")) {
                    vault.triggerConcurrentConflictDemo()
                    showToast("已生成两个测试版本，请选择要保留的版本。")
                }
                .font(.system(size: 12, weight: .semibold))
                .buttonStyle(.bordered)
            }
            .padding(.horizontal, 14)
            .padding(.top, 14)

            if vault.conflicts.isEmpty {
                VStack(spacing: 10) {
                    Spacer()
                    Image(systemName: "checkmark.shield.fill")
                        .font(.system(size: 36))
                        .foregroundStyle(Indigo21.ok)
                    Text(kfTr("sync.conflictsClean"))
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)
                    Text("如果两台设备修改了同一条记录，你可以在这里比较两个版本。")
                        .font(.system(size: 12.5))
                        .foregroundStyle(Indigo21.sub)
                        .multilineTextAlignment(.center)
                    Spacer()
                }
                .padding(20)
            } else {
                ScrollView {
                    LazyVStack(spacing: 8) {
                        ForEach(vault.conflicts) { conflict in
                            HStack(spacing: 10) {
                                PlatformLogoView(domain: conflict.domain, title: conflict.itemTitle, size: 36)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(conflict.itemTitle).font(.system(size: 14, weight: .bold)).foregroundStyle(Indigo21.ink)
                                    Text("\(conflict.branches.count) 个版本待确认")
                                        .font(.system(size: 12)).foregroundStyle(Indigo21.danger)
                                }
                                Spacer()
                            }
                            .padding(12)
                            .background(Indigo21.dangerBg.opacity(0.6), in: RoundedRectangle(cornerRadius: 13))
                        }
                    }
                    .padding(.horizontal, 12)
                }
            }
        }
        .background(Indigo21.bg)
    }

    private var macSyncSummaryColumn: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("同步方式与状态")
                    .font(.system(size: 18, weight: .bold))
                    .foregroundStyle(Indigo21.ink)

                if let profile = vault.activeProfile {
                    SyncDeviceArtView(isServerTarget: profile.trustedPeers.isEmpty && profile.synologyHub != nil)
                        .frame(maxWidth: .infinity)

                    GroupedCard {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("同步空间 ID").font(.system(size: 12)).foregroundStyle(Indigo21.sub)
                            Text(profile.spaceIDString)
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundStyle(Indigo21.ink)
                                .textSelection(.enabled)
                        }
                        .padding(14)
                        InsetDivider()
                        HStack {
                            Text("已配对设备").font(.system(size: 13.5)).foregroundStyle(Indigo21.sub)
                            Spacer()
                            Text("\(profile.trustedPeers.count) 台")
                                .font(.system(size: 13.5, weight: .semibold))
                                .foregroundStyle(Indigo21.brand)
                        }
                        .padding(.horizontal, 14).frame(height: 44)
                        InsetDivider()
                        HStack {
                            Text("记录总数").font(.system(size: 13.5)).foregroundStyle(Indigo21.sub)
                            Spacer()
                            Text("\(vault.items.count) 条").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(Indigo21.ink)
                        }
                        .padding(.horizontal, 14).frame(height: 44)
                    }

                    if let label = vault.lanDeviceLabel, vault.hasLANPeers {
                        Text("本机标识 " + label).font(.caption.monospaced()).foregroundStyle(Indigo21.sub)
                    }
                }
            }
            .padding(16)
        }
        .background(Indigo21.bg)
    }

    private var macSecuritySummaryColumn: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("本机身份与保护")
                    .font(.system(size: 18, weight: .bold))
                    .foregroundStyle(Indigo21.ink)

                if let profile = vault.activeProfile {
                    GroupedCard {
                        VStack(spacing: 10) {
                            IdentityAvatarView(glyph: profile.glyph, size: 58)
                            Text(profile.displayName)
                                .font(.system(size: 18, weight: .bold))
                                .foregroundStyle(Indigo21.ink)
                            Text("同步空间 ID · \(profile.shortSpaceID)")
                                .font(.system(size: 12.5, design: .monospaced))
                                .foregroundStyle(Indigo21.sub)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(18)
                    }

                    DesignCallout(
                        icon: "checkmark.shield",
                        title: "每个身份的记录分开保存",
                        message: "切换身份时，之前的保险库会自动锁定。",
                        tone: .ok
                    )
                }
            }
            .padding(16)
        }
        .background(Indigo21.bg)
    }

    // MARK: Detail Column (Column 3)

    @ViewBuilder
    private var macDetailColumn: some View {
        switch sidebarSelection {
        case .archive:
            macArchivedDetailColumn
        case .recentlyDeleted:
            macDeletedDetailColumn
        case .conflicts:
            MacConflictWorkbenchView(vault: vault, onToast: showToast)
        case .syncCenter:
            MacSyncCenterDetailView(
                vault: vault,
                onReceiveIdentity: receiveIdentity,
                onOpenBindHub: { showSynologyBindSheet = true },
                onToast: showToast
            )
        case .browserExtension:
            MacBrowserExtensionView(vault: vault, browser: extensionBrowser, onToast: showToast)
                .id(extensionBrowser)
        case .cliAgent:
            MacCLISettingsView(vault: vault, onToast: showToast)
        case .migration:
            MacMigrationCenterDetailView(vault: vault, onToast: showToast)
        case .identitySecurity:
            MacIdentitySecurityDetailView(
                vault: vault,
                onChangePassword: { showChangePasswordSheet = true },
                onShowEmergencyKit: { showEmergencyKitSheet = true },
                onCreateNewIdentity: { showCreateWizard = true },
                onOpenPairing: { showAuthorizeDevice = true }
            )
        default:
            if let domain = filteredPlatforms.first(where: { $0.domain == selectedDomain })?.domain ?? filteredPlatforms.first?.domain {
                MacPlatformInspectorView(
                    vault: vault,
                    domain: domain,
                    vaultFilterID: selectedVaultFilterID,
                    selectedAccountID: $selectedAccountID,
                    onAddAccountToPlatform: { title, dom in
                        addToPlatformTarget = (title, dom)
                    },
                    onEditAccount: { item in
                        editingAccount = item
                    },
                    onArchiveAccount: { item in
                        archiveAccount(item)
                    },
                    onDeleteAccount: { item in
                        pendingMoveToTrashItem = item
                    },
                    onToast: showToast
                )
            } else {
                VStack(spacing: 14) {
                    KeyfoldBrandIcon(width: 96)
                    Text("选择一个平台查看或管理账号")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(Indigo21.sub)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Indigo21.bg)
            }
        }
    }

    @ViewBuilder
    private var macArchivedDetailColumn: some View {
        let list = filteredArchivedItems
        if let item = list.first(where: { $0.id == selectedArchivedID }) ?? list.first {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    HStack(spacing: 10) {
                        Spacer()
                        Button {
                            do {
                                _ = try vault.unarchiveItem(item.id)
                                selectedArchivedID = nil
                                showToast(kfTr("item.unarchivedToast", ["title": item.title]))
                            } catch {
                                showToast(error.localizedDescription)
                            }
                        } label: {
                            Label(kfTr("item.unarchive"), systemImage: "arrow.uturn.backward")
                                .font(.system(size: 13.5, weight: .semibold))
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Indigo21.action)

                        Button(role: .destructive) {
                            pendingMoveToTrashItem = item
                        } label: {
                            Label(kfTr("app.delete"), systemImage: "trash")
                                .font(.system(size: 13.5, weight: .semibold))
                        }
                        .buttonStyle(.bordered)
                    }

                    ReadOnlyLifecycleItemBody(
                        vault: vault,
                        item: item,
                        bannerIcon: "archivebox.fill",
                        bannerText: kfTr("item.archiveBanner"),
                        bannerIsWarning: false,
                        onCopyToast: showToast
                    )
                }
                .padding(28)
                .frame(maxWidth: 780, alignment: .leading)
            }
            .background(Indigo21.bg)
        } else {
            VStack {
                Spacer()
                ArchivedEmptyStateView()
                Spacer()
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Indigo21.bg)
        }
    }

    @ViewBuilder
    private var macDeletedDetailColumn: some View {
        let list = filteredDeletedItems
        if let item = list.first(where: { $0.id == selectedDeletedID }) ?? list.first {
            let days = item.daysRemainingInRecentlyDeleted()
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    HStack(spacing: 10) {
                        Spacer()
                        Button {
                            do {
                                _ = try vault.restoreDeletedItem(item.id)
                                selectedDeletedID = nil
                                showToast(kfTr("item.restoredToast", ["title": item.title]))
                            } catch {
                                showToast(error.localizedDescription)
                            }
                        } label: {
                            Label(kfTr("item.restore"), systemImage: "arrow.uturn.backward")
                                .font(.system(size: 13.5, weight: .semibold))
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Indigo21.action)

                        Button(role: .destructive) {
                            pendingPermanentDeleteItem = item
                        } label: {
                            Label(kfTr("item.permanentDelete"), systemImage: "trash.slash")
                                .font(.system(size: 13.5, weight: .semibold))
                        }
                        .buttonStyle(.bordered)
                    }

                    ReadOnlyLifecycleItemBody(
                        vault: vault,
                        item: item,
                        bannerIcon: "clock.arrow.circlepath",
                        bannerText: kfTr("item.deletedBanner", ["days": "\(days)"]),
                        bannerIsWarning: true,
                        onCopyToast: showToast
                    )
                }
                .padding(28)
                .frame(maxWidth: 780, alignment: .leading)
            }
            .background(Indigo21.bg)
        } else {
            VStack {
                Spacer()
                RecentlyDeletedEmptyStateView()
                Spacer()
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Indigo21.bg)
        }
    }

    private func showToast(_ msg: String) {
        withAnimation { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(2.6))
            withAnimation { if toastMessage == msg { toastMessage = nil } }
        }
    }
}

// MARK: - macOS Detail Subviews

private struct MacPlatformInspectorView: View {
    @ObservedObject var vault: VaultController
    let domain: String
    var vaultFilterID: UUID? = nil
    @Binding var selectedAccountID: UUID?
    let onAddAccountToPlatform: (String, [String]) -> Void
    let onEditAccount: (LoginItem) -> Void
    let onArchiveAccount: (LoginItem) -> Void
    let onDeleteAccount: (LoginItem) -> Void
    let onToast: (String) -> Void

    @State private var revealPassword: Bool = false
    @State private var revealedExtraKeys: Set<RevealedFieldKey> = []
    @State private var collapsedSectionIDs: Set<UUID> = []
    @State private var tick: Date = Date()

    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    private var accounts: [LoginItem] {
        vault.accounts(forGroupKey: domain, vaultID: vaultFilterID)
    }

    private var activeAccount: LoginItem? {
        if let selectedAccountID, let match = accounts.first(where: { $0.id == selectedAccountID }) {
            return match
        }
        return accounts.first
    }

    @ViewBuilder
    private func inspectorVaultControl(for account: LoginItem) -> some View {
        if let owning = vault.vault(for: account.vaultID) {
            if vault.vaults.count > 1 {
                Menu {
                    Section(kfTr("vault.moveTo")) {
                        ForEach(vault.vaults) { target in
                            Button {
                                guard target.id != account.vaultID else { return }
                                if (try? vault.moveItem(account.id, toVault: target.id)) != nil {
                                    onToast(kfTr("vault.movedToast", ["name": target.name]))
                                }
                            } label: {
                                Label(
                                    target.id == account.vaultID ? "✓ \(target.name)" : target.name,
                                    systemImage: target.icon.sfSymbol
                                )
                            }
                        }
                    }
                } label: {
                    VaultPillBadge(vault: owning)
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
            } else {
                VaultPillBadge(vault: owning)
            }
        }
    }

    // MARK: Account management card

    /// One card answers "which account am I looking at, and what can I do with it":
    /// the same-platform switcher, "add account", and edit / archive / delete for the selected account.
    @ViewBuilder
    private func accountManagementCard(for account: LoginItem) -> some View {
        GroupedCard {
            if account.itemKind == .login {
                VStack(alignment: .leading, spacing: 10) {
                    Text(kfTr("account.samePlatformCount", ["count": "\(accounts.count)"]))
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(Indigo21.sub)
                    MacChipFlowLayout(spacing: 8) {
                        ForEach(Array(accounts.enumerated()), id: \.element.id) { idx, acc in
                            accountChip(acc, isDefault: idx == 0, isCurrent: acc.id == account.id)
                        }
                        addAccountChip(for: account)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 16)
                .padding(.top, 14)
                .padding(.bottom, 12)

                InsetDivider(leading: 0)
            }

            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) {
                    accountStatus(for: account)
                    Spacer(minLength: 12)
                    accountActionButtons(for: account)
                }
                VStack(alignment: .leading, spacing: 10) {
                    accountStatus(for: account)
                    accountActionButtons(for: account)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
        }
    }

    private func accountChip(_ acc: LoginItem, isDefault: Bool, isCurrent: Bool) -> some View {
        Button {
            selectedAccountID = acc.id
            revealPassword = false
            revealedExtraKeys.removeAll()
        } label: {
            HStack(spacing: 6) {
                Text(acc.accountLabel)
                    .font(.system(size: 13.5, weight: isCurrent ? .semibold : .medium))
                    .lineLimit(1)
                    .truncationMode(.middle)
                if isDefault && accounts.count > 1 {
                    Text(kfTr("chrome.defaultAccount"))
                        .font(.system(size: 10.5, weight: .bold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(isCurrent ? Color.white.opacity(0.22) : Indigo21.tint, in: Capsule())
                }
            }
            .foregroundStyle(isCurrent ? .white : Indigo21.ink)
            .padding(.horizontal, 13)
            .padding(.vertical, 7)
            .frame(maxWidth: 280)
            .background(isCurrent ? Indigo21.action : Indigo21.bg, in: Capsule())
            .overlay(Capsule().strokeBorder(Indigo21.line, lineWidth: isCurrent ? 0 : 0.8))
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isCurrent ? .isSelected : [])
        .contextMenu {
            Button {
                onEditAccount(acc)
            } label: {
                Label(kfTr("app.edit"), systemImage: "pencil")
            }
            if !isDefault {
                Button {
                    setDefaultAccount(acc)
                } label: {
                    Label(kfTr("account.setDefault"), systemImage: "checkmark.circle")
                }
            }
            Divider()
            Button {
                onArchiveAccount(acc)
            } label: {
                Label(kfTr("item.archive"), systemImage: "archivebox")
            }
            Button(role: .destructive) {
                onDeleteAccount(acc)
            } label: {
                Label(kfTr("app.delete"), systemImage: "trash")
            }
        }
    }

    private func addAccountChip(for account: LoginItem) -> some View {
        Button {
            onAddAccountToPlatform(account.title, account.domains)
        } label: {
            Label(kfTr("account.add"), systemImage: "plus")
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(Indigo21.brand)
                .padding(.horizontal, 13)
                .padding(.vertical, 7)
                .overlay(
                    Capsule().strokeBorder(
                        Indigo21.brand.opacity(0.55),
                        style: StrokeStyle(lineWidth: 1, dash: [4, 3])
                    )
                )
                .contentShape(Capsule())
        }
        .buttonStyle(.plain)
    }

    /// Left side of the action row: names the account the buttons act on (only needed when
    /// the platform has several), its default state, and the vault it lives in.
    @ViewBuilder
    private func accountStatus(for account: LoginItem) -> some View {
        HStack(spacing: 8) {
            if account.itemKind == .login && accounts.count > 1 {
                Text(account.accountLabel)
                    .font(.system(size: 14.5, weight: .semibold))
                    .foregroundStyle(Indigo21.ink)
                    .lineLimit(1)
                    .truncationMode(.middle)
                if account.id == accounts.first?.id {
                    Text(kfTr("account.defaultBadge"))
                        .font(.system(size: 11, weight: .bold))
                        .foregroundStyle(Indigo21.brand)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Indigo21.tint, in: Capsule())
                        .fixedSize()
                } else {
                    Button(kfTr("account.setDefault")) {
                        setDefaultAccount(account)
                    }
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(Indigo21.brand)
                    .buttonStyle(.plain)
                    .fixedSize()
                }
            }
            inspectorVaultControl(for: account)
        }
    }

    /// Right side of the action row. Secondary actions first, the primary "Edit" last.
    private func accountActionButtons(for account: LoginItem) -> some View {
        HStack(spacing: 8) {
            Button {
                onArchiveAccount(account)
            } label: {
                Label(kfTr("item.archive"), systemImage: "archivebox")
                    .font(.system(size: 13, weight: .semibold))
            }
            .buttonStyle(.bordered)
            .help(kfTr("item.archiveEmptySub"))

            Button(role: .destructive) {
                onDeleteAccount(account)
            } label: {
                Label(kfTr("app.delete"), systemImage: "trash")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(Indigo21.danger)
            }
            .buttonStyle(.bordered)
            .help(kfTr("item.recentlyDeletedNotice"))

            Button {
                onEditAccount(account)
            } label: {
                Label(kfTr("app.edit"), systemImage: "pencil")
                    .font(.system(size: 13, weight: .semibold))
            }
            .buttonStyle(.borderedProminent)
            .tint(Indigo21.action)
        }
        .fixedSize()
    }

    private func setDefaultAccount(_ acc: LoginItem) {
        vault.setDefaultAccount(acc.id, forDomain: acc.groupKey)
        onToast(kfTr("account.setDefaultToast", ["name": acc.accountLabel]))
    }

    var body: some View {
        ScrollView {
            if let account = activeAccount {
                VStack(alignment: .leading, spacing: 18) {
                    // Platform header: platform-level info only (logo, name, favorite, domains).
                    HStack(spacing: 16) {
                        PlatformLogoView(domains: account.domains, title: account.title, size: 60, itemKind: account.itemKind)
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 8) {
                                Text(account.title)
                                    .font(.system(size: 26, weight: .bold))
                                    .foregroundStyle(Indigo21.ink)
                                    .lineLimit(2)
                                let isFavorite = accounts.contains(where: \.isFavorite)
                                Button {
                                    try? vault.togglePlatformFavorite(domain: domain)
                                } label: {
                                    Image(systemName: isFavorite ? "star.fill" : "star")
                                        .font(.system(size: 16))
                                        .foregroundStyle(isFavorite ? Color(hex: "#F5B82E") : Indigo21.sub)
                                }
                                .buttonStyle(.plain)
                                .help(kfTr(isFavorite ? "ui.unfavorite" : "ui.favorite"))
                                .accessibilityLabel(kfTr(isFavorite ? "ui.unfavorite" : "ui.favorite"))
                            }
                            if account.itemKind == .login {
                                if !account.domains.isEmpty {
                                    HStack(spacing: 5) {
                                        Image(systemName: "globe")
                                        Text(account.domains.joined(separator: " · "))
                                            .lineLimit(1)
                                    }
                                    .font(.system(size: 14))
                                    .foregroundStyle(Indigo21.sub)
                                }
                            } else {
                                HStack(spacing: 5) {
                                    Image(systemName: account.itemKind.sfSymbol)
                                    Text(account.itemKind.title)
                                }
                                .font(.system(size: 13.5, weight: .medium))
                                .foregroundStyle(Indigo21.brand)
                            }
                        }
                        Spacer(minLength: 0)
                    }

                    // Account card: switcher + "add account" + the actions for the selected account.
                    accountManagementCard(for: account)

                    // Core Credentials Card (tailored per itemKind)
                    let showUser = !account.username.isEmpty
                    let showSecret = !account.password.isEmpty
                    if showUser || showSecret {
                        GroupedCard {
                            if showUser {
                                HStack {
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(account.itemKind.usernameLabel).font(.system(size: 12.5)).foregroundStyle(Indigo21.sub)
                                        Text(account.username)
                                            .font(account.itemKind == .login ? .system(size: 16, weight: .medium) : .system(size: 15, weight: .medium, design: .monospaced))
                                            .foregroundStyle(Indigo21.ink)
                                            .textSelection(.enabled)
                                    }
                                    Spacer()
                                    Button {
                                        copyTemporary(account.username, label: account.itemKind.usernameLabel)
                                    } label: {
                                        Image(systemName: "doc.on.doc").foregroundStyle(Indigo21.brand)
                                    }
                                    .buttonStyle(.plain)
                                }
                                .padding(16)
                            }

                            if showUser && showSecret {
                                InsetDivider()
                            }

                            if showSecret {
                                HStack(spacing: 12) {
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(account.itemKind.passwordLabel).font(.system(size: 12.5)).foregroundStyle(Indigo21.sub)
                                        Text(revealPassword ? account.password : String(repeating: "•", count: max(12, min(account.password.count, 18))))
                                            .font(.system(size: 16, weight: .medium, design: .monospaced))
                                            .foregroundStyle(Indigo21.ink)
                                            .textSelection(.enabled)
                                    }
                                    Spacer()
                                    Button {
                                        revealPassword.toggle()
                                    } label: {
                                        Image(systemName: revealPassword ? "eye.slash" : "eye").foregroundStyle(Indigo21.sub)
                                    }
                                    .buttonStyle(.plain)

                                    Button {
                                        copyTemporary(account.password, label: account.itemKind.passwordLabel)
                                    } label: {
                                        Image(systemName: "doc.on.doc").foregroundStyle(Indigo21.brand)
                                    }
                                    .buttonStyle(.plain)
                                }
                                .padding(16)
                            }
                        }
                    }

                    // Synced Passkeys Card (1Password-compatible: standalone passwordless or hybrid)
                    if account.hasPasskeys {
                        PasskeysSectionCard(item: account, vault: vault, onToast: onToast)
                    }

                    // Developer / Infrastructure Metadata + Quick-Copy Snippet Card
                    if account.itemKind != .login {
                        DevItemMetadataDetailSection(item: account) { value, label in
                            copyTemporary(value, label: label)
                        }
                    }

                    // Live Rust TOTP Hero Card
                    let primaryOtpTotp = account.primaryOTPField.flatMap { otpField in
                        try? RustCryptoCore.computeTotp(
                            base32Secret: otpField.value,
                            timestamp: UInt64(tick.timeIntervalSince1970)
                        )
                    }
                    if let otpField = account.primaryOTPField, let totp = primaryOtpTotp {
                        OTPHeroCard(field: otpField, displayed: totp) { digits in
                            copyTemporary(digits, label: kfTr("otp.labelDefault"))
                        }
                    }

                    // Collapsible Custom 8-Type Field Sections
                    ForEach(account.sections) { section in
                        let visibleFields = section.fields.filter {
                            !(primaryOtpTotp != nil && $0.id == account.primaryOTPField?.id)
                        }
                        if !visibleFields.isEmpty {
                            VStack(alignment: .leading, spacing: 8) {
                                if !section.isUngrouped {
                                    Button {
                                        if collapsedSectionIDs.contains(section.id) {
                                            collapsedSectionIDs.remove(section.id)
                                        } else {
                                            collapsedSectionIDs.insert(section.id)
                                        }
                                    } label: {
                                        HStack {
                                            Text(section.name)
                                                .font(.system(size: 16, weight: .semibold))
                                                .foregroundStyle(Indigo21.ink)
                                            Spacer()
                                            Image(systemName: collapsedSectionIDs.contains(section.id) ? "chevron.right" : "chevron.down")
                                                .font(.system(size: 12, weight: .bold))
                                                .foregroundStyle(Indigo21.sub)
                                        }
                                    }
                                    .buttonStyle(.plain)
                                }

                                if !collapsedSectionIDs.contains(section.id) {
                                    GroupedCard {
                                        ForEach(Array(visibleFields.enumerated()), id: \.element.id) { idx, field in
                                            if idx > 0 { InsetDivider(leading: 60) }
                                            // Compute live TOTP code for EVERY `.otp` field and mask uncomputable
                                            // seeds as concealed secrets so raw TOTP seeds are never exposed/copied (`F367`).
                                            if field.type == .otp,
                                               let extraTotp = try? RustCryptoCore.computeTotp(
                                                   base32Secret: field.value,
                                                   timestamp: UInt64(tick.timeIntervalSince1970)
                                               ) {
                                                OTPHeroCard(field: field, displayed: extraTotp, embedded: true) { digits in
                                                    copyTemporary(digits, label: kfTr("otp.labelDefault"))
                                                }
                                            } else {
                                                let isProtected = field.type.isSecret || field.type == .otp
                                                let revealKey = RevealedFieldKey(itemID: account.id, fieldID: field.id)
                                                let isShown = revealedExtraKeys.contains(revealKey)
                                                let text = (isProtected && !isShown) ? "••••••••••" : (field.type == .address ? field.displayPreview : field.value)
                                                HStack(spacing: 12) {
                                                    ExtraFieldIconBadge(type: field.type, size: 34, cornerRadius: 10)
                                                    VStack(alignment: .leading, spacing: 2) {
                                                        Text(field.label).font(.system(size: 12.5)).foregroundStyle(Indigo21.sub)
                                                        Text(text).font(.system(size: 15, weight: .medium)).foregroundStyle(Indigo21.ink).textSelection(.enabled)
                                                    }
                                                    Spacer()
                                                    if isProtected {
                                                        Button {
                                                            if isShown { revealedExtraKeys.remove(revealKey) }
                                                            else { revealedExtraKeys.insert(revealKey) }
                                                        } label: {
                                                            Image(systemName: isShown ? "eye.slash" : "eye").foregroundStyle(Indigo21.sub)
                                                        }
                                                        .buttonStyle(.plain)
                                                    }
                                                    if field.type != .otp || isShown {
                                                        Button {
                                                            copyTemporary(field.type == .address ? field.displayPreview : field.value, label: field.type.copyActionTitle)
                                                        } label: {
                                                            Image(systemName: "doc.on.doc").foregroundStyle(Indigo21.brand)
                                                        }
                                                        .buttonStyle(.plain)
                                                    }
                                                }
                                                .padding(.horizontal, 16)
                                                .padding(.vertical, 12)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if !account.notes.isEmpty {
                        GroupedCard {
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Text(account.itemKind == .secureNote ? "加密内容" : "备注")
                                        .font(.system(size: 12.5))
                                        .foregroundStyle(Indigo21.sub)
                                    Spacer()
                                    if account.itemKind == .secureNote {
                                        Button {
                                            copyTemporary(account.notes, label: "加密内容")
                                        } label: {
                                            Label("复制正文", systemImage: "doc.on.doc")
                                                .font(.system(size: 12.5, weight: .semibold))
                                                .foregroundStyle(Indigo21.brand)
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                                Text(account.notes)
                                    .font(account.itemKind == .secureNote ? .system(size: 13.5, design: .monospaced) : .system(size: 14.5))
                                    .foregroundStyle(Indigo21.ink)
                                    .textSelection(.enabled)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(16)
                        }
                    }

                    // Version & Security Metadata
                    GroupedCard {
                        HStack {
                            Label("记录保护", systemImage: "checkmark.shield")
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundStyle(Indigo21.ok)
                            Spacer()
                            Text(kfTr("app.savedEncrypted"))
                                .font(.system(size: 12.5, design: .monospaced))
                                .foregroundStyle(Indigo21.sub)
                        }
                        .padding(14)
                    }
                }
                .padding(28)
                .frame(maxWidth: 780, alignment: .leading)
            }
        }
        .background(Indigo21.bg)
        .onReceive(timer) { tick = $0 }
        .onChange(of: domain) { _, _ in
            revealPassword = false
            revealedExtraKeys.removeAll()
        }
        .onChange(of: activeAccount?.id) { _, _ in
            revealPassword = false
            revealedExtraKeys.removeAll()
        }
    }

    private func copyTemporary(_ value: String, label: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(value, forType: .string)
        let expected = pb.changeCount
        DispatchQueue.main.asyncAfter(deadline: .now() + 45) {
            if NSPasteboard.general.changeCount == expected {
                NSPasteboard.general.clearContents()
            }
        }
        onToast("已复制\(label)（45 秒后自动清空剪贴板）")
    }
}

/// Wrapping row for account chips: fills a line, then continues on the next one,
/// so "add account" never scrolls out of view when a platform has many accounts.
private struct MacChipFlowLayout: Layout {
    var spacing: CGFloat = 8

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let arranged = arrange(subviews, maxWidth: proposal.width ?? .infinity)
        return CGSize(width: arranged.width, height: arranged.height)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let arranged = arrange(subviews, maxWidth: bounds.width)
        for (index, frame) in arranged.frames.enumerated() {
            subviews[index].place(
                at: CGPoint(x: bounds.minX + frame.minX, y: bounds.minY + frame.minY),
                proposal: ProposedViewSize(frame.size)
            )
        }
    }

    private func arrange(_ subviews: Subviews, maxWidth: CGFloat) -> (frames: [CGRect], width: CGFloat, height: CGFloat) {
        var frames: [CGRect] = []
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowHeight: CGFloat = 0
        var usedWidth: CGFloat = 0
        for subview in subviews {
            var size = subview.sizeThatFits(.unspecified)
            if size.width > maxWidth {
                size = subview.sizeThatFits(ProposedViewSize(width: maxWidth, height: nil))
            }
            if x > 0, x + size.width > maxWidth {
                x = 0
                y += rowHeight + spacing
                rowHeight = 0
            }
            frames.append(CGRect(origin: CGPoint(x: x, y: y), size: size))
            rowHeight = max(rowHeight, size.height)
            usedWidth = max(usedWidth, x + size.width)
            x += size.width + spacing
        }
        return (frames, usedWidth, y + rowHeight)
    }
}

/// Side-by-side macOS Conflict Merge Workbench backed by real Rust 2-parent merge revisions.
private struct MacConflictWorkbenchView: View {
    @ObservedObject var vault: VaultController
    let onToast: (String) -> Void
    @State private var revealedRevs: Set<Data> = []

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(kfTr("sync.conflictsTitle"))
                            .font(.system(size: 26, weight: .bold))
                            .foregroundStyle(Indigo21.ink)
                        if !vault.conflicts.isEmpty {
                            Text(kfTr("sync.conflictsSub"))
                                .font(.system(size: 14.5))
                                .foregroundStyle(Indigo21.sub)
                        }
                    }
                    Spacer()
                }

                if vault.conflicts.isEmpty {
                    DesignCallout(
                        icon: "checkmark.shield",
                        title: kfTr("sync.conflictsClean"),
                        message: "如果不同设备都改了同一条记录，两个版本会出现在这里。",
                        tone: .ok
                    )
                } else {
                    ForEach(vault.conflicts) { conflict in
                        VStack(alignment: .leading, spacing: 14) {
                            HStack(spacing: 12) {
                                PlatformLogoView(domain: conflict.domain, title: conflict.itemTitle, size: 42)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(conflict.itemTitle).font(.system(size: 20, weight: .bold)).foregroundStyle(Indigo21.ink)
                                    Text("\(conflict.domain) · \(conflict.branches.count) 个版本").font(.system(size: 13)).foregroundStyle(Indigo21.danger)
                                }
                            }

                            HStack(alignment: .top, spacing: 16) {
                                ForEach(Array(conflict.branches.enumerated()), id: \.element.revisionID) { idx, branch in
                                    let shown = revealedRevs.contains(branch.revisionID)
                                    GroupedCard {
                                        VStack(alignment: .leading, spacing: 12) {
                                            HStack {
                                                Text(idx == 0 ? "版本 A · \(branch.authorDeviceName)" : "版本 B · \(branch.authorDeviceName)")
                                                    .font(.system(size: 15, weight: .bold))
                                                    .foregroundStyle(Indigo21.brand)
                                                Spacer()
                                                Text(branch.shortRevisionHex)
                                                    .font(.system(size: 12, design: .monospaced))
                                                    .foregroundStyle(Indigo21.sub)
                                            }
                                            Divider()
                                            diffField("用户名", value: branch.username)
                                            HStack {
                                                VStack(alignment: .leading, spacing: 2) {
                                                    Text("密码").font(.system(size: 12)).foregroundStyle(Indigo21.sub)
                                                    Text(shown ? branch.password : "••••••••••••")
                                                        .font(.system(size: 14, design: .monospaced))
                                                        .foregroundStyle(Indigo21.ink)
                                                }
                                                Spacer()
                                                Button {
                                                    if shown { revealedRevs.remove(branch.revisionID) }
                                                    else { revealedRevs.insert(branch.revisionID) }
                                                } label: {
                                                    Image(systemName: shown ? "eye.slash" : "eye").foregroundStyle(Indigo21.sub)
                                                }
                                                .buttonStyle(.plain)
                                            }
                                            diffField("备注", value: branch.notes.isEmpty ? "（空）" : branch.notes)

                                            IndigoPrimaryButton(kfTr("sync.conflictsAdopt")) {
                                                do {
                                                    _ = try vault.resolveConflict(
                                                        itemID: conflict.id,
                                                        title: branch.title,
                                                        domains: branch.domains,
                                                        username: branch.username,
                                                        password: branch.password,
                                                        notes: branch.notes,
                                                        sections: branch.sections,
                                                        itemKind: branch.itemKind,
                                                        devMeta: branch.devMeta,
                                                        selectedRevisionID: branch.revisionID
                                                    )
                                                    onToast(kfTr("sync.resolved"))
                                                } catch {
                                                    onToast(error.localizedDescription)
                                                }
                                            }
                                        }
                                        .padding(18)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .padding(28)
        }
        .background(Indigo21.bg)
    }

    private func diffField(_ label: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.system(size: 12)).foregroundStyle(Indigo21.sub)
            Text(value).font(.system(size: 14)).foregroundStyle(Indigo21.ink).textSelection(.enabled)
        }
    }
}

/// Desktop Dual-Channel Sync Center (Real LAN `KFS1` P2P + Real `keyfold-syncd` / Synology Hub).
private struct MacSyncCenterDetailView: View {
    @ObservedObject var vault: VaultController
    let onReceiveIdentity: () -> Void
    let onOpenBindHub: () -> Void
    let onToast: (String) -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text(kfTr("sync.tab"))
                    .font(.system(size: 26, weight: .bold))
                    .foregroundStyle(Indigo21.ink)

                NearbyDevicesView(vault: vault, onReceiveIdentity: onReceiveIdentity)

                // Card 2: Synology / Self-Hosted keyfold-syncd Hub
                GroupedCard {
                    VStack(alignment: .leading, spacing: 14) {
                        Label("群晖 / 自建同步中心", systemImage: "server.rack")
                            .font(.system(size: 17, weight: .bold))
                            .foregroundStyle(Indigo21.ink)

                        if let hub = vault.activeProfile?.synologyHub, hub.isApprovedByDSM {
                            DesignCallout(
                                icon: hub.isSimulatedOffline ? "wifi.slash" : "cloud",
                                title: hub.isSimulatedOffline ? "同步中心离线，更改已保存在本机" : "群晖已绑定 · 同步后请与其他设备核对",
                                message: hub.endpointURL,
                                tone: .pending
                            )

                            HStack(spacing: 10) {
                                IndigoPrimaryButton(kfTr("sync.now"), systemImage: "arrow.triangle.2.circlepath", isLoading: vault.isSyncing) {
                                    Task {
                                        await vault.runSynologyAsyncSync()
                                        onToast("已与同步中心同步，请与其他设备核对记录。")
                                    }
                                }
                                Button("解绑") {
                                    vault.unbindSynologyHub()
                                    onToast("已解除绑定。要撤销这台设备的访问权限，请到同步中心操作。")
                                }
                                .buttonStyle(.bordered)
                            }
                        } else {
                            Text("还没有连接同步中心。可以使用群晖或自己的服务器同步加密记录。")
                                .font(.system(size: 13.5))
                                .foregroundStyle(Indigo21.sub)

                            IndigoPrimaryButton("绑定自建中心 / 群晖", systemImage: "link") {
                                onOpenBindHub()
                            }
                        }
                    }
                    .padding(18)
                }

                if let profile = vault.activeProfile {
                    GroupedCard {
                        Toggle(isOn: Binding(
                            get: { profile.syncWhileLocked },
                            set: { vault.setSyncWhileLocked($0) }
                        )) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(kfTr("sync.whileLockedTitle"))
                                    .font(.system(size: 15, weight: .semibold))
                                    .foregroundStyle(Indigo21.ink)
                                Text(kfTr("sync.whileLockedSub"))
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(Indigo21.sub)
                            }
                        }
                        .tint(Indigo21.brand)
                        .padding(16)
                    }
                }

                #if DEBUG
                if vault.hasLocalRecords {
                    Button(kfTr("sync.conflictsDemo")) {
                        vault.triggerConcurrentConflictDemo()
                        onToast("已生成两个测试版本，请在“版本冲突”中查看。")
                    }
                    .buttonStyle(.plain).font(.caption).foregroundStyle(Indigo21.sub)
                }
                #endif

                // Live Sync Activity Log
                if !vault.syncActivityLog.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("最近的同步记录").font(.system(size: 15, weight: .semibold)).foregroundStyle(Indigo21.ink)
                        GroupedCard {
                            VStack(alignment: .leading, spacing: 6) {
                                ForEach(vault.syncActivityLog, id: \.self) { line in
                                    Text(line)
                                        .font(.system(size: 12.5, design: .monospaced))
                                        .foregroundStyle(Indigo21.sub)
                                        .textSelection(.enabled)
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(16)
                        }
                    }
                }
            }
            .padding(28)
        }
        .background(Indigo21.bg)
    }
}

private struct MacIdentitySecurityDetailView: View {
    @ObservedObject var vault: VaultController
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared
    let onChangePassword: () -> Void
    let onShowEmergencyKit: () -> Void
    let onCreateNewIdentity: () -> Void
    let onOpenPairing: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text(kfTr("win.securityTitle"))
                    .font(.system(size: 26, weight: .bold))
                    .foregroundStyle(Indigo21.ink)

                if let profile = vault.activeProfile {
                    Text(kfTr("autofill.sectionTitle"))
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)

                    AutoFillSettingsCard(vault: vault)

                    GroupedCard {
                        KeyfoldLanguageSettingsRow()
                        InsetDivider()
                        actionRow("\(kfTr("auth.changePassword")) · \(kfTr("auth.changePasswordSub"))", icon: "key", action: onChangePassword)
                        InsetDivider()
                        actionRow(kfTr("auth.emergencyKit"), icon: "creditcard", action: onShowEmergencyKit)
                        if vault.hasLocalRecords {
                            InsetDivider()
                            actionRow(kfTr("sync.pairTabSend"), icon: "square.and.arrow.up", action: onOpenPairing)
                        }
                        InsetDivider()
                        actionRow(kfTr("auth.createNew"), icon: "person.badge.plus", action: onCreateNewIdentity)
                    }

                    SupportLinks()

                    Text(kfTr("win.trustedDevices", ["count": "\(profile.trustedPeers.count + 1)"]))
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)

                    GroupedCard {
                        HStack {
                            Label("Mac \(kfTr("win.thisDevice"))", systemImage: "laptopcomputer")
                                .font(.system(size: 14.5, weight: .semibold))
                                .foregroundStyle(Indigo21.ink)
                            Spacer()
                            Text(kfTr("win.currentSession")).font(.system(size: 13)).foregroundStyle(Indigo21.ok)
                        }
                        .padding(16)

                        ForEach(profile.trustedPeers) { peer in
                            InsetDivider()
                            HStack {
                                Label(peer.name, systemImage: "iphone")
                                    .font(.system(size: 14.5, weight: .medium))
                                    .foregroundStyle(Indigo21.ink)
                                Spacer()
                                Text(vault.lanLabel(for: peer) ?? "未配对")
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundStyle(Indigo21.sub)
                            }
                            .padding(16)
                        }
                    }

                    IndigoSecondaryButton(kfTr("app.lockNow"), systemImage: "lock") {
                        vault.lockCurrentSession()
                    }
                    .frame(maxWidth: 320)
                }
            }
            .padding(28)
            .frame(maxWidth: 740, alignment: .leading)
        }
        .background(Indigo21.bg)
    }

    private func actionRow(_ title: String, icon: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                KeyfoldIconTile(icon, size: 30)
                Text(title).font(.system(size: 14.5, weight: .medium)).foregroundStyle(Indigo21.ink)
                Spacer()
                Image(systemName: "chevron.right").font(.system(size: 11, weight: .bold)).foregroundStyle(Indigo21.hint)
            }
            .padding(.horizontal, 16)
            .frame(height: 54)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

private struct MacEmergencyKitSheet: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss
    @State private var feedbackMessage: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    Text("离线应急卡")
                        .font(.system(size: 20, weight: .bold))
                        .foregroundStyle(Indigo21.ink)
                    Spacer()
                    Button("关闭") { dismiss() }
                }

                if let payload = try? vault.loadEmergencyKitPayloadForActiveProfile() {
                    EmergencyKeyCardView(profileName: payload.profileName, groups: payload.groups, highlightThirdGroup: false)

                    EmergencyKitExportActionsBar(payload: payload) { msg in
                        feedbackMessage = msg
                    }

                    HStack {
                        if vault.hasEmergencyKitItemInVault() {
                            Label(kfTr("kit.storedInVaultBadge"), systemImage: "checkmark.shield.fill")
                                .font(.system(size: 13.5, weight: .semibold))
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
                                Label(kfTr("kit.storeInVaultBtn"), systemImage: "lock.doc")
                                    .font(.system(size: 13.5, weight: .semibold))
                            }
                            .buttonStyle(.bordered)
                        }
                        Spacer()
                    }

                    if let feedbackMessage {
                        Text(feedbackMessage)
                            .font(.system(size: 12.5, weight: .medium))
                            .foregroundStyle(Indigo21.ok)
                    }

                    DesignCallout(
                        icon: "exclamationmark.triangle",
                        title: "请纸质抄录并与主密码分开保管",
                        message: "离线恢复需要这 14 组字符和主密码。请勿将截图存入云相册。",
                        tone: .pending
                    )
                } else {
                    Text("无法读取应急卡，请确认已解锁当前身份。")
                        .foregroundStyle(Indigo21.danger)
                }
            }
            .padding(24)
        }
        .background(Indigo21.bg)
    }
}

public extension Notification.Name {
    static let keyfoldMacNewLogin = Notification.Name("app.keyfold.mac.newLogin")
    static let keyfoldMacSyncNow = Notification.Name("app.keyfold.mac.syncNow")
    static let keyfoldMacCreateIdentity = Notification.Name("app.keyfold.mac.createIdentity")
    static let keyfoldMacOpenMigration = Notification.Name("app.keyfold.mac.openMigration")
}
#endif
