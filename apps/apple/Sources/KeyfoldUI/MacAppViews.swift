#if os(macOS)
import AppKit
import Combine
import KeyfoldCore
import SwiftUI

public enum MacSidebarItem: Hashable, Sendable {
    case allPlatforms
    case favorites
    case multiAccount
    case logins
    case apiCredentials
    case servers
    case databases
    case secureNotes
    case conflicts
    case syncCenter
    case migration
    case identitySecurity
}

/// Native macOS 3-column desktop shell styled strictly in Indigo 21 (`docs/design/ios/`),
/// backed by the shared Rust `keyfold-crypto` + `keyfold-sync` core, Bonjour LAN direct sync,
/// Synology/Self-hosted `keyfold-syncd` sync, and a side-by-side 2-parent conflict merge workbench.
public struct KeyfoldMacRootView: View {
    @ObservedObject var vault: VaultController
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared
    @StateObject private var bonjour = BonjourPeerLocator()

    @State private var sidebarSelection: MacSidebarItem? = .allPlatforms
    @State private var selectedDomain: String?
    @State private var selectedAccountID: UUID?
    @State private var searchText: String = ""
    @State private var sortOrder: VaultSortOrder = .recent

    @State private var showCreateWizard: Bool = false
    @State private var showPairingSheet: Bool = false
    @State private var showRecoverySheet: Bool = false
    @State private var showAddLoginSheet: Bool = false
    @State private var addToPlatformTarget: (title: String, domain: String)?
    @State private var editingAccount: LoginItem?
    @State private var showChangePasswordSheet: Bool = false
    @State private var showEmergencyKitSheet: Bool = false
    @State private var showSynologyBindSheet: Bool = false
    @State private var toastMessage: String?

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
        .environment(\.locale, i18n.effectiveFoundationLocale)
        .sheet(isPresented: $showCreateWizard) {
            CreateIdentityWizardView(
                vault: vault,
                onCancel: { showCreateWizard = false },
                onCompleted: {
                    showCreateWizard = false
                    sidebarSelection = .allPlatforms
                    showToast("身份已创建，所有条目将经 Rust 零明文加密落盘")
                }
            )
            .frame(minWidth: 520, minHeight: 620)
        }
        .sheet(isPresented: $showPairingSheet) {
            NavigationStack {
                FaceToFacePairingView(vault: vault)
            }
            .frame(minWidth: 500, minHeight: 620)
        }
        .sheet(isPresented: $showRecoverySheet) {
            RecoveryView(vault: vault)
                .frame(minWidth: 520, minHeight: 600)
        }
        .sheet(isPresented: $showAddLoginSheet) {
            AddLoginItemView(vault: vault, mode: .newLogin)
                .frame(minWidth: 540, minHeight: 640)
        }
        .sheet(isPresented: Binding(
            get: { addToPlatformTarget != nil },
            set: { if !$0 { addToPlatformTarget = nil } }
        )) {
            if let target = addToPlatformTarget {
                AddLoginItemView(vault: vault, mode: .addToPlatform(title: target.title, domain: target.domain))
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
        .onAppear {
            bonjour.startBrowsing()
            Task { _ = try? await vault.startLANServer() }
        }
        .onDisappear {
            bonjour.stopBrowsing()
        }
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
                KeyfoldFoldArtwork(width: 146)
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
                    IndigoSecondaryButton(kfTr("auth.receivePairing")) {
                        showPairingSheet = true
                    }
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
                KeyfoldFoldArtwork(width: 136)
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
                        Button("通过 X-Wing 配对接收新身份…") { showPairingSheet = true }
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
                                    TextField("输入主密码（按 Return 解锁）", text: $unlockPassword)
                                } else {
                                    SecureField("输入主密码（按 Return 解锁）", text: $unlockPassword)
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

                        IndigoPrimaryButton("解锁保险库", systemImage: "lock.open", isLoading: vault.isBusy) {
                            Task { await performMacUnlock() }
                        }

                        HStack(spacing: 20) {
                            Button("创建其他身份") { showCreateWizard = true }
                                .buttonStyle(.plain)
                                .foregroundStyle(Indigo21.brand)
                            Button("X-Wing 配对接收") { showPairingSheet = true }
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
                    Text("仅在本机离线解包 VaultRootKey，主密码绝不上传")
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

    private var filteredPlatforms: [PlatformGroup] {
        switch sidebarSelection {
        case .favorites:
            return vault.platformGroups(matching: searchText, sortOrder: sortOrder).filter(\.isFavorite)
        case .multiAccount:
            return vault.platformGroups(matching: searchText, sortOrder: sortOrder).filter(\.isMultiAccount)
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
                .help("打开双通道同步中心 (⌘⇧S)")

                Button {
                    vault.lockCurrentSession()
                } label: {
                    Label("锁定", systemImage: "lock")
                }
                .help("立即锁定并擦除内存根密钥 (⌘L)")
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
                    Button("配对新设备（X-Wing）…") { showPairingSheet = true }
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
                Section("保险库") {
                    sidebarRow(.allPlatforms, title: "全部凭据", icon: "lock.rectangle.stack", count: vault.platformGroups().count)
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

                Section("按类型") {
                    sidebarRow(.logins, title: "网站登录", icon: VaultItemKind.login.sfSymbol, count: vault.platformGroups(kindFilter: .login).count)
                    sidebarRow(.apiCredentials, title: "API 密钥 / AK-SK", icon: VaultItemKind.apiCredential.sfSymbol, count: vault.items.filter { $0.itemKind == .apiCredential }.count)
                    sidebarRow(.servers, title: "服务器 / SSH", icon: VaultItemKind.server.sfSymbol, count: vault.items.filter { $0.itemKind == .server }.count)
                    sidebarRow(.databases, title: "数据库", icon: VaultItemKind.database.sfSymbol, count: vault.items.filter { $0.itemKind == .database }.count)
                    sidebarRow(.secureNotes, title: "安全笔记", icon: VaultItemKind.secureNote.sfSymbol, count: vault.items.filter { $0.itemKind == .secureNote }.count)
                }

                Section("同步与安全") {
                    Label(kfTr("win.navSyncCenter"), systemImage: "arrow.triangle.2.circlepath")
                        .tag(MacSidebarItem.syncCenter)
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
                    if let port = vault.lanListeningPort {
                        HStack(spacing: 5) {
                            Circle().fill(Indigo21.ok).frame(width: 7, height: 7)
                            Text("LAN 监听中 :\(port)")
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundStyle(Indigo21.sub)
                        }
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
        case .conflicts:
            macConflictListColumn
        case .syncCenter:
            macSyncSummaryColumn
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
                    Text(searchText.isEmpty ? "当前分类还没有凭据" : "未找到匹配条目")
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
                                    PlatformLogoView(domain: group.domain, title: group.title, size: 38, itemKind: group.itemKind)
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
                                        Text(group.isMultiAccount ? group.domain : group.primaryAccount.subtitleText)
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
                Text("并发分支冲突")
                    .font(.system(size: 16, weight: .bold))
                    .foregroundStyle(Indigo21.ink)
                Spacer()
                Button("模拟双分支冲突") {
                    vault.triggerConcurrentConflictDemo()
                    showToast("已构造真实双分支加密冲突")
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
                    Text("没有冲突需要合并")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)
                    Text("当 Mac 与 iPhone 离线同时修改同一账号时，Rust 历史引擎（core/sync）会保留双方分支在这里逐项核对。")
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
                                    Text("\(conflict.branches.count) 个并行分支 · 待双父合并")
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
                            Text("匿名空间").font(.system(size: 12)).foregroundStyle(Indigo21.sub)
                            Text(profile.spaceIDString)
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundStyle(Indigo21.ink)
                                .textSelection(.enabled)
                        }
                        .padding(14)
                        InsetDivider()
                        HStack {
                            Text("本机 LAN 端口").font(.system(size: 13.5)).foregroundStyle(Indigo21.sub)
                            Spacer()
                            Text(vault.lanListeningPort.map { "\($0)" } ?? "未启动")
                                .font(.system(size: 13.5, weight: .bold, design: .monospaced))
                                .foregroundStyle(Indigo21.brand)
                        }
                        .padding(.horizontal, 14).frame(height: 44)
                        InsetDivider()
                        HStack {
                            Text("加密对象总数").font(.system(size: 13.5)).foregroundStyle(Indigo21.sub)
                            Spacer()
                            Text("\(vault.items.count) 条账号").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(Indigo21.ink)
                        }
                        .padding(.horizontal, 14).frame(height: 44)
                    }

                    IndigoSecondaryButton("面对面 X-Wing 抗量子配对", systemImage: "qrcode") {
                        showPairingSheet = true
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
                            Text("第 \(profile.keyGeneration) 代密钥 · \(profile.shortSpaceID)")
                                .font(.system(size: 12.5, design: .monospaced))
                                .foregroundStyle(Indigo21.sub)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(18)
                    }

                    DesignCallout(
                        icon: "checkmark.shield",
                        title: "零明文存储架构",
                        message: "仅在解锁态将单一身份根密钥载入内存；切换身份或锁定立即覆写归零。",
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
        case .conflicts:
            MacConflictWorkbenchView(vault: vault, onToast: showToast)
        case .syncCenter:
            MacSyncCenterDetailView(
                vault: vault,
                bonjour: bonjour,
                onOpenPairing: { showPairingSheet = true },
                onOpenBindHub: { showSynologyBindSheet = true },
                onToast: showToast
            )
        case .migration:
            MacMigrationCenterDetailView(vault: vault, onToast: showToast)
        case .identitySecurity:
            MacIdentitySecurityDetailView(
                vault: vault,
                onChangePassword: { showChangePasswordSheet = true },
                onShowEmergencyKit: { showEmergencyKitSheet = true },
                onCreateNewIdentity: { showCreateWizard = true },
                onOpenPairing: { showPairingSheet = true }
            )
        default:
            if let domain = selectedDomain ?? filteredPlatforms.first?.domain {
                MacPlatformInspectorView(
                    vault: vault,
                    domain: domain,
                    selectedAccountID: $selectedAccountID,
                    onAddAccountToPlatform: { title, dom in
                        addToPlatformTarget = (title, dom)
                    },
                    onEditAccount: { item in
                        editingAccount = item
                    },
                    onToast: showToast
                )
            } else {
                VStack(spacing: 14) {
                    KeyfoldFoldArtwork(width: 96)
                    Text("选择一个平台查看或管理账号")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(Indigo21.sub)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Indigo21.bg)
            }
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
    @Binding var selectedAccountID: UUID?
    let onAddAccountToPlatform: (String, String) -> Void
    let onEditAccount: (LoginItem) -> Void
    let onToast: (String) -> Void

    @State private var revealPassword: Bool = false
    @State private var revealedExtraIDs: Set<UUID> = []
    @State private var collapsedSectionIDs: Set<UUID> = []
    @State private var tick: Date = Date()

    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    private var accounts: [LoginItem] {
        vault.accounts(forGroupKey: domain)
    }

    private var activeAccount: LoginItem? {
        if let selectedAccountID, let match = accounts.first(where: { $0.id == selectedAccountID }) {
            return match
        }
        return accounts.first
    }

    var body: some View {
        ScrollView {
            if let account = activeAccount {
                VStack(alignment: .leading, spacing: 18) {
                    // Platform + Multi-Account Header
                    HStack(spacing: 16) {
                        PlatformLogoView(domain: account.domain, title: account.title, size: 60, itemKind: account.itemKind)
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 8) {
                                Text(account.title)
                                    .font(.system(size: 26, weight: .bold))
                                    .foregroundStyle(Indigo21.ink)
                                Button {
                                    try? vault.togglePlatformFavorite(domain: domain)
                                } label: {
                                    Image(systemName: accounts.contains(where: \.isFavorite) ? "star.fill" : "star")
                                        .font(.system(size: 16))
                                        .foregroundStyle(accounts.contains(where: \.isFavorite) ? Color(hex: "#F5B82E") : Indigo21.sub)
                                }
                                .buttonStyle(.plain)
                            }
                            if account.itemKind == .login {
                                HStack(spacing: 6) {
                                    Image(systemName: "globe")
                                    Text(account.domain)
                                }
                                .font(.system(size: 14))
                                .foregroundStyle(Indigo21.sub)
                            } else {
                                HStack(spacing: 6) {
                                    Image(systemName: account.itemKind.sfSymbol)
                                    Text(account.itemKind.title)
                                }
                                .font(.system(size: 13.5, weight: .medium))
                                .foregroundStyle(Indigo21.brand)
                            }
                        }
                        Spacer()

                        if account.itemKind == .login {
                            Button {
                                onAddAccountToPlatform(account.title, account.domain)
                            } label: {
                                Label("添加账号", systemImage: "plus")
                                    .font(.system(size: 13.5, weight: .semibold))
                            }
                            .buttonStyle(.bordered)
                        }

                        Button {
                            onEditAccount(account)
                        } label: {
                            Label("编辑", systemImage: "pencil")
                                .font(.system(size: 13.5, weight: .semibold))
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Indigo21.action)
                    }

                    // Multi-account switcher bar when web login platform has > 1 accounts
                    if account.itemKind == .login && accounts.count > 1 {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text("同平台账号（\(accounts.count)）")
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundStyle(Indigo21.sub)
                                Spacer()
                                if account.id != accounts.first?.id {
                                    Button("设为默认账号") {
                                        vault.setDefaultAccount(account.id, forDomain: account.domain)
                                        onToast("已将 \(account.username) 设为默认账号")
                                    }
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(Indigo21.brand)
                                    .buttonStyle(.plain)
                                }
                            }
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 8) {
                                    ForEach(Array(accounts.enumerated()), id: \.element.id) { idx, acc in
                                        let isCurrent = acc.id == account.id
                                        Button {
                                            selectedAccountID = acc.id
                                            revealPassword = false
                                            revealedExtraIDs.removeAll()
                                        } label: {
                                            HStack(spacing: 6) {
                                                Text(acc.username)
                                                    .font(.system(size: 13.5, weight: isCurrent ? .semibold : .medium))
                                                if idx == 0 {
                                                    Text("默认")
                                                        .font(.system(size: 10.5, weight: .bold))
                                                        .padding(.horizontal, 6)
                                                        .padding(.vertical, 2)
                                                        .background(isCurrent ? Color.white.opacity(0.22) : Indigo21.tint, in: Capsule())
                                                }
                                            }
                                            .foregroundStyle(isCurrent ? .white : Indigo21.ink)
                                            .padding(.horizontal, 13)
                                            .padding(.vertical, 7)
                                            .background(isCurrent ? Indigo21.action : Indigo21.card, in: Capsule())
                                            .overlay(Capsule().stroke(Indigo21.line, lineWidth: isCurrent ? 0 : 0.8))
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                            }
                        }
                    }

                    // Core Credentials Card (tailored per itemKind)
                    let showUser = account.itemKind == .login || !account.username.isEmpty
                    let showSecret = account.itemKind == .login || !account.password.isEmpty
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

                    // Developer / Infrastructure Metadata + Quick-Copy Snippet Card
                    if account.itemKind != .login {
                        DevItemMetadataDetailSection(item: account) { value, label in
                            copyTemporary(value, label: label)
                        }
                    }

                    // Live Rust TOTP Hero Card
                    if let otpField = account.primaryOTPField,
                       let totp = try? RustCryptoCore.computeTotp(
                           base32Secret: otpField.value,
                           timestamp: UInt64(tick.timeIntervalSince1970)
                       ) {
                        OTPHeroCard(
                            caption: otpField.label,
                            codeFormatted: totp.formatted,
                            remainingSeconds: totp.remainingSeconds
                        ) {
                            copyTemporary(totp.digits, label: "动态验证码")
                        }
                    }

                    // Collapsible Custom 8-Type Field Sections
                    ForEach(account.sections) { section in
                        let visibleFields = section.fields.filter { $0.id != account.primaryOTPField?.id }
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
                                            let isShown = revealedExtraIDs.contains(field.id)
                                            let text = (field.type.isSecret && !isShown) ? "••••••••••" : (field.type == .address ? field.displayPreview : field.value)
                                            HStack(spacing: 12) {
                                                ExtraFieldIconBadge(type: field.type, size: 34, cornerRadius: 10)
                                                VStack(alignment: .leading, spacing: 2) {
                                                    Text(field.label).font(.system(size: 12.5)).foregroundStyle(Indigo21.sub)
                                                    Text(text).font(.system(size: 15, weight: .medium)).foregroundStyle(Indigo21.ink).textSelection(.enabled)
                                                }
                                                Spacer()
                                                if field.type.isSecret {
                                                    Button {
                                                        if isShown { revealedExtraIDs.remove(field.id) }
                                                        else { revealedExtraIDs.insert(field.id) }
                                                    } label: {
                                                        Image(systemName: isShown ? "eye.slash" : "eye").foregroundStyle(Indigo21.sub)
                                                    }
                                                    .buttonStyle(.plain)
                                                }
                                                Button {
                                                    copyTemporary(field.type == .address ? field.displayPreview : field.value, label: field.type.copyActionTitle)
                                                } label: {
                                                    Image(systemName: "doc.on.doc").foregroundStyle(Indigo21.brand)
                                                }
                                                .buttonStyle(.plain)
                                            }
                                            .padding(.horizontal, 16)
                                            .padding(.vertical, 12)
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
                            Label("版本与加密认证", systemImage: "checkmark.shield")
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundStyle(Indigo21.ok)
                            Spacer()
                            Text("HKDF-SHA-256 + AES-256-GCM · \(account.shortRevisionHex) · 第 \(account.keyGeneration) 代")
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
            revealedExtraIDs.removeAll()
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
                        Text("并发分支冲突合并工作台")
                            .font(.system(size: 26, weight: .bold))
                            .foregroundStyle(Indigo21.ink)
                        Text("Rust 历史状态机（core/sync）拒绝按时间戳静默覆盖；选择保留版本后将写入带双父版本的不可变合并密文。")
                            .font(.system(size: 14.5))
                            .foregroundStyle(Indigo21.sub)
                    }
                    Spacer()
                }

                if vault.conflicts.isEmpty {
                    DesignCallout(
                        icon: "checkmark.shield",
                        title: "所有历史分支均已收敛（SingleHead）",
                        message: "当前没有需要手动处理的冲突。如需测试，可在左侧点击「模拟双分支冲突」生成两份真实加密分支。",
                        tone: .ok
                    )
                } else {
                    ForEach(vault.conflicts) { conflict in
                        VStack(alignment: .leading, spacing: 14) {
                            HStack(spacing: 12) {
                                PlatformLogoView(domain: conflict.domain, title: conflict.itemTitle, size: 42)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(conflict.itemTitle).font(.system(size: 20, weight: .bold)).foregroundStyle(Indigo21.ink)
                                    Text("\(conflict.domain) · \(conflict.branches.count) 个并行分支").font(.system(size: 13)).foregroundStyle(Indigo21.danger)
                                }
                            }

                            HStack(alignment: .top, spacing: 16) {
                                ForEach(Array(conflict.branches.enumerated()), id: \.element.revisionID) { idx, branch in
                                    let shown = revealedRevs.contains(branch.revisionID)
                                    GroupedCard {
                                        VStack(alignment: .leading, spacing: 12) {
                                            HStack {
                                                Text(idx == 0 ? "分支 A · \(branch.authorDeviceName)" : "分支 B · \(branch.authorDeviceName)")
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

                                            IndigoPrimaryButton("采纳此版本并写入双父合并") {
                                                do {
                                                    let merged = try vault.resolveConflict(
                                                        itemID: conflict.id,
                                                        title: branch.title,
                                                        domain: branch.domain,
                                                        username: branch.username,
                                                        password: branch.password,
                                                        notes: branch.notes,
                                                        sections: branch.sections,
                                                        itemKind: branch.itemKind,
                                                        devMeta: branch.devMeta
                                                    )
                                                    onToast("已写入双父合并版本 \(merged.shortRevisionHex)，冲突已收敛")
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
    @ObservedObject var bonjour: BonjourPeerLocator
    let onOpenPairing: () -> Void
    let onOpenBindHub: () -> Void
    let onToast: (String) -> Void

    @State private var peerHost: String = ""
    @State private var peerPort: String = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("双通道端到端加密同步中心")
                    .font(.system(size: 26, weight: .bold))
                    .foregroundStyle(Indigo21.ink)
                Text("局域网设备直连与群晖/自建中心交换完全相同的不可变 .kfobj 密文对象（底层由共享 Rust KFS1 协议驱动）。")
                    .font(.system(size: 14.5))
                    .foregroundStyle(Indigo21.sub)

                HStack(alignment: .top, spacing: 18) {
                    // Card 1: LAN Direct Peer Sync
                    GroupedCard {
                        VStack(alignment: .leading, spacing: 14) {
                            HStack {
                                Label("局域网设备直连", systemImage: "laptopcomputer.and.iphone")
                                    .font(.system(size: 17, weight: .bold))
                                    .foregroundStyle(Indigo21.ink)
                                Spacer()
                                if let p = vault.lanListeningPort {
                                    Text("监听 :\(p)")
                                        .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                        .foregroundStyle(Indigo21.ok)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(Indigo21.okBg, in: Capsule())
                                }
                            }

                            if let code = vault.lanDeviceLabel { Text("本机标识 " + code).font(.caption.monospaced()) }
                            let available = vault.recognizedPeers(bonjour.discoveredPeers)
                            if !available.isEmpty {
                                VStack(alignment: .leading, spacing: 6) {
                                    Text("附近已配对的设备").font(.system(size: 12.5, weight: .semibold)).foregroundStyle(Indigo21.sub)
                                    ForEach(available) { peer in
                                        HStack {
                                            Text(peer.displayName).font(.system(size: 14, weight: .medium)).foregroundStyle(Indigo21.ink)
                                            Spacer()
                                            Button("直连同步") {
                                                Task {
                                                    do {
                                                        let sum = try await vault.syncWithLANPeer(endpoint: peer.endpoint)
                                                        onToast(sum.checkpointVerified ? "已与 \(peer.displayName) 直连核验（上传 \(sum.uploadedCount) / 下载 \(sum.downloadedCount)）" : "检查点未一致，请重新同步")
                                                    } catch {
                                                        onToast(error.localizedDescription)
                                                    }
                                                }
                                            }
                                            .buttonStyle(.borderedProminent)
                                            .tint(Indigo21.action)
                                        }
                                        .padding(10)
                                        .background(Indigo21.bg, in: RoundedRectangle(cornerRadius: 10))
                                    }
                                }
                            } else {
                                Text("正在查找已配对设备。请在两端解锁并打开同步页，也可手动填写地址。")
                                    .font(.system(size: 13))
                                    .foregroundStyle(Indigo21.sub)
                            }

                            HStack(spacing: 8) {
                                TextField("IP 或主机名", text: $peerHost)
                                    .textFieldStyle(.roundedBorder)
                                    .font(.system(size: 13.5, design: .monospaced))
                                TextField("端口", text: $peerPort)
                                    .textFieldStyle(.roundedBorder)
                                    .font(.system(size: 13.5, design: .monospaced))
                                    .frame(width: 84)
                                Button("连接同步") {
                                    let host = peerHost.trimmingCharacters(in: .whitespacesAndNewlines)
                                    guard !host.isEmpty, let port = UInt16(peerPort.trimmingCharacters(in: .whitespacesAndNewlines)), port > 0 else {
                                        onToast("请输入地址和有效端口号")
                                        return
                                    }
                                    Task {
                                        do {
                                            let sum = try await vault.syncWithLANPeer(host: host, port: port)
                                            onToast(sum.checkpointVerified ? "直连核验完成，上传 \(sum.uploadedCount)，下载 \(sum.downloadedCount)" : "检查点未一致，请重新同步")
                                        } catch {
                                            onToast(error.localizedDescription)
                                        }
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(Indigo21.action)
                            }

                            Divider()
                            HStack {
                                Button("面对面 X-Wing 配对…", action: onOpenPairing)
                                    .buttonStyle(.bordered)
                                Spacer()
                                Button("生成双分支冲突测试") {
                                    vault.triggerConcurrentConflictDemo()
                                    onToast("已生成真实加密双分支冲突，请切换左侧「版本冲突」查看")
                                }
                                .buttonStyle(.plain)
                                .font(.system(size: 12.5))
                                .foregroundStyle(Indigo21.sub)
                            }
                        }
                        .padding(18)
                    }

                    // Card 2: Synology / Self-Hosted keyfold-syncd Hub
                    GroupedCard {
                        VStack(alignment: .leading, spacing: 14) {
                            Label("群晖 / 自建同步中心", systemImage: "server.rack")
                                .font(.system(size: 17, weight: .bold))
                                .foregroundStyle(Indigo21.ink)

                            if let hub = vault.activeProfile?.synologyHub, hub.isApprovedByDSM {
                                DesignCallout(
                                    icon: hub.isSimulatedOffline ? "wifi.slash" : "cloud",
                                    title: hub.isSimulatedOffline ? "中心当前离线 · 本机数据安全" : "群晖已绑定 · 同步后标记为未独立核验",
                                    message: hub.endpointURL,
                                    tone: .pending
                                )

                                HStack(spacing: 10) {
                                    IndigoPrimaryButton("立即异步同步", systemImage: "arrow.triangle.2.circlepath", isLoading: vault.isSyncing) {
                                        Task {
                                            await vault.runSynologyAsyncSync()
                                            onToast("已完成与自建中心的同步交互")
                                        }
                                    }
                                    Button("解绑") {
                                        vault.unbindSynologyHub()
                                        onToast("已断开与同步中心的绑定（不撤销设备密钥）")
                                    }
                                    .buttonStyle(.bordered)
                                }
                            } else {
                                Text("尚未绑定群晖 DSM 或自建 keyfold-syncd 服务。中心只做盲密文存储，绝不接收主密码与 Secret Key。")
                                    .font(.system(size: 13.5))
                                    .foregroundStyle(Indigo21.sub)

                                IndigoPrimaryButton("绑定自建中心 / 群晖", systemImage: "link") {
                                    onOpenBindHub()
                                }
                            }
                        }
                        .padding(18)
                    }
                }

                // Live Sync Activity Log
                if !vault.syncActivityLog.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("最近同步校验日志").font(.system(size: 15, weight: .semibold)).foregroundStyle(Indigo21.ink)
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
                        InsetDivider()
                        actionRow(kfTr("sync.pairModalTitle"), icon: "qrcode", action: onOpenPairing)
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
                Image(systemName: icon)
                    .foregroundStyle(Indigo21.brand)
                    .frame(width: 30, height: 30)
                    .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 8))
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

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack {
                Text("离线应急卡")
                    .font(.system(size: 20, weight: .bold))
                    .foregroundStyle(Indigo21.ink)
                Spacer()
                Button("关闭") { dismiss() }
            }

            if let profile = vault.activeProfile,
               let groups = try? vault.loadEmergencyKitGroupsForActiveProfile() {
                EmergencyKeyCardView(profileName: profile.displayName, groups: groups, highlightThirdGroup: false)
                DesignCallout(
                    icon: "exclamationmark.triangle",
                    title: "请纸质抄录并与主密码分开保管",
                    message: "切勿截图存入云相册。换新设备离线恢复时需要这 14 组字符 + 主密码。",
                    tone: .pending
                )
            } else {
                Text("无法从本机钥匙串读取 Secret Key。")
                    .foregroundStyle(Indigo21.danger)
            }
            Spacer()
        }
        .padding(24)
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
