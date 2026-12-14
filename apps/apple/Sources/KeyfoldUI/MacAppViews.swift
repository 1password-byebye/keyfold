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
    @State private var hoveredSidebarItem: MacSidebarItem?
    @State private var hoveredDomain: String?

    /// Fold artwork width on the desktop auth screens (artwork scale, not a layout token).
    private let authArtWidth: CGFloat = 120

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
                    .padding(.bottom, KFFlowInset.toast)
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

    /// Language menu pinned to the top-trailing corner of the auth screens.
    private var authLanguageBar: some View {
        VStack {
            HStack {
                Spacer()
                KeyfoldLanguageMenuButton()
            }
            .padding(KFLayout.gutter)
            Spacer()
        }
    }

    private var macWelcomeScreen: some View {
        ZStack {
            AmbientLockBackground()
            authLanguageBar
            VStack(spacing: 0) {
                KFAuthHero(title: kfTr("app.name"), tagline: kfTr("app.tagline"), artWidth: authArtWidth)

                Text(kfTr("auth.welcomeMeta"))
                    .kfText(.callout)
                    .foregroundStyle(Indigo21.muted)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: KFLayout.authMaxWidth)
                    .padding(.top, KFSpace.s12)

                VStack(spacing: KFLayout.stackGap) {
                    IndigoPrimaryButton(kfTr("auth.createFirst")) {
                        showCreateWizard = true
                    }
                    IndigoSecondaryButton(kfTr("auth.receivePairing")) {
                        showPairingSheet = true
                    }
                }
                .frame(maxWidth: KFLayout.authMaxWidth)
                .padding(.top, KFSpace.s32)

                KFTextButton(kfTr("auth.recoverOffline"), style: .footnote) {
                    showRecoverySheet = true
                }
                .padding(.top, KFSpace.s16)

                SupportLinks()
                    .frame(maxWidth: KFLayout.authMaxWidth)
                    .padding(.top, KFSpace.s8)
            }
            .padding(KFSpace.s40)
        }
    }

    @State private var unlockPassword: String = ""
    @State private var revealUnlockPassword: Bool = false
    @FocusState private var unlockFieldFocused: Bool

    /// Identity capsule (spec §8) used as the unlock-screen identity menu label.
    private func identityCapsule(_ profile: IdentityProfile) -> some View {
        HStack(spacing: KFLayout.inlineGap) {
            IdentityAvatarView(glyph: profile.glyph, size: KFSize.avatarSm)
            Text(profile.displayName)
                .font(.kf(.headline))
                .foregroundStyle(Indigo21.ink)
                .lineLimit(1)
            Image(systemName: "chevron.down")
                .font(.kf(.caption, weight: .bold))
                .foregroundStyle(Indigo21.muted)
        }
        .padding(.leading, KFSpace.s6)
        .padding(.trailing, KFSpace.s12)
        .frame(height: KFSize.controlMd)
        .background(Indigo21.card, in: Capsule())
        .overlay(Capsule().strokeBorder(Indigo21.line, lineWidth: KFSize.hairline))
        .kfShadow(.e1)
        .contentShape(Capsule())
    }

    private var macUnlockScreen: some View {
        ZStack {
            AmbientLockBackground()
            authLanguageBar
            VStack(spacing: 0) {
                KFAuthHero(title: kfTr("app.name"), tagline: kfTr("app.tagline"), artWidth: authArtWidth)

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
                        identityCapsule(active)
                    }
                    .menuStyle(.button)
                    .buttonStyle(.plain)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .padding(.top, KFSpace.s32)

                    VStack(spacing: 0) {
                        HStack(spacing: KFLayout.inlineGap) {
                            Image(systemName: "key")
                                .font(.system(size: KFSize.iconMd, weight: .medium))
                                .foregroundStyle(Indigo21.sub)
                            Group {
                                if revealUnlockPassword {
                                    TextField("输入主密码（按 Return 解锁）", text: $unlockPassword)
                                } else {
                                    SecureField("输入主密码（按 Return 解锁）", text: $unlockPassword)
                                }
                            }
                            .textFieldStyle(.plain)
                            .font(.kf(.body))
                            .focused($unlockFieldFocused)
                            .onSubmit { Task { await performMacUnlock() } }

                            KFGhostIconButton(revealUnlockPassword ? "eye.slash" : "eye", tint: Indigo21.sub) {
                                revealUnlockPassword.toggle()
                            }
                        }
                        .kfInputChrome(focused: unlockFieldFocused, error: vault.lastErrorMessage != nil, size: .large)
                        .padding(.top, KFSpace.s16)

                        if let err = vault.lastErrorMessage {
                            Text(err)
                                .kfText(.footnote)
                                .foregroundStyle(Indigo21.danger)
                                .multilineTextAlignment(.center)
                                .padding(.top, KFLayout.fieldGap)
                        }

                        if let notice = vault.lastPairedNotice {
                            DesignCallout(icon: "checkmark.shield", title: notice, tone: .ok)
                                .padding(.top, KFLayout.stackGap)
                        }

                        VStack(spacing: KFLayout.stackGap) {
                            if vault.biometricQuickUnlockEnabled {
                                // Quick unlock is the preferred path, so it takes the single primary slot.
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
                                IndigoSecondaryButton("解锁保险库", systemImage: "lock.open", disabled: vault.isBusy) {
                                    Task { await performMacUnlock() }
                                }
                            } else {
                                IndigoPrimaryButton("解锁保险库", systemImage: "lock.open", isLoading: vault.isBusy) {
                                    Task { await performMacUnlock() }
                                }
                            }
                        }
                        .padding(.top, KFSpace.s16)

                        HStack(spacing: KFSpace.s20) {
                            KFTextButton("创建其他身份", style: .footnote) { showCreateWizard = true }
                            KFTextButton("X-Wing 配对接收", style: .footnote) { showPairingSheet = true }
                            KFTextButton("应急卡恢复", tone: .neutral, style: .footnote) { showRecoverySheet = true }
                        }
                        .padding(.top, KFSpace.s16)
                    }
                    .frame(maxWidth: KFLayout.authMaxWidth)
                }

                HStack(spacing: KFSpace.s6) {
                    Image(systemName: "lock")
                    Text("仅在本机离线解包 VaultRootKey，主密码绝不上传")
                }
                .font(.kf(.footnote))
                .foregroundStyle(Indigo21.muted)
                .padding(.top, KFSpace.s32)
            }
            .padding(KFSpace.s40)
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
                .navigationSplitViewColumnWidth(
                    min: KFLayout.sidebarWidth - KFSpace.s24,
                    ideal: KFLayout.sidebarWidth,
                    max: KFLayout.sidebarWidth + KFSpace.s48
                )
        } content: {
            macMiddleColumn
                .navigationSplitViewColumnWidth(
                    min: KFLayout.listWidth - KFSpace.s40,
                    ideal: KFLayout.listWidth,
                    max: KFLayout.listWidth + KFSpace.s64
                )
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

    /// Keyboard order of the sidebar destinations (↑ / ↓ move the selection).
    private var sidebarOrder: [MacSidebarItem] {
        [.allPlatforms, .favorites, .multiAccount, .conflicts,
         .logins, .apiCredentials, .servers, .databases, .secureNotes,
         .syncCenter, .migration, .identitySecurity]
    }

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
                    HStack(spacing: KFLayout.inlineGap) {
                        IdentityAvatarView(glyph: active.glyph, size: KFSize.avatarMd)
                        VStack(alignment: .leading, spacing: KFSpace.s2) {
                            Text(active.displayName)
                                .font(.kf(.headline))
                                .foregroundStyle(Indigo21.ink)
                                .lineLimit(1)
                            Text(active.shortSpaceID)
                                .font(.kf(.footnote).monospaced())
                                .foregroundStyle(Indigo21.muted)
                                .lineLimit(1)
                        }
                        Spacer(minLength: KFSpace.s4)
                        Image(systemName: "chevron.up.chevron.down")
                            .font(.kf(.caption, weight: .semibold))
                            .foregroundStyle(Indigo21.muted)
                    }
                    .padding(KFSpace.s8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Indigo21.card, in: RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous)
                            .strokeBorder(Indigo21.line, lineWidth: KFSize.hairline)
                    )
                    .contentShape(Rectangle())
                }
                .menuStyle(.button)
                .buttonStyle(.plain)
                .menuIndicator(.hidden)
                .padding(.horizontal, KFSpace.s12)
                .padding(.top, KFSpace.s12)
                .padding(.bottom, KFSpace.s4)
            }

            ScrollView {
                VStack(alignment: .leading, spacing: KFSpace.s2) {
                    sidebarGroupLabel("保险库")
                    sidebarRow(.allPlatforms, title: "全部凭据", icon: "lock.rectangle.stack", count: vault.platformGroups().count)
                    sidebarRow(.favorites, title: "个人收藏", icon: "star", count: vault.favoritePlatforms.count)
                    sidebarRow(.multiAccount, title: "多账号平台", icon: "person.2", count: vault.platformGroups().filter(\.isMultiAccount).count)
                    sidebarRow(.conflicts, title: "版本冲突", icon: "arrow.triangle.branch", count: 0, alertCount: vault.conflicts.count)

                    sidebarGroupLabel("按类型")
                    sidebarRow(.logins, title: "网站登录", icon: VaultItemKind.login.sfSymbol, count: vault.platformGroups(kindFilter: .login).count)
                    sidebarRow(.apiCredentials, title: "API 密钥 / AK-SK", icon: VaultItemKind.apiCredential.sfSymbol, count: vault.items.filter { $0.itemKind == .apiCredential }.count)
                    sidebarRow(.servers, title: "服务器 / SSH", icon: VaultItemKind.server.sfSymbol, count: vault.items.filter { $0.itemKind == .server }.count)
                    sidebarRow(.databases, title: "数据库", icon: VaultItemKind.database.sfSymbol, count: vault.items.filter { $0.itemKind == .database }.count)
                    sidebarRow(.secureNotes, title: "安全笔记", icon: VaultItemKind.secureNote.sfSymbol, count: vault.items.filter { $0.itemKind == .secureNote }.count)

                    sidebarGroupLabel("同步与安全")
                    sidebarRow(.syncCenter, title: kfTr("win.navSyncCenter"), icon: "arrow.triangle.2.circlepath", count: 0)
                    sidebarRow(.migration, title: kfTr("migrate.navTitle"), icon: "square.and.arrow.down.on.square", count: 0)
                    sidebarRow(.identitySecurity, title: kfTr("win.navSecurity"), icon: "checkmark.shield", count: 0)
                }
                .padding(.horizontal, KFSpace.s12)
                .padding(.bottom, KFSpace.s12)
            }
            .focusable()
            .focusEffectDisabled()
            .onMoveCommand { direction in
                let order = sidebarOrder
                guard let current = sidebarSelection, let idx = order.firstIndex(of: current) else {
                    sidebarSelection = order.first
                    return
                }
                switch direction {
                case .up: sidebarSelection = order[max(0, idx - 1)]
                case .down: sidebarSelection = order[min(order.count - 1, idx + 1)]
                default: break
                }
            }

            // Bottom Honest Sync Status Card
            if let profile = vault.activeProfile {
                VStack(alignment: .leading, spacing: KFSpace.s6) {
                    InlineSyncStatusLink(state: profile.honestSyncState) {
                        sidebarSelection = profile.hasConflict ? .conflicts : .syncCenter
                    }
                    if let port = vault.lanListeningPort {
                        HStack(spacing: KFSpace.s6) {
                            Circle()
                                .fill(Indigo21.ok)
                                .frame(width: KFSpace.s6, height: KFSpace.s6)
                            Text("LAN 监听中 :\(port)")
                                .font(.kf(.footnote).monospaced())
                                .foregroundStyle(Indigo21.sub)
                        }
                    }
                }
                .padding(KFSpace.s12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Indigo21.card, in: RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous)
                        .strokeBorder(Indigo21.line, lineWidth: KFSize.hairline)
                )
                .padding(KFSpace.s12)
            }
        }
        .background(Indigo21.bg)
    }

    /// Sidebar group name: `caption` semibold · `muted`, 16 above / 4 below.
    private func sidebarGroupLabel(_ title: String) -> some View {
        Text(title)
            .font(.kf(.caption, weight: .semibold))
            .tracking(KFTextStyle.caption.tracking)
            .foregroundStyle(Indigo21.muted)
            .padding(.horizontal, KFSpace.s8)
            .padding(.top, KFSpace.s16)
            .padding(.bottom, KFSpace.s4)
    }

    /// Sidebar item (spec §8): 32 high, `md` radius, `iconMd` glyph + `callout` medium label;
    /// hover `wash`, selected `tint` + `brand` semibold. `alertCount` shows a danger pill instead of a count.
    private func sidebarRow(_ item: MacSidebarItem, title: String, icon: String, count: Int, alertCount: Int = 0) -> some View {
        let isSelected = sidebarSelection == item
        let isHovered = hoveredSidebarItem == item
        let isAlert = alertCount > 0
        let labelColor = isSelected ? Indigo21.brand : (isAlert ? Indigo21.danger : Indigo21.ink)
        let iconColor = isSelected ? Indigo21.brand : (isAlert ? Indigo21.danger : Indigo21.sub)
        return Button {
            sidebarSelection = item
        } label: {
            HStack(spacing: KFLayout.inlineGap) {
                Image(systemName: icon)
                    .symbolVariant(isSelected ? .fill : .none)
                    .font(.system(size: KFSize.iconMd, weight: .medium))
                    .foregroundStyle(iconColor)
                    .frame(width: KFSize.iconLg)
                Text(title)
                    .font(.kf(.callout, weight: isSelected ? .semibold : .medium))
                    .foregroundStyle(labelColor)
                    .lineLimit(1)
                Spacer(minLength: KFSpace.s4)
                if isAlert {
                    KFPill("\(alertCount)", tone: .danger)
                } else if count > 0 {
                    Text("\(count)")
                        .font(.kf(.footnote, weight: .medium))
                        .monospacedDigit()
                        .foregroundStyle(isSelected ? Indigo21.brand : Indigo21.muted)
                }
            }
            .padding(.horizontal, KFSpace.s8)
            .frame(height: KFSpace.s32)
            .background(
                isSelected ? Indigo21.tint : (isHovered ? Indigo21.wash : Color.clear),
                in: RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous)
            )
            .contentShape(Rectangle())
            .animation(KFMotion.quick, value: isHovered)
        }
        .buttonStyle(.plain)
        .onHover { inside in
            if inside {
                hoveredSidebarItem = item
            } else if hoveredSidebarItem == item {
                hoveredSidebarItem = nil
            }
        }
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

    /// Column header: `section` title + trailing accessory.
    private func macColumnHeader<Trailing: View>(_ title: String, @ViewBuilder trailing: () -> Trailing) -> some View {
        HStack(alignment: .center, spacing: KFLayout.inlineGap) {
            Text(title)
                .kfText(.section)
                .foregroundStyle(Indigo21.ink)
                .lineLimit(1)
            Spacer(minLength: KFSpace.s8)
            trailing()
        }
    }

    private var macPlatformListColumn: some View {
        VStack(spacing: 0) {
            HStack(spacing: KFLayout.inlineGap) {
                KFSearchField("搜索网站、AK、服务器或数据库", text: $searchText)

                Picker("", selection: $sortOrder) {
                    ForEach(VaultSortOrder.allCases, id: \.self) { order in
                        Text(order.shortLabel).tag(order)
                    }
                }
                .labelsHidden()
                .pickerStyle(.menu)
                .fixedSize()
            }
            .padding(KFSpace.s12)

            InsetDivider(leading: 0)

            let groups = filteredPlatforms
            if groups.isEmpty {
                VStack(spacing: KFSpace.s8) {
                    Spacer()
                    Image(systemName: "key")
                        .font(.system(size: KFSize.logoMd, weight: .regular))
                        .foregroundStyle(Indigo21.brand)
                        .padding(.bottom, KFSpace.s8)
                    Text(searchText.isEmpty ? "当前分类还没有凭据" : "未找到匹配条目")
                        .kfText(.section)
                        .foregroundStyle(Indigo21.ink)
                        .multilineTextAlignment(.center)
                    if searchText.isEmpty {
                        HStack(spacing: KFLayout.inlineGap) {
                            IndigoSecondaryButton(kfTr("migrate.navTitle"), size: .small, fullWidth: false) {
                                sidebarSelection = .migration
                            }
                            IndigoPrimaryButton(kfTr("app.add"), systemImage: "plus", size: .small, fullWidth: false) {
                                showAddLoginSheet = true
                            }
                        }
                        .padding(.top, KFSpace.s8)
                    }
                    Spacer()
                }
                .frame(maxWidth: .infinity)
                .padding(KFLayout.gutter)
            } else {
                ScrollView {
                    LazyVStack(spacing: KFSpace.s2) {
                        ForEach(groups) { group in
                            platformRow(group)
                        }
                    }
                    .padding(.horizontal, KFSpace.s8)
                    .padding(.vertical, KFSpace.s8)
                }
            }
        }
        .background(Indigo21.bg)
    }

    /// List row (spec §8): `logoMd`, `headline` title, `footnote` subtitle, trailing pill; hover `wash`, selected `tint`.
    private func platformRow(_ group: PlatformGroup) -> some View {
        let isSelected = selectedDomain == group.domain
        let isHovered = hoveredDomain == group.domain
        let hasConflict = vault.conflicts.contains(where: { $0.domain == group.domain })
        return Button {
            selectedDomain = group.domain
            selectedAccountID = group.primaryAccount.id
        } label: {
            HStack(spacing: KFSpace.s12) {
                PlatformLogoView(domain: group.domain, title: group.title, size: KFSize.logoMd, itemKind: group.itemKind)
                VStack(alignment: .leading, spacing: KFSpace.s2) {
                    HStack(spacing: KFSpace.s4) {
                        Text(group.title)
                            .font(.kf(.headline))
                            .foregroundStyle(Indigo21.ink)
                            .lineLimit(1)
                        if group.isFavorite {
                            Image(systemName: "star.fill")
                                .font(.kf(.caption))
                                .foregroundStyle(Indigo21.gold)
                        }
                        if hasConflict {
                            Circle()
                                .fill(Indigo21.danger)
                                .frame(width: KFSpace.s6, height: KFSpace.s6)
                        }
                    }
                    Text(group.isMultiAccount ? group.domain : group.primaryAccount.subtitleText)
                        .font(.kf(.footnote))
                        .foregroundStyle(Indigo21.sub)
                        .lineLimit(1)
                }
                Spacer(minLength: KFSpace.s8)
                if group.isMultiAccount {
                    KFPill("\(group.accounts.count) 个账号", tone: .brand)
                } else if group.itemKind != .login {
                    KFPill(group.itemKind.shortTitle, tone: .neutral)
                }
            }
            .padding(.horizontal, KFLayout.rowPaddingH)
            .padding(.vertical, KFLayout.rowPaddingV)
            .frame(minHeight: KFSize.listRowMin)
            .background(
                isSelected ? Indigo21.tint : (isHovered ? Indigo21.wash : Color.clear),
                in: RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous)
            )
            .contentShape(Rectangle())
            .animation(KFMotion.quick, value: isHovered)
        }
        .buttonStyle(.plain)
        .onHover { inside in
            if inside {
                hoveredDomain = group.domain
            } else if hoveredDomain == group.domain {
                hoveredDomain = nil
            }
        }
    }

    private var macConflictListColumn: some View {
        VStack(alignment: .leading, spacing: 0) {
            macColumnHeader("并发分支冲突") {
                IndigoSecondaryButton("模拟双分支冲突", size: .small, fullWidth: false) {
                    vault.triggerConcurrentConflictDemo()
                    showToast("已构造真实双分支加密冲突")
                }
            }
            .padding(.horizontal, KFSpace.s16)
            .padding(.vertical, KFSpace.s12)

            InsetDivider(leading: 0)

            if vault.conflicts.isEmpty {
                VStack {
                    Spacer()
                    KFEmptyState(
                        systemImage: "checkmark.shield",
                        title: "没有冲突需要合并",
                        message: "当 Mac 与 iPhone 离线同时修改同一账号时，Rust 历史引擎（core/sync）会保留双方分支在这里逐项核对。"
                    )
                    Spacer()
                }
                .padding(.horizontal, KFSpace.s16)
            } else {
                ScrollView {
                    LazyVStack(spacing: KFSpace.s8) {
                        ForEach(vault.conflicts) { conflict in
                            HStack(spacing: KFSpace.s12) {
                                PlatformLogoView(domain: conflict.domain, title: conflict.itemTitle, size: KFSize.logoMd)
                                VStack(alignment: .leading, spacing: KFSpace.s2) {
                                    Text(conflict.itemTitle)
                                        .font(.kf(.headline))
                                        .foregroundStyle(Indigo21.ink)
                                        .lineLimit(1)
                                    Text("\(conflict.branches.count) 个并行分支 · 待双父合并")
                                        .font(.kf(.footnote))
                                        .foregroundStyle(Indigo21.danger)
                                        .lineLimit(1)
                                }
                                Spacer(minLength: 0)
                            }
                            .padding(.horizontal, KFLayout.rowPaddingH)
                            .padding(.vertical, KFLayout.rowPaddingV)
                            .frame(minHeight: KFSize.listRowMin)
                            .background(Indigo21.dangerBg, in: RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous))
                        }
                    }
                    .padding(KFSpace.s8)
                }
            }
        }
        .background(Indigo21.bg)
    }

    private var macSyncSummaryColumn: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                macColumnHeader("同步方式与状态") { EmptyView() }

                if let profile = vault.activeProfile {
                    SyncDeviceArtView(isServerTarget: profile.trustedPeers.isEmpty && profile.synologyHub != nil)
                        .frame(maxWidth: .infinity)

                    GroupedCard {
                        VStack(alignment: .leading, spacing: KFSpace.s4) {
                            KFFieldLabel("匿名空间")
                            Text(profile.spaceIDString)
                                .kfText(.code)
                                .foregroundStyle(Indigo21.ink)
                                .textSelection(.enabled)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, KFLayout.rowPaddingH)
                        .padding(.vertical, KFSpace.s12)
                        InsetDivider()
                        KFKeyValueRow(
                            "本机 LAN 端口",
                            value: vault.lanListeningPort.map { "\($0)" } ?? "未启动",
                            monospaced: true,
                            valueColor: Indigo21.brand
                        )
                        InsetDivider()
                        KFKeyValueRow("加密对象总数", value: "\(vault.items.count) 条账号")
                    }

                    IndigoSecondaryButton("面对面 X-Wing 抗量子配对", systemImage: "qrcode", size: .medium) {
                        showPairingSheet = true
                    }
                }
            }
            .padding(KFSpace.s16)
        }
        .background(Indigo21.bg)
    }

    private var macSecuritySummaryColumn: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                macColumnHeader("本机身份与保护") { EmptyView() }

                if let profile = vault.activeProfile {
                    GroupedCard {
                        VStack(spacing: KFSpace.s8) {
                            IdentityAvatarView(glyph: profile.glyph, size: KFSize.avatarLg)
                            Text(profile.displayName)
                                .kfText(.section)
                                .foregroundStyle(Indigo21.ink)
                            Text("第 \(profile.keyGeneration) 代密钥 · \(profile.shortSpaceID)")
                                .font(.kf(.footnote).monospaced())
                                .foregroundStyle(Indigo21.sub)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.horizontal, KFLayout.cardPadding)
                        .padding(.vertical, KFSpace.s24)
                    }

                    DesignCallout(
                        icon: "checkmark.shield",
                        title: "零明文存储架构",
                        message: "仅在解锁态将单一身份根密钥载入内存；切换身份或锁定立即覆写归零。",
                        tone: .ok
                    )
                }
            }
            .padding(KFSpace.s16)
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
                VStack(spacing: KFSpace.s16) {
                    KeyfoldFoldArtwork(width: 96)
                    Text("选择一个平台查看或管理账号")
                        .kfText(.section)
                        .foregroundStyle(Indigo21.sub)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Indigo21.bg)
            }
        }
    }

    private func showToast(_ msg: String) {
        withAnimation(KFMotion.standard) { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(KFMotion.toastSeconds))
            withAnimation(KFMotion.standard) { if toastMessage == msg { toastMessage = nil } }
        }
    }
}

// MARK: - macOS Detail Subviews

/// Read-only field inside a detail card: `KFFieldLabel` above the value, 2pt apart.
private struct MacFieldValue<Value: View>: View {
    let label: String
    private let value: Value

    init(_ label: String, @ViewBuilder value: () -> Value) {
        self.label = label
        self.value = value()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: KFSpace.s2) {
            KFFieldLabel(label)
            value
                .foregroundStyle(Indigo21.ink)
                .textSelection(.enabled)
        }
    }
}

/// Account switcher chip (KFChip spec) with an optional `micro` "默认" badge.
private struct MacAccountChip: View {
    let title: String
    let isCurrent: Bool
    let isDefault: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: KFSpace.s6) {
                Text(title)
                    .font(.kf(.footnote, weight: isCurrent ? .semibold : .medium))
                    .lineLimit(1)
                if isDefault {
                    Text("默认")
                        .font(.kf(.micro))
                        .padding(.horizontal, KFSpace.s4)
                        .padding(.vertical, KFSpace.s2)
                        .background(isCurrent ? Indigo21.onAction.opacity(0.22) : Indigo21.tint, in: Capsule())
                }
            }
            .foregroundStyle(isCurrent ? Indigo21.onAction : Indigo21.brand)
            .padding(.horizontal, KFSpace.s12)
            .frame(height: KFSize.controlSm)
            .background(isCurrent ? Indigo21.action : Indigo21.card, in: Capsule())
            .overlay(Capsule().strokeBorder(isCurrent ? Color.clear : Indigo21.line, lineWidth: KFSize.hairline))
            .contentShape(Capsule())
        }
        .buttonStyle(KFPressStyle())
    }
}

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
        Group {
            if let account = activeAccount {
                KFMacDetailPane {
                    VStack(alignment: .leading, spacing: KFSpace.s16) {
                        header(account)
                        if account.itemKind == .login && accounts.count > 1 {
                            accountSwitcher(account)
                        }
                    }

                    VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                        credentialsCard(account)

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
                            fieldSection(section, account: account)
                        }

                        if !account.notes.isEmpty {
                            notesCard(account)
                        }

                        // Version & Security Metadata
                        GroupedCard(padding: KFLayout.cardPadding) {
                            VStack(alignment: .leading, spacing: KFSpace.s4) {
                                Label("版本与加密认证", systemImage: "checkmark.shield")
                                    .font(.kf(.callout, weight: .semibold))
                                    .foregroundStyle(Indigo21.ok)
                                Text("HKDF-SHA-256 + AES-256-GCM · \(account.shortRevisionHex) · 第 \(account.keyGeneration) 代")
                                    .font(.kf(.footnote).monospaced())
                                    .foregroundStyle(Indigo21.sub)
                                    .textSelection(.enabled)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
            } else {
                Indigo21.bg
            }
        }
        .onReceive(timer) { tick = $0 }
        .onChange(of: domain) { _, _ in
            revealPassword = false
            revealedExtraIDs.removeAll()
        }
    }

    // Platform + Multi-Account Header
    private func header(_ account: LoginItem) -> some View {
        let isFavorite = accounts.contains(where: \.isFavorite)
        return HStack(alignment: .center, spacing: KFSpace.s16) {
            PlatformLogoView(domain: account.domain, title: account.title, size: KFSize.logoLg, itemKind: account.itemKind)
            VStack(alignment: .leading, spacing: KFSpace.s4) {
                HStack(spacing: KFLayout.inlineGap) {
                    Text(account.title)
                        .kfText(.largeTitle)
                        .foregroundStyle(Indigo21.ink)
                        .lineLimit(1)
                    Button {
                        try? vault.togglePlatformFavorite(domain: domain)
                    } label: {
                        Image(systemName: isFavorite ? "star.fill" : "star")
                            .font(.system(size: KFSize.iconMd, weight: .medium))
                            .foregroundStyle(isFavorite ? Indigo21.gold : Indigo21.hint)
                    }
                    .buttonStyle(KFPressStyle())
                }
                if account.itemKind == .login {
                    HStack(spacing: KFSpace.s4) {
                        Image(systemName: "globe")
                        Text(account.domain)
                    }
                    .font(.kf(.callout))
                    .foregroundStyle(Indigo21.sub)
                    .lineLimit(1)
                } else {
                    HStack(spacing: KFSpace.s4) {
                        Image(systemName: account.itemKind.sfSymbol)
                        Text(account.itemKind.title)
                    }
                    .font(.kf(.callout, weight: .medium))
                    .foregroundStyle(Indigo21.brand)
                    .lineLimit(1)
                }
            }
            Spacer(minLength: KFSpace.s8)

            HStack(spacing: KFLayout.inlineGap) {
                if account.itemKind == .login {
                    IndigoSecondaryButton("添加账号", systemImage: "plus", size: .small, fullWidth: false) {
                        onAddAccountToPlatform(account.title, account.domain)
                    }
                }
                IndigoPrimaryButton("编辑", systemImage: "pencil", size: .small, fullWidth: false) {
                    onEditAccount(account)
                }
            }
        }
    }

    // Multi-account switcher bar when web login platform has > 1 accounts
    private func accountSwitcher(_ account: LoginItem) -> some View {
        VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
            HStack {
                KFFieldLabel("同平台账号（\(accounts.count)）")
                Spacer()
                if account.id != accounts.first?.id {
                    KFTextButton("设为默认账号", style: .footnote) {
                        vault.setDefaultAccount(account.id, forDomain: account.domain)
                        onToast("已将 \(account.username) 设为默认账号")
                    }
                }
            }
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: KFLayout.inlineGap) {
                    ForEach(Array(accounts.enumerated()), id: \.element.id) { idx, acc in
                        MacAccountChip(title: acc.username, isCurrent: acc.id == account.id, isDefault: idx == 0) {
                            selectedAccountID = acc.id
                            revealPassword = false
                            revealedExtraIDs.removeAll()
                        }
                    }
                }
            }
        }
    }

    // Core Credentials Card (tailored per itemKind)
    @ViewBuilder
    private func credentialsCard(_ account: LoginItem) -> some View {
        let showUser = account.itemKind == .login || !account.username.isEmpty
        let showSecret = account.itemKind == .login || !account.password.isEmpty
        if showUser || showSecret {
            GroupedCard {
                if showUser {
                    HStack(spacing: KFSpace.s8) {
                        MacFieldValue(account.itemKind.usernameLabel) {
                            Text(account.username)
                                .font(account.itemKind == .login ? .kf(.body, weight: .medium) : .kf(.code))
                        }
                        Spacer(minLength: KFSpace.s8)
                        KFGhostIconButton("doc.on.doc") {
                            copyTemporary(account.username, label: account.itemKind.usernameLabel)
                        }
                    }
                    .padding(.horizontal, KFLayout.cardPadding)
                    .padding(.vertical, KFSpace.s12)
                }

                if showUser && showSecret {
                    InsetDivider(leading: KFLayout.cardPadding)
                }

                if showSecret {
                    HStack(spacing: KFSpace.s4) {
                        MacFieldValue(account.itemKind.passwordLabel) {
                            Text(revealPassword ? account.password : String(repeating: "•", count: max(12, min(account.password.count, 18))))
                                .kfText(.secret)
                        }
                        Spacer(minLength: KFSpace.s8)
                        KFGhostIconButton(revealPassword ? "eye.slash" : "eye", tint: Indigo21.sub) {
                            revealPassword.toggle()
                        }
                        KFGhostIconButton("doc.on.doc") {
                            copyTemporary(account.password, label: account.itemKind.passwordLabel)
                        }
                    }
                    .padding(.horizontal, KFLayout.cardPadding)
                    .padding(.vertical, KFSpace.s12)
                }
            }
        }
    }

    @ViewBuilder
    private func fieldSection(_ section: FieldSection, account: LoginItem) -> some View {
        let visibleFields = section.fields.filter { $0.id != account.primaryOTPField?.id }
        if !visibleFields.isEmpty {
            VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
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
                                .kfText(.section)
                                .foregroundStyle(Indigo21.ink)
                            Spacer()
                            Image(systemName: collapsedSectionIDs.contains(section.id) ? "chevron.right" : "chevron.down")
                                .font(.kf(.footnote, weight: .semibold))
                                .foregroundStyle(Indigo21.muted)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .padding(.top, KFSpace.s12)
                }

                if !collapsedSectionIDs.contains(section.id) {
                    GroupedCard {
                        ForEach(Array(visibleFields.enumerated()), id: \.element.id) { idx, field in
                            if idx > 0 {
                                InsetDivider(leading: KFLayout.cardPadding + KFSize.logoSm + KFSpace.s12)
                            }
                            let isShown = revealedExtraIDs.contains(field.id)
                            let text = (field.type.isSecret && !isShown) ? "••••••••••" : (field.type == .address ? field.displayPreview : field.value)
                            HStack(spacing: KFSpace.s12) {
                                ExtraFieldIconBadge(type: field.type, size: KFSize.logoSm)
                                MacFieldValue(field.label) {
                                    Text(text).font(.kf(.body, weight: .medium))
                                }
                                Spacer(minLength: KFSpace.s8)
                                HStack(spacing: KFSpace.s4) {
                                    if field.type.isSecret {
                                        KFGhostIconButton(isShown ? "eye.slash" : "eye", tint: Indigo21.sub) {
                                            if isShown { revealedExtraIDs.remove(field.id) }
                                            else { revealedExtraIDs.insert(field.id) }
                                        }
                                    }
                                    KFGhostIconButton("doc.on.doc") {
                                        copyTemporary(field.type == .address ? field.displayPreview : field.value, label: field.type.copyActionTitle)
                                    }
                                }
                            }
                            .padding(.horizontal, KFLayout.cardPadding)
                            .padding(.vertical, KFSpace.s12)
                        }
                    }
                }
            }
        }
    }

    private func notesCard(_ account: LoginItem) -> some View {
        GroupedCard(padding: KFLayout.cardPadding) {
            VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                HStack {
                    KFFieldLabel(account.itemKind == .secureNote ? "加密内容" : "备注")
                    Spacer()
                    if account.itemKind == .secureNote {
                        KFTextButton("复制正文", systemImage: "doc.on.doc", style: .footnote) {
                            copyTemporary(account.notes, label: "加密内容")
                        }
                    }
                }
                Text(account.notes)
                    .kfText(account.itemKind == .secureNote ? .code : .body)
                    .foregroundStyle(Indigo21.ink)
                    .textSelection(.enabled)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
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
        KFMacDetailPane {
            KFMacPaneHeader(
                "并发分支冲突合并工作台",
                subtitle: "Rust 历史状态机（core/sync）拒绝按时间戳静默覆盖；选择保留版本后将写入带双父版本的不可变合并密文。"
            )

            if vault.conflicts.isEmpty {
                DesignCallout(
                    icon: "checkmark.shield",
                    title: "所有历史分支均已收敛（SingleHead）",
                    message: "当前没有需要手动处理的冲突。如需测试，可在左侧点击「模拟双分支冲突」生成两份真实加密分支。",
                    tone: .ok
                )
            } else {
                ForEach(vault.conflicts) { conflict in
                    VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
                        HStack(spacing: KFSpace.s12) {
                            PlatformLogoView(domain: conflict.domain, title: conflict.itemTitle, size: KFSize.logoMd)
                            VStack(alignment: .leading, spacing: KFSpace.s2) {
                                Text(conflict.itemTitle)
                                    .kfText(.section)
                                    .foregroundStyle(Indigo21.ink)
                                Text("\(conflict.domain) · \(conflict.branches.count) 个并行分支")
                                    .font(.kf(.footnote))
                                    .foregroundStyle(Indigo21.danger)
                            }
                        }

                        HStack(alignment: .top, spacing: KFLayout.stackGap) {
                            ForEach(Array(conflict.branches.enumerated()), id: \.element.revisionID) { idx, branch in
                                branchCard(conflict: conflict, branch: branch, index: idx)
                            }
                        }
                    }
                }
            }
        }
    }

    private func branchCard(conflict: ConflictBranch, branch: LoginItem, index idx: Int) -> some View {
        let shown = revealedRevs.contains(branch.revisionID)
        return GroupedCard(padding: KFLayout.cardPadding) {
            VStack(alignment: .leading, spacing: KFLayout.formGap) {
                HStack(spacing: KFLayout.inlineGap) {
                    Text(idx == 0 ? "分支 A · \(branch.authorDeviceName)" : "分支 B · \(branch.authorDeviceName)")
                        .font(.kf(.headline))
                        .foregroundStyle(Indigo21.brand)
                        .lineLimit(1)
                    Spacer(minLength: KFSpace.s4)
                    Text(branch.shortRevisionHex)
                        .font(.kf(.footnote).monospaced())
                        .foregroundStyle(Indigo21.muted)
                }
                InsetDivider(leading: 0)
                diffField("用户名", value: branch.username)
                HStack(spacing: KFSpace.s4) {
                    MacFieldValue("密码") {
                        Text(shown ? branch.password : "••••••••••••")
                            .font(.kf(.code))
                    }
                    Spacer(minLength: KFSpace.s8)
                    KFGhostIconButton(shown ? "eye.slash" : "eye", tint: Indigo21.sub) {
                        if shown { revealedRevs.remove(branch.revisionID) }
                        else { revealedRevs.insert(branch.revisionID) }
                    }
                }
                diffField("备注", value: branch.notes.isEmpty ? "（空）" : branch.notes)

                IndigoSecondaryButton("采纳此版本并写入双父合并", size: .medium) {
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
        }
    }

    private func diffField(_ label: String, value: String) -> some View {
        MacFieldValue(label) {
            Text(value).font(.kf(.body))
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

    @State private var peerHost: String = "127.0.0.1"
    @State private var peerPort: String = ""

    /// Width of the short port field (fits five digits).
    private let portFieldWidth: CGFloat = 88

    var body: some View {
        KFMacDetailPane {
            KFMacPaneHeader(
                "双通道端到端加密同步中心",
                subtitle: "局域网设备直连与群晖/自建中心交换完全相同的不可变 .kfobj 密文对象（底层由共享 Rust KFS1 协议驱动）。"
            )

            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: 300), spacing: KFLayout.stackGap, alignment: .top)],
                alignment: .leading,
                spacing: KFLayout.stackGap
            ) {
                lanCard
                hubCard
            }

            // Live Sync Activity Log
            if !vault.syncActivityLog.isEmpty {
                VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
                    KFSectionHeader("最近同步校验日志")
                    KFCodeBlock(vault.syncActivityLog.joined(separator: "\n"))
                }
            }
        }
    }

    // Card 1: LAN Direct Peer Sync
    private var lanCard: some View {
        GroupedCard(padding: KFLayout.cardPadding) {
            VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                HStack(spacing: KFLayout.inlineGap) {
                    Label("局域网设备直连", systemImage: "laptopcomputer.and.iphone")
                        .font(.kf(.headline))
                        .foregroundStyle(Indigo21.ink)
                    Spacer(minLength: KFSpace.s4)
                    if let p = vault.lanListeningPort {
                        KFPill("监听 :\(p)", tone: .ok)
                    }
                }

                if !bonjour.discoveredPeers.isEmpty {
                    VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                        KFFieldLabel("Bonjour 发现的设备")
                        ForEach(bonjour.discoveredPeers) { peer in
                            HStack(spacing: KFLayout.inlineGap) {
                                Text(peer.displayName)
                                    .font(.kf(.body, weight: .medium))
                                    .foregroundStyle(Indigo21.ink)
                                    .lineLimit(1)
                                Spacer(minLength: KFSpace.s4)
                                IndigoSecondaryButton("直连同步", size: .small, fullWidth: false) {
                                    Task {
                                        do {
                                            let sum = try await vault.syncWithLANPeer(endpoint: peer.endpoint, peerDisplayName: peer.displayName)
                                            onToast("已与 \(peer.displayName) 直连核验（上传 \(sum.uploadedCount) / 下载 \(sum.downloadedCount)）")
                                        } catch {
                                            onToast(error.localizedDescription)
                                        }
                                    }
                                }
                            }
                            .padding(.leading, KFSpace.s12)
                            .padding(.trailing, KFSpace.s4)
                            .padding(.vertical, KFSpace.s4)
                            .background(Indigo21.bg, in: RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous))
                        }
                    }
                } else {
                    Text("正在局域网扫描 _keyfold._tcp … 也可直接填写对端 IP 与端口发起直连。")
                        .kfText(.callout)
                        .foregroundStyle(Indigo21.sub)
                        .fixedSize(horizontal: false, vertical: true)
                }

                HStack(spacing: KFLayout.inlineGap) {
                    TextField("127.0.0.1", text: $peerHost)
                        .textFieldStyle(.plain)
                        .font(.kf(.code))
                        .kfInputChrome()
                    TextField("端口", text: $peerPort)
                        .textFieldStyle(.plain)
                        .font(.kf(.code))
                        .kfInputChrome()
                        .frame(width: portFieldWidth)
                    IndigoSecondaryButton("连接同步", size: .medium, fullWidth: false) {
                        guard let port = UInt16(peerPort.trimmingCharacters(in: .whitespacesAndNewlines)) else {
                            onToast("请输入有效端口号")
                            return
                        }
                        Task {
                            do {
                                let sum = try await vault.syncWithLANPeer(host: peerHost, port: port)
                                onToast("直连核验完成：上传 \(sum.uploadedCount)，下载 \(sum.downloadedCount)")
                            } catch {
                                onToast(error.localizedDescription)
                            }
                        }
                    }
                }

                InsetDivider(leading: 0)

                // Side by side when the pane is wide enough; stacked (never truncated) when it is not.
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: KFLayout.inlineGap) {
                        lanPairingButton
                        Spacer(minLength: KFSpace.s4)
                        lanConflictDemoButton
                    }
                    VStack(alignment: .leading, spacing: KFSpace.s8) {
                        lanPairingButton
                        lanConflictDemoButton
                    }
                }
            }
        }
    }

    private var lanPairingButton: some View {
        IndigoSecondaryButton("面对面 X-Wing 配对…", systemImage: "qrcode", size: .small, fullWidth: false, action: onOpenPairing)
            .fixedSize()
    }

    private var lanConflictDemoButton: some View {
        KFTextButton("生成双分支冲突测试", tone: .neutral, style: .footnote) {
            vault.triggerConcurrentConflictDemo()
            onToast("已生成真实加密双分支冲突，请切换左侧「版本冲突」查看")
        }
        .fixedSize()
    }

    // Card 2: Synology / Self-Hosted keyfold-syncd Hub
    private var hubCard: some View {
        GroupedCard(padding: KFLayout.cardPadding) {
            VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                Label("群晖 / 自建同步中心", systemImage: "server.rack")
                    .font(.kf(.headline))
                    .foregroundStyle(Indigo21.ink)

                if let hub = vault.activeProfile?.synologyHub, hub.isApprovedByDSM {
                    DesignCallout(
                        icon: hub.isSimulatedOffline ? "wifi.slash" : "cloud",
                        title: hub.isSimulatedOffline ? "中心当前离线 · 本机数据安全" : "群晖已绑定 · 同步后标记为未独立核验",
                        message: hub.endpointURL,
                        tone: .pending
                    )

                    HStack(spacing: KFLayout.inlineGap) {
                        Spacer(minLength: 0)
                        IndigoSecondaryButton("解绑", isDestructive: true, size: .medium, fullWidth: false) {
                            vault.unbindSynologyHub()
                            onToast("已断开与同步中心的绑定（不撤销设备密钥）")
                        }
                        IndigoPrimaryButton("立即异步同步", systemImage: "arrow.triangle.2.circlepath", isLoading: vault.isSyncing, size: .medium, fullWidth: false) {
                            Task {
                                await vault.runSynologyAsyncSync()
                                onToast("已完成与自建中心的同步交互")
                            }
                        }
                    }
                } else {
                    Text("尚未绑定群晖 DSM 或自建 keyfold-syncd 服务。中心只做盲密文存储，绝不接收主密码与 Secret Key。")
                        .kfText(.callout)
                        .foregroundStyle(Indigo21.sub)
                        .fixedSize(horizontal: false, vertical: true)

                    IndigoPrimaryButton("绑定自建中心 / 群晖", systemImage: "link", size: .medium, fullWidth: false) {
                        onOpenBindHub()
                    }
                }
            }
        }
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
        KFMacDetailPane {
            KFMacPaneHeader(kfTr("win.securityTitle"))

            if let profile = vault.activeProfile {
                VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
                    KFSectionHeader(kfTr("autofill.sectionTitle"))
                    VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                        AutoFillSettingsCard(vault: vault)

                        GroupedCard {
                            KeyfoldLanguageSettingsRow()
                            InsetDivider(leadingIcon: KFSize.logoSm)
                            actionRow("\(kfTr("auth.changePassword")) · \(kfTr("auth.changePasswordSub"))", icon: "key", action: onChangePassword)
                            InsetDivider(leadingIcon: KFSize.logoSm)
                            actionRow(kfTr("auth.emergencyKit"), icon: "creditcard", action: onShowEmergencyKit)
                            InsetDivider(leadingIcon: KFSize.logoSm)
                            actionRow(kfTr("sync.pairModalTitle"), icon: "qrcode", action: onOpenPairing)
                            InsetDivider(leadingIcon: KFSize.logoSm)
                            actionRow(kfTr("auth.createNew"), icon: "person.badge.plus", action: onCreateNewIdentity)
                        }

                        SupportLinks()
                    }
                }

                VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
                    KFSectionHeader(kfTr("win.trustedDevices", ["count": "\(profile.trustedPeers.count + 1)"]))
                    GroupedCard {
                        KFRow(
                            "Mac \(kfTr("win.thisDevice"))",
                            leading: { KFIconTile("laptopcomputer") },
                            trailing: { KFPill(kfTr("win.currentSession"), tone: .ok) }
                        )

                        ForEach(profile.trustedPeers) { peer in
                            InsetDivider(leadingIcon: KFSize.logoSm)
                            KFRow(
                                peer.name,
                                leading: { KFIconTile("iphone") },
                                trailing: {
                                    Text(peer.mldsa65Fingerprint)
                                        .font(.kf(.footnote).monospaced())
                                        .foregroundStyle(Indigo21.sub)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                            )
                        }
                    }
                }

                IndigoSecondaryButton(kfTr("app.lockNow"), systemImage: "lock", size: .medium, fullWidth: false) {
                    vault.lockCurrentSession()
                }
            }
        }
    }

    private func actionRow(_ title: String, icon: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            KFRow(title, showsChevron: true, leading: { KFIconTile(icon) })
        }
        .buttonStyle(.plain)
    }
}

private struct MacEmergencyKitSheet: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            KFSheetHeader("离线应急卡") { dismiss() }
                .padding(.horizontal, KFSpace.s24)
                .padding(.vertical, KFSpace.s16)

            InsetDivider(leading: 0)

            ScrollView {
                VStack(alignment: .leading, spacing: KFLayout.stackGap) {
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
                            .kfText(.callout)
                            .foregroundStyle(Indigo21.danger)
                    }
                }
                .padding(KFSpace.s24)
            }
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
