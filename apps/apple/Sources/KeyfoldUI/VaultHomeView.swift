import KeyfoldCore
import SwiftUI

/// Vault home. Above the list there are only four layers: the vault title (tap to switch
/// vaults), the honest sync status, one row of kind filters and the favorites grid. Search
/// has its own button next to the main tabs.
public struct VaultHomeView: View {
    @ObservedObject var vault: VaultController
    @State private var showSync = false
    @State private var showBackup = false
    let onReceiveIdentity: () -> Void
    let onAddNewIdentity: () -> Void

    @State private var selectedKindFilter: VaultItemKind? = nil
    @State private var sortOrder: VaultSortOrder = .recent
    @State private var showIdentitySwitcher: Bool = false
    @State private var showAddNewItem: Bool = false
    @State private var showCreateVault: Bool = false
    @State private var showManageVaults: Bool = false
    @State private var pendingDeleteItem: LoginItem? = nil
    @State private var toastMessage: String? = nil

    public init(
        vault: VaultController,
        onReceiveIdentity: @escaping () -> Void,
        onAddNewIdentity: @escaping () -> Void
    ) {
        self.vault = vault
        self.onReceiveIdentity = onReceiveIdentity
        self.onAddNewIdentity = onAddNewIdentity
    }

    private var platforms: [PlatformGroup] {
        vault.platformGroups(
            sortOrder: sortOrder,
            kindFilter: selectedKindFilter,
            vaultID: vault.selectedVaultID
        )
    }

    private var favorites: [PlatformGroup] {
        Array(vault.favoritePlatforms(inVault: vault.selectedVaultID).prefix(8))
    }

    private var titleText: String {
        if let active = vault.activeVault { return active.name }
        if vault.vaults.count == 1, let only = vault.vaults.first { return only.name }
        return kfTr("vault.allVaults")
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    titleMenu

                    if let profile = vault.activeProfile {
                        let warning = profile.hasConflict || profile.missingParentHex != nil
                        let remind = !warning && profile.isOnlyOnThisDevice && vault.backupStatus?.remind == true
                        Button { if remind { showBackup = true } else { showSync = true } } label: {
                            HStack(spacing: 6) {
                                Image(systemName: warning || remind ? "exclamationmark.triangle" : "lock.shield")
                                    .foregroundStyle(warning ? Indigo21.danger : remind ? Indigo21.pending : Indigo21.ok)
                                Text(remind ? kfTr("backup.onlyHere") : profile.syncDisplayTitle())
                                    .foregroundStyle(Indigo21.sub)
                                    .multilineTextAlignment(.leading)
                                Spacer(minLength: 0)
                                Label(kfTr(remind ? "backup.title"
                                           : profile.honestSyncState == .localOnly ? "settings.configure" : "sync.tab"),
                                      systemImage: remind ? "archivebox" : "arrow.triangle.2.circlepath")
                                    .foregroundStyle(Indigo21.brand)
                                    .fixedSize()
                            }
                            .font(.system(size: 14, weight: .medium))
                            .frame(minHeight: 42)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }

                    kindFilterStrip
                        .padding(.top, 16)

                    if !favorites.isEmpty {
                        sectionHeader(kfTr("app.favorites"))
                        LazyVGrid(
                            columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 4),
                            spacing: 10
                        ) {
                            ForEach(favorites) { group in
                                NavigationLink {
                                    PlatformDestinationView(vault: vault, group: group)
                                } label: {
                                    FavoritePlatformTile(group: group)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }

                    HStack(alignment: .firstTextBaseline) {
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Text(selectedKindFilter?.title ?? kfTr("app.allItems"))
                                .font(.system(size: 20, weight: .bold))
                                .foregroundStyle(Indigo21.ink)
                            Text("\(platforms.count)")
                                .font(.system(size: 15, weight: .medium))
                                .monospacedDigit()
                                .foregroundStyle(Indigo21.sub)
                        }
                        Spacer()
                        sortMenu
                    }
                    .padding(.top, 24)
                    .padding(.bottom, 10)
                    .padding(.horizontal, 4)

                    if platforms.isEmpty {
                        emptyStateView
                    } else {
                        GroupedCard {
                            ForEach(Array(platforms.enumerated()), id: \.element.id) { idx, group in
                                if idx > 0 {
                                    InsetDivider(leading: 72)
                                }
                                NavigationLink {
                                    PlatformDestinationView(vault: vault, group: group)
                                } label: {
                                    let badgeVault: VaultRecord? = (vault.selectedVaultID == nil && vault.vaults.count > 1 && !group.isMultiAccount)
                                        ? vault.vault(for: group.primaryAccount.vaultID)
                                        : nil
                                    PlatformListRow(group: group, isSearching: false, badgeVault: badgeVault)
                                }
                                .buttonStyle(.plain)
                                .contextMenu {
                                    if !group.isMultiAccount {
                                        let target = group.primaryAccount
                                        Button {
                                            if (try? vault.archiveItem(target.id)) != nil {
                                                showToast(kfTr("item.archivedToast", ["title": target.title]))
                                            }
                                        } label: {
                                            Label(kfTr("item.archive"), systemImage: "archivebox")
                                        }
                                        Button(role: .destructive) {
                                            pendingDeleteItem = target
                                        } label: {
                                            Label(kfTr("app.delete"), systemImage: "trash")
                                        }
                                    }
                                }
                            }
                        }
                    }

                    sectionHeader(kfTr("item.organizeSection"))
                    GroupedCard {
                        NavigationLink {
                            ArchivedItemsView(vault: vault)
                        } label: {
                            organizeLinkRow(
                                icon: "archivebox",
                                title: kfTr("item.archived"),
                                count: vault.archivedItems.count,
                                tint: Indigo21.brand
                            )
                        }
                        .buttonStyle(.plain)

                        InsetDivider(leading: 62)

                        NavigationLink {
                            RecentlyDeletedView(vault: vault)
                        } label: {
                            organizeLinkRow(
                                icon: "trash",
                                title: kfTr("item.recentlyDeleted"),
                                count: vault.deletedItems.count,
                                tint: Indigo21.danger
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.bottom, 28)
            }
            .overlay(alignment: .bottom) {
                if let toastMessage {
                    DesignToastBanner(toastMessage).padding(.bottom, 16)
                }
            }
            .background(Indigo21.bg.ignoresSafeArea())
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .mobileDock(vault: vault)
            .toolbar { toolbarContent }
            .navigationDestination(isPresented: $showBackup) {
                IdentitySecurityView(vault: vault, onReceiveIdentity: onReceiveIdentity)
            }
            .navigationDestination(isPresented: $showSync) {
                SyncHubView(vault: vault, onReceiveIdentity: onReceiveIdentity)
            }
            .sheet(isPresented: $showIdentitySwitcher) {
                IdentitySwitcherSheet(
                    vault: vault,
                    isFromUnlockScreen: false,
                    onAddNewIdentity: {
                        showIdentitySwitcher = false
                        onAddNewIdentity()
                    }
                )
                .presentationDetents([.medium, .large])
                .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $showAddNewItem) {
                AddLoginItemView(vault: vault, mode: .newLogin, initialVaultID: vault.selectedVaultID)
            }
            .sheet(isPresented: $showCreateVault) {
                VaultEditorSheet(vault: vault) { created in
                    vault.selectedVaultID = created.id
                }
                .presentationDetents([.large])
                .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $showManageVaults) {
                VaultManagerSheet(vault: vault)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
            .alert(
                kfTr("item.moveToTrashTitle"),
                isPresented: Binding(
                    get: { pendingDeleteItem != nil },
                    set: { if !$0 { pendingDeleteItem = nil } }
                ),
                presenting: pendingDeleteItem
            ) { target in
                Button(kfTr("item.moveToTrashConfirm"), role: .destructive) {
                    if (try? vault.deleteItem(target.id)) != nil {
                        showToast(kfTr("item.movedToTrashToast", ["title": target.title]))
                    }
                }
                Button(kfTr("app.cancel"), role: .cancel) {}
            } message: { target in
                Text(kfTr("item.moveToTrashMsg", ["title": target.title]))
            }
        }
    }

    private func organizeLinkRow(icon: String, title: String, count: Int, tint: Color) -> some View {
        HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(tint == Indigo21.danger ? Indigo21.dangerBg : Indigo21.tint)
                Image(systemName: icon)
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(tint)
            }
            .frame(width: 34, height: 34)

            Text(title)
                .font(.system(size: 16, weight: .medium))
                .foregroundStyle(Indigo21.ink)
            Spacer()
            if count > 0 {
                Text("\(count)")
                    .font(.system(size: 14.5, weight: .medium))
                    .monospacedDigit()
                    .foregroundStyle(Indigo21.sub)
            }
            Image(systemName: "chevron.right")
                .font(.system(size: 12, weight: .bold))
                .foregroundStyle(Indigo21.hint)
        }
        .padding(.horizontal, 16)
        .frame(minHeight: 54)
        .contentShape(Rectangle())
    }

    private func showToast(_ msg: String) {
        withAnimation { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(2.4))
            withAnimation { if toastMessage == msg { toastMessage = nil } }
        }
    }

    // MARK: - Toolbar

    @ToolbarContentBuilder
    private var toolbarContent: some ToolbarContent {
        #if os(iOS)
        ToolbarItem(placement: .topBarLeading) { identityButton }
        ToolbarItemGroup(placement: .topBarTrailing) { trailingButtons }
        #else
        ToolbarItem(placement: .navigation) { identityButton }
        ToolbarItemGroup(placement: .primaryAction) { trailingButtons }
        #endif
    }

    @ViewBuilder
    private var identityButton: some View {
        if let profile = vault.activeProfile {
            Button {
                showIdentitySwitcher = true
            } label: {
                IdentityAvatarView(glyph: profile.glyph, size: 32)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(profile.displayName)
            .accessibilityHint(kfTr("auth.switchIdentity"))
        }
    }

    @ViewBuilder
    private var trailingButtons: some View {
        Button {
            vault.lockCurrentSession()
        } label: {
            Image(systemName: "lock")
        }
        .accessibilityLabel(kfTr("app.lockNow"))

        Button {
            showAddNewItem = true
        } label: {
            Image(systemName: "plus")
                .fontWeight(.semibold)
                .foregroundStyle(Indigo21.brand)
        }
        .accessibilityLabel(kfTr("app.add"))
    }

    // MARK: - Title & filters

    private var titleMenu: some View {
        Menu {
            Button {
                vault.selectedVaultID = nil
            } label: {
                Label(
                    "\(kfTr("vault.allVaults")) · \(vault.items.count)",
                    systemImage: vault.selectedVaultID == nil ? "checkmark" : "square.stack.3d.up"
                )
            }
            ForEach(vault.vaults) { v in
                Button {
                    vault.selectedVaultID = v.id
                } label: {
                    Label(
                        "\(v.name) · \(vault.itemCount(inVault: v.id))",
                        systemImage: vault.selectedVaultID == v.id ? "checkmark" : v.icon.sfSymbol
                    )
                }
            }
            Divider()
            Button {
                showCreateVault = true
            } label: {
                Label(kfTr("vault.create"), systemImage: "plus")
            }
            Button {
                showManageVaults = true
            } label: {
                Label(kfTr("vault.manage"), systemImage: "slider.horizontal.3")
            }
        } label: {
            HStack(alignment: .center, spacing: 8) {
                Text(titleText)
                    .font(.system(size: 34, weight: .bold))
                    .tracking(-0.8)
                    .foregroundStyle(Indigo21.ink)
                    .lineLimit(1)
                Image(systemName: "chevron.down")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(Indigo21.brand)
                    .frame(width: 26, height: 26)
                    .background(Indigo21.tint, in: Circle())
                    .padding(.top, 4)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(titleText)
        .accessibilityHint(kfTr("ui.switchVault"))
        .padding(.top, 2)
    }

    private var kindFilterStrip: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                kindFilterPill(
                    title: kfTr("app.all"),
                    icon: "square.grid.2x2",
                    count: nil,
                    active: selectedKindFilter == nil
                ) {
                    selectedKindFilter = nil
                }
                ForEach(VaultItemKind.allCases, id: \.self) { kind in
                    kindFilterPill(title: kind.shortTitle, icon: nil, count: nil, active: selectedKindFilter == kind) {
                        selectedKindFilter = (selectedKindFilter == kind) ? nil : kind
                    }
                }
            }
            .padding(.horizontal, Indigo21.gutter)
            .padding(.vertical, 2)
        }
        .padding(.horizontal, -Indigo21.gutter)
    }

    private func kindFilterPill(
        title: String,
        icon: String?,
        count: Int?,
        active: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                if let icon {
                    Image(systemName: icon).font(.system(size: 12, weight: .semibold))
                }
                Text(title).font(.system(size: 14, weight: .semibold))
                if let count {
                    Text("\(count)")
                        .font(.system(size: 13, weight: .semibold))
                        .monospacedDigit()
                        .opacity(0.65)
                }
            }
            .foregroundStyle(active ? .white : Indigo21.ink)
            .padding(.horizontal, 13)
            .frame(height: 34)
            .background(active ? Indigo21.action : Indigo21.card, in: Capsule())
            .overlay(Capsule().strokeBorder(Indigo21.line, lineWidth: active ? 0 : 0.75))
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(active ? .isSelected : [])
    }

    private var sortMenu: some View {
        Menu {
            Picker(selection: $sortOrder) {
                ForEach(VaultSortOrder.allCases, id: \.self) { option in
                    Text(option.label).tag(option)
                }
            } label: {
                EmptyView()
            }
            .pickerStyle(.inline)
        } label: {
            HStack(spacing: 4) {
                Image(systemName: "arrow.up.arrow.down")
                    .font(.system(size: 12, weight: .semibold))
                Text(sortOrder.shortLabel)
                    .font(.system(size: 15, weight: .semibold))
            }
            .foregroundStyle(Indigo21.brand)
        }
        .buttonStyle(.plain)
    }

    private func sectionHeader(_ title: String) -> some View {
        Text(title)
            .font(.system(size: 20, weight: .bold))
            .foregroundStyle(Indigo21.ink)
            .padding(.top, 24)
            .padding(.bottom, 10)
            .padding(.horizontal, 4)
    }

    private var emptyStateView: some View {
        VStack(spacing: 10) {
            Image(systemName: "key")
                .font(.system(size: 38, weight: .light))
                .foregroundStyle(Indigo21.brand)
                .padding(.bottom, 4)
            Text("还没有登录信息")
                .font(.system(size: 19, weight: .semibold))
                .foregroundStyle(Indigo21.ink)
            Button {
                showAddNewItem = true
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "plus")
                    Text("添加第一条登录信息")
                }
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(Indigo21.brand)
                .padding(.top, 4)
            }
            .buttonStyle(.plain)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 60)
    }
}

/// Opens the multi-account overview for shared domains, otherwise the item itself.
struct PlatformDestinationView: View {
    @ObservedObject var vault: VaultController
    let group: PlatformGroup

    var body: some View {
        if group.isMultiAccount {
            PlatformAccountsView(vault: vault, domain: group.domain)
        } else {
            ItemDetailView(vault: vault, itemID: group.primaryAccount.id)
        }
    }
}

/// System search tab: recent items while the field is empty, matches across every vault while typing.
public struct VaultSearchView: View {
    @ObservedObject var vault: VaultController
    @State private var query: String = ""
    @FocusState private var searchFocused: Bool

    public init(vault: VaultController) {
        self.vault = vault
    }

    private var trimmedQuery: String {
        query.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var results: [PlatformGroup] {
        let groups = vault.platformGroups(matching: trimmedQuery, sortOrder: .recent)
        return trimmedQuery.isEmpty ? Array(groups.prefix(12)) : groups
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    if results.isEmpty {
                        VStack(spacing: 10) {
                            Image(systemName: "magnifyingglass")
                                .font(.system(size: 38, weight: .light))
                                .foregroundStyle(Indigo21.brand)
                                .padding(.bottom, 4)
                            Text(kfTr("ui.searchEmpty"))
                                .font(.system(size: 19, weight: .semibold))
                                .foregroundStyle(Indigo21.ink)
                            Text(kfTr("ui.searchEmptySub"))
                                .font(.system(size: 14))
                                .foregroundStyle(Indigo21.sub)
                                .multilineTextAlignment(.center)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 80)
                    } else {
                        Text(trimmedQuery.isEmpty ? kfTr("win.sortRecent") : "\(results.count)")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(Indigo21.sub)
                            .padding(.horizontal, 4)
                            .padding(.top, 8)
                            .padding(.bottom, 8)

                        GroupedCard {
                            ForEach(Array(results.enumerated()), id: \.element.id) { idx, group in
                                if idx > 0 { InsetDivider(leading: 72) }
                                NavigationLink {
                                    PlatformDestinationView(vault: vault, group: group)
                                } label: {
                                    PlatformListRow(
                                        group: group,
                                        isSearching: !trimmedQuery.isEmpty,
                                        badgeVault: vault.vaults.count > 1 && !group.isMultiAccount
                                            ? vault.vault(for: group.primaryAccount.vaultID)
                                            : nil
                                    )
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.bottom, 28)
            }
            .background(Indigo21.bg.ignoresSafeArea())
            .mobileDock(vault: vault)
            .navigationTitle(kfTr("app.search"))
            #if os(iOS)
            .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always),
                        prompt: kfTr("win.searchPlaceholder"))
            .searchFocused($searchFocused)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .onAppear { searchFocused = true }
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button { vault.lockCurrentSession() } label: { Image(systemName: "lock") }
                        .accessibilityLabel(kfTr("app.lockNow"))
                }
            }
            #else
            .searchable(text: $query, prompt: kfTr("win.searchPlaceholder"))
            #endif
        }
    }
}

private struct FavoritePlatformTile: View {
    let group: PlatformGroup

    var body: some View {
        VStack(spacing: 8) {
            PlatformLogoView(domain: group.domain, title: group.title, size: 46, itemKind: group.itemKind)
                .overlay(alignment: .topTrailing) {
                    if group.isMultiAccount {
                        Text("\(group.accounts.count)")
                            .font(.system(size: 11, weight: .bold))
                            .monospacedDigit()
                            .foregroundStyle(.white)
                            .frame(minWidth: 18, minHeight: 18)
                            .padding(.horizontal, 3)
                            .background(Indigo21.action, in: Capsule())
                            .overlay(Capsule().stroke(Indigo21.card, lineWidth: 2))
                            .offset(x: 7, y: -6)
                    }
                }
            Text(group.title)
                .font(.system(size: 12.5, weight: .medium))
                .foregroundStyle(Indigo21.ink)
                .lineLimit(1)
                .padding(.horizontal, 4)
        }
        .frame(maxWidth: .infinity)
        .frame(height: 96)
        .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
        .shadow(color: Indigo21.brandShadow.opacity(0.04), radius: 6, y: 2)
        .contentShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}

private struct PlatformListRow: View {
    let group: PlatformGroup
    let isSearching: Bool
    var badgeVault: VaultRecord? = nil

    var body: some View {
        HStack(spacing: 13) {
            PlatformLogoView(domain: group.domain, title: group.title, size: 44, itemKind: group.itemKind)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(group.title)
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)
                        .lineLimit(1)
                    if let badgeVault {
                        VaultPillBadge(vault: badgeVault)
                    }
                }
                Text(subtitle)
                    .font(.system(size: 14))
                    .foregroundStyle(Indigo21.sub)
                    .lineLimit(1)
            }

            Spacer(minLength: 6)

            if group.isMultiAccount {
                Text("\(group.accounts.count) 个账号")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Indigo21.brand)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            } else if group.itemKind != .login {
                Text(group.itemKind.shortTitle)
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundStyle(Indigo21.brand)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Indigo21.wash, in: Capsule())
            }

            Image(systemName: "chevron.right")
                .font(.system(size: 12, weight: .bold))
                .foregroundStyle(Indigo21.hint)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 13)
        .contentShape(Rectangle())
    }

    private var subtitle: String {
        if group.itemKind != .login {
            return group.primaryAccount.subtitleText
        }
        if isSearching && group.accounts.count == 1 {
            return group.primaryAccount.subtitleText
        }
        return group.isMultiAccount ? group.displayDomain : group.primaryAccount.subtitleText
    }
}

/// Multi-Identity Switcher Sheet matching `interaction.js` (`views.profiles`).
public struct IdentitySwitcherSheet: View {
    @ObservedObject var vault: VaultController
    public let isFromUnlockScreen: Bool
    public let onAddNewIdentity: () -> Void
    @Environment(\.dismiss) private var dismiss

    public init(
        vault: VaultController,
        isFromUnlockScreen: Bool = false,
        onAddNewIdentity: @escaping () -> Void
    ) {
        self.vault = vault
        self.isFromUnlockScreen = isFromUnlockScreen
        self.onAddNewIdentity = onAddNewIdentity
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Text("切换身份")
                    .font(.system(size: 19, weight: .semibold))
                    .foregroundStyle(Indigo21.ink)
                Spacer()
                Button { dismiss() } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(Indigo21.sub)
                        .frame(width: 32, height: 32)
                        .background(Indigo21.tray, in: Circle())
                }
                .buttonStyle(.plain)
            }

            Text(isFromUnlockScreen ? "选择要在本机解锁的身份。" : "切换后将立即锁定当前保险库。")
                .font(.system(size: 15))
                .foregroundStyle(Indigo21.sub)

            GroupedCard {
                ForEach(Array(vault.profiles.enumerated()), id: \.element.id) { idx, profile in
                    let isSelected = vault.activeProfile?.id == profile.id
                    if idx > 0 { InsetDivider(leading: 68) }
                    Button {
                        if !isSelected {
                            vault.switchIdentity(to: profile.id)
                        }
                        dismiss()
                    } label: {
                        HStack(spacing: 12) {
                            IdentityAvatarView(glyph: profile.glyph, size: 41)
                            VStack(alignment: .leading, spacing: 3) {
                                Text(profile.displayName)
                                    .font(.system(size: 16, weight: .semibold))
                                    .foregroundStyle(Indigo21.ink)
                                Text(isSelected ? "当前身份" : "已锁定")
                                    .font(.system(size: 13.5))
                                    .foregroundStyle(Indigo21.sub)
                            }
                            Spacer()
                            Image(systemName: isSelected ? "checkmark.circle.fill" : "lock")
                                .font(.system(size: isSelected ? 22 : 17, weight: .medium))
                                .foregroundStyle(isSelected ? Indigo21.brand : Indigo21.sub)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 12)
                        .background(isSelected ? Indigo21.tint.opacity(0.45) : .clear)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }

            IndigoSecondaryButton("添加其他身份", systemImage: "plus", action: onAddNewIdentity)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Indigo21.gutter)
        .padding(.top, 20)
        .background(Indigo21.bg.ignoresSafeArea())
    }
}
