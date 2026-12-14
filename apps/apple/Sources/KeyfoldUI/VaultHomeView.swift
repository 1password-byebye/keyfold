import KeyfoldCore
import SwiftUI

/// Vault Home screen matching `02 保险库首页` in `docs/design/ios/previews/vault-light.png` & `vault-dark.png`.
public struct VaultHomeView: View {
    @ObservedObject var vault: VaultController
    let onOpenSyncTab: () -> Void
    let onAddNewIdentity: () -> Void

    @State private var searchText: String = ""
    @State private var selectedKindFilter: VaultItemKind? = nil
    @State private var sortOrder: VaultSortOrder = .recent
    @State private var showIdentitySwitcher: Bool = false
    @State private var showSortSheet: Bool = false
    @State private var showAddNewItem: Bool = false
    @State private var showCreateVault: Bool = false
    @State private var showManageVaults: Bool = false

    public init(
        vault: VaultController,
        onOpenSyncTab: @escaping () -> Void,
        onAddNewIdentity: @escaping () -> Void
    ) {
        self.vault = vault
        self.onOpenSyncTab = onOpenSyncTab
        self.onAddNewIdentity = onAddNewIdentity
    }

    private var platforms: [PlatformGroup] {
        vault.platformGroups(
            matching: searchText,
            sortOrder: sortOrder,
            kindFilter: selectedKindFilter,
            vaultID: vault.selectedVaultID
        )
    }

    private var favorites: [PlatformGroup] {
        searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? vault.favoritePlatforms(inVault: vault.selectedVaultID)
            : []
    }

    public var body: some View {
        NavigationStack {
            ZStack {
                Indigo21.bg.ignoresSafeArea()

                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        // Top bar: Identity capsule + Lock + Blue Plus
                        HStack {
                            if let profile = vault.activeProfile {
                                IdentityCapsuleButton(profile: profile) {
                                    showIdentitySwitcher = true
                                }
                            }
                            Spacer()
                            HStack(spacing: 10) {
                                IndigoRoundButton(systemImage: "lock") {
                                    vault.lockCurrentSession()
                                }
                                .accessibilityLabel("锁定")

                                IndigoRoundButton(systemImage: "plus", filledBrand: true) {
                                    showAddNewItem = true
                                }
                                .accessibilityLabel("添加登录信息")
                            }
                        }
                        .padding(.top, 4)

                        // Large title + inline honest sync status link
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            Text(vault.activeVault?.name ?? kfTr("vault.sectionTitle"))
                                .font(.system(size: 34, weight: .bold))
                                .tracking(-0.9)
                                .foregroundStyle(Indigo21.ink)
                                .lineLimit(1)
                            Spacer()
                            if let profile = vault.activeProfile {
                                InlineSyncStatusLink(state: profile.honestSyncState, action: onOpenSyncTab)
                            }
                        }
                        .padding(.top, 16)
                        .padding(.bottom, 10)

                        // Horizontal Vault Selector Strip (All Vaults + each vault + New + Manage)
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 8) {
                                Button {
                                    vault.selectedVaultID = nil
                                } label: {
                                    HStack(spacing: 5) {
                                        Image(systemName: "square.stack.3d.up.fill")
                                            .font(.system(size: 11.5, weight: .semibold))
                                        Text(kfTr("vault.allVaults"))
                                            .font(.system(size: 13, weight: .semibold))
                                        Text("\(vault.items.count)")
                                            .font(.system(size: 11.5, weight: .semibold))
                                            .monospacedDigit()
                                            .opacity(0.75)
                                    }
                                    .foregroundStyle(vault.selectedVaultID == nil ? .white : Indigo21.ink)
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 7)
                                    .background(vault.selectedVaultID == nil ? Indigo21.action : Indigo21.card, in: Capsule())
                                    .overlay(Capsule().stroke(Indigo21.line, lineWidth: vault.selectedVaultID == nil ? 0 : 0.75))
                                }
                                .buttonStyle(.plain)

                                ForEach(vault.vaults) { v in
                                    let active = vault.selectedVaultID == v.id
                                    Button {
                                        vault.selectedVaultID = active ? nil : v.id
                                    } label: {
                                        HStack(spacing: 5) {
                                            Image(systemName: v.icon.sfSymbol)
                                                .font(.system(size: 11.5, weight: .semibold))
                                                .foregroundStyle(active ? .white : v.color.swiftUIColor)
                                            Text(v.name)
                                                .font(.system(size: 13, weight: .semibold))
                                            Text("\(vault.itemCount(inVault: v.id))")
                                                .font(.system(size: 11.5, weight: .semibold))
                                                .monospacedDigit()
                                                .opacity(0.75)
                                        }
                                        .foregroundStyle(active ? .white : Indigo21.ink)
                                        .padding(.horizontal, 12)
                                        .padding(.vertical, 7)
                                        .background(active ? v.color.swiftUIColor : Indigo21.card, in: Capsule())
                                        .overlay(Capsule().stroke(Indigo21.line, lineWidth: active ? 0 : 0.75))
                                    }
                                    .buttonStyle(.plain)
                                }

                                Button {
                                    showCreateVault = true
                                } label: {
                                    HStack(spacing: 4) {
                                        Image(systemName: "plus")
                                            .font(.system(size: 11.5, weight: .bold))
                                        Text(kfTr("vault.create"))
                                            .font(.system(size: 13, weight: .semibold))
                                    }
                                    .foregroundStyle(Indigo21.brand)
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 7)
                                    .background(Indigo21.tint, in: Capsule())
                                }
                                .buttonStyle(.plain)

                                Button {
                                    showManageVaults = true
                                } label: {
                                    Image(systemName: "slider.horizontal.3")
                                        .font(.system(size: 13, weight: .semibold))
                                        .foregroundStyle(Indigo21.sub)
                                        .frame(width: 32, height: 32)
                                        .background(Indigo21.card, in: Circle())
                                        .overlay(Circle().stroke(Indigo21.line, lineWidth: 0.75))
                                }
                                .buttonStyle(.plain)
                                .accessibilityLabel(kfTr("vault.manage"))
                            }
                        }
                        .padding(.bottom, 12)

                        // Search bar (`search`)
                        HStack(spacing: 8) {
                            Image(systemName: "magnifyingglass")
                                .font(.system(size: 17, weight: .medium))
                                .foregroundStyle(Indigo21.sub)
                            TextField("搜索平台、用户名或邮箱", text: $searchText)
                                .font(.system(size: 16))
                                .foregroundStyle(Indigo21.ink)
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                #endif
                            if !searchText.isEmpty {
                                Button {
                                    searchText = ""
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                        .font(.system(size: 16))
                                        .foregroundStyle(Indigo21.sub)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.horizontal, 13)
                        .frame(height: 45)
                        .background(Indigo21.tray, in: RoundedRectangle(cornerRadius: 15, style: .continuous))

                        // Kind filter pills (全部 / 登录 / API·AK / 服务器 / 数据库 / 笔记)
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 8) {
                                kindFilterPill(title: "全部", icon: "square.grid.2x2", active: selectedKindFilter == nil) {
                                    selectedKindFilter = nil
                                }
                                ForEach(VaultItemKind.allCases, id: \.self) { kind in
                                    kindFilterPill(title: kind.shortTitle, icon: kind.sfSymbol, active: selectedKindFilter == kind) {
                                        selectedKindFilter = (selectedKindFilter == kind) ? nil : kind
                                    }
                                }
                            }
                            .padding(.top, 12)
                        }

                        // Favorites horizontal 4-column track (`个人收藏`)
                        if !favorites.isEmpty {
                            Text("个人收藏")
                                .font(.system(size: 19, weight: .semibold))
                                .foregroundStyle(Indigo21.ink)
                                .padding(.top, 21)
                                .padding(.bottom, 12)

                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 10) {
                                    ForEach(favorites) { group in
                                        NavigationLink {
                                            destinationView(for: group)
                                        } label: {
                                            FavoritePlatformTile(group: group)
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                                .padding(.vertical, 2)
                            }
                        }

                        // All Platforms header + sort switcher
                        HStack(alignment: .firstTextBaseline) {
                            HStack(alignment: .firstTextBaseline, spacing: 7) {
                                Text(searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? (selectedKindFilter?.title ?? kfTr("app.allItems")) : "搜索结果")
                                    .font(.system(size: 19, weight: .semibold))
                                    .foregroundStyle(Indigo21.ink)
                                Text("\(platforms.count)")
                                    .font(.system(size: 15, weight: .medium))
                                    .monospacedDigit()
                                    .foregroundStyle(Indigo21.sub)
                            }
                            Spacer()
                            Button {
                                showSortSheet = true
                            } label: {
                                HStack(spacing: 4) {
                                    Image(systemName: "arrow.up.arrow.down")
                                        .font(.system(size: 13, weight: .medium))
                                    Text(sortOrder.shortLabel)
                                        .font(.system(size: 14, weight: .medium))
                                }
                                .foregroundStyle(Indigo21.brand)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.top, 22)
                        .padding(.bottom, 12)

                        if platforms.isEmpty {
                            emptyStateView
                        } else {
                            GroupedCard {
                                ForEach(Array(platforms.enumerated()), id: \.element.id) { idx, group in
                                    if idx > 0 {
                                        InsetDivider(leading: 73)
                                    }
                                    NavigationLink {
                                        destinationView(for: group)
                                    } label: {
                                        let badgeVault: VaultRecord? = (vault.selectedVaultID == nil && vault.vaults.count > 1 && !group.isMultiAccount)
                                            ? vault.vault(for: group.primaryAccount.vaultID)
                                            : nil
                                        PlatformListRow(group: group, isSearching: !searchText.isEmpty, badgeVault: badgeVault)
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                        }
                    }
                    .padding(.horizontal, Indigo21.gutter)
                    .padding(.bottom, 112) // room for floating glass pill tabbar
                }
            }
            #if os(iOS)
            .toolbar(.hidden, for: .navigationBar)
            #endif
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
            .sheet(isPresented: $showSortSheet) {
                SortOrderSheet(sortOrder: $sortOrder)
                    .presentationDetents([.height(230)])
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
        }
    }

    private func kindFilterPill(title: String, icon: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: icon).font(.system(size: 12, weight: .semibold))
                Text(title).font(.system(size: 13, weight: .semibold))
            }
            .foregroundStyle(active ? .white : Indigo21.brand)
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .background(active ? Indigo21.action : Indigo21.card, in: Capsule())
            .overlay(Capsule().stroke(Indigo21.line, lineWidth: active ? 0 : 0.75))
        }
        .buttonStyle(.plain)
    }

    @ViewBuilder
    private func destinationView(for group: PlatformGroup) -> some View {
        if group.isMultiAccount {
            PlatformAccountsView(vault: vault, domain: group.domain)
        } else {
            ItemDetailView(vault: vault, itemID: group.primaryAccount.id)
        }
    }

    private var emptyStateView: some View {
        let searching = !searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        return VStack(spacing: 10) {
            Image(systemName: searching ? "magnifyingglass" : "lock.rectangle.stack")
                .font(.system(size: 38, weight: .light))
                .foregroundStyle(Indigo21.brand)
                .padding(.bottom, 4)
            Text(searching ? "没有找到匹配的账号" : "还没有登录信息")
                .font(.system(size: 19, weight: .semibold))
                .foregroundStyle(Indigo21.ink)
            if searching {
                Text("试试搜索平台、域名、用户名或邮箱。")
                    .font(.system(size: 14))
                    .foregroundStyle(Indigo21.sub)
            } else {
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
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 60)
    }
}

private struct FavoritePlatformTile: View {
    let group: PlatformGroup

    var body: some View {
        ZStack(alignment: .topTrailing) {
            VStack(spacing: 8) {
                PlatformLogoView(domain: group.domain, title: group.title, size: 38, itemKind: group.itemKind)
                Text(group.title)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(Indigo21.ink)
                    .lineLimit(1)
            }
            .frame(width: 82, height: 91)
            .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
            .shadow(color: Color.black.opacity(0.03), radius: 5, y: 2)

            if group.isMultiAccount {
                Text("\(group.accounts.count)")
                    .font(.system(size: 11, weight: .bold))
                    .monospacedDigit()
                    .foregroundStyle(.white)
                    .frame(minWidth: 18, minHeight: 18)
                    .padding(.horizontal, 4)
                    .background(Indigo21.action, in: Capsule())
                    .overlay(Capsule().stroke(Indigo21.card, lineWidth: 2))
                    .offset(x: -5, y: 6)
            }
        }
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
            return group.primaryAccount.username
        }
        return group.isMultiAccount ? group.domain : group.primaryAccount.username
    }
}

private struct SortOrderSheet: View {
    @Binding var sortOrder: VaultSortOrder
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("排列方式")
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

            GroupedCard {
                ForEach(Array(VaultSortOrder.allCases.enumerated()), id: \.element) { idx, option in
                    if idx > 0 { InsetDivider(leading: 16) }
                    Button {
                        sortOrder = option
                        dismiss()
                    } label: {
                        HStack {
                            Text(option.label)
                                .font(.system(size: 16, weight: .medium))
                                .foregroundStyle(Indigo21.ink)
                            Spacer()
                            if sortOrder == option {
                                Image(systemName: "checkmark")
                                    .font(.system(size: 16, weight: .semibold))
                                    .foregroundStyle(Indigo21.brand)
                            }
                        }
                        .padding(.horizontal, 16)
                        .frame(minHeight: 54)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Indigo21.gutter)
        .padding(.top, 20)
        .background(Indigo21.bg.ignoresSafeArea())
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
