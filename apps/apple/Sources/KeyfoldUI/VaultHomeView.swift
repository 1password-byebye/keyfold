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
        vault.platformGroups(matching: searchText, sortOrder: sortOrder, kindFilter: selectedKindFilter)
    }

    private var favorites: [PlatformGroup] {
        searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? vault.favoritePlatforms : []
    }

    public var body: some View {
        NavigationStack {
            ZStack {
                Indigo21.bg.ignoresSafeArea()

                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        // Top bar: identity capsule + lock + accent add
                        HStack(spacing: KFLayout.inlineGap) {
                            if let profile = vault.activeProfile {
                                IdentityCapsuleButton(profile: profile) {
                                    showIdentitySwitcher = true
                                }
                            }
                            Spacer(minLength: KFSpace.s8)
                            IndigoRoundButton(systemImage: "lock") {
                                vault.lockCurrentSession()
                            }
                            .accessibilityLabel("锁定")

                            IndigoRoundButton(systemImage: "plus", filledBrand: true) {
                                showAddNewItem = true
                            }
                            .accessibilityLabel("添加登录信息")
                        }
                        .padding(.top, KFSpace.s4)

                        // Large title + inline honest sync status link
                        HStack(alignment: .firstTextBaseline, spacing: KFSpace.s8) {
                            Text("保险库")
                                .kfText(.largeTitle)
                                .foregroundStyle(Indigo21.ink)
                            Spacer(minLength: KFSpace.s8)
                            if let profile = vault.activeProfile {
                                InlineSyncStatusLink(state: profile.honestSyncState, action: onOpenSyncTab)
                            }
                        }
                        .padding(.top, KFSpace.s16)
                        .padding(.bottom, KFSpace.s16)

                        KFSearchField("搜索平台、用户名或邮箱", text: $searchText)

                        // Kind filter chips (全部 / 登录 / API·AK / 服务器 / 数据库 / 笔记)
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: KFSpace.s8) {
                                KFChip("全部", systemImage: "square.grid.2x2", isActive: selectedKindFilter == nil) {
                                    selectedKindFilter = nil
                                }
                                ForEach(VaultItemKind.allCases, id: \.self) { kind in
                                    KFChip(kind.shortTitle, systemImage: kind.sfSymbol, isActive: selectedKindFilter == kind) {
                                        selectedKindFilter = (selectedKindFilter == kind) ? nil : kind
                                    }
                                }
                            }
                            .padding(.vertical, KFSpace.s2)
                        }
                        .padding(.top, KFLayout.stackGap)

                        // Favourites horizontal track (`个人收藏`)
                        if !favorites.isEmpty {
                            KFSectionHeader("个人收藏")
                                .padding(.top, KFLayout.sectionGap)
                                .padding(.bottom, KFLayout.sectionHeaderGap)

                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: KFSpace.s12) {
                                    ForEach(favorites) { group in
                                        NavigationLink {
                                            destinationView(for: group)
                                        } label: {
                                            FavoritePlatformTile(group: group)
                                        }
                                        .buttonStyle(KFPressStyle())
                                    }
                                }
                                .padding(.vertical, KFSpace.s4)
                            }
                        }

                        // All platforms header + sort switcher
                        KFSectionHeader(
                            searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? (selectedKindFilter?.title ?? "全部凭据") : "搜索结果",
                            count: platforms.count,
                            actionTitle: sortOrder.shortLabel,
                            actionSystemImage: "arrow.up.arrow.down",
                            action: { showSortSheet = true }
                        )
                        .padding(.top, KFLayout.sectionGap)
                        .padding(.bottom, KFLayout.sectionHeaderGap)

                        if platforms.isEmpty {
                            emptyStateView
                        } else {
                            GroupedCard {
                                ForEach(Array(platforms.enumerated()), id: \.element.id) { idx, group in
                                    if idx > 0 {
                                        InsetDivider(leadingIcon: KFSize.logoMd)
                                    }
                                    NavigationLink {
                                        destinationView(for: group)
                                    } label: {
                                        PlatformListRow(group: group, isSearching: !searchText.isEmpty)
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                        }
                    }
                    .padding(.horizontal, KFLayout.gutter)
                    .padding(.bottom, KFLayout.tabBarClearance)
                    .frame(maxWidth: KFLayout.contentMaxWidth)
                    .frame(maxWidth: .infinity)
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
                    .presentationDetents([.height(248)])
                    .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $showAddNewItem) {
                AddLoginItemView(vault: vault, mode: .newLogin)
            }
        }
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
        return KFEmptyState(
            systemImage: searching ? "magnifyingglass" : "lock.rectangle.stack",
            title: searching ? "没有找到匹配的账号" : "还没有登录信息",
            message: searching ? "试试搜索平台、域名、用户名或邮箱。" : nil,
            actionTitle: searching ? nil : "添加第一条登录信息",
            action: searching ? nil : { showAddNewItem = true }
        )
    }
}

private struct FavoritePlatformTile: View {
    let group: PlatformGroup

    var body: some View {
        ZStack(alignment: .topTrailing) {
            VStack(spacing: KFSpace.s8) {
                PlatformLogoView(domain: group.domain, title: group.title, size: KFSize.logoMd, itemKind: group.itemKind)
                Text(group.title)
                    .font(.kf(.footnote, weight: .medium))
                    .foregroundStyle(Indigo21.ink)
                    .lineLimit(1)
            }
            .padding(.horizontal, KFSpace.s8)
            .frame(width: 84, height: 92)
            .background(Indigo21.card, in: RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous).strokeBorder(Indigo21.line, lineWidth: KFSize.hairline))
            .kfShadow(.e1)

            if group.isMultiAccount {
                KFCountBadge(group.accounts.count)
                    .offset(x: -KFSpace.s4, y: KFSpace.s4)
            }
        }
    }
}

private struct PlatformListRow: View {
    let group: PlatformGroup
    let isSearching: Bool

    var body: some View {
        KFRow(group.title, subtitle: subtitle, showsChevron: true) {
            PlatformLogoView(domain: group.domain, title: group.title, size: KFSize.logoMd, itemKind: group.itemKind)
        } trailing: {
            if group.isMultiAccount {
                KFPill("\(group.accounts.count) 个账号")
            } else if group.itemKind != .login {
                KFPill(group.itemKind.shortTitle, tone: .neutral)
            }
        }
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
        VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
            KFSheetHeader("排列方式", onClose: { dismiss() })

            GroupedCard {
                ForEach(Array(VaultSortOrder.allCases.enumerated()), id: \.element) { idx, option in
                    if idx > 0 { InsetDivider() }
                    Button {
                        sortOrder = option
                        dismiss()
                    } label: {
                        HStack {
                            Text(option.label)
                                .font(.kf(.body))
                                .foregroundStyle(Indigo21.ink)
                            Spacer()
                            if sortOrder == option {
                                Image(systemName: "checkmark")
                                    .font(.kf(.body, weight: .semibold))
                                    .foregroundStyle(Indigo21.brand)
                            }
                        }
                        .padding(.horizontal, KFLayout.rowPaddingH)
                        .frame(minHeight: KFSize.controlLg)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, KFLayout.gutter)
        .padding(.top, KFSpace.s20)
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
        VStack(alignment: .leading, spacing: KFLayout.stackGap) {
            KFSheetHeader(
                "切换身份",
                subtitle: isFromUnlockScreen ? "选择要在本机解锁的身份。" : "切换后将立即锁定当前保险库。",
                onClose: { dismiss() }
            )
            .padding(.bottom, KFSpace.s4)

            GroupedCard {
                ForEach(Array(vault.profiles.enumerated()), id: \.element.id) { idx, profile in
                    let isSelected = vault.activeProfile?.id == profile.id
                    if idx > 0 { InsetDivider(leadingIcon: KFSize.avatarLg) }
                    Button {
                        if !isSelected {
                            vault.switchIdentity(to: profile.id)
                        }
                        dismiss()
                    } label: {
                        KFRow(profile.displayName, subtitle: isSelected ? "当前身份" : "已锁定") {
                            IdentityAvatarView(glyph: profile.glyph, size: KFSize.avatarLg)
                        } trailing: {
                            Image(systemName: isSelected ? "checkmark.circle.fill" : "lock")
                                .font(.system(size: KFSize.iconMd, weight: .medium))
                                .foregroundStyle(isSelected ? Indigo21.brand : Indigo21.hint)
                        }
                        .background(isSelected ? Indigo21.tint.opacity(0.45) : .clear)
                    }
                    .buttonStyle(.plain)
                }
            }

            IndigoSecondaryButton("添加其他身份", systemImage: "plus", action: onAddNewIdentity)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, KFLayout.gutter)
        .padding(.top, KFSpace.s20)
        .background(Indigo21.bg.ignoresSafeArea())
    }
}
