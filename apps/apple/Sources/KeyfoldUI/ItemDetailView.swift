import Combine
import KeyfoldCore
import SwiftUI
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

/// Scopes custom-field reveal state to `(itemID, fieldID)` so items sharing the sentinel
/// protected primary username field UUID never inherit each other's reveal state (`F1134`).
struct RevealedFieldKey: Hashable {
    let itemID: UUID
    let fieldID: UUID
}

/// Account Detail screen matching `01 账号详情` (`edit-account-light.png`) and
/// `03 按组查看账号信息` (`fields-light.png` / `fields-dark.png`).
public struct ItemDetailView: View {
    @ObservedObject var vault: VaultController
    @State private var currentItemID: UUID

    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @State private var revealPassword: Bool = false
    @State private var revealedExtraFieldKeys: Set<RevealedFieldKey> = []
    @State private var collapsedSectionIDs: Set<UUID> = []

    @State private var showSwitchAccountSheet: Bool = false
    @State private var showAccountOptionsSheet: Bool = false
    @State private var showSetDefaultSheet: Bool = false
    @State private var showVersionSheet: Bool = false
    @State private var showEditSheet: Bool = false
    @State private var showAddSamePlatformSheet: Bool = false
    @State private var showDeleteConfirm: Bool = false

    @State private var toastMessage: String?
    @State private var now: Date = Date()
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    public init(vault: VaultController, itemID: UUID) {
        self.vault = vault
        _currentItemID = State(initialValue: itemID)
    }

    @ViewBuilder
    private func vaultMoveMenuBadge(for item: LoginItem, owningVault: VaultRecord) -> some View {
        if vault.vaults.count > 1 {
            Menu {
                Section(kfTr("vault.moveTo")) {
                    ForEach(vault.vaults) { target in
                        Button {
                            guard target.id != item.vaultID else { return }
                            if (try? vault.moveItem(item.id, toVault: target.id)) != nil {
                                showToast(kfTr("vault.movedToast", ["name": target.name]))
                            }
                        } label: {
                            Label(
                                target.id == item.vaultID ? "✓ \(target.name)" : target.name,
                                systemImage: target.icon.sfSymbol
                            )
                        }
                    }
                }
            } label: {
                VaultPillBadge(vault: owningVault)
            }
            #if os(macOS)
            .menuStyle(.borderlessButton)
            .fixedSize()
            #endif
        } else {
            VaultPillBadge(vault: owningVault)
        }
    }

    private var item: LoginItem? {
        vault.items.first(where: { $0.id == currentItemID })
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()

            if let item {
                let siteAccounts = (item.itemKind == .login && !item.domains.isEmpty) ? vault.accounts(forGroupKey: item.groupKey) : [item]
                let isMulti = item.itemKind == .login && siteAccounts.count > 1
                let compact = item.hasExtendedFields || item.itemKind != .login

                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        // Adaptive Header (Large Centered vs Compact Horizontal)
                        if compact {
                            HStack(spacing: 13) {
                                PlatformLogoView(domains: item.domains, title: item.title, size: 57, itemKind: item.itemKind)
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(item.title)
                                        .font(.system(size: 23, weight: .bold))
                                        .foregroundStyle(Indigo21.ink)
                                        .lineLimit(1)
                                    if item.itemKind == .login {
                                        if !item.domains.isEmpty {
                                            ScrollView(.horizontal, showsIndicators: false) {
                                                HStack(spacing: 6) {
                                                    ForEach(item.domains, id: \.self) { dom in
                                                        Button {
                                                            copyEphemeral(dom, label: "域名")
                                                        } label: {
                                                            HStack(spacing: 4) {
                                                                Image(systemName: "globe").font(.system(size: 11.5))
                                                                Text(dom).font(.system(size: 13.5))
                                                            }
                                                            .foregroundStyle(Indigo21.sub)
                                                            .padding(.horizontal, item.domains.count > 1 ? 8 : 0)
                                                            .padding(.vertical, item.domains.count > 1 ? 3 : 0)
                                                            .background(
                                                                item.domains.count > 1 ? Indigo21.tray : Color.clear,
                                                                in: Capsule()
                                                            )
                                                        }
                                                        .buttonStyle(.plain)
                                                    }
                                                }
                                            }
                                        }
                                    } else {
                                        HStack(spacing: 5) {
                                            Image(systemName: item.itemKind.sfSymbol).font(.system(size: 11.5))
                                            Text(item.itemKind.title).font(.system(size: 13.5, weight: .medium))
                                        }
                                        .foregroundStyle(Indigo21.brand)
                                    }
                                    if let owningVault = vault.vault(for: item.vaultID) {
                                        vaultMoveMenuBadge(for: item, owningVault: owningVault)
                                            .padding(.top, 2)
                                    }
                                }
                                Spacer(minLength: 6)
                                if isMulti {
                                    switchAccountPill
                                }
                            }
                            .padding(.vertical, 6)
                            .padding(.bottom, 12)
                        } else {
                            VStack(spacing: 6) {
                                PlatformLogoView(domains: item.domains, title: item.title, size: 78, itemKind: item.itemKind)
                                Text(item.title)
                                    .font(.system(size: 28, weight: .bold))
                                    .foregroundStyle(Indigo21.ink)
                                    .padding(.top, 6)
                                HStack(spacing: 8) {
                                    if !item.domains.isEmpty {
                                        Button {
                                            copyEphemeral(item.domain, label: "域名")
                                        } label: {
                                            HStack(spacing: 5) {
                                                Image(systemName: "globe").font(.system(size: 13))
                                                Text(item.domain).font(.system(size: 15))
                                            }
                                            .foregroundStyle(Indigo21.sub)
                                        }
                                        .buttonStyle(.plain)
                                    }

                                    if isMulti {
                                        switchAccountPill
                                    }
                                }
                                if item.domains.count > 1 {
                                    ScrollView(.horizontal, showsIndicators: false) {
                                        HStack(spacing: 6) {
                                            ForEach(item.domains.dropFirst(), id: \.self) { dom in
                                                Button {
                                                    copyEphemeral(dom, label: "域名")
                                                } label: {
                                                    Text(dom)
                                                        .font(.system(size: 12.5, design: .monospaced))
                                                        .foregroundStyle(Indigo21.sub)
                                                        .padding(.horizontal, 9)
                                                        .padding(.vertical, 4)
                                                        .background(Indigo21.tray, in: Capsule())
                                                }
                                                .buttonStyle(.plain)
                                            }
                                        }
                                        .padding(.horizontal, 6)
                                    }
                                    .padding(.top, 2)
                                }
                                if let owningVault = vault.vault(for: item.vaultID) {
                                    vaultMoveMenuBadge(for: item, owningVault: owningVault)
                                        .padding(.top, 4)
                                }
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.top, 4)
                            .padding(.bottom, 20)
                        }

                        // One-tap actions: the three things people open a login for.
                        if item.itemKind == .login {
                            quickActions(for: item)
                                .padding(.bottom, 16)
                        }

                        // Primary Credentials Card (tailored labels per itemKind)
                        let showUsernameRow = !item.username.isEmpty
                        let showPasswordRow = !item.password.isEmpty
                        if showUsernameRow || showPasswordRow {
                            GroupedCard {
                                if showUsernameRow {
                                    HStack {
                                        VStack(alignment: .leading, spacing: 4) {
                                            Text(item.itemKind.usernameLabel)
                                                .font(.system(size: 14))
                                                .foregroundStyle(Indigo21.sub)
                                            Text(item.username)
                                                .font(item.itemKind == .login ? .system(size: 16, weight: .semibold) : .system(size: 15, weight: .semibold, design: .monospaced))
                                                .foregroundStyle(Indigo21.ink)
                                                .textSelection(.enabled)
                                        }
                                        Spacer()
                                        copyIconButton(item.itemKind.usernameLabel) {
                                            copyEphemeral(item.username, label: item.itemKind.usernameLabel)
                                        }
                                    }
                                    .padding(.horizontal, 18)
                                    .padding(.vertical, compact ? 13 : 16)
                                }

                                if showUsernameRow && showPasswordRow {
                                    InsetDivider()
                                }

                                if showPasswordRow {
                                    HStack(spacing: 4) {
                                        VStack(alignment: .leading, spacing: 4) {
                                            Text(item.itemKind.passwordLabel)
                                                .font(.system(size: 14))
                                                .foregroundStyle(Indigo21.sub)
                                            Text(revealPassword ? item.password : String(repeating: "•", count: 14))
                                                .font(revealPassword ? .system(size: 15, design: .monospaced) : .system(size: 18))
                                                .tracking(revealPassword ? 0 : 1.5)
                                                .foregroundStyle(Indigo21.ink)
                                                .textSelection(.enabled)
                                        }
                                        Spacer()
                                        Button {
                                            revealPassword.toggle()
                                        } label: {
                                            Image(systemName: revealPassword ? "eye.slash" : "eye")
                                                .font(.system(size: 18))
                                                .foregroundStyle(Indigo21.sub)
                                                .frame(width: 40, height: 40)
                                        }
                                        .buttonStyle(.plain)

                                        copyIconButton(item.itemKind.passwordLabel) {
                                            copyEphemeral(item.password, label: item.itemKind.passwordLabel)
                                        }
                                    }
                                    .padding(.leading, 18)
                                    .padding(.trailing, 10)
                                    .padding(.vertical, compact ? 12 : 15)
                                }
                            }
                        }

                        // Synced Passkeys Section (1Password-style: coexists with password or standalone passwordless)
                        if item.itemKind == .login && !item.passkeys.isEmpty {
                            PasskeysSectionCard(item: item, vault: vault) { msg in
                                showToast(msg)
                            }
                        }

                        // Structured Developer / Infrastructure Metadata + Quick Copy Snippet
                        if item.itemKind != .login {
                            DevItemMetadataDetailSection(item: item) { value, label in
                                copyEphemeral(value, label: label)
                            }
                            .padding(.top, (showUsernameRow || showPasswordRow) ? 14 : 0)
                        }

                        // Render Custom Sections (Ungrouped + Collapsible Named Groups)
                        ForEach(item.sections) { section in
                            if !section.fields.isEmpty {
                                sectionView(section)
                            }
                        }

                        // Notes / Encrypted Note Body Card
                        if !item.notes.isEmpty {
                            VStack(alignment: .leading, spacing: 8) {
                                HStack {
                                    Text(item.itemKind == .secureNote ? "加密内容" : "备注")
                                        .font(.system(size: 14))
                                        .foregroundStyle(Indigo21.sub)
                                    Spacer()
                                    if item.itemKind == .secureNote {
                                        Button {
                                            copyEphemeral(item.notes, label: "加密内容")
                                        } label: {
                                            Label("复制正文", systemImage: "doc.on.doc")
                                                .font(.system(size: 13, weight: .semibold))
                                                .foregroundStyle(Indigo21.brand)
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                                Text(item.notes)
                                    .font(item.itemKind == .secureNote ? .system(size: 14, design: .monospaced) : .system(size: 16))
                                    .foregroundStyle(Indigo21.ink)
                                    .fixedSize(horizontal: false, vertical: true)
                                    .textSelection(.enabled)
                            }
                            .padding(18)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Indigo21.card, in: RoundedRectangle(cornerRadius: Indigo21.cardRadius, style: .continuous))
                            .shadow(color: Color.black.opacity(0.04), radius: 10, y: 2)
                            .padding(.top, 15)
                        }

                        // Add Same-Platform Account button only for single-account Web Logins
                        if !isMulti && item.itemKind == .login {
                            Button {
                                showAddSamePlatformSheet = true
                            } label: {
                                HStack(spacing: 5) {
                                    Image(systemName: "plus")
                                    Text("添加同平台账号")
                                }
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(Indigo21.brand)
                                .frame(maxWidth: .infinity, minHeight: 44)
                            }
                            .buttonStyle(.plain)
                            .padding(.top, 10)
                        }

                        // Version & Security Card (`版本与安全 · 记录已验证 ›`)
                        Button {
                            showVersionSheet = true
                        } label: {
                            HStack(spacing: 9) {
                                Image(systemName: "checkmark.shield")
                                    .font(.system(size: 19, weight: .medium))
                                    .foregroundStyle(Indigo21.ok)
                                Text("版本与安全")
                                    .font(.system(size: 16, weight: .medium))
                                    .foregroundStyle(Indigo21.ink)
                                Spacer()
                                Text("记录已验证")
                                    .font(.system(size: 14, weight: .medium))
                                    .foregroundStyle(Indigo21.ok)
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 12, weight: .bold))
                                    .foregroundStyle(Indigo21.hint)
                            }
                            .padding(.horizontal, 17)
                            .frame(minHeight: 60)
                            .background(Indigo21.card, in: RoundedRectangle(cornerRadius: Indigo21.cardRadius, style: .continuous))
                            .shadow(color: Color.black.opacity(0.04), radius: 10, y: 2)
                        }
                        .buttonStyle(.plain)
                        .padding(.top, 15)

                        // Item Lifecycle Actions (Archive & Move to Recently Deleted)
                        GroupedCard {
                            Button {
                                if (try? vault.archiveItem(item.id)) != nil {
                                    dismiss()
                                }
                            } label: {
                                HStack(spacing: 12) {
                                    ZStack {
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .fill(Indigo21.tint)
                                        Image(systemName: "archivebox")
                                            .font(.system(size: 16, weight: .semibold))
                                            .foregroundStyle(Indigo21.brand)
                                    }
                                    .frame(width: 34, height: 34)
                                    Text(kfTr("item.archive"))
                                        .font(.system(size: 16, weight: .medium))
                                        .foregroundStyle(Indigo21.ink)
                                    Spacer()
                                }
                                .padding(.horizontal, 16)
                                .frame(minHeight: 54)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)

                            InsetDivider(leading: 62)

                            Button(role: .destructive) {
                                showDeleteConfirm = true
                            } label: {
                                HStack(spacing: 12) {
                                    ZStack {
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .fill(Indigo21.dangerBg)
                                        Image(systemName: "trash")
                                            .font(.system(size: 16, weight: .semibold))
                                            .foregroundStyle(Indigo21.danger)
                                    }
                                    .frame(width: 34, height: 34)
                                    Text(kfTr("app.delete"))
                                        .font(.system(size: 16, weight: .medium))
                                        .foregroundStyle(Indigo21.danger)
                                    Spacer()
                                }
                                .padding(.horizontal, 16)
                                .frame(minHeight: 54)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.top, 15)

                        Text("上次修改于 \(formattedTimestamp(item.updatedAt))")
                            .font(.system(size: 13))
                            .foregroundStyle(Indigo21.muted)
                            .frame(maxWidth: .infinity)
                            .padding(.top, 16)
                    }
                    .padding(.horizontal, Indigo21.gutter)
                    .padding(.bottom, 28)
                }
                .navigationTitle(compact ? (item.itemKind == .login ? "账号详情" : item.itemKind.shortTitle) : "")
                #if os(iOS)
                .navigationBarTitleDisplayMode(.inline)
                #endif
                .toolbar {
                    ToolbarItemGroup(placement: .primaryAction) {
                        if isMulti {
                            Button {
                                showAccountOptionsSheet = true
                            } label: {
                                Image(systemName: "ellipsis")
                            }
                            .accessibilityLabel(kfTr("ui.accountOptions"))
                        } else {
                            Button {
                                try? vault.togglePlatformFavorite(domain: item.groupKey)
                                showToast(item.isFavorite ? "已取消收藏" : "已收藏")
                            } label: {
                                Image(systemName: item.isFavorite ? "star.fill" : "star")
                                    .foregroundStyle(item.isFavorite ? Indigo21.gold : Indigo21.ink)
                            }
                            .accessibilityLabel(item.isFavorite ? kfTr("ui.unfavorite") : kfTr("ui.favorite"))
                        }
                        Button("编辑") {
                            showEditSheet = true
                        }
                    }
                }
                .sheet(isPresented: $showSwitchAccountSheet) {
                    SwitchAccountSheet(
                        vault: vault,
                        domain: item.groupKey,
                        currentID: item.id,
                        onSelect: { id in
                            currentItemID = id
                            revealPassword = false
                            revealedExtraFieldKeys.removeAll()
                            vault.markAccountUsed(id)
                        },
                        onAddSamePlatform: {
                            showSwitchAccountSheet = false
                            showAddSamePlatformSheet = true
                        }
                    )
                    .presentationDetents([.medium])
                    .presentationDragIndicator(.visible)
                }
                .sheet(isPresented: $showAccountOptionsSheet) {
                    AccountOptionsSheet(
                        onSwitch: {
                            showAccountOptionsSheet = false
                            showSwitchAccountSheet = true
                        },
                        onSetDefault: {
                            showAccountOptionsSheet = false
                            showSetDefaultSheet = true
                        },
                        onAddAccount: {
                            showAccountOptionsSheet = false
                            showAddSamePlatformSheet = true
                        }
                    )
                    .presentationDetents([.height(290)])
                    .presentationDragIndicator(.visible)
                }
                .sheet(isPresented: $showSetDefaultSheet) {
                    SelectDefaultAccountSheet(vault: vault, domain: item.groupKey) { user in
                        showToast(kfTr("account.setDefaultToast", ["name": user]))
                    }
                    .presentationDetents([.medium])
                    .presentationDragIndicator(.visible)
                }
                .sheet(isPresented: $showVersionSheet) {
                    VersionSecuritySheet(item: item, profile: vault.activeProfile)
                        .presentationDetents([.medium])
                        .presentationDragIndicator(.visible)
                }
                .sheet(isPresented: $showEditSheet) {
                    AddLoginItemView(vault: vault, mode: .editAccount(item))
                }
                .sheet(isPresented: $showAddSamePlatformSheet) {
                    AddLoginItemView(vault: vault, mode: .addToPlatform(title: item.title, domains: item.domains))
                }
                .alert(kfTr("item.moveToTrashTitle"), isPresented: $showDeleteConfirm) {
                    Button(kfTr("item.moveToTrashConfirm"), role: .destructive) {
                        if (try? vault.deleteItem(item.id)) != nil {
                            dismiss()
                        }
                    }
                    Button(kfTr("app.cancel"), role: .cancel) {}
                } message: {
                    Text(kfTr("item.moveToTrashMsg", ["title": item.title]))
                }
            }

            if let toastMessage {
                DesignToastBanner(toastMessage).padding(.bottom, 16)
            }
        }
        .onReceive(timer) { now = $0 }
        .onAppear { vault.markAccountUsed(currentItemID) }
        .onChange(of: currentItemID) { _, _ in
            revealPassword = false
            revealedExtraFieldKeys.removeAll()
        }
    }

    private func quickActions(for item: LoginItem) -> some View {
        HStack(spacing: 10) {
            quickActionTile(icon: "person.crop.circle", title: kfTr("ui.copyUsername"), enabled: !item.username.isEmpty) {
                copyEphemeral(item.username, label: item.itemKind.usernameLabel)
            }
            quickActionTile(icon: "key.fill", title: kfTr("chrome.copyPassword"), enabled: !item.password.isEmpty) {
                copyEphemeral(item.password, label: item.itemKind.passwordLabel)
            }
            quickActionTile(icon: "safari", title: kfTr("ui.openWebsite"), enabled: URL(string: "https://\(item.domain)") != nil && !item.domain.isEmpty) {
                if let url = URL(string: "https://\(item.domain)") {
                    openURL(url)
                }
            }
        }
    }

    private func quickActionTile(icon: String, title: String, enabled: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(spacing: 7) {
                Image(systemName: icon)
                    .font(.system(size: 19, weight: .semibold))
                    .foregroundStyle(Indigo21.brand)
                    .frame(height: 24)
                Text(title)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(Indigo21.ink)
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
            }
            .frame(maxWidth: .infinity, minHeight: 76)
            .padding(.horizontal, 6)
            .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
            .shadow(color: Indigo21.brandShadow.opacity(0.04), radius: 8, y: 2)
            .contentShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
        }
        .buttonStyle(.plain)
        .disabled(!enabled)
        .opacity(enabled ? 1 : 0.45)
    }

    private var switchAccountPill: some View {
        Button {
            showSwitchAccountSheet = true
        } label: {
            HStack(spacing: 4) {
                Text("切换账号")
                Image(systemName: "chevron.down")
                    .font(.system(size: 10, weight: .bold))
            }
            .font(.system(size: 14, weight: .medium))
            .foregroundStyle(Indigo21.brand)
            .padding(.horizontal, 11)
            .padding(.vertical, 6)
            .background(Indigo21.card, in: Capsule())
            .shadow(color: Color.black.opacity(0.04), radius: 5, y: 2)
        }
        .buttonStyle(.plain)
    }

    @ViewBuilder
    private func sectionView(_ section: FieldSection) -> some View {
        if section.isUngrouped {
            VStack(spacing: 14) {
                ForEach(section.fields) { field in
                    if field.type == .otp {
                        otpCardForField(field, embedded: false)
                    } else {
                        GroupedCard {
                            savedFieldRow(field)
                        }
                    }
                }
            }
            .padding(.top, 14)
        } else {
            let isCollapsed = collapsedSectionIDs.contains(section.id)
            VStack(alignment: .leading, spacing: 6) {
                Button {
                    withAnimation(.easeInOut(duration: 0.2)) {
                        if isCollapsed {
                            collapsedSectionIDs.remove(section.id)
                        } else {
                            collapsedSectionIDs.insert(section.id)
                            // Re-hide secrets when collapsing group (`interaction.js`).
                            for f in section.fields {
                                revealedExtraFieldKeys.remove(RevealedFieldKey(itemID: currentItemID, fieldID: f.id))
                            }
                        }
                    }
                } label: {
                    HStack {
                        Text(section.name)
                            .font(.system(size: 18, weight: .semibold))
                            .foregroundStyle(Indigo21.ink)
                        Spacer()
                        Image(systemName: "chevron.down")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(Indigo21.sub)
                            .rotationEffect(.degrees(isCollapsed ? -90 : 0))
                    }
                    .padding(.horizontal, 3)
                    .padding(.vertical, 6)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                if !isCollapsed {
                    GroupedCard {
                        ForEach(Array(section.fields.enumerated()), id: \.element.id) { idx, field in
                            if idx > 0 { InsetDivider(leading: 62) }
                            if field.type == .otp {
                                otpCardForField(field, embedded: true)
                            } else {
                                savedFieldRow(field)
                            }
                        }
                    }
                }
            }
            .padding(.top, 14)
        }
    }

    @ViewBuilder
    private func otpCardForField(_ field: ExtraField, embedded: Bool) -> some View {
        if let totp = try? RustCryptoCore.computeTotp(
            base32Secret: field.value,
            timestamp: UInt64(now.timeIntervalSince1970)
        ) {
            OTPHeroCard(field: field, displayed: totp, embedded: embedded) { digits in
                copyEphemeral(digits, label: kfTr("otp.labelDefault"))
            }
        } else {
            let revealKey = RevealedFieldKey(itemID: currentItemID, fieldID: field.id)
            let isShown = revealedExtraFieldKeys.contains(revealKey)
            HStack(spacing: 12) {
                ExtraFieldIconBadge(type: .otp, size: 35, cornerRadius: 11)
                VStack(alignment: .leading, spacing: 3) {
                    Text(field.label.isEmpty ? "动态验证码" : field.label)
                        .font(.system(size: 14))
                        .foregroundStyle(Indigo21.sub)
                    Text(isShown ? field.value : "••••••••••")
                        .font(.system(size: 16, weight: .medium, design: .monospaced))
                        .foregroundStyle(Indigo21.ink)
                }
                Spacer()
                Button {
                    if isShown { revealedExtraFieldKeys.remove(revealKey) }
                    else { revealedExtraFieldKeys.insert(revealKey) }
                } label: {
                    Image(systemName: isShown ? "eye.slash" : "eye")
                        .foregroundStyle(Indigo21.sub)
                }
                .buttonStyle(.plain)
                if isShown {
                    Button {
                        copyEphemeral(field.value, label: field.label.isEmpty ? "OTP 密钥" : field.label)
                    } label: {
                        Image(systemName: "doc.on.doc")
                            .foregroundStyle(Indigo21.brand)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
        }
    }

    private func savedFieldRow(_ field: ExtraField) -> some View {
        let revealKey = RevealedFieldKey(itemID: currentItemID, fieldID: field.id)
        let isShown = revealedExtraFieldKeys.contains(revealKey)
        let displayedText = (field.type.isSecret && !isShown) ? "••••••••••" : (field.type == .address ? field.displayPreview : field.value)

        return HStack(spacing: 12) {
            ExtraFieldIconBadge(type: field.type, size: 35, cornerRadius: 11)

            VStack(alignment: .leading, spacing: 3) {
                Text(field.label)
                    .font(.system(size: 14))
                    .foregroundStyle(Indigo21.sub)
                Text(displayedText)
                    .font(.system(size: 16, weight: .medium))
                    .foregroundStyle(Indigo21.ink)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
            Spacer(minLength: 4)

            if field.type.isSecret {
                Button {
                    if isShown {
                        revealedExtraFieldKeys.remove(revealKey)
                    } else {
                        // Only keep one revealed custom secret at a time (`fields.js`).
                        revealedExtraFieldKeys = [revealKey]
                    }
                } label: {
                    Image(systemName: isShown ? "eye.slash" : "eye")
                        .font(.system(size: 17))
                        .foregroundStyle(Indigo21.sub)
                        .frame(width: 36, height: 36)
                }
                .buttonStyle(.plain)
            }

            copyIconButton(field.type.copyActionTitle) {
                let copyVal = field.type == .address ? field.displayPreview : field.value
                copyEphemeral(copyVal, label: field.type.copyActionTitle)
            }
        }
        .padding(.leading, 15)
        .padding(.trailing, 8)
        .padding(.vertical, 12)
    }

    private func copyIconButton(_ label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: "doc.on.doc")
                .font(.system(size: 17, weight: .medium))
                .foregroundStyle(Indigo21.brand)
                .frame(width: 40, height: 40)
        }
        .buttonStyle(.plain)
        .accessibilityLabel("复制\(label)")
    }

    private func copyEphemeral(_ value: String, label: String) {
        #if os(iOS)
        UIPasteboard.general.setItems(
            [[UIPasteboard.typeAutomatic: value]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(30)]
        )
        #elseif os(macOS)
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(value, forType: .string)
        let expectedChangeCount = pb.changeCount
        DispatchQueue.main.asyncAfter(deadline: .now() + 45) {
            if NSPasteboard.general.changeCount == expectedChangeCount {
                NSPasteboard.general.clearContents()
            }
        }
        #endif
        showToast("已复制\(label) · 30 秒后清除")
    }

    private func showToast(_ msg: String) {
        withAnimation { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(2.4))
            withAnimation { if toastMessage == msg { toastMessage = nil } }
        }
    }

    private func formattedTimestamp(_ date: Date) -> String {
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "zh_CN")
        fmt.dateFormat = "MM月dd日 HH:mm"
        return fmt.string(from: date)
    }
}

private struct SwitchAccountSheet: View {
    @ObservedObject var vault: VaultController
    let domain: String
    let currentID: UUID
    let onSelect: (UUID) -> Void
    let onAddSamePlatform: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let site = vault.accounts(forGroupKey: domain)
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("切换账号")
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
                ForEach(Array(site.enumerated()), id: \.element.id) { idx, acc in
                    let isSelected = acc.id == currentID
                    if idx > 0 { InsetDivider(leading: 68) }
                    Button {
                        onSelect(acc.id)
                        dismiss()
                    } label: {
                        HStack(spacing: 12) {
                            ZStack {
                                Circle().fill(Indigo21.tint)
                                Image(systemName: "person")
                                    .font(.system(size: 16, weight: .medium))
                                    .foregroundStyle(Indigo21.brand)
                            }
                            .frame(width: 39, height: 39)
                            VStack(alignment: .leading, spacing: 2) {
                                if idx == 0 {
                                    Text("默认账号")
                                        .font(.system(size: 12.5, weight: .medium))
                                        .foregroundStyle(Indigo21.brand)
                                }
                                Text(acc.accountLabel)
                                    .font(.system(size: 16, weight: .semibold))
                                    .foregroundStyle(Indigo21.ink)
                            }
                            Spacer()
                            if isSelected {
                                Image(systemName: "checkmark.circle.fill")
                                    .font(.system(size: 22))
                                    .foregroundStyle(Indigo21.brand)
                            } else {
                                Circle().stroke(Indigo21.hint, lineWidth: 1.7).frame(width: 20, height: 20)
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 13)
                        .background(isSelected ? Indigo21.tint.opacity(0.42) : .clear)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }

            IndigoSecondaryButton("添加同平台账号", systemImage: "plus", action: onAddSamePlatform)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Indigo21.gutter)
        .padding(.top, 20)
        .background(Indigo21.bg.ignoresSafeArea())
    }
}

private struct AccountOptionsSheet: View {
    let onSwitch: () -> Void
    let onSetDefault: () -> Void
    let onAddAccount: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("账号选项")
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
                optionRow("person.crop.circle", "切换账号", action: onSwitch)
                InsetDivider(leading: 62)
                optionRow("checkmark.circle", "更改默认账号", action: onSetDefault)
                InsetDivider(leading: 62)
                optionRow("plus", "添加同平台账号", action: onAddAccount)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Indigo21.gutter)
        .padding(.top, 20)
        .background(Indigo21.bg.ignoresSafeArea())
    }

    private func optionRow(_ sym: String, _ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                KeyfoldIconTile(sym)
                Text(title)
                    .font(.system(size: 16, weight: .medium))
                    .foregroundStyle(Indigo21.ink)
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(Indigo21.hint)
            }
            .padding(.horizontal, 16)
            .frame(minHeight: 56)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

private struct VersionSecuritySheet: View {
    let item: LoginItem
    let profile: IdentityProfile?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("版本与安全")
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
                kvRow("所属身份", profile?.displayName ?? "—")
                InsetDivider()
                kvRow("密钥代次", "第 \(item.keyGeneration) 代")
                InsetDivider()
                kvRow("版本 ID", item.shortRevisionHex, mono: true)
                InsetDivider()
                HStack {
                    Text("本机签名").font(.system(size: 15)).foregroundStyle(Indigo21.sub)
                    Spacer()
                    Text("记录已验证")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(Indigo21.ok)
                }
                .padding(.horizontal, 16).frame(minHeight: 54)
            }

            Text("这条记录已加密，检查时没有发现内容被篡改。")
                .font(.system(size: 14))
                .foregroundStyle(Indigo21.sub)
                .padding(.horizontal, 4)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Indigo21.gutter)
        .padding(.top, 20)
        .background(Indigo21.bg.ignoresSafeArea())
    }

    private func kvRow(_ k: String, _ v: String, mono: Bool = false) -> some View {
        HStack {
            Text(k).font(.system(size: 15)).foregroundStyle(Indigo21.sub)
            Spacer()
            Text(v)
                .font(mono ? .system(size: 14, design: .monospaced) : .system(size: 15))
                .foregroundStyle(Indigo21.ink)
        }
        .padding(.horizontal, 16)
        .frame(minHeight: 54)
    }
}

// MARK: - Reusable Developer Credential Metadata & Quick-Copy Card (iOS & macOS)

public struct DevItemMetadataDetailSection: View {
    public let item: LoginItem
    public let onCopy: (String, String) -> Void

    @State private var revealSSHKey: Bool = false

    public init(item: LoginItem, onCopy: @escaping (String, String) -> Void) {
        self.item = item
        self.onCopy = onCopy
    }

    private struct MetaRowItem: Identifiable {
        let id: String
        let label: String
        let value: String
        let mono: Bool
        let copyable: Bool
    }

    private var metadataRows: [MetaRowItem] {
        var rows: [MetaRowItem] = []
        let m = item.devMeta
        func add(_ id: String, _ label: String, _ value: String, mono: Bool = false, copyable: Bool = true) {
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return }
            rows.append(MetaRowItem(id: id, label: label, value: trimmed, mono: mono, copyable: copyable))
        }

        switch item.itemKind {
        case .login:
            break
        case .apiCredential:
            add("provider", "云厂商 / 服务商", m.provider, mono: false, copyable: false)
            add("endpoint", "Region / Endpoint", m.endpoint, mono: true, copyable: true)
            add("envPrefix", "环境变量前缀", m.envPrefix.uppercased(), mono: true, copyable: true)
            add("scope", "权限范围 (Scope)", m.scope, mono: false, copyable: false)
            add("expiresAt", "轮换 / 有效期", m.expiresAt, mono: true, copyable: false)
            add("domain", "关联控制台域名", item.domain, mono: true, copyable: true)
        case .server:
            add("host", "主机地址 (Host / IP)", m.host, mono: true, copyable: true)
            add("port", "端口 (Port)", m.port.isEmpty ? "22" : m.port, mono: true, copyable: true)
            add("jumpHost", "跳板机 (JumpHost)", m.jumpHost, mono: true, copyable: true)
            add("sshPublicKey", "SSH 公钥", m.sshPublicKey, mono: true, copyable: true)
        case .database:
            add("dbEngine", "数据库引擎", m.dbEngine, mono: false, copyable: false)
            add("host", "主机地址", m.host, mono: true, copyable: true)
            add("port", "端口", m.port, mono: true, copyable: true)
            add("databaseName", "数据库名", m.databaseName, mono: true, copyable: true)
            add("sslMode", "SSL 模式", m.sslMode, mono: true, copyable: false)
        case .secureNote:
            add("noteFormat", "内容格式", m.noteFormat.isEmpty ? "TEXT" : m.noteFormat.uppercased(), mono: true, copyable: false)
            add("domain", "关联域名 / 标识", item.domain, mono: true, copyable: true)
        }
        return rows
    }

    private var maskedSnippetHint: String {
        switch item.itemKind {
        case .apiCredential:
            let p = item.devMeta.envPrefix.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            let prefix = p.isEmpty ? "API" : p
            return item.username.isEmpty ? "export \(prefix)_API_KEY='••••••'" : "export \(prefix)_ACCESS_KEY_ID / SECRET_ACCESS_KEY"
        case .server:
            let ep = item.resolvedDevEndpoint
            let user = item.username.isEmpty ? "root" : item.username
            let pArg = (!ep.port.isEmpty && ep.port != "22") ? " -p \(ep.port)" : ""
            let jArg = !ep.jumpHost.isEmpty ? " -J \(ep.jumpHost)" : ""
            return "ssh\(jArg) \(user)@\(ep.host)\(pArg)"
        case .database:
            let ep = item.resolvedDevEndpoint
            let eng = ep.dbEngine.isEmpty ? "postgresql" : ep.dbEngine.lowercased()
            let scheme = eng.contains("redis") ? "redis" : eng.contains("mongo") ? "mongodb" : (eng.contains("mysql") || eng.contains("maria")) ? "mysql" : "postgresql"
            let auth = scheme == "redis"
                ? (item.password.isEmpty ? "" : ":••••••@")
                : (item.username.isEmpty ? "" : (item.password.isEmpty ? "\(item.username)@" : "\(item.username):••••••@"))
            let defaultPort = eng.contains("redis") ? "6379" : eng.contains("mongo") ? "27017" : (eng.contains("mysql") || eng.contains("maria")) ? "3306" : "5432"
            let p = ep.port.isEmpty ? defaultPort : ep.port
            let db = scheme == "redis" && ep.databaseName.isEmpty ? "0" : ep.databaseName
            return "\(scheme)://\(auth)\(ep.uriHost):\(p)/\(db)"
        case .secureNote:
            return "已加密正文（点击安全复制到临时剪贴板）"
        case .login:
            return ""
        }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let snippet = item.quickCopySnippet {
                Button {
                    onCopy(snippet.value, snippet.label)
                } label: {
                    HStack(spacing: 12) {
                        ZStack {
                            RoundedRectangle(cornerRadius: 11, style: .continuous)
                                .fill(Indigo21.brand.opacity(0.14))
                            Image(systemName: item.itemKind.sfSymbol)
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(Indigo21.brand)
                        }
                        .frame(width: 38, height: 38)

                        VStack(alignment: .leading, spacing: 2) {
                            Text(snippet.label)
                                .font(.system(size: 15, weight: .semibold))
                                .foregroundStyle(Indigo21.brand)
                            Text(maskedSnippetHint)
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(Indigo21.sub)
                                .lineLimit(1)
                        }
                        Spacer()
                        Image(systemName: "doc.on.doc.fill")
                            .font(.system(size: 15))
                            .foregroundStyle(Indigo21.brand)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 13)
                    .background(Indigo21.tint.opacity(0.62), in: RoundedRectangle(cornerRadius: Indigo21.cardRadius, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: Indigo21.cardRadius, style: .continuous)
                            .stroke(Indigo21.brand.opacity(0.24), lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
            }

            let hasSSHKey = item.itemKind == .server && !item.devMeta.sshPrivateKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            if !metadataRows.isEmpty || hasSSHKey {
                GroupedCard {
                    ForEach(Array(metadataRows.enumerated()), id: \.element.id) { idx, row in
                        if idx > 0 { InsetDivider() }
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(row.label)
                                    .font(.system(size: 13))
                                    .foregroundStyle(Indigo21.sub)
                                Text(row.value)
                                    .font(row.mono ? .system(size: 14.5, weight: .medium, design: .monospaced) : .system(size: 15, weight: .medium))
                                    .foregroundStyle(Indigo21.ink)
                                    .lineLimit(row.id == "sshPublicKey" ? 3 : nil)
                                    .textSelection(.enabled)
                            }
                            Spacer(minLength: 4)
                            if row.copyable {
                                Button {
                                    onCopy(row.value, row.label)
                                } label: {
                                    Image(systemName: "doc.on.doc")
                                        .font(.system(size: 16, weight: .medium))
                                        .foregroundStyle(Indigo21.brand)
                                        .frame(width: 36, height: 36)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 12)
                    }

                    if hasSSHKey {
                        if !metadataRows.isEmpty { InsetDivider() }
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("SSH 私钥 (PEM)")
                                        .font(.system(size: 13))
                                        .foregroundStyle(Indigo21.sub)
                                    Text(revealSSHKey ? "私钥已显示，请勿截图" : "••••••••••••••（已加密隐藏）")
                                        .font(.system(size: 13, design: .monospaced))
                                        .foregroundStyle(revealSSHKey ? Indigo21.danger : Indigo21.ink)
                                }
                                Spacer()
                                Button {
                                    revealSSHKey.toggle()
                                } label: {
                                    Image(systemName: revealSSHKey ? "eye.slash" : "eye")
                                        .font(.system(size: 16))
                                        .foregroundStyle(Indigo21.sub)
                                        .frame(width: 36, height: 36)
                                }
                                .buttonStyle(.plain)

                                Button {
                                    onCopy(item.devMeta.sshPrivateKey, "SSH 私钥")
                                } label: {
                                    Image(systemName: "doc.on.doc")
                                        .font(.system(size: 16, weight: .medium))
                                        .foregroundStyle(Indigo21.brand)
                                        .frame(width: 36, height: 36)
                                }
                                .buttonStyle(.plain)
                            }
                            if revealSSHKey {
                                Text(item.devMeta.sshPrivateKey)
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundStyle(Indigo21.ink)
                                    .padding(10)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(Indigo21.bg, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                                    .textSelection(.enabled)
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 12)
                    }
                }
            }

            HStack(spacing: 6) {
                Image(systemName: "lock.shield")
                    .font(.system(size: 12))
                    .foregroundStyle(Indigo21.ok)
                Text("这类记录会加密保存，不会自动填入网页。")
                    .font(.system(size: 12))
                    .foregroundStyle(Indigo21.sub)
            }
            .padding(.horizontal, 4)
        }
        .onChange(of: item.id) { _, _ in
            revealSSHKey = false
        }
    }
}
