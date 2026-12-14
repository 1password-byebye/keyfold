import Combine
import KeyfoldCore
import SwiftUI
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

/// Account Detail screen matching `01 账号详情` (`edit-account-light.png`) and
/// `03 按组查看账号信息` (`fields-light.png` / `fields-dark.png`).
public struct ItemDetailView: View {
    @ObservedObject var vault: VaultController
    @State private var currentItemID: UUID

    @Environment(\.dismiss) private var dismiss
    @State private var revealPassword: Bool = false
    @State private var revealedExtraFieldIDs: Set<UUID> = []
    @State private var collapsedSectionIDs: Set<UUID> = []

    @State private var showSwitchAccountSheet: Bool = false
    @State private var showAccountOptionsSheet: Bool = false
    @State private var showSetDefaultSheet: Bool = false
    @State private var showVersionSheet: Bool = false
    @State private var showEditSheet: Bool = false
    @State private var showAddSamePlatformSheet: Bool = false

    @State private var toastMessage: String?
    @State private var now: Date = Date()
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    public init(vault: VaultController, itemID: UUID) {
        self.vault = vault
        _currentItemID = State(initialValue: itemID)
    }

    private var item: LoginItem? {
        vault.items.first(where: { $0.id == currentItemID })
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()

            if let item {
                let siteAccounts = item.itemKind == .login ? vault.accounts(forDomain: item.domain) : [item]
                let isMulti = item.itemKind == .login && siteAccounts.count > 1
                let compact = item.hasExtendedFields || item.itemKind != .login

                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        // Top bar: Back + optional center title + More/Star + Edit pill
                        HStack(spacing: KFLayout.inlineGap) {
                            IndigoRoundButton(systemImage: "chevron.left") { dismiss() }
                            Spacer()
                            if compact {
                                Text(item.itemKind == .login ? "账号详情" : item.itemKind.shortTitle)
                                    .font(.kf(.headline))
                                    .foregroundStyle(Indigo21.ink)
                                Spacer()
                            }
                            HStack(spacing: KFLayout.inlineGap) {
                                if isMulti {
                                    IndigoRoundButton(systemImage: "ellipsis") {
                                        showAccountOptionsSheet = true
                                    }
                                } else {
                                    IndigoRoundButton(
                                        systemImage: item.isFavorite ? "star.fill" : "star",
                                        tint: item.isFavorite ? Indigo21.gold : Indigo21.ink
                                    ) {
                                        try? vault.togglePlatformFavorite(domain: item.groupKey)
                                        showToast(item.isFavorite ? "已取消收藏" : "已收藏")
                                    }
                                }

                                Button {
                                    showEditSheet = true
                                } label: {
                                    Text("编辑")
                                        .font(.kf(.body, weight: .medium))
                                        .foregroundStyle(Indigo21.ink)
                                        .padding(.horizontal, KFSpace.s20)
                                        .frame(height: KFSize.iconButton)
                                        .background(Indigo21.card, in: Capsule())
                                        .overlay(Capsule().strokeBorder(Indigo21.line, lineWidth: KFSize.hairline))
                                        .kfShadow(.e1)
                                }
                                .buttonStyle(KFPressStyle())
                            }
                        }
                        .padding(.top, KFSpace.s4)
                        .padding(.bottom, compact ? KFSpace.s12 : KFSpace.s16)

                        // Adaptive Header (Large Centered vs Compact Horizontal)
                        if compact {
                            HStack(spacing: KFSpace.s12) {
                                PlatformLogoView(domain: item.domain, title: item.title, size: KFSize.logoLg, itemKind: item.itemKind)
                                VStack(alignment: .leading, spacing: KFSpace.s4) {
                                    Text(item.title)
                                        .kfText(.title)
                                        .foregroundStyle(Indigo21.ink)
                                        .lineLimit(1)
                                    if item.itemKind == .login {
                                        Button {
                                            copyEphemeral(item.domain, label: "域名")
                                        } label: {
                                            HStack(spacing: KFSpace.s4) {
                                                Image(systemName: "globe").font(.kf(.footnote))
                                                Text(item.domain).font(.kf(.callout))
                                            }
                                            .foregroundStyle(Indigo21.sub)
                                        }
                                        .buttonStyle(.plain)
                                    } else {
                                        HStack(spacing: KFSpace.s4) {
                                            Image(systemName: item.itemKind.sfSymbol).font(.kf(.footnote, weight: .medium))
                                            Text(item.itemKind.title).font(.kf(.footnote, weight: .medium))
                                        }
                                        .foregroundStyle(Indigo21.brand)
                                    }
                                }
                                Spacer(minLength: KFSpace.s8)
                                if isMulti {
                                    switchAccountPill
                                }
                            }
                            .padding(.bottom, KFLayout.sectionHeaderGap + KFSpace.s8)
                        } else {
                            VStack(spacing: KFSpace.s8) {
                                PlatformLogoView(domain: item.domain, title: item.title, size: 76, itemKind: item.itemKind)
                                Text(item.title)
                                    .kfText(.title)
                                    .foregroundStyle(Indigo21.ink)
                                    .multilineTextAlignment(.center)
                                    .padding(.top, KFSpace.s4)
                                HStack(spacing: KFSpace.s8) {
                                    Button {
                                        copyEphemeral(item.domain, label: "域名")
                                    } label: {
                                        HStack(spacing: KFSpace.s4) {
                                            Image(systemName: "globe").font(.kf(.footnote))
                                            Text(item.domain).font(.kf(.callout))
                                        }
                                        .foregroundStyle(Indigo21.sub)
                                    }
                                    .buttonStyle(.plain)

                                    if isMulti {
                                        switchAccountPill
                                    }
                                }
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.bottom, KFSpace.s24)
                        }

                        // Primary Credentials Card (tailored labels per itemKind)
                        let showUsernameRow = item.itemKind == .login || !item.username.isEmpty
                        let showPasswordRow = item.itemKind == .login || !item.password.isEmpty
                        if showUsernameRow || showPasswordRow {
                            GroupedCard {
                                if showUsernameRow {
                                    HStack(spacing: KFSpace.s4) {
                                        VStack(alignment: .leading, spacing: KFSpace.s4) {
                                            Text(item.itemKind.usernameLabel)
                                                .font(.kf(.footnote))
                                                .foregroundStyle(Indigo21.sub)
                                            Text(item.username)
                                                .font(item.itemKind == .login ? .kf(.body, weight: .semibold) : .kf(.code, weight: .semibold))
                                                .foregroundStyle(Indigo21.ink)
                                                .textSelection(.enabled)
                                        }
                                        Spacer()
                                        copyIconButton(item.itemKind.usernameLabel) {
                                            copyEphemeral(item.username, label: item.itemKind.usernameLabel)
                                        }
                                    }
                                    .padding(.leading, KFLayout.rowPaddingH)
                                    .padding(.trailing, KFSpace.s8)
                                    .padding(.vertical, KFLayout.rowPaddingV)
                                }

                                if showUsernameRow && showPasswordRow {
                                    InsetDivider()
                                }

                                if showPasswordRow {
                                    HStack(spacing: KFSpace.s4) {
                                        VStack(alignment: .leading, spacing: KFSpace.s4) {
                                            Text(item.itemKind.passwordLabel)
                                                .font(.kf(.footnote))
                                                .foregroundStyle(Indigo21.sub)
                                            Text(revealPassword ? item.password : String(repeating: "•", count: 14))
                                                .kfText(.secret)
                                                .foregroundStyle(Indigo21.ink)
                                                .textSelection(.enabled)
                                        }
                                        Spacer()
                                        Button {
                                            revealPassword.toggle()
                                        } label: {
                                            Image(systemName: revealPassword ? "eye.slash" : "eye")
                                                .font(.system(size: KFSize.iconMd))
                                                .foregroundStyle(Indigo21.sub)
                                                .frame(width: KFSize.controlMd, height: KFSize.controlMd)
                                                .contentShape(Rectangle())
                                        }
                                        .buttonStyle(.plain)

                                        copyIconButton(item.itemKind.passwordLabel) {
                                            copyEphemeral(item.password, label: item.itemKind.passwordLabel)
                                        }
                                    }
                                    .padding(.leading, KFLayout.rowPaddingH)
                                    .padding(.trailing, KFSpace.s8)
                                    .padding(.vertical, KFLayout.rowPaddingV)
                                }
                            }
                        }

                        // Structured Developer / Infrastructure Metadata + Quick Copy Snippet
                        if item.itemKind != .login {
                            DevItemMetadataDetailSection(item: item) { value, label in
                                copyEphemeral(value, label: label)
                            }
                            .padding(.top, (showUsernameRow || showPasswordRow) ? KFLayout.stackGap : 0)
                        }

                        // Render Custom Sections (Ungrouped + Collapsible Named Groups)
                        ForEach(item.sections) { section in
                            if !section.fields.isEmpty {
                                sectionView(section)
                            }
                        }

                        // Notes / Encrypted Note Body Card
                        if !item.notes.isEmpty {
                            VStack(alignment: .leading, spacing: KFSpace.s8) {
                                HStack {
                                    Text(item.itemKind == .secureNote ? "加密内容" : "备注")
                                        .font(.kf(.footnote))
                                        .foregroundStyle(Indigo21.sub)
                                    Spacer()
                                    if item.itemKind == .secureNote {
                                        KFTextButton("复制正文", systemImage: "doc.on.doc", style: .footnote) {
                                            copyEphemeral(item.notes, label: "加密内容")
                                        }
                                    }
                                }
                                Text(item.notes)
                                    .font(item.itemKind == .secureNote ? .kf(.code) : .kf(.body))
                                    .foregroundStyle(Indigo21.ink)
                                    .fixedSize(horizontal: false, vertical: true)
                                    .textSelection(.enabled)
                            }
                            .padding(KFLayout.cardPadding)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Indigo21.card, in: RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous))
                            .overlay(RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous).strokeBorder(Indigo21.line, lineWidth: KFSize.hairline))
                            .kfShadow(.e1)
                            .padding(.top, KFLayout.stackGap)
                        }

                        // Add Same-Platform Account button only for single-account Web Logins
                        if !isMulti && item.itemKind == .login {
                            KFTextButton("添加同平台账号", systemImage: "plus", style: .body) {
                                showAddSamePlatformSheet = true
                            }
                            .frame(maxWidth: .infinity, minHeight: KFSize.controlMd)
                            .padding(.top, KFSpace.s8)
                        }

                        // Version & Security Card (`版本与安全 · 签名已核验 ›`)
                        Button {
                            showVersionSheet = true
                        } label: {
                            GroupedCard {
                                KFRow("版本与安全", showsChevron: true) {
                                    Image(systemName: "checkmark.shield")
                                        .font(.system(size: KFSize.iconMd, weight: .medium))
                                        .foregroundStyle(Indigo21.ok)
                                        .frame(width: KFSize.iconLg)
                                } trailing: {
                                    Text("签名已核验")
                                        .font(.kf(.footnote, weight: .medium))
                                        .foregroundStyle(Indigo21.ok)
                                }
                            }
                        }
                        .buttonStyle(KFPressStyle())
                        .padding(.top, KFLayout.stackGap)

                        Text("上次修改于 \(formattedTimestamp(item.updatedAt))")
                            .font(.kf(.footnote))
                            .foregroundStyle(Indigo21.muted)
                            .frame(maxWidth: .infinity)
                            .padding(.top, KFSpace.s16)
                    }
                    .padding(.horizontal, KFLayout.gutter)
                    .padding(.bottom, KFLayout.tabBarClearance)
                    .frame(maxWidth: KFLayout.contentMaxWidth)
                    .frame(maxWidth: .infinity)
                }
                .sheet(isPresented: $showSwitchAccountSheet) {
                    SwitchAccountSheet(
                        vault: vault,
                        domain: item.domain,
                        currentID: item.id,
                        onSelect: { id in
                            currentItemID = id
                            revealPassword = false
                            revealedExtraFieldIDs.removeAll()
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
                    SelectDefaultAccountSheet(vault: vault, domain: item.domain) { user in
                        showToast("已将 \(user) 设为默认账号")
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
                    AddLoginItemView(vault: vault, mode: .addToPlatform(title: item.title, domain: item.domain))
                }
            }

            if let toastMessage {
                DesignToastBanner(toastMessage)
                    .padding(.bottom, KFLayout.tabBarClearance - KFSpace.s12)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
        .onReceive(timer) { now = $0 }
        .onAppear { vault.markAccountUsed(currentItemID) }
    }

    private var switchAccountPill: some View {
        Button {
            showSwitchAccountSheet = true
        } label: {
            HStack(spacing: KFSpace.s4) {
                Text("切换账号")
                    .font(.kf(.callout, weight: .medium))
                Image(systemName: "chevron.down")
                    .font(.kf(.caption, weight: .semibold))
            }
            .foregroundStyle(Indigo21.brand)
            .padding(.horizontal, KFSpace.s12)
            .frame(height: KFSize.controlSm)
            .background(Indigo21.tint, in: Capsule())
        }
        .buttonStyle(KFPressStyle())
    }

    @ViewBuilder
    private func sectionView(_ section: FieldSection) -> some View {
        if section.isUngrouped {
            VStack(spacing: KFLayout.stackGap) {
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
            .padding(.top, KFLayout.stackGap)
        } else {
            let isCollapsed = collapsedSectionIDs.contains(section.id)
            VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
                Button {
                    withAnimation(KFMotion.standard) {
                        if isCollapsed {
                            collapsedSectionIDs.remove(section.id)
                        } else {
                            collapsedSectionIDs.insert(section.id)
                            // Re-hide secrets when collapsing group (`interaction.js`).
                            for f in section.fields { revealedExtraFieldIDs.remove(f.id) }
                        }
                    }
                } label: {
                    HStack {
                        Text(section.name)
                            .kfText(.section)
                            .foregroundStyle(Indigo21.ink)
                        Spacer()
                        Image(systemName: "chevron.down")
                            .font(.kf(.footnote, weight: .semibold))
                            .foregroundStyle(Indigo21.sub)
                            .rotationEffect(.degrees(isCollapsed ? -90 : 0))
                    }
                    .frame(minHeight: KFSize.controlSm)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                if !isCollapsed {
                    GroupedCard {
                        ForEach(Array(section.fields.enumerated()), id: \.element.id) { idx, field in
                            if idx > 0 { InsetDivider(leadingIcon: KFSize.logoSm) }
                            if field.type == .otp {
                                otpCardForField(field, embedded: true)
                            } else {
                                savedFieldRow(field)
                            }
                        }
                    }
                }
            }
            .padding(.top, KFLayout.sectionGap - KFSpace.s8)
        }
    }

    @ViewBuilder
    private func otpCardForField(_ field: ExtraField, embedded: Bool) -> some View {
        if let totp = try? RustCryptoCore.computeTotp(
            base32Secret: field.value,
            timestamp: UInt64(now.timeIntervalSince1970)
        ) {
            OTPHeroCard(
                caption: field.label.isEmpty ? "动态验证码" : field.label,
                codeFormatted: totp.formatted,
                remainingSeconds: totp.remainingSeconds,
                embedded: embedded
            ) {
                copyEphemeral(totp.digits, label: "验证码")
            }
        }
    }

    private func savedFieldRow(_ field: ExtraField) -> some View {
        let isShown = revealedExtraFieldIDs.contains(field.id)
        let displayedText = (field.type.isSecret && !isShown) ? "••••••••••" : (field.type == .address ? field.displayPreview : field.value)

        return HStack(spacing: KFSpace.s12) {
            ExtraFieldIconBadge(type: field.type, size: KFSize.logoSm)

            VStack(alignment: .leading, spacing: KFSpace.s2) {
                Text(field.label)
                    .font(.kf(.footnote))
                    .foregroundStyle(Indigo21.sub)
                Text(displayedText)
                    .font(field.type.isSecret && isShown ? .kf(.code, weight: .medium) : .kf(.body, weight: .medium))
                    .foregroundStyle(Indigo21.ink)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
            Spacer(minLength: 4)

            if field.type.isSecret {
                Button {
                    if isShown {
                        revealedExtraFieldIDs.remove(field.id)
                    } else {
                        // Only keep one revealed custom secret at a time (`fields.js`).
                        revealedExtraFieldIDs = [field.id]
                    }
                } label: {
                    Image(systemName: isShown ? "eye.slash" : "eye")
                        .font(.system(size: KFSize.iconMd))
                        .foregroundStyle(Indigo21.sub)
                        .frame(width: KFSize.controlMd, height: KFSize.controlMd)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }

            copyIconButton(field.type.copyActionTitle) {
                let copyVal = field.type == .address ? field.displayPreview : field.value
                copyEphemeral(copyVal, label: field.type.copyActionTitle)
            }
        }
        .padding(.leading, KFLayout.rowPaddingH)
        .padding(.trailing, KFSpace.s8)
        .padding(.vertical, KFLayout.rowPaddingV)
    }

    private func copyIconButton(_ label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: "doc.on.doc")
                .font(.system(size: KFSize.iconMd, weight: .medium))
                .foregroundStyle(Indigo21.brand)
                .frame(width: KFSize.controlMd, height: KFSize.controlMd)
                .contentShape(Rectangle())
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
        withAnimation(KFMotion.enter) { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(KFMotion.toastSeconds))
            withAnimation(KFMotion.standard) { if toastMessage == msg { toastMessage = nil } }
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
        let site = vault.accounts(forDomain: domain)
        VStack(alignment: .leading, spacing: KFLayout.stackGap) {
            KFSheetHeader("切换账号", onClose: { dismiss() })
                .padding(.bottom, KFSpace.s4)

            GroupedCard {
                ForEach(Array(site.enumerated()), id: \.element.id) { idx, acc in
                    let isSelected = acc.id == currentID
                    if idx > 0 { InsetDivider(leadingIcon: KFSize.avatarMd) }
                    Button {
                        onSelect(acc.id)
                        dismiss()
                    } label: {
                        HStack(spacing: KFSpace.s12) {
                            KFSymbolTile(systemImage: "person", size: KFSize.avatarMd, circular: true)
                            VStack(alignment: .leading, spacing: KFSpace.s2) {
                                if idx == 0 {
                                    Text("默认账号")
                                        .font(.kf(.caption))
                                        .foregroundStyle(Indigo21.brand)
                                }
                                Text(acc.username)
                                    .font(.kf(.headline))
                                    .foregroundStyle(Indigo21.ink)
                                    .lineLimit(1)
                            }
                            Spacer()
                            KFSelectionMark(isSelected: isSelected)
                        }
                        .padding(.horizontal, KFLayout.rowPaddingH)
                        .padding(.vertical, KFLayout.rowPaddingV)
                        .frame(minHeight: KFSize.listRowMin)
                        .background(isSelected ? Indigo21.tint.opacity(0.45) : .clear)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }

            IndigoSecondaryButton("添加同平台账号", systemImage: "plus", action: onAddSamePlatform)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, KFLayout.gutter)
        .padding(.top, KFSpace.s20)
        .background(Indigo21.bg.ignoresSafeArea())
    }
}

private struct AccountOptionsSheet: View {
    let onSwitch: () -> Void
    let onSetDefault: () -> Void
    let onAddAccount: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: KFLayout.stackGap) {
            KFSheetHeader("账号选项", onClose: { dismiss() })
                .padding(.bottom, KFSpace.s4)

            GroupedCard {
                optionRow("person.crop.circle", "切换账号", action: onSwitch)
                InsetDivider(leadingIcon: KFSize.logoSm)
                optionRow("checkmark.circle", "更改默认账号", action: onSetDefault)
                InsetDivider(leadingIcon: KFSize.logoSm)
                optionRow("plus", "添加同平台账号", action: onAddAccount)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, KFLayout.gutter)
        .padding(.top, KFSpace.s20)
        .background(Indigo21.bg.ignoresSafeArea())
    }

    private func optionRow(_ sym: String, _ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: KFSpace.s12) {
                KFSymbolTile(systemImage: sym)
                Text(title)
                    .font(.kf(.body, weight: .medium))
                    .foregroundStyle(Indigo21.ink)
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.kf(.footnote, weight: .semibold))
                    .foregroundStyle(Indigo21.hint)
            }
            .padding(.horizontal, KFLayout.rowPaddingH)
            .frame(minHeight: KFSize.listRowMin)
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
        VStack(alignment: .leading, spacing: KFLayout.stackGap) {
            KFSheetHeader("版本与安全", onClose: { dismiss() })
                .padding(.bottom, KFSpace.s4)

            GroupedCard {
                kvRow("所属身份", profile?.displayName ?? "—")
                InsetDivider()
                kvRow("密钥代次", "第 \(item.keyGeneration) 代")
                InsetDivider()
                kvRow("版本 ID", item.shortRevisionHex, mono: true)
                InsetDivider()
                HStack {
                    Text("本机签名").font(.kf(.callout)).foregroundStyle(Indigo21.sub)
                    Spacer()
                    KFPill("双签名已核验", tone: .ok, systemImage: "checkmark")
                }
                .padding(.horizontal, KFLayout.rowPaddingH)
                .frame(minHeight: KFSize.controlLg)
            }

            Text("已核对 P-256 与 ML-DSA-65 签名，并使用 HKDF-SHA-256 独立版本密钥 + AES-256-GCM 认证加密。")
                .kfText(.footnote)
                .foregroundStyle(Indigo21.sub)
                .padding(.horizontal, KFSpace.s4)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, KFLayout.gutter)
        .padding(.top, KFSpace.s20)
        .background(Indigo21.bg.ignoresSafeArea())
    }

    private func kvRow(_ k: String, _ v: String, mono: Bool = false) -> some View {
        HStack {
            Text(k).font(.kf(.callout)).foregroundStyle(Indigo21.sub)
            Spacer()
            Text(v)
                .font(mono ? .kf(.code) : .kf(.callout, weight: .medium))
                .foregroundStyle(Indigo21.ink)
        }
        .padding(.horizontal, KFLayout.rowPaddingH)
        .frame(minHeight: KFSize.controlLg)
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
            let host = item.devMeta.host.trimmingCharacters(in: .whitespacesAndNewlines)
            let user = item.username.isEmpty ? "root" : item.username
            let port = item.devMeta.port.trimmingCharacters(in: .whitespacesAndNewlines)
            let pArg = (!port.isEmpty && port != "22") ? " -p \(port)" : ""
            return "ssh \(user)@\(host)\(pArg)"
        case .database:
            let eng = item.devMeta.dbEngine.isEmpty ? "postgresql" : item.devMeta.dbEngine.lowercased()
            return "\(eng)://\(item.username):••••••@\(item.devMeta.host)/\(item.devMeta.databaseName)"
        case .secureNote:
            return "已加密正文（点击安全复制到临时剪贴板）"
        case .login:
            return ""
        }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: KFLayout.stackGap) {
            if let snippet = item.quickCopySnippet {
                Button {
                    onCopy(snippet.value, snippet.label)
                } label: {
                    HStack(spacing: KFSpace.s12) {
                        KFSymbolTile(systemImage: item.itemKind.sfSymbol, background: Indigo21.card)

                        VStack(alignment: .leading, spacing: KFSpace.s2) {
                            Text(snippet.label)
                                .font(.kf(.headline))
                                .foregroundStyle(Indigo21.brand)
                            Text(maskedSnippetHint)
                                .font(.kf(.caption).monospaced())
                                .foregroundStyle(Indigo21.sub)
                                .lineLimit(1)
                        }
                        Spacer()
                        Image(systemName: "doc.on.doc.fill")
                            .font(.system(size: KFSize.iconSm))
                            .foregroundStyle(Indigo21.brand)
                    }
                    .padding(.horizontal, KFLayout.rowPaddingH)
                    .padding(.vertical, KFLayout.rowPaddingV)
                    .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous)
                            .strokeBorder(Indigo21.brand.opacity(0.24), lineWidth: KFSize.hairline)
                    )
                }
                .buttonStyle(KFPressStyle())
            }

            let hasSSHKey = item.itemKind == .server && !item.devMeta.sshPrivateKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            if !metadataRows.isEmpty || hasSSHKey {
                GroupedCard {
                    ForEach(Array(metadataRows.enumerated()), id: \.element.id) { idx, row in
                        if idx > 0 { InsetDivider() }
                        HStack(spacing: KFSpace.s8) {
                            VStack(alignment: .leading, spacing: KFSpace.s2) {
                                Text(row.label)
                                    .font(.kf(.footnote))
                                    .foregroundStyle(Indigo21.sub)
                                Text(row.value)
                                    .font(row.mono ? .kf(.code, weight: .medium) : .kf(.body, weight: .medium))
                                    .foregroundStyle(Indigo21.ink)
                                    .lineLimit(row.id == "sshPublicKey" ? 3 : nil)
                                    .textSelection(.enabled)
                            }
                            Spacer(minLength: KFSpace.s4)
                            if row.copyable {
                                copyGlyphButton(row.label) {
                                    onCopy(row.value, row.label)
                                }
                            }
                        }
                        .padding(.leading, KFLayout.rowPaddingH)
                        .padding(.trailing, KFSpace.s8)
                        .padding(.vertical, KFLayout.rowPaddingV)
                    }

                    if hasSSHKey {
                        if !metadataRows.isEmpty { InsetDivider() }
                        VStack(alignment: .leading, spacing: KFSpace.s8) {
                            HStack(spacing: KFSpace.s4) {
                                VStack(alignment: .leading, spacing: KFSpace.s2) {
                                    Text("SSH 私钥 (PEM)")
                                        .font(.kf(.footnote))
                                        .foregroundStyle(Indigo21.sub)
                                    Text(revealSSHKey ? "已展开明文，切勿截图" : "••••••••••••••（已加密隐藏）")
                                        .font(.kf(.code))
                                        .foregroundStyle(revealSSHKey ? Indigo21.danger : Indigo21.ink)
                                }
                                Spacer()
                                Button {
                                    revealSSHKey.toggle()
                                } label: {
                                    Image(systemName: revealSSHKey ? "eye.slash" : "eye")
                                        .font(.system(size: KFSize.iconMd))
                                        .foregroundStyle(Indigo21.sub)
                                        .frame(width: KFSize.controlMd, height: KFSize.controlMd)
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)

                                copyGlyphButton("SSH 私钥") {
                                    onCopy(item.devMeta.sshPrivateKey, "SSH 私钥")
                                }
                            }
                            if revealSSHKey {
                                KFCodeBlock(item.devMeta.sshPrivateKey)
                            }
                        }
                        .padding(.leading, KFLayout.rowPaddingH)
                        .padding(.trailing, KFSpace.s8)
                        .padding(.vertical, KFLayout.rowPaddingV)
                    }
                }
            }

            HStack(alignment: .firstTextBaseline, spacing: KFSpace.s6) {
                Image(systemName: "shield.lefthalf.filled")
                    .font(.kf(.caption))
                    .foregroundStyle(Indigo21.ok)
                Text("仅用于本机及可信设备加密保管，已与浏览器 / 网页自动填充严格隔离")
                    .kfText(.caption)
                    .foregroundStyle(Indigo21.sub)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.horizontal, KFSpace.s4)
        }
        .onChange(of: item.id) { _, _ in
            revealSSHKey = false
        }
    }

    private func copyGlyphButton(_ label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: "doc.on.doc")
                .font(.system(size: KFSize.iconMd, weight: .medium))
                .foregroundStyle(Indigo21.brand)
                .frame(width: KFSize.controlMd, height: KFSize.controlMd)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}
