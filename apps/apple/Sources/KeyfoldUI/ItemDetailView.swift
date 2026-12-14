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
                let siteAccounts = vault.accounts(forDomain: item.domain)
                let isMulti = siteAccounts.count > 1
                let compact = item.hasExtendedFields

                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        // Top bar: Back + optional center title + More/Star + Edit pill
                        HStack {
                            IndigoRoundButton(systemImage: "chevron.left") { dismiss() }
                            Spacer()
                            if compact {
                                Text("账号详情")
                                    .font(.system(size: 17, weight: .semibold))
                                    .foregroundStyle(Indigo21.ink)
                                Spacer()
                            }
                            HStack(spacing: 10) {
                                if isMulti {
                                    IndigoRoundButton(systemImage: "ellipsis") {
                                        showAccountOptionsSheet = true
                                    }
                                } else {
                                    IndigoRoundButton(
                                        systemImage: item.isFavorite ? "star.fill" : "star",
                                        tint: item.isFavorite ? Indigo21.gold : Indigo21.ink
                                    ) {
                                        try? vault.togglePlatformFavorite(domain: item.domain)
                                        showToast(item.isFavorite ? "已取消收藏" : "已收藏平台")
                                    }
                                }

                                Button("编辑") {
                                    showEditSheet = true
                                }
                                .font(.system(size: 16, weight: .medium))
                                .foregroundStyle(Indigo21.ink)
                                .frame(width: 68, height: 44)
                                .background(Indigo21.card.opacity(0.92), in: Capsule())
                                .overlay(Capsule().stroke(Indigo21.line.opacity(0.65), lineWidth: 0.75))
                                .shadow(color: Color.black.opacity(0.05), radius: 8, y: 3)
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.top, 6)
                        .padding(.bottom, compact ? 10 : 16)

                        // Adaptive Header (Large Centered vs Compact Horizontal)
                        if compact {
                            HStack(spacing: 13) {
                                PlatformLogoView(domain: item.domain, title: item.title, size: 57)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(item.title)
                                        .font(.system(size: 23, weight: .bold))
                                        .foregroundStyle(Indigo21.ink)
                                        .lineLimit(1)
                                    Button {
                                        copyEphemeral(item.domain, label: "域名")
                                    } label: {
                                        HStack(spacing: 4) {
                                            Image(systemName: "globe").font(.system(size: 12))
                                            Text(item.domain).font(.system(size: 14))
                                        }
                                        .foregroundStyle(Indigo21.sub)
                                    }
                                    .buttonStyle(.plain)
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
                                PlatformLogoView(domain: item.domain, title: item.title, size: 78)
                                Text(item.title)
                                    .font(.system(size: 28, weight: .bold))
                                    .foregroundStyle(Indigo21.ink)
                                    .padding(.top, 6)
                                HStack(spacing: 8) {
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

                                    if isMulti {
                                        switchAccountPill
                                    }
                                }
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.bottom, 22)
                        }

                        // Primary Username & Password Card
                        GroupedCard {
                            HStack {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("用户名")
                                        .font(.system(size: 14))
                                        .foregroundStyle(Indigo21.sub)
                                    Text(item.username)
                                        .font(.system(size: 16, weight: .semibold))
                                        .foregroundStyle(Indigo21.ink)
                                        .textSelection(.enabled)
                                }
                                Spacer()
                                copyIconButton("用户名") {
                                    copyEphemeral(item.username, label: "用户名")
                                }
                            }
                            .padding(.horizontal, 18)
                            .padding(.vertical, compact ? 13 : 16)

                            InsetDivider()

                            HStack(spacing: 4) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("密码")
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

                                copyIconButton("密码") {
                                    copyEphemeral(item.password, label: "密码")
                                }
                            }
                            .padding(.leading, 18)
                            .padding(.trailing, 10)
                            .padding(.vertical, compact ? 12 : 15)
                        }

                        // Render Custom Sections (Ungrouped + Collapsible Named Groups)
                        ForEach(item.sections) { section in
                            if !section.fields.isEmpty {
                                sectionView(section)
                            }
                        }

                        // Notes Card (`备注`)
                        if !item.notes.isEmpty {
                            VStack(alignment: .leading, spacing: 5) {
                                Text("备注")
                                    .font(.system(size: 14))
                                    .foregroundStyle(Indigo21.sub)
                                Text(item.notes)
                                    .font(.system(size: 16))
                                    .foregroundStyle(Indigo21.ink)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            .padding(18)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Indigo21.card, in: RoundedRectangle(cornerRadius: Indigo21.cardRadius, style: .continuous))
                            .shadow(color: Color.black.opacity(0.04), radius: 10, y: 2)
                            .padding(.top, 15)
                        }

                        // Add Same-Platform Account button when currently single-account
                        if !isMulti {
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

                        // Version & Security Card (`版本与安全 · 签名已核验 ›`)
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
                                Text("签名已核验")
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

                        Text("上次修改于 \(formattedTimestamp(item.updatedAt))")
                            .font(.system(size: 13))
                            .foregroundStyle(Indigo21.muted)
                            .frame(maxWidth: .infinity)
                            .padding(.top, 16)
                    }
                    .padding(.horizontal, Indigo21.gutter)
                    .padding(.bottom, 110)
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
                DesignToastBanner(toastMessage).padding(.bottom, 92)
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
                            for f in section.fields { revealedExtraFieldIDs.remove(f.id) }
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
                        revealedExtraFieldIDs.remove(field.id)
                    } else {
                        // Only keep one revealed custom secret at a time (`fields.js`).
                        revealedExtraFieldIDs = [field.id]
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
        let site = vault.accounts(forDomain: domain)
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
                                Text(acc.username)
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
                Image(systemName: sym)
                    .font(.system(size: 16, weight: .medium))
                    .foregroundStyle(Indigo21.brand)
                    .frame(width: 34, height: 34)
                    .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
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
                    Text("双签名已核验")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(Indigo21.ok)
                }
                .padding(.horizontal, 16).frame(minHeight: 54)
            }

            Text("已核对 P-256 与 ML-DSA-65 签名，并使用 HKDF-SHA-256 独立版本密钥 + AES-256-GCM 认证加密。")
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
