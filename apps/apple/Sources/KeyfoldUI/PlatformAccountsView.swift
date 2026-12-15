import Combine
import KeyfoldCore
import SwiftUI
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

/// Same-Platform Multi-Account screen matching `03 同平台多账号` in `vault-light.png` & `accounts-light.png`.
public struct PlatformAccountsView: View {
    @ObservedObject var vault: VaultController
    public let domain: String

    @Environment(\.dismiss) private var dismiss
    @State private var showSetDefaultSheet: Bool = false
    @State private var showAddSamePlatform: Bool = false
    @State private var toastMessage: String?
    @State private var now: Date = Date()

    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    public init(vault: VaultController, domain: String) {
        self.vault = vault
        self.domain = domain
    }

    private var accounts: [LoginItem] {
        vault.accounts(forGroupKey: domain)
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()

            if let primary = accounts.first {
                ScrollView {
                    VStack(spacing: 0) {
                        // Centered large platform emblem + title + domain
                        VStack(spacing: 8) {
                            PlatformLogoView(domains: primary.domains, title: primary.title, size: 78)
                            Text(primary.title)
                                .font(.system(size: 28, weight: .bold))
                                .foregroundStyle(Indigo21.ink)
                                .padding(.top, 4)
                            Button {
                                copyEphemeral(primary.domain, label: "域名")
                            } label: {
                                HStack(spacing: 5) {
                                    Image(systemName: "globe")
                                        .font(.system(size: 13))
                                    Text(primary.domain)
                                        .font(.system(size: 15))
                                }
                                .foregroundStyle(Indigo21.sub)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.top, 10)
                        .padding(.bottom, 16)

                        // Section header: 我的账号 N + 更改默认
                        HStack(alignment: .firstTextBaseline) {
                            HStack(alignment: .firstTextBaseline, spacing: 7) {
                                Text("我的账号")
                                    .font(.system(size: 19, weight: .semibold))
                                    .foregroundStyle(Indigo21.ink)
                                Text("\(accounts.count)")
                                    .font(.system(size: 15, weight: .medium))
                                    .monospacedDigit()
                                    .foregroundStyle(Indigo21.sub)
                            }
                            Spacer()
                            Button("更改默认") {
                                showSetDefaultSheet = true
                            }
                            .font(.system(size: 14, weight: .medium))
                            .foregroundStyle(Indigo21.brand)
                            .buttonStyle(.plain)
                        }
                        .padding(.bottom, 12)

                        // Primary Default Account Hero Card + Embedded Dynamic OTP
                        VStack(spacing: 0) {
                            NavigationLink {
                                ItemDetailView(vault: vault, itemID: primary.id)
                            } label: {
                                HStack(spacing: 12) {
                                    ZStack {
                                        Circle().fill(Indigo21.action)
                                        Image(systemName: "person")
                                            .font(.system(size: 17, weight: .semibold))
                                            .foregroundStyle(.white)
                                    }
                                    .frame(width: 39, height: 39)

                                    VStack(alignment: .leading, spacing: 3) {
                                        HStack(spacing: 6) {
                                            Text("默认账号")
                                                .font(.system(size: 13, weight: .medium))
                                                .foregroundStyle(Indigo21.brand)
                                            if vault.vaults.count > 1, let v = vault.vault(for: primary.vaultID) {
                                                VaultPillBadge(vault: v)
                                            }
                                        }
                                        Text(primary.accountLabel)
                                            .font(.system(size: 16, weight: .semibold))
                                            .foregroundStyle(Indigo21.ink)
                                            .lineLimit(2)
                                    }
                                    Spacer()
                                    Image(systemName: "chevron.right")
                                        .font(.system(size: 12, weight: .bold))
                                        .foregroundStyle(Indigo21.hint)
                                }
                                .padding(.horizontal, 17)
                                .padding(.vertical, 16)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)

                            if let otpField = primary.primaryOTPField,
                               let totp = try? RustCryptoCore.computeTotp(
                                base32Secret: otpField.value,
                                timestamp: UInt64(now.timeIntervalSince1970)
                               ) {
                                OTPHeroCard(
                                    caption: otpField.label,
                                    codeFormatted: totp.formatted,
                                    remainingSeconds: totp.remainingSeconds,
                                    embedded: true
                                ) {
                                    copyEphemeral(totp.digits, label: "验证码")
                                }
                            }
                        }
                        .background(
                            LinearGradient(
                                colors: [Indigo21.card, Indigo21.tint.opacity(0.5)],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            ),
                            in: RoundedRectangle(cornerRadius: Indigo21.cardRadius, style: .continuous)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: Indigo21.cardRadius, style: .continuous))
                        .shadow(color: Color.black.opacity(0.04), radius: 10, y: 2)
                        .padding(.bottom, 15)

                        // Remaining accounts in grouped card
                        if accounts.count > 1 {
                            GroupedCard {
                                ForEach(Array(accounts.dropFirst().enumerated()), id: \.element.id) { idx, acc in
                                    if idx > 0 { InsetDivider(leading: 68) }
                                    NavigationLink {
                                        ItemDetailView(vault: vault, itemID: acc.id)
                                    } label: {
                                        HStack(spacing: 12) {
                                            ZStack {
                                                Circle().fill(Indigo21.tint)
                                                Image(systemName: "person")
                                                    .font(.system(size: 17, weight: .medium))
                                                    .foregroundStyle(Indigo21.brand)
                                            }
                                            .frame(width: 39, height: 39)

                                            VStack(alignment: .leading, spacing: 3) {
                                                Text(acc.accountLabel)
                                                    .font(.system(size: 16, weight: .semibold))
                                                    .foregroundStyle(Indigo21.ink)
                                                    .lineLimit(2)
                                                if vault.vaults.count > 1, let v = vault.vault(for: acc.vaultID) {
                                                    VaultPillBadge(vault: v)
                                                }
                                            }
                                            Spacer()
                                            Image(systemName: "chevron.right")
                                                .font(.system(size: 12, weight: .bold))
                                                .foregroundStyle(Indigo21.hint)
                                        }
                                        .padding(.horizontal, 17)
                                        .padding(.vertical, 15)
                                        .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                            .padding(.bottom, 18)
                        }

                        IndigoSecondaryButton("添加 \(primary.title) 账号", systemImage: "plus", isCardStyle: true) {
                            showAddSamePlatform = true
                        }

                        Text("自动填充时默认账号排在首位，也可以改选。")
                            .font(.system(size: 13))
                            .foregroundStyle(Indigo21.sub)
                            .multilineTextAlignment(.center)
                            .padding(.top, 13)
                    }
                    .padding(.horizontal, Indigo21.gutter)
                    .padding(.top, 4)
                    .padding(.bottom, 28)
                }
                #if os(iOS)
                .navigationBarTitleDisplayMode(.inline)
                #endif
                .toolbar {
                    ToolbarItemGroup(placement: .primaryAction) {
                        Button {
                            try? vault.togglePlatformFavorite(domain: domain)
                            showToast(primary.isFavorite ? "已取消收藏" : "已收藏整个平台")
                        } label: {
                            Image(systemName: primary.isFavorite ? "star.fill" : "star")
                                .foregroundStyle(primary.isFavorite ? Indigo21.gold : Indigo21.ink)
                        }
                        .accessibilityLabel(primary.isFavorite ? kfTr("ui.unfavorite") : kfTr("ui.favorite"))
                        Button {
                            showAddSamePlatform = true
                        } label: {
                            Image(systemName: "plus")
                        }
                        .accessibilityLabel("添加 \(primary.title) 账号")
                    }
                }
            }

            if let toastMessage {
                DesignToastBanner(toastMessage).padding(.bottom, 16)
            }
        }
        .onReceive(timer) { now = $0 }
        .onChange(of: accounts.isEmpty) { _, empty in
            if empty { dismiss() }
        }
        .sheet(isPresented: $showSetDefaultSheet) {
            SelectDefaultAccountSheet(
                vault: vault,
                domain: domain,
                onSelected: { user in
                    showToast(kfTr("account.setDefaultToast", ["name": user]))
                }
            )
            .presentationDetents([.medium])
            .presentationDragIndicator(.visible)
        }
        .sheet(isPresented: $showAddSamePlatform) {
            if let primary = accounts.first {
                AddLoginItemView(
                    vault: vault,
                    mode: .addToPlatform(title: primary.title, domains: primary.domains)
                )
            }
        }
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
}

public struct SelectDefaultAccountSheet: View {
    @ObservedObject var vault: VaultController
    public let domain: String
    public let onSelected: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    public var body: some View {
        let site = vault.accounts(forGroupKey: domain)
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("选择默认账号")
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
                    let isDefault = idx == 0
                    if idx > 0 { InsetDivider(leading: 68) }
                    Button {
                        vault.setDefaultAccount(acc.id, forDomain: domain)
                        onSelected(acc.accountLabel)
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

                            Text(acc.accountLabel)
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(Indigo21.ink)
                            Spacer()
                            if isDefault {
                                Image(systemName: "checkmark.circle.fill")
                                    .font(.system(size: 22))
                                    .foregroundStyle(Indigo21.brand)
                            } else {
                                Circle()
                                    .stroke(Indigo21.hint, lineWidth: 1.7)
                                    .frame(width: 20, height: 20)
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 14)
                        .background(isDefault ? Indigo21.tint.opacity(0.42) : .clear)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }

            Text("默认账号会排在最前。自动填充前仍需确认。")
                .font(.system(size: 14))
                .foregroundStyle(Indigo21.sub)
                .padding(.horizontal, 4)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Indigo21.gutter)
        .padding(.top, 20)
        .background(Indigo21.bg.ignoresSafeArea())
    }
}
