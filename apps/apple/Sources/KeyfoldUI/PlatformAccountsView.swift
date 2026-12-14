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
        vault.accounts(forDomain: domain)
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()

            if let primary = accounts.first {
                ScrollView {
                    VStack(spacing: 0) {
                        // Custom floating nav bar
                        HStack(spacing: KFLayout.inlineGap) {
                            IndigoRoundButton(systemImage: "chevron.left") { dismiss() }
                            Spacer()
                            HStack(spacing: KFLayout.inlineGap) {
                                IndigoRoundButton(
                                    systemImage: primary.isFavorite ? "star.fill" : "star",
                                    tint: primary.isFavorite ? Indigo21.gold : Indigo21.ink
                                ) {
                                    try? vault.togglePlatformFavorite(domain: domain)
                                    showToast(primary.isFavorite ? "已取消收藏" : "已收藏整个平台")
                                }
                                if accounts.count > 3 {
                                    IndigoRoundButton(systemImage: "plus", filledBrand: true) {
                                        showAddSamePlatform = true
                                    }
                                }
                            }
                        }
                        .padding(.top, KFSpace.s4)

                        // Centered large platform emblem + title + domain
                        VStack(spacing: KFSpace.s8) {
                            PlatformLogoView(domain: primary.domain, title: primary.title, size: 76)
                            Text(primary.title)
                                .kfText(.title)
                                .foregroundStyle(Indigo21.ink)
                                .multilineTextAlignment(.center)
                                .padding(.top, KFSpace.s4)
                            Button {
                                copyEphemeral(primary.domain, label: "域名")
                            } label: {
                                HStack(spacing: KFSpace.s4) {
                                    Image(systemName: "globe")
                                        .font(.kf(.footnote))
                                    Text(primary.domain)
                                        .font(.kf(.callout))
                                }
                                .foregroundStyle(Indigo21.sub)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.top, KFSpace.s8)
                        .padding(.bottom, KFSpace.s24)

                        // Section header: 我的账号 N + 更改默认
                        KFSectionHeader("我的账号", count: accounts.count, actionTitle: "更改默认", action: {
                            showSetDefaultSheet = true
                        })
                        .padding(.bottom, KFLayout.sectionHeaderGap)

                        // Primary Default Account Hero Card + Embedded Dynamic OTP
                        VStack(spacing: 0) {
                            NavigationLink {
                                ItemDetailView(vault: vault, itemID: primary.id)
                            } label: {
                                HStack(spacing: KFSpace.s12) {
                                    Image(systemName: "person")
                                        .font(.system(size: KFSize.iconMd, weight: .semibold))
                                        .foregroundStyle(Indigo21.onAction)
                                        .frame(width: KFSize.avatarMd, height: KFSize.avatarMd)
                                        .background(Indigo21.action, in: Circle())

                                    VStack(alignment: .leading, spacing: KFSpace.s2) {
                                        Text("默认账号")
                                            .font(.kf(.caption))
                                            .foregroundStyle(Indigo21.brand)
                                        Text(primary.username)
                                            .font(.kf(.headline))
                                            .foregroundStyle(Indigo21.ink)
                                            .lineLimit(2)
                                    }
                                    Spacer()
                                    Image(systemName: "chevron.right")
                                        .font(.kf(.footnote, weight: .semibold))
                                        .foregroundStyle(Indigo21.hint)
                                }
                                .padding(.horizontal, KFLayout.rowPaddingH)
                                .padding(.vertical, KFLayout.cardPadding)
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
                            in: RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous)
                                .strokeBorder(Indigo21.line, lineWidth: KFSize.hairline)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous))
                        .kfShadow(.e1)
                        .padding(.bottom, KFLayout.stackGap)

                        // Remaining accounts in grouped card
                        if accounts.count > 1 {
                            GroupedCard {
                                ForEach(Array(accounts.dropFirst().enumerated()), id: \.element.id) { idx, acc in
                                    if idx > 0 { InsetDivider(leadingIcon: KFSize.avatarMd) }
                                    NavigationLink {
                                        ItemDetailView(vault: vault, itemID: acc.id)
                                    } label: {
                                        HStack(spacing: KFSpace.s12) {
                                            KFSymbolTile(systemImage: "person", size: KFSize.avatarMd, circular: true)

                                            Text(acc.username)
                                                .font(.kf(.headline))
                                                .foregroundStyle(Indigo21.ink)
                                                .lineLimit(2)
                                            Spacer()
                                            Image(systemName: "chevron.right")
                                                .font(.kf(.footnote, weight: .semibold))
                                                .foregroundStyle(Indigo21.hint)
                                        }
                                        .padding(.horizontal, KFLayout.rowPaddingH)
                                        .padding(.vertical, KFLayout.rowPaddingV)
                                        .frame(minHeight: KFSize.listRowMin)
                                        .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                            .padding(.bottom, KFLayout.stackGap)
                        }

                        IndigoSecondaryButton("添加 \(primary.title) 账号", systemImage: "plus", isCardStyle: true) {
                            showAddSamePlatform = true
                        }

                        Text("自动填充时默认账号排在首位，也可以改选。")
                            .kfText(.footnote)
                            .foregroundStyle(Indigo21.sub)
                            .multilineTextAlignment(.center)
                            .padding(.top, KFSpace.s12)
                    }
                    .padding(.horizontal, KFLayout.gutter)
                    .padding(.bottom, KFLayout.tabBarClearance)
                    .frame(maxWidth: KFLayout.contentMaxWidth)
                    .frame(maxWidth: .infinity)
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
        .sheet(isPresented: $showSetDefaultSheet) {
            SelectDefaultAccountSheet(
                vault: vault,
                domain: domain,
                onSelected: { user in
                    showToast("已将 \(user) 设为默认账号")
                }
            )
            .presentationDetents([.medium])
            .presentationDragIndicator(.visible)
        }
        .sheet(isPresented: $showAddSamePlatform) {
            if let primary = accounts.first {
                AddLoginItemView(
                    vault: vault,
                    mode: .addToPlatform(title: primary.title, domain: primary.domain)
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
        withAnimation(KFMotion.enter) { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(KFMotion.toastSeconds))
            withAnimation(KFMotion.standard) { if toastMessage == msg { toastMessage = nil } }
        }
    }
}

public struct SelectDefaultAccountSheet: View {
    @ObservedObject var vault: VaultController
    public let domain: String
    public let onSelected: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    public var body: some View {
        let site = vault.accounts(forDomain: domain)
        VStack(alignment: .leading, spacing: KFLayout.stackGap) {
            KFSheetHeader("选择默认账号", onClose: { dismiss() })
                .padding(.bottom, KFSpace.s4)

            GroupedCard {
                ForEach(Array(site.enumerated()), id: \.element.id) { idx, acc in
                    let isDefault = idx == 0
                    if idx > 0 { InsetDivider(leadingIcon: KFSize.avatarMd) }
                    Button {
                        vault.setDefaultAccount(acc.id, forDomain: domain)
                        onSelected(acc.username)
                        dismiss()
                    } label: {
                        HStack(spacing: KFSpace.s12) {
                            KFSymbolTile(systemImage: "person", size: KFSize.avatarMd, circular: true)

                            Text(acc.username)
                                .font(.kf(.headline))
                                .foregroundStyle(Indigo21.ink)
                                .lineLimit(1)
                            Spacer()
                            KFSelectionMark(isSelected: isDefault)
                        }
                        .padding(.horizontal, KFLayout.rowPaddingH)
                        .padding(.vertical, KFLayout.rowPaddingV)
                        .frame(minHeight: KFSize.listRowMin)
                        .background(isDefault ? Indigo21.tint.opacity(0.45) : .clear)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }

            Text("默认账号会排在最前。自动填充前仍需确认。")
                .kfText(.footnote)
                .foregroundStyle(Indigo21.sub)
                .padding(.horizontal, KFSpace.s4)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, KFLayout.gutter)
        .padding(.top, KFSpace.s20)
        .background(Indigo21.bg.ignoresSafeArea())
    }
}
