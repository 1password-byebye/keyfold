import KeyfoldCore
import SwiftUI
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

// MARK: - Recently Deleted Artwork (Stopwatch + Counter-Clockwise Arrow + X Badge)

/// Vector emblem matching the Recently Deleted empty state: a stopwatch dial with
/// a counter-clockwise arrow on the left and a small `×` badge on the lower-left.
public struct RecentlyDeletedArtworkView: View {
    public var size: CGFloat = 86

    public init(size: CGFloat = 86) {
        self.size = size
    }

    public var body: some View {
        Canvas { ctx, sz in
            let s = min(sz.width, sz.height) / 100.0
            let strokeColor = Indigo21.ink.opacity(0.68)
            let dialFill = Indigo21.tray
            let dialInner = Indigo21.card.opacity(0.7)
            let lw = 3.2 * s
            let style = StrokeStyle(lineWidth: lw, lineCap: .round, lineJoin: .round)

            // 1. Top stopwatch button & stem
            var stem = Path()
            stem.move(to: CGPoint(x: 56 * s, y: 17 * s))
            stem.addLine(to: CGPoint(x: 58 * s, y: 10.5 * s))
            ctx.stroke(stem, with: .color(strokeColor), style: style)

            var topCap = Path()
            topCap.move(to: CGPoint(x: 50.5 * s, y: 8.5 * s))
            topCap.addLine(to: CGPoint(x: 65.5 * s, y: 12.2 * s))
            ctx.stroke(topCap, with: .color(strokeColor), style: StrokeStyle(lineWidth: 4.0 * s, lineCap: .round))

            // 2. Side stopwatch crown (upper right)
            var crown = Path()
            crown.move(to: CGPoint(x: 78.5 * s, y: 31 * s))
            crown.addLine(to: CGPoint(x: 84.5 * s, y: 26 * s))
            ctx.stroke(crown, with: .color(strokeColor), style: StrokeStyle(lineWidth: 3.4 * s, lineCap: .round))
            var crownCap = Path()
            crownCap.move(to: CGPoint(x: 82.5 * s, y: 22.5 * s))
            crownCap.addLine(to: CGPoint(x: 88.5 * s, y: 29.5 * s))
            ctx.stroke(crownCap, with: .color(strokeColor), style: StrokeStyle(lineWidth: 3.8 * s, lineCap: .round))

            // 3. Outer & inner stopwatch dial
            let center = CGPoint(x: 54 * s, y: 54 * s)
            let outerR = 32 * s
            let innerR = 25.5 * s
            let outerCircle = Path(ellipseIn: CGRect(
                x: center.x - outerR, y: center.y - outerR,
                width: outerR * 2, height: outerR * 2
            ))
            ctx.fill(outerCircle, with: .color(dialFill))
            ctx.stroke(outerCircle, with: .color(strokeColor), style: style)

            let innerCircle = Path(ellipseIn: CGRect(
                x: center.x - innerR, y: center.y - innerR,
                width: innerR * 2, height: innerR * 2
            ))
            ctx.fill(innerCircle, with: .color(dialInner))
            ctx.stroke(innerCircle, with: .color(strokeColor.opacity(0.6)), style: StrokeStyle(lineWidth: 2.0 * s))

            // 4. Clock hands + center pivot
            var hands = Path()
            hands.move(to: center)
            hands.addLine(to: CGPoint(x: 60 * s, y: 34.5 * s))
            hands.move(to: center)
            hands.addLine(to: CGPoint(x: 64.5 * s, y: 69 * s))
            ctx.stroke(hands, with: .color(strokeColor), style: StrokeStyle(lineWidth: 3.0 * s, lineCap: .round))

            let pivotR = 3.8 * s
            let pivot = Path(ellipseIn: CGRect(
                x: center.x - pivotR, y: center.y - pivotR,
                width: pivotR * 2, height: pivotR * 2
            ))
            ctx.fill(pivot, with: .color(dialFill))
            ctx.stroke(pivot, with: .color(strokeColor), style: StrokeStyle(lineWidth: 2.8 * s))

            // 5. Counter-clockwise curved arrow sweeping down the left side
            var arc = Path()
            arc.addArc(
                center: CGPoint(x: 52 * s, y: 53 * s),
                radius: 42 * s,
                startAngle: .degrees(-102),
                endAngle: .degrees(-176),
                clockwise: true
            )
            ctx.stroke(arc, with: .color(strokeColor), style: style)

            var arrowHead = Path()
            arrowHead.move(to: CGPoint(x: 4.5 * s, y: 47 * s))
            arrowHead.addLine(to: CGPoint(x: 10.5 * s, y: 55.5 * s))
            arrowHead.addLine(to: CGPoint(x: 17.5 * s, y: 48 * s))
            ctx.stroke(arrowHead, with: .color(strokeColor), style: style)

            // 6. Lower-left circle badge with `×`
            let badgeCenter = CGPoint(x: 27 * s, y: 76 * s)
            let badgeR = 13.5 * s
            let badgeCircle = Path(ellipseIn: CGRect(
                x: badgeCenter.x - badgeR, y: badgeCenter.y - badgeR,
                width: badgeR * 2, height: badgeR * 2
            ))
            ctx.fill(badgeCircle, with: .color(Indigo21.bg))
            ctx.stroke(badgeCircle, with: .color(strokeColor), style: style)

            let xDelta = 4.8 * s
            var xMark = Path()
            xMark.move(to: CGPoint(x: badgeCenter.x - xDelta, y: badgeCenter.y - xDelta))
            xMark.addLine(to: CGPoint(x: badgeCenter.x + xDelta, y: badgeCenter.y + xDelta))
            xMark.move(to: CGPoint(x: badgeCenter.x + xDelta, y: badgeCenter.y - xDelta))
            xMark.addLine(to: CGPoint(x: badgeCenter.x - xDelta, y: badgeCenter.y + xDelta))
            ctx.stroke(xMark, with: .color(strokeColor), style: style)
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

public struct RecentlyDeletedEmptyStateView: View {
    public init() {}

    public var body: some View {
        VStack(spacing: 12) {
            RecentlyDeletedArtworkView(size: 88)
                .padding(.bottom, 2)
            Text(kfTr("item.recentlyDeleted"))
                .font(.system(size: 22, weight: .bold))
                .foregroundStyle(Indigo21.ink)
            Text(kfTr("item.recentlyDeletedEmptySub"))
                .font(.system(size: 14.5))
                .foregroundStyle(Indigo21.sub)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 320)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity)
        .padding(.horizontal, 24)
        .padding(.vertical, 48)
    }
}

public struct ArchivedEmptyStateView: View {
    public init() {}

    public var body: some View {
        VStack(spacing: 12) {
            Image(systemName: "archivebox")
                .font(.system(size: 46, weight: .light))
                .foregroundStyle(Indigo21.brand.opacity(0.85))
                .padding(.bottom, 2)
            Text(kfTr("item.archiveEmptyTitle"))
                .font(.system(size: 22, weight: .bold))
                .foregroundStyle(Indigo21.ink)
            Text(kfTr("item.archiveEmptySub"))
                .font(.system(size: 14.5))
                .foregroundStyle(Indigo21.sub)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 320)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity)
        .padding(.horizontal, 24)
        .padding(.vertical, 48)
    }
}

// MARK: - Shared Read-Only Lifecycle Inspector (Archived & Recently Deleted)

public struct ReadOnlyLifecycleItemBody: View {
    @ObservedObject var vault: VaultController
    let item: LoginItem
    let bannerIcon: String
    let bannerText: String
    let bannerIsWarning: Bool
    let onCopyToast: (String) -> Void

    @State private var revealPassword: Bool = false
    @State private var revealedFieldKeys: Set<RevealedFieldKey> = []

    public init(
        vault: VaultController,
        item: LoginItem,
        bannerIcon: String,
        bannerText: String,
        bannerIsWarning: Bool,
        onCopyToast: @escaping (String) -> Void
    ) {
        self.vault = vault
        self.item = item
        self.bannerIcon = bannerIcon
        self.bannerText = bannerText
        self.bannerIsWarning = bannerIsWarning
        self.onCopyToast = onCopyToast
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            // Status Banner
            HStack(spacing: 10) {
                Image(systemName: bannerIcon)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(bannerIsWarning ? Indigo21.danger : Indigo21.brand)
                Text(bannerText)
                    .font(.system(size: 13.5, weight: .medium))
                    .foregroundStyle(bannerIsWarning ? Indigo21.danger : Indigo21.ink)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 11)
            .background(
                (bannerIsWarning ? Indigo21.dangerBg : Indigo21.tint),
                in: RoundedRectangle(cornerRadius: 14, style: .continuous)
            )

            // Header
            HStack(spacing: 14) {
                PlatformLogoView(domains: item.domains, title: item.title, size: 56, itemKind: item.itemKind)
                VStack(alignment: .leading, spacing: 4) {
                    Text(item.title)
                        .font(.system(size: 22, weight: .bold))
                        .foregroundStyle(Indigo21.ink)
                    if item.itemKind == .login, !item.domains.isEmpty {
                        HStack(spacing: 5) {
                            Image(systemName: "globe").font(.system(size: 12))
                            Text(item.domains.joined(separator: " · "))
                                .font(.system(size: 13.5))
                                .lineLimit(2)
                        }
                        .foregroundStyle(Indigo21.sub)
                    } else {
                        HStack(spacing: 5) {
                            Image(systemName: item.itemKind.sfSymbol).font(.system(size: 12))
                            Text(item.itemKind.title).font(.system(size: 13.5, weight: .medium))
                        }
                        .foregroundStyle(Indigo21.brand)
                    }
                    if let owning = vault.vault(for: item.vaultID) {
                        VaultPillBadge(vault: owning)
                    }
                }
                Spacer(minLength: 0)
            }

            // Credentials Card
            let showUser = !item.username.isEmpty
            let showPass = !item.password.isEmpty
            if showUser || showPass {
                GroupedCard {
                    if showUser {
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(item.itemKind.usernameLabel)
                                    .font(.system(size: 13))
                                    .foregroundStyle(Indigo21.sub)
                                Text(item.username.isEmpty ? kfTr("app.empty") : item.username)
                                    .font(item.itemKind == .login ? .system(size: 15.5, weight: .semibold) : .system(size: 14.5, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(Indigo21.ink)
                                    .textSelection(.enabled)
                            }
                            Spacer()
                            if !item.username.isEmpty {
                                Button {
                                    copySecret(item.username, label: item.itemKind.usernameLabel)
                                } label: {
                                    Image(systemName: "doc.on.doc")
                                        .foregroundStyle(Indigo21.brand)
                                        .frame(width: 34, height: 34)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 13)
                    }

                    if showUser && showPass {
                        InsetDivider()
                    }

                    if showPass {
                        HStack(spacing: 6) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(item.itemKind.passwordLabel)
                                    .font(.system(size: 13))
                                    .foregroundStyle(Indigo21.sub)
                                Text(revealPassword ? item.password : String(repeating: "•", count: 14))
                                    .font(.system(size: 15, weight: .medium, design: .monospaced))
                                    .foregroundStyle(Indigo21.ink)
                                    .textSelection(.enabled)
                            }
                            Spacer()
                            if !item.password.isEmpty {
                                Button {
                                    revealPassword.toggle()
                                } label: {
                                    Image(systemName: revealPassword ? "eye.slash" : "eye")
                                        .foregroundStyle(Indigo21.sub)
                                        .frame(width: 34, height: 34)
                                }
                                .buttonStyle(.plain)

                                Button {
                                    copySecret(item.password, label: item.itemKind.passwordLabel)
                                } label: {
                                    Image(systemName: "doc.on.doc")
                                        .foregroundStyle(Indigo21.brand)
                                        .frame(width: 34, height: 34)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 13)
                    }
                }
            }

            if item.itemKind != .login {
                DevItemMetadataDetailSection(item: item) { val, label in
                    copySecret(val, label: label)
                }
            }

            // Custom fields
            ForEach(item.sections) { section in
                if !section.fields.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        if !section.isUngrouped {
                            Text(section.name)
                                .font(.system(size: 15, weight: .semibold))
                                .foregroundStyle(Indigo21.ink)
                                .padding(.horizontal, 4)
                        }
                        GroupedCard {
                            ForEach(Array(section.fields.enumerated()), id: \.element.id) { idx, field in
                                if idx > 0 { InsetDivider(leading: 58) }
                                let revealKey = RevealedFieldKey(itemID: item.id, fieldID: field.id)
                                let shown = revealedFieldKeys.contains(revealKey)
                                let value = (field.type.isSecret && !shown)
                                    ? "••••••••••"
                                    : (field.type == .address ? field.displayPreview : field.value)
                                HStack(spacing: 12) {
                                    ExtraFieldIconBadge(type: field.type, size: 34, cornerRadius: 10)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(field.label.isEmpty ? field.type.title : field.label)
                                            .font(.system(size: 12.5))
                                            .foregroundStyle(Indigo21.sub)
                                        Text(value.isEmpty ? kfTr("app.empty") : value)
                                            .font(.system(size: 15, weight: .medium))
                                            .foregroundStyle(Indigo21.ink)
                                            .textSelection(.enabled)
                                    }
                                    Spacer()
                                    if field.type.isSecret && !field.value.isEmpty {
                                        Button {
                                            if shown { revealedFieldKeys.remove(revealKey) }
                                            else { revealedFieldKeys.insert(revealKey) }
                                        } label: {
                                            Image(systemName: shown ? "eye.slash" : "eye")
                                                .foregroundStyle(Indigo21.sub)
                                                .frame(width: 32, height: 32)
                                        }
                                        .buttonStyle(.plain)
                                    }
                                    if !field.value.isEmpty || field.type == .address {
                                        Button {
                                            copySecret(field.type == .address ? field.displayPreview : field.value, label: field.type.copyActionTitle)
                                        } label: {
                                            Image(systemName: "doc.on.doc")
                                                .foregroundStyle(Indigo21.brand)
                                                .frame(width: 32, height: 32)
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                                .padding(.horizontal, 16)
                                .padding(.vertical, 11)
                            }
                        }
                    }
                }
            }

            if !item.notes.isEmpty {
                GroupedCard {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(item.itemKind == .secureNote ? kfTr("dev.noteBody") : kfTr("dev.notes"))
                            .font(.system(size: 13))
                            .foregroundStyle(Indigo21.sub)
                        Text(item.notes)
                            .font(item.itemKind == .secureNote ? .system(size: 13.5, design: .monospaced) : .system(size: 15))
                            .foregroundStyle(Indigo21.ink)
                            .fixedSize(horizontal: false, vertical: true)
                            .textSelection(.enabled)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
                }
            }
        }
        .onChange(of: item.id) { _, _ in
            revealPassword = false
            revealedFieldKeys.removeAll()
        }
    }

    private func copySecret(_ value: String, label: String) {
        #if os(iOS)
        UIPasteboard.general.setItems(
            [[UIPasteboard.typeAutomatic: value]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(30)]
        )
        onCopyToast(kfTr("app.copiedEphemeral", ["label": label, "seconds": "30"]))
        #elseif os(macOS)
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(value, forType: .string)
        let expected = pb.changeCount
        DispatchQueue.main.asyncAfter(deadline: .now() + 45) {
            if NSPasteboard.general.changeCount == expected {
                NSPasteboard.general.clearContents()
            }
        }
        onCopyToast(kfTr("app.copiedEphemeral", ["label": label, "seconds": "45"]))
        #endif
    }
}

// MARK: - iOS / Shared Archived Items List & Detail

public struct ArchivedItemsView: View {
    @ObservedObject var vault: VaultController
    @State private var query: String = ""
    @State private var pendingDeleteItem: LoginItem?
    @State private var toastMessage: String?

    public init(vault: VaultController) {
        self.vault = vault
    }

    private var filteredItems: [LoginItem] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return vault.archivedItems }
        return vault.archivedItems.filter { item in
            item.title.lowercased().contains(q)
                || item.username.lowercased().contains(q)
                || item.domains.contains(where: { $0.lowercased().contains(q) })
                || item.subtitleText.lowercased().contains(q)
        }
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if vault.archivedItems.isEmpty {
                        ArchivedEmptyStateView()
                    } else if filteredItems.isEmpty {
                        VStack(spacing: 8) {
                            Image(systemName: "magnifyingglass")
                                .font(.system(size: 32, weight: .light))
                                .foregroundStyle(Indigo21.brand)
                            Text(kfTr("ui.searchEmpty"))
                                .font(.system(size: 17, weight: .semibold))
                                .foregroundStyle(Indigo21.ink)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 60)
                    } else {
                        GroupedCard {
                            ForEach(Array(filteredItems.enumerated()), id: \.element.id) { idx, item in
                                if idx > 0 { InsetDivider(leading: 72) }
                                NavigationLink {
                                    ArchivedItemDetailView(vault: vault, itemID: item.id)
                                } label: {
                                    lifecycleItemRow(item: item, trailingBadge: nil, badgeWarning: false)
                                }
                                .buttonStyle(.plain)
                                .contextMenu {
                                    Button {
                                        if (try? vault.unarchiveItem(item.id)) != nil {
                                            showToast(kfTr("item.unarchivedToast", ["title": item.title]))
                                        }
                                    } label: {
                                        Label(kfTr("item.unarchive"), systemImage: "arrow.uturn.backward")
                                    }
                                    Button(role: .destructive) {
                                        pendingDeleteItem = item
                                    } label: {
                                        Label(kfTr("app.delete"), systemImage: "trash")
                                    }
                                }
                            }
                        }
                    }
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.top, 12)
                .padding(.bottom, 28)
            }
            .background(Indigo21.bg.ignoresSafeArea())

            if let toastMessage {
                DesignToastBanner(toastMessage).padding(.bottom, 16)
            }
        }
        .navigationTitle(kfTr("item.archived"))
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .searchable(text: $query, prompt: kfTr("win.searchPlaceholder"))
        .alert(
            kfTr("item.moveToTrashTitle"),
            isPresented: Binding(
                get: { pendingDeleteItem != nil },
                set: { if !$0 { pendingDeleteItem = nil } }
            ),
            presenting: pendingDeleteItem
        ) { target in
            Button(kfTr("item.moveToTrashConfirm"), role: .destructive) {
                do {
                    try vault.deleteItem(target.id)
                    showToast(kfTr("item.movedToTrashToast", ["title": target.title]))
                } catch {
                    showToast(error.localizedDescription)
                }
            }
            Button(kfTr("app.cancel"), role: .cancel) {}
        } message: { target in
            Text(kfTr("item.moveToTrashMsg", ["title": target.title]))
        }
    }

    private func showToast(_ msg: String) {
        withAnimation { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(2.4))
            withAnimation { if toastMessage == msg { toastMessage = nil } }
        }
    }
}

public struct ArchivedItemDetailView: View {
    @ObservedObject var vault: VaultController
    let itemID: UUID

    @Environment(\.dismiss) private var dismiss
    @State private var showDeleteConfirm: Bool = false
    @State private var toastMessage: String?

    public init(vault: VaultController, itemID: UUID) {
        self.vault = vault
        self.itemID = itemID
    }

    private var item: LoginItem? {
        vault.archivedItems.first(where: { $0.id == itemID })
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()

            if let item {
                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        ReadOnlyLifecycleItemBody(
                            vault: vault,
                            item: item,
                            bannerIcon: "archivebox.fill",
                            bannerText: kfTr("item.archiveBanner"),
                            bannerIsWarning: false,
                            onCopyToast: showToast
                        )

                        VStack(spacing: 10) {
                            IndigoPrimaryButton(kfTr("item.unarchive"), systemImage: "arrow.uturn.backward") {
                                if (try? vault.unarchiveItem(item.id)) != nil {
                                    dismiss()
                                }
                            }

                            Button(role: .destructive) {
                                showDeleteConfirm = true
                            } label: {
                                HStack(spacing: 6) {
                                    Image(systemName: "trash")
                                    Text(kfTr("app.delete"))
                                }
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(Indigo21.danger)
                                .frame(maxWidth: .infinity)
                                .frame(height: 50)
                                .background(Indigo21.dangerBg, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, Indigo21.gutter)
                    .padding(.vertical, 16)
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
        .navigationTitle(kfTr("item.archived"))
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }

    private func showToast(_ msg: String) {
        withAnimation { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(2.4))
            withAnimation { if toastMessage == msg { toastMessage = nil } }
        }
    }
}

// MARK: - iOS / Shared Recently Deleted List & Detail

public struct RecentlyDeletedView: View {
    @ObservedObject var vault: VaultController
    @State private var query: String = ""
    @State private var showEmptyConfirm: Bool = false
    @State private var pendingPermanentItem: LoginItem?
    @State private var toastMessage: String?

    public init(vault: VaultController) {
        self.vault = vault
    }

    private var filteredItems: [LoginItem] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return vault.deletedItems }
        return vault.deletedItems.filter { item in
            item.title.lowercased().contains(q)
                || item.username.lowercased().contains(q)
                || item.domains.contains(where: { $0.lowercased().contains(q) })
                || item.subtitleText.lowercased().contains(q)
        }
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if vault.deletedItems.isEmpty {
                        RecentlyDeletedEmptyStateView()
                    } else {
                        Text(kfTr("item.recentlyDeletedNotice"))
                            .font(.system(size: 13.5))
                            .foregroundStyle(Indigo21.sub)
                            .padding(.horizontal, 4)

                        if filteredItems.isEmpty {
                            VStack(spacing: 8) {
                                Image(systemName: "magnifyingglass")
                                    .font(.system(size: 32, weight: .light))
                                    .foregroundStyle(Indigo21.brand)
                                Text(kfTr("ui.searchEmpty"))
                                    .font(.system(size: 17, weight: .semibold))
                                    .foregroundStyle(Indigo21.ink)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 52)
                        } else {
                            GroupedCard {
                                ForEach(Array(filteredItems.enumerated()), id: \.element.id) { idx, item in
                                    let days = item.daysRemainingInRecentlyDeleted()
                                    if idx > 0 { InsetDivider(leading: 72) }
                                    NavigationLink {
                                        DeletedItemDetailView(vault: vault, itemID: item.id)
                                    } label: {
                                        lifecycleItemRow(
                                            item: item,
                                            trailingBadge: kfTr("item.daysRemaining", ["days": "\(days)"]),
                                            badgeWarning: days <= 3
                                        )
                                    }
                                    .buttonStyle(.plain)
                                    .contextMenu {
                                        Button {
                                            if (try? vault.restoreDeletedItem(item.id)) != nil {
                                                showToast(kfTr("item.restoredToast", ["title": item.title]))
                                            }
                                        } label: {
                                            Label(kfTr("item.restore"), systemImage: "arrow.uturn.backward")
                                        }
                                        Button(role: .destructive) {
                                            pendingPermanentItem = item
                                        } label: {
                                            Label(kfTr("item.permanentDelete"), systemImage: "trash.slash")
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.top, 12)
                .padding(.bottom, 28)
            }
            .background(Indigo21.bg.ignoresSafeArea())

            if let toastMessage {
                DesignToastBanner(toastMessage).padding(.bottom, 16)
            }
        }
        .navigationTitle(kfTr("item.recentlyDeleted"))
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .searchable(text: $query, prompt: kfTr("win.searchPlaceholder"))
        .toolbar {
            if !vault.deletedItems.isEmpty {
                ToolbarItem(placement: .primaryAction) {
                    Button(kfTr("item.emptyTrash"), role: .destructive) {
                        showEmptyConfirm = true
                    }
                    .foregroundStyle(Indigo21.danger)
                }
            }
        }
        .alert(kfTr("item.emptyTrashTitle"), isPresented: $showEmptyConfirm) {
            Button(kfTr("item.permanentDelete"), role: .destructive) {
                if let count = try? vault.emptyRecentlyDeleted() {
                    showToast(kfTr("item.emptiedTrashToast", ["count": "\(count)"]))
                }
            }
            Button(kfTr("app.cancel"), role: .cancel) {}
        } message: {
            Text(kfTr("item.emptyTrashMsg", ["count": "\(vault.deletedItems.count)"]))
        }
        .alert(
            kfTr("item.permanentDeleteTitle"),
            isPresented: Binding(
                get: { pendingPermanentItem != nil },
                set: { if !$0 { pendingPermanentItem = nil } }
            ),
            presenting: pendingPermanentItem
        ) { target in
            Button(kfTr("item.permanentDelete"), role: .destructive) {
                do {
                    try vault.permanentlyDeleteItem(target.id)
                    showToast(kfTr("item.permanentDeletedToast", ["title": target.title]))
                } catch {
                    showToast(error.localizedDescription)
                }
            }
            Button(kfTr("app.cancel"), role: .cancel) {}
        } message: { target in
            Text(kfTr("item.permanentDeleteMsg", ["title": target.title]))
        }
    }

    private func showToast(_ msg: String) {
        withAnimation { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(2.4))
            withAnimation { if toastMessage == msg { toastMessage = nil } }
        }
    }
}

public struct DeletedItemDetailView: View {
    @ObservedObject var vault: VaultController
    let itemID: UUID

    @Environment(\.dismiss) private var dismiss
    @State private var showPermanentDeleteConfirm: Bool = false
    @State private var toastMessage: String?

    public init(vault: VaultController, itemID: UUID) {
        self.vault = vault
        self.itemID = itemID
    }

    private var item: LoginItem? {
        vault.deletedItems.first(where: { $0.id == itemID })
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()

            if let item {
                let days = item.daysRemainingInRecentlyDeleted()
                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        ReadOnlyLifecycleItemBody(
                            vault: vault,
                            item: item,
                            bannerIcon: "clock.arrow.circlepath",
                            bannerText: kfTr("item.deletedBanner", ["days": "\(days)"]),
                            bannerIsWarning: true,
                            onCopyToast: showToast
                        )

                        VStack(spacing: 10) {
                            IndigoPrimaryButton(kfTr("item.restore"), systemImage: "arrow.uturn.backward") {
                                if (try? vault.restoreDeletedItem(item.id)) != nil {
                                    dismiss()
                                }
                            }

                            Button(role: .destructive) {
                                showPermanentDeleteConfirm = true
                            } label: {
                                HStack(spacing: 6) {
                                    Image(systemName: "trash.slash")
                                    Text(kfTr("item.permanentDelete"))
                                }
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(Indigo21.danger)
                                .frame(maxWidth: .infinity)
                                .frame(height: 50)
                                .background(Indigo21.dangerBg, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, Indigo21.gutter)
                    .padding(.vertical, 16)
                }
                .alert(kfTr("item.permanentDeleteTitle"), isPresented: $showPermanentDeleteConfirm) {
                    Button(kfTr("item.permanentDelete"), role: .destructive) {
                        if (try? vault.permanentlyDeleteItem(item.id)) != nil {
                            dismiss()
                        }
                    }
                    Button(kfTr("app.cancel"), role: .cancel) {}
                } message: {
                    Text(kfTr("item.permanentDeleteMsg", ["title": item.title]))
                }
            }

            if let toastMessage {
                DesignToastBanner(toastMessage).padding(.bottom, 16)
            }
        }
        .navigationTitle(kfTr("item.recentlyDeleted"))
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }

    private func showToast(_ msg: String) {
        withAnimation { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(2.4))
            withAnimation { if toastMessage == msg { toastMessage = nil } }
        }
    }
}

@MainActor
private func lifecycleItemRow(
    item: LoginItem,
    trailingBadge: String?,
    badgeWarning: Bool
) -> some View {
    HStack(spacing: 13) {
        PlatformLogoView(domains: item.domains, title: item.title, size: 44, itemKind: item.itemKind)
        VStack(alignment: .leading, spacing: 2) {
            Text(item.title)
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(Indigo21.ink)
                .lineLimit(1)
            Text(item.subtitleText.isEmpty ? item.displayDomainsSummary : item.subtitleText)
                .font(.system(size: 13.5))
                .foregroundStyle(Indigo21.sub)
                .lineLimit(1)
        }
        Spacer(minLength: 6)
        if let trailingBadge {
            Text(trailingBadge)
                .font(.system(size: 11.5, weight: .semibold))
                .foregroundStyle(badgeWarning ? Indigo21.danger : Indigo21.sub)
                .padding(.horizontal, 8)
                .padding(.vertical, 3.5)
                .background((badgeWarning ? Indigo21.dangerBg : Indigo21.tray), in: Capsule())
        }
        Image(systemName: "chevron.right")
            .font(.system(size: 12, weight: .bold))
            .foregroundStyle(Indigo21.hint)
    }
    .padding(.horizontal, 16)
    .padding(.vertical, 12)
    .contentShape(Rectangle())
}
