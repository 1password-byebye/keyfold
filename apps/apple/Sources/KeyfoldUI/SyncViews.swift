import KeyfoldCore
import SwiftUI

/// Direct LAN discovery and optional hub sync for the selected identity.
public struct SyncHubView: View {
    @ObservedObject var vault: VaultController
    let onAddNewIdentity: () -> Void
    let onReceiveIdentity: () -> Void
    @State private var showIdentitySwitcher: Bool = false
    @State private var showConflictConfirmation = false

    public init(vault: VaultController, onAddNewIdentity: @escaping () -> Void, onReceiveIdentity: @escaping () -> Void) {
        self.onReceiveIdentity = onReceiveIdentity
        self.vault = vault
        self.onAddNewIdentity = onAddNewIdentity
    }

    public var body: some View {
        NavigationStack {
            ZStack {
                Indigo21.bg.ignoresSafeArea()

                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        // Top bar
                        HStack {
                            if let profile = vault.activeProfile {
                                IdentityCapsuleButton(profile: profile) { showIdentitySwitcher = true }
                            }
                            Spacer()
                            IndigoRoundButton(systemImage: "lock") { vault.lockCurrentSession() }
                        }
                        .padding(.top, 4)

                        Text(kfTr("sync.tab"))
                            .font(.system(size: 34, weight: .bold))
                            .tracking(-0.9)
                            .foregroundStyle(Indigo21.ink)
                            .padding(.top, 16)
                            .padding(.bottom, 8)

                        if let profile = vault.activeProfile {
                            statusCallout(for: profile)
                                .padding(.top, 8)

                            NearbyDevicesView(vault: vault, onReceiveIdentity: onReceiveIdentity)
                                .padding(.vertical, 16)

                            GroupedCard {
                                NavigationLink {
                                    if profile.synologyHub?.isApprovedByDSM == true {
                                        SynologySyncView(vault: vault)
                                    } else {
                                        SynologyBindView(vault: vault)
                                    }
                                } label: {
                                    syncRow(
                                        icon: "server.rack",
                                        title: "群晖自建中心",
                                        subtitle: profile.synologyHub?.isApprovedByDSM == true
                                            ? (profile.synologyHub?.hostDisplay ?? "")
                                            : "未绑定"
                                    )
                                }
                                .buttonStyle(.plain)
                            }

                            Text("两种方式可交替使用，仅同步当前身份的加密数据。")
                                .font(.system(size: 14))
                                .foregroundStyle(Indigo21.sub)
                                .padding(.horizontal, 6)
                                .padding(.top, 10)

                            GroupedCard {
                                Toggle(isOn: Binding(
                                    get: { profile.syncWhileLocked },
                                    set: { vault.setSyncWhileLocked($0) }
                                )) {
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(kfTr("sync.whileLockedTitle"))
                                            .font(.system(size: 15.5, weight: .semibold))
                                            .foregroundStyle(Indigo21.ink)
                                        Text(kfTr("sync.whileLockedSub"))
                                            .font(.system(size: 12.5))
                                            .foregroundStyle(Indigo21.sub)
                                    }
                                }
                                .tint(Indigo21.brand)
                                .padding(.horizontal, 16)
                                .padding(.vertical, 12)
                            }
                            .padding(.top, 14)

                            if profile.missingParentHex != nil {
                                NavigationLink {
                                    HistoryGapDetailView(vault: vault)
                                } label: {
                                    Text("查看详情")
                                        .font(.system(size: 17, weight: .semibold))
                                        .foregroundStyle(Indigo21.brand)
                                        .frame(maxWidth: .infinity, minHeight: 54)
                                        .background(Indigo21.tint, in: Capsule())
                                }
                                .buttonStyle(.plain)
                                .padding(.top, 18)
                            } else if profile.hasConflict {
                                NavigationLink {
                                    ConflictDetailView(vault: vault)
                                } label: {
                                    Text("查看详情")
                                        .font(.system(size: 17, weight: .semibold))
                                        .foregroundStyle(Indigo21.brand)
                                        .frame(maxWidth: .infinity, minHeight: 54)
                                        .background(Indigo21.tint, in: Capsule())
                                }
                                .buttonStyle(.plain)
                                .padding(.top, 18)
                            }

                            if vault.hasLocalRecords {
                                DisclosureGroup("同步摘要") {
                                    VStack(alignment: .leading, spacing: 8) {
                                        Text("待同步 \(profile.pendingPeerCount) 项 · 待确认 \(vault.conflicts.count) 项")
                                        Text(profile.lastPeerVerifiedAt == nil ? "还没和其他设备核对" : "上次核对时记录一致")
                                        ForEach(vault.syncActivityLog, id: \.self) { line in
                                            Text(line).font(.caption.monospaced())
                                        }
                                        #if DEBUG
                                        Button("模拟版本冲突", role: .destructive) {
                                            showConflictConfirmation = true
                                        }
                                        .confirmationDialog("在当前身份中写入测试冲突？", isPresented: $showConflictConfirmation) {
                                            Button("生成冲突", role: .destructive) { vault.triggerConcurrentConflictDemo() }
                                        }
                                        #endif
                                    }
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .font(.subheadline).foregroundStyle(Indigo21.sub)
                                    .padding(.top, 10)
                                }
                                .padding(.top, 20)
                            }
                        }
                    }
                    .padding(.horizontal, Indigo21.gutter)
                    .padding(.bottom, 114)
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
        }
    }

    private func syncRow(icon: String, title: String, subtitle: String) -> some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .font(.system(size: 16, weight: .medium))
                .foregroundStyle(Indigo21.brand)
                .frame(width: 34, height: 34)
                .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.system(size: 16, weight: .medium)).foregroundStyle(Indigo21.ink)
                Text(subtitle).font(.system(size: 13.5)).foregroundStyle(Indigo21.sub)
            }
            Spacer()
            Image(systemName: "chevron.right")
                .font(.system(size: 12, weight: .bold))
                .foregroundStyle(Indigo21.hint)
        }
        .padding(.horizontal, 16)
        .frame(minHeight: 62)
        .contentShape(Rectangle())
    }

    @ViewBuilder
    private func statusCallout(for profile: IdentityProfile) -> some View {
        switch profile.honestSyncState {
        case .hubUnverified:
            DesignCallout(icon: "cloud", title: "已同步到群晖，待与其他设备核对", message: "请与另一台已配对的设备直接同步，检查是否缺少更改。", tone: .pending)
        case .p2pVerified(let peer, _):
            DesignCallout(icon: "checkmark.shield", title: "已与 \(peer) 核对", message: "上次同步时，两台设备的记录一致。", tone: .ok)
        case .peerDeliveredPendingUnlock(let peer, _):
            DesignCallout(
                icon: "lock.shield",
                title: kfTr("sync.state.peerDeliveredPeer", ["peer": peer]),
                message: kfTr("sync.whileLockedSub"),
                tone: .pending
            )
        case .localOnly:
            if vault.hasLANPeers {
                DesignCallout(icon: "checkmark.shield", title: "已配对，等待首次同步", message: "请保持两台设备解锁，连接后会自动同步。", tone: .brand)
            } else if vault.hasLocalRecords {
                DesignCallout(icon: "iphone", title: "仅保存在本机", message: "可随时配对附近的设备，或绑定自建中心。", tone: .neutral)
            }
        case .queued:
            DesignCallout(icon: "arrow.triangle.2.circlepath", title: "本机有更改待同步",
                          message: profile.pendingPeerCount > 0 ? "已配对的设备上线并解锁后，会自动同步。" : "请与自建中心同步。", tone: .pending)
        case .hubOffline:
            DesignCallout(icon: "cloud", title: "群晖离线 · 已保存到本机", message: "待网络恢复后，可再次发起群晖同步。", tone: .pending)
        case .historyGapPaused:
            DesignCallout(icon: "exclamationmark.triangle", title: "历史记录不完整 · 同步已暂停", message: "本机记录已保留。请与另一台已配对的设备核对。", tone: .danger)
        case .concurrentConflict:
            DesignCallout(icon: "exclamationmark.triangle", title: "存在冲突 · 两个版本均已保留", message: "两台设备都修改了同一条记录，请选择要保留的版本。", tone: .danger)
        }
    }
}

/// Bind Synology DSM / Self-Hosted `keyfold-syncd` Center (`flows.js` `screens['sync-nas-setup']`).
public struct SynologyBindView: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss

    @State private var endpointURL: String = "https://nas.home.arpa:8443"
    @State private var authToken: String = "keyfold-dev-token"
    @State private var awaitingApproval: Bool = false
    @State private var healthNote: String?

    public init(vault: VaultController) {
        self.vault = vault
    }

    private var netSafety: SynologyNetworkSafety {
        SynologyHubClient.evaluateNetworkSafety(urlString: endpointURL)
    }

    public var body: some View {
        ZStack {
            Indigo21.bg.ignoresSafeArea()
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    HStack {
                        IndigoRoundButton(systemImage: "chevron.left") { dismiss() }
                        Spacer()
                        Text("绑定自建中心").font(.system(size: 17, weight: .semibold)).foregroundStyle(Indigo21.ink)
                        Spacer()
                        Color.clear.frame(width: 44, height: 44)
                    }
                    .padding(.top, 6)

                    VStack(alignment: .leading, spacing: 6) {
                        Text("连接自建中心").font(.system(size: 28, weight: .bold)).foregroundStyle(Indigo21.ink)
                        Text("为「\(vault.activeProfile?.displayName ?? "")」绑定群晖或自建 keyfold-syncd 同步地址。建议通过局域网或 VPN 访问。")
                            .font(.system(size: 16)).foregroundStyle(Indigo21.sub)
                    }

                    GroupedCard {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("同步中心地址（请使用 HTTPS）").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                            TextField("https://nas.home.arpa:8443", text: $endpointURL)
                                .font(.system(size: 15.5, design: .monospaced))
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .keyboardType(.URL)
                                #endif
                        }
                        .padding(.horizontal, 17).padding(.vertical, 13)
                        InsetDivider()
                        VStack(alignment: .leading, spacing: 4) {
                            Text("设备令牌（不要填主密码）").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                            SecureField("粘贴同步中心为这台设备生成的令牌", text: $authToken)
                                .font(.system(size: 15.5, design: .monospaced))
                        }
                        .padding(.horizontal, 17).padding(.vertical, 13)
                    }

                    if netSafety == .publicExposureWarning {
                        DesignCallout(
                            icon: "exclamationmark.triangle",
                            title: "请核对访问地址",
                            message: "检测到疑似公网暴露地址。请勿直接暴露群晖管理端口，建议使用内网或 WireGuard VPN。",
                            tone: .pending
                        )
                    }

                    if let healthNote {
                        DesignCallout(
                            icon: healthNote.hasPrefix("✓") ? "checkmark.shield" : "exclamationmark.triangle",
                            title: healthNote,
                            tone: healthNote.hasPrefix("✓") ? .ok : .pending
                        )
                    }

                    Button("测试连接") {
                        Task { await testHealth() }
                    }
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(Indigo21.brand)
                    .buttonStyle(.plain)

                    Text("核对证书指纹").font(.system(size: 19, weight: .semibold)).foregroundStyle(Indigo21.ink)

                    GroupedCard {
                        Text("3E77 9BF1 81A4 5D28 700E 3AB2 1190 44FC\n68ED 10B7 2C55 8A94 1B3D 75C6 09FA 24B1")
                            .font(.system(size: 13, weight: .medium, design: .monospaced))
                            .lineSpacing(6)
                            .foregroundStyle(Indigo21.ink)
                            .padding(16)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    if awaitingApproval {
                        DesignCallout(
                            icon: "server.rack",
                            title: "确认设备授权",
                            message: "请到同步中心确认已为这台设备设置令牌，再完成绑定。",
                            tone: .pending
                        )
                        IndigoPrimaryButton("确认完成绑定") {
                            vault.approveSynologyBinding()
                            dismiss()
                        }
                    } else {
                        DesignCallout(
                            icon: "key",
                            title: "同步时如何保护密码",
                            message: kfTr("sync.hubZeroKnowledge"),
                            tone: .brand
                        )
                        IndigoPrimaryButton("指纹一致，绑定同步中心", disabled: netSafety == .invalidURL || authToken.isEmpty) {
                            vault.initiateSynologyBinding(endpointURL: endpointURL, authToken: authToken)
                            awaitingApproval = true
                        }
                    }
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.bottom, 108)
            }
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
    }

    private func testHealth() async {
        guard let url = URL(string: endpointURL), let profile = vault.activeProfile else {
            healthNote = "地址格式无效"
            return
        }
        let token = authToken
        let client = SynologyHubClient(baseURL: url, spaceID: profile.spaceIDString, deviceAuthTokenProvider: { token })
        do {
            let ok = try await client.checkHealth()
            healthNote = ok ? "✓ 已连接到同步中心" : "同步中心暂时无法使用。"
        } catch {
            healthNote = "连接失败：\(error.localizedDescription)"
        }
    }
}

/// Daily Synology Async Sync screen (`flows.js` `screens['sync-nas']`).
public struct SynologySyncView: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss
    @State private var showManageOptions: Bool = false
    @State private var showUnbindConfirm: Bool = false
    @State private var toastMessage: String?

    public var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()
            if let profile = vault.activeProfile, let hub = profile.synologyHub {
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        HStack {
                            IndigoRoundButton(systemImage: "chevron.left") { dismiss() }
                            Spacer()
                            Text("群晖同步").font(.system(size: 17, weight: .semibold)).foregroundStyle(Indigo21.ink)
                            Spacer()
                            Color.clear.frame(width: 44, height: 44)
                        }
                        .padding(.top, 6)

                        SyncDeviceArtView(isServerTarget: true).frame(maxWidth: .infinity)

                        if profile.missingParentHex != nil {
                            DesignCallout(icon: "exclamationmark.triangle", title: "历史记录不完整 · 同步已暂停", message: "本机记录已保留。请与另一台已配对的设备核对。", tone: .danger)
                        } else if hub.isSimulatedOffline {
                            DesignCallout(icon: "cloud", title: "群晖离线 · 已保存到本机", message: "待网络恢复后，可再次发起群晖同步。", tone: .pending)
                        } else {
                            DesignCallout(icon: "cloud", title: "已同步到群晖，待与其他设备核对", message: "请定期和其他已配对的设备直接同步，检查是否有遗漏。", tone: .pending)
                        }

                        Text("连接信息").font(.system(size: 19, weight: .semibold)).foregroundStyle(Indigo21.ink)

                        GroupedCard {
                            kvRow("地址", hub.endpointURL)
                            InsetDivider()
                            kvRow("空间", profile.shortSpaceID)
                            InsetDivider()
                            kvRow("待上传", "\(profile.pendingHubCount) 个版本")
                        }

                        Button {
                            showManageOptions = true
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: "ellipsis")
                                Text("管理连接")
                            }
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(Indigo21.brand)
                            .frame(maxWidth: .infinity, minHeight: 44)
                        }
                        .buttonStyle(.plain)

                        IndigoPrimaryButton(hub.isSimulatedOffline ? "重新连接" : "立即同步", systemImage: "arrow.triangle.2.circlepath") {
                            Task {
                                await vault.runSynologyAsyncSync()
                                showToast("已与群晖同步，尚未和其他设备核对。")
                            }
                        }
                    }
                    .padding(.horizontal, Indigo21.gutter)
                    .padding(.bottom, 108)
                }
            }

            if let toastMessage {
                DesignToastBanner(toastMessage).padding(.bottom, 92)
            }
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
        .confirmationDialog("管理连接", isPresented: $showManageOptions, titleVisibility: .visible) {
            Button("模拟离线（更改保存在本机）") { vault.toggleSynologyOfflineDemo() }
            Button("模拟记录缺失（将暂停同步，保留本机记录）", role: .destructive) { vault.triggerHistoryGapDemo() }
            Button("解除群晖绑定", role: .destructive) { showUnbindConfirm = true }
            Button("取消", role: .cancel) {}
        }
        .confirmationDialog("解除群晖绑定？", isPresented: $showUnbindConfirm, titleVisibility: .visible) {
            Button("确认解除绑定", role: .destructive) {
                vault.unbindSynologyHub()
                dismiss()
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("此操作只会断开当前身份与群晖的连接。不会撤销设备密钥或清除远端副本。")
        }
    }

    private func kvRow(_ k: String, _ v: String) -> some View {
        HStack {
            Text(k).font(.system(size: 15)).foregroundStyle(Indigo21.sub)
            Spacer()
            Text(v).font(.system(size: 14.5, design: .monospaced)).foregroundStyle(Indigo21.ink).lineLimit(1)
        }
        .padding(.horizontal, 16).frame(minHeight: 54)
    }

    private func showToast(_ msg: String) {
        withAnimation { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(2.4))
            withAnimation { if toastMessage == msg { toastMessage = nil } }
        }
    }
}

public struct HistoryGapDetailView: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss

    public var body: some View {
        ZStack {
            Indigo21.bg.ignoresSafeArea()
            ScrollView {
                VStack(spacing: 18) {
                    HStack {
                        IndigoRoundButton(systemImage: "chevron.left") { dismiss() }
                        Spacer()
                        Text("同步详情").font(.system(size: 17, weight: .semibold)).foregroundStyle(Indigo21.ink)
                        Spacer()
                        Color.clear.frame(width: 44, height: 44)
                    }
                    .padding(.top, 6)

                    ZStack {
                        Circle().fill(Indigo21.dangerBg)
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.system(size: 34))
                            .foregroundStyle(Indigo21.danger)
                    }
                    .frame(width: 80, height: 80)

                    Text("同步已暂停").font(.system(size: 28, weight: .bold)).foregroundStyle(Indigo21.ink)
                    Text("群晖上的记录不完整。同步已暂停，你在本机的更改已保留。")
                        .font(.system(size: 15.5)).foregroundStyle(Indigo21.sub).multilineTextAlignment(.center)

                    GroupedCard {
                        row("来源", "群晖自建中心")
                        InsetDivider()
                        row("缺少的版本", vault.activeProfile?.missingParentHex ?? "rev_84c1e20d")
                        InsetDivider()
                        row("本机副本", "已保留")
                    }

                    Text("请先与另一台已配对的设备直接同步，补齐记录后再与群晖同步。")
                        .font(.system(size: 14)).foregroundStyle(Indigo21.sub)

                    Button { dismiss() } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "laptopcomputer")
                            Text("返回同步并选择设备")
                        }
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity, minHeight: 54)
                        .background(Indigo21.action, in: Capsule())
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.bottom, 108)
            }
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
    }

    private func row(_ k: String, _ v: String) -> some View {
        HStack {
            Text(k).font(.system(size: 15)).foregroundStyle(Indigo21.sub)
            Spacer()
            Text(v).font(.system(size: 15, design: .monospaced)).foregroundStyle(Indigo21.ink)
        }
        .padding(.horizontal, 16).frame(minHeight: 54)
    }
}

public struct ConflictDetailView: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss
    @State private var revealedRevIDs: Set<Data> = []
    @State private var toast: String?

    public init(vault: VaultController) {
        self.vault = vault
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    HStack {
                        IndigoRoundButton(systemImage: "chevron.left") { dismiss() }
                        Spacer()
                        Text(kfTr("sync.conflictsTitle")).font(.system(size: 17, weight: .semibold)).foregroundStyle(Indigo21.ink)
                        Spacer()
                        Color.clear.frame(width: 44, height: 44)
                    }
                    .padding(.top, 6)

                    if vault.conflicts.isEmpty {
                        DesignCallout(
                            icon: "checkmark.shield",
                            title: kfTr("sync.conflictsClean"),
                            message: "如果两台设备修改了同一条记录，你可以在这里比较两个版本。",
                            tone: .ok
                        )
                    } else {
                        Text("选择要保留的版本").font(.system(size: 26, weight: .bold)).foregroundStyle(Indigo21.ink)
                        Text(kfTr("sync.conflictsSub"))
                            .font(.system(size: 15)).foregroundStyle(Indigo21.sub)

                        ForEach(vault.conflicts) { conflict in
                            VStack(alignment: .leading, spacing: 10) {
                                HStack(spacing: 10) {
                                    PlatformLogoView(domain: conflict.domain, title: conflict.itemTitle, size: 34)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(conflict.itemTitle).font(.system(size: 17, weight: .bold)).foregroundStyle(Indigo21.ink)
                                        Text("\(conflict.domain) · \(conflict.branches.count) 个版本").font(.system(size: 13)).foregroundStyle(Indigo21.danger)
                                    }
                                }

                                ForEach(conflict.branches, id: \.revisionID) { branch in
                                    let isShown = revealedRevIDs.contains(branch.revisionID)
                                    GroupedCard {
                                        VStack(alignment: .leading, spacing: 10) {
                                            HStack {
                                                Text(branch.authorDeviceName)
                                                    .font(.system(size: 15, weight: .bold))
                                                    .foregroundStyle(Indigo21.brand)
                                                Spacer()
                                                Text(branch.shortRevisionHex)
                                                    .font(.system(size: 12.5, design: .monospaced))
                                                    .foregroundStyle(Indigo21.sub)
                                            }
                                            HStack {
                                                Text("用户名").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                                                Spacer()
                                                Text(branch.username).font(.system(size: 14, weight: .medium)).foregroundStyle(Indigo21.ink)
                                            }
                                            HStack {
                                                Text("密码").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                                                Spacer()
                                                Text(isShown ? branch.password : "••••••••••••")
                                                    .font(.system(size: 14, design: .monospaced))
                                                    .foregroundStyle(Indigo21.ink)
                                                Button {
                                                    if isShown { revealedRevIDs.remove(branch.revisionID) }
                                                    else { revealedRevIDs.insert(branch.revisionID) }
                                                } label: {
                                                    Image(systemName: isShown ? "eye.slash" : "eye")
                                                        .foregroundStyle(Indigo21.sub)
                                                }
                                                .buttonStyle(.plain)
                                            }
                                            if !branch.notes.isEmpty {
                                                Text(branch.notes)
                                                    .font(.system(size: 13))
                                                    .foregroundStyle(Indigo21.sub)
                                            }
                                            IndigoSecondaryButton(kfTr("sync.conflictsAdopt")) {
                                                do {
                                                    _ = try vault.resolveConflict(
                                                        itemID: conflict.id,
                                                        title: branch.title,
                                                        domain: branch.domain,
                                                        username: branch.username,
                                                        password: branch.password,
                                                        notes: branch.notes,
                                                        sections: branch.sections
                                                    )
                                                    toast = kfTr("sync.resolved")
                                                } catch {
                                                    toast = error.localizedDescription
                                                }
                                            }
                                        }
                                        .padding(16)
                                    }
                                }
                            }
                        }
                    }

                    IndigoPrimaryButton("返回同步") { dismiss() }
                        .padding(.top, 8)
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.bottom, 108)
            }

            if let toast {
                DesignToastBanner(toast).padding(.bottom, 92)
            }
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
    }
}

public struct TrustedDevicesView: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss

    public var body: some View {
        ZStack {
            Indigo21.bg.ignoresSafeArea()
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    IndigoRoundButton(systemImage: "chevron.left") { dismiss() }
                    Spacer()
                    Text("已授权设备").font(.system(size: 17, weight: .semibold)).foregroundStyle(Indigo21.ink)
                    Spacer()
                    Color.clear.frame(width: 44, height: 44)
                }
                .padding(.top, 6)

                Text("受信任的设备").font(.system(size: 28, weight: .bold)).foregroundStyle(Indigo21.ink)
                Text("仅显示「\(vault.activeProfile?.displayName ?? "")」已授权的设备。")
                    .font(.system(size: 16)).foregroundStyle(Indigo21.sub)

                GroupedCard {
                    HStack {
                        Text("此 iPhone").font(.system(size: 15)).foregroundStyle(Indigo21.sub)
                        Spacer()
                        Text("本机").font(.system(size: 15)).foregroundStyle(Indigo21.ink)
                    }
                    .padding(.horizontal, 16).frame(minHeight: 54)

                    if let peers = vault.activeProfile?.trustedPeers {
                        ForEach(peers) { peer in
                            InsetDivider()
                            HStack {
                                Text(peer.name).font(.system(size: 15)).foregroundStyle(Indigo21.sub)
                                Spacer()
                                Text(vault.lanLabel(for: peer) ?? "未配对").font(.system(size: 15, design: .monospaced)).foregroundStyle(Indigo21.ink)
                            }
                            .padding(.horizontal, 16).frame(minHeight: 54)
                        }
                    }
                }

                Text("设备遗失后，请在 Mac 上撤销设备授权并轮换密钥。仅断开群晖连接不会撤销旧密钥。")
                    .font(.system(size: 14)).foregroundStyle(Indigo21.sub)

                Spacer()

                if vault.hasLocalRecords {
                    NavigationLink {
                        AuthorizeDeviceView(vault: vault)
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "square.and.arrow.up")
                            Text(kfTr("sync.pairTabSend"))
                        }
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity, minHeight: 54)
                        .background(Indigo21.action, in: Capsule())
                    }
                    .buttonStyle(.plain)
                    .padding(.bottom, 108)
                }
            }
            .padding(.horizontal, Indigo21.gutter)
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
    }
}
