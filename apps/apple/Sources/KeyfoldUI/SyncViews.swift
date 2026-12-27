import KeyfoldCore
import SwiftUI

extension IdentityProfile {
    func syncDisplayTitle(short: Bool = false) -> String {
        switch honestSyncState {
        case .localOnly:
            if !trustedPeers.isEmpty { return kfTr("settings.paired") }
            return kfTr(short ? "settings.localShort" : "settings.local")
        case .p2pVerified(let peer, _): return kfTr("settings.syncWith", ["peer": peer])
        case .peerDeliveredPendingUnlock(let peer, _):
            return kfTr("sync.state.peerDeliveredPeer", ["peer": peer])
        case .queued(let count): return kfTr("sync.state.pending", ["count": "\(count)"])
        case .hubUnverified: return kfTr("sync.state.hubUnverified")
        case .hubOffline: return kfTr("sync.state.hubOffline")
        case .concurrentConflict: return kfTr("sync.state.conflict")
        case .historyGapPaused: return kfTr("sync.state.gap")
        }
    }
}

/// Shared destination of the vault status link and the Settings tab.
public struct SyncHubView: View {
    @ObservedObject var vault: VaultController
    let onReceiveIdentity: () -> Void
    @State private var showConflictConfirmation = false

    public init(vault: VaultController, onReceiveIdentity: @escaping () -> Void) {
        self.vault = vault
        self.onReceiveIdentity = onReceiveIdentity
    }

    public var body: some View {
        SettingsBody {
            if let profile = vault.activeProfile {
                statusHero(profile)
                SettingsGroup(title: kfTr("settings.methods")) {
                    MobileSettingsLink(icon: "dot.radiowaves.left.and.right", title: kfTr("sync.lanTitle"),
                                 subtitle: kfTr(vault.hasLocalRecords ? "settings.nearbyHint" : "auth.receivePairing")) {
                        SettingsBody { NearbyDevicesView(vault: vault, onReceiveIdentity: onReceiveIdentity) }
                            .mobileDetail(kfTr("sync.lanTitle"), vault: vault)
                    }
                    InsetDivider(leading: 62)
                    MobileSettingsLink(icon: "server.rack", title: kfTr("sync.hubTitle"),
                                 subtitle: profile.synologyHub.map { $0.isWaitingForApproval ? kfTr("sync.hubAskWaiting") : $0.hostDisplay }
                                    ?? kfTr("settings.hubHint")) {
                        if profile.synologyHub?.isApprovedByDSM == true {
                            SynologySyncView(vault: vault)
                        } else {
                            SynologyBindView(vault: vault)
                        }
                    }
                }
                SettingsGroup(title: kfTr("settings.options")) {
                    Toggle(isOn: Binding(
                        get: { profile.syncWhileLocked },
                        set: { vault.setSyncWhileLocked($0) }
                    )) {
                        SettingsRow(icon: "lock.shield", title: kfTr("sync.whileLockedTitle"),
                                    subtitle: kfTr("settings.lockedHint"), disclosure: false)
                    }
                    .accessibilityHint(kfTr("sync.whileLockedSub"))
                    .tint(Indigo21.action)
                    .padding(.trailing, 16)
                }
                SettingsGroup(title: kfTr("settings.devicesRecords")) {
                    MobileSettingsLink(icon: "iphone", title: kfTr("settings.devices"),
                                 value: kfTr("settings.deviceCount", ["count": "\(profile.trustedPeers.count + 1)"])) {
                        TrustedDevicesView(vault: vault)
                    }
                    InsetDivider(leading: 62)
                    if profile.missingParentHex != nil {
                        MobileSettingsLink(icon: "exclamationmark.triangle", title: kfTr("sync.state.gap")) {
                            HistoryGapDetailView(vault: vault)
                        }
                    } else if profile.hasConflict {
                        MobileSettingsLink(icon: "arrow.triangle.branch", title: kfTr("sync.conflictsTitle"),
                                     value: kfTr("sync.state.conflict"), valueColor: Indigo21.danger) {
                            ConflictDetailView(vault: vault)
                        }
                    } else {
                        SettingsRow(icon: "arrow.triangle.branch", title: kfTr("sync.conflictsTitle"),
                                    value: kfTr("settings.noConflict"), disclosure: false)
                    }
                }
                if vault.hasLocalRecords { syncSummary(profile) }
            }
        }
        .mobileDetail(kfTr("win.navSyncCenter"), vault: vault)
    }

    private func statusHero(_ profile: IdentityProfile) -> some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 5) {
                Label(profile.displayName, systemImage: "person.fill")
                    .font(.system(size: 13, weight: .semibold)).foregroundStyle(Indigo21.brand)
                    .lineLimit(1)
                Text(profile.syncDisplayTitle())
                    .font(.system(size: 20, weight: .bold))
                    .foregroundStyle(profile.hasConflict || profile.missingParentHex != nil ? Indigo21.danger : Indigo21.ink)
                Text(kfTr("settings.summary", ["vaults": "\(vault.vaults.count)", "items": "\(vault.items.count)"]))
                    .font(.system(size: 13.5)).foregroundStyle(Indigo21.sub)
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            SyncDeviceArtView(isServerTarget: profile.synologyHub != nil)
                .frame(width: 300).scaleEffect(0.46)
                .frame(width: 138, height: 90).accessibilityHidden(true)
        }
        .padding(.horizontal, 17)
        .padding(.vertical, 20)
        .background(LinearGradient(colors: [Indigo21.tint, Indigo21.bloom], startPoint: .leading, endPoint: .trailing))
        .clipShape(RoundedRectangle(cornerRadius: 22, style: .continuous))
    }

    private func syncSummary(_ profile: IdentityProfile) -> some View {

        DisclosureGroup(kfTr("settings.syncSummary")) {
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
    }
}

/// Connects this identity to a Synology or self-hosted `keyfold-syncd` center. Asking for access is
/// the main path. A token created in the console still works.
public struct SynologyBindView: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss

    @State private var endpointURL: String = ""
    @State private var authToken: String = ""
    @State private var showToken = false
    @State private var isAsking = false
    @State private var askError: String?
    @State private var healthNote: String?

    public init(vault: VaultController) {
        self.vault = vault
    }

    private var netSafety: SynologyNetworkSafety {
        SynologyHubClient.evaluateNetworkSafety(urlString: endpointURL)
    }

    private var waitingHub: SynologyHubConfig? {
        vault.activeProfile?.synologyHub.flatMap { $0.isWaitingForApproval ? $0 : nil }
    }

    public var body: some View {
        ZStack {
            Indigo21.bg.ignoresSafeArea()
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(kfTr("sync.hubBind")).font(.system(size: 28, weight: .bold)).foregroundStyle(Indigo21.ink)
                        Text(kfTr("sync.hubZeroKnowledge")).font(.system(size: 16)).foregroundStyle(Indigo21.sub)
                    }
                    if let waitingHub {
                        waiting(waitingHub)
                    } else {
                        form
                    }
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.bottom, 28)
            }
        }
        .navigationTitle(kfTr("sync.hubTitle"))
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        // The address stays after a rejected or cancelled request, so asking again needs no retyping.
        .onAppear { if let waitingHub { endpointURL = waitingHub.endpointURL } }
        .task(id: waitingHub?.authToken) {
            while !Task.isCancelled, waitingHub != nil {
                if await vault.checkHubAccess() == .rejected { askError = kfTr("sync.hubAskRejected") }
                try? await Task.sleep(for: .seconds(5))
            }
        }
        .onChange(of: vault.activeProfile?.synologyHub?.isApprovedByDSM == true) { _, connected in
            if connected { dismiss() }
        }
    }

    private func waiting(_ hub: SynologyHubConfig) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            GroupedCard {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text(kfTr("sync.hubAskWaiting")).font(.system(size: 17, weight: .semibold)).foregroundStyle(Indigo21.ink)
                    }
                    Text(hub.hostDisplay).font(.system(size: 14, design: .monospaced)).foregroundStyle(Indigo21.sub)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(kfTr("sync.hubAskCode")).font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                        Text(hub.requestCode ?? "")
                            .font(.system(size: 30, weight: .bold, design: .monospaced)).tracking(4)
                            .foregroundStyle(Indigo21.brand).textSelection(.enabled)
                    }
                    .accessibilityElement(children: .combine)
                }
                .padding(17).frame(maxWidth: .infinity, alignment: .leading)
            }
            Text(kfTr("sync.hubAskWaitingHint")).font(.system(size: 15)).foregroundStyle(Indigo21.sub)
            IndigoSecondaryButton(kfTr("sync.hubAskCancel")) { vault.cancelHubRequest() }
        }
    }

    @ViewBuilder private var form: some View {
        GroupedCard {
            VStack(alignment: .leading, spacing: 4) {
                Text(kfTr("sync.hubAddress")).font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                TextField("https://nas.home.arpa:8443", text: $endpointURL)
                    .font(.system(size: 15.5, design: .monospaced))
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif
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
        if let askError {
            DesignCallout(icon: "exclamationmark.triangle", title: askError, tone: .danger)
        }

        IndigoPrimaryButton(kfTr("sync.hubAsk"), isLoading: isAsking, disabled: isAsking || endpointURL.isEmpty) {
            askError = nil
            isAsking = true
            Task {
                askError = await vault.requestHubAccess(endpointURL: endpointURL)
                isAsking = false
            }
        }
        Text(kfTr("sync.hubAskHint")).font(.system(size: 14)).foregroundStyle(Indigo21.sub)

        DisclosureGroup(kfTr("sync.hubUseToken"), isExpanded: $showToken) {
            VStack(alignment: .leading, spacing: 12) {
                GroupedCard {
                    SecureField(kfTr("desktop.hubToken"), text: $authToken)
                        .font(.system(size: 15.5, design: .monospaced))
                        .padding(.horizontal, 17).padding(.vertical, 13)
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
                IndigoPrimaryButton(kfTr("sync.hubBind"), disabled: netSafety == .invalidURL || authToken.isEmpty) {
                    vault.initiateSynologyBinding(endpointURL: endpointURL, authToken: authToken)
                    vault.approveSynologyBinding()
                }
            }
            .padding(.top, 10)
        }
        .font(.system(size: 15, weight: .semibold))
        .tint(Indigo21.brand)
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
                    .padding(.bottom, 28)
                }
            }

            if let toastMessage {
                DesignToastBanner(toastMessage).padding(.bottom, 16)
            }
        }
        .navigationTitle("群晖同步")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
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
                .padding(.bottom, 28)
            }
        }
        .navigationTitle("同步详情")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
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
                                                        domains: branch.domains,
                                                        username: branch.username,
                                                        password: branch.password,
                                                        notes: branch.notes,
                                                        sections: branch.sections,
                                                        selectedRevisionID: branch.revisionID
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
                .padding(.bottom, 28)
            }

            if let toast {
                DesignToastBanner(toast).padding(.bottom, 16)
            }
        }
        .navigationTitle(kfTr("sync.conflictsTitle"))
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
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
                Text("仅显示「\(vault.activeProfile?.displayName ?? "")」已授权的设备。")
                    .font(.system(size: 16)).foregroundStyle(Indigo21.sub)

                GroupedCard {
                    HStack {
                        Text(mobileDeviceName).font(.system(size: 15)).foregroundStyle(Indigo21.sub)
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
                    .padding(.bottom, 28)
                }
            }
            .padding(.horizontal, Indigo21.gutter)
        }
        .mobileDetail(kfTr("settings.devices"), vault: vault)
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}
