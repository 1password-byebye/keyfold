import KeyfoldCore
import SwiftUI

/// Labelled password row for grouped form cards: field label → 6 → field, trailing reveal toggle.
/// Revealed text uses `secret` (generated / typed secrets), masked text uses `body`.
private struct OnboardingPasswordRow: View {
    let title: String
    let placeholder: String
    @Binding var text: String
    @Binding var revealed: Bool

    var body: some View {
        HStack(spacing: KFLayout.inlineGap) {
            VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                KFFieldLabel(title)
                Group {
                    if revealed {
                        TextField(placeholder, text: $text)
                            .font(.kf(.secret))
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            #endif
                    } else {
                        SecureField(placeholder, text: $text)
                            .font(.kf(.body))
                    }
                }
                .textFieldStyle(.plain)
                .foregroundStyle(Indigo21.ink)
            }
            KFGhostIconButton(revealed ? "eye.slash" : "eye", tint: Indigo21.sub) {
                revealed.toggle()
            }
        }
        .padding(.horizontal, KFLayout.rowPaddingH)
        .padding(.vertical, KFLayout.rowPaddingV)
    }
}

/// Cold-launch Welcome screen matching `docs/design/ios/flows.js` (`screens.welcome`).
public struct WelcomeView: View {
    @ObservedObject var vault: VaultController
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared
    let onCreateNew: () -> Void
    let onStartPairing: () -> Void
    let onStartRecovery: () -> Void
    let onGoUnlock: () -> Void

    @State private var showImportOptions: Bool = false

    /// Fold artwork width on the phone welcome screen (artwork scale, not a layout token).
    private let artWidth: CGFloat = 148

    public init(
        vault: VaultController,
        onCreateNew: @escaping () -> Void,
        onStartPairing: @escaping () -> Void,
        onStartRecovery: @escaping () -> Void,
        onGoUnlock: @escaping () -> Void
    ) {
        self.vault = vault
        self.onCreateNew = onCreateNew
        self.onStartPairing = onStartPairing
        self.onStartRecovery = onStartRecovery
        self.onGoUnlock = onGoUnlock
    }

    public var body: some View {
        ZStack {
            AmbientLockBackground()

            VStack(spacing: 0) {
                HStack {
                    Spacer()
                    KeyfoldLanguageMenuButton()
                }
                .frame(height: KFLayout.toolbarHeight)

                Spacer(minLength: KFSpace.s16)

                KFAuthHero(title: "Keyfold", tagline: kfTr("app.tagline"), artWidth: artWidth, showsWaves: true)

                Text(kfTr("auth.welcomeMeta"))
                    .kfText(.callout)
                    .foregroundStyle(Indigo21.muted)
                    .multilineTextAlignment(.center)
                    .padding(.top, KFSpace.s16)

                Spacer(minLength: KFSpace.s32)

                VStack(spacing: KFLayout.stackGap) {
                    IndigoPrimaryButton(kfTr("auth.createFirst"), action: onCreateNew)

                    IndigoSecondaryButton(kfTr("auth.receivePairing")) {
                        showImportOptions = true
                    }

                    if !vault.profiles.isEmpty {
                        Button(action: onGoUnlock) {
                            HStack(spacing: KFSpace.s4) {
                                Text(kfTr("auth.unlockBtn"))
                                Image(systemName: "chevron.right")
                            }
                            .font(.kf(.footnote, weight: .semibold))
                            .foregroundStyle(Indigo21.brand)
                            .frame(minHeight: KFSize.controlSm)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(KFPressStyle())
                    }
                }
                .frame(maxWidth: KFLayout.authMaxWidth)

                SupportLinks()
                    .padding(.top, KFSpace.s8)
                    .padding(.bottom, KFSpace.s4)
            }
            .padding(.horizontal, KFLayout.gutter)
        }
        .sheet(isPresented: $showImportOptions) {
            ImportOptionsSheet(
                onPair: {
                    showImportOptions = false
                    onStartPairing()
                },
                onRecover: {
                    showImportOptions = false
                    onStartRecovery()
                }
            )
            .presentationDetents([.height(270)])
            .presentationDragIndicator(.visible)
        }
    }
}

private struct ImportOptionsSheet: View {
    let onPair: () -> Void
    let onRecover: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: KFSpace.s16) {
            KFSheetHeader("导入已有身份") { dismiss() }

            GroupedCard {
                Button(action: onPair) {
                    KFRow("面对面配对", subtitle: "使用已解锁的旧设备扫码", showsChevron: true, leading: {
                        KFIconTile("qrcode.viewfinder", size: KFSize.logoMd)
                    })
                }
                .buttonStyle(.plain)

                InsetDivider(leadingIcon: KFSize.logoMd)

                Button(action: onRecover) {
                    KFRow("从应急卡恢复", subtitle: "准备加密备份和对应的主密码", showsChevron: true, leading: {
                        KFIconTile("creditcard", size: KFSize.logoMd)
                    })
                }
                .buttonStyle(.plain)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, KFLayout.gutter)
        .padding(.top, KFLayout.gutter)
        .background(Indigo21.bg.ignoresSafeArea())
    }
}

/// 3-Step Onboarding Flow matching `create-identity`, `create-password`, `create-emergency` in `flows.js`.
public struct CreateIdentityWizardView: View {
    @ObservedObject var vault: VaultController
    let onCancel: () -> Void
    let onCompleted: () -> Void

    @State private var step: Int = 1
    @State private var displayName: String = "个人"
    @State private var selectedGlyph: IdentityGlyph = .user
    @State private var masterPassword: String = ""
    @State private var repeatPassword: String = ""
    @State private var revealPass: Bool = false
    @State private var revealRepeat: Bool = false

    @State private var receipt: CreatedIdentityReceipt?
    @State private var verifyG3Input: String = ""
    @State private var isWorking: Bool = false
    @State private var toastMessage: String?

    public init(
        vault: VaultController,
        onCancel: @escaping () -> Void,
        onCompleted: @escaping () -> Void
    ) {
        self.vault = vault
        self.onCancel = onCancel
        self.onCompleted = onCompleted
    }

    private var strengthLevel: Int {
        min(4, masterPassword.count / 4)
    }

    private var g3Expected: String {
        guard let groups = receipt?.emergencyKitGroups, groups.count >= 3 else { return "" }
        return groups[2]
    }

    /// Identity preview avatar on step 1 (illustration scale, not a layout token).
    private let previewAvatarSize: CGFloat = 72

    public var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()

            VStack(spacing: 0) {
                // Top navigation with 3-bar stepper (`steps(num)`)
                HStack {
                    if step < 3 {
                        IndigoRoundButton(systemImage: "chevron.left") {
                            if step == 1 {
                                onCancel()
                            } else {
                                step -= 1
                            }
                        }
                    } else {
                        Color.clear.frame(width: KFSize.iconButton, height: KFSize.iconButton)
                    }

                    Spacer()

                    HStack(spacing: KFSpace.s4) {
                        ForEach(1...3, id: \.self) { n in
                            Capsule()
                                .fill(n <= step ? Indigo21.brand : Indigo21.line)
                                .frame(width: KFSpace.s32, height: KFSpace.s4)
                        }
                    }
                    .animation(KFMotion.standard, value: step)

                    Spacer()
                    Color.clear.frame(width: KFSize.iconButton, height: KFSize.iconButton)
                }
                .frame(height: KFLayout.toolbarHeight)
                .padding(.horizontal, KFLayout.gutter)
                .padding(.top, KFSpace.s12)

                ScrollView {
                    Group {
                        if step == 1 {
                            step1View
                        } else if step == 2 {
                            step2View
                        } else {
                            step3View
                        }
                    }
                    .padding(.horizontal, KFLayout.gutter)
                    .padding(.top, KFSpace.s16)
                    .padding(.bottom, KFSpace.s32)
                    .frame(maxWidth: KFLayout.contentMaxWidth)
                    .frame(maxWidth: .infinity)
                }
            }

            if let toastMessage {
                DesignToastBanner(toastMessage)
                    .padding(.bottom, KFFlowInset.toast)
            }
        }
    }

    private var step1View: some View {
        VStack(alignment: .leading, spacing: KFLayout.sectionGap) {
            KFPageIntro("创建本机身份", subtitle: "为身份取个名字，方便区分生活和工作。")

            VStack(spacing: KFLayout.stackGap) {
                VStack(spacing: KFSpace.s12) {
                    IdentityAvatarView(glyph: selectedGlyph, size: previewAvatarSize)
                        .kfShadow(.e2, tint: Indigo21.brandBase)
                    Text(displayName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "新身份" : displayName)
                        .kfText(.section)
                        .foregroundStyle(Indigo21.ink)
                }
                .frame(maxWidth: .infinity)
                .padding(.bottom, KFSpace.s12)

                GroupedCard {
                    KFFormRow("身份名称") {
                        TextField("例如，个人或工作", text: $displayName)
                            .font(.kf(.body))
                    }
                }
            }

            VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
                KFSectionHeader("身份图标")

                HStack {
                    ForEach(IdentityGlyph.allCases, id: \.self) { glyph in
                        let isSelected = selectedGlyph == glyph
                        Button {
                            selectedGlyph = glyph
                        } label: {
                            Image(systemName: glyph.sfSymbol)
                                .font(.system(size: KFSize.iconMd, weight: .semibold))
                                .foregroundStyle(isSelected ? Indigo21.onAction : Indigo21.brand)
                                .frame(width: KFSize.controlLg, height: KFSize.controlLg)
                                .background(isSelected ? Indigo21.action : Indigo21.card, in: Circle())
                                .overlay(Circle().strokeBorder(isSelected ? Color.clear : Indigo21.line, lineWidth: KFSize.hairline))
                                .overlay(
                                    Circle()
                                        .strokeBorder(isSelected ? Indigo21.action : .clear, lineWidth: 2)
                                        .padding(-KFSpace.s4)
                                )
                                .kfShadow(.e1)
                                .contentShape(Circle())
                        }
                        .buttonStyle(KFPressStyle())
                        .accessibilityLabel(glyph.label)
                        if glyph != IdentityGlyph.allCases.last {
                            Spacer(minLength: KFSpace.s8)
                        }
                    }
                }
                .padding(.horizontal, KFSpace.s4)
                .padding(.vertical, KFSpace.s4)

                Text("身份名称仅显示在本机。每个身份都有独立的主密码和同步设置。")
                    .kfText(.footnote)
                    .foregroundStyle(Indigo21.sub)
                    .padding(.top, KFSpace.s4)
            }

            IndigoPrimaryButton("继续") {
                let clean = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
                if clean.isEmpty {
                    showToast("请填写身份名称")
                } else if vault.profiles.contains(where: { $0.displayName == clean }) {
                    showToast("请选择其他名称，以便区分身份")
                } else {
                    displayName = clean
                    step = 2
                }
            }
        }
    }

    private var step2View: some View {
        VStack(alignment: .leading, spacing: KFLayout.sectionGap) {
            KFPageIntro("设置主密码", subtitle: "在新设备上恢复保险库时，需要主密码和应急卡中的密钥。")

            VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                GroupedCard {
                    OnboardingPasswordRow(title: "主密码", placeholder: "输入高强度主密码", text: $masterPassword, revealed: $revealPass)
                    InsetDivider()
                    OnboardingPasswordRow(title: "确认主密码", placeholder: "再输入一次", text: $repeatPassword, revealed: $revealRepeat)
                }

                // 4-bar meter (`passMeter`)
                HStack(spacing: KFSpace.s6) {
                    ForEach(1...4, id: \.self) { n in
                        Capsule()
                            .fill(n <= strengthLevel ? Indigo21.brand : Indigo21.line)
                            .frame(height: KFSpace.s4)
                    }
                    Text("\(masterPassword.count) 位")
                        .font(.kf(.footnote))
                        .monospacedDigit()
                        .foregroundStyle(Indigo21.sub)
                        .padding(.leading, KFSpace.s4)
                }
                .animation(KFMotion.standard, value: strengthLevel)
                .padding(.horizontal, KFLayout.rowPaddingH)

                KFTextButton("使用建议词组", systemImage: "sparkles") {
                    if let phrase = try? RustCryptoCore.generatePassphrase(wordCount: 4) {
                        masterPassword = phrase
                        repeatPassword = phrase
                        revealPass = true
                    }
                }
                .padding(.horizontal, KFLayout.rowPaddingH)
            }

            DesignCallout(
                icon: "exclamationmark.triangle",
                title: "请牢记主密码",
                message: "Keyfold 无法找回或重置主密码。请将它和应急卡分开保管。",
                tone: .pending
            )

            IndigoPrimaryButton("继续", isLoading: isWorking) {
                Task { await createIdentityNow() }
            }
        }
    }

    private var step3View: some View {
        VStack(alignment: .leading, spacing: KFLayout.sectionGap) {
            KFPageIntro("保存离线应急卡", subtitle: "抄下全部 \(receipt?.emergencyKitGroups.count ?? 14) 组字符，放在安全的地方。")

            if let receipt {
                EmergencyKeyCardView(
                    profileName: receipt.profile.displayName,
                    groups: receipt.emergencyKitGroups,
                    highlightThirdGroup: true
                )

                VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
                    KFSectionHeader("确认抄录无误")

                    GroupedCard {
                        KFFormRow("输入高亮的第 3 组字符") {
                            TextField("4 位字符", text: $verifyG3Input)
                                .font(.kf(.secret))
                                #if os(iOS)
                                .textInputAutocapitalization(.characters)
                                .autocorrectionDisabled()
                                #endif
                        }
                    }

                    Text("应急卡、主密码和完整加密备份需要分开保管。")
                        .kfText(.footnote)
                        .foregroundStyle(Indigo21.sub)
                        .padding(.horizontal, KFLayout.rowPaddingH)
                }

                IndigoPrimaryButton("完成创建") {
                    if verifyG3Input.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() == g3Expected {
                        onCompleted()
                    } else {
                        showToast("请检查第 3 组字符")
                    }
                }
            }
        }
    }

    private func createIdentityNow() async {
        guard !masterPassword.isEmpty, masterPassword == repeatPassword else {
            showToast("请填写两次相同的主密码")
            return
        }
        isWorking = true
        do {
            let created = try await vault.createIdentity(
                displayName: displayName,
                glyph: selectedGlyph,
                masterPassword: masterPassword
            )
            self.receipt = created
            self.masterPassword = ""
            self.repeatPassword = ""
            self.step = 3
        } catch {
            showToast(error.localizedDescription)
        }
        isWorking = false
    }

    private func showToast(_ msg: String) {
        withAnimation(KFMotion.standard) { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(KFMotion.toastSeconds))
            withAnimation(KFMotion.standard) {
                if toastMessage == msg { toastMessage = nil }
            }
        }
    }
}

/// Modify Master Password screen (`flows.js` `screens['change-password']`).
public struct ChangeMasterPasswordView: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss

    @State private var oldPassword: String = ""
    @State private var newPassword: String = ""
    @State private var repeatPassword: String = ""
    @State private var revealNew: Bool = false
    @State private var isWorking: Bool = false
    @State private var toastMessage: String?

    public init(vault: VaultController) {
        self.vault = vault
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()

            ScrollView {
                VStack(alignment: .leading, spacing: KFLayout.sectionGap) {
                    KFPageIntro("设置新主密码", subtitle: "仅重新包装本机保险库根密钥，无需重加密全部条目。")

                    VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                        GroupedCard {
                            KFFormRow("当前主密码") {
                                SecureField("输入当前主密码", text: $oldPassword)
                                    .font(.kf(.body))
                            }

                            InsetDivider()

                            OnboardingPasswordRow(title: "新主密码", placeholder: "输入新主密码", text: $newPassword, revealed: $revealNew)

                            InsetDivider()

                            KFFormRow("确认新主密码") {
                                SecureField("再输入一次", text: $repeatPassword)
                                    .font(.kf(.body))
                            }
                        }

                        KFTextButton("使用建议词组", systemImage: "sparkles") {
                            if let phrase = try? RustCryptoCore.generatePassphrase(wordCount: 4) {
                                newPassword = phrase
                                repeatPassword = phrase
                                revealNew = true
                            }
                        }
                        .padding(.horizontal, KFLayout.rowPaddingH)
                    }

                    DesignCallout(
                        icon: "exclamationmark.triangle",
                        title: "请牢记主密码",
                        message: "Keyfold 无法找回或重置主密码。请将它和应急卡分开保管。",
                        tone: .pending
                    )

                    IndigoPrimaryButton("确认修改", isLoading: isWorking) {
                        Task { await submit() }
                    }
                }
                .padding(KFLayout.gutter)
                .frame(maxWidth: KFLayout.contentMaxWidth)
                .frame(maxWidth: .infinity)
            }

            if let toastMessage {
                DesignToastBanner(toastMessage).padding(.bottom, KFFlowInset.toast)
            }
        }
        .navigationTitle("修改主密码")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }

    private func submit() async {
        guard !oldPassword.isEmpty else {
            showToast("请输入当前主密码")
            return
        }
        guard !newPassword.isEmpty, newPassword == repeatPassword else {
            showToast("请填写两次相同的新主密码")
            return
        }
        isWorking = true
        do {
            try await vault.changeMasterPassword(currentPassword: oldPassword, newPassword: newPassword)
            dismiss()
        } catch {
            showToast(error.localizedDescription)
        }
        isWorking = false
    }

    private func showToast(_ msg: String) {
        withAnimation(KFMotion.standard) { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(KFMotion.toastSeconds))
            withAnimation(KFMotion.standard) { if toastMessage == msg { toastMessage = nil } }
        }
    }
}

/// Offline Backup & Emergency Kit Recovery screen (`flows.js` `screens.recovery`).
public struct RecoveryView: View {
    private let vault: VaultController?
    @Environment(\.dismiss) private var dismiss
    @State private var displayName: String = "恢复的身份"
    @State private var emergencyKeyInput: String = ""
    @State private var masterPassword: String = ""
    @State private var hubURL: String = ""
    @State private var spaceID: String = ""
    @State private var hubToken: String = "keyfold-dev-token"
    @State private var isWorking: Bool = false
    @State private var statusText: String?

    public init(vault: VaultController? = nil) {
        self.vault = vault
    }

    public var body: some View {
        NavigationStack {
            ZStack(alignment: .bottom) {
                Indigo21.bg.ignoresSafeArea()
                ScrollView {
                    VStack(alignment: .leading, spacing: KFLayout.sectionGap) {
                        KFPageIntro(
                            "找回应急材料",
                            subtitle: "使用对应身份的加密备份（或自建同步中心）、离线应急卡和主密码，在这台设备上恢复。"
                        )

                        GroupedCard {
                            KFFormRow("恢复后的本机身份名称") {
                                TextField("例如 Jianbo · 个人", text: $displayName)
                                    .font(.kf(.body))
                            }

                            InsetDivider()

                            KFFormRow("离线应急卡密钥（KF1-…）") {
                                TextField("粘贴或输入 14 组应急卡字符", text: $emergencyKeyInput)
                                    .font(.kf(.code))
                                    #if os(iOS)
                                    .textInputAutocapitalization(.characters)
                                    .autocorrectionDisabled()
                                    #endif
                            }

                            InsetDivider()

                            KFFormRow("对应主密码") {
                                SecureField("输入备份对应的主密码", text: $masterPassword)
                                    .font(.kf(.body))
                            }
                        }

                        if vault != nil {
                            VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
                                KFSectionHeader("可选：从自建中心 / 群晖拉取密文恢复")

                                GroupedCard {
                                    KFFormRow("同步中心地址") {
                                        TextField("https://nas.home.arpa:8443 或 http://127.0.0.1:8443", text: $hubURL)
                                            .font(.kf(.code))
                                            #if os(iOS)
                                            .textInputAutocapitalization(.never)
                                            .autocorrectionDisabled()
                                            #endif
                                    }
                                    InsetDivider()
                                    KFFormRow("匿名空间 ID（sp_...）") {
                                        TextField("sp_0123456789abcdef...", text: $spaceID)
                                            .font(.kf(.code))
                                            #if os(iOS)
                                            .textInputAutocapitalization(.never)
                                            .autocorrectionDisabled()
                                            #endif
                                    }
                                    InsetDivider()
                                    KFFormRow("中心接入令牌") {
                                        SecureField("KEYFOLD_AUTH_TOKEN", text: $hubToken)
                                            .font(.kf(.code))
                                    }
                                }
                            }
                        }

                        VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                            DesignCallout(
                                icon: "exclamationmark.triangle",
                                title: "请核对备份时间",
                                message: "备份或自建中心副本可能缺少后续更改。恢复后请与可信设备直连核验。",
                                tone: .pending
                            )

                            IndigoPrimaryButton(
                                hubURL.isEmpty ? "校验应急卡格式" : "校验并从中心恢复保险库",
                                systemImage: "checkmark.shield",
                                isLoading: isWorking
                            ) {
                                Task { await performRecovery() }
                            }
                        }
                    }
                    .padding(KFLayout.gutter)
                    .frame(maxWidth: KFLayout.contentMaxWidth)
                    .frame(maxWidth: .infinity)
                }

                if let statusText {
                    DesignToastBanner(statusText).padding(.bottom, KFFlowInset.toast)
                }
            }
            .navigationTitle("从备份恢复")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { dismiss() }
                }
            }
        }
    }

    private func performRecovery() async {
        do {
            _ = try RustCryptoCore.parseSecretKey(emergencyKeyInput)
        } catch {
            statusText = "应急卡格式或 24 位校验码有误，请核对抄录字符"
            return
        }

        let cleanURL = hubURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanSpace = spaceID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let vault, !cleanURL.isEmpty, !cleanSpace.isEmpty, let url = URL(string: cleanURL) else {
            statusText = "✓ 应急卡 24 位校验码验证通过！填写自建中心地址与空间 ID 可直接拉取密文恢复"
            return
        }

        isWorking = true
        defer { isWorking = false }
        do {
            let token = hubToken
            let client = SynologyHubClient(baseURL: url, spaceID: cleanSpace, deviceAuthTokenProvider: { token })
            let wrap = try await client.fetchRootWrap()
            _ = try await vault.recoverIdentity(
                displayName: displayName,
                emergencyKit: emergencyKeyInput,
                masterPassword: masterPassword,
                wrappedRootKeyEnvelope: wrap,
                synologyEndpoint: cleanURL,
                synologyToken: token
            )
            _ = try await vault.syncWithTransport(client, channel: .synologyHub)
            dismiss()
        } catch {
            statusText = "恢复失败：\(error.localizedDescription)"
        }
    }
}
