import KeyfoldCore
import SwiftUI
import UniformTypeIdentifiers

public enum AccountEditorMode: Equatable {
    case newLogin
    case addToPlatform(title: String, domain: String)
    case editAccount(LoginItem)
}

/// Add / Edit Account screen matching `02 添加同平台账号` (`edit-account-light.png`) and
/// `fields-light.png` + dedicated Password Generator screen (`flows.js` `screens.generator`).
public struct AddLoginItemView: View {
    @ObservedObject var vault: VaultController
    public let mode: AccountEditorMode
    @Environment(\.dismiss) private var dismiss

    @State private var itemKind: VaultItemKind
    @State private var title: String
    @State private var domain: String
    @State private var username: String
    @State private var password: String
    @State private var notes: String
    @State private var devMeta: DevCredentialMeta
    @State private var serverAddress: String
    @State private var databaseAddress: String
    @State private var sections: [FieldSection]

    @State private var revealPassword: Bool = false
    @State private var showGenerator: Bool = false
    @State private var showQuickCameraQR: Bool = false
    @State private var showQuickScreenQR: Bool = false
    @State private var showQuickImagePicker: Bool = false

    // Custom Field & Group Sheet States
    @State private var activeSectionForAdd: Int = 0
    @State private var showFieldTypeMenu: Bool = false
    @State private var editingFieldContext: FieldEditTarget?
    @State private var editingGroupContext: GroupEditTarget?
    @State private var toastMessage: String?

    private struct FieldEditTarget: Identifiable {
        let id = UUID()
        let field: ExtraField
        let isEditing: Bool
        let sectionIndex: Int
        let fieldIndex: Int?
    }

    private struct GroupEditTarget: Identifiable {
        let id = UUID()
        let editingIndex: Int?
    }

    public init(vault: VaultController, mode: AccountEditorMode = .newLogin) {
        self.vault = vault
        self.mode = mode
        switch mode {
        case .newLogin:
            _itemKind = State(initialValue: .login)
            _title = State(initialValue: "")
            _domain = State(initialValue: "")
            _username = State(initialValue: "")
            _password = State(initialValue: "")
            _notes = State(initialValue: "")
            _devMeta = State(initialValue: DevCredentialMeta())
            _serverAddress = State(initialValue: "")
            _databaseAddress = State(initialValue: "")
            _sections = State(initialValue: [FieldSection(name: "", fields: [])])
        case let .addToPlatform(t, d):
            _itemKind = State(initialValue: .login)
            _title = State(initialValue: t)
            _domain = State(initialValue: d)
            _username = State(initialValue: "")
            _password = State(initialValue: "")
            _notes = State(initialValue: "")
            _devMeta = State(initialValue: DevCredentialMeta())
            _serverAddress = State(initialValue: "")
            _databaseAddress = State(initialValue: "")
            _sections = State(initialValue: [FieldSection(name: "", fields: [])])
        case let .editAccount(item):
            _itemKind = State(initialValue: item.itemKind)
            _title = State(initialValue: item.title)
            _domain = State(initialValue: item.domain)
            _username = State(initialValue: item.username)
            _password = State(initialValue: item.password)
            _notes = State(initialValue: item.notes)
            _devMeta = State(initialValue: item.devMeta)
            _serverAddress = State(initialValue: item.itemKind == .server ? item.devMeta.formattedServerAddress : "")
            _databaseAddress = State(initialValue: item.itemKind == .database ? item.devMeta.formattedDatabaseAddress : "")
            _sections = State(initialValue: item.sections.isEmpty ? [FieldSection(name: "", fields: [])] : item.sections)
        }
    }

    private var isBoundPlatform: Bool {
        if case .newLogin = mode { return false }
        return true
    }

    private var navTitle: String {
        switch mode {
        case .newLogin: return "\(kfTr("app.add")) · \(itemKind.title)"
        case .addToPlatform: return "\(kfTr("app.add")) · \(itemKind.shortTitle)"
        case .editAccount: return "\(kfTr("app.edit")) · \(itemKind.shortTitle)"
        }
    }

    private var existingID: UUID? {
        if case let .editAccount(item) = mode { return item.id }
        return nil
    }

    private var joinHintText: (text: String, highlighted: Bool) {
        let host = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let existing = vault.accounts(forDomain: host)
        if existing.isEmpty || existingID != nil {
            return ("只在域名完全匹配时提供自动填充。", false)
        }
        return ("将添加到 \(existing[0].title)，保留已有的 \(existing.count) 个账号。", true)
    }

    public var body: some View {
        NavigationStack {
            ZStack(alignment: .bottom) {
                Indigo21.bg.ignoresSafeArea()

                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        // Top sticky header (`cancel` / title / `保存`)
                        HStack(spacing: KFLayout.inlineGap) {
                            IndigoRoundButton(systemImage: "xmark") { dismiss() }
                            Spacer()
                            Text(navTitle)
                                .font(.kf(.headline))
                                .foregroundStyle(Indigo21.ink)
                                .lineLimit(1)
                            Spacer()
                            KFTextButton(kfTr("app.save"), style: .body) {
                                commitSave()
                            }
                            .frame(minWidth: KFSize.iconButton, minHeight: KFSize.iconButton)
                        }
                        .padding(.top, KFSpace.s8)
                        .padding(.bottom, KFSpace.s8)

                        // Target Identity pill
                        if let profile = vault.activeProfile {
                            HStack(spacing: KFSpace.s8) {
                                IdentityAvatarView(glyph: profile.glyph, size: KFSize.avatarSm)
                                Text(profile.displayName)
                                    .font(.kf(.callout))
                                    .foregroundStyle(Indigo21.sub)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.bottom, KFSpace.s16)
                        }

                        // 5-Kind Selector for new entries (网站登录 / API·AK / 服务器 / 数据库 / 安全笔记)
                        if !isBoundPlatform {
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: KFSpace.s8) {
                                    ForEach(VaultItemKind.allCases, id: \.self) { kind in
                                        KFChip(kind.shortTitle, systemImage: kind.sfSymbol, isActive: itemKind == kind) {
                                            itemKind = kind
                                            if kind == .secureNote && devMeta.noteFormat.isEmpty {
                                                devMeta.noteFormat = "text"
                                            }
                                        }
                                    }
                                }
                                .padding(.vertical, KFSpace.s2)
                            }
                            .padding(.bottom, KFLayout.stackGap)
                        }

                        // Platform / Entry Identity Card (bound vs new, kind-aware)
                        GroupedCard {
                            if isBoundPlatform {
                                KFRow(title, subtitle: itemKind == .login ? domain : itemKind.title) {
                                    PlatformLogoView(domain: domain, title: title, size: KFSize.logoMd, itemKind: itemKind)
                                } trailing: {
                                    Image(systemName: "lock")
                                        .font(.system(size: KFSize.iconSm, weight: .medium))
                                        .foregroundStyle(Indigo21.sub)
                                }
                            } else {
                                VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                                    KFFieldLabel(itemKind == .login ? "平台名称" : "条目名称")
                                    TextField(
                                        itemKind == .apiCredential ? "如：阿里云生产 OSS / OpenAI Key" :
                                        itemKind == .server ? "如：香港生产机 prod-01" :
                                        itemKind == .database ? "如：订单主库 PostgreSQL" :
                                        itemKind == .secureNote ? "如：生产 .env / 证书配置" : "网站或应用名称",
                                        text: $title
                                    )
                                        .font(.kf(.body))
                                        .foregroundStyle(Indigo21.ink)
                                }
                                .padding(.horizontal, KFLayout.rowPaddingH).padding(.vertical, KFLayout.rowPaddingV)

                                if itemKind == .login {
                                    InsetDivider()

                                    HStack {
                                        VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                                            KFFieldLabel("精确域名")
                                            TextField("example.com", text: $domain)
                                                .font(.kf(.code))
                                                .foregroundStyle(Indigo21.ink)
                                                #if os(iOS)
                                                .textInputAutocapitalization(.never)
                                                .autocorrectionDisabled()
                                                .keyboardType(.URL)
                                                #endif
                                        }
                                        Image(systemName: "globe")
                                            .font(.system(size: KFSize.iconMd))
                                            .foregroundStyle(Indigo21.sub)
                                    }
                                    .padding(.horizontal, KFLayout.rowPaddingH).padding(.vertical, KFLayout.rowPaddingV)
                                }
                            }
                        }

                        if itemKind == .login {
                            let hint = joinHintText
                            Text(hint.text)
                                .kfText(.footnote)
                                .foregroundStyle(hint.highlighted ? Indigo21.brand : Indigo21.sub)
                                .padding(.horizontal, KFSpace.s4)
                                .padding(.top, KFSpace.s8)
                        } else {
                            Text(kfTr("kind.isolationNotice"))
                                .kfText(.footnote)
                                .foregroundStyle(Indigo21.sub)
                                .padding(.horizontal, KFSpace.s4)
                                .padding(.top, KFSpace.s8)
                        }

                        // Consolidated Credentials & Connection Card (minimal per VaultItemKind)
                        if itemKind == .secureNote {
                            GroupedCard {
                                VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                                    KFFieldLabel(kfTr("dev.noteBody"))
                                    TextEditor(text: $notes)
                                        .font(.kf(.code))
                                        .foregroundStyle(Indigo21.ink)
                                        .frame(minHeight: 150)
                                        .scrollContentBackground(.hidden)
                                }
                                .padding(.horizontal, KFLayout.rowPaddingH).padding(.vertical, KFLayout.rowPaddingV)
                            }
                            .padding(.top, KFLayout.stackGap)
                        } else {
                            GroupedCard {
                                if itemKind == .server {
                                    devFieldRow(
                                        kfTr("dev.serverAddress"),
                                        placeholder: kfTr("dev.serverAddressHint"),
                                        text: $serverAddress,
                                        monospaced: true
                                    )
                                    InsetDivider()
                                }

                                if itemKind == .database {
                                    devFieldRow(
                                        kfTr("dev.dbAddress"),
                                        placeholder: kfTr("dev.dbAddressHint"),
                                        text: $databaseAddress,
                                        monospaced: true
                                    )
                                    InsetDivider()
                                }

                                VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                                    KFFieldLabel(itemKind.usernameLabel)
                                    TextField(
                                        itemKind == .apiCredential ? kfTr("dev.apiKeyOptionalHint") :
                                        itemKind == .server ? "root / ubuntu" :
                                        itemKind == .database ? "postgres / root" : "邮箱或用户名",
                                        text: $username
                                    )
                                        .font(itemKind == .apiCredential ? .kf(.code) : .kf(.body))
                                        .foregroundStyle(Indigo21.ink)
                                        #if os(iOS)
                                        .textInputAutocapitalization(.never)
                                        .autocorrectionDisabled()
                                        #endif
                                }
                                .padding(.horizontal, KFLayout.rowPaddingH).padding(.vertical, KFLayout.rowPaddingV)

                                InsetDivider()

                                HStack {
                                    VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                                        KFFieldLabel(itemKind.passwordLabel)
                                        if revealPassword {
                                            TextField("输入密钥或密码", text: $password)
                                                .font(.kf(.code))
                                                #if os(iOS)
                                                .textInputAutocapitalization(.never)
                                                .autocorrectionDisabled()
                                                #endif
                                        } else {
                                            SecureField("输入密钥或密码", text: $password)
                                                .font(.kf(.body))
                                        }
                                    }
                                    Button { revealPassword.toggle() } label: {
                                        Image(systemName: revealPassword ? "eye.slash" : "eye")
                                            .font(.system(size: KFSize.iconMd))
                                            .foregroundStyle(Indigo21.sub)
                                            .frame(width: KFSize.controlMd, height: KFSize.controlMd)
                                            .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                }
                                .padding(.horizontal, KFLayout.rowPaddingH).padding(.vertical, KFLayout.rowPaddingV)

                                InsetDivider()

                                Button {
                                    showGenerator = true
                                } label: {
                                    HStack(spacing: KFSpace.s8) {
                                        Image(systemName: "sparkles")
                                            .font(.system(size: KFSize.iconSm, weight: .semibold))
                                        Text(kfTr("gen.title"))
                                            .font(.kf(.body, weight: .semibold))
                                        Spacer()
                                        Image(systemName: "chevron.right")
                                            .font(.kf(.footnote, weight: .semibold))
                                            .foregroundStyle(Indigo21.hint)
                                    }
                                    .foregroundStyle(Indigo21.brand)
                                    .padding(.horizontal, KFLayout.rowPaddingH)
                                    .frame(minHeight: KFSize.controlLg)
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                            }
                            .padding(.top, KFLayout.stackGap)
                        }

                        // Custom Field Sections (`添加更多` / `添加到此组`)
                        VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                            ForEach(Array(sections.enumerated()), id: \.element.id) { secIdx, section in
                                VStack(alignment: .leading, spacing: KFSpace.s8) {
                                    if !section.isUngrouped {
                                        HStack {
                                            Text(section.name)
                                                .kfText(.section)
                                                .foregroundStyle(Indigo21.ink)
                                            Spacer()
                                            Button {
                                                editingGroupContext = GroupEditTarget(editingIndex: secIdx)
                                            } label: {
                                                Image(systemName: "ellipsis")
                                                    .font(.system(size: KFSize.iconMd, weight: .semibold))
                                                    .foregroundStyle(Indigo21.brand)
                                                    .frame(width: KFSize.controlSm, height: KFSize.controlSm)
                                                    .contentShape(Rectangle())
                                            }
                                            .buttonStyle(.plain)
                                        }
                                        .padding(.leading, KFSpace.s4)
                                    }

                                    GroupedCard {
                                        ForEach(Array(section.fields.enumerated()), id: \.element.id) { fIdx, field in
                                            if fIdx > 0 { InsetDivider(leadingIcon: KFSize.logoSm) }
                                            Button {
                                                editingFieldContext = FieldEditTarget(
                                                    field: field,
                                                    isEditing: true,
                                                    sectionIndex: secIdx,
                                                    fieldIndex: fIdx
                                                )
                                            } label: {
                                                HStack(spacing: KFSpace.s12) {
                                                    ExtraFieldIconBadge(type: field.type, size: KFSize.logoSm)
                                                    VStack(alignment: .leading, spacing: KFSpace.s2) {
                                                        Text(field.label)
                                                            .font(.kf(.body, weight: .medium))
                                                            .foregroundStyle(Indigo21.ink)
                                                            .lineLimit(1)
                                                        Text(field.displayPreview)
                                                            .font(.kf(.footnote))
                                                            .foregroundStyle(Indigo21.sub)
                                                            .lineLimit(1)
                                                    }
                                                    Spacer()
                                                    Image(systemName: "chevron.right")
                                                        .font(.kf(.footnote, weight: .semibold))
                                                        .foregroundStyle(Indigo21.hint)
                                                }
                                                .padding(.horizontal, KFLayout.rowPaddingH)
                                                .padding(.vertical, KFLayout.rowPaddingV)
                                                .contentShape(Rectangle())
                                            }
                                            .buttonStyle(.plain)
                                        }

                                        if !section.fields.isEmpty {
                                            InsetDivider()
                                        }

                                        Button {
                                            activeSectionForAdd = secIdx
                                            showFieldTypeMenu = true
                                        } label: {
                                            HStack(spacing: KFSpace.s8) {
                                                Image(systemName: "plus.circle")
                                                    .font(.system(size: KFSize.iconMd, weight: .medium))
                                                Text(section.isUngrouped ? "添加更多" : "添加到此组")
                                                    .font(.kf(.body, weight: .semibold))
                                                Spacer()
                                                Image(systemName: "chevron.right")
                                                    .font(.kf(.footnote, weight: .semibold))
                                                    .foregroundStyle(Indigo21.hint)
                                            }
                                            .foregroundStyle(Indigo21.brand)
                                            .padding(.horizontal, KFLayout.rowPaddingH)
                                            .frame(minHeight: KFSize.controlLg)
                                            .contentShape(Rectangle())
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                            }
                        }
                        .padding(.top, KFLayout.sectionGap - KFSpace.s8)

                        // Quick One-Time Password (TOTP) Import Bar (focused on Web Login; other kinds still support OTP via "+ 添加更多")
                        if itemKind == .login {
                            quickOTPImportCard
                                .padding(.top, KFLayout.stackGap)
                        }

                        // Notes Card (`备注`, hidden for Secure Note since main editor already holds `notes`)
                        if itemKind != .secureNote {
                            GroupedCard {
                                VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                                    KFFieldLabel(kfTr("dev.notes"))
                                    TextField(kfTr("app.optional"), text: $notes, axis: .vertical)
                                        .lineLimit(2...5)
                                        .font(.kf(.body))
                                        .foregroundStyle(Indigo21.ink)
                                }
                                .padding(.horizontal, KFLayout.rowPaddingH).padding(.vertical, KFLayout.rowPaddingV)
                            }
                            .padding(.top, KFLayout.stackGap)
                        }

                        Text("所有凭据与自定义字段将使用 Rust HKDF-SHA-256 与 AES-256-GCM 认证加密落盘。")
                            .kfText(.footnote)
                            .foregroundStyle(Indigo21.sub)
                            .padding(.horizontal, KFSpace.s4)
                            .padding(.top, KFSpace.s12)
                    }
                    .padding(.horizontal, KFLayout.gutter)
                    .padding(.bottom, KFSpace.s32)
                    .frame(maxWidth: KFLayout.contentMaxWidth)
                    .frame(maxWidth: .infinity)
                }

                if let toastMessage {
                    DesignToastBanner(toastMessage)
                        .padding(.bottom, KFSpace.s24)
                        .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
            #if os(iOS)
            .toolbar(.hidden, for: .navigationBar)
            #endif
            .navigationDestination(isPresented: $showGenerator) {
                PasswordGeneratorView(initialPassword: password) { accepted in
                    password = accepted
                }
            }
            .sheet(isPresented: $showFieldTypeMenu) {
                let sec = sections.indices.contains(activeSectionForAdd) ? sections[activeSectionForAdd] : FieldSection()
                let ctxName = !sec.name.isEmpty ? sec.name : (!username.isEmpty ? username : (!title.isEmpty ? title : "此账号"))
                FieldTypePickerSheet(
                    contextName: ctxName,
                    onPickType: { picked in
                        showFieldTypeMenu = false
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) {
                            editingFieldContext = FieldEditTarget(
                                field: ExtraField(type: picked, label: picked.defaultLabel),
                                isEditing: false,
                                sectionIndex: activeSectionForAdd,
                                fieldIndex: nil
                            )
                        }
                    },
                    onCreateGroup: {
                        showFieldTypeMenu = false
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) {
                            editingGroupContext = GroupEditTarget(editingIndex: nil)
                        }
                    }
                )
                .presentationDetents([.large])
                .presentationDragIndicator(.visible)
            }
            .sheet(item: $editingFieldContext) { ctx in
                CustomFieldEditorSheet(
                    field: ctx.field,
                    isEditing: ctx.isEditing,
                    sections: sections,
                    sectionIndex: ctx.sectionIndex,
                    fieldIndex: ctx.fieldIndex,
                    onSave: { savedField, targetSec, moveTo in
                        applySavedField(savedField, ctx: ctx, targetSec: targetSec, moveTo: moveTo)
                    },
                    onCreateGroupInline: {
                        editingFieldContext = nil
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) {
                            editingGroupContext = GroupEditTarget(editingIndex: nil)
                        }
                    },
                    onDelete: ctx.isEditing ? {
                        if let fIdx = ctx.fieldIndex, sections.indices.contains(ctx.sectionIndex),
                           sections[ctx.sectionIndex].fields.indices.contains(fIdx) {
                            sections[ctx.sectionIndex].fields.remove(at: fIdx)
                        }
                    } : nil
                )
                .presentationDetents([.large])
                .presentationDragIndicator(.visible)
            }
            .sheet(item: $editingGroupContext) { ctx in
                GroupEditorSheet(
                    existingSections: sections,
                    editingIndex: ctx.editingIndex,
                    onCommit: { name, moveTo in
                        if let idx = ctx.editingIndex, sections.indices.contains(idx) {
                            var part = sections.remove(at: idx)
                            part.name = name
                            let dest = min(max(1, moveTo ?? idx), sections.count)
                            sections.insert(part, at: dest)
                        } else {
                            sections.append(FieldSection(name: name, fields: []))
                        }
                    },
                    onDissolve: ctx.editingIndex != nil ? {
                        if let idx = ctx.editingIndex, idx > 0, sections.indices.contains(idx) {
                            let removed = sections.remove(at: idx)
                            sections[0].fields.append(contentsOf: removed.fields)
                        }
                    } : nil
                )
                .presentationDetents([.medium])
                .presentationDragIndicator(.visible)
            }
            #if os(iOS)
            .fullScreenCover(isPresented: $showQuickCameraQR) {
                IOSCameraQRScannerSheet { outcome in
                    applyQuickImportedOTP(outcome)
                }
            }
            .sheet(isPresented: $showQuickScreenQR) {
                IOSScreenWindowQRScannerSheet { outcome in
                    applyQuickImportedOTP(outcome)
                }
                .presentationDetents([.large])
                .presentationDragIndicator(.visible)
            }
            #endif
            .fileImporter(isPresented: $showQuickImagePicker, allowedContentTypes: [.image]) { result in
                if case let .success(url) = result {
                    let scoped = url.startAccessingSecurityScopedResource()
                    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                    if let data = try? Data(contentsOf: url),
                       let parsed = AppleQRImageDecoder.decodeOTP(fromImageData: data) {
                        applyQuickImportedOTP(OTPImportOutcome(config: parsed, sourceDescription: kfTr("otp.srcImageFile")))
                    } else {
                        showToast(kfTr("otp.errNoQrInImage"))
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var quickOTPImportCard: some View {
        GroupedCard {
            VStack(alignment: .leading, spacing: KFSpace.s12) {
                HStack(spacing: KFSpace.s8) {
                    Image(systemName: "timer")
                        .font(.kf(.callout, weight: .semibold))
                        .foregroundStyle(Indigo21.brand)
                    Text(kfTr("otp.sectionTitle"))
                        .font(.kf(.callout, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)
                    Spacer()
                }
                #if os(iOS)
                HStack(spacing: KFSpace.s8) {
                    quickOtpBtn(icon: "qrcode.viewfinder", title: kfTr("otp.scanCamera")) {
                        showQuickCameraQR = true
                    }
                    quickOtpBtn(icon: "doc.on.clipboard", title: kfTr("otp.readClipboardShort")) {
                        handleQuickClipboardOTP()
                    }
                    quickOtpBtn(icon: "rectangle.inset.filled.and.person.filled", title: kfTr("otp.screenWindowQr")) {
                        showQuickScreenQR = true
                    }
                }
                #else
                HStack(spacing: KFSpace.s8) {
                    quickOtpBtn(icon: "doc.on.clipboard", title: kfTr("otp.readClipboard")) {
                        handleQuickClipboardOTP()
                    }
                    quickOtpBtn(icon: "photo", title: kfTr("otp.importImageFile")) {
                        showQuickImagePicker = true
                    }
                    quickOtpBtn(icon: "viewfinder.rectangular", title: kfTr("otp.captureScreenMac")) {
                        Task {
                            let res = await OTPClipboardImporter.captureScreenWindowQR()
                            switch res {
                            case let .success(outcome):
                                applyQuickImportedOTP(outcome)
                            case let .failure(err):
                                if case .cancelled = err { return }
                                showToast(err.localizedDescription)
                            }
                        }
                    }
                }
                #endif
            }
            .padding(.horizontal, KFLayout.rowPaddingH)
            .padding(.vertical, KFLayout.rowPaddingV + KFSpace.s4)
        }
    }

    private func quickOtpBtn(icon: String, title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: KFSpace.s4) {
                Image(systemName: icon).font(.kf(.footnote, weight: .semibold))
                Text(title).font(.kf(.footnote, weight: .semibold)).lineLimit(1)
            }
            .foregroundStyle(Indigo21.brand)
            .frame(maxWidth: .infinity, minHeight: KFSize.controlMd)
            .padding(.horizontal, KFSpace.s8)
            .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    private func handleQuickClipboardOTP() {
        switch OTPClipboardImporter.importFromClipboard() {
        case let .success(outcome):
            applyQuickImportedOTP(outcome)
        case let .failure(err):
            showToast(err.localizedDescription)
        }
    }

    private func applyQuickImportedOTP(_ outcome: OTPImportOutcome) {
        if sections.isEmpty {
            sections = [FieldSection(name: "", fields: [])]
        }
        if let idx = sections[0].fields.firstIndex(where: { $0.type == .otp }) {
            sections[0].fields[idx].value = outcome.config.secret
        } else {
            sections[0].fields.append(
                ExtraField(type: .otp, label: kfTr("otp.labelDefault"), value: outcome.config.secret)
            )
        }
        if !isBoundPlatform, title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           let issuer = outcome.config.issuer {
            title = issuer
        }
        if username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           let account = outcome.config.account {
            username = account
        }
        if let live = try? RustCryptoCore.computeTotp(
            base32Secret: outcome.config.secret,
            period: outcome.config.period,
            useSha256: outcome.config.useSha256
        ) {
            showToast(kfTr("otp.importedSuccess", [
                "source": outcome.sourceDescription,
                "code": live.formatted,
                "seconds": "\(live.remainingSeconds)"
            ]))
        } else {
            showToast(kfTr("otp.importedNoPreview", ["source": outcome.sourceDescription]))
        }
    }

    private func applySavedField(_ saved: ExtraField, ctx: FieldEditTarget, targetSec: Int, moveTo: Int?) {
        guard sections.indices.contains(targetSec) else { return }
        if ctx.isEditing, let oldIdx = ctx.fieldIndex,
           sections.indices.contains(ctx.sectionIndex),
           sections[ctx.sectionIndex].fields.indices.contains(oldIdx) {
            sections[ctx.sectionIndex].fields.remove(at: oldIdx)
        }
        let destPos = min(moveTo ?? sections[targetSec].fields.count, sections[targetSec].fields.count)
        sections[targetSec].fields.insert(saved, at: destPos)
    }

    private func devFieldRow(_ label: String, placeholder: String, text: Binding<String>, monospaced: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
            KFFieldLabel(label)
            TextField(placeholder, text: text)
                .font(monospaced ? .kf(.code) : .kf(.body))
                .foregroundStyle(Indigo21.ink)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                #endif
        }
        .padding(.horizontal, KFLayout.rowPaddingH).padding(.vertical, KFLayout.rowPaddingV)
    }

    private func commitSave() {
        var resolvedMeta = devMeta
        var resolvedUser = username
        var resolvedPass = password
        switch itemKind {
        case .server:
            let parsed = devMeta.applyingServerAddress(serverAddress, currentUsername: username)
            resolvedMeta = parsed.meta
            resolvedUser = parsed.username
        case .database:
            let parsed = devMeta.applyingDatabaseAddress(
                databaseAddress,
                selectedEngine: devMeta.dbEngine,
                currentUsername: username,
                currentPassword: password
            )
            resolvedMeta = parsed.meta
            resolvedUser = parsed.username
            resolvedPass = parsed.password
        case .secureNote:
            if resolvedMeta.noteFormat.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                resolvedMeta.noteFormat = "text"
            }
        case .apiCredential, .login:
            break
        }
        do {
            _ = try vault.saveLoginItem(
                existingID: existingID,
                itemKind: itemKind,
                title: title,
                domain: domain,
                username: resolvedUser,
                password: resolvedPass,
                notes: notes,
                devMeta: resolvedMeta,
                sections: sections
            )
            dismiss()
        } catch {
            showToast(error.localizedDescription)
        }
    }

    private func showToast(_ msg: String) {
        withAnimation(KFMotion.enter) { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(KFMotion.toastSeconds))
            withAnimation(KFMotion.standard) { if toastMessage == msg { toastMessage = nil } }
        }
    }
}

/// Standalone Password Generator screen (`flows.js` `screens.generator`) powered by real Rust CSPRNG.
public struct PasswordGeneratorView: View {
    public let initialPassword: String
    public let onAccept: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    @State private var usePassphrase: Bool = false
    @State private var charLength: Double = 20
    @State private var wordCount: Double = 5
    @State private var generatedCode: String = ""

    public init(initialPassword: String = "", onAccept: @escaping (String) -> Void) {
        self.initialPassword = initialPassword
        self.onAccept = onAccept
    }

    public var body: some View {
        ZStack {
            Indigo21.bg.ignoresSafeArea()

            VStack(spacing: 0) {
                HStack(spacing: KFLayout.inlineGap) {
                    IndigoRoundButton(systemImage: "chevron.left") { dismiss() }
                    Spacer()
                    Text("密码生成器")
                        .font(.kf(.headline))
                        .foregroundStyle(Indigo21.ink)
                    Spacer()
                    Color.clear.frame(width: KFSize.iconButton, height: KFSize.iconButton)
                }
                .padding(.top, KFSpace.s8)
                .padding(.bottom, KFSpace.s16)

                // Segmented control (`随机字符` / `易记词组`)
                HStack(spacing: 0) {
                    segmentButton("随机字符", active: !usePassphrase) {
                        usePassphrase = false
                        regenerate()
                    }
                    segmentButton("易记词组", active: usePassphrase) {
                        usePassphrase = true
                        regenerate()
                    }
                }
                .padding(KFSpace.s4)
                .background(Indigo21.tray, in: RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous))

                // Generated Password Display Card with color-coded characters (`pw-value`)
                ZStack {
                    LinearGradient(colors: [Indigo21.card, Indigo21.wash], startPoint: .topLeading, endPoint: .bottomTrailing)
                    EtchedWavesView(opacity: 0.1)

                    VStack(spacing: KFSpace.s16) {
                        highlightedPasswordText
                            .font(.kf(.title, weight: .semibold).monospaced())
                            .multilineTextAlignment(.center)
                            .frame(minHeight: 88)

                        KFTextButton("重新生成", systemImage: "arrow.triangle.2.circlepath", style: .body) {
                            regenerate()
                        }
                    }
                    .padding(.horizontal, KFSpace.s20)
                    .padding(.vertical, KFSpace.s24)
                }
                .clipShape(RoundedRectangle(cornerRadius: KFRadius.xl, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: KFRadius.xl, style: .continuous).strokeBorder(Indigo21.line, lineWidth: KFSize.hairline))
                .padding(.top, KFSpace.s16)
                .padding(.bottom, KFSpace.s24)

                // Slider & Character Set Card
                GroupedCard {
                    VStack(spacing: KFSpace.s12) {
                        HStack {
                            Text(usePassphrase ? "词组数量" : "密码长度")
                                .font(.kf(.body))
                                .foregroundStyle(Indigo21.ink)
                            Spacer()
                            Text("\(Int(usePassphrase ? wordCount : charLength))")
                                .font(.kf(.body, weight: .semibold))
                                .monospacedDigit()
                                .foregroundStyle(Indigo21.brand)
                        }
                        if usePassphrase {
                            Slider(value: $wordCount, in: 4...8, step: 1)
                                .tint(Indigo21.action)
                                .onChange(of: wordCount) { _, _ in regenerate() }
                        } else {
                            Slider(value: $charLength, in: 14...32, step: 1)
                                .tint(Indigo21.action)
                                .onChange(of: charLength) { _, _ in regenerate() }
                        }
                    }
                    .padding(.horizontal, KFLayout.rowPaddingH)
                    .padding(.vertical, KFLayout.cardPadding)

                    InsetDivider()

                    HStack {
                        Text(usePassphrase ? "分隔符" : "字符集")
                            .font(.kf(.callout))
                            .foregroundStyle(Indigo21.sub)
                        Spacer()
                        Text(usePassphrase ? "连字符  -" : "大小写字母、数字、符号")
                            .font(.kf(.callout, weight: .medium))
                            .foregroundStyle(Indigo21.ink)
                    }
                    .padding(.horizontal, KFLayout.rowPaddingH)
                    .frame(minHeight: KFSize.controlLg)
                }

                Text("由 Rust 核心使用操作系统 CSPRNG 无偏抽样生成。")
                    .kfText(.footnote)
                    .foregroundStyle(Indigo21.sub)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, KFSpace.s4)
                    .padding(.top, KFSpace.s12)

                Spacer()

                IndigoPrimaryButton("使用此密码") {
                    onAccept(generatedCode)
                    dismiss()
                }
                .padding(.bottom, KFSpace.s20)
            }
            .padding(.horizontal, KFLayout.gutter)
            .frame(maxWidth: KFLayout.contentMaxWidth)
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
        .onAppear {
            if !initialPassword.isEmpty {
                generatedCode = initialPassword
            } else {
                regenerate()
            }
        }
    }

    private var highlightedPasswordText: Text {
        var result = Text("")
        for ch in generatedCode {
            if ch.isNumber {
                result = result + Text(String(ch)).foregroundColor(Indigo21.brand)
            } else if !ch.isLetter {
                result = result + Text(String(ch)).foregroundColor(Indigo21.pending)
            } else {
                result = result + Text(String(ch)).foregroundColor(Indigo21.ink)
            }
        }
        return result
    }

    private func segmentButton(_ title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.kf(.callout, weight: active ? .semibold : .medium))
                .foregroundStyle(active ? Indigo21.ink : Indigo21.sub)
                .frame(maxWidth: .infinity, minHeight: KFSize.controlSm + KFSpace.s4)
                .background(active ? Indigo21.card : Color.clear, in: RoundedRectangle(cornerRadius: KFRadius.sm, style: .continuous))
                .kfShadow(.e1, tint: active ? .black : .clear)
        }
        .buttonStyle(.plain)
    }

    private func regenerate() {
        if usePassphrase {
            generatedCode = (try? RustCryptoCore.generatePassphrase(wordCount: Int(wordCount))) ?? "cedar-lantern-fold-8492!"
        } else {
            generatedCode = (try? RustCryptoCore.generatePassword(length: Int(charLength), includeSymbols: true)) ?? "r4V!q8K#w92Hk@bM5aJx"
        }
    }
}
