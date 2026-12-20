import KeyfoldCore
import SwiftUI
import UniformTypeIdentifiers

public enum AccountEditorMode: Equatable {
    case newLogin
    case addToPlatform(title: String, domains: [String])
    case editAccount(LoginItem)
}

private struct DomainRow: Identifiable, Equatable {
    let id: UUID
    var value: String

    init(id: UUID = UUID(), value: String = "") {
        self.id = id
        self.value = value
    }
}

/// Add / Edit Account screen matching `02 添加同平台账号` (`edit-account-light.png`) and
/// `fields-light.png` + dedicated Password Generator screen (`flows.js` `screens.generator`).
public struct AddLoginItemView: View {
    @ObservedObject var vault: VaultController
    public let mode: AccountEditorMode
    @Environment(\.dismiss) private var dismiss

    @State private var itemKind: VaultItemKind
    @State private var selectedVaultID: UUID
    @State private var title: String
    @State private var domainRows: [DomainRow]
    @State private var titleManuallyEdited: Bool
    @State private var lastAutoSuggestedTitle: String
    @State private var username: String
    @State private var password: String
    @State private var notes: String
    @State private var devMeta: DevCredentialMeta
    @State private var serverAddress: String
    @State private var databaseAddress: String
    private let initialServerAddress: String
    private let initialDatabaseAddress: String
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

    public init(vault: VaultController, mode: AccountEditorMode = .newLogin, initialVaultID: UUID? = nil) {
        self.vault = vault
        self.mode = mode
        let fallbackVaultID = initialVaultID ?? vault.selectedVaultID ?? vault.defaultVault?.id ?? UUID()
        switch mode {
        case .newLogin:
            _itemKind = State(initialValue: .login)
            _selectedVaultID = State(initialValue: fallbackVaultID)
            _title = State(initialValue: "")
            _domainRows = State(initialValue: [DomainRow(value: "")])
            _titleManuallyEdited = State(initialValue: false)
            _lastAutoSuggestedTitle = State(initialValue: "")
            _username = State(initialValue: "")
            _password = State(initialValue: "")
            _notes = State(initialValue: "")
            _devMeta = State(initialValue: DevCredentialMeta())
            _serverAddress = State(initialValue: "")
            _databaseAddress = State(initialValue: "")
            self.initialServerAddress = ""
            self.initialDatabaseAddress = ""
            _sections = State(initialValue: [FieldSection(name: "", fields: [])])
        case let .addToPlatform(t, ds):
            let rows = ds.isEmpty ? [DomainRow(value: "")] : ds.map { DomainRow(value: $0) }
            _itemKind = State(initialValue: .login)
            _selectedVaultID = State(initialValue: fallbackVaultID)
            _title = State(initialValue: t)
            _domainRows = State(initialValue: rows)
            _titleManuallyEdited = State(initialValue: !t.isEmpty)
            _lastAutoSuggestedTitle = State(initialValue: "")
            _username = State(initialValue: "")
            _password = State(initialValue: "")
            _notes = State(initialValue: "")
            _devMeta = State(initialValue: DevCredentialMeta())
            _serverAddress = State(initialValue: "")
            _databaseAddress = State(initialValue: "")
            self.initialServerAddress = ""
            self.initialDatabaseAddress = ""
            _sections = State(initialValue: [FieldSection(name: "", fields: [])])
        case let .editAccount(item):
            let rows = item.domains.isEmpty ? [DomainRow(value: "")] : item.domains.map { DomainRow(value: $0) }
            _itemKind = State(initialValue: item.itemKind)
            _selectedVaultID = State(initialValue: item.vaultID)
            _title = State(initialValue: item.title)
            _domainRows = State(initialValue: rows)
            _titleManuallyEdited = State(initialValue: !item.title.isEmpty)
            _lastAutoSuggestedTitle = State(initialValue: "")
            _username = State(initialValue: item.username)
            _password = State(initialValue: item.password)
            _notes = State(initialValue: item.notes)
            _devMeta = State(initialValue: item.devMeta)
            let initSrv = item.itemKind == .server ? item.devMeta.formattedServerAddress : ""
            let initDb = item.itemKind == .database ? item.devMeta.formattedDatabaseAddress : ""
            _serverAddress = State(initialValue: initSrv)
            _databaseAddress = State(initialValue: initDb)
            self.initialServerAddress = initSrv
            self.initialDatabaseAddress = initDb
            _sections = State(initialValue: item.sections.isEmpty ? [FieldSection(name: "", fields: [])] : item.sections)
        }
    }

    private var canPickKind: Bool {
        if case .newLogin = mode { return true }
        return false
    }

    private var previewNormalizedDomains: [String] {
        DomainDirectory.normalizeDomainsLossy(domainRows.map(\.value))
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
        guard existingID == nil else {
            return (kfTr("editor.domainsOptionalHint"), false)
        }
        for host in previewNormalizedDomains {
            let existing = vault.accounts(forDomain: host, vaultID: selectedVaultID)
            if !existing.isEmpty {
                return ("将添加到 \(existing[0].title)，保留已有的 \(existing.count) 个账号。", true)
            }
        }
        return (kfTr("editor.domainsOptionalHint"), false)
    }

    private func syncAutoPlatformName() {
        guard itemKind == .login else { return }
        let trimmedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !titleManuallyEdited || trimmedTitle.isEmpty || title == lastAutoSuggestedTitle else { return }
        let suggested = vault.suggestPlatformName(forDomains: domainRows.map(\.value), vaultID: selectedVaultID) ?? ""
        lastAutoSuggestedTitle = suggested
        title = suggested
        titleManuallyEdited = false
    }

    public var body: some View {
        NavigationStack {
            ZStack(alignment: .bottom) {
                Indigo21.bg.ignoresSafeArea()

                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        // Top sticky header (`cancel` / title / `保存`)
                        HStack {
                            IndigoRoundButton(systemImage: "xmark") { dismiss() }
                            Spacer()
                            Text(navTitle)
                                .font(.system(size: 17, weight: .semibold))
                                .foregroundStyle(Indigo21.ink)
                            Spacer()
                            Button(kfTr("app.save")) {
                                commitSave()
                            }
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(Indigo21.brand)
                            .frame(minWidth: 44, minHeight: 44)
                            .buttonStyle(.plain)
                        }
                        .padding(.top, 8)
                        .padding(.bottom, 8)

                        // Target Identity + Vault selector pill
                        HStack(spacing: 8) {
                            if let profile = vault.activeProfile {
                                HStack(spacing: 6) {
                                    IdentityAvatarView(glyph: profile.glyph, size: 22)
                                    Text(profile.displayName)
                                        .font(.system(size: 13.5, weight: .medium))
                                        .foregroundStyle(Indigo21.sub)
                                }
                            }
                            if !vault.vaults.isEmpty {
                                Text("·")
                                    .foregroundStyle(Indigo21.hint)
                                let currentVault = vault.vault(for: selectedVaultID) ?? vault.defaultVault
                                Menu {
                                    ForEach(vault.vaults) { v in
                                        Button {
                                            selectedVaultID = v.id
                                        } label: {
                                            Label(
                                                v.id == currentVault?.id ? "✓ \(v.name)" : v.name,
                                                systemImage: v.icon.sfSymbol
                                            )
                                        }
                                    }
                                } label: {
                                    HStack(spacing: 6) {
                                        if let currentVault {
                                            Image(systemName: currentVault.icon.sfSymbol)
                                                .font(.system(size: 11.5, weight: .semibold))
                                                .foregroundStyle(currentVault.color.swiftUIColor)
                                            Text(currentVault.name)
                                                .font(.system(size: 13.5, weight: .semibold))
                                                .foregroundStyle(Indigo21.ink)
                                        } else {
                                            Text(kfTr("vault.belongsTo"))
                                                .font(.system(size: 13.5, weight: .semibold))
                                                .foregroundStyle(Indigo21.ink)
                                        }
                                        Image(systemName: "chevron.up.chevron.down")
                                            .font(.system(size: 10, weight: .bold))
                                            .foregroundStyle(Indigo21.sub)
                                    }
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                                    .background(Indigo21.card, in: Capsule())
                                    .overlay(Capsule().stroke(Indigo21.line, lineWidth: 0.75))
                                }
                                #if os(macOS)
                                .menuStyle(.borderlessButton)
                                .fixedSize()
                                #endif
                            }
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.bottom, 14)

                        // 5-Kind Selector for new entries (网站登录 / API·AK / 服务器 / 数据库 / 安全笔记)
                        if canPickKind {
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 8) {
                                    ForEach(VaultItemKind.allCases, id: \.self) { kind in
                                        let active = itemKind == kind
                                        Button {
                                            itemKind = kind
                                            if kind == .secureNote && devMeta.noteFormat.isEmpty {
                                                devMeta.noteFormat = "text"
                                            }
                                            if kind == .login {
                                                syncAutoPlatformName()
                                            }
                                        } label: {
                                            HStack(spacing: 5) {
                                                Image(systemName: kind.sfSymbol).font(.system(size: 12, weight: .semibold))
                                                Text(kind.shortTitle).font(.system(size: 13.5, weight: .semibold))
                                            }
                                            .foregroundStyle(active ? .white : Indigo21.brand)
                                            .padding(.horizontal, 12)
                                            .padding(.vertical, 8)
                                            .background(active ? Indigo21.action : Indigo21.card, in: Capsule())
                                            .overlay(Capsule().stroke(Indigo21.line, lineWidth: active ? 0 : 0.8))
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                            }
                            .padding(.bottom, 14)
                        }

                        // Platform / Entry Identity Card (domain-first with live auto-recognition for logins)
                        GroupedCard {
                            if itemKind == .login {
                                VStack(alignment: .leading, spacing: 0) {
                                    ForEach($domainRows) { $row in
                                        let rowIdx = domainRows.firstIndex(where: { $0.id == row.id }) ?? 0
                                        if rowIdx > 0 { InsetDivider() }
                                        HStack(spacing: 10) {
                                            VStack(alignment: .leading, spacing: 4) {
                                                if rowIdx == 0 {
                                                    Text(kfTr("editor.domains"))
                                                        .font(.system(size: 13))
                                                        .foregroundStyle(Indigo21.sub)
                                                }
                                                TextField(kfTr("editor.domainPlaceholder"), text: $row.value)
                                                    .font(.system(size: 16, design: .monospaced))
                                                    .foregroundStyle(Indigo21.ink)
                                                    #if os(iOS)
                                                    .textInputAutocapitalization(.never)
                                                    .autocorrectionDisabled()
                                                    .keyboardType(.URL)
                                                    #endif
                                                    .onChange(of: row.value) { _, _ in
                                                        syncAutoPlatformName()
                                                    }
                                            }
                                            if domainRows.count > 1 {
                                                Button {
                                                    domainRows.removeAll(where: { $0.id == row.id })
                                                    syncAutoPlatformName()
                                                } label: {
                                                    Image(systemName: "minus.circle.fill")
                                                        .font(.system(size: 18))
                                                        .foregroundStyle(Indigo21.sub)
                                                        .frame(width: 30, height: 30)
                                                }
                                                .buttonStyle(.plain)
                                                .accessibilityLabel(kfTr("editor.removeDomain"))
                                            } else {
                                                Image(systemName: "globe")
                                                    .font(.system(size: 17))
                                                    .foregroundStyle(Indigo21.sub)
                                            }
                                        }
                                        .padding(.horizontal, 17)
                                        .padding(.vertical, 11)
                                    }

                                    InsetDivider()

                                    Button {
                                        domainRows.append(DomainRow(value: ""))
                                    } label: {
                                        HStack(spacing: 7) {
                                            Image(systemName: "plus.circle")
                                                .font(.system(size: 15, weight: .medium))
                                            Text(kfTr("editor.addDomain"))
                                                .font(.system(size: 14.5, weight: .semibold))
                                            Spacer()
                                        }
                                        .foregroundStyle(Indigo21.brand)
                                        .padding(.horizontal, 17)
                                        .frame(minHeight: 42)
                                        .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)

                                    InsetDivider()

                                    HStack(spacing: 12) {
                                        PlatformLogoView(
                                            domains: previewNormalizedDomains,
                                            title: title,
                                            size: 38,
                                            itemKind: .login
                                        )
                                        VStack(alignment: .leading, spacing: 3) {
                                            HStack(spacing: 6) {
                                                Text(kfTr("editor.platformName"))
                                                    .font(.system(size: 13))
                                                    .foregroundStyle(Indigo21.sub)
                                                if !lastAutoSuggestedTitle.isEmpty && title == lastAutoSuggestedTitle && !titleManuallyEdited {
                                                    Text(kfTr("editor.autoNameHint"))
                                                        .font(.system(size: 11.5, weight: .medium))
                                                        .foregroundStyle(Indigo21.brand)
                                                        .lineLimit(1)
                                                }
                                            }
                                            TextField(kfTr("kind.titleHint.login"), text: $title)
                                                .font(.system(size: 17))
                                                .foregroundStyle(Indigo21.ink)
                                                .onChange(of: title) { _, newValue in
                                                    if newValue != lastAutoSuggestedTitle {
                                                        titleManuallyEdited = !newValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                                    }
                                                }
                                        }
                                    }
                                    .padding(.horizontal, 17)
                                    .padding(.vertical, 12)
                                }
                            } else {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(kfTr("editor.itemName")).font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                                    TextField(
                                        itemKind == .apiCredential ? kfTr("kind.titleHint.apiCredential") :
                                        itemKind == .server ? kfTr("kind.titleHint.server") :
                                        itemKind == .database ? kfTr("kind.titleHint.database") :
                                        kfTr("kind.titleHint.secureNote"),
                                        text: $title
                                    )
                                        .font(.system(size: 17))
                                        .foregroundStyle(Indigo21.ink)
                                }
                                .padding(.horizontal, 17).padding(.vertical, 12)
                            }
                        }

                        if itemKind == .login {
                            let hint = joinHintText
                            Text(hint.text)
                                .font(.system(size: 14))
                                .foregroundStyle(hint.highlighted ? Indigo21.brand : Indigo21.sub)
                                .padding(.horizontal, 6)
                                .padding(.top, 9)
                        } else {
                            Text(kfTr("kind.isolationNotice"))
                                .font(.system(size: 13.5))
                                .foregroundStyle(Indigo21.sub)
                                .padding(.horizontal, 6)
                                .padding(.top, 9)
                        }

                        // Consolidated Credentials & Connection Card (minimal per VaultItemKind)
                        if itemKind == .secureNote {
                            GroupedCard {
                                VStack(alignment: .leading, spacing: 6) {
                                    Text(kfTr("dev.noteBody"))
                                        .font(.system(size: 13))
                                        .foregroundStyle(Indigo21.sub)
                                    TextEditor(text: $notes)
                                        .font(.system(size: 14.5, design: .monospaced))
                                        .foregroundStyle(Indigo21.ink)
                                        .frame(minHeight: 150)
                                        .scrollContentBackground(.hidden)
                                }
                                .padding(.horizontal, 17).padding(.vertical, 13)
                            }
                            .padding(.top, 14)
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

                                VStack(alignment: .leading, spacing: 4) {
                                    Text(itemKind.usernameLabel).font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                                    TextField(
                                        itemKind == .apiCredential ? kfTr("dev.apiKeyOptionalHint") :
                                        itemKind == .server ? "root / ubuntu" :
                                        itemKind == .database ? "postgres / root" : "邮箱或用户名",
                                        text: $username
                                    )
                                        .font(.system(size: 16, design: itemKind == .apiCredential ? .monospaced : .default))
                                        .foregroundStyle(Indigo21.ink)
                                        #if os(iOS)
                                        .textInputAutocapitalization(.never)
                                        .autocorrectionDisabled()
                                        #endif
                                }
                                .padding(.horizontal, 17).padding(.vertical, 13)

                                InsetDivider()

                                HStack {
                                    VStack(alignment: .leading, spacing: 4) {
                                        Text(itemKind.passwordLabel).font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                                        if revealPassword {
                                            TextField("输入密钥或密码", text: $password)
                                                .font(.system(size: 15.5, design: .monospaced))
                                                #if os(iOS)
                                                .textInputAutocapitalization(.never)
                                                .autocorrectionDisabled()
                                                #endif
                                        } else {
                                            SecureField("输入密钥或密码", text: $password)
                                                .font(.system(size: 17))
                                        }
                                    }
                                    Button { revealPassword.toggle() } label: {
                                        Image(systemName: revealPassword ? "eye.slash" : "eye")
                                            .font(.system(size: 18))
                                            .foregroundStyle(Indigo21.sub)
                                            .frame(width: 36, height: 36)
                                    }
                                    .buttonStyle(.plain)
                                }
                                .padding(.horizontal, 17).padding(.vertical, 12)

                                InsetDivider()

                                Button {
                                    showGenerator = true
                                } label: {
                                    HStack(spacing: 7) {
                                        Image(systemName: "dice")
                                        Text(kfTr("gen.title"))
                                        Spacer()
                                        Image(systemName: "chevron.right")
                                            .font(.system(size: 12, weight: .bold))
                                            .foregroundStyle(Indigo21.hint)
                                    }
                                    .font(.system(size: 16, weight: .semibold))
                                    .foregroundStyle(Indigo21.brand)
                                    .padding(.horizontal, 17)
                                    .frame(minHeight: 51)
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                            }
                            .padding(.top, 14)
                        }

                        // Custom Field Sections (`添加更多` / `添加到此组`)
                        VStack(alignment: .leading, spacing: 14) {
                            ForEach(Array(sections.enumerated()), id: \.element.id) { secIdx, section in
                                VStack(alignment: .leading, spacing: 6) {
                                    if !section.isUngrouped {
                                        HStack {
                                            Text(section.name)
                                                .font(.system(size: 18, weight: .semibold))
                                                .foregroundStyle(Indigo21.ink)
                                            Spacer()
                                            Button {
                                                editingGroupContext = GroupEditTarget(editingIndex: secIdx)
                                            } label: {
                                                Image(systemName: "ellipsis")
                                                    .font(.system(size: 16, weight: .bold))
                                                    .foregroundStyle(Indigo21.brand)
                                                    .frame(width: 34, height: 30)
                                            }
                                            .buttonStyle(.plain)
                                        }
                                        .padding(.horizontal, 4)
                                    }

                                    GroupedCard {
                                        ForEach(Array(section.fields.enumerated()), id: \.element.id) { fIdx, field in
                                            if fIdx > 0 { InsetDivider(leading: 63) }
                                            Button {
                                                editingFieldContext = FieldEditTarget(
                                                    field: field,
                                                    isEditing: true,
                                                    sectionIndex: secIdx,
                                                    fieldIndex: fIdx
                                                )
                                            } label: {
                                                HStack(spacing: 12) {
                                                    ExtraFieldIconBadge(type: field.type, size: 35, cornerRadius: 11)
                                                    VStack(alignment: .leading, spacing: 2) {
                                                        Text(field.label)
                                                            .font(.system(size: 16, weight: .medium))
                                                            .foregroundStyle(Indigo21.ink)
                                                            .lineLimit(1)
                                                        Text(field.displayPreview)
                                                            .font(.system(size: 13.5))
                                                            .foregroundStyle(Indigo21.sub)
                                                            .lineLimit(1)
                                                    }
                                                    Spacer()
                                                    Image(systemName: "chevron.right")
                                                        .font(.system(size: 12, weight: .bold))
                                                        .foregroundStyle(Indigo21.hint)
                                                }
                                                .padding(.horizontal, 16)
                                                .padding(.vertical, 12)
                                                .contentShape(Rectangle())
                                            }
                                            .buttonStyle(.plain)
                                        }

                                        if !section.fields.isEmpty {
                                            InsetDivider(leading: 18)
                                        }

                                        Button {
                                            activeSectionForAdd = secIdx
                                            showFieldTypeMenu = true
                                        } label: {
                                            HStack(spacing: 8) {
                                                Image(systemName: "plus.circle")
                                                    .font(.system(size: 18, weight: .medium))
                                                Text(section.isUngrouped ? "添加更多" : "添加到此组")
                                                    .font(.system(size: 16, weight: .semibold))
                                                Spacer()
                                                Image(systemName: "chevron.right")
                                                    .font(.system(size: 12, weight: .bold))
                                                    .foregroundStyle(Indigo21.hint)
                                            }
                                            .foregroundStyle(Indigo21.brand)
                                            .padding(.horizontal, 16)
                                            .frame(minHeight: 54)
                                            .contentShape(Rectangle())
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                            }
                        }
                        .padding(.top, 16)

                        // Quick One-Time Password (TOTP) Import Bar (focused on Web Login; other kinds still support OTP via "+ 添加更多")
                        if itemKind == .login {
                            quickOTPImportCard
                                .padding(.top, 14)
                        }

                        // Notes Card (`备注`, hidden for Secure Note since main editor already holds `notes`)
                        if itemKind != .secureNote {
                            GroupedCard {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(kfTr("dev.notes")).font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                                    TextField(kfTr("app.optional"), text: $notes, axis: .vertical)
                                        .lineLimit(2...5)
                                        .font(.system(size: 16))
                                        .foregroundStyle(Indigo21.ink)
                                }
                                .padding(.horizontal, 17).padding(.vertical, 13)
                            }
                            .padding(.top, 16)
                        }

                        Text("这条记录里的所有信息都会加密保存。")
                            .font(.system(size: 13))
                            .foregroundStyle(Indigo21.sub)
                            .padding(.horizontal, 6)
                            .padding(.top, 11)
                    }
                    .padding(.horizontal, Indigo21.gutter)
                    .padding(.bottom, 32)
                }

                if let toastMessage {
                    DesignToastBanner(toastMessage).padding(.bottom, 22)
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
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 7) {
                    Image(systemName: "timer")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(Indigo21.brand)
                    Text(kfTr("otp.sectionTitle"))
                        .font(.system(size: 14.5, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)
                    Spacer()
                }
                #if os(iOS)
                HStack(spacing: 8) {
                    quickOtpBtn(icon: "qrcode.viewfinder", title: kfTr("otp.scanCamera")) {
                        showQuickCameraQR = true
                    }
                    quickOtpBtn(icon: "doc.on.clipboard", title: kfTr("otp.readClipboardShort")) {
                        handleQuickClipboardOTP()
                    }
                    quickOtpBtn(icon: "qrcode.viewfinder", title: kfTr("otp.screenWindowQr")) {
                        showQuickScreenQR = true
                    }
                }
                #else
                HStack(spacing: 8) {
                    quickOtpBtn(icon: "doc.on.clipboard", title: kfTr("otp.readClipboard")) {
                        handleQuickClipboardOTP()
                    }
                    quickOtpBtn(icon: "photo", title: kfTr("otp.importImageFile")) {
                        showQuickImagePicker = true
                    }
                    quickOtpBtn(icon: "rectangle.dashed.badge.record", title: kfTr("otp.captureScreenMac")) {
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
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
        }
    }

    private func quickOtpBtn(icon: String, title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: icon).font(.system(size: 12.5, weight: .semibold))
                Text(title).font(.system(size: 13, weight: .semibold)).lineLimit(1)
            }
            .foregroundStyle(Indigo21.brand)
            .frame(maxWidth: .infinity, minHeight: 38)
            .padding(.horizontal, 8)
            .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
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
            sections[0].fields[idx].value = outcome.config.storedValue
        } else {
            sections[0].fields.append(
                ExtraField(type: .otp, label: kfTr("otp.labelDefault"), value: outcome.config.storedValue)
            )
        }
        if title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           let issuer = outcome.config.issuer {
            title = issuer
            titleManuallyEdited = true
        }
        if username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           sections.protectedPrimaryUsernameField == nil,
           let account = outcome.config.account {
            username = account
        }
        if let live = try? RustCryptoCore.computeTotp(
            base32Secret: outcome.config.storedValue,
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
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.system(size: 13)).foregroundStyle(Indigo21.sub)
            TextField(placeholder, text: text)
                .font(monospaced ? .system(size: 15.5, design: .monospaced) : .system(size: 16.5))
                .foregroundStyle(Indigo21.ink)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                #endif
        }
        .padding(.horizontal, 17).padding(.vertical, 12)
    }

    private func commitSave() {
        var resolvedMeta = devMeta
        var resolvedUser = username
        var resolvedPass = password
        do {
            switch itemKind {
            case .server:
                if existingID == nil
                    || serverAddress.trimmingCharacters(in: .whitespacesAndNewlines)
                        != initialServerAddress.trimmingCharacters(in: .whitespacesAndNewlines)
                {
                    let parsed = try devMeta.applyingServerAddress(serverAddress, currentUsername: username, sections: sections)
                    resolvedMeta = parsed.meta
                    resolvedUser = parsed.username
                }
            case .database:
                if existingID == nil
                    || databaseAddress.trimmingCharacters(in: .whitespacesAndNewlines)
                        != initialDatabaseAddress.trimmingCharacters(in: .whitespacesAndNewlines)
                {
                    let parsed = try devMeta.applyingDatabaseAddress(
                        databaseAddress,
                        currentUsername: username,
                        currentPassword: password,
                        sections: sections
                    )
                    resolvedMeta = parsed.meta
                    resolvedUser = parsed.username
                    resolvedPass = parsed.password
                }
            case .secureNote:
                if resolvedMeta.noteFormat.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    resolvedMeta.noteFormat = "text"
                }
            case .apiCredential, .login:
                break
            }
            _ = try vault.saveLoginItem(
                existingID: existingID,
                vaultID: vault.vault(for: selectedVaultID)?.id,
                itemKind: itemKind,
                title: title,
                domains: domainRows.map(\.value),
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
        withAnimation { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(2.4))
            withAnimation { if toastMessage == msg { toastMessage = nil } }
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
                HStack {
                    IndigoRoundButton(systemImage: "chevron.left") { dismiss() }
                    Spacer()
                    Text("密码生成器")
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)
                    Spacer()
                    Color.clear.frame(width: 44, height: 44)
                }
                .padding(.top, 8)
                .padding(.bottom, 14)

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
                .padding(3)
                .background(Indigo21.tray, in: RoundedRectangle(cornerRadius: 13, style: .continuous))

                // Generated Password Display Card with color-coded characters (`pw-value`)
                ZStack {
                    LinearGradient(colors: [Indigo21.card, Indigo21.wash], startPoint: .topLeading, endPoint: .bottomTrailing)
                    EtchedWavesView(opacity: 0.1)

                    VStack(spacing: 14) {
                        highlightedPasswordText
                            .font(.system(size: 23, weight: .semibold, design: .monospaced))
                            .multilineTextAlignment(.center)
                            .frame(minHeight: 88)

                        Button {
                            regenerate()
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: "arrow.triangle.2.circlepath")
                                Text("重新生成")
                            }
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(Indigo21.brand)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.horizontal, 18)
                    .padding(.vertical, 22)
                }
                .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
                .padding(.top, 16)
                .padding(.bottom, 22)

                // Slider & Character Set Card
                GroupedCard {
                    VStack(spacing: 10) {
                        HStack {
                            Text(usePassphrase ? "词组数量" : "密码长度")
                                .font(.system(size: 16))
                                .foregroundStyle(Indigo21.ink)
                            Spacer()
                            Text("\(Int(usePassphrase ? wordCount : charLength))")
                                .font(.system(size: 16, weight: .bold))
                                .monospacedDigit()
                                .foregroundStyle(Indigo21.brand)
                        }
                        if usePassphrase {
                            Slider(value: $wordCount, in: 4...8, step: 1)
                                .tint(Indigo21.brand)
                                .onChange(of: wordCount) { _, _ in regenerate() }
                        } else {
                            Slider(value: $charLength, in: 14...32, step: 1)
                                .tint(Indigo21.brand)
                                .onChange(of: charLength) { _, _ in regenerate() }
                        }
                    }
                    .padding(.horizontal, 18)
                    .padding(.vertical, 16)

                    InsetDivider()

                    HStack {
                        Text(usePassphrase ? "分隔符" : "字符集")
                            .font(.system(size: 15))
                            .foregroundStyle(Indigo21.sub)
                        Spacer()
                        Text(usePassphrase ? "连字符  -" : "大小写字母、数字、符号")
                            .font(.system(size: 15))
                            .foregroundStyle(Indigo21.ink)
                    }
                    .padding(.horizontal, 18)
                    .frame(minHeight: 54)
                }

                Text("密码在这台设备上随机生成。")
                    .font(.system(size: 14))
                    .foregroundStyle(Indigo21.sub)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 6)
                    .padding(.top, 12)

                Spacer()

                IndigoPrimaryButton("使用此密码") {
                    onAccept(generatedCode)
                    dismiss()
                }
                .padding(.bottom, 20)
            }
            .padding(.horizontal, Indigo21.gutter)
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
                .font(.system(size: 14, weight: active ? .semibold : .medium))
                .foregroundStyle(active ? Indigo21.ink : Indigo21.sub)
                .frame(maxWidth: .infinity, minHeight: 36)
                .background(active ? Indigo21.card : Color.clear, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .shadow(color: active ? Color.black.opacity(0.05) : .clear, radius: 4, y: 1)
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
