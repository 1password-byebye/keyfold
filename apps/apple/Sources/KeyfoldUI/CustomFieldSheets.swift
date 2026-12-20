import KeyfoldCore
import SwiftUI
import UniformTypeIdentifiers

/// Full "添加更多" custom field & group management sheets matching
/// `docs/design/ios/fields.js` & `previews/fields-light.png` / `fields-dark.png`.

struct FieldTypePickerSheet: View {
    let contextName: String
    let onPickType: (ExtraFieldType) -> Void
    let onCreateGroup: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text(kfTr("field.addMore"))
                    .font(.system(size: 22, weight: .bold))
                    .foregroundStyle(Indigo21.ink)
                Spacer()
                Button { dismiss() } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(Indigo21.sub)
                        .frame(width: 34, height: 34)
                        .background(Indigo21.tray, in: Circle())
                }
                .buttonStyle(.plain)
            }

            Text(kfTr("field.addTo", ["name": contextName]))
                .font(.system(size: 15))
                .foregroundStyle(Indigo21.sub)
                .padding(.top, 4)
                .padding(.bottom, 18)

            // 2-column 8-type grid (`type-grid`)
            LazyVGrid(columns: [GridItem(.flexible(), spacing: 11), GridItem(.flexible(), spacing: 11)], spacing: 11) {
                ForEach(ExtraFieldType.allCases, id: \.self) { type in
                    Button {
                        onPickType(type)
                    } label: {
                        HStack(spacing: 10) {
                            ExtraFieldIconBadge(type: type, size: 37, cornerRadius: 12)
                            Text(type.title)
                                .font(.system(size: 15.5, weight: .medium))
                                .foregroundStyle(Indigo21.ink)
                                .lineLimit(1)
                            Spacer(minLength: 0)
                        }
                        .padding(.horizontal, 12)
                        .frame(minHeight: 66)
                        .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                        .shadow(color: Color.black.opacity(0.04), radius: 8, y: 2)
                    }
                    .buttonStyle(.plain)
                }
            }

            // New Group button (`new-section`)
            Button(action: onCreateGroup) {
                HStack(spacing: 12) {
                    Image(systemName: "folder")
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(.white)
                        .frame(width: 38, height: 38)
                        .background(
                            LinearGradient(colors: [Indigo21.brandRim, Indigo21.action], startPoint: .topLeading, endPoint: .bottomTrailing),
                            in: RoundedRectangle(cornerRadius: 12, style: .continuous)
                        )
                    VStack(alignment: .leading, spacing: 2) {
                        Text(kfTr("field.newGroup"))
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(Indigo21.ink)
                        Text(kfTr("field.newGroupSub"))
                            .font(.system(size: 13.5))
                            .foregroundStyle(Indigo21.sub)
                    }
                    Spacer()
                    Image(systemName: "chevron.right")
                        .font(.system(size: 12, weight: .bold))
                        .foregroundStyle(Indigo21.hint)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 15)
                .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                .shadow(color: Color.black.opacity(0.04), radius: 8, y: 2)
            }
            .buttonStyle(.plain)
            .padding(.top, 16)

            Spacer(minLength: 0)
        }
        .padding(.horizontal, Indigo21.gutter)
        .padding(.top, 22)
        .background(Indigo21.bg.ignoresSafeArea())
    }
}

struct CustomFieldEditorSheet: View {
    let originalField: ExtraField
    let fieldType: ExtraFieldType
    let isEditing: Bool
    let sections: [FieldSection]
    let originSectionIndex: Int
    let originFieldIndex: Int?

    @State var label: String
    @State var value: String
    @State var region: String
    @State var postal: String
    @State var targetSectionIndex: Int
    @State var moveIndex: Int
    @State private var revealSecret: Bool = false
    @State private var showSectionPicker: Bool = false
    @State private var showRemoveConfirm: Bool = false
    @State private var showCameraQR: Bool = false
    @State private var showScreenWindowQR: Bool = false
    @State private var showImageFileImporter: Bool = false
    @State private var otpStatusNote: String?
    @State private var errorToast: String?

    let onSave: (_ field: ExtraField, _ targetSection: Int, _ moveTo: Int?) -> Void
    let onCreateGroupInline: () -> Void
    let onDelete: (() -> Void)?
    @Environment(\.dismiss) private var dismiss

    init(
        field: ExtraField,
        isEditing: Bool,
        sections: [FieldSection],
        sectionIndex: Int,
        fieldIndex: Int?,
        onSave: @escaping (_ field: ExtraField, _ targetSection: Int, _ moveTo: Int?) -> Void,
        onCreateGroupInline: @escaping () -> Void,
        onDelete: (() -> Void)?
    ) {
        self.originalField = field
        self.fieldType = field.type
        self.isEditing = isEditing
        self.sections = sections
        self.originSectionIndex = sectionIndex
        self.originFieldIndex = fieldIndex
        _label = State(initialValue: field.label)
        _value = State(initialValue: field.value)
        _region = State(initialValue: field.region)
        _postal = State(initialValue: field.postal)
        _targetSectionIndex = State(initialValue: sectionIndex)
        _moveIndex = State(initialValue: fieldIndex ?? 0)
        self.onSave = onSave
        self.onCreateGroupInline = onCreateGroupInline
        self.onDelete = onDelete
    }

    private var targetSectionName: String {
        guard sections.indices.contains(targetSectionIndex) else { return kfTr("field.ungrouped") }
        let name = sections[targetSectionIndex].name
        return name.isEmpty ? kfTr("field.ungrouped") : name
    }

    var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()

            ScrollView {
                VStack(alignment: .leading, spacing: 15) {
                    // Header
                    HStack(spacing: 10) {
                        ExtraFieldIconBadge(type: fieldType, size: 35, cornerRadius: 11)
                        Text(fieldType.title)
                            .font(.system(size: 22, weight: .bold))
                            .foregroundStyle(Indigo21.ink)
                        Spacer()
                        Button { dismiss() } label: {
                            Image(systemName: "xmark")
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundStyle(Indigo21.sub)
                                .frame(width: 34, height: 34)
                                .background(Indigo21.tray, in: Circle())
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.top, 20)

                    // Main Field Inputs Card
                    GroupedCard {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(fieldType == .question ? kfTr("field.questionLabel") : kfTr("field.fieldName"))
                                .font(.system(size: 14))
                                .foregroundStyle(Indigo21.sub)
                            TextField(fieldType == .question ? "你小时候最喜欢哪本书？" : fieldType.title, text: $label)
                                .font(.system(size: 17))
                                .foregroundStyle(Indigo21.ink)
                        }
                        .padding(.horizontal, 17).padding(.vertical, 14)

                        InsetDivider()

                        fieldContentEditor
                    }

                    // Group Assignment Selector (`所属组`)
                    Button {
                        showSectionPicker = true
                    } label: {
                        HStack(spacing: 10) {
                            Image(systemName: "folder")
                                .font(.system(size: 17, weight: .medium))
                                .foregroundStyle(Indigo21.brand)
                            Text(kfTr("field.belongsToGroup"))
                                .font(.system(size: 16, weight: .medium))
                                .foregroundStyle(Indigo21.ink)
                            Spacer()
                            Text(targetSectionName)
                                .font(.system(size: 15))
                                .foregroundStyle(Indigo21.sub)
                            Image(systemName: "chevron.right")
                                .font(.system(size: 12, weight: .bold))
                                .foregroundStyle(Indigo21.hint)
                        }
                        .padding(.horizontal, 18)
                        .frame(minHeight: 58)
                        .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                        .shadow(color: Color.black.opacity(0.04), radius: 8, y: 2)
                    }
                    .buttonStyle(.plain)

                    if let tipText {
                        Text(tipText)
                            .font(.system(size: 14))
                            .foregroundStyle(Indigo21.sub)
                            .padding(.horizontal, 4)
                    }

                    // Ordering controls when editing within the same group
                    if isEditing, targetSectionIndex == originSectionIndex,
                       sections.indices.contains(originSectionIndex),
                       sections[originSectionIndex].fields.count > 1 {
                        let count = sections[originSectionIndex].fields.count
                        HStack(spacing: 8) {
                            Text("第 \(moveIndex + 1) / \(count) 项")
                                .font(.system(size: 13.5))
                                .foregroundStyle(Indigo21.sub)
                            Spacer()
                            if moveIndex > 0 {
                                Button {
                                    moveIndex -= 1
                                } label: {
                                    Label(kfTr("field.moveUp"), systemImage: "arrow.up")
                                        .font(.system(size: 14, weight: .medium))
                                        .foregroundStyle(Indigo21.brand)
                                        .padding(.horizontal, 13)
                                        .frame(height: 38)
                                        .background(Indigo21.tint, in: Capsule())
                                }
                                .buttonStyle(.plain)
                            }
                            if moveIndex < count - 1 {
                                Button {
                                    moveIndex += 1
                                } label: {
                                    Label(kfTr("field.moveDown"), systemImage: "arrow.down")
                                        .font(.system(size: 14, weight: .medium))
                                        .foregroundStyle(Indigo21.brand)
                                        .padding(.horizontal, 13)
                                        .frame(height: 38)
                                        .background(Indigo21.tint, in: Capsule())
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }

                    IndigoPrimaryButton(isEditing ? kfTr("app.done") : "\(kfTr("app.add")) \(fieldType.title)") {
                        commitField()
                    }
                    .padding(.top, 10)

                    if isEditing, onDelete != nil {
                        Button(kfTr("field.removeField")) {
                            showRemoveConfirm = true
                        }
                        .font(.system(size: 16, weight: .medium))
                        .foregroundStyle(Indigo21.danger)
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.bottom, 30)
            }

            if let errorToast {
                DesignToastBanner(errorToast).padding(.bottom, 20)
            }
        }
        .confirmationDialog("移除字段？", isPresented: $showRemoveConfirm, titleVisibility: .visible) {
            Button("移除字段", role: .destructive) {
                onDelete?()
                dismiss()
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("保存账号后将移除「\(label)」。")
        }
        .sheet(isPresented: $showSectionPicker) {
            SectionChooserSheet(
                sections: sections,
                selectedIndex: $targetSectionIndex,
                onCreateGroup: {
                    showSectionPicker = false
                    onCreateGroupInline()
                }
            )
            .presentationDetents([.medium])
            .presentationDragIndicator(.visible)
        }
        #if os(iOS)
        .fullScreenCover(isPresented: $showCameraQR) {
            IOSCameraQRScannerSheet { outcome in
                applyImportedOTP(outcome)
            }
        }
        .sheet(isPresented: $showScreenWindowQR) {
            IOSScreenWindowQRScannerSheet { outcome in
                applyImportedOTP(outcome)
            }
            .presentationDetents([.large])
            .presentationDragIndicator(.visible)
        }
        #endif
        .fileImporter(isPresented: $showImageFileImporter, allowedContentTypes: [.image]) { result in
            switch result {
            case let .success(url):
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                if let data = try? Data(contentsOf: url),
                   let parsed = AppleQRImageDecoder.decodeOTP(fromImageData: data) {
                    applyImportedOTP(OTPImportOutcome(config: parsed, sourceDescription: kfTr("otp.srcImageFile")))
                } else {
                    showError(kfTr("otp.errNoQrInImage"))
                }
            case .failure:
                break
            }
        }
    }

    @ViewBuilder
    private var fieldContentEditor: some View {
        switch fieldType {
        case .question, .password:
            let noun = fieldType == .question ? "答案" : "密码"
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(noun).font(.system(size: 14)).foregroundStyle(Indigo21.sub)
                    if revealSecret {
                        TextField("输入\(noun)", text: $value)
                            .font(.system(size: 16, design: .monospaced))
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            #endif
                    } else {
                        SecureField("输入\(noun)", text: $value)
                            .font(.system(size: 17))
                    }
                }
                Button { revealSecret.toggle() } label: {
                    Image(systemName: revealSecret ? "eye.slash" : "eye")
                        .font(.system(size: 18))
                        .foregroundStyle(Indigo21.sub)
                        .frame(width: 36, height: 36)
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 17).padding(.vertical, 13)

            InsetDivider()

            Button {
                if fieldType == .question {
                    value = (try? RustCryptoCore.generatePassphrase(wordCount: 4)) ?? "amber-cedar-fold-42!"
                } else {
                    value = (try? RustCryptoCore.generatePassword(length: 20, includeSymbols: true)) ?? "kF9!mQ4#vX2@pL8&rT5^"
                }
                revealSecret = true
            } label: {
                HStack(spacing: 7) {
                    Image(systemName: "dice")
                    Text("生成随机\(noun)")
                    Spacer()
                }
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(Indigo21.brand)
                .padding(.horizontal, 17)
                .frame(minHeight: 50)
            }
            .buttonStyle(.plain)

        case .otp:
            VStack(alignment: .leading, spacing: 6) {
                Text(kfTr("otp.base32Label")).font(.system(size: 14)).foregroundStyle(Indigo21.sub)
                TextField(kfTr("otp.fieldPlaceholder"), text: $value)
                    .font(.system(size: 15, design: .monospaced))
                    #if os(iOS)
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
                    #endif
                if let parsed = OTPAuthParser.parseSingleImport(value),
                   let live = try? RustCryptoCore.computeTotp(
                       base32Secret: parsed.storedValue,
                       period: parsed.period,
                       useSha256: parsed.useSha256
                   ) {
                    Text(kfTr("otp.liveValid", ["code": live.formatted, "seconds": "\(live.remainingSeconds)"]))
                        .font(.system(size: 13, weight: .semibold, design: .monospaced))
                        .foregroundStyle(Indigo21.ok)
                        .padding(.top, 2)
                } else if let otpStatusNote {
                    Text(otpStatusNote)
                        .font(.system(size: 13))
                        .foregroundStyle(Indigo21.brand)
                }
            }
            .padding(.horizontal, 17).padding(.vertical, 14)

            InsetDivider()

            #if os(iOS)
            HStack(spacing: 8) {
                otpActionChip(icon: "qrcode.viewfinder", title: kfTr("otp.scanCamera")) {
                    showCameraQR = true
                }
                otpActionChip(icon: "doc.on.clipboard", title: kfTr("otp.readClipboardShort")) {
                    importOTPFromClipboard()
                }
                otpActionChip(icon: "qrcode.viewfinder", title: kfTr("otp.screenWindowQr")) {
                    showScreenWindowQR = true
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            #else
            HStack(spacing: 8) {
                otpActionChip(icon: "doc.on.clipboard", title: kfTr("otp.readClipboard")) {
                    importOTPFromClipboard()
                }
                otpActionChip(icon: "photo", title: kfTr("otp.importImageFile")) {
                    showImageFileImporter = true
                }
                otpActionChip(icon: "rectangle.dashed.badge.record", title: kfTr("otp.captureScreenMac")) {
                    Task {
                        let res = await OTPClipboardImporter.captureScreenWindowQR()
                        switch res {
                        case let .success(outcome):
                            applyImportedOTP(outcome)
                        case let .failure(err):
                            if case .cancelled = err { return }
                            showError(err.localizedDescription)
                        }
                    }
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            #endif

        case .address:
            VStack(alignment: .leading, spacing: 4) {
                Text("国家或地区、省市").font(.system(size: 14)).foregroundStyle(Indigo21.sub)
                TextField("例如，新加坡", text: $region).font(.system(size: 17))
            }
            .padding(.horizontal, 17).padding(.vertical, 13)
            InsetDivider()
            VStack(alignment: .leading, spacing: 4) {
                Text("详细地址").font(.system(size: 14)).foregroundStyle(Indigo21.sub)
                TextField("街道、门牌或房间号", text: $value).font(.system(size: 17))
            }
            .padding(.horizontal, 17).padding(.vertical, 13)
            InsetDivider()
            VStack(alignment: .leading, spacing: 4) {
                Text("邮政编码").font(.system(size: 14)).foregroundStyle(Indigo21.sub)
                TextField("可选", text: $postal).font(.system(size: 17))
            }
            .padding(.horizontal, 17).padding(.vertical, 13)

        case .text:
            VStack(alignment: .leading, spacing: 4) {
                Text("内容").font(.system(size: 14)).foregroundStyle(Indigo21.sub)
                TextField("输入文本", text: $value, axis: .vertical)
                    .lineLimit(3...6)
                    .font(.system(size: 16))
            }
            .padding(.horizontal, 17).padding(.vertical, 14)

        case .url, .email, .tel:
            let placeholder: String = switch fieldType {
            case .url: "https://example.com"
            case .email: "name@example.com"
            default: "输入电话号码"
            }
            VStack(alignment: .leading, spacing: 4) {
                Text(fieldType.title).font(.system(size: 14)).foregroundStyle(Indigo21.sub)
                TextField(placeholder, text: $value)
                    .font(.system(size: 16))
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    #endif
            }
            .padding(.horizontal, 17).padding(.vertical, 14)
        }
    }

    private var tipText: String? {
        switch fieldType {
        case .question: return "答案在详情中默认隐藏，点眼睛图标可查看。"
        case .password: return "密码在详情中默认隐藏，点眼睛图标可查看。"
        case .otp: return "保存后，可在记录详情里查看自动更新的验证码。"
        case .url: return "这里只保存网址，不会改变自动填充匹配的域名。"
        default: return nil
        }
    }

    private func otpActionChip(icon: String, title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: icon)
                    .font(.system(size: 13, weight: .semibold))
                Text(title)
                    .font(.system(size: 13, weight: .semibold))
                    .lineLimit(1)
            }
            .foregroundStyle(Indigo21.brand)
            .frame(maxWidth: .infinity, minHeight: 40)
            .padding(.horizontal, 8)
            .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    private func importOTPFromClipboard() {
        switch OTPClipboardImporter.importFromClipboard() {
        case let .success(outcome):
            applyImportedOTP(outcome)
        case let .failure(err):
            showError(err.localizedDescription)
        }
    }

    private func applyImportedOTP(_ outcome: OTPImportOutcome) {
        value = outcome.config.storedValue
        if label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            label = kfTr("otp.labelDefault")
        }
        otpStatusNote = kfTr("otp.importedNoPreview", ["source": outcome.sourceDescription])
    }

    private func commitField() {
        let cleanLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
        let unchangedURL = isEditing && fieldType == .url && value.utf8.elementsEqual(originalField.value.utf8)
        var cleanVal = unchangedURL ? originalField.value : originalField.editedValue(value)
        // The name is optional: a field left unnamed takes the name of its type.
        let resolvedLabel = cleanLabel.isEmpty ? fieldType.title : cleanLabel
        guard !cleanVal.isEmpty else {
            showError("请填写字段内容")
            return
        }
        if fieldType == .url, !unchangedURL,
           !RustMigrationCore.acceptsURLEdit(for: originalField, value: cleanVal) {
            showError(kfTr("field.invalidURL"))
            return
        }
        if fieldType == .otp {
            guard let parsed = OTPAuthParser.parseSingleImport(cleanVal) else {
                showError(kfTr("otp.invalidFormat"))
                return
            }
            cleanVal = parsed.storedValue
        }

        let built = originalField.updating(
            label: resolvedLabel,
            value: cleanVal,
            region: region.trimmingCharacters(in: .whitespacesAndNewlines),
            postal: postal.trimmingCharacters(in: .whitespacesAndNewlines)
        )
        onSave(built, targetSectionIndex, isEditing && targetSectionIndex == originSectionIndex ? moveIndex : nil)
        dismiss()
    }

    private func showError(_ msg: String) {
        withAnimation { errorToast = msg }
        Task {
            try? await Task.sleep(for: .seconds(2.3))
            withAnimation { if errorToast == msg { errorToast = nil } }
        }
    }
}

private struct SectionChooserSheet: View {
    let sections: [FieldSection]
    @Binding var selectedIndex: Int
    let onCreateGroup: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("选择所属组")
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
                ForEach(Array(sections.enumerated()), id: \.element.id) { idx, part in
                    if idx > 0 { InsetDivider() }
                    Button {
                        selectedIndex = idx
                        dismiss()
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "folder")
                                .font(.system(size: 17))
                                .foregroundStyle(Indigo21.brand)
                            Text(part.isUngrouped ? "未分组" : part.name)
                                .font(.system(size: 16, weight: .medium))
                                .foregroundStyle(Indigo21.ink)
                            Spacer()
                            if selectedIndex == idx {
                                Image(systemName: "checkmark")
                                    .font(.system(size: 16, weight: .semibold))
                                    .foregroundStyle(Indigo21.brand)
                            }
                        }
                        .padding(.horizontal, 16)
                        .frame(minHeight: 54)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }

            Button {
                onCreateGroup()
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "plus")
                    Text("新建组")
                }
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(Indigo21.brand)
                .frame(maxWidth: .infinity, minHeight: 44)
            }
            .buttonStyle(.plain)

            Spacer(minLength: 0)
        }
        .padding(.horizontal, Indigo21.gutter)
        .padding(.top, 20)
        .background(Indigo21.bg.ignoresSafeArea())
    }
}

struct GroupEditorSheet: View {
    let existingSections: [FieldSection]
    let editingIndex: Int?
    @State var groupName: String
    @State var moveIndex: Int
    @State private var showDissolveConfirm: Bool = false
    @State private var errorToast: String?

    let onCommit: (_ name: String, _ moveTo: Int?) -> Void
    let onDissolve: (() -> Void)?
    @Environment(\.dismiss) private var dismiss

    private let suggestions = ["账号恢复", "联系方式", "项目资料"]

    init(
        existingSections: [FieldSection],
        editingIndex: Int?,
        onCommit: @escaping (_ name: String, _ moveTo: Int?) -> Void,
        onDissolve: (() -> Void)?
    ) {
        self.existingSections = existingSections
        self.editingIndex = editingIndex
        let initialName = editingIndex.flatMap { existingSections.indices.contains($0) ? existingSections[$0].name : nil } ?? ""
        _groupName = State(initialValue: initialName)
        _moveIndex = State(initialValue: editingIndex ?? existingSections.count)
        self.onCommit = onCommit
        self.onDissolve = onDissolve
    }

    var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()
            VStack(alignment: .leading, spacing: 15) {
                HStack {
                    Text(editingIndex == nil ? "新建组" : "编辑组")
                        .font(.system(size: 21, weight: .bold))
                        .foregroundStyle(Indigo21.ink)
                    Spacer()
                    Button { dismiss() } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(Indigo21.sub)
                            .frame(width: 34, height: 34)
                            .background(Indigo21.tray, in: Circle())
                    }
                    .buttonStyle(.plain)
                }

                GroupedCard {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("组名").font(.system(size: 14)).foregroundStyle(Indigo21.sub)
                        TextField("例如，账号恢复", text: $groupName)
                            .font(.system(size: 17))
                            .foregroundStyle(Indigo21.ink)
                    }
                    .padding(.horizontal, 17).padding(.vertical, 14)
                }

                if editingIndex == nil {
                    let available = suggestions.filter { s in !existingSections.contains(where: { $0.name == s }) }
                    if !available.isEmpty {
                        HStack(spacing: 8) {
                            ForEach(available, id: \.self) { idea in
                                Button(idea) {
                                    groupName = idea
                                }
                                .font(.system(size: 14, weight: .medium))
                                .foregroundStyle(Indigo21.brand)
                                .padding(.horizontal, 13)
                                .frame(height: 38)
                                .background(Indigo21.tint, in: Capsule())
                                .buttonStyle(.plain)
                            }
                        }
                    }
                } else if existingSections.count > 2 {
                    let namedCount = existingSections.count - 1
                    HStack(spacing: 8) {
                        Text("第 \(moveIndex) / \(namedCount) 项")
                            .font(.system(size: 13.5))
                            .foregroundStyle(Indigo21.sub)
                        Spacer()
                        if moveIndex > 1 {
                            Button { moveIndex -= 1 } label: {
                                Label("上移组", systemImage: "arrow.up")
                                    .font(.system(size: 14, weight: .medium))
                                    .foregroundStyle(Indigo21.brand)
                                    .padding(.horizontal, 13).frame(height: 38)
                                    .background(Indigo21.tint, in: Capsule())
                            }
                            .buttonStyle(.plain)
                        }
                        if moveIndex < existingSections.count - 1 {
                            Button { moveIndex += 1 } label: {
                                Label("下移组", systemImage: "arrow.down")
                                    .font(.system(size: 14, weight: .medium))
                                    .foregroundStyle(Indigo21.brand)
                                    .padding(.horizontal, 13).frame(height: 38)
                                    .background(Indigo21.tint, in: Capsule())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                Text("组只用于整理当前账号的字段。")
                    .font(.system(size: 14))
                    .foregroundStyle(Indigo21.sub)
                    .padding(.horizontal, 4)

                IndigoPrimaryButton(editingIndex == nil ? "创建组" : "完成") {
                    let clean = groupName.trimmingCharacters(in: .whitespacesAndNewlines)
                    if clean.isEmpty {
                        showError("请输入组名")
                        return
                    }
                    if clean == "未分组" || existingSections.enumerated().contains(where: { $0.offset != editingIndex && $0.element.name == clean }) {
                        showError("请使用不同的组名")
                        return
                    }
                    onCommit(clean, editingIndex != nil ? moveIndex : nil)
                    dismiss()
                }
                .padding(.top, 8)

                if editingIndex != nil, onDissolve != nil {
                    Button("解散组") {
                        showDissolveConfirm = true
                    }
                    .font(.system(size: 16, weight: .medium))
                    .foregroundStyle(Indigo21.danger)
                    .frame(maxWidth: .infinity, minHeight: 44)
                    .buttonStyle(.plain)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, Indigo21.gutter)
            .padding(.top, 22)

            if let errorToast {
                DesignToastBanner(errorToast).padding(.bottom, 20)
            }
        }
        .confirmationDialog("解散这个组？", isPresented: $showDissolveConfirm, titleVisibility: .visible) {
            Button("解散组并保留字段", role: .destructive) {
                onDissolve?()
                dismiss()
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("组内的字段将移到「未分组」，内容会保留。")
        }
    }

    private func showError(_ msg: String) {
        withAnimation { errorToast = msg }
        Task {
            try? await Task.sleep(for: .seconds(2.2))
            withAnimation { if errorToast == msg { errorToast = nil } }
        }
    }
}
