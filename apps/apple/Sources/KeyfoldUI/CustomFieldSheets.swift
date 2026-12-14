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
            KFSheetHeader(kfTr("field.addMore"), subtitle: kfTr("field.addTo", ["name": contextName]), onClose: { dismiss() })
                .padding(.bottom, KFSpace.s20)

            // 2-column 8-type grid (`type-grid`)
            LazyVGrid(columns: [GridItem(.flexible(), spacing: KFSpace.s12), GridItem(.flexible(), spacing: KFSpace.s12)], spacing: KFSpace.s12) {
                ForEach(ExtraFieldType.allCases, id: \.self) { type in
                    Button {
                        onPickType(type)
                    } label: {
                        HStack(spacing: KFSpace.s12) {
                            ExtraFieldIconBadge(type: type, size: KFSize.logoMd)
                            Text(type.title)
                                .font(.kf(.body, weight: .medium))
                                .foregroundStyle(Indigo21.ink)
                                .lineLimit(1)
                            Spacer(minLength: 0)
                        }
                        .padding(.horizontal, KFSpace.s12)
                        .frame(minHeight: KFSize.listRowMin)
                        .background(Indigo21.card, in: RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous).strokeBorder(Indigo21.line, lineWidth: KFSize.hairline))
                        .kfShadow(.e1)
                    }
                    .buttonStyle(.plain)
                }
            }

            // New Group button (`new-section`)
            Button(action: onCreateGroup) {
                HStack(spacing: KFSpace.s12) {
                    Image(systemName: "folder")
                        .font(.system(size: KFSize.iconMd, weight: .semibold))
                        .foregroundStyle(Indigo21.onAction)
                        .frame(width: KFSize.logoMd, height: KFSize.logoMd)
                        .background(
                            LinearGradient(colors: [Indigo21.brandRim, Indigo21.action], startPoint: .topLeading, endPoint: .bottomTrailing),
                            in: RoundedRectangle(cornerRadius: KFRadius.logo(KFSize.logoMd), style: .continuous)
                        )
                    VStack(alignment: .leading, spacing: KFSpace.s2) {
                        Text(kfTr("field.newGroup"))
                            .font(.kf(.headline))
                            .foregroundStyle(Indigo21.ink)
                        Text(kfTr("field.newGroupSub"))
                            .font(.kf(.footnote))
                            .foregroundStyle(Indigo21.sub)
                    }
                    Spacer()
                    Image(systemName: "chevron.right")
                        .font(.kf(.footnote, weight: .semibold))
                        .foregroundStyle(Indigo21.hint)
                }
                .padding(.horizontal, KFLayout.rowPaddingH)
                .padding(.vertical, KFLayout.rowPaddingV)
                .frame(minHeight: KFSize.listRowMin)
                .background(Indigo21.card, in: RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous).strokeBorder(Indigo21.line, lineWidth: KFSize.hairline))
                .kfShadow(.e1)
            }
            .buttonStyle(KFPressStyle())
            .padding(.top, KFLayout.stackGap)

            Spacer(minLength: 0)
        }
        .padding(.horizontal, KFLayout.gutter)
        .padding(.top, KFSpace.s20)
        .background(Indigo21.bg.ignoresSafeArea())
    }
}

struct CustomFieldEditorSheet: View {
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
                VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                    // Header
                    HStack(spacing: KFSpace.s12) {
                        ExtraFieldIconBadge(type: fieldType, size: KFSize.logoSm)
                        Text(fieldType.title)
                            .kfText(.section)
                            .foregroundStyle(Indigo21.ink)
                        Spacer()
                        KFCloseButton { dismiss() }
                    }
                    .padding(.top, KFSpace.s20)

                    // Main Field Inputs Card
                    GroupedCard {
                        VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                            KFFieldLabel(fieldType == .question ? kfTr("field.questionLabel") : kfTr("field.fieldName"))
                            TextField(fieldType == .question ? "你小时候最喜欢哪本书？" : "给这个字段取个名字", text: $label)
                                .font(.kf(.body))
                                .foregroundStyle(Indigo21.ink)
                        }
                        .padding(.horizontal, KFLayout.rowPaddingH).padding(.vertical, KFLayout.rowPaddingV)

                        InsetDivider()

                        fieldContentEditor
                    }

                    // Group Assignment Selector (`所属组`)
                    Button {
                        showSectionPicker = true
                    } label: {
                        HStack(spacing: KFSpace.s12) {
                            Image(systemName: "folder")
                                .font(.system(size: KFSize.iconMd, weight: .medium))
                                .foregroundStyle(Indigo21.brand)
                                .frame(width: KFSize.iconLg)
                            Text(kfTr("field.belongsToGroup"))
                                .font(.kf(.body, weight: .medium))
                                .foregroundStyle(Indigo21.ink)
                            Spacer()
                            Text(targetSectionName)
                                .font(.kf(.callout))
                                .foregroundStyle(Indigo21.sub)
                            Image(systemName: "chevron.right")
                                .font(.kf(.footnote, weight: .semibold))
                                .foregroundStyle(Indigo21.hint)
                        }
                        .padding(.horizontal, KFLayout.rowPaddingH)
                        .frame(minHeight: KFSize.controlLg)
                        .background(Indigo21.card, in: RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous).strokeBorder(Indigo21.line, lineWidth: KFSize.hairline))
                        .kfShadow(.e1)
                    }
                    .buttonStyle(KFPressStyle())

                    if let tipText {
                        Text(tipText)
                            .kfText(.footnote)
                            .foregroundStyle(Indigo21.sub)
                            .padding(.horizontal, KFSpace.s4)
                    }

                    // Ordering controls when editing within the same group
                    if isEditing, targetSectionIndex == originSectionIndex,
                       sections.indices.contains(originSectionIndex),
                       sections[originSectionIndex].fields.count > 1 {
                        let count = sections[originSectionIndex].fields.count
                        HStack(spacing: KFSpace.s8) {
                            Text("第 \(moveIndex + 1) / \(count) 项")
                                .font(.kf(.footnote))
                                .foregroundStyle(Indigo21.sub)
                            Spacer()
                            if moveIndex > 0 {
                                Button {
                                    moveIndex -= 1
                                } label: {
                                    Label(kfTr("field.moveUp"), systemImage: "arrow.up")
                                        .font(.kf(.callout, weight: .medium))
                                        .foregroundStyle(Indigo21.brand)
                                        .padding(.horizontal, KFSpace.s12)
                                        .frame(height: KFSize.controlSm)
                                        .background(Indigo21.tint, in: Capsule())
                                }
                                .buttonStyle(.plain)
                            }
                            if moveIndex < count - 1 {
                                Button {
                                    moveIndex += 1
                                } label: {
                                    Label(kfTr("field.moveDown"), systemImage: "arrow.down")
                                        .font(.kf(.callout, weight: .medium))
                                        .foregroundStyle(Indigo21.brand)
                                        .padding(.horizontal, KFSpace.s12)
                                        .frame(height: KFSize.controlSm)
                                        .background(Indigo21.tint, in: Capsule())
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }

                    IndigoPrimaryButton(isEditing ? kfTr("app.done") : "\(kfTr("app.add")) \(fieldType.title)") {
                        commitField()
                    }
                    .padding(.top, KFSpace.s8)

                    if isEditing, onDelete != nil {
                        KFTextButton(kfTr("field.removeField"), tone: .danger, style: .body) {
                            showRemoveConfirm = true
                        }
                        .frame(maxWidth: .infinity, minHeight: KFSize.controlMd)
                    }
                }
                .padding(.horizontal, KFLayout.gutter)
                .padding(.bottom, KFSpace.s32)
            }

            if let errorToast {
                DesignToastBanner(errorToast).padding(.bottom, KFSpace.s20)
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
                VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                    KFFieldLabel(noun)
                    if revealSecret {
                        TextField("输入\(noun)", text: $value)
                            .font(.kf(.code))
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            #endif
                    } else {
                        SecureField("输入\(noun)", text: $value)
                            .font(.kf(.body))
                    }
                }
                Button { revealSecret.toggle() } label: {
                    Image(systemName: revealSecret ? "eye.slash" : "eye")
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
                if fieldType == .question {
                    value = (try? RustCryptoCore.generatePassphrase(wordCount: 4)) ?? "amber-cedar-fold-42!"
                } else {
                    value = (try? RustCryptoCore.generatePassword(length: 20, includeSymbols: true)) ?? "kF9!mQ4#vX2@pL8&rT5^"
                }
                revealSecret = true
            } label: {
                HStack(spacing: KFSpace.s8) {
                    Image(systemName: "sparkles")
                        .font(.system(size: KFSize.iconSm, weight: .semibold))
                    Text("生成随机\(noun)")
                        .font(.kf(.body, weight: .semibold))
                    Spacer()
                }
                .foregroundStyle(Indigo21.brand)
                .padding(.horizontal, KFLayout.rowPaddingH)
                .frame(minHeight: KFSize.controlLg)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

        case .otp:
            VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                KFFieldLabel(kfTr("otp.base32Label"))
                TextField(kfTr("otp.fieldPlaceholder"), text: $value)
                    .font(.kf(.code))
                    #if os(iOS)
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
                    #endif
                if let parsed = OTPAuthParser.parse(value),
                   let live = try? RustCryptoCore.computeTotp(
                       base32Secret: parsed.secret,
                       period: parsed.period,
                       useSha256: parsed.useSha256
                   ) {
                    Text(kfTr("otp.liveValid", ["code": live.formatted, "seconds": "\(live.remainingSeconds)"]))
                        .font(.kf(.footnote, weight: .semibold).monospaced())
                        .foregroundStyle(Indigo21.ok)
                        .padding(.top, KFSpace.s2)
                } else if let otpStatusNote {
                    Text(otpStatusNote)
                        .font(.kf(.footnote))
                        .foregroundStyle(Indigo21.brand)
                }
            }
            .padding(.horizontal, KFLayout.rowPaddingH).padding(.vertical, KFLayout.rowPaddingV)

            InsetDivider()

            #if os(iOS)
            HStack(spacing: KFSpace.s8) {
                otpActionChip(icon: "qrcode.viewfinder", title: kfTr("otp.scanCamera")) {
                    showCameraQR = true
                }
                otpActionChip(icon: "doc.on.clipboard", title: kfTr("otp.readClipboardShort")) {
                    importOTPFromClipboard()
                }
                otpActionChip(icon: "rectangle.inset.filled.and.person.filled", title: kfTr("otp.screenWindowQr")) {
                    showScreenWindowQR = true
                }
            }
            .padding(.horizontal, KFLayout.rowPaddingH)
            .padding(.vertical, KFLayout.rowPaddingV + KFSpace.s4)
            #else
            HStack(spacing: KFSpace.s8) {
                otpActionChip(icon: "doc.on.clipboard", title: kfTr("otp.readClipboard")) {
                    importOTPFromClipboard()
                }
                otpActionChip(icon: "photo", title: kfTr("otp.importImageFile")) {
                    showImageFileImporter = true
                }
                otpActionChip(icon: "viewfinder.rectangular", title: kfTr("otp.captureScreenMac")) {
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
            .padding(.horizontal, KFLayout.rowPaddingH)
            .padding(.vertical, KFLayout.rowPaddingV + KFSpace.s4)
            #endif

        case .address:
            VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                KFFieldLabel("国家或地区、省市")
                TextField("例如，新加坡", text: $region).font(.kf(.body))
            }
            .padding(.horizontal, KFLayout.rowPaddingH).padding(.vertical, KFLayout.rowPaddingV)
            InsetDivider()
            VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                KFFieldLabel("详细地址")
                TextField("街道、门牌或房间号", text: $value).font(.kf(.body))
            }
            .padding(.horizontal, KFLayout.rowPaddingH).padding(.vertical, KFLayout.rowPaddingV)
            InsetDivider()
            VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                KFFieldLabel("邮政编码")
                TextField("可选", text: $postal).font(.kf(.body))
            }
            .padding(.horizontal, KFLayout.rowPaddingH).padding(.vertical, KFLayout.rowPaddingV)

        case .text:
            VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                KFFieldLabel("内容")
                TextField("输入文本", text: $value, axis: .vertical)
                    .lineLimit(3...6)
                    .font(.kf(.body))
            }
            .padding(.horizontal, KFLayout.rowPaddingH).padding(.vertical, KFLayout.rowPaddingV)

        case .url, .email, .tel:
            let placeholder: String = switch fieldType {
            case .url: "https://example.com"
            case .email: "name@example.com"
            default: "输入电话号码"
            }
            VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                KFFieldLabel(fieldType.title)
                TextField(placeholder, text: $value)
                    .font(.kf(.body))
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    #endif
            }
            .padding(.horizontal, KFLayout.rowPaddingH).padding(.vertical, KFLayout.rowPaddingV)
        }
    }

    private var tipText: String? {
        switch fieldType {
        case .question: return "答案在详情中默认隐藏，点眼睛图标可查看。"
        case .password: return "密码在详情中默认隐藏，点眼睛图标可查看。"
        case .otp: return "详情中将每 30 秒通过 Rust 核心离线计算六位验证码。"
        case .url: return "这里只保存网址，不会改变自动填充匹配的域名。"
        default: return nil
        }
    }

    private func otpActionChip(icon: String, title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: KFSpace.s4) {
                Image(systemName: icon)
                    .font(.kf(.footnote, weight: .semibold))
                Text(title)
                    .font(.kf(.footnote, weight: .semibold))
                    .lineLimit(1)
            }
            .foregroundStyle(Indigo21.brand)
            .frame(maxWidth: .infinity, minHeight: KFSize.controlMd)
            .padding(.horizontal, KFSpace.s8)
            .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous))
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
        value = outcome.config.secret
        if label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            label = kfTr("otp.labelDefault")
        }
        otpStatusNote = kfTr("otp.importedNoPreview", ["source": outcome.sourceDescription])
    }

    private func commitField() {
        let cleanLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
        var cleanVal = fieldType.isSecret ? value : value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanLabel.isEmpty else {
            showError(fieldType == .question ? "请输入安全问题" : "请填写字段名称")
            return
        }
        guard !cleanVal.isEmpty else {
            showError("请填写字段内容")
            return
        }
        if fieldType == .url, !(cleanVal.lowercased().hasPrefix("http://") || cleanVal.lowercased().hasPrefix("https://")) {
            showError("请填写以 http 或 https 开头的完整网址")
            return
        }
        if fieldType == .otp {
            guard let parsed = OTPAuthParser.parse(cleanVal) else {
                showError(kfTr("otp.invalidFormat"))
                return
            }
            cleanVal = parsed.secret
        }

        let built = ExtraField(
            type: fieldType,
            label: cleanLabel,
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
        VStack(alignment: .leading, spacing: KFLayout.stackGap) {
            KFSheetHeader("选择所属组", onClose: { dismiss() })
                .padding(.bottom, KFSpace.s4)

            GroupedCard {
                ForEach(Array(sections.enumerated()), id: \.element.id) { idx, part in
                    if idx > 0 { InsetDivider() }
                    Button {
                        selectedIndex = idx
                        dismiss()
                    } label: {
                        HStack(spacing: KFSpace.s12) {
                            Image(systemName: "folder")
                                .font(.system(size: KFSize.iconMd))
                                .foregroundStyle(Indigo21.brand)
                                .frame(width: KFSize.iconLg)
                            Text(part.isUngrouped ? "未分组" : part.name)
                                .font(.kf(.body, weight: .medium))
                                .foregroundStyle(Indigo21.ink)
                            Spacer()
                            if selectedIndex == idx {
                                Image(systemName: "checkmark")
                                    .font(.kf(.body, weight: .semibold))
                                    .foregroundStyle(Indigo21.brand)
                            }
                        }
                        .padding(.horizontal, KFLayout.rowPaddingH)
                        .frame(minHeight: KFSize.controlLg)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }

            KFTextButton("新建组", systemImage: "plus", style: .body) {
                onCreateGroup()
            }
            .frame(maxWidth: .infinity, minHeight: KFSize.controlMd)

            Spacer(minLength: 0)
        }
        .padding(.horizontal, KFLayout.gutter)
        .padding(.top, KFSpace.s20)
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
            VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                KFSheetHeader(editingIndex == nil ? "新建组" : "编辑组", onClose: { dismiss() })
                    .padding(.bottom, KFSpace.s4)

                GroupedCard {
                    VStack(alignment: .leading, spacing: KFLayout.fieldGap) {
                        KFFieldLabel("组名")
                        TextField("例如，账号恢复", text: $groupName)
                            .font(.kf(.body))
                            .foregroundStyle(Indigo21.ink)
                    }
                    .padding(.horizontal, KFLayout.rowPaddingH).padding(.vertical, KFLayout.rowPaddingV)
                }

                if editingIndex == nil {
                    let available = suggestions.filter { s in !existingSections.contains(where: { $0.name == s }) }
                    if !available.isEmpty {
                        HStack(spacing: KFSpace.s8) {
                            ForEach(available, id: \.self) { idea in
                                Button(idea) {
                                    groupName = idea
                                }
                                .font(.kf(.callout, weight: .medium))
                                .foregroundStyle(Indigo21.brand)
                                .padding(.horizontal, KFSpace.s12)
                                .frame(height: KFSize.controlSm)
                                .background(Indigo21.tint, in: Capsule())
                                .buttonStyle(.plain)
                            }
                        }
                    }
                } else if existingSections.count > 2 {
                    let namedCount = existingSections.count - 1
                    HStack(spacing: KFSpace.s8) {
                        Text("第 \(moveIndex) / \(namedCount) 项")
                            .font(.kf(.footnote))
                            .foregroundStyle(Indigo21.sub)
                        Spacer()
                        if moveIndex > 1 {
                            Button { moveIndex -= 1 } label: {
                                Label("上移组", systemImage: "arrow.up")
                                    .font(.kf(.callout, weight: .medium))
                                    .foregroundStyle(Indigo21.brand)
                                    .padding(.horizontal, KFSpace.s12).frame(height: KFSize.controlSm)
                                    .background(Indigo21.tint, in: Capsule())
                            }
                            .buttonStyle(.plain)
                        }
                        if moveIndex < existingSections.count - 1 {
                            Button { moveIndex += 1 } label: {
                                Label("下移组", systemImage: "arrow.down")
                                    .font(.kf(.callout, weight: .medium))
                                    .foregroundStyle(Indigo21.brand)
                                    .padding(.horizontal, KFSpace.s12).frame(height: KFSize.controlSm)
                                    .background(Indigo21.tint, in: Capsule())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                Text("组只用于整理当前账号的字段。")
                    .kfText(.footnote)
                    .foregroundStyle(Indigo21.sub)
                    .padding(.horizontal, KFSpace.s4)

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
                .padding(.top, KFSpace.s8)

                if editingIndex != nil, onDissolve != nil {
                    KFTextButton("解散组", tone: .danger, style: .body) {
                        showDissolveConfirm = true
                    }
                    .frame(maxWidth: .infinity, minHeight: KFSize.controlMd)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, KFLayout.gutter)
            .padding(.top, KFSpace.s20)

            if let errorToast {
                DesignToastBanner(errorToast).padding(.bottom, KFSpace.s20)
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
