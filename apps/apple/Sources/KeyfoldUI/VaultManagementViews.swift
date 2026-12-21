import KeyfoldCore
import SwiftUI

public extension VaultColor {
    var swiftUIColor: Color {
        Color(hex: hex)
    }
}

/// Compact colored vault emblem (icon inside tinted rounded badge).
public struct VaultIconBadge: View {
    public let icon: VaultIcon
    public let color: VaultColor
    public var size: CGFloat = 28

    public init(icon: VaultIcon, color: VaultColor, size: CGFloat = 28) {
        self.icon = icon
        self.color = color
        self.size = size
    }

    public var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.30, style: .continuous)
                .fill(color.swiftUIColor.opacity(0.16))
            Image(systemName: icon.sfSymbol)
                .font(.system(size: size * 0.46, weight: .semibold))
                .foregroundStyle(color.swiftUIColor)
        }
        .frame(width: size, height: size)
    }
}

/// Compact pill displaying a vault's colored icon + name.
public struct VaultPillBadge: View {
    public let vault: VaultRecord

    public init(vault: VaultRecord) {
        self.vault = vault
    }

    public var body: some View {
        HStack(spacing: 5) {
            Image(systemName: vault.icon.sfSymbol)
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundStyle(vault.color.swiftUIColor)
            Text(vault.name)
                .font(.system(size: 11.5, weight: .semibold))
                .foregroundStyle(Indigo21.ink)
                .lineLimit(1)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3.5)
        .background(vault.color.swiftUIColor.opacity(0.12), in: Capsule())
        .overlay(Capsule().stroke(vault.color.swiftUIColor.opacity(0.24), lineWidth: 0.6))
    }
}

/// Create or Edit Vault Sheet shared across macOS and iOS.
public struct VaultEditorSheet: View {
    @ObservedObject var vault: VaultController
    public let editingVault: VaultRecord?
    public let onSaved: (VaultRecord) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var icon: VaultIcon
    @State private var color: VaultColor
    @State private var notes: String
    @State private var makeDefault: Bool
    @State private var errorMessage: String?

    public init(
        vault: VaultController,
        editingVault: VaultRecord? = nil,
        onSaved: @escaping (VaultRecord) -> Void = { _ in }
    ) {
        self.vault = vault
        self.editingVault = editingVault
        self.onSaved = onSaved
        _name = State(initialValue: editingVault?.name ?? "")
        _icon = State(initialValue: editingVault?.icon ?? .folder)
        _color = State(initialValue: editingVault?.color ?? VaultColor.allCases[vault.vaults.count % VaultColor.allCases.count])
        _notes = State(initialValue: editingVault?.notes ?? "")
        _makeDefault = State(initialValue: editingVault?.isDefault ?? false)
    }

    private var isEditing: Bool { editingVault != nil }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text(isEditing ? kfTr("vault.edit") : kfTr("vault.create"))
                    .font(.system(size: 19, weight: .bold))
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
            .padding(.bottom, 16)

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    // Live preview header
                    HStack(spacing: 14) {
                        VaultIconBadge(icon: icon, color: color, size: 52)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                 ? kfTr("vault.namePlaceholder")
                                 : name.trimmingCharacters(in: .whitespacesAndNewlines))
                                .font(.system(size: 18, weight: .bold))
                                .foregroundStyle(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? Indigo21.muted : Indigo21.ink)
                                .lineLimit(1)
                            if !notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                                Text(notes.trimmingCharacters(in: .whitespacesAndNewlines))
                                    .font(.system(size: 13))
                                    .foregroundStyle(Indigo21.sub)
                                    .lineLimit(2)
                            }
                        }
                        Spacer()
                    }
                    .padding(14)
                    .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 16, style: .continuous).stroke(Indigo21.line, lineWidth: 0.75))

                    // Name & Description
                    GroupedCard {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(kfTr("vault.nameLabel"))
                                .font(.system(size: 13))
                                .foregroundStyle(Indigo21.sub)
                            TextField(kfTr("vault.namePlaceholder"), text: $name)
                                .textFieldStyle(.plain)
                                .font(.system(size: 16, weight: .medium))
                                .foregroundStyle(Indigo21.ink)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 12)

                        InsetDivider()

                        VStack(alignment: .leading, spacing: 4) {
                            Text(kfTr("vault.notesLabel"))
                                .font(.system(size: 13))
                                .foregroundStyle(Indigo21.sub)
                            TextField(kfTr("vault.notesPlaceholder"), text: $notes)
                                .textFieldStyle(.plain)
                                .font(.system(size: 15))
                                .foregroundStyle(Indigo21.ink)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 12)
                    }

                    // Icon picker
                    VStack(alignment: .leading, spacing: 8) {
                        Text(kfTr("vault.iconLabel"))
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(Indigo21.sub)
                        LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 5), spacing: 10) {
                            ForEach(VaultIcon.allCases, id: \.self) { choice in
                                let active = icon == choice
                                Button {
                                    icon = choice
                                } label: {
                                    ZStack {
                                        RoundedRectangle(cornerRadius: 13, style: .continuous)
                                            .fill(active ? color.swiftUIColor.opacity(0.18) : Indigo21.card)
                                        Image(systemName: choice.sfSymbol)
                                            .font(.system(size: 18, weight: .semibold))
                                            .foregroundStyle(active ? color.swiftUIColor : Indigo21.sub)
                                    }
                                    .frame(height: 46)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 13, style: .continuous)
                                            .stroke(active ? color.swiftUIColor : Indigo21.line, lineWidth: active ? 1.8 : 0.75)
                                    )
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }

                    // Color picker
                    VStack(alignment: .leading, spacing: 8) {
                        Text(kfTr("vault.colorLabel"))
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(Indigo21.sub)
                        HStack(spacing: 12) {
                            ForEach(VaultColor.allCases, id: \.self) { swatch in
                                let active = color == swatch
                                Button {
                                    color = swatch
                                } label: {
                                    ZStack {
                                        Circle()
                                            .fill(swatch.swiftUIColor)
                                            .frame(width: 30, height: 30)
                                        if active {
                                            Image(systemName: "checkmark")
                                                .font(.system(size: 13, weight: .bold))
                                                .foregroundStyle(.white)
                                        }
                                    }
                                    .padding(3)
                                    .overlay(
                                        Circle().stroke(active ? swatch.swiftUIColor : Color.clear, lineWidth: 2)
                                    )
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }

                    // Default vault toggle (only when not already the sole/default vault)
                    if !(editingVault?.isDefault == true) {
                        GroupedCard {
                            Toggle(isOn: $makeDefault) {
                                Text(kfTr("vault.setAsDefault"))
                                    .font(.system(size: 15, weight: .medium))
                                    .foregroundStyle(Indigo21.ink)
                            }
                            .tint(Indigo21.brand)
                            .padding(.horizontal, 16)
                            .padding(.vertical, 12)
                        }
                    }

                    if let errorMessage {
                        Text(errorMessage)
                            .font(.system(size: 13.5))
                            .foregroundStyle(Indigo21.danger)
                    }

                    IndigoPrimaryButton(kfTr("app.save"), systemImage: "checkmark") {
                        save()
                    }
                }
            }
        }
        .padding(.horizontal, Indigo21.gutter)
        .padding(.top, 20)
        .padding(.bottom, 16)
        .background(Indigo21.bg.ignoresSafeArea())
    }

    private func save() {
        errorMessage = nil
        do {
            let saved: VaultRecord
            if let existing = editingVault {
                saved = try vault.updateVault(
                    id: existing.id,
                    name: name,
                    icon: icon,
                    color: color,
                    notes: notes,
                    isDefault: makeDefault ? true : nil
                )
            } else {
                saved = try vault.createVault(
                    name: name,
                    icon: icon,
                    color: color,
                    notes: notes,
                    markAsDefault: makeDefault
                )
            }
            onSaved(saved)
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

/// Delete Vault Sheet supporting both "move items to another vault" and
/// "delete vault and all items (with explicit confirmation)".
public struct DeleteVaultSheet: View {
    @ObservedObject var vault: VaultController
    public let targetVault: VaultRecord
    public let onDeleted: (String) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var deleteItemsInstead: Bool = false
    @State private var destinationVaultID: UUID
    @State private var confirmedDestructive: Bool = false
    @State private var errorMessage: String?

    public init(
        vault: VaultController,
        targetVault: VaultRecord,
        onDeleted: @escaping (String) -> Void = { _ in }
    ) {
        self.vault = vault
        self.targetVault = targetVault
        self.onDeleted = onDeleted
        let fallback = vault.vaults.first(where: { $0.id != targetVault.id && $0.isDefault })
            ?? vault.vaults.first(where: { $0.id != targetVault.id })
        _destinationVaultID = State(initialValue: fallback?.id ?? targetVault.id)
    }

    private var itemCount: Int {
        vault.itemCount(inVault: targetVault.id)
    }

    private var otherVaults: [VaultRecord] {
        vault.vaults.filter { $0.id != targetVault.id }
    }

    private var canSubmit: Bool {
        guard vault.vaults.count > 1 else { return false }
        if itemCount == 0 { return true }
        if deleteItemsInstead {
            return confirmedDestructive
        }
        return otherVaults.contains(where: { $0.id == destinationVaultID })
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Text(kfTr("vault.deleteTitle"))
                    .font(.system(size: 19, weight: .bold))
                    .foregroundStyle(Indigo21.danger)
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

            HStack(spacing: 12) {
                VaultIconBadge(icon: targetVault.icon, color: targetVault.color, size: 42)
                VStack(alignment: .leading, spacing: 2) {
                    Text(targetVault.name)
                        .font(.system(size: 16, weight: .bold))
                        .foregroundStyle(Indigo21.ink)
                    Text(kfTr("vault.itemCount", ["count": "\(itemCount)"]))
                        .font(.system(size: 13.5))
                        .foregroundStyle(Indigo21.sub)
                }
                Spacer()
            }
            .padding(12)
            .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(Indigo21.line, lineWidth: 0.75))

            if itemCount == 0 {
                Text(kfTr("vault.deleteEmptyConfirm", ["name": targetVault.name]))
                    .font(.system(size: 14.5))
                    .foregroundStyle(Indigo21.sub)
            } else {
                Text(kfTr("vault.deleteNonEmptyDesc", ["name": targetVault.name, "count": "\(itemCount)"]))
                    .font(.system(size: 14.5))
                    .foregroundStyle(Indigo21.ink)

                GroupedCard {
                    // Option 1: Move items to another vault
                    Button {
                        deleteItemsInstead = false
                    } label: {
                        HStack(spacing: 10) {
                            Image(systemName: !deleteItemsInstead ? "largecircle.fill.circle" : "circle")
                                .foregroundStyle(!deleteItemsInstead ? Indigo21.brand : Indigo21.sub)
                            Text(kfTr("vault.deleteMoveOption"))
                                .font(.system(size: 14.5, weight: .medium))
                                .foregroundStyle(Indigo21.ink)
                                .multilineTextAlignment(.leading)
                            Spacer()
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 13)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)

                    if !deleteItemsInstead && !otherVaults.isEmpty {
                        InsetDivider(leading: 42)
                        HStack {
                            Text(kfTr("vault.deleteTargetLabel"))
                                .font(.system(size: 13.5))
                                .foregroundStyle(Indigo21.sub)
                            Spacer()
                            Picker("", selection: $destinationVaultID) {
                                ForEach(otherVaults) { dest in
                                    Text(dest.name).tag(dest.id)
                                }
                            }
                            .labelsHidden()
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                    }

                    InsetDivider()

                    // Option 2: Delete vault AND all items (with explicit confirmation)
                    Button {
                        deleteItemsInstead = true
                    } label: {
                        HStack(spacing: 10) {
                            Image(systemName: deleteItemsInstead ? "largecircle.fill.circle" : "circle")
                                .foregroundStyle(deleteItemsInstead ? Indigo21.danger : Indigo21.sub)
                            Text(kfTr("vault.deleteWithItemsOption", ["count": "\(itemCount)"]))
                                .font(.system(size: 14.5, weight: .medium))
                                .foregroundStyle(Indigo21.danger)
                                .multilineTextAlignment(.leading)
                            Spacer()
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 13)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)

                    if deleteItemsInstead {
                        InsetDivider(leading: 42)
                        Toggle(isOn: $confirmedDestructive) {
                            Text(kfTr("vault.deleteWithItemsConfirm", ["name": targetVault.name, "count": "\(itemCount)"]))
                                .font(.system(size: 13))
                                .foregroundStyle(Indigo21.danger)
                        }
                        .tint(Indigo21.danger)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                    }
                }
            }

            if let errorMessage {
                Text(errorMessage)
                    .font(.system(size: 13.5))
                    .foregroundStyle(Indigo21.danger)
            }

            HStack(spacing: 10) {
                IndigoSecondaryButton(kfTr("app.cancel")) { dismiss() }
                Button {
                    performDelete()
                } label: {
                    Text(kfTr("vault.deleteBtn"))
                        .font(.system(size: 15.5, weight: .semibold))
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity)
                        .frame(height: 48)
                        .background(canSubmit ? Indigo21.danger : Indigo21.danger.opacity(0.35), in: RoundedRectangle(cornerRadius: 15, style: .continuous))
                }
                .buttonStyle(.plain)
                .disabled(!canSubmit)
            }

            Spacer(minLength: 0)
        }
        .padding(.horizontal, Indigo21.gutter)
        .padding(.top, 20)
        .padding(.bottom, 16)
        .background(Indigo21.bg.ignoresSafeArea())
    }

    private func performDelete() {
        errorMessage = nil
        do {
            let strategy: VaultDeleteStrategy
            if itemCount == 0 || deleteItemsInstead {
                strategy = .deleteItems
            } else {
                strategy = .moveItems(targetVaultID: destinationVaultID)
            }
            try vault.deleteVault(id: targetVault.id, strategy: strategy)
            onDeleted(targetVault.name)
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

/// Full Vault Manager Sheet (iOS & macOS) to inspect, switch, create, edit, and delete vaults.
public struct VaultManagerSheet: View {
    @ObservedObject var vault: VaultController
    let embedded: Bool
    public let onSelectVault: ((UUID?) -> Void)?

    @Environment(\.dismiss) private var dismiss
    @State private var showCreateSheet: Bool = false
    @State private var editingVault: VaultRecord?
    @State private var deletingVault: VaultRecord?

    public init(
        vault: VaultController,
        embedded: Bool = false,
        onSelectVault: ((UUID?) -> Void)? = nil
    ) {
        self.vault = vault
        self.embedded = embedded
        self.onSelectVault = onSelectVault
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if !embedded {
                HStack {
                    Text(kfTr("vault.manage"))
                        .font(.system(size: 19, weight: .bold))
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
            }

            ScrollView {
                VStack(spacing: 14) {
                    GroupedCard {
                        ForEach(Array(vault.vaults.enumerated()), id: \.element.id) { idx, v in
                            if idx > 0 { InsetDivider(leading: 66) }
                            HStack(spacing: 12) {
                                Button {
                                    vault.selectedVaultID = v.id
                                    onSelectVault?(v.id)
                                    dismiss()
                                } label: {
                                    HStack(spacing: 12) {
                                        VaultIconBadge(icon: v.icon, color: v.color, size: 38)
                                        VStack(alignment: .leading, spacing: 3) {
                                            HStack(spacing: 6) {
                                                Text(v.name)
                                                    .font(.system(size: 16, weight: .semibold))
                                                    .foregroundStyle(Indigo21.ink)
                                                    .lineLimit(1)
                                                if v.isDefault {
                                                    Text(kfTr("vault.defaultBadge"))
                                                        .font(.system(size: 10.5, weight: .bold))
                                                        .foregroundStyle(Indigo21.brand)
                                                        .padding(.horizontal, 6)
                                                        .padding(.vertical, 2)
                                                        .background(Indigo21.tint, in: Capsule())
                                                }
                                            }
                                            Text(kfTr("vault.itemCount", ["count": "\(vault.itemCount(inVault: v.id))"]))
                                                .font(.system(size: 13))
                                                .foregroundStyle(Indigo21.sub)
                                        }
                                        Spacer()
                                    }
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)

                                Button {
                                    editingVault = v
                                } label: {
                                    Image(systemName: "pencil")
                                        .font(.system(size: 14, weight: .semibold))
                                        .foregroundStyle(Indigo21.brand)
                                        .frame(width: 32, height: 32)
                                        .background(Indigo21.tint, in: Circle())
                                }
                                .buttonStyle(.plain)

                                if vault.vaults.count > 1 {
                                    Button {
                                        deletingVault = v
                                    } label: {
                                        Image(systemName: "trash")
                                            .font(.system(size: 13.5, weight: .semibold))
                                            .foregroundStyle(Indigo21.danger)
                                            .frame(width: 32, height: 32)
                                            .background(Indigo21.dangerBg, in: Circle())
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                            .padding(.horizontal, 14)
                            .padding(.vertical, 11)
                        }
                    }

                    IndigoPrimaryButton(kfTr("vault.create"), systemImage: "plus") {
                        showCreateSheet = true
                    }
                }
            }
        }
        .padding(.horizontal, Indigo21.gutter)
        .padding(.top, 20)
        .padding(.bottom, 16)
        .background(Indigo21.bg.ignoresSafeArea())
        .sheet(isPresented: $showCreateSheet) {
            VaultEditorSheet(vault: vault)
                #if os(macOS)
                .frame(minWidth: 460, minHeight: 540)
                #endif
        }
        .sheet(item: $editingVault) { v in
            VaultEditorSheet(vault: vault, editingVault: v)
                #if os(macOS)
                .frame(minWidth: 460, minHeight: 540)
                #endif
        }
        .sheet(item: $deletingVault) { v in
            DeleteVaultSheet(vault: vault, targetVault: v)
                #if os(macOS)
                .frame(minWidth: 460, minHeight: 420)
                #endif
        }
    }
}
