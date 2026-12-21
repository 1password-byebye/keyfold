#if os(macOS)
import AppKit
import Carbon.HIToolbox
import Combine
import KeyfoldCoreFFI

public enum MacShortcutAction: Int, CaseIterable, Sendable {
    case show, quickSearch, globalLock, lock, find, newItem, sync, newIdentity, migration, openSettings

    public static let global: [Self] = [.show, .quickSearch, .globalLock, .openSettings]
}

/// Only the app starts the Carbon handler. The credential provider and relays never register keys.
@MainActor
public final class MacShortcuts: ObservableObject {
    public static let shared = MacShortcuts(defaults: .standard)
    private static let preference = "app.keyfold.shortcuts.v1"
    static let original = load([])
    private let defaults: UserDefaults
    @Published private var bindings: [UInt16]
    @Published public private(set) var unavailable = Set<MacShortcutAction>()
    @Published public private(set) var recording: MacShortcutAction?
    @Published public private(set) var errorKey: String?
    private var monitor: Any?
    private var handler: EventHandlerRef?
    private var hotKeys: [UInt16: EventHotKeyRef] = [:]
    private var perform: ((MacShortcutAction) -> Void)?

    init(defaults: UserDefaults) {
        self.defaults = defaults
        bindings = Self.load(defaults.array(forKey: Self.preference) as? [UInt16] ?? [])
    }

    private static func load(_ saved: [UInt16]) -> [UInt16] {
        let count = MacShortcutAction.allCases.count
        var values = [UInt16](repeating: 0, count: count)
        keyfold_mac_shortcuts_load(saved, saved.count, &values, count)
        return values
    }

    public subscript(_ action: MacShortcutAction) -> UInt16 { bindings[action.rawValue] }

    public func start(perform: @escaping (MacShortcutAction) -> Void) {
        self.perform = perform
        guard handler == nil else { return }
        var spec = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        InstallEventHandler(GetApplicationEventTarget(), { _, event, _ in
            var hotKey = EventHotKeyID()
            guard GetEventParameter(event, EventParamName(kEventParamDirectObject),
                                    EventParamType(typeEventHotKeyID), nil,
                                    MemoryLayout<EventHotKeyID>.size, nil, &hotKey) == noErr,
                  hotKey.signature == 0x4B464C44 else { return OSStatus(eventNotHandledErr) }
            let code = UInt16(truncatingIfNeeded: hotKey.id)
            MainActor.assumeIsolated { MacShortcuts.shared.pressed(code) }
            return noErr
        }, 1, &spec, nil, &handler)
        updateRegistrations(bindings)
    }

    public func openSettings() {
        perform?(.openSettings)
    }

    private func pressed(_ code: UInt16) {
        guard hotKeys[code] != nil, let action = MacShortcutAction.global.first(where: { self[$0] == code }) else { return }
        if let recording, NSApp.isActive {
            assign(code, to: recording)
        } else {
            perform?(action)
        }
    }

    /// Register replacements first. An occupied combination must not discard a working lock key.
    @discardableResult
    private func updateRegistrations(_ proposed: [UInt16], editing: MacShortcutAction? = nil) -> Bool {
        let wanted = Set(MacShortcutAction.global.map { proposed[$0.rawValue] }).subtracting([0])
        var additions: [UInt16: EventHotKeyRef] = [:]
        var failed = Set<MacShortcutAction>()
        for action in MacShortcutAction.global {
            let code = proposed[action.rawValue]
            guard code != 0, hotKeys[code] == nil else { continue }
            var ref: EventHotKeyRef?
            let id = EventHotKeyID(signature: 0x4B464C44, id: UInt32(code))
            if handler != nil, let key = Self.virtualKeys[UInt8(truncatingIfNeeded: code)],
               RegisterEventHotKey(UInt32(key), Self.carbonModifiers(code), id, GetApplicationEventTarget(), 0, &ref) == noErr,
               let ref {
                additions[code] = ref
            } else {
                failed.insert(action)
            }
        }
        if let editing, failed.contains(editing) {
            for ref in additions.values { UnregisterEventHotKey(ref) }
            return false
        }
        for (code, ref) in hotKeys where !wanted.contains(code) {
            UnregisterEventHotKey(ref)
            hotKeys.removeValue(forKey: code)
        }
        hotKeys.merge(additions) { old, _ in old }
        unavailable = failed
        return true
    }

    public func assign(_ code: UInt16, to action: MacShortcutAction) {
        var proposed = bindings
        proposed[action.rawValue] = code
        stopRecording()
        switch keyfold_mac_shortcuts_validate(proposed, proposed.count) {
        case KF_OK:
            guard perform == nil || updateRegistrations(proposed, editing: action) else {
                errorKey = "shortcut.occupied"
                return
            }
            bindings = proposed
            defaults.set(proposed.map(Int.init), forKey: Self.preference)
        case KF_SHORTCUT_DUPLICATE: errorKey = "shortcut.duplicate"
        case KF_SHORTCUT_RESERVED: errorKey = "shortcut.reserved"
        default: errorKey = "shortcut.invalid"
        }
    }

    public func restoreDefaults() {
        stopRecording()
        if perform != nil { updateRegistrations(Self.original) }
        bindings = Self.original
        defaults.removeObject(forKey: Self.preference)
    }

    public func record(_ action: MacShortcutAction) {
        stopRecording()
        recording = action
        monitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .rightMouseDown]) { [weak self] event in
            guard let self, let action = self.recording else { return event }
            if event.type != .keyDown || event.keyCode == kVK_Tab {
                self.stopRecording()
                return event
            }
            if event.isARepeat { return nil }
            switch Int(event.keyCode) {
            case kVK_Escape: self.stopRecording()
            case kVK_Delete, kVK_ForwardDelete: self.assign(0, to: action)
            default:
                if let code = Self.binding(for: event) {
                    self.assign(code, to: action)
                } else {
                    self.stopRecording()
                    self.errorKey = "shortcut.invalid"
                }
            }
            return nil
        }
    }

    public func stopRecording() {
        if let monitor { NSEvent.removeMonitor(monitor) }
        monitor = nil
        recording = nil
        errorKey = nil
    }

    static func binding(for event: NSEvent) -> UInt16? {
        guard let key = virtualKeys.first(where: { $0.value == Int(event.keyCode) })?.key else { return nil }
        let flags = event.modifierFlags
        var code = UInt16(key)
        if flags.contains(.command) { code |= 0x100 }
        if flags.contains(.shift) { code |= 0x200 }
        if flags.contains(.option) { code |= 0x400 }
        if flags.contains(.control) { code |= 0x800 }
        return code
    }

    private static func carbonModifiers(_ code: UInt16) -> UInt32 {
        var flags = 0
        if code & 0x100 != 0 { flags |= cmdKey }
        if code & 0x200 != 0 { flags |= shiftKey }
        if code & 0x400 != 0 { flags |= optionKey }
        if code & 0x800 != 0 { flags |= controlKey }
        return UInt32(flags)
    }

    // Use virtual keys for both capture and registration, even with an IME active.
    private static let virtualKeys = Dictionary(uniqueKeysWithValues: zip(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 \\-=[];',./".utf8, [
            kVK_ANSI_A, kVK_ANSI_B, kVK_ANSI_C, kVK_ANSI_D, kVK_ANSI_E, kVK_ANSI_F, kVK_ANSI_G,
            kVK_ANSI_H, kVK_ANSI_I, kVK_ANSI_J, kVK_ANSI_K, kVK_ANSI_L, kVK_ANSI_M, kVK_ANSI_N,
            kVK_ANSI_O, kVK_ANSI_P, kVK_ANSI_Q, kVK_ANSI_R, kVK_ANSI_S, kVK_ANSI_T, kVK_ANSI_U,
            kVK_ANSI_V, kVK_ANSI_W, kVK_ANSI_X, kVK_ANSI_Y, kVK_ANSI_Z,
            kVK_ANSI_0, kVK_ANSI_1, kVK_ANSI_2, kVK_ANSI_3, kVK_ANSI_4,
            kVK_ANSI_5, kVK_ANSI_6, kVK_ANSI_7, kVK_ANSI_8, kVK_ANSI_9,
            kVK_Space, kVK_ANSI_Backslash, kVK_ANSI_Minus, kVK_ANSI_Equal, kVK_ANSI_LeftBracket,
            kVK_ANSI_RightBracket, kVK_ANSI_Semicolon, kVK_ANSI_Quote, kVK_ANSI_Comma,
            kVK_ANSI_Period, kVK_ANSI_Slash,
        ]
    ))
}
#endif
