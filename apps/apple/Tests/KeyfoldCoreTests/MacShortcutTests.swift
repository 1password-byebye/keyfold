#if os(macOS)
import AppKit
import Carbon.HIToolbox
import Testing
@testable import KeyfoldCore

@Test @MainActor
func desktopShortcutPreferencesSurviveRelaunchAndRejectConflicts() throws {
    let suite = "app.keyfold.tests.\(UUID().uuidString)"
    let preferences = try #require(UserDefaults(suiteName: suite))
    defer { preferences.removePersistentDomain(forName: suite) }
    let shortcuts = MacShortcuts(defaults: preferences)
    #expect(shortcuts[.lock] == 0x14C)
    #expect(shortcuts[.globalLock] == 0x34C)
    #expect(shortcuts[.quickSearch] == 0x320)
    #expect(shortcuts[.show] == 0)
    #expect(shortcuts[.openSettings] == 0)
    #expect(MacShortcutAction.global.contains(.openSettings))
    shortcuts.assign(0x12C, to: .openSettings)
    #expect(shortcuts.errorKey == "shortcut.reserved")
    shortcuts.assign(0x52C, to: .openSettings)
    shortcuts.assign(shortcuts[.newItem], to: .globalLock)
    #expect(shortcuts.errorKey == "shortcut.duplicate")
    #expect(shortcuts[.globalLock] == 0x34C)
    shortcuts.assign(0x151, to: .lock) // Cmd-Q
    #expect(shortcuts.errorKey == "shortcut.reserved")
    shortcuts.assign(0x4C, to: .lock)
    #expect(shortcuts.errorKey == "shortcut.invalid")
    #expect(shortcuts[.lock] == 0x14C)
    shortcuts.assign(0, to: .lock)
    shortcuts.assign(0x54B, to: .globalLock)
    #expect(shortcuts.errorKey == nil)
    let reopened = MacShortcuts(defaults: preferences)
    #expect(reopened[.openSettings] == 0x52C)
    #expect(reopened[.lock] == 0)
    #expect(reopened[.globalLock] == 0x54B)
    reopened.restoreDefaults()
    #expect(reopened[.openSettings] == 0)
    #expect(MacShortcuts(defaults: preferences)[.globalLock] == 0x34C)
    #expect(reopened[.lock] == 0x14C)
}

@Test @MainActor
func olderShortcutsKeepCustomLockAndClearedBindingsWhenSettingsIsAdded() throws {
    let suite = "app.keyfold.tests.\(UUID().uuidString)"
    let preferences = try #require(UserDefaults(suiteName: suite))
    defer { preferences.removePersistentDomain(forName: suite) }
    preferences.set([0, 0x320, 0x54B, 0, 0x146, 0x14E, 0x353, 0x34E, 0x349], forKey: "app.keyfold.shortcuts.v1")
    let shortcuts = MacShortcuts(defaults: preferences)
    #expect(shortcuts[.globalLock] == 0x54B)
    #expect(shortcuts[.lock] == 0)
    #expect(shortcuts[.openSettings] == 0)
}

@Test @MainActor
func macRecordUsesVirtualKeysAndExactModifiers() throws {
    let cases: [(Int, NSEvent.ModifierFlags, UInt16?)] = [
        (kVK_ANSI_L, [.command, .shift, .capsLock], 0x34C),
        (kVK_Space, [.command, .shift], 0x320),
        (kVK_ANSI_Backslash, [.command], 0x15C),
        (kVK_ANSI_Comma, [.command], 0x12C),
        (kVK_ANSI_1, [.option, .control], 0xC31),
        (kVK_Escape, [], nil),
    ]
    for (key, flags, expected) in cases {
        let event = try #require(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: flags,
            timestamp: 0, windowNumber: 0, context: nil, characters: "", charactersIgnoringModifiers: "",
            isARepeat: false, keyCode: UInt16(key)))
        #expect(MacShortcuts.binding(for: event) == expected)
    }
}
#endif
