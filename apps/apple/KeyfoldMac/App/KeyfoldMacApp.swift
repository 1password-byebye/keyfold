import KeyfoldCore
import KeyfoldUI
import SwiftUI

// Chromium starts this executable with the extension origin as argv[1].
// Enter relay mode before creating the SwiftUI app or opening any vault.
@main
enum KeyfoldLauncher {
    @MainActor static func main() {
        if let firstArg = CommandLine.arguments.dropFirst().first {
            if firstArg == "--cli-relay" {
                MacCLIBridge.runCLIRelay()
                return
            }
            if firstArg.hasPrefix("chrome-extension://") {
                guard MacExtensionRegistration.accepts(firstArg) else { return }
                MacBrowserBridge.runNativeHost()
                return
            }
        }
        KeyfoldMacApp.main()
    }
}

struct KeyfoldMacApp: App {
    @StateObject private var vault = VaultController()
    @ObservedObject private var shortcuts = MacShortcuts.shared
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared

    init() { SparkleUpdates.start() }

    var body: some Scene {
        WindowGroup(id: "workspace") {
            KeyfoldMacRootView(vault: vault)
                .frame(minWidth: 880, minHeight: 580)
        }
        .defaultSize(width: 1140, height: 740)
        .commands {
            CommandGroup(after: .appInfo) {
                if MacUpdates.shared.supported {
                    Button(kfTr("update.check") + "…") {
                        MacUpdates.shared.check()
                        shortcuts.openSettings()
                    }
                    .disabled(vault.isImportInProgress || shortcuts.recording != nil)
                }
            }

            CommandGroup(replacing: .appSettings) {
                Button(kfTr("settings.title") + "…") { shortcuts.openSettings() }
                    .keyboardShortcut(",", modifiers: .command)
                    .disabled(vault.isImportInProgress || shortcuts.recording != nil)
            }

            CommandGroup(replacing: .newItem) {
                Button(kfTr("shortcut.new") + "…") {
                    NotificationCenter.default.post(name: .keyfoldMacNewLogin, object: nil)
                }
                .keyboardShortcut(shortcuts.shortcut(.newItem))
                .disabled(!vault.isUnlocked || vault.isImportInProgress)

                Button(kfTr("auth.createNew") + "…") {
                    NotificationCenter.default.post(name: .keyfoldMacCreateIdentity, object: nil)
                }
                .keyboardShortcut(shortcuts.shortcut(.newIdentity))
                .disabled(vault.isImportInProgress)

                Divider()

                Button(kfTr("migrate.navTitle")) {
                    NotificationCenter.default.post(name: .keyfoldMacOpenMigration, object: nil)
                }
                .keyboardShortcut(shortcuts.shortcut(.migration))
                .disabled(!vault.isUnlocked || vault.isImportInProgress)
            }

            CommandMenu(kfTr("vault.sectionTitle")) {
                Button(kfTr("app.search")) {
                    NotificationCenter.default.post(name: .keyfoldMacFind, object: nil)
                }
                .keyboardShortcut(shortcuts.shortcut(.find))
                .disabled(!vault.isUnlocked || vault.isImportInProgress)

                Button(kfTr("sync.now")) {
                    NotificationCenter.default.post(name: .keyfoldMacSyncNow, object: nil)
                }
                .keyboardShortcut(shortcuts.shortcut(.sync))
                .disabled(!vault.isUnlocked || vault.isImportInProgress)

                Divider()

                Button(kfTr("app.lockNow")) {
                    vault.lockCurrentSession()
                }
                .keyboardShortcut(shortcuts.shortcut(.lock))
                // Locking stays available during an import; it ends the import.
                .disabled(!vault.isUnlocked)
            }
        }
    }
}
