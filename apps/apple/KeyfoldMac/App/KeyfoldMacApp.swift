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

    var body: some Scene {
        WindowGroup {
            KeyfoldMacRootView(vault: vault)
                .frame(minWidth: 880, minHeight: 580)
        }
        .defaultSize(width: 1140, height: 740)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("新建账号…") {
                    NotificationCenter.default.post(name: .keyfoldMacNewLogin, object: nil)
                }
                .keyboardShortcut("n", modifiers: .command)
                .disabled(!vault.isUnlocked || vault.isImportInProgress)

                Button("创建新身份…") {
                    NotificationCenter.default.post(name: .keyfoldMacCreateIdentity, object: nil)
                }
                .keyboardShortcut("n", modifiers: [.command, .shift])

                Divider()

                Button(kfTr("migrate.navTitle")) {
                    NotificationCenter.default.post(name: .keyfoldMacOpenMigration, object: nil)
                }
                .keyboardShortcut("i", modifiers: [.command, .shift])
                .disabled(!vault.isUnlocked || vault.isImportInProgress)
            }

            CommandMenu("保险库") {
                Button("立即同步") {
                    NotificationCenter.default.post(name: .keyfoldMacSyncNow, object: nil)
                }
                .keyboardShortcut("s", modifiers: [.command, .shift])
                .disabled(!vault.isUnlocked || vault.isImportInProgress)

                Divider()

                Button("立即锁定并擦除内存密钥") {
                    vault.lockCurrentSession()
                }
                .keyboardShortcut("l", modifiers: .command)
                // Locking stays available during an import; it ends the import.
                .disabled(!vault.isUnlocked)
            }
        }
    }
}
