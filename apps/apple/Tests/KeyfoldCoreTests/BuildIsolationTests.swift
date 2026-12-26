import Foundation
import Testing
@testable import KeyfoldCore

/// `swift test` compiles for debugging, so every name here must differ from an installed release.
@MainActor @Test func debugBuildNeverUsesReleaseNames() throws {
    #expect(KeyfoldBuild.isDebug)
    #expect(KeyfoldAppGroup.identifier.hasSuffix("group.app.keyfold.debug"))
    #expect(KeyfoldAppGroup.keychainAccessGroup.hasSuffix(".app.keyfold.debug"))
    #expect(try KeyfoldAppGroup.legacyApplicationSupportDirectoryURL().lastPathComponent == "Keyfold Debug")
    #expect(BonjourPeerLocator.serviceType == "_keyfold-debug._tcp")
    #expect(KeyfoldBuild.keychainService("vault.secret-key") == "app.keyfold.debug.vault.secret-key")
    #expect(KeyfoldBuild.nativeHostName == "app.keyfold.debug.native_host")
    #if os(macOS)
    #expect(BrowserSocket.path.hasSuffix("/kfd-browser.sock"))
    #expect(CLISocket.path.hasSuffix("/kfd-cli.sock"))
    #expect(BrowserDiscovery.port == 42852)
    #endif
}
