import CryptoKit
import CoreImage
import Foundation
import KeyfoldCore
import KeyfoldTransport
import Testing

@Test func rustArgon2idAndRootKeyWrapRoundTripFromSwift() throws {
    let salt = Data(repeating: 0x02, count: 16)
    let secretKey = Data(repeating: 0x03, count: 32)

    // Verify Emergency Kit format + checksum detection via Rust FFI.
    let kit = try RustCryptoCore.formatSecretKey(secretKey)
    #expect(kit.hasPrefix("KF1-"))
    let parsed = try RustCryptoCore.parseSecretKey(kit)
    #expect(parsed == secretKey)

    var corrupted = kit
    let last = corrupted.removeLast()
    corrupted.append(last == "A" ? "B" : "A")
    #expect(throws: KeyfoldCryptoError.invalidSecretKey) {
        try RustCryptoCore.parseSecretKey(corrupted)
    }

    // Wrap & unwrap VaultRootKey via Rust Argon2id (64 MiB, 3, 4) + AES-256-GCM.
    let vaultID = try RustCryptoCore.generateVaultID()
    let rootKey = try RustCryptoCore.generateRootKey()
    let envelope = try RustCryptoCore.wrapRootKey(
        rootKey: rootKey,
        masterPassword: "cedar-lantern-fold-2026!",
        secretKey: secretKey,
        vaultID: vaultID,
        generation: 1
    )

    let unwrapped = try RustCryptoCore.unwrapRootKey(
        envelope: envelope,
        masterPassword: "cedar-lantern-fold-2026!",
        secretKey: secretKey,
        expectedVaultID: vaultID
    )
    #expect(unwrapped.rootKey == rootKey)
    #expect(unwrapped.generation == 1)

    // Wrong password fails cleanly.
    #expect(throws: KeyfoldCryptoError.authenticationFailed) {
        try RustCryptoCore.unwrapRootKey(
            envelope: envelope,
            masterPassword: "wrong-password",
            secretKey: secretKey,
            expectedVaultID: vaultID
        )
    }

    // Verify RFC 6238 TOTP via Rust FFI.
    let totp = try RustCryptoCore.computeTotp(
        base32Secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        timestamp: 59,
        period: 30
    )
    #expect(totp.digits == "287082")
    #expect(totp.remainingSeconds == 1)
    let _ = salt
}

#if compiler(>=6.2)
@available(iOS 26, macOS 26, *)
@Test func rustXWingHPKEInteroperatesBidirectionallyWithAppleCryptoKit() throws {
    let info = Data("keyfold/v0/enroll".utf8)
    let aad = Data("one-time-session-challenge-123456".utf8)
    let secretPayload = try RustCryptoCore.generateSecretKey()
    let suite = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256

    // Direction A: Rust generates X-Wing keypair -> Apple CryptoKit seals -> Rust opens!
    let rustKP = try RustCryptoCore.generateXWingKeyPair()
    let applePubFromRust = try XWingMLKEM768X25519.PublicKey(rawRepresentation: rustKP.publicKey)
    var appleSender = try HPKE.Sender(recipientKey: applePubFromRust, ciphersuite: suite, info: info)
    let appleCT = try appleSender.seal(secretPayload, authenticating: aad)
    let rustOpened = try RustCryptoCore.openXWingHPKE(
        recipientSeed: rustKP.seed,
        encapsulatedKey: appleSender.encapsulatedKey,
        info: info,
        aad: aad,
        ciphertext: appleCT
    )
    #expect(rustOpened == secretPayload)

    // Direction B: Apple CryptoKit generates X-Wing keypair -> Rust seals -> Apple CryptoKit opens!
    let applePriv = try XWingMLKEM768X25519.PrivateKey.generate()
    let (rustEnc, rustCT) = try RustCryptoCore.sealXWingHPKE(
        recipientPublicKey: applePriv.publicKey.rawRepresentation,
        info: info,
        aad: aad,
        plaintext: secretPayload
    )
    var appleRecipient = try HPKE.Recipient(
        privateKey: applePriv,
        ciphersuite: suite,
        info: info,
        encapsulatedKey: rustEnc
    )
    let appleOpened = try appleRecipient.open(rustCT, authenticating: aad)
    #expect(appleOpened == secretPayload)
}

@available(iOS 26, macOS 26, *)
@Test func rustMlDsa65InteroperatesBidirectionallyWithAppleCryptoKit() throws {
    let context = Data("keyfold/v0/device-grant".utf8)
    let message = Data("authorize-device-B-gen-2".utf8)

    // Direction A: Rust signs -> Apple CryptoKit verifies!
    let rustKP = try RustCryptoCore.generateMlDsa65KeyPair()
    let rustSig = try RustCryptoCore.signMlDsa65(seed: rustKP.seed, context: context, message: message)
    let applePubFromRust = try MLDSA65.PublicKey(rawRepresentation: rustKP.publicKey)
    #expect(applePubFromRust.isValidSignature(rustSig, for: message, context: context))
    #expect(!applePubFromRust.isValidSignature(rustSig, for: message, context: Data("wrong-ctx".utf8)))

    // Direction B: Apple CryptoKit signs -> Rust verifies!
    let applePriv = try MLDSA65.PrivateKey()
    let appleSig = try applePriv.signature(for: message, context: context)
    #expect(RustCryptoCore.verifyMlDsa65(
        publicKey: applePriv.publicKey.rawRepresentation,
        context: context,
        message: message,
        signature: appleSig
    ))
    #expect(!RustCryptoCore.verifyMlDsa65(
        publicKey: applePriv.publicKey.rawRepresentation,
        context: Data("wrong-ctx".utf8),
        message: message,
        signature: appleSig
    ))
}
#endif

@Test func rustSyncHistoryBridgeTracksConcurrentBranchesAndMissingParents() throws {
    let scope = Data(repeating: 0x11, count: 32)
    let root = Data(repeating: 0x00, count: 32)
    let revA = Data(repeating: 0x01, count: 32)
    let revB = Data(repeating: 0x02, count: 32)
    let revC = Data(repeating: 0x03, count: 32)
    let merge = Data(repeating: 0x04, count: 32)

    let history = try RustSyncHistory(scope: scope, checkpoint: root)
    #expect(try history.observeAuthenticated(scope: scope, revisionID: revA, parents: [root]) == .singleHead)
    #expect(try history.observeAuthenticated(scope: scope, revisionID: revB, parents: [root]) == .preserveBranches)
    #expect(try history.heads().count == 2)

    #expect(throws: HistoryObserveError.missingParent(revC)) {
        try history.observeAuthenticated(scope: scope, revisionID: merge, parents: [revA, revC])
    }

    #expect(try history.observeAuthenticated(scope: scope, revisionID: merge, parents: [revA, revB]) == .singleHead)
    #expect(try history.heads() == [merge])
}

@MainActor
@Test func multiIdentityIsolationZeroPlaintextOnDiskAndSynologySafetyChecks() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("KeyfoldTest-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let keychain = InMemoryKeychainStore()
    let storage = try EncryptedVaultStorage(rootDirectory: tempDir)
    let controller = VaultController(keychain: keychain, storage: storage)

    // 1. Create Personal identity & add sensitive credential.
    let personalReceipt = try await controller.createIdentity(
        displayName: "Jianbo · 个人",
        glyph: .user,
        masterPassword: "personal-master-pass-2026!",
        requireBiometry: false
    )
    #expect(personalReceipt.emergencyKitGroups.count == 14)

    let secretMarker = "UltraSecretPassword_9941!"
    let otpField = ExtraField(
        type: .otp,
        label: "一次性密码",
        value: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    )
    _ = try controller.saveLoginItem(
        title: "GitHub",
        domain: "github.com",
        username: "dev@keyfold.example",
        password: secretMarker,
        notes: "PrivateHardwareKeyNote_XYZ",
        sections: [FieldSection(name: "", fields: [otpField])]
    )
    #expect(controller.items.count == 1)
    #expect(controller.items[0].primaryOTPField?.value == "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")

    // 2. Scan ALL files on disk inside tempDir — ZERO plaintext markers allowed!
    let enumerator = FileManager.default.enumerator(at: tempDir, includingPropertiesForKeys: nil)
    let forbiddenMarkers = [
        "GitHub",
        secretMarker,
        "dev@keyfold.example",
        "PrivateHardwareKeyNote_XYZ",
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    ]
    while let fileURL = enumerator?.nextObject() as? URL {
        if let data = try? Data(contentsOf: fileURL) {
            for marker in forbiddenMarkers {
                #expect(data.range(of: Data(marker.utf8)) == nil)
            }
        }
    }

    // 3. Create Work identity -> wipes Personal memory and isolates storage.
    let workReceipt = try await controller.createIdentity(
        displayName: "Jianbo · 工作",
        glyph: .work,
        masterPassword: "work-master-pass-2026!",
        requireBiometry: false
    )
    #expect(controller.profiles.count == 2)
    #expect(controller.items.isEmpty)

    // Duplicate identity display name is rejected.
    await #expect(throws: VaultActionError.duplicateIdentityName) {
        try await controller.createIdentity(
            displayName: "Jianbo · 工作",
            glyph: .shield,
            masterPassword: "another-password-2026!",
            requireBiometry: false
        )
    }

    // 4. Switch back to Personal -> automatically locks Work & requires Personal password.
    controller.switchIdentity(to: personalReceipt.profile.id)
    #expect(!controller.isUnlocked)
    #expect(controller.items.isEmpty)

    // Wrong password fails.
    let badUnlock = await controller.unlockSelectedIdentity(masterPassword: "work-master-pass-2026!")
    #expect(!badUnlock)
    #expect(!controller.isUnlocked)

    // Right password unlocks and recovers encrypted GitHub entry!
    let goodUnlock = await controller.unlockSelectedIdentity(masterPassword: "personal-master-pass-2026!")
    #expect(goodUnlock)
    #expect(controller.isUnlocked)
    #expect(controller.items.count == 1)
    #expect(controller.items[0].password == secretMarker)

    // 5. Verify Synology network exposure classifier.
    #expect(SynologyHubClient.evaluateNetworkSafety(urlString: "https://nas.home.arpa:8443") == .privateOrVPN)
    #expect(SynologyHubClient.evaluateNetworkSafety(urlString: "https://192.168.31.10:8443") == .privateOrVPN)
    #expect(SynologyHubClient.evaluateNetworkSafety(urlString: "https://public-nas.example.com:8443") == .publicExposureWarning)
    #expect(SynologyHubClient.evaluateNetworkSafety(urlString: "http://nas.home.arpa:8443") == .invalidURL)
    let _ = workReceipt
}

@MainActor
@Test func platformMultiAccountGroupingDefaultsAndDuplicateProtection() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("KeyfoldMultiAcc-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let controller = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir)
    )
    _ = try await controller.createIdentity(
        displayName: "lin.chen",
        glyph: .user,
        masterPassword: "indigo21-vault-password!",
        requireBiometry: false
    )

    // Rejects homograph / Punycode / malformed domains, while normalizing full URLs cleanly.
    #expect(throws: VaultActionError.invalidDomain) {
        try controller.saveLoginItem(
            title: "Bad Punycode",
            domain: "xn--githb-9ua.com",
            username: "u1",
            password: "pw1"
        )
    }
    #expect(throws: VaultActionError.invalidDomain) {
        try controller.saveLoginItem(
            title: "Bad Word",
            domain: "not-a-domain",
            username: "u1",
            password: "pw1"
        )
    }

    // Add 3 accounts under `github.com` (one via full URL normalized automatically).
    let acc1 = try controller.saveLoginItem(title: "GitHub", domain: "https://GitHub.com/login", username: "lin.chen@company.example", password: "pw1")
    #expect(acc1.domains == ["github.com"])
    let acc2 = try controller.saveLoginItem(title: "GitHub", domain: "github.com", username: "lin.dev@personal.example", password: "pw2")
    let acc3 = try controller.saveLoginItem(title: "GitHub", domain: "github.com", username: "ci-bot@studio.example", password: "pw3")

    // Multi-domain Apple login shares a single record across `apple.com` + `icloud.com` + all subdomains!
    let appleAcc = try controller.saveLoginItem(
        title: "",
        domains: ["https://account.apple.com/auth", "icloud.com"],
        username: "lin@icloud.com",
        password: "apple-pw-1"
    )
    #expect(appleAcc.title == "Apple")
    #expect(appleAcc.domains == ["account.apple.com", "icloud.com"])
    #expect(controller.accounts(forDomain: "developer.apple.com").first?.id == appleAcc.id)
    #expect(controller.accounts(forDomain: "www.icloud.com").first?.id == appleAcc.id)
    #expect(controller.accounts(forDomain: "apple.com.evil.net").isEmpty)

    // Subdomain matching also matches `gist.github.com` to `github.com` accounts, while blocking phishing.
    #expect(controller.accounts(forDomain: "gist.github.com").count == 3)
    #expect(controller.accounts(forDomain: "github.com.evil.net").isEmpty)

    // Domainless login is also allowed (no exact domain required) and stays isolated from web autofill.
    let appLogin = try controller.saveLoginItem(
        title: "Local Desktop App",
        domains: [],
        username: "local-user",
        password: "app-pw-1"
    )
    #expect(appLogin.domains.isEmpty)
    #expect(controller.accounts(forDomain: "example.com").isEmpty)

    // Duplicate username on the same site group is rejected.
    #expect(throws: VaultActionError.duplicateUsername) {
        try controller.saveLoginItem(title: "GitHub", domain: "gist.github.com", username: "lin.dev@personal.example", password: "dup")
    }

    let groups = controller.platformGroups()
    #expect(groups.count == 3) // github.com, apple.com, Local Desktop App
    let ghAccounts = controller.accounts(forDomain: "github.com")
    #expect(ghAccounts.count == 3)

    // Set default account to acc2 -> moves to index 0 on both root and subdomains!
    controller.setDefaultAccount(acc2.id, forDomain: "github.com")
    #expect(controller.accounts(forDomain: "github.com").first?.id == acc2.id)
    #expect(controller.accounts(forDomain: "gist.github.com").first?.id == acc2.id)

    // Platform favorite toggle marks every account on that platform.
    try controller.togglePlatformFavorite(domain: "github.com")
    #expect(controller.favoritePlatforms.count == 1)
    #expect(controller.accounts(forDomain: "github.com").allSatisfy { $0.isFavorite })

    // Offline platform name suggestion
    #expect(DomainDirectory.suggestPlatformName(for: "https://ram.console.aliyun.com", localeCode: "zh-Hans") == "阿里云")
    #expect(DomainDirectory.suggestPlatformName(for: "https://ram.console.aliyun.com", localeCode: "en") == "Alibaba Cloud")
    #expect(DomainDirectory.suggestPlatformName(for: "login.my-app.co.uk", localeCode: "en") == "My App")

    // Multi-tenant isolation: `a.github.io` must never match `b.github.io`
    #expect(DomainDirectory.matchRank(savedDomain: "a.github.io", targetHost: "b.github.io") == nil)
    #expect(DomainDirectory.matchRank(savedDomain: "gitlab.corp.internal", targetHost: "jira.corp.internal") == nil)

    // Editing an existing account keeps logical UUID and updates latest revision on unlock.
    _ = try controller.saveLoginItem(
        existingID: acc1.id,
        title: "GitHub",
        domain: "github.com",
        username: "lin.chen@company.example",
        password: "pw1-rotated-v2"
    )
    controller.lockCurrentSession()
    #expect(await controller.unlockSelectedIdentity(masterPassword: "indigo21-vault-password!"))
    #expect(controller.accounts(forDomain: "github.com").count == 3)
    #expect(controller.accounts(forDomain: "www.icloud.com").first?.id == appleAcc.id)
    #expect(controller.items.first(where: { $0.id == acc1.id })?.password == "pw1-rotated-v2")
    let _ = acc3
}

@MainActor
@Test func customEightFieldTypesEncryptedRoundTripAndMasterPasswordRotation() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("KeyfoldFields-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let controller = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir)
    )
    _ = try await controller.createIdentity(
        displayName: "dev.vault",
        glyph: .shield,
        masterPassword: "old-master-password-2026!",
        requireBiometry: false
    )

    let sections: [FieldSection] = [
        FieldSection(name: "", fields: [
            ExtraField(type: .otp, label: "一次性密码", value: "JBSWY3DPEHPK3PXP"),
            ExtraField(type: .email, label: "备用邮箱", value: "backup.secret@example.org"),
            ExtraField(type: .tel, label: "验证手机", value: "+86 13800138000")
        ]),
        FieldSection(name: "账号恢复", fields: [
            ExtraField(type: .question, label: "小学第一任班主任", value: "SecretTeacherAnswer99"),
            ExtraField(type: .password, label: "恢复密码", value: "RecoveryVaultPin_8821!")
        ]),
        FieldSection(name: "项目资料", fields: [
            ExtraField(type: .text, label: "组织 ID", value: "ORG-KEYFOLD-42"),
            ExtraField(type: .url, label: "内网控制台", value: "https://internal.company.example"),
            ExtraField(type: .address, label: "寄送地址", value: "测试路 88 号", region: "上海市徐汇区", postal: "200030")
        ])
    ]

    let saved = try controller.saveLoginItem(
        title: "GitHub",
        domain: "github.com",
        username: "lin.chen@company.example",
        password: "PrimaryPass_7711!",
        notes: "Hardware security key required",
        sections: sections
    )
    #expect(saved.hasExtendedFields)

    // Verify ZERO custom-field plaintext anywhere on disk.
    let markers = [
        "SecretTeacherAnswer99",
        "RecoveryVaultPin_8821!",
        "ORG-KEYFOLD-42",
        "backup.secret@example.org",
        "上海市徐汇区测试路"
    ]
    let enumerator = FileManager.default.enumerator(at: tempDir, includingPropertiesForKeys: nil)
    while let url = enumerator?.nextObject() as? URL {
        if let data = try? Data(contentsOf: url) {
            for marker in markers {
                #expect(data.range(of: Data(marker.utf8)) == nil)
            }
        }
    }

    // Rotate Master Password — old fails, new unlocks all 8 field types intact!
    await #expect(throws: VaultActionError.wrongCurrentPassword) {
        try await controller.changeMasterPassword(
            currentPassword: "wrong-old-password",
            newPassword: "new-master-password-2026!"
        )
    }

    try await controller.changeMasterPassword(
        currentPassword: "old-master-password-2026!",
        newPassword: "new-master-password-2026!"
    )

    controller.lockCurrentSession()
    #expect(!(await controller.unlockSelectedIdentity(masterPassword: "old-master-password-2026!")))
    #expect(await controller.unlockSelectedIdentity(masterPassword: "new-master-password-2026!"))

    let recovered = try #require(controller.items.first(where: { $0.id == saved.id }))
    #expect(recovered.sections.count == 3)
    let allRecoveredTypes = Set(recovered.sections.flatMap(\.fields).map(\.type))
    #expect(allRecoveredTypes == Set(ExtraFieldType.allCases))
    #expect(recovered.sections[1].name == "账号恢复")
    #expect(recovered.sections[1].fields[0].label == "小学第一任班主任")
    #expect(recovered.sections[1].fields[0].value == "SecretTeacherAnswer99")
    #expect(recovered.sections[2].fields[2].region == "上海市徐汇区")
    #expect(recovered.sections[2].fields[2].postal == "200030")
}

@Test func rustKFS1WireFrameAndScopeFFIRoundTrip() throws {
    let header = Data(#"{"op":"PUT","spaceID":"sp_0123"}"#.utf8)
    let payload = Data("KFR1_encrypted_payload".utf8)
    let frame = try RustCryptoCore.encodeWireFrame(headerJSON: header, payload: payload)
    #expect(frame.count == 4 + 9 + header.count + payload.count)

    let body = frame.subdata(in: 4..<frame.count)
    let decoded = try RustCryptoCore.decodeWireFrame(body: body)
    #expect(decoded.headerJSON == header)
    #expect(decoded.payload == payload)

    // Corrupted magic fails closed.
    var badBody = body
    badBody[0] = 0x58 // 'X'
    #expect(throws: KeyfoldCryptoError.malformedEncoding) {
        try RustCryptoCore.decodeWireFrame(body: badBody)
    }

    let vid = try RustCryptoCore.generateVaultID()
    let scope1 = RustCryptoCore.computeSyncScope(vaultID: vid, generation: 1)
    let scope2 = RustCryptoCore.computeSyncScope(vaultID: vid, generation: 2)
    #expect(scope1.count == 32)
    #expect(scope1 != scope2)
}

@MainActor
@Test func endToEndLANPeerXWingPairingSyncConflictAndTwoParentMerge() async throws {
    let dirA = FileManager.default.temporaryDirectory.appendingPathComponent("KeyfoldPeerA-\(UUID().uuidString)", isDirectory: true)
    let dirB = FileManager.default.temporaryDirectory.appendingPathComponent("KeyfoldPeerB-\(UUID().uuidString)", isDirectory: true)
    defer {
        try? FileManager.default.removeItem(at: dirA)
        try? FileManager.default.removeItem(at: dirB)
    }

    let deviceA = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dirA))
    let deviceB = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dirB))
    defer {
        deviceA.stopLANServer()
        deviceB.stopLANServer()
    }

    // 1. Device A creates identity & adds encrypted credentials with custom fields.
    _ = try await deviceA.createIdentity(
        displayName: "Jianbo · 个人",
        glyph: .user,
        masterPassword: "shared-master-password-2026!",
        requireBiometry: false
    )
    let gh = try deviceA.saveLoginItem(
        title: "GitHub",
        domain: "github.com",
        username: "jianbo@example.com",
        password: "InitialPassword_V1!",
        notes: "Initial note",
        sections: [FieldSection(name: "账号恢复", fields: [
            ExtraField(type: .question, label: "第一只宠物", value: "Milo")
        ])]
    )

    // 2. Device B opens a real LAN X-Wing HPKE pairing receiver over TCP loopback.
    let (portB, _, receiverFP) = try await deviceB.startReceivingPairing(advertiseBonjour: false)
    #expect(portB > 0)

    // 3. Device A connects to Device B, verifies exact matching 6-group Rust X-Wing fingerprint,
    //    seals Secret Key + KFW1 via X-Wing HPKE, and transfers it over KFS1 wire frames.
    let (offer, senderFP) = try await deviceA.fetchPeerPairingOffer(host: "127.0.0.1", port: portB)
    #expect(senderFP == receiverFP)
    _ = try await deviceA.completeXWingPairingAsSender(offer: offer, code: try #require(deviceB.pairingCode), host: "127.0.0.1", port: portB)

    // 4. Device B now holds the paired profile LOCKED; must enter Master Password to unlock!
    #expect(deviceB.profiles.count == 1)
    #expect(!deviceB.isUnlocked)
    #expect(await deviceB.unlockSelectedIdentity(masterPassword: "shared-master-password-2026!"))

    // 5. Device A starts LAN server & Device B syncs directly over real TCP KFS1 frames!
    let portA = try await deviceA.startLANServer(advertiseBonjour: false)
    let syncSum = try await deviceB.syncWithLANPeer(host: "127.0.0.1", port: portA)
    #expect(syncSum.downloadedCount == 2) // 1 default VaultRecord + 1 LoginItem
    #expect(syncSum.checkpointVerified)
    #expect(deviceA.activeProfile?.pendingPeerCount == 0)
    #expect(deviceA.activeProfile?.lastPeerVerifiedAt != nil)
    #expect(deviceA.activeProfile?.trustedPeers.first?.lastVerifiedAt == deviceA.activeProfile?.lastPeerVerifiedAt)
    #expect(deviceB.items.count == 1)
    #expect(deviceB.items[0].password == "InitialPassword_V1!")
    #expect(deviceB.items[0].sections[0].fields[0].value == "Milo")
    if case .p2pVerified = deviceB.activeProfile?.honestSyncState {
        // Honest P2P verified status confirmed!
    } else {
        Issue.record("Expected .p2pVerified after direct LAN sync")
    }

    // 6. Both devices edit GitHub offline -> real concurrent conflict (`PreserveBranches`)!
    _ = try deviceA.saveLoginItem(
        existingID: gh.id,
        title: "GitHub",
        domain: "github.com",
        username: "jianbo@example.com",
        password: "MacOfflineEdit_V2A!",
        notes: "Edited on Mac"
    )
    _ = try deviceB.saveLoginItem(
        existingID: gh.id,
        title: "GitHub",
        domain: "github.com",
        username: "jianbo@example.com",
        password: "iPhoneOfflineEdit_V2B!",
        notes: "Edited on iPhone"
    )

    // Sync Device B <-> Device A over LAN -> BOTH diverging revisions preserved!
    let conflictSync = try await deviceB.syncWithLANPeer(host: "127.0.0.1", port: portA)
    #expect(conflictSync.conflictCount == 1)
    #expect(deviceB.conflicts.count == 1)
    let passwords = Set(deviceB.conflicts[0].branches.map(\.password))
    #expect(passwords == ["MacOfflineEdit_V2A!", "iPhoneOfflineEdit_V2B!"])

    // 7. Resolve conflict explicitly on Device B -> creates real 2-parent Merge revision!
    let merged = try deviceB.resolveConflict(
        itemID: gh.id,
        title: "GitHub",
        domain: "github.com",
        username: "jianbo@example.com",
        password: "MergedFinalPassword_V3!",
        notes: "Merged Mac + iPhone changes",
        sections: deviceB.conflicts[0].branches[0].sections
    )
    #expect(deviceB.conflicts.isEmpty)
    #expect(merged.password == "MergedFinalPassword_V3!")

    // 8. Sync converged 2-parent merge back to Device A -> Device A also converges to SingleHead!
    _ = try await deviceA.syncWithLANPeer(host: "127.0.0.1", port: portB)
    #expect(deviceA.conflicts.isEmpty)
    #expect(deviceA.items.first(where: { $0.id == gh.id })?.password == "MergedFinalPassword_V3!")
}

@MainActor
@Test func syncHubHonestUnverifiedStatusMissingParentPauseAndOfflineEmergencyRecovery() async throws {
    actor MockHubTransport: CiphertextTransport {
        private var store: [String: Data] = [:]

        func list(after cursor: Data?) async throws -> ObjectPage {
            let sorted = store.keys.sorted()
            let ids = try sorted.map { hex -> ObjectID in
                var d = Data(capacity: 32)
                var idx = hex.startIndex
                while idx < hex.endIndex {
                    let next = hex.index(idx, offsetBy: 2)
                    d.append(UInt8(hex[idx..<next], radix: 16)!)
                    idx = next
                }
                return try ObjectID(digest: d)
            }
            return ObjectPage(ids: ids, next: nil)
        }

        func put(_ object: SealedObject) async throws {
            let hex = object.id.digest.map { String(format: "%02x", $0) }.joined()
            store[hex] = object.bytes
        }

        func fetch(_ id: ObjectID, limit: Int) async throws -> Data {
            let hex = id.digest.map { String(format: "%02x", $0) }.joined()
            guard let bytes = store[hex] else { throw TransportError.missingObject }
            return bytes
        }

        func removeObject(hex: String) {
            store.removeValue(forKey: hex)
        }
    }

    let dirA = FileManager.default.temporaryDirectory.appendingPathComponent("KeyfoldHubA-\(UUID().uuidString)", isDirectory: true)
    let dirC = FileManager.default.temporaryDirectory.appendingPathComponent("KeyfoldHubC-\(UUID().uuidString)", isDirectory: true)
    defer {
        try? FileManager.default.removeItem(at: dirA)
        try? FileManager.default.removeItem(at: dirC)
    }

    let hub = MockHubTransport()
    let storageA = try EncryptedVaultStorage(rootDirectory: dirA)
    let deviceA = VaultController(keychain: InMemoryKeychainStore(), storage: storageA)
    let receipt = try await deviceA.createIdentity(
        displayName: "HubUser",
        glyph: .shield,
        masterPassword: "hub-master-password-2026!",
        requireBiometry: false
    )
    deviceA.initiateSynologyBinding(endpointURL: "https://nas.home.arpa:8443")
    deviceA.approveSynologyBinding()

    let v1 = try deviceA.saveLoginItem(title: "Cloudflare", domain: "dash.cloudflare.com", username: "ops@example.com", password: "CF_V1!")
    let v2 = try deviceA.saveLoginItem(existingID: v1.id, title: "Cloudflare", domain: "dash.cloudflare.com", username: "ops@example.com", password: "CF_V2!")

    // Push through hub -> honest status stays `.hubUnverified` (NEVER `.p2pVerified`)!
    let pushSum = try await deviceA.syncWithTransport(hub, channel: .synologyHub)
    #expect(pushSum.uploadedCount == 3) // 1 default VaultRecord + 2 LoginItem revisions
    #expect(!pushSum.checkpointVerified)
    let repeated = try await deviceA.syncWithTransport(hub, channel: .synologyHub)
    #expect(repeated.uploadedCount == 0)
    let secondHub = MockHubTransport()
    let migrated = try await deviceA.syncWithTransport(secondHub, channel: .synologyHub)
    #expect(migrated.uploadedCount == 3)
    if case .hubUnverified = deviceA.activeProfile?.honestSyncState {
        // Confirmed honest hub status!
    } else {
        Issue.record("Hub sync MUST remain .hubUnverified")
    }

    let mismatch = try await deviceA.syncWithTransport(
        hub, channel: .peerDirect, checkpointVerifier: { _, _ in .mismatch }
    )
    #expect(!mismatch.checkpointVerified)
    #expect(deviceA.activeProfile?.lastPeerVerifiedAt == nil)

    // Recover vault offline on a brand-new Device C using ONLY Emergency Kit (`KF1-...`) + Master Password + KFW1!
    let kfw1 = try storageA.loadWrappedRootKey(spaceID: receipt.profile.spaceIDString)
    let deviceC = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dirC))
    _ = try await deviceC.recoverIdentity(
        displayName: "HubUser · 恢复",
        glyph: .shield,
        emergencyKit: receipt.emergencyKitString,
        masterPassword: "hub-master-password-2026!",
        wrappedRootKeyEnvelope: kfw1,
        requireBiometry: false
    )

    // Simulate malicious / incomplete hub omitting genesis `v1` while serving `v2` -> MissingParent MUST pause sync!
    await hub.removeObject(hex: v1.objectIDHex)
    let gapSum = try await deviceC.syncWithTransport(hub, channel: .synologyHub)
    #expect(gapSum.missingParentHex != nil)
    #expect(deviceC.items.isEmpty) // Did NOT accept incomplete history!
    if case .historyGapPaused = deviceC.activeProfile?.honestSyncState {
        // Confirmed history gap protection!
    } else {
        Issue.record("Expected .historyGapPaused when hub omits parent revision")
    }

    // Restore missing genesis object on hub -> Device C now syncs & decrypts V2 cleanly!
    let v1Bytes = try storageA.loadSealedObject(objectIDHex: v1.objectIDHex, spaceID: receipt.profile.spaceIDString)
    try await hub.put(try SealedObject(sealedBytes: v1Bytes, limit: SyncEngine.maxObjectBytes))
    let okSum = try await deviceC.syncWithTransport(hub, channel: .synologyHub)
    #expect(okSum.missingParentHex == nil)
    #expect(deviceC.items.count == 1)
    #expect(deviceC.items[0].password == "CF_V2!")

    // Even a matching reply is stale if the user saved while awaiting that checkpoint.
    let stale = try await deviceA.syncWithTransport(hub, channel: .peerDirect) { _, _ in
        try await MainActor.run {
            _ = try deviceA.saveLoginItem(existingID: v2.id, title: v2.title, domain: v2.domain,
                                          username: v2.username, password: "edited-in-flight")
        }
        return .verified
    }
    #expect(!stale.checkpointVerified)
    #expect(deviceA.items.first?.password == "edited-in-flight")
    #expect(deviceA.activeProfile?.pendingHubCount == 1)
    let followUp = try await deviceA.syncWithTransport(hub, channel: .synologyHub)
    #expect(followUp.uploadedCount == 1)

    // Locked Device C pulls the latest blind ciphertext from hub WITHOUT holding VaultRootKey,
    // then decrypts "edited-in-flight" offline upon unlock!
    deviceC.lockCurrentSession()
    #expect(!deviceC.isUnlocked && deviceC.items.isEmpty)
    let blindPull = try await SyncEngine.syncBlindWhileLocked(
        transport: hub,
        channel: .synologyHub,
        vaultID: receipt.profile.vaultID,
        generation: receipt.profile.keyGeneration,
        spaceID: receipt.profile.spaceIDString,
        storage: try EncryptedVaultStorage(rootDirectory: dirC)
    )
    #expect(blindPull.downloaded == 1)
    try #require(await deviceC.unlockSelectedIdentity(masterPassword: "hub-master-password-2026!"))
    #expect(deviceC.items.first?.password == "edited-in-flight")
}

@MainActor
@Test func developerCredentialsEncryptedRoundTripQuickCopyAndAutofillIsolation() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("KeyfoldDevCreds-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let storage = try EncryptedVaultStorage(rootDirectory: tempDir)
    let controller = VaultController(keychain: InMemoryKeychainStore(), storage: storage)
    let receipt = try await controller.createIdentity(
        displayName: "DevOps",
        glyph: .work,
        masterPassword: "dev-vault-strong-password-2026!",
        requireBiometry: false
    )

    // 1. Standard Web Login (eligible for exact-domain autofill)
    _ = try controller.saveLoginItem(
        itemKind: .login,
        title: "Aliyun Console",
        domain: "aliyun.com",
        username: "admin@company.dev",
        password: "ConsolePassword#1"
    )

    // 2. API Credential (AK/SK) with console domain set — MUST NEVER appear in accounts(forDomain:)
    let akItem = try controller.saveLoginItem(
        itemKind: .apiCredential,
        title: "阿里云生产 OSS",
        domain: "aliyun.com",
        username: "LTAI5tKeyfoldProdAK001",
        password: "SuperSecretSKValue99887766",
        devMeta: DevCredentialMeta(
            provider: "Aliyun OSS",
            endpoint: "cn-hangzhou",
            envPrefix: "OSS",
            expiresAt: "2027-01-01",
            scope: "oss:PutObject,oss:GetObject"
        )
    )

    // 3. Server / SSH with PEM private key (domain intentionally empty!)
    let sshPem = "-----BEGIN OPENSSH PRIVATE KEY-----\nKEYFOLD_TEST_SSH_PEM_BODY_SECRET\n-----END OPENSSH PRIVATE KEY-----"
    let serverItem = try controller.saveLoginItem(
        itemKind: .server,
        title: "生产核心节点-01",
        domain: "",
        username: "deploy",
        password: "",
        devMeta: DevCredentialMeta(
            host: "10.24.0.15",
            port: "2222",
            sshPrivateKey: sshPem,
            jumpHost: "bastion.internal"
        )
    )

    // 4. Database credential
    let dbItem = try controller.saveLoginItem(
        itemKind: .database,
        title: "订单主库 PG",
        domain: "",
        username: "orders_rw",
        password: "PgStrongSecret#88",
        devMeta: DevCredentialMeta(
            host: "pg-prod.internal",
            port: "5432",
            dbEngine: "PostgreSQL",
            databaseName: "orders_prod",
            sslMode: "require"
        )
    )

    // 5. Secure Note (.env config)
    let noteItem = try controller.saveLoginItem(
        itemKind: .secureNote,
        title: "支付网关 .env",
        domain: "",
        username: "prod-env",
        password: "",
        notes: "STRIPE_WEBHOOK_SECRET=whsec_keyfold_secret_123",
        devMeta: DevCredentialMeta(noteFormat: "env")
    )

    // Strict Web-Autofill Isolation: ONLY the .login item matches aliyun.com!
    let aliyunAutofill = controller.accounts(forDomain: "aliyun.com")
    #expect(aliyunAutofill.count == 1)
    #expect(aliyunAutofill[0].itemKind == .login)
    #expect(aliyunAutofill[0].username == "admin@company.dev")

    // Quick-copy developer snippets
    #expect(akItem.quickCopySnippet?.value.contains("export OSS_ACCESS_KEY_ID='LTAI5tKeyfoldProdAK001'") == true)
    #expect(akItem.quickCopySnippet?.value.contains("export OSS_SECRET_ACCESS_KEY='SuperSecretSKValue99887766'") == true)
    #expect(serverItem.quickCopySnippet?.value == "ssh -J bastion.internal deploy@10.24.0.15 -p 2222")
    #expect(dbItem.quickCopySnippet == nil)
    #expect(noteItem.quickCopySnippet?.value == "STRIPE_WEBHOOK_SECRET=whsec_keyfold_secret_123")

    // Category filtering & search across devMeta
    #expect(controller.platformGroups(kindFilter: .apiCredential).count == 1)
    #expect(controller.platformGroups(kindFilter: .server).count == 1)
    #expect(controller.platformGroups(kindFilter: .database).count == 1)
    #expect(controller.platformGroups(kindFilter: .secureNote).count == 1)
    #expect(controller.platformGroups(matching: "10.24.0.15").count == 1)
    #expect(controller.platformGroups(matching: "orders_prod").count == 1)
    #expect(controller.platformGroups(matching: "cn-hangzhou").count == 1)

    // Zero plaintext on disk across ALL .kfobj files
    let spaceID = receipt.profile.spaceIDString
    let objectIDs = try storage.listSealedObjectIDs(spaceID: spaceID)
    #expect(objectIDs.count == 6) // 1 default VaultRecord + 5 items
    let forbiddenSecrets = [
        "LTAI5tKeyfoldProdAK001",
        "SuperSecretSKValue99887766",
        "KEYFOLD_TEST_SSH_PEM_BODY_SECRET",
        "PgStrongSecret#88",
        "whsec_keyfold_secret_123"
    ]
    for objID in objectIDs {
        let raw = try storage.loadSealedObject(objectIDHex: objID, spaceID: spaceID)
        for secret in forbiddenSecrets {
            #expect(raw.range(of: Data(secret.utf8)) == nil)
        }
    }

    // Lock, wipe memory, and unlock fresh from Rust KFR1 ciphertext on disk
    controller.lockCurrentSession()
    #expect(controller.items.isEmpty)
    let unlocked = await controller.unlockSelectedIdentity(masterPassword: "dev-vault-strong-password-2026!")
    #expect(unlocked)
    #expect(controller.items.count == 5)

    let reloadedAK = try #require(controller.items.first(where: { $0.id == akItem.id }))
    #expect(reloadedAK.itemKind == .apiCredential)
    #expect(reloadedAK.devMeta.provider == "Aliyun OSS")
    #expect(reloadedAK.devMeta.envPrefix == "OSS")
    #expect(reloadedAK.password == "SuperSecretSKValue99887766")

    let reloadedSSH = try #require(controller.items.first(where: { $0.id == serverItem.id }))
    #expect(reloadedSSH.itemKind == .server)
    #expect(reloadedSSH.devMeta.sshPrivateKey == sshPem)

    // Canonical schema validation: strict recordType + vaultId decode cleanly with default itemKind/devMeta
    let minimalCanonicalJSON = """
    {
      "recordType": "item",
      "id": "11111111-1111-1111-1111-111111111111",
      "vaultId": "22222222-2222-2222-2222-222222222222",
      "isDeleted": false,
      "title": "Minimal Canonical Site",
      "domains": ["canonical.example.com", "alt.example.com"],
      "username": "user",
      "password": "password",
      "notes": "",
      "isFavorite": false,
      "sections": [],
      "updatedAtMs": 1700000000000,
      "lastUsedAtMs": 1700000000000,
      "revisionIDBase64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "objectIDHex": "abc",
      "authorDeviceName": "iPhone",
      "keyGeneration": 1,
      "dualSignatureVerified": true
    }
    """.data(using: .utf8)!
    let decodedCanonical = try JSONDecoder().decode(LoginItem.self, from: minimalCanonicalJSON)
    #expect(decodedCanonical.itemKind == .login)
    #expect(decodedCanonical.domains == ["canonical.example.com", "alt.example.com"])
    #expect(decodedCanonical.vaultID == UUID(uuidString: "22222222-2222-2222-2222-222222222222"))
    #expect(decodedCanonical.devMeta == DevCredentialMeta())
}

@Test func otpAuthParserAndAppleVisionQRImageDecoding() throws {
    // 1. Standard otpauth:// URI, embedded text, raw Base32 & HOTP rejection
    let uri = "otpauth://totp/GitHub:alice%40example.com?secret=gezd-gnbv-gy3t-qojq-gezd-gnbv-gy3t-qojq&issuer=GitHub&algorithm=SHA1&digits=6&period=30"
    let parsed = try #require(OTPAuthParser.parse(uri))
    #expect(parsed.secret == "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
    #expect(parsed.issuer == "GitHub")
    #expect(parsed.account == "alice@example.com")
    #expect(parsed.period == 30)
    #expect(!parsed.useSha256)

    let embedded = try #require(OTPAuthParser.parse("请保存此 2FA 链接：otpauth://totp/Cloudflare:ops@dev.io?secret=JBSWY3DPEHPK3PXP&issuer=Cloudflare 勿泄露"))
    #expect(embedded.secret == "JBSWY3DPEHPK3PXP")
    #expect(embedded.issuer == "Cloudflare")
    #expect(embedded.account == "ops@dev.io")

    let raw = try #require(OTPAuthParser.parse("  jbsw y3dp ehpk 3pxp  "))
    #expect(raw.secret == "JBSWY3DPEHPK3PXP")
    #expect(OTPAuthParser.parse("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP&counter=1") == nil)

    // 2. Real CoreImage QR image -> Apple Vision VNDetectBarcodesRequest offline decode!
    let filter = try #require(CIFilter(name: "CIQRCodeGenerator"))
    filter.setValue(Data(uri.utf8), forKey: "inputMessage")
    filter.setValue("M", forKey: "inputCorrectionLevel")
    let output = try #require(filter.outputImage)
        .transformed(by: CGAffineTransform(scaleX: 8, y: 8))
    let padded = output.clampedToExtent()
        .cropped(to: output.extent.insetBy(dx: -32, dy: -32))
    let context = CIContext()
    let cgImage = try #require(context.createCGImage(padded, from: padded.extent))

    let decoded = try #require(AppleQRImageDecoder.decodeOTP(from: cgImage))
    #expect(decoded.secret == "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
    #expect(decoded.issuer == "GitHub")
    #expect(decoded.account == "alice@example.com")

    let totp = try RustCryptoCore.computeTotp(base32Secret: decoded.secret, timestamp: 59)
    #expect(totp.digits == "287082")
}

@Test func fiveLanguageLocalizationBundlesAndPlaceholderFormatting() throws {
    // Verify all 5 bundled `.lproj/Localizable.strings` resolve distinct translations + named placeholders
    let zhHans = kfTr("otp.liveValid", ["code": "287 082", "seconds": "15"], localeOverride: .zhHans)
    let zhHant = kfTr("otp.liveValid", ["code": "287 082", "seconds": "15"], localeOverride: .zhHant)
    let en = kfTr("otp.liveValid", ["code": "287 082", "seconds": "15"], localeOverride: .en)
    let ja = kfTr("otp.liveValid", ["code": "287 082", "seconds": "15"], localeOverride: .ja)
    let ru = kfTr("otp.liveValid", ["code": "287 082", "seconds": "15"], localeOverride: .ru)

    for str in [zhHans, zhHant, en, ja, ru] {
        #expect(str.contains("287 082"))
        #expect(str.contains("15"))
        #expect(!str.contains("{code}"))
        #expect(!str.contains("{seconds}"))
        #expect(str != "otp.liveValid")
    }
    #expect(zhHans.contains("验证码"))
    #expect(zhHant.contains("驗證碼"))
    #expect(en.contains("Valid"))
    #expect(ja.contains("有効"))
    #expect(ru.contains("Верно"))

    // Verify system locale detection maps Traditional/Simplified/JA/RU/EN cleanly
    #expect(KeyfoldLocale.detectSystemLprojCode(preferredLanguages: ["zh-Hant-TW"]) == "zh-Hant")
    #expect(KeyfoldLocale.detectSystemLprojCode(preferredLanguages: ["zh-Hans-CN"]) == "zh-Hans")
    #expect(KeyfoldLocale.detectSystemLprojCode(preferredLanguages: ["ja-JP"]) == "ja")
    #expect(KeyfoldLocale.detectSystemLprojCode(preferredLanguages: ["ru-RU"]) == "ru")
    #expect(KeyfoldLocale.detectSystemLprojCode(preferredLanguages: ["fr-FR"]) == "en")
}

@Test @MainActor func rustMigrationFFIAndOnePasswordZeroPlaintextImportRoundTrip() async throws {
    // 1. Discover active (1Password / Apple Passwords / FIDO CXF) & reserved (Chrome / Bitwarden / KeePass) providers from Rust FFI
    let providers = try RustMigrationCore.providers()
    #expect(providers.count == 6)
    #expect(providers[0].id == "onepassword")
    #expect(providers[0].isAvailable)
    #expect(providers[1].id == "apple_passwords")
    #expect(providers[1].isAvailable)
    #expect(providers[2].id == "cxf")
    #expect(providers[2].isAvailable)
    #expect(!providers[3].isAvailable)

    // 2. Parse a 1Password CSV containing Login + TOTP + API Credential + Secure Note via Rust FFI
    let csv = """
    Title,Url,Username,Password,OTPAuth,Favorite,Tags,Notes,Type
    GitHub,https://github.com/login,alice@mac.dev,Mac1P_Secret!99,otpauth://totp/GH:alice@mac.dev?secret=JBSWY3DPEHPK3PXP,true,dev,Main git,Login
    Aliyun OSS,https://oss.console.aliyun.com,LTAI5tMac1PAK,Mac1P_SecretSK!88,,false,cloud,Prod OSS,API Credential
    Prod Env,,,"",,false,ops,TOKEN=mac_1p_secret_777,Secure Note
    """

    let tmpDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-apple-mig-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let exportFile = tmpDir.appendingPathComponent("1password_export.csv")
    try Data(csv.utf8).write(to: exportFile)

    let preview = try RustMigrationCore.parse(
        providerId: "onepassword",
        filename: "1password_export.csv",
        data: Data(csv.utf8)
    )
    #expect(preview.detectedFormat == "1password_csv")
    #expect(preview.summary.totalItems == 3)
    #expect(preview.summary.loginCount == 1)
    #expect(preview.summary.apiCredentialCount == 1)
    #expect(preview.summary.secureNoteCount == 1)
    #expect(preview.summary.totpCount == 1)

    // 3. Commit into an isolated VaultController + shred temporary export CSV
    let storage = try EncryptedVaultStorage(rootDirectory: tmpDir.appendingPathComponent("vault", isDirectory: true))
    let keychain = InMemoryKeychainStore()
    let vault = VaultController(keychain: keychain, storage: storage)
    _ = try await vault.createIdentity(displayName: "Migration", glyph: .user, masterPassword: "mac-mig-master-2026!")

    let verifiedExport = try RustMigrationCore.readVerifiedMigrationFile(from: exportFile)
    let storedPrev = vault.storeMigrationPreview(
        preview,
        sourceURL: exportFile,
        sourceSHA256: verifiedExport.sha256,
        sourceIdentity: verifiedExport.identity
    )
    let report = await vault.commitStoredMigrationAsync(token: storedPrev.token, dedupPolicy: .skip)
    #expect(report.importedCount == 3)
    #expect(report.skippedCount == 0)
    #expect(report.failedCount == 0)
    #expect(report.canShredSourceFile)
    let shredTok = try #require(report.shredToken)
    #expect(FileManager.default.fileExists(atPath: exportFile.path))
    #expect(vault.shredLastCommittedMigrationSourceFile(token: shredTok))
    #expect(!FileManager.default.fileExists(atPath: exportFile.path))

    // 4. Verify ZERO plaintext on disk across the entire vault directory
    let vaultDir = tmpDir.appendingPathComponent("vault", isDirectory: true)
    let enumerator = FileManager.default.enumerator(at: vaultDir, includingPropertiesForKeys: nil)
    while let f = enumerator?.nextObject() as? URL {
        guard let bytes = try? Data(contentsOf: f) else { continue }
        let latin1 = String(data: bytes, encoding: .isoLatin1) ?? ""
        #expect(!latin1.contains("Mac1P_Secret!99"))
        #expect(!latin1.contains("JBSWY3DPEHPK3PXP"))
        #expect(!latin1.contains("Mac1P_SecretSK!88"))
        #expect(!latin1.contains("mac_1p_secret_777"))
    }

    // 5. Re-import with `.skip` skips all 3 duplicates; lock & unlock restores encrypted items cleanly
    let skipReport = vault.commitMigration(preview: preview, dedupPolicy: .skip)
    #expect(skipReport.importedCount == 0)
    #expect(skipReport.skippedCount == 3)

    vault.lockCurrentSession()
    let unlocked = await vault.unlockSelectedIdentity(masterPassword: "mac-mig-master-2026!")
    #expect(unlocked)
    #expect(vault.items.count == 3)
    let gh = try #require(vault.items.first(where: { $0.domain == "github.com" }))
    #expect(gh.password == "Mac1P_Secret!99")
    let ghOtpVal = try #require(gh.primaryOTPField?.value)
    #expect(ghOtpVal.contains("secret=JBSWY3DPEHPK3PXP"))
    #expect(ghOtpVal.contains("issuer=GH"))
    #expect(OTPAuthParser.parse(ghOtpVal)?.secret == "JBSWY3DPEHPK3PXP")
}

@Test func editingAFieldKeepsLiteralNamesAndSecrets() throws {
    let id = try #require(UUID(uuidString: "6B667572-6C0F-4000-8000-000000000001"))
    let name = ExtraField(id: id, type: .text, label: "Renamed")
    #expect(name.editedValue(" Sales ") == " Sales ")
    #expect(name.editedValue(" ") == " ")
    #expect(ExtraField(type: .text, label: "databaseName").editedValue(" Sales ") == "Sales")
    #expect(ExtraField(type: .password, label: "Secret").editedValue(" ") == " ")
}

@Test func connectionWarningsKeepTheFullItemTitle() {
    let message = MigrationSummaryDTO.warningMessage("multiple_connections:DB:Ops")
    #expect(message.contains("DB:Ops") && !message.contains("multiple_connections"))
    let protected = MigrationSummaryDTO.warningMessage("url_embedded_userinfo:DB:Ops")
    #expect(protected.contains("DB:Ops") && !protected.contains("url_embedded_userinfo"))
    let user = MigrationSummaryDTO.warningMessage("retained_values:conflicting_api_username:DB:Ops")
    let provider = MigrationSummaryDTO.warningMessage("retained_values:conflicting_api_provider:DB:Ops")
    #expect(user.contains("DB:Ops") && user.contains(kfTr("migrate.reviewField.conflicting_api_username")))
    #expect(provider.contains("DB:Ops") && provider.contains(kfTr("migrate.reviewField.conflicting_api_provider")))
    #expect(user != provider)
    for reason in [
        "host", "port", "jump_host", "invalid_url_scope", "invalid_totp", "malformed_credential",
        "password_history_not_migrated", "unreadable_item", "account_credentials",
        "malformed_account_items", "malformed_credentials_container", "unreadable_credential",
        "rejected_passkey", "malformed_api_key", "malformed_basic_auth", "unsupported_type",
        "totp_without_secret", "rejected_totp", "conflicting_totp_params", "partial_totp", "rejected_credential",
        "empty_item", "passkey_conflict", "truncated_csv_row", "invalid_csv_quote",
        "unexpected_csv_data", "missing_password_column", "unknown_csv_column", "additional_password",
        "additional_column", "android_app_scope", "multiple_collection_membership", "unresolved_collection_link",
    ] {
        let reminder = MigrationSummaryDTO.warningMessage("review_input:\(reason):DB:Ops")
        #expect(reminder == kfTr("migrate.reviewInput." + reason, ["title": "DB:Ops"]))
        #expect(reminder.contains("DB:Ops"))
    }
    let outside = MigrationSummaryDTO.warningMessage("review_input:document_credentials:")
    #expect(outside.contains("CXF") && !outside.contains("document_credentials"))
    let empty = MigrationSummaryDTO.warningMessage("empty_password_conflict:DB:Ops")
    #expect(empty == kfTr("migrate.emptyPasswordConflict", ["title": "DB:Ops"]))
    let untitled = MigrationSummaryDTO.warningMessage("retained_values:conflicting_wifi_secret:")
    #expect(untitled.contains(kfTr("migrate.untitledItem")))
    #expect(MigrationSummaryDTO.warningMessage("credential_not_imported") == kfTr("migrate.credentialSkipped"))
    #expect(MigrationSummaryDTO.warningMessage("other:DB:Ops") == "other:DB:Ops")
}

@Test func consolidatedServerAndDatabaseAddressParsingPreservesHiddenFields() throws {
    let malformed = RustMigrationCore.resolveDevEndpoint(host: "db.example", port: "70000")
    #expect(malformed.dbDisplayPort == "70000")
    #expect(malformed.port.isEmpty)

    // 1. Server host[:port] + optional user@ extraction + preserving jumpHost/sshPublicKey
    let existingSrv = DevCredentialMeta(host: "10.0.0.1", port: "2222", sshPublicKey: "ssh-ed25519 AAAA", jumpHost: "bastion.corp")
    #expect(existingSrv.formattedServerAddress == "10.0.0.1:2222")

    let parsedSrv = try existingSrv.applyingServerAddress("ssh://deploy@10.24.0.15:2200", currentUsername: "")
    #expect(parsedSrv.meta.host == "10.24.0.15")
    #expect(parsedSrv.meta.port == "2200")
    #expect(parsedSrv.username == "deploy")
    #expect(parsedSrv.meta.jumpHost == "bastion.corp")
    #expect(parsedSrv.meta.sshPublicKey == "ssh-ed25519 AAAA")

    let supplemented = try DevCredentialMeta(port: "2222").applyingServerAddress("app.example", currentUsername: "ops")
    #expect(supplemented.meta.formattedServerAddress == "app.example:2222")
    let defaultPortSrv = try existingSrv.applyingServerAddress("prod-02.internal", currentUsername: "ops")
    #expect(defaultPortSrv.meta.host == "prod-02.internal")
    #expect(defaultPortSrv.meta.port == "22")
    #expect(defaultPortSrv.username == "ops")
    #expect(defaultPortSrv.meta.formattedServerAddress == "prod-02.internal")

    // IPv6 host + port
    let ipv6Srv = try DevCredentialMeta().applyingServerAddress("[2001:db8::1]:2222", currentUsername: "root")
    #expect(ipv6Srv.meta.host == "2001:db8::1")
    #expect(ipv6Srv.meta.port == "2222")
    #expect(ipv6Srv.meta.formattedServerAddress == "[2001:db8::1]:2222")

    // 2. Database host[:port][/db] + full DSN auto-fill + sslMode preservation
    let existingDb = DevCredentialMeta(host: "pg-old.internal", port: "5432", dbEngine: "PostgreSQL", databaseName: "orders", sslMode: "verify-full")
    #expect(existingDb.formattedDatabaseAddress == "pg-old.internal:5432/orders")

    let simpleDb = try existingDb.applyingDatabaseAddress("db.prod:5433/billing", selectedEngine: "PostgreSQL", currentUsername: "rw", currentPassword: "secret")
    #expect(simpleDb.meta.host == "db.prod")
    #expect(simpleDb.meta.port == "5433")
    #expect(simpleDb.meta.databaseName == "billing")
    #expect(simpleDb.meta.sslMode == "verify-full")

    let dsnDb = try DevCredentialMeta().applyingDatabaseAddress(
        "postgresql://admin:P%40ss@pg-prod.internal:5432/orders_prod?sslmode=require",
        selectedEngine: "MySQL",
        currentUsername: "",
        currentPassword: ""
    )
    #expect(dsnDb.meta.dbEngine == "PostgreSQL")
    #expect(dsnDb.meta.host == "pg-prod.internal")
    #expect(dsnDb.meta.port == "5432")
    #expect(dsnDb.meta.databaseName == "orders_prod")
    #expect(dsnDb.meta.sslMode == "require")
    #expect(dsnDb.username == "admin")
    #expect(dsnDb.password == "P@ss")

    let portInferred = try DevCredentialMeta().applyingDatabaseAddress("mysql.internal:3306/shop", currentUsername: "root", currentPassword: "pw")
    #expect(portInferred.meta.dbEngine == "MySQL")
    #expect(portInferred.meta.host == "mysql.internal")
    #expect(portInferred.meta.port == "3306")
    #expect(portInferred.meta.databaseName == "shop")
}

@MainActor
@Test func autoFillIdentitySyncStrictLoginIsolationAndBiometricQuickUnlockRoundTrip() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("KeyfoldAutoFill-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let keychain = InMemoryKeychainStore()
    let storage = try EncryptedVaultStorage(rootDirectory: tempDir)
    let controller = VaultController(keychain: keychain, storage: storage)

    let receipt = try await controller.createIdentity(
        displayName: "AutoFillUser",
        glyph: .shield,
        masterPassword: "autofill-strong-master-2026!",
        requireBiometry: false
    )

    // Save 1 login with OTP, 1 login without OTP, and 4 non-login items (must NEVER be indexed!)
    let gh = try controller.saveLoginItem(
        itemKind: .login,
        title: "GitHub",
        domain: "github.com",
        username: "dev@example.com",
        password: "GhSecretPassword!1",
        sections: [FieldSection(name: "", fields: [ExtraField(type: .otp, label: "2FA", value: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")])]
    )
    let cf = try controller.saveLoginItem(
        itemKind: .login,
        title: "Cloudflare",
        domain: "dash.cloudflare.com",
        username: "ops@example.com",
        password: "CfSecretPassword!2"
    )
    _ = try controller.saveLoginItem(
        itemKind: .apiCredential,
        title: "Aliyun OSS",
        domain: "aliyun.com",
        username: "LTAI5tSecretAK",
        password: "SecretSKValue!3"
    )
    _ = try controller.saveLoginItem(
        itemKind: .server,
        title: "Prod SSH",
        domain: "",
        username: "deploy",
        password: "SshPassword!4",
        devMeta: DevCredentialMeta(host: "10.24.0.15", port: "2222")
    )
    _ = try controller.saveLoginItem(
        itemKind: .database,
        title: "Orders PG",
        domain: "",
        username: "orders_rw",
        password: "DbPassword!5",
        devMeta: DevCredentialMeta(host: "pg.internal", port: "5432", dbEngine: "PostgreSQL", databaseName: "orders")
    )
    _ = try controller.saveLoginItem(
        itemKind: .secureNote,
        title: "Prod .env",
        domain: "",
        username: "",
        password: "",
        notes: "API_SECRET=very_secret"
    )

    // 1. Strict AutoFill index isolation: ONLY .login items appear (with registrable site domain for subdomain coverage), ZERO passwords, exact rank & OTP flags
    let entries = AutoFillIdentitySync.buildIndexEntries(
        items: controller.items,
        spaceID: receipt.profile.spaceIDString,
        defaultAccountIDs: ["github.com": gh.id]
    )
    #expect(entries.count == 3)
    #expect(entries.allSatisfy { $0.recordRef.itemID == gh.id || $0.recordRef.itemID == cf.id })
    let ghEntry = try #require(entries.first(where: { $0.domain == "github.com" }))
    #expect(ghEntry.username == "dev@example.com")
    #expect(ghEntry.hasOTP == true)
    #expect(ghEntry.rank >= 100)
    let parsedRef = try #require(AutoFillRecordRef.parse(ghEntry.recordRef.encoded))
    #expect(parsedRef.spaceID == receipt.profile.spaceIDString)
    #expect(parsedRef.itemID == gh.id)

    let cfEntry = try #require(entries.first(where: { $0.domain == "dash.cloudflare.com" }))
    #expect(cfEntry.hasOTP == false)
    #expect(cfEntry.recordRef.itemID == cf.id)
    let cfRootEntry = try #require(entries.first(where: { $0.domain == "cloudflare.com" }))
    #expect(cfRootEntry.recordRef.itemID == cf.id)

    // 2. Domain normalizer blocks Punycode homographs & extracts URL hosts cleanly
    #expect(AutoFillIdentitySync.normalizeDomain(from: "https://GitHub.com/login", isURL: true) == "github.com")
    #expect(AutoFillIdentitySync.normalizeDomain(from: "xn--githb-9ua.com", isURL: false) == nil)
    #expect(AutoFillIdentitySync.normalizeDomain(from: "not a domain", isURL: false) == nil)

    // 3. Biometry-gated Quick Unlock root-key lifecycle (zero Argon2id RAM unlock for AutoFill extension)
    #expect(!controller.biometricQuickUnlockEnabled)
    try controller.setBiometricQuickUnlockEnabled(true)
    #expect(controller.biometricQuickUnlockEnabled)

    controller.lockCurrentSession()
    #expect(!controller.isUnlocked)
    #expect(controller.items.isEmpty)

    let quickUnlocked = await controller.unlockSelectedIdentityWithBiometry(reason: "UnitTest")
    #expect(quickUnlocked)
    #expect(controller.isUnlocked)
    #expect(controller.items.count == 6)
    #expect(controller.items.first(where: { $0.id == gh.id })?.password == "GhSecretPassword!1")

    // Disabling quick unlock wipes the stored root-key copy immediately
    try controller.setBiometricQuickUnlockEnabled(false)
    #expect(!controller.biometricQuickUnlockEnabled)
    controller.lockCurrentSession()
    let shouldFail = await controller.unlockSelectedIdentityWithBiometry(reason: "UnitTest")
    #expect(!shouldFail)
}

@MainActor
@Test func multiVaultCRUDMoveDeleteStrategiesSyncAndMigrationVaultAllocation() async throws {
    let dirA = FileManager.default.temporaryDirectory.appendingPathComponent("KeyfoldMultiVaultA-\(UUID().uuidString)", isDirectory: true)
    let dirB = FileManager.default.temporaryDirectory.appendingPathComponent("KeyfoldMultiVaultB-\(UUID().uuidString)", isDirectory: true)
    defer {
        try? FileManager.default.removeItem(at: dirA)
        try? FileManager.default.removeItem(at: dirB)
    }

    let devA = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dirA))
    let devB = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dirB))
    let pw = "multi-vault-master-2026!"

    // 1. New account auto-seeds exactly one default vault
    _ = try await devA.createIdentity(displayName: "Alice", glyph: .user, masterPassword: pw, requireBiometry: false)
    #expect(devA.vaults.count == 1)
    let personalVault = try #require(devA.defaultVault)
    #expect(personalVault.isDefault)

    // Cannot delete the last remaining vault
    #expect(throws: VaultActionError.cannotDeleteLastVault) {
        try devA.deleteVault(id: personalVault.id, strategy: .deleteItems)
    }

    // 2. Create Work & DevOps vaults; reject empty & duplicate names
    #expect(throws: VaultActionError.emptyVaultName) {
        _ = try devA.createVault(name: "   ", icon: .work, color: .emerald)
    }
    let workVault = try devA.createVault(name: "Work", icon: .work, color: .emerald, notes: "Company accounts")
    let devopsVault = try devA.createVault(name: "DevOps", icon: .server, color: .amber, notes: "Production infra")
    #expect(devA.vaults.count == 3)
    #expect(throws: VaultActionError.duplicateVaultName) {
        _ = try devA.createVault(name: "work", icon: .lock, color: .slate)
    }

    // Rename & change color/icon of Work vault
    let renamedWork = try devA.updateVault(
        id: workVault.id,
        name: "Engineering",
        icon: .shield,
        color: .teal,
        notes: "Updated team notes",
        isDefault: nil
    )
    #expect(renamedWork.name == "Engineering")
    #expect(renamedWork.icon == .shield)
    #expect(renamedWork.color == .teal)

    // 3. Save items into distinct vaults & verify per-vault filtering + cross-vault same-username isolation
    let personalGh = try devA.saveLoginItem(
        vaultID: personalVault.id,
        title: "GitHub Personal",
        domain: "github.com",
        username: "alice@example.com",
        password: "PersonalPassword!1"
    )
    let workGh = try devA.saveLoginItem(
        vaultID: renamedWork.id,
        title: "GitHub Engineering",
        domain: "github.com",
        username: "alice@example.com", // Allowed because it lives in a different vault!
        password: "WorkPassword!2"
    )
    let prodServer = try devA.saveLoginItem(
        vaultID: devopsVault.id,
        itemKind: .server,
        title: "Prod Bastion",
        domain: "",
        username: "deploy",
        password: "BastionPassword!3",
        devMeta: DevCredentialMeta(host: "10.0.0.10", port: "22")
    )
    #expect(devA.itemCount(inVault: personalVault.id) == 1)
    #expect(devA.itemCount(inVault: renamedWork.id) == 1)
    #expect(devA.itemCount(inVault: devopsVault.id) == 1)
    #expect(devA.platformGroups(vaultID: renamedWork.id).count == 1)
    #expect(devA.accounts(forDomain: "github.com", vaultID: personalVault.id).map(\.id) == [personalGh.id])
    #expect(devA.accounts(forDomain: "github.com", vaultID: renamedWork.id).map(\.id) == [workGh.id])

    // 4. Move item across vaults & verify persistence across lock/unlock
    let movedServer = try devA.moveItem(prodServer.id, toVault: renamedWork.id)
    #expect(movedServer.vaultID == renamedWork.id)
    #expect(devA.itemCount(inVault: renamedWork.id) == 2)
    #expect(devA.itemCount(inVault: devopsVault.id) == 0)

    // 5. Pair Device B & sync all 3 vaults + items over real LAN KFS1
    let (portB, _, _) = try await devB.startReceivingPairing(advertiseBonjour: false)
    let (offer, _) = try await devA.fetchPeerPairingOffer(host: "127.0.0.1", port: portB)
    _ = try await devA.completeXWingPairingAsSender(offer: offer, code: try #require(devB.pairingCode), host: "127.0.0.1", port: portB)
    #expect(await devB.unlockSelectedIdentity(masterPassword: pw))
    let portA = try await devA.startLANServer(advertiseBonjour: false)
    _ = try await devB.syncWithLANPeer(host: "127.0.0.1", port: portA)
    #expect(devB.vaults.count == 3)
    #expect(devB.items.count == 3)
    #expect(devB.vault(for: movedServer.vaultID)?.name == "Engineering")

    // 6. Strategy A: Delete default vault (`personalVault`) while moving its items into `Engineering` -> promotes `Engineering` to default!
    try devA.deleteVault(id: personalVault.id, strategy: .moveItems(targetVaultID: renamedWork.id))
    #expect(devA.vaults.count == 2)
    #expect(devA.vault(for: personalVault.id) == nil)
    #expect(devA.defaultVault?.id == renamedWork.id)
    #expect(devA.items.first(where: { $0.id == personalGh.id })?.vaultID == renamedWork.id)

    // 7. Strategy B: Put a throwaway item in `DevOps` and delete `DevOps` WITH all its items
    let doomedItem = try devA.saveLoginItem(
        vaultID: devopsVault.id,
        title: "Temp Key",
        domain: "temp.internal",
        username: "tmp",
        password: "TmpPassword!4"
    )
    try devA.deleteVault(id: devopsVault.id, strategy: .deleteItems)
    #expect(devA.vaults.count == 1)
    #expect(devA.vault(for: devopsVault.id) == nil)
    #expect(devA.items.first(where: { $0.id == doomedItem.id }) == nil)

    // Sync tombstones to Device B -> deleted vaults & doomed item MUST vanish and NEVER resurrect!
    _ = try await devB.syncWithLANPeer(host: "127.0.0.1", port: portA)
    #expect(devB.vaults.count == 1)
    #expect(devB.defaultVault?.id == renamedWork.id)
    #expect(devB.items.first(where: { $0.id == doomedItem.id }) == nil)
    #expect(devB.items.count == 3)

    // Lock & unlock Device B from disk -> tombstones persist cleanly
    devB.lockCurrentSession()
    #expect(await devB.unlockSelectedIdentity(masterPassword: pw))
    #expect(devB.vaults.count == 1)
    #expect(devB.items.count == 3)

    // 8. 1Password migration `.preserveSourceVaults` auto-creates matching source vaults
    let opRawJSON = Data("""
    {"accounts":[{"vaults":[
      {"attrs":{"name":"Finance"},"items":[{"uuid":"f1","categoryUuid":"001","state":"active",
        "overview":{"title":"Bank Portal","url":"https://bank.example.com"},
        "details":{"loginFields":[{"designation":"username","value":"alice"},{"designation":"password","value":"BankPassword!9"}]}}]},
      {"attrs":{"name":"ServerOps"},"items":[{"uuid":"s1","categoryUuid":"110","state":"active",
        "overview":{"title":"Edge Node","url":"10.1.2.3"},
        "details":{"loginFields":[{"designation":"username","value":"root"},{"designation":"password","value":"EdgePassword!9"}]}}]}
    ]}]}
    """.utf8)
    let previewDTO = try RustMigrationCore.parse(providerId: "onepassword", filename: "export.json", data: opRawJSON)
    #expect(Set(previewDTO.summary.vaultNames) == ["Finance", "ServerOps"])
    let report = devA.commitMigration(
        preview: previewDTO,
        dedupPolicy: .skip,
        vaultMode: .preserveSourceVaults
    )
    #expect(report.importedCount == 2)
    #expect(report.createdVaultsCount == 2)
    #expect(devA.vaults.contains(where: { $0.name == "Finance" }))
    #expect(devA.vaults.contains(where: { $0.name == "ServerOps" }))
    let financeVault = try #require(devA.vaults.first(where: { $0.name == "Finance" }))
    #expect(devA.itemCount(inVault: financeVault.id) == 1)
}

@MainActor
@Test func emergencyKitPDFExportAndEncryptedSecureNoteVaultStorage() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("KeyfoldKitExport-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let storage = try EncryptedVaultStorage(rootDirectory: dir)
    let controller = VaultController(keychain: InMemoryKeychainStore(), storage: storage)
    let masterPw = "UniqueMasterPass_NeverInKit_2026!"
    let receipt = try await controller.createIdentity(
        displayName: "个人/测试",
        glyph: .user,
        masterPassword: masterPw,
        requireBiometry: false
    )

    // 1. In-memory printable PDF generation (valid %PDF-, sanitized filename, NEVER embeds master password)
    let payload = try controller.loadEmergencyKitPayloadForActiveProfile()
    #expect(payload.emergencyKitString == receipt.emergencyKitString)
    #expect(payload.groups.count == 14)
    #expect(EmergencyKitExporter.suggestedFilename(for: "个人/测试").hasSuffix(".pdf"))
    let pdfBytes = try EmergencyKitExporter.renderPDF(payload: payload)
    #expect(pdfBytes.starts(with: Data("%PDF-".utf8)))
    #expect(pdfBytes.count > 1024)
    #expect(pdfBytes.range(of: Data(masterPw.utf8)) == nil)

    // 2. Save Emergency Kit into default vault as a favorited Secure Note with masked password field
    #expect(!controller.hasEmergencyKitItemInVault())
    let stored = try controller.saveEmergencyKitToDefaultVault()
    #expect(controller.hasEmergencyKitItemInVault())
    #expect(stored.itemKind == .secureNote)
    #expect(stored.vaultID == controller.defaultVault?.id)
    #expect(stored.isFavorite)
    #expect(stored.devMeta.noteFormat == VaultController.emergencyKitNoteFormat)
    #expect(stored.password.isEmpty)
    #expect(!stored.notes.contains(masterPw))
    let secretField = try #require(stored.sections.flatMap(\.fields).first(where: { $0.type == .password }))
    #expect(secretField.value == receipt.emergencyKitString)

    // 3. Idempotent re-save updates in-place without duplicating
    let storedAgain = try controller.saveEmergencyKitToDefaultVault()
    #expect(storedAgain.id == stored.id)
    #expect(controller.items.count == 1)

    // 4. Strictly isolated from web & system AutoFill
    #expect(controller.accounts(forDomain: receipt.profile.spaceIDString).isEmpty)
    let autofillEntries = AutoFillIdentitySync.buildIndexEntries(
        items: controller.items,
        spaceID: receipt.profile.spaceIDString,
        defaultAccountIDs: [:]
    )
    #expect(autofillEntries.isEmpty)

    // 5. Zero plaintext leak on disk (neither Emergency Key nor Master Password appears in .kfobj files)
    let objIDs = try storage.listSealedObjectIDs(spaceID: receipt.profile.spaceIDString)
    for oid in objIDs {
        let raw = try storage.loadSealedObject(objectIDHex: oid, spaceID: receipt.profile.spaceIDString)
        #expect(raw.range(of: Data(receipt.emergencyKitString.utf8)) == nil)
        #expect(raw.range(of: Data(masterPw.utf8)) == nil)
    }

    // 6. Survives lock & fresh unlock from disk
    controller.lockCurrentSession()
    #expect(await controller.unlockSelectedIdentity(masterPassword: masterPw))
    #expect(controller.hasEmergencyKitItemInVault())
    let reloadedField = try #require(controller.items.first?.sections.flatMap(\.fields).first(where: { $0.type == .password }))
    #expect(reloadedField.value == receipt.emergencyKitString)
}

@MainActor
@Test func archiveRecentlyDeletedRetentionExpiryAndP2PSync() async throws {
    let dirA = FileManager.default.temporaryDirectory.appendingPathComponent("KeyfoldLifecycleA-\(UUID().uuidString)", isDirectory: true)
    let dirB = FileManager.default.temporaryDirectory.appendingPathComponent("KeyfoldLifecycleB-\(UUID().uuidString)", isDirectory: true)
    defer {
        try? FileManager.default.removeItem(at: dirA)
        try? FileManager.default.removeItem(at: dirB)
    }

    let devA = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dirA))
    let devB = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dirB))
    let pw = "synthetic-cycle-phrase!"

    let receipt = try await devA.createIdentity(displayName: "Lifecycle", glyph: .user, masterPassword: pw, requireBiometry: false)
    let workVault = try devA.createVault(name: "Work", icon: .work, color: .emerald)

    let itemKeep = try devA.saveLoginItem(title: "GitHub", domain: "github.com", username: "keep@dev", password: "pw1")
    let itemArchive = try devA.saveLoginItem(vaultID: workVault.id, title: "Old Jira", domain: "jira-archive.test", username: "arch@dev", password: "pw2")
    let itemTrash = try devA.saveLoginItem(title: "Temp Portal", domain: "temp-portal.test", username: "trash@dev", password: "pw3")
    let itemPerm = try devA.saveLoginItem(title: "Burn After", domain: "burn-after.test", username: "burn@dev", password: "pw4")
    #expect(devA.items.count == 4)

    // 1. Archive removes item from active list, domain lookup, and AutoFill index
    let archived = try devA.archiveItem(itemArchive.id)
    #expect(archived.isArchived)
    #expect(archived.archivedAt != nil)
    #expect(devA.items.count == 3)
    #expect(devA.archivedItems.count == 1)
    #expect(devA.accounts(forDomain: "jira-archive.test").isEmpty)
    let afEntries = AutoFillIdentitySync.buildIndexEntries(items: devA.items, spaceID: receipt.profile.spaceIDString)
    #expect(!afEntries.contains(where: { $0.recordRef.itemID == itemArchive.id }))

    // Unarchive restores back to active list, then archive again for sync check
    let unarchived = try devA.unarchiveItem(itemArchive.id)
    #expect(!unarchived.isArchived)
    #expect(devA.items.count == 4)
    #expect(devA.archivedItems.isEmpty)
    #expect(devA.accounts(forDomain: "jira-archive.test").count == 1)
    _ = try devA.archiveItem(itemArchive.id)

    // 2. Delete moves item into Recently Deleted (30-day retention), excluded from active & AutoFill
    // A whole second: with a fractional one, `t0 + 29 days - t0` is not exactly 29 days in
    // floating point, and the day count below lands on either side of the boundary.
    let t0 = Date(timeIntervalSinceReferenceDate: Date().timeIntervalSinceReferenceDate.rounded(.down))
    try devA.deleteItem(itemTrash.id, at: t0)
    #expect(devA.items.count == 2)
    #expect(devA.deletedItems.count == 1)
    #expect(devA.accounts(forDomain: "temp-portal.test").isEmpty)
    let trashed = try #require(devA.deletedItems.first)
    #expect(trashed.id == itemTrash.id)
    #expect(trashed.daysRemainingInRecentlyDeleted(at: t0) == 30)
    #expect(trashed.daysRemainingInRecentlyDeleted(at: t0.addingTimeInterval(29 * 86_400)) == 1)
    #expect(!trashed.isExpiredInRecentlyDeleted(at: t0.addingTimeInterval(29 * 86_400)))
    #expect(trashed.isExpiredInRecentlyDeleted(at: t0.addingTimeInterval(30 * 86_400)))

    // Restore from Recently Deleted returns item to active list, then delete again
    let restored = try devA.restoreDeletedItem(itemTrash.id)
    #expect(!restored.isDeleted)
    #expect(restored.deletedAt == nil)
    #expect(devA.items.count == 3)
    #expect(devA.deletedItems.isEmpty)
    try devA.deleteItem(itemTrash.id, at: t0)

    // 3. Permanent delete removes item from both active and Recently Deleted permanently
    try devA.deleteItem(itemPerm.id, at: t0)
    #expect(devA.deletedItems.count == 2)
    try devA.permanentlyDeleteItem(itemPerm.id)
    #expect(devA.deletedItems.count == 1)
    #expect(!devA.items.contains(where: { $0.id == itemPerm.id }))
    #expect(!devA.archivedItems.contains(where: { $0.id == itemPerm.id }))
    #expect(!devA.deletedItems.contains(where: { $0.id == itemPerm.id }))

    // 4. Lock wipes archivedItems & deletedItems from RAM; unlock reconstructs them faithfully
    devA.lockCurrentSession()
    #expect(devA.items.isEmpty)
    #expect(devA.archivedItems.isEmpty)
    #expect(devA.deletedItems.isEmpty)
    #expect(await devA.unlockSelectedIdentity(masterPassword: pw))
    #expect(devA.items.map(\.id) == [itemKeep.id])
    #expect(devA.archivedItems.map(\.id) == [itemArchive.id])
    #expect(devA.deletedItems.map(\.id) == [itemTrash.id])

    // 5. Real LAN P2P sync replicates active, archived, recently deleted, and permanently deleted states
    let (portB, _, _) = try await devB.startReceivingPairing(advertiseBonjour: false)
    let (offer, _) = try await devA.fetchPeerPairingOffer(host: "127.0.0.1", port: portB)
    _ = try await devA.completeXWingPairingAsSender(offer: offer, code: try #require(devB.pairingCode), host: "127.0.0.1", port: portB)
    #expect(await devB.unlockSelectedIdentity(masterPassword: pw))
    let portA = try await devA.startLANServer(advertiseBonjour: false)
    _ = try await devB.syncWithLANPeer(host: "127.0.0.1", port: portA)
    #expect(devB.items.map(\.id) == [itemKeep.id])
    #expect(devB.archivedItems.map(\.id) == [itemArchive.id])
    #expect(devB.deletedItems.map(\.id) == [itemTrash.id])

    // 6. Auto-purge after 30 days permanently removes expired Recently Deleted items
    let purgedBefore = try devA.purgeExpiredDeletedItems(at: t0.addingTimeInterval(29 * 86_400))
    #expect(purgedBefore == 0)
    #expect(devA.deletedItems.count == 1)

    let purgedAfter = try devA.purgeExpiredDeletedItems(at: t0.addingTimeInterval(30 * 86_400 + 60))
    #expect(purgedAfter == 1)
    #expect(devA.deletedItems.isEmpty)

    // Survives fresh unlock without resurrecting expired item
    devA.lockCurrentSession()
    #expect(await devA.unlockSelectedIdentity(masterPassword: pw))
    #expect(devA.deletedItems.isEmpty)

    // 7. Deleting archived item -> Recently Deleted -> Empty Recently Deleted
    try devA.deleteItem(itemArchive.id)
    #expect(devA.archivedItems.isEmpty)
    #expect(devA.deletedItems.count == 1)
    let emptied = try devA.emptyRecentlyDeleted()
    #expect(emptied == 1)
    #expect(devA.deletedItems.isEmpty)
}

@MainActor
@Test func onlyIdentifyingFieldsAreRequiredWhenSavingItems() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("KeyfoldTest-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }
    let controller = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir)
    )
    let receipt = try await controller.createIdentity(
        displayName: "Optional Fields",
        glyph: .user,
        masterPassword: "optional-fields-pass-2026!",
        requireBiometry: false
    )

    // A login needs neither a username nor a password: a name, or just a domain, is enough.
    let codeOnly = try controller.saveLoginItem(
        title: "",
        domain: "github.com",
        username: "",
        password: "",
        sections: [FieldSection(name: "", fields: [
            ExtraField(type: .otp, label: "一次性密码", value: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        ])]
    )
    #expect(!codeOnly.title.isEmpty)
    #expect(codeOnly.username.isEmpty && codeOnly.password.isEmpty)
    #expect(codeOnly.subtitleText == "github.com")

    // Username-less accounts on one platform never count as duplicates of each other…
    _ = try controller.saveLoginItem(title: "GitHub", domain: "github.com", username: "", password: "")
    let named = try controller.saveLoginItem(title: "GitHub", domain: "github.com", username: "dev", password: "")
    #expect(controller.accounts(forGroupKey: "github.com").count == 3)
    // …while a repeated, non-empty username still does.
    #expect(throws: VaultActionError.duplicateUsername) {
        _ = try controller.saveLoginItem(title: "GitHub", domain: "github.com", username: "dev", password: "x")
    }

    // What identifies a record stays required.
    #expect(throws: VaultActionError.missingTitle) {
        _ = try controller.saveLoginItem(title: " ", domain: "", username: "dev", password: "pw")
    }
    #expect(throws: VaultActionError.missingHost) {
        _ = try controller.saveLoginItem(itemKind: .server, title: "Bastion", domain: "", username: "root", password: "pw")
    }
    #expect(throws: VaultActionError.missingNoteBody) {
        _ = try controller.saveLoginItem(itemKind: .secureNote, title: "Empty note", domain: "", username: "", password: "")
    }
    _ = try controller.saveLoginItem(itemKind: .apiCredential, title: "Token later", domain: "", username: "", password: "")
    _ = try controller.saveLoginItem(
        itemKind: .server, title: "Bastion", domain: "", username: "", password: "",
        devMeta: DevCredentialMeta(host: "10.0.0.8")
    )

    // System AutoFill: no password suggestion without a username and password, but a
    // code-only record still offers its one-time code, labelled by the record's name.
    let entries = AutoFillIdentitySync.buildIndexEntries(items: controller.items, spaceID: receipt.profile.spaceIDString)
    #expect(entries.allSatisfy { !$0.hasPassword })
    #expect(entries.map(\.recordRef.itemID) == [codeOnly.id])
    #expect(entries.first?.hasOTP == true)
    #expect(entries.first?.username == codeOnly.title)
    #expect(!entries.contains(where: { $0.recordRef.itemID == named.id }))
}
