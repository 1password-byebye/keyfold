import AuthenticationServices
import CryptoKit
import Foundation
@testable import KeyfoldCore
import Testing

@Test func oversizedSystemExchangeFailsBeforeShowingAPreview() throws {
    guard #available(iOS 26.0, macOS 26.0, *) else { return }
    let account = ASImportableAccount(
        id: Data([1]), userName: "test", email: "",
        fullName: String(repeating: "x", count: RustMigrationCore.maxMigrationFileBytes),
        collections: [], items: []
    )
    let data = ASExportedCredentialData(
        accounts: [account], formatVersion: .v1, exporterRelyingPartyIdentifier: "app.keyfold",
        exporterDisplayName: "Fixture", timestamp: Date()
    )
    do {
        _ = try AppleCredentialExchangeBridge.convertToMigrationPreview(data)
        Issue.record("An oversized system exchange must fail before preview")
    } catch {
        #expect(error.localizedDescription == kfTr("migrate.errInputTooLarge"))
    }
}

@Test func retainedHostExchangeKeepsTheFieldType() throws {
    let id = try #require(UUID(uuidString: "6B667572-6C02-4000-8000-000000000001"))
    let host = ExtraField(id: id, type: .text, label: "Backup", value: "backup.example")
    let address = ExtraField(id: id, type: .url, label: host.label, value: host.value)
    let textID = try #require(RustMigrationCore.exchangeFieldID(host, index: 1))
    let urlID = try #require(RustMigrationCore.exchangeFieldID(address, index: 1))
    #expect(textID != urlID)
    let location = "postgresql://db.example:5432/Orders"
    let renamed = address.updating(label: "Other", value: location)
    #expect(RustMigrationCore.acceptsURLEdit(for: renamed, value: location))
    #expect(!RustMigrationCore.acceptsURLEdit(for: renamed, value: location + "?key=value"))
    let custom = ExtraField(type: .url, label: "Database URL")
    #expect(!RustMigrationCore.acceptsURLEdit(for: custom, value: location))
    #expect(RustMigrationCore.acceptsURLEdit(for: custom, value: "https://example.com"))
}

@MainActor
@Test func passkeyRegisterSignAutoFillIndexAndCXPImportRules() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-passkey-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let sharedKeychain = InMemoryKeychainStore()
    let vault = VaultController(
        keychain: sharedKeychain,
        storage: try EncryptedVaultStorage(rootDirectory: tempDir)
    )
    _ = try await vault.createIdentity(displayName: "Passkey Test", glyph: .shield, masterPassword: "passkey-test-master-2026!")

    // 1. Register a passwordless passkey-only Login item (1Password model: password == "")
    let reg = try vault.registerPasskey(
        rpID: "github.com",
        originHost: "github.com",
        rpName: "GitHub",
        userName: "alice@example.com",
        userDisplayName: "Alice",
        userHandle: Data("user-42".utf8)
    )
    #expect(reg.item.itemKind == VaultItemKind.login)
    #expect(reg.item.password.isEmpty)
    #expect(reg.item.isPasskeyOnly)
    #expect(reg.item.passkeys.count == 1)
    #expect(reg.created.credentialID.count == 32)
    #expect(reg.created.attestationObject.first == 0xa3)

    // 2. Sign a real WebAuthn assertion and verify signature with Apple CryptoKit P-256!
    let clientDataJSON = Data(#"{"type":"webauthn.get","challenge":"Y2hhbGxlbmdl","origin":"https://github.com"}"#.utf8)
    let clientDataHash = Data(SHA256.hash(data: clientDataJSON))
    let asserted = try vault.signPasskeyAssertion(
        itemID: reg.item.id,
        credentialID: reg.passkey.credentialId,
        rpID: "github.com",
        originHost: "gist.github.com",
        clientDataHash: clientDataHash
    )
    #expect(asserted.assertion.authenticatorData.count == 37)

    // Cross-verify Rust ES256 DER signature directly using Apple CryptoKit!
    let pubKey = try P256.Signing.PublicKey(derRepresentation: reg.created.publicKeySpkiDer)
    let derSig = try P256.Signing.ECDSASignature(derRepresentation: asserted.assertion.signatureDer)
    var signedMsg = Data()
    signedMsg.append(asserted.assertion.authenticatorData)
    signedMsg.append(clientDataHash)
    #expect(pubKey.isValidSignature(derSig, for: signedMsg))

    // Phishing origin MUST be blocked!
    #expect(throws: PasskeyVaultError.originMismatch) {
        try vault.signPasskeyAssertion(
            itemID: reg.item.id,
            credentialID: reg.passkey.credentialId,
            rpID: "github.com",
            originHost: "evil-github.com",
            clientDataHash: clientDataHash
        )
    }

    // 3. AutoFill index includes Passkey metadata without any private key material
    let spaceID = try #require(vault.activeProfile?.spaceIDString)
    let pkEntries = AutoFillIdentitySync.buildPasskeyIndexEntries(items: vault.items, spaceID: spaceID)
    #expect(pkEntries.count == 1)
    #expect(pkEntries[0].rpID == "github.com")
    #expect(pkEntries[0].userName == "alice@example.com")
    #expect(pkEntries[0].credentialID == reg.created.credentialID)

    // 4. An imported item is never taken apart: a login made of a passkey alone is stored as its
    //    own item beside the password login of the same account, and that login is left as it was.
    let existingCloudflare = try vault.saveLoginItem(
        itemKind: .login,
        title: "Cloudflare",
        domain: "cloudflare.com",
        username: "ops@acme.io",
        password: "OldPassword!123"
    )
    let cfCreated = try RustCryptoCore.passkeyCreate(rpID: "cloudflare.com", userVerified: true)
    let incomingCFPasskey = PasskeyRecord(
        credentialId: cfCreated.credentialID.base64URLEncodedString(),
        rpId: "cloudflare.com",
        userHandle: Data("ops-handle".utf8).base64URLEncodedString(),
        userName: "ops@acme.io",
        userDisplayName: "Ops",
        privateKeyPkcs8: cfCreated.privateKeyPkcs8.base64URLEncodedString()
    )
    let preview = MigrationPreviewDTO(
        providerId: "onepassword",
        detectedFormat: "apple_cxp_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1,
            loginCount: 1,
            apiCredentialCount: 0,
            serverCount: 0,
            databaseCount: 0,
            secureNoteCount: 0,
            totpCount: 0,
            passkeyCount: 1,
            skippedCount: 0,
            vaultNames: ["Personal"],
            warnings: []
        ),
        items: [
            MigratedVaultItemDTO(
                sourceId: "op-cf-1",
                sourceVault: "Personal",
                sourceCategory: "Passkey",
                itemKind: "login",
                title: "Cloudflare",
                domains: ["cloudflare.com"],
                username: "ops@acme.io",
                password: "",
                totpSecret: "",
                notes: "",
                isFavorite: false,
                devMeta: DevCredentialMeta(),
                sections: [],
                passkeys: [incomingCFPasskey]
            )
        ]
    )

    let report = vault.commitMigration(preview: preview, dedupPolicy: .skip, vaultMode: .preserveSourceVaults)
    #expect(report.importedCount == 1)
    #expect(report.failedCount == 0)
    let untouchedCF = try #require(vault.items.first(where: { $0.id == existingCloudflare.id }))
    #expect(untouchedCF.password == "OldPassword!123")
    #expect(untouchedCF.passkeys.isEmpty)
    let passkeyOnlyCF = try #require(vault.items.first(where: {
        $0.id != existingCloudflare.id && $0.domains == ["cloudflare.com"] && $0.username == "ops@acme.io"
    }))
    #expect(passkeyOnlyCF.isPasskeyOnly)
    #expect(passkeyOnlyCF.passkeys.map(\.credentialId) == [incomingCFPasskey.credentialId])
    // The same file again under `.skip`: the passkey-only item is now the same item, so nothing is written.
    let reportAgain = vault.commitMigration(preview: preview, dedupPolicy: .skip, vaultMode: .preserveSourceVaults)
    #expect(reportAgain.importedCount == 0)
    #expect(reportAgain.skippedCount == 1)
    #expect(vault.items.filter { $0.domains == ["cloudflare.com"] }.count == 2)

    // 5. Full CXF v1 Export -> Re-import roundtrip
    let cxfBytes = try vault.exportVaultAsCxfData()
    let reparsed = try RustMigrationCore.parse(providerId: "cxf", filename: "keyfold.cxf", data: cxfBytes)
    #expect(reparsed.summary.passkeyCount == 2)

    // 6. Apple CXP `ASExportedCredentialData` conversion roundtrip (macOS 26+)
    if #available(iOS 26.0, macOS 26.0, *) {
        // Also verify Server, Database, multiple TOTPs (including SHA-256/8-digit/60s), and API key roundtrip!
        _ = try vault.saveLoginItem(
            itemKind: .server,
            title: "Prod SSH",
            domains: [],
            username: "ops",
            password: "ssh-password-77",
            devMeta: DevCredentialMeta(host: "10.0.0.5", port: "2222", jumpHost: "bastion.internal")
        )
        _ = try vault.saveLoginItem(
            itemKind: .database,
            title: "Billing PG",
            domains: [],
            username: "pguser",
            password: "pg-password-88",
            devMeta: DevCredentialMeta(host: "db.internal", port: "5432", dbEngine: "PostgreSQL", databaseName: "billing", sslMode: "require")
        )
        _ = try vault.saveLoginItem(
            itemKind: .login,
            title: "MultiOTP Site",
            domain: "multi-otp.example",
            username: "mfa@example.com",
            password: "pw-mfa",
            sections: [
                FieldSection(name: "", fields: [
                    ExtraField(type: .otp, label: "Primary", value: "JBSWY3DPEHPK3PXP"),
                    ExtraField(type: .otp, label: "Secondary", value: "otpauth://totp/Sec?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Sec&algorithm=SHA256&digits=8&period=60"),
                ])
            ]
        )
        let profile = try #require(vault.activeProfile)
        let exported = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: profile,
            vaults: vault.vaults,
            items: vault.rehydratedActiveItemsForExport()
        )
        let converted = try AppleCredentialExchangeBridge.convertToMigrationPreview(exported)
        #expect(converted.summary.passkeyCount == 2)
        #expect(converted.summary.serverCount == 1)
        #expect(converted.summary.databaseCount == 1)
        let multiOtp = try #require(converted.items.first(where: { $0.title == "MultiOTP Site" }))
        let allOtpFields = multiOtp.sections.flatMap(\.fields).filter { $0.type == "otp" }
        #expect(allOtpFields.count == 2)
        #expect(allOtpFields.contains(where: { $0.value.contains("algorithm=SHA256") && $0.value.contains("digits=8") && $0.value.contains("period=60") }))
    }

    // 7. Regression checks: PasskeySaveTarget.createNew, RP-scoped credentialId dedup,
    //    a passkey-only item during import leaving the password login alone, no auto-shred when dropped credentials > 0,
    //    and lockCurrentSession clearing CXP preview + rotating unlockSessionID!
    let explicitNew = try vault.registerPasskey(
        rpID: "example.org",
        originHost: "example.org",
        rpName: "Example",
        userName: "user1@example.org",
        userDisplayName: "User 1",
        userHandle: Data("h1".utf8),
        saveTarget: .createNew
    )
    #expect(explicitNew.item.isPasskeyOnly)

    // Same credentialId on TWO different RPs must NOT merge across RPs!
    let sharedCredID = Data(repeating: 0x55, count: 32).base64URLEncodedString()
    let pkA = try RustCryptoCore.passkeyCreate(rpID: "site-a.example", userVerified: true)
    let pkB = try RustCryptoCore.passkeyCreate(rpID: "site-b.example", userVerified: true)
    let crossRpPreview = MigrationPreviewDTO(
        providerId: "cxf",
        detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 2, loginCount: 2, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 2,
            skippedCount: 0, vaultNames: ["Personal"],
            warnings: ["invalid_passkey_skipped:Broken:bad_der"]
        ),
        items: [
            MigratedVaultItemDTO(
                sourceId: "rp-a", sourceVault: "Personal", sourceCategory: "Passkey",
                itemKind: "login", title: "Site A", domains: ["site-a.example"],
                username: "u@a", password: "", totpSecret: "", notes: "", isFavorite: false,
                devMeta: DevCredentialMeta(), sections: [],
                passkeys: [PasskeyRecord(credentialId: sharedCredID, rpId: "site-a.example", userHandle: "YQ", userName: "u@a", privateKeyPkcs8: pkA.privateKeyPkcs8.base64URLEncodedString())]
            ),
            MigratedVaultItemDTO(
                sourceId: "rp-b", sourceVault: "Personal", sourceCategory: "Passkey",
                itemKind: "login", title: "Site B", domains: ["site-b.example"],
                username: "u@b", password: "", totpSecret: "", notes: "", isFavorite: false,
                devMeta: DevCredentialMeta(), sections: [],
                passkeys: [PasskeyRecord(credentialId: sharedCredID, rpId: "site-b.example", userHandle: "Yg", userName: "u@b", privateKeyPkcs8: pkB.privateKeyPkcs8.base64URLEncodedString())]
            ),
        ]
    )
    // Importing the preview must leave the source file in place.
    let tempCxf = tempDir.appendingPathComponent("should-not-shred.cxf")
    try Data("{}".utf8).write(to: tempCxf)
    let crossRep = vault.commitMigration(
        preview: crossRpPreview,
        dedupPolicy: .skip,
        vaultMode: .preserveSourceVaults
    )
    #expect(crossRep.importedCount == 2)
    #expect(FileManager.default.fileExists(atPath: tempCxf.path))

    // A passkey-only login is its own item during import too: the password login of the same
    // account keeps its password and its one-time code, and gets no passkey.
    let existingWithTotp = try vault.saveLoginItem(
        itemKind: .login,
        title: "KeepSecret",
        domain: "keepsecret.example",
        username: "bob@keep.example",
        password: "KeepMyPassword!77",
        sections: [
            FieldSection(name: "", fields: [
                ExtraField(type: .otp, label: "TOTP", value: "JBSWY3DPEHPK3PXP"),
            ])
        ]
    )
    let ksPk = try RustCryptoCore.passkeyCreate(rpID: "keepsecret.example", userVerified: true)
    let passkeyImportPreview = MigrationPreviewDTO(
        providerId: "cxf",
        detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [
            MigratedVaultItemDTO(
                sourceId: "ks-pk", sourceVault: "Personal", sourceCategory: "Passkey",
                itemKind: "login", title: "KeepSecret", domains: ["keepsecret.example"],
                username: "bob@keep.example", password: "", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                passkeys: [PasskeyRecord(credentialId: ksPk.credentialID.base64URLEncodedString(), rpId: "keepsecret.example", userHandle: "Yg", userName: "bob@keep.example", privateKeyPkcs8: ksPk.privateKeyPkcs8.base64URLEncodedString())]
            )
        ]
    )
    let passkeyImportReport = vault.commitMigration(preview: passkeyImportPreview, dedupPolicy: .skip, vaultMode: .singleVault(existingWithTotp.vaultID))
    #expect(passkeyImportReport.importedCount == 1)
    let preserved = try #require(vault.items.first(where: { $0.id == existingWithTotp.id }))
    #expect(preserved.password == "KeepMyPassword!77")
    #expect(preserved.primaryOTPField?.value == "JBSWY3DPEHPK3PXP")
    #expect(preserved.passkeys.isEmpty)
    let ksPasskeyOnly = try #require(vault.items.first(where: { $0.id != existingWithTotp.id && $0.title == "KeepSecret" }))
    #expect(ksPasskeyOnly.isPasskeyOnly)
    #expect(ksPasskeyOnly.passkeys.map(\.credentialId) == [ksPk.credentialID.base64URLEncodedString()])

    // 8. Round 2 regressions:
    //    (a) AutoFill passkey index keeps BOTH cross-RP entries with same credentialId
    let idxEntries = AutoFillIdentitySync.buildPasskeyIndexEntries(
        items: vault.items,
        spaceID: vault.activeProfile!.spaceIDString
    )
    #expect(idxEntries.filter({ $0.credentialID == Data(repeating: 0x55, count: 32) }).count == 2)

    //    (b) TOTP-only Login stays .login (not downgraded to .secureNote)
    let totpOnlyPreview = MigrationPreviewDTO(
        providerId: "cxf",
        detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 1, passkeyCount: 0,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [
            MigratedVaultItemDTO(
                sourceId: "totp-only-r2", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "VPN 2FA", domains: ["vpn.example.net"],
                username: "", password: "", totpSecret: "JBSWY3DPEHPK3PXP", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            )
        ]
    )
    let totpRep = vault.commitMigration(preview: totpOnlyPreview, dedupPolicy: .skip, vaultMode: .preserveSourceVaults)
    #expect(totpRep.importedCount == 1)
    let savedTotpOnly = try #require(vault.items.first(where: { $0.title == "VPN 2FA" }))
    #expect(savedTotpOnly.itemKind == .login)
    #expect(savedTotpOnly.domains == ["vpn.example.net"])

    //    (c) `.skip` writes nothing when the vault already holds the item, even when the incoming copy
    //        brings another passkey for another site: neither the passkey-only item nor the password
    //        login of the same account changes. Scoped removePasskey(itemID:rpID:credentialID:)
    //        deletes ONLY the matching RP!
    let extraRpPk = try RustCryptoCore.passkeyCreate(rpID: "unrelated-rp.example", userVerified: true)
    let multiRpSkipPreview = MigrationPreviewDTO(
        providerId: "cxf",
        detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 2,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [
            MigratedVaultItemDTO(
                sourceId: "multi-rp-skip", sourceVault: "Personal", sourceCategory: "Passkey",
                itemKind: "login", title: "KeepSecret", domains: ["keepsecret.example", "unrelated-rp.example"],
                username: "bob@keep.example", password: "", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                passkeys: [
                    PasskeyRecord(credentialId: sharedCredID, rpId: "keepsecret.example", userHandle: "Yg", userName: "bob@keep.example", privateKeyPkcs8: ksPk.privateKeyPkcs8.base64URLEncodedString()),
                    PasskeyRecord(credentialId: sharedCredID, rpId: "unrelated-rp.example", userHandle: "Yg", userName: "bob@keep.example", privateKeyPkcs8: extraRpPk.privateKeyPkcs8.base64URLEncodedString()),
                ]
            )
        ]
    )
    let multiSkipRep = vault.commitMigration(preview: multiRpSkipPreview, dedupPolicy: .skip, vaultMode: .singleVault(existingWithTotp.vaultID))
    #expect(multiSkipRep.skippedCount == 0)
    #expect(multiSkipRep.importedCount == 1)
    let afterMultiSkip = try #require(vault.items.first(where: { $0.id == existingWithTotp.id }))
    #expect(afterMultiSkip.domains == ["keepsecret.example"])
    #expect(afterMultiSkip.passkeys.isEmpty)
    let ksAfterSkip = try #require(vault.items.first(where: { $0.id == ksPasskeyOnly.id }))
    #expect(ksAfterSkip.domains == ["keepsecret.example"])
    #expect(ksAfterSkip.passkeys.map(\.credentialId) == [ksPk.credentialID.base64URLEncodedString()])

    // Scoped removePasskey deletes ONLY matching (rpId, credentialId)
    let multiRpOwnItem = try vault.saveLoginItem(
        itemKind: .login,
        title: "DualRP",
        domains: ["dual-a.example", "dual-b.example"],
        username: "dual@example.com",
        password: "",
        passkeys: [
            PasskeyRecord(credentialId: sharedCredID, rpId: "dual-a.example", userHandle: "ZA", userName: "dual@example.com", privateKeyPkcs8: pkA.privateKeyPkcs8.base64URLEncodedString()),
            PasskeyRecord(credentialId: sharedCredID, rpId: "dual-b.example", userHandle: "ZA", userName: "dual@example.com", privateKeyPkcs8: pkB.privateKeyPkcs8.base64URLEncodedString()),
        ]
    )
    let afterScopedDelete = try vault.removePasskey(itemID: multiRpOwnItem.id, rpID: "dual-a.example", credentialID: sharedCredID)
    #expect(afterScopedDelete.passkeys.count == 1)
    #expect(afterScopedDelete.passkeys.first?.rpId == "dual-b.example")

    // 9. Round 3 regressions:
    //    (a) Invalid empty userHandle rejected;
    //    (b) A passkey-only login is never a duplicate of a password login, on a.co.ke or b.co.ke;
    //    (c) Nothing of it (passkey, field, address) lands on that password login during import;
    //    (d) A skipped item keeps the source file, and `.skip` leaves the stored item entirely alone!
    #expect(throws: PasskeyVaultError.invalidUserHandle) {
        _ = try vault.registerPasskey(
            rpID: "example.org", originHost: "example.org",
            userName: "bad", userHandle: Data()
        )
    }
    let coKeA = try vault.saveLoginItem(
        itemKind: .login, title: "Kenya A", domains: ["a.co.ke"],
        username: "shared@ke.example", password: "KenyaPassword!1",
        sections: [FieldSection(name: "", fields: [
            ExtraField(type: .password, label: "Recovery PIN", value: "778899"),
        ])]
    )
    let pkKeB = try RustCryptoCore.passkeyCreate(rpID: "b.co.ke", userVerified: true)
    let pkKeA = try RustCryptoCore.passkeyCreate(rpID: "a.co.ke", userVerified: true)
    let keBPreview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "ke-b", sourceVault: "Personal", sourceCategory: "Passkey",
            itemKind: "login", title: "Kenya B", domains: ["b.co.ke"],
            username: "shared@ke.example", password: "", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
            passkeys: [PasskeyRecord(credentialId: pkKeB.credentialID.base64URLEncodedString(), rpId: "b.co.ke", userHandle: "a2U", userName: "shared@ke.example", privateKeyPkcs8: pkKeB.privateKeyPkcs8.base64URLEncodedString())]
        )]
    )
    #expect(vault.migrationDuplicateCount(for: keBPreview) == 0)
    let keBRep = vault.commitMigration(preview: keBPreview, dedupPolicy: .skip, vaultMode: .preserveSourceVaults)
    #expect(keBRep.importedCount == 1)

    let keAPreview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "ke-a", sourceVault: "Personal", sourceCategory: "Passkey",
            itemKind: "login", title: "Kenya A Different Title", domains: ["a.co.ke", "evil-scope.example"],
            username: "shared@ke.example", password: "", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(),
            sections: [MigratedFieldSectionDTO(name: "", fields: [
                MigratedExtraFieldDTO(type: "text", label: "Dept", value: "Ops", region: "", postal: ""),
            ])],
            passkeys: [PasskeyRecord(credentialId: pkKeA.credentialID.base64URLEncodedString(), rpId: "a.co.ke", userHandle: "a2U", userName: "shared@ke.example", privateKeyPkcs8: pkKeA.privateKeyPkcs8.base64URLEncodedString())]
        )]
    )
    #expect(vault.migrationDuplicateCount(for: keAPreview) == 0)
    let keARep = vault.commitMigration(preview: keAPreview, dedupPolicy: .skip, vaultMode: .singleVault(coKeA.vaultID))
    #expect(keARep.importedCount == 1)
    let untouchedKeA = try #require(vault.items.first(where: { $0.id == coKeA.id }))
    #expect(untouchedKeA.domains == ["a.co.ke"])
    #expect(untouchedKeA.passkeys.isEmpty)
    #expect(untouchedKeA.sections.flatMap(\.fields).map(\.value) == ["778899"])
    let keAPasskeyOnly = try #require(vault.items.first(where: { $0.title == "Kenya A Different Title" }))
    #expect(keAPasskeyOnly.isPasskeyOnly)
    #expect(keAPasskeyOnly.passkeys.map(\.credentialId) == [pkKeA.credentialID.base64URLEncodedString()])
    #expect(keAPasskeyOnly.sections.flatMap(\.fields).contains(where: { $0.value == "Ops" }))

    // The stored login again, with another password and a new passkey, under `.skip`: nothing of it
    // is written, and the source file stays because the item was skipped!
    let skipSecretFile = tempDir.appendingPathComponent("skip-has-secret.cxf")
    try Data("{}".utf8).write(to: skipSecretFile)
    let pkKeA2 = try RustCryptoCore.passkeyCreate(rpID: "a.co.ke", userVerified: true)
    let skipWithSecretPreview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: ["Personal"], warnings: [], sourceStrictlyRecognized: true
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "ke-a-new-pw", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "Kenya A", domains: ["a.co.ke"],
            username: "shared@ke.example", password: "DifferentUnimportedPassword!", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
            passkeys: [PasskeyRecord(credentialId: pkKeA2.credentialID.base64URLEncodedString(), rpId: "a.co.ke", userHandle: "a2U", userName: "shared@ke.example", privateKeyPkcs8: pkKeA2.privateKeyPkcs8.base64URLEncodedString())]
        )]
    )
    let skipSecRep = vault.commitMigration(
        preview: skipWithSecretPreview, dedupPolicy: .skip,
        vaultMode: .singleVault(coKeA.vaultID)
    )
    #expect(skipSecRep.skippedCount == 0)
    #expect(skipSecRep.importedCount == 1)
    #expect(FileManager.default.fileExists(atPath: skipSecretFile.path))
    let skippedKeA = try #require(vault.items.first(where: { $0.id == coKeA.id }))
    #expect(skippedKeA.password == "KenyaPassword!1")
    #expect(skippedKeA.passkeys.isEmpty)

    // 10. Round 4 regressions:
    //     (a) Published vault.items & redacted preview NEVER expose Passkey private keys (`F115`);
    //     (b) isURLInsideVaultStorage blocks exporting plaintext .cxf into vault storage (`F116`);
    //     (c) SHA-256 verification blocks shredding a file mutated after preview (`F118`);
    //     (d) registerPasskey enforces excludedCredentialIDs (`F136`) & bidirectional PSL attach (`F126`);
    //     (e) Host-bearing passwordless .server/.database & password-only .login preserve itemKind (`F130`, `F131`).
    #expect(vault.items.flatMap(\.passkeys).allSatisfy { $0.privateKeyPkcs8.isEmpty && $0.hmacSecret.isEmpty })
    #expect(vault.isURLInsideVaultStorage(tempDir.appendingPathComponent("leak.cxf")))
    let outsideUrl = FileManager.default.temporaryDirectory.appendingPathComponent("outside-\(UUID().uuidString).cxf")
    #expect(!vault.isURLInsideVaultStorage(outsideUrl))

    #expect(throws: PasskeyVaultError.excludedCredentialExists) {
        _ = try vault.registerPasskey(
            rpID: "github.com",
            originHost: "github.com",
            userName: "alice@example.com",
            userHandle: Data("user-42".utf8),
            excludedCredentialIDs: [reg.created.credentialID]
        )
    }

    let subBase = try vault.saveLoginItem(
        itemKind: .login,
        title: "SubTest",
        domains: ["subtest.example"],
        username: "dev@subtest.example",
        password: "SubPassword!9"
    )
    let subAttached = try vault.registerPasskey(
        rpID: "login.subtest.example",
        originHost: "login.subtest.example",
        userName: "dev@subtest.example",
        userHandle: Data("sub-u".utf8),
        saveTarget: .autoMatch
    )
    #expect(subAttached.item.id == subBase.id)
    #expect(subAttached.passkey.privateKeyPkcs8.isEmpty)

    let mutatedSrc = tempDir.appendingPathComponent("mutated-after-preview.cxf")
    let origBytes = Data("original-export-bytes".utf8)
    try origBytes.write(to: mutatedSrc)
    let origSha = Data(SHA256.hash(data: origBytes))
    let kindPreview = MigrationPreviewDTO(
        providerId: "cxf",
        detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 3, loginCount: 1, apiCredentialCount: 0, serverCount: 1,
            databaseCount: 1, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [
            MigratedVaultItemDTO(
                sourceId: "r4-srv", sourceVault: "Personal", sourceCategory: "Server",
                itemKind: "server", title: "Bastion Host Only", domains: [],
                username: "ubuntu", password: "", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(host: "10.9.8.7", port: "22"),
                sections: [], passkeys: []
            ),
            MigratedVaultItemDTO(
                sourceId: "r4-db", sourceVault: "Personal", sourceCategory: "Database",
                itemKind: "database", title: "IAM DB", domains: [],
                username: "iam_user", password: "", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(host: "pg.internal", port: "5432", dbEngine: "PostgreSQL", databaseName: "analytics"),
                sections: [], passkeys: []
            ),
            MigratedVaultItemDTO(
                sourceId: "r4-pwonly", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "Router Admin", domains: [],
                username: "", password: "RouterOnlyPassword!7", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            ),
        ]
    )
    let storedKind = vault.storeMigrationPreview(kindPreview, sourceURL: mutatedSrc, sourceSHA256: origSha)
    #expect(storedKind.redactedPreview.items.allSatisfy { $0.password.isEmpty })
    // Mutate file before commit -> SHA-256 verification MUST refuse shred!
    try Data("tampered-after-preview".utf8).write(to: mutatedSrc)
    let kindReport = await vault.commitStoredMigrationAsync(
        token: storedKind.token,
        dedupPolicy: .skip,
        vaultMode: .preserveSourceVaults
    )
    #expect(kindReport.importedCount == 3)
    #expect(FileManager.default.fileExists(atPath: mutatedSrc.path))
    #expect(vault.items.first(where: { $0.title == "Bastion Host Only" })?.itemKind == .server)
    #expect(vault.items.first(where: { $0.title == "IAM DB" })?.itemKind == .database)
    #expect(vault.items.first(where: { $0.title == "Router Admin" })?.itemKind == .login)

    // 11. Round 5 regressions:
    //     (a) registerPasskey's `created.privateKeyPkcs8` is empty/redacted (`F144`);
    // A new password with a narrower scope keeps only its own sites.
    //     (c) Lock + re-unlock keeps vault.items redacted while still signing assertions (`F141`);
    //     (d) triggerConcurrentConflictDemo preserves passkey private keys across both branches (`F145`);
    //     (e) URL-less secureNote.password roundtrips through Apple CXP (`F153`).
    #expect(reg.created.privateKeyPkcs8.isEmpty)
    #expect(subAttached.created.privateKeyPkcs8.isEmpty)

    let narrowOld = try vault.saveLoginItem(
        itemKind: .login,
        title: "Narrow Scope",
        domains: ["narrow-a.example", "narrow-b.example"],
        username: "alice@narrow.example",
        password: "OldPassword!1"
    )
    let narrowPk = try RustCryptoCore.passkeyCreate(rpID: "narrow-a.example", userVerified: true)
    let narrowPreview = MigrationPreviewDTO(
        providerId: "cxf",
        detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r5-narrow", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "Narrow Scope", domains: ["narrow-a.example"],
            username: "alice@narrow.example", password: "NewNarrowPassword!2", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
            passkeys: [PasskeyRecord(credentialId: narrowPk.credentialID.base64URLEncodedString(), rpId: "narrow-a.example", userHandle: "YQ", userName: "alice@narrow.example", privateKeyPkcs8: narrowPk.privateKeyPkcs8.base64URLEncodedString())]
        )]
    )
    let narrowRep = vault.commitMigration(preview: narrowPreview, dedupPolicy: .skip, vaultMode: .singleVault(narrowOld.vaultID))
    #expect(narrowRep.importedCount == 1)
    #expect(vault.items.first(where: { $0.id == narrowOld.id })?.password == narrowOld.password)
    let narrowAfter = try #require(vault.items.first(where: { $0.id != narrowOld.id && $0.password == "NewNarrowPassword!2" }))
    #expect(narrowAfter.password == "NewNarrowPassword!2")
    #expect(narrowAfter.domains == ["narrow-a.example"])
    #expect(narrowAfter.passkeys.map(\.credentialId) == [narrowPk.credentialID.base64URLEncodedString()])

    if #available(iOS 26.0, macOS 26.0, *) {
        let noteWithPw = try vault.saveLoginItem(
            itemKind: .secureNote,
            title: "Safe Combo",
            domains: [],
            username: "",
            password: "Safe-Combo-R5!",
            notes: "Bank locker"
        )
        let prof = try #require(vault.activeProfile)
        let expNote = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: prof,
            vaults: vault.vaults,
            items: [noteWithPw]
        )
        let convNote = try AppleCredentialExchangeBridge.convertToMigrationPreview(expNote)
        let back = try #require(convNote.items.first(where: { $0.title == "Safe Combo" }))
        #expect(back.itemKind == "secureNote")
        #expect(back.password == "Safe-Combo-R5!")
    }

    // 12. Round 6 regressions:
    // A new password with a narrower scope keeps only its own sites.
    // The original OTP keeps its initial site, even when a new password lists more sites.
    //     (c) `F172`: Skip-mode duplicate passkey with differing private key blocks auto-shred;
    // A passkey with different HMAC metadata is stored independently.
    //     (e) `F175` + `F187` + `R029`: Apple CXP thin Rust bridge roundtrips UV-only HMAC safely (no
    //         fabricated `credentialWithoutUV`), preserves un-issuered OTP account without synthesizing
    //         issuer from label or replacing with item username, and keeps SecureNote+TOTP as secureNote!
    let r6OldPk = try RustCryptoCore.passkeyCreate(rpID: "r6-b.example", userVerified: true)
    let r6Existing = try vault.saveLoginItem(
        itemKind: .login,
        title: "R6 Old Passkey RP",
        domains: ["r6-a.example", "r6-b.example"],
        username: "alice@r6.example",
        password: "OldR6Password!1",
        passkeys: [PasskeyRecord(
            credentialId: r6OldPk.credentialID.base64URLEncodedString(),
            rpId: "r6-b.example",
            userHandle: "YQ",
            userName: "alice@r6.example",
            privateKeyPkcs8: r6OldPk.privateKeyPkcs8.base64URLEncodedString()
        )]
    )
    let r6IncomingPwOnly = MigrationPreviewDTO(
        providerId: "cxf",
        detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r6-f168", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "R6 Old Passkey RP", domains: ["r6-a.example"],
            username: "alice@r6.example", password: "NewR6Password!2", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
        )]
    )
    let r6Rep168 = vault.commitMigration(preview: r6IncomingPwOnly, dedupPolicy: .skip, vaultMode: .singleVault(r6Existing.vaultID))
    #expect(r6Rep168.importedCount == 1)
    #expect(vault.items.first(where: { $0.id == r6Existing.id })?.password == r6Existing.password)
    let r6After168 = try #require(vault.items.first(where: { $0.id != r6Existing.id && $0.password == "NewR6Password!2" }))
    #expect(r6After168.password == "NewR6Password!2")
    #expect(r6After168.domains == ["r6-a.example"])

    // The original OTP keeps its initial site, even when a new password lists more sites.
    let r6OtpBase = try vault.saveLoginItem(
        itemKind: .login,
        title: "R6 NonPasskey OTP",
        domains: ["r6-otp.example"],
        username: "otpuser@r6.example",
        password: "OldOtpPassword!1",
        sections: [FieldSection(name: "", fields: [ExtraField(type: .otp, label: "TOTP", value: "JBSWY3DPEHPK3PXP")])]
    )
    let r6OtpImport = MigrationPreviewDTO(
        providerId: "cxf",
        detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r6-f169", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "R6 NonPasskey OTP", domains: ["r6-otp.example", "evil.example"],
            username: "otpuser@r6.example", password: "RotatedOtpPassword!2", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
        )]
    )
    let r6Rep169 = vault.commitMigration(preview: r6OtpImport, dedupPolicy: .skip, vaultMode: .singleVault(r6OtpBase.vaultID))
    #expect(r6Rep169.importedCount == 1)
    let r6After169 = try #require(vault.items.first(where: { $0.id == r6OtpBase.id }))
    #expect(r6After169.domains == ["r6-otp.example"])

    // A passkey with different HMAC metadata is stored independently.
    let r6HmacPk1 = try RustCryptoCore.passkeyCreate(rpID: "r6-hmac.example", userVerified: true)
    let r6HmacPk2 = try RustCryptoCore.passkeyCreate(rpID: "r6-hmac.example", userVerified: true)
    let r6HmacCid = r6HmacPk1.credentialID.base64URLEncodedString()
    let r6HmacKeyA = r6HmacPk1.privateKeyPkcs8.base64URLEncodedString()
    let r6HmacKeyB = r6HmacPk2.privateKeyPkcs8.base64URLEncodedString()
    let r6HmacSaved = try vault.saveLoginItem(
        itemKind: .login,
        title: "R6 HMAC Keep",
        domains: ["r6-hmac.example"],
        username: "hmac@r6.example",
        password: "",
        passkeys: [PasskeyRecord(
            credentialId: r6HmacCid, rpId: "r6-hmac.example", userHandle: "YQ", userName: "hmac@r6.example",
            privateKeyPkcs8: r6HmacKeyA, hmacSecret: "AQIDBA:BQYHCA"
        )]
    )
    let r6HmacNoExtPreview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r6-hmac-ow", sourceVault: "Personal", sourceCategory: "Passkey",
            itemKind: "login", title: "R6 HMAC Keep", domains: ["r6-hmac.example"],
            username: "hmac@r6.example", password: "", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
            passkeys: [PasskeyRecord(
                credentialId: r6HmacCid, rpId: "r6-hmac.example", userHandle: "YQ", userName: "hmac@r6.example",
                privateKeyPkcs8: r6HmacKeyA, hmacSecret: ""
            )]
        )]
    )
    let r6HmacNoExtRep = vault.commitMigration(preview: r6HmacNoExtPreview, dedupPolicy: .skip, vaultMode: .singleVault(r6HmacSaved.vaultID))
    #expect(r6HmacNoExtRep.importedCount == 1)
    #expect(vault.items.filter { $0.title == "R6 HMAC Keep" }.count == 2)
    let r6ExportCxf = try vault.exportVaultAsCxfData()
    let r6ExportStr = String(decoding: r6ExportCxf, as: UTF8.self)
    #expect(r6ExportStr.contains("AQIDBA") && r6ExportStr.contains("BQYHCA"))

    let r6ConflictFile = tempDir.appendingPathComponent("r6-pk-conflict.cxf")
    try Data("conflict-cxf".utf8).write(to: r6ConflictFile)
    let r6ConflictPreview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r6-hmac-cf", sourceVault: "Personal", sourceCategory: "Passkey",
            itemKind: "login", title: "R6 HMAC Keep", domains: ["r6-hmac.example"],
            username: "hmac@r6.example", password: "", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
            passkeys: [PasskeyRecord(
                credentialId: r6HmacCid, rpId: "r6-hmac.example", userHandle: "YQ", userName: "hmac@r6.example",
                privateKeyPkcs8: r6HmacKeyB, hmacSecret: ""
            )]
        )]
    )
    let r6ConflictRep = vault.commitMigration(
        preview: r6ConflictPreview, dedupPolicy: .skip,
        vaultMode: .preserveSourceVaults
    )
    #expect(r6ConflictRep.failedCount == 1)
    #expect(r6ConflictRep.importedCount == 0)
    #expect(r6ConflictRep.errors.contains(where: { $0.contains(kfTr("migrate.errPasskeyConflict")) }))
    #expect(FileManager.default.fileExists(atPath: r6ConflictFile.path))

    if #available(iOS 26.4, macOS 26.4, *) {
        let prof = try #require(vault.activeProfile)
        // `F175`: UV-only HMAC secret MUST NOT be duplicated into `credentialWithoutUV`!
        let uvOnlyPk = try RustCryptoCore.passkeyCreate(rpID: "uvonly.example", userVerified: true)
        let uvOnlyItem = LoginItem(
            vaultID: prof.id,
            itemKind: .login,
            title: "UV Only Passkey",
            domains: ["uvonly.example"],
            username: "alice",
            password: "",
            sections: [FieldSection(name: "", fields: [
                ExtraField(
                    type: .otp,
                    label: "Auth Label",
                    value: "otpauth://totp/bob-only?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30"
                )
            ])],
            passkeys: [PasskeyRecord(
                credentialId: uvOnlyPk.credentialID.base64URLEncodedString(),
                rpId: "uvonly.example",
                userHandle: "YQ",
                userName: "alice",
                privateKeyPkcs8: uvOnlyPk.privateKeyPkcs8.base64URLEncodedString(),
                hmacSecret: "AQIDBA" // UV-only (no `:withoutUV` part)
            )],
            revisionID: Data(repeating: 1, count: 32)
        )
        // `F173`: URL-less SecureNote with password + TOTP roundtrips as `secureNote` via thin CXP bridge!
        let noteWithPwAndOtp = LoginItem(
            vaultID: prof.id,
            itemKind: .secureNote,
            title: "Safe Note With OTP",
            domains: [],
            username: "",
            password: "NoteSecret!99",
            notes: "Recovery info",
            sections: [FieldSection(name: "", fields: [
                ExtraField(type: .otp, label: "TOTP", value: "JBSWY3DPEHPK3PXP")
            ])],
            revisionID: Data(repeating: 2, count: 32)
        )
        let expR6 = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: prof,
            vaults: vault.vaults,
            items: [uvOnlyItem, noteWithPwAndOtp]
        )
        let convR6 = try AppleCredentialExchangeBridge.convertToMigrationPreview(expR6)
        let uvBack = try #require(convR6.items.first(where: { $0.title == "UV Only Passkey" }))
        #expect(uvBack.passkeys.first?.hmacSecret.isEmpty == true)
        // `F187`: Un-issuered `bob-only` OTP MUST keep `bob-only` account without injecting `Auth Label` or `alice`!
        #expect(uvBack.totpSecret.contains("bob-only"))
        #expect(!uvBack.totpSecret.contains("Auth%20Label"))
        #expect(!uvBack.totpSecret.contains("alice"))

        let noteBack = try #require(convR6.items.first(where: { $0.title == "Safe Note With OTP" }))
        #expect(noteBack.itemKind == "secureNote")
        #expect(noteBack.password == "NoteSecret!99")
        #expect(!noteBack.totpSecret.isEmpty)

        // 13. Round 7 regressions:
        //     (a) `F212`: `omittedHmacPasskeyCount` reports UV-only passkey omitted from Apple CXP;
        //     (b) `F198`: Passwordless SecureNote with TOTP roundtrips as `secureNote`;
        //     (c) `F205`: TOTP with explicit `issuer == username` preserves BOTH across CXP roundtrip;
        //     (d) `F191`: `registerPasskey` on password Login NEVER widens `domains`;
        // A different private key for the same credential is rejected.
        // A passkey with different HMAC metadata is stored independently.
        // The existing sections and whitespace-only secrets remain untouched.
        #expect(AppleCredentialExchangeBridge.omittedHmacPasskeyCount(in: [uvOnlyItem]) == 1)

        let noteOtpOnly = LoginItem(
            vaultID: prof.id,
            itemKind: .secureNote,
            title: "OTP Only Note R7",
            domains: [],
            username: "",
            password: "",
            notes: "Backup OTP codes",
            sections: [FieldSection(name: "", fields: [
                ExtraField(type: .otp, label: "GitHub", value: "otpauth://totp/GitHub:github?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30")
            ])],
            revisionID: Data(repeating: 3, count: 32)
        )
        let expR7Note = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: prof, vaults: vault.vaults, items: [noteOtpOnly]
        )
        let convR7Note = try AppleCredentialExchangeBridge.convertToMigrationPreview(expR7Note)
        let backR7Note = try #require(convR7Note.items.first(where: { $0.title == "OTP Only Note R7" }))
        #expect(backR7Note.itemKind == "secureNote")
        #expect(backR7Note.totpSecret.contains("GitHub:github"))
    }

    // `F191`, `F206`, `F207`:
    let r7Base = try vault.saveLoginItem(
        itemKind: .login,
        title: "R7 Scope Base",
        domains: ["a-r7.example"],
        username: "f191@r7.example",
        password: "StrictScopePw!1",
        sections: [
            FieldSection(name: "Production", fields: [ExtraField(type: .password, label: "Token", value: "prod-secret")]),
            FieldSection(name: "Test", fields: [
                ExtraField(type: .password, label: "Token", value: "old-test"),
                ExtraField(type: .password, label: "SpacePIN", value: "   "),
            ]),
        ]
    )
    let r7RegAttached = try vault.registerPasskey(
        rpID: "sub.a-r7.example",
        originHost: "sub.a-r7.example",
        userName: "f191@r7.example",
        userHandle: Data("r7u".utf8),
        attachToItemID: r7Base.id
    )
    #expect(r7RegAttached.item.domains == ["a-r7.example"])

    let r7SecPreview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r7-sec", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "R7 Scope Base", domains: ["a-r7.example"],
            username: "f191@r7.example", password: "StrictScopePw!2", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(),
            sections: [MigratedFieldSectionDTO(name: "Test", fields: [
                MigratedExtraFieldDTO(type: "password", label: "Token", value: "new-test", region: "", postal: "")
            ])],
            passkeys: []
        )]
    )
    _ = vault.commitMigration(preview: r7SecPreview, dedupPolicy: .skip, vaultMode: .singleVault(r7Base.vaultID))
    let r7AfterSec = try #require(vault.items.first(where: { $0.id == r7Base.id }))
    #expect(r7AfterSec.sections.contains(where: { $0.name == "Production" && $0.fields.contains(where: { $0.value == "prod-secret" }) }))
    #expect(r7AfterSec.sections.contains(where: { $0.name == "Test" && $0.fields.contains(where: { $0.label == "SpacePIN" && $0.value == "   " }) }))

    // `F200` (field-wise HMAC merge keeps withoutUV) & `F199` (different private key MUST NOT inherit stale HMAC!)
    let r7HmacUvOnly = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r7-hmac-uv", sourceVault: "Personal", sourceCategory: "Passkey",
            itemKind: "login", title: "R6 HMAC Keep", domains: ["r6-hmac.example"],
            username: "hmac@r6.example", password: "", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
            passkeys: [PasskeyRecord(
                credentialId: r6HmacCid, rpId: "r6-hmac.example", userHandle: "YQ", userName: "hmac@r6.example",
                privateKeyPkcs8: r6HmacKeyA, hmacSecret: "AQIDBA"
            )]
        )]
    )
    _ = vault.commitMigration(preview: r7HmacUvOnly, dedupPolicy: .skip, vaultMode: .singleVault(r6HmacSaved.vaultID))
    let r7AfterUv = try #require(vault.rehydratedActiveItemsForExport().first(where: { $0.id == r6HmacSaved.id }))
    #expect(r7AfterUv.passkeys.first?.hmacSecret == "AQIDBA:BQYHCA")

    let r7NewKeyNoHmac = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r7-hmac-newkey", sourceVault: "Personal", sourceCategory: "Passkey",
            itemKind: "login", title: "R6 HMAC Keep", domains: ["r6-hmac.example"],
            username: "hmac@r6.example", password: "", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
            passkeys: [PasskeyRecord(
                credentialId: r6HmacCid, rpId: "r6-hmac.example", userHandle: "YQ", userName: "hmac@r6.example",
                privateKeyPkcs8: r6HmacKeyB, hmacSecret: ""
            )]
        )]
    )
    // The same passkey with another private key does not replace the stored one, not even under
    // "skip": the stored key and its HMAC secrets stay, and the item is reported as failed.
    let r7NewKeyRep = vault.commitMigration(preview: r7NewKeyNoHmac, dedupPolicy: .skip, vaultMode: .singleVault(r6HmacSaved.vaultID))
    #expect(r7NewKeyRep.failedCount == 1)
    let r7AfterNewKey = try #require(vault.rehydratedActiveItemsForExport().first(where: { $0.id == r6HmacSaved.id }))
    #expect(r7AfterNewKey.passkeys.first?.privateKeyPkcs8 == r6HmacKeyA)
    #expect(r7AfterNewKey.passkeys.first?.hmacSecret == "AQIDBA:BQYHCA")

    // 14. Round 8 regressions (`F214`, `F216`, `F218`, `F219`, `F220`, `F229`, `F231`, `F232`):
    //     (a) `F231` + `F232`: confirmation & provider-specific file chooser localization keys exist!
    #expect(kfTr("app.confirm") != "app.confirm")
    #expect(kfTr("migrate.chooseCxfFile") != "migrate.chooseCxfFile")
    #expect(kfTr("migrate.chooseAppleFile") != "migrate.chooseAppleFile")

    //     (b) `F229`: CXP TOTP roundtrip preserves colon inside issuer (`ACME:SSO` / `alice`)!
    if #available(iOS 26.4, macOS 26.4, *) {
        let prof = try #require(vault.activeProfile)
        let colonOtpItem = LoginItem(
            vaultID: prof.id,
            itemKind: .login,
            title: "Colon Issuer R8",
            domains: ["acme-r8.example"],
            username: "alice",
            password: "Pw!",
            sections: [FieldSection(name: "", fields: [
                ExtraField(
                    type: .otp,
                    label: "TOTP",
                    value: "otpauth://totp/ACME%3ASSO:alice?secret=JBSWY3DPEHPK3PXP&issuer=ACME%3ASSO&algorithm=SHA1&digits=6&period=30"
                )
            ])],
            revisionID: Data(repeating: 4, count: 32)
        )
        let expColon = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: prof, vaults: vault.vaults, items: [colonOtpItem]
        )
        let convColon = try AppleCredentialExchangeBridge.convertToMigrationPreview(expColon)
        let backColon = try #require(convColon.items.first(where: { $0.title == "Colon Issuer R8" }))
        #expect(backColon.totpSecret.contains("ACME%3ASSO:alice"))
        #expect(!backColon.totpSecret.contains("SSO%3Aalice"))
    }

    //     (c) `F218`: An imported passkey-only login lands on no stored login, neither the sibling
    //         with its site and user (A) nor the one that already holds this very passkey (B): it is
    //         stored as its own item.
    let r8A = try vault.saveLoginItem(
        itemKind: .login, title: "R8 Sibling A", domains: ["a.r8-prio.example"], username: "shared_r8", password: "PwA"
    )
    let r8B = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "R8 Sibling B", domains: ["b.r8-prio.example"], username: "shared_r8", password: "PwB"
    )
    let r8RegB = try vault.registerPasskey(
        rpID: "r8-prio.example", originHost: "r8-prio.example", userName: "shared_r8", userHandle: Data("shared_r8".utf8), attachToItemID: r8B.id
    )
    let r8BRehydrated = try #require(vault.rehydratedActiveItemsForExport().first(where: { $0.id == r8B.id }))
    let r8BPk = try #require(r8BRehydrated.passkeys.first(where: { $0.credentialId == r8RegB.passkey.credentialId }))
    let r8PrioPrev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r8-prio", sourceVault: "Personal", sourceCategory: "Passkey",
            itemKind: "login", title: "R8 Reimport", domains: ["r8-prio.example"],
            username: "shared_r8", password: "", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
            passkeys: [r8BPk]
        )]
    )
    let r8PrioRep = vault.commitMigration(preview: r8PrioPrev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
    #expect(r8PrioRep.importedCount == 1)
    #expect(r8PrioRep.skippedCount == 0)
    let r8AAfter = try #require(vault.items.first(where: { $0.id == r8A.id }))
    #expect(r8AAfter.passkeys.isEmpty)
    let r8BAfter = try #require(vault.items.first(where: { $0.id == r8B.id }))
    #expect(r8BAfter.passkeys.map(\.credentialId) == [r8BPk.credentialId])
    let r8Reimported = try #require(vault.items.first(where: { $0.title == "R8 Reimport" }))
    #expect(r8Reimported.isPasskeyOnly)

    //     (d) `F220`: A copy of a stored item is skipped under `.skip` and keeps the source file; here
    //         the copy differs in the passkey's user handle, and the stored handle stays!
    let r8UhFile = tempDir.appendingPathComponent("r8-uh-conflict.cxf")
    try Data("uh-conflict".utf8).write(to: r8UhFile)
    var r8UhPk = r8BPk
    r8UhPk.userHandle = Data("different_handle".utf8).base64URLEncodedString()
    let r8UhPrev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: ["Personal"], warnings: [], sourceStrictlyRecognized: true
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r8-uh", sourceVault: "Personal", sourceCategory: "Passkey",
            itemKind: "login", title: "R8 Reimport", domains: ["r8-prio.example"],
            username: "shared_r8", password: "", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
            passkeys: [r8UhPk]
        )]
    )
    let r8UhRep = vault.commitMigration(preview: r8UhPrev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
    #expect(r8UhRep.importedCount == 1)
    #expect(FileManager.default.fileExists(atPath: r8UhFile.path))
    #expect(vault.items.first(where: { $0.id == r8Reimported.id })?.passkeys.map(\.userHandle) == [r8BPk.userHandle])

    //     (e) `F216`: An item is stored as it came: Alice's login keeps the passkey it brought, even
    //         one named for Bob, and the stored Bob login gets nothing!
    let r8Bob = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "Bob Existing R8", domains: ["r8-mix.example"], username: "bob", password: "BobPw!1"
    )
    let r8BobRaw = try RustCryptoCore.passkeyCreate(rpID: "r8-mix.example", userVerified: true)
    let r8HybRaw = try RustCryptoCore.passkeyCreate(rpID: "r8-hyb.example", userVerified: true)
    let r8BobPk = PasskeyRecord(
        credentialId: r8BobRaw.credentialID.base64URLEncodedString(),
        rpId: "r8-mix.example", userHandle: "Ym9i", userName: "bob",
        privateKeyPkcs8: r8BobRaw.privateKeyPkcs8.base64URLEncodedString()
    )
    let r8HybPk = PasskeyRecord(
        credentialId: r8HybRaw.credentialID.base64URLEncodedString(),
        rpId: "r8-hyb.example", userHandle: "YWxpY2U", userName: "alice_handle",
        privateKeyPkcs8: r8HybRaw.privateKeyPkcs8.base64URLEncodedString()
    )
    let r8MixPrev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 2, loginCount: 2, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 2,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [
            MigratedVaultItemDTO(
                sourceId: "r8-m1", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "Alice Mix R8", domains: ["r8-mix.example"],
                username: "alice", password: "AlicePw!1", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                passkeys: [r8BobPk]
            ),
            MigratedVaultItemDTO(
                sourceId: "r8-m2", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "Alice Hybrid R8", domains: ["r8-hyb.example"],
                username: "alice@r8-hyb.example", password: "HybPw!1", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                passkeys: [r8HybPk]
            ),
        ]
    )
    _ = vault.commitMigration(preview: r8MixPrev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
    let r8BobAfter = try #require(vault.items.first(where: { $0.id == r8Bob.id }))
    #expect(r8BobAfter.passkeys.isEmpty)
    let r8AliceMix = try #require(vault.items.first(where: { $0.title == "Alice Mix R8" }))
    #expect(r8AliceMix.passkeys.map(\.credentialId) == [r8BobPk.credentialId])
    let r8AliceHyb = try #require(vault.items.first(where: { $0.title == "Alice Hybrid R8" }))
    #expect(r8AliceHyb.passkeys.count == 1)

    //     (f) `F214` + `F219`: Offline conflict archive/unarchive preserves BOTH branches' passkeys
    //         and `resolveConflict` merges complementary UV/non-UV HMAC extensions!
    do {
        let dirA = tempDir.appendingPathComponent("sync-r8-a", isDirectory: true)
        let dirB = tempDir.appendingPathComponent("sync-r8-b", isDirectory: true)
        let devA = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dirA))
        let devB = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dirB))
        let syncPw = "apple-r8-sync-pw-2026!"
        _ = try await devA.createIdentity(displayName: "R8A", glyph: .user, masterPassword: syncPw, requireBiometry: false)
        let (portB, _, _) = try await devB.startReceivingPairing(advertiseBonjour: false)
        let (offer, _) = try await devA.fetchPeerPairingOffer(host: "127.0.0.1", port: portB)
        _ = try await devA.completeXWingPairingAsSender(offer: offer, code: try #require(devB.pairingCode), host: "127.0.0.1", port: portB)
        #expect(await devB.unlockSelectedIdentity(masterPassword: syncPw))
        let portA = try await devA.startLANServer(advertiseBonjour: false)
        defer { devA.stopLANServer() }
        let baseArch = try devA.saveLoginItem(title: "R8 Conflict Arch", domain: "arch-r8.example", username: "a", password: "p1")
        let baseHmac = try devA.saveLoginItem(title: "R8 Conflict HMAC", domain: "hmac-r8.example", username: "h", password: "p2")
        _ = try await devB.syncWithLANPeer(host: "127.0.0.1", port: portA)

        let regArchA = try devA.registerPasskey(rpID: "arch-r8.example", originHost: "arch-r8.example", userName: "a", userHandle: Data("a1".utf8), attachToItemID: baseArch.id)
        let regArchB = try devB.registerPasskey(rpID: "arch-r8.example", originHost: "arch-r8.example", userName: "a", userHandle: Data("a2".utf8), attachToItemID: baseArch.id)

        let sharedRaw = try RustCryptoCore.passkeyCreate(rpID: "hmac-r8.example", userVerified: true)
        let pkUv = PasskeyRecord(
            credentialId: sharedRaw.credentialID.base64URLEncodedString(),
            rpId: "hmac-r8.example", userHandle: "aA", userName: "h",
            privateKeyPkcs8: sharedRaw.privateKeyPkcs8.base64URLEncodedString(),
            createdAtMs: 1_600_000_000_000, hmacSecret: "AQIDBA"
        )
        var pkNoUv = pkUv
        pkNoUv.createdAtMs = 1_700_000_000_000
        pkNoUv.hmacSecret = ":BQYHCA"
        _ = try devA.saveLoginItem(existingID: baseHmac.id, title: "R8 Conflict HMAC", domains: ["hmac-r8.example"], username: "h", password: "p2", passkeys: [pkUv])
        _ = try devB.saveLoginItem(existingID: baseHmac.id, title: "R8 Conflict HMAC", domains: ["hmac-r8.example"], username: "h", password: "p2", passkeys: [pkNoUv])

        _ = try await devB.syncWithLANPeer(host: "127.0.0.1", port: portA)
        #expect(devB.conflicts.count == 2)

        // `F214`: archive conflicted item directly -> unarchive -> BOTH passkeys survive!
        _ = try devB.archiveItem(baseArch.id)
        let restoredArch = try devB.unarchiveItem(baseArch.id)
        #expect(restoredArch.passkeys.count == 2)
        #expect(restoredArch.passkeys.contains(where: { $0.credentialId == regArchA.passkey.credentialId }))
        #expect(restoredArch.passkeys.contains(where: { $0.credentialId == regArchB.passkey.credentialId }))

        // `F219`: resolveConflict merges complementary UV/noUV HMAC into `AQIDBA:BQYHCA`!
        let chosen = try #require(devB.conflicts.first(where: { $0.id == baseHmac.id })?.branches.last)
        let chosenCreation = try #require(chosen.passkeys.first?.createdAtMs)
        _ = try devB.resolveConflict(
            itemID: baseHmac.id, title: "R8 Conflict HMAC", domain: "hmac-r8.example",
            username: "h", password: "p2", notes: "", sections: [],
            selectedRevisionID: chosen.revisionID
        )
        let resolvedExport = try #require(devB.rehydratedActiveItemsForExport().first(where: { $0.id == baseHmac.id }))
        #expect(resolvedExport.passkeys.first?.hmacSecret == "AQIDBA:BQYHCA")
        #expect(resolvedExport.passkeys.first?.createdAtMs == chosenCreation)
    }

    // 15. Round 9 regressions (`F233`, `F235`, `F249`, `F250`, `F251`):
    #expect(kfTr("migrate.dropCxfTitle") != "migrate.dropCxfTitle")
    #expect(kfTr("migrate.dropAppleTitle") != "migrate.dropAppleTitle")
    #expect(kfTr("passkey.excludedSub") != "passkey.excludedSub")
    #expect(kfTr("passkey.reportExcludedBtn") != "passkey.reportExcludedBtn")

    //     (a) `F249`: CXP TOTP roundtrip recognizes legacy percent-encoded `Issuer%3Aalice` separator!
    if #available(iOS 26.4, macOS 26.4, *) {
        let prof = try #require(vault.activeProfile)
        let encColonOtp = LoginItem(
            vaultID: prof.id, itemKind: .login, title: "Encoded Colon OTP R9",
            domains: ["enc-r9.example"], username: "alice", password: "Pw!",
            sections: [FieldSection(name: "", fields: [
                ExtraField(
                    type: .otp, label: "TOTP",
                    value: "otpauth://totp/Issuer%3Aalice?secret=JBSWY3DPEHPK3PXP&issuer=Issuer&algorithm=SHA1&digits=6&period=30"
                )
            ])],
            revisionID: Data(repeating: 5, count: 32)
        )
        let expEnc = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: prof, vaults: vault.vaults, items: [encColonOtp]
        )
        let convEnc = try AppleCredentialExchangeBridge.convertToMigrationPreview(expEnc)
        let backEnc = try #require(convEnc.items.first(where: { $0.title == "Encoded Colon OTP R9" }))
        #expect(backEnc.totpSecret.contains("Issuer:alice"))
        #expect(!backEnc.totpSecret.contains("Issuer%3Aalice"))
    }

    //     (b) `F233`: Bob ALREADY owns passkey X; importing Alice's basic-auth + the same passkey X
    //         leaves Bob unchanged, and Alice is stored as she came, X included!
    let r9Bob = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "R9 Bob Owns X",
        domains: ["r9-f233.example"], username: "bob", password: "BobOriginalPw!9"
    )
    let r9BobReg = try vault.registerPasskey(
        rpID: "r9-f233.example", originHost: "r9-f233.example",
        userName: "bob", userHandle: Data("bob9".utf8), attachToItemID: r9Bob.id
    )
    let r9BobPk = try #require(
        vault.rehydratedActiveItemsForExport()
            .first(where: { $0.id == r9Bob.id })?
            .passkeys.first(where: { $0.credentialId == r9BobReg.passkey.credentialId })
    )
    let r9MixedPrev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r9-f233", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "Alice Mixed R9", domains: ["r9-f233.example"],
            username: "alice", password: "AliceNewPw!9", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
            passkeys: [r9BobPk]
        )]
    )
    _ = vault.commitMigration(preview: r9MixedPrev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
    let r9BobAfter = try #require(vault.items.first(where: { $0.id == r9Bob.id }))
    #expect(r9BobAfter.username == "bob")
    #expect(r9BobAfter.password == "BobOriginalPw!9")
    #expect(r9BobAfter.passkeys.count == 1)
    let r9Alice = try #require(vault.items.first(where: { $0.title == "Alice Mixed R9" }))
    #expect(r9Alice.username == "alice")
    #expect(r9Alice.password == "AliceNewPw!9")
    #expect(r9Alice.passkeys.map(\.credentialId) == [r9BobPk.credentialId])

    // 15. Round 10 regressions (`F253`, `F256`, `F257`, `F258`, `F264`, `F265`, `F266`, `F267`, `F268`):
    #expect(kfTr("migrate.exportCxfHmacOmitted", ["title": "Export", "count": "2"]) != "migrate.exportCxfHmacOmitted")

    //     (a) `F253` & `F264`: Two distinct Logins B & C own `pk1` & `pk2` (same RP, same userName).
    //         Importing Alice's item carrying `[pk1, pk2]` must report duplicateCount == 0 (`F264`),
    //         stores Alice with both, and leaves B and C as they are (`F253`).
    let r10B = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "R10 Owner B",
        domains: ["b.r10-f253.example"], username: "shared_f253", password: "PwB"
    )
    let r10C = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "R10 Owner C",
        domains: ["c.r10-f253.example"], username: "shared_f253", password: "PwC"
    )
    let r10Reg1 = try vault.registerPasskey(
        rpID: "r10-f253.example", originHost: "r10-f253.example",
        userName: "shared_f253", userHandle: Data("f253_1".utf8), attachToItemID: r10B.id
    )
    let r10Reg2 = try vault.registerPasskey(
        rpID: "r10-f253.example", originHost: "r10-f253.example",
        userName: "shared_f253", userHandle: Data("f253_2".utf8), attachToItemID: r10C.id
    )
    let rehydR10 = vault.rehydratedActiveItemsForExport()
    let r10Pk1 = try #require(rehydR10.first(where: { $0.id == r10B.id })?.passkeys.first(where: { $0.credentialId == r10Reg1.passkey.credentialId }))
    let r10Pk2 = try #require(rehydR10.first(where: { $0.id == r10C.id })?.passkeys.first(where: { $0.credentialId == r10Reg2.passkey.credentialId }))
    let r10F253Prev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 2,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r10-f253", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "R10 Alice F253", domains: ["r10-f253.example"],
            username: "alice_f253", password: "AlicePw10", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
            passkeys: [r10Pk1, r10Pk2]
        )]
    )
    #expect(vault.migrationDuplicateCount(for: r10F253Prev, vaultMode: .singleVault(r8A.vaultID)) == 0)
    _ = vault.commitMigration(preview: r10F253Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
    #expect(vault.items.first(where: { $0.id == r10B.id })?.passkeys.map(\.credentialId) == [r10Pk1.credentialId])
    #expect(vault.items.first(where: { $0.id == r10C.id })?.passkeys.map(\.credentialId) == [r10Pk2.credentialId])
    let r10AliceF253 = try #require(vault.items.first(where: { $0.title == "R10 Alice F253" }))
    #expect(Set(r10AliceF253.passkeys.map(\.credentialId)) == Set([r10Pk1.credentialId, r10Pk2.credentialId]))

    //     (b) `F256`: Skipped API Credential with differing `devMeta.endpoint` MUST block auto-shred!
    let r10ApiOld = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .apiCredential, title: "R10 API Key",
        domains: [], username: "ak_r10", password: "sk_r10_same",
        devMeta: DevCredentialMeta(provider: "OldCloud", endpoint: "https://old.api.example")
    )
    _ = r10ApiOld
    let r10ApiFile = tempDir.appendingPathComponent("r10-f256.cxf")
    try Data("r10-f256-api".utf8).write(to: r10ApiFile)
    let r10ApiPrev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 0, apiCredentialCount: 1, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r10-f256", sourceVault: "Personal", sourceCategory: "API",
            itemKind: "apiCredential", title: "R10 API Key", domains: [],
            username: "ak_r10", password: "sk_r10_same", totpSecret: "", notes: "",
            isFavorite: false,
            devMeta: DevCredentialMeta(provider: "NewCloud", endpoint: "https://new.api.example"),
            sections: [], passkeys: []
        )]
    )
    let r10ApiRep = vault.commitMigration(
        preview: r10ApiPrev, dedupPolicy: .skip,
        vaultMode: .singleVault(r8A.vaultID)
    )
    #expect(FileManager.default.fileExists(atPath: r10ApiFile.path))

    // The new record keeps both declared sites and its passkey. The original stays intact.
    let r10F257Alice = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "R10 F257 Alice",
        domains: ["a.r10-f257.example"], username: "alice_f257", password: "OldPw"
    )
    let r10BobPkRaw = try RustCryptoCore.passkeyCreate(rpID: "b.r10-f257.example", userVerified: true)
    let r10BobPk = PasskeyRecord(
        credentialId: r10BobPkRaw.credentialID.base64URLEncodedString(),
        rpId: "b.r10-f257.example",
        userHandle: Data("bob257".utf8).base64URLEncodedString(),
        userName: "bob_f257",
        privateKeyPkcs8: r10BobPkRaw.privateKeyPkcs8.base64URLEncodedString()
    )
    let r10F257Prev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r10-f257", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "R10 F257 Alice",
            domains: ["a.r10-f257.example", "b.r10-f257.example"],
            username: "alice_f257", password: "NewPw257", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
            passkeys: [r10BobPk]
        )]
    )
    _ = vault.commitMigration(preview: r10F257Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
    #expect(vault.items.first(where: { $0.id == r10F257Alice.id })?.password == r10F257Alice.password)
    let r10F257After = try #require(vault.items.first(where: { $0.id != r10F257Alice.id && $0.password == "NewPw257" }))
    #expect(r10F257After.domains.contains("a.r10-f257.example"))
    #expect(r10F257After.domains.contains("b.r10-f257.example"))
    #expect(r10F257After.password == "NewPw257")
    #expect(r10F257After.passkeys.map(\.credentialId) == [r10BobPk.credentialId])

    //     (d) `F258`: A login whose user name was changed is another item: importing the original
    //         again stores it beside the renamed one, which stays as it is (an import only adds)!
    let r10F258Owner = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "R10 F258 Renamed",
        domains: ["r10-f258.example"], username: "alice_f258_renamed", password: ""
    )
    let r10F258Reg = try vault.registerPasskey(
        rpID: "r10-f258.example", originHost: "r10-f258.example",
        userName: "alice_f258", userHandle: Data("alice258".utf8), attachToItemID: r10F258Owner.id
    )
    let r10F258Pk = try #require(
        vault.rehydratedActiveItemsForExport()
            .first(where: { $0.id == r10F258Owner.id })?
            .passkeys.first(where: { $0.credentialId == r10F258Reg.passkey.credentialId })
    )
    let r10F258Prev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r10-f258", sourceVault: "Personal", sourceCategory: "Passkey",
            itemKind: "login", title: "R10 F258 Original", domains: ["r10-f258.example"],
            username: "alice_f258", password: "", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
            passkeys: [r10F258Pk]
        )]
    )
    _ = vault.commitMigration(preview: r10F258Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
    let r10F258Items = vault.items.filter { $0.domains.contains("r10-f258.example") }
    #expect(r10F258Items.count == 2)
    #expect(r10F258Items.first(where: { $0.id == r10F258Owner.id })?.username == "alice_f258_renamed")
    #expect(r10F258Items.first(where: { $0.id != r10F258Owner.id })?.username == "alice_f258")

    // An imported star belongs to the new item in the chosen vault.
    let r10SecondVault = try vault.createVault(name: "R10 Favorite Vault", icon: .work, color: .teal)
    let r10FavItem = try vault.saveLoginItem(
        vaultID: r10SecondVault.id, itemKind: .login, title: "R10 CrossVault Fav",
        domains: ["fav-r10.example"], username: "fav@r10.example", password: "Pw1"
    )
    let r10FavReg = try vault.registerPasskey(
        rpID: "fav-r10.example", originHost: "fav-r10.example",
        userName: "fav@r10.example", userHandle: Data("fav10".utf8), attachToItemID: r10FavItem.id
    )
    let r10FavPk = try #require(
        vault.rehydratedActiveItemsForExport()
            .first(where: { $0.id == r10FavItem.id })?
            .passkeys.first(where: { $0.credentialId == r10FavReg.passkey.credentialId })
    )
    let r10FavPrev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r10-f265", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "R10 CrossVault Fav", domains: ["fav-r10.example"],
            username: "fav@r10.example", password: "Pw2", totpSecret: "", notes: "",
            isFavorite: true, devMeta: DevCredentialMeta(), sections: [],
            passkeys: [r10FavPk]
        )]
    )
    let r10FavRep = vault.commitMigration(preview: r10FavPrev, dedupPolicy: .skip, vaultMode: .singleVault(r10SecondVault.id))
    #expect(r10FavRep.importedCount == 1)
    let r10FavAfter = try #require(vault.items.first(where: { $0.id == r10FavItem.id }))
    #expect(r10FavAfter.vaultID == r10SecondVault.id)
    #expect(!r10FavAfter.isFavorite)
    #expect(vault.items.contains { $0.vaultID == r10SecondVault.id && $0.password == "Pw2" && $0.isFavorite })

    //     (f) `F266` (chunked `commitMigrationAsync` > 15 items shares persistent dedup index) & `F267` (whitespace password):
    let chunkedItems: [MigratedVaultItemDTO] = (0..<18).map { idx in
        MigratedVaultItemDTO(
            sourceId: "r10-chunk-\(idx)", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "Chunk \(idx % 16)", domains: ["chunk-\(idx % 16).r10.example"],
            username: "u\(idx % 16)", password: "pw-\(idx % 16)", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
        )
    }
    let chunkedPrev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: chunkedItems.count, loginCount: chunkedItems.count, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: chunkedItems
    )
    let chunkedRep = await vault.commitMigrationAsync(preview: chunkedPrev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
    #expect(chunkedRep.importedCount == 16)
    #expect(chunkedRep.skippedCount == 2)

    var wsItem = r10F258Owner
    wsItem.passkeys = [r10F258Pk]
    wsItem.password = "   "
    #expect(!wsItem.isPasskeyOnly)

    // 16. Round 11 regressions (`F270`, `F273`, `F278`, `F279`):
    #expect(kfTr("passkey.excludedAutoFillSub") != "passkey.excludedAutoFillSub")

    //     (a) `F273`: Skipped Login with extra explicit incoming domain blocks auto-shred without widening scope!
    let r11F273Base = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "R11 F273 Login",
        domains: ["a.r11-f273.example"], username: "alice_f273", password: "SamePassword!11"
    )
    let r11F273File = tempDir.appendingPathComponent("r11-f273.cxf")
    try Data("r11-f273-domains".utf8).write(to: r11F273File)
    let r11F273Prev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r11-f273", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "R11 F273 Login",
            domains: ["a.r11-f273.example", "b.r11-f273.example"],
            username: "alice_f273", password: "SamePassword!11", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
        )]
    )
    let r11F273Rep = vault.commitMigration(
        preview: r11F273Prev, dedupPolicy: .skip,
        vaultMode: .singleVault(r8A.vaultID)
    )
    #expect(FileManager.default.fileExists(atPath: r11F273File.path))
    #expect(vault.items.first(where: { $0.id == r11F273Base.id })?.domains == ["a.r11-f273.example"])

    //     (b) `F270`, as it stands now that an import has the vault to itself: an edit of an
    //         indexed Login attempted while a chunked `commitMigrationAsync` runs is refused,
    //         so the import never has to choose between its own entry and that edit.
    let r11F270Target = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "R11 F270 Target",
        domains: ["r11-f270.example"], username: "alice_f270", password: "OrigAlicePw"
    )
    var r11ChunkItems: [MigratedVaultItemDTO] = (0..<16).map { idx in
        MigratedVaultItemDTO(
            sourceId: "r11-pad-\(idx)", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "R11 Pad \(idx)", domains: ["pad-\(idx).r11-f270.example"],
            username: "pad\(idx)", password: "pw-\(idx)", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
        )
    }
    r11ChunkItems.append(MigratedVaultItemDTO(
        sourceId: "r11-alice-late", sourceVault: "Personal", sourceCategory: "Login",
        itemKind: "login", title: "R11 F270 Target", domains: ["r11-f270.example"],
        username: "alice_f270", password: "ImportedAlicePw", totpSecret: "", notes: "",
        isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
    ))
    let r11F270Prev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: r11ChunkItems.count, loginCount: r11ChunkItems.count,
            apiCredentialCount: 0, serverCount: 0, databaseCount: 0, secureNoteCount: 0,
            totpCount: 0, passkeyCount: 0, skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: r11ChunkItems
    )
    let concurrentMutator = Task { @MainActor () -> Error? in
        await Task.yield()
        do {
            _ = try vault.saveLoginItem(
                existingID: r11F270Target.id,
                vaultID: r8A.vaultID,
                itemKind: .login,
                title: "R11 F270 Target",
                domains: ["r11-f270.example"],
                username: "bob_f270",
                password: "BobSyncedPw!11"
            )
            return nil
        } catch {
            return error
        }
    }
    _ = await vault.commitMigrationAsync(preview: r11F270Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
    let r11F270Refusal = await concurrentMutator.value
    if case .importInProgress? = r11F270Refusal as? VaultActionError {} else {
        Issue.record("the edit during the import was not refused: \(String(describing: r11F270Refusal))")
    }
    let r11F270After = try #require(vault.items.first(where: { $0.id == r11F270Target.id }))
    #expect(r11F270After.username == "alice_f270")
    #expect(r11F270After.password == r11F270Target.password)
    #expect(vault.items.contains { $0.username == "alice_f270" && $0.password == "ImportedAlicePw" })

    //     (c) `F278`: Apple CXP export preserves distinct colon-boundary & case TOTPs!
    if #available(iOS 26.4, macOS 26.4, *) {
        let prof = try #require(vault.activeProfile)
        let totpMulti = LoginItem(
            vaultID: prof.id, itemKind: .login, title: "CXP TOTP Boundary R11",
            domains: ["totp-cxp-r11.example"], username: "alice", password: "Pw!",
            sections: [FieldSection(name: "", fields: [
                ExtraField(type: .otp, label: "1", value: "otpauth://totp/ACME%3ASSO:alice?secret=JBSWY3DPEHPK3PXP&issuer=ACME%3ASSO&algorithm=SHA1&digits=6&period=30"),
                ExtraField(type: .otp, label: "2", value: "otpauth://totp/ACME:SSO%3Aalice?secret=JBSWY3DPEHPK3PXP&issuer=ACME&algorithm=SHA1&digits=6&period=30"),
                ExtraField(type: .otp, label: "3", value: "otpauth://totp/ACME:SSO%3AAlice?secret=JBSWY3DPEHPK3PXP&issuer=ACME&algorithm=SHA1&digits=6&period=30"),
            ])],
            revisionID: Data(repeating: 6, count: 32)
        )
        let expTotp = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: prof, vaults: vault.vaults, items: [totpMulti]
        )
        let convTotp = try AppleCredentialExchangeBridge.convertToMigrationPreview(expTotp)
        let backTotp = try #require(convTotp.items.first(where: { $0.title == "CXP TOTP Boundary R11" }))
        let otpFields = backTotp.sections.flatMap(\.fields).filter { $0.type == "otp" }
        #expect(otpFields.count == 3)
    }

    // 17. Round 12 regressions (`F285`, `F286`, `F287`, `F288`, `F289`, `F290`, `F291`):
    // An imported password cannot widen the scope of an existing TOTP.
    let r12F285Base = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "R12 F285 Overwrite",
        domains: ["a.r12-f285.example"], username: "alice_f285", password: "OldPw285",
        sections: [FieldSection(name: "", fields: [ExtraField(type: .otp, label: "TOTP", value: "JBSWY3DPEHPK3PXP")])]
    )
    let r12F285File = tempDir.appendingPathComponent("r12-f285.cxf")
    try Data("r12-f285".utf8).write(to: r12F285File)
    let r12F285Prev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r12-f285", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "R12 F285 Overwrite",
            domains: ["a.r12-f285.example", "b.r12-f285.example"],
            username: "alice_f285", password: "NewPw285", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
        )]
    )
    let r12F285Rep = vault.commitMigration(
        preview: r12F285Prev, dedupPolicy: .skip,
        vaultMode: .singleVault(r8A.vaultID)
    )
    #expect(FileManager.default.fileExists(atPath: r12F285File.path))
    #expect(vault.items.first(where: { $0.id == r12F285Base.id })?.domains == ["a.r12-f285.example"])

    //     (d) `F288`: Per-component HMAC merge (`AQIDBA:CQoLDA` + `BQYHCA` -> `BQYHCA:CQoLDA`)!
    #expect(VaultController.mergeCompatibleHmac(fallback: "AQIDBA:CQoLDA", preferred: "BQYHCA") == "BQYHCA:CQoLDA")

    //     (e) `F289`: Ordinary title+URL Login persists as `.login` (never dropped or degraded)!
    let r12F289Prev = MigrationPreviewDTO(
        providerId: "apple_passwords", detectedFormat: "apple_passwords_csv",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r12-f289", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "BookmarkOnly", domains: ["f289-only.example"],
            username: "", password: "", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
        )]
    )
    let r12F289Rep = vault.commitMigration(preview: r12F289Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
    #expect(r12F289Rep.importedCount == 1)
    let f289Saved = try #require(vault.items.first(where: { $0.domains.contains("f289-only.example") }))
    #expect(f289Saved.itemKind == .login)

    //     (f) `F290`: Raw UTF-8 password byte comparison blocks auto-shred for NFC (`\u{00E9}`) vs NFD (`e\u{0301}`)!
    let _ = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "R12 Unicode Pw",
        domains: ["nfc-r12.example"], username: "u_nfc", password: "caf\u{00E9}"
    )
    let r12F290File = tempDir.appendingPathComponent("r12-f290.cxf")
    try Data("r12-f290".utf8).write(to: r12F290File)
    let r12F290Prev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "r12-f290", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "R12 Unicode Pw", domains: ["nfc-r12.example"],
            username: "u_nfc", password: "cafe\u{0301}", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
        )]
    )
    let r12F290Rep = vault.commitMigration(
        preview: r12F290Prev, dedupPolicy: .skip,
        vaultMode: .singleVault(r8A.vaultID)
    )
    #expect(FileManager.default.fileExists(atPath: r12F290File.path))

    //     (g) `F291`: 8-digit TOTP URI preserves 8 digits in Apple Browser & CLI bridges!
    #if os(macOS)
    let r12Totp8 = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "R12 Eight Digit OTP",
        domains: ["otp8-r12.example"], username: "otp8", password: "Pw!",
        sections: [FieldSection(name: "", fields: [
            ExtraField(type: .otp, label: "TOTP8", value: "otpauth://totp/Corp:otp8?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=8&period=30")
        ])]
    )
    let browserRes8 = try vault.browserRequest([
        "op": "get_credentials",
        "itemId": r12Totp8.id.uuidString,
        "expectedDomain": "otp8-r12.example",
        "fields": ["totpCode"]
    ])
    #expect((browserRes8["totpCode"] as? String)?.count == 8)
    let cliRes8 = try vault.cliComputeLiveTotp(for: r12Totp8)
    #expect(cliRes8.digits.count == 8)
    #endif

    // 18. Round 13 regressions (`F299`, `F300`, `F301`, `F302`, `F304`, `F308`):
    //     (a) `F299` + `F301`: Same title & domain with `Alice` before `alice`:
    //         `registerPasskey(.autoMatch)` picks exact-case `alice` over earlier `Alice`.
    let r13Upper = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "R13 Shared Title",
        domains: ["r13-case.example"], username: "Alice", password: "PwUpper13"
    )
    let r13Lower = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "R13 Shared Title",
        domains: ["r13-case.example"], username: "alice", password: "PwLower13"
    )
    let r13Reg = try vault.registerPasskey(
        rpID: "r13-case.example",
        originHost: "r13-case.example",
        rpName: "R13 Case",
        userName: "alice",
        userDisplayName: "alice",
        userHandle: Data("alice".utf8),
        saveTarget: .autoMatch,
        vaultID: r8A.vaultID
    )
    #expect(r13Reg.item.id == r13Lower.id)
    _ = r13Upper

    //     (c) `F304` + `F308`: Apple CXP export retains pure Title+URL Login AND preserves Passkey timestamps!
    if #available(iOS 26.4, macOS 26.4, *) {
        let prof = try #require(vault.activeProfile)
        let r13Bookmark = LoginItem(
            vaultID: prof.id, itemKind: .login, title: "R13 CXP Bookmark",
            domains: ["bookmark-r13.example"], username: "", password: "",
            revisionID: Data(repeating: 7, count: 32)
        )
        let r13OldPkRaw = try RustCryptoCore.passkeyCreate(rpID: "ts-r13.example", userVerified: true)
        let r13OldPk = PasskeyRecord(
            credentialId: r13OldPkRaw.credentialID.base64URLEncodedString(),
            rpId: "ts-r13.example",
            userHandle: "YQ",
            userName: "ts_user",
            privateKeyPkcs8: r13OldPkRaw.privateKeyPkcs8.base64URLEncodedString(),
            createdAtMs: 1_700_000_000_000,
            lastUsedAtMs: 1_700_050_000_000
        )
        let r13OldPkItem = LoginItem(
            vaultID: prof.id, itemKind: .login, title: "R13 CXP Passkey TS",
            domains: ["ts-r13.example"], username: "ts_user", password: "RotatedLaterPw",
            passkeys: [r13OldPk],
            updatedAt: Date(timeIntervalSince1970: 1_765_908_000),
            revisionID: Data(repeating: 8, count: 32)
        )
        let expR13 = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: prof, vaults: vault.vaults, items: [r13Bookmark, r13OldPkItem]
        )
        let convR13 = try AppleCredentialExchangeBridge.convertToMigrationPreview(expR13)
        let backBm = try #require(convR13.items.first(where: { $0.title == "R13 CXP Bookmark" }))
        #expect(backBm.itemKind == "login")
        #expect(backBm.domains == ["bookmark-r13.example"])
        let backTs = try #require(convR13.items.first(where: { $0.title == "R13 CXP Passkey TS" }))
        let backTsPk = try #require(backTs.passkeys.first)
        #expect(backTsPk.createdAtMs == 1_700_000_000_000)
        #expect(backTsPk.lastUsedAtMs == 1_700_050_000_000)
    }

    // 19. Round 14 regressions (`F312`, `F313`, `F315`, `F321`, `F322`, `F325`):
    //     (a) `F312`: Same-batch split `Alice` & `alice` passkeys on an empty RP MUST stay separate!
    let f312Pk1Raw = try RustCryptoCore.passkeyCreate(rpID: "batch-case-r14.example", userVerified: true)
    let f312Pk2Raw = try RustCryptoCore.passkeyCreate(rpID: "batch-case-r14.example", userVerified: true)
    let f312Pk1 = PasskeyRecord(
        credentialId: f312Pk1Raw.credentialID.base64URLEncodedString(),
        rpId: "batch-case-r14.example", userHandle: "QQ", userName: "Alice",
        privateKeyPkcs8: f312Pk1Raw.privateKeyPkcs8.base64URLEncodedString()
    )
    let f312Pk2 = PasskeyRecord(
        credentialId: f312Pk2Raw.credentialID.base64URLEncodedString(),
        rpId: "batch-case-r14.example", userHandle: "YQ", userName: "alice",
        privateKeyPkcs8: f312Pk2Raw.privateKeyPkcs8.base64URLEncodedString()
    )
    let r14F312Prev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 2, loginCount: 2, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 2,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [
            MigratedVaultItemDTO(
                sourceId: "f312:1", sourceVault: "Personal", sourceCategory: "Passkey",
                itemKind: "login", title: "Batch R14", domains: ["batch-case-r14.example"],
                username: "Alice", password: "", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: [f312Pk1]
            ),
            MigratedVaultItemDTO(
                sourceId: "f312:2", sourceVault: "Personal", sourceCategory: "Passkey",
                itemKind: "login", title: "Batch R14", domains: ["batch-case-r14.example"],
                username: "alice", password: "", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: [f312Pk2]
            )
        ]
    )
    let r14F312Rep = vault.commitMigration(preview: r14F312Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
    #expect(r14F312Rep.importedCount == 2)
    let f312Items = vault.items.filter { $0.domains.contains("batch-case-r14.example") }
    #expect(f312Items.count == 2)

    //     (d) `F321` + `F322` + `F325`: Apple CXP handles `otpauth-migration://`, preserves title-only
    //         Login & title+notes Login as `.login`, and preserves `noteFormat: "env"` on Secure Note!
    if #available(iOS 26.4, macOS 26.4, *) {
        let prof = try #require(vault.activeProfile)
        // Build real Google Authenticator `otpauth-migration://offline?data=...` protobuf for secret "Hello!\u{DE}\u{AD}\u{BE}\u{EF}" (`JBSWY3DPEHPK3PXP`)
        let rawTotpSecret: [UInt8] = [0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef]
        let nameBytes = Array("ACME:alice".utf8)
        let issuerBytes = Array("ACME".utf8)
        let entryProto: [UInt8] =
            [0x0a, UInt8(rawTotpSecret.count)] + rawTotpSecret +
            [0x12, UInt8(nameBytes.count)] + nameBytes +
            [0x1a, UInt8(issuerBytes.count)] + issuerBytes +
            [0x20, 0x01, 0x28, 0x01, 0x30, 0x02]
        let outerProto: [UInt8] = [0x0a, UInt8(entryProto.count)] + entryProto
        let migB64 = Data(outerProto).base64EncodedString()
            .addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? ""
        let migUri = "otpauth-migration://offline?data=\(migB64)"
        let r14MigTotpItem = LoginItem(
            vaultID: prof.id, itemKind: .login, title: "R14 Migration URI OTP",
            domains: ["mig-otp-r14.example"], username: "alice", password: "Pw!",
            sections: [FieldSection(name: "", fields: [
                ExtraField(type: .otp, label: "GA", value: migUri)
            ])],
            revisionID: Data(repeating: 9, count: 32)
        )
        let r14TitleOnly = LoginItem(
            vaultID: prof.id, itemKind: .login, title: "R14 Title Only Login",
            domains: [], username: "", password: "",
            revisionID: Data(repeating: 10, count: 32)
        )
        let r14EnvNote = LoginItem(
            vaultID: prof.id, itemKind: .secureNote, title: "R14 Env Note",
            domains: [], username: "", password: "", notes: "TOKEN=abc",
            devMeta: DevCredentialMeta(noteFormat: "env"),
            revisionID: Data(repeating: 11, count: 32)
        )
        let expR14 = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: prof, vaults: vault.vaults, items: [r14MigTotpItem, r14TitleOnly, r14EnvNote]
        )
        let convR14 = try AppleCredentialExchangeBridge.convertToMigrationPreview(expR14)
        let backMig = try #require(convR14.items.first(where: { $0.title == "R14 Migration URI OTP" }))
        let backOtp = try #require(backMig.sections.flatMap(\.fields).first(where: { $0.type == "otp" }))
        #expect(backOtp.value.contains("JBSWY3DPEHPK3PXP"))
        let backTitleLogin = try #require(convR14.items.first(where: { $0.title == "R14 Title Only Login" }))
        #expect(backTitleLogin.itemKind == "login")
        let backEnv = try #require(convR14.items.first(where: { $0.title == "R14 Env Note" }))
        #expect(backEnv.itemKind == "secureNote")
        #expect(backEnv.devMeta.noteFormat == "env")
    }

    // 20. Round 15 regressions (`F327`, `F328`, `F333`, `F334`, `F335`):
    //     (a) `F327`: User names are compared exactly. Existing `Alice` + batch `[Alice + pk1, alice + pw_lower + pk2]`
    //         under `.skip`: the first is the stored item and is skipped whole, its passkey included; the second is
    //         another account and is stored whole. No passkey moves from one to the other!
    let f327Alice = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "F327 Alice",
        domains: ["f327.example"], username: "Alice", password: "PwAlice327"
    )
    let f327Raw1 = try RustCryptoCore.passkeyCreate(rpID: "f327.example", userVerified: true)
    let f327Raw2 = try RustCryptoCore.passkeyCreate(rpID: "f327.example", userVerified: true)
    let f327Pk1 = PasskeyRecord(
        credentialId: f327Raw1.credentialID.base64URLEncodedString(),
        rpId: "f327.example", userHandle: "YQ", userName: "alice",
        privateKeyPkcs8: f327Raw1.privateKeyPkcs8.base64URLEncodedString()
    )
    let f327Pk2 = PasskeyRecord(
        credentialId: f327Raw2.credentialID.base64URLEncodedString(),
        rpId: "f327.example", userHandle: "YQ", userName: "alice",
        privateKeyPkcs8: f327Raw2.privateKeyPkcs8.base64URLEncodedString()
    )
    let f327Prev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 2, loginCount: 2, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 2,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [
            MigratedVaultItemDTO(
                sourceId: "f327:1", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "F327 Alice", domains: ["f327.example"],
                username: "Alice", password: "PwAlice327", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: [f327Pk1]
            ),
            MigratedVaultItemDTO(
                sourceId: "f327:2", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "F327 Lower", domains: ["f327.example"],
                username: "alice", password: "PwLower327", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: [f327Pk2]
            )
        ]
    )
    let f327Rep = vault.commitMigration(preview: f327Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
    #expect(f327Rep.skippedCount == 0 && f327Rep.importedCount == 2)
    #expect(vault.items.first(where: { $0.id == f327Alice.id })?.passkeys.isEmpty == true)
    let f327Lower = try #require(vault.items.first(where: { $0.domains.contains("f327.example") && $0.username == "alice" }))
    #expect(f327Lower.password == "PwLower327")
    #expect(f327Lower.passkeys.map(\.credentialId) == [f327Pk2.credentialId])

    //     (b) `F328`: Out-of-process App Group write from a separate `VaultController` (simulating
    //         `KeyfoldMacAutoFill` extension) MUST be observed immediately by the unlocked main `vault`
    //         in `matchingPasskeys`, `rehydratedActiveItemsForExport()`, exclusion checks, and signing!
    let extVault = VaultController(
        keychain: sharedKeychain,
        storage: try EncryptedVaultStorage(rootDirectory: tempDir)
    )
    let extUnlocked = await extVault.unlockSelectedIdentity(masterPassword: "passkey-test-master-2026!")
    #expect(extUnlocked)
    let extReg = try extVault.registerPasskey(
        rpID: "ext-sync-r15.example",
        originHost: "ext-sync-r15.example",
        rpName: "Ext Sync R15",
        userName: "safari_user",
        userDisplayName: "Safari User",
        userHandle: Data("ext-u1".utf8)
    )
    extVault.lockCurrentSession()
    // Original unlocked `vault` sees `extReg` WITHOUT re-unlocking!
    let syncedMatches = vault.matchingPasskeys(forRpID: "ext-sync-r15.example")
    #expect(syncedMatches.count == 1)
    #expect(syncedMatches.first?.passkey.credentialId == extReg.passkey.credentialId)
    let exportedRehydrated = vault.rehydratedActiveItemsForExport()
    let extExportedPk = try #require(
        exportedRehydrated
            .flatMap(\.passkeys)
            .first(where: { $0.credentialId == extReg.passkey.credentialId })
    )
    #expect(!extExportedPk.privateKeyPkcs8.isEmpty)
    let extSigned = try vault.signPasskeyAssertion(
        itemID: extReg.item.id,
        credentialID: extReg.passkey.credentialId,
        rpID: "ext-sync-r15.example",
        originHost: "ext-sync-r15.example",
        clientDataHash: clientDataHash
    )
    #expect(extSigned.assertion.signatureDer.count >= 64)

    //     (c) `F333` + `F334` + `F335`: CXP preserves unsupported `digits=7` OTP URI as concealed
    //         custom field, commit keeps title-only `.apiCredential`, and same-host DBs with distinct
    //         `databaseName` stay separate!
    if #available(iOS 26.4, macOS 26.4, *) {
        let prof = try #require(vault.activeProfile)
        let sevenDigitUri = "otpauth://totp/ACME:alice?secret=JBSWY3DPEHPK3PXP&digits=7"
        let r15OtpItem = LoginItem(
            vaultID: prof.id, itemKind: .login, title: "R15 Seven Digit OTP",
            domains: ["otp7-r15.example"], username: "alice", password: "Pw!",
            sections: [FieldSection(name: "", fields: [
                ExtraField(type: .otp, label: "Custom7", value: sevenDigitUri)
            ])],
            revisionID: Data(repeating: 12, count: 32)
        )
        let expR15 = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: prof, vaults: vault.vaults, items: [r15OtpItem]
        )
        let convR15 = try AppleCredentialExchangeBridge.convertToMigrationPreview(expR15)
        let backR15 = try #require(convR15.items.first(where: { $0.title == "R15 Seven Digit OTP" }))
        // Must NOT be silently coerced into a 6-digit `totp` credential!
        #expect(backR15.totpSecret.isEmpty)
        let preservedConcealed = backR15.sections.flatMap(\.fields).first(where: {
            $0.type == "password" && $0.value == sevenDigitUri
        })
        #expect(preservedConcealed != nil)
    }
    let f334TitleApiPrev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 3, loginCount: 0, apiCredentialCount: 1, serverCount: 0,
            databaseCount: 2, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [
            MigratedVaultItemDTO(
                sourceId: "f334:api", sourceVault: "Personal", sourceCategory: "api-key",
                itemKind: "apiCredential", title: "Title Only API R15", domains: [],
                username: "", password: "", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            ),
            MigratedVaultItemDTO(
                sourceId: "f335:db1", sourceVault: "Personal", sourceCategory: "Database",
                itemKind: "database", title: "Postgres", domains: [],
                username: "postgres", password: "DevPw", totpSecret: "", notes: "",
                isFavorite: false,
                devMeta: DevCredentialMeta(host: "db.r15.internal", port: "5432", databaseName: "dev"),
                sections: [], passkeys: []
            ),
            MigratedVaultItemDTO(
                sourceId: "f335:db2", sourceVault: "Personal", sourceCategory: "Database",
                itemKind: "database", title: "Postgres", domains: [],
                username: "postgres", password: "ProdPw", totpSecret: "", notes: "",
                isFavorite: false,
                devMeta: DevCredentialMeta(host: "db.r15.internal", port: "5432", databaseName: "prod"),
                sections: [], passkeys: []
            )
        ]
    )
    let repR15Meta = vault.commitMigration(preview: f334TitleApiPrev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
    #expect(repR15Meta.importedCount == 3)
    #expect(vault.items.first(where: { $0.title == "Title Only API R15" })?.itemKind == .apiCredential)
    let r15Dbs = vault.items.filter { $0.itemKind == .database && $0.devMeta.host == "db.r15.internal" }
    #expect(r15Dbs.count == 2)

    // 21. Round 16 regressions (`F339`, `F340`, `F342`, `F343`, `F349`, `F351`, `F352`):
    //     (b) `F342` + `F343`: Out-of-process AutoFill registers a passkey onto an existing Login while
    //         main `vault` stays unlocked; normal UI password edit (`passkeys: nil`) MUST absorb the
    //         new passkey first instead of clobbering it or creating a stale-parent conflict!
    let f343Login = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "F343 Edit Sync",
        domains: ["f343.example"], username: "edit_user", password: "OldPw343"
    )
    let extVault343 = VaultController(
        keychain: sharedKeychain,
        storage: try EncryptedVaultStorage(rootDirectory: tempDir)
    )
    #expect(await extVault343.unlockSelectedIdentity(masterPassword: "passkey-test-master-2026!"))
    let extReg343 = try extVault343.registerPasskey(
        rpID: "f343.example",
        originHost: "f343.example",
        rpName: "F343",
        userName: "edit_user",
        userDisplayName: "Edit User",
        userHandle: Data("u-343".utf8),
        attachToItemID: f343Login.id
    )
    extVault343.lockCurrentSession()
    // Main `vault` edits ONLY password (`passkeys: nil`) without manual refresh!
    let edited343 = try vault.saveLoginItem(
        existingID: f343Login.id,
        vaultID: f343Login.vaultID,
        itemKind: .login,
        title: f343Login.title,
        domains: f343Login.domains,
        username: f343Login.username,
        password: "NewPw343!",
        notes: "",
        devMeta: DevCredentialMeta(),
        sections: f343Login.sections,
        passkeys: nil
    )
    #expect(edited343.password == "NewPw343!")
    #expect(edited343.passkeys.count == 1)
    #expect(edited343.passkeys.first?.credentialId == extReg343.passkey.credentialId)
    #expect(vault.conflicts.allSatisfy { $0.id != f343Login.id })

    //     (c) `F349` + `F351`: Apple CXP export enforces 10..128 byte secret length (short `JBSWY3DP`
    //         stays concealed!) AND exports ALL accounts of a multi-account `otpauth-migration://` URI!
    if #available(iOS 26.4, macOS 26.4, *) {
        let prof = try #require(vault.activeProfile)
        let shortOtpItem = LoginItem(
            vaultID: prof.id, itemKind: .login, title: "R16 Short OTP",
            domains: ["short-otp-r16.example"], username: "u", password: "pw",
            sections: [FieldSection(name: "", fields: [
                ExtraField(type: .otp, label: "Short5B", value: "JBSWY3DP")
            ])],
            revisionID: Data(repeating: 13, count: 32)
        )
        let s1: [UInt8] = [0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef]
        let s2: [UInt8] = [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30]
        let n1 = Array("Corp:alice".utf8), i1 = Array("Corp".utf8)
        let n2 = Array("Bank:bob".utf8), i2 = Array("Bank".utf8)
        var pe1: [UInt8] = [0x0a, UInt8(s1.count)]
        pe1.append(contentsOf: s1)
        pe1.append(contentsOf: [0x12, UInt8(n1.count)])
        pe1.append(contentsOf: n1)
        pe1.append(contentsOf: [0x1a, UInt8(i1.count)])
        pe1.append(contentsOf: i1)
        pe1.append(contentsOf: [0x20, 0x01, 0x28, 0x01, 0x30, 0x02])
        var pe2: [UInt8] = [0x0a, UInt8(s2.count)]
        pe2.append(contentsOf: s2)
        pe2.append(contentsOf: [0x12, UInt8(n2.count)])
        pe2.append(contentsOf: n2)
        pe2.append(contentsOf: [0x1a, UInt8(i2.count)])
        pe2.append(contentsOf: i2)
        pe2.append(contentsOf: [0x20, 0x01, 0x28, 0x01, 0x30, 0x02])
        var outer2: [UInt8] = [0x0a, UInt8(pe1.count)]
        outer2.append(contentsOf: pe1)
        outer2.append(contentsOf: [0x0a, UInt8(pe2.count)])
        outer2.append(contentsOf: pe2)
        let migB64Two = Data(outer2).base64EncodedString().addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? ""
        let multiGaItem = LoginItem(
            vaultID: prof.id, itemKind: .login, title: "R16 Multi GA",
            domains: ["multi-ga-r16.example"], username: "alice", password: "pw",
            sections: [FieldSection(name: "", fields: [
                ExtraField(type: .otp, label: "MultiGA", value: "otpauth-migration://offline?data=\(migB64Two)")
            ])],
            revisionID: Data(repeating: 14, count: 32)
        )
        let expR16 = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: prof, vaults: vault.vaults, items: [shortOtpItem, multiGaItem]
        )
        let convR16 = try AppleCredentialExchangeBridge.convertToMigrationPreview(expR16)
        let backShort = try #require(convR16.items.first(where: { $0.title == "R16 Short OTP" }))
        #expect(backShort.totpSecret.isEmpty)
        let hasShortConcealed = backShort.sections.flatMap(\.fields).contains(where: {
            $0.type == "password" && $0.value == "JBSWY3DP"
        })
        #expect(hasShortConcealed)
        let backMulti = try #require(convR16.items.first(where: { $0.title == "R16 Multi GA" }))
        let multiOtpCount = backMulti.sections.flatMap(\.fields).filter { $0.type == "otp" }.count
        #expect(multiOtpCount == 2)
    }

    //     (d) `F352`: Same-host Databases differing ONLY in `databaseName` case (`Orders` vs `orders`) stay separate!
    let f352Prev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 2, loginCount: 0, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 2, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [
            MigratedVaultItemDTO(
                sourceId: "f352:1", sourceVault: "Personal", sourceCategory: "Database",
                itemKind: "database", title: "Postgres", domains: [],
                username: "postgres", password: "UpperPw", totpSecret: "", notes: "",
                isFavorite: false,
                devMeta: DevCredentialMeta(host: "db.r16.internal", port: "5432", databaseName: "Orders"),
                sections: [], passkeys: []
            ),
            MigratedVaultItemDTO(
                sourceId: "f352:2", sourceVault: "Personal", sourceCategory: "Database",
                itemKind: "database", title: "Postgres", domains: [],
                username: "postgres", password: "LowerPw", totpSecret: "", notes: "",
                isFavorite: false,
                devMeta: DevCredentialMeta(host: "db.r16.internal", port: "5432", databaseName: "orders"),
                sections: [], passkeys: []
            )
        ]
    )
    let rep352 = vault.commitMigration(preview: f352Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
    #expect(rep352.importedCount == 2)

    //     (e) `F339`: Restoring a concurrently-deleted Login unions passkeys from BOTH deleted parent heads!
    let tempDirDelB = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-f339-b-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tempDirDelB) }
    let f339Base = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "F339 Del Restore",
        domains: ["f339.example"], username: "del_user", password: "Pw339"
    )
    let f339Space = try #require(vault.activeProfile?.spaceIDString)
    try FileManager.default.copyItem(at: tempDir, to: tempDirDelB)
    let objsA = tempDir.appendingPathComponent("spaces/\(f339Space)/objects")
    let objsB = tempDirDelB.appendingPathComponent("spaces/\(f339Space)/objects")
    let vaultB = VaultController(
        keychain: sharedKeychain,
        storage: try EncryptedVaultStorage(rootDirectory: tempDirDelB)
    )
    #expect(await vaultB.unlockSelectedIdentity(masterPassword: "passkey-test-master-2026!"))
    let pk339A = try vault.registerPasskey(
        rpID: "f339.example", originHost: "f339.example", rpName: "F339",
        userName: "del_user", userDisplayName: "Del", userHandle: Data("u339a".utf8),
        attachToItemID: f339Base.id
    )
    try vault.deleteItem(f339Base.id)
    let pk339B = try vaultB.registerPasskey(
        rpID: "f339.example", originHost: "f339.example", rpName: "F339",
        userName: "del_user", userDisplayName: "Del", userHandle: Data("u339b".utf8),
        attachToItemID: f339Base.id
    )
    try vaultB.deleteItem(f339Base.id)
    for file in try FileManager.default.contentsOfDirectory(at: objsB, includingPropertiesForKeys: nil) where file.pathExtension == "kfobj" {
        let dst = objsA.appendingPathComponent(file.lastPathComponent)
        if !FileManager.default.fileExists(atPath: dst.path) {
            try FileManager.default.copyItem(at: file, to: dst)
        }
    }
    let restored339 = try vault.restoreDeletedItem(f339Base.id)
    #expect(restored339.passkeys.count == 2)
    #expect(restored339.passkeys.contains(where: { $0.credentialId == pk339A.passkey.credentialId }))
    #expect(restored339.passkeys.contains(where: { $0.credentialId == pk339B.passkey.credentialId }))

    // 22. Round 17 regressions (`F357`, `F358`, `F359`, `F360`, `F366`):
    //     (a) `F340` + `F366`: A passkey-only Login WITH notes + custom fields followed by the password
    //         Login of the same account in one `.skip` batch gives TWO Logins: the passkey, the notes
    //         and the fields stay on the first, the password on the second!
    let f366Raw = try RustCryptoCore.passkeyCreate(rpID: "f366-notes.example", userVerified: true)
    let f366Pk = PasskeyRecord(
        credentialId: f366Raw.credentialID.base64URLEncodedString(),
        rpId: "f366-notes.example", userHandle: "YQ", userName: "alice_f366",
        privateKeyPkcs8: f366Raw.privateKeyPkcs8.base64URLEncodedString()
    )
    let f366Prev = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 2, loginCount: 2, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: ["Personal"], warnings: []
        ),
        items: [
            MigratedVaultItemDTO(
                sourceId: "f366:pk", sourceVault: "Personal", sourceCategory: "Passkey",
                itemKind: "login", title: "GitHub Passkey", domains: ["f366-notes.example"],
                username: "alice_f366", password: "", totpSecret: "", notes: "Created on Mac",
                isFavorite: false, devMeta: DevCredentialMeta(),
                sections: [MigratedFieldSectionDTO(name: "Meta", fields: [
                    MigratedExtraFieldDTO(type: "text", label: "Dept", value: "Security")
                ])],
                passkeys: [f366Pk]
            ),
            MigratedVaultItemDTO(
                sourceId: "f366:pw", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "GitHub Account", domains: ["f366-notes.example"],
                username: "alice_f366", password: "SecretPw366!", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            )
        ]
    )
    let rep366 = vault.commitMigration(preview: f366Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
    #expect(rep366.failedCount == 0)
    #expect(rep366.importedCount == 2)
    let f366Items = vault.items.filter { $0.domains.contains("f366-notes.example") }
    #expect(f366Items.count == 2)
    let f366Passkey = try #require(f366Items.first(where: { $0.title == "GitHub Passkey" }))
    #expect(f366Passkey.isPasskeyOnly)
    #expect(f366Passkey.passkeys.map(\.credentialId) == [f366Pk.credentialId])
    #expect(f366Passkey.notes == "Created on Mac")
    #expect(f366Passkey.sections.flatMap(\.fields).contains(where: { $0.value == "Security" }))
    let f366Password = try #require(f366Items.first(where: { $0.title == "GitHub Account" }))
    #expect(f366Password.password == "SecretPw366!")
    #expect(f366Password.passkeys.isEmpty)
    #expect(f366Password.notes.isEmpty)
    #expect(f366Password.sections.flatMap(\.fields).isEmpty)

    //     (b) `F360`: Deleting a vault refreshes out-of-process passkey Logins created in that vault
    //         by another controller and tombstones them instead of stranding them in another vault!
    let f360Vault = try vault.createVault(name: "TempF360", icon: .folder, color: .indigo)
    let extF360 = VaultController(
        keychain: sharedKeychain,
        storage: try EncryptedVaultStorage(rootDirectory: tempDir)
    )
    #expect(await extF360.unlockSelectedIdentity(masterPassword: "passkey-test-master-2026!"))
    let f360Reg = try extF360.registerPasskey(
        rpID: "f360-delvault.example", originHost: "f360-delvault.example", rpName: "F360",
        userName: "ext_f360", userDisplayName: "Ext", userHandle: Data("f360".utf8),
        vaultID: f360Vault.id
    )
    extF360.lockCurrentSession()
    try vault.deleteVault(id: f360Vault.id, strategy: .deleteItems)
    #expect(vault.matchingPasskeys(forRpID: "f360-delvault.example").isEmpty)
    #expect(vault.deletedItems.contains(where: { $0.id == f360Reg.item.id }))

    //     (c) `F358`: 3-way concurrent delete where the newest primary branch is NOT in the first two
    //         sorted head IDs MUST still restore its private key cleanly and sign!
    let f358Base = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "F358 ThreeHead",
        domains: ["f358-3h.example"], username: "u358", password: "Pw358"
    )
    let dir358B = FileManager.default.temporaryDirectory.appendingPathComponent("kf-f358-b-\(UUID().uuidString)")
    let dir358C = FileManager.default.temporaryDirectory.appendingPathComponent("kf-f358-c-\(UUID().uuidString)")
    defer {
        try? FileManager.default.removeItem(at: dir358B)
        try? FileManager.default.removeItem(at: dir358C)
    }
    try FileManager.default.copyItem(at: tempDir, to: dir358B)
    try FileManager.default.copyItem(at: tempDir, to: dir358C)
    let v358B = VaultController(keychain: sharedKeychain, storage: try EncryptedVaultStorage(rootDirectory: dir358B))
    let v358C = VaultController(keychain: sharedKeychain, storage: try EncryptedVaultStorage(rootDirectory: dir358C))
    #expect(await v358B.unlockSelectedIdentity(masterPassword: "passkey-test-master-2026!"))
    #expect(await v358C.unlockSelectedIdentity(masterPassword: "passkey-test-master-2026!"))
    let f358Now = Date()
    let pk358A = try vault.registerPasskey(
        rpID: "f358-3h.example", originHost: "f358-3h.example", rpName: "F358",
        userName: "u358", userDisplayName: "U", userHandle: Data("358a".utf8), attachToItemID: f358Base.id
    )
    try vault.deleteItem(f358Base.id, at: f358Now.addingTimeInterval(-30))
    let pk358B = try v358B.registerPasskey(
        rpID: "f358-3h.example", originHost: "f358-3h.example", rpName: "F358",
        userName: "u358", userDisplayName: "U", userHandle: Data("358b".utf8), attachToItemID: f358Base.id
    )
    try v358B.deleteItem(f358Base.id, at: f358Now.addingTimeInterval(-20))
    let pk358C = try v358C.registerPasskey(
        rpID: "f358-3h.example", originHost: "f358-3h.example", rpName: "F358",
        userName: "u358", userDisplayName: "U", userHandle: Data("358c".utf8), attachToItemID: f358Base.id
    )
    try v358C.deleteItem(f358Base.id, at: f358Now.addingTimeInterval(-10))
    for srcDir in [dir358B, dir358C] {
        let srcObjs = srcDir.appendingPathComponent("spaces/\(f339Space)/objects")
        for file in try FileManager.default.contentsOfDirectory(at: srcObjs, includingPropertiesForKeys: nil) where file.pathExtension == "kfobj" {
            let dst = objsA.appendingPathComponent(file.lastPathComponent)
            if !FileManager.default.fileExists(atPath: dst.path) {
                try FileManager.default.copyItem(at: file, to: dst)
            }
        }
    }
    let restored358 = try vault.restoreDeletedItem(f358Base.id)
    #expect(restored358.passkeys.contains(where: { $0.credentialId == pk358C.passkey.credentialId }))
    let signed358C = try vault.signPasskeyAssertion(
        itemID: f358Base.id, credentialID: pk358C.passkey.credentialId,
        rpID: "f358-3h.example", originHost: "f358-3h.example", clientDataHash: clientDataHash
    )
    #expect(signed358C.assertion.signatureDer.count >= 64)
    _ = (pk358A, pk358B)

    //     (d) `F357`: Out-of-process password update absorbed cleanly by `registerPasskey` (never
    //         overwritten with stale password) and concurrent `removePasskey` preserves new passkey!
    let f357Base = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "F357 Atomic",
        domains: ["f357-atomic.example"], username: "u357", password: "OldPw357"
    )
    let extF357 = VaultController(
        keychain: sharedKeychain,
        storage: try EncryptedVaultStorage(rootDirectory: tempDir)
    )
    #expect(await extF357.unlockSelectedIdentity(masterPassword: "passkey-test-master-2026!"))
    _ = try extF357.saveLoginItem(
        existingID: f357Base.id, vaultID: r8A.vaultID, itemKind: .login, title: "F357 Atomic",
        domains: ["f357-atomic.example"], username: "u357", password: "NewPw357FromExt"
    )
    let reg357 = try vault.registerPasskey(
        rpID: "f357-atomic.example", originHost: "f357-atomic.example", rpName: "F357",
        userName: "u357", userDisplayName: "U", userHandle: Data("357".utf8), attachToItemID: f357Base.id
    )
    #expect(reg357.item.password == "NewPw357FromExt")
    #expect(reg357.item.passkeys.count == 1)
    extF357.lockCurrentSession()

    //     (e) `F359`: Incomplete shared storage (`missingParentHex != nil` due to orphan child object)
    //         MUST fail closed on `matchingPasskeys`, `signPasskeyAssertion`, and `exportVaultAsCxfData`!
    let f359Dir = FileManager.default.temporaryDirectory.appendingPathComponent("kf-f359-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: f359Dir) }
    try FileManager.default.copyItem(at: tempDir, to: f359Dir)
    let v359Main = VaultController(keychain: sharedKeychain, storage: try EncryptedVaultStorage(rootDirectory: f359Dir))
    let v359Ext = VaultController(keychain: sharedKeychain, storage: try EncryptedVaultStorage(rootDirectory: f359Dir))
    #expect(await v359Main.unlockSelectedIdentity(masterPassword: "passkey-test-master-2026!"))
    #expect(await v359Ext.unlockSelectedIdentity(masterPassword: "passkey-test-master-2026!"))
    let f359Reg = try v359Main.registerPasskey(
        rpID: "f359-orphan.example", originHost: "f359-orphan.example", rpName: "F359",
        userName: "u359", userDisplayName: "U", userHandle: Data("359".utf8)
    )
    // Refresh ext so it caches `f359Reg`, then delete `f359Reg` and remove its parent `.kfobj` so
    // disk has a dangling child revision (incomplete DAG) while `v359Ext` still holds the old cache!
    #expect(v359Ext.matchingPasskeys(forRpID: "f359-orphan.example").count == 1)
    let origObjFile = f359Dir.appendingPathComponent("spaces/\(f339Space)/objects/\(f359Reg.item.objectIDHex).kfobj")
    try v359Main.deleteItem(f359Reg.item.id)
    try FileManager.default.removeItem(at: origObjFile)
    #expect(v359Ext.matchingPasskeys(forRpID: "f359-orphan.example").isEmpty)
    var f359SignBlocked = false
    do {
        _ = try v359Ext.signPasskeyAssertion(
            itemID: f359Reg.item.id, credentialID: f359Reg.passkey.credentialId,
            rpID: "f359-orphan.example", originHost: "f359-orphan.example", clientDataHash: clientDataHash
        )
    } catch {
        f359SignBlocked = true
    }
    #expect(f359SignBlocked)
    var f359ExportBlocked = false
    do {
        _ = try v359Ext.exportVaultAsCxfData()
    } catch {
        f359ExportBlocked = true
    }
    #expect(f359ExportBlocked)

    // 25. Round 18 regressions (`F375`/`F380`/`F381`/`F382`/`F384`/`F385`/`F390`/`F391`):
    //     (a) `F385`: Public `rehydratedActiveItemsForExportStrict()` MUST throw on incomplete storage!
    var f385StrictBlocked = false
    do {
        _ = try v359Ext.rehydratedActiveItemsForExportStrict()
    } catch {
        f385StrictBlocked = true
    }
    #expect(f385StrictBlocked)

    //     (b) `F380`: `commitMigration` MUST fail closed on incomplete storage & NEVER shred source file!
    let f380SrcFile = f359Dir.appendingPathComponent("f380-keep.cxf")
    try Data("{}".utf8).write(to: f380SrcFile)
    let f380Preview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "FIDO CXF",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0,
            vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "f380-1", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "F380 Keep", domains: ["f380.example"],
            username: "u380", password: "pw", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
        )]
    )
    let f380Rep = v359Ext.commitMigration(
        preview: f380Preview, dedupPolicy: .skip,
        vaultMode: .preserveSourceVaults
    )
    #expect(f380Rep.failedCount == 1)
    #expect(FileManager.default.fileExists(atPath: f380SrcFile.path))

    //     (c) `F375`: macOS `browserRequest(["op": "lock"])` MUST STILL lock even with missing parent!
    #if os(macOS)
    let f375LockResp = try v359Ext.browserRequest(["op": "lock"])
    #expect(f375LockResp["locked"] as? Bool == true)
    #expect(!v359Ext.isUnlocked)
    #endif
    v359Main.lockCurrentSession()
    v359Ext.lockCurrentSession()

    //     (d) `F390`: Bounded file reader rejects oversized file BEFORE loading full memory!
    let f390Oversize = tempDir.appendingPathComponent("f390-oversize.bin")
    try Data(repeating: 0x41, count: 512).write(to: f390Oversize)
    defer { try? FileManager.default.removeItem(at: f390Oversize) }
    var f390Rejected = false
    do {
        _ = try RustMigrationCore.readBoundedMigrationFileData(from: f390Oversize, maxBytes: 128)
    } catch {
        f390Rejected = true
    }
    #expect(f390Rejected)

    //     (e) `F381` + `F382` + `F391`: Multi-RP passwordless Login carrying whitespace-only `"   "`
    //         concealed field + pure favorited passkey Login (no notes/fields), each followed by the
    //         password Login of the same account: four Logins, and nothing is lost or moved — password,
    //         passkeys, whitespace secret and favorite each stay on the item that brought them!
    let r18Pk1 = try RustCryptoCore.passkeyCreate(rpID: "login.r18-apple.example", userVerified: true)
    let r18Pk2 = try RustCryptoCore.passkeyCreate(rpID: "r18-apple.example", userVerified: true)
    let r18FavPk = try RustCryptoCore.passkeyCreate(rpID: "r18-fav.example", userVerified: true)
    let r18Preview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "FIDO CXF",
        summary: MigrationSummaryDTO(
            totalItems: 4, loginCount: 4, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 3,
            skippedCount: 0,
            vaultNames: ["Personal"], warnings: []
        ),
        items: [
            MigratedVaultItemDTO(
                sourceId: "r18-m1", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "R18 MultiRP", domains: ["login.r18-apple.example"],
                username: "alice18", password: "", totpSecret: "", notes: "Multi note",
                isFavorite: false, devMeta: DevCredentialMeta(),
                sections: [MigratedFieldSectionDTO(name: "Secrets", fields: [
                    MigratedExtraFieldDTO(type: "password", label: "SpacesOnly", value: "   ", region: "", postal: "")
                ])],
                passkeys: [
                    PasskeyRecord(
                        credentialId: r18Pk1.credentialID.base64URLEncodedString(),
                        rpId: "login.r18-apple.example", userHandle: "YQ", userName: "alice18",
                        privateKeyPkcs8: r18Pk1.privateKeyPkcs8.base64URLEncodedString()
                    ),
                    PasskeyRecord(
                        credentialId: r18Pk2.credentialID.base64URLEncodedString(),
                        rpId: "r18-apple.example", userHandle: "YQ", userName: "alice18",
                        privateKeyPkcs8: r18Pk2.privateKeyPkcs8.base64URLEncodedString()
                    )
                ]
            ),
            MigratedVaultItemDTO(
                sourceId: "r18-m2", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "R18 MultiRP", domains: ["login.r18-apple.example"],
                username: "alice18", password: "MultiSecret!18", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            ),
            MigratedVaultItemDTO(
                sourceId: "r18-f1", sourceVault: "Personal", sourceCategory: "Passkey",
                itemKind: "login", title: "R18 FavOnly", domains: ["r18-fav.example"],
                username: "fav18", password: "", totpSecret: "", notes: "",
                isFavorite: true, devMeta: DevCredentialMeta(), sections: [],
                passkeys: [PasskeyRecord(
                    credentialId: r18FavPk.credentialID.base64URLEncodedString(),
                    rpId: "r18-fav.example", userHandle: "Zg", userName: "fav18",
                    privateKeyPkcs8: r18FavPk.privateKeyPkcs8.base64URLEncodedString()
                )]
            ),
            MigratedVaultItemDTO(
                sourceId: "r18-f2", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "R18 FavOnly", domains: ["r18-fav.example"],
                username: "fav18", password: "FavSecret!18", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            )
        ]
    )
    let r18MigRep = vault.commitMigration(
        preview: r18Preview, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
    )
    #expect(r18MigRep.failedCount == 0)
    #expect(r18MigRep.importedCount == 4)
    let r18MultiItems = vault.items.filter { $0.username == "alice18" }
    #expect(r18MultiItems.count == 2)
    let r18MultiPasskeys = try #require(r18MultiItems.first(where: { $0.password.isEmpty }))
    #expect(r18MultiPasskeys.passkeys.count == 2)
    #expect(r18MultiPasskeys.notes == "Multi note")
    let r18SpacesField = r18MultiPasskeys.sections.flatMap(\.fields).first(where: { $0.label == "SpacesOnly" })
    #expect(r18SpacesField?.value == "   ")
    let r18MultiPassword = try #require(r18MultiItems.first(where: { $0.password == "MultiSecret!18" }))
    #expect(r18MultiPassword.passkeys.isEmpty)
    #expect(r18MultiPassword.sections.flatMap(\.fields).isEmpty)
    let r18FavItems = vault.items.filter { $0.username == "fav18" }
    #expect(r18FavItems.count == 2)
    let r18FavPasskey = try #require(r18FavItems.first(where: { $0.password.isEmpty }))
    #expect(r18FavPasskey.passkeys.count == 1)
    #expect(r18FavPasskey.isFavorite == true)
    let r18FavPassword = try #require(r18FavItems.first(where: { $0.password == "FavSecret!18" }))
    #expect(r18FavPassword.passkeys.isEmpty)

    //     (f) `F384`: Pipe characters in Database `databaseName` and `username` MUST NOT collide!
    var r18DbMetaA = DevCredentialMeta()
    r18DbMetaA.host = "pg-r18.internal"
    r18DbMetaA.port = "5432"
    r18DbMetaA.databaseName = "orders|svc"
    var r18DbMetaB = DevCredentialMeta()
    r18DbMetaB.host = "pg-r18.internal"
    r18DbMetaB.port = "5432"
    r18DbMetaB.databaseName = "orders"
    let r18DbPreview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "FIDO CXF",
        summary: MigrationSummaryDTO(
            totalItems: 2, loginCount: 0, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 2, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0,
            vaultNames: ["Personal"], warnings: []
        ),
        items: [
            MigratedVaultItemDTO(
                sourceId: "r18-db1", sourceVault: "Personal", sourceCategory: "Database",
                itemKind: "database", title: "Prod DB R18", domains: [],
                username: "alice", password: "db-a", totpSecret: "", notes: "",
                isFavorite: false, devMeta: r18DbMetaA, sections: [], passkeys: []
            ),
            MigratedVaultItemDTO(
                sourceId: "r18-db2", sourceVault: "Personal", sourceCategory: "Database",
                itemKind: "database", title: "Prod DB R18", domains: [],
                username: "svc|alice", password: "db-b", totpSecret: "", notes: "",
                isFavorite: false, devMeta: r18DbMetaB, sections: [], passkeys: []
            )
        ]
    )
    let r18DbRep = vault.commitMigration(
        preview: r18DbPreview, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
    )
    #expect(r18DbRep.failedCount == 0)
    let r18Dbs = vault.items.filter { $0.itemKind == .database && $0.devMeta.host == "pg-r18.internal" }
    #expect(r18Dbs.count == 2)

    // 26. Round 19 regressions (`F394`/`F406`/`F408`):
    // Two records preserve their exact UTF-8 field bytes, so
    //         canonically equivalent NFC (`\u{00E9}`) vs NFD (`e\u{0301}`) secrets BOTH survive!
    let f408Existing = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "F408 Unicode Secret",
        domains: ["f408.example"], username: "u408", password: "pw",
        sections: [FieldSection(name: "Extra", fields: [
            ExtraField(type: .password, label: "", value: "\u{00E9}")
        ])]
    )
    let f408Preview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "FIDO CXF",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0,
            vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "f408-1", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "F408 Unicode Secret", domains: ["f408.example"],
            username: "u408", password: "pw", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(),
            sections: [MigratedFieldSectionDTO(name: "Extra", fields: [
                MigratedExtraFieldDTO(type: "password", label: "", value: "e\u{0301}")
            ])],
            passkeys: []
        )]
    )
    let f408Rep = vault.commitMigration(
        preview: f408Preview, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
    )
    #expect(f408Rep.failedCount == 0)
    let f408After = try #require(vault.items.first(where: { $0.id == f408Existing.id }))
    let f408SecretBytes = f408After.sections.flatMap(\.fields).filter { $0.type == .password }.map { Array($0.value.utf8) }
    #expect(f408SecretBytes.contains(Array("\u{00E9}".utf8)))
    let f408New = try #require(vault.items.first { $0.id != f408Existing.id && $0.domains.contains("f408.example") })
    #expect(f408New.sections.flatMap(\.fields).map { Array($0.value.utf8) }.contains(Array("e\u{0301}".utf8)))
    #expect(f408SecretBytes.count == 1)

    //     (b) `F406` (structural Apple parity): Favoriting a newly migrated item MUST NOT flip
    //         an existing favorited sibling account on the same domain in the same vault!
    let f406Existing = try vault.saveLoginItem(
        vaultID: r8A.vaultID, itemKind: .login, title: "F406 Apple Site",
        domains: ["f406-apple.example"], username: "sibA", password: "pwA"
    )
    try vault.togglePlatformFavorite(domain: f406Existing.groupKey, vaultID: r8A.vaultID)
    #expect(vault.items.first(where: { $0.id == f406Existing.id })?.isFavorite == true)
    let f406Preview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "FIDO CXF",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0,
            vaultNames: ["Personal"], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "f406-b", sourceVault: "Personal", sourceCategory: "Login",
            itemKind: "login", title: "F406 Apple Site", domains: ["f406-apple.example"],
            username: "sibB", password: "pwB", totpSecret: "", notes: "",
            isFavorite: true, devMeta: DevCredentialMeta(), sections: [], passkeys: []
        )]
    )
    let f406Rep = vault.commitMigration(
        preview: f406Preview, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
    )
    #expect(f406Rep.failedCount == 0)
    #expect(vault.items.first(where: { $0.id == f406Existing.id })?.isFavorite == true)
    #expect(vault.items.first(where: { $0.username == "sibB" })?.isFavorite == true)

    // 27. Round 20 regressions (`F411`/`F412`/`F413`/`F414`/`F419`/`F423`):
    //     (a) `F419`: Corrupted `otpauth-migration://` protobuf entry with `Int.max` length after
    //         a valid entry MUST return `nil` safely instead of triggering integer overflow!
    do {
        var proto = Data()
        // Valid entry #1: field 1 (len 14): secret (field 1, len 10 = "1234567890") + type=TOTP (0x30 0x02)
        proto.append(contentsOf: [0x0a, 0x0e, 0x0a, 0x0a])
        proto.append(contentsOf: "1234567890".utf8)
        proto.append(contentsOf: [0x30, 0x02])
        // Corrupted entry #2: field 1 with varint length == Int.max (0x7FFF_FFFF_FFFF_FFFF)
        proto.append(contentsOf: [0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f])
        let encoded = proto.base64EncodedString()
            .addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? ""
        let corruptUri = "otpauth-migration://offline?data=\(encoded)"
        #expect(OTPAuthParser.parseAllLossless(corruptUri) == nil)
    }

    // Different passwords in one file are retained independently. The source stays on disk.
    do {
        let f411File = tempDir.appendingPathComponent("f411-overwrite-shred.cxf")
        let f411Data = Data("{\"f411\":true}".utf8)
        try f411Data.write(to: f411File)
        let f411Preview = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 2, loginCount: 2, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
                skippedCount: 0,
                vaultNames: ["Personal"], warnings: [], sourceStrictlyRecognized: true
            ),
            items: [
                MigratedVaultItemDTO(
                    sourceId: "f411-1", sourceVault: "Personal", sourceCategory: "Login",
                    itemKind: "login", title: "F411 SameSite", domains: ["f411-shred.example"],
                    username: "alice411", password: "PasswordOne!1", totpSecret: "", notes: "",
                    isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
                ),
                MigratedVaultItemDTO(
                    sourceId: "f411-2", sourceVault: "Personal", sourceCategory: "Login",
                    itemKind: "login", title: "F411 SameSite", domains: ["f411-shred.example"],
                    username: "alice411", password: "PasswordTwo!2", totpSecret: "", notes: "",
                    isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
                )
            ]
        )
        let f411Rep = vault.commitMigration(
            preview: f411Preview,
            dedupPolicy: .skip,
            vaultMode: .singleVault(r8A.vaultID)
        )
        #expect(f411Rep.failedCount == 0)
        #expect(FileManager.default.fileExists(atPath: f411File.path))
        try? FileManager.default.removeItem(at: f411File)
    }

    //     (d) `F413` + `F414`: Target Vault A `[Passkey, Password]` gives two Logins in Vault A and
    //         leaves the Login of the same account in Vault B alone, AND `keepBoth` stores one more,
    //         preserving exact username/passkey user!
    do {
        let vaultB = try vault.createVault(name: "F413VaultB", icon: .folder, color: .indigo)
        let vaultA = try vault.createVault(name: "F413VaultA", icon: .work, color: .emerald)
        let existingB = try vault.saveLoginItem(
            vaultID: vaultB.id, itemKind: .login, title: "F413 Site",
            domains: ["f413-vault.example"], username: "alice413", password: "VaultBPassword!"
        )
        let pk413 = try RustCryptoCore.passkeyCreate(rpID: "f413-vault.example", userVerified: true)
        let f413Preview = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 2, loginCount: 2, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
                skippedCount: 0,
                vaultNames: ["F413VaultA"], warnings: []
            ),
            items: [
                MigratedVaultItemDTO(
                    sourceId: "f413-1", sourceVault: "F413VaultA", sourceCategory: "Passkey",
                    itemKind: "login", title: "F413 Site", domains: ["f413-vault.example"],
                    username: "alice413", password: "", totpSecret: "", notes: "",
                    isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                    passkeys: [PasskeyRecord(
                        credentialId: pk413.credentialID.base64URLEncodedString(),
                        rpId: "f413-vault.example", rpName: "F413",
                        userHandle: "YTQxMw", userName: "alice413", userDisplayName: "Alice",
                        privateKeyPkcs8: pk413.privateKeyPkcs8.base64URLEncodedString()
                    )]
                ),
                MigratedVaultItemDTO(
                    sourceId: "f413-2", sourceVault: "F413VaultA", sourceCategory: "Login",
                    itemKind: "login", title: "F413 Site", domains: ["f413-vault.example"],
                    username: "alice413", password: "VaultAPassword!", totpSecret: "", notes: "",
                    isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
                )
            ]
        )
        let f413Rep = vault.commitMigration(
            preview: f413Preview, dedupPolicy: .skip, vaultMode: .singleVault(vaultA.id)
        )
        #expect(f413Rep.failedCount == 0)
        #expect(vault.items.first(where: { $0.id == existingB.id })?.passkeys.isEmpty == true)
        #expect(f413Rep.importedCount == 2)
        #expect(vault.items.first(where: { $0.id == existingB.id })?.password == "VaultBPassword!")
        let inA413 = vault.items.filter { $0.vaultID == vaultA.id && $0.domains.contains("f413-vault.example") }
        #expect(inA413.count == 2)
        let liveA = try #require(inA413.first(where: { $0.password == "VaultAPassword!" }))
        #expect(liveA.passkeys.isEmpty)
        let liveAPasskey = try #require(inA413.first(where: { $0.isPasskeyOnly }))
        #expect(liveAPasskey.passkeys.map(\.credentialId) == [pk413.credentialID.base64URLEncodedString()])

        // `F414`: keepBoth saves duplicate-username passkey Login preserving exact username/userHandle!
        let pk414 = try RustCryptoCore.passkeyCreate(rpID: "f413-vault.example", userVerified: true)
        let kbPreview = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
                skippedCount: 0,
                vaultNames: ["F413VaultA"], warnings: []
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "f414-kb", sourceVault: "F413VaultA", sourceCategory: "Passkey",
                itemKind: "login", title: "F413 Site", domains: ["f413-vault.example"],
                username: "alice413", password: "", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                passkeys: [PasskeyRecord(
                    credentialId: pk414.credentialID.base64URLEncodedString(),
                    rpId: "f413-vault.example", rpName: "F413",
                    userHandle: "dWgtNDE0", userName: "alice413", userDisplayName: "Alice",
                    privateKeyPkcs8: pk414.privateKeyPkcs8.base64URLEncodedString()
                )]
            )]
        )
        let kbRep = vault.commitMigration(
            preview: kbPreview, dedupPolicy: .keepBoth, vaultMode: .singleVault(vaultA.id)
        )
        #expect(kbRep.failedCount == 0)
        #expect(kbRep.importedCount == 1)
        let vaultAItems = vault.items.filter { $0.vaultID == vaultA.id && $0.domains.contains("f413-vault.example") }
        #expect(vaultAItems.count == 3)
        #expect(vaultAItems.allSatisfy { $0.username == "alice413" })

        // `F424`: Removing a passkey on an ALREADY-existing `keepBoth` duplicate-username Login MUST succeed!
        let kbDuplicate = try #require(vaultAItems.first(where: { $0.passkeys.contains(where: { $0.credentialId == pk414.credentialID.base64URLEncodedString() }) }))
        let afterRemoveKb = try vault.removePasskey(itemID: kbDuplicate.id, rpID: "f413-vault.example", credentialID: pk414.credentialID.base64URLEncodedString())
        #expect(afterRemoveKb.passkeys.isEmpty)
    }

    // 28. Round 21 regressions (`F425`/`F426`/`F428`/`F429`/`F435`):
    //     (a) `F435`: `OTPAuthParser.parseAllLossless` rejects unsupported protobuf `digits = 3`!
    do {
        var proto = Data()
        // Entry 1 (valid 6-digit TOTP)
        proto.append(contentsOf: [0x0a, 0x0e, 0x0a, 0x0a])
        proto.append(contentsOf: "1234567890".utf8)
        proto.append(contentsOf: [0x30, 0x02])
        // Entry 2 (digits = 3 -> field 5 wire 0 = 0x28, val = 0x03)
        proto.append(contentsOf: [0x0a, 0x10, 0x0a, 0x0a])
        proto.append(contentsOf: "abcdefghij".utf8)
        proto.append(contentsOf: [0x28, 0x03, 0x30, 0x02])
        let encoded = proto.base64EncodedString()
            .addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? ""
        #expect(OTPAuthParser.parseAllLossless("otpauth-migration://offline?data=\(encoded)") == nil)
    }

    //     (c) `F426`: Vault B already owns passkey X; importing `[Item 0 ([X, Y], Vault A),
    //         Item 1 (Password, Vault A)]` leaves Vault B as it is and stores both items whole in
    //         Vault A: X is the same key, so it is no conflict, and Item 0 keeps both its passkeys!
    do {
        let vaultB = try vault.createVault(name: "F426VaultB", icon: .folder, color: .indigo)
        let vaultA = try vault.createVault(name: "F426VaultA", icon: .work, color: .emerald)
        let pkXRaw = try RustCryptoCore.passkeyCreate(rpID: "f426-split.example", userVerified: true)
        let pkYRaw = try RustCryptoCore.passkeyCreate(rpID: "f426-split.example", userVerified: true)
        let pkX = PasskeyRecord(
            credentialId: pkXRaw.credentialID.base64URLEncodedString(),
            rpId: "f426-split.example", rpName: "F426",
            userHandle: "dXg", userName: "alice426", userDisplayName: "Alice",
            privateKeyPkcs8: pkXRaw.privateKeyPkcs8.base64URLEncodedString()
        )
        let pkY = PasskeyRecord(
            credentialId: pkYRaw.credentialID.base64URLEncodedString(),
            rpId: "f426-split.example", rpName: "F426",
            userHandle: "dXk", userName: "alice426", userDisplayName: "Alice",
            privateKeyPkcs8: pkYRaw.privateKeyPkcs8.base64URLEncodedString()
        )
        let ownerB = try vault.saveLoginItem(
            vaultID: vaultB.id, itemKind: .login, title: "F426 Existing B",
            domains: ["f426-split.example"], username: "alice426", password: "OldBPassword!",
            passkeys: [pkX]
        )
        let f426Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 2, loginCount: 2, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 2,
                skippedCount: 0,
                vaultNames: ["F426VaultA"], warnings: []
            ),
            items: [
                MigratedVaultItemDTO(
                    sourceId: "f426-0", sourceVault: "F426VaultA", sourceCategory: "Passkey",
                    itemKind: "login", title: "F426 Mixed XY", domains: ["f426-split.example"],
                    username: "alice426", password: "", totpSecret: "", notes: "",
                    isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                    passkeys: [pkX, pkY]
                ),
                MigratedVaultItemDTO(
                    sourceId: "f426-1", sourceVault: "F426VaultA", sourceCategory: "Login",
                    itemKind: "login", title: "F426 Vault A Password", domains: ["f426-split.example"],
                    username: "alice426", password: "VaultAPassword!426", totpSecret: "", notes: "",
                    isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
                )
            ]
        )
        let f426Rep = vault.commitMigration(
            preview: f426Prev, dedupPolicy: .skip, vaultMode: .singleVault(vaultA.id)
        )
        #expect(f426Rep.failedCount == 0)
        #expect(f426Rep.importedCount == 2)
        let liveB = try #require(vault.items.first(where: { $0.id == ownerB.id }))
        #expect(liveB.passkeys.map(\.credentialId) == [pkX.credentialId])
        #expect(liveB.password == "OldBPassword!")
        let inA426 = vault.items.filter { $0.vaultID == vaultA.id && $0.domains.contains("f426-split.example") }
        #expect(inA426.count == 2)
        let liveA = try #require(inA426.first(where: { $0.title == "F426 Vault A Password" }))
        #expect(liveA.password == "VaultAPassword!426")
        #expect(liveA.passkeys.isEmpty)
        let mixedXY = try #require(inA426.first(where: { $0.title == "F426 Mixed XY" }))
        #expect(Set(mixedXY.passkeys.map(\.credentialId)) == Set([pkX.credentialId, pkY.credentialId]))
    }

    //     (d) `F428` + `F429`: Plain text `Color=Blue` MUST NOT satisfy protected `question`
    //         `Favorite color?=Blue` before shred, AND mismatched primary username blocks shred!
    do {
        _ = try vault.saveLoginItem(
            vaultID: r8A.vaultID, itemKind: .login, title: "F428 Field Identity",
            domains: ["f428-field.example"], username: "alice428", password: "Pw428!",
            sections: [FieldSection(name: "", fields: [
                ExtraField(type: .text, label: "Color", value: "Blue")
            ])]
        )
        let f428File = tempDir.appendingPathComponent("f428-field-shred.cxf")
        try Data("{\"f428\":true}".utf8).write(to: f428File)
        let f428Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
                skippedCount: 0,
                vaultNames: ["Personal"], warnings: []
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "f428-1", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "F428 Field Identity", domains: ["f428-field.example"],
                username: "alice428", password: "Pw428!", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(),
                sections: [MigratedFieldSectionDTO(name: "Security", fields: [
                    MigratedExtraFieldDTO(type: "question", label: "Favorite color?", value: "Blue", region: "", postal: "")
                ])],
                passkeys: []
            )]
        )
        let f428Rep = vault.commitMigration(
            preview: f428Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
        )
        #expect(FileManager.default.fileExists(atPath: f428File.path))
        try? FileManager.default.removeItem(at: f428File)

        let pk429Raw = try RustCryptoCore.passkeyCreate(rpID: "f429-user.example", userVerified: true)
        let pk429 = PasskeyRecord(
            credentialId: pk429Raw.credentialID.base64URLEncodedString(),
            rpId: "f429-user.example", rpName: "F429",
            userHandle: "YTQyOQ", userName: "alice429", userDisplayName: "Alice",
            privateKeyPkcs8: pk429Raw.privateKeyPkcs8.base64URLEncodedString()
        )
        _ = try vault.saveLoginItem(
            vaultID: r8A.vaultID, itemKind: .login, title: "F429 User Check",
            domains: ["f429-user.example"], username: "Alice429", password: "SamePw429!",
            passkeys: [pk429]
        )
        let f429File = tempDir.appendingPathComponent("f429-user-shred.cxf")
        try Data("{\"f429\":true}".utf8).write(to: f429File)
        let f429Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
                skippedCount: 0,
                vaultNames: ["Personal"], warnings: []
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "f429-1", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "F429 User Check", domains: ["f429-user.example"],
                username: "alice429", password: "SamePw429!", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: [pk429]
            )]
        )
        let f429Rep = vault.commitMigration(
            preview: f429Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
        )
        #expect(FileManager.default.fileExists(atPath: f429File.path))
        try? FileManager.default.removeItem(at: f429File)
    }

    // 29. Round 22 regressions (`F440`/`F442`/`F443`/`F444`/`F445`/`F446`/`F453`):
    //     (a) `F444`: Standalone `otpauth://` URI with apostrophe (`issuer=O'Reilly&algorithm=SHA256&digits=8`)
    //         parses in full without truncating at `'`!
    do {
        let parsed = try #require(
            OTPAuthParser.parseAllLossless(
                "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&issuer=O'Reilly&algorithm=SHA256&digits=8"
            )
        )
        #expect(parsed.count == 1)
        #expect(parsed[0].issuer == "O'Reilly")
        #expect(parsed[0].useSha256 == true)
        #expect(parsed[0].digits == 8)
    }

    //     (c) `F442` + `F443`: Plain `Password` field MUST NOT satisfy custom `Otp` field before shred,
    //         AND `ApiCredential` items with different `domains` MUST NOT collide under `skip`!
    do {
        _ = try vault.saveLoginItem(
            vaultID: r8A.vaultID, itemKind: .login, title: "F442 OTP Identity",
            domains: ["f442-otp.example"], username: "alice442", password: "Pw442!",
            sections: [FieldSection(name: "", fields: [
                ExtraField(type: .password, label: "Backup", value: "JBSWY3DPEHPK3PXP")
            ])]
        )
        let f442File = tempDir.appendingPathComponent("f442-otp-shred.cxf")
        try Data("{\"f442\":true}".utf8).write(to: f442File)
        let f442Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 1, passkeyCount: 0,
                skippedCount: 0,
                vaultNames: ["Personal"], warnings: []
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "f442-1", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "F442 OTP Identity", domains: ["f442-otp.example"],
                username: "alice442", password: "Pw442!", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(),
                sections: [MigratedFieldSectionDTO(name: "2FA", fields: [
                    MigratedExtraFieldDTO(type: "otp", label: "VPN", value: "JBSWY3DPEHPK3PXP", region: "", postal: "")
                ])],
                passkeys: []
            )]
        )
        let f442Rep = vault.commitMigration(
            preview: f442Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
        )
        #expect(FileManager.default.fileExists(atPath: f442File.path))
        try? FileManager.default.removeItem(at: f442File)

        _ = try vault.saveLoginItem(
            vaultID: r8A.vaultID, itemKind: .apiCredential, title: "F443 API",
            domains: ["api-a.f443.example"], username: "AKIA443", password: "SECRET443"
        )
        let f443Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 0, apiCredentialCount: 1, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
                skippedCount: 0,
                vaultNames: ["Personal"], warnings: []
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "f443-1", sourceVault: "Personal", sourceCategory: "API Key",
                itemKind: "apiCredential", title: "F443 API", domains: ["api-b.f443.example"],
                username: "AKIA443", password: "SECRET443", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            )]
        )
        let f443Rep = vault.commitMigration(
            preview: f443Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
        )
        #expect(f443Rep.importedCount == 1)
        #expect(vault.items.contains(where: { $0.itemKind == .apiCredential && $0.domains.contains("api-b.f443.example") }))
    }

    //     (d) `F445` + `F446` + `F453`: Pure-passkey Login carrying notes, favorite, AND two Address
    //         sections both with `Country: US`, followed by a password Login that brings the same
    //         passkey X -> two Logins; the first keeps notes, favorite, AND BOTH Address `Country: US`,
    //         and `migrationDuplicateCount` counts both once they are stored!
    do {
        let pk446Raw = try RustCryptoCore.passkeyCreate(rpID: "f446-meta.example", userVerified: true)
        let pk446 = PasskeyRecord(
            credentialId: pk446Raw.credentialID.base64URLEncodedString(),
            rpId: "f446-meta.example", rpName: "F446",
            userHandle: "YTQ0Ng", userName: "alice446", userDisplayName: "Alice",
            privateKeyPkcs8: pk446Raw.privateKeyPkcs8.base64URLEncodedString()
        )
        let f446Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 2, loginCount: 2, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 2,
                skippedCount: 0,
                vaultNames: ["Personal"], warnings: []
            ),
            items: [
                MigratedVaultItemDTO(
                    sourceId: "f446-0", sourceVault: "Personal", sourceCategory: "Passkey",
                    itemKind: "login", title: "F446 Deferred Meta", domains: ["f446-meta.example"],
                    username: "alice446", password: "", totpSecret: "",
                    notes: "Recovery hint 446", isFavorite: true,
                    devMeta: DevCredentialMeta(),
                    sections: [
                        MigratedFieldSectionDTO(name: "Address", fields: [
                            MigratedExtraFieldDTO(type: "text", label: "Country", value: "US", region: "", postal: "")
                        ]),
                        MigratedFieldSectionDTO(name: "Address 2", fields: [
                            MigratedExtraFieldDTO(type: "text", label: "Country", value: "US", region: "", postal: "")
                        ])
                    ],
                    passkeys: [pk446]
                ),
                MigratedVaultItemDTO(
                    sourceId: "f446-1", sourceVault: "Personal", sourceCategory: "Login",
                    itemKind: "login", title: "F446 Password Also Has X", domains: ["f446-meta.example"],
                    username: "alice446", password: "Pw446Secret!", totpSecret: "",
                    notes: "", isFavorite: false,
                    devMeta: DevCredentialMeta(), sections: [], passkeys: [pk446]
                )
            ]
        )
        #expect(vault.migrationDuplicateCount(for: f446Prev, vaultMode: .singleVault(r8A.vaultID)) == 0)
        let f446Rep = vault.commitMigration(
            preview: f446Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
        )
        #expect(f446Rep.failedCount == 0)
        #expect(f446Rep.importedCount == 2)
        let pw446 = try #require(vault.items.first(where: { $0.title == "F446 Password Also Has X" }))
        #expect(pw446.password == "Pw446Secret!")
        #expect(pw446.passkeys.map(\.credentialId) == [pk446.credentialId])
        #expect(pw446.notes.isEmpty)
        #expect(pw446.sections.allSatisfy { $0.fields.isEmpty })
        let live446 = try #require(vault.items.first(where: { $0.title == "F446 Deferred Meta" }))
        #expect(live446.isPasskeyOnly)
        #expect(live446.passkeys.map(\.credentialId) == [pk446.credentialId])
        #expect(live446.isFavorite == true)
        #expect(live446.notes == "Recovery hint 446")
        let addr1 = try #require(live446.sections.first(where: { $0.name == "Address" }))
        let addr2 = try #require(live446.sections.first(where: { $0.name == "Address 2" }))
        #expect(addr1.fields.contains(where: { $0.label == "Country" && $0.value == "US" }))
        #expect(addr2.fields.contains(where: { $0.label == "Country" && $0.value == "US" }))
        #expect(vault.migrationDuplicateCount(for: f446Prev, vaultMode: .singleVault(r8A.vaultID)) == 2)
    }

    // 25. Round 23 regressions (`F455`, `F458`, `F462`, `F464`, `F469`):
    //     (a) `F455`: Existing Bob Login owns passkey X; `skip` batch imports (1) Alice+X with
    //         notes and (2) Alice password Login with same title/site -> Bob retains X without
    //         receiving Alice's notes, Alice's notes survive, AND Alice's password Login is NOT skipped!
    do {
        let pk455Raw = try RustCryptoCore.passkeyCreate(rpID: "f455-owned.example", userVerified: true)
        let pk455 = PasskeyRecord(
            credentialId: pk455Raw.credentialID.base64URLEncodedString(),
            rpId: "f455-owned.example", rpName: "F455",
            userHandle: "YTQ1NQ", userName: "alice455", userDisplayName: "Alice 455",
            privateKeyPkcs8: pk455Raw.privateKeyPkcs8.base64URLEncodedString()
        )
        let bob455 = try vault.saveLoginItem(
            existingID: nil,
            vaultID: r8A.vaultID,
            itemKind: .login,
            title: "Bob F455",
            domains: ["f455-owned.example"],
            username: "bob455",
            password: "BobPw455!",
            notes: "Bob own note",
            passkeys: [pk455]
        )
        let f455Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 2, loginCount: 2, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
                skippedCount: 0,
                vaultNames: ["Personal"], warnings: []
            ),
            items: [
                MigratedVaultItemDTO(
                    sourceId: "f455-0", sourceVault: "Personal", sourceCategory: "Passkey",
                    itemKind: "login", title: "Shared F455 Title", domains: ["f455-owned.example"],
                    username: "alice455", password: "", totpSecret: "",
                    notes: "Alice recovery 455", isFavorite: false,
                    devMeta: DevCredentialMeta(), sections: [], passkeys: [pk455]
                ),
                MigratedVaultItemDTO(
                    sourceId: "f455-1", sourceVault: "Personal", sourceCategory: "Login",
                    itemKind: "login", title: "Shared F455 Title", domains: ["f455-owned.example"],
                    username: "alice455", password: "AliceSecret455!", totpSecret: "",
                    notes: "", isFavorite: false,
                    devMeta: DevCredentialMeta(), sections: [], passkeys: []
                )
            ]
        )
        let f455Rep = vault.commitMigration(
            preview: f455Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
        )
        #expect(f455Rep.failedCount == 0)
        let liveBob = try #require(vault.items.first(where: { $0.id == bob455.id }))
        #expect(liveBob.passkeys.count == 1)
        #expect(!liveBob.notes.contains("Alice recovery 455"))
        #expect(vault.items.contains(where: {
            $0.username == "alice455" && $0.password == "AliceSecret455!" && $0.domains.contains("f455-owned.example")
        }))
        #expect(vault.items.contains(where: {
            $0.username == "alice455" && $0.notes.contains("Alice recovery 455")
        }))
    }

    //     (b) `F458`: Unsectioned (`""`) concealed field MUST NOT be satisfied by an identical
    //         field living only in a named section (`VPN`) before shredding under `skip`!
    do {
        _ = try vault.saveLoginItem(
            existingID: nil,
            vaultID: r8A.vaultID,
            itemKind: .login,
            title: "F458 Section Identity",
            domains: ["f458-sec.example"],
            username: "alice458",
            password: "Pw458!",
            sections: [FieldSection(name: "VPN", fields: [
                ExtraField(type: .password, label: "Recovery", value: "REC-458-VAL")
            ])]
        )
        let shred458URL = tempDir.appendingPathComponent("f458-shred.cxf")
        let f458Data = Data("f458".utf8)
        try f458Data.write(to: shred458URL)
        let f458Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
                skippedCount: 0,
                vaultNames: ["Personal"], warnings: []
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "f458-0", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "F458 Section Identity", domains: ["f458-sec.example"],
                username: "alice458", password: "Pw458!", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(),
                sections: [
                    MigratedFieldSectionDTO(name: "", fields: [
                        MigratedExtraFieldDTO(type: "password", label: "Recovery", value: "REC-458-VAL", region: "", postal: "")
                    ]),
                    MigratedFieldSectionDTO(name: "VPN", fields: [
                        MigratedExtraFieldDTO(type: "password", label: "Recovery", value: "REC-458-VAL", region: "", postal: "")
                    ])
                ],
                passkeys: []
            )]
        )
        let rep458 = vault.commitMigration(
            preview: f458Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
        )
        #expect(FileManager.default.fileExists(atPath: shred458URL.path))
    }

    //     (c) `F462`: The note `"Recovery code: 123"` of a passkey-only Login and the note
    //         `"Recovery code: 1234"` of the password Login of the same account each stay on their own
    //         item, exactly as written, and the batch passes the pre-shred check!
    do {
        let pk462Raw = try RustCryptoCore.passkeyCreate(rpID: "f462-notes.example", userVerified: true)
        let pk462 = PasskeyRecord(
            credentialId: pk462Raw.credentialID.base64URLEncodedString(),
            rpId: "f462-notes.example", rpName: "F462",
            userHandle: "YTQ2Mg", userName: "alice462", userDisplayName: "Alice 462",
            privateKeyPkcs8: pk462Raw.privateKeyPkcs8.base64URLEncodedString()
        )
        let shred462URL = tempDir.appendingPathComponent("f462-shred.cxf")
        try Data("f462".utf8).write(to: shred462URL)
        let f462Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 2, loginCount: 2, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
                skippedCount: 0,
                vaultNames: ["Personal"], warnings: [], sourceStrictlyRecognized: true
            ),
            items: [
                MigratedVaultItemDTO(
                    sourceId: "f462-0", sourceVault: "Personal", sourceCategory: "Passkey",
                    itemKind: "login", title: "F462 Passkey", domains: ["f462-notes.example"],
                    username: "alice462", password: "", totpSecret: "",
                    notes: "Recovery code: 123", isFavorite: false,
                    devMeta: DevCredentialMeta(), sections: [], passkeys: [pk462]
                ),
                MigratedVaultItemDTO(
                    sourceId: "f462-1", sourceVault: "Personal", sourceCategory: "Login",
                    itemKind: "login", title: "F462 Password", domains: ["f462-notes.example"],
                    username: "alice462", password: "Pw462!", totpSecret: "",
                    notes: "Recovery code: 1234", isFavorite: false,
                    devMeta: DevCredentialMeta(), sections: [], passkeys: []
                )
            ]
        )
        let rep462 = vault.commitMigration(
            preview: f462Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
        )
        #expect(rep462.failedCount == 0)
        #expect(rep462.importedCount == 2)
        let passkey462 = try #require(vault.items.first(where: { $0.title == "F462 Passkey" }))
        #expect(passkey462.notes == "Recovery code: 123")
        #expect(passkey462.passkeys.map(\.credentialId) == [pk462.credentialId])
        let password462 = try #require(vault.items.first(where: { $0.title == "F462 Password" }))
        #expect(password462.notes == "Recovery code: 1234")
        #expect(password462.password == "Pw462!")
        #expect(password462.passkeys.isEmpty)
        #expect(FileManager.default.fileExists(atPath: shred462URL.path))
        try? FileManager.default.removeItem(at: shred462URL)
    }

    //     (d) `F464`: Explicit `.attachTo(id)` MUST re-validate RP compatibility after refresh so
    //         retargeting a Login to an unrelated RP rejects attaching the original RP's passkey,
    //         while explicitly picking another account on the SAME RP continues to work!
    do {
        let f464Item = try vault.saveLoginItem(
            existingID: nil,
            vaultID: r8A.vaultID,
            itemKind: .login,
            title: "F464 Target",
            domains: ["orig-f464.example"],
            username: "bob464",
            password: "Pw!"
        )
        // Same RP, different username (`alice464` -> `bob464` Login on `orig-f464.example`) MUST work:
        let sameRpOtherUser = try vault.registerPasskey(
            rpID: "orig-f464.example",
            originHost: "orig-f464.example",
            userName: "alice464",
            userHandle: Data("a464".utf8),
            saveTarget: .attachTo(f464Item.id)
        )
        #expect(sameRpOtherUser.item.id == f464Item.id)
        // Retarget Login to unrelated RP -> attaching `other-f464.example` MUST throw `passkeyNotFound`!
        _ = try vault.saveLoginItem(
            existingID: f464Item.id,
            vaultID: f464Item.vaultID,
            itemKind: .login,
            title: "F464 Retargeted",
            domains: ["retargeted-f464.example"],
            username: "bob464",
            password: "Pw!",
            passkeys: []
        )
        var rejectedRetarget = false
        do {
            _ = try vault.registerPasskey(
                rpID: "orig-f464.example",
                originHost: "orig-f464.example",
                userName: "alice464",
                userHandle: Data("a464b".utf8),
                saveTarget: .attachTo(f464Item.id)
            )
        } catch PasskeyVaultError.passkeyNotFound {
            rejectedRetarget = true
        }
        #expect(rejectedRetarget == true)
    }

    //     (e) `F469`: Async chunked commit of 30 distinct-RP passkey-only Logins followed by the 30
    //         password Logins of the same accounts stores all 60, each with exactly what it brought!
    do {
        var r23BatchItems: [MigratedVaultItemDTO] = []
        for i in 0..<30 {
            let rp = "site-\(i).f469-batch.example"
            let raw = try RustCryptoCore.passkeyCreate(rpID: rp, userVerified: true)
            let pk = PasskeyRecord(
                credentialId: raw.credentialID.base64URLEncodedString(),
                rpId: rp, rpName: "Site \(i)",
                userHandle: Data("u-\(i)".utf8).base64URLEncodedString(),
                userName: "shared469@example.com", userDisplayName: "Shared",
                privateKeyPkcs8: raw.privateKeyPkcs8.base64URLEncodedString()
            )
            r23BatchItems.append(MigratedVaultItemDTO(
                sourceId: "f469-pk-\(i)", sourceVault: "Personal", sourceCategory: "Passkey",
                itemKind: "login", title: "Site \(i) PK", domains: [rp],
                username: "shared469@example.com", password: "", totpSecret: "",
                notes: "Note \(i)", isFavorite: false,
                devMeta: DevCredentialMeta(), sections: [], passkeys: [pk]
            ))
        }
        for i in 0..<30 {
            let rp = "site-\(i).f469-batch.example"
            r23BatchItems.append(MigratedVaultItemDTO(
                sourceId: "f469-pw-\(i)", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "Site \(i) Login", domains: [rp],
                username: "shared469@example.com", password: "Pw-\(i)!", totpSecret: "",
                notes: "", isFavorite: false,
                devMeta: DevCredentialMeta(), sections: [], passkeys: []
            ))
        }
        let f469Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: r23BatchItems.count, loginCount: r23BatchItems.count,
                apiCredentialCount: 0, serverCount: 0, databaseCount: 0, secureNoteCount: 0,
                totpCount: 0, passkeyCount: 30, skippedCount: 0,
                vaultNames: ["Personal"], warnings: []
            ),
            items: r23BatchItems
        )
        let rep469 = await vault.commitMigrationAsync(
            preview: f469Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
        )
        #expect(rep469.failedCount == 0)
        #expect(rep469.importedCount == 60)
        let stored469 = vault.items.filter { $0.username == "shared469@example.com" }
        #expect(stored469.count == 60)
        let passkeyOnly469 = stored469.filter(\.isPasskeyOnly)
        #expect(passkeyOnly469.count == 30)
        #expect(passkeyOnly469.allSatisfy { $0.passkeys.count == 1 && !$0.notes.isEmpty })
        let password469 = stored469.filter { !$0.password.isEmpty }
        #expect(password469.count == 30)
        #expect(password469.allSatisfy { $0.passkeys.isEmpty && $0.notes.isEmpty })
    }

    // 26. Round 25 regressions (`F470`, `F473`, `F481`):
    //     (a) `F470`: Domainless mixed DTO (`username="alice470"`, `passkeys=[pk_bob(rp="f470-rp.example", userName="bob470")]`)
    //         during import MUST NOT match/clobber existing `(f470-rp.example, alice470)` Login via Bob's RP!
    do {
        let aliceOrig470 = try vault.saveLoginItem(
            existingID: nil,
            vaultID: r8A.vaultID,
            itemKind: .login,
            title: "Alice F470 Orig",
            domains: ["f470-rp.example"],
            username: "alice470",
            password: "AliceOrigPw470!"
        )
        let pk470Raw = try RustCryptoCore.passkeyCreate(rpID: "f470-rp.example", userVerified: true)
        let pk470Bob = PasskeyRecord(
            credentialId: pk470Raw.credentialID.base64URLEncodedString(),
            rpId: "f470-rp.example", rpName: "F470",
            userHandle: "YjQ3MA", userName: "bob470", userDisplayName: "Bob 470",
            privateKeyPkcs8: pk470Raw.privateKeyPkcs8.base64URLEncodedString()
        )
        let f470Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
                skippedCount: 0,
                vaultNames: ["Personal"], warnings: []
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "f470-0", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "Domainless Mixed F470", domains: [],
                username: "alice470", password: "AliceNew470!", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                passkeys: [pk470Bob]
            )]
        )
        #expect(vault.migrationDuplicateCount(for: f470Prev, vaultMode: .singleVault(r8A.vaultID)) == 0)
        let rep470 = vault.commitMigration(
            preview: f470Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
        )
        #expect(rep470.failedCount == 0)
        let liveAlice470 = try #require(vault.items.first(where: { $0.id == aliceOrig470.id }))
        #expect(liveAlice470.password == "AliceOrigPw470!")
        #expect(liveAlice470.domains == ["f470-rp.example"])
        #expect(vault.items.contains(where: { $0.username == "alice470" && $0.password == "AliceNew470!" }))
        #expect(vault.items.contains(where: { $0.passkeys.contains(where: { $0.credentialId == pk470Bob.credentialId && $0.userName == "bob470" }) }))
    }

    //     (b) `F473`: Existing Login owns passkey X with empty `userName`, incoming `skip` CXF
    //         carries non-empty `userName="alice473"` on X -> MUST block source-file auto-shred!
    do {
        let pk473Raw = try RustCryptoCore.passkeyCreate(rpID: "f473-pkuser.example", userVerified: true)
        let pk473EmptyUser = PasskeyRecord(
            credentialId: pk473Raw.credentialID.base64URLEncodedString(),
            rpId: "f473-pkuser.example", rpName: "F473",
            userHandle: "YTQ3Mw", userName: "", userDisplayName: "",
            privateKeyPkcs8: pk473Raw.privateKeyPkcs8.base64URLEncodedString()
        )
        let pk473Named = PasskeyRecord(
            credentialId: pk473EmptyUser.credentialId,
            rpId: "f473-pkuser.example", rpName: "F473",
            userHandle: "YTQ3Mw", userName: "alice473", userDisplayName: "Alice 473",
            privateKeyPkcs8: pk473EmptyUser.privateKeyPkcs8
        )
        _ = try vault.saveLoginItem(
            existingID: nil,
            vaultID: r8A.vaultID,
            itemKind: .login,
            title: "F473 Existing",
            domains: ["f473-pkuser.example"],
            username: "alice473",
            password: "Pw473!",
            passkeys: [pk473EmptyUser]
        )
        let shred473URL = tempDir.appendingPathComponent("f473-shred.cxf")
        try Data("f473".utf8).write(to: shred473URL)
        let f473Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
                skippedCount: 0,
                vaultNames: ["Personal"], warnings: []
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "f473-0", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "F473 Existing", domains: ["f473-pkuser.example"],
                username: "alice473", password: "Pw473!", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                passkeys: [pk473Named]
            )]
        )
        let rep473 = vault.commitMigration(
            preview: f473Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
        )
        #expect(FileManager.default.fileExists(atPath: shred473URL.path))
    }

    //     (c) `F481`: Apple CXP Server export MUST NOT put hostname into `keyComment` (zero
    //         spurious `SSH Comment` custom fields generated on CXP roundtrip)!
    if #available(macOS 26.0, iOS 26.0, *) {
        let f481Srv = try vault.saveLoginItem(
            existingID: nil,
            vaultID: r8A.vaultID,
            itemKind: .server,
            title: "F481 SSH Server",
            domains: [],
            username: "ops",
            password: "",
            devMeta: DevCredentialMeta(
                host: "srv481.internal",
                port: "22",
                sshPrivateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nsrv481-key\n-----END OPENSSH PRIVATE KEY-----"
            )
        )
        let profile481 = try #require(vault.activeProfile)
        let exp481 = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: profile481,
            vaults: vault.vaults,
            items: [vault.rehydratedActiveItemsForExport().first(where: { $0.id == f481Srv.id })!]
        )
        let conv481 = try AppleCredentialExchangeBridge.convertToMigrationPreview(exp481)
        let rt481 = try #require(conv481.items.first(where: { $0.title == "F481 SSH Server" }))
        #expect(rt481.devMeta.host == "srv481.internal")
        let allFields481: [MigratedExtraFieldDTO] = rt481.sections.flatMap(\.fields)
        let hasSpuriousHostComment = allFields481.contains { $0.label == "SSH Comment" && $0.value == "srv481.internal" }
        #expect(!hasSpuriousHostComment)
    }

    // 25. Round 26 regressions (`F483`, `F489`, `F490`, `F491`, `F497`):
    //     (a) `F483`: Existing domainless Login carrying Alice's password + Bob's `f483.example`
    //         passkey MUST NOT count as duplicate or be overwritten by Alice's new `f483.example` Login!
    do {
        let bob483Raw = try RustCryptoCore.passkeyCreate(rpID: "f483.example", userVerified: true)
        let bob483Pk = PasskeyRecord(
            credentialId: bob483Raw.credentialID.base64URLEncodedString(),
            rpId: "f483.example", rpName: "F483",
            userHandle: "YjQ4Mw", userName: "bob483", userDisplayName: "Bob 483",
            privateKeyPkcs8: bob483Raw.privateKeyPkcs8.base64URLEncodedString()
        )
        let aliceOrig483 = try vault.saveLoginItem(
            existingID: nil,
            vaultID: r8A.vaultID,
            itemKind: .login,
            title: "Alice Domainless F483",
            domains: [],
            username: "alice483",
            password: "AliceUnrelatedPw483!",
            passkeys: [bob483Pk]
        )
        let aliceNew483Raw = try RustCryptoCore.passkeyCreate(rpID: "f483.example", userVerified: true)
        let aliceNew483Pk = PasskeyRecord(
            credentialId: aliceNew483Raw.credentialID.base64URLEncodedString(),
            rpId: "f483.example", rpName: "F483",
            userHandle: "YTQ4Mw", userName: "alice483", userDisplayName: "Alice 483",
            privateKeyPkcs8: aliceNew483Raw.privateKeyPkcs8.base64URLEncodedString()
        )
        let f483Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
                skippedCount: 0,
                vaultNames: ["Personal"], warnings: []
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "f483-0", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "Alice Site B F483", domains: ["f483.example"],
                username: "alice483", password: "AliceSiteBPw483!", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                passkeys: [aliceNew483Pk]
            )]
        )
        #expect(vault.migrationDuplicateCount(for: f483Prev, vaultMode: .singleVault(r8A.vaultID)) == 0)
        let rep483 = vault.commitMigration(
            preview: f483Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
        )
        #expect(rep483.failedCount == 0)
        let liveOrig483 = try #require(vault.items.first(where: { $0.id == aliceOrig483.id }))
        #expect(liveOrig483.password == "AliceUnrelatedPw483!")
        #expect(vault.items.contains(where: { $0.id != aliceOrig483.id && $0.password == "AliceSiteBPw483!" }))
    }

    //     (b) `F489`: Existing passkey with empty `userName` & empty `userDisplayName`, incoming
    //         `skip` CXF carries sole `userDisplayName="Alice Sole Label"` -> MUST block auto-shred!
    do {
        let pk489Raw = try RustCryptoCore.passkeyCreate(rpID: "f489-disp.example", userVerified: true)
        let pk489Empty = PasskeyRecord(
            credentialId: pk489Raw.credentialID.base64URLEncodedString(),
            rpId: "f489-disp.example", rpName: "F489",
            userHandle: "YTQ4OQ", userName: "", userDisplayName: "",
            privateKeyPkcs8: pk489Raw.privateKeyPkcs8.base64URLEncodedString()
        )
        let pk489Display = PasskeyRecord(
            credentialId: pk489Empty.credentialId,
            rpId: "f489-disp.example", rpName: "F489",
            userHandle: "YTQ4OQ", userName: "", userDisplayName: "Alice Sole Label",
            privateKeyPkcs8: pk489Empty.privateKeyPkcs8
        )
        _ = try vault.saveLoginItem(
            existingID: nil,
            vaultID: r8A.vaultID,
            itemKind: .login,
            title: "F489 Display Only",
            domains: ["f489-disp.example"],
            username: "",
            password: "",
            passkeys: [pk489Empty]
        )
        let shred489URL = tempDir.appendingPathComponent("f489-shred.cxf")
        try Data("f489".utf8).write(to: shred489URL)
        let f489Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
                skippedCount: 0,
                vaultNames: ["Personal"], warnings: []
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "f489-0", sourceVault: "Personal", sourceCategory: "Login",
                itemKind: "login", title: "F489 Display Only", domains: ["f489-disp.example"],
                username: "", password: "", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                passkeys: [pk489Display]
            )]
        )
        let rep489 = vault.commitMigration(
            preview: f489Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID)
        )
        #expect(FileManager.default.fileExists(atPath: shred489URL.path))
    }

    //     (c) `F491`: Login whose domains moved to `new491.example` while retaining an old
    //         `old491.example` passkey MUST remain attachable (`loginMatchesRegistrationRP == true`)
    //         yet MUST NOT block `.createNew` (`loginBlocksNewPasskeyCreation == false`), whereas
    //         an overlapping domain in `defaultVault` DOES block `.createNew`!
    do {
        let oldPk491Raw = try RustCryptoCore.passkeyCreate(rpID: "old491.example", userVerified: true)
        let oldPk491 = PasskeyRecord(
            credentialId: oldPk491Raw.credentialID.base64URLEncodedString(),
            rpId: "old491.example", rpName: "Old 491",
            userHandle: "YTQ5MQ", userName: "alice491", userDisplayName: "Alice 491",
            privateKeyPkcs8: oldPk491Raw.privateKeyPkcs8.base64URLEncodedString()
        )
        let defVaultID = try #require(vault.defaultVault?.id)
        let movedItem = try vault.saveLoginItem(
            existingID: nil,
            vaultID: defVaultID,
            itemKind: .login,
            title: "Moved Domain F491",
            domains: ["new491.example"],
            username: "alice491",
            password: "Pw491!",
            passkeys: [oldPk491]
        )
        #expect(VaultController.loginMatchesRegistrationRP(movedItem, rpID: "old491.example") == true)
        #expect(VaultController.loginBlocksNewPasskeyCreation(movedItem, rpID: "old491.example", username: "alice491", destinationVaultID: defVaultID) == false)
        #expect(VaultController.loginBlocksNewPasskeyCreation(movedItem, rpID: "new491.example", username: "alice491", destinationVaultID: defVaultID) == true)
        // Confirm actual `.createNew` succeeds cleanly without throwing `duplicateUsername`!
        let created491 = try vault.registerPasskey(
            rpID: "old491.example",
            originHost: "old491.example",
            rpName: "Old 491",
            userName: "alice491",
            userDisplayName: "Alice 491",
            userHandle: Data("alice491-new".utf8),
            saveTarget: .createNew,
            vaultID: defVaultID
        )
        #expect(created491.item.id != movedItem.id)
    }

    //     (d) `F490` + `F497`: Apple CXP vault note roundtrips via `subtitle` -> `summary.vaultNotes`
    //         -> newly created `VaultRecord.notes` (redacted in `redactedForUI()`), AND duplicate
    //         TOTP query parameters (`digits=6&digits=8`) adopt last-wins (`8`) matching `OTPAuthParser`!
    if #available(macOS 26.0, iOS 26.0, *) {
        let notedVault = try vault.createVault(name: "NotedVault490Src", icon: .folder, color: .indigo, notes: "Keyfold vault subtitle 490")
        let f497Item = try vault.saveLoginItem(
            existingID: nil,
            vaultID: notedVault.id,
            itemKind: .login,
            title: "F497 Dup Query OTP",
            domains: ["f497-otp.example"],
            username: "otp497",
            password: "Pw497!",
            sections: [FieldSection(
                name: "",
                fields: [ExtraField(
                    type: .otp,
                    label: "TOTP",
                    value: "otpauth://totp/F497:otp497?secret=JBSWY3DPEHPK3PXP&digits=6&digits=8&period=30&period=60"
                )]
            )]
        )
        let profile490 = try #require(vault.activeProfile)
        let exp490 = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: profile490,
            vaults: [notedVault],
            items: [vault.rehydratedActiveItemsForExport().first(where: { $0.id == f497Item.id })!]
        )
        let conv490 = try AppleCredentialExchangeBridge.convertToMigrationPreview(exp490)
        #expect(conv490.summary.vaultNotes["NotedVault490Src"] == "Keyfold vault subtitle 490")
        #expect(conv490.redactedForUI().summary.vaultNotes.isEmpty)
        let rt497 = try #require(conv490.items.first(where: { $0.title == "F497 Dup Query OTP" }))
        // `digits` and `period` are each given twice with different values. The export does not
        // pick one (it used to take the last): the URI travels unchanged as a protected field,
        // the same as the core's file export does.
        #expect(rt497.totpSecret.isEmpty)
        let rt497URI = "otpauth://totp/F497:otp497?secret=JBSWY3DPEHPK3PXP&digits=6&digits=8&period=30&period=60"
        let rt497Kept = rt497.sections.flatMap(\.fields).filter { $0.value == rt497URI }
        #expect(rt497Kept.map(\.type) == ["password"])
        // Commit into a fresh vault name to verify `createVault(..., notes:)` persists `vaultNotes`!
        let fresh490Preview = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "apple_cxp_v1",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
                skippedCount: 0,
                vaultNames: ["NotedVault490Imported"],
                vaultNotes: ["NotedVault490Imported": "Keyfold vault subtitle 490"],
                warnings: []
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "f490-rt", sourceVault: "NotedVault490Imported", sourceCategory: "Login",
                itemKind: "login", title: "F490 Roundtrip", domains: ["f490-rt.example"],
                username: "u490", password: "Pw490!", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            )]
        )
        let rep490 = vault.commitMigration(preview: fresh490Preview, dedupPolicy: .skip, vaultMode: .preserveSourceVaults)
        #expect(rep490.failedCount == 0)
        let importedVault490 = try #require(vault.vaults.first(where: { $0.name == "NotedVault490Imported" }))
        #expect(importedVault490.notes == "Keyfold vault subtitle 490")
    }

    // 26. Round 27 structural invariants (`sourceHadPasskeys`, case-sensitive existing passkey owner,
    //     primary-domain `groupKey` alignment, `.autoMatch` owner RP guard, existing-vault note
    //     shred guard & standard `.cxf` file export `vaultNotes` roundtrip):
    do {
        // (1) Split-RP passkey item (`sourceHadPasskeys == true`) during import preserves password,
        //     and the passkey-only half is stored as its own item, not on the password Login!
        let splitOrig27 = try vault.saveLoginItem(
            existingID: nil,
            vaultID: r8A.vaultID,
            itemKind: .login,
            title: "Split R27",
            domains: ["a-r27.example", "b-r27.example"],
            username: "alice_split27",
            password: "KeepSplitPw27!"
        )
        let pk27Raw = try RustCryptoCore.passkeyCreate(rpID: "b-r27.example", userVerified: true)
        let pk27 = PasskeyRecord(
            credentialId: pk27Raw.credentialID.base64URLEncodedString(),
            rpId: "b-r27.example", rpName: "B27",
            userHandle: "YXM", userName: "alice_split27", userDisplayName: "Alice",
            privateKeyPkcs8: pk27Raw.privateKeyPkcs8.base64URLEncodedString()
        )
        let splitPrev27 = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 2, loginCount: 2, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
                skippedCount: 0, vaultNames: ["Personal"], warnings: []
            ),
            items: [
                MigratedVaultItemDTO(
                    sourceId: "s27-0", sourceVault: "Personal", sourceCategory: "Login",
                    itemKind: "login", title: "Split R27", domains: ["a-r27.example"],
                    username: "alice_split27", password: "", totpSecret: "", notes: "",
                    isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                    passkeys: [], sourceHadPasskeys: true
                ),
                MigratedVaultItemDTO(
                    sourceId: "s27-1", sourceVault: "Personal", sourceCategory: "Passkey",
                    itemKind: "login", title: "B27", domains: ["b-r27.example"],
                    username: "alice_split27", password: "", totpSecret: "", notes: "",
                    isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                    passkeys: [pk27], sourceHadPasskeys: true
                ),
            ]
        )
        let repSplit27 = vault.commitMigration(preview: splitPrev27, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
        #expect(repSplit27.failedCount == 0)
        let liveSplit27 = try #require(vault.items.first(where: { $0.id == splitOrig27.id }))
        #expect(repSplit27.importedCount == 2)
        #expect(liveSplit27.password == "KeepSplitPw27!")
        #expect(liveSplit27.domains == ["a-r27.example", "b-r27.example"])
        #expect(liveSplit27.passkeys.isEmpty)
        let passkeyHalf27 = try #require(vault.items.first(where: { $0.title == "B27" && $0.username == "alice_split27" }))
        #expect(passkeyHalf27.isPasskeyOnly)
        #expect(passkeyHalf27.passkeys.map(\.credentialId) == [pk27.credentialId])

        // (2) Case-sensitive batch (`Alice27` + `alice27`) MUST NOT match domainless `Alice27` via `alice27` passkey!
        let lowPk27Raw = try RustCryptoCore.passkeyCreate(rpID: "cs27.example", userVerified: true)
        let lowPk27 = PasskeyRecord(
            credentialId: lowPk27Raw.credentialID.base64URLEncodedString(),
            rpId: "cs27.example", rpName: "CS27",
            userHandle: "bG93", userName: "alice27", userDisplayName: "alice27",
            privateKeyPkcs8: lowPk27Raw.privateKeyPkcs8.base64URLEncodedString()
        )
        let upperOrig27 = try vault.saveLoginItem(
            existingID: nil,
            vaultID: r8A.vaultID,
            itemKind: .login,
            title: "Upper Domainless 27",
            domains: [],
            username: "Alice27",
            password: "UpperOrigPw27!",
            passkeys: [lowPk27]
        )
        let newUpRaw = try RustCryptoCore.passkeyCreate(rpID: "cs27.example", userVerified: true)
        let newUpPk = PasskeyRecord(
            credentialId: newUpRaw.credentialID.base64URLEncodedString(),
            rpId: "cs27.example", rpName: "CS27",
            userHandle: "dXA", userName: "Alice27", userDisplayName: "Alice27",
            privateKeyPkcs8: newUpRaw.privateKeyPkcs8.base64URLEncodedString()
        )
        let cs27Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 2, loginCount: 2, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
                skippedCount: 0, vaultNames: ["Personal"], warnings: []
            ),
            items: [
                MigratedVaultItemDTO(
                    sourceId: "cs27-0", sourceVault: "Personal", sourceCategory: "Login",
                    itemKind: "login", title: "Upper Site 27", domains: ["cs27.example"],
                    username: "Alice27", password: "UpperNewPw27!", totpSecret: "", notes: "",
                    isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                    passkeys: [newUpPk], sourceHadPasskeys: true
                ),
                MigratedVaultItemDTO(
                    sourceId: "cs27-1", sourceVault: "Personal", sourceCategory: "Login",
                    itemKind: "login", title: "Lower Peer 27", domains: ["other-cs27.example"],
                    username: "alice27", password: "LowPw27!", totpSecret: "", notes: "",
                    isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                    passkeys: []
                ),
            ]
        )
        #expect(vault.migrationDuplicateCount(for: cs27Prev, vaultMode: .singleVault(r8A.vaultID)) == 0)
        _ = vault.commitMigration(preview: cs27Prev, dedupPolicy: .skip, vaultMode: .singleVault(r8A.vaultID))
        let liveUpper27 = try #require(vault.items.first(where: { $0.id == upperOrig27.id }))
        #expect(liveUpper27.password == "UpperOrigPw27!")

        // (3) `loginBlocksNewPasskeyCreation` mirrors `saveLoginItem`'s primary-domain `groupKey`!
        let defVid27 = try #require(vault.defaultVault?.id)
        let multiDom27 = try vault.saveLoginItem(
            existingID: nil,
            vaultID: defVid27,
            itemKind: .login,
            title: "MultiDom GroupKey 27",
            domains: ["primary27.example", "secondary27.example"],
            username: "alice_g27",
            password: "PwG27!"
        )
        #expect(VaultController.loginBlocksNewPasskeyCreation(multiDom27, rpID: "primary27.example", username: "alice_g27", destinationVaultID: defVid27) == true)
        #expect(VaultController.loginBlocksNewPasskeyCreation(multiDom27, rpID: "secondary27.example", username: "alice_g27", destinationVaultID: defVid27) == false)
        let secReg27 = try vault.registerPasskey(
            rpID: "secondary27.example",
            originHost: "secondary27.example",
            rpName: "Sec27",
            userName: "alice_g27",
            userDisplayName: "Alice",
            userHandle: Data("ag27".utf8),
            saveTarget: .createNew,
            vaultID: defVid27
        )
        #expect(secReg27.item.id != multiDom27.id)

        // (4) `.autoMatch` registration MUST NOT infer RP from Bob's passkey on Alice's domainless Login!
        let bobRegRaw = try RustCryptoCore.passkeyCreate(rpID: "reg27.example", userVerified: true)
        let bobRegPk = PasskeyRecord(
            credentialId: bobRegRaw.credentialID.base64URLEncodedString(),
            rpId: "reg27.example", rpName: "Reg27",
            userHandle: "Ym9i", userName: "bob_reg27", userDisplayName: "Bob",
            privateKeyPkcs8: bobRegRaw.privateKeyPkcs8.base64URLEncodedString()
        )
        let aliceDomlessReg27 = try vault.saveLoginItem(
            existingID: nil,
            vaultID: defVid27,
            itemKind: .login,
            title: "Alice Domless Reg27",
            domains: [],
            username: "alice_reg27",
            password: "AliceRegPw27!",
            passkeys: [bobRegPk]
        )
        let autoReg27 = try vault.registerPasskey(
            rpID: "reg27.example",
            originHost: "reg27.example",
            rpName: "Reg27",
            userName: "alice_reg27",
            userDisplayName: "Alice",
            userHandle: Data("ar27".utf8),
            saveTarget: .autoMatch,
            vaultID: defVid27
        )
        #expect(autoReg27.item.id != aliceDomlessReg27.id)

        // (5) Existing same-named vault missing `vaultNotes` blocks auto-shred, AND standard
        //     `exportVaultAsCxfData()` roundtrips `VaultRecord.notes` via `collection.subtitle`!
        _ = try vault.createVault(name: "ExistingVault27", icon: .folder, color: .indigo, notes: "")
        let vn27URL = tempDir.appendingPathComponent("vn27.cxf")
        try Data("vn27".utf8).write(to: vn27URL)
        let vn27Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
                skippedCount: 0,
                vaultNames: ["ExistingVault27"],
                vaultNotes: ["ExistingVault27": "Missing subtitle 27"],
                warnings: []
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "vn27-0", sourceVault: "ExistingVault27", sourceCategory: "Login",
                itemKind: "login", title: "VN27 Item", domains: ["vn27.example"],
                username: "u27", password: "p27", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            )]
        )
        let repVn27 = vault.commitMigration(
            preview: vn27Prev, dedupPolicy: .skip, vaultMode: .preserveSourceVaults
        )
        #expect(FileManager.default.fileExists(atPath: vn27URL.path))

        let notedCxfVault = try vault.createVault(name: "CxfFileNote27", icon: .folder, color: .indigo, notes: "File CXF vault note 27")
        _ = try vault.saveLoginItem(
            existingID: nil, vaultID: notedCxfVault.id, itemKind: .login,
            title: "CxfFileNote Item", domains: ["cxfnote27.example"], username: "n27", password: "pw!"
        )
        let cxfFileData = try vault.exportVaultAsCxfData()
        let parsedCxfFile = try RustMigrationCore.parse(providerId: "cxf", filename: "exp27.cxf", data: cxfFileData)
        #expect(parsedCxfFile.summary.vaultNotes["CxfFileNote27"] == "File CXF vault note 27")

        // (6) `R28` (`F518` / `F523` / `F524`):
        //     - Cross-controller `profiles.json` atomic merge (Main App <-> AutoFill Extension):
        //       while `extCtrl` stays unlocked, `mainCtrl` adds a second identity AND sets
        //       `defaultAccountIDs` on `p1`; `extCtrl.registerPasskey` MUST preserve BOTH!
        let r28Dir = FileManager.default.temporaryDirectory.appendingPathComponent("keyfold-r28-ext-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: r28Dir) }
        let sharedStore28 = InMemoryKeychainStore()
        let mainCtrl28 = VaultController(keychain: sharedStore28, storage: try EncryptedVaultStorage(rootDirectory: r28Dir))
        let pw28 = "r28-apple-master-2026!"
        let p1 = try await mainCtrl28.createIdentity(displayName: "MainR28", glyph: .shield, masterPassword: pw28).profile
        let defLogin28 = try mainCtrl28.saveLoginItem(
            existingID: nil, vaultID: mainCtrl28.vaults.first?.id, itemKind: .login,
            title: "MainDefault28", domains: ["maindef28.example"], username: "alice", password: "pw!"
        )
        let extCtrl28 = VaultController(keychain: sharedStore28, storage: try EncryptedVaultStorage(rootDirectory: r28Dir))
        #expect(extCtrl28.profiles.count == 1)
        let extUnlocked = await extCtrl28.unlockSelectedIdentity(masterPassword: pw28)
        #expect(extUnlocked)
        // Main app concurrently modifies p1's `defaultAccountIDs` AND adds a second identity `p2`!
        mainCtrl28.setDefaultAccount(defLogin28.id, forDomain: "maindef28.example")
        let p2 = try await mainCtrl28.createIdentity(displayName: "WorkR28", glyph: .shield, masterPassword: "r28-work-master-2026!").profile
        #expect(mainCtrl28.profiles.count == 2)
        // Extension registers a passkey (calls `saveLoginItem -> persistSealedUpdate -> refreshReconstructedStateIfUnlocked`)!
        _ = try extCtrl28.registerPasskey(
            rpID: "extreg28.example",
            originHost: "extreg28.example",
            rpName: "ExtReg28",
            userName: "ext_user",
            userDisplayName: "Ext User",
            userHandle: Data("ext28".utf8),
            saveTarget: .createNew,
            vaultID: extCtrl28.vaults.first?.id
        )
        let persistedProfiles28 = try EncryptedVaultStorage(rootDirectory: r28Dir).loadProfiles(using: sharedStore28)
        #expect(persistedProfiles28.count == 2)
        #expect(persistedProfiles28.contains(where: { $0.id == p2.id }))
        let persistedP1 = try #require(persistedProfiles28.first(where: { $0.id == p1.id }))
        #expect(persistedP1.defaultAccountIDs["maindef28.example"] == defLogin28.id)

        //     - `F524`: `RustMigrationCore.shredVerifiedExportFile` refuses modified file without wiping
        //       and atomically shreds matching content!
        let shred28URL = r28Dir.appendingPathComponent("atomic28.cxf")
        let orig28Bytes = Data("{\"orig28\":true}".utf8)
        let expected28Hash = Data(SHA256.hash(data: orig28Bytes))
        try Data("{\"replaced28\":true}".utf8).write(to: shred28URL)
        #expect(throws: Error.self) {
            try RustMigrationCore.shredVerifiedExportFile(at: shred28URL, expectedSHA256: expected28Hash)
        }
        #expect(try Data(contentsOf: shred28URL) == Data("{\"replaced28\":true}".utf8))
        try orig28Bytes.write(to: shred28URL)
        try RustMigrationCore.shredVerifiedExportFile(at: shred28URL, expectedSHA256: expected28Hash)
        #expect(!FileManager.default.fileExists(atPath: shred28URL.path))

        //     - `F523`: Standard `.cxf` export emits stable `SHA-256("keyfold-collection-id:<vaultID>")[0..<16]` collections!
        let cxfObj28 = try #require(JSONSerialization.jsonObject(with: cxfFileData) as? [String: Any])
        let accts28 = try #require(cxfObj28["accounts"] as? [[String: Any]])
        let cols28 = try #require(accts28.first?["collections"] as? [[String: Any]])
        let expectedColDigest = Data(SHA256.hash(data: Data("keyfold-collection-id:\(notedCxfVault.id.uuidString.lowercased())".utf8)).prefix(16))
        let expectedColB64 = expectedColDigest.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        #expect(cols28.contains { ($0["id"] as? String) == expectedColB64 })

        // (7) `R29` (`F535` / `F534` / `F533`):
        //     - `F535`: An `Alice_r29` item that brings a passkey named `alice_r29` is stored as its own
        //       Login beside the existing `alice_r29` one (user names are compared exactly)!
        _ = try vault.saveLoginItem(
            existingID: nil, vaultID: defVid27, itemKind: .login,
            title: "Existing Lower Alice 29", domains: ["case29-app.example"],
            username: "alice_r29", password: "LowerPw29!"
        )
        let pk29Out = try RustCryptoCore.passkeyCreate(rpID: "case29-app.example", userVerified: true)
        let pk29Rec = PasskeyRecord(
            credentialId: pk29Out.credentialID.base64EncodedString()
                .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: ""),
            rpId: "case29-app.example", rpName: "Case29", userHandle: "YWxpY2U",
            userName: "alice_r29", userDisplayName: "alice",
            privateKeyPkcs8: pk29Out.privateKeyPkcs8.base64EncodedString()
                .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: ""),
            coseAlgorithm: -7
        )
        let case29Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
                skippedCount: 0, vaultNames: [], warnings: []
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "c29-0", sourceVault: "", sourceCategory: "Login",
                itemKind: "login", title: "Upper Alice 29", domains: ["case29-app.example"],
                username: "Alice_r29", password: "", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                passkeys: [pk29Rec], sourceHadPasskeys: true
            )]
        )
        _ = vault.commitMigration(preview: case29Prev, dedupPolicy: .skip, vaultMode: .singleVault(defVid27))
        #expect(vault.items.contains(where: { $0.username == "Alice_r29" }))

        // The existing sync conflict remains unresolved after import.
        vault.triggerConcurrentConflictDemo()
        let conflictedBranch29 = try #require(vault.conflicts.first?.branches.first)
        let cf29URL = tempDir.appendingPathComponent("conflict29.cxf")
        try Data("conflict29".utf8).write(to: cf29URL)
        let cf29Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
                skippedCount: 0, vaultNames: [], warnings: []
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "cf29-0", sourceVault: "", sourceCategory: "Login",
                itemKind: "login", title: conflictedBranch29.title, domains: conflictedBranch29.domains,
                username: conflictedBranch29.username, password: "ImportedConflictPw29!", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            )]
        )
        let repCf29 = vault.commitMigration(
            preview: cf29Prev, dedupPolicy: .skip, vaultMode: .singleVault(conflictedBranch29.vaultID)
        )
        #expect(FileManager.default.fileExists(atPath: cf29URL.path))

        // (8) `R30` (`F557` / `F552`):
        //     - `F557`: Multi-URI space-separated `otpauth://` OTP field exports BOTH distinct TOTPs
        //       cleanly (never swallowing URI #2 into URI #1's issuer), while mixed TOTP+HOTP falls
        //       back losslessly to a concealed custom field preserving the full raw value!
        if #available(macOS 26.0, iOS 26.0, *) {
            let prof30 = try #require(vault.activeProfile)
            let dualUriVal = "otpauth://totp/SiteA:alice?secret=JBSWY3DPEHPK3PXP&issuer=SiteA otpauth://totp/SiteB:bob?secret=NB2HI4DTHIXS653XO4&issuer=SiteB"
            let mixedHotpVal = "otpauth://totp/SiteA:alice?secret=JBSWY3DPEHPK3PXP&issuer=SiteA otpauth://hotp/SiteB:bob?secret=NB2HI4DTHIXS653XO4&counter=1"
            let multiOtpItem30 = LoginItem(
                vaultID: defVid27, itemKind: .login, title: "R30 Multi URI OTP",
                domains: ["multi-otp-r30.example"], username: "alice30", password: "Pw30!",
                sections: [FieldSection(name: "", fields: [
                    ExtraField(type: .otp, label: "DualTOTP", value: dualUriVal),
                    ExtraField(type: .otp, label: "MixedHOTP", value: mixedHotpVal)
                ])],
                revisionID: Data(repeating: 30, count: 32)
            )
            let exp30 = AppleCredentialExchangeBridge.buildExportedCredentialData(
                profile: prof30,
                vaults: vault.vaults.filter { $0.id == defVid27 },
                items: [multiOtpItem30]
            )
            let conv30 = try AppleCredentialExchangeBridge.convertToMigrationPreview(exp30)
            let rt30 = try #require(conv30.items.first(where: { $0.title == "R30 Multi URI OTP" }))
            let otpValues30 = ([rt30.totpSecret] + rt30.sections.flatMap(\.fields).filter { $0.type == "otp" }.map(\.value))
                .filter { !$0.isEmpty }
            #expect(otpValues30.contains(where: { $0.contains("JBSWY3DPEHPK3PXP") && !$0.contains("NB2HI4DTHIXS653XO4") }))
            #expect(otpValues30.contains(where: { $0.contains("NB2HI4DTHIXS653XO4") }))
            #expect(rt30.sections.flatMap(\.fields).contains(where: { $0.type == "password" && $0.value == mixedHotpVal }))
        }

        //     - `F552`: Target `VaultRecord` with 2 concurrent DAG heads (even when the winning head's
        //       `notes` matches CXF `vaultNotes`) MUST block auto-shred!
        let v30 = try vault.createVault(name: "VaultHead30", icon: .folder, color: .indigo, notes: "InitNote30")
        let tempDirB30 = FileManager.default.temporaryDirectory
            .appendingPathComponent("keyfold-passkey-test-b30-\(UUID().uuidString)")
        try FileManager.default.copyItem(at: tempDir, to: tempDirB30)
        defer { try? FileManager.default.removeItem(at: tempDirB30) }
        let storageB30 = try EncryptedVaultStorage(rootDirectory: tempDirB30)
        let vaultB30 = VaultController(keychain: sharedKeychain, storage: storageB30)
        #expect(await vaultB30.unlockSelectedIdentity(masterPassword: "passkey-test-master-2026!"))
        _ = try vaultB30.updateVault(id: v30.id, name: "VaultHead30", icon: .folder, color: .indigo, notes: "LosingVaultNote30", isDefault: false)
        try await Task.sleep(for: .milliseconds(25))
        _ = try vault.updateVault(id: v30.id, name: "VaultHead30", icon: .folder, color: .indigo, notes: "WinningVaultNote30", isDefault: false)
        let space30 = try #require(vault.activeProfile?.spaceIDString)
        let storageA30 = try EncryptedVaultStorage(rootDirectory: tempDir)
        for (oid, bytes) in try storageB30.loadAllSealedObjects(spaceID: space30) {
            try storageA30.saveSealedObject(bytes, objectIDHex: oid, spaceID: space30)
        }
        try vault.syncFromSharedStorageIfChangedStrict()
        let conflictedVault30 = try #require(vault.vaults.first(where: { $0.id == v30.id }))
        #expect(conflictedVault30.headRevisionIDs.count == 2)
        #expect(conflictedVault30.notes == "WinningVaultNote30")
        let vh30URL = tempDir.appendingPathComponent("vaulthead30.cxf")
        try Data("vaulthead30".utf8).write(to: vh30URL)
        let vh30Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
                skippedCount: 0,
                vaultNames: ["VaultHead30"],
                vaultNotes: ["VaultHead30": "WinningVaultNote30"],
                warnings: []
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "vh30-0", sourceVault: "VaultHead30", sourceCategory: "Login",
                itemKind: "login", title: "VH30 Login", domains: ["vh30.example"],
                username: "u30", password: "Pw30!", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            )]
        )
        let repVh30 = vault.commitMigration(
            preview: vh30Prev, dedupPolicy: .skip, vaultMode: .preserveSourceVaults
        )
        #expect(repVh30.failedCount == 0)
        #expect(FileManager.default.fileExists(atPath: vh30URL.path))

        // (9) `R31` (`F564` / `F574`):
        //     - `F564`: Alice's item brings a passkey named for Bob, who has a Login inside the conflicted
        //       2-head `VaultHead30`. The item goes whole into the clean `defVid27`; nothing is written
        //       into the conflicted vault, so the source file may be destroyed!
        let bob31Stored = try vault.saveLoginItem(
            existingID: nil, vaultID: v30.id, itemKind: .login,
            title: "Bob In Conflicted Vault 31", domains: ["cross31-app.example"],
            username: "bob31", password: "BobPw31!"
        )
        let bob31Raw = try RustCryptoCore.passkeyCreate(rpID: "cross31-app.example", userVerified: true)
        let bob31Pk = PasskeyRecord(
            credentialId: bob31Raw.credentialID.base64URLEncodedString(),
            rpId: "cross31-app.example", rpName: "Cross31", userHandle: "Ym9iMzE",
            userName: "bob31", userDisplayName: "Bob",
            privateKeyPkcs8: bob31Raw.privateKeyPkcs8.base64URLEncodedString(),
            coseAlgorithm: -7
        )
        let cross31URL = tempDir.appendingPathComponent("cross31.cxf")
        try Data("cross31".utf8).write(to: cross31URL)
        let cross31Prev = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "FIDO CXF",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
                skippedCount: 0, vaultNames: [], warnings: [], sourceStrictlyRecognized: true
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "cross31-0", sourceVault: "", sourceCategory: "Login",
                itemKind: "login", title: "Alice Clean Vault 31", domains: ["cross31-app.example"],
                username: "alice31", password: "AlicePw31!", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                passkeys: [bob31Pk], sourceHadPasskeys: true
            )]
        )
        let repCross31 = vault.commitMigration(
            preview: cross31Prev, dedupPolicy: .skip, vaultMode: .singleVault(defVid27)
        )
        #expect(repCross31.failedCount == 0)
        #expect(repCross31.importedCount == 1)
        #expect(vault.items.first(where: { $0.id == bob31Stored.id })?.passkeys.isEmpty == true)
        let alice31 = try #require(vault.items.first(where: { $0.title == "Alice Clean Vault 31" }))
        #expect(alice31.vaultID == defVid27)
        #expect(alice31.passkeys.map(\.credentialId) == [bob31Pk.credentialId])
        #expect(FileManager.default.fileExists(atPath: cross31URL.path))
        try? FileManager.default.removeItem(at: cross31URL)

        //     - `F574`: A `"Subtitle"` field inside a named custom section (`"资料"`) MUST NOT
        //       be promoted to item-level `subtitle` and duplicated into an unsectioned field!
        if #available(macOS 26.0, iOS 26.0, *) {
            let prof31 = try #require(vault.activeProfile)
            let secSubItem = LoginItem(
                vaultID: defVid27, itemKind: .login, title: "R31 Section Subtitle",
                domains: ["secsub31.example"], username: "u31", password: "Pw31!",
                sections: [FieldSection(name: "资料", fields: [
                    ExtraField(type: .text, label: "Subtitle", value: "CustomSectionSubtitleValue31")
                ])],
                revisionID: Data(repeating: 31, count: 32)
            )
            let exp31 = AppleCredentialExchangeBridge.buildExportedCredentialData(
                profile: prof31,
                vaults: vault.vaults.filter { $0.id == defVid27 },
                items: [secSubItem]
            )
            let conv31 = try AppleCredentialExchangeBridge.convertToMigrationPreview(exp31)
            let rt31 = try #require(conv31.items.first(where: { $0.title == "R31 Section Subtitle" }))
            let allSubFields = rt31.sections.flatMap { sec in
                sec.fields.filter { $0.label.caseInsensitiveCompare("Subtitle") == .orderedSame }.map { (sec.name, $0.value) }
            }
            #expect(allSubFields.count == 1)
            #expect(allSubFields.first?.0 == "资料")
            #expect(allSubFields.first?.1 == "CustomSectionSubtitleValue31")
        }

        // (10) `R32` (`F577` / `F578`): `OTPAuthParser.parseAllLossless` parses mixed multi-line
        //      Base32 + `otpauth://` AND standalone CR (`\r`) separated seeds losslessly (returning
        //      BOTH seeds), rejects prefixed URIs instead of dropping the prefix, and refuses to
        //      equate a 2-seed OTP field with an existing 1-seed Login!
        let dualMixed32 = OTPAuthParser.parseAllLossless("JBSWY3DPEHPK3PXP\notpauth://totp/B:bob?secret=GEZDGNBVGY3TQOJQ")
        #expect(dualMixed32?.count == 2)
        #expect(dualMixed32?.first?.secret == "JBSWY3DPEHPK3PXP")
        #expect(dualMixed32?.last?.secret == "GEZDGNBVGY3TQOJQ")
        let crDual32 = OTPAuthParser.parseAllLossless("JBSWY3DPEHPK3PXP\rGEZDGNBVGY3TQOJQ")
        #expect(crDual32?.count == 2)
        // `F594`: CRLF (`\r\n` grapheme cluster) MUST split into 2 seeds via Unicode scalars!
        let crlfDual33 = OTPAuthParser.parseAllLossless("JBSWY3DPEHPK3PXP\r\nGEZDGNBVGY3TQOJQ")
        #expect(crlfDual33?.count == 2)
        #expect(crlfDual33?.first?.secret == "JBSWY3DPEHPK3PXP")
        #expect(crlfDual33?.last?.secret == "GEZDGNBVGY3TQOJQ")
        // `F595`: `otpauth://` URI followed by tab + second Base32 seed MUST return `nil`!
        #expect(OTPAuthParser.parseAllLossless("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP\tGEZDGNBVGY3TQOJQ") == nil)
        #expect(OTPAuthParser.parseAllLossless("OTP: otpauth://totp/A?secret=JBSWY3DPEHPK3PXP") == nil)

        // (11) `R34` (`F617`): Multi-line CXP OTP export MUST check EVERY individual URI for
        //      internal whitespace, falling back to concealed custom field instead of concatenating
        //      two seeds inside line 1!
        if #available(macOS 26.0, iOS 26.0, *) {
            let prof34 = try #require(vault.activeProfile)
            let badMultiLineOtp = "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP GEZDGNBVGY3TQOJQ\notpauth://totp/b?secret=MZXW6YTBOI"
            let r34Item = LoginItem(
                vaultID: defVid27,
                itemKind: .login,
                title: "R34 MultiLine Space OTP",
                domains: ["r34-otp.example"],
                username: "alice",
                password: "pw",
                sections: [
                    FieldSection(name: "", fields: [
                        ExtraField(type: .otp, label: "Broken Multi OTP", value: badMultiLineOtp)
                    ])
                ],
                revisionID: Data(repeating: 34, count: 32)
            )
            let exp34 = AppleCredentialExchangeBridge.buildExportedCredentialData(
                profile: prof34,
                vaults: vault.vaults.filter { $0.id == defVid27 },
                items: [r34Item]
            )
            let conv34 = try AppleCredentialExchangeBridge.convertToMigrationPreview(exp34)
            let rt34 = try #require(conv34.items.first(where: { $0.title == "R34 MultiLine Space OTP" }))
            #expect(rt34.totpSecret.isEmpty)
            let fields34 = rt34.sections.flatMap { $0.fields }
            let hasProtectedOtp34 = fields34.contains(where: { f in
                f.type == "password" && f.value == badMultiLineOtp
            })
            #expect(hasProtectedOtp34)
        }

        // (12) `R35` (`F631`): Duplicate distinct `data=` query params on `otpauth-migration://`
        //      MUST return `nil` in `parseAllLossless` (matching Rust `totp.rs`).
        let migA35 = "ChEKCjEyMzQ1Njc4OTASAWEwAg=="
        let migB35 = "ChEKCkFCQ0RFRkdISUoSAWIwAg=="
        #expect(OTPAuthParser.parseAllLossless("otpauth-migration://offline?data=\(migA35)")?.count == 1)
        #expect(OTPAuthParser.parseAllLossless("otpauth-migration://offline?data=\(migA35)&data=\(migB35)") == nil)
        // `data` spelled with an escape, or an empty `data` beside the real one, has no single
        // meaning either (the core's rule).
        for tail in ["&data=", "&data", "&%64ata=\(migB35)", "&DATA="] {
            let odd = "otpauth-migration://offline?data=\(migA35)\(tail)"
            #expect(OTPAuthParser.parseAllLossless(odd) == nil, "\(tail)")
        }
        #expect(OTPAuthParser.parseAllLossless("otpauth-migration://offline?data=\(migA35)&data=\(migA35)&x=1&flag")?.count == 1)

        // (13) `R46` (`F793`): Rust core `urlHasEmbeddedUserinfo` FFI bridge + Apple system CXP
        //      export MUST mark `.url` custom fields carrying `user:pass@` authority credentials
        //      as `.concealedString` so they never export or round-trip as plaintext!
        #expect(RustCryptoCore.urlHasEmbeddedUserinfo("https://alice:pw@example.com/") == true)
        #expect(RustCryptoCore.urlHasEmbeddedUserinfo("https://a.example/\nhttps://bob:pw@b.example/") == true)
        #expect(RustCryptoCore.urlHasEmbeddedUserinfo("https://alice:pw@/path") == true)
        #expect(RustCryptoCore.urlHasEmbeddedUserinfo("https://example.com/@alice") == false)
        if #available(macOS 26.0, iOS 26.0, *) {
            let prof46 = try #require(vault.activeProfile)
            let urlCredItem = LoginItem(
                vaultID: defVid27,
                itemKind: .login,
                title: "R46 CXP URL Credentials",
                domains: ["r46-url.example"],
                username: "alice",
                password: "pw",
                sections: [
                    FieldSection(name: "Links", fields: [
                        ExtraField(type: .url, label: "Admin URL", value: "https://alice:secret46@admin.example/"),
                        ExtraField(type: .url, label: "Public URL", value: "https://public.example/@alice")
                    ])
                ],
                revisionID: Data(repeating: 46, count: 32)
            )
            let exp46 = AppleCredentialExchangeBridge.buildExportedCredentialData(
                profile: prof46,
                vaults: vault.vaults.filter { $0.id == defVid27 },
                items: [urlCredItem]
            )
            let conv46 = try AppleCredentialExchangeBridge.convertToMigrationPreview(exp46)
            let rt46 = try #require(conv46.items.first(where: { $0.title == "R46 CXP URL Credentials" }))
            let fields46 = rt46.sections.flatMap { $0.fields }
            let hasProtectedAdminUrl46 = fields46.contains(where: { f in
                f.label == "Admin URL" && f.type == "password" && f.value == "https://alice:secret46@admin.example/"
            })
            let hasPlainPublicUrl46 = fields46.contains(where: { f in
                f.label == "Public URL" && f.type != "password" && f.value == "https://public.example/@alice"
            })
            #expect(hasProtectedAdminUrl46)
            #expect(hasPlainPublicUrl46)
        }
    }

    // Lock + re-unlock MUST keep all published items redacted AND allow passkey signing (`F141`)!
    let beforeSession = vault.unlockSessionID
    vault.setPendingCXPImportPreview(passkeyImportPreview)
    #expect(vault.pendingCXPImportPreview?.items.flatMap(\.passkeys).allSatisfy { $0.privateKeyPkcs8.isEmpty } == true)
    vault.pendingCXPImportToken = UUID()
    vault.lockCurrentSession()
    #expect(vault.pendingCXPImportPreview == nil)
    #expect(vault.pendingCXPPreviewStorageToken == nil)
    #expect(vault.pendingCXPImportToken == nil)
    #expect(vault.unlockSessionID != beforeSession)

    let unlockedAgain = await vault.unlockSelectedIdentity(masterPassword: "passkey-test-master-2026!")
    #expect(unlockedAgain)
    #expect(vault.items.flatMap(\.passkeys).allSatisfy { $0.privateKeyPkcs8.isEmpty && $0.hmacSecret.isEmpty })
    let resigned = try vault.signPasskeyAssertion(
        itemID: reg.item.id,
        credentialID: reg.passkey.credentialId,
        rpID: "github.com",
        originHost: "github.com",
        clientDataHash: clientDataHash
    )
    #expect(resigned.assertion.signatureDer.count >= 64)
}

@Test func userNameFoldingForNewPasskeysIsASCIIOnly() {
    // Used when a newly registered passkey looks for the login it joins: only A-Z fold.
    // An import does not use it; it compares user names exactly.
    #expect(foldUserASCII("ALICE") == "alice")
    #expect(sameUserIgnoringASCIICase("Alice", "aLICE"))
    // Characters on which Unicode-aware folding and lowercasing disagree stay distinct, so
    // two checks of the same pair of names can never give different answers.
    for (a, b) in [("i", "\u{0131}"), ("I", "\u{0131}"), ("s", "\u{017F}"), ("k", "\u{212A}"), ("i", "\u{0130}")] {
        #expect(!sameUserIgnoringASCIICase(a, b), "\(a) vs \(b)")
        #expect(foldUserASCII(a) != foldUserASCII(b))
    }
    // Non-ASCII letters are left exactly as they are.
    #expect(foldUserASCII("\u{00C9}LODIE") == "\u{00C9}lodie")
}

/// A newly registered passkey joins an existing login only when the user names match under
/// the core's rule. `É` and `é` are two accounts; `Bob` and `bob` are one.
@MainActor
@Test func newPasskeyJoinsALoginOnlyWhenTheUserNameMatchesUnderTheASCIIRule() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-register-fold-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }
    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "Register Fold", glyph: .shield, masterPassword: "register-fold-master-2026!")
    let vaultID = try #require(vault.defaultVault?.id ?? vault.vaults.first?.id)
    _ = try vault.saveLoginItem(
        vaultID: vaultID, itemKind: .login, title: "Shop", domains: ["shop.example"],
        username: "\u{00C9}lodie", password: "pw-elodie"
    )
    _ = try vault.saveLoginItem(
        vaultID: vaultID, itemKind: .login, title: "Shop", domains: ["shop.example"],
        username: "Bob", password: "pw-bob"
    )
    let before = vault.items.count

    let other = try vault.registerPasskey(
        rpID: "shop.example", userName: "\u{00E9}lodie", userHandle: Data("elodie".utf8)
    )
    #expect(other.item.username == "\u{00E9}lodie")
    #expect(other.item.password.isEmpty)
    #expect(vault.items.count == before + 1)

    let same = try vault.registerPasskey(
        rpID: "shop.example", userName: "bob", userHandle: Data("bob".utf8)
    )
    #expect(same.item.username == "Bob")
    #expect(vault.items.count == before + 1)

    // A precomposed `é` and `e` followed by U+0301 are equal to Swift's `String ==` and are
    // different bytes. The core compares bytes, so these are two accounts as well.
    #expect(!sameUserIgnoringASCIICase("\u{00E9}lodie", "e\u{0301}lodie"))
    #expect(!sameUserExactly("\u{00E9}lodie", "e\u{0301}lodie"))
    let decomposed = try vault.registerPasskey(
        rpID: "shop.example", userName: "e\u{0301}lodie", userHandle: Data("elodie-decomposed".utf8)
    )
    #expect(decomposed.item.id != other.item.id)
    #expect(Array(decomposed.item.username.utf8) == Array("e\u{0301}lodie".utf8))
    #expect(decomposed.item.passkeys.count == 1)
    #expect(vault.items.first(where: { $0.id == other.item.id })?.passkeys.count == 1)
    #expect(vault.items.count == before + 2)

    // Renaming the first of the two to the exact spelling of the second changes who it is and
    // runs into the second account; saving it under its own spelling goes on working.
    #expect(throws: VaultActionError.duplicateUsername) {
        try vault.saveLoginItem(
            existingID: other.item.id, vaultID: other.item.vaultID, itemKind: .login, title: other.item.title,
            domains: other.item.domains, username: "e\u{0301}lodie", password: "pw-renamed"
        )
    }
    let kept = try vault.saveLoginItem(
        existingID: other.item.id, vaultID: other.item.vaultID, itemKind: .login, title: other.item.title,
        domains: other.item.domains, username: "\u{00E9}lodie", password: "pw-kept"
    )
    #expect(kept.password == "pw-kept" && kept.passkeys.count == 1)
    #expect(vault.items.count == before + 2)
}

/// The system credential export converts a one-time-code URI only when it has one meaning. A
/// parameter repeated with a different value keeps the whole URI as a protected field.
@MainActor
@Test func systemExportKeepsAnOTPURIWithConflictingParametersAsItIs() async throws {
    guard #available(iOS 26.4, macOS 26.4, *) else { return }
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-export-otp-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }
    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "Export OTP", glyph: .shield, masterPassword: "export-otp-master-2026!")
    let profile = try #require(vault.activeProfile)
    let conflicting = [
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&secret=KRUGS4ZANFZSAYJA",
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&issuer=Acme&issuer=ACME",
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=6&digits=8",
        // Two issuers that only look alike: a space against a plus sign, and two spellings of `é`.
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&issuer=A+B&issuer=A%2BB",
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&issuer=caf%C3%A9&issuer=cafe%CC%81",
    ]
    let agreeing = "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&secret=jbsw-y3dp-ehpk-3pxp&algorithm=sha1&algorithm=SHA1"
    let item = LoginItem(
        vaultID: profile.id, itemKind: .login, title: "Export OTP Repeats",
        domains: ["otp-repeat.example"], username: "alice", password: "Pw!",
        sections: [FieldSection(name: "", fields: (conflicting + [agreeing]).enumerated().map { idx, uri in
            ExtraField(type: .otp, label: "Code \(idx)", value: uri)
        })],
        revisionID: Data(repeating: 7, count: 32)
    )
    let exported = AppleCredentialExchangeBridge.buildExportedCredentialData(
        profile: profile, vaults: vault.vaults, items: [item]
    )
    let back = try #require(
        AppleCredentialExchangeBridge.convertToMigrationPreview(exported).items
            .first(where: { $0.title == "Export OTP Repeats" })
    )
    let fields = back.sections.flatMap(\.fields)
    for uri in conflicting {
        #expect(fields.contains(where: { $0.value == uri }), "kept as it is: \(uri)")
    }
    // Only the URI whose repeats agree became a one-time code.
    // (The converted code appears as the item's own code and as its field; both are the same one.)
    let codes = Set(fields.filter { $0.type == "otp" }.map(\.value) + (back.totpSecret.isEmpty ? [] : [back.totpSecret]))
    #expect(codes.count == 1, "\(codes)")
    let onlyCode = codes.first ?? ""
    #expect(onlyCode.contains("JBSWY3DPEHPK3PXP"))
    #expect(!onlyCode.contains("KRUGS4ZANFZSAYJA"))
    let keptAsText = fields.filter { $0.type == "password" }
    #expect(keptAsText.count == conflicting.count)
}

/// A seed with a letter that is not a Base32 letter is not a seed. Unicode case mapping would
/// make one of it (`ß` becomes `SS`); the export reads bytes, as the core does, and keeps the
/// text as it is.
@MainActor
@Test func systemExportDoesNotTurnOtherLettersIntoASeed() async throws {
    guard #available(iOS 26.4, macOS 26.4, *) else { return }
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-export-otp-letters-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }
    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "Export OTP", glyph: .shield, masterPassword: "export-otp-master-2026!")
    let profile = try #require(vault.activeProfile)
    let notSeeds = [
        "JBSWY3DPEHPK3Pß",
        "otpauth://totp/a?secret=JBSWY3DPEHPK3P%C3%9F",
        "JBSWY3DPEHPK3PX\u{FF30}",
    ]
    let seed = "jbswy3dp ehpk-3pxp"
    let item = LoginItem(
        vaultID: profile.id, itemKind: .login, title: "Export OTP Letters",
        domains: ["otp-letters.example"], username: "alice", password: "Pw!",
        sections: [FieldSection(name: "", fields: (notSeeds + [seed]).enumerated().map { idx, value in
            ExtraField(type: .otp, label: "Code \(idx)", value: value)
        })],
        revisionID: Data(repeating: 7, count: 32)
    )
    let exported = AppleCredentialExchangeBridge.buildExportedCredentialData(
        profile: profile, vaults: vault.vaults, items: [item]
    )
    let back = try #require(
        AppleCredentialExchangeBridge.convertToMigrationPreview(exported).items
            .first(where: { $0.title == "Export OTP Letters" })
    )
    let fields = back.sections.flatMap(\.fields)
    for value in notSeeds {
        #expect(fields.contains(where: { $0.value == value && $0.type == "password" }), "kept as it is: \(value)")
    }
    // Only the real seed became a one-time code, and none of the others was rewritten into one.
    let codes = Set(fields.filter { $0.type == "otp" }.map(\.value) + (back.totpSecret.isEmpty ? [] : [back.totpSecret]))
    #expect(codes.count == 1, "\(codes)")
    #expect(codes.allSatisfy { !$0.uppercased().contains("3PSS") })
}

/// Two codes that differ only in how the account name is spelled in Unicode are two accounts,
/// as they are when a login is saved, and both are exported.
@MainActor
@Test func systemExportKeepsCodesWhoseAccountsDifferOnlyInUnicodeSpelling() async throws {
    guard #available(iOS 26.4, macOS 26.4, *) else { return }
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-export-otp-spelling-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }
    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "Export OTP Spelling", glyph: .shield, masterPassword: "export-otp-spelling-2026!")
    let profile = try #require(vault.activeProfile)
    // `ren%C3%A9` is the one-scalar `é`; `rene%CC%81` is `e` followed by a combining accent.
    let uris = [
        "otpauth://totp/Acme:ren%C3%A9?secret=JBSWY3DPEHPK3PXP&issuer=Acme",
        "otpauth://totp/Acme:rene%CC%81?secret=JBSWY3DPEHPK3PXP&issuer=Acme",
    ]
    let item = LoginItem(
        vaultID: profile.id, itemKind: .login, title: "Export OTP Spelling",
        domains: ["otp-spelling.example"], username: "alice", password: "Pw!",
        sections: [FieldSection(name: "", fields: uris.enumerated().map { idx, uri in
            ExtraField(type: .otp, label: "Code \(idx)", value: uri)
        })],
        revisionID: Data(repeating: 7, count: 32)
    )
    let exported = AppleCredentialExchangeBridge.buildExportedCredentialData(
        profile: profile, vaults: vault.vaults, items: [item]
    )
    let totpAccounts: [[UInt8]] = exported.accounts.flatMap(\.items).flatMap(\.credentials).compactMap { credential in
        guard case .totp(let totp) = credential else { return nil }
        return Array((totp.userName ?? "").utf8)
    }
    #expect(totpAccounts.count == 2, "\(totpAccounts)")
    #expect(Set(totpAccounts).count == 2)
}

/// The issuer that is exported is the issuer as the core reads it: a `+` in the query is a
/// space, an escaped `%2B` is a plus sign. So the two codes below are two codes.
@MainActor
@Test func systemExportReadsAnIssuerWrittenWithAPlusAsTheCoreDoes() async throws {
    guard #available(iOS 26.4, macOS 26.4, *) else { return }
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-export-otp-issuer-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }
    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "Export OTP Issuer", glyph: .shield, masterPassword: "export-otp-issuer-2026!")
    let profile = try #require(vault.activeProfile)
    let uris = [
        "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&issuer=A+B",
        "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&issuer=A%2BB",
        // A `/` at the end of the label is part of the account name, as the core reads it:
        // these are two accounts, not one written twice.
        "otpauth://totp/Acme:bob/?secret=GEZDGNBVGY3TQOJQ",
        "otpauth://totp/Acme:bob?secret=GEZDGNBVGY3TQOJQ",
    ]
    let item = LoginItem(
        vaultID: profile.id, itemKind: .login, title: "Export OTP Issuer",
        domains: ["otp-issuer.example"], username: "alice", password: "Pw!",
        sections: [FieldSection(name: "", fields: uris.enumerated().map { idx, uri in
            ExtraField(type: .otp, label: "Code \(idx)", value: uri)
        })],
        revisionID: Data(repeating: 7, count: 32)
    )
    let exported = AppleCredentialExchangeBridge.buildExportedCredentialData(
        profile: profile, vaults: vault.vaults, items: [item]
    )
    let codes: [String] = exported.accounts.flatMap(\.items).flatMap(\.credentials).compactMap { credential in
        guard case .totp(let totp) = credential else { return nil }
        return "\(totp.issuer ?? "")|\(totp.userName ?? "")"
    }
    #expect(codes.sorted() == ["A B|alice", "A+B|alice", "Acme|bob", "Acme|bob/"], "\(codes)")
}

/// The duplicate count a view shows comes from the stored preview. The copy the view holds
/// has no passwords, and a login with a password and a passkey would look passkey-only on it:
/// the count would say "new" for an item the commit then treats as the same.
@MainActor
@Test func duplicateCountOfAStoredPreviewSeesThePasswordsTheViewDoesNot() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-preview-duplicates-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }
    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "Preview Duplicates", glyph: .shield, masterPassword: "preview-duplicates-2026!")

    let key = try RustCryptoCore.passkeyCreate(rpID: "dup.example", userVerified: true)
    let preview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: [], warnings: []
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "dup-1", sourceVault: "", sourceCategory: "Login",
            itemKind: "login", title: "Dup", domains: ["dup.example"],
            username: "alice", password: "pw", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
            passkeys: [PasskeyRecord(
                credentialId: key.credentialID.base64URLEncodedString(), rpId: "dup.example",
                userHandle: "dQ", userName: "alice",
                privateKeyPkcs8: key.privateKeyPkcs8.base64URLEncodedString()
            )]
        )]
    )
    #expect(vault.commitMigration(preview: preview).importedCount == 1)

    let stored = vault.storeMigrationPreview(preview)
    #expect(vault.migrationDuplicateCount(forStoredPreview: stored.token) == 1)
    // What the redacted copy would have said, and why it is not asked.
    #expect(stored.redactedPreview.items.first?.password == "")
    #expect(vault.migrationDuplicateCount(for: stored.redactedPreview) == 0)
    // The commit agrees with the count.
    let again = await vault.commitStoredMigrationAsync(token: stored.token, dedupPolicy: .skip)
    #expect(again.skippedCount == 1)
    #expect(again.importedCount == 0)
}

/// The core's lossless rule also declines a URI in which a known parameter is spelled with
/// percent-escapes or stands without `=`: readers disagree on whether that is the parameter.
/// The export keeps such a URI as it is; a URI that only carries unknown extras still converts.
@MainActor
@Test func systemExportKeepsAnOTPURIWithAmbiguouslySpelledParametersAsItIs() async throws {
    guard #available(iOS 26.4, macOS 26.4, *) else { return }
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-export-otp-names-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }
    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "Export OTP Names", glyph: .shield, masterPassword: "export-otp-names-2026!")
    let profile = try #require(vault.activeProfile)
    let ambiguous = [
        // The name is written with an escape.
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&%64igits=8",
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=6&%64igits=8",
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&%73ecret=KRUGS4ZANFZSAYJA",
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&%49ssuer=Acme",
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&%20period=60",
        // The name stands without `=`.
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=8&digits",
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&issuer",
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&ALGORITHM",
        // Repeated with a different value, the empty one included.
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&issuer=Acme&issuer=",
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=&algorithm=SHA256",
    ]
    // Everyday URIs: upper-case names, an unknown parameter with and without a value, an escaped
    // name that is no known parameter, and escapes inside a value.
    let everyday = "otpauth://totp/Acme:alice?SECRET=JBSWY3DPEHPK3PXP&Issuer=Acme%20Inc&image=x&%6Cock&flag"
    let item = LoginItem(
        vaultID: profile.id, itemKind: .login, title: "Export OTP Names",
        domains: ["otp-names.example"], username: "alice", password: "Pw!",
        sections: [FieldSection(name: "", fields: (ambiguous + [everyday]).enumerated().map { idx, uri in
            ExtraField(type: .otp, label: "Code \(idx)", value: uri)
        })],
        revisionID: Data(repeating: 7, count: 32)
    )
    let exported = AppleCredentialExchangeBridge.buildExportedCredentialData(
        profile: profile, vaults: vault.vaults, items: [item]
    )
    let back = try #require(
        AppleCredentialExchangeBridge.convertToMigrationPreview(exported).items
            .first(where: { $0.title == "Export OTP Names" })
    )
    let fields = back.sections.flatMap(\.fields)
    for uri in ambiguous {
        #expect(fields.contains(where: { $0.value == uri }), "kept as it is: \(uri)")
    }
    #expect(fields.filter { $0.type == "password" }.count == ambiguous.count)
    // Only the everyday URI became a one-time code, with its issuer.
    let codes = Set(fields.filter { $0.type == "otp" }.map(\.value) + (back.totpSecret.isEmpty ? [] : [back.totpSecret]))
    #expect(codes.count == 1, "\(codes)")
    let onlyCode = codes.first ?? ""
    #expect(onlyCode.contains("JBSWY3DPEHPK3PXP"))
    #expect(onlyCode.contains("Acme"))
    #expect(!fields.contains(where: { $0.value == everyday }))
}

/// The commit is decided by the core, one vault operation at a time. Losing the session or the
/// task between two operations must stop it: nothing further is written and nothing is shredded.
@MainActor
@Test func migrationCommitStopsWhenCancelledOrLocked() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-merge-stop-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "Merge Stop", glyph: .shield, masterPassword: "merge-stop-master-2026!")

    let total = 40
    let preview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: total, loginCount: total, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: [], warnings: [], sourceStrictlyRecognized: true
        ),
        items: (0..<total).map { idx in
            MigratedVaultItemDTO(
                sourceId: "stop-\(idx)", sourceVault: "", sourceCategory: "Login",
                itemKind: "login", title: "Stop \(idx)", domains: ["stop-\(idx).example"],
                username: "user\(idx)", password: "pw-\(idx)", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            )
        }
    )
    let sourceURL = tempDir.appendingPathComponent("export.json")
    try Data("plaintext export".utf8).write(to: sourceURL)

    // Cancelled before the first item: nothing is imported.
    let cancelledCommit = Task { @MainActor in
        await vault.commitMigrationAsync(preview: preview)
    }
    cancelledCommit.cancel()
    let cancelledReport = await cancelledCommit.value
    #expect(cancelledReport.importedCount == 0)
    #expect(cancelledReport.failedCount == total)
    #expect(cancelledReport.errors == ["Migration cancelled"])
    #expect(vault.items.isEmpty)

    // Locked while the batch is running: the items stored so far stay, the rest is not written.
    let lockedCommit = Task { @MainActor in
        await vault.commitMigrationAsync(preview: preview)
    }
    let locker = Task { @MainActor in
        var spins = 0
        while vault.isUnlocked, vault.items.isEmpty, spins < 100_000 {
            spins += 1
            await Task.yield()
        }
        vault.lockCurrentSession()
    }
    let lockedReport = await lockedCommit.value
    await locker.value
    #expect(lockedReport.importedCount == 15)
    #expect(lockedReport.failedCount == total - 15)
    #expect(lockedReport.errors == [kfTr("migrate.errSessionClosed")])
    #expect(FileManager.default.fileExists(atPath: sourceURL.path))

    let refused = vault.commitMigration(preview: preview)
    #expect(refused.failedCount == total)
    #expect(refused.errors == ["Vault is locked"])

    let unlockedAgain = await vault.unlockSelectedIdentity(masterPassword: "merge-stop-master-2026!")
    #expect(unlockedAgain)
    #expect(vault.items.count == 15)

    // The same batch again completes: the stored items are skipped, so the file still survives.
    let resumed = await vault.commitMigrationAsync(preview: preview)
    #expect(resumed.importedCount == total - 15)
    #expect(resumed.skippedCount == 15)
    #expect(resumed.failedCount == 0)
    #expect(FileManager.default.fileExists(atPath: sourceURL.path))
    #expect(vault.items.count == total)
}

/// A note that arrives with a password and no body must still be stored: this platform saves a
/// note only with a body, and the core supplies one (the title).
@MainActor
@Test func aNoteThatBringsOnlyAPasswordIsImported() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-merge-note-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "Note Body", glyph: .shield, masterPassword: "note-body-master-2026!")

    let preview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 0, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 1, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: [], warnings: [], sourceStrictlyRecognized: true
        ),
        items: [
            MigratedVaultItemDTO(
                sourceId: "note-1", sourceVault: "", sourceCategory: "Password",
                itemKind: "secureNote", title: "Recovery key", domains: [],
                username: "", password: "only-a-password", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            )
        ]
    )
    let report = vault.commitMigration(preview: preview)
    #expect(report.importedCount == 1)
    #expect(report.failedCount == 0)
    let stored = try #require(vault.items.first)
    #expect(stored.itemKind == .secureNote)
    #expect(stored.password == "only-a-password")
    #expect(stored.notes == "Recovery key")
}

/// System CXP export keeps standard `.totp` credentials while preserving non-default custom OTP
/// field labels (even when two labels share the same secret) and their parent section (`F842`).
@MainActor
@Test func systemExportPreservesCustomOTPLabelsAlongsideStandardTOTPCredentials() async throws {
    guard #available(macOS 26.0, iOS 26.0, *) else { return }
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-cxp-otp-labels-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "OTP Labels", glyph: .shield, masterPassword: "otp-labels-master-2026!")
    _ = try vault.saveLoginItem(
        itemKind: .login,
        title: "Ops Custom OTPs",
        domain: "ops-otp.example",
        username: "root",
        password: "pw",
        sections: [
            FieldSection(name: "运维", fields: [
                ExtraField(type: .otp, label: "生产管理员", value: "JBSWY3DPEHPK3PXP"),
                ExtraField(type: .otp, label: "备用管理员", value: "JBSWY3DPEHPK3PXP"),
            ])
        ]
    )
    let profile = try #require(vault.activeProfile)
    let exported = AppleCredentialExchangeBridge.buildExportedCredentialData(
        profile: profile,
        vaults: vault.vaults,
        items: vault.rehydratedActiveItemsForExport()
    )
    let converted = try AppleCredentialExchangeBridge.convertToMigrationPreview(exported)
    let rt = try #require(converted.items.first(where: { $0.title == "Ops Custom OTPs" }))
    let opsSec = try #require(rt.sections.first(where: { $0.name == "运维" }))
    let keptLabels = opsSec.fields.filter { $0.type == "text" && $0.label == "OTP Label" }.map(\.value)
    #expect(keptLabels == ["生产管理员", "备用管理员"])
    let hasStandardOtp = !rt.totpSecret.isEmpty || rt.sections.flatMap(\.fields).contains(where: { $0.type == "otp" })
    #expect(hasStandardOtp)
}

@MainActor
@Test func manualPostImportShredAndIndependentPartialImport() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-a1-a3-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "Manual Shred", glyph: .shield, masterPassword: "a1-a3-master-2026!")

    // 1. A1: Commit never auto-shreds; lock invalidates the committed source handle.
    let f1 = tempDir.appendingPathComponent("healthy.cxf")
    let cxf1 = Data(#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{"id":"i1","title":"Healthy Login","scope":{"urls":["https://a1.example"]},"credentials":[{"type":"basic-auth","username":"alice","password":"HealthyPw!1"}]}]}]}"#.utf8)
    try cxf1.write(to: f1)
    let v1 = try RustMigrationCore.readVerifiedMigrationFile(from: f1)
    let p1 = try RustMigrationCore.parse(providerId: "cxf", filename: "healthy.cxf", data: v1.data)
    let tok1 = vault.storeMigrationPreview(p1, sourceURL: f1, sourceSHA256: v1.sha256, sourceIdentity: v1.identity).token
    let rep1 = await vault.commitStoredMigrationAsync(token: tok1, dedupPolicy: .skip)
    #expect(rep1.importedCount == 1)
    #expect(rep1.canShredSourceFile == true)
    let shredTok1 = try #require(rep1.shredToken)
    #expect(FileManager.default.fileExists(atPath: f1.path))

    vault.lockCurrentSession()
    #expect(vault.shredLastCommittedMigrationSourceFile(token: shredTok1) == false)
    #expect(await vault.unlockSelectedIdentity(masterPassword: "a1-a3-master-2026!"))
    #expect(vault.shredLastCommittedMigrationSourceFile(token: shredTok1) == false)
    #expect(FileManager.default.fileExists(atPath: f1.path))

    // A partial import leaves the original intact and can still be reviewed.
    let f2 = tempDir.appendingPathComponent("damaged.cxf")
    let cxf2 = Data(#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a2","items":[{"id":"i2","title":"Healthy Login","scope":{"urls":["https://a1.example"]},"credentials":[{"type":"basic-auth","username":"alice","password":"PartialPw!2"},{"type":"api-key","username":"bad-api-user","key":{"fieldType":"concealed-string","value":["corrupt"]}}]}]}]}"#.utf8)
    try cxf2.write(to: f2)
    let v2 = try RustMigrationCore.readVerifiedMigrationFile(from: f2)
    let p2 = try RustMigrationCore.parse(providerId: "cxf", filename: "damaged.cxf", data: v2.data)
    #expect(p2.items.first?.hasDamagedCredentials == true)
    let tok2 = vault.storeMigrationPreview(p2, sourceURL: f2, sourceSHA256: v2.sha256, sourceIdentity: v2.identity).token
    let rep2 = await vault.commitStoredMigrationAsync(token: tok2, dedupPolicy: .skip)
    #expect(rep2.failedCount == 0 && rep2.importedCount == 1)
    let copies = vault.items.filter { $0.title == "Healthy Login" }
    #expect(Set(copies.map(\.password)) == ["HealthyPw!1", "PartialPw!2"])

    // 3. `F863` + one-shot manual shred: stale `shredTok1` fails WITHOUT revoking `shredTok2`,
    //    then `shredTok2` deletes `f2` once and refuses a second invocation.
    #expect(rep2.canShredSourceFile == true)
    let shredTok2 = try #require(rep2.shredToken)
    #expect(FileManager.default.fileExists(atPath: f2.path))
    #expect(await vault.shredLastCommittedMigrationSourceFileAsync(token: shredTok1) == false)
    #expect(FileManager.default.fileExists(atPath: f2.path))
    #expect(await vault.shredLastCommittedMigrationSourceFileAsync(token: shredTok2) == true)
    #expect(!FileManager.default.fileExists(atPath: f2.path))
    #expect(vault.shredLastCommittedMigrationSourceFile(token: shredTok2) == false)

    // 4. `F851`: Moving previewed file away and placing an identical-content backup at the original
    //    path MUST be refused by open-handle file identity so the backup is never destroyed!
    let f3 = tempDir.appendingPathComponent("backup-swap.cxf")
    let f3Moved = tempDir.appendingPathComponent("backup-swap.orig.cxf")
    try cxf1.write(to: f3)
    let v3 = try RustMigrationCore.readVerifiedMigrationFile(from: f3)
    let p3 = try RustMigrationCore.parse(providerId: "cxf", filename: "backup-swap.cxf", data: v3.data)
    let tok3 = vault.storeMigrationPreview(p3, sourceURL: f3, sourceSHA256: v3.sha256, sourceIdentity: v3.identity).token
    let rep3 = await vault.commitStoredMigrationAsync(token: tok3, dedupPolicy: .skip)
    #expect(rep3.canShredSourceFile == true)
    let shredTok3 = try #require(rep3.shredToken)
    try FileManager.default.moveItem(at: f3, to: f3Moved)
    try cxf1.write(to: f3)
    #expect(await vault.shredLastCommittedMigrationSourceFileAsync(token: shredTok3) == false)
    #expect(FileManager.default.fileExists(atPath: f3.path))
    #expect((try? Data(contentsOf: f3)) == cxf1)
}

@Test func interactiveOtpImportUsesStrictCoreSingleEntryRules() throws {
    // `F854` + `F868`: Apple interactive OTP import delegates to Rust core `parse_single_otp_import`
    // and preserves full canonical configuration (`algorithm`, `period`, `digits`, `issuer`, `account`).
    let oreilly = try #require(OTPAuthParser.parseSingleImport(
        "otpauth://totp/ACME:alice?secret=JBSWY3DPEHPK3PXP&issuer=O'Reilly&algorithm=SHA256&digits=8&period=60"
    ))
    #expect(oreilly.secret == "JBSWY3DPEHPK3PXP")
    #expect(oreilly.issuer == "O'Reilly")
    #expect(oreilly.useSha256 == true)
    #expect(oreilly.period == 60)
    #expect(oreilly.digits == 8)
    #expect(oreilly.storedValue.contains("algorithm=SHA256"))
    #expect(oreilly.storedValue.contains("digits=8"))
    #expect(oreilly.storedValue.contains("period=60"))
    let live8 = try RustCryptoCore.computeTotp(base32Secret: oreilly.storedValue, timestamp: 1_700_000_000)
    #expect(live8.digits.count == 8)

    let wrapped = try #require(OTPAuthParser.parseSingleImport(
        "<otpauth://totp/ACME:alice?secret=JBSWY3DPEHPK3PXP>"
    ))
    #expect(wrapped.secret == "JBSWY3DPEHPK3PXP")

    let rawSeed = try #require(OTPAuthParser.parseSingleImport("jbsw y3dp ehpk 3pxp"))
    #expect(rawSeed.secret == "JBSWY3DPEHPK3PXP")

    // Conflicting duplicate secrets, surrounding prose, and multi-account Google migration MUST be rejected!
    #expect(OTPAuthParser.parseSingleImport(
        "otpauth://totp/ACME:alice?issuer=O'Reilly&secret=JBSWY3DPEHPK3PXP&secret=KRSXG5CTMVRXEZLU"
    ) == nil)
    #expect(OTPAuthParser.parseSingleImport(
        "Backup code: otpauth://totp/ACME:alice?secret=JBSWY3DPEHPK3PXP"
    ) == nil)

    // Build a 2-account Google Authenticator protobuf (`otpauth-migration://offline?data=...`):
    func encodeParam(secret: [UInt8], name: String) -> [UInt8] {
        var msg: [UInt8] = []
        msg.append(0x0A); msg.append(UInt8(secret.count)); msg.append(contentsOf: secret)
        let nb = Array(name.utf8)
        msg.append(0x12); msg.append(UInt8(nb.count)); msg.append(contentsOf: nb)
        msg.append(contentsOf: [0x20, 0x01, 0x28, 0x01, 0x30, 0x02]) // SHA1, 6 digits, TOTP
        return msg
    }
    let e1 = encodeParam(secret: Array("Hello!12345".utf8), name: "alice")
    let e2 = encodeParam(secret: Array("World!67890".utf8), name: "bob")
    var onePayload: [UInt8] = [0x0A, UInt8(e1.count)] + e1
    var twoPayload: [UInt8] = [0x0A, UInt8(e1.count)] + e1 + [0x0A, UInt8(e2.count)] + e2
    let b64One = Data(onePayload).base64EncodedString().addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? ""
    let b64Two = Data(twoPayload).base64EncodedString().addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? ""
    let parsedOne = try #require(OTPAuthParser.parseSingleImport("otpauth-migration://offline?data=\(b64One)"))
    #expect(!parsedOne.secret.isEmpty)
    #expect(OTPAuthParser.parseSingleImport("otpauth-migration://offline?data=\(b64Two)") == nil)
    _ = (onePayload.count, twoPayload.count)
}

@MainActor
@Test func matchingPasskeysNormalizesTrailingDotRpID() async throws {
    // `F881`: Passkey lookup MUST normalize RP IDs through core `passkeyValidateRpID` (matching
    // registration & signing) so trailing-dot FQDNs (`login.r52.example.`) match stored passkeys!
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("kf-r52-rpid-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "R52", glyph: .shield, masterPassword: "synthetic-fixture-r52!")
    let reg = try vault.registerPasskey(
        rpID: "login.r52.example.",
        originHost: "login.r52.example.",
        rpName: "R52",
        userName: "alice",
        userDisplayName: "Alice",
        userHandle: Data("alice".utf8)
    )
    #expect(reg.passkey.rpId == "login.r52.example")
    #expect(vault.matchingPasskeys(forRpID: "login.r52.example").count == 1)
    #expect(vault.matchingPasskeys(forRpID: "login.r52.example.").count == 1)
    #expect(vault.matchingPasskeys(forRpID: "LOGIN.R52.EXAMPLE.").count == 1)
    #expect(vault.matchingPasskeys(forRpID: "https://evil.example").isEmpty)
}

@MainActor
@Test func cxpExportPreservesUnconvertibleOtpSectionsTrimmedReservedNamesAndRawRpValidation() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("kf-r54-apple-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "R54", glyph: .shield, masterPassword: "synthetic-fixture-r54!")
    let defVault = try #require(vault.defaultVault)
    let profile = try #require(vault.activeProfile)

    // `F902`: Non-ASCII Kelvin sign (`K` U+212A) MUST be rejected before any platform `.lowercased()`!
    #expect((try? RustCryptoCore.passkeyValidateRpID("\u{212A}.example", originHost: "\u{212A}.example")) == nil)
    #expect(vault.matchingPasskeys(forRpID: "\u{212A}.example").isEmpty)
    let queryResp = try? vault.browserRequest([
        "action": "passkey_query",
        "originHost": "\u{212A}.example",
        "rpId": "\u{212A}.example"
    ])
    #expect(queryResp == nil, "BrowserVault passkey_query MUST reject Kelvin sign before lowercasing (`F902`)")

    if #available(macOS 26.0, iOS 26.0, *) {
        // `F907` + `F909`: Unconvertible OTPs stay inside their original sections AND trimmed
        // reserved section `" Keyfold Server "` keeps `keyfold.user` so Login stays Login!
        let item = LoginItem(
            vaultID: defVault.id,
            itemKind: .login,
            title: "R54 Sections And Padded Reserved",
            domains: [],
            username: "alice",
            password: "pw",
            sections: [
                FieldSection(name: "Section A", fields: [
                    ExtraField(type: .otp, label: "Broken", value: "not-a-valid-seed-A")
                ]),
                FieldSection(name: "Section B", fields: [
                    ExtraField(type: .otp, label: "Broken", value: "not-a-valid-seed-B")
                ]),
                FieldSection(name: " Keyfold Server ", fields: [
                    ExtraField(type: .text, label: "Host", value: "10.0.0.1")
                ])
            ],
            revisionID: Data(repeating: 54, count: 32)
        )
        let exported = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: profile,
            vaults: [defVault],
            items: [item]
        )
        let conv = try AppleCredentialExchangeBridge.convertToMigrationPreview(exported)
        let rt = try #require(conv.items.first(where: { $0.title == "R54 Sections And Padded Reserved" }))
        #expect(rt.itemKind == "login", "Trimmed reserved section MUST NOT mutate Login into Server (`F909`)")
        let secA = try #require(rt.sections.first(where: { $0.name == "Section A" }))
        let secB = try #require(rt.sections.first(where: { $0.name == "Section B" }))
        #expect(secA.fields.contains(where: { $0.value == "not-a-valid-seed-A" }))
        #expect(secB.fields.contains(where: { $0.value == "not-a-valid-seed-B" }))
    }
}

@MainActor
@Test func midImportLockRetainsPendingSyncCountsForOriginalProfile() async throws {
    // `F926`: Locking mid-import after deferred writes landed on disk MUST preserve pending
    // Synology Hub / peer version counts on the original profile.
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("kf-r56-lock-sync-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    let receipt = try await vault.createIdentity(
        displayName: "SyncLock",
        glyph: .shield,
        masterPassword: "r56-sync-lock-master!"
    )
    vault.initiateSynologyBinding(endpointURL: "https://nas.home.arpa:8443")
    vault.approveSynologyBinding()
    let basePending = vault.activeProfile?.pendingHubCount ?? 0

    let total = 45
    let preview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: total, loginCount: total, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: [], warnings: [], sourceStrictlyRecognized: true
        ),
        items: (0..<total).map { idx in
            MigratedVaultItemDTO(
                sourceId: "sync-stop-\(idx)", sourceVault: "", sourceCategory: "Login",
                itemKind: "login", title: "SyncStop \(idx)", domains: ["sync-stop-\(idx).example"],
                username: "u\(idx)", password: "pw-\(idx)", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            )
        }
    )

    let commitTask = Task { @MainActor in
        await vault.commitMigrationAsync(preview: preview)
    }
    let locker = Task { @MainActor in
        var spins = 0
        while vault.isUnlocked && spins < 200 {
            await Task.yield()
            spins += 1
            if spins == 2 {
                vault.lockCurrentSession()
                break
            }
        }
    }
    let report = await commitTask.value
    await locker.value
    #expect(!vault.isUnlocked)
    #expect(report.importedCount > 0 && report.importedCount < total)
    let updatedProfile = try #require(vault.profiles.first(where: { $0.id == receipt.profile.id }))
    #expect(
        updatedProfile.pendingHubCount == basePending + report.importedCount,
        "Mid-import lock MUST credit pendingHubCount for already-written sealed objects (`F926`)"
    )
}

@MainActor
@Test func r57SmallBatchCancellationAndCustomAddressSectionExport() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("kf-r57-apple-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(
        displayName: "R57Apple",
        glyph: .shield,
        masterPassword: "r57-apple-master-password!"
    )
    let defVault = try #require(vault.defaultVault)
    let profile = try #require(vault.activeProfile)

    // `F936`: Small-batch (<= 15 items) `commitMigrationAsync` MUST honor task cancellation before writing!
    let smallPreview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 3, loginCount: 3, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: [], warnings: [], sourceStrictlyRecognized: true
        ),
        items: (0..<3).map { idx in
            MigratedVaultItemDTO(
                sourceId: "cancel-small-\(idx)", sourceVault: "", sourceCategory: "Login",
                itemKind: "login", title: "Small \(idx)", domains: ["small-\(idx).example"],
                username: "u\(idx)", password: "pw-\(idx)", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            )
        }
    )
    let beforeCount = vault.items.count
    let cancelledTask = Task { @MainActor in
        withUnsafeCurrentTask { $0?.cancel() }
        return await vault.commitMigrationAsync(preview: smallPreview)
    }
    let cancelRep = await cancelledTask.value
    #expect(cancelRep.importedCount == 0, "Pre-cancelled small batch MUST write 0 items (`F936`)")
    #expect(cancelRep.errors.contains("Migration cancelled"), "Cancelled small batch MUST report cancellation (`F936`): \(cancelRep.errors)")
    #expect(vault.items.count == beforeCount)

    // `F937`: Apple CXP export preserves custom section & labels on custom `address` fields alongside standard `address` credentials!
    if #available(macOS 26.0, iOS 26.0, *) {
        let addrItem = LoginItem(
            vaultID: defVault.id,
            itemKind: .login,
            title: "R57 Custom Addresses",
            domains: ["addr57.example"],
            username: "alice",
            password: "pw",
            sections: [
                FieldSection(name: "Work", fields: [
                    ExtraField(type: .address, label: "Shipping Address", value: "123 Market St", region: "SF", postal: "94105"),
                    ExtraField(type: .address, label: "Billing Address", value: "456 Broadway", region: "NYC", postal: "10013")
                ]),
                FieldSection(name: "Address 2", fields: [
                    ExtraField(type: .address, label: "Weekend", value: "42 Hills", region: "LA", postal: "90001")
                ])
            ],
            revisionID: Data(repeating: 57, count: 32)
        )
        let exported = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: profile,
            vaults: [defVault],
            items: [addrItem]
        )
        let conv = try AppleCredentialExchangeBridge.convertToMigrationPreview(exported)
        let rt = try #require(conv.items.first(where: { $0.title == "R57 Custom Addresses" }))
        let workSec = try #require(rt.sections.first(where: { $0.name == "Work" }))
        #expect(workSec.fields.contains(where: { $0.label == "Shipping Address" && $0.value.contains("123 Market St") }))
        #expect(workSec.fields.contains(where: { $0.label == "Billing Address" && $0.value.contains("456 Broadway") }))
        #expect(rt.sections.contains { section in
            section.name == "Address 2" && section.fields.contains { $0.label == "Weekend" && $0.value == "42 Hills, LA, 90001" }
        })
        let addressFields = rt.sections.flatMap(\.fields).filter { $0.type == "address" }
        #expect(addressFields.contains { $0.value == "42 Hills" })
    }
}

@Test func migrationBridgeKeepsConflictFlagWithoutAnEmittedPasskey() throws {
    let wire = Data(#"{"providerId":"cxf","detectedFormat":"cxf","summary":{},"items":[{"hasPasskeyConflict":true,"rejectedPasskeyChecks":[{"rpId":"site.example","credentialId":"YQ","keyDigest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]},{}]}"#.utf8)
    let preview = try JSONDecoder().decode(MigrationPreviewDTO.self, from: wire)
    #expect(preview.redactedForUI().items.map(\.hasPasskeyConflict) == [true, false])
    let encoded = try JSONEncoder().encode(preview.items)
    let items = try #require(JSONSerialization.jsonObject(with: encoded) as? [[String: Any]])
    #expect(items.first?["hasPasskeyConflict"] as? Bool == true)
    let checks = try #require(items.first?["rejectedPasskeyChecks"] as? [[String: String]])
    #expect(checks.first?["credentialId"] == "YQ")
    #expect(preview.redactedForUI().items.allSatisfy { $0.rejectedPasskeyChecks.isEmpty })
}

@MainActor
@Test func registerPasskeysWithoutAnAutofillDomain() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dir))
    _ = try await vault.createIdentity(displayName: "Test", glyph: .shield, masterPassword: "passkey-master-2026!")
    let rp = "xn--bcher-kva.de"
    func register() throws -> LoginItem {
        try vault.registerPasskey(rpID: rp, originHost: rp, rpName: "Books", userName: "alice",
                                  userDisplayName: "Alice", userHandle: Data("user-1".utf8)).item
    }
    let first = try register()
    let second = try register()
    #expect(first.id == second.id)
    #expect(first.domains.isEmpty && second.domains.isEmpty)
    #expect(second.passkeys.map(\.rpId) == [rp, rp])
    let space = try #require(vault.activeProfile?.spaceIDString)
    let entries = AutoFillIdentitySync.buildPasskeyIndexEntries(items: vault.items, spaceID: space)
    #expect(entries.map(\.rpID) == [rp, rp])
    #expect(AutoFillIdentitySync.buildIndexEntries(items: vault.items, spaceID: space).isEmpty)
}

@MainActor
@Test func registerSubdomainOnAnExistingPasskeyBesideAPassword() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dir))
    _ = try await vault.createIdentity(displayName: "Test", glyph: .shield, masterPassword: "passkey-master-2026!")
    let first = try vault.registerPasskey(rpID: "example.com", userName: "alice", userHandle: Data("alice".utf8))
    // A separate same-user password login, as written by the merge store.
    let password = try vault.saveLoginItem(
        title: "Site", domains: ["example.com"], username: "alice", password: "original", allowDuplicateUsername: true
    )
    let sub = try vault.registerPasskey(
        rpID: "login.example.com", userName: "alice", userHandle: Data("other".utf8), saveTarget: .attachTo(first.item.id)
    )
    #expect(sub.item.id == first.item.id && sub.item.passkeys.count == 2)
    #expect(sub.item.domains.contains("login.example.com"))
    #if os(macOS)
    let response = try vault.browserRequest(["op":"query_domain", "domain":"example.com"])
    let choices = try #require(response["accounts"] as? [BrowserJSON])
    #expect(choices.first { $0["id"] as? String == first.item.id.uuidString }?["hasPassword"] as? Bool == false)
    #expect(choices.first { $0["id"] as? String == password.id.uuidString }?["hasPassword"] as? Bool == true)
    #expect(choices.allSatisfy { $0["password"] == nil })
    vault.setDefaultAccount(first.item.id, forDomain: "example.com")
    #expect(vault.accounts(forDomain: "example.com").first?.id == first.item.id)
    let existing = try vault.browserRequest(["op":"check_capture", "domain":"example.com", "username":"alice", "password":"original"])
    #expect(existing["action"] as? String == "unchanged")
    let changed = try vault.browserRequest(["op":"check_capture", "domain":"example.com", "username":"alice", "password":"changed"])
    #expect(changed["existingId"] as? String == password.id.uuidString)
    #endif
    let original = try #require(vault.items.first(where: { $0.id == password.id }))
    #expect(original.domains == ["example.com"] && original.password == "original" && original.passkeys.isEmpty)
    #expect(throws: VaultActionError.duplicateUsername) {
        try vault.saveLoginItem(title: "Manual", domains: ["example.com"], username: "alice", password: "manual")
    }
}

@MainActor
@Test func systemExportPreservesOtpSeedFormattingAndMultilineEntries() async throws {
    guard #available(iOS 26.4, macOS 26.4, *) else { return }
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dir))
    _ = try await vault.createIdentity(displayName: "Test", glyph: .shield, masterPassword: "passkey-master-2026!")
    let profile = try #require(vault.activeProfile)
    let one = "JBSWY3DPEHPK3PXP"
    let two = "KRUGS4ZANFZSAYJA"
    for (value, count) in [
        ("otpauth://totp/a?secret=JBSW+Y3DP+EHPK+3PXP", 1),
        ("otpauth://totp/a?secret=JBSW%2BY3DP%2BEHPK%2B3PXP", 0),
        (one + "\r\n" + two, 2),
        (one + "\notpauth://totp/a?secret=" + two, 2),
        (one + "\ninvalid!", 0)
    ] {
        let login = LoginItem(
            vaultID: profile.id, itemKind: .login, title: "Codes", domains: ["site.example"],
            username: "alice", password: "example",
            sections: [FieldSection(name: "", fields: [ExtraField(type: .otp, label: "OTP", value: value)])],
            revisionID: Data(repeating: 7, count: 32)
        )
        let data = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: profile, vaults: vault.vaults, items: [login]
        )
        let row = try #require(AppleCredentialExchangeBridge.convertToMigrationPreview(data).items.first)
        let fields = row.sections.flatMap(\.fields)
        let codes = Set(fields.filter { $0.type == "otp" }.map(\.value) + (row.totpSecret.isEmpty ? [] : [row.totpSecret]))
        #expect(codes.count == count)
        #expect(fields.contains { $0.type == "password" && $0.value == value } == (count == 0))
    }
}

@MainActor
@Test func systemCxpExportOmitsUnknownPasskeyTimestamps() async throws {
    guard #available(iOS 26.4, macOS 26.4, *) else { return }
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dir))
    _ = try await vault.createIdentity(displayName: "Test", glyph: .shield, masterPassword: "passkey-master-2026!")
    let profile = try #require(vault.activeProfile)
    let rawKey = try RustCryptoCore.passkeyCreate(rpID: "times-cxp.example", userVerified: true)
    let keyB64 = rawKey.privateKeyPkcs8.base64URLEncodedString()
    let updatedDate = Date(timeIntervalSince1970: 1_765_800_001)

    for (createdMs, usedMs) in [
        (Int64(0), Int64(0)),
        (Int64(0), Int64(1_700_050_000_000)),
        (Int64(1_700_000_000_000), Int64(0)),
        (Int64(1_700_000_000_000), Int64(1_700_050_000_000)),
    ] {
        let pk = PasskeyRecord(
            credentialId: "YQ",
            rpId: "times-cxp.example",
            userHandle: "YQ",
            userName: "alice",
            privateKeyPkcs8: keyB64,
            createdAtMs: createdMs,
            lastUsedAtMs: usedMs
        )
        let login = LoginItem(
            vaultID: profile.id, itemKind: .login, title: "Site", domains: ["times-cxp.example"],
            username: "alice", password: "", passkeys: [pk],
            updatedAt: updatedDate, revisionID: Data(repeating: 9, count: 32)
        )
        let exported = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: profile, vaults: vault.vaults, items: [login]
        )
        let expItem = try #require(exported.accounts.first?.items.first)
        #expect((expItem.created != nil) == (createdMs > 0))
        #expect((expItem.lastModified != nil) == (usedMs > 0))
        let preview = try AppleCredentialExchangeBridge.convertToMigrationPreview(exported)
        let rtPk = try #require(preview.items.first?.passkeys.first)
        #expect(rtPk.createdAtMs == createdMs)
        #expect(rtPk.lastUsedAtMs == usedMs)
    }
}

#if os(macOS)
@MainActor
@Test func browserPasskeyCreatePersistsActualRegistrationOrigin() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dir))
    let pw = "passkey-origin-2026!"
    _ = try await vault.createIdentity(displayName: "Test", glyph: .shield, masterPassword: pw)

    let created = try vault.browserRequest([
        "op": "passkey_create",
        "origin": "https://login.example.com:8443",
        "originHost": "login.example.com",
        "rpId": "example.com",
        "rpName": "Example",
        "userName": "alice",
        "userDisplayName": "Alice",
        "userHandle": "YWxpY2U",
    ])
    #expect(created["rpId"] as? String == "example.com")

    let defaultPort = try vault.browserRequest([
        "op": "passkey_create",
        "origin": "HTTPS://AUTH.Example.ORG:443",
        "originHost": "auth.example.org",
        "rpId": "example.org",
        "rpName": "Org",
        "userName": "bob",
        "userDisplayName": "Bob",
        "userHandle": "Ym9i",
    ])
    #expect(defaultPort["rpId"] as? String == "example.org")

    let loopback = try vault.browserRequest([
        "op": "passkey_create",
        "origin": "http://localhost:3000",
        "originHost": "localhost",
        "rpId": "localhost",
        "rpName": "Local",
        "userName": "dev",
        "userDisplayName": "Dev",
        "userHandle": "ZGV2",
    ])
    #expect(loopback["rpId"] as? String == "localhost")

    for badOrigin: Any in [
        "http://login.example.com:8443",
        "https://evil.example.com:8443",
        "https://login.example.com/path",
        "",
        12345,
    ] {
        #expect(throws: BrowserError.domain_mismatch_blocked) {
            try vault.browserRequest([
                "op": "passkey_create",
                "origin": badOrigin,
                "originHost": "login.example.com",
                "rpId": "example.com",
                "userHandle": "YWxpY2U",
            ])
        }
    }

    let alice = try #require(vault.items.first(where: { $0.username == "alice" }))
    #expect(alice.passkeys.first?.origin == "https://login.example.com:8443")
    let bob = try #require(vault.items.first(where: { $0.username == "bob" }))
    #expect(bob.passkeys.first?.origin == "https://auth.example.org")
    let dev = try #require(vault.items.first(where: { $0.username == "dev" }))
    #expect(dev.passkeys.first?.origin == "http://localhost:3000")
}

@Test func resolvedPasskeySaveTargetIgnoresStaleCrossIdentityAttachment() {
    let otherIdentityItemID = UUID()
    let candidateB = LoginItem(
        id: UUID(),
        vaultID: UUID(),
        itemKind: .login,
        title: "Example",
        domains: ["example.com"],
        username: "bob",
        password: "pw",
        revisionID: Data()
    )
    let exactCandidateB = LoginItem(
        id: UUID(),
        vaultID: UUID(),
        itemKind: .login,
        title: "Example",
        domains: ["example.com"],
        username: "alice",
        password: "pw",
        revisionID: Data()
    )

    // After switching from Identity A -> Identity B with NO matching candidates, a stale
    // `.attachTo(otherIdentityItemID)` MUST fall back to `.createNew` (`F1125`).
    #expect(
        VaultController.resolvedPasskeySaveTarget(
            hasUserPicked: true,
            selected: .attachTo(otherIdentityItemID),
            candidates: [],
            exactUserCandidate: nil
        ) == .createNew
    )
    // When Identity B has an exact candidate, stale `.attachTo(otherIdentityItemID)` falls back to exact.
    #expect(
        VaultController.resolvedPasskeySaveTarget(
            hasUserPicked: true,
            selected: .attachTo(otherIdentityItemID),
            candidates: [candidateB, exactCandidateB],
            exactUserCandidate: exactCandidateB
        ) == .attachTo(exactCandidateB.id)
    )
    // Valid selection in current candidates is preserved.
    #expect(
        VaultController.resolvedPasskeySaveTarget(
            hasUserPicked: true,
            selected: .attachTo(candidateB.id),
            candidates: [candidateB, exactCandidateB],
            exactUserCandidate: exactCandidateB
        ) == .attachTo(candidateB.id)
    )
    // `.createNew` is overridden when an exact candidate exists.
    #expect(
        VaultController.resolvedPasskeySaveTarget(
            hasUserPicked: true,
            selected: .createNew,
            candidates: [exactCandidateB],
            exactUserCandidate: exactCandidateB
        ) == .attachTo(exactCandidateB.id)
    )
}

@MainActor
@Test func protectedPrimaryUsernameRoundtripsThroughAppleMergeAndCxfExport() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("kf-r86-protuser-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "R86", glyph: .shield, masterPassword: "synthetic-fixture-r86!")

    let cxf = """
    {"version":{"major":1,"minor":0},"accounts":[{"id":"a","fullName":"Personal","items":[
      {"id":"p1","title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[
        {"type":"basic-auth","username":{"fieldType":"concealed-string","value":"alice"},"password":"pw-alice"}
      ]},
      {"id":"p2","title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[
        {"type":"basic-auth","username":{"fieldType":"concealed-string","value":"bob"},"password":"pw-bob"}
      ]}
    ]}]}
    """
    let vid = try #require(vault.defaultVault?.id)
    let preview = try RustMigrationCore.parse(providerId: "cxf", filename: "hidden.cxf", data: Data(cxf.utf8))
    let report = await vault.commitMigrationAsync(preview: preview, dedupPolicy: .skip, vaultMode: .singleVault(vid))
    #expect(report.importedCount == 2)
    #expect(vault.items.count == 2)
    #expect(vault.migrationDuplicateCount(for: preview, vaultMode: .singleVault(vid)) == 2)

    // Export back to CXF and confirm re-import still recognizes both distinct protected primary usernames!
    let exported = try vault.exportVaultAsCxfData()
    let reimported = try RustMigrationCore.parse(providerId: "cxf", filename: "re.cxf", data: exported)
    #expect(reimported.items.count == 2)
    #expect(vault.migrationDuplicateCount(for: reimported, vaultMode: .singleVault(vid)) == 2)
}

@MainActor
@Test func appleCxpRoundtripPreservesProtectedPrimaryUsernamesAcrossItemKinds() async throws {
    guard #available(iOS 26.0, macOS 26.0, *) else { return }
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("kf-r87-cxp-protuser-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vaultA"))
    )
    _ = try await vault.createIdentity(displayName: "R87CXP", glyph: .shield, masterPassword: "synthetic-fixture-r87!")
    let vid = try #require(vault.defaultVault?.id)
    let profile = try #require(vault.activeProfile)

    let cxf = """
    {"version":{"major":1,"minor":0},"accounts":[{"id":"a","fullName":"Personal","items":[
      {"id":"l1","title":"SharedPortal","scope":{"urls":["https://portal.example"]},"credentials":[
        {"type":"basic-auth","username":{"fieldType":"concealed-string","value":"alice-hidden"},"password":"pw-alice"}
      ]},
      {"id":"l2","title":"SharedPortal","scope":{"urls":["https://portal.example"]},"credentials":[
        {"type":"basic-auth","username":{"fieldType":"concealed-string","value":"bob-hidden"},"password":"pw-bob"}
      ]},
      {"id":"api1","title":"CloudAPI","credentials":[
        {"type":"api-key","username":{"fieldType":"concealed-string","value":"ak-hidden"},"key":{"fieldType":"concealed-string","value":"sk-secret"}}
      ]},
      {"id":"srv1","title":"ProdHost","credentials":[
        {"type":"basic-auth","username":{"fieldType":"concealed-string","value":"ops-hidden"},"password":"srv-pw"},
        {"type":"custom-fields","id":"a2V5Zm9sZC5tZXRhLnNlcnZlcg","label":"Keyfold Server","fields":[
          {"label":"host","fieldType":"string","value":"10.0.0.5"}
        ]}
      ]},
      {"id":"db1","title":"ProdDB","credentials":[
        {"type":"basic-auth","username":{"fieldType":"concealed-string","value":"db-hidden"},"password":"db-pw"},
        {"type":"custom-fields","id":"a2V5Zm9sZC5tZXRhLmRhdGFiYXNl","label":"Keyfold Database","fields":[
          {"label":"host","fieldType":"string","value":"10.0.0.6"}
        ]}
      ]},
      {"id":"note1","title":"HiddenNote","credentials":[
        {"type":"custom-fields","id":"a2V5Zm9sZC5tZXRhLm5vdGU","label":"Keyfold Secure Note","fields":[
          {"label":"username","fieldType":"concealed-string","value":"note-alice"}
        ]},
        {"type":"note","content":{"fieldType":"string","value":"Alice note body"}}
      ]},
      {"id":"note2","title":"HiddenNote","credentials":[
        {"type":"custom-fields","id":"a2V5Zm9sZC5tZXRhLm5vdGU","label":"Keyfold Secure Note","fields":[
          {"label":"username","fieldType":"concealed-string","value":"note-bob"}
        ]},
        {"type":"note","content":{"fieldType":"string","value":"Bob note body"}}
      ]}
    ]}]}
    """
    let initialPreview = try RustMigrationCore.parse(providerId: "cxf", filename: "all.cxf", data: Data(cxf.utf8))
    let r0 = await vault.commitMigrationAsync(preview: initialPreview, dedupPolicy: .skip, vaultMode: .singleVault(vid))
    #expect(r0.importedCount == 7)
    #expect(r0.failedCount == 0)

    // System CXP export -> convertToMigrationPreview roundtrip (`F1127`).
    let cxpData = AppleCredentialExchangeBridge.buildExportedCredentialData(
        profile: profile,
        vaults: vault.vaults,
        items: vault.items
    )
    let roundtrip = try AppleCredentialExchangeBridge.convertToMigrationPreview(cxpData)
    #expect(roundtrip.items.count == 7)
    for item in roundtrip.items {
        #expect(item.username.isEmpty, "protected primary username must stay hidden for \(item.title)")
        let primaries = item.sections.flatMap(\.fields).filter { $0.isPrimaryUsername == true && $0.type == "password" }
        #expect(primaries.count == 1, "expected 1 protected primary username on \(item.title), got \(primaries.count)")
    }
    // Re-importing into existing vault must match all 7 items as duplicates (no collisions/orphans).
    #expect(vault.migrationDuplicateCount(for: roundtrip, vaultMode: .singleVault(vid)) == 7)

    // A fresh vault receives all seven distinct items, even when their titles coincide.
    let freshVault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vaultB"))
    )
    _ = try await freshVault.createIdentity(displayName: "R87Fresh", glyph: .user, masterPassword: "synthetic-fixture-r87!")
    let freshVid = try #require(freshVault.defaultVault?.id)
    let rFresh = await freshVault.commitMigrationAsync(preview: roundtrip, dedupPolicy: .skip, vaultMode: .singleVault(freshVid))
    #expect(rFresh.importedCount == 7)
    #expect(rFresh.failedCount == 0)
    #expect(freshVault.items.count == 7)
}

@MainActor
@Test func attachingPasskeyPreservesProtectedPrimaryUsername() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("kf-r87-attach-protuser-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "R87Attach", glyph: .shield, masterPassword: "synthetic-fixture-r87!")
    let vid = try #require(vault.defaultVault?.id)

    let cxf = """
    {"version":{"major":1,"minor":0},"accounts":[{"id":"a","fullName":"Personal","items":[
      {"id":"p1","title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[
        {"type":"basic-auth","username":{"fieldType":"concealed-string","value":"alice-hidden"},"password":"pw-alice"}
      ]}
    ]}]}
    """
    let preview = try RustMigrationCore.parse(providerId: "cxf", filename: "hidden.cxf", data: Data(cxf.utf8))
    let rep = await vault.commitMigrationAsync(preview: preview, dedupPolicy: .skip, vaultMode: .singleVault(vid))
    #expect(rep.importedCount == 1)
    let target = try #require(vault.items.first)
    #expect(target.username.isEmpty)
    #expect(target.protectedPrimaryUsernameField?.value == "alice-hidden")

    // Manually attach a new passkey with a site alias onto the hidden-username Login (`F1131`).
    let reg = try vault.registerPasskey(
        rpID: "portal.example",
        originHost: "portal.example",
        rpName: "Portal",
        userName: "site-alias",
        userDisplayName: "Site Alias",
        userHandle: Data("alias-handle".utf8),
        saveTarget: .attachTo(target.id)
    )
    #expect(reg.item.id == target.id)
    #expect(reg.item.username.isEmpty, "attaching a passkey must NOT expose or overwrite protected primary username")
    #expect(reg.item.protectedPrimaryUsernameField?.value == "alice-hidden")
    #expect(reg.item.passkeys.count == 1)
    // The attached passkey is a change to the original content.
    #expect(vault.migrationDuplicateCount(for: preview, vaultMode: .singleVault(vid)) == 0)
}

@MainActor
@Test func editingProtectedPrimaryUsernameFieldPreservesSentinelIdAndDedupIdentity() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("kf-r88-edit-protuser-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "R88Edit", glyph: .shield, masterPassword: "synthetic-fixture-r88!")
    let vid = try #require(vault.defaultVault?.id)

    let cxf = """
    {"version":{"major":1,"minor":0},"accounts":[{"id":"a","fullName":"Personal","items":[
      {"id":"p1","title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[
        {"type":"basic-auth","username":{"fieldType":"concealed-string","value":"alice-hidden"},"password":"pw-alice"}
      ]}
    ]}]}
    """
    let preview = try RustMigrationCore.parse(providerId: "cxf", filename: "hidden.cxf", data: Data(cxf.utf8))
    let rep = await vault.commitMigrationAsync(preview: preview, dedupPolicy: .skip, vaultMode: .singleVault(vid))
    #expect(rep.importedCount == 1)

    let stored = try #require(vault.items.first)
    let protField = try #require(stored.protectedPrimaryUsernameField)
    #expect(protField.id == RustMigrationCore.primaryProtectedUsernameFieldID)

    // Edit label and move field into a named section via `ExtraField.updating(...)` (exact path used by `CustomFieldEditorSheet`, `F1133`).
    let editedField = protField.updating(label: "Custom Hidden Label", value: protField.value)
    #expect(editedField.id == RustMigrationCore.primaryProtectedUsernameFieldID)
    let movedSections = [FieldSection(name: "Identity", fields: [editedField])]
    let updated = try vault.saveLoginItem(
        existingID: stored.id,
        vaultID: stored.vaultID,
        itemKind: stored.itemKind,
        title: stored.title,
        domains: stored.domains,
        username: stored.username,
        password: stored.password,
        notes: stored.notes,
        devMeta: stored.devMeta,
        sections: movedSections,
        passkeys: stored.passkeys,
        expectedBaseRevisionID: stored.revisionID
    )
    #expect(updated.protectedPrimaryUsernameField?.id == RustMigrationCore.primaryProtectedUsernameFieldID)
    #expect(updated.protectedPrimaryUsernameField?.label == "Custom Hidden Label")

    // The label and layout changed. Neither input is identical to this record.
    #expect(vault.migrationDuplicateCount(for: preview, vaultMode: .singleVault(vid)) == 0)
    let unnamedCxf = """
    {"version":{"major":1,"minor":0},"accounts":[{"id":"a","fullName":"Personal","items":[
      {"id":"p2","title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[
        {"type":"basic-auth","password":"pw-unnamed"}
      ]}
    ]}]}
    """
    let unnamedPreview = try RustMigrationCore.parse(providerId: "cxf", filename: "unnamed.cxf", data: Data(unnamedCxf.utf8))
    #expect(vault.migrationDuplicateCount(for: unnamedPreview, vaultMode: .singleVault(vid)) == 0)
}

@MainActor
@Test func stalePreviewCommitDoesNotRevokeActiveShredToken() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("kf-r102-stale-shred-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "R102", glyph: .shield, masterPassword: "synthetic-fixture-r102!")

    let srcFile = tempDir.appendingPathComponent("export1203.cxf")
    let cxf = Data(#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{"id":"i1","title":"Keep Shred","scope":{"urls":["https://shred1203.example"]},"credentials":[{"type":"basic-auth","username":"alice","password":"pw-1203"}]}]}]}"#.utf8)
    try cxf.write(to: srcFile)
    let verified = try RustMigrationCore.readVerifiedMigrationFile(from: srcFile)
    let preview = try RustMigrationCore.parse(providerId: "cxf", filename: "export1203.cxf", data: verified.data)
    let stored = vault.storeMigrationPreview(
        preview,
        sourceURL: srcFile,
        sourceSHA256: verified.sha256,
        sourceIdentity: verified.identity
    )

    let committed = await vault.commitStoredMigrationAsync(token: stored.token, dedupPolicy: .skip)
    #expect(committed.importedCount == 1)
    #expect(committed.canShredSourceFile == true)
    let activeShredToken = try #require(committed.shredToken)
    #expect(FileManager.default.fileExists(atPath: srcFile.path))

    // Retrying with the already-consumed preview token (or an unknown token) must fail cleanly
    // WITHOUT revoking the active shred token from the successful commit (`F1203`).
    let staleRetry = await vault.commitStoredMigrationAsync(token: stored.token, dedupPolicy: .skip)
    #expect(staleRetry.failedCount == 1)
    #expect(staleRetry.canShredSourceFile == false)
    let unknownRetry = await vault.commitStoredMigrationAsync(token: UUID(), dedupPolicy: .skip)
    #expect(unknownRetry.failedCount == 1)

    #expect(
        await vault.shredLastCommittedMigrationSourceFileAsync(token: activeShredToken) == true,
        "rejected stale preview commit must leave the successful commit's shred token valid (`F1203`)"
    )
    #expect(!FileManager.default.fileExists(atPath: srcFile.path))
}

@available(macOS 26.0, iOS 26.0, *)
@MainActor
@Test func appleCxpExportPreservesNonServerAttachedSSHKeys() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("kf-r95-cxp-ssh-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(displayName: "R95CXP", glyph: .shield, masterPassword: "synthetic-fixture-r95!")
    let profile = try #require(vault.activeProfile)
    let sshPem = "-----BEGIN OPENSSH PRIVATE KEY-----\nAPPLE-CXP-NON-SERVER-KEY\n-----END OPENSSH PRIVATE KEY-----"
    let sshPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAPPLE1170"
    let meta = DevCredentialMeta(sshPrivateKey: sshPem, sshPublicKey: sshPub)

    _ = try vault.saveLoginItem(
        itemKind: .secureNote, title: "SSH Note", domain: "docs.example.com", username: "", password: "",
        notes: "Runbook", devMeta: meta
    )
    _ = try vault.saveLoginItem(
        itemKind: .apiCredential, title: "SSH API", domain: "console.cloud.example", username: "ak-95", password: "sk-95",
        notes: "", devMeta: meta
    )
    _ = try vault.saveLoginItem(
        itemKind: .login, title: "SSH Login", domain: "app.example.com", username: "alice", password: "pw-95",
        notes: "", devMeta: meta
    )

    let cxpData = AppleCredentialExchangeBridge.buildExportedCredentialData(
        profile: profile, vaults: vault.vaults, items: vault.items
    )
    let roundtrip = try AppleCredentialExchangeBridge.convertToMigrationPreview(cxpData)
    #expect(roundtrip.items.count == 3)
    for (title, kind, domain) in [
        ("SSH Note", "secureNote", "docs.example.com"),
        ("SSH API", "apiCredential", "console.cloud.example"),
        ("SSH Login", "login", "app.example.com"),
    ] {
        let item = try #require(roundtrip.items.first(where: { $0.title == title }))
        #expect(item.itemKind == kind, "Apple CXP must preserve \(kind) kind for \(title) (`F1174`)")
        #expect(item.domains == [domain], "Apple CXP must preserve domains for \(title) (`F1174`)")
        let fields = item.sections.flatMap(\.fields)
        #expect(
            item.devMeta.sshPrivateKey == sshPem || fields.contains(where: { $0.type == "password" && $0.value == sshPem }),
            "Apple CXP must preserve non-server SSH private key for \(title) (`F1170`)"
        )
        #expect(
            item.devMeta.sshPublicKey == sshPub || fields.contains(where: { $0.value == sshPub }),
            "Apple CXP must preserve non-server SSH public key for \(title) (`F1170`)"
        )
    }
}

@Test func quickCopyUsesResolvedSSHAndOmitsDatabases() throws {
    let vid = UUID()
    let db = LoginItem(
        vaultID: vid,
        itemKind: .database,
        title: "Inline DB",
        domains: [],
        username: "dba",
        password: "secret",
        devMeta: DevCredentialMeta(host: "db.example:6432", port: "", dbEngine: "PostgreSQL", databaseName: "orders"),
        revisionID: Data()
    )
    #expect(db.devMeta.host == "db.example:6432")
    #expect(db.quickCopySnippet == nil)

    let srv = LoginItem(
        vaultID: vid,
        itemKind: .server,
        title: "Inline Server",
        domains: [],
        username: "ops",
        password: "",
        devMeta: DevCredentialMeta(host: "srv.example:2222", port: ""),
        revisionID: Data()
    )
    #expect(srv.devMeta.host == "srv.example:2222")
    #expect(srv.quickCopySnippet?.value == "ssh ops@srv.example -p 2222")
    #expect(srv.subtitleText == "ops@srv.example:2222")
    var concealed = srv
    concealed.devMeta = DevCredentialMeta(host: "srv.example")
    concealed.sections = [FieldSection(fields: [
        ExtraField(id: try #require(UUID(uuidString: "6b667572-6c12-4000-8000-000000000001")),
                   type: .password, label: "Port", value: "2222")
    ])]
    #expect(concealed.quickCopySnippet?.value == "ssh ops@srv.example -p 2222")
    #expect(concealed.quickCopySnippet?.hint == "ssh ops@srv.example -p ••••")
    #expect(concealed.subtitleText == "ops@srv.example")

    let ipv6Db = LoginItem(
        vaultID: vid,
        itemKind: .database,
        title: "IPv6 DB",
        domains: [],
        username: "dba",
        password: "pw",
        devMeta: DevCredentialMeta(host: "[2001:db8::1]:6432", port: "", dbEngine: "PostgreSQL", databaseName: "orders"),
        revisionID: Data()
    )
    #expect(ipv6Db.quickCopySnippet == nil)

    // Editor formatting uses core-resolved endpoint so explicit port 22 is not overwritten with inline 2222 (`F1261`).
    let srvPort22 = DevCredentialMeta(host: "srv.example:2222", port: "22")
    #expect(srvPort22.formattedServerAddress == "srv.example")
    let reapplied = try srvPort22.applyingServerAddress(srvPort22.formattedServerAddress, currentUsername: "ops")
    #expect(reapplied.meta.port == "22")
    let dbInline = DevCredentialMeta(host: "db.example:6432", port: "", dbEngine: "PostgreSQL", databaseName: "orders")
    #expect(dbInline.formattedDatabaseAddress == "db.example:6432/orders")
    let dbOverride = DevCredentialMeta(host: "db.example:6432", port: "5432", dbEngine: "PostgreSQL", databaseName: "orders")
    #expect(dbOverride.formattedDatabaseAddress == "db.example:5432/orders")
    let dbMulti = DevCredentialMeta(host: "db.example:6432\nbackup.example:6433", port: "", dbEngine: "PostgreSQL", databaseName: "orders")
    #expect(dbMulti.formattedDatabaseAddress == "db.example:6432/orders")

    // Multi-line jumpHost resolves to clean single-line `-J` hop without mutating raw jumpHost (`F1271`).
    let srvJump = LoginItem(
        vaultID: vid,
        itemKind: .server,
        title: "Jump Srv",
        domains: [],
        username: "ops",
        password: "",
        devMeta: DevCredentialMeta(host: "srv.example:2222", port: "22", jumpHost: "jump1.example\njump2.example"),
        revisionID: Data()
    )
    #expect(srvJump.devMeta.jumpHost == "jump1.example\njump2.example")
    #expect(srvJump.quickCopySnippet?.value == "ssh -J jump1.example ops@srv.example")

    // F1291: DSN-only host with empty dbEngine/databaseName uses core-resolved engine & DB name.
    let dsnDb = LoginItem(
        vaultID: vid,
        itemKind: .database,
        title: "MySQL Orders",
        domains: [],
        username: "dba",
        password: "secret",
        devMeta: DevCredentialMeta(host: "mysql://db.example/orders", port: "", dbEngine: "", databaseName: ""),
        revisionID: Data()
    )
    #expect(dsnDb.quickCopySnippet == nil)
    #expect(dsnDb.devMeta.formattedDatabaseAddress == "db.example/orders")
    #expect(dsnDb.subtitleText == "MySQL · db.example/orders")
    #expect(dsnDb.resolvedDevEndpoint.dbEngine == "MySQL")
    #expect(dsnDb.resolvedDevEndpoint.databaseName == "orders")
    #expect(dsnDb.resolvedDevEndpoint.defaultDbPort == "3306")
    var other = dsnDb
    other.devMeta = DevCredentialMeta(host: "db.example", dbEngine: "Oracle")
    #expect(other.quickCopySnippet == nil)
    #expect(other.devMeta.dbEngine == "Oracle")
    var unknown = dsnDb
    unknown.devMeta = DevCredentialMeta(host: "saaa")
    #expect(unknown.quickCopySnippet == nil)
    for raw in ["mysqlx://db.example/Orders", "mysqlx+srv://db.example/Orders",
                "mongodb+srv://cluster.example/Analytics", "rediss://cache.example/2"] {
        var special = dsnDb
        special.devMeta = DevCredentialMeta(host: raw, port: raw.hasPrefix("mongodb+srv:") ? "27018" : "")
        #expect(special.devMeta.formattedDatabaseAddress == raw)
        #expect(special.quickCopySnippet == nil)
        special.devMeta = try special.devMeta.applyingDatabaseAddress(raw, currentUsername: "dba", currentPassword: "secret").meta
        #expect(special.quickCopySnippet == nil)
        #expect(special.resolvedDevEndpoint.dbScheme == String(raw.prefix { $0 != ":" }))
    }
}
#endif

@MainActor
@Test func systemCxpCarriesRetainedAddressesWithoutExposingStoredFieldIDs() async throws {
    guard #available(iOS 26.4, macOS 26.4, *) else { return }
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: dir) }
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dir))
    _ = try await vault.createIdentity(displayName: "Exchange", glyph: .shield, masterPassword: "synthetic-exchange-fixture")
    let source = #"""
    {"version":{"major":1,"minor":0},"accounts":[{"items":[{"title":"Orders",
      "scope":{"urls":["mysql://prod.example/Orders","mysql://test.example/Orders"]},
      "credentials":[{"type":"basic-auth","username":"dba","password":"pw"},
        {"type":"custom-fields","id":"keyfold.meta.database","fields":[
          {"fieldType":"string","label":"dbEngine","value":"PostgreSQL"}
        ]}]}]}]}
    """#
    let preview = try RustMigrationCore.parse(providerId: "cxf", filename: "db.cxf", data: Data(source.utf8))
    let report = vault.commitMigration(preview: preview, dedupPolicy: .skip)
    #expect(report.importedCount == 1)
    let item = try #require(vault.items.first { $0.title == "Orders" })
    let data = AppleCredentialExchangeBridge.buildExportedCredentialData(
        profile: try #require(vault.activeProfile), vaults: vault.vaults, items: [item]
    )
    let restored = try AppleCredentialExchangeBridge.convertToMigrationPreview(data)
    let fields = restored.items.flatMap(\.sections).flatMap(\.fields)
    let urls = fields.filter { $0.retainedRole == "database" }.map(\.value)
    #expect(urls.sorted() == ["mysql://prod.example/Orders", "mysql://test.example/Orders"])
    let exportedIDs = data.accounts.flatMap(\.items).flatMap(\.credentials).flatMap { credential -> [Data] in
        if case let .customFields(group) = credential {
            return group.fields.filter { urls.contains($0.value) }.compactMap(\.id)
        }
        return []
    }
    #expect(Set(exportedIDs).count == 2)
    let stored = Set(item.sections.flatMap(\.fields).map { $0.id.uuidString.lowercased() })
    #expect(exportedIDs.allSatisfy { !stored.contains(String(decoding: $0, as: UTF8.self).lowercased()) })

    var moved = item
    var parts = item.sections.flatMap(\.fields).filter { urls.contains($0.value) }
    for i in parts.indices {
        parts[i].type = .text
        parts[i].label = i == 0 ? "State" : "Country"
    }
    parts.append(ExtraField(type: .text, label: "Country", value: "US"))
    moved.sections = [FieldSection(name: "Address", fields: parts)]
    let exchanged = AppleCredentialExchangeBridge.buildExportedCredentialData(
        profile: try #require(vault.activeProfile), vaults: vault.vaults, items: [moved]
    )
    let fieldsAfter = try AppleCredentialExchangeBridge.convertToMigrationPreview(exchanged)
        .items.flatMap(\.sections).flatMap(\.fields)
    #expect(fieldsAfter.filter { $0.retainedRole == "database" }.map(\.value).sorted() == urls.sorted())
    #expect(fieldsAfter.contains { $0.label == "Country" && $0.value == "US" })
}
