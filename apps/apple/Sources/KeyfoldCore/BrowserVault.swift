#if os(macOS)
import Foundation

extension VaultController {
    // Called only after a successful, desktop-approved connection.
    func browserRequest(_ request: BrowserJSON) throws -> BrowserJSON {
        guard isUnlocked, let profile = activeProfile else { throw BrowserError.vault_locked }
        // Always allow locking the vault & zeroizing RAM secrets even when LAN/shared storage is
        // temporarily incomplete (e.g. a child revision arrived before its parent, `F375`).
        if request.string("op") == "lock" {
            lockCurrentSession()
            return ["locked": true]
        }
        try syncFromSharedStorageIfChangedStrict()
        let domain = request.string("domain").lowercased()
        let username = request.string("username")
        let kind = VaultItemKind(rawValue: request.string("itemKind"))
        switch request.string("op") {
        case "status":
            let vaultList: [BrowserJSON] = vaults.map { v in
                [
                    "id": v.id.uuidString,
                    "name": v.name,
                    "icon": v.icon.rawValue,
                    "color": v.color.rawValue,
                    "isDefault": v.isDefault,
                    "itemCount": itemCount(inVault: v.id)
                ]
            }
            return [
                "locked": false,
                "desktopBridge": true,
                "supportsEndpointAddressEdit": true,
                "autoLockMinutes": autoLockMinutes,
                "activeIdentityId": profile.id.uuidString,
                "sessionToken": unlockSessionID.uuidString,
                "identityName": profile.displayName,
                "itemCount": items.count,
                "defaultVaultId": defaultVault?.id.uuidString ?? "",
                "vaults": vaultList
            ]
        case "create_vault":
            let name = request.string("name")
            let icon = VaultIcon(rawValue: request.string("icon")) ?? .lock
            let color = VaultColor(rawValue: request.string("color")) ?? .indigo
            let notes = request.string("notes")
            let makeDefault = request["isDefault"] as? Bool ?? false
            let created = try createVault(name: name, icon: icon, color: color, notes: notes, markAsDefault: makeDefault)
            return [
                "created": true,
                "vault": [
                    "id": created.id.uuidString,
                    "name": created.name,
                    "icon": created.icon.rawValue,
                    "color": created.color.rawValue,
                    "isDefault": created.isDefault,
                    "itemCount": 0
                ]
            ]
        case "lock":
            lockCurrentSession()
            return ["locked": true]
        case "query_domain":
            guard DomainDirectory.isValidNormalizedHost(domain)
            else { throw BrowserError.invalid_domain }
            let accounts = accounts(forDomain: domain).enumerated().map { index, item in
                item.browserSummary(isDefault: index == 0, vault: vault(for: item.vaultID))
            }
            return ["domain": domain, "accounts": accounts]
        case "list_items":
            let vaultFilterID = UUID(uuidString: request.string("vaultId"))
            let results = platformGroups(matching: request.string("query"), kindFilter: kind, vaultID: vaultFilterID)
                .flatMap(\.accounts).map { $0.browserSummary(vault: vault(for: $0.vaultID)) }
            return ["items": results]
        case "get_credentials":
            guard let item = items.first(where: { $0.id.uuidString == request.string("itemId") })
            else { throw BrowserError.item_not_found }
            let data = try item.browserFields(request, vault: vault(for: item.vaultID))
            if request.string("purpose") != "otp" { markAccountUsed(item.id) }
            return data
        case "preview_otp":
            guard let parsed = OTPAuthParser.parseSingleImport(request.string("raw")),
                  let code = try? RustCryptoCore.computeTotp(base32Secret: parsed.storedValue)
            else { return ["valid": false] }
            return ["valid": true, "digits": code.digits, "remaining": code.remainingSeconds,
                    "issuer": parsed.issuer ?? "", "account": parsed.account ?? ""]
        case "check_capture":
            let submitted = request.string("password")
            guard !username.isEmpty, !submitted.isEmpty else { return ["action": "ignore"] }
            let candidates = accounts(forDomain: domain).filter { sameUserExactly($0.username, username) }
            let ranked = candidates.map { ($0, RustCryptoCore.passwordCaptureRank($0.password, submitted: submitted)) }
            guard let item = ranked.max(by: { $0.1 < $1.1 })?.0 else { return ["action": "new", "domain": domain] }
            if item.password.utf8.elementsEqual(submitted.utf8) { return ["action": "unchanged"] }
            return ["action": "update", "existingId": item.id.uuidString, "title": item.title, "domain": domain]
        case "save_item":
            guard let kind else { throw BrowserError.save_failed }
            let old = items.first { $0.id.uuidString == request.string("existingId") }
            if !request.string("existingId").isEmpty && old == nil { throw BrowserError.item_not_found }
            var reqDomains: [String] = (request["domains"] as? [String])?.filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty } ?? []
            if reqDomains.isEmpty && !domain.isEmpty {
                reqDomains = [domain]
            }
            let primaryReqDomain = DomainDirectory.normalizeDomainsLossy(reqDomains).first ?? domain
            if let target = request["migrationTarget"] as? String {
                guard target == profile.id.uuidString, old == nil else { throw BrowserError.identity_changed }
                if items.contains(where: { $0.itemKind == kind && $0.domain == primaryReqDomain &&
                    sameUserExactly($0.username, username) && (kind == .login || $0.title == request.string("title")) }) {
                    throw BrowserError.duplicate
                }
            }
            if request["capture"] as? Bool == true, let old {
                guard old.itemKind == .login, sameUserExactly(old.username, username), old.matchesDomain(domain) else {
                    throw BrowserError.domain_mismatch_blocked
                }
                // Preserve existing multi-domain list when updating password on a matched subdomain/domain
                reqDomains = old.domains
            }
            let metaData = try JSONSerialization.data(withJSONObject: request["devMeta"] as? [String: String] ?? [:])
            var meta = try JSONDecoder().decode(DevCredentialMeta.self, from: metaData)
            var resolvedUser = (request["username"] as? String) ?? (kind == .secureNote ? old?.username ?? "" : "")
            var resolvedPass = (request["password"] as? String) ?? (kind == .secureNote ? old?.password ?? "" : "")
            if kind == .database, let address = (request["devMeta"] as? [String: String])?["dbEditorAddress"] {
                var previous = (old?.itemKind == .database ? old?.devMeta : nil) ?? meta
                previous.sslMode = meta.sslMode
                (meta, resolvedUser, resolvedPass) = try previous.applyingDatabaseAddress(
                    address, selectedEngine: meta.dbEngine, currentUsername: resolvedUser, currentPassword: resolvedPass,
                    sections: old?.sections ?? []
                )
            }
            var sections = old?.sections ?? []
            let otp = request.string("totpSecret")
            if !otp.isEmpty {
                guard let parsed = OTPAuthParser.parseSingleImport(otp) else { throw BrowserError.save_failed }
                if let i = sections.firstIndex(where: { $0.fields.contains(where: { $0.type == .otp }) }),
                   let j = sections[i].fields.firstIndex(where: { $0.type == .otp }) {
                    sections[i].fields[j].value = parsed.storedValue
                } else {
                    sections.append(FieldSection(fields: [ExtraField(type: .otp, label: "OTP", value: parsed.storedValue)]))
                }
            }
            let targetVaultID = UUID(uuidString: request.string("vaultId")) ?? old?.vaultID
            if kind == .server, let address = (request["devMeta"] as? [String: String])?["serverEditorAddress"] {
                let previous = (old?.itemKind == .server ? old?.devMeta : nil) ?? meta
                let parsed = try previous.applyingServerAddress(address, currentUsername: resolvedUser, sections: sections)
                meta.host = parsed.meta.host
                meta.port = parsed.meta.port
                resolvedUser = parsed.username
            }
            let saved = try saveLoginItem(existingID: old?.id, vaultID: targetVaultID, itemKind: kind, title: request.string("title"),
                domains: reqDomains, username: resolvedUser, password: resolvedPass,
                notes: request["notes"] as? String ?? old?.notes ?? "", devMeta: meta, sections: sections)
            return ["saved": true, "item": saved.browserSummary(vault: vault(for: saved.vaultID))]
        case "generate_password":
            let length = min(64, max(12, request["length"] as? Int ?? 22))
            let count = min(8, max(4, request["wordCount"] as? Int ?? 4))
            let password = try request.string("mode") == "passphrase"
                ? RustCryptoCore.generatePassphrase(wordCount: count)
                : RustCryptoCore.generatePassword(length: length, includeSymbols: request["includeSymbols"] as? Bool ?? true)
            return ["password": password]
        case "passkey_query":
            // Pass raw originHost & rpId directly into Rust core BEFORE any Unicode lowercasing (`F902`).
            let originHost = request.string("originHost").trimmingCharacters(in: .whitespacesAndNewlines)
            let reqRp = request.string("rpId").trimmingCharacters(in: .whitespacesAndNewlines)
            let rpIdRaw = reqRp.isEmpty ? originHost : reqRp
            guard !originHost.isEmpty,
                  let validatedRpId = try? RustCryptoCore.passkeyValidateRpID(rpIdRaw, originHost: originHost) else {
                throw BrowserError.domain_mismatch_blocked
            }
            let allowedList = (request["allowedCredentialIds"] as? [String] ?? [])
                .compactMap { Data(base64URLFlexible: $0) }
            let matches = matchingPasskeys(forRpID: validatedRpId, allowedCredentialIDs: allowedList)
            let passkeysOut: [BrowserJSON] = matches.map { pair in
                [
                    "itemId": pair.item.id.uuidString,
                    "title": pair.item.title,
                    "credentialId": pair.passkey.credentialId,
                    "rpId": pair.passkey.rpId,
                    "userName": pair.passkey.userName,
                    "userDisplayName": pair.passkey.userDisplayName,
                    "userHandle": pair.passkey.userHandle,
                ]
            }
            return ["rpId": validatedRpId, "passkeys": passkeysOut]
        case "passkey_create":
            let expectedSession = request.string("expectedSessionToken").trimmingCharacters(in: .whitespacesAndNewlines)
            if !expectedSession.isEmpty && expectedSession != unlockSessionID.uuidString {
                throw BrowserError.vault_locked
            }
            let originHost = request.string("originHost").trimmingCharacters(in: .whitespacesAndNewlines)
            let reqRp = request.string("rpId").trimmingCharacters(in: .whitespacesAndNewlines)
            let rpIdRaw = reqRp.isEmpty ? originHost : reqRp
            let rawOrigin: String?
            if let originVal = request["origin"], !(originVal is NSNull) {
                guard let str = originVal as? String,
                      !str.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                    throw BrowserError.domain_mismatch_blocked
                }
                rawOrigin = str
            } else {
                rawOrigin = nil
            }
            let validatedRpId: String
            let validatedOrigin: String?
            if let rawOrigin {
                guard !originHost.isEmpty,
                      let checked = try? RustCryptoCore.passkeyValidateWebOrigin(
                          rawOrigin,
                          originHost: originHost,
                          rpID: rpIdRaw
                      ) else {
                    throw BrowserError.domain_mismatch_blocked
                }
                validatedRpId = checked.rpID
                validatedOrigin = checked.origin
            } else {
                guard !originHost.isEmpty,
                      let checkedRp = try? RustCryptoCore.passkeyValidateRpID(rpIdRaw, originHost: originHost) else {
                    throw BrowserError.domain_mismatch_blocked
                }
                validatedRpId = checkedRp
                validatedOrigin = nil
            }
            let userHandle = Data(base64URLFlexible: request.string("userHandle")) ?? Data()
            let attachID = UUID(uuidString: request.string("attachToItemId"))
            let excludedIDs: [Data] = (request["excludeCredentialIds"] as? [String] ?? [])
                .compactMap { Data(base64URLFlexible: $0) }
                .filter { !$0.isEmpty }
            let result = try registerPasskey(
                rpID: validatedRpId,
                originHost: originHost,
                origin: validatedOrigin,
                rpName: request.string("rpName"),
                userName: request.string("userName"),
                userDisplayName: request.string("userDisplayName"),
                userHandle: userHandle,
                attachToItemID: attachID,
                excludedCredentialIDs: excludedIDs
            )
            return [
                "itemId": result.item.id.uuidString,
                "rpId": result.passkey.rpId,
                "credentialId": result.created.credentialID.base64URLEncodedString(),
                "authenticatorData": result.created.authenticatorData.base64URLEncodedString(),
                "attestationObject": result.created.attestationObject.base64URLEncodedString(),
                "publicKeySpki": result.created.publicKeySpkiDer.base64URLEncodedString(),
                "coseAlgorithm": -7,
            ]
        case "passkey_assert":
            let expectedSession = request.string("expectedSessionToken").trimmingCharacters(in: .whitespacesAndNewlines)
            if !expectedSession.isEmpty && expectedSession != unlockSessionID.uuidString {
                throw BrowserError.vault_locked
            }
            let originHost = request.string("originHost").trimmingCharacters(in: .whitespacesAndNewlines)
            let reqRp = request.string("rpId").trimmingCharacters(in: .whitespacesAndNewlines)
            let rpIdRaw = reqRp.isEmpty ? originHost : reqRp
            guard !originHost.isEmpty,
                  let validatedRpId = try? RustCryptoCore.passkeyValidateRpID(rpIdRaw, originHost: originHost) else {
                throw BrowserError.domain_mismatch_blocked
            }
            guard let itemUUID = UUID(uuidString: request.string("itemId")),
                  let clientDataHash = Data(base64URLFlexible: request.string("clientDataHash")),
                  clientDataHash.count == 32 else {
                throw BrowserError.item_not_found
            }
            let signed = try signPasskeyAssertion(
                itemID: itemUUID,
                credentialID: request.string("credentialId"),
                rpID: validatedRpId,
                originHost: originHost,
                clientDataHash: clientDataHash
            )
            return [
                "rpId": signed.passkey.rpId,
                "credentialId": signed.passkey.credentialId,
                "userHandle": signed.passkey.userHandle,
                "authenticatorData": signed.assertion.authenticatorData.base64URLEncodedString(),
                "signature": signed.assertion.signatureDer.base64URLEncodedString(),
            ]
        default:
            throw BrowserError.unknown_op
        }
    }
}

private extension LoginItem {
    func browserSummary(isDefault: Bool = false, vault: VaultRecord? = nil) -> BrowserJSON {
        [
            "id": id.uuidString,
            "vaultId": vaultID.uuidString,
            "vaultName": vault?.name ?? "",
            "vaultColor": vault?.color.rawValue ?? VaultColor.indigo.rawValue,
            "itemKind": itemKind.rawValue,
            "title": title,
            "domain": domain,
            "domains": domains,
            "username": username,
            "subtitle": subtitleText,
            "hasTotp": primaryOTPField != nil,
            "hasPassword": !password.isEmpty,
            "hasProtectedPrimaryUsername": protectedPrimaryUsernameField != nil,
            "hasPasskey": hasPasskeys,
            "passkeyCount": passkeys.count,
            "isDefault": isDefault,
            "updatedAtMs": Int64(updatedAt.timeIntervalSince1970 * 1000)
        ]
    }

    func browserFields(_ request: BrowserJSON, vault: VaultRecord? = nil) throws -> BrowserJSON {
        let expected = request["expectedDomain"] as? String
        let detail = expected == nil && request.string("purpose") == "detail"
        let codeOnly = expected == nil && request.string("purpose") == "otp"
        if let expected {
            guard itemKind == .login, !expected.isEmpty, matchesDomain(expected) else { throw BrowserError.domain_mismatch_blocked }
        } else if request.string("purpose") == "ssh" {
            guard itemKind == .server, let snippet = quickCopySnippet else { throw BrowserError.missing_fields }
            return ["sshCommand": snippet.value]
        } else if !detail && !codeOnly {
            throw BrowserError.missing_purpose
        }
        let fields = codeOnly ? [] : (request["fields"] as? [String] ?? [])
        var result: BrowserJSON = [:]
        if detail {
            result = browserSummary(vault: vault)
            result["notes"] = notes
            result["devMeta"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(devMeta))
            if itemKind == .server || itemKind == .database {
                let ep = resolvedDevEndpoint
                let ssh = sshConnection
                result["resolvedEndpoint"] = [
                    "host": ep.host,
                    "uriHost": ep.uriHost,
                    "port": itemKind == .server ? ep.serverPort : ep.port,
                    "jumpHost": ep.jumpHost,
                    "sshHint": ssh?.hint ?? "",
                    "sshDisplayPort": ssh?.displayPort ?? "",
                    "dbDisplayPort": ep.dbDisplayPort,
                    "dbEngine": ep.dbEngine,
                    "databaseName": ep.databaseName,
                    "dbUriPath": ep.dbUriPath,
                    "defaultDbPort": ep.defaultDbPort,
                    "dbScheme": ep.dbScheme,
                    "dbAuthority": ep.dbAuthority,
                    "dbHostPrefix": ep.dbHostPrefix,
                ]
            }
        }
        if detail || fields.contains("username") { result["username"] = username }
        if detail || fields.contains("password") { result["password"] = password }
        if detail || codeOnly || fields.contains("totpCode") {
            result["totpCode"] = NSNull()
            // Pass the full OTPAuth URI directly to Rust so 8-digit & custom-period codes are preserved (`F291`).
            if let field = primaryOTPField {
                let rawOtp = field.value.trimmingCharacters(in: .whitespacesAndNewlines)
                let code = (try? RustCryptoCore.computeTotp(base32Secret: rawOtp))
                    ?? OTPAuthParser.parse(rawOtp).flatMap { config in
                        try? RustCryptoCore.computeTotp(
                            base32Secret: config.secret,
                            period: config.period,
                            useSha256: config.useSha256
                        )
                    }
                if let code {
                    result["totpCode"] = code.digits
                    if expected == nil { result["totpRemaining"] = code.remainingSeconds }
                }
            }
        }
        guard !result.isEmpty else { throw BrowserError.missing_fields }
        return result
    }
}
#endif
