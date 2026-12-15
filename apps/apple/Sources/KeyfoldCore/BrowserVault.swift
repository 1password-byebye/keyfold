#if os(macOS)
import Foundation

extension VaultController {
    // Called only after a successful, desktop-approved connection.
    func browserRequest(_ request: BrowserJSON) throws -> BrowserJSON {
        guard isUnlocked, let profile = activeProfile else { throw BrowserError.vault_locked }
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
                "activeIdentityId": profile.id.uuidString,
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
        case "check_capture":
            guard !username.isEmpty, !request.string("password").isEmpty else { return ["action": "ignore"] }
            guard let item = accounts(forDomain: domain).first(where: { $0.username == username })
            else { return ["action": "new", "domain": domain] }
            if item.password == request.string("password") { return ["action": "unchanged"] }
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
                    $0.username == username && (kind == .login || $0.title == request.string("title")) }) {
                    throw BrowserError.duplicate
                }
            }
            if request["capture"] as? Bool == true, let old {
                guard old.itemKind == .login, old.username == username, old.matchesDomain(domain) else {
                    throw BrowserError.domain_mismatch_blocked
                }
                // Preserve existing multi-domain list when updating password on a matched subdomain/domain
                reqDomains = old.domains
            }
            let metaData = try JSONSerialization.data(withJSONObject: request["devMeta"] as? [String: String] ?? [:])
            let meta = try JSONDecoder().decode(DevCredentialMeta.self, from: metaData)
            var sections = old?.sections ?? []
            let otp = request.string("totpSecret")
            if !otp.isEmpty {
                guard let parsed = OTPAuthParser.parse(otp) else { throw BrowserError.save_failed }
                if let i = sections.firstIndex(where: { $0.fields.contains(where: { $0.type == .otp }) }),
                   let j = sections[i].fields.firstIndex(where: { $0.type == .otp }) {
                    sections[i].fields[j].value = parsed.secret
                } else {
                    sections.append(FieldSection(fields: [ExtraField(type: .otp, label: "OTP", value: parsed.secret)]))
                }
            }
            let targetVaultID = UUID(uuidString: request.string("vaultId")) ?? old?.vaultID
            let saved = try saveLoginItem(existingID: old?.id, vaultID: targetVaultID, itemKind: kind, title: request.string("title"),
                domains: reqDomains, username: username, password: request.string("password"),
                notes: request["notes"] as? String ?? old?.notes ?? "", devMeta: meta, sections: sections)
            return ["saved": true, "item": saved.browserSummary(vault: vault(for: saved.vaultID))]
        case "generate_password":
            let length = min(64, max(12, request["length"] as? Int ?? 22))
            let count = min(8, max(4, request["wordCount"] as? Int ?? 4))
            let password = try request.string("mode") == "passphrase"
                ? RustCryptoCore.generatePassphrase(wordCount: count)
                : RustCryptoCore.generatePassword(length: length, includeSymbols: request["includeSymbols"] as? Bool ?? true)
            return ["password": password]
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
        } else if !detail && !codeOnly {
            throw BrowserError.missing_purpose
        }
        let fields = codeOnly ? [] : (request["fields"] as? [String] ?? [])
        var result: BrowserJSON = [:]
        if detail {
            result = browserSummary(vault: vault)
            result["notes"] = notes
            result["devMeta"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(devMeta))
        }
        if detail || fields.contains("username") { result["username"] = username }
        if detail || fields.contains("password") { result["password"] = password }
        if detail || codeOnly || fields.contains("totpCode") {
            result["totpCode"] = NSNull()
            if let field = primaryOTPField, let config = OTPAuthParser.parse(field.value),
               let code = try? RustCryptoCore.computeTotp(base32Secret: config.secret, period: config.period,
                                                          useSha256: config.useSha256) {
                result["totpCode"] = code.digits
                if expected == nil { result["totpRemaining"] = code.remainingSeconds }
            }
        }
        guard !result.isEmpty else { throw BrowserError.missing_fields }
        return result
    }
}
#endif
