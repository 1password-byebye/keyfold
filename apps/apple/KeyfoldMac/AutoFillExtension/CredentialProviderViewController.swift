import AppKit
import AuthenticationServices
import KeyfoldCore
import KeyfoldUI
import SwiftUI

/// macOS AutoFill Credential Provider Extension (`app.keyfold.autofill`).
/// Runs sandboxed inside macOS System AutoFill (Safari & native apps) and unlocks
/// shared App Group `.kfobj` ciphertext via Touch ID / system password or Master Password.
@MainActor
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let vault = VaultController()
    private var hostingController: NSHostingController<AutoFillProviderView>?

    override func loadView() {
        self.view = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 500))
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let domains = AutoFillIdentitySync.normalizeDomains(from: serviceIdentifiers)
        presentAutoFillUI(mode: .credentialList(domains: domains))
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        let domains = AutoFillIdentitySync.normalizeDomains(from: serviceIdentifiers)
        presentAutoFillUI(mode: .passkeyCredentialList(
            domains: domains,
            rpID: requestParameters.relyingPartyIdentifier,
            clientDataHash: requestParameters.clientDataHash,
            allowedCredentials: requestParameters.allowedCredentials
        ))
    }

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        // Security invariant: NEVER release secrets or passkey assertions without interactive authentication.
        extensionContext.cancelRequest(withError: NSError(
            domain: ASExtensionErrorDomain,
            code: ASExtensionError.userInteractionRequired.rawValue
        ))
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        let identity = credentialRequest.credentialIdentity
        let ref = AutoFillRecordRef.parse(identity.recordIdentifier)
        let domains = AutoFillIdentitySync.normalizeDomains(from: [identity.serviceIdentifier])

        switch credentialRequest.type {
        case .oneTimeCode:
            presentAutoFillUI(mode: .provideOneTimeCode(recordRef: ref, domains: domains))
        case .passkeyAssertion:
            guard let passkeyReq = credentialRequest as? ASPasskeyCredentialRequest,
                  let pkIdentity = passkeyReq.credentialIdentity as? ASPasskeyCredentialIdentity else {
                extensionContext.cancelRequest(withError: NSError(
                    domain: ASExtensionErrorDomain,
                    code: ASExtensionError.credentialIdentityNotFound.rawValue
                ))
                return
            }
            presentAutoFillUI(mode: .providePasskeyAssertion(
                recordRef: ref,
                rpID: pkIdentity.relyingPartyIdentifier,
                credentialID: pkIdentity.credentialID,
                clientDataHash: passkeyReq.clientDataHash
            ))
        default:
            presentAutoFillUI(mode: .providePassword(recordRef: ref, domains: domains))
        }
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        guard let passkeyReq = registrationRequest as? ASPasskeyCredentialRequest,
              let pkIdentity = passkeyReq.credentialIdentity as? ASPasskeyCredentialIdentity else {
            extensionContext.cancelRequest(withError: NSError(
                domain: ASExtensionErrorDomain,
                code: ASExtensionError.failed.rawValue
            ))
            return
        }
        // Keyfold generates ES256 (COSE -7) passkeys; reject early if RP does not accept ES256.
        let algs = passkeyReq.supportedAlgorithms
        if !algs.isEmpty && !algs.contains(.ES256) {
            extensionContext.cancelRequest(withError: NSError(
                domain: ASExtensionErrorDomain,
                code: ASExtensionError.failed.rawValue
            ))
            return
        }
        var excludedIDs: [Data] = []
        if #available(macOS 15.0, *) {
            excludedIDs = (passkeyReq.excludedCredentials ?? []).map(\.credentialID)
        }
        presentAutoFillUI(mode: .registerPasskey(
            rpID: pkIdentity.relyingPartyIdentifier,
            userName: pkIdentity.userName,
            userHandle: pkIdentity.userHandle,
            clientDataHash: passkeyReq.clientDataHash,
            excludedCredentialIDs: excludedIDs
        ))
    }

    private func presentAutoFillUI(mode: AutoFillRequestMode) {
        vault.reloadProfilesFromStorage()
        hostingController?.view.removeFromSuperview()
        hostingController?.removeFromParent()

        let rootView = AutoFillProviderView(
            vault: vault,
            mode: mode,
            onCancel: { [weak self] in
                self?.extensionContext.cancelRequest(withError: NSError(
                    domain: ASExtensionErrorDomain,
                    code: ASExtensionError.userCanceled.rawValue
                ))
            },
            onSelectPassword: { [weak self] user, password in
                let cred = ASPasswordCredential(user: user, password: password)
                self?.extensionContext.completeRequest(withSelectedCredential: cred, completionHandler: nil)
            },
            onSelectOneTimeCode: { [weak self] code in
                let cred = ASOneTimeCodeCredential(code: code)
                self?.extensionContext.completeOneTimeCodeRequest(using: cred, completionHandler: nil)
            },
            onSelectTextToInsert: { _ in },
            onCompletePasskeyAssertion: { [weak self] payload in
                let cred = ASPasskeyAssertionCredential(
                    userHandle: payload.userHandle,
                    relyingParty: payload.relyingParty,
                    signature: payload.signature,
                    clientDataHash: payload.clientDataHash,
                    authenticatorData: payload.authenticatorData,
                    credentialID: payload.credentialID
                )
                self?.extensionContext.completeAssertionRequest(using: cred, completionHandler: nil)
            },
            onCompletePasskeyRegistration: { [weak self] payload in
                let cred = ASPasskeyRegistrationCredential(
                    relyingParty: payload.relyingParty,
                    clientDataHash: payload.clientDataHash,
                    credentialID: payload.credentialID,
                    attestationObject: payload.attestationObject
                )
                self?.extensionContext.completeRegistrationRequest(using: cred, completionHandler: nil)
            },
            onMatchedExcludedCredential: { [weak self] in
                let code: Int
                if #available(macOS 15.0, *) {
                    code = ASExtensionError.matchedExcludedCredential.rawValue
                } else {
                    code = ASExtensionError.failed.rawValue
                }
                self?.extensionContext.cancelRequest(withError: NSError(
                    domain: ASExtensionErrorDomain,
                    code: code
                ))
            }
        )

        let host = NSHostingController(rootView: rootView)
        addChild(host)
        host.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])
        self.hostingController = host
        self.preferredContentSize = NSSize(width: 420, height: 500)
    }
}
