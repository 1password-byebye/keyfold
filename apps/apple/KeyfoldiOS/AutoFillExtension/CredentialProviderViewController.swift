import AuthenticationServices
import KeyfoldCore
import KeyfoldUI
import SwiftUI
import UIKit

/// iOS AutoFill Credential Provider Extension (`app.keyfold.autofill`).
/// Presents Indigo 21 SwiftUI unlock & credential selection UI when triggered from
/// Safari or native iOS apps for passwords, TOTP verification codes, or text insertion.
@MainActor
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let vault = VaultController()
    private var hostingController: UIHostingController<AutoFillProviderView>?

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
        // Security invariant: Keyfold NEVER releases passwords, TOTP secrets, or passkey assertions
        // silently without Face ID / Touch ID or Master Password authentication.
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
        if #available(iOS 18.0, *) {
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

    override func prepareInterfaceForUserChoosingTextToInsert() {
        presentAutoFillUI(mode: .textToInsert)
    }

    private func presentAutoFillUI(mode: AutoFillRequestMode) {
        vault.reloadProfilesFromStorage()
        hostingController?.willMove(toParent: nil)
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
            onSelectTextToInsert: { [weak self] text in
                self?.extensionContext.completeRequest(withTextToInsert: text, completionHandler: nil)
            },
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
                if #available(iOS 18.0, *) {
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

        let host = UIHostingController(rootView: rootView)
        addChild(host)
        host.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])
        host.didMove(toParent: self)
        self.hostingController = host
    }
}
