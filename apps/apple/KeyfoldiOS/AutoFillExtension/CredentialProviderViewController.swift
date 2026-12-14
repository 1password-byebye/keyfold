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

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        // Security invariant: Keyfold NEVER releases passwords or TOTP secrets silently
        // without Face ID / Touch ID or Master Password authentication.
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
        default:
            presentAutoFillUI(mode: .providePassword(recordRef: ref, domains: domains))
        }
    }

    override func prepareInterfaceForUserChoosingTextToInsert() {
        presentAutoFillUI(mode: .textToInsert)
    }

    private func presentAutoFillUI(mode: AutoFillRequestMode) {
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
