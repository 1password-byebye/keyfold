pub mod cxf;
pub(crate) mod database;
pub mod onepassword;
pub mod reserved;
pub(crate) mod urls;

/// Typed at the point of conversion. A validation warning is distinct
/// from an unreadable record, skipped credential or omitted history.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum InputIssue {
    Host,
    Port,
    JumpHost,
    InvalidUrl,
    InvalidOtp,
    MalformedCredential,
    PasswordHistory,
    UnreadableItem,
    UnreadableCredential,
    UnsupportedType,
    RejectedCredential,
    MalformedBasicAuth,
    MalformedApiKey,
    RejectedPasskey,
    TotpWithoutSecret,
    RejectedOtp,
    ConflictingOtp,
    PartialOtp,
    SourceDetails,
    MoreWarnings,
    EmptyItem,
    TruncatedCsvRow,
    InvalidCsvQuote,
    UnexpectedCsvData,
    MissingPasswordColumn,
    UnknownCsvColumn,
    AdditionalPassword,
    AdditionalColumn,
    AndroidAppScope,
    MultipleCollections,
    UnresolvedCollection,
    PasskeyConflict,
    DocumentCredentials,
    AccountCredentials,
    MalformedItems,
    MalformedCredentials,
}

impl InputIssue {
    fn code(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Port => "port",
            Self::JumpHost => "jump_host",
            Self::InvalidUrl => "invalid_url_scope",
            Self::InvalidOtp => "invalid_totp",
            Self::MalformedCredential => "malformed_credential",
            Self::PasswordHistory => "password_history_not_migrated",
            Self::UnreadableItem => "unreadable_item",
            Self::UnreadableCredential => "unreadable_credential",
            Self::UnsupportedType => "unsupported_type",
            Self::RejectedCredential => "rejected_credential",
            Self::MalformedBasicAuth => "malformed_basic_auth",
            Self::MalformedApiKey => "malformed_api_key",
            Self::RejectedPasskey => "rejected_passkey",
            Self::TotpWithoutSecret => "totp_without_secret",
            Self::RejectedOtp => "rejected_totp",
            Self::ConflictingOtp => "conflicting_totp_params",
            Self::PartialOtp => "partial_totp",
            Self::SourceDetails => "source_details",
            Self::MoreWarnings => "more_warnings",
            Self::EmptyItem => "empty_item",
            Self::TruncatedCsvRow => "truncated_csv_row",
            Self::InvalidCsvQuote => "invalid_csv_quote",
            Self::UnexpectedCsvData => "unexpected_csv_data",
            Self::MissingPasswordColumn => "missing_password_column",
            Self::UnknownCsvColumn => "unknown_csv_column",
            Self::AdditionalPassword => "additional_password",
            Self::AdditionalColumn => "additional_column",
            Self::AndroidAppScope => "android_app_scope",
            Self::MultipleCollections => "multiple_collection_membership",
            Self::UnresolvedCollection => "unresolved_collection_link",
            Self::PasskeyConflict => "passkey_conflict",
            Self::DocumentCredentials => "document_credentials",
            Self::AccountCredentials => "account_credentials",
            Self::MalformedItems => "malformed_account_items",
            Self::MalformedCredentials => "malformed_credentials_container",
        }
    }

    fn message(self, title: &str) -> String {
        format!("review_input:{}:{}", self.code(), cxf::truncate_warn_label(title))
    }

    pub(crate) fn warn(self, title: &str, warnings: &mut Vec<String>) {
        // The first example of each omission must survive even when ordinary
        // diagnostics have used the entire budget. A repeated reason cannot
        // crowd out a different one. Keep the general CXF notice first.
        const PRIORITY: &[InputIssue] = &[
            InputIssue::PasswordHistory, InputIssue::UnreadableItem, InputIssue::UnreadableCredential,
            InputIssue::TruncatedCsvRow, InputIssue::InvalidCsvQuote, InputIssue::UnexpectedCsvData,
            InputIssue::MissingPasswordColumn, InputIssue::UnknownCsvColumn,
            InputIssue::UnsupportedType, InputIssue::RejectedCredential, InputIssue::MalformedBasicAuth,
            InputIssue::MalformedApiKey, InputIssue::RejectedPasskey, InputIssue::TotpWithoutSecret,
            InputIssue::RejectedOtp, InputIssue::PartialOtp, InputIssue::DocumentCredentials, InputIssue::AccountCredentials,
            InputIssue::MalformedItems, InputIssue::MalformedCredentials, InputIssue::PasskeyConflict,
        ];
        if PRIORITY.contains(&self) {
            let prefix = format!("review_input:{}:", self.code());
            if !warnings.iter().take(PRIORITY.len() + 1).any(|w| w.starts_with(&prefix)) {
                cxf::prioritize_warning(warnings, self.message(title));
                return;
            }
        }
        cxf::push_bounded_warning(warnings, self.message(title));
    }
}

/// Project the conversion log to messages understood by every preview.
/// Audit paths and format-specific diagnostics can describe preserved data
/// as well as omissions. They never decide whether a credential was refused.
pub(crate) fn preview_warnings(warnings: &[String]) -> Vec<crate::json::JsonValue> {
    use crate::json::jstr;
    let mut messages = Vec::new();
    let mut audit = false;
    let mut truncated = false;
    for warning in warnings {
        match warning.split(':').next().unwrap_or_default() {
            "credential_not_imported" | "review_input" | "retained_values" |
            "multiple_connections" | "empty_password_conflict" | "url_embedded_userinfo" => {
                messages.push(jstr(warning));
            }
            "warnings_truncated" => truncated = true,
            _ => audit = true,
        }
    }
    if audit {
        messages.push(jstr(InputIssue::SourceDetails.message("")));
    }
    if truncated {
        messages.push(jstr(InputIssue::MoreWarnings.message("")));
    }
    messages
}

/// Collect the reasons while reading an item. The displayed name may only
/// become available once the record has been assembled.
#[derive(Default)]
pub(crate) struct ItemNotices {
    protected_url: bool,
    // At most one entry per reason. Insertion order lets the reader discard
    // notices created by a credential that failed to commit.
    reasons: Vec<InputIssue>,
    multiple_connections: bool,
}

impl ItemNotices {
    fn add(&mut self, issue: InputIssue) {
        if !self.reasons.contains(&issue) {
            self.reasons.push(issue);
        }
    }

    fn report(self, title: &str, warnings: &mut Vec<String>) {
        for reason in self.reasons {
            reason.warn(title, warnings);
        }
        if self.multiple_connections {
            warn_multiple_connections(title, warnings);
        }
        if self.protected_url {
            cxf::push_bounded_warning(warnings, format!("url_embedded_userinfo:{}", cxf::truncate_warn_label(title)));
        }
    }

    /// Keeping an OTP as protected text does not itself imply any damage.
    fn protected_otp(&mut self, label: String, value: String, issue: InputIssue) -> crate::MigratedExtraField {
        self.add(issue);
        crate::MigratedExtraField {
            field_type: "password".into(), label, value, region: String::new(), postal: String::new(),
            ..Default::default()
        }
    }
}

/// These fields are all retained. The warning requires review but does
/// not contribute to the number of credentials left out of the import.
fn warn_multiple_connections(title: &str, warnings: &mut Vec<String>) {
    cxf::push_bounded_warning(warnings, format!("multiple_connections:{}", cxf::truncate_warn_label(title)));
}

/// Multiple values remain on the same item. The stable reason precedes
/// the complete title, which can itself contain a colon.
fn warn_retained_values(title: &str, reason: &str, warnings: &mut Vec<String>) {
    cxf::push_bounded_warning(warnings, format!("retained_values:{reason}:{}", cxf::truncate_warn_label(title)));
}

/// Choose the importer for a file picker that has no explicit source selection.
/// The display name may be missing or unrelated to the content.
pub fn detect_password_file(filename: &str, input: &[u8]) -> crate::MigrationSourceId {
    use crate::MigrationSourceId::{ApplePasswords, CredentialExchange, OnePassword};
    if input.starts_with(b"PK\x03\x04") || input.starts_with(b"PK\x05\x06") {
        return OnePassword;
    }
    let content = input.strip_prefix(b"\xef\xbb\xbf").unwrap_or(input).trim_ascii_start();
    if content.is_empty() {
        let lower = filename.to_ascii_lowercase();
        return if lower.ends_with(".cxf") || lower.ends_with(".json") { CredentialExchange } else { OnePassword };
    }
    if content.starts_with(b"{") {
        // Distinguish raw 1Password `export.data` JSON (`accounts[].vaults`) and single-item
        // `op` CLI JSON objects from FIDO CXF so auto-detection routes them to `OnePassword`
        // instead of returning an empty CXF preview (`F1205`).
        if let Ok(text) = std::str::from_utf8(input)
            && let Some(root) = crate::json::parse_json(text)
            && !cxf::looks_like_cxf_json(&root)
            && (root
                .get("accounts")
                .and_then(crate::json::JsonValue::as_array)
                .is_some_and(|accs| accs.iter().any(|a| a.get("vaults").is_some()))
                || root.get("fields").and_then(crate::json::JsonValue::as_array).is_some()
                || root.get("category").and_then(crate::json::JsonValue::as_str).is_some())
        {
            return OnePassword;
        }
        return CredentialExchange;
    }
    let header = content.split(|b| matches!(b, b'\r' | b'\n')).next().unwrap_or_default();
    if std::str::from_utf8(header).is_ok_and(cxf::has_apple_csv_header) {
        ApplePasswords
    } else {
        OnePassword
    }
}

#[cfg(test)]
mod tests {
    use super::detect_password_file;
    use crate::MigrationSourceId::{ApplePasswords, CredentialExchange, OnePassword};

    #[test]
    fn detects_password_file_by_content_and_all_apple_columns() {
        for otp in crate::csv_parser::OTP_HEADERS {
            let file = format!("\u{feff}\r\n\"Name\",URL,\"Website\",Login,Password,Password,Note,{otp}\r\n");
            assert_eq!(detect_password_file("import.cxf", file.as_bytes()), ApplePasswords);
        }
        for extra in ["Type", "Favorite", "Vault", "Tags", "Archived"] {
            let file = format!("Title,URL,Website,Username,Password,{extra}");
            assert_eq!(detect_password_file("Passwords.csv", file.as_bytes()), OnePassword);
        }
        assert_eq!(detect_password_file("", b"Title,Website,Username,Password"), OnePassword);
        assert_eq!(detect_password_file("x.csv", b" \n{}"), CredentialExchange);
        assert_eq!(detect_password_file("x.cxf", b"PK\x03\x04"), OnePassword);
        assert_eq!(detect_password_file("x.json", b""), CredentialExchange);
    }
}
