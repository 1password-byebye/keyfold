pub mod cxf;
pub mod onepassword;
pub mod reserved;
pub(crate) mod urls;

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
