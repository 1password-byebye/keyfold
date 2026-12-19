use super::model::{ExtraField, ExtraFieldType, new_id};
use keyfold_crypto::{CryptoError, ParsedOtpConfig, TotpAlgorithm, parse_otp_input, parse_otp_inputs_lossless, parse_single_otp_import};

/// Interactive entry commits the formatted value. Read that value through
/// the everyday code path before handing it to an editor. Encoding and
/// repeating the issuer can push an otherwise valid URI past the input limit.
/// Bulk migration still keeps the complete source configuration.
pub fn prepare_single_otp_import(raw: &str) -> Result<(ParsedOtpConfig, String), CryptoError> {
    let parsed = parse_single_otp_import(raw)?;
    let stored = format_normalized_totp_config(&parsed);
    let saved = parse_otp_input(&stored)?;
    if saved.secret != parsed.secret || saved.period != parsed.period
        || saved.digits != parsed.digits || saved.algorithm != parsed.algorithm
    {
        return Err(CryptoError::InvalidTotpSecret);
    }
    Ok((parsed, stored))
}

pub fn format_normalized_totp_config(parsed: &ParsedOtpConfig) -> String {
    let iss_opt = parsed.issuer.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let acc_opt = parsed.account.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if parsed.algorithm == TotpAlgorithm::Sha1
        && parsed.digits == 6
        && parsed.period == 30
        && iss_opt.is_none()
        && acc_opt.is_none()
    {
        return parsed.secret.as_str().to_string();
    }
    let alg = match parsed.algorithm {
        TotpAlgorithm::Sha1 => "SHA1",
        TotpAlgorithm::Sha256 => "SHA256",
    };
    let encode = |s: &str| -> String {
        let hex_digit = |n: u8| -> char {
            if n < 10 { (b'0' + n) as char } else { (b'A' + (n - 10)) as char }
        };
        let mut out = String::with_capacity(s.len());
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push('%');
                out.push(hex_digit(b >> 4));
                out.push(hex_digit(b & 0x0F));
            }
        }
        out
    };
    match (iss_opt, acc_opt) {
        (Some(iss), Some(acc)) => {
            let enc_iss = encode(iss);
            let enc_acc = encode(acc);
            format!(
                "otpauth://totp/{enc_iss}:{enc_acc}?secret={}&issuer={enc_iss}&algorithm={alg}&digits={}&period={}",
                parsed.secret.as_str(), parsed.digits, parsed.period
            )
        }
        (Some(iss), None) => {
            let enc_iss = encode(iss);
            format!(
                "otpauth://totp/{enc_iss}:?secret={}&issuer={enc_iss}&algorithm={alg}&digits={}&period={}",
                parsed.secret.as_str(), parsed.digits, parsed.period
            )
        }
        (None, Some(acc)) => {
            let enc_acc = encode(acc);
            format!(
                "otpauth://totp/:{enc_acc}?secret={}&algorithm={alg}&digits={}&period={}",
                parsed.secret.as_str(), parsed.digits, parsed.period
            )
        }
        (None, None) => {
            format!(
                "otpauth://totp/:?secret={}&algorithm={alg}&digits={}&period={}",
                parsed.secret.as_str(), parsed.digits, parsed.period
            )
        }
    }
}

/// Prepare a new or edited code field. The single-entry path is the same as
/// scanning. Only a genuinely multi-entry input may use the batch fallback.
/// Keep an unconvertible link protected and a mistyped raw seed editable.
pub fn prepare_otp_field(mut field: ExtraField) -> Vec<ExtraField> {
    let trimmed = field.value.trim();
    if field.field_type != ExtraFieldType::Otp || trimmed.is_empty() {
        return vec![field];
    }
    if let Ok((_, stored)) = prepare_single_otp_import(trimmed) {
        field.value = stored;
        return vec![field];
    }
    if let Ok(parsed_list) = parse_otp_inputs_lossless(trimmed)
        && parsed_list.len() > 1
    {
        let mut fields = Vec::with_capacity(parsed_list.len());
        // Cap per-entry derived label replication (`F905`) so a multi-megabyte field label
        // paired with dozens of unlabeled URIs is NEVER multiplied across every entry; the
        // full label is preserved once in `"OTP Label"` below.
        const MAX_DERIVED_OTP_LABEL_BYTES: usize = 256;
        let base_label = field.label.clone();
        let mut base_label_used = false;
        for (idx, parsed) in parsed_list.iter().enumerate() {
            let iss = parsed.issuer.as_deref().map(str::trim).unwrap_or("");
            let acc = parsed.account.as_deref().map(str::trim).unwrap_or("");
            let lbl = if !iss.is_empty() && !acc.is_empty() {
                format!("{iss} ({acc})")
            } else if !iss.is_empty() {
                iss.to_string()
            } else if !acc.is_empty() {
                acc.to_string()
            } else if base_label.len() <= MAX_DERIVED_OTP_LABEL_BYTES {
                base_label_used = true;
                base_label.clone()
            } else {
                "TOTP".to_string()
            };
            fields.push(ExtraField {
                id: if idx == 0 {
                    field.id.clone()
                } else {
                    new_id()
                },
                field_type: ExtraFieldType::Otp,
                label: lbl,
                value: format_normalized_totp_config(parsed),
                region: String::new(),
                postal: String::new(),
            });
        }
        // Preserve a user-authored non-default OTP field label once when every expanded
        // account supplied its own issuer/account (`F896`), matching core `push_custom_otp_field`.
        let trimmed_base = base_label.trim();
        if !base_label_used
            && !trimmed_base.is_empty()
            && !crate::is_default_primary_totp_label(trimmed_base)
        {
            fields.push(ExtraField {
                id: new_id(),
                field_type: ExtraFieldType::Text,
                label: "OTP Label".to_string(),
                value: trimmed_base.to_string(),
                region: String::new(),
                postal: String::new(),
            });
        }
        return fields;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.contains("otpauth://") || low.contains("otpauth-migration://") {
        field.field_type = ExtraFieldType::Password;
    }
    field.value = trimmed.to_string();
    vec![field]
}
