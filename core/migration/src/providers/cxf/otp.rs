//! `otpauth://` URI handling for CXF TOTP credentials (strict percent-coding, raw parts, formatting).



pub(super) fn percent_encode_uri_component(input: &str) -> String {
    let hex_digit = |n: u8| -> char {
        if n < 10 {
            (b'0' + n) as char
        } else {
            (b'A' + (n - 10)) as char
        }
    };
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_digit(b >> 4));
            out.push(hex_digit(b & 0x0F));
        }
    }
    out
}

pub(super) struct RawOtpAuthParts {
    pub(super) secret: String,
    pub(super) algorithm: Option<String>,
    pub(super) digits: Option<i64>,
    pub(super) period: Option<i64>,
    pub(super) counter: Option<u64>,
    pub(super) issuer: Option<String>,
    pub(super) account: Option<String>,
    pub(super) malformed_param: bool,
}

pub(super) fn percent_decode_uri_component(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let (Some(&b1), Some(&b2)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(h), Some(l)) = ((b1 as char).to_digit(16), (b2 as char).to_digit(16))
        {
            out.push(((h << 4) | l) as u8);
            i += 3;
            continue;
        }
        if b == b'+' {
            out.push(b' ');
        } else {
            out.push(b);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) fn percent_decode_uri_path(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let (Some(&b1), Some(&b2)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(h), Some(l)) = ((b1 as char).to_digit(16), (b2 as char).to_digit(16))
        {
            out.push(((h << 4) | l) as u8);
            i += 3;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_otpauth_label(label_raw: &str) -> (Option<String>, Option<String>) {
    // Use RFC 3986 path percent-decoding so literal `+` in email aliases (`alice+work@example.com`)
    // is never turned into a space when merging outer CXF `totp` params (`F460`).
    if let Some((raw_iss, raw_acc)) = label_raw.split_once(':') {
        let i = percent_decode_uri_path(raw_iss).trim().to_string();
        let a = percent_decode_uri_path(raw_acc).trim().to_string();
        (
            if i.is_empty() { None } else { Some(i) },
            if a.is_empty() { None } else { Some(a) },
        )
    } else {
        let dec = percent_decode_uri_path(label_raw);
        let t = dec.trim();
        if let Some((i, a)) = t.split_once(':') {
            let it = i.trim();
            let at = a.trim();
            (
                if it.is_empty() { None } else { Some(it.to_string()) },
                if at.is_empty() { None } else { Some(at.to_string()) },
            )
        } else if t.is_empty() {
            (None, None)
        } else {
            (None, Some(t.to_string()))
        }
    }
}

/// Extracts `(issuer, account)` from a single standalone `otpauth://totp/` or `otpauth://hotp/`
/// URI independent of whether its query parameters conflict with outer overrides or are malformed
/// (`F879`), so a damaged/conflicting single-account OTP still stays attributed to its declared
/// account rather than leaking onto the primary account.
pub(super) fn extract_single_otpauth_label_identity(
    trimmed: &str,
) -> Option<(Option<String>, Option<String>)> {
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.matches("otpauth://").count() + lower.matches("otpauth-migration://").count() != 1 {
        return None;
    }
    let prefix = if lower.starts_with("otpauth://totp/") {
        "otpauth://totp/"
    } else if lower.starts_with("otpauth://hotp/") {
        "otpauth://hotp/"
    } else {
        return None;
    };
    let rest = trimmed.get(prefix.len()..)?;
    let rest = rest.split_once('#').map_or(rest, |(before, _)| before);
    let (label_raw, query_opt) = match rest.split_once('?') {
        Some((l, q)) => (l, Some(q)),
        None => (rest, None),
    };
    let (label_issuer, account) = decode_otpauth_label(label_raw);
    let mut query_issuer: Option<String> = None;
    let mut query_issuer_conflict = false;
    if let Some(query) = query_opt {
        for pair in query.split('&') {
            if let Some((k_raw, v_raw)) = pair.split_once('=')
                && k_raw.trim().eq_ignore_ascii_case("issuer")
            {
                let v = percent_decode_uri_component(v_raw.trim());
                let vt = v.trim();
                if vt.is_empty() {
                    if query_issuer.is_some() {
                        query_issuer_conflict = true;
                    }
                } else if let Some(prev) = query_issuer.as_deref() {
                    if prev != vt {
                        query_issuer_conflict = true;
                    }
                } else {
                    query_issuer = Some(vt.to_string());
                }
            }
        }
    }
    let issuer = if query_issuer_conflict {
        label_issuer
    } else {
        query_issuer.or(label_issuer)
    };
    Some((issuer, account))
}

/// Extracts an unambiguous `(issuer, account)` from a standalone `otpauth://totp/`,
/// `otpauth://hotp/`, or single-account `otpauth-migration://` URI (`F879`/`F889`) so damaged
/// or parameter-conflicting OTPs still follow their declared split-off account.
pub(super) fn extract_single_otp_uri_identity(
    trimmed: &str,
) -> Option<(Option<String>, Option<String>)> {
    if let Some(id) = extract_single_otpauth_label_identity(trimmed) {
        return Some(id);
    }
    if trimmed.to_ascii_lowercase().starts_with("otpauth-migration://")
        && let Ok(parsed_list) = keyfold_crypto::parse_otp_inputs_lossless(trimmed)
        && parsed_list.len() == 1
        && let Some(only) = parsed_list.into_iter().next()
    {
        let iss = only.issuer.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let acc = only.account.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        return Some((iss, acc));
    }
    None
}

/// Parses a standalone, structurally complete `otpauth://totp/` or `otpauth://hotp/` URI
/// carrying a valid Base32 `secret=`, non-conflicting positive parameters, and (for HOTP) an
/// explicit valid `counter=` even when its algorithm/type/digits/period is outside Keyfold's
/// native TOTP engine (e.g. `SHA512`, `digits=7`, `HOTP`). Seedless, malformed, counterless HOTP,
/// or explicitly empty numeric parameters (`digits=`, `period=`) return `None` (`F850`/`F865`/`F867`/`F878`).
pub(super) fn parse_complete_unsupported_otp_uri(trimmed: &str) -> Option<RawOtpAuthParts> {
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.matches("otpauth://").count() + lower.matches("otpauth-migration://").count() != 1 {
        return None;
    }
    let is_hotp = lower.starts_with("otpauth://hotp/");
    let parts = if lower.starts_with("otpauth://totp/") {
        parse_otpauth_parts_raw_for_scheme(trimmed, "otpauth://totp/")
    } else if is_hotp {
        parse_otpauth_parts_raw_for_scheme(trimmed, "otpauth://hotp/")
    } else {
        None
    }?;
    if !parts.malformed_param
        && keyfold_crypto::decode_base32_secret(&parts.secret).is_ok()
        && parts.digits.is_none_or(|d| d > 0)
        && parts.period.is_none_or(|p| p > 0)
        && (!is_hotp || parts.counter.is_some())
    {
        Some(parts)
    } else {
        None
    }
}

pub(super) fn parse_otpauth_totp_parts_raw(uri: &str) -> Option<RawOtpAuthParts> {
    parse_otpauth_parts_raw_for_scheme(uri, "otpauth://totp/")
}

/// Only called after lossless parsing has failed and the raw text is protected.
/// A complete but unsupported configuration can still be used outside Keyfold.
pub(crate) fn fallback_otp_is_damaged(value: &str) -> bool {
    parse_complete_unsupported_otp_uri(value.trim()).is_none()
}

fn parse_otpauth_parts_raw_for_scheme(uri: &str, scheme_prefix: &str) -> Option<RawOtpAuthParts> {
    if uri.contains('#') {
        return None;
    }
    let lower = uri.to_ascii_lowercase();
    if !lower.starts_with(scheme_prefix) {
        return None;
    }
    let rest = uri.get(scheme_prefix.len()..)?;
    let (label_raw, query) = rest.split_once('?')?;
    let (label_issuer, account) = decode_otpauth_label(label_raw);
    let mut secret: Option<String> = None;
    let mut algorithm: Option<String> = None;
    let mut digits: Option<String> = None;
    let mut period: Option<String> = None;
    let mut counter: Option<String> = None;
    let mut query_issuer: Option<String> = None;
    let mut malformed_param = false;
    let is_hotp = scheme_prefix == "otpauth://hotp/";
    for pair in query.split('&') {
        let known = |name: &str| {
            matches!(name, "secret" | "issuer" | "algorithm" | "digits" | "period")
                || (is_hotp && name == "counter")
        };
        let Some((k_raw, v_raw)) = pair.split_once('=') else {
            // `&digits` is an empty `digits` to readers that keep value-less parameters.
            if known(&percent_decode_uri_component(pair).trim().to_ascii_lowercase()) {
                malformed_param = true;
            }
            continue;
        };
        let k = k_raw.trim().to_ascii_lowercase();
        let v = percent_decode_uri_component(v_raw.trim());
        let vt = v.trim();
        // A known parameter spelled with percent-escapes (`%73ecret`) is one parameter to some
        // readers and an unknown one to others: the URI is kept as it is.
        if !known(&k) && known(&percent_decode_uri_component(&k).trim().to_ascii_lowercase()) {
            malformed_param = true;
            continue;
        }
        // Empty algorithm means SHA1. Keep it for outer-parameter conflict checks.
        // Empty issuer participates in equality, then falls back to the label below.
        if vt.is_empty() && (matches!(k.as_str(), "secret" | "digits" | "period")
            || (is_hotp && k == "counter"))
        {
            malformed_param = true;
            continue;
        }
        // Compare decoded spellings before parsing numbers. A leading zero can otherwise
        // silently change the lossless decision when the source adds outer parameters.
        let slot = match k.as_str() {
            "secret" => &mut secret,
            "issuer" => &mut query_issuer,
            "algorithm" => &mut algorithm,
            "digits" => &mut digits,
            "period" => &mut period,
            "counter" if is_hotp => &mut counter,
            _ => continue,
        };
        malformed_param |= slot.as_deref()
            .is_some_and(|prev| !keyfold_crypto::totp::same_otp_parameter(&k, prev, vt));
        *slot = Some(vt.to_string());
    }
    let digits = digits.as_deref().map(str::parse).transpose();
    let period = period.as_deref().map(str::parse).transpose();
    let counter = counter.as_deref().map(str::parse).transpose();
    malformed_param |= digits.is_err() || period.is_err() || counter.is_err();
    Some(RawOtpAuthParts {
        secret: secret?,
        algorithm,
        digits: digits.ok().flatten(),
        period: period.ok().flatten(),
        counter: counter.ok().flatten(),
        issuer: query_issuer.filter(|v| !v.is_empty()).or(label_issuer),
        account,
        malformed_param,
    })
}

pub(crate) fn format_totp_value(
    secret: &str,
    alg_str: &str,
    digits: i64,
    period: i64,
    issuer: &str,
    account: &str,
) -> String {
    // Unambiguous colon-separated label encoding (`F205`):
    // - `Issuer:Account` preserves explicit accounts even when equal to issuer or `"Keyfold"`.
    // - `Issuer:` encodes issuer with NO account; `:Account` encodes account with NO issuer.
    // - `:` encodes non-default parameters with neither issuer nor account (zero fake placeholders).
    if alg_str == "SHA1" && digits == 6 && period == 30 && issuer.is_empty() && account.is_empty() {
        secret.to_string()
    } else if !issuer.is_empty() && !account.is_empty() {
        let enc_iss = percent_encode_uri_component(issuer);
        let enc_acc = percent_encode_uri_component(account);
        format!(
            "otpauth://totp/{enc_iss}:{enc_acc}?secret={secret}&issuer={enc_iss}&algorithm={alg_str}&digits={digits}&period={period}"
        )
    } else if !issuer.is_empty() {
        let enc_iss = percent_encode_uri_component(issuer);
        format!(
            "otpauth://totp/{enc_iss}:?secret={secret}&issuer={enc_iss}&algorithm={alg_str}&digits={digits}&period={period}"
        )
    } else if !account.is_empty() {
        let enc_acc = percent_encode_uri_component(account);
        format!(
            "otpauth://totp/:{enc_acc}?secret={secret}&algorithm={alg_str}&digits={digits}&period={period}"
        )
    } else {
        format!(
            "otpauth://totp/:?secret={secret}&algorithm={alg_str}&digits={digits}&period={period}"
        )
    }
}
