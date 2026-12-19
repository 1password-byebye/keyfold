//! Pure comparison rules shared by every merge decision.

use std::collections::BTreeSet;

use crate::domain::normalize_domains;

/// Splits a stored `hmac-secret` value into its `(with_uv, without_uv)` halves.
/// The stored form is `with_uv:without_uv`; a value without `:` is the UV half alone.
pub fn split_hmac_pair(raw: &str) -> (&str, &str) {
    let t = raw.trim();
    if t.is_empty() {
        return ("", "");
    }
    match t.split_once(':') {
        Some((uv, no_uv)) => (uv.trim(), no_uv.trim()),
        None => (t, ""),
    }
}

/// Returns `true` if `stored` contains every non-empty half present in `incoming`, so two
/// sources that each know one half can be merged without either overwriting the other.
pub fn hmac_secret_covers(stored: &str, incoming: &str) -> bool {
    let (inc_uv, inc_no_uv) = split_hmac_pair(incoming);
    if inc_uv.is_empty() && inc_no_uv.is_empty() {
        return true;
    }
    let (st_uv, st_no_uv) = split_hmac_pair(stored);
    (inc_uv.is_empty() || st_uv == inc_uv) && (inc_no_uv.is_empty() || st_no_uv == inc_no_uv)
}

/// Returns `true` if `stored_notes` equals `incoming_notes` (trimmed) or contains it as a
/// blank-line-delimited paragraph, which is how deferred merges append imported notes.
pub fn notes_contains_preserved(stored_notes: &str, incoming_notes: &str) -> bool {
    let inc = incoming_notes.trim();
    if inc.is_empty() {
        return true;
    }
    let st = stored_notes.trim();
    st == inc
        || st.starts_with(&format!("{inc}\n\n"))
        || st.ends_with(&format!("\n\n{inc}"))
        || st.contains(&format!("\n\n{inc}\n\n"))
}

/// Canonical form of one domain for equality comparison; falls back to ASCII lowercase when the
/// value is not a normalizable domain.
pub fn normalize_domain_for_compare(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return String::new();
    }
    normalize_domains(&[t.to_string()])
        .ok()
        .and_then(|mut list| list.pop())
        .unwrap_or_else(|| t.to_ascii_lowercase())
}

/// Order-independent key for an item's domain scope: the sorted, deduplicated canonical domains
/// joined by NUL, or the canonical `fallback_domain` when the item declares none.
pub fn canonical_domains_scope_key(domains: &[String], fallback_domain: &str) -> String {
    let mut norms: BTreeSet<String> = domains
        .iter()
        .map(|d| normalize_domain_for_compare(d))
        .filter(|n| !n.is_empty())
        .collect();
    if norms.is_empty() {
        let n = normalize_domain_for_compare(fallback_domain);
        if !n.is_empty() {
            norms.insert(n);
        }
    }
    norms.into_iter().collect::<Vec<_>>().join("\0")
}

/// Returns `true` for the labels an item's primary TOTP gets when nobody chose one: those the
/// importers use, and the default label of every language the apps ship (`otp.labelDefault`
/// in `locales/`). They carry no user-chosen meaning, so they must not make two otherwise
/// equal TOTP fields differ, whichever language the vault was written in.
pub fn is_default_primary_totp_label(label: &str) -> bool {
    let trimmed = label.trim();
    let low = trimmed.to_ascii_lowercase();
    matches!(low.as_str(), "" | "totp" | "otp" | "one-time password" | "one time password")
        || LOCALIZED_DEFAULT_TOTP_LABELS.iter().any(|l| l.eq_ignore_ascii_case(trimmed))
}

/// `otp.labelDefault` of each shipped language. A test keeps this in step with `locales/`.
const LOCALIZED_DEFAULT_TOTP_LABELS: &[&str] =
    &["One-Time Code", "动态验证码", "動態驗證碼", "ワンタイムコード", "Одноразовый код"];

/// Combines two stored `uv:non-uv` HMAC secret pairs, taking each half from `preferred` and
/// falling back to `fallback` only where `preferred` has none. Each half is resolved on its
/// own, so a conflict on one never drops the other.
pub fn merge_compatible_hmac(fallback: &str, preferred: &str) -> String {
    let (fb_uv, fb_no_uv) = split_hmac_pair(fallback);
    let (pref_uv, pref_no_uv) = split_hmac_pair(preferred);
    let uv = if pref_uv.is_empty() { fb_uv } else { pref_uv };
    let no_uv = if pref_no_uv.is_empty() { fb_no_uv } else { pref_no_uv };
    match (uv.is_empty(), no_uv.is_empty()) {
        (true, true) => String::new(),
        (false, true) => uv.to_string(),
        (true, false) => format!(":{no_uv}"),
        (false, false) => format!("{uv}:{no_uv}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_cover_is_field_wise() {
        assert_eq!(split_hmac_pair(" uv : nouv "), ("uv", "nouv"));
        assert_eq!(split_hmac_pair("uv"), ("uv", ""));
        assert_eq!(split_hmac_pair(""), ("", ""));
        assert!(hmac_secret_covers("uv:nouv", ""));
        assert!(hmac_secret_covers("uv:nouv", "uv"));
        assert!(hmac_secret_covers("uv:nouv", ":nouv"));
        assert!(!hmac_secret_covers("uv", ":nouv"));
        assert!(!hmac_secret_covers("uv:nouv", "other:nouv"));
        assert!(!hmac_secret_covers("", "uv"));
    }

    #[test]
    fn notes_are_preserved_only_as_whole_paragraphs() {
        assert!(notes_contains_preserved("anything", "  "));
        assert!(notes_contains_preserved(" code 123 ", "code 123"));
        assert!(notes_contains_preserved("old\n\ncode 123", "code 123"));
        assert!(notes_contains_preserved("code 123\n\nmore", "code 123"));
        assert!(notes_contains_preserved("a\n\ncode 123\n\nb", "code 123"));
        assert!(!notes_contains_preserved("old code 123", "code 123"));
        assert!(!notes_contains_preserved("old\ncode 123", "code 123"));
    }

    #[test]
    fn scope_key_ignores_order_case_and_duplicates() {
        let a = canonical_domains_scope_key(
            &["B.example.com".to_string(), "a.example.com".to_string()],
            "ignored.example",
        );
        let b = canonical_domains_scope_key(
            &[
                "a.example.com".to_string(),
                "b.example.com".to_string(),
                "A.example.com".to_string(),
            ],
            "",
        );
        assert_eq!(a, b);
        assert_eq!(
            canonical_domains_scope_key(&[], "Fallback.example.com"),
            canonical_domains_scope_key(&["fallback.example.com".to_string()], "")
        );
        assert_eq!(canonical_domains_scope_key(&[" ".to_string()], ""), "");
    }

    #[test]
    fn default_totp_labels_are_recognized() {
        for l in ["", " TOTP ", "otp", "动态验证码", "One-Time Password", "one time password"] {
            assert!(is_default_primary_totp_label(l), "{l}");
        }
        assert!(!is_default_primary_totp_label("Work TOTP"));
    }

    #[test]
    fn every_shipped_language_default_totp_label_is_recognized() {
        for (lang, text) in [
            ("en", include_str!("../../../../locales/en.json")),
            ("ja", include_str!("../../../../locales/ja.json")),
            ("ru", include_str!("../../../../locales/ru.json")),
            ("zh-Hans", include_str!("../../../../locales/zh-Hans.json")),
            ("zh-Hant", include_str!("../../../../locales/zh-Hant.json")),
        ] {
            let root = crate::json::parse_json(text).expect("locale json");
            let label = root.get_str("otp.labelDefault").expect("otp.labelDefault");
            assert!(is_default_primary_totp_label(label), "{lang}: {label}");
        }
    }
}
