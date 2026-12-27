//! Admin session authentication (HttpOnly cookie + constant-time CSRF token)
//! and the self-contained web console for Synology DSM and other hosts.
//!
//! Security invariants:
//! - Zero external CDN, fonts, scripts, or images.
//! - No inline scripts, handlers or styles. The CSP blocks them, and device names that come from
//!   the network are only ever inserted as text.
//! - Admin console NEVER exposes vault plaintext, master passwords, or Secret Keys.
//! - One-time issued device tokens (`kfd_...`) are shown only once at creation time.
//! - Revoking hub access displays an explicit honest security boundary notice.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::security::{ct_eq_str, now_unix_secs, random_hex};

const SESSION_TTL_SECS: u64 = 4 * 3600;
const MAX_ACTIVE_SESSIONS: usize = 16;

#[derive(Clone, Debug)]
pub struct AdminSession {
    pub csrf_token: String,
    pub expires_at_unix: u64,
}

#[derive(Debug, Default)]
pub struct AdminSessionStore {
    sessions: Mutex<HashMap<String, AdminSession>>,
}

impl AdminSessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create(&self) -> Option<(String, String)> {
        let session_id = random_hex::<32>().ok()?;
        let csrf_token = random_hex::<24>().ok()?;
        let expires_at_unix = now_unix_secs().saturating_add(SESSION_TTL_SECS);

        let Ok(mut guard) = self.sessions.lock() else {
            return None;
        };
        let now = now_unix_secs();
        guard.retain(|_, s| s.expires_at_unix > now);
        if guard.len() >= MAX_ACTIVE_SESSIONS {
            // Evict oldest session deterministically.
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.expires_at_unix)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(
            session_id.clone(),
            AdminSession {
                csrf_token: csrf_token.clone(),
                expires_at_unix,
            },
        );
        Some((session_id, csrf_token))
    }

    pub fn validate(&self, cookie_header: Option<&str>, csrf_header: Option<&str>, require_csrf: bool) -> Option<AdminSession> {
        let sid = extract_cookie(cookie_header?, "kf_admin_sid")?;
        if sid.len() != 64 {
            return None;
        }
        let Ok(mut guard) = self.sessions.lock() else {
            return None;
        };
        let now = now_unix_secs();
        let matched = guard
            .iter()
            .find(|(k, v)| v.expires_at_unix > now && ct_eq_str(k, sid))
            .map(|(k, v)| (k.clone(), v.clone()));

        let Some((_key, session)) = matched else {
            guard.retain(|_, v| v.expires_at_unix > now);
            return None;
        };

        if require_csrf {
            let provided = csrf_header?;
            if !ct_eq_str(provided, &session.csrf_token) {
                return None;
            }
        }
        Some(session)
    }

    /// Signs out everyone except the caller.
    pub fn revoke_others(&self, cookie_header: Option<&str>) {
        let keep = cookie_header.and_then(|c| extract_cookie(c, "kf_admin_sid")).unwrap_or("");
        if let Ok(mut guard) = self.sessions.lock() {
            guard.retain(|k, _| ct_eq_str(k, keep));
        }
    }

    pub fn revoke(&self, cookie_header: Option<&str>) {
        let Some(sid) = cookie_header.and_then(|c| extract_cookie(c, "kf_admin_sid")) else {
            return;
        };
        if let Ok(mut guard) = self.sessions.lock() {
            guard.retain(|k, _| !ct_eq_str(k, sid));
        }
    }
}

fn extract_cookie<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    for part in header.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == name
        {
            return Some(v.trim());
        }
    }
    None
}

// The page itself lives in `web/`. Everything is embedded, so the console works without internet
// access and the Docker build only needs this directory.
const PAGE: &str = include_str!("../web/console.html");
const STYLE: &str = include_str!("../web/console.css");
const SCRIPT: &str = include_str!("../web/console.js");
const BRAND_ICON: &str = include_str!("keyfold.svg");
const LOCALES: [(&str, &str); 5] = [
    ("zh-Hans", include_str!("../web/locales/zh-Hans.json")),
    ("zh-Hant", include_str!("../web/locales/zh-Hant.json")),
    ("en", include_str!("../web/locales/en.json")),
    ("ja", include_str!("../web/locales/ja.json")),
    ("ru", include_str!("../web/locales/ru.json")),
];

/// The sync port serves the same page with the console switched off.
pub fn render_console_html(admin_enabled: bool, is_private_client: bool) -> String {
    PAGE.replace("{{brand}}", BRAND_ICON)
        .replace("{{admin}}", if admin_enabled { "on" } else { "off" })
        .replace("{{network}}", if is_private_client { "private" } else { "public" })
}

/// Static files are public. They contain no data from this NAS.
pub fn console_asset(path: &str) -> Option<(&'static str, String)> {
    match path {
        "/assets/console.css" => Some(("text/css; charset=utf-8", STYLE.to_string())),
        "/assets/icon.svg" => Some(("image/svg+xml", BRAND_ICON.to_string())),
        "/assets/console.js" => Some(("text/javascript; charset=utf-8", SCRIPT.to_string())),
        "/assets/locales.js" => {
            let catalogs: Vec<String> = LOCALES.iter().map(|(id, json)| format!("\"{id}\":{json}")).collect();
            Some(("text/javascript; charset=utf-8", format!("const LOCALES = {{{}}};\n", catalogs.join(","))))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::parse_flat_json_object;
    use std::collections::{BTreeMap, BTreeSet};

    fn catalog(json: &str) -> BTreeMap<String, String> {
        // The shared parser caps its input, so feed it one entry at a time.
        json.lines()
            .filter(|l| l.trim_start().starts_with('"'))
            .filter_map(|l| parse_flat_json_object(format!("{{{}}}", l.trim().trim_end_matches(',')).as_bytes()))
            .flatten()
            .collect()
    }

    fn quoted_after<'a>(text: &'a str, marker: &str, quote: char) -> Vec<&'a str> {
        text.split(marker).skip(1).filter_map(|rest| rest.split(quote).next()).collect()
    }

    /// Device names come from the network. The page stays safe because nothing in it can run
    /// markup: no inline scripts or handlers, and no API that parses HTML.
    #[test]
    fn page_has_no_inline_code_or_html_parsing() {
        let page = render_console_html(true, true).to_ascii_lowercase();
        for needle in [" onclick", " onload", " onerror", " onkey", "javascript:", " style=", "<style", "<script>", "{{"] {
            assert!(!page.contains(needle), "{needle}");
        }
        for needle in ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", ".style"] {
            assert!(!SCRIPT.contains(needle), "{needle}");
        }
    }

    #[test]
    fn every_language_has_every_text() {
        let placeholders = |s: &str| -> BTreeSet<String> {
            s.split('{').skip(1).filter_map(|r| r.split('}').next()).map(str::to_string).collect()
        };
        let base = catalog(LOCALES[0].1);
        assert!(base.len() > 150);
        for (id, json) in LOCALES {
            let other = catalog(json);
            assert!(base.keys().eq(other.keys()), "{id}");
            for (key, text) in &base {
                let translated = other.get(key).map(String::as_str).unwrap_or("");
                assert!(!translated.trim().is_empty(), "{id} {key}");
                assert_eq!(placeholders(text), placeholders(translated), "{id} {key}");
            }
        }
        let mut used = quoted_after(PAGE, "data-t=\"", '"');
        used.extend(quoted_after(PAGE, "data-t-placeholder=\"", '"'));
        used.extend(quoted_after(PAGE, "data-t-label=\"", '"'));
        used.extend(quoted_after(SCRIPT, " t('", '\'').iter().filter(|k| !k.ends_with('.')));
        used.extend(quoted_after(SCRIPT, "(t('", '\'').iter().filter(|k| !k.ends_with('.')));
        for key in used {
            assert!(base.contains_key(key), "{key}");
        }
        // Every error the admin API can return has its own message.
        let api = include_str!("admin.rs");
        for code in quoted_after(api, "bad_request(\"", '"') {
            if !matches!(code, "invalid_json" | "invalid_listen") {
                assert!(base.contains_key(&format!("error.{code}")), "{code}");
            }
        }
    }

    #[test]
    fn page_id_references_exist() {
        let ids: BTreeSet<&str> = quoted_after(PAGE, " id=\"", '"').into_iter().collect();
        for id in quoted_after(SCRIPT, "$('", '\'').into_iter().chain(quoted_after(SCRIPT, "setStatus('", '\'')) {
            assert!(ids.contains(id), "{id}");
        }
        for name in quoted_after(SCRIPT, "icon('", '\'') {
            assert!(ids.contains(format!("i-{name}").as_str()), "{name}");
        }
    }
}
