//! The addresses of an imported item.
//!
//! An import reads an address for the site it names, which is its host alone. Whatever else
//! the address says would be dropped by that, and some of it can be a secret: a user name and
//! password in front of the host, a token in the query or the fragment. [`WholeUrls`] is how
//! an importer reads addresses so that none of it is dropped or shown:
//!
//! - [`WholeUrls::read`] takes what the source gave as an address and returns the site it
//!   names. On the way it stores an address that says more than a site once, whole, as a
//!   protected field. Keeping and reading the site happen in that one call, in that order,
//!   so they cannot be done on different texts, and an address that names no valid site is
//!   kept like any other. A text of several lines is several addresses, since no address
//!   has a line break in it. Only a source that lists addresses with commas or semicolons
//!   (a 1Password cell) is split with [`split_url_list`] first: anywhere else a `,` or `;`
//!   is part of the address, and what follows it must not become a site.
//! - [`WholeUrls::keep`] is the storing alone, for an importer that has to decide which item
//!   an address belongs to before it stores anything for it.
//! - [`WholeUrls::show`] copies an address into a field shown in the clear, as
//!   [`url_location_only`] of it. [`shown_host`] is the same for a host name.

use std::collections::BTreeSet;

use crate::MigratedExtraField;
use crate::domain::{extract_host_raw, normalize_domain_input};
use crate::providers::cxf::push_bounded_warning;

/// Label of the protected field that keeps an address with a user name or password in it.
pub(crate) const URL_CREDENTIALS_LABEL: &str = "URL Credentials";
/// Label of the protected field that keeps an address with a query or a fragment.
pub(crate) const ORIGINAL_URL_LABEL: &str = "Original URL";

/// Splits an address into `(prefix, authority, rest)`, where `prefix` is `scheme://`, `//` or
/// empty. Both userinfo helpers below share this so they can never disagree.
///
/// A `://` only marks the scheme when it comes before every `/`, `?` and `#`. Otherwise it
/// belongs to a URL nested in the path or query (`//alice:secret@api.example/v1?next=https://x`)
/// and the authority is the one at the start of the address.
pub(crate) fn split_url_authority(trimmed: &str) -> (&str, &str, &str) {
    let prefix_len = if trimmed.starts_with("//") {
        2
    } else {
        match trimmed.find("://") {
            Some(idx) if trimmed.find(['/', '?', '#']).is_none_or(|d| d > idx) => idx + 3,
            _ => 0,
        }
    };
    let prefix = trimmed.get(..prefix_len).unwrap_or("");
    let after = trimmed.get(prefix_len..).unwrap_or("");
    let authority_end = after.find(['/', '?', '#']).unwrap_or(after.len());
    (
        prefix,
        after.get(..authority_end).unwrap_or(""),
        after.get(authority_end..).unwrap_or(""),
    )
}

/// The addresses in a text: one to a line, since no address has a line break in it.
pub(crate) fn address_lines(text: &str) -> impl Iterator<Item = &str> {
    text.split(['\n', '\r']).map(str::trim).filter(|line| !line.is_empty())
}

/// What stands in front of the host of one address (`user:secret` of `user:secret@host`), if
/// anything does. Whether a host follows does not matter: a password in a broken address
/// (`https://alice:secret@/path`) is a password all the same.
fn userinfo_of(address: &str) -> Option<&str> {
    let (_, authority, _) = split_url_authority(address);
    let at = authority.rfind('@')?;
    Some(authority.get(..at).unwrap_or("").trim()).filter(|userinfo| !userinfo.is_empty())
}

fn without_userinfo(address: &str) -> String {
    let (prefix, authority, rest) = split_url_authority(address);
    match authority.rfind('@') {
        Some(at) => format!("{prefix}{}{rest}", authority.get(at + 1..).unwrap_or("")),
        None => address.to_string(),
    }
}

fn joined_lines(text: &str, each: impl Fn(&str) -> String) -> String {
    address_lines(text).map(each).collect::<Vec<_>>().join("\n")
}

// The four functions below hold for any text a source gives as an address, whether it is one
// address or several lines of them: a caller never has to split first to get a true answer.

/// The text without the user name and password of any address in it (`F612`/`F630`),
/// including protocol-relative (`//alice:secret@api.example/v1`) and scheme-less ones.
pub(crate) fn strip_url_userinfo(raw: &str) -> String {
    joined_lines(raw, without_userinfo)
}

/// Whether an address in the text has a user name or password in front of its host
/// (`user:secret@host`, `F581`/`F630`), with a scheme, protocol-relative or bare. An `@` in a
/// path, query or fragment is not one (`https://example.com/@alice`).
pub fn url_has_embedded_userinfo(raw: &str) -> bool {
    address_lines(raw).any(|address| userinfo_of(address).is_some())
}

/// Whether an address in the text has a `?query` or a `#fragment` with anything in it.
pub(crate) fn url_has_query_or_fragment(raw: &str) -> bool {
    address_lines(raw).any(|address| {
        address
            .find(['?', '#'])
            .and_then(|at| address.get(at..))
            .is_some_and(|rest| !rest.trim_matches(['?', '#']).is_empty())
    })
}

/// The text with nothing but where each address points: no user name or password, no query,
/// no fragment. This is the form that may be shown in the clear.
pub(crate) fn url_location_only(raw: &str) -> String {
    joined_lines(raw, |address| {
        let location = without_userinfo(address);
        let end = location.find(['?', '#']).unwrap_or(location.len());
        location.get(..end).unwrap_or("").to_string()
    })
}

/// For a value a source gives as a host, which is shown in the clear: the part of it that
/// may be shown. A value that says more (a user name or password, a query, a fragment) is
/// added to `noted`, for the caller to keep whole with [`WholeUrls::keep`].
pub(crate) fn shown_location(value: &str, noted: &mut Vec<String>) -> String {
    if url_has_embedded_userinfo(value) || url_has_query_or_fragment(value) {
        noted.push(value.to_string());
        url_location_only(value)
    } else {
        value.to_string()
    }
}

/// The same for an endpoint, whose query is part of what the source put there to be shown:
/// only a user name or password is taken out of it.
pub(crate) fn shown_endpoint(value: &str, noted: &mut Vec<String>) -> String {
    if url_has_embedded_userinfo(value) {
        noted.push(value.to_string());
        strip_url_userinfo(value)
    } else {
        value.to_string()
    }
}

/// Splits a single jump-host line into comma-separated OpenSSH ProxyJump hops when it
/// contains at least two valid hop endpoints outside any `?query`/`#fragment` (`F1292`).
pub(crate) fn split_valid_jump_hops(address: &str) -> Option<Vec<&str>> {
    if !address.contains(',') {
        return None;
    }
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_query = false;
    for (at, c) in address.char_indices() {
        match c {
            '?' | '#' => in_query = true,
            ',' if !in_query => {
                parts.push(address.get(start..at).unwrap_or("").trim());
                start = at + 1;
            }
            _ => {}
        }
    }
    parts.push(address.get(start..).unwrap_or("").trim());
    if parts.len() < 2
        || parts
            .iter()
            .any(|part| part.is_empty() || !has_shown_host(part))
    {
        return None;
    }
    Some(parts)
}

fn sanitize_single_jump_hop(address: &str) -> (String, bool, bool) {
    let has_password = userinfo_of(address).is_some_and(|userinfo| userinfo.contains(':'));
    let has_qf = url_has_query_or_fragment(address);
    if !(has_password || has_qf) {
        return (address.to_string(), false, false);
    }
    let (prefix, authority, rest) = split_url_authority(address);
    let (userinfo, host) = match authority.rfind('@') {
        Some(at) => (
            authority.get(..at).unwrap_or(""),
            authority.get(at + 1..).unwrap_or(""),
        ),
        None => ("", authority),
    };
    let user = userinfo.split(':').next().unwrap_or("").trim();
    let path = rest.get(..rest.find(['?', '#']).unwrap_or(rest.len())).unwrap_or("");
    let shown = if user.is_empty() {
        format!("{prefix}{host}{path}")
    } else {
        format!("{prefix}{user}@{host}{path}")
    };
    (shown, true, has_password)
}

/// The same for an SSH jump host. The user name in front of the host is part of how the host
/// is reached (`alice@jump.example:22`) and stays; a password after it, a query or a fragment
/// is taken out. Comma-separated multi-hop OpenSSH ProxyJump chains are sanitized hop-by-hop
/// so ports and per-hop usernames survive roundtrips while per-hop passwords stay protected (`F1292`).
pub(crate) fn shown_jump_host(value: &str, noted: &mut Vec<String>) -> String {
    let mut redacted_any = false;
    let mut out_lines = Vec::new();
    let mut extra_password_hops = Vec::new();
    for line in address_lines(value) {
        if let Some(hops) = split_valid_jump_hops(line) {
            let mut shown_hops = Vec::with_capacity(hops.len());
            let mut line_had_password = false;
            for hop in hops {
                let (shown, redacted, had_pw) = sanitize_single_jump_hop(hop);
                if redacted {
                    redacted_any = true;
                }
                if had_pw {
                    line_had_password = true;
                    if !url_has_embedded_userinfo(line) {
                        extra_password_hops.push(hop.to_string());
                    }
                }
                shown_hops.push(shown);
            }
            if line_had_password {
                redacted_any = true;
            }
            out_lines.push(shown_hops.join(","));
        } else {
            let (shown, redacted, _) = sanitize_single_jump_hop(line);
            if redacted {
                redacted_any = true;
            }
            out_lines.push(shown);
        }
    }
    if redacted_any {
        noted.push(value.to_string());
        noted.extend(extra_password_hops);
        out_lines.join("\n")
    } else {
        value.to_string()
    }
}

/// The host of an address for showing in the clear (a server's host name, a title). Unlike
/// the site an address is filled on, it is not validated; a user name or password in front
/// of it is never part of it, with or without a scheme.
pub(crate) fn shown_host(raw: &str) -> String {
    extract_host_raw(&url_location_only(raw))
}

/// Strict TCP/UDP port syntax shared by URL host extraction, structured host validation,
/// and `resolve_dev_endpoint` (`F1238`/`F1259`/`F1264`): 1..=5 ASCII digits in `1..=65535`,
/// normalized without leading zeros (`"02222"` -> `"2222"`).
pub(crate) fn parse_strict_port(p_str: &str) -> Option<String> {
    if p_str.is_empty()
        || p_str.len() > 5
        || !p_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let p_num: u16 = p_str.parse().ok()?;
    (p_num >= 1).then(|| p_num.to_string())
}

/// Returns `true` when a sanitized display host/URL value (`shown_location` / `shown_jump_host`)
/// names a valid structured network endpoint using the exact same host and strict port grammar
/// as [`crate::providers::cxf::extract_host_and_port_from_url`] (`F1233`/`F1259`/`F1267`).
///
/// Allows valid domains, IPv4, IPv6, single-label intranet hostnames, and protocol-relative URLs,
/// while rejecting empty/invalid domain labels (e.g. `backup..example`, `-bad.example`), invalid
/// inline ports, non-host schemes, and hostless addresses.
pub(crate) fn has_shown_host(raw: &str) -> bool {
    crate::providers::cxf::extract_host_and_port_from_url(raw).is_some()
}

/// Returns `true` when a sanitized SSH jump-host line names either a single valid host or a
/// comma-separated multi-hop OpenSSH ProxyJump chain of valid hosts (`F1292`).
pub(crate) fn has_shown_jump_host(raw: &str) -> bool {
    has_shown_host(raw) || split_valid_jump_hops(raw).is_some()
}

/// Extracts the normalized non-query path segment (trimmed of leading/trailing `/`) from the
/// primary address line when it names a valid endpoint (`F1275`/`F1279`). Case is preserved
/// because database names are case-sensitive (`Orders` != `orders`).
pub(crate) fn extract_url_path_trimmed(raw: &str) -> String {
    let primary = address_lines(raw).next().unwrap_or("");
    if primary.is_empty() || crate::providers::cxf::extract_host_and_port_from_url(primary).is_none() {
        return String::new();
    }
    let (_, _, rest) = split_url_authority(primary);
    let path = rest.split(['?', '#']).next().unwrap_or("");
    path.trim_matches('/').to_string()
}

/// Applies `show_one` (`shown_location` or `shown_jump_host`) line-by-line to a structured
/// host or jump-host value (`F1233`/`F1237`/`F1241`). Keeps every sanitized line that still
/// names a valid host, ensures every non-blank hostless source line enters `noted` for
/// `WholeUrls::keep` preservation, and returns `true` if any source line had no valid host.
pub(crate) fn shown_structured_host_lines(
    raw: &str,
    noted: &mut Vec<String>,
    show_one: fn(&str, &mut Vec<String>) -> String,
) -> (String, bool) {
    shown_structured_lines_with(raw, noted, show_one, has_shown_host)
}

/// Like [`shown_structured_host_lines`], allowing comma-separated OpenSSH ProxyJump chains
/// on jump-host fields (`F1292`).
pub(crate) fn shown_structured_jump_host_lines(
    raw: &str,
    noted: &mut Vec<String>,
) -> (String, bool) {
    shown_structured_lines_with(raw, noted, shown_jump_host, has_shown_jump_host)
}

fn shown_structured_lines_with(
    raw: &str,
    noted: &mut Vec<String>,
    show_one: fn(&str, &mut Vec<String>) -> String,
    validate: fn(&str) -> bool,
) -> (String, bool) {
    let mut kept = Vec::new();
    let mut damaged = false;
    for line in address_lines(raw) {
        let shown = show_one(line, noted);
        if !validate(&shown) {
            noted.push(line.to_string());
            damaged = true;
        } else {
            kept.push(shown);
        }
    }
    (kept.join("\n"), damaged)
}

/// Splits what a source gives as the addresses of an item into single addresses.
///
/// A line break always separates. A comma or a semicolon separates only where it cannot be
/// part of the address it follows:
///
/// - not inside its query or fragment, where they are ordinary characters
///   (`/login?token=abc,def`), so nothing after a `?` or `#` is ever read as another site;
/// - not inside a user name or password in front of its host (`https://alice:pw;x@host/`),
///   so a password is never cut in two and lost to both halves.
///
/// This is for a source that lists addresses this way (a 1Password value). Anywhere else a
/// comma or semicolon is part of the address.
pub(crate) fn split_url_list(list: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for line in list.split(['\n', '\r']) {
        if !line.contains([',', ';']) {
            out.push(line);
            continue;
        }
        let mut marks = AuthorityMarks::of(line);
        let mut start = 0;
        let mut in_query = false;
        // Where the authority of the address that starts at `start` ends. Worked out once
        // per address, the first time a comma or semicolon asks for it.
        let mut authority_end: Option<usize> = None;
        for (at, c) in line.char_indices() {
            match c {
                '?' | '#' => in_query = true,
                ',' | ';' if !in_query => {
                    let end = *authority_end.get_or_insert_with(|| marks.authority_end_from(line, start));
                    if at <= end && marks.userinfo_follows(at) {
                        continue;
                    }
                    out.push(line.get(start..at).unwrap_or(""));
                    start = at + 1;
                    authority_end = None;
                }
                _ => {}
            }
        }
        out.push(line.get(start..).unwrap_or(""));
    }
    out.into_iter().map(str::trim).filter(|s| !s.is_empty()).collect()
}

/// One monotonic forward cursor over a line: O(1) memory, O(N) total time across a left-to-right
/// scan (`F791`/`F803`), and self-defending even if a query ever moves backward.
#[derive(Default)]
struct ForwardCursor {
    initialized: bool,
    last_from: usize,
    pos: usize,
}

impl ForwardCursor {
    fn next_matching(
        &mut self,
        bytes: &[u8],
        from: usize,
        pred: impl Fn(&[u8], usize) -> bool,
    ) -> usize {
        if self.initialized && from >= self.last_from && from <= self.pos {
            self.last_from = from;
            return self.pos;
        }
        let mut i = from;
        while i < bytes.len() {
            if pred(bytes, i) {
                break;
            }
            i += 1;
        }
        self.initialized = true;
        self.last_from = from;
        self.pos = i;
        i
    }
}

/// Monotonic forward cursors for `@`, `://`, and authority terminators (`/`, `?`, `#`) in a
/// single line (`F803`): zero heap allocation regardless of line length (avoiding 24× per-byte
/// lookup tables on multi-megabyte cells) while still visiting every byte at most a fixed
/// number of times as `split_url_list` walks left-to-right.
struct AuthorityMarks<'a> {
    bytes: &'a [u8],
    at: ForwardCursor,
    end_after_sep: ForwardCursor,
    scheme: ForwardCursor,
    end_from_addr: ForwardCursor,
    end_from_auth: ForwardCursor,
}

impl<'a> AuthorityMarks<'a> {
    fn of(line: &'a str) -> Self {
        Self {
            bytes: line.as_bytes(),
            at: ForwardCursor::default(),
            end_after_sep: ForwardCursor::default(),
            scheme: ForwardCursor::default(),
            end_from_addr: ForwardCursor::default(),
            end_from_auth: ForwardCursor::default(),
        }
    }

    fn is_end(bytes: &[u8], i: usize) -> bool {
        bytes.get(i).is_some_and(|b| matches!(*b, b'/' | b'?' | b'#'))
    }

    fn is_scheme_mark(bytes: &[u8], i: usize) -> bool {
        bytes.get(i..i + 3) == Some(b"://".as_slice())
    }

    /// Where the authority of the address that starts at `start` of `line` ends, as
    /// [`split_url_authority`] reads it: a comma or a semicolon up to there has not left the
    /// part of the address a user name or password can be in.
    fn authority_end_from(&mut self, line: &str, start: usize) -> usize {
        let rest = line.get(start..).unwrap_or("");
        let address_at = start + (rest.len() - rest.trim_start().len());
        let first_end = self.end_from_addr.next_matching(self.bytes, address_at, Self::is_end);
        let scheme_mark = self.scheme.next_matching(self.bytes, address_at, Self::is_scheme_mark);
        let authority_at = if line.get(address_at..).is_some_and(|address| address.starts_with("//")) {
            address_at + 2
        } else if scheme_mark < self.bytes.len() && first_end > scheme_mark {
            scheme_mark + 3
        } else {
            address_at
        };
        self.end_from_auth.next_matching(self.bytes, authority_at, Self::is_end)
    }

    /// Whether, after the mark at `at`, an `@` comes before the authority ends: the mark
    /// can then be part of a user name or password.
    fn userinfo_follows(&mut self, at: usize) -> bool {
        let from = at + 1;
        let next_at = self.at.next_matching(self.bytes, from, |b, i| b.get(i) == Some(&b'@'));
        let next_end = self.end_after_sep.next_matching(self.bytes, from, Self::is_end);
        next_at < next_end
    }
}

/// The addresses of one item: what was kept whole and what was shown. See the module
/// description.
#[derive(Default)]
pub(crate) struct WholeUrls {
    kept: BTreeSet<String>,
    shown: BTreeSet<String>,
}

impl WholeUrls {
    /// Reads what a source gives as an address, one to a line when there are several: keeps
    /// each one that says more than a site (see [`Self::keep`]), and returns for each the
    /// site it names, `None` when it names no valid one. An address is kept whether or not
    /// it names a valid site.
    pub(crate) fn read(
        &mut self,
        list: &str,
        fields: &mut Vec<MigratedExtraField>,
        warn_title: &str,
        warnings: &mut Vec<String>,
    ) -> Vec<Option<String>> {
        address_lines(list)
            .map(|raw| {
                self.keep(raw, fields, warn_title, warnings);
                normalize_domain_input(raw).ok()
            })
            .collect()
    }

    /// [`Self::read`] for an importer that only wants the sites: those the given texts name,
    /// in order and without repeats. Addresses that name no valid site are left out of the
    /// result and kept whole as protected fields. Return the damage flag alongside the sites
    /// so a broken address cannot be mistaken for an intentionally empty scope.
    pub(crate) fn read_sites<'a>(
        &mut self,
        lists: impl IntoIterator<Item = &'a str>,
        fields: &mut Vec<MigratedExtraField>,
        warn_title: &str,
        warnings: &mut Vec<String>,
    ) -> (Vec<String>, bool) {
        self.read_sites_with_endpoint_hosts(lists, false, fields, warn_title, warnings)
    }

    /// Like [`Self::read_sites`], with `allow_endpoint_hosts` permitting valid intranet single-label
    /// and IPv6 Server/Database endpoints (`F1260`) to remain healthy without entering autofill
    /// `domains` or skipping `Original URL` preservation.
    pub(crate) fn read_sites_with_endpoint_hosts<'a>(
        &mut self,
        lists: impl IntoIterator<Item = &'a str>,
        allow_endpoint_hosts: bool,
        fields: &mut Vec<MigratedExtraField>,
        warn_title: &str,
        warnings: &mut Vec<String>,
    ) -> (Vec<String>, bool) {
        let mut damaged = false;
        let mut seen = BTreeSet::new();
        let mut sites = Vec::new();
        for list in lists {
            for (raw, site) in address_lines(list).zip(self.read(list, fields, warn_title, warnings))
            {
                match site {
                    Some(site) => {
                        if seen.insert(site.clone()) {
                            sites.push(site);
                        }
                    }
                    None if allow_endpoint_hosts
                        && crate::providers::cxf::extract_host_and_port_from_url(raw).is_some() =>
                    {
                        // Valid intranet/IPv6 Server or Database endpoint: kept in `Original URL`
                        // by `Self::read`, kept out of autofill `domains`, and not marked damaged (`F1260`).
                    }
                    None => {
                        damaged = true;
                        push_bounded_warning(
                            warnings,
                            format!("unsupported_credential_skipped:{warn_title}:invalid_url_scope"),
                        );
                    }
                }
            }
        }
        (sites, damaged)
    }

    /// Whether [`Self::keep`] has something to store of `raw`: a user name or password, a
    /// query or a fragment, or an address that names no valid site at all (nothing of it is
    /// in the item's sites then, and a path can be a secret as well).
    pub(crate) fn says_more(raw: &str) -> bool {
        url_has_embedded_userinfo(raw)
            || url_has_query_or_fragment(raw)
            || address_lines(raw).any(|address| normalize_domain_input(address).is_err())
    }

    /// Copies `raw` into a `label` field that is shown in the clear: where it points and
    /// nothing else, once per item.
    pub(crate) fn show(&mut self, raw: &str, label: &str, fields: &mut Vec<MigratedExtraField>) {
        let shown = url_location_only(raw);
        if shown.is_empty() || !self.shown.insert(shown.clone()) {
            return;
        }
        fields.push(MigratedExtraField {
            field_type: "url".to_string(),
            label: label.to_string(),
            value: shown,
            region: String::new(),
            postal: String::new(),
            is_primary_username: false,
        });
    }

    pub(crate) fn shown_urls(&self) -> impl Iterator<Item = &str> {
        self.shown.iter().map(String::as_str)
    }

    /// Preserves explicit-port URLs that `WholeUrls::says_more` did not already store as
    /// `Original URL` / `URL Credentials`, deduplicated by `(normalized_host, port, path)`
    /// (`F1254`/`F1279`). Never widens autofill `domains`.
    pub(crate) fn preserve_explicit_ports<'a>(
        &mut self,
        addresses: impl IntoIterator<Item = &'a str>,
        label: &str,
        already_covered: Option<(&str, &str, &str)>,
        fields: &mut Vec<MigratedExtraField>,
    ) {
        let mut saved_endpoints: BTreeSet<(String, String, String)> = BTreeSet::new();
        let covered_triple = already_covered.and_then(|(h, p, db_path)| {
            let h_low = h.trim().trim_end_matches('.').to_ascii_lowercase();
            let p_trim = p.trim();
            if !h_low.is_empty() && !p_trim.is_empty() {
                Some((h_low, p_trim.to_string(), db_path.trim().to_string()))
            } else {
                None
            }
        });
        for addr in addresses {
            for line in address_lines(addr) {
                if Self::says_more(line) {
                    continue;
                }
                if let Ok(host) = normalize_domain_input(line)
                    && let Some((_, Some(port))) =
                        crate::providers::cxf::extract_host_and_port_from_url(line)
                {
                    let host_low = host.trim_end_matches('.').to_ascii_lowercase();
                    let path = extract_url_path_trimmed(line);
                    let covered_by_primary = covered_triple.as_ref().is_some_and(|(ch, cp, cpath)| {
                        ch == &host_low && cp == &port && (path.is_empty() || path == *cpath)
                    });
                    if !covered_by_primary && saved_endpoints.insert((host_low, port, path)) {
                        self.show(line, label, fields);
                    }
                }
            }
        }
    }

    /// Secondary accounts retain their own protected locations even when two
    /// accounts share a URL. Preserve the full original before extracting a location.
    /// Returns `true` when `raw` fails domain normalization so callers propagate damage (`F1215`).
    #[must_use]
    pub(crate) fn keep_additional_login_location(
        &mut self,
        raw: &str,
        label: &str,
        fields: &mut Vec<MigratedExtraField>,
        warn_title: &str,
        warnings: &mut Vec<String>,
    ) -> bool {
        self.keep(raw, fields, warn_title, warnings);
        if normalize_domain_input(raw).is_err() {
            push_bounded_warning(
                warnings,
                format!("unsupported_credential_skipped:{warn_title}:invalid_url_scope"),
            );
            return true;
        }
        if url_has_embedded_userinfo(raw) {
            return false;
        }
        let location = url_location_only(raw);
        if !location.is_empty() {
            fields.push(MigratedExtraField {
                field_type: "password".to_string(),
                label: label.to_string(),
                value: location,
                region: String::new(),
                postal: String::new(),
                is_primary_username: false,
            });
        }
        false
    }

    /// Stores `raw` whole in `fields`, protected, when it has a user name or password, a
    /// query or a fragment, or names no valid site at all, and this item has not kept it yet.
    ///
    /// Should `raw` hold several lines of addresses, every one of them is looked at, so a
    /// secret in the second is kept (and reported) like one in the first.
    ///
    /// An address with a user name or password is also reported, as it always was: the
    /// warning keeps the source file from being shredded.
    pub(crate) fn keep(
        &mut self,
        raw: &str,
        fields: &mut Vec<MigratedExtraField>,
        warn_title: &str,
        warnings: &mut Vec<String>,
    ) {
        let whole = raw.trim();
        if !Self::says_more(whole) || !self.kept.insert(whole.to_string()) {
            return;
        }
        let has_userinfo = url_has_embedded_userinfo(whole);
        fields.push(MigratedExtraField {
            field_type: "password".to_string(),
            label: if has_userinfo { URL_CREDENTIALS_LABEL } else { ORIGINAL_URL_LABEL }.to_string(),
            value: whole.to_string(),
            region: String::new(),
            postal: String::new(),
            is_primary_username: false,
        });
        if has_userinfo {
            push_bounded_warning(
                warnings,
                format!("unsupported_credential_skipped:{warn_title}:url_embedded_userinfo"),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_list_of_addresses_is_split_in_one_pass() {
        // A password made of semicolons, and a cell made of them: each mark is decided
        // without reading the rest of the line again.
        let password = ";".repeat(200_000);
        let one = format!("https://alice:{password}@host.example/path");
        let started = std::time::Instant::now();
        assert_eq!(split_url_list(&one), [one.as_str()]);
        let many = "a.example;".repeat(100_000);
        assert_eq!(split_url_list(&many).len(), 100_000);
        assert_eq!(split_url_list(&";".repeat(300_000)).len(), 0);
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "{:?}", started.elapsed());

        // The rule itself is unchanged.
        assert_eq!(split_url_list("https://a.example, b.example;c.example"), ["https://a.example", "b.example", "c.example"]);
        assert_eq!(split_url_list("https://u:p;x@h.example/,b.example"), ["https://u:p;x@h.example/", "b.example"]);
        assert_eq!(split_url_list("a.example/p;x@y,b.example"), ["a.example/p", "x@y", "b.example"]);
        assert_eq!(split_url_list("https://a.example/?q=1,2;3"), ["https://a.example/?q=1,2;3"]);
        assert_eq!(split_url_list("a.example,https://u:p,q@b.example"), ["a.example", "https://u:p,q@b.example"]);
    }

    #[test]
    fn a_jump_host_keeps_its_user_and_loses_its_password() {
        let mut noted = Vec::new();
        for usual in ["jump.example", "ops@jump.example", "ops@jump.example:22", "ssh://ops@jump.example"] {
            assert_eq!(shown_jump_host(usual, &mut noted), usual);
        }
        assert!(noted.is_empty());
        assert_eq!(shown_jump_host("ops:pw@jump.example:22", &mut noted), "ops@jump.example:22");
        assert_eq!(shown_jump_host("ssh://ops:pw@jump.example/?t=1#f", &mut noted), "ssh://ops@jump.example/");
        assert_eq!(shown_jump_host("ssh://:pw@jump.example", &mut noted), "ssh://jump.example");
        assert_eq!(shown_jump_host("jump.example/?t=1", &mut noted), "jump.example/");
        assert_eq!(noted.len(), 4);
    }

    #[test]
    fn userinfo_is_found_at_the_start_of_the_address_only() {
        let cases = [
            ("https://alice:secret@api.example/v1", true, "https://api.example/v1"),
            ("//alice:secret@api.example/v1", true, "//api.example/v1"),
            (
                "//alice:secret@api.example/v1?next=https://other.example",
                true,
                "//api.example/v1?next=https://other.example",
            ),
            (
                "alice:secret@api.example/v1?next=https://other.example/",
                true,
                "api.example/v1?next=https://other.example/",
            ),
            (
                "https://alice:secret@api.example?next=https://u:p@other.example",
                true,
                "https://api.example?next=https://u:p@other.example",
            ),
            ("https://api.example/@alice", false, "https://api.example/@alice"),
            (
                "//api.example/v1?next=https://u:p@other.example",
                false,
                "//api.example/v1?next=https://u:p@other.example",
            ),
            ("api.example/v1", false, "api.example/v1"),
        ];
        for (raw, has_userinfo, stripped) in cases {
            assert_eq!(url_has_embedded_userinfo(raw), has_userinfo, "{raw}");
            assert_eq!(strip_url_userinfo(raw), stripped, "{raw}");
        }
    }

    #[test]
    fn only_where_an_address_points_is_shown_in_the_clear() {
        for (raw, has, shown) in [
            ("https://example.com/session?access_token=abc", true, "https://example.com/session"),
            ("https://example.com/#/reset/abc", true, "https://example.com/"),
            ("https://alice:pw@example.com:8443/v1?t=1#x", true, "https://example.com:8443/v1"),
            ("example.com?x=1", true, "example.com"),
            ("https://example.com/login", false, "https://example.com/login"),
            ("https://example.com/?", false, "https://example.com/"),
            ("https://example.com/#", false, "https://example.com/"),
            ("", false, ""),
        ] {
            assert_eq!(url_has_query_or_fragment(raw), has, "{raw}");
            assert_eq!(url_location_only(raw), shown, "{raw}");
        }
    }

    #[test]
    fn a_list_of_addresses_is_never_cut_inside_a_query() {
        for (list, parts) in [
            ("https://a.example, b.example;c.example", vec!["https://a.example", "b.example", "c.example"]),
            ("https://example.com/login?token=abc,def", vec!["https://example.com/login?token=abc,def"]),
            ("https://example.com/#a;b.example", vec!["https://example.com/#a;b.example"]),
            (
                "https://a.example/?x=1,https://b.example\nhttps://c.example,d.example",
                vec!["https://a.example/?x=1,https://b.example", "https://c.example", "d.example"],
            ),
            (" ; ,\r\n", vec![]),
        ] {
            assert_eq!(split_url_list(list), parts, "{list}");
        }
        let (mut fields, mut warnings) = (Vec::new(), Vec::new());
        assert_eq!(
            WholeUrls::default().read_sites(
                ["https://example.com/login?token=abc,evil.example"],
                &mut fields,
                "Site",
                &mut warnings
            ),
            (vec![String::from("example.com")], false),
            "nothing in a query becomes a site the password is filled on"
        );
    }

    #[test]
    fn reading_keeps_every_address_of_a_text_before_it_asks_for_its_site() {
        let mut whole = WholeUrls::default();
        let (mut fields, mut warnings) = (Vec::new(), Vec::new());
        // Three addresses in one text: a plain one, one with a password in it, and one that
        // names no valid site and still carries a password.
        let text = "https://a.example/login\nhttps://alice:secret@b.example/\n//bob:pw@not a host/x";
        let read = whole.read(text, &mut fields, "Site", &mut warnings);
        let sites: Vec<Option<&str>> = read.iter().map(|site| site.as_deref()).collect();
        assert_eq!(sites, [Some("a.example"), Some("b.example"), None]);
        let kept: Vec<(&str, &str)> = fields.iter().map(|f| (f.label.as_str(), f.value.as_str())).collect();
        assert_eq!(
            kept,
            [
                (URL_CREDENTIALS_LABEL, "https://alice:secret@b.example/"),
                (URL_CREDENTIALS_LABEL, "//bob:pw@not a host/x"),
            ]
        );
        assert!(fields.iter().all(|f| f.field_type == "password"));
        assert_eq!(warnings.len(), 2);

        // A comma or a semicolon is part of the address: what follows one is no site.
        let (mut fields, mut warnings) = (Vec::new(), Vec::new());
        let sites = WholeUrls::default().read("https://safe.example/path;evil.example", &mut fields, "Site", &mut warnings);
        assert_eq!(sites, [Some("safe.example".to_string())]);

        // Handed a text of several addresses as if it were one, `keep` still sees the secret
        // in the second and keeps the text.
        let mut whole = WholeUrls::default();
        let (mut fields, mut warnings) = (Vec::new(), Vec::new());
        whole.keep("https://a.example/login\nhttps://alice:secret@b.example/", &mut fields, "Site", &mut warnings);
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].label, URL_CREDENTIALS_LABEL);
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn a_password_in_an_address_is_seen_wherever_and_however_it_is_written() {
        // A semicolon or a comma in the password, a second line, a missing host.
        for text in [
            "https://alice:secret;@api.example/",
            "https://alice:se,cret@api.example/",
            "https://a.example/path\nhttps://bob:secret@b.example/",
            "https://alice:secret@/path",
        ] {
            assert!(url_has_embedded_userinfo(text), "{text}");
            assert!(!url_location_only(text).contains("secret"), "{text}");
            assert!(!strip_url_userinfo(text).contains("secret"), "{text}");
            let (mut fields, mut warnings) = (Vec::new(), Vec::new());
            WholeUrls::default().keep(text, &mut fields, "Site", &mut warnings);
            let kept: Vec<(&str, &str)> = fields.iter().map(|f| (f.label.as_str(), f.value.as_str())).collect();
            assert_eq!(kept, [(URL_CREDENTIALS_LABEL, text)]);
            assert_eq!(warnings.len(), 1, "{text}");
        }
        assert_eq!(
            strip_url_userinfo("https://a:1@a.example/x\nhttps://b:2@b.example/y"),
            "https://a.example/x\nhttps://b.example/y"
        );
        // A list of addresses is not cut inside a password either.
        assert_eq!(split_url_list("https://alice:secret;@api.example/"), ["https://alice:secret;@api.example/"]);
        assert_eq!(
            split_url_list("https://a.example/x;https://alice:p,w@b.example/"),
            ["https://a.example/x", "https://alice:p,w@b.example/"]
        );

        // A value given for a host or an endpoint: what may be shown, and the value noted.
        let mut noted = Vec::new();
        assert_eq!(shown_location("https://alice:secret@srv.example/?token=t", &mut noted), "https://srv.example/");
        assert_eq!(shown_location("srv.example:22", &mut noted), "srv.example:22");
        assert_eq!(shown_endpoint("https://k:s@api.example/v1?region=eu", &mut noted), "https://api.example/v1?region=eu");
        assert_eq!(noted, ["https://alice:secret@srv.example/?token=t", "https://k:s@api.example/v1?region=eu"]);
    }

    #[test]
    fn what_is_shown_of_an_address_is_where_it_points_and_once() {
        let mut whole = WholeUrls::default();
        let mut fields = Vec::new();
        whole.show("https://alice:pw@db.example:5432/app?sslmode=require#x", "Server URL", &mut fields);
        whole.show("https://db.example:5432/app?other=1", "Server URL", &mut fields);
        whole.show("https://db.example:6543/app", "Server URL", &mut fields);
        let shown: Vec<(&str, &str)> = fields.iter().map(|f| (f.field_type.as_str(), f.value.as_str())).collect();
        assert_eq!(shown, [("url", "https://db.example:5432/app"), ("url", "https://db.example:6543/app")]);

        // A host shown in the clear never includes what stands in front of it, with or
        // without a scheme.
        assert_eq!(shown_host("token@server.example"), "server.example");
        assert_eq!(shown_host("ssh://alice:pw@server.example:22/x?y"), "server.example");
        assert_eq!(shown_host("server.example"), "server.example");
    }

    #[test]
    fn an_address_that_says_more_than_a_site_is_kept_whole_once() {
        let mut whole = WholeUrls::default();
        let mut fields = Vec::new();
        let mut warnings = Vec::new();
        for url in [
            "https://alice:pw@example.com/?t=1",
            " https://example.com/session?access_token=abc ",
            "https://example.com/session?access_token=abc",
            "https://example.com/login",
            "https://alice:pw@example.com/?t=1",
        ] {
            whole.keep(url, &mut fields, "Site", &mut warnings);
        }
        let kept: Vec<(&str, &str, &str)> = fields
            .iter()
            .map(|f| (f.field_type.as_str(), f.label.as_str(), f.value.as_str()))
            .collect();
        assert_eq!(
            kept,
            [
                ("password", URL_CREDENTIALS_LABEL, "https://alice:pw@example.com/?t=1"),
                ("password", ORIGINAL_URL_LABEL, "https://example.com/session?access_token=abc"),
            ]
        );
        assert_eq!(warnings, ["unsupported_credential_skipped:Site:url_embedded_userinfo"]);
    }

    #[test]
    fn read_sites_warns_on_invalid_url_and_split_handles_large_query_without_table_blowup() {
        // `F800`: `read_sites` MUST emit `invalid_url_scope` for any unparseable URL while
        // still preserving the whole URL in protected `Original URL`.
        let mut whole = WholeUrls::default();
        let mut fields = Vec::new();
        let mut warnings = Vec::new();
        let (sites, damaged) = whole.read_sites(
            ["https://ok.example/", "//vault.example/reset/abc"],
            &mut fields,
            "OnePass",
            &mut warnings,
        );
        assert!(damaged);
        assert_eq!(sites, ["ok.example"]);
        assert!(fields.iter().any(|f| {
            f.field_type == "password"
                && f.label == ORIGINAL_URL_LABEL
                && f.value == "//vault.example/reset/abc"
        }));
        assert!(
            warnings.iter().any(|w| w == "unsupported_credential_skipped:OnePass:invalid_url_scope"),
            "invalid URL in read_sites MUST warn to block auto-shred (`F800`): {warnings:?}"
        );

        // `F803`: Multi-megabyte URL with a comma inside its query splits cleanly with O(1)
        // cursor state instead of allocating 24x per-byte lookup tables.
        let big_query = format!("https://big.example/path?p={},tail", "a".repeat(2 * 1024 * 1024));
        let split_big = split_url_list(&big_query);
        assert_eq!(split_big.len(), 1);
        assert_eq!(split_big[0], big_query);

        // Multiple URLs with commas/semicolons in userinfo and query on one line.
        let multi = "https://u:p,1@one.example/a;https://u:p;2@two.example/b?q=x,y;z";
        assert_eq!(
            split_url_list(multi),
            ["https://u:p,1@one.example/a", "https://u:p;2@two.example/b?q=x,y;z"]
        );
    }
}
