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

use std::collections::{BTreeMap, BTreeSet};

use crate::{ConnectionField, HostSyntax, MigratedExtraField, RetainedFieldRole};
use crate::domain::{extract_host_raw, normalize_domain_input};
use super::ItemNotices;

/// The selected jump host is independent of the host/port being resolved.
pub(super) fn append_jump_alternatives(primary: &str, alternatives: &[String], fields: &mut Vec<MigratedExtraField>) {
    let mut seen = BTreeSet::from([primary]);
    for extra in alternatives {
        if !extra.is_empty() && seen.insert(extra.as_str()) {
            fields.push(MigratedExtraField {
                field_type: "text".into(),
                label: "Additional Jump Host".into(),
                value: extra.clone(),
                region: String::new(),
                postal: String::new(),
                ..Default::default()
            });
        }
    }
}

/// Label of the protected field that keeps an address with a user name or password in it.
pub(crate) const URL_CREDENTIALS_LABEL: &str = "URL Credentials";
/// Label of the protected field that keeps an address with a query or a fragment.
pub(crate) const ORIGINAL_URL_LABEL: &str = "Original URL";

impl RetainedFieldRole {
    /// User-defined web links and retained service locations use different
    /// syntax. A visible service field can hold only the public location.
    pub fn accepts_url_edit(self, value: &str) -> bool {
        if self.validation_slot().is_some_and(ConnectionField::is_host) {
            !value.is_empty() && url_location_only(value) == value && address_lines(value).all(has_shown_host)
        } else {
            let prefix = split_url_authority(value).0;
            prefix.eq_ignore_ascii_case("http://") || prefix.eq_ignore_ascii_case("https://")
        }
    }

    /// Outside login scope, a bare service address inherits its source
    /// kind. A web URL can be an unrelated management site.
    pub(super) fn supplemental_service(item_kind: &str, address: &str) -> Option<Self> {
        let owner = if item_kind == "database" { Self::Database } else { Self::Server };
        match split_url_authority(address).0 {
            "" | "//" => Some(owner),
            _ => super::database::service_protocol_for(address, owner),
        }
    }

    /// Only a declared service field can acquire a role from its protocol.
    /// Unrelated custom fields are never candidates, regardless of contents.
    pub(crate) fn at_address(self, address: &str) -> Self {
        let address = address.trim();
        if address.contains(['\n', '\r']) {
            // The field carries the group default. Each line can override it.
            return self;
        }
        match self {
            Self::Database | Self::Server => super::database::service_protocol_for(address, self).unwrap_or(self),
            _ => self,
        }
    }

    fn primary_host_slot(self) -> Option<ConnectionField> {
        match self {
            Self::ServerHost => Some(ConnectionField::ServerHost(HostSyntax::Lines)),
            Self::DatabaseHost => Some(ConnectionField::DatabaseHost(HostSyntax::Lines)),
            Self::OnePasswordServerList => Some(ConnectionField::ServerHost(HostSyntax::OnePassword)),
            Self::OnePasswordDatabaseList => Some(ConnectionField::DatabaseHost(HostSyntax::OnePassword)),
            _ => None,
        }
    }

    pub(crate) fn is_primary_for(self, owner: Self) -> bool {
        matches!((owner, self.primary_host_slot()),
            (Self::Server, Some(ConnectionField::ServerHost(_))) | (Self::Database, Some(ConnectionField::DatabaseHost(_))))
    }

    /// A backup retains a validation rule without claiming the primary
    /// slot. Ordinary URLs and custom labels cannot acquire either role.
    pub(super) fn validation_slot(self) -> Option<ConnectionField> {
        match self {
            Self::Parameter(slot) | Self::Unresolved(slot, _) | Self::Validated(slot) => Some(slot),
            Self::JumpHost | Self::OnePasswordJumpList => Some(ConnectionField::JumpHost),
            Self::Server => Some(ConnectionField::ServerHost(HostSyntax::Lines)),
            Self::Database => Some(ConnectionField::DatabaseHost(HostSyntax::Lines)),
            Self::OnePasswordServerAlternatives => Some(ConnectionField::ServerHost(HostSyntax::OnePassword)),
            Self::OnePasswordDatabaseAlternatives => Some(ConnectionField::DatabaseHost(HostSyntax::OnePassword)),
            role => role.primary_host_slot(),
        }
    }

    pub(crate) fn locations(self, raw: &str) -> impl Iterator<Item = (Self, &str)> {
        let (default, syntax) = match self.validation_slot() {
            Some(field) if field.is_host() && matches!(self, Self::Validated(_)) => (Self::Original, HostSyntax::Lines),
            Some(ConnectionField::ServerHost(syntax)) => (Self::Server, syntax),
            Some(ConnectionField::DatabaseHost(syntax)) => (Self::Database, syntax),
            _ => (self, HostSyntax::Lines),
        };
        let list = syntax == HostSyntax::OnePassword;
        let parts = list.then(|| super::onepassword::split_1password_urls(raw));
        let address = matches!(default, Self::Server | Self::Database | Self::Original);
        parts.into_iter().flatten()
            .chain((address && !list).then_some(raw).into_iter().flat_map(address_lines))
            .map(move |address| (default.at_address(address), address))
    }

    pub(super) fn service_label(self) -> Option<&'static str> {
        match self {
            Self::Server => Some("Server URL"),
            Self::Database => Some("Database URL"),
            _ => None,
        }
    }
}

/// A bare SSH endpoint only represents a host and port. It cannot
/// express a web origin, another protocol, or a path on the same host.
pub(super) fn represented_by_ssh(raw: &str) -> bool {
    ssh_location(raw) && location_path(raw).is_empty()
}

pub(super) fn ssh_location(raw: &str) -> bool {
    let prefix = split_url_authority(raw).0;
    matches!(prefix, "" | "//") || prefix.eq_ignore_ascii_case("ssh://")
}

impl crate::ResolvedDevEndpoint {
    pub(super) fn matches_ssh_endpoint(&self, address: &str, host: &str, port: Option<&str>) -> bool {
        self.host.eq_ignore_ascii_case(host)
            && port.is_none_or(|p| p == self.port)
            && ssh_location(address)
    }

    pub(super) fn covers_ssh(&self, address: &str, host: &str, port: Option<&str>) -> bool {
        self.matches_ssh_endpoint(address, host, port) && location_path(address).is_empty()
    }
}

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

/// Result of editing the single server address field.
pub struct ServerAddressEdit {
    pub host: String,
    pub port: String,
    pub username: String,
}

impl std::fmt::Debug for ServerAddressEdit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerAddressEdit").finish_non_exhaustive()
    }
}

/// A single-label host such as `data` followed by a numeric port needs
/// an authority marker once the original database scheme is omitted.
pub(super) fn needs_authority_prefix(authority: &str) -> bool {
    authority.split_once(':').is_some_and(|(host, port)|
        crate::domain::is_rejected_non_host_scheme(host) && parse_strict_port(port).is_some())
}

pub(super) fn editor_endpoint(address: &str) -> Option<(String, Option<String>)> {
    let (prefix, authority, _) = split_url_authority(address);
    if prefix.is_empty() && needs_authority_prefix(authority) {
        return super::cxf::service_endpoint(&format!("//{address}"));
    }
    super::cxf::service_endpoint(address)
}

// An OpenSSH configuration name is local to the user's machine. It is
// not a web domain or a source of sites for an imported credential.
fn ssh_config_alias(target: &str) -> Option<(String, Option<String>)> {
    let (alias, port) = match target.split_once(':') {
        Some((alias, raw)) => (alias, Some(parse_strict_port(raw)?)),
        None => (target, None),
    };
    if !alias.contains('_') || alias.starts_with('-')
        || !alias.split('.').all(|part| !part.is_empty() && part.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')))
    {
        return None;
    }
    Some((alias.to_string(), port))
}

/// Only the hint and display port are suitable for the detail view. The full
/// command and effective port are for an explicit copy or CLI operation.
#[derive(Default)]
pub struct SshConnection {
    pub host: String,
    pub port: String,
    pub display_port: String,
    pub command: String,
    pub hint: String,
}

impl std::fmt::Debug for SshConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshConnection").finish_non_exhaustive()
    }
}

pub fn resolve_ssh_connection<'a>(
    host: &str, port: &str, jump_host: &str, username: &str,
    fields: impl Iterator<Item = (&'a str, &'a str)>,
) -> SshConnection {
    let Some(input) = super::database::ConnectionInput::stored(
        crate::DatabaseFields { host, port, ..Default::default() }, RetainedFieldRole::Server, fields,
    ) else {
        return SshConnection {
            display_port: invalid_port(port).unwrap_or_default().to_owned(),
            ..Default::default()
        };
    };
    let ep = crate::resolve_dev_endpoint(host, &input.meta.port);
    let display_port = if input.protected_port {
        String::new()
    } else if ep.port.is_empty() && !ep.host.is_empty() {
        "22".to_owned()
    } else {
        ep.port.clone()
    };
    let mut command = String::new();
    let mut hint = String::new();
    if !ep.host.is_empty() {
        let jump = crate::resolve_dev_jump_host(jump_host);
        let user = if username.trim().is_empty() { "root" } else { username.trim() };
        command.push_str("ssh");
        if !jump.is_empty() {
            command.push_str(" -J ");
            command.push_str(&jump);
        }
        command.push_str(&format!(" {user}@{}", ep.host));
        if !ep.port.is_empty() && (ep.port != "22" || input.protected_port) {
            command.push_str(" -p ");
            if input.protected_port { hint = format!("{command}••••"); }
            command.push_str(&ep.port);
        }
        if hint.is_empty() { hint = command.clone(); }
    }
    SshConnection { host: ep.host, port: ep.port, display_port, command, hint }
}

impl super::database::EndpointEditor {
    /// A port on a hostless server was invisible to the editor. Supplying a host
    /// alone retains it. Replacing an existing address resets an omitted port.
    pub fn parse_server_address(&self, previous_host: &str, previous_port: &str, raw: &str) -> Option<ServerAddressEdit> {
        let address = raw.trim();
        let (prefix, authority, suffix) = split_url_authority(address);
        if !prefix.is_empty() && prefix != "//" && !prefix.eq_ignore_ascii_case("ssh://") {
            return None;
        }
        let (username, host_port) = authority.rsplit_once('@').unwrap_or(("", authority));
        if username.contains(':') || username.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return None;
        }
        // Bare SSH input may contain a domain-qualified account (DOMAIN\user).
        // Validate its host separately, without relaxing URI authority syntax.
        let (host, port) = editor_endpoint(if prefix.is_empty() { host_port } else { address }).or_else(|| {
            if !suffix.is_empty() || (!prefix.is_empty() && authority.contains('\\')) { return None; }
            ssh_config_alias(host_port)
        })?;
        let port = match port {
            Some(explicit) => explicit,
            None if invalid_port(previous_port).is_some() => previous_port.to_string(),
            None if previous_host.trim().is_empty() && !previous_port.trim().is_empty() => {
                parse_strict_port(previous_port.trim())?
            }
            // A saved override of 22 is omitted by the address editor.
            // Only an empty stored port still defers to a concealed field.
            None if previous_port.trim().is_empty() && self.protected.contains(&crate::ConnectionField::ServerPort) => String::new(),
            None => "22".into(),
        };
        Some(ServerAddressEdit { host, port, username: username.into() })
    }
}

/// Retained service addresses identify the source without supplying a
/// connection. Exclude userinfo, query and fragment from their digests.
pub(crate) struct RetainedSite {
    pub(crate) digest: [u8; 32],
    /// An omitted default may still accept a separate port. An inline
    /// port is an explicit constraint even when it equals the default.
    pub(crate) explicit_port: bool,
    /// True only when this digest also represents every independent
    /// connection field. A conflicting field stays in the merge key.
    pub(crate) includes_connection: bool,
}

pub(super) fn server_protocol_port(scheme: &str) -> Option<&'static str> {
    match scheme {
        "ssh" | "sftp" | "scp" | "git+ssh" => Some("22"),
        "https" => Some("443"),
        "http" => Some("80"),
        "ftp" => Some("21"),
        _ => None,
    }
}

pub(crate) fn alternative_server_site(address: &str, declared_port: Option<&str>) -> Option<RetainedSite> {
    let (host, port) = super::cxf::extract_host_and_port_from_url(address)?;
    let scheme = split_url_authority(address).0.strip_suffix("://").unwrap_or("ssh").to_ascii_lowercase();
    let default_port = server_protocol_port(&scheme).unwrap_or("");
    let explicit_port = port.is_some();
    let explicit = declared_port.and_then(|p| parse_strict_port(p.trim()));
    let includes_connection = declared_port.is_some_and(|raw| raw.trim().is_empty()
        || explicit.as_ref().is_some_and(|p| port.as_ref().is_none_or(|inline| p == inline)));
    let port = port.as_deref().or(explicit.as_deref()).unwrap_or(default_port);
    let path = location_path(address);
    let site = format!("{scheme}://[{host}]:{port}/{path}");
    Some(RetainedSite { digest: keyfold_crypto::sha256_bytes(site.as_bytes()), explicit_port, includes_connection })
}

/// A host field may be a list. Group by effective address before deciding
/// whether it has a single target. Queries, userinfo, protocol aliases and
/// explicit default ports cannot turn one target into two.
type Location<'a> = (RetainedFieldRole, &'a str);

#[derive(Default)]
pub(crate) struct HostLocations<'a> {
    pub(crate) sites: BTreeMap<[u8; 32], [Option<Location<'a>>; 2]>,
}

pub(crate) fn service_site(service: RetainedFieldRole, address: &str, meta: Option<&crate::MigratedDevMeta>) -> Option<RetainedSite> {
    match service {
        RetainedFieldRole::Server => alternative_server_site(address, meta.map(|m| m.port.as_str())),
        RetainedFieldRole::Database => super::database::alternative_database_site(address, meta),
        _ => None,
    }
}

impl<'a> HostLocations<'a> {
    pub(crate) fn insert(&mut self, site: RetainedSite, service: RetainedFieldRole, address: &'a str) {
        // Collapse repetitions before applying potentially long settings.
        // Only the presence of an inline port distinguishes two spellings
        // with the same unqualified site digest.
        let [implicit, explicit] = self.sites.entry(site.digest).or_default();
        let slot = if site.explicit_port { explicit } else { implicit };
        *slot = Some((service, address));
    }

    /// A protected host may be used for comparison only. Never promote
    /// it to editable metadata or choose between competing addresses.
    pub(super) fn comparison_host(&self, owner: RetainedFieldRole, meta: &crate::MigratedDevMeta) -> Option<&'a str> {
        let (site, (role, address)) = self.representative(owner, meta)?;
        (role == owner && site.includes_connection).then_some(address)
    }

    fn representative(&self, owner: RetainedFieldRole, meta: &crate::MigratedDevMeta) -> Option<(RetainedSite, Location<'a>)> {
        // Different unqualified digests can still describe one connection.
        // A matching port, path or scheme can be omitted or supplied. Stop
        // at the first disagreement instead of expanding an entire list.
        let mut variants = self.sites.values().flatten().flatten().map(|&(service, address)| {
            service_site(service, address, (owner == service).then_some(meta)).map(|site| (site, (service, address)))
        });
        let (first, location) = variants.next()??;
        for variant in variants {
            let (next, _) = variant?;
            if first.digest != next.digest || first.includes_connection != next.includes_connection {
                return None;
            }
        }
        Some((first, location))
    }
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

/// Split before validation. Treating a broken chain as one authority would let the last
/// `@` hide earlier invalid hosts. A comma inside a password is not a hop separator.
pub(crate) fn jump_hops(address: &str) -> Vec<&str> {
    let locations = address.split(['?', '#']).next().unwrap_or("");
    // A password must end at @ within the same authority. Whitespace,
    // including a space after a hop delimiter, also ends this search.
    let mut boundaries = locations.match_indices(|c: char| c.is_whitespace() || matches!(c, '/' | '@')).peekable();
    let mut hops = Vec::new();
    let mut start = 0;
    let mut inside_password = false;
    for (at, c) in locations.char_indices() {
        if c == '@' {
            inside_password = false;
        }
        if c != ',' || inside_password {
            continue;
        }
        let part = address.get(start..at).unwrap_or("").trim_start();
        let hop = part.trim_end();
        while boundaries.next_if(|(index, _)| *index <= at).is_some() {}
        // A valid host:port or a bracketed IPv6 endpoint ends a hop, even
        // if the IPv6 port is malformed. A user:password prefix without a
        // complete endpoint runs through the next @, including inner commas.
        // The cursor only advances, and each prefix is examined at most twice.
        let authority = split_url_authority(hop).1;
        if !authority.starts_with('[')
            && !authority.contains('@')
            && authority.contains(':')
            && !has_shown_host(hop)
            && !part.contains(char::is_whitespace)
            && boundaries.peek().is_some_and(|(_, mark)| *mark == "@")
        {
            inside_password = true;
            continue;
        }
        hops.push(hop);
        start = at + 1;
    }
    hops.push(address.get(start..).unwrap_or("").trim());
    hops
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
        let line_has_userinfo = url_has_embedded_userinfo(line);
        let mut shown_hops = Vec::new();
        for hop in jump_hops(line) {
            let (shown, redacted, had_pw) = sanitize_single_jump_hop(hop);
            redacted_any |= redacted;
            if had_pw && !line_has_userinfo {
                extra_password_hops.push(hop.to_string());
            }
            shown_hops.push(shown);
        }
        out_lines.push(shown_hops.join(","));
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
    let location = url_location_only(raw);
    extract_host_raw(location.strip_prefix("//").unwrap_or(&location))
}

/// Titles participate in duplicate detection. An unordered set of retained
/// services must therefore choose a display host independently of input order.
pub(super) fn stable_shown_host<'a>(urls: impl Iterator<Item = &'a str>) -> Option<String> {
    urls.filter_map(|url| {
        let (host, _) = super::cxf::extract_host_and_port_from_url(url)?;
        if host.contains(',') {
            let db = super::database::resolve_dev_database(url, "", "");
            Some(db.identity_host(&host))
        } else {
            Some(host)
        }
    }).min()
}

/// Use only service locations already marked for display by WholeUrls.
/// Hidden host fields, original URLs and unrelated websites cannot supply a title here.
pub(super) fn retained_service_host(fields: &[MigratedExtraField]) -> Option<String> {
    stable_shown_host(fields.iter().filter(|f| {
        f.field_type == "url" && matches!(f.retained_role, RetainedFieldRole::Server | RetainedFieldRole::Database)
    }).map(|f| f.value.as_str()))
}

/// An unresolved service has no primary domain. Never let the first
/// parseable website take precedence over the retained connection set.
pub(super) fn site_title(kind: &str, host: &str, domain: &str, fields: &[MigratedExtraField]) -> Option<String> {
    if matches!(kind, "server" | "database") && host.trim().is_empty() {
        return retained_service_host(fields);
    }
    if kind == "database" && split_url_authority(host).1.contains(',')
        && let Some(title) = stable_shown_host(std::iter::once(host))
    {
        return Some(title);
    }
    (!domain.is_empty()).then(|| {
        crate::domain::suggest_platform_name(domain, false, false).unwrap_or_else(|| domain.to_string())
    })
}

/// A retained connection may have no displayable host at all. Use the
/// category as a last resort, without copying a protected path into a title.
pub(super) fn protected_endpoint_title<'a>(
    kind: &str, mut fields: impl Iterator<Item = &'a MigratedExtraField>,
) -> Option<String> {
    let category = match kind {
        "server" => "Server",
        "database" => "Database",
        _ => return None,
    };
    fields.any(|f| f.retained_role != RetainedFieldRole::None && !f.value.trim().is_empty())
        .then(|| category.to_string())
}

/// Unlike a missing value, an invalid declaration cannot authorize a default.
pub(super) fn invalid_port(raw: &str) -> Option<&str> {
    let port = raw.trim();
    (!port.is_empty() && parse_strict_port(port).is_none()).then_some(port)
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
    jump_hops(raw).into_iter().all(has_shown_host)
}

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

/// Extracts the normalized non-query path segment (trimmed of leading/trailing `/`) from the
/// primary address line when it names a valid endpoint (`F1275`/`F1279`). Case is preserved
/// because database names are case-sensitive (`Orders` != `orders`).
pub(crate) fn extract_url_path_trimmed(raw: &str) -> String {
    let primary = address_lines(raw).next().unwrap_or("");
    if primary.is_empty() || crate::providers::cxf::extract_host_and_port_from_url(primary).is_none() {
        return String::new();
    }
    location_path(primary).to_string()
}

/// Query and fragment are retained by WholeUrls, never part of the service path.
pub(super) fn location_path(address: &str) -> &str {
    split_url_authority(address).2.split(['?', '#']).next().unwrap_or("").trim_matches('/')
}

/// Applies `shown_location` line-by-line to a structured
/// host or jump-host value (`F1233`/`F1237`/`F1241`). Keeps every sanitized line that still
/// names a valid host, ensures every non-blank hostless source line enters `noted` for
/// `WholeUrls::keep` preservation, and returns `true` if any source line had no valid host.
pub(crate) fn shown_structured_host_lines(
    raw: &str,
    noted: &mut Vec<String>,
) -> (String, bool) {
    shown_structured_lines_with(raw, noted, shown_location, has_shown_host)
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
///   so a password is never cut in two and lost to both halves;
/// - not between nodes in a supported database URI's authority.
///
/// This is for a source that lists addresses this way (a 1Password value). Anywhere else a
/// comma or semicolon is part of the address.
pub(crate) fn split_url_list(list: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for line in address_lines(list) {
        if !line.contains([',', ';']) {
            out.push(line);
            continue;
        }
        let mut marks = AuthorityMarks::of(line);
        let mut start = 0;
        let mut in_query = false;
        // Where the authority of the address that starts at `start` ends. Worked out once
        // per address, the first time a comma or semicolon asks for it.
        let mut authority = None;
        for (at, c) in line.char_indices() {
            match c {
                '?' | '#' => in_query = true,
                ',' | ';' if !in_query => {
                    let (end, seeds) = *authority.get_or_insert_with(|| {
                        let first = line[start..at].trim_start();
                        (marks.authority_end_from(line, start),
                         super::database::accepts_seed_list(split_url_authority(first).0))
                    });
                    if at <= end && marks.userinfo_follows(at) {
                        continue;
                    }
                    // Inspect only the adjacent node. Each byte is visited
                    // a bounded number of times even on a long address list.
                    if seeds && c == ',' && at < end && !line[..at].ends_with(char::is_whitespace) {
                        let rest = &line[at + 1..end];
                        // Whitespace at a list separator belongs outside
                        // the URL. Keep whitespace inside a node invalid.
                        let node = rest.split_once([',', ';']).map_or(rest, |(node, _)| node.trim_end());
                        if super::cxf::parse_seed(node).is_some() { continue; }
                    }
                    out.push(line.get(start..at).unwrap_or(""));
                    start = at + 1;
                    authority = None;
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

/// Keep protected originals attached to their source until the item has
/// chosen a service. A jump host, API endpoint or unused group cannot
/// identify an unbound server or database.
#[derive(Default)]
pub(super) struct StructuredUrls {
    pub server_hosts: Vec<String>,
    pub database_hosts: Vec<String>,
    pub jump_hosts: Vec<String>,
    pub auxiliary: Vec<String>,
}

impl StructuredUrls {
    pub(super) fn append(&mut self, mut other: Self) {
        self.server_hosts.append(&mut other.server_hosts);
        self.database_hosts.append(&mut other.database_hosts);
        self.jump_hosts.append(&mut other.jump_hosts);
        self.auxiliary.append(&mut other.auxiliary);
    }

    /// Originals in competing declarations must stay in their own sections.
    /// An unreadable host may have no other non-empty field to export.
    pub(super) fn preserve_group(self, group: u32, fields: &mut Vec<MigratedExtraField>, notices: &mut ItemNotices) {
        let mut whole = WholeUrls::default();
        for (originals, field) in [
            (self.server_hosts, ConnectionField::ServerHost(HostSyntax::Lines)),
            (self.database_hosts, ConnectionField::DatabaseHost(HostSyntax::Lines)),
            (self.jump_hosts, ConnectionField::JumpHost),
            (self.auxiliary, ConnectionField::Optional),
        ] {
            for raw in originals {
                whole.keep_protected(&raw, RetainedFieldRole::Unresolved(field, group), fields, notices);
            }
        }
    }

    /// Keep structured hosts and jump hosts before a generic website
    /// can claim the same text and lose its specific validation rule.
    pub(super) fn keep_primary(
        self, database: bool, whole: &mut WholeUrls, fields: &mut Vec<MigratedExtraField>,
        notices: &mut ItemNotices,
    ) -> impl Iterator<Item = String> + use<> {
        let (primary, slot, other) = if database {
            (self.database_hosts, ConnectionField::DatabaseHost(HostSyntax::Lines), self.server_hosts)
        } else {
            (self.server_hosts, ConnectionField::ServerHost(HostSyntax::Lines), self.database_hosts)
        };
        // These are individual source lines. 1Password lists have
        // already been separated by the converter before this point.
        for raw in primary {
            whole.keep_protected(&raw, RetainedFieldRole::Validated(slot), fields, notices);
        }
        for raw in self.jump_hosts {
            whole.keep_protected(&raw, RetainedFieldRole::JumpHost, fields, notices);
        }
        other.into_iter().chain(self.auxiliary)
    }
}

/// The addresses of one item: what was kept whole and what was shown. See the module
/// description.
#[derive(Default)]
pub(crate) struct WholeUrls {
    kept: BTreeSet<String>,
    // Display fields are appended to one item's field list. Retain the
    // position so a later service claim can upgrade an earlier plain URL.
    shown: BTreeMap<String, usize>,
    // The original host can later be superseded by a service URL.
    // Remember its identity without storing a second copy of its text.
    protected_origin: Option<[u8; 32]>,
}

impl WholeUrls {
    pub(super) fn protect_origin(&mut self, host: &str, port: &str) {
        self.protected_origin = alternative_server_site(host, Some(port))
            .filter(|site| site.includes_connection).map(|site| site.digest);
    }

    pub(super) fn repeats_protected_origin(&self, raw: &str) -> bool {
        self.protected_origin.is_some_and(|origin| alternative_server_site(raw, None)
            .is_some_and(|site| site.explicit_port && site.digest == origin))
    }

    /// Reads what a source gives as an address, one to a line when there are several: keeps
    /// each one that says more than a site (see [`Self::keep`]), and returns for each the
    /// site it names, `None` when it names no valid one. An address is kept whether or not
    /// it names a valid site.
    pub(crate) fn read(
        &mut self,
        list: &str,
        fields: &mut Vec<MigratedExtraField>,
        notices: &mut ItemNotices,
    ) -> Vec<Option<String>> {
        address_lines(list)
            .map(|raw| {
                self.keep(raw, fields, notices);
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
        notices: &mut ItemNotices,
    ) -> (Vec<String>, bool) {
        self.read_sites_with_endpoint_hosts(lists, false, fields, notices)
    }

    /// Like [`Self::read_sites`], with `allow_endpoint_hosts` permitting valid intranet single-label
    /// and IPv6 Server/Database endpoints (`F1260`) to remain healthy without entering autofill
    /// `domains` or skipping `Original URL` preservation.
    pub(crate) fn read_sites_with_endpoint_hosts<'a>(
        &mut self,
        lists: impl IntoIterator<Item = &'a str>,
        allow_endpoint_hosts: bool,
        fields: &mut Vec<MigratedExtraField>,
        notices: &mut ItemNotices,
    ) -> (Vec<String>, bool) {
        let mut damaged = false;
        let mut seen = BTreeSet::new();
        let mut sites = Vec::new();
        for list in lists {
            for (raw, site) in address_lines(list).zip(self.read(list, fields, notices))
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
                        notices.add(super::InputIssue::InvalidUrl);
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

    /// Keep the service role of supplemental addresses, even for
    /// bound hosts. An independent web address has no service role.
    pub(super) fn show_supplemental_endpoint(&mut self, item_kind: &str, raw: &str, fields: &mut Vec<MigratedExtraField>) {
        if crate::providers::cxf::extract_host_and_port_from_url(raw).is_some() {
            let label = RetainedFieldRole::supplemental_service(item_kind, raw)
                .and_then(RetainedFieldRole::service_label).unwrap_or("Additional URL");
            self.show(raw, label, fields);
        }
    }

    /// Copies `raw` into a `label` field that is shown in the clear: where it points and
    /// nothing else, once per item.
    pub(crate) fn show(&mut self, raw: &str, label: &str, fields: &mut Vec<MigratedExtraField>) {
        let role = match label {
            "Server URL" => RetainedFieldRole::Server,
            "Database URL" => RetainedFieldRole::Database,
            _ => RetainedFieldRole::None,
        };
        self.show_with_role(raw, label, role, fields);
    }

    /// A Server host containing only database services is occupied even
    /// when it lists several services. Mark the source of every address.
    /// The merge key decides uniqueness after normalizing the locations.
    #[must_use]
    pub(super) fn show_server_databases(
        &mut self, addresses: &[impl AsRef<str>], has_ssh_host: bool, fields: &mut Vec<MigratedExtraField>,
    ) -> bool {
        let occupied = !has_ssh_host && !addresses.is_empty();
        let role = if occupied { RetainedFieldRole::ServerHost } else { RetainedFieldRole::Database };
        for address in addresses {
            self.show_with_role(address.as_ref(), "Database URL", role, fields);
        }
        occupied
    }

    pub(super) fn show_with_role(&mut self, raw: &str, label: &str, role: RetainedFieldRole, fields: &mut Vec<MigratedExtraField>) {
        let shown = url_location_only(raw);
        if shown.is_empty() {
            return;
        }
        // Split and unsplit items must retain the same service identity.
        // Never promote ordinary additional URLs into service fields.
        let role = role.at_address(&shown);
        let label = role.service_label().unwrap_or(label);
        if let Some(&index) = self.shown.get(&shown) {
            if role != crate::RetainedFieldRole::None
                && let Some(existing) = fields.get_mut(index)
                && existing.value == shown
                && (existing.retained_role == RetainedFieldRole::None
                    || matches!(role, RetainedFieldRole::ServerHost | RetainedFieldRole::DatabaseHost))
            {
                existing.retained_role = role;
                existing.label = label.to_string();
            }
            return;
        }
        self.shown.insert(shown.clone(), fields.len());
        fields.push(MigratedExtraField {
            field_type: if self.repeats_protected_origin(&shown) { "password" } else { "url" }.to_string(),
            label: label.to_string(),
            value: shown,
            region: String::new(),
            postal: String::new(),
            retained_role: role,
            ..Default::default()
        });
    }

    pub(crate) fn shown_urls(&self) -> impl Iterator<Item = &str> {
        self.shown.keys().map(String::as_str)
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
        notices: &mut ItemNotices,
    ) -> bool {
        if Self::says_more(raw) {
            self.keep_auxiliary(raw, fields, notices);
        }
        if normalize_domain_input(raw).is_err() {
            notices.add(super::InputIssue::InvalidUrl);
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
                ..Default::default()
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
    /// Report protected credentials once under the final item title.
    pub(crate) fn keep(
        &mut self,
        raw: &str,
        fields: &mut Vec<MigratedExtraField>,
        notices: &mut ItemNotices,
    ) {
        let whole = raw.trim();
        if Self::says_more(whole) {
            self.keep_noted(whole, fields, notices);
        }
    }

    /// Structured validation already decided this value needs protection.
    /// A rejected jump chain can look like a valid single URL with a path.
    pub(crate) fn keep_noted(
        &mut self,
        raw: &str,
        fields: &mut Vec<MigratedExtraField>,
        notices: &mut ItemNotices,
    ) {
        self.keep_protected(raw, crate::RetainedFieldRole::Original, fields, notices);
    }

    /// Call after primary URLs so a common original keeps the primary role.
    pub(super) fn keep_auxiliary(
        &mut self,
        raw: &str,
        fields: &mut Vec<MigratedExtraField>,
        notices: &mut ItemNotices,
    ) {
        self.keep_protected(raw, crate::RetainedFieldRole::None, fields, notices);
    }

    pub(super) fn keep_protected(
        &mut self,
        raw: &str,
        role: crate::RetainedFieldRole,
        fields: &mut Vec<MigratedExtraField>,
        notices: &mut ItemNotices,
    ) {
        let whole = raw.trim();
        if whole.is_empty() || !self.kept.insert(whole.to_string()) {
            return;
        }
        let has_userinfo = url_has_embedded_userinfo(whole);
        fields.push(MigratedExtraField {
            field_type: "password".to_string(),
            label: if has_userinfo { URL_CREDENTIALS_LABEL } else { ORIGINAL_URL_LABEL }.to_string(),
            value: whole.to_string(),
            region: String::new(),
            postal: String::new(),
            retained_role: role,
            ..Default::default()
        });
        notices.protected_url |= has_userinfo;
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
    fn database_nodes_are_not_independent_onepassword_urls() {
        let seeds = "postgresql://user:p,w@db.example:5432,[::1]:5433,replica/Orders";
        let list = format!("ssh://app;{seeds},https://site.example");
        assert_eq!(split_url_list(&list), ["ssh://app", seeds, "https://site.example"]);
        assert_eq!(split_url_list("mongodb://a,b,ssh://c"), ["mongodb://a,b", "ssh://c"]);
        assert_eq!(split_url_list("postgresql://a, b;mysql://a,b"), ["postgresql://a", "b", "mysql://a", "b"]);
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
        let (mut fields, mut notices) = (Vec::new(), ItemNotices::default());
        assert_eq!(
            WholeUrls::default().read_sites(
                ["https://example.com/login?token=abc,evil.example"],
                &mut fields,
                &mut notices
            ),
            (vec![String::from("example.com")], false),
            "nothing in a query becomes a site the password is filled on"
        );
    }

    #[test]
    fn reading_keeps_every_address_of_a_text_before_it_asks_for_its_site() {
        let mut whole = WholeUrls::default();
        let (mut fields, mut notices) = (Vec::new(), ItemNotices::default());
        // Three addresses in one text: a plain one, one with a password in it, and one that
        // names no valid site and still carries a password.
        let text = "https://a.example/login\nhttps://alice:secret@b.example/\n//bob:pw@not a host/x";
        let read = whole.read(text, &mut fields, &mut notices);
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
        assert!(notices.protected_url);

        // A comma or a semicolon is part of the address: what follows one is no site.
        let (mut fields, mut notices) = (Vec::new(), ItemNotices::default());
        let sites = WholeUrls::default().read("https://safe.example/path;evil.example", &mut fields, &mut notices);
        assert_eq!(sites, [Some("safe.example".to_string())]);

        // Handed a text of several addresses as if it were one, `keep` still sees the secret
        // in the second and keeps the text.
        let mut whole = WholeUrls::default();
        let (mut fields, mut notices) = (Vec::new(), ItemNotices::default());
        whole.keep("https://a.example/login\nhttps://alice:secret@b.example/", &mut fields, &mut notices);
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].label, URL_CREDENTIALS_LABEL);
        assert!(notices.protected_url);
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
            let (mut fields, mut notices) = (Vec::new(), ItemNotices::default());
            WholeUrls::default().keep(text, &mut fields, &mut notices);
            let kept: Vec<(&str, &str)> = fields.iter().map(|f| (f.label.as_str(), f.value.as_str())).collect();
            assert_eq!(kept, [(URL_CREDENTIALS_LABEL, text)]);
            assert!(notices.protected_url, "{text}");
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
        let mut notices = ItemNotices::default();
        for url in [
            "https://alice:pw@example.com/?t=1",
            " https://example.com/session?access_token=abc ",
            "https://example.com/session?access_token=abc",
            "https://example.com/login",
            "https://alice:pw@example.com/?t=1",
        ] {
            whole.keep(url, &mut fields, &mut notices);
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
        let mut warnings = Vec::new();
        notices.report("Site", &mut warnings);
        assert_eq!(warnings, ["url_embedded_userinfo:Site"]);
    }

    #[test]
    fn read_sites_warns_on_invalid_url_and_split_handles_large_query_without_table_blowup() {
        // `F800`: `read_sites` MUST emit `invalid_url_scope` for any unparseable URL while
        // still preserving the whole URL in protected `Original URL`.
        let mut whole = WholeUrls::default();
        let mut fields = Vec::new();
        let mut notices = ItemNotices::default();
        let (sites, damaged) = whole.read_sites(
            ["https://ok.example/", "//vault.example/reset/abc"],
            &mut fields,
            &mut notices,
        );
        assert!(damaged);
        assert_eq!(sites, ["ok.example"]);
        assert!(fields.iter().any(|f| {
            f.field_type == "password"
                && f.label == ORIGINAL_URL_LABEL
                && f.value == "//vault.example/reset/abc"
        }));
        let mut warnings = Vec::new();
        notices.report("OnePass", &mut warnings);
        assert!(
            warnings.iter().any(|w| w == "review_input:invalid_url_scope:OnePass"),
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
