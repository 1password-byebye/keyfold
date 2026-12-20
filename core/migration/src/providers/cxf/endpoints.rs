//! A CXF address can be a login site, a connection candidate or retained
//! metadata. Resolve its role before handing it to any of those consumers.
use std::collections::BTreeSet;

use crate::{MigratedDevMeta, MigratedExtraField, MigratedPasskey, RetainedFieldRole};
use crate::domain::normalize_domain_input;
use crate::providers::database::{ConnectionInput, ConnectionSource, PrimaryDatabase};
use crate::providers::urls::{WholeUrls, location_path, represented_by_ssh, split_url_authority, ssh_location};
use super::item::{extract_host_and_port_from_url, for_each_wanted_rp_of_site};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AddressRole {
    /// Shared with passkey assignment and, on login items, autofill.
    Scope,
    /// May complete an endpoint but cannot grant a login site.
    Endpoint,
    /// Keep a secondary or damaged location without using it for a connection.
    Retain,
    /// A subsequent line of the primary host field is always a service.
    HostAlternative,
}

impl AddressRole {
    fn selectable(self) -> bool {
        matches!(self, Self::Scope | Self::Endpoint)
    }

    pub(super) fn for_placeholder(
        has_scope: bool, damaged: bool, intact_endpoint: bool, explicit_kind: bool,
    ) -> Self {
        if has_scope {
            return Self::Retain;
        }
        // An SSH key can end up as an extra field on a Login. Only a
        // declared type can rule out that fallback before host selection.
        if intact_endpoint && (damaged || !explicit_kind) {
            Self::Endpoint
        } else if damaged {
            Self::Retain
        } else {
            Self::Scope
        }
    }
}

/// Account membership must be settled before a scope address can
/// authorize a declaration, choose a host, or supplement another URL.
pub(super) struct EndpointAddress<'a> {
    index: usize,
    raw: &'a str,
    role: AddressRole,
    host: String,
    port: Option<String>,
    site: String,
    split: bool,
    /// A login can claim a bare site. It cannot take an explicit
    /// service protocol, or an address that supplies no login site.
    login_site: bool,
    claimed_host: bool,
}

impl<'a> EndpointAddress<'a> {
    /// Resolve the scope as a set. One account URL can authorize a bare
    /// supplement elsewhere in the same scope, in either source order.
    pub(super) fn assign(
        urls: impl Iterator<Item = (&'a str, AddressRole)>,
        is_primary: impl Fn(&str) -> bool,
        isolated_rps: &BTreeSet<&str>,
    ) -> Vec<Self> {
        let mut claims = BTreeSet::new();
        let mut addresses = urls.enumerate().filter_map(|(index, (raw, role))| {
            let primary = role == AddressRole::HostAlternative || is_primary(raw);
            let address = Self::read(index, raw, role, primary, isolated_rps)?;
            if !isolated_rps.is_empty() && role.selectable() && !address.split {
                claims.insert(address.host.clone());
            }
            Some(address)
        }).collect::<Vec<_>>();
        for address in &mut addresses {
            address.claimed_host = address.split && claims.contains(&address.host);
        }
        addresses
    }

    fn read(index: usize, raw: &'a str, role: AddressRole, primary: bool, isolated_rps: &BTreeSet<&str>) -> Option<Self> {
        let (host, port) = extract_host_and_port_from_url(raw)?;
        let login_site = normalize_domain_input(raw);
        let has_login_site = login_site.is_ok();
        let normalized = login_site.or_else(|_| normalize_domain_input(&host)).unwrap_or_else(|_| host.clone());
        let site = normalized.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut split = false;
        if !primary {
            for_each_wanted_rp_of_site(&site, isolated_rps, |_| split = true);
        }
        let login_site = split && has_login_site && crate::providers::database::service_protocol(raw).is_none();
        Some(Self { index, raw, role, host, port, site, split, login_site, claimed_host: false })
    }

    fn supplement(&self, kind: &str) -> bool {
        self.split && can_supplement(kind, self.raw, self.port.is_some())
    }

    fn available_to(&self, kind: &str) -> bool {
        !self.login_site || self.role != AddressRole::Scope || (self.claimed_host && self.supplement(kind))
    }

    fn service(&self, kind: &str) -> Option<RetainedFieldRole> {
        if !self.available_to(kind) { return None; }
        RetainedFieldRole::supplemental_service(kind, self.raw)
    }

    pub(super) fn supports_database(&self, has_engine: bool) -> bool {
        self.available_to("database") && crate::providers::database::supports_database_address(self.raw, has_engine)
    }

    pub(super) fn supports_server(&self) -> bool {
        self.available_to("server") && crate::providers::database::service_protocol(self.raw) != Some(RetainedFieldRole::Database)
    }
}

// Only a matching service may complete a primary connection. A bare
// address can carry a port or a database path even when it also supplies
// a login site. That does not give it permission to choose the host.
fn can_supplement(item_kind: &str, address: &str, has_port: bool) -> bool {
    if item_kind == "server" {
        return has_port && ssh_location(address);
    }
    match split_url_authority(address).0 {
        "" | "//" => has_port || !location_path(address).is_empty(),
        _ => crate::providers::database::service_protocol(address) == Some(RetainedFieldRole::Database),
    }
}

/// A host field may itself supply the engine, port, database name or
/// connection options. Count these before the display value is redacted.
pub(super) fn has_connection_settings(slot: crate::ConnectionField, raw: &str) -> bool {
    use crate::providers::urls::{address_lines, url_has_embedded_userinfo, url_has_query_or_fragment};
    let owner = match slot {
        crate::ConnectionField::DatabaseHost(_) => RetainedFieldRole::Database,
        _ => RetainedFieldRole::Server,
    };
    address_lines(raw).any(|address| {
        crate::providers::database::service_protocol_for(address, owner) == Some(RetainedFieldRole::Database)
            || !location_path(address).is_empty()
            || url_has_embedded_userinfo(address) || url_has_query_or_fragment(address)
            || extract_host_and_port_from_url(address).is_some_and(|(_, port)| port.is_some())
    })
}

fn accept_ssh_port(meta: &mut MigratedDevMeta, inline: Option<&str>, port: Option<&str>) -> bool {
    let Some(port) = port else { return true };
    let declared = meta.port.trim();
    let current = if declared.is_empty() { inline } else { Some(declared) };
    if let Some(existing) = current {
        return existing == port;
    }
    meta.port = port.to_string();
    true
}

#[derive(Default)]
pub(super) struct EndpointOwnership {
    pub(super) saw_endpoint: bool,
    /// Scope indices, before filtering invalid addresses or grouping by site.
    pub(super) service_urls: BTreeSet<usize>,
}

/// A Server or Database keeps one connection and preserves the rest as fields.
/// Report whether any valid endpoint was encountered, including rejected ones.
#[allow(clippy::too_many_arguments)]
pub(super) fn keep_endpoint_addresses<'a>(
    keyfold_export: bool,
    item_kind: &str,
    retained_host_slot: bool,
    sections: &mut [crate::MigratedFieldSection],
    scope: &'a [String],
    extra: impl Iterator<Item = (&'a str, AddressRole)>,
    primary_urls: &BTreeSet<String>,
    output: &mut MigratedDevMeta,
    whole_urls: &mut WholeUrls,
    ungrouped_fields: &mut Vec<MigratedExtraField>,
    isolated_passkeys: &[MigratedPasskey],
    covered_explicit_domains: &mut BTreeSet<String>,
) -> EndpointOwnership {
    let mut ownership = EndpointOwnership::default();
    // The credential parser already normalized every accepted RP.
    let isolated_rps = isolated_passkeys.iter().map(|pk| pk.rp_id.as_str()).collect::<BTreeSet<_>>();
    let locations = scope.iter().map(|url| (url.as_str(), AddressRole::Scope)).chain(extra);
    let locations = EndpointAddress::assign(locations, |url| primary_urls.contains(url), &isolated_rps);
    let target = if item_kind == "database" { RetainedFieldRole::Database } else { RetainedFieldRole::Server };
    let url_field_label = target.service_label().unwrap_or("Additional URL");
    let source = if keyfold_export { ConnectionSource::Keyfold } else { ConnectionSource::External };
    let mut connection = ConnectionInput::read(source, item_kind, output, sections, ungrouped_fields, whole_urls);
    let dev_meta = &mut connection.meta;
    // A superseded inline port must never reappear as user input when
    // the editable host is rendered. Retain any distinct source location.
    let (mut endpoint_host, inline_port) = extract_host_and_port_from_url(&dev_meta.host)
        .unwrap_or_else(|| (dev_meta.host.trim().to_ascii_lowercase(), None));
    if item_kind == "server" && let Some(inline) = &inline_port
        && let Some(explicit) = crate::providers::urls::parse_strict_port(dev_meta.port.trim())
        && (connection.protected_port || *inline != explicit)
    {
        if *inline != explicit || !represented_by_ssh(&dev_meta.host) {
            whole_urls.show(&dev_meta.host, "Server URL", ungrouped_fields);
        }
        dev_meta.host.clone_from(&endpoint_host);
    }
    let database = if item_kind == "database" && !retained_host_slot {
        PrimaryDatabase::prepare(dev_meta, connection.protected_port, ungrouped_fields, whole_urls)
    } else {
        None
    };
    let retained_host_slot = retained_host_slot || (item_kind == "database" && database.is_none());
    let mut declared_hosts = BTreeSet::new();
    if !isolated_rps.is_empty() {
        // Include explicit service URLs even when they cannot bind. This
        // set assigns field roles only and never selects the primary host.
        if !endpoint_host.is_empty() {
            declared_hosts.insert(endpoint_host.clone());
        }
        let fields = sections.iter().flat_map(|s| &s.fields).chain(ungrouped_fields.iter());
        for (service, address) in fields.flat_map(|f| f.retained_role.locations(&f.value)) {
            if service == target && let Some((host, _)) = extract_host_and_port_from_url(address) {
                declared_hosts.insert(host);
            }
        }
        for address in &locations {
            if address.service(item_kind) == Some(target) {
                declared_hosts.insert(address.host.clone());
            }
        }
    }
    // Resolve ownership before any URL can influence connection selection.
    // Store references to the source locations, not copies of full addresses.
    let mut owned = Vec::new();
    let mut secondary = Vec::new();
    let mut supplements = Vec::new();
    for address in locations {
        let service = address.service(item_kind);
        let supplement = address.supplement(item_kind);
        let EndpointAddress { index, raw: raw_url, role, host, port, site, split, claimed_host, .. } = address;
        let selectable = role.selectable();
        ownership.saw_endpoint |= selectable;
        // Split logins can claim a site's domain. The service retains
        // its port and path, even if its URL was folded into the primary
        // connection and therefore produced no visible field.
        let service = if supplement && declared_hosts.contains(&host) { Some(target) } else { service };
        if role == AddressRole::Scope && !isolated_rps.is_empty()
            && (service.is_some() || whole_urls.repeats_protected_origin(raw_url))
        {
            ownership.service_urls.insert(index);
        }
        if split {
            // A matching RP alone never guarantees the passkey received
            // this address. It receives only the domains in declared scope.
            // A host can match the RP even though the input could not
            // supply a login site (e.g. //host:5432/Orders). In that case
            // the service, including path and port, stays with the item.
            let service = service.and_then(RetainedFieldRole::service_label);
            if !retained_host_slot && selectable && supplement && (!endpoint_host.is_empty() || claimed_host) {
                supplements.push((raw_url, host, port, service.unwrap_or("Additional URL")));
                continue;
            }
            let same_host = endpoint_host.eq_ignore_ascii_case(&host) || endpoint_host.eq_ignore_ascii_case(&site);
            let declared_port = if dev_meta.port.trim().is_empty() { inline_port.as_deref() } else { Some(dev_meta.port.trim()) };
            if same_host && declared_port.is_some() && port.is_some() && declared_port != port.as_deref() {
                whole_urls.show(raw_url, url_field_label, ungrouped_fields);
            } else if role != AddressRole::Scope || service.is_some() || port.is_some() || !location_path(raw_url).is_empty() {
                whole_urls.show(raw_url, service.unwrap_or("Additional URL"), ungrouped_fields);
            }
            continue;
        }
        if retained_host_slot && role == AddressRole::HostAlternative {
            whole_urls.show(raw_url, url_field_label, ungrouped_fields);
        } else if retained_host_slot {
            // Site assignment above also applies to retained hosts. Other
            // services still participate in dedup but cannot fill this slot.
            whole_urls.show_supplemental_endpoint(item_kind, raw_url, ungrouped_fields);
            covered_explicit_domains.insert(site);
        } else if selectable {
            owned.push((raw_url, host, port, site));
        } else {
            secondary.push((raw_url, host, port, role));
        }
    }
    if retained_host_slot {
        connection.publish(output, sections, ungrouped_fields, whole_urls);
        ownership.saw_endpoint = true;
        return ownership;
    }
    // A declared host can be rejected during selection. A login domain
    // cannot subsequently replace it.
    ownership.saw_endpoint |= !dev_meta.host.is_empty();
    let primary_db = database.map(|db| db.complete(
        dev_meta, owned.iter().map(|(url, host, port, _)| (*url, host.as_str(), port.as_deref())),
        supplements.iter().map(|(url, host, port, _)| (*url, host.as_str(), port.as_deref())),
        ungrouped_fields, whole_urls,
    ));
    for (raw_url, host, port_opt, norm_low) in owned {
        if let Some(primary) = &primary_db {
            primary.retain_address(raw_url, &host, port_opt.as_deref(), url_field_label, whole_urls, ungrouped_fields);
            covered_explicit_domains.insert(norm_low);
            continue;
        }
        let matches_host = endpoint_host.eq_ignore_ascii_case(&host)
            || endpoint_host.eq_ignore_ascii_case(&norm_low);
        if matches_host || dev_meta.host.trim().is_empty() {
            if !matches_host {
                endpoint_host = host.clone();
                dev_meta.host = host;
            }
            if !accept_ssh_port(dev_meta, inline_port.as_deref(), port_opt.as_deref()) {
                whole_urls.show(raw_url, url_field_label, ungrouped_fields);
            } else if !represented_by_ssh(raw_url)
                && (matches_host || !location_path(raw_url).is_empty()
                    || crate::providers::database::service_protocol(raw_url).is_some())
            {
                // A pathless web origin used to supply the missing primary
                // host is already represented. A separate web address for
                // an existing host is independent of the SSH connection.
                whole_urls.show_supplemental_endpoint(item_kind, raw_url, ungrouped_fields);
            }
            covered_explicit_domains.insert(norm_low);
        } else {
            whole_urls.show(raw_url, url_field_label, ungrouped_fields);
            covered_explicit_domains.insert(norm_low);
        }
    }
    for (address, host, port, label) in supplements {
        if let Some(primary) = &primary_db {
            primary.retain_address(address, &host, port.as_deref(), label, whole_urls, ungrouped_fields);
        } else if !endpoint_host.eq_ignore_ascii_case(&host)
            || !accept_ssh_port(dev_meta, inline_port.as_deref(), port.as_deref())
            || !represented_by_ssh(address)
        {
            whole_urls.show(address, label, ungrouped_fields);
        }
    }
    // Retained addresses are never offered as candidates. Keep the
    // service role even on a bound server so a path cannot turn a
    // protected endpoint into an ordinary web address.
    let endpoint = crate::resolve_dev_endpoint(&dev_meta.host, &dev_meta.port);
    if primary_db.is_some() {
        endpoint_host.clone_from(&endpoint.host);
    }
    for (address, host, port, role) in secondary {
        if let Some(primary) = &primary_db {
            primary.retain_address(address, &host, port.as_deref(), url_field_label, whole_urls, ungrouped_fields);
        } else if !endpoint.covers_ssh(address, &host, port.as_deref()) {
            if role == AddressRole::HostAlternative || endpoint.host.is_empty() {
                whole_urls.show(address, url_field_label, ungrouped_fields);
            } else {
                whole_urls.show_supplemental_endpoint(item_kind, address, ungrouped_fields);
            }
        }
    }
    if !endpoint_host.is_empty() {
        covered_explicit_domains.insert(endpoint_host.to_ascii_lowercase());
    }
    connection.publish(output, sections, ungrouped_fields, whole_urls);
    ownership
}
