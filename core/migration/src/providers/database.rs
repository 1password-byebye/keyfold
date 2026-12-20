//! Database connection identity shared by file import, merge, and connection strings.
//! A site can have several services, and a single service can host several databases.
use super::cxf::{extract_host_and_port_from_url, service_endpoint};
use super::urls::{WholeUrls, address_lines, location_path, parse_strict_port, percent_encode_uri_component, split_url_authority};
use crate::{ConnectionField, MigratedDevMeta, MigratedExtraField, ResolvedDevEndpoint, RetainedFieldRole};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn engine_name(raw: &str) -> Option<&'static str> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.contains("redis") {
        Some("Redis")
    } else if lower.contains("mongo") {
        Some("MongoDB")
    } else if lower.contains("mysql") || lower.contains("maria") {
        Some("MySQL")
    } else if lower.contains("postgres") || lower == "pg" {
        Some("PostgreSQL")
    } else {
        None
    }
}

fn url_scheme(address: &str) -> &str {
    split_url_authority(address).0.strip_suffix("://").unwrap_or("")
}

/// JDBC wraps a driver URI. Strip one wrapper for syntax validation,
/// keeping the original spelling when the driver itself is unfamiliar.
pub(super) fn driver_name(scheme: &str) -> &str {
    match scheme.split_once(':') {
        Some((wrapper, driver)) if wrapper.eq_ignore_ascii_case("jdbc") => driver,
        _ => scheme,
    }
}

/// The caller has a database host, not a candidate from an item's web
/// scope. A driver supplied here is a transport, not an engine label.
fn explicit_driver(address: &str) -> Option<&str> {
    let scheme = url_scheme(address);
    let driver = driver_name(scheme);
    (!driver.is_empty() && driver_protocol(scheme).is_none()
        && super::urls::server_protocol_port(&driver.to_ascii_lowercase()).is_none()
        && service_endpoint(address).is_some()).then_some(scheme)
}

// One ordinary protocol per engine. Other transports preserve their
// scheme in the stored host, so editing and copying can reconstruct it.
struct Protocol {
    scheme: &'static str,
    engine: &'static str,
    default_port: &'static str,
    host_prefix: &'static str,
}

impl Protocol {
    // Seed lists carry their own per-host ports. Preserve the scheme on
    // disk so a list is never interpreted as a single, untyped host.
    fn seed_prefix(&self) -> Option<&'static str> {
        match self.scheme {
            "mongodb" => Some("mongodb://"),
            "postgresql" => Some("postgresql://"),
            _ => None,
        }
    }
}

pub(super) fn accepts_seed_list(prefix: &str) -> bool {
    prefix.strip_suffix("://").and_then(driver_protocol).and_then(Protocol::seed_prefix).is_some()
}

const PROTOCOLS: &[Protocol] = &[
    Protocol { scheme: "postgresql", engine: "PostgreSQL", default_port: "5432", host_prefix: "" },
    Protocol { scheme: "mysql", engine: "MySQL", default_port: "3306", host_prefix: "" },
    Protocol { scheme: "mysqlx", engine: "MySQL", default_port: "33060", host_prefix: "mysqlx://" },
    Protocol { scheme: "mysqlx+srv", engine: "MySQL", default_port: "", host_prefix: "mysqlx+srv://" },
    Protocol { scheme: "mongodb", engine: "MongoDB", default_port: "27017", host_prefix: "" },
    Protocol { scheme: "mongodb+srv", engine: "MongoDB", default_port: "", host_prefix: "mongodb+srv://" },
    Protocol { scheme: "redis", engine: "Redis", default_port: "6379", host_prefix: "" },
    Protocol { scheme: "rediss", engine: "Redis", default_port: "6379", host_prefix: "rediss://" },
];

fn uses_srv(scheme: &str) -> bool {
    driver_protocol(scheme).is_some_and(|p| p.scheme.ends_with("+srv"))
}

/// The inner driver determines compatibility and defaults. A wrapper
/// remains part of the transport supplied by a structured host field.
fn driver_protocol(scheme: &str) -> Option<&'static Protocol> {
    protocol(driver_name(scheme))
}

// Engine labels may include a version or vendor. URI schemes must match
// a supported protocol or alias exactly, including driver-qualified forms.
fn protocol(scheme: &str) -> Option<&'static Protocol> {
    let lower = scheme.to_ascii_lowercase();
    let dialect = match lower.split_once('+') {
        Some((base @ ("mysql" | "mariadb" | "postgres" | "postgresql"), driver))
            if !driver.is_empty() && !driver.contains('+') => base,
        _ => lower.as_str(),
    };
    let canonical = match dialect {
        "mongo" => "mongodb",
        "mysql2" | "mysqli" | "pdo-mysql" | "mariadb" => "mysql",
        "postgres" | "pg" => "postgresql",
        _ => dialect,
    };
    PROTOCOLS.iter().find(|p| p.scheme == canonical)
}

fn scheme_engine(scheme: &str) -> Option<&'static str> {
    driver_protocol(scheme).map(|p| p.engine)
}

fn web_origin(address: &str) -> bool {
    let scheme = url_scheme(address);
    (scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
        && location_path(address).is_empty()
}

/// A service protocol keeps its identity even on an item of another
/// kind. Bare hosts and web URLs need the context of their source.
pub(super) fn service_protocol(address: &str) -> Option<RetainedFieldRole> {
    service_protocol_for(address, RetainedFieldRole::None)
}

/// An unfamiliar driver only has database meaning in a database field.
/// This classification never selects a host from ordinary item URLs.
pub(super) fn service_protocol_for(address: &str, owner: RetainedFieldRole) -> Option<RetainedFieldRole> {
    let scheme = url_scheme(address);
    if scheme.is_empty() || scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
        None
    } else if driver_name(scheme) != scheme || scheme_engine(scheme).is_some()
        || (owner == RetainedFieldRole::Database && explicit_driver(address).is_some())
    {
        Some(RetainedFieldRole::Database)
    } else {
        Some(RetainedFieldRole::Server)
    }
}

// Decode each database URI component once. Unlike a form query, '+' is literal. Invalid UTF-8
// must not make two different source names equal through a replacement character.
fn decoded_component(path: String) -> String {
    if path.contains('%') {
        String::from_utf8(crate::percent_decode_bytes(&path)).unwrap_or(path)
    } else {
        path
    }
}

/// Decode only after the caller has validated the address in its context.
fn database_path(address: &str) -> String {
    decoded_component(location_path(address).to_string())
}

fn host_only(address: &str) -> bool {
    web_origin(address) || bare_host(address)
}

fn bare_host(address: &str) -> bool {
    url_scheme(address).is_empty() && location_path(address).is_empty()
}

/// Older exports without an engine can use a bare HTTP(S) origin as a host.
/// This affects connection selection only, never ownership of an account.
fn legacy_database_host(address: &str, engine: &str) -> bool {
    engine.trim().is_empty() && host_only(address)
}

/// A setting can have multiple source fields but only one effective
/// value. Normalize ports and known engines before checking agreement,
/// including in groups without hosts. Names keep their exact spelling.
#[derive(Default)]
pub(crate) struct ConnectionSettings<'a> {
    values: BTreeMap<ConnectionField, BTreeSet<Cow<'a, str>>>,
}

impl<'a> ConnectionSettings<'a> {
    pub(super) fn parameters(fields: impl Iterator<Item = (RetainedFieldRole, &'a str)>) -> Self {
        let mut settings = Self::default();
        for (role, value) in fields {
            if let RetainedFieldRole::Parameter(slot) = role {
                settings.include(slot, value);
            }
        }
        settings
    }

    pub(crate) fn include(&mut self, slot: ConnectionField, value: &'a str) {
        if !slot.has_value(value) { return; }
        let value = match slot {
            ConnectionField::ServerPort | ConnectionField::DatabasePort =>
                parse_strict_port(value.trim()).map_or(Cow::Borrowed(value), Cow::Owned),
            ConnectionField::Engine => Cow::Borrowed(engine_name(value).unwrap_or(value)),
            _ => Cow::Borrowed(value),
        };
        self.values.entry(slot).or_default().insert(value);
    }

    fn unique(&self, slot: ConnectionField) -> Option<&str> {
        let values = self.values.get(&slot)?;
        if values.len() != 1 { return None; }
        values.first().map(AsRef::as_ref)
    }

    pub(crate) fn unambiguous(&self) -> bool {
        self.values.values().all(|values| values.len() == 1)
    }

}

/// In an external form all supplied settings describe the same connection.
/// A saved Keyfold record (including its own exchange format) can also
/// carry a superseded engine after the user explicitly changed drivers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ConnectionSource {
    External,
    Keyfold,
}

/// Effective connection settings for selection and comparison. Explicit
/// protected fields constrain candidates just like visible settings. Only
/// publish() may copy results back to the display metadata.
pub(crate) struct ConnectionInput {
    pub(crate) meta: MigratedDevMeta,
    database: bool,
    pub(super) protected_port: bool,
    protected_engine: bool,
    protected_name: bool,
}

impl ConnectionInput {
    fn new<'a>(
        base: impl Into<DatabaseFields<&'a str>>, owner: RetainedFieldRole,
        settings: &ConnectionSettings<'_>, source: ConnectionSource,
    ) -> Self {
        let base = base.into();
        let mut meta = MigratedDevMeta::default();
        meta.host.push_str(base.host);
        // Ports and engines use the same whitespace rules in selection,
        // protected fallback and comparison. A name is a literal.
        meta.port.push_str(base.port.trim());
        meta.db_engine.push_str(base.db_engine.trim());
        meta.database_name.push_str(base.database_name);
        let apply = |field: ConnectionField, target: &mut String| {
            if !target.is_empty() { return false; }
            let Some(value) = settings.unique(field) else { return false };
            target.push_str(value);
            true
        };
        let database = owner == RetainedFieldRole::Database;
        let protected_port = match owner {
            RetainedFieldRole::Database => apply(ConnectionField::DatabasePort, &mut meta.port),
            RetainedFieldRole::Server => apply(ConnectionField::ServerPort, &mut meta.port),
            _ => false,
        };
        let driver_override = source == ConnectionSource::Keyfold && explicit_driver(&meta.host).is_some();
        let protected_engine = database && !driver_override && apply(ConnectionField::Engine, &mut meta.db_engine);
        let protected_name = database && apply(ConnectionField::Name, &mut meta.database_name);
        // SSH import compares the working port directly with parsed
        // addresses. Normalize that copy, leaving source fields intact.
        if owner == RetainedFieldRole::Server && let Some(port) = parse_strict_port(meta.port.trim()) {
            meta.port = port;
        }
        Self { meta, database, protected_port, protected_engine, protected_name }
    }

    pub(super) fn read(
        source: ConnectionSource, item_kind: &str, base: &MigratedDevMeta,
        sections: &[crate::MigratedFieldSection], ungrouped: &[MigratedExtraField],
        whole: &mut WholeUrls,
    ) -> Self {
        let owner = match item_kind {
            "database" => RetainedFieldRole::Database,
            "server" => RetainedFieldRole::Server,
            _ => RetainedFieldRole::None,
        };
        let fields = sections.iter().flat_map(|s| &s.fields).chain(ungrouped);
        let settings = ConnectionSettings::parameters(fields.map(|f| (f.retained_role, f.value.as_str())));
        let input = Self::new(base, owner, &settings, source);
        // A source can declare a web origin as the host before a
        // database protocol is known. The same origin can occur again
        // in scope or as a retained field after selection.
        if input.database && input.protected_port && input.meta.db_engine.trim().is_empty()
            && let Some(host) = input.comparison_host(sections, ungrouped)
            && web_origin(host)
        {
            whole.protect_origin(host, &input.meta.port);
        }
        input
    }

    pub(super) fn stored<'a>(
        base: DatabaseFields<&str>, owner: RetainedFieldRole,
        fields: impl Iterator<Item = (&'a str, &'a str)>,
    ) -> Option<Self> {
        // A value edit preserves the parameter ID. Recheck the current values
        // before a command can interpret an unresolved setting as absent.
        let settings = ConnectionSettings::parameters(fields.map(|(id, value)| (RetainedFieldRole::from_field_id(id), value)));
        if !settings.unambiguous() { return None; }
        let input = Self::new(base, owner, &settings, ConnectionSource::Keyfold);
        if super::urls::invalid_port(&input.meta.port).is_some() { return None; }
        Some(input)
    }

    fn has_protected_settings(&self) -> bool {
        self.protected_port || self.protected_name || self.protected_engine
    }

    /// A second field can repeat part of the effective connection.
    fn repeats_protected_setting(&self, address: &str, port: Option<&str>) -> bool {
        (self.protected_port && port.is_some())
            || (self.protected_name && !location_path(address).is_empty())
            || (self.protected_engine && infer_db_engine_from_url(address).is_some())
    }

    // The editable host must not repeat a protected parameter. Remove
    // only corresponding parts of the selected address, preserving the
    // spelling of visible paths and ports, including per-node ports.
    fn omit_protected_database_parameters(&mut self) {
        let m = &mut self.meta;
        if m.host.is_empty() { return; }
        let db = resolve_dev_database_with_port(&m.host, &m.port, &m.db_engine, &m.database_name);
        if db.dsn_conflict { return; }
        let (prefix, authority, path) = split_url_authority(&m.host);
        let prefix = if self.protected_engine { db.host_prefix() } else { prefix };
        let path = if self.protected_name { "" } else { path };
        let inline = crate::resolve_dev_endpoint(&m.host, "");
        let authority = if self.protected_port && !inline.port.is_empty()
            && parse_strict_port(m.port.trim()).as_deref() == Some(inline.port.as_str())
        {
            &inline.uri_host
        } else {
            authority
        };
        let prefix = if prefix.is_empty() && super::urls::needs_authority_prefix(authority) { "//" } else { prefix };
        m.host = format!("{prefix}{authority}{path}");
    }

    fn comparison_host<'a>(
        &'a self, sections: &'a [crate::MigratedFieldSection], ungrouped: &'a [MigratedExtraField],
    ) -> Option<&'a str> {
        use super::urls::{HostLocations, service_site};
        if !self.meta.host.is_empty() { return Some(&self.meta.host); }
        let owner = if self.database { RetainedFieldRole::Database } else { RetainedFieldRole::Server };
        let mut locations = HostLocations::default();
        for field in sections.iter().flat_map(|s| &s.fields).chain(ungrouped) {
            if !field.retained_role.is_primary_for(owner) { continue; }
            for (service, address) in field.retained_role.locations(&field.value) {
                if let Some(site) = service_site(service, address, None) {
                    locations.insert(site, service, address);
                }
            }
        }
        locations.comparison_host(owner, &self.meta)
    }

    /// Both importers publish a completed connection and its original
    /// fields together. A second template field or service URL may repeat
    /// a protected setting, even when the primary host itself is hidden.
    fn protect_repetitions(
        &self, sections: &mut [crate::MigratedFieldSection], ungrouped: &mut [MigratedExtraField], whole: &WholeUrls,
    ) {
        let Some(host) = self.comparison_host(sections, ungrouped) else { return };
        let owner = if self.database { RetainedFieldRole::Database } else { RetainedFieldRole::Server };
        let database = self.database.then(|| PrimaryDatabase::with_host(&self.meta, host));
        let server = (!self.database).then(|| crate::resolve_dev_endpoint(host, &self.meta.port));
        for field in sections.iter_mut().flat_map(|s| &mut s.fields).chain(ungrouped) {
            if field.field_type == "password" { continue; }
            let protect = field.retained_role.locations(&field.value).any(|(service, address)| {
                if service != owner { return false; }
                if whole.repeats_protected_origin(address) { return true; }
                let Some((host, port)) = extract_host_and_port_from_url(address) else { return false };
                let port = port.as_deref();
                self.repeats_protected_setting(address, port)
                    && (database.as_ref().is_some_and(|db| db.matches(address, &host, port, AddressUse::Protect))
                        || server.as_ref().is_some_and(|ep| ep.matches_ssh_endpoint(address, &host, port)))
            });
            if protect { field.field_type = "password".into(); }
        }
    }

    pub(super) fn publish(
        mut self, output: &mut MigratedDevMeta,
        sections: &mut [crate::MigratedFieldSection], ungrouped: &mut [MigratedExtraField], whole: &WholeUrls,
    ) {
        if self.has_protected_settings() {
            self.protect_repetitions(sections, ungrouped, whole);
            if self.database { self.omit_protected_database_parameters(); }
        }
        output.host = std::mem::take(&mut self.meta.host);
        if self.protected_port {
            output.port.clear();
        } else if self.database || output.port.trim().is_empty() {
            output.port = std::mem::take(&mut self.meta.port);
        }
        output.db_engine = if self.protected_engine { String::new() } else { std::mem::take(&mut self.meta.db_engine) };
        output.database_name = if self.protected_name { String::new() } else { std::mem::take(&mut self.meta.database_name) };
    }
}

fn retain_separate_ports(
    meta: &mut MigratedDevMeta,
    db: &ResolvedDevDatabase,
    protected_port: bool,
    fields: &mut Vec<MigratedExtraField>,
) {
    // SRV and seed lists have no global port slot. Keep source ports as metadata even
    // when the only port was embedded in the structured host.
    let inline = crate::resolve_dev_endpoint(&meta.host, "");
    if !inline.port.is_empty() {
        let suffix = split_url_authority(&meta.host).2;
        meta.host = format!("{}{}{suffix}", db.host_prefix(), inline.uri_host);
    }
    let explicit = std::mem::take(&mut meta.port);
    let same_port = parse_strict_port(explicit.trim()).as_deref() == Some(inline.port.as_str());
    // A protected port already has its original field. It cannot
    // become a plaintext Additional Database Port on an SRV/seed list.
    let ports = [
        if protected_port { String::new() } else { explicit },
        if same_port { String::new() } else { inline.port },
    ];
    for (index, value) in ports.into_iter().filter(|p| !p.trim().is_empty()).enumerate() {
        let label = if index == 0 { "Additional Database Port" } else { "Additional Database Port 2" };
        fields.push(MigratedExtraField {
            field_type: "text".into(),
            label: label.into(),
            value,
            retained_role: RetainedFieldRole::Validated(ConnectionField::DatabasePort),
            region: String::new(),
            postal: String::new(),
            ..Default::default()
        });
    }
}

/// Canonical Keyfold engine inferred from the primary valid DSN.
pub fn infer_db_engine_from_url(raw_host: &str) -> Option<&'static str> {
    let primary = address_lines(raw_host).next()?;
    extract_host_and_port_from_url(primary)?;
    scheme_engine(url_scheme(primary))
}

/// A supported DSN identifies its own service. Only intact metadata
/// can give a web origin the legacy meaning of a database host.
pub(super) fn supports_database_address(address: &str, has_engine: bool) -> bool {
    let scheme = url_scheme(address);
    // Only ordinary supported DSNs can declare a primary connection
    // from an item's URL list. A wrapped driver needs a host field.
    scheme.is_empty() || protocol(scheme).is_some() || (!has_engine && web_origin(address))
}

pub(super) fn is_database_address(address: &str, group_engine: Option<&str>, rejected_group: bool) -> bool {
    let scheme = url_scheme(address);
    // Recognizing a database service here only excludes it from SSH.
    // Selecting a primary database still requires supports_database_address.
    (service_protocol(address) == Some(RetainedFieldRole::Database)
        || group_engine.is_some_and(|engine| supports_database_address(address, !engine.trim().is_empty()))
        || (rejected_group && scheme.is_empty()))
        && extract_host_and_port_from_url(address).is_some()
}

/// Separate incompatible services before selecting an SSH host or port.
/// Preserve source order within each group, including multi-line hosts.
pub(super) fn split_server_addresses<'a>(
    addresses: impl Iterator<Item = &'a str>,
) -> (Vec<&'a str>, Vec<&'a str>) {
    addresses.partition(|address| !is_database_address(address, None, false))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedDevDatabase {
    pub db_engine: String,
    pub database_name: String,
    pub default_port: &'static str,
    pub scheme: String,
    prefix: String,
    engine_family: Option<&'static str>,
    seed_list: bool,
    other_service: bool,
    dsn_conflict: bool,
}

impl ResolvedDevDatabase {
    // Keep the exact driver spelling for output. Its ASCII case has no
    // bearing on which transport owns a port or a concealed parameter.
    fn same_scheme(&self, other: &Self) -> bool {
        self.scheme.eq_ignore_ascii_case(&other.scheme)
    }

    fn has_explicit_driver(&self) -> bool {
        !self.scheme.is_empty() && self.engine_family.is_none()
    }

    fn has_own_ports(&self) -> bool {
        // The parsed nodes own their ports regardless of the driver
        // spelling. SRV discovery supplies ports for a single host.
        self.seed_list || (self.engine_family.is_some() && uses_srv(&self.scheme))
    }

    /// Only an explicit CLI request for a DSN uses the historical fallback.
    /// Metadata must not claim a protocol that the source never identified.
    pub fn dsn_scheme(&self) -> &str {
        if self.scheme.is_empty() { "postgresql" } else { &self.scheme }
    }

    pub fn uri_path(&self) -> String {
        super::urls::percent_encode_uri_component(&self.database_name)
    }

    /// Resolve both imported and previously stored records against the effective
    /// transport. A separately declared port belongs to the explicit engine.
    pub fn endpoint(&self, raw_host: &str, raw_port: &str) -> ResolvedDevEndpoint {
        let mut endpoint = crate::resolve_dev_endpoint(raw_host, raw_port);
        // A seed list requires its own protocol and per-host ports. It
        // cannot serve as a bare hostname for another connection, whether
        // the fields came from a file or directly from the CLI.
        if self.dsn_conflict && endpoint.host.contains(',') {
            return crate::resolve_dev_endpoint("", raw_port);
        }
        if self.has_own_ports() {
            endpoint.port.clear();
        } else if self.dsn_conflict {
            endpoint.port = parse_strict_port(raw_port.trim()).unwrap_or_default();
        }
        endpoint
    }

    /// Parsed nodes already have normalized ports and bracketed IPv6.
    /// Folding the protocol default is shared by selection, coverage and
    /// merge. Neither the stored host nor the CLI representation changes.
    fn nodes<'a>(&self, host: &'a str) -> impl Iterator<Item = &'a str> {
        let default = driver_protocol(&self.scheme).filter(|p| p.seed_prefix().is_some()).map(|p| p.default_port);
        host.split(',').map(move |node| match node.rsplit_once(':') {
            Some((name, port)) if Some(port) == default => name,
            _ => node,
        })
    }

    pub(crate) fn identity_host(&self, host: &str) -> String {
        let host = host.trim().to_ascii_lowercase();
        if host.contains(',') {
            return self.nodes(&host).collect::<Vec<_>>().join(",");
        }
        host
    }

    fn same_host(&self, current: &str, other: &Self, candidate: &str) -> bool {
        current.eq_ignore_ascii_case(candidate)
            || (current.contains(',') && candidate.contains(',')
                && self.nodes(current).eq(other.nodes(candidate)))
    }

    pub(crate) fn effective_port<'a>(&self, endpoint: &'a ResolvedDevEndpoint) -> &'a str {
        if endpoint.port.is_empty() { self.default_port } else { &endpoint.port }
    }

    /// Neither SRV discovery nor per-host ports need another global port.
    pub fn authority(&self, endpoint: &ResolvedDevEndpoint) -> String {
        if self.has_own_ports() || endpoint.uri_host.is_empty()
            || (self.has_explicit_driver() && endpoint.port.is_empty()) {
            return endpoint.uri_host.clone();
        }
        let port = self.effective_port(endpoint);
        let port = if port.is_empty() { "5432" } else { port };
        format!("{}:{port}", endpoint.uri_host)
    }

    /// A bare host and the engine name suffice for ordinary DSNs. Preserve the
    /// protocol in the display host when the engine alone cannot reconstruct it.
    pub fn host_prefix(&self) -> &str {
        &self.prefix
    }
}

pub fn resolve_dev_database(
    raw_host: &str,
    raw_db_engine: &str,
    raw_db_name: &str,
) -> ResolvedDevDatabase {
    resolve_dev_database_with_port(raw_host, "", raw_db_engine, raw_db_name)
}

/// Apply the same explicit constraints to stored and newly imported DSNs.
/// Compare normalized ports before selecting a transport, not after an
/// explicit port has already replaced the source address's inline port.
pub fn resolve_dev_database_with_port(
    raw_host: &str,
    raw_port: &str,
    raw_db_engine: &str,
    raw_db_name: &str,
) -> ResolvedDevDatabase {
    let host = address_lines(raw_host).next().unwrap_or("");
    let parsed = service_endpoint(host);
    let scheme = if parsed.is_some() { url_scheme(host) } else { "" };
    let source = driver_protocol(scheme);
    let seeds = parsed.as_ref().is_some_and(|(h, _)| h.contains(','));
    let inferred = source.map(|p| p.engine);
    let declared_engine = raw_db_engine.trim();
    let driver = if source.is_some() && driver_name(scheme) != scheme {
        Some(scheme)
    } else if declared_engine.is_empty() {
        explicit_driver(host)
    } else {
        None
    };
    let other_service = !scheme.is_empty() && inferred.is_none() && driver.is_none();
    // Structured fields are literal. Only a path read from an address is URI-encoded.
    let declared_name = raw_db_name;
    let path = if parsed.is_some() { database_path(host) } else { String::new() };
    // A structured address is one candidate, including when it has no scheme.
    // Check every constraint before inheriting any field from it.
    let port_conflict = !source.is_some_and(|p| uses_srv(p.scheme))
        && parsed.and_then(|(_, port)| port).zip(parse_strict_port(raw_port.trim()))
            .is_some_and(|(inline, explicit)| inline != explicit);
    let dsn_conflict = port_conflict
        || (!path.is_empty() && !declared_name.is_empty() && path != declared_name)
        || (other_service && !legacy_database_host(host, declared_engine))
        || (inferred.is_some() && !declared_engine.is_empty() && inferred != engine_name(declared_engine));
    let db_engine = if !dsn_conflict && declared_engine.is_empty() {
        inferred.unwrap_or("").to_string()
    } else {
        declared_engine.to_string()
    };
    let engine_family = engine_name(&db_engine);
    let database_name = if !dsn_conflict && declared_name.is_empty() {
        path
    } else {
        declared_name.to_string()
    };
    let selected = source.filter(|_| !dsn_conflict).or_else(|| {
        PROTOCOLS.iter().find(|p| p.host_prefix.is_empty() && Some(p.engine) == engine_family)
    });
    let (scheme, default_port, prefix) = selected.map_or(("", "", ""), |p| {
        if seeds && !dsn_conflict && let Some(prefix) = p.seed_prefix() {
            (p.scheme, "", prefix)
        } else {
            (p.scheme, p.default_port, p.host_prefix)
        }
    });
    let (scheme, prefix) = match driver {
        Some(driver) if !dsn_conflict => (driver.to_string(), format!("{driver}://")),
        _ => (scheme.to_string(), prefix.to_string()),
    };
    ResolvedDevDatabase {
        db_engine, database_name, default_port, scheme, prefix, engine_family,
        seed_list: seeds && !dsn_conflict, other_service, dsn_conflict,
    }
}

/// Compare unbound alternatives as connections too. Only a recognized
/// database protocol has aliases and an implied port. Preserve path case, and
/// never put a protected address itself into a merge key or Debug output.
pub(crate) fn alternative_database_site(address: &str, primary: Option<&MigratedDevMeta>) -> Option<super::urls::RetainedSite> {
    // Use the same protocol defaults for retained management URLs,
    // regardless of whether they came from a Server or Database field.
    let scheme = url_scheme(address).to_ascii_lowercase();
    let origin = primary.is_some_and(|m| legacy_database_host(address, &m.db_engine) && web_origin(address));
    if !origin && !scheme.is_empty() && scheme_engine(&scheme).is_none() {
        return super::urls::alternative_server_site(address, None);
    }
    let (host, inline) = extract_host_and_port_from_url(address)?;
    let declared = primary.map(|m| resolve_dev_database_with_port(address, &m.port, &m.db_engine, &m.database_name))
        .filter(|db| !db.dsn_conflict);
    let raw_port = declared.as_ref().and(primary).map_or("", |m| m.port.trim());
    let includes_connection = declared.is_some() && (raw_port.is_empty() || parse_strict_port(raw_port).is_some());
    let db = declared.unwrap_or_else(|| resolve_dev_database(address, "", ""));
    // The effective endpoint applies transport rules equally to inline and
    // separate ports. SRV keeps both source values outside the connection.
    let endpoint = db.endpoint(address, raw_port);
    let scheme = if db.engine_family.is_some() { &db.scheme } else { &scheme };
    let default_port = if origin { super::urls::server_protocol_port(scheme).unwrap_or("") } else { db.default_port };
    let port = if endpoint.port.is_empty() { default_port } else { &endpoint.port };
    let host = db.identity_host(&host);
    let site = format!("{scheme}://[{host}]:{port}/{}", db.database_name);
    Some(super::urls::RetainedSite { digest: keyfold_crypto::sha256_bytes(site.as_bytes()), explicit_port: inline.is_some(), includes_connection })
}

/// A host is required to create an endpoint manually or change an established
/// connection. Editing an unresolved import must not require a fictitious host.
pub fn can_save_unbound_endpoint(import_write: bool, same_kind: bool, had_host: bool) -> bool {
    import_write || (same_kind && !had_host)
}

/// The combined address editor hides all connection fields while a host is
/// missing. A host alone supplements that record. A scheme, port or database
/// name explicitly describes a replacement connection.
pub fn preserve_unbound_database_fields(
    had_host: bool,
    has_scheme: bool,
    has_port: bool,
    has_name: bool,
) -> bool {
    !had_host && !has_scheme && !has_port && !has_name
}

/// The stored connection fields. A legacy host can contain a complete DSN.
#[derive(Default)]
pub struct DatabaseFields<T> {
    pub host: T,
    pub port: T,
    pub db_engine: T,
    pub database_name: T,
}

impl<'a> From<&'a MigratedDevMeta> for DatabaseFields<&'a str> {
    fn from(meta: &'a MigratedDevMeta) -> Self {
        Self {
            host: &meta.host, port: &meta.port,
            db_engine: &meta.db_engine, database_name: &meta.database_name,
        }
    }
}

/// For authorized CLI reads and environment injection only. Never attach
/// these values to item summaries or to the editable display metadata.
pub fn database_cli_environment<'a>(
    base: DatabaseFields<&str>, fields: impl Iterator<Item = (&'a str, &'a str)>,
    username: &str, password: &str, ssl_mode: &str,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for (key, value) in [("DB_USER", username), ("DB_PASSWORD", password)] {
        if !value.is_empty() { env.insert(key.to_string(), value.to_string()); }
    }
    let Some(input) = ConnectionInput::stored(base, RetainedFieldRole::Database, fields) else { return env };
    let m = &input.meta;
    let db = resolve_dev_database_with_port(&m.host, &m.port, &m.db_engine, &m.database_name);
    let ep = db.endpoint(&m.host, &m.port);
    // Keep independent fields readable. A conflicting URI cannot supply a
    // destination or defaults when the command reads the saved record.
    let (host, port) = if db.dsn_conflict || ep.host.is_empty() {
        ("", ep.port.as_str())
    } else {
        (ep.host.as_str(), db.effective_port(&ep))
    };
    for (key, value) in [("DB_HOST", host), ("DB_PORT", port), ("DB_NAME", &db.database_name)] {
        if !value.is_empty() { env.insert(key.to_string(), value.to_string()); }
    }
    if host.is_empty() { return env; }
    let authority = db.authority(&ep);
    if !authority.is_empty() {
        let scheme = db.dsn_scheme();
        // Emit the original transport. Its driver owns the connection
        // options, including for JDBC and the CLI's default scheme.
        let engine = scheme_engine(scheme);
        let redis = engine == Some("Redis");
        let user = if redis { "" } else { username };
        let mut url = format!("{scheme}://");
        if !user.is_empty() || !password.is_empty() {
            url.push_str(&percent_encode_uri_component(user));
            url.push(':');
            url.push_str(&percent_encode_uri_component(password));
            url.push('@');
        }
        url.push_str(&authority);
        url.push('/');
        if redis && db.database_name.is_empty() {
            url.push('0');
        } else {
            url.push_str(&db.uri_path());
        }
        if engine == Some("PostgreSQL") && !ssl_mode.trim().is_empty() {
            url.push_str("?sslmode=");
            url.push_str(&percent_encode_uri_component(ssl_mode.trim()));
        }
        env.insert("DATABASE_URL".into(), url);
    }
    env
}

impl<T> std::fmt::Debug for DatabaseFields<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabaseFields").finish_non_exhaustive()
    }
}

// The address input can carry credentials. This is never a persisted model.
pub struct DatabaseAddressEdit {
    pub fields: DatabaseFields<String>,
    pub username: String,
    pub password: String,
    pub ssl_mode: String,
}

impl std::fmt::Debug for DatabaseAddressEdit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabaseAddressEdit").finish_non_exhaustive()
    }
}

/// A manual edit can replace a display host that used to hold an entire
/// incompatible service. Preserve its original location outside the active
/// connection, just as prepare_database_host does on a fresh import.
pub fn displaced_database_address(
    previous: DatabaseFields<&str>,
    saved_host: &str,
) -> Option<MigratedExtraField> {
    let host = previous.host.trim();
    if host.is_empty() || host == saved_host.trim() {
        return None;
    }
    let db = resolve_dev_database_with_port(host, previous.port, previous.db_engine, previous.database_name);
    let mut whole = WholeUrls::default();
    let mut fields = Vec::new();
    if super::urls::url_has_embedded_userinfo(host) || super::urls::url_has_query_or_fragment(host) {
        whole.keep(host, &mut fields, &mut super::ItemNotices::default());
    } else if db.dsn_conflict || location_path(host).contains('%') {
        whole.show(host, "Database URL", &mut fields);
    }
    fields.pop()
}

/// Only the IDs of the fields being saved are needed to distinguish a
/// missing parameter from a concealed one. No secret is sent to the editor.
#[derive(Debug, Default)]
pub struct EndpointEditor {
    pub(super) protected: BTreeSet<ConnectionField>,
}

impl EndpointEditor {
    pub fn from_field_ids<'a>(ids: impl IntoIterator<Item = &'a str>) -> Self {
        let protected = ids.into_iter().filter_map(|id| match RetainedFieldRole::from_field_id(id) {
            RetainedFieldRole::Parameter(slot) => Some(slot),
            _ => None,
        }).collect();
        Self { protected }
    }

    /// The transport still determines the endpoint and editor prefix.
    /// Never infer a visible engine label over a concealed field.
    pub fn display_database(&self, fields: DatabaseFields<&str>) -> ResolvedDevDatabase {
        let mut db = resolve_dev_database_with_port(
            fields.host, fields.port, fields.db_engine, fields.database_name,
        );
        if fields.db_engine.trim().is_empty() && self.protected.contains(&ConnectionField::Engine) {
            db.db_engine.clear();
        }
        db
    }

    /// The editor is invoked only for a new or changed address. Keeping an
    /// unresolved record unchanged never requires parsing a blank address.
    pub fn parse_database_address(
        &self,
        previous: DatabaseFields<&str>,
        raw: &str,
        selected_engine: &str,
        ssl_mode: &str,
    ) -> Option<DatabaseAddressEdit> {
        let address = raw.trim();
        let (host, port) = super::urls::editor_endpoint(address)?;
        let scheme = url_scheme(address);
        let driver = driver_name(scheme);
        let engine = if selected_engine.trim().is_empty() { previous.db_engine } else { selected_engine };
        // An unfamiliar driver can still supply structured fields. Keep known
        // server URLs out, except for the existing bare web origin case.
        if super::urls::server_protocol_port(&driver.to_ascii_lowercase()).is_some() {
            let has_engine = !engine.trim().is_empty() || self.protected.contains(&ConnectionField::Engine)
                || infer_db_engine_from_url(previous.host).is_some();
            if has_engine || !web_origin(address) {
                return None;
            }
        }
        let (_, authority, suffix) = split_url_authority(address);
        let userinfo = authority.rsplit_once('@').map_or("", |(info, _)| info);
        let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
        let mut ssl = ssl_mode.to_string();
        if driver.eq_ignore_ascii_case("rediss") && ssl.is_empty() {
            ssl = "require".to_string();
        }
        let before_fragment = suffix.split('#').next().unwrap_or("");
        if let Some((_, query)) = before_fragment.split_once('?') {
            for pair in query.split('&') {
                let Some((key, value)) = pair.split_once('=') else { continue };
                let value = decoded_component(value.into());
                if key.eq_ignore_ascii_case("sslmode") && !value.is_empty() {
                    ssl = value;
                } else if (key.eq_ignore_ascii_case("tls") || key.eq_ignore_ascii_case("ssl"))
                    && (value == "1" || value.eq_ignore_ascii_case("true")) && ssl.is_empty()
                {
                    ssl = "require".to_string();
                }
            }
        }
        let edited = DatabaseFields {
            host: &*host,
            port: port.as_deref().unwrap_or(""),
            db_engine: engine,
            database_name: &database_path(address),
        };
        Some(DatabaseAddressEdit {
            fields: self.resolve_database_edit(previous, edited, scheme),
            username: decoded_component(user.into()),
            password: decoded_component(password.into()),
            ssl_mode: ssl,
        })
    }

    /// Keep information that was not displayed in the editable address. The
    /// separate port of an SRV record or seed list stays with that transport.
    /// ResolvedDevDatabase::endpoint still excludes it from every connection.
    pub fn resolve_database_edit(
        &self,
        previous: DatabaseFields<&str>,
        edited: DatabaseFields<&str>,
        scheme: &str,
    ) -> DatabaseFields<String> {
        let prior = resolve_dev_database_with_port(
            previous.host, previous.port, previous.db_engine, previous.database_name,
        );
        let prior_endpoint = prior.endpoint(previous.host, previous.port);
        let supplement = preserve_unbound_database_fields(
            !prior_endpoint.host.is_empty(), !scheme.is_empty(),
            !edited.port.is_empty(), !edited.database_name.is_empty(),
        );
        // Invalid source text is visible only in the detail view. Silence in
        // the address editor cannot replace it with a guessed default.
        let retain_port = supplement
            || (edited.port.is_empty() && super::urls::invalid_port(previous.port).is_some());
        let port = if retain_port { previous.port } else { edited.port };
        let name = if supplement { previous.database_name } else { edited.database_name };
        let selected = edited.db_engine.trim();
        // Compare the transport as it appeared in the editor, before
        // interpreting a new paste. Editing a path on a retained JDBC
        // address must not select an engine or remove the wrapper.
        let retained_protocol = !prior.host_prefix().is_empty()
            && (prior.scheme.eq_ignore_ascii_case(scheme)
                || protocol(scheme).is_some_and(|p| p.scheme.eq_ignore_ascii_case(&prior.scheme)));
        let scheme = if retained_protocol || driver_protocol(scheme).is_none() {
            scheme
        } else {
            driver_name(scheme)
        };
        let protected_engine = self.protected.contains(&ConnectionField::Engine);
        let engine = if protected_engine && selected.is_empty() && retained_protocol {
            ""
        } else if let Some(kind) = scheme_engine(scheme) {
            // A protocol may imply an engine family, but cannot replace a
            // compatible vendor/version label with a less specific name.
            if selected != kind && engine_name(selected) == Some(kind) {
                selected
            } else if engine_name(previous.db_engine) == Some(kind) {
                previous.db_engine
            } else {
                kind
            }
        } else if !scheme.is_empty() {
            // An unrecognized driver cannot inherit a known engine or
            // acquire one just because its port resembles another service.
            ""
        } else if !selected.is_empty() || protected_engine {
            selected
        } else if !prior.db_engine.is_empty() {
            // The editor omits ordinary protocol prefixes. A structured
            // host can be the only place the source specified the engine.
            &prior.db_engine
        } else if !prior_endpoint.host.is_empty() && prior_endpoint.port == edited.port {
            // Saving an unchanged address must not assign a protocol to a stored port.
            ""
        } else {
            // Only input in this edit is a hint. A supplemented port came from the file.
            match edited.port {
                "3306" => "MySQL",
                "6379" => "Redis",
                "27017" => "MongoDB",
                "5432" => "PostgreSQL",
                _ => "",
            }
        };
        let endpoint = crate::resolve_dev_endpoint(edited.host, "");
        let address = if scheme.is_empty() {
            edited.host.to_string()
        } else {
            format!("{scheme}://{}", endpoint.uri_host)
        };
        let db = resolve_dev_database(&address, engine, "");
        let mut host = if db.host_prefix().is_empty() { edited.host.to_string() }
                       else { format!("{}{}", db.host_prefix(), endpoint.uri_host) };
        // A protected parameter is an explicit setting, even if the address
        // does not show it. Only a port supplied by the user can replace it.
        let protected_port = self.protected.contains(&ConnectionField::DatabasePort);
        let mut port = if edited.host.is_empty() || (port.is_empty() && protected_port) {
            String::new()
        } else if port.is_empty() {
            db.default_port.to_string()
        } else {
            port.to_string()
        };
        if port.is_empty() && db.has_own_ports() && prior.has_own_ports() && prior.same_scheme(&db) {
            port = previous.port.to_string();
        }
        if db.has_own_ports() && uses_srv(&db.scheme) && prior.same_scheme(&db) {
            let inline = crate::resolve_dev_endpoint(previous.host, "").port;
            if port.trim().is_empty() {
                port = inline;
            } else if !inline.is_empty() && parse_strict_port(port.trim()).as_ref() != Some(&inline) {
                // A legacy record may contain two distinct, non-connecting ports.
                host.push(':');
                host.push_str(&inline);
            }
        }
        DatabaseFields {
            host,
            port,
            db_engine: engine.to_string(),
            database_name: name.to_string(),
        }
    }
}

/// A bare host or an engine name does not specify a transport. An explicit URL
/// does, even for ordinary protocols whose display host loses the prefix.
/// During selection missing details can be filled. Once selected, a secondary
/// address may be omitted only when all its details are already represented.
pub(super) struct PrimaryDatabase {
    endpoint: ResolvedDevEndpoint,
    database: ResolvedDevDatabase,
    protocol_declared: bool,
    host_only_scope: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AddressUse {
    /// Missing values can be filled by a compatible candidate.
    Select,
    /// Only a fully represented address can be omitted.
    Omit,
    /// An extra scheme cannot declassify matching protected settings.
    Protect,
}

impl PrimaryDatabase {
    /// Decide if the declared slot can accept other addresses before
    /// determining which login owns them. A rejected seed list keeps the
    /// slot even after its source address has moved into a retained field.
    pub(super) fn prepare(
        meta: &mut MigratedDevMeta,
        protected_port: bool,
        fields: &mut Vec<MigratedExtraField>,
        whole: &mut WholeUrls,
    ) -> Option<Self> {
        let source = Self::new(meta);
        if source.database.dsn_conflict && source.endpoint.host.is_empty() {
            whole.show_with_role(&meta.host, "Database URL", RetainedFieldRole::DatabaseHost, fields);
            meta.host.clear();
            return None;
        }
        if !source.database.dsn_conflict && source.database.has_own_ports() {
            retain_separate_ports(meta, &source.database, protected_port, fields);
        }
        Some(source)
    }

    /// Select the whole connection before deciding which sources it covers.
    /// Prefer a compatible database service over HTTP origins. If none can
    /// bind without those origins, try them as bare hosts in source order.
    /// Both passes use the same selector and commit only its final result.
    pub(super) fn complete<'a>(
        self,
        meta: &mut MigratedDevMeta,
        urls: impl Iterator<Item = (&'a str, &'a str, Option<&'a str>)> + Clone,
        supplements: impl Iterator<Item = (&'a str, &'a str, Option<&'a str>)> + Clone,
        fields: &mut Vec<MigratedExtraField>,
        whole: &mut WholeUrls,
    ) -> Self {
        let source = self;
        if source.database.dsn_conflict {
            // A rejected address constrains the host of another service. Its
            // hostname alone is never evidence for a replacement connection.
            let original = std::mem::replace(&mut meta.host, source.endpoint.host);
            let service = |entry: &(&str, &str, Option<&str>)| protocol(url_scheme(entry.0)).is_some();
            let (selected, confirmed) = Self::select(meta, urls.filter(service), supplements.filter(service), false);
            if confirmed {
                whole.show(&original, "Database URL", fields);
                return selected;
            }
            whole.show_with_role(&original, "Database URL", RetainedFieldRole::DatabaseHost, fields);
            meta.host.clear();
            return Self::new(meta);
        }
        if !source.host_only_scope {
            return Self::select(meta, urls, supplements, false).0;
        }

        // A structured web origin can constrain the host and port, but
        // its scheme can never form part of a database address. Stage
        // connection fields alone, without cloning any unrelated keys.
        let origin = source.database.other_service;
        let select = |include_web| {
            let mut next = MigratedDevMeta::default();
            next.host = if origin { source.endpoint.host.clone() } else { meta.host.clone() };
            next.port = if origin && meta.port.trim().is_empty() {
                source.endpoint.port.clone()
            } else {
                meta.port.clone()
            };
            next.database_name.clone_from(&meta.database_name);
            let (primary, service) = Self::select(&mut next, urls.clone(), supplements.clone(), include_web);
            (primary, next, service)
        };
        let (primary, mut chosen, service) = match select(false) {
            (_, _, false) => select(true),
            selected => selected,
        };
        if origin && service {
            whole.show(&meta.host, "Database URL", fields);
        }
        let keep_origin = origin && !service;
        if !keep_origin {
            meta.host = std::mem::take(&mut chosen.host);
        }
        if !keep_origin || source.endpoint.port.is_empty() {
            meta.port = std::mem::take(&mut chosen.port);
        }
        meta.database_name = std::mem::take(&mut chosen.database_name);
        meta.db_engine = std::mem::take(&mut chosen.db_engine);
        primary
    }

    fn select<'a>(
        meta: &mut MigratedDevMeta,
        urls: impl Iterator<Item = (&'a str, &'a str, Option<&'a str>)>,
        supplements: impl Iterator<Item = (&'a str, &'a str, Option<&'a str>)>,
        include_web: bool,
    ) -> (Self, bool) {
        let mut primary = Self { host_only_scope: include_web, ..Self::new(meta) };
        let mut service = false;
        let mut fallback = None;
        for (address, host, port) in urls {
            if bare_host(address) || (include_web && web_origin(address)) {
                fallback.get_or_insert(host);
            }
            if primary.offer(meta, address, host, port) && !host_only(address) {
                service = true;
                primary.host_only_scope = false;
            }
        }
        // CXF only offers a supplement for a host the primary account
        // already owns. Selection here checks connection compatibility.
        for (address, host, port) in supplements {
            if primary.offer(meta, address, host, port) && !host_only(address) {
                service = true;
                primary.host_only_scope = false;
            }
        }
        if primary.endpoint.host.is_empty() && let Some(host) = fallback {
            meta.host = host.to_string();
            primary.endpoint = crate::resolve_dev_endpoint(&meta.host, &meta.port);
        }
        (primary, service)
    }

    fn new(meta: &MigratedDevMeta) -> Self {
        Self::with_host(meta, &meta.host)
    }

    fn with_host(meta: &MigratedDevMeta, host: &str) -> Self {
        let database = resolve_dev_database_with_port(host, &meta.port, &meta.db_engine, &meta.database_name);
        Self {
            endpoint: database.endpoint(host, &meta.port),
            host_only_scope: legacy_database_host(host, &meta.db_engine) && !database.dsn_conflict,
            database,
            protocol_declared: infer_db_engine_from_url(host).is_some(),
        }
    }

    fn accepts(
        &self,
        host: &str,
        port: Option<&str>,
        candidate: &ResolvedDevDatabase,
        purpose: AddressUse,
    ) -> bool {
        let primary = &self.database;
        let filling = purpose == AddressUse::Select;
        // A second field can repeat the primary connection without naming
        // its driver. Conceal matching settings without authorizing selection
        // or omission. Two explicit, different transports stay independent.
        let partial = purpose == AddressUse::Protect && (primary.scheme.is_empty() || candidate.scheme.is_empty());
        if !partial && (primary.has_explicit_driver() || candidate.has_explicit_driver()) && !primary.same_scheme(candidate) {
            return false;
        }
        if candidate.dsn_conflict || (candidate.other_service || primary.other_service) && !self.host_only_scope {
            return false;
        }
        if !(primary.same_host(&self.endpoint.host, candidate, host) || filling && self.endpoint.host.is_empty()) {
            return false;
        }
        if !candidate.database_name.is_empty() && candidate.database_name != primary.database_name
            && !(filling && primary.database_name.is_empty())
        {
            return false;
        }
        if let Some(family) = candidate.engine_family
            && !(primary.db_engine.is_empty() && purpose != AddressUse::Omit)
        {
            if primary.engine_family != Some(family) {
                return false;
            }
            if (self.protocol_declared || !filling) && !primary.same_scheme(candidate) {
                return false;
            }
        }
        if (primary.has_own_ports() || candidate.has_own_ports())
            && (port.is_some() || !self.endpoint.port.is_empty())
        {
            return false;
        }
        // A URI identifies its service even when it uses the default port.
        // Compare both directions before either taking fields or dropping an
        // address. An engine label on a bare host does not bind a port.
        let bound_port = if filling && !self.protocol_declared {
            (!self.endpoint.port.is_empty()).then_some(self.endpoint.port.as_str())
        } else {
            Some(primary.effective_port(&self.endpoint))
        };
        // Protect remains conservative for a partial spelling of a secret.
        let candidate_port = port.or_else(|| {
            (purpose != AddressUse::Protect && !candidate.scheme.is_empty()).then_some(candidate.default_port)
        });
        bound_port.zip(candidate_port).is_none_or(|(a, b)| a == b)
    }

    fn matches(&self, address: &str, host: &str, port: Option<&str>, purpose: AddressUse) -> bool {
        self.accepts(host, port, &resolve_dev_database(address, "", ""), purpose)
    }

    /// A different spelling of the selected connection is not an
    /// alternative service. Preserve encoded paths as protected originals
    /// without projecting concealed parameters back into a visible URL.
    pub(super) fn retain_address(
        &self, address: &str, host: &str, port: Option<&str>, label: &str,
        whole: &mut WholeUrls, fields: &mut Vec<MigratedExtraField>,
    ) {
        if !self.matches(address, host, port, AddressUse::Omit) {
            whole.show(address, label, fields);
        } else if location_path(address).contains('%') && !WholeUrls::says_more(address) {
            // The ordinary URL reader already keeps addresses with
            // credentials, query strings, fragments or no login site.
            whole.keep_noted(address, fields, &mut super::ItemNotices::default());
        }
    }

    fn can_offer(
        &self, meta: &MigratedDevMeta, host: &str, port: Option<&str>, candidate: &ResolvedDevDatabase,
    ) -> bool {
        self.accepts(host, port, candidate, AddressUse::Select)
            && !(port.is_some() && self.endpoint.port.is_empty() && !meta.port.trim().is_empty())
    }

    /// Offer one address in source order. Return whether it was accepted.
    /// A database DSN must satisfy every constraint before contributing any slot.
    fn offer(
        &mut self,
        meta: &mut MigratedDevMeta,
        address: &str,
        host: &str,
        port: Option<&str>,
    ) -> bool {
        if !supports_database_address(address, !meta.db_engine.trim().is_empty()) {
            return false;
        }
        let candidate = resolve_dev_database(address, "", "");
        if !self.can_offer(meta, host, port, &candidate) {
            return false;
        }
        if self.endpoint.host.is_empty() {
            meta.host = host.to_string();
            self.endpoint = crate::resolve_dev_endpoint(&meta.host, &meta.port);
        }
        if !self.protocol_declared && candidate.engine_family.is_some() {
            // Preserve the source transport without copying any URL userinfo,
            // query or fragment from the candidate into displayed metadata.
            if !candidate.host_prefix().is_empty() {
                let suffix = split_url_authority(&meta.host).2;
                meta.host = format!("{}{}{suffix}", candidate.host_prefix(), self.endpoint.uri_host);
                if meta.port.trim().is_empty() {
                    meta.port.clone_from(&self.endpoint.port);
                }
            }
            if self.database.db_engine.is_empty() {
                meta.db_engine = candidate.db_engine;
            }
            self.database = resolve_dev_database_with_port(&meta.host, &meta.port, &meta.db_engine, &meta.database_name);
            self.protocol_declared = true;
        }
        if self.database.database_name.is_empty() && !candidate.database_name.is_empty() {
            meta.database_name.clone_from(&candidate.database_name);
            self.database.database_name = candidate.database_name;
        }
        if self.endpoint.port.is_empty() && let Some(p) = port {
            meta.port = p.to_string();
            self.endpoint.port = p.to_string();
        }
        true
    }

}

#[test]
fn each_database_transport_is_reconstructible_from_stored_fields() {
    for p in PROTOCOLS {
        let source = format!("{}://db.example/Orders", p.scheme);
        let implied = PROTOCOLS.iter().filter(|other| other.engine == p.engine && other.host_prefix.is_empty());
        assert_eq!(implied.count(), 1);
        assert_eq!(infer_db_engine_from_url(&source), Some(p.engine));
        assert_eq!(p.default_port.is_empty(), uses_srv(p.scheme));
        let host = format!("{}db.example", p.host_prefix);
        let restored = resolve_dev_database(&host, p.engine, "Orders");
        assert_eq!(restored, resolve_dev_database(&source, "", ""));
        assert_eq!(restored.scheme, p.scheme);
        assert_eq!(restored.host_prefix(), p.host_prefix);
        let ep = restored.endpoint(&host, "");
        let authority = restored.authority(&ep);
        let expected = if p.default_port.is_empty() { "db.example".to_string() } else { format!("db.example:{}", p.default_port) };
        assert_eq!(authority, expected);
    }
}
