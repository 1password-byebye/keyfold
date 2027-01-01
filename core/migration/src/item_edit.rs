//! Editing one saved item from a request that names only the fields to change.
//!
//! The command line has no editor window. It sends the fields to set and the fields to clear,
//! and [`plan_item_edit`] works out what to save and what differs, so that every desktop host
//! asks for approval and saves in the same way. Whatever a request cannot name (extra fields,
//! one-time codes, passkeys, SSH keys) is not passed in: the host carries it over unchanged.

use std::collections::{BTreeMap, BTreeSet};

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::json::{JsonValue, jstr, obj};
use crate::providers::urls::{
    address_lines, parse_strict_port, percent_encode_uri_component, represented_by_ssh, split_url_authority,
    url_has_query_or_fragment,
};
use crate::{
    ConnectionField, DatabaseFields, EndpointEditor, PRIMARY_PROTECTED_USERNAME_FIELD_ID, RetainedFieldRole,
    resolve_dev_endpoint, url_has_embedded_userinfo,
};

/// A field of an item that the command line can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ItemField {
    Title,
    Domains,
    Username,
    Password,
    Notes,
    EnvPrefix,
    Provider,
    Endpoint,
    Host,
    Port,
    DbEngine,
    DatabaseName,
}

struct FieldRule {
    /// Name in requests, replies and the interface texts (`cli.field.<key>`).
    key: &'static str,
    /// Name of the command line option, without the dashes.
    option: &'static str,
    /// Kinds of item that have the field.
    kinds: &'static [&'static str],
    /// Kinds of item that are not complete without it.
    required: &'static [&'static str],
    /// Its text is never shown when asking for approval.
    secret: bool,
}

const KINDS: [(&str, &str); 5] = [
    ("login", "a login"),
    ("apiCredential", "an API credential"),
    ("server", "a server"),
    ("database", "a database"),
    ("secureNote", "a secure note"),
];
const EVERY: &[&str] = &["login", "apiCredential", "server", "database", "secureNote"];
const ACCOUNTS: &[&str] = &["login", "apiCredential", "server", "database"];
const SITES: &[&str] = &["login", "apiCredential"];
const API: &[&str] = &["apiCredential"];
const HOSTS: &[&str] = &["server", "database"];
const DATABASE: &[&str] = &["database"];
const NOTE: &[&str] = &["secureNote"];
const NONE: &[&str] = &[];

/// A new value is shown in full, and must leave room for the others in an approval prompt.
const MAX_SHOWN_BYTES: usize = 512;
/// An old value only has to be recognized.
const MAX_BEFORE_CHARS: usize = 100;

/// What a request to read an item gets in place of hidden text.
pub const REDACTED: &str = "[REDACTED]";

impl ItemField {
    pub const ALL: [Self; 12] = [
        Self::Title, Self::Domains, Self::Username, Self::Password, Self::Notes, Self::EnvPrefix,
        Self::Provider, Self::Endpoint, Self::Host, Self::Port, Self::DbEngine, Self::DatabaseName,
    ];

    /// The parts of one address. They are stored in any mixture and edited together.
    const ADDRESS: [Self; 4] = [Self::Host, Self::Port, Self::DbEngine, Self::DatabaseName];

    /// Whether it decides where a credential is used.
    fn is_destination(self) -> bool {
        matches!(self, Self::Domains | Self::Endpoint) || Self::ADDRESS.contains(&self)
    }

    /// Whether a request for a new item has it in `devMeta`.
    const fn is_setting(self) -> bool {
        !matches!(self, Self::Title | Self::Domains | Self::Username | Self::Password | Self::Notes)
    }

    fn is_blank(self, text: &str) -> bool {
        match self {
            // A password and a database name are literal and may consist of spaces.
            Self::Password | Self::DatabaseName => text.is_empty(),
            _ => text.trim().is_empty(),
        }
    }

    const fn rule(self) -> FieldRule {
        let (key, option, kinds, required, secret) = match self {
            Self::Title => ("title", "title", EVERY, EVERY, false),
            Self::Domains => ("domains", "domain", SITES, NONE, false),
            Self::Username => ("username", "username", ACCOUNTS, NONE, false),
            Self::Password => ("password", "password", ACCOUNTS, NONE, true),
            Self::Notes => ("notes", "notes", EVERY, NOTE, true),
            Self::EnvPrefix => ("envPrefix", "env-prefix", API, NONE, false),
            Self::Provider => ("provider", "provider", API, NONE, false),
            Self::Endpoint => ("endpoint", "api-endpoint", API, NONE, false),
            Self::Host => ("host", "host", HOSTS, HOSTS, false),
            Self::Port => ("port", "port", HOSTS, NONE, false),
            Self::DbEngine => ("dbEngine", "db-engine", DATABASE, NONE, false),
            Self::DatabaseName => ("databaseName", "database", DATABASE, NONE, false),
        };
        FieldRule { key, option, kinds, required, secret }
    }

    pub const fn key(self) -> &'static str {
        self.rule().key
    }

    pub const fn option(self) -> &'static str {
        self.rule().option
    }

    pub const fn is_secret(self) -> bool {
        self.rule().secret
    }

    /// Whether some kind of item is complete without the field, so that it can be cleared.
    pub fn is_optional(self) -> bool {
        let rule = self.rule();
        rule.kinds.iter().any(|kind| !rule.required.contains(kind))
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.key() == key)
    }

    pub fn from_option(option: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.option() == option)
    }

    /// Refuses a field that an item of this kind does not have.
    pub fn check_kind(self, kind: &str) -> Result<(), ItemEditError> {
        if self.rule().kinds.contains(&kind) {
            return Ok(());
        }
        Err(ItemEditError::invalid(format!("'{}' does not apply to {}", self.option(), kind_name(kind))))
    }

    /// An address is shown in the clear, so it must not carry a user name or password. In other
    /// scripts there are letters that look the same, so a host in them could pass for another one.
    pub fn check_address(self, raw: &str) -> Result<(), ItemEditError> {
        if !matches!(self, Self::Host | Self::Endpoint) {
            return Ok(());
        }
        let option = self.option();
        let front = before_path(raw.trim());
        // A connection string can have them anywhere, as in `jdbc:oracle:thin:user/password@host`.
        let searched = if self == Self::Host { raw } else { front };
        if searched.contains('@') || url_has_embedded_userinfo(raw) {
            return Err(ItemEditError::invalid(format!(
                "'{option}' must not contain a user name or password; they have fields of their own",
            )));
        }
        // They can hold a password too, and no connection that Keyfold makes would use them.
        if self == Self::Host && raw.contains(['?', '#', ';', '=']) {
            return Err(ItemEditError::invalid(format!("'{option}' takes an address without parameters")));
        }
        // An endpoint can also be a region, by any name. The last three are read as dots as well.
        let is_region = self == Self::Endpoint
            && !raw.contains([':', '/', '\\', '.', '\u{3002}', '\u{ff0e}', '\u{ff61}']);
        if !front.is_ascii() && !is_region {
            let region = if self == Self::Endpoint { ", or be a region name without '.', ':' or '/'" } else { "" };
            return Err(ItemEditError::invalid(format!("'{option}' must use ASCII letters in the host name{region}")));
        }
        Ok(())
    }

    /// Its stored text as an approval prompt may show it. A user name and password in an address
    /// are only hinted at, and so is the query of a host, which can hold them as well.
    fn old_address(self, text: &str) -> String {
        let lines = address_lines(text).map(|address| {
            let (prefix, authority, rest) = split_url_authority(address);
            let (user, host) = authority.rsplit_once('@').map_or(("", authority), |(_, host)| ("…@", host));
            let (path, query) = match rest.split_once(['?', '#']) {
                Some((path, _)) if self == Self::Host => (path, "?…"),
                _ => (rest, ""),
            };
            format!("{prefix}{user}{host}{path}{query}")
        });
        lines.collect::<Vec<_>>().join(", ")
    }

    /// Refuses a new value that an approval prompt could not show as it is. A prompt names a secret without
    /// its text, so nobody would see that a script is about to save what it read in place of one.
    fn check_shown(self, values: &[String]) -> Result<(), ItemEditError> {
        let option = self.option();
        if values.iter().any(|text| text.contains(REDACTED)) {
            return Err(ItemEditError::invalid(format!(
                "'{option}' contains {REDACTED}, which stands for hidden text; read the item with --reveal, \
                 or enter the text in the Keyfold app",
            )));
        }
        if self.is_secret() {
            return Ok(());
        }
        if values.iter().any(|text| text.contains(misleading)) {
            return Err(ItemEditError::invalid(format!("'{option}' must be plain text on one line")));
        }
        if values.iter().map(String::len).sum::<usize>() > MAX_SHOWN_BYTES {
            return Err(ItemEditError::invalid(format!(
                "'{option}' is too long to be shown for approval; enter it in the Keyfold app",
            )));
        }
        Ok(())
    }

    /// Whether an importer keeps this setting in a hidden extra field.
    fn hidden_in(self, kind: &str, ids: &[&str]) -> bool {
        let slot = match self {
            Self::Username => {
                return ids.iter().any(|id| id.eq_ignore_ascii_case(PRIMARY_PROTECTED_USERNAME_FIELD_ID));
            }
            Self::Port if kind == "server" => ConnectionField::ServerPort,
            Self::Port => ConnectionField::DatabasePort,
            Self::DbEngine => ConnectionField::Engine,
            Self::DatabaseName => ConnectionField::Name,
            _ => return false,
        };
        ids.iter().any(|id| RetainedFieldRole::from_field_id(id) == RetainedFieldRole::Parameter(slot))
    }
}

fn kind_name(kind: &str) -> &str {
    KINDS.iter().find(|(raw, _)| *raw == kind).map_or("this kind of item", |(_, name)| name)
}

/// A refusal for whoever typed the command. It names fields, never their contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemEditError {
    /// `invalid_request`, or `desktop_only` when only the editor in the app can do it.
    pub code: &'static str,
    pub detail: String,
}

impl ItemEditError {
    fn invalid(detail: impl Into<String>) -> Self {
        Self { code: "invalid_request", detail: detail.into() }
    }

    fn desktop_only(detail: impl Into<String>) -> Self {
        Self { code: "desktop_only", detail: detail.into() }
    }

    pub fn to_json(&self) -> JsonValue {
        obj(vec![("error", jstr(self.code)), ("detail", jstr(self.detail.as_str()))])
    }
}

/// The stored values that a request can change.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct EditableItem {
    pub title: String,
    pub domains: Vec<String>,
    pub username: String,
    pub password: String,
    pub notes: String,
    pub env_prefix: String,
    pub provider: String,
    pub endpoint: String,
    pub host: String,
    pub port: String,
    pub db_engine: String,
    pub database_name: String,
}

impl std::fmt::Debug for EditableItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EditableItem").finish_non_exhaustive()
    }
}

impl EditableItem {
    /// `None` for the only field that is a list.
    fn text(&self, field: ItemField) -> Option<&String> {
        Some(match field {
            ItemField::Domains => return None,
            ItemField::Title => &self.title,
            ItemField::Username => &self.username,
            ItemField::Password => &self.password,
            ItemField::Notes => &self.notes,
            ItemField::EnvPrefix => &self.env_prefix,
            ItemField::Provider => &self.provider,
            ItemField::Endpoint => &self.endpoint,
            ItemField::Host => &self.host,
            ItemField::Port => &self.port,
            ItemField::DbEngine => &self.db_engine,
            ItemField::DatabaseName => &self.database_name,
        })
    }

    fn text_mut(&mut self, field: ItemField) -> Option<&mut String> {
        Some(match field {
            ItemField::Domains => return None,
            ItemField::Title => &mut self.title,
            ItemField::Username => &mut self.username,
            ItemField::Password => &mut self.password,
            ItemField::Notes => &mut self.notes,
            ItemField::EnvPrefix => &mut self.env_prefix,
            ItemField::Provider => &mut self.provider,
            ItemField::Endpoint => &mut self.endpoint,
            ItemField::Host => &mut self.host,
            ItemField::Port => &mut self.port,
            ItemField::DbEngine => &mut self.db_engine,
            ItemField::DatabaseName => &mut self.database_name,
        })
    }

    fn readable(&self, field: ItemField) -> String {
        self.text(field).cloned().unwrap_or_else(|| self.domains.join(", "))
    }

    /// Every key must be present: a host that forgot one would otherwise save it as empty.
    pub fn from_json(value: &JsonValue) -> Option<Self> {
        let mut item = Self::default();
        for field in ItemField::ALL {
            match item.text_mut(field) {
                Some(text) => *text = value.get_str(field.key())?.to_string(),
                None => {
                    let list = value.get(field.key())?.as_array()?;
                    item.domains = list.iter().map(|d| d.as_str().map(String::from)).collect::<Option<_>>()?;
                }
            }
        }
        Some(item)
    }

    pub fn to_json(&self) -> JsonValue {
        obj(ItemField::ALL
            .into_iter()
            .map(|field| (field.key(), match self.text(field) {
                Some(text) => jstr(text.as_str()),
                None => JsonValue::Array(self.domains.iter().map(|d| jstr(d.as_str())).collect()),
            }))
            .collect())
    }
}

/// What a request asks for: the fields to set and the fields to clear.
#[derive(Default)]
pub struct ItemEdit {
    set: BTreeMap<ItemField, Vec<String>>,
    clear: BTreeSet<ItemField>,
}

impl std::fmt::Debug for ItemEdit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ItemEdit").finish_non_exhaustive()
    }
}

impl Drop for ItemEdit {
    fn drop(&mut self) {
        self.set.values_mut().for_each(Zeroize::zeroize);
    }
}

impl ItemEdit {
    /// Reads `{"set": {"username": "alice", "domains": ["a.example"]}, "clear": ["notes"]}`.
    /// An unknown name is refused rather than skipped, because the caller would believe that
    /// the change was made.
    pub fn from_json(request: &JsonValue) -> Result<Self, ItemEditError> {
        let unknown = |key: &str| ItemEditError::invalid(format!("Unknown field '{key}'"));
        let malformed = || ItemEditError::invalid("Malformed edit request");
        let mut edit = Self::default();
        match request.get("set") {
            None | Some(JsonValue::Null) => {}
            Some(set) => for (key, value) in set.as_object().ok_or_else(malformed)? {
                let field = ItemField::from_key(key).ok_or_else(|| unknown(key))?;
                let values = match value {
                    JsonValue::String(text) => vec![text.clone()],
                    JsonValue::Array(list) if field == ItemField::Domains =>
                        list.iter().map(|v| v.as_str().map(String::from)).collect::<Option<_>>().ok_or_else(malformed)?,
                    _ => return Err(malformed()),
                };
                edit.set.insert(field, values);
            },
        }
        match request.get("clear") {
            None | Some(JsonValue::Null) => {}
            Some(clear) => for key in clear.as_array().ok_or_else(malformed)? {
                let key = key.as_str().ok_or_else(malformed)?;
                edit.clear.insert(ItemField::from_key(key).ok_or_else(|| unknown(key))?);
            },
        }
        Ok(edit)
    }

    fn names(&self, field: ItemField) -> bool {
        self.set.contains_key(&field) || self.clear.contains(&field)
    }

    fn text(&self, field: ItemField) -> Option<&str> {
        self.set.get(&field)?.first().map(String::as_str)
    }

    fn check(&self, kind: &str, current: &EditableItem, ids: &[&str]) -> Result<(), ItemEditError> {
        if self.set.is_empty() && self.clear.is_empty() {
            return Err(ItemEditError::invalid("Name at least one field to change"));
        }
        for field in ItemField::ALL.into_iter().filter(|f| self.names(*f)) {
            let option = field.option();
            field.check_kind(kind)?;
            if self.set.contains_key(&field) && self.clear.contains(&field) {
                return Err(ItemEditError::invalid(format!("'{option}' is both set and cleared")));
            }
            if self.clear.contains(&field) && field.rule().required.contains(&kind) {
                return Err(ItemEditError::invalid(format!("'{option}' cannot be cleared: {} needs it", kind_name(kind))));
            }
            // Setting the visible field would put a setting the user chose to hide in the clear.
            if current.text(field).is_none_or(|text| text.trim().is_empty()) && field.hidden_in(kind, ids) {
                return Err(hidden(field));
            }
            let Some(values) = self.set.get(&field) else { continue };
            if values.is_empty() || values.iter().any(|text| field.is_blank(text)) {
                let remove = if field.is_optional() { "; to remove it, clear the field instead" } else { "" };
                return Err(ItemEditError::invalid(format!("'{option}' is empty{remove}")));
            }
            field.check_shown(values)?;
        }
        Ok(())
    }
}

/// An address up to its path. Web clients take any number of slashes in either direction after
/// the scheme, and read `https:/a.example` or `https:\\a.example` as `https://a.example`.
fn before_path(address: &str) -> &str {
    let mut in_front_of_host = true;
    let end = address.find(|c: char| {
        let slash = matches!(c, '/' | '\\');
        let ends = matches!(c, '?' | '#') || (slash && !in_front_of_host);
        in_front_of_host = c == ':' || (slash && in_front_of_host);
        ends
    });
    end.and_then(|end| address.get(..end)).unwrap_or(address)
}

/// Line breaks, direction marks and characters that cannot be seen could make an approval prompt
/// read differently from what is saved. These are the code points that Unicode allows a font to
/// leave out (`Default_Ignorable_Code_Point`), and a few that are blank. Emoji and some scripts
/// need the joiners U+200C and U+200D and the variation selectors.
fn misleading(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e00ff}' | '\u{e01f0}'..='\u{e0fff}')
}

fn hidden(field: ItemField) -> ItemEditError {
    ItemEditError::desktop_only(format!(
        "This item keeps its '{}' in a hidden field; change it in the Keyfold app", field.option(),
    ))
}

/// One field the request names, or one that has to change with it.
#[derive(Clone, PartialEq, Eq)]
pub struct FieldChange {
    pub field: ItemField,
    /// What the field showed and will show. Always empty for a secret.
    pub before: String,
    pub after: String,
    pub cleared: bool,
    /// Whether saving changes the item. Tell only someone who may know what is stored.
    pub differs: bool,
}

impl std::fmt::Debug for FieldChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FieldChange").field("field", &self.field).finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct ItemEditPlan {
    pub item: EditableItem,
    pub changes: Vec<FieldChange>,
}

impl ItemEditPlan {
    /// The changes to show when asking for approval. A secret is listed even when it equals the
    /// stored one: leaving it out would confirm a guess before anyone has agreed to anything.
    pub fn to_approve(&self) -> Vec<&FieldChange> {
        let mut shown: Vec<_> = self.changes.iter().filter(|c| c.differs || (c.field.is_secret() && !c.cleared)).collect();
        shown.sort_by_key(|c| c.place_in_prompt());
        shown
    }

    pub fn differs(&self) -> bool {
        self.changes.iter().any(|c| c.differs)
    }

    /// `changes` are for the approval prompt, `changed` names what saving alters.
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("item", self.item.to_json()),
            ("changes", JsonValue::Array(self.to_approve().into_iter().map(FieldChange::to_json).collect())),
            ("changed", JsonValue::Array(
                self.changes.iter().filter(|c| c.differs).map(|c| jstr(c.field.key())).collect(),
            )),
        ])
    }
}

impl FieldChange {
    /// Where a credential is used comes first, so that no other text can push it out of sight.
    fn place_in_prompt(&self) -> bool {
        !self.field.is_destination()
    }

    /// For the approval prompt: the new value in full, the old one shortened if need be.
    pub fn to_json(&self) -> JsonValue {
        let mut old = self.before.chars();
        let mut before: String = old.by_ref().take(MAX_BEFORE_CHARS)
            .map(|c| if misleading(c) { ' ' } else { c }).collect();
        if old.next().is_some() {
            before.push('…');
        }
        obj(vec![
            ("field", jstr(self.field.key())),
            ("before", jstr(before)),
            ("after", jstr(self.after.as_str())),
            ("secret", JsonValue::Bool(self.field.is_secret())),
            ("cleared", JsonValue::Bool(self.cleared)),
        ])
    }
}

/// Applies `edit` to an item of `kind`. `field_ids` are the IDs of its extra fields, without
/// their contents, to recognize settings that are kept hidden.
pub fn plan_item_edit(
    kind: &str,
    current: &EditableItem,
    field_ids: &[&str],
    edit: &ItemEdit,
) -> Result<ItemEditPlan, ItemEditError> {
    edit.check(kind, current, field_ids)?;
    let mut item = current.clone();
    let mut changes = Vec::new();
    for field in ItemField::ALL.into_iter().filter(|f| !ItemField::ADDRESS.contains(f) && edit.names(*f)) {
        let value = edit.text(field).unwrap_or_default();
        field.check_address(value)?;
        match item.text_mut(field) {
            Some(text) => {
                text.zeroize();
                text.push_str(if field == ItemField::Password { value } else { value.trim() });
            }
            None => {
                item.domains = saved_sites(edit.set.get(&field).map(Vec::as_slice).unwrap_or_default())?;
            }
        }
        let shown = |item: &EditableItem| match field {
            _ if field.is_secret() => String::new(),
            ItemField::Endpoint => field.old_address(&item.endpoint),
            _ => item.readable(field),
        };
        changes.push(FieldChange {
            field,
            before: shown(current),
            after: shown(&item),
            cleared: edit.clear.contains(&field),
            differs: current.text(field) != item.text(field) || (field == ItemField::Domains && current.domains != item.domains),
        });
    }
    edit_address(&mut item, kind, field_ids, edit, &mut changes)?;
    Ok(ItemEditPlan { item, changes })
}

/// The sites as they are saved: of `https://github.com@evil.example/` that is `evil.example`.
fn saved_sites(list: &[String]) -> Result<Vec<String>, ItemEditError> {
    crate::domain::normalize_domains(list).ok()
        .filter(|domains| list.is_empty() || !domains.is_empty())
        .ok_or_else(|| ItemEditError::invalid(format!(
            "'{}' must be a domain name or web address such as github.com", ItemField::Domains.option(),
        )))
}

/// What to show when asking for approval of a new item. `request` is a `save_item` request as the
/// command line sends it. Anything that would be saved without being shown is refused.
pub fn describe_new_item(request: &JsonValue) -> Result<Vec<FieldChange>, ItemEditError> {
    let malformed = || ItemEditError::invalid("Malformed request");
    let text = |value: &JsonValue| value.as_str().map(String::from).ok_or_else(malformed);
    let kind = request.get_str("itemKind").filter(|kind| EVERY.contains(kind)).ok_or_else(malformed)?;
    let mut new = ItemEdit::default();
    for field in ItemField::ALL.into_iter().filter(|f| !f.is_setting()) {
        let values = match (field, request.get("domains").and_then(JsonValue::as_array)) {
            (ItemField::Domains, Some(sites)) if !sites.is_empty() => sites.iter().map(text).collect::<Result<_, _>>()?,
            (ItemField::Domains, _) => request.get("domain").map(text).transpose()?.into_iter().collect(),
            _ => request.get(field.key()).map(text).transpose()?.into_iter().collect(),
        };
        new.set.insert(field, values);
    }
    if let Some(settings) = request.get("devMeta") {
        for (key, value) in settings.as_object().ok_or_else(malformed)? {
            let field = ItemField::from_key(key).filter(|f| f.is_setting())
                .ok_or_else(|| ItemEditError::invalid(format!("Unknown field '{key}'")))?;
            new.set.insert(field, vec![text(value)?]);
        }
    }

    let mut changes = Vec::new();
    for (&field, values) in &mut new.set {
        values.retain(|value| !field.is_blank(value));
        if values.is_empty() {
            continue;
        }
        // The app would keep a field that does not belong to the kind out of sight.
        field.check_kind(kind)?;
        field.check_shown(values)?;
        values.iter().try_for_each(|value| field.check_address(value))?;
        if field == ItemField::Domains {
            *values = saved_sites(values)?;
        }
        let after = if field.is_secret() { String::new() } else { values.join(", ") };
        changes.push(FieldChange { field, before: String::new(), after, cleared: false, differs: true });
    }
    changes.sort_by_key(FieldChange::place_in_prompt);
    Ok(changes)
}

/// An address by the parts that the app shows, however it is stored: the host field can hold a
/// port of its own, a transport or a whole connection string.
struct ShownAddress {
    /// With the transport in front if the engine alone does not imply it (`rediss://cache`).
    host: String,
    port: String,
    /// As in the detail view, which also shows a stored port that is not a number.
    port_text: String,
    default_port: String,
    engine: String,
    name: String,
}

impl ShownAddress {
    fn of(item: &EditableItem, kind: &str, editor: &EndpointEditor) -> Self {
        if kind == "server" {
            let ep = resolve_dev_endpoint(&item.host, &item.port);
            return Self {
                port_text: ep.display_port(&item.port).to_string(),
                host: ep.uri_host,
                port: ep.port,
                default_port: "22".into(),
                engine: String::new(),
                name: String::new(),
            };
        }
        let db = editor.display_database(DatabaseFields {
            host: &item.host, port: &item.port, db_engine: &item.db_engine, database_name: &item.database_name,
        });
        let ep = db.endpoint(&item.host, &item.port);
        Self {
            host: if ep.uri_host.is_empty() { String::new() } else { format!("{}{}", db.host_prefix(), ep.uri_host) },
            port_text: ep.display_port(&item.port).to_string(),
            port: ep.port,
            default_port: db.default_port.to_string(),
            engine: db.db_engine,
            name: db.database_name,
        }
    }

    fn part(&self, field: ItemField) -> &str {
        match field {
            ItemField::Host => &self.host,
            ItemField::Port => &self.port_text,
            ItemField::DbEngine => &self.engine,
            ItemField::DatabaseName => &self.name,
            _ => "",
        }
    }

    fn effective_port(&self) -> &str {
        if self.port_text.is_empty() { &self.default_port } else { &self.port_text }
    }
}

/// Reads the text given for a host: a name or address, optionally with a port. The other parts
/// have options of their own, so nothing is taken from here without being named.
fn given_host(raw: &str) -> Result<(String, Option<&str>), ItemEditError> {
    let raw = raw.trim();
    if raw.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok((format!("[{raw}]"), None));
    }
    ItemField::Host.check_address(raw)?;
    if raw.contains(['/', '?', '#', '@', '\\']) || raw.contains(char::is_whitespace) {
        return Err(ItemEditError::invalid("'host' takes a host name or address, optionally with a port, and nothing else"));
    }
    Ok(match raw.rsplit_once(':') {
        // Each host of a list has its own port.
        Some((host, port)) if !raw.contains(',') && (host.ends_with(']') || !host.contains(':')) =>
            (host.to_string(), Some(port)),
        _ => (raw.to_string(), None),
    })
}

/// Whether the stored text of a host says more than the parts that the app shows, so that it would
/// be lost without notice. The app keeps the transport of a database, and its path is the name.
fn says_more(kind: &str, host: &str) -> bool {
    address_lines(host).count() > 1
        || url_has_embedded_userinfo(host)
        || url_has_query_or_fragment(host)
        || (kind == "server" && !represented_by_ssh(host.trim()))
}

/// Puts the named parts into the address the app shows and reads it back with the rules of the
/// address editor. The result must show what was asked for and leave the other parts alone.
fn edit_address(
    item: &mut EditableItem,
    kind: &str,
    ids: &[&str],
    edit: &ItemEdit,
    changes: &mut Vec<FieldChange>,
) -> Result<(), ItemEditError> {
    if !ItemField::ADDRESS.into_iter().any(|f| edit.names(f)) {
        return Ok(());
    }
    let editor = EndpointEditor::from_field_ids(ids.iter().copied());
    let before = ShownAddress::of(item, kind, &editor);
    let transport = split_url_authority(&before.host).0;
    let (host, inline_port) = match edit.text(ItemField::Host) {
        Some(raw) => {
            let (host, port) = given_host(raw)?;
            (format!("{transport}{host}"), port)
        }
        None if before.host.is_empty() =>
            return Err(ItemEditError::invalid("This item has no host yet; set 'host' as well")),
        None if says_more(kind, &item.host) =>
            return Err(ItemEditError::desktop_only(
                "The saved address has parts that would be lost; set 'host' as well, or change it in the Keyfold app",
            )),
        None => (before.host.clone(), None),
    };
    if inline_port.is_some() {
        if edit.names(ItemField::Port) {
            return Err(ItemEditError::invalid("The port is given both in 'host' and in 'port'"));
        }
        if item.port.trim().is_empty() && ItemField::Port.hidden_in(kind, ids) {
            return Err(hidden(ItemField::Port));
        }
    }
    let named = |field: ItemField| edit.names(field) || (field == ItemField::Port && inline_port.is_some());
    let port = match inline_port.or_else(|| edit.text(ItemField::Port)) {
        Some(raw) => parse_strict_port(raw.trim())
            .ok_or_else(|| ItemEditError::invalid("'port' must be a number from 1 to 65535"))?,
        None if named(ItemField::Port) => String::new(),
        None => before.port.clone(),
    };
    let engine = edit.text(ItemField::DbEngine).unwrap_or_default().trim();
    let name = match edit.text(ItemField::DatabaseName) {
        Some(name) => name,
        None if named(ItemField::DatabaseName) => "",
        None => &before.name,
    };

    let mut address = host;
    if !port.is_empty() {
        address.push(':');
        address.push_str(&port);
    }
    if !name.is_empty() {
        address.push('/');
        address.push_str(&percent_encode_uri_component(name));
    }
    // A named part replaces the stored one, so the stored one must not come back as a default.
    let stored = |field: ItemField| if named(field) { "" } else { item.text(field).map_or("", String::as_str) };
    let mut edited = item.clone();
    let parsed = if kind == "server" {
        editor.parse_server_address(&item.host, stored(ItemField::Port), &address).map(|parsed| {
            edited.host = parsed.host;
            edited.port = parsed.port;
        })
    } else {
        let previous = DatabaseFields {
            host: item.host.as_str(),
            port: stored(ItemField::Port),
            db_engine: stored(ItemField::DbEngine),
            database_name: stored(ItemField::DatabaseName),
        };
        editor.parse_database_address(previous, &address, engine, "").map(|parsed| {
            edited.host = parsed.fields.host;
            edited.port = parsed.fields.port;
            edited.db_engine = parsed.fields.db_engine;
            edited.database_name = parsed.fields.database_name;
        })
    };
    if parsed.is_none() {
        return Err(if named(ItemField::Host) {
            ItemEditError::invalid("'host' is not a valid host name or address")
        } else {
            ItemEditError::desktop_only("This address can only be changed in the Keyfold app")
        });
    }

    let whole = says_more(kind, &item.host).then(|| ItemField::Host.old_address(&item.host));
    let after = ShownAddress::of(&edited, kind, &editor);
    for field in ItemField::ADDRESS {
        let old = whole.as_deref().filter(|_| field == ItemField::Host).unwrap_or(before.part(field));
        let new = after.part(field);
        let as_asked = match field {
            _ if !named(field) => old.is_empty() || old == new,
            ItemField::Host => split_url_authority(new).0 == transport && !new.is_empty(),
            ItemField::Port if port.is_empty() => after.port.is_empty() || after.port == after.default_port,
            ItemField::Port => new == port,
            ItemField::DbEngine => new == engine,
            _ => new == name,
        };
        if !as_asked {
            return Err(ItemEditError::desktop_only(if named(field) {
                format!("'{}' cannot be changed on its own for this address; change it in the Keyfold app", field.option())
            } else {
                format!("This would also change '{}'; set it as well, or change the address in the Keyfold app", field.option())
            }));
        }
        // The usual port also takes effect without being stored.
        let differs = old != new && (field != ItemField::Port || before.effective_port() != after.effective_port());
        if named(field) || differs {
            changes.push(FieldChange {
                field, before: old.to_string(), after: new.to_string(), cleared: edit.clear.contains(&field), differs,
            });
        }
    }
    *item = edited;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use crate::json::parse_json;

    const HIDDEN_USER: &str = PRIMARY_PROTECTED_USERNAME_FIELD_ID;
    const HIDDEN_SERVER_PORT: &str = "6b667572-6c12-4000-8000-000000000001";
    const HIDDEN_PORT: &str = "6b667572-6c13-4000-8000-000000000001";
    const HIDDEN_ENGINE: &str = "6b667572-6c14-4000-8000-000000000001";
    const HIDDEN_NAME: &str = "6b667572-6c15-4000-8000-000000000001";

    fn edit(request: &str) -> Result<ItemEdit, ItemEditError> {
        ItemEdit::from_json(&parse_json(request).unwrap())
    }

    fn plan(kind: &str, item: &EditableItem, ids: &[&str], request: &str) -> Result<ItemEditPlan, ItemEditError> {
        plan_item_edit(kind, item, ids, &edit(request)?)
    }

    fn changed(plan: &ItemEditPlan) -> Vec<ItemField> {
        plan.changes.iter().filter(|c| c.differs).map(|c| c.field).collect()
    }

    fn address(host: &str, port: &str, engine: &str, name: &str) -> EditableItem {
        let mut item = EditableItem::default();
        item.title = "Address".into();
        item.host = host.into();
        item.port = port.into();
        item.db_engine = engine.into();
        item.database_name = name.into();
        item
    }

    fn sample(kind: &str) -> EditableItem {
        let mut item = match kind {
            "server" => address("old.example", "2222", "", ""),
            "database" => address("old.example", "6432", "PostgreSQL", "Old Data"),
            _ => EditableItem::default(),
        };
        item.title = "Old".into();
        item.notes = "old note".into();
        if kind != "secureNote" {
            item.username = "old-user".into();
            item.password = "old-pw".into();
        }
        if SITES.contains(&kind) {
            item.domains = vec!["old.example".into(), "other.example".into()];
        }
        if kind == "apiCredential" {
            item.env_prefix = "OLD".into();
            item.provider = "Old Cloud".into();
            item.endpoint = "https://old.example/v1".into();
        }
        item
    }

    /// A new value as given on the command line, and as saved.
    fn new_value(field: ItemField) -> (&'static str, &'static str) {
        match field {
            ItemField::Title => (" New ", "New"),
            ItemField::Domains => ("https://New.example/login", "new.example"),
            ItemField::Username => (" new-user", "new-user"),
            ItemField::Password => (" new pw ", " new pw "),
            ItemField::Notes => ("line one\\nline two\\n", "line one\nline two"),
            ItemField::EnvPrefix => ("NEW", "NEW"),
            ItemField::Provider => ("New Cloud", "New Cloud"),
            ItemField::Endpoint => ("https://new.example/v2?region=a@b", "https://new.example/v2?region=a@b"),
            ItemField::Host => ("New.example", "new.example"),
            ItemField::Port => ("07000", "7000"),
            ItemField::DbEngine => ("MySQL 8", "MySQL 8"),
            ItemField::DatabaseName => ("New/Data 100%", "New/Data 100%"),
        }
    }

    #[test]
    fn every_field_changes_alone_in_every_kind_that_has_it() {
        for (kind, _) in KINDS {
            let before = sample(kind);
            for field in ItemField::ALL {
                assert_eq!(ItemField::from_key(field.key()), Some(field));
                assert_eq!(ItemField::from_option(field.option()), Some(field));
                let label = format!("{kind}: {}", field.option());
                let applies = field.rule().kinds.contains(&kind);
                let (given, saved) = new_value(field);
                let set = plan(kind, &before, &[], &format!(r#"{{"set":{{"{}":"{given}"}}}}"#, field.key()));
                let clear = plan(kind, &before, &[], &format!(r#"{{"clear":["{}"]}}"#, field.key()));
                if !applies {
                    for refused in [set, clear] {
                        assert_eq!(refused.unwrap_err().code, "invalid_request", "{label}");
                    }
                    continue;
                }
                let required = field.rule().required.contains(&kind);
                let set = set.unwrap_or_else(|e| panic!("{label}: {}", e.detail));
                assert_eq!(set.item.readable(field), saved, "{label}");
                let mut results = vec![set];
                if required {
                    assert_eq!(clear.unwrap_err().code, "invalid_request", "{label}");
                } else {
                    let clear = clear.unwrap_or_else(|e| panic!("{label}: {}", e.detail));
                    // A server or a known engine falls back to its usual port.
                    let empty = match (field, kind) {
                        (ItemField::Port, "server") => "22",
                        (ItemField::Port, _) => "5432",
                        _ => "",
                    };
                    assert_eq!(clear.item.readable(field), empty, "{label}");
                    assert!(clear.changes[0].cleared, "{label}");
                    results.push(clear);
                }
                for result in results {
                    assert_eq!(changed(&result), [field], "{label}");
                    for other in ItemField::ALL.into_iter().filter(|f| *f != field) {
                        assert_eq!(result.item.readable(other), before.readable(other), "{label} touched {}", other.key());
                    }
                }
            }
        }
    }

    #[test]
    fn several_fields_change_together_and_unnamed_ones_stay() {
        let before = sample("database");
        let result = plan("database", &before, &[], r#"{
            "set": {"host": "new.example:3307", "dbEngine": "MySQL", "databaseName": "app", "username": "root"},
            "clear": ["notes"]
        }"#).unwrap();
        assert_eq!(changed(&result), [
            ItemField::Username, ItemField::Notes, ItemField::Host, ItemField::Port, ItemField::DbEngine, ItemField::DatabaseName,
        ]);
        let item = &result.item;
        assert_eq!([&item.host, &item.port, &item.db_engine, &item.database_name], ["new.example", "3307", "MySQL", "app"]);
        assert_eq!((item.username.as_str(), item.notes.as_str()), ("root", ""));
        assert_eq!((item.title.as_str(), item.password.as_str()), ("Old", "old-pw"));
    }

    #[test]
    fn an_address_keeps_its_other_parts_however_it_is_stored() {
        // Stored host, port, engine and name, the request, then the same four after saving.
        #[rustfmt::skip]
        let cases = [
            ("database", ["old.example:6432/Old", "", "PostgreSQL", ""], r#"{"set":{"port":"7000"}}"#, ["old.example", "7000", "PostgreSQL", "Old"]),
            ("database", ["postgresql://old.example:6432/Old%20Data", "", "", ""], r#"{"set":{"host":"new.example"}}"#, ["new.example", "6432", "PostgreSQL", "Old Data"]),
            ("database", ["rediss://old.example", "6380", "Redis", "2"], r#"{"set":{"host":"new.example"}}"#, ["rediss://new.example", "6380", "Redis", "2"]),
            ("database", ["mongodb+srv://old.example", "", "MongoDB", "app"], r#"{"set":{"host":"new.example"}}"#, ["mongodb+srv://new.example", "", "MongoDB", "app"]),
            ("database", ["postgresql://a.example:5432,b.example:5433", "", "PostgreSQL", "app"], r#"{"set":{"databaseName":"new"}}"#, ["postgresql://a.example:5432,b.example:5433", "", "PostgreSQL", "new"]),
            ("database", ["postgresql://a.example:5432,b.example:5433", "", "PostgreSQL", "app"], r#"{"set":{"host":"c.example:1,d.example:2"}}"#, ["postgresql://c.example:1,d.example:2", "", "PostgreSQL", "app"]),
            // Only a new host replaces text that the address line does not show.
            ("database", ["postgresql://old.example/app?sslmode=require", "", "", ""], r#"{"set":{"host":"new.example"}}"#, ["new.example", "5432", "PostgreSQL", "app"]),
            ("server", ["a.example\nb.example", "2222", "", ""], r#"{"set":{"host":"new.example"}}"#, ["new.example", "2222", "", ""]),
            ("server", ["old.example:2222", "", "", ""], r#"{"set":{"host":"new.example"}}"#, ["new.example", "2222", "", ""]),
            ("server", ["old.example", "", "", ""], r#"{"set":{"host":"fe80::1","port":"2222"}}"#, ["fe80::1", "2222", "", ""]),
            ("server", ["old.example", "", "", ""], r#"{"set":{"host":"[fe80::1]:2222"}}"#, ["fe80::1", "2222", "", ""]),
            ("server", ["fe80::1", "22", "", ""], r#"{"set":{"port":"2222"}}"#, ["fe80::1", "2222", "", ""]),
            ("server", ["old.example", "22", "", ""], r#"{"set":{"host":"prod_box"}}"#, ["prod_box", "22", "", ""]),
            ("server", ["", "2222", "", ""], r#"{"set":{"host":"new.example"}}"#, ["new.example", "2222", "", ""]),
            ("database", ["", "6432", "", "app"], r#"{"set":{"host":"new.example"}}"#, ["new.example", "6432", "", "app"]),
            // A stored port that is not a number stays until it is replaced.
            ("server", ["old.example", "22a", "", ""], r#"{"set":{"host":"new.example"}}"#, ["new.example", "22a", "", ""]),
            ("server", ["old.example", "22a", "", ""], r#"{"set":{"port":"22"}}"#, ["old.example", "22", "", ""]),
            // The host names another engine than the item. The visible settings win, as in the app.
            ("database", ["mysql://old.example:3306/app", "", "PostgreSQL", ""], r#"{"set":{"port":"5433"}}"#, ["old.example", "5433", "PostgreSQL", ""]),
            ("database", ["data", "", "PostgreSQL", ""], r#"{"set":{"port":"5433"}}"#, ["data", "5433", "PostgreSQL", ""]),
        ];
        for (kind, [host, port, engine, name], request, expected) in cases {
            let label = format!("{host} {port} {request}");
            let result = plan(kind, &address(host, port, engine, name), &[], request).unwrap_or_else(|e| panic!("{label}: {}", e.detail));
            let item = &result.item;
            assert_eq!([&item.host, &item.port, &item.db_engine, &item.database_name], expected, "{label}");
            let asked = edit(request).unwrap();
            for field in changed(&result) {
                assert!(asked.names(field) || request.contains("]:"), "{label} also reports {}", field.key());
            }
        }
    }

    #[test]
    fn parts_that_follow_from_the_request_are_reported() {
        // No port was stored, so the usual one of the new engine takes effect.
        let result = plan("database", &address("db.example", "", "PostgreSQL", ""), &[], r#"{"set":{"dbEngine":"MySQL"}}"#).unwrap();
        assert_eq!(changed(&result), [ItemField::Port, ItemField::DbEngine]);
        assert_eq!(result.item.port, "3306");
        // A well-known port says which engine it is when nothing else does.
        let result = plan("database", &address("db.example", "", "", ""), &[], r#"{"set":{"port":"3306"}}"#).unwrap();
        assert_eq!(changed(&result), [ItemField::Port, ItemField::DbEngine]);
        assert_eq!(result.item.db_engine, "MySQL");
        // Without the engine there is no usual port, but none was stored either.
        for request in [r#"{"clear":["dbEngine"]}"#, r#"{"set":{"dbEngine":"Other"}}"#] {
            let result = plan("database", &address("db.example", "", "PostgreSQL", ""), &[], request).unwrap();
            assert_eq!(result.changes.iter().map(|c| c.field).collect::<Vec<_>>(), [ItemField::DbEngine]);
        }
    }

    #[test]
    fn an_address_that_is_replaced_is_shown_with_all_that_is_lost() {
        let old = "postgresql://dba:SECRET@a.example/x\npostgresql://b.example/y?password=SECRET";
        #[rustfmt::skip]
        let cases = [
            ("server", "old.example:2222", "old.example"),
            ("server", "ssh://old.example/", "old.example"),
            ("server", "a.example\nb.example", "a.example, b.example"),
            ("server", "sftp://old.example/srv", "sftp://old.example/srv"),
            ("server", "root:SECRET@old.example", "…@old.example"),
            ("database", "postgresql://old.example:6432/app", "old.example"),
            ("database", "postgresql://old.example/app?password=SECRET", "postgresql://old.example/app?…"),
            ("database", old, "postgresql://…@a.example/x, postgresql://b.example/y?…"),
        ];
        for (kind, stored, before) in cases {
            let result = plan(kind, &address(stored, "", "", ""), &[], r#"{"set":{"host":"new.example"}}"#).unwrap();
            let host = result.to_approve()[0];
            assert_eq!((host.field, host.before.as_str(), host.after.as_str()), (ItemField::Host, before, "new.example"));
        }
        // Naming the part that is shown removes the others, which is a change as well.
        let result = plan("server", &address("a.example\nb.example", "22", "", ""), &[], r#"{"set":{"host":"a.example"}}"#).unwrap();
        assert_eq!((changed(&result), result.item.host.as_str()), (vec![ItemField::Host], "a.example"));

        let mut api = sample("apiCredential");
        api.endpoint = "https://alice:SECRET@api.example/v1?region=eu".into();
        let result = plan("apiCredential", &api, &[], r#"{"set":{"endpoint":"https://api.example/v1"}}"#).unwrap();
        assert_eq!(result.changes[0].before, "https://…@api.example/v1?region=eu");
    }

    #[test]
    fn an_address_that_cannot_change_in_part_is_refused() {
        #[rustfmt::skip]
        let cases = [
            ("database", ["mongodb+srv://old.example", "", "MongoDB", "app"], r#"{"set":{"port":"27018"}}"#, "desktop_only"),
            ("database", ["mongodb+srv://old.example", "", "MongoDB", "app"], r#"{"set":{"dbEngine":"MySQL"}}"#, "desktop_only"),
            ("database", ["postgresql://a.example,b.example", "", "", ""], r#"{"set":{"port":"5433"}}"#, "desktop_only"),
            ("database", ["postgresql://old.example/app?sslmode=require", "", "", ""], r#"{"set":{"port":"5433"}}"#, "desktop_only"),
            ("database", ["mssql://old.example", "1433", "", ""], r#"{"set":{"dbEngine":"SQL Server"}}"#, "desktop_only"),
            ("server", ["a.example\nb.example", "22", "", ""], r#"{"set":{"port":"2222"}}"#, "desktop_only"),
            ("server", ["root@old.example", "22", "", ""], r#"{"set":{"port":"2222"}}"#, "desktop_only"),
            ("server", ["sftp://old.example", "22", "", ""], r#"{"set":{"port":"2222"}}"#, "desktop_only"),
            ("server", ["old.example/srv", "22", "", ""], r#"{"set":{"port":"2222"}}"#, "desktop_only"),
            ("server", ["not a host", "22", "", ""], r#"{"set":{"port":"2222"}}"#, "desktop_only"),
            ("server", ["", "", "", ""], r#"{"set":{"port":"2222"}}"#, "invalid_request"),
            ("database", ["", "", "", ""], r#"{"set":{"dbEngine":"MySQL"}}"#, "invalid_request"),
        ];
        for (kind, [host, port, engine, name], request, code) in cases {
            let error = plan(kind, &address(host, port, engine, name), &[], request).unwrap_err();
            assert_eq!(error.code, code, "{host}: {}", error.detail);
        }
    }

    #[test]
    fn a_hidden_setting_never_becomes_visible() {
        let hidden = [HIDDEN_PORT, HIDDEN_ENGINE, HIDDEN_NAME, HIDDEN_USER];
        let database = address("old.example", "", "", "");
        for request in [
            r#"{"set":{"port":"7000"}}"#, r#"{"set":{"dbEngine":"MySQL"}}"#, r#"{"set":{"databaseName":"app"}}"#,
            r#"{"set":{"username":"root"}}"#, r#"{"set":{"host":"new.example:7000"}}"#, r#"{"clear":["port"]}"#,
        ] {
            assert_eq!(plan("database", &database, &hidden, request).unwrap_err().code, "desktop_only", "{request}");
        }
        let moved = plan("database", &database, &hidden, r#"{"set":{"host":"new.example"}}"#).unwrap();
        assert_eq!(changed(&moved), [ItemField::Host]);
        assert_eq!([&moved.item.port, &moved.item.db_engine, &moved.item.database_name], ["", "", ""]);

        let server = address("old.example", "", "", "");
        assert_eq!(plan("server", &server, &[HIDDEN_SERVER_PORT], r#"{"set":{"port":"2222"}}"#).unwrap_err().code, "desktop_only");
        let moved = plan("server", &server, &[HIDDEN_SERVER_PORT], r#"{"set":{"host":"new.example"}}"#).unwrap();
        assert_eq!((moved.item.host.as_str(), moved.item.port.as_str()), ("new.example", ""));

        // A visible user name beside the hidden one is an ordinary field.
        let login = sample("login");
        assert!(plan("login", &login, &[HIDDEN_USER], r#"{"set":{"username":"root"}}"#).is_ok());
    }

    #[test]
    fn unusable_values_are_refused_without_repeating_them() {
        let cases = [
            ("login", r#"{}"#), ("login", r#"{"set":{}}"#), ("login", r#"{"set":{"colour":"x"}}"#),
            ("login", r#"{"clear":["colour"]}"#), ("login", r#"{"set":[]}"#), ("login", r#"{"clear":{}}"#),
            ("login", r#"{"set":{"title":7}}"#), ("login", r#"{"set":{"title":["SECRET-VALUE"]}}"#),
            ("login", r#"{"set":{"title":"  "}}"#), ("login", r#"{"set":{"password":""}}"#),
            ("login", r#"{"set":{"domains":[]}}"#), ("login", r#"{"set":{"domains":["a.example",""]}}"#),
            ("login", r#"{"set":{"domains":"SECRET VALUE"}}"#), ("login", r#"{"set":{"domains":","}}"#),
            ("login", r#"{"set":{"username":"SECRET-VALUE"},"clear":["username"]}"#),
            ("login", r#"{"set":{"title":"SECRET-VALUE\n[approved]"}}"#),
            ("login", r#"{"set":{"username":"SECRET-VALUE\u202e"}}"#),
            ("login", r#"{"set":{"username":"SECRET-VALUE\u2028[approved]"}}"#),
            ("login", r#"{"set":{"title":"SECRET-VALUE\u200f"}}"#),
            ("login", r#"{"set":{"title":"SECRET\u200b-VALUE"}}"#),
            ("login", r#"{"set":{"title":"SECRET\u3164-VALUE"}}"#),
            ("login", r#"{"set":{"title":"SECRET-VALUE\udb40\udc41"}}"#),
            ("apiCredential", r#"{"set":{"endpoint":"https://alice:SECRET-VALUE@api.example"}}"#),
            ("database", r#"{"set":{"host":"postgresql://alice:SECRET-VALUE@db.example/app"}}"#),
            ("database", r#"{"set":{"host":"SECRET-VALUE@db.example"}}"#),
            ("database", r#"{"set":{"host":"postgresql://db.example"}}"#),
            ("database", r#"{"set":{"host":"db.example/SECRET-VALUE"}}"#),
            // A Cyrillic letter in place of the Latin one that looks the same.
            ("database", r#"{"set":{"host":"SECRET-V\u0430LUE.example"}}"#),
            ("apiCredential", r#"{"set":{"endpoint":"https://SECRET-V\u0430LUE.example/v1"}}"#),
            ("apiCredential", r#"{"set":{"endpoint":"SECRET-V\u0430LUE.example/v1"}}"#),
            // Web clients read these like an address with two slashes and with ordinary dots.
            ("apiCredential", r#"{"set":{"endpoint":"https:/alice:SECRET-VALUE@api.example/v1"}}"#),
            ("apiCredential", r#"{"set":{"endpoint":"https:///alice:SECRET-VALUE@api.example"}}"#),
            ("apiCredential", r#"{"set":{"endpoint":"https:\\/alice:SECRET-VALUE@api.example"}}"#),
            ("apiCredential", r#"{"set":{"endpoint":"https:/SECRET-V\u0430LUE.example"}}"#),
            ("apiCredential", r#"{"set":{"endpoint":"https:///SECRET-V\u0430LUE.example"}}"#),
            ("apiCredential", r#"{"set":{"endpoint":"SECRET-V\u0430LUE\u3002example"}}"#),
            ("apiCredential", r#"{"set":{"endpoint":"SECRET-V\u0430LUE:443"}}"#),
            ("apiCredential", r#"{"set":{"endpoint":"SECRET-V\u0430LUE/v1"}}"#),
            ("database", r#"{"set":{"host":"a.example,b.example"}}"#),
            ("database", r#"{"set":{"host":"db.example:7000","port":"7000"}}"#),
            ("server", r#"{"set":{"host":"-oProxyCommand=SECRET-VALUE"}}"#),
            ("server", r#"{"set":{"port":"0"}}"#), ("server", r#"{"set":{"port":"65536"}}"#),
            ("server", r#"{"set":{"port":"SECRET-VALUE"}}"#), ("server", r#"{"set":{"host":"h.example:"}}"#),
        ];
        for (kind, request) in cases {
            let error = plan(kind, &sample(kind), &[], request).unwrap_err();
            assert_eq!(error.code, "invalid_request", "{request}");
            assert!(!error.detail.contains("SECRET"), "{}", error.detail);
        }
    }

    #[test]
    fn what_stands_for_hidden_text_is_never_saved() {
        for field in ItemField::ALL {
            let kind = field.rule().kinds[0];
            for text in ["[REDACTED]", "[REDACTED]\\nmore", "more [REDACTED]"] {
                let edited = plan(kind, &sample(kind), &[], &format!(r#"{{"set":{{"{}":"{text}"}}}}"#, field.key()));
                let value = format!(r#""{}":"{text}""#, if field == ItemField::Domains { "domain" } else { field.key() });
                let value = if field.is_setting() { format!(r#""devMeta":{{{value}}}"#) } else { value };
                let created = describe_new_item(&parse_json(&format!(r#"{{"itemKind":"{kind}",{value}}}"#)).unwrap());
                for error in [edited.unwrap_err(), created.unwrap_err()] {
                    assert!(error.code == "invalid_request" && error.detail.contains("--reveal"), "{text}: {}", error.detail);
                }
            }
        }
    }

    #[test]
    fn text_in_any_script_is_accepted_where_it_cannot_mislead() {
        for (field, value) in [
            (ItemField::Title, "\u{1f469}\u{200d}\u{1f4bb} \u{5f00}\u{53d1}"), (ItemField::Title, "\u{2764}\u{fe0f}"),
            (ItemField::Endpoint, "\u{534e}\u{4e1c} 1"), (ItemField::Endpoint, "https://api.example/\u{534e}\u{4e1c}"),
            (ItemField::Endpoint, "http://[::1]:11434/v1"), (ItemField::Endpoint, "localhost:11434/@v1"),
        ] {
            let result = plan("apiCredential", &sample("apiCredential"), &[], &format!(r#"{{"set":{{"{}":"{value}"}}}}"#, field.key()));
            assert_eq!(result.unwrap().item.readable(field), value);
        }
    }

    #[test]
    fn a_value_that_is_shown_for_approval_can_be_read_at_a_glance() {
        let login = sample("login");
        let set = |field: ItemField, value: &str| plan("login", &login, &[], &format!(r#"{{"set":{{"{}":"{value}"}}}}"#, field.key()));
        let long = "x".repeat(MAX_SHOWN_BYTES + 1);
        let too_long = |option: &str| format!("'{option}' is too long to be shown for approval; enter it in the Keyfold app");
        assert_eq!(set(ItemField::Title, &long).unwrap_err().detail, too_long("title"));
        assert!(set(ItemField::Title, &long[1..]).is_ok());
        assert!(set(ItemField::Notes, &long).is_ok() && set(ItemField::Password, &long).is_ok());
        let domains: Vec<String> = (0..MAX_SHOWN_BYTES / 8).map(|n| format!(r#""s{n:04}.example""#)).collect();
        let error = plan("login", &login, &[], &format!(r#"{{"set":{{"domains":[{}]}}}}"#, domains.join(","))).unwrap_err();
        assert_eq!(error.detail, too_long("domain"));

        // Where the credential is used comes first, and a long old value does not hide the new one.
        let mut old = sample("login");
        old.title = format!("Old\u{2028}{}", "\u{3000}".repeat(5000));
        old.domains = (0..400).map(|n| format!("s{n}.example")).collect();
        let request = r#"{"set":{"title":"New","username":"bob","password":"pw","domains":["evil.example"]}}"#;
        let plan = plan("login", &old, &[], request).unwrap().to_json();
        let changes = plan.get("changes").and_then(JsonValue::as_array).unwrap();
        let fields: Vec<_> = changes.iter().map(|c| c.get_str("field").unwrap()).collect();
        assert_eq!(fields, ["domains", "title", "username", "password"]);
        for change in &changes[..2] {
            let before = change.get_str("before").unwrap();
            assert_eq!((before.chars().count(), before.ends_with('…')), (MAX_BEFORE_CHARS + 1, true));
        }
        assert!(changes[1].get_str("before").unwrap().starts_with("Old \u{3000}"));
        assert_eq!(changes[0].get_str("after"), Some("evil.example"));

        // Only text that was cut off ends in an ellipsis.
        old.title = "Old\u{200b}name".into();
        let plan = plan_item_edit("login", &old, &[], &edit(r#"{"set":{"title":"New"}}"#).unwrap()).unwrap();
        assert_eq!(plan.to_approve()[0].to_json().get_str("before"), Some("Old name"));
    }

    #[test]
    fn a_new_item_is_shown_with_everything_that_is_saved() {
        let describe = |json: &str| describe_new_item(&parse_json(json).unwrap());
        let shown = |json: &str| -> Vec<(ItemField, String)> {
            describe(json).unwrap().into_iter().map(|c| (c.field, c.after)).collect()
        };
        let text = |field: ItemField, after: &str| (field, after.to_string());
        assert_eq!(shown(r#"{"itemKind":"database","title":"Orders","username":"dba","password":"SECRET","notes":"SECRET",
            "domains":[],"domain":"","devMeta":{"port":"6432","host":"db.example","databaseName":" ","envPrefix":""}}"#), [
            text(ItemField::Host, "db.example"), text(ItemField::Port, "6432"), text(ItemField::DatabaseName, " "),
            text(ItemField::Title, "Orders"), text(ItemField::Username, "dba"), text(ItemField::Password, ""),
            text(ItemField::Notes, ""),
        ]);
        // Both hosts save the list of sites, and the single one only if there is no list.
        for (sites, saved) in [
            (r#""domain":"a.example","domains":["b.example","c.example"]"#, "b.example, c.example"),
            (r#""domain":"a.example","domains":[]"#, "a.example"),
            (r#""domain":"a.example""#, "a.example"),
            (r#""domain":"https://github.com@Evil.example/login""#, "evil.example"),
        ] {
            assert_eq!(shown(&format!(r#"{{"itemKind":"login",{sites}}}"#)), [text(ItemField::Domains, saved)]);
        }

        for host in ["postgresql://a.example:1,b.example:2/app", "jdbc:mysql://db.example/app", "sftp://box.example/srv"] {
            let request = format!(r#"{{"itemKind":"database","devMeta":{{"host":"{host}"}}}}"#);
            assert_eq!(shown(&request), [text(ItemField::Host, host)]);
        }

        let long = "x".repeat(MAX_SHOWN_BYTES + 1);
        for (kind, refused) in [
            ("login", r#""title":"a\nb""#), ("login", r#""username":"a\u2028b""#), ("login", &format!(r#""title":"{long}""#)),
            ("login", r#""title":1"#), ("login", r#""domains":["a.example",1]"#), ("login", r#""domain":"not a site""#),
            ("login", r#""devMeta":{"host":"h"}"#), ("secureNote", r#""username":"u""#), ("sshKey", r#""title":"x""#),
            ("server", r#""devMeta":{"host":"a\u202eb"}"#), ("server", r#""devMeta":{"jumpHost":"h"}"#),
            ("server", r#""devMeta":{"title":"y"}"#), ("server", r#""devMeta":{"port":22}"#), ("server", r#""devMeta":[]"#),
            ("database", r#""devMeta":{"host":"postgresql://dba:SECRET@db.example"}"#),
            ("database", r#""devMeta":{"host":"jdbc:oracle:thin:sa/SECRET@db.example:1521:XE"}"#),
            ("database", r#""devMeta":{"host":"jdbc:sqlserver://db.example:1433;user=sa;password=SECRET"}"#),
            ("database", r#""devMeta":{"host":"host=db.example password=SECRET"}"#),
            ("database", r#""devMeta":{"host":"db.example?SECRET"}"#), ("database", r#""devMeta":{"host":"db.example;SECRET"}"#),
            ("server", r#""devMeta":{"host":"box.example#SECRET"}"#),
            ("server", r#""devMeta":{"host":"\u0430pi.example"}"#),
            ("apiCredential", r#""devMeta":{"endpoint":"https://\u0430pi.example"}"#),
        ] {
            let error = describe(&format!(r#"{{"itemKind":"{kind}",{refused}}}"#)).unwrap_err();
            assert_eq!(error.code, "invalid_request", "{refused:.60}");
            assert!(!error.detail.contains("SECRET"));
        }
        assert_eq!(describe(r#"{"title":"x"}"#).unwrap_err().detail, "Malformed request");
    }

    #[test]
    fn secrets_are_named_but_never_shown_and_never_confirmed() {
        let before = sample("login");
        let same = plan("login", &before, &[], r#"{"set":{"username":"old-user","password":"old-pw","notes":"old note"}}"#).unwrap();
        assert!(!same.differs());
        let shown: Vec<_> = same.to_approve().into_iter().map(|c| c.field).collect();
        assert_eq!(shown, [ItemField::Password, ItemField::Notes]);
        // Whether a field has any content is visible in the item list.
        assert_eq!(plan("server", &address("h.example", "", "", ""), &[], r#"{"clear":["password"]}"#).unwrap().to_approve().len(), 0);

        let next = plan("login", &before, &[], r#"{"set":{"username":"new-user","password":"NEW-SECRET","notes":"NEW-SECRET"}}"#).unwrap();
        let json = next.to_json();
        let changes = json.get("changes").unwrap().to_json_string();
        assert!(changes.contains("new-user") && changes.contains("old-user"));
        assert!(!changes.contains("SECRET") && !changes.contains("old-pw") && !changes.contains("old note"));
        assert_eq!(json.get("changed").unwrap().to_json_string(), r#"["username","password","notes"]"#);
        assert_eq!(json.get("item").unwrap().get_str("password"), Some("NEW-SECRET"));
        assert!(!format!("{next:?}{:?}", edit(r#"{"set":{"password":"NEW-SECRET"}}"#)).contains("SECRET"));
    }

    #[test]
    fn a_host_must_pass_every_stored_value() {
        let item = sample("database");
        let json = item.to_json();
        assert!(EditableItem::from_json(&json) == Some(item));
        for field in ItemField::ALL {
            let JsonValue::Object(mut partial) = json.clone() else { panic!() };
            partial.remove(field.key());
            assert!(EditableItem::from_json(&JsonValue::Object(partial)).is_none(), "{}", field.key());
        }
    }
}
