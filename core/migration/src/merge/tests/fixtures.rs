//! Shared input fixtures for the production CXF and 1Password parsers, plus vault assertions.

use super::*;

pub(super) fn editor() -> crate::EndpointEditor {
    crate::EndpointEditor::default()
}

// Construct only the source document. Expected ownership, connection fields
// and duplicate flags always come from the individual scenario.
fn strings(values: &[&str]) -> JsonValue {
    JsonValue::Array(values.iter().map(|s| jstr(*s)).collect())
}

pub(super) fn typed_field(label: &str, kind: &str, value: &str) -> JsonValue {
    obj(vec![("fieldType", jstr(kind)), ("label", jstr(label)), ("value", jstr(value))])
}

pub(super) fn cxf_field(label: &str, value: &str) -> JsonValue {
    typed_field(label, "string", value)
}

pub(super) fn group(id: &str, label: &str, fields: Vec<JsonValue>) -> JsonValue {
    let mut entries = vec![("type", jstr("custom-fields")), ("fields", JsonValue::Array(fields))];
    if !id.is_empty() { entries.push(("id", jstr(id))); }
    if !label.is_empty() { entries.push(("label", jstr(label))); }
    obj(entries)
}

pub(super) fn service(kind: &str, fields: Vec<JsonValue>) -> JsonValue {
    group(&format!("keyfold.meta.{kind}"), "", fields)
}

pub(super) fn basic_auth(username: &str, urls: &[&str]) -> JsonValue {
    account(username, "pw", urls)
}

pub(super) fn account(username: &str, password: &str, urls: &[&str]) -> JsonValue {
    let mut entries = vec![("type", jstr("basic-auth")), ("password", jstr(password))];
    if !username.is_empty() { entries.push(("username", jstr(username))); }
    if !urls.is_empty() { entries.push(("urls", strings(urls))); }
    obj(entries)
}

pub(super) fn placeholder(urls: &[&str]) -> JsonValue {
    obj(vec![("type", jstr("basic-auth")), ("urls", strings(urls))])
}

pub(super) fn cxf_passkey(rp: &str, username: &str) -> JsonValue {
    let key = keyfold_crypto::create_passkey_credential(rp, true).unwrap();
    obj(vec![
        ("type", jstr("passkey")), ("rpId", jstr(rp)), ("userName", jstr(username)),
        ("userHandle", jstr("YWJj")), ("credentialId", jstr(crate::base64url_encode(&key.credential_id))),
        ("key", jstr(crate::base64url_encode(key.private_key_pkcs8.as_der()))),
    ])
}

pub(super) fn cxf_item(title: &str, urls: &[&str], credentials: Vec<JsonValue>) -> Vec<MigratedVaultItem> {
    let scope = (!urls.is_empty()).then(|| obj(vec![("urls", strings(urls))]));
    cxf_scoped_item(title, scope, credentials)
}

pub(super) fn cxf_scoped_item(title: &str, scope: Option<JsonValue>, credentials: Vec<JsonValue>) -> Vec<MigratedVaultItem> {
    cxf_from_exporter(title, scope, credentials, None)
}

pub(super) fn cxf_from_exporter(
    title: &str, scope: Option<JsonValue>, credentials: Vec<JsonValue>, exporter: Option<&str>,
) -> Vec<MigratedVaultItem> {
    cxf_preview(title, scope, credentials, exporter).items
}

pub(super) fn cxf_preview(
    title: &str, scope: Option<JsonValue>, credentials: Vec<JsonValue>, exporter: Option<&str>,
) -> crate::MigrationPreview {
    let version = obj(vec![("major", JsonValue::Int(1)), ("minor", JsonValue::Int(0))]);
    let mut item = vec![("credentials", JsonValue::Array(credentials))];
    if !title.is_empty() { item.push(("title", jstr(title))); }
    if let Some(scope) = scope { item.push(("scope", scope)); }
    let item = obj(item);
    let account = obj(vec![("items", JsonValue::Array(vec![item]))]);
    let mut source = vec![("version", version), ("accounts", JsonValue::Array(vec![account]))];
    if let Some(exporter) = exporter { source.push(("exporterRpId", jstr(exporter))); }
    crate::MigrationRegistry::default().parse_for_provider("cxf", "endpoints.cxf", obj(source).to_json_string().as_bytes()).unwrap()
}

pub(super) fn cxf_database(urls: &[&str], fields: &[JsonValue], extra: &[JsonValue]) -> Vec<MigratedVaultItem> {
    let mut metadata = vec![cxf_field("itemKind", "database")];
    metadata.extend_from_slice(fields);
    let mut credentials = vec![
        obj(vec![("type", jstr("basic-auth")), ("username", obj(vec![("value", jstr("dba"))])),
                 ("password", obj(vec![("value", jstr("pw"))]))]),
        group("keyfold.meta.database", "Keyfold Database", metadata),
    ];
    credentials.extend_from_slice(extra);
    cxf_item("Orders", urls, credentials)
}

pub(super) struct OpField<'a> {
    id: &'a str,
    value: &'a str,
    label: &'a str,
    hidden: bool,
    section: &'a str,
}

impl<'a> OpField<'a> {
    pub(super) fn plain(id: &'a str, value: &'a str) -> Self {
        Self { id, value, label: "", section: "", hidden: false }
    }

    pub(super) fn hidden(id: &'a str, value: &'a str) -> Self {
        Self { hidden: true, ..Self::plain(id, value) }
    }

    pub(super) fn labeled(mut self, label: &'a str) -> Self {
        self.label = label;
        self
    }

    pub(super) fn cli_field(&self) -> JsonValue {
        self.encode(false)
    }

    fn encode(&self, archive: bool) -> JsonValue {
        let mut entries = vec![("id", jstr(self.id))];
        if !self.label.is_empty() {
            entries.push((if archive { "title" } else { "label" }, jstr(self.label)));
        }
        if archive {
            let key = if self.hidden { "concealed" } else { "string" };
            entries.push(("value", obj(vec![(key, jstr(self.value))])));
        } else {
            if !self.section.is_empty() {
                entries.push(("section", obj(vec![("label", jstr(self.section))])));
            }
            entries.push(("type", jstr(if self.hidden { "CONCEALED" } else { "STRING" })));
            entries.push(("value", jstr(self.value)));
        }
        obj(entries)
    }
}

// Feed the same inputs through the real CLI and 1PUX parsers. Only the
// envelope, category, field representation and URL slots differ.
pub(super) fn onepassword(
    provider: &str, kind: &str, title: &str, urls: &[&str], fields: &[OpField<'_>],
) -> Vec<MigratedVaultItem> {
    onepassword_preview(provider, kind, title, urls, fields).items
}

pub(super) fn onepassword_preview(
    provider: &str, kind: &str, title: &str, urls: &[&str], fields: &[OpField<'_>],
) -> crate::MigrationPreview {
    let section_name = fields.iter().find(|f| !f.section.is_empty()).map(|f| f.section);
    let fields = JsonValue::Array(fields.iter().map(|f| f.encode(provider == "pux")).collect());
    let (file, source) = match provider {
        "cli" => {
            let urls = urls.iter().enumerate().map(|(i, u)| {
                let mut fields = vec![("href", jstr(*u))];
                if i == 0 && urls.len() > 1 { fields.push(("primary", JsonValue::Bool(true))); }
                obj(fields)
            }).collect();
            let mut item = vec![
                ("category", jstr(kind.to_ascii_uppercase())), ("fields", fields), ("urls", JsonValue::Array(urls)),
            ];
            if !title.is_empty() { item.push(("title", jstr(title))); }
            ("item.json", JsonValue::Array(vec![obj(item)]))
        }
        "pux" => {
            let category = match kind { "database" => "102", "server" => "110", _ => panic!("unknown category") };
            let mut overview = vec![];
            if !title.is_empty() { overview.push(("title", jstr(title))); }
            if let Some((first, more)) = urls.split_first() {
                overview.push(("url", jstr(*first)));
                let others = more.iter().map(|u| obj(vec![("url", jstr(*u))])).collect();
                overview.push(("urls", JsonValue::Array(others)));
            }
            let mut section = vec![("fields", fields)];
            if let Some(name) = section_name { section.push(("title", jstr(name))); }
            let section = obj(section);
            let details = obj(vec![("sections", JsonValue::Array(vec![section]))]);
            let item = obj(vec![("categoryUuid", jstr(category)), ("overview", obj(overview)), ("details", details)]);
            let vault = obj(vec![("items", JsonValue::Array(vec![item]))]);
            let account = obj(vec![("vaults", JsonValue::Array(vec![vault]))]);
            ("item.1pux", obj(vec![("accounts", JsonValue::Array(vec![account]))]))
        }
        _ => panic!("unknown source"),
    };
    crate::MigrationRegistry::default().parse_for_provider("onepassword", file, source.to_json_string().as_bytes()).unwrap()
}

/// Login designations in an archive and their equivalents from `op item get`.
pub(super) fn onepassword_login(
    cli: bool, title: &str, user: &str, passwords: &[&str], backup: Option<&str>,
) -> crate::MigrationPreview {
    let primary = |kind: &str, value: &str| {
        let designation = if cli { ("purpose", jstr(kind.to_ascii_uppercase())) } else { ("designation", jstr(kind)) };
        obj(vec![designation, ("value", jstr(value))])
    };
    let mut fields = Vec::new();
    if !user.is_empty() { fields.push(primary("username", user)); }
    fields.extend(passwords.iter().map(|v| primary("password", v)));
    if let Some(value) = backup {
        let (kind, name) = if cli { (("type", jstr("CONCEALED")), "label") } else { (("fieldType", jstr("P")), "name") };
        fields.push(obj(vec![kind, (name, jstr("Old")), ("value", jstr(value))]));
    }
    let fields = JsonValue::Array(fields);
    let source = if cli {
        JsonValue::Array(vec![obj(vec![
            ("id", jstr("x")), ("category", jstr("LOGIN")), ("title", jstr(title)), ("fields", fields),
        ])])
    } else {
        let item = obj(vec![
            ("uuid", jstr("x")), ("categoryUuid", jstr("001")),
            ("overview", obj(vec![("title", jstr(title))])),
            ("details", obj(vec![("loginFields", fields)])),
        ]);
        let vault = obj(vec![("items", JsonValue::Array(vec![item]))]);
        let account = obj(vec![("vaults", JsonValue::Array(vec![vault]))]);
        obj(vec![("accounts", JsonValue::Array(vec![account]))])
    };
    crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", source.to_json_string().as_bytes()).unwrap()
}

pub(super) fn has_database_url(item: &MigratedVaultItem, url: &str) -> bool {
    item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "url" && f.value == url)
}

pub(super) fn onepassword_databases(host: &str, engine: &str, url: &str) -> Vec<MigratedVaultItem> {
    let fields = [OpField::plain("hostname", host), OpField::plain("database_type", engine)];
    ["cli", "pux"].into_iter().map(|provider| {
        onepassword(provider, "database", "DB", &[url], &fields).remove(0)
    }).collect()
}

pub(super) fn parse_cxf(source: &str) -> Vec<MigratedVaultItem> {
    crate::MigrationRegistry::default().parse_for_provider("cxf", "endpoints.cxf", source.as_bytes()).unwrap().items
}

pub(super) fn cxf_round_trip(items: &[MigratedVaultItem]) -> Vec<MigratedVaultItem> {
    parse_cxf(&crate::providers::cxf::export_items_to_cxf_json("Keyfold", items, 1_700_000_000))
}

/// The vault's actual export path, including stored field identifiers.
pub(super) fn stored_cxf_document(items: &[LoginItem]) -> String {
    let items = JsonValue::Array(items.iter().map(LoginItem::to_json).collect());
    let request = obj(vec![("items", items)]).to_json_string();
    crate::export_keyfold_json_to_cxf(request.as_bytes()).unwrap()
}

pub(super) fn export_stored_cxf(items: &[LoginItem]) -> Vec<MigratedVaultItem> {
    parse_cxf(&stored_cxf_document(items))
}

/// Check each source representation on its own. A CXF export may add
/// labels or reorder fields, so it need not equal the pre-export item.
#[track_caller]
pub(super) fn assert_replay(original: &MemoryStore, items: &[MigratedVaultItem]) {
    let mut store = original.clone();
    let mut opts = options("skip");
    opts.vault_mode = "single".into();
    let flags = |store: &MemoryStore| duplicate_flags(&store.items, items, Some(&VaultChoice {
        vaults: &store.vaults,
        default_vault_id: Some("v-default"),
        vault_mode: "single",
        target_vault_id: None,
    }));
    let expected_skips = flags(&store).into_iter().filter(|flag| *flag).count();
    let report = commit_migration(&mut store, items, &opts).report;
    assert_eq!((report.imported_count, report.skipped_count), (items.len() - expected_skips, expected_skips));
    assert_eq!(store.items.len(), original.items.len() + report.imported_count);
    assert!(store.items.ends_with(&original.items));
    assert_eq!(flags(&store), vec![true; items.len()]);
    let saved = store.items.clone();
    let repeated = commit_migration(&mut store, items, &opts).report;
    assert_eq!((repeated.imported_count, repeated.skipped_count), (0, items.len()));
    assert_eq!(store.items, saved);
}
pub(super) fn assert_damaged_source_preserves_existing(healthy: &[MigratedVaultItem], damaged: &[MigratedVaultItem]) {
    assert_eq!((healthy.len(), damaged.len()), (1, 1));
    assert!(!healthy[0].has_damaged_credentials);
    let mut store = MemoryStore::with_default_vault();
    let opts = options("skip");
    assert_eq!(commit_migration(&mut store, healthy, &opts).report.imported_count, 1);
    check_independent_import(&store, damaged, &opts, 1);
    assert!(damaged[0].has_damaged_credentials);
}

pub(super) fn import_host(provider: &str, kind: &str, field_type: &str, address: &str, titled: bool) -> Vec<MigratedVaultItem> {
    let title = if titled { "Cache" } else { "" };
    if provider == "cxf" {
        let label = if kind == "server" { "Keyfold Server" } else { "Keyfold Database" };
        return cxf_item(title, &[], vec![
            basic_auth("", &[]),
            group("", label, vec![cxf_field("host", "other.example")]),
            service(kind, vec![typed_field("host", field_type, address)]),
        ]);
    }
    let label = if provider == "cli" { "Question Bank" } else { "密保网址" };
    onepassword(provider, kind, title, &[], &[
        OpField::hidden("password", "pw"), OpField { section: "Network", ..OpField::hidden("hostname", address).labeled(label) },
    ])
}

pub(super) fn null_field(label: &str) -> JsonValue {
    obj(vec![("fieldType", jstr("string")), ("label", jstr(label)), ("value", JsonValue::Null)])
}

pub(super) fn jump_host(primary: &str, extra: Option<JsonValue>) -> MigratedVaultItem {
    let mut fields = vec![cxf_field("host", "app.example"), cxf_field("jumpHost", primary)];
    fields.extend(extra);
    cxf_item("Server", &[], vec![group("keyfold.meta.server", "Keyfold Server", fields)]).remove(0)
}

pub(super) fn unresolved_database(url: &str, host: Option<&str>) -> MigratedVaultItem {
    let mut fields = vec![OpField::plain("database", "Orders")];
    if let Some(h) = host { fields.push(OpField::plain("hostname", h)); }
    onepassword("cli", "database", "DB", &[url], &fields).remove(0)
}

pub(super) fn mixed_credentials(scope: &[&str], extra: Vec<JsonValue>) -> Vec<MigratedVaultItem> {
    let mut credentials = vec![basic_auth("user", &[]), service("database", vec![null_field("dbEngine")])];
    credentials.extend(extra);
    cxf_item("Mixed", scope, credentials)
}

pub(super) fn ssh_key(key: &str) -> JsonValue {
    obj(vec![("type", jstr("ssh-key")), ("publicKey", jstr(format!("ssh-ed25519 {key}")))])
}

pub(super) fn api_key(username: &str, key: &str) -> JsonValue {
    obj(vec![("type", jstr("api-key")), ("username", jstr(username)), ("key", jstr(key))])
}

pub(super) fn assert_split_service_addresses(prefix: &str, suffix: &str, label: &str, kind: &str) {
    let parse = |host: &str, port: &str, password: &str| {
        let mut credentials = vec![];
        if kind != "login" { credentials.push(service(kind, vec![])); }
        credentials.extend([
            account("user", password, &[]), ssh_key("AAAA"),
            placeholder(&[&format!("{prefix}{host}:{port}{suffix}")]), cxf_passkey(host, "ops"),
        ]);
        let items = cxf_item("Node", &[], credentials);
        assert_eq!(items.len(), 2);
        assert!(items.iter().any(|i| i.password.is_empty() && i.passkeys.len() == 1));
        let login = items.into_iter().find(|i| i.password == password).unwrap();
        assert!(login.passkeys.is_empty() && !login.has_damaged_credentials);
        login
    };
    let batch = [parse("prod.example", "2222", "prod"), parse("test.example", "2222", "test"), parse("prod.example", "2223", "other")];
    let restored = cxf_round_trip(&batch);
    for entries in [&batch[..], &restored] {
        assert_eq!(entries.len(), 3);
        assert!(entries.iter().all(|i| i.item_kind == kind && i.dev_meta.host.is_empty() && i.username == "user" && i.domains.is_empty()));
        for strategy in ["skip", "keep_both"] {
            let mut store = MemoryStore::with_default_vault();
            let opts = options(strategy);
            assert_eq!(commit_migration(&mut store, &entries[..1], &opts).report.imported_count, 1);
            assert_eq!(duplicate_flags(&store.items, entries, None), [true, false, false]);
            assert_eq!(commit_migration(&mut store, &entries[1..], &opts).report.imported_count, 2);
            assert_eq!(store.items.len(), 3);
            for (password, address) in [("prod", "prod.example:2222"), ("test", "test.example:2222"), ("other", "prod.example:2223")] {
                let saved = store.items.iter().find(|i| i.password == password).unwrap();
                assert!(saved.domains.is_empty());
                assert!(saved.sections.iter().flat_map(|s| &s.fields).any(|f| f.label == label && f.value == format!("{prefix}{address}{suffix}")));
            }
            assert_eq!(duplicate_flags(&store.items, entries, None), [true, true, true]);
        }
    }
}

pub(super) fn unsupported_credential() -> JsonValue {
    obj(vec![("type", jstr("third-party")), ("data", jstr("unsupported"))])
}
