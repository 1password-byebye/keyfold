//! Primary and alternative hosts retain their roles across field edits and credential exchange.

use super::*;
use super::fixtures::*;

#[test]
fn every_connection_role_survives_the_vault_and_exchange_identifiers() {
    use crate::RetainedFieldRole as Role;
    let ordinary = Role::ROLES.iter().map(|r| r.0);
    let grouped = Role::GROUP_FIELDS.iter().flat_map(|&(slot, _, _)| {
        [0, 1, 0xabc123, 0xff_ffff].map(move |group| Role::Unresolved(slot, group))
    });
    for role in ordinary.chain(grouped) {
        let id = role.new_field_id();
        let restored = Role::from_field_id(&id);
        assert!(restored.preserves_whitespace(true));
        assert_eq!(restored.preserves_whitespace(false), matches!(role,
            Role::Parameter(crate::ConnectionField::Name) | Role::Unresolved(crate::ConnectionField::Name, _)
        ));
        assert_eq!(id.len(), 36);
        assert_eq!(Role::from_field_id(&id.to_ascii_uppercase()), role);
        for plain in [false, true] {
            let exchange = role.exchange_field_id(5, plain).unwrap();
            assert_eq!(Role::from_exchange_field_id(&exchange), Some((role, plain)));
            assert!(!exchange.contains(&id));
        }
    }
}

#[test]
fn custom_url_labels_do_not_change_kind_and_values_are_compared() {
    for (kind, label, ty) in [
        ("login", "Server URL", "string"), ("login", "Database URL", "url"),
        ("server", "Server URL", "url"), ("database", "Database URL", "string"),
        ("server", "Original URL", "concealed-string"), ("database", "URL Credentials", "concealed-string"),
    ] {
        for (id, custom) in [("keyfold.user", "Keyfold Server"), ("", "Ordinary"), ("", "")] {
            let parse = |host: &str| {
                let mut credentials = vec![basic_auth("user", &[])];
                if kind != "login" { credentials.push(service(kind, vec![])); }
                let port = if ty == "concealed-string" { "70000" } else { "2222" };
                let address = format!("ssh://{host}:{port}");
                credentials.push(group(id, custom, vec![typed_field(label, ty, &address)]));
                let items = cxf_item("Node", &[], credentials);
                assert_eq!(items[0].item_kind, kind);
                items
            };
            let original = parse("prod.example");
            let edited = parse("test.example");
            let mut store = MemoryStore::with_default_vault();
            let opts = options("skip");
            assert_eq!(commit_migration(&mut store, &original, &opts).report.imported_count, 1);
            assert_eq!(duplicate_flags(&store.items, &edited, None), [false]);
            assert_eq!(duplicate_flags(&store.items, &cxf_round_trip(&edited), None), [false]);
            assert_eq!(commit_migration(&mut store, &edited, &opts).report.imported_count, 1);
            assert_eq!(store.items.len(), 2);
        }
    }
}

#[test]
fn url_roles_survive_storage_renaming_and_cxf_export_without_reusing_ids() {
    use crate::RetainedFieldRole;
    let batch = cxf_database(
        &["mysql://prod.example/Orders", "mysql://backup.example/Orders", "mysql:///broken?key=private"],
        &[cxf_field("dbEngine", "PostgreSQL")],
        &[group("", "", vec![cxf_field("Database URL", "mysql://user.example/Orders")])],
    );
    let incoming = incoming_item_from_json(&batch[0].to_json()).unwrap();
    let mut store = MemoryStore::with_default_vault();
    assert_eq!(commit_migration(&mut store, &[incoming], &options("skip")).report.imported_count, 1);
    let mut ids = std::collections::BTreeSet::new();
    for f in store.items[0].sections.iter_mut().flat_map(|s| &mut s.fields) {
        f.id.make_ascii_uppercase();
        assert!(ids.insert(f.id.clone()));
        let expected = match f.value.as_str() {
            "mysql://prod.example/Orders" | "mysql://backup.example/Orders" => RetainedFieldRole::Database,
            "mysql:///broken?key=private" => RetainedFieldRole::Original,
            _ => RetainedFieldRole::None,
        };
        assert_eq!(RetainedFieldRole::from_field_id(&f.id), expected);
        if expected != RetainedFieldRole::None {
            f.label = "Edited".to_string();
        }
    }
    assert_eq!(duplicate_flags(&store.items, &batch, None), [false]);
    let restored = export_stored_cxf(&store.items);
    assert_eq!(duplicate_flags(&store.items, &restored, None), [true]);
    let fields = restored[0].sections.iter().flat_map(|s| &s.fields);
    assert_eq!(fields.clone().filter(|f| f.retained_role == RetainedFieldRole::Database).count(), 2);
    assert_eq!(fields.clone().filter(|f| f.retained_role == RetainedFieldRole::Original).count(), 1);
    assert_eq!(fields.filter(|f| f.value == "mysql://user.example/Orders" && f.retained_role == RetainedFieldRole::None).count(), 1);
}

#[test]
fn explicit_url_roles_survive_renaming_and_user_sections() {
    use crate::RetainedFieldRole;
    let url = "https://prod.example/admin";
    let batch = cxf_database(&[url], &[], &[]);
    assert!(batch[0].dev_meta.host.is_empty());
    let mut store = MemoryStore::with_default_vault();
    assert_eq!(commit_migration(&mut store, &batch, &options("skip")).report.imported_count, 1);
    for name in ["", "Keyfold Database", "Keyfold Server", "Keyfold API", "Keyfold Secure Note"] {
        for label in ["Edited", "Question Bank", "密保网址", "host"] {
            for section in &mut store.items[0].sections {
                section.name = name.to_owned();
                for f in &mut section.fields {
                    f.label = label.to_owned();
                }
            }
            let restored = export_stored_cxf(&store.items);
            assert_replay(&store, &restored);
            assert!(restored[0].dev_meta.host.is_empty());
            let field = restored[0].sections.iter().flat_map(|s| &s.fields).find(|f| f.value == url).unwrap();
            assert_eq!(field.retained_role, RetainedFieldRole::Database);
            assert_eq!(field.field_type, "url");
            assert_eq!(field.label, label);
        }
    }
}

#[test]
fn cxf_url_roles_require_keyfold_export_and_keep_concealed_fields_protected() {
    use crate::RetainedFieldRole;
    let source = cxf_database(
        &["mysql://prod.example/Orders", "mysql:///broken?value=hidden"],
        &[cxf_field("dbEngine", "PostgreSQL")],
        &[],
    );
    let mut renamed = source.clone();
    for f in renamed[0].sections.iter_mut().flat_map(|s| &mut s.fields) {
        f.label = "密保网址".to_owned();
        f.field_type = "password".to_owned();
    }
    let cxf = crate::providers::cxf::export_items_to_cxf_json("Keyfold", &renamed, 1_700_000_000);
    let restored = parse_cxf(&cxf);
    for (value, role) in [("mysql://prod.example/Orders", RetainedFieldRole::Database),
                          ("mysql:///broken?value=hidden", RetainedFieldRole::Original)] {
        let f = restored[0].sections.iter().flat_map(|s| &s.fields).find(|f| f.value == value).unwrap();
        assert_eq!(f.field_type, "password");
        assert_eq!(f.retained_role, role);
    }
    let unrelated = parse_cxf(&cxf.replace("app.keyfold", "example.org"));
    assert!(unrelated[0].sections.iter().flat_map(|s| &s.fields).all(|f| f.retained_role == RetainedFieldRole::None));
}

#[test]
fn concealed_custom_fields_cannot_reserve_the_host_by_label() {
    for provider in ["cli", "pux"] {
        for (kind, address, port) in [
            ("database", "postgresql://db.example:6432/Orders", "6432"),
            ("server", "ssh://db.example:2222", "2222"),
        ] {
            let parse = |label: &str, value: &str| {
                let mut fields = vec![OpField::hidden("password", "pw")];
                if !label.is_empty() { fields.push(OpField::hidden("custom", value).labeled(label)); }
                onepassword(provider, kind, "Node", &[address], &fields).remove(0)
            };
            let baseline = parse("", "");
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &[baseline], &options("skip")).report.imported_count, 1);
            for (label, value) in [("Hosting PIN", "Alpha123"), ("Hosting PIN", "Beta456"), ("Backup Host", "value:70000")] {
                let items = [parse(label, value)];
                for batch in [&items[..], &cxf_round_trip(&items)] {
                    let item = &batch[0];
                    assert_eq!((item.dev_meta.host.as_str(), item.dev_meta.port.as_str()), ("db.example", port));
                    assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f|
                        f.value == value && f.field_type == "password" && f.retained_role == crate::RetainedFieldRole::None));
                    assert!(!item.has_damaged_credentials);
                    assert_eq!(duplicate_flags(&store.items, batch, None), [false]);
                }
            }
        }
    }
}

#[test]
fn a_primary_concealed_host_reserves_its_identity_in_both_onepassword_routes() {
    for hidden in [false, true] {
        for first in [true, false] {
            let spare = if hidden { OpField::hidden("spare", "secondary.example") }
                else { OpField::plain("spare", "secondary.example") };
            let mut fields = [OpField::hidden("hostname", "prod.example"), spare.labeled("Backup Host")];
            if !first { fields.reverse(); }
            for file in ["cli", "pux"] {
                let items = onepassword(file, "server", "Node", &[], &fields);
                let item = &items[0];
                assert!(item.dev_meta.host.is_empty(), "{file} {hidden} {first}");
                let fields = item.sections.iter().flat_map(|s| &s.fields);
                assert!(fields.clone().any(|f| f.value == "prod.example" && f.field_type == "password"
                    && f.retained_role == crate::RetainedFieldRole::ServerHost));
                assert!(fields.into_iter().any(|f| f.value == "secondary.example" && f.retained_role == crate::RetainedFieldRole::None));
            }
        }
    }
}

#[test]
fn onepassword_concealed_host_lists_preserve_values_but_distinguish_password_changes() {
    for provider in ["cli", "pux"] {
        for separator in [";", ","] {
            let parse = |secret: &str, host: &str, reverse: bool| {
                let a = "mysql://a.example/Orders";
                let b = format!("mysql://user:{secret}@{host}/Reports");
                let raw = if reverse { format!("{b}{separator}{a}") } else { format!("{a}{separator}{b}") };
                let item = import_host(provider, "database", "concealed-string", &raw, true).remove(0);
                assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == raw));
                item
            };
            let entries = [parse("old", "b.example", false), parse("new", "b.example", false),
                           parse("new", "b.example", true), parse("old", "c.example", false)];
            let mut store = MemoryStore::with_default_vault();
            let incoming = incoming_item_from_json(&entries[0].to_json()).unwrap();
            assert_eq!(commit_migration(&mut store, &[incoming], &options("skip")).report.imported_count, 1);
            assert_eq!(duplicate_flags(&store.items, &entries, None), [true, false, false, false]);
            let restored = cxf_round_trip(&entries);
            assert_replay(&store, &restored);
            let raw = format!("mysql://a.example/Orders{separator}mysql://user:old@b.example/Reports");
            let request = obj(vec![("items", JsonValue::Array(vec![store.items[0].to_json()]))]).to_json_string();
            let stored = parse_cxf(&crate::export_keyfold_json_to_cxf(request.as_bytes()).unwrap());
            assert!(stored[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == raw));
            assert_eq!(duplicate_flags(&store.items, &stored, None), [true]);
            let single_cxf = import_host("cxf", "database", "concealed-string", &raw, true);
            assert_eq!(duplicate_flags(&store.items, &single_cxf, None), [false]);
        }
    }
}

#[test]
fn each_address_inherits_the_group_independently() {
    for (kind, explicit, bare) in [("server", "redis://cache.example/2", "jump.example:22"),
                                    ("database", "ssh://jump.example:22", "cache.example/Orders")] {
        for (provider, ty) in [("cxf", "url"), ("cxf", "concealed-string"), ("cli", "concealed-string"), ("pux", "concealed-string")] {
            let parse = |a, b| import_host(provider, kind, ty, &format!("{a}\n{b}"), true).remove(0);
            let batch = [parse(explicit, bare), parse(bare, explicit), parse(explicit, "other.example")];
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &batch[..1], &options("skip")).report.imported_count, 1);
            assert_eq!(duplicate_flags(&store.items, &batch, None), [true, false, false]);
            assert_replay(&store, &cxf_round_trip(&batch));
        }
    }
}

#[test]
fn single_concealed_address_keeps_source_list_semantics() {
    let mut store = MemoryStore::with_default_vault();
    let host = "mysql://db.example/Orders";
    let reference = import_host("cxf", "database", "concealed-string", host, true);
    assert_eq!(commit_migration(&mut store, &reference, &options("skip")).report.imported_count, 1);
    for provider in ["cli", "pux"] {
        for separator in [";", ","] {
            let parse = |value: &str| import_host(provider, "database", "concealed-string", value, true).remove(0);
            let raw = format!("{host}{separator}");
            let batch = [parse(&raw), parse(&format!("{separator}{host}")), parse(&format!("{host}%3B"))];
            for entries in [&batch[..], &cxf_round_trip(&batch)] {
                assert_replay(&store, entries);
                assert!(entries[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == raw));
            }
        }
    }
}

#[test]
fn only_the_retained_primary_host_inherits_the_declared_port() {
    for (kind, scheme, port) in [("database", "postgresql", "6432"), ("server", "ssh", "2222")] {
        for ty in ["url", "concealed-string"] {
            let parse = |host: &str, extra: &str| {
                let mut fields = vec![cxf_field("port", port), typed_field("host", ty, host)];
                if kind == "database" { fields.push(cxf_field("dbEngine", "PostgreSQL")); }
                cxf_item("Node", &[], vec![
                    basic_auth("admin", &[]), service(kind, fields), placeholder(&[extra]),
                ]).remove(0)
            };
            let secondary = format!("{scheme}://backup.example");
            let initial = parse("db.example", &secondary);
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &[initial], &options("skip")).report.imported_count, 1);
            let batch = [parse(&format!("db.example:{port}"), &secondary), parse("db.example:8888", &secondary),
                parse("db.example", &format!("{secondary}:{port}")), parse("db.example", &secondary)];
            for entries in [&batch[..], &cxf_round_trip(&batch)] {
                assert_replay(&store, entries);
            }
        }
    }
}

#[test]
fn retained_host_is_distinct_from_the_backup_and_normalizes_its_whole_connection() {
    for (kind, scheme, port, path) in [("database", "postgresql", "6432", "/Orders"), ("server", "ssh", "2222", "")] {
        let parse = |host: &str, backup: &str, separate: bool, ty: &str| {
            let mut fields = vec![typed_field("host", ty, host)];
            if separate { fields.push(cxf_field("port", port)); }
            if kind == "database" {
                fields.extend([cxf_field("dbEngine", "PostgreSQL"), cxf_field("databaseName", "Orders")]);
            }
            cxf_item("Node", &[], vec![basic_auth("u", &[]), service(kind, fields), placeholder(&[backup])]).remove(0)
        };
        let prod = format!("{scheme}://prod.example:{port}{path}");
        let test = format!("{scheme}://test.example:{port}{path}");
        let hidden = "concealed-string";
        let baseline = parse(&prod, &test, false, hidden);
        let repeat = |value| format!("{value}?one\n{value}?two");
        let batch = [
            parse(&test, &prod, false, hidden),
            parse("prod.example", &test, true, hidden),
            parse(&format!("prod.example:{port}"), &test, false, "url"),
            parse(&prod, &test, true, "url"),
            parse(&prod, &test, false, hidden),
            parse(&repeat(&prod), &test, false, hidden),
            parse(&repeat(&test), &prod, false, hidden),
        ];
        for entries in [&batch[..], &cxf_round_trip(&batch)] {
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, std::slice::from_ref(&baseline), &options("skip")).report.imported_count, 1);
            assert_replay(&store, entries);
        }
    }
}

#[test]
fn concealed_parameters_compare_like_inline_values_without_becoming_visible() {
    for kind in ["server", "database"] {
        for ty in ["concealed-string", "url", "string"] {
            let parse = |port: &str, name: &str, inline: bool| {
                let mut address = "db.example".to_string();
                let mut fields = Vec::new();
                if inline {
                    address.push_str(&format!(":{port}"));
                    if kind == "database" { address.push_str(&format!("/{name}")); }
                } else {
                    fields.push(typed_field("port", "concealed-string", port));
                    if kind == "database" { fields.push(typed_field("databaseName", "concealed-string", name)); }
                }
                fields.push(typed_field("host", ty, &address));
                cxf_item("Node", &[], vec![basic_auth("user", &[]), service(kind, fields)]).remove(0)
            };
            let original = parse("6432", "Orders", false);
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &[original], &options("skip")).report.imported_count, 1);
            let exported = export_stored_cxf(&store.items);
            let restored = &exported[0];
            assert!(restored.dev_meta.port.is_empty() && restored.dev_meta.database_name.is_empty());
            let mut expected = vec!["6432"];
            if kind == "database" { expected.push("Orders"); }
            for value in expected {
                let fields = restored.sections.iter().flat_map(|s| &s.fields);
                assert_eq!(fields.filter(|f| f.value == value && f.field_type == "password").count(), 1);
            }
            let mut batch = vec![parse("6432", "Orders", true), parse("6433", "Orders", false)];
            if kind == "database" { batch.push(parse("6432", "orders", false)); }
            assert_eq!(duplicate_flags(&store.items, &exported, None), [true]);
            for entries in [&batch, &cxf_round_trip(&batch)] {
                assert_replay(&store, entries);
            }
            assert_eq!(commit_migration(&mut store, &batch, &options("skip")).report.imported_count, batch.len());
        }
    }
}

fn editor_for(item: &LoginItem) -> crate::EndpointEditor {
    crate::EndpointEditor::from_field_ids(item.sections.iter().flat_map(|s| &s.fields).map(|f| f.id.as_str()))
}

fn edit_database_address(item: &mut LoginItem, address: &str) {
    let edited = editor_for(item).parse_database_address((&item.dev_meta).into(), address, "", "").unwrap().fields;
    item.dev_meta.host = edited.host;
    item.dev_meta.port = edited.port;
    item.dev_meta.db_engine = edited.db_engine;
    item.dev_meta.database_name = edited.database_name;
}

fn database_url(item: &LoginItem) -> String {
    let fields = item.sections.iter().flat_map(|s| &s.fields).map(|f| (f.id.as_str(), f.value.as_str()));
    crate::database_cli_environment((&item.dev_meta).into(), fields, "", "", &item.dev_meta.ssl_mode)["DATABASE_URL"].clone()
}

#[test]
fn editing_a_wrapped_driver_keeps_the_visible_transport_and_concealed_engine() {
    for (driver, nodes, engine) in [
        ("jdbc:postgresql", "db.example:6432", "PostgreSQL"),
        ("JDBC:postgresql", "one.example:5432,two.example:6432", "PostgreSQL"),
        ("jdbc:mysql", "db.example:3307", "MySQL"),
    ] {
        let host = format!("{driver}://{nodes}");
        let batch = cxf_database(&[], &[
            cxf_field("host", &format!("{host}/Orders")), typed_field("dbEngine", "concealed-string", engine),
        ], &[]);
        let mut store = MemoryStore::with_default_vault();
        assert_eq!(commit_migration(&mut store, &batch, &options("skip")).report.imported_count, 1);
        let saved = &mut store.items[0];
        let revised = format!("{host}/Reports");
        assert_eq!(database_url(saved), format!("{host}/Orders"));
        assert!(saved.dev_meta.db_engine.is_empty());
        let replace_engine = |item: &mut LoginItem, value: &str| {
            let field = item.sections.iter_mut().flat_map(|s| &mut s.fields)
                .find(|f| crate::RetainedFieldRole::from_field_id(&f.id) ==
                    crate::RetainedFieldRole::Parameter(crate::ConnectionField::Engine)).unwrap();
            field.value = value.to_owned();
        };
        replace_engine(saved, if engine == "MySQL" { "PostgreSQL" } else { "MySQL" });
        let fields = saved.sections.iter().flat_map(|s| &s.fields).map(|f| (f.id.as_str(), f.value.as_str()));
        let env = crate::database_cli_environment((&saved.dev_meta).into(), fields, "ops", "", "");
        assert_eq!(env.keys().map(String::as_str).collect::<Vec<_>>(), ["DB_USER"], "{driver}");
        let mut current = export_stored_cxf(std::slice::from_ref(saved));
        for _ in 0..2 {
            assert!(current[0].dev_meta.host.is_empty(), "{driver}");
            assert!(has_database_url(&current[0], &format!("{host}/Orders")));
            let mut copy = MemoryStore::with_default_vault();
            commit_migration(&mut copy, &current, &options("skip"));
            let restored = &copy.items[0];
            let fields = restored.sections.iter().flat_map(|s| &s.fields).map(|f| (f.id.as_str(), f.value.as_str()));
            let env = crate::database_cli_environment((&restored.dev_meta).into(), fields, "", "", "");
            assert!(!env.contains_key("DATABASE_URL") && !env.contains_key("DB_HOST") && !env.contains_key("DB_PORT"));
            current = export_stored_cxf(&copy.items);
        }
        let mut redirected = saved.clone();
        edit_database_address(&mut redirected, "mssql://new.example:1433/Orders");
        assert_eq!(database_url(&redirected), "mssql://new.example:1433/Orders");
        replace_engine(saved, engine);
        assert_eq!(database_url(saved), format!("{host}/Orders"));
        edit_database_address(saved, &revised);
        assert!(saved.dev_meta.db_engine.is_empty(), "{driver}");
        assert_eq!(database_url(saved), revised);
        assert!(saved.sections.iter().flat_map(|s| &s.fields)
            .any(|f| f.value == engine && f.field_type == ExtraFieldType::Password));
    }
}

#[test]
fn incompatible_database_uris_cannot_name_a_destination_or_supply_defaults() {
    for (port, name) in [("", ""), ("6432", "Ledger")] {
        let fields = crate::DatabaseFields {
            host: "mongodb+srv://cluster.example/Orders", port, database_name: name, db_engine: "PostgreSQL",
        };
        let env = crate::database_cli_environment(fields, std::iter::empty(), "ops", "", "");
        assert!(!env.contains_key("DATABASE_URL") && !env.contains_key("DB_HOST"));
        assert_eq!(env.get("DB_PORT").map(String::as_str).unwrap_or(""), port);
        assert_eq!(env.get("DB_NAME").map(String::as_str).unwrap_or(""), name);
    }
}

#[test]
fn command_line_options_follow_the_driver_not_its_wrapper() {
    for (driver, engine, suffix) in [
        ("postgresql", "PostgreSQL", "?sslmode=require"),
        ("jdbc:postgresql", "PostgreSQL", "?sslmode=require"),
        ("JDBC:postgres", "PostgreSQL", "?sslmode=require"),
        ("jdbc:mysql", "MySQL", ""),
    ] {
        let host = format!("{driver}://db.example:6432/Orders");
        let batch = cxf_database(&[], &[
            cxf_field("host", &host), cxf_field("dbEngine", engine), cxf_field("sslMode", "require"),
        ], &[]);
        let mut store = MemoryStore::with_default_vault();
        assert_eq!(commit_migration(&mut store, &batch, &options("skip")).report.imported_count, 1);
        assert_eq!(database_url(&store.items[0]), format!("{host}{suffix}"));
    }
}

#[test]
fn structured_driver_addresses_use_all_matching_settings_together() {
    for (driver, nodes, engine) in [
        ("jdbc:postgresql", "db.example:6432", "PostgreSQL"),
        ("JDBC:postgresql", "one.example:5432,two.example:6432", "PostgreSQL"),
        ("jdbc:mysql", "db.example:3307", "MySQL"),
    ] {
        let host = format!("{driver}://{nodes}/Orders");
        for provider in ["cxf", "cli", "pux"] {
            let batch = match provider {
                "cxf" => cxf_database(&[], &[cxf_field("host", &host), cxf_field("dbEngine", engine)], &[]),
                _ => onepassword(provider, "database", "Orders", &[], &[
                    OpField::plain("hostname", &host), OpField::plain("database_type", engine),
                    OpField::hidden("password", "pw"),
                ]),
            };
            for items in [&batch, &cxf_round_trip(&batch)] {
                let mut store = MemoryStore::with_default_vault();
                assert_eq!(commit_migration(&mut store, items, &options("skip")).report.imported_count, 1);
                let saved = &store.items[0];
                assert_eq!(database_url(saved), host, "{provider} {driver}");
                let m = &saved.dev_meta;
                let db = editor_for(saved).display_database(m.into());
                assert_eq!(db.database_name, "Orders");
                assert_eq!(db.db_engine, engine);
                assert_eq!(db.authority(&db.endpoint(&m.host, &m.port)), nodes);
            }
        }
        let incompatible = crate::resolve_dev_database(&host, "Redis", "");
        assert!(incompatible.database_name.is_empty());
        assert!(incompatible.endpoint(&host, "").port.is_empty());
    }
}

#[test]
fn seed_lists_never_append_a_separate_port_to_the_final_node() {
    let nodes = "one.example:5432,two.example:6432";
    for driver in ["jdbc:postgresql", "postgresql", "mongodb", "JDBC:postgresql"] {
        let raw = format!("{driver}://{nodes}/Orders");
        for field_type in ["string", "concealed-string"] {
            let items = cxf_database(&[], &[cxf_field("host", &raw), typed_field("port", field_type, "5555")], &[]);
            for batch in [&items, &cxf_round_trip(&items)] {
                let mut store = MemoryStore::with_default_vault();
                assert_eq!(commit_migration(&mut store, batch, &options("skip")).report.imported_count, 1);
                let saved = &store.items[0];
                assert_eq!(database_url(saved), raw);
                let m = &saved.dev_meta;
                let db = editor_for(saved).display_database(m.into());
                let ep = db.endpoint(&m.host, &m.port);
                assert!(ep.port.is_empty());
                assert_eq!(db.authority(&ep), nodes);
                let retained = saved.sections.iter().flat_map(|s| &s.fields).find(|f| f.value == "5555").unwrap();
                assert_eq!(retained.field_type == ExtraFieldType::Password, field_type == "concealed-string");
            }
        }
    }
}

#[test]
fn inline_database_values_do_not_shadow_their_protected_fields() {
    for provider in ["cxf", "cli", "pux"] {
        for (hide_port, hide_name, hide_engine) in [
            (true, false, false), (false, true, false), (true, true, false),
            (false, false, true), (true, true, true),
        ] {
            let host = "mysql://data:6432/Sales%20Europe";
            let mut fields = vec![cxf_field("host", host)];
            let mut op = vec![OpField::plain("hostname", host), OpField::hidden("password", "pw")];
            for (hide, label, id, value) in [
                (hide_port, "port", "port", "6432"),
                (hide_name, "databaseName", "database", "Sales Europe"),
                (hide_engine, "dbEngine", "database_type", "MySQL"),
            ] {
                if hide {
                    fields.push(typed_field(label, "concealed-string", value));
                    op.push(OpField::hidden(id, value));
                }
            }
            let imported = match provider {
                "cxf" => cxf_database(&[], &fields, &[]),
                _ => onepassword(provider, "database", "Orders", &[], &op),
            };
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &imported, &options("skip")).report.imported_count, 1);
            let exported = export_stored_cxf(&store.items);
            assert_eq!(duplicate_flags(&store.items, &exported, None), [true]);
            for m in [&imported[0].dev_meta, &exported[0].dev_meta] {
                let db = crate::resolve_dev_database_with_port(&m.host, &m.port, &m.db_engine, &m.database_name);
                let ep = db.endpoint(&m.host, &m.port);
                assert_eq!(ep.port, if hide_port { "" } else { "6432" }, "{provider}");
                assert_eq!(db.database_name, if hide_name { "" } else { "Sales Europe" }, "{provider}");
                assert_eq!(db.db_engine, if hide_engine { "" } else { "MySQL" }, "{provider}");
            }
            let saved = &mut store.items[0];
            assert_eq!(database_url(saved), host, "{provider}");
            let port = if hide_port { "" } else { ":6432" };
            edit_database_address(saved, &format!("other.example{port}"));
            for field in saved.sections.iter_mut().flat_map(|s| &mut s.fields) {
                match field.value.as_str() {
                    "6432" => field.value = "7432".into(),
                    "Sales Europe" => field.value = "Orders".into(),
                    _ => {}
                }
            }
            let port = if hide_port { "7432" } else { "6432" };
            let name = if hide_name { "Orders" } else { "" };
            assert_eq!(database_url(saved), format!("mysql://other.example:{port}/{name}"), "{provider}");
        }
    }
}

#[test]
fn matching_escaped_database_addresses_keep_only_a_protected_original() {
    let url = "postgresql://db.example:6432/Sales%20Europe";
    for provider in ["cxf", "cli", "pux"] {
        let items = match provider {
            "cxf" => cxf_database(&[url], &[
                cxf_field("host", "db.example"), typed_field("port", "concealed-string", "6432"),
                typed_field("databaseName", "concealed-string", "Sales Europe"),
            ], &[]),
            _ => onepassword(provider, "database", "Reports", &[url], &[
                OpField::plain("hostname", "db.example"), OpField::hidden("port", "6432"),
                OpField::hidden("database", "Sales Europe"), OpField::hidden("password", "pw"),
            ]),
        };
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &items, &options("skip"));
        assert_eq!(database_url(&store.items[0]), url);
        for batch in [&items, &export_stored_cxf(&store.items)] {
            let fields = batch[0].sections.iter().flat_map(|s| &s.fields);
            let copies = fields.filter(|f| f.value == url).map(|f| f.field_type.as_str()).collect::<Vec<_>>();
            assert_eq!(copies, ["password"], "{provider}");
            assert_eq!(duplicate_flags(&store.items, batch, None), [true]);
        }
    }
}

#[test]
fn editing_a_displayed_transport_does_not_replace_the_concealed_engine() {
    for (host, engine, expected) in [
        ("mongodb+srv://cluster.example", "MongoDB", "mongodb+srv://cluster.example"),
        ("rediss://cache.example", "Redis", "rediss://cache.example:6379"),
        ("mysqlx://db.example", "MySQL", "mysqlx://db.example:33060"),
        ("postgresql://a.example,b.example", "PostgreSQL", "postgresql://a.example,b.example"),
    ] {
        let items = cxf_database(&[], &[
            cxf_field("host", &format!("{host}/Orders")), typed_field("dbEngine", "concealed-string", engine),
        ], &[]);
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &items, &options("skip"));
        let saved = &mut store.items[0];
        edit_database_address(saved, &format!("{host}/Reports"));
        assert!(saved.dev_meta.db_engine.is_empty(), "{host}");
        let display = editor_for(saved).display_database((&saved.dev_meta).into());
        assert!(display.db_engine.is_empty());
        assert!(!display.host_prefix().is_empty());
        assert_eq!(database_url(saved), format!("{expected}/Reports"));
        let exported = export_stored_cxf(&store.items);
        assert!(exported[0].dev_meta.db_engine.is_empty());
        assert_eq!(duplicate_flags(&store.items, &exported, None), [true]);
        edit_database_address(&mut store.items[0], "mysql://new.example/Orders");
        assert_eq!(store.items[0].dev_meta.db_engine, "MySQL");
        assert_eq!(editor_for(&store.items[0]).display_database((&store.items[0].dev_meta).into()).db_engine, "MySQL");
    }
}

#[test]
fn a_standalone_port_completes_the_host_in_its_own_form() {
    for host in ["postgresql://db.example/Orders", "db.example/Orders"] {
        let mut items = cxf_database(&[], &[
            cxf_field("host", host), typed_field("port", "concealed-string", "6432"),
        ], &[]);
        for provider in ["cli", "pux"] {
            items.extend(onepassword(provider, "database", "DB", &[], &[
                OpField::plain("hostname", host), OpField::hidden("port", "6432"),
            ]));
        }
        for item in items {
            let mut store = MemoryStore::with_default_vault();
            commit_migration(&mut store, &[item], &options("skip"));
            assert_eq!(database_url(&store.items[0]), "postgresql://db.example:6432/Orders");
            assert!(store.items[0].dev_meta.port.is_empty());
            assert_eq!(duplicate_flags(&store.items, &export_stored_cxf(&store.items), None), [true]);
        }
    }
}

#[test]
fn an_address_edit_can_override_a_protected_parameter_only_explicitly() {
    for (engine, port, hidden_port, address, expected) in [
        ("MySQL", "5432", false, "db.example:5432/Reports", "mysql://db.example:5432/Reports"),
        ("PostgreSQL", "6432", true, "postgresql://db.example/Reports", "postgresql://db.example:6432/Reports"),
        ("MySQL", "5432", false, "db.example:6379/Reports", "mysql://db.example:6379/Reports"),
        ("PostgreSQL", "6432", true, "mysql://db.example:3306/Reports", "mysql://db.example:3306/Reports"),
    ] {
        let source = cxf_database(&[], &[
            cxf_field("host", "db.example"), typed_field("dbEngine", "concealed-string", engine),
            typed_field("port", if hidden_port { "concealed-string" } else { "string" }, port),
            cxf_field("databaseName", "Orders"),
        ], &[]);
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &source, &options("skip"));
        let saved = &mut store.items[0];
        assert!(saved.dev_meta.db_engine.is_empty());
        edit_database_address(saved, address);
        assert_eq!(database_url(saved), expected);
        let restored = export_stored_cxf(&store.items);
        assert_eq!(duplicate_flags(&store.items, &restored, None), [true]);
    }
}

#[test]
fn onepassword_template_aliases_must_agree_before_selecting_a_connection() {
    // A visible template setting and a protected fallback have
    // different jobs. Changing field order cannot exchange them.
    for provider in ["cli", "pux"] {
        let mut fields = [
            OpField::plain("hostname", "app.example"), OpField::plain("database_type", "postgres"),
            OpField::hidden("type", "redis-production-token"),
        ];
        for _ in 0..2 {
            let source = onepassword(provider, "database", "Node", &[], &fields);
            for batch in [&source, &cxf_round_trip(&source)] {
                assert!(!batch[0].has_damaged_credentials);
                assert_eq!(batch[0].dev_meta.db_engine, "PostgreSQL");
                assert!(batch[0].sections.iter().flat_map(|s| &s.fields)
                    .any(|f| f.value == "redis-production-token" && f.field_type == "password"));
            }
            fields.reverse();
        }
    }
    for (kind, field, alias, first, second, conflict) in [
        ("database", "database", "dbname", "Orders", "orders", true),
        ("database", "database_type", "engine", "MySQL", "PostgreSQL", true),
        ("database", "database_type", "engine", "MySQL", "mysql", false),
        ("database", "port", "port", "5432", "6432", true),
        ("server", "port", "port", "22", "2222", true),
        ("server", "port", "port", "02222", "2222", false),
    ] {
        for provider in ["cli", "pux"] {
            let parse = |include_second, reverse| {
                let mut fields = vec![
                    OpField::plain("hostname", "app.example"), OpField::hidden("password", "pw"),
                    OpField::hidden(field, first),
                ];
                if include_second { fields.push(OpField::hidden(alias, second)); }
                if reverse { fields.reverse(); }
                onepassword(provider, kind, "Node", &[], &fields)
            };
            let mut target = MemoryStore::with_default_vault();
            let mut opts = options("skip");
            opts.vault_mode = "single".into();
            let mut healthy = parse(false, false);
            healthy[0].password = "original".into();
            commit_migration(&mut target, &healthy, &opts);
            let mut staging = MemoryStore::with_default_vault();
            let input = parse(true, false);
            commit_migration(&mut staging, &input, &opts);
            for batch in [&input, &parse(true, true), &export_stored_cxf(&staging.items)] {
                let item = &batch[0];
                assert_eq!(item.has_damaged_credentials, conflict, "{provider} {field} {second}");
                assert_replay(&staging, batch);
                assert_eq!(duplicate_flags(&target.items, batch, None), [false]);
                for value in [first, second] {
                    assert!(item.sections.iter().flat_map(|s| &s.fields)
                        .any(|f| f.value == value && f.field_type == "password"));
                }
                if conflict {
                    assert!(item.dev_meta.host.is_empty());
                }
            }
        }
    }
}

#[test]
fn unresolved_template_hosts_keep_the_source_list_syntax() {
    for provider in ["cli", "pux"] {
        for (kind, first, second, left, right) in [
            ("database", ("database", "Orders"), ("dbname", "orders"),
                "mysql://a.example/Orders", "mysql://user:old@b.example/Reports"),
            ("server", ("port", "2222"), ("port", "2200"),
                "ssh://a.example", "ssh://user:old@b.example"),
        ] {
            let parse = |hosts: &str| onepassword(provider, kind, "Node", &[], &[
                OpField::hidden("hostname", hosts), OpField::hidden(first.0, first.1), OpField::hidden(second.0, second.1),
            ]);
            let mut store = MemoryStore::with_default_vault();
            let mut opts = options("skip");
            opts.vault_mode = "single".into();
            let original = format!("{left};{right}");
            let batch = parse(&original);
            assert_eq!(commit_migration(&mut store, &batch, &opts).report.imported_count, 1);
            for list in [original.replace("old", "new"), format!("{right};{left}"), original.replace("b.example", "c.example")] {
                let source = parse(&list);
                let mut staging = MemoryStore::with_default_vault();
                commit_migration(&mut staging, &source, &opts);
                for batch in [&source, &export_stored_cxf(&staging.items)] {
                    assert!(batch[0].has_damaged_credentials && batch[0].dev_meta.host.is_empty());
                    assert!(batch[0].sections.iter().flat_map(|s| &s.fields)
                        .any(|f| f.value == list && f.field_type == "password"));
                    assert_eq!(duplicate_flags(&store.items, batch, None), [false]);
                }
            }
        }
    }
}

/// Exercise both the incoming preview and an actual vault export after
/// renaming its fields. The healthy record lives in a separate vault so
/// an overwrite must protect a real, different password.
#[track_caller]
fn check_connection_exchange(
    healthy: &[MigratedVaultItem],
    source: &[MigratedVaultItem],
    invalid: bool,
    check: impl Fn(&MigratedVaultItem),
) {
    let mut opts = options("skip");
    opts.vault_mode = "single".into();
    let mut target = MemoryStore::with_default_vault();
    let mut staging = MemoryStore::with_default_vault();
    assert!(!healthy[0].has_damaged_credentials);
    assert_eq!(commit_migration(&mut target, healthy, &opts).report.imported_count, 1);
    assert_eq!(commit_migration(&mut staging, source, &opts).report.imported_count, 1);
    for field in staging.items[0].sections.iter_mut().flat_map(|s| &mut s.fields) {
        field.label = "Renamed".into();
    }
    let restored = export_stored_cxf(&staging.items);
    for batch in [source, &restored] {
        let item = &batch[0];
        assert_eq!(item.dev_meta.host, healthy[0].dev_meta.host);
        assert_eq!(item.dev_meta.port, healthy[0].dev_meta.port);
        assert_eq!(item.has_damaged_credentials, invalid);
        check(item);
        check_independent_import(&target, batch, &opts, usize::from(invalid));
    }
    assert_eq!(duplicate_flags(&staging.items, &restored, None), [true]);
}

#[test]
fn blank_connection_values_cannot_claim_a_host_or_change_validation_on_exchange() {
    for (kind, scheme) in [("database", "https"), ("server", "ssh")] {
        let parse = |name: &str, label: &str, value: &str| {
            let url = format!("{scheme}://{name}.example:6432");
            cxf_item("Node", &[&url], vec![basic_auth("ops", &[]), service(kind, vec![
                typed_field(label, "concealed-string", value),
            ])])
        };
        let mut store = MemoryStore::with_default_vault();
        let mut opts = options("skip");
        opts.vault_mode = "single".into();
        commit_migration(&mut store, &parse("prod", "host", ""), &opts);
        for label in ["host", "port"] {
            for blank in [" ", "\t", "\u{3000}"] {
                let batch = parse("prod", label, blank);
                let mut imported = MemoryStore::with_default_vault();
                commit_migration(&mut imported, &batch, &opts);
                for items in [&batch, &export_stored_cxf(&imported.items)] {
                    assert!(!items[0].has_damaged_credentials, "{kind} {label}");
                    assert_eq!(items[0].dev_meta.host, "prod.example");
                    assert_eq!(items[0].dev_meta.port, "6432");
                    assert_eq!(duplicate_flags(&store.items, items, None), [true]);
                }
                let other = parse("test", label, blank);
                assert_eq!(duplicate_flags(&imported.items, &other, None), [false]);
                assert_eq!(commit_migration(&mut imported, &other, &opts).report.imported_count, 1);
                assert_eq!(imported.items.len(), 2);
            }
        }
    }
}

#[test]
fn rejected_scope_and_placeholder_addresses_survive_storage_and_exchange() {
    for (kind, scheme) in [("database", "mysql"), ("server", "ssh")] {
        let host = format!("{scheme}://prod.example:2222");
        let bad = format!("{scheme}://backup.example:70000");
        let healthy = cxf_item("Node", &[&host], vec![account("ops", "original", &[]), service(kind, vec![])]);
        for from_scope in [false, true] {
            let mut credentials = vec![basic_auth("ops", &[]), service(kind, vec![])];
            let mut addresses = vec![host.as_str()];
            if from_scope { addresses.push(&bad); } else { credentials.push(placeholder(&[&bad])); }
            let source = cxf_item("Node", &addresses, credentials);
            check_connection_exchange(&healthy, &source, true, |item| {
                assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == bad && f.field_type == "password"));
            });
        }
    }
}

#[test]
fn repeated_jump_host_text_keeps_its_validation_when_also_used_as_a_url() {
    let host = cxf_field("host", "app.example");
    let parse = |password: &str, urls: &[&str], fields| {
        cxf_item("Node", urls, vec![account("ops", password, &[]), service("server", fields)])
    };
    let healthy = parse("original", &[], vec![host.clone()]);
    for (first, invalid) in [("bad..example", true), ("bastion.example", false)] {
        let jump = format!("ssh://ops@{first},admin@good.example");
        let fields = vec![host.clone(), cxf_field("jumpHost", &jump)];
        let source = parse("replacement", &[&jump], fields);
        check_connection_exchange(&healthy, &source, invalid, |item| {
            let fields = item.sections.iter().flat_map(|s| &s.fields);
            assert_eq!(fields.filter(|f| f.field_type == "password" && f.value == jump).count(), 1);
        });
    }
}

#[test]
fn retained_host_lines_and_ports_are_checked_without_replacing_the_connection() {
    for (provider, kind, host) in [
        ("cxf", "database", "mongodb://a.example,b.example/Orders"), ("cxf", "server", "app.example"),
        ("cli", "server", "app.example"), ("cli", "database", "db.example"),
        ("pux", "server", "app.example"), ("pux", "database", "db.example"),
    ] {
        let parse = |password: &str, host: &str, ports: &[&str]| {
            if provider != "cxf" {
                let mut fields = vec![OpField::plain("hostname", host), OpField::hidden("password", password)];
                fields.extend(ports.iter().map(|value| OpField::plain("port", value)));
                return onepassword(provider, kind, "Node", &[], &fields);
            }
            let mut fields = vec![cxf_field("host", host)];
            fields.extend(ports.iter().map(|value| cxf_field("port", value)));
            cxf_item("Node", &[], vec![account("ops", password, &[]), service(kind, fields)])
        };
        for (port, invalid) in [("6432", false), ("70000", true)] {
            let extra = format!("backup.example:{port}");
            let separator = if provider == "cxf" { "\n" } else { ";" };
            let hosts = format!("{host}{separator}{extra}");
            let source = parse("replacement", &hosts, &[]);
            check_connection_exchange(&parse("original", host, &[]), &source, invalid, |item| {
                assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == extra));
            });
            let source = parse("replacement", host, &["2222", port]);
            check_connection_exchange(&parse("original", host, &["2222"]), &source, invalid, |item| {
                assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == port && f.field_type == "text"));
            });
        }
    }
}

#[test]
fn explicitly_declared_alternate_hosts_are_validated_after_exchange() {
    for kind in ["server", "database"] {
        for provider in ["cxf", "cli", "pux"] {
            let parse = |password: &str, backup: Option<&str>| {
                if provider == "cxf" {
                    let mut fields = vec![cxf_field("host", "app.example")];
                    if let Some(host) = backup { fields.push(typed_field("host", "concealed-string", host)); }
                    cxf_item("Node", &[], vec![account("ops", password, &[]), service(kind, fields)])
                } else {
                    let mut fields = vec![OpField::plain("hostname", "app.example"), OpField::hidden("password", password)];
                    if let Some(list) = backup { fields.push(OpField::hidden("host", list)); }
                    onepassword(provider, kind, "Node", &[], &fields)
                }
            };
            let healthy = parse("original", None);
            for (port, invalid) in [("6432", false), ("70000", true)] {
                let alternate = format!("backup.example:{port}");
                let list = format!("replica.example:5432;{alternate}");
                let raw = if provider == "cxf" { &alternate } else { &list };
                check_connection_exchange(&healthy, &parse("replacement", Some(raw)), invalid, |item| {
                    assert_eq!(item.dev_meta.host, "app.example");
                    assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == *raw && f.field_type == "password"));
                });
            }
        }
    }
}

#[test]
fn an_invalid_protected_port_still_blocks_overwrite_after_storage_and_exchange() {
    for kind in ["server", "database"] {
        let parse = |password: &str, port: Option<&str>| {
            let mut fields = vec![cxf_field("host", "app.example")];
            if let Some(port) = port { fields.push(typed_field("port", "concealed-string", port)); }
            cxf_item("Node", &[], vec![account("ops", password, &[]), service(kind, fields)])
        };
        let healthy = parse("original", None);
        for (port, invalid) in [("70000", true), ("0", true), ("02222", false)] {
            check_connection_exchange(&healthy, &parse("replacement", Some(port)), invalid, |item| {
                assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == port));
            });
        }
    }
}

#[test]
fn required_connection_values_use_the_exchange_id_even_when_renamed() {
    for role in ["serverPort", "databasePort", "engine", "databaseName", "serverHost", "databaseHost"] {
        for absent in [true, false] {
            let id = crate::base64url_encode(format!("keyfold.url.{role}.1").as_bytes());
            let mut fields = vec![("id", jstr(&id)), ("label", jstr("Renamed")), ("fieldType", jstr("concealed-string"))];
            if !absent { fields.push(("value", JsonValue::Null)); }
            let payload = group("keyfold.user", "Other", vec![obj(fields), cxf_field("Keep", "ordinary")]);
            for exporter in ["app.keyfold", "other.example"] {
                let items = cxf_from_exporter("Node", None, vec![
                    basic_auth("ops", &[]), service("database", vec![cxf_field("host", "db.example")]), payload.clone(),
                ], Some(exporter));
                assert_eq!(items[0].has_damaged_credentials, exporter == "app.keyfold", "{role} {exporter}");
            }
        }
    }
}

#[test]
fn conflicting_protected_parameters_are_not_missing_settings() {
    for (label, first, second) in [
        ("databaseName", "Orders", "orders"), ("port", "6432", "7432"), ("dbEngine", "MySQL", "PostgreSQL"),
    ] {
        let parse = |values: &[&str], visible: Option<&str>, reverse: bool| {
            let mut fields = vec![cxf_field("host", "db.example")];
            if label != "dbEngine" { fields.push(cxf_field("dbEngine", "PostgreSQL")); }
            if label != "port" { fields.push(typed_field("port", "concealed-string", "6432")); }
            if let Some(value) = visible { fields.push(cxf_field(label, value)); }
            fields.extend(values.iter().map(|value| typed_field(label, "concealed-string", value)));
            if reverse { fields.reverse(); }
            cxf_database(&[], &fields, &[]).remove(0)
        };
        let mut healthy = parse(&[], None, false);
        healthy.password = "original".into();
        let mut store = MemoryStore::with_default_vault();
        let mut opts = options("skip");
        opts.vault_mode = "single".into();
        commit_migration(&mut store, &[healthy], &opts);
        let conflict = parse(&[first, second], None, false);
        assert_eq!(duplicate_flags(&store.items, std::slice::from_ref(&conflict), None), [false], "{label}");
        assert!(conflict.has_damaged_credentials && conflict.dev_meta.host.is_empty());
        assert_eq!(commit_migration(&mut store, &[conflict], &opts).report.imported_count, 1);
        assert!(store.items.iter().any(|i| i.password == "original" && i.dev_meta.host == "db.example"));
        let unresolved = store.items.iter().find(|i| i.dev_meta.host.is_empty()).unwrap();
        let restored = export_stored_cxf(std::slice::from_ref(unresolved));
        assert!(restored[0].has_damaged_credentials);
        for value in [first, second] {
            assert!(restored[0].sections.iter().flat_map(|s| &s.fields)
                .any(|f| f.value == value && f.field_type == "password"));
        }
        for batch in [restored, vec![parse(&[first, second], None, true)]] {
            check_independent_import(&store, &batch, &opts, 1);
        }
        // Filling a visible slot cannot hide a disagreement between
        // protected fields, regardless of which value occurs first.
        let visible = parse(&[], Some(first), false);
        let mut target = MemoryStore::with_default_vault();
        commit_migration(&mut target, &[visible], &opts);
        for reverse in [false, true] {
            let item = parse(&[first, second], Some(first), reverse);
            assert!(item.has_damaged_credentials && item.dev_meta.host.is_empty(), "{label} {reverse}");
            assert_eq!(duplicate_flags(&target.items, std::slice::from_ref(&item), None), [false]);
            let fields = item.sections.iter().flat_map(|s| &s.fields);
            assert!(fields.clone().any(|f| f.value == first && f.field_type == "text"));
            for value in [first, second] {
                assert!(fields.clone().any(|f| f.value == value && f.field_type == "password"));
            }
        }
    }
}

#[test]
fn blank_visible_settings_cannot_override_protected_constraints() {
    for (label, value, fallback) in [
        ("port", "6432", "postgresql://db.example:5432/Orders"),
        ("dbEngine", "MySQL", "postgresql://db.example:5432/Orders"),
    ] {
        let parse = |blank: Option<&str>| {
            let mut fields = vec![cxf_field("host", "db.example")];
            if let Some(text) = blank { fields.push(cxf_field(label, text)); }
            fields.push(typed_field(label, "concealed-string", value));
            cxf_database(&[fallback], &fields, &[])
        };
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &parse(None), &options("skip"));
        let baseline = database_url(&store.items[0]);
        for blank in ["  ", "\t", "\u{3000}"] {
            let batch = parse(Some(blank));
            assert_eq!(duplicate_flags(&store.items, &batch, None), [true], "{label}");
            assert!(batch[0].dev_meta.port.is_empty() && batch[0].dev_meta.db_engine.is_empty());
            assert!(has_database_url(&batch[0], fallback));
            let mut imported = MemoryStore::with_default_vault();
            commit_migration(&mut imported, &batch, &options("skip"));
            assert_eq!(database_url(&imported.items[0]), baseline);
            assert_eq!(duplicate_flags(&store.items, &export_stored_cxf(&imported.items), None), [true]);
        }
    }
}

#[test]
fn edited_protected_parameters_never_silently_select_a_default() {
    for (kind, slot, first, other, conflict) in [
        ("server", "port", "02222", Some("2222"), "3333"),
        ("database", "port", "06432", Some("6432"), "7432"),
        ("database", "dbEngine", "MySQL", Some("mysql"), "PostgreSQL"),
        ("database", "databaseName", "Orders", Some("Orders"), "orders"),
        ("server", "port", "2222", None, "70000"),
        ("database", "port", "6432", None, "0"),
    ] {
        let mut params = vec![cxf_field("host", "app.example"), typed_field(slot, "concealed-string", first)];
        if let Some(value) = other { params.push(typed_field(slot, "concealed-string", value)); }
        let source = cxf_item("Node", &[], vec![basic_auth("ops", &[]), service(kind, params)]);
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &source, &options("skip"));
        let saved = &mut store.items[0];
        let fields = || saved.sections.iter().flat_map(|s| &s.fields);
        let id = fields().find(|f| f.value == first).unwrap().id.clone();
        if let Some(value) = other {
            assert!(fields().any(|f| f.value == value && f.id != id), "{slot}");
        }
        for (value, usable) in [(first, true), (conflict, false), (first, true)] {
            let edited = saved.sections.iter_mut().flat_map(|s| &mut s.fields).find(|f| f.id == id).unwrap();
            edited.value = value.to_owned();
            let fields = saved.sections.iter().flat_map(|s| &s.fields).map(|f| (f.id.as_str(), f.value.as_str()));
            let meta = &saved.dev_meta;
            if kind == "database" {
                let env = crate::database_cli_environment(meta.into(), fields, "ops", "", "");
                assert_eq!(env.contains_key("DATABASE_URL"), usable, "{slot}");
                assert_eq!(env.contains_key("DB_HOST"), usable);
                assert_eq!(env["DB_USER"], "ops");
                if !usable { assert!(!env.contains_key("DB_PORT")); }
            } else {
                let ssh = crate::resolve_ssh_connection(&meta.host, &meta.port, "", "ops", fields);
                if usable {
                    assert_eq!(ssh.command, "ssh ops@app.example -p 2222");
                } else {
                    assert!(ssh.command.is_empty() && ssh.hint.is_empty() && ssh.host.is_empty() && ssh.port.is_empty());
                }
            }
        }
    }
}

#[test]
fn repeated_protected_ports_agree_by_value_and_retain_the_source_spelling() {
    for kind in ["server", "database"] {
        let parse = |fields: Vec<_>| cxf_item("Node", &[], vec![
            basic_auth("ops", &[]), service(kind, fields),
        ]).remove(0);
        let host = cxf_field("host", "app.example");
        let hidden = parse(vec![host.clone(), typed_field("port", "concealed-string", "02222"),
                                typed_field("port", "concealed-string", "2222")]);
        let visible = |port| parse(vec![host.clone(), cxf_field("port", port)]);
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &[hidden], &options("skip"));
        assert_eq!(duplicate_flags(&store.items, &[visible("2222"), visible("22")], None), [false, false]);
        let saved = &store.items[0];
        if kind == "database" {
            assert_eq!(database_url(saved), "postgresql://app.example:2222/");
        } else {
            let fields = saved.sections.iter().flat_map(|s| &s.fields).map(|f| (f.id.as_str(), f.value.as_str()));
            let ssh = crate::resolve_ssh_connection(&saved.dev_meta.host, &saved.dev_meta.port, "", "ops", fields);
            assert_eq!(ssh.command, "ssh ops@app.example -p 2222");
        }
        let restored = export_stored_cxf(&store.items);
        assert_eq!(duplicate_flags(&store.items, &restored, None), [true]);
        for value in ["02222", "2222"] {
            assert!(restored[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.value == value && f.field_type == "password"));
        }
    }
}

#[test]
fn repeated_engine_labels_use_the_recognized_engine_without_rewriting_either_field() {
    let parse = |engines: &[&str]| {
        let mut fields = vec![cxf_field("host", "db.example")];
        fields.extend(engines.iter().map(|value| typed_field("dbEngine", "concealed-string", value)));
        cxf_database(&[], &fields, &[]).remove(0)
    };
    let mut store = MemoryStore::with_default_vault();
    let labels = ["MySQL", "mysql"];
    commit_migration(&mut store, &[parse(&labels)], &options("skip"));
    assert_eq!(database_url(&store.items[0]), "mysql://db.example:3306/");
    let alternatives = [parse(&["MySQL"]), parse(&["mysql", "MySQL"]), parse(&["PostgreSQL"])];
    assert_eq!(duplicate_flags(&store.items, &alternatives, None), [false, false, false]);
    let exported = export_stored_cxf(&store.items);
    for label in labels {
        assert!(exported[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == label));
    }
}

#[test]
fn additional_host_lines_are_checked_against_the_effective_connection() {
    for (kind, port, same, other) in [
        ("server", Some("6432"), "ssh://db.example:6432", "ssh://db.example:6433"),
        ("database", Some("6432"), "postgresql://db.example:6432/Orders", "postgresql://db.example:6432/orders"),
        ("database", None, "postgresql://db.example:5432/Orders", "postgresql://db.example:6432/Orders"),
    ] {
        for mut fields in [
            vec![cxf_field("host", &format!("db.example\n{same}\n{other}"))],
            vec![cxf_field("host", "db.example"), cxf_field("host", same), cxf_field("host", other)],
        ] {
            if let Some(value) = port {
                fields.push(typed_field("port", "concealed-string", value));
            }
            if kind == "database" {
                fields.push(cxf_field("dbEngine", "PostgreSQL"));
                fields.push(typed_field("databaseName", "concealed-string", "Orders"));
            }
            let source = cxf_item("Node", &[], vec![basic_auth("ops", &[]), service(kind, fields)]);
            for batch in [&source, &cxf_round_trip(&source)] {
                assert!(batch[0].dev_meta.port.is_empty() && batch[0].dev_meta.database_name.is_empty());
                let visible = |url| batch[0].sections.iter().flat_map(|s| &s.fields).any(|f|
                    f.field_type != "password" && f.value == url);
                assert!(!visible(same), "{same}");
                assert!(visible(other), "{other}");
            }
        }
    }
}

#[test]
fn missing_scheme_cannot_expose_parameters_or_supply_a_different_driver() {
    for provider in ["cli", "pux"] {
        for scheme in ["mssql", "postgresql", "jdbc:postgresql"] {
            let host = format!("{scheme}://db.example");
            let same = "db.example:1433/Orders";
            let other = "mysql://db.example:1433/Orders";
            let fields = [
                OpField::plain("hostname", &host),
                OpField::hidden("port", "1433"), OpField::hidden("database", "Orders"),
                OpField::plain("host", same).labeled("Endpoint"),
                OpField::plain("host", other).labeled("Replica"),
            ];
            let items = onepassword(provider, "database", "DB", &[], &fields);
            for item in [&items[0], &cxf_round_trip(&items)[0]] {
                assert_eq!(item.dev_meta.host, host);
                assert!(item.dev_meta.port.is_empty() && item.dev_meta.database_name.is_empty());
                let fields = item.sections.iter().flat_map(|s| &s.fields);
                assert!(fields.clone().any(|f| f.value == same && f.field_type == "password"), "{provider} {scheme}");
                assert!(fields.clone().any(|f| f.value == other && f.field_type != "password"));
            }
        }
    }
}

#[test]
fn visible_template_hosts_share_the_protection_of_the_connection_they_repeat() {
    for (provider, engine, host, scheme) in [
        ("cli", "", "db.example", "postgresql"), ("pux", "", "db.example", "postgresql"),
        ("cli", "PostgreSQL", "db.example", "postgresql"), ("pux", "PostgreSQL", "db.example", "postgresql"),
        ("cli", "", "mssql://db.example", "mssql"), ("pux", "", "mssql://db.example", "mssql"),
        ("cli", "", "MSSQL://db.example", "mssql"), ("pux", "", "mssql://db.example", "MSSQL"),
        ("cli", "PostgreSQL", "JDBC:postgresql://db.example", "jdbc:PostgreSQL"),
        ("pux", "PostgreSQL", "jdbc:POSTGRESQL://db.example", "JDBC:postgresql"),
    ] {
        let same = format!("{scheme}://db.example:6432/Orders");
        let other = format!("{scheme}://db.example:6432/orders");
        let mut fields = vec![
            OpField::plain("hostname", host),
            OpField::plain("host", &same).labeled("Endpoint"), OpField::plain("host", &other).labeled("Replica"),
            OpField::hidden("port", "6432"), OpField::hidden("database", "Orders"),
        ];
        if !engine.is_empty() { fields.push(OpField::plain("database_type", engine)); }
        let source = onepassword(provider, "database", "Orders", &[], &fields);
        for batch in [&source, &cxf_round_trip(&source)] {
            let item = &batch[0];
            assert_eq!(item.dev_meta.host, host);
            assert_eq!(item.dev_meta.db_engine, engine);
            let fields = item.sections.iter().flat_map(|s| &s.fields);
            assert!(fields.clone().any(|f| f.label == "Endpoint" && f.value == same && f.field_type == "password"), "{provider}");
            assert!(fields.clone().any(|f| f.label == "Replica" && f.value == other && f.field_type != "password"));
        }
    }
}

#[test]
fn retained_hosts_protect_repeated_addresses_without_binding() {
    for provider in ["cxf", "cli", "pux", "cxf-url"] {
        let same = "postgresql://db.example:6432/Orders";
        let other = "postgresql://db.example:6432/orders";
        let host = if provider == "cxf-url" { same } else { "postgresql://db.example" };
        let host_type = if provider == "cxf-url" { "url" } else { "concealed-string" };
        let urls = [same, other];
        let source = match provider {
            "cxf" | "cxf-url" => cxf_database(&urls, &[
                typed_field("host", host_type, host), typed_field("port", "concealed-string", "6432"),
                typed_field("databaseName", "concealed-string", "Orders"),
            ], &[]),
            _ => onepassword(provider, "database", "Orders", &urls, &[
                OpField::hidden("hostname", host), OpField::hidden("port", "6432"), OpField::hidden("database", "Orders"),
            ]),
        };
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &source, &options("skip"));
        for batch in [&source, &export_stored_cxf(&store.items)] {
            let item = &batch[0];
            assert!(item.dev_meta.host.is_empty() && item.dev_meta.port.is_empty() && item.dev_meta.database_name.is_empty());
            let fields = item.sections.iter().flat_map(|s| &s.fields);
            assert!(fields.clone().any(|f| f.value == same && f.field_type == "password"), "{provider}");
            assert!(!fields.clone().any(|f| f.value == same && f.field_type != "password"), "{provider}");
            assert!(has_database_url(item, other));
            assert_eq!(duplicate_flags(&store.items, batch, None), [true]);
        }
    }
}

#[test]
fn an_explicit_web_host_keeps_its_port_protected_beside_a_management_website() {
    let passkey = cxf_passkey("db.example", "web");
    for prefix in ["http", "https"] {
        let host = format!("{prefix}://db.example:6432");
        let admin = "https://db.example:6432/admin";
        for extra in [&[][..], std::slice::from_ref(&passkey)] {
            let items = cxf_database(&[&host, admin], &[
                typed_field("host", "url", &host), typed_field("port", "concealed-string", "6432"),
            ], extra);
            for batch in [&items, &cxf_round_trip(&items)] {
                let item = batch.iter().find(|i| i.item_kind == "database").unwrap();
                assert!(item.dev_meta.host.is_empty() && item.dev_meta.port.is_empty() && item.dev_meta.db_engine.is_empty());
                let fields = batch.iter().flat_map(|i| &i.sections).flat_map(|s| &s.fields);
                assert!(fields.clone().any(|f| f.value == host && f.field_type == "password"));
                assert!(!fields.clone().any(|f| f.value == host && f.field_type != "password"));
                assert!(fields.clone().any(|f| f.value == admin && f.field_type != "password"));
            }
        }
    }
}

#[test]
fn the_source_host_keeps_its_protection_when_the_protocol_is_completed() {
    let host = "https://db.example:6432";
    for (candidate, expected_host, engine) in [
        ("postgresql://db.example:6432/Orders", "db.example", "PostgreSQL"),
        ("postgresql://db.example/Orders", "https://db.example", ""),
    ] {
        let urls = [candidate, "https://db.example:6432/admin"];
        for provider in ["cxf", "cli", "pux"] {
            let items = if provider == "cxf" {
                cxf_database(&urls, &[cxf_field("host", host), cxf_field("host", host),
                    typed_field("port", "concealed-string", "6432")], &[])
            } else {
                onepassword(provider, "database", "Node", &urls, &[
                    OpField::plain("hostname", host), OpField::plain("host", host), OpField::hidden("port", "6432"),
                ])
            };
            for batch in [&items, &cxf_round_trip(&items)] {
                let item = &batch[0];
                assert_eq!(item.dev_meta.host, expected_host, "{provider} {candidate}");
                assert_eq!(item.dev_meta.db_engine, engine);
                if engine.is_empty() {
                    assert!(item.dev_meta.database_name.is_empty());
                    assert!(has_database_url(item, candidate));
                } else {
                    assert_eq!(item.dev_meta.database_name, "Orders");
                }
                assert!(item.dev_meta.port.is_empty());
                let fields = item.sections.iter().flat_map(|s| &s.fields);
                assert!(fields.clone().any(|f| f.value == host && f.field_type == "password"), "{provider}");
                assert!(!fields.clone().any(|f| f.value == host && f.field_type != "password"), "{provider}");
                assert!(fields.clone().any(|f| f.value == urls[1] && f.field_type != "password"));
            }
        }
    }
}

#[test]
fn an_ssh_path_stays_on_the_original_address_without_exposing_its_protected_port() {
    let host = "ssh://app.example:2222/home/ops";
    let other = "ssh://app.example:2223/home/ops";
    for provider in ["cxf", "cxf-scope", "cxf-placeholder", "cli", "pux"] {
        let items = if provider.starts_with("cxf") {
            let primary = if provider == "cxf" { host } else { "app.example" };
            let mut urls = vec![other];
            if provider == "cxf-scope" { urls.push(host); }
            let mut credentials = vec![basic_auth("ops", &[]), service("server", vec![
                cxf_field("host", primary), typed_field("port", "concealed-string", "2222"),
            ])];
            if provider == "cxf-placeholder" { credentials.push(placeholder(&[host])); }
            cxf_item("Server", &urls, credentials)
        } else {
            onepassword(provider, "server", "Server", &[other], &[
                OpField::plain("hostname", host), OpField::hidden("port", "2222"),
            ])
        };
        for batch in [&items, &cxf_round_trip(&items)] {
            let item = &batch[0];
            assert_eq!(item.dev_meta.host, "app.example");
            assert!(item.dev_meta.port.is_empty());
            let fields = item.sections.iter().flat_map(|s| &s.fields);
            assert!(fields.clone().any(|f| f.value == host && f.field_type == "password"), "{provider}");
            assert!(fields.clone().any(|f| f.value == other && f.field_type != "password"));
        }
    }
}

#[test]
fn supplementing_an_unbound_server_preserves_its_protected_port() {
    for (address, port) in [("app.example", "2222"), ("app.example:22", "22")] {
        let source = cxf_item("Node", &[], vec![basic_auth("ops", &[]), service("server", vec![
            typed_field("port", "concealed-string", "2222"),
        ])]);
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &source, &options("skip"));
        let saved = &mut store.items[0];
        let edited = editor_for(saved).parse_server_address(&saved.dev_meta.host, &saved.dev_meta.port, address).unwrap();
        saved.dev_meta.host = edited.host;
        saved.dev_meta.port = edited.port;
        let incoming = |value| cxf_item("Node", &[], vec![basic_auth("ops", &[]), service("server", vec![
            cxf_field("host", "app.example"), cxf_field("port", value),
        ])]).remove(0);
        assert_eq!(duplicate_flags(&store.items, &[incoming("2222"), incoming("22")], None), [false, false]);
        let saved = &mut store.items[0];
        let m = &saved.dev_meta;
        let second = editor_for(saved).parse_server_address(&m.host, &m.port, "ops@app.example").unwrap();
        assert_eq!(second.username, "ops");
        saved.dev_meta.port = second.port;
        let fields = saved.sections.iter().flat_map(|s| &s.fields).map(|f| (f.id.as_str(), f.value.as_str()));
        let ssh = crate::resolve_ssh_connection(&second.host, &saved.dev_meta.port, "", &second.username, fields);
        assert_eq!(ssh.port, port, "{address}");
    }
}

#[test]
fn imported_driver_and_engine_must_agree_regardless_of_visibility() {
    let uri = "mssql://db.example:1433/Orders";
    for provider in ["cxf", "cli", "pux"] {
        for concealed in [false, true] {
            let batch = if provider == "cxf" {
                let ty = if concealed { "concealed-string" } else { "string" };
                cxf_database(&[], &[cxf_field("host", uri), typed_field("dbEngine", ty, "MySQL")], &[])
            } else {
                let engine = if concealed { OpField::hidden } else { OpField::plain };
                onepassword(provider, "database", "Orders", &[], &[
                    OpField::plain("hostname", uri), engine("database_type", "MySQL"),
                    OpField::hidden("password", "pw"),
                ])
            };
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &batch, &options("skip")).report.imported_count, 1);
            let restored = export_stored_cxf(&store.items);
            for item in [&batch[0], &restored[0]] {
                assert!(item.dev_meta.host.is_empty(), "{provider}, concealed={concealed}");
                let fields = || item.sections.iter().flat_map(|s| &s.fields);
                assert!(fields().any(|f| f.value == uri));
                if concealed {
                    assert!(item.dev_meta.db_engine.is_empty());
                    assert!(fields().any(|f| f.field_type == "password" && f.value == "MySQL"));
                } else {
                    assert_eq!(item.dev_meta.db_engine, "MySQL");
                }
            }
            let saved = &mut store.items[0];
            let params = saved.sections.iter().flat_map(|s| &s.fields).map(|f| (f.id.as_str(), f.value.as_str()));
            let env = crate::database_cli_environment((&saved.dev_meta).into(), params, "", "", "");
            assert!(!env.contains_key("DATABASE_URL") && !env.contains_key("DB_HOST"));
            edit_database_address(saved, uri);
            assert_eq!(database_url(saved), uri);
        }
    }
}

#[test]
fn invalid_public_ports_are_visible_but_do_not_enable_a_default_connection() {
    for invalid in ["70000", "22\n2222", "badport"] {
        let ssh = crate::resolve_ssh_connection("host.example", invalid, "", "", std::iter::empty());
        assert_eq!(ssh.display_port, invalid);
        assert!(ssh.command.is_empty() && ssh.port.is_empty());
        let host = "db.example";
        let ep = crate::resolve_dev_endpoint(host, invalid);
        assert_eq!(ep.display_port(invalid), invalid);
        assert!(ep.port.is_empty());
        let db = || crate::DatabaseFields { host, port: invalid, db_engine: "MySQL", database_name: "Orders" };
        let env = crate::database_cli_environment(db(), std::iter::empty(), "", "", "");
        assert!(!env.contains_key("DATABASE_URL") && !env.contains_key("DB_PORT"));

        // An invalid port was never offered in the editable address. A change
        // elsewhere on that address does not constitute a correction.
        let editor = crate::EndpointEditor::default();
        for address in ["db.example/Reports", "mysql://new.example/Reports"] {
            let next = editor.parse_database_address(db(), address, "", "").unwrap().fields;
            assert_eq!(next.port, invalid);
            assert_eq!(next.database_name, "Reports");
            let saved = || crate::DatabaseFields {
                host: next.host.as_str(), port: next.port.as_str(),
                db_engine: next.db_engine.as_str(), database_name: next.database_name.as_str(),
            };
            let env = crate::database_cli_environment(saved(), std::iter::empty(), "", "", "");
            assert!(!env.contains_key("DATABASE_URL"));
            let fixed = editor.parse_database_address(saved(), "db.example:3306/Reports", "", "").unwrap();
            assert_eq!(fixed.fields.port, "3306");
        }
        for old in ["host.example", ""] {
            let next = editor.parse_server_address(old, invalid, "new.example").unwrap();
            assert_eq!(next.port, invalid);
            let fixed = editor.parse_server_address(&next.host, &next.port, "new.example:22").unwrap();
            assert_eq!(fixed.port, "22");
        }
    }
}

#[test]
fn explicit_driver_survives_a_hidden_engine_and_exchange_without_acquiring_a_default_port() {
    for provider in ["cxf", "cli", "pux"] {
        let original = match provider {
            "cxf" => cxf_database(&[], &[cxf_field("host", "old.example"), typed_field("dbEngine", "concealed-string", "MySQL")], &[]),
            _ => onepassword(provider, "database", "Orders", &[], &[
                OpField::plain("hostname", "old.example"), OpField::hidden("database_type", "MySQL"),
                OpField::hidden("password", "pw"),
            ]),
        };
        let mut store = MemoryStore::with_default_vault();
        assert_eq!(commit_migration(&mut store, &original, &options("skip")).report.imported_count, 1);
        let saved = &store.items[0];
        let editor = crate::EndpointEditor::from_field_ids(saved.sections.iter().flat_map(|s| &s.fields).map(|f| f.id.as_str()));
        let connection = |item: &LoginItem| {
            let fields = item.sections.iter().flat_map(|s| &s.fields).map(|f| (f.id.as_str(), f.value.as_str()));
            crate::database_cli_environment((&item.dev_meta).into(), fields, "", "", "")
        };
        assert_eq!(connection(saved)["DATABASE_URL"], "mysql://old.example:3306/");
        for (scheme, port) in [("mssql", ":1433"), ("mssql+pyodbc", ":5432"), ("jdbc:sqlserver", ""), ("OtherDB", "")] {
            let uri = format!("{scheme}://new.example{port}/Sales%20Europe");
            let edited = editor.parse_database_address((&saved.dev_meta).into(), &uri, "", "").unwrap().fields;
            let mut changed = saved.clone();
            let m = &mut changed.dev_meta;
            m.host = edited.host;
            m.port = edited.port;
            m.db_engine = edited.db_engine;
            m.database_name = edited.database_name;
            assert_eq!(connection(&changed)["DATABASE_URL"], uri);
            let mut reimport = MemoryStore::with_default_vault();
            let batch = export_stored_cxf(std::slice::from_ref(&changed));
            assert_eq!(commit_migration(&mut reimport, &batch, &options("skip")).report.imported_count, 1);
            for item in [&changed, &reimport.items[0]] {
                let m = &item.dev_meta;
                let db = editor.display_database(m.into());
                assert_eq!(db.scheme, scheme);
                assert!(db.db_engine.is_empty() && m.db_engine.is_empty());
                assert_eq!(db.host_prefix(), format!("{scheme}://"));
                assert_eq!(connection(item)["DATABASE_URL"], uri);
                assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == ExtraFieldType::Password && f.value == "MySQL"));
            }
        }
    }
}

#[test]
fn protected_template_parameters_constrain_the_connection_before_url_selection() {
    for provider in ["cxf", "cli", "pux"] {
        for (name, path) in [("Orders", "Orders"), ("orders", "orders"), (" ", "%20")] {
            let urls = ["postgresql://db.example:5432/Default", "postgresql://db.example:6432/Orders"];
            let original = match provider {
                "cxf" => cxf_database(&urls, &[
                    cxf_field("host", "db.example"), cxf_field("dbEngine", "PostgreSQL"),
                    typed_field("databaseName", "concealed-string", name),
                    typed_field("port", "concealed-string", "6432"),
                ], &[]),
                _ => onepassword(provider, "database", "Orders", &urls, &[
                    OpField::plain("hostname", "db.example"), OpField::plain("database_type", "PostgreSQL"),
                    OpField::hidden("database", name), OpField::hidden("port", "6432"),
                    OpField::hidden("password", "pw"),
                ]),
            };
            let item = &original[0];
            assert_eq!(item.dev_meta.host, "db.example");
            assert!(item.dev_meta.port.is_empty() && item.dev_meta.database_name.is_empty(), "{provider}");
            assert!(has_database_url(item, urls[0]));
            assert_eq!(has_database_url(item, urls[1]), name != "Orders");
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &original, &options("skip")).report.imported_count, 1);
            let saved = &store.items[0];
            let fields = || saved.sections.iter().flat_map(|s| &s.fields).map(|f| (f.id.as_str(), f.value.as_str()));
            let env = crate::database_cli_environment((&saved.dev_meta).into(), fields(), "a@b", "p:/%", "require");
            assert_eq!(env["DATABASE_URL"], format!("postgresql://a%40b:p%3A%2F%25@db.example:6432/{path}?sslmode=require"));
            assert_eq!(env["DB_NAME"], name);
            assert_eq!(env["DB_PORT"], "6432");
            assert_eq!(env["DB_PASSWORD"], "p:/%");
            let edited = editor_for(saved).parse_database_address((&saved.dev_meta).into(), "db.example/Reports", "", "").unwrap();
            let revised = crate::database_cli_environment(crate::DatabaseFields {
                host: &edited.fields.host, port: &edited.fields.port,
                db_engine: &edited.fields.db_engine, database_name: &edited.fields.database_name,
            }, fields(), "", "", "");
            assert_eq!(revised["DATABASE_URL"], "postgresql://db.example:6432/Reports");
            let exported = export_stored_cxf(&store.items);
            assert_eq!(duplicate_flags(&store.items, &exported, None), [true]);
            for value in [name, "6432"] {
                let matches = exported[0].sections.iter().flat_map(|s| &s.fields).filter(|f| f.value == value);
                assert_eq!(matches.map(|f| f.field_type.as_str()).collect::<Vec<_>>(), ["password"]);
            }
        }
    }
}

#[test]
fn concealed_onepassword_parameters_outrank_custom_labels_in_either_order() {
    for provider in ["cli", "pux"] {
        for kind in ["database", "server"] {
            let parse = |port: &str, name: &str, reverse: bool| {
                let mut fields = vec![
                    OpField::plain("custom1", "9999").labeled("Port"),
                    OpField::hidden("hostname", "db.example"), OpField::hidden("port", port),
                    OpField::hidden("password", "pw"),
                ];
                if kind == "database" {
                    fields.push(OpField::plain("custom2", "Default").labeled("Database"));
                    fields.push(OpField::hidden("database", name));
                }
                if reverse { fields.reverse(); }
                onepassword(provider, kind, "Node", &[], &fields).remove(0)
            };
            let mut batch = vec![parse("6432", "Orders", true), parse("6433", "Orders", false)];
            if kind == "database" { batch.push(parse("6432", "orders", false)); }
            let mut store = MemoryStore::with_default_vault();
            commit_migration(&mut store, &[parse("6432", "Orders", false)], &options("skip"));
            for entries in [&batch, &cxf_round_trip(&batch)] {
                assert_replay(&store, entries);
                assert!(entries.iter().all(|i| i.dev_meta.port.is_empty() && i.dev_meta.database_name.is_empty()));
            }
            assert_eq!(commit_migration(&mut store, &batch, &options("skip")).report.imported_count, batch.len());
        }
    }
}

#[test]
fn repeated_host_lines_use_the_declared_port_before_comparing_backups() {
    for (kind, scheme, port) in [("server", "ssh", "2222"), ("database", "postgresql", "6432")] {
        let parse = |primary: &str, backup: &str, explicit: &str, reverse: bool| {
            let at = |host: &str| format!("{scheme}://{host}.example");
            let main = at(primary);
            let spare = at(backup);
            let spare_port = if explicit.is_empty() { port } else { explicit };
            let lines = if explicit.is_empty() { main } else if reverse {
                format!("{main}:{explicit}\n{main}")
            } else {
                format!("{main}\n{main}:{explicit}")
            };
            cxf_item("Node", &[], vec![
                basic_auth("ops", &[]),
                service(kind, vec![typed_field("host", "concealed-string", &lines), cxf_field("port", port)]),
                placeholder(&[&spare, &format!("{spare}:{spare_port}")]),
            ]).remove(0)
        };
        for inline in [port, "8888"] {
            let batch = [parse("prod", "test", inline, false), parse("prod", "test", inline, true),
                         parse("test", "prod", inline, false)];
            let mut store = MemoryStore::with_default_vault();
            commit_migration(&mut store, &batch[..1], &options("skip"));
            let single = parse("prod", "test", "", false);
            assert_eq!(duplicate_flags(&store.items, &[single], None), [false]);
            for entries in [&batch[..], &cxf_round_trip(&batch)] {
                assert_replay(&store, entries);
            }
            assert_replay(&store, &batch);
        }
    }
}

#[test]
fn default_port_spelling_cannot_make_a_list_depend_on_line_order() {
    for (kind, scheme, default) in [("server", "ssh", "22"), ("database", "postgresql", "5432")] {
        for competing in [false, true] {
            let parse = |reverse: bool| {
                let bare = format!("{scheme}://prod.example");
                let explicit = format!("{bare}:{default}");
                let host = if reverse { format!("{explicit}\n{bare}") } else { format!("{bare}\n{explicit}") };
                let mut groups = vec![
                    basic_auth("admin", &[]),
                    service(kind, vec![typed_field("host", "concealed-string", &host), cxf_field("port", "2222")]),
                ];
                if competing { groups.push(service(kind, vec![cxf_field("host", "audit.example")])); }
                cxf_item("Node", &[], groups)
            };
            let mut store = MemoryStore::with_default_vault();
            commit_migration(&mut store, &parse(false), &options("skip"));
            let reverse = parse(true);
            assert_eq!(duplicate_flags(&store.items, &reverse, None), [false]);
            assert_eq!(duplicate_flags(&store.items, &cxf_round_trip(&reverse), None), [false]);
        }
    }
}

#[test]
fn secondary_declarations_keep_their_service_even_when_the_primary_group_has_no_host() {
    for (kind, label, field) in [
        ("database", "Keyfold Database", cxf_field("dbEngine", "PostgreSQL")),
        ("server", "Keyfold Server", cxf_field("port", "2222")),
    ] {
        for ty in ["string", "url", "concealed-string"] {
            let parse = |host: &str, marked: bool, first: bool| {
                let mut fields = vec![typed_field("host", ty, host)];
                if marked { fields.push(cxf_field("itemKind", kind)); }
                let mut credentials = vec![basic_auth("u", &[]), service(kind, vec![field.clone()]), group("", label, fields)];
                if first { credentials.swap(1, 2); }
                cxf_item("Node", &[], credentials).remove(0)
            };
            for marked in [true, false] {
                let items = [parse("prod.example", marked, true), parse("test.example", marked, true),
                    parse("prod.example", marked, false)];
                for batch in [&items[..], &cxf_round_trip(&items)] {
                    assert!(batch.iter().all(|item| item.dev_meta.host.is_empty() && !item.has_damaged_credentials));
                    let mut store = MemoryStore::with_default_vault();
                    assert_eq!(commit_migration(&mut store, &batch[..1], &options("skip")).report.imported_count, 1);
                    assert_replay(&store, batch);
                }
            }
        }
    }
}

#[test]
fn a_second_connection_with_its_own_parameters_cannot_replace_a_password() {
    for (owner, primary, kind, label, port) in [
        ("database", cxf_field("dbEngine", "PostgreSQL"), "server", "Keyfold Server", "2222"),
        ("database", cxf_field("dbEngine", "PostgreSQL"), "database", "Keyfold Database", "6432"),
        ("server", cxf_field("port", "22"), "server", "Keyfold Server", "2222"),
    ] {
        let parse = |password: &str, ty: &str, tagged: bool, first: bool, extra: Vec<JsonValue>| {
            let mut fields = vec![cxf_field("itemKind", kind), typed_field("host", ty, "db.example")];
            fields.extend(extra);
            let secondary = if tagged { service(kind, fields) } else { group("", label, fields) };
            let mut credentials = vec![account("user", password, &[]), service(owner, vec![primary.clone()]), secondary];
            if first { credentials.swap(1, 2); }
            cxf_item("Node", &[], credentials)
        };
        let healthy = cxf_item("Node", &[], vec![
            account("user", "original", &[]), service(owner, vec![]),
            group("", label, vec![cxf_field("itemKind", kind), cxf_field("host", "db.example")]),
        ]);
        let mut settings = vec![vec![cxf_field("port", port)]];
        if kind == "database" {
            settings.extend([
                vec![cxf_field("sslMode", "require")],
                vec![cxf_field("databaseName", "Orders")],
                vec![cxf_field("dbEngine", "MySQL")],
                vec![cxf_field("port", "6433"), cxf_field("databaseName", "orders")],
            ]);
        }
        for params in settings {
            for (tagged, first) in [(false, false), (false, true), (true, false), (true, true)] {
                for ty in ["string", "url", "concealed-string"] {
                    let existing = parse("original", ty, tagged, !first, params.clone());
                    let original = parse("replacement", ty, tagged, first, params.clone());
                    for items in [&original, &cxf_round_trip(&original)] {
                        // A bare backup and two independently configured
                        // services are different. Both passwords must survive.
                        let mut store = MemoryStore::with_default_vault();
                        assert!(!healthy[0].has_damaged_credentials);
                        assert_eq!(commit_migration(&mut store, &healthy, &options("skip")).report.imported_count, 1);
                        assert_eq!(duplicate_flags(&store.items, items, None), [false]);
                        assert_eq!(commit_migration(&mut store, &existing, &options("skip")).report.imported_count, 1);
                        assert_eq!(duplicate_flags(&store.items, items, None), [false]);
                        check_independent_import(&store, items, &options("skip"), 1);
                        let item = &items[0];
                        assert_eq!(item.item_kind, owner);
                        assert!(item.dev_meta.host.is_empty() && item.dev_meta.port.is_empty());
                        assert!(item.dev_meta.db_engine.is_empty() && item.dev_meta.database_name.is_empty());
                        let fields = item.sections.iter().flat_map(|s| &s.fields);
                        assert!(fields.clone().any(|f| f.value == primary.get_str("value").unwrap()));
                        assert!(fields.clone().any(|f| f.value == "db.example" && (ty != "concealed-string" || f.field_type == "password")));
                        for param in &params {
                            assert!(fields.clone().any(|f| f.value == param.get_str("value").unwrap()));
                        }
                        let mut store = MemoryStore::with_default_vault();
                        assert_eq!(commit_migration(&mut store, items, &options("skip")).report.imported_count, 1);
                        assert_eq!(store.items[0].password, "replacement");
                    }
                }
            }
        }
    }
}

// Check the same invariants before and after a vault write and export.
// Swapping the source groups must not change identity or elect a connection.
fn check_competing_groups(urls: &[&str], a: JsonValue, b: JsonValue, check_fields: impl Fn(&MigratedVaultItem)) {
    for (first, second) in [(&a, &b), (&b, &a)] {
        let parsed = cxf_item("Node", urls, vec![basic_auth("user", &[]), first.clone(), second.clone()]);
        let incoming = incoming_item_from_json(&parsed[0].to_json()).unwrap();
        let mut initial = MemoryStore::with_default_vault();
        assert_eq!(commit_migration(&mut initial, &[incoming], &options("skip")).report.imported_count, 1);
        for batch in [&parsed, &export_stored_cxf(&initial.items)] {
            let item = &batch[0];
            assert!(item.has_damaged_credentials);
            let m = &item.dev_meta;
            assert!(m.host.is_empty() && m.port.is_empty() && m.db_engine.is_empty());
            assert!(m.database_name.is_empty() && m.ssl_mode.is_empty());
            check_fields(item);
            assert_replay(&initial, batch);
        }
    }
}

#[test]
fn service_address_fields_allow_locations_while_ordinary_urls_stay_web_links() {
    use crate::RetainedFieldRole as Role;
    for role in [Role::Server, Role::Database, Role::ServerHost, Role::DatabaseHost] {
        for location in ["db.example:5432", "postgresql://db.example:5432/Orders",
                         "jdbc:postgresql://one:5432,two:5433/Reports", "ssh://[2001:db8::1]:2222"] {
            assert!(role.accepts_url_edit(location));
            assert!(!Role::None.accepts_url_edit(location));
        }
        for invalid in ["", "user:pw@db.example", "db.example:70000",
                        "postgresql://db.example/Orders?private=value", "db.example#details"] {
            assert!(!role.accepts_url_edit(invalid));
        }
    }
    assert!(Role::None.accepts_url_edit("HTTPS://site.example/path?query=ok"));
}

#[test]
fn retained_backup_hosts_stay_editable_after_export() {
    for kind in ["server", "database"] {
        let items = cxf_item("Prod", &[], vec![basic_auth("ops", &[]), service(kind, vec![
            typed_field("host", "concealed-string", "prod.example"), cxf_field("host", "backup.example"),
        ])]);
        for batch in [&items, &cxf_round_trip(&items)] {
            let fields = batch[0].sections.iter().flat_map(|s| &s.fields);
            assert!(fields.clone().any(|f| f.value == "prod.example" && f.field_type == "password"));
            let backup = fields.into_iter().find(|f| f.value == "backup.example").unwrap();
            assert_eq!(backup.field_type, "text");
            assert_eq!(backup.retained_role, if kind == "server" {
                crate::RetainedFieldRole::Server
            } else {
                crate::RetainedFieldRole::Database
            });
        }
    }
}

#[test]
fn retained_onepassword_conflicts_report_malformed_fields_separately() {
    for source in ["pux", "cli"] {
        for broken in [false, true] {
            let mut fields = vec![
                OpField::hidden("database", "Orders"), OpField::hidden("dbname", "orders"),
                OpField::plain("hostname", "db.example"), OpField::hidden("password", "pw"),
            ];
            if broken { fields.push(OpField::plain("port", "70000")); }
            let preview = onepassword_preview(source, "database", "DB:Ops", &[], &fields);
            let item = &preview.items[0];
            assert!(item.has_damaged_credentials && item.dev_meta.host.is_empty());
            for value in ["Orders", "orders"] {
                assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == value && f.field_type == "password"));
            }
            assert_eq!(preview.summary.warnings.iter().any(|w| w == "review_input:port:DB:Ops"), broken, "{source}");
            assert!(!preview.summary.warnings.iter().any(|w| w.contains("skipped")));
            assert!(preview.summary.warnings.iter().any(|w| w == "multiple_connections:DB:Ops"));
        }
    }
}

#[test]
fn preserved_connections_need_review_without_counting_as_a_dropped_credential() {
    let connection = |host| service("database", vec![cxf_field("host", host), cxf_field("port", "6432")]);
    let address = "postgresql://dba:pw@db.example/Orders";
    for (host, dropped) in [("a.example", false), ("a.example", true), (address, false), (address, true)] {
        let mut credentials = vec![basic_auth("dba", &[]), connection(host), connection("b.example")];
        if dropped { credentials.push(unsupported_credential()); }
        let preview = cxf_preview("DB:Ops", None, credentials, None);
        assert_eq!(preview.summary.skipped_count, 0);
        assert_eq!(preview.summary.warnings[0] == "credential_not_imported", dropped);
        assert_eq!(preview.summary.warnings.iter().any(|w| w.ends_with(":third-party")), dropped);
        assert!(preview.summary.warnings.iter().any(|w| w == "multiple_connections:DB:Ops"));
        assert_eq!(preview.items.len(), 1);
        assert!(preview.items[0].has_damaged_credentials);
        assert!(preview.items[0].dev_meta.host.is_empty());
        if host == address {
            assert!(preview.items[0].sections.iter().flat_map(|s| &s.fields)
                .any(|f| f.field_type == "password" && f.value == address));
            assert!(preview.summary.warnings.iter().any(|w| w == "url_embedded_userinfo:DB:Ops"));
        }
    }
}

#[test]
fn a_driver_in_a_declared_database_host_is_a_setting_even_without_a_port() {
    let primary = service("database", vec![cxf_field("dbEngine", "PostgreSQL"), cxf_field("host", "prod.example")]);
    for (host, ambiguous) in [
        ("test.example", false), ("https://admin.example", false),
        ("mssql://test.example", true), ("mssql://test.example:1433", true), ("OtherDB://test.example", true),
    ] {
        let other = group("", "Keyfold Database", vec![cxf_field("itemKind", "database"), cxf_field("host", host)]);
        for groups in [[primary.clone(), other.clone()], [other, primary.clone()]] {
            let items = cxf_item("Orders", &[], [vec![basic_auth("dba", &[])], groups.to_vec()].concat());
            for batch in [&items, &cxf_round_trip(&items)] {
                let item = &batch[0];
                assert_eq!(item.has_damaged_credentials, ambiguous, "{host}");
                assert_eq!(item.dev_meta.host.is_empty(), ambiguous, "{host}");
                if ambiguous {
                    assert!(item.dev_meta.db_engine.is_empty());
                    for original in ["prod.example", "PostgreSQL", host] {
                        assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == original));
                    }
                }
            }
        }
    }
}

#[test]
fn competing_connections_keep_their_fields_without_electing_a_primary_host() {
    let prod = group("keyfold.meta.database", "Production", vec![
        cxf_field("host", "prod.example"), cxf_field("port", "6432"),
        cxf_field("dbEngine", "PostgreSQL"), cxf_field("databaseName", "Orders"),
    ]);
    let test = group("keyfold.meta.database", "Testing", vec![
        typed_field("host", "concealed-string", "test.example"), cxf_field("port", "15432"),
        cxf_field("sslMode", "require"), cxf_field("databaseName", "orders"),
    ]);
    check_competing_groups(&["https://admin.example"], prod, test, |item| {
        for (name, values) in [
            ("Production", ["prod.example", "6432", "PostgreSQL", "Orders"]),
            ("Testing", ["test.example", "15432", "require", "orders"]),
        ] {
            let section = item.sections.iter().find(|s| s.name == name).unwrap();
            assert!(values.iter().all(|v| section.fields.iter().any(|f| f.value == *v)));
            let host = section.fields.iter().find(|f| f.value == values[0]).unwrap();
            assert_eq!(host.field_type, if name == "Production" { "text" } else { "password" });
            assert!(matches!(host.retained_role, crate::RetainedFieldRole::Unresolved(
                crate::ConnectionField::DatabaseHost(_), _
            )));
        }
    });
}

#[test]
fn a_named_backup_with_a_literal_database_name_is_another_connection() {
    let primary = service("database", vec![cxf_field("host", "main.example")]);
    let other = group("", "Keyfold Database", vec![
        cxf_field("itemKind", "database"), cxf_field("host", "other.example"),
        typed_field("databaseName", "concealed-string", " "),
    ]);
    check_competing_groups(&[], primary, other, |item| {
        assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == " " && f.field_type == "password"));
    });
}

#[test]
fn unbound_connection_groups_compare_numeric_ports_and_literal_names() {
    let parse = |port: &str, name: &str| cxf_database(&[], &[
        cxf_field("dbEngine", "PostgreSQL"), typed_field("port", "concealed-string", port),
        cxf_field("databaseName", name),
    ], &[service("database", vec![cxf_field("host", "db.example"), cxf_field("databaseName", "Archive")])]).remove(0);
    let items = [parse("06432", "Orders"), parse("6432", "Orders"), parse("6433", "Orders"),
                 parse("6432", "orders"), parse("006432", "Orders")];
    let mut store = MemoryStore::with_default_vault();
    commit_migration(&mut store, &items[..1], &options("skip"));
    for batch in [&items[..], &cxf_round_trip(&items)] {
        assert!(batch[0].has_damaged_credentials && batch[0].dev_meta.host.is_empty());
        assert!(batch[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "06432" && f.field_type == "password"));
        assert_replay(&store, batch);
    }
}

#[test]
fn each_competing_connection_owns_its_port_and_database_name() {
    for kind in ["database", "server"] {
        let connection = |host: &str, port: &str, name: &str, inline: bool| {
            let mut address = host.to_string();
            let mut fields = Vec::new();
            if inline {
                address.push_str(&format!(":{port}"));
                if kind == "database" { address.push_str(&format!("/{name}")); }
            } else {
                fields.push(cxf_field("port", port));
                if kind == "database" {
                    let ty = if host == "test.example" { "concealed-string" } else { "string" };
                    fields.push(typed_field("databaseName", ty, name));
                }
            }
            fields.push(typed_field("host", if host == "test.example" { "concealed-string" } else { "string" }, &address));
            service(kind, fields)
        };
        let parse = |ports: [&str; 2], names: [&str; 2], inline: bool| {
            let prod = connection("prod.example", ports[0], names[0], inline);
            let test = connection("test.example", ports[1], names[1], inline);
            let mut groups = vec![prod, test];
            if inline { groups.reverse(); }
            groups.push(basic_auth("user", &[]));
            let parsed = cxf_item("Node", &[], groups);
            incoming_item_from_json(&parsed[0].to_json()).unwrap()
        };
        let ports = ["6432", "15432"];
        let names = ["Orders", "orders"];
        let mut store = MemoryStore::with_default_vault();
        let mut skip = options("skip");
        skip.vault_mode = "single".into();
        let mut batch = vec![parse(ports, names, false), parse(["15432", "6432"], names, false)];
        if kind == "database" { batch.push(parse(ports, ["orders", "Orders"], false)); }
        assert!(batch.iter().all(|i| i.has_damaged_credentials && i.dev_meta.host.is_empty()));
        assert_eq!(commit_migration(&mut store, &batch, &skip).report.imported_count, batch.len(), "{kind}");
        // Editing presentation must not transfer a port to a different host.
        for item in &mut store.items {
            let fields = item.sections.iter_mut().flat_map(|s| std::mem::take(&mut s.fields)).map(|mut f| {
                f.label = match f.label.as_str() {
                    "databaseName" => "Question Bank",
                    "port" => "密保端口",
                    _ => "Renamed",
                }.into();
                f
            }).collect();
            item.sections[0].fields = fields;
        }
        let exported = export_stored_cxf(&store.items);
        for item in &exported {
            let fields = item.sections.iter().flat_map(|s| &s.fields);
            assert_eq!(fields.clone().filter(|f| f.label == "密保端口" && f.field_type == "text").count(), 2);
            if kind == "database" {
                let mut kinds = fields.filter(|f| f.label == "Question Bank").map(|f| f.field_type.as_str()).collect::<Vec<_>>();
                kinds.sort_unstable();
                assert_eq!(kinds, ["password", "text"]);
            }
        }
        for entries in [&batch, &exported] {
            assert_replay(&store, entries);
        }
        // MemoryStore inserts new records at the front.
        let first = std::slice::from_ref(store.items.last().unwrap());
        let inline = [parse(ports, names, true), parse(["15432", "6432"], names, true)];
        assert_eq!(duplicate_flags(first, &inline, None), [false, false]);
        assert_eq!(duplicate_flags(first, &batch, None), vec![false; batch.len()]);
    }
}

#[test]
fn unresolved_groups_keep_their_identity_without_a_displayable_host() {
    let first = "postgresql://db.example/Orders?sslmode=require";
    let second = "postgresql://db.example/Orders?sslmode=disable";
    let connection = |label, engine, port, host: Option<&str>| {
        let mut fields = vec![cxf_field("dbEngine", engine), cxf_field("port", port), cxf_field("databaseName", label)];
        if let Some(host) = host { fields.push(cxf_field("host", host)); }
        group("keyfold.meta.database", label, fields)
    };
    let scope = ["postgresql://db.example:5432/Orders", "mysql://mysql.example:3306/Ledger"];
    for (urls, a, b) in [(&scope[..], None, None), (&[], None, Some("db.example:70000")), (&[], Some(first), Some(second))] {
        let orders = connection("Orders", "PostgreSQL", "5432", a);
        let ledger = connection("Ledger", "MySQL", "3306", b);
        check_competing_groups(urls, orders, ledger, |item| {
            for (name, expected) in [("Orders", a), ("Ledger", b)] {
                let group = item.sections.iter().find(|s| s.name == name).unwrap();
                assert!(group.fields.iter().any(|f| f.value == name));
                if let Some(raw) = expected {
                    assert!(group.fields.iter().any(|f| f.value == raw && f.field_type == "password"));
                    assert_eq!(item.sections.iter().flat_map(|s| &s.fields).filter(|f| f.value == raw).count(), 1);
                }
            }
        });
    }
}

#[test]
fn explicit_and_inline_parameters_have_the_same_connection_ownership() {
    let database = "postgresql://prod.example:6432/Orders";
    let ledger = "mysql://db.example:3306/Ledger";
    for primary in [
        vec![cxf_field("host", "prod.example")],
        vec![cxf_field("host", database)],
        vec![cxf_field("host", "prod.example"), cxf_field("dbEngine", "PostgreSQL"),
             cxf_field("port", "6432"), cxf_field("databaseName", "Orders")],
    ] {
        for alternate in [
            vec![cxf_field("host", ledger)],
            vec![cxf_field("dbEngine", "MySQL"), cxf_field("port", "3306"), cxf_field("databaseName", "Ledger")],
        ] {
            let mut fields = vec![cxf_field("itemKind", "database")];
            fields.extend(alternate);
            let second = group("", "Keyfold Database", fields);
            check_competing_groups(&[database, ledger], service("database", primary.clone()), second, |item| {
                let fields = item.sections.iter().flat_map(|s| &s.fields);
                let fields = fields.filter(|f| f.label != "Database URL");
                assert!(fields.clone().any(|f| f.value == "prod.example" || f.value == database));
                assert!(fields.into_iter().any(|f| f.value == "Ledger" || f.value == ledger));
            });
        }
    }
    let server = service("server", vec![cxf_field("host", "prod.example"), cxf_field("port", "2222")]);
    let db = group("", "Keyfold Database", vec![
        cxf_field("itemKind", "database"), cxf_field("dbEngine", "MySQL"), cxf_field("databaseName", "Ledger"),
    ]);
    check_competing_groups(&[ledger], server, db, |item| {
        assert_eq!(item.item_kind, "server");
        assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "Ledger"));
    });
}

#[test]
fn supplemental_urls_cannot_mask_changes_to_a_declared_connection() {
    let urls = ["postgresql://db.example/Orders", "postgresql://db.example/orders"];
    let parse = |name| cxf_item("Node", &urls, vec![
        basic_auth("user", &[]),
        service("database", vec![cxf_field("dbEngine", "PostgreSQL"), cxf_field("host", "db.example"), cxf_field("databaseName", name)]),
        service("database", vec![cxf_field("host", "audit.example")]),
    ]).remove(0);
    let batch = [parse("Orders"), parse("orders")];
    let mut store = MemoryStore::with_default_vault();
    assert_eq!(commit_migration(&mut store, &batch, &options("skip")).report.imported_count, 2);
    let exported = export_stored_cxf(&store.items);
    assert_replay(&store, &exported);
}

#[test]
fn app_scope_prevents_a_placeholder_from_completing_a_competing_server() {
    let ssh = "ssh://ops.example:2222";
    let groups = || vec![
        basic_auth("ops", &[]),
        service("database", vec![cxf_field("host", "db.example"), cxf_field("databaseName", "Orders")]),
        service("server", vec![cxf_field("port", "2222")]),
        placeholder(&[ssh]),
    ];
    let app = obj(vec![("bundleId", jstr("com.example.app"))]);
    let scope = obj(vec![("androidApps", JsonValue::Array(vec![app]))]);
    let scoped = cxf_scoped_item("Node", Some(scope), groups());
    let item = &scoped[0];
    assert_eq!(item.item_kind, "database");
    assert!(!item.has_damaged_credentials);
    assert_eq!(item.dev_meta.host, "db.example");
    assert_eq!(item.dev_meta.database_name, "Orders");
    assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == ssh));
    let unscoped = cxf_item("Node", &[], groups());
    assert!(unscoped[0].has_damaged_credentials && unscoped[0].dev_meta.host.is_empty());
}

#[test]
fn competing_named_groups_keep_the_service_kind_and_split_the_login() {
    for (kind, label) in [("database", "Keyfold Database"), ("server", "Keyfold Server")] {
        let key = cxf_passkey("login.example", "user");
        let parse = |port: &str| {
            let connection = |host, port| group("", label, vec![
                cxf_field("itemKind", kind), cxf_field("host", host), cxf_field("port", port),
            ]);
            let items = cxf_item("Node", &["https://login.example"], vec![
                basic_auth("user", &[]), connection("prod.example", port), connection("test.example", "15432"), key.clone(),
            ]);
            assert_eq!(items.len(), 2);
            assert!(items.iter().any(|i| i.item_kind == "login" && i.passkeys.len() == 1 && i.password.is_empty()));
            items.into_iter().find(|i| i.item_kind == kind).unwrap()
        };
        let batch = [parse("6432"), parse("6433")];
        for items in [&batch[..], &cxf_round_trip(&batch)] {
            assert!(items.iter().all(|i| i.has_damaged_credentials && i.dev_meta.host.is_empty()
                && i.passkeys.is_empty() && i.domains.is_empty() && i.password == "pw"));
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, items, &options("skip")).report.imported_count, 2);
            assert_eq!(duplicate_flags(&store.items, items, None), [true, true]);
        }
    }
}

#[test]
fn one_named_connection_beside_a_website_is_not_a_second_connection() {
    for (kind, label) in [("database", "Keyfold Database"), ("server", "Keyfold Server")] {
        let parse = |password: &str| cxf_item("Node", &["https://admin.example"], vec![
            account("user", password, &[]),
            group("", label, vec![cxf_field("itemKind", kind), cxf_field("host", "db.example"), cxf_field("port", "6432")]),
        ]);
        for ordinary in [
            group("", label, vec![cxf_field("host", "db.example")]),
            group("keyfold.user", label, vec![cxf_field("itemKind", kind), cxf_field("host", "db.example")]),
        ] {
            let login = cxf_item("Node", &["https://admin.example"], vec![basic_auth("user", &[]), ordinary]);
            assert_eq!(login[0].item_kind, "login");
            assert_eq!(login[0].domains, ["admin.example"]);
        }
        let original = parse("original");
        let updated = parse("replacement");
        for batch in [&updated, &cxf_round_trip(&updated)] {
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &original, &options("skip")).report.imported_count, 1);
            assert_eq!(batch[0].item_kind, kind);
            assert!(batch[0].domains.is_empty());
            assert_eq!(batch[0].dev_meta.host, "db.example");
            assert!(!batch[0].has_damaged_credentials);
            assert_eq!(commit_migration(&mut store, batch, &options("skip")).report.imported_count, 1);
            assert_eq!(store.items[0].password, "replacement");
        }
    }
}

#[test]
fn a_server_group_without_a_host_keeps_the_port_of_the_primary_account() {
    let dsn = "mysql://db.example/Orders";
    let parse = |port, reverse| {
        let mut credentials = vec![
            basic_auth("ops", &[dsn]),
            group("", "Keyfold Server", vec![cxf_field("port", port), cxf_field("jumpHost", "jump.example")]),
        ];
        if reverse { credentials.reverse(); }
        cxf_item("Node", &[], credentials).remove(0)
    };
    let batch = [parse("2222", false), parse("2223", true), parse("2222", true)];
    let mut store = MemoryStore::with_default_vault();
    commit_migration(&mut store, &batch[..1], &options("skip"));
    for items in [&batch[..], &cxf_round_trip(&batch)] {
        assert_eq!(duplicate_flags(&store.items, items, None), [true, false, true]);
        for item in items {
            assert_eq!(item.item_kind, "server");
            assert_eq!(item.dev_meta.jump_host, "jump.example");
            assert!(item.dev_meta.host.is_empty() && item.domains.is_empty());
            assert!(has_database_url(item, dsn));
        }
    }
    assert_eq!(commit_migration(&mut store, &batch, &options("skip")).report.imported_count, 1);
}

#[test]
fn named_server_owns_its_password_even_when_the_only_host_is_a_database() {
    let dsn = "mysql://db.example/Orders";
    for urls in [&[dsn][..], &["https://console.example"][..], &[]] {
        for reverse in [false, true] {
            let mut groups = vec![
                basic_auth("ops", urls),
                group("", "Keyfold Server", vec![cxf_field("host", dsn)]),
            ];
            if reverse { groups.reverse(); }
            let batch = cxf_item("Node", &[], groups);
            for items in [&batch, &cxf_round_trip(&batch)] {
                let [item] = items.as_slice() else { panic!("one server expected") };
                assert_eq!(item.item_kind, "server");
                assert_eq!(item.password, "pw");
                assert!(item.dev_meta.host.is_empty() && item.domains.is_empty());
                assert!(has_database_url(item, dsn));
                let address = item.sections.iter().flat_map(|s| &s.fields).find(|f| f.value == dsn).unwrap();
                assert_eq!(address.field_type, "url");
                assert!(address.retained_role.accepts_url_edit("postgresql://db.example:5432/Orders"));
            }
        }
    }
}

#[test]
fn a_declared_database_in_a_server_is_distinct_from_its_alternatives() {
    let prod = "mysql://prod.example/Orders";
    let test = "mysql://test.example/Orders";
    let parse = |provider: &str, host: &str, backup: &str| {
        let mut items = match provider {
            "cxf" => cxf_item("Node", &[backup], vec![
                basic_auth("", &[]), service("server", vec![cxf_field("host", host)]),
            ]),
            _ => onepassword(provider, "server", "Node", &[backup], &[
                OpField::plain("hostname", host), OpField::hidden("password", "pw"),
            ]),
        };
        items.remove(0)
    };
    let mut store = MemoryStore::with_default_vault();
    let baseline = parse("cxf", prod, test);
    assert_eq!(commit_migration(&mut store, &[baseline], &options("skip")).report.imported_count, 1);
    for provider in ["cxf", "cli", "pux"] {
        let items = [parse(provider, prod, test), parse(provider, test, prod)];
        for batch in [&items[..], &cxf_round_trip(&items)] {
            assert!(batch.iter().all(|i| i.dev_meta.host.is_empty() && i.item_kind == "server"));
            assert_eq!(duplicate_flags(&store.items, batch, None), [true, false], "{provider}");
        }
    }
}

#[test]
fn management_sites_cannot_replace_a_server_host_used_for_a_database() {
    let admin = "https://console.example";
    for provider in ["cxf", "cli", "pux"] {
        let parse = |host: &str| {
            let mut items = match provider {
                "cxf" => cxf_item("Node", &[], vec![
                    basic_auth("", &[]), placeholder(&[admin]), service("server", vec![cxf_field("host", host)]),
                ]),
                _ => onepassword(provider, "server", "Node", &[admin], &[
                    OpField::plain("hostname", host), OpField::hidden("password", "pw"),
                ]),
            };
            items.remove(0)
        };
        let prod = "mysql://prod.example/Orders";
        let test = "mysql://test.example/Orders";
        let repeated = |host| format!("{host}?query=one\n{host}?query=two");
        let with_backup = |host| format!("{host}\nmysql://backup.example/Orders");
        for batch in [
            [parse(prod), parse(test)],
            [parse(&repeated(prod)), parse(&repeated(test))],
            [parse(&with_backup(prod)), parse(&with_backup(test))],
        ] {
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &batch, &options("skip")).report.imported_count, 2, "{provider}");
            assert!(batch.iter().all(|i| i.dev_meta.host.is_empty() && i.item_kind == "server"));
            let exported = export_stored_cxf(&store.items);
            assert_replay(&store, &exported);
        }
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &[parse(prod)], &options("skip"));
        assert_eq!(duplicate_flags(&store.items, &[parse(&repeated(prod))], None), [false]);
        let mixed = parse("mysql://prod.example/Orders\nssh://prod.example:2222");
        let endpoint = crate::resolve_dev_endpoint(&mixed.dev_meta.host, &mixed.dev_meta.port);
        assert_eq!((endpoint.host.as_str(), endpoint.port.as_str()), ("prod.example", "2222"), "{provider}");
    }
}

#[test]
fn explicit_backup_hosts_belong_to_the_service_and_not_to_user_sections() {
    for (kind, category, primary, secondary) in [
        ("database", "Database", "prod.example", ["postgresql://backup.example/Orders", "postgresql://backup.example/orders"]),
        ("server", "Server", "prod.example", ["ssh://backup.example:2222", "ssh://backup.example:2223"]),
    ] {
        for ty in ["string", "url", "concealed-string"] {
            let parse = |backup: &str, user: &str| {
                cxf_item("Host", &[], vec![
                    basic_auth("u", &[]),
                    service(kind, vec![
                        typed_field("host", "concealed-string", primary), typed_field("host", ty, backup),
                    ]),
                    group("keyfold.user", &format!("Keyfold {category}"), vec![typed_field("host", ty, user)]),
                ]).remove(0)
            };
            let batch = [parse(secondary[0], "user.example"), parse(secondary[1], "user.example"), parse(secondary[0], "other.example")];
            for entries in [&batch[..], &cxf_round_trip(&batch)] {
                assert!(entries.iter().all(|i| i.dev_meta.host.is_empty() && i.domains.is_empty()));
                let mut store = MemoryStore::with_default_vault();
                assert_eq!(commit_migration(&mut store, &entries[..1], &options("skip")).report.imported_count, 1);
                assert_replay(&store, entries);
            }
        }
    }
}

#[test]
fn onepassword_declared_backups_identify_services_without_replacing_hidden_hosts() {
    for provider in ["cli", "pux"] {
        for hidden in [false, true] {
            let items = ["Orders", "orders", "Orders;"].map(|name| {
                let backup = format!("postgresql://backup.example/{name}");
                let field = if hidden { OpField::hidden("host", &backup) } else { OpField::plain("host", &backup) };
                onepassword(provider, "database", "DB", &[], &[
                    OpField::hidden("password", "pw"), OpField::hidden("hostname", "prod.example"), field,
                ]).remove(0)
            });
            for batch in [&items[..], &cxf_round_trip(&items)] {
                assert!(batch.iter().all(|i| i.dev_meta.host.is_empty() && !i.has_damaged_credentials));
                let mut store = MemoryStore::with_default_vault();
                assert_eq!(commit_migration(&mut store, &batch[..1], &options("skip")).report.imported_count, 1);
                assert_replay(&store, batch);
            }
        }
    }
}

#[test]
fn unique_database_web_origins_inherit_the_port_without_losing_database_names() {
    for scheme in ["http", "https"] {
        let parse = |address: &str, port: &str, name: &str| {
            cxf_database(&["https://console.example:8443"], &[
                typed_field("host", "concealed-string", &format!("{scheme}://{address}")),
                cxf_field("port", port), cxf_field("databaseName", name),
            ], &[]).remove(0)
        };
        let items = [parse("db.example:6432", "", "Orders"), parse("db.example", "6432", "Orders"),
                     parse("db.example", "6432", "orders"), parse("db.example", "6433", "Orders")];
        for batch in [&items[..], &cxf_round_trip(&items)] {
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &batch[..1], &options("skip")).report.imported_count, 1);
            assert_replay(&store, batch);
        }
    }
}

#[test]
fn hidden_srv_identity_ignores_nonconnecting_ports_but_keeps_their_values() {
    for scheme in ["mongodb+srv", "mysqlx+srv"] {
        let parse = |suffix: &str, port: &str, name: &str| {
            let host = format!("{scheme}://cluster.example{suffix}/{name}");
            cxf_database(&[], &[typed_field("host", "concealed-string", &host), cxf_field("port", port)], &[]).remove(0)
        };
        let items = [parse(":27018", "", "Orders"), parse("", "27018", "Orders"), parse("", "", "Orders"),
                     parse(":27018", "27019", "Orders"), parse("", "", "orders")];
        for batch in [&items[..], &cxf_round_trip(&items)] {
            assert_eq!(batch[3].dev_meta.port, "27019");
            assert!(batch[3].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value.contains(":27018/Orders")));
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &batch[..1], &options("skip")).report.imported_count, 1);
            assert_replay(&store, batch);
        }
    }
}

#[test]
fn retained_text_hosts_take_precedence_over_address_component_labels() {
    let parse = |name: &str| cxf_database(&[], &[
        typed_field("host", "concealed-string", "prod.example"),
        cxf_field("host", &format!("postgresql://backup.example/{name}")),
    ], &[]).remove(0);
    let mut store = MemoryStore::with_default_vault();
    let items = [parse("Orders"), parse("orders")];
    assert_eq!(commit_migration(&mut store, &items, &options("skip")).report.imported_count, 2);
    for name in ["Address", "Address 2"] {
        for label in ["State", "Country"] {
            for item in &mut store.items {
                for section in &mut item.sections {
                    section.name = name.into();
                    for f in &mut section.fields {
                        if f.value.starts_with("postgresql://") {
                            assert_eq!(f.field_type, ExtraFieldType::Text);
                            f.label = label.into();
                        }
                    }
                }
            }
            let restored = export_stored_cxf(&store.items);
            assert_replay(&store, &restored);
            assert!(restored.iter().all(|item| item.sections.iter().flat_map(|s| &s.fields)
                .any(|f| f.label == label && f.value.starts_with("postgresql://") && f.retained_role == crate::RetainedFieldRole::Database)));
            let mut empty = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut empty, &restored, &options("skip")).report.imported_count, 2);
        }
    }
}
