//! Unresolved connections keep their own identity across preview, commit and export.

use super::*;
use super::fixtures::*;

#[test]
fn unresolved_databases_keep_their_own_addresses_across_commits() {
    for prefix in ["postgresql://", "postgresql://user:pw@"] {
        let items = ["prod", "test"].map(|id| {
            let href = format!("{prefix}{id}.example/orders");
            obj(vec![
                ("id", jstr(id)), ("category", jstr("DATABASE")), ("title", jstr("DB")),
                ("urls", JsonValue::Array(vec![obj(vec![("href", jstr(href))])])),
                ("fields", JsonValue::Array(vec![OpField::plain("database", "Orders").cli_field()])),
            ])
        });
        let input = JsonValue::Array(items.into()).to_json_string();
        let batch = crate::MigrationRegistry::default().parse_for_provider("onepassword", "db.json", input.as_bytes()).unwrap().items;
        assert_eq!(batch.len(), 2);
        assert!(batch.iter().all(|i| i.dev_meta.host.is_empty()));
        for policy in ["skip", "keep_both"] {
            let mut store = MemoryStore::with_default_vault();
            let mut opts = options(policy);
            opts.vault_mode = "single".into();
            assert_eq!(commit_migration(&mut store, &batch[..1], &opts).report.imported_count, 1);
            assert_eq!(duplicate_flags(&store.items, &batch, None), [true, false]);
            assert_eq!(commit_migration(&mut store, &batch[1..], &opts).report.imported_count, 1);
            assert_eq!(duplicate_flags(&store.items, &batch, None), [true, true]);
            let added = if policy == "keep_both" { batch.len() } else { 0 };
            assert_eq!(commit_migration(&mut store, &batch, &opts).report.imported_count, added);
            assert_eq!(store.items.len(), 2 + added);
        }
    }
}

#[test]
fn real_db_host_is_distinct_from_missing_host_after_commit() {
    let url = "postgresql://prod.example/orders";
    let unresolved = unresolved_database(url, None);
    let real = unresolved_database(url, Some("db-host"));
    let mut store = MemoryStore::with_default_vault();
    commit_migration(&mut store, std::slice::from_ref(&unresolved), &options("skip"));
    assert!(store.items[0].dev_meta.host.is_empty());
    assert_eq!(duplicate_flags(&store.items, &[unresolved, real.clone()], None), [true, false]);
    assert_eq!(commit_migration(&mut store, &[real], &options("skip")).report.imported_count, 1);
}

#[test]
fn different_retained_database_urls_are_distinct() {
    let mut store = MemoryStore::with_default_vault();
    let item = unresolved_database("postgresql://PROD.example:05432/orders", None);
    commit_migration(&mut store, &[item], &options("skip"));
    let batch = [
        unresolved_database("postgresql://prod.example:5432/orders", None),
        unresolved_database("postgresql://user:pass@prod.example:5432/orders?x=1", None),
        unresolved_database("postgresql://prod.example:5432/ORDERS", None)
    ];
    assert_eq!(duplicate_flags(&store.items, &batch, None), [false, false, false]);
}

#[test]
fn untitled_database_keeps_password_and_displayable_fallback() {
    for url in ["mysql://db-internal:3306/Orders", "mysql://user:secret@db-internal:3306/Orders?trace=1"] {
        let items = cxf_item("", &[url], vec![
            basic_auth("", &[]), service("database", vec![cxf_field("dbEngine", "PostgreSQL")]),
        ]);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "db-internal");
        assert_eq!(items[0].password, "pw");
        assert!(items[0].dev_meta.host.is_empty());
        assert!(items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.value == url));
    }
}

#[test]
fn unbound_urls_keep_protocol_and_explicit_port_spelling() {
    for (source, alias, other) in [
        ("postgres://db.example/orders", "postgresql://db.example:5432/orders", "mysql://db.example:5432/orders"),
        ("mongodb://db.example/orders", "mongodb://db.example:27017/orders", "mongodb+srv://db.example/orders"),
        ("rediss://db.example/orders", "rediss://db.example:6379/orders", "redis://db.example:6379/orders"),
    ] {
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &[unresolved_database(source, None)], &options("skip"));
        let batch = [unresolved_database(alias, None), unresolved_database(other, None)];
        assert_eq!(duplicate_flags(&store.items, &batch, None), [false, false]);
    }
}

#[test]
fn damaged_untitled_password_uses_retained_host_only_for_display() {
    for marked in [false, true] {
        let mut fields = vec![];
        if marked { fields.push(cxf_field("itemKind", "database")); }
        fields.push(obj(vec![("fieldType", jstr("string")), ("label", jstr("dbEngine"))]));
        let items = cxf_item("", &[], vec![
            basic_auth("", &[]), service("database", fields),
            placeholder(&["mysql://dba:secret@db.example/Orders?x=1"]),
        ]);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "db.example");
        assert_eq!(items[0].password, "pw");
        assert!(items[0].domains.is_empty() && items[0].dev_meta.host.is_empty());
        assert!(items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value.contains("dba:secret")));
    }
}

#[test]
fn unbound_databases_keep_their_identity_through_cxf() {
    for prefix in ["postgresql://", "postgresql://user:pw@"] {
        let mut source = [
            unresolved_database(&format!("{prefix}prod.example/orders"), None),
            unresolved_database(&format!("{prefix}test.example/orders"), None),
        ];
        source[1].source_id = "test".to_string();
        let export = crate::providers::cxf::export_items_to_cxf_json("Keyfold", &source, 1_700_000_000);
        let restored = crate::MigrationRegistry::default().parse_for_provider("cxf", "db.cxf", export.as_bytes()).unwrap().items;
        assert_eq!(restored.len(), 2);
        assert!(restored.iter().all(|i| i.item_kind == "database" && i.dev_meta.host.is_empty()));
        for policy in ["skip", "keep_both"] {
            let mut store = MemoryStore::with_default_vault();
            let mut opts = options(policy);
            opts.vault_mode = "single".into();
            assert_eq!(commit_migration(&mut store, &restored[..1], &opts).report.imported_count, 1);
            assert_eq!(duplicate_flags(&store.items, &restored, None), [true, false]);
            assert_eq!(duplicate_flags(&store.items, &source, None), [true, false]);
            assert_eq!(commit_migration(&mut store, &restored[1..], &opts).report.imported_count, 1);
            assert_eq!(duplicate_flags(&store.items, &source, None), [true, true]);
            assert_eq!(store.items.len(), 2);
        }
    }
}

#[test]
fn relative_urls_can_label_unbound_databases() {
    for (url, expected) in [
        ("//db.example:6432/orders", "db.example"),
        ("//user:secret@internal:6432/orders?token=v", "internal"),
        ("//[2001:db8::1]:6432/orders", "2001:db8::1"),
    ] {
        let items = cxf_item("", &[url], vec![
            basic_auth("", &[]), service("database", vec![cxf_field("databaseName", "Orders")]),
        ]);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, expected);
        assert_eq!(items[0].password, "pw");
        assert!(items[0].dev_meta.host.is_empty() && items[0].domains.is_empty());
        assert!(items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == url));
    }
}

#[test]
fn unbound_database_title_and_identity_are_independent_of_service_order() {
    for provider in ["cxf", "cli", "pux"] {
        for suffix in ["", ".example"] {
            let a = format!("mysql://user:secret@db-a{suffix}/Orders?token=hidden");
            let b = format!("mysql://db-b{suffix}/Orders");
            let c = format!("mysql://db-c{suffix}/Orders");
            let parse = |urls: &[&str]| {
                let mut items = if provider == "cxf" {
                    cxf_item("", urls, vec![
                        basic_auth("", &[]), service("database", vec![cxf_field("dbEngine", "PostgreSQL")]),
                    ])
                } else {
                    onepassword(provider, "database", "", urls, &[
                        OpField::hidden("password", "pw"), OpField::plain("database_type", "PostgreSQL"),
                    ])
                };
                assert_eq!(items.len(), 1);
                items.remove(0)
            };
            let items = [parse(&[&a, &b]), parse(&[&b, &a]), parse(&[&a, &c])];
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &items[..1], &options("skip")).report.imported_count, 1);
            for batch in [&items[..], &cxf_round_trip(&items)] {
                assert!(batch.iter().all(|i| i.dev_meta.host.is_empty()));
                assert_eq!(batch[0].title, batch[1].title, "{provider} {suffix}");
                assert_eq!(batch[0].title, batch[2].title);
                assert!(!batch[0].title.contains("secret") && !batch[0].title.contains("hidden"));
                assert_replay(&store, batch);
            }
        }
    }
}

#[test]
fn untitled_servers_with_only_database_services_have_a_stable_title() {
    let a = "mysql://prod.example/Orders";
    let b = "mysql://test.example/Orders";
    for provider in ["cli", "pux"] {
        let parse = |first: &str, second: &str| onepassword(provider, "server", "", &[], &[
            OpField::plain("hostname", &format!("{first};{second}")), OpField::hidden("password", "pw"),
        ]).remove(0);
        let items = [parse(a, b), parse(b, a), parse(a, "mysql://test.example/orders")];
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &items[..1], &options("skip"));
        for batch in [&items[..], &cxf_round_trip(&items)] {
            assert!(batch.iter().all(|item| item.dev_meta.host.is_empty()));
            assert_eq!(batch[0].title, batch[1].title, "{provider}");
            assert_replay(&store, batch);
        }
        assert_replay(&store, &items);
    }
}

#[test]
fn untitled_seed_lists_use_the_same_default_ports_as_merge() {
    for (provider, kind) in [("cli", "server"), ("pux", "server"), ("cli", "database"), ("pux", "database"), ("cxf", "database")] {
        for (scheme, port) in [("postgresql", "5432"), ("mongodb", "27017")] {
            let parse = |seeds: &str| {
                let uri = format!("{scheme}://{seeds}/Orders");
                match provider {
                    "cxf" => cxf_item("", &[], vec![basic_auth("", &[]), service(kind, vec![cxf_field("host", &uri)])]),
                    _ => onepassword(provider, kind, "", &[], &[OpField::plain("hostname", &uri), OpField::hidden("password", "pw")]),
                }.remove(0)
            };
            let items = [parse("a.example,b.example"), parse(&format!("a.example:{port},b.example:{port}")),
                         parse("a.example:6432,b.example"), parse("b.example,a.example")];
            let mut store = MemoryStore::with_default_vault();
            commit_migration(&mut store, &items[..1], &options("skip"));
            assert_eq!(items[0].title, items[1].title, "{provider}");
            assert_eq!(duplicate_flags(&store.items, &items, None), [true, false, false, false]);
            assert_replay(&store, &cxf_round_trip(&items));
        }
    }
}

#[test]
fn unbound_onepassword_title_comes_from_the_first_displayable_host() {
    for filename in ["cli", "pux"] {
        let items = onepassword(filename, "database", "",
            &["postgresql:///Orders", "postgresql://user:secret@db-internal/orders"],
            &[OpField::plain("database", "Orders"), OpField::hidden("password", "pw")]);
        assert_eq!(items.len(), 1, "{filename}");
        assert_eq!(items[0].title, "db-internal");
        assert_eq!(items[0].password, "pw");
        assert!(items[0].dev_meta.host.is_empty() && items[0].domains.is_empty());
        assert!(items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value.contains("user:secret")));
    }
}

#[test]
fn unbound_database_identity_excludes_a_separate_login_url() {
    let extra = [cxf_passkey("login.example", "ops")];
    let parse = |url: &str| {
        let items = cxf_database(&["mysql://db.example/Orders", url], &[cxf_field("dbEngine", "PostgreSQL")], &extra);
        if url.contains('?') || url.contains('@') {
            assert!(items.iter().flat_map(|i| &i.sections).flat_map(|s| &s.fields)
                .any(|f| f.field_type == "password" && f.value == url));
        }
        items.into_iter().find(|i| i.item_kind == "database").unwrap()
    };
    let mut store = MemoryStore::with_default_vault();
    commit_migration(&mut store, &[parse("https://login.example")], &options("skip"));
    let batch = [parse("https://login.example?next=home"), parse("https://user:pw@login.example"),
        parse("https://login.example/signin"), parse("https://login.example:8443/another")];
    assert_eq!(duplicate_flags(&store.items, &batch, None), [false, false, false, false]);
    assert!(batch[2].sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "https://login.example/signin"));
    // A bare site in declared scope still belongs to the split login. The
    // unbound database is identified by the independent MySQL address.
    let bare = [parse("login.example"), parse("login.example/signin"), parse("login.example:8443/another")];
    assert_replay(&store, &bare);
}

#[test]
fn unbound_placeholder_uses_the_location_with_or_without_userinfo() {
    let parse = |site: &str| {
        let placeholder = [placeholder(&[&format!("postgresql://{site}/Orders")])];
        let item = cxf_database(&["https://admin.example/manage"], &[cxf_field("dbEngine", "PostgreSQL")], &placeholder).remove(0);
        assert!(item.dev_meta.host.is_empty());
        if site.contains('@') {
            assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value.contains(site)));
            assert!(!item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type != "password" && f.value.contains(site)));
        }
        item
    };
    let mut store = MemoryStore::with_default_vault();
    commit_migration(&mut store, &[parse("u:pw@prod.example")], &options("skip"));
    let batch = [parse("prod.example"), parse("u:pw@test.example")];
    assert_eq!(duplicate_flags(&store.items, &batch, None), [false, false]);
    let report = commit_migration(&mut store, &batch[1..], &options("skip")).report;
    assert_eq!(report.imported_count, 1);
}

#[test]
fn nonconnecting_sources_keep_their_identity_across_commit() {
    for kind in ["DATABASE", "SERVER"] {
        let parse = |url: &str| {
            onepassword("cli", kind, "Same", &[url], &[
                OpField::plain("username", "user"), OpField::hidden("password", "pw"),
            ]).remove(0)
        };
        let mut store = MemoryStore::with_default_vault();
        let first = parse("//prod.example:70000/Orders");
        let other = parse("//test.example:70000/Orders");
        assert!(first.has_damaged_credentials);
        assert_eq!(commit_migration(&mut store, std::slice::from_ref(&first), &options("skip")).report.imported_count, 1);
        assert_eq!(duplicate_flags(&store.items, &[first.clone(), other.clone()], None), [true, false], "{kind}");
        assert_eq!(commit_migration(&mut store, &[other], &options("skip")).report.imported_count, 1);
        assert!(first.dev_meta.host.is_empty(), "{kind}");
        assert!(store.items.iter().all(|i| i.dev_meta.host.is_empty()), "{kind}");
        assert_eq!(duplicate_flags(&store.items, &[parse("ssh-key"), parse("//prod.example:70000/orders")], None), [false, false]);
    }
}

#[test]
fn rejected_untitled_server_keeps_its_password_and_a_display_title() {
    for provider in ["cli", "pux"] {
        let items = onepassword(provider, "server", "", &[], &[
            OpField::plain("hostname", "ssh://app.example:70000"), OpField::hidden("password", "pw"),
        ]);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "app.example");
        assert_eq!(items[0].password, "pw");
        assert!(items[0].has_damaged_credentials && items[0].dev_meta.host.is_empty());
        assert!(items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "ssh://app.example:70000"));
    }
}

#[test]
fn retained_endpoints_survive_repeated_import_and_round_trip() {
    for (kind, scheme, bad_field) in [("server", "ssh", "jumpHost"), ("database", "mysql", "dbEngine")] {
        let parse = |host: &str, damaged: bool| {
            let mut fields = vec![cxf_field("port", "2222")];
            if damaged { fields.push(null_field(bad_field)); }
            cxf_item("Endpoint", &[], vec![
                basic_auth("user", &[]), service(kind, fields), placeholder(&[&format!("{scheme}://{host}:2222")]),
            ]).remove(0)
        };
        let source = [parse("prod.example", true), parse("test.example", true)];
        assert!(source.iter().all(|i| i.item_kind == kind && i.has_damaged_credentials && i.dev_meta.host.is_empty()));
        let restored = cxf_round_trip(&source);
        assert_eq!(restored.len(), 2);
        assert!(restored.iter().all(|i| i.item_kind == kind && i.dev_meta.host.is_empty()));
        let mut store = MemoryStore::with_default_vault();
        let opts = options("skip");
        assert_eq!(commit_migration(&mut store, &source[..1], &opts).report.imported_count, 1);
        assert_eq!(duplicate_flags(&store.items, &source, None), [true, false], "{kind}");
        assert_eq!(duplicate_flags(&store.items, &restored, None), [true, false]);
        assert_eq!(commit_migration(&mut store, &source, &opts).report.imported_count, 1);
        assert_eq!(duplicate_flags(&store.items, &restored, None), [true, true]);
        assert_eq!(commit_migration(&mut store, &source, &options("skip")).report.skipped_count, 2);
        assert_eq!(duplicate_flags(&store.items, &[parse("prod.example", false)], None), [false]);
    }
}

#[test]
fn explicit_endpoint_title_and_favorite_survive_cxf_without_a_host() {
    for kind in ["server", "database"] {
        let mut source = onepassword("cli", kind, "Inventory", &[], &[]);
        source[0].is_favorite = true;
        let restored = cxf_round_trip(&source);
        assert_eq!(restored.len(), 1, "{kind}");
        assert_eq!(restored[0].title, "Inventory");
        assert!(restored[0].is_favorite && restored[0].dev_meta.host.is_empty());
        assert_eq!(restored[0].item_kind, kind);
        let mut store = MemoryStore::with_default_vault();
        assert_eq!(commit_migration(&mut store, &restored, &options("skip")).report.imported_count, 1);
        assert_eq!(duplicate_flags(&store.items, &source, None), [true]);
    }
}

#[test]
fn untitled_hostless_server_keeps_password_and_protected_location() {
    for provider in ["cli", "pux"] {
        let parse = |address: &str| {
            let items = onepassword(provider, "server", "", &[], &[
                OpField::plain("hostname", address), OpField::hidden("password", "pw"),
            ]);
            assert_eq!(items.len(), 1);
            let item = &items[0];
            assert_eq!(item.title, "Server");
            assert_eq!(item.password, "pw");
            assert!(item.has_damaged_credentials && item.dev_meta.host.is_empty());
            assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == address));
            items
        };
        let first = parse("ssh:///var/run/sock");
        let second = parse("ssh:///var/run/other?key=private");
        let mut store = MemoryStore::with_default_vault();
        assert_eq!(commit_migration(&mut store, &first, &options("skip")).report.imported_count, 1);
        assert_eq!(duplicate_flags(&store.items, &first, None), [true]);
        assert_eq!(duplicate_flags(&store.items, &second, None), [false]);
        assert_eq!(store.items[0].password, "pw");
    }
}

#[test]
fn cxf_untitled_rejected_locations_are_kept_protected() {
    for (kind, label, location) in [("server", "Server", "ssh:///var/run/sock"), ("database", "Database", "mysql:///db?token=private")] {
        let items = cxf_item("", &[], vec![basic_auth("", &[]), service(kind, vec![cxf_field("host", location)])]);
        let restored = cxf_round_trip(&items);
        assert!(items[0].has_damaged_credentials);
        for batch in [&items, &restored] {
            assert_eq!(batch.len(), 1);
            let account = &batch[0];
            assert_eq!((account.item_kind.as_str(), account.title.as_str(), account.password.as_str()), (kind, label, "pw"));
            assert!(account.dev_meta.host.is_empty() && account.domains.is_empty());
            assert!(account.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == location));
        }
    }
}

#[test]
fn refused_server_retains_service_identity_without_claiming_a_site() {
    for prefix in ["ssh://", "sftp://", "scp://", "", "//"] {
        for scope in [false, true] {
            let parse = |host: &str| {
                let url = format!("{prefix}{host}:2222");
                let mut credentials = vec![basic_auth("user", &[]), service("server", vec![null_field("jumpHost")])];
                let urls = [url.as_str()];
                if !scope { credentials.push(placeholder(&urls)); }
                let items = cxf_item("Node", if scope { &urls } else { &[] }, credentials);
                assert_eq!(items[0].item_kind, "login");
                assert!(items[0].domains.is_empty() && items[0].has_damaged_credentials);
                incoming_item_from_json(&items[0].to_json()).unwrap()
            };
            let batch = [parse("prod.example"), parse("test.example")];
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &batch[..1], &options("skip")).report.imported_count, 1);
            assert_eq!(duplicate_flags(&store.items, &batch, None), [true, false]);
            assert_eq!(duplicate_flags(&store.items, &cxf_round_trip(&batch), None), [true, false]);
            assert_eq!(commit_migration(&mut store, &batch, &options("skip")).report.imported_count, 1);
            assert_eq!(commit_migration(&mut store, &batch, &options("skip")).report.skipped_count, 2);
        }
    }
}

#[test]
fn unbound_services_preserve_primary_and_additional_url_roles() {
    use crate::RetainedFieldRole;
    for kind in ["database", "server"] {
        let bad = "https://backup.example:70000";
        let parse = |primary: bool, secondary: bool| {
            let urls = [bad];
            cxf_item("Service", if primary { &urls } else { &[] }, vec![
                service(kind, vec![]), account("main", "original", &[]),
                account("other", "extra", if secondary { &urls } else { &[] }),
            ])
        };
        let healthy = parse(false, false);
        let secondary = parse(false, true);
        assert_eq!(healthy[0].item_kind, kind);
        assert_damaged_source_preserves_existing(&healthy, &secondary);
        let mut store = MemoryStore::with_default_vault();
        assert_eq!(commit_migration(&mut store, &healthy, &options("skip")).report.imported_count, 1);
        let main = ("password", RetainedFieldRole::Original);
        let additional = ("password", RetainedFieldRole::None);
        for (source, expected) in [
            (secondary, vec![additional]),
            (parse(true, false), vec![main]),
            // The same text belongs to two accounts. Only one copy describes the main service.
            (parse(true, true), vec![main, additional]),
        ] {
            for items in [&source, &cxf_round_trip(&source)] {
                let roles: Vec<_> = items[0].sections.iter().flat_map(|s| &s.fields)
                    .filter(|f| f.value == bad).map(|f| (f.field_type.as_str(), f.retained_role)).collect();
                assert_eq!(roles, expected);
                assert_replay(&store, items);
            }
        }
    }
}

#[test]
fn unbound_server_keeps_the_service_of_its_password() {
    for scheme in ["mysql://", "postgresql://", "rediss://"] {
        assert_split_service_addresses(scheme, "/Orders", "Database URL", "server");
    }
}

#[test]
fn explicit_non_string_hosts_distinguish_unbound_credentials() {
    for (kind, group, role, prefix) in [
        ("database", "Database", crate::RetainedFieldRole::DatabaseHost, "mysql://"),
        ("server", "Server", crate::RetainedFieldRole::ServerHost, "ssh://"),
    ] {
        for (field_type, stored_type) in [("url", "url"), ("concealed-string", "password")] {
            let parse = |host: &str, first: bool| {
                let address = format!("{prefix}{host}:2222");
                let declared = service(kind, vec![typed_field("host", field_type, &address)]);
                let ordinary = fixtures::group("", &format!("Keyfold {group}"), vec![cxf_field("host", "other.example")]);
                let (a, b) = if first { (declared, ordinary) } else { (ordinary, declared) };
                let item = cxf_item("Node", &[], vec![basic_auth("user", &[]), a, b]).remove(0);
                assert_eq!(item.item_kind, kind);
                assert!(item.dev_meta.host.is_empty() && item.domains.is_empty() && !item.has_damaged_credentials);
                let fields = item.sections.iter().flat_map(|s| &s.fields);
                assert!(fields.clone().any(|f| f.value == "other.example" && f.retained_role == crate::RetainedFieldRole::None));
                let field = fields.into_iter().find(|f| f.value == address).unwrap();
                assert_eq!(field.field_type, stored_type);
                assert_eq!(field.retained_role, role);
                item
            };
            let batch = [parse("prod.example", true), parse("test.example", true), parse("prod.example", false)];
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &batch[..1], &options("skip")).report.imported_count, 1);
            let restored = cxf_round_trip(&batch);
            assert_eq!(duplicate_flags(&store.items, &batch, None), [true, false, true]);
            assert_eq!(duplicate_flags(&store.items, &restored, None), [true, false, true]);
            assert!(restored.iter().all(|i| i.sections.iter().flat_map(|s| &s.fields)
                .any(|f| f.retained_role == role && f.field_type == stored_type)));
            assert_eq!(commit_migration(&mut store, &restored[1..2], &options("skip")).report.imported_count, 1);
        }
    }
}

#[test]
fn hidden_and_url_hosts_use_the_protocol_across_sources() {
    for kind in ["server", "database"] {
        let original = import_host("cxf", kind, "url", "redis://cache.example/2", true);
        let mut store = MemoryStore::with_default_vault();
        assert_eq!(commit_migration(&mut store, &original, &options("skip")).report.imported_count, 1);
        for (provider, ty) in [("cxf", "url"), ("cxf", "concealed-string"), ("cli", "concealed-string"), ("pux", "concealed-string")] {
            for address in ["redis://cache.example/2", "rediss://cache.example/2", "redis://test.example/2", "redis://cache.example/3"] {
                let entries = import_host(provider, kind, ty, address, true);
                for batch in [&entries, &cxf_round_trip(&entries)] {
                    assert_eq!(batch.len(), 1, "{provider} {kind}");
                    let item = &batch[0];
                    assert_eq!(item.item_kind, kind, "{provider}");
                    assert!(item.dev_meta.host.is_empty() && item.domains.is_empty());
                    assert_replay(&store, batch);
                    let field = item.sections.iter().flat_map(|s| &s.fields).find(|f| f.value == address).unwrap();
                    assert_eq!(field.retained_role.locations(&field.value).next().unwrap().0, crate::RetainedFieldRole::Database);
                    assert_eq!(field.field_type, if ty == "url" { "url" } else { "password" });
                }
            }
        }
    }
}

#[test]
fn untitled_unbound_password_keeps_a_safe_title() {
    for (provider, ty) in [("cxf", "url"), ("cxf", "concealed-string"), ("cli", "concealed-string"), ("pux", "concealed-string")] {
        for (kind, title) in [("server", "Server"), ("database", "Database")] {
            let items = import_host(provider, kind, ty, "private.example:6380", false);
            assert_eq!(items.len(), 1, "{provider} {kind} {ty}");
            assert_eq!(items[0].title, title);
            assert_eq!(items[0].password, "pw");
            assert!(items[0].dev_meta.host.is_empty());
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &items, &options("skip")).report.imported_count, 1);
            let websites = ["https://alpha.example", "https://beta.example"];
            let entries = [websites, [websites[1], websites[0]], ["https://other.example", websites[0]]].map(|urls| {
                if provider == "cxf" {
                    cxf_item("", &urls, vec![
                        basic_auth("", &[]), service(kind, vec![typed_field("host", ty, "private.example:6380")]),
                    ]).remove(0)
                } else {
                    onepassword(provider, kind, "", &urls, &[
                        OpField::hidden("password", "pw"), OpField::hidden("hostname", "private.example:6380"),
                    ]).remove(0)
                }
            });
            for batch in [&entries[..], &cxf_round_trip(&entries)] {
                assert!(batch.iter().all(|item| item.title == title), "{provider} {kind} {ty}");
                assert_replay(&store, batch);
            }
        }
    }
}

#[test]
fn invalid_host_fallback_matches_all_protected_representations() {
    for (kind, scheme) in [("database", "mysql"), ("server", "ssh")] {
        let parse = |provider, ty, host| import_host(provider, kind, ty, &format!("{scheme}://{host}.example:70000"), true);
        let mut store = MemoryStore::with_default_vault();
        assert_eq!(commit_migration(&mut store, &parse("cxf", "string", "prod"), &options("skip")).report.imported_count, 1);
        for (provider, ty) in [("cxf", "url"), ("cxf", "concealed-string"), ("cli", "concealed-string"), ("pux", "concealed-string")] {
            let mut items = parse(provider, ty, "prod");
            items.extend(parse(provider, ty, "test"));
            assert_eq!(items.len(), 2);
            assert!(items.iter().all(|i| i.has_damaged_credentials && i.dev_meta.host.is_empty()));
            assert_eq!(duplicate_flags(&store.items, &items, None), [false, false]);
            assert_replay(&store, &cxf_round_trip(&items));
        }
    }
}

#[test]
fn unbound_host_protocols_and_their_default_ports_are_distinct() {
    for (provider, ty) in [("cxf", "url"), ("cxf", "concealed-string"), ("cli", "concealed-string"), ("pux", "concealed-string")] {
        let parse = |address: &str| import_host(provider, "server", ty, address, true).remove(0);
        let original = [parse("https://ops.example"), parse("ssh://ops.example"), parse("http://ops.example"),
                        parse("sftp://ops.example"), parse("https://ops.example:8443")];
        let aliases = [parse("HTTPS://OPS.EXAMPLE:443"), parse("ops.example:22"), parse("http://ops.example:80"),
                       parse("sftp://ops.example:22")];
        for strategy in ["skip", "keep_both"] {
            let mut store = MemoryStore::with_default_vault();
            let opts = options(strategy);
            assert_eq!(commit_migration(&mut store, &original, &opts).report.imported_count, 5, "{provider} {ty}");
            assert_eq!(duplicate_flags(&store.items, &aliases, None), [false, false, false, false]);
            assert_replay(&store, &cxf_round_trip(&original));
        }
    }
}

#[test]
fn declared_unbound_hosts_exclude_placeholder_connections() {
    for (kind, group, prefix, role) in [
        ("database", "Database", "mysql://", crate::RetainedFieldRole::DatabaseHost),
        ("server", "Server", "ssh://", crate::RetainedFieldRole::ServerHost),
    ] {
        for ty in ["url", "concealed-string"] {
            let parse = |host: &str, tagged: bool, first: bool, console: bool| {
                let address = format!("{prefix}{host}/Orders");
                let host = typed_field("host", ty, &address);
                let declared = if tagged {
                    service(kind, vec![host])
                } else {
                    let marker = cxf_field("itemKind", kind);
                    let fields = if first { vec![marker, host] } else { vec![host, marker] };
                    fixtures::group("", &format!("Keyfold {group}"), fields)
                };
                let mut credentials = vec![basic_auth("user", &[]), declared];
                if console { credentials.push(placeholder(&["https://console.example"])); }
                let item = cxf_item("Node", &[], credentials).remove(0);
                assert_eq!(item.item_kind, kind);
                assert!(item.dev_meta.host.is_empty() && item.domains.is_empty(), "{kind} {ty} {tagged} {console}");
                let fields = item.sections.iter().flat_map(|s| &s.fields);
                assert!(fields.clone().any(|f| f.value == address && f.retained_role == role), "{kind} {ty} {tagged}");
                if console {
                    assert!(fields.into_iter().any(|f| f.value == "https://console.example" && f.retained_role == crate::RetainedFieldRole::None));
                }
                item
            };
            let mut store = MemoryStore::with_default_vault();
            let original = parse("prod.example", true, false, false);
            assert_eq!(commit_migration(&mut store, &[original], &options("skip")).report.imported_count, 1);
            for tagged in [false, true] {
                let batch = [parse("prod.example", tagged, false, false), parse("test.example", tagged, true, true),
                             parse("prod.example", tagged, false, true)];
                assert_replay(&store, &batch);
                assert_replay(&store, &cxf_round_trip(&batch));
            }
        }
    }
}

#[test]
fn a_retained_dsn_does_not_claim_an_unrelated_web_address_on_the_same_host() {
    let passkey = cxf_passkey("app.example", "ops");
    let web = "https://app.example:8443/signin";
    let dsn = "mysql://app.example/Orders";
    for (urls, port) in [
        (&[dsn][..], ""),
        (&[dsn, web], "8443"),
        (&[dsn, "ssh://app.example:2222"], "2222"),
    ] {
        let items = cxf_item("Node", &[web], vec![
            basic_auth("user", urls), service("server", vec![]), passkey.clone(),
        ]);
        assert_eq!(items.len(), 2);
        let server = items.iter().find(|i| i.item_kind == "server").unwrap();
        assert_eq!(server.dev_meta.host, if port.is_empty() { "" } else { "app.example" });
        assert_eq!(server.dev_meta.port, port);
        assert!(server.domains.is_empty() && has_database_url(server, dsn));
        assert!(items.iter().any(|i| i.passkeys.len() == 1 && i.domains == ["app.example"]));
    }
}

#[test]
fn declared_hidden_hosts_exclude_independent_websites_across_importers() {
    let site = "https://console.example:8443/signin";
    for kind in ["server", "database"] {
        let reference = import_host("cxf", kind, "concealed-string", "prod.example", true);
        let mut store = MemoryStore::with_default_vault();
        assert_eq!(commit_migration(&mut store, &reference, &options("skip")).report.imported_count, 1);
        for file in ["cxf", "cli", "pux"] {
            let items = ["prod.example", "test.example"].map(|host| {
                if file == "cxf" {
                    cxf_item("Cache", &[site], vec![
                        basic_auth("", &[]), service(kind, vec![typed_field("host", "concealed-string", host)]),
                    ]).remove(0)
                } else {
                    onepassword(file, kind, "Cache", &[site], &[
                        OpField::hidden("password", "pw"), OpField::hidden("hostname", host),
                    ]).remove(0)
                }
            });
            for entries in [&items[..], &cxf_round_trip(&items)] {
                assert!(entries.iter().all(|i| i.dev_meta.host.is_empty() && i.domains.is_empty()), "{kind} {file}");
                assert_replay(&store, entries);
                assert!(entries.iter().all(|i| i.sections.iter().flat_map(|s| &s.fields)
                    .any(|f| f.value == site && f.retained_role == crate::RetainedFieldRole::None)));
            }
        }
    }
}

#[test]
fn retained_hosts_keep_distinct_dsn_paths_but_ignore_websites() {
    let parse = |provider: &str, url: &str| {
        let site = "https://console.example";
        let dsn = format!("postgresql://db.example/{url}");
        if matches!(provider, "cli" | "pux") {
            return onepassword(provider, "database", "Database", &[site, &dsn], &[
                OpField::hidden("hostname", "db.example"), OpField::hidden("password", "pw"),
            ]).remove(0);
        }
        let url = [dsn.as_str()];
        let scope = if provider == "scope" { &url[..] } else { &[] };
        let account = if provider == "primary" { &url[..] } else { &[] };
        let mut credentials = vec![
            basic_auth("", account), service("database", vec![typed_field("host", "concealed-string", "db.example")]),
            placeholder(&[site]),
        ];
        if provider == "placeholder" { credentials.push(placeholder(&url)); }
        cxf_item("Database", scope, credentials).remove(0)
    };
    let mut store = MemoryStore::with_default_vault();
    assert_eq!(commit_migration(&mut store, &[parse("primary", "Orders")], &options("skip")).report.imported_count, 1);
    for provider in ["primary", "scope", "placeholder", "cli", "pux"] {
        let batch = [parse(provider, "Orders"), parse(provider, "orders"), parse(provider, "%4Frders?mode=readonly")];
        for entries in [&batch[..], &cxf_round_trip(&batch)] {
            assert_replay(&store, entries);
            for item in entries {
                assert!(item.domains.is_empty() && item.dev_meta.host.is_empty() && item.dev_meta.database_name.is_empty());
                let fields = item.sections.iter().flat_map(|s| &s.fields);
                assert!(fields.clone().any(|f| f.value == "https://console.example" && f.retained_role == crate::RetainedFieldRole::None));
                assert!(fields.into_iter().any(|f| f.value.starts_with("postgresql://") && f.retained_role == crate::RetainedFieldRole::Database));
            }
        }
    }
}

#[test]
fn scheme_relative_services_beside_hidden_hosts_survive_dedup() {
    for (kind, paths) in [
        ("database", ["//db.example:5432/Orders", "//db.example:5432/orders"]),
        ("server", ["//db.example:2222", "//db.example:2233"]),
    ] {
        let parse = |address: &str, console: &str| {
            let mut fields = vec![typed_field("host", "concealed-string", "db.example")];
            if kind == "database" { fields.push(cxf_field("dbEngine", "PostgreSQL")); }
            cxf_item("Node", &[], vec![basic_auth("u", &[address, console]), service(kind, fields)]).remove(0)
        };
        let items = [parse(paths[0], "https://console.example"), parse(paths[1], "https://console.example"),
            parse(paths[0], "https://other.example")];
        for entries in [&items[..], &cxf_round_trip(&items)] {
            assert!(entries.iter().all(|i| i.dev_meta.host.is_empty() && i.domains.is_empty() && !i.has_damaged_credentials));
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &entries[..1], &options("skip")).report.imported_count, 1);
            assert_eq!(duplicate_flags(&store.items, entries, None), [true, false, false]);
            assert_eq!(commit_migration(&mut store, &entries[1..2], &options("skip")).report.imported_count, 1);
            assert_eq!(store.items.len(), 2);
        }
    }
}
