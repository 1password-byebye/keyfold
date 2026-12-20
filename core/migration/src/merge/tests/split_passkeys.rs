//! Service and login ownership when passkeys leave the primary account.

use super::*;
use super::fixtures::*;

#[test]
fn database_split_passkey_does_not_consume_database_path() {
    let extra = [cxf_passkey("backup.example", "ops")];
    let items = cxf_database(&["postgresql://backup.example/archive"], &[cxf_field("host", "prod.example")], &extra);
    let db = items.iter().find(|i| i.item_kind == "database").unwrap();
    assert_eq!(db.dev_meta.host, "prod.example");
    assert!(db.domains.is_empty());
    assert!(has_database_url(db, "postgresql://backup.example/archive"));
    assert_eq!(items.iter().find(|i| i.item_kind == "login").unwrap().domains, ["backup.example"]);
}

#[test]
fn split_passkey_site_does_not_select_the_database_transport() {
    let extra = [cxf_passkey("login.example", "ops")];
    let host = [cxf_field("host", "https://db.example:6432")];
    for (fields, urls) in [
        (&host[..], &["https://login.example/signin"][..]),
        (&[], &["https://login.example/signin", "https://db.example:6432"]),
        (&[], &["https://db.example:6432", "mysql://login.example/accounts"]),
    ] {
        let items = cxf_database(urls, fields, &extra);
        let m = &items.iter().find(|i| i.item_kind == "database").unwrap().dev_meta;
        let ep = crate::resolve_dev_endpoint(&m.host, &m.port);
        assert_eq!(ep.host, "db.example");
        assert_eq!(ep.port, "6432");
        assert_eq!(items.iter().find(|i| i.item_kind == "login").unwrap().domains, ["login.example"]);
    }
}

#[test]
fn split_ssh_logins_use_retained_endpoints_without_granting_sites() {
    assert_split_ssh_addresses("ssh://");
}

#[test]
fn bare_and_protocol_relative_ssh_endpoints_also_distinguish_passwords() {
    for prefix in ["", "//", "sftp://", "scp://", "git+ssh://"] {
        assert_split_ssh_addresses(prefix);
    }
}

fn assert_split_ssh_addresses(prefix: &str) {
    assert_split_service_addresses(prefix, "", "Server URL", "login");
}

#[test]
fn split_ssh_keys_keep_endpoint_identity_in_notes_and_api_credentials() {
    for kind in ["secureNote", "apiCredential"] {
        let parse = |host: &str, port: &str, key: &str| {
            let mut credentials = vec![
                ssh_key(key), placeholder(&[&format!("ssh://{host}:{port}")]), cxf_passkey(host, "ops"),
            ];
            if kind == "apiCredential" { credentials.push(api_key("user", "token")); }
            let items = cxf_item("Node", &[], credentials);
            assert_eq!(items.len(), 2);
            items.into_iter().find(|i| i.item_kind == kind).unwrap()
        };
        let batch = [parse("prod.example", "2222", "AAAA"), parse("test.example", "2222", "BBBB"), parse("prod.example", "2223", "CCCC")];
        let restored = cxf_round_trip(&batch);
        for entries in [&batch[..], &restored] {
            assert_eq!(entries.len(), 3);
            assert!(entries.iter().all(|i| i.item_kind == kind && i.domains.is_empty() && i.passkeys.is_empty()));
            for strategy in ["skip", "keep_both"] {
                let mut store = MemoryStore::with_default_vault();
                let opts = options(strategy);
                assert_eq!(commit_migration(&mut store, &entries[..1], &opts).report.imported_count, 1);
                assert_eq!(duplicate_flags(&store.items, entries, None), [true, false, false]);
                assert_eq!(commit_migration(&mut store, &entries[1..], &opts).report.imported_count, 2);
                assert_eq!(duplicate_flags(&store.items, entries, None), [true; 3]);
                assert_eq!(store.items.len(), 3);
                for (key, address) in [("AAAA", "prod.example:2222"), ("BBBB", "test.example:2222"), ("CCCC", "prod.example:2223")] {
                    let saved = store.items.iter().find(|i| field_values(i).contains(&format!("SSH Public Key=ssh-ed25519 {key}"))).unwrap();
                    assert!(saved.domains.is_empty());
                    assert!(field_values(saved).contains(&format!("Server URL=ssh://{address}")));
                }
            }
        }
    }
}

#[test]
fn split_ssh_keeps_recognized_database_services() {
    for scheme in ["mysql://", "postgresql://", "rediss://"] {
        assert_split_service_addresses(scheme, "/Orders", "Database URL", "login");
    }
}

#[test]
fn same_display_url_keeps_the_service_role_when_passkey_owns_the_site() {
    let parse = |host: &str, a: &str, b: &str| {
        let items = cxf_item("Node", &[&format!("{host}:2222{a}")], vec![
            basic_auth("user", &[]), service("server", vec![]),
            placeholder(&[&format!("{host}:2222{b}")]), cxf_passkey(host, "ops"),
        ]);
        let main = items.into_iter().find(|i| i.item_kind == "server").unwrap();
        assert!(main.dev_meta.host.is_empty() && main.domains.is_empty());
        let fields = main.sections.iter().flat_map(|s| &s.fields);
        assert_eq!(fields.clone().filter(|f| f.value == format!("{host}:2222?env=test") && f.field_type == "password").count(), 1);
        let shown: Vec<_> = fields.filter(|f| f.value == format!("{host}:2222")).collect();
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].retained_role, crate::RetainedFieldRole::Server);
        assert_eq!(shown[0].label, "Server URL");
        main
    };
    let query = "?env=test";
    let batch = [parse("prod.example", "", query), parse("test.example", query, ""),
                 parse("prod.example", query, ""), parse("prod.example", query, query)];
    let mut store = MemoryStore::with_default_vault();
    assert_eq!(commit_migration(&mut store, &batch[..1], &options("skip")).report.imported_count, 1);
    assert_eq!(duplicate_flags(&store.items, &batch, None), [true, false, false, true]);
    assert_replay(&store, &cxf_round_trip(&batch));
}

#[test]
fn database_keeps_ssh_service_with_or_without_a_split_passkey() {
    for scheme in ["ssh://", "sftp://", "git+ssh://"] {
        assert_split_service_addresses(scheme, "", "Server URL", "database");
    }
    let parse = |host: &str, with_passkey: bool| {
        let key = with_passkey.then(|| cxf_passkey(host, "ops"));
        let items = cxf_database(&[&format!("ssh://{host}")], &[], key.as_slice());
        assert_eq!(items.len(), if with_passkey { 2 } else { 1 });
        let db = items.into_iter().find(|i| i.item_kind == "database").unwrap();
        assert!(db.domains.is_empty() && db.dev_meta.host.is_empty() && db.passkeys.is_empty());
        assert!(db.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == format!("ssh://{host}")
            && f.retained_role == crate::RetainedFieldRole::Server));
        db
    };
    let batch = [parse("prod.example", true), parse("prod.example", false), parse("test.example", true)];
    let mut store = MemoryStore::with_default_vault();
    assert_eq!(commit_migration(&mut store, &batch[..1], &options("skip")).report.imported_count, 1);
    assert_eq!(duplicate_flags(&store.items, &batch, None), [true, true, false]);
    assert_eq!(duplicate_flags(&store.items, &cxf_round_trip(&batch), None), [true, true, false]);
}

#[test]
fn protocol_relative_service_without_a_login_site_survives_passkey_split() {
    let passkey = [cxf_passkey("db.example", "ops")];
    let parse = |path: &str, port: &str| {
        let address = format!("//db.example{port}/{path}");
        let items = cxf_database(&[&address], &[], &passkey);
        assert_eq!(items.len(), 2);
        let db = items.into_iter().find(|i| i.item_kind == "database").unwrap();
        assert!(db.dev_meta.host.is_empty() && db.domains.is_empty() && db.passkeys.is_empty());
        assert!(db.sections.iter().flat_map(|s| &s.fields).any(|f| f.retained_role == crate::RetainedFieldRole::Database && f.value == address));
        db
    };
    let original = [parse("Orders", ":5432"), parse("orders", ":5432"), parse("Orders", ":6432"), parse("", "")];
    let mut store = MemoryStore::with_default_vault();
    assert_eq!(commit_migration(&mut store, &original, &options("skip")).report.imported_count, 4);
    assert_eq!(duplicate_flags(&store.items, &cxf_round_trip(&original), None), [true; 4]);
}

#[test]
fn bare_services_keep_their_declared_identity_after_a_login_split() {
    let key = [cxf_passkey("db.example", "ops")];
    let primary = typed_field("host", "concealed-string", "prod.example");
    let settings = vec![cxf_field("dbEngine", "PostgreSQL"), cxf_field("port", "7777")];
    let service_url = "postgresql://db.example:6432";
    for (host, account, scope) in [
        (vec![typed_field("host", "concealed-string", "db.example")], basic_auth("dba", &[]), None),
        (vec![primary.clone(), cxf_field("host", "db.example")], basic_auth("dba", &[]), None),
        (vec![primary.clone(), typed_field("host", "concealed-string", "db.example")], basic_auth("dba", &[]), None),
        (vec![primary.clone()], basic_auth("dba", &["postgresql://db.example"]), None),
        (vec![primary], placeholder(&[service_url]), None),
        (vec![cxf_field("port", "7777")], basic_auth("dba", &["postgresql://db.example:5432"]), None),
        (settings.clone(), basic_auth("dba", &["https://db.example"]), Some(service_url)),
        (settings, basic_auth("dba", &[]), Some("postgresql://db.example:7777")),
    ] {
        let parse = |prefix: &str, port: &str, name: &str| {
            let address = format!("{prefix}db.example:{port}/{name}");
            let mut urls = vec![address.as_str()];
            urls.extend(scope);
            let items = cxf_item("Orders", &urls, vec![
                account.clone(), service("database", host.clone()), key[0].clone(),
            ]);
            assert!(items.iter().any(|i| i.item_kind == "login" && i.passkeys.len() == 1));
            let db = items.into_iter().find(|i| i.item_kind == "database").unwrap();
            assert!(db.dev_meta.host.is_empty() && db.domains.is_empty());
            db
        };
        let store = MemoryStore::with_default_vault();
        for prefix in ["", "//"] {
            let cases = [parse(prefix, "6432", "Orders"), parse(prefix, "6432", "orders"), parse(prefix, "5432", "Orders")];
            assert_replay(&store, &cases);
            assert_replay(&store, &cxf_round_trip(&cases));
        }
    }
}

#[test]
fn retained_ssh_endpoints_remain_valid_on_a_mixed_login() {
    for host in ["[2001:db8::1]", "intranet", "ssh.example"] {
        let parse = |password: &str, port: &str| cxf_item("Node", &[], vec![
            account("u", password, &["mysql://db.example/Orders"]), ssh_key("AAAA"),
            placeholder(&[&format!("ssh://{host}:{port}")]),
        ]);
        let items = parse("original", "2222");
        assert_eq!(items[0].item_kind, "login");
        assert!(!items[0].has_damaged_credentials, "{host}");
        assert!(items[0].domains.is_empty() && items[0].dev_meta.host.is_empty());
        assert!(items[0].sections.iter().flat_map(|s| &s.fields).any(|f|
            f.value == format!("ssh://{host}:2222") && f.retained_role == crate::RetainedFieldRole::Server));
        let mut store = MemoryStore::with_default_vault();
        assert_eq!(commit_migration(&mut store, &items, &options("skip")).report.imported_count, 1);
        assert_eq!(commit_migration(&mut store, &parse("changed", "2222"), &options("skip")).report.imported_count, 1);
        assert_eq!(store.items[0].password, "changed");
        assert!(parse("invalid", "70000")[0].has_damaged_credentials);
    }
}

#[test]
fn split_services_never_override_a_primary_database_at_the_same_endpoint() {
    let passkey = cxf_passkey("db.example", "app");
    let archive = "postgresql://db.example:6432/Archive";
    let parse = |name: &str, host: &str, separate: bool| {
        let mut fields = vec![cxf_field("host", host)];
        if separate { fields.push(cxf_field("port", "6432")); }
        let address = format!("postgresql://db.example:6432/{name}");
        let items = cxf_item("Node", &[archive], vec![
            basic_auth("user", &[&address]), service("database", fields), passkey.clone(),
        ]);
        items.into_iter().find(|item| item.item_kind == "database").unwrap()
    };
    let items = [
        parse("Orders", "db.example", false), parse("Orders", "db.example", true),
        parse("Orders", "db.example:6432", false), parse("orders", "db.example", true),
    ];
    for batch in [&items[..], &cxf_round_trip(&items)] {
        assert!(batch.iter().all(|item| has_database_url(item, archive)));
        assert!(batch[..3].iter().all(|item| item.dev_meta.database_name == "Orders"));
        let mut store = MemoryStore::with_default_vault();
        assert_eq!(commit_migration(&mut store, &batch[..1], &options("skip")).report.imported_count, 1);
        assert_replay(&store, batch);
    }
}

#[test]
fn split_passkey_preserves_only_compatible_database_supplements() {
    let passkey = cxf_passkey("db.example", "app");
    let primary = "postgresql://db.example/Orders";
    let parse = |extra: &str, first: bool| {
        let urls = if first { [primary, extra] } else { [extra, primary] };
        let items = cxf_item("Node", &urls, vec![
            basic_auth("dba", &[primary]), service("database", vec![]), passkey.clone(),
        ]);
        assert!(items.iter().any(|i| i.passkeys.len() == 1 && i.domains == ["db.example"]));
        items.into_iter().find(|i| i.item_kind == "database").unwrap()
    };
    for first in [false, true] {
        let mut store = MemoryStore::with_default_vault();
        let backup = "postgresql://db.example:6432/Orders";
        let item = parse(backup, first);
        assert!(item.dev_meta.port.is_empty());
        assert!(has_database_url(&item, backup));
        assert_eq!(commit_migration(&mut store, &[item], &options("skip")).report.imported_count, 1);
        // The alternate URI is now a stored field. A different spelling
        // of that field also matters to exact-content duplicate detection.
        let alias = "postgres://db.example:6432/Orders";
        let batch = [parse(backup, first), parse("postgresql://db.example:6433/Orders", first),
            parse("postgresql://db.example:6432/orders", first), parse("mysql://db.example:6432/Orders", first),
            parse("https://db.example:6432/signin", first), parse(alias, first)];
        for entries in [&batch[..], &cxf_round_trip(&batch)] {
            assert_eq!(duplicate_flags(&store.items, entries, None), [true, false, false, false, false, false]);
            assert!(has_database_url(&entries[5], alias));
            assert!(entries.iter().all(|i| i.dev_meta.port.is_empty() && i.dev_meta.database_name == "Orders"));
            assert!(has_database_url(&entries[0], backup));
            assert!(has_database_url(&entries[1], "postgresql://db.example:6433/Orders"));
        }
    }
}

#[test]
fn split_login_sites_beside_hidden_hosts_do_not_claim_service_identity() {
    let passkey = [cxf_passkey("login.example", "app")];
    let parse = |site: &str| {
        let fields = [typed_field("host", "concealed-string", "prod.example")];
        let items = cxf_database(&[site], &fields, &passkey);
        assert!(items.iter().any(|i| i.passkeys.len() == 1));
        items.into_iter().find(|i| i.item_kind == "database").unwrap()
    };
    let mut store = MemoryStore::with_default_vault();
    assert_eq!(commit_migration(&mut store, &[parse("https://login.example")], &options("skip")).report.imported_count, 1);
    let batch = [parse("login.example"), parse("https://login.example:8443/path"), parse("login.example:8443/path"),
                 parse("//login.example:5432/Orders"), parse("postgresql://login.example:5432/Orders")];
    for entries in [&batch[..], &cxf_round_trip(&batch)] {
        assert!(entries.iter().all(|i| i.dev_meta.host.is_empty() && i.domains.is_empty()));
        assert_replay(&store, entries);
    }
}

#[test]
fn claimed_hosts_accept_only_compatible_split_services() {
    let passkey = cxf_passkey("db.example", "app");
    let origin = "https://db.example:8443";
    let admin = "https://admin.example";
    let old = "old.example:5432";
    for (urls, other_scope, explicit_port, retained) in [
        (&["db.example", origin][..], None, false, origin),
        (&[origin, "db.example"], None, false, origin),
        (&[origin], None, false, origin),
        (&[origin], Some(admin), false, admin),
        (&[admin, origin], Some(admin), false, admin),
        (&[origin, admin], Some(admin), false, admin),
        (&["db.example:5432"], None, true, "db.example:5432"),
        (&["postgresql://db.example:5432"], None, true, "postgresql://db.example:5432"),
        (&["postgresql://db.example:5432/Other"], None, true, "postgresql://db.example:5432/Other"),
        (&["db.example:5432"], Some(old), true, old),
        (&["//db.example:5432"], None, true, "//db.example:5432"),
    ] {
        let parse = |name: &str| {
            let fields = if explicit_port { vec![cxf_field("port", "6432")] } else { vec![] };
            let address = format!("postgresql://db.example:6432/{name}");
            let mut scope = Vec::from_iter(other_scope);
            scope.push(address.as_str());
            let items = cxf_item("Node", &scope, vec![
                basic_auth("user", urls), service("database", fields), passkey.clone(),
            ]);
            items.into_iter().find(|i| i.item_kind == "database").unwrap()
        };
        let batch = [parse("Orders"), parse("orders")];
        for entries in [&batch[..], &cxf_round_trip(&batch)] {
            let m = &entries[0].dev_meta;
            assert_eq!((m.host.as_str(), m.port.as_str(), m.db_engine.as_str(), m.database_name.as_str()),
                       ("db.example", "6432", "PostgreSQL", "Orders"));
            assert!(has_database_url(&entries[0], retained));
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &entries[..1], &options("skip")).report.imported_count, 1);
            assert_eq!(duplicate_flags(&store.items, entries, None), [true, false]);
        }
    }
}

#[test]
fn an_explicit_service_can_complete_a_competing_declaration_even_with_a_passkey() {
    let passkey = cxf_passkey("db.example", "web");
    let server = service("server", vec![cxf_field("host", "prod.example"), cxf_field("port", "2222")]);
    let db = group("", "Keyfold Database", vec![cxf_field("itemKind", "database"), cxf_field("dbEngine", "PostgreSQL")]);
    let parse = |address: &str, primary: &[&str], split: bool| {
        let mut credentials = vec![basic_auth("ops", primary), server.clone(), db.clone()];
        if split { credentials.push(passkey.clone()); }
        let items = cxf_item("Node", &[address], credentials);
        assert_eq!(items.len(), if split { 2 } else { 1 });
        items.into_iter().find(|i| i.item_kind == "server").unwrap()
    };
    let healthy = parse("https://db.example/login", &[], true);
    assert!(!healthy.has_damaged_credentials);
    assert!(!parse("db.example:6432/Orders", &[], true).has_damaged_credentials);
    let mut store = MemoryStore::with_default_vault();
    commit_migration(&mut store, &[healthy], &options("skip"));
    let explicit = "postgresql://db.example:6432/Orders";
    let primary = &["https://db.example"][..];
    for (address, urls) in [(explicit, &[][..]), (explicit, primary), ("db.example:6432/Orders", primary)] {
        let services = [parse(address, urls, true), parse(address, urls, false)];
        for batch in [&services[..], &cxf_round_trip(&services)] {
            assert!(batch.iter().all(|i| i.has_damaged_credentials && i.dev_meta.host.is_empty()), "{address}");
            for item in batch {
                assert_eq!(duplicate_flags(&store.items, std::slice::from_ref(item), None), [false]);
            }
            let fields = batch[0].sections.iter().flat_map(|s| &s.fields);
            for value in ["prod.example", "2222", "PostgreSQL", address] {
                assert!(fields.clone().any(|f| f.value == value), "{address} {value}");
            }
        }
    }
}

#[test]
fn a_bare_supplement_of_the_primary_account_does_not_reappear_on_its_split_login() {
    let passkey = cxf_passkey("db.example", "web");
    let endpoint = "db.example:6432/Orders";
    for website in ["https://db.example", "https://db.example:8443"] {
        let items = cxf_item("Node", &[endpoint], vec![
            basic_auth("ops", &[website]), passkey.clone(), service("database", vec![
                typed_field("port", "concealed-string", "6432"),
                typed_field("databaseName", "concealed-string", "Orders"),
            ]),
        ]);
        for batch in [&items, &cxf_round_trip(&items)] {
            let main = batch.iter().find(|i| i.item_kind == "database").unwrap();
            let login = batch.iter().find(|i| !i.passkeys.is_empty()).unwrap();
            assert_eq!(main.dev_meta.host, "db.example");
            assert!(main.dev_meta.port.is_empty() && main.dev_meta.database_name.is_empty());
            assert_eq!(login.domains, ["db.example"]);
            assert!(!batch.iter().flat_map(|i| &i.sections).flat_map(|s| &s.fields)
                .any(|f| f.value == endpoint && f.field_type != "password"));
        }
    }
}

#[test]
fn an_ssh_path_can_supply_a_port_without_becoming_a_login_url() {
    let passkey = cxf_passkey("app.example", "web");
    let website = "https://app.example:2222/login";
    for address in ["ssh://app.example:2222/home/ops", "app.example:2222/home/ops"] {
        let parse = |split: bool, hidden: bool| {
            let mut fields = vec![cxf_field("host", "app.example")];
            if hidden { fields.push(typed_field("port", "concealed-string", "2222")); }
            let mut credentials = vec![basic_auth("ops", &[]), service("server", fields)];
            if split { credentials.push(passkey.clone()); }
            cxf_item("Node", &[address, website], credentials)
        };
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &parse(false, false), &options("skip"));
        assert_eq!(store.items[0].dev_meta.port, "2222");
        for hidden in [false, true] {
            let input = parse(true, hidden);
            for batch in [&input, &cxf_round_trip(&input)] {
                let main = batch.iter().find(|i| i.item_kind == "server").unwrap();
                assert_eq!(main.dev_meta.port, if hidden { "" } else { "2222" }, "{address}");
                assert_replay(&store, std::slice::from_ref(main));
                assert!(main.sections.iter().flat_map(|s| &s.fields)
                    .any(|f| f.value == address && (f.field_type == "password") == hidden));
                let login = batch.iter().find(|i| !i.passkeys.is_empty()).unwrap();
                let fields = login.sections.iter().flat_map(|s| &s.fields);
                assert!(!fields.clone().any(|f| f.value == address));
                assert!(fields.clone().any(|f| f.value == website && f.field_type != "password"));
            }
        }
    }
}

#[test]
fn split_login_keeps_web_ports_without_redisplaying_service_settings() {
    let passkey = cxf_passkey("db.example", "web");
    let web = "https://db.example:6432/login";
    for service in ["postgresql://db.example:6432/Orders", "db.example:6432/Orders"] {
        for urls in [[service, web], [web, service]] {
            let items = cxf_database(&urls, &[
                cxf_field("host", "db.example"), cxf_field("dbEngine", "PostgreSQL"),
                typed_field("port", "concealed-string", "6432"),
                typed_field("databaseName", "concealed-string", "Orders"),
            ], std::slice::from_ref(&passkey));
            for batch in [&items, &cxf_round_trip(&items)] {
                assert_eq!(batch.len(), 2);
                let login = batch.iter().find(|i| !i.passkeys.is_empty()).unwrap();
                assert_eq!(login.domains, ["db.example"]);
                assert!(!batch.iter().flat_map(|i| &i.sections).flat_map(|s| &s.fields)
                    .any(|f| f.value == service && f.field_type != "password"));
                assert!(login.sections.iter().flat_map(|s| &s.fields)
                    .any(|f| f.field_type != "password" && f.value == web), "{urls:?}");
            }
        }
    }
}

#[test]
fn split_service_ports_preserve_the_selected_database_uri() {
    let passkey = cxf_passkey("app.example", "web");
    for (kind, primary, path) in [("server", "ssh://app.example", ""), ("database", "postgresql://app.example/Orders", "/Orders")] {
        let parse = |address: &str, declared: bool, reverse: bool| {
            let fields = if declared { vec![cxf_field("host", "app.example")] } else { vec![] };
            let first = "https://app.example:8443/login";
            let urls = if reverse { [address, first] } else { [first, address] };
            let items = cxf_item("Host", &urls, vec![
                basic_auth("u", &[primary]), service(kind, fields), passkey.clone(),
            ]);
            assert_eq!(items.len(), 2);
            items.into_iter().find(|i| i.item_kind == kind).unwrap()
        };
        let scheme = if kind == "server" { "ssh://" } else { "postgresql://" };
        for prefix in [scheme, "", "//"] {
            for declared in [false, true] {
                let address = |p| format!("{prefix}app.example:{p}{path}");
                let batch = [parse(&address("2222"), declared, false), parse(&address("2222"), declared, true),
                    parse(&address("2223"), declared, false), parse("https://app.example:8000", declared, false)];
                for entries in [&batch[..], &cxf_round_trip(&batch)] {
                    if kind == "database" {
                        for (item, port) in entries.iter().zip(["2222", "2222", "2223"]) {
                            assert!(item.dev_meta.port.is_empty());
                            assert!(has_database_url(item, &address(port)), "{prefix} {declared} {port}");
                        }
                    } else {
                        assert_eq!(entries[0].dev_meta.port, "2222");
                        assert_eq!(entries[2].dev_meta.port, "2223");
                    }
                    assert!(entries[3].dev_meta.port.is_empty());
                    let mut store = MemoryStore::with_default_vault();
                    assert_eq!(commit_migration(&mut store, &entries[..1], &options("skip")).report.imported_count, 1);
                    assert_eq!(duplicate_flags(&store.items, entries, None), [true, true, false, false]);
                }
            }
        }
    }
}
