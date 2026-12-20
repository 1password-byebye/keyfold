//! Resolving database services, preserving their source values and comparing effective connections.

use super::*;
use super::fixtures::*;

#[test]
fn database_backfill_respects_protocol_and_engine() {
    let csv = "Title,URL,Username,Password,Notes,Type\nOrders,postgresql://db.example/orders;mysql://db.example:3306/orders,dba,pw,,Database\n";
    let op = crate::MigrationRegistry::default().parse_for_provider("onepassword", "db.csv", csv.as_bytes()).unwrap();
    let cxf = cxf_database(&["postgresql://db.example/orders", "mysql://db.example:3306/orders"], &[], &[]);
    for item in [&cxf[0], &op.items[0]] {
        assert_eq!(item.dev_meta.db_engine, "PostgreSQL");
        assert_eq!(item.dev_meta.port, "");
        assert!(has_database_url(item, "mysql://db.example:3306/orders"));
    }
    let explicit = cxf_database(&["mysql://db.example:3306/orders"], &[cxf_field("dbEngine", "PostgreSQL")], &[]);
    assert_eq!(explicit[0].dev_meta.port, "");
    assert!(has_database_url(&explicit[0], "mysql://db.example:3306/orders"));
    let alias = cxf_database(&["postgresql://db.example/orders", "postgres://db.example:6432/orders"], &[], &[]);
    assert!(alias[0].dev_meta.port.is_empty());
    assert!(has_database_url(&alias[0], "postgres://db.example:6432/orders"));

    let csv = b"Title,Type,URL,Username,Password\nOrders,Database,db.example:1521/XE,dba,pw\n";
    let parsed = crate::MigrationRegistry::default().parse_for_provider("onepassword", "db.csv", csv).unwrap();
    for batch in [&parsed.items, &cxf_round_trip(&parsed.items)] {
        let m = &batch[0].dev_meta;
        assert_eq!((m.host.as_str(), m.port.as_str(), m.database_name.as_str()), ("db.example", "1521", "XE"));
        let db = crate::resolve_dev_database_with_port(&m.host, &m.port, &m.db_engine, &m.database_name);
        assert!(db.scheme.is_empty() && db.db_engine.is_empty());
        assert_eq!(db.dsn_scheme(), "postgresql");
    }
}

#[test]
fn database_placeholder_keeps_other_paths_and_engines() {
    let items = cxf_database(
        &["postgresql://db.example:6432/orders"],
        &[],
        &[placeholder(&["postgresql://db.example:6432/Orders", "postgresql://db.example/archive", "mysql://db.example:6432/orders", "postgresql://db.example:6432/orders"])],
    );
    assert!(has_database_url(&items[0], "postgresql://db.example:6432/Orders"));
    assert!(has_database_url(&items[0], "postgresql://db.example/archive"));
    assert!(has_database_url(&items[0], "mysql://db.example:6432/orders"));
    assert!(!has_database_url(&items[0], "postgresql://db.example:6432/orders"));
    assert!(items[0].domains.is_empty());
}

#[test]
fn database_retains_special_protocols_without_userinfo() {
    for (scheme, db) in [("mongodb+srv", "Analytics"), ("rediss", "2")] {
        let url = format!("{scheme}://dba:secret@cluster.example/{db}?token=secret");
        let items = cxf_database(&[&url], &[], &[]);
        let csv = format!("Title,URL,Username,Password,Notes,Type\nData,{url},dba,pw,,Database\n");
        let op = crate::MigrationRegistry::default().parse_for_provider("onepassword", "db.csv", csv.as_bytes()).unwrap();
        for item in [&items[0], &op.items[0]] {
            assert_eq!(item.dev_meta.host, format!("{scheme}://cluster.example"));
            assert_eq!(item.dev_meta.database_name, db);
            assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == url));
        }
    }
}

#[test]
fn database_damaged_engine_preserves_existing_record() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("skip");
    opts.vault_mode = "single".into();
    let cli = |field: Option<JsonValue>| {
        let mut fields = vec![
            OpField::plain("hostname", "db.example").cli_field(), OpField::plain("port", "3306").cli_field(),
            OpField::plain("username", "dba").cli_field(), OpField::hidden("password", "pw").cli_field(),
        ];
        fields.extend(field);
        let item = obj(vec![("id", jstr("db")), ("title", jstr("Orders")), ("category", jstr("DATABASE")),
                            ("fields", JsonValue::Array(fields))]);
        let source = JsonValue::Array(vec![item]).to_json_string();
        reg.parse_for_provider("onepassword", "db.json", source.as_bytes()).unwrap().items
    };
    let healthy = cli(Some(OpField::plain("database_type", "MySQL").cli_field()));
    assert_eq!(commit_migration(&mut store, &healthy, &opts).report.imported_count, 1);
    assert!(!cli(None)[0].has_damaged_credentials);
    assert!(!cli(Some(OpField::plain("database_type", "").cli_field()))[0].has_damaged_credentials);
    for bad in [
        cli(Some(obj(vec![("id", jstr("database_type")), ("type", jstr("STRING")), ("value", JsonValue::Null)]))),
        cli(Some(obj(vec![("id", jstr("engine")), ("type", jstr("STRING"))]))),
        cli(Some(obj(vec![("id", jstr("database_type")), ("type", jstr("OTP")), ("value", jstr("JBSWY3DPEHPK3PXP"))]))),
        cxf_database(&["db.example:3306"], &[null_field("dbEngine")], &[]),
        cxf_database(
            &["db.example:3306"],
            &[obj(vec![("fieldType", jstr("string")), ("label", jstr("database engine"))])],
            &[],
        ),
    ] {
        assert!(bad[0].has_damaged_credentials);
        check_independent_import(&store, &bad, &opts, 1);
        assert_eq!(store.items[0].dev_meta.db_engine, "MySQL");
    }
}

#[test]
fn special_protocols_do_not_overwrite_direct_connections() {
    for (special, plain) in [("rediss", "redis"), ("mongodb+srv", "mongodb")] {
        let mut store = MemoryStore::with_default_vault();
        let mut opts = options("skip");
        opts.vault_mode = "single".into();
        let direct = cxf_database(&[&format!("{plain}://db.example/data")], &[], &[]);
        let discovery = cxf_database(&[&format!("{special}://db.example/data")], &[], &[]);
        assert_eq!(commit_migration(&mut store, &direct, &opts).report.imported_count, 1);
        assert_eq!(duplicate_flags(&store.items, &discovery, None), vec![false]);
        assert_eq!(commit_migration(&mut store, &discovery, &opts).report.imported_count, 1);
        assert_eq!(duplicate_flags(&store.items, &discovery, None), vec![true]);
    }
}

#[test]
fn explicit_database_fields_are_checked_before_binding_the_primary_address() {
    let items = cxf_database(
        &["mongodb+srv://db.example/orders", "mongodb://db.example:27018/Orders"],
        &[cxf_field("databaseName", "Orders")],
        &[],
    );
    let op = r#"[{"id":"db","category":"DATABASE","title":"Orders","fields":[
        {"id":"database","type":"STRING","value":"Orders"}],
        "urls":[{"href":"mongodb+srv://db.example/orders"},{"href":"mongodb://db.example:27018/Orders"}]}]"#;
    let cli = crate::MigrationRegistry::default().parse_for_provider("onepassword", "db.json", op.as_bytes()).unwrap();
    for item in [&items[0], &cli.items[0]] {
        assert_eq!(item.dev_meta.database_name, "Orders");
        assert_eq!(item.dev_meta.host, "db.example");
        assert_eq!(item.dev_meta.port, "27018");
        assert_eq!(item.dev_meta.db_engine, "MongoDB");
        assert!(has_database_url(item, "mongodb+srv://db.example/orders"));
    }
    let explicit = cxf_database(
        &["mysql://wrong.example:3306/orders", "postgres://right.example:5432/Orders"],
        &[cxf_field("dbEngine", "PostgreSQL"), cxf_field("port", "5432")],
        &[],
    );
    assert_eq!(explicit[0].dev_meta.host, "right.example");
    assert_eq!(explicit[0].dev_meta.database_name, "Orders");
}

#[test]
fn database_srv_never_absorbs_a_direct_port() {
    let items = cxf_database(&["mongodb+srv://db.example/Orders", "db.example:27018/Orders"], &[], &[]);
    let csv = b"Title,Type,URL,Username,Password\nOrders,Database,mongodb+srv://db.example/Orders;db.example:27018/Orders,dba,pw\n";
    let op = crate::MigrationRegistry::default().parse_for_provider("onepassword", "db.csv", csv).unwrap();
    for item in [&items[0], &op.items[0]] {
        assert_eq!(item.dev_meta.host, "mongodb+srv://db.example");
        assert_eq!(item.dev_meta.port, "");
        assert!(has_database_url(item, "db.example:27018/Orders"));
    }
}

#[test]
fn database_bare_host_can_learn_transport_but_explicit_protocol_is_respected() {
    for (host, expected_host, expected_port) in [
        ("cache.example", "rediss://cache.example", "6380"),
        ("redis://cache.example", "redis://cache.example", ""),
    ] {
        let fields = [cxf_field("host", host), cxf_field("dbEngine", "Redis"), cxf_field("databaseName", "2")];
        let items = cxf_database(&["rediss://cache.example:6380/2"], &fields, &[]);
        let cli = onepassword("cli", "database", "Cache", &["rediss://cache.example:6380/2"], &[
            OpField::plain("hostname", host), OpField::plain("database_type", "Redis"), OpField::plain("database", "2"),
        ]);
        for item in [&items[0], &cli[0]] {
            assert_eq!(item.dev_meta.host, expected_host);
            assert_eq!(item.dev_meta.port, expected_port);
            assert_eq!(has_database_url(item, "rediss://cache.example:6380/2"), expected_port.is_empty());
        }
    }
    let ordinary = cxf_database(&["redis://cache.example/2", "rediss://cache.example:6380/2"], &[], &[]);
    assert_eq!(ordinary[0].dev_meta.port, "");
    assert!(has_database_url(&ordinary[0], "rediss://cache.example:6380/2"));
}

#[test]
fn placeholder_database_protocol_must_be_represented_before_suppression() {
    let items = cxf_database(
        &["https://console.example"],
        &[cxf_field("host", "db.example"), cxf_field("databaseName", "orders")],
        &[placeholder(&["mysql://db.example/orders"])],
    );
    assert!(has_database_url(&items[0], "mysql://db.example/orders"));
    assert!(items[0].dev_meta.db_engine.is_empty());
}

#[test]
fn independent_services_never_supply_database_fields() {
    let csv = b"Title,Type,URL,Username,Password\nOrders,Database,postgresql://db.example;https://db.example:8443/admin,dba,pw\n";
    let op = crate::MigrationRegistry::default().parse_for_provider("onepassword", "db.csv", csv).unwrap();
    let cxf = cxf_database(&["postgresql://db.example", "https://db.example:8443/admin"], &[], &[]);
    let first = cxf_database(&["https://db.example:8443/admin", "postgresql://db.example"], &[], &[]);
    for item in [&op.items[0], &cxf[0], &first[0]] {
        assert_eq!(item.dev_meta.host, "db.example");
        assert_eq!(item.dev_meta.db_engine, "PostgreSQL");
        assert!(item.dev_meta.port.is_empty());
        assert!(item.dev_meta.database_name.is_empty());
        assert!(has_database_url(item, "https://db.example:8443/admin"));
    }
}

#[test]
fn server_and_database_constraints_are_independent() {
    let urls = ["rediss://primary.example:6380/2", "redis://backup.example/2"];
    for port in [None, Some(cxf_field("port", "6380"))] {
        let mut fields = vec![cxf_field("dbEngine", "Redis")];
        fields.extend(port);
        let items = cxf_item("Cache", &urls, vec![
            service("server", vec![cxf_field("port", "22")]), service("database", fields),
        ]);
        let item = &items[0];
        assert_eq!(item.dev_meta.host, "rediss://primary.example");
        assert_eq!(item.dev_meta.port, "6380");
        assert!(has_database_url(item, "redis://backup.example/2"));
        assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "22"));
        assert!(!item.has_damaged_credentials);
    }
    for (url, engine) in [("https://admin.example/signin", None), ("https://admin.example", Some("MySQL"))] {
        let mut fields = vec![cxf_field("itemKind", "database"), cxf_field("port", "3306")];
        if let Some(engine) = engine { fields.push(cxf_field("dbEngine", engine)); }
        let items = cxf_item("Node", &[url], vec![
            basic_auth("user", &[]),
            service("server", vec![cxf_field("host", "prod.example"), cxf_field("port", "2222")]),
            group("", "Keyfold Database", fields),
        ]);
        for batch in [&items, &cxf_round_trip(&items)] {
            let item = &batch[0];
            assert!(!item.has_damaged_credentials, "{url}");
            assert_eq!(item.dev_meta.host, "prod.example");
            assert_eq!(item.dev_meta.port, "2222");
            assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "3306"));
        }
    }
}

#[test]
fn a_split_login_alone_cannot_supply_a_second_connection() {
    let key = cxf_passkey("login.example", "ops");
    let site = "https://sso.login.example";
    for owned in [false, true] {
        let urls = if owned { vec![site] } else { vec![] };
        let items = cxf_item("Node", &[site], vec![
            basic_auth("user", &urls), key.clone(),
            service("server", vec![cxf_field("host", "prod.example"), cxf_field("port", "2222")]),
            group("", "Keyfold Database", vec![cxf_field("itemKind", "database"), cxf_field("port", "3306")]),
        ]);
        let server = items.iter().find(|i| i.item_kind == "server").unwrap();
        assert_eq!(server.has_damaged_credentials, owned);
        assert_eq!(server.dev_meta.host, if owned { "" } else { "prod.example" });
        assert_eq!(server.dev_meta.port, if owned { "" } else { "2222" });
        assert!(items.iter().any(|i| i.item_kind == "login" && i.passkeys.len() == 1));
    }
}

#[test]
fn conflicting_multi_host_addresses_stay_intact_and_unbound() {
    for (scheme, engine) in [("mongodb", "MongoDB"), ("postgresql", "PostgreSQL")] {
        for conflict in [cxf_field("databaseName", "orders"), cxf_field("dbEngine", "MySQL")] {
            let source = format!("{scheme}://db1.example:5432,db2.example:5433/Orders");
            let stored = crate::resolve_dev_database(&source, "MySQL", "");
            let endpoint = stored.endpoint(&source, "");
            assert!(endpoint.host.is_empty() && stored.authority(&endpoint).is_empty());
            let mut fields = vec![cxf_field("host", &source), conflict.clone()];
            if conflict.get_str("label") == Some("databaseName") {
                fields.push(cxf_field("dbEngine", engine));
            }
            let items = cxf_database(&[], &fields, &[]);
            for batch in [&items, &cxf_round_trip(&items)] {
                let item = &batch[0];
                assert!(item.dev_meta.host.is_empty() && !item.has_damaged_credentials);
                assert!(has_database_url(item, &source));
                assert_eq!(item.password, "pw");
            }
        }
    }
}

#[test]
fn structured_srv_keeps_a_conflicting_port_outside_the_connection() {
    let host = "mongodb+srv://cluster.example/Orders";
    for hidden in [false, true] {
        let ty = if hidden { "concealed-string" } else { "string" };
        let port = if hidden { OpField::hidden("port", "27018") } else { OpField::plain("port", "27018") };
        let fields = [OpField::plain("hostname", host), port];
        for items in [
            cxf_database(&[], &[cxf_field("host", host), typed_field("port", ty, "27018")], &[]),
            onepassword("cli", "database", "Orders", &[], &fields),
            onepassword("pux", "database", "Orders", &[], &fields),
        ] {
            let mut with_port = items[0].clone();
            with_port.dev_meta.port = "27018".into();
            let mut store = MemoryStore::with_default_vault();
            commit_migration(&mut store, &[with_port], &options("skip"));
            assert_eq!(duplicate_flags(&store.items, &items, None), [false]);
            for item in [&items[0], &cxf_round_trip(&items)[0]] {
                assert_eq!(item.dev_meta.host, host);
                assert!(item.dev_meta.port.is_empty());
                let ports = item.sections.iter().flat_map(|s| &s.fields).filter(|f| f.value == "27018");
                let expected = if hidden { "password" } else { "text" };
                assert_eq!(ports.map(|f| f.field_type.as_str()).collect::<Vec<_>>(), [expected]);
            }
        }
    }
    for address in [host, "mongodb+srv://cluster.example:27018/Orders"] {
        let db = crate::resolve_dev_database(address, "", "");
        assert!(db.endpoint(address, "27018").port.is_empty());
    }
}

#[test]
fn a_conflicting_database_address_needs_a_compatible_service_to_bind() {
    let source = "jdbc:postgresql://db.example:6432/Orders";
    for (other, compatible) in [
        ("", false), ("db.example", false), ("https://db.example", false),
        ("mysql://other.example:3307/Test", false), ("mysql://db.example:3307/Test", true),
    ] {
        let urls = if other.is_empty() { vec![] } else { vec![other] };
        for batch in [
            cxf_database(&urls, &[cxf_field("host", source), typed_field("dbEngine", "concealed-string", "MySQL")], &[]),
            onepassword("cli", "database", "DB", &urls, &[OpField::plain("hostname", source), OpField::hidden("database_type", "MySQL")]),
            onepassword("pux", "database", "DB", &urls, &[OpField::plain("hostname", source), OpField::hidden("database_type", "MySQL")]),
        ] {
            let item = &batch[0];
            assert_eq!(item.dev_meta.host, if compatible { "db.example" } else { "" }, "{other}");
            assert!(has_database_url(item, source));
            assert_eq!(item.dev_meta.database_name, if compatible { "Test" } else { "" });
            assert_eq!(item.dev_meta.port, if compatible { "3307" } else { "" });
        }
    }
}

#[test]
fn conflicting_dsn_cannot_lend_an_inline_port_to_the_explicit_engine() {
    let fields = [cxf_field("host", "mysql://db.example:3306"), cxf_field("dbEngine", "PostgreSQL")];
    let cxf = cxf_database(&["postgresql://db.example/Orders"], &fields, &[]);
    let input = br#"[{"id":"db","category":"DATABASE","title":"Orders","fields":[
        {"id":"hostname","type":"STRING","value":"mysql://db.example:3306"},
        {"id":"database_type","type":"STRING","value":"PostgreSQL"}],
        "urls":[{"href":"postgresql://db.example/Orders"}]}]"#;
    let op = crate::MigrationRegistry::default().parse_for_provider("onepassword", "db.json", input).unwrap();
    for item in [&cxf[0], &op.items[0]] {
        assert_eq!(item.dev_meta.host, "db.example");
        assert!(item.dev_meta.port.is_empty());
        assert_eq!(item.dev_meta.database_name, "Orders");
        assert!(has_database_url(item, "mysql://db.example:3306"));
    }
}

#[test]
fn list_separator_whitespace_cannot_promote_a_replica_to_an_ssh_host() {
    for provider in ["cli", "pux"] {
        for scheme in ["postgresql", "mongodb"] {
            let nodes = "prod.example:5432,replica.example:5433";
            let database = format!("{scheme}://{nodes}");
            for sep in [" ; ", " , ", "\t; ", ";", ","] {
                let list = format!("{database}{sep}ssh://app.example:2222");
                let import = |kind| onepassword(provider, kind, "Node", &[&list], &[]);
                let server = import("server").remove(0);
                assert_eq!(server.dev_meta.host, "app.example", "{provider} {list}");
                assert_eq!(server.dev_meta.port, "2222");
                assert!(has_database_url(&server, &database));
                let db = import("database").remove(0);
                assert_eq!(crate::resolve_dev_endpoint(&db.dev_meta.host, &db.dev_meta.port).host, nodes);
                assert!(has_database_url(&db, "ssh://app.example:2222"));
            }
        }
    }
}

#[test]
fn seed_lists_preserve_the_original_port_spelling() {
    for (scheme, default) in [("mongodb", "27017"), ("postgresql", "5432")] {
        let declared = format!("{scheme}://a.example,b.example");
        let fill = |name| {
            let address = format!("{scheme}://a.example:{default},b.example/{name}");
            cxf_database(&[&address], &[cxf_field("host", &declared)], &[]).remove(0)
        };
        let completed = [fill("Orders"), fill("orders")];
        assert_eq!(completed[0].dev_meta.database_name, "Orders");
        assert_eq!(completed[0].dev_meta.host, declared);
        let mut store = MemoryStore::with_default_vault();
        assert_eq!(commit_migration(&mut store, &completed, &options("skip")).report.imported_count, 2);
        for unbound in [false, true] {
            let parse = |seeds: &str| {
                let host = format!("{scheme}://{seeds}/Orders");
                let mut fields = vec![cxf_field("host", &host)];
                if unbound { fields.push(cxf_field("dbEngine", "MySQL")); }
                let item = cxf_database(&[], &fields, &[]).remove(0);
                if unbound {
                    assert!(item.dev_meta.host.is_empty() && has_database_url(&item, &host));
                } else {
                    let endpoint = crate::resolve_dev_endpoint(&item.dev_meta.host, &item.dev_meta.port);
                    assert_eq!(endpoint.host, seeds);
                }
                item
            };
            let batch = [
                parse("a.example,[2001:db8::1],b.example:27018"),
                parse(&format!("a.example:{default},[2001:db8::1]:{default},b.example:27018")),
                parse("a.example,[2001:db8::1]:27019,b.example:27018"),
                parse("[2001:db8::1],a.example,b.example:27018"),
            ];
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &batch[..1], &options("skip")).report.imported_count, 1);
            for entries in [&batch[..], &cxf_round_trip(&batch)] {
                assert_replay(&store, entries);
            }
            assert_replay(&store, &export_stored_cxf(&store.items));
        }
    }
}

#[test]
fn unbound_seed_lists_keep_the_declared_host_across_storage_and_exchange() {
    let prod = "postgresql://a.example:5432,b.example:5433/Orders";
    let test = "postgresql://c.example:5432,d.example:5433/Orders";
    let parse = |host, other| cxf_database(&[other], &[cxf_field("host", host), cxf_field("dbEngine", "MySQL")], &[]).remove(0);
    let batch = [parse(prod, test), parse(test, prod)];
    let mut store = MemoryStore::with_default_vault();
    assert_eq!(commit_migration(&mut store, &batch[..1], &options("skip")).report.imported_count, 1);
    for items in [&batch[..], &cxf_round_trip(&batch)] {
        assert_eq!(duplicate_flags(&store.items, items, None), [true, false]);
        assert!(items.iter().all(|item| item.dev_meta.host.is_empty()));
    }
    assert_eq!(commit_migration(&mut store, &batch[1..], &options("skip")).report.imported_count, 1);
    assert_eq!(duplicate_flags(&store.items, &export_stored_cxf(&store.items), None), [true, true]);
    for url in ["console.example", "https://console.example", "mysql://db.example/alternate"] {
        let parse = |host| cxf_database(&[], &[cxf_field("host", host), cxf_field("dbEngine", "MySQL")], &[placeholder(&[url])]).remove(0);
        let items = [parse(prod), parse(test)];
        for batch in [&items[..], &cxf_round_trip(&items)] {
            assert!(batch.iter().all(|i| i.dev_meta.host.is_empty() && i.dev_meta.database_name.is_empty()));
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, batch, &options("skip")).report.imported_count, 2);
            assert_eq!(duplicate_flags(&store.items, batch, None), [true, true]);
        }
    }
}

#[test]
fn a_cli_seed_list_with_conflicting_fields_stays_unbound_after_export() {
    let raw = "postgresql://a.example:5432,b.example:5433/Orders";
    let healthy = cxf_database(&[], &[cxf_field("host", "postgresql://a.example:5432,b.example:5433/orders")], &[]);
    for (engine, port, name) in [("PostgreSQL", "", "orders"), ("MySQL", "3307", "Ledger")] {
        let mut cli = healthy[0].clone();
        cli.dev_meta.host = raw.into();
        cli.dev_meta.db_engine = engine.into();
        cli.dev_meta.port = port.into();
        cli.dev_meta.database_name = name.into();
        let mut store = MemoryStore::with_default_vault();
        assert_eq!(commit_migration(&mut store, &[cli], &options("skip")).report.imported_count, 1);
        let round_trip = export_stored_cxf(&store.items);
        assert!(round_trip[0].dev_meta.host.is_empty());
        assert_replay(&store, &round_trip);
        assert_eq!(duplicate_flags(&store.items, &healthy, None), [false]);
        assert_eq!(commit_migration(&mut store, &healthy, &options("skip")).report.imported_count, 1);
    }
}

#[test]
fn driver_qualified_dsns_are_recognized_without_guessing_service_names() {
    for (scheme, engine) in [
        ("mysql+pymysql", "MySQL"), ("postgresql+psycopg2", "PostgreSQL"),
        ("mysql2", "MySQL"), ("pdo-mysql", "MySQL"), ("mysqli", "MySQL"),
    ] {
        let csv = format!("Title,Type,URL,Username,Password\nOrders,Database,{scheme}://db.example:3307/Orders,dba,pw\n");
        let items = crate::MigrationRegistry::default().parse_for_provider("onepassword", "db.csv", csv.as_bytes()).unwrap().items;
        assert_eq!(items[0].dev_meta.host, "db.example");
        assert_eq!(items[0].dev_meta.port, "3307");
        assert_eq!(items[0].dev_meta.db_engine, engine);
        assert_eq!(items[0].dev_meta.database_name, "Orders");
    }
    assert_eq!(crate::infer_db_engine_from_url("admin-redis://db.example:80"), None);
    assert_eq!(crate::infer_db_engine_from_url("mysql2-admin://db.example:80"), None);
    assert_eq!(crate::infer_db_engine_from_url("mysqli-admin://db.example:80"), None);
}

#[test]
fn structured_host_checks_path_and_service_before_binding_protocol() {
    for (host, url, engine, port) in [
        ("mongodb+srv://db.example/orders", "mongodb://db.example:27018/Orders", "MongoDB", "27018"),
        ("https://db.example", "postgresql://db.example:6432/Orders", "PostgreSQL", "6432"),
        ("https://db.example:8443/admin", "postgresql://db.example:6432/Orders", "PostgreSQL", "6432"),
    ] {
        let fields = [cxf_field("host", host), cxf_field("databaseName", "Orders"), cxf_field("dbEngine", engine)];
        let cxf = cxf_database(&[url], &fields, &[]);
        let op = onepassword("cli", "database", "Orders", &[url], &[
            OpField::plain("hostname", host), OpField::plain("database", "Orders"), OpField::plain("database_type", engine),
        ]);
        for item in [&cxf[0], &op[0]] {
            assert_eq!(item.dev_meta.host, "db.example");
            assert_eq!(item.dev_meta.port, port);
            assert_eq!(item.dev_meta.database_name, "Orders");
            assert!(has_database_url(item, host));
        }
    }
}

#[test]
fn explicit_port_constrains_the_whole_dsn() {
    for (declared, accepted) in [("6379", false), ("06380", true)] {
        let fields = [cxf_field("host", "rediss://cache.example:6380/2"), cxf_field("port", declared)];
        let cxf = cxf_database(&["redis://cache.example:6379/2"], &fields, &[]);
        let op = onepassword("cli", "database", "Orders", &["redis://cache.example:6379/2"], &[
            OpField::plain("hostname", "rediss://cache.example:6380/2"), OpField::plain("port", declared),
        ]);
        for item in [&cxf[0], &op[0]] {
            let meta = &item.dev_meta;
            let db = crate::resolve_dev_database(&meta.host, &meta.db_engine, &meta.database_name);
            assert_eq!(db.scheme, if accepted { "rediss" } else { "redis" });
            assert_eq!(db.database_name, "2");
            assert_eq!(db.endpoint(&meta.host, &meta.port).port, if accepted { "6380" } else { "6379" });
            assert!(has_database_url(item, if accepted { "redis://cache.example:6379/2" } else { "rediss://cache.example:6380/2" }));
        }
    }
}

#[test]
fn database_management_pages_are_not_database_names() {
    let host = "https://db.example:8443/admin";
    let db = crate::resolve_dev_database(host, "PostgreSQL", "");
    assert!(db.database_name.is_empty());
    assert_eq!(db.authority(&db.endpoint(host, "")), "db.example:5432");
    assert_eq!(crate::resolve_dev_endpoint(host, "").port, "8443");
}

#[test]
fn bare_inline_port_conflicts_are_resolved_before_selecting_tls() {
    for host in ["cache.example:6380", "//cache.example:6380", "cache.example:6380/other"] {
        let fields = [cxf_field("host", host), cxf_field("port", "6379"), cxf_field("dbEngine", "Redis")];
        let cxf = cxf_database(&["rediss://cache.example:6379/2"], &fields, &[]);
        let op = onepassword("cli", "database", "Cache", &["rediss://cache.example:6379/2"], &[
            OpField::plain("hostname", host), OpField::plain("port", "6379"), OpField::plain("database_type", "Redis"),
        ]);
        for item in [&cxf[0], &op[0]] {
            let meta = &item.dev_meta;
            assert_eq!(meta.host, "rediss://cache.example");
            assert_eq!(meta.port, "6379");
            assert_eq!(meta.database_name, "2");
            assert!(has_database_url(item, host));
        }
    }
}

#[test]
fn stored_and_imported_hosts_use_the_same_inference_constraints() {
    for address in ["mysql://db.example:3307/orders", "rediss://db.example/orders", "mongodb+srv://db.example/orders"] {
        let current = onepassword("cli", "database", "DB", &[], &[
            OpField::plain("hostname", address), OpField::plain("database", "Orders"),
        ]);
        assert!(has_database_url(&current[0], address));
        let old_db = crate::resolve_dev_database(address, "", "Orders");
        let current_db = crate::resolve_dev_database(&current[0].dev_meta.host, "", "Orders");
        assert_eq!(old_db.db_engine, current_db.db_engine);
        assert_eq!(old_db.scheme, current_db.scheme);
        assert_eq!(old_db.authority(&old_db.endpoint(address, "")), "db.example:5432");
    }
}

#[test]
fn untyped_database_origins_keep_their_own_port() {
    let mut store = MemoryStore::with_default_vault();
    let opts = options("skip");
    for port in ["6432", "7432"] {
        let host = format!("https://db.example:{port}");
        let fresh = onepassword("cli", "database", "DB", &[], &[OpField::plain("hostname", &host)]);
        let meta = &fresh[0].dev_meta;
        let db = crate::resolve_dev_database_with_port(&meta.host, &meta.port, &meta.db_engine, &meta.database_name);
        assert_eq!(db.endpoint(&meta.host, &meta.port).port, port);
        let mut old = fresh.clone();
        old[0].dev_meta.host = host;
        old[0].dev_meta.port.clear();
        assert_eq!(duplicate_flags(&store.items, &fresh, None), [false]);
        assert_eq!(commit_migration(&mut store, &old, &opts).report.imported_count, 1);
        assert_eq!(duplicate_flags(&store.items, &fresh, None), [true]);
    }
    assert_eq!(store.items.len(), 2);
}

#[test]
fn origins_and_bare_hosts_preserve_the_declared_port() {
    let reg = crate::MigrationRegistry::default();
    let origin = "https://db.example:6432";
    let csv = format!("Title,Type,URL,Username,Password\nDB,Database,{origin},dba,pw\n");
    let csv = reg.parse_for_provider("onepassword", "db.csv", csv.as_bytes()).unwrap();
    assert_eq!(csv.items[0].dev_meta.host, "db.example");
    assert_eq!(csv.items[0].dev_meta.port, "6432");
    for (host, url) in [(origin, "db.example"), ("db.example", origin), ("//db.example", origin), (origin, origin)] {
        let fields = [cxf_field("host", host)];
        let cxf = cxf_database(&[url], &fields, &[]);
        let mut items = cxf;
        for provider in ["cli", "pux"] {
            items.extend(onepassword(provider, "database", "DB", &[url], &[OpField::plain("hostname", host)]));
        }
        for item in &items {
            let m = &item.dev_meta;
            let ep = crate::resolve_dev_endpoint(&m.host, &m.port);
            assert_eq!(ep.host, "db.example");
            assert_eq!(ep.port, "6432", "host={host}, url={url}");
        }
    }
}

#[test]
fn a_bare_duplicate_does_not_drop_the_origin_port() {
    let items = cxf_database(&["db.example"], &[cxf_field("host", "https://db.example:6432")], &[]);
    let meta = &items[0].dev_meta;
    assert_eq!(crate::resolve_dev_endpoint(&meta.host, &meta.port).port, "6432");
}

#[test]
fn origin_parameters_are_kept_outside_the_database_identity() {
    for suffix in ["/#connection", "?search=/path", "/?search=/path#tab"] {
        let raw = format!("https://db.example:6432{suffix}");
        let fields = [cxf_field("host", "https://db.example:6432")];
        let cxf = cxf_database(&[&raw], &fields, &[]);
        let op = onepassword("cli", "database", "DB", &[&raw], &[OpField::plain("hostname", "https://db.example:6432")]);
        for item in [&cxf[0], &op[0]] {
            let m = &item.dev_meta;
            assert_eq!(crate::resolve_dev_endpoint(&m.host,&m.port).port, "6432");
            assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == raw && f.field_type == "password"));
        }
    }
}

#[test]
fn explicit_port_can_use_a_bare_host_but_prefers_a_complete_match() {
    for (prefix, engine) in [("", ""), ("https://", ""), ("//", ""), ("", "PostgreSQL"), ("//", "PostgreSQL")] {
        let fields = [cxf_field("port", "6432"), cxf_field("dbEngine", engine)];
        let nonmatching = format!("{prefix}db.example:5432");
        for (extra_url, host) in [("", "db.example"), ("right.example:6432", "right.example")] {
            let mut urls = vec![nonmatching.as_str()];
            if !extra_url.is_empty() { urls.push(extra_url); }
            let mut items = cxf_database(&urls, &fields, &[]);
            items.extend(onepassword("cli", "database", "DB", &urls, &[
                OpField::plain("port", "6432"), OpField::plain("database_type", engine),
            ]));
            for item in &items {
                assert_eq!(item.dev_meta.host, host);
                assert_eq!(item.dev_meta.port, "6432");
                assert!(has_database_url(item, &nonmatching));
            }
        }
    }
}

#[test]
fn invalid_alternative_does_not_veto_a_database_origin() {
    let raw = "Title,Type,URL,Username,Password\nDB,Database,https://db.example:6432;postgresql:///Orders,dba,pw\n";
    let result = crate::MigrationRegistry::default().parse_for_provider("onepassword", "db.csv", raw.as_bytes()).unwrap();
    let item = &result.items[0];
    assert_eq!(item.dev_meta.host, "db.example");
    assert_eq!(item.dev_meta.port, "6432");
    assert!(item.has_damaged_credentials);
    assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "postgresql:///Orders"));
}

#[test]
fn a_database_host_never_covers_a_different_service() {
    for extra in ["https://db.example/admin", "ssh://db.example", "https://db.example/admin?view=log"] {
        for item in onepassword_databases(&format!("db.example;{extra}"), "", "") {
            assert_eq!(item.dev_meta.host, "db.example");
            assert!(has_database_url(&item, extra.split('?').next().unwrap()));
        }
    }
}

#[test]
fn whitespace_does_not_declare_a_database_engine() {
    for engine in ["  ", ""] {
        for item in onepassword_databases("", engine, "https://db.example:6432") {
            assert_eq!(item.dev_meta.host, "db.example");
            assert_eq!(item.dev_meta.port, "6432");
            assert!(item.dev_meta.db_engine.trim().is_empty());
        }
    }
}

#[test]
fn inline_srv_port_survives_import_and_legacy_edits() {
    let original = "mongodb+srv://cluster.example:27018/Orders";
    let mut source = onepassword_databases(original, "", "");
    source.extend(cxf_database(&[], &[cxf_field("host", original)], &[]));
    for item in source {
        assert_eq!(item.dev_meta.host, "mongodb+srv://cluster.example/Orders");
        assert!(item.dev_meta.port.is_empty());
        assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.label == "Additional Database Port" && f.value == "27018"));
    }
    let edited = editor().resolve_database_edit(
        crate::DatabaseFields { host: original, ..Default::default() },
        crate::DatabaseFields { host: "cluster.example", database_name: "Reports", ..Default::default() },
        "mongodb+srv",
    );
    assert_eq!(edited.port, "27018");
    let db = crate::resolve_dev_database_with_port(&edited.host, &edited.port, &edited.db_engine, &edited.database_name);
    assert_eq!(db.database_name, "Reports");
    assert_eq!(db.authority(&db.endpoint(&edited.host, &edited.port)), "cluster.example");
}

#[test]
fn distinct_srv_ports_are_preserved_once_and_never_applied() {
    let original = "mongodb+srv://cluster.example:27018/Orders";
    for (standalone, expected) in [("27018", vec!["27018"]), ("27019", vec!["27019", "27018"])] {
        let items = cxf_database(&[], &[cxf_field("host", original), cxf_field("port", standalone)], &[]);
        let ports = items[0].sections.iter().flat_map(|s| &s.fields)
            .filter(|f| f.label.starts_with("Additional Database Port"))
            .map(|f| f.value.as_str()).collect::<Vec<_>>();
        assert_eq!(ports, expected);
        let edited = editor().resolve_database_edit(
            crate::DatabaseFields { host: original, port: standalone, ..Default::default() },
            crate::DatabaseFields { host: "cluster.example", database_name: "Reports", ..Default::default() },
            "mongodb+srv",
        );
        assert_eq!(edited.port, standalone);
        assert_eq!(edited.host.contains(":27018"), standalone != "27018");
        let db = crate::resolve_dev_database_with_port(&edited.host, &edited.port, &edited.db_engine, &edited.database_name);
        assert_eq!(db.authority(&db.endpoint(&edited.host, &edited.port)), "cluster.example");
    }
}

#[test]
fn structured_web_origin_is_independent_of_another_service_host() {
    let origin = "https://db.example:6432";
    let backup = "mysql://backup.example/Archive";
    let mut items = onepassword_databases(origin, "", backup);
    items.extend(cxf_database(&[backup], &[cxf_field("host", "https://db.example:6432")], &[]));
    for item in items {
        let meta = &item.dev_meta;
        assert_eq!(crate::resolve_dev_endpoint(&meta.host, &meta.port).port, "6432");
        assert!(has_database_url(&item, backup));
        let mut legacy = item.clone();
        legacy.dev_meta.host = origin.into();
        legacy.dev_meta.port.clear();
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &[legacy], &options("skip"));
        let mut different = item.clone();
        different.dev_meta.host = "https://db.example:7432".into();
        assert_eq!(duplicate_flags(&store.items, &[item, different], None), [true, false]);
    }
}

#[test]
fn database_path_matches_decoded_name_case_sensitively() {
    for (path, name) in [("Sales%20Europe", "Sales Europe"), ("Sales+EU", "Sales+EU"), ("%E5%BA%93", "库")] {
        let address = format!("postgresql://db.example:6432/{path}");
        let fields = [cxf_field("databaseName", name)];
        let items = cxf_database(&[&address], &fields, &[]);
        assert_eq!(items[0].dev_meta.host, "db.example");
        assert_eq!(items[0].dev_meta.port, "6432");
        assert_eq!(items[0].dev_meta.database_name, name);
        let db = crate::resolve_dev_database(&address, "PostgreSQL", name);
        assert_eq!(db.endpoint(&address, "").port, "6432");
    }
    let db = crate::resolve_dev_database("postgresql://db.example:6432/Sales%20Europe", "", "sales Europe");
    assert_eq!(db.endpoint("postgresql://db.example:6432/Sales%20Europe", "").port, "");
}

#[test]
fn rejected_service_cannot_reinterpret_an_explicit_origin() {
    for extra in ["mysql://db.example/orders", "mysql://db.example:3306/Orders", "https://db.example/admin", "ssh://db.example"] {
        let fields = [cxf_field("host", "https://db.example:6432"), cxf_field("databaseName", "Orders")];
        let item = cxf_database(&[extra], &fields, &[]).remove(0);
        let m = &item.dev_meta;
        let db = crate::resolve_dev_database_with_port(&m.host, &m.port, &m.db_engine, &m.database_name);
        assert_eq!(db.endpoint(&m.host, &m.port).port, "6432", "{extra}");
        assert!(has_database_url(&item, extra));
        let mut legacy = item.clone();
        legacy.dev_meta.host = "https://db.example:6432".into();
        legacy.dev_meta.port.clear();
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &[legacy], &options("skip"));
        assert_eq!(duplicate_flags(&store.items, &[item], None), [true]);
    }
}

#[test]
fn database_paths_survive_storage_without_reinterpreting_escapes() {
    let mut store = MemoryStore::with_default_vault();
    for (path, decoded) in [("Orders", "Orders"), ("Orders%20", "Orders "), ("%20Orders", " Orders"),
                             ("Sales%20Europe", "Sales Europe"), ("Sales%2520Europe", "Sales%20Europe")] {
        let url = format!("postgresql://db.example:6432/{path}");
        let csv = format!("Title,Type,URL,Username,Password\nOrders,Database,{url},dba,pw\n");
        let imported = crate::MigrationRegistry::default().parse_for_provider("onepassword", "db.csv", csv.as_bytes()).unwrap().items;
        let m = &imported[0].dev_meta;
        let db = crate::resolve_dev_database_with_port(&m.host, &m.port, &m.db_engine, &m.database_name);
        assert_eq!(db.database_name, decoded);
        assert_eq!(db.uri_path(), path);
        assert_eq!(duplicate_flags(&store.items, &imported, None), [false]);
        commit_migration(&mut store, &imported, &options("skip"));
        assert_eq!(duplicate_flags(&store.items, &imported, None), [true]);
        let edited = editor().parse_database_address(crate::DatabaseFields::default(), &url, "", "").unwrap();
        assert_eq!(crate::resolve_dev_database(&edited.fields.host, &edited.fields.db_engine, &edited.fields.database_name).uri_path(), path);
    }
}

#[test]
fn database_addresses_are_independent_across_effective_ports() {
    let host = "db.example";
    for (scheme, default, other) in [("postgresql", "5432", "6432"), ("mysql", "3306", "3307")] {
        let uri = |port: &str| if port.is_empty() { format!("{scheme}://{host}") } else { format!("{scheme}://{host}:{port}") };
        for (first_port, next_port, expected_port, same) in [
            (other, "", other, false), ("", other, default, false),
            (other, default, other, false), (default, other, default, false),
            (default, "", default, true), ("", default, default, true), (other, other, other, true),
        ] {
            let first = uri(first_port);
            let second = format!("{}/Orders", uri(next_port));
            let urls = [first.as_str(), second.as_str()];
            let list = urls.join(";");
            let csv = format!("Title,Type,URL,Username,Password\nDB,Database,{list},dba,pw\n");
            let mut items = crate::MigrationRegistry::default().parse_for_provider("onepassword", "db.csv", csv.as_bytes()).unwrap().items;
            items.extend(cxf_database(&urls, &[], &[]));
            items.extend(onepassword_databases("", "", &list));
            items.extend(cxf_database(&[&second], &[cxf_field("host", &first)], &[]));
            items.extend(onepassword_databases(&first, "", &second));
            assert_eq!(items.len(), 7);
            for batch in [&items, &cxf_round_trip(&items)] {
                for item in batch {
                    let m = &item.dev_meta;
                    let db = crate::resolve_dev_database_with_port(&m.host, &m.port, &m.db_engine, &m.database_name);
                    assert_eq!(db.authority(&db.endpoint(&m.host, &m.port)), format!("{host}:{expected_port}"), "{list}");
                    assert_eq!(db.database_name, if same { "Orders" } else { "" }, "{list}");
                    assert_eq!(has_database_url(item, &second), !same, "{list}");
                }
            }
        }
        let complete = format!("{}/Orders", uri(other));
        for item in onepassword_databases(host, "", &complete) {
            assert_eq!(item.dev_meta.database_name, "Orders");
            assert_eq!(item.dev_meta.port, other);
        }
    }
}

#[test]
fn complete_database_uris_keep_their_own_default_port() {
    for (scheme, default) in [("postgresql", "5432"), ("mysql", "3306")] {
        let implicit = format!("{scheme}://db.example/Orders");
        for port in [default, "6432"] {
            let first = format!("{scheme}://db.example:{port}/Orders");
            let parse = |value: &str| cxf_database(&[], &[cxf_field("host", value)], &[]);
            let both = parse(&format!("{first}\n{implicit}"));
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &both, &options("skip")).report.imported_count, 1);
            for batch in [&both, &export_stored_cxf(&store.items)] {
                let meta = &batch[0].dev_meta;
                let db = crate::resolve_dev_database_with_port(&meta.host, &meta.port, &meta.db_engine, &meta.database_name);
                assert_eq!(db.effective_port(&db.endpoint(&meta.host, &meta.port)), port);
                assert_eq!(has_database_url(&batch[0], &implicit), port != default, "{first}");
                assert_replay(&store, batch);
            }
            assert_eq!(duplicate_flags(&store.items, &parse(&first), None), [port == default]);
            assert!(!has_database_url(&parse(&format!("{first}\ndb.example"))[0], "db.example"));
        }
    }
}

#[test]
fn origin_port_survives_selection_of_a_matching_service() {
    let rejected = "postgresql://db.example:7432/Orders";
    for (accepted, keep_alternative) in [
        ("postgresql://db.example:6432/Orders", false),
        ("postgresql://db.example/Orders", true),
    ] {
        for (a, b) in [(rejected, accepted), (accepted, rejected)] {
            let urls = [a, b];
            let fields = [cxf_field("host", "https://db.example:6432"), cxf_field("databaseName", "Orders")];
            let mut items = cxf_database(&urls, &fields, &[]);
            items.extend(onepassword_databases("https://db.example:6432", "", &format!("{a};{b}")));
            for item in items {
                let m = &item.dev_meta;
                let db = crate::resolve_dev_database_with_port(&m.host, &m.port, &m.db_engine, &m.database_name);
                assert_eq!(db.endpoint(&m.host, &m.port).port, "6432");
                assert_eq!(db.db_engine, if keep_alternative { "" } else { "PostgreSQL" });
                assert!(has_database_url(&item, rejected));
                assert_eq!(has_database_url(&item, accepted), keep_alternative);
            }
        }
    }
}

#[test]
fn exported_database_name_is_literal_to_other_readers() {
    for name in ["Sales%20Europe", " Sales Europe ", "100% / 研发"] {
        let items = onepassword("cli", "database", "DB", &[], &[
            OpField::plain("hostname", "db.example"), OpField::plain("database", name),
        ]);
        let mut store = MemoryStore::with_default_vault();
        assert_eq!(commit_migration(&mut store, &items, &options("skip")).report.imported_count, 1);
        let exported = stored_cxf_document(&store.items);
        // Inspect the wire value directly, before Keyfold can reinterpret its own export.
        let doc = parse_json(&exported).unwrap();
        let account = &doc.get("accounts").unwrap().as_array().unwrap()[0];
        let item = &account.get("items").unwrap().as_array().unwrap()[0];
        let fields = item.get("credentials").unwrap().as_array().unwrap().iter()
            .filter_map(|c| c.get("fields")?.as_array()).flatten();
        let names: Vec<_> = fields.filter(|f| f.get_str("label") == Some("databaseName"))
            .filter_map(|f| f.get_str("value")).collect();
        assert_eq!(names, [name]);
        assert_eq!(parse_cxf(&exported)[0].dev_meta.database_name, name);
    }
}

#[test]
fn literal_database_name_is_not_an_encoded_path() {
    let address = "postgresql://db.example:6432/Sales%2520Europe";
    let mut items = cxf_database(&[address], &[cxf_field("databaseName", "Sales%20Europe")], &[]);
    for provider in ["cli", "pux"] {
        items.extend(onepassword(provider, "database", "DB", &[address], &[OpField::plain("database", "Sales%20Europe")]));
    }
    for item in items {
        let m = &item.dev_meta;
        assert_eq!(m.host, "db.example");
        assert_eq!(m.port, "6432");
        let db = crate::resolve_dev_database(&m.host, &m.db_engine, &m.database_name);
        assert_eq!(db.database_name, "Sales%20Europe");
        assert_eq!(db.uri_path(), "Sales%2520Europe");
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, std::slice::from_ref(&item), &options("skip"));
        let mut other = item.clone();
        other.dev_meta.database_name = "Sales Europe".into();
        assert_eq!(duplicate_flags(&store.items, &[other], None), [false]);
        let restored = cxf_round_trip(&[item]);
        assert_eq!(restored[0].dev_meta.database_name, "Sales%20Europe");
    }
}

#[test]
fn unrelated_service_does_not_change_a_bare_endpoint() {
    for (bare, origin, other, port) in [
        ("db.example", "https://db.example:6432", "mysql://other.example:3307/Archive", "6432"),
        ("db.example:6432", "https://db.example:6432", "mysql://db.example:3307/Archive", "6432"),
    ] {
        let urls = format!("{bare};{origin};{other}");
        let csv = format!("Title,Type,URL,Username,Password\nOrders,Database,{urls},dba,pw\n");
        let mut items = crate::MigrationRegistry::default().parse_for_provider("onepassword", "db.csv", csv.as_bytes()).unwrap().items;
        items.extend(onepassword_databases("", "", &urls));
        items.extend(cxf_database(&[bare, origin, other], &[], &[]));
        for item in items {
            assert_eq!(item.dev_meta.host, "db.example");
            assert_eq!(item.dev_meta.port, port);
            assert!(has_database_url(&item, other));
        }
    }
}

#[test]
fn database_selection_cannot_attach_a_protocol_to_an_origin() {
    for (scheme, engine, path) in [("rediss", "Redis", "2"), ("mysql", "MySQL", "Orders")] {
        let origin = "https://cache.example";
        let candidate = format!("{scheme}://cache.example:6380/{path}");
        let web = "https://cache.example:6380";
        let conflicting = "cache.example:6379";
        let urls = format!("{web};{conflicting};{candidate}");
        let mut items = onepassword_databases(origin, "", &urls);
        items.extend(cxf_database(&[&web, conflicting, &candidate], &[cxf_field("host", "https://cache.example")], &[]));
        let restored = cxf_round_trip(&items);
        for item in items.iter().chain(&restored) {
            let m = &item.dev_meta;
            let db = crate::resolve_dev_database_with_port(&m.host, &m.port, &m.db_engine, &m.database_name);
            assert_eq!(m.host, if scheme == "rediss" { "rediss://cache.example" } else { "cache.example" });
            assert_eq!((db.scheme.as_str(), db.db_engine.as_str(), db.database_name.as_str()), (scheme, engine, path));
            assert_eq!(db.authority(&db.endpoint(&m.host, &m.port)), "cache.example:6380");
            for address in [origin, web, conflicting] {
                assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == address), "{address}");
            }
        }
    }
}

#[test]
fn database_sources_agree_for_all_orders_of_competing_ports() {
    let web = "https://cache.example:6380";
    let bare = "cache.example:6379";
    let tls = "rediss://cache.example:6380/2";
    for urls in [[web, bare, tls], [web, tls, bare], [tls, web, bare], [tls, bare, web], [bare, web, tls], [bare, tls, web]] {
        let expected_tls = urls[0] != bare;
        let mut items = onepassword_databases("https://cache.example", "", &urls.join(";"));
        let fields = [cxf_field("host", "https://cache.example")];
        items.extend(cxf_database(&urls, &fields, &[]));
        assert_eq!(items.len(), 3);
        for item in items {
            let m = &item.dev_meta;
            let db = crate::resolve_dev_database_with_port(&m.host, &m.port, &m.db_engine, &m.database_name);
            let ep = db.endpoint(&m.host, &m.port);
            assert_eq!(ep.host, "cache.example");
            assert_eq!(ep.port, if expected_tls { "6380" } else { "6379" });
            assert_eq!(db.scheme == "rediss", expected_tls);
            assert_eq!(db.database_name, if expected_tls { "2" } else { "" });
            assert!(has_database_url(&item, if expected_tls { bare } else { tls }));
            assert!(has_database_url(&item, web));
        }
    }
}

#[test]
fn mysql_x_transport_survives_import_edit_and_reimport() {
    let csv = |url: &str| {
        let data = format!("Title,Type,URL,Username,Password\nOrders,Database,{url},dba,pw\n");
        crate::MigrationRegistry::default().parse_for_provider("onepassword", "db.csv", data.as_bytes()).unwrap().items.remove(0)
    };
    let original = [csv("mysqlx://db.example:33060/Orders"), csv("mysqlx://db.example/Orders"),
        csv("mysql://db.example:33060/Orders"), csv("mysqlx://db.example:33100/Orders"),
        csv("mysqlx+srv://db.example/Orders")];
    for items in [&original[..], &cxf_round_trip(&original)] {
        let mut store = MemoryStore::with_default_vault();
        for (i, want_scheme, authority) in [
            (0, "mysqlx", "db.example:33060"), (1, "mysqlx", "db.example:33060"),
            (2, "mysql", "db.example:33060"), (3, "mysqlx", "db.example:33100"), (4, "mysqlx+srv", "db.example"),
        ] {
            let m = &items[i].dev_meta;
            assert_eq!(m.db_engine, "MySQL");
            assert_eq!(m.database_name, "Orders");
            let db = crate::resolve_dev_database_with_port(&m.host, &m.port, &m.db_engine, &m.database_name);
            assert_eq!(db.scheme, want_scheme);
            assert_eq!(db.authority(&db.endpoint(&m.host, &m.port)), authority);
        }
        assert_eq!(commit_migration(&mut store, &items[..1], &options("skip")).report.imported_count, 1);
        assert_eq!(duplicate_flags(&store.items, items, None), [true, false, false, false, false]);
    }
    let old = crate::DatabaseFields { host: "", port: "", db_engine: "", database_name: "" };
    let edited = editor().parse_database_address(old, "MYSQLX://db.example/Orders", "", "").unwrap().fields;
    assert_eq!((edited.host.as_str(), edited.port.as_str()), ("mysqlx://db.example", "33060"));
    assert_eq!(crate::infer_db_engine_from_url("mysqlx-admin://db.example/Orders"), None);
}
