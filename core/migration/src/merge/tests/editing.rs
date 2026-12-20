//! Round trips between stored endpoint fields and their editable addresses.

use super::fixtures::editor;

#[test]
fn only_import_or_existing_unbound_endpoint_may_omit_host() {
    assert!(crate::can_save_unbound_endpoint(true, false, false));
    assert!(crate::can_save_unbound_endpoint(false, true, false));
    assert!(!crate::can_save_unbound_endpoint(false, true, true));
    assert!(!crate::can_save_unbound_endpoint(false, false, false));
}

#[test]
fn only_supplement_missing_database_hosts() {
    assert!(crate::preserve_unbound_database_fields(false, false, false, false));
    for (host, scheme, port, name) in [(true, false, false, false), (false, true, false, false),
                                     (false, false, true, false), (false, false, false, true)] {
        assert!(!crate::preserve_unbound_database_fields(host, scheme, port, name));
    }
    let address = "rediss://cache.example:6380/2";
    let db = crate::resolve_dev_database_with_port(address, "6379", "Redis", "");
    assert_eq!(db.scheme, "redis");
    assert!(db.database_name.is_empty());
    assert_eq!(db.endpoint(address, "6379").port, "6379");
}

#[test]
fn renaming_a_database_cannot_turn_an_unshown_port_into_an_explicit_setting() {
    for (engine, scheme, default) in [("PostgreSQL", "postgresql", "5432"), ("MySQL", "mysql", "3306")] {
        let role = crate::RetainedFieldRole::Parameter(crate::ConnectionField::DatabasePort);
        let id = role.new_field_id();
        let editor = crate::EndpointEditor::from_field_ids([id.as_str()]);
        let parse = |address: &str| editor.parse_database_address(
            crate::DatabaseFields { host: "db.example", port: "", db_engine: engine, database_name: "Orders" },
            address, engine, "",
        ).unwrap().fields;
        for address in ["db.example/Reports".to_owned(), format!("{scheme}://db.example/Reports")] {
            let saved = parse(&address);
            assert_eq!(saved.database_name, "Reports");
            assert!(saved.port.is_empty(), "{address}");
        }
        assert_eq!(parse(&format!("db.example:{default}/Reports")).port, default);
    }
}

#[test]
fn database_edits_preserve_compatible_labels_and_hidden_srv_ports() {
    use crate::DatabaseFields;
    let previous = || DatabaseFields {
        host: "mongodb+srv://cluster.example/Orders", port: "27018", db_engine: "MongoDB Atlas", database_name: "",
    };
    let edited = || DatabaseFields {
        host: "cluster.example", port: "", db_engine: "MongoDB", database_name: "Reports",
    };
    let saved = editor().resolve_database_edit(previous(), edited(), "mongodb+srv");
    assert_eq!(saved.host, "mongodb+srv://cluster.example");
    assert_eq!(saved.port, "27018");
    assert_eq!(saved.db_engine, "MongoDB Atlas");
    assert_eq!(saved.database_name, "Reports");
    let db = crate::resolve_dev_database_with_port(&saved.host, &saved.port, &saved.db_engine, &saved.database_name);
    assert_eq!(db.authority(&db.endpoint(&saved.host, &saved.port)), "cluster.example");
    let direct = editor().resolve_database_edit(previous(), edited(), "mongodb");
    assert_eq!(direct.port, "27017");
    assert_eq!(direct.db_engine, "MongoDB Atlas");
    let switched = editor().resolve_database_edit(previous(), edited(), "rediss");
    assert_eq!(switched.db_engine, "Redis");
    assert_eq!(switched.port, "6379");
    let redis = editor().resolve_database_edit(
        DatabaseFields { host: "rediss://cache", db_engine: "Redis Enterprise", ..Default::default() },
        DatabaseFields { host: "cache", db_engine: "Redis", database_name: "4", ..Default::default() },
        "rediss",
    );
    assert_eq!(redis.db_engine, "Redis Enterprise");
    assert_eq!(redis.host, "rediss://cache");
}

#[test]
fn completing_a_host_does_not_choose_an_engine_from_an_inherited_port() {
    for (port, engine) in [("6379", "Redis"), ("3306", "MySQL"), ("27017", "MongoDB"), ("5432", "PostgreSQL")] {
        let previous = crate::DatabaseFields { port, ..Default::default() };
        let saved = editor().parse_database_address(previous, "db.example", "", "").unwrap().fields;
        assert_eq!(saved.port, port);
        assert!(saved.db_engine.is_empty());
        let address = format!("db.example:{port}");
        let unchanged = crate::DatabaseFields { host: "db.example", port, ..Default::default() };
        let again = editor().parse_database_address(unchanged, &address, "", "").unwrap().fields;
        assert!(again.db_engine.is_empty());
        let explicit = editor().parse_database_address(Default::default(), &address, "", "").unwrap().fields;
        assert_eq!(explicit.db_engine, engine);
    }
}

#[test]
fn only_valid_editor_input_can_bind_an_unresolved_database() {
    let parse = |address| editor().parse_database_address(
        crate::DatabaseFields { port: "6432", database_name: "Orders", ..Default::default() },
        address, "PostgreSQL", ""
    );
    let bare = parse("//db.example").unwrap();
    assert_eq!(bare.fields.database_name, "Orders");
    assert_eq!(bare.fields.port, "6432");
    let location = parse("//db.example:6432").unwrap();
    assert_eq!(location.fields.host, "db.example");
    assert_eq!(location.fields.port, "6432");
    let unresolved = crate::DatabaseFields {
        host: "postgresql://a.example:5432,b.example:5433/Orders", port: "3307",
        db_engine: "MySQL", database_name: "Ledger",
    };
    let filled = editor().parse_database_address(unresolved, "mysql.example", "", "").unwrap().fields;
    assert_eq!((filled.host.as_str(), filled.port.as_str()), ("mysql.example", "3307"));
    assert_eq!((filled.db_engine.as_str(), filled.database_name.as_str()), ("MySQL", "Ledger"));
    for invalid in ["", "  ", "//", "///Orders", "postgresql:///Orders", "//db.example:70000", "/name", "?sslmode=require",
                    "https://db.example:8443/admin", "https://db.example:8443", "ssh://db.example:22"] {
        assert!(parse(invalid).is_none());
    }
    assert!(editor().parse_database_address(Default::default(), "https://db.example:8443/admin", "", "").is_none());
    assert!(editor().parse_database_address(Default::default(), "https://db.example:6432", "", "").is_some());
    let edited = parse("postgresql://u%2Btest:s%40fe@[2001:db8::1]:5433/Sales%20Europe?sslmode=require#db").unwrap();
    assert_eq!(edited.fields.host, "2001:db8::1");
    assert_eq!(edited.fields.port, "5433");
    assert_eq!(edited.fields.database_name, "Sales Europe");
    assert_eq!(edited.ssl_mode, "require");
    assert_eq!(edited.username, "u+test");
    assert_eq!(edited.password, "s@fe");
    let db = crate::resolve_dev_database(&edited.fields.host, &edited.fields.db_engine, &edited.fields.database_name);
    assert_eq!(db.uri_path(), "Sales%20Europe");
}

#[test]
fn edit_keeps_old_incompatible_service_separate_from_the_new_database() {
    let previous = |host| crate::DatabaseFields { host, db_engine: "PostgreSQL", database_name: "Billing", port: "" };
    for (host, kind) in [
        ("mysql://db.example:3307/Orders", "url"),
        ("mysql://db.example:3307/Orders?param=value", "password"),
        ("mysql://u:pw@db.example:3307/Orders", "password"),
    ] {
        let edited = editor().parse_database_address(previous(host), "db.example/Reports", "PostgreSQL", "").unwrap();
        assert_eq!(edited.fields.host, "db.example");
        assert_eq!(edited.fields.database_name, "Reports");
        assert_eq!(edited.fields.port, "5432");
        let field = crate::displaced_database_address(previous(host), &edited.fields.host).unwrap();
        assert_eq!(field.field_type, kind);
        assert_eq!(field.value, host);
        assert!(crate::displaced_database_address(previous(host), host).is_none());
    }
    assert!(crate::displaced_database_address(previous("db.example"), "other.example").is_none());
}

#[test]
fn filling_in_a_server_host_preserves_a_hidden_port() {
    let edit = |old, raw| editor().parse_server_address(old, "2222", raw).unwrap();
    let added = edit("", "ssh://ops@app.example");
    assert_eq!((added.host.as_str(), added.port.as_str(), added.username.as_str()), ("app.example", "2222", "ops"));
    assert_eq!(edit("", "app.example:22").port, "22");
    assert_eq!(edit("", "[2001:db8::1]:2223").port, "2223");
    assert_eq!(edit("previous.example", "app.example").port, "22");
    assert!(editor().parse_server_address("", "2222", "app.example:70000").is_none());
}

#[test]
fn server_uses_the_last_at_sign_for_upn_usernames() {
    let parsed = editor().parse_server_address("", "", "alice@corp.example@jump.example:2222").unwrap();
    assert_eq!(parsed.username, "alice@corp.example");
    assert_eq!(parsed.host, "jump.example");
    assert_eq!(parsed.port, "2222");
    assert!(editor().parse_server_address("", "", "alice@corp.example@jump.example:65536").is_none());
}

#[test]
fn editors_read_their_own_intranet_addresses_without_allowing_schemes() {
    for name in ["data", "file", "blob", "tel", "urn", "android", "about", "javascript", "vbscript", "mailto"] {
        let first = editor().parse_database_address(Default::default(), &format!("postgresql://{name}:5432/Orders"), "", "").unwrap();
        let previous = crate::DatabaseFields {
            host: first.fields.host.as_str(), port: first.fields.port.as_str(),
            db_engine: first.fields.db_engine.as_str(), database_name: first.fields.database_name.as_str(),
        };
        let edited = editor().parse_database_address(previous, &format!("{name}:5432/Reports"), "PostgreSQL", "").unwrap();
        assert_eq!((edited.fields.host.as_str(), edited.fields.port.as_str(), edited.fields.database_name.as_str()), (name, "5432", "Reports"));
        let ssh = editor().parse_server_address("", "", &format!("ssh://{name}:2222")).unwrap();
        let server = editor().parse_server_address(&ssh.host, &ssh.port, &format!("{name}:2223")).unwrap();
        assert_eq!((server.host.as_str(), server.port.as_str()), (name, "2223"));
        for suffix in ["://app.example:5432", ":0", ":65536", ":1a", ":abc@db.example", ":000022"] {
            let invalid = format!("{name}{suffix}");
            assert!(editor().parse_server_address(name, "22", &invalid).is_none());
            assert!(editor().parse_database_address(Default::default(), &invalid, "", "").is_none());
        }
        assert!(crate::domain::normalize_domain_input(&format!("{name}:5432")).is_err());
    }
}

#[test]
fn bare_ssh_domain_usernames_are_independent_of_host_validation() {
    for host in ["jump.example", "[2001:db8::1]", "data"] {
        let edit = editor().parse_server_address("", "", &format!(r"CORP\alice@{host}:2222")).unwrap();
        assert_eq!(edit.username, r"CORP\alice");
        assert_eq!(edit.host, host.trim_matches(['[', ']']));
        assert_eq!(edit.port, "2222");
    }
    for address in [r"CORP\alice@bad\host:2222", r"CORP\alice@host:0", r"CORP\alice@host:65536",
        r"CORP\alice@//host", r"CORP\alice:pw@host", r"CORP\alice@"] {
        assert!(editor().parse_server_address("", "", address).is_none(), "{address}");
    }
}

#[test]
fn ascii_international_service_hosts_do_not_become_password_sites() {
    let host = "db.xn--bcher-kva.de";
    assert!(crate::domain::normalize_domain_input(host).is_err());
    let ssh = editor().parse_server_address("", "", &format!("ops@{host}:2222")).unwrap();
    let command = crate::resolve_ssh_connection(&ssh.host, &ssh.port, "", &ssh.username, std::iter::empty());
    assert_eq!(command.command, format!("ssh ops@{host} -p 2222"));
    for address in [
        format!("postgresql://{host}:6432/Orders"),
        format!("mssql://{host}:1433/Orders"),
        format!("postgresql://{host}:6432,replica.example:7432/Orders"),
    ] {
        assert!(crate::providers::cxf::extract_host_and_port_from_url(&address).is_none());
        let m = editor().parse_database_address(Default::default(), &address, "", "").unwrap().fields;
        let base = crate::DatabaseFields { host: &*m.host, port: &m.port, db_engine: &m.db_engine, database_name: &m.database_name };
        let env = crate::database_cli_environment(base, std::iter::empty(), "", "", "");
        assert_eq!(env["DATABASE_URL"], address);
    }
    for bad in ["bücher.de", "db.xn--.de", "db..example", "db.xn--bcher-kva.de:65536"] {
        assert!(editor().parse_server_address("", "", bad).is_none());
        assert!(editor().parse_database_address(Default::default(), bad, "", "").is_none());
    }
}

#[test]
fn ssh_configuration_aliases_are_local_to_the_server_editor() {
    for address in ["ops@prod_db:2222", "ssh://ops@prod_db:2222"] {
        let saved = editor().parse_server_address("", "", address).unwrap();
        assert_eq!((saved.username.as_str(), saved.host.as_str(), saved.port.as_str()), ("ops", "prod_db", "2222"));
        let updated = editor().parse_server_address(&saved.host, &saved.port, "prod_db:2223").unwrap();
        assert_eq!(updated.host, "prod_db");
        assert_eq!(updated.port, "2223");
        assert!(crate::providers::cxf::extract_host_and_port_from_url(address).is_none());
    }
    assert!(crate::domain::normalize_domain_input("prod_db").is_err());
    assert!(editor().parse_database_address(Default::default(), "prod_db:5432", "", "").is_none());
    for raw in ["prod_db:0", "prod_db:65536", "prod_db:notaport", "prod db", "-prod_db", "prod_db:1:2"] {
        assert!(editor().parse_server_address("", "", raw).is_none(), "{raw}");
    }
}

#[test]
fn pasted_database_addresses_extract_fields_without_widening_import_detection() {
    let cases = [
        ("jdbc:postgresql", "5432", "PostgreSQL"),
        ("JDBC:mysql", "3306", "MySQL"),
        ("mssql", "1433", ""),
        ("jdbc:sqlserver", "1433", ""),
        ("mssql+pyodbc", "5432", ""),
    ];
    for (scheme, port, engine) in cases {
        let raw = format!("{scheme}://user:p%40ss@db.example:{port}/Sales%2520Europe?sslmode=require");
        let source = super::fixtures::cxf_database(&[&raw], &[], &[]);
        assert!(source[0].dev_meta.host.is_empty(), "{scheme} must not claim the imported host");
        let edit = editor().parse_database_address(Default::default(), &raw, "", "").expect(scheme);
        assert_eq!(crate::resolve_dev_endpoint(&edit.fields.host, &edit.fields.port).host, "db.example");
        assert_eq!(edit.fields.port, port);
        assert_eq!(edit.fields.database_name, "Sales%20Europe");
        assert_eq!(edit.fields.db_engine, engine);
        assert_eq!((edit.username.as_str(), edit.password.as_str()), ("user", "p@ss"));
        assert_eq!(edit.ssl_mode, "require");
    }
    let old = crate::DatabaseFields { host: "db.example", db_engine: "MySQL", ..Default::default() };
    let replaced = editor().parse_database_address(old, "mssql://db.example:5432/Orders", "", "").unwrap();
    assert!(replaced.fields.db_engine.is_empty());
    assert_eq!(replaced.fields.port, "5432");
    for raw in ["jdbc:postgresql:///Orders", "jdbc:mssql://db.example:70000/Orders",
                "jdbc:jdbc:mysql://db.example", "ssh://db.example:22", "ftp://db.example/file"] {
        assert!(editor().parse_database_address(Default::default(), raw, "", "").is_none());
    }
    let host = editor().parse_database_address(Default::default(), "jdbc:1433/Orders", "", "").unwrap();
    assert_eq!(host.fields.host, "jdbc");
}

#[test]
fn database_credentials_are_decoded_once_without_substituting_characters() {
    for (encoded, expected) in [("caf%E9", "caf%E9"), ("caf%C3%A9", "café"), ("a+b%25", "a+b%"), ("%2520", "%20")] {
        let raw = format!("postgresql://{encoded}:{encoded}@db.example/Orders?sslmode={encoded}");
        let edit = editor().parse_database_address(crate::DatabaseFields::default(), &raw, "", "").unwrap();
        assert_eq!(edit.username, expected);
        assert_eq!(edit.password, expected);
        assert_eq!(edit.ssl_mode, expected);
        assert_eq!(edit.fields.database_name, "Orders");
    }
}

#[test]
fn database_editor_keeps_each_seed_and_port_in_order() {
    let empty = || crate::DatabaseFields { host: "", port: "", db_engine: "", database_name: "" };
    for scheme in ["mongodb", "postgresql"] {
        for seeds in ["db1.example,db2.example", "first:21000,[2001:db8::1]:21001,last"] {
            let raw = format!("{scheme}://user:pw@{seeds}/Sales%20Europe");
            let edit = editor().parse_database_address(empty(), &raw, "", "").unwrap();
            if scheme == "postgresql" {
                let jdbc = editor().parse_database_address(empty(), &format!("jdbc:{raw}"), "", "").unwrap();
                assert_eq!(jdbc.fields.host, edit.fields.host);
                assert_eq!(jdbc.fields.port, edit.fields.port);
                assert_eq!(jdbc.fields.database_name, edit.fields.database_name);
                assert_eq!((jdbc.username.as_str(), jdbc.password.as_str()), ("user", "pw"));
            }
            assert_eq!((edit.username.as_str(), edit.password.as_str()), ("user", "pw"));
            let m = edit.fields;
            let db = crate::resolve_dev_database_with_port(&m.host, &m.port, &m.db_engine, &m.database_name);
            let ep = db.endpoint(&m.host, &m.port);
            assert_eq!(db.scheme, scheme);
            assert_eq!(db.authority(&ep), seeds);
            assert!(ep.port.is_empty());
            assert_eq!(db.database_name, "Sales Europe");
            let shown = format!("{}{}/{}", db.host_prefix(), ep.uri_host, db.uri_path());
            assert_eq!(shown, format!("{scheme}://{seeds}/Sales%20Europe"));
            let edited = editor().parse_database_address(empty(), &shown, "", "").unwrap();
            assert_eq!(edited.fields.host, m.host);
            let previous = crate::DatabaseFields { host: &*shown, port: "06432", db_engine: "", database_name: "" };
            let renamed = editor().parse_database_address(previous, &format!("{scheme}://{seeds}/Reports"), "", "").unwrap().fields;
            assert_eq!(renamed.port, "06432");
            assert_eq!(renamed.database_name, "Reports");
            let db = crate::resolve_dev_database_with_port(&renamed.host, &renamed.port, &renamed.db_engine, &renamed.database_name);
            assert_eq!(db.authority(&db.endpoint(&renamed.host, &renamed.port)), seeds);
            let mut sample = super::fixtures::cxf_database(&["db.example"], &[], &[]);
            sample[0].dev_meta.host = m.host.clone();
            sample[0].dev_meta.port = m.port.clone();
            sample[0].dev_meta.db_engine = m.db_engine.clone();
            sample[0].dev_meta.database_name = m.database_name.clone();
            let item = super::fixtures::cxf_round_trip(&sample).remove(0);
            assert!(!item.has_damaged_credentials);
            assert_eq!(item.dev_meta.host, m.host);
            assert_eq!(item.dev_meta.database_name, m.database_name);
        }
    }
    for raw in ["a,b", "mongodb+srv://a,b", "redis://a,b", "mongodb://a,,b", "mongodb://a,b:70000",
                "postgresql://db1,bad..host", "mongodb://db1, db2", "mongodb://a,b@db1,db2@db3,db4"] {
        assert!(editor().parse_database_address(empty(), raw, "", "").is_none(), "{raw}");
    }
}
