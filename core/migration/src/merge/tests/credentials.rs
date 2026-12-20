//! Account ownership, damaged fields and precedence of explicit metadata over group names.

use super::*;
use super::fixtures::*;

#[test]
fn invalid_spare_port_is_kept_with_a_review_notice_on_exchange() {
    for kind in ["server", "database"] {
        let fields = vec![cxf_field("host", "db.example"), cxf_field("port", "2222"), cxf_field("port", "70000")];
        let preview = cxf_preview("Site", None, vec![service(kind, fields)], None);
        let file = crate::providers::cxf::export_items_to_cxf_json("Keyfold", &preview.items, 1_700_000_000);
        let again = crate::MigrationRegistry::default().parse_for_provider("cxf", "file.cxf", file.as_bytes()).unwrap();
        for result in [preview, again] {
            let item = &result.items[0];
            assert!(item.has_damaged_credentials);
            assert_eq!(item.dev_meta.port, "2222");
            assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "70000"));
            assert_eq!(result.summary.warnings, ["review_input:port:Site"]);
        }
    }
}

#[test]
fn invalid_scope_is_reported_once_even_when_the_original_is_retained() {
    let bad = "https://bad..example";
    let scope = obj(vec![("urls", JsonValue::Array(vec![jstr(bad)]))]);
    let input = cxf_preview("Site", Some(scope), vec![basic_auth("owner", &[])], None);
    let mut store = MemoryStore::with_default_vault();
    assert_eq!(commit_migration(&mut store, &input.items, &options("skip")).report.imported_count, 1);
    let export = stored_cxf_document(&store.items);
    let again = crate::MigrationRegistry::default().parse_for_provider("cxf", "saved.cxf", export.as_bytes()).unwrap();
    for preview in [input, again] {
        let item = &preview.items[0];
        assert!(item.has_damaged_credentials);
        assert_eq!(item.sections.iter().flat_map(|s| &s.fields)
            .filter(|f| f.field_type == "password" && f.value == bad).count(), 1);
        let warnings = &preview.summary.warnings;
        assert_eq!(warnings.iter().filter(|w| w.contains("invalid_url_scope")).count(), 1);
        assert!(warnings.iter().any(|w| w == "review_input:invalid_url_scope:Site"));
    }
}

#[test]
fn untitled_onepassword_logins_keep_the_passwords_but_empty_items_stay_skipped() {
    for cli in [false, true] {
        let preview = onepassword_login(cli, "", "", &["first", "second"], None);
        assert_eq!(preview.summary.skipped_count, 0);
        assert_eq!(preview.items.len(), 1);
        assert_eq!(preview.summary.warnings, ["retained_values:conflicting_primary_password:"]);
        let mut store = MemoryStore::with_default_vault();
        let opts = options("skip");
        assert_eq!(commit_migration(&mut store, &preview.items, &opts).report.imported_count, 1);
        let saved = &store.items[0];
        assert_eq!(saved.title, opts.default_item_title);
        for value in ["first", "second"] {
            assert!(saved.password == value || saved.sections.iter().flat_map(|s| &s.fields)
                .any(|f| f.value == value && f.field_type == ExtraFieldType::Password));
        }
        assert_eq!(commit_migration(&mut store, &preview.items, &opts).report.skipped_count, 1);
        let empty = onepassword_login(cli, "", "", &[], None);
        assert_eq!(empty.summary.skipped_count, 1);
        assert!(empty.items.is_empty());
        assert!(!empty.summary.warnings.iter().any(|w| w.starts_with("retained_values:")));
    }
}

#[test]
fn empty_password_declarations_do_not_promise_an_additional_password() {
    for cli in [false, true] {
        for inputs in [["", "value"], ["value", ""]] {
            let preview = onepassword_login(cli, "Test", "", &inputs, None);
            let item = &preview.items[0];
            assert!(item.has_damaged_credentials);
            assert_eq!(item.password, "value");
            assert!(item.sections.iter().all(|s| s.fields.is_empty()));
            assert_eq!(preview.summary.warnings, ["empty_password_conflict:Test"]);
        }
        let mixed = onepassword_login(cli, "Test", "", &["", "one", "two"], None);
        assert_eq!(mixed.summary.warnings, ["empty_password_conflict:Test", "retained_values:conflicting_primary_password:Test"]);
        let repeated = onepassword_login(cli, "Test", "", &["", ""], None);
        assert!(!repeated.items[0].has_damaged_credentials);
        assert!(repeated.summary.warnings.is_empty());
    }
}

#[test]
fn retained_api_warnings_identify_each_field_to_check() {
    let credential = obj(vec![
        ("type", jstr("api-key")), ("key", jstr("value")),
        ("username", jstr("first")), ("userName", jstr("second")),
        ("keyType", jstr("service")), ("provider", jstr("other")),
    ]);
    let preview = cxf_preview("API:Ops", None, vec![credential], None);
    let warnings = &preview.summary.warnings;
    assert_eq!(warnings.len(), 2);
    for reason in ["conflicting_api_username", "conflicting_api_provider"] {
        assert!(warnings.contains(&format!("retained_values:{reason}:API:Ops")));
    }
}

#[test]
fn rejected_credential_cannot_claim_its_aliases_were_kept() {
    for (kind, secret, reason) in [
        ("basic-auth", "password", "malformed_basic_auth"),
        ("api-key", "key", "malformed_api_key"),
    ] {
        let rejected = obj(vec![
            ("type", jstr(kind)), ("username", jstr("first")), ("userName", jstr("second")),
            (secret, JsonValue::Array(vec![])),
        ]);
        let preview = cxf_preview("Site", None, vec![basic_auth("owner", &[]), rejected], None);
        let warnings = &preview.summary.warnings;
        assert_eq!(warnings[0], "credential_not_imported");
        assert_eq!(warnings[1], format!("review_input:{reason}:Site"), "{kind}");
        assert!(!warnings.iter().any(|w| w.starts_with("retained_values:")));
        assert_eq!(preview.items[0].username, "owner");
        assert!(!preview.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| matches!(f.value.as_str(), "first" | "second")));
    }
}

#[test]
fn untitled_passwords_reach_the_vault_with_the_default_item_title() {
    for (kind, alias) in [("generated-password", "value"), ("wifi", "networkSecret")] {
        let credential = obj(vec![("type", jstr(kind)), (alias, jstr("first")), ("password", jstr("second"))]);
        let preview = cxf_preview("", None, vec![credential], None);
        assert_eq!(preview.summary.skipped_count, 0, "{kind}");
        assert_eq!(preview.items.len(), 1);
        let mut store = MemoryStore::with_default_vault();
        let opts = options("skip");
        assert_eq!(commit_migration(&mut store, &preview.items, &opts).report.imported_count, 1);
        let saved = &store.items[0];
        assert_eq!(saved.title, opts.default_item_title);
        for value in ["first", "second"] {
            assert!(saved.password == value || saved.sections.iter().flat_map(|s| &s.fields)
                .any(|f| f.value == value && f.field_type == ExtraFieldType::Password));
        }
        assert_eq!(commit_migration(&mut store, &preview.items, &opts).report.skipped_count, 1);
    }
}

#[test]
fn preserved_password_aliases_ask_for_review_without_a_refusal() {
    for (kind, alias, reason) in [
        ("generated-password", "value", "conflicting_generated_password"),
        ("wifi", "networkSecret", "conflicting_wifi_secret"),
    ] {
        let credentials = vec![obj(vec![
            ("type", jstr(kind)), (alias, jstr("first")), ("password", jstr("second")),
        ])];
        let preview = cxf_preview("Access", None, credentials, None);
        let item = &preview.items[0];
        for value in ["first", "second"] {
            assert!(item.password == value || item.sections.iter().flat_map(|s| &s.fields)
                .any(|f| f.value == value && f.field_type == "password"));
        }
        assert_eq!(preview.summary.warnings, [format!("retained_values:{reason}:Access")]);
    }
}

#[test]
fn refusal_and_its_reason_stay_visible_after_earlier_preservation_notices() {
    let array = |item| JsonValue::Array(vec![item]);
    let item = |credentials| obj(vec![("title", jstr("Missing")), ("credentials", credentials)]);
    let account = |items| obj(vec![("items", items)]);
    let earlier = (0..9).map(|index| {
        let url = format!("https://name@site{index}.example");
        item(array(basic_auth("first", &[&url])))
    }).collect();
    let preserved = account(JsonValue::Array(earlier));
    for (items, reason) in [
        (array(item(array(unsupported_credential()))), "unsupported_type"),
        (item(array(basic_auth("skipped", &[]))), "malformed_account_items"),
        (array(item(basic_auth("skipped", &[]))), "malformed_credentials_container"),
        (array(item(obj(vec![]))), ""),
    ] {
        let root = obj(vec![
            ("version", obj(vec![("major", JsonValue::Int(1)), ("minor", JsonValue::Int(0))])),
            ("accounts", JsonValue::Array(vec![preserved.clone(), account(items)])),
        ]);
        let preview = crate::MigrationRegistry::default().parse_for_provider("cxf", "input.cxf", root.to_json_string().as_bytes()).unwrap();
        let warnings = &preview.summary.warnings;
        assert_eq!(warnings.iter().filter(|w| w.starts_with("url_embedded_userinfo:")).count(), 9);
        assert!(!preview.items.iter().any(|i| i.username == "skipped"));
        if reason.is_empty() {
            assert!(!warnings.iter().any(|w| w == "credential_not_imported"));
        } else {
            assert_eq!(warnings[0], "credential_not_imported", "{reason}");
            assert!(warnings[1].starts_with(&format!("review_input:{reason}:")));
        }
    }
}

#[test]
fn retained_account_aliases_and_rejected_credentials_are_separate_issues() {
    for rejected in [false, true] {
        let mut credentials = vec![obj(vec![
            ("type", jstr("basic-auth")), ("username", jstr("first")),
            ("userName", jstr("second")), ("password", jstr("pw")),
        ])];
        if rejected { credentials.push(unsupported_credential()); }
        let preview = cxf_preview("Account:Ops", None, credentials, None);
        let [account] = preview.items.as_slice() else { panic!("one account expected") };
        assert_eq!(account.username, "first");
        assert!(account.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "second"));
        assert!(account.has_damaged_credentials);
        let warnings = &preview.summary.warnings;
        assert!(warnings.iter().any(|w| w == "retained_values:conflicting_basic_auth_username:Account:Ops"));
        assert_eq!(warnings[0] == "credential_not_imported", rejected);
        assert_eq!(warnings.iter().any(|w| w == "unsupported_credential_skipped:Account:Ops:third-party"), rejected);
        assert!(!warnings.iter().any(|w| w.starts_with("dropped_credential:")));
    }
}

#[test]
fn rejected_database_cannot_return_via_domain_fallback() {
    let fields = [cxf_field("dbEngine", "PostgreSQL"), cxf_field("databaseName", "Orders")];
    let wrong = cxf_database(&["mysql://db.example:3306/Orders"], &fields, &[]);
    let right = cxf_database(&["postgresql://db.example/Orders"], &fields, &[]);
    assert!(wrong[0].dev_meta.host.is_empty());
    assert!(has_database_url(&wrong[0], "mysql://db.example:3306/Orders"));
    let mut store = MemoryStore::with_default_vault();
    let report = commit_migration(&mut store, &[right[0].clone(), wrong[0].clone()], &options("skip")).report;
    assert_eq!(report.imported_count, 2);
}

#[test]
fn legacy_database_cannot_become_an_autofill_login() {
    let doc = br#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
       "id":"db","title":"Legacy DB","credentials":[
           {"type":"basic-auth","username":"dbuser","password":"dbpass"},
           {"type":"custom-fields","label":"Keyfold Database","fields":[
               {"fieldType":"string","label":"dbEngine","value":"PostgreSQL"}]},
           {"type":"basic-auth","urls":["mysql://db.example/Orders"]}
       ]
    }]}]}"#;
    let items = crate::MigrationRegistry::default().parse_for_provider("cxf", "db.cxf", doc).unwrap().items;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].item_kind, "database");
    assert!(items[0].domains.is_empty());
    assert!(items[0].dev_meta.host.is_empty());
    assert!(has_database_url(&items[0], "mysql://db.example/Orders"));
}

#[test]
fn refused_metadata_never_promotes_placeholder_sites_for_passwords() {
    for engine in [obj(vec![("label", jstr("dbEngine")), ("fieldType", jstr("string"))]), null_field("dbEngine")] {
        let items = cxf_item("Account", &[], vec![
            account("dbuser", "dbpass", &[]), service("database", vec![engine]),
            placeholder(&["mysql://db.example/Orders"]),
        ]);
        assert!(items[0].has_damaged_credentials);
        assert_eq!(items[0].password, "dbpass");
        assert!(items[0].domains.is_empty());
        assert!(has_database_url(&items[0], "mysql://db.example/Orders"));
    }
}

#[test]
fn damaged_metadata_does_not_authorize_explicit_database_urls() {
    let db = "mysql://db.example/Orders";
    let web = "https://web.example";
    for (scope, primary, extra, expected) in [
        (&[db][..], &[][..], false, vec![]),
        (&["https://db.example"], &[], true, vec!["db.example"]),
        (&[db, web], &[], false, vec!["web.example"]),
        (&[db, "db.example:5432/Orders", "db.example:5432/orders", web], &[], false, vec!["web.example"]),
        (&[], &[db, web], false, vec!["web.example"]),
    ] {
        let mut credentials = vec![basic_auth("dba", primary), service("database", vec![null_field("dbEngine")])];
        if extra { credentials.push(placeholder(&[db])); }
        let items = cxf_item("Orders", scope, credentials);
        assert_eq!(items[0].domains, expected);
        assert_eq!(items[0].password, "pw");
        assert!(items[0].has_damaged_credentials);
        assert!(has_database_url(&items[0], "mysql://db.example/Orders"));
        if scope.contains(&"db.example:5432/Orders") {
            assert!(has_database_url(&items[0], "db.example:5432/Orders"));
            assert!(has_database_url(&items[0], "db.example:5432/orders"));
        }
    }
}

#[test]
fn unrelated_damage_does_not_remove_typed_placeholder_endpoints() {
    for (kind, scheme, port, path) in [("server", "ssh", "2222", ""), ("database", "mysql", "3307", "/Orders")] {
        let parse = |host: &str, damaged: bool| {
            let mut credentials = vec![
                basic_auth("admin", &[]), service(kind, vec![cxf_field("itemKind", kind)]),
                placeholder(&[&format!("{scheme}://{host}:{port}{path}")]),
            ];
            if damaged { credentials.push(unsupported_credential()); }
            cxf_item("Production", &[], credentials)
        };
        let items = parse("prod.example", true);
        assert!(items[0].has_damaged_credentials);
        assert_eq!(items[0].item_kind, kind);
        assert_eq!(items[0].dev_meta.host, "prod.example");
        assert_eq!(items[0].dev_meta.port, port);
        assert!(items[0].domains.is_empty());
        let mut store = MemoryStore::with_default_vault();
        let opts = options("skip");
        assert_eq!(commit_migration(&mut store, &parse("prod.example", false), &opts).report.imported_count, 1);
        check_independent_import(&store, &items, &opts, 1);
        assert_eq!(commit_migration(&mut store, &parse("test.example", true), &opts).report.imported_count, 1);
    }
}

#[test]
fn explicit_note_takes_priority_over_unbound_inferred_metadata() {
    let input = br#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{"id":"n","title":"N","credentials":[
        {"type":"custom-fields","id":"keyfold.meta.note","fields":[{"fieldType":"concealed-string","label":"password","value":"retained"}]},
        {"type":"custom-fields","label":"Keyfold Database","fields":[{"fieldType":"string","label":"sslMode","value":"require"}]}
    ]}]}]}"#;
    let item = crate::MigrationRegistry::default().parse_for_provider("cxf", "n.cxf", input).unwrap().items.remove(0);
    assert_eq!(item.item_kind, "secureNote");
    assert_eq!(item.password, "retained");
    assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "require"));
}

#[test]
fn legacy_ssl_group_cannot_take_an_api_key() {
    for title in ["Service", ""] {
        let items = cxf_item(title, &[], vec![
            api_key("acct", "secret"), group("", "Keyfold Database", vec![cxf_field("sslMode", "require")]),
        ]);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].item_kind, "apiCredential");
        assert_eq!(items[0].username, "acct");
        assert_eq!(items[0].password, "secret");
        assert!(items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "require"));
    }
}

#[test]
fn mixed_legacy_database_keeps_basic_auth_and_api_key_out_of_autofill() {
    for url in ["postgresql://db.example/Orders", "mysql://db.example/Orders",
                "db.example:5432/Orders", "//db.example:5432/Orders",
                "https://db.example:6432", "http://db.example:6432/?x=1"] {
        let (field, value) = if url.starts_with("http") {
            ("databaseName", "Orders")
        } else {
            ("dbEngine", "PostgreSQL")
        };
        let item = cxf_item("Legacy DB", &[], vec![
            account("dbuser", "dbpass", &[]), api_key("account", "token"),
            group("", "Keyfold Database", vec![cxf_field(field, value)]), placeholder(&[url]),
        ]).remove(0);
        assert_eq!(item.item_kind, "database");
        assert!(item.domains.is_empty());
        assert_eq!(item.username, "dbuser");
        assert_eq!(item.password, "dbpass");
        assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "token"));
        if !url.starts_with("mysql:") {
            assert_eq!(item.dev_meta.host, "db.example");
            assert_eq!(item.dev_meta.database_name, "Orders");
            if url.starts_with("http") {
                assert_eq!(item.dev_meta.port, "6432");
            }
        } else {
            assert!(item.dev_meta.host.is_empty());
            assert!(has_database_url(&item, url));
        }
    }
}

#[test]
fn database_placeholder_login_is_never_a_second_site() {
    let passkey = cxf_passkey("login.example", "ops");
    let parse = |site: &str, scope: &[&str]| {
        let extra = [placeholder(&["mysql://db.example/Orders", site]), passkey.clone()];
        let items = cxf_database(scope, &[cxf_field("dbEngine", "PostgreSQL")], &extra);
        let item = items.into_iter().find(|i| i.item_kind == "database").unwrap();
        assert!(has_database_url(&item, "mysql://db.example/Orders"));
        assert!(!item.sections.iter().flat_map(|s| &s.fields).any(|f| f.label == "Database URL" && f.value == site));
        if site.ends_with("/signin") {
            assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.label == "Additional URL" && f.value == site));
        }
        item
    };
    for scope in [&[][..], &["https://admin.example/manage"]] {
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &[parse("https://login.example", scope)], &options("skip"));
        assert_eq!(duplicate_flags(&store.items, &[parse("https://login.example/signin", scope)], None), [false]);
    }
}

#[test]
fn unpromoted_placeholder_keeps_subdomain_outside_passkey_and_database_scopes() {
    let site = "https://signin.example.com";
    let extra = [placeholder(&[site]), cxf_passkey("example.com", "ops")];
    let items = cxf_database(&["postgresql://db.example.org/Orders"], &[], &extra);
    let login = items.iter().find(|i| i.item_kind == "login").unwrap();
    assert_eq!(login.domains, ["example.com"]);
    let db = items.iter().find(|i| i.item_kind == "database").unwrap();
    assert_eq!(db.dev_meta.host, "db.example.org");
    assert!(db.domains.is_empty());
    let labels: Vec<_> = db.sections.iter().flat_map(|s| &s.fields)
        .filter(|f| f.value == site).map(|f| f.label.as_str()).collect();
    assert_eq!(labels, ["Additional URL"]);
}

#[test]
fn database_account_does_not_become_a_login_when_a_placeholder_is_rejected() {
    for address in ["https://db.example:6432", "https://db.example/admin", "ssh://db.example", "mysql://db.example/Orders"] {
        let items = cxf_item("DB", &[], vec![
            account("dbuser", "dbpass", &[]), api_key("account", "token"),
            group("", "Keyfold Database", vec![cxf_field("databaseName", "Orders"), cxf_field("dbEngine", "PostgreSQL")]),
            placeholder(&[address]),
        ]);
        assert_eq!(items.len(), 1);
        let item = &items[0];
        assert_eq!(item.item_kind, "database");
        assert!(item.domains.is_empty() && item.dev_meta.host.is_empty());
        assert_eq!(item.password, "dbpass");
        assert!(has_database_url(item, address));
        assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "token"));
    }
}

#[test]
fn invalid_database_urls_cannot_supply_a_display_host_as_a_connection() {
    for address in ["//db.example:70000/orders", "postgresql://db.example:70000/orders", "db.example:0"] {
        let mut items = onepassword_databases("", "", address);
        let csv = format!("Title,Type,URL,Username,Password\nOrders,Database,{address},dba,pw\n");
        items.extend(crate::MigrationRegistry::default().parse_for_provider("onepassword", "db.csv", csv.as_bytes()).unwrap().items);
        for item in items {
            assert!(item.has_damaged_credentials, "{address}");
            assert!(item.dev_meta.host.is_empty(), "{address}");
            assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == address));
        }
    }
}

#[test]
fn ssh_fallback_does_not_grant_login_scope_to_the_primary_password() {
    let items = mixed_credentials(&[], vec![
        ssh_key("AAAA"), placeholder(&["https://signin.login.example"]), cxf_passkey("login.example", "ops"),
    ]);
    assert_eq!(items.len(), 2);
    let password = items.iter().find(|i| i.password == "pw").unwrap();
    assert!(password.domains.is_empty());
    assert!(password.has_damaged_credentials);
    assert!(has_database_url(password, "https://signin.login.example"));
}

#[test]
fn intact_server_can_use_a_matching_bare_endpoint_despite_database_damage() {
    let items = mixed_credentials(&["app.example:2222"], vec![
        service("server", vec![cxf_field("host", "app.example")]),
    ]);
    assert_eq!(items[0].item_kind, "server");
    assert_eq!(items[0].dev_meta.port, "2222");
    assert!(items[0].domains.is_empty());
}

#[test]
fn domainless_login_retains_refused_database_identity_across_commits() {
    let parse = |host: &str| mixed_credentials(&[&format!("mysql://{host}/Orders")], vec![]).remove(0);
    let first = parse("prod.example");
    let second = parse("test.example");
    assert_eq!(first.item_kind, "login");
    assert!(first.domains.is_empty() && second.domains.is_empty());
    let mut store = MemoryStore::with_default_vault();
    let opts = options("skip");
    commit_migration(&mut store, std::slice::from_ref(&first), &opts);
    let batch = [first, second];
    assert_eq!(duplicate_flags(&store.items, &batch, None), [true, false]);
    assert_eq!(commit_migration(&mut store, &batch, &opts).report.imported_count, 1);
    assert_eq!(duplicate_flags(&store.items, &batch, None), [true, true]);
}

#[test]
fn mixed_item_addresses_reach_their_owner_exactly_once() {
    let passkey = cxf_passkey("example.com", "ops");
    let site = "https://signin.example.com";
    for (kind, primary) in [("database", "mysql://db.example.org:3307/Orders"), ("server", "ssh://srv.example.org:2222")] {
        for (scope, damage, passed_to_login) in [
            (false, false, true), (false, true, false), (true, false, false), (true, true, false),
        ] {
            let urls = [primary];
            let mut credentials = vec![
                basic_auth("user", &[]), service(kind, vec![cxf_field("itemKind", kind)]),
                placeholder(&[site, primary]), passkey.clone(),
            ];
            if damage { credentials.push(unsupported_credential()); }
            let items = cxf_item("Endpoint", if scope { &urls } else { &[] }, credentials);
            let restored = cxf_round_trip(&items);
            for batch in [&items, &restored] {
                assert_eq!(batch.len(), 2, "{kind} scope={scope} damage={damage}");
                let account = batch.iter().find(|i| i.item_kind == kind).unwrap();
                let login = batch.iter().find(|i| i.item_kind == "login").unwrap();
                assert!(account.domains.is_empty() && account.passkeys.is_empty());
                assert_eq!(account.password, "pw");
                assert!(login.password.is_empty() && login.passkeys.len() == 1);
                assert_eq!(login.domains.iter().any(|d| d == "signin.example.com"), passed_to_login);
                let preserved = account.sections.iter().flat_map(|s| &s.fields).filter(|f| f.value == site).count();
                assert_eq!(preserved, usize::from(!passed_to_login), "{kind} scope={scope} damage={damage}");
                assert_eq!(account.dev_meta.host, if kind == "database" { "db.example.org" } else { "srv.example.org" });
                assert_eq!(account.dev_meta.port, if kind == "database" { "3307" } else { "2222" });
            }
        }
    }
}

#[test]
fn protected_addresses_stay_with_their_additional_account() {
    for url in ["https://ops:pw@host.example", "https://host.example/?key=abc", "https://bad..host/"] {
        let parse = |owner| cxf_item("Team", &[], vec![
            basic_auth("main", &["https://main.example"]),
            basic_auth("Alice", if owner == "Alice" { std::slice::from_ref(&url) } else { &[] }),
            basic_auth("Bob", if owner == "Bob" { std::slice::from_ref(&url) } else { &[] }),
        ]).remove(0);
        let batch = [parse("Alice"), parse("Bob")];
        let mut store = MemoryStore::with_default_vault();
        let report = commit_migration(&mut store, &batch, &options("skip")).report;
        assert_eq!((report.imported_count, report.skipped_count), (2, 0));
        for (item, owner) in batch.iter().zip(["Alice", "Bob"]) {
            for copy in [item, &cxf_round_trip(std::slice::from_ref(item))[0]] {
                assert_eq!(copy.domains, ["main.example"]);
                let group = copy.sections.iter().find(|s| s.fields.iter().any(|f| f.value == url)).unwrap();
                assert!(group.fields.iter().all(|f| f.field_type == "password"));
                let owners: Vec<_> = group.fields.iter().map(|f| f.value.as_str())
                    .filter(|v| matches!(*v, "Alice" | "Bob")).collect();
                assert_eq!(owners, [owner]);
            }
        }
        assert_eq!(commit_migration(&mut store, &batch, &options("skip")).report.skipped_count, 2);
    }
}

#[test]
fn cxf_endpoint_roles_keep_protected_urls_and_secondary_accounts_separate() {
    for (kind, scheme, port, path) in [("server", "ssh", "2222", ""), ("database", "postgresql", "6432", "/Orders")] {
        for host in ["main.example", "intranet", "[2001:db8::1]"] {
            let original = format!("{scheme}://ops:secret-marker@{host}:{port}{path}?v=query-marker#frag-marker");
            for (damage, extra) in [
                ("none", None), ("unsupported", Some(unsupported_credential())),
                ("jump", Some(service("server", vec![null_field("jumpHost")]))),
            ] {
                let mut credentials = vec![
                    basic_auth("primary", &[]), service(kind, vec![cxf_field("itemKind", kind)]),
                    account("other", "pw-extra", &["https://other.example/login"]), placeholder(&[&original, &original]),
                ];
                credentials.extend(extra);
                let first = cxf_item("Endpoint", &[], credentials);
                let restored = cxf_round_trip(&first);
                for items in [&first, &restored] {
                    assert_eq!(items.len(), 1);
                    let item = &items[0];
                    assert_eq!(item.item_kind, kind);
                    assert_eq!(item.username, "primary");
                    assert_eq!(item.password, "pw");
                    assert!(item.domains.is_empty());
                    assert_eq!(item.dev_meta.host, host.trim_matches(['[', ']']), "{kind} {host} damage={damage}");
                    assert_eq!(item.dev_meta.port, port);
                    let fields = || item.sections.iter().flat_map(|s| &s.fields);
                    assert_eq!(fields().filter(|f| f.field_type == "password" && f.value == original).count(), 1,
                        "{kind} {host} damage={damage}");
                    for expected in ["other", "pw-extra", "https://other.example/login"] {
                        assert!(fields().any(|f| f.field_type == "password" && f.value == expected),
                            "{kind} {host} missing protected {expected}");
                    }
                    for marker in ["secret-marker", "query-marker", "frag-marker"] {
                        assert!(!item.dev_meta.host.contains(marker));
                        assert!(!item.title.contains(marker));
                        assert!(!fields().any(|f| f.field_type != "password" && f.value.contains(marker)));
                    }
                }
            }
        }
    }
}

#[test]
fn declared_endpoint_owns_the_account_in_either_group_order() {
    for (kind, other) in [("server", "Database"), ("database", "Server"), ("server", "Server"), ("database", "Database")] {
        let declared = service(kind, vec![
            cxf_field("itemKind", kind), cxf_field("host", "app.example"), cxf_field("port", "2222"),
        ]);
        let labelled = group("", &format!("Keyfold {other}"), vec![
            cxf_field("host", "other.example"), cxf_field("port", "3307"),
        ]);
        for (first, second) in [(&declared, &labelled), (&labelled, &declared)] {
            let entries = cxf_item("Node", &[], vec![basic_auth("user", &[]), first.clone(), second.clone()]);
            let restored = cxf_round_trip(&entries);
            for items in [&entries, &restored] {
                assert_eq!(items.len(), 1);
                let account = &items[0];
                assert_eq!(account.item_kind, kind);
                assert_eq!((account.username.as_str(), account.password.as_str()), ("user", "pw"));
                assert!(account.domains.is_empty() && !account.has_damaged_credentials);
                assert_eq!((account.dev_meta.host.as_str(), account.dev_meta.port.as_str()), ("app.example", "2222"));
                let extra = account.sections.iter().find(|s| s.name == format!("Keyfold {other}")).unwrap();
                assert!(extra.fields.iter().any(|f| f.value == "other.example"));
                assert!(extra.fields.iter().any(|f| f.value == "3307"));
            }
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &entries, &options("skip")).report.imported_count, 1);
            assert_eq!(duplicate_flags(&store.items, &restored, None), [true]);
        }
    }
}

#[test]
fn only_an_accepted_declaration_reserves_the_entire_endpoint() {
    for (kind, label) in [("server", "Server"), ("database", "Database")] {
        let wrapped = obj(vec![
            ("label", jstr(format!("Keyfold {label}"))),
            ("fields", JsonValue::Array(vec![cxf_field("host", "other.example"), cxf_field("port", "3307")])),
        ]);
        let labelled = obj(vec![("customFields", obj(vec![("_0", wrapped)]))]);
        let group_id = crate::base64url_encode(format!("keyfold.meta.{kind}").as_bytes());
        for (field, host, port, damaged) in [
            (cxf_field("host", "app.example"), "app.example", "", false),
            (cxf_field("port", "2222"), "", "2222", false),
            (null_field("host"), "other.example", "3307", true),
        ] {
            let tagged = group(&group_id, "", vec![field]);
            for (first, second) in [(&tagged, &labelled), (&labelled, &tagged)] {
                let items = cxf_item("Node", &[], vec![basic_auth("user", &[]), first.clone(), second.clone()]);
                assert_eq!(items.len(), 1);
                let account = &items[0];
                assert_eq!((account.item_kind.as_str(), account.has_damaged_credentials), (kind, damaged));
                assert_eq!((account.dev_meta.host.as_str(), account.dev_meta.port.as_str()), (host, port));
                assert_eq!(account.password, "pw");
                if !damaged {
                    let fields = account.sections.iter().flat_map(|s| &s.fields);
                    assert!(fields.clone().any(|f| f.value == "other.example"));
                    assert!(fields.clone().any(|f| f.value == "3307"));
                }
            }
        }
    }
}

#[test]
fn invalid_placeholders_block_overwrites_in_every_address_role() {
    for (marker, kind, scheme) in [
        (ssh_key("AAAA"), "server", "ssh"),
        (service("server", vec![]), "server", "ssh"),
        (service("database", vec![]), "database", "mysql"),
    ] {
        for scope in [false, true] {
            let primary = format!("{scheme}://prod.example:2222");
            let declared = [primary.as_str()];
            let parse = |password: &str, extra: &str, first: bool| {
                let mut urls = [primary.as_str(), extra];
                if first { urls.reverse(); }
                let items = cxf_item("Node", if scope { &declared } else { &[] }, vec![
                    account("user", password, &[]), marker.clone(), placeholder(&urls),
                ]);
                assert_eq!(items[0].item_kind, kind);
                assert_eq!((items[0].dev_meta.host.as_str(), items[0].dev_meta.port.as_str()), ("prod.example", "2222"));
                assert!(items[0].domains.is_empty());
                items
            };
            let healthy = parse("original", "bastion:2200", false);
            assert!(!parse("original", "[2001:db8::1]:2200", false)[0].has_damaged_credentials);
            for bad in ["backup.example:70000", "bad..example:2222", "/missing-host"] {
                let bad = format!("{scheme}://{bad}");
                for first in [true, false] {
                    let damaged = parse("new", &bad, first);
                    assert!(damaged[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.value == bad && f.field_type == "password"));
                    assert_damaged_source_preserves_existing(&healthy, &damaged);
                }
            }
        }
    }
}

#[test]
fn ordinary_section_damage_does_not_disable_declared_connections() {
    for (kind, label, url, field) in [
        ("database", "Database", "mysql://prod.example:3307/Orders", cxf_field("dbEngine", "MySQL")),
        ("server", "Server", "ssh://prod.example:3307", cxf_field("itemKind", "server")),
    ] {
        let tagged = service(kind, vec![field]);
        let parse = |password: &str, groups: &[JsonValue]| {
            let mut credentials = vec![account("user", password, &[])];
            credentials.extend_from_slice(groups);
            credentials.push(placeholder(&[url]));
            cxf_item("Node", &[], credentials)
        };
        let healthy = parse("original", std::slice::from_ref(&tagged));
        for other in [label, if kind == "database" { "Server" } else { "Database" }] {
            let ordinary = group("", &format!("Keyfold {other}"), vec![
                cxf_field("host", "bad..example"), cxf_field("memo", "retained"),
            ]);
            for (a, b) in [(&tagged, &ordinary), (&ordinary, &tagged)] {
                let damaged = parse("new", &[a.clone(), b.clone()]);
                let account = &damaged[0];
                assert_eq!(account.item_kind, kind);
                assert_eq!((account.dev_meta.host.as_str(), account.dev_meta.port.as_str()), ("prod.example", "3307"));
                if kind == "database" {
                    assert_eq!(account.dev_meta.database_name, "Orders");
                }
                let mut fields = account.sections.iter().flat_map(|s| &s.fields);
                assert!(fields.clone().any(|f| f.value == "retained"));
                assert!(fields.any(|f| f.field_type == "password" && f.value == "bad..example"));
                assert_damaged_source_preserves_existing(&healthy, &damaged);
            }
        }
    }
}

#[test]
fn additional_account_damage_cannot_reassign_a_login_site() {
    let parse = |password: &str, other: Vec<JsonValue>, use_placeholder: bool| {
        let urls = ["mysql://db.example/Orders"];
        let mut credentials = vec![
            account("user", password, if use_placeholder { &[] } else { &urls }),
            obj(vec![("type", jstr("basic-auth")), ("username", jstr("other")), ("password", jstr("extra")),
                     ("urls", JsonValue::Array(other))]),
        ];
        if use_placeholder { credentials.push(placeholder(&urls)); }
        cxf_item("Login", &[], credentials)
    };
    for use_placeholder in [false, true] {
        let healthy = parse("original", vec![], use_placeholder);
        let damaged = parse("new", vec![JsonValue::Null], use_placeholder);
        assert_eq!(healthy[0].domains, ["db.example"]);
        assert_eq!(damaged[0].domains, healthy[0].domains);
        assert_damaged_source_preserves_existing(&healthy, &damaged);
    }
}

#[test]
fn named_groups_cannot_replace_a_declared_host() {
    for (kind, group) in [("server", "Server"), ("database", "Database")] {
        let label = format!("Keyfold {group}");
        let wrapped = |label, ty, value| obj(vec![
            ("label", jstr(label)), ("value", obj(vec![("fieldType", jstr(ty)), ("value", jstr(value))])),
        ]);
        let typed = fixtures::group("", &label, vec![
            wrapped("host", "concealed-string", "prod.example"), wrapped("itemKind", "string", kind),
        ]);
        for marker in [None, Some(cxf_field("itemKind", "other")), Some(typed_field("itemKind", "concealed-string", "database"))] {
            let mut fields = vec![cxf_field("host", "other.example")];
            fields.extend(marker);
            let weak = fixtures::group("", &label, fields);
            for (a, b) in [(&weak, &typed), (&typed, &weak)] {
                let items = cxf_item("Node", &[], vec![basic_auth("", &[]), a.clone(), b.clone()]);
                for batch in [&items, &cxf_round_trip(&items)] {
                    let item = &batch[0];
                    assert_eq!(item.item_kind, kind);
                    assert!(item.dev_meta.host.is_empty() && item.domains.is_empty());
                    let fields = item.sections.iter().flat_map(|s| &s.fields);
                    assert!(fields.clone().any(|f| f.value == "prod.example" && f.field_type == "password" && f.retained_role != crate::RetainedFieldRole::None));
                    assert!(fields.into_iter().any(|f| f.value == "other.example" && f.retained_role == crate::RetainedFieldRole::None));
                }
            }
        }
    }
}

#[test]
fn shadowed_connection_declarations_still_validate_required_fields() {
    for (kind, group, slots) in [
        ("server", "Server", &["host", "port", "jumpHost"][..]),
        ("database", "Database", &["host", "port", "databaseName", "dbEngine"][..]),
    ] {
        let primary = service(kind, vec![cxf_field("host", "db.example")]);
        let parse = |password: &str, secondary: Option<JsonValue>, first: bool| {
            let mut credentials = vec![account("user", password, &[]), primary.clone()];
            if let Some(other) = secondary { credentials.insert(if first { 2 } else { 1 }, other); }
            cxf_item("Node", &[], credentials)
        };
        let healthy = parse("original", None, false);
        for slot in slots {
            for value in [None, Some(JsonValue::Null), Some(obj(vec![("value", JsonValue::Null)]))] {
                let wrapped = matches!(value, Some(JsonValue::Object(_)));
                let mut field = vec![("label", jstr(*slot))];
                if let Some(v) = value { field.push(("value", v)); }
                let fields = vec![obj(field), cxf_field("itemKind", kind)];
                for first in [false, true] {
                    let group_data = |id: &str| Some(fixtures::group(id, &format!("Keyfold {group}"), fields.clone()));
                    let damaged = parse("changed", group_data(""), first);
                    assert_eq!(damaged[0].dev_meta.host, "db.example");
                    assert_damaged_source_preserves_existing(&healthy, &damaged);
                    let user = parse("changed", group_data("keyfold.user"), first);
                    if !wrapped {
                        assert!(!user[0].has_damaged_credentials);
                    }
                }
            }
        }
    }
}

#[test]
fn rejected_additional_accounts_cannot_withdraw_placeholder_sites() {
    for (key, username) in [
        ("username", jstr("secondary")),
        ("userName", obj(vec![("fieldType", jstr("concealed-string")), ("value", jstr("secondary"))])),
    ] {
        for first in [false, true] {
            let parse = |password: &str, extra: JsonValue| {
                let other = obj(vec![
                    ("type", jstr("basic-auth")), (key, username.clone()), ("password", extra),
                    ("urls", JsonValue::Array(vec![jstr("https://other.example")])),
                ]);
                let mut credentials = vec![account("user", password, &[]), placeholder(&["https://app.example"]), other];
                if !first { credentials.swap(1, 2); }
                cxf_item("Login", &[], credentials)
            };
            let healthy = parse("original", jstr("good"));
            let empty = JsonValue::Array(vec![]);
            for password in [empty.clone(), obj(vec![("value", empty)])] {
                let damaged = parse("changed", password);
                assert_eq!(damaged[0].domains, ["app.example"]);
                assert!(!damaged[0].sections.iter().flat_map(|s| &s.fields)
                    .any(|f| f.value.contains("secondary") || f.value.contains("other.example")));
                assert_damaged_source_preserves_existing(&healthy, &damaged);
            }
        }
    }
}
