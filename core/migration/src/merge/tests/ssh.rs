//! SSH targets, jump chains and independent services on the same host.

use super::*;
use super::fixtures::*;

#[test]
fn blank_template_ports_leave_the_declared_service_available_to_a_valid_port() {
    for provider in ["pux", "cli"] {
        for kind in ["server", "database"] {
            for concealed in [true, false] {
                for reverse in [false, true] {
                    let blank = if concealed { OpField::hidden("port", " ") } else { OpField::plain("port", " ") };
                    let mut fields = [OpField::plain("hostname", "prod.example"), blank,
                        OpField::plain("custom", "2222").labeled("Port"), OpField::hidden("password", " ")];
                    if reverse { fields.reverse(); }
                    let items = onepassword(provider, kind, "Prod", &[], &fields);
                    let item = &items[0];
                    assert_eq!(item.dev_meta.port, "2222", "{provider} {kind} concealed={concealed}");
                    assert_eq!(item.password, " ");
                    if kind == "server" {
                        let ssh = crate::resolve_ssh_connection(&item.dev_meta.host, &item.dev_meta.port, "", "", std::iter::empty());
                        assert_eq!(ssh.port, "2222");
                    }
                }
            }
        }
    }
}

#[test]
fn a_protected_port_keeps_a_superseded_inline_port_out_of_the_editor() {
    for inline in ["2200", "2222"] {
        let host = format!("app.example:{inline}");
        let items = cxf_item("Server", &[], vec![basic_auth("ops", &[]), service("server", vec![
            cxf_field("host", &host), typed_field("port", "concealed-string", "2222"),
        ])]);
        for batch in [&items, &cxf_round_trip(&items)] {
            let item = &batch[0];
            assert_eq!(item.dev_meta.host, "app.example");
            assert!(item.dev_meta.port.is_empty());
            let retained = item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == host);
            assert_eq!(retained, inline != "2222");
            let mut store = MemoryStore::with_default_vault();
            commit_migration(&mut store, batch, &options("skip"));
            let saved = &store.items[0];
            let fields = || saved.sections.iter().flat_map(|s| &s.fields);
            let editor = crate::EndpointEditor::from_field_ids(fields().map(|f| f.id.as_str()));
            let edit = editor.parse_server_address(&saved.dev_meta.host, &saved.dev_meta.port, "other.example").unwrap();
            let ssh = crate::resolve_ssh_connection(&edit.host, &edit.port, "", "ops", fields().map(|f| (f.id.as_str(), f.value.as_str())));
            assert_eq!(ssh.command, "ssh ops@other.example -p 2222");
        }
    }
}

#[test]
fn ssh_copy_and_display_share_a_connection_without_revealing_the_protected_port() {
    for provider in ["cxf", "cli", "pux"] {
        let urls = ["ssh://app.example:2222", "ssh://app.example:2200"];
        let raw_port = "02222";
        let original = match provider {
            "cxf" => cxf_item("Server", &urls, vec![
                basic_auth("ops", &[]),
                service("server", vec![cxf_field("host", "app.example"), typed_field("port", "concealed-string", raw_port)]),
            ]),
            _ => onepassword(provider, "server", "Server", &urls, &[
                OpField::plain("hostname", "app.example"), OpField::hidden("port", raw_port),
                OpField::hidden("password", "pw"),
            ]),
        };
        for items in [&original, &cxf_round_trip(&original)] {
            let mut store = MemoryStore::with_default_vault();
            commit_migration(&mut store, items, &options("skip"));
            let item = &store.items[0];
            assert!(item.dev_meta.port.is_empty(), "{provider}");
            let fields = || item.sections.iter().flat_map(|s| &s.fields);
            assert!(fields().any(|f| f.value == raw_port && f.field_type == ExtraFieldType::Password));
            assert!(!fields().any(|f| f.value == urls[0]), "{provider}");
            assert!(fields().any(|f| f.value == urls[1]), "{provider}");
            let connection = |port: &str| crate::resolve_ssh_connection(&item.dev_meta.host, port, "jump.example", "ops",
                item.sections.iter().flat_map(|s| &s.fields).map(|f| (f.id.as_str(), f.value.as_str())));
            let ssh = connection("");
            assert_eq!(ssh.command, "ssh -J jump.example ops@app.example -p 2222");
            assert_eq!(ssh.hint, "ssh -J jump.example ops@app.example -p ••••");
            assert_eq!(ssh.port, "2222");
            assert!(ssh.display_port.is_empty());
            assert!(!format!("{ssh:?}").contains("2222"));
            let edited = connection("22");
            assert_eq!(edited.display_port, "22");
            assert_eq!(edited.command, "ssh -J jump.example ops@app.example");
            assert_eq!(edited.hint, edited.command);
        }
    }
    let visible = |host| crate::resolve_ssh_connection(host, "", "", "", std::iter::empty());
    assert_eq!(visible("app.example").display_port, "22");
    assert_eq!(visible("app.example:2200").display_port, "2200");
    assert!(visible("").display_port.is_empty());
}

#[test]
fn concealed_jump_hosts_remain_validation_fields_after_export() {
    for provider in ["cxf", "cli", "pux"] {
        let parse = |jump: &str| {
            if provider == "cxf" {
                cxf_item("Jump", &[], vec![
                    basic_auth("ops", &[]), service("server", vec![
                        cxf_field("host", "app.example"), typed_field("jumpHost", "concealed-string", jump),
                    ]),
                ])
            } else {
                onepassword(provider, "server", "Jump", &[], &[
                    OpField::plain("hostname", "app.example"), OpField::hidden("jump_host", jump),
                    OpField::hidden("password", "pw"),
                ])
            }
        };
        let mut opts = options("skip");
        opts.vault_mode = "single".into();
        let mut target = MemoryStore::with_default_vault();
        let mut original = parse("other.example");
        original[0].password = "original".into();
        commit_migration(&mut target, &original, &opts);
        for (jump, damaged) in [
            ("ops@bad..example,admin@good.example", true), ("ops@one.example,admin@two.example", false),
        ] {
            let input = parse(jump);
            let mut staging = MemoryStore::with_default_vault();
            commit_migration(&mut staging, &input, &opts);
            for field in staging.items[0].sections.iter_mut().flat_map(|s| &mut s.fields) {
                field.label = "Renamed".into();
            }
            for batch in [&input, &export_stored_cxf(&staging.items)] {
                let item = &batch[0];
                assert_eq!(item.has_damaged_credentials, damaged, "{provider}");
                assert!(item.dev_meta.jump_host.is_empty());
                assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == jump && f.field_type == "password"));
                check_independent_import(&target, batch, &opts, usize::from(damaged));
            }
        }
    }
}

#[test]
fn rejected_plain_jump_hosts_keep_their_validation_identity_after_export() {
    let jump = "ops@bad..example,admin@good.example";
    for provider in ["cxf", "cli", "pux"] {
        let source = if provider == "cxf" {
            cxf_item("Jump", &[], vec![basic_auth("ops", &[]), service("server", vec![
                cxf_field("host", "app.example"), cxf_field("jumpHost", jump),
            ])])
        } else {
            onepassword(provider, "server", "Jump", &[], &[
                OpField::plain("hostname", "app.example"), OpField::plain("jump_host", jump),
            ])
        };
        let mut opts = options("skip");
        opts.vault_mode = "single".into();
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &source, &opts);
        let restored = export_stored_cxf(&store.items);
        for batch in [&source, &restored] {
            let item = &batch[0];
            assert!(item.has_damaged_credentials, "{provider}");
            assert!(item.sections.iter().flat_map(|s| &s.fields)
                .any(|f| f.field_type == "password" && f.value.contains("bad..example")));
            check_independent_import(&store, batch, &opts, 1);
        }
    }
}

#[test]
fn jump_validates_before_collapsing_to_last_host() {
    for invalid in ["ops@bad..example,admin@good.example", "ops:pw@bad..example,admin@good.example",
                    "good.example,,admin@good.example", "first.example,ops@bad..example,admin@good.example"] {
        let item = jump_host(invalid, None);
        assert!(item.has_damaged_credentials, "{invalid}");
        assert!(item.dev_meta.jump_host.is_empty());
    }
    let single = jump_host("ops:pw,part@bastion.example", None);
    assert_eq!(single.dev_meta.jump_host, "ops@bastion.example");
    assert!(!single.has_damaged_credentials);
}

#[test]
fn jump_fallback_uses_the_same_validation_and_retains_protection() {
    for (ty, expected, value, shown) in [
        ("string", "text", "one.example,two.example", "one.example,two.example"),
        ("string", "text", "ops:pw@one.example,admin@two.example", "ops@one.example,admin@two.example"),
        ("concealed-string", "password", "one.example,two.example", "one.example,two.example"),
    ] {
        let item = jump_host("bastion.example", Some(typed_field("jumpHost", ty, value)));
        assert!(!item.has_damaged_credentials, "{ty}");
        assert_eq!(item.dev_meta.jump_host, "bastion.example");
        assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == expected && f.value == shown));
    }
}

#[test]
fn onepassword_jump_chain_checks_all_hops_including_concealed_fields() {
    let parse = |ty: &str, jump: &str| {
        let field = if ty == "STRING" { OpField::plain("jump_host", jump) } else { OpField::hidden("jump_host", jump) };
        onepassword("cli", "server", "Jump", &[], &[OpField::plain("hostname", "app.example"), field])
    };
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("skip");
    opts.vault_mode = "single".into();
    let healthy = parse("STRING", "ops@one.example,admin@two.example");
    assert_eq!(commit_migration(&mut store, &healthy, &opts).report.imported_count, 1);
    for ty in ["STRING", "CONCEALED"] {
        let damaged = parse(ty, "ops@bad..example, admin:pw@good.example");
        assert!(damaged[0].has_damaged_credentials, "{ty}");
        check_independent_import(&store, &damaged, &opts, 1);
        assert_eq!(store.items[0].dev_meta.jump_host, "ops@one.example,admin@two.example");
    }
}

#[test]
fn jump_hops_keep_commas_in_noninitial_passwords() {
    let raw = "edge.example,ops:pw,part@bastion.example,admin:other,a,b@last.example";
    let item = jump_host(raw, None);
    assert!(!item.has_damaged_credentials);
    let expected = "edge.example,ops@bastion.example,admin@last.example";
    assert_eq!(item.dev_meta.jump_host, expected);
    assert_eq!(crate::resolve_dev_jump_host(raw), expected);
    assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == raw));
}

#[test]
fn jump_numeric_prefix_requires_a_valid_host_before_it_is_a_port() {
    let raw = "ssh://ops_user:42,part@bastion.example";
    let item = jump_host(raw, None);
    assert!(!item.has_damaged_credentials);
    assert_eq!(item.dev_meta.jump_host, "ssh://ops_user@bastion.example");
    assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == raw));
    assert_eq!(crate::resolve_dev_jump_host("edge.example:42,ops@other.example"), "edge.example:42,ops@other.example");
}

#[test]
fn rejected_jump_chain_is_preserved_even_if_the_first_hop_has_a_path() {
    let bad = "ssh://edge.example/,bad..example";
    let fallback = cxf_field("jumpHost", bad);
    for item in [jump_host(bad, None), jump_host("good.example", Some(fallback))] {
        assert!(item.has_damaged_credentials);
        assert_eq!(item.sections.iter().flat_map(|s| &s.fields).filter(|f| f.field_type == "password" && f.value == bad).count(), 1);
    }
}

#[test]
fn repeated_jump_lines_are_compared_to_the_selected_primary() {
    let first = "ops@jump.example";
    let second = "admin@backup.example";
    for file in ["cli", "pux"] {
        let jumps = [first, first, second, first, second].join("\n");
        let fields = [OpField::plain("hostname", "prod.example"), OpField::plain("jump_host", &jumps)];
        let items = onepassword(file, "server", "Server", &[], &fields);
        for item in [&items[0], &cxf_round_trip(&items)[0]] {
            assert_eq!(item.dev_meta.jump_host, first);
            let extras = item.sections.iter().flat_map(|s| &s.fields)
                .filter(|f| f.label == "Additional Jump Host").map(|f| f.value.as_str()).collect::<Vec<_>>();
            assert_eq!(extras, [second]);
        }
    }
}

#[test]
fn jump_host_priority_only_selects_the_primary_slot() {
    let store = MemoryStore::with_default_vault();
    let mut opts = options("skip");
    opts.vault_mode = "single".into();
    for hidden in [false, true] {
        for (chain, damaged) in [("ops@edge.example,admin@good.example",false), ("ops@bad..example,admin@good.example",true)] {
            for file in ["cli", "pux"] {
                let primary = OpField::plain("jump_host", "primary.example").labeled("Jump Host");
                let backup = if hidden { OpField::hidden("custom", chain) } else { OpField::plain("custom", chain) };
                let mut fields = [
                    OpField::plain("hostname", "prod.example").labeled("Hostname"),
                    primary, backup.labeled("Backup Jump Host"),
                ];
                if file == "pux" { fields.swap(1, 2); }
                let preview = onepassword_preview(file, "server", "Server", &[], &fields);
                let items = preview.items;
                let warnings = &preview.summary.warnings;
                assert_eq!(warnings.iter().any(|w| w == "review_input:jump_host:Server"), damaged, "{file} {hidden}");
                assert!(!warnings.iter().any(|w| w.contains("skipped") || w == "credential_not_imported"));
                assert_eq!(items[0].dev_meta.jump_host, "primary.example");
                assert_eq!(items[0].has_damaged_credentials, damaged, "{file} {hidden}");
                if hidden {
                    assert!(items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == chain));
                }
                check_independent_import(&store, &items, &opts, usize::from(damaged));
            }
        }
    }
}

#[test]
fn invalid_bracketed_hop_is_never_a_password_prefix() {
    for prefix in ["[2001:db8::1]:70000", "ssh://[2001:db8::1]:0", "[2001:db8::1]:oops"] {
        let chain = format!("{prefix},admin@good.example,ssh://last.example");
        let item = jump_host(&chain, None);
        assert!(item.has_damaged_credentials);
        assert!(item.dev_meta.jump_host.is_empty());
        assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == chain));
        assert!(crate::resolve_dev_jump_host(&chain).is_empty());
    }
    let good = jump_host("[2001:db8::1]:22,admin:pass,word@good.example", None);
    assert!(!good.has_damaged_credentials);
    assert_eq!(good.dev_meta.jump_host, "[2001:db8::1]:22,admin@good.example");
}

#[test]
fn separated_jump_hops_cannot_form_one_password() {
    let mut store = MemoryStore::with_default_vault();
    let opts = options("skip");
    commit_migration(&mut store, &[jump_host("primary.example", None)], &opts);
    for bad in ["ssh://edge.example:70000, admin@good.example", "edge.example:0 ,admin@good.example"] {
        let item = jump_host(bad, None);
        assert!(item.has_damaged_credentials);
        check_independent_import(&store, &[item], &opts, 1);
        let parsed = onepassword("cli", "server", "Server", &[], &[
            OpField::plain("hostname", "app.example"), OpField::plain("jump_host", bad),
        ]);
        assert!(parsed[0].has_damaged_credentials);
    }
    assert_eq!(store.items[0].dev_meta.jump_host, "primary.example");
    let item = jump_host("ssh://ops:pass,part,more@good.example, next@last.example", None);
    assert!(!item.has_damaged_credentials);
    assert_eq!(item.dev_meta.jump_host, "ssh://ops@good.example,next@last.example");
}

#[test]
fn damaged_jump_host_does_not_identify_the_primary_service() {
    let parse = |provider: &str, damaged: bool, repeated: bool| {
        let bad = "bastion.example:70000";
        let password = if damaged { "new" } else { "original" };
        if provider == "cxf" {
            let mut fields = vec![cxf_field("port", "2222")];
            if repeated { fields.push(cxf_field("jumpHost", "bastion.example")); }
            if damaged { fields.push(cxf_field("jumpHost", bad)); }
            cxf_item("Node", &[], vec![account("user", password, &[]), service("server", fields)])
        } else {
            let mut fields = vec![
                OpField::plain("username", "user"), OpField::hidden("password", password), OpField::plain("port", "2222"),
            ];
            if damaged { fields.push(OpField::plain("jump_host", bad)); }
            onepassword("cli", "server", "Node", &[], &fields)
        }
    };
    for provider in ["cxf", "onepassword"] {
        let healthy = parse(provider, false, false);
        assert_eq!(healthy[0].item_kind, "server");
        assert!(healthy[0].dev_meta.host.is_empty());
        for repeated in [false, true] {
            if repeated && provider != "cxf" { continue; }
            let damaged = parse(provider, true, repeated);
            assert_damaged_source_preserves_existing(&healthy, &damaged);
            let bad = damaged[0].sections.iter().flat_map(|s| &s.fields).find(|f| f.value == "bastion.example:70000").unwrap();
            assert_eq!(bad.field_type, "password");
            assert_eq!(bad.retained_role, crate::RetainedFieldRole::JumpHost);
            assert!(bad.retained_role.locations(&bad.value).next().is_none());
            let restored = cxf_round_trip(&damaged);
            assert!(restored[0].has_damaged_credentials);
            assert!(restored[0].dev_meta.host.is_empty());
        }
    }
}

#[test]
fn a_hidden_host_only_reserves_the_slot_when_it_has_a_value() {
    for provider in ["cli", "pux"] {
        for kind in ["server", "database"] {
            for hidden in [" ", "hidden.example"] {
                for reverse in [false, true] {
                    let mut fields = [OpField::hidden("hostname", hidden),
                        OpField::plain("custom", "prod.example").labeled("Host"), OpField::hidden("password", "pw")];
                    if reverse { fields.reverse(); }
                    let items = onepassword(provider, kind, "Prod", &[], &fields);
                    let item = &items[0];
                    let expected = if hidden == " " { "prod.example" } else { "" };
                    assert_eq!(item.dev_meta.host, expected, "{provider} {kind}");
                    assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == hidden));
                }
            }
        }
    }
}

#[test]
fn jdbc_addresses_cannot_supply_ssh_hosts_or_become_database_scope_defaults() {
    for address in ["jdbc:postgresql://db.example:5432/Orders", "JDBC:sqlserver://db.example:1433/Orders",
                    "jdbc:postgresql://db1.example:5432,db2.example:6432/Orders"] {
        for file in ["cxf", "cli", "pux"] {
            for structured in [true, false] {
                let urls = if structured { vec![] } else { vec![address] };
                let parse = |kind| if file == "cxf" {
                    let fields = if structured { vec![cxf_field("host", address)] } else { vec![] };
                    cxf_item("Orders", &urls, vec![basic_auth("ops", &[]), service(kind, fields)])
                } else {
                    let mut fields = vec![OpField::hidden("password", "pw")];
                    if structured { fields.push(OpField::plain("hostname", address)); }
                    onepassword(file, kind, "Orders", &urls, &fields)
                };
                let items = parse("server");
                for batch in [&items, &cxf_round_trip(&items)] {
                    let item = &batch[0];
                    let meta = &item.dev_meta;
                    assert!(meta.host.is_empty() && meta.port.is_empty(), "{file} {address} structured={structured}");
                    assert!(crate::resolve_ssh_connection(&meta.host, &meta.port, "", "", std::iter::empty()).command.is_empty());
                    assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == address));
                }
                if !structured {
                    assert!(parse("database")[0].dev_meta.host.is_empty(), "{file} {address}");
                }
            }
        }
    }
}

#[test]
fn database_seed_lists_cannot_supply_ssh_hosts() {
    for provider in ["cli", "pux"] {
        for scheme in ["postgresql", "mongodb"] {
            for structured in [false, true] {
                let parse = |first: &str| {
                    let source = format!("{scheme}://{first}:5432,replica.example:5433/Orders");
                    let mut fields = vec![OpField::hidden("password", "pw")];
                    let mut urls = Vec::new();
                    if structured { fields.push(OpField::plain("hostname", &source)); }
                    else { urls.push(source.as_str()); }
                    let items = onepassword(provider, "server", "Replica", &urls, &fields);
                    let item = &items[0];
                    assert!(item.dev_meta.host.is_empty() && item.dev_meta.port.is_empty(), "{provider} {source}");
                    assert!(!item.has_damaged_credentials);
                    assert!(has_database_url(item, &source));
                    let db = onepassword(provider, "database", "Replica", &urls, &fields);
                    let m = &db[0].dev_meta;
                    let selected = crate::resolve_dev_database_with_port(&m.host, &m.port, &m.db_engine, &m.database_name);
                    assert_eq!(selected.authority(&selected.endpoint(&m.host, &m.port)),
                               format!("{first}:5432,replica.example:5433"));
                    assert_eq!(selected.database_name, "Orders");
                    items
                };
                let original = parse("prod.example");
                let other = parse("test.example");
                let mut store = MemoryStore::with_default_vault();
                assert_eq!(commit_migration(&mut store, &original, &options("skip")).report.imported_count, 1);
                assert_eq!(duplicate_flags(&store.items, &export_stored_cxf(&store.items), None), [true]);
                assert_eq!(duplicate_flags(&store.items, &other, None), [false]);
            }
        }
    }
}

#[test]
fn host_and_port_never_make_ssh_cover_a_database_service() {
    for address in ["rediss://cache.example", "mongodb+srv://cache.example", "mysql://cache.example:22/Orders",
                    "postgresql://cache.example:6432/Sales%20Europe"] {
        for origin in ["placeholder", "scope", "placeholder+scope", "onepassword"] {
            let source = if origin == "onepassword" {
                onepassword("cli", "server", "Cache", &[address], &[OpField::plain("hostname", "cache.example")])
            } else {
                let scope = match origin {
                    "placeholder+scope" => vec!["https://portal.example"],
                    "scope" => vec![address],
                    _ => vec![],
                };
                let mut credentials = vec![
                    basic_auth("user", &[]), service("server", vec![cxf_field("host", "cache.example")]),
                ];
                if origin != "scope" { credentials.push(placeholder(&[address])); }
                cxf_item("Cache", &scope, credentials)
            };
            for batch in [&source, &cxf_round_trip(&source)] {
                assert_eq!(batch.len(), 1);
                let item = &batch[0];
                assert_eq!(item.item_kind, "server");
                assert_eq!(item.dev_meta.host, "cache.example");
                assert!(item.dev_meta.port.is_empty() || item.dev_meta.port == "22", "{origin} {address}");
                let sites: Vec<_> = item.sections.iter().flat_map(|s| &s.fields)
                    .filter(|f| f.value == address).map(|f| f.retained_role).collect();
                assert_eq!(sites, [crate::RetainedFieldRole::Database], "{origin} {address}");
            }
        }
    }
}

#[test]
fn structured_ssh_hosts_keep_database_services_in_any_order() {
    let dsn = "rediss://user:private@cache.example:6380/2?token=hidden";
    for addresses in [dsn.to_owned(), format!("{dsn}\napp.example:2222"), format!("app.example:2222\n{dsn}")] {
        for file in ["cxf", "cli", "pux"] {
            let items = if file == "cxf" {
                cxf_item("Cache", &[], vec![basic_auth("ops", &[]), service("server", vec![cxf_field("host", &addresses)])])
            } else {
                onepassword(file, "server", "Cache", &[], &[
                    OpField::plain("hostname", &addresses), OpField::hidden("password", "pw"),
                ])
            };
            for batch in [&items, &cxf_round_trip(&items)] {
                assert_eq!(batch.len(), 1);
                let item = &batch[0];
                let ep = crate::resolve_dev_endpoint(&item.dev_meta.host, &item.dev_meta.port);
                if addresses == dsn {
                    assert!(ep.host.is_empty() && ep.port.is_empty(), "{file}");
                } else {
                    assert_eq!((ep.host.as_str(), ep.port.as_str()), ("app.example", "2222"), "{file}");
                }
                let fields = item.sections.iter().flat_map(|s| &s.fields);
                assert_eq!(fields.clone().filter(|f| f.value == dsn && f.field_type == "password").count(), 1, "{file}");
                let mut shown = fields.clone().filter(|f| f.value == "rediss://cache.example:6380/2");
                let field = shown.next().unwrap();
                assert!(shown.next().is_none(), "{file}");
                let expected = if addresses == dsn { crate::RetainedFieldRole::ServerHost } else { crate::RetainedFieldRole::Database };
                assert_eq!(field.retained_role, expected, "{file}");
                assert_eq!(field.retained_role.locations(&field.value).next().unwrap().0, crate::RetainedFieldRole::Database);
                assert!(!fields.filter(|f| f.field_type != "password").any(|f| f.value.contains("private") || f.value.contains("hidden")));
            }
        }
    }
}

#[test]
fn rejected_database_cannot_reassign_a_server_port_after_jump_damage() {
    let scope = ["app.example:2222"];
    let host = cxf_field("host", "app.example");
    let healthy = cxf_item("Mixed", &scope, vec![
        account("user", "original", &[]), service("server", vec![host.clone()]),
    ]);
    for jump in [null_field("jumpHost"), cxf_field("jumpHost", "jump.example:70000")] {
        let damaged = mixed_credentials(&scope, vec![service("server", vec![host.clone(), jump])]);
        assert_eq!(damaged[0].dev_meta.host, "app.example");
        assert_eq!(damaged[0].dev_meta.port, "2222");
        assert_damaged_source_preserves_existing(&healthy, &damaged);
    }
}

#[test]
fn ssh_endpoint_cannot_cover_web_and_path_addresses() {
    for address in ["https://app.example", "http://app.example:2222", "ssh://app.example:2222/path", "sftp://app.example"] {
        for origin in ["scope", "placeholder", "onepassword", "structured"] {
            let items = match origin {
                "structured" => onepassword("cli", "server", "Node", &[], &[
                    OpField::plain("hostname", address), OpField::plain("port", "2222"),
                ]),
                "onepassword" => onepassword("cli", "server", "Node", &[address], &[
                    OpField::plain("hostname", "app.example:2222"),
                ]),
                _ => {
                    let site = if origin == "scope" { address } else { "https://portal.example" };
                    let mut credentials = vec![service("server", vec![
                        cxf_field("host", "app.example"), cxf_field("port", "2222"),
                    ])];
                    if origin != "scope" { credentials.push(placeholder(&[address])); }
                    cxf_item("Node", &[site], credentials)
                }
            };
            for batch in [&items, &cxf_round_trip(&items)] {
                let item = &batch[0];
                assert_eq!(item.dev_meta.host, "app.example");
                assert_eq!(item.dev_meta.port, "2222");
                assert_eq!(item.sections.iter().flat_map(|s| &s.fields).filter(|f| f.value == address).count(), 1, "{origin} {address}");
            }
        }
    }
}
