//! Verify what the preview reports against the data actually retained.

use super::*;
use super::fixtures::*;

fn archive_preview(items: Vec<JsonValue>) -> crate::MigrationPreview {
    let vault = obj(vec![("items", JsonValue::Array(items))]);
    let account = obj(vec![("vaults", JsonValue::Array(vec![vault]))]);
    let data = obj(vec![("accounts", JsonValue::Array(vec![account]))]);
    crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.data.json", data.to_json_string().as_bytes()).unwrap()
}

// Exercise the same serialized summary that the Windows bridge and FFI deliver.
fn displayed_warnings(preview: &crate::MigrationPreview) -> Vec<String> {
    let json = preview.summary.to_json();
    json.get("warnings").unwrap().as_array().unwrap().iter()
        .map(|value| value.as_str().unwrap().to_owned()).collect()
}

fn cxf_records(items: Vec<JsonValue>) -> crate::MigrationPreview {
    let root = obj(vec![
        ("version", obj(vec![("major", JsonValue::Int(1)), ("minor", JsonValue::Int(0))])),
        ("accounts", JsonValue::Array(vec![obj(vec![("items", JsonValue::Array(items))])])),
    ]);
    crate::MigrationRegistry::default().parse_for_provider("cxf", "input.cxf", root.to_json_string().as_bytes()).unwrap()
}

#[test]
fn partial_otp_settings_are_distinct_from_a_complete_protected_configuration() {
    let seed = "JBSWY3DPEHPK3PXP";
    let credential = obj(vec![
        ("type", jstr("totp")), ("secret", jstr(seed)), ("period", JsonValue::Int(60)),
        ("algorithm", jstr("SHA256")), ("digits", jstr("abc")),
    ]);
    let row = obj(vec![("subtitle", jstr("Portal")),
        ("credentials", JsonValue::Array(vec![basic_auth("owner", &[]), credential]))]);
    let preview = cxf_records(vec![row]);
    assert_eq!(preview.items[0].title, "Portal");
    assert_eq!(preview.summary.totp_count, 0);
    assert!(preview.items[0].sections.iter().flat_map(|s| &s.fields)
        .any(|f| f.field_type == "password" && f.value == seed));
    assert_eq!(displayed_warnings(&preview), ["review_input:partial_totp:Portal"]);
}

#[test]
fn unreadable_auxiliary_credentials_are_distinct_from_bad_ordinary_fields() {
    for (kind, category, label, missing) in [
        ("110", "SERVER", "Jump Host Password", true),
        ("112", "API_CREDENTIAL", "Refresh Token", true),
        ("110", "SERVER", "Description", false),
    ] {
        let bad = JsonValue::Array(vec![jstr("not a scalar")]);
        let field = obj(vec![("title", jstr(label)), ("value", bad.clone())]);
        let section = obj(vec![("fields", JsonValue::Array(vec![field]))]);
        let details = obj(vec![("password", jstr("current")), ("sections", JsonValue::Array(vec![section]))]);
        let archive = archive_preview(vec![obj(vec![
            ("overview", obj(vec![("title", jstr("Ops"))])), ("categoryUuid", jstr(kind)), ("details", details),
        ])]);
        let main = obj(vec![("purpose", jstr("PASSWORD")), ("value", jstr("current"))]);
        let spare = obj(vec![("label", jstr(label)), ("type", jstr("STRING")), ("value", bad)]);
        let op = obj(vec![("title", jstr("Ops")), ("category", jstr(category)), ("fields", JsonValue::Array(vec![main, spare]))]);
        let cli = crate::MigrationRegistry::default().parse_for_provider("onepassword", "op.json", op.to_json_string().as_bytes()).unwrap();
        for preview in [archive, cli] {
            assert_eq!(preview.items[0].password, "current");
            assert_eq!(displayed_warnings(&preview).iter().any(|w| w == "review_input:unreadable_credential:Ops"), missing, "{label}");
        }
    }
}

#[test]
fn custom_group_omissions_leave_the_readable_sibling_on_the_item() {
    for (id, label, kind, reason) in [
        ("", "Extra", "totp", "rejected_totp"),
        ("", "Extra", "concealed-string", "rejected_credential"),
        ("", "password", "string", ""),
        ("keyfold.meta.note", "password", "string", "rejected_credential"),
        ("keyfold.meta.note", "username", "string", "rejected_credential"),
        ("keyfold.meta.note", "Extra", "string", ""),
    ] {
        let malformed = obj(vec![
            ("fieldType", jstr(kind)), ("label", jstr(label)), ("value", JsonValue::Array(vec![jstr("bad")]))
        ]);
        let custom = group(id, "Section", vec![cxf_field("Label", "saved"), malformed]);
        let preview = cxf_preview("Ops", None, vec![custom], None);
        assert!(preview.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "saved"));
        let shown = displayed_warnings(&preview);
        assert_eq!(shown.iter().any(|w| w == "credential_not_imported"), !reason.is_empty(), "{kind}");
        if !reason.is_empty() {
            assert_eq!(shown[1], format!("review_input:{reason}:Ops"));
        }
    }
}

#[test]
fn empty_editable_wrappers_do_not_claim_that_a_credential_was_lost() {
    for (wrapped, missing) in [
        (obj(vec![("label", jstr("Unused"))]), false),
        (obj(vec![("fieldType", jstr("concealed-string"))]), false),
        (obj(vec![("value", JsonValue::Null)]), false),
        (obj(vec![("value", JsonValue::Array(vec![]))]), false),
        (obj(vec![("value", JsonValue::Array(vec![jstr("bad")]))]), true),
    ] {
        let field = obj(vec![("fieldType", jstr("concealed-string")), ("label", jstr("Extra")), ("value", wrapped.clone())]);
        let custom = group("", "Section", vec![cxf_field("Label", "saved"), field]);
        let login = obj(vec![("type", jstr("basic-auth")), ("username", jstr("ops")),
            ("userName", wrapped), ("password", jstr("saved"))]);
        for (input, warning) in [(custom, "credential_not_imported"), (login, "review_input:unreadable_credential:Ops")] {
            let preview = cxf_preview("Ops", None, vec![input], None);
            let saved = &preview.items[0];
            assert!(saved.has_damaged_credentials);
            assert!(saved.password == "saved" || saved.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "saved"));
            let shown = displayed_warnings(&preview);
            assert!(!shown.is_empty());
            assert_eq!(shown.iter().any(|w| w == warning), missing, "{warning}");
        }
    }
}

#[test]
fn credential_alias_omissions_are_published_only_on_accepted_accounts() {
    for (kind, secret) in [("basic-auth", "password"), ("api-key", "key")] {
        for reject in [false, true] {
            let bad = JsonValue::Array(vec![jstr("bad")]);
            let account = obj(vec![("type", jstr(kind)), ("username", jstr("alice")), ("userName", bad.clone()),
                (secret, if reject { bad } else { jstr("kept") })]);
            let preview = cxf_preview("Ops", None, vec![account, service("note", vec![cxf_field("Memo", "saved")])], None);
            let shown = displayed_warnings(&preview);
            assert_eq!(shown.iter().any(|w| w == "review_input:unreadable_credential:Ops"), !reject, "{kind}");
            assert_eq!(shown.iter().any(|w| w == "credential_not_imported"), reject, "{kind}");
            assert!(!shown.iter().any(|w| w.starts_with("retained_values:")));
        }
    }
}

#[test]
fn partial_password_aliases_report_only_the_value_that_could_not_be_saved() {
    let bad = JsonValue::Array(vec![jstr("bad")]);
    for (kind, aliases) in [
        ("generated-password", vec![("value", jstr("first")), ("password", bad.clone())]),
        ("wifi", vec![("networkSecret", jstr("first")), ("password", jstr("second")), ("passphrase", bad)]),
    ] {
        let mut entries = vec![("type", jstr(kind))];
        entries.extend(aliases);
        let preview = cxf_preview("Access", None, vec![obj(entries)], None);
        let item = &preview.items[0];
        let saved = |v: &str| item.password == v || item.sections.iter().flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value == v);
        assert!(saved("first"));
        assert_eq!(saved("second"), kind == "wifi");
        let shown = displayed_warnings(&preview);
        assert!(shown.iter().any(|w| w == "review_input:unreadable_credential:Access"), "{kind}");
        assert!(!shown.iter().any(|w| w == "credential_not_imported"));
        assert_eq!(shown.iter().any(|w| w.starts_with("retained_values:")), kind == "wifi");
    }
}

#[test]
fn malformed_collection_links_identify_the_collection_without_guessing_a_destination() {
    let id = "item-x";
    let login = obj(vec![("id", jstr(id)), ("title", jstr("Example")),
        ("credentials", JsonValue::Array(vec![basic_auth("owner", &[])]))]);
    let link = obj(vec![("item", JsonValue::Array(vec![jstr(id)]))]);
    let collection = obj(vec![("title", jstr("Work")), ("id", jstr("group")), ("items", JsonValue::Array(vec![link]))]);
    let account = obj(vec![("fullName", jstr("Home")), ("items", JsonValue::Array(vec![login])),
        ("collections", JsonValue::Array(vec![collection]))]);
    let data = obj(vec![("accounts", JsonValue::Array(vec![account]))]);
    let preview = crate::MigrationRegistry::default().parse_for_provider("cxf", "links.cxf", data.to_json_string().as_bytes()).unwrap();
    assert_eq!(preview.items[0].source_vault, "Home");
    assert!(displayed_warnings(&preview).iter().any(|w| w == "review_input:unresolved_collection_link:Work"));
}

#[test]
fn hidden_database_parameters_follow_the_selected_archive_variant() {
    let field = |id, value| obj(vec![("id", jstr(id)), ("value", value)]);
    let plain = |id, value| field(id, obj(vec![("string", jstr(value))]));
    for (extra, conflict) in [
        (("string", jstr("spare")), true),
        (("string", JsonValue::Array(vec![jstr("bad")])), true),
        (("address", obj(vec![("street", jstr("spare"))])), false),
        (("totp", jstr("JBSWY3DPEHPK3PXP")), false),
    ] {
        for reverse in [false, true] {
            let mut fields = vec![
                plain("hostname", "db.example"), plain("database_type", "PostgreSQL"),
                field("port", obj(vec![("concealed", jstr("6432")), extra.clone()])),
                field("port", obj(vec![("concealed", jstr("7432"))])),
            ];
            if reverse { fields.reverse(); }
            let section = obj(vec![("fields", JsonValue::Array(fields))]);
            let details = obj(vec![("sections", JsonValue::Array(vec![section]))]);
            let item = obj(vec![("overview", obj(vec![("title", jstr("DB"))])),
                ("categoryUuid", jstr("102")), ("details", details)]);
            let preview = archive_preview(vec![item]);
            let mut store = MemoryStore::with_default_vault();
            assert_eq!(commit_migration(&mut store, &preview.items, &options("skip")).report.imported_count, 1);
            let stored = &store.items[0];
            assert_eq!(stored.dev_meta.host.is_empty(), conflict, "{}", extra.0);
            assert_eq!(displayed_warnings(&preview).iter().any(|w| w == "multiple_connections:DB"), conflict);
            for port in ["6432", "7432"] {
                assert!(stored.sections.iter().flat_map(|s| &s.fields)
                    .any(|f| f.value == port && f.field_type == ExtraFieldType::Password));
            }
            let fields = stored.sections.iter().flat_map(|s| &s.fields).map(|f| (f.id.as_str(), f.value.as_str()));
            let env = crate::database_cli_environment((&stored.dev_meta).into(), fields, "", "", "");
            assert_eq!(env.get("DATABASE_URL").map(String::as_str), (!conflict).then_some("postgresql://db.example:7432/"));
            assert_eq!(export_stored_cxf(&store.items)[0].dev_meta.host.is_empty(), conflict);
        }
    }
}

#[test]
fn protected_url_notices_identify_untitled_records_after_site_selection() {
    let address = "https://alice:pw@portal.example/login";
    let csv = format!("Title,URL,Username,Password\n,{address},alice,pw\n");
    let registry = crate::MigrationRegistry::default();
    for preview in [
        cxf_preview("", None, vec![basic_auth("alice", &[address])], None),
        onepassword_preview("cli", "database", "", &[address], &[OpField::plain("username", "alice")]),
        onepassword_preview("pux", "database", "", &[address], &[OpField::plain("username", "alice")]),
        registry.parse_for_provider("apple_passwords", "data.csv", csv.as_bytes()).unwrap(),
        registry.parse_for_provider("onepassword", "data.csv", csv.as_bytes()).unwrap(),
    ] {
        let saved = &preview.items[0];
        assert!(!saved.title.is_empty());
        assert!(saved.sections.iter().flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value == address));
        assert!(displayed_warnings(&preview).contains(&format!("url_embedded_userinfo:{}", saved.title)));
    }
}

#[test]
fn broken_labels_do_not_turn_ordinary_text_into_a_credential() {
    for (kind, rejected) in [("string", false), ("concealed-string", true), ("totp", true)] {
        let malformed = obj(vec![("fieldType", jstr(kind)), ("label", JsonValue::Array(vec![])),
            ("value", JsonValue::Array(vec![jstr("bad")]))]);
        let custom = group("", "Section", vec![cxf_field("Memo", "saved"), malformed]);
        let preview = cxf_preview("Ops", None, vec![custom], None);
        assert!(preview.items[0].has_damaged_credentials);
        assert_eq!(displayed_warnings(&preview).iter().any(|w| w == "credential_not_imported"), rejected);
    }
}

#[test]
fn unreadable_code_identity_keeps_the_usable_code() {
    let seed = "JBSWY3DPEHPK3PXP";
    let code = obj(vec![
        ("type", jstr("totp")), ("secret", jstr(seed)), ("username", jstr("alice")),
        ("userName", JsonValue::Array(vec![jstr("bad")])),
    ]);
    let preview = cxf_preview("Ops", None, vec![code], None);
    assert_eq!(preview.summary.totp_count, 1);
    let shown = displayed_warnings(&preview);
    assert!(shown.iter().any(|w| w == "review_input:unreadable_credential:Ops"));
    assert!(!shown.iter().any(|w| w == "credential_not_imported"));
}

#[test]
fn late_item_notices_use_the_name_of_the_unresolved_connection() {
    let groups = ["db-one.example", "db-two.example"].map(|host| service("database", vec![cxf_field("host", host)]));
    let item = obj(vec![("subtitle", jstr("Orders")), ("credentials", JsonValue::Array(groups.into()))]);
    let preview = cxf_records(vec![item]);
    assert_eq!(preview.items[0].title, "Orders");
    assert!(preview.items[0].dev_meta.host.is_empty());
    assert!(displayed_warnings(&preview).contains(&"multiple_connections:Orders".to_string()));
}

#[test]
fn onepassword_history_uses_the_saved_name_or_identifies_an_omitted_item() {
    for saved in [true, false] {
        let mut details = vec![("passwordHistory", JsonValue::Array(vec![jstr("old")]))];
        if saved {
            let user = obj(vec![("designation", jstr("username")), ("value", jstr("alice"))]);
            details.push(("loginFields", JsonValue::Array(vec![user])));
        }
        let item = obj(vec![("uuid", jstr("source-id")), ("categoryUuid", jstr("001")), ("details", obj(details))]);
        let preview = archive_preview(vec![item]);
        assert_eq!(preview.items.len(), usize::from(saved));
        let name = preview.items.first().map_or("source-id", |i| i.title.as_str());
        assert!(displayed_warnings(&preview).contains(&format!("review_input:password_history_not_migrated:{name}")));
    }
}

#[test]
fn partial_rejection_uses_the_final_preview_title() {
    for urls in [&[][..], &["https://site.example"][..]] {
        let login = basic_auth("owner", urls);
        let row = obj(vec![("subtitle", jstr("Portal")), ("credentials", JsonValue::Array(vec![login, unsupported_credential()]))]);
        let preview = cxf_records(vec![row]);
        let title = &preview.items[0].title;
        assert!(!title.is_empty());
        assert_eq!(displayed_warnings(&preview)[1], format!("review_input:unsupported_type:{title}"));
    }
}

#[test]
fn multi_variant_fields_use_the_same_credential_role_as_single_values() {
    for variant in ["string", "address", "email", "url", "menu", "phone", "address.street"] {
        for (category, id, label, credential) in [
            ("110", "password", "Main", true),
            ("110", "", "Jump Host Password", true),
            ("112", "", "Refresh Token", true),
            ("110", "", "Description", false),
        ] {
            let bad = JsonValue::Array(vec![jstr("bad")]);
            let other = if variant == "address.street" { ("address", obj(vec![("street", bad)])) } else { (variant, bad) };
            let variants = obj(vec![("concealed", jstr("kept")), other]);
            let field = obj(vec![("id", jstr(id)), ("title", jstr(label)), ("value", variants)]);
            let section = obj(vec![("fields", JsonValue::Array(vec![field]))]);
            let details = obj(vec![("sections", JsonValue::Array(vec![section]))]);
            let item = obj(vec![("overview", obj(vec![("title", jstr("Ops"))])),
                ("categoryUuid", jstr(category)), ("details", details)]);
            let preview = archive_preview(vec![item]);
            let saved = &preview.items[0];
            assert!(saved.password == "kept" || saved.sections.iter().flat_map(|s| &s.fields)
                .any(|f| f.value == "kept" && f.field_type == "password"));
            let shown = displayed_warnings(&preview);
            assert_eq!(shown.iter().any(|w| w == "review_input:unreadable_credential:Ops"), credential, "{label} {variant}");
        }
    }
}

#[test]
fn empty_credential_variants_are_format_errors_without_an_omission() {
    let bad = JsonValue::Array(vec![jstr("bad")]);
    let email = |value| ("email", obj(vec![("email_address", value)]));
    let saved = || ("concealed", jstr("current"));
    for (variants, missing) in [
        (vec![("concealed", JsonValue::Array(vec![]))], false),
        (vec![("concealed", obj(vec![]))], false),
        (vec![("concealed", bad.clone())], true),
        (vec![("string", jstr("current")), ("concealed", JsonValue::Array(vec![]))], false),
        (vec![email(JsonValue::Null)], false),
        (vec![email(bad.clone())], true),
        (vec![saved(), email(jstr(""))], false),
        (vec![saved(), email(bad)], true),
        (vec![saved(), ("address", obj(vec![("street", jstr(""))]))], false),
    ] {
        let field = obj(vec![("id", jstr("password")), ("value", obj(variants))]);
        let section = obj(vec![("fields", JsonValue::Array(vec![field]))]);
        let details = obj(vec![("password", jstr("current")), ("sections", JsonValue::Array(vec![section]))]);
        let preview = archive_preview(vec![obj(vec![
            ("overview", obj(vec![("title", jstr("Ops"))])), ("categoryUuid", jstr("110")), ("details", details),
        ])]);
        assert_eq!(preview.items[0].password, "current");
        assert!(preview.items[0].has_damaged_credentials);
        let shown = displayed_warnings(&preview);
        assert!(!shown.is_empty());
        assert_eq!(shown.iter().any(|w| w == "review_input:unreadable_credential:Ops"), missing);
    }
}

#[test]
fn unreadable_card_numbers_are_reported_only_when_a_value_was_lost() {
    for sibling in [false, true] {
        for (number, missing) in [
            (JsonValue::Array(vec![jstr("bad")]), true),
            (JsonValue::Array(vec![]), false),
            (jstr("fixture"), false),
        ] {
            let readable = number.as_str().is_some();
            let mut variants = vec![("creditCardNumber", number)];
            if sibling { variants.push(("string", jstr("kept"))); }
            let field = obj(vec![("title", jstr("Number")), ("value", obj(variants))]);
            let section = obj(vec![("fields", JsonValue::Array(vec![field]))]);
            let details = obj(vec![("sections", JsonValue::Array(vec![section]))]);
            let preview = archive_preview(vec![obj(vec![
                ("overview", obj(vec![("title", jstr("Card"))])), ("categoryUuid", jstr("002")), ("details", details),
            ])]);
            let saved = &preview.items[0];
            assert_eq!(saved.item_kind, "secureNote");
            let fields = saved.sections.iter().flat_map(|s| &s.fields);
            assert_eq!(fields.clone().any(|f| f.value == "kept"), sibling);
            assert_eq!(fields.clone().any(|f| f.field_type == "password" && f.value == "fixture"), readable);
            let shown = displayed_warnings(&preview);
            assert_eq!(shown.iter().any(|w| w == "review_input:unreadable_credential:Card"), missing, "{sibling}");
        }
    }
}

#[test]
fn union_warnings_follow_which_candidates_were_actually_saved() {
    for (name, value, preserved) in [
        ("concealed", JsonValue::Array(vec![jstr("bad")]), None),
        ("totp", JsonValue::Int(123456), Some("123456")),
        ("concealed", JsonValue::Bool(false), Some("false")),
        ("totp", JsonValue::Array(vec![jstr("bad")]), None),
    ] {
        let variants = obj(vec![(name, value), ("string", jstr("ok"))]);
        let field = obj(vec![("title", jstr("Extra")), ("value", variants)]);
        let section = obj(vec![("fields", JsonValue::Array(vec![field]))]);
        let details = obj(vec![("sections", JsonValue::Array(vec![section]))]);
        let item = obj(vec![("overview", obj(vec![("title", jstr("Ops"))])), ("details", details)]);
        let preview = archive_preview(vec![item]);
        assert_eq!(preview.items.len(), 1);
        let fields: Vec<_> = preview.items[0].sections.iter().flat_map(|s| &s.fields).collect();
        assert!(fields.iter().any(|f| f.value == "ok"));
        if let Some(saved) = preserved {
            assert!(fields.iter().any(|f| f.field_type == "password" && f.value == saved));
        }
        let shown = displayed_warnings(&preview);
        assert_eq!(shown.iter().any(|w| w == "review_input:unreadable_credential:Ops"), preserved.is_none(), "{name}");
    }
}

#[test]
fn fall_back_to_the_next_usable_code_when_the_primary_encoding_is_too_long() {
    let long = format!("otpauth://totp/user?secret=KRUGS4ZANFZSAYJA&issuer={}", "x".repeat(2100));
    let second = "JBSWY3DPEHPK3PXP";
    for provider in ["apple_passwords", "onepassword"] {
        let input = format!("Title,URL,Username,Password,OTPAuth,OTPAuth\nSite,,alice,pw,{long},{second}");
        let preview = crate::MigrationRegistry::default().parse_for_provider(provider, "data.csv", input.as_bytes()).unwrap();
        assert_eq!(preview.summary.totp_count, 1);
        assert_eq!(preview.items[0].totp_secret, second);
        let mut store = MemoryStore::with_default_vault();
        let opts = options("skip");
        assert_eq!(commit_migration(&mut store, &preview.items, &opts).report.imported_count, 1);
        let fields: Vec<_> = store.items[0].sections.iter().flat_map(|s| &s.fields).collect();
        assert_eq!(fields.iter().filter(|f| f.field_type == ExtraFieldType::Otp).count(), 1);
        assert!(fields.iter().any(|f| f.field_type == ExtraFieldType::Password && f.value.len() > 4096));
        assert_eq!(commit_migration(&mut store, &preview.items, &opts).report.skipped_count, 1);
    }
}

#[test]
fn empty_apple_columns_with_a_single_spare_value_only_report_where_it_was_saved() {
    for column in ["Username", "Title", "Notes"] {
        let input = format!("Title,URL,Username,Password,Notes,{column}\n,https://site.example,,pw,,spare");
        let preview = crate::MigrationRegistry::default().parse_for_provider("apple_passwords", "data.csv", input.as_bytes()).unwrap();
        let item = &preview.items[0];
        assert!(item.sections.iter().flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value == "spare"));
        assert_eq!(displayed_warnings(&preview), [format!("review_input:additional_column:{}", item.title)]);
    }
}

#[test]
fn unreadable_collections_prioritize_only_the_credential_data() {
    let malformed = obj(vec![("password", jstr("unreadable"))]);
    let item = |details| obj(vec![("overview", obj(vec![("title", jstr("Ops"))])), ("details", details)]);
    let login = obj(vec![("loginFields", malformed.clone())]);
    let section = obj(vec![("fields", malformed.clone())]);
    let sections = obj(vec![("sections", JsonValue::Array(vec![section]))]);
    let op = obj(vec![
        ("title", jstr("Ops")), ("category", jstr("LOGIN")), ("fields", malformed.clone()),
    ]);
    let cli = crate::MigrationRegistry::default().parse_for_provider("onepassword", "op.json",
        JsonValue::Array(vec![op]).to_json_string().as_bytes()).unwrap();
    for preview in [archive_preview(vec![item(login)]), archive_preview(vec![item(sections)]), cli] {
        assert_eq!(preview.summary.skipped_count, 0);
        assert_eq!(preview.items.len(), 1);
        assert_eq!(displayed_warnings(&preview), ["review_input:unreadable_credential:Ops"]);
    }
    let overview = obj(vec![("title", jstr("Ops")), ("urls", malformed)]);
    let ordinary = obj(vec![("overview", overview), ("details", obj(vec![("password", jstr("kept"))]))]);
    let check = archive_preview(vec![ordinary]);
    assert_eq!(check.items[0].password, "kept");
    assert!(!displayed_warnings(&check).iter().any(|s| s.contains("unreadable_credential")));
}

#[test]
fn known_cxf_relationships_describe_the_omitted_link_without_rejecting_the_login() {
    let apps = JsonValue::Array(vec![obj(vec![("bundleId", jstr("app.example"))])]);
    let login = obj(vec![
        ("id", jstr("account-login")), ("title", jstr("Ops:Work")),
        ("scope", obj(vec![("androidApps", apps)])),
        ("credentials", JsonValue::Array(vec![basic_auth("owner", &[])])),
    ]);
    let group = |name| obj(vec![
        ("id", jstr(name)), ("title", jstr(name)),
        ("items", JsonValue::Array(vec![obj(vec![("itemId", jstr("account-login"))])])),
    ]);
    let account = obj(vec![
        ("id", jstr("owner")), ("items", JsonValue::Array(vec![login])),
        ("collections", JsonValue::Array(vec![group("Home"), group("Work")])),
    ]);
    let root = obj(vec![("accounts", JsonValue::Array(vec![account]))]);
    let preview = crate::MigrationRegistry::default().parse_for_provider("cxf", "links.cxf", root.to_json_string().as_bytes()).unwrap();
    assert_eq!(preview.items[0].username, "owner");
    let shown = displayed_warnings(&preview);
    assert!(shown.iter().any(|w| w == "review_input:android_app_scope:Ops:Work"));
    assert!(shown.iter().any(|w| w.starts_with("review_input:multiple_collection_membership:") && !w.ends_with(&preview.items[0].source_vault)));
    assert!(!shown.iter().any(|w| w == "credential_not_imported" || w.contains("source_details")));
}

#[test]
fn csv_conflicts_share_the_displayed_title() {
    for provider in ["onepassword", "apple_passwords"] {
        for title in ["Work:Ops", ""] {
            let input = format!("Title,URL,Username,Username,Password,Password\n{title},https://site.example,one,two,first,second");
            let preview = crate::MigrationRegistry::default().parse_for_provider(provider, "table.csv", input.as_bytes()).unwrap();
            let shown = displayed_warnings(&preview);
            for reason in ["duplicate_scalar_column", "duplicate_password_column"] {
                assert!(shown.contains(&format!("retained_values:{reason}:{}", preview.items[0].title)), "{provider} {title}");
            }
        }
    }
}

#[test]
fn blank_primary_password_is_not_described_as_two_saved_passwords() {
    let input = b"Title,URL,Username,Password,Password\nSite,https://site.example,alice,,other";
    let preview = crate::MigrationRegistry::default().parse_for_provider("apple_passwords", "table.csv", input).unwrap();
    assert!(preview.items[0].password.is_empty());
    assert!(preview.items[0].sections.iter().flat_map(|s| &s.fields)
        .any(|f| f.field_type == "password" && f.value == "other"));
    assert_eq!(displayed_warnings(&preview), ["review_input:additional_password:Site"]);
}

#[test]
fn partial_credential_failure_is_visible_without_claiming_the_record_was_skipped() {
    let ordinary = obj(vec![
        ("overview", obj(vec![("url", jstr("https://name@site.example"))])),
        ("details", obj(vec![("password", jstr("current"))])),
    ]);
    let mut records = vec![ordinary; 12];
    for (title, contents) in [("Empty", vec![]), ("Broken:Site", vec![jstr("bad")])] {
        records.push(obj(vec![
            ("overview", obj(vec![("title", jstr(title))])),
            ("details", obj(vec![("password", JsonValue::Array(contents)), ("notesPlain", jstr("saved"))])),
        ]));
    }
    let archive = archive_preview(records);
    assert_eq!(archive.items.len(), 14);
    assert!(archive.items[12].has_damaged_credentials);
    assert!(!displayed_warnings(&archive).iter().any(|w| w == "review_input:unreadable_credential:Empty"));
    assert_eq!(archive.items.last().unwrap().notes, "saved");
    let ssh = obj(vec![("type", jstr("SSHKEY")), ("value", JsonValue::Int(123))]);
    let cli = obj(vec![
        ("title", jstr("Broken:Site")), ("category", jstr("SSH_KEY")), ("fields", JsonValue::Array(vec![ssh])),
    ]);
    let input = JsonValue::Array(vec![cli]).to_json_string();
    let via_op = crate::MigrationRegistry::default().parse_for_provider("onepassword", "op.json", input.as_bytes()).unwrap();
    for preview in [archive, via_op] {
        assert_eq!(preview.summary.skipped_count, 0);
        assert_eq!(preview.summary.warnings[0], "review_input:unreadable_credential:Broken:Site");
        assert!(!preview.summary.warnings.iter().any(|w| w.starts_with("review_input:unreadable_item:")));
    }
}

#[test]
fn csv_preview_explains_missing_cells_and_preserved_columns_separately() {
    for provider in ["onepassword", "apple_passwords"] {
        let parse = |data: &str| crate::MigrationRegistry::default()
            .parse_for_provider(provider, "data.csv", data.as_bytes()).unwrap();
        let mut csv = String::from("Title,URL,Username,Password\n");
        csv.push_str(&"Earlier,https://name@site.example,owner,current\n".repeat(12));
        csv.push_str("Broken,https://site.example,user\n");
        let clipped = parse(&csv);
        assert_eq!(clipped.items.len(), 13);
        assert_eq!(displayed_warnings(&clipped)[0], "review_input:truncated_csv_row:13");
        let kept = parse("Title,URL,Username,Password,Password\nSite:Ops,,user,first,second");
        assert_eq!(kept.items[0].password, "first");
        assert!(kept.items[0].sections.iter().flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value == "second"));
        assert_eq!(displayed_warnings(&kept), ["retained_values:duplicate_password_column:Site:Ops"]);
        let same = parse("Title,URL,Username,Password,Password\nSite:Ops,,user,first,first");
        assert!(displayed_warnings(&same).is_empty());
    }
}

#[test]
fn every_refusal_reason_precedes_repeated_preservation_notices() {
    let item = |title, extra| obj(vec![
        ("title", jstr(title)),
        ("credentials", JsonValue::Array(vec![basic_auth("owner", &["https://name@site.example"]), extra])),
    ]);
    for earlier in [12, 2049] {
        let mut items = vec![item("Earlier", basic_auth("other", &[])); earlier];
        items.extend(vec![item("Unknown", unsupported_credential()); 12]);
        items.push(item("Broken", obj(vec![("type", jstr("basic-auth")), ("password", JsonValue::Array(vec![]))])));
        let preview = cxf_records(items);
        assert_eq!(preview.items.len(), earlier + 13);
        let shown = displayed_warnings(&preview);
        assert_eq!(shown[0], "credential_not_imported");
        for reason in ["review_input:unsupported_type:Unknown", "review_input:malformed_basic_auth:Broken"] {
            assert!(shown[..3].iter().any(|w| w == reason), "{reason}, {earlier}");
        }
    }
}

#[test]
fn typed_ssh_values_report_the_rejected_key_at_the_point_of_use() {
    for value in [JsonValue::Int(123), JsonValue::Bool(false)] {
        let field = obj(vec![("id", jstr("private_key")), ("type", jstr("CONCEALED")), ("value", value)]);
        let server = obj(vec![
            ("title", jstr("Ops")), ("category", jstr("SERVER")), ("fields", JsonValue::Array(vec![field])),
        ]);
        let preview = crate::MigrationRegistry::default().parse_for_provider("onepassword", "op.json",
            JsonValue::Array(vec![server]).to_json_string().as_bytes()).unwrap();
        assert!(preview.items[0].dev_meta.ssh_private_key.is_empty());
        assert_eq!(displayed_warnings(&preview), ["review_input:unreadable_credential:Ops"]);
    }
}

#[test]
fn otp_damage_is_reported_across_csv_and_onepassword_json() {
    let source = |format: &str, title: &str, otp: &str, password: &str| {
        let registry = crate::MigrationRegistry::default();
        let account = |key, role: &str, value: &str| obj(vec![(key, jstr(role)), ("value", jstr(value))]);
        match format {
            "cli" => {
                let fields = JsonValue::Array(vec![
                    account("purpose", "USERNAME", "alice"), account("purpose", "PASSWORD", password),
                    account("type", "OTP", otp),
                ]);
                let item = obj(vec![("id", jstr("x")), ("title", jstr(title)), ("category", jstr("LOGIN")), ("fields", fields)]);
                registry.parse_for_provider("onepassword", "export.json", item.to_json_string().as_bytes()).unwrap()
            }
            "1pux" => {
                let login = JsonValue::Array(vec![
                    account("designation", "username", "alice"), account("designation", "password", password),
                ]);
                let code = obj(vec![("value", obj(vec![("totp", jstr(otp))]))]);
                let section = obj(vec![("fields", JsonValue::Array(vec![code]))]);
                let details = obj(vec![("loginFields", login), ("sections", JsonValue::Array(vec![section]))]);
                archive_preview(vec![obj(vec![
                    ("uuid", jstr("x")), ("categoryUuid", jstr("001")),
                    ("overview", obj(vec![("title", jstr(title))])), ("details", details),
                ])])
            }
            provider => {
                let csv = format!("Title,Username,Password,OTPAuth\n{title},alice,{password},{otp}\n");
                registry.parse_for_provider(provider, "Passwords.csv", csv.as_bytes()).unwrap()
            }
        }
    };
    let mut opts = options("skip");
    opts.vault_mode = "single".into();
    for format in ["apple_passwords", "onepassword", "cli", "1pux"] {
        for (otp, damaged) in [
            ("otpauth://totp/alice?issuer=Bank", true),
            ("otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP", true),
            ("not a seed!", true),
            ("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512", false),
            ("otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP&counter=4", false),
        ] {
            let mut store = MemoryStore::with_default_vault();
            commit_migration(&mut store, &source(format, "Site", "", "old").items, &opts);
            for title in ["Site", ""] {
                let preview = source(format, title, otp, "");
                let item = &preview.items[0];
                assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == otp));
                assert_eq!(item.title, if title.is_empty() { "alice" } else { title });
                assert!(displayed_warnings(&preview).contains(&format!("review_input:invalid_totp:{}", item.title)), "{format}");
                check_independent_import(&store, &preview.items, &opts, usize::from(damaged));
            }
        }
    }
}

#[test]
fn unsupported_otp_forms_are_protected_and_explained_without_damage() {
    let seed = "JBSWY3DPEHPK3PXP";
    let uri = format!("otpauth://totp/User?secret={seed}");
    for (secret, alg) in [
        (format!("{uri}&algorithm=SHA512"), None),
        (uri.clone(), Some("sha512")),
        (seed.to_string(), Some("sha512")),
        (format!("otpauth://hotp/User?secret={seed}&counter=3"), None),
    ] {
        let mut fields = vec![("type", jstr("totp")), ("secret", jstr(secret))];
        if let Some(alg) = alg { fields.push(("algorithm", jstr(alg))); }
        let preview = cxf_preview("Site", None, vec![basic_auth("owner", &[]), obj(fields)], None);
        assert!(!preview.items[0].has_damaged_credentials);
        assert_eq!(preview.summary.totp_count, 0);
        assert!(preview.items[0].sections.iter().flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value.contains(seed)));
        assert_eq!(displayed_warnings(&preview), ["review_input:invalid_totp:Site"]);
    }
}

#[test]
fn untitled_refusals_use_the_platform_default_for_both_messages() {
    let preview = cxf_preview("", None, vec![unsupported_credential()], None);
    let shown = displayed_warnings(&preview);
    assert!(shown.iter().any(|s| s == "review_input:unsupported_type:"));
    assert!(shown.iter().any(|s| s == "review_input:empty_item:"));
}

#[test]
fn rejection_reasons_reach_the_screen_independently_of_audits_and_warning_capacity() {
    for (kind, secret, value, reason) in [
        ("totp", "secret", jstr(""), "totp_without_secret"),
        ("basic-auth", "password", JsonValue::Array(vec![]), "malformed_basic_auth"),
        ("third-party", "value", jstr("extra"), "unsupported_type"),
        ("passkey", "rpId", jstr("site.example"), "rejected_passkey"),
    ] {
        for count in [0, 2047, 2049] {
            let input = obj(vec![
                ("type", jstr(kind)), (secret, value.clone()), ("recovery", jstr("backup")),
            ]);
            let item = |title, credentials| obj(vec![("title", jstr(title)), ("credentials", JsonValue::Array(credentials))]);
            let mut items = vec![item("Earlier", vec![basic_auth("owner", &["https://name@site.example"])]); count];
            items.push(item("Account:Ops", vec![basic_auth("owner", &[]), input]));
            let preview = cxf_records(items);
            assert_eq!(preview.summary.warnings.len() == 2049, count >= 2047);
            let shown = displayed_warnings(&preview);
            assert_eq!(shown[0], "credential_not_imported");
            assert_eq!(shown[1], format!("review_input:{reason}:Account:Ops"), "{kind} {count}");
            assert!(!shown.iter().any(|w| w.contains("_skipped:") || w.contains("extra_credential_member")));
        }
    }
}

#[test]
fn preserved_otp_details_do_not_announce_a_rejection() {
    for (uri, digits, reason) in [
        ("otpauth://totp/Account?secret=BAD!", None, "invalid_totp"),
        ("otpauth://totp/Account?secret=BAD!", Some(6), "invalid_totp"),
        ("otpauth://totp/Account?secret=JBSWY3DPEHPK3PXP&digits=bad", Some(6), "invalid_totp"),
        ("otpauth://totp/Account?secret=JBSWY3DPEHPK3PXP&digits=8", Some(6), "conflicting_totp_params"),
        ("otpauth://hotp/Account?secret=JBSWY3DPEHPK3PXP&counter=2&digits=8", Some(6), "conflicting_totp_params"),
    ] {
        let mut fields = vec![("type", jstr("totp")), ("secret", jstr(uri))];
        if let Some(n) = digits { fields.push(("digits", JsonValue::Int(n))); }
        let preview = cxf_preview("Account:Ops", None, vec![basic_auth("owner", &[]), obj(fields)], None);
        let stored = preview.items[0].sections.iter().flat_map(|s| &s.fields)
            .find(|f| f.field_type == "password" && f.value.starts_with(uri)).unwrap();
        assert_eq!(stored.value.contains("outer"), digits.is_some());
        assert_eq!(displayed_warnings(&preview), [format!("review_input:{reason}:Account:Ops")]);
    }
}

#[test]
fn onepassword_omissions_are_visible_even_after_many_preserved_values() {
    for earlier in [9, 2049] {
        let url = obj(vec![("url", jstr("https://name@site.example"))]);
        let ordinary = obj(vec![("overview", url), ("details", obj(vec![("password", jstr("current"))]))]);
        let mut items = vec![ordinary; earlier];
        let history = JsonValue::Array(vec![obj(vec![("value", jstr("previous"))])]);
        for title in ["Saved:One", "Saved:Two", "Saved:Three", "Saved:Four"] {
            items.push(obj(vec![
                ("overview", obj(vec![("title", jstr(title))])),
                ("details", obj(vec![("password", jstr("current")), ("passwordHistory", history.clone())])),
            ]));
        }
        items.push(obj(vec![("details", obj(vec![("password", JsonValue::Array(vec![]))]))]));
        let preview = archive_preview(items);
        assert_eq!(preview.summary.skipped_count, 1);
        assert_eq!(preview.items.len(), earlier + 4);
        let warnings = &preview.summary.warnings;
        let visible = &warnings[..3];
        assert!(visible.iter().any(|w| w == "review_input:password_history_not_migrated:Saved:One"));
        assert!(visible.iter().any(|w| w.starts_with("review_input:unreadable_item:")));
        assert!(warnings.iter().any(|w| w.starts_with("url_embedded_userinfo:")));
        assert!(!warnings.iter().any(|w| w.contains("previous")));
        if earlier > 2048 {
            assert_eq!(warnings.len(), 2049);
            assert!(warnings.last().unwrap().starts_with("warnings_truncated:"));
        }
    }
}

#[test]
fn malformed_empty_records_are_distinguished_from_truly_empty_records() {
    let bad_key = obj(vec![("type", jstr("SSHKEY")), ("value", JsonValue::Int(123))]);
    let records = JsonValue::Array(vec![
        obj(vec![("title", jstr("Good")), ("category", jstr("LOGIN")), ("fields", JsonValue::Array(vec![]))]),
        obj(vec![("category", jstr("SSH_KEY")), ("fields", JsonValue::Array(vec![bad_key]))]),
        obj(vec![("category", jstr("LOGIN")), ("fields", JsonValue::Array(vec![]))]),
    ]);
    let preview = crate::MigrationRegistry::default().parse_for_provider("onepassword", "op.json", records.to_json_string().as_bytes()).unwrap();
    assert_eq!(preview.items.len(), 1);
    assert_eq!(preview.summary.skipped_count, 2);
    assert_eq!(preview.summary.warnings, ["review_input:unreadable_item:"]);
}

#[test]
fn misplaced_credentials_identify_the_container_with_the_actual_omission() {
    let array = |v| JsonValue::Array(vec![v]);
    for top_level in [false, true] {
        let kept = obj(vec![("title", jstr("Valid")), ("credentials", array(basic_auth("owner", &[])))]);
        let mut account = vec![("items", array(kept)), ("fullName", jstr("Office"))];
        let mut root = vec![("version", obj(vec![("major", JsonValue::Int(1)), ("minor", JsonValue::Int(0))]))];
        let extra = ("credentials", array(basic_auth("stray", &[])));
        let reason = if top_level {
            root.push(extra);
            "document_credentials"
        } else {
            account.push(extra);
            "account_credentials"
        };
        root.push(("accounts", array(obj(account))));
        let preview = crate::MigrationRegistry::default().parse_for_provider("cxf", "file.cxf", obj(root).to_json_string().as_bytes()).unwrap();
        assert_eq!(preview.items.len(), 1);
        assert_eq!(preview.items[0].username, "owner");
        let warnings = &preview.summary.warnings;
        assert_eq!(warnings[0], "credential_not_imported");
        assert!(warnings[1].starts_with(&format!("review_input:{reason}:")));
        assert!(!warnings.iter().any(|w| w.contains("malformed_account_items")));
    }
}
