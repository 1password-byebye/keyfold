//! Strict allowlist of the FIDO CXF v1 structure that Keyfold converts without loss.
//!
//! The converter in this module family is deliberately lenient: it accepts vendor aliases,
//! Swift-encoded wrappers and malformed members, preserving what it can. Leniency is the wrong
//! basis for deciding whether the *source file may be destroyed* after import, because every
//! member the converter fails to look at would then have to be reported by hand.
//!
//! This module answers that question independently of the converter. `audit_cxf_structure`
//! walks the whole document against one declarative table. A source is "strictly recognized"
//! only when every member that carries anything is in the table and has the JSON type the
//! specification gives it. Anything else (unknown member, alias, wrapper, unsupported credential
//! type, wrong shape, a number or boolean where text is specified) is listed and makes the source
//! ineligible for auto-shred, while the import itself proceeds as before.
//!
//! Types are exact on purpose. The lenient converter reads text members as text, so a numeric
//! `title` would be ignored, and a numeric `password` beyond `i64` is rounded by the JSON number
//! parser before anyone sees it. Neither may count as a lossless conversion.
//!
//! The table must never list a data member the converter drops. `tests::strict_table_*` enforce
//! that: every `Data`/`Editable` entry is exercised by a fixture whose values must reappear in
//! the converted preview, and the exporter's own output must pass the audit.

use crate::json::JsonValue;

/// Upper bound on reported paths; the total count is still tracked.
const MAX_REPORTED_MEMBERS: usize = 32;
/// Member names come from the source file, so they are truncated before being reported.
const MAX_PATH_KEY_CHARS: usize = 48;
const MAX_COLLECTION_DEPTH: usize = 32;

#[derive(Clone, Copy)]
enum Node {
    /// Text that identifies or labels (ids, type tags, exporter names); never a user secret.
    Meta,
    /// An integer (versions, timestamps, TOTP period and digits).
    Int,
    /// A boolean flag.
    Flag,
    /// Text the converter must carry into the preview.
    Data,
    /// Text, or a standard `EditableField` whose `value` is text the converter must carry.
    Editable,
    List(&'static Node),
    Object(&'static [(&'static str, Node)]),
    /// `collections[]`, which nest through `subCollections`.
    Collections,
    /// `credentials[]`, each entry selected by its `type`.
    Credentials,
}

use Node::{Collections, Credentials, Data, Editable, Flag, Int, List, Meta, Object};

type Members = &'static [(&'static str, Node)];

const ROOT: Members = &[
    ("version", Object(&[("major", Int), ("minor", Int)])),
    ("exporterRpId", Meta),
    ("exporterDisplayName", Meta),
    ("timestamp", Int),
    ("accounts", List(&Object(ACCOUNT))),
];

const ACCOUNT: Members = &[
    ("id", Meta),
    ("username", Meta),
    ("email", Meta),
    ("fullName", Meta),
    ("collections", Collections),
    ("items", List(&Object(ITEM))),
];

const COLLECTION: Members = &[
    ("id", Meta),
    ("creationAt", Int),
    ("modifiedAt", Int),
    ("title", Data),
    ("subtitle", Data),
    ("items", List(&Object(&[("item", Meta), ("account", Meta)]))),
];

const ITEM: Members = &[
    ("id", Meta),
    ("creationAt", Int),
    ("modifiedAt", Int),
    ("title", Data),
    ("subtitle", Data),
    ("favorite", Flag),
    ("scope", Object(&[("urls", List(&Data))])),
    ("credentials", Credentials),
    ("tags", List(&Data)),
];

const EDITABLE_FIELD: Members = &[
    ("id", Meta),
    ("fieldType", Meta),
    ("label", Meta),
    ("value", Data),
];

const CREDENTIAL_TYPES: &[(&str, Members)] = &[
    (
        "basic-auth",
        &[
            ("type", Meta),
            ("username", Editable),
            ("password", Editable),
            // Keyfold extension written by its own exporter: per-credential URL scope for items
            // that hold several logins. The converter reads it back into the split login's domains.
            ("urls", List(&Data)),
        ],
    ),
    (
        "passkey",
        &[
            ("type", Meta),
            ("credentialId", Data),
            ("rpId", Data),
            ("username", Data),
            ("userDisplayName", Data),
            ("userHandle", Data),
            ("key", Data),
            (
                "fido2Extensions",
                Object(&[(
                    "hmacCredentials",
                    Object(&[
                        ("algorithm", Meta),
                        ("credWithUV", Data),
                        ("credWithoutUV", Data),
                    ]),
                )]),
            ),
        ],
    ),
    (
        "totp",
        &[
            ("type", Meta),
            ("secret", Data),
            ("period", Int),
            ("digits", Int),
            ("username", Data),
            ("algorithm", Meta),
            ("issuer", Data),
        ],
    ),
    ("note", &[("type", Meta), ("content", Editable)]),
    (
        "api-key",
        &[
            ("type", Meta),
            ("key", Editable),
            ("username", Editable),
            ("keyType", Editable),
            ("url", Editable),
            ("validFrom", Editable),
            ("expiryDate", Editable),
        ],
    ),
    (
        "ssh-key",
        &[
            ("type", Meta),
            ("keyType", Meta),
            ("privateKey", Data),
            ("keyComment", Data),
            ("creationDate", Editable),
            ("expiryDate", Editable),
            ("keyGenerationSource", Editable),
        ],
    ),
    ("generated-password", &[("type", Meta), ("password", Data)]),
    (
        "address",
        &[
            ("type", Meta),
            ("streetAddress", Editable),
            ("postalCode", Editable),
            ("city", Editable),
            ("territory", Editable),
            ("country", Editable),
            ("tel", Editable),
        ],
    ),
    (
        "wifi",
        &[
            ("type", Meta),
            ("ssid", Editable),
            ("networkSecurityType", Editable),
            ("passphrase", Editable),
            ("hidden", Editable),
        ],
    ),
    (
        "custom-fields",
        &[
            ("type", Meta),
            ("id", Meta),
            ("label", Data),
            (
                "fields",
                List(&Object(&[
                    ("id", Meta),
                    ("fieldType", Meta),
                    ("label", Data),
                    ("value", Data),
                ])),
            ),
        ],
    ),
];

/// Result of auditing one CXF document against the strict table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StructureReport {
    /// JSON paths (member names and indexes only, never values) outside the table, bounded.
    pub unrecognized: Vec<String>,
    /// Total number of such members, including the ones not listed.
    pub unrecognized_total: usize,
}

impl StructureReport {
    pub fn is_strict(&self) -> bool {
        self.unrecognized_total == 0
    }
}

/// Audits `root` against the strict CXF v1 table.
pub fn audit_cxf_structure(root: &JsonValue) -> StructureReport {
    let mut walker = Walker {
        report: StructureReport::default(),
        on_data: None,
    };
    let mut path = String::new();
    walker.walk(Object(ROOT), root, &mut path, 0);
    walker.report
}

/// Receives every `(path, scalar)` the table classifies as data; only the tests subscribe.
type DataSink<'a> = &'a mut dyn FnMut(&str, &JsonValue);

struct Walker<'a> {
    report: StructureReport,
    on_data: Option<DataSink<'a>>,
}

/// `null`, `""`, `[]` and `{}` carry nothing that could be lost, under any member name.
/// `false` is not in this list: it is a value, and only a member the table declares may hold it.
fn carries_nothing(v: &JsonValue) -> bool {
    match v {
        JsonValue::Null => true,
        JsonValue::String(s) => s.is_empty(),
        JsonValue::Array(a) => a.is_empty(),
        JsonValue::Object(m) => m.is_empty(),
        _ => false,
    }
}

impl Walker<'_> {
    fn reject(&mut self, path: &str) {
        self.report.unrecognized_total = self.report.unrecognized_total.saturating_add(1);
        if self.report.unrecognized.len() < MAX_REPORTED_MEMBERS {
            self.report.unrecognized.push(path.to_string());
        }
    }

    fn data(&mut self, path: &str, v: &JsonValue) {
        if let Some(cb) = self.on_data.as_mut() {
            cb(path, v);
        }
    }

    fn walk(&mut self, node: Node, v: &JsonValue, path: &mut String, depth: usize) {
        if carries_nothing(v) {
            return;
        }
        match (node, v) {
            (Meta, JsonValue::String(_)) | (Int, JsonValue::Int(_)) | (Flag, JsonValue::Bool(_)) => {}
            (Data | Editable, JsonValue::String(_)) => self.data(path, v),
            (Editable, JsonValue::Object(_)) => self.walk_members(EDITABLE_FIELD, v, path, depth),
            (Meta | Int | Flag | Data | Editable, _) => self.reject(path),
            (List(inner), _) => {
                let Some(arr) = v.as_array() else {
                    self.reject(path);
                    return;
                };
                for (idx, el) in arr.iter().enumerate() {
                    let mark = path.len();
                    path.push_str(&format!("[{idx}]"));
                    self.walk(*inner, el, path, depth);
                    path.truncate(mark);
                }
            }
            (Object(members), _) => self.walk_members(members, v, path, depth),
            (Collections, _) => self.walk_collections(v, path, depth),
            (Credentials, _) => self.walk_credentials(v, path, depth),
        }
    }

    fn walk_members(
        &mut self,
        members: Members,
        v: &JsonValue,
        path: &mut String,
        depth: usize,
    ) {
        let Some(map) = v.as_object() else {
            self.reject(path);
            return;
        };
        for (k, child) in map {
            if carries_nothing(child) {
                continue;
            }
            let mark = path.len();
            push_key(path, k);
            match members.iter().find(|(name, _)| *name == k.as_str()) {
                Some((_, node)) => self.walk(*node, child, path, depth),
                None => self.reject(path),
            }
            path.truncate(mark);
        }
    }

    fn walk_collections(&mut self, v: &JsonValue, path: &mut String, depth: usize) {
        let Some(arr) = v.as_array() else {
            self.reject(path);
            return;
        };
        if depth >= MAX_COLLECTION_DEPTH {
            self.reject(path);
            return;
        }
        for (idx, col) in arr.iter().enumerate() {
            let mark = path.len();
            path.push_str(&format!("[{idx}]"));
            match col.as_object() {
                None => {
                    if !carries_nothing(col) {
                        self.reject(path);
                    }
                }
                Some(map) => {
                    for (k, child) in map {
                        if carries_nothing(child) {
                            continue;
                        }
                        let inner_mark = path.len();
                        push_key(path, k);
                        if k == "subCollections" {
                            self.walk_collections(child, path, depth + 1);
                        } else if let Some((_, node)) =
                            COLLECTION.iter().find(|(name, _)| *name == k.as_str())
                        {
                            self.walk(*node, child, path, depth);
                        } else {
                            self.reject(path);
                        }
                        path.truncate(inner_mark);
                    }
                }
            }
            path.truncate(mark);
        }
    }

    fn walk_credentials(&mut self, v: &JsonValue, path: &mut String, depth: usize) {
        let Some(arr) = v.as_array() else {
            self.reject(path);
            return;
        };
        for (idx, cred) in arr.iter().enumerate() {
            if carries_nothing(cred) {
                continue;
            }
            let mark = path.len();
            path.push_str(&format!("[{idx}]"));
            let members = cred
                .get_str("type")
                .and_then(|t| CREDENTIAL_TYPES.iter().find(|(name, _)| *name == t))
                .map(|(name, members)| (*name, *members));
            match members {
                Some((name, members)) => {
                    path.push_str(&format!("({name})"));
                    self.walk_members(members, cred, path, depth);
                }
                None => {
                    path.push_str(".type");
                    self.reject(path);
                }
            }
            path.truncate(mark);
        }
    }
}

fn push_key(path: &mut String, key: &str) {
    if !path.is_empty() {
        path.push('.');
    }
    path.extend(key.chars().take(MAX_PATH_KEY_CHARS));
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// Every `(path, scalar)` the table classifies as data the converter must carry.
    pub(crate) fn data_leaves(root: &JsonValue) -> (StructureReport, Vec<(String, String)>) {
        let mut leaves = Vec::new();
        let mut collect = |path: &str, v: &JsonValue| {
            let text = match v {
                JsonValue::String(s) => s.clone(),
                other => other.to_json_string(),
            };
            leaves.push((path.to_string(), text));
        };
        let mut walker = Walker {
            report: StructureReport::default(),
            on_data: Some(&mut collect),
        };
        let mut path = String::new();
        walker.walk(Object(ROOT), root, &mut path, 0);
        let report = walker.report;
        (report, leaves)
    }

    /// Every data-carrying entry of the table as an index-free path, e.g.
    /// `accounts.items.credentials(basic-auth).username`.
    pub(crate) fn table_data_paths() -> Vec<String> {
        fn visit(node: Node, path: &str, out: &mut Vec<String>) {
            match node {
                Meta | Int | Flag => {}
                Data => out.push(path.to_string()),
                Editable => {
                    out.push(path.to_string());
                }
                List(inner) => visit(*inner, path, out),
                Object(members) => visit_members(members, path, out),
                Collections => visit_members(COLLECTION, path, out),
                Credentials => {
                    for (name, members) in CREDENTIAL_TYPES {
                        visit_members(members, &format!("{path}({name})"), out);
                    }
                }
            }
        }
        fn visit_members(members: &[(&str, Node)], path: &str, out: &mut Vec<String>) {
            for (k, node) in members {
                let child = if path.is_empty() {
                    (*k).to_string()
                } else {
                    format!("{path}.{k}")
                };
                visit(*node, &child, out);
            }
        }
        let mut out = Vec::new();
        visit_members(ROOT, "", &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::testing::{data_leaves, table_data_paths};
    use super::*;
    use crate::json::parse_json;
    use crate::providers::cxf::{export_items_to_cxf_json, parse_cxf_json};
    use crate::{MigrationSourceId, base64url_encode};

    /// One standard document that exercises every data-carrying entry of the table.
    fn full_fixture() -> String {
        let created = keyfold_crypto::create_passkey_credential("canary-rp.example.com", true)
            .expect("passkey");
        let cred_id = base64url_encode(&created.credential_id);
        let key = base64url_encode(created.private_key_pkcs8.as_der());
        let user_handle = base64url_encode(b"canary-user-handle");
        let hmac_uv = base64url_encode(&[0x11u8; 32]);
        let hmac_no_uv = base64url_encode(&[0x22u8; 32]);
        format!(
            r#"{{
  "version": {{"major": 1, "minor": 0}},
  "exporterRpId": "exporter.example.com",
  "exporterDisplayName": "Exporter",
  "timestamp": 1765900000,
  "accounts": [{{
    "id": "YWNjLTE", "username": "acct", "email": "acct@example.com", "fullName": "Acct Owner",
    "collections": [{{
      "id": "Y29sLTE", "creationAt": 1765000000, "modifiedAt": 1765000001,
      "title": "Canary Vault", "subtitle": "canary-vault-subtitle",
      "items": [{{"item": "aXRlbS0x"}}, {{"item": "aXRlbS0y", "account": "YWNjLTE"}},
                {{"item": "aXRlbS0z"}}, {{"item": "aXRlbS00"}}, {{"item": "aXRlbS01"}}]
    }}],
    "items": [
      {{
        "id": "aXRlbS0x", "creationAt": 1765000000, "modifiedAt": 1765000002,
        "title": "Canary Login", "subtitle": "canary-login-subtitle", "favorite": true,
        "scope": {{"urls": ["https://canary-scope.example.com/login"]}},
        "tags": ["canary-tag"],
        "credentials": [
          {{"type": "basic-auth", "urls": ["https://canary-cred-scope.example.com/login"],
            "username": {{"id": "dQ", "fieldType": "string", "value": "canary-basic-user"}},
            "password": {{"fieldType": "concealed-string", "value": "canary-basic-password"}}}},
          {{"type": "totp", "secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "period": 30, "digits": 6,
            "username": "canary-totp-user", "algorithm": "sha1", "issuer": "CanaryIssuer"}},
          {{"type": "passkey", "credentialId": "{cred_id}", "rpId": "canary-rp.example.com",
            "username": "canary-passkey-user", "userDisplayName": "Canary Passkey Display",
            "userHandle": "{user_handle}", "key": "{key}",
            "fido2Extensions": {{"hmacCredentials": {{"algorithm": "hmac-sha256",
              "credWithUV": "{hmac_uv}", "credWithoutUV": "{hmac_no_uv}"}}}}}},
          {{"type": "generated-password", "password": "canary-generated-password"}},
          {{"type": "note", "content": {{"fieldType": "string", "value": "canary note content"}}}},
          {{"type": "custom-fields", "id": "Y2Yt", "label": "Canary Section",
            "fields": [{{"id": "Zi0x", "fieldType": "string", "label": "Canary Field Label",
                         "value": "canary-field-value"}}]}}
        ]
      }},
      {{
        "id": "aXRlbS0y", "title": "Canary API",
        "credentials": [{{"type": "api-key",
          "key": {{"fieldType": "concealed-string", "value": "canary-api-key"}},
          "username": "canary-api-user", "keyType": "canary-bearer",
          "url": "https://canary-api.example.com/v1",
          "validFrom": {{"fieldType": "date", "value": "2031-07-09"}},
          "expiryDate": {{"fieldType": "date", "value": "2033-11-12"}}}}]
      }},
      {{
        "id": "aXRlbS0z", "title": "Canary SSH",
        "credentials": [{{"type": "ssh-key", "keyType": "ssh-ed25519",
          "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\ncanarysshkeybody\n-----END OPENSSH PRIVATE KEY-----",
          "keyComment": "canary-ssh-comment",
          "creationDate": {{"fieldType": "date", "value": "2030-03-04"}},
          "expiryDate": {{"fieldType": "date", "value": "2034-05-06"}},
          "keyGenerationSource": "https://canary-keygen.example.com/new"}}]
      }},
      {{
        "id": "aXRlbS00", "title": "Canary Address",
        "credentials": [{{"type": "address", "streetAddress": "1 Canary Street",
          "postalCode": "CANARY-ZIP", "city": "Canaryville", "territory": "Canary Province",
          "country": "Canaryland", "tel": "+1-555-CANARY"}}]
      }},
      {{
        "id": "aXRlbS01", "title": "Canary WiFi",
        "credentials": [{{"type": "wifi", "ssid": "canary-ssid",
          "networkSecurityType": {{"fieldType": "wifi-network-security-type", "value": "wpa3-personal"}},
          "passphrase": {{"fieldType": "concealed-string", "value": "canary-wifi-passphrase"}},
          "hidden": {{"fieldType": "boolean", "value": "true"}}}}]
      }}
    ]
  }}]
}}"#
        )
    }

    fn schema_path(instance_path: &str) -> String {
        let mut out = String::new();
        let mut skipping = false;
        for ch in instance_path.chars() {
            match ch {
                '[' => skipping = true,
                ']' => skipping = false,
                _ if skipping => {}
                _ => out.push(ch),
            }
        }
        out
    }

    /// What must reappear in the preview for a given source value.
    fn expected_in_preview(path: &str, value: &str) -> String {
        if path.ends_with("scope.urls") {
            return "canary-scope.example.com".to_string();
        }
        if path.ends_with("(basic-auth).urls") {
            return "canary-cred-scope.example.com".to_string();
        }
        if path.ends_with("(ssh-key).privateKey") {
            return "canarysshkeybody".to_string();
        }
        value.to_string()
    }

    #[test]
    fn strict_table_lists_only_members_the_converter_carries() {
        let root = parse_json(&full_fixture()).expect("fixture json");
        let (report, leaves) = data_leaves(&root);
        assert!(report.is_strict(), "fixture must be standard: {:?}", report.unrecognized);

        // Every data entry of the table is exercised by the fixture, so an entry cannot be added
        // to the table without also proving that the converter carries it.
        let table: BTreeSet<String> = table_data_paths().into_iter().collect();
        let exercised: BTreeSet<String> = leaves
            .iter()
            .map(|(p, _)| {
                let sp = schema_path(p);
                match sp.strip_suffix(".value") {
                    Some(prefix) if !table.contains(&sp) => prefix.to_string(),
                    _ => sp,
                }
            })
            .collect();
        let missing: Vec<&String> = table.difference(&exercised).collect();
        assert!(missing.is_empty(), "table entries without fixture coverage: {missing:?}");

        let preview =
            parse_cxf_json(&root, MigrationSourceId::CredentialExchange).expect("preview");
        assert!(preview.summary.source_strictly_recognized);
        assert!(preview.summary.warnings.is_empty(), "{:?}", preview.summary.warnings);
        let rendered = preview.to_json_string();
        let dropped: Vec<&(String, String)> = leaves
            .iter()
            .filter(|(p, v)| !rendered.contains(&expected_in_preview(&schema_path(p), v)))
            .collect();
        assert!(dropped.is_empty(), "table members not carried into the preview: {dropped:?}");
    }

    #[test]
    fn exporter_output_is_strictly_recognized() {
        let root = parse_json(&full_fixture()).expect("fixture json");
        let preview =
            parse_cxf_json(&root, MigrationSourceId::CredentialExchange).expect("preview");
        let exported = export_items_to_cxf_json("Keyfold", &preview.items, 1_765_900_100);
        let exported_root = parse_json(&exported).expect("exported json");
        let report = audit_cxf_structure(&exported_root);
        assert!(report.is_strict(), "exporter wrote members outside the table: {:?}", report.unrecognized);
    }

    #[test]
    fn members_outside_the_table_block_strict_recognition() {
        let wrap = |credentials: &str, item_extra: &str, collection_extra: &str| {
            format!(
                r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"e.example","exporterDisplayName":"E",
                "timestamp":1,"accounts":[{{"id":"YQ","username":"","email":"","collections":[{{"id":"Yw",
                "title":"V","items":[{{"item":"aQ"}}]{collection_extra}}}],"items":[{{"id":"aQ","title":"T",
                "credentials":[{credentials}]{item_extra}}}]}}]}}"#
            )
        };
        let basic = r#"{"type":"basic-auth","username":"u","password":"p"}"#;
        let cases: &[(&str, String, &str)] = &[
            ("baseline", wrap(basic, "", ""), ""),
            (
                "extra credential member",
                wrap(r#"{"type":"basic-auth","username":"u","password":"p","recoveryCode":"r"}"#, "", ""),
                "accounts[0].items[0].credentials[0](basic-auth).recoveryCode",
            ),
            (
                "swift enum wrapper",
                wrap(r#"{"basicAuthentication":{"_0":{"username":"u","password":"p"},"recoveryCode":"r"}}"#, "", ""),
                "accounts[0].items[0].credentials[0].type",
            ),
            (
                "passkey members on another type",
                wrap(r#"{"type":"api-key","key":"k","rpId":"example.com","credentialId":"YQ"}"#, "", ""),
                "accounts[0].items[0].credentials[0](api-key).credentialId",
            ),
            (
                "editable field with extra member",
                wrap(r#"{"type":"custom-fields","fields":[{"label":"Recovery","fieldType":"concealed-string","recoveryCode":"r"}]}"#, "", ""),
                "accounts[0].items[0].credentials[0](custom-fields).fields[0].recoveryCode",
            ),
            (
                "unsupported credential type",
                wrap(r#"{"type":"credit-card","number":"4111"}"#, "", ""),
                "accounts[0].items[0].credentials[0].type",
            ),
            (
                "item extensions",
                wrap(basic, r#","extensions":[{"name":"shared","data":{"k":"v"}}]"#, ""),
                "accounts[0].items[0].extensions",
            ),
            (
                "android app scope",
                wrap(basic, r#","scope":{"urls":[],"androidApps":[{"bundleId":"com.example"}]}"#, ""),
                "accounts[0].items[0].scope.androidApps",
            ),
            (
                "non-standard nested collection spelling",
                wrap(basic, "", r#","subcollections":[{"id":"Yg","title":"N","items":[]}]"#),
                "accounts[0].collections[0].subcollections",
            ),
            (
                "unknown member holding false",
                wrap(basic, r#","vendorFlag":false"#, ""),
                "accounts[0].items[0].vendorFlag",
            ),
            (
                "unknown member holding false on a collection",
                wrap(basic, "", r#","vendorFlag":false"#),
                "accounts[0].collections[0].vendorFlag",
            ),
            (
                "number where text is specified: beyond i64 it is rounded before conversion",
                wrap(r#"{"type":"basic-auth","username":"u","password":12345678901234567891}"#, "", ""),
                "accounts[0].items[0].credentials[0](basic-auth).password",
            ),
            (
                "number inside an editable field value",
                wrap(r#"{"type":"basic-auth","username":"u","password":{"fieldType":"concealed-string","value":12345678}}"#, "", ""),
                "accounts[0].items[0].credentials[0](basic-auth).password.value",
            ),
            (
                "numeric title is ignored by the converter",
                wrap(basic, r#","subtitle":42"#, ""),
                "accounts[0].items[0].subtitle",
            ),
            (
                "fractional number where an integer is specified",
                wrap(r#"{"type":"totp","secret":"JBSWY3DPEHPK3PXP","period":30.5,"digits":6,"algorithm":"sha1"}"#, "", ""),
                "accounts[0].items[0].credentials[0](totp).period",
            ),
            (
                "false where a list is specified",
                wrap(basic, r#","tags":false"#, ""),
                "accounts[0].items[0].tags",
            ),
            (
                "object where a scalar is expected",
                wrap(r#"{"type":"generated-password","password":{"value":"p","pin":"1234"}}"#, "", ""),
                "accounts[0].items[0].credentials[0](generated-password).password",
            ),
        ];
        for (name, doc, expected_path) in cases {
            let root = parse_json(doc).unwrap_or_else(|| panic!("{name}: invalid json"));
            let report = audit_cxf_structure(&root);
            let preview = parse_cxf_json(&root, MigrationSourceId::CredentialExchange)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            if expected_path.is_empty() {
                assert!(report.is_strict(), "{name}: {:?}", report.unrecognized);
                assert!(preview.summary.source_strictly_recognized, "{name}");
            } else {
                assert!(
                    report.unrecognized.iter().any(|p| p == expected_path),
                    "{name}: expected {expected_path}, got {:?}",
                    report.unrecognized
                );
                assert!(!preview.summary.source_strictly_recognized, "{name}");
                assert_eq!(preview.summary.unrecognized_source_members, report.unrecognized, "{name}");
            }
        }
    }

    #[test]
    fn empty_values_and_declared_flags_stay_strict() {
        // Nothing to lose: empty containers and null under any name, `false` under a declared flag.
        let doc = r#"{"version":{"major":1,"minor":0},"exporterRpId":"e.example","exporterDisplayName":"E",
            "timestamp":1,"extensions":[],"accounts":[{"id":"YQ","username":"","email":"","vendor":null,
            "collections":[],"items":[{"id":"aQ","title":"T","favorite":false,"extensions":[],"meta":{},
            "credentials":[{"type":"basic-auth","username":"u","password":"p","note":""}]}]}]}"#;
        let root = parse_json(doc).expect("json");
        let report = audit_cxf_structure(&root);
        assert!(report.is_strict(), "{:?}", report.unrecognized);
    }

    #[test]
    fn standard_nested_collections_are_read_and_strict() {
        let doc = r#"{"version":{"major":1,"minor":0},"exporterRpId":"e.example","exporterDisplayName":"E",
            "timestamp":1,"accounts":[{"id":"YQ","username":"","email":"","collections":[{"id":"Yw",
            "title":"Outer","items":[],"subCollections":[{"id":"Yg","title":"Inner","items":[{"item":"aQ"}]}]}],
            "items":[{"id":"aQ","title":"T","credentials":[{"type":"basic-auth","username":"u","password":"p"}]}]}]}"#;
        let root = parse_json(doc).expect("json");
        assert!(audit_cxf_structure(&root).is_strict());
        let preview = parse_cxf_json(&root, MigrationSourceId::CredentialExchange).expect("preview");
        let vault = &preview.items.first().expect("item").source_vault;
        assert!(vault.contains("Inner"), "item must land in its nested collection, got {vault:?}");
    }

    #[test]
    fn reported_paths_are_bounded() {
        let extras: Vec<String> = (0..200).map(|i| format!(r#""x{i}":"v""#)).collect();
        let doc = format!(r#"{{"accounts":[],"{}":"v",{}}}"#, "k".repeat(4096), extras.join(","));
        let root = parse_json(&doc).expect("json");
        let report = audit_cxf_structure(&root);
        assert_eq!(report.unrecognized_total, 201);
        assert_eq!(report.unrecognized.len(), MAX_REPORTED_MEMBERS);
        assert!(report.unrecognized.iter().all(|p| p.chars().count() <= MAX_PATH_KEY_CHARS));
    }
}
