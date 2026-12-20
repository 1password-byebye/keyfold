//! Equality of the content we actually store. No account matching or
//! inference from a subset of fields is needed for an insert-only import.

use std::collections::BTreeSet;
use crate::domain::passkey_autofill_domain;
use crate::{MigratedFieldSection, MigratedVaultItem, RetainedFieldRole};
use super::model::*;

pub(super) fn convert_sections(raw_sections: &[MigratedFieldSection]) -> Vec<FieldSection> {
    if raw_sections.is_empty() {
        return vec![FieldSection {
            id: new_id(),
            name: String::new(),
            fields: Vec::new(),
        }];
    }
    let mut emitted_primary_username = false;
    raw_sections
        .iter()
        .map(|sec| FieldSection {
            id: new_id(),
            name: sec.name.clone(),
            fields: sec
                .fields
                .iter()
                .map(|f| {
                    let is_primary_protected = !emitted_primary_username
                        && f.is_primary_username
                        && f.field_type == "password"
                        && !f.value.trim().is_empty();
                    if is_primary_protected {
                        emitted_primary_username = true;
                    }
                    ExtraField {
                        id: if is_primary_protected {
                            crate::PRIMARY_PROTECTED_USERNAME_FIELD_ID.to_string()
                        } else {
                            f.retained_role.new_field_id()
                        },
                        field_type: match f.field_type.as_str() {
                            "question" => ExtraFieldType::Question,
                            "password" => ExtraFieldType::Password,
                            "otp" => ExtraFieldType::Otp,
                            "url" => ExtraFieldType::Url,
                            "email" => ExtraFieldType::Email,
                            "tel" => ExtraFieldType::Tel,
                            "address" => ExtraFieldType::Address,
                            _ => ExtraFieldType::Text,
                        },
                        label: f.label.clone(),
                        value: f.value.clone(),
                        region: f.region.clone(),
                        postal: f.postal.clone(),
                    }
                })
                .collect(),
        })
        .collect()
}

/// Whether an incoming item brings a password or a one-time code of its own.
pub(super) fn incoming_has_login_secret(item: &MigratedVaultItem) -> bool {
    !item.password.is_empty()
        || !item.totp_secret.trim().is_empty()
        || item
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "otp" && !f.value.trim().is_empty())
}

/// The addresses an incoming item is stored with. Servers and databases have none. A login
/// made of passkeys alone is also found at the sites of its passkeys. A login with a password
/// or a one-time code keeps exactly the addresses its source gave it, so its secrets are
/// never offered on a site the source did not name.
pub(super) fn incoming_domains(item: &MigratedVaultItem) -> Vec<String> {
    let kind = VaultItemKind::from_raw(&item.item_kind);
    if matches!(kind, VaultItemKind::Server | VaultItemKind::Database) {
        return Vec::new();
    }
    let mut domains = item.domains.clone();
    if kind == VaultItemKind::Login && !incoming_has_login_secret(item) {
        let mut known: BTreeSet<String> = domains.iter().map(|d| d.to_ascii_lowercase()).collect();
        for pk in &item.passkeys {
            if let Some(host) = passkey_autofill_domain(&pk.rp_id)
                && known.insert(host.clone())
            {
                domains.push(host);
            }
        }
    }
    domains
}

/// Scope and all user data, including secrets, participate. Keep only
/// the digest in memory. The temporary JSON tree and bytes are wiped by
/// the same encoder used for the in-memory merge session.
pub(super) fn content_key(item: &LoginItem, vault: &str) -> [u8; 32] {
    let mut content = item.clone();
    content.id.clear();
    content.revision.clear();
    content.vault_id = vault.to_string();
    // An empty default section may be omitted by the platform.
    if matches!(content.sections.as_slice(), [s] if s.name.is_empty() && s.fields.is_empty()) {
        content.sections.clear();
    }
    for section in &mut content.sections {
        section.id.clear();
        for field in &mut section.fields {
            // Field IDs are random except for the semantics encoded by core.
            field.id = if field.id.eq_ignore_ascii_case(crate::PRIMARY_PROTECTED_USERNAME_FIELD_ID) {
                "primaryUsername".into()
            } else {
                RetainedFieldRole::from_field_id(&field.id).name().unwrap_or_default()
            };
        }
    }
    keyfold_crypto::sha256_bytes(super::session::encode(content.to_json()).as_bytes())
}

pub(super) struct DedupIndex(BTreeSet<[u8; 32]>);

impl DedupIndex {
    pub(super) fn of(items: &[LoginItem]) -> Self {
        Self(items.iter().filter(|i| !i.in_conflict).map(|i| content_key(i, &i.vault_id)).collect())
    }

    pub(super) fn contains(&self, item: &LoginItem) -> bool {
        self.0.contains(&content_key(item, &item.vault_id))
    }

    pub(super) fn insert(&mut self, item: &LoginItem) {
        self.0.insert(content_key(item, &item.vault_id));
    }
}
