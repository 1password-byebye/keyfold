//! What a preview can say before anything is written: where an item would land and
//! whether the vault already holds it.

use std::collections::{BTreeMap, BTreeSet};

use crate::MigratedVaultItem;

use super::commit::new_content;
use super::dedup::content_key;
use super::passkeys::StoredPasskeys;
use super::model::*;

/// The vault, among those that exist now, an incoming item lands in. `picked_or_default` is
/// the vault the user picked while it exists, else the default vault. `None` means the item
/// names a source vault the identity does not have yet, so one would be created for it.
pub(super) fn landing_vault<'a>(
    vault_mode: &str,
    source_vault: &str,
    picked_or_default: &'a str,
    vault_id_by_lower_name: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    let src = source_vault.trim();
    if vault_mode == "single" || src.is_empty() {
        return Some(picked_or_default);
    }
    vault_id_by_lower_name.get(&keyfold_crypto::normalize_nfc_lowercase(src)).map(String::as_str)
}

/// Where the user wants the batch to go, for a preview that counts duplicates the way the
/// commit will: an identical item only counts when it sits in the vault the new one lands in.
#[derive(Clone, Copy, Debug)]
pub(super) struct VaultChoice<'a> {
    pub vaults: &'a [VaultRecord],
    pub default_vault_id: Option<&'a str>,
    /// `preserve` or `single`, as in `CommitOptions`.
    pub vault_mode: &'a str,
    pub target_vault_id: Option<&'a str>,
}

impl StoreState {
    /// Use the same snapshot as commit. Set-aside credentials can rule an item
    /// out, but archived and deleted records are never duplicate targets.
    pub fn duplicate_flags(
        &self, items: &[MigratedVaultItem], vault_mode: &str, target_vault_id: Option<&str>,
        otp_label: &str, default_title: &str,
    ) -> Vec<bool> {
        let choice = VaultChoice {
            vaults: &self.vaults,
            default_vault_id: self.default_vault_id.as_deref(),
            vault_mode,
            target_vault_id,
        };
        preview_flags(&self.items, &self.set_aside_passkeys, items, Some(&choice), otp_label, default_title)
    }
}

/// Repeated rows in the batch count only after an eligible earlier row.
pub(super) fn preview_flags(
    existing: &[LoginItem],
    set_aside: &[PasskeyRecord],
    items: &[MigratedVaultItem],
    choice: Option<&VaultChoice<'_>>,
    otp_label: &str,
    default_title: &str,
) -> Vec<bool> {
    let mut keys: BTreeSet<_> = existing.iter().filter(|i| !i.in_conflict)
        .map(|i| content_key(i, if choice.is_some() { &i.vault_id } else { "" })).collect();
    let passkeys = StoredPasskeys::of(existing, set_aside, items);
    let vault_id_by_lower_name: BTreeMap<String, String> = choice
        .map(|c| {
            c.vaults
                .iter()
                .map(|v| (keyfold_crypto::normalize_nfc_lowercase(v.name.trim()), v.id.clone()))
                .collect()
        })
        .unwrap_or_default();
    let picked_or_default: Option<&str> = choice.and_then(|c| {
        c.target_vault_id.filter(|tid| c.vaults.iter().any(|v| v.id == *tid)).or(c.default_vault_id)
    });
    items.iter().map(|item| {
        if passkeys.conflicts_with(item) { return false; }
        let scope = match choice {
            None => String::new(),
            Some(c) => landing_vault(c.vault_mode, &item.source_vault, picked_or_default.unwrap_or(""), &vault_id_by_lower_name)
                .map(str::to_string)
                .unwrap_or_else(|| format!("pending:{}", keyfold_crypto::normalize_nfc_lowercase(item.source_vault.trim()))),
        };
        let content = new_content(item, &scope, otp_label, item.import_title(default_title));
        !keys.insert(content_key(&content, &scope))
    }).collect()
}
