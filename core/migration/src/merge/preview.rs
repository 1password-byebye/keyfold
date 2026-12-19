//! What a preview can say before anything is written: where an item would land and
//! whether the vault already holds it.

use std::collections::{BTreeMap, BTreeSet};

use crate::MigratedVaultItem;

use super::dedup::*;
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
pub struct VaultChoice<'a> {
    pub vaults: &'a [VaultRecord],
    pub default_vault_id: Option<&'a str>,
    /// `preserve` or `single`, as in `CommitOptions`.
    pub vault_mode: &'a str,
    pub target_vault_id: Option<&'a str>,
}

/// For each incoming item, whether the vault already holds the same item (an item with the
/// same identity). This is what a preview shows as "duplicate" before the user picks a
/// policy; the commit itself decides again on live state, by the same rule.
///
/// Without a `choice` identical items count wherever they are stored. With one, they count
/// only in the vault the incoming item would land in, which is what the commit does.
pub fn duplicate_flags(
    existing: &[LoginItem],
    items: &[MigratedVaultItem],
    choice: Option<&VaultChoice<'_>>,
) -> Vec<bool> {
    let existing_keys: BTreeSet<MigrationDedupKey> = existing
        .iter()
        .filter(|ex| !ex.in_conflict)
        .map(|ex| key_of_stored(ex, if choice.is_some() { &ex.vault_id } else { "" }))
        .collect();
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
    items
        .iter()
        .map(|it| match choice {
            None => existing_keys.contains(&key_of_incoming(it, "")),
            // No vault to land in yet (it would be created): nothing there to duplicate.
            Some(c) => picked_or_default
                .and_then(|pd| landing_vault(c.vault_mode, &it.source_vault, pd, &vault_id_by_lower_name))
                .is_some_and(|vid| existing_keys.contains(&key_of_incoming(it, vid))),
        })
        .collect()
}
