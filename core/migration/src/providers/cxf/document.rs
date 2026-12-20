//! CXF v1 document-level import: accounts, collections, vault naming, and the cross-item
//! checks for conflicting keys and the expansion budget.

use crate::MAX_MIGRATION_ITEMS;
use crate::providers::InputIssue;
use crate::MigrationError;
use crate::MigrationPreview;
use crate::MigrationSourceId;
use crate::MigrationSummary;
use crate::json::JsonValue;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use super::credentials::{ItemDraft, observe_passkey_slots};
use super::fields::malformed_text_member;
use super::export::KEYFOLD_EXPORTER_RP;
use super::item::convert_cxf_item;
use super::schema::audit_cxf_structure;
use super::limits::{charge_cxf_metadata_budget, push_bounded_warning, truncate_warn_label};

type PasskeyId = (String, String);

/// Compare only key digests across source items. A metadata refusal must not turn two
/// different private keys into one apparently valid key. No usernames or fields are shared.
#[derive(Default)]
pub(super) struct BatchPasskeys {
    first: BTreeMap<PasskeyId, [u8; 32]>,
    conflicts: BTreeSet<PasskeyId>,
}

impl BatchPasskeys {
    pub(super) fn observe(&mut self, id: PasskeyId, mut digests: impl Iterator<Item = [u8; 32]>) {
        let Some(first) = digests.next() else { return };
        // The per-item index already groups distinct key digests by credential identity.
        if *self.first.entry(id.clone()).or_insert(first) != first || digests.next().is_some() {
            self.conflicts.insert(id);
        }
    }

    fn observe_skipped_credentials(
        &mut self, credentials: &JsonValue, issue: InputIssue, title: &str, warnings: &mut Vec<String>,
    ) {
        if !super::audit::is_empty_json_value(credentials) {
            super::limits::note_rejected_credential(warnings, issue, title);
        }
        let mut draft = ItemDraft::default();
        observe_passkey_slots(&mut draft, credentials, None, "item", warnings);
        for (id, keys) in draft.passkey_index {
            self.observe(id, keys.into_keys());
        }
    }

    /// Skipping a malformed container discards its items, not verified
    /// evidence about conflicting keys. Follow only item/credential slots,
    /// never bring names or other fields into a different source item.
    fn observe_skipped_items(&mut self, raw: &JsonValue, warnings: &mut Vec<String>) {
        if let Some(entries) = raw.as_array() {
            for entry in entries {
                self.observe_skipped_items(entry, warnings);
            }
            return;
        }
        if let Some(credentials) = raw.get("credentials") {
            self.observe_skipped_credentials(credentials, InputIssue::MalformedItems, raw.get_str("title").unwrap_or_default().trim(), warnings);
        }
        if let Some(items) = raw.get("items") {
            self.observe_skipped_items(items, warnings);
        }
        if let Some(accounts) = raw.get("accounts") {
            self.observe_skipped_items(accounts, warnings);
        }
    }

    fn apply(self, items: &mut [crate::MigratedVaultItem], warnings: &mut Vec<String>) {
        if self.conflicts.is_empty() {
            return;
        }
        for (rp, _) in &self.conflicts {
            InputIssue::PasskeyConflict.warn(rp, warnings);
            push_bounded_warning(warnings, format!(
                "dropped_credential:{}:conflicting_passkey_private_key", truncate_warn_label(rp)
            ));
        }
        for item in items {
            let accepted = item.passkeys.iter().map(|pk| (&pk.rp_id, &pk.credential_id));
            let rejected = item.rejected_passkey_checks.iter().map(|pk| (&pk.rp_id, &pk.credential_id));
            item.has_passkey_conflict |= accepted.chain(rejected).any(|(rp, id)|
                self.conflicts.contains(&(rp.clone(), id.clone()))
            );
            item.has_damaged_credentials |= item.has_passkey_conflict;
        }
    }
}

/// Follow the existing priority order for source names. Remember an invalid
/// member only when it was actually consulted to select the fallback name.
fn source_name<'a>(raw: &'a JsonValue, keys: &[&str]) -> (Option<&'a str>, bool) {
    let mut damaged = false;
    for key in keys {
        match raw.get(key) {
            None | Some(JsonValue::Null) => {}
            Some(JsonValue::String(s)) => return (Some(s.trim()), damaged),
            _ => damaged = true,
        }
    }
    (None, damaged)
}

#[derive(Clone, Copy, Default)]
struct CollectionDamage {
    binding: bool,
    title: bool,
    path: bool,
}

struct CollectionMeta {
    acc_idx: usize,
    id: String,
    title: String,
    path: String,
    subtitle: String,
    damage: CollectionDamage,
}

/// Index the existing targets before following links, including forward
/// references. A malformed link may identify more than one possible target.
/// Only the affected targets are marked incomplete. Borrow the IDs and store
/// damage once per item, regardless of the number of broken references.
#[derive(Default)]
struct CollectionTargets<'a> {
    accounts: BTreeMap<&'a str, AccountTarget>,
    local: BTreeMap<(usize, &'a str), ItemTarget>,
    named: BTreeMap<&'a str, BTreeMap<&'a str, bool>>,
}

#[derive(Clone, Copy)]
enum AccountTarget {
    Unique(usize),
    Duplicate,
    Malformed,
}

#[derive(Default)]
struct ItemTarget {
    bindable: bool,
    ambiguous: bool,
    damaged: bool,
}

// A misplaced array at a record boundary can wrap accounts or items.
// Do not descend into other members such as credential or recovery IDs.
fn visit_records<'a>(record: &'a JsonValue, visit: &mut impl FnMut(&'a JsonValue)) {
    if let Some(entries) = record.as_array() {
        for entry in entries {
            visit_records(entry, visit);
        }
    } else {
        visit(record);
    }
}

// Only a scalar id establishes identity. Keep the same candidate strings
// on both sides of a malformed association for damage reporting.
fn target_ids(record: &JsonValue) -> Vec<&str> {
    if record.as_array().is_none() {
        return link_ids(record, &["id"], &mut false);
    }
    let mut ids = Vec::new();
    visit_records(record, &mut |entry| ids.extend(link_ids(entry, &["id"], &mut false)));
    ids
}

impl<'a> CollectionTargets<'a> {
    fn index_account(
        &mut self,
        slot: usize,
        account: &'a JsonValue,
        items: &'a [JsonValue],
        expanded: &mut usize,
        warnings: &mut Vec<String>,
    ) -> Result<(), MigrationError> {
        // Reserve room for additional borrowed IDs and map entries from
        // malformed arrays. Ordinary source IDs use the document item limit.
        const INDEX_ENTRY_BYTES: usize = 64;
        let accounts = target_ids(account);
        let account_target = if account.get_str("id").is_some() {
            AccountTarget::Unique(slot)
        } else {
            charge_cxf_metadata_budget(accounts.len().saturating_mul(INDEX_ENTRY_BYTES), expanded)?;
            AccountTarget::Malformed
        };
        for &id in &accounts {
            self.accounts.entry(id).and_modify(|target| {
                *target = AccountTarget::Duplicate;
                push_bounded_warning(warnings, format!(
                    "dropped_credential:{}:duplicate_account_id_conflict", truncate_warn_label(id)
                ));
            }).or_insert(account_target);
        }

        let mut ids = Vec::new();
        for item in items {
            let valid = item.get_str("id").is_some();
            let candidates = target_ids(item);
            if !valid {
                charge_cxf_metadata_budget(candidates.len().saturating_mul(INDEX_ENTRY_BYTES), expanded)?;
            }
            for id in candidates {
                let target = self.local.entry((slot, id)).or_default();
                if target.bindable || target.ambiguous {
                    push_bounded_warning(warnings, format!(
                        "dropped_credential:{}:duplicate_item_id_conflict", truncate_warn_label(id)
                    ));
                }
                target.ambiguous |= target.bindable || !valid;
                target.bindable |= valid;
                ids.push(id);
            }
        }
        // Only malformed account IDs can have multiple names. Bound the
        // extra index entries and comparisons before expanding any aliases.
        if accounts.len() > 1 {
            let bytes = ids.iter().fold(0usize, |n, id| n.saturating_add(id.len() + INDEX_ENTRY_BYTES));
            charge_cxf_metadata_budget(bytes.saturating_mul(accounts.len() - 1), expanded)?;
        }
        for account in accounts {
            let named = self.named.entry(account).or_default();
            named.extend(ids.iter().map(|&id| (id, false)));
        }
        Ok(())
    }

    fn can_bind(&self, slot: usize, id: &str) -> bool {
        self.local.get(&(slot, id)).is_some_and(|t| t.bindable)
    }

    /// A non-binding subtree needs only its references. No collection titles,
    /// identities, paths or metadata are produced. The input JSON parser already
    /// bounds nesting, including singleton containers in malformed documents.
    fn mark_unbound(&mut self, current: usize, collections: &'a [JsonValue]) {
        for col in collections {
            if let Some(nested) = col.as_array() {
                self.mark_unbound(current, nested);
                continue;
            }
            let (entries, _) = collection_entries(col.get("items"));
            self.mark_unbound_links(current, entries);
            for key in ["subCollections", "subcollections"] {
                let (children, _) = collection_entries(col.get(key));
                if !children.is_empty() {
                    self.mark_unbound(current, children);
                }
            }
        }
    }

    // Only follow the item-reference grammar here. An extra array never
    // establishes a binding, even if all of its leaves are well-formed.
    fn mark_unbound_links(&mut self, current: usize, entries: &'a [JsonValue]) {
        for entry in entries {
            if let Some(nested) = entry.as_array() {
                self.mark_unbound_links(current, nested);
            } else {
                let (ids, accounts, _) = collection_reference(entry);
                self.mark(current, &accounts, &ids);
            }
        }
    }

    fn mark(&mut self, current: usize, accounts: &[&str], items: &[&'a str]) {
        if accounts.is_empty() {
            for &id in items {
                if let Some(target) = self.local.get_mut(&(current, id)) {
                    target.damaged = true;
                }
            }
        } else {
            for &account in accounts {
                if let Some(targets) = self.named.get_mut(account) {
                    // Both lists may be malformed arrays. Visit at most the
                    // smaller set for each account instead of forming all pairs.
                    if targets.len() < items.len() {
                        for (id, damaged) in targets {
                            *damaged |= items.binary_search(id).is_ok();
                        }
                    } else {
                        for &id in items {
                            if let Some(damaged) = targets.get_mut(id) {
                                *damaged = true;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Null aliases are absent. Keep all readable IDs even when another alias
/// conflicts, so a discarded association still protects the affected items.
fn link_ids<'a>(entry: &'a JsonValue, aliases: &[&str], malformed: &mut bool) -> Vec<&'a str> {
    fn collect<'a>(value: &'a JsonValue, ids: &mut Vec<&'a str>, malformed: &mut bool) {
        match value {
            JsonValue::Null => {}
            JsonValue::String(s) if !s.trim().is_empty() => ids.push(s.trim()),
            JsonValue::Array(values) => {
                *malformed = true;
                for child in values {
                    collect(child, ids, malformed);
                }
            }
            _ => *malformed = true,
        }
    }
    let mut ids = Vec::new();
    for value in aliases.iter().filter_map(|key| entry.get(key)) {
        collect(value, &mut ids, malformed);
    }
    ids.sort_unstable();
    ids.dedup();
    *malformed |= ids.len() > 1;
    ids
}

fn collection_reference(entry: &JsonValue) -> (Vec<&str>, Vec<&str>, bool) {
    let mut malformed = false;
    let ids = match entry.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => vec![id],
        None => link_ids(entry, &["item", "itemId", "itemID", "id"], &mut malformed),
    };
    let accounts = link_ids(entry, &["account", "accountId", "accountID"], &mut malformed);
    (ids, accounts, malformed)
}

pub fn parse_cxf_json(
    root: &JsonValue,
    provider_id: MigrationSourceId,
) -> Result<MigrationPreview, MigrationError> {
    let accounts = root
        .get("accounts")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| MigrationError::MalformedJson("cxf_missing_accounts".to_string()))?;

    let (exporter, bad_exporter) = source_name(root, &["exporterDisplayName", "exporterRpId", "exporter"]);
    let exporter_label = exporter.unwrap_or("CXF");
    let keyfold_export = root.get_str("exporterRpId")
        .or_else(|| root.get_str("exporterRelyingPartyIdentifier")) == Some(KEYFOLD_EXPORTER_RP);

    let mut items = Vec::new();
    let mut batch_passkeys = BatchPasskeys::default();
    let mut skipped = 0usize;
    let mut warnings = Vec::new();
    // Collect conflict evidence from any stray top-level credential/item containers (`F1154`).
    if let Some(extra_creds) = root.get("credentials") {
        batch_passkeys.observe_skipped_credentials(extra_creds, InputIssue::DocumentCredentials, "", &mut warnings);
    }
    if let Some(extra_items) = root.get("items") {
        batch_passkeys.observe_skipped_items(extra_items, &mut warnings);
    }

    const MAX_COLLECTION_LINKS: usize = MAX_MIGRATION_ITEMS * 8;
    // Pass 1 (`F431`/`F582`/`F584`/`F597`/`F598`): Index all `(acc_idx, itemId)` pairs using
    // compact `usize` account indices (ZERO cloning of arbitrarily large account IDs!) and enforce
    // `MAX_MIGRATION_ITEMS` up front so pathological inputs cannot amplify memory before Pass 2.
    let mut targets = CollectionTargets::default();
    let mut account_defaults = Vec::with_capacity(accounts.len());
    let mut item_to_collection: BTreeMap<(usize, &str), usize> = BTreeMap::new();
    let mut collection_links: BTreeSet<(usize, usize, String)> = BTreeSet::new();
    let mut collection_links_capped = false;
    let mut collection_meta: Vec<CollectionMeta> = Vec::new();
    let mut total_pass1_items: usize = 0;
    let mut expanded_metadata_bytes: usize = 0;
    for (acc_idx, acc) in accounts.iter().enumerate() {
        let raw_items = acc.get("items").and_then(JsonValue::as_array).unwrap_or_default();
        total_pass1_items += raw_items.len();
        if total_pass1_items > MAX_MIGRATION_ITEMS {
            return Err(MigrationError::TooManyItems);
        }
        targets.index_account(acc_idx, acc, raw_items, &mut expanded_metadata_bytes, &mut warnings)?;
        let (account_name, bad_account) = source_name(acc, &["fullName", "userName", "username", "email"]);
        let name = account_name.filter(|s| !s.is_empty());
        let damaged_default = bad_account || (name.is_none() && bad_exporter);
        if damaged_default {
            push_bounded_warning(&mut warnings, format!("unsupported_credential_skipped:acc_{acc_idx}:malformed_vault_name"));
        }
        let default_vault_name = name.unwrap_or(if exporter_label.is_empty() { "Imported" } else { exporter_label }).to_string();
        charge_cxf_metadata_budget(default_vault_name.len(), &mut expanded_metadata_bytes)?;
        account_defaults.push((default_vault_name, damaged_default));
    }
    for (acc_idx, acc) in accounts.iter().enumerate() {
        if acc.as_array().is_some() {
            // The skipped account owns no bindable slots, but its explicit
            // cross-account references can still identify a real target.
            visit_records(acc, &mut |entry| {
                let (collections, _) = collection_entries(entry.get("collections"));
                targets.mark_unbound(acc_idx, collections);
            });
            continue;
        }
        let (collections, binding) = collection_entries(acc.get("collections"));
        if binding {
            push_bounded_warning(
                &mut warnings,
                format!("unsupported_credential_skipped:acc_{acc_idx}:malformed_collections"),
            );
        }
        collect_cxf_collection_items(
            collections,
            acc_idx,
            "",
            "",
            "",
            "",
            CollectionDamage { binding, ..CollectionDamage::default() },
            &mut targets,
            &mut item_to_collection,
            &mut collection_links,
            &mut collection_links_capped,
            MAX_COLLECTION_LINKS,
            &mut collection_meta,
            &mut expanded_metadata_bytes,
            &mut warnings,
        )?;
    }
    // Preserve distinct CXF collection AND uncollected-account identities when two different
    // vaults share the same Unicode NFC case-folded display title (`F474`/`F485`/`F486`/`F487`):
    let norm_vault_key = |s: &str| keyfold_crypto::normalize_nfc_lowercase(s.trim());
    // Deduplicate by metadata index first: one identity is cloned per collection, not per item
    // reference (a long collection id referenced by thousands of items must not be copied each time).
    let active_meta_indexes: BTreeSet<usize> = item_to_collection
        .iter()
        .filter(|(k, _)| targets.can_bind(k.0, k.1))
        .map(|(_, &meta_idx)| meta_idx)
        .collect();
    let active_col_identities: BTreeSet<String> = active_meta_indexes
        .iter()
        .filter_map(|&meta_idx| collection_meta.get(meta_idx).map(|m| m.id.clone()))
        .collect();
    let mut active_uncollected_accounts: BTreeSet<usize> = BTreeSet::new();
    for (acc_idx, acc) in accounts.iter().enumerate() {
        if let Some(raw_items) = acc.get("items").and_then(JsonValue::as_array) {
            for raw in raw_items {
                let item_id = raw.get_str("id").unwrap_or("").trim();
                if !item_to_collection.contains_key(&(acc_idx, item_id)) {
                    active_uncollected_accounts.insert(acc_idx);
                    break;
                }
            }
        }
    }
    struct VaultDisambigEntry {
        acc_idx: usize,
        id: String,
        eff_title: String,
        title_path: String,
        subtitle: String,
        is_active: bool,
    }
    let mut title_low_to_vaults: BTreeMap<String, Vec<VaultDisambigEntry>> = BTreeMap::new();
    let mut seen_vault_entity_meta: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut reported_dup_col_conflicts: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut conflicting_names = BTreeSet::new();
    for CollectionMeta { acc_idx, id: col_id, title: eff_title, path: title_path, subtitle, .. } in &collection_meta {
        if let Some((prev_title, prev_subtitle)) = seen_vault_entity_meta.get(col_id) {
            if prev_title != eff_title {
                conflicting_names.insert(col_id.as_str());
            }
            // Detect conflicting metadata on duplicate collection IDs (`F521`) instead of silently
            // dropping the second title/subtitle while allowing auto-shred to proceed.
            if (prev_title != eff_title || prev_subtitle != subtitle)
                && reported_dup_col_conflicts.insert((
                    col_id.clone(),
                    eff_title.clone(),
                    subtitle.clone(),
                ))
            {
                push_bounded_warning(
                    &mut warnings,
                    format!(
                        "dropped_credential:{}:duplicate_collection_id_conflict",
                        truncate_warn_label(eff_title)
                    ),
                );
            }
            continue;
        }
        seen_vault_entity_meta.insert(col_id.clone(), (eff_title.clone(), subtitle.clone()));
        let is_active = active_col_identities.contains(col_id);
        title_low_to_vaults
            .entry(norm_vault_key(eff_title))
            .or_default()
            .push(VaultDisambigEntry {
                acc_idx: *acc_idx,
                id: col_id.clone(),
                eff_title: eff_title.clone(),
                title_path: title_path.clone(),
                subtitle: subtitle.clone(),
                is_active,
            });
    }
    for &acc_idx in &active_uncollected_accounts {
        let default_name = account_defaults
            .get(acc_idx)
            .map(|(name, _)| name.clone())
            .unwrap_or_else(|| "Imported".to_string());
        let entity_id = format!("acc:{acc_idx:08}");
        if !seen_vault_entity_meta.contains_key(&entity_id) {
            seen_vault_entity_meta.insert(entity_id.clone(), (default_name.clone(), String::new()));
            title_low_to_vaults
                .entry(norm_vault_key(&default_name))
                .or_default()
                .push(VaultDisambigEntry {
                    acc_idx,
                    id: entity_id,
                    eff_title: default_name.clone(),
                    title_path: default_name,
                    subtitle: String::new(),
                    is_active: true,
                });
        }
    }
    // Precompute a compact dense rank per account once (`F1226`) so sorting large sets of
    // same-named collections compares integer ranks in O(1) without repeatedly trimming
    // arbitrarily long account IDs or querying `targets.accounts`.
    let account_rank: Vec<usize> = {
        let mut keyed: Vec<((u8, &str, usize), usize)> = accounts
            .iter()
            .enumerate()
            .map(|(acc_idx, acc)| {
                let key = if let Some(id) = acc.get_str("id").map(str::trim).filter(|s| !s.is_empty())
                    && matches!(targets.accounts.get(id), Some(AccountTarget::Unique(slot)) if *slot == acc_idx)
                {
                    (0, id, 0)
                } else {
                    (1, "", acc_idx)
                };
                (key, acc_idx)
            })
            .collect();
        keyed.sort_unstable_by_key(|(ka, _)| *ka);
        let mut rank = vec![0usize; accounts.len()];
        for (pos, (_, acc_idx)) in keyed.into_iter().enumerate() {
            if let Some(slot) = rank.get_mut(acc_idx) {
                *slot = pos;
            }
        }
        rank
    };
    let mut used_vault_names_low: BTreeSet<String> = title_low_to_vaults.keys().cloned().collect();
    let mut next_suffix_by_base: BTreeMap<String, usize> = BTreeMap::new();
    let mut col_identity_to_vault_name: BTreeMap<String, String> = BTreeMap::new();
    let mut vault_notes: BTreeMap<String, String> = BTreeMap::new();
    for cols in title_low_to_vaults.values_mut() {
        // Canonical deterministic ordering by precomputed unique account rank + relative
        // collection path (`F485`/`F1216`/`F1226`) so swapping account order never swaps
        // same-named vaults (`Work` vs `Work (2)`).
        cols.sort_by(|a, b| {
            let rel_a = a.id.split_once('/').map_or("", |(_, rest)| rest);
            let rel_b = b.id.split_once('/').map_or("", |(_, rest)| rest);
            let rank_a = account_rank.get(a.acc_idx).copied().unwrap_or(usize::MAX);
            let rank_b = account_rank.get(b.acc_idx).copied().unwrap_or(usize::MAX);
            rank_a
                .cmp(&rank_b)
                .then_with(|| rel_a.cmp(rel_b))
                .then_with(|| a.id.cmp(&b.id))
        });
        if let [single] = cols.as_slice() {
            col_identity_to_vault_name.insert(single.id.clone(), single.eff_title.clone());
            if single.is_active && !single.subtitle.is_empty() {
                charge_cxf_metadata_budget(
                    single.eff_title.len().saturating_add(single.subtitle.len()),
                    &mut expanded_metadata_bytes,
                )?;
                vault_notes.insert(single.eff_title.clone(), single.subtitle.clone());
            }
            continue;
        }
        let path_lows: BTreeSet<String> = cols.iter().map(|e| norm_vault_key(&e.title_path)).collect();
        let all_paths_distinct_and_free = path_lows.len() == cols.len()
            && cols.iter().all(|e| {
                let tp_norm = norm_vault_key(&e.title_path);
                tp_norm != norm_vault_key(&e.eff_title) && !used_vault_names_low.contains(&tp_norm)
            });
        if all_paths_distinct_and_free {
            for e in cols.iter() {
                used_vault_names_low.insert(norm_vault_key(&e.title_path));
                col_identity_to_vault_name.insert(e.id.clone(), e.title_path.clone());
                if e.is_active && !e.subtitle.is_empty() {
                    charge_cxf_metadata_budget(
                        e.title_path.len().saturating_add(e.subtitle.len()),
                        &mut expanded_metadata_bytes,
                    )?;
                    vault_notes.insert(e.title_path.clone(), e.subtitle.clone());
                }
            }
        } else {
            for (idx, e) in cols.iter().enumerate() {
                let eff_norm = norm_vault_key(&e.eff_title);
                let tp_norm = norm_vault_key(&e.title_path);
                let assigned = if idx == 0 {
                    e.eff_title.clone()
                } else if tp_norm != eff_norm && used_vault_names_low.insert(tp_norm) {
                    e.title_path.clone()
                } else {
                    let next_n = next_suffix_by_base.entry(eff_norm).or_insert(2);
                    loop {
                        let n = *next_n;
                        *next_n += 1;
                        let cand = format!("{} ({n})", e.eff_title);
                        if used_vault_names_low.insert(norm_vault_key(&cand)) {
                            break cand;
                        }
                    }
                };
                col_identity_to_vault_name.insert(e.id.clone(), assigned.clone());
                if e.is_active && !e.subtitle.is_empty() {
                    charge_cxf_metadata_budget(
                        assigned.len().saturating_add(e.subtitle.len()),
                        &mut expanded_metadata_bytes,
                    )?;
                    vault_notes.insert(assigned, e.subtitle.clone());
                }
            }
        }
    }
    // Map each distinct `col_identity` to a compact integer group ID ONCE (`F895`) so the
    // `collection_links` multiple-membership check compares `usize` in O(1) instead of
    // re-comparing arbitrarily long collection IDs per link, preserving duplicate-ID semantics.
    let mut col_identity_group_id: BTreeMap<&str, usize> = BTreeMap::new();
    let mut meta_identity_group: Vec<usize> = Vec::with_capacity(collection_meta.len());
    for CollectionMeta { id: col_id, .. } in &collection_meta {
        let next_id = col_identity_group_id.len();
        let gid = *col_identity_group_id.entry(col_id.as_str()).or_insert(next_id);
        meta_identity_group.push(gid);
    }
    let mut reported_unresolved_links: BTreeSet<(usize, usize, String)> = BTreeSet::new();
    let mut reported_multi_collections: BTreeSet<(usize, usize, String)> = BTreeSet::new();
    for (meta_idx, target_acc_idx, target_item) in collection_links {
        let Some(CollectionMeta { title: col_title, .. }) = collection_meta.get(meta_idx) else {
            continue;
        };
        let key = (target_acc_idx, target_item.as_str());
        if !targets.can_bind(key.0, key.1) {
            if reported_unresolved_links.insert((meta_idx, target_acc_idx, target_item)) {
                InputIssue::UnresolvedCollection.warn(col_title, &mut warnings);
            }
        } else if let Some(&primary_meta_idx) = item_to_collection.get(&key)
            && meta_identity_group
                .get(primary_meta_idx)
                .zip(meta_identity_group.get(meta_idx))
                .is_some_and(|(primary_gid, cur_gid)| primary_gid != cur_gid)
            && reported_multi_collections.insert((meta_idx, target_acc_idx, target_item))
        {
            InputIssue::MultipleCollections.warn(col_title, &mut warnings);
        }
    }

    // Resolve each collection's disambiguated vault name ONCE by `meta_idx` (`F884`) so the
    // per-item loop indexes in O(1) without repeated full-length `col_id` BTreeMap comparisons.
    let resolved_vault_name_by_meta: Vec<(&str, bool)> = collection_meta
        .iter()
        .map(|meta| {
            let name = col_identity_to_vault_name.get(&meta.id).map_or(meta.title.as_str(), String::as_str);
            let damaged = meta.damage.title || conflicting_names.contains(meta.id.as_str())
                || (meta.damage.path && name != meta.title && name == meta.path);
            (name, damaged)
        })
        .collect();

    for (acc_idx, (acc, (name, damaged_default))) in accounts.iter().zip(&account_defaults).enumerate() {
        let named: Vec<_> = target_ids(acc).into_iter().filter_map(|id| targets.named.get(id)).collect();
        let default_vault_name = col_identity_to_vault_name
            .get(&format!("acc:{acc_idx:08}"))
            .unwrap_or(name);

        let Some(raw_items) = acc.get("items").and_then(JsonValue::as_array) else {
            batch_passkeys.observe_skipped_items(acc, &mut warnings);
            push_bounded_warning(
                &mut warnings,
                format!(
                    "unsupported_credential_skipped:{}:malformed_account_items",
                    truncate_warn_label(default_vault_name)
                ),
            );
            continue;
        };
        // Even when `items` is a valid array, inspect any misplaced sibling `credentials` or
        // nested `accounts` on the account object strictly for batch passkey conflict evidence (`F1154`).
        if let Some(extra_creds) = acc.get("credentials") {
            batch_passkeys.observe_skipped_credentials(extra_creds, InputIssue::AccountCredentials, default_vault_name, &mut warnings);
        }
        if let Some(extra_accounts) = acc.get("accounts") {
            batch_passkeys.observe_skipped_items(extra_accounts, &mut warnings);
        }

        for raw in raw_items {
            if raw.as_array().is_some() {
                batch_passkeys.observe_skipped_items(raw, &mut warnings);
                push_bounded_warning(&mut warnings, format!(
                    "unsupported_credential_skipped:acc_{acc_idx}:malformed_account_items"
                ));
                skipped += 1;
                continue;
            }
            if let Some(extra_items) = raw.get("items") {
                batch_passkeys.observe_skipped_items(extra_items, &mut warnings);
            }
            if let Some(extra_accounts) = raw.get("accounts") {
                batch_passkeys.observe_skipped_items(extra_accounts, &mut warnings);
            }
            if items.len() >= MAX_MIGRATION_ITEMS {
                return Err(MigrationError::TooManyItems);
            }
            // Malformed or repeated IDs matter only if a link uses them.
            // Never use a candidate from an array to choose the destination.
            let binding = raw.get_str("id").and_then(|id| item_to_collection.get(&(acc_idx, id.trim())));
            let damaged_link = target_ids(raw).into_iter().any(|id| {
                let key = (acc_idx, id);
                named.iter().any(|index| index.get(id) == Some(&true))
                    || targets.local.get(&key).is_some_and(|t|
                        t.damaged || (t.ambiguous && item_to_collection.contains_key(&key)))
            });
            let (vault_name, damaged_vault) = binding
                .and_then(|&meta_idx| resolved_vault_name_by_meta.get(meta_idx).copied())
                .unwrap_or((default_vault_name.as_str(), *damaged_default));

            let converted = convert_cxf_item(
                raw,
                vault_name,
                keyfold_export,
                items.len(),
                &mut batch_passkeys,
                &mut expanded_metadata_bytes,
                &mut warnings,
            )?;
            if converted.is_empty() {
                skipped += 1;
                let title = raw.get_str("title").unwrap_or_default().trim();
                InputIssue::EmptyItem.warn(title, &mut warnings);
            } else {
                for mut c in converted {
                    c.has_damaged_credentials |= damaged_vault || damaged_link;
                    if items.len() >= MAX_MIGRATION_ITEMS {
                        return Err(MigrationError::TooManyItems);
                    }
                    items.push(c);
                }
            }
        }
    }

    batch_passkeys.apply(&mut items, &mut warnings);

    let mut summary = MigrationSummary::for_import(&mut items, skipped, warnings);
    summary.vault_notes = vault_notes;
    // The strict structure report is a preview diagnostic, independent of lenient conversion.
    let structure = audit_cxf_structure(root);
    summary.source_strictly_recognized = structure.is_strict();
    summary.unrecognized_source_members = structure.unrecognized;
    Ok(MigrationPreview {
        provider_id,
        detected_format: "fido_cxf_v1".to_string(),
        summary,
        items,
    })
}

/// A singleton in place of an array can identify affected items, but
/// neither it nor its children can establish a valid collection binding.
fn collection_entries(value: Option<&JsonValue>) -> (&[JsonValue], bool) {
    match value {
        None | Some(JsonValue::Null) => (&[], false),
        Some(JsonValue::Array(entries)) => (entries, false),
        Some(entry) => (std::slice::from_ref(entry), true),
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_cxf_collection_items<'a>(
    collections: &'a [JsonValue],
    current_acc_idx: usize,
    inherited_title: &str,
    inherited_subtitle: &str,
    parent_title_path: &str,
    parent_path: &str,
    parent_damage: CollectionDamage,
    targets: &mut CollectionTargets<'a>,
    out: &mut BTreeMap<(usize, &'a str), usize>,
    all_links: &mut BTreeSet<(usize, usize, String)>,
    links_capped: &mut bool,
    max_links: usize,
    col_meta: &mut Vec<CollectionMeta>,
    expanded_metadata_bytes: &mut usize,
    warnings: &mut Vec<String>,
) -> Result<(), MigrationError> {
    if parent_damage.binding {
        targets.mark_unbound(current_acc_idx, collections);
        return Ok(());
    }
    for (col_idx, col) in collections.iter().enumerate() {
        if let Some(nested) = col.as_array() {
            targets.mark_unbound(current_acc_idx, nested);
            push_bounded_warning(
                warnings,
                format!("unsupported_credential_skipped:acc_{current_acc_idx}:malformed_collections"),
            );
            continue;
        }
        let own_title = col.get_str("title").unwrap_or("").trim();
        let own_subtitle = col.get_str("subtitle").unwrap_or("").trim();
        let own_id = col.get_str("id").unwrap_or("").trim();
        let has_malformed_title = malformed_text_member(col, "title");
        let damage = CollectionDamage {
            binding: false,
            title: has_malformed_title || (own_title.is_empty() && parent_damage.title),
            path: has_malformed_title || parent_damage.path,
        };
        let has_malformed_subtitle = malformed_text_member(col, "subtitle");
        let has_direct_items = col
            .get("items")
            .and_then(JsonValue::as_array)
            .is_some_and(|arr| !arr.is_empty());
        let effective_title = if !own_title.is_empty() {
            own_title
        } else if !inherited_title.is_empty() {
            inherited_title
        } else if has_direct_items || !own_subtitle.is_empty() {
            "Untitled"
        } else {
            ""
        };
        let effective_subtitle = if !own_subtitle.is_empty() {
            own_subtitle
        } else if own_title.is_empty() {
            inherited_subtitle
        } else {
            ""
        };
        // Charge inherited display text before copying it for each child.
        let title_bytes = if parent_title_path.is_empty() {
            effective_title.len()
        } else if own_title.is_empty() {
            parent_title_path.len()
        } else {
            parent_title_path.len().saturating_add(3).saturating_add(own_title.len())
        };
        charge_cxf_metadata_budget(title_bytes, expanded_metadata_bytes)?;
        let title_path = if parent_title_path.is_empty() {
            effective_title.to_string()
        } else if !own_title.is_empty() {
            format!("{parent_title_path} / {own_title}")
        } else {
            parent_title_path.to_string()
        };
        // Percent-encode `%` and `/` inside collection IDs so a top-level ID like `a/id:b`
        // can never collide with nested collection `a` -> child `b` (`F1228`), while genuine
        // duplicate IDs at the same level still map to identical `col_identity`.
        let segment = if !own_id.is_empty() {
            let extra_esc = own_id
                .bytes()
                .filter(|&b| b == b'%' || b == b'/')
                .count()
                .saturating_mul(2);
            charge_cxf_metadata_budget(extra_esc, expanded_metadata_bytes)?;
            let mut seg = String::with_capacity(3 + own_id.len() + extra_esc);
            seg.push_str("id:");
            for ch in own_id.chars() {
                match ch {
                    '%' => seg.push_str("%25"),
                    '/' => seg.push_str("%2F"),
                    _ => seg.push(ch),
                }
            }
            seg
        } else {
            format!("idx:{col_idx}")
        };
        // The path of a collection repeats the path of its parent, for every collection
        // under that parent and whether or not it has a title: charged before it is built.
        charge_cxf_metadata_budget(
            parent_path.len().max("acc:00000000".len()).saturating_add(1).saturating_add(segment.len()),
            expanded_metadata_bytes,
        )?;
        let col_identity = if parent_path.is_empty() {
            format!("acc:{current_acc_idx:08}/{segment}")
        } else {
            format!("{parent_path}/{segment}")
        };
        let col_meta_idx = if !effective_title.is_empty() {
            charge_cxf_metadata_budget(
                col_identity
                    .len()
                    .saturating_add(effective_title.len())
                    .saturating_add(effective_subtitle.len()),
                expanded_metadata_bytes,
            )?;
            let idx = col_meta.len();
            col_meta.push(CollectionMeta {
                acc_idx: current_acc_idx,
                id: col_identity.clone(),
                title: effective_title.to_string(),
                path: title_path.clone(),
                subtitle: effective_subtitle.to_string(),
                damage,
            });
            Some(idx)
        } else {
            None
        };
        let col_label = truncate_warn_label(if !effective_title.is_empty() {
            effective_title
        } else if !own_id.is_empty() {
            own_id
        } else {
            "collection"
        });
        if has_malformed_title {
            push_bounded_warning(
                warnings,
                format!("unsupported_credential_skipped:{col_label}:malformed_collection_title"),
            );
        }
        if has_malformed_subtitle {
            push_bounded_warning(
                warnings,
                format!("unsupported_credential_skipped:{col_label}:malformed_collection_subtitle"),
            );
        }
        let (entries, malformed_container) = collection_entries(col.get("items"));
        let mut unbound = malformed_container;
        if malformed_container {
            push_bounded_warning(
                warnings,
                format!("unsupported_credential_skipped:{col_label}:malformed_collection_items"),
            );
        }
        for entry in entries {
            if let Some(nested) = entry.as_array() {
                targets.mark_unbound_links(current_acc_idx, nested);
                unbound = true;
                push_bounded_warning(
                    warnings,
                    format!("unsupported_credential_skipped:{col_label}:malformed_collection_item"),
                );
                continue;
            }
            let (ids, accounts, malformed) = collection_reference(entry);
            let (Some(meta_idx), [id], false) = (col_meta_idx, ids.as_slice(), malformed || malformed_container) else {
                targets.mark(current_acc_idx, &accounts, &ids);
                unbound = true;
                if !malformed_container {
                    push_bounded_warning(
                        warnings,
                        format!("unsupported_credential_skipped:{col_label}:malformed_collection_item"),
                    );
                }
                continue;
            };
            let target = match accounts.first() {
                None => current_acc_idx,
                Some(account) => match targets.accounts.get(*account).copied() {
                    Some(AccountTarget::Unique(slot)) => slot,
                    ambiguous_or_missing => {
                        targets.mark(current_acc_idx, &accounts, &ids);
                        unbound = true;
                        let reason = match ambiguous_or_missing {
                            Some(AccountTarget::Duplicate) => "ambiguous_duplicate_account_ref",
                            Some(AccountTarget::Malformed) => "malformed_collection_account",
                            _ => continue,
                        };
                        push_bounded_warning(warnings, format!("unsupported_credential_skipped:{col_label}:{reason}"));
                        continue;
                    }
                },
            };
            let key = (target, *id);
            if all_links.len() < max_links {
                all_links.insert((meta_idx, target, id.to_string()));
                out.entry(key).or_insert(meta_idx);
            } else {
                if !out.contains_key(&key) {
                    unbound = true;
                    targets.mark(current_acc_idx, &accounts, &ids);
                }
                if !*links_capped {
                    *links_capped = true;
                    push_bounded_warning(warnings, format!("unsupported_credential_skipped:{col_label}:too_many_collection_links"));
                }
            }
        }
        if unbound {
            InputIssue::UnresolvedCollection.warn(&col_label, warnings);
        }
        // Only the preferred spelling binds items. Still inspect the other
        // branch for recognizable targets before discarding its associations.
        let standard = col.get("subCollections");
        for (branch, shadowed) in [
            (standard, false),
            (col.get("subcollections"), standard.is_some()),
        ] {
            let (subs, malformed_subs) = collection_entries(branch);
            if subs.is_empty() {
                continue;
            }
            let invalid = malformed_subs || shadowed;
            if invalid {
                push_bounded_warning(
                    warnings,
                    format!("unsupported_credential_skipped:{col_label}:malformed_subcollections"),
                );
            }
            collect_cxf_collection_items(
                subs,
                current_acc_idx,
                effective_title,
                effective_subtitle,
                &title_path,
                &col_identity,
                CollectionDamage { binding: invalid, ..damage },
                targets,
                out,
                all_links,
                links_capped,
                max_links,
                col_meta,
                expanded_metadata_bytes,
                warnings,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod collection_tests {
    use super::*;

    #[test]
    fn array_target_aliases_are_budgeted_before_cross_indexing() {
        let ids = (0..1024).map(|id| format!(r#""{id}""#)).collect::<Vec<_>>().join(",");
        let doc = format!(r#"{{"id":[{ids}],"items":[{{"id":[{ids}]}}]}}"#);
        let source = crate::json::parse_json(&doc).unwrap();
        let items = source.get("items").unwrap().as_array().unwrap();
        let mut targets = CollectionTargets::default();
        assert!(matches!(targets.index_account(0, &source, items, &mut 0, &mut Vec::new()),
            Err(MigrationError::InputTooLarge)));
        assert!(targets.named.is_empty());
    }

    #[test]
    fn discarded_collections_do_not_expand_parent_names_or_paths() {
        // Copying this title onto each child would exceed the 32 MiB budget.
        let title = "x".repeat(64 * 1024);
        let children = vec![r#"{"items":["x"]}"#; 550].join(",");
        let doc = format!(r#"[{{"title":"{title}","subCollections":[{children}]}}]"#);
        let source = crate::json::parse_json(&doc).unwrap();
        let mut targets = CollectionTargets::default();
        targets.local.entry((0, "x")).or_default().bindable = true;
        let mut expanded = 0;
        let mut meta = Vec::new();
        collect_cxf_collection_items(
            source.as_array().unwrap(), 0, "", "", "", "",
            CollectionDamage { binding: true, ..CollectionDamage::default() },
            &mut targets, &mut BTreeMap::new(), &mut BTreeSet::new(), &mut false,
            800, &mut meta, &mut expanded, &mut Vec::new(),
        ).unwrap();
        assert!(targets.local[&(0, "x")].damaged);
        assert!(meta.is_empty());
        assert_eq!(expanded, 0);
    }
}
