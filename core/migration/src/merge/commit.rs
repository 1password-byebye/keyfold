//! The commit: every incoming item is stored as one item of its own.
//!
//! An incoming item is the unit. It is never taken apart, and nothing of it (a passkey, a
//! note, a field, the favorite mark) is ever put on a stored item other than the one that
//! is the same item. So one incoming item leads to exactly one of four outcomes:
//!
//! - no stored item has its identity: it is stored as a new item;
//! - one has, and the policy is `skip`: nothing is written;
//! - one has, and the policy is `overwrite`: it is written over that item;
//! - the policy is `keep_both`: it is stored as a new item whatever the vault holds.
//!
//! Before any of this, an item that brings a passkey the vault already holds under another
//! private key is refused whole. So is every item that brings a passkey the batch itself
//! brings under two private keys, whichever of them comes first.
//!
//! Two things follow from the rule and are meant. A passkey the vault already holds under
//! the same key can end up on a second item, when the item that brings it is not the same
//! item as its holder. And a platform may give a new item the favorite mark its site
//! already has: that is the platform's rule for every save, not something the commit moves.

use std::collections::{BTreeMap, BTreeSet};

use crate::MigratedVaultItem;

use super::dedup::*;
use super::model::*;
use super::passkeys::*;
use super::preview::landing_vault;
use super::store::*;
use super::verify::*;

/// What the user chose for this commit.
#[derive(Clone, Debug)]
pub struct CommitOptions {
    /// `skip`, `overwrite` or `keep_both`.
    pub dedup_policy: String,
    /// `preserve` keeps the source vaults; `single` puts everything into `target_vault_id`.
    pub vault_mode: String,
    /// The vault the user picked. In `preserve` mode it receives the items that name no source
    /// vault. When it is absent or no longer exists, the default vault is used instead.
    pub target_vault_id: Option<String>,
    /// Source vault name -> its description, written onto vaults the commit creates.
    pub vault_notes: BTreeMap<String, String>,
    /// Name of the default vault to create when the identity has none.
    pub default_vault_name: String,
    /// Label of the field that holds an item's own one-time code.
    pub otp_field_label: String,
    /// Name for an item whose source gave it neither a title nor an address. Empty leaves
    /// such a title blank, and the vault then decides whether it accepts the item.
    pub default_item_title: String,
}

/// What a commit did, including one that had to stop early.
#[derive(Clone, Debug)]
pub struct CommitOutcome {
    /// Counts and per-item errors for everything done before the commit ended. After an
    /// abort, the items it never reached are already included in `failed_count`.
    pub report: MigrationCommitReport,
    /// Incoming items that were fully handled. Equal to the batch size unless `aborted`.
    pub processed_items: usize,
    /// Set when the session ended (lock, identity switch, cancel) or the vault could not be
    /// read: nothing after `processed_items` was written, and nothing was shredded.
    pub aborted: Option<StoreError>,
}

/// Commits `items` into the vault behind `store` and reports what happened. Per-item
/// failures are in the report; only losing the session or the vault aborts the batch.
pub fn commit_migration(
    store: &mut dyn MergeStore,
    items: &[MigratedVaultItem],
    opts: &CommitOptions,
) -> CommitOutcome {
    let titled = with_fallback_titles(items, &opts.default_item_title);
    let items = titled.as_deref().unwrap_or(items);
    let mut report = MigrationCommitReport::default();
    let mut processed_items = 0usize;
    let aborted = commit_into(store, items, opts, &mut report, &mut processed_items).err();
    if aborted.is_some() {
        // The item the commit stopped at and every item after it have failed. An aborted
        // commit never reports zero failures.
        let unreached = items.len().saturating_sub(processed_items).max(1);
        report.failed_count = report.failed_count.saturating_add(unreached);
    }
    CommitOutcome { report, processed_items, aborted }
}

fn commit_into(
    store: &mut dyn MergeStore,
    items: &[MigratedVaultItem],
    opts: &CommitOptions,
    report: &mut MigrationCommitReport,
    processed_items: &mut usize,
) -> Result<(), StoreError> {
    let mut commit = Commit::open(store, items, opts, report)?;
    for (index, item) in items.iter().enumerate() {
        *processed_items = index;
        commit.ctx.checkpoint(index, items.len())?;
        commit.store_item(item)?;
    }
    *processed_items = items.len();
    Ok(())
}

/// Every stored item needs a name. A source item without one is named after its first
/// address, or failing that with `default_title`. Done once, up front, so duplicate
/// detection, writing and the pre-shred verification all see the same title. Returns `None`
/// when no item needs a name.
fn with_fallback_titles(
    items: &[MigratedVaultItem],
    default_title: &str,
) -> Option<Vec<MigratedVaultItem>> {
    if items.iter().all(|it| !it.title.trim().is_empty()) {
        return None;
    }
    let named = items
        .iter()
        .map(|it| {
            let mut it = it.clone();
            if it.title.trim().is_empty() {
                let address = it.domains.iter().map(|d| d.trim()).find(|d| !d.is_empty());
                it.title = address.unwrap_or(default_title).to_string();
            }
            it
        })
        .collect();
    Some(named)
}

fn vault_ids_by_lower_name(vaults: &[VaultRecord]) -> BTreeMap<String, String> {
    vaults
        .iter()
        .map(|v| (keyfold_crypto::normalize_nfc_lowercase(v.name.trim()), v.id.clone()))
        .collect()
}

/// One commit in progress: the engine's view of the vault, the lookup tables built on it,
/// and what has been written so far.
struct Commit<'a, 's> {
    opts: &'a CommitOptions,
    ctx: Ctx<'s>,
    report: &'a mut MigrationCommitReport,
    /// Stored items by identity, stored passkeys by name, vault ids by lowercased name. They
    /// describe the reading of the vault numbered `tables_built_at` plus every write since,
    /// and are built again once the vault has been read again.
    identities: DedupIndex,
    passkeys: StoredPasskeys,
    vault_ids: BTreeMap<String, String>,
    tables_built_at: u64,
    /// The vault the user picked while it exists, else the default one: where `single` mode
    /// puts everything and where `preserve` mode puts items that name no source vault.
    home_vault_id: String,
    /// Source vaults that could not be created, with the reason: asked once, not per item.
    uncreatable_vaults: BTreeMap<String, String>,
}

impl<'a, 's> Commit<'a, 's> {
    fn open(
        store: &'s mut dyn MergeStore,
        incoming: &[MigratedVaultItem],
        opts: &'a CommitOptions,
        report: &'a mut MigrationCommitReport,
    ) -> Result<Self, StoreError> {
        // A complete, current view of the vault comes first: duplicates are decided on it.
        let mut ctx = Ctx::open(store)?;
        let default_vault_id = match ctx.default_vault_id.clone() {
            Some(id) => id,
            None => {
                let created = ctx.create_vault(&opts.default_vault_name, "", 0, true)?;
                report.created_vaults_count += 1;
                created.id
            }
        };
        let home_vault_id = opts
            .target_vault_id
            .as_deref()
            .filter(|picked| ctx.vaults.iter().any(|v| v.id == *picked))
            .map(str::to_string)
            .unwrap_or(default_vault_id);
        Ok(Self {
            opts,
            identities: DedupIndex::of(ctx.items()),
            passkeys: StoredPasskeys::of(ctx.items(), ctx.set_aside_passkeys(), incoming),
            vault_ids: vault_ids_by_lower_name(&ctx.vaults),
            tables_built_at: ctx.reloads(),
            ctx,
            report,
            home_vault_id,
            uncreatable_vaults: BTreeMap::new(),
        })
    }

    /// Builds the lookup tables again when the vault was read again since they were built:
    /// what is a duplicate, and which vaults exist, is decided on the new state from then on.
    fn rebuild_tables_after_a_reload(&mut self) {
        if self.ctx.reloads() == self.tables_built_at {
            return;
        }
        self.identities = DedupIndex::of(self.ctx.items());
        self.passkeys.read_vault(self.ctx.items(), self.ctx.set_aside_passkeys());
        self.vault_ids = vault_ids_by_lower_name(&self.ctx.vaults);
        self.tables_built_at = self.ctx.reloads();
    }

    fn fail(&mut self, title: &str, reason: &str) {
        self.report.failed_count += 1;
        if self.report.errors.len() < 10 {
            self.report.errors.push(format!("{title}: {reason}"));
        }
    }

    /// The vault `item` goes to, created when it names a source vault the identity does not
    /// have yet. `None` when there is no such vault and it cannot be made: the item has
    /// failed and is already in the report.
    fn landing_vault_id(&mut self, item: &MigratedVaultItem) -> Result<Option<String>, StoreError> {
        let existing = landing_vault(&self.opts.vault_mode, &item.source_vault, &self.home_vault_id, &self.vault_ids)
            .map(str::to_string);
        if existing.is_some() {
            return Ok(existing);
        }
        let source_name = item.source_vault.trim();
        let low = keyfold_crypto::normalize_nfc_lowercase(source_name);
        if let Some(reason) = self.uncreatable_vaults.get(&low).cloned() {
            self.fail(&item.title, &reason);
            return Ok(None);
        }
        let description = self.opts.vault_notes.get(source_name).map(String::as_str).unwrap_or("");
        match self.ctx.create_vault(source_name, description, self.vault_ids.len(), false) {
            Ok(created) => {
                self.report.created_vaults_count += 1;
                self.vault_ids.insert(low, created.id.clone());
                Ok(Some(created.id))
            }
            Err(e) if e.fatal => Err(e),
            Err(e) => {
                // The vault may have appeared since the last reading (another device,
                // another window): read again and use it if so. Otherwise the item fails.
                // It is never filed under the default vault instead, where it could meet,
                // and under `overwrite` replace, an unrelated item.
                self.ctx.reload()?;
                self.rebuild_tables_after_a_reload();
                if let Some(id) = self.vault_ids.get(&low).cloned() {
                    return Ok(Some(id));
                }
                let reason = e.to_string();
                self.fail(&item.title, &reason);
                self.uncreatable_vaults.insert(low, reason);
                Ok(None)
            }
        }
    }

    /// Stores one incoming item, or decides not to. Only an error that ends the session is
    /// returned; anything else that goes wrong fails this item alone.
    fn store_item(&mut self, item: &MigratedVaultItem) -> Result<(), StoreError> {
        self.rebuild_tables_after_a_reload();
        // Check known passkey key conflicts BEFORE `landing_vault_id` creates any new source
        // vault so a batch whose items all conflict never leaves empty vaults behind (`F858`).
        if self.passkeys.conflicts_with(item) {
            self.fail(&item.title, ERR_PASSKEY_CONFLICT);
            return Ok(());
        }
        let Some(vault_id) = self.landing_vault_id(item)? else {
            return Ok(());
        };
        // Re-check in case `landing_vault_id` reloaded a newer vault state after a vault-creation race.
        if self.passkeys.conflicts_with(item) {
            self.fail(&item.title, ERR_PASSKEY_CONFLICT);
            return Ok(());
        }
        // Look up duplicate identity without cloning the full stored `LoginItem` (`F859`).
        let same_item = match self.opts.dedup_policy.as_str() {
            "skip" | "overwrite" => self
                .identities
                .holder(&key_of_incoming(item, &vault_id))
                .and_then(|id| self.ctx.active_item_meta(id)),
            // `keep_both`: a new item, whatever the vault holds.
            _ => None,
        };
        let otp_label = self.opts.otp_field_label.as_str();
        let (result, replaces_stored) = match same_item {
            Some(_) if self.opts.dedup_policy == "skip" => {
                self.report.skipped_count += 1;
                return Ok(());
            }
            Some(_) if item.has_damaged_credentials => {
                // Never overwrite an existing healthy vault item with a source item that had
                // malformed or refused credentials (`merge.damaged_source_item`).
                self.fail(&item.title, ERR_DAMAGED_SOURCE_ITEM);
                return Ok(());
            }
            Some((stored_id, VaultItemKind::Login, _)) => {
                (self.ctx.update_item_atomically(&stored_id, |latest| overwritten_login(latest, item, otp_label)), true)
            }
            Some((stored_id, _, stored_vault_id)) => {
                (self.ctx.save_item(Some(&stored_id), new_content(item, &stored_vault_id, otp_label)), true)
            }
            None => (self.ctx.save_item(None, new_content(item, &vault_id, otp_label)), false),
        };
        let saved = match result {
            Ok(saved) => saved,
            Err(e) if e.fatal => return Err(e),
            Err(e) => {
                self.fail(&item.title, &e.message);
                return Ok(());
            }
        };
        self.identities.refresh(&saved);
        self.passkeys.add(&saved);
        if replaces_stored {
            self.report.updated_count += 1;
        } else {
            self.report.imported_count += 1;
        }
        if item.is_favorite && !saved.is_favorite {
            self.ctx.mark_favorite(&saved.id, &item.title, self.report)?;
        }
        Ok(())
    }
}

/// The fields of an incoming item as stored, with its own one-time code as the first field.
fn stored_sections(item: &MigratedVaultItem, otp_label: &str) -> Vec<FieldSection> {
    let mut sections = convert_sections(&item.sections);
    let code = item.totp_secret.trim();
    let already_a_field = sections
        .iter()
        .flat_map(|s| &s.fields)
        .any(|f| f.field_type == ExtraFieldType::Otp && f.value.trim() == code);
    if code.is_empty() || already_a_field {
        return sections;
    }
    let field = ExtraField {
        id: new_id(),
        field_type: ExtraFieldType::Otp,
        label: otp_label.to_string(),
        value: code.to_string(),
        region: String::new(),
        postal: String::new(),
    };
    match sections.first_mut() {
        Some(first) => first.fields.insert(0, field),
        None => sections.push(FieldSection { id: new_id(), name: String::new(), fields: vec![field] }),
    }
    sections
}

/// An incoming item as a whole stored item in `vault_id`: used for a new item and for
/// replacing a stored item that is not a login.
fn new_content(item: &MigratedVaultItem, vault_id: &str, otp_label: &str) -> LoginItem {
    let kind = VaultItemKind::from_raw(&item.item_kind);
    let mut content = LoginItem::default();
    content.vault_id = vault_id.to_string();
    content.item_kind = kind;
    content.title = item.title.clone();
    content.domains = incoming_domains(item);
    content.username = item.username.clone();
    content.password = item.password.clone();
    content.notes = item.notes.clone();
    // A note is stored with a body on every platform, and one of them accepts nothing
    // less: a note that brings only a password gets its title as the body too.
    if kind == VaultItemKind::SecureNote && content.notes.trim().is_empty() {
        content.notes = match item.title.trim() {
            "" => "Imported Note".to_string(),
            title => title.to_string(),
        };
    }
    content.dev_meta = item.dev_meta.clone();
    if content.dev_meta.host.trim().is_empty() {
        match kind {
            VaultItemKind::Server => content.dev_meta.host = SERVER_HOST_PLACEHOLDER.to_string(),
            VaultItemKind::Database => content.dev_meta.host = DATABASE_HOST_PLACEHOLDER.to_string(),
            _ => {}
        }
    }
    content.sections = stored_sections(item, otp_label);
    if kind == VaultItemKind::Login {
        content.passkeys = item.passkeys.clone();
    }
    content
}

/// Lowercased, without blanks, each once, in the order given.
fn distinct_lowercase(domains: &[String]) -> Vec<String> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    domains
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty() && seen.insert(d.clone()))
        .collect()
}

/// The stored login `stored` after the incoming `item`, which is the same item, was written
/// over it (the `overwrite` policy).
///
/// The incoming side wins where it brings something: title, user name, password, notes, and
/// fields with the same label. What only the stored login has stays: its passkeys, its
/// other fields and one-time codes, and its password when the source item was about
/// passkeys and brought no password. Fails with `ERR_PASSKEY_CONFLICT`, changing nothing,
/// when both hold the same passkey under different private keys.
///
/// Addresses follow one rule: no secret ends up offered on a site it was not on before.
/// A secret kept from the stored login stays on the stored addresses, and a secret the
/// incoming item brings stays on the incoming ones.
fn overwritten_login(stored: &LoginItem, item: &MigratedVaultItem, otp_label: &str) -> Result<LoginItem, String> {
    let passkeys = merged_passkeys(&stored.passkeys, &item.passkeys)?;

    let mut sections = stored_sections(item, otp_label);
    let brings_password = !item.password.is_empty();
    let brings_code = sections
        .iter()
        .flat_map(|s| &s.fields)
        .any(|f| f.field_type == ExtraFieldType::Otp && !f.value.trim().is_empty());
    let source_was_about_passkeys = !item.passkeys.is_empty() || item.source_had_passkeys;
    let keeps_password = !brings_password && !stored.password.is_empty() && source_was_about_passkeys;
    let keeps_code = merge_non_conflicting_existing_sections(&mut sections, &stored.sections);

    let incoming = distinct_lowercase(&incoming_domains(item));
    let domains = match (keeps_password || keeps_code, brings_password || brings_code) {
        (true, true) => {
            let on_stored: BTreeSet<String> = stored.domains.iter().map(|d| d.to_ascii_lowercase()).collect();
            incoming.into_iter().filter(|d| on_stored.contains(d)).collect()
        }
        (true, false) => stored.domains.clone(),
        (false, true) => incoming,
        (false, false) => {
            let mut known: BTreeSet<String> = incoming.iter().cloned().collect();
            let mut all = incoming;
            for d in &stored.domains {
                if !d.is_empty() && known.insert(d.to_ascii_lowercase()) {
                    all.push(d.clone());
                }
            }
            all
        }
    };

    let mut next = stored.clone();
    if !item.title.trim().is_empty() {
        next.title = item.title.clone();
    }
    if !item.username.trim().is_empty() {
        next.username = item.username.clone();
    }
    if !keeps_password {
        next.password = item.password.clone();
    }
    if !item.notes.trim().is_empty() || stored.notes.trim().is_empty() {
        next.notes = item.notes.clone();
    }
    next.domains = domains;
    next.sections = sections;
    next.passkeys = passkeys;
    next.is_favorite = stored.is_favorite || item.is_favorite;
    Ok(next)
}
