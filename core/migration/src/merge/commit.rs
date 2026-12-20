//! Import creates independent items. Even a one-field difference is enough
//! to store another item. Passkey conflicts are checked before either policy.

use std::collections::BTreeMap;

use crate::MigratedVaultItem;

use super::dedup::*;
use super::model::*;
use super::passkeys::*;
use super::preview::landing_vault;
use super::store::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DedupPolicy {
    Skip,
    KeepBoth,
}

impl DedupPolicy {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "skip" => Some(Self::Skip),
            "keep_both" => Some(Self::KeepBoth),
            _ => None,
        }
    }
}

/// What the user chose for this commit.
#[derive(Clone, Debug)]
pub struct CommitOptions {
    pub dedup_policy: DedupPolicy,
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
    identities: Option<DedupIndex>,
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
            identities: (opts.dedup_policy == DedupPolicy::Skip).then(|| DedupIndex::of(ctx.items())),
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
        if let Some(index) = &mut self.identities { *index = DedupIndex::of(self.ctx.items()); }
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
    fn landing_vault_id(&mut self, item: &MigratedVaultItem, title: &str) -> Result<Option<String>, StoreError> {
        let existing = landing_vault(&self.opts.vault_mode, &item.source_vault, &self.home_vault_id, &self.vault_ids)
            .map(str::to_string);
        if existing.is_some() {
            return Ok(existing);
        }
        let source_name = item.source_vault.trim();
        let low = keyfold_crypto::normalize_nfc_lowercase(source_name);
        if let Some(reason) = self.uncreatable_vaults.get(&low).cloned() {
            self.fail(title, &reason);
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
                // It is never filed under the default vault instead.
                self.ctx.reload()?;
                self.rebuild_tables_after_a_reload();
                if let Some(id) = self.vault_ids.get(&low).cloned() {
                    return Ok(Some(id));
                }
                let reason = e.to_string();
                self.fail(title, &reason);
                self.uncreatable_vaults.insert(low, reason);
                Ok(None)
            }
        }
    }

    /// Stores one incoming item, or decides not to. Only an error that ends the session is
    /// returned; anything else that goes wrong fails this item alone.
    fn store_item(&mut self, item: &MigratedVaultItem) -> Result<(), StoreError> {
        self.rebuild_tables_after_a_reload();
        let title = item.import_title(&self.opts.default_item_title);
        // Check known passkey key conflicts BEFORE `landing_vault_id` creates any new source
        // vault so a batch whose items all conflict never leaves empty vaults behind (`F858`).
        if self.passkeys.conflicts_with(item) {
            self.fail(title, ERR_PASSKEY_CONFLICT);
            return Ok(());
        }
        let Some(vault_id) = self.landing_vault_id(item, title)? else {
            return Ok(());
        };
        // Re-check in case `landing_vault_id` reloaded a newer vault state after a vault-creation race.
        if self.passkeys.conflicts_with(item) {
            self.fail(title, ERR_PASSKEY_CONFLICT);
            return Ok(());
        }
        let content = new_content(item, &vault_id, &self.opts.otp_field_label, title);
        if self.identities.as_ref().is_some_and(|index| index.contains(&content)) {
            self.report.skipped_count += 1;
            return Ok(());
        }
        let saved = match self.ctx.save_item(content) {
            Ok(saved) => saved,
            Err(e) if e.fatal => return Err(e),
            Err(e) => {
                self.fail(title, &e.message);
                return Ok(());
            }
        };
        self.passkeys.add(&saved);
        self.report.imported_count += 1;
        if item.is_favorite && !saved.is_favorite {
            self.ctx.mark_favorite(&saved.id, title, self.report)?;
        }
        if let Some(index) = &mut self.identities {
            index.insert(self.ctx.item(&saved.id).unwrap_or(&saved));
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

impl MigratedVaultItem {
    /// Preview adapters can resolve the same title before storing a session
    /// so changing the UI language cannot rename an already previewed item.
    pub fn import_title<'a>(&'a self, default_title: &'a str) -> &'a str {
        if self.title.trim().is_empty() {
            self.domains.iter().map(|d| d.trim()).find(|d| !d.is_empty()).unwrap_or(default_title)
        } else {
            self.title.trim()
        }
    }
}

/// The same content feeds preview, duplicate detection and the create request.
pub(super) fn new_content(item: &MigratedVaultItem, vault_id: &str, otp_label: &str, title: &str) -> LoginItem {
    let kind = VaultItemKind::from_raw(&item.item_kind);
    let mut content = LoginItem::default();
    content.vault_id = vault_id.to_string();
    content.item_kind = kind;
    content.title = title.to_string();
    content.is_favorite = item.is_favorite;
    content.domains = incoming_domains(item);
    // Domain names are case-insensitive and are stored in lowercase by the vault.
    if matches!(kind, VaultItemKind::Login | VaultItemKind::ApiCredential) {
        for domain in &mut content.domains { domain.make_ascii_lowercase(); }
    }
    // Normalize once before both comparison and storage. Platform trim rules differ.
    content.username = item.username.trim().to_owned();
    content.password = item.password.clone();
    content.notes = item.notes.trim().to_owned();
    // A note is stored with a body on every platform, and one of them accepts nothing
    // less: a note that brings only a password gets its title as the body too.
    if kind == VaultItemKind::SecureNote && content.notes.is_empty() {
        content.notes = match content.title.trim() {
            "" => "Imported Note".to_string(),
            title => title.to_string(),
        };
    }
    content.dev_meta = item.dev_meta.clone();
    // Unbound endpoints remain empty. Placeholder hosts can resolve on a LAN.
    content.sections = stored_sections(item, otp_label);
    for section in &mut content.sections {
        if section.fields.iter().any(|field| field.field_type == ExtraFieldType::Otp) {
            section.fields = std::mem::take(&mut section.fields).into_iter().flat_map(super::prepare_otp_field).collect();
        }
    }
    if kind == VaultItemKind::Login {
        content.passkeys = item.passkeys.clone();
        for key in &mut content.passkeys {
            // Like the platform stores, represent an omitted origin by the RP's HTTPS origin.
            if key.origin.is_empty() && !key.rp_id.is_empty() {
                key.origin = format!("https://{}", key.rp_id);
            }
        }
    }
    content
}
