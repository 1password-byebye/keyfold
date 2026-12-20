//! The narrow interface between the merge engine and whoever owns the vault.
//!
//! The engine never touches storage. It reads one full [`StoreState`], keeps it as its own
//! view, and asks for five operations: load, checkpoint, create a vault, save an item,
//! mark a newly created item as a favorite. A stale snapshot causes a
//! reload and the failed insert is never retried.

use std::collections::HashMap;

use super::model::{LoginItem, MigrationCommitReport, PasskeyRecord, StoreState, VaultRecord};

/// The stored item named by a write no longer exists as an active item.
pub const ERR_TARGET_MISSING: &str = "merge.target_missing";
/// The stored item changed under the engine in a way that invalidates the decision.
pub const ERR_TARGET_CHANGED: &str = "merge.target_changed";
/// The store answered with something the engine could not read.
pub const ERR_STORE_UNREADABLE: &str = "merge.store_unreadable";
/// The vault already holds this passkey (same site, same credential id) with another private
/// key. The stored one is kept: replacing it could disable a passkey that works.
pub const ERR_PASSKEY_CONFLICT: &str = "merge.passkey_conflict";
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreError {
    /// The session is gone (locked, switched, cancelled). Nothing further may be written.
    pub fatal: bool,
    /// Either one of the `merge.*` codes or the platform's own user-facing text.
    pub message: String,
}

impl StoreError {
    pub fn fatal(message: impl Into<String>) -> Self {
        Self { fatal: true, message: message.into() }
    }

    pub fn item(message: impl Into<String>) -> Self {
        Self { fatal: false, message: message.into() }
    }
}

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.message)
    }
}

/// No target ID or base revision exists on an import request.
#[derive(Clone, Debug)]
pub struct SaveRequest {
    /// Content to store. `id` and `revision` are ignored; passkeys apply to logins only.
    pub item: LoginItem,
    /// Always set. An import stores every item it is given: a login is not refused because
    /// another login of the same site has the same user name, the way a hand-made one is.
    pub allow_duplicate_username: bool,
}

#[derive(Clone, Debug)]
pub enum SaveOutcome {
    /// The stored item after the platform applied its own normalization.
    Saved(Box<LoginItem>),
    /// The store no longer matches what the engine last read.
    Stale,
}

#[derive(Clone, Debug)]
pub struct CreateVaultRequest {
    pub name: String,
    pub notes: String,
    /// One of `work`, `server`, `house`, `creditCard`, `user`, `folder`.
    pub icon_key: &'static str,
    /// Position in the platform's color palette, to be taken modulo its length.
    pub palette_index: usize,
    pub mark_as_default: bool,
}

pub trait MergeStore {
    /// Brings storage up to date and returns everything active, plus the passkeys of what
    /// is set aside (archive, trash, unresolved versions). Fails when storage is incomplete;
    /// fails fatally when the session is gone.
    fn load(&mut self) -> Result<StoreState, StoreError>;

    /// Called before each incoming item. `Ok(true)` when the vault changed since the engine
    /// last read or wrote it; fatal error when the session is gone or the user cancelled.
    fn checkpoint(&mut self, done: usize, total: usize) -> Result<bool, StoreError>;

    fn create_vault(&mut self, req: &CreateVaultRequest) -> Result<VaultRecord, StoreError>;

    fn save_item(&mut self, req: &SaveRequest) -> Result<SaveOutcome, StoreError>;

    /// Marks an item as favorite and returns it as stored.
    fn set_favorite(&mut self, item_id: &str) -> Result<LoginItem, StoreError>;
}

/// Maps a source vault name to an icon, so a "Work" vault looks the same on every platform.
pub fn infer_vault_icon_key(name: &str) -> &'static str {
    let low = name.to_ascii_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|n| low.contains(n) || name.contains(n));
    if has(&["work", "company", "office", "工作", "公司"]) {
        "work"
    } else if has(&["dev", "ops", "server", "prod", "运维", "开发"]) {
        "server"
    } else if has(&["family", "home", "家庭"]) {
        "house"
    } else if has(&["bank", "finance", "card", "金融", "财务"]) {
        "creditCard"
    } else if has(&["personal", "private", "个人", "私人"]) {
        "user"
    } else {
        "folder"
    }
}

/// The engine's view of the vault: the last state read from the store, kept current with
/// every item the store hands back.
pub(crate) struct Ctx<'s> {
    store: &'s mut dyn MergeStore,
    items: Vec<LoginItem>,
    /// Item id -> its place in `items`, so that finding or replacing one item does not walk
    /// the vault.
    places: HashMap<String, usize>,
    /// Passkeys of what the vault holds outside `items`; see [`StoreState::set_aside_passkeys`].
    set_aside_passkeys: Vec<PasskeyRecord>,
    pub(crate) vaults: Vec<VaultRecord>,
    pub(crate) default_vault_id: Option<String>,
    /// Counts how often the vault has been read again. Anything derived from an earlier read
    /// (the commit's lookup tables) compares this number to know it is out of date.
    reloads: u64,
}

impl core::fmt::Debug for Ctx<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ctx")
            .field("items", &self.items.len())
            .field("vaults", &self.vaults.len())
            .finish()
    }
}

impl<'s> Ctx<'s> {
    pub(crate) fn open(store: &'s mut dyn MergeStore) -> Result<Self, StoreError> {
        let state = store.load()?;
        let mut ctx = Self {
            store,
            items: Vec::new(),
            places: HashMap::new(),
            set_aside_passkeys: state.set_aside_passkeys.clone(),
            vaults: state.vaults.clone(),
            default_vault_id: state.default_vault_id.clone(),
            reloads: 0,
        };
        ctx.take_items(state.items.clone());
        Ok(ctx)
    }

    fn take_items(&mut self, items: Vec<LoginItem>) {
        self.places.clear();
        for (place, item) in items.iter().enumerate() {
            self.places.entry(item.id.clone()).or_insert(place);
        }
        self.items = items;
    }

    pub(crate) fn item(&self, item_id: &str) -> Option<&LoginItem> {
        self.places.get(item_id).and_then(|&place| self.items.get(place))
    }

    pub(crate) fn reload(&mut self) -> Result<(), StoreError> {
        let state = self.store.load()?;
        self.take_items(state.items.clone());
        self.set_aside_passkeys = state.set_aside_passkeys.clone();
        self.vaults = state.vaults.clone();
        self.default_vault_id = state.default_vault_id.clone();
        self.reloads = self.reloads.wrapping_add(1);
        Ok(())
    }

    /// Changes every time the vault is read again from the store.
    pub(crate) fn reloads(&self) -> u64 {
        self.reloads
    }

    /// Re-reads the vault when the store says it changed behind the engine's back.
    pub(crate) fn checkpoint(&mut self, done: usize, total: usize) -> Result<(), StoreError> {
        if self.store.checkpoint(done, total)? {
            self.reload()?;
        }
        Ok(())
    }

    pub(crate) fn items(&self) -> &[LoginItem] {
        &self.items
    }

    pub(crate) fn set_aside_passkeys(&self) -> &[PasskeyRecord] {
        &self.set_aside_passkeys
    }

    /// Takes in an item the store handed back: in the place of its earlier version, or as a
    /// new one. The order of `items` carries no meaning.
    fn remember(&mut self, saved: &LoginItem) {
        match self.places.get(&saved.id).and_then(|&place| self.items.get_mut(place)) {
            Some(slot) => *slot = saved.clone(),
            None => {
                self.places.insert(saved.id.clone(), self.items.len());
                self.items.push(saved.clone());
            }
        }
    }

    pub(crate) fn create_vault(
        &mut self,
        name: &str,
        notes: &str,
        palette_index: usize,
        mark_as_default: bool,
    ) -> Result<VaultRecord, StoreError> {
        let created = self.store.create_vault(&CreateVaultRequest {
            name: name.to_string(),
            notes: notes.to_string(),
            icon_key: if mark_as_default { "user" } else { infer_vault_icon_key(name) },
            palette_index,
            mark_as_default,
        })?;
        self.vaults.retain(|v| v.id != created.id);
        if created.is_default {
            for v in &mut self.vaults {
                v.is_default = false;
            }
            self.default_vault_id = Some(created.id.clone());
        }
        self.vaults.push(created.clone());
        Ok(created)
    }

    pub(crate) fn save_item(&mut self, item: LoginItem) -> Result<LoginItem, StoreError> {
        self.save_or_report_changed(&SaveRequest { item, allow_duplicate_username: true })
    }

    /// Sends one write. While an import runs nothing else writes to the vault, so the store
    /// answering "stale" means that rule was broken somewhere. The write was worked out from
    /// the old version, so it is not replayed on the new one: the vault is read again and
    /// the item is reported as changed, which also keeps the source file.
    fn save_or_report_changed(&mut self, req: &SaveRequest) -> Result<LoginItem, StoreError> {
        match self.store.save_item(req)? {
            SaveOutcome::Saved(saved) => {
                if saved.id.is_empty() || self.places.contains_key(&saved.id) {
                    return Err(StoreError::fatal(ERR_STORE_UNREADABLE));
                }
                self.remember(&saved);
                Ok(*saved)
            }
            SaveOutcome::Stale => {
                self.reload()?;
                Err(StoreError::item(ERR_TARGET_CHANGED))
            }
        }
    }

    pub(crate) fn set_item_favorite(&mut self, item_id: &str) -> Result<(), StoreError> {
        let saved = self.store.set_favorite(item_id)?;
        if self.places.contains_key(&saved.id) {
            self.remember(&saved);
        }
        Ok(())
    }

    /// Marks a stored item as a favorite, as the source had it. The item itself is saved by
    /// now, so a refusal loses no secret. It is still counted as a failure: the vault differs
    /// from the source, and the source file has to stay. A session-level error ends the commit.
    pub(crate) fn mark_favorite(
        &mut self,
        item_id: &str,
        title: &str,
        report: &mut MigrationCommitReport,
    ) -> Result<(), StoreError> {
        match self.set_item_favorite(item_id) {
            Ok(()) => Ok(()),
            Err(err) if err.fatal => Err(err),
            Err(err) => {
                report.failed_count += 1;
                if report.errors.len() < 10 {
                    report.errors.push(format!("{title}: {err}"));
                }
                Ok(())
            }
        }
    }
}
