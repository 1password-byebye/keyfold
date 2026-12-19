//! The merge engine as a sequence of JSON exchanges, for platforms that reach the core
//! through the C ABI.
//!
//! A platform starts a session with the items to commit and the user's choices. The session
//! answers with one operation at a time (`load`, `checkpoint`, `createVault`, `saveItem`,
//! `setFavorite`, `shredSource`); the platform performs it against its vault and passes the
//! result to [`MergeSession::step`], which answers with the next operation, until `done` or
//! `failed`. The platform never decides anything, and it is free to yield, show progress or
//! cancel between two steps.
//!
//! The engine itself is ordinary straight-line code. It runs on its own thread and blocks on
//! a channel whenever it needs the vault, so no callback ever crosses the ABI.

use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;

use zeroize::{Zeroize, Zeroizing};

use crate::json::{JsonValue, jstr, obj, parse_json_checked};
use crate::{MigratedVaultItem, MigrationError};

use super::commit::{CommitOptions, CommitOutcome, commit_migration};
use super::model::{LoginItem, StoreState, VaultRecord, incoming_item_from_json, text_map};
use super::preview::{VaultChoice, duplicate_flags};
use super::store::{
    CreateVaultRequest, ERR_STORE_UNREADABLE, MergeStore, SaveOutcome, SaveRequest, StoreError,
};

/// The platform dropped the session before the engine finished.
pub const ERR_SESSION_CLOSED: &str = "merge.session_closed";

/// The engine works on a deep call chain with large frames; do not depend on the caller's
/// default thread stack.
const ENGINE_STACK_BYTES: usize = 8 * 1024 * 1024;

type Text = Zeroizing<String>;

enum Outgoing {
    /// An operation the platform must perform and answer.
    Op(Text),
    /// The last message of the session: `done` or `failed`.
    Final(Text),
}

/// Overwrites every string in a JSON tree. Operations and replies carry passwords and passkey
/// private keys, and the tree would otherwise leave them behind in freed memory.
fn scrub(value: &mut JsonValue) {
    match value {
        JsonValue::String(s) => s.zeroize(),
        JsonValue::Array(items) => items.iter_mut().for_each(scrub),
        JsonValue::Object(map) => map.values_mut().for_each(scrub),
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::Float(_) => {}
    }
}

fn encode(mut value: JsonValue) -> Text {
    let text = Zeroizing::new(value.to_json_string());
    scrub(&mut value);
    text
}

fn count(n: usize) -> JsonValue {
    JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

fn optional(text: Option<&str>) -> JsonValue {
    text.map(jstr).unwrap_or(JsonValue::Null)
}

/// A [`MergeStore`] whose every call is a message to the platform and a wait for its reply.
struct ChannelStore {
    ops: Sender<Outgoing>,
    replies: Receiver<Text>,
}

impl ChannelStore {
    /// Sends one operation and reads its reply through `read`, then wipes the reply.
    fn ask<T>(
        &mut self,
        op: JsonValue,
        read: impl FnOnce(&JsonValue) -> Option<T>,
    ) -> Result<T, StoreError> {
        self.ops
            .send(Outgoing::Op(encode(op)))
            .map_err(|_| StoreError::fatal(ERR_SESSION_CLOSED))?;
        let reply = self.replies.recv().map_err(|_| StoreError::fatal(ERR_SESSION_CLOSED))?;
        // A reply the engine cannot read leaves it without a trustworthy view of the vault.
        let mut value =
            parse_json_checked(&reply).map_err(|_| StoreError::fatal(ERR_STORE_UNREADABLE))?;
        let result = if value.get_bool("ok") == Some(true) {
            read(&value).ok_or_else(|| StoreError::fatal(ERR_STORE_UNREADABLE))
        } else {
            Err(StoreError {
                fatal: value.get_bool("fatal").unwrap_or(false),
                message: value.get_str("message").unwrap_or(ERR_STORE_UNREADABLE).to_string(),
            })
        };
        scrub(&mut value);
        result
    }
}

impl MergeStore for ChannelStore {
    fn load(&mut self) -> Result<StoreState, StoreError> {
        self.ask(obj(vec![("op", jstr("load"))]), |v| {
            v.get("state").and_then(StoreState::from_json)
        })
    }

    fn checkpoint(&mut self, done: usize, total: usize) -> Result<bool, StoreError> {
        let op = obj(vec![("op", jstr("checkpoint")), ("done", count(done)), ("total", count(total))]);
        self.ask(op, |v| Some(v.get_bool("changed").unwrap_or(false)))
    }

    fn create_vault(&mut self, req: &CreateVaultRequest) -> Result<VaultRecord, StoreError> {
        let op = obj(vec![
            ("op", jstr("createVault")),
            ("name", jstr(&req.name)),
            ("notes", jstr(&req.notes)),
            ("iconKey", jstr(req.icon_key)),
            ("paletteIndex", count(req.palette_index)),
            ("markAsDefault", JsonValue::Bool(req.mark_as_default)),
        ]);
        self.ask(op, |v| v.get("vault").and_then(VaultRecord::from_json))
    }

    fn save_item(&mut self, req: &SaveRequest) -> Result<SaveOutcome, StoreError> {
        let op = obj(vec![
            ("op", jstr("saveItem")),
            ("purpose", jstr(req.purpose.as_str())),
            ("existingId", optional(req.existing_id.as_deref())),
            ("expectedRevision", optional(req.expected_revision.as_deref())),
            ("allowDuplicateUsername", JsonValue::Bool(req.allow_duplicate_username)),
            ("item", req.item.to_json()),
        ]);
        self.ask(op, |v| {
            if v.get_bool("stale") == Some(true) {
                return Some(SaveOutcome::Stale);
            }
            v.get("item").and_then(LoginItem::from_json).map(|i| SaveOutcome::Saved(Box::new(i)))
        })
    }

    fn set_favorite(&mut self, item_id: &str) -> Result<LoginItem, StoreError> {
        let op = obj(vec![("op", jstr("setFavorite")), ("itemId", jstr(item_id))]);
        self.ask(op, |v| v.get("item").and_then(LoginItem::from_json))
    }
}

fn final_message(outcome: CommitOutcome) -> Text {
    encode(match outcome.aborted {
        None => obj(vec![("op", jstr("done")), ("report", outcome.report.to_json())]),
        // What was stored before the session ended stays stored; say how far the batch got.
        Some(err) => obj(vec![
            ("op", jstr("failed")),
            ("fatal", JsonValue::Bool(err.fatal)),
            ("message", jstr(err.message)),
            ("report", outcome.report.to_json()),
            ("processedItems", count(outcome.processed_items)),
        ]),
    })
}

/// The terminal message of a session that has nothing (more) to report.
fn failed(message: &str) -> String {
    obj(vec![("op", jstr("failed")), ("fatal", JsonValue::Bool(true)), ("message", jstr(message))])
        .to_json_string()
}

fn malformed(what: &str) -> MigrationError {
    MigrationError::MalformedJson(what.to_string())
}

fn incoming_items(v: Option<&JsonValue>) -> Result<Vec<MigratedVaultItem>, MigrationError> {
    let raw = v.and_then(JsonValue::as_array).ok_or_else(|| malformed("merge_items_missing"))?;
    let items: Vec<MigratedVaultItem> = raw.iter().filter_map(incoming_item_from_json).collect();
    if items.len() != raw.len() {
        return Err(malformed("merge_item_unreadable"));
    }
    Ok(items)
}

/// Reads a commit request. Every choice must be spelled out: a missing or unknown policy is
/// refused instead of being read as some default the user did not pick.
fn parse_request(text: &str) -> Result<(Vec<MigratedVaultItem>, CommitOptions), MigrationError> {
    let mut value = parse_json_checked(text).map_err(|_| malformed("merge_request"))?;
    let parsed = (|| {
        let items = incoming_items(value.get("items"))?;
        let choice = |key: &str, allowed: &[&str]| -> Result<String, MigrationError> {
            value
                .get_str(key)
                .filter(|s| allowed.contains(s))
                .map(str::to_string)
                .ok_or_else(|| malformed(key))
        };
        let label = |key: &str| -> Result<String, MigrationError> {
            value
                .get_str(key)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .ok_or_else(|| malformed(key))
        };
        let opts = CommitOptions {
            dedup_policy: choice("dedupPolicy", &["skip", "overwrite", "keep_both"])?,
            vault_mode: choice("vaultMode", &["preserve", "single"])?,
            target_vault_id: value
                .get_str("targetVaultId")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            vault_notes: text_map(value.get("vaultNotes")),
            default_vault_name: label("defaultVaultName")?,
            otp_field_label: label("otpFieldLabel")?,
            default_item_title: value
                .get_str("defaultItemTitle")
                .map(str::trim)
                .unwrap_or("")
                .to_string(),
        };
        Ok((items, opts))
    })();
    scrub(&mut value);
    parsed
}

/// One commit in progress. Dropping it before `done` stops the engine at its next vault
/// access; whatever was already saved stays saved.
pub struct MergeSession {
    replies: Option<Sender<Text>>,
    ops: Receiver<Outgoing>,
    worker: Option<JoinHandle<()>>,
    finished: bool,
}

impl core::fmt::Debug for MergeSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MergeSession").field("finished", &self.finished).finish()
    }
}

impl MergeSession {
    /// Starts a commit and returns the session with its first operation.
    pub fn begin(request_json: &str) -> Result<(Self, String), MigrationError> {
        let (items, opts) = parse_request(request_json)?;
        let (op_tx, op_rx) = channel::<Outgoing>();
        let (reply_tx, reply_rx) = channel::<Text>();
        let worker = std::thread::Builder::new()
            .name("keyfold-merge".to_string())
            .stack_size(ENGINE_STACK_BYTES)
            .spawn(move || {
                let mut store = ChannelStore { ops: op_tx.clone(), replies: reply_rx };
                let outcome = commit_migration(&mut store, &items, &opts);
                let _ = op_tx.send(Outgoing::Final(final_message(outcome)));
            })
            .map_err(|_| MigrationError::IoError("merge_engine_unavailable".to_string()))?;
        let mut session =
            Self { replies: Some(reply_tx), ops: op_rx, worker: Some(worker), finished: false };
        let first = session.next_op();
        Ok((session, first))
    }

    /// Hands the engine the platform's reply to the previous operation and returns the next
    /// one. After `done` or `failed` every further call answers `failed`.
    pub fn step(&mut self, reply_json: &str) -> String {
        if self.finished {
            return failed(ERR_SESSION_CLOSED);
        }
        let delivered = self
            .replies
            .as_ref()
            .is_some_and(|tx| tx.send(Zeroizing::new(reply_json.to_string())).is_ok());
        if !delivered {
            self.finished = true;
            return failed(ERR_SESSION_CLOSED);
        }
        self.next_op()
    }

    fn next_op(&mut self) -> String {
        match self.ops.recv() {
            Ok(Outgoing::Op(text)) => text.as_str().to_string(),
            Ok(Outgoing::Final(text)) => {
                self.finished = true;
                text.as_str().to_string()
            }
            // The engine thread is gone without a final message.
            Err(_) => {
                self.finished = true;
                failed(ERR_SESSION_CLOSED)
            }
        }
    }
}

impl Drop for MergeSession {
    fn drop(&mut self) {
        // Closing the reply channel makes the engine's next vault access fail fatally.
        self.replies = None;
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// `{"existing":[stored items], "incoming":[items]}` -> `[true,false,...]`, one flag per
/// incoming item: whether the vault already holds it. See [`duplicate_flags`].
pub fn duplicate_flags_json(request_json: &str) -> Result<String, MigrationError> {
    let mut value = parse_json_checked(request_json).map_err(|_| malformed("duplicate_request"))?;
    let flags = (|| {
        let raw = value
            .get("existing")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| malformed("existing"))?;
        let existing: Vec<LoginItem> = raw.iter().filter_map(LoginItem::from_json).collect();
        if existing.len() != raw.len() {
            return Err(malformed("existing"));
        }
        let incoming = incoming_items(value.get("incoming"))?;
        // With a vault mode the answer follows the commit's placement; without one, identical
        // items count wherever they are stored.
        let Some(vault_mode) = value.get_str("vaultMode") else {
            return Ok(duplicate_flags(&existing, &incoming, None));
        };
        if !matches!(vault_mode, "preserve" | "single") {
            return Err(malformed("vaultMode"));
        }
        let raw_vaults = value.get("vaults").and_then(JsonValue::as_array).ok_or_else(|| malformed("vaults"))?;
        let vaults: Vec<VaultRecord> = raw_vaults.iter().filter_map(VaultRecord::from_json).collect();
        if vaults.len() != raw_vaults.len() {
            return Err(malformed("vaults"));
        }
        let choice = VaultChoice {
            vaults: &vaults,
            default_vault_id: value.get_str("defaultVaultId").filter(|s| !s.trim().is_empty()),
            vault_mode,
            target_vault_id: value.get_str("targetVaultId").filter(|s| !s.trim().is_empty()),
        };
        Ok(duplicate_flags(&existing, &incoming, Some(&choice)))
    })();
    scrub(&mut value);
    Ok(JsonValue::Array(flags?.into_iter().map(JsonValue::Bool).collect()).to_json_string())
}
