//! Committing a migration preview into a vault: the one implementation every platform runs.
//!
//! Windows, Apple and Android each used to carry their own copy of these rules, so every
//! correction had to be made three times and the copies drifted. The whole decision now
//! lives here. A platform supplies a [`MergeStore`] (read everything, checkpoint, create
//! a vault, save one item, mark a favorite) and the engine does the rest: vault resolution,
//! duplicate detection, the three duplicate policies, passkey key-conflict checks, and
//! damaged-source overwrite protection. Source-file shredding is an explicit post-import
//! user action on the platform after reviewing the report, never automatic inside a commit.
//!
//! An incoming item is the unit, as in the password managers people import from: it is
//! stored as one item, written over the stored item that is the same item, or left out.
//! It is never taken apart, and nothing of it lands on any other item. `commit` has the
//! rules; `dedup` says what "the same item" means.
//!
//! No I/O, no clock and no platform types appear in this module tree.

mod commit;
mod dedup;
mod model;
mod otp;
mod passkeys;
mod predicates;
mod preview;
mod session;
mod store;
#[cfg(test)]
mod tests;
mod verify;

pub use commit::{CommitOptions, CommitOutcome, commit_migration};
pub use model::*;
pub use otp::{format_normalized_totp_config, prepare_otp_field, prepare_single_otp_import};
pub use passkeys::completed_passkey_times;
pub use predicates::*;
pub use preview::{VaultChoice, duplicate_flags};
pub use session::{ERR_SESSION_CLOSED, MergeSession, duplicate_flags_json};
pub use store::{
    CreateVaultRequest, ERR_DAMAGED_SOURCE_ITEM, ERR_PASSKEY_CONFLICT, ERR_STORE_UNREADABLE,
    ERR_TARGET_CHANGED, ERR_TARGET_MISSING, MergeStore, SaveOutcome, SavePurpose, SaveRequest,
    StoreError, infer_vault_icon_key,
};
