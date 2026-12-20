//! Committing a migration preview into a vault: the one implementation every platform runs.
//!
//! Core chooses the destination, checks passkey conflicts and either
//! skips identical content or creates an independent item. No operation
//! targets an existing record. Shredding is a separate user action.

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

pub use commit::{CommitOptions, CommitOutcome, DedupPolicy, commit_migration};
pub use model::*;
pub use otp::{format_normalized_totp_config, prepare_otp_field, prepare_single_otp_import};
pub use passkeys::completed_passkey_times;
pub use predicates::*;
pub use session::{ERR_SESSION_CLOSED, MergeSession, duplicate_flags_json};
pub use store::{
    CreateVaultRequest, ERR_PASSKEY_CONFLICT, ERR_STORE_UNREADABLE,
    ERR_TARGET_CHANGED, ERR_TARGET_MISSING, MergeStore, SaveOutcome, SaveRequest,
    StoreError, infer_vault_icon_key,
};
