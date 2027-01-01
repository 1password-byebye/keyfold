#ifndef KEYFOLD_FFI_H
#define KEYFOLD_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes returned by all Keyfold FFI entrypoints. */
#define KF_OK                        0
#define KF_ERR_NULL_POINTER         -1
#define KF_ERR_RANDOM_SOURCE        -2
#define KF_ERR_INVALID_PASSWORD     -3
#define KF_ERR_INVALID_SECRET_KEY   -4
#define KF_ERR_INVALID_KDF_PARAMS   -5
#define KF_ERR_INVALID_GENERATION   -6
#define KF_ERR_INVALID_LENGTH       -7
#define KF_ERR_MALFORMED_ENCODING   -8
#define KF_ERR_AUTH_FAILED          -9
#define KF_ERR_SCOPE_MISMATCH      -10
#define KF_ERR_PAIRING_EXPIRED     -11
#define KF_ERR_PAIRING_CONSUMED    -12
#define KF_ERR_INVALID_TOTP        -13
#define KF_ERR_PRIMITIVE           -14
#define KF_ERR_MIGRATION_TOO_MANY_ITEMS -15
#define KF_ERR_MIGRATION_INPUT_TOO_LARGE -16
#define KF_ERR_PANIC               -99

/* History status codes */
#define KF_HIST_ALREADY_SEEN         1
#define KF_HIST_SINGLE_HEAD          2
#define KF_HIST_PRESERVE_BRANCHES    3
#define KF_HIST_WRONG_SCOPE        -20
#define KF_HIST_INCONSISTENT       -21
#define KF_HIST_MISSING_PARENT     -22

/* Heap buffer owned by Rust; MUST be released via keyfold_buffer_free (which zeroizes memory). */
typedef struct {
    uint8_t *ptr;
    size_t len;
    size_t cap;
} KeyfoldBuffer;

/* Opaque handle to keyfold_sync::History. */
typedef struct KeyfoldHistoryHandle KeyfoldHistoryHandle;

void keyfold_buffer_free(KeyfoldBuffer buf);

/* Desktop shortcuts v1. Order: show, quick search, global lock, lock, find,
   new item, sync, new identity, migration, open settings globally. Zero is unassigned.
   Pass saved_count = 0 to load defaults. out_count must match the current action count. */
#define KF_SHORTCUT_INVALID    1
#define KF_SHORTCUT_RESERVED   2
#define KF_SHORTCUT_DUPLICATE  3
int32_t keyfold_mac_shortcuts_load(const uint16_t *saved, size_t saved_count, uint16_t *out, size_t out_count);
int32_t keyfold_mac_shortcuts_validate(const uint16_t *bindings, size_t count);

/* ---- Secret Key, Vault ID & Root Key ---- */
int32_t keyfold_generate_secret_key(uint8_t out_key[32]);
int32_t keyfold_format_secret_key(const uint8_t key[32], KeyfoldBuffer *out_utf8);
int32_t keyfold_parse_secret_key(const uint8_t *utf8_ptr, size_t utf8_len, uint8_t out_key[32]);
int32_t keyfold_generate_root_key(uint8_t out_root[32]);

/* Query mode (0), hours (1), seconds remaining (2), default hours (3),
 * ticket size (4) or allowed hours (10 + index). No input for constants. */
int32_t keyfold_quick_info(const uint8_t *ticket, size_t ticket_len, int64_t now, int32_t field);
/* 1 enroll -> ticket || OS secret, 2 open -> root, 3 password renew -> ticket. */
int32_t keyfold_quick_action(int32_t action, int32_t mode, int32_t hours, int64_t verified_at, int64_t now,
    const uint8_t *ticket, size_t ticket_len, const uint8_t *secret, size_t secret_len,
    const uint8_t *envelope, size_t envelope_len, KeyfoldBuffer *out);
/* Desktop idle lock. Seconds remaining, zero means lock now (0), the supported
 * minutes for a saved preference (1) or allowed minutes (10 + index, zero ends the list). */
int32_t keyfold_auto_lock(int32_t minutes, int64_t idle_secs, int32_t field);
/* Response to a paired browser's unlock request: a prompt is already visible (0),
 * ask for system verification (1) or show the unlock window (2).
 * Pass a negative secs_since_cancel when no prompt was dismissed. */
int32_t keyfold_unlock_action(bool prompting, bool quick_unlock, bool use_password, int64_t secs_since_cancel);
int32_t keyfold_generate_vault_id(uint8_t out_vault_id[16]);

/* ---- Argon2id v1.3 KDF ---- */
int32_t keyfold_derive_unlock_key(
    const uint8_t *pw_ptr,
    size_t pw_len,
    const uint8_t secret_key[32],
    const uint8_t salt[16],
    uint32_t memory_kib,
    uint32_t iterations,
    uint32_t lanes,
    uint8_t out_unlock_key[32]
);

/* ---- Authenticated Root Key Envelope ---- */
int32_t keyfold_wrap_root_key(
    const uint8_t root_key[32],
    const uint8_t *pw_ptr,
    size_t pw_len,
    const uint8_t secret_key[32],
    const uint8_t vault_id[16],
    uint32_t generation,
    uint32_t memory_kib,
    uint32_t iterations,
    uint32_t lanes,
    KeyfoldBuffer *out_envelope
);

int32_t keyfold_unwrap_root_key(
    const uint8_t *env_ptr,
    size_t env_len,
    const uint8_t *pw_ptr,
    size_t pw_len,
    const uint8_t secret_key[32],
    const uint8_t expected_vault_id[16],
    uint8_t out_root_key[32],
    uint32_t *out_generation
);

/* ---- Sealed Immutable Vault Records (HKDF-SHA-256 + AES-256-GCM) ---- */
int32_t keyfold_seal_item_record(
    const uint8_t root_key[32],
    const uint8_t vault_id[16],
    uint32_t generation,
    const uint8_t revision_id[32],
    uint8_t parent_count,
    const uint8_t *parent1_or_null,
    const uint8_t *parent2_or_null,
    const uint8_t author_device_id[16],
    const uint8_t *plaintext_ptr,
    size_t plaintext_len,
    KeyfoldBuffer *out_sealed,
    uint8_t out_object_id[32]
);

int32_t keyfold_open_item_record(
    const uint8_t root_key[32],
    const uint8_t expected_vault_id[16],
    uint32_t expected_generation,
    const uint8_t *sealed_ptr,
    size_t sealed_len,
    KeyfoldBuffer *out_plaintext,
    uint8_t out_revision_id[32],
    uint8_t out_author_device_id[16]
);

/* ---- Post-Quantum ML-DSA-65 (FIPS 204) ---- */
int32_t keyfold_mldsa65_keygen(uint8_t out_seed[32], KeyfoldBuffer *out_pk);
int32_t keyfold_mldsa65_sign(
    const uint8_t seed[32],
    const uint8_t *ctx_ptr,
    size_t ctx_len,
    const uint8_t *msg_ptr,
    size_t msg_len,
    KeyfoldBuffer *out_sig
);
int32_t keyfold_mldsa65_verify(
    const uint8_t *pk_ptr,
    size_t pk_len,
    const uint8_t *ctx_ptr,
    size_t ctx_len,
    const uint8_t *msg_ptr,
    size_t msg_len,
    const uint8_t *sig_ptr,
    size_t sig_len
);

/* ---- Post-Quantum Hybrid X-Wing HPKE (XWingMLKEM768X25519 + SHA-256 + AES-256-GCM) ---- */
int32_t keyfold_xwing_keygen(uint8_t out_seed[32], uint8_t out_pk[1216]);
int32_t keyfold_xwing_hpke_seal(
    const uint8_t recipient_pk[1216],
    const uint8_t *info_ptr,
    size_t info_len,
    const uint8_t *aad_ptr,
    size_t aad_len,
    const uint8_t *pt_ptr,
    size_t pt_len,
    uint8_t out_enc[1120],
    KeyfoldBuffer *out_ct
);
int32_t keyfold_xwing_hpke_open(
    const uint8_t recipient_seed[32],
    const uint8_t enc[1120],
    const uint8_t *info_ptr,
    size_t info_len,
    const uint8_t *aad_ptr,
    size_t aad_len,
    const uint8_t *ct_ptr,
    size_t ct_len,
    KeyfoldBuffer *out_pt
);

int32_t keyfold_session_fingerprint(
    const uint8_t *sender_pk,
    size_t sender_pk_len,
    const uint8_t *receiver_pk,
    size_t receiver_pk_len,
    const uint8_t challenge[32],
    const uint8_t vault_id[16],
    uint32_t generation,
    uint64_t expires_at,
    KeyfoldBuffer *out_formatted_utf8
);

/* ---- Password Generator & Offline TOTP ---- */
int32_t keyfold_generate_password(size_t length, bool include_symbols, KeyfoldBuffer *out_utf8);
int32_t keyfold_generate_passphrase(size_t word_count, KeyfoldBuffer *out_utf8);
/* Strength of a new master password: 0 empty, 1 not allowed, 2 fair, 3 good, 4 strong, or a negative error.
 * out_missing is the number of characters still needed; level 1 with 0 missing means easy to guess. */
int32_t keyfold_master_password_assess(const uint8_t *password_utf8, size_t password_len,
                                       const uint8_t *identity_utf8, size_t identity_len, uint32_t *out_missing);
int32_t keyfold_master_password_suggest(KeyfoldBuffer *out_utf8);
int32_t keyfold_compute_totp(
    const uint8_t *secret_utf8,
    size_t secret_len,
    uint64_t unix_ts,
    uint64_t period,
    uint8_t algorithm, /* 0 = SHA1, 1 = SHA256 */
    KeyfoldBuffer *out_digits_utf8,
    uint32_t *out_remaining
);

/* ---- Sync Revision History DAG (keyfold_sync) ---- */
/* Returns 1 if left is preferred for display. Both IDs must be 32 bytes. */
/* Asking a self-hosted sync center for access. `requested` reads the reply to POST /v0/enroll:
 * KF_OK returns token "\n" code, 1 returns the locale key of a user-facing error in out.
 * `answer` reads the reply to GET /v0/enroll: 0 waiting, 1 approved, 2 rejected, 3 no answer. */
int32_t keyfold_hub_join_request(const uint8_t *name_utf8, size_t name_len,
    const uint8_t *space_utf8, size_t space_len, KeyfoldBuffer *out);
int32_t keyfold_hub_join_requested(int32_t http_status, const uint8_t *body, size_t len, KeyfoldBuffer *out);
int32_t keyfold_hub_join_answer(int32_t http_status, const uint8_t *body, size_t len);
/* ---- Updates (keyfold_update) ----
 * Every call returns KF_OK with its result, or 1 with the locale key of a user-facing error in out.
 * `manifest_url` is empty for builds that never update themselves. `check` returns the offered
 * release as JSON {version, notesUrl, url, sha256, size}, or nothing when this build is current.
 * `verify` compares a finished download with the offer. */
int32_t keyfold_update_manifest_url(const uint8_t *current_utf8, size_t len, KeyfoldBuffer *out);
int32_t keyfold_update_check(const uint8_t *current_utf8, size_t current_len,
    const uint8_t *target_utf8, size_t target_len,
    const uint8_t *manifest, size_t manifest_len, KeyfoldBuffer *out);
int32_t keyfold_update_verify(const uint8_t *path_utf8, size_t path_len,
    const uint8_t *sha256_hex, size_t sha256_len, uint64_t size, KeyfoldBuffer *out);
bool keyfold_update_check_due(uint64_t last_checked_unix, uint64_t now_unix);
int32_t keyfold_wrap_matches_space(const uint8_t *data, size_t len, const uint8_t *space, size_t space_len);
/* reading=0: newline-separated object IDs -> commit marker. reading=1: validate and unpack. */
int32_t keyfold_batch_manifest(const uint8_t *data, size_t len, uint8_t reading, KeyfoldBuffer *out);
/* Authenticated scope[32], repeated (rev[32], count, parents[count][32]).
 * Returns 0 + sorted heads, or 1 + missing parent. Invalid graphs fail. */
int32_t keyfold_graph_heads(const uint8_t *data, size_t len, KeyfoldBuffer *out);
int32_t keyfold_head_first(int64_t left_ms, const uint8_t left[32], int64_t right_ms, const uint8_t right[32]);
/* Which versions of an item the user has to choose from. heads has one byte per head: 0 active or
 * archived, 1 recently deleted, 2 deleted for good. out gets one byte per head: 1 for a choice.
 * Without a conflict all are 0. */
int32_t keyfold_conflict_choices(const uint8_t *heads, size_t count, KeyfoldBuffer *out);
uint32_t keyfold_inventory_pages(void);
uint32_t keyfold_inventory_ids(void);
int64_t keyfold_record_version(void);
int32_t keyfold_record_supported(const uint8_t *data, size_t len);
/* next_len == 0 returns the If-Match header. Otherwise return updated local history. */
int32_t keyfold_wrap_history(const uint8_t *history, size_t history_len,
    const uint8_t *current, size_t current_len, const uint8_t *next, size_t next_len, KeyfoldBuffer *out);

/* One-file encrypted backup (KFB1). Records are framed as u32 big-endian length + KFR1 bytes.
 * KF_OK returns the result. 1 returns the locale key of a user-facing error in out
 * (out_records for open). Open the wrap with the password and emergency kit first. */
int32_t keyfold_backup_build(const uint8_t root[32], const uint8_t *wrap, size_t wrap_len, int64_t created_ms,
    const uint8_t *name_utf8, size_t name_len, const uint8_t *glyph_utf8, size_t glyph_len,
    const uint8_t *records, size_t records_len, KeyfoldBuffer *out);
int32_t keyfold_backup_wrap(const uint8_t *file, size_t len, KeyfoldBuffer *out);
int32_t keyfold_backup_open(const uint8_t *file, size_t len, const uint8_t root[32], int64_t *out_created_ms,
    KeyfoldBuffer *out_name, KeyfoldBuffer *out_glyph, KeyfoldBuffer *out_records);
/* 0 none, 1 never backed up, 2 outdated. A negative last_backup_ms means never. */
int32_t keyfold_backup_reminder(bool has_records, bool other_copy, int64_t last_backup_ms, bool changed, int64_t now_ms);
int32_t keyfold_backup_file_name(const uint8_t *identity_utf8, size_t identity_len,
    const uint8_t *date_utf8, size_t date_len, KeyfoldBuffer *out);

KeyfoldHistoryHandle *keyfold_history_new(const uint8_t scope[32], const uint8_t checkpoint[32]);
void keyfold_history_free(KeyfoldHistoryHandle *handle);
int32_t keyfold_history_observe(
    KeyfoldHistoryHandle *handle,
    const uint8_t scope[32],
    const uint8_t revision_id[32],
    uint8_t parent_count, /* 1 = Edit, 2 = Merge */
    const uint8_t parent1[32],
    const uint8_t *parent2_or_null,
    uint8_t out_missing_parent[32]
);
int32_t keyfold_history_heads(
    const KeyfoldHistoryHandle *handle,
    KeyfoldBuffer *out_concatenated_32b_ids
);

/* ---- Cross-Platform Sync Wire Protocol (`KFS1`) & Scope Helpers ---- */
int32_t keyfold_wire_encode_frame(
    const uint8_t *header_ptr,
    size_t header_len,
    const uint8_t *payload_ptr,
    size_t payload_len,
    KeyfoldBuffer *out_frame
);
int32_t keyfold_wire_decode_frame(
    const uint8_t *body_ptr,
    size_t body_len,
    KeyfoldBuffer *out_header,
    KeyfoldBuffer *out_payload
);
int32_t keyfold_pairing_build_aad(
    const uint8_t session_nonce[16],
    KeyfoldBuffer *out_aad
);
int32_t keyfold_sync_compute_scope(
    const uint8_t vault_id[16],
    uint32_t generation,
    uint8_t out_scope[32]
);

/* ---- WebAuthn / FIDO2 Synced Passkeys (ES256 P-256 · PKCS#8 · CTAP2 CBOR) ---- */
int32_t keyfold_passkey_create(
    const uint8_t *rp_id_utf8,
    size_t rp_id_len,
    bool user_verified,
    KeyfoldBuffer *out_credential_id,
    KeyfoldBuffer *out_private_key_pkcs8,
    KeyfoldBuffer *out_authenticator_data,
    KeyfoldBuffer *out_attestation_object,
    KeyfoldBuffer *out_public_key_spki
);
int32_t keyfold_passkey_sign_assertion(
    const uint8_t *pkcs8_ptr,
    size_t pkcs8_len,
    const uint8_t *rp_id_utf8,
    size_t rp_id_len,
    const uint8_t client_data_hash[32],
    bool user_verified,
    KeyfoldBuffer *out_authenticator_data,
    KeyfoldBuffer *out_signature_der
);
int32_t keyfold_passkey_validate_rp_id(
    const uint8_t *rp_id_utf8,
    size_t rp_id_len,
    const uint8_t *origin_host_utf8,
    size_t origin_host_len,
    KeyfoldBuffer *out_normalized_rp_id_utf8
);
int32_t keyfold_passkey_validate_web_origin(
    const uint8_t *origin_utf8,
    size_t origin_len,
    const uint8_t *origin_host_utf8,
    size_t origin_host_len,
    const uint8_t *rp_id_utf8,
    size_t rp_id_len,
    KeyfoldBuffer *out_normalized_rp_id_utf8,
    KeyfoldBuffer *out_canonical_origin_utf8
);
/* Sync and import complete the same key's timestamps without passing private data. */
typedef struct {
    int64_t created_at_ms;
    int64_t last_used_at_ms;
} KeyfoldPasskeyTimes;
KeyfoldPasskeyTimes keyfold_complete_passkey_times(
    int64_t created, int64_t last_used, int64_t other_created, int64_t other_used);
uint8_t keyfold_password_capture_rank(bool has_password, bool matches_submitted);

/* For the normalized RP returned above. False leaves the passkey's RP intact
 * but does not add it to a login's password autofill domains. */
bool keyfold_passkey_is_autofill_domain(const uint8_t *rp_id_utf8, size_t rp_id_len);
int32_t keyfold_passkey_validate_pkcs8(
    const uint8_t *der_ptr,
    size_t der_len,
    KeyfoldBuffer *out_canonical_pkcs8
);

/* ---- Extensible Vault Migration Engine (1Password / Apple Passwords / FIDO CXF v1) ---- */
int32_t keyfold_migration_providers_json(KeyfoldBuffer *out_json_utf8);
/* Select a provider for a file picker without an explicit source. Returns its UTF-8 id. */
int32_t keyfold_detect_password_file(
    const uint8_t *filename_utf8, size_t filename_len,
    const uint8_t *input_ptr, size_t input_len,
    KeyfoldBuffer *out_provider_utf8);
/* Frame the unmodified stdout of one successful op item get, before concatenation.
 * previous_bytes is the size of the sequence so far. Abort the entire preview on
 * error. Append the complete record on success, then call keyfold_buffer_free. */
int32_t keyfold_op_cli_record(
    const uint8_t *input_ptr, size_t input_len, size_t previous_bytes,
    KeyfoldBuffer *out_record);
/* KF_ERR_MIGRATION_TOO_MANY_ITEMS is the item count limit. KF_ERR_MIGRATION_INPUT_TOO_LARGE
 * covers byte limits, including data expanded during conversion. */
int32_t keyfold_migration_parse(
    const uint8_t *provider_id_utf8,
    size_t provider_id_len,
    const uint8_t *filename_utf8,
    size_t filename_len,
    const uint8_t *input_ptr,
    size_t input_len,
    KeyfoldBuffer *out_preview_json_utf8
);
int32_t keyfold_migration_export_cxf(
    const uint8_t *request_json_utf8,
    size_t request_json_len,
    KeyfoldBuffer *out_cxf_json_utf8
);
int32_t keyfold_migration_shred_file(
    const uint8_t *path_utf8,
    size_t path_len
);
int32_t keyfold_migration_read_verified_file(
    const uint8_t *path_utf8,
    size_t path_len,
    size_t max_bytes,
    KeyfoldBuffer *out_bytes,
    uint8_t *out_sha256_32,
    bool *out_has_identity,
    uint64_t *out_id_primary,
    uint64_t *out_id_secondary
);
int32_t keyfold_migration_shred_verified_file(
    const uint8_t *path_utf8,
    size_t path_len,
    const uint8_t *expected_sha256_ptr,
    size_t expected_sha256_len,
    size_t max_bytes
);
int32_t keyfold_migration_shred_verified_file_with_identity(
    const uint8_t *path_utf8,
    size_t path_len,
    const uint8_t *expected_sha256_ptr,
    size_t expected_sha256_len,
    bool has_identity,
    uint64_t expected_id_primary,
    uint64_t expected_id_secondary,
    size_t max_bytes
);

/*
 * Committing a migration preview. The core decides everything; the caller only performs the
 * operations it is handed against its own vault.
 *
 * Import only creates new items. "skip" omits exact duplicates in the destination
 * vault. "keep_both" creates independent copies even when all content matches. A
 * login made of passkeys alone and a login with a password are two items, also for one
 * account on one site. An item that brings a passkey the identity already holds under another
 * private key is not stored at all and fails with "merge.passkey_conflict"; "holds" includes
 * the archive, the trash, and every version of an item that is still in conflict. Preserve
 * "hasPasskeyConflict" from preview through commit: the batch may contain conflicting keys
 * even when metadata refusal removed one copy. Forward "rejectedPasskeyChecks" unchanged
 * in memory too. These (rpId, credentialId, keyDigest) checks let the engine compare
 * refused copies against stored keys without restoring them. Omit them from the UI.
 *
 *   keyfold_merge_begin(request)        -> handle + first operation
 *   keyfold_merge_step(handle, reply)   -> next operation, until its "op" is "done" or "failed"
 *   keyfold_merge_free(handle)
 *
 * Request:  {"items":[...preview items...], "dedupPolicy":"skip"|"keep_both",
 *            "vaultMode":"preserve"|"single", "targetVaultId":string|null,
 *            "vaultNotes":{name:note},
 *            "defaultVaultName":string, "otpFieldLabel":string, "defaultItemTitle":string?}
 *
 *   "targetVaultId" is the vault the user picked: "single" puts everything there, "preserve"
 *   puts there only the items that name no source vault. Absent or gone -> the default vault.
 *   "defaultItemTitle" names an item that has neither a title nor an address.
 *
 * Operations and their replies ({"ok":true,...} or {"ok":false,"fatal":bool,"message":string}):
 *   {"op":"load"}                                   -> "state":{"vaults":[..],"defaultVaultId":..,"items":[..],
 *                                                                "setAsidePasskeys":[..]}
 *   {"op":"checkpoint","done":n,"total":m}          -> "changed":bool
 *   {"op":"createVault","name","notes","iconKey","paletteIndex","markAsDefault"} -> "vault":{..}
 *   {"op":"saveItem","purpose":"create","allowDuplicateUsername","item":{..}}
 *                                                   -> "item":{..}  or  "stale":true
 *   {"op":"setFavorite","itemId"}                   -> "item":{..}
 *
 *   "items" are the active items only. "setAsidePasskeys" is required, also when empty: the
 *   passkeys (in the shape an item carries them, private keys included) of archived items, of
 *   items in the trash that can still be restored, and of every version of an item whose
 *   concurrent versions are unresolved. Nothing is ever written to those; the engine only
 *   checks incoming passkeys against them. A state without the member is not read.
 *
 *   Source-file shredding is never performed automatically by the merge engine; platforms
 *   expose an explicit user-triggered post-import shred action after the user reviews the
 *   commit report.
 *
 *   "saveItem" always inserts the supplied content under a fresh ID, with its own
 *   favorite state. Never pass an existing record ID to the vault. "allowDuplicateUsername"
 *   is always true. If a concurrent change invalidates the snapshot, reply "stale":true
 *   without writing. Core reloads the vault and reports the insert as failed without retrying.
 *
 *   An import has the vault to itself. From keyfold_merge_begin until the terminal operation
 *   the platform refuses every other write to the vault (edits, other imports) and postpones
 *   sync, and takes them up again afterwards. Locking and switching identity stay possible at
 *   any time and end the commit through a fatal reply. "checkpoint" and "stale" therefore
 *   only catch a platform that broke this rule; they are not a way to merge with other
 *   writers. "checkpoint" compares the items and the vaults (ids, names, the default one).
 *   "createVault": an error that is not fatal fails the items of that source vault. They are
 *   never filed under another vault instead. The core first reads the vault again and uses
 *   a vault of that name if one has appeared meanwhile.
 *   "setFavorite": an error that is not fatal is counted as a failure in the report.
 *   {"op":"done","report":{..}}                                                    (terminal)
 *   {"op":"failed","fatal":bool,"message":string,"report":{..}?,"processedItems":n?} (terminal)
 *     "report" is present when the commit had started: what was stored stays stored, and its
 *     "failedCount" already includes every item the commit never reached. Without "report"
 *     nothing was written.
 *
 * Items in "state" must carry passkey private keys. All buffers are freed with
 * keyfold_buffer_free, which wipes them.
 *
 * keyfold_merge_duplicate_flags takes {"state":<same as load, including setAsidePasskeys>,
 * "incoming":[preview items], "vaultMode":"preserve" or "single", "targetVaultId":id or null,
 * "otpFieldLabel":..., "defaultItemTitle":...} and returns one boolean per item.
 * Only identical content at the selected destination or an eligible earlier row counts.
 */
typedef struct KeyfoldMergeHandle KeyfoldMergeHandle;

int32_t keyfold_merge_begin(
    const uint8_t *request_json_utf8,
    size_t request_json_len,
    KeyfoldMergeHandle **out_handle,
    KeyfoldBuffer *out_op_json_utf8
);
int32_t keyfold_merge_step(
    KeyfoldMergeHandle *handle,
    const uint8_t *reply_json_utf8,
    size_t reply_json_len,
    KeyfoldBuffer *out_op_json_utf8
);
void keyfold_merge_free(KeyfoldMergeHandle *handle);
int32_t keyfold_merge_duplicate_flags(
    const uint8_t *request_json_utf8,
    size_t request_json_len,
    KeyfoldBuffer *out_flags_json_utf8
);
bool keyfold_url_has_embedded_userinfo(
    const uint8_t *url_utf8,
    size_t url_len
);
bool keyfold_cxf_is_structured_address_section(
    const uint8_t *name_utf8, size_t name_len, size_t address_count, bool has_parts
);
bool keyfold_cxf_keep_address_text(
    const uint8_t *label_utf8, size_t label_len, bool structured, bool has_section
);
/* Item-local CXF identifier for a retained field. Pass plain_text for a text field.
 * Ordinary fields return an empty buffer. Free with keyfold_buffer_free. */
int32_t keyfold_cxf_exchange_field_id(
    const uint8_t *field_id_utf8, size_t field_id_len, size_t index, bool plain_text, KeyfoldBuffer *out_id
);
bool keyfold_is_default_totp_label(
    const uint8_t *label_utf8,
    size_t label_len
);
/* Whole OTP field for system exchange. JSON array of {secret (base64url),
 * algorithm, period, digits, issuer, account}. Free with keyfold_buffer_free. */
int32_t keyfold_parse_exchange_otps(
    const uint8_t *input_utf8, size_t input_len, KeyfoldBuffer *out_json_utf8
);
int32_t keyfold_parse_single_otp_import(
    const uint8_t *input_utf8,
    size_t input_len,
    KeyfoldBuffer *out_json_utf8
);
/* Stable UUID assigned by core to an item's protected primary username field.
 * Returned pointer refers to static NUL-terminated storage owned by the library; do NOT free. */
const char *keyfold_primary_protected_username_field_id(void);
/* For database and server saves without a primary host. The last two flags describe the stored record. */
bool keyfold_can_save_unbound_endpoint(bool import_write, bool same_kind, bool had_host);
/* Custom field editing. Only submit the field identifier and type flag, never the value. */
bool keyfold_field_preserves_whitespace(const uint8_t *field_id_utf8, size_t field_id_len, bool secret);
/* Validate a URL being edited according to its original role. */
bool keyfold_field_accepts_url_edit(const uint8_t *field_id_utf8, size_t field_id_len,
                                    const uint8_t *url_utf8, size_t url_len);
/* databaseName is always the literal value. Only dbUriPath is URI-encoded. */
/* Authorized CLI only. Sensitive JSON request with host, port, dbEngine,
 * databaseName, username, password, sslMode and fields: [{id,value}].
 * Returns a sensitive JSON string map of DB_* and (if bound) DATABASE_URL.
 * Do not use for display. Free output with keyfold_buffer_free. */
int32_t keyfold_database_cli_environment(const uint8_t *request_utf8, size_t request_len,
                                         KeyfoldBuffer *out_json_utf8);
/* Sensitive JSON {host,port,jumpHost,username,fields:[{id,value}]}.
 * Returns {host,port,displayPort,command,hint}. Show only displayPort and hint.
 * An unbound server has no command. Free output with keyfold_buffer_free. */
int32_t keyfold_resolve_ssh_connection(const uint8_t *request_utf8, size_t request_len,
                                       KeyfoldBuffer *out_json_utf8);
/* previous contains host, port, dbEngine and databaseName. fieldIds is the
 * array of extra field IDs being saved. Send IDs only, never their values.
 * {previous,fieldIds,serverAddress} returns host, port and username, or {} if invalid.
 * {previous,fieldIds,address,dbEngine,sslMode} returns the parsed fields, sslMode,
 * username and password, or {} for an invalid address (reject the edit).
 * {previous,fieldIds:[],savedHost} returns {id,fieldType,label,value} to retain on a manual
 * edit, or {} if there is none. Keep the returned id, which carries the field's role.
 * Treat request and response as sensitive.
 * Free output with keyfold_buffer_free. */
int32_t keyfold_resolve_endpoint_edit(const uint8_t *request_utf8, size_t request_len,
                                     KeyfoldBuffer *out_json_utf8);
/* Plan a command line edit of one item. Input JSON {kind,current,fieldIds,set,clear}: current has
 * every key of core item_edit::ItemField (domains is an array, the others are strings), fieldIds
 * are the IDs of its extra fields without their values, set and clear come from the caller as is.
 * Returns {item,changes,changed}: the values to save, [{field,before,after,secret,cleared}] to show
 * for approval, and the keys whose saved value differs. Reveal changed only once the caller may know
 * what is stored. A refused edit returns {error,detail} instead. Carry over everything that is not
 * in current. Treat request and response as sensitive.
 * Free output with keyfold_buffer_free. */
int32_t keyfold_plan_item_edit(const uint8_t *request_utf8, size_t request_len,
                              KeyfoldBuffer *out_json_utf8);
/* Check a save_item request of the command line before asking for approval. Input is that request
 * as JSON. Returns {changes}, as keyfold_plan_item_edit does, or {error,detail} for a request that
 * must not be put to the user. Sites are shown as they are saved. Treat the request as sensitive.
 * Free output with keyfold_buffer_free. */
int32_t keyfold_describe_new_item(const uint8_t *request_utf8, size_t request_len,
                                 KeyfoldBuffer *out_json_utf8);
/* Display-only endpoint. Input JSON {host,port,jumpHost,dbEngine,databaseName,fieldIds:[]}
 * includes field identifiers only, never protected values. Output JSON
 * {host,uriHost,port,dbDisplayPort,serverPort,jumpHost,dbEngine,databaseName,dbUriPath,
 * defaultDbPort,dbScheme,dbAuthority,dbHostPrefix}. dbDisplayPort includes invalid visible
 * source text for inspection only. A concealed engine label stays empty even when
 * the editor needs a protocol in dbHostPrefix. Free with keyfold_buffer_free. */
int32_t keyfold_display_dev_endpoint(
    const uint8_t *request_utf8, size_t request_len, KeyfoldBuffer *out_json_utf8
);

#ifdef __cplusplus
}
#endif

#endif /* KEYFOLD_FFI_H */
