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

/* ---- Secret Key, Vault ID & Root Key ---- */
int32_t keyfold_generate_secret_key(uint8_t out_key[32]);
int32_t keyfold_format_secret_key(const uint8_t key[32], KeyfoldBuffer *out_utf8);
int32_t keyfold_parse_secret_key(const uint8_t *utf8_ptr, size_t utf8_len, uint8_t out_key[32]);
int32_t keyfold_generate_root_key(uint8_t out_root[32]);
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

/* ---- Extensible Vault Migration Engine (1Password .1pux/.csv/op CLI + Reserved Providers) ---- */
int32_t keyfold_migration_providers_json(KeyfoldBuffer *out_json_utf8);
int32_t keyfold_migration_parse(
    const uint8_t *provider_id_utf8,
    size_t provider_id_len,
    const uint8_t *filename_utf8,
    size_t filename_len,
    const uint8_t *input_ptr,
    size_t input_len,
    KeyfoldBuffer *out_preview_json_utf8
);
int32_t keyfold_migration_shred_file(
    const uint8_t *path_utf8,
    size_t path_len
);

#ifdef __cplusplus
}
#endif

#endif /* KEYFOLD_FFI_H */
