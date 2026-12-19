//! What makes two items "the same item", and the table of stored items by that identity.

use std::collections::{BTreeMap, BTreeSet};

use crate::domain::passkey_autofill_domain;
use crate::{MigratedFieldSection, MigratedPasskey, MigratedVaultItem};

use super::model::*;
use super::predicates::*;

pub(super) fn convert_sections(raw_sections: &[MigratedFieldSection]) -> Vec<FieldSection> {
    if raw_sections.is_empty() {
        return vec![FieldSection {
            id: new_id(),
            name: String::new(),
            fields: Vec::new(),
        }];
    }
    let mut emitted_primary_username = false;
    raw_sections
        .iter()
        .map(|sec| FieldSection {
            id: new_id(),
            name: sec.name.clone(),
            fields: sec
                .fields
                .iter()
                .map(|f| {
                    let is_primary_protected = !emitted_primary_username
                        && f.is_primary_username
                        && f.field_type == "password"
                        && !f.value.trim().is_empty();
                    if is_primary_protected {
                        emitted_primary_username = true;
                    }
                    ExtraField {
                        id: if is_primary_protected {
                            crate::PRIMARY_PROTECTED_USERNAME_FIELD_ID.to_string()
                        } else {
                            new_id()
                        },
                        field_type: match f.field_type.as_str() {
                            "question" => ExtraFieldType::Question,
                            "password" => ExtraFieldType::Password,
                            "otp" => ExtraFieldType::Otp,
                            "url" => ExtraFieldType::Url,
                            "email" => ExtraFieldType::Email,
                            "tel" => ExtraFieldType::Tel,
                            "address" => ExtraFieldType::Address,
                            _ => ExtraFieldType::Text,
                        },
                        label: f.label.clone(),
                        value: f.value.clone(),
                        region: f.region.clone(),
                        postal: f.postal.clone(),
                    }
                })
                .collect(),
        })
        .collect()
}

/// Whether an incoming item brings a password or a one-time code of its own.
pub(super) fn incoming_has_login_secret(item: &MigratedVaultItem) -> bool {
    !item.password.is_empty()
        || !item.totp_secret.trim().is_empty()
        || item
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "otp" && !f.value.trim().is_empty())
}

/// The addresses an incoming item is stored with. Servers and databases have none. A login
/// made of passkeys alone is also found at the sites of its passkeys. A login with a password
/// or a one-time code keeps exactly the addresses its source gave it, so its secrets are
/// never offered on a site the source did not name.
pub(super) fn incoming_domains(item: &MigratedVaultItem) -> Vec<String> {
    let kind = VaultItemKind::from_raw(&item.item_kind);
    if matches!(kind, VaultItemKind::Server | VaultItemKind::Database) {
        return Vec::new();
    }
    let mut domains = item.domains.clone();
    if kind == VaultItemKind::Login && !incoming_has_login_secret(item) {
        let mut known: BTreeSet<String> = domains.iter().map(|d| d.to_ascii_lowercase()).collect();
        for pk in &item.passkeys {
            if let Some(host) = passkey_autofill_domain(&pk.rp_id)
                && known.insert(host.clone())
            {
                domains.push(host);
            }
        }
    }
    domains
}

/// How two items' primary account name is compared for deduplication.
///
/// Visible usernames are compared verbatim (after trimming outer whitespace). When an item's
/// visible `username` is empty because its primary username was concealed/protected in `sections`,
/// we compare a domain-separated SHA-256 digest of the trimmed protected username so distinct
/// hidden accounts (`alice` vs `bob`) never collide or overwrite each other while keeping the
/// concealed value out of plaintext and `Debug` output (`F1117`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DedupAccount {
    Plain(String),
    Protected([u8; 32]),
}

fn protected_account_digest(trimmed: &str) -> [u8; 32] {
    let mut input = Vec::with_capacity(40 + trimmed.len());
    input.extend_from_slice(b"keyfold-dedup-protected-username-v1\0");
    input.extend_from_slice(trimmed.as_bytes());
    let digest = keyfold_crypto::sha256_bytes(&input);
    zeroize::Zeroize::zeroize(&mut input);
    digest
}

fn resolve_account(username: &str, protected_primary: Option<&str>) -> DedupAccount {
    // User names are compared exactly: `Alice` and `alice` are two accounts. The blanks
    // around one are not part of it: every platform removes them when it stores an item.
    let trimmed = username.trim();
    if !trimmed.is_empty() {
        return DedupAccount::Plain(trimmed.to_string());
    }
    match protected_primary.map(str::trim).filter(|s| !s.is_empty()) {
        Some(protected) => DedupAccount::Protected(protected_account_digest(protected)),
        None => DedupAccount::Plain(String::new()),
    }
}

/// The identity of an item: two items with equal identities are the same item to the three
/// duplicate policies. Fields are kept apart, so `orders|svc` + `alice` never equals
/// `orders` + `svc|alice`.
///
/// A login made of passkeys alone and a login with a password are never the same item, even
/// for one account on one site: each is stored as its own item, and neither is ever merged
/// into the other.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct MigrationDedupKey {
    vault_scope: String,
    kind_tag: u8,
    passkey_only: bool,
    scope_primary: String,
    scope_secondary: String,
    scope_tertiary: String,
    account: DedupAccount,
    title: String,
}

/// Domainless passkey-only logins still have a site for duplicate detection.
fn dedup_sites<'a>(domains: &'a [String], passkeys: &'a [MigratedPasskey], passkey_only: bool) -> &'a [String] {
    if passkey_only && domains.is_empty() && let Some(pk) = passkeys.first() {
        return std::slice::from_ref(&pk.rp_id);
    }
    domains
}

/// The identity of a stored item within `vault_scope` (a vault id, or empty for "any vault").
pub(super) fn key_of_stored(item: &LoginItem, vault_scope: &str) -> MigrationDedupKey {
    let passkey_only = item.item_kind == VaultItemKind::Login
        && !item.passkeys.is_empty()
        && item.password.is_empty()
        && !item
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == ExtraFieldType::Otp && !f.value.trim().is_empty());
    let protected_primary = item
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .find(|f| {
            f.field_type == ExtraFieldType::Password
                && f.id.eq_ignore_ascii_case(crate::PRIMARY_PROTECTED_USERNAME_FIELD_ID)
                && !f.value.trim().is_empty()
        })
        .map(|f| f.value.as_str());
    let account = resolve_account(&item.username, protected_primary);
    identity(
        vault_scope,
        item.item_kind,
        passkey_only,
        dedup_sites(&item.domains, &item.passkeys, passkey_only),
        &item.dev_meta,
        account,
        &item.title,
    )
}

/// The identity of an incoming item within `vault_scope`, worked out from what it would be
/// stored as.
pub(super) fn key_of_incoming(item: &MigratedVaultItem, vault_scope: &str) -> MigrationDedupKey {
    let kind = VaultItemKind::from_raw(&item.item_kind);
    let passkey_only =
        kind == VaultItemKind::Login && !item.passkeys.is_empty() && !incoming_has_login_secret(item);
    let protected_primary = item
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .find(|f| {
            f.field_type == "password"
                && f.is_primary_username
                && !f.value.trim().is_empty()
        })
        .map(|f| f.value.as_str());
    let account = resolve_account(&item.username, protected_primary);
    identity(
        vault_scope,
        kind,
        passkey_only,
        dedup_sites(&incoming_domains(item), &item.passkeys, passkey_only),
        &item.dev_meta,
        account,
        &item.title,
    )
}

fn identity(
    vault_scope: &str,
    kind: VaultItemKind,
    passkey_only: bool,
    domains: &[String],
    dev_meta: &DevCredentialMeta,
    account: DedupAccount,
    title: &str,
) -> MigrationDedupKey {
    // Titles are compared without regard to case in any script (`Почта` is `почта`), and so
    // that a letter whose capital is two letters still matches (`Straße` is `STRASSE`):
    // capitals first, then small letters, in composed form. This is the one place that
    // decides it, so every platform gets the same answer. User names are a different matter:
    // apart from the blanks around them, which no platform stores, they are compared exactly.
    let title_low = keyfold_crypto::normalize_nfc_lowercase(&title.trim().to_uppercase());
    let primary_domain = domains.first().map(String::as_str).unwrap_or("");
    let endpoint = crate::resolve_dev_endpoint(&dev_meta.host, &dev_meta.port);
    let host = endpoint.host.trim().to_ascii_lowercase();
    let port = endpoint.port.trim().to_ascii_lowercase();
    let (kind_tag, scope_primary, scope_secondary, scope_tertiary) = match kind {
        VaultItemKind::Login => (0u8, primary_domain.trim().to_ascii_lowercase(), String::new(), String::new()),
        // A server or database without a host is stored under a placeholder host.
        VaultItemKind::Server => (
            1u8,
            if host.is_empty() {
                SERVER_HOST_PLACEHOLDER.to_string()
            } else {
                host
            },
            // Unify omitted Server port with default SSH port 22 (`F1273`).
            if port.is_empty() {
                "22".to_string()
            } else {
                port
            },
            String::new(),
        ),
        VaultItemKind::Database => {
            let db_meta = crate::resolve_dev_database(
                &dev_meta.host,
                &dev_meta.db_engine,
                &dev_meta.database_name,
            );
            let db_port = if port.is_empty() {
                db_meta.default_port.to_string()
            } else {
                port
            };
            // Database names are case sensitive (PostgreSQL `Orders` is not `orders`).
            // When explicit `database_name` is empty, retain any DSN path database name (`F1275`/`F1291`).
            (
                2u8,
                if host.is_empty() {
                    DATABASE_HOST_PLACEHOLDER.to_string()
                } else {
                    host
                },
                db_port,
                db_meta.database_name,
            )
        }
        // API credentials and notes are told apart by title and by the full set of addresses.
        VaultItemKind::ApiCredential => {
            (3u8, title_low.clone(), canonical_domains_scope_key(domains, primary_domain), String::new())
        }
        VaultItemKind::SecureNote => {
            (4u8, title_low.clone(), canonical_domains_scope_key(domains, primary_domain), String::new())
        }
    };
    MigrationDedupKey {
        vault_scope: vault_scope.to_string(),
        kind_tag,
        passkey_only,
        scope_primary,
        scope_secondary,
        scope_tertiary,
        account,
        title: title_low,
    }
}

/// The host a server without one is stored under.
pub(super) const SERVER_HOST_PLACEHOLDER: &str = "ssh-key";
/// The host a database without one is stored under.
pub(super) const DATABASE_HOST_PLACEHOLDER: &str = "db-host";

/// Which stored items answer for each identity. It describes one reading of the vault and
/// is built again whenever the vault is read again.
///
/// Two stored items can share an identity (the vault allows duplicates). All of them are
/// kept, so when one changes its identity or goes away the others still answer for theirs.
pub(super) struct DedupIndex {
    holders: BTreeMap<MigrationDedupKey, Vec<String>>,
    key_by_id: BTreeMap<String, MigrationDedupKey>,
}

impl DedupIndex {
    pub(super) fn of(items: &[LoginItem]) -> Self {
        let mut index = Self { holders: BTreeMap::new(), key_by_id: BTreeMap::new() };
        for ex in items {
            // Unresolved sync-conflicted items stay out of dedup/overwrite targets (`F875`):
            // their passkeys still participate in conflict checks via `StoredPasskeys`.
            if !ex.in_conflict {
                index.insert(ex.id.clone(), key_of_stored(ex, &ex.vault_id));
            }
        }
        index
    }

    /// The item that answers for `key`: the one most recently filed under it.
    pub(super) fn holder(&self, key: &MigrationDedupKey) -> Option<&str> {
        self.holders.get(key).and_then(|ids| ids.last()).map(String::as_str)
    }

    /// Files `saved` under the identity it has now.
    pub(super) fn refresh(&mut self, saved: &LoginItem) {
        if saved.in_conflict {
            self.forget(&saved.id);
            return;
        }
        let new_key = key_of_stored(saved, &saved.vault_id);
        if self.key_by_id.get(&saved.id) == Some(&new_key) {
            return;
        }
        self.forget(&saved.id);
        self.insert(saved.id.clone(), new_key);
    }

    fn forget(&mut self, id: &str) {
        let Some(old_key) = self.key_by_id.remove(id) else {
            return;
        };
        if let Some(ids) = self.holders.get_mut(&old_key) {
            // The item being re-filed is nearly always the one that answered, the last one.
            if let Some(pos) = ids.iter().rposition(|held| held == id) {
                ids.remove(pos);
            }
            if ids.is_empty() {
                self.holders.remove(&old_key);
            }
        }
    }

    fn insert(&mut self, id: String, key: MigrationDedupKey) {
        self.holders.entry(key.clone()).or_default().push(id.clone());
        self.key_by_id.insert(id, key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MigratedPasskey;

    fn stored(id: &str, username: &str) -> LoginItem {
        let mut item = LoginItem::default();
        item.id = id.into();
        item.vault_id = "v".into();
        item.item_kind = VaultItemKind::Login;
        item.domains = vec!["example.com".into()];
        item.username = username.into();
        item
    }

    fn identity_of(item: &LoginItem) -> MigrationDedupKey {
        key_of_stored(item, &item.vault_id)
    }

    #[test]
    fn an_item_that_shares_an_identity_still_answers_after_its_twin_changes() {
        // Two stored logins with one identity, as "keep both" leaves them.
        let (first, second) = (stored("a", "alice"), stored("b", "alice"));
        let identity = identity_of(&first);
        let mut index = DedupIndex::of(&[first, second]);
        assert_eq!(index.holder(&identity), Some("b"));

        // The one that answered gets another user name: its twin answers from now on.
        let renamed = stored("b", "bob");
        index.refresh(&renamed);
        assert_eq!(index.holder(&identity), Some("a"));
        assert_eq!(index.holder(&identity_of(&renamed)), Some("b"));

        // Filing an unchanged item again changes nothing.
        index.refresh(&stored("a", "alice"));
        assert_eq!(index.holder(&identity), Some("a"));
    }

    #[test]
    fn titles_are_the_same_whatever_their_case_and_user_names_only_when_equal() {
        let titled = |title: &str, username: &str| {
            let mut item = stored("a", username);
            item.title = title.into();
            identity_of(&item)
        };
        assert_eq!(titled("Mail", "alice"), titled(" mail ", "alice"));
        assert_eq!(titled("Почта", "alice"), titled("почта", "alice"));
        assert_eq!(titled("Çalışma", "alice"), titled("çalışma", "alice"));
        // A capital that is two letters, and the same letter composed and decomposed.
        assert_eq!(titled("Straße", "alice"), titled("STRASSE", "alice"));
        assert_eq!(titled("Caf\u{e9}", "alice"), titled("CAFE\u{301}", "alice"));
        // The blanks around a user name are not stored and so are not part of it.
        assert_eq!(titled("Mail", "alice "), titled("Mail", "alice"));
        assert_ne!(titled("Почта", "alice"), titled("Почта", "Alice"));
        assert_ne!(titled("Почта", "алиса"), titled("Почта", "Алиса"));
    }

    #[test]
    fn a_login_made_of_passkeys_alone_is_never_the_same_item_as_one_with_a_password() {
        let mut passkey = MigratedPasskey::default();
        passkey.credential_id = "c1".into();
        passkey.rp_id = "example.com".into();
        let mut with_password = stored("a", "alice");
        with_password.password = "pw".into();
        let mut passkey_only = stored("b", "alice");
        passkey_only.passkeys = vec![passkey.clone()];
        assert_ne!(identity_of(&with_password), identity_of(&passkey_only));

        // A password login that also holds a passkey is still a password login.
        let mut both = stored("c", "alice");
        both.password = "pw".into();
        both.passkeys = vec![passkey.clone()];
        assert_eq!(identity_of(&with_password), identity_of(&both));

        // An incoming item is judged by what it would be stored as: without addresses of
        // its own, a passkey-only login is found at the site of its passkey.
        let mut incoming = MigratedVaultItem::default();
        incoming.item_kind = "login".into();
        incoming.username = "alice".into();
        incoming.passkeys = vec![passkey];
        assert_eq!(key_of_incoming(&incoming, "v"), identity_of(&passkey_only));
        assert_eq!(incoming_domains(&incoming), vec!["example.com".to_string()]);
    }
}
