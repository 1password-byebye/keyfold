//! Passkey rules: when two records are the same passkey, how they combine, and which
//! passkeys the vault already holds.
//!
//! A passkey is named by its site and its credential id. It always stays with the item it
//! came in: the engine never moves a passkey to another login.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::MigratedVaultItem;

use super::model::*;
use super::predicates::*;
use super::store::ERR_PASSKEY_CONFLICT;

/// Site (lowercased) and credential id.
pub(super) type PasskeyName = (String, String);

pub(super) fn passkey_name(pk: &PasskeyRecord) -> PasskeyName {
    (pk.rp_id.to_ascii_lowercase(), pk.credential_id.clone())
}

/// Complete timestamps only after the caller has matched the same private key.
/// Sync keeps the selected branch's creation time. Imports keep the known registration time.
pub fn completed_passkey_times(created: i64, last_used: i64, other_created: i64, other_used: i64) -> (i64, i64) {
    let creation = if created <= 0 && other_created > 0 { other_created } else { created };
    (creation, last_used.max(other_used))
}

/// The incoming copy of a passkey, completed with what the stored copy of the same passkey
/// (same private key) knows and the incoming one does not.
fn completed_from_stored(incoming: &PasskeyRecord, stored: &PasskeyRecord) -> PasskeyRecord {
    let mut pk = incoming.clone();
    // CXF supplies no registration origin. Its RP-based fallback must not
    // replace the native app or web origin recorded at registration.
    if !stored.origin.trim().is_empty() {
        pk.origin.clone_from(&stored.origin);
    }
    pk.hmac_secret = merge_compatible_hmac(&stored.hmac_secret, &incoming.hmac_secret);
    if pk.user_handle.is_empty() {
        pk.user_handle = stored.user_handle.clone();
    }
    if pk.user_name.is_empty() {
        pk.user_name = stored.user_name.clone();
    }
    if pk.user_display_name.is_empty() {
        pk.user_display_name = stored.user_display_name.clone();
    }
    if pk.rp_name.is_empty() {
        pk.rp_name = stored.rp_name.clone();
    }
    // Creation is immutable for a given key. A CXF item date may also be
    // rounded to seconds. Fill an unknown date and keep the latest known use.
    (pk.created_at_ms, pk.last_used_at_ms) = completed_passkey_times(
        stored.created_at_ms, stored.last_used_at_ms, pk.created_at_ms, pk.last_used_at_ms,
    );
    pk
}

/// The passkeys of a login after an incoming item was written over it: everything it had,
/// plus the incoming ones. A passkey both sides have is completed field by field. The same
/// passkey under another private key is a conflict, and nothing is merged.
pub(super) fn merged_passkeys(
    stored: &[PasskeyRecord],
    incoming: &[PasskeyRecord],
) -> Result<Vec<PasskeyRecord>, String> {
    let mut by_name: BTreeMap<PasskeyName, PasskeyRecord> =
        stored.iter().map(|pk| (passkey_name(pk), pk.clone())).collect();
    for pk in incoming {
        match by_name.entry(passkey_name(pk)) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(pk.clone());
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                if slot.get().private_key_pkcs8 != pk.private_key_pkcs8 {
                    return Err(ERR_PASSKEY_CONFLICT.to_string());
                }
                let completed = completed_from_stored(pk, slot.get());
                slot.insert(completed);
            }
        }
    }
    Ok(by_name.into_values().collect())
}

/// Every passkey the identity holds, by name: on the items the merge works on, in any
/// vault, and on what is set aside from it (archive, trash, unresolved versions of an
/// item). Private keys are kept as digests: the table only has to tell "the same key" from
/// "another key".
pub(super) struct StoredPasskeys {
    key_digests: HashMap<PasskeyName, Vec<[u8; 32]>>,
    /// Passkeys the incoming batch itself brings under two private keys, on one item or on
    /// two. Every item that brings one of them is refused, so which of them comes first
    /// decides nothing.
    contradicted: HashSet<PasskeyName>,
}

impl StoredPasskeys {
    /// The table for a commit of `incoming` into a vault that holds `items` and, set aside,
    /// `set_aside`.
    pub(super) fn of(items: &[LoginItem], set_aside: &[PasskeyRecord], incoming: &[MigratedVaultItem]) -> Self {
        let mut first_key: HashMap<PasskeyName, [u8; 32]> = HashMap::new();
        let mut contradicted = HashSet::new();
        for pk in incoming.iter().flat_map(|item| &item.passkeys) {
            let name = passkey_name(pk);
            let digest = pk.key_digest();
            if *first_key.entry(name.clone()).or_insert(digest) != digest {
                contradicted.insert(name);
            }
        }
        let mut table = Self { key_digests: HashMap::new(), contradicted };
        table.read_vault(items, set_aside);
        table
    }

    /// Takes a new reading of the vault. What the incoming batch contradicts itself on stays.
    pub(super) fn read_vault(&mut self, items: &[LoginItem], set_aside: &[PasskeyRecord]) {
        self.key_digests.clear();
        for item in items {
            self.add(item);
        }
        for pk in set_aside {
            self.note(pk);
        }
    }

    fn note(&mut self, pk: &PasskeyRecord) {
        let digest = pk.key_digest();
        let known = self.key_digests.entry(passkey_name(pk)).or_default();
        if !known.contains(&digest) {
            known.push(digest);
        }
    }

    /// Records the passkeys of an item as stored now. The engine never removes a passkey and
    /// never replaces a private key, so between two readings of the vault the table only grows.
    pub(super) fn add(&mut self, item: &LoginItem) {
        if item.item_kind != VaultItemKind::Login {
            return;
        }
        for pk in &item.passkeys {
            self.note(pk);
        }
    }

    pub(super) fn conflicts_with(&self, item: &MigratedVaultItem) -> bool {
        item.has_passkey_conflict || self.hold_another_key_for(&item.passkeys)
            || item.rejected_passkey_checks.iter().any(|check| {
                let name = (check.rp_id.to_ascii_lowercase(), check.credential_id.clone());
                self.contradicted.contains(&name)
                    || self.key_digests.get(&name).is_some_and(|known|
                        known.iter().any(|d| crate::base64url_encode(d) != check.key_digest))
            })
    }

    /// Whether one of `incoming` is already held under another private key, by an item of
    /// the vault or by something set aside from it, or is brought under two private keys by
    /// the batch being committed. Which key the site accepts
    /// cannot be told from here, so the item that brings such a passkey is not stored at all.
    pub(super) fn hold_another_key_for(&self, incoming: &[PasskeyRecord]) -> bool {
        incoming.iter().any(|pk| {
            let name = passkey_name(pk);
            let digest = pk.key_digest();
            self.contradicted.contains(&name)
                || self.key_digests.get(&name).is_some_and(|known| known.iter().any(|d| *d != digest))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passkey(rp: &str, cred: &str, key: &str) -> PasskeyRecord {
        let mut pk = PasskeyRecord::default();
        pk.credential_id = cred.into();
        pk.rp_id = rp.into();
        pk.private_key_pkcs8 = key.into();
        pk
    }

    fn login(id: &str, passkeys: Vec<PasskeyRecord>) -> LoginItem {
        let mut item = LoginItem::default();
        item.id = id.into();
        item.item_kind = VaultItemKind::Login;
        item.passkeys = passkeys;
        item
    }

    #[test]
    fn another_key_for_a_stored_passkey_is_a_conflict_wherever_it_is_stored() {
        let table = StoredPasskeys::of(&[login("a", vec![passkey("Example.com", "c1", "key-1")])], &[], &[]);
        assert!(!table.hold_another_key_for(&[passkey("example.com", "c1", "key-1")]));
        assert!(table.hold_another_key_for(&[passkey("example.com", "c1", "key-2")]));
        // Another credential id, or another site, is another passkey.
        assert!(!table.hold_another_key_for(&[passkey("example.com", "c2", "key-2")]));
        assert!(!table.hold_another_key_for(&[passkey("example.org", "c1", "key-2")]));
        // A batch that brings one passkey under two keys contradicts itself, whether the two
        // are on one item or on two: every item that brings it is refused, the first as well.
        let incoming = |passkeys: Vec<PasskeyRecord>| {
            let mut item = MigratedVaultItem::default();
            item.passkeys = passkeys;
            item
        };
        let one_item = [incoming(vec![passkey("a.com", "c", "k1"), passkey("A.com", "c", "k2")])];
        assert!(StoredPasskeys::of(&[], &[], &one_item).hold_another_key_for(&one_item[0].passkeys));
        let two_items = [
            incoming(vec![passkey("a.com", "c", "k1")]),
            incoming(vec![passkey("a.com", "c", "k2")]),
            incoming(vec![passkey("a.com", "other", "k3")]),
        ];
        let table = StoredPasskeys::of(&[], &[], &two_items);
        assert!(table.hold_another_key_for(&two_items[0].passkeys));
        assert!(table.hold_another_key_for(&two_items[1].passkeys));
        assert!(!table.hold_another_key_for(&two_items[2].passkeys));
        // What is set aside (archive, trash, an unresolved version) counts like what is
        // stored, and a new reading of the vault takes a new reading of it as well.
        let mut table = StoredPasskeys::of(&[], &[passkey("Aside.com", "c", "k1")], &[]);
        assert!(!table.hold_another_key_for(&[passkey("aside.com", "c", "k1")]));
        assert!(table.hold_another_key_for(&[passkey("aside.com", "c", "k2")]));
        table.read_vault(&[], &[]);
        assert!(!table.hold_another_key_for(&[passkey("aside.com", "c", "k2")]));
        // The same passkey twice under one key is no contradiction.
        let same = [incoming(vec![passkey("a.com", "c", "k1"), passkey("a.com", "c", "k1")])];
        assert!(!StoredPasskeys::of(&[], &[], &same).hold_another_key_for(&same[0].passkeys));
    }

    #[test]
    fn merging_keeps_what_is_stored_and_completes_a_shared_passkey() {
        let mut stored = passkey("example.com", "c1", "key-1");
        stored.hmac_secret = "uv".into();
        stored.user_name = "alice".into();
        let mut again = passkey("example.com", "c1", "key-1");
        again.hmac_secret = ":nouv".into();
        let merged = merged_passkeys(&[stored.clone()], &[again, passkey("example.com", "c2", "key-2")])
            .unwrap_or_default();
        assert_eq!(merged.len(), 2);
        let shared = merged.iter().find(|pk| pk.credential_id == "c1").cloned().unwrap_or_default();
        assert_eq!(shared.hmac_secret, "uv:nouv");
        assert_eq!(shared.user_name, "alice");
        assert_eq!(shared.private_key_pkcs8, "key-1");

        let conflict = merged_passkeys(&[stored], &[passkey("example.com", "c1", "key-9")]);
        assert_eq!(conflict, Err(ERR_PASSKEY_CONFLICT.to_string()));
    }
}
