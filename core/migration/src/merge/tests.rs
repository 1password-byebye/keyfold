//! The engine against an in-memory vault: directly, and through the JSON session that Apple
//! and Android drive. The rule-by-rule cases stay in the platform end-to-end suites, which
//! now all exercise this one implementation.

use std::collections::BTreeMap;

use crate::json::{JsonValue, jstr, obj, parse_json};
use crate::{MigratedPasskey, MigratedVaultItem};

use super::*;

#[derive(Default)]
struct MemoryStore {
    vaults: Vec<VaultRecord>,
    items: Vec<LoginItem>,
    /// Passkeys of what the vault set aside: archive, trash, unresolved versions.
    set_aside_passkeys: Vec<MigratedPasskey>,
    next: usize,
    /// Edits applied behind the engine's back right before the next save.
    concurrent_edits: Vec<(String, String)>,
    loads: usize,
    /// The session is lost once this many items have been handled.
    lock_after: Option<usize>,
    /// The session is lost when the vault is read for this many-th time.
    lock_at_load: Option<usize>,
    /// An item another device adds once this many items have been handled.
    arrival: Option<(usize, LoginItem)>,
    /// Passkeys that are set aside by the time that item arrives.
    set_aside_on_arrival: Vec<MigratedPasskey>,
    /// A vault name the store will not create.
    refused_vault: Option<String>,
    /// Whether the refused vault turns out to exist by then (someone else just made it).
    refused_vault_exists_by_then: bool,
    vault_requests: usize,
    refuse_favorite: bool,
}

impl MemoryStore {
    fn with_default_vault() -> Self {
        let mut s = Self::default();
        s.vaults.push(VaultRecord { id: "v-default".into(), name: "Personal".into(), is_default: true, ..VaultRecord::default() });
        s
    }

    fn tag(&mut self, prefix: &str) -> String {
        self.next += 1;
        format!("{prefix}-{}", self.next)
    }

    fn login(&self, username: &str) -> &LoginItem {
        self.items.iter().find(|i| i.username == username).expect("login present")
    }
}

impl MergeStore for MemoryStore {
    fn load(&mut self) -> Result<StoreState, StoreError> {
        self.loads += 1;
        if self.lock_at_load == Some(self.loads) {
            return Err(StoreError::fatal("locked"));
        }
        Ok(StoreState {
            vaults: self.vaults.clone(),
            default_vault_id: self.vaults.iter().find(|v| v.is_default).map(|v| v.id.clone()),
            items: self.items.clone(),
            set_aside_passkeys: self.set_aside_passkeys.clone(),
        })
    }

    fn checkpoint(&mut self, done: usize, _total: usize) -> Result<bool, StoreError> {
        if self.lock_after.is_some_and(|n| done >= n) {
            return Err(StoreError::fatal("locked"));
        }
        if self.arrival.as_ref().is_some_and(|(at, _)| done == *at)
            && let Some((_, item)) = self.arrival.take()
        {
            self.items.push(item);
            self.set_aside_passkeys.append(&mut self.set_aside_on_arrival);
            return Ok(true);
        }
        Ok(false)
    }

    fn create_vault(&mut self, req: &CreateVaultRequest) -> Result<VaultRecord, StoreError> {
        self.vault_requests += 1;
        if self.refused_vault.as_deref() == Some(req.name.as_str()) {
            if self.refused_vault_exists_by_then {
                let id = self.tag("v-elsewhere");
                self.vaults.push(VaultRecord { id, name: req.name.clone(), ..VaultRecord::default() });
            }
            return Err(StoreError::item("vault name refused"));
        }
        let v = VaultRecord {
            id: self.tag("v"),
            name: req.name.clone(),
            notes: req.notes.clone(),
            is_default: req.mark_as_default,
            ..VaultRecord::default()
        };
        self.vaults.push(v.clone());
        Ok(v)
    }

    fn save_item(&mut self, req: &SaveRequest) -> Result<SaveOutcome, StoreError> {
        for (id, notes) in std::mem::take(&mut self.concurrent_edits) {
            let rev = self.tag("r");
            if let Some(it) = self.items.iter_mut().find(|i| i.id == id) {
                it.notes = notes;
                it.revision = rev;
            }
        }
        let mut next = req.item.clone();
        next.revision = self.tag("r");
        match req.existing_id.as_deref() {
            Some(id) => {
                let Some(slot) = self.items.iter_mut().find(|i| i.id == id) else {
                    return Err(StoreError::item("gone"));
                };
                if req.expected_revision.as_deref().is_some_and(|exp| exp != slot.revision) {
                    return Ok(SaveOutcome::Stale);
                }
                next.id = id.to_string();
                next.vault_id = slot.vault_id.clone();
                *slot = next.clone();
            }
            None => {
                next.id = self.tag("item");
                self.items.insert(0, next.clone());
            }
        }
        Ok(SaveOutcome::Saved(Box::new(next)))
    }

    fn set_favorite(&mut self, item_id: &str) -> Result<LoginItem, StoreError> {
        if self.refuse_favorite {
            return Err(StoreError::item("favorite not stored"));
        }
        let rev = self.tag("r");
        let it = self.items.iter_mut().find(|i| i.id == item_id).ok_or_else(|| StoreError::item("gone"))?;
        it.is_favorite = true;
        it.revision = rev;
        Ok(it.clone())
    }
}

fn login(domain: &str, username: &str, password: &str) -> MigratedVaultItem {
    let mut item = MigratedVaultItem::default();
    item.item_kind = "login".into();
    item.title = domain.into();
    item.domains = vec![domain.into()];
    item.username = username.into();
    item.password = password.into();
    item
}

fn note(title: &str, body: &str) -> MigratedVaultItem {
    let mut item = MigratedVaultItem::default();
    item.item_kind = "secureNote".into();
    item.title = title.into();
    item.notes = body.into();
    item
}

fn passkey(rp: &str, user: &str, cred: &str) -> MigratedPasskey {
    let mut pk = MigratedPasskey::default();
    pk.credential_id = cred.into();
    pk.rp_id = rp.into();
    pk.user_name = user.into();
    pk.private_key_pkcs8 = format!("key-of-{cred}");
    pk.cose_algorithm = -7;
    pk
}

fn options(policy: &str) -> CommitOptions {
    CommitOptions {
        dedup_policy: policy.into(),
        vault_mode: "preserve".into(),
        target_vault_id: None,
        vault_notes: BTreeMap::new(),
        default_vault_name: "Personal".into(),
        otp_field_label: "One-time code".into(),
        default_item_title: "Imported Item".into(),
    }
}

#[test]
fn the_three_duplicate_policies() {
    let mut store = MemoryStore::with_default_vault();
    let first = [login("example.com", "alice", "pw-1")];
    let r = commit_migration(&mut store, &first, &options("skip")).report;
    assert_eq!((r.imported_count, r.skipped_count, r.failed_count), (1, 0, 0));

    let again = [login("example.com", "alice", "pw-2")];
    let r = commit_migration(&mut store, &again, &options("skip")).report;
    assert_eq!((r.imported_count, r.skipped_count), (0, 1));
    assert_eq!(store.login("alice").password, "pw-1");

    let r = commit_migration(&mut store, &again, &options("overwrite")).report;
    assert_eq!((r.imported_count, r.updated_count), (0, 1));
    assert_eq!(store.items.len(), 1);
    assert_eq!(store.login("alice").password, "pw-2");

    let r = commit_migration(&mut store, &again, &options("keep_both")).report;
    assert_eq!(r.imported_count, 1);
    assert_eq!(store.items.len(), 2);
}

fn passkey_only(domain: &str, username: &str, cred: &str) -> MigratedVaultItem {
    let mut item = login(domain, username, "");
    item.passkeys.push(passkey(domain, username, cred));
    item
}

#[test]
fn a_passkey_only_login_is_stored_beside_the_password_login_in_either_order() {
    for password_first in [true, false] {
        let mut store = MemoryStore::with_default_vault();
        let with_password = login("example.com", "alice", "pw");
        let mut only = passkey_only("example.com", "alice", "cred-1");
        only.notes = "recovery hint".into();
        only.is_favorite = true;
        let batch = if password_first {
            vec![with_password, only.clone()]
        } else {
            vec![only.clone(), with_password]
        };
        let opts = options("skip");

        let r = commit_migration(&mut store, &batch, &opts).report;

        assert_eq!((r.imported_count, r.updated_count, r.failed_count), (2, 0, 0), "password first: {password_first}");
        assert_eq!(store.items.len(), 2, "two items in the file, two items in the vault");
        let password_login = store.items.iter().find(|i| !i.password.is_empty()).expect("password login");
        assert!(password_login.passkeys.is_empty() && password_login.notes.is_empty() && !password_login.is_favorite);
        let passkey_login = store.items.iter().find(|i| !i.passkeys.is_empty()).expect("passkey login");
        assert_eq!(passkey_login.passkeys[0].private_key_pkcs8, "key-of-cred-1");
        assert_eq!(passkey_login.notes, "recovery hint");
        assert!(passkey_login.is_favorite && passkey_login.password.is_empty());

        // The same passkey-only login again is that item, and only that item.
        let r = commit_migration(&mut store, std::slice::from_ref(&only), &options("skip")).report;
        assert_eq!((r.skipped_count, r.imported_count), (1, 0));
        let r = commit_migration(&mut store, std::slice::from_ref(&only), &options("overwrite")).report;
        assert_eq!((r.updated_count, r.imported_count), (1, 0));
        assert_eq!(store.items.len(), 2);
        assert_eq!(store.items.iter().filter(|i| !i.passkeys.is_empty()).count(), 1);
    }
}

#[test]
fn nothing_of_an_item_lands_on_another_item() {
    for policy in ["skip", "overwrite", "keep_both"] {
        let mut store = MemoryStore::with_default_vault();
        // Alice's password login already holds a passkey; Bob has a password login too.
        let mut alice = login("example.com", "alice", "pw");
        alice.notes = "my notes".into();
        alice.passkeys.push(passkey("example.com", "alice", "cred-1"));
        let _ = commit_migration(&mut store, &[alice, login("example.com", "bob", "pw")], &options("skip"));

        // An item made of passkeys alone: the one Alice's login holds, and one for Bob.
        let mut incoming = passkey_only("example.com", "alice", "cred-1");
        incoming.passkeys.push(passkey("example.com", "bob", "cred-b"));
        incoming.notes = "whose hint is this".into();
        incoming.sections.push(field("PIN", "9999"));
        incoming.is_favorite = true;
        let opts = options(policy);
        let r = commit_migration(&mut store, &[incoming], &opts).report;

        assert_eq!((r.imported_count, r.updated_count, r.failed_count), (1, 0, 0), "{policy}");
        assert_eq!(store.items.len(), 3, "{policy}: it is stored whole, as one new item");
        let stored = store.items.iter().find(|i| i.passkeys.len() == 2).expect("the new item");
        assert_eq!(stored.notes, "whose hint is this", "{policy}");
        assert_eq!(field_values(stored), ["PIN=9999"], "{policy}");
        assert!(stored.is_favorite, "{policy}");
        // The logins that were there are exactly as they were.
        let alice = store.items.iter().find(|i| i.username == "alice" && !i.password.is_empty()).expect("alice");
        assert_eq!((alice.notes.as_str(), alice.passkeys.len(), alice.is_favorite), ("my notes", 1, false), "{policy}");
        assert!(field_values(alice).is_empty(), "{policy}");
        let bob = store.login("bob");
        assert!(bob.passkeys.is_empty() && bob.notes.is_empty() && !bob.is_favorite, "{policy}");
    }
}

#[test]
fn an_overwrite_decided_on_an_old_version_is_not_sent_again() {
    let mut store = MemoryStore::with_default_vault();
    let _ = commit_migration(&mut store, &[login("example.com", "alice", "pw")], &options("skip"));
    let id = store.login("alice").id.clone();
    let loads_before = store.loads;

    // Someone edits the login's notes after the engine read it and before it writes.
    // An import holds the vault to itself, so this is the "should never happen" path.
    store.concurrent_edits.push((id, "edited elsewhere".into()));
    let mut incoming = login("example.com", "alice", "pw-2");
    incoming.passkeys.push(passkey("example.com", "alice", "cred-1"));
    let opts = options("overwrite");
    let r = commit_migration(&mut store, &[incoming], &opts).report;

    assert_eq!((r.updated_count, r.failed_count), (0, 1));
    let stored = store.login("alice");
    assert_eq!(stored.notes, "edited elsewhere", "the other edit survives");
    assert_eq!(stored.password, "pw");
    assert!(stored.passkeys.is_empty(), "nothing decided on the old version lands on it");
    assert!(store.loads > loads_before + 1, "the vault was read again");
}

#[test]
fn a_replacement_decided_on_an_old_version_is_not_sent_again() {
    let mut store = MemoryStore::with_default_vault();
    let _ = commit_migration(&mut store, &[note("Wi-Fi", "old body")], &options("skip"));
    let id = store.items[0].id.clone();

    // The note is edited elsewhere after the engine chose to replace it.
    store.concurrent_edits.push((id, "edited elsewhere".into()));
    let opts = options("overwrite");
    let r = commit_migration(&mut store, &[note("Wi-Fi", "new body")], &opts).report;

    assert_eq!((r.updated_count, r.failed_count), (0, 1));
    assert_eq!(store.items.len(), 1);
    assert_eq!(store.items[0].notes, "edited elsewhere", "the newer edit is still there");
}

#[test]
fn an_item_that_arrives_during_the_commit_counts_as_a_duplicate() {
    let mut store = MemoryStore::with_default_vault();
    // After the first item is handled, a sync brings in the very note the second item holds.
    let mut synced = LoginItem::default();
    synced.id = "synced".into();
    synced.vault_id = "v-default".into();
    synced.item_kind = VaultItemKind::SecureNote;
    synced.title = "Wi-Fi".into();
    synced.notes = "body".into();
    synced.revision = "r-synced".into();
    store.arrival = Some((1, synced));

    let batch = [note("Door", "1234"), note("Wi-Fi", "body")];
    let r = commit_migration(&mut store, &batch, &options("skip")).report;

    assert_eq!((r.imported_count, r.skipped_count, r.failed_count), (1, 1, 0));
    assert_eq!(store.items.iter().filter(|i| i.title == "Wi-Fi").count(), 1);
}

#[test]
fn a_source_vault_that_cannot_be_created_fails_its_items_instead_of_moving_them() {
    let mut store = MemoryStore::with_default_vault();
    store.refused_vault = Some("Work".into());
    let mut a = login("example.com", "alice", "pw");
    a.source_vault = "Work".into();
    let mut b = login("example.org", "bob", "pw");
    b.source_vault = "Work".into();
    let c = login("example.net", "carol", "pw");
    let opts = options("skip");

    let r = commit_migration(&mut store, &[a, b, c], &opts).report;

    assert_eq!((r.imported_count, r.failed_count), (1, 2));
    assert_eq!(store.items.len(), 1, "nothing from the refused vault lands in another vault");
    assert_eq!(store.login("carol").vault_id, "v-default");
    assert_eq!(store.vault_requests, 1, "the store is asked once, not once per item");
}

#[test]
fn a_source_vault_made_elsewhere_in_the_meantime_is_used() {
    let mut store = MemoryStore::with_default_vault();
    store.refused_vault = Some("Work".into());
    store.refused_vault_exists_by_then = true;
    let mut a = login("example.com", "alice", "pw");
    a.source_vault = "Work".into();

    let r = commit_migration(&mut store, &[a], &options("skip")).report;

    assert_eq!((r.imported_count, r.failed_count, r.created_vaults_count), (1, 0, 0));
    let work = store.vaults.iter().find(|v| v.name == "Work").expect("vault present").id.clone();
    assert_eq!(store.login("alice").vault_id, work);
}

#[test]
fn a_favorite_mark_that_is_not_stored_is_reported() {
    let mut store = MemoryStore::with_default_vault();
    store.refuse_favorite = true;
    let mut item = login("example.com", "alice", "pw");
    item.is_favorite = true;
    let opts = options("skip");

    let r = commit_migration(&mut store, &[item], &opts).report;

    assert_eq!((r.imported_count, r.failed_count), (1, 1));
    assert_eq!(r.errors.len(), 1);
}

#[test]
fn a_note_that_brings_only_a_password_gets_its_title_as_the_body() {
    let mut store = MemoryStore::with_default_vault();
    let mut item = note("Recovery key", "");
    item.password = "secret".into();

    let r = commit_migration(&mut store, &[item], &options("skip")).report;

    assert_eq!((r.imported_count, r.failed_count), (1, 0));
    let stored = &store.items[0];
    assert_eq!(stored.item_kind, VaultItemKind::SecureNote);
    assert_eq!((stored.notes.as_str(), stored.password.as_str()), ("Recovery key", "secret"));
}

fn field(label: &str, value: &str) -> crate::MigratedFieldSection {
    let mut f = crate::MigratedExtraField::default();
    f.field_type = "text".into();
    f.label = label.into();
    f.value = value.into();
    let mut sec = crate::MigratedFieldSection::default();
    sec.fields.push(f);
    sec
}

fn field_values(item: &LoginItem) -> Vec<String> {
    let mut values: Vec<String> =
        item.sections.iter().flat_map(|s| &s.fields).map(|f| format!("{}={}", f.label, f.value)).collect();
    values.sort();
    values
}

#[test]
fn overwriting_a_login_keeps_its_passkeys_and_adds_the_incoming_ones() {
    let mut store = MemoryStore::with_default_vault();
    let mut first = login("example.com", "alice", "pw");
    first.title = "My bank".into();
    first.notes = "my notes".into();
    first.sections.push(field("PIN", "1234"));
    first.sections.push(field("Branch", "North"));
    first.passkeys.push(passkey("example.com", "alice", "cred-1"));
    let _ = commit_migration(&mut store, &[first], &options("skip"));

    // The same item from a newer export: another password, another passkey, a changed PIN.
    let mut newer = login("example.com", "alice", "pw-2");
    newer.title = "My bank".into();
    newer.notes = "from the export".into();
    newer.sections.push(field("PIN", "9999"));
    let mut seen_again = passkey("example.com", "alice", "cred-1");
    seen_again.hmac_secret = "uv".into();
    newer.passkeys.push(seen_again);
    newer.passkeys.push(passkey("example.com", "alice", "cred-2"));
    let opts = options("overwrite");
    let r = commit_migration(&mut store, &[newer], &opts).report;

    assert_eq!((r.updated_count, r.imported_count, r.failed_count), (1, 0, 0));
    assert_eq!(store.items.len(), 1);
    let stored = store.login("alice");
    assert_eq!((stored.password.as_str(), stored.notes.as_str()), ("pw-2", "from the export"));
    assert_eq!(field_values(stored), ["Branch=North", "PIN=9999"], "a field only the stored login has stays");
    let mut creds: Vec<(&str, &str)> =
        stored.passkeys.iter().map(|p| (p.credential_id.as_str(), p.hmac_secret.as_str())).collect();
    creds.sort();
    assert_eq!(creds, [("cred-1", "uv"), ("cred-2", "")], "the stored passkey is completed, the new one added");

    // A source item whose passkeys went to an item of their own brings no password, and
    // does not wipe the stored one.
    let mut without_password = login("example.com", "alice", "");
    without_password.title = "My bank".into();
    without_password.source_had_passkeys = true;
    let r = commit_migration(&mut store, &[without_password], &options("overwrite")).report;
    assert_eq!(r.updated_count, 1);
    assert_eq!(store.login("alice").password, "pw-2");
    assert_eq!(store.login("alice").passkeys.len(), 2);
}

#[test]
fn a_stored_passkey_is_not_replaced_by_one_with_the_same_id_and_another_key() {
    for policy in ["skip", "overwrite", "keep_both"] {
        let mut store = MemoryStore::with_default_vault();
        let mut first = login("example.com", "alice", "pw");
        first.passkeys.push(passkey("example.com", "alice", "cred-1"));
        let _ = commit_migration(&mut store, &[first], &options("skip"));

        // As the same item (with a password) and as an item of its own (passkeys alone).
        for with_password in [false, true] {
            let mut incoming = login("example.com", "alice", if with_password { "pw-new" } else { "" });
            let mut other_key = passkey("example.com", "alice", "cred-1");
            other_key.private_key_pkcs8 = "another-key".into();
            incoming.passkeys.push(other_key);
            // A second passkey that would be new: it is not stored on its own either.
            incoming.passkeys.push(passkey("example.com", "alice", "cred-2"));
            let opts = options(policy);
            let r = commit_migration(&mut store, &[incoming], &opts).report;

            let case = format!("{policy}, with password: {with_password}");
            assert_eq!((r.imported_count, r.updated_count, r.skipped_count, r.failed_count), (0, 0, 0, 1), "{case}");
            assert!(r.errors.iter().any(|e| e.contains(ERR_PASSKEY_CONFLICT)), "{case}: {:?}", r.errors);
            assert_eq!(store.items.len(), 1, "{case}: nothing of the item is stored");
            let stored = store.login("alice");
            assert_eq!(stored.passkeys.len(), 1, "{case}");
            assert_eq!(stored.passkeys[0].private_key_pkcs8, "key-of-cred-1", "{case}: the working passkey stays");
            assert_eq!(stored.password, "pw", "{case}");
        }

        // An item that brings the stored passkey as it is and once more under another key
        // contradicts itself, whichever of the two comes first: it is refused whole as well.
        for stored_key_first in [true, false] {
            let mut incoming = login("example.com", "alice", "pw-new");
            let mut other_key = passkey("example.com", "alice", "cred-1");
            other_key.private_key_pkcs8 = "another-key".into();
            let mut pair = vec![passkey("example.com", "alice", "cred-1"), other_key];
            if !stored_key_first {
                pair.reverse();
            }
            incoming.passkeys.extend(pair);
            let r = commit_migration(&mut store, &[incoming], &options(policy)).report;
            let case = format!("{policy}, stored key first: {stored_key_first}");
            assert_eq!((r.imported_count, r.updated_count, r.skipped_count, r.failed_count), (0, 0, 0, 1), "{case}");
            assert!(r.errors.iter().any(|e| e.contains(ERR_PASSKEY_CONFLICT)), "{case}: {:?}", r.errors);
            assert_eq!(store.items.len(), 1, "{case}");
            assert_eq!(store.login("alice").password, "pw", "{case}");
        }

        // The very same passkey again is no conflict: it comes in with its own item.
        let r = commit_migration(&mut store, &[passkey_only("example.com", "alice", "cred-1")], &options(policy)).report;
        assert_eq!((r.imported_count, r.failed_count), (1, 0), "{policy}");
    }
}

#[test]
fn a_passkey_the_vault_set_aside_is_not_stored_again_under_another_key() {
    // The archive, the trash and the other versions of an unresolved item are no merge
    // target, but what they hold is still held: restoring one must not leave the vault with
    // one passkey under two private keys.
    for policy in ["skip", "overwrite", "keep_both"] {
        let mut store = MemoryStore::with_default_vault();
        store.set_aside_passkeys.push(passkey("Example.com", "alice", "cred-1"));

        let mut other_key = passkey_only("example.com", "alice", "cred-1");
        other_key.passkeys[0].private_key_pkcs8 = "another-key".into();
        let opts = options(policy);
        let r = commit_migration(&mut store, &[other_key, login("other.example", "bob", "pw")], &opts).report;
        assert_eq!((r.imported_count, r.failed_count), (1, 1), "{policy}");
        assert!(r.errors.iter().any(|e| e.contains(ERR_PASSKEY_CONFLICT)), "{policy}: {:?}", r.errors);
        assert!(store.items.iter().all(|i| i.passkeys.is_empty()), "{policy}");

        // The same key is the same passkey. It is stored as a new item: what is set aside
        // is not a duplicate of anything, and it is not written to.
        let r = commit_migration(&mut store, &[passkey_only("example.com", "alice", "cred-1")], &options(policy)).report;
        assert_eq!((r.imported_count, r.updated_count, r.skipped_count, r.failed_count), (1, 0, 0, 0), "{policy}");
    }

    // What was set aside while the commit ran counts from the next reading of the vault on.
    let mut store = MemoryStore::with_default_vault();
    let mut arriving = LoginItem::default();
    arriving.id = "arrived".into();
    arriving.vault_id = "v-default".into();
    arriving.item_kind = VaultItemKind::Login;
    arriving.title = "Unrelated".into();
    store.arrival = Some((1, arriving));
    store.set_aside_on_arrival = vec![passkey("example.com", "alice", "cred-1")];
    let mut other_key = passkey_only("example.com", "alice", "cred-1");
    other_key.passkeys[0].private_key_pkcs8 = "another-key".into();
    let r = commit_migration(&mut store, &[login("first.example", "carol", "pw"), other_key], &options("skip")).report;
    assert_eq!((r.imported_count, r.failed_count), (1, 1), "{:?}", r.errors);
}

#[test]
fn a_vault_state_that_does_not_say_what_is_set_aside_is_not_read() {
    let mut state = StoreState::default();
    state.set_aside_passkeys.push(passkey("example.com", "alice", "cred-1"));
    let read = StoreState::from_json(&state.to_json()).expect("a complete state is read");
    assert_eq!(read.set_aside_passkeys.len(), 1);
    assert_eq!(read.set_aside_passkeys[0].private_key_pkcs8, "key-of-cred-1");

    let silent = parse_json(r#"{"vaults":[],"items":[]}"#).unwrap();
    assert!(StoreState::from_json(&silent).is_none());
    let unreadable = parse_json(r#"{"vaults":[],"items":[],"setAsidePasskeys":[7]}"#).unwrap();
    assert!(StoreState::from_json(&unreadable).is_none());
}

#[test]
fn two_incoming_items_with_one_passkey_under_two_keys_are_both_refused() {
    let mut store = MemoryStore::with_default_vault();
    let first = passkey_only("example.com", "alice", "cred-1");
    let mut second = passkey_only("example.com", "bob", "cred-1");
    second.passkeys[0].private_key_pkcs8 = "another-key".into();
    let opts = options("skip");
    let r = commit_migration(&mut store, &[first, second], &opts).report;

    // Which of the two keys the site accepts cannot be told, and which of the two items
    // comes first must not decide it: neither is stored.
    assert_eq!((r.imported_count, r.failed_count), (0, 2));
    assert!(store.items.is_empty());
    assert_eq!(r.errors.iter().filter(|e| e.contains(ERR_PASSKEY_CONFLICT)).count(), 2, "{:?}", r.errors);

    // The same two in the other order, with an unrelated item between them: the same.
    let mut store = MemoryStore::with_default_vault();
    let first = passkey_only("example.com", "alice", "cred-1");
    let mut second = passkey_only("example.com", "bob", "cred-1");
    second.passkeys[0].private_key_pkcs8 = "another-key".into();
    let bystander = login("other.example", "carol", "pw");
    let r = commit_migration(&mut store, &[second, bystander, first], &options("overwrite")).report;
    assert_eq!((r.imported_count, r.failed_count), (1, 2));
    assert_eq!(store.items.len(), 1);
    assert_eq!(store.login("carol").password, "pw");
}

#[test]
fn damaged_source_item_refuses_to_overwrite_existing_healthy_item() {
    let mut store = MemoryStore::with_default_vault();
    let healthy = login("example.com", "alice", "healthy-pw");
    let _ = commit_migration(&mut store, &[healthy], &options("skip"));

    let mut damaged = login("example.com", "alice", "partial-pw");
    damaged.has_damaged_credentials = true;

    // Under `overwrite`, a damaged incoming item MUST NOT clobber the existing healthy record.
    let r = commit_migration(&mut store, std::slice::from_ref(&damaged), &options("overwrite")).report;
    assert_eq!((r.imported_count, r.updated_count, r.skipped_count, r.failed_count), (0, 0, 0, 1));
    assert!(r.errors.iter().any(|e| e.contains(ERR_DAMAGED_SOURCE_ITEM)), "{:?}", r.errors);
    assert_eq!(store.login("alice").password, "healthy-pw");

    // The same through the JSON session wire protocol (`hasDamagedCredentials: true`).
    let last = run_session(&mut store, &request(std::slice::from_ref(&damaged), "overwrite"));
    assert_eq!(last.get_str("op"), Some("done"));
    let rep = last.get("report").unwrap();
    assert_eq!(rep.get_i64("updatedCount"), Some(0));
    assert_eq!(rep.get_i64("failedCount"), Some(1));
    assert_eq!(store.login("alice").password, "healthy-pw");

    // Under `skip`, a damaged duplicate is simply skipped.
    let r = commit_migration(&mut store, std::slice::from_ref(&damaged), &options("skip")).report;
    assert_eq!((r.skipped_count, r.failed_count), (1, 0));
    assert_eq!(store.login("alice").password, "healthy-pw");

    // Under `keep_both`, it is inserted alongside the healthy record without modifying it.
    let r = commit_migration(&mut store, std::slice::from_ref(&damaged), &options("keep_both")).report;
    assert_eq!((r.imported_count, r.failed_count), (1, 0));
    assert_eq!(store.items.len(), 2);

    // A damaged item with NO existing match is still imported as a fresh record.
    let mut fresh_damaged = login("brand-new.example", "bob", "partial-pw");
    fresh_damaged.has_damaged_credentials = true;
    let r = commit_migration(&mut store, &[fresh_damaged], &options("overwrite")).report;
    assert_eq!((r.imported_count, r.failed_count), (1, 0));
    assert_eq!(store.login("bob").password, "partial-pw");
}

#[test]
fn source_vaults_are_created_once_and_reused() {
    let mut store = MemoryStore::with_default_vault();
    let mut a = login("a.example", "alice", "pw");
    a.source_vault = "Work".into();
    let mut b = login("b.example", "bob", "pw");
    b.source_vault = "work".into();
    let mut opts = options("skip");
    opts.vault_notes.insert("Work".into(), "team logins".into());
    let r = commit_migration(&mut store, &[a, b], &opts).report;
    assert_eq!((r.imported_count, r.created_vaults_count), (2, 1));
    let work = store.vaults.iter().find(|v| v.name == "Work").unwrap();
    assert_eq!(work.notes, "team logins");
    assert!(store.items.iter().all(|i| i.vault_id == work.id));
}

#[test]
fn items_without_a_source_vault_go_to_the_picked_vault_when_vaults_are_preserved() {
    let mut store = MemoryStore::with_default_vault();
    store.vaults.push(VaultRecord { id: "v-picked".into(), name: "Imports".into(), ..VaultRecord::default() });
    let mut sorted = login("a.example", "alice", "pw");
    sorted.source_vault = "Work".into();
    let unsorted = login("b.example", "bob", "pw");

    let mut opts = options("skip");
    opts.target_vault_id = Some("v-picked".into());
    let r = commit_migration(&mut store, &[sorted, unsorted.clone()], &opts).report;
    assert_eq!((r.imported_count, r.failed_count), (2, 0));
    assert_eq!(store.login("bob").vault_id, "v-picked");
    assert_ne!(store.login("alice").vault_id, "v-picked");

    // A picked vault that no longer exists falls back to the default vault.
    let mut store = MemoryStore::with_default_vault();
    opts.target_vault_id = Some("v-gone".into());
    let _ = commit_migration(&mut store, &[unsorted], &opts);
    assert_eq!(store.login("bob").vault_id, "v-default");
}

#[test]
fn an_item_without_a_title_is_named_after_its_address_or_the_given_default() {
    let mut store = MemoryStore::with_default_vault();
    let mut by_address = login("a.example", "alice", "pw");
    by_address.title = "  ".into();
    let mut nameless = MigratedVaultItem::default();
    nameless.item_kind = "secureNote".into();
    nameless.notes = "remember this".into();

    let r = commit_migration(&mut store, &[by_address, nameless.clone()], &options("skip")).report;
    assert_eq!((r.imported_count, r.failed_count), (2, 0));
    assert_eq!(store.login("alice").title, "a.example");
    assert!(store.items.iter().any(|i| i.title == "Imported Item" && i.notes == "remember this"));

    // The same nameless note again is recognised as the one already stored.
    let r = commit_migration(&mut store, &[nameless], &options("skip")).report;
    assert_eq!((r.imported_count, r.skipped_count), (0, 1));
}

#[test]
fn preview_duplicates_follow_the_commit_rules() {
    let mut store = MemoryStore::with_default_vault();
    let stored = [login("example.com", "alice", "pw"), passkey_only("example.com", "carol", "cred-c")];
    let _ = commit_migration(&mut store, &stored, &options("skip"));
    let batch = [
        login("example.com", "alice", "x"),
        login("example.com", "bob", "x"),
        // Passkeys alone for an account that has a password login: an item of its own.
        passkey_only("example.com", "alice", "cred-1"),
        // The passkey-only login that is stored, and a password login for the same account.
        passkey_only("example.com", "carol", "cred-c"),
        login("example.com", "carol", "x"),
    ];
    let flags = duplicate_flags(&store.items, &batch, None);
    assert_eq!(flags, vec![true, false, false, true, false]);

    // The commit skips exactly the items the preview called duplicates.
    let r = commit_migration(&mut store, &batch, &options("skip")).report;
    assert_eq!((r.skipped_count, r.imported_count, r.failed_count), (2, 3, 0));
}

#[test]
fn preview_duplicates_follow_the_vault_the_item_would_land_in() {
    let mut store = MemoryStore::with_default_vault();
    store.vaults.push(VaultRecord { id: "v-work".into(), name: "Work".into(), ..VaultRecord::default() });
    let _ = commit_migration(&mut store, &[login("example.com", "alice", "pw")], &options("skip"));

    let unsorted = login("example.com", "alice", "x");
    let mut for_work = unsorted.clone();
    for_work.source_vault = "work".into();
    let mut for_new = unsorted.clone();
    for_new.source_vault = "Family".into();
    let batch = [unsorted, for_work, for_new];
    let choice = |vault_mode: &'static str, target: Option<&'static str>| VaultChoice {
        vaults: &store.vaults,
        default_vault_id: Some("v-default"),
        vault_mode,
        target_vault_id: target,
    };

    // Stored in the default vault: only the item that lands there is a duplicate.
    let preserve = duplicate_flags(&store.items, &batch, Some(&choice("preserve", None)));
    assert_eq!(preserve, vec![true, false, false]);
    // Everything into Work, where the account does not exist yet.
    let single = duplicate_flags(&store.items, &batch, Some(&choice("single", Some("v-work"))));
    assert_eq!(single, vec![false, false, false]);
    // The commit agrees: all three are imported into Work.
    let mut opts = options("skip");
    opts.vault_mode = "single".into();
    opts.target_vault_id = Some("v-work".into());
    let r = commit_migration(&mut store, &batch[..1], &opts).report;
    assert_eq!((r.imported_count, r.skipped_count), (1, 0));
    // Without a choice the same account counts wherever it is stored.
    assert_eq!(duplicate_flags(&store.items, &batch, None), vec![true, true, true]);
}

/// Performs one session operation against a `MemoryStore` and builds the JSON reply, the way
/// a platform adapter does.
fn answer(store: &mut MemoryStore, op: &JsonValue) -> JsonValue {
    let ok = |extra: Vec<(&str, JsonValue)>| {
        let mut all = vec![("ok", JsonValue::Bool(true))];
        all.extend(extra);
        obj(all)
    };
    let err = |e: StoreError| {
        obj(vec![("ok", JsonValue::Bool(false)), ("fatal", JsonValue::Bool(e.fatal)), ("message", jstr(e.message))])
    };
    match op.get_str("op").unwrap() {
        "load" => store.load().map(|s| ok(vec![("state", s.to_json())])).unwrap_or_else(err),
        "checkpoint" => {
            let done = usize::try_from(op.get_i64("done").unwrap()).unwrap();
            store.checkpoint(done, 0).map(|c| ok(vec![("changed", JsonValue::Bool(c))])).unwrap_or_else(err)
        }
        "createVault" => {
            let req = CreateVaultRequest {
                name: op.get_str("name").unwrap().into(),
                notes: op.get_str("notes").unwrap().into(),
                icon_key: "folder",
                palette_index: 0,
                mark_as_default: op.get_bool("markAsDefault").unwrap(),
            };
            store.create_vault(&req).map(|v| ok(vec![("vault", v.to_json())])).unwrap_or_else(err)
        }
        "saveItem" => {
            let mut item = LoginItem::from_json(&{
                // an item being created has no id yet
                let mut raw = op.get("item").unwrap().clone();
                if let JsonValue::Object(map) = &mut raw {
                    map.insert("id".into(), jstr("pending"));
                }
                raw
            })
            .unwrap();
            item.id.clear();
            let req = SaveRequest {
                purpose: SavePurpose::Create,
                existing_id: op.get_str("existingId").map(str::to_string),
                expected_revision: op.get_str("expectedRevision").map(str::to_string),
                item,
                allow_duplicate_username: op.get_bool("allowDuplicateUsername").unwrap(),
            };
            match store.save_item(&req) {
                Ok(SaveOutcome::Saved(item)) => ok(vec![("item", item.to_json())]),
                Ok(SaveOutcome::Stale) => ok(vec![("stale", JsonValue::Bool(true))]),
                Err(e) => err(e),
            }
        }
        "setFavorite" => store
            .set_favorite(op.get_str("itemId").unwrap())
            .map(|i| ok(vec![("item", i.to_json())]))
            .unwrap_or_else(err),
        other => panic!("unexpected op {other}"),
    }
}

fn request(items: &[MigratedVaultItem], policy: &str) -> String {
    obj(vec![
        ("items", JsonValue::Array(items.iter().map(MigratedVaultItem::to_json).collect())),
        ("dedupPolicy", jstr(policy)),
        ("vaultMode", jstr("preserve")),
        ("defaultVaultName", jstr("Personal")),
        ("otpFieldLabel", jstr("One-time code")),
    ])
    .to_json_string()
}

fn run_session(store: &mut MemoryStore, request_json: &str) -> JsonValue {
    let (mut session, mut op_text) = MergeSession::begin(request_json).unwrap();
    for _ in 0..10_000 {
        let op = parse_json(&op_text).unwrap();
        if matches!(op.get_str("op"), Some("done" | "failed")) {
            assert!(session.step("{}").contains(ERR_SESSION_CLOSED), "a finished session stays finished");
            return op;
        }
        op_text = session.step(&answer(store, &op).to_json_string());
    }
    panic!("session did not finish");
}

#[test]
fn the_json_session_reaches_the_same_result_as_a_direct_call() {
    let mut pk_item = login("example.com", "alice", "");
    pk_item.passkeys.push(passkey("example.com", "alice", "cred-1"));
    let mut favorite = login("fav.example", "carol", "pw");
    favorite.is_favorite = true;
    let batches = [
        (vec![login("example.com", "alice", "pw"), favorite], "skip"),
        (vec![pk_item, login("example.com", "alice", "pw-2")], "overwrite"),
    ];

    let mut direct = MemoryStore::with_default_vault();
    let mut via_json = MemoryStore::with_default_vault();
    for (items, policy) in &batches {
        let expected = commit_migration(&mut direct, items, &options(policy)).report;
        let last = run_session(&mut via_json, &request(items, policy));
        assert_eq!(last.get_str("op"), Some("done"));
        assert_eq!(last.get("report").unwrap().to_json_string(), expected.to_json().to_json_string());
    }
    let strip = |items: &[LoginItem]| -> Vec<String> {
        let mut out: Vec<String> = items
            .iter()
            .map(|i| format!("{}|{}|{}|{}|{}", i.username, i.password, i.is_favorite, i.passkeys.len(), i.domains.join(",")))
            .collect();
        out.sort();
        out
    };
    assert_eq!(strip(&via_json.items), strip(&direct.items));
    let with_passkey = via_json.items.iter().find(|i| !i.passkeys.is_empty()).expect("passkey login");
    assert_eq!(with_passkey.passkeys[0].private_key_pkcs8, "key-of-cred-1");
    assert_eq!(via_json.items.len(), 3, "the passkey-only login is an item of its own");
}

#[test]
fn a_fatal_reply_stops_the_session_and_an_abandoned_session_does_not_hang() {
    let req = request(&[login("example.com", "alice", "pw")], "skip");

    let (mut session, first) = MergeSession::begin(&req).unwrap();
    assert_eq!(parse_json(&first).unwrap().get_str("op"), Some("load"));
    let last = parse_json(&session.step(r#"{"ok":false,"fatal":true,"message":"locked"}"#)).unwrap();
    assert_eq!((last.get_str("op"), last.get_str("message")), (Some("failed"), Some("locked")));

    // Dropped while the engine waits for the first reply.
    let (session, _) = MergeSession::begin(&req).unwrap();
    drop(session);

    // A reply the engine cannot read ends the commit rather than being guessed at.
    let (mut session, _) = MergeSession::begin(&req).unwrap();
    let last = parse_json(&session.step("not json")).unwrap();
    assert_eq!((last.get_str("op"), last.get_str("message")), (Some("failed"), Some(ERR_STORE_UNREADABLE)));
}

#[test]
fn losing_the_session_keeps_what_was_stored_and_says_how_far_it_got() {
    let items = [login("a.example", "alice", "pw"), login("b.example", "bob", "pw"), login("c.example", "carol", "pw")];
    let opts = options("skip");

    let mut store = MemoryStore::with_default_vault();
    store.lock_after = Some(1);
    let outcome = commit_migration(&mut store, &items, &opts);
    let err = outcome.aborted.expect("aborted");
    assert!(err.fatal && err.message == "locked");
    assert_eq!((outcome.report.imported_count, outcome.processed_items), (1, 1));
    // The two items the commit never reached are counted as failed by the engine itself.
    assert_eq!(outcome.report.failed_count, 2);
    assert_eq!(store.items.len(), 1);

    // Losing the session during a reload triggered by an external arrival also stops cleanly.
    let mut store = MemoryStore::with_default_vault();
    let mut synced = LoginItem::default();
    synced.id = "synced".into();
    synced.vault_id = "v-default".into();
    synced.item_kind = VaultItemKind::SecureNote;
    synced.title = "Arrived".into();
    store.arrival = Some((1, synced));
    store.lock_at_load = Some(2);
    let outcome = commit_migration(&mut store, &items, &opts);
    let err = outcome.aborted.expect("aborted");
    assert!(err.fatal && err.message == "locked");
    assert_eq!((outcome.report.imported_count, outcome.processed_items), (1, 1));
    assert_eq!(outcome.report.failed_count, 2);
    assert_eq!(store.items.len(), 2);

    let mut store = MemoryStore::with_default_vault();
    store.lock_after = Some(2);
    let last = run_session(&mut store, &request(&items, "skip"));
    assert_eq!((last.get_str("op"), last.get_str("message")), (Some("failed"), Some("locked")));
    assert_eq!(last.get_i64("processedItems"), Some(2));
    assert_eq!(last.get("report").and_then(|r| r.get_i64("importedCount")), Some(2));
    assert_eq!(last.get("report").and_then(|r| r.get_i64("failedCount")), Some(1));
}

#[test]
fn a_request_must_spell_out_the_users_choices() {
    let good = request(&[login("example.com", "alice", "pw")], "skip");
    assert!(MergeSession::begin(&good.replace("\"skip\"", "\"replace_everything\"")).is_err());
    assert!(MergeSession::begin(&good.replace("\"preserve\"", "\"\"")).is_err());
    assert!(MergeSession::begin(&good.replace("\"items\"", "\"things\"")).is_err());
    assert!(MergeSession::begin("[]").is_err());
}

#[test]
fn overwrite_section_merge_avoids_section_name_amplification_and_scales_with_many_sections() {
    // `F822` + `F831`:
    // 1. A single 256 KiB section name with 500 distinct fields MUST NOT multiply the section
    //    name per field during overwrite section merging.
    // 2. An existing item with 3,000 distinct custom sections overwritten by an incoming item
    //    without them MUST merge in O(S log S) via section-position index.
    let big_sec = "S".repeat(256 * 1024);
    let mut incoming_fields = Vec::with_capacity(500);
    for i in 0..500 {
        incoming_fields.push(crate::MigratedExtraField {
            field_type: "text".to_string(),
            label: format!("K{i}"),
            value: format!("V{i}"),
            region: String::new(),
            postal: String::new(),
            is_primary_username: false,
        });
    }
    let mut incoming = login("sec-scale.example", "alice", "pw-new");
    incoming.sections = vec![crate::MigratedFieldSection {
        name: big_sec.clone(),
        fields: incoming_fields,
    }];

    let mut store = MemoryStore::with_default_vault();
    let mut existing = LoginItem {
        id: "ex-sec".to_string(),
        vault_id: store.vaults[0].id.clone(),
        item_kind: VaultItemKind::Login,
        title: "sec-scale.example".to_string(),
        domains: vec!["sec-scale.example".to_string()],
        username: "alice".to_string(),
        password: "pw-old".to_string(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: DevCredentialMeta::default(),
        sections: Vec::with_capacity(3001),
        passkeys: Vec::new(),
        revision: "r1".to_string(),
        in_conflict: false,
    };
    existing.sections.push(FieldSection {
        id: "big".to_string(),
        name: big_sec,
        fields: vec![ExtraField {
            id: "keep-big".to_string(),
            field_type: ExtraFieldType::Text,
            label: "ExistingOnly".to_string(),
            value: "KeepMe".to_string(),
            region: String::new(),
            postal: String::new(),
        }],
    });
    for i in 0..3000 {
        existing.sections.push(FieldSection {
            id: format!("s-{i}"),
            name: format!("CustomSec-{i}"),
            fields: vec![ExtraField {
                id: format!("f-{i}"),
                field_type: ExtraFieldType::Text,
                label: "L".to_string(),
                value: format!("Val-{i}"),
                region: String::new(),
                postal: String::new(),
            }],
        });
    }
    store.items.push(existing);

    let opts = options("overwrite");
    let outcome = commit_migration(&mut store, std::slice::from_ref(&incoming), &opts);
    assert!(outcome.aborted.is_none());
    assert_eq!(outcome.report.updated_count, 1);
    assert_eq!(store.items[0].sections.len(), 3001);
    assert!(store.items[0].sections[0].fields.iter().any(|f| f.label == "ExistingOnly" && f.value == "KeepMe"));
}

#[test]
fn passkey_conflict_does_not_create_empty_source_vault_and_skip_avoids_deep_clone() {
    // `F858`: Known passkey conflict MUST be rejected BEFORE creating a new source vault!
    let mut store = MemoryStore::with_default_vault();
    let mut pk_existing = passkey("conflict50.example", "alice", "cred-50");
    pk_existing.private_key_pkcs8 = "priv-key-A".to_string();
    store.items.push(LoginItem {
        id: "existing-pk".to_string(),
        vault_id: store.vaults[0].id.clone(),
        item_kind: VaultItemKind::Login,
        title: "Existing Passkey".to_string(),
        domains: vec!["conflict50.example".to_string()],
        username: "alice".to_string(),
        password: String::new(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: DevCredentialMeta::default(),
        sections: Vec::new(),
        passkeys: vec![pk_existing],
        revision: "r1".to_string(),
        in_conflict: false,
    });

    let mut pk_incoming = passkey("conflict50.example", "alice", "cred-50");
    pk_incoming.private_key_pkcs8 = "priv-key-B".to_string();
    let mut incoming_conflict = login("conflict50.example", "alice", "");
    incoming_conflict.source_vault = "Ghost Vault".to_string();
    incoming_conflict.passkeys = vec![pk_incoming];
    let opts_preserve = options("skip");
    let out = commit_migration(&mut store, std::slice::from_ref(&incoming_conflict), &opts_preserve);
    assert!(out.aborted.is_none());
    assert_eq!(out.report.failed_count, 1);
    assert_eq!(out.report.created_vaults_count, 0, "Conflicting passkey item MUST NOT create an empty source vault (`F858`)");
    assert!(
        !store.vaults.iter().any(|v| v.name == "Ghost Vault"),
        "Ghost Vault MUST NOT exist in store after passkey conflict refusal (`F858`)"
    );
    assert!(
        out.report.errors.iter().any(|e| e.contains(ERR_PASSKEY_CONFLICT)),
        "Error MUST report merge.passkey_conflict: {:?}",
        out.report.errors
    );

    // `F859`: Skipping many duplicates against a huge existing item MUST NOT deep-clone the item.
    let mut big_fields = Vec::with_capacity(2_000);
    for i in 0..2_000 {
        big_fields.push(ExtraField {
            id: format!("bf-{i}"),
            field_type: ExtraFieldType::Text,
            label: format!("Field {i}"),
            value: "V".repeat(64),
            region: String::new(),
            postal: String::new(),
        });
    }
    store.items.push(LoginItem {
        id: "huge-existing".to_string(),
        vault_id: store.vaults[0].id.clone(),
        item_kind: VaultItemKind::Login,
        title: "huge-skip.example".to_string(),
        domains: vec!["huge-skip.example".to_string()],
        username: "alice".to_string(),
        password: "pw".to_string(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: DevCredentialMeta::default(),
        sections: vec![FieldSection {
            id: "s-big".to_string(),
            name: "Big".to_string(),
            fields: big_fields,
        }],
        passkeys: Vec::new(),
        revision: "r1".to_string(),
        in_conflict: false,
    });
    let dups = vec![login("huge-skip.example", "alice", "pw"); 5_000];
    let t0 = std::time::Instant::now();
    let skip_out = commit_migration(&mut store, &dups, &opts_preserve);
    assert!(t0.elapsed().as_secs() < 5, "Skipping 5,000 duplicates against a 2,000-field item took too long (`F859`): {:?}", t0.elapsed());
    assert!(skip_out.aborted.is_none());
    assert_eq!(skip_out.report.skipped_count, 5_000);
    assert_eq!(skip_out.report.imported_count, 0);
    assert_eq!(skip_out.report.updated_count, 0);
}

#[test]
fn conflicted_existing_item_is_excluded_from_preview_duplicates_and_overwrite() {
    // `F875`: An active item carrying an unresolved sync conflict (`in_conflict == true`) MUST
    // NOT be matched by preview `duplicate_flags` or overwritten by `commit_migration`, while
    // its passkeys STILL enforce passkey private-key conflict protection!
    let mut store = MemoryStore::with_default_vault();
    let vid = store.vaults[0].id.clone();
    let mut pk_conflicted = passkey("conflict875.example", "alice", "cred-875");
    pk_conflicted.private_key_pkcs8 = "priv-key-stored".to_string();
    store.items.push(LoginItem {
        id: "item-conflicted".to_string(),
        vault_id: vid.clone(),
        item_kind: VaultItemKind::Login,
        title: "conflict875.example".to_string(),
        domains: vec!["conflict875.example".to_string()],
        username: "alice".to_string(),
        password: "ConflictedBranchPw!1".to_string(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: DevCredentialMeta::default(),
        sections: Vec::new(),
        passkeys: vec![pk_conflicted],
        revision: "r-conflict-1".to_string(),
        in_conflict: true,
    });

    let incoming_clean = login("conflict875.example", "alice", "ImportedCleanPw!2");
    assert_eq!(
        duplicate_flags(&store.items, std::slice::from_ref(&incoming_clean), None),
        vec![false],
        "Preview without vault choice MUST exclude conflicted items from duplicate_flags (`F875`)"
    );
    let choice = VaultChoice {
        vaults: &store.vaults,
        default_vault_id: Some(&vid),
        vault_mode: "single",
        target_vault_id: Some(&vid),
    };
    assert_eq!(
        duplicate_flags(&store.items, std::slice::from_ref(&incoming_clean), Some(&choice)),
        vec![false],
        "Preview with vault choice MUST exclude conflicted items from duplicate_flags (`F875`)"
    );

    let opts = options("overwrite");
    let out = commit_migration(&mut store, std::slice::from_ref(&incoming_clean), &opts);
    assert!(out.aborted.is_none());
    assert_eq!((out.report.imported_count, out.report.updated_count, out.report.failed_count), (1, 0, 0));
    let original = store.items.iter().find(|i| i.id == "item-conflicted").unwrap();
    assert_eq!(original.password, "ConflictedBranchPw!1", "Unresolved conflict branch MUST NOT be overwritten (`F875`)");
    assert!(store.items.iter().any(|i| i.id != "item-conflicted" && i.password == "ImportedCleanPw!2"));

    // Passkey conflict check STILL sees passkeys on the conflicted item!
    let mut pk_bad = passkey("conflict875.example", "alice", "cred-875");
    pk_bad.private_key_pkcs8 = "priv-key-different".to_string();
    let mut incoming_bad_pk = login("conflict875.example", "alice", "OtherPw!3");
    incoming_bad_pk.passkeys = vec![pk_bad];
    let bad_out = commit_migration(&mut store, std::slice::from_ref(&incoming_bad_pk), &opts);
    assert_eq!(bad_out.report.failed_count, 1);
    assert!(bad_out.report.errors.iter().any(|e| e.contains(ERR_PASSKEY_CONFLICT)));
}

#[test]
fn overwrite_preserves_stored_passkey_timestamps_when_source_omits_them() {
    // `F892`: When `overwrite` completes an existing passkey from a source export that omitted
    // `creationAt`/`modifiedAt` (`0`), the stored `created_at_ms` and `last_used_at_ms` MUST be
    // preserved (and an older incoming `last_used_at_ms` MUST NOT regress a newer local one).
    let mut store = MemoryStore::with_default_vault();
    let vid = store.vaults[0].id.clone();
    let mut stored_pk = passkey("ts892.example", "alice", "cred-ts-892");
    stored_pk.created_at_ms = 1_700_000_000_000;
    stored_pk.last_used_at_ms = 1_710_000_000_000;
    store.items.push(LoginItem {
        id: "existing-ts".to_string(),
        vault_id: vid,
        item_kind: VaultItemKind::Login,
        title: "ts892.example".to_string(),
        domains: vec!["ts892.example".to_string()],
        username: "alice".to_string(),
        password: "pw-1".to_string(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: DevCredentialMeta::default(),
        sections: Vec::new(),
        passkeys: vec![stored_pk],
        revision: "r1".to_string(),
        in_conflict: false,
    });

    let mut incoming_pk = passkey("ts892.example", "alice", "cred-ts-892");
    incoming_pk.created_at_ms = 0;
    incoming_pk.last_used_at_ms = 0;
    let mut incoming = login("ts892.example", "alice", "pw-2");
    incoming.passkeys = vec![incoming_pk];
    let opts = options("overwrite");
    let out = commit_migration(&mut store, std::slice::from_ref(&incoming), &opts);
    assert!(out.aborted.is_none());
    assert_eq!(out.report.updated_count, 1);
    let updated_pk = &store.items[0].passkeys[0];
    assert_eq!(updated_pk.created_at_ms, 1_700_000_000_000, "Zero incoming created_at_ms MUST preserve stored timestamp (`F892`)");
    assert_eq!(updated_pk.last_used_at_ms, 1_710_000_000_000, "Zero incoming last_used_at_ms MUST preserve stored timestamp (`F892`)");

    // Older non-zero incoming `last_used_at_ms` must also never regress the newer local timestamp:
    let mut older_pk = passkey("ts892.example", "alice", "cred-ts-892");
    older_pk.created_at_ms = 1_700_000_000_000;
    older_pk.last_used_at_ms = 1_705_000_000_000;
    let mut incoming2 = login("ts892.example", "alice", "pw-3");
    incoming2.passkeys = vec![older_pk];
    let out2 = commit_migration(&mut store, std::slice::from_ref(&incoming2), &opts);
    assert!(out2.aborted.is_none());
    assert_eq!(store.items[0].passkeys[0].last_used_at_ms, 1_710_000_000_000);

    // Reimporting a seconds-precision creation time cannot erase the
    // original milliseconds. A later last-use timestamp still counts.
    store.items[0].passkeys[0].created_at_ms += 135;
    incoming2.passkeys[0].last_used_at_ms = 1_740_000_000_000;
    let r = commit_migration(&mut store, std::slice::from_ref(&incoming2), &opts).report;
    assert_eq!(r.updated_count, 1);
    assert_eq!(store.items[0].passkeys[0].created_at_ms, 1_700_000_000_135);
    assert_eq!(store.items[0].passkeys[0].last_used_at_ms, 1_740_000_000_000);
    store.items[0].passkeys[0].created_at_ms = 0;
    commit_migration(&mut store, &[incoming2], &opts);
    assert_eq!(store.items[0].passkeys[0].created_at_ms, 1_700_000_000_000);
}

#[test]
fn metadata_refusal_does_not_hide_a_batch_key_conflict() {
    let make_key = || {
        let pk = keyfold_crypto::create_passkey_credential("site.example", true).unwrap();
        crate::base64url_encode(pk.private_key_pkcs8.as_der())
    };
    let first = make_key();
    let other = make_key();
    let credential = |key: &str, handle: &str| format!(r#"{{"type":"passkey","rpId":"site.example",
        "credentialId":"YQ","userHandle":"{handle}","userName":"alice","key":"{key}"}}"#);
    let bad = format!("{},{}", credential(&first, "YQ"), credential(&first, "Yg"));
    let good = credential(&other, "YQ");
    let refused_only = format!(r#"{{"title":"No remaining credentials","credentials":[{bad}]}}"#);
    let login = |name: &str, creds: &str| format!(r#"{{"title":"{name}","credentials":[
        {{"type":"basic-auth","username":"alice","password":"pw"}},{creds}]}}"#);
    for items in [
        login("Single", &format!("{bad},{good}")), login("Single", &format!("{good},{bad}")),
        format!("{},{}", login("First", &bad), login("Second", &good)),
        format!("{},{}", login("First", &good), login("Second", &bad)),
        format!("{refused_only},{}", login("Second", &good)),
        format!("{},{refused_only}", login("First", &good)),
    ] {
        let doc = format!(r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","items":[{items}]}}]}}"#);
        let p = crate::MigrationRegistry::default().parse_for_provider("cxf", "case.cxf", doc.as_bytes()).unwrap();
        assert!(!p.items.is_empty());
        for policy in ["skip", "overwrite", "keep_both"] {
            let mut store = MemoryStore::with_default_vault();
            let r = commit_migration(&mut store, &p.items, &options(policy)).report;
            assert!(store.items.is_empty());
            assert_eq!(r.errors.iter().filter(|e| e.contains(ERR_PASSKEY_CONFLICT)).count(), p.items.len());
            let done = run_session(&mut store, &request(&p.items, policy));
            assert!(store.items.is_empty());
            assert!(done.to_json_string().contains(ERR_PASSKEY_CONFLICT));
        }
        assert!(p.summary.warnings.iter().any(|w| w.contains("conflicting_passkey_private_key")));
    }
}

#[test]
fn rejected_passkey_metadata_keeps_verified_batch_identity() {
    let key = || {
        let pk = keyfold_crypto::create_passkey_credential("site.example", true).unwrap();
        crate::base64url_encode(pk.private_key_pkcs8.as_der())
    };
    let first = key();
    let second = key();
    let incoming = |key: &str, metadata: &str| format!(r#"{{"title":"Incoming","credentials":[
        {{"type":"basic-auth","username":"alice","password":"example"}},
        {{"type":"passkey","rpId":"site.example","credentialId":"YQ","key":"{key}",{metadata}}}]}}"#);
    let healthy = incoming(&first, r#""userHandle":"YQ","userName":"alice""#);
    for bad in [
        r#""userName":"alice""#,
        r#""userHandle":"!""#,
        r#""userHandle":"YQ","username":"alice","userName":"other""#,
        r#""userHandle":"YQ","userName":12"#,
    ] {
        for (key, conflict) in [(&first, false), (&second, true)] {
            let refused = incoming(key, &format!(r#"{bad},"recoveryCode":"must-drop""#));
            for items in [format!("{healthy},{refused}"), format!("{refused},{healthy}")] {
                let doc = format!(r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","items":[{items}]}}]}}"#);
                let p = crate::MigrationRegistry::default().parse_for_provider("cxf", "case.cxf", doc.as_bytes()).unwrap();
                assert_eq!(p.items.len(), 2);
                assert_eq!(p.items.iter().map(|i| i.passkeys.len()).sum::<usize>(), 1);
                assert!(p.items.iter().flat_map(|i| &i.sections).flat_map(|s| &s.fields).all(|f| f.value != "must-drop"));
                assert!(p.items.iter().all(|i| i.has_passkey_conflict == conflict));
                for policy in ["skip", "overwrite", "keep_both"] {
                    let mut store = MemoryStore::with_default_vault();
                    let r = commit_migration(&mut store, &p.items, &options(policy)).report;
                    assert_eq!(r.errors.iter().filter(|e| e.contains(ERR_PASSKEY_CONFLICT)).count(), if conflict { 2 } else { 0 });
                    assert_eq!(store.items.is_empty(), conflict);
                }
            }
        }
    }
}

#[test]
fn valid_passkey_rps_do_not_bypass_autofill_domain_rules() {
    let mut store = MemoryStore::with_default_vault();
    for rp in ["xn--bcher-kva.de", "xn--caf-dma.de"] {
        let mut item = passkey_only(rp, "alice", rp);
        item.title = "Shared".into();
        item.domains.clear();
        assert!(keyfold_crypto::normalize_rp_id(rp).is_ok());
        assert!(crate::domain::normalize_domain_input(rp).is_err());
        for _ in 0..2 {
            let r = commit_migration(&mut store, std::slice::from_ref(&item), &options("skip")).report;
            assert!(r.errors.is_empty());
            let saved = store.items.iter().find(|i| i.passkeys.iter().any(|pk| pk.rp_id == rp)).unwrap();
            assert!(saved.domains.is_empty());
        }
    }
    assert_eq!(store.items.len(), 2);
}

#[test]
fn refused_key_is_compared_with_the_vault_after_preview_roundtrip() {
    let make_key = || {
        let pk = keyfold_crypto::create_passkey_credential("site.example", true).unwrap();
        crate::base64url_encode(pk.private_key_pkcs8.as_der())
    };
    let key = make_key();
    let other = make_key();
    let doc = format!(r#"{{"accounts":[{{"items":[{{"title":"New","credentials":[
        {{"type":"basic-auth","username":"alice","password":"pw"}},
        {{"type":"passkey","rpId":"site.example","credentialId":"YQ","key":"{key}","recoveryCode":"must-drop"}}
    ]}}]}}]}}"#);
    let p = crate::MigrationRegistry::default().parse_for_provider("cxf", "case.cxf", doc.as_bytes()).unwrap();
    let wire = p.items[0].to_json();
    let row = incoming_item_from_json(&wire).unwrap();
    assert!(row.passkeys.is_empty() && !row.has_passkey_conflict);
    assert!(!wire.to_json_string().contains(&key));
    assert!(!wire.to_json_string().contains("must-drop"));
    for policy in ["skip", "overwrite", "keep_both"] {
        for (held, conflict) in [(&other, true), (&key, false)] {
            for aside in [true, false] {
                let mut store = MemoryStore::with_default_vault();
                let mut saved = passkey_only("site.example", "alice", "YQ");
                saved.passkeys[0].private_key_pkcs8 = held.clone();
                if aside {
                    store.set_aside_passkeys = saved.passkeys.clone();
                } else {
                    commit_migration(&mut store, &[saved], &options("skip"));
                }
                let initial = store.items.len();
                let r = commit_migration(&mut store, std::slice::from_ref(&row), &options(policy)).report;
                assert_eq!(r.errors.iter().any(|e| e.contains(ERR_PASSKEY_CONFLICT)), conflict);
                assert_eq!(store.items.len(), initial + usize::from(!conflict));
            }
        }
    }
}

#[test]
fn damaged_alias_keeps_only_an_unambiguous_key_for_conflict_checks() {
    let make_key = || {
        let pk = keyfold_crypto::create_passkey_credential("site.example", true).unwrap();
        crate::base64url_encode(pk.private_key_pkcs8.as_der())
    };
    let a = make_key();
    let b = make_key();
    let item = |key: &str, extra: &str| format!(r#"{{"title":"Site","credentials":[
        {{"type":"basic-auth","username":"alice","password":"example"}},
        {{"type":"passkey","credentialId":"YQ","rpId":"site.example","userHandle":"YQ","key":"{key}"{extra}}}
    ]}}"#);
    let healthy = item(&a, "");
    for (extra, unique) in [
        ("typeless", true),
        ("invalid-type", true),
        ("mislabeled", true),
        ("unknown", true),
        (r#","credentialID":42"#, true),
        (r#","credentialID":"!""#, true),
        (r#","rpID":42"#, true),
        (r#","relyingPartyIdentifier":"bad host""#, true),
        (r#","rpid":"SITE.EXAMPLE","rpID":42,"credentialID":42"#, true),
        (r#","credentialID":"Yg""#, false),
        (r#","rpID":"other.example","rpid":42"#, false),
    ] {
        let label = match extra {
            "typeless" => Some(""),
            "invalid-type" => Some(r#""type":42,"#),
            "mislabeled" => Some(r#""type":"api-key","#),
            "unknown" => Some(r#""type":"unrecognized","#),
            _ => None,
        };
        let bad = match label {
            Some(tag) => item(&b, r#","recoveryCode":"must-drop""#).replace(r#""type":"passkey","#, tag),
            None => item(&b, &format!(r#"{extra},"recoveryCode":"must-drop""#)),
        };
        let parse = |rows: &str| {
            let doc = format!(r#"{{"accounts":[{{"items":[{rows}]}}]}}"#);
            crate::MigrationRegistry::default().parse_for_provider("cxf", "case.cxf", doc.as_bytes()).unwrap()
        };
        let p = parse(&bad);
        let row = incoming_item_from_json(&p.items[0].to_json()).unwrap();
        assert!(row.has_damaged_credentials && row.passkeys.is_empty());
        assert!(!row.to_json().to_json_string().contains("must-drop"));
        let mut store = MemoryStore::with_default_vault();
        let existing = parse(&healthy);
        commit_migration(&mut store, &existing.items, &options("skip"));
        let r = commit_migration(&mut store, &[row], &options("keep_both")).report;
        assert_eq!(r.errors.iter().any(|e| e.contains(ERR_PASSKEY_CONFLICT)), unique, "{extra}");
        for pair in [format!("{healthy},{bad}"), format!("{bad},{healthy}")] {
            let both = parse(&pair);
            assert!(both.items.iter().all(|i| i.has_passkey_conflict == unique), "{extra}");
        }
    }
}

#[test]
fn invalid_scope_cannot_overwrite_a_healthy_domainless_login() {
    let row = |pw: &str, scope: &str| {
        let doc = format!(r#"{{"accounts":[{{"items":[{{"title":"Site","scope":{scope},"credentials":[
            {{"type":"basic-auth","username":"alice","password":"{pw}"}}
        ]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "case.cxf", doc.as_bytes()).unwrap()
    };
    for (scope, damaged) in [
        (r#"{"urls":"https://other.example"}"#, true),
        (r#"{"urls":[42]}"#, true),
        (r#"{"urls":["not a host"]}"#, true),
        (r#""unexpected""#, true),
        (r#"{"androidApps":42}"#, true),
        (r#"{"androidApps":[42]}"#, true),
        (r#"{"androidApps":[{"bundleId":"com.example"},null]}"#, true),
        (r#"{"androidApps":[{}]}"#, true),
        (r#"{"urls":[null]}"#, true),
        (r#"{"androidApps":[]}"#, false),
        (r#"{"urls":[]}"#, false),
        ("null", false),
    ] {
        let mut store = MemoryStore::with_default_vault();
        let old = row("original", "null");
        commit_migration(&mut store, &old.items, &options("skip"));
        let p = row("imported", scope);
        let r = commit_migration(&mut store, &p.items, &options("overwrite")).report;
        assert_eq!(store.items.len(), 1);
        assert_eq!(r.failed_count, usize::from(damaged), "{scope}");
        assert_eq!(store.login("alice").password, if damaged { "original" } else { "imported" });
    }
}

#[test]
fn apple_csv_keeps_note_only_rows_and_ignores_empty_rows() {
    for header in ["Notes", "Note"] {
        let csv = format!("Title,URL,Username,Password,{header},OTPAuth\n,,,,\"memo, entry\",\n,,,,,\n");
        let p = crate::MigrationRegistry::default().parse_for_provider("apple_passwords", "Passwords.csv", csv.as_bytes()).unwrap();
        assert_eq!(p.items.len(), 1);
        assert_eq!(p.items[0].title, "Apple Password 1");
        let mut store = MemoryStore::with_default_vault();
        let r = commit_migration(&mut store, &p.items, &options("overwrite")).report;
        assert_eq!(r.imported_count, 1);
        assert_eq!(store.items[0].notes, "memo, entry");
    }
}

#[test]
fn apple_csv_preserves_ambiguous_scalar_columns_without_overwriting() {
    for (alias, same) in [("Login", "alice"), ("Name", "Site"), ("Note", "memo"), ("Password", "pw")] {
        let read = |extra| {
            let csv = format!("Title,URL,Username,Password,Notes,{alias}\nSite,https://site.example,alice,pw,memo,{extra}\n");
            crate::MigrationRegistry::default().parse_for_provider("apple_passwords", "Passwords.csv", csv.as_bytes()).unwrap()
        };
        let identical = read(same);
        assert!(!identical.items[0].has_damaged_credentials);
        let other = read("other");
        assert!(other.items[0].has_damaged_credentials);
        assert!(other.items[0].sections.iter().flat_map(|s| &s.fields).any(|f|
            f.field_type == "password" && f.value == "other"));
        let mut store = MemoryStore::with_default_vault();
        let opts = options("overwrite");
        commit_migration(&mut store, &identical.items, &opts);
        let result = commit_migration(&mut store, &other.items, &opts).report;
        assert_eq!(result.failed_count, 1, "{alias}");
    }
}

#[test]
fn apple_csv_reads_all_website_columns_before_matching_an_existing_account() {
    let parse = |columns: &str, cells: &str, password: &str| {
        let csv = format!("Title,{columns},Username,Password\nSite,{cells},alice,{password}\n");
        crate::MigrationRegistry::default().parse_for_provider("apple_passwords", "Passwords.csv", csv.as_bytes()).unwrap()
    };
    for columns in ["URL,URL", "URL,Website", "Website,Website", "Website,URL"] {
        let mut opts = options("overwrite");
        opts.vault_mode = "single".into();
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &parse("URL", "", "original").items, &opts);
        let source = parse(columns, ",https://site.example/?token=abc", "replacement");
        let item = &source.items[0];
        assert_eq!(item.domains, ["site.example"]);
        assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f|
            f.field_type == "password" && f.value == "https://site.example/?token=abc"));
        assert!(!item.has_damaged_credentials);
        let result = commit_migration(&mut store, &source.items, &opts).report;
        assert_eq!(result.imported_count, 1);
        assert_eq!(store.items.iter().find(|i| i.domains.is_empty()).unwrap().password, "original");
        let both = parse(columns, "https://one.example,https://alice:secret@two.example", "p");
        assert_eq!(both.items[0].domains.len(), 2);
        assert!(both.items[0].sections.iter().flat_map(|s| &s.fields).any(|f|
            f.field_type == "password" && f.value == "https://alice:secret@two.example"));
        let invalid = parse(columns, ",not a site", "replacement");
        assert!(invalid.items[0].has_damaged_credentials);
        assert_eq!(commit_migration(&mut store, &invalid.items, &opts).report.failed_count, 1);
    }
}

#[test]
fn csv_url_scope_protects_healthy_items_and_keeps_the_original_address() {
    for provider in ["apple_passwords", "onepassword"] {
        let parse = |address: &str, password: &str| {
            let csv = format!("Title,URL,Username,Password\nSite,{address},alice,{password}\n");
            crate::MigrationRegistry::default().parse_for_provider(provider, "Passwords.csv", csv.as_bytes()).unwrap()
        };
        let mut store = MemoryStore::with_default_vault();
        let mut opts = options("overwrite");
        opts.vault_mode = "single".into();
        commit_migration(&mut store, &parse("", "old").items, &opts);
        let bad = parse("not a host", "bad");
        assert!(bad.items[0].sections.iter().flat_map(|s| &s.fields).any(|f|
            f.label == "Original URL" && f.field_type == "password" && f.value == "not a host"));
        let report = commit_migration(&mut store, &bad.items, &opts).report;
        assert_eq!(report.failed_count, 1, "{provider}");
        assert_eq!(store.login("alice").password, "old");
        commit_migration(&mut store, &parse("", "new").items, &opts);
        assert_eq!(store.login("alice").password, "new");
    }
}

#[test]
fn otp_repetitions_with_outer_parameters_use_the_lossless_comparison() {
    for (params, valid) in [
        ("algorithm=sha256&algorithm=SHA256", true),
        ("secret=jbsw-y3dp-ehpk-3pxp", true),
        ("algorithm=SHA256&algorithm=sha256&issuer=Site&issuer=Site", true),
        ("issuer=Site&issuer=site", false),
        ("algorithm=SHA1&algorithm=SHA256", false),
        ("digits=6&digits=06", false),
        ("period=030&period=30", false),
        ("period=30&period=30&digits=6&digits=6", true),
        ("secret=GEZDGNBVGY3TQOJQ", false),
    ] {
        let uri = format!("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&{params}");
        let doc = format!(r#"{{"accounts":[{{"items":[{{"title":"Site","credentials":[
            {{"type":"basic-auth","username":"alice","password":"example"}},
            {{"type":"totp","secret":"{uri}","digits":6}}
        ]}}]}}]}}"#);
        let p = crate::MigrationRegistry::default().parse_for_provider("cxf", "case.cxf", doc.as_bytes()).unwrap();
        let row = &p.items[0];
        assert_eq!(!row.totp_secret.is_empty(), valid, "{params}");
        assert_eq!(row.has_damaged_credentials, !valid, "{params}");
        if !valid {
            assert!(row.sections.iter().flat_map(|s| &s.fields).any(|f| f.value.starts_with(&uri) && f.field_type == "password"));
        }
    }
}

#[test]
fn csv_missing_credential_is_not_an_explicit_empty_password() {
    for provider in ["apple_passwords", "onepassword"] {
        let parse = |suffix: &str| {
            let input = format!("Title,URL,Username,Password\nSite,https://site.example,alice{suffix}");
            crate::MigrationRegistry::default().parse_for_provider(provider, "data.csv", input.as_bytes()).unwrap()
        };
        let mut store = MemoryStore::with_default_vault();
        let mut opts = options("overwrite");
        opts.vault_mode = "single".into();
        commit_migration(&mut store, &parse(",original").items, &opts);
        for bad in ["", ",\"clipped"] {
            let incoming = parse(bad);
            let report = commit_migration(&mut store, &incoming.items, &opts).report;
            assert_eq!(report.failed_count, 1, "{provider}");
            assert_eq!(store.login("alice").password, "original");
            assert!(!incoming.summary.warnings.is_empty());
        }
        let prior = parse(",complete\n\"");
        assert_eq!(prior.items.len(), 1);
        assert!(!prior.items[0].has_damaged_credentials);
        let cleared = commit_migration(&mut store, &parse(",").items, &opts).report;
        assert_eq!(cleared.updated_count, 1);
        assert!(store.login("alice").password.is_empty());
    }
}

#[test]
fn csv_otp_aliases_stay_secret_when_extra_columns_select_onepassword() {
    for name in ["OTPAuth", "OTP", "TOTP", "One-Time Password", "One Time Password", "OTP Secret", "TOTP Secret", "2FA"] {
        let csv = format!("Title,URL,Username,Password,{name},Tags,Team\nSite,https://site.example,alice,pw,JBSWY3DPEHPK3PXP,work,ops\nSecond,,bob,pw,not-a-seed!,home,sales\n");
        let p = crate::MigrationRegistry::default().parse_for_provider("onepassword", "data.csv", csv.as_bytes()).unwrap();
        assert!(p.items[0].totp_secret.contains("JBSWY3DPEHPK3PXP"), "{name}");
        assert!(p.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.label == "Team" && f.value == "ops"));
        assert!(p.items[1].sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "not-a-seed!" && f.field_type == "password"));
        assert!(!p.items.iter().flat_map(|i| &i.sections).flat_map(|s| &s.fields).any(|f|
            f.field_type == "text" && (f.value == "not-a-seed!" || f.value.contains("JBSWY3DPEHPK3PXP"))));
    }
}

#[test]
fn onepassword_malformed_source_cannot_overwrite_an_existing_login() {
    for archive in [true, false] {
        let parse = |urls: &str, password: &str| {
            let doc = if archive {
                format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"one","categoryUuid":"001",
                    "overview":{{"title":"Site","urls":{urls}}},"details":{{"loginFields":[
                        {{"designation":"username","value":"alice"}},{{"designation":"password","value":{password}}}
                    ]}}}}]}}]}}]}}"#)
            } else {
                format!(r#"{{"id":"one","title":"Site","category":"LOGIN","urls":{urls},"fields":[
                    {{"purpose":"USERNAME","value":"alice"}},{{"purpose":"PASSWORD","value":{password}}}
                ]}}"#)
            };
            crate::MigrationRegistry::default().parse_for_provider("onepassword", "import.json", doc.as_bytes()).unwrap()
        };
        let mut opts = options("overwrite");
        opts.vault_mode = "single".into();
        let valid = if archive { r#"[{"url":"https://site.example"}]"# } else { r#"[{"href":"https://site.example"}]"# };
        if !archive {
            let exact = parse(valid, "9223372036854775807");
            assert_eq!(exact.items[0].password, "9223372036854775807");
            assert!(!exact.items[0].has_damaged_credentials);
            assert_eq!(parse(valid, r#""9223372036854775809""#).items[0].password, "9223372036854775809");
        }
        for (urls, pw, original_scope) in [
            (valid, r#"{"unreadable":"value"}"#, valid),
            (valid, r#"["unexpected"]"#, valid),
            (valid, "9223372036854775809", valid),
            (valid, "1.25", valid),
            (r#"[{"url":42,"href":42}]"#, r#""changed""#, "[]"),
            (r#"[{}]"#, r#""changed""#, "[]"),
            (r#"{}"#, r#""changed""#, "[]"),
        ] {
            let mut store = MemoryStore::with_default_vault();
            let original = parse(original_scope, r#""original""#);
            commit_migration(&mut store, &original.items, &opts);
            let damaged = parse(urls, pw);
            let r = commit_migration(&mut store, &damaged.items, &opts).report;
            assert_eq!(r.failed_count, 1, "archive={archive}, {urls}");
            assert_eq!(store.login("alice").password, "original");
            assert!(!damaged.summary.warnings.is_empty());
            let good = parse(original_scope, r#""replacement""#);
            assert_eq!(commit_migration(&mut store, &good.items, &opts).report.updated_count, 1);
            assert_eq!(store.login("alice").password, "replacement");
        }
    }
}

#[test]
fn passkey_times_complete_only_unknown_creation_and_keep_latest_use() {
    assert_eq!(completed_passkey_times(0, 30, 10, 20), (10, 30));
    assert_eq!(completed_passkey_times(10, 20, 0, 30), (10, 30));
    assert_eq!(completed_passkey_times(-1, 0, 10, 0), (10, 0));
    assert_eq!(completed_passkey_times(11, 1, 10, 2), (11, 2));
    assert_eq!(completed_passkey_times(0, 0, 0, 0), (0, 0));
}

#[test]
fn malformed_passkey_copy_can_veto_but_never_supply_metadata() {
    let raw = keyfold_crypto::create_passkey_credential("site.example", true).unwrap();
    let key = crate::base64url_encode(raw.private_key_pkcs8.as_der());
    let credential = |metadata: &str, recovery: &str| format!(r#"{{"type":"passkey","rpId":"site.example",
        "credentialId":"YQ","key":"{key}","recoveryCode":"{recovery}",{metadata}}}"#);
    let healthy = credential(r#""userHandle":"YQ","userName":"alice","fido2Extensions":{"hmacSecret":"AQIDBA"}"#, "retained-only-if-healthy");
    for (metadata, conflict) in [
        (r#""userHandle":"Yg","userName":"alice""#, true),
        (r#""userHandle":"YQ","userName":"other""#, true),
        (r#""userHandle":"YQ","fido2Extensions":{"hmacSecret":"BQYHCA"}"#, true),
        (r#""userHandle":"YQ","fido2Extensions":{"hmacCredentials":"AQIDBA","hmacSecret":"BQYHCA"}"#, true),
        (r#""userHandle":"YQ","userName":"alice","userDisplayName":"must-drop""#, false),
    ] {
        let broken = credential(metadata, "unusable-copy");
        let wrapped = format!(r#"{{"passkey":{{"_0":{broken}}},"id":"extra"}}"#);
        for pair in [format!("{healthy},{wrapped}"), format!("{wrapped},{healthy}")] {
            let doc = format!(r#"{{"accounts":[{{"items":[{{"title":"Site","credentials":[
                {{"type":"basic-auth","username":"alice","password":"pw"}},{pair}]}}]}}]}}"#);
            let p = crate::MigrationRegistry::default().parse_for_provider("cxf", "case.cxf", doc.as_bytes()).unwrap();
            assert_eq!(p.items.len(), 1);
            assert!(p.items[0].has_damaged_credentials);
            assert_eq!(p.items[0].passkeys.is_empty(), conflict, "{metadata}");
            let wire = p.items[0].to_json().to_json_string();
            assert!(!wire.contains("must-drop") && !wire.contains("unusable-copy"));
            assert_eq!(wire.contains("retained-only-if-healthy"), !conflict);
            let mut store = MemoryStore::with_default_vault();
            let result = commit_migration(&mut store, &p.items, &options("keep_both")).report;
            assert_eq!(result.imported_count, 1);
            assert_eq!(store.login("alice").passkeys.is_empty(), conflict);
        }
    }
}

#[test]
fn malformed_passkey_envelope_still_participates_in_key_conflicts() {
    let make = || {
        let pk = keyfold_crypto::create_passkey_credential("site.example", true).unwrap();
        let key = crate::base64url_encode(pk.private_key_pkcs8.as_der());
        format!(r#"{{"type":"passkey","credentialId":"YQ","rpId":"site.example","userHandle":"YQ","key":"{key}"}}"#)
    };
    let good_key = make();
    let bad_key = make();
    let healthy = format!(r#"{{"title":"Good","credentials":[{good_key}]}}"#);
    let parse = |rows: &str| {
        let doc = format!(r#"{{"accounts":[{{"items":[{rows}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "case.cxf", doc.as_bytes()).unwrap()
    };
    let wrapped = format!(r#"{{"passkey":{{"_0":{bad_key}}},"id":"p"}}"#);
    let row = format!(r#"{{"title":"Bad","credentials":[{{"type":"basic-auth","username":"alice","password":"example"}},{wrapped}]}}"#);
    let mut store = MemoryStore::with_default_vault();
    commit_migration(&mut store, &parse(&healthy).items, &options("skip"));
    let bad = parse(&row);
    assert!(bad.items[0].has_damaged_credentials && bad.items[0].passkeys.is_empty());
    let r = commit_migration(&mut store, &bad.items, &options("keep_both")).report;
    assert!(r.errors.iter().any(|e| e.contains(ERR_PASSKEY_CONFLICT)));
    let malformed = format!(r#"{{"title":"No output","credentials":{bad_key}}}"#);
    let typed = row.replace(r#""passkey":{"_0":"#, r#""type":"passkey","passkey":{"_0":"#);
    assert_ne!(row, typed);
    let bad = parse(&typed);
    assert!(bad.items[0].has_damaged_credentials && bad.items[0].passkeys.is_empty());
    let r = commit_migration(&mut store, &bad.items, &options("keep_both")).report;
    assert!(r.errors.iter().any(|e| e.contains(ERR_PASSKEY_CONFLICT)));
    let wrapper_key = bad_key.replacen(r#""type":"passkey""#, r#""_0":{}"#, 1);
    let sibling = row.replace(&wrapped, &format!(r#"{{"passkey":{wrapper_key}}}"#));
    let nested = row.replace(&wrapped, &format!(r#"{{"passkey":{{"_0":{{}},"extra":[{bad_key}]}}}}"#));
    for variant in [&sibling, &nested] {
        let failed = parse(variant);
        assert!(failed.items[0].has_damaged_credentials && failed.items[0].passkeys.is_empty());
        let r = commit_migration(&mut store, &failed.items, &options("keep_both")).report;
        assert!(r.errors.iter().any(|e| e.contains(ERR_PASSKEY_CONFLICT)));
    }
    for container in [
        row.clone(), format!("[[{row}]]"), format!(r#"{{"title":"Bad","credentials":[{bad_key}]}}"#),
    ] {
        let damaged = format!(r#"{{"items":{container}}}"#);
        let normal = format!(r#"{{"items":[{healthy}]}}"#);
        for accounts in [format!("{damaged},{normal}"), format!("{normal},{damaged}")] {
            let doc = format!(r#"{{"accounts":[{accounts}]}}"#);
            let p = crate::MigrationRegistry::default().parse_for_provider("cxf","test.cxf",doc.as_bytes()).unwrap();
            assert_eq!(p.items.len(), 1);
            assert_eq!(p.items[0].title, "Good");
            for policy in ["skip","keep_both","overwrite"] {
                let mut empty = MemoryStore::with_default_vault();
                let report = commit_migration(&mut empty, &p.items, &options(policy)).report;
                assert!(empty.items.is_empty());
                assert!(report.errors.iter().any(|e| e.contains(ERR_PASSKEY_CONFLICT)));
            }
        }
    }
    let identical = format!(r#"{{"accounts":[{{"items":{healthy}}},{{"items":[{healthy}]}}]}}"#);
    let p = crate::MigrationRegistry::default().parse_for_provider("cxf","test.cxf",identical.as_bytes()).unwrap();
    assert_eq!(p.items.len(), 1);
    assert!(!p.items[0].has_passkey_conflict);
    for input in [row, malformed, typed, sibling, nested] {
        for rows in [format!("{input},{healthy}"), format!("{healthy},{input}")] {
            let p = parse(&rows);
            assert!(!p.items.is_empty() && p.items.iter().all(|i| i.has_passkey_conflict));
        }
    }
}

#[test]
fn otp_damage_controls_overwrite_across_csv_and_onepassword_json() {
    let source = |format: &str, otp: &str, password: &str| {
        let (provider, name, doc) = match format {
            "cli" => ("onepassword", "export.json", format!(r#"{{"id":"x","title":"Site","category":"LOGIN",
                "fields":[{{"purpose":"USERNAME","value":"alice"}},{{"purpose":"PASSWORD","value":"{password}"}},
                {{"type":"OTP","value":"{otp}"}}]}}"#)),
            "1pux" => ("onepassword", "export.json", format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"x","categoryUuid":"001",
                "overview":{{"title":"Site"}},"details":{{"loginFields":[{{"designation":"username","value":"alice"}},
                 {{"designation":"password","value":"{password}"}}],"sections":[{{"fields":[{{"value":{{"totp":"{otp}"}}}}]}}]}}}}]}}]}}]}}"#)),
            provider => (provider, "Passwords.csv", format!("Title,Username,Password,OTPAuth\nSite,alice,{password},{otp}\n")),
        };
        crate::MigrationRegistry::default().parse_for_provider(provider, name, doc.as_bytes()).unwrap()
    };
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();
    for format in ["apple_passwords", "onepassword", "cli", "1pux"] {
        for (otp, damaged) in [
            ("otpauth://totp/alice?issuer=Bank", true),
            ("otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP", true),
            ("not a seed!", true),
            ("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512", false),
            ("otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP&counter=4", false),
        ] {
            let mut store = MemoryStore::with_default_vault();
            commit_migration(&mut store, &source(format, "", "old").items, &opts);
            let preview = source(format, otp, "");
            let item = &preview.items[0];
            assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == otp));
            let report = commit_migration(&mut store, &preview.items, &opts).report;
            assert_eq!(report.failed_count, usize::from(damaged), "{format} {otp}");
            assert_eq!(store.login("alice").password, if damaged { "old" } else { "" });
        }
    }
}

#[test]
fn onepassword_note_body_must_be_text_before_overwrite() {
    let parse = |body: &str| {
        let doc = format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"x","categoryUuid":"003",
            "overview":{{"title":"Note"}},"details":{{"notesPlain":{body}}}}}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", doc.as_bytes()).unwrap()
    };
    let mut store = MemoryStore::with_default_vault();
    let opts = options("overwrite");
    commit_migration(&mut store, &parse(r#""original""#).items, &opts);
    for body in ["{}", "[]", "42", "false"] {
        let incoming = parse(body);
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(report.failed_count, 1, "{body}");
        assert_eq!(store.items[0].notes, "original");
        assert!(incoming.summary.warnings.iter().any(|w| w.contains("malformed_credential")));
    }
    for body in ["null", r#""""#] {
        let incoming = parse(body);
        assert_eq!(commit_migration(&mut store, &incoming.items, &opts).report.updated_count, 1);
        assert_eq!(store.items[0].notes, "Note");
    }
}

#[test]
fn onepassword_bad_routing_fields_do_not_silently_select_defaults() {
    for (name, original, field, malformed) in [
        ("export.json", r#"{"accounts":[{"vaults":[{"attrs":{"name":"Personal"},"items":[{"categoryUuid":"001","overview":{"title":"Site","url":"https://site.example"},"details":{"password":"pw"}}]}]}]}"#, r#""Personal""#, "[]"),
        ("export.json", r#"{"accounts":[{"vaults":[{"items":[{"categoryUuid":"001","overview":{"title":"Site","url":"https://site.example"},"details":{"password":"pw"}}]}]}]}"#, r#""001""#, "{}"),
        ("op.json", r#"[{"id":"a","category":"LOGIN","title":"Site","fields":[{"purpose":"PASSWORD","value":"pw"}]}]"#, r#""LOGIN""#, "[]"),
        ("op.json", r#"[{"id":"a","category":"LOGIN","title":"Site","fields":[{"purpose":"PASSWORD","value":"pw"}]}]"#, r#""PASSWORD""#, "{}"),
    ] {
        let parse = |doc: &str| crate::MigrationRegistry::default()
            .parse_for_provider("onepassword", name, doc.as_bytes()).unwrap();
        assert!(!parse(original).items[0].has_damaged_credentials, "{field}");
        assert!(parse(&original.replace(field, malformed)).items[0].has_damaged_credentials, "{field}");
    }
}

#[test]
fn malformed_cxf_editable_containers_are_not_empty_passwords() {
    let parse = |password: &str| {
        let doc = format!(r#"{{"accounts":[{{"items":[{{"title":"Site","credentials":[
            {{"type":"basic-auth","username":"alice","password":{password}}}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf","doc.cxf",doc.as_bytes()).unwrap()
    };
    let opts = options("overwrite");
    for bad in ["[]","{}",r#"{"fieldType":"concealed-string","value":[]}"#, r#"{"value":{}}"#] {
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &parse(r#""original""#).items, &opts);
        let broken = parse(bad);
        let report = commit_migration(&mut store, &broken.items, &opts).report;
        assert_eq!(report.updated_count, 0, "{bad}");
        assert!(broken.summary.warnings.iter().any(|w| w.contains("malformed_basic_auth")));
        assert_eq!(store.login("alice").password, "original");
        let empty = parse(r#"{"fieldType":"concealed-string","value":""}"#);
        assert_eq!(commit_migration(&mut store, &empty.items, &opts).report.updated_count, 1);
        assert!(store.login("alice").password.is_empty());
    }
}

#[test]
fn hidden_primary_accounts_reserve_their_slot_before_inferred_labels() {
    let opts = options("overwrite");
    for cli in [false, true] {
        let parse = |hidden: bool, purpose: bool, reverse: bool| {
            let pw = if hidden { "changed" } else { "original" };
            let doc = if cli {
                let custom = r#"{"id":"custom","label":"Username","value":"alice"}"#;
                let name = if purpose { r#"{"purpose":"USERNAME","type":"CONCEALED","value":"bob"}"# }
                    else { r#"{"id":"username","type":"CONCEALED","value":"bob"}"# };
                let fields = if !hidden { custom.to_string() } else if reverse { format!("{custom},{name}") } else { format!("{name},{custom}") };
                format!(r#"[{{"category":"SERVER","title":"Machine","fields":[{fields},
                    {{"id":"host","value":"host.example"}},{{"id":"password","value":"{pw}"}}]}}]"#)
            } else {
                let custom = r#"{"fields":[{"id":"custom","title":"Username","value":{"string":"alice"}}]}"#;
                let name = r#"{"fields":[{"id":"username","value":{"concealed":"bob"}}]}"#;
                let declared = if hidden && purpose { r#"{"designation":"username","fieldType":"P","value":"bob"}"# } else { "" };
                let groups = if !hidden || purpose { custom.to_string() } else if reverse { format!("{custom},{name}") } else { format!("{name},{custom}") };
                format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"s","categoryUuid":"110","overview":{{"title":"Machine"}},
                    "details":{{"loginFields":[{declared}],"sections":[{groups},{{"fields":[{{"id":"host","value":{{"string":"host.example"}}}},
                    {{"id":"password","value":{{"concealed":"{pw}"}}}}]}}]}}}}]}}]}}]}}"#)
            };
            crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", doc.as_bytes()).unwrap()
        };
        for purpose in [false, true] {
            for reverse in [false, true] {
                let mut store = MemoryStore::with_default_vault();
                commit_migration(&mut store, &parse(false, purpose, reverse).items, &opts);
                let incoming = parse(true, purpose, reverse);
                let report = commit_migration(&mut store, &incoming.items, &opts).report;
                assert_eq!(store.login("alice").password, "original", "cli={cli} purpose={purpose} reverse={reverse}");
                assert_eq!((report.updated_count, report.imported_count), (0, 1));
                assert!(incoming.items[0].username.is_empty());
                let extras = &incoming.items[0].sections;
                assert!(extras.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "bob"));
                assert!(extras.iter().flat_map(|s| &s.fields).any(|f| f.value == "alice"));
            }
        }
    }
}

#[test]
fn concealed_username_conflicts_are_independent_of_field_order() {
    let opts = options("overwrite");
    for cli in [true, false] {
        let parse = |hidden: &str, visible: &str, reverse: bool, pw: &str| {
            let (a, b) = if cli {
                (format!(r#"{{"id":"username","type":"CONCEALED","value":"{hidden}"}}"#),
                 format!(r#"{{"id":"user","value":"{visible}"}}"#))
            } else {
                (format!(r#"{{"id":"username","value":{{"concealed":"{hidden}"}}}}"#),
                 format!(r#"{{"id":"user","value":{{"string":"{visible}"}}}}"#))
            };
            let names = if reverse { format!("{b},{a}") } else { format!("{a},{b}") };
            let doc = if cli {
                format!(r#"[{{"category":"SERVER","title":"Site","fields":[{names},{{"id":"host","value":"host.example"}},
                    {{"id":"password","value":"{pw}"}}]}}]"#)
            } else {
                format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"s","categoryUuid":"110","overview":{{"title":"Site"}},
                    "details":{{"sections":[{{"fields":[{names},{{"id":"host","value":{{"string":"host.example"}}}},
                    {{"id":"password","value":{{"concealed":"{pw}"}}}}]}}]}}}}]}}]}}]}}"#)
            };
            crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", doc.as_bytes()).unwrap()
        };
        for reverse in [false, true] {
            let mut store = MemoryStore::with_default_vault();
            let original = parse(" alice ", "alice", reverse, "old");
            assert!(!original.items[0].has_damaged_credentials);
            commit_migration(&mut store, &original.items, &opts);
            let incoming = parse("bob", "alice", reverse, "new");
            let report = commit_migration(&mut store, &incoming.items, &opts).report;
            assert_eq!(store.items[0].password, "old", "cli={cli} reverse={reverse}");
            assert_eq!(report.failed_count, 1);
            assert_eq!(incoming.items[0].username, "alice");
            assert!(incoming.items[0].sections.iter().flat_map(|s| &s.fields)
                .any(|f| f.field_type == "password" && f.value == "bob"));
            let hidden = parse("bob", "", reverse, "pw");
            assert!(hidden.items[0].username.is_empty());
            assert!(!hidden.items[0].has_damaged_credentials);
        }
    }
}

#[test]
fn explicit_hidden_usernames_stay_protected_and_missing_primary_values_prevent_overwrite() {
    for cli in [false, true] {
        let parse = |value: &str| {
            let doc = if cli {
                format!(r#"[{{"title":"Site","category":"LOGIN","fields":[
                    {{"purpose":"USERNAME","type":"CONCEALED","value":"hidden"}},
                    {{"purpose":"PASSWORD"{value}}},{{"label":"optional"}}]}}]"#)
            } else {
                format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"s","categoryUuid":"001","overview":{{"title":"Site"}},
                    "details":{{"loginFields":[{{"designation":"username","fieldType":"P","value":"hidden"}},
                        {{"designation":"password"{value}}},{{"name":"optional"}}]}}}}]}}]}}]}}"#)
            };
            crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", doc.as_bytes()).unwrap()
        };
        let opts = options("overwrite");
        let mut store = MemoryStore::with_default_vault();
        let old = parse(r#","value":"old""#);
        assert!(!old.items[0].has_damaged_credentials);
        assert!(old.items[0].username.is_empty());
        assert!(old.items[0].sections.iter().flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value == "hidden"));
        commit_migration(&mut store, &old.items, &opts);
        for missing in ["", r#","value":null"#] {
            let report = commit_migration(&mut store, &parse(missing).items, &opts).report;
            assert_eq!(report.failed_count, 1);
            assert_eq!(store.login("").password, "old");
        }
        assert!(!parse(r#","value":"""#).items[0].has_damaged_credentials);
    }
}

#[test]
fn structured_username_conflicts_cannot_replace_the_designated_account() {
    let opts = options("overwrite");
    for cli in [false, true] {
        let parse = |user: &str, reverse: bool, pw: &str| {
            let doc = if cli {
                let designated = r#"{"purpose":"USERNAME","value":"alice"}"#;
                let template = format!(r#"{{"id":"username","value":"{user}"}}"#);
                let names = if reverse { format!("{template},{designated}") } else { format!("{designated},{template}") };
                format!(r#"[{{"category":"SERVER","title":"Host","fields":[{names},
                    {{"id":"host","value":"host.example"}},{{"id":"password","value":"{pw}"}}]}}]"#)
            } else {
                let main = r#"{"designation":"username","value":"alice"}"#;
                let other = format!(r#"{{"id":"username","value":{{"string":"{user}"}}}}"#);
                let (login, extra) = if reverse {
                    ("", format!(r#"{{"id":"user","value":{{"string":"alice"}}}},{other}"#))
                } else { (main, other) };
                format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"s","categoryUuid":"110","overview":{{"title":"Host"}},
                    "details":{{"loginFields":[{login}],"sections":[{{"fields":[{extra},{{"id":"host","value":{{"string":"host.example"}}}},
                    {{"id":"password","value":{{"concealed":"{pw}"}}}}]}}]}}}}]}}]}}]}}"#)
            };
            crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", doc.as_bytes()).unwrap()
        };
        for reverse in [false, true] {
            for (user, conflict) in [("bob", true), ("Alice", true), ("alıce", true), (" alice ", false)] {
                let mut store = MemoryStore::with_default_vault();
                commit_migration(&mut store, &parse("alice", reverse, "old").items, &opts);
                let incoming = parse(user, reverse, "new");
                let report = commit_migration(&mut store, &incoming.items, &opts).report;
                assert_eq!(report.failed_count, usize::from(conflict), "cli={cli} reverse={reverse} {user}");
                assert_eq!(store.items[0].password, if conflict { "old" } else { "new" });
                if conflict {
                    assert!(incoming.items[0].sections.iter().flat_map(|s| &s.fields)
                        .any(|f| f.field_type == "password" && f.value == user));
                }
            }
        }
    }
}

#[test]
fn structured_password_declarations_preserve_auxiliary_values_and_refuse_conflicts() {
    let opts = options("overwrite");
    for (category, cli_kind, primary, auxiliary) in [
        ("110", "SERVER", "password", "passphrase"),
        ("112", "API_CREDENTIAL", "credential", "token"),
    ] {
        for cli in [false, true] {
            let parse = |extra_id: &str, extra: &str, reverse: bool| {
                let field = |id: &str, value: &str| if cli {
                    format!(r#"{{"type":"CONCEALED","id":"{id}","value":"{value}"}}"#)
                } else {
                    format!(r#"{{"id":"{id}","value":{{"concealed":"{value}"}}}}"#)
                };
                let other = field(extra_id, extra);
                let main = field(primary, "primary");
                let fields = if reverse { format!("{main},{other}") } else { format!("{other},{main}") };
                let doc = if cli {
                    format!(r#"[{{"id":"s","category":"{cli_kind}","title":"Test","fields":[{fields}]}}]"#)
                } else {
                    format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"s","categoryUuid":"{category}","overview":{{"title":"Test"}},
                        "details":{{"sections":[{{"fields":[{fields}]}}]}}}}]}}]}}]}}"#)
                };
                crate::MigrationRegistry::default().parse_for_provider("onepassword","input.json",doc.as_bytes()).unwrap()
            };
            for reverse in [false, true] {
                let mut store = MemoryStore::with_default_vault();
                let mut old = parse(primary, "primary", reverse);
                assert!(!old.items[0].has_damaged_credentials);
                old.items[0].password = "old".into();
                commit_migration(&mut store, &old.items, &opts);
                let conflict = parse(primary, "different", reverse);
                let report = commit_migration(&mut store, &conflict.items, &opts).report;
                assert_eq!(report.failed_count, 1, "cli={cli} category={category}");
                assert_eq!(store.items[0].password, "old");
                for candidate in ["primary", "different"] {
                    let item = &conflict.items[0];
                    assert!(item.password == candidate || item.sections.iter().flat_map(|s| &s.fields)
                        .any(|f| f.field_type == "password" && f.value == candidate));
                }
                let incoming = parse(auxiliary, "auxiliary", reverse);
                let report = commit_migration(&mut store, &incoming.items, &opts).report;
                assert_eq!(report.updated_count, 1);
                assert_eq!(store.items[0].password, "primary");
                assert!(store.items[0].sections.iter().flat_map(|s| &s.fields)
                    .any(|f| f.field_type == ExtraFieldType::Password && f.value == "auxiliary"));
            }
        }
    }
}

#[test]
fn server_password_wins_across_sections_and_field_orders() {
    for cli in [false, true] {
        let parse = |reverse: bool, secret: &str, primary_id: &str, other_id: &str, other_label: &str| {
            let doc = if cli {
                let other = r#"{"id":"custom-jump","type":"CONCEALED","label":"Jump Host Passphrase","value":"jump","section":{"label":"Jump"}}"#;
                let actual = format!(r#"{{"type":"CONCEALED","id":"{primary_id}","label":"Password","value":"{secret}"}}"#);
                let fields = if reverse { format!("{actual},{other}") } else { format!("{other},{actual}") };
                format!(r#"[{{"id":"s","category":"SERVER","title":"Test","fields":[{{"id":"host","value":"host.example"}},{fields}]}}]"#)
            } else {
                let other = r#"{"title":"Jump","fields":[{"id":"custom-jump","title":"Jump Host Passphrase","value":{"concealed":"jump"}}]}"#;
                let actual = format!(r#"{{"fields":[{{"id":"{primary_id}","title":"Password","value":{{"concealed":"{secret}"}}}}]}}"#);
                let groups = if reverse { format!("{actual},{other}") } else { format!("{other},{actual}") };
                format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"s","categoryUuid":"110","overview":{{"title":"Test"}},
                    "details":{{"sections":[{{"fields":[{{"id":"host","value":{{"string":"host.example"}}}}]}},{groups}]}}}}]}}]}}]}}"#)
            };
            let doc = doc.replace("Jump Host Passphrase", other_label).replace("custom-jump", other_id);
            crate::MigrationRegistry::default().parse_for_provider("onepassword","input.json",doc.as_bytes()).unwrap()
        };
        let opts = options("overwrite");
        for primary in ["custom-main", "password"] {
            for (other_id, other) in [
                ("custom-jump", "Jump Host Passphrase"), ("passphrase", "Jump Host Passphrase"),
                ("custom-jump", "Bastion Passphrase"), ("custom-jump", "Jump Host Password"),
                ("custom-jump", "Jump Host Private Key"),
            ] {
                for reverse in [false, true] {
                    let mut store = MemoryStore::with_default_vault();
                    commit_migration(&mut store, &parse(true, "old", "password", other_id, other).items, &opts);
                    let incoming = parse(reverse, "primary", primary, other_id, other);
                    let report = commit_migration(&mut store, &incoming.items, &opts).report;
                    assert_eq!(report.updated_count, 1);
                    assert_eq!(store.items[0].password, "primary", "cli={cli} reverse={reverse} id={primary} label={other}");
                    assert!(store.items[0].sections.iter().any(|s| s.name == "Jump" && s.fields.iter()
                        .any(|f| f.field_type == ExtraFieldType::Password && f.label == other && f.value == "jump")));
                }
            }
        }
        let only_jump = parse(false, "", "custom-main", "custom-jump", "Jump Host Passphrase");
        assert!(only_jump.items[0].password.is_empty());
    }
}

#[test]
fn cli_note_purpose_requires_text_for_overwrite() {
    let parse = |value: &str| {
        let doc = format!(r#"[{{"id":"n","category":"SECURE_NOTE","title":"Test","fields":[
            {{"purpose":"NOTES","type":"STRING","value":{value}}}]}}]"#);
        crate::MigrationRegistry::default().parse_for_provider("onepassword","input.json",doc.as_bytes()).unwrap()
    };
    for raw in ["false","true","42","[]","{}"] {
        let mut store = MemoryStore::with_default_vault();
        let opts = options("overwrite");
        commit_migration(&mut store, &parse(r#""body""#).items, &opts);
        let incoming = parse(raw);
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(store.items[0].notes, "body", "{raw}");
        assert_eq!(report.failed_count, 1);
        assert!(!incoming.summary.warnings.is_empty());
        let valid = parse(r#""false""#);
        assert_eq!(commit_migration(&mut store, &valid.items, &opts).report.updated_count, 1);
        assert_eq!(store.items[0].notes, "false");
    }
}

#[test]
fn multiple_keyfold_passkey_groups_keep_the_unnamed_primary() {
    let mut src = login("example.com", "", "");
    src.title = "Unique title".into();
    src.source_vault = "Personal".into();
    for (rp, id) in [("example.com", "YQ"), ("login.example.com", "Yg")] {
        let raw = keyfold_crypto::create_passkey_credential(rp, true).unwrap();
        let mut pk = passkey(rp, "bob", id);
        pk.user_handle = "Yw".into();
        pk.private_key_pkcs8 = crate::base64url_encode(raw.private_key_pkcs8.as_der());
        src.passkeys.push(pk);
    }
    for reverse in [false,true] {
        if reverse { src.passkeys.reverse(); }
        let doc = crate::providers::cxf::export_items_to_cxf_json("Keyfold", std::slice::from_ref(&src), 1765800001);
        let parse = |s: &str| crate::MigrationRegistry::default().parse_for_provider("cxf","test.cxf",s.as_bytes()).unwrap();
        let incoming = parse(&doc);
        assert_eq!(incoming.items.len(), 2);
        assert!(incoming.items.iter().all(|i| i.passkeys.len() == 1 && i.passkeys[0].user_name == "bob"));
        let mut store = MemoryStore::with_default_vault();
        let mut other = passkey_only("example.com", "bob", "Yw");
        other.title = src.title.clone();
        other.source_vault = src.source_vault.clone();
        let opts = options("overwrite");
        commit_migration(&mut store, &[src.clone(), other], &opts);
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(store.login("bob").passkeys.len(), 1);
        assert_eq!(store.login("").passkeys.len(), 2);
        assert_eq!(report.updated_count, 1);
        assert!(incoming.items.iter().any(|i| i.title == src.title && i.username.is_empty()));
        assert!(parse(&doc.replace("app.keyfold", "elsewhere.example")).items.iter().all(|i| i.username == "bob"));
    }
}

#[test]
fn malformed_collection_chains_protect_deep_recognizable_targets() {
    let mut branch = r#"{"items":["x"]}"#.to_string();
    for _ in 0..35 {
        branch = format!(r#"{{"subCollections":{branch}}}"#);
    }
    let doc = format!(r#"{{"accounts":[{{"fullName":"Personal","collections":{branch},
        "items":[{{"id":"x","title":"A","credentials":[{{"type":"basic-auth","username":"one","password":"new"}}]}},
                 {{"id":"y","title":"B","credentials":[{{"type":"basic-auth","username":"two","password":"new"}}]}}]}}]}}"#);
    let p = crate::MigrationRegistry::default().parse_for_provider("cxf","test.cxf",doc.as_bytes()).unwrap();
    let opts = options("overwrite");
    let mut store = MemoryStore::with_default_vault();
    let mut old = p.items.clone();
    for i in &mut old {
        i.has_damaged_credentials = false;
        i.password = "old".into();
    }
    commit_migration(&mut store, &old, &opts);
    let report = commit_migration(&mut store, &p.items, &opts).report;
    assert_eq!(store.login("one").password, "old");
    assert_eq!(store.login("two").password, "new");
    assert_eq!((report.failed_count, report.updated_count), (1, 1));
}

#[test]
fn cxf_item_time_cannot_replace_two_independent_passkey_histories() {
    let rp = "site.example";
    let mut item = login(rp, "alice", "");
    item.source_vault = "Personal".into();
    let times = [("YQ", 1_700_000_000_135, 1_730_000_000_456), ("Yg", 1_710_000_000_579, 0)];
    for (id, created, used) in times {
        let mut pk = passkey(rp, "alice", id);
        let raw = keyfold_crypto::create_passkey_credential(rp, true).unwrap();
        pk.user_handle = "YQ".into();
        pk.private_key_pkcs8 = crate::base64url_encode(raw.private_key_pkcs8.as_der());
        pk.created_at_ms = created;
        pk.last_used_at_ms = used;
        item.passkeys.push(pk);
    }
    let doc = crate::providers::cxf::export_items_to_cxf_json("Keyfold", std::slice::from_ref(&item), 1765800001);
    let p = crate::MigrationRegistry::default().parse_for_provider("cxf", "source.cxf", doc.as_bytes()).unwrap();
    assert_eq!(p.items[0].passkeys.len(), 2);
    assert!(p.items[0].passkeys.iter().all(|pk| pk.created_at_ms == 0 && pk.last_used_at_ms == 0));
    let mut store = MemoryStore::with_default_vault();
    let opts = options("overwrite");
    commit_migration(&mut store, &[item], &opts);
    let incoming = incoming_item_from_json(&p.items[0].to_json()).unwrap();
    let r = commit_migration(&mut store, &[incoming], &opts).report;
    assert_eq!(r.updated_count, 1);
    for (id, created, used) in times {
        let key = store.login("alice").passkeys.iter().find(|pk| pk.credential_id == id).unwrap();
        assert_eq!((key.created_at_ms, key.last_used_at_ms), (created, used), "{id}");
    }
}

#[test]
fn cxf_overwrite_retains_registration_origin_on_the_same_credential() {
    let rp = "site.example";
    let raw = keyfold_crypto::create_passkey_credential(rp, true).unwrap();
    for origin in ["android:apk-key-hash:example", "https://login.site.example", ""] {
        let mut source = passkey_only(rp, "bob", "YQ");
        source.source_vault = "Personal".into();
        let pk = &mut source.passkeys[0];
        pk.origin = origin.to_string();
        pk.user_handle = "Yg".into();
        pk.private_key_pkcs8 = crate::base64url_encode(raw.private_key_pkcs8.as_der());
        let doc = crate::providers::cxf::export_items_to_cxf_json("Keyfold", std::slice::from_ref(&source), 1765800001);
        let p = crate::MigrationRegistry::default().parse_for_provider("cxf", "export.cxf", doc.as_bytes()).unwrap();
        assert_eq!(p.items[0].passkeys[0].origin, "https://site.example");
        let mut store = MemoryStore::with_default_vault();
        let opts = options("overwrite");
        commit_migration(&mut store, &[source], &opts);
        let r = commit_migration(&mut store, &p.items, &opts).report;
        assert_eq!(r.updated_count, 1);
        assert_eq!(store.login("bob").passkeys[0].origin, if origin.is_empty() { "https://site.example" } else { origin });
    }
}

#[test]
fn keyfold_passkey_only_roundtrip_keeps_empty_login_name_and_named_credential() {
    let rp = "site.example";
    let pk = keyfold_crypto::create_passkey_credential(rp, true).unwrap();
    let mut original = passkey_only(rp, "", "YQ");
    original.source_vault = "Personal".into();
    let saved = original.passkeys.first_mut().unwrap();
    saved.user_name = "bob".into();
    saved.user_handle = "Yg".into();
    saved.private_key_pkcs8 = crate::base64url_encode(pk.private_key_pkcs8.as_der());
    let doc = crate::providers::cxf::export_items_to_cxf_json("Keyfold", std::slice::from_ref(&original), 1765800001);
    assert!(!doc.contains("basic-auth"));
    let parse = |doc: &str| crate::MigrationRegistry::default()
        .parse_for_provider("cxf", "source.cxf", doc.as_bytes()).unwrap();
    let incoming = parse(&doc);
    assert_eq!(incoming.items[0].passkeys[0].user_name, "bob");
    assert!(incoming.items[0].username.is_empty());
    let mut store = MemoryStore::with_default_vault();
    let opts = options("overwrite");
    let mut named = passkey_only(rp, "bob", "Yw");
    named.source_vault = "Personal".into();
    commit_migration(&mut store, &[original, named], &opts);
    let report = commit_migration(&mut store, &incoming.items, &opts).report;
    assert_eq!((report.updated_count, report.imported_count), (1, 0));
    assert_eq!(store.login("bob").passkeys.len(), 1);
    assert_eq!(store.login("").passkeys.len(), 1);
    assert_eq!(parse(&doc.replace("app.keyfold", "example.com")).items[0].username, "bob");
}

#[test]
fn both_subcollection_aliases_participate_in_overwrite_protection() {
    let parse = |sub: &str, password: &str| {
        let doc = format!(r#"{{"accounts":[{{"fullName":"Personal","collections":[{{"title":"Root",{sub}}}],
            "items":[{{"id":"x","title":"A","credentials":[{{"type":"basic-auth","username":"one","password":"{password}"}}]}},
                     {{"id":"y","title":"B","credentials":[{{"type":"basic-auth","username":"two","password":"{password}"}}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "export.cxf", doc.as_bytes()).unwrap()
    };
    let opts = options("overwrite");
    for refs in [r#""subCollections":null,"subcollections":{"title":"Work","items":["x"]}"#,
                 r#""subcollections":[{"title":"Work","items":["x"]}],"subCollections":[]"#] {
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &parse(r#""subCollections":[]"#, "old").items, &opts);
        let incoming = parse(refs, "new");
        assert!(!incoming.summary.warnings.is_empty());
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(store.login("one").password, "old");
        assert_eq!(store.login("two").password, "new");
        assert_eq!((report.failed_count, report.updated_count), (1, 1));
    }
    let valid = parse(r#""subcollections":[{"title":"Work","items":["x"]}]"#, "pw");
    assert_eq!(valid.items[0].source_vault, "Work");
    assert!(!valid.items[0].has_damaged_credentials);
}

#[test]
fn explicit_structured_ids_outrank_mutable_1password_labels() {
    for (category, cli_kind, field, label, expected) in [
        ("110", "SERVER", "host", "Passphrase Host", "ssh.example"),
        ("110", "SERVER", "port", "Private Key", "22"),
        ("102", "DATABASE", "server", "Password", "db.example"),
        ("112", "API_CREDENTIAL", "endpoint", "Token URL", "api.example"),
        ("112", "API_CREDENTIAL", "type", "Token Provider", "service"),
    ] {
        let key_id = if category == "112" { "credential" } else { "password" };
        for cli in [false, true] {
            for concealed in [false, true] {
                let (metadata, password) = if cli {
                    let ty = if concealed { "CONCEALED" } else { "STRING" };
                    (format!(r#"{{"id":"{field}","label":"{label}","type":"{ty}","value":"{expected}"}}"#),
                     format!(r#"{{"id":"{key_id}","type":"CONCEALED","value":"actual"}}"#))
                } else {
                    let ty = if concealed { "concealed" } else { "string" };
                    (format!(r#"{{"id":"{field}","title":"{label}","value":{{"{ty}":"{expected}"}}}}"#),
                     format!(r#"{{"id":"{key_id}","value":{{"concealed":"actual"}}}}"#))
                };
                for fields in [format!("{metadata},{password}"), format!("{password},{metadata}")] {
                    let doc = if cli {
                        format!(r#"[{{"id":"a","category":"{cli_kind}","title":"Site","fields":[{fields}]}}]"#)
                    } else {
                        format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"a","categoryUuid":"{category}","overview":{{"title":"Site"}},
                            "details":{{"sections":[{{"fields":[{fields}]}}]}}}}]}}]}}]}}"#)
                    };
                    let p = crate::MigrationRegistry::default().parse_for_provider("onepassword", "test.json", doc.as_bytes()).unwrap();
                    let item = &p.items[0];
                    assert_eq!(item.password, "actual", "{fields}");
                    let slot = match field {
                        "port" => &item.dev_meta.port,
                        "endpoint" => &item.dev_meta.endpoint,
                        "type" => &item.dev_meta.provider,
                        _ => &item.dev_meta.host,
                    };
                    if concealed {
                        assert_ne!(slot, expected);
                        assert!(item.sections.iter().flat_map(|s| &s.fields)
                            .any(|f| f.field_type == "password" && f.value == expected));
                    } else {
                        assert_eq!(slot, expected, "{fields}");
                    }
                }
            }
        }
    }
}

#[test]
fn keyfold_roundtrip_keeps_the_primary_login_unnamed() {
    let parse = |doc: &str| crate::MigrationRegistry::default()
        .parse_for_provider("cxf", "source.cxf", doc.as_bytes()).unwrap();
    let source = r#"{"accounts":[{"fullName":"Personal","items":[{"id":"i","title":"Site","scope":{"urls":["https://site.example"]},"credentials":[
        {"type":"basic-auth","password":"first"},{"type":"basic-auth","username":"bob","password":"second"},
        {"type":"totp","username":"bob","secret":"JBSWY3DPEHPK3PXP"}]}]}]}"#;
    let mut round = parse(source);
    assert!(round.items[0].username.is_empty());
    let mut store = MemoryStore::with_default_vault();
    let opts = options("overwrite");
    let mut old = round.items[0].clone();
    old.username = "bob".into();
    old.password = "original".into();
    commit_migration(&mut store, &[old], &opts);
    for n in 0..2 {
        let exported = crate::providers::cxf::export_items_to_cxf_json("Keyfold", &round.items, 1765800001);
        round = parse(&exported);
        let report = commit_migration(&mut store, &round.items, &opts).report;
        assert_eq!(store.login("bob").password, "original");
        assert_eq!(report.updated_count, n);
        assert_eq!(store.login("").password, "first");
        let item = &round.items[0];
        assert!(item.username.is_empty() && !item.totp_secret.is_empty());
        assert!(item.sections.iter().flat_map(|s| &s.fields)
            .any(|f| f.value == "second" && f.field_type == "password"));
    }
}

#[test]
fn explicit_api_username_id_precedes_its_token_label() {
    for cli in [false, true] {
        let key = if cli { r#"{"id":"credential","type":"CONCEALED","value":"actual"}"# }
            else { r#"{"id":"credential","value":{"concealed":"actual"}}"# };
        for concealed in [false, true] {
            let user = if cli {
                let kind = if concealed { "CONCEALED" } else { "STRING" };
                format!(r#"{{"id":"username","label":"Token ID","type":"{kind}","value":"identifier"}}"#)
            } else {
                let kind = if concealed { "concealed" } else { "string" };
                format!(r#"{{"id":"username","title":"Token ID","value":{{"{kind}":"identifier"}}}}"#)
            };
            for fields in [format!("{user},{key}"), format!("{key},{user}")] {
                let doc = if cli {
                    format!(r#"[{{"id":"a","category":"API_CREDENTIAL","title":"Site","fields":[{fields}]}}]"#)
                } else {
                    format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"a","categoryUuid":"112","overview":{{"title":"Site"}},
                        "details":{{"sections":[{{"fields":[{fields}]}}]}}}}]}}]}}]}}"#)
                };
                let preview = crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", doc.as_bytes()).unwrap();
                let item = &preview.items[0];
                assert_eq!(item.password, "actual", "{fields}");
                assert_eq!(item.username, if concealed { "" } else { "identifier" });
                assert!(!item.has_damaged_credentials);
                if concealed {
                    assert!(item.sections.iter().flat_map(|s| &s.fields)
                        .any(|f| f.field_type == "password" && f.value == "identifier"));
                }
            }
        }
    }
}

#[test]
fn repeated_item_id_blocks_overwrite_only_when_referenced() {
    let parse = |refs: &str, id: &str, pw: &str| {
        let doc = format!(r#"{{"accounts":[{{"id":"a","fullName":"Home","collections":[{{"title":"Work","items":[{refs}]}}],
            "items":[{{"id":"x","title":"A","credentials":[{{"type":"basic-auth","username":"one","password":"{pw}"}}]}},
                     {{"id":"{id}","title":"B","credentials":[{{"type":"basic-auth","username":"two","password":"{pw}"}}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "export.cxf", doc.as_bytes()).unwrap()
    };
    for (refs, ambiguous) in [(r#""x""#, true), (r#"{"account":"a","item":"x"}"#, true), ("", false)] {
        let mut store = MemoryStore::with_default_vault();
        let opts = options("overwrite");
        let original = parse(if ambiguous { r#""x","y""# } else { "" }, "y", "old");
        commit_migration(&mut store, &original.items, &opts);
        let incoming = parse(refs, "x", "new");
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        for user in ["one", "two"] {
            assert_eq!(store.login(user).password, if ambiguous { "old" } else { "new" });
        }
        assert_eq!(report.failed_count, if ambiguous { 2 } else { 0 });
    }
}

#[test]
fn malformed_parent_collection_protects_only_its_referenced_items() {
    for collections in [
        r#"[[{"title":"Work","items":["x"]}]]"#,
        r#"[{"subCollections":[[{"title":"Work","items":["x"]}]]}]"#,
        r#"{"subcollections":[[{"items":[[["x"]]]}]]}"#,
        r#"{"title":"Work","items":["x"]}"#,
        r#"[{"title":"Work","subCollections":{"title":"Sub","items":["x"]}}]"#,
        r#"{"title":"Work","subcollections":[{"title":"Sub","items":["x"]}]}"#,
    ] {
        let doc = format!(r#"{{"accounts":[{{"fullName":"Home","collections":{collections},
            "items":[{{"id":"x","title":"A","credentials":[{{"type":"basic-auth","password":"one"}}]}},
                     {{"id":"y","title":"B","credentials":[{{"type":"basic-auth","password":"two"}}]}}]}}]}}"#);
        let p = crate::MigrationRegistry::default().parse_for_provider("cxf", "export.cxf", doc.as_bytes()).unwrap();
        let mut store = MemoryStore::with_default_vault();
        let opts = options("overwrite");
        let baseline = doc.replace(collections, "[]").replace("one", "old").replace("two", "old");
        let old = crate::MigrationRegistry::default().parse_for_provider("cxf", "export.cxf", baseline.as_bytes()).unwrap();
        commit_migration(&mut store, &old.items, &opts);
        let report = commit_migration(&mut store, &p.items, &opts).report;
        assert_eq!((report.failed_count, report.updated_count), (1, 1), "{collections}");
        assert!(store.items.iter().any(|i| i.title == "A" && i.password == "old"));
        assert!(store.items.iter().any(|i| i.title == "B" && i.password == "two"));
        assert_eq!(p.items[0].source_vault, "Home");
        assert!(p.items[0].has_damaged_credentials);
        assert!(!p.items[1].has_damaged_credentials);
        assert!(p.summary.warnings.iter().any(|s| s.contains("malformed_")));
    }
}

#[test]
fn non_array_collection_items_do_not_bind_or_overwrite() {
    let parse = |refs: &str, pw: &str| {
        let doc = format!(r#"{{"accounts":[{{"id":"a","fullName":"Personal","collections":[{{"title":"Work","items":{refs}}}],
            "items":[{{"id":"x","title":"A","credentials":[{{"type":"basic-auth","username":"one","password":"{pw}"}}]}},
                     {{"id":"y","title":"B","credentials":[{{"type":"basic-auth","username":"two","password":"{pw}"}}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "export.cxf", doc.as_bytes()).unwrap()
    };
    for refs in [r#"{"item":"x"}"#, r#"{"accountId":"a","itemID":"x"}"#, r#""x""#] {
        let mut store = MemoryStore::with_default_vault();
        let opts = options("overwrite");
        commit_migration(&mut store, &parse("[]", "old").items, &opts);
        let incoming = parse(refs, "new");
        assert_eq!(incoming.items[0].source_vault, "Personal");
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(store.login("one").password, "old");
        assert_eq!(store.login("two").password, "new");
        assert_eq!((report.failed_count, report.updated_count), (1, 1));
    }
}

#[test]
fn malformed_editable_type_cannot_replace_a_note_or_expose_an_account() {
    let parse = |fields: &str| {
        let doc = format!(r#"{{"accounts":[{{"items":[{{"title":"Note","credentials":[{fields}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "export.cxf", doc.as_bytes()).unwrap()
    };
    let opts = options("overwrite");
    let mut store = MemoryStore::with_default_vault();
    let original = parse(r#"{"type":"custom-fields","id":"keyfold.meta.note","fields":[{"label":"password","value":"old"}]}"#);
    commit_migration(&mut store, &original.items, &opts);
    for raw in ["false", "42", r#"{"fieldType":"string","value":42}"#, r#"{"value":false}"#] {
        let record = format!(r#"{{"type":"note","content":{raw}}},{{"type":"note","content":"new"}}"#);
        let incoming = parse(&record);
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(report.failed_count, 1, "{raw}");
        assert_eq!(store.items[0].password, "old");
        assert_eq!(incoming.items[0].notes, "new");
        assert!(incoming.summary.warnings.iter().any(|w| w.ends_with(":malformed_note")));
    }
    let valid_text = parse(r#"{"type":"note","content":{"value":"false"}}"#);
    assert_eq!(valid_text.items[0].notes, "false");
    assert!(!valid_text.items[0].has_damaged_credentials);
    for bad in [r#"["concealed-string"]"#, "{}", "42", "false"] {
        let editable = format!(r#"{{"fieldType":{bad},"value":"private"}}"#);
        let incoming = parse(&format!(r#"{{"type":"note","content":{editable}}}"#));
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(store.items[0].password, "old");
        assert_eq!(report.failed_count, 1);
        let login = parse(&format!(r#"{{"type":"basic-auth","username":{editable},"password":"other"}}"#));
        for p in [&incoming, &login] {
            let item = &p.items[0];
            assert!(item.has_damaged_credentials && !p.summary.warnings.is_empty());
            assert!(item.username.is_empty());
            // Empty secure-note bodies use their title as a placeholder.
            assert_eq!(item.notes, if item.item_kind == "secureNote" { "Note" } else { "" });
            assert!(item.sections.iter().flat_map(|s| &s.fields)
                .any(|f| f.field_type == "password" && f.value == "private"));
        }
    }
    for ty in ["", r#""fieldType":null,"#, r#""fieldType":"string","#] {
        let valid = parse(&format!(r#"{{"type":"note","content":{{{ty}"value":"note"}}}}"#));
        assert_eq!(valid.items[0].notes, "note");
        assert!(!valid.items[0].has_damaged_credentials);
    }
}

#[test]
fn multi_account_otp_does_not_name_an_unnamed_primary() {
    let parse = |creds: &str| {
        let doc = format!(r#"{{"accounts":[{{"items":[{{"title":"Site","scope":{{"urls":["https://site.example"]}},"credentials":[{creds}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "item.cxf", doc.as_bytes()).unwrap()
    };
    let primary = r#"{"type":"basic-auth","password":"first"}"#;
    let secondary = r#"{"type":"basic-auth","username":"bob","password":"second"}"#;
    let otp = r#"{"type":"totp","secret":"JBSWY3DPEHPK3PXP","username":"bob"}"#;
    let opts = options("overwrite");
    for creds in [format!("{primary},{secondary},{otp}"), format!("{otp},{primary},{secondary}")] {
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &parse(secondary).items, &opts);
        let incoming = parse(&creds);
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(store.login("bob").password, "second");
        assert_eq!((report.imported_count, report.updated_count), (1, 0));
        let unnamed = store.login("");
        assert_eq!(unnamed.password, "first");
        assert!(!incoming.items[0].totp_secret.is_empty());
        assert!(unnamed.sections.iter().flat_map(|s| &s.fields).any(|f|
            f.field_type == ExtraFieldType::Password && f.label == "Additional Login 2 Password" && f.value == "second"));
    }
    assert_eq!(parse(&format!("{primary},{otp}")).items[0].username, "bob");
}

#[test]
fn collections_inside_wrapped_accounts_only_mark_cross_account_targets() {
    let parse = |account: &str, first: bool, pw: &str| {
        let good = format!(r#"{{"id":"a","fullName":"Personal","items":[
            {{"id":"x","title":"Site","credentials":[{{"type":"basic-auth","username":"alice","password":"{pw}"}}]}},
            {{"id":"y","title":"Other","credentials":[{{"type":"basic-auth","username":"other","password":"{pw}"}}]}}]}}"#);
        let accounts = if first { format!("{account},{good}") } else { format!("{good},{account}") };
        let doc = format!(r#"{{"accounts":[{accounts}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "source.cxf", doc.as_bytes()).unwrap()
    };
    let opts = options("overwrite");
    for first in [true, false] {
        for (account, protected) in [
            (r#"[{"id":"b","collections":[{"title":"Work","items":[{"account":"a","item":"x"}]}]}]"#, true),
            (r#"[[{"id":"b","collections":{"subcollections":[{"items":[{"accountId":"a","itemId":["x"]}]}]}}]]"#, true),
            (r#"[{"id":"b","collections":[{"title":"Work","items":["x"]}]}]"#, false),
        ] {
            let mut store = MemoryStore::with_default_vault();
            commit_migration(&mut store, &parse(r#"{"items":[]}"#, first, "old").items, &opts);
            let p = parse(account, first, "new");
            assert!(p.items.iter().all(|i| i.source_vault == "Personal"));
            let r = commit_migration(&mut store, &p.items, &opts).report;
            assert_eq!(store.login("alice").password, if protected { "old" } else { "new" }, "{account}");
            assert_eq!(store.login("other").password, "new");
            assert_eq!(r.failed_count, usize::from(protected));
            assert_eq!(store.vaults.len(), 1);
        }
    }
}

#[test]
fn wrapped_collection_competitors_do_not_bind_or_authorize_overwrite() {
    let parse = |extra: &str, first: bool, pw: &str| {
        let good = format!(r#"{{"id":"x","title":"Site","credentials":[{{"type":"basic-auth","username":"alice","password":"{pw}"}}]}}"#);
        let items = if first { format!("{extra},{good}") } else { format!("{good},{extra}") };
        let doc = format!(r#"{{"accounts":[{{"id":"a","fullName":"Personal","collections":[{{"title":"Work","items":["x"]}}],
            "items":[{items}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "data.cxf", doc.as_bytes()).unwrap()
    };
    let opts = options("overwrite");
    for first in [false, true] {
        for (extra, conflict) in [
            (r#"[{"id":"x"}]"#,true), (r#"[[{"id":["x"]}]]"#,true),
            (r#"[{"id":"y"}]"#,false), (r#"[{"credentials":[{"id":"x"}]}]"#,false),
        ] {
            let mut store = MemoryStore::with_default_vault();
            commit_migration(&mut store, &parse(r#"{"id":"z"}"#, first, "old").items, &opts);
            let incoming = parse(extra, first, "new");
            assert_eq!(incoming.items.len(), 1);
            assert_eq!(incoming.items[0].source_vault, "Work");
            let r = commit_migration(&mut store, &incoming.items, &opts).report;
            assert_eq!(store.login("alice").password, if conflict { "old" } else { "new" }, "{extra}");
            assert_eq!(r.failed_count, usize::from(conflict));
        }
    }
}

#[test]
fn malformed_collection_target_ids_never_route_and_only_protect_matches() {
    let parse = |account: &str, id: &str, link: &str, pw: &str| {
        let doc = format!(r#"{{"accounts":[{{"id":{account},"fullName":"Personal","collections":[{{"title":"Work","items":[{link}]}}],
            "items":[{{"id":{id},"title":"Site","credentials":[{{"type":"basic-auth","username":"alice","password":"{pw}"}}]}},
                      {{"id":"y","title":"Other","credentials":[{{"type":"basic-auth","username":"bob","password":"{pw}"}}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "item.cxf", doc.as_bytes()).unwrap()
    };
    let opts = options("overwrite");
    for (account, id, link, damaged) in [
        (r#""a""#, r#"["x"]"#, r#"{"item":"x"}"#, true),
        (r#""a""#, r#"[["z"],[" x "]]"#, r#"{"item":"x","account":"a"}"#, true),
        (r#""a""#, r#"["x"]"#, r#"{"item":["x"]}"#, true),
        (r#"["a"]"#, r#""x""#, r#"{"account":"a","item":"x"}"#, true),
        (r#"["a","b"]"#, r#"["x","z"]"#, r#"{"account":"b","item":"z"}"#, true),
        (r#""a""#, r#"["x"]"#, r#"{"account":"b","item":"x"}"#, false),
        (r#""a""#, r#"["x"]"#, r#"{"item":"other"}"#, false),
        (r#""a""#, r#"["x"]"#, "", false),
    ] {
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &parse(r#""a""#, r#""x""#, "", "old").items, &opts);
        let incoming = parse(account, id, link, "new");
        assert!(incoming.items.iter().all(|i| i.source_vault == "Personal"));
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(store.login("alice").password, if damaged { "old" } else { "new" }, "{account}, {id}, {link}");
        assert_eq!(store.login("bob").password, "new");
        assert_eq!(report.failed_count, usize::from(damaged));
        assert_eq!(store.vaults.len(), 1);
        if damaged {
            assert!(!incoming.summary.warnings.is_empty());
        }
    }
    let duplicate = parse(r#""a""#, r#"["y"]"#, r#""y""#, "new");
    assert_eq!(duplicate.items[0].source_vault, "Personal");
    assert_eq!(duplicate.items[1].source_vault, "Work");
    assert!(duplicate.items.iter().all(|i| i.has_damaged_credentials));
}

#[test]
fn damaged_collection_links_only_protect_their_recognizable_targets() {
    let parse = |link: &str, pw: &str| {
        let doc = format!(r#"{{"accounts":[{{"id":"a","fullName":"Personal","collections":[{{"title":"Work","items":[{link}]}}],
            "items":[{{"id":"x","title":"Site","credentials":[{{"type":"basic-auth","username":"alice","password":"{pw}"}}]}},
                      {{"id":"y","title":"Other","credentials":[{{"type":"basic-auth","username":"bob","password":"{pw}"}}]}}]}},
            {{"id":"b","fullName":"Team","items":[{{"id":"x","title":"Site","credentials":[{{"type":"basic-auth","username":"carol","password":"{pw}"}}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "item.cxf", doc.as_bytes()).unwrap()
    };
    let opts = options("overwrite");
    for (link, affected) in [
        (r#"{"item":["x"]}"#, [true, false, false]),
        (r#"{"account":["b"],"itemID":[["x"]]}"#, [false, false, true]),
        (r#"{"accountId":["b","a"],"id":["x","y"]}"#, [true, true, true]),
        (r#"[["x"]]"#, [true, false, false]),
        (r#"[{"account":"b","item":"x"}]"#, [false, false, true]),
        (r#"{"item":"x","itemId":42}"#, [true, false, false]),
        (r#"{"item":"x","accountId":[]}"#, [true, false, false]),
        (r#"{"item":"x","itemID":"y"}"#, [true, true, false]),
        (r#"{"account":"b","item":{},"id":"x"}"#, [false, false, true]),
        (r#"{"account":"b","accountID":"a","item":"x"}"#, [true, false, true]),
    ] {
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &parse("", "old").items, &opts);
        let incoming = parse(link, "new");
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        for (user, damaged) in ["alice", "bob", "carol"].into_iter().zip(affected) {
            assert_eq!(store.login(user).password, if damaged { "old" } else { "new" }, "{link} {user}");
        }
        assert_eq!(report.failed_count, affected.iter().filter(|&&d| d).count());
        assert!(incoming.summary.warnings.iter().any(|w| w.contains("malformed_collection_item")));
    }
    let valid = parse(r#"{"account":"b","item":"x","id":"x"}"#, "pw");
    assert_eq!(valid.items[2].source_vault, "Work");
    assert!(valid.items.iter().all(|i| !i.has_damaged_credentials));
}

#[test]
fn malformed_custom_field_routing_cannot_clear_a_note_password() {
    let parse = |field: &str| {
        let doc = format!(r#"{{"accounts":[{{"items":[{{"title":"Note","credentials":[
            {{"type":"custom-fields","id":"keyfold.meta.note","fields":[{{{field}"value":"new"}}]}}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "item.cxf", doc.as_bytes()).unwrap()
    };
    let opts = options("overwrite");
    let mut store = MemoryStore::with_default_vault();
    let mut original = parse(r#""label":"password","fieldType":"concealed-string","#);
    assert_eq!(original.items[0].password, "new");
    original.items[0].password = "old".into();
    commit_migration(&mut store, &original.items, &opts);
    for field in [r#""label":[],"fieldType":"concealed-string","#, r#""label":{},"#, r#""label":"password","fieldType":false,"#] {
        let incoming = parse(field);
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(store.items[0].password, "old", "{field}");
        assert_eq!(report.failed_count, 1);
        assert!(!incoming.summary.warnings.is_empty());
        let item = &incoming.items[0];
        assert!(item.password == "new" || item.sections.iter().flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value == "new"));
    }
    for field in ["", r#""label":null,"#, r#""label":"password","#] {
        assert!(!parse(field).items[0].has_damaged_credentials);
    }
}

#[test]
fn cli_designated_fields_take_priority_over_inferred_api_fields_in_both_orders() {
    let parse = |fields: &str| {
        let doc = format!(r#"[{{"id":"x","category":"API_CREDENTIAL","title":"Site","fields":[{fields}]}}]"#);
        crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", doc.as_bytes()).unwrap()
    };
    let backup = r#"{"type":"CONCEALED","label":"Refresh Token","value":"backup"}"#;
    for extra in [backup.to_string(), backup.replace(r#""type""#, r#""id":"token","type""#)] {
        let inferred = parse(&format!(r#"{extra},{{"label":"Token","type":"CONCEALED","value":"actual"}}"#));
        assert_eq!(inferred.items[0].password, "actual");
        assert!(inferred.items[0].sections.iter().flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.label == "Refresh Token" && f.value == "backup"));
    }
    let designated = r#"{"purpose":"PASSWORD","value":"actual"}"#;
    for fields in [format!("{backup},{designated}"), format!("{designated},{backup}")] {
        let mut store = MemoryStore::with_default_vault();
        let opts = options("overwrite");
        commit_migration(&mut store, &parse(&designated.replace("actual", "old")).items, &opts);
        let report = commit_migration(&mut store, &parse(&fields).items, &opts).report;
        assert_eq!(report.updated_count, 1, "{fields}");
        let item = &store.items[0];
        assert_eq!(item.password, "actual");
        assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f|
            f.field_type == ExtraFieldType::Password && f.label == "Refresh Token" && f.value == "backup"));
    }
}

#[test]
fn damaged_vault_names_cannot_overwrite_a_fallback_vault() {
    let parse = |account: &str, password: &str| {
        let doc = format!(r#"{{"accounts":[{{{account}"items":[
            {{"id":"a","title":"Site","credentials":[{{"type":"basic-auth","username":"alice","password":"{password}"}}]}},
            {{"id":"b","title":"Other","credentials":[{{"type":"basic-auth","username":"bob","password":"pw"}}]}}
        ]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "item.cxf", doc.as_bytes()).unwrap()
    };
    let opts = options("overwrite");
    for (good, bad) in [
        (r#""collections":[{"title":"Untitled","items":["a"]}],"#, r#""collections":[{"title":[],"items":["a"]}],"#),
        (r#""collections":[{"title":"Team","subCollections":[{"items":["a"]}]}],"#, r#""collections":[{"title":"Team","subCollections":[{"title":{},"items":["a"]}]}],"#),
        (r#""collections":[{"title":"Untitled","items":["a"]}],"#, r#""collections":[{"title":[],"subCollections":[{"items":["a"]}]}],"#),
        (r#""fullName":"CXF","collections":[{"title":"Other","items":["b"]}],"#, r#""fullName":[],"collections":[{"title":"Other","items":["b"]}],"#),
    ] {
        let mut store = MemoryStore::with_default_vault();
        let original = parse(good, "original");
        commit_migration(&mut store, &original.items, &opts);
        let incoming = parse(bad, "changed");
        assert_eq!(incoming.items[0].source_vault, original.items[0].source_vault);
        assert!(!incoming.items[1].has_damaged_credentials, "unrelated item");
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(report.failed_count, 1, "{bad}");
        assert_eq!(store.login("alice").password, "original");
        assert_eq!(report.updated_count, 1);
    }
}

#[test]
fn conflicting_onepassword_primary_declarations_are_protected() {
    let opts = options("overwrite");
    for cli in [true, false] {
        let parse = |second: &str, ordinary: bool| {
            let doc = if cli {
                let extra = if ordinary { r#""type":"CONCEALED","label":"Old""# } else { r#""purpose":"PASSWORD""# };
                format!(r#"[{{"id":"x","category":"LOGIN","title":"Site","fields":[
                    {{"purpose":"USERNAME","value":"alice"}},{{"purpose":"PASSWORD","value":"first"}},
                    {{{extra},"value":"{second}"}}]}}]"#)
            } else {
                let extra = if ordinary { r#""fieldType":"P","name":"Old""# } else { r#""designation":"password""# };
                format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"x","categoryUuid":"001",
                    "overview":{{"title":"Site"}},"details":{{"loginFields":[
                    {{"designation":"username","value":"alice"}},{{"designation":"password","value":"first"}},
                    {{{extra},"value":"{second}"}}]}}}}]}}]}}]}}"#)
            };
            crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", doc.as_bytes()).unwrap()
        };
        let mut store = MemoryStore::with_default_vault();
        let mut original = parse("first", false);
        assert!(!original.items[0].has_damaged_credentials);
        original.items[0].password = "original".to_string();
        commit_migration(&mut store, &original.items, &opts);
        let conflict = parse("second", false);
        let report = commit_migration(&mut store, &conflict.items, &opts).report;
        assert_eq!(report.failed_count, 1, "cli={cli}");
        assert_eq!(store.login("alice").password, "original");
        let item = &conflict.items[0];
        for value in ["first", "second"] {
            assert!(item.password == value || item.sections.iter().flat_map(|s| &s.fields)
                .any(|f| f.field_type == "password" && f.value == value));
        }
        let ordinary = parse("second", true);
        assert_eq!(commit_migration(&mut store, &ordinary.items, &opts).report.updated_count, 1);
        assert_eq!(store.login("alice").password, "first");
        assert!(store.login("alice").sections.iter().flat_map(|s| &s.fields)
            .any(|f| f.field_type == ExtraFieldType::Password && f.value == "second"));
    }
}

#[test]
fn explicit_onepassword_password_takes_precedence_over_a_secondary_field() {
    for (extra, damaged) in [
        (r#"{"fieldType":"P","name":"Backup","value":"other"}"#, false),
        (r#"{"designation":"password","value":"other"}"#, true),
    ] {
        let doc = format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"x","categoryUuid":"001",
            "overview":{{"title":"Site"}},"details":{{"password":"main","loginFields":[{extra}]}}}}]}}]}}]}}"#);
        let p = crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", doc.as_bytes()).unwrap();
        let item = &p.items[0];
        assert_eq!(item.has_damaged_credentials, damaged);
        if !damaged {
            assert_eq!(item.password, "main");
        }
        let fields: Vec<_> = item.sections.iter().flat_map(|s| &s.fields).collect();
        assert!(fields.iter().any(|f| f.field_type == "password" && f.value != item.password));
    }
}

#[test]
fn csv_illegal_quote_marks_only_the_affected_row() {
    for provider in ["onepassword", "apple_passwords"] {
        let parse = |password: &str| {
            let input = format!("Title,URL,Username,Password\r\nSite,https://example.com,alice,{password}\r\nOther,,bob,healthy\r\n");
            crate::MigrationRegistry::default().parse_for_provider(provider, "data.csv", input.as_bytes()).unwrap()
        };
        let mut store = MemoryStore::with_default_vault();
        let opts = options("overwrite");
        commit_migration(&mut store, &parse("original").items, &opts);
        for bad in [r#""ab"cd""#, r#"ab"cd"#, r#""ab"x"#] {
            let incoming = parse(bad);
            let report = commit_migration(&mut store, &incoming.items, &opts).report;
            assert_eq!(report.failed_count, 1, "{provider}");
            assert_eq!(report.updated_count, 1);
            assert_eq!(store.login("alice").password, "original");
            assert!(incoming.summary.warnings.iter().any(|w| w.contains("invalid_csv_quote")));
        }
        for (good, value) in [(r#""ab""cd""#, "ab\"cd"), ("\"a\r\nb\"", "a\r\nb")] {
            assert_eq!(commit_migration(&mut store, &parse(good).items, &opts).report.updated_count, 2);
            assert_eq!(store.login("alice").password, value);
        }
    }
}

#[test]
fn apple_csv_warns_on_malformed_migration_otp() {
    for bad in ["otpauth-migration://offline","otpauth-migration://offline?data=invalid!"] {
        let doc = format!("Title,URL,Username,Password,OTPAuth\nSite,,alice,p,{bad}");
        let preview = crate::MigrationRegistry::default().parse_for_provider("apple_passwords", "data.csv", doc.as_bytes()).unwrap();
        assert!(preview.items[0].has_damaged_credentials);
        assert!(preview.summary.warnings.iter().any(|w| w.ends_with(":invalid_totp")));
        assert!(preview.items[0].sections.iter().flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value == bad));
    }
}

#[test]
fn conflicting_csv_columns_must_not_choose_a_replacement() {
    let parse = |columns: &str, cells: &str| {
        let doc = format!("Title,URL,Username,Password{columns}\nSite,https://site.example,alice,{cells}");
        crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.csv", doc.as_bytes()).unwrap()
    };
    let opts = options("overwrite");
    let mut store = MemoryStore::with_default_vault();
    commit_migration(&mut store, &parse("", "old").items, &opts);
    for (columns, values, extra) in [
        (",Password", "one,two", "two"), (",Password", "\"  \",one", "  "),
        (",Username", "one,bob", "bob"), (",Notes,NotesPlain", "one,first,last", "first"),
        (",Title,Name", "one,other,Site", "other"),
        (",Type,Category", "one,server,login", "server"),
        (",Vault,Vault", "one,other,1Password CSV", "other"),
    ] {
        let incoming = parse(columns, values);
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(report.failed_count, 1, "{columns}");
        assert_eq!(store.login("alice").password, "old");
        assert!(incoming.items[0].sections.iter().flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value == extra), "{columns}");
        let mut both = MemoryStore::with_default_vault();
        commit_migration(&mut both, &parse("", "old").items, &opts);
        assert_eq!(commit_migration(&mut both, &incoming.items, &options("keep_both")).report.imported_count, 1);
    }
    for cells in ["one,one", ",one", "one,"] {
        assert_eq!(commit_migration(&mut store, &parse(",Password", cells).items, &opts).report.updated_count, 1);
        assert_eq!(store.login("alice").password, "one");
    }
}

#[test]
fn csv_overflow_is_not_a_shorter_password() {
    for provider in ["onepassword", "apple_passwords"] {
        let parse = |tail: &str| {
            let doc = format!("Title,URL,Username,Password\nMail,https://mail.example,alice,{tail}");
            crate::MigrationRegistry::default().parse_for_provider(provider, "data.csv", doc.as_bytes()).unwrap()
        };
        let opts = options("overwrite");
        let mut store = MemoryStore::with_default_vault();
        commit_migration(&mut store, &parse("old").items, &opts);
        for tail in ["part,rest", "part,,rest", "part,\"more,rest\""] {
            let incoming = parse(tail);
            let report = commit_migration(&mut store, &incoming.items, &opts).report;
            assert_eq!(report.failed_count, 1, "{provider}");
            assert_eq!(store.login("alice").password, "old");
            assert!(incoming.summary.warnings.iter().any(|w| w.contains("unexpected_csv_data")));
        }
        for (tail, expected) in [("\"part,rest\"", "part,rest"), ("one, ,", "one"), ("", "")] {
            assert_eq!(commit_migration(&mut store, &parse(tail).items, &opts).report.updated_count, 1);
            assert_eq!(store.login("alice").password, expected);
        }
    }
}

#[test]
fn cxf_malformed_title_must_not_overwrite_a_fallback_match() {
    let parse = |fields: &str, password: &str| {
        let doc = format!(r#"{{"accounts":[{{"items":[{{{fields}"credentials":[
            {{"type":"basic-auth","username":"alice","password":"{password}"}}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "item.cxf", doc.as_bytes()).unwrap()
    };
    let mut store = MemoryStore::with_default_vault();
    let opts = options("overwrite");
    commit_migration(&mut store, &parse(r#""title":"alice","#, "old").items, &opts);
    for fields in [r#""title":["Office"],"#, r#""title":false,"#, r#""subtitle":{"value":"Office"},"#] {
        let incoming = parse(fields, "changed");
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(report.failed_count, 1, "{fields}");
        assert_eq!(store.login("alice").password, "old");
        assert!(incoming.summary.warnings.iter().any(|w| w.contains("malformed_item")));
    }
    for fields in ["", r#""title":null,"#, r#""title":" ","#] {
        let incoming = parse(fields, "new");
        assert_eq!(commit_migration(&mut store, &incoming.items, &opts).report.updated_count, 1);
        assert_eq!(store.login("alice").password, "new");
    }
}

#[test]
fn conflicting_wifi_passwords_cannot_replace_a_note() {
    let parse = |secret: &str, alias: &str, other: &str| {
        let doc = format!(r#"{{"accounts":[{{"items":[{{"title":"Home","credentials":[
            {{"type":"wifi","ssid":"Home","networkSecret":{secret},"{alias}":"{other}"}}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "wifi.cxf", doc.as_bytes()).unwrap()
    };
    let mut store = MemoryStore::with_default_vault();
    let opts = options("overwrite");
    commit_migration(&mut store, &parse("null", "passphrase", "original").items, &opts);
    for alias in ["password", "passphrase"] {
        let incoming = parse(r#""first""#, alias, "second");
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(report.failed_count, 1);
        assert!(store.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "original"));
        let mut added = MemoryStore::with_default_vault();
        assert_eq!(commit_migration(&mut added, &incoming.items, &options("keep_both")).report.imported_count, 1);
        let secrets: Vec<_> = added.items[0].sections.iter().flat_map(|s| &s.fields)
            .filter(|f| f.field_type == ExtraFieldType::Password).map(|f| f.value.as_str()).collect();
        assert_eq!(secrets, ["first", "second"]);
        assert!(!parse(r#""same""#, alias, "same").items[0].has_damaged_credentials);
    }
}

#[test]
fn conflicting_generated_password_cannot_overwrite_a_login() {
    let parse = |value: &str, password: &str| {
        let doc = format!(r#"{{"accounts":[{{"items":[{{"title":"Site","credentials":[
            {{"type":"generated-password","value":"{value}","password":"{password}"}}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "case.cxf", doc.as_bytes()).unwrap()
    };
    let mut store = MemoryStore::with_default_vault();
    let opts = options("overwrite");
    commit_migration(&mut store, &parse("old", "").items, &opts);
    let incoming = parse("new", "other");
    assert_eq!(commit_migration(&mut store, &incoming.items, &opts).report.failed_count, 1);
    assert_eq!(store.login("").password, "old");
    for (first, second) in [("new", "new"), ("", "new"), ("new", "")] {
        assert_eq!(commit_migration(&mut store, &parse(first, second).items, &opts).report.updated_count, 1);
        assert_eq!(store.login("").password, "new");
    }
    let existing_id = store.login("").id.clone();
    assert_eq!(commit_migration(&mut store, &incoming.items, &options("keep_both")).report.imported_count, 1);
    let added = store.items.iter().find(|item| item.id != existing_id).unwrap();
    assert_eq!(added.password, "new");
    assert!(added.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == ExtraFieldType::Password && f.value == "other"));
}

#[test]
fn api_blank_alias_does_not_overwrite_a_nameless_account() {
    let parse = |first: &str, second: &str, key: &str| {
        let doc = format!(r#"{{"accounts":[{{"items":[{{"title":"Site","credentials":[
            {{"type":"api-key","username":{first},"userName":{second},"key":"{key}"}}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "case.cxf", doc.as_bytes()).unwrap()
    };
    for blank in [r#""   ""#, r#"{"value":"  "}"#, r#"{"fieldType":"concealed-string","value":"  "}"#] {
        let mut store = MemoryStore::with_default_vault();
        let opts = options("overwrite");
        commit_migration(&mut store, &parse("null", "null", "original").items, &opts);
        let incoming = parse(blank, r#""alice""#, "incoming");
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(report.imported_count, 1);
        assert_eq!(report.updated_count, 0);
        assert_eq!(store.login("").password, "original");
        assert_eq!(store.login("alice").password, "incoming");
    }
    let hidden = r#"{"fieldType":"concealed-string","value":"private"}"#;
    for (first, second) in [(r#""   ""#, hidden), (r#"" private ""#, hidden), (hidden, r#"" private ""#)] {
        let p = parse(first, second, "key");
        let item = &p.items[0];
        assert!(item.username.is_empty());
        assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "private"));
    }
}

#[test]
fn rejected_otp_alias_leaves_no_fields_or_phantom_note() {
    for companion in ["", r#",{"type":"basic-auth","username":"user","password":"pw"}"#] {
        let doc = format!(r#"{{"accounts":[{{"items":[{{"title":"Site","credentials":[
            {{"type":"totp","secret":"!","username":"alice","userName":"bob"}}{companion}]}}]}}]}}"#);
        let p = crate::MigrationRegistry::default().parse_for_provider("cxf", "case.cxf", doc.as_bytes()).unwrap();
        assert_eq!(p.items.len(), usize::from(!companion.is_empty()));
        assert!(p.summary.warnings.iter().any(|w| w.contains("invalid_totp")));
        for item in &p.items {
            assert!(item.has_damaged_credentials);
            assert!(!item.sections.iter().flat_map(|s| &s.fields).any(|f| f.label == "OTP Account"));
        }
    }
}

#[test]
fn csv_required_identity_columns_cannot_be_truncated() {
    for (provider, column) in [
        ("onepassword", "Type"), ("onepassword", "Category"), ("onepassword", "Vault"),
        ("onepassword", "Notes"), ("onepassword", "NotesPlain"),
        ("apple_passwords", "Note"), ("apple_passwords", "Notes"), ("onepassword", "Custom"),
    ] {
        let parse = |suffix: &str| {
            let doc = format!("Title,URL,Username,Password,{column}\nSite,https://site.example,alice,{suffix}");
            crate::MigrationRegistry::default().parse_for_provider(provider, "file.csv", doc.as_bytes()).unwrap()
        };
        let mut store = MemoryStore::with_default_vault();
        let opts = options("overwrite");
        commit_migration(&mut store, &parse("old,").items, &opts);
        let clipped = parse("wrong");
        let report = commit_migration(&mut store, &clipped.items, &opts).report;
        assert_eq!(report.failed_count, 1, "{column}");
        assert_eq!(store.login("alice").password, "old");
        assert!(clipped.summary.warnings.iter().any(|w| w.contains("truncated_csv_row")));
        let full = commit_migration(&mut store, &parse("new,").items, &opts).report;
        assert_eq!(full.updated_count, 1);
        assert_eq!(store.login("alice").password, "new");
    }
}

#[test]
fn conflicting_basic_auth_identity_cannot_overwrite_either_account() {
    for (kind, secret) in [("api-key", "key"), ("basic-auth", "password")] {
        let source = |alias: &str, password: &str| {
            let doc = format!(r#"{{"accounts":[{{"items":[{{"title":"Site","credentials":[
               {{"type":"{kind}","username":"alice","userName":"{alias}","{secret}":"{password}"}}]}}]}}]}}"#);
            crate::MigrationRegistry::default().parse_for_provider("cxf", "case.cxf", doc.as_bytes()).unwrap()
        };
        for (alias, damaged) in [("bob", true), ("Alice", true), (" alice ", false), (" ", false)] {
            let mut store = MemoryStore::with_default_vault();
            let opts = options("overwrite");
            commit_migration(&mut store, &source("", "old").items, &opts);
            let preview = source(alias, "new");
            let report = commit_migration(&mut store, &preview.items, &opts).report;
            assert_eq!(report.failed_count, usize::from(damaged), "{alias}");
            assert_eq!(store.login("alice").password, if damaged { "old" } else { "new" });
            if damaged {
                assert!(preview.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.value == alias));
                assert_eq!(commit_migration(&mut store, &preview.items, &options("keep_both")).report.imported_count, 1);
            }
        }
    }
}

#[test]
fn conflicting_totp_alias_is_preserved_when_adding() {
    for (second, conflict) in [("bob", true), ("Alice", true), (" alice ", false), (" ", false)] {
        let doc = format!(r#"{{"accounts":[{{"items":[{{"title":"Site","credentials":[
            {{"type":"totp","secret":"JBSWY3DPEHPK3PXP","username":"alice","userName":"{second}"}}]}}]}}]}}"#);
        let preview = crate::MigrationRegistry::default().parse_for_provider("cxf", "case.cxf", doc.as_bytes()).unwrap();
        let mut store = MemoryStore::with_default_vault();
        let report = commit_migration(&mut store, &preview.items, &options("keep_both")).report;
        assert_eq!(report.imported_count, 1);
        assert_eq!(preview.items[0].has_damaged_credentials, conflict);
        let fields = store.items[0].sections.iter().flat_map(|s| &s.fields);
        assert_eq!(fields.filter(|f| f.label == "OTP Account" && f.value == second).count(), usize::from(conflict));
    }
}

#[test]
fn edited_otp_field_accepts_one_wrapper_and_keeps_multi_entry_labels() {
    let edit = |raw: &str| prepare_otp_field(ExtraField {
        id: "f1".into(), label: "Work".into(), field_type: ExtraFieldType::Otp,
        value: raw.into(), region: String::new(), postal: String::new(),
    });
    let uri = "otpauth://totp/team:alice?secret=JBSWY3DPEHPK3PXP&digits=8";
    let single = edit(&format!("<{uri}>"));
    assert_eq!(single[0].value, prepare_single_otp_import(uri).unwrap().1);
    let multi = edit(&format!("{uri}\n{uri}"));
    assert_eq!(multi.len(), 3);
    assert_eq!(multi[0].id, "f1");
    assert_ne!(multi[1].id, multi[0].id);
    assert_eq!(multi[2].value, "Work");
    assert_eq!(multi[2].field_type, ExtraFieldType::Text);
    let long = format!("{uri}&issuer={}", "x".repeat(2100));
    for bad in [long, format!("<<{uri}>>"), format!("info {uri}")] {
        let protected = edit(&bad);
        assert_eq!(protected[0].field_type, ExtraFieldType::Password);
        assert_eq!(protected[0].value, bad);
    }
}

#[test]
fn interactive_otp_validates_the_value_that_will_be_saved() {
    let input = |issuer: &str| format!(
        "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60&issuer={issuer}"
    );
    for issuer in ["x".repeat(2100), "字".repeat(400)] {
        let raw = input(&issuer);
        assert!(raw.len() < 4096);
        let parsed = keyfold_crypto::parse_single_otp_import(&raw).unwrap();
        assert!(format_normalized_totp_config(&parsed).len() > 4096);
        assert!(prepare_single_otp_import(&raw).is_err());
        let csv = format!("Title,URL,Username,Password,OTPAuth\nSite,https://site.example,alice,p,{raw}");
        let preview = crate::MigrationRegistry::default().parse_for_provider("apple_passwords", "data.csv", csv.as_bytes()).unwrap();
        assert!(preview.items[0].totp_secret.len() > 4096);
    }
    let (parsed, stored) = prepare_single_otp_import(&input(&"x".repeat(1900))).unwrap();
    assert!(stored.len() < 4096);
    assert_eq!(parsed.digits, 8);
    assert_eq!(parsed.period, 60);
    assert_eq!(parsed.algorithm, keyfold_crypto::TotpAlgorithm::Sha256);
    assert!(keyfold_crypto::compute_totp(&stored, 1234, parsed.period, parsed.algorithm).is_ok());
}

#[test]
fn lossless_otp_never_treats_fragments_as_parameters() {
    let uri = "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&x=1#help&digits=8";
    // Everyday compatibility for existing values is separate from new imports.
    assert_eq!(keyfold_crypto::parse_otp_input(uri).unwrap().digits, 8);
    assert!(keyfold_crypto::parse_single_otp_import(uri).is_err());
    let encoded = "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&issuer=Bank%23One";
    assert_eq!(keyfold_crypto::parse_single_otp_import(encoded).unwrap().issuer.as_deref(), Some("Bank#One"));
    assert!(keyfold_crypto::parse_otp_inputs_lossless("otpauth-migration://offline?data=ChEKCjEyMzQ1Njc4OTASAWEwAg==&x=1#help").is_err());
    for outer in ["", r#","period":60"#] {
        let doc = format!(r#"{{"accounts":[{{"items":[{{"title":"Site","credentials":[
          {{"type":"totp","secret":"{uri}"{outer}}}]}}]}}]}}"#);
        let p = crate::MigrationRegistry::default().parse_for_provider("cxf", "case.cxf", doc.as_bytes()).unwrap();
        let it = &p.items[0];
        assert!(it.has_damaged_credentials && it.totp_secret.is_empty());
        assert!(it.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value.starts_with(uri)));
    }
}

#[test]
fn cxf_ssh_private_keys_only_accept_text_before_overwrite() {
    let parse = |key: &str| {
        let doc = format!(r#"{{"accounts":[{{"fullName":"Personal","items":[{{"title":"Server","credentials":[
            {{"type":"custom-fields","id":"keyfold.meta.server","fields":[{{"label":"host","value":"ssh.example"}}]}},
            {{"type":"ssh-key","privateKey":{key},"publicKey":"ssh-ed25519 example"}}
        ]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "item.cxf", doc.as_bytes()).unwrap()
    };
    let mut store = MemoryStore::with_default_vault();
    let opts = options("overwrite");
    let original = parse(r#""-----BEGIN OPENSSH PRIVATE KEY-----\nfixture""#);
    assert_eq!(original.items[0].item_kind, "server");
    commit_migration(&mut store, &original.items, &opts);
    for key in ["false", "true", "42", "[]", r#"{"value":false}"#, r#"{"value":42}"#] {
        let incoming = parse(key);
        let report = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!((report.failed_count, report.updated_count), (1, 0), "{key}");
        assert!(store.items[0].dev_meta.ssh_private_key.ends_with("fixture"));
        assert!(incoming.items[0].dev_meta.ssh_private_key.is_empty());
        assert!(incoming.items[0].dev_meta.ssh_public_key.is_empty());
        assert!(incoming.summary.warnings.iter().any(|w| w.ends_with(":malformed_ssh_private_key")));
    }
    for (key, expected) in [(r#"{"value":"wrapped text"}"#, "wrapped text"), (r#""dGVzdA""#, "test")] {
        let valid = parse(key);
        let report = commit_migration(&mut store, &valid.items, &opts).report;
        assert_eq!(report.updated_count, 1);
        assert!(store.items[0].dev_meta.ssh_private_key == expected);
    }
}

#[test]
fn typed_ssh_values_require_a_private_key_source() {
    let parse = |cli: bool, field: &str| {
        let doc = if cli {
            format!(r#"{{"category":"SERVER","title":"Machine","fields":[{{"id":"host","value":"host.example"}},
                {{"id":"password","value":"pw"}},{{"id":"private_key","type":"SSHKEY"{field}}}]}}"#)
        } else {
            format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"s","categoryUuid":"110","overview":{{"title":"Machine"}},
                "details":{{"sections":[{{"fields":[{{"id":"host","value":{{"string":"host.example"}}}},
                {{"id":"password","value":{{"concealed":"pw"}}}},{{"id":"private_key","value":{{"sshKey":{field}}}}}]}}]}}}}]}}]}}]}}"#)
        };
        crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", doc.as_bytes()).unwrap()
    };
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();
    let mut store = MemoryStore::with_default_vault();
    let original = parse(true, r#","value":"original""#);
    commit_migration(&mut store, &original.items, &opts);
    for (cli, field) in [
        (true, ""), (true, r#","value":null"#), (true, r#","ssh_formats":{"openssh":{}}"#),
        (false, r#"{"privateKey":" "}"#), (true, r#","value":"""#),
        (false, "{}"), (false, r#"{"privateKey":null}"#), (false, r#"{"metadata":{"publicKey":"pub"}}"#),
    ] {
        let p = parse(cli, field);
        let r = commit_migration(&mut store, &p.items, &opts).report;
        assert_eq!(store.items[0].dev_meta.ssh_private_key, "original", "cli={cli} {field}");
        assert_eq!(r.failed_count, 1);
    }
    for (cli, field, expected) in [
        (true, r#","ssh_formats":{"openssh":{"private_key":"format"}}"#, "format"),
        (true, r#","value":"plain","ssh_formats":{"openssh":{"private_key":""}}"#, "plain"),
        (true, r#","value":"raw""#, "raw"), (false, r#"{"privateKey":"nested"}"#, "nested"),
    ] {
        let r = commit_migration(&mut store, &parse(cli, field).items, &opts).report;
        assert_eq!(r.updated_count, 1);
        assert_eq!(store.items[0].dev_meta.ssh_private_key, expected);
    }
}

#[test]
fn grouped_secret_failure_blocks_server_overwrite() {
    for archive in [true, false] {
        let parse = |field: &str| {
            let doc = if archive {
                format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"one","categoryUuid":"110",
                    "overview":{{"title":"Site","url":"https://host.example"}},"details":{{"sections":[{{"fields":[{field}]}}]}}}}]}}]}}]}}"#)
            } else {
                format!(r#"{{"id":"one","title":"Site","category":"SERVER","urls":[{{"href":"https://host.example"}}],"fields":[{field}]}}"#)
            };
            crate::MigrationRegistry::default().parse_for_provider("onepassword", "import.json", doc.as_bytes()).unwrap()
        };
        let (good, bad): (&str, &[&str]) = if archive {
            (r#"{"id":"password","value":{"concealed":"original"}}"#, &[
                r#"{"id":"password"}"#,
                r#"{"id":"password","value":null}"#,
                r#"{"id":"password","value":{}}"#,
                r#"{"id":"password","value":{"date":1.5}}"#,
                r#"{"id":"password","value":{"monthYear":9223372036854775809}}"#,
                r#"{"id":"password","value":{"totp":"","concealed":{"bad":1}}}"#,
                r#"{"id":"password","value":{"sshKey":{},"concealed":[]}}"#,
                r#"{"id":"password","value":{"address":{},"concealed":{}}}"#,
                r#"{"id":"password","value":{"totp":"","sshKey":{"privateKey":[]}}}"#,
                r#"{"id":"password","value":{"totp":"","concealed":"another"}}"#,
                r#"{"id":"password","value":{"concealed":{"bad":1}}}"#,
                r#"{"id":"key","value":{"sshKey":{"privateKey":[]}}}"#,
                r#"{"id":"private_key","value":{"date":42}}"#,
                r#"{"id":"password","value":{"string":[]}}"#,
            ])
        } else {
            (r#"{"id":"password","type":"STRING","value":"original"}"#, &[
                r#"{"id":"password"}"#,
                r#"{"purpose":"PASSWORD","value":null}"#,
                r#"{"id":"password","type":"STRING","value":{}}"#,
                r#"{"label":"Password","type":"STRING","value":[]}"#,
                r#"{"type":"SSHKEY","ssh_formats":{"openssh":{"private_key":[]}}}"#,
                r#"{"type":"SSHKEY","value":false}"#,
                r#"{"id":"private_key","type":"CONCEALED","value":42}"#,
            ])
        };
        let mut store = MemoryStore::with_default_vault();
        let mut opts = options("overwrite");
        opts.vault_mode = "single".into();
        let first = parse(good);
        assert_eq!(first.items[0].password, "original");
        assert!(!first.items[0].has_damaged_credentials);
        commit_migration(&mut store, &first.items, &opts);
        for field in bad {
            let broken = parse(field);
            let r = commit_migration(&mut store, &broken.items, &opts).report;
            assert_eq!(r.failed_count, 1, "archive={archive}, {field}");
            assert_eq!(store.items[0].password, "original");
        }
        let blank = parse(&good.replace("original", ""));
        assert_eq!(commit_migration(&mut store, &blank.items, &opts).report.updated_count, 1);
        assert!(store.items[0].password.is_empty());
    }
}

#[test]
fn apple_csv_reads_every_otp_column_and_protects_unreadable_cells() {
    let first = "JBSWY3DPEHPK3PXP";
    let second = "KRUGS4ZANFZSAYJA";
    for (row, expected) in [
        (format!(",{first},"), vec![first]),
        (format!("{first},{second},bad!"), vec![first, second]),
        (format!("bad!,{first},{second}"), vec![first, second]),
    ] {
        let csv = format!("Title,URL,Username,Password,OTPAuth,OTP Secret,OTPAuth\nSite,https://example.com,alice,p,{row}\n");
        let p = crate::MigrationRegistry::default().parse_for_provider("apple_passwords", "data.csv", csv.as_bytes()).unwrap();
        let item = &p.items[0];
        assert!(item.totp_secret.contains(first));
        let fields: Vec<_> = item.sections.iter().flat_map(|s| &s.fields).collect();
        for seed in expected {
            assert!(fields.iter().any(|f| f.field_type == "otp" && f.value.contains(seed)));
        }
        assert_eq!(fields.iter().any(|f| f.field_type == "password" && f.value == "bad!"), row.contains("bad!"));
        assert!(!p.summary.warnings.iter().any(|s| s.contains("unrecognized_csv_column")));
    }
}

#[test]
fn apple_spare_password_is_protected_and_never_clears_the_existing_password() {
    let parse = |passwords: &str| {
        let csv = format!("Title,URL,Username,Password,Password\nSite,https://example.com,alice,{passwords}\n");
        crate::MigrationRegistry::default().parse_for_provider("apple_passwords", "data.csv", csv.as_bytes()).unwrap()
    };
    let mut store = MemoryStore::with_default_vault();
    commit_migration(&mut store, &parse("original,").items, &options("skip"));
    let input = parse(",extra");
    let r = commit_migration(&mut store, &input.items, &options("overwrite")).report;
    assert_eq!(r.failed_count, 1);
    assert_eq!(store.login("alice").password, "original");
    assert!(input.items[0].sections.iter().flat_map(|s| &s.fields)
        .any(|f| f.field_type == "password" && f.value == "extra"));
}

#[test]
fn empty_uri_algorithm_is_an_explicit_sha1_when_merging_outer_parameters() {
    for (query, outer, conflict) in [("&algorithm=", "SHA256", true), ("&algorithm=", "SHA1", false), ("", "SHA256", false)] {
        let uri = format!("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP{query}");
        let doc = format!(r#"{{"accounts":[{{"items":[{{"title":"Site","credentials":[
            {{"type":"basic-auth","username":"alice","password":"example"}},
            {{"type":"totp","secret":"{uri}","algorithm":"{outer}"}}
        ]}}]}}]}}"#);
        let p = crate::MigrationRegistry::default().parse_for_provider("cxf", "case.cxf", doc.as_bytes()).unwrap();
        let item = &p.items[0];
        assert_eq!(item.totp_secret.is_empty(), conflict);
        assert_eq!(item.has_damaged_credentials, conflict);
        if conflict {
            assert!(item.sections.iter().flat_map(|s| &s.fields).any(|f|
                f.field_type == "password" && f.value.starts_with(&uri)));
        }
    }
}

#[test]
fn fallback_1pux_login_password_missing_value_blocks_overwrite() {
    let parse = |login_fields: &str| {
        let doc = format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"l1","categoryUuid":"001",
            "overview":{{"title":"Site","url":"https://site.example"}},
            "details":{{"loginFields":[{login_fields}]}}}}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", doc.as_bytes()).unwrap()
    };
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();
    let original = parse(r#"{"designation":"username","value":"alice"},{"fieldType":"P","name":"password","value":"secret"}"#);
    assert_eq!(original.items[0].password, "secret");
    assert!(!original.items[0].has_damaged_credentials);
    commit_migration(&mut store, &original.items, &opts);

    // Missing or null value on the fallback primary password field must block overwrite.
    for broken_fields in [
        r#"{"designation":"username","value":"alice"},{"fieldType":"P","name":"password"}"#,
        r#"{"designation":"username","value":"alice"},{"fieldType":"P","name":"password","value":null}"#,
    ] {
        let incoming = parse(broken_fields);
        assert!(incoming.items[0].has_damaged_credentials, "{broken_fields}");
        let r = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(r.failed_count, 1, "{broken_fields}");
        assert_eq!(store.login("alice").password, "secret");
    }

    // An unrelated missing hidden field when an explicit primary password exists must NOT block overwrite.
    let explicit_ok = parse(r#"{"designation":"username","value":"alice"},{"designation":"password","value":"updated"},{"fieldType":"P","name":"pin"}"#);
    assert!(!explicit_ok.items[0].has_damaged_credentials);
    assert_eq!(commit_migration(&mut store, &explicit_ok.items, &opts).report.updated_count, 1);
    assert_eq!(store.login("alice").password, "updated");

    // An explicit empty string on the fallback password field retains deliberate-clear semantics.
    let explicit_empty = parse(r#"{"designation":"username","value":"alice"},{"fieldType":"P","name":"password","value":""}"#);
    assert!(!explicit_empty.items[0].has_damaged_credentials);
    assert_eq!(commit_migration(&mut store, &explicit_empty.items, &opts).report.updated_count, 1);
    assert!(store.login("alice").password.is_empty());
}

#[test]
fn primary_credential_id_must_match_1pux_and_cli_special_value_types() {
    let parse_1pux = |field: &str| {
        let doc = format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"s1","categoryUuid":"110",
            "overview":{{"title":"Prod","url":"https://srv.example"}},
            "details":{{"sections":[{{"fields":[{{"id":"username","value":{{"string":"root"}}}},{field}]}}]}}}}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", doc.as_bytes()).unwrap()
    };
    let parse_cli = |field: &str| {
        let doc = format!(r#"{{"id":"s1","category":"SERVER","title":"Prod","urls":[{{"href":"https://srv.example"}}],
            "fields":[{{"id":"username","type":"STRING","value":"root"}},{field}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", doc.as_bytes()).unwrap()
    };
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();
    let original = parse_1pux(r#"{"id":"password","value":{"concealed":"keep-me"}}"#);
    commit_migration(&mut store, &original.items, &opts);

    for bad_1pux in [
        r#"{"id":"password","value":{"address":{"street":"123 Main"}}}"#,
        r#"{"id":"password","value":{"totp":"JBSWY3DPEHPK3PXP"}}"#,
        r#"{"id":"password","value":{"sshKey":{"privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nabc"}}}"#,
        r#"{"id":"private_key","value":{"address":{"street":"123 Main"}}}"#,
        r#"{"id":"private_key","value":{"totp":"JBSWY3DPEHPK3PXP"}}"#,
        r#"{"id":"username","value":{"address":{"street":"123 Main"}}}"#,
    ] {
        let incoming = parse_1pux(bad_1pux);
        assert!(incoming.items[0].has_damaged_credentials, "1pux: {bad_1pux}");
        let r = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(r.failed_count, 1, "1pux: {bad_1pux}");
        assert_eq!(store.items[0].password, "keep-me");
    }

    for bad_cli in [
        r#"{"id":"password","type":"OTP","value":"JBSWY3DPEHPK3PXP"}"#,
        r#"{"id":"password","type":"SSHKEY","value":"-----BEGIN OPENSSH PRIVATE KEY-----\nabc"}"#,
        r#"{"id":"private_key","type":"OTP","value":"JBSWY3DPEHPK3PXP"}"#,
    ] {
        let incoming = parse_cli(bad_cli);
        assert!(incoming.items[0].has_damaged_credentials, "cli: {bad_cli}");
        let r = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(r.failed_count, 1, "cli: {bad_cli}");
        assert_eq!(store.items[0].password, "keep-me");
    }

    // Valid private_key with typed sshKey / SSHKEY and ordinary custom-id TOTP must remain healthy.
    let ok_1pux = parse_1pux(r#"{"id":"private_key","value":{"sshKey":{"privateKey":"valid-key"}}}"#);
    assert!(!ok_1pux.items[0].has_damaged_credentials);
    let ok_cli = parse_cli(r#"{"id":"private_key","type":"SSHKEY","value":"valid-key"}"#);
    assert!(!ok_cli.items[0].has_damaged_credentials);
}

#[test]
fn structured_ssh_private_key_rejects_empty_and_whitespace_values() {
    let parse_cli = |field: &str| {
        let doc = format!(r#"{{"category":"SERVER","title":"Box","fields":[
            {{"id":"host","value":"box.example"}},{{"id":"password","value":"pw"}},{field}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", doc.as_bytes()).unwrap()
    };
    let parse_1pux = |field: &str| {
        let doc = format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"b","categoryUuid":"110",
            "overview":{{"title":"Box"}},"details":{{"sections":[{{"fields":[
                {{"id":"host","value":{{"string":"box.example"}}}},
                {{"id":"password","value":{{"concealed":"pw"}}}},
                {field}]}}]}}}}]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", doc.as_bytes()).unwrap()
    };
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();
    let original = parse_cli(r#"{"id":"private_key","type":"CONCEALED","value":"real-ssh-key"}"#);
    assert_eq!(original.items[0].dev_meta.ssh_private_key, "real-ssh-key");
    commit_migration(&mut store, &original.items, &opts);

    for bad_cli in [
        r#"{"id":"private_key","type":"CONCEALED","value":"   "}"#,
        r#"{"id":"private_key","type":"CONCEALED","value":"\n\t "}"#,
        r#"{"id":"private_key","type":"CONCEALED","value":""}"#,
        r#"{"id":"custom_k","label":"Private Key","type":"CONCEALED","value":"   "}"#,
        r#"{"id":"custom_k","label":"Private Key","type":"CONCEALED","value":""}"#,
    ] {
        let incoming = parse_cli(bad_cli);
        assert!(incoming.items[0].has_damaged_credentials, "cli: {bad_cli}");
        assert!(incoming.items[0].dev_meta.ssh_private_key.is_empty(), "cli: {bad_cli}");
        let r = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(r.failed_count, 1, "cli: {bad_cli}");
        assert_eq!(store.items[0].dev_meta.ssh_private_key, "real-ssh-key");
    }

    for bad_1pux in [
        r#"{"id":"private_key","value":{"concealed":"   "}}"#,
        r#"{"id":"private_key","value":{"concealed":""}}"#,
        r#"{"id":"private_key","value":{"string":" \t "}}"#,
        r#"{"id":"custom_k","title":"Private Key","value":{"concealed":"  "}}"#,
        r#"{"id":"custom_k","title":"Private Key","value":{"concealed":""}}"#,
    ] {
        let incoming = parse_1pux(bad_1pux);
        assert!(incoming.items[0].has_damaged_credentials, "1pux: {bad_1pux}");
        assert!(incoming.items[0].dev_meta.ssh_private_key.is_empty(), "1pux: {bad_1pux}");
        let r = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(r.failed_count, 1, "1pux: {bad_1pux}");
        assert_eq!(store.items[0].dev_meta.ssh_private_key, "real-ssh-key");
    }
}

#[test]
fn cxf_export_omits_unknown_passkey_timestamps_instead_of_fabricating_export_time() {
    let rp = "times82.example";
    let raw = keyfold_crypto::create_passkey_credential(rp, true).unwrap();
    let key = crate::base64url_encode(raw.private_key_pkcs8.as_der());
    let export_ts = 1_765_800_001;

    for (created, used) in [
        (0, 0),
        (0, 1_700_050_000_000),
        (1_700_000_000_000, 0),
        (1_700_000_000_000, 1_700_050_000_000),
    ] {
        let mut item = passkey_only(rp, "alice", "YQ");
        item.source_vault = "Personal".into();
        let pk = &mut item.passkeys[0];
        pk.user_handle = "YQ".into();
        pk.private_key_pkcs8 = key.clone();
        pk.created_at_ms = created;
        pk.last_used_at_ms = used;

        let doc = crate::providers::cxf::export_items_to_cxf_json("Keyfold", std::slice::from_ref(&item), export_ts);
        let parsed = crate::MigrationRegistry::default()
            .parse_for_provider("cxf", "roundtrip.cxf", doc.as_bytes())
            .unwrap();
        let rt = &parsed.items[0].passkeys[0];
        assert_eq!((rt.created_at_ms, rt.last_used_at_ms), (created, used), "export roundtrip ({created}, {used})");

        let mut store = MemoryStore::with_default_vault();
        let opts = options("overwrite");
        commit_migration(&mut store, &[item], &opts);
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!(r.updated_count, 1);
        let saved = &store.login("alice").passkeys[0];
        assert_eq!((saved.created_at_ms, saved.last_used_at_ms), (created, used), "overwrite ({created}, {used})");
    }
}

#[test]
fn cli_purpose_cannot_bypass_primary_credential_type_consistency_checks() {
    let parse_cli = |field: &str| {
        let doc = format!(r#"{{"id":"s83","category":"SERVER","title":"Edge","urls":[{{"href":"https://edge.example"}}],
            "fields":[{{"id":"username","type":"STRING","value":"root"}},{field}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("onepassword", "export.json", doc.as_bytes()).unwrap()
    };
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();
    let original = parse_cli(r#"{"id":"password","purpose":"PASSWORD","type":"CONCEALED","value":"keep-secret"}"#);
    assert_eq!(original.items[0].password, "keep-secret");
    assert!(!original.items[0].has_damaged_credentials);
    commit_migration(&mut store, &original.items, &opts);

    for bad in [
        r#"{"id":"password","purpose":"PASSWORD","type":"OTP","value":"JBSWY3DPEHPK3PXP"}"#,
        r#"{"purpose":"PASSWORD","type":"OTP","value":"JBSWY3DPEHPK3PXP"}"#,
        r#"{"id":"password","purpose":"PASSWORD","type":"SSHKEY","value":"-----BEGIN OPENSSH PRIVATE KEY-----\nabc"}"#,
        r#"{"purpose":"PASSWORD","type":"SSHKEY","value":"-----BEGIN OPENSSH PRIVATE KEY-----\nabc"}"#,
        r#"{"id":"password","purpose":"PASSWORD","type":"ADDRESS","value":"123 Main"}"#,
        r#"{"purpose":"PASSWORD","type":"ADDRESS","value":"secret-in-address"}"#,
        r#"{"purpose":"USERNAME","type":"OTP","value":"JBSWY3DPEHPK3PXP"}"#,
        r#"{"purpose":"NOTES","type":"SSHKEY","value":"-----BEGIN OPENSSH PRIVATE KEY-----\nabc"}"#,
    ] {
        let incoming = parse_cli(bad);
        assert!(incoming.items[0].has_damaged_credentials, "cli: {bad}");
        assert!(incoming.items[0].password.is_empty(), "must not copy mismatched type into primary password: {bad}");
        let r = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(r.failed_count, 1, "cli: {bad}");
        assert_eq!(store.items[0].password, "keep-secret");
    }

    // A conflicting `purpose: "PASSWORD"` + `type: "ADDRESS"` value must stay protected (`"password"`)
    // even when imported as a new / keep_both item, never displayed as plaintext `"address"` (`F1115`).
    let secret_addr = parse_cli(r#"{"purpose":"PASSWORD","type":"ADDRESS","value":"secret-in-address"}"#);
    assert!(secret_addr.items[0].has_damaged_credentials);
    let fields: Vec<_> = secret_addr.items[0].sections.iter().flat_map(|s| &s.fields).collect();
    assert!(
        fields.iter().any(|f| f.value == "secret-in-address" && f.field_type == "password"),
        "conflicting password-purpose address field must be protected: {fields:?}"
    );
    assert!(
        !fields.iter().any(|f| f.value == "secret-in-address" && f.field_type != "password"),
        "conflicting password-purpose value must never appear as plaintext"
    );
}

#[test]
fn cxf_ssh_private_key_rejects_blank_or_whitespace_decoded_values_while_allowing_public_only() {
    let parse = |ssh_cred: &str| {
        let doc = format!(r#"{{"accounts":[{{"fullName":"Personal","items":[{{"title":"SshBox","credentials":[
            {{"type":"custom-fields","id":"keyfold.meta.server","fields":[{{"label":"host","value":"ssh83.example"}}]}},
            {ssh_cred}
        ]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "ssh.cxf", doc.as_bytes()).unwrap()
    };
    let mut store = MemoryStore::with_default_vault();
    let opts = options("overwrite");
    let original = parse(r#"{"type":"ssh-key","privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nreal-key","publicKey":"ssh-ed25519 AAAA"}"#);
    assert!(!original.items[0].has_damaged_credentials);
    commit_migration(&mut store, &original.items, &opts);

    // "ICAg" decodes to "   " (3 spaces); "Cg" decodes to "\n".
    for bad in [
        r#"{"type":"ssh-key","privateKey":"ICAg","publicKey":"ssh-ed25519 AAAA"}"#,
        r#"{"type":"ssh-key","privateKey":"Cg","publicKey":"ssh-ed25519 AAAA"}"#,
        r#"{"type":"ssh-key","privateKey":"   ","publicKey":"ssh-ed25519 AAAA"}"#,
        r#"{"type":"ssh-key","privateKey":"","publicKey":"ssh-ed25519 AAAA"}"#,
        r#"{"type":"ssh-key","privateKey":{"value":"   "},"publicKey":"ssh-ed25519 AAAA"}"#,
        r#"{"type":"ssh-key","privateKey":{"value":""},"publicKey":"ssh-ed25519 AAAA"}"#,
        r#"{"type":"ssh-key","privateKey":{"value":null},"publicKey":"ssh-ed25519 AAAA"}"#,
    ] {
        let incoming = parse(bad);
        assert!(incoming.items[0].has_damaged_credentials, "{bad}");
        assert!(incoming.items[0].dev_meta.ssh_private_key.is_empty(), "{bad}");
        let r = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(r.failed_count, 1, "{bad}");
        assert!(store.items[0].dev_meta.ssh_private_key.ends_with("real-key"));
    }

    // Omitted `privateKey` (public-key-only entry) remains healthy.
    let pub_only = parse(r#"{"type":"ssh-key","publicKey":"ssh-ed25519 AAAA"}"#);
    assert!(!pub_only.items[0].has_damaged_credentials);
    assert_eq!(pub_only.items[0].dev_meta.ssh_public_key, "ssh-ed25519 AAAA");
}

#[test]
fn cxf_secure_note_missing_primary_password_value_blocks_overwrite_without_affecting_ordinary_fields() {
    let parse = |meta_fields: &str| {
        let doc = format!(r#"{{"accounts":[{{"fullName":"Personal","items":[{{"title":"Secret Note","credentials":[
            {{"type":"note","content":"important body"}},
            {{"type":"custom-fields","id":"keyfold.meta.note","label":"Keyfold Secure Note","fields":[{meta_fields}]}}
        ]}}]}}]}}"#);
        crate::MigrationRegistry::default().parse_for_provider("cxf", "note.cxf", doc.as_bytes()).unwrap()
    };
    let mut store = MemoryStore::with_default_vault();
    let opts = options("overwrite");
    let original = parse(r#"{"label":"password","fieldType":"concealed-string","value":"note-pw"}"#);
    assert_eq!(original.items[0].password, "note-pw");
    assert!(!original.items[0].has_damaged_credentials);
    commit_migration(&mut store, &original.items, &opts);

    for missing in [
        r#"{"label":"password","fieldType":"concealed-string"}"#,
        r#"{"label":"password","fieldType":"concealed-string","value":null}"#,
        r#"{"label":"password","value":null}"#,
        r#"{"label":"password","fieldType":"concealed-string","value":{"value":null}}"#,
    ] {
        let incoming = parse(missing);
        assert!(incoming.items[0].has_damaged_credentials, "{missing}");
        let r = commit_migration(&mut store, &incoming.items, &opts).report;
        assert_eq!(r.failed_count, 1, "{missing}");
        assert_eq!(store.items[0].password, "note-pw");
    }

    // Ordinary optional placeholder field in a user custom section without value must NOT mark damaged.
    let user_placeholder = r#"{"accounts":[{"fullName":"Personal","items":[{"title":"Secret Note","credentials":[
        {"type":"note","content":"important body"},
        {"type":"custom-fields","label":"Other","fields":[{"label":"optional"}]}
    ]}]}]}"#;
    let ordinary = crate::MigrationRegistry::default()
        .parse_for_provider("cxf", "note.cxf", user_placeholder.as_bytes())
        .unwrap();
    assert!(!ordinary.items[0].has_damaged_credentials);

    // Explicit empty string password on `keyfold.meta.note` retains deliberate-clear semantics.
    let explicit_empty = parse(r#"{"label":"password","fieldType":"concealed-string","value":""}"#);
    assert!(!explicit_empty.items[0].has_damaged_credentials);
    assert_eq!(commit_migration(&mut store, &explicit_empty.items, &opts).report.updated_count, 1);
    assert!(store.items[0].password.is_empty());
}

#[test]
fn protected_primary_usernames_stay_distinct_in_dedup_and_preview() {
    let reg = crate::MigrationRegistry::default();

    // 1. Two 1Password CLI Servers sharing title/host/port with concealed `purpose: USERNAME`
    // (`alice` vs `bob`) must NOT collide under `skip`, `overwrite`, or preview `duplicate_flags` (`F1117`).
    let cli_doc = r#"[
        {"category":"SERVER","title":"Prod","fields":[
            {"purpose":"USERNAME","type":"CONCEALED","value":"alice"},
            {"id":"host","value":"prod.example"},{"id":"port","value":"22"},
            {"purpose":"PASSWORD","type":"CONCEALED","value":"pw-alice"}
        ]},
        {"category":"SERVER","title":"Prod","fields":[
            {"purpose":"USERNAME","type":"CONCEALED","value":"bob"},
            {"id":"host","value":"prod.example"},{"id":"port","value":"22"},
            {"purpose":"PASSWORD","type":"CONCEALED","value":"pw-bob"}
        ]}
    ]"#;
    let cli_batch = reg.parse_for_provider("onepassword", "cli.json", cli_doc.as_bytes()).unwrap();
    assert_eq!(cli_batch.items.len(), 2);
    assert!(cli_batch.items.iter().all(|it| it.username.is_empty()));

    for policy in ["skip", "overwrite"] {
        let mut store = MemoryStore::with_default_vault();
        let mut opts = options(policy);
        opts.vault_mode = "single".into();
        let r = commit_migration(&mut store, &cli_batch.items, &opts).report;
        assert_eq!(
            (r.imported_count, r.updated_count, r.skipped_count, r.failed_count),
            (2, 0, 0, 0),
            "CLI concealed accounts alice/bob must both be imported under policy={policy}"
        );
        assert_eq!(store.items.len(), 2);
        let passwords: std::collections::BTreeSet<&str> = store.items.iter().map(|i| i.password.as_str()).collect();
        assert_eq!(passwords, std::collections::BTreeSet::from(["pw-alice", "pw-bob"]));
        // Re-checking preview duplicate_flags: padded `" alice "` matches, `"Alice"` / `"carol"` / plaintext `"alice"` / nameless do NOT.
        let probe_doc = r#"[
            {"category":"SERVER","title":"Prod","fields":[
                {"purpose":"USERNAME","type":"CONCEALED","value":" alice "},
                {"id":"host","value":"prod.example"},{"id":"port","value":"22"},
                {"purpose":"PASSWORD","type":"CONCEALED","value":"pw-alice-v2"}
            ]},
            {"category":"SERVER","title":"Prod","fields":[
                {"purpose":"USERNAME","type":"CONCEALED","value":"Alice"},
                {"id":"host","value":"prod.example"},{"id":"port","value":"22"},
                {"purpose":"PASSWORD","type":"CONCEALED","value":"pw-upper"}
            ]},
            {"category":"SERVER","title":"Prod","fields":[
                {"purpose":"USERNAME","type":"STRING","value":"alice"},
                {"id":"host","value":"prod.example"},{"id":"port","value":"22"},
                {"purpose":"PASSWORD","type":"CONCEALED","value":"pw-plain"}
            ]},
            {"category":"SERVER","title":"Prod","fields":[
                {"id":"host","value":"prod.example"},{"id":"port","value":"22"},
                {"purpose":"PASSWORD","type":"CONCEALED","value":"pw-nameless"}
            ]}
        ]"#;
        let probes = reg.parse_for_provider("onepassword", "probe.json", probe_doc.as_bytes()).unwrap();
        let flags = duplicate_flags(&store.items, &probes.items, None);
        assert_eq!(flags, vec![true, false, false, false], "policy={policy}");
        if policy == "overwrite" {
            let upd = commit_migration(&mut store, &probes.items[..1], &opts).report;
            assert_eq!((upd.updated_count, upd.imported_count), (1, 0));
            let passwords_after: std::collections::BTreeSet<&str> = store.items.iter().map(|i| i.password.as_str()).collect();
            assert_eq!(passwords_after, std::collections::BTreeSet::from(["pw-alice-v2", "pw-bob"]));
        }
    }

    // 2. Two 1PUX Servers using concealed structured `id: "username"` with custom title ("Server Account").
    let pux_doc = r#"{"accounts":[{"vaults":[{"items":[
        {"uuid":"u1","categoryUuid":"110","overview":{"title":"Bastion"},"details":{"sections":[{"title":"Auth","fields":[
            {"id":"username","title":"Server Account","value":{"concealed":"alice"}},
            {"id":"host","value":{"string":"bastion.example"}},{"id":"password","value":{"concealed":"p1"}}
        ]}]}},
        {"uuid":"u2","categoryUuid":"110","overview":{"title":"Bastion"},"details":{"sections":[{"title":"Auth","fields":[
            {"id":"username","title":"Server Account","value":{"concealed":"bob"}},
            {"id":"host","value":{"string":"bastion.example"}},{"id":"password","value":{"concealed":"p2"}}
        ]}]}}
    ]}]}]}"#;
    let pux_batch = reg.parse_for_provider("onepassword", "export.1pux", pux_doc.as_bytes()).unwrap();
    let mut pux_store = MemoryStore::with_default_vault();
    let mut pux_opts = options("overwrite");
    pux_opts.vault_mode = "single".into();
    let pux_r = commit_migration(&mut pux_store, &pux_batch.items, &pux_opts).report;
    assert_eq!((pux_r.imported_count, pux_r.updated_count), (2, 0));
    assert_eq!(pux_store.items.len(), 2);

    // 3. Two CXF Logins (`basic-auth`) and two CXF API credentials (`api-key`) with concealed usernames.
    let cxf_doc = r#"{"accounts":[{"fullName":"Personal","items":[
        {"title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[
            {"type":"basic-auth","username":{"fieldType":"concealed-string","value":"alice"},"password":"p1"}
        ]},
        {"title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[
            {"type":"basic-auth","username":{"fieldType":"concealed-string","value":"bob"},"password":"p2"}
        ]},
        {"title":"Cloud API","scope":{"urls":["https://api.example"]},"credentials":[
            {"type":"api-key","username":{"fieldType":"concealed-string","value":"ak-1"},"key":"s1"}
        ]},
        {"title":"Cloud API","scope":{"urls":["https://api.example"]},"credentials":[
            {"type":"api-key","username":{"fieldType":"concealed-string","value":"ak-2"},"key":"s2"}
        ]}
    ]}]}"#;
    let cxf_batch = reg.parse_for_provider("cxf", "hidden.cxf", cxf_doc.as_bytes()).unwrap();
    let mut cxf_store = MemoryStore::with_default_vault();
    let cxf_r = commit_migration(&mut cxf_store, &cxf_batch.items, &options("overwrite")).report;
    assert_eq!((cxf_r.imported_count, cxf_r.updated_count), (4, 0));
    assert_eq!(cxf_store.items.len(), 4);
    assert_eq!(duplicate_flags(&cxf_store.items, &cxf_batch.items, None), vec![true, true, true, true]);

    // A CXF item whose primary `basic-auth` is nameless and whose secondary `basic-auth` carries
    // concealed `alice` must NOT collide with a single-account primary concealed `alice`.
    let nameless_plus_sec = r#"{"accounts":[{"fullName":"Personal","items":[
        {"title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[
            {"type":"basic-auth","username":"","password":"primary-nameless"},
            {"type":"basic-auth","username":{"fieldType":"concealed-string","value":"alice"},"password":"sec-alice"}
        ]}
    ]}]}"#;
    let nameless_batch = reg.parse_for_provider("cxf", "sec.cxf", nameless_plus_sec.as_bytes()).unwrap();
    assert_eq!(duplicate_flags(&cxf_store.items, &nameless_batch.items, None), vec![false]);
    let nr = commit_migration(&mut cxf_store, &nameless_batch.items, &options("overwrite")).report;
    assert_eq!((nr.imported_count, nr.updated_count), (1, 0));
    assert_eq!(cxf_store.items.len(), 5);
}

#[test]
fn conflicting_primary_otp_preserves_verbatim_secret_in_protected_field() {
    let reg = crate::MigrationRegistry::default();
    let raw_secret = "jbsw-y3dp-ehpk-3pxp";

    // CLI `purpose: PASSWORD` + `type: OTP` and structured `id: password` + `type: OTP`
    for cli_field in [
        format!(r#"{{"purpose":"PASSWORD","type":"OTP","label":"Password","value":"{raw_secret}"}}"#),
        format!(r#"{{"id":"password","type":"OTP","label":"Password","value":"{raw_secret}"}}"#),
    ] {
        let doc = format!(r#"{{"category":"SERVER","title":"OtpConflict","fields":[
            {{"id":"host","value":"otp.example"}},{cli_field}]}}"#);
        let parsed = reg.parse_for_provider("onepassword", "cli.json", doc.as_bytes()).unwrap();
        let item = &parsed.items[0];
        assert!(item.has_damaged_credentials, "{cli_field}");
        assert!(item.password.is_empty(), "{cli_field}");
        assert!(item.totp_secret.is_empty(), "must not normalize conflicting secret into totp_secret: {cli_field}");
        let fields: Vec<_> = item.sections.iter().flat_map(|s| &s.fields).collect();
        assert!(
            fields.iter().any(|f| f.field_type == "password" && f.value == raw_secret),
            "must preserve raw secret verbatim in protected field: {fields:?}"
        );
        assert!(
            !fields.iter().any(|f| f.field_type == "otp"),
            "must not emit normalized otp field for conflicting primary purpose/id: {fields:?}"
        );
    }

    // 1PUX `id: password` + `value.totp`
    let pux_doc = format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"o1","categoryUuid":"110",
        "overview":{{"title":"OtpConflict"}},"details":{{"sections":[{{"fields":[
            {{"id":"host","value":{{"string":"otp.example"}}}},
            {{"id":"password","title":"Password","value":{{"totp":"{raw_secret}"}}}}
        ]}}]}}}}]}}]}}]}}"#);
    let pux = reg.parse_for_provider("onepassword", "export.1pux", pux_doc.as_bytes()).unwrap();
    let item = &pux.items[0];
    assert!(item.has_damaged_credentials);
    assert!(item.password.is_empty());
    assert!(item.totp_secret.is_empty());
    let fields: Vec<_> = item.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(fields.iter().any(|f| f.field_type == "password" && f.value == raw_secret), "{fields:?}");
    assert!(!fields.iter().any(|f| f.field_type == "otp"), "{fields:?}");
}

#[test]
fn single_account_hybrid_passkey_alias_is_evaluated_per_rp() {
    let reg = crate::MigrationRegistry::default();
    let b64u = |raw: &[u8]| -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in raw.chunks(3) {
            let n = ((chunk[0] as u32) << 16)
                | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
                | (*chunk.get(2).unwrap_or(&0) as u32);
            out.push(T[((n >> 18) & 63) as usize] as char);
            out.push(T[((n >> 12) & 63) as usize] as char);
            if chunk.len() > 1 { out.push(T[((n >> 6) & 63) as usize] as char); }
            if chunk.len() > 2 { out.push(T[(n & 63) as usize] as char); }
        }
        out
    };
    let mk_pk = |rp: &str, user: &str, extra: &str| {
        let created = keyfold_crypto::create_passkey_credential(rp, true).unwrap();
        format!(
            r#"{{"type":"passkey","credentialId":"{}","rpId":"{rp}","userName":"{user}","userHandle":"{}","key":"{}"{extra}}}"#,
            b64u(&created.credential_id),
            b64u(user.as_bytes()),
            b64u(created.private_key_pkcs8.as_der()),
        )
    };

    // Single-account `basic-auth` with two domains: each RP has only ONE passkey username
    // (`a.example` -> `alice`, `b.example` -> `alice-alias`). Both must stay attached!
    let pk_a = mk_pk("a.example", "alice", "");
    let pk_b = mk_pk("b.example", "alice-alias", r#","recoveryCode":"REC-B""#);
    let doc_single = format!(r#"{{"accounts":[{{"fullName":"Personal","items":[{{"title":"MultiSite",
        "scope":{{"urls":["https://a.example","https://b.example"]}},
        "credentials":[
            {{"type":"basic-auth","username":"alice","password":"pw"}},
            {pk_a},{pk_b}
        ]}}]}}]}}"#);
    let parsed = reg.parse_for_provider("cxf", "multi.cxf", doc_single.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 1, "per-RP sole alias must stay attached to single-account hybrid");
    assert_eq!(parsed.items[0].passkeys.len(), 2);
    assert!(
        parsed.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "REC-B"),
        "attached alias passkey must keep its recovery field on the hybrid item"
    );

    // Same RP with TWO distinct passkey usernames (`alice` and `bob`) must STILL split `bob`.
    let pk_a1 = mk_pk("a.example", "alice", "");
    let pk_a2 = mk_pk("a.example", "bob", r#","recoveryCode":"REC-BOB""#);
    let doc_same_rp = format!(r#"{{"accounts":[{{"fullName":"Personal","items":[{{"title":"SameSite",
        "scope":{{"urls":["https://a.example"]}},
        "credentials":[
            {{"type":"basic-auth","username":"alice","password":"pw"}},
            {pk_a1},{pk_a2}
        ]}}]}}]}}"#);
    let parsed_same = reg.parse_for_provider("cxf", "same.cxf", doc_same_rp.as_bytes()).unwrap();
    assert_eq!(parsed_same.items.len(), 2, "two distinct passkey users on the same RP must split bob");

    // Sibling subdomains of the SAME registrable site (`login.a.example` vs `other.a.example`)
    // with distinct usernames (`alice` vs `bob`) must ALSO split `bob`.
    let pk_sub_a = mk_pk("login.a.example", "alice", "");
    let pk_sub_b = mk_pk("other.a.example", "bob", "");
    let doc_same_site_subs = format!(r#"{{"accounts":[{{"fullName":"Personal","items":[{{"title":"SameSiteSubs",
        "scope":{{"urls":["https://a.example"]}},
        "credentials":[
            {{"type":"basic-auth","username":"alice","password":"pw"}},
            {pk_sub_a},{pk_sub_b}
        ]}}]}}]}}"#);
    let parsed_subs = reg.parse_for_provider("cxf", "subs.cxf", doc_same_site_subs.as_bytes()).unwrap();
    assert_eq!(parsed_subs.items.len(), 2, "distinct passkey users across sibling subdomains of the same site must split bob");

    // Multi-account (`alice` + `bob`) across two RPs: `bob` on `b.example` MUST still split off,
    // while `ALICE` (ASCII case-insensitive match to primary) on `c.example` stays attached.
    let pk_bob = mk_pk("b.example", "bob", "");
    let pk_upper = mk_pk("c.example", "ALICE", "");
    let doc_multi = format!(r#"{{"accounts":[{{"fullName":"Personal","items":[{{"title":"TwoAccounts",
        "scope":{{"urls":["https://a.example","https://b.example","https://c.example"]}},
        "credentials":[
            {{"type":"basic-auth","username":"alice","password":"pwA"}},
            {{"type":"basic-auth","username":"bob","password":"pwB"}},
            {pk_bob},{pk_upper}
        ]}}]}}]}}"#);
    let parsed_multi = reg.parse_for_provider("cxf", "two.cxf", doc_multi.as_bytes()).unwrap();
    assert_eq!(parsed_multi.items.len(), 2, "multi-account must still isolate bob on b.example");
    let primary = parsed_multi.items.iter().find(|i| i.password == "pwA").unwrap();
    assert_eq!(primary.passkeys.len(), 1);
    assert_eq!(primary.passkeys[0].rp_id, "c.example");
}

#[test]
fn dedup_only_uses_primary_account_protected_username_not_secondary_or_custom_fields() {
    let reg = crate::MigrationRegistry::default();

    // 1. CXF item with primary `api-key` nameless (`k1`) + secondary `api-key` concealed `alice` (`k2`)
    // MUST NOT collide with or overwrite a stored primary concealed-`alice` `api-key` (`alice-real`) (`F1123`).
    let api_alice_doc = r#"{"accounts":[{"fullName":"Personal","items":[
        {"title":"Cloud API","scope":{"urls":["https://api.example"]},"credentials":[
            {"type":"api-key","username":{"fieldType":"concealed-string","value":"alice"},"key":"alice-real"}
        ]}
    ]}]}"#;
    let api_nameless_plus_sec_doc = r#"{"accounts":[{"fullName":"Personal","items":[
        {"title":"Cloud API","scope":{"urls":["https://api.example"]},"credentials":[
            {"type":"api-key","key":"k1-nameless"},
            {"type":"api-key","username":{"fieldType":"concealed-string","value":"alice"},"key":"k2-sec"}
        ]}
    ]}]}"#;
    let api_alice = reg.parse_for_provider("cxf", "a.cxf", api_alice_doc.as_bytes()).unwrap();
    let api_sec = reg.parse_for_provider("cxf", "b.cxf", api_nameless_plus_sec_doc.as_bytes()).unwrap();
    let mut store = MemoryStore::with_default_vault();
    commit_migration(&mut store, &api_alice.items, &options("overwrite"));
    assert_eq!(duplicate_flags(&store.items, &api_sec.items, None), vec![false]);
    let r = commit_migration(&mut store, &api_sec.items, &options("overwrite")).report;
    assert_eq!((r.imported_count, r.updated_count), (1, 0));
    assert_eq!(store.items.len(), 2);
    assert!(store.items.iter().any(|i| i.password == "alice-real"));

    // 2. CXF `basic-auth` with whitespace-only `username`, concealed alias `alice`, AND secondary `basic-auth`
    // concealed `bob` MUST identify as primary `alice` (NOT `bob`!) and NOT overwrite stored `bob` (`F1123`).
    let bob_doc = r#"{"accounts":[{"fullName":"Personal","items":[
        {"title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[
            {"type":"basic-auth","username":{"fieldType":"concealed-string","value":"bob"},"password":"bob-pw"}
        ]}
    ]}]}"#;
    let ws_alice_sec_bob_doc = r#"{"accounts":[{"fullName":"Personal","items":[
        {"title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[
            {"type":"basic-auth",
             "username":{"fieldType":"concealed-string","value":"   "},
             "userName":{"fieldType":"concealed-string","value":"alice"},
             "password":"alice-pw"},
            {"type":"basic-auth",
             "username":{"fieldType":"concealed-string","value":"bob"},
             "password":"sec-bob-pw"}
        ]}
    ]}]}"#;
    let bob_prev = reg.parse_for_provider("cxf", "bob.cxf", bob_doc.as_bytes()).unwrap();
    let alice_prev = reg.parse_for_provider("cxf", "alice.cxf", ws_alice_sec_bob_doc.as_bytes()).unwrap();
    let mut store2 = MemoryStore::with_default_vault();
    commit_migration(&mut store2, &bob_prev.items, &options("overwrite"));
    assert_eq!(duplicate_flags(&store2.items, &alice_prev.items, None), vec![false]);
    let r2 = commit_migration(&mut store2, &alice_prev.items, &options("overwrite")).report;
    assert_eq!((r2.imported_count, r2.updated_count), (1, 0));
    assert_eq!(store2.items.len(), 2);
    assert!(store2.items.iter().any(|i| i.password == "bob-pw"));

    // 3. Arbitrary user custom field literally named `"Username (Protected)"` on a nameless item
    // MUST NOT collide with a real concealed primary username `"alice"` (`F1123`).
    let custom_named_doc = r#"{"accounts":[{"fullName":"Personal","items":[
        {"title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[
            {"type":"basic-auth","username":"","password":"custom-pw"},
            {"type":"custom-fields","label":"Extra","fields":[
                {"label":"Username (Protected)","fieldType":"concealed-string","value":"bob"}
            ]}
        ]}
    ]}]}"#;
    let custom_prev = reg.parse_for_provider("cxf", "custom.cxf", custom_named_doc.as_bytes()).unwrap();
    assert_eq!(duplicate_flags(&store2.items, &custom_prev.items, None), vec![false]);
    let r3 = commit_migration(&mut store2, &custom_prev.items, &options("overwrite")).report;
    assert_eq!((r3.imported_count, r3.updated_count), (1, 0));
    assert_eq!(store2.items.len(), 3);

    // 4. Login item with nameless primary `basic-auth` + attached `api-key` carrying concealed
    // `alice` must NOT let the attached API key hijack the Login's primary username (`F1123`).
    let login_plus_api_doc = r#"{"accounts":[{"fullName":"Personal","items":[
        {"title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[
            {"type":"basic-auth","username":"","password":"login-pw"},
            {"type":"api-key","username":{"fieldType":"concealed-string","value":"bob"},"key":"sk-1"}
        ]}
    ]}]}"#;
    let login_api_prev = reg.parse_for_provider("cxf", "la.cxf", login_plus_api_doc.as_bytes()).unwrap();
    assert!(login_api_prev.items[0].sections.iter().flat_map(|s| &s.fields).all(|f| !f.is_primary_username));
    assert_eq!(duplicate_flags(&store2.items, &login_api_prev.items, None), vec![true]); // matches nameless custom-pw, NOT bob!
}

#[test]
fn cxf_multi_account_passkey_placement_scales_without_quadratic_secondary_scans() {
    let reg = crate::MigrationRegistry::default();
    let created = keyfold_crypto::create_passkey_credential("scale.example", true).unwrap();
    let key = crate::base64url_encode(created.private_key_pkcs8.as_der());
    let mut creds = Vec::with_capacity(4002);
    creds.push(r#"{"type":"basic-auth","username":"Alice","password":"pw-primary"}"#.to_string());
    for i in 0..2000u32 {
        creds.push(format!(r#"{{"type":"basic-auth","username":"user-{i}","password":"p-{i}"}}"#));
    }
    for i in 0..2000u32 {
        let cid = crate::base64url_encode(format!("cid-scale-{i:04}").as_bytes());
        creds.push(format!(
            r#"{{"type":"passkey","credentialId":"{cid}","rpId":"scale.example","userName":"alice","userHandle":"YQ","key":"{key}"}}"#
        ));
    }
    let doc = format!(
        r#"{{"accounts":[{{"fullName":"Personal","items":[{{"title":"BigHybrid",
            "scope":{{"urls":["https://scale.example"]}},
            "credentials":[{}]}}]}}]}}"#,
        creds.join(",")
    );
    let parsed = reg.parse_for_provider("cxf", "scale.cxf", doc.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 1, "all 2000 ASCII-case-matching passkeys attach when no secondary matches exact `alice` (`F1126`)");
    assert_eq!(parsed.items[0].passkeys.len(), 2000);

    // When a secondary account DOES carry exact `alice`, all 2000 `alice` passkeys must isolate.
    creds.push(r#"{"type":"basic-auth","username":"alice","password":"pw-exact-secondary"}"#.to_string());
    let doc_exact_sec = format!(
        r#"{{"accounts":[{{"fullName":"Personal","items":[{{"title":"BigHybrid",
            "scope":{{"urls":["https://scale.example"]}},
            "credentials":[{}]}}]}}]}}"#,
        creds.join(",")
    );
    let parsed_sec = reg.parse_for_provider("cxf", "scale2.cxf", doc_exact_sec.as_bytes()).unwrap();
    assert_eq!(parsed_sec.items.len(), 2, "exact secondary `alice` must win and isolate all 2000 passkeys");
    let primary = parsed_sec.items.iter().find(|i| i.password == "pw-primary").unwrap();
    assert!(primary.passkeys.is_empty());
}

#[test]
fn onepux_explicit_empty_designated_password_counts_as_declared_and_allows_clear() {
    let reg = crate::MigrationRegistry::default();
    let make_doc = |login_fields: &str| {
        format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"p1","categoryUuid":"001",
            "overview":{{"title":"Bank","url":"https://bank.example"}},
            "details":{{"loginFields":[{login_fields}]}}}}]}}]}}]}}"#)
    };
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();
    let original = reg
        .parse_for_provider(
            "onepassword",
            "orig.1pux",
            make_doc(r#"{"designation":"username","value":"alice"},{"designation":"password","fieldType":"P","value":"old-pw"}"#)
                .as_bytes(),
        )
        .unwrap();
    commit_migration(&mut store, &original.items, &opts);
    assert_eq!(store.login("alice").password, "old-pw");

    // Case A: Explicit empty `designation: "password", value: ""` + optional `fieldType: "P"` without `value`:
    // MUST stay healthy and clear the stored password (`F1124`).
    let cleared_with_optional = reg
        .parse_for_provider(
            "onepassword",
            "clear1.1pux",
            make_doc(
                r#"{"designation":"username","value":"alice"},
                   {"designation":"password","fieldType":"P","value":""},
                   {"name":"pin","fieldType":"P"}"#,
            )
            .as_bytes(),
        )
        .unwrap();
    assert!(!cleared_with_optional.items[0].has_damaged_credentials);
    assert!(cleared_with_optional.items[0].password.is_empty());
    let r = commit_migration(&mut store, &cleared_with_optional.items, &opts).report;
    assert_eq!((r.updated_count, r.failed_count), (1, 0));
    assert!(store.login("alice").password.is_empty());

    // Case B: Explicit empty `designation: "password", value: ""` + valued `name: "pin", fieldType: "P", value: "9876"`:
    // MUST NOT promote PIN into primary `password`; PIN stays in extra fields (`F1124`).
    let cleared_with_pin = reg
        .parse_for_provider(
            "onepassword",
            "clear2.1pux",
            make_doc(
                r#"{"designation":"username","value":"alice"},
                   {"designation":"password","fieldType":"P","value":""},
                   {"name":"pin","fieldType":"P","value":"9876"}"#,
            )
            .as_bytes(),
        )
        .unwrap();
    assert!(!cleared_with_pin.items[0].has_damaged_credentials);
    assert!(cleared_with_pin.items[0].password.is_empty());
    assert!(cleared_with_pin.items[0]
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .any(|f| f.field_type == "password" && f.label == "pin" && f.value == "9876"));
}

#[test]
fn cxf_roundtrip_preserves_secure_note_protected_primary_username_identity() {
    let reg = crate::MigrationRegistry::default();
    // Two same-title 1Password SECURE_NOTE items with distinct concealed `purpose: USERNAME` (`F1128`).
    let cli_alice = r#"{"id":"n1","title":"SharedNote","category":"SECURE_NOTE","vault":{"name":"Personal"},"fields":[
        {"id":"u","type":"CONCEALED","purpose":"USERNAME","label":"Account","value":"alice-secret"},
        {"id":"notesPlain","type":"STRING","purpose":"NOTES","value":"Alice body"}
    ]}"#;
    let cli_bob = r#"{"id":"n2","title":"SharedNote","category":"SECURE_NOTE","vault":{"name":"Personal"},"fields":[
        {"id":"u","type":"CONCEALED","purpose":"USERNAME","label":"Account","value":"bob-secret"},
        {"id":"notesPlain","type":"STRING","purpose":"NOTES","value":"Bob body"}
    ]}"#;
    let mut seq = Vec::new();
    seq.extend_from_slice(&crate::providers::onepassword::op_cli_record(cli_alice.as_bytes(), 0).unwrap());
    let prev = seq.len();
    seq.extend_from_slice(&crate::providers::onepassword::op_cli_record(cli_bob.as_bytes(), prev).unwrap());

    let parsed = reg.parse_for_provider("onepassword", "notes.opcli", &seq).unwrap();
    assert_eq!(parsed.items.len(), 2);
    assert!(parsed.items.iter().all(|i| i.item_kind == "secureNote" && i.username.is_empty()));
    assert!(parsed.items.iter().all(|i| i.sections.iter().flat_map(|s| &s.fields).any(|f| f.is_primary_username)));

    // Commit into vault, then export via CXF file exporter and re-import.
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();
    let r1 = commit_migration(&mut store, &parsed.items, &opts).report;
    assert_eq!((r1.imported_count, r1.updated_count, r1.failed_count), (2, 0, 0));
    assert_eq!(store.items.len(), 2);

    // Export stored items using `export_cxf_from_request_json` (same path as Apple/Android/Windows).
    let req_items: Vec<crate::json::JsonValue> = store
        .items
        .iter()
        .map(|it| {
            let secs: Vec<crate::json::JsonValue> = it
                .sections
                .iter()
                .map(|s| {
                    let fs: Vec<crate::json::JsonValue> = s
                        .fields
                        .iter()
                        .map(|f| {
                            crate::json::obj(vec![
                                ("id", crate::json::jstr(&f.id)),
                                ("type", crate::json::jstr(f.field_type.as_str())),
                                ("label", crate::json::jstr(&f.label)),
                                ("value", crate::json::jstr(&f.value)),
                                ("region", crate::json::jstr(&f.region)),
                                ("postal", crate::json::jstr(&f.postal)),
                            ])
                        })
                        .collect();
                    crate::json::obj(vec![
                        ("name", crate::json::jstr(&s.name)),
                        ("fields", crate::json::JsonValue::Array(fs)),
                    ])
                })
                .collect();
            crate::json::obj(vec![
                ("sourceId", crate::json::jstr(&it.id)),
                ("sourceVault", crate::json::jstr("Personal")),
                ("itemKind", crate::json::jstr("secureNote")),
                ("title", crate::json::jstr(&it.title)),
                ("username", crate::json::jstr(&it.username)),
                ("password", crate::json::jstr(&it.password)),
                ("notes", crate::json::jstr(&it.notes)),
                ("sections", crate::json::JsonValue::Array(secs)),
            ])
        })
        .collect();
    let req = crate::json::obj(vec![
        ("accountName", crate::json::jstr("Test")),
        ("timestampSecs", crate::json::JsonValue::Int(1_700_000_000)),
        ("items", crate::json::JsonValue::Array(req_items)),
    ])
    .to_json_string();
    let cxf_json = crate::export_keyfold_json_to_cxf(req.as_bytes()).unwrap();

    // Re-import: BOTH notes must retain `is_primary_username = true` (empty visible `username`),
    // must NOT duplicate the field, and must roundtrip into a fresh or existing vault without colliding.
    let reimported = reg.parse_for_provider("cxf", "roundtrip.cxf", cxf_json.as_bytes()).unwrap();
    assert_eq!(reimported.items.len(), 2);
    for it in &reimported.items {
        assert_eq!(it.item_kind, "secureNote");
        assert!(it.username.is_empty(), "protected note username must remain concealed");
        let prot_fields: Vec<_> = it
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .filter(|f| f.is_primary_username && f.field_type == "password")
            .collect();
        assert_eq!(prot_fields.len(), 1, "each re-imported secure note must retain exactly one protected primary username");
        let total_user_fields = it
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .filter(|f| f.value == "alice-secret" || f.value == "bob-secret")
            .count();
        assert_eq!(total_user_fields, 1, "protected primary username must not be duplicated into custom fields");
    }

    // Committing into a fresh store under overwrite MUST keep both notes distinct (no overwrite collision).
    let mut fresh = MemoryStore::with_default_vault();
    let r2 = commit_migration(&mut fresh, &reimported.items, &opts).report;
    assert_eq!((r2.imported_count, r2.updated_count, r2.failed_count), (2, 0, 0));
    assert_eq!(fresh.items.len(), 2);

    // Committing back into the original store under overwrite MUST match both as existing (2 updated, 0 imported).
    let r3 = commit_migration(&mut store, &reimported.items, &opts).report;
    assert_eq!((r3.imported_count, r3.updated_count, r3.failed_count), (0, 2, 0));
    assert_eq!(store.items.len(), 2);

    // Regression check (`F282`): untagged third-party custom group labeled "Keyfold Secure Note"
    // with `concealed-string` `username` MUST NOT claim primary username ownership or expose plaintext.
    let untagged = r#"{"accounts":[{"fullName":"ThirdParty","items":[{"title":"UntaggedNote","credentials":[
        {"type":"custom-fields","label":"Keyfold Secure Note","fields":[
            {"label":"username","fieldType":"concealed-string","value":"not-primary"}
        ]}
    ]}]}]}"#;
    let parsed_untagged = reg.parse_for_provider("cxf", "untagged.cxf", untagged.as_bytes()).unwrap();
    assert_eq!(parsed_untagged.items.len(), 1);
    assert!(parsed_untagged.items[0].username.is_empty());
    assert!(
        !parsed_untagged.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.is_primary_username),
        "untagged third-party group must never grant primary username ownership"
    );
}

#[test]
fn onepassword_explicit_empty_structured_primary_password_reserves_slot() {
    let reg = crate::MigrationRegistry::default();
    // 1PUX Server: explicit empty `id: "password", value: {"concealed": ""}` alongside a custom
    // "Password" field AND an optional omitted-value `loginFields` `fieldType: "P"` (`F1129`).
    let doc_1pux = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"srv1","categoryUuid":"110",
        "overview":{"title":"ProdSSH"},
        "details":{
            "loginFields":[{"name":"pin","fieldType":"P"}],
            "sections":[{
                "title":"Main",
                "fields":[
                    {"id":"hostname","title":"Host","value":{"string":"10.0.0.10"}},
                    {"id":"username","title":"User","value":{"string":"ops"}},
                    {"id":"password","title":"Server Password","value":{"concealed":""}},
                    {"id":"backup_pw","title":"Password","value":{"concealed":"backup-only-secret"}}
                ]
            }]
        }
    }]}]}]}"#;
    let parsed_1pux = reg.parse_for_provider("onepassword", "srv.1pux", doc_1pux.as_bytes()).unwrap();
    assert_eq!(parsed_1pux.items.len(), 1);
    let item_1pux = &parsed_1pux.items[0];
    assert_eq!(item_1pux.item_kind, "server");
    assert!(!item_1pux.has_damaged_credentials, "explicit empty structured password must keep item healthy");
    assert!(item_1pux.password.is_empty(), "custom labeled Password must NOT hijack explicitly cleared primary password");
    assert!(
        item_1pux
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.label == "Password" && f.value == "backup-only-secret"),
        "backup password must remain in custom protected fields"
    );

    // Damaged empty union `{}` on `id: "password"` MUST still mark damaged (never treated as clean clear).
    let doc_1pux_damaged = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"srv2","categoryUuid":"110",
        "overview":{"title":"ProdSSH"},
        "details":{"sections":[{
            "title":"Main",
            "fields":[
                {"id":"hostname","title":"Host","value":{"string":"10.0.0.10"}},
                {"id":"password","title":"Server Password","value":{}},
                {"id":"backup_pw","title":"Password","value":{"concealed":"backup-only-secret"}}
            ]
        }]}
    }]}]}]}"#;
    let parsed_damaged = reg
        .parse_for_provider("onepassword", "srv-damaged.1pux", doc_1pux_damaged.as_bytes())
        .unwrap();
    assert!(parsed_damaged.items[0].has_damaged_credentials);

    // CLI Server: explicit empty `id: "password", type: "CONCEALED", value: ""` alongside custom `label: "Password"`.
    let cli_srv = r#"{"id":"cli-srv1","title":"ProdSSH","category":"SERVER","vault":{"name":"Infra"},"fields":[
        {"id":"hostname","label":"Host","type":"STRING","value":"10.0.0.10"},
        {"id":"username","label":"User","type":"STRING","value":"ops"},
        {"id":"password","label":"Server Password","type":"CONCEALED","value":""},
        {"id":"backup_pw","label":"Password","type":"CONCEALED","value":"backup-only-secret"}
    ]}"#;
    let framed = crate::providers::onepassword::op_cli_record(cli_srv.as_bytes(), 0).unwrap();
    let parsed_cli = reg.parse_for_provider("onepassword", "srv.opcli", &framed).unwrap();
    assert_eq!(parsed_cli.items.len(), 1);
    let item_cli = &parsed_cli.items[0];
    assert!(!item_cli.has_damaged_credentials);
    assert!(item_cli.password.is_empty(), "CLI custom labeled Password must NOT hijack cleared id:password");
    assert!(item_cli
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .any(|f| f.field_type == "password" && f.label == "Password" && f.value == "backup-only-secret"));
}

#[test]
fn op_cli_password_purpose_sshkey_conflict_preserves_both_openssh_and_raw_value() {
    let reg = crate::MigrationRegistry::default();
    let cli_doc = r#"{"id":"s1","title":"ConflictBox","category":"LOGIN","vault":{"name":"Personal"},"fields":[
        {"id":"u","type":"STRING","purpose":"USERNAME","label":"Username","value":"alice"},
        {"id":"p","type":"SSHKEY","purpose":"PASSWORD","label":"Password","value":"raw-password-candidate",
         "ssh_formats":{"openssh":{"private_key":"-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEY\n-----END OPENSSH PRIVATE KEY-----"}}}
    ]}"#;
    let framed = crate::providers::onepassword::op_cli_record(cli_doc.as_bytes(), 0).unwrap();
    let parsed = reg.parse_for_provider("onepassword", "conflict.opcli", &framed).unwrap();
    assert_eq!(parsed.items.len(), 1);
    let item = &parsed.items[0];
    assert!(item.has_damaged_credentials, "purpose:PASSWORD + type:SSHKEY must mark item damaged");
    assert!(item.password.is_empty());
    assert!(item.dev_meta.ssh_private_key.is_empty());
    let protected_vals: Vec<&str> = item
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "password")
        .map(|f| f.value.as_str())
        .collect();
    assert!(
        protected_vals.iter().any(|v| v.contains("BEGIN OPENSSH PRIVATE KEY")),
        "OpenSSH key must be preserved in protected fields: {protected_vals:?}"
    );
    assert!(
        protected_vals.contains(&"raw-password-candidate"),
        "differing raw `value` must also be preserved in protected fields (`F1132`): {protected_vals:?}"
    );
}

#[test]
fn cxf_primary_password_wrapper_with_null_value_is_damaged_and_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // 1. Login: `basic-auth.password` wrapper with `"value": null` MUST mark damaged and NOT clear stored password (`F1135`).
    let orig_login = r#"{"accounts":[{"fullName":"Personal","items":[{
        "title":"Portal","scope":{"urls":["https://portal.example"]},
        "credentials":[{"type":"basic-auth","username":"alice","password":{"fieldType":"concealed-string","value":"keep-login-pw"}}]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "l0.cxf", orig_login.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.login("alice").password, "keep-login-pw");

    for bad_pw in [
        r#"{"fieldType":"concealed-string","value":null}"#,
        r#"{"value":null}"#,
        r#"{"fieldType":"concealed-string"}"#,
    ] {
        let doc = format!(r#"{{"accounts":[{{"fullName":"Personal","items":[{{
            "title":"Portal","scope":{{"urls":["https://portal.example"]}},
            "credentials":[{{"type":"basic-auth","username":"alice","password":{bad_pw}}}]
        }}]}}]}}"#);
        let parsed = reg.parse_for_provider("cxf", "lbad.cxf", doc.as_bytes()).unwrap();
        // Either the credential was refused (0 items or item marked damaged); overwrite MUST NOT clear stored password.
        if let Some(it) = parsed.items.first() {
            assert!(it.has_damaged_credentials, "wrapper {bad_pw} must mark item damaged");
        }
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!(r.updated_count, 0, "wrapper {bad_pw} must not overwrite healthy login");
        assert_eq!(store.login("alice").password, "keep-login-pw");
    }

    // Explicit empty string inside wrapper (`{"fieldType":"concealed-string","value":""}`) stays healthy and clears password.
    let explicit_clear = r#"{"accounts":[{"fullName":"Personal","items":[{
        "title":"Portal","scope":{"urls":["https://portal.example"]},
        "credentials":[{"type":"basic-auth","username":"alice","password":{"fieldType":"concealed-string","value":""}}]
    }]}]}"#;
    let parsed_clear = reg.parse_for_provider("cxf", "lclear.cxf", explicit_clear.as_bytes()).unwrap();
    assert_eq!(parsed_clear.items.len(), 1);
    assert!(!parsed_clear.items[0].has_damaged_credentials);
    let r_clear = commit_migration(&mut store, &parsed_clear.items, &opts).report;
    assert_eq!((r_clear.updated_count, r_clear.failed_count), (1, 0));
    assert!(store.login("alice").password.is_empty());

    // 2. API Key: `api-key.key` wrapper with `"value": null` MUST mark damaged and NOT clear stored API secret (`F1135`).
    let orig_api = r#"{"accounts":[{"fullName":"Personal","items":[{
        "title":"CloudAPI",
        "credentials":[{"type":"api-key","username":"ak-1","key":{"fieldType":"concealed-string","value":"keep-api-secret"}}]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "a0.cxf", orig_api.as_bytes()).unwrap().items, &opts);
    let bad_api = r#"{"accounts":[{"fullName":"Personal","items":[{
        "title":"CloudAPI",
        "credentials":[{"type":"api-key","username":"ak-1","key":{"fieldType":"concealed-string","value":null}}]
    }]}]}"#;
    let parsed_bad_api = reg.parse_for_provider("cxf", "abad.cxf", bad_api.as_bytes()).unwrap();
    if let Some(it) = parsed_bad_api.items.first() {
        assert!(it.has_damaged_credentials, "api-key wrapper with null value must mark damaged");
    }
    let r_api = commit_migration(&mut store, &parsed_bad_api.items, &opts).report;
    assert_eq!(r_api.updated_count, 0);
    assert_eq!(
        store.items.iter().find(|i| i.title == "CloudAPI").unwrap().password,
        "keep-api-secret"
    );
}

#[test]
fn onepux_explicit_empty_login_password_blocks_section_backup_promotion() {
    let reg = crate::MigrationRegistry::default();
    // 1PUX Server with `loginFields` `designation: "password", value: ""` AND a section field
    // `id: "backup_pw", title: "Password", value: {"concealed": "backup-only"}` (`F1136`).
    let doc = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"srv-f1136","categoryUuid":"110",
        "overview":{"title":"ProdHost"},
        "details":{
            "loginFields":[
                {"designation":"username","value":"ops"},
                {"designation":"password","fieldType":"P","value":""}
            ],
            "sections":[{
                "title":"Recovery",
                "fields":[
                    {"id":"hostname","title":"Host","value":{"string":"10.0.0.20"}},
                    {"id":"backup_pw","title":"Password","value":{"concealed":"backup-only"}}
                ]
            }]
        }
    }]}]}]}"#;
    let parsed = reg.parse_for_provider("onepassword", "srv1136.1pux", doc.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 1);
    let item = &parsed.items[0];
    assert_eq!(item.item_kind, "server");
    assert!(!item.has_damaged_credentials);
    assert!(
        item.password.is_empty(),
        "section backup Password must NOT hijack explicitly cleared loginFields primary password (`F1136`)"
    );
    assert!(
        item.sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.label == "Password" && f.value == "backup-only"),
        "backup password must remain in custom protected fields"
    );
}

#[test]
fn onepassword_conflicting_empty_and_nonempty_primary_passwords_mark_damaged() {
    let reg = crate::MigrationRegistry::default();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // 1. CLI: two `purpose: "PASSWORD"` declarations ("" vs "new-secret") in BOTH orders (`F1137`).
    for (name, fields) in [
        (
            "cli_empty_then_val",
            r#"{"id":"u","type":"STRING","purpose":"USERNAME","value":"alice"},
               {"id":"p1","type":"CONCEALED","purpose":"PASSWORD","value":""},
               {"id":"p2","type":"CONCEALED","purpose":"PASSWORD","value":"new-secret"}"#,
        ),
        (
            "cli_val_then_empty",
            r#"{"id":"u","type":"STRING","purpose":"USERNAME","value":"alice"},
               {"id":"p1","type":"CONCEALED","purpose":"PASSWORD","value":"new-secret"},
               {"id":"p2","type":"CONCEALED","purpose":"PASSWORD","value":""}"#,
        ),
    ] {
        let doc = format!(
            r#"{{"id":"c1","title":"Portal","category":"LOGIN","vault":{{"name":"Personal"}},"fields":[{fields}]}}"#
        );
        let framed = crate::providers::onepassword::op_cli_record(doc.as_bytes(), 0).unwrap();
        let parsed = reg.parse_for_provider("onepassword", "conflict.opcli", &framed).unwrap();
        assert_eq!(parsed.items.len(), 1);
        assert!(
            parsed.items[0].has_damaged_credentials,
            "{name}: conflicting empty vs non-empty primary password must mark damaged (`F1137`)"
        );
        // Healthy existing password must NOT be overwritten.
        let mut store = MemoryStore::with_default_vault();
        let orig_doc = r#"{"id":"c0","title":"Portal","category":"LOGIN","vault":{"name":"Personal"},"fields":[
            {"id":"u","type":"STRING","purpose":"USERNAME","value":"alice"},
            {"id":"p","type":"CONCEALED","purpose":"PASSWORD","value":"keep-old"}
        ]}"#;
        let orig_framed = crate::providers::onepassword::op_cli_record(orig_doc.as_bytes(), 0).unwrap();
        commit_migration(&mut store, &reg.parse_for_provider("onepassword", "orig.opcli", &orig_framed).unwrap().items, &opts);
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(store.login("alice").password, "keep-old", "{name}");
    }

    // 2. 1PUX: duplicate `designation: "password"` ("" vs "new-secret") in BOTH orders (`F1137`).
    for (name, login_fields) in [
        (
            "1pux_empty_then_val",
            r#"{"designation":"username","value":"alice"},
               {"designation":"password","fieldType":"P","value":""},
               {"designation":"password","fieldType":"P","value":"new-secret"}"#,
        ),
        (
            "1pux_val_then_empty",
            r#"{"designation":"username","value":"alice"},
               {"designation":"password","fieldType":"P","value":"new-secret"},
               {"designation":"password","fieldType":"P","value":""}"#,
        ),
    ] {
        let doc = format!(
            r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"p1","categoryUuid":"001",
                "overview":{{"title":"Portal"}},
                "details":{{"loginFields":[{login_fields}]}}}}]}}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("onepassword", "conflict.1pux", doc.as_bytes()).unwrap();
        assert!(
            parsed.items[0].has_damaged_credentials,
            "{name}: conflicting empty vs non-empty 1PUX designation password must mark damaged (`F1137`)"
        );
    }

    // 3. Single explicit empty `purpose: "PASSWORD", value: ""` stays healthy and clears stored password.
    let single_empty = r#"{"id":"c2","title":"Portal","category":"LOGIN","vault":{"name":"Personal"},"fields":[
        {"id":"u","type":"STRING","purpose":"USERNAME","value":"alice"},
        {"id":"p","type":"CONCEALED","purpose":"PASSWORD","value":""}
    ]}"#;
    let framed_empty = crate::providers::onepassword::op_cli_record(single_empty.as_bytes(), 0).unwrap();
    let parsed_empty = reg.parse_for_provider("onepassword", "empty.opcli", &framed_empty).unwrap();
    assert!(!parsed_empty.items[0].has_damaged_credentials);
    assert!(parsed_empty.items[0].password.is_empty());
}

#[test]
fn cxf_secure_note_missing_primary_username_blocks_overwrite_of_anonymous_note() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // Existing healthy anonymous Secure Note in vault.
    let anon = r#"{"accounts":[{"fullName":"Personal","items":[{
        "title":"SharedNote",
        "credentials":[{"type":"note","content":"Keep anonymous body"}]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "anon.cxf", anon.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items.len(), 1);
    assert_eq!(store.items[0].notes, "Keep anonymous body");

    // Explicit `keyfold.meta.note` with missing or null `username` value MUST mark damaged and
    // NEVER overwrite the anonymous note (`F1139`).
    for bad_user in [
        r#"{"label":"username","fieldType":"concealed-string"}"#,
        r#"{"label":"username","fieldType":"concealed-string","value":null}"#,
        r#"{"label":"username","fieldType":"string"}"#,
        r#"{"label":"username","fieldType":"string","value":null}"#,
        r#"{"label":"username","value":null}"#,
    ] {
        let doc = format!(r#"{{"accounts":[{{"fullName":"Personal","items":[{{
            "title":"SharedNote",
            "credentials":[
                {{"type":"note","content":"Corrupted replacement"}},
                {{"type":"custom-fields","id":"keyfold.meta.note","label":"Keyfold Secure Note","fields":[{bad_user}]}}
            ]
        }}]}}]}}"#);
        let parsed = reg.parse_for_provider("cxf", "baduser.cxf", doc.as_bytes()).unwrap();
        assert_eq!(parsed.items.len(), 1);
        assert!(
            parsed.items[0].has_damaged_credentials,
            "missing/null primary username {bad_user} on keyfold.meta.note must mark damaged (`F1139`)"
        );
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{bad_user}");
        assert_eq!(store.items[0].notes, "Keep anonymous body");
    }

    // Ordinary user custom section with an empty placeholder field labeled "username" stays healthy.
    let ordinary = r#"{"accounts":[{"fullName":"Personal","items":[{
        "title":"SharedNote",
        "credentials":[
            {"type":"note","content":"Keep anonymous body"},
            {"type":"custom-fields","label":"Other","fields":[{"label":"username"}]}
        ]
    }]}]}"#;
    assert!(!reg.parse_for_provider("cxf", "ord.cxf", ordinary.as_bytes()).unwrap().items[0].has_damaged_credentials);

    // Explicit empty string `""` on `keyfold.meta.note` username remains healthy (deliberate blank).
    let explicit_empty = r#"{"accounts":[{"fullName":"Personal","items":[{
        "title":"SharedNote",
        "credentials":[
            {"type":"note","content":"Updated body"},
            {"type":"custom-fields","id":"keyfold.meta.note","label":"Keyfold Secure Note","fields":[
                {"label":"username","fieldType":"concealed-string","value":""}
            ]}
        ]
    }]}]}"#;
    let parsed_empty = reg.parse_for_provider("cxf", "empty.cxf", explicit_empty.as_bytes()).unwrap();
    assert!(!parsed_empty.items[0].has_damaged_credentials);
}

#[test]
fn onepux_password_category_null_password_marks_damaged_and_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // Seed a Password-category (005) URL-less Secure Note with a password and no notes body.
    let orig = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"pw1","categoryUuid":"005",
        "overview":{"title":"VaultSecret"},
        "details":{"password":"keep-this-password"}
    }]}]}]}"#;
    let orig_parsed = reg.parse_for_provider("onepassword", "orig.1pux", orig.as_bytes()).unwrap();
    assert_eq!(orig_parsed.items[0].item_kind, "secureNote");
    assert_eq!(orig_parsed.items[0].password, "keep-this-password");
    commit_migration(&mut store, &orig_parsed.items, &opts);
    assert_eq!(store.items[0].password, "keep-this-password");

    // Category 005 with explicit `details.password: null` and no other primary password source
    // MUST mark damaged and block overwrite (`F1140`).
    let null_pw = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"pw1","categoryUuid":"005",
        "overview":{"title":"VaultSecret"},
        "details":{"password":null}
    }]}]}]}"#;
    let parsed_null = reg.parse_for_provider("onepassword", "null.1pux", null_pw.as_bytes()).unwrap();
    assert_eq!(parsed_null.items.len(), 1);
    assert!(
        parsed_null.items[0].has_damaged_credentials,
        "category 005 with details.password: null must mark damaged (`F1140`)"
    );
    let r = commit_migration(&mut store, &parsed_null.items, &opts).report;
    assert_eq!((r.updated_count, r.failed_count), (0, 1));
    assert_eq!(store.items[0].password, "keep-this-password");

    // Explicit empty string `details.password: ""` stays healthy and deliberately clears password.
    let empty_pw = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"pw1","categoryUuid":"005",
        "overview":{"title":"VaultSecret"},
        "details":{"password":""}
    }]}]}]}"#;
    let parsed_empty = reg.parse_for_provider("onepassword", "empty.1pux", empty_pw.as_bytes()).unwrap();
    assert!(!parsed_empty.items[0].has_damaged_credentials);
    let r_clear = commit_migration(&mut store, &parsed_empty.items, &opts).report;
    assert_eq!((r_clear.updated_count, r_clear.failed_count), (1, 0));
    assert!(store.items[0].password.is_empty());

    // Ordinary Login (001) with `details.password: null` + valid `loginFields` password stays healthy.
    let login_null_top = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"l1","categoryUuid":"001",
        "overview":{"title":"WebSite","url":"https://web.example"},
        "details":{"password":null,"loginFields":[
            {"designation":"username","value":"alice"},
            {"designation":"password","value":"real-pw"}
        ]}
    }]}]}]}"#;
    let parsed_login = reg.parse_for_provider("onepassword", "login.1pux", login_null_top.as_bytes()).unwrap();
    assert!(!parsed_login.items[0].has_damaged_credentials);
    assert_eq!(parsed_login.items[0].password, "real-pw");
}

#[test]
fn onepux_password_category_missing_details_or_password_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"pw1","categoryUuid":"005",
        "overview":{"title":"VaultSecret"},
        "details":{"password":"keep-005-secret"}
    }]}]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "orig.1pux", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "keep-005-secret");

    // Category 005 with `details: {}` or completely missing `details` and no other primary password
    // MUST mark damaged and block overwrite (`F1144`).
    for (name, doc) in [
        (
            "empty_details",
            r#"{"accounts":[{"vaults":[{"items":[{
                "uuid":"pw1","categoryUuid":"005",
                "overview":{"title":"VaultSecret"},
                "details":{}
            }]}]}]}"#,
        ),
        (
            "missing_details",
            r#"{"accounts":[{"vaults":[{"items":[{
                "uuid":"pw1","categoryUuid":"005",
                "overview":{"title":"VaultSecret"}
            }]}]}]}"#,
        ),
        (
            "null_password_with_backup_field",
            r#"{"accounts":[{"vaults":[{"items":[{
                "uuid":"pw1","categoryUuid":"005",
                "overview":{"title":"VaultSecret"},
                "details":{
                    "password":null,
                    "loginFields":[{"name":"backup","fieldType":"P","value":"backup-only"}]
                }
            }]}]}]}"#,
        ),
    ] {
        let parsed = reg.parse_for_provider("onepassword", "missing.1pux", doc.as_bytes()).unwrap();
        assert_eq!(parsed.items.len(), 1, "{name}");
        assert!(
            parsed.items[0].has_damaged_credentials,
            "{name}: category 005 missing/null primary password must mark damaged (`F1144`)"
        );
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(store.items[0].password, "keep-005-secret", "{name}");
    }

    // Symmetric `op` CLI `category: "PASSWORD"` without any PASSWORD field marks damaged and blocks overwrite,
    // while explicit `purpose: "PASSWORD", value: ""` remains healthy.
    let cli_missing = r#"[{"id":"pw1","category":"PASSWORD","title":"VaultSecret","fields":[]}]"#;
    let parsed_cli_missing = reg.parse_for_provider("onepassword", "op.json", cli_missing.as_bytes()).unwrap();
    assert!(parsed_cli_missing.items[0].has_damaged_credentials);
    let r = commit_migration(&mut store, &parsed_cli_missing.items, &opts).report;
    assert_eq!((r.updated_count, r.failed_count), (0, 1));
    assert_eq!(store.items[0].password, "keep-005-secret");

    let cli_clear = r#"[{"id":"pw1","category":"PASSWORD","title":"VaultSecret","fields":[{"id":"password","type":"CONCEALED","purpose":"PASSWORD","value":""}]}]"#;
    let parsed_cli_clear = reg.parse_for_provider("onepassword", "op.json", cli_clear.as_bytes()).unwrap();
    assert!(!parsed_cli_clear.items[0].has_damaged_credentials);
    assert!(parsed_cli_clear.items[0].password.is_empty());
}

#[test]
fn onepux_password_category_explicit_empty_top_password_reserves_slot_and_flags_conflict() {
    let reg = crate::MigrationRegistry::default();

    // 1. Category 005 with explicit `details.password: ""` + un-designated `fieldType: "P"` backup:
    // MUST stay healthy, keep `password == ""`, and leave backup in extra fields (`F1145`).
    let doc_backup = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"pw2","categoryUuid":"005",
        "overview":{"title":"VaultSecret"},
        "details":{
            "password":"",
            "loginFields":[{"name":"backup","fieldType":"P","value":"backup-only"}]
        }
    }]}]}]}"#;
    let parsed_backup = reg.parse_for_provider("onepassword", "backup.1pux", doc_backup.as_bytes()).unwrap();
    assert!(!parsed_backup.items[0].has_damaged_credentials);
    assert!(
        parsed_backup.items[0].password.is_empty(),
        "category 005 explicit empty details.password must block fieldType:P promotion (`F1145`)"
    );
    assert!(parsed_backup.items[0]
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .any(|f| f.field_type == "password" && f.label == "backup" && f.value == "backup-only"));

    // 2. Category 005 with explicit `details.password: ""` + conflicting non-empty `designation: "password"`:
    // MUST mark damaged (`F1145`).
    let doc_conflict = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"pw3","categoryUuid":"005",
        "overview":{"title":"VaultSecret"},
        "details":{
            "password":"",
            "loginFields":[{"designation":"password","fieldType":"P","value":"conflicting-pw"}]
        }
    }]}]}]}"#;
    let parsed_conflict = reg.parse_for_provider("onepassword", "conflict.1pux", doc_conflict.as_bytes()).unwrap();
    assert!(
        parsed_conflict.items[0].has_damaged_credentials,
        "category 005 empty details.password + non-empty designation:password must mark damaged (`F1145`)"
    );

    // 3. Regression: ordinary Login (001) with empty placeholder `details.password: ""` +
    // valid `loginFields` `designation: "password"` MUST remain healthy (`F1145` compatibility).
    let doc_login = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"l1","categoryUuid":"001",
        "overview":{"title":"Site","url":"https://site.example"},
        "details":{
            "password":"",
            "loginFields":[
                {"designation":"username","value":"alice"},
                {"designation":"password","fieldType":"P","value":"real-pw"}
            ]
        }
    }]}]}]}"#;
    let parsed_login = reg.parse_for_provider("onepassword", "login.1pux", doc_login.as_bytes()).unwrap();
    assert!(!parsed_login.items[0].has_damaged_credentials);
    assert_eq!(parsed_login.items[0].password, "real-pw");
}

#[test]
fn onepux_password_category_backup_field_does_not_mask_missing_primary_password() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"pw1","categoryUuid":"005",
        "overview":{"title":"VaultSecret"},
        "details":{"password":"keep-005-secret"}
    }]}]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "orig.1pux", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "keep-005-secret");

    // Category 005 omitting `details.password` while carrying an undesignated `fieldType: "P"` backup
    // MUST still mark damaged and refuse overwrite (`F1146`).
    let backup_only = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"pw1","categoryUuid":"005",
        "overview":{"title":"VaultSecret"},
        "details":{"loginFields":[{"name":"backup","fieldType":"P","value":"backup-pw"}]}
    }]}]}]}"#;
    let parsed = reg.parse_for_provider("onepassword", "backup.1pux", backup_only.as_bytes()).unwrap();
    assert!(
        parsed.items[0].has_damaged_credentials,
        "category 005 missing primary password must not be masked by fallback fieldType:P (`F1146`)"
    );
    let r = commit_migration(&mut store, &parsed.items, &opts).report;
    assert_eq!((r.updated_count, r.failed_count), (0, 1));
    assert_eq!(store.items[0].password, "keep-005-secret");

    // Positive controls: explicit `designation: "password"` or explicit `details.password: ""` stays healthy.
    let designated = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"pw1","categoryUuid":"005",
        "overview":{"title":"VaultSecret"},
        "details":{"loginFields":[{"designation":"password","fieldType":"P","value":"designated-pw"}]}
    }]}]}]}"#;
    let parsed_des = reg.parse_for_provider("onepassword", "des.1pux", designated.as_bytes()).unwrap();
    assert!(!parsed_des.items[0].has_damaged_credentials);
    assert_eq!(parsed_des.items[0].password, "designated-pw");

    let clear = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"pw1","categoryUuid":"005",
        "overview":{"title":"VaultSecret"},
        "details":{"password":""}
    }]}]}]}"#;
    let parsed_clear = reg.parse_for_provider("onepassword", "clear.1pux", clear.as_bytes()).unwrap();
    assert!(!parsed_clear.items[0].has_damaged_credentials);
    assert!(parsed_clear.items[0].password.is_empty());
}

#[test]
fn cxf_missing_required_containers_and_payloads_block_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // Seed an existing anonymous Secure Note with body + password.
    let orig_note = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"n1","title":"Note",
        "credentials":[
            {"type":"note","content":"Keep secret body"},
            {"type":"custom-fields","id":"keyfold.meta.note","label":"Keyfold Secure Note","fields":[
                {"id":"password","fieldType":"concealed-string","label":"Password","value":"keep-note-pw"}
            ]}
        ]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "orig.cxf", orig_note.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].notes, "Keep secret body");
    assert_eq!(store.items[0].password, "keep-note-pw");

    // F1147 (missing/null credentials), F1148 (note missing/null content), F1149 (custom-fields missing/null fields)
    for (name, item_json) in [
        ("null_credentials_F1147", r#"{"id":"n2","title":"Note","tags":["work"],"credentials":null}"#),
        ("missing_credentials_F1147", r#"{"id":"n2","title":"Note","tags":["work"]}"#),
        ("note_missing_content_F1148", r#"{"id":"n2","title":"Note","credentials":[{"type":"note"}]}"#),
        ("note_null_content_F1148", r#"{"id":"n2","title":"Note","credentials":[{"type":"note","content":null}]}"#),
        ("meta_note_null_fields_F1149", r#"{"id":"n2","title":"Note","credentials":[{"type":"custom-fields","id":"keyfold.meta.note","fields":null}]}"#),
        ("meta_note_missing_fields_F1149", r#"{"id":"n2","title":"Note","credentials":[{"type":"custom-fields","id":"keyfold.meta.note"}]}"#),
    ] {
        let doc = format!(r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{item_json}]}}]}}"#);
        let parsed = reg.parse_for_provider("cxf", "bad.cxf", doc.as_bytes()).unwrap();
        if let Some(it) = parsed.items.first() {
            assert!(
                it.has_damaged_credentials,
                "{name}: damaged CXF item must set has_damaged_credentials"
            );
            let r = commit_migration(&mut store, &parsed.items, &opts).report;
            assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        }
        assert_eq!(store.items[0].notes, "Keep secret body", "{name}");
        assert_eq!(store.items[0].password, "keep-note-pw", "{name}");
    }

    // Positive controls: explicit empty containers/text remain healthy.
    for (name, item_json) in [
        ("empty_credentials_array", r#"{"id":"ok1","title":"Note","tags":["work"],"credentials":[]}"#),
        ("note_empty_string", r#"{"id":"ok2","title":"Note","credentials":[{"type":"note","content":""}]}"#),
        ("note_empty_wrapper", r#"{"id":"ok3","title":"Note","credentials":[{"type":"note","content":{"fieldType":"string","value":""}}]}"#),
        ("meta_note_empty_fields", r#"{"id":"ok4","title":"Note","credentials":[{"type":"custom-fields","id":"keyfold.meta.note","fields":[]}]}"#),
    ] {
        let doc = format!(r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{item_json}]}}]}}"#);
        let parsed = reg.parse_for_provider("cxf", "ok.cxf", doc.as_bytes()).unwrap();
        assert_eq!(parsed.items.len(), 1, "{name}");
        assert!(!parsed.items[0].has_damaged_credentials, "{name}: explicit empty must stay healthy");
    }

    // F1150: generated-password with no valid password declaration alongside placeholder basic-auth
    // MUST mark damaged and refuse overwriting an existing passworded nameless login.
    let mut login_store = MemoryStore::with_default_vault();
    let orig_login = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"l1","title":"Site","scope":{"urls":["https://site.example"]},
        "credentials":[{"type":"basic-auth","password":"keep-login-pw"}]
    }]}]}"#;
    commit_migration(&mut login_store, &reg.parse_for_provider("cxf", "l1.cxf", orig_login.as_bytes()).unwrap().items, &opts);
    assert_eq!(login_store.items[0].password, "keep-login-pw");

    for (name, gen_cred) in [
        ("missing_all_F1150", r#"{"type":"generated-password"}"#),
        ("null_value_F1150", r#"{"type":"generated-password","value":null}"#),
        ("empty_value_F1150", r#"{"type":"generated-password","value":""}"#),
    ] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"l2","title":"Site","scope":{{"urls":["https://site.example"]}},
                "credentials":[{{"type":"basic-auth"}},{gen_cred}]
            }}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "gen_bad.cxf", doc.as_bytes()).unwrap();
        assert_eq!(parsed.items.len(), 1, "{name}");
        assert!(parsed.items[0].has_damaged_credentials, "{name}: empty/missing generated-password must mark damaged (`F1150`)");
        let r = commit_migration(&mut login_store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(login_store.items[0].password, "keep-login-pw", "{name}");
    }

    // Positive control for F1150: valid fallback alias (`value: null, password: "updated-pw"`) stays healthy.
    let valid_alias = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"l3","title":"Site","scope":{"urls":["https://site.example"]},
        "credentials":[{"type":"basic-auth"},{"type":"generated-password","value":null,"password":"updated-pw"}]
    }]}]}"#;
    let parsed_valid = reg.parse_for_provider("cxf", "gen_ok.cxf", valid_alias.as_bytes()).unwrap();
    assert!(!parsed_valid.items[0].has_damaged_credentials);
    let r = commit_migration(&mut login_store, &parsed_valid.items, &opts).report;
    assert_eq!((r.updated_count, r.failed_count), (1, 0));
    assert_eq!(login_store.items[0].password, "updated-pw");
}

#[test]
fn cxf_malformed_account_sibling_credentials_and_items_still_detects_passkey_conflict() {
    let make_key = || {
        let pk = keyfold_crypto::create_passkey_credential("site.example", true).unwrap();
        crate::base64url_encode(pk.private_key_pkcs8.as_der())
    };
    let key_a = make_key();
    let key_b = make_key();
    let reg = crate::MigrationRegistry::default();

    for (name, bad_account) in [
        (
            "wrapped_account_with_null_credentials_and_items_F1151",
            format!(
                r#"[{{"credentials":null,"items":[{{"title":"Shadow","credentials":[{{"type":"passkey","rpId":"site.example","credentialId":"YQ","userHandle":"YQ","userName":"alice","key":"{key_b}"}}]}}]}}]"#
            ),
        ),
        (
            "account_with_null_items_and_sibling_credentials_F1151",
            format!(
                r#"{{"items":null,"credentials":[{{"type":"passkey","rpId":"site.example","credentialId":"YQ","userHandle":"YQ","userName":"alice","key":"{key_b}"}}]}}"#
            ),
        ),
    ] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[
                {bad_account},
                {{"id":"good","items":[{{"id":"i1","title":"Site","credentials":[
                    {{"type":"basic-auth","username":"alice","password":"pw"}},
                    {{"type":"passkey","rpId":"site.example","credentialId":"YQ","userHandle":"YQ","userName":"alice","key":"{key_a}"}}
                ]}}]}}
            ]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "conflict.cxf", doc.as_bytes()).unwrap();
        assert_eq!(parsed.items.len(), 1, "{name}");
        assert!(
            parsed.items[0].has_passkey_conflict,
            "{name}: malformed container must not mask sibling items/credentials passkey conflict (`F1151`)"
        );
        assert!(parsed.items[0].has_damaged_credentials, "{name}");
        let mut store = MemoryStore::with_default_vault();
        let r = commit_migration(&mut store, &parsed.items, &options("skip")).report;
        assert!(store.items.is_empty(), "{name}");
        assert!(r.errors.iter().any(|e| e.contains(ERR_PASSKEY_CONFLICT)), "{name}");
    }
}

#[test]
fn cxf_valid_items_account_with_sibling_credentials_detects_passkey_conflict() {
    let make_key = || {
        let pk = keyfold_crypto::create_passkey_credential("site.example", true).unwrap();
        crate::base64url_encode(pk.private_key_pkcs8.as_der())
    };
    let key_a = make_key();
    let key_b = make_key();
    let reg = crate::MigrationRegistry::default();

    let shadow_pk = format!(
        r#"{{"type":"passkey","rpId":"site.example","credentialId":"YQ","userHandle":"YQ","userName":"alice","key":"{key_b}"}}"#
    );
    let good_acc = format!(
        r#"{{"id":"good","items":[{{"id":"i1","title":"Site","credentials":[
            {{"type":"basic-auth","username":"alice","password":"pw"}},
            {{"type":"passkey","rpId":"site.example","credentialId":"YQ","userHandle":"YQ","userName":"alice","key":"{key_a}"}}
        ]}}]}}"#
    );

    for (name, doc) in [
        (
            "account_with_empty_items_and_sibling_credentials_F1154",
            format!(
                r#"{{"version":{{"major":1,"minor":0}},"accounts":[
                    {{"id":"bad","items":[],"credentials":[{shadow_pk}]}},
                    {good_acc}
                ]}}"#
            ),
        ),
        (
            "account_with_empty_items_and_nested_accounts_F1154",
            format!(
                r#"{{"version":{{"major":1,"minor":0}},"accounts":[
                    {{"id":"bad","items":[],"accounts":[{{"items":[{{"title":"S","credentials":[{shadow_pk}]}}]}}]}},
                    {good_acc}
                ]}}"#
            ),
        ),
    ] {
        let parsed = reg.parse_for_provider("cxf", "sibling.cxf", doc.as_bytes()).unwrap();
        assert_eq!(parsed.items.len(), 1, "{name}");
        assert!(
            parsed.items[0].has_passkey_conflict,
            "{name}: valid items:[] account must still inspect sibling credentials for passkey conflicts (`F1154`)"
        );
        let mut store = MemoryStore::with_default_vault();
        let r = commit_migration(&mut store, &parsed.items, &options("skip")).report;
        assert!(store.items.is_empty(), "{name}");
        assert!(r.errors.iter().any(|e| e.contains(ERR_PASSKEY_CONFLICT)), "{name}");
    }
}

#[test]
fn cxf_secure_note_whitespace_plain_username_does_not_block_protected_username() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let anon = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"n0","title":"Note",
        "credentials":[
            {"type":"note","content":"Keep anonymous body"},
            {"type":"custom-fields","id":"keyfold.meta.note","label":"Keyfold Secure Note","fields":[
                {"id":"password","fieldType":"concealed-string","label":"Password","value":"keep-anon-pw"}
            ]}
        ]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "anon.cxf", anon.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items.len(), 1);
    assert_eq!(store.items[0].password, "keep-anon-pw");

    // Plaintext whitespace-only username before a concealed username `"alice"` MUST NOT claim
    // `note_secret_username` or allow overwriting the anonymous note (`F1155`).
    let incoming = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"n1","title":"Note",
        "credentials":[
            {"type":"note","content":"Alice secret note"},
            {"type":"custom-fields","id":"keyfold.meta.note","label":"Keyfold Secure Note","fields":[
                {"id":"u0","fieldType":"string","label":"Username","value":"   "},
                {"id":"u1","fieldType":"concealed-string","label":"Username","value":"alice"}
            ]}
        ]
    }]}]}"#;
    let parsed = reg.parse_for_provider("cxf", "alice.cxf", incoming.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 1);
    assert!(parsed.items[0].username.is_empty());
    assert!(
        parsed.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.is_primary_username && f.value == "alice"),
        "protected username 'alice' must claim primary ownership over prior whitespace plain username (`F1155`)"
    );
    let r = commit_migration(&mut store, &parsed.items, &opts).report;
    assert_eq!((r.imported_count, r.updated_count, r.failed_count), (1, 0, 0));
    assert_eq!(store.items.len(), 2);
    let kept_anon = store
        .items
        .iter()
        .find(|i| i.password == "keep-anon-pw")
        .expect("original anonymous note must remain untouched");
    assert_eq!(kept_anon.notes, "Keep anonymous body");
    assert!(store.items.iter().any(|i| i.notes == "Alice secret note"));
}

#[test]
fn onepassword_whitespace_template_username_does_not_shadow_label_username() {
    let reg = crate::MigrationRegistry::default();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // CLI Server: label "Username" = "alice", followed by template `id: "username"` = "   " (`F1156`).
    let cli_doc = r#"[{"id":"s1","category":"SERVER","title":"Prod","fields":[
        {"id":"host","type":"STRING","label":"Host","value":"prod.example"},
        {"id":"port","type":"STRING","label":"Port","value":"22"},
        {"id":"custom_u","type":"STRING","label":"Username","value":"alice"},
        {"id":"username","type":"STRING","label":"Account","value":"   "},
        {"id":"password","type":"CONCEALED","label":"Password","value":"alice-pw"}
    ]}]"#;
    let parsed_cli = reg.parse_for_provider("onepassword", "op.json", cli_doc.as_bytes()).unwrap();
    assert_eq!(
        parsed_cli.items[0].username, "alice",
        "CLI whitespace template username must not shadow label Username (`F1156`)"
    );

    // 1PUX Server: same scenario (`F1156`).
    let pux_doc = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"s1","categoryUuid":"110",
        "overview":{"title":"Prod"},
        "details":{"sections":[{"title":"Connection","fields":[
            {"id":"hostname","title":"Host","value":{"string":"prod.example"}},
            {"id":"port","title":"Port","value":{"string":"22"}},
            {"id":"custom_u","title":"Username","value":{"string":"alice"}},
            {"id":"username","title":"Account","value":{"string":"   "}},
            {"id":"password","title":"Password","value":{"concealed":"alice-pw"}}
        ]}]}
    }]}]}]}"#;
    let parsed_pux = reg.parse_for_provider("onepassword", "srv.1pux", pux_doc.as_bytes()).unwrap();
    assert_eq!(
        parsed_pux.items[0].username, "alice",
        "1PUX whitespace template username must not shadow label Username (`F1156`)"
    );

    // Ensure neither overwrites an existing anonymous server record at the same host/port/title.
    let mut store = MemoryStore::with_default_vault();
    let anon_cli = r#"[{"id":"s0","category":"SERVER","title":"Prod","fields":[
        {"id":"host","type":"STRING","label":"Host","value":"prod.example"},
        {"id":"port","type":"STRING","label":"Port","value":"22"},
        {"id":"password","type":"CONCEALED","label":"Password","value":"keep-anon-srv-pw"}
    ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "anon.json", anon_cli.as_bytes()).unwrap().items, &opts);
    let r = commit_migration(&mut store, &parsed_cli.items, &opts).report;
    assert_eq!((r.imported_count, r.updated_count, r.failed_count), (1, 0, 0));
    assert_eq!(store.items.len(), 2);
    assert!(store.items.iter().any(|i| i.username.is_empty() && i.password == "keep-anon-srv-pw"));
    assert!(store.items.iter().any(|i| i.username == "alice" && i.password == "alice-pw"));
}

#[test]
fn onepux_missing_details_and_op_cli_missing_fields_block_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // F1157: 1PUX Login (001) missing `details` or with `details: null` must mark damaged & refuse overwrite.
    let mut login_store = MemoryStore::with_default_vault();
    let orig_login = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"l1","categoryUuid":"001",
        "overview":{"title":"Site","url":"https://site.example"},
        "details":{"loginFields":[{"designation":"password","fieldType":"P","value":"keep-login-pw"}]}
    }]}]}]}"#;
    commit_migration(&mut login_store, &reg.parse_for_provider("onepassword", "orig.1pux", orig_login.as_bytes()).unwrap().items, &opts);
    assert_eq!(login_store.items[0].password, "keep-login-pw");

    for (name, doc) in [
        (
            "1pux_missing_details_F1157",
            r#"{"accounts":[{"vaults":[{"items":[{
                "uuid":"l1","categoryUuid":"001",
                "overview":{"title":"Site","url":"https://site.example"}
            }]}]}]}"#,
        ),
        (
            "1pux_null_details_F1157",
            r#"{"accounts":[{"vaults":[{"items":[{
                "uuid":"l1","categoryUuid":"001",
                "overview":{"title":"Site","url":"https://site.example"},
                "details":null
            }]}]}]}"#,
        ),
    ] {
        let parsed = reg.parse_for_provider("onepassword", "bad.1pux", doc.as_bytes()).unwrap();
        assert_eq!(parsed.items.len(), 1, "{name}");
        assert!(
            parsed.items[0].has_damaged_credentials,
            "{name}: missing/null details must mark damaged (`F1157`)"
        );
        let r = commit_migration(&mut login_store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(login_store.items[0].password, "keep-login-pw", "{name}");
    }

    // Positive control for F1157: explicit `"details": {}` on a 001 Login stays healthy.
    let empty_details = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"l1","categoryUuid":"001",
        "overview":{"title":"Site","url":"https://site.example"},
        "details":{}
    }]}]}]}"#;
    let parsed_empty_details = reg.parse_for_provider("onepassword", "ok.1pux", empty_details.as_bytes()).unwrap();
    assert!(!parsed_empty_details.items[0].has_damaged_credentials);

    // F1158: `op item list --format=json`-style summary missing `fields` (or `fields: null`)
    // must mark damaged and refuse overwriting a complete Secure Note.
    let mut note_store = MemoryStore::with_default_vault();
    let orig_note = r#"[{"id":"n1","category":"SECURE_NOTE","title":"Secret Note","fields":[
        {"id":"notesPlain","purpose":"NOTES","type":"STRING","value":"Keep full note body"},
        {"id":"password","purpose":"PASSWORD","type":"CONCEALED","value":"keep-note-pw"}
    ]}]"#;
    commit_migration(&mut note_store, &reg.parse_for_provider("onepassword", "orig.json", orig_note.as_bytes()).unwrap().items, &opts);
    assert_eq!(note_store.items[0].notes, "Keep full note body");
    assert_eq!(note_store.items[0].password, "keep-note-pw");

    for (name, doc) in [
        (
            "op_summary_missing_fields_F1158",
            r#"[{"id":"n1","category":"SECURE_NOTE","title":"Secret Note"}]"#,
        ),
        (
            "op_summary_null_fields_F1158",
            r#"[{"id":"n1","category":"SECURE_NOTE","title":"Secret Note","fields":null}]"#,
        ),
    ] {
        let parsed = reg.parse_for_provider("onepassword", "summary.json", doc.as_bytes()).unwrap();
        assert_eq!(parsed.items.len(), 1, "{name}");
        assert!(
            parsed.items[0].has_damaged_credentials,
            "{name}: missing/null op fields container must mark damaged (`F1158`)"
        );
        let r = commit_migration(&mut note_store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(note_store.items[0].notes, "Keep full note body", "{name}");
        assert_eq!(note_store.items[0].password, "keep-note-pw", "{name}");
    }

    // Positive control for F1158: explicit `"fields": []` on a SECURE_NOTE remains healthy.
    let empty_fields = r#"[{"id":"n1","category":"SECURE_NOTE","title":"Secret Note","fields":[]}]"#;
    let parsed_empty_fields = reg.parse_for_provider("onepassword", "ok.json", empty_fields.as_bytes()).unwrap();
    assert!(!parsed_empty_fields.items[0].has_damaged_credentials);
}

#[test]
fn cxf_empty_ssh_key_credential_marks_damaged_and_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"s1","title":"Prod",
        "credentials":[
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"id":"host","fieldType":"string","label":"Host","value":"srv.example"},
                {"id":"port","fieldType":"string","label":"Port","value":"22"}
            ]},
            {"type":"ssh-key","privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nkeep-key","publicKey":"ssh-ed25519 AAAA"}
        ]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "orig.cxf", orig.as_bytes()).unwrap().items, &opts);
    assert!(store.items[0].dev_meta.ssh_private_key.contains("keep-key"));

    for (name, ssh_cred) in [
        ("empty_ssh_key_F1159", r#"{"type":"ssh-key"}"#),
        ("null_private_key_only_F1159", r#"{"type":"ssh-key","privateKey":null}"#),
    ] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"s2","title":"Prod",
                "credentials":[
                    {{"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                        {{"id":"host","fieldType":"string","label":"Host","value":"srv.example"}},
                        {{"id":"port","fieldType":"string","label":"Port","value":"22"}}
                    ]}},
                    {ssh_cred}
                ]
            }}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "bad.cxf", doc.as_bytes()).unwrap();
        assert_eq!(parsed.items.len(), 1, "{name}");
        assert!(parsed.items[0].has_damaged_credentials, "{name}: empty ssh-key must mark damaged (`F1159`)");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert!(store.items[0].dev_meta.ssh_private_key.contains("keep-key"), "{name}");
    }

    // Positive control: public-key-only ssh-key remains healthy.
    let pub_only = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"s3","title":"Prod",
        "credentials":[
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"id":"host","fieldType":"string","label":"Host","value":"srv.example"},
                {"id":"port","fieldType":"string","label":"Port","value":"22"}
            ]},
            {"type":"ssh-key","publicKey":"ssh-ed25519 AAAA"}
        ]
    }]}]}"#;
    let parsed_pub = reg.parse_for_provider("cxf", "pub.cxf", pub_only.as_bytes()).unwrap();
    assert!(!parsed_pub.items[0].has_damaged_credentials);
}

#[test]
fn op_cli_missing_otp_value_and_non_bool_primary_url_block_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // F1160: op CLI OTP field with missing/null `value` must mark damaged & refuse overwrite.
    let mut srv_store = MemoryStore::with_default_vault();
    let orig_srv = r#"[{"id":"s1","category":"SERVER","title":"Prod","fields":[
        {"id":"host","type":"STRING","label":"Host","value":"srv.example"},
        {"id":"port","type":"STRING","label":"Port","value":"22"},
        {"id":"otp1","type":"OTP","label":"2FA","value":"JBSWY3DPEHPK3PXP"}
    ]}]"#;
    commit_migration(&mut srv_store, &reg.parse_for_provider("onepassword", "orig.json", orig_srv.as_bytes()).unwrap().items, &opts);
    assert!(srv_store.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == ExtraFieldType::Otp));

    for (name, otp_field) in [
        ("cli_otp_missing_value_F1160", r#"{"id":"otp1","type":"OTP","label":"2FA"}"#),
        ("cli_otp_null_value_F1160", r#"{"id":"otp1","type":"OTP","label":"2FA","value":null}"#),
    ] {
        let doc = format!(
            r#"[{{"id":"s1","category":"SERVER","title":"Prod","fields":[
                {{"id":"host","type":"STRING","label":"Host","value":"srv.example"}},
                {{"id":"port","type":"STRING","label":"Port","value":"22"}},
                {otp_field}
            ]}}]"#
        );
        let parsed = reg.parse_for_provider("onepassword", "bad.json", doc.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "{name}: missing/null OTP value must mark damaged (`F1160`)");
        let r = commit_migration(&mut srv_store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert!(srv_store.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == ExtraFieldType::Otp), "{name}");
    }

    // Positive control for F1160: explicit empty string `value: ""` stays healthy.
    let empty_otp = r#"[{"id":"s1","category":"SERVER","title":"Prod","fields":[
        {"id":"host","type":"STRING","label":"Host","value":"srv.example"},
        {"id":"port","type":"STRING","label":"Port","value":"22"},
        {"id":"otp1","type":"OTP","label":"2FA","value":""}
    ]}]"#;
    assert!(!reg.parse_for_provider("onepassword", "ok.json", empty_otp.as_bytes()).unwrap().items[0].has_damaged_credentials);

    // F1161: op CLI `urls` with non-boolean `primary: "true"` must mark damaged and refuse overwriting first.example.
    let mut login_store = MemoryStore::with_default_vault();
    let orig_login = r#"[{"id":"l1","category":"LOGIN","title":"App",
        "urls":[{"primary":true,"href":"https://first.example"}],
        "fields":[{"purpose":"USERNAME","value":"alice"},{"purpose":"PASSWORD","value":"keep-first-pw"}]
    }]"#;
    commit_migration(&mut login_store, &reg.parse_for_provider("onepassword", "l1.json", orig_login.as_bytes()).unwrap().items, &opts);
    assert_eq!(login_store.items[0].password, "keep-first-pw");

    let bad_primary = r#"[{"id":"l2","category":"LOGIN","title":"App",
        "urls":[
            {"primary":false,"href":"https://first.example"},
            {"primary":"true","href":"https://second.example"}
        ],
        "fields":[{"purpose":"USERNAME","value":"alice"},{"purpose":"PASSWORD","value":"wrong-target-pw"}]
    }]"#;
    let parsed_bad_primary = reg.parse_for_provider("onepassword", "bad_primary.json", bad_primary.as_bytes()).unwrap();
    assert!(
        parsed_bad_primary.items[0].has_damaged_credentials,
        "non-boolean primary URL flag must mark damaged (`F1161`)"
    );
    let r = commit_migration(&mut login_store, &parsed_bad_primary.items, &opts).report;
    assert_eq!((r.updated_count, r.failed_count), (0, 1));
    assert_eq!(login_store.items[0].password, "keep-first-pw");

    // Positive control for F1161: boolean `primary: true` on second URL picks second.example cleanly.
    let good_primary = bad_primary.replace(r#""primary":"true""#, r#""primary":true"#);
    let parsed_good_primary = reg.parse_for_provider("onepassword", "good_primary.json", good_primary.as_bytes()).unwrap();
    assert!(!parsed_good_primary.items[0].has_damaged_credentials);
    assert_eq!(parsed_good_primary.items[0].domains.first().map(String::as_str), Some("second.example"));
}

#[test]
fn op_cli_notes_purpose_secret_conflict_and_1pux_address_and_multi_union_preserve_secrets() {
    let reg = crate::MigrationRegistry::default();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // F1162: CLI `id: "password"` + `purpose: "NOTES"` + `type: "CONCEALED"` must NOT leak into
    // plaintext notes, must preserve secret as protected field, and must mark damaged.
    let cli_notes_conflict = r#"[{"id":"s1","category":"SERVER","title":"Prod","fields":[
        {"id":"host","type":"STRING","label":"Host","value":"srv.example"},
        {"id":"port","type":"STRING","label":"Port","value":"22"},
        {"id":"password","purpose":"NOTES","type":"CONCEALED","label":"Password","value":"top-secret-pw"}
    ]}]"#;
    let parsed_notes = reg.parse_for_provider("onepassword", "op.json", cli_notes_conflict.as_bytes()).unwrap();
    let it_notes = &parsed_notes.items[0];
    assert!(it_notes.has_damaged_credentials, "conflicting password/NOTES must mark damaged (`F1162`)");
    assert!(it_notes.notes.is_empty(), "concealed password with purpose NOTES must not land in plaintext notes (`F1162`)");
    assert!(
        it_notes.sections.iter().flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value == "top-secret-pw"),
        "recoverable secret must be preserved as protected field (`F1162`)"
    );

    // F1163: 1PUX `id: "password"` / `id: "private_key"` with `value.address` must keep all readable
    // address parts protected (`field_type == "password"`) with ZERO plaintext `address` fields.
    for slot_id in ["password", "private_key"] {
        let pux_addr = format!(
            r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"s1","categoryUuid":"110",
                "overview":{{"title":"Prod","url":"https://srv.example"}},
                "details":{{"sections":[{{"fields":[
                    {{"id":"{slot_id}","title":"Secret","value":{{"address":{{"street":"SecretSt","city":"SecretCity","zip":"99999"}}}}}}
                ]}}]}}}}]}}]}}]}}"#
        );
        let parsed_addr = reg.parse_for_provider("onepassword", "addr.1pux", pux_addr.as_bytes()).unwrap();
        let it_addr = &parsed_addr.items[0];
        assert!(it_addr.has_damaged_credentials, "{slot_id}");
        let all_fields: Vec<_> = it_addr.sections.iter().flat_map(|s| &s.fields).collect();
        assert!(
            !all_fields.iter().any(|f| f.field_type == "address"),
            "{slot_id}: secret slot address conflict must NOT emit plaintext address field (`F1163`): {all_fields:?}"
        );
        for part in ["SecretSt", "SecretCity", "99999"] {
            assert!(
                all_fields.iter().any(|f| f.field_type == "password" && f.value == part),
                "{slot_id}: address component {part} must be preserved as protected password field (`F1163`): {all_fields:?}"
            );
        }
    }

    // F1164: 1PUX multi-variant union `{"totp":"","concealed":"recoverable-secret"}` and
    // `{"concealed":"","string":"second-candidate"}` must mark damaged AND preserve the
    // recoverable password candidate for skip/keep_both imports.
    for (name, field_json, expected_secret) in [
        (
            "totp_and_concealed_F1164",
            r#"{"id":"password","title":"Password","value":{"totp":"","concealed":"recoverable-secret"}}"#,
            "recoverable-secret",
        ),
        (
            "empty_concealed_and_string_F1164",
            r#"{"id":"password","title":"Password","value":{"concealed":"","string":"second-candidate"}}"#,
            "second-candidate",
        ),
    ] {
        let pux_union = format!(
            r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"s1","categoryUuid":"110",
                "overview":{{"title":"Prod","url":"https://srv.example"}},
                "details":{{"sections":[{{"fields":[{field_json}]}}]}}}}]}}]}}]}}"#
        );
        let parsed_u = reg.parse_for_provider("onepassword", "union.1pux", pux_union.as_bytes()).unwrap();
        let it_u = &parsed_u.items[0];
        assert!(it_u.has_damaged_credentials, "{name}");
        let has_secret = it_u.password == expected_secret
            || it_u.sections.iter().flat_map(|s| &s.fields)
                .any(|f| f.field_type == "password" && f.value == expected_secret);
        assert!(
            has_secret,
            "{name}: recoverable secret `{expected_secret}` must be preserved in multi-variant 1PUX union (`F1164`): {:?}",
            it_u.sections
        );
        // Under keep_both, the preserved secret lands in the vault cleanly.
        let mut add_store = MemoryStore::with_default_vault();
        let r = commit_migration(&mut add_store, &parsed_u.items, &options("keep_both")).report;
        assert_eq!(r.imported_count, 1, "{name}");
        assert!(
            add_store.items[0].password == expected_secret
                || add_store.items[0].sections.iter().flat_map(|s| &s.fields)
                    .any(|f| f.field_type == ExtraFieldType::Password && f.value == expected_secret),
            "{name}"
        );
    }
    let _ = opts;
}

#[test]
fn onepassword_first_single_otp_preserves_custom_label() {
    let reg = crate::MigrationRegistry::default();

    // 1PUX: first and only OTP has custom label "生产管理员" (`F1165`).
    let pux = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"o1","categoryUuid":"001",
        "overview":{"title":"Admin","url":"https://admin.example"},
        "details":{
            "loginFields":[
                {"designation":"username","value":"ops"},
                {"designation":"password","value":"pw"}
            ],
            "sections":[{"title":"2FA","fields":[
                {"id":"otp1","title":"生产管理员","value":{"totp":"JBSWY3DPEHPK3PXP"}}
            ]}]
        }
    }]}]}]}"#;
    let p_pux = reg.parse_for_provider("onepassword", "otp.1pux", pux.as_bytes()).unwrap();
    let pux_fields: Vec<_> = p_pux.items[0].sections.iter().flat_map(|s| &s.fields).collect();
    assert!(
        pux_fields.iter().any(|f| (f.field_type == "otp" && f.label == "生产管理员")
            || (f.label == "OTP Label" && f.value == "生产管理员")),
        "1PUX first single OTP must preserve custom label `生产管理员` (`F1165`): {pux_fields:?}"
    );

    // op CLI: first and only OTP has custom label "生产管理员" (`F1165`).
    let cli = r#"[{"id":"o1","category":"LOGIN","title":"Admin",
        "urls":[{"primary":true,"href":"https://admin.example"}],
        "fields":[
            {"purpose":"USERNAME","value":"ops"},
            {"purpose":"PASSWORD","value":"pw"},
            {"id":"otp1","type":"OTP","label":"生产管理员","value":"JBSWY3DPEHPK3PXP"}
        ]
    }]"#;
    let p_cli = reg.parse_for_provider("onepassword", "op.json", cli.as_bytes()).unwrap();
    let cli_fields: Vec<_> = p_cli.items[0].sections.iter().flat_map(|s| &s.fields).collect();
    assert!(
        cli_fields.iter().any(|f| (f.field_type == "otp" && f.label == "生产管理员")
            || (f.label == "OTP Label" && f.value == "生产管理员")),
        "op CLI first single OTP must preserve custom label `生产管理员` (`F1165`): {cli_fields:?}"
    );

    // Default label "one-time password" keeps standard "TOTP" label with no extra "OTP Label".
    let cli_default = cli.replace("生产管理员", "one-time password");
    let p_def = reg.parse_for_provider("onepassword", "op_def.json", cli_default.as_bytes()).unwrap();
    let def_fields: Vec<_> = p_def.items[0].sections.iter().flat_map(|s| &s.fields).collect();
    assert!(def_fields.iter().any(|f| f.field_type == "otp" && f.label == "TOTP"));
    assert!(!def_fields.iter().any(|f| f.label == "OTP Label"));
}

#[test]
fn cxf_ssh_key_non_string_or_blank_public_key_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"s1","title":"Prod",
        "credentials":[
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"id":"host","fieldType":"string","label":"Host","value":"srv.example"},
                {"id":"port","fieldType":"string","label":"Port","value":"22"}
            ]},
            {"type":"ssh-key","privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nkeep-key","publicKey":"ssh-ed25519 AAAA"}
        ]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "orig.cxf", orig.as_bytes()).unwrap().items, &opts);
    assert!(store.items[0].dev_meta.ssh_private_key.contains("keep-key"));

    for (name, ssh_cred) in [
        ("bool_public_key_F1167", r#"{"type":"ssh-key","publicKey":false}"#),
        ("int_public_key_F1167", r#"{"type":"ssh-key","publicKey":42}"#),
        ("blank_public_key_F1167", r#"{"type":"ssh-key","publicKey":"   "}"#),
        ("wrapped_bool_public_key_F1167", r#"{"type":"ssh-key","publicKey":{"value":false}}"#),
    ] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"s2","title":"Prod",
                "credentials":[
                    {{"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                        {{"id":"host","fieldType":"string","label":"Host","value":"srv.example"}},
                        {{"id":"port","fieldType":"string","label":"Port","value":"22"}}
                    ]}},
                    {ssh_cred}
                ]
            }}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "bad.cxf", doc.as_bytes()).unwrap();
        assert_eq!(parsed.items.len(), 1, "{name}");
        assert!(parsed.items[0].has_damaged_credentials, "{name}: invalid publicKey must mark damaged (`F1167`)");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert!(store.items[0].dev_meta.ssh_private_key.contains("keep-key"), "{name}");
    }
}

#[test]
fn cxf_custom_totp_field_missing_or_null_value_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"s1","title":"Prod",
        "credentials":[
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"id":"host","fieldType":"string","label":"Host","value":"srv.example"},
                {"id":"port","fieldType":"string","label":"Port","value":"22"}
            ]},
            {"type":"totp","secret":"JBSWY3DPEHPK3PXP"}
        ]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "orig.cxf", orig.as_bytes()).unwrap().items, &opts);
    assert!(store.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == ExtraFieldType::Otp));

    for (name, field_json) in [
        ("missing_value_totp_F1168", r#"{"label":"2FA","fieldType":"totp"}"#),
        ("null_value_totp_F1168", r#"{"label":"2FA","fieldType":"totp","value":null}"#),
    ] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"s2","title":"Prod",
                "credentials":[
                    {{"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                        {{"id":"host","fieldType":"string","label":"Host","value":"srv.example"}},
                        {{"id":"port","fieldType":"string","label":"Port","value":"22"}}
                    ]}},
                    {{"type":"custom-fields","label":"2FA","fields":[{field_json}]}}
                ]
            }}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "bad.cxf", doc.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "{name}: missing/null custom TOTP must mark damaged (`F1168`)");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert!(store.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == ExtraFieldType::Otp), "{name}");
    }

    // Positive controls: explicit empty string TOTP & optional null string placeholder stay healthy.
    for (name, field_json) in [
        ("explicit_empty_totp", r#"{"label":"2FA","fieldType":"totp","value":""}"#),
        ("optional_null_string", r#"{"label":"Memo","fieldType":"string","value":null}"#),
    ] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"s3","title":"Prod",
                "credentials":[
                    {{"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                        {{"id":"host","fieldType":"string","label":"Host","value":"srv.example"}},
                        {{"id":"port","fieldType":"string","label":"Port","value":"22"}}
                    ]}},
                    {{"type":"custom-fields","label":"Extra","fields":[{field_json}]}}
                ]
            }}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "ok.cxf", doc.as_bytes()).unwrap();
        assert!(!parsed.items[0].has_damaged_credentials, "{name}");
    }
}

#[test]
fn onepux_multi_union_label_expansion_is_bounded() {
    let reg = crate::MigrationRegistry::default();
    let long_title = "L".repeat(16_384);
    let mut members = String::from(r#""totp":"""#);
    for i in 0..200 {
        members.push_str(&format!(r#","k{i}":"v{i}""#));
    }
    let doc = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{{"uuid":"u1","categoryUuid":"110",
            "overview":{{"title":"Prod","url":"https://srv.example"}},
            "details":{{"sections":[{{"fields":[{{"id":"password","title":"{long_title}","value":{{{members}}}}}]}}]}}}}]}}]}}]}}"#
    );
    let parsed = reg.parse_for_provider("onepassword", "expand.1pux", doc.as_bytes()).unwrap();
    let it = &parsed.items[0];
    assert!(it.has_damaged_credentials);
    let all_fields: Vec<_> = it.sections.iter().flat_map(|s| &s.fields).collect();
    let total_label_bytes: usize = all_fields.iter().map(|f| f.label.len()).sum();
    assert!(
        total_label_bytes < 64_000,
        "1PUX multi-union derived labels must NOT multiply full field title (`F1169`): got {total_label_bytes} bytes"
    );
    assert!(all_fields.iter().any(|f| f.value == "v0" && f.field_type == "password"));
    assert!(all_fields.iter().any(|f| f.value == "v199" && f.field_type == "password"));
    assert!(all_fields.iter().any(|f| f.value == long_title));
}

#[test]
fn non_server_attached_ssh_key_survives_1password_import_and_cxf_roundtrip() {
    let reg = crate::MigrationRegistry::default();
    let ssh_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nNON-SERVER-SSH-KEY-1170\n-----END OPENSSH PRIVATE KEY-----";
    let ssh_pem_json = ssh_pem.replace('\n', "\\n");
    let ssh_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINONSERVER";

    // 1. 1PUX Secure Note & API Credential carrying `value.sshKey` survive import -> CXF export -> re-import (`F1170`).
    let pux_doc = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[
            {{"uuid":"n1","categoryUuid":"003","overview":{{"title":"Deploy Note"}},
              "details":{{"notesPlain":"Runbook","sections":[{{"title":"Keys","fields":[
                {{"id":"k1","title":"Deploy Key","value":{{"sshKey":{{"privateKey":"{ssh_pem_json}","metadata":{{"publicKey":"{ssh_pub}"}}}}}}}}
              ]}}]}}}},
            {{"uuid":"a1","categoryUuid":"112","overview":{{"title":"Cloud API"}},
              "details":{{"sections":[{{"title":"Auth","fields":[
                {{"id":"credential","title":"Credential","value":{{"concealed":"sk-live-1170"}}}},
                {{"id":"k2","title":"Signing SSH Key","value":{{"sshKey":{{"privateKey":"{ssh_pem_json}","metadata":{{"publicKey":"{ssh_pub}"}}}}}}}}
              ]}}]}}}}
        ]}}]}}]}}"#
    );
    let parsed_pux = reg.parse_for_provider("onepassword", "ssh_non_srv.1pux", pux_doc.as_bytes()).unwrap();
    assert_eq!(parsed_pux.items.len(), 2);

    // 2. Also include pre-existing stored Secure Note & API Credential whose SSH key lives ONLY in `dev_meta`.
    let mut stored_items = parsed_pux.items.clone();
    let dev_meta_with_ssh = || {
        let mut dm = crate::MigratedDevMeta::default();
        dm.ssh_private_key = ssh_pem.into();
        dm.ssh_public_key = ssh_pub.into();
        dm
    };
    stored_items.push(crate::MigratedVaultItem {
        source_id: "legacy-note".into(),
        source_vault: "Personal".into(),
        source_category: "Secure Note".into(),
        item_kind: "secureNote".into(),
        title: "Legacy Note With DevMeta SSH".into(),
        domains: Vec::new(),
        username: String::new(),
        password: String::new(),
        totp_secret: String::new(),
        notes: "Legacy body".into(),
        is_favorite: false,
        dev_meta: dev_meta_with_ssh(),
        sections: Vec::new(),
        passkeys: Vec::new(),
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    });
    stored_items.push(crate::MigratedVaultItem {
        source_id: "legacy-api".into(),
        source_vault: "Personal".into(),
        source_category: "API Credential".into(),
        item_kind: "apiCredential".into(),
        title: "Legacy API With DevMeta SSH".into(),
        domains: Vec::new(),
        username: "ak-1170".into(),
        password: "sk-1170".into(),
        totp_secret: String::new(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: dev_meta_with_ssh(),
        sections: Vec::new(),
        passkeys: Vec::new(),
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    });

    let exported = crate::providers::cxf::export_items_to_cxf_json("Keyfold", &stored_items, 1_700_000_000);
    let reimported = reg.parse_for_provider("cxf", "roundtrip.cxf", exported.as_bytes()).unwrap();
    assert_eq!(reimported.items.len(), 4);
    for (expected_title, expected_kind) in [
        ("Deploy Note", "secureNote"),
        ("Cloud API", "apiCredential"),
        ("Legacy Note With DevMeta SSH", "secureNote"),
        ("Legacy API With DevMeta SSH", "apiCredential"),
    ] {
        let it = reimported.items.iter().find(|i| i.title == expected_title).unwrap();
        assert_eq!(it.item_kind, expected_kind, "{expected_title}");
        let has_priv = it.dev_meta.ssh_private_key == ssh_pem
            || it.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == ssh_pem);
        assert!(has_priv, "{expected_title}: SSH private key must survive roundtrip (`F1170`)");
    }
}

#[test]
fn cxf_extra_member_editable_malformed_metadata_marks_damaged_and_preserves_value() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"l1","title":"Site","scope":{"urls":["https://site.example"]},
        "credentials":[{"type":"basic-auth","username":"alice","password":"keep-pw"}]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "orig.cxf", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "keep-pw");

    for (name, extra_obj) in [
        ("bad_field_type_F1171", r#"{"value":"backup-code","fieldType":[],"label":"Recovery"}"#),
        ("bad_label_F1171", r#"{"value":"backup-code","fieldType":"string","label":["bad"]}"#),
        ("bad_id_F1171", r#"{"value":"backup-code","id":42,"label":"Recovery"}"#),
    ] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"l2","title":"Site","scope":{{"urls":["https://site.example"]}},
                "credentials":[{{"type":"basic-auth","username":"alice","password":"new-pw","recovery":{extra_obj}}}]
            }}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "extra.cxf", doc.as_bytes()).unwrap();
        let it = &parsed.items[0];
        assert!(it.has_damaged_credentials, "{name}: malformed metadata on extra editable member must mark damaged (`F1171`)");
        assert!(
            it.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "backup-code"),
            "{name}: readable value must still be preserved as protected field (`F1171`)"
        );
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(store.items[0].password, "keep-pw", "{name}");
    }
}

#[test]
fn cxf_metadata_only_ssh_key_blocks_overwrite_while_public_key_only_stays_healthy() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let server_meta = r#"{"type":"custom-fields","id":"a2V5Zm9sZC5tZXRhLnNlcnZlcg","label":"Keyfold Server","fields":[{"label":"host","fieldType":"string","value":"10.0.0.1"},{"label":"port","fieldType":"string","value":"22"}]}"#;
    let orig = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
            "id":"s1","title":"Prod Bastion","credentials":[
                {server_meta},
                {{"type":"ssh-key","privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nkeep-key","publicKey":"ssh-ed25519 AAAA_KEEP"}}
            ]
        }}]}}]}}"#
    );
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "orig.cxf", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].dev_meta.ssh_private_key, "-----BEGIN OPENSSH PRIVATE KEY-----\nkeep-key");

    for (name, cred_json) in [
        ("null_private_key_with_comment_F1172", r#"{"type":"ssh-key","privateKey":null,"keyComment":"prod"}"#),
        ("fingerprint_only_F1172", r#"{"type":"ssh-key","keyFingerprint":"SHA256:abcdef"}"#),
        ("dates_and_source_only_F1172", r#"{"type":"ssh-key","creationDate":"2026-01-01","expiryDate":"2027-01-01","keyGenerationSource":"ssh-keygen"}"#),
    ] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"s2","title":"Prod Bastion","credentials":[{server_meta},{cred_json}]
            }}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "meta_only.cxf", doc.as_bytes()).unwrap();
        assert_eq!(parsed.items.len(), 1, "{name}");
        assert!(parsed.items[0].has_damaged_credentials, "{name}: metadata-only ssh-key must mark damaged (`F1172`)");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(store.items[0].dev_meta.ssh_private_key, "-----BEGIN OPENSSH PRIVATE KEY-----\nkeep-key", "{name}");
    }

    // Positive controls: plain or concealed public-key-only ssh-key remains healthy.
    for (name, cred_json) in [
        ("plain_pub_only", r#"{"type":"ssh-key","privateKey":null,"publicKey":"ssh-ed25519 AAAA_OK","keyComment":"prod"}"#),
        ("protected_pub_only", r#"{"type":"ssh-key","privateKey":null,"publicKey":{"fieldType":"concealed-string","value":"ssh-ed25519 AAAA_PROT"}}"#),
    ] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"s3","title":"Pub Only","credentials":[{server_meta},{cred_json}]
            }}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "pub_only.cxf", doc.as_bytes()).unwrap();
        assert!(!parsed.items[0].has_damaged_credentials, "{name}: public-key-only ssh-key must remain healthy (`F1172`)");
    }
}

#[test]
fn onepassword_1pux_multiple_ssh_keys_preserve_private_public_pairing() {
    let reg = crate::MigrationRegistry::default();
    let priv_a = "-----BEGIN OPENSSH PRIVATE KEY-----\nKEY-A-1173\n-----END OPENSSH PRIVATE KEY-----";
    let priv_b = "-----BEGIN OPENSSH PRIVATE KEY-----\nKEY-B-1173\n-----END OPENSSH PRIVATE KEY-----";
    let pub_b = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKEYB1173";
    let priv_a_json = priv_a.replace('\n', "\\n");
    let priv_b_json = priv_b.replace('\n', "\\n");

    let doc = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{{
            "uuid":"srv1","categoryUuid":"110","overview":{{"title":"Dual SSH Server"}},
            "details":{{"sections":[{{"title":"Keys","fields":[
                {{"id":"host","title":"Hostname","value":{{"string":"10.0.0.10"}}}},
                {{"id":"k1","title":"Key A","value":{{"sshKey":{{"privateKey":"{priv_a_json}"}}}}}},
                {{"id":"k2","title":"Key B","value":{{"sshKey":{{"privateKey":"{priv_b_json}","metadata":{{"publicKey":"{pub_b}"}}}}}}}}
            ]}}]}}
        }}]}}]}}]}}"#
    );
    let parsed = reg.parse_for_provider("onepassword", "dual_ssh.1pux", doc.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 1);
    let item = &parsed.items[0];
    assert_eq!(item.dev_meta.ssh_private_key, priv_a);
    assert!(
        item.dev_meta.ssh_public_key.is_empty(),
        "secondary sshKey's publicKey must NOT pair with primary privateKey A (`F1173`), got: {:?}",
        item.dev_meta.ssh_public_key
    );
    let fields: Vec<_> = item.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(fields.iter().any(|f| f.field_type == "password" && f.value == priv_b), "Key B private key preserved");
    assert!(fields.iter().any(|f| f.field_type == "text" && f.value == pub_b), "Key B public key preserved alongside Key B");

    let exported = crate::providers::cxf::export_items_to_cxf_json("Keyfold", &parsed.items, 1_700_000_000);
    let cxf_val = crate::json::parse_json(&exported).unwrap();
    let creds = cxf_val
        .get("accounts")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.get("items"))
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.get("credentials"))
        .and_then(|v| v.as_array())
        .unwrap();
    let ssh_cred = creds.iter().find(|c| c.get_str("type") == Some("ssh-key")).unwrap();
    assert!(ssh_cred.get("publicKey").is_none(), "exported primary ssh-key must NOT carry Key B's publicKey (`F1173`)");

    // Also verify an earlier unrelated `public_key` field is displaced when primary `sshKey` brings its own pair.
    let pub_a = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKEYA1173";
    let pub_old = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOLD1173";
    let doc2 = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{{
            "uuid":"srv2","categoryUuid":"110","overview":{{"title":"Displaced Pub Server"}},
            "details":{{"sections":[{{"title":"Keys","fields":[
                {{"id":"host","title":"Hostname","value":{{"string":"10.0.0.11"}}}},
                {{"id":"public_key","title":"Public Key","value":{{"string":"{pub_old}"}}}},
                {{"id":"k1","title":"Key A","value":{{"sshKey":{{"privateKey":"{priv_a_json}","metadata":{{"publicKey":"{pub_a}"}}}}}}}}
            ]}}]}}
        }}]}}]}}]}}"#
    );
    let parsed2 = reg.parse_for_provider("onepassword", "displace_ssh.1pux", doc2.as_bytes()).unwrap();
    let item2 = &parsed2.items[0];
    assert_eq!(item2.dev_meta.ssh_private_key, priv_a);
    assert_eq!(item2.dev_meta.ssh_public_key, pub_a);
    assert!(
        item2.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "text" && f.value == pub_old),
        "displaced public key must be preserved as custom field (`F1173`)"
    );
}

#[test]
fn non_server_dev_meta_ssh_key_with_domains_preserves_kind_and_autofill_across_cxf_roundtrip() {
    let reg = crate::MigrationRegistry::default();
    let ssh_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nNON-SERVER-DOMAIN-1174\n-----END OPENSSH PRIVATE KEY-----";
    let ssh_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDOMAIN1174";
    let make_meta = || {
        let mut dm = crate::MigratedDevMeta::default();
        dm.ssh_private_key = ssh_pem.into();
        dm.ssh_public_key = ssh_pub.into();
        dm
    };
    let created_pk = keyfold_crypto::create_passkey_credential("pk.example.com", true).unwrap();
    let pk_b64 = crate::base64url_encode(created_pk.private_key_pkcs8.as_der());
    let mut stored_pk = passkey("pk.example.com", "alice", "Y3JlZC0xMTc0");
    stored_pk.user_display_name = "Alice".into();
    stored_pk.user_handle = "dXNlci0xMTc0".into();
    stored_pk.private_key_pkcs8 = pk_b64.clone();
    let stored = vec![
        crate::MigratedVaultItem {
            source_id: "login-dom".into(),
            source_vault: "Personal".into(),
            source_category: "Login".into(),
            item_kind: "login".into(),
            title: "Web Login With SSH".into(),
            domains: vec!["app.example.com".into()],
            username: "alice".into(),
            password: "pw-1174".into(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: make_meta(),
            sections: Vec::new(),
            passkeys: Vec::new(),
            source_had_passkeys: false,
            has_damaged_credentials: false,
            has_passkey_conflict: false,
            rejected_passkey_checks: Vec::new(),
        },
        crate::MigratedVaultItem {
            source_id: "login-pk-dom".into(),
            source_vault: "Personal".into(),
            source_category: "Login".into(),
            item_kind: "login".into(),
            title: "Passkey Login With SSH".into(),
            domains: vec!["pk.example.com".into()],
            username: "alice".into(),
            password: "pw-pk".into(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: make_meta(),
            sections: Vec::new(),
            passkeys: vec![stored_pk],
            source_had_passkeys: true,
            has_damaged_credentials: false,
            has_passkey_conflict: false,
            rejected_passkey_checks: Vec::new(),
        },
        crate::MigratedVaultItem {
            source_id: "api-dom".into(),
            source_vault: "Personal".into(),
            source_category: "API Credential".into(),
            item_kind: "apiCredential".into(),
            title: "Cloud API With Domain And SSH".into(),
            domains: vec!["console.cloud.example".into()],
            username: "ak-1174".into(),
            password: "sk-1174".into(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: make_meta(),
            sections: Vec::new(),
            passkeys: Vec::new(),
            source_had_passkeys: false,
            has_damaged_credentials: false,
            has_passkey_conflict: false,
            rejected_passkey_checks: Vec::new(),
        },
        crate::MigratedVaultItem {
            source_id: "note-dom".into(),
            source_vault: "Personal".into(),
            source_category: "Secure Note".into(),
            item_kind: "secureNote".into(),
            title: "Note With Domain And SSH".into(),
            domains: vec!["docs.example.com".into()],
            username: String::new(),
            password: String::new(),
            totp_secret: String::new(),
            notes: "Runbook".into(),
            is_favorite: false,
            dev_meta: make_meta(),
            sections: Vec::new(),
            passkeys: Vec::new(),
            source_had_passkeys: false,
            has_damaged_credentials: false,
            has_passkey_conflict: false,
            rejected_passkey_checks: Vec::new(),
        },
    ];

    let exported = crate::providers::cxf::export_items_to_cxf_json("Keyfold", &stored, 1_700_000_000);
    let reimported = reg.parse_for_provider("cxf", "roundtrip_1174.cxf", exported.as_bytes()).unwrap();
    assert_eq!(reimported.items.len(), 4, "passkey login with legacy dev_meta SSH key must NOT split (`F1174`)");

    for (title, kind, domain, expect_passkeys) in [
        ("Web Login With SSH", "login", "app.example.com", 0usize),
        ("Passkey Login With SSH", "login", "pk.example.com", 1usize),
        ("Cloud API With Domain And SSH", "apiCredential", "console.cloud.example", 0usize),
        ("Note With Domain And SSH", "secureNote", "docs.example.com", 0usize),
    ] {
        let it = reimported.items.iter().find(|i| i.title == title).unwrap();
        assert_eq!(it.item_kind, kind, "{title}: kind must stay {kind} (`F1174`)");
        assert_eq!(it.domains, vec![domain], "{title}: domains must stay intact (`F1174`)");
        assert_eq!(it.passkeys.len(), expect_passkeys, "{title}: passkeys count");
        let fields: Vec<_> = it.sections.iter().flat_map(|s| &s.fields).collect();
        assert!(fields.iter().any(|f| f.field_type == "password" && f.value == ssh_pem), "{title}: SSH private key preserved");
        assert!(fields.iter().any(|f| f.value == ssh_pub), "{title}: SSH public key preserved");
    }

    // External mixed CXF with genuine `ssh-key` + `passkey` MUST STILL isolate passkey into standalone Login.
    let mixed = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
            "id":"m1","title":"Mixed Server","scope":{{"urls":["https://ssh.example.com"]}},
            "credentials":[
                {{"type":"ssh-key","privateKey":"{}"}},
                {{"type":"passkey","credentialId":"Y3JlZC1taXhlZA","rpId":"auth.example.com","username":"ops","userHandle":"b3Bz","key":"{pk_b64}"}}
            ]
        }}]}}]}}"#,
        ssh_pem.replace('\n', "\\n")
    );
    let parsed_mixed = reg.parse_for_provider("cxf", "mixed.cxf", mixed.as_bytes()).unwrap();
    assert_eq!(parsed_mixed.items.len(), 2, "external mixed ssh-key + passkey must still isolate passkey");
    assert!(parsed_mixed.items.iter().any(|i| i.item_kind == "server" && i.passkeys.is_empty()));
    assert!(parsed_mixed.items.iter().any(|i| i.item_kind == "login" && i.passkeys.len() == 1));
}

#[test]
fn cxf_standard_editable_field_malformed_id_marks_damaged_and_preserves_value() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"l1","title":"Site","scope":{"urls":["https://site.example"]},
        "credentials":[{"type":"basic-auth","username":"alice","password":"keep-pw"}]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "orig.cxf", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "keep-pw");

    for (name, creds_json, expect_pw, expect_field) in [
        (
            "basic_auth_password_int_id_F1175",
            r#"[{"type":"basic-auth","username":"alice","password":{"id":42,"value":"changed"}}]"#,
            "changed",
            None,
        ),
        (
            "custom_field_int_id_F1175",
            r#"[{"type":"basic-auth","username":"alice","password":"changed"},{"type":"custom-fields","fields":[{"id":42,"label":"Code","fieldType":"string","value":"code-123"}]}]"#,
            "changed",
            Some("code-123"),
        ),
        (
            "credential_level_int_id_F1175",
            r#"[{"type":"basic-auth","id":42,"username":"alice","password":"changed"}]"#,
            "changed",
            None,
        ),
    ] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"l2","title":"Site","scope":{{"urls":["https://site.example"]}},
                "credentials":{creds_json}
            }}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "bad_id.cxf", doc.as_bytes()).unwrap();
        let it = &parsed.items[0];
        assert!(it.has_damaged_credentials, "{name}: malformed id must mark damaged (`F1175`)");
        assert_eq!(it.password, expect_pw, "{name}: readable password must still be preserved");
        if let Some(val) = expect_field {
            assert!(
                it.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == val),
                "{name}: readable custom field must still be preserved"
            );
        }
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(store.items[0].password, "keep-pw", "{name}");
    }

    // Positive control: string id remains healthy.
    let ok = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"l3","title":"Site","scope":{"urls":["https://site.example"]},
        "credentials":[{"type":"basic-auth","id":"Y3JlZDE","username":"alice","password":{"id":"cHcx","value":"ok-pw"}}]
    }]}]}"#;
    let parsed_ok = reg.parse_for_provider("cxf", "ok_id.cxf", ok.as_bytes()).unwrap();
    assert!(!parsed_ok.items[0].has_damaged_credentials);
}

#[test]
fn onepassword_url_with_userinfo_never_enters_plaintext_dev_meta_slots() {
    let reg = crate::MigrationRegistry::default();
    let secret_url = "https://alice:topsecret@portal.example.com/auth";
    let scope_url = "https://bob:scopepw@scope.example.com/v1";

    // 1. CLI API_CREDENTIAL with id:"provider" + type:"URL" carrying userinfo must stay protected.
    let cli_doc = format!(
        r#"[{{"id":"api1","title":"Portal API","category":"API_CREDENTIAL","fields":[
            {{"id":"credential","label":"Credential","type":"CONCEALED","value":"sk-1176"}},
            {{"id":"provider","label":"Token Portal","type":"URL","value":"{secret_url}"}},
            {{"id":"custom_p","label":"Provider","type":"STRING","value":"Acme Cloud"}},
            {{"id":"endpoint","label":"Endpoint","type":"URL","value":"https://epuser:eppass@api.example.com/v1?k=1"}}
        ]}}]"#
    );
    let parsed_cli = reg.parse_for_provider("onepassword", "cli_url.json", cli_doc.as_bytes()).unwrap();
    let api_cli = &parsed_cli.items[0];
    assert_eq!(api_cli.dev_meta.provider, "Acme Cloud", "URL with userinfo must NOT fill plaintext dev_meta.provider or block fallback label (`F1176`)");
    assert!(!api_cli.dev_meta.provider.contains("topsecret"));
    let cli_fields: Vec<_> = api_cli.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(
        cli_fields.iter().any(|f| f.field_type == "password" && f.label == "Token Portal" && f.value == secret_url),
        "CLI URL with userinfo must be preserved as protected password field (`F1176`), got: {cli_fields:?}"
    );
    // Endpoint keeps dedicated shown_endpoint rule!
    assert_eq!(api_cli.dev_meta.endpoint, "https://api.example.com/v1?k=1");
    assert!(
        cli_fields.iter().any(|f| f.field_type == "password" && f.label == "URL Credentials" && f.value == "https://epuser:eppass@api.example.com/v1?k=1"),
        "Endpoint URL credentials must keep existing URL Credentials protection"
    );

    // 2. 1PUX API Credential with value.url carrying userinfo in provider & scope slots.
    let pux_doc = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{{
            "uuid":"a1","categoryUuid":"112","overview":{{"title":"1PUX Portal API"}},
            "details":{{"sections":[{{"title":"Info","fields":[
                {{"id":"credential","title":"Credential","value":{{"concealed":"sk-pux-1176"}}}},
                {{"id":"provider","title":"Token Portal","value":{{"url":"{secret_url}"}}}},
                {{"id":"scope","title":"Scope Link","value":{{"url":"{scope_url}"}}}},
                {{"id":"hostname","title":"Endpoint","value":{{"url":"https://epu:epp@ep.example.com/v2"}}}}
            ]}}]}}
        }}]}}]}}]}}"#
    );
    let parsed_pux = reg.parse_for_provider("onepassword", "pux_url.1pux", pux_doc.as_bytes()).unwrap();
    let api_pux = &parsed_pux.items[0];
    assert!(api_pux.dev_meta.provider.is_empty(), "1PUX URL with userinfo must NOT fill dev_meta.provider (`F1176`), got: {:?}", api_pux.dev_meta.provider);
    assert!(api_pux.dev_meta.scope.is_empty(), "1PUX URL with userinfo must NOT fill dev_meta.scope (`F1176`), got: {:?}", api_pux.dev_meta.scope);
    let pux_fields: Vec<_> = api_pux.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(pux_fields.iter().any(|f| f.field_type == "password" && f.label == "Token Portal" && f.value == secret_url));
    assert!(pux_fields.iter().any(|f| f.field_type == "password" && f.label == "Scope Link" && f.value == scope_url));
    assert_eq!(api_pux.dev_meta.endpoint, "https://ep.example.com/v2");

    // 3. Positive control: URL WITHOUT userinfo in provider slot still populates dev_meta.provider.
    let cli_clean = r#"[{"id":"api2","title":"Clean API","category":"API_CREDENTIAL","fields":[
        {"id":"provider","label":"Token Portal","type":"URL","value":"https://portal.example.com/auth"}
    ]}]"#;
    let parsed_clean = reg.parse_for_provider("onepassword", "clean.json", cli_clean.as_bytes()).unwrap();
    assert_eq!(parsed_clean.items[0].dev_meta.provider, "https://portal.example.com/auth");
}

#[test]
fn onepassword_ssh_key_category_without_key_material_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let priv_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nKEEP-1177\n-----END OPENSSH PRIVATE KEY-----";
    let orig_cli = format!(
        r#"[{{"id":"k1","title":"Deploy SSH","category":"SSH_KEY","fields":[
            {{"id":"private_key","type":"SSHKEY","label":"private key","ssh_formats":{{"openssh":{{"private_key":"{}"}}}}}}
        ]}}]"#,
        priv_pem.replace('\n', "\\n")
    );
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "orig.json", orig_cli.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].dev_meta.ssh_private_key, priv_pem);

    // 1. CLI SSH_KEY with empty fields must mark damaged and block overwrite (`F1177`).
    let empty_cli = r#"[{"id":"k2","title":"Deploy SSH","category":"SSH_KEY","fields":[]}]"#;
    let parsed_cli = reg.parse_for_provider("onepassword", "empty_cli.json", empty_cli.as_bytes()).unwrap();
    assert!(parsed_cli.items[0].has_damaged_credentials, "CLI SSH_KEY without key material must mark damaged (`F1177`)");
    let r_cli = commit_migration(&mut store, &parsed_cli.items, &opts).report;
    assert_eq!((r_cli.updated_count, r_cli.failed_count), (0, 1));
    assert_eq!(store.items[0].dev_meta.ssh_private_key, priv_pem);

    // 2. 1PUX categoryUuid "114" with empty details must mark damaged and block overwrite (`F1177`).
    let empty_pux = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"k3","categoryUuid":"114","overview":{"title":"Deploy SSH"},"details":{}
    }]}]}]}"#;
    let parsed_pux = reg.parse_for_provider("onepassword", "empty_pux.1pux", empty_pux.as_bytes()).unwrap();
    assert!(parsed_pux.items[0].has_damaged_credentials, "1PUX 114 without key material must mark damaged (`F1177`)");
    let r_pux = commit_migration(&mut store, &parsed_pux.items, &opts).report;
    assert_eq!((r_pux.updated_count, r_pux.failed_count), (0, 1));
    assert_eq!(store.items[0].dev_meta.ssh_private_key, priv_pem);

    // 3. Positive control: public-key-only SSH_KEY / 114 stays healthy; keep_both still creates.
    let pub_cli = r#"[{"id":"k4","title":"Pub SSH","category":"SSH_KEY","fields":[
        {"id":"public_key","type":"STRING","label":"public key","value":"ssh-ed25519 AAAA_PUB_1177"}
    ]}]"#;
    let parsed_pub_cli = reg.parse_for_provider("onepassword", "pub_cli.json", pub_cli.as_bytes()).unwrap();
    assert!(!parsed_pub_cli.items[0].has_damaged_credentials);

    let pub_pux = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"k5","categoryUuid":"114","overview":{"title":"Pub SSH 1PUX"},
        "details":{"sections":[{"fields":[{"id":"public_key","title":"public key","value":{"string":"ssh-ed25519 AAAA_PUB_1177"}}]}]}
    }]}]}]}"#;
    let parsed_pub_pux = reg.parse_for_provider("onepassword", "pub_pux.1pux", pub_pux.as_bytes()).unwrap();
    assert!(!parsed_pub_pux.items[0].has_damaged_credentials);

    let mut coexist = options("keep_both");
    coexist.vault_mode = "single".into();
    let r_add = commit_migration(&mut store, &parsed_cli.items, &coexist).report;
    assert_eq!(r_add.imported_count, 1);
}

#[test]
fn cli_secure_note_null_or_missing_notes_value_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig = r#"[{"id":"n1","category":"SECURE_NOTE","title":"Runbook","fields":[
        {"purpose":"NOTES","type":"STRING","value":"keep-body"}
    ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "orig.json", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].notes, "keep-body");

    for (name, field_json) in [
        ("null_value_F1178", r#"{"purpose":"NOTES","type":"STRING","value":null}"#),
        ("missing_value_F1178", r#"{"purpose":"NOTES","type":"STRING"}"#),
    ] {
        let doc = format!(
            r#"[{{"id":"n2","category":"SECURE_NOTE","title":"Runbook","fields":[{field_json}]}}]"#
        );
        let parsed = reg.parse_for_provider("onepassword", "bad_note.json", doc.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "{name}: must mark damaged (`F1178`)");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(store.items[0].notes, "keep-body", "{name}");
    }

    // Explicit null NOTES on a LOGIN also marks damaged; omitted value on LOGIN stays healthy (real `op` output).
    let login_null_note = r#"[{"id":"l1","category":"LOGIN","title":"Site","urls":[{"href":"https://site.example","primary":true}],
        "fields":[{"purpose":"USERNAME","value":"alice"},{"purpose":"PASSWORD","value":"pw"},{"purpose":"NOTES","type":"STRING","value":null}]}]"#;
    assert!(reg.parse_for_provider("onepassword", "ln.json", login_null_note.as_bytes()).unwrap().items[0].has_damaged_credentials);

    let login_omitted_note = r#"[{"id":"l2","category":"LOGIN","title":"Site","urls":[{"href":"https://site.example","primary":true}],
        "fields":[{"purpose":"USERNAME","value":"alice"},{"purpose":"PASSWORD","value":"pw"},{"id":"notesPlain","purpose":"NOTES","type":"STRING"}]}]"#;
    assert!(!reg.parse_for_provider("onepassword", "lo.json", login_omitted_note.as_bytes()).unwrap().items[0].has_damaged_credentials);

    // Explicit empty string "" on SECURE_NOTE remains healthy (deliberate clear).
    let clear_note = r#"[{"id":"n3","category":"SECURE_NOTE","title":"Runbook","fields":[
        {"purpose":"NOTES","type":"STRING","value":""}
    ]}]"#;
    let parsed_clear = reg.parse_for_provider("onepassword", "clear.json", clear_note.as_bytes()).unwrap();
    assert!(!parsed_clear.items[0].has_damaged_credentials);
}

#[test]
fn cxf_editable_url_with_userinfo_stays_protected_and_keeps_endpoint_rules() {
    let reg = crate::MigrationRegistry::default();
    let doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[
        {
            "id":"api1","title":"API With URL Userinfo",
            "credentials":[{
                "type":"api-key",
                "key":{"fieldType":"concealed-string","value":"sk-1179"},
                "keyType":{"fieldType":"url","value":"https://alice:pw@provider.example/"},
                "url":{"fieldType":"url","value":"https://epu:epp@api.example/v1?k=1"},
                "expiryDate":{"fieldType":"url","value":"https://exp:secret@exp.example/"}
            }]
        },
        {
            "id":"log1","title":"Login With URL Userinfo Username",
            "scope":{"urls":["https://auth.example"]},
            "credentials":[{
                "type":"basic-auth",
                "username":{"fieldType":"url","value":"https://bob:secret@auth.example/"},
                "password":{"fieldType":"concealed-string","value":"pw-1179"}
            }]
        },
        {
            "id":"log2","title":"Clean Controls",
            "scope":{"urls":["https://clean.example"]},
            "credentials":[{
                "type":"basic-auth",
                "username":{"fieldType":"email","value":"alice@clean.example"},
                "password":{"fieldType":"concealed-string","value":"pw-clean"}
            }]
        },
        {
            "id":"api2","title":"Clean API Provider URL",
            "credentials":[{
                "type":"api-key",
                "key":{"fieldType":"concealed-string","value":"sk-clean"},
                "keyType":{"fieldType":"url","value":"https://provider.example/"}
            }]
        }
    ]}]}"#;
    let parsed = reg.parse_for_provider("cxf", "url_editable.cxf", doc.as_bytes()).unwrap();
    let api = parsed.items.iter().find(|i| i.title == "API With URL Userinfo").unwrap();
    assert!(api.dev_meta.provider.is_empty(), "url with userinfo must NOT enter plaintext dev_meta.provider (`F1179`), got: {:?}", api.dev_meta.provider);
    assert!(api.dev_meta.expires_at.is_empty(), "url with userinfo must NOT enter plaintext dev_meta.expires_at (`F1179`)");
    assert_eq!(api.dev_meta.endpoint, "https://api.example/v1?k=1", "api-key.url must keep dedicated shown_endpoint display rule (`F1179`)");
    let api_fields: Vec<_> = api.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(api_fields.iter().any(|f| f.field_type == "password" && f.value == "https://alice:pw@provider.example/"));
    assert!(api_fields.iter().any(|f| f.field_type == "password" && f.label == "URL Credentials" && f.value == "https://epu:epp@api.example/v1?k=1"));
    assert!(api_fields.iter().any(|f| f.field_type == "password" && f.value == "https://exp:secret@exp.example/"));

    let login = parsed.items.iter().find(|i| i.title == "Login With URL Userinfo Username").unwrap();
    assert!(login.username.is_empty(), "url with userinfo must NOT enter plaintext username (`F1179`), got: {:?}", login.username);
    assert!(
        login.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.is_primary_username && f.value == "https://bob:secret@auth.example/"),
        "basic-auth username URL with userinfo must stay protected primary username (`F1179`)"
    );

    let clean_login = parsed.items.iter().find(|i| i.title == "Clean Controls").unwrap();
    assert_eq!(clean_login.username, "alice@clean.example");
    let clean_api = parsed.items.iter().find(|i| i.title == "Clean API Provider URL").unwrap();
    assert_eq!(clean_api.dev_meta.provider, "https://provider.example/");
}

#[test]
fn onepassword_explicit_ssh_private_key_outranks_label_inferred_backup_key() {
    let reg = crate::MigrationRegistry::default();
    let backup = "-----BEGIN OPENSSH PRIVATE KEY-----\nBACKUP-1180\n-----END OPENSSH PRIVATE KEY-----";
    let primary = "-----BEGIN OPENSSH PRIVATE KEY-----\nPRIMARY-1180\n-----END OPENSSH PRIVATE KEY-----";
    let primary_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPRI1180";
    let sec_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISEC1180";
    let backup_j = backup.replace('\n', "\\n");
    let primary_j = primary.replace('\n', "\\n");

    // 1. 1PUX: earlier label-inferred "Backup Private Key" must NOT steal dev_meta.ssh_private_key from id:"private_key" value.sshKey.
    let pux_doc = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{{
            "uuid":"s1","categoryUuid":"110","overview":{{"title":"Prod Server 1PUX"}},
            "details":{{"sections":[{{"title":"Keys","fields":[
                {{"id":"host","title":"Hostname","value":{{"string":"10.0.0.1"}}}},
                {{"id":"custom_bak","title":"Backup Private Key","value":{{"concealed":"{backup_j}"}}}},
                {{"id":"private_key","title":"Primary Key","value":{{"sshKey":{{"privateKey":"{primary_j}","metadata":{{"publicKey":"{primary_pub}"}}}}}}}}
            ]}}]}}
        }}]}}]}}]}}"#
    );
    let p1 = reg.parse_for_provider("onepassword", "pri_1pux.1pux", pux_doc.as_bytes()).unwrap();
    assert_eq!(p1.items[0].dev_meta.ssh_private_key, primary, "1PUX id:private_key sshKey must win over Backup Private Key (`F1180`)");
    assert_eq!(p1.items[0].dev_meta.ssh_public_key, primary_pub);
    assert!(p1.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == backup));

    // 2. CLI: earlier label-inferred "Backup Private Key" must NOT steal dev_meta.ssh_private_key from type:"SSHKEY" (even when key lives only in ssh_formats.openssh).
    let cli_doc = format!(
        r#"[{{"id":"s2","title":"Prod Server CLI","category":"SERVER","fields":[
            {{"id":"host","label":"Hostname","type":"STRING","value":"10.0.0.2"}},
            {{"id":"custom_bak","label":"Backup Private Key","type":"CONCEALED","value":"{backup_j}"}},
            {{"id":"private_key","label":"Primary Key","type":"SSHKEY","ssh_formats":{{"openssh":{{"private_key":"{primary_j}"}}}}}}
        ]}}]"#
    );
    let p2 = reg.parse_for_provider("onepassword", "pri_cli.json", cli_doc.as_bytes()).unwrap();
    assert_eq!(p2.items[0].dev_meta.ssh_private_key, primary, "CLI id:private_key SSHKEY must win over Backup Private Key (`F1180`)");
    assert!(p2.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == backup));

    // 3. 1PUX: earlier custom-id sshKey must yield to later explicit id:"private_key" sshKey (keeping each pair together).
    let pux_two_ssh = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{{
            "uuid":"s3","categoryUuid":"110","overview":{{"title":"Two Typed SSH"}},
            "details":{{"sections":[{{"title":"Keys","fields":[
                {{"id":"host","title":"Hostname","value":{{"string":"10.0.0.3"}}}},
                {{"id":"k_extra","title":"Secondary Key","value":{{"sshKey":{{"privateKey":"{backup_j}","metadata":{{"publicKey":"{sec_pub}"}}}}}}}},
                {{"id":"private_key","title":"Primary Key","value":{{"sshKey":{{"privateKey":"{primary_j}","metadata":{{"publicKey":"{primary_pub}"}}}}}}}}
            ]}}]}}
        }}]}}]}}]}}"#
    );
    let p3 = reg.parse_for_provider("onepassword", "two_ssh.1pux", pux_two_ssh.as_bytes()).unwrap();
    assert_eq!(p3.items[0].dev_meta.ssh_private_key, primary);
    assert_eq!(p3.items[0].dev_meta.ssh_public_key, primary_pub);
    let p3_fields: Vec<_> = p3.items[0].sections.iter().flat_map(|s| &s.fields).collect();
    assert!(p3_fields.iter().any(|f| f.field_type == "password" && f.value == backup));
    assert!(p3_fields.iter().any(|f| f.field_type == "text" && f.value == sec_pub));
}

#[test]
fn cli_blank_primary_url_marks_damaged_and_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig = r#"[{"id":"l1","category":"LOGIN","title":"Portal","urls":[{"href":"https://secondary.example","primary":true}],
        "fields":[{"purpose":"USERNAME","value":"alice"},{"purpose":"PASSWORD","value":"keep-pw"}]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "orig.json", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "keep-pw");

    for (name, primary_entry) in [
        ("whitespace_primary_href_F1181", r#"{"href":"   ","primary":true}"#),
        ("empty_primary_href_F1181", r#"{"href":"","primary":true}"#),
        ("missing_primary_href_F1181", r#"{"primary":true}"#),
    ] {
        let doc = format!(
            r#"[{{"id":"l2","category":"LOGIN","title":"Portal","urls":[
                {{"href":"https://secondary.example","primary":false}},{primary_entry}
            ],"fields":[{{"purpose":"USERNAME","value":"alice"}},{{"purpose":"PASSWORD","value":"new-pw"}}]}}]"#
        );
        let parsed = reg.parse_for_provider("onepassword", "blank_primary.json", doc.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "{name}: blank primary URL must mark damaged (`F1181`)");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(store.items[0].password, "keep-pw", "{name}");
    }

    // Positive control: no primary flag declared remains healthy.
    let no_primary = r#"[{"id":"l3","category":"LOGIN","title":"Portal","urls":[{"href":"https://secondary.example"}],
        "fields":[{"purpose":"USERNAME","value":"alice"},{"purpose":"PASSWORD","value":"ok-pw"}]}]"#;
    assert!(!reg.parse_for_provider("onepassword", "ok.json", no_primary.as_bytes()).unwrap().items[0].has_damaged_credentials);
}

#[test]
fn onepux_mismatched_primary_ssh_key_preserves_public_key_in_extra_fields() {
    let reg = crate::MigrationRegistry::default();
    let priv_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nMISMATCH-1182\n-----END OPENSSH PRIVATE KEY-----";
    let pub_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMISMATCH1182";
    let doc = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{{
            "uuid":"s1","categoryUuid":"110","overview":{{"title":"Mismatched Slot Server"}},
            "details":{{"sections":[{{"title":"Auth","fields":[
                {{"id":"host","title":"Hostname","value":{{"string":"10.0.0.9"}}}},
                {{"id":"password","title":"Bad Slot","value":{{"sshKey":{{"privateKey":"{}","metadata":{{"publicKey":"{pub_key}","fingerprint":"SHA256:fp1182"}}}}}}}}
            ]}}]}}
        }}]}}]}}]}}"#,
        priv_key.replace('\n', "\\n")
    );
    let parsed = reg.parse_for_provider("onepassword", "mismatch_ssh.1pux", doc.as_bytes()).unwrap();
    let item = &parsed.items[0];
    assert!(item.has_damaged_credentials);
    assert!(item.dev_meta.ssh_private_key.is_empty());
    assert!(item.dev_meta.ssh_public_key.is_empty(), "mismatched sshKey publicKey must NOT occupy dev_meta.ssh_public_key (`F1182`)");
    let fields: Vec<_> = item.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(fields.iter().any(|f| f.field_type == "password" && f.value == priv_key));
    assert!(
        fields.iter().any(|f| f.field_type == "text" && f.label == "SSH Public Key" && f.value == pub_key),
        "mismatched sshKey publicKey must still be preserved in extra fields (`F1182`), got: {fields:?}"
    );
    assert!(fields.iter().any(|f| f.field_type == "text" && f.label == "SSH Fingerprint" && f.value == "SHA256:fp1182"));
}

#[test]
fn onepassword_non_text_public_key_blocks_overwrite_on_ssh_key_items() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let priv_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nKEEP-1183\n-----END OPENSSH PRIVATE KEY-----";
    let orig = format!(
        r#"[{{"id":"k1","title":"Hostless SSH","category":"SSH_KEY","fields":[
            {{"id":"private_key","type":"SSHKEY","ssh_formats":{{"openssh":{{"private_key":"{}"}}}}}}
        ]}}]"#,
        priv_pem.replace('\n', "\\n")
    );
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "orig.json", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].dev_meta.ssh_private_key, priv_pem);

    // 1. CLI SSH_KEY with bool/int/blank public_key must mark damaged and NOT populate ssh_public_key (`F1183`).
    for (name, val_json) in [
        ("cli_bool_pub_F1183", "false"),
        ("cli_int_pub_F1183", "42"),
        ("cli_blank_pub_F1183", r#""   ""#),
    ] {
        let doc = format!(
            r#"[{{"id":"k2","title":"Hostless SSH","category":"SSH_KEY","fields":[
                {{"id":"public_key","type":"STRING","value":{val_json}}}
            ]}}]"#
        );
        let parsed = reg.parse_for_provider("onepassword", "bad_pub.json", doc.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "{name}: non-text/blank public_key must mark damaged (`F1183`)");
        assert!(parsed.items[0].dev_meta.ssh_public_key.is_empty(), "{name}: must not write bogus public key");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(store.items[0].dev_meta.ssh_private_key, priv_pem, "{name}");
    }

    // 2. 1PUX categoryUuid "114" with date/number public_key must mark damaged and block overwrite (`F1183`).
    let bad_pux = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"k3","categoryUuid":"114","overview":{"title":"Hostless SSH"},
        "details":{"sections":[{"fields":[{"id":"public_key","title":"public key","value":{"date":42}}]}]}
    }]}]}]}"#;
    let parsed_pux = reg.parse_for_provider("onepassword", "bad_pub.1pux", bad_pux.as_bytes()).unwrap();
    assert!(parsed_pux.items[0].has_damaged_credentials, "1PUX date public_key must mark damaged (`F1183`)");
    assert!(parsed_pux.items[0].dev_meta.ssh_public_key.is_empty());
    let r_pux = commit_migration(&mut store, &parsed_pux.items, &opts).report;
    assert_eq!((r_pux.updated_count, r_pux.failed_count), (0, 1));
    assert_eq!(store.items[0].dev_meta.ssh_private_key, priv_pem);

    // 3. Positive control: valid text public_key remains healthy.
    let ok_cli = r#"[{"id":"k4","title":"Pub Only OK","category":"SSH_KEY","fields":[
        {"id":"public_key","type":"STRING","value":"ssh-ed25519 AAAA_OK_1183"}
    ]}]"#;
    let parsed_ok = reg.parse_for_provider("onepassword", "ok_pub.json", ok_cli.as_bytes()).unwrap();
    assert!(!parsed_ok.items[0].has_damaged_credentials);
    assert_eq!(parsed_ok.items[0].dev_meta.ssh_public_key, "ssh-ed25519 AAAA_OK_1183");
}

#[test]
fn cxf_server_meta_non_text_ssh_public_key_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"s1","title":"Prod Box","credentials":[
            {"type":"custom-fields","id":"a2V5Zm9sZC5tZXRhLnNlcnZlcg","label":"Keyfold Server","fields":[
                {"label":"host","fieldType":"string","value":"10.0.0.5"},
                {"label":"port","fieldType":"string","value":"22"}
            ]},
            {"type":"ssh-key","privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nkeep-1184","publicKey":"ssh-ed25519 AAAA_KEEP"}
        ]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "orig.cxf", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].dev_meta.ssh_private_key, "-----BEGIN OPENSSH PRIVATE KEY-----\nkeep-1184");

    for (name, pub_val) in [
        ("int_meta_pub_F1184", "42"),
        ("bool_meta_pub_F1184", "false"),
        ("blank_meta_pub_F1184", r#""   ""#),
        ("null_meta_pub_F1184", "null"),
    ] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"s2","title":"Prod Box","credentials":[
                    {{"type":"custom-fields","id":"a2V5Zm9sZC5tZXRhLnNlcnZlcg","label":"Keyfold Server","fields":[
                        {{"label":"host","fieldType":"string","value":"10.0.0.5"}},
                        {{"label":"port","fieldType":"string","value":"22"}},
                        {{"label":"sshPublicKey","fieldType":"string","value":{pub_val}}}
                    ]}}
                ]
            }}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "bad_meta_pub.cxf", doc.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "{name}: server meta non-text/blank/null sshPublicKey must mark damaged (`F1184`)");
        assert!(parsed.items[0].dev_meta.ssh_public_key.is_empty(), "{name}: must not store coerced public key");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(store.items[0].dev_meta.ssh_private_key, "-----BEGIN OPENSSH PRIVATE KEY-----\nkeep-1184", "{name}");
    }
}

#[test]
fn cli_separator_only_primary_url_marks_damaged_and_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig = r#"[{"id":"l1","category":"LOGIN","title":"Portal","urls":[{"href":"https://secondary.example","primary":true}],
        "fields":[{"purpose":"USERNAME","value":"alice"},{"purpose":"PASSWORD","value":"keep-1185"}]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "orig.json", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "keep-1185");

    for (name, primary_href) in [
        ("semicolon_primary_F1185", ";"),
        ("comma_spaces_primary_F1185", " , ; "),
    ] {
        let doc = format!(
            r#"[{{"id":"l2","category":"LOGIN","title":"Portal","urls":[
                {{"href":"https://secondary.example","primary":false}},
                {{"href":"{primary_href}","primary":true}}
            ],"fields":[{{"purpose":"USERNAME","value":"alice"}},{{"purpose":"PASSWORD","value":"new-pw"}}]}}]"#
        );
        let parsed = reg.parse_for_provider("onepassword", "sep_primary.json", doc.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "{name}: separator-only primary URL must mark damaged (`F1185`)");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(store.items[0].password, "keep-1185", "{name}");
    }
}

#[test]
fn onepassword_jump_host_typed_ssh_key_stays_auxiliary_and_yields_to_host_key() {
    let reg = crate::MigrationRegistry::default();
    let jump_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nJUMP-1186\n-----END OPENSSH PRIVATE KEY-----";
    let host_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nHOST-1186\n-----END OPENSSH PRIVATE KEY-----";
    let jump_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJUMP1186";
    let host_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOST1186";
    let jump_j = jump_key.replace('\n', "\\n");
    let host_j = host_key.replace('\n', "\\n");

    // 1. CLI SERVER: custom-id "Jump Host Private Key" SSHKEY before custom-id host SSHKEY.
    let cli_doc = format!(
        r#"[{{"id":"s1","title":"Bastion Target CLI","category":"SERVER","fields":[
            {{"id":"host","label":"Hostname","type":"STRING","value":"10.0.0.20"}},
            {{"id":"k_jump","label":"Jump Host Private Key","type":"SSHKEY","ssh_formats":{{"openssh":{{"private_key":"{jump_j}"}}}}}},
            {{"id":"k_host","label":"Host Key","type":"SSHKEY","ssh_formats":{{"openssh":{{"private_key":"{host_j}"}}}}}}
        ]}}]"#
    );
    let p_cli = reg.parse_for_provider("onepassword", "jump_cli.json", cli_doc.as_bytes()).unwrap();
    assert_eq!(p_cli.items[0].dev_meta.ssh_private_key, host_key, "CLI host SSHKEY must win over Jump Host Private Key (`F1186`)");
    assert!(p_cli.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == jump_key));

    // 2. 1PUX Server: custom-id "Jump Host Private Key" value.sshKey before custom-id host value.sshKey.
    let pux_doc = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{{
            "uuid":"s2","categoryUuid":"110","overview":{{"title":"Bastion Target 1PUX"}},
            "details":{{"sections":[{{"title":"Keys","fields":[
                {{"id":"host","title":"Hostname","value":{{"string":"10.0.0.21"}}}},
                {{"id":"k_jump","title":"Jump Host Private Key","value":{{"sshKey":{{"privateKey":"{jump_j}","metadata":{{"publicKey":"{jump_pub}"}}}}}}}},
                {{"id":"k_host","title":"Host Key","value":{{"sshKey":{{"privateKey":"{host_j}","metadata":{{"publicKey":"{host_pub}"}}}}}}}}
            ]}}]}}
        }}]}}]}}]}}"#
    );
    let p_pux = reg.parse_for_provider("onepassword", "jump_pux.1pux", pux_doc.as_bytes()).unwrap();
    assert_eq!(p_pux.items[0].dev_meta.ssh_private_key, host_key, "1PUX host sshKey must win over Jump Host Private Key (`F1186`)");
    assert_eq!(p_pux.items[0].dev_meta.ssh_public_key, host_pub);
    let p_fields: Vec<_> = p_pux.items[0].sections.iter().flat_map(|s| &s.fields).collect();
    assert!(p_fields.iter().any(|f| f.field_type == "password" && f.value == jump_key));
    assert!(p_fields.iter().any(|f| f.field_type == "text" && f.value == jump_pub));
}

#[test]
fn onepux_multi_variant_totp_plus_ssh_key_preserves_public_key_and_fingerprint() {
    let reg = crate::MigrationRegistry::default();
    let priv_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nMULTI-1187\n-----END OPENSSH PRIVATE KEY-----";
    let pub_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMULTI1187";
    let doc = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{{
            "uuid":"s1","categoryUuid":"110","overview":{{"title":"Multi Union Server"}},
            "details":{{"sections":[{{"title":"Auth","fields":[
                {{"id":"host","title":"Hostname","value":{{"string":"10.0.0.30"}}}},
                {{"id":"mixed","title":"Auth Mix","value":{{"totp":"JBSWY3DPEHPK3PXP","sshKey":{{"privateKey":"{}","metadata":{{"publicKey":"{pub_key}","fingerprint":"SHA256:fp1187"}}}}}}}}
            ]}}]}}
        }}]}}]}}]}}"#,
        priv_key.replace('\n', "\\n")
    );
    let parsed = reg.parse_for_provider("onepassword", "multi_ssh.1pux", doc.as_bytes()).unwrap();
    let item = &parsed.items[0];
    assert!(item.has_damaged_credentials);
    assert!(!item.totp_secret.is_empty());
    let fields: Vec<_> = item.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(fields.iter().any(|f| f.field_type == "password" && f.value == priv_key));
    assert!(
        fields.iter().any(|f| f.field_type == "text" && f.label == "SSH Public Key" && f.value == pub_key),
        "multi-variant sshKey recovery must preserve metadata.publicKey (`F1187`), got: {fields:?}"
    );
    assert!(
        fields.iter().any(|f| f.field_type == "text" && f.label == "SSH Fingerprint" && f.value == "SHA256:fp1187"),
        "multi-variant sshKey recovery must preserve metadata.fingerprint (`F1187`), got: {fields:?}"
    );
}

#[test]
fn onepassword_jump_host_ssh_key_label_without_private_stays_auxiliary() {
    let reg = crate::MigrationRegistry::default();
    let jump_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nJUMP-SSH-1188\n-----END OPENSSH PRIVATE KEY-----";
    let host_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nHOST-SSH-1188\n-----END OPENSSH PRIVATE KEY-----";
    let jump_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJUMP1188";
    let host_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOST1188";
    let jump_j = jump_key.replace('\n', "\\n");
    let host_j = host_key.replace('\n', "\\n");

    // 1. CLI SERVER: "Jump Host SSH Key" (no "private key") before "Host Key" (both custom IDs).
    let cli_doc = format!(
        r#"[{{"id":"s1","title":"Jump SSH Label CLI","category":"SERVER","fields":[
            {{"id":"host","label":"Hostname","type":"STRING","value":"10.0.0.40"}},
            {{"id":"k_jump","label":"Jump Host SSH Key","type":"SSHKEY","ssh_formats":{{"openssh":{{"private_key":"{jump_j}"}}}}}},
            {{"id":"k_host","label":"Host Key","type":"SSHKEY","ssh_formats":{{"openssh":{{"private_key":"{host_j}"}}}}}}
        ]}}]"#
    );
    let p_cli = reg.parse_for_provider("onepassword", "jump_ssh_cli.json", cli_doc.as_bytes()).unwrap();
    assert_eq!(p_cli.items[0].dev_meta.ssh_private_key, host_key, "CLI Host Key must win over Jump Host SSH Key (`F1188`)");
    assert!(p_cli.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == jump_key));

    // 2. 1PUX Server: "Jump Host SSH Key" & "Bastion Key" before "Host Key" (with paired public keys).
    let pux_doc = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{{
            "uuid":"s2","categoryUuid":"110","overview":{{"title":"Jump SSH Label 1PUX"}},
            "details":{{"sections":[{{"title":"Keys","fields":[
                {{"id":"host","title":"Hostname","value":{{"string":"10.0.0.41"}}}},
                {{"id":"k_jump","title":"Jump Host SSH Key","value":{{"sshKey":{{"privateKey":"{jump_j}","metadata":{{"publicKey":"{jump_pub}"}}}}}}}},
                {{"id":"k_host","title":"Host Key","value":{{"sshKey":{{"privateKey":"{host_j}","metadata":{{"publicKey":"{host_pub}"}}}}}}}}
            ]}}]}}
        }}]}}]}}]}}"#
    );
    let p_pux = reg.parse_for_provider("onepassword", "jump_ssh_pux.1pux", pux_doc.as_bytes()).unwrap();
    assert_eq!(p_pux.items[0].dev_meta.ssh_private_key, host_key, "1PUX Host Key must win over Jump Host SSH Key (`F1188`)");
    assert_eq!(p_pux.items[0].dev_meta.ssh_public_key, host_pub);

    // 3. Explicit template id:"private_key" keeps priority even if label mentions jump host.
    let explicit_doc = format!(
        r#"[{{"id":"s3","title":"Explicit ID Server","category":"SERVER","fields":[
            {{"id":"host","label":"Hostname","type":"STRING","value":"10.0.0.42"}},
            {{"id":"private_key","label":"Jump Host SSH Key","type":"SSHKEY","ssh_formats":{{"openssh":{{"private_key":"{host_j}"}}}}}}
        ]}}]"#
    );
    let p_exp = reg.parse_for_provider("onepassword", "exp_cli.json", explicit_doc.as_bytes()).unwrap();
    assert_eq!(p_exp.items[0].dev_meta.ssh_private_key, host_key);
}

#[test]
fn cxf_server_meta_empty_string_ssh_public_key_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"s1","title":"Prod Box 1189","credentials":[
            {"type":"custom-fields","id":"a2V5Zm9sZC5tZXRhLnNlcnZlcg","label":"Keyfold Server","fields":[
                {"label":"host","fieldType":"string","value":"10.0.0.50"},
                {"label":"port","fieldType":"string","value":"22"}
            ]},
            {"type":"ssh-key","privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nkeep-1189","publicKey":"ssh-ed25519 AAAA_KEEP"}
        ]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "orig.cxf", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].dev_meta.ssh_private_key, "-----BEGIN OPENSSH PRIVATE KEY-----\nkeep-1189");

    for (name, val_json) in [
        ("empty_str_pub_F1189", r#""""#),
        ("wrapped_empty_str_pub_F1189", r#"{"value":""}"#),
    ] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"s2","title":"Prod Box 1189","credentials":[
                    {{"type":"custom-fields","id":"a2V5Zm9sZC5tZXRhLnNlcnZlcg","label":"Keyfold Server","fields":[
                        {{"label":"host","fieldType":"string","value":"10.0.0.50"}},
                        {{"label":"port","fieldType":"string","value":"22"}},
                        {{"label":"sshPublicKey","fieldType":"string","value":{val_json}}}
                    ]}}
                ]
            }}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "empty_pub.cxf", doc.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "{name}: empty sshPublicKey must mark damaged (`F1189`)");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(store.items[0].dev_meta.ssh_private_key, "-----BEGIN OPENSSH PRIVATE KEY-----\nkeep-1189", "{name}");
    }
}

#[test]
fn onepassword_server_declared_missing_null_or_empty_public_key_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let priv_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nKEEP-1190\n-----END OPENSSH PRIVATE KEY-----";
    let orig = format!(
        r#"[{{"id":"s1","title":"App Server","category":"SERVER","fields":[
            {{"id":"host","type":"STRING","value":"10.0.0.60"}},
            {{"id":"port","type":"STRING","value":"22"}},
            {{"id":"private_key","type":"SSHKEY","ssh_formats":{{"openssh":{{"private_key":"{}"}}}}}}
        ]}}]"#,
        priv_pem.replace('\n', "\\n")
    );
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "orig.json", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].dev_meta.ssh_private_key, priv_pem);

    // 1. CLI SERVER with declared public_key missing / null / empty string.
    for (name, pub_field) in [
        ("cli_missing_pub_F1190", r#"{"id":"public_key","type":"STRING"}"#),
        ("cli_null_pub_F1190", r#"{"id":"public_key","type":"STRING","value":null}"#),
        ("cli_empty_pub_F1190", r#"{"id":"public_key","type":"STRING","value":""}"#),
    ] {
        let doc = format!(
            r#"[{{"id":"s2","title":"App Server","category":"SERVER","fields":[
                {{"id":"host","type":"STRING","value":"10.0.0.60"}},
                {{"id":"port","type":"STRING","value":"22"}},
                {pub_field}
            ]}}]"#
        );
        let parsed = reg.parse_for_provider("onepassword", "cli_pub.json", doc.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "{name}: declared empty/missing/null public_key must mark damaged (`F1190`)");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(store.items[0].dev_meta.ssh_private_key, priv_pem, "{name}");
    }

    // 2. 1PUX Server (110) with declared public_key missing / null / empty string.
    for (name, pub_field) in [
        ("pux_missing_pub_F1190", r#"{"id":"public_key","title":"Public Key"}"#),
        ("pux_null_pub_F1190", r#"{"id":"public_key","title":"Public Key","value":null}"#),
        ("pux_empty_pub_F1190", r#"{"id":"public_key","title":"Public Key","value":{"string":""}}"#),
    ] {
        let doc = format!(
            r#"{{"accounts":[{{"vaults":[{{"items":[{{
                "uuid":"s3","categoryUuid":"110","overview":{{"title":"App Server"}},
                "details":{{"sections":[{{"fields":[
                    {{"id":"host","title":"Hostname","value":{{"string":"10.0.0.60"}}}},
                    {{"id":"port","title":"Port","value":{{"string":"22"}}}},
                    {pub_field}
                ]}}]}}
            }}]}}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("onepassword", "pux_pub.1pux", doc.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "{name}: 1PUX declared empty/missing/null public_key must mark damaged (`F1190`)");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(store.items[0].dev_meta.ssh_private_key, priv_pem, "{name}");
    }
}

#[test]
fn live_op_cli_rejects_leading_zero_json_numbers_while_accepting_strings() {
    let reg = crate::MigrationRegistry::default();
    for bad_num in ["00123", "01", "-01", "00.5", "01e2"] {
        let raw_doc = format!(
            r#"{{"id":"l1","category":"LOGIN","title":"Bank","urls":[{{"href":"https://bank.example","primary":true}}],"fields":[{{"purpose":"USERNAME","value":"alice"}},{{"purpose":"PASSWORD","value":{bad_num}}}]}}"#
        );
        let framed = crate::providers::onepassword::op_cli_record(raw_doc.as_bytes(), 0).unwrap();
        let err = reg.parse_for_provider("onepassword", "op_live.json", &framed);
        assert!(err.is_err(), "leading-zero JSON number `{bad_num}` must be rejected (`F1191`), got: {err:?}");
    }

    // Valid string "00123" and valid JSON numbers (0, -0, 0.5, 0e2, 123) remain accepted.
    let ok_doc = r#"{"id":"l2","category":"LOGIN","title":"Bank","urls":[{"href":"https://bank.example","primary":true}],"fields":[{"purpose":"USERNAME","value":"alice"},{"purpose":"PASSWORD","value":"00123"},{"id":"pin","label":"Count","value":0},{"id":"rate","label":"Rate","value":0.5}]}"#;
    let framed_ok = crate::providers::onepassword::op_cli_record(ok_doc.as_bytes(), 0).unwrap();
    let parsed = reg.parse_for_provider("onepassword", "op_live_ok.json", &framed_ok).unwrap();
    assert_eq!(parsed.items[0].password, "00123");
}

#[test]
fn onepassword_public_key_id_rejects_special_credential_types() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let priv_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nKEEP-1192\n-----END OPENSSH PRIVATE KEY-----";
    let orig = format!(
        r#"[{{"id":"s1","title":"Prod Host 1192","category":"SERVER","fields":[
            {{"id":"host","type":"STRING","value":"10.0.0.70"}},
            {{"id":"port","type":"STRING","value":"22"}},
            {{"id":"private_key","type":"SSHKEY","ssh_formats":{{"openssh":{{"private_key":"{}"}}}}}}
        ]}}]"#,
        priv_pem.replace('\n', "\\n")
    );
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "orig.json", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].dev_meta.ssh_private_key, priv_pem);

    // 1. CLI SERVER with id:"public_key" carrying OTP / SSHKEY / ADDRESS must mark damaged (`F1192`).
    for (name, field_json) in [
        ("cli_pub_otp_F1192", r#"{"id":"public_key","type":"OTP","value":"JBSWY3DPEHPK3PXP"}"#),
        ("cli_pub_ssh_F1192", r#"{"id":"public_key","type":"SSHKEY","value":"-----BEGIN OPENSSH PRIVATE KEY-----\nabc"}"#),
        ("cli_pub_addr_F1192", r#"{"id":"public_key","type":"ADDRESS","value":"123 Main"}"#),
    ] {
        let doc = format!(
            r#"[{{"id":"s2","title":"Prod Host 1192","category":"SERVER","fields":[
                {{"id":"host","type":"STRING","value":"10.0.0.70"}},
                {{"id":"port","type":"STRING","value":"22"}},
                {field_json}
            ]}}]"#
        );
        let parsed = reg.parse_for_provider("onepassword", "cli_bad_pub_id.json", doc.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "{name}: id:public_key with special type must mark damaged (`F1192`)");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(store.items[0].dev_meta.ssh_private_key, priv_pem, "{name}");
    }

    // 2. 1PUX Server (110) with id:"public_key" carrying totp / sshKey / address must mark damaged (`F1192`).
    for (name, val_json) in [
        ("pux_pub_totp_F1192", r#"{"totp":"JBSWY3DPEHPK3PXP"}"#),
        ("pux_pub_ssh_F1192", r#"{"sshKey":{"privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nabc"}}"#),
        ("pux_pub_addr_F1192", r#"{"address":{"street":"123 Main"}}"#),
    ] {
        let doc = format!(
            r#"{{"accounts":[{{"vaults":[{{"items":[{{
                "uuid":"s3","categoryUuid":"110","overview":{{"title":"Prod Host 1192"}},
                "details":{{"sections":[{{"fields":[
                    {{"id":"host","title":"Hostname","value":{{"string":"10.0.0.70"}}}},
                    {{"id":"port","title":"Port","value":{{"string":"22"}}}},
                    {{"id":"public_key","title":"Public Key","value":{val_json}}}
                ]}}]}}
            }}]}}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("onepassword", "pux_bad_pub_id.1pux", doc.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "{name}: 1PUX id:public_key with special union must mark damaged (`F1192`)");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(store.items[0].dev_meta.ssh_private_key, priv_pem, "{name}");
    }
}

#[test]
fn onepux_ssh_key_blank_metadata_public_key_marks_damaged_and_does_not_overwrite_valid_pub() {
    let reg = crate::MigrationRegistry::default();
    let priv_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nPAIR-1193\n-----END OPENSSH PRIVATE KEY-----";
    let valid_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIVALID1193";
    let priv_j = priv_key.replace('\n', "\\n");

    for (name, meta_pub) in [
        ("whitespace_meta_pub_F1193", r#""   ""#),
        ("empty_meta_pub_F1193", r#""""#),
    ] {
        let doc = format!(
            r#"{{"accounts":[{{"vaults":[{{"items":[{{
                "uuid":"s1","categoryUuid":"110","overview":{{"title":"Blank Meta Pub Server"}},
                "details":{{"sections":[{{"title":"Keys","fields":[
                    {{"id":"host","title":"Hostname","value":{{"string":"10.0.0.71"}}}},
                    {{"id":"public_key","title":"Public Key","value":{{"string":"{valid_pub}"}}}},
                    {{"id":"private_key","title":"Key","value":{{"sshKey":{{"privateKey":"{priv_j}","metadata":{{"publicKey":{meta_pub}}}}}}}}}
                ]}}]}}
            }}]}}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("onepassword", "blank_meta_pub.1pux", doc.as_bytes()).unwrap();
        let item = &parsed.items[0];
        assert!(item.has_damaged_credentials, "{name}: blank metadata.publicKey must mark damaged (`F1193`)");
        assert_eq!(item.dev_meta.ssh_public_key, valid_pub, "{name}: blank metadata.publicKey must NOT displace earlier valid public key (`F1193`)");
    }

    // Positive control: omitted or null metadata.publicKey alongside valid privateKey stays healthy.
    let ok_doc = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{{
            "uuid":"s2","categoryUuid":"110","overview":{{"title":"No Meta Pub Server"}},
            "details":{{"sections":[{{"title":"Keys","fields":[
                {{"id":"host","title":"Hostname","value":{{"string":"10.0.0.72"}}}},
                {{"id":"private_key","title":"Key","value":{{"sshKey":{{"privateKey":"{priv_j}","metadata":{{"publicKey":null}}}}}}}}
            ]}}]}}
        }}]}}]}}]}}"#
    );
    assert!(!reg.parse_for_provider("onepassword", "ok_null_meta.1pux", ok_doc.as_bytes()).unwrap().items[0].has_damaged_credentials);
}

#[test]
fn cli_password_and_card_items_with_optional_omitted_notes_placeholder_remain_healthy() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig = r#"[{"id":"p1","category":"PASSWORD","title":"Root PIN","fields":[
        {"id":"password","purpose":"PASSWORD","type":"CONCEALED","value":"old-pw"}
    ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "orig.json", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "old-pw");

    // 1. CLI PASSWORD with complete password + omitted optional notesPlain placeholder must stay healthy and overwrite (`F1194`).
    let updated_pw = r#"[{"id":"p2","category":"PASSWORD","title":"Root PIN","fields":[
        {"id":"password","purpose":"PASSWORD","type":"CONCEALED","value":"new-pw"},
        {"id":"notesPlain","purpose":"NOTES","type":"STRING","label":"notesPlain"}
    ]}]"#;
    let parsed_pw = reg.parse_for_provider("onepassword", "pw_opt_notes.json", updated_pw.as_bytes()).unwrap();
    assert!(!parsed_pw.items[0].has_damaged_credentials, "PASSWORD item with omitted notesPlain value must stay healthy (`F1194`)");
    let r = commit_migration(&mut store, &parsed_pw.items, &opts).report;
    assert_eq!((r.updated_count, r.failed_count), (1, 0));
    assert_eq!(store.items[0].password, "new-pw");

    // 2. CLI CREDIT_CARD with omitted notesPlain placeholder also stays healthy.
    let card_doc = r#"[{"id":"c1","category":"CREDIT_CARD","title":"Corp Card","fields":[
        {"id":"ccnum","type":"CONCEALED","label":"number","value":"4111-1111"},
        {"id":"notesPlain","purpose":"NOTES","type":"STRING","label":"notesPlain"}
    ]}]"#;
    assert!(!reg.parse_for_provider("onepassword", "card.json", card_doc.as_bytes()).unwrap().items[0].has_damaged_credentials);

    // 3. Explicit value:null on PASSWORD NOTES still marks damaged; SECURE_NOTE omitted NOTES still marks damaged.
    let pw_null_notes = r#"[{"id":"p3","category":"PASSWORD","title":"Root PIN","fields":[
        {"id":"password","purpose":"PASSWORD","type":"CONCEALED","value":"bad-pw"},
        {"id":"notesPlain","purpose":"NOTES","type":"STRING","value":null}
    ]}]"#;
    assert!(reg.parse_for_provider("onepassword", "pw_null.json", pw_null_notes.as_bytes()).unwrap().items[0].has_damaged_credentials);
}

#[test]
fn onepassword_csv_separator_only_url_preserves_original_and_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig_csv = "Title,URL,Username,Password\nSite,,alice,keep-1195\n";
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "orig.csv", orig_csv.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "keep-1195");

    for (name, url_cell) in [
        ("csv_semicolon_url_F1195", ";"),
        ("csv_comma_semi_url_F1195", "\", ;\""),
    ] {
        let csv = format!("Title,URL,Username,Password\nSite,{url_cell},alice,overwrite-pw\n");
        let parsed = reg.parse_for_provider("onepassword", "bad_url.csv", csv.as_bytes()).unwrap();
        let item = &parsed.items[0];
        assert!(item.has_damaged_credentials, "{name}: separator-only CSV URL must mark damaged (`F1195`)");
        assert!(item.domains.is_empty());
        assert!(
            item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.label == "Original URL" && !f.value.is_empty()),
            "{name}: separator-only CSV URL must preserve Original URL (`F1195`), got: {:?}",
            item.sections
        );
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name}");
        assert_eq!(store.items[0].password, "keep-1195", "{name}");
    }
}

#[test]
fn live_op_cli_rejects_malformed_unicode_hex_escapes() {
    let reg = crate::MigrationRegistry::default();
    for bad_esc in [r#"\u+041"#, r#"\u-041"#, r#"\u 041"#, r#"\u004g"#] {
        let raw_doc = format!(
            r#"{{"id":"l1","category":"LOGIN","title":"Esc","urls":[{{"href":"https://esc.example","primary":true}}],"fields":[{{"purpose":"USERNAME","value":"alice"}},{{"purpose":"PASSWORD","value":"{bad_esc}"}}]}}"#
        );
        let framed = crate::providers::onepassword::op_cli_record(raw_doc.as_bytes(), 0).unwrap();
        let err = reg.parse_for_provider("onepassword", "op_bad_esc.json", &framed);
        assert!(err.is_err(), "malformed JSON unicode escape `{bad_esc}` must be rejected (`F1196`), got: {err:?}");
    }

    // Positive control: standard 4-hex-digit escape \u0041 decodes cleanly to "A".
    let ok_doc = r#"{"id":"l2","category":"LOGIN","title":"Esc","urls":[{"href":"https://esc.example","primary":true}],"fields":[{"purpose":"USERNAME","value":"alice"},{"purpose":"PASSWORD","value":"\u0041\u0062"}]}"#;
    let framed_ok = crate::providers::onepassword::op_cli_record(ok_doc.as_bytes(), 0).unwrap();
    let parsed = reg.parse_for_provider("onepassword", "op_ok_esc.json", &framed_ok).unwrap();
    assert_eq!(parsed.items[0].password, "Ab");
}

#[test]
fn onepassword_unfilled_label_backup_field_does_not_damage_declared_primary() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig = r#"[{"id":"s1","category":"SERVER","title":"Prod Box 1197","fields":[
        {"id":"host","type":"STRING","value":"10.0.0.80"},
        {"id":"port","type":"STRING","value":"22"},
        {"id":"u_primary","purpose":"USERNAME","type":"STRING","value":"ops"},
        {"id":"password","type":"CONCEALED","value":"old-pw"}
    ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "orig.json", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "old-pw");

    // 1. CLI SERVER with valid explicit id:"password" + omitted-value backup field labeled "Password" stays healthy (`F1197`).
    let cli_update = r#"[{"id":"s2","category":"SERVER","title":"Prod Box 1197","fields":[
        {"id":"host","type":"STRING","value":"10.0.0.80"},
        {"id":"port","type":"STRING","value":"22"},
        {"id":"password","type":"CONCEALED","value":"new-pw"},
        {"id":"backup_pw","label":"Password","type":"CONCEALED"},
        {"id":"private_key","type":"SSHKEY","ssh_formats":{"openssh":{"private_key":"-----BEGIN OPENSSH PRIVATE KEY-----\nNEW-1197"}}},
        {"id":"backup_key","label":"Backup Private Key","type":"CONCEALED","value":""},
        {"id":"backup_key_ws","label":"Backup Private Key 2","type":"STRING","value":"   "},
        {"id":"u_primary","purpose":"USERNAME","type":"STRING","value":"ops"},
        {"id":"backup_user","label":"Username","type":"STRING"},
        {"id":"passphrase","label":"Passphrase","type":"CONCEALED"}
    ]}]"#;
    let parsed_cli = reg.parse_for_provider("onepassword", "cli_backup.json", cli_update.as_bytes()).unwrap();
    assert!(
        !parsed_cli.items[0].has_damaged_credentials,
        "unfilled label-inferred backup field excluded by explicit primary must stay healthy (`F1197`)"
    );
    let r = commit_migration(&mut store, &parsed_cli.items, &opts).report;
    assert_eq!((r.updated_count, r.failed_count), (1, 0));
    assert_eq!(store.items[0].password, "new-pw");

    // 2. 1PUX Server with valid id:"password" + unfilled custom "Password" backup stays healthy (`F1197`).
    let pux_update = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"s3","categoryUuid":"110","overview":{"title":"Prod Box 1197"},
        "details":{"sections":[{"fields":[
            {"id":"host","title":"Hostname","value":{"string":"10.0.0.80"}},
            {"id":"port","title":"Port","value":{"string":"22"}},
            {"id":"password","title":"Password","value":{"concealed":"pux-pw"}},
            {"id":"backup_pw","title":"Password"}
        ]}]}
    }]}]}]}"#;
    let parsed_pux = reg.parse_for_provider("onepassword", "pux_backup.1pux", pux_update.as_bytes()).unwrap();
    assert!(!parsed_pux.items[0].has_damaged_credentials);

    // 2b. 1PUX Server with details.password + sshKey(metadata.publicKey) + unfilled label backup fields stays healthy (`F1197`).
    let pux_ssh_update = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"s3b","categoryUuid":"114","overview":{"title":"SSH Key 1197"},
        "details":{
            "password":"top-pw",
            "sections":[{"fields":[
                {"id":"private_key","title":"Private Key","value":{"sshKey":{"privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nPUX-1197","metadata":{"publicKey":"ssh-ed25519 AAAAC3Nza1197"}}}},
                {"id":"backup_pw","title":"Password"},
                {"id":"backup_pub","title":"Backup Public Key","value":{"string":""}}
            ]}]
        }
    }]}]}]}"#;
    let parsed_pux_ssh = reg.parse_for_provider("onepassword", "pux_ssh_backup.1pux", pux_ssh_update.as_bytes()).unwrap();
    assert!(!parsed_pux_ssh.items[0].has_damaged_credentials);
    assert_eq!(parsed_pux_ssh.items[0].dev_meta.ssh_public_key, "ssh-ed25519 AAAAC3Nza1197");

    // 3. Negative controls: WITHOUT a valid higher-priority primary, missing label-inferred password STILL marks damaged!
    let damaged_only_label = r#"[{"id":"s4","category":"SERVER","title":"Prod Box 1197","fields":[
        {"id":"host","type":"STRING","value":"10.0.0.80"},
        {"id":"port","type":"STRING","value":"22"},
        {"id":"backup_pw","label":"Password","type":"CONCEALED"}
    ]}]"#;
    assert!(
        reg.parse_for_provider("onepassword", "no_primary.json", damaged_only_label.as_bytes()).unwrap().items[0].has_damaged_credentials,
        "without higher-priority primary, missing Password field must still mark damaged"
    );

    // Missing explicit id:"password" STILL marks damaged even when backup has a value!
    let damaged_primary = r#"[{"id":"s5","category":"SERVER","title":"Prod Box 1197","fields":[
        {"id":"host","type":"STRING","value":"10.0.0.80"},
        {"id":"port","type":"STRING","value":"22"},
        {"id":"password","type":"CONCEALED"},
        {"id":"backup_pw","label":"Password","type":"CONCEALED","value":"fallback-pw"}
    ]}]"#;
    assert!(
        reg.parse_for_provider("onepassword", "bad_primary.json", damaged_primary.as_bytes()).unwrap().items[0].has_damaged_credentials,
        "missing explicit id:password must still mark damaged"
    );
}

#[test]
fn live_op_cli_rejects_non_json_unicode_whitespace_around_documents() {
    let reg = crate::MigrationRegistry::default();
    let valid_obj = r#"{"id":"l1","category":"LOGIN","title":"StrictWS","urls":[{"href":"https://ws.example","primary":true}],"fields":[{"purpose":"USERNAME","value":"alice"},{"purpose":"PASSWORD","value":"pw"}]}"#;
    for (name, raw) in [
        ("trailing_form_feed_F1198", format!("{valid_obj}\u{000C}")),
        ("leading_form_feed_F1198", format!("\u{000C}{valid_obj}")),
        ("trailing_nbsp_F1198", format!("{valid_obj}\u{00A0}")),
        ("trailing_line_sep_F1198", format!("{valid_obj}\u{2028}")),
    ] {
        let framed = crate::providers::onepassword::op_cli_record(raw.as_bytes(), 0).unwrap();
        let err = reg.parse_for_provider("onepassword", "op_ws.json", &framed);
        assert!(err.is_err(), "{name}: non-JSON whitespace must reject batch (`F1198`), got: {err:?}");
    }

    // Raw JSON (non-framed 1Password & CXF) must also reject non-JSON Unicode leading whitespace (`F1198`).
    assert!(reg.parse_for_provider("onepassword", "raw_ws.json", format!("\u{000C}[{valid_obj}]").as_bytes()).is_err());
    let valid_cxf = r#"{"version":{"major":0,"minor":0},"exporter":"test","timestamp":1,"accounts":[{"id":"a1","userName":"u","email":"u@example.com","collections":[],"items":[]}]}"#;
    assert!(reg.parse_for_provider("cxf", "ws.cxf", format!("\u{000C}{valid_cxf}").as_bytes()).is_err());
    assert!(reg.parse_for_provider("apple_passwords", "ws.cxf", format!("\u{00A0}{valid_cxf}").as_bytes()).is_err());

    // Positive control: standard RFC 8259 whitespace (space, tab, CR, LF) remains accepted.
    let ok_framed = crate::providers::onepassword::op_cli_record(format!(" \t{valid_obj}\r\n").as_bytes(), 0).unwrap();
    let parsed = reg.parse_for_provider("onepassword", "op_ws_ok.json", &ok_framed).unwrap();
    assert_eq!(parsed.items.len(), 1);
}

#[test]
fn cxf_secure_note_password_with_blank_field_type_stays_protected_in_mixed_login() {
    let reg = crate::MigrationRegistry::default();
    let doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"mix1","title":"Mixed Login Note",
        "scope":{"urls":["https://mix1201.example"]},
        "credentials":[
            {"type":"basic-auth","username":"alice","password":"login-pw"},
            {"type":"custom-fields","id":"keyfold.meta.note","label":"Keyfold Secure Note","fields":[
                {"label":"password","fieldType":" ","value":"secret-note-pw-1"},
                {"label":"password","fieldType":" ","value":"secret-note-pw-2"}
            ]}
        ]
    }]}]}"#;
    let parsed = reg.parse_for_provider("cxf", "mix1201.cxf", doc.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 1);
    assert_eq!(parsed.items[0].item_kind, "login");
    let pw_fields: Vec<_> = parsed.items[0]
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.value.starts_with("secret-note-pw-"))
        .collect();
    assert_eq!(pw_fields.len(), 2, "both password fields must be preserved");
    for f in pw_fields {
        assert_eq!(
            f.field_type, "password",
            "blank fieldType on Secure Note password must stay concealed regardless of field order (`F1201`), got: {f:?}"
        );
    }
}

#[test]
fn onepux_alias_selected_ssh_key_reserves_paired_public_key_slot_accurately() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"k0","categoryUuid":"114","overview":{"title":"Custom SSH 1202"},
        "details":{"sections":[{"fields":[
            {"id":"k_main","title":"Main SSH","value":{"sshKey":{"privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nOLD-1202","metadata":{"publicKey":"ssh-ed25519 AAAAOLD1202"}}}}
        ]}]}
    }]}]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "orig1202.1pux", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].dev_meta.ssh_public_key, "ssh-ed25519 AAAAOLD1202");

    // 1. Custom-ID `value.sshKey` (`Alias`) selected as primary with valid `metadata.publicKey`
    //    plus an unfilled optional `"Backup Public Key"` MUST stay healthy and overwrite cleanly (`F1202`).
    let update = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"k1","categoryUuid":"114","overview":{"title":"Custom SSH 1202"},
        "details":{"sections":[{"fields":[
            {"id":"k_main","title":"Main SSH","value":{"sshKey":{"privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nNEW-1202","metadata":{"publicKey":"ssh-ed25519 AAAANEW1202"}}}},
            {"id":"backup_pub","title":"Backup Public Key","value":{"string":""}},
            {"id":"backup_pub_nil","title":"Backup Public Key 2"}
        ]}]}
    }]}]}]}"#;
    let parsed_update = reg.parse_for_provider("onepassword", "upd1202.1pux", update.as_bytes()).unwrap();
    assert!(
        !parsed_update.items[0].has_damaged_credentials,
        "alias-selected 1PUX sshKey with paired publicKey must reserve PublicKey against unfilled label backup (`F1202`)"
    );
    let r = commit_migration(&mut store, &parsed_update.items, &opts).report;
    assert_eq!((r.updated_count, r.failed_count), (1, 0));
    assert_eq!(store.items[0].dev_meta.ssh_public_key, "ssh-ed25519 AAAANEW1202");

    // 2. Negative control: when the SELECTED primary private key does NOT supply a publicKey
    //    (e.g. an earlier `k_main` without publicKey, or an explicit scalar `id:"private_key"`),
    //    a SECOND unselected `k_backup` sshKey's `metadata.publicKey` must NOT reserve `PublicKey`!
    let unselected_backup_with_pub = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"k2","categoryUuid":"114","overview":{"title":"Custom SSH 1202"},
        "details":{"sections":[{"fields":[
            {"id":"k_main","title":"Main SSH","value":{"sshKey":{"privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nONLY-PRIV"}}},
            {"id":"k_backup","title":"Backup SSH","value":{"sshKey":{"privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nBACKUP-PRIV","metadata":{"publicKey":"ssh-ed25519 AAAABACKUP"}}}},
            {"id":"pub_field","title":"Public Key","value":{"string":""}}
        ]}]}
    }]}]}]}"#;
    let parsed_unselected = reg
        .parse_for_provider("onepassword", "unselected1202.1pux", unselected_backup_with_pub.as_bytes())
        .unwrap();
    assert!(
        parsed_unselected.items[0].has_damaged_credentials,
        "unselected second sshKey must not reserve PublicKey slot (`F1202`)"
    );

    let scalar_primary_plus_alias_backup = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"k3","categoryUuid":"114","overview":{"title":"Custom SSH 1202"},
        "details":{"sections":[{"fields":[
            {"id":"k_backup","title":"Backup SSH","value":{"sshKey":{"privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nBACKUP-PRIV","metadata":{"publicKey":"ssh-ed25519 AAAABACKUP"}}}},
            {"id":"private_key","title":"Private Key","value":{"concealed":"-----BEGIN OPENSSH PRIVATE KEY-----\nSCALAR-ID"}},
            {"id":"pub_field","title":"Public Key","value":{"string":""}}
        ]}]}
    }]}]}]}"#;
    let parsed_scalar = reg
        .parse_for_provider("onepassword", "scalar1202.1pux", scalar_primary_plus_alias_backup.as_bytes())
        .unwrap();
    assert!(
        parsed_scalar.items[0].has_damaged_credentials,
        "alias sshKey overridden by scalar id:private_key must not reserve PublicKey slot (`F1202`)"
    );
}

#[test]
fn cxf_placeholder_basic_auth_preserves_same_host_different_port_without_widening_scope() {
    let reg = crate::MigrationRegistry::default();
    let doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"ssh-ports","title":"Bastion Ports",
        "scope":{"urls":["https://srv.example:22"]},
        "credentials":[
            {"type":"ssh-key","privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nKEY-1204"},
            {"type":"basic-auth","urls":["https://srv.example:2222"]}
        ]
    }]}]}"#;
    let parsed = reg.parse_for_provider("cxf", "ports1204.cxf", doc.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 1);
    let item = &parsed.items[0];
    assert_eq!(item.item_kind, "server");
    assert_eq!(item.dev_meta.host, "srv.example");
    assert_eq!(item.dev_meta.port, "22");
    assert!(item.domains.is_empty(), "server items must keep autofill domains empty");
    let extra_urls: Vec<&str> = item
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "url" && f.label == "Additional URL")
        .map(|f| f.value.as_str())
        .collect();
    assert!(
        extra_urls.iter().any(|u| u.contains("srv.example:2222")),
        "same-host different-port placeholder URL must be preserved via Additional URL (`F1204`), got: {extra_urls:?}"
    );
    assert!(
        !extra_urls.iter().any(|u| u.contains("srv.example:22") && !u.contains("2222")),
        "same-host same-port URL must not be duplicated"
    );

    // Login item with primary `basic-auth` URL + placeholder `basic-auth` carrying a portless
    // duplicate (covered by `domains`), explicit-port URLs (not stored in Login `domains`, `F1210`),
    // and foreign-host URLs must preserve every unsaved port without widening `domains`.
    let login_doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"login-ports","title":"Admin Panel",
        "credentials":[
            {"type":"basic-auth","username":"ops","password":"pw","urls":["https://app.example"]},
            {"type":"basic-auth","urls":["https://app.example","https://app.example:8443","https://app.example:8443","https://other.example:9443"]}
        ]
    }]}]}"#;
    let parsed_login = reg.parse_for_provider("cxf", "login_ports1204.cxf", login_doc.as_bytes()).unwrap();
    assert_eq!(parsed_login.items[0].domains, vec!["app.example"]);
    let login_extra_urls: Vec<&str> = parsed_login.items[0]
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "url" && f.label == "Additional URL")
        .map(|f| f.value.as_str())
        .collect();
    assert_eq!(
        login_extra_urls,
        vec!["https://app.example:8443", "https://other.example:9443"]
    );
}

#[test]
fn detect_password_file_distinguishes_raw_onepassword_json_from_cxf() {
    let raw_export_data = br#"{"accounts":[{"attrs":{"name":"Personal","email":"a@b.com"},"vaults":[{"attrs":{"name":"Private"},"items":[{"uuid":"i1","categoryUuid":"001","overview":{"title":"Bank","url":"https://bank.example"},"details":{"loginFields":[{"designation":"username","value":"alice"},{"designation":"password","value":"pw-1205"}]}}]}]}]}"#;
    let detected = crate::providers::detect_password_file("export.data.json", raw_export_data);
    assert_eq!(
        detected,
        crate::MigrationSourceId::OnePassword,
        "raw 1Password export.data JSON must route to OnePassword, not empty CXF (`F1205`)"
    );
    let reg = crate::MigrationRegistry::default();
    let preview = reg
        .parse_for_provider(detected.as_str(), "export.data.json", raw_export_data)
        .unwrap();
    assert_eq!(preview.items.len(), 1);
    assert_eq!(preview.items[0].password, "pw-1205");

    // Single-object `op` CLI JSON must also route to OnePassword (`F1205`).
    let single_op = br#"{"id":"op1","category":"LOGIN","title":"OpItem","urls":[{"href":"https://op.example","primary":true}],"fields":[{"purpose":"USERNAME","value":"bob"},{"purpose":"PASSWORD","value":"op-pw"}]}"#;
    assert_eq!(
        crate::providers::detect_password_file("item.json", single_op),
        crate::MigrationSourceId::OnePassword
    );

    // Positive controls: CXF v1 and versionless CXF (`accounts[].items`) stay CredentialExchange.
    let cxf_doc = br#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[]}]}"#;
    assert_eq!(
        crate::providers::detect_password_file("export.json", cxf_doc),
        crate::MigrationSourceId::CredentialExchange
    );
    let cxf_no_ver = br#"{"accounts":[{"id":"a1","items":[]}]}"#;
    assert_eq!(
        crate::providers::detect_password_file("export.json", cxf_no_ver),
        crate::MigrationSourceId::CredentialExchange
    );
}

#[test]
fn cxf_server_url_with_space_in_path_preserves_port() {
    let reg = crate::MigrationRegistry::default();
    let doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"ssh-space","title":"Space Path Server",
        "scope":{"urls":["https://srv.example:2222/Some Folder"]},
        "credentials":[
            {"type":"ssh-key","privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nKEY-1206"}
        ]
    }]}]}"#;
    let parsed = reg.parse_for_provider("cxf", "space1206.cxf", doc.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 1);
    let item = &parsed.items[0];
    assert_eq!(item.item_kind, "server");
    assert_eq!(item.dev_meta.host, "srv.example");
    assert_eq!(
        item.dev_meta.port, "2222",
        "space inside URL path must not drop server port 2222 (`F1206`)"
    );
}

#[test]
fn cxf_extra_editable_member_with_empty_container_value_marks_damaged() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let orig = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"l0","title":"ExtraEditable",
        "scope":{"urls":["https://extra1207.example"]},
        "credentials":[{"type":"basic-auth","username":"alice","password":"old-healthy-pw"}]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "orig1207.cxf", orig.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "old-healthy-pw");

    for (name, bad_val) in [
        ("empty_array", "[]"),
        ("empty_object", "{}"),
        ("null_value", "null"),
    ] {
        let bad = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"l1","title":"ExtraEditable",
                "scope":{{"urls":["https://extra1207.example"]}},
                "credentials":[{{
                    "type":"basic-auth","username":"alice","password":"overwrite-attempt",
                    "recovery":{{"fieldType":"concealed-string","value":{bad_val}}}
                }}]
            }}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "bad1207.cxf", bad.as_bytes()).unwrap();
        assert!(
            parsed.items[0].has_damaged_credentials,
            "{name}: malformed editable extra member must mark has_damaged_credentials (`F1207`)"
        );
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name} must not overwrite healthy password");
        assert_eq!(store.items[0].password, "old-healthy-pw");
    }

    // Positive control: deliberate empty string `""` in extra editable member remains healthy.
    let ok = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"l2","title":"ExtraEditable",
        "scope":{"urls":["https://extra1207.example"]},
        "credentials":[{
            "type":"basic-auth","username":"alice","password":"clean-updated-pw",
            "recovery":{"fieldType":"concealed-string","value":""}
        }]
    }]}]}"#;
    let parsed_ok = reg.parse_for_provider("cxf", "ok1207.cxf", ok.as_bytes()).unwrap();
    assert!(!parsed_ok.items[0].has_damaged_credentials);
    let r = commit_migration(&mut store, &parsed_ok.items, &opts).report;
    assert_eq!((r.updated_count, r.failed_count), (1, 0));
    assert_eq!(store.items[0].password, "clean-updated-pw");
}

#[test]
fn cxf_mixed_ssh_and_passkey_preserves_explicit_port_on_passkey_site() {
    let reg = crate::MigrationRegistry::default();
    let pk = keyfold_crypto::create_passkey_credential("backup.example", true).unwrap();
    let pk_b64 = crate::base64url_encode(pk.private_key_pkcs8.as_der());
    let cred_b64 = crate::base64url_encode(&pk.credential_id);
    let handle_b64 = crate::base64url_encode(b"handle-1208");

    let doc = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
            "id":"mix-ssh-pk","title":"Mixed Server 1208",
            "scope":{{"urls":["https://prod.example:22","https://backup.example:2222"]}},
            "credentials":[
                {{"type":"ssh-key","privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nKEY-1208"}},
                {{"type":"basic-auth","urls":["https://backup.example:2222"]}},
                {{"type":"passkey","credentialId":"{cred_b64}","rpId":"backup.example","userName":"ops","userHandle":"{handle_b64}","key":"{pk_b64}"}}
            ]
        }}]}}]}}"#
    );
    let parsed = reg.parse_for_provider("cxf", "mix1208.cxf", doc.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 2, "must emit Server + isolated Passkey Login");

    let server = parsed.items.iter().find(|i| i.item_kind == "server").expect("server item");
    let pk_login = parsed.items.iter().find(|i| i.item_kind == "login").expect("passkey login");
    assert_eq!(server.dev_meta.host, "prod.example");
    assert_eq!(server.dev_meta.port, "22");
    assert!(server.domains.is_empty(), "server autofill domains must stay empty");
    assert_eq!(pk_login.domains, vec!["backup.example"]);

    let server_urls: Vec<&str> = server
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "url")
        .map(|f| f.value.as_str())
        .collect();
    assert!(
        server_urls.iter().any(|u| u.contains("backup.example:2222")),
        "explicit port 2222 on passkey-covered site must be preserved via WholeUrls::show (`F1208`), got: {server_urls:?}"
    );

    // Negative control: when the passkey-covered site carries NO explicit port, do not emit a redundant Server URL.
    let no_port_doc = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
            "id":"mix-ssh-pk-noport","title":"Mixed Server NoPort",
            "scope":{{"urls":["https://prod.example:22","https://backup.example"]}},
            "credentials":[
                {{"type":"ssh-key","privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nKEY-1208"}},
                {{"type":"passkey","credentialId":"{cred_b64}","rpId":"backup.example","userName":"ops","userHandle":"{handle_b64}","key":"{pk_b64}"}}
            ]
        }}]}}]}}"#
    );
    let parsed_np = reg.parse_for_provider("cxf", "mix1208_np.cxf", no_port_doc.as_bytes()).unwrap();
    let server_np = parsed_np.items.iter().find(|i| i.item_kind == "server").expect("server item");
    assert!(
        server_np.sections.iter().flat_map(|s| &s.fields).all(|f| f.field_type != "url"),
        "portless passkey-covered site should stay solely on the split passkey login"
    );
}

#[test]
fn onepassword_server_host_preserves_explicit_port_over_default_22() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // Seed an existing prod.example:22 server.
    let existing = r#"[{"id":"s0","category":"SERVER","title":"Prod Host","fields":[
        {"id":"hostname","type":"STRING","value":"prod.example"},
        {"id":"port","type":"STRING","value":"22"},
        {"id":"password","type":"CONCEALED","value":"port22-secret"}
    ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "s0.json", existing.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items.len(), 1);
    assert_eq!(store.items[0].dev_meta.port, "22");

    // 1. CLI Server: custom Host first + explicit `id:"hostname"` = `prod.example:2222` second (no Port field)
    //    MUST preserve port 2222 (not default 22) and MUST NOT collide with / overwrite prod.example:22 (`F1209`).
    let cli_doc = r#"[{"id":"s1","category":"SERVER","title":"Prod Host","fields":[
        {"id":"custom_host","label":"Host","type":"STRING","value":"backup.example:2200"},
        {"id":"hostname","label":"Hostname","type":"STRING","value":"prod.example:2222"},
        {"id":"password","type":"CONCEALED","value":"port2222-secret"}
    ]}]"#;
    let parsed_cli = reg.parse_for_provider("onepassword", "s1.json", cli_doc.as_bytes()).unwrap();
    assert_eq!(parsed_cli.items[0].dev_meta.host, "prod.example");
    assert_eq!(
        parsed_cli.items[0].dev_meta.port, "2222",
        "1Password CLI server hostname with explicit port must preserve 2222 instead of defaulting to 22 (`F1209`)"
    );
    let r = commit_migration(&mut store, &parsed_cli.items, &opts).report;
    assert_eq!((r.imported_count, r.updated_count, r.failed_count), (1, 0, 0));
    assert_eq!(store.items.len(), 2);

    // 2. 1PUX Server: `id:"hostname"` = `ssh://pux.example:2222` without Port field preserves 2222 (`F1209`).
    let pux_doc = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"p1","categoryUuid":"110","overview":{"title":"PUX Box"},
        "details":{"sections":[{"fields":[
            {"id":"custom_host","title":"Host","value":{"string":"alt.example:2201"}},
            {"id":"hostname","title":"Hostname","value":{"string":"ssh://pux.example:2222"}}
        ]}]}
    }]}]}]}"#;
    let parsed_pux = reg.parse_for_provider("onepassword", "p1.1pux", pux_doc.as_bytes()).unwrap();
    assert_eq!(parsed_pux.items[0].dev_meta.host, "pux.example");
    assert_eq!(parsed_pux.items[0].dev_meta.port, "2222");

    // 3. Explicit Port field wins over inline hostname port, while differing inline port is kept in Server URL.
    let cli_conflict_port = r#"[{"id":"s2","category":"SERVER","title":"Dual Port","fields":[
        {"id":"hostname","type":"STRING","value":"dual.example:2222"},
        {"id":"port","type":"STRING","value":"2200"}
    ]}]"#;
    let parsed_dual = reg.parse_for_provider("onepassword", "s2.json", cli_conflict_port.as_bytes()).unwrap();
    assert_eq!(parsed_dual.items[0].dev_meta.host, "dual.example");
    assert_eq!(parsed_dual.items[0].dev_meta.port, "2200");
    assert!(
        parsed_dual.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "url" && f.value.contains("dual.example:2222")),
        "differing inline hostname port must be preserved when an explicit Port field also exists (`F1209`)"
    );

    // 4. 1Password CSV Server URL with explicit port preserves 2222.
    let csv = "Title,Type,URL,Username,Password\nCSV Box,Server,https://csv-srv.example:2222,ops,pw\n";
    let parsed_csv = reg.parse_for_provider("onepassword", "srv.csv", csv.as_bytes()).unwrap();
    assert_eq!(parsed_csv.items[0].dev_meta.host, "csv-srv.example");
    assert_eq!(parsed_csv.items[0].dev_meta.port, "2222");
}

#[test]
fn cxf_login_scope_and_placeholder_preserves_unsaved_explicit_port() {
    let reg = crate::MigrationRegistry::default();
    let doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"login-1210","title":"App Portal",
        "scope":{"urls":["https://app.example:443","https://app.example:8443"]},
        "credentials":[
            {"type":"basic-auth","username":"alice","password":"pw"},
            {"type":"basic-auth","urls":["https://app.example:8443"]}
        ]
    }]}]}"#;
    let parsed = reg.parse_for_provider("cxf", "login1210.cxf", doc.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 1);
    let item = &parsed.items[0];
    assert_eq!(item.item_kind, "login");
    assert_eq!(item.domains, vec!["app.example"]);
    let extra_urls: Vec<&str> = item
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "url" && f.label == "Additional URL")
        .map(|f| f.value.as_str())
        .collect();
    assert!(
        extra_urls.iter().any(|u| u.contains("app.example:8443")),
        "Login does not store ports in domains, so placeholder explicit port 8443 must be preserved via Additional URL (`F1210`), got: {extra_urls:?}"
    );
}

#[test]
fn onepassword_multiline_url_preserves_separator_only_bad_line_and_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = "Title,URL,Username,Password\nBank,https://bank.example,alice,old-healthy-pw\n";
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "healthy.csv", healthy.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "old-healthy-pw");

    for (name, url_cell) in [
        ("leading_sep_line", ";\nhttps://bank.example"),
        ("trailing_sep_line", "https://bank.example\n, ;"),
    ] {
        let bad = format!("Title,URL,Username,Password\nBank,\"{url_cell}\",alice,overwrite-attempt\n");
        let parsed = reg.parse_for_provider("onepassword", "bad1211.csv", bad.as_bytes()).unwrap();
        assert!(
            parsed.items[0].has_damaged_credentials,
            "{name}: separator-only line alongside valid URL must mark damaged (`F1211`)"
        );
        assert!(
            parsed.items[0]
                .sections
                .iter()
                .flat_map(|s| &s.fields)
                .any(|f| f.field_type == "password" && f.label == "Original URL"),
            "{name}: separator-only line must be preserved as protected Original URL (`F1211`)"
        );
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{name} must not overwrite healthy login");
        assert_eq!(store.items[0].password, "old-healthy-pw");
    }

    // Positive control: normal trailing separator on the SAME line (`https://bank.example; `) remains healthy.
    let trailing_ok = "Title,URL,Username,Password\nBank,\"https://bank.example; \",alice,updated-pw\n";
    let parsed_ok = reg.parse_for_provider("onepassword", "ok1211.csv", trailing_ok.as_bytes()).unwrap();
    assert!(!parsed_ok.items[0].has_damaged_credentials);
    let r = commit_migration(&mut store, &parsed_ok.items, &opts).report;
    assert_eq!((r.updated_count, r.failed_count), (1, 0));
    assert_eq!(store.items[0].password, "updated-pw");
}

#[test]
fn onepassword_server_url_splits_before_preserving_conflicting_port() {
    let reg = crate::MigrationRegistry::default();
    let combined = "ssh://prod.example:2222/;ssh://alice:secret@backup.example/";

    // 1. 1PUX Server with unsplit multi-URL in `overview.url` + explicit Port 22 + no structured Host.
    let pux = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{{
            "uuid":"s1212-pux","categoryUuid":"110",
            "overview":{{"title":"Split Srv PUX","url":"{combined}"}},
            "details":{{"sections":[{{"fields":[
                {{"id":"port","title":"Port","value":{{"string":"22"}}}}
            ]}}]}}
        }}]}}]}}]}}"#
    );
    let parsed_pux = reg.parse_for_provider("onepassword", "s1212.1pux", pux.as_bytes()).unwrap();
    let item_pux = &parsed_pux.items[0];
    assert_eq!(item_pux.dev_meta.host, "prod.example");
    assert_eq!(item_pux.dev_meta.port, "22");
    let plain_fields_pux: Vec<_> = item_pux
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type != "password")
        .collect();
    assert!(
        plain_fields_pux.iter().all(|f| !f.value.contains("secret") && !f.value.contains("alice")),
        "plaintext fields must NEVER contain second URL's userinfo (`F1212`), got: {plain_fields_pux:?}"
    );
    assert!(
        plain_fields_pux.iter().any(|f| f.field_type == "url" && f.value == "ssh://prod.example:2222/"),
        "Server URL must preserve only the selected single address with port 2222 (`F1212`), got: {plain_fields_pux:?}"
    );

    // 2. CLI Server with the exact same unsplit multi-URL in `urls[0].href` + explicit Port 22.
    let cli = format!(
        r#"[{{"id":"s1212-cli","category":"SERVER","title":"Split Srv CLI",
            "urls":[{{"href":"{combined}","primary":true}}],
            "fields":[{{"id":"port","type":"STRING","value":"22"}}]}}]"#
    );
    let parsed_cli = reg.parse_for_provider("onepassword", "s1212.json", cli.as_bytes()).unwrap();
    let item_cli = &parsed_cli.items[0];
    assert_eq!(item_cli.dev_meta.host, "prod.example");
    assert_eq!(item_cli.dev_meta.port, "22");
    let plain_fields_cli: Vec<_> = item_cli
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type != "password")
        .collect();
    assert!(
        plain_fields_cli.iter().all(|f| !f.value.contains("secret") && !f.value.contains("alice")),
        "CLI plaintext fields must NEVER contain second URL's userinfo (`F1212`), got: {plain_fields_cli:?}"
    );
    assert!(
        plain_fields_cli.iter().any(|f| f.field_type == "url" && f.value == "ssh://prod.example:2222/"),
        "CLI Server URL must preserve only the selected single address with port 2222 (`F1212`), got: {plain_fields_cli:?}"
    );
}

#[test]
fn onepassword_server_binds_port_to_same_selected_address() {
    let reg = crate::MigrationRegistry::default();
    let multi = "ssh://bastion:2200;ssh://prod.example:2222";

    // 1. CSV Server: primary single-label `bastion:2200` precedes `prod.example:2222`;
    //    host and port bind to the primary valid endpoint while secondary stays in `Server URL` (`F1213`/`F1278`).
    let csv = format!("Title,Type,URL,Username,Password\nMultiBox,Server,\"{multi}\",ops,pw\n");
    let parsed_csv = reg.parse_for_provider("onepassword", "srv1213.csv", csv.as_bytes()).unwrap();
    assert_eq!(parsed_csv.items[0].dev_meta.host, "bastion");
    assert_eq!(
        parsed_csv.items[0].dev_meta.port, "2200",
        "CSV server port must come from the same primary endpoint that supplied dev_meta.host (`F1213`/`F1278`)"
    );
    assert!(
        parsed_csv.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.label == "Server URL" && f.value == "ssh://prod.example:2222")
    );

    // 2. 1PUX Server with the same URL list.
    let pux = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{{
            "uuid":"s1213-pux","categoryUuid":"110",
            "overview":{{"title":"MultiBox PUX","url":"{multi}"}},
            "details":{{"sections":[]}}
        }}]}}]}}]}}"#
    );
    let parsed_pux = reg.parse_for_provider("onepassword", "srv1213.1pux", pux.as_bytes()).unwrap();
    assert_eq!(parsed_pux.items[0].dev_meta.host, "bastion");
    assert_eq!(
        parsed_pux.items[0].dev_meta.port, "2200",
        "1PUX server port must come from the same primary endpoint that supplied dev_meta.host (`F1213`/`F1278`)"
    );

    // 3. CLI Server with the same URL list.
    let cli = format!(
        r#"[{{"id":"s1213-cli","category":"SERVER","title":"MultiBox CLI",
            "urls":[{{"href":"{multi}","primary":true}}],"fields":[]}}]"#
    );
    let parsed_cli = reg.parse_for_provider("onepassword", "srv1213.json", cli.as_bytes()).unwrap();
    assert_eq!(parsed_cli.items[0].dev_meta.host, "bastion");
    assert_eq!(
        parsed_cli.items[0].dev_meta.port, "2200",
        "CLI server port must come from the same primary endpoint that supplied dev_meta.host (`F1213`/`F1278`)"
    );

    // 3b. When first address is unparseable (e.g. socket URL), skip to next valid endpoint (`prod.example:2222`).
    let bad_first = "Title,Type,URL,Username,Password\nSkipBad,Server,\"ssh:///var/run/sock;ssh://prod.example:2222\",ops,pw\n";
    let parsed_skip = reg.parse_for_provider("onepassword", "srv1213_skip.csv", bad_first.as_bytes()).unwrap();
    assert_eq!(parsed_skip.items[0].dev_meta.host, "prod.example");
    assert_eq!(parsed_skip.items[0].dev_meta.port, "2222");

    // 4. Positive control: single-label-only server still extracts bastion:2200 cleanly.
    let single_csv = "Title,Type,URL,Username,Password\nBastionOnly,Server,ssh://bastion:2200,ops,pw\n";
    let parsed_single = reg.parse_for_provider("onepassword", "bastion.csv", single_csv.as_bytes()).unwrap();
    assert_eq!(parsed_single.items[0].dev_meta.host, "bastion");
    assert_eq!(parsed_single.items[0].dev_meta.port, "2200");
}

#[test]
fn cxf_placeholder_as_only_login_scope_preserves_explicit_port() {
    let reg = crate::MigrationRegistry::default();
    let doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"login-1214","title":"Sole Placeholder Port",
        "credentials":[
            {"type":"basic-auth","username":"alice","password":"pw"},
            {"type":"basic-auth","urls":["https://app.example:8443"]}
        ]
    }]}]}"#;
    let parsed = reg.parse_for_provider("cxf", "login1214.cxf", doc.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 1);
    let item = &parsed.items[0];
    assert_eq!(item.item_kind, "login");
    assert_eq!(item.domains, vec!["app.example"]);
    let extra_urls: Vec<&str> = item
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "url" && f.label == "Additional URL")
        .map(|f| f.value.as_str())
        .collect();
    assert_eq!(
        extra_urls,
        vec!["https://app.example:8443"],
        "placeholder URL promoted as sole login scope must still preserve explicit port 8443 (`F1214`)"
    );

    // Negative control: portless placeholder as sole scope does not add redundant Additional URL.
    let portless = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"login-1214-np","title":"Sole Placeholder NoPort",
        "credentials":[
            {"type":"basic-auth","username":"alice","password":"pw"},
            {"type":"basic-auth","urls":["https://app.example"]}
        ]
    }]}]}"#;
    let parsed_np = reg.parse_for_provider("cxf", "login1214_np.cxf", portless.as_bytes()).unwrap();
    assert_eq!(parsed_np.items[0].domains, vec!["app.example"]);
    assert!(
        parsed_np.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .all(|f| f.label != "Additional URL")
    );
}

#[test]
fn cxf_secondary_and_placeholder_invalid_urls_mark_damaged_and_block_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"l0","title":"Dual Login 1215",
        "scope":{"urls":["https://primary.example"]},
        "credentials":[{"type":"basic-auth","username":"alice","password":"old-healthy-pw"}]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "h1215.cxf", healthy.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "old-healthy-pw");

    // 1. Secondary `basic-auth` with invalid URL marks item damaged and refuses overwrite (`F1215`).
    let bad_secondary = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"l1","title":"Dual Login 1215",
        "scope":{"urls":["https://primary.example"]},
        "credentials":[
            {"type":"basic-auth","username":"alice","password":"overwrite-attempt"},
            {"type":"basic-auth","username":"bob","password":"bob-pw","urls":["https://backup.example:bad"]}
        ]
    }]}]}"#;
    let parsed_sec = reg.parse_for_provider("cxf", "sec1215.cxf", bad_secondary.as_bytes()).unwrap();
    assert_eq!(parsed_sec.items[0].domains, vec!["primary.example"]);
    assert!(
        parsed_sec.items[0].has_damaged_credentials,
        "invalid URL on secondary basic-auth must propagate to has_damaged_credentials (`F1215`)"
    );
    let r_sec = commit_migration(&mut store, &parsed_sec.items, &opts).report;
    assert_eq!((r_sec.updated_count, r_sec.failed_count), (0, 1));
    assert_eq!(store.items[0].password, "old-healthy-pw");

    // 2. Placeholder `basic-auth` with invalid URL alongside valid primary scope marks item damaged (`F1215`).
    let bad_placeholder = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"l2","title":"Dual Login 1215",
        "scope":{"urls":["https://primary.example"]},
        "credentials":[
            {"type":"basic-auth","username":"alice","password":"overwrite-attempt"},
            {"type":"basic-auth","urls":["https://backup.example:bad"]}
        ]
    }]}]}"#;
    let parsed_ph = reg.parse_for_provider("cxf", "ph1215.cxf", bad_placeholder.as_bytes()).unwrap();
    assert_eq!(parsed_ph.items[0].domains, vec!["primary.example"]);
    assert!(
        parsed_ph.items[0].has_damaged_credentials,
        "invalid URL on placeholder basic-auth must propagate to has_damaged_credentials (`F1215`)"
    );
    let r_ph = commit_migration(&mut store, &parsed_ph.items, &opts).report;
    assert_eq!((r_ph.updated_count, r_ph.failed_count), (0, 1));
    assert_eq!(store.items[0].password, "old-healthy-pw");
}

#[test]
fn cxf_same_named_vaults_disambiguate_stably_by_unique_account_id() {
    let reg = crate::MigrationRegistry::default();
    let acc_a = r#"{
        "id":"acct-a","fullName":"SharedDefault",
        "collections":[{"id":"col-work-a","title":"Work","items":[{"itemId":"ia1"}]}],
        "items":[
            {"id":"ia1","title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[{"type":"basic-auth","username":"ops","password":"pw-a"}]},
            {"id":"ia2","title":"LooseA","scope":{"urls":["https://a.example"]},"credentials":[{"type":"basic-auth","username":"u","password":"pa"}]}
        ]
    }"#;
    let acc_b = r#"{
        "id":"acct-b","fullName":"SharedDefault",
        "collections":[{"id":"col-work-b","title":"Work","items":[{"itemId":"ib1"}]}],
        "items":[
            {"id":"ib1","title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[{"type":"basic-auth","username":"ops","password":"pw-b"}]},
            {"id":"ib2","title":"LooseB","scope":{"urls":["https://b.example"]},"credentials":[{"type":"basic-auth","username":"u","password":"pb"}]}
        ]
    }"#;
    let doc_ab = format!(r#"{{"version":{{"major":1,"minor":0}},"accounts":[{acc_a},{acc_b}]}}"#);
    let doc_ba = format!(r#"{{"version":{{"major":1,"minor":0}},"accounts":[{acc_b},{acc_a}]}}"#);

    let p_ab = reg.parse_for_provider("cxf", "ab.cxf", doc_ab.as_bytes()).unwrap();
    let p_ba = reg.parse_for_provider("cxf", "ba.cxf", doc_ba.as_bytes()).unwrap();

    let vault_of = |p: &crate::MigrationPreview, id: &str| {
        p.items.iter().find(|i| i.source_id == id).unwrap().source_vault.clone()
    };
    assert_eq!(
        vault_of(&p_ab, "ia1"),
        vault_of(&p_ba, "ia1"),
        "acct-a Work collection must keep the same vault name when accounts order swaps (`F1216`)"
    );
    assert_eq!(
        vault_of(&p_ab, "ib1"),
        vault_of(&p_ba, "ib1"),
        "acct-b Work collection must keep the same vault name when accounts order swaps (`F1216`)"
    );
    assert_eq!(
        vault_of(&p_ab, "ia2"),
        vault_of(&p_ba, "ia2"),
        "uncollected acct-a default vault must keep the same name when accounts order swaps (`F1216`)"
    );
    assert_eq!(
        vault_of(&p_ab, "ib2"),
        vault_of(&p_ba, "ib2"),
        "uncollected acct-b default vault must keep the same name when accounts order swaps (`F1216`)"
    );
    assert_ne!(vault_of(&p_ab, "ia1"), vault_of(&p_ab, "ib1"));
}

#[test]
fn onepassword_structured_jump_host_and_endpoint_split_url_lists_without_leaking_credentials() {
    let reg = crate::MigrationRegistry::default();
    let cli_srv = r#"[{"id":"j1","category":"SERVER","title":"Jump List",
        "fields":[
            {"id":"hostname","type":"STRING","value":"srv.example"},
            {"id":"jump_host","type":"URL","value":"ssh://prod.example/;ssh://alice:secret@backup.example/"}
        ]}]"#;
    let parsed_srv = reg.parse_for_provider("onepassword", "jump1217.json", cli_srv.as_bytes()).unwrap();
    let srv = &parsed_srv.items[0];
    assert!(
        !srv.dev_meta.jump_host.contains("secret"),
        "jump_host must NEVER contain plaintext password from second URL (`F1217`), got: {:?}",
        srv.dev_meta.jump_host
    );
    assert!(
        srv.sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.label == "URL Credentials" && f.value.contains("alice:secret@backup.example")),
        "second URL credentials from jump_host must be preserved in protected URL Credentials (`F1217`)"
    );

    let cli_api = r#"[{"id":"a1","category":"API_CREDENTIAL","title":"Endpoint List",
        "fields":[
            {"id":"credential","type":"CONCEALED","value":"tok-1217"},
            {"id":"endpoint","type":"URL","value":"https://api.example/;https://alice:secret@backup.example/"}
        ]}]"#;
    let parsed_api = reg.parse_for_provider("onepassword", "api1217.json", cli_api.as_bytes()).unwrap();
    let api = &parsed_api.items[0];
    assert!(
        !api.dev_meta.endpoint.contains("secret"),
        "endpoint must NEVER contain plaintext password from second URL (`F1217`), got: {:?}",
        api.dev_meta.endpoint
    );
    assert!(
        api.sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.label == "URL Credentials" && f.value.contains("alice:secret@backup.example")),
        "second URL credentials from endpoint must be preserved in protected URL Credentials (`F1217`)"
    );
}

#[test]
fn onepassword_server_invalid_inline_port_marks_damaged_and_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = r#"[{"id":"s0","category":"SERVER","title":"Port70k",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":"22"},
            {"id":"password","type":"CONCEALED","value":"old-healthy-pw"}
        ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "h1218.json", healthy.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "old-healthy-pw");

    let bad_cli = r#"[{"id":"s1","category":"SERVER","title":"Port70k",
        "fields":[
            {"id":"custom_host","label":"Host","type":"STRING","value":"backup.example"},
            {"id":"hostname","type":"STRING","value":"prod.example:70000"},
            {"id":"password","type":"CONCEALED","value":"overwrite-attempt"}
        ]}]"#;
    let parsed_bad = reg.parse_for_provider("onepassword", "bad1218.json", bad_cli.as_bytes()).unwrap();
    assert!(
        parsed_bad.items[0].has_damaged_credentials,
        "explicit invalid inline port `:70000` on server hostname must mark damaged (`F1218`)"
    );
    let r = commit_migration(&mut store, &parsed_bad.items, &opts).report;
    assert_eq!((r.updated_count, r.failed_count), (0, 1));
    assert_eq!(store.items[0].password, "old-healthy-pw");
}

#[test]
fn onepassword_server_with_structured_host_reconciles_explicit_port_from_matching_url() {
    let reg = crate::MigrationRegistry::default();
    // 1. CLI Server: structured hostname="prod.example", no Port field, URL="ssh://prod.example:2222".
    let cli = r#"[{"id":"s1219","category":"SERVER","title":"HostPlusUrl",
        "urls":[{"href":"ssh://prod.example:2222","primary":true}],
        "fields":[{"id":"hostname","type":"STRING","value":"prod.example"}]}]"#;
    let parsed_cli = reg.parse_for_provider("onepassword", "s1219.json", cli.as_bytes()).unwrap();
    assert_eq!(parsed_cli.items[0].dev_meta.host, "prod.example");
    assert_eq!(
        parsed_cli.items[0].dev_meta.port, "2222",
        "matching-host URL port 2222 must populate dev_meta.port when structured hostname has no port (`F1219`)"
    );

    // 2. 1PUX Server: structured hostname="prod.example", no Port field, overview.url="ssh://prod.example:2222".
    let pux = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"p1219","categoryUuid":"110",
        "overview":{"title":"HostPlusUrl PUX","url":"ssh://prod.example:2222"},
        "details":{"sections":[{"fields":[{"id":"hostname","title":"Hostname","value":{"string":"prod.example"}}]}]}
    }]}]}]}"#;
    let parsed_pux = reg.parse_for_provider("onepassword", "p1219.1pux", pux.as_bytes()).unwrap();
    assert_eq!(parsed_pux.items[0].dev_meta.host, "prod.example");
    assert_eq!(parsed_pux.items[0].dev_meta.port, "2222");

    // 3. When explicit Port="22" is also present, keep port="22" and preserve differing URL port in Server URL.
    let cli_dual = r#"[{"id":"s1219b","category":"SERVER","title":"HostPlusUrlDual",
        "urls":[{"href":"ssh://prod.example:2222","primary":true}],
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":"22"}
        ]}]"#;
    let parsed_dual = reg.parse_for_provider("onepassword", "s1219b.json", cli_dual.as_bytes()).unwrap();
    assert_eq!(parsed_dual.items[0].dev_meta.port, "22");
    assert!(
        parsed_dual.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "url" && f.value == "ssh://prod.example:2222"),
        "differing matching-host URL port must be preserved as Server URL (`F1219`)"
    );
}

#[test]
fn cxf_login_primary_and_scope_urls_preserve_explicit_port_without_placeholder() {
    let reg = crate::MigrationRegistry::default();
    let scope_doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"l1220a","title":"Scope Port Login",
        "scope":{"urls":["https://app.example:8443"]},
        "credentials":[{"type":"basic-auth","username":"alice","password":"pw"}]
    }]}]}"#;
    let parsed_scope = reg.parse_for_provider("cxf", "s1220.cxf", scope_doc.as_bytes()).unwrap();
    assert_eq!(parsed_scope.items[0].domains, vec!["app.example"]);
    assert!(
        parsed_scope.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "url" && f.value == "https://app.example:8443"),
        "Login scope URL with explicit port 8443 must be preserved via Additional URL (`F1220`)"
    );

    let cred_doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"l1220b","title":"Cred Port Login",
        "credentials":[{"type":"basic-auth","username":"bob","password":"pw","urls":["https://panel.example:9443"]}]
    }]}]}"#;
    let parsed_cred = reg.parse_for_provider("cxf", "c1220.cxf", cred_doc.as_bytes()).unwrap();
    assert_eq!(parsed_cred.items[0].domains, vec!["panel.example"]);
    assert!(
        parsed_cred.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "url" && f.value == "https://panel.example:9443"),
        "Login primary basic-auth URL with explicit port 9443 must be preserved via Additional URL (`F1220`)"
    );

    // Positive control: portless Login URL must NOT emit a redundant Additional URL.
    let plain_doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"l1220c","title":"Plain Login",
        "scope":{"urls":["https://plain.example"]},
        "credentials":[{"type":"basic-auth","username":"carol","password":"pw"}]
    }]}]}"#;
    let parsed_plain = reg.parse_for_provider("cxf", "p1220.cxf", plain_doc.as_bytes()).unwrap();
    assert!(
        parsed_plain.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .all(|f| f.field_type != "url")
    );
}

#[test]
fn onepassword_structured_server_host_list_preserves_additional_endpoints() {
    let reg = crate::MigrationRegistry::default();

    // 1. CLI Server: custom Host precedes explicit `id: "hostname"` carrying multiple endpoints.
    let cli = r#"[{
        "id":"s1221-cli","category":"SERVER","title":"Multi Host CLI",
        "fields":[
            {"id":"custom_host","label":"Host","type":"STRING","value":"custom.example"},
            {"id":"hostname","label":"Hostname","type":"STRING","value":"prod.example;backup.example:2222;dr.example"},
            {"id":"username","type":"STRING","value":"ops"}
        ]
    }]"#;
    let parsed_cli = reg.parse_for_provider("onepassword", "s1221.json", cli.as_bytes()).unwrap();
    let item = &parsed_cli.items[0];
    assert_eq!(item.dev_meta.host, "prod.example");
    assert_eq!(item.dev_meta.port, "22");
    assert!(!item.has_damaged_credentials);
    let url_vals: Vec<&str> = item
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "url")
        .map(|f| f.value.as_str())
        .collect();
    assert!(
        url_vals.contains(&"backup.example:2222"),
        "additional structured server endpoint with port must be preserved (`F1221`), got: {url_vals:?}"
    );
    assert!(
        url_vals.contains(&"dr.example"),
        "additional structured server host without port must be preserved (`F1221`), got: {url_vals:?}"
    );

    // 2. 1PUX Server with multi-address hostname + embedded credentials on a secondary address.
    let pux = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"s1221-pux","categoryUuid":"110",
        "overview":{"title":"Multi Host PUX"},
        "details":{"sections":[{"fields":[
            {"id":"custom_host","title":"Host","value":{"string":"custom.example"}},
            {"id":"hostname","title":"Hostname","value":{"string":"prod.example;backup.example:2222;ssh://alice:secret@cred.example:2200"}}
        ]}]}
    }]}]}]}"#;
    let parsed_pux = reg.parse_for_provider("onepassword", "s1221.1pux", pux.as_bytes()).unwrap();
    let pux_item = &parsed_pux.items[0];
    assert_eq!(pux_item.dev_meta.host, "prod.example");
    assert_eq!(pux_item.dev_meta.port, "22");
    let plain_pux: Vec<_> = pux_item
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type != "password")
        .collect();
    assert!(
        plain_pux.iter().any(|f| f.field_type == "url" && f.value == "backup.example:2222"),
        "1PUX secondary server endpoint must be preserved (`F1221`), got: {plain_pux:?}"
    );
    assert!(
        plain_pux.iter().all(|f| !f.value.contains("secret") && !f.value.contains("alice")),
        "credentialed secondary server endpoint must NEVER leak into plaintext (`F1221`), got: {plain_pux:?}"
    );
    assert!(
        pux_item
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value.contains("alice:secret@cred.example:2200")),
        "credentialed secondary server endpoint must be kept protected"
    );
}

#[test]
fn onepassword_server_bare_ipv6_host_is_not_truncated_and_does_not_collide() {
    let reg = crate::MigrationRegistry::default();
    let cli = r#"[
        {
            "id":"v6-1","category":"SERVER","title":"IPv6 Box",
            "fields":[
                {"id":"custom_host","label":"Host","type":"STRING","value":"custom.example"},
                {"id":"hostname","label":"Hostname","type":"STRING","value":"2001:db8::1"},
                {"id":"username","type":"STRING","value":"ops"},
                {"id":"password","type":"CONCEALED","value":"pw-one"}
            ]
        },
        {
            "id":"v6-2","category":"SERVER","title":"IPv6 Box",
            "fields":[
                {"id":"hostname","label":"Hostname","type":"STRING","value":"2001:db8::2"},
                {"id":"username","type":"STRING","value":"ops"},
                {"id":"password","type":"CONCEALED","value":"pw-two"}
            ]
        }
    ]"#;
    let parsed = reg.parse_for_provider("onepassword", "v6.json", cli.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 2);
    assert_eq!(
        parsed.items[0].dev_meta.host, "2001:db8::1",
        "bare IPv6 structured server host must not be truncated to `2001` (`F1222`)"
    );
    assert_eq!(parsed.items[1].dev_meta.host, "2001:db8::2");
    assert!(!parsed.items[0].has_damaged_credentials);
    assert!(!parsed.items[1].has_damaged_credentials);

    // Merging both with Overwrite must preserve two distinct servers rather than colliding on `2001`.
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();
    let report = commit_migration(&mut store, &parsed.items, &opts).report;
    assert_eq!(report.imported_count, 2);
    assert_eq!(report.updated_count, 0);
    assert_eq!(store.items.len(), 2);
}

#[test]
fn onepassword_multi_url_non_host_slots_and_custom_url_fields_protect_embedded_userinfo() {
    let reg = crate::MigrationRegistry::default();
    let cli = r#"[
        {
            "id":"u1223-cli-srv","category":"SERVER","title":"Cred User URL",
            "fields":[
                {"id":"username","label":"Host","type":"URL","value":"https://prod.example/;https://alice:secret@backup.example/"},
                {"id":"custom_link","label":"Mirror","type":"URL","value":"https://prod.example/;https://bob:mirrorpw@backup.example/"}
            ]
        },
        {
            "id":"u1223-cli-note","category":"LOGIN","title":"Cred Note URL",
            "fields":[
                {"id":"notesPlain","purpose":"NOTES","type":"URL","value":"https://prod.example/;https://carol:notepw@backup.example/"}
            ]
        }
    ]"#;
    let parsed_cli = reg.parse_for_provider("onepassword", "u1223.json", cli.as_bytes()).unwrap();
    let srv = &parsed_cli.items[0];
    assert!(
        srv.username.is_empty(),
        "URL-typed username with credentials in second address must NEVER enter plaintext username (`F1223`), got: {:?}",
        srv.username
    );
    let srv_fields: Vec<_> = srv.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(
        srv_fields.iter().all(|f| f.field_type == "password" || (!f.value.contains("secret") && !f.value.contains("mirrorpw"))),
        "no non-password field may carry second-URL credentials (`F1223`), got: {srv_fields:?}"
    );
    assert!(
        srv_fields.iter().any(|f| {
            f.field_type == "password"
                && f.is_primary_username
                && f.value == "https://prod.example/;https://alice:secret@backup.example/"
        }),
        "protected primary username must preserve original multi-URL value (`F1223`), got: {srv_fields:?}"
    );
    assert!(
        srv_fields.iter().any(|f| {
            f.field_type == "password"
                && f.label == "Mirror"
                && f.value == "https://prod.example/;https://bob:mirrorpw@backup.example/"
        }),
        "standalone custom URL field with credentials in second address must be protected verbatim (`F1223`), got: {srv_fields:?}"
    );

    let note_item = &parsed_cli.items[1];
    assert!(
        !note_item.notes.contains("notepw"),
        "NOTES URL field with credentials in second address must NOT enter plaintext notes (`F1223`)"
    );
    assert!(note_item.has_damaged_credentials);

    // 1PUX parity for both primary username slot and standalone custom URL field.
    let pux = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"u1223-pux","categoryUuid":"110",
        "overview":{"title":"Cred URL PUX"},
        "details":{"sections":[{"fields":[
            {"id":"username","title":"Host","value":{"url":"https://prod.example/;https://dave:puxpw@backup.example/"}},
            {"id":"mirror","title":"Mirror","value":{"url":"https://prod.example/;https://eve:custpw@backup.example/"}}
        ]}]}
    }]}]}]}"#;
    let parsed_pux = reg.parse_for_provider("onepassword", "u1223.1pux", pux.as_bytes()).unwrap();
    let pux_item = &parsed_pux.items[0];
    assert!(
        pux_item.username.is_empty(),
        "1PUX URL username with credentials in second address must stay protected (`F1223`)"
    );
    let pux_fields: Vec<_> = pux_item.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(
        pux_fields.iter().all(|f| f.field_type == "password" || (!f.value.contains("puxpw") && !f.value.contains("custpw"))),
        "1PUX non-password fields must not expose second-URL credentials (`F1223`), got: {pux_fields:?}"
    );
    assert!(
        pux_fields.iter().any(|f| {
            f.field_type == "password"
                && f.is_primary_username
                && f.value == "https://prod.example/;https://dave:puxpw@backup.example/"
        })
    );
    assert!(
        pux_fields.iter().any(|f| {
            f.field_type == "password"
                && f.label == "Mirror"
                && f.value == "https://prod.example/;https://eve:custpw@backup.example/"
        })
    );
}

#[test]
fn cxf_all_split_passkey_accounts_preserve_explicit_ports_and_orphan_title() {
    let reg = crate::MigrationRegistry::default();
    let pk_a = keyfold_crypto::create_passkey_credential("a.example", true).unwrap();
    let pk_b = keyfold_crypto::create_passkey_credential("b.example", true).unwrap();
    let pk_a_key = crate::base64url_encode(pk_a.private_key_pkcs8.as_der());
    let pk_a_id = crate::base64url_encode(&pk_a.credential_id);
    let pk_b_key = crate::base64url_encode(pk_b.private_key_pkcs8.as_der());
    let pk_b_id = crate::base64url_encode(&pk_b.credential_id);
    let handle_a = crate::base64url_encode(b"h-a-1224");
    let handle_b = crate::base64url_encode(b"h-b-1224");

    let doc = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
            "id":"pk1224","title":"Multi Passkey Ports",
            "scope":{{"urls":["https://a.example:8443","https://b.example:9443"]}},
            "credentials":[
                {{"type":"passkey","credentialId":"{pk_a_id}","rpId":"a.example","userName":"alice","userHandle":"{handle_a}","key":"{pk_a_key}"}},
                {{"type":"passkey","credentialId":"{pk_b_id}","rpId":"b.example","userName":"bob","userHandle":"{handle_b}","key":"{pk_b_key}"}}
            ]
        }}]}}]}}"#
    );
    let parsed = reg.parse_for_provider("cxf", "pk1224.cxf", doc.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 2, "must emit exactly two split Passkey Login items");

    let item_a = parsed.items.iter().find(|i| i.username == "alice").expect("alice passkey");
    let item_b = parsed.items.iter().find(|i| i.username == "bob").expect("bob passkey");
    assert_eq!(item_a.title, "Multi Passkey Ports", "orphan title must be preserved (`F1224`)");
    assert_eq!(item_b.title, "Multi Passkey Ports", "orphan title must be preserved (`F1224`)");
    assert_eq!(item_a.domains, vec!["a.example"], "autofill scope must not widen (`F1224`)");
    assert_eq!(item_b.domains, vec!["b.example"], "autofill scope must not widen (`F1224`)");

    let urls_a: Vec<&str> = item_a
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "url")
        .map(|f| f.value.as_str())
        .collect();
    let urls_b: Vec<&str> = item_b
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "url")
        .map(|f| f.value.as_str())
        .collect();
    assert_eq!(urls_a, vec!["https://a.example:8443"], "alice split item must preserve a.example:8443 (`F1224`)");
    assert_eq!(urls_b, vec!["https://b.example:9443"], "bob split item must preserve b.example:9443 (`F1224`)");

    // Negative control: portless URLs on all-split passkeys must not emit redundant Additional URLs.
    let no_port_doc = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
            "id":"pk1224-np","title":"No Port Passkeys",
            "scope":{{"urls":["https://a.example","https://b.example"]}},
            "credentials":[
                {{"type":"passkey","credentialId":"{pk_a_id}","rpId":"a.example","userName":"alice","userHandle":"{handle_a}","key":"{pk_a_key}"}},
                {{"type":"passkey","credentialId":"{pk_b_id}","rpId":"b.example","userName":"bob","userHandle":"{handle_b}","key":"{pk_b_key}"}}
            ]
        }}]}}]}}"#
    );
    let parsed_np = reg.parse_for_provider("cxf", "pk1224-np.cxf", no_port_doc.as_bytes()).unwrap();
    assert_eq!(parsed_np.items.len(), 2);
    assert!(parsed_np.items.iter().all(|it| {
        it.sections.iter().flat_map(|s| &s.fields).all(|f| f.field_type != "url")
    }));
}

#[test]
fn cxf_passkey_only_item_with_many_explicit_port_urls_stays_fast() {
    let reg = crate::MigrationRegistry::default();
    let pk = keyfold_crypto::create_passkey_credential("h0.example", true).unwrap();
    let pk_key = crate::base64url_encode(pk.private_key_pkcs8.as_der());
    let pk_id = crate::base64url_encode(&pk.credential_id);
    let handle = crate::base64url_encode(b"h-1225");

    let count = 4_000usize;
    let urls: Vec<String> = (0..count)
        .map(|i| format!("\"https://h{i}.example:8443\""))
        .collect();
    let doc = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
            "id":"pk1225","title":"Many Port URLs",
            "scope":{{"urls":[{}]}},
            "credentials":[{{"type":"passkey","credentialId":"{pk_id}","rpId":"h0.example","userName":"alice","userHandle":"{handle}","key":"{pk_key}"}}]
        }}]}}]}}"#,
        urls.join(",")
    );
    let parsed = reg.parse_for_provider("cxf", "pk1225.cxf", doc.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 1);
    let url_count = parsed.items[0]
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "url")
        .count();
    assert_eq!(url_count, count, "all distinct explicit-port URLs must be preserved (`F1225`)");
}

#[test]
fn cxf_same_named_vault_disambiguation_preserves_rank_with_padded_long_id_and_mixed_accounts() {
    let reg = crate::MigrationRegistry::default();
    let pad = " ".repeat(4096);
    let long_id = format!("{pad}acc-b{pad}");
    let mut cols_b = Vec::with_capacity(201);
    for i in 0..200 {
        cols_b.push(format!(r#"{{"id":"c{i:04}","title":"Work","items":[]}}"#));
    }
    cols_b.push(r#"{"id":"c9999","title":"Work","items":[{"itemId":"ib"}]}"#.to_string());

    let doc = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[
            {{"id":"{long_id}","collections":[{}],"items":[{{"id":"ib","title":"From B","credentials":[{{"type":"basic-auth","username":"b","password":"pw"}}]}}]}},
            {{"collections":[{{"id":"cmiss","title":"Work","items":[{{"itemId":"im"}}]}}],"items":[{{"id":"im","title":"From Missing","credentials":[{{"type":"basic-auth","username":"m","password":"pw"}}]}}]}},
            {{"id":"acc-a","collections":[{{"id":"ca","title":"Work","items":[{{"itemId":"ia"}}]}}],"items":[{{"id":"ia","title":"From A","credentials":[{{"type":"basic-auth","username":"a","password":"pw"}}]}}]}}
        ]}}"#,
        cols_b.join(",")
    );
    let parsed = reg.parse_for_provider("cxf", "rank1226.cxf", doc.as_bytes()).unwrap();
    let vault_of = |title: &str| {
        parsed
            .items
            .iter()
            .find(|i| i.title == title)
            .expect(title)
            .source_vault
            .clone()
    };
    assert_eq!(vault_of("From A"), "Work", "unique `acc-a` must sort first (`F1226`)");
    assert_eq!(vault_of("From B"), "Work (202)", "unique `acc-b` must sort before missing-ID account (`F1226`)");
    assert_eq!(vault_of("From Missing"), "Work (203)", "missing-ID account must sort after unique IDs (`F1226`)");
}

#[test]
fn csv_missing_password_column_blocks_overwrite_while_explicit_empty_cell_allows_it() {
    let reg = crate::MigrationRegistry::default();
    for provider in ["apple_passwords", "onepassword"] {
        let mut store = MemoryStore::with_default_vault();
        let mut opts = options("overwrite");
        opts.vault_mode = "single".into();

        let seed = "Title,URL,Username,Password,Notes\nSite,https://site.example,alice,keep-secret,orig\n";
        let seed_items = reg.parse_for_provider(provider, "seed.csv", seed.as_bytes()).unwrap().items;
        let r0 = commit_migration(&mut store, &seed_items, &opts).report;
        assert_eq!(r0.imported_count, 1);
        assert_eq!(store.items[0].password, "keep-secret");

        // Missing Password column must be marked damaged and refuse overwrite (`F1227`).
        let no_pw_col = "Title,URL,Username,Notes\nSite,https://site.example,alice,new note\n";
        let parsed_missing = reg.parse_for_provider(provider, "no_pw.csv", no_pw_col.as_bytes()).unwrap();
        assert_eq!(parsed_missing.items.len(), 1);
        assert!(
            parsed_missing.items[0].has_damaged_credentials,
            "{provider}: CSV without Password column must mark damaged (`F1227`)"
        );
        assert!(
            parsed_missing.summary.warnings.iter().any(|w| w.contains("missing_password_column")),
            "{provider}: CSV without Password column must emit missing_password_column warning (`F1227`), got: {:?}",
            parsed_missing.summary.warnings
        );
        let r1 = commit_migration(&mut store, &parsed_missing.items, &opts).report;
        assert_eq!((r1.updated_count, r1.failed_count), (0, 1), "{provider}: must refuse overwrite");
        assert_eq!(store.items[0].password, "keep-secret", "{provider}: existing password must not be cleared (`F1227`)");

        // Importing the same passwordless CSV as a brand-new record still succeeds.
        let mut fresh = MemoryStore::with_default_vault();
        let r_new = commit_migration(&mut fresh, &parsed_missing.items, &opts).report;
        assert_eq!(r_new.imported_count, 1, "{provider}: new item from missing-password CSV still imports");

        // Explicit Password column with an explicit empty cell retains overwrite capability (`F1227`).
        let explicit_empty = "Title,URL,Username,Password,Notes\nSite,https://site.example,alice,,explicit clear\n";
        let parsed_empty = reg.parse_for_provider(provider, "empty_pw.csv", explicit_empty.as_bytes()).unwrap();
        assert!(
            !parsed_empty.items[0].has_damaged_credentials,
            "{provider}: explicit empty Password cell must stay healthy (`F1227`)"
        );
        let r2 = commit_migration(&mut store, &parsed_empty.items, &opts).report;
        assert_eq!((r2.updated_count, r2.failed_count), (1, 0), "{provider}: explicit empty password cell must allow overwrite");
        assert_eq!(store.items[0].password, "");
        assert_eq!(store.items[0].notes, "explicit clear");
    }
}

#[test]
fn cxf_collection_id_containing_slash_segment_does_not_collide_with_nested_child() {
    let reg = crate::MigrationRegistry::default();
    let doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"acct-1",
        "collections":[
            {"id":"a/id:b","title":"Work","items":[{"itemId":"i1"}]},
            {"id":"a","title":"Parent","subCollections":[
                {"id":"b","title":"Work","items":[{"itemId":"i2"}]}
            ]}
        ],
        "items":[
            {"id":"i1","title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[{"type":"basic-auth","username":"alice","password":"pw-top"}]},
            {"id":"i2","title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[{"type":"basic-auth","username":"alice","password":"pw-nested"}]}
        ]
    }]}"#;
    let parsed = reg.parse_for_provider("cxf", "col1228.cxf", doc.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 2);
    let i1 = parsed.items.iter().find(|i| i.source_id == "i1").expect("i1");
    let i2 = parsed.items.iter().find(|i| i.source_id == "i2").expect("i2");
    assert_ne!(
        i1.source_vault, i2.source_vault,
        "top-level collection `a/id:b` and nested `a` -> `b` must get distinct disambiguated vaults (`F1228`)"
    );

    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "preserve_source".into();
    let report = commit_migration(&mut store, &parsed.items, &opts).report;
    assert_eq!((report.imported_count, report.updated_count), (2, 0));
    let mut pws: Vec<&str> = store.items.iter().map(|i| i.password.as_str()).collect();
    pws.sort_unstable();
    assert_eq!(pws, vec!["pw-nested", "pw-top"]);
}

#[test]
fn onepassword_server_bracketed_non_ipv6_host_port_marks_damaged_and_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = r#"[{"id":"s0","category":"SERVER","title":"BracketBox",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":"22"},
            {"id":"password","type":"CONCEALED","value":"old-healthy-pw"}
        ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "h1229.json", healthy.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "old-healthy-pw");

    // 1. CLI Server with malformed bracketed host:port `[prod.example:2222]`.
    let bad_cli = r#"[{"id":"s1","category":"SERVER","title":"BracketBox",
        "fields":[
            {"id":"hostname","type":"STRING","value":"[prod.example:2222]"},
            {"id":"password","type":"CONCEALED","value":"overwrite-attempt"}
        ]}]"#;
    let parsed_cli = reg.parse_for_provider("onepassword", "bad1229.json", bad_cli.as_bytes()).unwrap();
    assert!(
        parsed_cli.items[0].has_damaged_credentials,
        "CLI `[prod.example:2222]` must NOT silently parse as portless `prod.example` (`F1229`), host={:?}, port={:?}",
        parsed_cli.items[0].dev_meta.host,
        parsed_cli.items[0].dev_meta.port
    );
    let r_cli = commit_migration(&mut store, &parsed_cli.items, &opts).report;
    assert_eq!(r_cli.updated_count, 0);
    let healthy_stored = store
        .items
        .iter()
        .find(|i| i.dev_meta.host == "prod.example")
        .expect("healthy prod.example:22 server must remain intact");
    assert_eq!(healthy_stored.password, "old-healthy-pw");
    assert_eq!(healthy_stored.dev_meta.port, "22");

    // Re-importing the same damaged `[prod.example:2222]` payload must also refuse overwrite.
    let r_cli_dup = commit_migration(&mut store, &parsed_cli.items, &opts).report;
    assert_eq!((r_cli_dup.updated_count, r_cli_dup.failed_count), (0, 1));

    // 2. 1PUX Server with the same malformed bracketed host:port.
    let bad_pux = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"s2","categoryUuid":"110",
        "overview":{"title":"BracketBox"},
        "details":{"sections":[{"fields":[
            {"id":"hostname","title":"Hostname","value":{"string":"[prod.example:2222]"}},
            {"id":"password","title":"Password","value":{"concealed":"overwrite-attempt"}}
        ]}]}
    }]}]}]}"#;
    let parsed_pux = reg.parse_for_provider("onepassword", "bad1229.1pux", bad_pux.as_bytes()).unwrap();
    assert!(
        parsed_pux.items[0].has_damaged_credentials,
        "1PUX `[prod.example:2222]` must mark damaged (`F1229`)"
    );

    // 3. Positive control: valid bracketed IPv6 with port parses cleanly.
    let good_v6 = r#"[{"id":"s3","category":"SERVER","title":"GoodV6",
        "fields":[{"id":"hostname","type":"STRING","value":"[2001:db8::1]:2222"}]}]"#;
    let parsed_v6 = reg.parse_for_provider("onepassword", "goodv6.json", good_v6.as_bytes()).unwrap();
    assert!(!parsed_v6.items[0].has_damaged_credentials);
    assert_eq!(parsed_v6.items[0].dev_meta.host, "2001:db8::1");
    assert_eq!(parsed_v6.items[0].dev_meta.port, "2222");
}

#[test]
fn cxf_database_clearing_server_host_also_clears_derived_port_and_preserves_url() {
    let reg = crate::MigrationRegistry::default();
    let doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"db1230","title":"Mixed Server DB",
        "scope":{"urls":["ssh://jump.example:2222"]},
        "credentials":[
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"label":"host","fieldType":"string","value":"jump.example"}
            ]},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"label":"dbEngine","fieldType":"string","value":"PostgreSQL"}
            ]}
        ]
    }]}]}"#;
    let parsed = reg.parse_for_provider("cxf", "db1230.cxf", doc.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 1);
    let item = &parsed.items[0];
    assert_eq!(item.item_kind, "database");
    assert_eq!(item.dev_meta.host, "", "cleared server host must not stay on Database (`F1230`)");
    assert_eq!(
        item.dev_meta.port, "",
        "port 2222 derived from cleared server host must also be cleared (`F1230`)"
    );
    let urls: Vec<&str> = item
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "url")
        .map(|f| f.value.as_str())
        .collect();
    assert!(
        urls.contains(&"ssh://jump.example:2222"),
        "full server address must be preserved as a URL field (`F1230`), got: {urls:?}"
    );

    // Committing must not store `db-host:2222`.
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();
    commit_migration(&mut store, &parsed.items, &opts);
    assert_ne!(store.items[0].dev_meta.port, "2222");

    // Positive control: Database's own explicit port `5432` is preserved while Server's host is cleared.
    let doc_own_port = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"db1230b","title":"Mixed Server DB Own Port",
        "scope":{"urls":["ssh://jump.example:2222"]},
        "credentials":[
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"label":"host","fieldType":"string","value":"jump.example"}
            ]},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"label":"dbEngine","fieldType":"string","value":"PostgreSQL"},
                {"label":"port","fieldType":"string","value":"5432"}
            ]}
        ]
    }]}]}"#;
    let parsed_own = reg.parse_for_provider("cxf", "db1230b.cxf", doc_own_port.as_bytes()).unwrap();
    assert_eq!(parsed_own.items[0].dev_meta.host, "");
    assert_eq!(parsed_own.items[0].dev_meta.port, "5432");
    assert!(parsed_own.items[0]
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .any(|f| f.field_type == "url" && f.value == "ssh://jump.example:2222"));
}

#[test]
fn cxf_split_passkey_only_item_orders_primary_domain_by_attached_rp_avoiding_dedup_collision() {
    let reg = crate::MigrationRegistry::default();
    let pk_ex = keyfold_crypto::create_passkey_credential("example.com", true).unwrap();
    let pk_gh = keyfold_crypto::create_passkey_credential("github.com", true).unwrap();
    let pk_ex_key = crate::base64url_encode(pk_ex.private_key_pkcs8.as_der());
    let pk_ex_id = crate::base64url_encode(&pk_ex.credential_id);
    let pk_gh_key = crate::base64url_encode(pk_gh.private_key_pkcs8.as_der());
    let pk_gh_id = crate::base64url_encode(&pk_gh.credential_id);
    let handle = crate::base64url_encode(b"h-alice-1231");

    let doc = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
            "id":"pk1231","title":"GitHub",
            "scope":{{"urls":["https://github.com","https://example.com"]}},
            "credentials":[
                {{"type":"passkey","credentialId":"{pk_ex_id}","rpId":"example.com","userName":"alice","userHandle":"{handle}","key":"{pk_ex_key}"}},
                {{"type":"passkey","credentialId":"{pk_gh_id}","rpId":"github.com","userName":"alice","userHandle":"{handle}","key":"{pk_gh_key}"}},
                {{"type":"note","content":"keep this note"}}
            ]
        }}]}}]}}"#
    );
    let parsed = reg.parse_for_provider("cxf", "pk1231.cxf", doc.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 2, "must emit primary (example.com) + isolated (github.com)");
    let primary = parsed
        .items
        .iter()
        .find(|i| i.passkeys.iter().any(|p| p.rp_id == "example.com"))
        .expect("example.com primary item");
    let isolated = parsed
        .items
        .iter()
        .find(|i| i.passkeys.iter().any(|p| p.rp_id == "github.com"))
        .expect("github.com isolated item");
    assert_eq!(
        primary.domains.first().map(String::as_str),
        Some("example.com"),
        "attached passkey group must use its own RP-matching primary domain (`F1231`), got: {:?}",
        primary.domains
    );
    assert_eq!(isolated.domains, vec!["github.com"]);

    // Importing into an empty vault with `skip` must import BOTH passkeys without false dedup.
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("skip");
    opts.vault_mode = "single".into();
    let report = commit_migration(&mut store, &parsed.items, &opts).report;
    assert_eq!(
        (report.imported_count, report.skipped_count),
        (2, 0),
        "distinct-RP passkeys from one item must not collide under skip (`F1231`)"
    );
    assert_eq!(store.items.len(), 2);
}

#[test]
fn onepassword_server_double_trailing_dot_host_marks_damaged_and_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = r#"[
        {"id":"s0a","category":"SERVER","title":"DotBox",
         "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":"2222"},
            {"id":"password","type":"CONCEALED","value":"old-healthy-2222"}
        ]},
        {"id":"s0b","category":"SERVER","title":"DotBox",
         "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":"22"},
            {"id":"password","type":"CONCEALED","value":"old-healthy-22"}
        ]}
    ]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "h1232.json", healthy.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items.len(), 2);

    // 1. CLI Server with consecutive trailing dots `prod.example..:2222`.
    let bad_cli = r#"[{"id":"s1","category":"SERVER","title":"DotBox",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example..:2222"},
            {"id":"password","type":"CONCEALED","value":"overwrite-attempt"}
        ]}]"#;
    let parsed_cli = reg.parse_for_provider("onepassword", "bad1232.json", bad_cli.as_bytes()).unwrap();
    assert!(
        parsed_cli.items[0].has_damaged_credentials,
        "CLI `prod.example..:2222` must be marked damaged (`F1232`)"
    );
    let r_cli = commit_migration(&mut store, &parsed_cli.items, &opts).report;
    assert_eq!((r_cli.updated_count, r_cli.failed_count), (0, 1));
    assert_eq!(
        store.items.iter().find(|i| i.dev_meta.port == "2222").unwrap().password,
        "old-healthy-2222"
    );
    assert_eq!(
        store.items.iter().find(|i| i.dev_meta.port == "22").unwrap().password,
        "old-healthy-22"
    );

    // 2. 1PUX Server with consecutive trailing dots.
    let bad_pux = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"s2","categoryUuid":"110",
        "overview":{"title":"DotBox"},
        "details":{"sections":[{"fields":[
            {"id":"hostname","title":"Hostname","value":{"string":"prod.example..:2222"}},
            {"id":"password","title":"Password","value":{"concealed":"overwrite-attempt"}}
        ]}]}
    }]}]}]}"#;
    let parsed_pux = reg.parse_for_provider("onepassword", "bad1232.1pux", bad_pux.as_bytes()).unwrap();
    assert!(
        parsed_pux.items[0].has_damaged_credentials,
        "1PUX `prod.example..:2222` must be marked damaged (`F1232`)"
    );

    // 3. Positive control: a single FQDN trailing dot `prod.example.:2222` stays healthy.
    let good_fqdn = r#"[{"id":"s3","category":"SERVER","title":"DotBox",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example.:2222"},
            {"id":"password","type":"CONCEALED","value":"valid-fqdn-pw"}
        ]}]"#;
    let parsed_fqdn = reg.parse_for_provider("onepassword", "fqdn1232.json", good_fqdn.as_bytes()).unwrap();
    assert!(!parsed_fqdn.items[0].has_damaged_credentials);
    assert_eq!(parsed_fqdn.items[0].dev_meta.host, "prod.example");
    assert_eq!(parsed_fqdn.items[0].dev_meta.port, "2222");
}

#[test]
fn cxf_structured_server_and_database_host_empty_after_sanitization_marks_damaged() {
    let reg = crate::MigrationRegistry::default();
    for (group_id, label, kind) in [
        ("keyfold.meta.server", "Keyfold Server", "server"),
        ("keyfold.meta.database", "Keyfold Database", "database"),
    ] {
        let mut store = MemoryStore::with_default_vault();
        let mut opts = options("overwrite");
        opts.vault_mode = "single".into();

        let healthy = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"h1233-{kind}","title":"Prod {kind}",
                "credentials":[
                    {{"type":"basic-auth","username":"ops","password":"old-healthy-pw"}},
                    {{"type":"custom-fields","id":"{group_id}","label":"{label}","fields":[
                        {{"label":"host","fieldType":"string","value":"prod.example"}},
                        {{"label":"port","fieldType":"string","value":"2222"}}
                    ]}}
                ]
            }}]}}]}}"#
        );
        commit_migration(&mut store, &reg.parse_for_provider("cxf", "h1233.cxf", healthy.as_bytes()).unwrap().items, &opts);
        assert_eq!(store.items[0].password, "old-healthy-pw");

        for bad_host in ["alice:secret@", "https://alice:secret@"] {
            let damaged = format!(
                r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                    "id":"bad1233-{kind}","title":"Prod {kind}",
                    "scope":{{"urls":["https://prod.example:2222"]}},
                    "credentials":[
                        {{"type":"basic-auth","username":"ops","password":"overwrite-attempt"}},
                        {{"type":"custom-fields","id":"{group_id}","label":"{label}","fields":[
                            {{"label":"host","fieldType":"string","value":"{bad_host}"}}
                        ]}}
                    ]
                }}]}}]}}"#
            );
            let parsed = reg.parse_for_provider("cxf", "bad1233.cxf", damaged.as_bytes()).unwrap();
            assert_eq!(parsed.items[0].item_kind, kind);
            assert!(
                parsed.items[0].has_damaged_credentials,
                "{kind} host `{bad_host}` vanishing after sanitization must mark damaged (`F1233`)"
            );
            assert!(
                parsed.items[0]
                    .sections
                    .iter()
                    .flat_map(|s| &s.fields)
                    .any(|f| f.field_type == "password" && f.value == bad_host),
                "{kind} original credentialed host `{bad_host}` must remain protected (`F1233`)"
            );
            let r = commit_migration(&mut store, &parsed.items, &opts).report;
            assert_eq!((r.updated_count, r.failed_count), (0, 1), "{kind} `{bad_host}` must refuse overwrite");
            assert_eq!(store.items[0].password, "old-healthy-pw");
        }

        // Positive control: credentialed host with a real host survives sanitization healthy.
        let valid_cred_host = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"ok1233-{kind}","title":"Prod {kind}",
                "credentials":[
                    {{"type":"basic-auth","username":"ops","password":"ok-pw"}},
                    {{"type":"custom-fields","id":"{group_id}","label":"{label}","fields":[
                        {{"label":"host","fieldType":"string","value":"alice:secret@prod.example"}}
                    ]}}
                ]
            }}]}}]}}"#
        );
        let parsed_ok = reg.parse_for_provider("cxf", "ok1233.cxf", valid_cred_host.as_bytes()).unwrap();
        assert!(!parsed_ok.items[0].has_damaged_credentials);
        assert_eq!(parsed_ok.items[0].dev_meta.host, "prod.example");
    }
}

#[test]
fn onepassword_leading_separator_single_addr_still_strips_userinfo_and_protects() {
    let reg = crate::MigrationRegistry::default();
    let cli = r#"[
        {
            "id":"s1234","category":"SERVER","title":"LeadSep Srv",
            "fields":[
                {"id":"hostname","type":"STRING","value":"prod.example"},
                {"id":"jump_host","type":"STRING","value":"; //alice:secret@bastion.example"}
            ]
        },
        {
            "id":"d1234","category":"DATABASE","title":"LeadSep DB",
            "fields":[
                {"id":"hostname","type":"STRING","value":"; //bob:dbpw@db.example"}
            ]
        },
        {
            "id":"a1234","category":"API_CREDENTIAL","title":"LeadSep API",
            "fields":[
                {"id":"endpoint","type":"STRING","value":"; //carol:apipw@api.example/v1"},
                {"id":"credential","type":"CONCEALED","value":"tok-1234"}
            ]
        }
    ]"#;
    let parsed = reg.parse_for_provider("onepassword", "leadsep1234.json", cli.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 3);

    let srv = &parsed.items[0];
    assert!(
        !srv.dev_meta.jump_host.contains("secret"),
        "leading-separator single jump_host MUST NOT expose password in plaintext (`F1234`), got: {:?}",
        srv.dev_meta.jump_host
    );
    assert!(srv.sections.iter().flat_map(|s| &s.fields).any(|f| {
        f.field_type == "password" && f.label == "URL Credentials" && f.value.contains("alice:secret@bastion.example")
    }));

    let db = &parsed.items[1];
    assert!(
        !db.dev_meta.host.contains("dbpw") && !db.dev_meta.host.contains("bob"),
        "leading-separator single DB host MUST NOT expose password in plaintext (`F1234`), got: {:?}",
        db.dev_meta.host
    );
    assert!(db.sections.iter().flat_map(|s| &s.fields).any(|f| {
        f.field_type == "password" && f.label == "URL Credentials" && f.value.contains("bob:dbpw@db.example")
    }));

    let api = &parsed.items[2];
    assert!(
        !api.dev_meta.endpoint.contains("apipw") && !api.dev_meta.endpoint.contains("carol"),
        "leading-separator single API endpoint MUST NOT expose password in plaintext (`F1234`), got: {:?}",
        api.dev_meta.endpoint
    );
    assert!(api.sections.iter().flat_map(|s| &s.fields).any(|f| {
        f.field_type == "password" && f.label == "URL Credentials" && f.value.contains("carol:apipw@api.example/v1")
    }));
}

#[test]
fn cxf_all_split_parent_child_rp_passkeys_use_distinct_primary_domains_under_skip() {
    let reg = crate::MigrationRegistry::default();
    let pk_parent = keyfold_crypto::create_passkey_credential("example.com", true).unwrap();
    let pk_child = keyfold_crypto::create_passkey_credential("login.example.com", true).unwrap();
    let k_parent = crate::base64url_encode(pk_parent.private_key_pkcs8.as_der());
    let id_parent = crate::base64url_encode(&pk_parent.credential_id);
    let k_child = crate::base64url_encode(pk_child.private_key_pkcs8.as_der());
    let id_child = crate::base64url_encode(&pk_child.credential_id);
    let handle = crate::base64url_encode(b"h-1235");

    for (case_name, urls_json, extra_cred) in [
        (
            "all-split both domains",
            r#""https://login.example.com","https://example.com""#,
            "",
        ),
        (
            "all-split child domain only",
            r#""https://login.example.com""#,
            "",
        ),
        (
            "primary+split with note",
            r#""https://login.example.com","https://example.com""#,
            r#",{"type":"note","content":"shared note"}"#,
        ),
    ] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"pk1235","title":"Portal",
                "scope":{{"urls":[{urls_json}]}},
                "credentials":[
                    {{"type":"passkey","credentialId":"{id_parent}","rpId":"example.com","userName":"alice","userHandle":"{handle}","key":"{k_parent}"}},
                    {{"type":"passkey","credentialId":"{id_child}","rpId":"login.example.com","userName":"alice","userHandle":"{handle}","key":"{k_child}"}}{extra_cred}
                ]
            }}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "pk1235.cxf", doc.as_bytes()).unwrap();
        assert_eq!(parsed.items.len(), 2, "{case_name}: must emit two passkey logins");
        let parent_item = parsed
            .items
            .iter()
            .find(|i| i.passkeys.iter().any(|p| p.rp_id == "example.com"))
            .expect("parent rp item");
        let child_item = parsed
            .items
            .iter()
            .find(|i| i.passkeys.iter().any(|p| p.rp_id == "login.example.com"))
            .expect("child rp item");
        assert_eq!(
            parent_item.domains.first().map(String::as_str),
            Some("example.com"),
            "{case_name}: parent RP item must prefer exact RP as primary domain (`F1235`), got: {:?}",
            parent_item.domains
        );
        assert_eq!(
            child_item.domains.first().map(String::as_str),
            Some("login.example.com"),
            "{case_name}: child RP item must keep child RP as primary domain (`F1235`), got: {:?}",
            child_item.domains
        );

        let mut store = MemoryStore::with_default_vault();
        let mut opts = options("skip");
        opts.vault_mode = "single".into();
        let report = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!(
            (report.imported_count, report.skipped_count),
            (2, 0),
            "{case_name}: parent & child RP passkeys must both import into empty vault under skip (`F1235`)"
        );
    }
}

#[test]
fn onepassword_database_invalid_host_and_jump_host_mark_damaged_blocking_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy_db = r#"[{"id":"db0","category":"DATABASE","title":"ProdDB",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":"5432"},
            {"id":"database","type":"STRING","value":"app"},
            {"id":"username","type":"STRING","value":"ops"},
            {"id":"password","type":"CONCEALED","value":"old-db-pw"}
        ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "hdb1236.json", healthy_db.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "old-db-pw");

    // Damaged `hostname=alice:secret@` followed by `host=prod.example` must mark damaged and block overwrite.
    let bad_db = r#"[{"id":"db1","category":"DATABASE","title":"ProdDB",
        "fields":[
            {"id":"hostname","type":"STRING","value":"alice:secret@"},
            {"id":"host","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":"5432"},
            {"id":"database","type":"STRING","value":"app"},
            {"id":"username","type":"STRING","value":"ops"},
            {"id":"password","type":"CONCEALED","value":"overwrite-db-pw"}
        ]}]"#;
    let parsed_db = reg.parse_for_provider("onepassword", "bdb1236.json", bad_db.as_bytes()).unwrap();
    assert!(
        parsed_db.items[0].has_damaged_credentials,
        "DATABASE invalid explicit host `alice:secret@` must mark damaged (`F1236`)"
    );
    let r = commit_migration(&mut store, &parsed_db.items, &opts).report;
    assert_eq!((r.updated_count, r.failed_count), (0, 1));
    assert_eq!(store.items[0].password, "old-db-pw");

    // Server with hostless jump_host `alice:secret@` must also mark damaged and preserve credentials protected.
    let bad_jump = r#"[{"id":"srv1","category":"SERVER","title":"JumpSrv",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"jump_host","type":"STRING","value":"alice:secret@"}
        ]}]"#;
    let parsed_jump = reg.parse_for_provider("onepassword", "bj1236.json", bad_jump.as_bytes()).unwrap();
    assert!(
        parsed_jump.items[0].has_damaged_credentials,
        "hostless jump_host `alice:secret@` must mark damaged (`F1236`)"
    );
    assert!(parsed_jump.items[0].dev_meta.jump_host.is_empty());
    assert!(parsed_jump.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| {
        f.field_type == "password" && f.value == "alice:secret@"
    }));
}

#[test]
fn cxf_hostless_structured_address_without_userinfo_preserves_original_url_before_clearing() {
    let reg = crate::MigrationRegistry::default();
    for (group_id, label, field_label, sock_addr) in [
        ("keyfold.meta.server", "Keyfold Server", "host", "ssh:///var/run/prod.sock"),
        ("keyfold.meta.server", "Keyfold Server", "jumpHost", "ssh:///var/run/jump.sock"),
        ("keyfold.meta.database", "Keyfold Database", "host", "unix:///var/run/pg.sock"),
    ] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"sock1237","title":"SockBox",
                "credentials":[{{"type":"custom-fields","id":"{group_id}","label":"{label}","fields":[
                    {{"label":"{field_label}","fieldType":"string","value":"{sock_addr}"}}
                ]}}]
            }}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "sock1237.cxf", doc.as_bytes()).unwrap();
        let item = &parsed.items[0];
        assert!(item.has_damaged_credentials, "{label}.{field_label}: must mark damaged (`F1237`)");
        assert!(
            item.sections
                .iter()
                .flat_map(|s| &s.fields)
                .any(|f| f.field_type == "password" && f.label == "Original URL" && f.value == sock_addr),
            "{label}.{field_label}: `{sock_addr}` must be preserved in Original URL before clearing (`F1237`), got: {:?}",
            item.sections
        );
    }
}

#[test]
fn onepassword_server_non_canonical_inline_port_syntax_marks_damaged() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = r#"[{"id":"s0","category":"SERVER","title":"PortSyntax",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":"2222"},
            {"id":"password","type":"CONCEALED","value":"old-healthy-pw"}
        ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "h1238.json", healthy.as_bytes()).unwrap().items, &opts);

    for bad_host in ["prod.example:+2222", "prod.example:002222", "[2001:db8::1]:+2222", "[2001:db8::1]:002222"] {
        let bad_cli = format!(
            r#"[{{"id":"sb","category":"SERVER","title":"PortSyntax",
                "fields":[
                    {{"id":"hostname","type":"STRING","value":"{bad_host}"}},
                    {{"id":"password","type":"CONCEALED","value":"overwrite-attempt"}}
                ]}}]"#
        );
        let parsed = reg.parse_for_provider("onepassword", "b1238.json", bad_cli.as_bytes()).unwrap();
        assert!(
            parsed.items[0].has_damaged_credentials,
            "`{bad_host}` must fail strict port syntax check and mark damaged (`F1238`)"
        );
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!(r.updated_count, 0, "`{bad_host}` must never overwrite healthy server");
    }
    assert_eq!(
        store.items.iter().find(|i| i.dev_meta.host == "prod.example" && i.dev_meta.port == "2222").unwrap().password,
        "old-healthy-pw"
    );
}

#[test]
fn cxf_server_and_database_null_or_missing_host_value_marks_damaged() {
    let reg = crate::MigrationRegistry::default();
    for (group_id, label, kind) in [
        ("keyfold.meta.server", "Keyfold Server", "server"),
        ("keyfold.meta.database", "Keyfold Database", "database"),
    ] {
        let mut store = MemoryStore::with_default_vault();
        let mut opts = options("overwrite");
        opts.vault_mode = "single".into();

        let healthy = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"h1239","title":"NullHost {kind}",
                "credentials":[
                    {{"type":"basic-auth","username":"ops","password":"old-healthy-pw"}},
                    {{"type":"custom-fields","id":"{group_id}","label":"{label}","fields":[
                        {{"label":"host","fieldType":"string","value":"prod.example"}},
                        {{"label":"port","fieldType":"string","value":"2222"}}
                    ]}}
                ]
            }}]}}]}}"#
        );
        commit_migration(&mut store, &reg.parse_for_provider("cxf", "h1239.cxf", healthy.as_bytes()).unwrap().items, &opts);
        assert_eq!(store.items[0].password, "old-healthy-pw");

        for (bad_fields, expects_same_kind) in [
            (r#"{"label":"host","fieldType":"string","value":null}"#, false),
            (r#"{"label":"host","fieldType":"string"}"#, false),
            (r#"{"label":"host","fieldType":"string","value":null},{"label":"port","fieldType":"string","value":"2222"}"#, true),
        ] {
            let damaged = format!(
                r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                    "id":"b1239","title":"NullHost {kind}",
                    "scope":{{"urls":["https://prod.example:2222"]}},
                    "credentials":[
                        {{"type":"basic-auth","username":"ops","password":"overwrite-attempt"}},
                        {{"type":"custom-fields","id":"{group_id}","label":"{label}","fields":[{bad_fields}]}}
                    ]
                }}]}}]}}"#
            );
            let parsed = reg.parse_for_provider("cxf", "b1239.cxf", damaged.as_bytes()).unwrap();
            assert!(
                parsed.items[0].has_damaged_credentials,
                "{kind} `{bad_fields}` must mark damaged (`F1239`)"
            );
            let r = commit_migration(&mut store, &parsed.items, &opts).report;
            assert_eq!(r.updated_count, 0, "{kind} `{bad_fields}` must never overwrite healthy record");
            if expects_same_kind {
                assert_eq!(r.failed_count, 1, "{kind} `{bad_fields}` same-kind overwrite must fail closed");
            }
            let target_kind = if kind == "server" {
                crate::merge::VaultItemKind::Server
            } else {
                crate::merge::VaultItemKind::Database
            };
            assert_eq!(
                store.items.iter().find(|i| i.item_kind == target_kind).unwrap().password,
                "old-healthy-pw"
            );
        }
    }
}

#[test]
fn cxf_primary_subdomain_passkey_and_isolated_parent_rp_passkey_do_not_collide() {
    let reg = crate::MigrationRegistry::default();
    let pk_sub = keyfold_crypto::create_passkey_credential("login.github.com", true).unwrap();
    let pk_parent = keyfold_crypto::create_passkey_credential("github.com", true).unwrap();
    let k_sub = crate::base64url_encode(pk_sub.private_key_pkcs8.as_der());
    let id_sub = crate::base64url_encode(&pk_sub.credential_id);
    let k_parent = crate::base64url_encode(pk_parent.private_key_pkcs8.as_der());
    let id_parent = crate::base64url_encode(&pk_parent.credential_id);
    let handle = crate::base64url_encode(b"h-1240");

    let doc = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
            "id":"pk1240","title":"GitHub",
            "scope":{{"urls":["https://login.github.com"]}},
            "credentials":[
                {{"type":"passkey","credentialId":"{id_sub}","rpId":"login.github.com","userName":"alice","userHandle":"{handle}","key":"{k_sub}"}},
                {{"type":"passkey","credentialId":"{id_parent}","rpId":"github.com","userName":"alice","userHandle":"{handle}","key":"{k_parent}"}},
                {{"type":"note","content":"primary memo"}}
            ]
        }}]}}]}}"#
    );
    let parsed = reg.parse_for_provider("cxf", "pk1240.cxf", doc.as_bytes()).unwrap();
    assert_eq!(parsed.items.len(), 2);
    let primary = parsed
        .items
        .iter()
        .find(|i| i.passkeys.iter().any(|p| p.rp_id == "login.github.com"))
        .expect("subdomain primary item");
    let isolated = parsed
        .items
        .iter()
        .find(|i| i.passkeys.iter().any(|p| p.rp_id == "github.com"))
        .expect("parent isolated item");
    assert_eq!(primary.domains.first().map(String::as_str), Some("login.github.com"));
    assert_eq!(
        isolated.domains.first().map(String::as_str),
        Some("github.com"),
        "isolated parent RP must see primary attached subdomain RP and prefer `github.com` (`F1240`), got: {:?}",
        isolated.domains
    );

    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("skip");
    opts.vault_mode = "single".into();
    let report = commit_migration(&mut store, &parsed.items, &opts).report;
    assert_eq!(
        (report.imported_count, report.skipped_count),
        (2, 0),
        "primary subdomain and isolated parent RP passkeys must both import under skip (`F1240`)"
    );
}

#[test]
fn cxf_multiline_structured_host_with_second_hostless_line_marks_damaged() {
    let reg = crate::MigrationRegistry::default();
    for (group_id, label, kind, target_kind) in [
        ("keyfold.meta.server", "Keyfold Server", "server", crate::merge::VaultItemKind::Server),
        ("keyfold.meta.database", "Keyfold Database", "database", crate::merge::VaultItemKind::Database),
    ] {
        let mut store = MemoryStore::with_default_vault();
        let mut opts = options("overwrite");
        opts.vault_mode = "single".into();

        let healthy = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                "id":"h1241","title":"MultiHost {kind}",
                "credentials":[
                    {{"type":"basic-auth","username":"ops","password":"old-healthy-pw"}},
                    {{"type":"custom-fields","id":"{group_id}","label":"{label}","fields":[
                        {{"label":"host","fieldType":"string","value":"prod.example"}},
                        {{"label":"port","fieldType":"string","value":"2222"}}
                    ]}}
                ]
            }}]}}]}}"#
        );
        commit_migration(&mut store, &reg.parse_for_provider("cxf", "h1241.cxf", healthy.as_bytes()).unwrap().items, &opts);

        for (bad_line, expected_label) in [
            ("alice:secret@", "URL Credentials"),
            ("ssh:///var/run/prod.sock", "Original URL"),
        ] {
            let damaged = format!(
                r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a1","items":[{{
                    "id":"b1241","title":"MultiHost {kind}",
                    "credentials":[
                        {{"type":"basic-auth","username":"ops","password":"overwrite-attempt"}},
                        {{"type":"custom-fields","id":"{group_id}","label":"{label}","fields":[
                            {{"label":"host","fieldType":"string","value":"prod.example\n{bad_line}"}},
                            {{"label":"port","fieldType":"string","value":"2222"}}
                        ]}}
                    ]
                }}]}}]}}"#
            );
            let parsed = reg.parse_for_provider("cxf", "b1241.cxf", damaged.as_bytes()).unwrap();
            assert!(
                parsed.items[0].has_damaged_credentials,
                "{kind} multiline host with bad 2nd line `{bad_line}` must mark damaged (`F1241`)"
            );
            assert!(
                parsed.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| {
                    f.field_type == "password" && f.label == expected_label && f.value == bad_line
                }),
                "{kind} bad 2nd line `{bad_line}` must be preserved in `{expected_label}` (`F1241`)"
            );
            let r = commit_migration(&mut store, &parsed.items, &opts).report;
            assert_eq!((r.updated_count, r.failed_count), (0, 1));
            assert_eq!(
                store.items.iter().find(|i| i.item_kind == target_kind).unwrap().password,
                "old-healthy-pw"
            );
        }
    }

    // Multiline Server jumpHost with hostless second line must also mark damaged.
    let bad_jump = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{
        "id":"j1241","title":"JumpMulti",
        "credentials":[{"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
            {"label":"host","fieldType":"string","value":"prod.example"},
            {"label":"jumpHost","fieldType":"string","value":"bastion.example\nalice:secret@"}
        ]}]
    }]}]}"#;
    let parsed_jump = reg.parse_for_provider("cxf", "j1241.cxf", bad_jump.as_bytes()).unwrap();
    assert!(
        parsed_jump.items[0].has_damaged_credentials,
        "multiline jumpHost with bad 2nd line must mark damaged (`F1241`)"
    );
}

#[test]
fn onepassword_null_or_missing_declared_host_marks_damaged_and_blocks_url_backfill_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = r#"[{"id":"s0","category":"SERVER","title":"NullHostSrv",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":"2222"},
            {"id":"username","type":"STRING","value":"ops"},
            {"id":"password","type":"CONCEALED","value":"old-healthy-pw"}
        ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "h1242.json", healthy.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "old-healthy-pw");

    // 1. 1PUX Server with `id: "hostname"` having `value: null` or omitted `value` + overview.url backfill.
    for host_field in [r#"{"id":"hostname","title":"Hostname","value":null}"#, r#"{"id":"hostname","title":"Hostname"}"#] {
        let pux = format!(
            r#"{{"accounts":[{{"vaults":[{{"items":[{{
                "uuid":"p1242","categoryUuid":"110",
                "overview":{{"title":"NullHostSrv","url":"ssh://prod.example:2222"}},
                "details":{{"sections":[{{"fields":[
                    {host_field},
                    {{"id":"username","title":"Username","value":{{"string":"ops"}}}}
                ]}}]}}
            }}]}}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("onepassword", "p1242.1pux", pux.as_bytes()).unwrap();
        assert!(
            parsed.items[0].has_damaged_credentials,
            "1PUX Server `{host_field}` must mark damaged (`F1242`)"
        );
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1));
        assert_eq!(store.items[0].password, "old-healthy-pw");
    }

    // 2. CLI Server with `id: "hostname"` having `value: null` or omitted `value` + urls backfill.
    for host_field in [r#"{"id":"hostname","type":"STRING","value":null}"#, r#"{"id":"hostname","type":"STRING"}"#] {
        let cli = format!(
            r#"[{{"id":"c1242","category":"SERVER","title":"NullHostSrv",
                "urls":[{{"href":"ssh://prod.example:2222","primary":true}}],
                "fields":[
                    {host_field},
                    {{"id":"username","type":"STRING","value":"ops"}}
                ]}}]"#
        );
        let parsed = reg.parse_for_provider("onepassword", "c1242.json", cli.as_bytes()).unwrap();
        assert!(
            parsed.items[0].has_damaged_credentials,
            "CLI Server `{host_field}` must mark damaged (`F1242`)"
        );
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1));
        assert_eq!(store.items[0].password, "old-healthy-pw");
    }

    // 3. Positive controls: explicit empty string AND low-priority unfilled optional `Host` label stay healthy.
    let cli_explicit_empty = r#"[{"id":"ok1","category":"SERVER","title":"NullHostSrv",
        "urls":[{"href":"ssh://prod.example:2222","primary":true}],
        "fields":[
            {"id":"hostname","type":"STRING","value":""},
            {"id":"username","type":"STRING","value":"ops"}
        ]}]"#;
    assert!(!reg.parse_for_provider("onepassword", "ok1.json", cli_explicit_empty.as_bytes()).unwrap().items[0].has_damaged_credentials);

    let cli_low_priority_unfilled = r#"[{"id":"ok2","category":"SERVER","title":"NullHostSrv",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"custom_opt","label":"Host","type":"STRING"},
            {"id":"username","type":"STRING","value":"ops"}
        ]}]"#;
    assert!(!reg.parse_for_provider("onepassword", "ok2.json", cli_low_priority_unfilled.as_bytes()).unwrap().items[0].has_damaged_credentials);
}

#[test]
fn cxf_keyfold_empty_username_passkey_split_avoids_identity_collision() {
    let reg = crate::MigrationRegistry::default();
    let mk_pk = |rp: &str, user: &str, cred_tag: &[u8]| {
        let raw = keyfold_crypto::create_passkey_credential(rp, true).unwrap();
        let cred_id = crate::base64url_encode(cred_tag);
        let mut pk = passkey(rp, user, &cred_id);
        pk.user_handle = "Yw".into();
        pk.private_key_pkcs8 = crate::base64url_encode(raw.private_key_pkcs8.as_der());
        pk
    };

    // 1. Same RP: named `alice` first, empty-username second on an unnamed Keyfold GitHub login.
    let mut src1 = login("github.com", "", "");
    src1.title = "GitHub".into();
    src1.source_vault = "Personal".into();
    src1.passkeys = vec![
        mk_pk("github.com", "alice", b"c1243a"),
        mk_pk("github.com", "", b"c1243b"),
    ];
    let doc1 = crate::providers::cxf::export_items_to_cxf_json("Keyfold", &[src1], 1765800001);
    let parsed1 = reg.parse_for_provider("cxf", "kf1243_1.cxf", doc1.as_bytes()).unwrap();
    assert_eq!(parsed1.items.len(), 2);
    assert!(parsed1.items.iter().any(|i| i.title == "GitHub" && i.username.is_empty()));
    let mut store1 = MemoryStore::with_default_vault();
    let r1 = commit_migration(&mut store1, &parsed1.items, &options("skip")).report;
    assert_eq!(
        (r1.imported_count, r1.skipped_count, r1.failed_count),
        (2, 0, 0),
        "empty-vault skip must import both passkeys without identity collision (`F1243`)"
    );
    let id_a = crate::base64url_encode(b"c1243a");
    let id_b = crate::base64url_encode(b"c1243b");
    let ids1: Vec<&str> = store1.items.iter().flat_map(|i| i.passkeys.iter().map(|p| p.credential_id.as_str())).collect();
    assert!(ids1.contains(&id_a.as_str()) && ids1.contains(&id_b.as_str()), "{ids1:?}");

    // 2. Distinct RPs both with empty username, primary domain is `github.com` while `example.com` appears first.
    let mut src2 = login("github.com", "", "");
    src2.domains.push("example.com".into());
    src2.title = "GitHub".into();
    src2.source_vault = "Personal".into();
    src2.passkeys = vec![
        mk_pk("example.com", "", b"c1243c"),
        mk_pk("github.com", "", b"c1243d"),
    ];
    let doc2 = crate::providers::cxf::export_items_to_cxf_json("Keyfold", &[src2], 1765800001);
    let parsed2 = reg.parse_for_provider("cxf", "kf1243_2.cxf", doc2.as_bytes()).unwrap();
    assert_eq!(parsed2.items.len(), 2);
    let mut store2 = MemoryStore::with_default_vault();
    let r2 = commit_migration(&mut store2, &parsed2.items, &options("skip")).report;
    assert_eq!((r2.imported_count, r2.skipped_count, r2.failed_count), (2, 0, 0));

    // 3. Parent + child RPs both with empty username, primary domain `login.github.com` while parent `github.com` appears first.
    let mut src3 = login("login.github.com", "", "");
    src3.title = "GitHub".into();
    src3.source_vault = "Personal".into();
    src3.passkeys = vec![
        mk_pk("github.com", "", b"c1243e"),
        mk_pk("login.github.com", "", b"c1243f"),
    ];
    let doc3 = crate::providers::cxf::export_items_to_cxf_json("Keyfold", &[src3], 1765800001);
    let parsed3 = reg.parse_for_provider("cxf", "kf1243_3.cxf", doc3.as_bytes()).unwrap();
    assert_eq!(parsed3.items.len(), 2);
    let mut store3 = MemoryStore::with_default_vault();
    let r3 = commit_migration(&mut store3, &parsed3.items, &options("skip")).report;
    assert_eq!((r3.imported_count, r3.skipped_count, r3.failed_count), (2, 0, 0));
}

#[test]
fn onepassword_null_or_missing_declared_port_and_database_mark_damaged() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy_srv = r#"[{"id":"s0","category":"SERVER","title":"NullPortSrv",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":"22"},
            {"id":"username","type":"STRING","value":"ops"},
            {"id":"password","type":"CONCEALED","value":"old-srv-pw"}
        ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "hs1244.json", healthy_srv.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items[0].password, "old-srv-pw");

    // 1. 1PUX & CLI Server with `id: "port"` having `value: null` or omitted `value`.
    for port_field in [r#"{"id":"port","title":"Port","value":null}"#, r#"{"id":"port","title":"Port"}"#] {
        let pux = format!(
            r#"{{"accounts":[{{"vaults":[{{"items":[{{
                "uuid":"p1244","categoryUuid":"110",
                "overview":{{"title":"NullPortSrv"}},
                "details":{{"sections":[{{"fields":[
                    {{"id":"hostname","title":"Hostname","value":{{"string":"prod.example"}}}},
                    {port_field},
                    {{"id":"username","title":"Username","value":{{"string":"ops"}}}}
                ]}}]}}
            }}]}}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("onepassword", "p1244.1pux", pux.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "1PUX `{port_field}` must mark damaged (`F1244`)");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1));
        assert_eq!(store.items[0].password, "old-srv-pw");
    }

    for port_field in [r#"{"id":"port","type":"STRING","value":null}"#, r#"{"id":"port","type":"STRING"}"#] {
        let cli = format!(
            r#"[{{"id":"c1244","category":"SERVER","title":"NullPortSrv",
                "fields":[
                    {{"id":"hostname","type":"STRING","value":"prod.example"}},
                    {port_field},
                    {{"id":"username","type":"STRING","value":"ops"}}
                ]}}]"#
        );
        let parsed = reg.parse_for_provider("onepassword", "c1244.json", cli.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "CLI `{port_field}` must mark damaged (`F1244`)");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1));
        assert_eq!(store.items[0].password, "old-srv-pw");
    }

    // 2. Database `id: "database"` with `value: null` marks damaged and blocks overwrite.
    let mut db_store = MemoryStore::with_default_vault();
    let healthy_db = r#"[{"id":"d0","category":"DATABASE","title":"NullDbName",
        "fields":[
            {"id":"hostname","type":"STRING","value":"db.example"},
            {"id":"port","type":"STRING","value":"5432"},
            {"id":"username","type":"STRING","value":"dba"},
            {"id":"password","type":"CONCEALED","value":"old-db-pw"}
        ]}]"#;
    commit_migration(&mut db_store, &reg.parse_for_provider("onepassword", "hd1244.json", healthy_db.as_bytes()).unwrap().items, &opts);
    let bad_db = r#"[{"id":"d1","category":"DATABASE","title":"NullDbName",
        "fields":[
            {"id":"hostname","type":"STRING","value":"db.example"},
            {"id":"port","type":"STRING","value":"5432"},
            {"id":"database","type":"STRING","value":null},
            {"id":"username","type":"STRING","value":"dba"}
        ]}]"#;
    let parsed_db = reg.parse_for_provider("onepassword", "bd1244.json", bad_db.as_bytes()).unwrap();
    assert!(parsed_db.items[0].has_damaged_credentials, "CLI Database null database id must mark damaged");
    let rd = commit_migration(&mut db_store, &parsed_db.items, &opts).report;
    assert_eq!((rd.updated_count, rd.failed_count), (0, 1));
    assert_eq!(db_store.items[0].password, "old-db-pw");

    // 3. Positive controls: explicit empty string AND low-priority unfilled optional Port label stay healthy.
    let cli_empty_port = r#"[{"id":"ok1","category":"SERVER","title":"NullPortSrv",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":""},
            {"id":"username","type":"STRING","value":"ops"}
        ]}]"#;
    assert!(!reg.parse_for_provider("onepassword", "ok1_1244.json", cli_empty_port.as_bytes()).unwrap().items[0].has_damaged_credentials);

    let cli_low_priority_port = r#"[{"id":"ok2","category":"SERVER","title":"NullPortSrv",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":"22"},
            {"id":"opt_p","label":"Port","type":"STRING"},
            {"id":"username","type":"STRING","value":"ops"}
        ]}]"#;
    assert!(!reg.parse_for_provider("onepassword", "ok2_1244.json", cli_low_priority_port.as_bytes()).unwrap().items[0].has_damaged_credentials);
}

#[test]
fn onepassword_host_port_database_id_with_incompatible_special_type_marks_damaged() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();
    let seed = "JBSWY3DPEHPK3PXP";

    let healthy = r#"[
        {"id":"s2222","category":"SERVER","title":"HostOtpSrv","fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":"2222"},
            {"id":"username","type":"STRING","value":"ops"},
            {"id":"password","type":"CONCEALED","value":"keep-2222"}
        ]},
        {"id":"s22","category":"SERVER","title":"HostOtpSrv","fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":"22"},
            {"id":"username","type":"STRING","value":"ops"},
            {"id":"password","type":"CONCEALED","value":"keep-22"}
        ]}
    ]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "h1245.json", healthy.as_bytes()).unwrap().items, &opts);

    // 1. CLI `id: "hostname"` with `type: "OTP"` + URL backfill must mark damaged & preserve raw secret protected.
    let cli_host_otp = format!(
        r#"[{{"id":"c1","category":"SERVER","title":"HostOtpSrv",
            "urls":[{{"href":"ssh://prod.example:2222","primary":true}}],
            "fields":[
                {{"id":"hostname","type":"OTP","label":"Hostname","value":"{seed}"}},
                {{"id":"username","type":"STRING","value":"ops"}}
            ]}}]"#
    );
    let parsed = reg.parse_for_provider("onepassword", "c1245_1.json", cli_host_otp.as_bytes()).unwrap();
    let item = &parsed.items[0];
    assert!(item.has_damaged_credentials, "CLI hostname+OTP must mark damaged (`F1245`)");
    assert!(item.totp_secret.is_empty(), "must not consume conflicting hostname+OTP into totp_secret");
    assert!(
        item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == seed),
        "must preserve conflicting OTP value in protected field"
    );
    let r = commit_migration(&mut store, &parsed.items, &opts).report;
    assert_eq!((r.updated_count, r.failed_count), (0, 1));

    // 2. 1PUX `id: "hostname"` with `value.totp` + overview.url backfill.
    let pux_host_otp = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{{
            "uuid":"p1","categoryUuid":"110",
            "overview":{{"title":"HostOtpSrv","url":"ssh://prod.example:2222"}},
            "details":{{"sections":[{{"fields":[
                {{"id":"hostname","title":"Hostname","value":{{"totp":"{seed}"}}}},
                {{"id":"username","title":"Username","value":{{"string":"ops"}}}}
            ]}}]}}
        }}]}}]}}]}}"#
    );
    let parsed_pux = reg.parse_for_provider("onepassword", "p1245.1pux", pux_host_otp.as_bytes()).unwrap();
    assert!(parsed_pux.items[0].has_damaged_credentials, "1PUX hostname+totp must mark damaged (`F1245`)");
    assert!(parsed_pux.items[0].totp_secret.is_empty());
    let rp = commit_migration(&mut store, &parsed_pux.items, &opts).report;
    assert_eq!((rp.updated_count, rp.failed_count), (0, 1));

    // 3. CLI `id: "port"` with `type: "OTP"` must mark damaged and block default-port 22 overwrite.
    let cli_port_otp = format!(
        r#"[{{"id":"c2","category":"SERVER","title":"HostOtpSrv",
            "fields":[
                {{"id":"hostname","type":"STRING","value":"prod.example"}},
                {{"id":"port","type":"OTP","label":"Port","value":"{seed}"}},
                {{"id":"username","type":"STRING","value":"ops"}}
            ]}}]"#
    );
    let parsed_port = reg.parse_for_provider("onepassword", "c1245_2.json", cli_port_otp.as_bytes()).unwrap();
    assert!(parsed_port.items[0].has_damaged_credentials, "CLI port+OTP must mark damaged");
    let r_port = commit_migration(&mut store, &parsed_port.items, &opts).report;
    assert_eq!((r_port.updated_count, r_port.failed_count), (0, 1));

    // 4. CLI `id: "hostname"` with conflicting `purpose: "NOTES"` + URL backfill.
    let cli_host_notes = r#"[{"id":"c3","category":"SERVER","title":"HostOtpSrv",
        "urls":[{"href":"ssh://prod.example:2222","primary":true}],
        "fields":[
            {"id":"hostname","purpose":"NOTES","type":"STRING","value":"corrupted-note"},
            {"id":"username","type":"STRING","value":"ops"}
        ]}]"#;
    let parsed_notes = reg.parse_for_provider("onepassword", "c1245_3.json", cli_host_notes.as_bytes()).unwrap();
    assert!(parsed_notes.items[0].has_damaged_credentials, "CLI hostname+NOTES must mark damaged");
    let r_notes = commit_migration(&mut store, &parsed_notes.items, &opts).report;
    assert_eq!((r_notes.updated_count, r_notes.failed_count), (0, 1));

    assert_eq!(store.items.iter().find(|i| i.dev_meta.port == "2222").unwrap().password, "keep-2222");
    assert_eq!(store.items.iter().find(|i| i.dev_meta.port == "22").unwrap().password, "keep-22");
}

#[test]
fn cxf_duplicate_fallback_structured_host_and_jumphost_check_each_line_for_damage() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[
        {"id":"s0","title":"DupHostSrv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"old-srv-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"prod.example"},
                {"fieldType":"string","label":"port","value":"22"}
            ]}
        ]},
        {"id":"d0","title":"DupHostDb","credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"old-db-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"host","value":"db.example"},
                {"fieldType":"string","label":"port","value":"5432"},
                {"fieldType":"string","label":"databaseName","value":"app"}
            ]}
        ]}
    ]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "h1246.cxf", healthy.as_bytes()).unwrap().items, &opts);

    // 1. Server with valid first `host` and hostless second `host` (both single-line and multiline).
    for second_host in ["alice:secret@", "backup.example\\nalice:secret@"] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","items":[{{"id":"s1","title":"DupHostSrv","credentials":[
                {{"type":"basic-auth","username":{{"value":"ops"}},"password":{{"value":"wiped"}}}},
                {{"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                    {{"fieldType":"string","label":"host","value":"prod.example"}},
                    {{"fieldType":"string","label":"port","value":"22"}},
                    {{"fieldType":"string","label":"host","value":"{second_host}"}}
                ]}}
            ]}}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "s1246.cxf", doc.as_bytes()).unwrap();
        let item = &parsed.items[0];
        assert!(item.has_damaged_credentials, "duplicate host `{second_host}` must mark damaged (`F1246`)");
        let fields: Vec<_> = item.sections.iter().flat_map(|s| &s.fields).collect();
        assert!(
            fields.iter().any(|f| f.field_type == "password" && f.value.contains("alice:secret@")),
            "hostless fallback credential must stay protected in URL Credentials: {fields:?}"
        );
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1));
    }

    // 2. Server with valid first `jumpHost` and hostless second `jumpHost`.
    let jump_doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{"id":"s2","title":"DupHostSrv","credentials":[
        {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"wiped"}},
        {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
            {"fieldType":"string","label":"host","value":"prod.example"},
            {"fieldType":"string","label":"port","value":"22"},
            {"fieldType":"string","label":"jumpHost","value":"bastion.example"},
            {"fieldType":"string","label":"jumpHost","value":"ops:jump-pw@"}
        ]}
    ]}]}]}"#;
    let parsed_jump = reg.parse_for_provider("cxf", "j1246.cxf", jump_doc.as_bytes()).unwrap();
    assert!(parsed_jump.items[0].has_damaged_credentials, "duplicate hostless jumpHost must mark damaged (`F1246`)");
    let rj = commit_migration(&mut store, &parsed_jump.items, &opts).report;
    assert_eq!((rj.updated_count, rj.failed_count), (0, 1));

    // 3. Database with valid first `host` and hostless non-userinfo second `host` (`ssh:///var/run/db.sock`).
    let db_doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{"id":"d1","title":"DupHostDb","credentials":[
        {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"wiped"}},
        {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
            {"fieldType":"string","label":"host","value":"db.example"},
            {"fieldType":"string","label":"port","value":"5432"},
            {"fieldType":"string","label":"databaseName","value":"app"},
            {"fieldType":"string","label":"host","value":"ssh:///var/run/db.sock"}
        ]}
    ]}]}]}"#;
    let parsed_db = reg.parse_for_provider("cxf", "d1246.cxf", db_doc.as_bytes()).unwrap();
    assert!(parsed_db.items[0].has_damaged_credentials, "duplicate hostless database host must mark damaged (`F1246`)");
    let db_fields: Vec<_> = parsed_db.items[0].sections.iter().flat_map(|s| &s.fields).collect();
    assert!(
        db_fields.iter().any(|f| f.field_type == "password" && f.value == "ssh:///var/run/db.sock"),
        "hostless non-userinfo fallback host must be preserved in Original URL: {db_fields:?}"
    );
    let rd = commit_migration(&mut store, &parsed_db.items, &opts).report;
    assert_eq!((rd.updated_count, rd.failed_count), (0, 1));

    assert_eq!(store.items.iter().find(|i| i.title == "DupHostSrv").unwrap().password, "old-srv-pw");
    assert_eq!(store.items.iter().find(|i| i.title == "DupHostDb").unwrap().password, "old-db-pw");
}

#[test]
fn onepassword_host_address_conflict_sanitizes_embedded_credentials() {
    let reg = crate::MigrationRegistry::default();

    // 1. CLI Server `id: "hostname"` + `type: "ADDRESS"` with embedded userinfo URLs.
    for (raw_val, secret) in [
        ("ssh://ops:pw1247@prod.example", "pw1247"),
        ("; //ops:pw1247b@prod.example", "pw1247b"),
        ("ssh://ops:pw1247c@", "pw1247c"),
    ] {
        let cli = format!(
            r#"[{{"id":"c1247","category":"SERVER","title":"AddrHost",
                "fields":[{{"id":"hostname","type":"ADDRESS","label":"Hostname","value":"{raw_val}"}}]}}]"#
        );
        let parsed = reg.parse_for_provider("onepassword", "c1247.json", cli.as_bytes()).unwrap();
        let item = &parsed.items[0];
        assert!(item.has_damaged_credentials, "CLI hostname+ADDRESS `{raw_val}` must mark damaged");
        let fields: Vec<_> = item.sections.iter().flat_map(|s| &s.fields).collect();
        assert!(
            !fields.iter().any(|f| f.field_type != "password" && f.value.contains(secret)),
            "plaintext field must NEVER contain embedded password `{secret}` (`F1247`): {fields:?}"
        );
        assert!(
            fields.iter().any(|f| f.field_type == "password" && f.value.contains(secret)),
            "full credentialed URL must stay protected in URL Credentials (`F1247`): {fields:?}"
        );
    }

    // 2. 1PUX Server `id: "hostname"` + `value.address` with embedded userinfo URL.
    let pux = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"p1247","categoryUuid":"110",
        "overview":{"title":"AddrHostPux"},
        "details":{"sections":[{"fields":[
            {"id":"hostname","title":"Hostname","value":{"address":{"street":"ssh://ops:pw1247pux@prod.example"}}}
        ]}]}
    }]}]}]}"#;
    let parsed_pux = reg.parse_for_provider("onepassword", "p1247.1pux", pux.as_bytes()).unwrap();
    let item_pux = &parsed_pux.items[0];
    assert!(item_pux.has_damaged_credentials);
    let pux_fields: Vec<_> = item_pux.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(
        !pux_fields.iter().any(|f| f.field_type != "password" && f.value.contains("pw1247pux")),
        "1PUX plaintext address must NEVER expose embedded password (`F1247`): {pux_fields:?}"
    );
    assert!(
        pux_fields.iter().any(|f| f.field_type == "password" && f.value.contains("pw1247pux")),
        "1PUX credentialed host address must stay protected: {pux_fields:?}"
    );
}

#[test]
fn cxf_protected_fallback_host_and_jumphost_still_mark_hostless_damage() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[
        {"id":"s0","title":"ProtHostSrv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"old-srv-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"prod.example"},
                {"fieldType":"string","label":"port","value":"22"}
            ]}
        ]},
        {"id":"d0","title":"ProtHostDb","credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"old-db-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"host","value":"db.example"},
                {"fieldType":"string","label":"port","value":"5432"},
                {"fieldType":"string","label":"databaseName","value":"app"}
            ]}
        ]}
    ]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "h1248.cxf", healthy.as_bytes()).unwrap().items, &opts);

    // 1. Server second `host` (`fieldType: "url"` promoted to protected, or explicit `"concealed"`) with hostless URL.
    for (ftype, val) in [
        ("url", "https://ops:pw1248@"),
        ("url", "https://backup.example\\nhttps://ops:pw1248@"),
        ("concealed", "alice:pw1248@"),
    ] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","items":[{{"id":"s1","title":"ProtHostSrv","credentials":[
                {{"type":"basic-auth","username":{{"value":"ops"}},"password":{{"value":"wiped"}}}},
                {{"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                    {{"fieldType":"string","label":"host","value":"prod.example"}},
                    {{"fieldType":"string","label":"port","value":"22"}},
                    {{"fieldType":"{ftype}","label":"host","value":"{val}"}}
                ]}}
            ]}}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "s1248.cxf", doc.as_bytes()).unwrap();
        let item = &parsed.items[0];
        assert!(item.has_damaged_credentials, "protected fallback host ({ftype}: {val}) must mark damaged (`F1248`)");
        let fields: Vec<_> = item.sections.iter().flat_map(|s| &s.fields).collect();
        assert!(fields.iter().any(|f| f.field_type == "password" && f.value.contains("pw1248")));
        assert!(!fields.iter().any(|f| f.field_type != "password" && f.value.contains("pw1248")));
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1));
    }

    // 2. Server second `jumpHost` with `fieldType: "url"` and hostless credential URL.
    let jump_doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{"id":"s2","title":"ProtHostSrv","credentials":[
        {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"wiped"}},
        {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
            {"fieldType":"string","label":"host","value":"prod.example"},
            {"fieldType":"string","label":"port","value":"22"},
            {"fieldType":"string","label":"jumpHost","value":"bastion.example"},
            {"fieldType":"url","label":"jumpHost","value":"ssh://ops:jpw1248@"}
        ]}
    ]}]}]}"#;
    let parsed_j = reg.parse_for_provider("cxf", "j1248.cxf", jump_doc.as_bytes()).unwrap();
    assert!(parsed_j.items[0].has_damaged_credentials, "protected fallback jumpHost must mark damaged (`F1248`)");
    assert_eq!(commit_migration(&mut store, &parsed_j.items, &opts).report.failed_count, 1);

    // 3. Database second `host` with `fieldType: "url"` and hostless credential URL.
    let db_doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{"id":"d1","title":"ProtHostDb","credentials":[
        {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"wiped"}},
        {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
            {"fieldType":"string","label":"host","value":"db.example"},
            {"fieldType":"string","label":"port","value":"5432"},
            {"fieldType":"string","label":"databaseName","value":"app"},
            {"fieldType":"url","label":"host","value":"postgres://dba:dpw1248@"}
        ]}
    ]}]}]}"#;
    let parsed_d = reg.parse_for_provider("cxf", "d1248.cxf", db_doc.as_bytes()).unwrap();
    assert!(parsed_d.items[0].has_damaged_credentials, "protected fallback DB host must mark damaged (`F1248`)");
    assert_eq!(commit_migration(&mut store, &parsed_d.items, &opts).report.failed_count, 1);

    assert_eq!(store.items.iter().find(|i| i.title == "ProtHostSrv").unwrap().password, "old-srv-pw");
    assert_eq!(store.items.iter().find(|i| i.title == "ProtHostDb").unwrap().password, "old-db-pw");

    // 4. Positive control: valid credentialed URL on second `host` stays healthy AND protected.
    let ok_doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{"id":"s3","title":"ProtHostSrv","credentials":[
        {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"updated-srv-pw"}},
        {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
            {"fieldType":"string","label":"host","value":"prod.example"},
            {"fieldType":"string","label":"port","value":"22"},
            {"fieldType":"url","label":"host","value":"https://ops:okpw@backup.example"}
        ]}
    ]}]}]}"#;
    let parsed_ok = reg.parse_for_provider("cxf", "ok1248.cxf", ok_doc.as_bytes()).unwrap();
    assert!(!parsed_ok.items[0].has_damaged_credentials);
    let ok_fields: Vec<_> = parsed_ok.items[0].sections.iter().flat_map(|s| &s.fields).collect();
    assert!(ok_fields.iter().any(|f| f.field_type == "password" && f.value == "https://ops:okpw@backup.example"));
}

#[test]
fn onepassword_duplicate_server_host_validates_inline_ports() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = r#"[{"id":"s0","category":"SERVER","title":"DupPortSrv",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":"22"},
            {"id":"username","type":"STRING","value":"ops"},
            {"id":"password","type":"CONCEALED","value":"old-srv-pw"}
        ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "h1249.json", healthy.as_bytes()).unwrap().items, &opts);

    for bad_second in [
        "backup.example:70000",
        "backup.example:+2222",
        "[backup.example:2222]",
        "backup.example..:2222",
        "ok.example;dr.example:70000",
    ] {
        // CLI
        let cli = format!(
            r#"[{{"id":"c1","category":"SERVER","title":"DupPortSrv","fields":[
                {{"id":"hostname","type":"STRING","value":"prod.example"}},
                {{"id":"host","type":"STRING","label":"Backup Host","value":"{bad_second}"}},
                {{"id":"username","type":"STRING","value":"ops"}}
            ]}}]"#
        );
        let parsed = reg.parse_for_provider("onepassword", "c1249.json", cli.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "CLI duplicate server host `{bad_second}` must mark damaged (`F1249`)");
        assert!(
            parsed.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.label == "Backup Host"),
            "fallback field should remain preserved"
        );
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1));
    }

    // 1PUX
    let pux = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"p1","categoryUuid":"110","overview":{"title":"DupPortSrv"},
        "details":{"sections":[{"fields":[
            {"id":"hostname","title":"Hostname","value":{"string":"prod.example"}},
            {"id":"host","title":"Backup Host","value":{"string":"backup.example:70000"}},
            {"id":"username","title":"Username","value":{"string":"ops"}}
        ]}]}
    }]}]}]}"#;
    let parsed_pux = reg.parse_for_provider("onepassword", "p1249.1pux", pux.as_bytes()).unwrap();
    assert!(parsed_pux.items[0].has_damaged_credentials, "1PUX duplicate server host `:70000` must mark damaged (`F1249`)");
    assert_eq!(commit_migration(&mut store, &parsed_pux.items, &opts).report.failed_count, 1);
    assert_eq!(store.items[0].password, "old-srv-pw");

    // Positive control: valid duplicate server host with valid inline port stays healthy.
    let ok_cli = r#"[{"id":"ok1","category":"SERVER","title":"DupPortSrv","fields":[
        {"id":"hostname","type":"STRING","value":"prod.example"},
        {"id":"host","type":"STRING","label":"Backup Host","value":"backup.example:2222"},
        {"id":"username","type":"STRING","value":"ops"},
        {"id":"password","type":"CONCEALED","value":"new-srv-pw"}
    ]}]"#;
    let parsed_ok = reg.parse_for_provider("onepassword", "ok1249.json", ok_cli.as_bytes()).unwrap();
    assert!(!parsed_ok.items[0].has_damaged_credentials);
    let r_ok = commit_migration(&mut store, &parsed_ok.items, &opts).report;
    assert_eq!((r_ok.updated_count, r_ok.failed_count), (1, 0));
    assert_eq!(store.items[0].password, "new-srv-pw");
}

#[test]
fn onepassword_jump_host_auxiliary_labels_do_not_infer_primary_host() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = r#"[{"id":"s0","category":"SERVER","title":"JumpAuxSrv",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":"2222"},
            {"id":"username","type":"STRING","value":"ops"},
            {"id":"password","type":"CONCEALED","value":"old-srv-pw"}
        ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "h1250.json", healthy.as_bytes()).unwrap().items, &opts);

    // 1. Unfilled optional `Jump Host Port` / `Jump Host Username` / `Bastion Host Port` on a
    // URL-backed Server must NOT mark damaged or block overwrite (`F1250`).
    let cli_unfilled = r#"[{"id":"c1","category":"SERVER","title":"JumpAuxSrv",
        "urls":[{"href":"ssh://prod.example:2222","primary":true}],
        "fields":[
            {"id":"custom_jp","label":"Jump Host Port","type":"STRING"},
            {"id":"custom_ju","label":"Jump Host Username","type":"STRING"},
            {"id":"custom_bp","label":"Bastion Host Port","type":"STRING"},
            {"id":"username","type":"STRING","value":"ops"},
            {"id":"password","type":"CONCEALED","value":"updated-pw"}
        ]}]"#;
    let parsed_unfilled = reg.parse_for_provider("onepassword", "c1250_1.json", cli_unfilled.as_bytes()).unwrap();
    assert!(
        !parsed_unfilled.items[0].has_damaged_credentials,
        "unfilled Jump Host Port/Username must NOT be inferred as Host damage (`F1250`)"
    );
    assert_eq!(parsed_unfilled.items[0].dev_meta.host, "prod.example");
    assert_eq!(parsed_unfilled.items[0].dev_meta.port, "2222");
    let r1 = commit_migration(&mut store, &parsed_unfilled.items, &opts).report;
    assert_eq!((r1.updated_count, r1.failed_count), (1, 0));
    assert_eq!(store.items[0].password, "updated-pw");

    // 2. Filled Jump Host auxiliary fields must stay custom fields and NOT hijack `dev_meta.host` or `ssh_public_key`.
    let cli_filled = r#"[{"id":"c2","category":"SERVER","title":"JumpAuxSrv2",
        "urls":[{"href":"ssh://prod.example:2222","primary":true}],
        "fields":[
            {"id":"custom_jh","label":"Jump Host","type":"STRING","value":"bastion.example"},
            {"id":"custom_jp","label":"Jump Host Port","type":"STRING","value":"2200"},
            {"id":"custom_ju","label":"Jump Host Username","type":"STRING","value":"jump-ops"},
            {"id":"custom_bu","label":"Bastion Host Username","type":"STRING","value":"bastion-ops"},
            {"id":"custom_jk","label":"Jump Host Public Key","type":"STRING","value":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJUMP"}
        ]}]"#;
    let parsed_filled = reg.parse_for_provider("onepassword", "c1250_2.json", cli_filled.as_bytes()).unwrap();
    let item = &parsed_filled.items[0];
    assert!(!item.has_damaged_credentials);
    assert_eq!(item.dev_meta.host, "prod.example", "Jump Host Port must not become dev_meta.host (`F1250`)");
    assert_eq!(item.dev_meta.port, "2222");
    assert_eq!(item.dev_meta.jump_host, "bastion.example");
    assert!(item.dev_meta.ssh_public_key.is_empty(), "Jump Host Public Key must not hijack server ssh_public_key");
    let fields: Vec<_> = item.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(fields.iter().any(|f| f.label == "Jump Host Port" && f.value == "2200"));
    assert!(fields.iter().any(|f| f.label == "Jump Host Username" && f.value == "jump-ops"));
    assert!(fields.iter().any(|f| f.label == "Bastion Host Username" && f.value == "bastion-ops"));
    assert!(fields.iter().any(|f| f.label == "Jump Host Public Key"));
}

#[test]
fn onepassword_bastion_host_url_label_routes_to_jump_host_and_sanitizes_credentials() {
    let reg = crate::MigrationRegistry::default();
    let cli = r#"[{"id":"s1251","category":"SERVER","title":"BastionUrlSrv",
        "urls":[{"href":"ssh://prod.example:22","primary":true}],
        "fields":[
            {"id":"custom_burl","label":"Bastion Host URL","type":"STRING","value":"ssh://ops:secret1251@jump.example:2222"},
            {"id":"custom_bport","label":"Bastion Host Port","type":"STRING","value":"2222"},
            {"id":"custom_buser","label":"Bastion Host Username","type":"STRING","value":"ops"}
        ]}]"#;
    let parsed = reg.parse_for_provider("onepassword", "c1251.json", cli.as_bytes()).unwrap();
    let item = &parsed.items[0];
    assert_eq!(item.dev_meta.host, "prod.example");
    assert_eq!(
        item.dev_meta.jump_host, "ssh://ops@jump.example:2222",
        "Bastion Host URL must route to JumpHost and strip password (`F1251`)"
    );
    assert!(!item.dev_meta.jump_host.contains("secret1251"));
    let fields: Vec<_> = item.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(
        !fields.iter().any(|f| f.field_type != "password" && f.value.contains("secret1251")),
        "plaintext fields must never expose Bastion Host URL password (`F1251`): {fields:?}"
    );
    assert!(
        fields.iter().any(|f| f.field_type == "password" && f.value.contains("secret1251")),
        "full Bastion Host URL must be preserved in protected URL Credentials: {fields:?}"
    );
    assert!(fields.iter().any(|f| f.label == "Bastion Host Port" && f.value == "2222"));
    assert!(fields.iter().any(|f| f.label == "Bastion Host Username" && f.value == "ops"));
}

#[test]
fn onepassword_concealed_host_and_jump_host_still_validate_damage() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = r#"[{"id":"s0","category":"SERVER","title":"ConcealedHostSrv",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"port","type":"STRING","value":"22"},
            {"id":"username","type":"STRING","value":"ops"},
            {"id":"password","type":"CONCEALED","value":"old-srv-pw"}
        ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "h1252.json", healthy.as_bytes()).unwrap().items, &opts);

    // 1. CLI Server with valid `hostname` + concealed same-priority `id: "host"` having invalid port `:70000`.
    let cli_bad = r#"[{"id":"c1","category":"SERVER","title":"ConcealedHostSrv",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"host","type":"CONCEALED","label":"Backup Host","value":"backup.example:70000"},
            {"id":"username","type":"STRING","value":"ops"}
        ]}]"#;
    let parsed_cli = reg.parse_for_provider("onepassword", "c1252.json", cli_bad.as_bytes()).unwrap();
    assert!(
        parsed_cli.items[0].has_damaged_credentials,
        "CLI concealed duplicate host `:70000` must mark damaged (`F1252`)"
    );
    assert!(
        parsed_cli.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value == "backup.example:70000")
    );
    assert_eq!(commit_migration(&mut store, &parsed_cli.items, &opts).report.failed_count, 1);

    // 2. 1PUX Server with valid `hostname` + `value.concealed` `id: "host"` having invalid port `:70000`.
    let pux_bad = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"p1","categoryUuid":"110","overview":{"title":"ConcealedHostSrv"},
        "details":{"sections":[{"fields":[
            {"id":"hostname","title":"Hostname","value":{"string":"prod.example"}},
            {"id":"host","title":"Backup Host","value":{"concealed":"backup.example:70000"}},
            {"id":"username","title":"Username","value":{"string":"ops"}}
        ]}]}
    }]}]}]}"#;
    let parsed_pux = reg.parse_for_provider("onepassword", "p1252.1pux", pux_bad.as_bytes()).unwrap();
    assert!(
        parsed_pux.items[0].has_damaged_credentials,
        "1PUX concealed duplicate host `:70000` must mark damaged (`F1252`)"
    );
    assert_eq!(commit_migration(&mut store, &parsed_pux.items, &opts).report.failed_count, 1);

    // 3. CLI concealed hostless `jump_host` must also mark damaged.
    let cli_jump_bad = r#"[{"id":"c2","category":"SERVER","title":"ConcealedHostSrv",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"jump_host","type":"CONCEALED","label":"Jump Host","value":"ops:pw@"},
            {"id":"username","type":"STRING","value":"ops"}
        ]}]"#;
    let parsed_jump = reg.parse_for_provider("onepassword", "cj1252.json", cli_jump_bad.as_bytes()).unwrap();
    assert!(parsed_jump.items[0].has_damaged_credentials, "concealed hostless jump_host must mark damaged");
    assert_eq!(commit_migration(&mut store, &parsed_jump.items, &opts).report.failed_count, 1);
    assert_eq!(store.items[0].password, "old-srv-pw");

    // 4. Positive control: valid concealed duplicate host stays healthy and protected.
    let cli_ok = r#"[{"id":"ok1","category":"SERVER","title":"ConcealedHostSrv",
        "fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"host","type":"CONCEALED","label":"Backup Host","value":"backup.example:2222"},
            {"id":"username","type":"STRING","value":"ops"},
            {"id":"password","type":"CONCEALED","value":"updated-pw"}
        ]}]"#;
    let parsed_ok = reg.parse_for_provider("onepassword", "ok1252.json", cli_ok.as_bytes()).unwrap();
    assert!(!parsed_ok.items[0].has_damaged_credentials);
    assert_eq!(commit_migration(&mut store, &parsed_ok.items, &opts).report.updated_count, 1);
}

#[test]
fn cxf_non_string_null_or_missing_structured_host_marks_damaged() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[
        {"id":"s0","title":"NullUrlHostSrv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"old-srv-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"prod.example"},
                {"fieldType":"string","label":"port","value":"2222"}
            ]}
        ]},
        {"id":"d0","title":"NullUrlHostDb","credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"old-db-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"host","value":"db.example"},
                {"fieldType":"string","label":"port","value":"5432"},
                {"fieldType":"string","label":"databaseName","value":"app"}
            ]}
        ]}
    ]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "h1253.cxf", healthy.as_bytes()).unwrap().items, &opts);

    // 1. Server `keyfold.meta.server` with `fieldType: "url"` or `"concealed-string"` and `value: null` + scope.urls backfill.
    for host_field in [
        r#"{"label":"host","fieldType":"url","value":null}"#,
        r#"{"label":"host","fieldType":"url"}"#,
        r#"{"label":"host","fieldType":"concealed-string","value":null}"#,
    ] {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","items":[{{
                "id":"s1","title":"NullUrlHostSrv","scope":{{"urls":["ssh://prod.example:2222"]}},
                "credentials":[
                    {{"type":"basic-auth","username":{{"value":"ops"}},"password":{{"value":"wiped"}}}},
                    {{"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                        {host_field},
                        {{"label":"port","fieldType":"string","value":"2222"}}
                    ]}}
                ]
            }}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "s1253.cxf", doc.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "Server `{host_field}` must mark damaged (`F1253`)");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1));
    }

    // 2. Database `keyfold.meta.database` with `fieldType: "url"`, `value: null` + scope.urls backfill.
    let db_doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"d1","title":"NullUrlHostDb","scope":{"urls":["postgres://db.example:5432"]},
        "credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"wiped"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"label":"host","fieldType":"url","value":null},
                {"label":"port","fieldType":"string","value":"5432"},
                {"label":"databaseName","fieldType":"string","value":"app"}
            ]}
        ]
    }]}]}"#;
    let parsed_db = reg.parse_for_provider("cxf", "d1253.cxf", db_doc.as_bytes()).unwrap();
    assert!(parsed_db.items[0].has_damaged_credentials, "Database non-string null host must mark damaged (`F1253`)");
    assert_eq!(commit_migration(&mut store, &parsed_db.items, &opts).report.failed_count, 1);

    assert_eq!(store.items.iter().find(|i| i.title == "NullUrlHostSrv").unwrap().password, "old-srv-pw");
    assert_eq!(store.items.iter().find(|i| i.title == "NullUrlHostDb").unwrap().password, "old-db-pw");
}

#[test]
fn apple_and_onepassword_csv_preserve_explicit_port_in_additional_url() {
    let reg = crate::MigrationRegistry::default();

    // 1. Apple Passwords CSV with explicit port `https://app.example:8443`
    let apple_csv = "Title,URL,Username,Password,Notes,OTPAuth\nAdmin,https://app.example:8443,alice,secret1254,,\nPlain,https://plain.example,bob,secret2,,\n";
    let parsed_apple = reg
        .parse_for_provider("apple_passwords", "passwords.csv", apple_csv.as_bytes())
        .unwrap();
    assert_eq!(parsed_apple.items.len(), 2);
    let admin = &parsed_apple.items[0];
    assert_eq!(admin.domains, vec!["app.example"]);
    let admin_fields: Vec<_> = admin.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(
        admin_fields
            .iter()
            .any(|f| f.field_type == "url" && f.label == "Additional URL" && f.value == "https://app.example:8443"),
        "Apple CSV must preserve explicit port URL in Additional URL without widening domains (`F1254`): {admin_fields:?}"
    );
    // Negative control: portless URL must NOT emit Additional URL.
    let plain_fields: Vec<_> = parsed_apple.items[1].sections.iter().flat_map(|s| &s.fields).collect();
    assert!(!plain_fields.iter().any(|f| f.label == "Additional URL"), "{plain_fields:?}");

    // 2. 1Password CSV Login with explicit port `https://portal.example:9443`
    let op_csv = "Title,Url,Username,Password,Notes,Type\nPortal,https://portal.example:9443,alice,secret1254,,Login\n";
    let parsed_op = reg
        .parse_for_provider("onepassword", "export.csv", op_csv.as_bytes())
        .unwrap();
    assert_eq!(parsed_op.items[0].domains, vec!["portal.example"]);
    let op_fields: Vec<_> = parsed_op.items[0].sections.iter().flat_map(|s| &s.fields).collect();
    assert!(
        op_fields
            .iter()
            .any(|f| f.field_type == "url" && f.label == "Additional URL" && f.value == "https://portal.example:9443"),
        "1Password CSV Login must preserve explicit port URL in Additional URL: {op_fields:?}"
    );
}

#[test]
fn server_and_database_dedup_matches_inline_port_host_with_split_host_and_port() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // Seed stored Server `(host="srv.example", port="2222")` and Database `(host="db.example", port="6432", db="orders")`.
    let seeded = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[
        {"id":"s0","title":"AppSrv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"old-srv-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"srv.example"},
                {"fieldType":"string","label":"port","value":"2222"}
            ]}
        ]},
        {"id":"d0","title":"AppDb","credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"old-db-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"host","value":"db.example"},
                {"fieldType":"string","label":"port","value":"6432"},
                {"fieldType":"string","label":"databaseName","value":"orders"}
            ]}
        ]}
    ]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "seed1255.cxf", seeded.as_bytes()).unwrap().items, &opts);

    // Import CXF items with inline ports in display `host` (`srv.example:2222`, `db.example:6432`) and empty `port`.
    let incoming_inline = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[
        {"id":"s1","title":"AppSrv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"new-srv-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"srv.example:2222"}
            ]}
        ]},
        {"id":"d1","title":"AppDb","credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"new-db-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"host","value":"db.example:6432"},
                {"fieldType":"string","label":"databaseName","value":"orders"}
            ]}
        ]}
    ]}]}"#;
    let parsed = reg.parse_for_provider("cxf", "inline1255.cxf", incoming_inline.as_bytes()).unwrap();
    // Preserve raw display value in `dev_meta.host`.
    assert_eq!(parsed.items[0].dev_meta.host, "srv.example:2222");
    assert_eq!(parsed.items[1].dev_meta.host, "db.example:6432");

    // Preview duplicate detection & commit overwrite must match the existing split `(host, port)` records (`F1255`).
    let flags = duplicate_flags(&store.items, &parsed.items, None);
    assert_eq!(flags, vec![true, true], "preview must flag inline-port host as duplicate of split host+port (`F1255`)");
    let r = commit_migration(&mut store, &parsed.items, &opts).report;
    assert_eq!((r.imported_count, r.updated_count, r.failed_count), (0, 2, 0), "overwrite must update existing items instead of creating duplicates (`F1255`)");
    assert_eq!(store.items.len(), 2);

    // Explicit `port` takes precedence over inline port: `srv.example:2222` + `port="2200"` is a DISTINCT item!
    let explicit_override = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[
        {"id":"s2","title":"AppSrv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"port-2200-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"srv.example:2222"},
                {"fieldType":"string","label":"port","value":"2200"}
            ]}
        ]}
    ]}]}"#;
    let parsed_override = reg.parse_for_provider("cxf", "ov1255.cxf", explicit_override.as_bytes()).unwrap();
    let flags_ov = duplicate_flags(&store.items, &parsed_override.items, None);
    assert_eq!(flags_ov, vec![false], "explicit port must override inline port in dedup key (`F1255`)");
}

#[test]
fn onepassword_jump_host_format_hint_label_sanitizes_embedded_credentials() {
    let reg = crate::MigrationRegistry::default();
    for label in [
        "Jump Host URL (user@host:port)",
        "Bastion (user@host:port)",
        "Jump Host URL (with port)",
        "跳板机地址（用户@主机:端口）",
    ] {
        let cli = format!(
            r#"[{{"id":"jh1258","category":"SERVER","title":"FmtHintJump","fields":[
                {{"id":"hostname","type":"STRING","value":"prod.example"}},
                {{"id":"custom_jh","type":"STRING","label":"{label}","value":"ssh://ops:secret1258@jump.example:2222"}}
            ]}}]"#
        );
        let parsed = reg.parse_for_provider("onepassword", "jh1258.json", cli.as_bytes()).unwrap();
        let item = &parsed.items[0];
        assert_eq!(
            item.dev_meta.jump_host, "ssh://ops@jump.example:2222",
            "format-hinted jump host label `{label}` must route to jump_host and strip password (`F1258`)"
        );
        assert!(
            !item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type != "password" && f.value.contains("secret1258")),
            "password from `{label}` must NEVER appear in plaintext custom fields (`F1258`)"
        );
        assert!(
            item.sections.iter().flat_map(|s| &s.fields).any(|f| {
                f.field_type == "password"
                    && f.label == "URL Credentials"
                    && f.value == "ssh://ops:secret1258@jump.example:2222"
            }),
            "original jump-host credentials from `{label}` must be preserved in URL Credentials (`F1258`)"
        );
    }

    // Negative controls: real auxiliary port / username / note / key labels still do not hijack JumpHost or Host.
    let aux_cli = r#"[{"id":"jh1258-aux","category":"SERVER","title":"AuxJump","fields":[
        {"id":"hostname","type":"STRING","value":"prod.example"},
        {"id":"c1","type":"STRING","label":"Jump Host Port","value":"2222"},
        {"id":"c2","type":"STRING","label":"Bastion Host Username","value":"ops"},
        {"id":"c3","type":"STRING","label":"Jump Host (Port)","value":"2200"},
        {"id":"c4","type":"STRING","label":"Bastion Notes","value":"only from vpn"}
    ]}]"#;
    let parsed_aux = reg.parse_for_provider("onepassword", "aux1258.json", aux_cli.as_bytes()).unwrap();
    assert_eq!(parsed_aux.items[0].dev_meta.host, "prod.example");
    assert!(parsed_aux.items[0].dev_meta.jump_host.is_empty());
    assert!(!parsed_aux.items[0].has_damaged_credentials);
}

#[test]
fn cxf_and_onepassword_database_fallback_host_rejects_invalid_inline_ports() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[
        {"id":"s0","title":"FallbackPortSrv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"old-srv-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"prod.example"},
                {"fieldType":"string","label":"port","value":"22"}
            ]}
        ]},
        {"id":"d0","title":"FallbackPortDb","credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"old-db-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"host","value":"db.example"},
                {"fieldType":"string","label":"port","value":"5432"},
                {"fieldType":"string","label":"databaseName","value":"orders"}
            ]}
        ]}
    ]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "h1259.cxf", healthy.as_bytes()).unwrap().items, &opts);

    for bad_host in [
        "backup.example:70000",
        "[2001:db8::1]:70000",
        "backup.example:+2222",
        "backup.example:22:22",
    ] {
        // CXF Server fallback duplicate host
        let cxf_srv = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","items":[{{
                "id":"s1","title":"FallbackPortSrv","credentials":[
                    {{"type":"basic-auth","username":{{"value":"ops"}},"password":{{"value":"overwrite-srv"}}}},
                    {{"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                        {{"fieldType":"string","label":"host","value":"prod.example"}},
                        {{"fieldType":"string","label":"host","value":"{bad_host}"}},
                        {{"fieldType":"string","label":"port","value":"22"}}
                    ]}}
                ]
            }}]}}]}}"#
        );
        let parsed_srv = reg.parse_for_provider("cxf", "s1259.cxf", cxf_srv.as_bytes()).unwrap();
        assert!(
            parsed_srv.items[0].has_damaged_credentials,
            "CXF Server fallback host `{bad_host}` must mark damaged (`F1259`)"
        );
        assert_eq!(commit_migration(&mut store, &parsed_srv.items, &opts).report.failed_count, 1);

        // 1Password Database duplicate host
        let op_db = format!(
            r#"[{{"id":"d1","category":"DATABASE","title":"FallbackPortDb","fields":[
                {{"id":"hostname","type":"STRING","value":"db.example"}},
                {{"id":"host","type":"STRING","label":"Replica Host","value":"{bad_host}"}},
                {{"id":"port","type":"STRING","value":"5432"}},
                {{"id":"database","type":"STRING","value":"orders"}},
                {{"id":"username","type":"STRING","value":"dba"}},
                {{"id":"password","type":"CONCEALED","value":"overwrite-db"}}
            ]}}]"#
        );
        let parsed_db = reg.parse_for_provider("onepassword", "d1259.json", op_db.as_bytes()).unwrap();
        assert!(
            parsed_db.items[0].has_damaged_credentials,
            "1Password Database duplicate host `{bad_host}` must mark damaged (`F1259`)"
        );
        assert_eq!(commit_migration(&mut store, &parsed_db.items, &opts).report.failed_count, 1);
    }

    // Protected CXF fallback host with invalid port keeps protected value AND marks damaged.
    let cxf_prot = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"s2","title":"FallbackPortSrv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"overwrite-srv"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"prod.example"},
                {"fieldType":"concealed-string","label":"host","value":"backup.example:70000"},
                {"fieldType":"string","label":"port","value":"22"}
            ]}
        ]
    }]}]}"#;
    let parsed_prot = reg.parse_for_provider("cxf", "p1259.cxf", cxf_prot.as_bytes()).unwrap();
    assert!(parsed_prot.items[0].has_damaged_credentials);
    assert!(
        parsed_prot.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value == "backup.example:70000"),
        "protected fallback host must keep verbatim secret (`F1259`)"
    );
    assert_eq!(
        store.items.iter().find(|i| i.item_kind == VaultItemKind::Server).unwrap().password,
        "old-srv-pw"
    );
    assert_eq!(
        store.items.iter().find(|i| i.item_kind == VaultItemKind::Database).unwrap().password,
        "old-db-pw"
    );
}

#[test]
fn onepassword_and_cxf_intranet_and_ipv6_server_urls_stay_healthy_on_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // 1. Seed & overwrite 1Password CSV single-label server `ssh://bastion:2200`.
    let seed_csv = "Title,Type,URL,Username,Password\nBastionOnly,Server,ssh://bastion:2200,ops,old-pw\n";
    let parsed_seed = reg.parse_for_provider("onepassword", "seed1260.csv", seed_csv.as_bytes()).unwrap();
    assert!(!parsed_seed.items[0].has_damaged_credentials, "valid single-label Server URL must NOT mark damaged (`F1260`)");
    assert!(parsed_seed.items[0].domains.is_empty(), "single-label server must NOT widen autofill domains (`F1260`)");
    assert!(
        parsed_seed.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.label == "Original URL" && f.value == "ssh://bastion:2200"),
        "Original URL preservation must remain intact (`F1260`)"
    );
    commit_migration(&mut store, &parsed_seed.items, &opts);

    let update_csv = "Title,Type,URL,Username,Password\nBastionOnly,Server,ssh://bastion:2200,ops,new-pw\n";
    let parsed_upd = reg.parse_for_provider("onepassword", "upd1260.csv", update_csv.as_bytes()).unwrap();
    assert!(!parsed_upd.items[0].has_damaged_credentials);
    let r = commit_migration(&mut store, &parsed_upd.items, &opts).report;
    assert_eq!((r.updated_count, r.failed_count), (1, 0), "overwrite of healthy intranet Server must succeed (`F1260`)");
    assert_eq!(store.items[0].password, "new-pw");

    // 2. CLI IPv6 Server URL stays healthy while preserving Original URL and keeping domains empty.
    let cli_v6 = r#"[{"id":"v6","category":"SERVER","title":"V6Box",
        "urls":[{"href":"ssh://[2001:db8::1]:2200","primary":true}],
        "fields":[{"id":"username","type":"STRING","value":"ops"},{"id":"password","type":"CONCEALED","value":"pw-v6"}]}]"#;
    let parsed_v6 = reg.parse_for_provider("onepassword", "v6_1260.json", cli_v6.as_bytes()).unwrap();
    assert!(!parsed_v6.items[0].has_damaged_credentials, "valid IPv6 Server URL must NOT mark damaged (`F1260`)");
    assert_eq!(parsed_v6.items[0].dev_meta.host, "2001:db8::1");
    assert_eq!(parsed_v6.items[0].dev_meta.port, "2200");
    assert!(parsed_v6.items[0].domains.is_empty());

    // 3. Negative controls: Login single-label/IPv6 URL STILL marks damaged; truly broken Server URL STILL marks damaged.
    let login_csv = "Title,Type,URL,Username,Password\nIntranetLogin,Login,http://bastion:2200,alice,pw\n";
    let parsed_login = reg.parse_for_provider("onepassword", "login1260.csv", login_csv.as_bytes()).unwrap();
    assert!(parsed_login.items[0].has_damaged_credentials, "Login single-label URL must remain damaged (`F1260`)");

    let broken_srv_csv = "Title,Type,URL,Username,Password\nBastionOnly,Server,ssh://bastion:70000,ops,bad-pw\n";
    let parsed_bad = reg.parse_for_provider("onepassword", "bad1260.csv", broken_srv_csv.as_bytes()).unwrap();
    assert!(parsed_bad.items[0].has_damaged_credentials, "broken Server URL `:70000` must remain damaged (`F1260`)");
}

#[test]
fn multiline_structured_host_separates_primary_endpoint_from_additional_addresses() {
    let reg = crate::MigrationRegistry::default();

    // 1. Direct core endpoint resolver never returns multi-line `host` even on legacy stored values.
    let ep = crate::resolve_dev_endpoint("db.example:6432\nbackup.example:6433", "");
    assert_eq!(ep.host, "db.example", "resolve_dev_endpoint must extract first line host without newlines (`F1263`)");
    assert_eq!(ep.uri_host, "db.example");
    assert_eq!(ep.port, "6432");

    // 2. CXF Database multiline `host` keeps primary in `dev_meta.host` and preserves additional line in `Database URL`.
    let cxf_db = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"d1263","title":"MultiDb","credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"pw"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"host","value":"db.example:6432\nbackup.example:6433"},
                {"fieldType":"string","label":"databaseName","value":"orders"}
            ]}
        ]
    }]}]}"#;
    let parsed_cxf = reg.parse_for_provider("cxf", "d1263.cxf", cxf_db.as_bytes()).unwrap();
    assert_eq!(parsed_cxf.items[0].dev_meta.host, "db.example:6432", "CXF Database dev_meta.host must hold only primary address (`F1263`)");
    assert!(
        parsed_cxf.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.label == "Database URL" && f.value == "backup.example:6433"),
        "additional CXF Database address must be preserved in Database URL (`F1263`)"
    );

    // 3. 1Password Database semicolon-separated `hostname` keeps primary in `dev_meta.host` and preserves replica in `Database URL`.
    let op_db = r#"[{"id":"op1263","category":"DATABASE","title":"OpMultiDb","fields":[
        {"id":"hostname","type":"STRING","value":"db.example:6432;backup.example:6433"},
        {"id":"database","type":"STRING","value":"orders"},
        {"id":"username","type":"STRING","value":"dba"}
    ]}]"#;
    let parsed_op = reg.parse_for_provider("onepassword", "d1263.json", op_db.as_bytes()).unwrap();
    assert_eq!(parsed_op.items[0].dev_meta.host, "db.example:6432", "1Password Database dev_meta.host must hold only primary address (`F1263`)");
    assert!(
        parsed_op.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.label == "Database URL" && f.value == "backup.example:6433"),
        "additional 1Password Database address must be preserved in Database URL (`F1263`)"
    );
}

#[test]
fn explicit_leading_zero_port_normalizes_to_match_inline_port_in_dedup() {
    let ep_explicit = crate::resolve_dev_endpoint("srv.example", "02222");
    let ep_inline = crate::resolve_dev_endpoint("srv.example:02222", "");
    assert_eq!(ep_explicit, ep_inline, "explicit `02222` must normalize identically to inline `:02222` (`F1264`)");
    assert_eq!(ep_explicit.port, "2222");

    // Explicit port still takes precedence over inline port, and normalizes leading zeros.
    let ep_override = crate::resolve_dev_endpoint("srv.example:2222", "022");
    assert_eq!(ep_override.port, "22");

    // End-to-end dedup parity in merge preview & overwrite.
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();
    let seeded = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"s0","title":"ZeroPortSrv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"old-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"srv.example"},
                {"fieldType":"string","label":"port","value":"02222"}
            ]}
        ]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "s0_1264.cxf", seeded.as_bytes()).unwrap().items, &opts);

    let incoming = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"s1","title":"ZeroPortSrv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"new-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"srv.example:02222"}
            ]}
        ]
    }]}]}"#;
    let parsed = reg.parse_for_provider("cxf", "s1_1264.cxf", incoming.as_bytes()).unwrap();
    assert_eq!(duplicate_flags(&store.items, &parsed.items, None), vec![true], "leading-zero explicit and inline ports must dedup identically (`F1264`)");
    let r = commit_migration(&mut store, &parsed.items, &opts).report;
    assert_eq!((r.imported_count, r.updated_count, r.failed_count), (0, 1, 0));
    assert_eq!(store.items[0].password, "new-pw");
}

#[test]
fn onepassword_jump_host_and_endpoint_address_conflicts_sanitize_credentials() {
    let reg = crate::MigrationRegistry::default();

    // 1. 1PUX Server `id: "jump_host"` with `value.address.street` carrying embedded password.
    let pux_srv = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"p1266-s","categoryUuid":"110","overview":{"title":"JumpAddrConflict"},
        "details":{"sections":[{"fields":[
            {"id":"hostname","title":"Hostname","value":{"string":"prod.example"}},
            {"id":"jump_host","title":"Jump Host","value":{"address":{"street":"ssh://ops:jumpSecret1266@jump.example:2222"}}}
        ]}]}
    }]}]}]}"#;
    let parsed_srv = reg.parse_for_provider("onepassword", "p1266s.1pux", pux_srv.as_bytes()).unwrap();
    let srv = &parsed_srv.items[0];
    assert!(srv.has_damaged_credentials, "1PUX jump_host with value.address must mark damaged (`F1266`)");
    assert!(
        !srv.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type != "password" && f.value.contains("jumpSecret1266")),
        "1PUX jump_host address conflict must NEVER leak password into plaintext address (`F1266`)"
    );
    assert!(
        srv.sections.iter().flat_map(|s| &s.fields).any(|f| {
            f.field_type == "password"
                && f.label == "URL Credentials"
                && f.value == "ssh://ops:jumpSecret1266@jump.example:2222"
        }),
        "1PUX jump_host address conflict must preserve full credentials in URL Credentials (`F1266`)"
    );

    // 2. 1PUX API Credential `id: "endpoint"` with `value.address.street` carrying embedded password.
    let pux_api = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"p1266-a","categoryUuid":"112","overview":{"title":"ApiAddrConflict"},
        "details":{"sections":[{"fields":[
            {"id":"credential","title":"Credential","value":{"concealed":"tok1266"}},
            {"id":"endpoint","title":"Endpoint","value":{"address":{"street":"https://ak:apiSecret1266@api.example/v1?k=1"}}}
        ]}]}
    }]}]}]}"#;
    let parsed_api = reg.parse_for_provider("onepassword", "p1266a.1pux", pux_api.as_bytes()).unwrap();
    let api = &parsed_api.items[0];
    assert!(api.has_damaged_credentials, "1PUX endpoint with value.address must mark damaged (`F1266`)");
    assert!(
        !api.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type != "password" && f.value.contains("apiSecret1266")),
        "1PUX endpoint address conflict must NEVER leak password into plaintext address (`F1266`)"
    );
    assert!(
        api.sections.iter().flat_map(|s| &s.fields).any(|f| {
            f.field_type == "password"
                && f.label == "URL Credentials"
                && f.value == "https://ak:apiSecret1266@api.example/v1?k=1"
        }),
        "1PUX endpoint address conflict must preserve full credentials in URL Credentials (`F1266`)"
    );

    // 3. CLI Server `id: "jump_host"` + `type: "ADDRESS"` and API `id: "endpoint"` + `type: "ADDRESS"`.
    let cli = r#"[
        {"id":"c1266-s","category":"SERVER","title":"CliJumpAddr","fields":[
            {"id":"hostname","type":"STRING","value":"prod.example"},
            {"id":"jump_host","type":"ADDRESS","label":"Jump Host","value":"ssh://ops:cliJumpPw@jump.example:2222"}
        ]},
        {"id":"c1266-a","category":"API_CREDENTIAL","title":"CliApiAddr","fields":[
            {"id":"credential","type":"CONCEALED","value":"tok-cli"},
            {"id":"endpoint","type":"ADDRESS","label":"Endpoint","value":"https://ak:cliApiPw@api.example/v1"}
        ]}
    ]"#;
    let parsed_cli = reg.parse_for_provider("onepassword", "c1266.json", cli.as_bytes()).unwrap();
    for item in &parsed_cli.items {
        assert!(item.has_damaged_credentials, "CLI address conflict for {} must mark damaged (`F1266`)", item.title);
        assert!(
            !item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type != "password" && (f.value.contains("cliJumpPw") || f.value.contains("cliApiPw"))),
            "CLI address conflict for {} must NOT leak password (`F1266`)",
            item.title
        );
    }
}

#[test]
fn structured_host_validation_rejects_illegal_domain_labels_like_double_dot() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"s0","title":"LabelCheckSrv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"old-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"prod.example"},
                {"fieldType":"string","label":"port","value":"22"}
            ]}
        ]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "h1267.cxf", healthy.as_bytes()).unwrap().items, &opts);

    for bad_second in ["backup..example:2222", "-bad.example:2222", "bad-.example"] {
        let bad = format!(
            r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","items":[{{
                "id":"s1","title":"LabelCheckSrv","credentials":[
                    {{"type":"basic-auth","username":{{"value":"ops"}},"password":{{"value":"overwrite-attempt"}}}},
                    {{"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                        {{"fieldType":"string","label":"host","value":"prod.example\n{bad_second}"}},
                        {{"fieldType":"string","label":"port","value":"22"}}
                    ]}}
                ]
            }}]}}]}}"#
        );
        let parsed = reg.parse_for_provider("cxf", "b1267.cxf", bad.as_bytes()).unwrap();
        assert!(
            parsed.items[0].has_damaged_credentials,
            "CXF multiline host with invalid label `{bad_second}` must mark damaged (`F1267`)"
        );
        assert!(
            parsed.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| {
                f.field_type == "password" && f.label == "Original URL" && f.value == bad_second
            }),
            "invalid host line `{bad_second}` must be preserved in Original URL (`F1267`)"
        );
        assert_eq!(commit_migration(&mut store, &parsed.items, &opts).report.failed_count, 1);
    }
    assert_eq!(store.items[0].password, "old-pw");
}

#[test]
fn onepassword_csv_database_extracts_explicit_port_into_dev_meta_for_dedup() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let seeded = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"d0","title":"Orders","credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"old-db-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"host","value":"db.example"},
                {"fieldType":"string","label":"port","value":"6432"}
            ]}
        ]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "seed1268.cxf", seeded.as_bytes()).unwrap().items, &opts);

    let csv = "Title,Type,URL,Username,Password\nOrders,Database,postgresql://db.example:6432;postgresql://replica.example:6433,dba,new-db-pw\n";
    let parsed = reg.parse_for_provider("onepassword", "db1268.csv", csv.as_bytes()).unwrap();
    assert_eq!(parsed.items[0].dev_meta.host, "db.example");
    assert_eq!(
        parsed.items[0].dev_meta.port, "6432",
        "1Password CSV Database must extract explicit port 6432 into dev_meta.port (`F1268`)"
    );
    assert!(
        parsed.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| {
            f.label == "Database URL" && f.value == "postgresql://replica.example:6433"
        }),
        "secondary database endpoint must remain in Database URL (`F1268`)"
    );
    assert_eq!(duplicate_flags(&store.items, &parsed.items, None), vec![true]);
    let r = commit_migration(&mut store, &parsed.items, &opts).report;
    assert_eq!((r.imported_count, r.updated_count, r.failed_count), (0, 1, 0));
    assert_eq!(store.items[0].password, "new-db-pw");

    // Distinct port in CSV must NOT collide with port 6432.
    let other_port_csv = "Title,Type,URL,Username,Password\nOrders,Database,postgresql://db.example:5433,dba,other-pw\n";
    let parsed_other = reg.parse_for_provider("onepassword", "db1268b.csv", other_port_csv.as_bytes()).unwrap();
    assert_eq!(parsed_other.items[0].dev_meta.port, "5433");
    assert_eq!(duplicate_flags(&store.items, &parsed_other.items, None), vec![false]);
}

#[test]
fn onepassword_missing_or_null_declared_jump_host_marks_damaged() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = r#"[{"id":"s0","category":"SERVER","title":"JumpClearGuard","fields":[
        {"id":"hostname","type":"STRING","value":"prod.example"},
        {"id":"port","type":"STRING","value":"22"},
        {"id":"jump_host","type":"STRING","value":"bastion.example"},
        {"id":"username","type":"STRING","value":"ops"},
        {"id":"password","type":"CONCEALED","value":"old-pw"}
    ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "h1269.json", healthy.as_bytes()).unwrap().items, &opts);

    // CLI omitted `value` and `value: null` on `id: "jump_host"`.
    for field_json in [
        r#"{"id":"jump_host","type":"STRING","label":"Jump Host"}"#,
        r#"{"id":"jump_host","type":"STRING","label":"Jump Host","value":null}"#,
    ] {
        let cli = format!(
            r#"[{{"id":"s1","category":"SERVER","title":"JumpClearGuard","fields":[
                {{"id":"hostname","type":"STRING","value":"prod.example"}},
                {{"id":"port","type":"STRING","value":"22"}},
                {field_json},
                {{"id":"username","type":"STRING","value":"ops"}},
                {{"id":"password","type":"CONCEALED","value":"overwrite-pw"}}
            ]}}]"#
        );
        let parsed = reg.parse_for_provider("onepassword", "b1269.json", cli.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "missing/null CLI jump_host must mark damaged (`F1269`)");
        assert_eq!(commit_migration(&mut store, &parsed.items, &opts).report.failed_count, 1);
    }

    // 1PUX `value: null` on `id: "jump_host"`.
    let pux_null = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"p1","categoryUuid":"110","overview":{"title":"JumpClearGuard"},
        "details":{"sections":[{"fields":[
            {"id":"hostname","title":"Hostname","value":{"string":"prod.example"}},
            {"id":"port","title":"Port","value":{"string":"22"}},
            {"id":"jump_host","title":"Jump Host","value":null},
            {"id":"username","title":"Username","value":{"string":"ops"}}
        ]}]}
    }]}]}]}"#;
    let parsed_pux = reg.parse_for_provider("onepassword", "p1269.1pux", pux_null.as_bytes()).unwrap();
    assert!(parsed_pux.items[0].has_damaged_credentials, "null 1PUX jump_host must mark damaged (`F1269`)");
    assert_eq!(store.items[0].dev_meta.jump_host, "bastion.example");

    // Explicit empty string `""` remains healthy (intentional clear).
    let cli_clear = r#"[{"id":"s2","category":"SERVER","title":"JumpClearGuard","fields":[
        {"id":"hostname","type":"STRING","value":"prod.example"},
        {"id":"port","type":"STRING","value":"22"},
        {"id":"jump_host","type":"STRING","value":""},
        {"id":"username","type":"STRING","value":"ops"},
        {"id":"password","type":"CONCEALED","value":"new-pw"}
    ]}]"#;
    let parsed_clear = reg.parse_for_provider("onepassword", "c1269.json", cli_clear.as_bytes()).unwrap();
    assert!(!parsed_clear.items[0].has_damaged_credentials, "explicit empty jump_host must stay healthy (`F1269`)");
}

#[test]
fn cxf_placeholder_intranet_and_ipv6_endpoints_stay_healthy_on_server_and_database() {
    let reg = crate::MigrationRegistry::default();
    let doc = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[
        {"id":"srv1270","title":"PlaceholderSrv",
         "scope":{"urls":["https://prod.example"]},
         "credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"pw"}},
            {"type":"basic-auth","urls":["ssh://bastion:2200","ssh://[2001:db8::1]:2200"]},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"prod.example"},
                {"fieldType":"string","label":"port","value":"22"}
            ]}
         ]},
        {"id":"login1270","title":"PlaceholderLogin",
         "scope":{"urls":["https://app.example"]},
         "credentials":[
            {"type":"basic-auth","username":{"value":"alice"},"password":{"value":"pw"}},
            {"type":"basic-auth","urls":["http://bastion:2200"]}
         ]}
    ]}]}"#;
    let parsed = reg.parse_for_provider("cxf", "p1270.cxf", doc.as_bytes()).unwrap();
    let srv = parsed.items.iter().find(|i| i.title == "PlaceholderSrv").unwrap();
    assert!(
        !srv.has_damaged_credentials,
        "CXF Server placeholder intranet/IPv6 URLs must NOT mark damaged (`F1270`)"
    );
    assert!(srv.domains.is_empty(), "Server must NOT widen autofill domains (`F1270`)");
    assert!(
        srv.sections.iter().flat_map(|s| &s.fields).any(|f| f.label == "Original URL" && f.value == "ssh://bastion:2200"),
        "Server placeholder intranet URL must remain preserved in Original URL (`F1270`)"
    );
    let login = parsed.items.iter().find(|i| i.title == "PlaceholderLogin").unwrap();
    assert!(
        login.has_damaged_credentials,
        "Login placeholder intranet URL must remain damaged (`F1270`)"
    );
}

#[test]
fn multiline_jump_host_separates_primary_hop_and_resolves_without_newlines() {
    let reg = crate::MigrationRegistry::default();

    // 1. 1Password Server with comma-separated `jump_host`.
    let cli = r#"[{"id":"j1271","category":"SERVER","title":"MultiJumpOp","fields":[
        {"id":"hostname","type":"STRING","value":"prod.example"},
        {"id":"jump_host","type":"STRING","value":"jump1.example,jump2.example"}
    ]}]"#;
    let parsed_op = reg.parse_for_provider("onepassword", "j1271.json", cli.as_bytes()).unwrap();
    assert_eq!(
        parsed_op.items[0].dev_meta.jump_host, "jump1.example",
        "1Password dev_meta.jump_host must hold only primary jump host without newlines (`F1271`)"
    );
    assert!(
        parsed_op.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "jump2.example"),
        "secondary 1Password jump host must be preserved in custom fields (`F1271`)"
    );

    // 2. CXF Server with multi-line `jumpHost`.
    let cxf = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"j1271-cxf","title":"MultiJumpCxf","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"prod.example"},
                {"fieldType":"string","label":"jumpHost","value":"ops@jump1.example:22\nops@jump2.example:2222"}
            ]}
        ]
    }]}]}"#;
    let parsed_cxf = reg.parse_for_provider("cxf", "j1271.cxf", cxf.as_bytes()).unwrap();
    assert_eq!(
        parsed_cxf.items[0].dev_meta.jump_host, "ops@jump1.example:22",
        "CXF dev_meta.jump_host must hold only primary jump host without newlines (`F1271`)"
    );
    assert!(
        parsed_cxf.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "ops@jump2.example:2222"),
        "secondary CXF jump host must be preserved in custom fields (`F1271`)"
    );

    // 3. Core `resolve_dev_jump_host` defensively resolves legacy multi-line and URL jump hosts to a clean single-line `-J` hop.
    assert_eq!(crate::resolve_dev_jump_host("jump1.example\njump2.example"), "jump1.example");
    assert_eq!(crate::resolve_dev_jump_host("ssh://ops:secret@jump.example:2222/\nbackup.example"), "ops@jump.example:2222");
    assert_eq!(crate::resolve_dev_jump_host("ops@jump1.example,ops@jump2.example"), "ops@jump1.example,ops@jump2.example");
}

#[test]
fn server_dedup_unifies_omitted_port_with_default_ssh_port_22() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // Seed stored Server with explicit port `22` (as produced by 1Password / manual editor).
    let seeded = r#"[{"id":"s0","category":"SERVER","title":"DefaultPortSrv","fields":[
        {"id":"hostname","type":"STRING","value":"srv.example"},
        {"id":"port","type":"STRING","value":"22"},
        {"id":"username","type":"STRING","value":"ops"},
        {"id":"password","type":"CONCEALED","value":"old-pw"}
    ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "s0_1273.json", seeded.as_bytes()).unwrap().items, &opts);

    // Incoming CXF Server omits `port` (`host="srv.example"`, `port=""`).
    let incoming_cxf = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"s1","title":"DefaultPortSrv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"new-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"srv.example"}
            ]}
        ]
    }]}]}"#;
    let parsed = reg.parse_for_provider("cxf", "s1_1273.cxf", incoming_cxf.as_bytes()).unwrap();
    assert_eq!(parsed.items[0].dev_meta.port, "");
    assert_eq!(
        duplicate_flags(&store.items, &parsed.items, None),
        vec![true],
        "omitted Server port must dedup identically with default SSH port 22 (`F1273`)"
    );
    let r = commit_migration(&mut store, &parsed.items, &opts).report;
    assert_eq!((r.imported_count, r.updated_count, r.failed_count), (0, 1, 0));
    assert_eq!(store.items[0].password, "new-pw");

    // Non-default port 2222 remains distinct.
    let port_2222 = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"s2","title":"DefaultPortSrv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"pw-2222"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"srv.example:2222"}
            ]}
        ]
    }]}]}"#;
    let parsed_2222 = reg.parse_for_provider("cxf", "s2_1273.cxf", port_2222.as_bytes()).unwrap();
    assert_eq!(duplicate_flags(&store.items, &parsed_2222.items, None), vec![false]);
}

#[test]
fn database_dedup_uses_dsn_path_db_name_and_engine_default_port() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // 1. F1275: DSN path database names (`orders` vs `billing`, and case-sensitive `Orders`) stay distinct when `databaseName` is empty.
    let dsn_two_dbs = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[
        {"id":"d1","title":"SharedDB","credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"pw-orders"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"host","value":"postgresql://db.example:6432/orders"}
            ]}
        ]},
        {"id":"d2","title":"SharedDB","credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"pw-billing"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"host","value":"postgresql://db.example:6432/billing"}
            ]}
        ]},
        {"id":"d3","title":"SharedDB","credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"pw-Orders"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"host","value":"postgresql://db.example:6432/Orders"}
            ]}
        ]}
    ]}]}"#;
    let parsed_dsns = reg.parse_for_provider("cxf", "dsn1275.cxf", dsn_two_dbs.as_bytes()).unwrap();
    let r = commit_migration(&mut store, &parsed_dsns.items, &opts).report;
    assert_eq!(
        (r.imported_count, r.updated_count, r.skipped_count),
        (3, 0, 0),
        "distinct DSN path DB names (including case difference) must NOT collide (`F1275`)"
    );

    // 2. F1276: Omitted port unifies with engine default port (PostgreSQL `""` == `"5432"`), while MySQL `""` (`3306`) stays distinct.
    let pg_default_port = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"pg0","title":"EnginePortDB","credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"old-pg-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"dbEngine","value":"PostgreSQL"},
                {"fieldType":"string","label":"host","value":"pg.example"},
                {"fieldType":"string","label":"port","value":"5432"},
                {"fieldType":"string","label":"databaseName","value":"app"}
            ]}
        ]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "pg0_1276.cxf", pg_default_port.as_bytes()).unwrap().items, &opts);

    let pg_omitted_port = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"pg1","title":"EnginePortDB","credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"new-pg-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"dbEngine","value":"PostgreSQL"},
                {"fieldType":"string","label":"host","value":"pg.example"},
                {"fieldType":"string","label":"databaseName","value":"app"}
            ]}
        ]
    }]}]}"#;
    let parsed_pg_omit = reg.parse_for_provider("cxf", "pg1_1276.cxf", pg_omitted_port.as_bytes()).unwrap();
    assert_eq!(
        duplicate_flags(&store.items, &parsed_pg_omit.items, None),
        vec![true],
        "PostgreSQL omitted port must match explicit default port 5432 (`F1276`)"
    );
    let r_pg = commit_migration(&mut store, &parsed_pg_omit.items, &opts).report;
    assert_eq!((r_pg.imported_count, r_pg.updated_count), (0, 1));

    let mysql_omitted_port = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"my1","title":"EnginePortDB","credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"mysql-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"dbEngine","value":"MySQL"},
                {"fieldType":"string","label":"host","value":"pg.example"},
                {"fieldType":"string","label":"databaseName","value":"app"}
            ]}
        ]
    }]}]}"#;
    let parsed_mysql = reg.parse_for_provider("cxf", "my1_1276.cxf", mysql_omitted_port.as_bytes()).unwrap();
    assert_eq!(
        duplicate_flags(&store.items, &parsed_mysql.items, None),
        vec![false],
        "MySQL omitted port (3306) must NOT collide with PostgreSQL (5432) (`F1276`)"
    );
}

#[test]
fn onepassword_missing_or_null_declared_api_endpoint_marks_damaged() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    let healthy = r#"[{"id":"a0","category":"API_CREDENTIAL","title":"CloudAPI","fields":[
        {"id":"credential","type":"CONCEALED","value":"tok-old"},
        {"id":"endpoint","type":"STRING","value":"https://api.example/v1"}
    ]}]"#;
    commit_migration(&mut store, &reg.parse_for_provider("onepassword", "h1277.json", healthy.as_bytes()).unwrap().items, &opts);

    for field_json in [
        r#"{"id":"endpoint","type":"STRING","label":"Endpoint"}"#,
        r#"{"id":"endpoint","type":"STRING","label":"Endpoint","value":null}"#,
    ] {
        let cli = format!(
            r#"[{{"id":"a1","category":"API_CREDENTIAL","title":"CloudAPI","fields":[
                {{"id":"credential","type":"CONCEALED","value":"tok-overwrite"}},
                {field_json}
            ]}}]"#
        );
        let parsed = reg.parse_for_provider("onepassword", "b1277.json", cli.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "missing/null API endpoint must mark damaged (`F1277`)");
        assert_eq!(commit_migration(&mut store, &parsed.items, &opts).report.failed_count, 1);
    }
    assert_eq!(store.items[0].dev_meta.endpoint, "https://api.example/v1");

    // Explicit empty string remains healthy (intentional clear).
    let cli_clear = r#"[{"id":"a2","category":"API_CREDENTIAL","title":"CloudAPI","fields":[
        {"id":"credential","type":"CONCEALED","value":"tok-new"},
        {"id":"endpoint","type":"STRING","value":""}
    ]}]"#;
    let parsed_clear = reg.parse_for_provider("onepassword", "c1277.json", cli_clear.as_bytes()).unwrap();
    assert!(!parsed_clear.items[0].has_damaged_credentials, "explicit empty API endpoint must stay healthy (`F1277`)");
}

#[test]
fn onepassword_server_and_csv_database_prefer_primary_endpoint_over_secondary_autofill_domain() {
    let reg = crate::MigrationRegistry::default();
    let cli_srv = r#"[{"id":"s1278","category":"SERVER","title":"PrimaryV6Box",
        "urls":[
            {"href":"ssh://[2001:db8::1]:2200","primary":true},
            {"href":"ssh://backup.example:2222","primary":false}
        ],
        "fields":[{"id":"username","type":"STRING","value":"ops"}]}]"#;
    let parsed = reg.parse_for_provider("onepassword", "s1278.json", cli_srv.as_bytes()).unwrap();
    assert_eq!(
        parsed.items[0].dev_meta.host, "2001:db8::1",
        "Server must pick primary IPv6 endpoint instead of secondary autofill domain (`F1278`)"
    );
    assert_eq!(parsed.items[0].dev_meta.port, "2200");
    assert!(
        parsed.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.label == "Server URL" && f.value == "ssh://backup.example:2222"),
        "secondary server endpoint must be preserved in Server URL (`F1278`)"
    );

    let csv_db = "Title,Type,URL,Username,Password\nV6DB,Database,\"postgresql://[2001:db8::1]:6432;postgresql://backup.example:5432\",dba,pw\n";
    let parsed_db = reg.parse_for_provider("onepassword", "d1278.csv", csv_db.as_bytes()).unwrap();
    assert_eq!(parsed_db.items[0].dev_meta.host, "2001:db8::1");
    assert_eq!(parsed_db.items[0].dev_meta.port, "6432");
}

#[test]
fn onepassword_database_preserves_same_host_different_path_additional_addresses() {
    let reg = crate::MigrationRegistry::default();
    let cli_db = r#"[{"id":"d1279","category":"DATABASE","title":"TwoPathDB","fields":[
        {"id":"hostname","type":"STRING","value":"postgresql://db.example:6432/orders;postgresql://db.example:6432/archive"},
        {"id":"username","type":"STRING","value":"dba"}
    ]}]"#;
    let parsed = reg.parse_for_provider("onepassword", "d1279.json", cli_db.as_bytes()).unwrap();
    assert_eq!(parsed.items[0].dev_meta.host, "postgresql://db.example:6432/orders");
    assert!(
        parsed.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.label == "Database URL" && f.value == "postgresql://db.example:6432/archive"),
        "same-host different-path secondary database URL must NOT be dropped (`F1279`)"
    );
}

#[test]
fn resolve_dev_endpoint_ignores_invalid_multiline_explicit_port() {
    let ep_inline = crate::resolve_dev_endpoint("db.example:6432", "5432\n6433");
    assert_eq!(ep_inline.host, "db.example");
    assert_eq!(
        ep_inline.port, "6432",
        "invalid multi-line explicit port must NOT override valid inline port or inject newlines (`F1280`)"
    );

    let ep_plain = crate::resolve_dev_endpoint("db.example", "5432\n6433");
    assert_eq!(ep_plain.host, "db.example");
    assert_eq!(
        ep_plain.port, "",
        "invalid explicit port with no inline port must resolve to empty port (`F1280`)"
    );
}

#[test]
fn resolve_dev_jump_host_preserves_multihop_ports_and_brackets_portless_ipv6() {
    // F1281: multi-hop OpenSSH `-J` with user and port on hop 1 must preserve both hops cleanly.
    assert_eq!(
        crate::resolve_dev_jump_host("ops@jump1.example:2222,admin@jump2.example"),
        "ops@jump1.example:2222,admin@jump2.example",
        "multi-hop ProxyJump with port on first hop must NOT mangle into double-@ (`F1281`)"
    );
    assert_eq!(
        crate::resolve_dev_jump_host("ops:pw1@jump1.example:2222,admin:pw2@jump2.example:2200"),
        "ops@jump1.example:2222,admin@jump2.example:2200",
        "multi-hop ProxyJump must still strip passwords from every hop (`F1281`)"
    );

    // F1282: IPv6 jump hosts must ALWAYS stay bracketed even without an explicit port.
    assert_eq!(
        crate::resolve_dev_jump_host("ops@[2001:db8::1]"),
        "ops@[2001:db8::1]",
        "portless IPv6 jump host must retain brackets for OpenSSH `-J` (`F1282`)"
    );
    assert_eq!(
        crate::resolve_dev_jump_host("2001:0db8:0:0:0:0:0:1"),
        "[2001:db8::1]",
        "bare IPv6 jump host must be canonicalized and bracketed (`F1282`/`F1283`)"
    );
}

#[test]
fn ipv6_endpoints_canonicalize_for_server_and_database_dedup() {
    let ep_short = crate::resolve_dev_endpoint("2001:db8::1", "2222");
    let ep_full = crate::resolve_dev_endpoint("ssh://[2001:0db8:0:0:0:0:0:1]:2222", "");
    assert_eq!(
        ep_short, ep_full,
        "equivalent IPv6 forms must canonicalize identically (`F1283`)"
    );

    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();
    let seeded = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"v6-0","title":"V6Srv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"old-v6-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"2001:db8::1"},
                {"fieldType":"string","label":"port","value":"2222"}
            ]}
        ]
    }]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "v6_0.cxf", seeded.as_bytes()).unwrap().items, &opts);

    let incoming = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"v6-1","title":"V6Srv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"new-v6-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"ssh://[2001:0db8:0:0:0:0:0:1]:2222"}
            ]}
        ]
    }]}]}"#;
    let parsed = reg.parse_for_provider("cxf", "v6_1.cxf", incoming.as_bytes()).unwrap();
    assert_eq!(
        duplicate_flags(&store.items, &parsed.items, None),
        vec![true],
        "canonical IPv6 host must match expanded IPv6 host in dedup (`F1283`)"
    );
    let r = commit_migration(&mut store, &parsed.items, &opts).report;
    assert_eq!((r.imported_count, r.updated_count), (0, 1));
    assert_eq!(store.items[0].password, "new-v6-pw");
}

#[test]
fn f1286_invalid_standalone_port_marks_damaged_and_blocks_overwrite() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // Seed healthy Server (port 22) and Database (PostgreSQL port 5432).
    let healthy_cxf = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[
        {"id":"s0","title":"AppSrv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"healthy-srv-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"srv.example"},
                {"fieldType":"string","label":"port","value":"22"}
            ]}
        ]},
        {"id":"d0","title":"OrdersDB","credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"healthy-db-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"dbEngine","value":"PostgreSQL"},
                {"fieldType":"string","label":"host","value":"db.example"},
                {"fieldType":"string","label":"port","value":"5432"}
            ]}
        ]}
    ]}]}"#;
    commit_migration(&mut store, &reg.parse_for_provider("cxf", "h.cxf", healthy_cxf.as_bytes()).unwrap().items, &opts);
    assert_eq!(store.items.len(), 2);

    // CXF Server & Database with invalid standalone port (`70000`, `22\n2222`, concealed `badport`)
    // MUST preserve raw port AND mark damaged, blocking overwrite of the default-port items (`F1286`).
    for (bad_port, ftype) in [("70000", "string"), ("22\\n2222", "string"), ("badport", "concealed-string")] {
        let bad_srv = format!(r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","items":[{{
            "id":"s-bad","title":"AppSrv","credentials":[
                {{"type":"basic-auth","username":{{"value":"ops"}},"password":{{"value":"corrupted-pw"}}}},
                {{"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                    {{"fieldType":"string","label":"host","value":"srv.example"}},
                    {{"fieldType":"{ftype}","label":"port","value":"{bad_port}"}}
                ]}}
            ]
        }}]}}]}}"#);
        let parsed = reg.parse_for_provider("cxf", "bad_srv.cxf", bad_srv.as_bytes()).unwrap();
        assert!(
            parsed.items[0].has_damaged_credentials,
            "CXF Server with invalid standalone port ({bad_port}, {ftype}) must mark damaged (`F1286`)"
        );
        if ftype == "string" {
            assert_eq!(parsed.items[0].dev_meta.port, bad_port.replace("\\n", "\n"));
        }
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "CXF Server bad port {bad_port}");
    }

    let bad_db_cxf = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"d-bad","title":"OrdersDB","credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"corrupted-db-pw"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"dbEngine","value":"PostgreSQL"},
                {"fieldType":"string","label":"host","value":"db.example"},
                {"fieldType":"string","label":"port","value":"70000"}
            ]}
        ]
    }]}]}"#;
    let parsed_bad_db = reg.parse_for_provider("cxf", "bad_db.cxf", bad_db_cxf.as_bytes()).unwrap();
    assert!(parsed_bad_db.items[0].has_damaged_credentials, "CXF Database invalid port must mark damaged (`F1286`)");
    assert_eq!(parsed_bad_db.items[0].dev_meta.port, "70000");
    let r_db = commit_migration(&mut store, &parsed_bad_db.items, &opts).report;
    assert_eq!((r_db.updated_count, r_db.failed_count), (0, 1));

    // 1Password CLI Server & Database with invalid standalone `port` (plaintext & concealed) MUST mark damaged (`F1286`).
    for (op_doc, label) in [
        (
            r#"[{"id":"op-s","category":"SERVER","title":"AppSrv","fields":[
                {"id":"url","type":"STRING","value":"srv.example"},
                {"id":"port","type":"STRING","value":"70000"},
                {"id":"username","type":"STRING","value":"ops"},
                {"id":"password","type":"CONCEALED","value":"bad-op-pw"}
            ]}]"#,
            "op_server_70000",
        ),
        (
            r#"[{"id":"op-sc","category":"SERVER","title":"AppSrv","fields":[
                {"id":"url","type":"STRING","value":"srv.example"},
                {"id":"port","type":"CONCEALED","value":"22\n2222"},
                {"id":"username","type":"STRING","value":"ops"},
                {"id":"password","type":"CONCEALED","value":"bad-op-pw"}
            ]}]"#,
            "op_server_concealed_multiline",
        ),
        (
            r#"[{"id":"op-d","category":"DATABASE","title":"OrdersDB","fields":[
                {"id":"database_type","type":"MENU","value":"PostgreSQL"},
                {"id":"hostname","type":"STRING","value":"db.example"},
                {"id":"port","type":"STRING","value":"99999"},
                {"id":"username","type":"STRING","value":"dba"},
                {"id":"password","type":"CONCEALED","value":"bad-op-db"}
            ]}]"#,
            "op_db_99999",
        ),
    ] {
        let parsed = reg.parse_for_provider("onepassword", "bad.json", op_doc.as_bytes()).unwrap();
        assert!(parsed.items[0].has_damaged_credentials, "{label} must mark damaged (`F1286`)");
        let r = commit_migration(&mut store, &parsed.items, &opts).report;
        assert_eq!((r.updated_count, r.failed_count), (0, 1), "{label}");
    }

    let srv = store.items.iter().find(|i| i.item_kind == VaultItemKind::Server).unwrap();
    let db = store.items.iter().find(|i| i.item_kind == VaultItemKind::Database).unwrap();
    assert_eq!(srv.password, "healthy-srv-pw");
    assert_eq!(db.password, "healthy-db-pw");
}

#[test]
fn f1287_onepassword_cli_and_1pux_database_backfills_host_from_urls() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // CLI Database items without structured `hostname`, only `urls`.
    let cli_dbs = r#"[
        {"id":"db-prod","category":"DATABASE","title":"SharedDB","urls":[{"href":"postgresql://prod.example:6432/orders","primary":true}],
         "fields":[{"id":"username","type":"STRING","value":"dba"},{"id":"password","type":"CONCEALED","value":"pw-prod"}]},
        {"id":"db-test","category":"DATABASE","title":"SharedDB","urls":[{"href":"postgresql://test.example:6432/orders","primary":true}],
         "fields":[{"id":"username","type":"STRING","value":"dba"},{"id":"password","type":"CONCEALED","value":"pw-test"}]}
    ]"#;
    let parsed_cli = reg.parse_for_provider("onepassword", "cli_dbs.json", cli_dbs.as_bytes()).unwrap();
    assert_eq!(parsed_cli.items[0].dev_meta.host, "prod.example", "CLI Database must backfill host from urls (`F1287`)");
    assert_eq!(parsed_cli.items[0].dev_meta.port, "6432");
    assert_eq!(parsed_cli.items[0].dev_meta.database_name, "orders");
    assert_eq!(parsed_cli.items[1].dev_meta.host, "test.example", "CLI Database must backfill host from urls (`F1287`)");
    let r_cli = commit_migration(&mut store, &parsed_cli.items, &opts).report;
    assert_eq!((r_cli.imported_count, r_cli.updated_count), (2, 0), "distinct URL-only CLI Databases must NOT collide on db-host (`F1287`)");

    // 1PUX Database items without structured `hostname`, only `overview.url`.
    let mut store_1pux = MemoryStore::with_default_vault();
    let p1ux = r#"{"accounts":[{"vaults":[{"attrs":{"name":"Personal"},"items":[
        {"uuid":"u1","categoryUuid":"102","overview":{"title":"SharedDB","url":"mysql://alpha.example:3307/orders"},
         "details":{"sections":[{"fields":[{"id":"username","value":{"string":"dba"}}]}]}},
        {"uuid":"u2","categoryUuid":"102","overview":{"title":"SharedDB","url":"mysql://beta.example:3307/orders"},
         "details":{"sections":[{"fields":[{"id":"username","value":{"string":"dba"}}]}]}}
    ]}]}]}"#;
    let parsed_1pux = reg.parse_for_provider("onepassword", "dbs.1pux", p1ux.as_bytes()).unwrap();
    assert_eq!(parsed_1pux.items[0].dev_meta.host, "alpha.example", "1PUX Database must backfill host from overview.url (`F1287`)");
    assert_eq!(parsed_1pux.items[0].dev_meta.port, "3307");
    assert_eq!(parsed_1pux.items[0].dev_meta.database_name, "orders");
    assert_eq!(parsed_1pux.items[0].dev_meta.db_engine, "MySQL");
    assert_eq!(parsed_1pux.items[1].dev_meta.host, "beta.example");
    let r_1pux = commit_migration(&mut store_1pux, &parsed_1pux.items, &opts).report;
    assert_eq!((r_1pux.imported_count, r_1pux.updated_count), (2, 0), "distinct URL-only 1PUX Databases must NOT collide on db-host (`F1287`)");
}

#[test]
fn f1288_database_url_backfill_preserves_case_sensitive_db_name() {
    let reg = crate::MigrationRegistry::default();
    let mut store = MemoryStore::with_default_vault();
    let mut opts = options("overwrite");
    opts.vault_mode = "single".into();

    // CXF Database items whose address comes only from `scope.urls` must retain case-sensitive DB name (`F1288`).
    let cxf = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[
        {"id":"db1","title":"MainDB","scope":{"urls":["postgresql://db.example:6432/orders"]},"credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"pw1"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"itemKind","value":"database"}
            ]}
        ]},
        {"id":"db2","title":"MainDB","scope":{"urls":["postgresql://db.example:6432/billing"]},"credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"pw2"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"itemKind","value":"database"}
            ]}
        ]},
        {"id":"db3","title":"MainDB","scope":{"urls":["postgresql://db.example:6432/Orders"]},"credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"pw3"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"itemKind","value":"database"}
            ]}
        ]},
        {"id":"db4","title":"ExplicitDB","scope":{"urls":["postgresql://db.example:6432/orders"]},"credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"pw4"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"itemKind","value":"database"},
                {"fieldType":"string","label":"databaseName","value":"custom_name"}
            ]}
        ]}
    ]}]}"#;
    let parsed = reg.parse_for_provider("cxf", "db_backfill.cxf", cxf.as_bytes()).unwrap();
    assert_eq!(parsed.items[0].dev_meta.host, "db.example");
    assert_eq!(parsed.items[0].dev_meta.port, "6432");
    assert_eq!(parsed.items[0].dev_meta.database_name, "orders", "CXF Database URL backfill must retain /orders (`F1288`)");
    assert_eq!(parsed.items[1].dev_meta.database_name, "billing");
    assert_eq!(parsed.items[2].dev_meta.database_name, "Orders");
    assert_eq!(parsed.items[3].dev_meta.database_name, "custom_name", "explicit databaseName must NOT be overwritten (`F1288`)");
    let r = commit_migration(&mut store, &parsed.items, &opts).report;
    assert_eq!((r.imported_count, r.updated_count), (4, 0), "distinct case-sensitive DB paths must NOT collide (`F1288`)");

    // 1Password CSV Database items with distinct paths must also retain DB names (`F1288`).
    let mut csv_store = MemoryStore::with_default_vault();
    let csv = concat!(
        "Title,URL,Username,Password,Notes,Type\n",
        "MainDB,postgresql://db.example:6432/orders,dba,pw1,,Database\n",
        "MainDB,postgresql://db.example:6432/billing,dba,pw2,,Database\n",
    );
    let parsed_csv = reg.parse_for_provider("onepassword", "dbs.csv", csv.as_bytes()).unwrap();
    assert_eq!(parsed_csv.items[0].dev_meta.database_name, "orders", "CSV Database URL backfill must retain /orders (`F1288`)");
    assert_eq!(parsed_csv.items[1].dev_meta.database_name, "billing");
    let r_csv = commit_migration(&mut csv_store, &parsed_csv.items, &opts).report;
    assert_eq!((r_csv.imported_count, r_csv.updated_count), (2, 0), "CSV Databases with different paths must NOT collide (`F1288`)");
}

#[test]
fn f1289_cxf_database_preserves_same_host_same_port_different_path_url() {
    let reg = crate::MigrationRegistry::default();
    let cxf = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"db-1289","title":"OrdersDB",
        "scope":{"urls":["postgresql://db.example:6432/archive"]},
        "credentials":[
            {"type":"basic-auth","username":{"value":"dba"},"password":{"value":"pw"}},
            {"type":"custom-fields","id":"keyfold.meta.database","label":"Keyfold Database","fields":[
                {"fieldType":"string","label":"host","value":"postgresql://db.example:6432/orders"}
            ]}
        ]
    }]}]}"#;
    let parsed = reg.parse_for_provider("cxf", "db_1289.cxf", cxf.as_bytes()).unwrap();
    assert_eq!(parsed.items[0].dev_meta.host, "postgresql://db.example:6432/orders");
    assert!(
        parsed.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.label == "Database URL" && f.value == "postgresql://db.example:6432/archive"),
        "CXF Database must preserve same-host same-port different-path scope URL (`F1289`)"
    );
}

#[test]
fn f1290_onepassword_preserves_portless_secondary_server_and_database_urls() {
    let reg = crate::MigrationRegistry::default();

    let op_srv = r#"[{"id":"s1290","category":"SERVER","title":"EdgeSrv","urls":[
        {"href":"ssh://[2001:db8::1]:2200","primary":true},
        {"href":"ssh://backup.example"}
    ],"fields":[{"id":"username","type":"STRING","value":"ops"}]}]"#;
    let parsed_srv = reg.parse_for_provider("onepassword", "s1290.json", op_srv.as_bytes()).unwrap();
    assert_eq!(parsed_srv.items[0].dev_meta.host, "2001:db8::1");
    assert_eq!(parsed_srv.items[0].dev_meta.port, "2200");
    assert!(
        parsed_srv.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.label == "Server URL" && f.value == "ssh://backup.example"),
        "1Password Server must preserve portless secondary backup URL (`F1290`)"
    );

    let op_db = r#"[{"id":"d1290","category":"DATABASE","title":"EdgeDB","urls":[
        {"href":"postgresql://db.example:6432/orders","primary":true},
        {"href":"postgresql://backup.example"}
    ],"fields":[{"id":"username","type":"STRING","value":"dba"}]}]"#;
    let parsed_db = reg.parse_for_provider("onepassword", "d1290.json", op_db.as_bytes()).unwrap();
    assert_eq!(parsed_db.items[0].dev_meta.host, "db.example");
    assert_eq!(parsed_db.items[0].dev_meta.port, "6432");
    assert_eq!(parsed_db.items[0].dev_meta.database_name, "orders");
    assert!(
        parsed_db.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.label == "Database URL" && f.value == "postgresql://backup.example"),
        "1Password Database must preserve portless secondary backup URL (`F1290`)"
    );
}

#[test]
fn f1292_cxf_jump_host_preserves_multihop_chain_and_protects_passwords() {
    let reg = crate::MigrationRegistry::default();

    // Clean Keyfold-exported multi-hop ProxyJump must roundtrip intact with zero damage (`F1292`).
    let clean_cxf = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"jh-clean","title":"MultiHopSrv","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"app.internal"},
                {"fieldType":"string","label":"jumpHost","value":"ops@jump1.example:2222,admin@jump2.example"}
            ]}
        ]
    }]}]}"#;
    let parsed_clean = reg.parse_for_provider("cxf", "jh_clean.cxf", clean_cxf.as_bytes()).unwrap();
    assert!(!parsed_clean.items[0].has_damaged_credentials, "valid multi-hop jumpHost must NOT mark damaged (`F1292`)");
    assert_eq!(
        parsed_clean.items[0].dev_meta.jump_host,
        "ops@jump1.example:2222,admin@jump2.example",
        "CXF import must preserve multi-hop jumpHost without mangling into double-@ (`F1292`)"
    );
    assert_eq!(
        crate::resolve_dev_jump_host(&parsed_clean.items[0].dev_meta.jump_host),
        "ops@jump1.example:2222,admin@jump2.example"
    );

    // Multi-hop jumpHost carrying passwords MUST strip passwords per hop AND preserve verbatim in URL Credentials (`F1292`).
    let secret_cxf = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"jh-sec","title":"MultiHopSecret","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"app.internal"},
                {"fieldType":"string","label":"jumpHost","value":"ops:pw1@jump1.example:2222,admin:pw2@jump2.example"}
            ]}
        ]
    }]}]}"#;
    let parsed_sec = reg.parse_for_provider("cxf", "jh_sec.cxf", secret_cxf.as_bytes()).unwrap();
    assert!(!parsed_sec.items[0].has_damaged_credentials);
    assert_eq!(
        parsed_sec.items[0].dev_meta.jump_host,
        "ops@jump1.example:2222,admin@jump2.example",
        "multi-hop jumpHost must strip passwords hop-by-hop (`F1292`)"
    );
    assert!(
        parsed_sec.items[0]
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password"
                && f.label == "URL Credentials"
                && f.value == "ops:pw1@jump1.example:2222,admin:pw2@jump2.example"),
        "password-bearing multi-hop jumpHost must be preserved in protected URL Credentials (`F1292`)"
    );

    // Multi-hop jumpHost with an invalid hop MUST still mark damaged (`F1292`).
    let bad_cxf = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","items":[{
        "id":"jh-bad","title":"MultiHopBad","credentials":[
            {"type":"basic-auth","username":{"value":"ops"},"password":{"value":"pw"}},
            {"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
                {"fieldType":"string","label":"host","value":"app.internal"},
                {"fieldType":"string","label":"jumpHost","value":"ops@jump1.example:2222,bad..host"}
            ]}
        ]
    }]}]}"#;
    let parsed_bad = reg.parse_for_provider("cxf", "jh_bad.cxf", bad_cxf.as_bytes()).unwrap();
    assert!(parsed_bad.items[0].has_damaged_credentials, "multi-hop jumpHost with invalid hop must mark damaged (`F1292`)");
}

#[test]
fn f1291_core_resolve_dev_database_prefers_explicit_and_falls_back_to_dsn() {
    let from_dsn = crate::resolve_dev_database("mysql://db.example/orders", "", "");
    assert_eq!(from_dsn.db_engine, "MySQL");
    assert_eq!(from_dsn.database_name, "orders");
    assert_eq!(from_dsn.default_port, "3306");

    let explicit_wins = crate::resolve_dev_database("mysql://db.example/orders", "PostgreSQL", "Billing");
    assert_eq!(explicit_wins.db_engine, "PostgreSQL");
    assert_eq!(explicit_wins.database_name, "Billing");
    assert_eq!(explicit_wins.default_port, "5432");

    let redis_dsn = crate::resolve_dev_database("redis://cache.internal/2", "", "");
    assert_eq!(redis_dsn.db_engine, "Redis");
    assert_eq!(redis_dsn.database_name, "2");
    assert_eq!(redis_dsn.default_port, "6379");

    let mongo_srv = crate::resolve_dev_database("mongodb+srv://cluster.example/Analytics", "", "");
    assert_eq!(mongo_srv.db_engine, "MongoDB");
    assert_eq!(mongo_srv.database_name, "Analytics");
    assert_eq!(mongo_srv.default_port, "27017");
}
