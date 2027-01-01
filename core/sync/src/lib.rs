//! Track all concurrent revisions for one trusted vault and key generation.
//!
//! This layer never deserializes network input. Its caller must authenticate the
//! scope, parents, author, content and ID first. A transport digest is insufficient.
//! Persist the checkpoint and protected local history together before acknowledging.
#![forbid(unsafe_code)]

pub mod wire;
pub mod graph;
pub mod hub_join;

use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct RevisionId(pub [u8; 32]);

/// Unique for a vault and a key generation. A reset requires explicit enrollment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Parents {
    Edit(RevisionId),
    Merge(RevisionId, RevisionId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Problem {
    WrongScope,
    InconsistentHistory,
    MissingParent(RevisionId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change {
    AlreadySeen,
    SingleHead,
    PreserveBranches,
}

pub struct History {
    scope: Scope,
    // Only the locally trusted checkpoint has no parents.
    known: BTreeMap<RevisionId, Option<Parents>>,
    heads: BTreeSet<RevisionId>,
}

impl History {
    /// Use a locally created or independently verified checkpoint, never a
    /// server's claim about which revision is current.
    pub fn from_checkpoint(scope: Scope, checkpoint: RevisionId) -> Self {
        Self {
            scope,
            known: BTreeMap::from([(checkpoint, None)]),
            heads: BTreeSet::from([checkpoint]),
        }
    }

    pub fn heads(&self) -> &BTreeSet<RevisionId> {
        &self.heads
    }

    /// Process parents before children. Errors leave the current heads untouched.
    pub fn observe_authenticated(
        &mut self,
        scope: Scope,
        id: RevisionId,
        parents: Parents,
    ) -> Result<Change, Problem> {
        if scope != self.scope {
            return Err(Problem::WrongScope);
        }
        if let Some(known) = self.known.get(&id) {
            return if *known == Some(parents) {
                Ok(Change::AlreadySeen)
            } else {
                Err(Problem::InconsistentHistory)
            };
        }
        let (first, second) = match parents {
            Parents::Edit(parent) => (parent, None),
            Parents::Merge(left, right) if left != right => (left, Some(right)),
            Parents::Merge(_, _) => return Err(Problem::InconsistentHistory),
        };
        for parent in [Some(first), second].into_iter().flatten() {
            if parent == id {
                return Err(Problem::InconsistentHistory);
            }
            if !self.known.contains_key(&parent) {
                return Err(Problem::MissingParent(parent));
            }
        }
        self.known.insert(id, Some(parents));
        self.heads.remove(&first);
        if let Some(other) = second {
            self.heads.remove(&other);
        }
        self.heads.insert(id);
        Ok(if self.heads.len() == 1 {
            Change::SingleHead
        } else {
            Change::PreserveBranches
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Change::*;
    use Parents::*;

    const VAULT: Scope = Scope([1; 32]);
    const ROOT: RevisionId = RevisionId([0; 32]);
    const A: RevisionId = RevisionId([1; 32]);
    const B: RevisionId = RevisionId([2; 32]);
    const C: RevisionId = RevisionId([3; 32]);
    const D: RevisionId = RevisionId([4; 32]);

    #[test]
    fn replay_does_not_replace_newer_state() {
        let mut h = History::from_checkpoint(VAULT, ROOT);
        assert_eq!(
            h.observe_authenticated(VAULT, A, Edit(ROOT)),
            Ok(SingleHead)
        );
        assert_eq!(h.observe_authenticated(VAULT, B, Edit(A)), Ok(SingleHead));
        assert_eq!(
            h.observe_authenticated(VAULT, A, Edit(ROOT)),
            Ok(AlreadySeen)
        );
        assert_eq!(h.heads(), &BTreeSet::from([B]));
    }

    #[test]
    fn concurrent_edits_survive_in_both_orders_until_explicit_merge() {
        for (left, right) in [(A, B), (B, A)] {
            let mut h = History::from_checkpoint(VAULT, ROOT);
            h.observe_authenticated(VAULT, left, Edit(ROOT)).unwrap();
            assert_eq!(
                h.observe_authenticated(VAULT, right, Edit(ROOT)),
                Ok(PreserveBranches)
            );
            assert_eq!(h.heads(), &BTreeSet::from([A, B]));
            assert_eq!(
                h.observe_authenticated(VAULT, C, Merge(A, B)),
                Ok(SingleHead)
            );
            assert_eq!(h.heads(), &BTreeSet::from([C]));
        }
    }

    #[test]
    fn an_unseen_third_branch_cannot_be_silently_merged() {
        let mut h = History::from_checkpoint(VAULT, ROOT);
        for id in [A, B, C] {
            h.observe_authenticated(VAULT, id, Edit(ROOT)).unwrap();
        }
        assert_eq!(
            h.observe_authenticated(VAULT, D, Merge(A, B)),
            Ok(PreserveBranches)
        );
        assert_eq!(h.heads(), &BTreeSet::from([C, D]));
    }

    #[test]
    fn missing_parent_is_retryable_and_atomic() {
        let mut h = History::from_checkpoint(VAULT, ROOT);
        h.observe_authenticated(VAULT, A, Edit(ROOT)).unwrap();
        assert_eq!(
            h.observe_authenticated(VAULT, C, Merge(A, B)),
            Err(Problem::MissingParent(B))
        );
        assert_eq!(h.heads(), &BTreeSet::from([A]));
        h.observe_authenticated(VAULT, B, Edit(ROOT)).unwrap();
        assert_eq!(
            h.observe_authenticated(VAULT, C, Merge(A, B)),
            Ok(SingleHead)
        );
    }

    #[test]
    fn reject_wrong_vault_or_key_generation() {
        let mut h = History::from_checkpoint(VAULT, ROOT);
        assert_eq!(
            h.observe_authenticated(Scope([2; 32]), A, Edit(ROOT)),
            Err(Problem::WrongScope)
        );
        assert_eq!(h.heads(), &BTreeSet::from([ROOT]));
    }

    #[test]
    fn malformed_history_cannot_replace_a_known_id() {
        let mut h = History::from_checkpoint(VAULT, ROOT);
        h.observe_authenticated(VAULT, A, Edit(ROOT)).unwrap();
        for (id, parents) in [
            (A, Edit(B)),
            (B, Edit(B)),
            (B, Merge(A, A)),
            (ROOT, Edit(A)),
        ] {
            assert_eq!(
                h.observe_authenticated(VAULT, id, parents),
                Err(Problem::InconsistentHistory)
            );
        }
        assert_eq!(h.heads(), &BTreeSet::from([A]));
    }
}

/// The preferred *display* head never resolves a conflict. Compare raw IDs,
/// independent of locale, arrival order and text encoding.
pub fn head_order(left: (i64, &[u8; 32]), right: (i64, &[u8; 32])) -> std::cmp::Ordering {
    right.0.cmp(&left.0).then_with(|| left.1.cmp(right.1))
}

/// What a head of an item still holds, read from its decrypted record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeadContent {
    /// The item, active or archived.
    Live,
    /// The item in Recently Deleted, from where it can be restored.
    Deleted,
    /// Nothing but the mark that the item was deleted for good.
    Purged,
}

/// Marks the heads of an item that the user has to choose from. Without a conflict none is marked.
///
/// A purged head is no choice, because choosing it would empty the item. It is no rival either:
/// a single head left with content stays as it is.
pub fn conflict_choices(heads: &[HeadContent]) -> Vec<bool> {
    let has_content = |head: &HeadContent| *head != HeadContent::Purged;
    let versions = heads.iter().filter(|head| has_content(head)).count();
    let conflict = versions > 1 && heads.contains(&HeadContent::Live);
    heads.iter().map(|head| conflict && has_content(head)).collect()
}

/// Allow a full locked-space inventory (50k IDs at 100 per hub page), still
/// bounding a peer that emits very small pages or many duplicate IDs.
pub const MAX_INVENTORY_PAGES: usize = 512;
pub const MAX_INVENTORY_IDS: usize = 50_000;

#[cfg(test)]
mod display_tests {
    use super::*;
    #[test]
    fn equal_time_compares_binary_ids_not_base64() {
        let a = [5; 32];
        let b = [225; 32];
        assert!(head_order((1, &a), (1, &b)).is_lt());
        assert!(head_order((1, &b), (1, &a)).is_gt());
        assert!(head_order((1, &a), (2, &b)).is_gt());
        assert!(head_order((2, &a), (2, &a)).is_eq());
        assert!(MAX_INVENTORY_IDS.div_ceil(100) <= MAX_INVENTORY_PAGES);
    }

    #[test]
    fn only_versions_with_content_are_offered_and_only_against_each_other() {
        use HeadContent::*;
        for (heads, choices) in [
            (vec![Live, Live], vec![true, true]),
            (vec![Deleted, Live], vec![true, true]),
            (vec![Live, Purged, Live], vec![true, false, true]),
            (vec![Purged, Deleted, Purged, Live], vec![false, true, false, true]),
            // One version is left, or the whole item was deleted: nothing to ask.
            (vec![Live], vec![false]),
            (vec![Live, Purged], vec![false; 2]),
            (vec![Purged, Purged, Live], vec![false; 3]),
            (vec![Deleted, Deleted], vec![false; 2]),
            (vec![Deleted, Purged, Deleted], vec![false; 3]),
            (vec![Purged, Purged], vec![false; 2]),
            (vec![], vec![]),
        ] {
            assert_eq!(conflict_choices(&heads), choices, "{heads:?}");
        }
    }
}
