//! Reconstruct one authenticated entity, independent of delivery order.
//! Each node is the KFR1 revision, parent count, and zero to two parent IDs.
//! The caller verifies every AEAD scope and deduplicates immutable objects.
use super::{History, Parents, Problem, RevisionId, Scope};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn take_id(bytes: &mut &[u8]) -> Result<RevisionId, Problem> {
    let (id, rest) = bytes.split_first_chunk::<32>().ok_or(Problem::InconsistentHistory)?;
    *bytes = rest;
    Ok(RevisionId(*id))
}

pub fn resolve_authenticated(scope: Scope, mut nodes: &[u8]) -> Result<BTreeSet<RevisionId>, Problem> {
    let mut pending = BTreeMap::new();
    let mut children = BTreeMap::<RevisionId, Vec<RevisionId>>::new();
    let mut roots = BTreeSet::new();
    while !nodes.is_empty() {
        let id = take_id(&mut nodes)?;
        let (&count, rest) = nodes.split_first().ok_or(Problem::InconsistentHistory)?;
        nodes = rest;
        let parents = match count {
            0 => None,
            1 => Some(Parents::Edit(take_id(&mut nodes)?)),
            2 => Some(Parents::Merge(take_id(&mut nodes)?, take_id(&mut nodes)?)),
            _ => return Err(Problem::InconsistentHistory),
        };
        if roots.contains(&id) || pending.contains_key(&id) {
            return Err(Problem::InconsistentHistory);
        }
        if let Some(edge) = parents {
            let (a, b) = match edge {
                Parents::Edit(p) => (p, None),
                Parents::Merge(p, q) if p != q => (p, Some(q)),
                _ => return Err(Problem::InconsistentHistory),
            };
            for parent in [Some(a), b].into_iter().flatten() {
                children.entry(parent).or_default().push(id);
            }
            pending.insert(id, (count, edge));
        } else {
            roots.insert(id);
        }
    }
    if let Some(missing) = children.keys().find(|p| !roots.contains(p) && !pending.contains_key(p)) {
        return Err(Problem::MissingParent(*missing));
    }
    // Imported independent roots are all authenticated by the caller. Their
    // descendants must participate in merges just like the first root.
    let mut queue = roots.iter().copied().collect::<VecDeque<_>>();
    let mut history = History {
        scope,
        known: roots.iter().map(|r| (*r, None)).collect(),
        heads: roots,
    };
    while let Some(parent) = queue.pop_front() {
        for child in children.remove(&parent).into_iter().flatten() {
            let (count, edge) = pending.get_mut(&child).ok_or(Problem::InconsistentHistory)?;
            *count = count.checked_sub(1).ok_or(Problem::InconsistentHistory)?;
            if *count == 0 {
                history.observe_authenticated(scope, child, *edge)?;
                pending.remove(&child);
                queue.push_back(child);
            }
        }
    }
    if !pending.is_empty() {
        return Err(Problem::InconsistentHistory);
    }
    Ok(history.heads)
}

#[cfg(test)]
mod tests {
    use super::*;
    const SCOPE: Scope = Scope([1; 32]);
    fn node(id: u8, parents: &[u8]) -> Vec<u8> {
        let mut bytes = vec![id; 32];
        bytes.push(parents.len() as u8);
        for p in parents {
            bytes.extend([*p; 32]);
        }
        bytes
    }

    #[test]
    fn descendants_and_merge_of_two_roots_in_any_order() {
        let mut graph = [node(6, &[3,4]), node(5, &[1]), node(4, &[2]), node(3, &[1]), node(2, &[]), node(1, &[])];
        let heads = BTreeSet::from([RevisionId([5; 32]), RevisionId([6; 32])]);
        for _ in 0..graph.len() {
            assert_eq!(resolve_authenticated(SCOPE, &graph.concat()), Ok(heads.clone()));
            graph.rotate_left(1);
        }
    }

    #[test]
    fn distinguish_gaps_from_invalid_graphs() {
        assert_eq!(resolve_authenticated(SCOPE, &node(2, &[1])), Err(Problem::MissingParent(RevisionId([1; 32]))));
        for bytes in [[node(1, &[]), node(1, &[])].concat(), [node(1, &[2]), node(2, &[1])].concat(),
            node(1, &[1]), node(2, &[1,1]), node(2, &[1,2,3]), vec![1; 34]] {
            assert_eq!(resolve_authenticated(SCOPE, &bytes), Err(Problem::InconsistentHistory));
        }
    }

    #[test]
    fn reverse_order_long_history_visits_each_edge_once() {
        let mut nodes = Vec::new();
        for i in (0u64..25_601).rev() {
            nodes.extend(i.to_be_bytes().repeat(4));
            nodes.push(u8::from(i != 0));
            if i > 0 {
                nodes.extend((i - 1).to_be_bytes().repeat(4));
            }
        }
        let heads = resolve_authenticated(SCOPE, &nodes);
        assert!(heads.is_ok_and(|ids| ids.len() == 1));
    }
}
