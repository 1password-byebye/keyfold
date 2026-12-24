//! Local, bounded predecessor hints for conditional hub writes. These hashes
//! convey no authority to unlock or trust an envelope. Only a successful local
//! password change creates an edge. A failed replacement leaves an inert edge.
use sha2::{Digest, Sha256};

/// Bind a downloaded KFW1 to the selected hub space before updating any
/// local profile. The caller must still verify the emergency kit and password.
pub fn matches_space(wrap: &[u8], space: &str) -> bool {
    crate::WrappedRootKey::from_bytes(wrap)
        .is_ok_and(|w| w.vault_id.to_space_id_string() == space)
}

const EDGE: usize = 64;
const LIMIT: usize = 32;

pub fn record_change(history: &[u8], previous: &[u8], next: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(EDGE * LIMIT);
    out.extend_from_slice(&Sha256::digest(next));
    out.extend_from_slice(&Sha256::digest(previous));
    if history.len().is_multiple_of(EDGE) {
        out.extend(history.iter().take(EDGE * (LIMIT - 1)));
    }
    out
}

/// A quoted list of strong validators for If-Match. Never use a wildcard or
/// the server's current digest to authorize replacement of an unrelated wrap.
pub fn predecessors(history: &[u8], envelope: &[u8]) -> String {
    if history.len() > EDGE * LIMIT || !history.len().is_multiple_of(EDGE) {
        return String::new();
    }
    let digest = Sha256::digest(envelope);
    let mut target: &[u8] = &digest;
    let mut out = String::new();
    for edge in history.as_chunks::<EDGE>().0 {
        let (child, parent) = edge.split_at(32);
        if child != target {
            continue;
        }
        if !out.is_empty() {
            out.push_str(", ");
        }
        out.push('"');
        for byte in parent {
            use std::fmt::Write;
            let _ = write!(out, "{byte:02x}");
        }
        out.push('"');
        target = parent;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_follow_committed_chain_even_after_failed_replacement() {
        let first = record_change(&[], b"a", b"b");
        let failed = record_change(&first, b"b", b"unused");
        let latest = record_change(&failed, b"b", b"c");
        let tags = predecessors(&latest, b"c");
        let b = predecessors(&record_change(&[], b"b", b"c"), b"c");
        assert_eq!(b.len(), 66);
        assert_eq!(tags, format!("{b}, {}", predecessors(&first, b"b")));
        assert_eq!(predecessors(&latest, b"b"), predecessors(&first, b"b"));
        assert!(predecessors(&latest, b"a").is_empty());
        assert!(predecessors(&latest, b"other").is_empty());
        assert!(predecessors(&latest[1..], b"c").is_empty());
    }
}
