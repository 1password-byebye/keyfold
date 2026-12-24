//! Resume a local batch of immutable ciphertext files after interruption.
//! The checksum detects a torn inventory. It is not an authenticity proof.
//! App adapters stage each file, publish the marker atomically, move the files,
//! then remove the marker last. Readers replay marked batches before listing.
use crate::sha256_bytes;
use std::collections::BTreeSet;

fn valid(ids: &[u8]) -> bool {
    let mut seen = BTreeSet::new();
    ids.split(|b| *b == b'\n').all(|id| {
        id.len() == 64 && id.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && seen.insert(id)
    })
}

pub fn marker(ids: &[u8]) -> Option<Vec<u8>> {
    if !valid(ids) {
        return None;
    }
    let mut marker = sha256_bytes(ids).to_vec();
    marker.extend_from_slice(ids);
    Some(marker)
}

pub fn inventory(marker: &[u8]) -> Option<&[u8]> {
    let (digest, ids) = marker.split_first_chunk::<32>()?;
    (digest == &sha256_bytes(ids) && valid(ids)).then_some(ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay_only_complete_unique_content_addresses() -> Result<(), &'static str> {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let ids = format!("{a}\n{b}");
        let mut bytes = marker(ids.as_bytes()).ok_or("valid batch rejected")?;
        assert_eq!(inventory(&bytes), Some(ids.as_bytes()));
        bytes.pop();
        assert!(inventory(&bytes).is_none());
        assert!(inventory(b"").is_none());
        for bad in [format!("{a}\n{a}"), format!("{a}\n"), "/".repeat(64), String::new()] {
            assert!(marker(bad.as_bytes()).is_none());
        }
        Ok(())
    }
}
