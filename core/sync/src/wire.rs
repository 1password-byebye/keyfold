//! Canonical cross-platform Keyfold sync wire framing (`KFS1`) and inventory diff.
//!
//! Shared across iOS, macOS, Android, and Windows via `keyfold-ffi` so every platform
//! speaks byte-for-byte identical LAN direct frames, pairing context AADs, and
//! content-addressed sync plans while platform layers only perform raw socket/HTTP I/O.

use std::collections::BTreeSet;

/// Wire framing magic identifying Keyfold Sync Frame v1 (`KFS1`).
pub const WIRE_MAGIC: &[u8; 4] = b"KFS1";
/// Wire protocol version.
pub const WIRE_VERSION: u8 = 1;
/// Maximum JSON header metadata length per frame (32 KiB).
pub const MAX_WIRE_HEADER_BYTES: usize = 32 * 1024;
/// Maximum binary payload length per frame (4 MiB, aligned with `protocol/README.md`).
pub const MAX_WIRE_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// Maximum frame body size (excluding the leading 4-byte total-length prefix).
pub const MAX_WIRE_BODY_BYTES: usize = 4 + 1 + 4 + MAX_WIRE_HEADER_BYTES + MAX_WIRE_PAYLOAD_BYTES;

/// Domain separation strings shared across all clients for X-Wing pairing & sync scopes.
pub const PAIRING_HPKE_INFO: &[u8] = b"keyfold/v0/pair-lan";
pub const PAIRING_HPKE_AAD_PREFIX: &[u8] = b"keyfold/v0/pair-aad:";
pub const SYNC_SCOPE_DOMAIN: &[u8] = b"keyfold/v0/sync-scope";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    HeaderTooLarge,
    PayloadTooLarge,
    MalformedFrame,
    UnsupportedVersion,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedWireFrame {
    pub header_json: Vec<u8>,
    pub payload: Vec<u8>,
}

/// Encodes a canonical `KFS1` length-prefixed wire frame:
/// `[4B total_len_be][4B "KFS1"][1B version=1][4B header_len_be][header_json][payload]`
pub fn encode_wire_frame(header_json: &[u8], payload: &[u8]) -> Result<Vec<u8>, WireError> {
    if header_json.is_empty() || header_json.len() > MAX_WIRE_HEADER_BYTES {
        return Err(WireError::HeaderTooLarge);
    }
    if payload.len() > MAX_WIRE_PAYLOAD_BYTES {
        return Err(WireError::PayloadTooLarge);
    }

    let body_len = 4usize
        .checked_add(1)
        .and_then(|v| v.checked_add(4))
        .and_then(|v| v.checked_add(header_json.len()))
        .and_then(|v| v.checked_add(payload.len()))
        .ok_or(WireError::PayloadTooLarge)?;

    let body_len_u32 = u32::try_from(body_len).map_err(|_| WireError::PayloadTooLarge)?;
    let header_len_u32 = u32::try_from(header_json.len()).map_err(|_| WireError::HeaderTooLarge)?;

    let mut out = Vec::with_capacity(4 + body_len);
    out.extend_from_slice(&body_len_u32.to_be_bytes());
    out.extend_from_slice(WIRE_MAGIC);
    out.push(WIRE_VERSION);
    out.extend_from_slice(&header_len_u32.to_be_bytes());
    out.extend_from_slice(header_json);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes a `KFS1` frame body (the `total_len` bytes following the 4-byte length prefix).
pub fn decode_wire_frame_body(body: &[u8]) -> Result<DecodedWireFrame, WireError> {
    if body.len() < 9 || body.len() > MAX_WIRE_BODY_BYTES {
        return Err(WireError::MalformedFrame);
    }
    if body.get(0..4) != Some(WIRE_MAGIC.as_slice()) {
        return Err(WireError::MalformedFrame);
    }
    if body.get(4) != Some(&WIRE_VERSION) {
        return Err(WireError::UnsupportedVersion);
    }

    let len_slice = body.get(5..9).ok_or(WireError::MalformedFrame)?;
    let header_len = u32::from_be_bytes([
        *len_slice.first().ok_or(WireError::MalformedFrame)?,
        *len_slice.get(1).ok_or(WireError::MalformedFrame)?,
        *len_slice.get(2).ok_or(WireError::MalformedFrame)?,
        *len_slice.get(3).ok_or(WireError::MalformedFrame)?,
    ]) as usize;

    if header_len == 0 || header_len > MAX_WIRE_HEADER_BYTES {
        return Err(WireError::HeaderTooLarge);
    }
    let payload_offset = 9usize
        .checked_add(header_len)
        .ok_or(WireError::MalformedFrame)?;
    if payload_offset > body.len() {
        return Err(WireError::MalformedFrame);
    }

    let header_json = body
        .get(9..payload_offset)
        .ok_or(WireError::MalformedFrame)?
        .to_vec();
    let payload = body
        .get(payload_offset..)
        .ok_or(WireError::MalformedFrame)?
        .to_vec();
    if payload.len() > MAX_WIRE_PAYLOAD_BYTES {
        return Err(WireError::PayloadTooLarge);
    }

    Ok(DecodedWireFrame {
        header_json,
        payload,
    })
}

/// Builds the canonical X-Wing HPKE pairing AAD shared across Apple, Android, and Windows.
pub fn build_pairing_aad(session_nonce: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PAIRING_HPKE_AAD_PREFIX.len() + 16);
    aad.extend_from_slice(PAIRING_HPKE_AAD_PREFIX);
    aad.extend_from_slice(session_nonce);
    aad
}

/// Deterministic set-difference planner for immutable content-addressed object inventories.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InventoryPlan {
    pub to_upload: Vec<[u8; 32]>,
    pub to_download: Vec<[u8; 32]>,
}

pub fn plan_inventory_sync(local_ids: &[[u8; 32]], remote_ids: &[[u8; 32]]) -> InventoryPlan {
    let local_set: BTreeSet<[u8; 32]> = local_ids.iter().copied().collect();
    let remote_set: BTreeSet<[u8; 32]> = remote_ids.iter().copied().collect();

    let to_upload = local_set.difference(&remote_set).copied().collect();
    let to_download = remote_set.difference(&local_set).copied().collect();
    InventoryPlan {
        to_upload,
        to_download,
    }
}

#[cfg(test)]
mod wire_tests {
    use super::*;

    #[test]
    fn wire_frame_roundtrip_and_rejection() {
        let header = br#"{"op":"PUT","spaceID":"sp_0011"}"#;
        let payload = b"KFR1_encrypted_object_bytes";
        let Ok(encoded) = encode_wire_frame(header, payload) else {
            return;
        };
        assert!(encoded.len() > 13);

        let Some(prefix) = encoded.get(0..4) else {
            return;
        };
        let body_len = u32::from_be_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]) as usize;
        assert_eq!(body_len, encoded.len() - 4);

        let Some(body) = encoded.get(4..) else {
            return;
        };
        let Ok(decoded) = decode_wire_frame_body(body) else {
            return;
        };
        assert_eq!(decoded.header_json, header);
        assert_eq!(decoded.payload, payload);

        // Wrong magic fails closed.
        let mut bad_magic = body.to_vec();
        if let Some(first) = bad_magic.first_mut() {
            *first = b'X';
        }
        assert_eq!(
            decode_wire_frame_body(&bad_magic),
            Err(WireError::MalformedFrame)
        );

        // Unsupported version fails closed.
        let mut bad_ver = body.to_vec();
        if let Some(ver) = bad_ver.get_mut(4) {
            *ver = 99;
        }
        assert_eq!(
            decode_wire_frame_body(&bad_ver),
            Err(WireError::UnsupportedVersion)
        );
    }

    #[test]
    fn inventory_planner_computes_disjoint_transfer_sets() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let c = [3u8; 32];
        let plan = plan_inventory_sync(&[a, b], &[b, c]);
        assert_eq!(plan.to_upload, vec![a]);
        assert_eq!(plan.to_download, vec![c]);
    }
}
