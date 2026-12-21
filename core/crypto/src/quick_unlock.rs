//! Local, per-enrollment device unlock. Only the ticket may be stored outside
//! OS protection. The secret (root + random enrollment ID) requires a fresh
//! system authentication per read. Password unlock can renew the ticket
//! without opening the OS secret or changing the enrolled methods.
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const HOURS: [i32; 5] = [8, 24, 168, 336, 720];
pub const DEFAULT_HOURS: i32 = 720;
pub const TICKET_LEN: usize = 64;
pub const SECRET_LEN: usize = 48;
const MAGIC: &[u8] = b"KFQ1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// 1 biometric, 2 system credential, 3 either.
    pub mode: i32,
    pub hours: i32,
    pub verified_at: i64,
}

impl Policy {
    fn valid(self) -> bool {
        (1..=3).contains(&self.mode) && HOURS.contains(&self.hours) && self.verified_at > 0
    }

    pub fn remaining(self, now: i64) -> i64 {
        if !self.valid() || now < self.verified_at {
            return 0;
        }
        let Some(end) = self.verified_at.checked_add(i64::from(self.hours) * 3600) else {
            return 0;
        };
        (end - now).max(0)
    }

    /// Untrusted hint for the interface and a pre-prompt expiration check.
    pub fn read(ticket: &[u8]) -> Option<Self> {
        if ticket.len() != TICKET_LEN || !ticket.starts_with(MAGIC) {
            return None;
        }
        let policy = Self {
            mode: i32::from(u16::from_be_bytes(ticket.get(4..6)?.try_into().ok()?)),
            hours: i32::from(u16::from_be_bytes(ticket.get(6..8)?.try_into().ok()?)),
            verified_at: i64::from_be_bytes(ticket.get(8..16)?.try_into().ok()?),
        };
        policy.valid().then_some(policy)
    }
}

// Authenticate the complete header, including a per-installation nonce, under
// a domain-separated key bound to this exact password wrapping and identity.
fn authenticator(root: &[u8], envelope: &[u8], header: &[u8]) -> Option<Hmac<Sha256>> {
    if root.len() != 32 || envelope.is_empty() {
        return None;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&crate::sha256_bytes(envelope)), root)
        .expand(b"keyfold/quick-unlock/ticket/v1", &mut *key).ok()?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&*key).ok()?;
    mac.update(header);
    Some(mac)
}

fn sign(policy: Policy, id: &[u8], root: &[u8], envelope: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(TICKET_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(policy.mode as u16).to_be_bytes());
    out.extend_from_slice(&(policy.hours as u16).to_be_bytes());
    out.extend_from_slice(&policy.verified_at.to_be_bytes());
    out.extend_from_slice(id);
    let mac = authenticator(root, envelope, &out)?;
    out.extend_from_slice(&mac.finalize().into_bytes());
    Some(out)
}

fn verified(ticket: &[u8], root: &[u8], envelope: &[u8]) -> Option<Policy> {
    let policy = Policy::read(ticket)?;
    let (header, tag) = ticket.split_at(32);
    authenticator(root, envelope, header)?.verify_slice(tag).ok()?;
    Some(policy)
}

/// Caller must have authenticated by master password in this session.
/// Returns public ticket followed by secret bytes for OS protection.
pub fn enroll(policy: Policy, now: i64, root: &[u8], envelope: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if policy.remaining(now) == 0 {
        return None;
    }
    let mut id = [0; 16];
    crate::fill_random(&mut id).ok()?;
    let mut out = Zeroizing::new(sign(policy, &id, root, envelope)?);
    out.extend_from_slice(root);
    out.extend_from_slice(&id);
    Some(out)
}

/// Only a successful password unwrap may call this. Never renew on device access.
pub fn renew(ticket: &[u8], root: &[u8], envelope: &[u8], now: i64) -> Option<Vec<u8>> {
    let mut policy = verified(ticket, root, envelope)?;
    policy.verified_at = now;
    if policy.remaining(now) == 0 {
        return None;
    }
    sign(policy, ticket.get(16..32)?, root, envelope)
}

/// Called after the OS prompt, including by extensions.
pub fn open(ticket: &[u8], secret: &[u8], envelope: &[u8], now: i64) -> Option<Zeroizing<Vec<u8>>> {
    if secret.len() != SECRET_LEN {
        return None;
    }
    let (root, id) = secret.split_at(32);
    let policy = verified(ticket, root, envelope)?;
    if policy.remaining(now) == 0 || !bool::from(id.ct_eq(ticket.get(16..32)?)) {
        return None;
    }
    Some(Zeroizing::new(root.to_vec()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn fixed_deadline_all_methods_and_periods() {
        for mode in 1..=3 {
            for hours in HOURS {
                let p = Policy { mode, hours, verified_at: 123 };
                let end = 123 + i64::from(hours) * 3600;
                let data = enroll(p, 124, &[7; 32], b"wrap").unwrap();
                let (ticket, secret) = data.split_at(TICKET_LEN);
                assert_eq!(Policy::read(ticket), Some(p));
                assert!(open(ticket, secret, b"wrap", 122).is_none());
                assert!(open(ticket, secret, b"wrap", end - 1).is_some());
                assert!(open(ticket, secret, b"wrap", end).is_none());
                assert!(enroll(p, end, &[7; 32], b"wrap").is_none());
                let renewed = renew(ticket, &[7; 32], b"wrap", end).unwrap();
                assert!(open(&renewed, secret, b"wrap", end).is_some());
                assert!(open(ticket, secret, b"wrap", end + 1).is_none());
            }
        }
    }

    #[test]
    fn fail_closed_on_mutation_rewrap_and_reenrollment() {
        let p = Policy { mode: 1, hours: DEFAULT_HOURS, verified_at: 123 };
        let root = &[7; 32];
        let data = enroll(p, 124, root, b"a").unwrap();
        let (ticket, secret) = data.split_at(TICKET_LEN);
        let other = enroll(p, 124, root, b"a").unwrap();
        assert!(open(ticket, &other[TICKET_LEN..], b"a", 124).is_none());
        assert!(open(ticket, secret, b"b", 124).is_none());
        assert!(renew(ticket, root, b"b", 124).is_none());
        assert!(open(ticket, root, b"a", 124).is_none());
        for i in 0..data.len() {
            let mut corrupt = data.clone();
            corrupt[i] ^= 1;
            let (t, s) = corrupt.split_at(TICKET_LEN);
            assert!(open(t, s, b"a", 124).is_none());
            if i < TICKET_LEN {
                assert!(renew(t, root, b"a", 125).is_none());
            }
        }
        for (mode, hours, at) in [(0, 8, 123), (4, 8, 123), (1, -1, 123), (2, 0, 123),
                                   (3, 721, 123), (1, 8, 0), (1, 8, i64::MAX)] {
            assert!(enroll(Policy { mode, hours, verified_at: at }, at, root, b"a").is_none());
        }
    }
}
