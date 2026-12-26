//! Streaming Secret Scrubber for `kfold run`.
//!
//! Protects LLM context windows, agent transcripts, and terminal logs by redacting
//! injected secrets (plus common encodings: standard Base64, Base64-unpadded,
//! URL-safe Base64, percent-encoding, and multi-line PEM inner lines) across
//! arbitrary chunk boundaries.

use std::collections::BTreeSet;
use std::io::{self, Write};

use base64ct::{Base64, Base64Unpadded, Base64Url, Base64UrlUnpadded, Encoding};
use zeroize::{Zeroize, Zeroizing};

pub const MASK_PLACEHOLDER: &[u8] = b"<concealed by keyfold>";
const MIN_SECRET_LEN: usize = 4;
const MIN_MULTILINE_LINE_LEN: usize = 12;

/// Streaming secret redactor holding secret patterns in `Zeroizing` memory.
pub struct SecretScrubber {
    /// Sorted longest-first so longer patterns take precedence over shorter substrings.
    patterns: Vec<Zeroizing<Vec<u8>>>,
    max_pat_len: usize,
    pending: Vec<u8>,
}

impl std::fmt::Debug for SecretScrubber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretScrubber")
            .field("pattern_count", &self.patterns.len())
            .field("max_pat_len", &self.max_pat_len)
            .finish()
    }
}

impl Drop for SecretScrubber {
    fn drop(&mut self) {
        self.pending.zeroize();
    }
}

impl SecretScrubber {
    pub fn from_secrets<S: AsRef<str>>(secrets: &[S]) -> Self {
        let mut unique: BTreeSet<Vec<u8>> = BTreeSet::new();

        for secret in secrets {
            let s = secret.as_ref();
            let raw = s.as_bytes();
            if raw.len() < MIN_SECRET_LEN {
                continue;
            }
            unique.insert(raw.to_vec());

            // Also scrub trimmed version if trailing whitespace/newlines exist.
            let trimmed = s.trim();
            if trimmed.len() >= MIN_SECRET_LEN && trimmed.as_bytes() != raw {
                unique.insert(trimmed.as_bytes().to_vec());
            }

            // Encode variants to catch naive encoding exfiltration / HTTP query logging.
            let b64_std = Base64::encode_string(raw);
            if b64_std.len() >= MIN_SECRET_LEN {
                unique.insert(b64_std.into_bytes());
            }
            let b64_unpad = Base64Unpadded::encode_string(raw);
            if b64_unpad.len() >= MIN_SECRET_LEN {
                unique.insert(b64_unpad.into_bytes());
            }
            let b64_url = Base64Url::encode_string(raw);
            if b64_url.len() >= MIN_SECRET_LEN {
                unique.insert(b64_url.into_bytes());
            }
            let b64_url_unpad = Base64UrlUnpadded::encode_string(raw);
            if b64_url_unpad.len() >= MIN_SECRET_LEN {
                unique.insert(b64_url_unpad.into_bytes());
            }

            let url_enc_upper = percent_encode(raw, true);
            if url_enc_upper.len() >= MIN_SECRET_LEN && url_enc_upper != raw {
                unique.insert(url_enc_upper);
            }
            let url_enc_lower = percent_encode(raw, false);
            if url_enc_lower.len() >= MIN_SECRET_LEN && url_enc_lower != raw {
                unique.insert(url_enc_lower);
            }

            // Multi-line secrets (e.g., PEM private keys): also scrub individual payload lines.
            if s.contains('\n') {
                for line in s.lines() {
                    let l = line.trim();
                    if l.len() >= MIN_MULTILINE_LINE_LEN
                        && !l.starts_with("-----BEGIN ")
                        && !l.starts_with("-----END ")
                    {
                        unique.insert(l.as_bytes().to_vec());
                    }
                }
            }
        }

        let mut patterns: Vec<Zeroizing<Vec<u8>>> =
            unique.into_iter().map(Zeroizing::new).collect();
        patterns.sort_by_key(|a| std::cmp::Reverse(a.len()));
        let max_pat_len = patterns.first().map_or(0, |p| p.len());

        Self {
            patterns,
            max_pat_len,
            pending: Vec::new(),
        }
    }

    /// Processes an incoming chunk of child output, emitting scrubbed bytes safely
    /// while buffering up to `max_pat_len - 1` trailing bytes for boundary matching.
    pub fn write_chunk<W: Write>(&mut self, chunk: &[u8], out: &mut W) -> io::Result<()> {
        if self.patterns.is_empty() {
            out.write_all(chunk)?;
            return out.flush();
        }
        self.pending.extend_from_slice(chunk);
        self.drain_buffer(false, out)?;
        out.flush()
    }

    /// Flushes all remaining buffered bytes at EOF.
    pub fn finish<W: Write>(&mut self, out: &mut W) -> io::Result<()> {
        if !self.pending.is_empty() {
            self.drain_buffer(true, out)?;
        }
        self.pending.zeroize();
        self.pending.clear();
        out.flush()
    }

    fn drain_buffer<W: Write>(&mut self, eof: bool, out: &mut W) -> io::Result<()> {
        if self.patterns.is_empty() {
            out.write_all(&self.pending)?;
            self.pending.zeroize();
            self.pending.clear();
            return Ok(());
        }

        let keep_tail = if eof {
            0
        } else {
            self.max_pat_len.saturating_sub(1)
        };

        let mut cursor = 0usize;
        let mut emit_buf: Vec<u8> = Vec::with_capacity(self.pending.len());

        while cursor < self.pending.len() {
            let remaining = self.pending.len().saturating_sub(cursor);
            if !eof && remaining <= keep_tail {
                break;
            }
            let Some(slice) = self.pending.get(cursor..) else {
                break;
            };
            if let Some(matched_len) = self.match_prefix(slice) {
                emit_buf.extend_from_slice(MASK_PLACEHOLDER);
                cursor = cursor.saturating_add(matched_len);
            } else if let Some(&byte) = self.pending.get(cursor) {
                emit_buf.push(byte);
                cursor = cursor.saturating_add(1);
            } else {
                break;
            }
        }

        if !emit_buf.is_empty() {
            out.write_all(&emit_buf)?;
        }

        if cursor >= self.pending.len() {
            self.pending.zeroize();
            self.pending.clear();
        } else if cursor > 0 {
            let leftover = self
                .pending
                .get(cursor..)
                .map(|s| s.to_vec())
                .unwrap_or_default();
            self.pending.zeroize();
            self.pending = leftover;
        }
        Ok(())
    }

    fn match_prefix(&self, slice: &[u8]) -> Option<usize> {
        for pat in &self.patterns {
            let p = pat.as_slice();
            if slice.len() >= p.len() && slice.starts_with(p) {
                return Some(p.len());
            }
        }
        None
    }
}

fn percent_encode(input: &[u8], uppercase: bool) -> Vec<u8> {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let table = if uppercase { HEX_UPPER } else { HEX_LOWER };
    let mut out = Vec::with_capacity(input.len() * 3);
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b);
        } else {
            out.push(b'%');
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0f);
            if let (Some(&h), Some(&l)) = (table.get(hi), table.get(lo)) {
                out.push(h);
                out.push(l);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_secret_across_arbitrary_chunk_boundaries() {
        let secret = "sk_live_9876543210abcdef";
        let mut scrubber = SecretScrubber::from_secrets(&[secret]);
        let input = format!("prefix-{secret}-suffix");
        let mut out = Vec::new();
        for chunk in input.as_bytes().chunks(3) {
            assert!(scrubber.write_chunk(chunk, &mut out).is_ok());
        }
        assert!(scrubber.finish(&mut out).is_ok());
        assert_eq!(out, b"prefix-<concealed by keyfold>-suffix");
    }

    #[test]
    fn masks_base64_and_url_encoded_variants() {
        let secret = "p@ss/word?key=1&2";
        let b64 = Base64::encode_string(secret.as_bytes());
        let url = String::from_utf8(percent_encode(secret.as_bytes(), true)).unwrap_or_default();
        let mut scrubber = SecretScrubber::from_secrets(&[secret]);
        let text = format!("raw={secret} b64={b64} url={url}");
        let mut out = Vec::new();
        assert!(scrubber.write_chunk(text.as_bytes(), &mut out).is_ok());
        assert!(scrubber.finish(&mut out).is_ok());
        let rendered = String::from_utf8(out).unwrap_or_default();
        assert!(!rendered.contains(secret));
        assert!(!rendered.contains(&b64));
        assert!(!rendered.contains(&url));
        assert_eq!(
            rendered,
            "raw=<concealed by keyfold> b64=<concealed by keyfold> url=<concealed by keyfold>"
        );
    }

    #[test]
    fn masks_multiline_pem_payload_lines() {
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\nBBBBc2VjcmV0LWxpbmUtMg==\n-----END OPENSSH PRIVATE KEY-----";
        let mut scrubber = SecretScrubber::from_secrets(&[pem]);
        let mut out = Vec::new();
        let leaked_line = "key_line=AAAAb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n";
        assert!(scrubber.write_chunk(leaked_line.as_bytes(), &mut out).is_ok());
        assert!(scrubber.finish(&mut out).is_ok());
        assert_eq!(out, b"key_line=<concealed by keyfold>\n");
    }
}
