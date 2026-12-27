//! Asking a self-hosted sync center for access (`POST /v0/enroll`, `protocol/README.md`).
//!
//! The reply comes from the network and its token ends up in an HTTP header, so nothing is accepted
//! unless it has exactly the documented form.

use keyfold_migration::json::{JsonValue, jstr, obj, parse_json};

const MAX_REPLY_BYTES: usize = 4096;

/// A request that an administrator has not answered yet.
#[derive(Clone, PartialEq, Eq)]
pub struct Pending {
    /// Works for syncing only after approval.
    pub token: String,
    /// Shown on the device and in the console, so the administrator approves the right one.
    pub code: String,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pending([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Waiting = 0,
    Approved = 1,
    /// Rejected, expired or revoked. Asking again needs a new request.
    Rejected = 2,
    /// Says nothing about the request, such as a proxy error. Keep waiting.
    Unknown = 3,
}

pub fn request_body(device_name: &str, space: &str) -> String {
    obj(vec![("device_name", jstr(device_name)), ("space_id", jstr(space))]).to_json_string()
}

fn reply(body: &[u8]) -> Option<JsonValue> {
    if body.len() > MAX_REPLY_BYTES {
        return None;
    }
    parse_json(std::str::from_utf8(body).ok()?)
}

fn is_hex(text: &str, len: usize, upper: bool) -> bool {
    let letters = if upper { b'A'..=b'F' } else { b'a'..=b'f' };
    text.len() == len && text.bytes().all(|b| b.is_ascii_digit() || letters.contains(&b))
}

/// Reads the reply to a new request. An error is the locale key of the text to show.
pub fn requested(http_status: u16, body: &[u8]) -> Result<Pending, &'static str> {
    let reply = reply(body);
    let field = |key: &str| reply.as_ref().and_then(|r| r.get_str(key)).unwrap_or("");
    match http_status {
        202 => {
            let (token, code) = (field("token"), field("code"));
            if token.strip_prefix("kfd_").is_some_and(|hex| is_hex(hex, 64, false)) && is_hex(code, 6, true) {
                Ok(Pending { token: token.to_owned(), code: code.to_owned() })
            } else {
                Err("sync.hubAskUnsupported")
            }
        }
        429 => Err("sync.hubAskBusy"),
        400 if matches!(field("error"), "too_many_pending" | "device_limit_reached") => Err("sync.hubAskFull"),
        _ => Err("sync.hubAskUnsupported"),
    }
}

/// Reads the reply to `GET /v0/enroll`.
pub fn answer(http_status: u16, body: &[u8]) -> Answer {
    let reply = reply(body);
    let field = |key: &str| reply.as_ref().and_then(|r| r.get_str(key)).unwrap_or("");
    match (http_status, field("status"), field("error")) {
        (200, "approved", _) => Answer::Approved,
        (200, "pending_approval", _) => Answer::Waiting,
        // A bare 404 may come from a proxy while the service restarts.
        (404, _, "enroll_not_found") => Answer::Rejected,
        _ => Answer::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_escapes_the_device_name() {
        let body = request_body("Tom's \"Mac\"\n", "sp_1");
        let parsed = parse_json(&body);
        assert_eq!(parsed.as_ref().and_then(|v| v.get_str("device_name")), Some("Tom's \"Mac\"\n"));
        assert_eq!(parsed.as_ref().and_then(|v| v.get_str("space_id")), Some("sp_1"));
    }

    #[test]
    fn accepts_only_well_formed_tokens_and_codes() {
        let token = format!("kfd_{}", "0a".repeat(32));
        let body = |token: &str, code: &str| {
            format!(r#"{{"status":"pending_approval","device_id":"dev_1","code":"{code}","token":"{token}"}}"#)
        };
        let pending = Pending { token: token.clone(), code: "0A1B2C".into() };
        assert_eq!(requested(202, body(&token, "0A1B2C").as_bytes()), Ok(pending.clone()));
        assert!(!format!("{pending:?}").contains("kfd_"));
        for (bad_token, bad_code) in [
            ("", "0A1B2C"),
            (token.as_str(), ""),
            (token.as_str(), "0a1b2c"),
            (token.as_str(), "0A1B2C7"),
            (&token.to_uppercase(), "0A1B2C"),
            (&format!("{token}0"), "0A1B2C"),
            (&format!("kfd_{}\\r\\n", "a".repeat(62)), "0A1B2C"),
        ] {
            assert_eq!(requested(202, body(bad_token, bad_code).as_bytes()), Err("sync.hubAskUnsupported"));
        }
        assert_eq!(requested(202, &vec![b' '; MAX_REPLY_BYTES + 1]), Err("sync.hubAskUnsupported"));
    }

    #[test]
    fn replies_map_to_texts() {
        for (status, body, key) in [
            (429, r#"{"error":"enroll_rate_limited"}"#, "sync.hubAskBusy"),
            (400, r#"{"error":"too_many_pending"}"#, "sync.hubAskFull"),
            (400, r#"{"error":"device_limit_reached"}"#, "sync.hubAskFull"),
            (400, r#"{"error":"invalid_space_scope"}"#, "sync.hubAskUnsupported"),
            (404, "<html>", "sync.hubAskUnsupported"),
            (200, "", "sync.hubAskUnsupported"),
        ] {
            assert_eq!(requested(status, body.as_bytes()), Err(key), "{status} {body}");
        }
    }

    #[test]
    fn only_the_service_itself_can_reject() {
        assert_eq!(answer(200, br#"{"status":"approved"}"#), Answer::Approved);
        assert_eq!(answer(200, br#"{"status":"pending_approval"}"#), Answer::Waiting);
        assert_eq!(answer(404, br#"{"error":"enroll_not_found"}"#), Answer::Rejected);
        for (status, body) in [
            (404, r#"{"error":"not_found"}"#), (404, "<html>"), (502, ""), (429, r#"{"error":"rate_limited"}"#),
            (200, ""), (200, "[]"), (500, r#"{"status":"approved"}"#), (200, r#"{"status":"other"}"#),
        ] {
            assert_eq!(answer(status, body.as_bytes()), Answer::Unknown, "{status} {body}");
        }
    }
}
