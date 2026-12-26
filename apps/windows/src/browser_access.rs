//! An extension profile must prove possession of its pairing key on each new
//! tunnel. Enrollment requires a desktop-only code or legacy native approval.
use base64ct::{Base64, Encoding};
use hmac::{Hmac, KeyInit, Mac};
use keyfold_native_host::tunnel::TunnelSession;
use serde_json::{Value, json};
use sha2::Sha256;
use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{platform_win, storage::atomic_write};

struct Pending {
    request: String,
    browser: String,
    code: String,
    by_code: bool,
    client: String,
    key: Zeroizing<[u8; 32]>,
    expires: Instant,
}

#[derive(Default)]
pub(crate) struct BrowserAccess {
    pending: Option<Pending>,
    generation: u64,
    failed_attempts: u8,
    retry_after: Option<Instant>,
}

impl std::fmt::Debug for BrowserAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BrowserAccess(..)")
    }
}

#[derive(Default)]
pub(crate) struct Connection {
    request: Option<String>,
    generation: Option<u64>,
}

fn proof(
    key: &[u8; 32],
    role: &str,
    id: &str,
    browser: &str,
    session: &TunnelSession,
) -> Result<Hmac<Sha256>, String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| "invalid_key")?;
    mac.update(format!("keyfold/browser/v1/{role}/{id}/{browser}/").as_bytes());
    mac.update(session.binding());
    Ok(mac)
}

fn pairing_code() -> Result<String, String> {
    // Uniform over all six-digit strings, including leading zeroes.
    loop {
        let n = getrandom::u32().map_err(|_| "random_failed")?;
        if n < u32::MAX - u32::MAX % 1_000_000 {
            return Ok(format!("{:06}", n % 1_000_000));
        }
    }
}

fn save_grant(root: &Path, client: &str, key: &[u8; 32]) -> Result<(), String> {
    let folder = root.join("browser-grants");
    fs::create_dir_all(&folder).map_err(|_| "grant_write_failed")?;
    let protected = platform_win::protect_secret_key(key)?;
    atomic_write(&folder.join(client), &protected)
}

impl BrowserAccess {
    pub fn cancel(&mut self) {
        self.pending = None;
    }

    pub fn disconnect(&mut self, connection: &Connection) {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| Some(&p.request) == connection.request.as_ref())
        {
            self.cancel();
        }
    }

    pub fn prompt(&self) -> Option<Value> {
        self.pending
            .as_ref()
            .filter(|p| Instant::now() < p.expires)
            .map(|p| json!({"request": p.request, "browser": p.browser, "code": p.code, "enterInBrowser": p.by_code}))
    }

    pub fn decide(&mut self, root: &Path, request: &str, allow: bool) -> Result<(), String> {
        if !self
            .pending
            .as_ref()
            .is_some_and(|p| p.request == request && Instant::now() < p.expires)
        {
            return Err("request_expired".into());
        }
        let p = self.pending.take().ok_or("request_expired")?;
        if allow && !p.by_code {
            save_grant(root, &p.client, &p.key)?;
        }
        Ok(())
    }

    pub fn forget(&mut self, root: &Path) -> Result<(), String> {
        self.cancel();
        self.generation = self.generation.wrapping_add(1);
        let dir = root.join("browser-grants");
        if dir.exists() {
            fs::remove_dir_all(dir).map_err(|_| "grant_delete_failed")?;
        }
        Ok(())
    }

    pub fn allows(&self, connection: &Connection) -> bool {
        connection.generation == Some(self.generation)
    }

    /// Checks a saved pairing without granting access or starting a new one.
    pub fn is_paired(&self, root: &Path, session: &TunnelSession, req: &Value) -> bool {
        let id = req["clientId"].as_str().unwrap_or_default();
        let browser = req["browser"].as_str().unwrap_or_default();
        if id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
            return false;
        }
        let key = fs::read(root.join("browser-grants").join(id)).ok()
            .and_then(|data| platform_win::unprotect_secret_key(&data).ok());
        let tag = Base64::decode_vec(req["proof"].as_str().unwrap_or_default());
        let (Some(key), Ok(tag)) = (key, tag) else { return false };
        proof(&key, "extension", id, browser, session).is_ok_and(|mac| mac.verify_slice(&tag).is_ok())
    }

    pub fn connect(
        &mut self,
        root: &Path,
        connection: &mut Connection,
        session: &TunnelSession,
        req: &Value,
    ) -> Result<Value, String> {
        connection.generation = None;
        let id = req["clientId"].as_str().unwrap_or_default();
        let browser = req["browser"].as_str().unwrap_or_default();
        if id.len() != 32
            || !id.bytes().all(|c| c.is_ascii_hexdigit())
            || !matches!(browser, "Chrome" | "Edge" | "Brave" | "Chromium")
        {
            return Err("invalid_client".into());
        }
        let path = root.join("browser-grants").join(id);
        let saved = path.is_file();
        let mut key = if saved {
            platform_win::unprotect_secret_key(&fs::read(path).map_err(|_| "grant_read_failed")?)?
        } else {
            Zeroizing::new(*session.pairing_key())
        };
        let confirm = !saved && req["confirm"] == true;
        let current = self.pending.as_ref().filter(|p| {
            Some(&p.request) == connection.request.as_ref()
                && p.client == id
                && p.browser == browser
                && Instant::now() < p.expires
        });
        if confirm {
            let Some(p) = current.filter(|p| p.by_code) else {
                return Ok(json!({"state":"denied"}));
            };
            let mut mac = Hmac::<Sha256>::new_from_slice(&*key).map_err(|_| "invalid_key")?;
            mac.update(b"keyfold/browser/v1/code/");
            mac.update(p.code.as_bytes());
            key.copy_from_slice(&mac.finalize().into_bytes());
        }
        let tag = Base64::decode_vec(req["proof"].as_str().unwrap_or_default())
            .map_err(|_| "invalid_proof")?;
        if proof(&key, "extension", id, browser, session)?
            .verify_slice(&tag)
            .is_err()
        {
            if !confirm {
                return Ok(json!({"state":"revoked"}));
            }
            self.failed_attempts += 1;
            if self.failed_attempts >= 3 {
                self.cancel();
                self.failed_attempts = 0;
                self.retry_after = Some(Instant::now() + Duration::from_secs(30));
                return Ok(json!({"state":"cooldown"}));
            }
            return Ok(json!({"state":"incorrect"}));
        }
        if saved || confirm {
            if confirm {
                self.cancel();
                save_grant(root, id, &key)?;
                self.failed_attempts = 0;
            }
            connection.generation = Some(self.generation);
            let tag = proof(&key, "desktop", id, browser, session)?
                .finalize()
                .into_bytes();
            return Ok(json!({"state":"ready", "proof":Base64::encode_string(&tag)}));
        }
        if self.retry_after.is_some_and(|until| until > Instant::now()) {
            return Ok(json!({"state":"cooldown"}));
        }
        if connection.request.is_some() {
            let state = match current {
                Some(p) if p.by_code => "code",
                Some(_) => "pending",
                None => "denied",
            };
            return Ok(json!({"state":state}));
        }
        if req["request"] != true || self.prompt().is_some() {
            return Ok(json!({"state":"pair"}));
        }
        let by_code = req["pairByCode"] == true;
        let code = if by_code {
            pairing_code()?
        } else {
            session.sas_code().into()
        };
        let token = Uuid::new_v4().to_string();
        connection.request = Some(token.clone());
        self.pending = Some(Pending {
            request: token,
            browser: browser.into(),
            client: id.into(),
            key,
            code,
            by_code,
            expires: Instant::now() + Duration::from_secs(120),
        });
        Ok(json!({"state":if by_code { "code" } else { "pending" }}))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use keyfold_native_host::tunnel::PendingClientHandshake;

    #[test]
    fn desktop_code_expires_and_cannot_transfer_or_fall_back_to_legacy_approval() {
        let root = std::env::temp_dir().join(Uuid::new_v4().to_string());
        let hello = PendingClientHandshake::initiate().unwrap();
        let session =
            TunnelSession::accept_handshake(&hello.client_epk_b64, &hello.client_nonce_b64)
                .unwrap()
                .session;
        let client = "a".repeat(32);
        let tag = proof(
            session.pairing_key(),
            "extension",
            &client,
            "Chrome",
            &session,
        )
        .unwrap()
        .finalize()
        .into_bytes();
        let start = json!({"clientId": client, "browser": "Chrome", "pairByCode": true,
            "request": true, "proof": Base64::encode_string(&tag)});
        let mut access = BrowserAccess::default();
        let mut conn = Connection::default();
        let mut confirm = start.clone();
        confirm["confirm"] = json!(true);
        assert_eq!(
            access.connect(&root, &mut conn, &session, &start).unwrap(),
            json!({"state":"code"})
        );
        let prompt = access.prompt().unwrap();
        assert_eq!(prompt["code"].as_str().unwrap().len(), 6);
        assert!(!access.allows(&conn));
        let mut other = Connection::default();
        assert_eq!(
            access
                .connect(&root, &mut other, &session, &confirm)
                .unwrap()["state"],
            "denied"
        );
        access.pending.as_mut().unwrap().expires = Instant::now();
        assert_eq!(
            access
                .connect(&root, &mut conn, &session, &confirm)
                .unwrap()["state"],
            "denied"
        );
        assert!(access.prompt().is_none());
        assert_eq!(
            access.connect(&root, &mut other, &session, &start).unwrap()["state"],
            "code"
        );
        let request = other.request.as_deref().unwrap();
        access.decide(&root, request, true).unwrap();
        assert!(!access.allows(&other));
        assert_eq!(
            access.connect(&root, &mut other, &session, &start).unwrap()["state"],
            "denied"
        );
        let mut fresh = Connection::default();
        assert_eq!(
            access.connect(&root, &mut fresh, &session, &start).unwrap()["state"],
            "code"
        );
        // Even the correct original tunnel proof cannot be used to confirm a code.
        for state in ["incorrect", "incorrect", "cooldown"] {
            assert_eq!(
                access
                    .connect(&root, &mut fresh, &session, &confirm)
                    .unwrap()["state"],
                state
            );
        }
        assert!(access.prompt().is_none());
        assert!(!access.allows(&fresh));
        assert!(!root.exists());
    }
}
