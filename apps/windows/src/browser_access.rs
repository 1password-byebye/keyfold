//! An extension profile must prove possession of its pairing key on each new
//! tunnel. Only an explicit decision in an unlocked desktop can enroll a key.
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
    client: String,
    key: Zeroizing<[u8; 32]>,
    expires: Instant,
}

#[derive(Default)]
pub(crate) struct BrowserAccess {
    pending: Option<Pending>,
    generation: u64,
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
            .map(|p| json!({"request": p.request, "browser": p.browser, "code": p.code}))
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
        if allow {
            let folder = root.join("browser-grants");
            fs::create_dir_all(&folder).map_err(|_| "grant_write_failed")?;
            let protected = platform_win::protect_secret_key(&p.key)?;
            atomic_write(&folder.join(p.client), &protected)?;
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
        let key = if saved {
            platform_win::unprotect_secret_key(&fs::read(path).map_err(|_| "grant_read_failed")?)?
        } else {
            Zeroizing::new(*session.pairing_key())
        };
        let tag = Base64::decode_vec(req["proof"].as_str().unwrap_or_default())
            .map_err(|_| "invalid_proof")?;
        if proof(&key, "extension", id, browser, session)?
            .verify_slice(&tag)
            .is_err()
        {
            return Ok(json!({"state":"revoked"}));
        }
        if saved {
            connection.generation = Some(self.generation);
            let tag = proof(&key, "desktop", id, browser, session)?
                .finalize()
                .into_bytes();
            return Ok(json!({"state":"ready", "proof":Base64::encode_string(&tag)}));
        }
        if let Some(token) = &connection.request {
            return Ok(json!({"state": if self.pending.as_ref().is_some_and(|p|
                &p.request == token && Instant::now() < p.expires) { "pending" } else { "denied" }}));
        }
        if req["request"] != true || self.prompt().is_some() {
            return Ok(json!({"state":"pair"}));
        }
        let token = Uuid::new_v4().to_string();
        connection.request = Some(token.clone());
        self.pending = Some(Pending {
            request: token,
            browser: browser.into(),
            client: id.into(),
            key,
            code: session.sas_code().into(),
            expires: Instant::now() + Duration::from_secs(120),
        });
        Ok(json!({"state":"pending"}))
    }
}
