//! A device asks the sync center for access and an administrator answers.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::{fs, thread};

use keyfold_sync::hub_join::Answer;
use keyfold_windows::models::IdentityGlyph;
use keyfold_windows::vault::VaultController;
use uuid::Uuid;

type Reply = Arc<Mutex<(u16, String)>>;

/// Answers every request with the current reply and keeps the request lines and tokens it saw.
fn hub(reply: Reply) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let (mut raw, mut buf) = (Vec::new(), [0u8; 2048]);
            let head = loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw).to_string();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")?.parse().ok()).unwrap_or(0);
                    if body.len() >= length || n == 0 {
                        break head.to_string();
                    }
                } else if n == 0 {
                    break text;
                }
            };
            log.lock().unwrap().push(head);
            let (status, body) = reply.lock().unwrap().clone();
            let _ = write!(stream, "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        }
    });
    (address, seen)
}

#[test]
fn request_waits_until_an_administrator_answers() {
    let dir = std::env::temp_dir().join(format!("kf-win-hub-access-{}", Uuid::new_v4()));
    let vault = VaultController::open(dir.clone(), Some("Win".into()), None).unwrap();
    vault.create_identity("Hub", IdentityGlyph::User, "correct-Vessel-orbit-9184").unwrap();
    let reply: Reply = Arc::new(Mutex::new((500, String::new())));
    let set = |status: u16, body: &str| *reply.lock().unwrap() = (status, body.to_string());
    let (address, seen) = hub(reply.clone());
    let stored = |v: &VaultController| v.snapshot().unwrap().active_profile.unwrap().synology_hub;
    let token = format!("kfd_{}", "0a".repeat(32));
    let accepted = format!(r#"{{"status":"pending_approval","device_id":"dev_1","code":"0A1B2C","token":"{token}"}}"#);

    // Nothing leaves the device for an unencrypted address.
    assert_eq!(vault.request_hub_access("http://192.168.1.10:8443").unwrap_err(), "sync.hubAddressInvalid");
    assert!(seen.lock().unwrap().is_empty());

    for (status, body) in [(429, "{}"), (404, "<html>"), (202, r#"{"token":"x","code":"0A1B2C"}"#)] {
        set(status, body);
        assert!(vault.request_hub_access(&address).unwrap_err().starts_with("sync.hubAsk"));
        assert!(stored(&vault).is_none());
    }

    set(202, &accepted);
    vault.request_hub_access(&format!(" {address} ")).unwrap();
    let waiting = stored(&vault).unwrap();
    assert!(waiting.is_waiting_for_approval());
    assert_eq!(waiting.request_code.as_deref(), Some("0A1B2C"));
    assert!(seen.lock().unwrap().last().unwrap().starts_with("POST /v0/enroll "));
    // The request survives a restart.
    let reopened = VaultController::open(dir.clone(), Some("Win".into()), None).unwrap();
    assert_eq!(stored(&reopened).unwrap().request_code.as_deref(), Some("0A1B2C"));

    // A proxy error is not an answer.
    for (status, body) in [(502, "<html>"), (404, "<html>"), (200, r#"{"status":"pending_approval"}"#)] {
        set(status, body);
        assert!(matches!(vault.check_hub_access().unwrap(), Answer::Unknown | Answer::Waiting));
        assert!(stored(&vault).unwrap().is_waiting_for_approval());
    }
    let last = seen.lock().unwrap().last().unwrap().clone();
    assert!(last.starts_with("GET /v0/enroll ") && last.contains(&format!("Authorization: Bearer {token}")));

    set(404, r#"{"error":"enroll_not_found"}"#);
    assert_eq!(vault.check_hub_access().unwrap(), Answer::Rejected);
    assert!(stored(&vault).is_none());

    set(202, &accepted);
    vault.request_hub_access(&address).unwrap();
    set(200, r#"{"status":"approved"}"#);
    assert_eq!(vault.check_hub_access().unwrap(), Answer::Approved);
    let connected = stored(&vault).unwrap();
    assert!(connected.is_approved_by_dsm && connected.request_code.is_none());
    // Cancelling a request must never disconnect an approved center.
    vault.cancel_hub_request().unwrap();
    assert!(stored(&vault).is_some());
    let _ = fs::remove_dir_all(dir);
}
