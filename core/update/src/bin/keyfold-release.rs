//! The signing half of `scripts/release.mjs`. The seed comes from the environment and is never
//! printed.
//!
//! - `public-keys` prints the public keys that belong to the seed.
//! - `sign` reads a payload from standard input and prints the signed manifest, after checking
//!   that clients built from this source will accept it.

use std::io::Read;
use std::process::ExitCode;

use keyfold_migration::json::{jstr, obj, parse_json};
use keyfold_update::signing::SigningKeys;
use zeroize::Zeroizing;

const SEED_VARIABLE: &str = "KEYFOLD_UPDATE_SIGNING_SEED";

fn main() -> ExitCode {
    match run() {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("keyfold-release: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<String, String> {
    let command = std::env::args().nth(1).unwrap_or_default();
    let seed = Zeroizing::new(std::env::var(SEED_VARIABLE).map_err(|_| format!("{SEED_VARIABLE} is not set"))?);
    let keys = SigningKeys::from_seed_hex(&seed).map_err(|_| format!("{SEED_VARIABLE} is not a 32-byte hexadecimal seed"))?;
    match command.as_str() {
        "public-keys" => {
            let public = keys.public();
            Ok(obj(vec![("p256", jstr(hex(&public.p256_sec1))), ("mldsa65", jstr(hex(&public.mldsa65)))]).to_json_string())
        }
        "sign" => {
            let mut payload = String::new();
            std::io::stdin().read_to_string(&mut payload).map_err(|e| format!("cannot read the payload: {e}"))?;
            sign(&keys, payload.trim())
        }
        _ => Err("usage: keyfold-release public-keys | sign < payload.json".to_owned()),
    }
}

fn sign(keys: &SigningKeys, payload: &str) -> Result<String, String> {
    let targets: Vec<String> = parse_json(payload)
        .and_then(|release| release.get("assets")?.as_object().map(|assets| assets.keys().cloned().collect()))
        .filter(|targets: &Vec<String>| !targets.is_empty())
        .ok_or("the payload lists no installers")?;
    let manifest = keys.sign(payload).map_err(|e| format!("cannot sign: {e:?}"))?;
    for target in &targets {
        // The oldest possible preview accepts every release.
        match keyfold_update::check("0.0.0-alpha.0", target, manifest.as_bytes()) {
            Ok(Some(_)) => {}
            _ => {
                return Err(format!(
                    "clients would refuse {target}. Check that {SEED_VARIABLE} belongs to core/update/public-keys.json"
                ));
            }
        }
    }
    Ok(manifest)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
