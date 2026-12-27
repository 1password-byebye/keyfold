//! Validation and storage for the connection settings that the console can change.
//!
//! `syncd.env` stays the only copy. The DSM start script sources it as shell and systemd reads it
//! as an environment file, so every value written here is limited to characters both take literally.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use crate::security::enforce_private_file_mode;

/// Same range as the DSM install wizard.
pub const QUOTA_MIB_RANGE: std::ops::RangeInclusive<u64> = 10..=99_999;
/// The package account cannot open ports below 1024.
pub const MIN_PORT: u16 = 1024;

pub fn parse_port(raw: &str) -> Option<u16> {
    raw.parse::<u16>().ok().filter(|p| *p >= MIN_PORT)
}

pub fn parse_quota_bytes(raw: &str) -> Option<u64> {
    raw.parse::<u64>()
        .ok()
        .filter(|mib| QUOTA_MIB_RANGE.contains(mib))
        .map(|mib| mib * 1024 * 1024)
}

/// Clients refuse plain HTTP, so only `https://host[:port][/path]` is worth showing to them.
pub fn is_valid_public_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or("");
    url.len() <= 200
        && host.bytes().any(|b| b.is_ascii_alphanumeric())
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'/' | b'[' | b']'))
}

/// Values the console saved earlier. A missing or unreadable file has none.
pub fn read_env_file(path: &Path) -> BTreeMap<String, String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        .collect()
}

/// A comma-separated list of addresses. `gateway` stands for the host as a container sees it.
pub fn parse_trusted_proxies(raw: &str, route_table: &str) -> Vec<IpAddr> {
    raw.split(',')
        .filter_map(|entry| match entry.trim() {
            "gateway" => default_gateway(route_table),
            address => address.parse().ok(),
        })
        .collect()
}

/// Reads `/proc/net/route`, where addresses are little-endian hexadecimal numbers.
fn default_gateway(route_table: &str) -> Option<IpAddr> {
    route_table.lines().skip(1).find_map(|line| {
        let mut fields = line.split_whitespace().skip(1);
        let (destination, gateway) = (fields.next()?, fields.next()?);
        let gateway = u32::from_str_radix(gateway, 16).ok().filter(|g| *g != 0)?;
        (destination == "00000000").then(|| IpAddr::V4(Ipv4Addr::from(gateway.to_le_bytes())))
    })
}

/// Replaces the given keys and keeps every other line, including ones added by hand.
pub fn update_env_file(path: &Path, changes: &[(&str, String)]) -> io::Result<()> {
    let current = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err),
    };
    let mut out = String::new();
    for line in current.lines() {
        let key = line.split('=').next().unwrap_or("").trim();
        if !changes.iter().any(|(k, _)| *k == key) {
            out.push_str(line);
            out.push('\n');
        }
    }
    for (key, value) in changes {
        out.push_str(&format!("{key}={value}\n"));
    }
    write_private(path, out.as_bytes())
}

/// Replaces a private file in one step. A crash leaves either the old or the new content.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("new");
    let result = (|| {
        let mut file = OpenOptions::new().write(true).create(true).truncate(true).open(&tmp)?;
        enforce_private_file_mode(&tmp);
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_values_the_start_script_can_source() {
        for ok in ["https://nas.home.arpa:8444", "https://192.168.1.10:8444/keyfold", "https://[fd00::1]:8444"] {
            assert!(is_valid_public_url(ok), "{ok}");
        }
        for bad in [
            "", "https://", "https:///x", "http://nas.local", "nas.local", "https://nas$(id)", "https://nas`id`",
            "https://nas;id", "https://nas x", "https://nas\nKEYFOLD_BIND=0.0.0.0:1", "https://~root", "https://nas/'",
            "https://nas/\"", "https://nas/\\", "https://nas/&x", "https://nas/#x", "https://nas/*",
        ] {
            assert!(!is_valid_public_url(bad), "{bad}");
        }
        assert_eq!(parse_port("8443"), Some(8443));
        for bad in ["", "0", "80", "1023", "65536", "-1", "8443 ", "8443;id"] {
            assert_eq!(parse_port(bad), None, "{bad}");
        }
        assert_eq!(parse_quota_bytes("512"), Some(512 * 1024 * 1024));
        for bad in ["", "9", "100000", "1e3"] {
            assert_eq!(parse_quota_bytes(bad), None, "{bad}");
        }
    }

    #[test]
    fn keeps_unrelated_lines_when_updating() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("keyfold-settings-{}", crate::security::random_hex::<8>()?));
        fs::create_dir_all(&dir)?;
        let path = dir.join("syncd.env");
        fs::write(&path, "# note\nKEYFOLD_BIND=127.0.0.1:8443\nKEYFOLD_ADMIN_BIND=0.0.0.0:18443")?;
        update_env_file(&path, &[("KEYFOLD_BIND", "0.0.0.0:9443".into()), ("KEYFOLD_PUBLIC_URL", String::new())])?;
        assert_eq!(
            fs::read_to_string(&path)?,
            "# note\nKEYFOLD_ADMIN_BIND=0.0.0.0:18443\nKEYFOLD_BIND=0.0.0.0:9443\nKEYFOLD_PUBLIC_URL=\n"
        );
        let saved = read_env_file(&path);
        assert_eq!(saved.get("KEYFOLD_BIND").map(String::as_str), Some("0.0.0.0:9443"));
        assert_eq!(saved.get("KEYFOLD_PUBLIC_URL").map(String::as_str), Some(""));
        assert!(read_env_file(&dir.join("missing")).is_empty());
        fs::remove_dir_all(dir)
    }

    #[test]
    fn trusted_proxies_are_explicit() {
        let routes = "Iface\tDestination\tGateway \tFlags\nlo\t0000007F\t00000000\t0001\neth0\t000012AC\t00000000\t0001\n\
                      eth0\t00000000\t010012AC\t0003\n";
        let ip = |s: &str| s.parse::<IpAddr>().ok();
        assert_eq!(parse_trusted_proxies("gateway", routes).first().copied(), ip("172.18.0.1"));
        assert_eq!(parse_trusted_proxies("10.0.0.2, fd00::1", "").len(), 2);
        for nothing in ["", "*", "0.0.0.0/0", "nas.local"] {
            assert!(parse_trusted_proxies(nothing, routes).is_empty(), "{nothing}");
        }
        assert!(parse_trusted_proxies("gateway", "Iface\n").is_empty());
    }
}
