//! HTTPS downloads for software updates. Follows redirects, goes through the system proxy and
//! never falls back to plain HTTP.

use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use url::Url;

const MAX_REDIRECTS: usize = 5;
const MAX_HEAD_BYTES: u64 = 32 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Streams the body of `url` into `out` and reports the bytes written so far. Fails once the body
/// turns out to be longer than `limit`.
pub(crate) fn get(
    url: &str, limit: u64, out: &mut dyn Write, on_progress: &mut dyn FnMut(u64),
) -> io::Result<()> {
    let mut url = Url::parse(url).map_err(invalid)?;
    for _ in 0..=MAX_REDIRECTS {
        let mut stream = open(&url)?;
        let target = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        let host = authority(&url).ok_or_else(|| invalid("missing host"))?;
        write!(stream, "GET {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Keyfold\r\nAccept: */*\r\nConnection: close\r\n\r\n")?;
        stream.flush()?;
        let mut reader = BufReader::new(stream);
        let head = Head::read(&mut reader)?;
        match head.status {
            200 => return head.copy_body(reader, limit, out, on_progress),
            301 | 302 | 303 | 307 | 308 => {
                let location = head.get("location").ok_or_else(|| invalid("redirect without a location"))?;
                url = url.join(location).map_err(invalid)?;
            }
            status => return Err(io::Error::other(format!("HTTP {status}"))),
        }
    }
    Err(io::Error::other("too many redirects"))
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, error)
}

/// `host`, or `host:port` when the port is not the default.
fn authority(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    Some(url.port().map_or_else(|| host.to_owned(), |port| format!("{host}:{port}")))
}

fn open(url: &Url) -> io::Result<StreamOwned<ClientConnection, TcpStream>> {
    let host = url.host_str().filter(|_| url.scheme() == "https").ok_or_else(|| invalid("not an HTTPS address"))?;
    let address = format!("{host}:{}", url.port().unwrap_or(443));
    let tcp = match system_proxy() {
        Some(proxy) => {
            let mut tcp = connect(&proxy)?;
            write!(tcp, "CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n")?;
            // Unbuffered, so that nothing after the answer is lost.
            let answer = Head::read(&mut BufReader::with_capacity(1, &tcp))?;
            if answer.status != 200 {
                return Err(io::Error::other(format!("proxy answered {}", answer.status)));
            }
            tcp
        }
        None => connect(&address)?,
    };
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    let name = ServerName::try_from(host.to_owned()).map_err(invalid)?;
    let tls = ClientConnection::new(Arc::new(config), name).map_err(invalid)?;
    Ok(StreamOwned::new(tls, tcp))
}

fn connect(address: &str) -> io::Result<TcpStream> {
    let mut failure = io::Error::new(ErrorKind::NotFound, "no address");
    for candidate in address.to_socket_addrs()? {
        match TcpStream::connect_timeout(&candidate, CONNECT_TIMEOUT) {
            Ok(tcp) => {
                tcp.set_read_timeout(Some(STALL_TIMEOUT))?;
                tcp.set_write_timeout(Some(STALL_TIMEOUT))?;
                return Ok(tcp);
            }
            Err(error) => failure = error,
        }
    }
    Err(failure)
}

/// The proxy that the user's browser would use, as `host:port`.
fn system_proxy() -> Option<String> {
    #[cfg(windows)]
    {
        let settings = windows_registry::CURRENT_USER
            .open(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings").ok()?;
        if settings.get_u32("ProxyEnable").ok()? == 0 {
            return None;
        }
        https_proxy(&settings.get_string("ProxyServer").ok()?)
    }
    #[cfg(not(windows))]
    {
        https_proxy(&std::env::var("HTTPS_PROXY").ok()?)
    }
}

/// Windows stores one proxy for everything (`host:port`) or one per scheme
/// (`http=host:port;https=host:port`). A SOCKS-only setting is not supported.
fn https_proxy(setting: &str) -> Option<String> {
    let entry = if setting.contains('=') {
        setting.split(';').find_map(|entry| entry.trim().strip_prefix("https="))?
    } else {
        setting
    };
    let address = entry.trim();
    let address = address.strip_prefix("http://").unwrap_or(address).trim_end_matches('/');
    if address.is_empty() || address.contains("://") {
        return None;
    }
    let has_port = address.rsplit_once(':').is_some_and(|(_, port)| port.parse::<u16>().is_ok());
    Some(if has_port { address.to_owned() } else { format!("{address}:80") })
}

struct Head {
    status: u16,
    headers: Vec<(String, String)>,
}

impl Head {
    fn read(reader: &mut impl BufRead) -> io::Result<Self> {
        let mut lines = reader.take(MAX_HEAD_BYTES);
        let status = read_line(&mut lines)?;
        let status = status.strip_prefix("HTTP/1.")
            .and_then(|rest| rest.split(' ').nth(1)?.parse().ok())
            .ok_or_else(|| invalid("not an HTTP answer"))?;
        let mut headers = Vec::new();
        loop {
            let line = read_line(&mut lines)?;
            if line.is_empty() {
                return Ok(Self { status, headers });
            }
            let (name, value) = line.split_once(':').ok_or_else(|| invalid("malformed header"))?;
            headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
        }
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
    }

    fn copy_body(
        &self, reader: impl BufRead, limit: u64, out: &mut dyn Write, on_progress: &mut dyn FnMut(u64),
    ) -> io::Result<()> {
        if self.get("transfer-encoding").is_some_and(|value| value.eq_ignore_ascii_case("chunked")) {
            return copy(&mut Chunked { reader, left: 0, ended: false }, None, limit, out, on_progress);
        }
        let expected = self.get("content-length").map(str::parse).transpose().map_err(invalid)?;
        copy(&mut reader.take(expected.unwrap_or(u64::MAX)), expected, limit, out, on_progress)
    }
}

/// One line without its ending. A connection that closes early must not look like an empty line.
fn read_line(reader: &mut impl BufRead) -> io::Result<String> {
    let mut line = String::new();
    reader.read_line(&mut line)?;
    match line.strip_suffix('\n') {
        Some(text) => Ok(text.trim_end_matches('\r').to_owned()),
        None => Err(ErrorKind::UnexpectedEof.into()),
    }
}

fn copy(
    body: &mut dyn Read, expected: Option<u64>, limit: u64, out: &mut dyn Write, on_progress: &mut dyn FnMut(u64),
) -> io::Result<()> {
    if expected.is_some_and(|length| length > limit) {
        return Err(invalid("the answer is too large"));
    }
    let mut buffer = vec![0u8; 64 * 1024];
    let mut written = 0u64;
    loop {
        let read = match body.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        written += read as u64;
        if written > limit {
            return Err(invalid("the answer is too large"));
        }
        out.write_all(buffer.get(..read).unwrap_or_default())?;
        on_progress(written);
    }
    if expected.is_some_and(|length| length != written) {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    out.flush()
}

struct Chunked<R> {
    reader: R,
    left: u64,
    ended: bool,
}

impl<R: BufRead> Read for Chunked<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.ended || buffer.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            let line = read_line(&mut (&mut self.reader).take(MAX_HEAD_BYTES))?;
            let size = line.split(';').next().unwrap_or_default().trim();
            self.left = u64::from_str_radix(size, 16).map_err(invalid)?;
            if self.left == 0 {
                self.ended = true;
                return Ok(0);
            }
        }
        let read = (&mut self.reader).take(self.left).read(buffer)?;
        if read == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        self.left -= read as u64;
        if self.left == 0 && !read_line(&mut (&mut self.reader).take(2))?.is_empty() {
            return Err(invalid("malformed chunk"));
        }
        Ok(read)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn body_of(answer: &str, limit: u64) -> io::Result<String> {
        let mut reader = answer.as_bytes();
        let head = Head::read(&mut reader)?;
        let mut out = Vec::new();
        head.copy_body(reader, limit, &mut out, &mut |_| {})?;
        String::from_utf8(out).map_err(invalid)
    }

    #[test]
    fn bodies_arrive_complete_or_not_at_all() {
        let fixed = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n2;a=b\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n";
        let until_close = "HTTP/1.1 200 OK\r\n\r\nhello";
        for answer in [fixed, chunked, until_close] {
            assert_eq!(body_of(answer, 5).unwrap(), "hello", "{answer}");
            assert!(body_of(answer, 4).is_err(), "{answer}");
        }
        for cut in 1..5 {
            assert!(body_of(&fixed[..fixed.len() - cut], 5).is_err());
        }
        for cut in 3..30 {
            assert!(body_of(&chunked[..chunked.len() - cut], 5).is_err(), "{cut}");
        }
        assert!(body_of("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhello\r\n0\r\n\r\n", 9).is_err());
        assert!(body_of("HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nhello", 9).is_err());
    }

    #[test]
    fn progress_counts_every_byte() {
        let mut seen = Vec::new();
        let body = vec![1u8; 200_000];
        let mut out = Vec::new();
        copy(&mut body.as_slice(), Some(200_000), 200_000, &mut out, &mut |total| seen.push(total)).unwrap();
        assert_eq!((out.len(), seen.last()), (200_000, Some(&200_000)));
        assert!(seen.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn heads_are_bounded_and_complete() {
        let head = |text: &str| Head::read(&mut text.as_bytes());
        let answer = head("HTTP/1.1 302 Found\r\nLocation: https://example.test/a\r\n\r\n").unwrap();
        assert_eq!((answer.status, answer.get("location")), (302, Some("https://example.test/a")));
        for bad in [
            "", "HTTP/1.1 200 OK\r\n", "HTTP/1.1 200 OK\r\nA: b\r\n", "HTTP/2 200\r\n\r\n", "nonsense\r\n\r\n",
            "HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
        ] {
            assert!(head(bad).is_err(), "{bad:?}");
        }
        assert!(head(&format!("HTTP/1.1 200 OK\r\nA: {}\r\n\r\n", "x".repeat(40_000))).is_err());
    }

    #[test]
    fn only_https_addresses_are_opened() {
        for url in ["http://127.0.0.1:9/x", "file:///etc/hosts", "ftp://example.test/x", "nonsense"] {
            assert_eq!(get(url, 1, &mut Vec::new(), &mut |_| {}).unwrap_err().kind(), ErrorKind::InvalidData, "{url}");
        }
    }

    #[test]
    fn the_proxy_for_https_is_picked_from_the_windows_setting() {
        for (setting, proxy) in [
            ("127.0.0.1:7890", Some("127.0.0.1:7890")),
            ("http://127.0.0.1:7890/", Some("127.0.0.1:7890")),
            ("proxy.example", Some("proxy.example:80")),
            ("http=10.0.0.1:80;https=10.0.0.2:8443;socks=10.0.0.3:1080", Some("10.0.0.2:8443")),
            ("socks=127.0.0.1:1080", None),
            ("socks5://127.0.0.1:1080", None),
            ("", None),
        ] {
            assert_eq!(https_proxy(setting).as_deref(), proxy, "{setting}");
        }
    }

    /// Needs the network: `cargo test -- --ignored live`.
    #[test]
    #[ignore = "needs the network"]
    fn live_download_follows_the_github_redirect() {
        let mut out = Vec::new();
        get(
            "https://github.com/1password-byebye/keyfold/releases/download/v0.1.0-beta.2/SHA256SUMS.txt",
            4096, &mut out, &mut |_| {},
        ).unwrap();
        assert_eq!(out.len(), 506);
    }
}
