//! HTTPS access to a static CT monitoring prefix.
//!
//! The base URL comes only from pinned `ct-logs` evidence (validated: HTTPS, or HTTP to a
//! loopback host). Requests never follow redirects, have timeouts, and responses are capped
//! at [`MAX_TILE_BYTES`](crate::MAX_TILE_BYTES). Only fixed tile and checkpoint paths
//! derived from integers are requested.

use std::io::Read as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cybermesh_analysis::CtLogInfo;

use crate::tile::{data_tile_path, hash_tile_path, partial_data_tile_path};
use crate::{CtError, MAX_TILE_BYTES, TileSource};

static BYTES: AtomicU64 = AtomicU64::new(0);
static REQUESTS: AtomicU64 = AtomicU64::new(0);

/// Bytes received (after decompression) and requests made by every [`HttpTileSource`] in
/// this process, for resource reports. Requests that fail are counted too. Several nodes in
/// one process (as in tests) share these totals.
#[must_use]
pub fn transfer_totals() -> (u64, u64) {
    (
        BYTES.load(Ordering::Relaxed),
        REQUESTS.load(Ordering::Relaxed),
    )
}

/// The program's name in the `User-Agent` header of every request to a log.
const CLIENT: &str = "cybermesh-ct-monitor (+https://github.com/BAder82t/CyberMesh";

/// An e-mail address at which a log's operator can reach whoever runs this client. Some logs
/// limit clients that give none. It is sent to the logs in the `User-Agent` header.
///
/// Only a plain `local@domain` address of ASCII letters, digits and `._%+-` is accepted, so
/// it cannot end the header or add another one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact(String);

impl std::str::FromStr for Contact {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let label = |l: &str| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        let ok = s.len() <= 254
            && s.split_once('@').is_some_and(|(local, domain)| {
                (1..=64).contains(&local.len())
                    && local
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._%+-".contains(&b))
                    && domain.contains('.')
                    && domain.split('.').all(label)
            });
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err("not a plain e-mail address such as security@example.com".into())
        }
    }
}

/// Opens the log `log` pins, whichever API it serves.
pub fn open_log(log: &CtLogInfo, timeout: Duration) -> Result<Box<dyn TileSource>, CtError> {
    open_log_as(log, timeout, None)
}

/// [`open_log`], giving the log's operator `contact`.
pub fn open_log_as(
    log: &CtLogInfo,
    timeout: Duration,
    contact: Option<&Contact>,
) -> Result<Box<dyn TileSource>, CtError> {
    let http = HttpTileSource::with_contact(log, timeout, contact)?;
    Ok(match log.api {
        cybermesh_analysis::CtLogApi::Static => Box::new(http),
        cybermesh_analysis::CtLogApi::Rfc6962 => Box::new(crate::rfc6962::Rfc6962Source::new(
            Box::new(HttpLogApi { inner: http }),
            log,
        )?),
    })
}

/// Static CT client for one log.
#[derive(Debug, Clone)]
pub struct HttpTileSource {
    base: String,
    agent: ureq::Agent,
    has_contact: bool,
}

impl HttpTileSource {
    /// Creates a client for a validated, pinned log.
    pub fn new(log: &CtLogInfo, timeout: Duration) -> Result<Self, CtError> {
        Self::with_contact(log, timeout, None)
    }

    /// [`HttpTileSource::new`], giving the log's operator `contact`.
    pub fn with_contact(
        log: &CtLogInfo,
        timeout: Duration,
        contact: Option<&Contact>,
    ) -> Result<Self, CtError> {
        log.validate().map_err(CtError::Http)?;
        let user_agent = match contact {
            Some(Contact(address)) => format!("{CLIENT}; {address})"),
            None => format!("{CLIENT})"),
        };
        let agent = ureq::AgentBuilder::new()
            .timeout(timeout)
            .redirects(0)
            .user_agent(&user_agent)
            .max_idle_connections_per_host(crate::rfc6962::PARALLEL_TILES)
            .build();
        Ok(Self {
            base: log.monitoring_url.clone(),
            agent,
            has_contact: contact.is_some(),
        })
    }

    fn get(&self, path: &str, max: usize) -> Result<Vec<u8>, CtError> {
        let url = format!("{}{path}", self.base);
        REQUESTS.fetch_add(1, Ordering::Relaxed);
        let resp = match self.agent.get(&url).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(404, _)) => return Err(CtError::NotFound(path.to_owned())),
            Err(ureq::Error::Status(429, _)) => {
                return Err(CtError::Http(format!(
                    "status 429 for {path}: the log limits this client{}",
                    if self.has_contact {
                        ""
                    } else {
                        "; some logs do so for clients that give no contact address"
                    }
                )));
            }
            Err(e) => return Err(CtError::Http(e.to_string())),
        };
        // Redirects are disabled, so a 3xx arrives here: only 200 carries a tile.
        if resp.status() != 200 {
            return Err(CtError::Http(format!(
                "unexpected status {}",
                resp.status()
            )));
        }
        let mut body = Vec::new();
        resp.into_reader()
            .take(max as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|e| CtError::Http(e.to_string()))?;
        BYTES.fetch_add(body.len() as u64, Ordering::Relaxed);
        if body.len() > max {
            return Err(CtError::TooLarge);
        }
        Ok(body)
    }
}

/// Classic RFC 6962 client for one log: only the four read calls, on the pinned base URL.
/// Requests never follow redirects, have timeouts, and responses are capped at
/// [`MAX_RESPONSE_BYTES`](crate::rfc6962::MAX_RESPONSE_BYTES). Paths and queries are built
/// only from integers and base64 of hashes.
#[derive(Debug, Clone)]
pub struct HttpLogApi {
    inner: HttpTileSource,
}

impl HttpLogApi {
    /// Creates a client for a validated, pinned log whose `monitoring_url` is the log's API
    /// prefix (the part before `ct/v1/`).
    pub fn new(log: &CtLogInfo, timeout: Duration) -> Result<Self, CtError> {
        Ok(Self {
            inner: HttpTileSource::new(log, timeout)?,
        })
    }

    fn get(&self, path_and_query: &str) -> Result<Vec<u8>, CtError> {
        self.inner
            .get(path_and_query, crate::rfc6962::MAX_RESPONSE_BYTES)
    }
}

impl crate::rfc6962::LogApi for HttpLogApi {
    fn get_sth(&self) -> Result<crate::rfc6962::Sth, CtError> {
        crate::rfc6962::parse_sth(&self.get("ct/v1/get-sth")?)
    }

    fn get_entries(&self, start: u64, end: u64) -> Result<Vec<Vec<u8>>, CtError> {
        Ok(self.get_entries_sized(start, end)?.0)
    }

    fn get_entries_sized(&self, start: u64, end: u64) -> Result<(Vec<Vec<u8>>, usize), CtError> {
        let body = self.get(&format!("ct/v1/get-entries?start={start}&end={end}"))?;
        Ok((crate::rfc6962::parse_entries(&body)?, body.len()))
    }

    fn get_proof_by_hash(
        &self,
        leaf_hash: &[u8; 32],
        tree_size: u64,
    ) -> Result<(u64, Vec<[u8; 32]>), CtError> {
        use base64::Engine as _;
        // The standard alphabet contains `+`, `/` and `=`, which a query must escape.
        let h = base64::engine::general_purpose::STANDARD
            .encode(leaf_hash)
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");
        crate::rfc6962::parse_proof(&self.get(&format!(
            "ct/v1/get-proof-by-hash?hash={h}&tree_size={tree_size}"
        ))?)
    }

    fn get_sth_consistency(&self, first: u64, second: u64) -> Result<Vec<[u8; 32]>, CtError> {
        crate::rfc6962::parse_consistency(&self.get(&format!(
            "ct/v1/get-sth-consistency?first={first}&second={second}"
        ))?)
    }
}

impl TileSource for HttpTileSource {
    fn data_tile(&self, n: u64) -> Result<Vec<u8>, CtError> {
        self.get(&data_tile_path(n), MAX_TILE_BYTES)
    }

    fn partial_data_tile(&self, n: u64, width: u8) -> Result<Vec<u8>, CtError> {
        self.get(&partial_data_tile_path(n, width), MAX_TILE_BYTES)
    }

    fn hash_tile(&self, level: u8, n: u64, width: Option<u8>) -> Result<Vec<u8>, CtError> {
        self.get(&hash_tile_path(level, n, width), 8192)
    }

    fn checkpoint(&self) -> Result<String, CtError> {
        let b = self.get("checkpoint", 64 * 1024)?;
        String::from_utf8(b).map_err(|_| CtError::Malformed("checkpoint is not UTF-8".into()))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::TcpListener;

    use super::*;
    use crate::mock::{MockLog, demo_entries};

    /// Answers one request with `status` and returns the request's header lines.
    fn one_request(
        status: &'static str,
        classic: bool,
        contact: Option<&Contact>,
    ) -> (Vec<String>, String) {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", server.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let (mut conn, _) = server.accept().unwrap();
            let lines: Vec<String> = BufReader::new(conn.try_clone().unwrap())
                .lines()
                .map(Result::unwrap)
                .take_while(|l| !l.is_empty())
                .collect();
            write!(
                conn,
                "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            lines
        });
        let mut info = MockLog::build("ct.example/test", &demo_entries(1))
            .unwrap()
            .log_info("mock", &url);
        if classic {
            info.api = cybermesh_analysis::CtLogApi::Rfc6962;
        }
        let src = open_log_as(&info, Duration::from_secs(5), contact).unwrap();
        let out = src.checkpoint().unwrap_or_else(|e| e.to_string());
        (handle.join().unwrap(), out)
    }

    fn user_agents(lines: &[String]) -> Vec<&str> {
        lines
            .iter()
            .filter_map(|l| l.split_once(": "))
            .filter(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map(|(_, v)| v)
            .collect()
    }

    #[test]
    fn a_contact_address_is_sent_to_the_log_only_if_given() {
        let c: Contact = "ct+alerts@security.example.com".parse().unwrap();
        for classic in [false, true] {
            let (with, _) = one_request("200 OK", classic, Some(&c));
            assert_eq!(
                user_agents(&with),
                [
                    "cybermesh-ct-monitor (+https://github.com/BAder82t/CyberMesh; \
                  ct+alerts@security.example.com)"
                ]
            );
            let (without, _) = one_request("200 OK", classic, None);
            assert_eq!(
                user_agents(&without),
                ["cybermesh-ct-monitor (+https://github.com/BAder82t/CyberMesh)"]
            );
            assert!(!without.iter().any(|l| l.contains('@')), "{without:?}");
        }
    }

    #[test]
    fn a_refusal_for_too_many_requests_says_so() {
        let (_, e) = one_request("429 Too Many Requests", false, None);
        assert!(e.contains("429") && e.contains("no contact address"), "{e}");
        let c: Contact = "ops@example.com".parse().unwrap();
        let (_, e) = one_request("429 Too Many Requests", false, Some(&c));
        assert!(e.contains("429") && !e.contains("contact"), "{e}");
        assert!(
            !e.contains("ops@"),
            "the address must not reach the events: {e}"
        );
    }

    #[test]
    fn only_plain_addresses_are_contacts() {
        for ok in [
            "a@b.co",
            "first.last+ct@mail.example.co.uk",
            "x_1%y@a-b.org",
        ] {
            assert!(ok.parse::<Contact>().is_ok(), "{ok}");
        }
        let long = format!("{}@example.com", "a".repeat(65));
        for bad in [
            "",
            "example.com",
            "@example.com",
            "a@",
            "a@localhost",
            "a@b@example.com",
            "a@example..com",
            "a@-example.com",
            "a b@example.com",
            "a@example.com\r\nX-Other: 1",
            "a@example.com\n",
            "a@example.com)",
            "Ops <ops@example.com>",
            "\u{f6}ps@example.com",
            long.as_str(),
        ] {
            assert!(bad.parse::<Contact>().is_err(), "{bad:?}");
        }
    }
}
