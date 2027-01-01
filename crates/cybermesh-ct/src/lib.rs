//! Certificate Transparency monitoring for CyberMesh (`ct-shard-scan` tasks).
//!
//! * [`tile`]: static CT API data tiles (C2SP `static-ct-api`): `TileLeaf` parsing, RFC 6962
//!   leaf hashes and per-tile Merkle roots (equal to the log's level-1 hash tile entries).
//! * [`names`]: DNS names (SAN `dNSName` and subject CN) from certificates and
//!   precertificate TBSCertificates, using the `x509-parser` crate.
//! * [`rfc6962`]: classic RFC 6962 logs (`get-sth`, `get-entries`, audit paths) presented
//!   like static logs: checkpoints, tile entries and authentication.
//! * [`scan`]: deterministic brand-lookalike scanning of tiles with the CyberMesh engine.
//! * [`checkpoint`]: checkpoints (signed notes), verified against the log's pinned key
//!   (RFC 6962 ECDSA P-256 note signatures) and origin.
//! * [`proof`]: authenticates hash tiles against a verified checkpoint, so tile roots are
//!   trusted because the log signed them, not because they arrived over HTTPS.
//! * [`witness`]: C2SP `cosignature/v1` witness cosignatures on checkpoints, and portable
//!   proofs that a log showed a split view.
//! * `http` feature: [`http::HttpTileSource`], an HTTPS client restricted to a pinned
//!   monitoring prefix (no redirects, size caps, timeouts).
//! * `mock` feature: a synthetic static CT log with real X.509 certificates, and a loopback
//!   server, for tests and demonstrations.
//!
//! Workers never contact the domains found in certificates; they only download public log
//! tiles from logs listed in the pinned `ct-logs` evidence.

#![forbid(unsafe_code)]

pub mod checkpoint;
#[cfg(feature = "http")]
pub mod http;
#[cfg(feature = "mock")]
pub mod mock;
pub mod names;
pub mod proof;
pub mod rfc6962;
pub mod scan;
pub mod tile;
pub mod witness;

pub use checkpoint::{Checkpoint, LogKey, verify_checkpoint};
pub use proof::{Consistency, LogAuthenticator, authenticated_tile_root, authenticator};
pub use scan::{is_brand_signal, scan_entries, scan_tile, scan_tiles};
pub use tile::{Entry, EntryKind, parse_data_tile};

/// Maximum size of one downloaded data tile (a full tile is typically 0.5-2 MiB).
pub const MAX_TILE_BYTES: usize = 16 * 1024 * 1024;

/// Errors from CT processing.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CtError {
    #[error("malformed data: {0}")]
    Malformed(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("response too large")]
    TooLarge,
    #[error("http: {0}")]
    Http(String),
    #[error("analysis: {0}")]
    Analysis(String),
    /// The checkpoint is not validly signed by the pinned log key, or tiles do not match it.
    #[error("not authenticated by the log: {0}")]
    Unauthenticated(String),
}

/// Read access to a static CT log (tiles are immutable; the checkpoint is not).
pub trait TileSource: Send + Sync {
    /// The full data tile `n` (256 entries).
    fn data_tile(&self, n: u64) -> Result<Vec<u8>, CtError>;
    /// The hash tile `n` at `level` (C2SP `tlog-tiles`): full (`width = None`, 256 hashes)
    /// or partial. Level 0 holds leaf hashes; level `L` holds hashes of complete subtrees of
    /// `256^L` leaves.
    fn hash_tile(&self, level: u8, n: u64, width: Option<u8>) -> Result<Vec<u8>, CtError>;
    /// The current checkpoint text (unverified; see [`checkpoint::verify_checkpoint`]).
    fn checkpoint(&self) -> Result<String, CtError>;
    /// The parsed entries of full tile `n` (256), and the bytes downloaded for them. Static
    /// logs parse their data tile; classic logs ([`rfc6962`]) fetch the entries.
    fn entries(&self, n: u64) -> Result<(Vec<Entry>, usize), CtError> {
        let data = self.data_tile(n)?;
        Ok((parse_data_tile(&data, n)?, data.len()))
    }
    /// The data tile `n` while it has only `width` entries.
    fn partial_data_tile(&self, n: u64, width: u8) -> Result<Vec<u8>, CtError> {
        Err(CtError::NotFound(tile::partial_data_tile_path(n, width)))
    }
    /// The first `width` entries of tile `n`, which need not be full.
    fn first_entries(&self, n: u64, width: u8) -> Result<Vec<Entry>, CtError> {
        match self.partial_data_tile(n, width) {
            // A log may stop serving a partial tile once the full one exists.
            Err(CtError::NotFound(_)) => {
                let (mut full, _) = self.entries(n)?;
                full.truncate(usize::from(width));
                Ok(full)
            }
            data => tile::parse_entries(&data?, n, usize::from(width)),
        }
    }
    /// Drops what is kept of tile `n`, which did not pass its proof.
    fn forget(&self, _n: u64) {}
    /// The classic RFC 6962 API of this log, if it is one: tile roots and consistency are then
    /// proven with its audit paths ([`authenticator`]) instead of hash tiles.
    fn api(&self) -> Option<&dyn rfc6962::LogApi> {
        None
    }
}
