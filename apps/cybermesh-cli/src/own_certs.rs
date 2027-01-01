//! The signed list of an organisation's own certificates, and the check against it.
//!
//! Certificate Transparency shows every publicly trusted certificate for the watched domains
//! that reaches a followed log, but not whether the organisation asked for it. With
//! `brand-watch --own-certs` the organisation says so itself: it signs the public key and the
//! names of each of its certificates, with k of n keys. A logged certificate for a watched
//! domain whose key is not signed for its names within [`GRACE_MS`] is reported as
//! `UNAUTHORISED`. To avoid that report for a key of their own, someone has to forge a signature
//! or hold k of the list keys.
//!
//! The list is a DSSE envelope over canonical JSON, like a trust manifest, with a payload type
//! of its own. An older list, or a second list with the same sequence, is refused. Without a
//! valid list nothing counts as signed for, so a list that expires leads to reports, not to
//! silence.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context as _, Result, bail};
use clap::{Args, Subcommand};
use cybermesh_analysis::features::host_parts;
use cybermesh_analysis::normalize_domain;
use cybermesh_crypto::{Digest, Envelope, PublicKey, SecretKey, canonical};
use cybermesh_ct::names::{CertSummary, pem_certificate_summary, pem_request_summary};
use cybermesh_protocol::GovernanceRoot;
use serde::{Deserialize, Serialize};

use crate::brand_watch::{Alert, AlertKind, Ctx, fmt_utc, printable};
use crate::caa;
use crate::util::{self, read, read_json, write, write_json};

/// Separates these signatures from every other message signed with the same kind of key.
const PAYLOAD_TYPE: &str = "application/vnd.cybermesh.own-certificates+json;v=1";
const VERSION: u16 = 1;
/// A certificate is logged before the organisation has it, so by default the list may follow
/// this much later (milliseconds).
#[cfg(test)]
pub const GRACE_MS: u64 = 15 * 60 * 1000;
/// Largest signed list read.
const MAX_LIST_BYTES: usize = 16 << 20;
/// Clock difference allowed between the signer and this machine (seconds).
const SKEW_SECS: u64 = 300;
/// A list that expires sooner than this is announced (seconds).
const EXPIRES_SOON_SECS: u64 = 7 * 86_400;
/// `own-certs add` drops certificates that expired longer ago than this (seconds).
const DROP_AFTER_SECS: i64 = 30 * 86_400;
/// No publicly trusted certificate may be valid for longer. Stands in for the expiry of one
/// that is not issued yet.
const MAX_LIFETIME_SECS: i64 = 398 * 86_400;

/// One public key and the names the organisation uses it for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedKey {
    /// SHA-256 of the certificate's DER `SubjectPublicKeyInfo`.
    pub public_key_sha256: Digest,
    /// Lower case; a wildcard is written `*.example.com` and covers only that same wildcard.
    pub names: BTreeSet<String>,
    /// When the certificate expires (seconds since the epoch). Only for tidying the list.
    pub not_after: i64,
}

/// The payload of the signed list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnCertificates {
    pub v: u16,
    /// Equals the `network_id` of the root that signs it.
    pub list_id: String,
    pub sequence: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub certificates: Vec<SignedKey>,
    /// The only CAA values that the DNS of these names may have, as `caa::canonical` writes
    /// them. Empty: the DNS is not checked.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub caa: BTreeSet<String>,
}

/// A list whose signatures were verified, by public key.
#[derive(Debug, Clone)]
struct Verified {
    sequence: u64,
    /// Of the signed payload.
    digest: Digest,
    issued_at: u64,
    expires_at: u64,
    names_by_key: BTreeMap<Digest, BTreeSet<String>>,
}

/// Whether a terminal shows `s` as it is.
fn is_plain(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic())
}

impl OwnCertificates {
    /// Checks the signatures, the version and the list's id, but neither time nor sequence.
    fn open(env: &Envelope, root: &GovernanceRoot) -> Result<(Self, Digest)> {
        let payload = root.verify_envelope(env, PAYLOAD_TYPE)?;
        let l: Self = canonical::from_slice(&payload)?;
        if l.v != VERSION {
            bail!("unsupported version {}", l.v);
        }
        if l.list_id != root.network_id {
            bail!(
                "the list is for {:?}, the root for {:?}",
                l.list_id,
                root.network_id
            );
        }
        // They are shown to people who decide whether to sign.
        if !l
            .certificates
            .iter()
            .flat_map(|c| &c.names)
            .chain([&l.list_id])
            .all(|n| is_plain(n))
        {
            bail!("the list has names with spaces or characters that are not ASCII");
        }
        if !l
            .caa
            .iter()
            .all(|v| caa::canonical(v).is_ok_and(|c| c == *v))
        {
            bail!("the list has a CAA value that cannot be read");
        }
        Ok((l, Digest::of(&payload)))
    }

    fn verify(env: &Envelope, root: &GovernanceRoot, now: u64) -> Result<Verified> {
        let (l, digest) = Self::open(env, root)?;
        if l.sequence < root.min_sequence {
            bail!(
                "sequence {} is below the root's minimum {}",
                l.sequence,
                root.min_sequence
            );
        }
        if l.issued_at > now.saturating_add(SKEW_SECS) {
            bail!("issued in the future");
        }
        if l.expires_at <= now {
            bail!("expired at {}", fmt_utc(l.expires_at.saturating_mul(1000)));
        }
        let mut names_by_key: BTreeMap<Digest, BTreeSet<String>> = BTreeMap::new();
        for c in l.certificates {
            names_by_key
                .entry(c.public_key_sha256)
                .or_default()
                .extend(c.names);
        }
        Ok(Verified {
            sequence: l.sequence,
            digest,
            issued_at: l.issued_at,
            expires_at: l.expires_at,
            names_by_key,
        })
    }
}

/// A certificate's public key and its names under the watched domains, as alerts carry them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnKey {
    pub public_key_sha256: Digest,
    pub names: BTreeSet<String>,
}

/// A name as the list writes it.
fn pattern((name, wildcard): &(String, bool)) -> String {
    if *wildcard {
        format!("*.{name}")
    } else {
        name.clone()
    }
}

/// Whether a name as written in a certificate is one of the `owned` domains or under one.
pub fn is_under(owned: &BTreeSet<String>, name: &str) -> bool {
    owned.iter().any(|d| {
        name.strip_suffix(d.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    })
}

/// The `owned` domains that the bytes of a certificate contain.
pub fn mentioned<'a>(der: &[u8], owned: &'a BTreeSet<String>) -> Vec<&'a String> {
    let has = |d: &&String| {
        der.windows(d.len())
            .any(|w| w.eq_ignore_ascii_case(d.as_bytes()))
    };
    owned.iter().filter(has).collect()
}

impl OwnKey {
    /// The certificate's names under `owned`, or `None` if it has none. The names are compared
    /// as written, so one that is not a valid host name is not passed over. If some names
    /// cannot be read, an `owned` domain anywhere in the certificate counts, under a name that
    /// no list signs for.
    pub fn of(s: &CertSummary, der: &[u8], owned: &BTreeSet<String>) -> Option<Self> {
        let mut names: BTreeSet<String> = s
            .names
            .iter()
            .filter(|n| is_under(owned, &n.0))
            .map(pattern)
            .collect();
        if s.names_unreadable {
            names.extend(
                mentioned(der, owned)
                    .iter()
                    .map(|d| format!("(unreadable).{d}")),
            );
        }
        (!names.is_empty()).then_some(Self {
            public_key_sha256: Digest(s.public_key_sha256),
            names,
        })
    }
}

/// The highest list accepted so far. A root for a list with another id starts afresh.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Floor {
    list_id: String,
    sequence: u64,
    digest: Digest,
}

/// A certificate that no list has signed for yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    first_seen_ms: u64,
    alert: Alert,
}

/// `own-certs-state.json`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardState {
    accepted: Option<Floor>,
    /// By [`unauthorised_key`].
    pending: BTreeMap<String, Pending>,
}

struct Inner {
    list: Option<Verified>,
    /// What the last reading gave: the accepted file, which is not verified again until it
    /// changes, or why it was refused, which is not repeated.
    last_read: Option<Result<Digest, String>>,
    expiry_announced: Option<Digest>,
    state: GuardState,
}

/// Holds back own certificates until the list signs for them or the grace period is over.
pub struct Guard {
    list_path: PathBuf,
    state_path: PathBuf,
    root: GovernanceRoot,
    wait_ms: u64,
    inner: Mutex<Inner>,
}

/// How a certificate that was reported as unauthorised is remembered. It includes the key: a
/// second certificate with the same issuer and serial but another key is another certificate.
pub(crate) fn unauthorised_key(a: &Alert) -> Option<String> {
    let k = a.own_key.as_ref()?;
    Some(format!(
        "unauthorised:{}:{}",
        a.cert_key,
        k.public_key_sha256.hex()
    ))
}

impl Guard {
    /// Reads the root, which has to be usable, and this run's state. The list is read by
    /// [`Self::tick`]: one that is missing or refused does not stop the watch.
    pub fn open(list: &Path, root: &Path, out: &Path, wait_ms: u64) -> Result<Self> {
        let r: GovernanceRoot = read_json(root)?;
        if r.threshold == 0 || usize::from(r.threshold) > r.keys.len() {
            bail!("{}: threshold out of range", root.display());
        }
        let state_path = out.join("own-certs-state.json");
        let state = if state_path.exists() {
            read_json(&state_path)?
        } else {
            GuardState::default()
        };
        Ok(Self {
            list_path: list.to_owned(),
            state_path,
            root: r,
            wait_ms,
            inner: Mutex::new(Inner {
                list: None,
                last_read: None,
                expiry_announced: None,
                state,
            }),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>> {
        self.inner
            .lock()
            .map_err(|_| anyhow::anyhow!("own certificates poisoned"))
    }

    /// How many certificates wait for a signature.
    pub fn waiting(&self) -> usize {
        self.lock().map_or(0, |g| g.state.pending.len())
    }

    /// Why the list does not sign for this certificate, or `None` if it does.
    fn objection(list: Option<&Verified>, k: &OwnKey, now: u64) -> Option<String> {
        let Some(l) = list.filter(|l| l.expires_at > now) else {
            return Some("there is no valid signed list".into());
        };
        let Some(signed) = l.names_by_key.get(&k.public_key_sha256) else {
            return Some("its public key is not in the signed list".into());
        };
        let extra: Vec<&str> = k.names.difference(signed).map(String::as_str).collect();
        (!extra.is_empty()).then(|| format!("its public key is not signed for {}", extra.join(" ")))
    }

    /// Notes a logged certificate with names under a watched domain. If the list does not sign
    /// for it, it is on disk when this returns, so the scan may move past it.
    pub fn note(&self, ctx: &Ctx, alert: &Alert, now_ms: u64) -> Result<()> {
        let (Some(own), Some(key)) = (&alert.own_key, unauthorised_key(alert)) else {
            return Ok(());
        };
        let mut g = self.lock()?;
        if Self::objection(g.list.as_ref(), own, now_ms / 1000).is_none()
            || g.state.pending.contains_key(&key)
            || ctx.was_reported(&key)?
        {
            return Ok(());
        }
        g.state.pending.insert(
            key,
            Pending {
                first_seen_ms: now_ms,
                alert: alert.clone(),
            },
        );
        write_json(&self.state_path, &g.state)
    }

    /// Reads the list again if it changed, then reports what was not signed for in time.
    pub fn tick(&self, ctx: &Ctx, now_ms: u64) -> Result<()> {
        let mut g = self.lock()?;
        self.reload(&mut g, ctx, now_ms / 1000)?;
        let inner = &mut *g;
        for p in inner.state.pending.values_mut() {
            // The clock was ahead and has been set back.
            p.first_seen_ms = p.first_seen_ms.min(now_ms);
        }
        let mut done = Vec::new();
        for (key, p) in &inner.state.pending {
            let Some(own) = &p.alert.own_key else {
                continue;
            };
            match Self::objection(inner.list.as_ref(), own, now_ms / 1000) {
                None => done.push(key.clone()),
                Some(why) if now_ms.saturating_sub(p.first_seen_ms) >= self.wait_ms => {
                    // On disk before the certificate stops being pending: a crash in between
                    // does not lose it, and the seen key keeps it from being repeated.
                    ctx.report(&unauthorised(&p.alert, own, &why, now_ms))?;
                    done.push(key.clone());
                }
                Some(_) => {}
            }
        }
        if !done.is_empty() {
            inner.state.pending.retain(|k, _| !done.contains(k));
            write_json(&self.state_path, &inner.state)?;
        }
        Ok(())
    }

    fn reload(&self, g: &mut Inner, ctx: &Ctx, now: u64) -> Result<()> {
        let new = read(&self.list_path).and_then(|b| {
            let id = Digest::of(&b);
            if g.last_read == Some(Ok(id)) {
                return Ok(None);
            }
            self.accept(g, &b, now).map(|v| Some((id, v)))
        });
        match new {
            Ok(None) => {}
            Ok(Some((id, v))) => {
                let floor = Floor {
                    list_id: self.root.network_id.clone(),
                    sequence: v.sequence,
                    digest: v.digest,
                };
                if g.state.accepted.as_ref() != Some(&floor) {
                    // On disk before the list is used: no restart goes back to an older one.
                    g.state.accepted = Some(floor);
                    write_json(&self.state_path, &g.state)?;
                }
                ctx.event(
                    "own-certs",
                    "own_list_accepted",
                    format!(
                        "sequence {}, {} public keys",
                        v.sequence,
                        v.names_by_key.len()
                    ),
                )?;
                g.list = Some(v);
                g.last_read = Some(Ok(id));
            }
            // The list accepted before stays in use until it expires.
            Err(e) => {
                let why = Err(format!("{e:#}"));
                if g.last_read.as_ref() != Some(&why) {
                    ctx.event("own-certs", "own_list_refused", format!("{e:#}"))?;
                    g.last_read = Some(why);
                }
            }
        }
        if let Some(l) = &g.list
            && l.expires_at
                <= now.saturating_add(
                    EXPIRES_SOON_SECS.min(l.expires_at.saturating_sub(l.issued_at) / 3),
                )
            && g.expiry_announced != Some(l.digest)
        {
            g.expiry_announced = Some(l.digest);
            ctx.event(
                "own-certs",
                "own_list_expires",
                format!(
                    "the signed list expires at {}; after that every certificate for the watched \
                     domains is reported as unauthorised",
                    fmt_utc(l.expires_at.saturating_mul(1000))
                ),
            )?;
        }
        Ok(())
    }

    fn accept(&self, g: &Inner, bytes: &[u8], now: u64) -> Result<Verified> {
        let env = Envelope::parse(bytes, MAX_LIST_BYTES)?;
        let v = OwnCertificates::verify(&env, &self.root, now)?;
        if let Some(f) = &g.state.accepted
            && f.list_id == self.root.network_id
        {
            if v.sequence < f.sequence {
                bail!(
                    "sequence {} is older than the accepted {}",
                    v.sequence,
                    f.sequence
                );
            }
            if v.sequence == f.sequence && v.digest != f.digest {
                bail!(
                    "sequence {} was already accepted with other content",
                    v.sequence
                );
            }
        }
        Ok(v)
    }
}

/// The report for a certificate that was not signed for.
fn unauthorised(a: &Alert, own: &OwnKey, why: &str, now_ms: u64) -> Alert {
    let names: Vec<&str> = own.names.iter().map(String::as_str).collect();
    Alert {
        kind: AlertKind::Unauthorised,
        text: printable(&format!(
            "{} UNAUTHORISED {} (issuer {}, in {}): {why}; public key {}",
            fmt_utc(a.logged_ms),
            names.join(" "),
            crate::brand_watch::issuer_short(&a.issuer),
            a.log,
            own.public_key_sha256,
        )),
        // The digest picks alerts by this time: it has to be that of the report.
        seen_ms: now_ms,
        // The lookalikes of the same certificate have an alert of their own.
        lookalike_names: Vec::new(),
        risk_score_bp: 0,
        codes: Vec::new(),
        ..a.clone()
    }
}

#[derive(Args, Debug, Clone)]
pub struct AddArgs {
    /// The signed list. Created if it does not exist.
    #[arg(long)]
    list: PathBuf,
    #[arg(long)]
    root: PathBuf,
    /// A certificate in PEM form; of a chain, the first one counts. Repeat for several.
    #[arg(long = "cert")]
    certs: Vec<PathBuf>,
    /// A certificate request in PEM form, to sign for its key before the certificate exists.
    /// Repeat for several.
    #[arg(long = "csr")]
    requests: Vec<PathBuf>,
    /// Public keys (SHA-256, as an alert shows them) to take off the list.
    #[arg(long = "remove")]
    remove: Vec<String>,
    /// A CAA value that the DNS may have, for example
    /// `letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/12345`.
    /// Repeat for several. They replace those in the list. `own-certs check-dns` compares them
    /// with the DNS.
    #[arg(long = "caa")]
    caa: Vec<String>,
    /// Take all CAA values off the list.
    #[arg(long, conflicts_with = "caa")]
    no_caa: bool,
    /// A key file of the root. Repeat for several.
    #[arg(long = "key", required = true)]
    keys: Vec<PathBuf>,
    #[arg(long, default_value_t = 90)]
    valid_days: u32,
    /// Write the new list here instead of over `--list`. Needed if more keys have to sign.
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum OwnCertsCmd {
    /// Create the root file that names the keys which sign the list. `brand-watch` needs it;
    /// keep it where those who hold the keys cannot change it unnoticed.
    Init {
        /// A name for the list, for example the main domain.
        #[arg(long)]
        id: String,
        /// How many of the keys have to sign.
        #[arg(long, default_value_t = 1)]
        threshold: u8,
        /// Hex public key: `public_key`, not `key_id`, in `cybermesh key-info`. Repeat for
        /// several.
        #[arg(long = "public-key", required = true)]
        public_keys: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign for certificates: adds their public keys and names, and gives the list a new
    /// sequence and expiry. Without `--cert` or `--csr` it only renews the list.
    Add(AddArgs),
    /// Add a signature to a list that needs more. Prints what is being signed.
    CoSign {
        #[arg(long)]
        list: PathBuf,
        #[arg(long)]
        root: PathBuf,
        /// The list in use, to see what the new one changes.
        #[arg(long)]
        current: Option<PathBuf>,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Check that the DNS allows only the certificate authorities that the list signs for
    /// (CAA records). Exits with 1 if not.
    CheckDns {
        #[arg(long)]
        list: PathBuf,
        #[arg(long)]
        root: PathBuf,
        /// Also check this name. The names in the list and their domains are always checked.
        #[arg(long = "domain")]
        domains: Vec<String>,
        /// The DNS resolver to ask, by default the system's. Its answers are validated here.
        /// Repeat for several.
        #[arg(long = "resolver", value_name = "IP")]
        resolvers: Vec<IpAddr>,
        /// Also fail for names whose records are not signed with DNSSEC.
        #[arg(long)]
        require_dnssec: bool,
    },
    /// Verify a signed list and print it.
    Show {
        #[arg(long)]
        list: PathBuf,
        #[arg(long)]
        root: PathBuf,
    },
}

fn print_list(l: &OwnCertificates) {
    println!(
        "list {} sequence {}, expires {}",
        l.list_id,
        l.sequence,
        fmt_utc(l.expires_at.saturating_mul(1000))
    );
    for c in &l.certificates {
        let names: Vec<&str> = c.names.iter().map(String::as_str).collect();
        println!("{} {}", c.public_key_sha256, names.join(" "));
    }
    for v in &l.caa {
        println!("CAA {v}");
    }
}

pub fn run(c: OwnCertsCmd) -> Result<()> {
    match c {
        OwnCertsCmd::Init {
            id,
            threshold,
            public_keys,
            out,
        } => {
            if out.exists() {
                bail!("{} exists already", out.display());
            }
            if !is_plain(&id) {
                bail!("--id must be ASCII without spaces");
            }
            let keys = public_keys
                .iter()
                .map(|k| PublicKey::from_hex(k))
                .collect::<Result<BTreeSet<_>, _>>()?;
            if threshold == 0 || usize::from(threshold) > keys.len() {
                bail!("threshold must be between 1 and the number of different keys");
            }
            write_json(
                &out,
                &GovernanceRoot {
                    network_id: id,
                    threshold,
                    keys: keys.into_iter().collect(),
                    min_sequence: 0,
                },
            )
        }
        OwnCertsCmd::Add(a) => add(&a),
        OwnCertsCmd::CoSign {
            list,
            root,
            current,
            key,
            out,
        } => co_sign(&list, &root, current.as_deref(), &key, &out),
        OwnCertsCmd::CheckDns {
            list,
            root,
            domains,
            resolvers,
            require_dnssec,
        } => check_dns(&list, &root, &domains, &resolvers, require_dnssec),
        OwnCertsCmd::Show { list, root } => {
            let root: GovernanceRoot = read_json(&root)?;
            let env = Envelope::parse(&read(&list)?, MAX_LIST_BYTES)?;
            OwnCertificates::verify(&env, &root, util::now())?;
            print_list(&OwnCertificates::open(&env, &root)?.0);
            Ok(())
        }
    }
}

/// The newest complete list that a signing key has signed or built on, in a file beside it.
/// Without it, an old list put in the place of the new one would bring back a removed key.
fn floor_path(key: &Path) -> PathBuf {
    let mut p = key.as_os_str().to_owned();
    p.push(".own-certs-newest");
    p.into()
}

/// Refuses to build on, or to sign, a list older than the newest this key knows.
fn check_floor(key: &Path, list_id: &str, sequence: u64) -> Result<()> {
    let p = floor_path(key);
    if !p.exists() {
        return Ok(());
    }
    let f: Floor = read_json(&p)?;
    if f.list_id == list_id && sequence < f.sequence {
        bail!(
            "the list has sequence {sequence}, but {} says that {} exists: an old list may have \
             been put back, or the list was lost. Get the newest list, or delete that file to \
             go on with this one",
            p.display(),
            f.sequence
        );
    }
    Ok(())
}

fn raise_floor(key: &Path, list_id: &str, sequence: u64, digest: Digest) -> Result<()> {
    check_floor(key, list_id, sequence)?;
    let f = Floor {
        list_id: list_id.to_owned(),
        sequence,
        digest,
    };
    write_json(&floor_path(key), &f)
}

fn co_sign(list: &Path, root: &Path, current: Option<&Path>, key: &Path, out: &Path) -> Result<()> {
    let root: GovernanceRoot = read_json(root)?;
    let k = SecretKey::read_from_file(key)?;
    if !root.keys.contains(&k.public_key()) {
        bail!("{} is not a key of the root", key.display());
    }
    let mut env = Envelope::parse(&read(list)?, MAX_LIST_BYTES)?;
    // It has too few signatures, but it needs one.
    let one = GovernanceRoot {
        threshold: 1,
        ..root.clone()
    };
    let new = OwnCertificates::open(&env, &one)?.0;
    check_floor(key, &new.list_id, new.sequence)?;
    print_list(&new);
    if let Some(p) = current {
        let old = OwnCertificates::open(&Envelope::parse(&read(p)?, MAX_LIST_BYTES)?, &root)?.0;
        if new.sequence <= old.sequence {
            bail!(
                "sequence {} is not newer than {}",
                new.sequence,
                old.sequence
            );
        }
        println!("changes from sequence {}:", old.sequence);
        print!("{}", changes(&old, &new));
    }
    env.add_signature(&k)?;
    write(out, &env.to_vec()?)?;
    if let Ok(v) = OwnCertificates::verify(&env, &root, util::now()) {
        raise_floor(key, &new.list_id, v.sequence, v.digest)?;
    }
    Ok(())
}

/// One line for each key and name that `new` adds or takes away.
fn changes(old: &OwnCertificates, new: &OwnCertificates) -> String {
    let pairs = |l: &OwnCertificates| -> BTreeSet<(Digest, String)> {
        let of = |c: &SignedKey| {
            let k = c.public_key_sha256;
            c.names
                .iter()
                .map(move |n| (k, n.clone()))
                .collect::<Vec<_>>()
        };
        l.certificates.iter().flat_map(of).collect()
    };
    let (a, b) = (pairs(old), pairs(new));
    let gone = a.difference(&b).map(|(k, n)| format!("- {k} {n}\n"));
    let added = b.difference(&a).map(|(k, n)| format!("+ {k} {n}\n"));
    let caa_gone = old.caa.difference(&new.caa).map(|v| format!("- CAA {v}\n"));
    let caa_added = new.caa.difference(&old.caa).map(|v| format!("+ CAA {v}\n"));
    gone.chain(added).chain(caa_gone).chain(caa_added).collect()
}

/// The names of a verified list, without wildcards, and the registrable domains they are under.
fn names_to_check(l: &OwnCertificates, more: &[String]) -> Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for n in more {
        out.insert(normalize_domain(n).map_err(|e| anyhow::anyhow!("--domain {n}: {e}"))?);
    }
    for n in l.certificates.iter().flat_map(|c| &c.names) {
        let n = n.strip_prefix("*.").unwrap_or(n);
        out.extend(host_parts(n).map(|p| p.registrable.to_owned()));
        out.insert(n.to_owned());
    }
    Ok(out)
}

fn check_dns(
    list: &Path,
    root: &Path,
    domains: &[String],
    resolvers: &[IpAddr],
    require_dnssec: bool,
) -> Result<()> {
    let root: GovernanceRoot = read_json(root)?;
    let env = Envelope::parse(&read(list)?, MAX_LIST_BYTES)?;
    OwnCertificates::verify(&env, &root, util::now())?;
    let l = OwnCertificates::open(&env, &root)?.0;
    if l.caa.is_empty() {
        bail!("the list signs for no CAA value: add one with `own-certs add --caa`");
    }
    let names = names_to_check(&l, domains)?;
    if names.is_empty() {
        bail!("the list has no names: give --domain");
    }
    let check = caa::check(&names, &l.caa, resolvers);
    let checked =
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(check))?;
    let mut failed = 0;
    for c in &checked {
        let unsigned = !c.signed && c.problems.is_empty();
        let bad = !c.problems.is_empty() || (unsigned && require_dnssec);
        failed += usize::from(bad);
        let how = if c.signed { " (DNSSEC)" } else { "" };
        println!("{} {}{how}", if bad { "FAIL" } else { "ok  " }, c.name);
        for p in &c.problems {
            println!("     {}", printable(p));
        }
        if unsigned {
            println!(
                "     not signed with DNSSEC: an attacker on the network can hide or forge it"
            );
        }
    }
    warn_about_accounts(&l.caa);
    if checked.iter().all(|c| c.unanswered) {
        bail!(
            "no name could be checked. Some resolvers, often those of home routers, leave out \
             the DNSSEC data that is needed: try `--resolver` with another one"
        );
    }
    if failed > 0 {
        bail!(
            "{failed} of {} names are not locked as signed",
            checked.len()
        );
    }
    Ok(())
}

fn warn_about_accounts(caa: &BTreeSet<String>) {
    for v in caa.iter().filter(|v| !caa::names_an_account(v)) {
        println!("warning: \"{v}\" has no accounturi: every customer of that authority may issue");
    }
}

fn add(a: &AddArgs) -> Result<()> {
    let list = a.list.as_path();
    let root: GovernanceRoot = read_json(&a.root)?;
    let now = util::now();
    // An expired list can be renewed, one with too few signatures cannot.
    let (old, base) = if list.exists() {
        let env = Envelope::parse(&read(list)?, MAX_LIST_BYTES)?;
        let (l, digest) =
            OwnCertificates::open(&env, &root).with_context(|| list.display().to_string())?;
        let base = (l.sequence, digest);
        (Some(l), Some(base))
    } else {
        (None, None)
    };
    for p in &a.keys {
        check_floor(p, &root.network_id, base.map_or(0, |b| b.0))?;
    }
    let sequence = old
        .as_ref()
        .map_or(0, |l| l.sequence)
        .max(root.min_sequence)
        .checked_add(1)
        .context("sequence")?;
    let remove = a
        .remove
        .iter()
        .map(|k| Digest::parse(k))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let caa: BTreeSet<String> = if a.no_caa {
        BTreeSet::new()
    } else if a.caa.is_empty() {
        old.as_ref().map(|l| l.caa.clone()).unwrap_or_default()
    } else {
        let one = |v: &String| caa::canonical(v).with_context(|| format!("--caa {v:?}"));
        a.caa.iter().map(one).collect::<Result<_>>()?
    };
    let mut by_key: BTreeMap<Digest, SignedKey> = BTreeMap::new();
    let secs = i64::try_from(now)?;
    for c in old.into_iter().flat_map(|l| l.certificates) {
        if c.not_after.saturating_add(DROP_AFTER_SECS) >= secs {
            by_key.insert(c.public_key_sha256, c);
        }
    }
    for k in &remove {
        if by_key.remove(k).is_none() {
            bail!("{k} is not in the list");
        }
    }
    // Key, names and expiry of each certificate, and of each that is still to be requested.
    let mut signed = Vec::new();
    for p in &a.certs {
        let s = pem_certificate_summary(&read(p)?).with_context(|| p.display().to_string())?;
        if s.names_unreadable {
            bail!("{} has names that cannot be read", p.display());
        }
        signed.push((p, s.public_key_sha256, s.names, s.not_after));
    }
    for p in &a.requests {
        let s = pem_request_summary(&read(p)?).with_context(|| p.display().to_string())?;
        let until = secs.saturating_add(MAX_LIFETIME_SECS);
        signed.push((p, s.public_key_sha256, s.names, until));
    }
    for (p, key, names, not_after) in signed {
        let names: BTreeSet<String> = names.iter().map(pattern).collect();
        if names.is_empty() {
            bail!("{} has no DNS names", p.display());
        }
        if !names.iter().all(|n| is_plain(n)) {
            bail!("{} has names that cannot be read", p.display());
        }
        let key = Digest(key);
        if remove.contains(&key) {
            bail!("{} has a public key that is being removed", p.display());
        }
        let e = by_key.entry(key).or_insert_with(|| SignedKey {
            public_key_sha256: key,
            names: BTreeSet::new(),
            not_after,
        });
        e.names.extend(names);
        e.not_after = e.not_after.max(not_after);
    }
    let new = OwnCertificates {
        v: VERSION,
        list_id: root.network_id.clone(),
        sequence,
        issued_at: now,
        expires_at: now + u64::from(a.valid_days.max(1)) * 86_400,
        certificates: by_key.into_values().collect(),
        caa,
    };
    let bytes = canonical::to_vec(&new)?;
    let mut env: Option<Envelope> = None;
    for p in &a.keys {
        let k = SecretKey::read_from_file(p)?;
        if !root.keys.contains(&k.public_key()) {
            bail!("{} is not a key of the root", p.display());
        }
        match &mut env {
            None => env = Some(Envelope::sign(PAYLOAD_TYPE, &bytes, &k)),
            Some(e) => e.add_signature(&k)?,
        }
    }
    let env = env.context("no keys")?;
    let missing = usize::from(root.threshold).saturating_sub(env.signatures.len());
    if missing > 0 && a.out.is_none() {
        bail!("{missing} more signatures are needed: give --out, then use `own-certs co-sign`");
    }
    let complete = (missing == 0)
        .then(|| OwnCertificates::verify(&env, &root, now).context("checking the new list"))
        .transpose()?;
    let out = a.out.as_deref().unwrap_or(list);
    write(out, &env.to_vec()?)?;
    // After the list: a crash in between leaves a newest list that is too low, not one that is
    // not there.
    let newest = complete.map(|v| (v.sequence, v.digest)).or(base);
    if let Some((sequence, digest)) = newest {
        for p in &a.keys {
            raise_floor(p, &root.network_id, sequence, digest)?;
        }
    }
    print_list(&new);
    warn_about_accounts(&new.caa);
    if missing > 0 {
        println!(
            "{missing} more signatures needed on {}: use `cybermesh own-certs co-sign`",
            out.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use std::fs;

    use base64::Engine as _;
    use cybermesh_ct::mock::{MockEntry, MockLog};
    use cybermesh_ct::{Entry, TileSource as _};

    use super::*;
    use crate::brand_watch::{Watched, classify};

    const T: u64 = 1_800_000_000_000;

    /// The first entry of a log of its own, so with a key of its own.
    fn cert(names: &[&str]) -> Entry {
        let mut e = vec![
            MockEntry {
                names: vec!["a.filler-site.org".into()],
                precert: false,
            };
            256
        ];
        e[0].names = names.iter().map(|n| (*n).to_owned()).collect();
        let log = MockLog::build("mock.example/own", &e).unwrap();
        log.entries(0).unwrap().0.swap_remove(0)
    }

    fn args(list: &Path, root: &Path, keys: &[PathBuf]) -> AddArgs {
        AddArgs {
            list: list.to_owned(),
            root: root.to_owned(),
            certs: Vec::new(),
            requests: Vec::new(),
            remove: Vec::new(),
            caa: Vec::new(),
            no_caa: false,
            keys: keys.to_vec(),
            valid_days: 90,
            out: None,
        }
    }

    struct World {
        dir: tempfile::TempDir,
        root: GovernanceRoot,
        keys: Vec<SecretKey>,
    }

    impl World {
        fn new(threshold: u8) -> Self {
            let keys: Vec<SecretKey> = (1..4).map(|i| SecretKey::from_seed(&[i; 32])).collect();
            let root = GovernanceRoot {
                network_id: "acme".into(),
                threshold,
                keys: keys.iter().map(SecretKey::public_key).collect(),
                min_sequence: 0,
            };
            let w = Self {
                dir: tempfile::tempdir().unwrap(),
                root,
                keys,
            };
            write_json(&w.path("root.json"), &w.root).unwrap();
            for (i, k) in w.keys.iter().enumerate() {
                k.write_to_file(&w.path(&format!("key{i}"))).unwrap();
            }
            w
        }
        fn path(&self, n: &str) -> PathBuf {
            self.dir.path().join(n)
        }
        fn ctx(&self) -> Ctx {
            let w = Watched::new(&["acmecorp.com".to_owned()], &[]).unwrap();
            Ctx::open(&self.path("out"), w, true).unwrap().quiet()
        }
        fn guard(&self) -> Guard {
            Guard::open(
                &self.path("list"),
                &self.path("root.json"),
                &self.path("out"),
                GRACE_MS,
            )
            .unwrap()
        }
        fn list(sequence: u64, signed: &[(&Alert, &[&str])]) -> OwnCertificates {
            OwnCertificates {
                v: VERSION,
                list_id: "acme".into(),
                sequence,
                issued_at: T / 1000,
                expires_at: T / 1000 + 90 * 86_400,
                certificates: signed
                    .iter()
                    .map(|(a, names)| SignedKey {
                        public_key_sha256: a.own_key.as_ref().unwrap().public_key_sha256,
                        names: names.iter().map(|n| (*n).to_owned()).collect(),
                        not_after: a.not_after,
                    })
                    .collect(),
                caa: BTreeSet::new(),
            }
        }
        fn sign(&self, l: &OwnCertificates, keys: &[usize]) {
            self.sign_as(PAYLOAD_TYPE, l, keys);
        }
        fn sign_as(&self, payload_type: &str, l: &OwnCertificates, keys: &[usize]) {
            let b = canonical::to_vec(l).unwrap();
            let mut env = Envelope::sign(payload_type, &b, &self.keys[keys[0]]);
            for k in &keys[1..] {
                env.add_signature(&self.keys[*k]).unwrap();
            }
            write(&self.path("list"), &env.to_vec().unwrap()).unwrap();
        }
        fn lines(&self, file: &str) -> Vec<serde_json::Value> {
            fs::read_to_string(self.path("out").join(file))
                .unwrap_or_default()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        }
        fn last_refusal(&self) -> String {
            let e = self.lines("events.jsonl").pop().unwrap();
            assert_eq!(e["kind"], "own_list_refused", "{e}");
            e["detail"].as_str().unwrap().to_owned()
        }
    }

    fn found(ctx: &Ctx, e: &Entry) -> Alert {
        classify(&ctx.engine, &ctx.watched, true, "mock", e)
            .unwrap()
            .unwrap()
    }

    #[test]
    fn only_a_signed_key_with_signed_names_stays_quiet() {
        let w = World::new(1);
        let (ctx, g) = (w.ctx(), w.guard());
        let ours = found(&ctx, &cert(&["acmecorp.com", "*.acmecorp.com"]));
        let wider = found(&ctx, &cert(&["acmecorp.com", "pay.acmecorp.com"]));
        // Also when the certificate is reported as a lookalike.
        let theirs = found(&ctx, &cert(&["vpn.acmecorp.com", "acmecorp-login.net"]));
        assert_eq!(theirs.kind, AlertKind::Lookalike);
        // The same issuer and serial as the signed one, with another key.
        let copy = Alert {
            own_key: theirs.own_key.clone(),
            ..ours.clone()
        };
        let signed: &[(&Alert, &[&str])] = &[
            (&ours, &["acmecorp.com", "*.acmecorp.com"]),
            // A wildcard covers only itself.
            (&wider, &["acmecorp.com", "*.acmecorp.com"]),
        ];
        w.sign(&World::list(1, signed), &[0]);
        g.tick(&ctx, T).unwrap();
        for a in [&ours, &wider, &theirs, &copy] {
            g.note(&ctx, a, T).unwrap();
        }
        g.tick(&ctx, T + GRACE_MS - 1).unwrap();
        assert!(w.lines("alerts.jsonl").is_empty());
        g.tick(&ctx, T + GRACE_MS).unwrap();
        let text: Vec<String> = w
            .lines("alerts.jsonl")
            .iter()
            .map(|a| a["text"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(text.len(), 3, "{text:?}");
        let has = |x: &str| text.iter().filter(|t| t.contains(x)).count();
        assert_eq!(has("is not signed for pay.acmecorp.com"), 1, "{text:?}");
        assert_eq!(has("is not in the signed list"), 2, "{text:?}");
        // Once each, also when the other entry of a certificate turns up later.
        g.note(&ctx, &theirs, T + GRACE_MS).unwrap();
        g.tick(&ctx, T + 3 * GRACE_MS).unwrap();
        assert_eq!(w.lines("alerts.jsonl").len(), 3);
    }

    #[test]
    fn signing_within_the_grace_period_keeps_it_quiet_also_across_a_restart() {
        let w = World::new(1);
        let ctx = w.ctx();
        let a = found(&ctx, &cert(&["acmecorp.com"]));
        w.sign(&World::list(1, &[]), &[0]);
        {
            let g = w.guard();
            g.tick(&ctx, T).unwrap();
            g.note(&ctx, &a, T).unwrap();
        }
        let g = w.guard();
        assert_eq!(g.lock().unwrap().state.pending.len(), 1);
        w.sign(&World::list(2, &[(&a, &["acmecorp.com"])]), &[0]);
        g.tick(&ctx, T + GRACE_MS).unwrap();
        assert!(w.lines("alerts.jsonl").is_empty());
        assert!(w.guard().lock().unwrap().state.pending.is_empty());
    }

    #[test]
    fn lists_that_prove_nothing_are_refused_and_the_last_good_one_stays() {
        let w = World::new(2);
        let ctx = w.ctx();
        let a = found(&ctx, &cert(&["acmecorp.com"]));
        let good = World::list(5, &[(&a, &["acmecorp.com"])]);
        let g = w.guard();
        let refused = |why: &str| {
            g.tick(&ctx, T).unwrap();
            let r = w.last_refusal();
            assert!(r.contains(why), "{r}");
        };
        refused("reading");
        w.sign(&good, &[0]);
        refused("insufficient valid signatures");
        w.sign_as("application/other", &good, &[0, 1]);
        refused("type");
        w.sign(
            &OwnCertificates {
                list_id: "other".into(),
                ..good.clone()
            },
            &[0, 1],
        );
        refused("for \"other\"");
        w.sign(
            &OwnCertificates {
                expires_at: T / 1000,
                ..good.clone()
            },
            &[0, 1],
        );
        refused("expired");
        w.sign(
            &OwnCertificates {
                issued_at: T / 1000 + 900,
                ..good.clone()
            },
            &[0, 1],
        );
        refused("future");

        w.sign(&good, &[0, 2]);
        g.tick(&ctx, T).unwrap();
        let empty = World::list(5, &[]);
        w.sign(&empty, &[0, 1]);
        refused("other content");
        w.sign(&World::list(4, &[]), &[0, 1]);
        refused("older");
        let events = w.lines("events.jsonl").len();
        g.tick(&ctx, T).unwrap();
        assert_eq!(
            w.lines("events.jsonl").len(),
            events,
            "a refusal is not repeated"
        );
        g.note(&ctx, &a, T).unwrap();
        g.tick(&ctx, T + GRACE_MS).unwrap();
        assert!(w.lines("alerts.jsonl").is_empty());

        // The floor survives a restart. The old list is refused, and nothing is signed for.
        let g = w.guard();
        g.tick(&ctx, T).unwrap();
        assert!(w.last_refusal().contains("older"));
        g.note(&ctx, &a, T).unwrap();
        g.tick(&ctx, T + GRACE_MS).unwrap();
        assert_eq!(w.lines("alerts.jsonl").len(), 1);
    }

    #[test]
    fn an_expired_list_signs_for_nothing_and_is_announced_before() {
        let w = World::new(1);
        let (ctx, g) = (w.ctx(), w.guard());
        let a = found(&ctx, &cert(&["acmecorp.com"]));
        let l = World::list(1, &[(&a, &["acmecorp.com"])]);
        w.sign(&l, &[0]);
        g.tick(&ctx, T).unwrap();
        assert_eq!(w.lines("events.jsonl").len(), 1);
        for _ in 0..2 {
            g.tick(&ctx, (l.expires_at - 6 * 86_400) * 1000).unwrap();
        }
        let e = w.lines("events.jsonl");
        assert_eq!((e.len(), &e[1]["kind"]), (2, &"own_list_expires".into()));
        let end = l.expires_at * 1000;
        g.note(&ctx, &a, end).unwrap();
        g.tick(&ctx, end + GRACE_MS).unwrap();
        assert_eq!(w.lines("alerts.jsonl").len(), 1);
    }

    #[test]
    fn the_commands_make_a_list_that_the_watch_accepts() {
        let w = World::new(2);
        let (root, list, next) = (w.path("root.json"), w.path("list"), w.path("next"));
        let e = cert(&["acmecorp.com", "*.acmecorp.com"]);
        let b = base64::engine::general_purpose::STANDARD.encode(&e.der);
        let pem = w.path("cert.pem");
        fs::write(
            &pem,
            format!("-----BEGIN CERTIFICATE-----\n{b}\n-----END CERTIFICATE-----\n"),
        )
        .unwrap();
        let keys = [w.path("key0")];
        let certs = [pem];
        let add =
            |certs: &[PathBuf], remove: &[String], keys: &[PathBuf], out: Option<&PathBuf>| {
                add(&AddArgs {
                    certs: certs.to_vec(),
                    remove: remove.to_vec(),
                    out: out.cloned(),
                    ..args(&list, &root, keys)
                })
            };
        // One of two signatures: not over the list in use.
        assert!(add(&certs, &[], &keys, None).is_err());
        assert!(!list.exists());
        add(&certs, &[], &keys, Some(&next)).unwrap();
        let show = |l: &Path| {
            run(OwnCertsCmd::Show {
                list: l.to_owned(),
                root: root.clone(),
            })
        };
        assert!(show(&next).is_err());
        run(OwnCertsCmd::CoSign {
            list: next.clone(),
            root: root.clone(),
            current: None,
            key: w.path("key1"),
            out: list.clone(),
        })
        .unwrap();
        let first = fs::read(&list).unwrap();
        show(&list).unwrap();

        let (ctx, g, now) = (w.ctx(), w.guard(), util::now() * 1000);
        let a = found(&ctx, &e);
        g.note(&ctx, &a, now).unwrap();
        g.tick(&ctx, now + GRACE_MS).unwrap();
        assert!(w.lines("alerts.jsonl").is_empty());

        // Removing the key gives a newer list, so the watch takes it.
        let both = [w.path("key0"), w.path("key1")];
        let id = a.own_key.as_ref().unwrap().public_key_sha256.to_string();
        add(&[], std::slice::from_ref(&id), &both, None).unwrap();
        g.tick(&ctx, now).unwrap();
        g.note(&ctx, &a, now).unwrap();
        g.tick(&ctx, now + GRACE_MS).unwrap();
        assert_eq!(w.lines("alerts.jsonl").len(), 1);
        assert!(
            add(&[], &[id], &both, None).is_err(),
            "not in the list any more"
        );
        // The list before the removal, put back in the place of the new one, is not built on.
        let second = fs::read(&list).unwrap();
        fs::write(&list, &first).unwrap();
        let e = add(&[], &[], &both, None).unwrap_err().to_string();
        assert!(e.contains("old list"), "{e}");
        let again = co_sign(&next, &root, None, &both[1], &w.path("x")).unwrap_err();
        assert!(again.to_string().contains("old list"), "{again}");
        fs::write(&list, second).unwrap();
        // A key that only proposed remembers the list it built on.
        fs::write(&list, &first).unwrap();
        fs::remove_file(floor_path(&both[0])).unwrap();
        add(&[], &[], &keys, Some(&next)).unwrap();
        fs::remove_file(&list).unwrap();
        assert!(add(&certs, &[], &keys, Some(&next)).is_err());
        let stranger = w.path("stranger");
        SecretKey::from_seed(&[9; 32])
            .write_to_file(&stranger)
            .unwrap();
        assert!(add(&certs, &[], &[stranger], Some(&next)).is_err());
    }

    #[test]
    fn a_list_cannot_hide_an_entry_from_the_second_signer() {
        let w = World::new(2);
        let ctx = w.ctx();
        let a = found(&ctx, &cert(&["acmecorp.com"]));
        let out = w.path("out.json");
        let sign = || {
            co_sign(
                &w.path("list"),
                &w.path("root.json"),
                None,
                &w.path("key1"),
                &out,
            )
        };
        for bad in [
            "a.com\u{1b}[1A\u{1b}[2K",
            "a.com\nb.com",
            "\u{202e}moc.a",
            "a b",
            "",
        ] {
            w.sign(&World::list(1, &[(&a, &["acmecorp.com", bad])]), &[0]);
            assert!(sign().is_err(), "{bad:?}");
        }
        let old = World::list(1, &[(&a, &["acmecorp.com"])]);
        let new = World::list(2, &[(&a, &["acmecorp.com", "pay.acmecorp.com"])]);
        w.sign(&new, &[0]);
        sign().unwrap();
        let id = a.own_key.as_ref().unwrap().public_key_sha256;
        assert_eq!(changes(&old, &new), format!("+ {id} pay.acmecorp.com\n"));
        assert_eq!(changes(&new, &old), format!("- {id} pay.acmecorp.com\n"));
        assert!(!printable("x\u{1b}[2K\u{202e}").contains(['\u{1b}', '\u{202e}']));
    }

    #[test]
    fn a_report_has_the_time_it_was_made_and_survives_a_clock_set_back() {
        let w = World::new(1);
        let (ctx, g) = (w.ctx(), w.guard());
        let a = found(&ctx, &cert(&["acmecorp.com"]));
        g.note(&ctx, &a, T + 1000 * GRACE_MS).unwrap();
        g.tick(&ctx, T).unwrap();
        g.tick(&ctx, T + GRACE_MS).unwrap();
        let r = w.lines("alerts.jsonl");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0]["seen_ms"], T + GRACE_MS);
    }

    #[test]
    fn a_certificate_with_unreadable_names_is_not_passed_over() {
        let ctx = World::new(1).ctx();
        let mut e = cert(&["a.filler-site.org", "vpn.acmecorp.com"]);
        let at = e.der.windows(16).rposition(|x| x == b"vpn.acmecorp.com");
        e.der[at.unwrap()] = 0xff;
        let a = found(&ctx, &e);
        let names = a.own_key.unwrap().names;
        assert_eq!(
            names,
            BTreeSet::from(["(unreadable).acmecorp.com".to_owned()])
        );
    }

    #[test]
    fn a_key_signed_before_the_request_leaves_no_time_to_wait() {
        let w = World::new(1);
        let names = ["acmecorp.com".to_owned(), "*.acmecorp.com".to_owned()];
        let (request, certificate) = cybermesh_ct::mock::request_and_certificate(&names).unwrap();
        fs::write(w.path("csr.pem"), request).unwrap();
        let (list, root) = (w.path("list"), w.path("root.json"));
        add(&AddArgs {
            requests: vec![w.path("csr.pem")],
            ..args(&list, &root, &[w.path("key0")])
        })
        .unwrap();

        let s = pem_certificate_summary(certificate.as_bytes()).unwrap();
        let (ctx, now) = (w.ctx(), util::now() * 1000);
        let theirs = found(&ctx, &cert(&["acmecorp.com"]));
        let ours = Alert {
            own_key: OwnKey::of(&s, &[], &ctx.watched.owned),
            cert_key: "ours".into(),
            ..theirs.clone()
        };
        let out = w.path("out");
        let g = Guard::open(&list, &root, &out, 0).unwrap();
        // Before the list was read: it is read before anything is reported.
        g.note(&ctx, &ours, now).unwrap();
        g.note(&ctx, &theirs, now).unwrap();
        g.tick(&ctx, now).unwrap();
        let a = w.lines("alerts.jsonl");
        assert_eq!(a.len(), 1);
        assert_ne!(a[0]["cert_key"], "ours");
    }

    #[test]
    fn caa_values_are_signed_kept_shown_as_changes_and_replaced() {
        let w = World::new(1);
        let (list, root) = (w.path("list"), w.path("root.json"));
        let keys = [w.path("key0")];
        let now_signed = || {
            let env = Envelope::parse(&fs::read(&list).unwrap(), MAX_LIST_BYTES).unwrap();
            OwnCertificates::open(&env, &w.root).unwrap().0
        };
        let with = |v: &[&str]| {
            let caa = v.iter().map(|v| (*v).to_owned()).collect();
            add(&AddArgs {
                caa,
                ..args(&list, &root, &keys)
            })
        };
        let lock = "CA.example; accounturi=https://ca.example/1";
        assert!(with(&["ca.example; x"]).is_err());
        with(&[lock]).unwrap();
        let first = now_signed();
        assert_eq!(first.caa, BTreeSet::from([caa::canonical(lock).unwrap()]));
        with(&[]).unwrap();
        assert_eq!(now_signed().caa, first.caa);
        with(&["other.example"]).unwrap();
        let c = changes(&first, &now_signed());
        assert_eq!(
            c,
            "- CAA ca.example; accounturi=https://ca.example/1\n+ CAA other.example\n"
        );
        add(&AddArgs {
            no_caa: true,
            ..args(&list, &root, &keys)
        })
        .unwrap();
        assert!(now_signed().caa.is_empty());
        // A value in another form could look like a signed one and not match.
        let mut odd = now_signed();
        odd.caa.insert("CA.example".into());
        w.sign(&odd, &[0]);
        let env = Envelope::parse(&fs::read(&list).unwrap(), MAX_LIST_BYTES).unwrap();
        assert!(OwnCertificates::open(&env, &w.root).is_err());
    }

    #[test]
    fn the_names_of_the_list_and_their_domains_are_checked() {
        let w = World::new(1);
        let a = found(&w.ctx(), &cert(&["acmecorp.com"]));
        let l = World::list(1, &[(&a, &["*.pay.acmecorp.com", "acmecorp.com"])]);
        let n = names_to_check(&l, &["Acme.example".to_owned()]).unwrap();
        let want = ["acme.example", "acmecorp.com", "pay.acmecorp.com"];
        assert_eq!(n, want.iter().map(|n| (*n).to_owned()).collect());
    }
}
