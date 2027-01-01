//! Checks that the DNS allows only the certificate authorities in the signed list.
//!
//! A CAA record (RFC 8659) names the authorities that may issue for a domain. Its `accounturi`
//! parameter (RFC 8657) narrows that to one account at the authority, so that someone who can
//! pass a domain check still cannot get a certificate without that account's key. Whoever
//! controls the DNS can change the records, so the organisation signs the values it expects,
//! and this check compares them. Answers are validated with DNSSEC from the root, whatever
//! resolver gives them.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::dnssec::Proof;
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{Name, RData, RecordType};

/// The value of an `issue` or `issuewild` property in one fixed form: the authority's domain,
/// then the parameters in order. An empty domain, which allows nobody, gives `;`.
///
/// Forms that authorities may read in different ways are errors: one that does not know
/// `AccountURI` or `accounturi =` as `accounturi` ignores it and lets every account issue.
pub fn canonical(value: &str) -> Result<String> {
    let mut parts = value.split(';').map(|p| p.trim_matches([' ', '\t']));
    let domain = parts.next().unwrap_or_default().to_ascii_lowercase();
    let host = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'.';
    if !domain.bytes().all(host) {
        bail!("{domain:?} is not a domain");
    }
    let mut params = BTreeMap::new();
    for p in parts.filter(|p| !p.is_empty()) {
        let (k, v) = p.split_once('=').context("a parameter has no value")?;
        let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if k.is_empty() || !k.bytes().all(plain) {
            bail!("{k:?} is not a parameter name in lower case, without spaces");
        }
        if !v.bytes().all(|b| b.is_ascii_graphic()) {
            bail!("the value of {k} has spaces or characters that are not ASCII");
        }
        if params.insert(k, v).is_some() {
            bail!("{k} is given twice");
        }
    }
    if domain.is_empty() {
        return Ok(";".into());
    }
    let params = params.iter().map(|(k, v)| format!("; {k}={v}"));
    Ok(domain + &params.collect::<String>())
}

/// Whether a value in the form of [`canonical`] is limited to one account.
pub fn names_an_account(value: &str) -> bool {
    value == ";" || value.contains("; accounturi=")
}

/// The CAA records that apply to one name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Found {
    /// Where the records are: the name or the closest parent that has some.
    at: String,
    /// Tag and value.
    records: Vec<(String, String)>,
    /// Whether everything that led here was validated with DNSSEC, also that names below have
    /// no records.
    signed: bool,
}

/// What lets someone outside `allowed` issue for the name.
fn problems(f: &Found, allowed: &BTreeSet<String>) -> Vec<String> {
    let with = |tag: &str| {
        let tag = tag.to_owned();
        let of = move |r: &&(String, String)| r.0.eq_ignore_ascii_case(&tag);
        f.records.iter().filter(of).map(|r| r.1.as_str())
    };
    let mut out = Vec::new();
    if with("issue").next().is_none() {
        out.push("no CAA `issue` record: every certificate authority may issue".to_owned());
    }
    let values: BTreeSet<&str> = with("issue").chain(with("issuewild")).collect();
    for v in values {
        match canonical(v) {
            Ok(c) if c == ";" || allowed.contains(&c) => {}
            Ok(c) => out.push(format!(
                "CAA at {} allows \"{c}\", which the signed list does not",
                f.at
            )),
            Err(e) => out.push(format!(
                "CAA at {} has a value that cannot be read: {e}",
                f.at
            )),
        }
    }
    out
}

/// A validating resolver, asking `servers` or, if there are none, those of the system.
fn resolver(servers: &[IpAddr]) -> Result<TokioResolver> {
    let provider = TokioRuntimeProvider::default();
    let mut b = if servers.is_empty() {
        TokioResolver::builder(provider).context("reading the system's DNS settings")?
    } else {
        let servers = servers
            .iter()
            .map(|ip| NameServerConfig::udp_and_tcp(*ip))
            .collect();
        TokioResolver::builder_with_config(
            ResolverConfig::from_parts(None, vec![], servers),
            provider,
        )
    };
    let o = b.options_mut();
    o.validate = true;
    o.try_tcp_on_error = true;
    // An alias counts for whether the answer is signed.
    o.preserve_intermediates = true;
    o.timeout = Duration::from_secs(5);
    b.build().context("DNS resolver")
}

/// Reads an error that says a name has no records: the name it is about, which is the end of an
/// alias chain, and whether DNSSEC proves it. `None` if it does not show that. The library
/// gives such errors also for answers about another zone, for alias chains that are too long,
/// and for answers that do have records (`DnsError::Nsec`).
fn no_records(e: &NetError) -> Option<(&Name, bool)> {
    let NetError::Dns(DnsError::NoRecordsFound(n)) = e else {
        return None;
    };
    if !matches!(
        n.response_code,
        ResponseCode::NoError | ResponseCode::NXDomain
    ) {
        return None;
    }
    let name = n.query.name();
    let authorities = n.authorities.iter().flat_map(|a| a.iter());
    let proofs: Vec<Proof> = authorities
        .map(|r| (&r.name, r.proof))
        .chain(n.soa.iter().map(|r| (&r.name, r.proof)))
        .filter(|(zone, _)| zone.zone_of(name))
        .map(|(_, proof)| proof)
        .collect();
    let all = |ok: fn(&Proof) -> bool| !proofs.is_empty() && proofs.iter().all(ok);
    all(|p| p.is_secure() || p.is_insecure()).then(|| (name, all(Proof::is_secure)))
}

/// Whether every alias from `name` to `end` is validated with DNSSEC.
async fn aliases_signed(r: &TokioResolver, name: Name, end: &Name) -> bool {
    let mut at = name;
    for _ in 0..10 {
        if at == *end {
            return true;
        }
        let Ok(l) = r.lookup(at.clone(), RecordType::CNAME).await else {
            return false;
        };
        let next = l.answers().iter().find_map(|a| match &a.data {
            RData::CNAME(c) if a.name == at && a.proof.is_secure() => Some(c.0.clone()),
            _ => None,
        });
        match next {
            Some(n) => at = n,
            None => return false,
        }
    }
    false
}

/// The CAA records of exactly this name, after aliases. An error if the answer fails validation
/// or there is none: that is not the same as having no records.
async fn records(r: &TokioResolver, name: &str) -> Result<Found> {
    let mut f = Found {
        at: name.to_owned(),
        ..Found::default()
    };
    let asked = Name::from_ascii(format!("{name}.")).with_context(|| name.to_owned())?;
    let l = match r.lookup(asked.clone(), RecordType::CAA).await {
        Ok(l) => l,
        Err(e) => {
            let (end, signed) = no_records(&e).ok_or_else(|| anyhow::anyhow!("{name}: {e}"))?;
            // The library stops after some aliases and then reports the last one as having no
            // records. An authority may follow them further.
            let alias = r.lookup(end.clone(), RecordType::CNAME).await;
            if !matches!(&alias, Err(e) if no_records(e).is_some()) {
                bail!("{name}: the aliases do not lead to an end");
            }
            f.signed = signed && aliases_signed(r, asked, end).await;
            return Ok(f);
        }
    };
    f.signed = true;
    for a in l.answers() {
        if a.record_type() == RecordType::RRSIG {
            continue;
        }
        if !a.proof.is_secure() && !a.proof.is_insecure() {
            bail!("the answer for {name} fails DNSSEC validation");
        }
        f.signed &= a.proof.is_secure();
        if let RData::CAA(c) = &a.data {
            let v = String::from_utf8_lossy(&c.value).into_owned();
            f.records.push((c.tag.clone(), v));
        }
    }
    if f.records.is_empty() {
        bail!("the answer for {name} has no CAA record and does not say that there is none");
    }
    Ok(f)
}

/// The result for one name.
#[derive(Debug)]
pub struct Checked {
    pub name: String,
    pub problems: Vec<String>,
    /// Whether the records were validated with DNSSEC.
    pub signed: bool,
    /// Whether there was no usable answer.
    pub unanswered: bool,
}

/// Checks every name as an authority would: the records of the name itself or, if it has none,
/// of the closest parent that has some (RFC 8659 section 3).
pub async fn check(
    names: &BTreeSet<String>,
    allowed: &BTreeSet<String>,
    servers: &[IpAddr],
) -> Result<Vec<Checked>> {
    let r = resolver(servers)?;
    let mut known: BTreeMap<String, Result<Found, String>> = BTreeMap::new();
    let mut out = Vec::new();
    for name in names {
        let mut at = Some(name.as_str());
        let mut found = Ok(Found::default());
        let mut signed = true;
        while let Some(n) = at {
            if !known.contains_key(n) {
                let f = records(&r, n).await.map_err(|e| format!("{e:#}"));
                known.insert(n.to_owned(), f);
            }
            if let Some(f) = known.get(n) {
                found.clone_from(f);
            }
            signed &= matches!(&found, Ok(f) if f.signed);
            if !matches!(&found, Ok(f) if f.records.is_empty()) {
                break;
            }
            at = n.split_once('.').map(|(_, parent)| parent);
        }
        out.push(match found {
            Ok(f) => Checked {
                name: name.clone(),
                problems: problems(&f, allowed),
                signed,
                unanswered: false,
            },
            Err(e) => Checked {
                name: name.clone(),
                problems: vec![format!("could not be checked: {e}")],
                signed: false,
                unanswered: true,
            },
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const LE: &str = "letsencrypt.org; accounturi=https://acme.example/acct/1";

    #[test]
    fn values_are_compared_in_one_form() {
        let same = "LetsEncrypt.org ;\t accounturi=https://acme.example/acct/1 ; ";
        assert_eq!(canonical(same).unwrap(), LE);
        assert_eq!(
            canonical("ca.example;b=2;a=1").unwrap(),
            "ca.example; a=1; b=2"
        );
        assert_eq!(canonical("").unwrap(), ";");
        assert_eq!(canonical(" ; a=1").unwrap(), ";");
        for bad in [
            "a b.org",
            "ca.example; x",
            "ca.example; a=1; A=2",
            "ca.example; a=\u{1b}[2K",
            // Let's Encrypt reads only `accounturi` in this exact form as a limit.
            "ca.example; AccountURI=https://ca.example/1",
            "ca.example; accounturi =https://ca.example/1",
            "ca.example; accounturi= https://ca.example/1",
            "ca.example;\u{a0}accounturi=https://ca.example/1",
        ] {
            assert!(canonical(bad).is_err(), "{bad:?}");
        }
        assert!(names_an_account(LE) && names_an_account(";"));
        assert!(!names_an_account("letsencrypt.org"));
    }

    #[test]
    fn only_signed_values_pass() {
        let allowed = BTreeSet::from([LE.to_owned()]);
        let n = |r: &[(&str, &str)]| {
            let records = r
                .iter()
                .map(|(t, v)| ((*t).to_owned(), (*v).to_owned()))
                .collect();
            problems(
                &Found {
                    at: "a.example".into(),
                    records,
                    signed: true,
                },
                &allowed,
            )
            .len()
        };
        assert_eq!(n(&[("issue", LE)]), 0);
        assert_eq!(
            n(&[("Issue", LE), ("issuewild", ";"), ("iodef", "mailto:x")]),
            0
        );
        // Without `issue`, everyone may issue for names that are not wildcards.
        assert_eq!(n(&[]), 1);
        assert_eq!(n(&[("issuewild", LE)]), 1);
        // Any account at the same authority, another account, another authority.
        assert_eq!(n(&[("issue", "letsencrypt.org")]), 1);
        assert_eq!(n(&[("issue", LE), ("issue", &LE.replace("/1", "/2"))]), 1);
        assert_eq!(n(&[("issue", LE), ("issuewild", "ca.example")]), 1);
        assert_eq!(n(&[("issue", LE), ("issue", "ca.example; oops")]), 1);
    }

    #[test]
    fn only_a_denial_about_the_name_itself_counts_as_no_records() {
        use hickory_resolver::net::NoRecords;
        use hickory_resolver::proto::op::Query;
        use hickory_resolver::proto::rr::Record;
        use hickory_resolver::proto::rr::rdata::SOA;

        let n = |s: &str| Name::from_ascii(s).unwrap();
        let denial = |zones: &[(&str, Proof)], code| {
            let q = Query::query(n("pay.example.com."), RecordType::CAA);
            let mut d = NoRecords::new(q, code);
            let soa = |(zone, proof): &(&str, Proof)| {
                let data = SOA::new(n(zone), n(zone), 1, 1, 1, 1, 1);
                let mut r = Record::from_rdata(n(zone), 60, RData::SOA(data));
                r.proof = *proof;
                r
            };
            d.authorities = Some(zones.iter().map(soa).collect::<Vec<_>>().into());
            NetError::Dns(DnsError::NoRecordsFound(d))
        };
        let signed = |zones: &[(&str, Proof)]| {
            no_records(&denial(zones, ResponseCode::NoError)).map(|(_, s)| s)
        };
        assert_eq!(signed(&[("example.com.", Proof::Secure)]), Some(true));
        assert_eq!(
            signed(&[("pay.example.com.", Proof::Insecure)]),
            Some(false)
        );
        // Forged with the data of an unsigned zone that has nothing to do with the name, an
        // alias chain that was given up, a failed validation, a failed server.
        assert_eq!(signed(&[("unsigned.net.", Proof::Insecure)]), None);
        assert_eq!(signed(&[]), None);
        assert_eq!(signed(&[("example.com.", Proof::Bogus)]), None);
        assert_eq!(signed(&[("example.com.", Proof::Indeterminate)]), None);
        let failed = denial(&[("example.com.", Proof::Secure)], ResponseCode::ServFail);
        assert!(no_records(&failed).is_none());
        assert!(no_records(&NetError::Timeout).is_none());
    }
}
