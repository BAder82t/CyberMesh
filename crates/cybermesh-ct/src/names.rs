//! DNS names from logged certificates.

use x509_parser::prelude::*;

use crate::CtError;
use crate::tile::{Entry, EntryKind};

/// Upper bound on names taken from one certificate (bounds work on hostile certificates).
pub const MAX_NAMES_PER_CERT: usize = 1000;

/// Subject common names and SAN `dNSName`s, lowercased, wildcard prefix and trailing dot
/// removed, sorted and de-duplicated. Names are *not* validated here.
pub fn certificate_names(entry: &Entry) -> Result<Vec<String>, CtError> {
    let mut out: Vec<String> = certificate_dns_names(entry)?
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    out.dedup();
    Ok(out)
}

/// As [`certificate_names`], with whether each name was listed as a wildcard (`*.name`).
/// Sorted by (name, wildcard) and de-duplicated, so a name listed both ways appears twice.
pub fn certificate_dns_names(entry: &Entry) -> Result<Vec<(String, bool)>, CtError> {
    with_tbs(entry, dns_names)
}

/// What identifies one logged certificate to a person reading an alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertSummary {
    /// As [`certificate_dns_names`].
    pub names: Vec<(String, bool)>,
    /// Issuer distinguished name, as `x509-parser` prints it (for example `C=US, O=..., CN=R11`).
    pub issuer: String,
    /// The issuer name's DER encoding: unlike the printed form, it tells every issuer apart.
    pub issuer_der: Vec<u8>,
    /// Serial number, lowercase hex, as encoded in the certificate.
    pub serial_hex: String,
    /// Validity, in seconds since the Unix epoch.
    pub not_before: i64,
    pub not_after: i64,
}

/// Names, issuer, serial and validity of a certificate or precertificate. A precertificate
/// carries the final certificate's issuer and serial (RFC 6962 section 3.2), so both entries of
/// one certificate give the same issuer and serial.
pub fn certificate_summary(entry: &Entry) -> Result<CertSummary, CtError> {
    with_tbs(entry, |tbs| CertSummary {
        names: dns_names(tbs),
        issuer: tbs.issuer().to_string(),
        issuer_der: tbs.issuer().as_raw().to_vec(),
        serial_hex: tbs
            .raw_serial()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        not_before: tbs.validity().not_before.timestamp(),
        not_after: tbs.validity().not_after.timestamp(),
    })
}

/// Parses the entry's TBSCertificate and applies `f` to it.
fn with_tbs<T>(entry: &Entry, f: impl FnOnce(&TbsCertificate<'_>) -> T) -> Result<T, CtError> {
    match entry.kind {
        EntryKind::X509 => {
            let (_, cert) = X509Certificate::from_der(&entry.der)
                .map_err(|e| CtError::Malformed(format!("certificate: {e}")))?;
            Ok(f(&cert.tbs_certificate))
        }
        EntryKind::Precert => {
            let (_, tbs) = TbsCertificate::from_der(&entry.der)
                .map_err(|e| CtError::Malformed(format!("tbs certificate: {e}")))?;
            Ok(f(&tbs))
        }
    }
}

fn dns_names(tbs: &TbsCertificate<'_>) -> Vec<(String, bool)> {
    let mut names = Vec::new();
    for cn in tbs.subject().iter_common_name() {
        if let Ok(s) = cn.as_str() {
            names.push(s.to_owned());
        }
        if names.len() >= MAX_NAMES_PER_CERT {
            break;
        }
    }
    if let Ok(Some(san)) = tbs.subject_alternative_name() {
        for gn in &san.value.general_names {
            if names.len() >= MAX_NAMES_PER_CERT {
                break;
            }
            if let GeneralName::DNSName(s) = gn {
                names.push((*s).to_owned());
            }
        }
    }
    let mut out: Vec<(String, bool)> = names
        .into_iter()
        .map(|n| {
            let n = n.trim().to_ascii_lowercase();
            let (base, wildcard) = n
                .strip_prefix("*.")
                .map_or((n.as_str(), false), |b| (b, true));
            (base.trim_end_matches('.').to_owned(), wildcard)
        })
        .filter(|(n, _)| !n.is_empty() && n.len() <= 253)
        .collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::TileSource as _;
    use crate::mock::{MockEntry, MockLog};

    #[test]
    fn a_summary_carries_the_names_issuer_serial_and_validity() {
        let mut entries: Vec<MockEntry> = (0..256)
            .map(|i| MockEntry {
                names: vec![format!("h{i}.filler.test")],
                precert: i % 2 == 1,
            })
            .collect();
        entries[0].names = vec!["*.shop.example.com".into(), "example.com".into()];
        let log = MockLog::build("mock.example/names", &entries).unwrap();
        let (es, _) = log.entries(0).unwrap();

        let s = certificate_summary(&es[0]).unwrap();
        assert_eq!(s.names, certificate_dns_names(&es[0]).unwrap());
        assert!(s.names.contains(&("shop.example.com".into(), true)));
        assert!(s.names.contains(&("example.com".into(), false)));
        assert!(!s.serial_hex.is_empty());
        assert!(s.serial_hex.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(s.issuer.contains("CN="), "{}", s.issuer);
        assert!(!s.issuer_der.is_empty());
        assert!(s.not_before < s.not_after);

        // Precertificates are summarised from their TBSCertificate.
        assert_eq!(es[1].kind, EntryKind::Precert);
        let p = certificate_summary(&es[1]).unwrap();
        assert_eq!(p.names, vec![("h1.filler.test".to_owned(), false)]);
        // Mock certificates share one key, so rcgen gives them the same serial; their issuers
        // (self-signed, named after the first name) differ.
        assert_ne!(p.issuer, s.issuer);
    }
}
