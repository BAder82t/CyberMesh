//! DNS names from logged certificates.

use sha2::{Digest as _, Sha256};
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
    with_tbs(entry, |tbs| dns_names(tbs, MAX_NAMES_PER_CERT))
}

/// What identifies one logged certificate to a person reading an alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertSummary {
    /// As [`certificate_dns_names`], but all of them: names beyond a limit would be a way to
    /// hide a certificate from the organisation that owns the name.
    pub names: Vec<(String, bool)>,
    /// Whether the certificate has alternative names that cannot be read, so that `names` may
    /// not be all of them.
    pub names_unreadable: bool,
    /// Issuer distinguished name, as `x509-parser` prints it (for example `C=US, O=..., CN=R11`).
    pub issuer: String,
    /// The issuer name's DER encoding: unlike the printed form, it tells every issuer apart.
    pub issuer_der: Vec<u8>,
    /// Serial number, lowercase hex, as encoded in the certificate.
    pub serial_hex: String,
    /// Validity, in seconds since the Unix epoch.
    pub not_before: i64,
    pub not_after: i64,
    /// SHA-256 of the DER `SubjectPublicKeyInfo`.
    pub public_key_sha256: [u8; 32],
}

/// Names, issuer, serial and validity of a certificate or precertificate. A precertificate
/// carries the final certificate's issuer and serial (RFC 6962 section 3.2), so both entries of
/// one certificate give the same issuer and serial.
pub fn certificate_summary(entry: &Entry) -> Result<CertSummary, CtError> {
    with_tbs(entry, summary)
}

/// As [`certificate_summary`], for the first certificate of a PEM file.
pub fn pem_certificate_summary(pem: &[u8]) -> Result<CertSummary, CtError> {
    let bad = |e: String| CtError::Malformed(format!("PEM certificate: {e}"));
    let (_, block) = parse_x509_pem(pem).map_err(|e| bad(e.to_string()))?;
    if block.label != "CERTIFICATE" {
        return Err(bad(format!("found {}", block.label)));
    }
    let (_, cert) = X509Certificate::from_der(&block.contents).map_err(|e| bad(e.to_string()))?;
    Ok(summary(&cert.tbs_certificate))
}

/// What a certificate request asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestSummary {
    /// SHA-256 of the DER `SubjectPublicKeyInfo`, the same as in the certificate.
    pub public_key_sha256: [u8; 32],
    /// As [`certificate_dns_names`].
    pub names: Vec<(String, bool)>,
}

/// The key and names of a PEM certificate request. An authority may add or leave out names.
pub fn pem_request_summary(pem: &[u8]) -> Result<RequestSummary, CtError> {
    let bad = |e: String| CtError::Malformed(format!("PEM certificate request: {e}"));
    let (_, block) = parse_x509_pem(pem).map_err(|e| bad(e.to_string()))?;
    if !block.label.ends_with("CERTIFICATE REQUEST") {
        return Err(bad(format!("found {}", block.label)));
    }
    let (_, r) =
        X509CertificationRequest::from_der(&block.contents).map_err(|e| bad(e.to_string()))?;
    let info = &r.certification_request_info;
    let mut names: Vec<String> = Vec::new();
    for cn in info.subject.iter_common_name() {
        names.push(cn.as_str().map_err(|e| bad(e.to_string()))?.to_owned());
    }
    for e in r.requested_extensions().into_iter().flatten() {
        match e {
            ParsedExtension::SubjectAlternativeName(san) => {
                for n in &san.general_names {
                    match n {
                        GeneralName::DNSName(s) => names.push((*s).to_owned()),
                        GeneralName::Invalid(..) => return Err(bad("unreadable name".into())),
                        _ => {}
                    }
                }
            }
            ParsedExtension::ParseError { error } => return Err(bad(error.to_string())),
            _ => {}
        }
    }
    Ok(RequestSummary {
        public_key_sha256: Sha256::digest(info.subject_pki.raw).into(),
        names: tidy(names),
    })
}

fn summary(tbs: &TbsCertificate<'_>) -> CertSummary {
    CertSummary {
        names: dns_names(tbs, usize::MAX),
        names_unreadable: match tbs.subject_alternative_name() {
            Ok(san) => san.is_some_and(|s| {
                let bad = |n: &GeneralName<'_>| matches!(n, GeneralName::Invalid(t, _) if t.0 == 2);
                s.value.general_names.iter().any(bad)
            }),
            Err(_) => true,
        },
        issuer: tbs.issuer().to_string(),
        issuer_der: tbs.issuer().as_raw().to_vec(),
        serial_hex: tbs
            .raw_serial()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        not_before: tbs.validity().not_before.timestamp(),
        not_after: tbs.validity().not_after.timestamp(),
        public_key_sha256: Sha256::digest(tbs.public_key().raw).into(),
    }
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

fn dns_names(tbs: &TbsCertificate<'_>, max: usize) -> Vec<(String, bool)> {
    let mut names = Vec::new();
    for cn in tbs.subject().iter_common_name() {
        if let Ok(s) = cn.as_str() {
            names.push(s.to_owned());
        }
        if names.len() >= max {
            break;
        }
    }
    if let Ok(Some(san)) = tbs.subject_alternative_name() {
        for gn in &san.value.general_names {
            if names.len() >= max {
                break;
            }
            if let GeneralName::DNSName(s) = gn {
                names.push((*s).to_owned());
            }
        }
    }
    tidy(names)
}

/// Lower case, without trailing dots, wildcards told apart, sorted and each once.
fn tidy(names: Vec<String>) -> Vec<(String, bool)> {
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
        assert_eq!(
            p.public_key_sha256, s.public_key_sha256,
            "one key in this log"
        );

        // The final certificate as the organisation has it, a chain in PEM form.
        let pem = |der: &[u8]| {
            use base64::Engine as _;
            let b = base64::engine::general_purpose::STANDARD.encode(der);
            format!("-----BEGIN CERTIFICATE-----\n{b}\n-----END CERTIFICATE-----\n")
        };
        let chain = pem(&es[0].der) + &pem(&es[2].der);
        assert_eq!(pem_certificate_summary(chain.as_bytes()).unwrap(), s);
        assert!(!s.names_unreadable);
        // A `dNSName` that is not text, in an otherwise readable certificate.
        let mut bad = es[0].clone();
        let at = bad
            .der
            .windows(13)
            .rposition(|w| w == b"\x82\x0bexample.com");
        bad.der[at.unwrap() + 2] = 0xff;
        assert!(certificate_summary(&bad).unwrap().names_unreadable);
        assert!(pem_certificate_summary(b"not a certificate").is_err());
        let key = chain.replace("CERTIFICATE", "PRIVATE KEY");
        assert!(pem_certificate_summary(key.as_bytes()).is_err());
        // Mock certificates share one key, so rcgen gives them the same serial; their issuers
        // (self-signed, named after the first name) differ.
        assert_ne!(p.issuer, s.issuer);
    }

    #[test]
    fn a_request_gives_the_key_and_names_of_its_certificate() {
        let names = ["example.com".to_owned(), "*.Example.com".to_owned()];
        let (request, certificate) = crate::mock::request_and_certificate(&names).unwrap();
        let asked = pem_request_summary(request.as_bytes()).unwrap();
        let got = pem_certificate_summary(certificate.as_bytes()).unwrap();
        assert_eq!(asked.public_key_sha256, got.public_key_sha256);
        assert_eq!(asked.names, got.names);
        assert_eq!(asked.names.len(), 2);
        assert!(pem_request_summary(certificate.as_bytes()).is_err());
        assert!(pem_certificate_summary(request.as_bytes()).is_err());
    }

    #[test]
    fn a_summary_has_the_names_beyond_the_limit_too() {
        let mut names: Vec<String> = (0..MAX_NAMES_PER_CERT + 50)
            .map(|i| format!("h{i}.filler.test"))
            .collect();
        names.push("www.example.com".into());
        let mut entries = vec![
            MockEntry {
                names: vec!["a.filler.test".into()],
                precert: false,
            };
            256
        ];
        entries[0].names = names;
        let log = MockLog::build("mock.example/many", &entries).unwrap();
        let e = &log.entries(0).unwrap().0[0];
        let has = |n: &[(String, bool)]| n.contains(&("www.example.com".into(), false));
        assert!(has(&certificate_summary(e).unwrap().names));
        assert!(!has(&certificate_dns_names(e).unwrap()));
    }
}
