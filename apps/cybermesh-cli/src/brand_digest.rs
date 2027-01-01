//! `cybermesh brand-digest`: the alerts of a `brand-watch` run, grouped and ranked.
//!
//! It only reads `alerts.jsonl`: every alert stays there, and nothing here changes what is
//! detected or how the engine scores a name. Names that belong together become one group (the
//! same registrable domain, the same domain name once digits, random parts and filler are taken
//! out, or the same brand, lure words and suffix with other words changing). A group's priority
//! comes from its names alone, and each reason is shown.
//!
//! Names under a suffix whose registry answers for unregistered names ([`WILDCARD_SUFFIXES`])
//! are counted apart: anyone can get a certificate for a name nobody registered there.

use std::cmp::Reverse;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use clap::Args;
use cybermesh_analysis::Engine;
use cybermesh_analysis::features::{HostParts, edit_distance, host_parts};
use cybermesh_protocol::FindingCode;
use serde::Serialize;

use crate::brand_watch::{Alert, AlertKind, Watched, fmt_utc, lookalike};
use crate::ct_watch::now_ms;
use crate::own_certs::{OwnKey, is_under};

/// Suffixes whose registry resolves names that are not registered. Checked by hand on
/// 2026-12-26: random unregistered names under `ph` and `net.ph` resolved to the same address.
const WILDCARD_SUFFIXES: &[&str] = &["ph"];

/// Words that lure pages put next to a brand.
const LURES: &[&str] = &[
    "account",
    "alert",
    "app",
    "auth",
    "bonus",
    "buscar",
    "card",
    "case",
    "claim",
    "confirm",
    "conta",
    "cuenta",
    "customer",
    "delivery",
    "device",
    "dispositivo",
    "encontrar",
    "find",
    "help",
    "invoice",
    "locate",
    "login",
    "logon",
    "mapa",
    "maps",
    "official",
    "online",
    "pay",
    "recover",
    "redeliver",
    "refund",
    "reset",
    "secure",
    "security",
    "seguridad",
    "service",
    "signin",
    "soporte",
    "suporte",
    "support",
    "suspend",
    "token",
    "track",
    "unlock",
    "update",
    "verif",
    "wallet",
];

const NEAR_MISS: &str = "near-miss spelling of the brand";

/// A near-miss word on at least this many registrable domains is an ordinary word (`finance`
/// for `binance`), not a misspelling.
const COMMON_WORD_DOMAINS: usize = 3;

/// Example names shown for a group in the text output.
const EXAMPLES: usize = 3;

#[derive(Args, Debug, Clone)]
pub struct BrandDigestArgs {
    /// The `alerts.jsonl` of a `brand-watch` run.
    #[arg(long, default_value = "brand-watch/alerts.jsonl")]
    pub alerts: PathBuf,
    /// The watched domains, as given to `brand-watch`.
    #[arg(long = "domain", required = true)]
    pub domains: Vec<String>,
    /// The extra brand tokens, as given to `brand-watch`.
    #[arg(long = "brand-token")]
    pub tokens: Vec<String>,
    /// Only alerts found in the last N hours; 0 for all.
    #[arg(long, default_value_t = 24)]
    pub hours: u64,
    /// Groups to list; 0 for all.
    #[arg(long, default_value_t = 10)]
    pub top: usize,
    /// Print JSON, with every name of each listed group.
    #[arg(long)]
    pub json: bool,
}

/// Why a name has its priority: points and a short reason.
pub type Reason = (i32, &'static str);

/// A name with the reasons for its priority and its campaign ([`campaign`]).
struct Ranked {
    name: Name,
    why: Vec<Reason>,
    campaign: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Name {
    pub name: String,
    pub priority: i32,
    pub risk_score_bp: u16,
}

#[derive(Debug, Serialize)]
pub struct Group {
    pub key: String,
    pub priority: i32,
    pub reasons: Vec<Reason>,
    pub certificates: usize,
    /// Registrable domains in the group.
    pub domains: usize,
    pub first_logged_ms: u64,
    pub last_logged_ms: u64,
    /// Highest priority first.
    pub names: Vec<Name>,
}

#[derive(Debug, Serialize)]
pub struct Digest {
    pub alerts: usize,
    pub groups_total: usize,
    pub groups: Vec<Group>,
    /// Groups not listed whose priority equals or exceeds that of the last one listed.
    pub left_out_as_high: usize,
    /// Names under a suffix that resolves unregistered names.
    pub wildcard_suffix: Option<Group>,
    /// Certificates for the watched domains that the signed list does not sign for, as
    /// brand-watch reported them.
    pub unauthorised: Vec<String>,
    pub own_certificates: usize,
    pub own_names: BTreeSet<String>,
}

/// Longest run of one repeated character.
fn longest_run(s: &str) -> usize {
    let (mut best, mut run, mut last) = (0, 0, None);
    for c in s.chars() {
        run = if last == Some(c) { run + 1 } else { 1 };
        last = Some(c);
        best = best.max(run);
    }
    best
}

/// A part that looks made by a machine: long and mostly hexadecimal with digits, or with many
/// digits among letters.
fn machine_made(part: &str) -> bool {
    let digits = part.bytes().filter(u8::is_ascii_digit).count();
    let hex = part.bytes().all(|b| b.is_ascii_hexdigit());
    let letters = part.len() - digits;
    (part.len() >= 8 && hex && digits >= 2) || (part.len() >= 12 && digits >= 4 && letters >= 4)
}

/// `label` without what varies between generated names: machine-made parts become `*`, digits
/// `#`, and a run of one character is cut to one.
fn template(label: &str) -> String {
    label
        .split('-')
        .map(|p| {
            if machine_made(p) {
                return "*".to_owned();
            }
            let mut out = String::new();
            for c in p.chars() {
                let c = if c.is_ascii_digit() { '#' } else { c };
                let repeated = out.ends_with(c) && (c == '#' || longest_run(p) >= 4);
                if !repeated {
                    out.push(c);
                }
            }
            out
        })
        .collect::<Vec<_>>()
        .join("-")
}

/// How a brand token sits in a label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    None,
    /// Inside a longer word.
    Inside,
    /// At the start or end of a longer word.
    Edge,
    /// Split in two by a hyphen.
    Split,
    /// The rest of the word is digits or a lure word.
    Lured,
    /// A whole word between hyphens.
    Word,
}

fn fit(label: &str, tokens: &[String]) -> Fit {
    let mut best = Fit::None;
    for t in tokens {
        for w in label.split('-') {
            let f = if w == t {
                Fit::Word
            } else if let Some(rest) = w
                .strip_prefix(t.as_str())
                .or_else(|| w.strip_suffix(t.as_str()))
            {
                if rest.bytes().all(|b| b.is_ascii_digit())
                    || LURES
                        .iter()
                        .any(|l| rest.starts_with(l) || rest.ends_with(l))
                {
                    Fit::Lured
                } else {
                    Fit::Edge
                }
            } else if w.contains(t.as_str()) {
                Fit::Inside
            } else {
                Fit::None
            };
            best = best.max(f);
        }
        // The token split by a hyphen: `pay-pal-login` for `paypal`.
        let words: Vec<&str> = label.split('-').collect();
        let split = words.windows(2).any(|w| w.concat() == *t);
        if split {
            best = best.max(Fit::Split);
        } else if best == Fit::None && words.len() > 1 && words.concat().contains(t.as_str()) {
            best = Fit::Inside;
        }
    }
    best
}

/// The lure words of a name, outside the brand's own token and the public suffix.
fn lure_words(p: &HostParts<'_>, tokens: &[String]) -> Vec<&'static str> {
    let mut rest = p.host[..p.host.len() - p.suffix.len()].to_owned();
    for t in tokens {
        rest = rest.replace(t.as_str(), "-");
    }
    LURES.iter().copied().filter(|l| rest.contains(l)).collect()
}

/// What names of one campaign share when their other words change: the brand and how it
/// appears, the lure words and the suffix. `paypal-login-red.top` and `paypal-login-blue.top`
/// give the same. None without a lure word: a brand and a suffix alone do not tie names together.
fn campaign(
    p: &HostParts<'_>,
    codes: &[FindingCode],
    tokens: &[String],
    ordinary: bool,
) -> Option<String> {
    let lures = lure_words(p, tokens);
    if lures.is_empty() {
        return None;
    }
    // The longest token, so that `appleid` is not taken for `apple`.
    let token_in = |labels: &[&str]| {
        tokens
            .iter()
            .filter_map(|t| {
                let f = labels
                    .iter()
                    .map(|l| fit(l, std::slice::from_ref(t)))
                    .max()?;
                (f != Fit::None).then_some((t.len(), t, f))
            })
            .max()
    };
    let inside = |f| {
        if f == Fit::Inside {
            " inside a word"
        } else {
            ""
        }
    };
    let brand = if let Some((_, t, f)) = token_in(&[p.registrable_label]) {
        format!("{t}{}", inside(f))
    } else if let Some((_, t, f)) = token_in(&p.subdomain_labels) {
        format!("{t} in the subdomain{}", inside(f))
    } else if codes.contains(&FindingCode::IdnHomograph) {
        "other letters".to_owned()
    } else if ordinary {
        "ordinary word".to_owned()
    } else {
        "near miss".to_owned()
    };
    Some(format!("{brand} + {} .{}", lures.join(" "), p.suffix))
}

/// The priority of one name, with the reasons.
pub fn priority(name: &str, codes: &[FindingCode], tokens: &[String]) -> (i32, Vec<Reason>) {
    let mut r: Vec<Reason> = Vec::new();
    let Some(p) = host_parts(name) else {
        return (0, r);
    };
    let sub: Vec<&str> = p
        .subdomain_labels
        .iter()
        .copied()
        .filter(|l| *l != "www")
        .collect();
    if codes.contains(&FindingCode::IdnHomograph) {
        r.push((60, "looks like the brand in other letters"));
    }
    match fit(p.registrable_label, tokens) {
        Fit::Word => r.push((50, "brand is a word of the domain")),
        Fit::Lured => r.push((50, "brand joined to a lure word or number")),
        Fit::Split => r.push((40, "brand split by a hyphen in the domain")),
        Fit::Edge => r.push((25, "brand starts or ends a word of the domain")),
        Fit::Inside => r.push((5, "brand inside a longer word")),
        Fit::None => match sub
            .iter()
            .map(|l| fit(l, tokens))
            .max()
            .unwrap_or(Fit::None)
        {
            Fit::Word | Fit::Lured | Fit::Split => r.push((35, "brand is a word of the subdomain")),
            Fit::Edge => r.push((10, "brand starts or ends a word of the subdomain")),
            Fit::Inside => r.push((0, "brand inside a word of the subdomain")),
            Fit::None if codes.contains(&FindingCode::BrandLookalike) => {
                r.push((25, NEAR_MISS));
            }
            Fit::None => {}
        },
    }
    let lures = lure_words(&p, tokens).len();
    if lures > 0 {
        r.push((i32::try_from(lures.min(3)).unwrap_or(3) * 12, "lure words"));
    }
    if cybermesh_analysis::scoring::SUSPICIOUS_TLDS
        .contains(&p.suffix.rsplit('.').next().unwrap_or_default())
    {
        r.push((8, "often-abused suffix"));
    }
    if sub.len() >= 4 {
        r.push((-20, "deep subdomain"));
    }
    if sub.iter().any(|l| l.split('-').any(machine_made)) {
        r.push((-15, "machine-made subdomain"));
    }
    if longest_run(name) >= 4 {
        r.push((-25, "filler letters"));
    }
    (r.iter().map(|x| x.0).sum(), r)
}

fn is_wildcard(suffix: &str) -> bool {
    WILDCARD_SUFFIXES
        .iter()
        .any(|w| suffix == *w || suffix.strip_suffix(w).is_some_and(|s| s.ends_with('.')))
}

/// `s` with letters and digits that look alike made the same.
fn look_alike_form(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'l' | '1' | 'j' => 'i',
            '0' => 'o',
            '5' => 's',
            c => c,
        })
        .collect::<String>()
        .replace("rn", "m")
        .replace("vv", "w")
}

/// The words of `name` that are near-miss spellings of a token, as the engine compares them.
fn near_misses(name: &str, tokens: &[String]) -> BTreeSet<String> {
    name.split(['.', '-'])
        .filter(|w| {
            tokens
                .iter()
                .any(|t| w.len().abs_diff(t.len()) <= 2 && (1..=2).contains(&edit_distance(w, t)))
        })
        .map(str::to_owned)
        .collect()
}

/// A group while it is built.
#[derive(Default)]
struct Building {
    priority: Option<i32>,
    reasons: Vec<Reason>,
    /// The campaign of the name that sets the priority.
    campaign: Option<String>,
    /// Alert number and time logged: one certificate can carry names of several groups.
    certificates: BTreeMap<usize, u64>,
    names: BTreeMap<String, Name>,
}

impl Building {
    /// Adds the names that alert number `i` has for this group.
    fn add(&mut self, i: usize, logged_ms: u64, names: Vec<Ranked>) {
        self.certificates.insert(i, logged_ms);
        for r in names {
            if self.priority.is_none_or(|p| r.name.priority > p) {
                self.priority = Some(r.name.priority);
                self.reasons = r.why;
                self.campaign = r.campaign;
            }
            self.names.insert(r.name.name.clone(), r.name);
        }
    }

    fn absorb(&mut self, other: Self) {
        if other.priority > self.priority {
            self.priority = other.priority;
            self.reasons = other.reasons;
        }
        self.certificates.extend(other.certificates);
        self.names.extend(other.names);
    }

    fn finish(self, key: String) -> Group {
        let mut names: Vec<Name> = self.names.into_values().collect();
        names.sort_by(|x, y| (Reverse(x.priority), &x.name).cmp(&(Reverse(y.priority), &y.name)));
        Group {
            key,
            priority: self.priority.unwrap_or_default(),
            reasons: self.reasons,
            certificates: self.certificates.len(),
            domains: names
                .iter()
                .map(|n| registrable(&n.name))
                .collect::<BTreeSet<_>>()
                .len(),
            first_logged_ms: self.certificates.values().copied().min().unwrap_or(0),
            last_logged_ms: self.certificates.values().copied().max().unwrap_or(0),
            names,
        }
    }
}

fn registrable(name: &str) -> &str {
    host_parts(name).map_or(name, |p| p.registrable)
}

/// Joins groups of one campaign. A group keeps its own key unless it is joined with another.
fn join_campaigns(groups: BTreeMap<String, Building>) -> Vec<Group> {
    let mut out = Vec::new();
    let mut campaigns: BTreeMap<String, (String, Building)> = BTreeMap::new();
    for (key, b) in groups {
        let Some(c) = b.campaign.clone() else {
            out.push(b.finish(key));
            continue;
        };
        match campaigns.entry(c.clone()) {
            Entry::Vacant(e) => {
                e.insert((key, b));
            }
            Entry::Occupied(mut e) => {
                let (k, first) = e.get_mut();
                *k = c;
                first.absorb(b);
            }
        }
    }
    out.extend(campaigns.into_values().map(|(k, b)| b.finish(k)));
    out
}

/// Groups and ranks `alerts` for one organisation. `top` 0 keeps every group.
pub fn digest<'a>(
    engine: &Engine,
    watched: &Watched,
    alerts: impl Iterator<Item = &'a Alert>,
    top: usize,
) -> Digest {
    let mut groups: BTreeMap<String, Building> = BTreeMap::new();
    let mut wild = Building::default();
    let mut d = Digest {
        alerts: 0,
        groups_total: 0,
        groups: Vec::new(),
        left_out_as_high: 0,
        wildcard_suffix: None,
        unauthorised: Vec::new(),
        own_certificates: 0,
        own_names: BTreeSet::new(),
    };
    let alerts: Vec<&Alert> = alerts.collect();
    let mut domains_with: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for n in alerts.iter().flat_map(|a| &a.lookalike_names) {
        if let Some(p) = host_parts(n) {
            for w in near_misses(n, &watched.brand.tokens) {
                domains_with.entry(w).or_default().insert(p.registrable);
            }
        }
    }
    let common = |n: &str| {
        let w = near_misses(n, &watched.brand.tokens);
        let disguised = |x: &String| {
            let f = look_alike_form(x);
            watched.brand.tokens.iter().any(|t| look_alike_form(t) == f)
        };
        !w.is_empty()
            && !w.iter().any(disguised)
            && w.iter().all(|x| {
                domains_with
                    .get(x)
                    .is_some_and(|d| d.len() >= COMMON_WORD_DOMAINS)
            })
    };
    for (i, a) in alerts.into_iter().enumerate() {
        if a.kind == AlertKind::Unauthorised {
            // Its `OWN` or `LOOKALIKE` alert, if there is one, is counted below.
            let ours = |k: &OwnKey| k.names.iter().any(|n| is_under(&watched.owned, n));
            if a.own_key.as_ref().is_some_and(ours) {
                d.alerts += 1;
                d.unauthorised.push(a.text.clone());
            }
            continue;
        }
        // Names on this certificate for this brand, by group: a certificate can carry several.
        let mut by_key: BTreeMap<Option<String>, Vec<Ranked>> = BTreeMap::new();
        for n in &a.lookalike_names {
            let Some((bp, codes)) = lookalike(engine, watched, n) else {
                continue;
            };
            let Some(p) = host_parts(n) else { continue };
            let (mut priority, mut why) = priority(n, &codes, &watched.brand.tokens);
            let ordinary = why.iter().any(|r| r.1 == NEAR_MISS) && common(n);
            if ordinary {
                let r = (-40, "an ordinary word on several domains");
                priority += r.0;
                why.push(r);
            }
            // No key: counted apart, not ranked.
            let key = (!is_wildcard(p.suffix))
                .then(|| format!("{}.{}", template(p.registrable_label), p.suffix));
            by_key.entry(key).or_default().push(Ranked {
                campaign: campaign(&p, &codes, &watched.brand.tokens, ordinary),
                name: Name {
                    name: n.clone(),
                    priority,
                    risk_score_bp: bp,
                },
                why,
            });
        }
        let own: Vec<&String> = a.own_names.iter().filter(|n| watched.is_owned(n)).collect();
        if by_key.is_empty() && own.is_empty() {
            continue;
        }
        d.alerts += 1;
        // Also when the certificate carries a lookalike: that one is the most worth asking about.
        if !own.is_empty() {
            d.own_certificates += 1;
            d.own_names.extend(own.into_iter().cloned());
        }
        for (key, names) in by_key {
            let b = match key {
                Some(k) => groups.entry(k).or_default(),
                None => &mut wild,
            };
            b.add(i, a.logged_ms, names);
        }
    }
    d.groups = join_campaigns(groups);
    d.groups_total = d.groups.len();
    d.groups.sort_by_key(|g| {
        (
            Reverse(g.priority),
            Reverse(g.last_logged_ms),
            g.key.clone(),
        )
    });
    if top > 0 && d.groups.len() > top {
        let last = d.groups[top - 1].priority;
        d.left_out_as_high = d.groups[top..]
            .iter()
            .filter(|g| g.priority >= last)
            .count();
        d.groups.truncate(top);
    }
    if !wild.names.is_empty() {
        d.wildcard_suffix = Some(wild.finish("names under .ph".to_owned()));
    }
    d
}

fn load(path: &Path, since_ms: u64) -> Result<Vec<Alert>> {
    let f = File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut out = Vec::new();
    let mut lines = BufReader::new(f).lines().enumerate().peekable();
    while let Some((i, line)) = lines.next() {
        let line = line?;
        match serde_json::from_str::<Alert>(&line) {
            Ok(a) if a.seen_ms >= since_ms => out.push(a),
            Ok(_) => {}
            // brand-watch may be writing the last line right now.
            Err(_) if lines.peek().is_none() => {}
            Err(e) => bail!("{} line {}: {e}", path.display(), i + 1),
        }
    }
    Ok(out)
}

/// The group's first names, each on another domain, and its counts.
fn group_line(g: &Group) -> String {
    let mut seen = BTreeSet::new();
    let names: Vec<&str> = g
        .names
        .iter()
        .map(|n| n.name.as_str())
        .filter(|n| seen.insert(registrable(n)))
        .take(EXAMPLES)
        .collect();
    let more = g.names.len() - names.len();
    let s = |n: usize| if n == 1 { "" } else { "s" };
    format!(
        "{}{} ({} domain{}, {} certificate{}, last {})",
        names.join(" "),
        if more > 0 {
            format!(" +{more} more name{}", s(more))
        } else {
            String::new()
        },
        g.domains,
        s(g.domains),
        g.certificates,
        s(g.certificates),
        fmt_utc(g.last_logged_ms)
    )
}

fn render(d: &Digest) -> String {
    let mut o = String::new();
    if !d.unauthorised.is_empty() {
        o += &format!(
            "CHECK FIRST: {} certificates for your own domains that your signed list does not sign for\n",
            d.unauthorised.len()
        );
        for t in &d.unauthorised {
            o += &format!("  {t}\n");
        }
        o.push('\n');
    }
    o += &format!(
        "{} alerts in {} groups; showing {}\n",
        d.alerts,
        d.groups_total,
        d.groups.len()
    );
    for (i, g) in d.groups.iter().enumerate() {
        let why: Vec<&str> = g.reasons.iter().map(|r| r.1).collect();
        o += &format!(
            "{:>3}. [{}] {}\n     {}\n",
            i + 1,
            g.priority,
            group_line(g),
            why.join("; ")
        );
    }
    o += &format!(
        "\nNot shown: {} groups, {} of them with a priority equal to or higher than the last one shown\n",
        d.groups_total - d.groups.len(),
        d.left_out_as_high
    );
    if let Some(g) = &d.wildcard_suffix {
        o += &format!(
            "\nUnder .ph, where unregistered names resolve too (not ranked): {}\n",
            group_line(g)
        );
    }
    if d.own_certificates > 0 {
        o += &format!(
            "\nYour own domains: {} certificates for {} names\n",
            d.own_certificates,
            d.own_names.len()
        );
    }
    o
}

pub fn run(a: &BrandDigestArgs) -> Result<()> {
    let watched = Watched::new(&a.domains, &a.tokens)?;
    let since = if a.hours == 0 {
        0
    } else {
        now_ms().saturating_sub(a.hours.saturating_mul(3_600_000))
    };
    let alerts = load(&a.alerts, since)?;
    let d = digest(&watched.engine(), &watched, alerts.iter(), a.top);
    if a.json {
        println!("{}", serde_json::to_string(&d)?);
    } else {
        print!("{}", render(&d));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn acme() -> Watched {
        Watched::new(&["acmecorp.com".to_owned()], &[]).unwrap()
    }

    fn alert(t: u64, look: &[&str], own: &[&str]) -> Alert {
        let v = |x: &[&str]| x.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        Alert {
            kind: if look.is_empty() {
                AlertKind::Own
            } else {
                AlertKind::Lookalike
            },
            text: String::new(),
            lookalike_names: v(look),
            own_names: v(own),
            names: Vec::new(),
            names_total: look.len() + own.len(),
            issuer: String::new(),
            serial: t.to_string(),
            cert_key: t.to_string(),
            not_before: 0,
            not_after: 0,
            log: String::new(),
            index: t,
            precert: false,
            logged_ms: t,
            seen_ms: t,
            risk_score_bp: 0,
            codes: Vec::new(),
            own_key: None,
            confirmed_by: None,
        }
    }

    fn run_on(alerts: &[Alert], top: usize) -> Digest {
        let w = acme();
        digest(&w.engine(), &w, alerts.iter(), top)
    }

    #[test]
    fn a_lure_domain_ranks_above_an_embedded_and_a_generated_name() {
        let d = run_on(
            &[
                alert(3, &["x.a1b2c3d4e5.q.r.s.acmecorp77.example.net"], &[]),
                alert(2, &["myacmecorpus.com"], &[]),
                alert(1, &["acmecorp-login.com"], &[]),
            ],
            0,
        );
        let keys: Vec<&str> = d.groups.iter().map(|g| g.key.as_str()).collect();
        assert_eq!(keys[0], "acmecorp-login.com");
        assert_eq!(d.groups_total, 3);
        assert!(d.groups[0].reasons.iter().any(|r| r.1 == "lure words"));
    }

    #[test]
    fn generated_domains_and_subdomains_of_one_domain_are_one_group() {
        let d = run_on(
            &[
                alert(1, &["acmecorp-1234.com"], &[]),
                alert(2, &["www.acmecorp-98.com"], &[]),
                alert(3, &["acmecorp.evil.net"], &[]),
                alert(4, &["login.acmecorp.evil.net"], &[]),
            ],
            0,
        );
        assert_eq!(d.groups_total, 2);
        assert!(
            d.groups
                .iter()
                .all(|g| g.certificates == 2 && g.names.len() == 2)
        );
    }

    #[test]
    fn an_ordinary_word_close_to_the_brand_is_not_a_misspelling() {
        let d = run_on(
            &[
                alert(1, &["acmecore.one.com"], &[]),
                alert(2, &["acmecore.two.com"], &[]),
                alert(3, &["acmecore.six.com"], &[]),
                alert(4, &["acmecorq.com"], &[]),
            ],
            0,
        );
        assert_eq!(d.groups[0].key, "acmecorq.com");
        assert!(d.groups[1..].iter().all(|g| g.priority < 0));
    }

    #[test]
    fn a_disguised_spelling_on_many_domains_is_not_an_ordinary_word() {
        let d = run_on(
            &[
                alert(1, &["acmec0rp.one.com"], &[]),
                alert(2, &["acmec0rp.two.com"], &[]),
                alert(3, &["acmec0rp.six.com"], &[]),
            ],
            0,
        );
        assert_eq!(d.groups_total, 3);
        assert!(d.groups.iter().all(|g| g.priority > 0));
    }

    #[test]
    fn one_campaign_with_changing_words_does_not_crowd_out_another_site() {
        let words = [
            "red", "blue", "green", "black", "white", "pink", "gold", "grey", "brown", "cyan",
            "lime", "navy",
        ];
        let mut alerts = vec![alert(1, &["paypal-secure.top"], &[])];
        for (t, w) in (2..).zip(words) {
            alerts.push(alert(t, &[&format!("paypal-login-{w}.top")], &[]));
        }
        let w = Watched::new(&["paypal.com".to_owned()], &[]).unwrap();
        let d = digest(&w.engine(), &w, alerts.iter(), 10);
        let listed = |n: &str| d.groups.iter().any(|g| g.names.iter().any(|x| x.name == n));
        assert!(listed("paypal-secure.top"));
        assert_eq!(d.groups_total, 2);
        assert_eq!(
            (d.groups[0].certificates, d.groups[0].names.len()),
            (12, 12)
        );
    }

    #[test]
    fn a_campaign_joins_only_the_same_brand_lure_words_and_suffix() {
        let d = run_on(
            &[
                alert(1, &["acmecorp-login-red.top"], &[]),
                alert(2, &["blue-acmecorp-login.top"], &[]),
                // Each differs in one thing: suffix, lure word, how the brand appears.
                alert(3, &["acmecorp-login-red.xyz"], &[]),
                alert(4, &["acmecorp-verify-red.top"], &[]),
                alert(5, &["acmecorp-login-secure.top"], &[]),
                alert(6, &["acmecorq-login-red.top"], &[]),
                alert(7, &["acmecorp.login-red.top"], &[]),
                // No lure word: nothing but the brand and the suffix in common.
                alert(8, &["acmecorp-red.top"], &[]),
                alert(9, &["acmecorp-blue.top"], &[]),
            ],
            0,
        );
        assert_eq!(d.groups_total, 8);
        let g = d.groups.iter().find(|g| g.domains == 2).unwrap();
        assert_eq!(g.key, "acmecorp + login .top");
        assert_eq!((g.names.len(), g.certificates), (2, 2));
    }

    #[test]
    fn a_certificate_with_two_names_of_a_campaign_counts_once() {
        let names = ["acmecorp-login-red.top", "acmecorp-login-blue.top"];
        let d = run_on(&[alert(1, &names, &[])], 0);
        assert_eq!((d.groups_total, d.groups[0].certificates), (1, 1));
        assert_eq!(d.groups[0].domains, 2);
    }

    #[test]
    fn groups_left_out_with_an_equal_priority_are_always_counted() {
        let alerts = [
            alert(1, &["acmecorp-login.com"], &[]),
            alert(2, &["acmecorp-support.com"], &[]),
            alert(3, &["acmecorp-verify.com"], &[]),
            alert(4, &["myacmecorpus.com"], &[]),
        ];
        let d = run_on(&alerts, 1);
        assert_eq!((d.groups_total, d.left_out_as_high), (4, 2));
        assert!(render(&d).contains("Not shown: 3 groups, 2 of them"));
        let d = run_on(&alerts, 3);
        assert_eq!(d.left_out_as_high, 0);
        assert!(render(&d).contains("Not shown: 1 groups, 0 of them"));
        assert!(render(&run_on(&alerts, 0)).contains("Not shown: 0 groups, 0 of them"));
    }

    #[test]
    fn a_brand_split_by_a_hyphen_ranks_above_one_inside_a_word() {
        let t = ["paypal".to_owned()];
        assert_eq!(fit("pay-pal-login", &t), Fit::Split);
        assert_eq!(fit("bodhipay-pal", &t), Fit::Inside);
        assert_eq!(fit("paypal2", &t), Fit::Lured);
        assert_eq!(fit("paypalo", &t), Fit::Edge);
    }

    #[test]
    fn different_sites_stay_apart() {
        let d = run_on(
            &[
                alert(1, &["acmecorp-login.com"], &[]),
                alert(2, &["acmecorp-login.net"], &[]),
                alert(3, &["acmecorp-support.com"], &[]),
            ],
            0,
        );
        assert_eq!(d.groups_total, 3);
    }

    #[test]
    fn wildcard_suffix_names_are_counted_apart_and_not_dropped() {
        let d = run_on(
            &[
                alert(1, &["acmecorp-login.ph"], &[]),
                alert(2, &["acmecorp-verify.com.ph"], &[]),
                alert(3, &["acmecorp-login.com"], &[]),
            ],
            0,
        );
        assert_eq!((d.alerts, d.groups_total), (3, 1));
        let w = d.wildcard_suffix.unwrap();
        assert_eq!((w.certificates, w.names.len()), (2, 2));
        assert!(!is_wildcard("alph"));
    }

    #[test]
    fn an_own_name_on_a_lookalike_certificate_is_reported() {
        let w = acme();
        let a = [alert(1, &["acmecorp-login.top"], &["vpn.acmecorp.com"])];
        let d = digest(&w.engine(), &w, a.iter(), 10);
        assert_eq!((d.alerts, d.groups_total, d.own_certificates), (1, 1, 1));
        assert!(d.own_names.contains("vpn.acmecorp.com"));
    }

    #[test]
    fn unauthorised_certificates_come_first_and_are_counted_once() {
        let own = alert(1, &[], &["vpn.acmecorp.com"]);
        let report = |name: &str| Alert {
            kind: AlertKind::Unauthorised,
            text: format!("UNAUTHORISED {name}"),
            own_key: Some(OwnKey {
                public_key_sha256: cybermesh_crypto::Digest::of(b"key"),
                names: BTreeSet::from([name.to_owned()]),
            }),
            ..own.clone()
        };
        let lure = alert(2, &["acmecorp-login.com"], &[]);
        let d = run_on(
            &[
                own.clone(),
                lure,
                report("*.acmecorp.com"),
                report("www.other.example"),
            ],
            0,
        );
        assert_eq!(d.unauthorised, vec!["UNAUTHORISED *.acmecorp.com"]);
        assert_eq!((d.alerts, d.own_certificates, d.groups_total), (3, 1, 1));
        assert!(render(&d).starts_with("CHECK FIRST: 1 certificates"));
        assert!(!render(&run_on(&[own], 0)).contains("CHECK FIRST"));
    }

    #[test]
    fn own_certificates_are_not_ranked_and_top_limits_what_is_listed() {
        let d = run_on(
            &[
                alert(1, &[], &["vpn.acmecorp.com"]),
                alert(2, &["acmecorp-login.com"], &[]),
                alert(3, &["acmecorp.evil.net"], &[]),
                alert(4, &["unrelated.org"], &[]),
            ],
            1,
        );
        assert_eq!(
            (d.alerts, d.own_certificates, d.groups_total, d.groups.len()),
            (3, 1, 2, 1)
        );
        assert!(render(&d).contains("1 certificates for 1 names"));
    }

    #[test]
    fn a_partly_written_last_line_is_skipped_and_a_bad_line_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.jsonl");
        let good = serde_json::to_string(&alert(5, &["acmecorp-login.com"], &[])).unwrap();
        std::fs::write(&p, format!("{good}\n{{\"kind\":")).unwrap();
        assert_eq!(load(&p, 0).unwrap().len(), 1);
        assert_eq!(load(&p, 6).unwrap().len(), 0);
        std::fs::write(&p, format!("{{bad\n{good}\n")).unwrap();
        assert!(load(&p, 0).is_err());
    }
}
