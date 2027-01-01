//! Which CT log operators a `brand-watch` run covers completely.
//!
//! Chrome, Firefox and Safari accept a publicly trusted certificate only with signed receipts
//! (SCTs) from logs of at least two different operators. So if every log of all operators but
//! one is followed, each certificate these browsers accept is in a followed log: two different
//! operators cannot both be the one left out. Nothing less gives that. It rests on two
//! conditions that cannot be checked here: a log publishes what it signed a receipt for, and
//! the table below has every log that the browsers accept.
//!
//! The table (`datasets/ct-logs/log-operators.json`) comes from the log lists of Chrome (which
//! Firefox uses too) and Safari. It leaves out logs that take no new certificates.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, bail};
use cybermesh_analysis::CtLogInfo;
use serde::{Deserialize, Serialize};

use crate::brand_watch::fmt_utc;

const TABLE: &str = include_str!("../../../datasets/ct-logs/log-operators.json");
const STATIC_LOGS: &str = include_str!("../../../datasets/ct-logs/public-static-ct-logs.json");
const CLASSIC_LOGS: &str = include_str!("../../../datasets/ct-logs/public-rfc6962-ct-logs.json");

/// The operators that are followed if nothing else is asked for (docs/brand-watch.md, "How the
/// default logs were chosen").
const DEFAULT_OPERATORS: [&str; 2] = ["Geomys", "Let's Encrypt"];

/// The operator that `--full-coverage` leaves out: the one whose logs are the largest to
/// download.
const LEFT_OUT: &str = "Sectigo";

/// Chrome stops requiring receipts when its own log list is this old (days), since logs come
/// and go. An older table says too little about what browsers accept today.
const TABLE_MAX_AGE_DAYS: u64 = 70;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    lists: Vec<List>,
    operators: Vec<Operator>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    #[allow(dead_code)]
    name: String,
    #[allow(dead_code)]
    url: String,
    #[allow(dead_code)]
    version: String,
    /// `YYYY-MM-DD`.
    date: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Operator {
    name: String,
    logs: Vec<Shard>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Shard {
    log_id: String,
    /// The log takes only certificates that expire before this day (`YYYY-MM-DD`).
    expires_before: String,
}

impl Operator {
    /// The logs that a certificate valid at `today` can be in. The others get no new ones.
    fn current<'a>(&'a self, today: &'a str) -> impl Iterator<Item = &'a str> {
        self.logs
            .iter()
            .filter(move |l| today < l.expires_before.as_str())
            .map(|l| l.log_id.as_str())
    }
}

fn table() -> Result<Table> {
    serde_json::from_str(TABLE).context("built-in table of log operators")
}

fn day(ms: u64) -> String {
    fmt_utc(ms).chars().take(10).collect()
}

/// Every log the program knows: the static and the classic list.
pub fn known_logs() -> Result<Vec<CtLogInfo>> {
    let mut all: Vec<CtLogInfo> =
        serde_json::from_str(STATIC_LOGS).context("built-in list of static logs")?;
    all.extend(
        serde_json::from_str::<Vec<CtLogInfo>>(CLASSIC_LOGS)
            .context("built-in list of classic logs")?,
    );
    Ok(all)
}

fn logs_of(now_ms: u64, wanted: impl Fn(&str) -> bool) -> Result<Vec<CtLogInfo>> {
    let (table, today) = (table()?, day(now_ms));
    let known = known_logs()?;
    let mut out = Vec::new();
    for op in table.operators.iter().filter(|o| wanted(&o.name)) {
        for id in op.current(&today) {
            let l = known.iter().find(|l| l.log_id == id);
            out.push(
                l.with_context(|| format!("log {id} is in no list"))?
                    .clone(),
            );
        }
    }
    if out.is_empty() {
        bail!(
            "every built-in CT log has closed: this version is too old. Update it, or give a \
             log list with --logs"
        );
    }
    Ok(out)
}

/// The logs followed by default: all current logs of [`DEFAULT_OPERATORS`].
pub fn default_logs(now_ms: u64) -> Result<Vec<CtLogInfo>> {
    logs_of(now_ms, |o| DEFAULT_OPERATORS.contains(&o))
}

/// All current logs of every operator but [`LEFT_OUT`].
pub fn full_coverage_logs(now_ms: u64) -> Result<Vec<CtLogInfo>> {
    logs_of(now_ms, |o| o != LEFT_OUT)
}

/// What the followed logs cover, for `status.json` and the start of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    /// The date of the older of the browsers' log lists this is based on.
    pub lists_of: String,
    /// Operators with every current log followed.
    pub complete: Vec<String>,
    /// The others, with the current logs that are not followed. An operator without any log
    /// that is known to take new certificates is here too: it may have new ones.
    pub incomplete: BTreeMap<String, Vec<String>>,
    /// The lists are too old to say what browsers accept now.
    pub outdated: bool,
    /// Whether at most one operator is incomplete and the lists are not outdated: then a certificate that Chrome, Firefox or
    /// Safari accepts is in a followed log, under the conditions in docs/brand-watch.md.
    pub all_but_one: bool,
}

impl Coverage {
    /// A log counts as followed if its key and origin are, whatever a list calls it.
    pub fn of(followed: &[CtLogInfo], now_ms: u64) -> Result<Self> {
        let (table, today) = (table()?, day(now_ms));
        let known = known_logs()?;
        let is_followed = |id: &str| {
            known.iter().filter(|k| k.log_id == id).any(|k| {
                followed
                    .iter()
                    .any(|f| f.public_key == k.public_key && f.origin == k.origin)
            })
        };
        let mut complete = Vec::new();
        let mut incomplete = BTreeMap::new();
        for op in &table.operators {
            let (have, missing): (Vec<&str>, Vec<&str>) =
                op.current(&today).partition(|id| is_followed(id));
            if missing.is_empty() && !have.is_empty() {
                complete.push(op.name.clone());
            } else {
                incomplete.insert(
                    op.name.clone(),
                    missing.into_iter().map(str::to_owned).collect(),
                );
            }
        }
        let lists_of = table
            .lists
            .into_iter()
            .map(|l| l.date)
            .min()
            .unwrap_or_default();
        let outdated = day(now_ms.saturating_sub(TABLE_MAX_AGE_DAYS * 86_400_000)) > lists_of;
        Ok(Self {
            lists_of,
            outdated,
            all_but_one: !outdated && incomplete.len() <= 1,
            complete,
            incomplete,
        })
    }

    /// One line for people. `current`: the scan keeps up with every followed log.
    pub fn describe(&self, current: bool) -> String {
        let total = self.complete.len() + self.incomplete.len();
        let mut s = format!(
            "coverage: all current logs of {} of {total} log operators",
            self.complete.len()
        );
        if !self.complete.is_empty() {
            s += &format!(" ({})", self.complete.join(", "));
        }
        s += &format!(", by the browsers' log lists of {}. ", self.lists_of);
        s += if self.outdated {
            "WARNING: these lists are old. Browsers may accept certificates from logs that are \
             not in them. Update cybermesh"
        } else if self.all_but_one && !current {
            "This is NOT full coverage now: a certificate in a log that is not current can be \
             missed until the scan has caught up"
        } else if self.all_but_one {
            "Browsers ask for receipts from two operators, so a new certificate that Chrome, \
             Firefox or Safari accepts is in a followed log, if the log published it"
        } else {
            "A certificate that is only in the logs of other operators is missed"
        };
        s
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use std::collections::BTreeSet;

    use super::*;

    const DAY: u64 = 86_400_000;
    /// 2027-01-01.
    const NOW: u64 = 1_798_761_600_000;

    fn ids(logs: &[CtLogInfo]) -> BTreeSet<&str> {
        logs.iter().map(|l| l.log_id.as_str()).collect()
    }

    #[test]
    fn every_log_of_the_table_is_listed_once_and_every_listed_static_log_is_in_it() {
        assert_eq!(day(NOW), "2027-01-01");
        let t = table().unwrap();
        let known = known_logs().unwrap();
        let mut in_table = BTreeSet::new();
        for l in t.operators.iter().flat_map(|o| &o.logs) {
            assert!(in_table.insert(l.log_id.as_str()), "{} twice", l.log_id);
            assert!(known.iter().any(|k| k.log_id == l.log_id), "{}", l.log_id);
            // Compared as text, so the form matters.
            assert_eq!(l.expires_before.len(), 10);
            assert!(
                known.iter().any(|k| k.log_id == l.log_id
                    && (k.description.contains(&l.expires_before)
                        || !k.description.contains("until before"))),
                "{}: the description gives another end",
                l.log_id
            );
        }
        for l in &known {
            assert!(
                in_table.contains(l.log_id.as_str()) || l.log_id.contains("2026"),
                "{} has no operator",
                l.log_id
            );
        }
        let names: BTreeSet<&str> = t.operators.iter().map(|o| o.name.as_str()).collect();
        assert_eq!(names.len(), t.operators.len());
        assert!(names.contains(LEFT_OUT));
        assert!(DEFAULT_OPERATORS.iter().all(|o| names.contains(o)));
    }

    #[test]
    fn full_coverage_leaves_out_one_operator_and_no_log_of_another() {
        let logs = full_coverage_logs(NOW).unwrap();
        let c = Coverage::of(&logs, NOW).unwrap();
        assert!(c.all_but_one);
        assert_eq!(c.incomplete.keys().collect::<Vec<_>>(), [LEFT_OUT]);
        assert_eq!(c.complete.len(), 10);
        assert!(c.describe(true).contains("10 of 11"));
        assert!(c.describe(true).contains("is in a followed log"));
        // Not while one of them is stuck.
        assert!(c.describe(false).contains("NOT full coverage now"));
        assert!(!c.describe(false).contains("is in a followed log"));
        // The property itself: whichever two operators gave a certificate its receipts, and
        // whichever of their logs, one of the two logs is followed.
        let t = table().unwrap();
        let followed = ids(&logs);
        let today = day(NOW);
        for a in &t.operators {
            for b in t.operators.iter().filter(|b| b.name != a.name) {
                for x in a.current(&today) {
                    for y in b.current(&today) {
                        assert!(followed.contains(x) || followed.contains(y), "{x} {y}");
                    }
                }
            }
        }
    }

    #[test]
    fn one_missing_log_ends_the_claim() {
        let all = full_coverage_logs(NOW).unwrap();
        for gone in 0..all.len() {
            let mut logs = all.clone();
            let gone = logs.remove(gone);
            let c = Coverage::of(&logs, NOW).unwrap();
            assert!(!c.all_but_one, "{}", gone.log_id);
            assert!(
                c.incomplete
                    .values()
                    .any(|v| v == std::slice::from_ref(&gone.log_id))
            );
            assert!(c.describe(true).contains("is missed"));
        }
        assert!(!Coverage::of(&[], NOW).unwrap().all_but_one);
    }

    #[test]
    fn a_log_is_known_by_its_key_and_origin_and_not_by_its_name() {
        let mut logs = full_coverage_logs(NOW).unwrap();
        for l in &mut logs {
            l.log_id = format!("my-{}", l.log_id);
        }
        assert!(Coverage::of(&logs, NOW).unwrap().all_but_one);
        // A list that gives a known name to another log does not count.
        let mut logs = full_coverage_logs(NOW).unwrap();
        logs[0].public_key = logs[1].public_key.clone();
        assert!(!Coverage::of(&logs, NOW).unwrap().all_but_one);
    }

    #[test]
    fn the_defaults_cover_their_operators() {
        let logs = default_logs(NOW).unwrap();
        let c = Coverage::of(&logs, NOW).unwrap();
        assert_eq!(c.complete, DEFAULT_OPERATORS);
        assert!(!c.all_but_one);
        assert!(ids(&logs).contains("geomys-trastevere-2027h1"));
    }

    #[test]
    fn a_closed_shard_is_neither_followed_nor_missed() {
        // log2026a takes certificates that expire before 2027-01-08.
        let (before, after) = (NOW + 6 * DAY, NOW + 7 * DAY);
        let id = "trustasia-log2026a";
        assert!(ids(&full_coverage_logs(before).unwrap()).contains(id));
        let logs = full_coverage_logs(after).unwrap();
        assert!(!ids(&logs).contains(id));
        assert!(Coverage::of(&logs, after).unwrap().all_but_one);
        assert!(!Coverage::of(&logs, before).unwrap().all_but_one);
        // Long after the last shard closed, nothing is claimed.
        let late = NOW + 1000 * DAY;
        assert!(
            default_logs(late)
                .unwrap_err()
                .to_string()
                .contains("too old")
        );
        assert!(!Coverage::of(&logs, late).unwrap().all_but_one);
    }

    #[test]
    fn old_lists_are_called_old() {
        let listed = NOW - DAY; // the lists are of 2026-12-31
        let at = |now| Coverage::of(&full_coverage_logs(now).unwrap(), now).unwrap();
        let c = at(listed + 70 * DAY);
        assert!(c.all_but_one && !c.outdated);
        // Every known log is still followed, and the claim ends all the same.
        let c = at(listed + 71 * DAY);
        assert!(c.outdated && !c.all_but_one);
        assert_eq!(c.incomplete.len(), 1);
        assert!(c.describe(true).contains("WARNING"));
    }

    #[test]
    fn an_operator_whose_known_logs_all_closed_is_not_covered() {
        // 2028-01-01: the lists have no later log of Google and some others.
        let now = NOW + 365 * DAY;
        let c = Coverage::of(&full_coverage_logs(now).unwrap(), now).unwrap();
        assert_eq!(c.incomplete["Google"], Vec::<String>::new());
        assert!(c.describe(true).contains(" of 11 log operators"));
    }
}
