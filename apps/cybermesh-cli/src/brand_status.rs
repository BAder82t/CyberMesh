//! `cybermesh brand-status`: is a `brand-watch` run still scanning?
//!
//! `brand-watch` writes `status.json`: for each log it follows, when the scan last moved on or
//! had nothing left to do. That one time covers every way to stop: a dead process, a log that
//! cannot be reached or whose checkpoint is refused, and a tile that cannot be proven. This
//! command reads the file and exits with 1 if a log is not current, so that a timer can warn.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use clap::Args;
use cybermesh_analysis::CtLogInfo;
use serde::{Deserialize, Serialize};

use crate::brand_watch::Ctx;
use crate::ct_watch::now_ms;
use crate::log_coverage::Coverage;
use crate::util::{read_json, write_json};

const FILE: &str = "status.json";

#[derive(Args, Debug, Clone)]
pub struct BrandStatusArgs {
    /// The `--out` directory of the brand-watch run.
    #[arg(long, default_value = "brand-watch")]
    pub out: PathBuf,
    /// A log whose scan has not moved on, or found nothing left to scan, for this long is not
    /// current. Keep it above brand-watch's `--poll-secs`.
    #[arg(long, default_value_t = 30)]
    pub max_age_mins: u64,
    /// A log with more unscanned tiles than this is not current (a tile is 256 certificates).
    #[arg(long, default_value_t = 3000)]
    pub max_behind: u64,
    /// Print JSON.
    #[arg(long)]
    pub json: bool,
}

/// How far the scan of one log is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogStatus {
    /// None until the first tile or the first look at an unchanged log.
    pub next_tile: Option<u64>,
    /// Full tiles left at the last look.
    pub tiles_behind: u64,
    /// When the scan last moved on or had nothing left to do; before that, when it started.
    pub current_ms: u64,
}

/// `status.json`. Fields may be added, so unknown ones are accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub written_ms: u64,
    /// The watched domains and brand tokens.
    pub domains: Vec<String>,
    pub tokens: Vec<String>,
    pub logs: BTreeMap<String, LogStatus>,
    /// Which log operators the followed logs cover.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<Coverage>,
}

/// Writes the status of one run.
pub struct Writer {
    path: PathBuf,
    logs: Vec<CtLogInfo>,
}

impl Writer {
    /// Lists every followed log at once, so that one that never answers is reported too. A log
    /// known from the run before keeps its time: a process that restarts again and again
    /// without scanning does not look current.
    pub fn start(dir: &Path, ctx: &Ctx, logs: &[CtLogInfo]) -> Result<Self> {
        let path = dir.join(FILE);
        let before: BTreeMap<String, LogStatus> =
            read_json::<Status>(&path).map_or_else(|_| BTreeMap::new(), |s| s.logs);
        let now = now_ms();
        {
            let mut status = ctx
                .status
                .lock()
                .map_err(|_| anyhow::anyhow!("status poisoned"))?;
            for l in logs {
                let s = before.get(&l.log_id).cloned().unwrap_or(LogStatus {
                    next_tile: None,
                    tiles_behind: 0,
                    current_ms: now,
                });
                status.insert(l.log_id.clone(), s);
            }
        }
        let w = Self {
            path,
            logs: logs.to_vec(),
        };
        w.write(ctx)?;
        Ok(w)
    }

    pub fn write(&self, ctx: &Ctx) -> Result<()> {
        let logs = ctx
            .status
            .lock()
            .map_err(|_| anyhow::anyhow!("status poisoned"))?
            .clone();
        write_json(
            &self.path,
            &Status {
                written_ms: now_ms(),
                domains: ctx.watched.owned.iter().cloned().collect(),
                tokens: ctx.watched.brand.tokens.clone(),
                logs,
                // Worked out again each time, since it ends with the age of the lists.
                coverage: Some(Coverage::of(&self.logs, now_ms())?),
            },
        )
    }
}

/// Why each log is not current; empty if all are.
pub fn problems(s: &Status, now: u64, max_age_mins: u64, max_behind: u64) -> Vec<String> {
    let mut out = Vec::new();
    if s.logs.is_empty() {
        out.push("no log is followed".to_owned());
    }
    for (id, l) in &s.logs {
        let mins = now.saturating_sub(l.current_ms) / 60_000;
        if mins > max_age_mins {
            out.push(format!(
                "{id}: the scan has not moved on for {mins} minutes"
            ));
        }
        if l.tiles_behind > max_behind {
            out.push(format!("{id}: {} tiles behind", l.tiles_behind));
        }
    }
    out
}

#[derive(Serialize)]
struct Report<'a> {
    current: bool,
    problems: &'a [String],
    #[serde(flatten)]
    status: &'a Status,
}

/// Prints the state and returns whether every log is current.
pub fn run(a: &BrandStatusArgs) -> Result<bool> {
    let path = a.out.join(FILE);
    if !path.exists() {
        bail!(
            "{} does not exist: brand-watch has not run there (network mode does not write it)",
            path.display()
        );
    }
    let mut s: Status = read_json(&path).with_context(|| format!("reading {}", path.display()))?;
    let found = problems(&s, now_ms(), a.max_age_mins, a.max_behind);
    if a.json {
        if let Some(c) = s.coverage.as_mut().filter(|_| !found.is_empty()) {
            c.all_but_one = false;
        }
        println!(
            "{}",
            serde_json::to_string(&Report {
                current: found.is_empty(),
                problems: &found,
                status: &s,
            })?
        );
    } else {
        let mut o = String::new();
        for p in &found {
            let _ = writeln!(o, "NOT CURRENT {p}");
        }
        if found.is_empty() {
            let _ = writeln!(o, "current: {} logs", s.logs.len());
        }
        if let Some(c) = &s.coverage {
            let _ = writeln!(o, "{}", c.describe(found.is_empty()));
        }
        print!("{o}");
    }
    Ok(found.is_empty())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::brand_watch::Watched;

    const MIN: u64 = 60_000;

    fn status(logs: &[(&str, u64, u64)]) -> Status {
        Status {
            written_ms: 0,
            domains: vec![],
            tokens: vec![],
            logs: logs
                .iter()
                .map(|(id, tiles_behind, current_ms)| {
                    let l = LogStatus {
                        next_tile: Some(1),
                        tiles_behind: *tiles_behind,
                        current_ms: *current_ms,
                    };
                    ((*id).to_owned(), l)
                })
                .collect(),
            coverage: None,
        }
    }

    #[test]
    fn each_log_must_move_on_and_keep_up() {
        let now = 1000 * MIN;
        let s = status(&[("a", 0, now - 30 * MIN), ("b", 3000, now)]);
        assert!(problems(&s, now, 30, 3000).is_empty());
        let s = status(&[("a", 0, now - 31 * MIN), ("b", 3001, now), ("c", 0, now)]);
        assert_eq!(
            problems(&s, now, 30, 3000),
            [
                "a: the scan has not moved on for 31 minutes",
                "b: 3001 tiles behind"
            ]
        );
        // A clock set back is not a stopped scan, and no log at all is not current.
        assert!(problems(&status(&[("a", 0, now + MIN)]), now, 30, 3000).is_empty());
        assert_eq!(problems(&status(&[]), now, 30, 3000).len(), 1);
    }

    #[test]
    fn a_restart_keeps_the_time_and_drops_logs_no_longer_followed() {
        let dir = tempfile::tempdir().unwrap();
        let watched = || Watched::new(&["acmecorp.com".to_owned()], &[]).unwrap();
        let logs: Vec<CtLogInfo> = serde_json::from_str(include_str!(
            "../../../datasets/ct-logs/public-static-ct-logs.json"
        ))
        .unwrap();
        let mut old = status(&[("gone", 0, 1)]);
        old.logs.insert(
            logs[0].log_id.clone(),
            LogStatus {
                next_tile: Some(7),
                tiles_behind: 2,
                current_ms: 5,
            },
        );
        write_json(&dir.path().join(FILE), &old).unwrap();
        let ctx = Ctx::open(dir.path(), watched(), true).unwrap().quiet();
        Writer::start(dir.path(), &ctx, &logs[..2]).unwrap();
        let s: Status = read_json(&dir.path().join(FILE)).unwrap();
        assert_eq!(s.logs.len(), 2);
        assert_eq!(s.logs[&logs[0].log_id].current_ms, 5);
        assert_eq!(s.logs[&logs[1].log_id].next_tile, None);
        assert!(s.logs[&logs[1].log_id].current_ms > 5);
        assert_eq!(s.domains, ["acmecorp.com"]);
        let c = s.coverage.unwrap();
        assert!(c.complete.is_empty() && !c.all_but_one);
    }
}
