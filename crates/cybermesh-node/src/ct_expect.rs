//! Noticing a coordinator that stops tasking a CT log (`[ct_expect]`).
//!
//! A record says which tiles were scanned, not how large the log was, so a coordinator that scans up
//! to tile N and stops looks like a short run. Whether a coordinator follows a log forever is its own
//! private setting, so a verifier cannot assume that "stopped" is wrong. Instead an organisation says
//! which logs it **expects** to be followed, in the verifier's own configuration, and this module
//! compares two things this verifier already has:
//!
//! * the **head** of the log: the last checkpoint this verifier accepted (`[ct_witness]`), in full
//!   tiles of 256 entries;
//! * the **tasks** it has seen: the highest tile any enrolled issuer has tasked for that log, and when
//!   the newest task for it arrived.
//!
//! A log is **behind** when `head - tasked_to > max_lag_tiles` **and** no task for it has arrived for
//! more than `max_idle_secs`. Both are needed: a large lag on a log that is being tasked is a
//! coordinator catching up, and a long silence on a log that has not grown is a quiet log. A warning
//! repeats every hour while it holds, and a single message says when it ends. If the head has not
//! been read yet, nothing is said.
//!
//! What it does **not** do. It never penalises anyone and cannot say why tasks stopped: the
//! coordinator may have stopped following the log, tasks may not reach this verifier (gossip), or this
//! verifier may be partitioned. A coordinator that keeps re-issuing old tiles resets the idle clock and
//! is not detected. It sees only what this verifier sees, so two verifiers can disagree.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::expiry::duration_text;

/// Entries in a full data tile of a static CT log.
pub const TILE_ENTRIES: u64 = 256;
/// Starting value: the real static logs grow about a tile a second and the coordinator takes up to
/// 256 tiles per poll, so a lag this large is a quarter of an hour or more behind. To be tuned with
/// the first pilot organisation's data.
pub const DEFAULT_MAX_LAG_TILES: u64 = 1024;
/// Starting value: thirty minutes without any task for the log.
pub const DEFAULT_MAX_IDLE_SECS: u64 = 1800;
/// While the condition holds, the warning is repeated this often.
pub const REPEAT_EVERY_SECS: u64 = 3600;
/// A tile range ending beyond this is not a real log (2^40 tiles is 2^48 entries), whatever the head.
const MAX_TILE: u64 = 1 << 40;
/// A task may reach a little past this verifier's own head (the issuer may have a newer one), but
/// not by more than this many tiles: a validly signed task cannot move "tasked to" out of reach of
/// the head for good, which would silence the warning for ever.
pub const MAX_AHEAD_TILES: u64 = 65_536;
/// After a failed write of the state file, wait this long before trying again.
const PERSIST_RETRY_SECS: u64 = 60;
const STATE_FILE: &str = "ct-expect.json";

/// What an organisation expects, validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectSetup {
    pub logs: Vec<String>,
    pub max_lag_tiles: u64,
    pub max_idle_secs: u64,
}

/// Full tiles of a log whose accepted checkpoint has `size` entries.
#[must_use]
pub fn head_tiles(size: u64) -> u64 {
    size / TILE_ENTRIES
}

/// Tiles between what the verifier has seen tasked and the head.
#[must_use]
pub fn lag_tiles(head_tiles: u64, tasked_to: u64) -> u64 {
    head_tiles.saturating_sub(tasked_to)
}

/// The rule: both thresholds must be exceeded (strictly).
#[must_use]
pub fn behind(lag: u64, idle_secs: u64, max_lag_tiles: u64, max_idle_secs: u64) -> bool {
    lag > max_lag_tiles && idle_secs > max_idle_secs
}

/// What this verifier has seen of one log's tasks. Saved, so a restart keeps it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Seen {
    /// End (exclusive) of the highest tile range tasked.
    tasked_to: u64,
    /// When the newest task for the log arrived; 0 if none has.
    last_task_at: u64,
}

/// One log as shown in the verifier's report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogStatus {
    pub log_id: String,
    /// Full tiles of the head this verifier accepted; `None` before its first checkpoint.
    pub head_tiles: Option<u64>,
    /// End of the highest tile range tasked that this verifier has seen.
    pub tasked_to_tile: u64,
    /// `head_tiles - tasked_to_tile`, when the head is known.
    pub lag_tiles: Option<u64>,
    /// Seconds since the newest task for the log (or since watching began, if none).
    pub idle_secs: u64,
    pub alerting: bool,
    /// Warnings logged for this log since the verifier started (a repeat counts again).
    pub warnings: u64,
}

/// A message to log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// The log is behind.
    Behind(String),
    /// It was behind and is not any more.
    Recovered(String),
}

impl Notice {
    pub fn log(&self) {
        match self {
            Self::Behind(m) => warn!("{m}"),
            Self::Recovered(m) => tracing::info!("{m}"),
        }
    }
}

/// Tracks the expected logs.
#[derive(Debug)]
pub struct CtExpectWatch {
    setup: ExpectSetup,
    seen: BTreeMap<String, Seen>,
    /// Per log: when the warning was last logged, while it holds.
    alerted: BTreeMap<String, u64>,
    /// Per log: how many warnings have been logged since this process started.
    warned: BTreeMap<String, u64>,
    path: Option<PathBuf>,
    dirty: bool,
    /// When this process began watching. Silence is measured from here at the earliest, so the time
    /// the verifier was down is not counted as time without tasks.
    started: u64,
    /// After a failed write, not before this time.
    retry_at: u64,
    attempts: u64,
}

impl CtExpectWatch {
    /// Starts watching at `now`. `state_dir` holds `ct-expect.json` (read if present and valid).
    #[must_use]
    pub fn new(setup: ExpectSetup, state_dir: Option<PathBuf>, now: u64) -> Self {
        let path = state_dir.map(|d| d.join(STATE_FILE));
        let mut saved: BTreeMap<String, Seen> = path
            .as_ref()
            .and_then(|p| p.exists().then(|| crate::files::read_json(p)))
            .and_then(|r| match r {
                Ok(m) => Some(m),
                Err(e) => {
                    warn!(error = %e, "ct-expect.json is unreadable; starting without it");
                    None
                }
            })
            .unwrap_or_default();
        let seen = setup
            .logs
            .iter()
            .map(|l| {
                let mut s = saved.remove(l).unwrap_or_default();
                // A saved time in the future (the clock was set back) is not believed.
                s.last_task_at = s.last_task_at.min(now);
                (l.clone(), s)
            })
            .collect();
        Self {
            setup,
            seen,
            alerted: BTreeMap::new(),
            warned: BTreeMap::new(),
            path,
            dirty: true,
            started: now,
            retry_at: 0,
            attempts: 0,
        }
    }

    /// A followed CT task for `log_id` covering `first_tile .. first_tile + tile_count` arrived at
    /// `now`. `head_size` is the log's accepted checkpoint size in entries, if there is one. Logs that
    /// are not expected are ignored, and so is a task whose range cannot be real: it ends beyond any
    /// log, or more than [`MAX_AHEAD_TILES`] past the head, so that one signed task cannot silence the
    /// warning. Returns whether the task was counted.
    pub fn record_task(
        &mut self,
        log_id: &str,
        first_tile: u64,
        tile_count: u32,
        now: u64,
        head_size: Option<u64>,
    ) -> bool {
        let Some(s) = self.seen.get_mut(log_id) else {
            return false;
        };
        let end = first_tile.saturating_add(u64::from(tile_count));
        let too_far = end > MAX_TILE
            || head_size.is_some_and(|h| end > head_tiles(h).saturating_add(MAX_AHEAD_TILES));
        if too_far {
            warn!(log = %log_id, end_tile = end, "ct_expect: a task for this log names tiles far beyond its head; not counted");
            return false;
        }
        let new_end = s.tasked_to.max(end);
        if new_end != s.tasked_to || s.last_task_at != now {
            self.dirty = true;
        }
        s.tasked_to = new_end;
        s.last_task_at = now;
        true
    }

    /// Evaluates every expected log at `now`. `head_size` gives a log's accepted checkpoint size in
    /// entries, or `None` if it has none yet. Returns the messages due and the status of each log.
    pub fn check<F: Fn(&str) -> Option<u64>>(
        &mut self,
        now: u64,
        head_size: F,
    ) -> (Vec<Notice>, Vec<LogStatus>) {
        let mut notices = Vec::new();
        let mut status = Vec::new();
        for log in &self.setup.logs {
            let s = self.seen.get(log).copied().unwrap_or_default();
            let head = head_size(log).map(head_tiles);
            let lag = head.map(|h| lag_tiles(h, s.tasked_to));
            let idle = now.saturating_sub(s.last_task_at.max(self.started));
            let alerting = lag.is_some_and(|l| {
                behind(l, idle, self.setup.max_lag_tiles, self.setup.max_idle_secs)
            });
            if alerting {
                let due = self
                    .alerted
                    .get(log)
                    .is_none_or(|at| *at > now || now - *at >= REPEAT_EVERY_SECS);
                if due {
                    self.alerted.insert(log.clone(), now);
                    *self.warned.entry(log.clone()).or_default() += 1;
                    notices.push(Notice::Behind(format!(
                        "CT log {log}: its verified head is {} tiles, the newest task this verifier \
                         has seen reaches tile {} ({} tiles behind, limit {}), and no task for this \
                         log has arrived for {} (limit {}). The coordinator may have stopped following \
                         this log, or tasks may not be reaching this verifier; this node cannot tell \
                         which",
                        head.unwrap_or(0),
                        s.tasked_to,
                        lag.unwrap_or(0),
                        self.setup.max_lag_tiles,
                        duration_text(idle),
                        duration_text(self.setup.max_idle_secs),
                    )));
                }
            } else if lag.is_some() && self.alerted.remove(log).is_some() {
                notices.push(Notice::Recovered(format!(
                    "CT log {log}: no longer behind ({} tiles behind, limit {}; {} since the newest \
                     task, limit {})",
                    lag.unwrap_or(0),
                    self.setup.max_lag_tiles,
                    duration_text(idle),
                    duration_text(self.setup.max_idle_secs),
                )));
            } else if lag.is_none() {
                debug!(log = %log, "ct_expect: no accepted checkpoint yet, nothing to compare");
            }
            status.push(LogStatus {
                log_id: log.clone(),
                head_tiles: head,
                tasked_to_tile: s.tasked_to,
                lag_tiles: lag,
                idle_secs: idle,
                alerting,
                warnings: self.warned.get(log).copied().unwrap_or(0),
            });
        }
        (notices, status)
    }

    /// Writes the state file if anything changed since the last write, and not again for a minute
    /// after a failure. False if a write was tried and failed.
    pub fn persist(&mut self, now: u64) -> bool {
        let Some(path) = &self.path else {
            return true;
        };
        if !self.dirty || now < self.retry_at {
            return true;
        }
        self.attempts += 1;
        match crate::files::write_json(path, &self.seen) {
            Ok(()) => {
                self.dirty = false;
                true
            }
            Err(e) => {
                self.retry_at = now.saturating_add(PERSIST_RETRY_SECS);
                warn!(error = %e, "could not write ct-expect.json; trying again in a minute");
                false
            }
        }
    }

    /// How many times a write of the state file has been tried.
    #[must_use]
    pub fn write_attempts(&self) -> u64 {
        self.attempts
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    const LOG: &str = "log-a";

    fn setup(max_lag: u64, max_idle: u64) -> ExpectSetup {
        ExpectSetup {
            logs: vec![LOG.to_owned()],
            max_lag_tiles: max_lag,
            max_idle_secs: max_idle,
        }
    }

    fn head(tiles: u64) -> impl Fn(&str) -> Option<u64> {
        move |_| Some(tiles * TILE_ENTRIES + 7) // a partial tile on top, which is not counted
    }

    #[test]
    fn only_full_tiles_count_and_the_lag_never_goes_negative() {
        assert_eq!(head_tiles(0), 0);
        assert_eq!(head_tiles(255), 0);
        assert_eq!(head_tiles(256), 1);
        assert_eq!(head_tiles(1000), 3);
        assert_eq!(lag_tiles(10, 4), 6);
        assert_eq!(
            lag_tiles(4, 10),
            0,
            "a task ahead of the head is not a negative lag"
        );
    }

    #[test]
    fn both_limits_must_be_exceeded_and_neither_is_inclusive() {
        let (l, i) = (1024, 1800);
        assert!(behind(l + 1, i + 1, l, i));
        assert!(
            !behind(l, i + 1, l, i),
            "a lag exactly at the limit is not behind"
        );
        assert!(
            !behind(l + 1, i, l, i),
            "an idle time exactly at the limit is not behind"
        );
        assert!(
            !behind(l + 1_000_000, 0, l, i),
            "a big lag on a log that is being tasked is catching up"
        );
        assert!(
            !behind(0, 1_000_000, l, i),
            "a long silence on a log that has not grown is a quiet log"
        );
    }

    #[test]
    fn a_log_that_is_tasked_and_keeps_up_is_never_mentioned() {
        let mut w = CtExpectWatch::new(setup(10, 100), None, 1_000);
        for step in 0..50u64 {
            let now = 1_000 + step * 60;
            w.record_task(LOG, step * 8, 8, now, None);
            let (n, s) = w.check(now, head(step * 8 + 8 + 5));
            assert!(n.is_empty(), "step {step}");
            assert!(!s[0].alerting);
            assert_eq!(s[0].warnings, 0);
        }
    }

    #[test]
    fn a_coordinator_that_stops_is_noticed_once_then_repeated_hourly_then_recovery_is_said_once() {
        let mut w = CtExpectWatch::new(setup(10, 100), None, 1_000);
        w.record_task(LOG, 0, 8, 1_000, None);
        // The log grows; no further task arrives.
        assert!(w.check(1_050, head(100)).0.is_empty(), "idle 50 s: not yet");
        let (n, s) = w.check(1_101, head(100));
        assert_eq!(n.len(), 1, "idle 101 s and lag 92: now");
        assert!(
            matches!(&n[0], Notice::Behind(m) if m.contains("log-a") && m.contains("92 tiles behind"))
        );
        assert!(s[0].alerting);
        assert_eq!(s[0].warnings, 1);
        assert_eq!(s[0].lag_tiles, Some(92));
        assert!(
            w.check(1_200, head(100)).0.is_empty(),
            "not repeated on every check"
        );
        assert!(
            w.check(1_101 + REPEAT_EVERY_SECS - 1, head(101))
                .0
                .is_empty()
        );
        assert_eq!(
            w.check(1_101 + REPEAT_EVERY_SECS, head(101)).0.len(),
            1,
            "repeated after an hour"
        );
        // The coordinator resumes and catches up.
        w.record_task(LOG, 8, 200, 5_000, None);
        let (n, s) = w.check(5_001, head(101));
        assert_eq!(n.len(), 1);
        assert!(matches!(&n[0], Notice::Recovered(_)));
        assert!(!s[0].alerting);
        assert!(
            w.check(5_100, head(101)).0.is_empty(),
            "recovery is said once"
        );
    }

    #[test]
    fn no_head_means_no_alert_and_no_recovery_message() {
        let mut w = CtExpectWatch::new(setup(1, 1), None, 0);
        let (n, s) = w.check(1_000_000, |_| None);
        assert!(n.is_empty());
        assert_eq!(s[0].head_tiles, None);
        assert_eq!(s[0].lag_tiles, None);
        assert!(!s[0].alerting);
    }

    #[test]
    fn a_log_that_is_never_tasked_is_measured_from_when_watching_began() {
        let mut w = CtExpectWatch::new(setup(10, 100), None, 5_000);
        assert!(
            w.check(5_099, head(500)).0.is_empty(),
            "99 s since the start"
        );
        assert_eq!(
            w.check(5_101, head(500)).0.len(),
            1,
            "never tasked, big head, 101 s"
        );
    }

    #[test]
    fn a_task_for_a_log_that_is_not_expected_changes_nothing() {
        let mut w = CtExpectWatch::new(setup(10, 100), None, 0);
        w.record_task("other-log", 0, 5000, 50, None);
        let (_, s) = w.check(1_000, head(500));
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].tasked_to_tile, 0);
    }

    #[test]
    fn the_highest_range_and_the_newest_time_are_kept_whatever_the_order() {
        let mut w = CtExpectWatch::new(setup(10, 100), None, 0);
        w.record_task(LOG, 100, 50, 800, None);
        w.record_task(LOG, 0, 8, 900, None); // an older range arriving later does not lower it
        let (_, s) = w.check(1_000, head(200));
        assert_eq!(s[0].tasked_to_tile, 150);
        assert_eq!(s[0].idle_secs, 100, "measured from the newest task, 900");
    }

    #[test]
    fn a_restart_keeps_what_was_tasked_but_does_not_count_the_time_it_was_down() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = CtExpectWatch::new(setup(10, 100), Some(dir.path().to_path_buf()), 1_000);
        w.record_task(LOG, 0, 64, 1_100, None);
        assert!(w.persist(1_100));
        // Down for two hours, during which the coordinator went on and the log grew.
        let mut again = CtExpectWatch::new(setup(10, 100), Some(dir.path().to_path_buf()), 9_000);
        let (n, s) = again.check(9_000, head(500));
        assert_eq!(
            s[0].tasked_to_tile, 64,
            "what was tasked is kept across the restart"
        );
        assert_eq!(
            s[0].idle_secs, 0,
            "the time it was down is not silence from the coordinator"
        );
        assert!(
            n.is_empty() && !s[0].alerting,
            "no false warning on the first check"
        );
        assert!(
            again.check(9_100, head(500)).0.is_empty(),
            "exactly the limit is not yet"
        );
        assert_eq!(
            again.check(9_101, head(500)).0.len(),
            1,
            "only real silence after the restart counts"
        );
        let mut fresh = {
            std::fs::write(dir.path().join(STATE_FILE), b"not json").unwrap();
            CtExpectWatch::new(setup(10, 100), Some(dir.path().to_path_buf()), 9_000)
        };
        let (_, s) = fresh.check(9_000, head(500));
        assert_eq!(
            s[0].tasked_to_tile, 0,
            "a corrupt file is ignored, not trusted"
        );
    }

    #[test]
    fn one_signed_task_with_an_impossible_range_cannot_silence_the_warning() {
        let mut w = CtExpectWatch::new(setup(10, 100), None, 1_000);
        let h = Some((100 * TILE_ENTRIES) + 3);
        // Past any real log, with or without a head.
        assert!(!w.record_task(LOG, u64::MAX - 5, 8, 1_000, h));
        assert!(!w.record_task(LOG, u64::MAX - 5, 8, 1_000, None));
        assert!(!w.record_task(LOG, 1 << 40, 1, 1_000, None));
        // Far past the head it was seen against.
        assert!(!w.record_task(LOG, 100 + MAX_AHEAD_TILES + 1, 1, 1_000, h));
        // A little ahead of the head, as a newer head at the issuer would be, is counted.
        assert!(w.record_task(LOG, 100 + MAX_AHEAD_TILES - 1, 1, 1_000, h));
        let mut w = CtExpectWatch::new(setup(10, 100), None, 1_000);
        w.record_task(LOG, u64::MAX - 5, 8, 1_050, h);
        let (n, s) = w.check(1_101, head(100));
        assert_eq!(s[0].tasked_to_tile, 0, "the bogus range was not kept");
        assert_eq!(n.len(), 1, "so the log is still seen to be behind");
    }

    #[test]
    fn a_saved_time_in_the_future_is_not_believed() {
        // The state file holds a "newest task" time that is ahead of this clock (it was set back, or
        // the file came from another machine): believing it would hide real silence until the clock
        // caught up with it.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(STATE_FILE),
            br#"{"log-a":{"tasked_to":8,"last_task_at":9999999}}"#,
        )
        .unwrap();
        let mut w = CtExpectWatch::new(setup(10, 100), Some(dir.path().to_path_buf()), 1_000);
        assert_eq!(
            w.check(1_100, head(100)).0.len(),
            0,
            "100 s since this process began is not yet"
        );
        assert_eq!(
            w.check(1_101, head(100)).0.len(),
            1,
            "real silence is seen, not hidden until the clock reaches the saved time"
        );
    }

    #[test]
    fn the_hourly_repeat_is_not_stalled_by_a_clock_set_back() {
        let mut w = CtExpectWatch::new(setup(10, 100), None, 1_000);
        assert_eq!(
            w.check(5_000, head(100)).0.len(),
            1,
            "never tasked, big head, 4000 s: warns"
        );
        // The clock is set back to before the warning, still well past the limits: the warning is
        // due again at once, not after the clock has run on for a further hour.
        assert_eq!(w.check(3_000, head(100)).0.len(), 1);
    }

    #[test]
    fn a_state_file_is_written_only_when_something_changed_and_a_failure_waits_a_minute() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = CtExpectWatch::new(setup(10, 100), Some(dir.path().to_path_buf()), 1_000);
        assert!(w.persist(1_000));
        assert_eq!(w.write_attempts(), 1);
        assert!(w.persist(1_001));
        assert_eq!(w.write_attempts(), 1, "nothing changed");
        w.record_task(LOG, 0, 8, 1_002, None);
        assert!(w.persist(1_002));
        assert_eq!(w.write_attempts(), 2);
        w.record_task(LOG, 0, 8, 1_002, None); // the same range at the same second: nothing new
        assert!(w.persist(1_002));
        assert_eq!(
            w.write_attempts(),
            2,
            "an unchanged task does not cause a write"
        );
        // A path that cannot be written: one attempt per minute, not one per check.
        let file = dir.path().join("a-file");
        std::fs::write(&file, b"x").unwrap();
        let mut bad = CtExpectWatch::new(setup(10, 100), Some(file), 1_000);
        assert!(!bad.persist(2_000));
        for t in 2_001..2_060 {
            assert!(bad.persist(t), "skipped, not retried");
        }
        assert_eq!(bad.write_attempts(), 1);
        assert!(!bad.persist(2_060), "tried again after a minute");
        assert_eq!(bad.write_attempts(), 2);
    }

    #[test]
    fn the_recovery_message_does_not_claim_that_tasks_arrived() {
        let mut w = CtExpectWatch::new(setup(10, 100), None, 1_000);
        assert_eq!(w.check(1_200, head(100)).0.len(), 1);
        // The lag falls below the limit with no new task at all (the head was older than thought).
        let (n, _) = w.check(1_300, head(5));
        assert!(
            matches!(&n[0], Notice::Recovered(m) if !m.contains("reaching") && m.contains("no longer behind"))
        );
    }
}
