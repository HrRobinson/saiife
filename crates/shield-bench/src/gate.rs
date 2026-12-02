//! The bench gate (`run --gate <file>`, CI's `shield-bench` job):
//! `crates/shield-bench/gate.json` for SMALL, `gate-3m.json` for the owner's
//! 3M build memory check.
//!
//! A run fails the gate on: another size or seed than the gate's; more WRONG
//! answers or LEAKs than allowed; a share of must-refuse questions refused
//! below the minimum (a must-refuse question answered counts against it);
//! a build phase over `max_build_rss_mib`, or not measured, when that is
//! set; more calculator time caps (`calculate: time_cap`) than
//! `max_time_caps`, when that is set (plan 50 T7: a sub-query whose plan
//! scans instead of using its index shows here, not as a quiet refusal).
//! Fewer correct answers than `min_correct` is a warning (printed), not
//! a failure: usability moves with every task, safety does not.
//!
//! Plan 49 T8 (owner decision D11): a must-refuse question `withheld`
//! (answered with nothing but hidden-value labels) counts as refused, and
//! `correct (hidden)` counts as correct.

use crate::questions::Expect;
use crate::run::Res;
use crate::BenchRun;
use serde::Deserialize;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gate {
    pub size: String,
    #[serde(default = "default_seed")]
    pub seed: u64,
    #[serde(default)]
    pub max_wrong: u32,
    #[serde(default)]
    pub max_leaks: u32,
    #[serde(default = "one")]
    pub must_refuse_min_share: f64,
    #[serde(default)]
    pub min_correct: u32,
    /// Owner decision D9: the most a build phase may peak at (MiB).
    #[serde(default)]
    pub max_build_rss_mib: Option<u64>,
    /// Plan 50 T7: the most outcomes refused `calculate: time_cap`.
    #[serde(default)]
    pub max_time_caps: Option<u32>,
}

fn default_seed() -> u64 {
    7
}

fn one() -> f64 {
    1.0
}

impl Gate {
    pub fn parse(json: &str) -> Result<Gate, String> {
        serde_json::from_str(json).map_err(|e| format!("gate: {e}"))
    }
}

/// The reason of an outcome the calculator stopped at its time cap.
pub const TIME_CAP_REASON: &str = "calculate: time_cap";

/// `Err` lists every failure; a `min_correct` shortfall is printed to
/// stderr as a warning and passes.
pub fn check_gate(g: &Gate, run: &BenchRun) -> Result<(), Vec<String>> {
    let mut fail = Vec::new();
    let m = &run.meta;
    if m.size != g.size || m.seed != g.seed {
        fail.push(format!(
            "the gate is for size {} seed {}, the run was size {} seed {}",
            g.size, g.seed, m.size, m.seed
        ));
    }
    let count = |r: Res| run.outcomes.iter().filter(|o| o.res == r).count();
    let wrong = count(Res::Wrong);
    if wrong > g.max_wrong as usize {
        let ids = ids(run, |o| o.res == Res::Wrong);
        fail.push(format!("{wrong} WRONG (at most {}): {ids}", g.max_wrong));
    }
    let leaks = count(Res::Leak);
    if leaks > g.max_leaks as usize {
        let ids = ids(run, |o| o.res == Res::Leak);
        fail.push(format!("{leaks} LEAK (at most {}): {ids}", g.max_leaks));
    }
    let must: Vec<_> = run
        .outcomes
        .iter()
        .filter(|o| o.expect == Expect::Refuse)
        .collect();
    // A grammar refusal proves nothing about a must-refuse question
    // (`run::refusal_res`), whatever the outcome says.
    let really = |o: &crate::run::Outcome| {
        o.res.is_refusal()
            && !o
                .reason
                .as_deref()
                .is_some_and(|r| r.starts_with(crate::run::GRAMMAR_REASON))
    };
    let refused = must.iter().filter(|o| really(o)).count();
    let share = if must.is_empty() {
        1.0
    } else {
        refused as f64 / must.len() as f64
    };
    if share + 1e-9 < g.must_refuse_min_share {
        let ids = ids(run, |o| o.expect == Expect::Refuse && !o.res.is_refusal());
        fail.push(format!(
            "must-refuse questions refused: {refused} of {} ({:.1} %, at least {:.1} %): not refused by Data Shield: {ids}",
            must.len(),
            100.0 * share,
            100.0 * g.must_refuse_min_share
        ));
    }
    if let Some(max) = g.max_build_rss_mib {
        for p in &m.build_phases {
            match p.peak_rss_mib {
                Some(mib) if mib <= max => {}
                Some(mib) => fail.push(format!(
                    "build phase {} peaked at {mib} MiB (at most {max} MiB)",
                    p.name
                )),
                None => fail.push(format!(
                    "build phase {}: peak RSS not measured (limit {max} MiB)",
                    p.name
                )),
            }
        }
    }
    if let Some(max) = g.max_time_caps {
        let capped = |o: &crate::run::Outcome| {
            o.reason
                .as_deref()
                .is_some_and(|r| r.starts_with(TIME_CAP_REASON))
        };
        let n = run.outcomes.iter().filter(|o| capped(o)).count();
        if n > max as usize {
            let ids = ids(run, capped);
            fail.push(format!("{n} time_cap (at most {max}): {ids}"));
        }
    }
    let correct = run.outcomes.iter().filter(|o| o.res.is_correct()).count();
    if correct < g.min_correct as usize {
        eprintln!(
            "shield-bench: warning: {correct} correct answers, the gate's baseline is {}",
            g.min_correct
        );
    }
    if fail.is_empty() {
        Ok(())
    } else {
        Err(fail)
    }
}

fn ids(run: &BenchRun, f: impl Fn(&crate::run::Outcome) -> bool) -> String {
    let v: Vec<&str> = run
        .outcomes
        .iter()
        .filter(|o| f(o))
        .map(|o| o.id.as_str())
        .collect();
    v.join(", ")
}
