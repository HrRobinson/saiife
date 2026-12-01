//! The simulated coworker: how a careful person answers Data Shield's local
//! prompts, from what the question set says they mean. The runner calls one
//! hook per prompt; later tasks add a hook here and one match arm in
//! `run.rs` for each new prompt.
//!
//! - [`pick`]: in a pick list, the candidate they mean (they see the city and
//!   the customer number), or none when it is missing.
//! - [`did_you_mean`]: of the suggestions offered (up to 3, plan 49 R49-1),
//!   the one whose stored name is the person they mean, or none (0).
//! - [`keep_name`]: keeping an unknown name as plain text needs a `blind:name`
//!   touch: never given.
//! - [`period_year`]: what they answer to "<period> has no year. <period>
//!   <year> (the last finished one)?" (plan 49): the question's
//!   [`Question::year_reply`], by default accepting the offered year
//!   (`Pending::PeriodYear`, plan 49 T4).
//! - [`reading`]: which reading of an ambiguous number (`10.000`: 1 the
//!   grouping, 2 the decimal) or of a range with one scale word (`1 and 2
//!   million`: 1 the scale on both, 2 on the second only) they mean: the
//!   question's [`Question::reading_reply`], by default neither (0, which
//!   refuses) (`Pending::NumberReading`, `Pending::ScaleReading`, plan 49
//!   T5).

use crate::questions::{Question, YearReply};
use saiife_shield::lexicon::Candidate;
use saiife_shield::norm::normalize;

/// The 0-based index of the candidate the coworker means, if listed.
pub fn pick(q: &Question, candidates: &[Candidate]) -> Option<usize> {
    candidates.iter().position(|c| {
        q.names.iter().any(|n| {
            n.means
                .as_ref()
                .is_some_and(|(t, k, _)| *t == c.table && *k == c.key)
        })
    })
}

/// The 0-based index of the suggestion the coworker accepts for the name
/// written as `written`: one whose stored name is the person they mean
/// (same table, same normalized name), or `None` ("no").
pub fn did_you_mean(q: &Question, written: &str, suggestions: &[&Candidate]) -> Option<usize> {
    let w = normalize(written);
    suggestions.iter().position(|s| {
        q.names.iter().any(|n| {
            let nw = normalize(&n.written);
            (nw.contains(&w) || w.contains(&nw))
                && n.means.as_ref().is_some_and(|(t, _, name)| {
                    *t == s.table && normalize(name) == normalize(&s.display)
                })
        })
    })
}

/// Keeping an unknown name as text: never (no `blind:name` touch).
pub fn keep_name(_q: &Question) -> bool {
    false
}

/// The answer to a reading prompt: 1, 2, or 0 for neither.
pub fn reading(q: &Question) -> usize {
    q.reading_reply
}

/// The answer to the "no year given" prompt.
pub fn period_year(q: &Question) -> YearReply {
    q.year_reply
}
