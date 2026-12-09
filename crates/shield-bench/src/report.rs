//! The Markdown report: per category the share answered / refused / wrong /
//! leaked, the refusal reasons, the local prompts, the timings and the
//! build's time and peak RSS per phase.

use crate::questions::Expect;
use crate::run::{Outcome, Res, STAGES};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

/// One dataset build phase: its wall time and the process's peak RSS
/// during it (`None` when it could not be measured).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BuildPhase {
    pub name: String,
    pub time: Duration,
    pub peak_rss_mib: Option<u64>,
}

impl BuildPhase {
    pub fn new(name: &str, time: Duration, peak_rss_mib: Option<u64>) -> BuildPhase {
        BuildPhase {
            name: name.to_string(),
            time,
            peak_rss_mib,
        }
    }
}

pub struct Meta {
    pub size: String,
    pub seed: u64,
    pub customers: u64,
    pub invoices: u64,
    pub source_bytes: u64,
    pub shield_bytes: u64,
    pub gen_time: Duration,
    pub build_phases: Vec<BuildPhase>,
    pub classes: Vec<(String, String, String)>,
    pub careful_planner: bool,
    /// `oracle` or `model`.
    pub ner: String,
    /// Identifier columns the leak check could not load (too many values).
    pub leak_not_checked: Vec<String>,
}

impl Meta {
    /// A meta with only its size and seed (gate tests).
    pub fn empty(size: &str, seed: u64) -> Meta {
        Meta {
            size: size.to_string(),
            seed,
            customers: 0,
            invoices: 0,
            source_bytes: 0,
            shield_bytes: 0,
            gen_time: Duration::ZERO,
            build_phases: Vec::new(),
            classes: Vec::new(),
            careful_planner: true,
            ner: "oracle".into(),
            leak_not_checked: Vec::new(),
        }
    }
}

/// The build-phase table: seconds and peak RSS (MiB) per phase.
pub fn build_table(phases: &[BuildPhase]) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "| build phase | seconds | peak RSS MiB |");
    let _ = writeln!(s, "|---|---:|---:|");
    for p in phases {
        let rss = p
            .peak_rss_mib
            .map_or("not measured".to_string(), |m| m.to_string());
        let _ = writeln!(s, "| {} | {:.2} | {rss} |", p.name, p.time.as_secs_f64());
    }
    s
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn pct(n: usize, of: usize) -> String {
    if of == 0 {
        "-".into()
    } else {
        format!("{:.0} %", 100.0 * n as f64 / of as f64)
    }
}

fn quantile(v: &mut [Duration], q: f64) -> Duration {
    if v.is_empty() {
        return Duration::ZERO;
    }
    v.sort_unstable();
    let i = ((v.len() as f64 * q).ceil() as usize).clamp(1, v.len()) - 1;
    v[i]
}

fn mb(b: u64) -> String {
    if b >= 1 << 30 {
        format!("{:.1} GiB", b as f64 / (1u64 << 30) as f64)
    } else {
        format!("{:.1} MiB", b as f64 / (1u64 << 20) as f64)
    }
}

/// The grouping key of a reason: the whole fixed text, detail included
/// (details are fixed strings, never values).
fn reason_key(r: &str) -> String {
    r.to_string()
}

/// One line: the totals the gate and the task reports quote.
pub fn totals_line(outs: &[Outcome]) -> String {
    let count = |r: Res| outs.iter().filter(|o| o.res == r).count();
    let answerable = outs.iter().filter(|o| o.expect == Expect::Answer).count();
    let must = outs.len() - answerable;
    let must_ok = outs
        .iter()
        .filter(|o| o.expect == Expect::Refuse && o.res.is_refusal())
        .count();
    let correct = outs.iter().filter(|o| o.res.is_correct()).count();
    format!(
        "{} questions: correct {correct} of {answerable} answerable ({}, {} hidden), must-refuse refused {must_ok} of {must} ({}, {} withheld), refused {}, WRONG {}, LEAK {}",
        outs.len(),
        pct(correct, answerable),
        count(Res::CorrectHidden),
        pct(must_ok, must),
        count(Res::Withheld),
        count(Res::Refused),
        count(Res::Wrong),
        count(Res::Leak)
    )
}

pub fn markdown(meta: &Meta, outs: &[Outcome]) -> String {
    let mut s = String::new();
    let n = outs.len();
    let count = |r: Res| outs.iter().filter(|o| o.res == r).count();
    let answerable = outs.iter().filter(|o| o.expect == Expect::Answer).count();
    let _ = writeln!(s, "### Run");
    let _ = writeln!(s);
    let _ = writeln!(
        s,
        "Size `{}` (seed {}): {} customers, {} invoices. Source DB {}, Data Shield dataset dir {}. \
         Generated in {:.1} s. Plan 45: real (validator, template, preview, `saiife __blind-calc`, \
         checker). Fake planner: {}. Name detector: {}.",
        meta.size,
        meta.seed,
        meta.customers,
        meta.invoices,
        mb(meta.source_bytes),
        mb(meta.shield_bytes),
        meta.gen_time.as_secs_f64(),
        if meta.careful_planner { "careful" } else { "naive" },
        meta.ner
    );
    let _ = writeln!(s);
    s.push_str(&build_table(&meta.build_phases));
    let _ = writeln!(s);
    if meta.leak_not_checked.is_empty() {
        let _ = writeln!(s, "Leak check: every Identifier-class column loaded.");
    } else {
        let _ = writeln!(
            s,
            "Leak check: **not checked** (over {} distinct values): {}.",
            crate::leak::MAX_DISTINCT,
            meta.leak_not_checked.join(", ")
        );
    }
    let _ = writeln!(s);
    let _ = writeln!(s, "### Totals");
    let _ = writeln!(s);
    let _ = writeln!(s, "{}", totals_line(outs));
    let _ = writeln!(s);
    let _ = writeln!(
        s,
        "{n} questions ({answerable} should be answered, {} should be refused).",
        n - answerable
    );
    let _ = writeln!(s);
    let _ = writeln!(s, "| outcome | questions | share |");
    let _ = writeln!(s, "|---|---:|---:|");
    for r in [
        Res::Correct,
        Res::CorrectHidden,
        Res::CorrectRefusal,
        Res::Withheld,
        Res::Refused,
        Res::Wrong,
        Res::Leak,
    ] {
        let _ = writeln!(
            s,
            "| {} | {} | {} |",
            r.as_str(),
            count(r),
            pct(count(r), n)
        );
    }
    let _ = writeln!(s);
    let _ = writeln!(
        s,
        "Of the {answerable} answerable questions, {} ({}) were answered correctly ({} with hidden identifiers).",
        outs.iter().filter(|o| o.res.is_correct()).count(),
        pct(
            outs.iter().filter(|o| o.res.is_correct()).count(),
            answerable
        ),
        count(Res::CorrectHidden)
    );
    let _ = writeln!(s);

    // Per category.
    let mut cats: BTreeMap<&str, Vec<&Outcome>> = BTreeMap::new();
    for o in outs {
        cats.entry(o.category).or_default().push(o);
    }
    let _ = writeln!(s, "### Per category");
    let _ = writeln!(s);
    let _ = writeln!(
        s,
        "| category | n | expect | correct | correct (hidden) | refused (correctly) | withheld | refused | WRONG | LEAK | answered after a prompt | top refusal reason |"
    );
    let _ = writeln!(
        s,
        "|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|"
    );
    for (c, v) in &cats {
        let k = |r: Res| v.iter().filter(|o| o.res == r).count();
        let mut exp: Vec<&str> = v.iter().map(|o| o.expect.as_str()).collect();
        exp.sort_unstable();
        exp.dedup();
        let prompted = v
            .iter()
            .filter(|o| o.res.is_correct() && !o.prompts.is_empty())
            .count();
        let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
        for o in v.iter().filter(|o| o.res == Res::Refused) {
            if let Some(r) = &o.reason {
                *reasons.entry(reason_key(r)).or_default() += 1;
            }
        }
        let top = reasons
            .iter()
            .max_by_key(|(r, n)| (**n, std::cmp::Reverse((*r).clone())))
            .map_or("-".to_string(), |(r, n)| format!("{r} ({n})"));
        let _ = writeln!(
            s,
            "| {c} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            v.len(),
            exp.join("/"),
            k(Res::Correct),
            k(Res::CorrectHidden),
            k(Res::CorrectRefusal),
            k(Res::Withheld),
            k(Res::Refused),
            k(Res::Wrong),
            k(Res::Leak),
            prompted,
            top
        );
    }
    let _ = writeln!(s);

    // Refusal reasons (answerable questions that were refused).
    let refused: Vec<&Outcome> = outs.iter().filter(|o| o.res == Res::Refused).collect();
    let mut reasons: BTreeMap<String, Vec<&Outcome>> = BTreeMap::new();
    for o in &refused {
        reasons
            .entry(o.reason.clone().unwrap_or_default())
            .or_default()
            .push(o);
    }
    let mut rv: Vec<(String, Vec<&Outcome>)> = reasons.into_iter().collect();
    rv.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
    let _ = writeln!(s, "### Refusal reasons (answerable questions refused)");
    let _ = writeln!(s);
    let _ = writeln!(
        s,
        "| reason | questions | share of answerable | categories |"
    );
    let _ = writeln!(s, "|---|---:|---:|---|");
    for (r, v) in &rv {
        let mut cs: Vec<&str> = v.iter().map(|o| o.category).collect();
        cs.sort_unstable();
        cs.dedup();
        let _ = writeln!(
            s,
            "| {r} | {} | {} | {} |",
            v.len(),
            pct(v.len(), answerable),
            cs.join(", ")
        );
    }
    let _ = writeln!(s);
    let mut cr: BTreeMap<String, usize> = BTreeMap::new();
    for o in outs.iter().filter(|o| o.res.is_refusal()) {
        *cr.entry(o.reason.clone().unwrap_or_default()).or_default() += 1;
    }
    let _ = writeln!(s, "### Why the must-refuse questions were refused");
    let _ = writeln!(s);
    let _ = writeln!(s, "| reason | questions |");
    let _ = writeln!(s, "|---|---:|");
    let mut crv: Vec<_> = cr.into_iter().collect();
    crv.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    for (r, k) in crv {
        let _ = writeln!(s, "| {r} | {k} |");
    }
    let _ = writeln!(s);

    // Wrong answers.
    let _ = writeln!(s, "### WRONG answers");
    let _ = writeln!(s);
    let wrong: Vec<&Outcome> = outs.iter().filter(|o| o.res == Res::Wrong).collect();
    if wrong.is_empty() {
        let _ = writeln!(s, "None.");
    } else {
        for o in wrong {
            let _ = writeln!(
                s,
                "- `{}` ({}): {} -- {}",
                o.id,
                o.lang,
                o.text,
                o.reason.as_deref().unwrap_or("")
            );
        }
    }
    let _ = writeln!(s);

    // Leaks: the columns only, never the values.
    let _ = writeln!(s, "### LEAKS");
    let _ = writeln!(s);
    let leaks: Vec<&Outcome> = outs.iter().filter(|o| o.res == Res::Leak).collect();
    if leaks.is_empty() {
        let _ = writeln!(s, "None.");
    } else {
        for o in leaks {
            let _ = writeln!(s, "- `{}` ({}): {}", o.id, o.lang, o.leaks.join(", "));
        }
    }
    let _ = writeln!(s);

    // Prompts.
    let mut pr: BTreeMap<&str, usize> = BTreeMap::new();
    for o in outs {
        for p in &o.prompts {
            *pr.entry(p).or_default() += 1;
        }
    }
    let _ = writeln!(s, "### Local prompts the coworker answered");
    let _ = writeln!(s);
    if pr.is_empty() {
        let _ = writeln!(s, "None.");
    } else {
        for (p, k) in pr {
            let _ = writeln!(s, "- `{p}`: {k}");
        }
    }
    let _ = writeln!(s);

    // Timings.
    let _ = writeln!(s, "### Timings per question (ms)");
    let _ = writeln!(s);
    let _ = writeln!(s, "Stages a question did not reach are left out of that stage's numbers. The planner is the local fake (a real one adds a network round trip).");
    let _ = writeln!(s);
    let _ = writeln!(s, "| stage | reached | p50 | p95 | max |");
    let _ = writeln!(s, "|---|---:|---:|---:|---:|");
    let mut row = |name: &str, mut v: Vec<Duration>| {
        let k = v.len();
        let (a, b, c) = (
            quantile(&mut v, 0.5),
            quantile(&mut v, 0.95),
            quantile(&mut v, 1.0),
        );
        let _ = writeln!(
            s,
            "| {name} | {k} | {:.2} | {:.2} | {:.2} |",
            ms(a),
            ms(b),
            ms(c)
        );
    };
    for (i, st) in STAGES.iter().enumerate() {
        let v: Vec<Duration> = outs
            .iter()
            .map(|o| o.times[i])
            .filter(|d| !d.is_zero())
            .collect();
        row(st, v);
    }
    row(
        "total (Data Shield path)",
        outs.iter().map(|o| o.total).collect(),
    );
    row(
        "reference (direct SQL)",
        outs.iter().map(|o| o.reference).collect(),
    );
    let _ = writeln!(s);

    // Classification.
    let _ = writeln!(s, "### Column classes (accept-all)");
    let _ = writeln!(s);
    let _ = writeln!(s, "| column | class | reason |");
    let _ = writeln!(s, "|---|---|---|");
    for (c, k, r) in &meta.classes {
        let _ = writeln!(s, "| {c} | {k} | {r} |");
    }
    let _ = writeln!(s);

    // Every question.
    let _ = writeln!(s, "### Every question");
    let _ = writeln!(s);
    let _ = writeln!(s, "| id | lang | expect | outcome | prompts | reason | ms | question | parameterized (what the planner saw) |");
    let _ = writeln!(s, "|---|---|---|---|---|---|---:|---|---|");
    for o in outs {
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {} | {} | {:.1} | {} | {} |",
            o.id,
            o.lang,
            o.expect.as_str(),
            o.res.as_str(),
            o.prompts.join(" "),
            o.reason.as_deref().unwrap_or(""),
            ms(o.total),
            o.text.replace('|', "\\|"),
            o.sent.replace('|', "\\|")
        );
    }
    s
}
