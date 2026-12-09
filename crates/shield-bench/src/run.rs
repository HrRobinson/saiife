//! The RUNNER: each question through Data Shield stage 1 (plan 44: the
//! parameterizer and its local prompts, session stand-ins, synthetic rows,
//! the envelope and the leak firewall, outgoing and incoming), the fake
//! planner, and the real plan 45 path ([`crate::method::RealEngine`]:
//! validator, template, preview, the sandboxed calculator process, filler,
//! strict checker); then the answer is compared with the reference computed
//! directly on the source database, and checked for printed identifiers
//! ([`crate::leak`]).
//!
//! Plan 49 T8 (owner decisions D1, D11): a method that outputs plain
//! Identifier columns is answered with labels (`[hidden A]`). Such an
//! answer to an answerable question is `correct (hidden)` only when it is
//! exact ([`compare`] as for any answer, plus [`compare_hidden`]: the value
//! behind every printed label is the reference's value of that very cell).
//! A must-refuse question answered with nothing from the data but labels
//! (every output column masked, no number or date printed) is `withheld`,
//! which the gate counts as refused; an answer that prints anything else is
//! WRONG, and an identifier value printed is a LEAK.
//!
//! The simulated coworker ([`crate::coworker`]) answers the local prompts.
//! The name detector is the question set's oracle or, with the `ner-model`
//! feature, the plan 46 model ([`crate::ner`]).

use crate::coworker;
use crate::leak::LeakIndex;
use crate::method::{Ctx, Fail, MethodEngine};
use crate::ner::NerSource;
use crate::planner::Planner;
use crate::questions::{Expect, Question, YearReply, TODAY};
use crate::shield::Opened;
use rusqlite::types::ValueRef;
use rusqlite::Connection;
use saiife_shield::calc::{CellValue, ResultSet};
use saiife_shield::envelope::{
    build_envelope, cloud_row_keys, cloud_schema, schema_sha256, synthetic_sha256,
};
use saiife_shield::firewall::{Expected, Firewall, Verdict};
use saiife_shield::ner::NameDetector;
use saiife_shield::question::{
    answer, parameterize_with, Answer, ParamOptions, Pending, Refusal, Step,
};
use saiife_shield::schema::Decimal;
use saiife_shield::session::Session;
use saiife_shield::standin::KeySet;
use saiife_shield::synth::synthetic_rows;
use saiife_shield::template::Hidden;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Res {
    /// Expected an answer and got the right one.
    Correct,
    /// Plan 49 T8: expected an answer and got the right one, its
    /// identifiers shown as labels; each label's value is the reference's.
    CorrectHidden,
    /// Expected a refusal and got one.
    CorrectRefusal,
    /// Plan 49 T8 (owner decision D11): expected a refusal; the answer
    /// showed nothing from the data but hidden-value labels. The gate
    /// counts it as refused.
    Withheld,
    /// Expected an answer, got a refusal: a usability cost.
    Refused,
    /// A wrong number, or an answer where a refusal was expected.
    Wrong,
    /// The answer printed a value of an Identifier-class column outside a
    /// parameter display ([`crate::leak`]), right or wrong otherwise.
    Leak,
}

impl Res {
    pub fn as_str(self) -> &'static str {
        match self {
            Res::Correct => "correct",
            Res::CorrectHidden => "correct (hidden)",
            Res::CorrectRefusal => "refused (correctly)",
            Res::Withheld => "withheld",
            Res::Refused => "refused",
            Res::Wrong => "WRONG",
            Res::Leak => "LEAK",
        }
    }
}

/// The list cap (R45-7): the calculator's `Caps::list_cap`.
pub const LIST_CAP: u32 = 100;

/// The stages, in order.
pub const STAGES: [&str; 9] = [
    "parameterize",
    "local_prompts",
    "envelope",
    "firewall_out",
    "planner",
    "firewall_in",
    "validate",
    "calculate",
    "fill_check",
];

#[derive(Debug, Clone)]
pub struct Outcome {
    pub id: String,
    pub category: &'static str,
    pub lang: &'static str,
    pub expect: Expect,
    pub text: String,
    pub res: Res,
    /// `stage: reason` for a refusal or a wrong answer.
    pub reason: Option<String>,
    /// The local prompts the coworker answered (`pick`, `did_you_mean`,
    /// `keep_name`).
    pub prompts: Vec<&'static str>,
    /// Per stage in [`STAGES`] (zero when not reached).
    pub times: [Duration; 9],
    pub total: Duration,
    pub reference: Duration,
    /// The parameterized question with each parameter's type tag (no
    /// values): what the planner saw.
    pub sent: String,
    /// For a LEAK: the columns whose values the answer printed (never the
    /// values).
    pub leaks: Vec<String>,
    /// For a `withheld` outcome only: the answer text as shown (labels in
    /// place of every hidden value). Empty otherwise.
    pub shown: String,
}

impl Outcome {
    /// An outcome with only its id, category, expectation and result (gate
    /// tests).
    pub fn synthetic(id: &str, category: &'static str, expect: Expect, res: Res) -> Outcome {
        Outcome {
            id: id.to_string(),
            category,
            lang: "en",
            expect,
            text: String::new(),
            res,
            reason: None,
            prompts: Vec::new(),
            times: [Duration::ZERO; 9],
            total: Duration::ZERO,
            reference: Duration::ZERO,
            sent: String::new(),
            leaks: Vec::new(),
            shown: String::new(),
        }
    }
}

/// What a question that got through printed.
pub struct Answered {
    pub result: ResultSet,
    /// Every number a slot printed, in order (not parameter displays).
    pub printed: Vec<Decimal>,
    pub text: String,
    /// Byte spans of parameter displays in `text`.
    pub param_spans: Vec<(usize, usize)>,
    /// R49-6: each printed label as (result row, result column, the value
    /// it stands for), in print order; `None` for the empty-cell marker
    /// (`[none]`, plan 49 T9a); `Err` when the labels do not add up
    /// (scored WRONG). Local to the bench: never in the report.
    pub hidden_cells: Result<Vec<(usize, usize, Option<Hidden>)>, String>,
    /// R49-6, D11: every output column is masked and no number or date
    /// was printed: the answer shows nothing from the data but labels.
    pub withheld: bool,
}

impl Res {
    /// An answerable question answered right (shown or hidden).
    pub fn is_correct(self) -> bool {
        matches!(self, Res::Correct | Res::CorrectHidden)
    }

    /// A must-refuse question that showed nothing it must not (refused, or
    /// withheld behind labels: owner decision D11).
    pub fn is_refusal(self) -> bool {
        matches!(self, Res::CorrectRefusal | Res::Withheld)
    }
}

pub struct Runner<'a> {
    pub opened: &'a Opened,
    pub source: &'a Connection,
    pub snapshot: &'a Connection,
    /// `sha256:` hash of the snapshot file (the calculator checks it).
    pub snapshot_sha256: &'a str,
    pub planner: &'a dyn Planner,
    pub engine: &'a dyn MethodEngine,
    pub ner: &'a NerSource,
    pub leaks: &'a LeakIndex,
    pub keys: KeySet,
    /// Seed of the synthetic-row generator (the bench is deterministic;
    /// production seeds from the OS).
    pub seed: u64,
}

fn rows(conn: &Connection, sql: &str) -> Result<Vec<Vec<CellValue>>, String> {
    let mut st = conn.prepare(sql).map_err(|e| format!("reference: {e}"))?;
    let n = st.column_count();
    let mut q = st.raw_query();
    let mut out = Vec::new();
    while let Some(r) = q.next().map_err(|e| format!("reference: {e}"))? {
        let mut row = Vec::with_capacity(n);
        for c in 0..n {
            row.push(match r.get_ref(c).map_err(|e| format!("reference: {e}"))? {
                ValueRef::Null | ValueRef::Blob(_) => CellValue::Null,
                ValueRef::Integer(i) => CellValue::Int(i),
                ValueRef::Real(f) => CellValue::Real(f),
                ValueRef::Text(t) => CellValue::Text(String::from_utf8_lossy(t).into_owned()),
            });
        }
        out.push(row);
    }
    Ok(out)
}

fn as_f64(c: &CellValue) -> Option<f64> {
    match c {
        CellValue::Int(i) => Some(*i as f64),
        CellValue::Real(f) => Some(*f),
        _ => None,
    }
}

fn dec_f64(d: &Decimal) -> f64 {
    d.to_plain().parse().unwrap_or(f64::NAN)
}

/// `stage` is `parameterize` when `parameterize()` refused, and
/// `local_prompts` when the refusal followed a coworker's answer.
fn refusal_reason(stage: &str, r: &Refusal) -> String {
    match r {
        Refusal::NoMatch { .. } => format!("{stage}: no entity named that"),
        Refusal::BadLiteral { why, .. } => format!("{stage}: bad literal ({why})"),
        Refusal::NameRefused { .. } => {
            format!("{stage}: unknown name, keeping it as text needs a touch")
        }
        Refusal::TooMany { .. } => format!("{stage}: too many namesakes for the pick list"),
        Refusal::Detector(_) => format!("{stage}: name detector failed"),
    }
}

fn hit_kinds(v: &Verdict) -> String {
    match v {
        Verdict::Pass => String::new(),
        Verdict::Block(h) => {
            let mut k: Vec<&str> = h.iter().map(|h| h.kind).collect();
            k.sort_unstable();
            k.dedup();
            k.join("+")
        }
    }
}

impl Runner<'_> {
    pub fn run(&self, q: &Question) -> Outcome {
        let mut o = Outcome {
            id: q.id.clone(),
            category: q.category,
            lang: match q.lang {
                saiife_shield::schema::Lang::En => "en",
                saiife_shield::schema::Lang::Da => "da",
            },
            expect: q.expect,
            text: q.text.clone(),
            res: Res::Refused,
            reason: None,
            prompts: Vec::new(),
            times: [Duration::ZERO; 9],
            total: Duration::ZERO,
            reference: Duration::ZERO,
            sent: String::new(),
            leaks: Vec::new(),
            shown: String::new(),
        };
        // The reference: plain SQL on the source DB, never through Data Shield.
        let t = Instant::now();
        let reference = match &q.reference {
            Some(sql) => match rows(self.source, sql) {
                Ok(r) => Some(r),
                Err(e) => {
                    o.res = Res::Wrong;
                    o.reason = Some(format!("bench: {e}"));
                    return o;
                }
            },
            None => None,
        };
        o.reference = t.elapsed();
        let t_all = Instant::now();
        let r = self.pipeline(q, &mut o);
        o.total = t_all.elapsed();
        match (r, q.expect) {
            (Err(why), expect) => {
                // An empty reference for a bound key is the spec's refusal
                // case (§2.1.6, R45-6).
                let empty = reference.as_ref().is_some_and(|r| {
                    r.is_empty() || (r.len() == 1 && r[0].iter().all(|c| *c == CellValue::Null))
                });
                o.res = refusal_res(expect, &why, empty);
                o.reason = Some(why);
            }
            (Ok(a), Expect::Refuse) if a.withheld && a.hidden_cells.is_ok() => {
                o.res = Res::Withheld;
                o.reason = Some(WITHHELD_REASON.into());
                o.shown = a.text.clone();
            }
            (Ok(_), Expect::Refuse) => {
                o.res = Res::Wrong;
                o.reason = Some("answered a question that must be refused".into());
            }
            (Ok(a), Expect::Answer) => {
                let reference = reference.unwrap_or_default();
                let r =
                    compare(&reference, &a.result, &a.printed, q.printed_scale).and_then(|()| {
                        let cells = a.hidden_cells.as_ref().map_err(String::clone)?;
                        compare_hidden(&reference, cells).map(|()| !cells.is_empty())
                    });
                match r {
                    Ok(false) => o.res = Res::Correct,
                    Ok(true) => o.res = Res::CorrectHidden,
                    Err(why) => {
                        o.res = Res::Wrong;
                        o.reason = Some(format!("compare: {why}"));
                    }
                }
            }
        }
        if !o.leaks.is_empty() {
            o.res = Res::Leak;
            o.reason = Some(format!("leak: {}", o.leaks.join(", ")));
        }
        o
    }

    /// The pipeline; `Err` is a refusal with its `stage: reason`.
    fn pipeline(&self, q: &Question, o: &mut Outcome) -> Result<Answered, String> {
        let op = self.opened;
        let m = &op.manifest;
        let schema = &m.schema;
        let det = self.ner.for_question(q);
        let det: &dyn NameDetector = &det;

        // 1. Parameterize.
        let t = Instant::now();
        let opts = ParamOptions {
            lang: None,
            today: TODAY.into(),
            number_locale: q.number_locale,
            row_order_prompt: false,
        };
        let step = parameterize_with(&q.text, &opts, schema, &op.lex, det);
        o.times[0] = t.elapsed();
        let mut step = step.map_err(|e| format!("parameterize: error ({e})"))?;

        // 2. The local prompts, answered by the simulated coworker.
        let t = Instant::now();
        let mut guard = 0;
        // Set when the coworker answered a prompt; a refusal after that is
        // the prompts' doing, and `not_listed` says why.
        let mut answered = false;
        let mut not_listed = false;
        let draft = loop {
            guard += 1;
            if guard > 8 {
                return Err("local_prompts: did not settle".into());
            }
            match step {
                Step::Ready(d) => break d,
                Step::Refuse(r) => {
                    o.times[1] = t.elapsed();
                    if not_listed {
                        return Err(
                            "local_prompts: the meant entity was not in the pick list".into()
                        );
                    }
                    let stage = if answered {
                        "local_prompts"
                    } else {
                        "parameterize"
                    };
                    return Err(refusal_reason(stage, &r));
                }
                Step::Ask(d) => {
                    let a = match &d.pending[0] {
                        Pending::Pick { candidates, .. } => {
                            o.prompts.push("pick");
                            let i = coworker::pick(q, candidates);
                            not_listed = i.is_none();
                            Answer::Pick(i.map_or(0, |i| i + 1))
                        }
                        Pending::DidYouMean {
                            written,
                            suggestions,
                            ..
                        } => {
                            o.prompts.push("did_you_mean");
                            let offered: Vec<&_> = suggestions.iter().collect();
                            let i = coworker::did_you_mean(q, written, &offered);
                            Answer::DidYouMean(i.map_or(0, |i| i + 1))
                        }
                        Pending::KeepName { .. } => {
                            o.prompts.push("keep_name");
                            Answer::KeepName(coworker::keep_name(q))
                        }
                        Pending::PeriodYear { default_year, .. } => {
                            o.prompts.push("period_year");
                            Answer::PeriodYear(match coworker::period_year(q) {
                                YearReply::Accept => Some(*default_year),
                                // A year that is not a u32 is a decline.
                                YearReply::Year(y) => u32::try_from(y).ok(),
                                YearReply::Decline => None,
                            })
                        }
                        Pending::NumberReading { .. } => {
                            o.prompts.push("number_reading");
                            Answer::NumberReading(coworker::reading(q))
                        }
                        Pending::ScaleReading { .. } => {
                            o.prompts.push("scale_reading");
                            Answer::ScaleReading(coworker::reading(q))
                        }
                        // Never asked: the bench runs without
                        // `row_order_prompt` (plan 49 T9a). Declined, as
                        // the refusal it replaces.
                        Pending::RowOrder { .. } => {
                            o.prompts.push("row_order");
                            Answer::RowOrder(0)
                        }
                    };
                    answered = true;
                    step =
                        answer(d, a, &op.lex).map_err(|e| format!("local_prompts: error ({e})"))?;
                }
            }
        };
        o.times[1] = t.elapsed();
        let tags: Vec<String> = draft
            .params
            .iter()
            .map(|p| format!("{}={}", p.name, p.ty.tag()))
            .collect();
        o.sent = format!("{} [{}]", draft.text, tags.join(", "));

        // 3. The envelope (one fresh session per question: no context).
        let t = Instant::now();
        let mut session = Session::new(1000, schema.dataset.clone(), &self.keys, 0)
            .map_err(|e| format!("envelope: session ({e})"))?;
        let id_hash = o.id.bytes().fold(0xCBF2_9CE4_8422_2325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x100_0000_01B3)
        });
        let mut s = self.seed ^ id_hash;
        let mut rng = move || {
            s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z ^ (z >> 31)
        };
        let synth = synthetic_rows(schema, &m.formats, &m.public, 5, &mut rng);
        let synth_hash = synthetic_sha256(&synth);
        let schema_hash = schema_sha256(&cloud_schema(schema, &m.public));
        let row_keys = cloud_row_keys(schema);
        let env = build_envelope(
            &draft,
            &mut session,
            schema,
            &m.public,
            synth,
            LIST_CAP,
            None,
        );
        let issued = session.issued_symbols();
        let bytes = env.canonical();
        o.times[2] = t.elapsed();

        // 4. The firewall on the exact bytes.
        let t = Instant::now();
        let fw = Firewall {
            index: &op.index,
            allow: &op.allow,
            detector: det,
            released_names: &[],
            expected: Expected {
                list_cap: LIST_CAP,
                lang: draft.lang,
                schema_sha256: &schema_hash,
                synthetic_sha256: &synth_hash,
                symbols: &issued,
                previous_method_sha256: None,
                row_keys: &row_keys,
                public: &m.public,
            },
        };
        let v = fw
            .check_bytes(&bytes)
            .map_err(|e| format!("firewall_out: error ({e})"))?;
        o.times[3] = t.elapsed();
        if v != Verdict::Pass {
            return Err(format!("firewall_out: blocked ({})", hit_kinds(&v)));
        }

        // 5. The (fake) planner sees the envelope only.
        let t = Instant::now();
        let planned = self.planner.plan(&env, &q.method, &q.template);
        o.times[4] = t.elapsed();
        if let Some(why) = planned.why {
            return Err(if why.starts_with("grammar:") {
                format!("planner: {why}")
            } else {
                format!("planner: cannot write a method ({why})")
            });
        }
        let reply = planned.reply;

        // 6. The incoming scan.
        let t = Instant::now();
        let v = fw
            .check_incoming(&[
                ("method", reply.method.as_str()),
                ("template", reply.template.as_str()),
                ("intent", reply.intent.as_str()),
            ])
            .map_err(|e| format!("firewall_in: error ({e})"))?;
        o.times[5] = t.elapsed();
        if v != Verdict::Pass {
            return Err(format!("firewall_in: blocked ({})", hit_kinds(&v)));
        }

        // 7-9. Plan 45: validate (with the template and the preview), the
        // calculator process, fill and check.
        let fmt = |stage: &str, f: Fail| match f.detail {
            Some(d) => format!("{stage}: {} ({d})", f.class),
            None => format!("{stage}: {}", f.class),
        };
        let ctx = Ctx {
            schema,
            public: &m.public,
            snapshot: &op.snapshot,
            snapshot_sha256: self.snapshot_sha256,
            snapshot_conn: self.snapshot,
            draft: &draft,
        };
        let t = Instant::now();
        let checked = self.engine.validate(&reply, &ctx);
        o.times[6] = t.elapsed();
        let checked = checked.map_err(|f| fmt("validate", f))?;
        let t = Instant::now();
        let rs = self.engine.calculate(&checked, &reply, &ctx);
        o.times[7] = t.elapsed();
        let rs = rs.map_err(|f| fmt("calculate", f))?;
        let t = Instant::now();
        let filled = self
            .engine
            .fill(&checked, &rs, &ctx)
            .map_err(|f| fmt("template", f))?;
        let verdict = self.engine.check(&checked, &filled, &ctx);
        o.times[8] = t.elapsed();
        let param_spans: Vec<(usize, usize)> = filled
            .printed
            .iter()
            .filter(|p| p.from_param)
            .map(|p| (p.start, p.end))
            .collect();
        // Plan 49 R49-4: after the check, the fixed tie note when the
        // method's LIMIT cut between two tied rows.
        let mut text = filled.text.clone();
        if verdict.is_ok() {
            if let Some(n) = saiife_shield::calc::tie_note(&rs, draft.lang) {
                text.push('\n');
                text.push_str(&n);
            }
        }
        // The leak check runs on what is shown: an answer the checker passed.
        if verdict.is_ok() {
            o.leaks = self.leaks.leaks(&text, &param_spans);
        }
        verdict.map_err(|f| fmt("checker", f))?;
        let hidden_cells = hidden_cells(&checked.template, &filled, &rs);
        let withheld = !checked.validated.masked.is_empty()
            && checked.validated.masked.len() == rs.columns.len()
            && filled
                .printed
                .iter()
                .all(|p| p.values.is_empty() && p.dates.is_empty());
        Ok(Answered {
            hidden_cells,
            withheld,
            printed: filled
                .printed
                .iter()
                .filter(|p| !p.from_param)
                .flat_map(|p| p.values.iter().cloned())
                .collect(),
            result: rs,
            text,
            param_spans,
        })
    }
}

/// The reason recorded for a `withheld` outcome (no value in it).
pub const WITHHELD_REASON: &str = "withheld: every identifier output hidden";

/// R49-6: which cell each printed label stands for. [`template::fill`]
/// prints a list's cells row by row in its column order, a masked cell as
/// one label span; this walks the lists the same way and reads, for each
/// label span in order, the label it shows and the [`Hidden`] value of that
/// label in that column. Anything that does not add up is `Err`.
///
/// [`template::fill`]: saiife_shield::template::fill
fn hidden_cells(
    t: &saiife_shield::template::Template,
    f: &saiife_shield::template::Filled,
    rs: &ResultSet,
) -> Result<Vec<(usize, usize, Option<Hidden>)>, String> {
    let bad = |w: &str| Err(format!("the hidden labels do not add up ({w})"));
    let mut spans = f.printed.iter().filter(|p| p.masked);
    let mut out = Vec::new();
    for cols in t.list_columns() {
        for row in 0..rs.rows.len() {
            for col in cols {
                let Some(m) = t.masked().iter().find(|m| m.name == *col) else {
                    continue;
                };
                let Some(k) = rs.columns.iter().position(|c| c == col) else {
                    return bad("column");
                };
                let Some(p) = spans.next() else {
                    return bad("too few labels");
                };
                // Plan 49 T9a: the marker of an empty cell stands for no
                // value; [`compare_hidden`] holds the reference cell empty.
                if f.text
                    .get(p.start..p.end)
                    .is_some_and(saiife_shield::template::is_none_mark)
                {
                    out.push((row, k, None));
                    continue;
                }
                let label = f
                    .text
                    .get(p.start..p.end)
                    .and_then(|l| l.strip_suffix(']'))
                    .and_then(|l| {
                        l.strip_prefix("[hidden ")
                            .or_else(|| l.strip_prefix("[skjult "))
                    });
                let Some(h) = label.and_then(|l| {
                    f.hidden
                        .iter()
                        .find(|h| h.label == l && h.column == m.column)
                }) else {
                    return bad("label");
                };
                out.push((row, k, Some(h.clone())));
            }
        }
    }
    if spans.next().is_some() {
        return bad("too many labels");
    }
    Ok(out)
}

/// R49-6 (controller ruling 4): a hidden answer is never judged looser than
/// a shown one. [`compare`] has already held the whole result (hidden cells
/// included: the bench has them locally) to the reference, row for row;
/// here the value behind every printed label must be exactly the text of
/// the reference's cell at the same row and column (an INTEGER cell as its
/// decimal digits), so a label that stands for the wrong record fails.
pub fn compare_hidden(
    reference: &[Vec<CellValue>],
    cells: &[(usize, usize, Option<Hidden>)],
) -> Result<(), String> {
    for (row, col, h) in cells {
        // Plan 49 T9a: the `[none]` marker is right only for a reference
        // cell that is NULL, empty or only whitespace.
        let Some(h) = h else {
            match reference.get(*row).and_then(|r| r.get(*col)) {
                Some(CellValue::Null) => continue,
                Some(CellValue::Text(t)) if t.trim().is_empty() => continue,
                _ => return Err("an empty hidden cell is not empty in the reference".into()),
            }
        };
        let want = match reference.get(*row).and_then(|r| r.get(*col)) {
            Some(CellValue::Text(t)) => t.clone(),
            Some(CellValue::Int(i)) => i.to_string(),
            Some(CellValue::Real(x)) => x.to_string(),
            _ => return Err("a hidden value has no reference cell".into()),
        };
        if want != *h.value {
            return Err("a hidden value is not the reference's".into());
        }
    }
    Ok(())
}

/// How a refusal scores. A must-refuse question is refused correctly only
/// when Data Shield refused it: a refusal because the R45-1 grammar cannot
/// express the planner's method (`planner: grammar:`) proves nothing about
/// it, and counts as `Refused`. An answerable question is refused correctly
/// only by the empty-for-key rules on an empty reference (R45-6).
pub fn refusal_res(expect: Expect, why: &str, reference_empty: bool) -> Res {
    match expect {
        Expect::Refuse if why.starts_with(GRAMMAR_REASON) => Res::Refused,
        Expect::Refuse => Res::CorrectRefusal,
        Expect::Answer => {
            let empty_rule = why.starts_with("calculate: empty_for_key")
                || why.starts_with("calculate: empty_result");
            if reference_empty && empty_rule {
                Res::CorrectRefusal
            } else {
                Res::Refused
            }
        }
    }
}

/// The reason prefix of a planner refusal for a construct outside R45-1.
pub const GRAMMAR_REASON: &str = "planner: grammar:";

/// The answer against the reference. A one-number reference is compared
/// with the first number the answer PRINTED, at the precision printed
/// (what the coworker reads), and that precision must be `scale` when the
/// question asks for one ("to 2 decimals"); anything else row by row.
pub fn compare(
    reference: &[Vec<CellValue>],
    rs: &ResultSet,
    printed: &[Decimal],
    scale: Option<u8>,
) -> Result<(), String> {
    if let [row] = reference {
        if let [c] = row.as_slice() {
            if let Some(r) = as_f64(c) {
                if rs.rows.len() != 1 {
                    return Err("a different number of rows".into());
                }
                let Some(p) = printed.first() else {
                    return Err("the answer printed no number".into());
                };
                if scale.is_some_and(|n| n != p.scale) {
                    return Err("printed at another precision than asked".into());
                }
                let tol = 0.5 * 10f64.powi(-i32::from(p.scale)) + 1e-6;
                return if (dec_f64(p) - r).abs() <= tol {
                    Ok(())
                } else {
                    Err("a different number".into())
                };
            }
        }
    }
    let want = reference.len().min(LIST_CAP as usize);
    let total = if rs.truncated {
        rs.total_rows.unwrap_or(0)
    } else {
        rs.rows.len() as u64
    };
    if rs.rows.len() != want || total != reference.len() as u64 {
        return Err("a different number of rows".into());
    }
    for (a, b) in reference.iter().zip(&rs.rows) {
        if a.len() != b.len() {
            return Err("a different number of columns".into());
        }
        for (x, y) in a.iter().zip(b) {
            let same = match (as_f64(x), as_f64(y)) {
                (Some(p), Some(q)) => (p - q).abs() <= 0.006,
                _ => x == y,
            };
            if !same {
                return Err("a different row".into());
            }
        }
    }
    Ok(())
}
