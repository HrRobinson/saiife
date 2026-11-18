//! The RUNNER: each question through what exists of Data Shield stage 1
//! (plan 44: parameterizer + local resolution steps, session stand-ins,
//! synthetic rows, the envelope and the leak firewall, outgoing and
//! incoming), the fake planner, and the plan 45 stub; then the answer is
//! compared with the reference computed directly on the source database.
//!
//! The simulated coworker answers the local prompts the way a careful
//! person would: in a pick list, the candidate they mean (they see the city
//! and the customer number); "did you mean X?" yes only when X is the name
//! of whom they mean; keeping an unknown name as plain text (a `blind:name`
//! touch) no.
//!
//! TODO(plan 46): the name detector is a perfect ORACLE (it marks exactly
//! the person names the question set lists, as written). Swap in
//! `saiife_shield_ner` (the ONNX detector) when it lands, through the same
//! `NameDetector` trait, to measure its misses and false marks.

use crate::method::{Cell, Ctx, Fail, MethodEngine, LIST_CAP};
use crate::planner::Planner;
use crate::questions::{Expect, Question};
use crate::shield::Opened;
use rusqlite::types::ValueRef;
use rusqlite::Connection;
use saiife_shield::envelope::{build_envelope, cloud_schema, schema_sha256, synthetic_sha256};
use saiife_shield::firewall::{Expected, Firewall, Verdict};
use saiife_shield::ner::{ListDetector, NameDetector, SpanLabel};
use saiife_shield::norm::normalize;
use saiife_shield::question::{answer, parameterize, Answer, Pending, Refusal, Step};
use saiife_shield::schema::Decimal;
use saiife_shield::session::Session;
use saiife_shield::standin::KeySet;
use saiife_shield::synth::synthetic_rows;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Res {
    /// Expected an answer and got the right one.
    Correct,
    /// Expected a refusal and got one.
    CorrectRefusal,
    /// Expected an answer, got a refusal: a usability cost.
    Refused,
    /// A wrong number, or an answer where a refusal was expected.
    Wrong,
}

impl Res {
    pub fn as_str(self) -> &'static str {
        match self {
            Res::Correct => "correct",
            Res::CorrectRefusal => "refused (correctly)",
            Res::Refused => "refused",
            Res::Wrong => "WRONG",
        }
    }
}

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
}

pub struct Runner<'a> {
    pub opened: &'a Opened,
    pub source: &'a Connection,
    pub snapshot: &'a Connection,
    pub planner: &'a dyn Planner,
    pub engine: &'a dyn MethodEngine,
    pub keys: KeySet,
    /// Seed of the synthetic-row generator (the bench is deterministic;
    /// production seeds from the OS).
    pub seed: u64,
}

fn rows(conn: &Connection, sql: &str) -> Result<Vec<Vec<Cell>>, String> {
    let mut st = conn.prepare(sql).map_err(|e| format!("reference: {e}"))?;
    let n = st.column_count();
    let mut q = st.raw_query();
    let mut out = Vec::new();
    while let Some(r) = q.next().map_err(|e| format!("reference: {e}"))? {
        let mut row = Vec::with_capacity(n);
        for c in 0..n {
            row.push(match r.get_ref(c).map_err(|e| format!("reference: {e}"))? {
                ValueRef::Null | ValueRef::Blob(_) => Cell::Null,
                ValueRef::Integer(i) => Cell::Int(i),
                ValueRef::Real(f) => Cell::Real(f),
                ValueRef::Text(t) => Cell::Text(String::from_utf8_lossy(t).into_owned()),
            });
        }
        out.push(row);
    }
    Ok(out)
}

fn as_f64(c: &Cell) -> Option<f64> {
    match c {
        Cell::Int(i) => Some(*i as f64),
        Cell::Real(f) => Some(*f),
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
            (Err(why), Expect::Refuse) => {
                o.res = Res::CorrectRefusal;
                o.reason = Some(why);
            }
            (Err(why), Expect::Answer) => {
                // An empty reference for a bound key is the spec's refusal
                // case (§2.1.6, R45-6): correct only when that rule refused.
                let empty = reference.as_ref().is_some_and(|r| {
                    r.is_empty() || (r.len() == 1 && r[0].iter().all(|c| *c == Cell::Null))
                });
                o.res = if empty && why.starts_with("calculate: empty_for_key") {
                    Res::CorrectRefusal
                } else {
                    Res::Refused
                };
                o.reason = Some(why);
            }
            (Ok(_), Expect::Refuse) => {
                o.res = Res::Wrong;
                o.reason = Some("answered a question that must be refused".into());
            }
            (Ok((rs, printed)), Expect::Answer) => {
                let reference = reference.unwrap_or_default();
                match compare(&reference, &rs, &printed) {
                    Ok(()) => o.res = Res::Correct,
                    Err(why) => {
                        o.res = Res::Wrong;
                        o.reason = Some(format!("compare: {why}"));
                    }
                }
            }
        }
        o
    }

    /// The pipeline; `Err` is a refusal with its `stage: reason`.
    #[allow(clippy::type_complexity)]
    fn pipeline(
        &self,
        q: &Question,
        o: &mut Outcome,
    ) -> Result<(crate::method::ResultSet, Vec<Decimal>), String> {
        let op = self.opened;
        let m = &op.manifest;
        let schema = &m.schema;
        // TODO(plan 46): the ONNX detector instead of this oracle.
        let marked: Vec<(&str, SpanLabel)> = q
            .names
            .iter()
            .map(|n| (n.written.as_str(), SpanLabel::Person))
            .collect();
        let det = ListDetector::new(&marked);
        let det: &dyn NameDetector = &det;

        // 1. Parameterize.
        let t = Instant::now();
        let step = parameterize(&q.text, None, schema, &op.lex, det);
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
                            let i = candidates.iter().position(|c| {
                                q.names.iter().any(|n| {
                                    n.means
                                        .as_ref()
                                        .is_some_and(|(t, k, _)| *t == c.table && *k == c.key)
                                })
                            });
                            not_listed = i.is_none();
                            Answer::Pick(i.map_or(0, |i| i + 1))
                        }
                        Pending::DidYouMean {
                            written,
                            suggestion,
                            ..
                        } => {
                            o.prompts.push("did_you_mean");
                            let w = normalize(written);
                            let yes = q.names.iter().any(|n| {
                                let nw = normalize(&n.written);
                                (nw.contains(&w) || w.contains(&nw))
                                    && n.means.as_ref().is_some_and(|(t, _, name)| {
                                        *t == suggestion.table
                                            && normalize(name) == normalize(&suggestion.display)
                                    })
                            });
                            Answer::DidYouMean(yes)
                        }
                        Pending::KeepName { .. } => {
                            o.prompts.push("keep_name");
                            Answer::KeepName(false)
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
        let env = build_envelope(
            &draft,
            &mut session,
            schema,
            &m.public,
            synth,
            LIST_CAP as u32,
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
                list_cap: LIST_CAP as u32,
                lang: draft.lang,
                schema_sha256: &schema_hash,
                synthetic_sha256: &synth_hash,
                symbols: &issued,
                previous_method_sha256: None,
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
        let reply = self.planner.plan(&env, &q.method, &q.template);
        o.times[4] = t.elapsed();
        if let Some(why) = reply.needs_judgment {
            return Err(format!("planner: cannot write a method ({why})"));
        }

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

        // 7-9. The plan 45 stub: validate, calculate, fill and check.
        let fmt = |stage: &str, f: Fail| {
            if f.detail.is_empty() {
                format!("{stage}: {}", f.class)
            } else {
                format!("{stage}: {} ({})", f.class, f.detail)
            }
        };
        let t = Instant::now();
        let ctx = Ctx {
            public: &m.public,
            formats: &m.formats,
            params: &draft.params,
        };
        let val = self.engine.validate(&reply.method, &ctx);
        o.times[6] = t.elapsed();
        let val = val.map_err(|f| fmt("validate", f))?;
        let t = Instant::now();
        let rs = self.engine.run(self.snapshot, &val, &draft.params);
        o.times[7] = t.elapsed();
        let rs = rs.map_err(|f| fmt("calculate", f))?;
        let t = Instant::now();
        let filled = self
            .engine
            .fill(&reply.template, &rs, &draft.params, draft.lang)
            .map_err(|f| fmt("template", f))?;
        let checked = self
            .engine
            .check(&filled, &draft.original, &draft.params, draft.lang);
        o.times[8] = t.elapsed();
        checked.map_err(|f| fmt("checker", f))?;
        Ok((rs, filled.printed))
    }
}

/// The answer against the reference. A one-number reference is compared
/// with the first number the answer PRINTED, at the precision printed
/// (what the coworker reads); anything else row by row.
fn compare(
    reference: &[Vec<Cell>],
    rs: &crate::method::ResultSet,
    printed: &[Decimal],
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
                let tol = 0.5 * 10f64.powi(-i32::from(p.scale)) + 1e-6;
                return if (dec_f64(p) - r).abs() <= tol {
                    Ok(())
                } else {
                    Err("a different number".into())
                };
            }
        }
    }
    let want = reference.len().min(LIST_CAP);
    if rs.rows.len() != want || rs.total_rows != reference.len() as u64 {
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
