//! Plan 44 T3: the question parameterizer and the local resolution steps
//! (spec §2.1.6, §2.1.7, R44-2, R44-9).
//!
//! A question becomes a [`Draft`]: its text with every literal and entity
//! replaced by `:p1`, `:p2`, ... and the typed parameters bound locally.
//! Whatever needs the user (a pick between namesakes, "did you mean", keeping
//! an unknown name as text, the year of a year-less period) is a [`Pending`]
//! step answered with [`answer`].
//!
//! Plan 49 R49-3: unit tokens (`m²`) are folded and stay text, vulgar
//! fractions are amounts, `last quarter` binds on [`ParamOptions::today`],
//! `Q3` with no year asks for one, and a lone ordinal word stays text.
//!
//! Plan 49 R49-5: an ambiguous grouping (`10.000`) reads by an explicit
//! language, else by [`ParamOptions::number_locale`], else asks
//! [`Pending::NumberReading`]; one scale word for two numbers (`1 and 2
//! million`) asks [`Pending::ScaleReading`]; when only one reading is a
//! range it refuses ([`SCALE_ONE_READING`], owner decision 1). Owner
//! ruling O-2: `the first N` / `the last N` need an order word
//! ([`ROW_ORDER_MISSING`]); with [`ParamOptions::row_order_prompt`] the
//! missing order asks [`Pending::RowOrder`] instead, answered with
//! [`answer_row_order`] (plan 49 T9a).
//!
//! Plan 49 R49-2: when the dataset has a free-text column, quoted phrases
//! ([`find_quotes`]) are claimed before anything else and become one
//! [`ParamType::Phrase`] parameter each; the later steps read the question
//! with them blanked, so nothing inside the quotes is parsed further.
//!
//! Spans are claimed in this order (ruling P-12): the literals
//! ([`find_literals`]) first; then the lexicon spans, searched in each part of
//! the question between literals; then the name detector's spans, searched
//! over the whole question. A detector span inside a claimed span is
//! dropped; the parts of one that no claimed span covers are each handled as
//! a span of the detector's label.
//!
//! S-1: every offset is a byte offset into the original question, from code
//! that worked on that same string (the literal parser, the lexicon's token
//! spans, the detector), and every slice goes through `str::get`. A span that
//! does not fit is an error, never a panic. Folded copies are never sliced.
//!
//! Fail closed: a literal that does not parse, a detector error or a bad
//! detector span refuses the question; a lexicon error is an `Err`. Nothing
//! falls back to sending more text. Error texts are fixed strings.
//!
//! `Draft`, `Pending`, `Step`, `Refusal` and `Answer` print in `Debug` the
//! kinds, names of parameters and counts only: never the question, a name a
//! user wrote, or a candidate (ruling P-14).

use crate::error::ShieldError;
use crate::lang::{
    canonical_number, char_form_ok, default_year, detect_lang, disguised_words, find_ambiguous,
    find_literals_read, find_open_periods, is_format_char, number_words, parse_iso_date,
    relative_period, relative_phrase_end, text_form_bad, unit_spans, Literal, LiteralSpan,
    NumberLocale, PeriodKind, Readings, AMBIGUOUS_NUMBER, ORDINAL_WORDS,
};
use crate::lexicon::{Candidate, Lexicon, Resolve, SpanHit};
use crate::ner::{DetectError, NameDetector, NameSpan, SpanLabel};
use crate::norm::token_spans;
use crate::schema::{
    Bound, ColType, ColumnClass, Decimal, Lang, Param, ParamRole, ParamType, Schema,
};
use std::fmt;
use unicode_normalization::char::is_combining_mark;
use unicode_normalization::{is_nfc, is_nfkc, UnicodeNormalization};

/// The longest run of tokens the lexicon span finder tries at each start.
/// The lexicon does not record its longest entity name, so this is a fixed
/// cap: six tokens covers a full name with two middle names and a two-word
/// family name, and multi-word literal values (cities, segments) of that
/// length, while keeping the scan at 6 lookups per token.
pub const MAX_SPAN_TOKENS: usize = 6;

// ------------------------------------------------------------- types ----

/// A question with its parameters: plain public data (ruling P-16), so a
/// draft can be built by hand. `original` and `text` hold what the user
/// wrote: local only, and left out of `Debug`.
///
/// The invariants [`answer`] checks (an inconsistent draft is an `Err`):
/// `text` holds `:p1`..`:pK` once each, in order, for the K `params` (named
/// `p1`..`pK`), and nothing else shaped like a parameter; a `Pick` or
/// `DidYouMean` names an unbound param, each unbound param has exactly one
/// such step; a `DidYouMean` has 1 to [`MAX_SUGGESTIONS`] suggestions; a
/// `KeepName` span is the name's bytes in `original`.
/// [`parameterize`] also copies the text between the parameters from
/// `original` verbatim and sets each `display` to the text as written, but
/// [`answer`] does not verify either: a hand-built draft must keep them.
#[derive(Clone)]
pub struct Draft {
    pub lang: Lang,
    pub original: String,
    /// The question with `:pN` for each parameter, in draft form (review
    /// round 4): NFC, each run of whitespace one plain space, unit tokens
    /// folded (`m²` → `m2`); it always meets the firewall's text form
    /// ([`crate::lang::text_form_bad`]).
    pub text: String,
    pub params: Vec<Param>,
    /// In question order; `pending[0]` is the one [`answer`] answers.
    pub pending: Vec<Pending>,
    /// Plan 49 R49-5 (R10): where each parameter sits in `original`, as
    /// (param name, start, end) byte offsets. Local only (never in a calc
    /// job or the envelope): the checker reads a parameter's span by its
    /// bound value. A hand-built draft may leave it empty.
    pub param_spans: Vec<(String, usize, usize)>,
}

#[derive(Clone)]
pub enum Pending {
    /// More than one match: the user picks from a local list (spec §2.1.6).
    /// `too_many`: there were more than the [`crate::lexicon::MAX_CANDIDATES`]
    /// listed.
    Pick {
        param: String,
        word: String,
        candidates: Vec<Candidate>,
        too_many: bool,
    },
    /// An unknown name close to known names (R49-1, was R43-8): 1 to
    /// [`MAX_SUGGESTIONS`] suggestions, all of the param's entity table,
    /// nickname hits first. `more`: more names were as close as the last
    /// one listed. `word` is the entity word in the question's language, as
    /// in `Pick` (needed when a pick leads to a list or a refusal). The
    /// suggestions are local only: nothing binds until the user picks one.
    DidYouMean {
        param: String,
        word: String,
        written: String,
        suggestions: Vec<Candidate>,
        more: bool,
    },
    /// An unknown name kept as plain text needs a `blind:name` touch (R44-9).
    KeepName { span: (usize, usize), name: String },
    /// R49-3 (owner decision D3): a period with no year (`Q3`, `andet
    /// halvår`). `param` is an unbound `DateRange`; `written` is the period
    /// as written; `default_year` is the latest year in which it has fully
    /// ended on [`ParamOptions::today`].
    PeriodYear {
        param: String,
        written: String,
        kind: PeriodKind,
        default_year: u32,
    },
    /// R49-5: an ambiguous grouping (`10.000`) that no explicit language
    /// or number locale decides. `param` is an unbound `Amount` or
    /// `Percent`; `written` is the literal as written; `readings` are its
    /// two values, the grouping one first (`[10000, 10]`). Answering it
    /// also decides every later one written with the same separator.
    NumberReading {
        param: String,
        written: String,
        readings: [Decimal; 2],
    },
    /// R49-5: one scale word for two numbers (`between 1 and 2 million`).
    /// `params` are the two unbound `Amount`s; `written` the range as
    /// written; `readings` the pair with the scale on both ends first,
    /// then with the scale on the second only.
    ScaleReading {
        params: [String; 2],
        written: String,
        readings: [[Decimal; 2]; 2],
    },
    /// Owner ruling O-2 (plan 49 T9a): `the first 10` with no order. Only
    /// with [`ParamOptions::row_order_prompt`]. `written` is the row-count
    /// phrase as written (`the first 10`, `de 5 sidste`) and `span` its
    /// bytes in `original`; `choices` are the order words offered
    /// ([`row_order_choices`]: schema names only, which the cloud sees
    /// anyway), 1 to [`MAX_ROW_ORDER_CHOICES`]. While this step waits the
    /// draft has no parameters and an empty `text`, and this is its only
    /// step: [`answer_row_order`] re-reads the question with the chosen
    /// order added, from scratch.
    RowOrder {
        written: String,
        span: (usize, usize),
        choices: Vec<String>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// 1-based index into the list; 0 is "none of these".
    Pick(usize),
    /// 1-based index into the suggestions; 0 is "none of these" (the name
    /// then waits for the keep-as-text touch).
    DidYouMean(usize),
    /// True only after the touch was verified (plan 48).
    KeepName(bool),
    /// `Some(year)` binds the period in that year (1000..=9998); `None`
    /// declines and refuses with [`NO_YEAR`].
    PeriodYear(Option<u32>),
    /// 1 (grouping) or 2 (decimal); 0 refuses with
    /// [`crate::lang::AMBIGUOUS_NUMBER`].
    NumberReading(usize),
    /// 1 (the scale on both) or 2 (on the second only); 0 refuses with
    /// [`ONE_SCALE_TWO_NUMBERS`].
    ScaleReading(usize),
    /// 1-based index into the [`Pending::RowOrder`] choices; 0 refuses with
    /// [`ROW_ORDER_MISSING`]. [`answer`] takes only 0 (re-reading the
    /// question needs the schema): any other goes to [`answer_row_order`].
    RowOrder(usize),
}

/// The most names a "did you mean" offers (R49-1).
pub const MAX_SUGGESTIONS: usize = 3;

/// Refused: the user gave no year for a year-less period (R49-3).
pub const NO_YEAR: &str = "no year given";

/// How [`parameterize_with`] reads a question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamOptions {
    /// The question's language; `None` detects it (ruling P-27).
    pub lang: Option<Lang>,
    /// Today as ISO `YYYY-MM-DD`: resolves `last quarter` and the default
    /// year of `Q3`.
    pub today: String,
    /// R49-5: how an ambiguous grouping (`10.000`) reads when `lang` is not
    /// given: the user's remembered locale, else the dataset's. `None` (and
    /// no `lang`) asks with [`Pending::NumberReading`].
    pub number_locale: Option<NumberLocale>,
    /// Owner ruling O-2 (plan 49 T9a): a first/last N with no order asks
    /// [`Pending::RowOrder`] instead of refusing with
    /// [`ROW_ORDER_MISSING`]. Off by default ([`ParamOptions::now`]): the
    /// bench and every other caller keep the refusal; the daemon opts in.
    pub row_order_prompt: bool,
}

pub enum Step {
    Ready(Draft),
    /// `draft.pending[0]` is the question for the user.
    Ask(Draft),
    Refuse(Refusal),
}

#[derive(Clone, PartialEq, Eq)]
pub enum Refusal {
    /// `no <word> named that`; `written` is the user's text (local only).
    NoMatch { word: String, written: String },
    /// A literal that does not parse as its type (byte range), with a fixed
    /// reason (e.g. [`crate::lang::AMBIGUOUS_NUMBER`]); never the text.
    BadLiteral {
        span: (usize, usize),
        why: &'static str,
    },
    /// The user declined to keep an unknown name as text, or the touch failed.
    NameRefused { name: String },
    /// "None of these" on a list that was cut at the candidate cap.
    TooMany { word: String },
    /// The name detector failed or gave a span that does not fit (fixed text).
    Detector(String),
}

// ---------------------------------------------------- internal state ----

#[derive(Clone)]
struct Item {
    start: usize,
    end: usize,
    state: State,
    /// R49-4: a row count's role, carried into its `Param`.
    role: Option<ParamRole>,
}

#[derive(Clone)]
enum State {
    Bound {
        ty: ParamType,
        bound: Bound,
        display: String,
    },
    Pick {
        ent: Ent,
        candidates: Vec<Candidate>,
        too_many: bool,
    },
    DidYouMean {
        ent: Ent,
        suggestions: Vec<Candidate>,
        more: bool,
    },
    /// Waiting for KeepName.
    KeepAsk,
    /// Waiting for PeriodYear.
    PeriodAsk { kind: PeriodKind, default_year: u32 },
    /// Waiting for NumberReading.
    NumberAsk {
        ty: ParamType,
        readings: [Decimal; 2],
    },
    /// Waiting for ScaleReading: the low (`hi` false) or high end.
    ScaleAsk {
        readings: [[Decimal; 2]; 2],
        hi: bool,
    },
}

/// An entity table's parameter type and its word in the question's language.
#[derive(Clone)]
struct Ent {
    ty: ParamType,
    word: String,
}

fn ent(schema: &Schema, table: &str, lang: Lang) -> Result<Ent, ShieldError> {
    let e = schema.entity_for(table).ok_or(ShieldError::Corrupt(
        "the lexicon does not match the schema",
    ))?;
    Ok(Ent {
        ty: ParamType::Entity {
            table: e.table.clone(),
            word: e.word.clone(),
        },
        word: match lang {
            Lang::En => e.word.clone(),
            Lang::Da => e.word_da.clone(),
        },
    })
}

/// `Anna Berg, Aarhus (customer #4411)`: the name, the first `show` column
/// when it has a value, the entity word and the key.
fn entity_display(c: &Candidate, word: &str) -> String {
    let mut s = c.display.clone();
    if let Some((_, v)) = c.show.first() {
        if !v.is_empty() {
            s.push_str(", ");
            s.push_str(v);
        }
    }
    format!("{s} ({word} #{})", c.key)
}

fn bad_span() -> ShieldError {
    ShieldError::Corrupt("a span does not fit the question")
}

fn slice(s: &str, a: usize, b: usize) -> Result<&str, ShieldError> {
    if a >= b {
        return Err(bad_span());
    }
    s.get(a..b).ok_or_else(bad_span)
}

// ------------------------------------------------------ parameterize ----

/// A span found before resolution.
enum Raw {
    Lit(Literal),
    /// R49-4: the N of a row-count phrase, in 1..=[`MAX_ROW_COUNT`].
    RowCount(i64),
    /// `last quarter`: bound, shown with the period it names.
    Relative(Literal),
    /// `Q3` with no year.
    Open(PeriodKind),
    Entity(String),
    Text(String, String, String),
    Person,
    /// R49-5: an undecided ambiguous grouping (provisional literal, readings).
    Reading(Literal, [Decimal; 2]),
    /// R49-5: one end of a range with one scale word.
    Scale([[Decimal; 2]; 2], bool),
    /// R49-2: a quoted phrase, bound as written (trimmed, collapsed).
    Phrase(String),
}

fn literal_state(lit: Literal, written: &str) -> State {
    let (ty, bound) = match lit {
        Literal::Amount { value, .. } => (ParamType::Amount, Bound::Amount(value)),
        Literal::Integer(n) => (ParamType::Integer, Bound::Integer(n)),
        Literal::Percent(p) => (ParamType::Percent, Bound::Percent(p)),
        Literal::Date(d) => (ParamType::Date, Bound::Date(d)),
        Literal::DateRange { from, to_exclusive } => {
            (ParamType::DateRange, Bound::DateRange(from, to_exclusive))
        }
    };
    State::Bound {
        ty,
        bound,
        display: written.to_string(),
    }
}

fn detect_text(e: &DetectError) -> &'static str {
    match e {
        DetectError::Unavailable(_) => "the name detector is not available",
        DetectError::Failed => "the name detector failed",
    }
}

/// The first and last token of `s[a..b]`, as offsets into `s`; None when
/// the part holds no letter or digit.
fn trim(s: &str, a: usize, b: usize) -> Result<Option<(usize, usize)>, ShieldError> {
    let t = token_spans(slice(s, a, b)?);
    Ok(match (t.first(), t.last()) {
        (Some(f), Some(l)) => Some((a + f.1, a + l.2)),
        _ => None,
    })
}

/// `a..b` minus the claimed spans (sorted, not overlapping).
fn uncovered(a: usize, b: usize, claimed: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut at = a;
    for &(cs, ce) in claimed {
        if ce <= at || cs >= b {
            continue;
        }
        if cs > at {
            out.push((at, cs));
        }
        at = at.max(ce);
    }
    if at < b {
        out.push((at, b));
    }
    out
}

/// Turns a question into a draft: the literals and entities become
/// parameters, and each name that does not resolve becomes a pending step.
/// [`parameterize_with`] with today's date (UTC) from the system clock.
pub fn parameterize(
    question: &str,
    lang: Option<Lang>,
    schema: &Schema,
    lex: &Lexicon,
    det: &dyn NameDetector,
) -> Result<Step, ShieldError> {
    parameterize_with(question, &ParamOptions::now(lang, None)?, schema, lex, det)
}

impl ParamOptions {
    /// The options for today (UTC, from the system clock), `lang` and the
    /// number locale (R49-5: the user's remembered one, else the
    /// dataset's `number_locale`).
    pub fn now(
        lang: Option<Lang>,
        number_locale: Option<NumberLocale>,
    ) -> Result<ParamOptions, ShieldError> {
        Ok(ParamOptions {
            lang,
            today: today_utc()?,
            number_locale,
            row_order_prompt: false,
        })
    }
}

/// Today (UTC) as `YYYY-MM-DD`. A clock before 1970 is an error.
fn today_utc() -> Result<String, ShieldError> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ShieldError::Corrupt("the system clock is before 1970"))?
        .as_secs();
    let (y, m, d) = crate::firewall::civil_from_days((secs / 86_400) as i64);
    Ok(format!("{y:04}-{m:02}-{d:02}"))
}

/// What the literal scan found at a span.
#[derive(Clone, PartialEq, Eq)]
enum Found {
    Lit(Literal),
    RowCount(i64),
    Relative(Literal),
    Open(PeriodKind),
    /// R49-5: an undecided ambiguous grouping: the provisional literal (read
    /// as a grouping) and the two readings of the whole literal.
    Reading(Literal, [Decimal; 2]),
    /// R49-5: one end (`hi`) of a range with one scale word.
    Scale([[Decimal; 2]; 2], bool),
    /// R49-2: a quoted phrase (not from the scan: [`find_quotes`]).
    Phrase(String),
}

/// Steps 1 and 1b: the literals, the relative periods and the year-less
/// periods of `q`, in order and not overlapping, checked for split meanings.
/// `Err` is a refusal: (span, why).
///
/// R49-3: a relative period (`last quarter of 2025`) takes the literals
/// inside it. A year-less period (`Q3`, `3. kvartal`) is open only when no
/// other date is in the question (`Q2 in 2025` refuses as before); a bad
/// number (`Q5`) always refuses. A literal that crosses a period's edge
/// refuses.
///
/// R49-5: `readings` decide the ambiguous groupings they can; each other
/// one becomes a [`Found::Reading`] with the values of both readings (two
/// passes of the literal parser that must agree on every span and kind,
/// else it refuses). A range with one scale word (`1 and 2 million`)
/// becomes two [`Found::Scale`] ends.
#[allow(clippy::type_complexity)]
fn scan(
    q: &str,
    lang: Lang,
    readings: Readings,
    today: &str,
    orders: &OrderNames,
) -> Result<Vec<(usize, usize, Found)>, (usize, usize, &'static str)> {
    let mut amb = Vec::new();
    let lits = find_literals_read(q, lang, readings, Some(&mut amb))
        .map_err(|e| (e.start, e.end, e.why))?;
    // The literals holding an undecided grouping: (start, both readings).
    let mut undecided: Vec<(usize, [Decimal; 2])> = Vec::new();
    if let Some(first) = amb.first() {
        let refuse = (first.start, first.end, AMBIGUOUS_NUMBER);
        let alt = find_literals_read(q, lang, readings.or_all(false), None).map_err(|_| refuse)?;
        if alt.len() != lits.len() {
            return Err(refuse);
        }
        for (g, d) in lits.iter().zip(&alt) {
            if (g.start, g.end) != (d.start, d.end) {
                return Err(refuse);
            }
            let held = amb
                .iter()
                .filter(|a| g.start <= a.start && a.end <= g.end)
                .count();
            match (held, &g.lit, &d.lit) {
                (0, _, _) => {}
                (1, Literal::Amount { value: a, .. }, Literal::Amount { value: b, .. })
                | (1, Literal::Percent(a), Literal::Percent(b)) => {
                    undecided.push((g.start, [*a, *b]))
                }
                _ => return Err((g.start, g.end, AMBIGUOUS_NUMBER)),
            }
        }
        if undecided.len() != amb.len() {
            return Err(refuse);
        }
    }
    // R49-4: the closed list of row-count phrases, before anything reads
    // `first 10` as two numbers.
    let lits = row_counts(q, lits, orders)?;
    let mut periods: Vec<(usize, usize, Found)> = Vec::new();
    let mut i = 0;
    while let Some(c) = q.get(i..).and_then(|t| t.chars().next()) {
        if c.is_alphabetic() {
            if let Some((end, lit)) = relative_period(q, i, lang, today) {
                periods.push((i, end, Found::Relative(lit)));
                i = end;
                continue;
            }
            // Review F3: a relative period that does not bind is never
            // left as text.
            if let Some(end) = relative_phrase_end(q, i) {
                return Err((i, end, UNBOUND_WORD));
            }
        }
        i += c.len_utf8();
    }
    let overlaps = |a: usize, b: usize, set: &[(usize, usize, Found)]| {
        set.iter().find(|p| a < p.1 && p.0 < b).map(|p| (p.0, p.1))
    };
    let has_date = !periods.is_empty()
        || lits.iter().any(|(l, _)| {
            matches!(l.lit, Literal::Date(_) | Literal::DateRange { .. })
                && overlaps(l.start, l.end, &periods).is_none()
        });
    for o in find_open_periods(q, lang) {
        if overlaps(o.start, o.end, &periods).is_some() {
            continue;
        }
        if !o.kind.is_valid() {
            return Err((o.start, o.end, o.kind.why()));
        }
        if !has_date {
            periods.push((o.start, o.end, Found::Open(o.kind)));
        }
    }
    let mut out = periods.clone();
    for (l, rows) in lits {
        match overlaps(l.start, l.end, &periods) {
            Some((a, b)) if a <= l.start && l.end <= b => {}
            Some(_) => return Err((l.start, l.end, UNBOUND_WORD)),
            None => match (rows, l.lit) {
                (true, Literal::Integer(n)) => out.push((l.start, l.end, Found::RowCount(n))),
                (_, lit) => match undecided.iter().find(|u| u.0 == l.start) {
                    Some((_, r)) => out.push((l.start, l.end, Found::Reading(lit, *r))),
                    None => out.push((l.start, l.end, Found::Lit(lit))),
                },
            },
        }
    }
    out.sort_by_key(|x| x.0);
    let spans: Vec<LiteralSpan> = out
        .iter()
        .map(|(a, b, f)| LiteralSpan {
            start: *a,
            end: *b,
            lit: match f {
                Found::Lit(l) | Found::Relative(l) | Found::Reading(l, _) => l.clone(),
                // Never read, never bound: the scale ends are set only
                // after these spans are built (the R49-5 loop below), so
                // this arm is unreachable here; the 0 is a placeholder.
                Found::Scale(..) => Literal::Integer(0),
                // Never here: phrases join the scan's spans afterwards
                // (`parameterize_with`); the 0 is a placeholder.
                Found::Phrase(_) => Literal::Integer(0),
                Found::RowCount(n) => Literal::Integer(*n),
                Found::Open(_) => Literal::DateRange {
                    from: String::new(),
                    to_exclusive: String::new(),
                },
            },
        })
        .collect();
    // Bench item 1: never a period, ordinal or scale meaning split across
    // a parameter and plain words (fail closed).
    let mut pairs = Vec::new();
    if let Some(x) = split_meaning(q, &spans, &mut pairs) {
        return Err(x);
    }
    // R49-5: a range with one scale word asks which reading is meant.
    for i in pairs {
        let (x, y) = (&spans[i], &spans[i + 1]);
        if matches!(out[i].2, Found::Reading(..)) || matches!(out[i + 1].2, Found::Reading(..)) {
            return Err((x.start, y.end, AMBIGUOUS_NUMBER));
        }
        if !matches!((&out[i].2, &out[i + 1].2), (Found::Lit(_), Found::Lit(_))) {
            return Err((x.start, y.end, ONE_SCALE_TWO_NUMBERS));
        }
        let r = scale_readings(q, lang, readings, x, y).ok_or((
            x.start,
            y.end,
            ONE_SCALE_TWO_NUMBERS,
        ))?;
        // Final review (p49 T5): a reading whose low end exceeds its high
        // end is no range (`from 500 to 2 million` is never 500 million ..
        // 2 million). Both left: ask. One left: owner decision 1
        // (2026-12-02) refuses with [`SCALE_ONE_READING`]: never bound
        // silently until the T9 confirmation prompt exists. None left:
        // refuse.
        let ok = r.iter().filter(|[lo, hi]| lo <= hi).count();
        match ok {
            2 => {
                out[i].2 = Found::Scale(r, false);
                out[i + 1].2 = Found::Scale(r, true);
            }
            1 => return Err((x.start, y.end, SCALE_ONE_READING)),
            _ => return Err((x.start, y.end, ONE_SCALE_TWO_NUMBERS)),
        }
    }
    // Review round 3: an ordinal word is a number. One left as text (a
    // language the question was not read in) refuses: never sent as text.
    let mut at = 0;
    while let Some(c) = q.get(at..).and_then(|t| t.chars().next()) {
        if !c.is_alphabetic() {
            at += c.len_utf8();
            continue;
        }
        let e = at
            + q[at..]
                .chars()
                .take_while(|c| c.is_alphabetic())
                .map(char::len_utf8)
                .sum::<usize>();
        let w = q[at..e].to_lowercase();
        let covered = out.iter().any(|(a, b, _)| *a < e && at < *b);
        if !covered && ORDINAL_WORDS.contains(&w.as_str()) {
            return Err((at, e, UNBOUND_WORD));
        }
        at = e;
    }
    Ok(out)
}

/// `Q3 2026`, `H1 2026`: the period a quarter or half-year range names.
fn period_label(lit: &Literal) -> Option<String> {
    let Literal::DateRange { from, to_exclusive } = lit else {
        return None;
    };
    let (y, m, _) = parse_iso_date(from)?;
    let (y2, m2, _) = parse_iso_date(to_exclusive)?;
    let months = (y2 * 12 + m2).checked_sub(y * 12 + m)?;
    match months {
        3 => Some(format!("Q{} {y}", (m - 1) / 3 + 1)),
        6 => Some(format!("H{} {y}", (m - 1) / 6 + 1)),
        _ => None,
    }
}

/// [`parameterize`] with explicit options: the language and today's date.
/// A `today` that is not a calendar date is an `Err`.
///
/// R49-3: unit tokens are folded (`m²` → `m2`) in `Draft::text` only;
/// `Draft::original` and every span stay offsets into `question` (S-1).
pub fn parameterize_with(
    question: &str,
    o: &ParamOptions,
    schema: &Schema,
    lex: &Lexicon,
    det: &dyn NameDetector,
) -> Result<Step, ShieldError> {
    if parse_iso_date(&o.today).is_none() {
        return Err(ShieldError::Corrupt("today is not a calendar date"));
    }
    // R49-5 (was ruling P-27): an explicit language reads `10,000` by its
    // decimal mark; else the number locale does; else the user is asked.
    // The detected language never decides.
    let (lang, readings) = match o.lang {
        Some(l) => (l, Readings::of(Some(NumberLocale::of(l)))),
        None => (detect_lang(question), Readings::of(o.number_locale)),
    };
    // A locale's reading is shown as read (R49-5 display).
    let locale_read = o.lang.is_none() && o.number_locale.is_some();

    // Review round 3: a format character can hide a word from every check.
    if let Some((a, c)) = question.char_indices().find(|&(_, c)| is_format_char(c)) {
        return Ok(Step::Refuse(Refusal::BadLiteral {
            span: (a, a + c.len_utf8()),
            why: FORMAT_CHAR,
        }));
    }
    // 0. A typed `:p9` would read as a parameter name (and R44-8 skips
    // those in the number scan): refuse it like a bad literal.
    if let Some((a, b)) = param_token(question, 0) {
        return Ok(Step::Refuse(Refusal::BadLiteral {
            span: (a, b),
            why: "a parameter name typed in the question",
        }));
    }

    // 0b. R49-2: with a free-text column in the dataset, quoted phrases
    // come first; every later step reads the question with them blanked.
    let (quotes, masked) = match quoted(question, schema) {
        Ok(v) => v,
        Err(r) => return Ok(Step::Refuse(r)),
    };

    // 1. Literals and periods. A decomposed letter (`halva` + U+030A from
    // macOS input or a PDF) hides a word from the parsers: the composed
    // text must read the same, and is checked first, so such a question
    // refuses as decomposed.
    let orders = OrderNames::of(schema);
    let found = scan(&masked, lang, readings, &o.today, &orders);
    if !is_nfc(&masked) {
        let nfc: String = masked.nfc().collect();
        let same = match (&found, scan(&nfc, lang, readings, &o.today, &orders)) {
            (Ok(a), Ok(b)) => a.len() == b.len() && a.iter().zip(&b).all(|(x, y)| x.2 == y.2),
            _ => false,
        };
        if !same {
            return Ok(Step::Refuse(Refusal::BadLiteral {
                span: (0, question.len()),
                why: DECOMPOSED,
            }));
        }
    }
    let mut found = match found {
        Ok(v) => v,
        // O-2 (plan 49 T9a): the missing order asks, when the caller
        // opted in and the dataset has an order to offer.
        Err((a, b, why)) if why == ROW_ORDER_MISSING && o.row_order_prompt => {
            let choices = row_order_choices(schema);
            if choices.is_empty() {
                return Ok(Step::Refuse(Refusal::BadLiteral { span: (a, b), why }));
            }
            let d = Draft {
                lang,
                original: question.to_string(),
                text: String::new(),
                params: Vec::new(),
                pending: vec![Pending::RowOrder {
                    written: slice(question, a, b)?.to_string(),
                    span: (a, b),
                    choices,
                }],
                param_spans: Vec::new(),
            };
            check(&d)?;
            return Ok(step(d));
        }
        Err((a, b, why)) => return Ok(Step::Refuse(Refusal::BadLiteral { span: (a, b), why })),
    };
    // A literal never reaches into a blanked phrase; one that would is a
    // span that does not fit.
    if found
        .iter()
        .any(|(a, b, _)| quotes.iter().any(|q| *a < q.end && q.start < *b))
    {
        return Err(bad_span());
    }
    found.extend(
        quotes
            .into_iter()
            .map(|q| (q.start, q.end, Found::Phrase(q.phrase))),
    );
    found.sort_by_key(|f| f.0);
    let mut raw: Vec<(usize, usize, Raw)> = Vec::new();
    let mut segments: Vec<(usize, usize)> = Vec::new();
    let mut at = 0;
    for (start, end, f) in found {
        if start < at {
            return Err(bad_span());
        }
        slice(question, start, end)?;
        segments.push((at, start));
        at = end;
        let r = match f {
            Found::Lit(l) => Raw::Lit(l),
            Found::RowCount(n) => Raw::RowCount(n),
            Found::Relative(l) => Raw::Relative(l),
            Found::Open(k) => Raw::Open(k),
            Found::Reading(l, r) => Raw::Reading(l, r),
            Found::Scale(r, hi) => Raw::Scale(r, hi),
            Found::Phrase(p) => Raw::Phrase(p),
        };
        raw.push((start, end, r));
    }
    segments.push((at, question.len()));

    // 2. Lexicon spans in the parts between literals.
    for (a, b) in segments {
        if a >= b {
            continue;
        }
        let seg = slice(question, a, b)?;
        for h in lex.find_spans(seg, MAX_SPAN_TOKENS)? {
            let (s, e, r) = match h {
                SpanHit::Entity { start, end, table } => (start, end, Raw::Entity(table)),
                SpanHit::Literal { start, end, hit } => {
                    let (t, c) = hit.column;
                    (start, end, Raw::Text(t, c, hit.value))
                }
            };
            let (s, e) = (
                s.checked_add(a).ok_or_else(bad_span)?,
                e.checked_add(a).ok_or_else(bad_span)?,
            );
            if e > b {
                return Err(bad_span());
            }
            slice(question, s, e)?;
            raw.push((s, e, r));
        }
    }
    raw.sort_by_key(|r| r.0);
    let mut claimed: Vec<(usize, usize)> = raw.iter().map(|r| (r.0, r.1)).collect();
    claimed.sort_unstable();
    if claimed.windows(2).any(|w| w[1].0 < w[0].1) {
        return Err(bad_span());
    }

    // 3. Detector spans over the whole question. Offsets are untrusted.
    let mut spans: Vec<NameSpan> = match det.detect(question) {
        Ok(v) => v,
        Err(e) => return Ok(Step::Refuse(Refusal::Detector(detect_text(&e).into()))),
    };
    if spans
        .iter()
        .any(|s| s.start >= s.end || question.get(s.start..s.end).is_none())
    {
        return Ok(Step::Refuse(Refusal::Detector(
            "the name detector gave a span outside the question".into(),
        )));
    }
    spans.sort_by_key(|s| (s.start, s.end));
    if spans.windows(2).any(|w| w[1].start < w[0].end) {
        return Ok(Step::Refuse(Refusal::Detector(
            "the name detector gave overlapping spans".into(),
        )));
    }
    for sp in spans {
        for (a, b) in uncovered(sp.start, sp.end, &claimed) {
            let Some((a, b)) = trim(question, a, b)? else {
                continue;
            };
            let piece = slice(question, a, b)?;
            // The whole part is a known name or value: as if the lexicon
            // had found it.
            let toks = token_spans(piece);
            let whole = match lex.find_spans(piece, MAX_SPAN_TOKENS)?.as_slice() {
                [h] => {
                    let (hs, he) = match h {
                        SpanHit::Entity { start, end, .. }
                        | SpanHit::Literal { start, end, .. } => (*start, *end),
                    };
                    let full = toks.first().map(|t| t.1) == Some(hs)
                        && toks.last().map(|t| t.2) == Some(he);
                    full.then(|| h.clone())
                }
                _ => None,
            };
            match whole {
                Some(SpanHit::Entity { table, .. }) => raw.push((a, b, Raw::Entity(table))),
                Some(SpanHit::Literal { hit, .. }) => {
                    let (t, c) = hit.column;
                    raw.push((a, b, Raw::Text(t, c, hit.value)));
                }
                // R44-9: an unknown Person must resolve or be kept by touch;
                // an unknown place, organization or other name stays text.
                None if sp.label == SpanLabel::Person => raw.push((a, b, Raw::Person)),
                None => {}
            }
        }
    }
    raw.sort_by_key(|r| r.0);

    // 4. Resolve in question order.
    let mut items = Vec::with_capacity(raw.len());
    for (start, end, r) in raw {
        let written = slice(question, start, end)?;
        let role = matches!(r, Raw::RowCount(_)).then_some(ParamRole::RowCount);
        let state = match r {
            Raw::Lit(l) => {
                let mut st = literal_state(l, written);
                if let (true, State::Bound { display, .. }) = (locale_read, &mut st) {
                    if let Some(shown) = read_display(written, None, readings, lang) {
                        *display = shown;
                    }
                }
                st
            }
            Raw::Reading(l, readings) => State::NumberAsk {
                ty: match l {
                    Literal::Amount { .. } => ParamType::Amount,
                    Literal::Percent(_) => ParamType::Percent,
                    _ => return Err(bad_span()),
                },
                readings,
            },
            Raw::Scale(readings, hi) => State::ScaleAsk { readings, hi },
            // R49-4: shown as the number alone (`the first 10` covers the
            // ordinal too).
            Raw::RowCount(n) => State::Bound {
                ty: ParamType::Integer,
                bound: Bound::Integer(n),
                display: n.to_string(),
            },
            Raw::Relative(l) => {
                let label = period_label(&l);
                let mut st = literal_state(l, written);
                if let (State::Bound { display, .. }, Some(label)) = (&mut st, label) {
                    *display = format!("{written} ({label})");
                }
                st
            }
            Raw::Open(kind) => State::PeriodAsk {
                kind,
                default_year: default_year(kind, &o.today),
            },
            Raw::Phrase(p) => State::Bound {
                ty: ParamType::Phrase,
                display: p.clone(),
                bound: Bound::Phrase(p),
            },
            Raw::Text(table, column, value) => State::Bound {
                ty: ParamType::Text { table, column },
                bound: Bound::Text(value),
                display: written.to_string(),
            },
            Raw::Entity(table) => {
                let e = ent(schema, &table, lang)?;
                let word = e.word.clone();
                match resolve_state(lex, e, &table, written)? {
                    Some(s) => s,
                    None => match suggest(lex, schema, lang, written)? {
                        Some(s) => s,
                        None => {
                            return Ok(Step::Refuse(Refusal::NoMatch {
                                word,
                                written: written.to_string(),
                            }));
                        }
                    },
                }
            }
            Raw::Person => suggest(lex, schema, lang, written)?.unwrap_or(State::KeepAsk),
        };
        items.push(Item {
            start,
            end,
            state,
            role,
        });
    }
    let d = match build(lang, question.to_string(), items)? {
        Ok(d) => d,
        Err(r) => return Ok(Step::Refuse(r)),
    };
    // The built draft must meet the invariants `answer` checks (a `:pN`
    // run into a digit, say): otherwise fail closed.
    check(&d)?;
    Ok(step(d))
}

// ------------------------------------------- quoted phrases (R49-2) ----

/// Refused (R49-2): a quoted phrase over [`MAX_PHRASE_CHARS`] characters
/// or [`MAX_PHRASE_WORDS`] words.
pub const PHRASE_TOO_LONG: &str = "phrase too long";
/// Refused (implementer ruling, plan 49 T6): an opening `"`, `“`, `„`, `«`
/// or `‘` with no closing quote. The user marked the rest as a phrase, so
/// it is not sent as text. A lone `'` is also an apostrophe (`'90s`) and
/// stays text, as before.
pub const QUOTE_NOT_CLOSED: &str = "a quote that is not closed";
/// The longest phrase, in characters after trimming and collapsing.
pub const MAX_PHRASE_CHARS: usize = 200;
/// The most words in a phrase.
pub const MAX_PHRASE_WORDS: usize = 12;

/// The quote pairs (R49-2): opening, closing.
const QUOTE_PAIRS: [(char, char); 6] = [
    ('\'', '\''),
    ('"', '"'),
    ('‘', '’'),
    ('“', '”'),
    ('„', '“'),
    ('«', '»'),
];

/// A quoted phrase in the question (R49-2): byte offsets into the
/// question, the quotes included, and the phrase trimmed, its inner
/// whitespace collapsed to one space, NFC. Local only.
#[derive(Clone, PartialEq, Eq)]
pub struct QuoteSpan {
    pub start: usize,
    /// Byte offset after the closing quote.
    pub end: usize,
    pub phrase: String,
}

impl fmt::Debug for QuoteSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuoteSpan")
            .field("start", &self.start)
            .field("end", &self.end)
            .field("phrase", &"..")
            .finish()
    }
}

/// R49-2: the quoted phrases of `text`, in order. An opening quote follows
/// the start or a character that is no letter or digit; its closing quote
/// is the first matching one that precedes the end or such a character
/// (so `Søren's` and `2025's` hold no quote, and `'Søren's bil'` is one
/// phrase). Nothing inside the quotes is parsed further. Empty quotes are
/// no phrase (they stay text). A phrase over [`MAX_PHRASE_CHARS`]
/// characters or [`MAX_PHRASE_WORDS`] words refuses with
/// [`PHRASE_TOO_LONG`]; an opening quote other than `'` with no closing
/// one refuses with [`QUOTE_NOT_CLOSED`]; a lone `'` is skipped.
pub fn find_quotes(text: &str) -> Result<Vec<QuoteSpan>, Refusal> {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let boundary = |i: Option<usize>| {
        i.and_then(|i| chars.get(i))
            .is_none_or(|&(_, c)| !c.is_alphanumeric())
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let (a, c) = chars[i];
        let close = QUOTE_PAIRS.iter().find(|p| p.0 == c).map(|p| p.1);
        let Some(close) = close.filter(|_| boundary(i.checked_sub(1))) else {
            i += 1;
            continue;
        };
        let found = (i + 1..chars.len()).find(|&j| chars[j].1 == close && boundary(Some(j + 1)));
        let Some(j) = found else {
            if c == '\'' {
                i += 1;
                continue;
            }
            return Err(Refusal::BadLiteral {
                span: (a, text.len()),
                why: QUOTE_NOT_CLOSED,
            });
        };
        let (inner_a, inner_b) = (a + c.len_utf8(), chars[j].0);
        let end = inner_b + close.len_utf8();
        let inner = text.get(inner_a..inner_b).unwrap_or_default();
        let words: Vec<&str> = inner.split_whitespace().collect();
        let phrase: String = words.join(" ").nfc().collect();
        i = j + 1;
        if phrase.is_empty() {
            continue;
        }
        if phrase.chars().count() > MAX_PHRASE_CHARS || words.len() > MAX_PHRASE_WORDS {
            return Err(Refusal::BadLiteral {
                span: (a, end),
                why: PHRASE_TOO_LONG,
            });
        }
        out.push(QuoteSpan {
            start: a,
            end,
            phrase,
        });
    }
    Ok(out)
}

/// R49-2: the quoted phrases of `question` (none when the dataset has no
/// free-text column) and the question with them blanked.
fn quoted(question: &str, schema: &Schema) -> Result<(Vec<QuoteSpan>, String), Refusal> {
    let has_free_text = schema
        .tables
        .iter()
        .any(|t| t.columns.iter().any(|c| c.class == ColumnClass::FreeText));
    let quotes = if has_free_text {
        find_quotes(question)?
    } else {
        Vec::new()
    };
    let masked = mask_quotes(question, &quotes);
    Ok((quotes, masked))
}

/// `q` with each quote span's bytes as spaces (offsets kept, valid UTF-8):
/// what the literal scan reads, so nothing inside quotes is parsed.
fn mask_quotes(q: &str, quotes: &[QuoteSpan]) -> String {
    let mut out = String::with_capacity(q.len());
    for (at, c) in q.char_indices() {
        if quotes.iter().any(|s| s.start <= at && at < s.end) {
            out.extend(std::iter::repeat_n(' ', c.len_utf8()));
        } else {
            out.push(c);
        }
    }
    out
}

// ------------------------------------------------ row counts (R49-4) ----

/// Refused (R49-4): the N of a row-count phrase is outside
/// 1..=[`MAX_ROW_COUNT`] (`top 0`).
pub const NOT_ROW_COUNT: &str = "not a row count";
/// Refused (owner ruling O-2, R14, tightened by owner decision 4 on
/// 2026-12-02 and plan 49 T9a): `the first N`, `the last N`, `de første
/// N`, `de N første` and `de N sidste` with no order (`by X`, `efter X`)
/// after N in the same sentence, where X is a column name the cloud sees
/// ([`OrderNames`]: an aliased column by its alias only) or a period unit
/// word ([`ORDER_UNITS`]:
/// `month`, `kvartal`, `date`). Without one, "first" means no order a
/// method could apply (`by Anna`, `by revenue` with no such column). A
/// period value (`efter januar`, `by Q1`, `efter 2025`) reads as "after
/// January", a filter: ambiguous, so no order (never guessed). The span is
/// the whole phrase (`the first 10`).
/// `top`/`bottom`/`the N largest` name their order and need none.
pub const ROW_ORDER_MISSING: &str = "first or last N needs an order: by what?";
/// The largest N a row-count phrase binds.
pub use crate::schema::MAX_ROW_COUNT;

/// `the N <word>` (English) and `de N <word>` (Danish): the closed list of
/// words after N. Danish `første` is read by the literal parser as an
/// ordinal, so it is matched as a literal, not here.
pub(crate) const ROW_COUNT_AFTER_EN: &[&str] = &["largest", "biggest", "smallest", "best", "worst"];
pub(crate) const ROW_COUNT_AFTER_DA: &[&str] = &["største", "mindste", "sidste", "bedste"];

/// Words that turn a row-count shape into a period (`the last 3 months`,
/// `top 3 months`, `de 3 sidste måneder`): never a row count then.
#[rustfmt::skip]
pub(crate) const ROW_COUNT_TIME: &[&str] = &[
    "year", "years", "år", "året", "årene", "quarter", "quarters", "kvartal", "kvartaler",
    "half", "halves", "halvår", "hour", "hours", "time", "timer", "minute", "minutes",
    "minut", "minutter", "weekend", "weekends",
];

fn time_word(w: &str) -> bool {
    ORDINAL_UNITS.contains(&w) || ROW_COUNT_TIME.contains(&w) || SPLIT_WORDS.contains(&w)
}

/// Plan 49 T9a (owner ruling 2026-12-03, "efter januar"): the period UNIT
/// words that count as an O-2 order after `by`/`efter` (English and
/// Danish, singular, plural and definite forms). A period VALUE (a month
/// or weekday name, a year, `Q1`, an ordinal) is not one.
#[rustfmt::skip]
pub(crate) const ORDER_UNITS: &[&str] = &[
    "day", "days", "dag", "dage", "dagen", "dagene",
    "week", "weeks", "uge", "uger", "ugen", "ugerne",
    "month", "months", "måned", "måneder", "måneden", "månederne",
    "quarter", "quarters", "kvartal", "kvartaler", "kvartalet", "kvartalerne",
    "half", "halves", "halvår", "halvåret", "halvårene",
    "year", "years", "år", "året", "årene",
    "date", "dates", "dato", "datoer", "datoen", "datoerne",
];

/// The most choices a [`Pending::RowOrder`] offers.
pub const MAX_ROW_ORDER_CHOICES: usize = 9;

/// O-2 (plan 49 T9a): the order words a [`Pending::RowOrder`] offers, in
/// schema order: every DATE column and every INTEGER or REAL column that
/// is not an entity key, a row key or a foreign key, and never an
/// Identifier-class column; each as its alias if it has one, else its
/// name, with `_` as a space. Implementer ruling: a name holding anything
/// but letters and spaces is left out (a digit would read as a number when
/// the order is added to the question), and so is one holding a number
/// word, an ordinal or a month name (T9a review M1). No duplicates (case ignored), at
/// most [`MAX_ROW_ORDER_CHOICES`].
pub fn row_order_choices(schema: &Schema) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in &schema.tables {
        for c in &t.columns {
            let date = c.ty == ColType::Date;
            let num = matches!(c.ty, ColType::Integer | ColType::Real);
            let key = schema.is_key_side(&t.name, &c.name)
                || schema
                    .joins
                    .iter()
                    .any(|j| j.table == t.name && j.column == c.name);
            if !(date || num) || key || c.class == ColumnClass::Identifier {
                continue;
            }
            let words = c
                .alias
                .as_deref()
                .unwrap_or(&c.name)
                .split(|x: char| x == '_' || x.is_whitespace())
                .filter(|w| !w.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            if words.is_empty() || !words.chars().all(|x| x.is_alphabetic() || x == ' ') {
                continue;
            }
            // T9a review M1: a word the literal pass reads as a value (a
            // number word, an ordinal, a month name) would bind as a
            // parameter, not name the column: left out.
            let lower = words.to_lowercase();
            let reads_as_value = lower.split(' ').any(|w| {
                number_word(w) || ORDINAL_WORDS.contains(&w) || crate::lang::is_month_word(w)
            });
            if reads_as_value || out.iter().any(|o| o.to_lowercase() == lower) {
                continue;
            }
            out.push(words);
            if out.len() == MAX_ROW_ORDER_CHOICES {
                return out;
            }
        }
    }
    out
}

/// A whole word ending right before `at`, with only whitespace (at least
/// one character of it) between: (start, lower case). A word glued to a
/// `-`, `'` or an alphanumeric before it is not a whole word.
fn word_before_ws(q: &str, at: usize) -> Option<(usize, String)> {
    let head = q.get(..at)?;
    let e = head.trim_end_matches(char::is_whitespace).len();
    if e == head.len() {
        return None;
    }
    let w: usize = head[..e]
        .chars()
        .rev()
        .take_while(|c| c.is_alphabetic())
        .map(char::len_utf8)
        .sum();
    let s = e - w;
    if s == e || q[..s].chars().next_back().is_some_and(glue) {
        return None;
    }
    Some((s, q[s..e].to_lowercase()))
}

/// A whole word starting right after `at`, with only whitespace (at least
/// one character of it) between: (end, lower case).
fn word_after_ws(q: &str, at: usize) -> Option<(usize, String)> {
    let tail = q.get(at..)?;
    let s = at + (tail.len() - tail.trim_start_matches(char::is_whitespace).len());
    if s == at {
        return None;
    }
    let w: usize = q[s..]
        .chars()
        .take_while(|c| c.is_alphabetic())
        .map(char::len_utf8)
        .sum();
    let e = s + w;
    if s == e || q[e..].chars().next().is_some_and(glue) {
        return None;
    }
    Some((e, q[s..e].to_lowercase()))
}

/// Owner decision 4 (2026-12-02): the names an O-2 order may name, each
/// as its lower-case words (split on `_`, so `credit_limit` is `credit
/// limit`). Owner decision 2026-12-03 (review M5): only the column names
/// the cloud sees, taken from the one builder of the envelope's schema
/// ([`crate::envelope::cloud_schema`]): an aliased column is its alias
/// only, its own name stays hidden.
pub(crate) struct OrderNames(Vec<Vec<String>>);

impl OrderNames {
    pub(crate) fn of(schema: &Schema) -> OrderNames {
        let mut v: Vec<Vec<String>> = Vec::new();
        for t in &crate::envelope::cloud_schema(schema, &[]).tables {
            for c in &t.columns {
                let w: Vec<String> = c
                    .name
                    .to_lowercase()
                    .split(|c: char| c == '_' || c.is_whitespace())
                    .filter(|x| !x.is_empty())
                    .map(str::to_string)
                    .collect();
                if !w.is_empty() && !v.contains(&w) {
                    v.push(w);
                }
            }
        }
        OrderNames(v)
    }

    /// `words` (lower case, as written after the order word) start with
    /// a column name the cloud sees, written with spaces (`credit limit`) or as
    /// one token (`credit_limit`).
    fn names(&self, words: &[String]) -> bool {
        let one = words.first().map(|w| w.split('_').collect::<Vec<_>>());
        self.0.iter().any(|n| {
            (words.len() >= n.len() && words[..n.len()] == n[..])
                || one.as_ref().is_some_and(|o| o.as_slice() == n.as_slice())
        })
    }
}

/// The end of the sentence that holds `from` (a byte offset into `q`):
/// the offset of the first `?`, `!`, `;`, line break, or `.` followed by
/// whitespace and an upper-case letter or by nothing, at or after `from`;
/// else `q.len()`. None when `from` is not a char boundary of `q`.
fn sentence_end(q: &str, from: usize) -> Option<usize> {
    let tail = q.get(from..)?;
    for (i, c) in tail.char_indices() {
        let after = &tail[i + c.len_utf8()..];
        let stop = match c {
            '?' | '!' | ';' | '\n' | '\r' => true,
            '.' => {
                let rest = after.trim_start();
                after.is_empty()
                    || (rest.len() < after.len()
                        && rest.chars().next().is_none_or(char::is_uppercase))
            }
            _ => false,
        };
        if stop {
            return Some(from + i);
        }
    }
    Some(q.len())
}

/// O-2 (R14, owner decision 4, plan 49 T9a): the whole word `word` followed
/// by an order, after `from` and before the end of the sentence
/// ([`sentence_end`]): `the first 10 customers by city`, `de 5 sidste
/// kunder efter måned`. The order is a column name the cloud sees
/// ([`OrderNames`]) or a period unit word ([`ORDER_UNITS`]); `by Anna`, `by
/// revenue` (no such column) and a period value (`efter januar`, `by Q1`)
/// are no order.
fn order_word_after(q: &str, from: usize, word: &str, orders: &OrderNames) -> bool {
    let Some(end) = sentence_end(q, from) else {
        return false;
    };
    let tail = &q[from..end];
    let end = tail.len();
    // Each token, lower case, cut at the first `,` `:` `)` `"` `.`; None
    // when what is left is not one word (letters, digits, `_`).
    let words: Vec<Option<String>> = tail[..end]
        .split_whitespace()
        .map(|t| {
            let w: String = t
                .chars()
                .take_while(|c| !matches!(c, ',' | ':' | ')' | '"' | '.'))
                .collect();
            let ok = w.chars().next().is_some_and(char::is_alphabetic)
                && w.chars().all(|c| c.is_alphanumeric() || c == '_');
            ok.then(|| w.to_lowercase())
        })
        .collect();
    (0..words.len()).any(|i| {
        if words[i].as_deref() != Some(word) {
            return false;
        }
        let after: Vec<String> = words[i + 1..].iter().map_while(Clone::clone).collect();
        after
            .first()
            .is_some_and(|w| ORDER_UNITS.contains(&w.as_str()))
            || orders.names(&after)
    })
}

/// A character that joins two words into one token for the shape match.
fn glue(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '-' | '\'' | '\u{2019}' | '_')
}

/// Only whitespace (at least one character) between `a` and `b`.
fn ws_between(q: &str, a: usize, b: usize) -> bool {
    q.get(a..b)
        .is_some_and(|g| !g.is_empty() && g.chars().all(char::is_whitespace))
}

/// The literal is the ordinal word `first` / `første` (Integer 1).
fn is_first(q: &str, l: &LiteralSpan) -> bool {
    matches!(l.lit, Literal::Integer(1))
        && q.get(l.start..l.end)
            .is_some_and(|w| matches!(w.to_lowercase().as_str(), "first" | "første"))
}

/// An Integer literal written as a count: digits or number words, not an
/// ordinal (`3rd`, `3.`, `third`).
fn count_literal(q: &str, l: &LiteralSpan) -> Option<i64> {
    match l.lit {
        Literal::Integer(n) if !ordinal_written(q, l) => Some(n),
        _ => None,
    }
}

/// R49-4: marks the row counts among the literals. The closed list of
/// shapes, each matched on whole words with only whitespace between:
/// `top N`, `bottom N`, `the last N`, `the first N`, `de første N`, `the N
/// largest|biggest|smallest|best|worst`, `de N største|mindste|sidste|
/// bedste|første`. In `the first N`, `de første N` and `de N første` the
/// ordinal literal and N become one span, so the ordinal is never a number
/// beside N and never text in the draft (the firewall reads a bare ordinal
/// as a number). A time word right after N (or after `første`/`sidste`
/// following N) means a period: no row count. Any other literal beside the
/// phrase is left to [`split_meaning`] (`the first 10 2025` is still two
/// numbers side by side). An N outside 1..=[`MAX_ROW_COUNT`] refuses with
/// [`NOT_ROW_COUNT`].
#[allow(clippy::type_complexity)]
fn row_counts(
    q: &str,
    lits: Vec<LiteralSpan>,
    orders: &OrderNames,
) -> Result<Vec<(LiteralSpan, bool)>, (usize, usize, &'static str)> {
    let mut out: Vec<(LiteralSpan, bool)> = Vec::with_capacity(lits.len());
    let mut i = 0;
    while i < lits.len() {
        let l = &lits[i];
        let Some(n) = count_literal(q, l) else {
            out.push((l.clone(), false));
            i += 1;
            continue;
        };
        let before = word_before_ws(q, l.start);
        let after = word_after_ws(q, l.end);
        let after_is_time = after.as_ref().is_some_and(|(_, w)| time_word(w));
        // (span start, span end, literals consumed after `l`), or None.
        let mut hit: Option<(usize, usize, usize)> = None;
        // O-2 (R14): the order word a first/last shape needs after N, and
        // the whole phrase as written (`the first 10`), for the refusal or
        // the row-order prompt.
        let mut order: Option<&'static str> = None;
        let mut phrase: Option<(usize, usize)> = None;
        // `the first N` / `de første N`: the ordinal is the literal before.
        let prev_first = out
            .last()
            .filter(|(p, rc)| !*rc && is_first(q, p) && ws_between(q, p.end, l.start));
        if let Some((p, _)) = prev_first {
            let det = word_before_ws(q, p.start);
            if matches!(det.as_ref().map(|x| x.1.as_str()), Some("the" | "de")) && !after_is_time {
                hit = Some((p.start, l.end, 0));
                order = Some(if det.as_ref().map(|x| x.1.as_str()) == Some("the") {
                    "by"
                } else {
                    "efter"
                });
                phrase = det.map(|(s, _)| (s, l.end));
            }
        }
        if hit.is_none() && !after_is_time {
            match before.as_ref().map(|x| x.1.as_str()) {
                Some("top" | "bottom") => hit = Some((l.start, l.end, 0)),
                Some("last") => {
                    let det = before.as_ref().and_then(|(s, _)| word_before_ws(q, *s));
                    if let Some((s, "the")) = det.as_ref().map(|(s, w)| (*s, w.as_str())) {
                        hit = Some((l.start, l.end, 0));
                        order = Some("by");
                        phrase = Some((s, l.end));
                    }
                }
                _ => {}
            }
        }
        let det = before.as_ref().map(|x| x.1.as_str());
        if hit.is_none() && matches!(det, Some("the" | "de")) {
            // `de N første`: the ordinal is the literal after.
            let next_first = lits
                .get(i + 1)
                .filter(|x| is_first(q, x) && ws_between(q, l.end, x.start));
            if let Some(x) = next_first {
                let then = word_after_ws(q, x.end);
                if det == Some("de") && !then.is_some_and(|(_, w)| time_word(&w)) {
                    hit = Some((l.start, x.end, 1));
                    order = Some("efter");
                    phrase = before.as_ref().map(|(s, _)| (*s, x.end));
                }
            } else if let Some((e, w)) = &after {
                let listed = match det {
                    Some("the") => ROW_COUNT_AFTER_EN.contains(&w.as_str()),
                    _ => ROW_COUNT_AFTER_DA.contains(&w.as_str()),
                };
                let period =
                    w == "sidste" && word_after_ws(q, *e).is_some_and(|(_, t)| time_word(&t));
                if listed && !period {
                    hit = Some((l.start, l.end, 0));
                    if w == "sidste" {
                        order = Some("efter");
                        phrase = before.as_ref().map(|(s, _)| (*s, *e));
                    }
                }
            }
        }
        match hit {
            Some((a, b, extra)) => {
                if !(1..=MAX_ROW_COUNT).contains(&n) {
                    return Err((a, b, NOT_ROW_COUNT));
                }
                if let Some(w) = order {
                    if !order_word_after(q, b, w, orders) {
                        let (pa, pb) = phrase.unwrap_or((a, b));
                        return Err((pa, pb, ROW_ORDER_MISSING));
                    }
                }
                if a < l.start {
                    out.pop();
                }
                out.push((
                    LiteralSpan {
                        start: a,
                        end: b,
                        lit: Literal::Integer(n),
                    },
                    true,
                ));
                i += 1 + extra;
            }
            None => {
                out.push((l.clone(), false));
                i += 1;
            }
        }
    }
    Ok(out)
}

// ------------------------------------------------- split meanings ----

/// Refused: a period, ordinal or scale word beside a literal that does not
/// cover it (`:p1 halvår :p2`, `the :p1 quarter`, `half :p1`, `Q2 in :p1`).
pub const UNBOUND_WORD: &str = "a period, ordinal or scale word next to a number it does not cover";
/// Refused: a hidden format character (soft hyphen, zero-width space or
/// joiner, BOM, bidi control) in the question.
pub const FORMAT_CHAR: &str = "a hidden format character in the question";
/// Refused (review round 4): a character the outgoing firewall's form rule
/// refuses ([`crate::lang::text_form_bad`]: an ellipsis, `µ`, an invisible
/// joiner or variation selector, a letter outside the Latin blocks).
pub const TEXT_FORM_LOCAL: &str = "character not allowed";
/// Refused: the question read in composed Unicode (NFC) has other numbers,
/// or splits one: a decomposed letter hid a word.
pub const DECOMPOSED: &str = "a decomposed letter changes how a number reads; retype the question";
/// Refused: two literals with only a space or a `-`, `/`, `:` or `.`
/// between them (`the first 10`, `2023/2024`, `uge 12 2024`).
pub const SIDE_BY_SIDE: &str = "two numbers side by side";
/// Refused: a range whose one scale word, unit or period belongs to both
/// ends (`between 1 and 2 million`, `10 and 20 percent`, `1st and 2nd
/// quarter 2025`).
pub const ONE_SCALE_TWO_NUMBERS: &str = "one scale word, unit or period for two numbers";
/// Refused (owner decision 1, 2026-12-02): a range with one scale word
/// where only one reading is a range (`between 2 and 1 million` can only
/// be 2 .. 1,000,000). It is never bound without the user confirming it,
/// and the confirmation prompt (plan 49 T9) does not exist yet.
pub const SCALE_ONE_READING: &str =
    "one scale word for two numbers: write both numbers in full (e.g. 2 to 1000000)";

/// The closed list, English and Danish, of words that change what a number
/// beside them means. Lower case; compared with whole tokens.
#[rustfmt::skip]
pub(crate) const SPLIT_WORDS: &[&str] = &[
    // periods named by a number
    "quarter", "quarters", "kvartal", "kvartaler", "kvartalet", "kvartals", "kvt", "qtr",
    "qtrs", "half", "halves", "halvår", "halvåret", "halvårs", "halvdel", "halvdelen",
    "semester", "semestre", "semesters", "trimester", "q1", "q2", "q3", "q4", "h1", "h2",
    // months (not `may`, an English verb)
    "january", "januar", "february", "februar", "march", "marts", "april", "maj", "june",
    "juni", "july", "juli", "august", "september", "october", "oktober", "november",
    "december", "jan", "feb", "mar", "apr", "jun", "jul", "aug", "sep", "sept", "oct", "okt",
    "nov", "dec",
    // ordinals
    "first", "second", "third", "fourth", "første", "anden", "andet", "tredje", "fjerde",
    // fractions
    "halv", "halve", "halvt", "halvanden", "halvandet", "kvart",
    // scales
    "hundred", "hundreds", "thousand", "thousands", "million", "millions", "billion",
    "billions", "trillion", "trillions", "hundrede", "tusind", "tusinde", "tusinder",
    "millioner", "milliard", "milliarder", "billioner", "mio", "mia", "mn", "bn", "mill", "mln",
    "bln", "k", "tkr", "mkr", "dozen", "dozens", "dusin", "snes",
];

/// Units of time: split only beside an ordinal (`the 3rd month of`) or a
/// date (`month of :p1`); `the last 3 months` binds.
#[rustfmt::skip]
pub(crate) const ORDINAL_UNITS: &[&str] = &[
    "month", "months", "måned", "måneder", "week", "weeks", "uge", "uger", "day", "days",
    "dag", "dage",
];

/// Period codes: left as text anywhere in a question with a literal, they
/// may narrow it (`Q2 in :p1`, `H1 FY :p1`).
pub(crate) const PERIOD_CODES: &[&str] = &["q1", "q2", "q3", "q4", "h1", "h2"];

/// Scale words: a literal holding one is scaled.
#[rustfmt::skip]
pub(crate) const SCALE_WORDS: &[&str] = &[
    "hundred", "thousand", "million", "billion", "hundrede", "tusind", "tusinde", "millioner",
    "milliard", "milliarder", "mio", "mia", "mill", "mln",
];

/// The words that join the two ends of a range.
pub(crate) const RANGE_JOINS: &[&str] = &["and", "og", "to", "til", "or", "eller"];

/// Skipped when looking for the word beside a literal (`quarter of :p1`,
/// `January to :p1`): `of`/`af`/`the` and the range joins.
fn skipped(w: &str) -> bool {
    matches!(w, "of" | "af" | "the") || RANGE_JOINS.contains(&w)
}

/// Between a literal and the word beside it: anything but a letter, a
/// digit or a sentence end.
fn gap_char(c: char) -> bool {
    !c.is_alphanumeric() && !matches!(c, '?' | '!')
}

/// Between two literals that read as one number.
fn side_char(c: char) -> bool {
    c.is_whitespace() || matches!(c, '-' | '\u{2013}' | '\u{2014}' | '/' | ':' | '.')
}

/// The alphanumeric token that ends right before `at`, past gap chars only.
fn token_before(text: &str, at: usize) -> Option<(usize, usize)> {
    let mut it = text.get(..at)?.char_indices().rev().peekable();
    let end = loop {
        let &(i, c) = it.peek()?;
        if c.is_alphanumeric() {
            break i + c.len_utf8();
        }
        if !gap_char(c) {
            return None;
        }
        it.next();
    };
    let mut start = end;
    while let Some(&(i, c)) = it.peek() {
        if !c.is_alphanumeric() {
            break;
        }
        start = i;
        it.next();
    }
    Some((start, end))
}

/// The alphanumeric token that starts right after `at`, past gap chars only.
fn token_after(text: &str, at: usize) -> Option<(usize, usize)> {
    let mut it = text.get(at..)?.char_indices().peekable();
    let start = loop {
        let &(i, c) = it.peek()?;
        if c.is_alphanumeric() {
            break at + i;
        }
        if !gap_char(c) {
            return None;
        }
        it.next();
    };
    let mut end = start;
    while let Some(&(i, c)) = it.peek() {
        if !c.is_alphanumeric() {
            break;
        }
        end = at + i + c.len_utf8();
        it.next();
    }
    Some((start, end))
}

/// The word beside a literal, past the [`skipped`] words: lower case, or
/// None when there is none or it is part of a literal.
fn beside(text: &str, lits: &[LiteralSpan], at: usize, before: bool) -> Option<String> {
    let mut at = at;
    loop {
        let (a, b) = if before {
            token_before(text, at)?
        } else {
            token_after(text, at)?
        };
        if lits.iter().any(|l| a < l.end && l.start < b) {
            return None;
        }
        let w = text.get(a..b)?.to_lowercase();
        if !skipped(&w) {
            return Some(w);
        }
        at = if before { a } else { b };
    }
}

/// The lower-case alphanumeric tokens of `s`.
fn tokens(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// A literal written with a scale: a scale word, or `15k` / `2m`.
fn scaled(written: &str) -> bool {
    tokens(written).iter().any(|t| {
        SCALE_WORDS.contains(&t.as_str())
            || t.strip_suffix(['k', 'm'])
                .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// A literal written as an ordinal: `3rd`, `3.` (Danish), `third`, `tredje`.
fn ordinal_written(text: &str, l: &LiteralSpan) -> bool {
    let w = text.get(l.start..l.end).unwrap_or("").to_lowercase();
    let digits = w.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let suffixed = digits.len() < w.len()
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && ["st", "nd", "rd", "th"].iter().any(|s| w.ends_with(s));
    let dotted = !w.is_empty()
        && w.bytes().all(|b| b.is_ascii_digit())
        && text.as_bytes().get(l.end) == Some(&b'.');
    suffixed
        || dotted
        || tokens(&w)
            .last()
            .is_some_and(|t| ORDINAL_WORDS.contains(&t.as_str()))
}

/// A number word of either language that is not also a common word
/// (Danish `to` is English `to`).
fn number_word(w: &str) -> bool {
    w != "to"
        && (number_words(Lang::En).is_number_word(w) || number_words(Lang::Da).is_number_word(w))
}

/// The first literal whose meaning a plain word or a second literal next
/// to it splits (see [`UNBOUND_WORD`], [`SIDE_BY_SIDE`],
/// [`ONE_SCALE_TWO_NUMBERS`]): its span (both literals' for a pair) and why.
/// Fails closed: a span that does not fit is a refusal.
///
/// R49-5: a pair whose one shared unit is a scale word (`1 and 2 million`,
/// see [`scale_pair`]) is not refused here: its index (of the first end)
/// goes to `pairs`, for a [`Pending::ScaleReading`].
fn split_meaning(
    text: &str,
    lits: &[LiteralSpan],
    pairs: &mut Vec<usize>,
) -> Option<(usize, usize, &'static str)> {
    let first = lits.first()?;
    let refuse = Some((first.start, first.end, UNBOUND_WORD));
    for (k, w) in lits.windows(2).enumerate() {
        let (x, y) = (&w[0], &w[1]);
        let (Some(gap), Some(xs), Some(ys)) = (
            text.get(x.end..y.start),
            text.get(x.start..x.end),
            text.get(y.start..y.end),
        ) else {
            return refuse;
        };
        if gap.chars().all(side_char) {
            return Some((x.start, y.end, SIDE_BY_SIDE));
        }
        let joined = gap.chars().all(|c| c.is_alphanumeric() || gap_char(c))
            && tokens(gap)
                .iter()
                .all(|t| RANGE_JOINS.contains(&t.as_str()));
        // `1 and 2 million`, `10 and 20 percent`, `1st and 2nd quarter`.
        let one_unit = match (&x.lit, &y.lit) {
            (Literal::Integer(_), Literal::Integer(_)) => false,
            (Literal::Integer(_), _) => true,
            _ => scaled(ys) && !scaled(xs),
        };
        if joined && one_unit {
            if scale_pair(text, x, y) {
                pairs.push(k);
                continue;
            }
            return Some((x.start, y.end, ONE_SCALE_TWO_NUMBERS));
        }
    }
    // A period code left as text anywhere (`Q2 in :p1`).
    let mut at = 0;
    for t in text.split(|c: char| !c.is_alphanumeric()) {
        let (a, b) = (at, at + t.len());
        at = b + text
            .get(b..)
            .and_then(|r| r.chars().next())
            .map_or(0, char::len_utf8);
        if PERIOD_CODES.contains(&t.to_lowercase().as_str())
            && !lits.iter().any(|l| a < l.end && l.start < b)
        {
            return refuse;
        }
    }
    for l in lits {
        let date = matches!(l.lit, Literal::Date(_) | Literal::DateRange { .. });
        let ordinal = ordinal_written(text, l);
        for before in [true, false] {
            let at = if before { l.start } else { l.end };
            let Some(w) = beside(text, lits, at, before) else {
                continue;
            };
            let unit = ORDINAL_UNITS.contains(&w.as_str()) && (date || ordinal);
            if SPLIT_WORDS.contains(&w.as_str()) || unit || number_word(&w) {
                return Some((l.start, l.end, UNBOUND_WORD));
            }
        }
    }
    None
}

/// R49-5: a range whose one shared unit is a scale word: the second end
/// an `Amount` written with a scale (`2 million`, `2m`), the first a plain
/// count (not an ordinal) or an `Amount` with no currency and no scale.
/// Percents, periods and currencies shared by both ends still refuse.
fn scale_pair(text: &str, x: &LiteralSpan, y: &LiteralSpan) -> bool {
    let (Some(xs), Some(ys)) = (text.get(x.start..x.end), text.get(y.start..y.end)) else {
        return false;
    };
    let first_ok = match &x.lit {
        Literal::Integer(_) => !ordinal_written(text, x),
        Literal::Amount { currency, .. } => currency.is_none(),
        _ => false,
    };
    first_ok && matches!(y.lit, Literal::Amount { .. }) && scaled(ys) && !scaled(xs)
}

/// `d * 10^p`, exact; `None` on overflow.
fn times_pow10(d: Decimal, p: u32) -> Option<Decimal> {
    Some(Decimal {
        units: d.units.checked_mul(10i128.checked_pow(p)?)?,
        scale: d.scale,
    })
}

/// R49-5: the two readings of a [`scale_pair`]: `[[x * 10^p, y], [x, y]]`
/// where `10^p` is the scale of `y` (its value over the number written
/// before its scale word). `None` (refused) when that number does not read
/// on its own or the ratio is not a power of ten.
fn scale_readings(
    text: &str,
    lang: Lang,
    readings: Readings,
    x: &LiteralSpan,
    y: &LiteralSpan,
) -> Option<[[Decimal; 2]; 2]> {
    let xv = match &x.lit {
        Literal::Integer(n) => Decimal {
            units: i128::from(*n),
            scale: 0,
        },
        Literal::Amount { value, .. } => *value,
        _ => return None,
    };
    let Literal::Amount { value: yv, .. } = y.lit else {
        return None;
    };
    let ys = text.get(y.start..y.end)?;
    // Where the scale starts: a scale word, or the `k`/`m` of `2m`.
    let mut cut = None;
    let mut at = 0;
    for t in ys.split(|c: char| !c.is_alphanumeric()) {
        let lower = t.to_lowercase();
        if SCALE_WORDS.contains(&lower.as_str()) {
            cut = Some(at);
            break;
        }
        if let Some(d) = lower.strip_suffix(['k', 'm']) {
            if !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()) {
                cut = Some(at + d.len());
                break;
            }
        }
        at += t.len() + ys[at + t.len()..].chars().next().map_or(0, char::len_utf8);
    }
    let lead = ys.get(..cut?)?.trim_end();
    let l = match find_literals_read(lead, lang, readings, None)
        .ok()?
        .as_slice()
    {
        [l] if l.start == 0 && l.end == lead.len() => match &l.lit {
            Literal::Integer(n) => Decimal {
                units: i128::from(*n),
                scale: 0,
            },
            Literal::Amount { value, .. } => *value,
            _ => return None,
        },
        _ => return None,
    };
    let p = (1..=15).find(|&p| times_pow10(l, p) == Some(yv))?;
    Some([[times_pow10(xv, p)?, yv], [xv, yv]])
}

/// R49-5: the ambiguous grouping in a literal as written, and its
/// separator (`.` or `,`).
fn ambiguous_in(written: &str) -> Option<(crate::lang::Ambiguous, u8)> {
    let a = *find_ambiguous(written).first()?;
    let sep = *written
        .get(a.start..a.end)?
        .as_bytes()
        .iter()
        .find(|b| matches!(b, b'.' | b','))?;
    Some((a, sep))
}

/// R49-5 display: `written` with its ambiguous grouping replaced by the
/// value as read (`grouping`, else as `readings` decide), in the canonical
/// form of `lang` ([`canonical_number`]): `1.500 kr.` read as a grouping is
/// `1 500 kr.` in Danish. `None` when nothing in it is ambiguous or
/// decided.
fn read_display(
    written: &str,
    grouping: Option<bool>,
    readings: Readings,
    lang: Lang,
) -> Option<String> {
    let (a, sep) = ambiguous_in(written)?;
    let g = grouping.or(readings.get(sep))?;
    let v = if g { a.grouping } else { a.decimal };
    Some(format!(
        "{}{}{}",
        written.get(..a.start)?,
        canonical_number(v, lang),
        written.get(a.end..)?
    ))
}

/// Resolves `phrase` in `table`: one match is bound, several are a pick,
/// none is `None`.
fn resolve_state(
    lex: &Lexicon,
    e: Ent,
    table: &str,
    phrase: &str,
) -> Result<Option<State>, ShieldError> {
    Ok(match lex.resolve(table, phrase)? {
        (Resolve::One(c), _) => Some(State::Bound {
            display: entity_display(&c, &e.word),
            ty: e.ty,
            bound: Bound::Keys(vec![c.key]),
        }),
        (Resolve::Many(candidates), too_many) => Some(State::Pick {
            ent: e,
            candidates,
            too_many,
        }),
        (Resolve::None, _) => None,
    })
}

/// "Did you mean" (R49-1): a pending step with up to [`MAX_SUGGESTIONS`]
/// known names, if any. The param's entity table is the first
/// suggestion's; a suggestion from another table is left out (and counts
/// as `more`).
fn suggest(
    lex: &Lexicon,
    schema: &Schema,
    lang: Lang,
    written: &str,
) -> Result<Option<State>, ShieldError> {
    let s = lex.suggest(written, MAX_SUGGESTIONS)?;
    let mut list = s.list.into_iter().map(|x| x.candidate);
    let Some(first) = list.next() else {
        return Ok(None);
    };
    let mut more = s.more;
    let mut suggestions = vec![first];
    for c in list {
        if c.table == suggestions[0].table {
            suggestions.push(c);
        } else {
            more = true;
        }
    }
    Ok(Some(State::DidYouMean {
        ent: ent(schema, &suggestions[0].table, lang)?,
        suggestions,
        more,
    }))
}

/// The draft from the items, `:pN` in question order. Its text is the question in draft
/// form ([`draft_pieces`]) with `:pN` for each parameter; a text the
/// firewall's form check would refuse is refused here instead, at the
/// first character out of form (review round 4).
fn build(
    lang: Lang,
    original: String,
    items: Vec<Item>,
) -> Result<Result<Draft, Refusal>, ShieldError> {
    let units = unit_spans(&original);
    let mut text = String::with_capacity(original.len());
    // (offset in `text`, span in `original`) of each folded piece.
    let mut map: Vec<(usize, (usize, usize))> = Vec::new();
    let mut params = Vec::new();
    let mut pending = Vec::new();
    let mut param_spans = Vec::new();
    // R49-5: the low end of a scale range waiting for its high end: (param
    // name, start in `original`, readings).
    let mut scale_low: Option<(String, usize, [[Decimal; 2]; 2])> = None;
    let mut at = 0;
    for it in items {
        // The two ends of a scale range are adjacent items. A name or
        // lexicon span claimed in the gap (`1 and 2 million` with a name
        // `and`) is the user's question, not a corrupt draft: refuse it
        // (final review, p49 T5).
        if let Some((_, start, _)) = &scale_low {
            if !matches!(it.state, State::ScaleAsk { hi: true, .. }) {
                return Ok(Err(Refusal::BadLiteral {
                    span: (*start, it.end.max(*start)),
                    why: ONE_SCALE_TWO_NUMBERS,
                }));
            }
        }
        if it.start < at {
            return Err(bad_span());
        }
        push_pieces(&mut text, &mut map, &original, &units, at, it.start)?;
        let written = slice(&original, it.start, it.end)?;
        at = it.end;
        let name = format!("p{}", params.len() + 1);
        let (ty, bound, display) = match it.state {
            State::KeepAsk => {
                push_pieces(&mut text, &mut map, &original, &units, it.start, it.end)?;
                pending.push(Pending::KeepName {
                    span: (it.start, it.end),
                    name: written.to_string(),
                });
                continue;
            }
            State::Bound { ty, bound, display } => (ty, Some(bound), display),
            State::Pick {
                ent,
                candidates,
                too_many,
            } => {
                pending.push(Pending::Pick {
                    param: name.clone(),
                    word: ent.word,
                    candidates,
                    too_many,
                });
                (ent.ty, None, written.to_string())
            }
            State::DidYouMean {
                ent,
                suggestions,
                more,
            } => {
                pending.push(Pending::DidYouMean {
                    param: name.clone(),
                    word: ent.word,
                    written: written.to_string(),
                    suggestions,
                    more,
                });
                (ent.ty, None, written.to_string())
            }
            State::PeriodAsk { kind, default_year } => {
                pending.push(Pending::PeriodYear {
                    param: name.clone(),
                    written: written.to_string(),
                    kind,
                    default_year,
                });
                (ParamType::DateRange, None, written.to_string())
            }
            State::NumberAsk { ty, readings } => {
                pending.push(Pending::NumberReading {
                    param: name.clone(),
                    written: written.to_string(),
                    readings,
                });
                (ty, None, written.to_string())
            }
            State::ScaleAsk {
                readings,
                hi: false,
            } => {
                scale_low = Some((name.clone(), it.start, readings));
                (ParamType::Amount, None, written.to_string())
            }
            State::ScaleAsk { readings, hi: true } => {
                let Some((low, start, r)) = scale_low.take() else {
                    return Err(bad_span());
                };
                if r != readings {
                    return Err(bad_span());
                }
                pending.push(Pending::ScaleReading {
                    params: [low, name.clone()],
                    written: slice(&original, start, it.end)?.to_string(),
                    readings,
                });
                (ParamType::Amount, None, written.to_string())
            }
        };
        text.push(':');
        text.push_str(&name);
        param_spans.push((name.clone(), it.start, it.end));
        params.push(Param {
            name,
            ty,
            bound,
            display,
            role: it.role,
        });
    }
    if scale_low.is_some() {
        return Err(bad_span());
    }
    push_pieces(&mut text, &mut map, &original, &units, at, original.len())?;
    if let Some(span) = form_span(&original, &text, &map, (0, original.len())) {
        return Ok(Err(Refusal::BadLiteral {
            span,
            why: TEXT_FORM_LOCAL,
        }));
    }
    // Review of owner decision 5 (I1): a word whose letters fold to a
    // number, period or keyword (`ŧwo`, `fíve`, `łast`) hides it from every
    // lexical check; refused, like the firewall would.
    if let Some(&(a, b)) = disguised_words(&text).first() {
        let w = &text[a..b];
        let span = original
            .find(w)
            .map_or((0, original.len()), |x| (x, x + w.len()));
        return Ok(Err(Refusal::BadLiteral {
            span,
            why: TEXT_FORM_LOCAL,
        }));
    }
    Ok(Ok(Draft {
        lang,
        original,
        text,
        params,
        pending,
        param_spans,
    }))
}

/// One piece of the draft form: its span in the question, its text.
type Piece = ((usize, usize), String);

/// Review round 4: the draft form of `original[from..to]`, as pieces
/// (span in `original`, folded text). A piece is one character with the
/// combining marks after it, in NFC; a run of whitespace (space
/// separators, tabs, line breaks) is one piece, `' '` (owner decision
/// 2026-12-03: the plain space is the only whitespace of the signable
/// charset, and the app's showable text has no double space); a `²` or
/// `³` in a unit token (`units`, of the whole question) is its digit.
fn draft_pieces(
    original: &str,
    units: &[(usize, usize)],
    from: usize,
    to: usize,
) -> Result<Vec<Piece>, ShieldError> {
    let part = original.get(from..to).ok_or_else(bad_span)?;
    let mut out = Vec::new();
    let mut it = part.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        let mut e = i + c.len_utf8();
        while let Some(&(j, m)) = it.peek() {
            if !is_combining_mark(m) {
                break;
            }
            e = j + m.len_utf8();
            it.next();
        }
        let (a, b) = (from + i, from + e);
        let single = e == i + c.len_utf8();
        let folded = if single && c.is_whitespace() {
            " ".to_string()
        } else if single && matches!(c, '²' | '³') && units.iter().any(|&(x, y)| x <= a && a < y)
        {
            if c == '²' { "2" } else { "3" }.to_string()
        } else {
            part.get(i..e).ok_or_else(bad_span)?.nfc().collect()
        };
        if folded == " " {
            if let Some(((_, pb), pf)) = out.last_mut() {
                if pf == " " && *pb == a {
                    *pb = b;
                    continue;
                }
            }
        }
        out.push(((a, b), folded));
    }
    Ok(out)
}

/// Appends the draft form of `original[from..to]` to `text`, recording
/// each piece in `map`.
fn push_pieces(
    text: &mut String,
    map: &mut Vec<(usize, (usize, usize))>,
    original: &str,
    units: &[(usize, usize)],
    from: usize,
    to: usize,
) -> Result<(), ShieldError> {
    for (span, folded) in draft_pieces(original, units, from, to)? {
        map.push((text.len(), span));
        text.push_str(&folded);
    }
    Ok(())
}

/// The draft form of all of `s` (for matching in [`locate`]).
fn draft_form(s: &str) -> Result<String, ShieldError> {
    Ok(draft_pieces(s, &unit_spans(s), 0, s.len())?
        .into_iter()
        .map(|p| p.1)
        .collect())
}

/// Where `text` breaks the firewall's form rule ([`crate::lang::text_form_bad`]),
/// as a span in `original`: the first character out of form in the piece
/// (by `map`) that holds the first one of `text` (the whole piece when
/// only its NFC form is out of form), or `whole` when only the text as a
/// whole is not NFKC.
fn form_span(
    original: &str,
    text: &str,
    map: &[(usize, (usize, usize))],
    whole: (usize, usize),
) -> Option<(usize, usize)> {
    let Some((x, _)) = text.char_indices().find(|&(_, c)| !char_form_ok(c)) else {
        return (!is_nfkc(text)).then_some(whole);
    };
    let Some(&(_, (a, b))) = map.iter().rev().find(|(t, _)| *t <= x) else {
        return Some(whole);
    };
    let first = original.get(a..b).and_then(|p| {
        p.char_indices()
            .find(|&(_, c)| !char_form_ok(c))
            .map(|(i, c)| (a + i, a + i + c.len_utf8()))
    });
    Some(first.unwrap_or((a, b)))
}

fn step(d: Draft) -> Step {
    if d.pending.is_empty() {
        Step::Ready(d)
    } else {
        Step::Ask(d)
    }
}

// ------------------------------------------------- the public draft ----

fn misfit() -> ShieldError {
    ShieldError::Corrupt("the answer does not fit the question")
}

fn bad_draft() -> ShieldError {
    ShieldError::Corrupt("the draft is not consistent")
}

/// The first parameter-shaped token in `s` (`:p` or `:P`, then an ASCII
/// digit) as (start, end of its digit run). Byte scan: `:`, `p` and digits
/// are ASCII, so they never sit inside a multi-byte character.
fn param_token(s: &str, from: usize) -> Option<(usize, usize)> {
    let b = s.as_bytes();
    let mut i = from;
    while i + 2 < b.len() {
        if b[i] == b':' && (b[i + 1] == b'p' || b[i + 1] == b'P') && b[i + 2].is_ascii_digit() {
            let mut j = i + 2;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            return Some((i, j));
        }
        i += 1;
    }
    None
}

/// The K+1 verbatim segments of `text` around `:p1`..`:pK`, which must each
/// appear exactly once, in order, written exactly so (no `:P1`, no `:p01`).
fn split_text(text: &str, k: usize) -> Result<Vec<&str>, ShieldError> {
    let mut segs = Vec::with_capacity(k + 1);
    let mut last = 0;
    let mut n = 0usize;
    while let Some((i, j)) = param_token(text, last) {
        n += 1;
        let tok = text.get(i..j).ok_or_else(bad_draft)?;
        if n > k || tok != format!(":p{n}") {
            return Err(bad_draft());
        }
        segs.push(text.get(last..i).ok_or_else(bad_draft)?);
        last = j;
    }
    if n != k {
        return Err(bad_draft());
    }
    segs.push(text.get(last..).ok_or_else(bad_draft)?);
    Ok(segs)
}

fn param_index(d: &Draft, name: &str) -> Result<usize, ShieldError> {
    d.params
        .iter()
        .position(|p| p.name == name)
        .ok_or_else(bad_draft)
}

/// The invariants of [`Draft`]; any break is an `Err`.
fn check(d: &Draft) -> Result<(), ShieldError> {
    split_text(&d.text, d.params.len())?;
    for (i, p) in d.params.iter().enumerate() {
        if p.name != format!("p{}", i + 1) {
            return Err(bad_draft());
        }
    }
    let mut asked: Vec<usize> = Vec::new();
    for p in &d.pending {
        match p {
            Pending::Pick { param, .. } => {
                let i = param_index(d, param)?;
                if d.params[i].bound.is_some() || asked.contains(&i) {
                    return Err(bad_draft());
                }
                asked.push(i);
            }
            Pending::DidYouMean {
                param, suggestions, ..
            } => {
                let i = param_index(d, param)?;
                if d.params[i].bound.is_some()
                    || asked.contains(&i)
                    || !(1..=MAX_SUGGESTIONS).contains(&suggestions.len())
                {
                    return Err(bad_draft());
                }
                asked.push(i);
            }
            Pending::KeepName { span, name } => {
                if span.0 >= span.1 || d.original.get(span.0..span.1) != Some(name.as_str()) {
                    return Err(bad_draft());
                }
            }
            Pending::PeriodYear { param, kind, .. } => {
                let i = param_index(d, param)?;
                let p = &d.params[i];
                if p.bound.is_some()
                    || p.ty != ParamType::DateRange
                    || !kind.is_valid()
                    || asked.contains(&i)
                {
                    return Err(bad_draft());
                }
                asked.push(i);
            }
            Pending::NumberReading {
                param, readings, ..
            } => {
                let i = param_index(d, param)?;
                let p = &d.params[i];
                if p.bound.is_some()
                    || !matches!(p.ty, ParamType::Amount | ParamType::Percent)
                    || readings[0] == readings[1]
                    || asked.contains(&i)
                {
                    return Err(bad_draft());
                }
                asked.push(i);
            }
            Pending::ScaleReading {
                params, readings, ..
            } => {
                let i = param_index(d, &params[0])?;
                let j = param_index(d, &params[1])?;
                if j != i + 1
                    || readings[0] == readings[1]
                    || [i, j].iter().any(|&k| {
                        d.params[k].bound.is_some()
                            || d.params[k].ty != ParamType::Amount
                            || asked.contains(&k)
                    })
                {
                    return Err(bad_draft());
                }
                asked.push(i);
                asked.push(j);
            }
            Pending::RowOrder {
                written,
                span,
                choices,
            } => {
                // The only step of a draft with nothing bound yet.
                if !d.params.is_empty()
                    || !d.text.is_empty()
                    || d.pending.len() != 1
                    || !(1..=MAX_ROW_ORDER_CHOICES).contains(&choices.len())
                    || span.0 >= span.1
                    || d.original.get(span.0..span.1) != Some(written.as_str())
                {
                    return Err(bad_draft());
                }
            }
        }
    }
    // Every unbound param waits for an answer.
    if d.params.iter().filter(|p| p.bound.is_none()).count() != asked.len() {
        return Err(bad_draft());
    }
    // R10: the local spans, when kept, name each param once, in order, at
    // a span of `original`.
    if !d.param_spans.is_empty() {
        if d.param_spans.len() != d.params.len() {
            return Err(bad_draft());
        }
        for ((name, a, b), p) in d.param_spans.iter().zip(&d.params) {
            if *name != p.name || a >= b || d.original.get(*a..*b).is_none() {
                return Err(bad_draft());
            }
        }
    }
    Ok(())
}

/// The char boundaries `q` of `s` (including `s.len()`) where `seg` starts.
fn starts(s: &str, seg: &str) -> Vec<usize> {
    s.char_indices()
        .map(|(i, _)| i)
        .chain(std::iter::once(s.len()))
        .filter(|&q| s.get(q..).is_some_and(|t| t.starts_with(seg)))
        .collect()
}

/// Where param `n` (1-based) sits in `original`, given that its text there
/// is `w`: `original` = s0 W1 s1 .. WK sK with each other W non-empty. The
/// one placement that fits, or `Err` when none or several do (fail closed).
/// Every offset is found by matching on `original` itself (S-1).
fn locate(original: &str, segs: &[&str], n: usize, w: &str) -> Result<(usize, usize), ShieldError> {
    // `text` holds the question in draft form (NFC, spaces plain, units
    // folded): match on the draft form of the question, then map the span
    // back into `original` (S-1).
    let pieces = draft_pieces(original, &unit_spans(original), 0, original.len())?;
    let mut fo = String::with_capacity(original.len());
    let mut at: Vec<(usize, usize)> = Vec::with_capacity(pieces.len() + 1);
    for ((a, _), folded) in &pieces {
        at.push((fo.len(), *a));
        fo.push_str(folded);
    }
    at.push((fo.len(), original.len()));
    let (p, q) = locate_folded(&fo, segs, n, &draft_form(w)?)?;
    let back = |x: usize| {
        at.iter()
            .find(|(f, _)| *f == x)
            .map(|(_, o)| *o)
            .ok_or_else(bad_draft)
    };
    Ok((back(p)?, back(q)?))
}

fn locate_folded(
    original: &str,
    segs: &[&str],
    n: usize,
    w: &str,
) -> Result<(usize, usize), ShieldError> {
    let k = segs.len().checked_sub(1).ok_or_else(bad_draft)?;
    if n == 0 || n > k || w.is_empty() || !original.starts_with(segs[0]) {
        return Err(bad_draft());
    }
    // Where W_n can start: after s0 W1 s1 .. W(n-1) s(n-1).
    let mut f: Vec<usize> = vec![segs[0].len()];
    for seg in &segs[1..n] {
        let lo = *f.iter().min().ok_or_else(bad_draft)?;
        f = starts(original, seg)
            .into_iter()
            .filter(|&q| q > lo)
            .map(|q| q + seg.len())
            .collect();
    }
    // Where s_n can start: before W(n+1) s(n+1) .. WK sK, which ends the text.
    let last = original
        .len()
        .checked_sub(segs[k].len())
        .filter(|&p| original.get(p..) == Some(segs[k]))
        .ok_or_else(bad_draft)?;
    let mut r: Vec<usize> = vec![last];
    for seg in segs[n..k].iter().rev() {
        let hi = *r.iter().max().ok_or_else(bad_draft)?;
        r = starts(original, seg)
            .into_iter()
            .filter(|&p| p + seg.len() < hi)
            .collect();
    }
    let mut found = None;
    for p in f {
        let q = p.checked_add(w.len()).ok_or_else(bad_draft)?;
        if original.get(p..q) == Some(w) && r.contains(&q) {
            if found.is_some() {
                return Err(bad_draft());
            }
            found = Some((p, q));
        }
    }
    found.ok_or_else(bad_draft)
}

/// DidYouMean "none of these" (0): the written name goes back in place of `:pN`, the param
/// is dropped, the later ones are renumbered, and the name waits for the
/// keep-as-text touch (at the front of `pending`).
/// A written name that would fail the firewall's form check refuses
/// locally at its first character out of form (review round 4).
fn unbind(d: &mut Draft, i: usize, written: String) -> Result<Option<Refusal>, ShieldError> {
    let k = d.params.len();
    let n = i + 1;
    let (text, span) = {
        let segs = split_text(&d.text, k)?;
        let span = locate(&d.original, &segs, n, &written)?;
        let units = unit_spans(&d.original);
        let mut t = String::with_capacity(d.text.len() + written.len());
        for (j, seg) in segs.iter().enumerate() {
            t.push_str(seg);
            let m = j + 1;
            if m > k {
                break;
            }
            if m == n {
                let mut map = Vec::new();
                let mut w = String::new();
                push_pieces(&mut w, &mut map, &d.original, &units, span.0, span.1)?;
                if let Some(bad) = form_span(&d.original, &w, &map, span) {
                    return Ok(Some(Refusal::BadLiteral {
                        span: bad,
                        why: TEXT_FORM_LOCAL,
                    }));
                }
                t.push_str(&w);
            } else {
                let num = if m > n { m - 1 } else { m };
                t.push_str(&format!(":p{num}"));
            }
        }
        (t, span)
    };
    d.text = text;
    d.params.remove(i);
    for (j, p) in d.params.iter_mut().enumerate().skip(i) {
        p.name = format!("p{}", j + 1);
    }
    let rename = |param: &mut String| -> Result<(), ShieldError> {
        let m: usize = param
            .strip_prefix('p')
            .and_then(|x| x.parse().ok())
            .ok_or_else(bad_draft)?;
        if m > n {
            *param = format!("p{}", m - 1);
        }
        Ok(())
    };
    for p in d.pending.iter_mut() {
        match p {
            Pending::Pick { param, .. }
            | Pending::DidYouMean { param, .. }
            | Pending::PeriodYear { param, .. }
            | Pending::NumberReading { param, .. } => rename(param)?,
            Pending::ScaleReading { params, .. } => {
                for param in params.iter_mut() {
                    rename(param)?;
                }
            }
            Pending::KeepName { .. } | Pending::RowOrder { .. } => {}
        }
    }
    if !d.param_spans.is_empty() {
        let gone = format!("p{n}");
        d.param_spans.retain(|(name, _, _)| *name != gone);
        for (name, _, _) in d.param_spans.iter_mut() {
            rename(name)?;
        }
    }
    d.pending.insert(
        0,
        Pending::KeepName {
            span,
            name: written,
        },
    );
    if text_form_bad(&d.text).is_some() {
        return Ok(Some(Refusal::BadLiteral {
            span,
            why: TEXT_FORM_LOCAL,
        }));
    }
    Ok(None)
}

/// Answers `draft.pending[0]`, working from the draft's public fields only.
/// An answer of the wrong kind, a pick past the list, or a draft that breaks
/// the invariants of [`Draft`] is an `Err`.
pub fn answer(draft: Draft, a: Answer, lex: &Lexicon) -> Result<Step, ShieldError> {
    let mut d = draft;
    check(&d)?;
    if d.pending.is_empty() {
        return Err(misfit());
    }
    let p0 = d.pending.remove(0);
    match (p0, a) {
        (
            Pending::Pick {
                param,
                word,
                too_many,
                ..
            },
            Answer::Pick(0),
        ) => {
            let i = param_index(&d, &param)?;
            let written = d.params[i].display.clone();
            return Ok(Step::Refuse(if too_many {
                Refusal::TooMany { word }
            } else {
                Refusal::NoMatch { word, written }
            }));
        }
        (
            Pending::Pick {
                param,
                word,
                candidates,
                ..
            },
            Answer::Pick(n),
        ) => {
            let i = param_index(&d, &param)?;
            let c = candidates.get(n - 1).ok_or_else(misfit)?;
            let p = &mut d.params[i];
            p.bound = Some(Bound::Keys(vec![c.key]));
            p.display = entity_display(c, &word);
        }
        (Pending::DidYouMean { param, written, .. }, Answer::DidYouMean(0)) => {
            let i = param_index(&d, &param)?;
            if let Some(r) = unbind(&mut d, i, written)? {
                return Ok(Step::Refuse(r));
            }
        }
        (
            Pending::DidYouMean {
                param,
                word,
                written,
                suggestions,
                ..
            },
            Answer::DidYouMean(n),
        ) => {
            let suggestion = suggestions.get(n - 1).ok_or_else(misfit)?;
            let i = param_index(&d, &param)?;
            if !matches!(&d.params[i].ty, ParamType::Entity { table, .. } if *table == suggestion.table)
            {
                return Err(bad_draft());
            }
            match lex.resolve(&suggestion.table, &suggestion.display)? {
                (Resolve::One(c), _) => {
                    let p = &mut d.params[i];
                    p.bound = Some(Bound::Keys(vec![c.key]));
                    p.display = entity_display(&c, &word);
                }
                (Resolve::Many(candidates), too_many) => d.pending.insert(
                    0,
                    Pending::Pick {
                        param,
                        word,
                        candidates,
                        too_many,
                    },
                ),
                (Resolve::None, _) => return Ok(Step::Refuse(Refusal::NoMatch { word, written })),
            }
        }
        (
            Pending::PeriodYear {
                param,
                written,
                kind,
                ..
            },
            Answer::PeriodYear(year),
        ) => {
            let i = param_index(&d, &param)?;
            let range = year.and_then(|y| kind.range(y).map(|r| (y, r)));
            match range {
                Some((y, Literal::DateRange { from, to_exclusive })) => {
                    let p = &mut d.params[i];
                    p.bound = Some(Bound::DateRange(from, to_exclusive));
                    p.display = format!("{written} {y}");
                }
                _ => {
                    // Declined, or a year out of range: refuse at the span.
                    let segs = split_text(&d.text, d.params.len())?;
                    let span = locate(&d.original, &segs, i + 1, &written)?;
                    let why = if year.is_none() { NO_YEAR } else { kind.why() };
                    return Ok(Step::Refuse(Refusal::BadLiteral { span, why }));
                }
            }
        }
        (Pending::NumberReading { param, written, .. }, Answer::NumberReading(0)) => {
            let i = param_index(&d, &param)?;
            let segs = split_text(&d.text, d.params.len())?;
            let span = locate(&d.original, &segs, i + 1, &written)?;
            return Ok(Step::Refuse(Refusal::BadLiteral {
                span,
                why: AMBIGUOUS_NUMBER,
            }));
        }
        (
            Pending::NumberReading {
                param,
                written,
                readings,
            },
            Answer::NumberReading(n @ (1 | 2)),
        ) => {
            let grouping = n == 1;
            bind_reading(&mut d, &param, &written, readings, grouping)?;
            // R12: the answer also decides each later ambiguous number
            // written with the same separator; another one is asked.
            let sep = ambiguous_in(&written).map(|x| x.1).ok_or_else(bad_draft)?;
            let mut rest = Vec::with_capacity(d.pending.len());
            for p in std::mem::take(&mut d.pending) {
                match p {
                    Pending::NumberReading {
                        param,
                        written,
                        readings,
                    } if ambiguous_in(&written).map(|x| x.1) == Some(sep) => {
                        bind_reading(&mut d, &param, &written, readings, grouping)?;
                    }
                    other => rest.push(other),
                }
            }
            d.pending = rest;
        }
        (Pending::ScaleReading { params, .. }, Answer::ScaleReading(0)) => {
            let i = param_index(&d, &params[0])?;
            let segs = split_text(&d.text, d.params.len())?;
            let low = locate(&d.original, &segs, i + 1, &d.params[i].display)?;
            let high = locate(&d.original, &segs, i + 2, &d.params[i + 1].display)?;
            return Ok(Step::Refuse(Refusal::BadLiteral {
                span: (low.0, high.1),
                why: ONE_SCALE_TWO_NUMBERS,
            }));
        }
        (
            Pending::ScaleReading {
                params, readings, ..
            },
            Answer::ScaleReading(n @ (1 | 2)),
        ) => {
            let pair = readings[n - 1];
            for (name, v) in params.iter().zip(pair) {
                let i = param_index(&d, name)?;
                let p = &mut d.params[i];
                p.bound = Some(Bound::Amount(v));
                p.display = canonical_number(v, d.lang);
            }
        }
        (Pending::RowOrder { span, .. }, Answer::RowOrder(0)) => {
            return Ok(Step::Refuse(Refusal::BadLiteral {
                span,
                why: ROW_ORDER_MISSING,
            }));
        }
        (Pending::KeepName { .. }, Answer::KeepName(true)) => {}
        (Pending::KeepName { name, .. }, Answer::KeepName(false)) => {
            return Ok(Step::Refuse(Refusal::NameRefused { name }))
        }
        _ => return Err(misfit()),
    }
    check(&d)?;
    Ok(step(d))
}

/// O-2 (plan 49 T9a): answers a [`Pending::RowOrder`] draft. 0 refuses
/// with [`ROW_ORDER_MISSING`] (as [`answer`] does); `n` re-reads the
/// question from scratch as if the user had written ` by <choice n>`
/// (`the …` shapes) or ` efter <choice n>` (`de …` shapes) at the end of
/// the sentence holding the phrase, with `o` but without the prompt (a
/// second missing order refuses). Every other prompt of the question is
/// asked then. The rebuilt question (`Draft::original` of the result)
/// adds only schema words, which the cloud sees anyway.
///
/// An `n` past the list, a draft whose pending step is no `RowOrder`, or
/// choices that are not [`row_order_choices`] of `schema` are an `Err`.
pub fn answer_row_order(
    draft: Draft,
    n: usize,
    o: &ParamOptions,
    schema: &Schema,
    lex: &Lexicon,
    det: &dyn NameDetector,
) -> Result<Step, ShieldError> {
    check(&draft)?;
    let Some(Pending::RowOrder {
        written,
        span,
        choices,
    }) = draft.pending.first()
    else {
        return Err(misfit());
    };
    if n == 0 {
        return answer(draft, Answer::RowOrder(0), lex);
    }
    let choice = choices.get(n - 1).ok_or_else(misfit)?;
    if *choices != row_order_choices(schema) {
        return Err(misfit());
    }
    let q = draft.original.as_str();
    let by = match written
        .split_whitespace()
        .next()
        .map(str::to_lowercase)
        .as_deref()
    {
        Some("the") => "by",
        Some("de") => "efter",
        _ => return Err(bad_draft()),
    };
    // The sentence end as the parameterizer saw it (quoted phrases
    // blanked); the order goes after its last non-space character.
    let masked = match quoted(q, schema) {
        Ok((_, m)) => m,
        Err(r) => return Ok(Step::Refuse(r)),
    };
    let end = sentence_end(&masked, span.1).ok_or_else(bad_draft)?;
    let at = span.1 + q.get(span.1..end).ok_or_else(bad_draft)?.trim_end().len();
    let rebuilt = format!("{} {by} {choice}{}", &q[..at], &q[at..]);
    let o = ParamOptions {
        row_order_prompt: false,
        ..o.clone()
    };
    parameterize_with(&rebuilt, &o, schema, lex, det)
}

/// R49-5: binds the [`Pending::NumberReading`] param `param` to its
/// grouping (`grouping`) or decimal reading, shown as read in the draft's
/// language ([`read_display`]).
fn bind_reading(
    d: &mut Draft,
    param: &str,
    written: &str,
    readings: [Decimal; 2],
    grouping: bool,
) -> Result<(), ShieldError> {
    let i = param_index(d, param)?;
    let v = readings[usize::from(!grouping)];
    let lang = d.lang;
    let p = &mut d.params[i];
    p.bound = Some(match p.ty {
        ParamType::Amount => Bound::Amount(v),
        ParamType::Percent => Bound::Percent(v),
        _ => return Err(bad_draft()),
    });
    p.display = read_display(written, Some(grouping), Readings::default(), lang)
        .unwrap_or_else(|| canonical_number(v, lang));
    Ok(())
}

/// The approved-method match key (plan 45 Task 6): the parameterized text
/// lower-cased, whitespace collapsed, a trailing `?` or `.` dropped; and the
/// parameters' type tags in order.
pub fn template_key(d: &Draft) -> (String, Vec<String>) {
    let lower = d.text.to_lowercase();
    let joined = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    let key = joined
        .trim_end_matches(|c: char| c == '?' || c == '.' || c.is_whitespace())
        .to_string();
    (key, d.params.iter().map(|p| p.ty.tag()).collect())
}

// ------------------------------------------------------------- Debug ----

impl fmt::Debug for Draft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Draft")
            .field("lang", &self.lang)
            .field("original", &"<hidden>")
            .field("text", &"<hidden>")
            .field("params", &self.params)
            .field("pending", &self.pending)
            .finish()
    }
}

impl fmt::Debug for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Pending::Pick {
                param,
                word,
                candidates,
                too_many,
            } => f
                .debug_struct("Pick")
                .field("param", param)
                .field("word", word)
                .field("candidates", &candidates.len())
                .field("too_many", too_many)
                .finish(),
            Pending::DidYouMean {
                param,
                suggestions,
                more,
                ..
            } => f
                .debug_struct("DidYouMean")
                .field("param", param)
                .field("written", &"<hidden>")
                .field("suggestions", &suggestions.len())
                .field("more", more)
                .finish(),
            Pending::KeepName { span, .. } => f
                .debug_struct("KeepName")
                .field("span", span)
                .field("name", &"<hidden>")
                .finish(),
            Pending::PeriodYear {
                param,
                kind,
                default_year,
                ..
            } => f
                .debug_struct("PeriodYear")
                .field("param", param)
                .field("written", &"<hidden>")
                .field("kind", kind)
                .field("default_year", default_year)
                .finish(),
            Pending::NumberReading { param, .. } => f
                .debug_struct("NumberReading")
                .field("param", param)
                .field("written", &"<hidden>")
                .field("readings", &"<hidden>")
                .finish(),
            Pending::ScaleReading { params, .. } => f
                .debug_struct("ScaleReading")
                .field("params", params)
                .field("written", &"<hidden>")
                .field("readings", &"<hidden>")
                .finish(),
            Pending::RowOrder { span, choices, .. } => f
                .debug_struct("RowOrder")
                .field("written", &"<hidden>")
                .field("span", span)
                .field("choices", &choices.len())
                .finish(),
        }
    }
}

impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Answer::Pick(n) => write!(f, "Pick({n})"),
            Answer::DidYouMean(n) => write!(f, "DidYouMean({n})"),
            Answer::KeepName(b) => write!(f, "KeepName({b})"),
            Answer::PeriodYear(y) => write!(f, "PeriodYear({y:?})"),
            Answer::NumberReading(n) => write!(f, "NumberReading({n})"),
            Answer::ScaleReading(n) => write!(f, "ScaleReading({n})"),
            Answer::RowOrder(n) => write!(f, "RowOrder({n})"),
        }
    }
}

impl fmt::Debug for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Step::Ready(d) => f.debug_tuple("Ready").field(d).finish(),
            Step::Ask(d) => f.debug_tuple("Ask").field(d).finish(),
            Step::Refuse(r) => f.debug_tuple("Refuse").field(r).finish(),
        }
    }
}

impl fmt::Debug for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::NoMatch { word, .. } => f
                .debug_struct("NoMatch")
                .field("word", word)
                .field("written", &"<hidden>")
                .finish(),
            Refusal::BadLiteral { span, why } => f
                .debug_struct("BadLiteral")
                .field("span", span)
                .field("why", why)
                .finish(),
            Refusal::NameRefused { .. } => f
                .debug_struct("NameRefused")
                .field("name", &"<hidden>")
                .finish(),
            Refusal::TooMany { word } => f.debug_struct("TooMany").field("word", word).finish(),
            Refusal::Detector(why) => f.debug_tuple("Detector").field(why).finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uncovered_parts() {
        let c = [(2, 4), (6, 8)];
        assert_eq!(uncovered(0, 10, &c), vec![(0, 2), (4, 6), (8, 10)]);
        assert_eq!(uncovered(2, 4, &c), vec![]);
        assert_eq!(uncovered(3, 7, &c), vec![(4, 6)]);
        assert_eq!(uncovered(9, 12, &c), vec![(9, 12)]);
    }

    #[test]
    fn trim_keeps_marks_and_offsets() {
        let s = "  , Ze\u{301}lie İ ?";
        let (a, b) = trim(s, 0, s.len()).unwrap().unwrap();
        assert_eq!(&s[a..b], "Ze\u{301}lie İ");
        assert_eq!(trim(s, 0, 3).unwrap(), None);
        assert!(trim(s, 0, 99).is_err());
        assert!(trim("ø", 0, 1).is_err());
    }
}
