//! Plan 45: the strict number checker (R45-10), the last gate before an
//! answer about real data is shown.
//!
//! Every number and date in the filled answer must be one the calculator
//! printed (a slot recorded it), one written in the user's question, or part
//! of a resolved parameter's display. Anything else refuses the whole answer.
//! The refusal reason quotes a number only when it sits in the template's
//! fixed text; a number inside a printed (data) or parameter span is never
//! quoted. Invalid spans refuse; nothing here slices blindly.
//!
//! Fail closed: a numeral the parser cannot read (`²`, `½`, Arabic-Indic
//! digits) refuses, a sign glued to a number belongs to it (`-18,420.00` is
//! not `18,420.00`), a date span is classified on its own and refuses on any
//! parser error, and a quantity word the number lexicon lacks (`twice`,
//! `halvt`, `hundreds`) refuses unless the question has it (every answer also runs the other
//! language's number words). Roman numerals are not read as
//! numbers: the fixed-text grammar refuses them outright (R6), and so does
//! any slash date, whose `/` fails the delimiting rules or the date parser.
//!
//! The template's fixed text is also an allow-listed grammar (ruling T5-c,
//! `grammar.rs`): a small charset, numbers set off by spaces, no scale or sign
//! words beside a number, no Roman numerals. `parse_template` enforces it and
//! `check` re-checks it over the filled text, so no equivalent spelling of a
//! number has to be denied one by one.
//!
//! Plan 49 R49-6: a hidden-value label span (`Printed::masked`) is a source
//! like a parameter span. It must be exactly one label (`[hidden A]`,
//! `[skjult A]`: no digit) and sit inside a non-parameter slot span (a
//! list); anything else refuses.

use crate::grammar::{grammar_ok, Seg};
use crate::lang::{
    find_dates, find_literals, find_numbers, find_unreadable_numerics, number_words, Literal,
};
use crate::schema::{Bound, Decimal, Lang, Param};
use crate::sql::{ErrorClass, Validated};
use crate::template::{
    check_params_covered, entity_display_ok, is_label, is_none_mark, masked_cols, Filled, Printed,
    Template,
};

/// How many numbers and dates each source accounted for. A found number or
/// date counts once, under the first source that accepts it (calculator,
/// parameters, question).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckReport {
    pub numbers: usize,
    pub from_calc: usize,
    pub from_question: usize,
    pub from_params: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckRefusal {
    /// `check_failed` for the text rules; `param_misuse` when a bound
    /// filter parameter of the question is not applied by the method.
    pub class: ErrorClass,
    pub reason: String,
}

const DATA_REASON: &str = "a number in the answer is not from the calculator";
const DATE_REASON: &str = "a date in the answer is not from the calculator or your question";
const SPAN_REASON: &str = "the answer could not be verified";

fn refuse(reason: String) -> CheckRefusal {
    CheckRefusal {
        class: ErrorClass::CheckFailed,
        reason,
    }
}

const COVER_REASON: &str = "the method does not apply every part of your question";
const ENTITY_REASON: &str = "the answer names a record by values from the data";
const MASKED_REASON: &str = "the answer does not hide every identifier output";

/// R49-6 (final review I1): every masked output of the method (its output
/// name and origin) is masked in the template, and the template masks
/// nothing else. Otherwise a list could print a masked column's values.
fn masked_tied(method: &Validated, template: &Template) -> bool {
    let Ok(want) = masked_cols(method) else {
        return false;
    };
    let have = template.masked();
    have.len() == want.len() && want.iter().all(|m| have.contains(m))
}

/// The checker's entry point for an answer (R45-10, ruling F-f): the method
/// must apply every bound parameter of the question, filter or threshold
/// ([`check_params_covered`]; `param_misuse`, so an answer that shows
/// "in Q3 2026", "over 5,000" or a name over a method that ignores it never
/// passes: rulings F-f, F-g), then
/// the filled text must pass [`check_text`]. `filled` is `template` filled
/// for `method`'s result.
///
/// Plan 49 R49-5 (R10): `spans` are the draft's local parameter spans
/// (`Draft::param_spans`, byte ranges into `question`). A number of the
/// question inside the span of a parameter bound to a number counts by
/// the bound value only, never as written: `over 10.000` read as ten is
/// a source for `10`, not `10,000`. Empty (a hand-built draft), the
/// question's numbers read as written. A span that does not fit
/// `question` refuses.
#[allow(clippy::too_many_arguments)]
pub fn check(
    method: &Validated,
    template: &Template,
    params: &[Param],
    filled: &Filled,
    question: &str,
    lang: Lang,
    spans: &[(String, usize, usize)],
) -> Result<CheckReport, CheckRefusal> {
    if !masked_tied(method, template) {
        return Err(refuse(MASKED_REASON.into()));
    }
    if check_params_covered(method, template, params).is_err() {
        return Err(CheckRefusal {
            class: ErrorClass::ParamMisuse,
            reason: COVER_REASON.into(),
        });
    }
    // Ruling F-n: an entity a `{param(pN)}` slot shows is named only by the
    // user's own words or its type's plain word (`template::answer_params`).
    let shown = template.param_slots();
    let bad = params
        .iter()
        .any(|p| shown.contains(&p.name.as_str()) && !entity_display_ok(p, question, lang));
    if bad {
        return Err(refuse(ENTITY_REASON.into()));
    }
    let sources = question_numbers(question, lang, params, spans)?;
    check_text_with(filled, question, lang, &sources)
}

/// The numbers of `question` the answer may repeat (R10): those outside
/// every numeric parameter's span, read as written, and each numeric
/// parameter's bound value. A quoted phrase's span (plan 49 T6 review M2)
/// gives no number at all: its digits are text the method matched, not a
/// value the answer may repeat.
fn question_numbers(
    question: &str,
    lang: Lang,
    params: &[Param],
    spans: &[(String, usize, usize)],
) -> Result<Vec<Decimal>, CheckRefusal> {
    let mut numeric: Vec<(usize, usize)> = Vec::new();
    let mut bound: Vec<Decimal> = Vec::new();
    for (name, a, b) in spans {
        if a >= b || question.get(*a..*b).is_none() {
            return Err(refuse(SPAN_REASON.into()));
        }
        let Some(p) = params.iter().find(|p| p.name == *name) else {
            continue;
        };
        let v = match &p.bound {
            Some(Bound::Amount(v) | Bound::Percent(v)) => *v,
            Some(Bound::Integer(n)) => Decimal {
                units: i128::from(*n),
                scale: 0,
            },
            Some(Bound::Phrase(_)) => {
                numeric.push((*a, *b));
                continue;
            }
            _ => continue,
        };
        numeric.push((*a, *b));
        bound.push(v);
    }
    let mut out: Vec<Decimal> = signed_numbers(question, lang)
        .into_iter()
        .filter(|&(s, e, _)| !numeric.iter().any(|&(a, b)| s < b && a < e))
        .map(|(_, _, d)| d)
        .collect();
    out.extend(bound);
    Ok(out)
}

#[derive(Clone, Copy)]
enum Source {
    Calc,
    Params,
    Question,
}

/// Where a byte range sits relative to the printed spans.
enum Place<'a> {
    /// Entirely inside these spans (at least one).
    Inside(Vec<&'a Printed>),
    /// Overlaps a span without being inside any.
    Straddles,
    /// Outside every span: the template's fixed text.
    Fixed,
}

fn place(printed: &[Printed], s: usize, e: usize) -> Place<'_> {
    let inside: Vec<&Printed> = printed
        .iter()
        .filter(|p| p.start <= s && e <= p.end)
        .collect();
    if !inside.is_empty() {
        return Place::Inside(inside);
    }
    if printed.iter().any(|p| s < p.end && p.start < e) {
        Place::Straddles
    } else {
        Place::Fixed
    }
}

/// One date span read on its own: `(iso, is_range)`. Anything but exactly
/// one literal covering the whole span is `None`.
fn classify_date(text: &str, s: usize, e: usize, lang: Lang) -> Option<bool> {
    let slice = text.get(s..e)?;
    let lits = find_literals(slice, lang).ok()?;
    match lits.as_slice() {
        [l] if l.start == 0 && l.end == slice.len() => match l.lit {
            Literal::Date(_) => Some(false),
            Literal::DateRange { .. } => Some(true),
            _ => None,
        },
        _ => None,
    }
}

/// Dates of the text with the range flag; `None` when any span cannot be
/// classified.
fn dates_of(text: &str, lang: Lang) -> Option<Vec<(usize, usize, String, bool)>> {
    find_dates(text, lang)
        .into_iter()
        .map(|(s, e, iso)| classify_date(text, s, e, lang).map(|r| (s, e, iso, r)))
        .collect()
}

fn negate(d: Decimal) -> Decimal {
    Decimal {
        units: d.units.checked_neg().unwrap_or(i128::MAX),
        scale: d.scale,
    }
}

/// Numbers with a directly glued sign folded in: `-`, `U+2212` or `+` before
/// a number, when the char before the sign is not alphanumeric, belongs to
/// the number (the span starts at the sign).
fn signed_numbers(text: &str, lang: Lang) -> Vec<(usize, usize, Decimal)> {
    find_numbers(text, lang)
        .into_iter()
        .map(|(s, e, v)| {
            let Some(c) = text.get(..s).and_then(|t| t.chars().next_back()) else {
                return (s, e, v);
            };
            if !matches!(c, '-' | '\u{2212}' | '+') {
                return (s, e, v);
            }
            let ss = s - c.len_utf8();
            let before = text.get(..ss).and_then(|t| t.chars().next_back());
            if before.is_some_and(char::is_alphanumeric) {
                return (s, e, v);
            }
            (ss, e, if c == '+' { v } else { negate(v) })
        })
        .collect()
}

const DATA_WORD_REASON: &str = "a quantity word in the answer is not from the question";
const UNREADABLE_REASON: &str = "a number in the answer cannot be read";

/// Quantity words the number lexicon does not know (R44-3 gaps), checked
/// here until plan 44 extends it.
const QUANTITY_WORDS: &[&str] = &[
    "twice",
    "thrice",
    "double",
    "triple",
    "half",
    "couple",
    "pair",
    "hundreds",
    "thousands",
    "millions",
    "billions",
    "trillion",
    "trillions",
    "dozens",
    "hundredth",
    "thousandth",
    "millionth",
    "halvanden",
    "halv",
    "halvt",
    "halve",
    "dobbelt",
    "dobbelte",
    "tredobbelt",
    "par",
    "hundreder",
    "tusinder",
    "millioner",
    "trettende",
    "fjortende",
    "femtende",
    "sekstende",
    "syttende",
    "attende",
    "nittende",
    "tyvende",
    "tredivte",
    "nil",
    "nought",
    "naught",
    "once",
    "quarter",
    "single",
    "both",
    "score",
    "gross",
    "thirds",
    "halves",
    "twofold",
    "tenfold",
    "quadruple",
    "dusin",
    "snes",
    "kvart",
    "halvdelen",
    "billion",
    "billioner",
    "mil",
    "mill",
];

/// Suffixes that make a word a quantity word when a stem of at least three
/// letters precedes them (`ninefold`, `kvartdel`, `stykvis`).
const QUANTITY_SUFFIXES: &[&str] = &[
    "tredivte", "dobbelt", "dobbelte", "fold", "del", "dele", "vis", "illionth",
];

/// Danish number words that are everyday English words, exempt on English
/// answers (ruling T5-e). No English number word is an everyday Danish word,
/// so a Danish answer has no exemption.
const DANISH_EVERYDAY_ENGLISH: &[&str] = &["to", "fire", "en", "et"];

fn is_quantity_word(w: &str) -> bool {
    QUANTITY_WORDS.contains(&w)
        || (w.len() > 6 && (w.ends_with("teenth") || w.ends_with("tieth")))
        || (w.ends_with("tyvende") && w.len() > 7)
        || QUANTITY_SUFFIXES.iter().any(|suf| {
            w.strip_suffix(suf)
                .is_some_and(|stem| stem.chars().count() >= 3)
        })
}

/// Alphabetic words with byte spans and a char-wise lowercase form.
fn words(text: &str) -> Vec<(usize, usize, String)> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut cur = String::new();
    for (i, c) in text.char_indices() {
        if c.is_alphabetic() {
            start.get_or_insert(i);
            cur.extend(c.to_lowercase());
        } else if let Some(s) = start.take() {
            out.push((s, i, std::mem::take(&mut cur)));
        }
    }
    if let Some(s) = start {
        out.push((s, text.len(), cur));
    }
    out
}

/// The text rules alone: every number and date has a source, and the
/// fixed text keeps the grammar. An answer goes through [`check`].
pub fn check_text(f: &Filled, question: &str, lang: Lang) -> Result<CheckReport, CheckRefusal> {
    let q_numbers: Vec<Decimal> = signed_numbers(question, lang)
        .into_iter()
        .map(|(_, _, d)| d)
        .collect();
    check_text_with(f, question, lang, &q_numbers)
}

/// [`check_text`] with the question's numbers given (R10).
fn check_text_with(
    f: &Filled,
    question: &str,
    lang: Lang,
    q_numbers: &[Decimal],
) -> Result<CheckReport, CheckRefusal> {
    let text = f.text.as_str();
    for p in &f.printed {
        if p.start > p.end || text.get(p.start..p.end).is_none() {
            return Err(refuse(SPAN_REASON.into()));
        }
    }
    // R49-6: a label span is exactly one label, inside a slot's span (not
    // a parameter display, not another label), and shows nothing else.
    for p in f.printed.iter().filter(|p| p.masked) {
        let in_slot = f
            .printed
            .iter()
            .any(|q| !q.masked && !q.from_param && q.start <= p.start && p.end <= q.end);
        // Plan 49 T9a: or the marker of an empty masked cell.
        let label = text
            .get(p.start..p.end)
            .is_some_and(|l| is_label(l) || is_none_mark(l));
        if !in_slot || !label || p.from_param || !p.values.is_empty() || !p.dates.is_empty() {
            return Err(refuse(SPAN_REASON.into()));
        }
    }
    // An unreadable numeral anywhere outside a parameter display refuses.
    // Non-ASCII numerals (`²`, `５`, `½`) are never sources: even those the
    // lexicon folds refuse in the answer.
    let mut runs = find_unreadable_numerics(text);
    runs.extend(
        text.char_indices()
            .filter(|(_, c)| c.is_numeric() && !c.is_ascii_digit())
            .map(|(i, c)| (i, i + c.len_utf8())),
    );
    for (s, e) in runs {
        if !matches!(place(&f.printed, s, e), Place::Inside(v) if v.iter().any(|p| p.from_param || p.masked))
        {
            return Err(refuse(UNREADABLE_REASON.into()));
        }
    }
    // A question date that cannot be classified is simply not a source.
    let q_dates: Vec<(String, bool)> = find_dates(question, lang)
        .into_iter()
        .filter_map(|(s, e, iso)| classify_date(question, s, e, lang).map(|r| (iso, r)))
        .collect();
    let printed_values: Vec<&Decimal> = f
        .printed
        .iter()
        .filter(|p| !p.from_param && !p.masked)
        .flat_map(|p| p.values.iter())
        .collect();
    let printed_dates: Vec<&String> = f
        .printed
        .iter()
        .filter(|p| !p.masked)
        .flat_map(|p| p.dates.iter())
        .collect();

    let mut report = CheckReport {
        numbers: 0,
        from_calc: 0,
        from_question: 0,
        from_params: 0,
    };
    let count = |src: Source, r: &mut CheckReport| {
        r.numbers += 1;
        match src {
            Source::Calc => r.from_calc += 1,
            Source::Params => r.from_params += 1,
            Source::Question => r.from_question += 1,
        }
    };

    // Dates first: a number inside an accepted date is covered by it.
    let mut covered: Vec<(usize, usize)> = Vec::new();
    let Some(answer_dates) = dates_of(text, lang) else {
        return Err(refuse(DATE_REASON.into()));
    };
    for (s, e, iso, is_range) in answer_dates {
        let src = match place(&f.printed, s, e) {
            Place::Straddles => None,
            Place::Inside(spans) => {
                if spans
                    .iter()
                    .any(|p| !p.from_param && !p.masked && !is_range && p.dates.contains(&iso))
                {
                    Some(Source::Calc)
                } else if spans.iter().any(|p| p.from_param || p.masked) {
                    Some(Source::Params)
                } else {
                    None
                }
            }
            Place::Fixed => {
                if !is_range && printed_dates.iter().any(|d| **d == iso) {
                    Some(Source::Calc)
                } else if q_dates.iter().any(|(d, r)| *d == iso && *r == is_range) {
                    Some(Source::Question)
                } else {
                    None
                }
            }
        };
        match src {
            Some(src) => {
                count(src, &mut report);
                covered.push((s, e));
            }
            None => return Err(refuse(DATE_REASON.into())),
        }
    }

    for (s, e, value) in signed_numbers(text, lang) {
        if covered.iter().any(|&(cs, ce)| cs <= s && e <= ce) {
            continue;
        }
        let src = match place(&f.printed, s, e) {
            Place::Straddles => None,
            Place::Inside(spans) => {
                if spans
                    .iter()
                    .any(|p| !p.from_param && !p.masked && p.values.contains(&value))
                {
                    Some(Source::Calc)
                } else if spans.iter().any(|p| p.from_param || p.masked) {
                    Some(Source::Params)
                } else {
                    None
                }
            }
            Place::Fixed => {
                if printed_values.iter().any(|v| **v == value) {
                    Some(Source::Calc)
                } else if q_numbers.contains(&value) {
                    Some(Source::Question)
                } else {
                    return Err(refuse(match text.get(s..e) {
                        Some(n) => {
                            format!("the number {n} is not from the calculator or your question")
                        }
                        None => DATA_REASON.into(),
                    }));
                }
            }
        };
        match src {
            Some(src) => count(src, &mut report),
            None => return Err(refuse(DATA_REASON.into())),
        }
    }

    // Quantity words outside parameter displays need the same word in the
    // question.
    let q_words: Vec<String> = words(question).into_iter().map(|(_, _, w)| w).collect();
    for (s, e, w) in words(text) {
        // Every answer also runs the other language's number words.
        let number_word = match lang {
            Lang::Da => number_words(Lang::En).is_number_word(&w),
            Lang::En => {
                !DANISH_EVERYDAY_ENGLISH.contains(&w.as_str())
                    && number_words(Lang::Da).is_number_word(&w)
            }
        };
        if !(is_quantity_word(&w) || number_word) || q_words.contains(&w) {
            continue;
        }
        match place(&f.printed, s, e) {
            Place::Inside(v) if v.iter().any(|p| p.from_param || p.masked) => {}
            Place::Fixed => {
                return Err(refuse(match text.get(s..e) {
                    Some(n) => format!("the word {n} is not from the question"),
                    None => DATA_WORD_REASON.into(),
                }));
            }
            _ => return Err(refuse(DATA_WORD_REASON.into())),
        }
    }
    fixed_text_grammar(f)?;
    Ok(report)
}

const GRAMMAR_REASON: &str = "the answer's fixed text is outside the allowed grammar";

/// Re-check the fixed text (outside every printed span) against the grammar
/// of `grammar.rs`, with each numeric or date span as a number slot.
fn fixed_text_grammar(f: &Filled) -> Result<(), CheckRefusal> {
    // A label span sits inside its slot's span (checked above): only the
    // slot spans border the fixed text.
    let mut spans: Vec<&Printed> = f.printed.iter().filter(|p| !p.masked).collect();
    spans.sort_by_key(|p| (p.start, p.end));
    let mut segs: Vec<Seg> = Vec::new();
    let mut at = 0;
    for p in spans {
        let (Some(fixed), Some(_)) = (f.text.get(at..p.start), f.text.get(p.start..p.end)) else {
            return Err(refuse(SPAN_REASON.into()));
        };
        segs.push(Seg::Text(fixed));
        let numeric = !p.from_param && !(p.values.is_empty() && p.dates.is_empty());
        segs.push(if numeric { Seg::Num } else { Seg::Param });
        at = p.end;
    }
    let Some(tail) = f.text.get(at..) else {
        return Err(refuse(SPAN_REASON.into()));
    };
    segs.push(Seg::Text(tail));
    grammar_ok(&segs).map_err(|_| refuse(GRAMMAR_REASON.into()))
}
