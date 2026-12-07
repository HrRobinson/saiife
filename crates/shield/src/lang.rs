//! Plan 44: English and Danish language detection, number words and literal
//! parsing (R44-1, R44-2, R44-3). No floating point anywhere: every number is
//! a [`Decimal`]. Errors carry byte ranges and fixed text, never the literal.

use crate::schema::{Decimal, Lang};
use unicode_normalization::UnicodeNormalization;

// ---------------------------------------------------------------- language

const DA_WORDS: &[&str] = &[
    "hvad", "hvor", "hvem", "hvilke", "hvilken", "skylder", "kunde", "kunder", "har", "er", "og",
    "ikke", "af", "til", "fra", "med", "over", "under", "end",
];
const EN_WORDS: &[&str] = &[
    "what",
    "where",
    "who",
    "which",
    "does",
    "do",
    "owes",
    "owe",
    "customer",
    "customers",
    "has",
    "is",
    "and",
    "not",
    "of",
    "to",
    "from",
    "with",
    "over",
    "under",
    "than",
];

/// Language detection (R44-1 as amended by ruling P-27): the function words
/// decide. Danish when there are more Danish than English function words and
/// at least two of them; English when there are more English ones. Else
/// (a tie, a single Danish word, or no function words) an `æ`, `ø` or `å`
/// makes it Danish, and its absence English. A Danish name in an English
/// question (`What does Søren Ærø owe?`) is English.
pub fn detect_lang(text: &str) -> Lang {
    let danish_letter = text
        .chars()
        .any(|c| matches!(c, 'æ' | 'ø' | 'å' | 'Æ' | 'Ø' | 'Å'));
    let (mut da, mut en) = (0usize, 0usize);
    for w in text
        .split(|c: char| !c.is_alphabetic())
        .filter(|w| !w.is_empty())
    {
        let l = w.to_lowercase();
        if DA_WORDS.contains(&l.as_str()) {
            da += 1;
        }
        if EN_WORDS.contains(&l.as_str()) {
            en += 1;
        }
    }
    if en > da {
        Lang::En
    } else if danish_letter || (da > en && da >= 2) {
        Lang::Da
    } else {
        Lang::En
    }
}

// ------------------------------------------------------------------- types

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Literal {
    Amount {
        value: Decimal,
        currency: Option<String>,
    },
    Integer(i64),
    Percent(Decimal),
    /// ISO `YYYY-MM-DD`.
    Date(String),
    DateRange {
        from: String,
        to_exclusive: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiteralSpan {
    pub start: usize,
    pub end: usize,
    pub lit: Literal,
}

/// A literal that does not parse as its type. Names the byte range and a
/// fixed reason; never the text itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a number or date in the question cannot be read (bytes {start}..{end}: {why})")]
pub struct LiteralError {
    pub start: usize,
    pub end: usize,
    pub why: &'static str,
}

fn lit_err(start: usize, end: usize, why: &'static str) -> LiteralError {
    LiteralError { start, end, why }
}

// ------------------------------------------------------------ small helpers

fn dec_int(n: i128) -> Decimal {
    Decimal { units: n, scale: 0 }
}

/// `d * 10^p`, exact; `None` on overflow.
fn mul_pow10(d: Decimal, p: u8) -> Option<Decimal> {
    if d.scale >= p {
        return Some(Decimal {
            units: d.units,
            scale: d.scale - p,
        });
    }
    let k = u32::from(p - d.scale);
    let units = d.units.checked_mul(10i128.checked_pow(k)?)?;
    Some(Decimal { units, scale: 0 })
}

fn prev_char(text: &str, i: usize) -> Option<char> {
    text.get(..i)?.chars().next_back()
}

fn word_start(text: &str, i: usize) -> bool {
    prev_char(text, i).is_none_or(|c| !c.is_alphanumeric())
}

fn digits_at(b: &[u8], i: usize) -> usize {
    b.get(i..)
        .map_or(0, |s| s.iter().take_while(|c| c.is_ascii_digit()).count())
}

/// Width in bytes of a whitespace char usable between number parts, or 0.
fn ws_width(text: &str, i: usize) -> usize {
    match text.get(i..).and_then(|t| t.chars().next()) {
        Some(c @ (' ' | '\t' | '\u{a0}' | '\u{202f}')) => c.len_utf8(),
        _ => 0,
    }
}

fn skip_ws(text: &str, mut i: usize) -> usize {
    loop {
        let w = ws_width(text, i);
        if w == 0 {
            return i;
        }
        i += w;
    }
}

/// The maximal alphabetic run at `i`.
fn word_at(text: &str, i: usize) -> Option<(usize, usize)> {
    let rest = text.get(i..)?;
    let n: usize = rest
        .chars()
        .take_while(|c| c.is_alphabetic())
        .map(char::len_utf8)
        .sum();
    (n > 0).then_some((i, i + n))
}

fn parse_u32(s: &str) -> Option<u32> {
    s.parse().ok()
}

// -------------------------------------------------------------- number words

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok {
    Zero,
    Unit(i128),
    Teen(i128),
    Tens(i128),
    /// Danish `enogtyve` and the like: a finished 21..=99.
    Comp(i128),
    Hundred,
    Scale(i128),
    Dozen,
    And,
    Ord(i128),
    Article,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum St {
    Start,
    Art,
    Unit,
    Teen,
    Tens,
    Comp,
    Hundred,
    Scale,
    And,
}

/// The number words of one language (R44-3).
pub struct NumberWords {
    lang: Lang,
}

static EN: NumberWords = NumberWords { lang: Lang::En };
static DA: NumberWords = NumberWords { lang: Lang::Da };

pub fn number_words(lang: Lang) -> &'static NumberWords {
    match lang {
        Lang::En => &EN,
        Lang::Da => &DA,
    }
}

impl NumberWords {
    fn lex(&self, w: &str) -> Option<Tok> {
        match self.lang {
            Lang::En => lex_en(w),
            Lang::Da => lex_da(w),
        }
    }

    /// Parse a number written in words starting at byte `at` (which must be
    /// the start of a word). Returns the end byte and the value.
    pub fn parse_at(&self, text: &str, at: usize) -> Option<(usize, Decimal)> {
        if at >= text.len() || !text.is_char_boundary(at) || !word_start(text, at) {
            return None;
        }
        let mut chunk: i128 = 0;
        let mut total: i128 = 0;
        let mut last = St::Start;
        let mut last_scale = i128::MAX;
        let mut result: Option<(usize, i128)> = None;
        let mut pos = at;
        while let Some((ws, we)) = word_at(text, pos) {
            let w = text[ws..we].to_lowercase();
            let Some(tok) = self.lex(&w) else { break };
            // `commit` is true when this token completes a valid number.
            let mut commit = true;
            let mut done = false;
            match tok {
                Tok::Article => {
                    if last != St::Start {
                        break;
                    }
                    let next = sep_then_word(text, we)
                        .and_then(|(s, e)| self.lex(&text[s..e].to_lowercase()));
                    if !matches!(next, Some(Tok::Hundred | Tok::Scale(_) | Tok::Dozen)) {
                        break;
                    }
                    chunk = 1;
                    last = St::Art;
                    commit = false;
                }
                Tok::Zero => {
                    if last != St::Start {
                        break;
                    }
                    done = true;
                }
                Tok::Unit(u) => {
                    if !matches!(
                        last,
                        St::Start | St::Hundred | St::Scale | St::And | St::Tens
                    ) {
                        break;
                    }
                    chunk += u;
                    last = St::Unit;
                }
                Tok::Teen(t) => {
                    if !matches!(last, St::Start | St::Hundred | St::Scale | St::And) {
                        break;
                    }
                    chunk += t;
                    last = St::Teen;
                }
                Tok::Tens(t) => {
                    if !matches!(last, St::Start | St::Hundred | St::Scale | St::And) {
                        break;
                    }
                    chunk += t;
                    last = St::Tens;
                }
                Tok::Comp(t) => {
                    if !matches!(last, St::Start | St::Hundred | St::Scale | St::And) {
                        break;
                    }
                    chunk += t;
                    last = St::Comp;
                }
                Tok::Hundred => {
                    if !matches!(
                        last,
                        St::Start | St::Art | St::Unit | St::Teen | St::Tens | St::Comp
                    ) || chunk >= 100
                    {
                        break;
                    }
                    if last == St::Start {
                        chunk = 1;
                    }
                    chunk *= 100;
                    last = St::Hundred;
                }
                Tok::Scale(s) => {
                    if !matches!(
                        last,
                        St::Start
                            | St::Art
                            | St::Unit
                            | St::Teen
                            | St::Tens
                            | St::Comp
                            | St::Hundred
                    ) || s >= last_scale
                    {
                        break;
                    }
                    if last == St::Start {
                        chunk = 1;
                    }
                    let Some(add) = chunk.checked_mul(s).and_then(|v| total.checked_add(v)) else {
                        break;
                    };
                    total = add;
                    chunk = 0;
                    last_scale = s;
                    last = St::Scale;
                }
                Tok::Dozen => {
                    if !matches!(
                        last,
                        St::Start | St::Art | St::Unit | St::Teen | St::Tens | St::Comp
                    ) || total != 0
                    {
                        break;
                    }
                    if last == St::Start {
                        chunk = 1;
                    }
                    chunk *= 12;
                    done = true;
                }
                Tok::And => {
                    if !matches!(last, St::Hundred | St::Scale) {
                        break;
                    }
                    last = St::And;
                    commit = false;
                }
                Tok::Ord(v) => {
                    let ok = match last {
                        St::Start => true,
                        St::Tens => v < 10,
                        St::Hundred | St::Scale | St::And => v < 100,
                        _ => false,
                    };
                    if !ok {
                        break;
                    }
                    chunk += v;
                    done = true;
                }
            }
            if commit {
                // A digit glued to the word ("one2") is not a number word.
                if text
                    .get(we..)
                    .unwrap_or("")
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_digit())
                {
                    break;
                }
                let Some(v) = total.checked_add(chunk) else {
                    break;
                };
                result = Some((we, v));
            }
            if done {
                break;
            }
            match sep_then_word(text, we) {
                Some((s, _)) => pos = s,
                None => break,
            }
        }
        result.map(|(end, v)| (end, dec_int(v)))
    }

    /// True when the whole token is a number word or number-word phrase.
    pub fn is_number_word(&self, token: &str) -> bool {
        !token.is_empty()
            && self
                .parse_at(token, 0)
                .is_some_and(|(e, _)| e == token.len())
    }
}

/// After the word ending at `we`: one space or hyphen, then a word.
fn sep_then_word(text: &str, we: usize) -> Option<(usize, usize)> {
    match text.as_bytes().get(we) {
        Some(b' ' | b'-') => word_at(text, we + 1),
        _ => None,
    }
}

fn lex_en(w: &str) -> Option<Tok> {
    let t = match w {
        "a" | "an" => Tok::Article,
        "zero" => Tok::Zero,
        "one" => Tok::Unit(1),
        "two" => Tok::Unit(2),
        "three" => Tok::Unit(3),
        "four" => Tok::Unit(4),
        "five" => Tok::Unit(5),
        "six" => Tok::Unit(6),
        "seven" => Tok::Unit(7),
        "eight" => Tok::Unit(8),
        "nine" => Tok::Unit(9),
        "ten" => Tok::Teen(10),
        "eleven" => Tok::Teen(11),
        "twelve" => Tok::Teen(12),
        "thirteen" => Tok::Teen(13),
        "fourteen" => Tok::Teen(14),
        "fifteen" => Tok::Teen(15),
        "sixteen" => Tok::Teen(16),
        "seventeen" => Tok::Teen(17),
        "eighteen" => Tok::Teen(18),
        "nineteen" => Tok::Teen(19),
        "twenty" => Tok::Tens(20),
        "thirty" => Tok::Tens(30),
        "forty" => Tok::Tens(40),
        "fifty" => Tok::Tens(50),
        "sixty" => Tok::Tens(60),
        "seventy" => Tok::Tens(70),
        "eighty" => Tok::Tens(80),
        "ninety" => Tok::Tens(90),
        "hundred" => Tok::Hundred,
        "thousand" => Tok::Scale(1_000),
        "million" => Tok::Scale(1_000_000),
        "billion" => Tok::Scale(1_000_000_000),
        "dozen" => Tok::Dozen,
        "and" => Tok::And,
        "first" => Tok::Ord(1),
        "second" => Tok::Ord(2),
        "third" => Tok::Ord(3),
        "fourth" => Tok::Ord(4),
        "fifth" => Tok::Ord(5),
        "sixth" => Tok::Ord(6),
        "seventh" => Tok::Ord(7),
        "eighth" => Tok::Ord(8),
        "ninth" => Tok::Ord(9),
        "tenth" => Tok::Ord(10),
        "eleventh" => Tok::Ord(11),
        "twelfth" => Tok::Ord(12),
        "twentieth" => Tok::Ord(20),
        "hundredth" => Tok::Ord(100),
        _ => return None,
    };
    Some(t)
}

fn da_unit(w: &str) -> Option<i128> {
    Some(match w {
        "en" | "én" => 1,
        "to" => 2,
        "tre" => 3,
        "fire" => 4,
        "fem" => 5,
        "seks" => 6,
        "syv" => 7,
        "otte" => 8,
        "ni" => 9,
        _ => return None,
    })
}

fn da_tens(w: &str) -> Option<i128> {
    Some(match w {
        "tyve" => 20,
        "tredive" => 30,
        "fyrre" => 40,
        "halvtreds" => 50,
        "tres" => 60,
        "halvfjerds" => 70,
        "firs" => 80,
        "halvfems" => 90,
        _ => return None,
    })
}

fn lex_da(w: &str) -> Option<Tok> {
    let t = match w {
        // `en`/`et` are articles: only a multiplier prefix (`en million`).
        "en" | "et" => Tok::Article,
        "én" | "ét" => Tok::Unit(1),
        "nul" => Tok::Zero,
        "to" => Tok::Unit(2),
        "tre" => Tok::Unit(3),
        "fire" => Tok::Unit(4),
        "fem" => Tok::Unit(5),
        "seks" => Tok::Unit(6),
        "syv" => Tok::Unit(7),
        "otte" => Tok::Unit(8),
        "ni" => Tok::Unit(9),
        "ti" => Tok::Teen(10),
        "elleve" => Tok::Teen(11),
        "tolv" => Tok::Teen(12),
        "tretten" => Tok::Teen(13),
        "fjorten" => Tok::Teen(14),
        "femten" => Tok::Teen(15),
        "seksten" => Tok::Teen(16),
        "sytten" => Tok::Teen(17),
        "atten" => Tok::Teen(18),
        "nitten" => Tok::Teen(19),
        "hundrede" => Tok::Hundred,
        "tusind" | "tusinde" => Tok::Scale(1_000),
        "million" | "millioner" => Tok::Scale(1_000_000),
        "milliard" | "milliarder" => Tok::Scale(1_000_000_000),
        "og" => Tok::And,
        "første" => Tok::Ord(1),
        "anden" | "andet" => Tok::Ord(2),
        "tredje" => Tok::Ord(3),
        "fjerde" => Tok::Ord(4),
        "femte" => Tok::Ord(5),
        "sjette" => Tok::Ord(6),
        "syvende" => Tok::Ord(7),
        "ottende" => Tok::Ord(8),
        "niende" => Tok::Ord(9),
        "tiende" => Tok::Ord(10),
        "ellevte" => Tok::Ord(11),
        "tolvte" => Tok::Ord(12),
        _ => {
            if let Some(t) = da_tens(w) {
                return Some(Tok::Tens(t));
            }
            // `enogtyve` = unit + "og" + tens.
            for u in [
                "en", "to", "tre", "fire", "fem", "seks", "syv", "otte", "ni",
            ] {
                if let Some(rest) = w.strip_prefix(u).and_then(|r| r.strip_prefix("og")) {
                    if let (Some(un), Some(te)) = (da_unit(u), da_tens(rest)) {
                        return Some(Tok::Comp(un + te));
                    }
                }
            }
            return None;
        }
    };
    Some(t)
}

// ------------------------------------------------------------ digit numbers

/// One numeric token in digits starting at `i`: `1,234.5`, `1.234,5`,
/// `18 420,00`, `1 234`. `Ok((end, value, grouped))`; `Err((start, end))` for
/// a run whose separators make no valid reading.
fn scan_digits(text: &str, i: usize, lang: Lang) -> Result<(usize, Decimal, bool), (usize, usize)> {
    let b = text.as_bytes();
    // Collect the run: groups of digits joined by separators.
    let mut int_groups: Vec<&str> = Vec::new(); // digit groups joined by space
    let mut seps: Vec<(u8, &str)> = Vec::new(); // '.' or ',' and the digits after
    let mut pos = i;
    let n0 = digits_at(b, pos);
    let mut cur = &text[pos..pos + n0];
    pos += n0;
    let mut spaced = false;
    loop {
        // space group: only before any `.`/`,`, previous group <= 3 digits,
        // next group exactly three digits
        if seps.is_empty() && cur.len() <= 3 {
            let w = ws_width(text, pos);
            if w > 0 {
                let n = digits_at(b, pos + w);
                if n == 3 {
                    int_groups.push(cur);
                    cur = &text[pos + w..pos + w + 3];
                    pos += w + 3;
                    spaced = true;
                    continue;
                }
            }
        }
        if matches!(b.get(pos), Some(b'.' | b',')) {
            let n = digits_at(b, pos + 1);
            if n > 0 {
                if seps.is_empty() {
                    int_groups.push(cur);
                } else if let Some(l) = seps.last_mut() {
                    l.1 = cur;
                }
                let s = b[pos];
                cur = &text[pos + 1..pos + 1 + n];
                pos += 1 + n;
                seps.push((s, cur));
                continue;
            }
        }
        break;
    }
    if seps.is_empty() {
        int_groups.push(cur);
    }
    let end = pos;
    let bad = Err((i, end));
    let grouping_ok = |groups: &[&str]| -> bool {
        !groups.is_empty() && groups[0].len() <= 3 && groups[1..].iter().all(|g| g.len() == 3)
    };
    // Resolve to (integer digits, fraction digits, grouped).
    let (int_digits, frac, grouped): (String, &str, bool) = if spaced {
        // space-grouped integer part, optionally one decimal separator
        let ip: String = int_groups.concat();
        match seps.as_slice() {
            [] => (ip, "", true),
            [(_, f)] => (ip, f, true),
            _ => return bad,
        }
    } else {
        match seps.as_slice() {
            [] => (int_groups.concat(), "", false),
            [(s, f)] => {
                let first = int_groups[0];
                let lang_dec = if lang == Lang::En { b'.' } else { b',' };
                let group_ok = first.len() <= 3 && f.len() == 3;
                if *s == lang_dec || !group_ok {
                    (first.to_string(), f, false)
                } else {
                    (format!("{first}{f}"), "", true)
                }
            }
            many => {
                let all_same = many.iter().all(|(s, _)| *s == many[0].0);
                if all_same {
                    // repeated: group separator
                    let mut g = vec![int_groups[0]];
                    g.extend(many.iter().map(|(_, d)| *d));
                    if !grouping_ok(&g) {
                        return bad;
                    }
                    (g.concat(), "", true)
                } else {
                    // mixed: the last is the decimal point, once
                    let (ds, df) = many[many.len() - 1];
                    let gs = many[0].0;
                    if ds == gs || many[..many.len() - 1].iter().any(|(s, _)| *s != gs) {
                        return bad;
                    }
                    let mut g = vec![int_groups[0]];
                    g.extend(many[..many.len() - 1].iter().map(|(_, d)| *d));
                    if !grouping_ok(&g) {
                        return bad;
                    }
                    (g.concat(), df, true)
                }
            }
        }
    };
    let plain = if frac.is_empty() {
        int_digits
    } else {
        format!("{int_digits}.{frac}")
    };
    match Decimal::parse_plain(&plain) {
        Some(d) => Ok((end, d, grouped)),
        None => bad,
    }
}

fn saturating_digit_value(s: &str) -> Decimal {
    Decimal::parse_plain(s).unwrap_or(dec_int(i128::MAX))
}

/// Suffix attached to a number: `k`/`m` multiplier, ordinal `st/nd/rd/th`.
fn attached_suffix(text: &str, end: usize) -> Option<(usize, Suffix)> {
    // Decide on the original bytes: no case-converted copy, no foreign offsets.
    let rest = text.get(end..)?;
    let after_ok = |n: usize| {
        rest.get(n..)
            .is_some_and(|r| r.chars().next().is_none_or(|c| !c.is_alphanumeric()))
    };
    match rest.as_bytes().first() {
        Some(b'k' | b'K') if after_ok(1) => return Some((end + 1, Suffix::Pow(3))),
        Some(b'm' | b'M') if after_ok(1) => return Some((end + 1, Suffix::Pow(6))),
        _ => {}
    }
    for s in ["st", "nd", "rd", "th"] {
        if rest.get(..2).is_some_and(|h| h.eq_ignore_ascii_case(s)) && after_ok(2) {
            return Some((end + 2, Suffix::Ordinal));
        }
    }
    None
}

/// A scale word after a number and at least one space: its end and power
/// of ten. Both languages' words are read, except `billion`, which is 10^9
/// in English and 10^12 in Danish: only English reads it.
fn scale_word_after(text: &str, end: usize, lang: Lang) -> Option<(usize, u8)> {
    let p = skip_ws(text, end);
    if p == end {
        return None;
    }
    let (ws, we) = word_at(text, p)?;
    let w = text[ws..we].to_lowercase();
    let pow = match w.as_str() {
        "hundred" | "hundrede" => 2,
        "thousand" | "tusind" | "tusinde" => 3,
        "million" | "millioner" | "mio" | "mill" | "mln" => 6,
        "milliard" | "milliarder" | "mia" => 9,
        "billion" if lang == Lang::En => 9,
        _ => return None,
    };
    let mut e = we;
    if matches!(w.as_str(), "mio" | "mia" | "mill") && text.as_bytes().get(e) == Some(&b'.') {
        e += 1;
    }
    Some((e, pow))
}

#[derive(Clone, Copy)]
enum Suffix {
    Pow(u8),
    Ordinal,
}

// ---------------------------------------------------------------- currency

fn code_for(word: &str) -> Option<&'static str> {
    Some(match word {
        "dkk" => "DKK",
        "nok" => "NOK",
        "sek" => "SEK",
        "eur" | "euro" | "euros" => "EUR",
        "usd" | "dollar" | "dollars" => "USD",
        "gbp" => "GBP",
        "kr" | "kroner" => "kr",
        _ => return None,
    })
}

/// A currency before a number: `kr. 500`, `$500`, `USD 500`. Returns the
/// index of the number's first digit and the currency.
fn currency_prefix(text: &str, i: usize) -> Option<(usize, &'static str)> {
    let c = text.get(i..).and_then(|t| t.chars().next())?;
    let (after, cur) = match c {
        '$' => (i + 1, "USD"),
        '€' => (i + c.len_utf8(), "EUR"),
        '£' => (i + c.len_utf8(), "GBP"),
        _ => {
            let (ws, we) = word_at(text, i)?;
            if !word_start(text, i) {
                return None;
            }
            let w = text[ws..we].to_lowercase();
            if !matches!(
                w.as_str(),
                "kr" | "dkk" | "nok" | "sek" | "eur" | "usd" | "gbp"
            ) {
                return None;
            }
            let mut e = we;
            if w == "kr" && text.as_bytes().get(e) == Some(&b'.') {
                e += 1;
            }
            (e, code_for(&w)?)
        }
    };
    let p = skip_ws(text, after);
    (p < text.len() && text.as_bytes()[p].is_ascii_digit()).then_some((p, cur))
}

/// A currency after a number: `500 NOK`, `500 kr.`, `500,-`.
fn currency_suffix(text: &str, end: usize) -> Option<(usize, &'static str)> {
    if text
        .get(end..)
        .is_some_and(|r| r.starts_with(",-") || r.starts_with(".-"))
    {
        return Some((end + 2, "kr"));
    }
    let p = skip_ws(text, end);
    let (ws, we) = word_at(text, p)?;
    let w = text[ws..we].to_lowercase();
    let cur = code_for(&w)?;
    let mut e = we;
    if w == "kr" && text.as_bytes().get(e) == Some(&b'.') {
        e += 1;
    }
    Some((e, cur))
}

fn percent_suffix(text: &str, end: usize) -> Option<usize> {
    let p = skip_ws(text, end);
    if text.as_bytes().get(p) == Some(&b'%') {
        return Some(p + 1);
    }
    if p > end {
        let (ws, we) = word_at(text, p)?;
        if matches!(
            text[ws..we].to_lowercase().as_str(),
            "procent" | "percent" | "pct"
        ) {
            return Some(we);
        }
    }
    None
}

// ------------------------------------------------------------------- dates

const MONTHS: &[(&str, u32)] = &[
    ("january", 1),
    ("januar", 1),
    ("february", 2),
    ("februar", 2),
    ("march", 3),
    ("marts", 3),
    ("april", 4),
    ("may", 5),
    ("maj", 5),
    ("june", 6),
    ("juni", 6),
    ("july", 7),
    ("juli", 7),
    ("august", 8),
    ("september", 9),
    ("october", 10),
    ("oktober", 10),
    ("november", 11),
    ("december", 12),
];
const MONTH_ABBR: &[(&str, u32)] = &[
    ("jan", 1),
    ("feb", 2),
    ("mar", 3),
    ("apr", 4),
    ("jun", 6),
    ("jul", 7),
    ("aug", 8),
    ("sep", 9),
    ("sept", 9),
    ("oct", 10),
    ("okt", 10),
    ("nov", 11),
    ("dec", 12),
];

fn days_in_month(y: u32, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400) {
                29
            } else {
                28
            }
        }
    }
}

fn valid_ymd(y: u32, m: u32, d: u32) -> bool {
    (1000..=9998).contains(&y) && (1..=12).contains(&m) && d >= 1 && d <= days_in_month(y, m)
}

fn iso(y: u32, m: u32, d: u32) -> String {
    format!("{y:04}-{m:02}-{d:02}")
}

/// First day of the month after (y, m), plus `months` extra months.
fn month_range(y: u32, m: u32, months: u32) -> Literal {
    let idx = m - 1 + months;
    Literal::DateRange {
        from: iso(y, m, 1),
        to_exclusive: iso(y + idx / 12, idx % 12 + 1, 1),
    }
}

/// A month name or abbreviation of either language (`januar`, `may`,
/// `dec`), lower case: a period VALUE word (plan 49 T9a review M1).
pub(crate) fn is_month_word(w: &str) -> bool {
    MONTHS.iter().chain(MONTH_ABBR).any(|(n, _)| *n == w)
}

fn month_at(text: &str, i: usize) -> Option<(usize, u32)> {
    let (ws, we) = word_at(text, i)?;
    let w = text[ws..we].to_lowercase();
    if let Some((_, m)) = MONTHS.iter().find(|(n, _)| *n == w) {
        return Some((we, *m));
    }
    let (_, m) = MONTH_ABBR.iter().find(|(n, _)| *n == w)?;
    let end = if text.as_bytes().get(we) == Some(&b'.') {
        we + 1
    } else {
        we
    };
    Some((end, *m))
}

/// A four-digit year at `i` (not part of a longer digit run).
fn year_at(text: &str, i: usize) -> Option<(usize, u32)> {
    let b = text.as_bytes();
    if digits_at(b, i) != 4 || (i > 0 && b[i - 1].is_ascii_digit()) {
        return None;
    }
    Some((i + 4, parse_u32(&text[i..i + 4])?))
}

/// A day or ordinal at `i`: digits (1-2) with optional `.`/`st`/`nd`/`rd`/`th`,
/// or a number word. Returns end and value.
fn ordinal_token(text: &str, i: usize, lang: Lang) -> Option<(usize, u32)> {
    let b = text.as_bytes();
    if i < text.len() && b[i].is_ascii_digit() {
        let n = digits_at(b, i);
        if n > 2 {
            return None;
        }
        let v = parse_u32(&text[i..i + n])?;
        let mut e = i + n;
        if b.get(e) == Some(&b'.') {
            e += 1;
        } else if let Some((e2, Suffix::Ordinal)) = attached_suffix(text, e) {
            e = e2;
        }
        return Some((e, v));
    }
    let (e, d) = number_words(lang).parse_at(text, i)?;
    let v = u32::try_from(d.units).ok()?;
    Some((e, v))
}

/// Try every date shape at `i`. `Ok(None)`: no date here. `Err`: the shape
/// is a date but its values are impossible.
fn date_at(text: &str, i: usize, lang: Lang) -> Result<Option<(usize, Literal)>, LiteralError> {
    let b = text.as_bytes();
    let c = b[i];
    if c.is_ascii_digit() {
        if i > 0
            && (b[i - 1].is_ascii_digit() || prev_char(text, i).is_some_and(char::is_alphabetic))
        {
            return Ok(None);
        }
        let n = digits_at(b, i);
        // ISO
        if n == 4
            && b.get(i + 4) == Some(&b'-')
            && digits_at(b, i + 5) == 2
            && b.get(i + 7) == Some(&b'-')
            && digits_at(b, i + 8) == 2
        {
            let end = i + 10;
            let (y, m, d) = (
                parse_u32(&text[i..i + 4]),
                parse_u32(&text[i + 5..i + 7]),
                parse_u32(&text[i + 8..i + 10]),
            );
            return match (y, m, d) {
                (Some(y), Some(m), Some(d)) if valid_ymd(y, m, d) => {
                    Ok(Some((end, Literal::Date(iso(y, m, d)))))
                }
                _ => Err(lit_err(i, end, "not a calendar date")),
            };
        }
        // Year first: `2025 Q2`, `2025-Q2`, `2024/H1`.
        if let Some((ye, y)) = year_at(text, i) {
            let mut p = ye;
            if matches!(b.get(p), Some(b'/' | b'-')) {
                p += 1;
            } else {
                p = skip_ws(text, p);
            }
            if p > ye {
                if let Some((unit, k)) = period_code(text, p) {
                    let end = p + 2;
                    if !glued_after(text, end) {
                        return Ok(Some((end, unit.range(y, k, i, end)?)));
                    }
                }
            }
        }
        // D.M.YYYY
        if (1..=2).contains(&n) && b.get(i + n) == Some(&b'.') {
            let m0 = i + n + 1;
            let nm = digits_at(b, m0);
            if (1..=2).contains(&nm) && b.get(m0 + nm) == Some(&b'.') {
                if let Some((end, y)) = year_at(text, m0 + nm + 1) {
                    let d = parse_u32(&text[i..i + n]);
                    let m = parse_u32(&text[m0..m0 + nm]);
                    return match (d, m) {
                        (Some(d), Some(m)) if valid_ymd(y, m, d) => {
                            Ok(Some((end, Literal::Date(iso(y, m, d)))))
                        }
                        _ => Err(lit_err(i, end, "not a calendar date")),
                    };
                }
            }
        }
    } else if !word_start(text, i) {
        return Ok(None);
    }

    // Q3 2026, Q3 of 2026, H1 2026 (a quarter or a half-year by its code).
    if let Some((unit, n)) = period_code(text, i) {
        let mut p = i + 2;
        if matches!(b.get(p), Some(b'/' | b'-')) {
            p += 1;
        }
        let p0 = p;
        p = skip_ws(text, p);
        if p > i + 2 {
            if p > p0 {
                p = skip_of(text, p);
            }
            if let Some((end, y)) = year_at(text, p) {
                return Ok(Some((end, unit.range(y, n, i, end)?)));
            }
        }
        return Ok(None);
    }

    // Month first: `July 2026`, `July 1, 2026`.
    if c.is_ascii_alphabetic() {
        if let Some((me, m)) = month_at(text, i) {
            let p = skip_ws(text, me);
            if p > me {
                if let Some((end, y)) = year_at(text, p) {
                    if valid_ymd(y, m, 1) {
                        return Ok(Some((end, month_range(y, m, 1))));
                    }
                    return Err(lit_err(i, end, "not a calendar date"));
                }
                let n = digits_at(b, p);
                if (1..=2).contains(&n) {
                    if let Some((de, d)) = ordinal_token(text, p, lang) {
                        let mut q = de;
                        if b.get(q) == Some(&b',') {
                            q += 1;
                        }
                        let q2 = skip_ws(text, q);
                        if q2 > de || q > de {
                            if let Some((end, y)) = year_at(text, q2) {
                                return if valid_ymd(y, m, d) {
                                    Ok(Some((end, Literal::Date(iso(y, m, d)))))
                                } else {
                                    Err(lit_err(i, end, "not a calendar date"))
                                };
                            }
                        }
                    }
                }
            }
            return Ok(None);
        }
    }

    // Day first (`1 July 2026`, `1. juli 2026`, `first of July 2026`) or
    // quarter by ordinal (`3. kvartal 2026`, `third quarter 2026`).
    let Some((de, d)) = ordinal_token(text, i, lang) else {
        return Ok(None);
    };
    let mut p = skip_ws(text, de);
    if p == de && b.get(de - 1) != Some(&b'.') {
        return Ok(None);
    }
    if let Some((ws, we)) = word_at(text, p) {
        let w = text[ws..we].to_lowercase();
        if w == "of" {
            p = skip_ws(text, we);
        } else if let Some(unit) = Period::word(&w) {
            // `third quarter 2026`, `første halvår af 2024`: an ordinal
            // only (`one quarter of 2025` is a fraction, not Q1).
            if !ordinal_form(text, i, de, lang) {
                return Ok(None);
            }
            let p2 = skip_ws(text, we);
            if p2 > we {
                if let Some((end, y)) = year_at(text, skip_of(text, p2)) {
                    return Ok(Some((end, unit.range(y, d, i, end)?)));
                }
            }
            return Ok(None);
        }
    }
    if let Some((me, m)) = month_at(text, p) {
        let p2 = skip_ws(text, me);
        let q = if text.as_bytes().get(me) == Some(&b',') {
            skip_ws(text, me + 1)
        } else {
            p2
        };
        if let Some((end, y)) = year_at(text, q) {
            if q > me {
                return if valid_ymd(y, m, d) {
                    Ok(Some((end, Literal::Date(iso(y, m, d)))))
                } else {
                    Err(lit_err(i, end, "not a calendar date"))
                };
            }
        }
    }
    Ok(None)
}

/// A part of a year named by its number: a quarter or a half-year.
#[derive(Clone, Copy)]
enum Period {
    Quarter,
    Half,
}

impl Period {
    /// The period word after an ordinal (`third quarter`, `første halvår`).
    fn word(w: &str) -> Option<Period> {
        match w {
            "quarter" | "kvartal" => Some(Period::Quarter),
            "half" | "halvår" | "halvdel" => Some(Period::Half),
            _ => None,
        }
    }

    /// The `n`th period of year `y`; a number past the last is an error.
    fn range(self, y: u32, n: u32, start: usize, end: usize) -> Result<Literal, LiteralError> {
        let (count, months, why) = match self {
            Period::Quarter => (4, 3, "not a quarter"),
            Period::Half => (2, 6, "not a half-year"),
        };
        if !(1..=count).contains(&n) || !(1000..=9998).contains(&y) {
            return Err(lit_err(start, end, why));
        }
        Ok(month_range(y, (n - 1) * months + 1, months))
    }
}

/// `Q1`..`Q4` or `H1`/`H2` at `i` (either case), not followed by another
/// digit.
fn period_code(text: &str, i: usize) -> Option<(Period, u32)> {
    let b = text.as_bytes();
    let unit = match b.get(i)? {
        b'Q' | b'q' => Period::Quarter,
        b'H' | b'h' => Period::Half,
        _ => return None,
    };
    let max = match unit {
        Period::Quarter => b'4',
        Period::Half => b'2',
    };
    let d = *b.get(i + 1)?;
    if !(b'1'..=max).contains(&d) || b.get(i + 2).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    Some((unit, u32::from(d - b'0')))
}

/// True when `text[i..de]` (an [`ordinal_token`]) is written as an ordinal:
/// digits with a `.` or `st`/`nd`/`rd`/`th`, or an ordinal number word.
fn ordinal_form(text: &str, i: usize, de: usize, lang: Lang) -> bool {
    let b = text.as_bytes();
    if b.get(i).is_some_and(u8::is_ascii_digit) {
        return de > i + digits_at(b, i);
    }
    text.get(i..de)
        .and_then(|t| {
            t.split(|c: char| !c.is_alphabetic())
                .rfind(|w| !w.is_empty())
        })
        .is_some_and(|w| matches!(number_words(lang).lex(&w.to_lowercase()), Some(Tok::Ord(_))))
}

/// Past an `of`/`af` and the spaces after it, when one is at `p`.
fn skip_of(text: &str, p: usize) -> usize {
    if let Some((ws, we)) = word_at(text, p) {
        if matches!(text[ws..we].to_lowercase().as_str(), "of" | "af") {
            let q = skip_ws(text, we);
            if q > we {
                return q;
            }
        }
    }
    p
}

fn range_from(lit: &Literal) -> Option<String> {
    match lit {
        Literal::Date(d) => Some(d.clone()),
        Literal::DateRange { from, .. } => Some(from.clone()),
        _ => None,
    }
}

/// Dates in the text. A date range (`Q3 2026`, `July 2026`) reports its first
/// day. Impossible dates are skipped here (`find_literals` refuses them).
pub fn find_dates(text: &str, lang: Lang) -> Vec<(usize, usize, String)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < text.len() {
        if !text.is_char_boundary(i) {
            i += 1;
            continue;
        }
        if let Ok(Some((end, lit))) = date_at(text, i, lang) {
            if let Some(d) = range_from(&lit) {
                out.push((i, end, d));
                i = end;
                continue;
            }
        }
        i += text
            .get(i..)
            .and_then(|t| t.chars().next())
            .map_or(1, char::len_utf8);
    }
    out
}

// ---------------------------------------------------------------- literals

fn int_literal(d: Decimal) -> Option<i64> {
    if d.scale != 0 {
        return None;
    }
    i64::try_from(d.units).ok()
}

/// The reason a number is refused under ruling P-27.
pub const AMBIGUOUS_NUMBER: &str = "ambiguous number; write 10 000 or pass --lang";

/// Plan 49 R49-5: how an ambiguous grouping (`10.000`, `10,000`) reads: by
/// the Danish convention (`.` groups thousands, `,` is the decimal mark) or
/// the English one. Set per dataset (`number_locale`) or per user; never
/// guessed from the detected language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NumberLocale {
    Da,
    En,
}

impl NumberLocale {
    /// `"da"` or `"en"` (the policy's spelling); anything else is `None`.
    pub fn parse(s: &str) -> Option<NumberLocale> {
        match s {
            "da" => Some(NumberLocale::Da),
            "en" => Some(NumberLocale::En),
            _ => None,
        }
    }

    /// The locale of a language given explicitly (`--lang`).
    pub fn of(lang: Lang) -> NumberLocale {
        match lang {
            Lang::Da => NumberLocale::Da,
            Lang::En => NumberLocale::En,
        }
    }

    /// The locale in which separator `sep` (`.` or `,`) groups thousands.
    pub fn grouping_with(sep: u8) -> NumberLocale {
        if sep == b'.' {
            NumberLocale::Da
        } else {
            NumberLocale::En
        }
    }
}

/// Per separator, how an ambiguous grouping reads: `Some(true)` groups
/// thousands, `Some(false)` is the decimal mark, `None` is not decided.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Readings {
    pub dot: Option<bool>,
    pub comma: Option<bool>,
}

impl Readings {
    /// Both separators decided by `locale`; `None` decides nothing.
    pub fn of(locale: Option<NumberLocale>) -> Readings {
        match locale {
            Some(NumberLocale::Da) => Readings {
                dot: Some(true),
                comma: Some(false),
            },
            Some(NumberLocale::En) => Readings {
                dot: Some(false),
                comma: Some(true),
            },
            None => Readings::default(),
        }
    }

    pub fn get(self, sep: u8) -> Option<bool> {
        if sep == b'.' {
            self.dot
        } else {
            self.comma
        }
    }

    pub fn set(&mut self, sep: u8, grouping: bool) {
        if sep == b'.' {
            self.dot = Some(grouping);
        } else {
            self.comma = Some(grouping);
        }
    }

    /// Every undecided separator set to `grouping`.
    pub fn or_all(self, grouping: bool) -> Readings {
        Readings {
            dot: self.dot.or(Some(grouping)),
            comma: self.comma.or(Some(grouping)),
        }
    }
}

/// An ambiguous grouping in a text (R49-5): the digit run's byte span and
/// its two readings, grouping (`10.000` = 10000) and decimal (= 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ambiguous {
    pub start: usize,
    pub end: usize,
    pub grouping: Decimal,
    pub decimal: Decimal,
}

/// The two readings of the ambiguous run at `i` (see
/// [`ambiguous_grouping`]): (separator, grouping, decimal).
fn ambiguous_values(text: &str, i: usize) -> Option<(u8, Decimal, Decimal)> {
    let b = text.as_bytes();
    let n = digits_at(b, i);
    let sep = *b.get(i + n)?;
    let first = text.get(i..i + n)?;
    let three = text.get(i + n + 1..i + n + 4)?;
    let g = Decimal::parse_plain(&format!("{first}{three}"))?;
    let d = Decimal::parse_plain(&format!("{first}.{three}"))?;
    Some((sep, g, d))
}

/// The canonical form of a value read from an ambiguous number (R49-5),
/// in `lang`: no trailing zeros; en `10,000.5`, da `10 000,5` (a space
/// groups, so the Danish form is never ambiguous again).
pub fn canonical_number(d: Decimal, lang: Lang) -> String {
    let mut d = d;
    while d.scale > 0 && d.units % 10 == 0 {
        d.units /= 10;
        d.scale -= 1;
    }
    let (group, point) = match lang {
        Lang::En => (',', '.'),
        Lang::Da => (' ', ','),
    };
    let plain = d.to_plain();
    let (neg, rest) = match plain.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, plain.as_str()),
    };
    let (int, frac) = match rest.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (rest, None),
    };
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    let n = int.len();
    for (k, c) in int.chars().enumerate() {
        if k > 0 && (n - k).is_multiple_of(3) {
            out.push(group);
        }
        out.push(c);
    }
    if let Some(f) = frac {
        out.push(point);
        out.push_str(f);
    }
    out
}

/// How [`literals`] treats an ambiguous grouping no [`Readings`] decide:
/// refuse it, or (for [`find_ambiguous`] and the parameterizer's
/// provisional pass) record it and read it as a grouping.
type Seen<'a> = Option<&'a mut Vec<Ambiguous>>;

/// Ruling P-27: `10,000` / `10.000` (1-3 digits, one `,` or `.`, exactly
/// three digits, nothing more) reads as ten thousand in one language and as
/// ten in the other. `end` is where [`scan_digits`] stopped.
fn ambiguous_grouping(text: &str, i: usize, end: usize) -> bool {
    let b = text.as_bytes();
    let n = digits_at(b, i);
    (1..=3).contains(&n)
        && matches!(b.get(i + n), Some(b'.' | b','))
        && digits_at(b, i + n + 1) == 3
        && i + n + 4 == end
}

/// End of a digit run glued into a word (ruling P-29: `address2`, `B2B`,
/// `abc12`, `15kg`): letters and digits, and a `.` or `,` between a
/// character of the run and a digit. Starts at `i`, a digit or a letter.
fn glued_end(text: &str, i: usize) -> usize {
    let b = text.as_bytes();
    let mut e = i;
    while let Some(c) = text.get(e..).and_then(|t| t.chars().next()) {
        if c.is_alphanumeric() {
            e += c.len_utf8();
        } else if e > i && (c == '.' || c == ',') && b.get(e + 1).is_some_and(u8::is_ascii_digit) {
            e += 1;
        } else {
            break;
        }
    }
    e
}

/// A letter right at `end` (no space): the number is glued to a word.
fn glued_after(text: &str, end: usize) -> bool {
    text.get(end..)
        .and_then(|t| t.chars().next())
        .is_some_and(char::is_alphabetic)
}

/// A number that starts with a digit (after an optional currency prefix).
fn digit_literal(
    text: &str,
    i: usize,
    lang: Lang,
    prefix_cur: Option<&'static str>,
    span_start: usize,
    readings: Readings,
    seen: &mut Seen<'_>,
) -> Result<(usize, Literal), LiteralError> {
    // R49-3: `½`, `1½`, `2¾` are amounts.
    let (end, mut value, grouped, digits_len) = if let Some((fe, fv)) = fraction_at(text, i) {
        (fe, fv, false, 0)
    } else {
        let (end, mut value, mut grouped) =
            scan_digits(text, i, lang).map_err(|(s, e)| lit_err(s, e, "bad digit grouping"))?;
        // R49-5: an ambiguous grouping reads by `readings` only (an
        // explicit language, a locale or the user's answer); never by the
        // detected language.
        if ambiguous_grouping(text, i, end) {
            let (sep, g, d) = ambiguous_values(text, i)
                .ok_or_else(|| lit_err(span_start, end, AMBIGUOUS_NUMBER))?;
            let as_grouping = match (readings.get(sep), seen.as_deref_mut()) {
                (Some(x), _) => x,
                (None, Some(v)) => {
                    v.push(Ambiguous {
                        start: i,
                        end,
                        grouping: g,
                        decimal: d,
                    });
                    true
                }
                (None, None) => return Err(lit_err(span_start, end, AMBIGUOUS_NUMBER)),
            };
            (value, grouped) = if as_grouping { (g, true) } else { (d, false) };
        }
        match fraction_at(text, end) {
            Some((fe, fv)) => {
                let v = (end - i == digits_at(text.as_bytes(), i))
                    .then(|| add_fraction(value, fv))
                    .flatten()
                    .ok_or_else(|| lit_err(span_start, fe, NON_ASCII_DIGIT))?;
                (fe, v, false, 0)
            }
            None => (end, value, grouped, end - i),
        }
    };
    let mut end = end;
    let mut currency: Option<&'static str> = prefix_cur;
    let mut scaled = false;
    let mut ordinal = false;
    match attached_suffix(text, end) {
        Some((e, Suffix::Pow(p))) => {
            value =
                mul_pow10(value, p).ok_or_else(|| lit_err(span_start, e, "number too large"))?;
            end = e;
            scaled = true;
        }
        Some((e, Suffix::Ordinal)) => {
            end = e;
            ordinal = true;
        }
        None => {
            // `1,5 thousand`, `2 mio. kr.`: the scale word is part of it.
            if let Some((e, p)) = scale_word_after(text, end, lang) {
                value = mul_pow10(value, p)
                    .ok_or_else(|| lit_err(span_start, e, "number too large"))?;
                end = e;
                scaled = true;
            }
        }
    }
    if !ordinal {
        if prefix_cur.is_none() && !scaled {
            if let Some(e) = percent_suffix(text, end) {
                return Ok((e, Literal::Percent(value)));
            }
        }
        if prefix_cur.is_none() {
            if let Some((e, cur)) = currency_suffix(text, end) {
                end = e;
                currency = Some(cur);
            }
        }
    }
    let plain_int = !grouped && !scaled && currency.is_none() && value.scale == 0;
    if plain_int {
        // a bare four-digit year is a year range
        if !ordinal
            && digits_len == 4
            && (1900..=2100).contains(&value.units)
            && !text
                .get(..span_start)
                .unwrap_or("")
                .chars()
                .next_back()
                .is_some_and(|c| c == '-' || c == '.')
        {
            if let Ok(y) = u32::try_from(value.units) {
                return Ok((end, month_range(y, 1, 12)));
            }
        }
        let n =
            int_literal(value).ok_or_else(|| lit_err(span_start, end, "integer out of range"))?;
        return Ok((end, Literal::Integer(n)));
    }
    Ok((
        end,
        Literal::Amount {
            value,
            currency: currency.map(str::to_string),
        },
    ))
}

/// Number words as a literal, with an optional currency after
/// (`fem hundrede kroner`).
fn word_literal(text: &str, i: usize, lang: Lang) -> Option<(usize, Literal)> {
    let nw = number_words(lang);
    // A bare scale word (`millioner`, `thousand`, `dozen`) is no number by
    // itself (`flere millioner`, `a few thousand`): it stays text, and the
    // parameterizer refuses it beside a number. `a million` still reads.
    let (ws, we) = word_at(text, i)?;
    if matches!(
        nw.lex(&text[ws..we].to_lowercase()),
        Some(Tok::Hundred | Tok::Scale(_) | Tok::Dozen)
    ) {
        return None;
    }
    let (end, value) = nw.parse_at(text, i)?;
    if let Some(e) = percent_suffix(text, end) {
        return Some((e, Literal::Percent(value)));
    }
    if let Some((e, cur)) = currency_suffix(text, end) {
        return Some((
            e,
            Literal::Amount {
                value,
                currency: Some(cur.to_string()),
            },
        ));
    }
    let big = value.units >= 1000;
    if big || int_literal(value).is_none() {
        return Some((
            end,
            Literal::Amount {
                value,
                currency: None,
            },
        ));
    }
    Some((end, Literal::Integer(int_literal(value)?)))
}

/// R44-2: every literal in the question, in order of appearance, each with
/// its byte span. A literal that does not parse refuses the question.
///
/// `lang` was given explicitly (`--lang`): `10,000` and `10.000` read by its
/// decimal mark ([`find_literals_with`] and the locale of `lang`). Use
/// [`find_literals_detected`] when `lang` came from [`detect_lang`].
///
/// Ruling P-29: a digit run glued to a word (`address2`, `B2B`, `abc12`:
/// a letter right before it, or a letter right after it other than the
/// `k`/`m` multipliers, the ordinals `st`/`nd`/`rd`/`th` and a currency
/// word) is not a literal; it stays text (the firewall's allow-list word
/// exemption applies to it, and any other glued digit is a `number` hit).
pub fn find_literals(text: &str, lang: Lang) -> Result<Vec<LiteralSpan>, LiteralError> {
    find_literals_with(text, lang, Some(NumberLocale::of(lang)))
}

/// [`find_literals`] for a language [`detect_lang`] chose (ruling P-27): a
/// number with a single `,` or `.` followed by exactly three digits and a
/// first group of 1-3 digits (`10,000`, `1.500`) is ambiguous and refused
/// ([`AMBIGUOUS_NUMBER`]), never read as a guess.
pub fn find_literals_detected(text: &str, lang: Lang) -> Result<Vec<LiteralSpan>, LiteralError> {
    find_literals_with(text, lang, None)
}

/// Plan 49 R49-5: [`find_literals`] with the number locale that reads an
/// ambiguous grouping (`10.000`: one `.` or `,`, exactly three digits after
/// it, 1-3 before). `None`: such a number refuses with
/// [`AMBIGUOUS_NUMBER`] (the caller asks the user). An unambiguous form
/// (`10.000,50`, `12,345.67`, `10 000`) reads the same in every locale. The
/// caller maps an explicit language to its locale.
pub fn find_literals_with(
    text: &str,
    lang: Lang,
    locale: Option<NumberLocale>,
) -> Result<Vec<LiteralSpan>, LiteralError> {
    literals(text, lang, Readings::of(locale), &mut None)
}

/// [`find_literals`] with a reading per separator. With `seen`, an
/// undecided ambiguous grouping is recorded there and read as a grouping
/// (the parameterizer's provisional pass); without, it refuses.
pub fn find_literals_read(
    text: &str,
    lang: Lang,
    readings: Readings,
    seen: Option<&mut Vec<Ambiguous>>,
) -> Result<Vec<LiteralSpan>, LiteralError> {
    let mut seen = seen;
    literals(text, lang, readings, &mut seen)
}

/// Plan 49 R49-5: the ambiguous groupings of `text` that a literal holds,
/// in order, each with both readings. Read in the detected language; a
/// text that does not parse lists those found before the bad literal.
pub fn find_ambiguous(text: &str) -> Vec<Ambiguous> {
    let mut v = Vec::new();
    let _ = literals(
        text,
        detect_lang(text),
        Readings::default(),
        &mut Some(&mut v),
    );
    v
}

fn literals(
    text: &str,
    lang: Lang,
    readings: Readings,
    seen: &mut Seen<'_>,
) -> Result<Vec<LiteralSpan>, LiteralError> {
    // Fail closed: a digit this parser cannot read is never passed through
    // (R49-3: a `²`/`³` inside a unit token and a lone or glued vulgar
    // fraction are read).
    let units = unit_spans(text);
    if let Some(&(st, en)) = non_ascii_numeric_runs(text)
        .iter()
        .find(|&&(s, e)| !inside_any(&units, s, e) && !fraction_ok(text, s, e))
    {
        return Err(lit_err(st, en, NON_ASCII_DIGIT));
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < text.len() {
        let Some(c) = text.get(i..).and_then(|t| t.chars().next()) else {
            break;
        };
        let w = c.len_utf8();
        let starts_word = c.is_alphabetic() && word_start(text, i);
        if c.is_alphabetic() && !starts_word {
            i += w;
            continue;
        }
        // R49-3: a unit token (`m2`, `km²`) is a unit, not a number.
        if let Some(e) = starts_word.then(|| unit_at(text, i)).flatten() {
            i = e;
            continue;
        }
        // P-29: a digit glued to the letter before it stays text.
        if c.is_ascii_digit() && prev_char(text, i).is_some_and(char::is_alphabetic) {
            i = glued_end(text, i);
            continue;
        }
        if c.is_ascii_digit() || starts_word {
            if let Some((end, lit)) = date_at(text, i, lang)? {
                out.push(LiteralSpan { start: i, end, lit });
                i = end;
                continue;
            }
        }
        if let Some((p, cur)) = (c == '$' || c == '€' || c == '£' || starts_word)
            .then(|| currency_prefix(text, i))
            .flatten()
        {
            let mark = seen.as_ref().map_or(0, |v| v.len());
            let (end, lit) = digit_literal(text, p, lang, Some(cur), i, readings, seen)?;
            if glued_after(text, end) {
                if let Some(v) = seen.as_deref_mut() {
                    v.truncate(mark);
                }
                // P-29: the currency stays text with the glued run.
                i = glued_end(text, p);
                continue;
            }
            out.push(LiteralSpan { start: i, end, lit });
            i = end;
            continue;
        }
        if c.is_ascii_digit() || vulgar(c).is_some() {
            let mark = seen.as_ref().map_or(0, |v| v.len());
            let (end, lit) = digit_literal(text, i, lang, None, i, readings, seen)?;
            if glued_after(text, end) {
                if let Some(v) = seen.as_deref_mut() {
                    v.truncate(mark);
                }
                // P-29: `12abc` stays text.
                i = glued_end(text, i);
                continue;
            }
            out.push(LiteralSpan { start: i, end, lit });
            i = end;
            continue;
        }
        if starts_word {
            if let Some((end, lit)) = word_literal(text, i, lang) {
                out.push(LiteralSpan { start: i, end, lit });
                i = end;
                continue;
            }
            // skip the whole word
            i = word_at(text, i).map_or(i + w, |(_, e)| e);
            continue;
        }
        i += w;
    }
    Ok(out)
}

// ----------------------------------------------------------------- numbers

/// Every number in the text: digits (with grouping), words, percents (the
/// span includes `%`), `15k`-style shorthand and English ordinals (`3rd`).
/// A digit run that has no valid reading is reported group by group, so a
/// scan never misses a digit.
pub fn find_numbers(text: &str, lang: Lang) -> Vec<(usize, usize, Decimal)> {
    let mut out = Vec::new();
    let b = text.as_bytes();
    let mut i = 0;
    while i < text.len() {
        let Some(c) = text.get(i..).and_then(|t| t.chars().next()) else {
            break;
        };
        let w = c.len_utf8();
        if c.is_ascii_digit() {
            match scan_digits(text, i, lang) {
                Ok((mut end, mut value, _)) => {
                    // `1½`: one number.
                    if let Some((fe, fv)) = fraction_at(text, end) {
                        if end - i == digits_at(b, i) {
                            if let Some(v) = add_fraction(value, fv) {
                                value = v;
                                end = fe;
                            }
                        }
                    }
                    match attached_suffix(text, end) {
                        Some((e, Suffix::Pow(p))) => match mul_pow10(value, p) {
                            Some(v) => {
                                value = v;
                                end = e;
                            }
                            None => end = e,
                        },
                        Some((e, Suffix::Ordinal)) => end = e,
                        None => {
                            if b.get(end) == Some(&b'%') {
                                end += 1;
                            } else if let Some(e) = percent_suffix(text, end) {
                                end = e;
                            }
                        }
                    }
                    out.push((i, end, value));
                    i = end;
                }
                Err((s, e)) => {
                    let mut p = s;
                    while p < e {
                        let n = digits_at(b, p);
                        if n == 0 {
                            p += 1;
                            continue;
                        }
                        out.push((p, p + n, saturating_digit_value(&text[p..p + n])));
                        p += n;
                    }
                    i = e;
                }
            }
            continue;
        }
        if c.is_numeric() {
            // non-ASCII numeric run (ASCII digits were handled above)
            let e = non_ascii_run_end(text, i);
            if let Some(v) = folded_value(&text[i..e]).or_else(|| {
                fraction_at(text, i)
                    .filter(|&(fe, _)| fe == e)
                    .map(|(_, v)| v)
            }) {
                out.push((i, e, v));
            }
            i = e;
            continue;
        }
        if c.is_alphabetic() {
            let (_, we) = word_at(text, i).unwrap_or((i, i + w));
            if let Some(e) = unit_at(text, i) {
                i = e;
                continue;
            }
            if word_start(text, i) {
                if let Some((end, v)) = number_words(lang).parse_at(text, i) {
                    out.push((i, end, v));
                    i = end;
                    continue;
                }
            }
            i = we;
            continue;
        }
        i += w;
    }
    out
}

/// End of the run of non-ASCII numeric chars starting at `i`.
fn non_ascii_run_end(text: &str, i: usize) -> usize {
    let n: usize = text
        .get(i..)
        .unwrap_or("")
        .chars()
        .take_while(|c| c.is_numeric() && !c.is_ascii_digit())
        .map(char::len_utf8)
        .sum();
    i + n
}

/// Every run of non-ASCII numeric characters (`²`, `５`, `١٢٣`, `½`).
fn non_ascii_numeric_runs(text: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(c) = text.get(i..).and_then(|t| t.chars().next()) {
        if c.is_numeric() && !c.is_ascii_digit() {
            let e = non_ascii_run_end(text, i);
            out.push((i, e));
            i = e;
        } else {
            i += c.len_utf8();
        }
    }
    out
}

/// The value of a run when its NFKC fold is a plain ASCII number.
fn folded_value(run: &str) -> Option<Decimal> {
    let f: String = run.nfkc().collect();
    if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(saturating_digit_value(&f))
}

/// Non-ASCII numeric runs that do not fold to a plain number (Arabic-Indic
/// digits, vulgar fractions): the caller must treat each as unreadable.
pub fn find_unreadable_numerics(text: &str) -> Vec<(usize, usize)> {
    non_ascii_numeric_runs(text)
        .into_iter()
        .filter(|&(s, e)| folded_value(&text[s..e]).is_none())
        .collect()
}

// ------------------------------------------------- plan 49 R49-3: units ----

/// The reason a numeric character the parser cannot read refuses.
pub const NON_ASCII_DIGIT: &str = "non-ASCII digit";

/// R49-3: the closed list of unit tokens. A whole token of this list (any
/// case) is a unit, not a number, for [`find_literals`], [`find_numbers`]
/// and the firewall's number scan.
pub const UNIT_TOKENS: &[&str] = &[
    "m2", "m3", "km2", "cm2", "cm3", "dm3", "m²", "m³", "km²", "cm²", "cm³", "dm³",
];

/// True when `word` is a unit token of [`UNIT_TOKENS`], in any case.
pub fn is_unit_token(word: &str) -> bool {
    UNIT_TOKENS.contains(&word.to_lowercase().as_str())
}

/// End of the run of letters and digits (including `²`) starting at `i`.
fn alnum_end(text: &str, i: usize) -> usize {
    let n: usize = text
        .get(i..)
        .unwrap_or("")
        .chars()
        .take_while(|c| c.is_alphanumeric())
        .map(char::len_utf8)
        .sum();
    i + n
}

/// The end of a whole unit token starting at `i`: no letter or digit right
/// before or after it (`10m2` and `m2x` are no unit).
fn unit_at(text: &str, i: usize) -> Option<usize> {
    if !text.is_char_boundary(i) || prev_char(text, i).is_some_and(char::is_alphanumeric) {
        return None;
    }
    let e = alnum_end(text, i);
    (e > i && is_unit_token(text.get(i..e)?)).then_some(e)
}

/// Every whole unit token in the text, as byte spans.
pub fn unit_spans(text: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(c) = text.get(i..).and_then(|t| t.chars().next()) {
        if c.is_alphanumeric() {
            let e = alnum_end(text, i);
            if unit_at(text, i) == Some(e) {
                out.push((i, e));
            }
            i = e;
        } else {
            i += c.len_utf8();
        }
    }
    out
}

/// `²` → `2` and `³` → `3` inside unit tokens only; everything else as is.
pub fn fold_units(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (a, b) in unit_spans(text) {
        out.push_str(&text[at..a]);
        out.extend(text[a..b].chars().map(|c| match c {
            '²' => '2',
            '³' => '3',
            c => c,
        }));
        at = b;
    }
    out.push_str(&text[at..]);
    out
}

fn inside_any(spans: &[(usize, usize)], s: usize, e: usize) -> bool {
    spans.iter().any(|&(a, b)| a <= s && e <= b)
}

// --------------------------------------------- plan 49 R49-3: fractions ----

/// The value of a vulgar fraction `½`, `¼` or `¾`.
fn vulgar(c: char) -> Option<Decimal> {
    let (units, scale) = match c {
        '½' => (5, 1),
        '¼' => (25, 2),
        '¾' => (75, 2),
        _ => return None,
    };
    Some(Decimal { units, scale })
}

/// A vulgar fraction at `i`: its end and value.
fn fraction_at(text: &str, i: usize) -> Option<(usize, Decimal)> {
    let c = text.get(i..)?.chars().next()?;
    Some((i + c.len_utf8(), vulgar(c)?))
}

/// `int + f` for an integer `int`, exact.
fn add_fraction(int: Decimal, f: Decimal) -> Option<Decimal> {
    if int.scale != 0 {
        return None;
    }
    let units = int
        .units
        .checked_mul(10i128.checked_pow(u32::from(f.scale))?)?
        .checked_add(f.units)?;
    Some(Decimal {
        units,
        scale: f.scale,
    })
}

/// The non-ASCII numeric run `s..e` is one vulgar fraction, alone or glued
/// to a plain digit run (`1½`), with no letter, digit or decimal mark around
/// the whole (`x½`, `½2`, `1,5½` refuse).
fn fraction_ok(text: &str, s: usize, e: usize) -> bool {
    if fraction_at(text, s).map(|x| x.0) != Some(e) {
        return false;
    }
    let b = text.as_bytes();
    let mut p = s;
    while p > 0 && b[p - 1].is_ascii_digit() {
        p -= 1;
    }
    let before_ok = prev_char(text, p).is_none_or(|c| !c.is_alphanumeric())
        && !(p < s && matches!(prev_char(text, p), Some('.' | ',')));
    let after_ok = text
        .get(e..)
        .and_then(|t| t.chars().next())
        .is_none_or(|c| !c.is_alphanumeric());
    before_ok && after_ok
}

// ---------------------------------------------- plan 49 R49-3: ordinals ----

/// Ordinal number words, English and Danish (first..twelfth, twentieth,
/// hundredth, første..tolvte: those the number lexers know). Review round 3: always a number unless a period or
/// date literal holds it.
#[rustfmt::skip]
pub const ORDINAL_WORDS: &[&str] = &[
    "first", "second", "third", "fourth", "fifth", "sixth", "seventh", "eighth", "ninth",
    "tenth", "eleventh", "twelfth", "twentieth", "hundredth", "første", "anden", "andet",
    "tredje", "fjerde", "femte", "sjette", "syvende", "ottende", "niende", "tiende", "ellevte",
    "tolvte",
];

/// Review round 3: a Unicode format character (general category Cf: soft
/// hyphen, zero-width space and joiners, word joiner, BOM, bidi controls,
/// tags, ...). Such a character can hide a word from every lexical check.
pub fn is_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{600}'..='\u{605}'
            | '\u{61c}'
            | '\u{6dd}'
            | '\u{70f}'
            | '\u{890}'..='\u{891}'
            | '\u{8e2}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}

/// Review round 4: a Default_Ignorable_Code_Point (or the braille blank,
/// which renders as nothing too). Each can split a word invisibly.
fn is_ignorable(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// The app/daemon signable charset (owner decision 5, 2026-12-02): the
/// exact ranges of `shown` in `crates/touch/src/showable.rs` (branch
/// `daemon-app-approvals`, saiife PR #53): Basic Latin printable, the
/// Latin-1 letters U+00C0..U+00FF except `×` (U+D7) and `÷` (U+F7), and
/// Latin Extended-A U+0100..U+017F. Duplicated here until #53 merges;
/// keep the two in step (`signable_ranges_match_showable` pins them).
pub const SIGNABLE_RANGES: &[(char, char)] = &[
    ('\u{21}', '\u{7E}'),
    ('\u{C0}', '\u{D6}'),
    ('\u{D8}', '\u{F6}'),
    ('\u{F8}', '\u{17F}'),
];

/// Letters inside [`SIGNABLE_RANGES`] that still never leave: plain
/// look-alikes of an ASCII letter that NFKC keeps (`ı` U+0131 in `fırst`,
/// `ĸ` U+0138 in `ĸvartal`). They would hide a number or period word from
/// every lexical check. (`ſ`, `Ĳ`, `ŉ`, `Ŀ` are refused by the NFKC rule
/// of [`char_form_ok`].)
const LOOK_ALIKES: &[char] = &['\u{131}', '\u{138}'];

/// In the signable charset ([`SIGNABLE_RANGES`]).
pub fn signable_char(c: char) -> bool {
    SIGNABLE_RANGES.iter().any(|&(a, b)| (a..=b).contains(&c))
}

/// The letters outgoing free text may hold (owner ruling O-1, widened by
/// owner decision 5 on 2026-12-02): the letters of the app/daemon signable
/// charset ([`SIGNABLE_RANGES`]: `a`-`z`, `A`-`Z`, the Latin-1 letters
/// without `×` `÷`, Latin Extended-A, so `Œ` `œ` `Ÿ` `Ł` `ł` `İ` leave)
/// less the [`LOOK_ALIKES`]. Nothing else: not `ª` `µ` `º`, no Latin
/// Extended-B (`ǀ` `Ƽ` `Ʒ` `Ȣ`), no Latin Extended Additional (`ẞ`), no
/// Greek or Cyrillic.
fn is_latin_letter(c: char) -> bool {
    c.is_alphabetic() && signable_char(c) && !LOOK_ALIKES.contains(&c)
}

/// Review round 4: one character of outgoing free text is in form: not a
/// format, control (whitespace aside), default-ignorable or combining
/// character, a letter only from the set of [`is_latin_letter`] (the
/// letters of the signable charset less the look-alikes), and NFKC on its
/// own.
pub fn char_form_ok(c: char) -> bool {
    !is_format_char(c)
        && !(c.is_control() && !c.is_whitespace())
        && !is_ignorable(c)
        && !unicode_normalization::char::is_combining_mark(c)
        && (!c.is_alphabetic() || is_latin_letter(c))
        && unicode_normalization::UnicodeNormalization::nfkc(std::iter::once(c))
            .eq(std::iter::once(c))
}

/// Words the question parser and the firewall read by spelling, besides
/// the number words: relative periods, row-count and order words.
#[rustfmt::skip]
const KEYWORDS: &[&str] = &[
    "this", "dette", "denne", "indeværende", "last", "sidste", "forrige", "next", "næste",
    "previous", "first", "top", "bottom", "by", "efter", "percent", "procent", "kr", "kroner",
];

/// A letter folded to ASCII for the disguise check: marks dropped (NFKD),
/// lower case, the stroke and ligature letters spelled out. With `da`
/// false, `æ` `ø` `å` fold too.
fn fold_word(w: &str, da: bool) -> String {
    use unicode_normalization::UnicodeNormalization as _;
    let mut out = String::new();
    for c in w.chars().flat_map(char::to_lowercase) {
        if da && matches!(c, 'æ' | 'ø' | 'å') {
            out.push(c);
            continue;
        }
        let s = match c {
            'ł' | 'ŀ' => "l",
            'đ' | 'ð' => "d",
            'ħ' => "h",
            'ŧ' => "t",
            'ŋ' => "n",
            'ı' => "i",
            'ĸ' => "k",
            'œ' => "oe",
            'ĳ' => "ij",
            'ſ' => "s",
            'ø' => "o",
            'æ' => "ae",
            'ß' => "ss",
            'þ' => "th",
            _ => {
                out.extend(
                    std::iter::once(c)
                        .nfkd()
                        .filter(|d| !unicode_normalization::char::is_combining_mark(*d)),
                );
                continue;
            }
        };
        out.push_str(s);
    }
    out
}

/// A word the parsers read by spelling: a number or ordinal word (English
/// or Danish), a period, scale, unit or keyword.
fn lexical_word(w: &str) -> bool {
    use crate::question::{
        ORDINAL_UNITS, PERIOD_CODES, RANGE_JOINS, ROW_COUNT_AFTER_DA, ROW_COUNT_AFTER_EN,
        ROW_COUNT_TIME, SCALE_WORDS, SPLIT_WORDS,
    };
    number_words(Lang::En).is_number_word(w)
        || number_words(Lang::Da).is_number_word(w)
        || [
            KEYWORDS,
            ORDINAL_WORDS,
            ORDINAL_UNITS,
            PERIOD_CODES,
            RANGE_JOINS,
            ROW_COUNT_AFTER_DA,
            ROW_COUNT_AFTER_EN,
            ROW_COUNT_TIME,
            SCALE_WORDS,
            SPLIT_WORDS,
            UNIT_TOKENS,
        ]
        .iter()
        .any(|l| l.contains(&w))
}

/// Review of owner decision 5 (I1): the words of `s` (runs of letters)
/// that are no lexical word as written but whose non-ASCII letters fold
/// to one (`ŧwo`, `fíve`, `łast`, `FİVE`, `ħundred`): each would read to
/// the planner as the word it hides from every lexical check. Byte spans.
pub fn disguised_words(s: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, c) in s.char_indices().chain(std::iter::once((s.len(), ' '))) {
        match (c.is_alphabetic(), start) {
            (true, None) => start = Some(i),
            (false, Some(a)) => {
                start = None;
                let w = &s[a..i];
                if w.is_ascii() {
                    continue;
                }
                let lw = w.to_lowercase();
                if lexical_word(&lw) {
                    continue;
                }
                if [fold_word(w, true), fold_word(w, false)]
                    .iter()
                    .any(|f| *f != lw && lexical_word(f))
                {
                    out.push((a, i));
                }
            }
            _ => {}
        }
    }
    out
}

/// Review round 4: THE text-form rule, shared by the outgoing firewall
/// (`text_form` hits) and the parameterizer (which refuses a draft locally
/// rather than send one the firewall blocks). `None` when the text is in
/// form; otherwise the byte span of the first character out of form, or
/// the whole text when only the text as a whole is not NFKC.
pub fn text_form_bad(s: &str) -> Option<(usize, usize)> {
    if let Some((i, c)) = s.char_indices().find(|&(_, c)| !char_form_ok(c)) {
        return Some((i, i + c.len_utf8()));
    }
    if let Some(&w) = disguised_words(s).first() {
        return Some(w);
    }
    (!unicode_normalization::is_nfkc(s)).then_some((0, s.len()))
}

// ------------------------------------------------ plan 49 R49-3: periods ----

/// A quarter or a half-year by its number (which may be out of range in a
/// period [`find_open_periods`] found: `Q5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeriodKind {
    Quarter(u8),
    Half(u8),
}

impl PeriodKind {
    fn period(self) -> (Period, u32) {
        match self {
            PeriodKind::Quarter(n) => (Period::Quarter, u32::from(n)),
            PeriodKind::Half(n) => (Period::Half, u32::from(n)),
        }
    }

    /// True for `Quarter(1..=4)` and `Half(1..=2)`.
    pub fn is_valid(self) -> bool {
        match self {
            PeriodKind::Quarter(n) => (1..=4).contains(&n),
            PeriodKind::Half(n) => (1..=2).contains(&n),
        }
    }

    /// `Q3`, `H2`.
    pub fn code(self) -> String {
        match self {
            PeriodKind::Quarter(n) => format!("Q{n}"),
            PeriodKind::Half(n) => format!("H{n}"),
        }
    }

    /// The fixed reason a bad number or year refuses: `not a quarter`,
    /// `not a half-year`.
    pub fn why(self) -> &'static str {
        match self {
            PeriodKind::Quarter(_) => "not a quarter",
            PeriodKind::Half(_) => "not a half-year",
        }
    }

    /// The period in `year` as a `DateRange`; `None` for a bad number or a
    /// year outside 1000..=9998.
    pub fn range(self, year: u32) -> Option<Literal> {
        let (unit, n) = self.period();
        unit.range(year, n, 0, 0).ok()
    }
}

/// A year-less period in a question: its byte span and kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenPeriod {
    pub start: usize,
    pub end: usize,
    pub kind: PeriodKind,
}

/// The period word at `i` (`quarter`, `kvartal`, `half`, `halvår`,
/// `halvdel`): its end and unit.
fn period_word_at(text: &str, i: usize) -> Option<(usize, Period)> {
    let (ws, we) = word_at(text, i)?;
    let p = Period::word(&text[ws..we].to_lowercase())?;
    (!glued_after(text, we) && !text[we..].starts_with(|c: char| c.is_ascii_digit()))
        .then_some((we, p))
}

/// A year after a period ending at `end`: `/2026`, `-2026`, ` 2026`,
/// ` of 2026`, ` af 2026`.
fn year_follows(text: &str, end: usize) -> bool {
    let mut p = end;
    if matches!(text.as_bytes().get(p), Some(b'/' | b'-')) {
        p += 1;
    }
    let q = skip_ws(text, p);
    year_at(text, q).is_some() || (q > p && year_at(text, skip_of(text, q)).is_some())
}

/// A period-shaped form with no year at `i`: `Q3`, `H1`, `3. kvartal`,
/// `3rd quarter`, `første kvartal`, `second half`. The number may be out of
/// range (`Q5`).
fn open_period_at(text: &str, i: usize) -> Option<(usize, PeriodKind)> {
    if !text.is_char_boundary(i) || prev_char(text, i).is_some_and(char::is_alphanumeric) {
        return None;
    }
    let b = text.as_bytes();
    let kind = |p: Period, n: u32| {
        let n = u8::try_from(n).ok()?;
        Some(match p {
            Period::Quarter => PeriodKind::Quarter(n),
            Period::Half => PeriodKind::Half(n),
        })
    };
    // `Q3`, `h2`: one letter and one digit, a whole token.
    if let (Some(l), Some(d)) = (b.get(i), b.get(i + 1)) {
        let unit = match l {
            b'Q' | b'q' => Some(Period::Quarter),
            b'H' | b'h' => Some(Period::Half),
            _ => None,
        };
        if let Some(unit) = unit {
            if d.is_ascii_digit() && alnum_end(text, i) == i + 2 {
                return Some((i + 2, kind(unit, u32::from(d - b'0'))?));
            }
            return None;
        }
    }
    // `3. kvartal`, `3rd quarter`.
    if b.get(i).is_some_and(u8::is_ascii_digit) {
        let n = digits_at(b, i);
        if n > 2 || matches!(prev_char(text, i), Some('.' | ',')) {
            return None;
        }
        let v = parse_u32(&text[i..i + n])?;
        let e = if b.get(i + n) == Some(&b'.') {
            i + n + 1
        } else {
            match attached_suffix(text, i + n) {
                Some((e, Suffix::Ordinal)) => e,
                _ => return None,
            }
        };
        let p = skip_ws(text, e);
        if p == e {
            return None;
        }
        let (pe, unit) = period_word_at(text, p)?;
        return Some((pe, kind(unit, v)?));
    }
    // `første kvartal`, `second half`.
    let (ws, we) = word_at(text, i)?;
    let w = text[ws..we].to_lowercase();
    if !ORDINAL_WORDS.contains(&w.as_str()) {
        return None;
    }
    let v = match number_words(Lang::En)
        .lex(&w)
        .or_else(|| number_words(Lang::Da).lex(&w))
    {
        Some(Tok::Ord(v)) => u32::try_from(v).ok()?,
        _ => return None,
    };
    let p = skip_ws(text, we);
    if p == we {
        return None;
    }
    let (pe, unit) = period_word_at(text, p)?;
    Some((pe, kind(unit, v)?))
}

/// R49-3 (owner decision D3): the year-less periods in the text, in order,
/// outside every dated literal: `Q1`–`Q4`, `H1`/`H2`, `1.`–`4. kvartal`,
/// `første`…`fjerde kvartal`, `first`…`fourth quarter`, `første`/`andet
/// halvår`, `first`/`second half`. Ordinal words of both languages are
/// read. A form whose number is out of range (`Q5`, `5. kvartal`) is
/// reported too, with or without a year after it, so the caller refuses
/// it. Relative periods (`last quarter`) are not here: see
/// [`relative_period`].
pub fn find_open_periods(text: &str, lang: Lang) -> Vec<OpenPeriod> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < text.len() {
        if !text.is_char_boundary(i) {
            i += 1;
            continue;
        }
        let c = text[i..].chars().next().unwrap_or('\0');
        if c.is_ascii_digit() || (c.is_alphabetic() && word_start(text, i)) {
            if let Ok(Some((end, _))) = date_at(text, i, lang) {
                i = end;
                continue;
            }
            if let Some((end, kind)) = open_period_at(text, i) {
                if !kind.is_valid() || !year_follows(text, end) {
                    out.push(OpenPeriod {
                        start: i,
                        end,
                        kind,
                    });
                }
                i = end;
                continue;
            }
        }
        i += c.len_utf8().max(1);
        if c.is_alphanumeric() {
            i = alnum_end(text, i);
        }
    }
    out
}

/// A number word of either language at `q`, except Danish `to` (English
/// `to`: `this quarter to date`).
fn number_after(text: &str, q: usize) -> bool {
    let Some((ws, we)) = word_at(text, q) else {
        return false;
    };
    !text[ws..we].eq_ignore_ascii_case("to")
        && (number_words(Lang::En).parse_at(text, q).is_some()
            || number_words(Lang::Da).parse_at(text, q).is_some())
}

/// A valid ISO date `YYYY-MM-DD`.
pub fn parse_iso_date(s: &str) -> Option<(u32, u32, u32)> {
    let b = s.as_bytes();
    if s.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let digits = |r: std::ops::Range<usize>| -> Option<u32> {
        let t = s.get(r)?;
        t.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| parse_u32(t))?
    };
    let (y, m, d) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    valid_ymd(y, m, d).then_some((y, m, d))
}

/// The latest year in which `kind` has fully ended on `today` (ISO): on
/// 2026-11-18, `Q3` is 2026 and `Q4` 2025; on 2026-10-01, `Q3` is 2026.
/// A `today` that is not a date gives 0.
pub fn default_year(kind: PeriodKind, today: &str) -> u32 {
    let Some((y, _, _)) = parse_iso_date(today) else {
        return 0;
    };
    match kind.range(y) {
        Some(Literal::DateRange { to_exclusive, .. }) if to_exclusive.as_str() <= today => y,
        _ => y.saturating_sub(1),
    }
}

/// The words of a relative period at `at` (`last quarter`, `dette
/// halvår`, `this half-year`): their end, whether it is `last`, and the
/// unit. What follows is not looked at.
fn relative_head(text: &str, at: usize) -> Option<(usize, bool, Period)> {
    if !text.is_char_boundary(at) || !word_start(text, at) {
        return None;
    }
    let (ws, we) = word_at(text, at)?;
    if ws != at {
        return None;
    }
    let last = match text[ws..we].to_lowercase().as_str() {
        "this" | "dette" | "indeværende" => false,
        "last" | "sidste" | "forrige" => true,
        _ => return None,
    };
    let p = skip_ws(text, we);
    if p == we {
        return None;
    }
    let (nws, nwe) = word_at(text, p)?;
    let noun = text[nws..nwe].to_lowercase();
    let (unit, end) = match noun.as_str() {
        "quarter" | "kvartal" => (Period::Quarter, nwe),
        "halvår" => (Period::Half, nwe),
        "half" => {
            let rest = &text[nwe..];
            let sep = rest.chars().next().filter(|c| *c == '-' || *c == ' ')?;
            let (yws, ywe) = word_at(text, nwe + sep.len_utf8())?;
            if !text[yws..ywe].eq_ignore_ascii_case("year") {
                return None;
            }
            (Period::Half, ywe)
        }
        _ => return None,
    };
    Some((end, last, unit))
}

/// The end of a relative-period phrase at `at` (`last quarter`, `dette
/// kvartal`) whatever follows it. A caller refuses one that
/// [`relative_period`] does not bind (review F3: the cloud never resolves
/// a relative period with its own clock).
pub fn relative_phrase_end(text: &str, at: usize) -> Option<usize> {
    relative_head(text, at).map(|h| h.0)
}

/// R49-3: a relative period at `at`, resolved on `today` (ISO):
/// `this quarter`/`dette kvartal`/`indeværende kvartal` (the quarter that
/// holds today), `last quarter`/`sidste kvartal`/`forrige kvartal` (the last
/// full one), and the same with `half-year`/`half year`/`halvår`. Both
/// languages' words are read. It binds only when no year, `of`/`af` or
/// number follows; `last quarter of 2025`, `sidste kvartal 2025` and
/// `sidste halvår 2025` are the last quarter or half of that year. Any
/// other year form (`this quarter of 2025`) is `None`.
pub fn relative_period(
    text: &str,
    at: usize,
    _lang: Lang,
    today: &str,
) -> Option<(usize, Literal)> {
    let (ty, mo, _) = parse_iso_date(today)?;
    let (end, last, unit) = relative_head(text, at)?;
    if text[end..].starts_with(|c: char| c.is_alphanumeric()) {
        return None;
    }
    let count = match unit {
        Period::Quarter => 4,
        Period::Half => 2,
    };
    // What follows: a year, `of`/`af`, a number, or none of these.
    let q = skip_ws(text, end);
    let mut year = None;
    let mut yend = end;
    if q > end {
        if let Some((ofs, ofe)) = word_at(text, q) {
            if matches!(text[ofs..ofe].to_lowercase().as_str(), "of" | "af") {
                let r = skip_ws(text, ofe);
                let (e, y) = year_at(text, r).filter(|_| r > ofe)?;
                year = Some(y);
                yend = e;
            }
        }
        if year.is_none() {
            if let Some((e, y)) = year_at(text, q) {
                year = Some(y);
                yend = e;
            } else if text[q..].starts_with(|c: char| c.is_ascii_digit()) || number_after(text, q) {
                return None;
            }
        }
    }
    if let Some(y) = year {
        if !last || text[yend..].starts_with(|c: char| c.is_alphanumeric()) {
            return None;
        }
        return unit.range(y, count, 0, 0).ok().map(|l| (yend, l));
    }
    let months = 12 / count;
    let current = (mo - 1) / months + 1;
    let (y, n) = match (last, current) {
        (false, n) => (ty, n),
        (true, 1) => (ty.checked_sub(1)?, count),
        (true, n) => (ty, n - 1),
    };
    unit.range(y, n, 0, 0).ok().map(|l| (end, l))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Decimal {
        Decimal::parse_plain(s).unwrap()
    }

    #[test]
    fn detects_danish() {
        assert_eq!(detect_lang("Hvad skylder Anna Berg?"), Lang::Da);
        assert_eq!(detect_lang("What does Anna owe?"), Lang::En);
        assert_eq!(detect_lang("Søren"), Lang::Da);
        assert_eq!(detect_lang("Anna Berg"), Lang::En);
    }

    #[test]
    fn grouping_rules() {
        let sn = |t: &str, l| {
            find_numbers(t, l)
                .into_iter()
                .map(|x| x.2)
                .collect::<Vec<_>>()
        };
        assert_eq!(sn("10.000,50", Lang::En), vec![d("10000.50")]);
        assert_eq!(sn("10,000.50", Lang::Da), vec![d("10000.50")]);
        assert_eq!(sn("1.234", Lang::Da), vec![d("1234")]);
        assert_eq!(sn("1,234", Lang::En), vec![d("1234")]);
        assert_eq!(sn("1.5", Lang::Da), vec![d("1.5")]);
        assert_eq!(sn("10,5", Lang::En), vec![d("10.5")]);
        assert_eq!(sn("1.234.567", Lang::En), vec![d("1234567")]);
        assert_eq!(sn("18 420,00", Lang::Da), vec![d("18420.00")]);
        assert_eq!(sn("3 2026", Lang::En), vec![d("3"), d("2026")]);
        assert_eq!(sn("1 2345", Lang::En), vec![d("1"), d("2345")]);
    }

    #[test]
    fn unreadable_run_still_reports_digits() {
        let v = find_numbers("10,0,0", Lang::En);
        assert_eq!(v.len(), 3);
        let big = "9".repeat(60);
        assert_eq!(find_numbers(&big, Lang::En).len(), 1);
    }

    #[test]
    fn word_boundaries() {
        let nw = number_words(Lang::Da);
        assert!(nw.parse_at("tone", 1).is_none());
        assert!(!number_words(Lang::En).is_number_word("and"));
        assert!(number_words(Lang::En).is_number_word("twenty-one"));
        assert!(!number_words(Lang::En).is_number_word("an"));
        assert!(number_words(Lang::En).parse_at("é", 1).is_none());
        assert!(number_words(Lang::En).parse_at("one2", 0).is_none());
    }

    #[test]
    fn error_has_no_text() {
        let e = find_literals("secret 10,0,0", Lang::En).unwrap_err();
        assert!(!e.to_string().contains("10,0,0"));
        assert_eq!((e.start, e.end), (7, 13));
    }
}
