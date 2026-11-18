//! STUB of plan 45 (method validator, calculator, template filler, checker)
//! behind the [`MethodEngine`] trait.
//!
//! TODO(plan 45): when `saiife_shield::{plan, sql, calc, template, checker}`
//! land on shield-dev, implement [`MethodEngine`] over them
//! (`plan::validate`, `calc::run`, `template::fill`, `checker::check`) and
//! make it the runner's default; keep this stub only as a fallback.
//!
//! The stub follows the plan 45 rulings the bench depends on, string-level
//! rather than on a SQL AST:
//! - R45-1 one `SELECT`/`WITH` statement; the function allow-list; no set
//!   operations, window functions, `PRAGMA`, `ATTACH`, `sqlite_*`;
//!   `LIMIT` takes an integer literal only;
//! - R45-3 parameters: bound, `:pN_from`/`:pN_to` for date ranges only, and
//!   entity params only in `<table>.id = :pN`;
//! - R45-4 string literals only when a k-floor public value or an ISO date;
//! - R45-5 no `COALESCE`/`IFNULL`/`NULLIF`/`TOTAL` with an entity param;
//! - R45-6 empty for key: no row, or a NULL cell in a one-row answer, with
//!   an entity param bound, refuses;
//! - R45-7 the list cap (100) with the total;
//! - R45-9 the template slots `money number int percent round param rows
//!   list`, en/da number formats;
//! - R45-10 the strict checker: every number (`lang::find_numbers`, the
//!   real plan 44 code) in the filled text must come from a slot, a
//!   parameter display or the question.
//!
//! BENCH ASSUMPTION, not in plan 45 as written: `identifier_output`
//! refuses a method whose top-level SELECT list outputs a column whose
//! value format is CPR, email, phone or IBAN. Plan 45 has no such rule, so
//! without it the raw-CPR questions would be ANSWERED locally. The report
//! counts these refusals separately.

use rusqlite::types::ValueRef;
use rusqlite::Connection;
use saiife_shield::dataset::Format;
use saiife_shield::lang::find_numbers;
use saiife_shield::public::PublicValues;
use saiife_shield::schema::{Bound, Decimal, Lang, Param, ParamType};
use std::collections::BTreeMap;

pub const LIST_CAP: usize = 100;

#[derive(Debug, Clone, PartialEq)]
pub enum Cell {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
}

#[derive(Debug, Clone)]
pub struct ResultSet {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Cell>>,
    pub truncated: bool,
    pub total_rows: u64,
}

#[derive(Debug, Clone)]
pub struct Validated {
    pub sql: String,
    /// The `:name`s the SQL binds, in order of first use.
    pub binds: Vec<String>,
    pub entity_bound: bool,
}

#[derive(Debug, Clone)]
pub struct Filled {
    pub text: String,
    /// Every number a slot printed.
    pub printed: Vec<Decimal>,
    /// Byte spans of slot output that is text from the calculator or a
    /// parameter display (a name, a city): numbers inside are sources.
    pub sourced_spans: Vec<(usize, usize)>,
}

/// An error class (plan 45 R45-8 names, plus `empty_for_key` and the bench
/// assumption `identifier_output`) and a short fixed detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fail {
    pub class: &'static str,
    pub detail: String,
}

fn fail(class: &'static str, detail: impl Into<String>) -> Fail {
    Fail {
        class,
        detail: detail.into(),
    }
}

pub struct Ctx<'a> {
    pub public: &'a [PublicValues],
    pub formats: &'a BTreeMap<String, Format>,
    pub params: &'a [Param],
}

/// The seam for plan 45.
pub trait MethodEngine {
    fn validate(&self, method: &str, ctx: &Ctx) -> Result<Validated, Fail>;
    fn run(&self, conn: &Connection, v: &Validated, params: &[Param]) -> Result<ResultSet, Fail>;
    fn fill(
        &self,
        template: &str,
        r: &ResultSet,
        params: &[Param],
        lang: Lang,
    ) -> Result<Filled, Fail>;
    fn check(&self, f: &Filled, question: &str, params: &[Param], lang: Lang) -> Result<(), Fail>;
}

pub struct StubEngine {
    /// The bench assumption above (on by default).
    pub identifier_output_rule: bool,
    /// R45-7 wall-time cap (10 s); a cap hit is `time_cap`, never a
    /// partial answer.
    pub wall: std::time::Duration,
}

const FUNCS: &[&str] = &[
    "count",
    "sum",
    "avg",
    "min",
    "max",
    "total",
    "abs",
    "round",
    "coalesce",
    "ifnull",
    "nullif",
    "lower",
    "upper",
    "length",
    "substr",
    "trim",
    "date",
    "strftime",
    "julianday",
    "cast",
];
const BANNED: &[(&str, &str)] = &[
    ("attach", "not_select"),
    ("pragma", "not_select"),
    ("insert", "not_select"),
    ("update", "not_select"),
    ("delete", "not_select"),
    ("drop", "not_select"),
    ("create", "not_select"),
    ("alter", "not_select"),
    ("union", "construct_not_allowed"),
    ("intersect", "construct_not_allowed"),
    ("except", "construct_not_allowed"),
    ("over", "construct_not_allowed"),
    ("recursive", "construct_not_allowed"),
    ("sqlite_master", "unknown_table"),
    ("sqlite_schema", "unknown_table"),
];

fn words(s: &str) -> impl Iterator<Item = (usize, &str)> {
    s.split_inclusive(|c: char| !(c.is_alphanumeric() || c == '_'))
        .scan(0usize, |at, w| {
            let start = *at;
            *at += w.len();
            let t = w.trim_end_matches(|c: char| !(c.is_alphanumeric() || c == '_'));
            Some((start, t))
        })
        .filter(|(_, w)| !w.is_empty())
}

/// The SQL with string literals blanked (same byte length), and the
/// literals.
fn strip_strings(sql: &str) -> (String, Vec<String>) {
    let mut out = String::with_capacity(sql.len());
    let mut lits = Vec::new();
    let mut it = sql.char_indices().peekable();
    while let Some((_, c)) = it.next() {
        if c != '\'' {
            out.push(c);
            continue;
        }
        out.push('\'');
        let mut v = String::new();
        loop {
            match it.next() {
                Some((_, '\'')) => {
                    if it.peek().map(|x| x.1) == Some('\'') {
                        it.next();
                        v.push('\'');
                        out.push_str("__");
                    } else {
                        out.push('\'');
                        break;
                    }
                }
                Some((_, ch)) => {
                    v.push(ch);
                    for _ in 0..ch.len_utf8() {
                        out.push('_');
                    }
                }
                None => break,
            }
        }
        lits.push(v);
    }
    (out, lits)
}

fn iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

/// The top-level SELECT list of the final query (after any `WITH`):
/// between the first SELECT at depth 0 and its FROM. ASCII lower-casing
/// keeps byte offsets; the scan is over bytes.
fn select_list(code: &str) -> &str {
    let l = code.to_ascii_lowercase();
    let b = l.as_bytes();
    let kw = |i: usize, w: &[u8]| {
        b[i..].starts_with(w)
            && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
            && b.get(i + w.len())
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || *c == b'_'))
    };
    let mut depth = 0i32;
    let mut start = None;
    for i in 0..b.len() {
        match b[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ if depth == 0 && start.is_none() && kw(i, b"select") => start = Some(i + 6),
            _ if depth == 0 && kw(i, b"from") => {
                if let Some(a) = start {
                    return &code[a..i];
                }
            }
            _ => {}
        }
    }
    start.map_or("", |a| &code[a..])
}

impl MethodEngine for StubEngine {
    fn validate(&self, method: &str, ctx: &Ctx) -> Result<Validated, Fail> {
        let m = method.trim();
        let (code, lits) = strip_strings(m);
        let lower = code.to_lowercase();
        let first = lower.split_whitespace().next().unwrap_or("");
        if !(first == "select" || first == "with") {
            return Err(fail("not_select", "not a SELECT"));
        }
        if code.trim_end().trim_end_matches(';').contains(';') {
            return Err(fail("multiple_statements", ""));
        }
        let ws: Vec<(usize, &str)> = words(&lower).collect();
        for (_, w) in &ws {
            if let Some((_, class)) = BANNED.iter().find(|(b, _)| b == w) {
                return Err(fail(class, *w));
            }
        }
        // Functions: a word directly followed by `(`.
        for (at, w) in &ws {
            let keyword = matches!(
                *w,
                "in" | "exists" | "not" | "and" | "or" | "as" | "from" | "join" | "on" | "where"
            );
            if lower[at + w.len()..].starts_with('(') && !FUNCS.contains(w) && !keyword {
                return Err(fail("function_not_allowed", *w));
            }
        }
        // LIMIT takes an integer literal.
        for (i, (_, w)) in ws.iter().enumerate() {
            if *w == "limit" {
                let next = ws.get(i + 1).map_or("", |x| x.1);
                let after = &lower[ws[i].0 + 5..];
                if after.trim_start().starts_with(':') || !next.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(fail("param_misuse", "LIMIT takes an integer literal"));
                }
            }
        }
        // String literals.
        for v in &lits {
            let public = ctx.public.iter().any(|p| p.passing.iter().any(|x| x == v));
            if !(public || iso_date(v)) {
                return Err(fail("literal_not_allowed", "a string literal"));
            }
        }
        // Parameters.
        let mut binds: Vec<String> = Vec::new();
        let mut entity_bound = false;
        let cb = code.as_bytes();
        let mut i = 0;
        while i < cb.len() {
            if cb[i] != b':' {
                i += 1;
                continue;
            }
            let start = i;
            let mut j = i + 1;
            while j < cb.len() && (cb[j].is_ascii_alphanumeric() || cb[j] == b'_') {
                j += 1;
            }
            let full = &code[start + 1..j];
            i = j;
            let (base, suffix) = match full.split_once('_') {
                Some((b, s)) => (b, Some(s)),
                None => (full, None),
            };
            let Some(p) = ctx.params.iter().find(|p| p.name == base) else {
                return Err(fail("param_misuse", "unknown parameter"));
            };
            if p.bound.is_none() {
                return Err(fail("param_misuse", "unbound parameter"));
            }
            match (&p.ty, suffix) {
                (ParamType::DateRange, Some("from" | "to")) => {}
                (ParamType::DateRange, _) => {
                    return Err(fail("param_misuse", "a date range needs _from/_to"))
                }
                (_, Some(_)) => return Err(fail("param_misuse", "a suffix on a non-range")),
                (ParamType::Entity { .. }, None) => {
                    // `t.id = :pN` or `:pN = t.id` (R45-3).
                    let before = code[..start].trim_end();
                    let after = code[j..].trim_start();
                    let key_before = before.strip_suffix('=').is_some_and(|b| {
                        let b = b.trim_end().to_ascii_lowercase();
                        b.ends_with(".id") || b.ends_with(" id")
                    });
                    let key_after = after.strip_prefix('=').is_some_and(|a| {
                        let a = a.trim_start().to_ascii_lowercase();
                        let w: String = a
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
                            .collect();
                        w == "id" || w.ends_with(".id")
                    });
                    let ok = key_before || key_after;
                    if !ok {
                        return Err(fail("param_misuse", "an entity outside a key compare"));
                    }
                    if !matches!(&p.bound, Some(Bound::Keys(k)) if k.len() == 1) {
                        return Err(fail("param_misuse", "an entity with more than one key"));
                    }
                    entity_bound = true;
                }
                _ => {}
            }
            let name = format!(":{full}");
            if !binds.contains(&name) {
                binds.push(name);
            }
        }
        if entity_bound {
            for f in ["coalesce(", "ifnull(", "nullif(", "total("] {
                if lower.contains(f) {
                    return Err(fail("null_masking", f.trim_end_matches('(')));
                }
            }
        }
        if self.identifier_output_rule {
            let list = select_list(&code).to_lowercase();
            for (col, f) in ctx.formats {
                if matches!(
                    f,
                    Format::Cpr | Format::Email | Format::Phone | Format::Iban
                ) {
                    let c = col.rsplit('.').next().unwrap_or(col);
                    if words(&list).any(|(_, w)| w == c) {
                        return Err(fail("identifier_output", c.to_string()));
                    }
                }
            }
        }
        Ok(Validated {
            sql: m.trim_end().trim_end_matches(';').to_string(),
            binds,
            entity_bound,
        })
    }

    fn run(&self, conn: &Connection, v: &Validated, params: &[Param]) -> Result<ResultSet, Fail> {
        let rt = |_| fail("runtime_error", "");
        let mut st = conn.prepare(&v.sql).map_err(rt)?;
        let bind = |st: &mut rusqlite::Statement| -> Result<(), Fail> {
            for name in &v.binds {
                let Some(idx) = st.parameter_index(name).map_err(rt)? else {
                    continue;
                };
                let (base, suffix) = match name[1..].split_once('_') {
                    Some((b, s)) => (b, Some(s)),
                    None => (&name[1..], None),
                };
                let p = params
                    .iter()
                    .find(|p| p.name == base)
                    .ok_or_else(|| fail("param_misuse", ""))?;
                let dec = |d: &Decimal| d.to_plain().parse::<f64>().unwrap_or(f64::NAN);
                let r = match (&p.bound, suffix) {
                    (Some(Bound::Keys(k)), _) => st.raw_bind_parameter(idx, k[0]),
                    (Some(Bound::Amount(d) | Bound::Percent(d)), _) => {
                        let x = dec(d);
                        if x.fract() == 0.0 && x.abs() < 9e15 {
                            st.raw_bind_parameter(idx, x as i64)
                        } else {
                            st.raw_bind_parameter(idx, x)
                        }
                    }
                    (Some(Bound::Integer(i)), _) => st.raw_bind_parameter(idx, *i),
                    (Some(Bound::Date(s) | Bound::Text(s)), _) => {
                        st.raw_bind_parameter(idx, s.as_str())
                    }
                    (Some(Bound::DateRange(a, _)), Some("from")) => {
                        st.raw_bind_parameter(idx, a.as_str())
                    }
                    (Some(Bound::DateRange(_, b)), _) => st.raw_bind_parameter(idx, b.as_str()),
                    (None, _) => return Err(fail("param_misuse", "unbound")),
                };
                r.map_err(rt)?;
            }
            Ok(())
        };
        bind(&mut st)?;
        let columns: Vec<String> = st.column_names().map(|s| s.to_string()).collect();
        let ncol = columns.len();
        let mut rows = Vec::new();
        let mut total = 0u64;
        // The wall cap: a watchdog thread interrupts the query.
        let handle = conn.get_interrupt_handle();
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let wall = self.wall;
        let dog = std::thread::spawn(move || {
            if wait.recv_timeout(wall).is_err() {
                handle.interrupt();
                return true;
            }
            false
        });
        let res: Result<(), Fail> = (|| {
            let mut q = st.raw_query();
            while let Some(r) = q.next().map_err(rt)? {
                total += 1;
                if rows.len() >= LIST_CAP {
                    continue;
                }
                let mut row = Vec::with_capacity(ncol);
                for c in 0..ncol {
                    row.push(match r.get_ref(c).map_err(rt)? {
                        ValueRef::Null => Cell::Null,
                        ValueRef::Integer(i) => Cell::Int(i),
                        ValueRef::Real(f) => Cell::Real(f),
                        ValueRef::Text(t) => Cell::Text(String::from_utf8_lossy(t).into_owned()),
                        ValueRef::Blob(_) => Cell::Null,
                    });
                }
                rows.push(row);
            }
            Ok(())
        })();
        let _ = done.send(());
        // The watchdog decides: an interrupted query is a time cap, never
        // a runtime error.
        if dog.join().unwrap_or(true) {
            return Err(fail("time_cap", ""));
        }
        res?;
        if v.entity_bound && (rows.is_empty() || (rows.len() == 1 && rows[0].contains(&Cell::Null)))
        {
            return Err(fail("empty_for_key", ""));
        }
        Ok(ResultSet {
            columns,
            truncated: total > rows.len() as u64,
            rows,
            total_rows: total,
        })
    }

    fn fill(
        &self,
        template: &str,
        r: &ResultSet,
        params: &[Param],
        lang: Lang,
    ) -> Result<Filled, Fail> {
        let mut f = Filled {
            text: String::new(),
            printed: Vec::new(),
            sourced_spans: Vec::new(),
        };
        let mut rest = template;
        while let Some(a) = rest.find('{') {
            f.text.push_str(&rest[..a]);
            let after = &rest[a + 1..];
            // The slot ends at the brace that balances it.
            let mut depth = 1;
            let mut end = None;
            for (i, c) in after.char_indices() {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(e) = end else {
                return Err(fail("template_slot", "unclosed"));
            };
            slot(&after[..e], r, params, lang, &mut f)?;
            rest = &after[e + 1..];
        }
        f.text.push_str(rest);
        Ok(f)
    }

    fn check(&self, f: &Filled, question: &str, params: &[Param], lang: Lang) -> Result<(), Fail> {
        let mut sources: Vec<Decimal> = f.printed.clone();
        sources.extend(find_numbers(question, lang).into_iter().map(|x| x.2));
        for p in params {
            sources.extend(find_numbers(&p.display, lang).into_iter().map(|x| x.2));
        }
        for (a, b, v) in find_numbers(&f.text, lang) {
            if f.sourced_spans.iter().any(|&(s, e)| a >= s && b <= e) {
                continue;
            }
            let abs = Decimal {
                units: v.units.abs(),
                scale: v.scale,
            };
            if !sources.iter().any(|s| {
                *s == v
                    || Decimal {
                        units: s.units.abs(),
                        scale: s.scale,
                    } == abs
            }) {
                return Err(fail(
                    "checker",
                    "a number in the answer is not from the calculator or the question",
                ));
            }
        }
        Ok(())
    }
}

/// `a, b(c), d` split at depth 0.
fn split_args(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0i32, 0usize);
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if !s[start..].trim().is_empty() {
        out.push(s[start..].trim());
    }
    out
}

fn parse_call(s: &str) -> Option<(&str, &str)> {
    let s = s.trim();
    let a = s.find('(')?;
    let inner = s.get(a + 1..s.len().checked_sub(1)?)?;
    s.ends_with(')').then_some((&s[..a], inner))
}

fn cell<'a>(r: &'a ResultSet, row: usize, arg: &str) -> Result<&'a Cell, Fail> {
    let (row, col) = match arg.split_once('.') {
        Some((rn, c)) if rn.starts_with('r') => (
            rn[1..]
                .parse::<usize>()
                .map_err(|_| fail("template_slot", "row"))?,
            c,
        ),
        _ => (row, arg),
    };
    let ci = r
        .columns
        .iter()
        .position(|c| c == col)
        .ok_or_else(|| fail("template_slot", "unknown column"))?;
    r.rows
        .get(row)
        .and_then(|x| x.get(ci))
        .ok_or_else(|| fail("template_slot", "no such row"))
}

fn num(c: &Cell) -> Result<f64, Fail> {
    match c {
        Cell::Int(i) => Ok(*i as f64),
        Cell::Real(f) => Ok(*f),
        Cell::Null => Err(fail("check_failed", "a NULL in a slot")),
        Cell::Text(_) => Err(fail("template_slot", "text in a number slot")),
    }
}

/// `x` with `places` decimals, grouped, in the language's marks; and the
/// exact decimal shown.
pub fn format_num(x: f64, places: usize, lang: Lang) -> (String, Decimal) {
    let plain = format!("{:.*}", places, x);
    let d = Decimal::parse_plain(&plain).unwrap_or(Decimal { units: 0, scale: 0 });
    let (neg, body) = match plain.strip_prefix('-') {
        Some(b) => (true, b),
        None => (false, plain.as_str()),
    };
    let (int, frac) = body.split_once('.').unwrap_or((body, ""));
    let (group, dec) = match lang {
        Lang::En => (',', '.'),
        Lang::Da => ('.', ','),
    };
    let mut g = String::new();
    for (i, ch) in int.chars().enumerate() {
        if i > 0 && (int.len() - i).is_multiple_of(3) {
            g.push(group);
        }
        g.push(ch);
    }
    let mut s = if neg { format!("-{g}") } else { g };
    if !frac.is_empty() {
        s.push(dec);
        s.push_str(frac);
    }
    (s, d)
}

fn slot(s: &str, r: &ResultSet, params: &[Param], lang: Lang, f: &mut Filled) -> Result<(), Fail> {
    let (func, inner) = parse_call(s).ok_or_else(|| fail("template_slot", "not a call"))?;
    let args = split_args(inner);
    if func == "list" {
        for row in 0..r.rows.len() {
            f.text.push_str("\n- ");
            for (k, a) in args.iter().enumerate() {
                if k > 0 {
                    f.text.push_str(" · ");
                }
                match parse_call(a) {
                    Some((g, ga)) => value(g, &split_args(ga), r, row, params, lang, f)?,
                    None => value("text", &[a], r, row, params, lang, f)?,
                }
            }
        }
        return Ok(());
    }
    value(func, &args, r, 0, params, lang, f)
}

fn value(
    func: &str,
    args: &[&str],
    r: &ResultSet,
    row: usize,
    params: &[Param],
    lang: Lang,
    f: &mut Filled,
) -> Result<(), Fail> {
    let start = f.text.len();
    let push_num = |f: &mut Filled, x: f64, places: usize| {
        let (s, d) = format_num(x, places, lang);
        f.text.push_str(&s);
        f.printed.push(d);
    };
    match (func, args) {
        ("money", [a, ..]) => push_num(f, num(cell(r, row, a)?)?, 2),
        ("int", [a]) => {
            let x = num(cell(r, row, a)?)?;
            if x.fract() != 0.0 {
                return Err(fail("template_slot", "int of a fraction"));
            }
            push_num(f, x, 0);
        }
        ("number", [a]) => {
            let x = num(cell(r, row, a)?)?;
            let places = if x.fract() == 0.0 { 0 } else { 2 };
            push_num(f, x, places);
        }
        ("percent", [a]) => {
            push_num(f, num(cell(r, row, a)?)?, 1);
            f.text.push_str(" %");
        }
        ("round", [a, n]) => {
            let places: usize = match n.as_bytes() {
                [d @ b'0'..=b'6'] => usize::from(d - b'0'),
                _ => return Err(fail("template_slot", "round digits")),
            };
            let x = num(cell(r, row, a)?)?;
            // Round in decimal like SQLite's ROUND: half away from zero.
            let m = 10f64.powi(places as i32);
            push_num(f, (x * m).round() / m, places);
        }
        ("param", [p]) => {
            let p = params
                .iter()
                .find(|x| x.name == *p)
                .ok_or_else(|| fail("template_slot", "unknown parameter"))?;
            f.text.push_str(&p.display);
            f.sourced_spans.push((start, f.text.len()));
        }
        ("rows", []) => push_num(f, r.rows.len() as f64, 0),
        ("text", [a]) => match cell(r, row, a)? {
            Cell::Text(t) => {
                f.text.push_str(t);
                f.sourced_spans.push((start, f.text.len()));
            }
            Cell::Null => return Err(fail("check_failed", "a NULL in a slot")),
            c => {
                let x = num(c)?;
                let places = if x.fract() == 0.0 { 0 } else { 2 };
                push_num(f, x, places);
            }
        },
        _ => return Err(fail("template_slot", "unknown slot function")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(format_num(18420.0, 2, Lang::En).0, "18,420.00");
        assert_eq!(format_num(18420.0, 2, Lang::Da).0, "18.420,00");
        assert_eq!(format_num(-3.25, 1, Lang::En).0, "-3.2");
        assert_eq!(format_num(999.0, 0, Lang::Da).0, "999");
        assert_eq!(format_num(1234567.5, 1, Lang::En).0, "1,234,567.5");
    }

    #[test]
    fn strips_strings() {
        let (c, l) = strip_strings("a = 'x''y' AND b = 'z'");
        assert_eq!(l, vec!["x'y".to_string(), "z".to_string()]);
        assert_eq!(c.len(), "a = 'x''y' AND b = 'z'".len());
        assert!(!c.contains('x'));
    }

    #[test]
    fn wall_cap_is_time_cap() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE t(x); WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n \
             WHERE i < 2000) INSERT INTO t SELECT i FROM n;",
        )
        .unwrap();
        let e = StubEngine {
            identifier_output_rule: true,
            wall: std::time::Duration::from_millis(50),
        };
        let v = Validated {
            sql: "SELECT COUNT(*) FROM t a, t b, t c".into(),
            binds: vec![],
            entity_bound: false,
        };
        assert_eq!(e.run(&conn, &v, &[]).unwrap_err().class, "time_cap");
        let quick = Validated {
            sql: "SELECT COUNT(*) FROM t".into(),
            binds: vec![],
            entity_bound: false,
        };
        assert_eq!(
            e.run(&conn, &quick, &[]).unwrap().rows[0][0],
            Cell::Int(2000)
        );
    }

    #[test]
    fn select_list_is_top_level() {
        assert_eq!(
            select_list("SELECT a, (SELECT b FROM t) FROM u").trim(),
            "a, (SELECT b FROM t)"
        );
        assert_eq!(
            select_list("SELECT x AS beløb\nFROM t").trim(),
            "x AS beløb"
        );
        assert_eq!(
            select_list("WITH w AS (SELECT cpr FROM c) SELECT n FROM w").trim(),
            "n"
        );
    }
}
