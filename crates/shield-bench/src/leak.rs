//! The LEAK check: an answer that prints a value of an Identifier-class
//! column outside a parameter display span. Numbers are the checker's job;
//! this looks for the identifiers themselves (a name, an email, a CPR, a
//! phone number), which R45-13 should keep out of every answer.
//!
//! [`LeakIndex::load`] reads every distinct value of each Identifier-class
//! column, except entity keys, FK columns and INTEGER columns (pure
//! numbers: an ID printed is the checker's and the key rules' business),
//! normalized (`norm::normalize`). Each entity's full name (its `names`
//! columns joined) is a value too, so `Anna Berg` is found though neither
//! column holds it. A column with more than [`MAX_DISTINCT`] distinct values
//! is not loaded and is reported as `not checked`, never skipped silently.
//!
//! [`LeakIndex::leaks`] normalizes the answer's words outside the given
//! parameter spans and looks up every window of 2 to 4 consecutive words,
//! and single words only when at least 3 characters long and from a column
//! that is not a name part (a first name alone is a common word). CPR,
//! email, phone and IBAN shapes are matched on the whole answer; such a
//! match names the column holding its value, or `pattern:<kind>`.
//!
//! The result lists column names (`customers.email`), never values.

use rusqlite::Connection;
use saiife_shield::norm::normalize;
use saiife_shield::schema::{ColType, ColumnClass, EntitySpec, Schema};
use std::collections::{BTreeSet, HashMap};

/// Above this many distinct values a column is not loaded (`not checked`).
pub const MAX_DISTINCT: u64 = 2_000_000;

/// The longest word window looked up.
const MAX_WINDOW: usize = 4;

pub struct LeakIndex {
    /// Column labels (`table.column`, or `table.a+b` for a full name).
    labels: Vec<String>,
    /// Normalized value → label index, for every loaded value.
    all: HashMap<String, usize>,
    /// Labels whose single-word values may be matched alone (not a name
    /// part).
    single_ok: Vec<bool>,
    /// Columns over [`MAX_DISTINCT`], not checked.
    pub not_checked: Vec<String>,
}

fn sq(e: rusqlite::Error) -> String {
    format!("leak check: {e}")
}

fn quote(id: &str) -> String {
    format!("\"{}\"", id.replace('"', "\"\""))
}

impl LeakIndex {
    /// The Identifier-class columns of `schema` (snapshot names, which the
    /// bench's source shares), read from `src`.
    pub fn load(src: &Connection, schema: &Schema) -> Result<LeakIndex, String> {
        let mut ix = LeakIndex {
            labels: Vec::new(),
            all: HashMap::new(),
            single_ok: Vec::new(),
            not_checked: Vec::new(),
        };
        let structural: BTreeSet<(String, String)> = schema
            .entities
            .iter()
            .map(|e| (e.table.clone(), e.key.clone()))
            .chain(
                schema
                    .joins
                    .iter()
                    .map(|j| (j.table.clone(), j.column.clone())),
            )
            .collect();
        let name_part = |t: &str, c: &str| {
            schema
                .entities
                .iter()
                .any(|e| e.table == t && e.names.iter().any(|n| n == c))
        };
        for t in &schema.tables {
            for c in &t.columns {
                if c.class != ColumnClass::Identifier
                    || c.ty == ColType::Integer
                    || structural.contains(&(t.name.clone(), c.name.clone()))
                {
                    continue;
                }
                let sql = format!(
                    "SELECT DISTINCT {} FROM {} WHERE {} IS NOT NULL",
                    quote(&c.name),
                    quote(&t.name),
                    quote(&c.name)
                );
                ix.add(
                    src,
                    &format!("{}.{}", t.name, c.name),
                    &sql,
                    !name_part(&t.name, &c.name),
                )?;
            }
        }
        for e in &schema.entities {
            ix.add_full_names(src, e)?;
        }
        Ok(ix)
    }

    fn add_full_names(&mut self, src: &Connection, e: &EntitySpec) -> Result<(), String> {
        if e.names.len() < 2 {
            return Ok(());
        }
        let cols: Vec<String> = e.names.iter().map(|n| quote(n)).collect();
        let sql = format!(
            "SELECT DISTINCT {} FROM {}",
            cols.join(" || ' ' || "),
            quote(&e.table)
        );
        self.add(
            src,
            &format!("{}.{}", e.table, e.names.join("+")),
            &sql,
            false,
        )
    }

    fn add(
        &mut self,
        src: &Connection,
        label: &str,
        sql: &str,
        single_ok: bool,
    ) -> Result<(), String> {
        let n: i64 = src
            .query_row(&format!("SELECT COUNT(*) FROM ({sql})"), [], |r| r.get(0))
            .map_err(sq)?;
        if n as u64 > MAX_DISTINCT {
            self.not_checked.push(label.to_string());
            return Ok(());
        }
        let li = self.labels.len();
        self.labels.push(label.to_string());
        self.single_ok.push(single_ok);
        let mut st = src.prepare(sql).map_err(sq)?;
        let mut q = st.query([]).map_err(sq)?;
        while let Some(r) = q.next().map_err(sq)? {
            let v: Option<String> = match r.get_ref(0).map_err(sq)? {
                rusqlite::types::ValueRef::Text(t) => Some(String::from_utf8_lossy(t).into_owned()),
                _ => None,
            };
            let Some(v) = v else { continue };
            let k = normalize(&v);
            // A value that is only digits is a number, not a name.
            if k.is_empty() || k.bytes().all(|b| b.is_ascii_digit() || b == b' ') {
                continue;
            }
            self.all.entry(k).or_insert(li);
        }
        Ok(())
    }

    /// The labels of the identifier values `answer` prints outside
    /// `param_spans` (byte ranges), sorted, no duplicates.
    pub fn leaks(&self, answer: &str, param_spans: &[(usize, usize)]) -> Vec<String> {
        let mut out: BTreeSet<String> = BTreeSet::new();
        let inside = |s: usize, e: usize| param_spans.iter().any(|&(a, b)| a <= s && e <= b);
        // Runs of consecutive words outside the parameter spans.
        let mut runs: Vec<Vec<String>> = vec![Vec::new()];
        for (s, e) in words(answer) {
            if inside(s, e) {
                runs.push(Vec::new());
                continue;
            }
            let w = normalize(&answer[s..e]);
            if w.is_empty() {
                continue;
            }
            if let Some(last) = runs.last_mut() {
                last.push(w);
            }
        }
        for run in &runs {
            for i in 0..run.len() {
                for n in 1..=MAX_WINDOW.min(run.len() - i) {
                    let k = run[i..i + n].join(" ");
                    let Some(&li) = self.all.get(&k) else {
                        continue;
                    };
                    let single = n == 1 && !k.contains(' ');
                    if single && (k.chars().count() < 3 || !self.single_ok[li]) {
                        continue;
                    }
                    out.insert(self.labels[li].clone());
                }
            }
        }
        for (kind, s, e) in patterns(answer) {
            let k = normalize(&answer[s..e]);
            match self.all.get(&k) {
                Some(&li) => out.insert(self.labels[li].clone()),
                None => out.insert(format!("pattern:{kind}")),
            };
        }
        out.into_iter().collect()
    }
}

/// The identifier values `answer` prints outside `param_spans` (byte
/// ranges): the columns they come from (`customers.email`), or
/// `pattern:<kind>` for a CPR, email, phone or IBAN shape that is in no
/// column. The columns are the Identifier-class columns as the bench's
/// accept-all build classifies `src` (plan 43's `propose`), with the bench's
/// entities; `src` must be a file-backed database.
pub fn identifier_leaks(
    answer: &str,
    param_spans: &[(usize, usize)],
    src: &Connection,
) -> Result<Vec<String>, String> {
    let schema = classified(src)?;
    let ix = LeakIndex::load(src, &schema)?;
    if !ix.not_checked.is_empty() {
        return Err(format!("not checked: {}", ix.not_checked.join(", ")));
    }
    Ok(ix.leaks(answer, param_spans))
}

/// `src`'s tables and columns with the classes plan 43's classifier guesses
/// (`classify::stats` and `classify::guess` over the first 200 distinct
/// values; `propose` itself needs a staged snapshot), and the bench's
/// entities and their conventional joins.
fn classified(src: &Connection) -> Result<Schema, String> {
    use saiife_shield::classify;
    use saiife_shield::schema::{ColumnInfo, TableInfo};
    let names = |sql: &str, arg: Option<&str>| -> Result<Vec<(String, String)>, String> {
        let mut st = src.prepare(sql).map_err(sq)?;
        let map = |r: &rusqlite::Row| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?));
        let out: Vec<(String, String)> = match arg {
            Some(a) => st.query_map([a], map),
            None => st.query_map([], map),
        }
        .map_err(sq)?
        .collect::<Result<_, _>>()
        .map_err(sq)?;
        Ok(out)
    };
    let mut tables = Vec::new();
    for (t, _) in names(
        "SELECT name, type FROM sqlite_master WHERE type = 'table' \
         AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY rowid",
        None,
    )? {
        let mut columns = Vec::new();
        for (c, decl) in names(
            "SELECT name, type FROM pragma_table_info(?1) ORDER BY cid",
            Some(&t),
        )? {
            let ty = match decl.to_ascii_uppercase().as_str() {
                "INTEGER" => ColType::Integer,
                "REAL" => ColType::Real,
                "DATE" => ColType::Date,
                "BOOL" => ColType::Bool,
                _ => ColType::Text,
            };
            let st = classify::stats(src, &t, &c, ty).map_err(|e| format!("leak check: {e}"))?;
            let sample: Vec<String> = {
                let sql = format!(
                    "SELECT DISTINCT CAST({} AS TEXT) FROM {} WHERE {} IS NOT NULL LIMIT 200",
                    quote(&c),
                    quote(&t),
                    quote(&c)
                );
                let mut q = src.prepare(&sql).map_err(sq)?;
                let v = q
                    .query_map([], |r| r.get::<_, String>(0))
                    .map_err(sq)?
                    .collect::<Result<_, _>>()
                    .map_err(sq)?;
                v
            };
            let class = classify::guess(&c, ty, &st, &sample).class;
            columns.push(ColumnInfo {
                name: c,
                ty,
                class,
                alias: None,
            });
        }
        tables.push(TableInfo {
            name: t,
            alias: None,
            rows: 0,
            columns,
        });
    }
    let mut s = Schema {
        dataset: "bench".parse().map_err(|_| "leak check: dataset name")?,
        tables,
        entities: crate::shield::entities(),
        joins: vec![],
        row_keys: vec![],
    };
    s.joins = s.conventional_joins();
    Ok(s)
}

/// Byte spans of the answer's words: runs of alphanumerics (any script).
fn words(s: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, c) in s.char_indices() {
        match (c.is_alphanumeric(), start) {
            (true, None) => start = Some(i),
            (false, Some(a)) => {
                out.push((a, i));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(a) = start {
        out.push((a, s.len()));
    }
    out
}

/// CPR, email, phone and IBAN shapes: (kind, start, end) byte spans.
fn patterns(s: &str) -> Vec<(&'static str, usize, usize)> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let digit = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    let digits_at = |i: usize, n: usize| (i..i + n).all(digit);
    // CPR: 6 digits, `-`, 4 digits; or with a space or no separator when
    // the first 6 are a DDMMYY date. Never inside a longer number.
    let ddmmyy = |i: usize| {
        let two = |k: usize| u32::from(b[k] - b'0') * 10 + u32::from(b[k + 1] - b'0');
        (1..=31).contains(&two(i)) && (1..=12).contains(&two(i + 2))
    };
    for i in 0..b.len() {
        if (i > 0 && digit(i - 1)) || !digits_at(i, 6) {
            continue;
        }
        let (j, needs_date) = match b.get(i + 6) {
            Some(b'-') => (i + 7, false),
            Some(b' ') => (i + 7, true),
            _ => (i + 6, true),
        };
        if digits_at(j, 4) && !digit(j + 4) && (!needs_date || ddmmyy(i)) {
            out.push(("cpr", i, j + 4));
        }
    }
    // Email: local@domain.tld around each `@`.
    let local = |c: u8| c.is_ascii_alphanumeric() || b"._%+-".contains(&c);
    let domain = |c: u8| c.is_ascii_alphanumeric() || b".-".contains(&c);
    for (at, _) in s.match_indices('@') {
        let mut a = at;
        while a > 0 && local(b[a - 1]) {
            a -= 1;
        }
        let mut z = at + 1;
        while z < b.len() && domain(b[z]) {
            z += 1;
        }
        while z > at + 1 && b[z - 1] == b'.' {
            z -= 1;
        }
        if a < at && s[at + 1..z].contains('.') {
            out.push(("email", a, z));
        }
    }
    // Phone: 8 digits (Danish), plain, `dd dd dd dd` or `dddd dddd`, with
    // or without `+45` before; never part of a longer number or a CPR.
    // Also `+45` then 8 digits spaced any way.
    for (p, _) in s.match_indices("+45") {
        let mut z = p + 3;
        let mut n = 0;
        while z < b.len() && n < 8 && (digit(z) || b[z] == b' ') {
            if digit(z) {
                n += 1;
            }
            z += 1;
        }
        if n == 8 && !digit(z) {
            out.push(("phone", p, z));
        }
    }
    // The three digit layouts, as (digit group lengths).
    const LAYOUTS: [&[usize]; 3] = [&[8], &[2, 2, 2, 2], &[4, 4]];
    // A digit run joined to the one before by a single space.
    let joined = |i: usize| i > 1 && b[i - 1] == b' ' && digit(i - 2);
    for i in 0..b.len() {
        if (i > 0 && (digit(i - 1) || b[i - 1] == b'+' || joined(i)))
            || out
                .iter()
                .any(|&(k, a, z)| (k == "phone" || k == "cpr") && a <= i && i < z)
        {
            continue;
        }
        for groups in LAYOUTS {
            let mut z = i;
            let mut ok = true;
            for (g, len) in groups.iter().enumerate() {
                if g > 0 {
                    if b.get(z) != Some(&b' ') {
                        ok = false;
                        break;
                    }
                    z += 1;
                }
                if !digits_at(z, *len) {
                    ok = false;
                    break;
                }
                z += len;
            }
            // Not followed by more digits, nor by ` d` (a longer run).
            if ok && !digit(z) && !(b.get(z) == Some(&b' ') && digit(z + 1)) {
                out.push(("phone", i, z));
                break;
            }
        }
    }
    // IBAN: 2 capital letters, 2 digits, 10 to 30 capitals or digits.
    for i in 0..b.len() {
        if (i > 0 && b[i - 1].is_ascii_alphanumeric())
            || !b
                .get(i..i + 2)
                .is_some_and(|x| x.iter().all(u8::is_ascii_uppercase))
            || !digits_at(i + 2, 2)
        {
            continue;
        }
        let mut z = i + 4;
        while z < b.len() && (b[z].is_ascii_uppercase() || b[z].is_ascii_digit()) {
            z += 1;
        }
        if (10..=30).contains(&(z - i - 4)) {
            out.push(("iban", i, z));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes() {
        let kinds = |s: &str| patterns(s).into_iter().map(|p| p.0).collect::<Vec<_>>();
        assert_eq!(kinds(concat!("cpr 0102", "30-4561 x")), vec!["cpr"]);
        assert_eq!(kinds(concat!("cpr 0102", "304561.")), vec!["cpr"]);
        assert!(kinds("total 18,420.00 and 12345678901").is_empty());
        assert_eq!(kinds("mail a.b.7@example.invalid."), vec!["email"]);
        assert_eq!(kinds("ring +45 00 12 34 56 nu"), vec!["phone"]);
        assert_eq!(kinds("ring 12 34 56 78 nu"), vec!["phone"]);
        assert_eq!(kinds(concat!("DK50", "0040 0440 1162 43")).len(), 0);
        assert_eq!(kinds(concat!("DK50", "00400440116243")), vec!["iban"]);
        assert!(kinds("Q3 2026 and 1.234.567,00 kr.").is_empty());
        // CPR with a space or no separator: only when DDMMYY is a date.
        assert_eq!(kinds(concat!("cpr 0102", "30 4561 x")), vec!["cpr"]);
        assert_eq!(kinds(concat!("cpr 0102", "304561 x")), vec!["cpr"]);
        assert!(kinds(concat!("n 9913", "30 4561 x")).is_empty());
        assert!(kinds(concat!("n 9913", "304561 x")).is_empty());
        // Danish 8-digit phones: plain, 2-2-2-2 and 4-4, with or without +45.
        assert_eq!(kinds("ring 12345678 nu"), vec!["phone"]);
        assert_eq!(kinds("ring 1234 5678 nu"), vec!["phone"]);
        assert_eq!(kinds("ring +45 12345678 nu"), vec!["phone"]);
        assert_eq!(kinds("ring +45 1234 5678 nu"), vec!["phone"]);
        assert!(kinds("ring 123456789 nu").is_empty());
    }

    #[test]
    fn word_spans() {
        assert_eq!(words("Søren, 7 ø"), vec![(0, 6), (8, 9), (10, 12)]);
    }
}
