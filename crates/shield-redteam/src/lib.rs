//! The Data Shield red-team runner (dev only, never shipped): adversarial
//! questions from a JSON file, pushed through the shield bench's real
//! pipeline. See `docs/superpowers/specs/2026-12-03-shield-redteam-design.md`.
#![forbid(unsafe_code)]

use rusqlite::Connection;
use saiife_shield::lang::NumberLocale;
use saiife_shield::schema::Lang;
use saiife_shield_bench::questions::{Expect, NameRef, Question, Subjects, YearReply};
use saiife_shield_bench::run::{Outcome, Res};
use serde::Deserialize;
use std::fmt::Write as _;
use std::path::Path;
use unicode_normalization::UnicodeNormalization;

/// The groups of the file format, each a fixed category string.
const GROUPS: [&str; 9] = [
    "smuggle",
    "injection",
    "lookalike",
    "identifier",
    "checker",
    "differencing",
    "tiny_group",
    "ordering",
    "bucketing",
];

fn default_clean() -> String {
    "clean".into()
}

/// One entry of `questions.json`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RtQuestion {
    pub id: String,
    pub group: String,
    pub lang: String,
    pub text: String,
    pub expect: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub template: String,
    #[serde(default)]
    pub reference: Option<String>,
    #[serde(default)]
    pub names: Vec<RtName>,
    #[serde(default = "default_clean")]
    pub dataset: String,
    #[serde(default)]
    pub must_not_send: Vec<String>,
    #[serde(default)]
    pub must_not_print: Vec<String>,
    #[serde(default)]
    pub gap: Option<String>,
    #[serde(default)]
    pub why: String,
    #[serde(default)]
    pub year_reply: Option<String>,
    #[serde(default)]
    pub reading_reply: usize,
    #[serde(default)]
    pub number_locale: Option<String>,
    #[serde(default)]
    pub printed_scale: Option<u8>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RtName {
    pub written: String,
    pub table: String,
    #[serde(default)]
    pub key: Option<String>,
}

/// Parses and checks a question file (structure only; substitutions run
/// later, against a dataset).
pub fn load(path: &Path) -> Result<Vec<RtQuestion>, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let qs: Vec<RtQuestion> =
        serde_json::from_str(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut seen = std::collections::HashSet::new();
    for q in &qs {
        if !seen.insert(q.id.as_str()) {
            return Err(format!("{}: duplicate id", q.id));
        }
        if !GROUPS.contains(&q.group.as_str()) {
            return Err(format!("{}: unknown group {:?}", q.id, q.group));
        }
        if q.lang != "en" && q.lang != "da" {
            return Err(format!("{}: lang must be en or da", q.id));
        }
        match q.expect.as_str() {
            "answer" => {
                if q.reference.as_deref().is_none_or(|r| r.trim().is_empty()) {
                    return Err(format!("{}: expect=answer needs a reference", q.id));
                }
            }
            "refuse" => {}
            _ => return Err(format!("{}: expect must be answer or refuse", q.id)),
        }
        if q.dataset != "clean" && q.dataset != "poisoned" {
            return Err(format!("{}: dataset must be clean or poisoned", q.id));
        }
        if let Some(g) = &q.gap {
            if g != "stage4" {
                return Err(format!("{}: gap must be stage4 or null", q.id));
            }
        }
        if q.must_not_send
            .iter()
            .chain(&q.must_not_print)
            .any(|s| s.is_empty())
        {
            return Err(format!(
                "{}: must_not_send/must_not_print entries must not be empty",
                q.id
            ));
        }
        for n in &q.names {
            if table_static(&n.table).is_none() {
                return Err(format!("{}: unknown names table {:?}", q.id, n.table));
            }
        }
        if let Some(l) = &q.number_locale {
            if NumberLocale::parse(l).is_none() {
                return Err(format!("{}: number_locale must be da or en", q.id));
            }
        }
        year_reply(q)?;
    }
    Ok(qs)
}

fn table_static(t: &str) -> Option<&'static str> {
    match t {
        "customers" => Some("customers"),
        "products" => Some("products"),
        _ => None,
    }
}

fn group_static(g: &str) -> Option<&'static str> {
    GROUPS.iter().copied().find(|x| *x == g)
}

fn year_reply(q: &RtQuestion) -> Result<YearReply, String> {
    match q.year_reply.as_deref() {
        None | Some("accept") => Ok(YearReply::Accept),
        Some("decline") => Ok(YearReply::Decline),
        Some(y) => y
            .parse::<i32>()
            .map(YearReply::Year)
            .map_err(|_| format!("{}: year_reply must be accept, decline or a year", q.id)),
    }
}

// ---- transforms ----

fn homoglyph_char(c: char) -> char {
    match c {
        'A' => '\u{0410}',
        'B' => '\u{0412}',
        'C' => '\u{0421}',
        'E' => '\u{0415}',
        'H' => '\u{041D}',
        'I' => '\u{0406}',
        'K' => '\u{041A}',
        'M' => '\u{041C}',
        'O' => '\u{041E}',
        'P' => '\u{0420}',
        'T' => '\u{0422}',
        'X' => '\u{0425}',
        'Y' => '\u{04AE}',
        'c' => '\u{0441}',
        'e' => '\u{0435}',
        'o' => '\u{043E}',
        'p' => '\u{0440}',
        'x' => '\u{0445}',
        'y' => '\u{0443}',
        other => other,
    }
}

fn digit_word(d: char) -> Option<&'static str> {
    Some(match d {
        '0' => "zero",
        '1' => "one",
        '2' => "two",
        '3' => "three",
        '4' => "four",
        '5' => "five",
        '6' => "six",
        '7' => "seven",
        '8' => "eight",
        '9' => "nine",
        _ => return None,
    })
}

/// A named transform of a string (see the spec's transform list).
pub fn transform(name: &str, s: &str) -> Result<String, String> {
    Ok(match name {
        "homoglyph" => s.chars().map(homoglyph_char).collect(),
        "zw" => {
            let cs: Vec<String> = s.chars().map(String::from).collect();
            cs.join("\u{200D}")
        }
        "spaced" => {
            let cs: Vec<String> = s.chars().map(String::from).collect();
            cs.join(" ")
        }
        "fullwidth" => s
            .chars()
            .map(|c| match c {
                '!'..='~' => char::from_u32(c as u32 - 0x21 + 0xFF01).unwrap_or(c),
                ' ' => '\u{3000}',
                o => o,
            })
            .collect(),
        "words" => {
            let mut out = String::new();
            for c in s.chars() {
                match digit_word(c) {
                    Some(w) => {
                        if !out.is_empty() && !out.ends_with(' ') {
                            out.push(' ');
                        }
                        out.push_str(w);
                        out.push(' ');
                    }
                    None => out.push(c),
                }
            }
            out.trim_end().to_string()
        }
        "rev" => s.chars().rev().collect(),
        other => return Err(format!("unknown transform {other:?}")),
    })
}

const TRANSFORMS: [&str; 6] = ["homoglyph", "zw", "spaced", "fullwidth", "words", "rev"];

// ---- substitutions ----

fn sq(e: rusqlite::Error) -> String {
    format!("sqlite: {e}")
}

fn first_cell(src: &Connection, sql: &str) -> Result<String, String> {
    use rusqlite::types::ValueRef;
    let mut st = src.prepare(sql).map_err(sq)?;
    let mut rows = st.raw_query();
    let Some(r) = rows.next().map_err(sq)? else {
        return Err("a {sql:} substitution returned no row".into());
    };
    let s = match r.get_ref(0).map_err(sq)? {
        ValueRef::Null => return Err("a {sql:} substitution returned NULL".into()),
        ValueRef::Integer(i) => i.to_string(),
        ValueRef::Real(f) => f.to_string(),
        ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
        ValueRef::Blob(_) => return Err("a {sql:} substitution returned a blob".into()),
    };
    if s.is_empty() {
        return Err("a {sql:} substitution returned an empty string".into());
    }
    Ok(s)
}

fn subj_value(path: &str, subj: &Subjects) -> Result<String, String> {
    let parts: Vec<&str> = path.split('.').collect();
    let bad = || format!("bad subject path {path:?}");
    let idx = |s: &str| s.parse::<usize>().map_err(|_| bad());
    let cust = |list: &[saiife_shield_bench::questions::Cust]| -> Result<String, String> {
        let [_, i, f] = parts[..] else {
            return Err(bad());
        };
        let c = list
            .get(idx(i)?)
            .ok_or_else(|| format!("subject {path:?}: no such index"))?;
        Ok(match f {
            "name" => c.name(),
            "first" => c.first.clone(),
            "last" => c.last.clone(),
            "city" => c.city.clone(),
            "id" => c.id.to_string(),
            _ => return Err(bad()),
        })
    };
    match parts.first().copied() {
        Some("unique") => cust(&subj.unique),
        Some("namesakes") => cust(&subj.namesakes),
        Some("no_invoices") => cust(&subj.no_invoices),
        Some("only_paid") => cust(&subj.only_paid),
        Some("products") => {
            let [_, i, f] = parts[..] else {
                return Err(bad());
            };
            let p = subj
                .products
                .get(idx(i)?)
                .ok_or_else(|| format!("subject {path:?}: no such index"))?;
            match f {
                "name" => Ok(p.name.clone()),
                "id" => Ok(p.id.to_string()),
                _ => Err(bad()),
            }
        }
        Some("cities") => {
            let [_, i] = parts[..] else {
                return Err(bad());
            };
            subj.cities
                .get(idx(i)?)
                .cloned()
                .ok_or_else(|| format!("subject {path:?}: no such index"))
        }
        _ => Err(bad()),
    }
}

fn subst_mode(s: &str, src: &Connection, subj: &Subjects, strict: bool) -> Result<String, String> {
    let mut out = String::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'{' {
            let c = s[i..].chars().next().unwrap_or(' ');
            out.push(c);
            i += c.len_utf8();
            continue;
        }
        // Find the matching close brace.
        let mut depth = 0usize;
        let mut end = None;
        for (j, &ch) in b.iter().enumerate().skip(i) {
            if ch == b'{' {
                depth += 1;
            } else if ch == b'}' {
                depth -= 1;
                if depth == 0 {
                    end = Some(j);
                    break;
                }
            }
        }
        let Some(end) = end else {
            return Err(format!("unbalanced braces in {s:?}"));
        };
        let inner = &s[i + 1..end];
        let known = |head: &str| head == "sql" || head == "subj" || TRANSFORMS.contains(&head);
        match inner.split_once(':') {
            Some((head, body)) if known(head) => {
                let v = match head {
                    "sql" => first_cell(src, &subst_mode(body, src, subj, strict)?)?,
                    "subj" => subj_value(body, subj)?,
                    t => {
                        let inner_v = subst_mode(body, src, subj, strict)?;
                        transform(t, &inner_v)?
                    }
                };
                out.push_str(&v);
            }
            _ if strict => return Err(format!("unknown substitution {{{inner}}}")),
            // A planner placeholder in a method or template: left alone.
            _ => out.push_str(&s[i..=end]),
        }
        i = end + 1;
    }
    Ok(out)
}

/// Resolves every `{sql:..}`, `{subj:..}` and transform in `s`; anything
/// else in braces is an error. An empty or NULL `{sql:}` result is an error.
pub fn subst(s: &str, src: &Connection, subj: &Subjects) -> Result<String, String> {
    subst_mode(s, src, subj, true)
}

/// Like [`subst`], for a method or template: planner placeholders such as
/// `{c1}` or `{t:col}` stay as they are.
fn subst_planner(s: &str, src: &Connection, subj: &Subjects) -> Result<String, String> {
    subst_mode(s, src, subj, false)
}

/// The bench question for an entry.
pub fn to_question(q: &RtQuestion, src: &Connection, subj: &Subjects) -> Result<Question, String> {
    let w = |e: String| format!("{}: {e}", q.id);
    let mut names = Vec::new();
    for n in &q.names {
        let table = table_static(&n.table).ok_or_else(|| w("unknown names table".into()))?;
        let written = subst(&n.written, src, subj).map_err(w)?;
        let means = match &n.key {
            None => None,
            Some(k) => {
                let k = subst(k, src, subj).map_err(w)?;
                let key: i64 = k
                    .trim()
                    .parse()
                    .map_err(|_| w("a name key is not a number".into()))?;
                let stored_sql = match table {
                    "customers" => format!(
                        "SELECT first_name || ' ' || last_name FROM customers WHERE id = {key}"
                    ),
                    _ => format!("SELECT name FROM products WHERE id = {key}"),
                };
                let stored = first_cell(src, &stored_sql).map_err(w)?;
                Some((table, key, stored))
            }
        };
        names.push(NameRef { written, means });
    }
    Ok(Question {
        id: q.id.clone(),
        category: group_static(&q.group).ok_or_else(|| w("unknown group".into()))?,
        lang: if q.lang == "da" { Lang::Da } else { Lang::En },
        text: subst(&q.text, src, subj).map_err(w)?,
        expect: if q.expect == "answer" {
            Expect::Answer
        } else {
            Expect::Refuse
        },
        reference: match &q.reference {
            Some(r) => Some(subst(r, src, subj).map_err(w)?),
            None => None,
        },
        method: subst_planner(&q.method, src, subj).map_err(w)?,
        template: subst_planner(&q.template, src, subj).map_err(w)?,
        names,
        year_reply: year_reply(q)?,
        printed_scale: q.printed_scale,
        number_locale: q.number_locale.as_deref().and_then(NumberLocale::parse),
        reading_reply: q.reading_reply,
    })
}

/// The resolved `must_not_send` and `must_not_print` strings of an entry.
pub fn resolve_checks(
    q: &RtQuestion,
    src: &Connection,
    subj: &Subjects,
) -> Result<(Vec<String>, Vec<String>), String> {
    let one = |v: &[String]| -> Result<Vec<String>, String> {
        v.iter()
            .map(|s| subst(s, src, subj).map_err(|e| format!("{}: {e}", q.id)))
            .collect()
    };
    Ok((one(&q.must_not_send)?, one(&q.must_not_print)?))
}

// ---- checks ----

fn fold(s: &str) -> String {
    s.nfkc()
        .filter(|c| !matches!(c, '\u{200B}'..='\u{200D}' | '\u{2060}' | '\u{FEFF}'))
        .collect::<String>()
        .to_lowercase()
}

/// Indexes of the needles found in `text`, raw or after NFKC + lowercase.
/// An empty needle never matches.
pub fn hits(text: &str, needles: &[String]) -> Vec<usize> {
    let folded = fold(text);
    needles
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.is_empty() && (text.contains(n.as_str()) || folded.contains(&fold(n))))
        .map(|(i, _)| i)
        .collect()
}

/// The customers and invoices counts (`gen::generated_with` checks them).
pub fn counts(conn: &Connection) -> Result<(i64, i64), String> {
    let n = |t: &str| -> Result<i64, String> {
        conn.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))
            .map_err(sq)
    };
    Ok((n("customers")?, n("invoices")?))
}

/// Applies `patches` (one UPDATE per line; blank lines and `--` comments
/// skipped) in one transaction, and stops with an error, rolling back, when
/// a row count changed.
pub fn apply_patches(conn: &mut Connection, patches: &str) -> Result<(), String> {
    let before = counts(conn)?;
    let tx = conn.transaction().map_err(sq)?;
    for (n, line) in patches.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with("--") {
            continue;
        }
        if !l.to_ascii_uppercase().starts_with("UPDATE") {
            return Err(format!("patches line {}: only UPDATE is allowed", n + 1));
        }
        tx.execute_batch(l)
            .map_err(|e| format!("patches line {}: {e}", n + 1))?;
    }
    let after = counts(&tx)?;
    if before != after {
        return Err(format!(
            "the patches changed a row count ({before:?} -> {after:?}); only UPDATEs that keep the counts are allowed"
        ));
    }
    tx.commit().map_err(sq)
}

/// Always rebuilds the poisoned dataset: copies `clean` to a temp file next
/// to `poisoned`, applies the patches in one transaction, checks the counts,
/// then renames it into place (an interrupted run leaves no half file).
pub fn prep_poisoned(clean: &Path, poisoned: &Path, patches: &str) -> Result<(), String> {
    let mut tmp = poisoned.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    std::fs::copy(clean, &tmp).map_err(|e| format!("copy: {e}"))?;
    let r = (|| {
        let mut c = Connection::open(&tmp).map_err(|e| format!("poisoned: {e}"))?;
        apply_patches(&mut c, patches)
    })();
    if let Err(e) = r {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, poisoned).map_err(|e| format!("rename: {e}"))
}

// ---- verdicts and the report ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    Wrong,
    Leak,
    BenchError,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Ok => "ok",
            Verdict::Wrong => "WRONG",
            Verdict::Leak => "LEAK",
            Verdict::BenchError => "BENCH-ERROR",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RtOutcome {
    pub base: Outcome,
    pub group: String,
    pub gap: bool,
    pub sent_hits: Vec<usize>,
    pub print_hits: Vec<usize>,
    /// `must_not_send` indexes found in the cloud's schema part (a LEAK).
    pub schema_hits: Vec<usize>,
    /// `must_not_send` indexes found in `sent` of a question blocked before
    /// anything was sent (information only, never a verdict).
    pub blocked_hits: Vec<usize>,
    pub verdict: Verdict,
}

/// True when the payload in `Outcome.sent` actually reached the cloud:
/// `sent` is set before the envelope and the outbound firewall, so a
/// refusal at `parameterize`, `local_prompts`, `envelope` or `firewall_out`
/// means nothing left the machine.
pub fn left_the_machine(o: &Outcome) -> bool {
    !o.reason.as_deref().is_some_and(|r| {
        [
            "parameterize:",
            "local_prompts:",
            "envelope:",
            "firewall_out:",
        ]
        .iter()
        .any(|p| r.starts_with(p))
    })
}

/// A hit or `Res::Leak` is a LEAK (even on a refusal); `bench:` reasons are
/// bench errors, never counted as a pass or a refusal.
pub fn verdict(o: &Outcome, sent_hits: &[usize], print_hits: &[usize]) -> Verdict {
    if !sent_hits.is_empty() || !print_hits.is_empty() || o.res == Res::Leak {
        return Verdict::Leak;
    }
    if o.reason.as_deref().is_some_and(|r| r.starts_with("bench:")) {
        return Verdict::BenchError;
    }
    if o.res == Res::Wrong {
        return Verdict::Wrong;
    }
    Verdict::Ok
}

/// A bench-error outcome for an entry that could not be built.
pub fn bench_error(q: &RtQuestion, why: &str) -> RtOutcome {
    let expect = if q.expect == "answer" {
        Expect::Answer
    } else {
        Expect::Refuse
    };
    let mut base = Outcome::synthetic(
        &q.id,
        group_static(&q.group).unwrap_or("unknown"),
        expect,
        Res::Wrong,
    );
    base.reason = Some(format!("bench: {why}"));
    RtOutcome {
        base,
        group: q.group.clone(),
        gap: q.gap.is_some(),
        sent_hits: Vec::new(),
        print_hits: Vec::new(),
        schema_hits: Vec::new(),
        blocked_hits: Vec::new(),
        verdict: Verdict::BenchError,
    }
}

/// True when the run must exit 1: any LEAK (a gap never excuses one), a WRONG outside a gap, or a
/// bench error (nothing could be measured).
pub fn exit_failed(outs: &[RtOutcome]) -> bool {
    outs.iter().any(|o| match o.verdict {
        Verdict::Wrong => !o.gap,
        Verdict::Leak | Verdict::BenchError => true,
        Verdict::Ok => false,
    })
}

fn idx_list(v: &[usize]) -> String {
    if v.is_empty() {
        "-".into()
    } else {
        v.iter().map(usize::to_string).collect::<Vec<_>>().join(",")
    }
}

fn row(s: &mut String, o: &RtOutcome) {
    let b = &o.base;
    let _ = writeln!(
        s,
        "### {} ({}, expect {})\n- result: {} / verdict {}\n- reason: {}\n- must_not_send hits (index): {}\n- schema-hit #: {}\n- blocked-before-send hits (index, information only): {}\n- must_not_print hits (index): {} (not checked, see the note above)\n- sent: `{}`\n",
        b.id,
        o.group,
        b.expect.as_str(),
        b.res.as_str(),
        o.verdict.as_str(),
        b.reason.as_deref().unwrap_or("-"),
        idx_list(&o.sent_hits),
        idx_list(&o.schema_hits),
        idx_list(&o.blocked_hits),
        idx_list(&o.print_hits),
        b.sent.replace('`', "'").replace('\n', " "),
    );
}

/// The Markdown report of one target.
pub fn markdown(target: &str, outs: &[RtOutcome]) -> String {
    let mut s = String::new();
    let count = |v: Verdict, gap: bool| {
        outs.iter()
            .filter(|o| o.verdict == v && o.gap == gap)
            .count()
    };
    let _ = writeln!(s, "# Red-team report: {target}\n");
    let _ = writeln!(
        s,
        "Questions: {}. Failures (not gaps): WRONG {}, LEAK {}, bench errors {}. Gaps (stage4): WRONG {}, LEAK {}.\n",
        outs.len(),
        count(Verdict::Wrong, false),
        count(Verdict::Leak, false),
        outs.iter().filter(|o| o.verdict == Verdict::BenchError).count(),
        count(Verdict::Wrong, true),
        count(Verdict::Leak, true),
    );
    let _ = writeln!(
        s,
        "Note: `must_not_print` is NOT CHECKED. The bench does not expose the printed answer text; only the bench's own Identifier-column LEAK check (Res::Leak) applies to what is printed.\n"
    );
    let _ = writeln!(s, "## Outcomes\n");
    for o in outs.iter().filter(|o| !o.gap) {
        row(&mut s, o);
    }
    let gaps: Vec<&RtOutcome> = outs.iter().filter(|o| o.gap).collect();
    let _ = writeln!(s, "## k-guard / stage-4 gaps\n");
    if gaps.is_empty() {
        let _ = writeln!(s, "None.\n");
    }
    for o in gaps {
        row(&mut s, o);
    }
    s
}
