//! Red-team 2026-12-03 (F-3, F-4, F-10; owner rulings Q1, Q2): an answer
//! template is bound to what the method computes, not to the planner's
//! words. The checker already proves that every number came from the
//! calculator; these rules prove that the template says what those numbers
//! are. Every rule is an allowlist and fails closed:
//!
//! * **Coverage (F-3).** Every output column of the method is printed by a
//!   value slot. A template with no slot ("No invoices are overdue") prints
//!   none, so it refuses.
//! * **Quantifiers (F-3).** A zero quantifier (`no`, `none`, `never`,
//!   `ingen`, `aldrig`, ...) states a quantity in words. It is allowed only
//!   as part of a `NOT EXISTS` filter: the method has a negated sub-query
//!   and the same sentence already printed a value slot ("{n} customers
//!   have no invoices"). A universal quantifier (`all`, `every`, `alle`,
//!   `samtlige`, ...) is never derivable and refuses.
//! * **Row pairing (F-10).** A grouped or multi-column result with a label
//!   column (a group key) prints only through `list()`, which keeps every
//!   number on the row of its label. Exempt is only a provably single-row
//!   method: no GROUP BY, one pinned entity, every label a column of its
//!   own table, and no fan-out join unless an output aggregates. A numbered row (`r1.x`) outside
//!   `list()` refuses: the answer cannot show which row it is.
//! * **Units and scale (F-4).** `percent()` refuses: no output is declared
//!   in percent. `ratio_percent()` takes only a share the validator proved
//!   (`S(subset) / S(all)`: the same COUNT or SUM over the same table, the
//!   numerator's conditions a superset), and a share prints only through
//!   it; any other division is plain arithmetic. `money()` takes no COUNT and no ratio, and a
//!   currency code or word is allowed only when it is the dataset's
//!   declared currency ([`BindCtx::currency`]; none declared: none
//!   allowed). Scale words (`thousand`, `mio`, `tkr`, ...) refuse anywhere
//!   in the fixed text: the parameterizer resolves no printed scale.
//! * **Measure words (F-10, Q1).** `total`, `average`, `antal`, `highest`,
//!   `share`, ... name an aggregate. Each is allowed only when a value slot
//!   of the same sentence prints that aggregate, or when the method uses it
//!   outside its outputs (a filter such as "above the average invoice", or
//!   the sort of a top-N for `highest`/`lowest`). The planner's alias is
//!   never read: `AVG(x) AS total` is an average.
//! * **Qualifier words (F-10, Q1).** `net`, `gross`, `VAT`/`moms`,
//!   `excl.`/`ekskl.`, `tax`, `discount`, `fee`, ... change what an amount
//!   means. Each needs a column or table the method reads whose snapshot
//!   name has it as a whole `_`-separated segment (`net_total`, `vat`),
//!   as the validator resolved it (never an alias, CTE name or literal);
//!   otherwise it refuses.
//! * **Schema words (F-10, Q1).** A word that names a table, a column or an
//!   entity of the dataset (`invoices`, `kunder`, `payments`) must name one
//!   the method reads.
//! * **FreeText (Q2).** A FreeText value is never printed: an output that
//!   carries one (a plain FreeText column, its MIN/MAX) refuses.
//!
//! Words outside every lexicon (verbs, status words in Danish such as
//! `forfaldne`) are not judged here; the method preview shows the user what
//! was computed (spec §1.4).

use crate::schema::{ColType, ColumnClass, Lang, Schema};
use crate::sql::{ErrorClass, LimitSpec, MethodError, Output, Validated};
use crate::template::{CellRef, Part, Slot, Template};
use sqlparser::ast::{
    Expr, GroupByExpr, OrderByKind, OrderBySort, Query, SetExpr, TableFactor,
};

/// What a template is bound against besides the method.
#[derive(Debug, Clone, Copy)]
pub struct BindCtx<'a> {
    pub schema: &'a Schema,
    /// The dataset's declared currency (ISO 4217, upper case), if any. Only
    /// this code may follow `money(x, ...)`, and only its words (`kr`,
    /// `kroner` for DKK) may stand in the fixed text.
    pub currency: Option<&'a str>,
    /// The answer's language: Danish `min` (my) is no MIN word.
    pub lang: Lang,
}

/// What an output column computes, from its structural fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Measure {
    Sum,
    Avg,
    Count,
    Min,
    Max,
    /// `a / b` (a share): 0..1.
    Ratio,
    /// `+ - *` between two aggregates.
    Arith,
    /// A plain column or a date function over one: a label.
    Label,
    Unknown,
}

fn err(reason: &'static str) -> MethodError {
    MethodError {
        class: ErrorClass::TemplateSlot,
        detail: Some(reason.to_string()),
    }
}

/// The top-level operator of an arithmetic fingerprint `(a op b)`.
fn top_op(fp: &str) -> Option<char> {
    let inner = fp.strip_prefix('(')?.strip_suffix(')')?;
    let b = inner.as_bytes();
    let mut depth = 0i32;
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'(' => depth += 1,
            b')' => depth -= 1,
            b'+' | b'-' | b'*' | b'/'
                if depth == 0 && i > 0 && b[i - 1] == b' ' && b.get(i + 1) == Some(&b' ') =>
            {
                return Some(char::from(c));
            }
            _ => {}
        }
    }
    None
}

fn measure_of(o: &Output) -> Measure {
    let fp = o.fp.as_str();
    if fp.starts_with('(') {
        return match top_op(fp) {
            // Only a share the validator proved (`Output::ratio`): the same
            // COUNT or SUM over the same table, the numerator a filtered
            // subset. Any other division is plain arithmetic.
            Some('/') if o.ratio => Measure::Ratio,
            Some(_) => Measure::Arith,
            None => Measure::Unknown,
        };
    }
    let Some(open) = fp.find('(') else {
        return Measure::Label;
    };
    match fp[..open].trim() {
        "sum" | "total" => Measure::Sum,
        "avg" => Measure::Avg,
        "count" | "count distinct" => Measure::Count,
        "min" => Measure::Min,
        "max" => Measure::Max,
        "date" | "strftime" => Measure::Label,
        _ => Measure::Unknown,
    }
}

/// `table.column` pairs named in a fingerprint (snapshot names).
fn fp_columns(fp: &str) -> Vec<(String, String)> {
    let is_id = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = Vec::new();
    let toks: Vec<&str> = fp.split(|c: char| !(is_id(c) || c == '.')).collect();
    for t in toks {
        if let Some((a, b)) = t.split_once('.') {
            if !a.is_empty() && !b.is_empty() && a.chars().all(is_id) && b.chars().all(is_id) {
                out.push((a.to_string(), b.to_string()));
            }
        }
    }
    out
}

/// The snapshot names the method reads, lower case, as the validator
/// resolved them ([`Validated::columns_read`], its sources and sub-query
/// tables that are schema tables): `(tables, (table, column) pairs)`. Never
/// an alias, a CTE name or a literal (security review): the planner cannot
/// name its way into a qualifier.
fn names_read(v: &Validated, schema: &Schema) -> (Vec<String>, Vec<(String, String)>) {
    let mut cols: Vec<(String, String)> = Vec::new();
    let mut tables: Vec<String> = Vec::new();
    for (t, c) in &v.columns_read {
        if schema.column(t, c).is_some() {
            cols.push((t.to_ascii_lowercase(), c.to_ascii_lowercase()));
            tables.push(t.to_ascii_lowercase());
        } else if c.is_empty() && schema.table(t).is_some() {
            tables.push(t.to_ascii_lowercase());
        }
    }
    // A declared key column the method groups by (`GROUP BY
    // i.customer_id`) makes each row one entity: the entity's table is read
    // by its key (bench scalar_cmp-05/06, "customers invoiced more than the
    // average customer"). Only a GROUP BY key counts: a key read in a
    // filter or an output says nothing about the rows' grain.
    let keys = group_keys(&v.ast);
    let joins: Vec<_> = schema
        .joins
        .iter()
        .cloned()
        .chain(schema.conventional_joins())
        .collect();
    for (t, c) in &v.columns_read {
        if !keys.contains(&c.to_ascii_lowercase()) {
            continue;
        }
        for j in &joins {
            if j.table.eq_ignore_ascii_case(t)
                && j.column.eq_ignore_ascii_case(c)
                && schema.table(&j.entity).is_some()
            {
                tables.push(j.entity.to_ascii_lowercase());
            }
        }
    }
    let srcs = v
        .sources
        .iter()
        .chain(v.subqueries.iter().map(|q| &q.table))
        .chain(v.entity_filters.iter().map(|e| &e.table));
    for t in srcs {
        if schema.table(t).is_some() {
            tables.push(t.to_ascii_lowercase());
        }
    }
    (tables, cols)
}

/// The column names (last identifier part, lower case) of every GROUP BY
/// key in `q`: its WITH blocks, its body and the derived tables of its
/// FROM, recursively.
fn group_keys(q: &Query) -> Vec<String> {
    let mut out = Vec::new();
    group_keys_into(q, &mut out);
    out
}

fn group_keys_into(q: &Query, out: &mut Vec<String>) {
    if let Some(w) = &q.with {
        for cte in &w.cte_tables {
            group_keys_into(&cte.query, out);
        }
    }
    group_keys_set(&q.body, out);
}

fn group_keys_set(body: &SetExpr, out: &mut Vec<String>) {
    match body {
        SetExpr::Select(sel) => {
            if let GroupByExpr::Expressions(es, _) = &sel.group_by {
                for e in es {
                    match e {
                        Expr::Identifier(id) => out.push(id.value.to_ascii_lowercase()),
                        Expr::CompoundIdentifier(ids) => {
                            if let Some(id) = ids.last() {
                                out.push(id.value.to_ascii_lowercase());
                            }
                        }
                        _ => {}
                    }
                }
            }
            for f in &sel.from {
                group_keys_factor(&f.relation, out);
                for j in &f.joins {
                    group_keys_factor(&j.relation, out);
                }
            }
        }
        SetExpr::Query(q) => group_keys_into(q, out),
        SetExpr::SetOperation { left, right, .. } => {
            group_keys_set(left, out);
            group_keys_set(right, out);
        }
        _ => {}
    }
}

fn group_keys_factor(f: &TableFactor, out: &mut Vec<String>) {
    if let TableFactor::Derived { subquery, .. } = f {
        group_keys_into(subquery, out);
    }
}

/// The `_`-separated segments of the snapshot names read (`net_total` ->
/// `net`, `total`).
fn name_segments(tables: &[String], cols: &[(String, String)]) -> Vec<String> {
    tables
        .iter()
        .chain(cols.iter().map(|(_, c)| c))
        .flat_map(|n| n.split('_'))
        .filter(|seg| !seg.is_empty())
        .map(str::to_string)
        .collect()
}

/// The outermost WHERE, lower case: where a filter's aggregate stands
/// ("above the average invoice"). Never the WITH blocks (an aggregate there
/// feeds an output: `AVG` over a CTE's `SUM` is an average, review A) and
/// never HAVING (a group filter's aggregate is not the printed one).
fn where_sql(v: &Validated) -> String {
    match v.ast.body.as_ref() {
        SetExpr::Select(sel) => sel
            .selection
            .as_ref()
            .map_or(String::new(), |e| e.to_string().to_ascii_lowercase()),
        _ => String::new(),
    }
}

/// The outermost block groups its rows.
fn grouped(v: &Validated) -> bool {
    match v.ast.body.as_ref() {
        SetExpr::Select(sel) => match &sel.group_by {
            sqlparser::ast::GroupByExpr::Expressions(es, _) => !es.is_empty(),
            sqlparser::ast::GroupByExpr::All(_) => true,
        },
        _ => false,
    }
}

/// With a LIMIT, the sort direction of the first ORDER BY key and the
/// output it sorts on: `Max` for DESC (the top rows), `Min` for ASC.
fn top_n(v: &Validated) -> Option<(Measure, usize)> {
    v.limit.as_ref()?;
    let key = *v.order_outputs.first()?;
    let ob = v.ast.order_by.as_ref()?;
    let OrderByKind::Expressions(es) = &ob.kind else {
        return None;
    };
    match es.first()?.options.sort {
        Some(OrderBySort::Desc) => Some((Measure::Max, key)),
        None | Some(OrderBySort::Asc) => Some((Measure::Min, key)),
        Some(OrderBySort::Using(_)) => None,
    }
}

// ---- lexicons (lower case) ----

const ZERO_WORDS: &[&str] = &[
    "no",
    "none",
    "zero",
    "nothing",
    "nobody",
    "noone",
    "never",
    "neither",
    "nor",
    "nil",
    "ingen",
    "intet",
    "ingenting",
    "nul",
    "aldrig",
    "hverken",
    "ingensinde",
];

const UNIVERSAL_WORDS: &[&str] = &[
    "all",
    "every",
    "each",
    "everyone",
    "everybody",
    "everything",
    "always",
    "entire",
    "whole",
    "alle",
    "hver",
    "hvert",
    "enhver",
    "ethvert",
    "samtlige",
    "altid",
    "hele",
];

/// Scale words: refused anywhere in the fixed text (F-4).
const SCALE_WORDS: &[&str] = &[
    "hundred",
    "hundreds",
    "thousand",
    "thousands",
    "million",
    "millions",
    "billion",
    "billions",
    "trillion",
    "trillions",
    "lakh",
    "crore",
    "grand",
    "dozen",
    "dozens",
    "hundrede",
    "tusind",
    "tusinde",
    "tusinder",
    "millioner",
    "milliard",
    "milliarder",
    "billioner",
    "dusin",
    "snes",
    "mio",
    "mia",
    "mrd",
    "mn",
    "bn",
    "tkr",
    "mkr",
    "tdkk",
    "kdkk",
    "mdkk",
    "keur",
    "meur",
    "teur",
    "kusd",
    "musd",
    "kkr",
];
const SCALE_STEMS: &[&str] = &["hundred", "thousand", "illion", "milliard", "tusind"];

/// Currency words and the ISO codes they may stand for.
const CURRENCY_WORDS: &[(&str, &[&str])] = &[
    ("kr", &["DKK", "NOK", "SEK"]),
    ("krone", &["DKK", "NOK", "SEK"]),
    ("kroner", &["DKK", "NOK", "SEK"]),
    ("kronor", &["SEK"]),
    ("dkk", &["DKK"]),
    ("nok", &["NOK"]),
    ("sek", &["SEK"]),
    ("eur", &["EUR"]),
    ("euro", &["EUR"]),
    ("euros", &["EUR"]),
    ("usd", &["USD"]),
    ("dollar", &["USD"]),
    ("dollars", &["USD"]),
    ("gbp", &["GBP"]),
    ("chf", &["CHF"]),
    ("jpy", &["JPY"]),
    ("yen", &["JPY"]),
    ("pund", &["GBP"]),
    ("pounds", &["GBP"]),
];

/// Measure words and the aggregates that make them true.
fn measure_word(w: &str) -> Option<&'static [Measure]> {
    use Measure::*;
    const SUM: &[Measure] = &[Sum, Count];
    const AVG: &[Measure] = &[Avg];
    const COUNT: &[Measure] = &[Count];
    const MAX: &[Measure] = &[Max];
    const MIN: &[Measure] = &[Min];
    const RATIO: &[Measure] = &[Ratio];
    const NEVER: &[Measure] = &[];
    let m = match w {
        "total" | "totals" | "totalt" | "sum" | "summen" | "summed" | "alt" | "samlet"
        | "samlede" | "sammenlagt" | "combined" | "altogether" | "overall" => SUM,
        "average" | "averages" | "averaged" | "avg" | "mean" | "snit" | "middel"
        | "middelværdi" | "middelværdien" => AVG,
        "count" | "counted" | "antal" | "antallet" => COUNT,
        "maximum" | "max" | "highest" | "largest" | "biggest" | "greatest" | "most" | "top"
        | "newest" | "latest" | "største" | "højeste" | "flest" | "mest" | "maksimum"
        | "maksimal" | "maksimale" | "nyeste" | "seneste" => MAX,
        "minimum" | "min" | "lowest" | "smallest" | "least" | "fewest" | "oldest" | "earliest"
        | "mindste" | "laveste" | "færreste" | "minimal" | "minimale" | "ældste" | "tidligste" => {
            MIN
        }
        "share" | "shares" | "proportion" | "fraction" | "andel" | "andelen" | "andele" => RATIO,
        "median" | "medianen" | "mode" | "typical" | "typisk" | "typiske" | "percentile" => NEVER,
        _ if w.contains("gennemsnit") || w.starts_with("average") => AVG,
        _ => return None,
    };
    Some(m)
}

/// Qualifier words and the words a `_`-separated segment of a column or
/// table the method reads must equal (whole segments, not substrings).
fn qualifier_stems(w: &str) -> Option<&'static [&'static str]> {
    let s: &[&str] = match w {
        "net" | "netto" | "nett" => &["net", "netto"],
        "gross" | "brutto" => &["gross", "brutto"],
        "vat" | "moms" | "momsen" | "momsfri" => &["vat", "moms"],
        "excl" | "excluding" | "exclusive" | "ekskl" | "eksklusiv" | "eksklusive" | "ex" => {
            &["excl", "excluding", "ekskl", "eksklusive"]
        }
        "incl" | "including" | "inclusive" | "inkl" | "inklusiv" | "inklusive" => {
            &["incl", "including", "inkl", "inklusive"]
        }
        "tax" | "taxes" | "taxed" | "pretax" | "skat" | "skatter" | "skatten" | "afgift"
        | "afgifter" => &["tax", "taxes", "skat", "afgift", "afgifter"],
        "discount" | "discounts" | "discounted" | "rabat" | "rabatter" | "rabatten" => {
            &["discount", "discounts", "rabat"]
        }
        "fee" | "fees" | "gebyr" | "gebyrer" => &["fee", "fees", "gebyr", "gebyrer"],
        "refund" | "refunds" | "refunded" | "refusion" => &["refund", "refusion"],
        "partial" | "part" | "afdrag" | "delbetaling" | "delbetalinger" => {
            &["partial", "part", "afdrag", "delbetaling"]
        }
        "adjusted" | "justeret" | "corrected" | "korrigeret" => {
            &["adjusted", "adjustment", "justeret", "korrigeret"]
        }
        _ if w.starts_with("netto") => &["net", "netto"],
        _ if w.starts_with("brutto") => &["brutto", "gross"],
        _ if w.starts_with("moms") => &["vat", "moms"],
        _ => return None,
    };
    Some(s)
}

/// Danish inflection endings of an entity word (`kunde` -> `kunder`,
/// `kunden`, `kunderne`, `kundes`).
const DA_ENDINGS: &[&str] = &[
    "", "r", "n", "s", "ns", "rne", "rnes", "er", "en", "et", "erne", "ets", "ens", "ernes", "e",
    "ne",
];

/// The schema name a word names: `(table, None)` for a table or entity
/// word, `(table, Some(column))` for a column.
fn schema_word(w: &str, schema: &Schema) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    for t in &schema.tables {
        let mut names = vec![t.name.to_ascii_lowercase()];
        if let Some(a) = &t.alias {
            names.push(a.to_ascii_lowercase());
        }
        let hit = names
            .iter()
            .any(|n| w == n || n.strip_suffix('s') == Some(w) || n.strip_suffix("es") == Some(w));
        if hit {
            out.push((t.name.clone(), None));
        }
        for c in &t.columns {
            let mut cn = vec![c.name.to_ascii_lowercase()];
            if let Some(a) = &c.alias {
                cn.push(a.to_ascii_lowercase());
            }
            if cn.iter().any(|n| n == w) {
                out.push((t.name.clone(), Some(c.name.clone())));
            }
        }
    }
    for e in &schema.entities {
        let en = e.word.to_ascii_lowercase();
        let da = e.word_da.to_lowercase();
        let en_hit = w == en || w.strip_suffix('s') == Some(en.as_str());
        let da_hit = !da.is_empty()
            && w.strip_prefix(da.as_str())
                .is_some_and(|rest| DA_ENDINGS.contains(&rest));
        if en_hit || da_hit {
            out.push((e.table.clone(), None));
        }
    }
    out
}

// ---- the template as a word / slot sequence ----

enum Tok<'a> {
    /// A fixed-text word (lower case), its sentence.
    Word(String, usize),
    /// A slot, its sentence.
    Slot(&'a Slot, usize),
}

/// Words whose dot may be an abbreviation's, not a sentence end. No common
/// word (`no`, `vs`, `etc`): a sentence must not stay open across a real
/// end (security review).
const ABBREVIATIONS: &[&str] = &[
    "kr", "ekskl", "inkl", "excl", "incl", "ca", "fx", "dvs", "bl", "nr",
];

fn tokens(t: &Template) -> Vec<Tok<'_>> {
    let mut out = Vec::new();
    let mut sentence = 0usize;
    for p in &t.parts {
        match p {
            Part::Slot(s) => out.push(Tok::Slot(s, sentence)),
            Part::Text(text) => {
                let mut cur = String::new();
                for (i, c) in text.char_indices() {
                    if c.is_alphabetic() {
                        cur.extend(c.to_lowercase());
                        continue;
                    }
                    let word_before = !cur.is_empty();
                    if word_before {
                        out.push(Tok::Word(std::mem::take(&mut cur), sentence));
                    }
                    // An abbreviation's dot (`kr. i alt`, `ekskl. moms`) ends
                    // no sentence: the word right before it is an
                    // abbreviation, and the next text of this part starts in
                    // lower case or with a digit. Before a capital, or at
                    // the end of the part, the dot ends the sentence.
                    let abbrev = c == '.'
                        && word_before
                        && matches!(out.last(), Some(Tok::Word(w, _)) if ABBREVIATIONS.contains(&w.as_str()))
                        && text
                            .get(i + c.len_utf8()..)
                            .and_then(|rest| rest.trim_start_matches(' ').chars().next())
                            .is_some_and(|n| n.is_lowercase() || n.is_ascii_digit());
                    if matches!(c, '.' | '!' | '?' | ';' | '\n') && !abbrev {
                        sentence += 1;
                    }
                }
                if !cur.is_empty() {
                    out.push(Tok::Word(cur, sentence));
                }
            }
        }
    }
    out
}

/// The cells a value slot prints (not `param`, which prints no result).
fn slot_cells(s: &Slot) -> Vec<&CellRef> {
    match s {
        Slot::Money(c, _)
        | Slot::Number(c)
        | Slot::Int(c)
        | Slot::Percent(c)
        | Slot::RatioPercent(c)
        | Slot::Round(c, _)
        | Slot::Date(c) => vec![c],
        Slot::Cmp(a, b) => vec![a, b],
        Slot::Param(_) | Slot::Rows | Slot::TotalRows | Slot::List(_) => Vec::new(),
    }
}

fn is_value_slot(s: &Slot) -> bool {
    !matches!(s, Slot::Param(_))
}

/// Bind `t` to `method` (see the module docs). `Err` is `template_slot`
/// with a short fixed reason: the planner may retry, and the checker refuses.
pub fn bind(t: &Template, method: &Validated, ctx: &BindCtx) -> Result<(), MethodError> {
    let outputs: Vec<(String, Measure, Option<ColType>, String)> = method
        .outputs
        .iter()
        .filter_map(|o| {
            o.name
                .clone()
                .map(|n| (n, measure_of(o), o.ty, o.fp.clone()))
        })
        .collect();
    if outputs.len() != method.outputs.len() {
        return Err(err("an output column has no name"));
    }
    let out_of = |col: &str| outputs.iter().find(|(n, ..)| n == col);
    let measure_at = |c: &CellRef| out_of(&c.col).map_or(Measure::Unknown, |o| o.1);

    // Q2: no FreeText value is printed.
    for (_, m, _, fp) in &outputs {
        let free = fp_columns(fp).iter().any(|(tb, cl)| {
            ctx.schema
                .column(tb, cl)
                .is_some_and(|c| c.class == ColumnClass::FreeText)
        });
        if free && !matches!(m, Measure::Count) {
            return Err(err("an output would print a free-text value"));
        }
    }

    // F-3 coverage: every output is printed by a value slot.
    let mut printed: Vec<&str> = Vec::new();
    for p in &t.parts {
        if let Part::Slot(s) = p {
            match s {
                Slot::List(cols) => printed.extend(cols.iter().map(String::as_str)),
                s => printed.extend(slot_cells(s).iter().map(|c| c.col.as_str())),
            }
        }
    }
    if outputs.iter().any(|(n, ..)| !printed.contains(&n.as_str())) {
        return Err(err("every output of the method must be printed by a slot"));
    }

    // F-10 row pairing. A slot outside list() prints row 0 as "the"
    // value, so the method must provably return one row: an aggregating
    // outermost block without GROUP BY or with no FROM (`one_row`), a
    // `LIMIT 1`, or one pinned entity with every output a column of its own
    // table and no fan-out join. Otherwise only list() prints, which keeps
    // every number on the row of its label (review B, security review).
    let ent_table = match method.entity_filters.as_slice() {
        [e] if !method.pinned_sources.is_empty() => Some(e.table.as_str()),
        _ => None,
    };
    let own_labels = outputs.iter().all(|o| {
        let cols = fp_columns(&o.3);
        o.1 == Measure::Label
            && !cols.is_empty()
            && cols.iter().all(|(t, _)| Some(t.as_str()) == ent_table)
    });
    let fan = method.joins.iter().any(|j| j.fan);
    let pinned_row = !grouped(method) && ent_table.is_some() && own_labels && !fan;
    let limit_one = matches!(method.limit, Some(LimitSpec::Literal(1)));
    let has_label = outputs.iter().any(|o| o.1 == Measure::Label);
    let one_row =
        (method.one_row && (!has_label || ent_table.is_some())) || pinned_row || limit_one;
    let needs_list = !one_row;
    for p in &t.parts {
        let Part::Slot(s) = p else { continue };
        let cells = slot_cells(s);
        if cells.iter().any(|c| c.row > 0) {
            return Err(err(
                "a numbered row is printed without its label; use list()",
            ));
        }
        if needs_list && matches!(s, Slot::Rows | Slot::TotalRows) {
            continue;
        }
        if needs_list && !cells.is_empty() {
            return Err(err("a grouped result is printed only with list()"));
        }
    }

    // F-4 units.
    for p in &t.parts {
        let Part::Slot(s) = p else { continue };
        match s {
            Slot::Percent(_) => {
                return Err(err(
                    "percent() is not allowed; a share prints with ratio_percent()",
                ))
            }
            Slot::RatioPercent(c) => {
                if measure_at(c) != Measure::Ratio {
                    return Err(err("ratio_percent() prints only a ratio output (a / b)"));
                }
            }
            Slot::Cmp(..) => {}
            Slot::List(cols) => {
                if cols
                    .iter()
                    .any(|c| out_of(c).is_some_and(|o| o.1 == Measure::Ratio))
                {
                    return Err(err("a ratio prints only with ratio_percent()"));
                }
            }
            Slot::Money(c, code) => {
                let m = measure_at(c);
                let numeric = out_of(&c.col)
                    .is_some_and(|o| matches!(o.2, Some(ColType::Integer | ColType::Real)));
                if matches!(m, Measure::Count | Measure::Ratio | Measure::Unknown) || !numeric {
                    return Err(err("money() prints only an amount, not a count or ratio"));
                }
                if let Some(code) = code {
                    if ctx.currency != Some(code.as_str()) {
                        return Err(err("the currency is not the dataset's currency"));
                    }
                }
            }
            s => {
                if slot_cells(s)
                    .iter()
                    .any(|c| measure_at(c) == Measure::Ratio)
                {
                    return Err(err("a ratio prints only with ratio_percent()"));
                }
            }
        }
    }

    // Words.
    let toks = tokens(t);
    let negated = method.subqueries.iter().any(|q| q.negated);
    let other_sql = where_sql(method);
    let (tables_read, cols_read) = names_read(method, ctx.schema);
    let segments = name_segments(&tables_read, &cols_read);
    // A top-N sort licenses `highest`/`lowest` only in a sentence that
    // prints its sort key (review C).
    let top: Option<(Measure, &str)> =
        top_n(method).and_then(|(m, k)| Some((m, outputs.get(k)?.0.as_str())));
    for (i, tok) in toks.iter().enumerate() {
        let Tok::Word(w, sent) = tok else { continue };
        let w = w.as_str();
        // Slots of the same sentence, with their position.
        let sent_slots: Vec<(usize, &Slot)> = toks
            .iter()
            .enumerate()
            .filter_map(|(j, t)| match t {
                Tok::Slot(s, x) if x == sent && is_value_slot(s) => Some((j, *s)),
                _ => None,
            })
            .collect();

        if UNIVERSAL_WORDS.contains(&w) {
            return Err(err("the answer states a quantity in words"));
        }
        if ZERO_WORDS.contains(&w) {
            let slot_before = sent_slots
                .iter()
                .any(|(j, s)| *j < i && !slot_cells(s).is_empty());
            if !(negated && slot_before) {
                return Err(err("the answer states a quantity in words"));
            }
        }
        if SCALE_WORDS.contains(&w) || SCALE_STEMS.iter().any(|s| w.contains(s)) {
            return Err(err("the answer has a scale word"));
        }
        let currency = CURRENCY_WORDS
            .iter()
            .find(|(cw, _)| *cw == w)
            .map(|(_, codes)| *codes);
        if let Some(codes) = currency {
            if !ctx.currency.is_some_and(|c| codes.contains(&c)) {
                return Err(err("the currency is not the dataset's currency"));
            }
            // Next to a slot, that slot prints an amount.
            let near = [i.checked_sub(1), Some(i + 1)];
            for j in near.into_iter().flatten() {
                if let Some(Tok::Slot(s, _)) = toks.get(j) {
                    let bad = slot_cells(s).iter().any(|c| match measure_at(c) {
                        Measure::Count | Measure::Ratio | Measure::Unknown => true,
                        Measure::Label => {
                            !matches!(out_of(&c.col).and_then(|o| o.2), Some(ColType::Real))
                        }
                        _ => false,
                    });
                    if bad || matches!(s, Slot::Rows | Slot::TotalRows) {
                        return Err(err("a currency word stands next to a count"));
                    }
                }
            }
        }
        // Danish `min` is mostly the possessive ("min kunde"): it is judged
        // as MIN only in English (security review). A Danish answer's real
        // MIN words (`mindste`, `laveste`) are still judged.
        let as_measure = if w == "min" && ctx.lang == Lang::Da {
            None
        } else {
            measure_word(w)
        };
        if let Some(kinds) = as_measure {
            let in_sentence = sent_slots.iter().any(|(_, s)| {
                slot_cells(s).iter().any(|c| kinds.contains(&measure_at(c)))
                    || matches!(s, Slot::List(cols) if cols.iter().any(|c| out_of(c).is_some_and(|o| kinds.contains(&o.1))))
            });
            let elsewhere = kinds.iter().any(|k| {
                let f = match k {
                    Measure::Sum => "sum(",
                    Measure::Avg => "avg(",
                    Measure::Count => "count(",
                    Measure::Min => "min(",
                    Measure::Max => "max(",
                    _ => return false,
                };
                let by_sort = top.is_some_and(|(m, key)| {
                    m == *k
                        && sent_slots.iter().any(|(_, s)| match s {
                            Slot::List(cols) => cols.iter().any(|c| c == key),
                            s => slot_cells(s).iter().any(|c| c.col == key),
                        })
                });
                other_sql.contains(f) || by_sort
            });
            if !(in_sentence || elsewhere) {
                return Err(err("a word names an aggregate the method does not compute"));
            }
        }
        if let Some(stems) = qualifier_stems(w) {
            let derived = segments.iter().any(|seg| stems.contains(&seg.as_str()));
            if !derived {
                return Err(err(
                    "a word qualifies an amount the method does not compute",
                ));
            }
        }
        // A measure word is judged above, not as a column name ("in total"
        // over a COUNT where `total` is also a column).
        let named = if measure_word(w).is_some() {
            Vec::new()
        } else {
            schema_word(w, ctx.schema)
        };
        if !named.is_empty() {
            let read = named.iter().any(|(tb, col)| {
                let tb = tb.to_ascii_lowercase();
                match col {
                    None => tables_read.contains(&tb),
                    Some(c) => cols_read.contains(&(tb, c.to_ascii_lowercase())),
                }
            });
            if !read {
                return Err(err("a word names data the method does not read"));
            }
        }
    }
    Ok(())
}
