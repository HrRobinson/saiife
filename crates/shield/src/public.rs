//! Plan 43 T4: public marks. A `public` column is refused when it holds names,
//! IDs or amounts; otherwise only values seen at least `k` times are listed.

use crate::classify::{
    checks, guess, id_shaped, identifier_share, looks_like_identifier, source_id_shaped,
    sqlite_err, ColumnStats,
};
use crate::error::ShieldError;
use crate::norm::{normalize, skeleton_tokens};
use crate::schema::{ColType, ColumnClass, EntitySpec, Schema, TableInfo};
use crate::source::quote_ident as quote;
use rusqlite::types::ValueRef;
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const MAX_VALUES: usize = 1000;

/// Why a `public` mark must be refused for this column, or `None`. The
/// gate (S4), first rule that holds wins:
/// 1. an ID-shaped name ([`id_shaped`]): "holds names or IDs";
/// 2. the guess is Identifier at confidence >= 0.85, or at least 20 % of
///    the sample passes an identifier check: "holds names or IDs";
/// 3. an amount name or a REAL column: "holds amounts";
/// 4. the guess is FreeText: "holds free text";
/// 5. the guess is Sensitive or Identifier at any confidence, the
///    [`UNKNOWN`](crate::classify::UNKNOWN) fallback included (owner fix-now rule, 2026-12-04):
///    [`GUESSED_SENSITIVE`] or [`GUESSED_IDENTIFIER`]. A confirmed
///    override is an approved follow-up; until then it is refused.
///
/// Only the Public and Quasi guesses pass on to the k-floor.
/// [`public_gate`] adds the entity columns; `propose` and `finish` both
/// go through it with the same seeded sample.
pub fn public_refusal(
    name: &str,
    ty: ColType,
    st: &ColumnStats,
    sample: &[String],
) -> Option<&'static str> {
    if id_shaped(name) {
        return Some("holds names or IDs");
    }
    let g = guess(name, ty, st, sample);
    if g.class == ColumnClass::Identifier && g.confidence >= 0.85 {
        return Some("holds names or IDs");
    }
    if identifier_share(sample) >= 0.2 {
        return Some("holds names or IDs");
    }
    if checks::amount_name(name) || ty == ColType::Real {
        return Some("holds amounts");
    }
    if g.class == ColumnClass::FreeText {
        return Some("holds free text");
    }
    match g.class {
        ColumnClass::Sensitive => Some(GUESSED_SENSITIVE),
        ColumnClass::Identifier => Some(GUESSED_IDENTIFIER),
        _ => None,
    }
}

/// The refusal of a column guessed Sensitive (rule 5 of
/// [`public_refusal`]); read after "cannot be public: it".
pub const GUESSED_SENSITIVE: &str =
    "was guessed sensitive (a confirmed override to allow this is planned)";

/// The refusal of a column guessed Identifier below 0.85 (rule 5 of
/// [`public_refusal`]); read after "cannot be public: it".
pub const GUESSED_IDENTIFIER: &str =
    "was guessed an identifier (a confirmed override to allow this is planned)";

/// C1 (spec §2.1.2): an entity's key or name column, or a foreign key
/// named `<entity table stem>_id`, is never public.
pub(crate) fn entity_column(entities: &[EntitySpec], table: &str, column: &str) -> bool {
    let col = column.to_lowercase();
    entities.iter().any(|e| {
        if e.table == table && (e.key == column || e.names.iter().any(|n| n == column)) {
            return true;
        }
        let t = e.table.to_lowercase();
        let mut stems = vec![t.clone(), normalize(&e.word).replace(' ', "_")];
        stems.extend(t.strip_suffix("es").map(str::to_string));
        stems.extend(t.strip_suffix('s').map(str::to_string));
        stems
            .iter()
            .any(|s| !s.is_empty() && col == format!("{s}_id"))
    })
}

/// S4: the one public gate. The source name (R-22: `CustomerID`, which
/// the snapshot calls `customerid`) through [`source_id_shaped`], then
/// [`public_refusal`], then the policy's entity columns (`propose` has no
/// policy yet and passes none).
pub(crate) fn public_gate(
    entities: &[EntitySpec],
    table: &str,
    name: &str,
    source: Option<&str>,
    ty: ColType,
    st: &ColumnStats,
    sample: &[String],
) -> Option<&'static str> {
    if source.is_some_and(source_id_shaped) {
        return Some("holds names or IDs");
    }
    public_refusal(name, ty, st, sample).or_else(|| {
        entity_column(entities, table, name).then_some("an entity's key or name column")
    })
}

/// R48-8 (plan 48 T3): why `table.column` of a built snapshot may not be
/// made `public` after init, or `None`: the same gate as [`public_gate`]
/// (with the schema's entity columns), over the column's stats and a fresh
/// sample read from `conn`. A column the schema lacks is refused too.
pub fn snapshot_public_refusal(
    conn: &Connection,
    schema: &Schema,
    table: &str,
    column: &str,
) -> Result<Option<&'static str>, ShieldError> {
    let ty = schema
        .tables
        .iter()
        .find(|t| t.name == table)
        .and_then(|t| t.columns.iter().find(|c| c.name == column))
        .map(|c| c.ty)
        .ok_or(ShieldError::Corrupt("no such column in the dataset"))?;
    let st = crate::classify::stats(conn, table, column, ty)?;
    let sample = crate::classify::sample(conn, table, column)?;
    Ok(public_gate(
        &schema.entities,
        table,
        column,
        None,
        ty,
        &st,
        &sample,
    ))
}

/// I4 (owner ruling): why a table's frequency floors cannot be counted.
pub const NO_IDENTIFIER: &str = "holds personal data but no column identifies the person; \
                                 choose the column that identifies the person";

/// How the frequency floors of one table count people: an SQL aggregate
/// over the table's rows, made only by [`people_count`] (or
/// [`PeopleCount::rows`] for a table without personal data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeopleCount(String);

impl PeopleCount {
    /// `COUNT(*)`: for a table that holds no personal data.
    pub fn rows() -> PeopleCount {
        PeopleCount("COUNT(*)".to_string())
    }

    /// The aggregate, for `SELECT v, <it> ... GROUP BY v`.
    pub fn sql(&self) -> &str {
        &self.0
    }
}

/// A part of a person's own name (`first_name`, `efternavn`, `name`,
/// ...), exact names only: `product_name` or `company_name` is not one.
/// Two people can share a part, so the parts count together, as a full
/// name, never one by one.
pub fn person_name_part(n: &str) -> bool {
    const PARTS: &[&str] = &[
        "name",
        "navn",
        "first_name",
        "last_name",
        "full_name",
        "middle_name",
        "given_name",
        "surname",
        "fornavn",
        "efternavn",
        "mellemnavn",
        "fulde_navn",
    ];
    PARTS.contains(&n.to_ascii_lowercase().as_str())
}

/// I4 (owner ruling), the one counting rule of every frequency floor (the
/// index's k-floor, `public_values`, the wizard's preview).
/// - With an EntitySpec: distinct entity keys (R-14).
/// - Else the smallest of these candidates' distinct counts: each
///   Identifier column that is not a part of a person's name, each FK
///   column of a declared join (`links`), and the full name (the person
///   name parts of class Identifier together, NULLs ignored). The
///   smallest, not one composite of everything: a per-row `order_id`
///   beside `customer_id` or a name must not count every order as a
///   person, and every extra candidate can only lower the count, which
///   keeps more values rare (fails closed). A value of a candidate column
///   counts as 1 in its own group: an identifier is never common. TEXT
///   values compare after `lower(trim(..))`, so `S@x.dk` and `s@x.dk ` are
///   one person (SQLite's `lower` folds ASCII only: `Ø`/`ø` stay two,
///   an overcount of at most the spellings).
/// - No candidate, but personal data (a Quasi column): refused with
///   [`NO_IDENTIFIER`].
/// - Else (no Identifier, Quasi or link: no personal data) rows.
///
/// Known limit: a table whose only identifier is a per-row id
/// (`order_id`) beside quasi columns counts rows; the wizard (plan 48)
/// must ask for the column that identifies the person.
pub fn people_count(
    t: &TableInfo,
    entity_key: Option<&str>,
    links: &[&str],
) -> Result<PeopleCount, ShieldError> {
    if let Some(k) = entity_key {
        return Ok(PeopleCount(format!("COUNT(DISTINCT {})", quote(k))));
    }
    let value = |name: &str| -> String {
        let q = quote(name);
        match t.columns.iter().find(|c| c.name == name).map(|c| c.ty) {
            Some(ColType::Text) => format!("lower(trim({q}))"),
            _ => q,
        }
    };
    let ident: Vec<&str> = t
        .columns
        .iter()
        .filter(|c| c.class == ColumnClass::Identifier)
        .map(|c| c.name.as_str())
        .collect();
    let mut cands: Vec<String> = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for c in ident.iter().filter(|c| !person_name_part(c)).chain(links) {
        if !seen.contains(c) {
            seen.push(c);
            cands.push(format!("COUNT(DISTINCT {})", value(c)));
        }
    }
    let names: Vec<&str> = ident
        .iter()
        .copied()
        .filter(|c| person_name_part(c) && !seen.contains(c))
        .collect();
    match names.len() {
        0 => {}
        1 => cands.push(format!("COUNT(DISTINCT {})", value(names[0]))),
        _ => {
            // `quote()` renders each value as an SQL literal, so the
            // joined text is unambiguous; all NULL is no name at all.
            let all_null = names
                .iter()
                .map(|n| format!("{} IS NULL", quote(n)))
                .collect::<Vec<_>>()
                .join(" AND ");
            let joined = names
                .iter()
                .map(|n| format!("quote({})", value(n)))
                .collect::<Vec<_>>()
                .join(" || ',' || ");
            cands.push(format!(
                "COUNT(DISTINCT CASE WHEN {all_null} THEN NULL ELSE {joined} END)"
            ));
        }
    }
    match cands.len() {
        0 => {}
        1 => return Ok(PeopleCount(cands.remove(0))),
        _ => return Ok(PeopleCount(format!("MIN({})", cands.join(", ")))),
    }
    if t.columns.iter().any(|c| c.class == ColumnClass::Quasi) {
        return Err(ShieldError::Source {
            file: "policy".into(),
            table: Some(t.name.clone()),
            column: None,
            row: None,
            why: NO_IDENTIFIER,
        });
    }
    Ok(PeopleCount::rows())
}

/// [`people_count`] for a schema table: its EntitySpec key and the FK
/// columns of the schema's joins.
pub fn table_people_count(schema: &Schema, table: &str) -> Result<PeopleCount, ShieldError> {
    let t = schema.table(table).ok_or(ShieldError::Corrupt(
        "the schema does not match the snapshot",
    ))?;
    let links: Vec<&str> = schema
        .joins
        .iter()
        .filter(|j| j.table == table)
        .map(|j| j.column.as_str())
        .collect();
    people_count(t, schema.entity_for(table).map(|e| e.key.as_str()), &links)
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PublicValues {
    /// R-18: `table.column`, in a proposal and in the manifest alike.
    pub column: String,
    pub passing: Vec<String>,
    pub total_distinct: u64,
}

fn refuse(table: &str, column: &str, why: &'static str) -> ShieldError {
    ShieldError::Source {
        file: "snapshot".into(),
        table: Some(table.into()),
        column: Some(column.into()),
        row: None,
        why,
    }
}

/// What a column of person values holds, for [`KnownPeople`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NameRole {
    /// A whole identifying value: an email, a CPR, a full name.
    Whole,
    /// A first (or middle) name: one part of a full name.
    First,
    /// A last name: one part of a full name.
    Last,
}

/// One SQL text expression over one table that yields person values.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NameSource {
    table: String,
    expr: String,
    role: NameRole,
}

/// Red-team F-1: where a dataset keeps its people's identifying values, so
/// [`public_values`] can drop a candidate value that holds one. Built from
/// the classes, the column names and the entities ([`KnownPeople::new`]),
/// TEXT columns only:
/// - a column whose name says it holds a person's name ([`name_role`],
///   [`person_name_part`]), whatever its class: a full-name column
///   (`name`, `navn`, `full_name`, `fulde_navn`) holds whole values, a
///   first, middle or last name column holds name parts;
/// - every other column that is not Public and at least as strict as
///   Identifier (Identifier, FreeText, Sensitive), whatever its name
///   (`col_7`): whole values;
/// - the full name of an entity (its `names` columns joined) or of a table
///   with a first- and a last-name column: whole values; an entity's first
///   and last `names` are name parts too.
///
/// Name parts drop a candidate only together (a first name and a last name
/// of the dataset at two places of the candidate): one rare name part
/// alone, such as the surname `Open`, does not drop the status `open`
/// (M1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownPeople {
    sources: Vec<NameSource>,
}

/// The role a column's name gives it, or `None` when the name says nothing.
fn name_role(column: &str) -> Option<NameRole> {
    match column.to_ascii_lowercase().as_str() {
        "name" | "navn" | "full_name" | "fulde_navn" => Some(NameRole::Whole),
        "first_name" | "given_name" | "fornavn" | "middle_name" | "mellemnavn" => {
            Some(NameRole::First)
        }
        "last_name" | "surname" | "efternavn" => Some(NameRole::Last),
        // Any other part [`person_name_part`] knows counts as a part.
        c if person_name_part(c) => Some(NameRole::First),
        _ => None,
    }
}

impl KnownPeople {
    /// The name sources of `tables` (their classes and column names) and
    /// `entities`.
    pub fn new(tables: &[TableInfo], entities: &[EntitySpec]) -> KnownPeople {
        let mut sources: Vec<NameSource> = Vec::new();
        let mut add = |table: &str, expr: String, role: NameRole| {
            let s = NameSource {
                table: table.to_string(),
                expr,
                role,
            };
            if !sources.contains(&s) {
                sources.push(s);
            }
        };
        let full = |cols: &[&str]| {
            cols.iter()
                .map(|c| format!("coalesce(CAST({} AS TEXT), '')", quote(c)))
                .collect::<Vec<_>>()
                .join(" || ' ' || ")
        };
        let strict = ColumnClass::Identifier.strictness();
        for t in tables {
            let text = |c: &str| {
                t.columns
                    .iter()
                    .any(|x| x.name == c && x.ty == ColType::Text)
            };
            let mut firsts: Vec<&str> = Vec::new();
            let mut lasts: Vec<&str> = Vec::new();
            for c in t.columns.iter().filter(|c| c.ty == ColType::Text) {
                let role = match name_role(&c.name) {
                    Some(r) => r,
                    None if c.class != ColumnClass::Public && c.class.strictness() >= strict => {
                        NameRole::Whole
                    }
                    None => continue,
                };
                match role {
                    NameRole::First => firsts.push(c.name.as_str()),
                    NameRole::Last => lasts.push(c.name.as_str()),
                    NameRole::Whole => {}
                }
                add(&t.name, format!("CAST({} AS TEXT)", quote(&c.name)), role);
            }
            if let Some(e) = entities.iter().find(|e| e.table == t.name) {
                let names: Vec<&str> = e
                    .names
                    .iter()
                    .map(String::as_str)
                    .filter(|n| text(n))
                    .collect();
                if let [only] = names.as_slice() {
                    add(
                        &t.name,
                        format!("CAST({} AS TEXT)", quote(only)),
                        NameRole::Whole,
                    );
                }
                if let (Some(f), Some(l)) = (names.first(), names.last()) {
                    if names.len() > 1 {
                        add(&t.name, full(&names), NameRole::Whole);
                        add(
                            &t.name,
                            format!("CAST({} AS TEXT)", quote(f)),
                            NameRole::First,
                        );
                        add(
                            &t.name,
                            format!("CAST({} AS TEXT)", quote(l)),
                            NameRole::Last,
                        );
                    }
                }
            }
            for f in &firsts {
                for l in &lasts {
                    add(&t.name, full(&[f, l]), NameRole::Whole);
                }
            }
        }
        KnownPeople { sources }
    }

    /// [`KnownPeople::new`] over a schema's tables and entities.
    pub fn of_schema(schema: &Schema) -> KnownPeople {
        KnownPeople::new(&schema.tables, &schema.entities)
    }
}

/// The most skeleton tokens a candidate may have and still be screened;
/// a longer one is dropped (fail closed: no category is that long).
const MAX_CANDIDATE_TOKENS: usize = 32;

/// A token run in order and sorted (order-free), each joined by a space.
fn run_keys(run: &[String]) -> [String; 2] {
    let mut sorted = run.to_vec();
    sorted.sort_unstable();
    [run.join(" "), sorted.join(" ")]
}

/// The built-in first names (both sides of the nickname table), as
/// skeleton tokens. `None` if the compiled-in table does not parse (fail
/// closed: the caller then drops every candidate of two or more tokens).
fn builtin_first_names() -> Option<&'static HashSet<String>> {
    static NAMES: OnceLock<Option<HashSet<String>>> = OnceLock::new();
    NAMES
        .get_or_init(|| {
            let pairs = crate::nicknames::pairs().ok()?;
            let mut set = HashSet::new();
            for (a, b) in pairs {
                for n in [a, b] {
                    if let [one] = skeleton_tokens(n).as_slice() {
                        set.insert(one.clone());
                    }
                }
            }
            Some(set)
        })
        .as_ref()
}

/// Red-team F-1: `passing` without the values that hold, or look like, a
/// person's identifying value. Matching is on look-alike skeleton tokens
/// ([`crate::norm::skeleton_tokens`]), at the token level and again with
/// digits trimmed off each token, so titles, extra words, punctuation and
/// digit suffixes do not hide a name. A value
/// with a letter is dropped when:
/// - any contiguous run of its tokens (in order or order-free) equals a
///   whole value of `people` (an email, a CPR, a full name, a cell of an
///   Identifier, FreeText or Sensitive column);
/// - it has two or more tokens and one of them is a built-in first name;
/// - it has a first name and a last name of the dataset at two different
///   tokens;
/// - it has more than [`MAX_CANDIDATE_TOKENS`] tokens.
///
/// One streaming pass per source; nothing is kept but the candidates' keys
/// and the name-part tokens they hold.
fn drop_people(
    conn: &Connection,
    people: &KnownPeople,
    passing: Vec<String>,
) -> Result<Vec<String>, ShieldError> {
    let firsts_builtin = builtin_first_names();
    let mut drop = vec![false; passing.len()];
    // Every contiguous token run of every candidate, by its two keys.
    let mut runs: HashMap<String, Vec<usize>> = HashMap::new();
    // The tokens of each candidate of two or more tokens.
    let mut multi: Vec<(usize, Vec<String>)> = Vec::new();
    let mut max_len = 0usize;
    for (i, v) in passing.iter().enumerate() {
        if !v.chars().any(char::is_alphabetic) {
            continue;
        }
        let toks = skeleton_tokens(v);
        if toks.is_empty() {
            continue;
        }
        if toks.len() > MAX_CANDIDATE_TOKENS {
            drop[i] = true;
            continue;
        }
        max_len = max_len.max(v.chars().count());
        // The tokens with digits trimmed off their ends (`jensen2` is
        // `jensen`; a token of digits only stays), so a digit suffix does
        // not hide a name.
        let bare: Vec<String> = toks
            .iter()
            .map(|t| {
                let s = t.trim_matches(|c: char| c.is_ascii_digit());
                if s.is_empty() {
                    t.clone()
                } else {
                    s.to_string()
                }
            })
            .collect();
        for form in [&toks, &bare] {
            for a in 0..form.len() {
                for b in a + 1..=form.len() {
                    for key in run_keys(&form[a..b]) {
                        let ix = runs.entry(key).or_default();
                        if !ix.contains(&i) {
                            ix.push(i);
                        }
                    }
                }
            }
        }
        if bare.len() > 1 {
            match firsts_builtin {
                Some(set) if !bare.iter().any(|t| set.contains(t)) => multi.push((i, bare)),
                _ => drop[i] = true,
            }
        }
    }
    let part_tokens: HashSet<&str> = multi
        .iter()
        .flat_map(|(_, toks)| toks.iter().map(String::as_str))
        .collect();
    let mut first_hit: HashSet<String> = HashSet::new();
    let mut last_hit: HashSet<String> = HashSet::new();
    // A known value inside a candidate is at most about as long as the
    // candidate; a raw value can be longer than its skeleton (`aa`, `ae`,
    // punctuation), so the SQL length filter is generous.
    let hi = (max_len * 3 + 8) as i64;
    for src in &people.sources {
        let wanted = match src.role {
            NameRole::Whole => !runs.is_empty(),
            NameRole::First | NameRole::Last => !part_tokens.is_empty(),
        };
        if !wanted {
            continue;
        }
        let sql = format!(
            "SELECT {e} FROM {t} WHERE {e} IS NOT NULL AND length({e}) BETWEEN 1 AND ?1",
            e = src.expr,
            t = quote(&src.table)
        );
        let mut st = conn.prepare(&sql).map_err(|_| sqlite_err())?;
        let mut rows = st.query([hi]).map_err(|_| sqlite_err())?;
        while let Some(r) = rows.next().map_err(|_| sqlite_err())? {
            let ValueRef::Text(b) = r.get_ref(0).map_err(|_| sqlite_err())? else {
                continue;
            };
            let toks = skeleton_tokens(&String::from_utf8_lossy(b));
            if toks.is_empty() {
                continue;
            }
            match src.role {
                NameRole::Whole => {
                    for key in run_keys(&toks) {
                        if let Some(ix) = runs.get(&key) {
                            for &i in ix {
                                drop[i] = true;
                            }
                        }
                    }
                }
                NameRole::First | NameRole::Last => {
                    let hit = if src.role == NameRole::First {
                        &mut first_hit
                    } else {
                        &mut last_hit
                    };
                    for t in toks {
                        if part_tokens.contains(t.as_str()) {
                            hit.insert(t);
                        }
                    }
                }
            }
        }
    }
    for (i, toks) in &multi {
        let pair = toks.iter().enumerate().any(|(a, f)| {
            first_hit.contains(f)
                && toks
                    .iter()
                    .enumerate()
                    .any(|(b, l)| a != b && last_hit.contains(l))
        });
        if pair {
            drop[*i] = true;
        }
    }
    Ok(passing
        .into_iter()
        .zip(drop)
        .filter_map(|(v, d)| (!d).then_some(v))
        .collect())
}

/// The values held by at least `k` people (`count`, from [`people_count`]),
/// as text, in memory only. More than 1000 of them is not a category: the
/// mark is refused with a fixed reason. The caller runs `public_refusal`
/// first; the name check here is a backstop.
///
/// Red-team F-1: a name is never a public value (spec §2.2.5 allow-lists
/// public values, so the guard is here, at the mark). A value that is, or
/// looks like, a person's identifying value is dropped from `passing` (see
/// [`KnownPeople`] and `drop_people`); it stays a hidden value, so the
/// envelope never carries it and the firewall never allow-lists it. The
/// daemon also runs the name detector over the passing values before a
/// build goes live (ruling P47-6) and refuses the build on a person span.
pub fn public_values(
    conn: &Connection,
    table: &str,
    column: &str,
    k: u32,
    count: &PeopleCount,
    known: &KnownPeople,
) -> Result<PublicValues, ShieldError> {
    if checks::amount_name(column) {
        return Err(refuse(table, column, "holds amounts"));
    }
    let name_guess = guess(
        column,
        ColType::Text,
        &ColumnStats {
            rows: 0,
            non_null: 0,
            distinct: 0,
            max_len: 0,
            numeric: false,
        },
        &[],
    );
    if name_guess.class == ColumnClass::Identifier || id_shaped(column) {
        return Err(refuse(table, column, "holds names or IDs"));
    }
    let (t, c) = (quote(table), quote(column));
    let total_distinct: i64 = conn
        .query_row(&format!("SELECT COUNT(DISTINCT {c}) FROM {t}"), [], |r| {
            r.get(0)
        })
        .map_err(|_| sqlite_err())?;
    let people = count.sql();
    let sql = format!(
        "SELECT CAST({c} AS TEXT) FROM {t} WHERE {c} IS NOT NULL \
         GROUP BY {c} HAVING {people} >= ?1 ORDER BY {c} LIMIT ?2"
    );
    let mut st = conn.prepare(&sql).map_err(|_| sqlite_err())?;
    let rows = st
        .query_map([i64::from(k), MAX_VALUES as i64 + 1], |r| {
            r.get::<_, String>(0)
        })
        .map_err(|_| sqlite_err())?;
    let passing = rows
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| sqlite_err())?;
    if passing.len() > MAX_VALUES {
        return Err(refuse(table, column, "too many values to be a category"));
    }
    if passing.iter().any(|v| looks_like_identifier(v)) {
        return Err(refuse(
            table,
            column,
            "a value looks like a name, ID or contact detail",
        ));
    }
    // Plan 49 review round 4: a value out of the firewall's text form (an
    // NBSP, `½`, `m²`, a soft hyphen) would block the envelope whenever it
    // is drawn as a synthetic value: it is never passing.
    let passing = passing
        .into_iter()
        .filter(|v| crate::lang::text_form_bad(v).is_none())
        .collect();
    let passing = drop_people(conn, known, passing)?;
    Ok(PublicValues {
        column: format!("{table}.{column}"),
        passing,
        total_distinct: total_distinct.max(0) as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::ColumnInfo;

    fn table(cols: &[(&str, ColumnClass)]) -> TableInfo {
        TableInfo {
            name: "t".into(),
            alias: None,
            rows: 0,
            columns: cols
                .iter()
                .map(|(n, c)| ColumnInfo {
                    name: (*n).into(),
                    ty: ColType::Text,
                    class: *c,
                    alias: None,
                })
                .collect(),
        }
    }

    /// I4: the one counting rule, case by case (`table` gives TEXT columns).
    #[test]
    fn people_count_rules() {
        use ColumnClass::*;
        let sql = |t: &TableInfo, key: Option<&str>, links: &[&str]| {
            people_count(t, key, links).map(|c| c.sql().to_string())
        };
        let cust = table(&[("id", Identifier), ("name", Identifier), ("city", Quasi)]);
        assert_eq!(
            sql(&cust, Some("id"), &[]).unwrap(),
            "COUNT(DISTINCT \"id\")"
        );
        // Every candidate in one MIN: the ids and the name.
        assert_eq!(
            sql(&cust, None, &[]).unwrap(),
            "MIN(COUNT(DISTINCT lower(trim(\"id\"))), \
             COUNT(DISTINCT lower(trim(\"name\"))))"
        );
        let orders = table(&[
            ("order_id", Identifier),
            ("product_name", Identifier),
            ("first_name", Identifier),
            ("last_name", Identifier),
            ("city", Quasi),
        ]);
        assert_eq!(
            sql(&orders, None, &["customer_id"]).unwrap(),
            "MIN(COUNT(DISTINCT lower(trim(\"order_id\"))), \
             COUNT(DISTINCT lower(trim(\"product_name\"))), \
             COUNT(DISTINCT \"customer_id\"), \
             COUNT(DISTINCT CASE WHEN \"first_name\" IS NULL AND \"last_name\" IS NULL \
             THEN NULL ELSE quote(lower(trim(\"first_name\"))) || ',' || \
             quote(lower(trim(\"last_name\"))) END))"
        );
        // A link alone is enough.
        let visits = table(&[("customer_id", Sensitive), ("city", Quasi)]);
        assert_eq!(
            sql(&visits, None, &["customer_id"]).unwrap(),
            "COUNT(DISTINCT lower(trim(\"customer_id\")))"
        );
        let e = people_count(&visits, None, &[]).unwrap_err();
        assert!(matches!(
            e,
            ShieldError::Source {
                why: NO_IDENTIFIER,
                ..
            }
        ));
        // No personal data: rows.
        let plain = table(&[("status", Public), ("amount", Sensitive), ("n", FreeText)]);
        assert_eq!(sql(&plain, None, &[]).unwrap(), "COUNT(*)");
        assert_eq!(PeopleCount::rows().sql(), "COUNT(*)");
    }

    /// C1 (review): with only a per-row id and a name, the name keeps a
    /// repeat customer one person; case and spaces do not split one.
    #[test]
    fn per_row_id_does_not_count_orders_as_people() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE t (order_id TEXT, name TEXT, email TEXT, city TEXT);
             INSERT INTO t VALUES ('1', 'Søren Ærø', 'S@x.dk', 'Ærøskøbing'),
                                  ('2', 'Søren Ærø', 's@x.dk ', 'Ærøskøbing'),
                                  ('3', 'Søren Ærø', NULL, 'Ærøskøbing');",
        )
        .unwrap();
        use ColumnClass::*;
        let t = table(&[
            ("order_id", Identifier),
            ("name", Identifier),
            ("city", Quasi),
        ]);
        let count = people_count(&t, None, &[]).unwrap();
        let n: i64 = c
            .query_row(
                &format!("SELECT {} FROM t GROUP BY city", count.sql()),
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 1);
        let t = table(&[
            ("order_id", Identifier),
            ("email", Identifier),
            ("city", Quasi),
        ]);
        let count = people_count(&t, None, &[]).unwrap();
        let n: i64 = c
            .query_row(
                &format!("SELECT {} FROM t GROUP BY city", count.sql()),
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 1, "one email in two spellings; NULL is nobody");
    }

    /// The composite never merges two different name pairs.
    #[test]
    fn composite_names_do_not_collide() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE t (first_name TEXT, last_name TEXT, s TEXT);
             INSERT INTO t VALUES ('x,y', 'z', 's'), ('x', 'y,z', 's'),
                                  ('x''', 'y', 's'), ('x', NULL, 's'),
                                  (NULL, 'x', 's'), (NULL, NULL, 's');",
        )
        .unwrap();
        let t = TableInfo {
            name: "t".into(),
            alias: None,
            rows: 0,
            columns: ["first_name", "last_name"]
                .iter()
                .map(|n| crate::schema::ColumnInfo {
                    name: (*n).into(),
                    ty: ColType::Text,
                    class: ColumnClass::Identifier,
                    alias: None,
                })
                .chain(std::iter::once(crate::schema::ColumnInfo {
                    name: "s".into(),
                    ty: ColType::Text,
                    class: ColumnClass::Public,
                    alias: None,
                }))
                .collect(),
        };
        let count = people_count(&t, None, &[]).unwrap();
        let n: i64 = c
            .query_row(&format!("SELECT {} FROM t", count.sql()), [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 5, "all-NULL is nobody; every other pair is distinct");
    }
}
