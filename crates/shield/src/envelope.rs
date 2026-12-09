//! Plan 44 T5: the typed cloud envelope of exact mode (spec §2.2.5,
//! §2.3.1).
//!
//! Every part is typed: the schema as cloud names, row bands, types and
//! classes; the k-floor public values; the synthetic rows; the parameterized
//! question with its parameter types and entity stand-ins; the context of
//! earlier turns; an optional retry. Nothing here holds a real value: the
//! parameters' bounds and displays stay in the [`Draft`].
//!
//! [`Envelope::canonical`] is the only encoding: JSON with every object's
//! keys sorted (bytewise) and no whitespace. The same bytes are hashed
//! ([`Envelope::sha256`]), scanned (`Firewall::check_bytes`), written to
//! the outbox and sent (plan 47), so a field order change between hashing
//! and sending is impossible. The writer sorts keys itself: it does not
//! depend on `serde_json`'s map order (the workspace turns on
//! `preserve_order` for another crate).
//!
//! `build_envelope` writes no file and does not touch the session's turns:
//! the caller pushes the turn after the firewall passed (plan 48).

use crate::plan::ContextParam;
use crate::public::PublicValues;
use crate::question::Draft;
use crate::schema::{
    rows_band, Bound, ColType, ColumnClass, Lang, Param, ParamType, RowKey, Schema,
};
use crate::session::{ContextEntity, Session, Turn};
use crate::sql::{ErrorClass, MethodError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;

/// The envelope kind (plan 44 fixed values).
pub const ENVELOPE_KIND: &str = "saiife-blind-plan";
/// The envelope version.
pub const ENVELOPE_VERSION: u32 = 1;

/// Synthetic rows: cloud table name -> rows of cloud column name -> value.
pub type SyntheticRows = BTreeMap<String, Vec<BTreeMap<String, Value>>>;

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub v: u32,
    pub kind: String,
    pub lang: Lang,
    pub schema: CloudSchema,
    pub synthetic: SyntheticRows,
    pub question: String,
    pub params: Vec<CloudParam>,
    pub context: Vec<CloudTurn>,
    pub retry: Option<Retry>,
    pub list_cap: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudSchema {
    pub tables: Vec<CloudTable>,
    /// The key relations a method may join on, by cloud names (plan 48 C1,
    /// ruling P47-28). Left out of the bytes when empty, so a schema
    /// without joins hashes as it did before this field existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub joins: Vec<CloudJoin>,
}

/// One key relation ([`crate::schema::KeyJoin`]) as the cloud sees it:
/// every name is the cloud name (the alias if there is one). The column
/// `table.column` holds keys of `entity.key`: an entity key or a declared
/// row key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudJoin {
    /// The entity's cloud table and the cloud name of its key column.
    pub entity: String,
    pub key: String,
    /// The FK side: another cloud table and its INTEGER column.
    pub table: String,
    pub column: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudTable {
    pub name: String,
    /// The row count as a band ([`rows_band`]).
    pub rows: String,
    pub columns: Vec<CloudColumn>,
    /// The entity word (English) when the table is an entity.
    pub entity: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudColumn {
    pub name: String,
    pub ty: ColType,
    pub class: ColumnClass,
    /// A `public` column's k-floor values only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudParam {
    /// `p1`, `p2`, ...
    pub name: String,
    /// The type tag: `entity`, `amount`, `integer`, `percent`, `date`,
    /// `date_range` or `text`; an entity may name its cloud table
    /// (`entity:<table>`) and a text its cloud column
    /// (`text:<table>.<column>`).
    pub ty: String,
    /// The entity's stand-in (R44-4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudTurn {
    /// The earlier parameterized question.
    pub question: String,
    pub params: Vec<CloudParam>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retry {
    /// [`method_sha256`] of the method the planner sent before (plan 48
    /// C1, ruling R-C11): the method text itself never goes back out.
    pub previous_method_sha256: String,
    /// A plan 45 R45-8 planner class, optionally one space and a cloud name.
    pub error_class: String,
}

impl Retry {
    /// The retry after `previous_method` (the method text as the daemon
    /// received it from the planner) failed with `error_class`. Only the
    /// method's hash is kept. The caller gives the firewall the same
    /// [`method_sha256`] of the method it received, never this field.
    pub fn new(previous_method: &str, error_class: &str) -> Retry {
        Retry {
            previous_method_sha256: method_sha256(previous_method),
            error_class: error_class.to_string(),
        }
    }
}

/// What a sent envelope held, for the audit record (plan 47).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentSummary {
    pub tables: usize,
    pub synthetic_rows: usize,
    pub params: usize,
    /// Counted, not assumed: the pattern hits (email, phone, IBAN, CPR,
    /// birth date) the firewall's index-free scans find in the envelope.
    /// 0 for every envelope that passed the firewall in exact mode.
    pub personal_values: usize,
}

/// The envelope prints counts and fixed fields only: a blocked envelope
/// may hold what the firewall found.
impl fmt::Debug for Envelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Envelope")
            .field("v", &self.v)
            .field("lang", &self.lang)
            .field("tables", &self.schema.tables.len())
            .field("params", &self.params.len())
            .field("context", &self.context.len())
            .field("retry", &self.retry.is_some())
            .field("list_cap", &self.list_cap)
            .finish_non_exhaustive()
    }
}

/// The type tag of a parameter, with cloud names only.
fn param_tag(schema: &Schema, ty: &ParamType) -> String {
    match ty {
        ParamType::Entity { table, .. } => {
            format!("entity:{}", schema.cloud_name(table, None))
        }
        ParamType::Text { table, column } => format!(
            "text:{}.{}",
            schema.cloud_name(table, None),
            schema.cloud_name(table, Some(column))
        ),
        ParamType::Amount => "amount".into(),
        ParamType::Integer => "integer".into(),
        ParamType::Percent => "percent".into(),
        ParamType::Date => "date".into(),
        ParamType::DateRange => "date_range".into(),
        ParamType::Phrase => "phrase".into(),
    }
}

/// The declared row keys (plan 51 R51-1) by cloud names, for the
/// firewall's [`crate::firewall::Expected::row_keys`]: a join's key side
/// that is no entity must be one of them. Built from the caller's schema,
/// never from an envelope, and never sent (the envelope carries only the
/// joins).
pub fn cloud_row_keys(schema: &Schema) -> Vec<RowKey> {
    schema
        .row_keys
        .iter()
        .map(|k| RowKey {
            table: schema.cloud_name(&k.table, None),
            column: schema.cloud_name(&k.table, Some(&k.column)),
        })
        .collect()
}

/// The schema part of every envelope of a dataset: the one builder, used by
/// [`build_envelope`] and by the caller that hashes it for the firewall
/// ([`schema_sha256`], ruling P-26). Cloud names, row bands, types,
/// classes, each public column's k-floor list as `public_values` gives it,
/// the English entity word, and the key relations by cloud names (the
/// schema's joins; a schema without stored joins gets the C-G1 ones, as
/// the validator does), sorted, without duplicates.
pub fn cloud_schema(schema: &Schema, public: &[PublicValues]) -> CloudSchema {
    let tables = schema
        .tables
        .iter()
        .map(|t| CloudTable {
            name: schema.cloud_name(&t.name, None),
            rows: rows_band(t.rows),
            columns: t
                .columns
                .iter()
                .map(|c| CloudColumn {
                    name: schema.cloud_name(&t.name, Some(&c.name)),
                    ty: c.ty,
                    class: c.class,
                    values: (c.class == ColumnClass::Public)
                        .then(|| {
                            let key = format!("{}.{}", t.name, c.name);
                            public
                                .iter()
                                .find(|p| p.column == key)
                                .map(|p| p.passing.clone())
                        })
                        .flatten(),
                })
                .collect(),
            entity: schema.entity_for(&t.name).map(|e| e.word.clone()),
        })
        .collect();
    let keyed = if schema.joins.is_empty() {
        schema.conventional_joins()
    } else {
        schema.joins.clone()
    };
    let mut joins: Vec<CloudJoin> = keyed
        .iter()
        .map(|j| CloudJoin {
            entity: schema.cloud_name(&j.entity, None),
            key: schema.cloud_name(&j.entity, Some(&j.key)),
            table: schema.cloud_name(&j.table, None),
            column: schema.cloud_name(&j.table, Some(&j.column)),
        })
        .collect();
    joins.sort();
    joins.dedup();
    CloudSchema { tables, joins }
}

/// Builds the envelope of a draft. An entity parameter gets its session
/// stand-in when it is bound to exactly one key; otherwise it has no symbol
/// and the firewall refuses the envelope (`bad_part`). The context is the
/// session's last turns (at most 10), each entity typed by its cloud table
/// when the session can still reverse the symbol.
pub fn build_envelope(
    d: &Draft,
    session: &mut Session,
    schema: &Schema,
    public: &[PublicValues],
    synthetic: SyntheticRows,
    list_cap: u32,
    retry: Option<Retry>,
) -> Envelope {
    let schema_part = cloud_schema(schema, public);

    let mut params = Vec::with_capacity(d.params.len());
    for p in &d.params {
        let symbol = match (&p.ty, &p.bound) {
            (ParamType::Entity { table, word }, Some(Bound::Keys(keys))) if keys.len() == 1 => {
                let w = schema
                    .entity_for(table)
                    .map_or(word.as_str(), |e| e.word.as_str())
                    .to_string();
                Some(session.symbol_for(&w, table, keys[0]))
            }
            _ => None,
        };
        params.push(CloudParam {
            name: p.name.clone(),
            ty: param_tag(schema, &p.ty),
            symbol,
        });
    }

    let context = session
        .turns
        .iter()
        .map(|t| context_turn(t, session, schema))
        .collect();

    Envelope {
        v: ENVELOPE_VERSION,
        kind: ENVELOPE_KIND.to_string(),
        lang: d.lang,
        schema: schema_part,
        synthetic,
        question: d.text.clone(),
        params,
        context,
        retry,
        list_cap,
    }
}

/// The question as a record may hold it (spec §6.5, R44-4): `d.text` with
/// each entity parameter bound to exactly one key replaced by its session
/// stand-in (the same [`Session::symbol_for`] that [`build_envelope`]
/// uses); every other `:pN` stays as it is.
pub fn logged_question(d: &Draft, session: &mut Session, schema: &Schema) -> String {
    let q = d.text.as_str();
    let mut out = String::with_capacity(q.len());
    let mut last = 0;
    for (a, b, name) in crate::firewall::param_refs(q) {
        let sym = d
            .params
            .iter()
            .find(|p| p.name == name)
            .and_then(|p| match (&p.ty, &p.bound) {
                (ParamType::Entity { table, word }, Some(Bound::Keys(keys))) if keys.len() == 1 => {
                    let w = schema
                        .entity_for(table)
                        .map_or(word.as_str(), |e| e.word.as_str())
                        .to_string();
                    Some(session.symbol_for(&w, table, keys[0]))
                }
                _ => None,
            });
        out.push_str(q.get(last..a).unwrap_or(""));
        match sym {
            Some(s) => out.push_str(&s),
            None => out.push_str(q.get(a..b).unwrap_or("")),
        }
        last = b;
    }
    out.push_str(q.get(last..).unwrap_or(""));
    out
}

/// What a logged question shows for a name a `blind:name` touch kept.
pub const KEPT_NAME: &str = "[kept name]";

/// A logged question (from [`logged_question`]) with each name a
/// `blind:name` touch released replaced by [`KEPT_NAME`] (plan 48 T3,
/// spec §6.5): the name went to the planner as typed, but the audit holds
/// only its keyed hash (`blind_name`). The match is the firewall's: on
/// [`crate::norm::normalize`]d tokens (case, accents and punctuation
/// folded; plan 48 final review m2), so `zed QUORRA` is masked as `Zed
/// Quorra` is. Longer names are masked first, so a released name inside
/// another one is masked whole.
pub fn mask_released(question: &str, released: &[String]) -> String {
    let mut names: Vec<Vec<String>> = released
        .iter()
        .map(|n| crate::norm::tokens(n))
        .filter(|t| !t.is_empty())
        .collect();
    names.sort_by_key(|t| std::cmp::Reverse(t.len()));
    let q = crate::norm::token_spans(question);
    let mut covered = vec![false; q.len()];
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for n in &names {
        let k = n.len();
        let mut i = 0;
        while i + k <= q.len() {
            let hit = (0..k).all(|j| !covered[i + j] && q[i + j].0 == n[j]);
            if hit {
                covered[i..i + k].iter_mut().for_each(|c| *c = true);
                ranges.push((q[i].1, q[i + k - 1].2));
                i += k;
            } else {
                i += 1;
            }
        }
    }
    ranges.sort_unstable();
    let mut out = String::with_capacity(question.len());
    let mut at = 0;
    for (a, b) in ranges {
        out.push_str(&question[at..a]);
        out.push_str(KEPT_NAME);
        at = b;
    }
    out.push_str(&question[at..]);
    out
}

/// The session turn of an ask whose method ran (plan 48 T2, R44-5): the
/// parameterized question `d.text`, each entity parameter bound to exactly
/// one key with its session stand-in (the same [`Session::symbol_for`] as
/// [`build_envelope`]), and the names a `blind:name` touch released in the
/// ask. The caller pushes it with [`Session::push_turn`]; later envelopes
/// send it as context.
pub fn turn_for(d: &Draft, session: &mut Session, schema: &Schema, released: Vec<String>) -> Turn {
    let symbols = d
        .params
        .iter()
        .filter_map(|p| match (&p.ty, &p.bound) {
            (ParamType::Entity { table, word }, Some(Bound::Keys(keys))) if keys.len() == 1 => {
                let w = schema
                    .entity_for(table)
                    .map_or(word.as_str(), |e| e.word.as_str())
                    .to_string();
                Some((p.name.clone(), session.symbol_for(&w, table, keys[0])))
            }
            _ => None,
        })
        .collect();
    Turn {
        question: d.text.clone(),
        symbols,
        released,
    }
}

/// Plan 44 R44-5, plan 48 T2: a reply's context references bound as
/// parameters. Each [`ContextParam`] must name the next free parameter
/// (`p<k+1>`, `p<k+2>`, ... after the draft's `k`) and a symbol that
/// `known` (the [`Session::context_entities`] taken when the envelope was
/// built) holds, once; it becomes an entity parameter bound to that one
/// key, whose display is the plain type word (plan 48 R-C2: never a name
/// the user did not type in this question). The validator, the template
/// and the checker then see it like any resolved parameter. Anything else
/// (a symbol not in the context, a repeat, a wrong name, an entity the
/// schema lacks) is `param_misuse`: retried before the preview, never
/// bound. No references: the draft unchanged.
pub fn bind_context(
    d: &Draft,
    refs: &[ContextParam],
    known: &[ContextEntity],
    schema: &Schema,
) -> Result<Draft, MethodError> {
    let misuse = || MethodError {
        class: ErrorClass::ParamMisuse,
        detail: None,
    };
    let mut out = d.clone();
    for (i, r) in refs.iter().enumerate() {
        if r.name != format!("p{}", d.params.len() + 1 + i)
            || refs[..i].iter().any(|o| o.symbol == r.symbol)
        {
            return Err(misuse());
        }
        let e = known
            .iter()
            .find(|e| e.symbol == r.symbol)
            .ok_or_else(misuse)?;
        let spec = schema.entity_for(&e.table).ok_or_else(misuse)?;
        out.params.push(Param {
            name: r.name.clone(),
            ty: ParamType::Entity {
                table: e.table.clone(),
                word: spec.word.clone(),
            },
            bound: Some(Bound::Keys(vec![e.key])),
            display: spec.word.clone(),
            role: None,
        });
    }
    Ok(out)
}

/// The text a context turn shows for a parameter that is not an entity
/// (its type is not kept in the turn).
pub const CONTEXT_VALUE: &str = "(value)";

/// A context turn as the firewall wants it (P-22): its entity parameters
/// renamed `p1..pK` in order of first use, each with its stand-in; any other
/// `:pN` in the text becomes [`CONTEXT_VALUE`]. Every offset comes from the
/// turn's own text and every slice goes through `str::get`.
fn context_turn(t: &Turn, session: &Session, schema: &Schema) -> CloudTurn {
    let q = t.question.as_str();
    let mut out = String::with_capacity(q.len());
    let mut renamed: Vec<(&str, String)> = Vec::new();
    let mut params = Vec::new();
    let mut last = 0;
    for (a, b, name) in crate::firewall::param_refs(q) {
        out.push_str(q.get(last..a).unwrap_or(""));
        last = b;
        let Some((_, sym)) = t.symbols.iter().find(|(n, _)| n == name) else {
            out.push_str(CONTEXT_VALUE);
            continue;
        };
        let new = match renamed.iter().find(|(n, _)| *n == name) {
            Some((_, new)) => new.clone(),
            None => {
                let new = format!("p{}", renamed.len() + 1);
                renamed.push((name, new.clone()));
                params.push(CloudParam {
                    name: new.clone(),
                    ty: session.key_for_symbol(sym).map_or_else(
                        || "entity".to_string(),
                        |(table, _)| format!("entity:{}", schema.cloud_name(&table, None)),
                    ),
                    symbol: Some(sym.clone()),
                });
                new
            }
        };
        out.push(':');
        out.push_str(&new);
    }
    out.push_str(q.get(last..).unwrap_or(""));
    CloudTurn {
        question: out,
        params,
    }
}

/// `sha256:` + hex of the canonical JSON of any serializable part.
fn part_sha256<T: Serialize + ?Sized>(part: &T) -> String {
    let v = serde_json::to_value(part).unwrap_or(Value::Null);
    let mut out = Vec::new();
    write_canonical(&v, &mut out);
    sha256_hex(&out)
}

/// The hash the firewall compares the envelope's schema part with (P-26):
/// the caller hashes [`cloud_schema`]'s output when it builds the envelope.
pub fn schema_sha256(schema: &CloudSchema) -> String {
    part_sha256(schema)
}

/// The hash of a retry's previous method, as the caller received it from
/// the planner (P-26): canonical JSON of the string. [`Retry::new`] puts it
/// in the envelope; the caller gives the firewall its own copy.
pub fn method_sha256(method: &str) -> String {
    part_sha256(method)
}

/// `sha256:` + hex of the canonical JSON of synthetic rows: the caller
/// hashes `synthetic_rows`' output before `build_envelope` and gives the
/// hash to the firewall, which hashes the envelope's rows the same way
/// (P-22).
pub fn synthetic_sha256(rows: &SyntheticRows) -> String {
    part_sha256(rows)
}

/// Canonical JSON of a value: object keys sorted bytewise, no whitespace,
/// strings escaped by `serde_json`.
pub(crate) fn write_canonical(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(s) => push_str(s, out),
        Value::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(x, out);
            }
            out.push(b']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_unstable();
            out.push(b'{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                push_str(k, out);
                out.push(b':');
                if let Some(x) = m.get(k) {
                    write_canonical(x, out);
                }
            }
            out.push(b'}');
        }
    }
}

fn push_str(s: &str, out: &mut Vec<u8>) {
    // Serializing a &str to JSON cannot fail.
    out.extend_from_slice(serde_json::to_string(s).unwrap_or_default().as_bytes());
}

impl Envelope {
    /// The one encoding: canonical JSON (sorted keys, no spaces).
    pub fn canonical(&self) -> Vec<u8> {
        // Every key of the envelope is a string and every number is a u32 or
        // a JSON number already, so `to_value` cannot fail; `null` would not
        // pass `check_bytes` as an envelope anyway.
        let v = serde_json::to_value(self).unwrap_or(Value::Null);
        let mut out = Vec::with_capacity(4096);
        write_canonical(&v, &mut out);
        out
    }

    /// `sha256:` + hex of [`Self::canonical`].
    pub fn sha256(&self) -> String {
        sha256_hex(&self.canonical())
    }

    pub fn summary(&self) -> SentSummary {
        SentSummary {
            tables: self.schema.tables.len(),
            synthetic_rows: self.synthetic.values().map(Vec::len).sum(),
            params: self.params.len(),
            personal_values: crate::firewall::standalone_hits(self).len(),
        }
    }
}

/// `sha256:` + 64 lowercase hex.
pub fn sha256_hex(b: &[u8]) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, b);
    let mut s = String::with_capacity(71);
    s.push_str("sha256:");
    for x in d.as_ref() {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plan 48 T3: a kept name is masked whole in the logged question.
    #[test]
    fn released_names_are_masked_in_the_log() {
        let rel = vec!["Zed".to_string(), "Zed Quorra".to_string(), " ".to_string()];
        assert_eq!(
            mask_released("What does Zed Quorra owe Zed?", &rel),
            "What does [kept name] owe [kept name]?"
        );
        assert_eq!(
            mask_released("What is :p1 owed?", &rel),
            "What is :p1 owed?"
        );
        assert_eq!(mask_released("as is", &[]), "as is");
    }

    /// Plan 48 final review m2: a released name is masked in any case or
    /// accent form, as the firewall matches it (normalized), and only as
    /// whole tokens.
    #[test]
    fn released_names_are_masked_normalized() {
        let rel = vec!["Zed Quorra".to_string(), "Søren".to_string()];
        assert_eq!(
            mask_released("What does zed QUORRA owe?", &rel),
            "What does [kept name] owe?"
        );
        assert_eq!(
            mask_released("Is SOEREN, or søren, owed by Zed-Quorra?", &rel),
            "Is [kept name], or [kept name], owed by [kept name]?"
        );
        assert_eq!(mask_released("Zedekiah owes", &rel), "Zedekiah owes");
    }

    /// Plan 48 T1: the question a record holds has the stand-in of each
    /// single-key entity, the one the envelope gets, and nothing else.
    #[test]
    fn logged_question_has_standins_only() {
        use crate::schema::{EntitySpec, Param, TableInfo};
        use crate::standin::KeySet;
        let schema = Schema {
            dataset: "crm".parse().unwrap(),
            tables: vec![TableInfo {
                name: "customers".into(),
                alias: None,
                rows: 10,
                columns: vec![],
            }],
            entities: vec![EntitySpec {
                table: "customers".into(),
                key: "id".into(),
                names: vec![],
                show: vec![],
                word: "customer".into(),
                word_da: "kunde".into(),
            }],
            joins: vec![],
            row_keys: vec![],
        };
        let ent = |n: &str, keys: Vec<i64>| Param {
            name: n.into(),
            ty: ParamType::Entity {
                table: "customers".into(),
                word: "customer".into(),
            },
            bound: Some(Bound::Keys(keys)),
            display: "Anna Berg".into(),
            role: None,
        };
        let d = Draft {
            lang: Lang::En,
            original: "x".into(),
            text: "balance of :p1 and :p2 over :p3".into(),
            params: vec![
                ent("p1", vec![4411]),
                ent("p2", vec![1, 2]),
                Param {
                    name: "p3".into(),
                    ty: ParamType::Amount,
                    bound: None,
                    display: "500".into(),
                    role: None,
                },
            ],
            param_spans: vec![],
            pending: vec![],
        };
        let keys = KeySet::generate("2026-01-01T00:00:00Z").unwrap();
        let mut s = Session::new(1, "crm".parse().unwrap(), &keys, 0).unwrap();
        let sym = s.symbol_for("customer", "customers", 4411);
        assert_eq!(
            logged_question(&d, &mut s, &schema),
            format!("balance of {sym} and :p2 over :p3")
        );
        // Plan 48 T2: the turn keeps the parameterized text and only the
        // single-key entity's stand-in.
        let t = turn_for(&d, &mut s, &schema, vec!["Zed Quorra".into()]);
        assert_eq!(t.question, "balance of :p1 and :p2 over :p3");
        assert_eq!(t.symbols, vec![("p1".to_string(), sym.clone())]);
        assert_eq!(t.released, vec!["Zed Quorra".to_string()]);

        // T2 review I1 (R44-5): only a kept turn's symbols are context.
        assert!(s.context_entities().is_empty());
        let other = s.symbol_for("customer", "customers", 9);
        s.push_turn(t);
        let known = s.context_entities();
        assert_eq!(known.len(), 1);
        assert_eq!(
            (known[0].symbol.as_str(), known[0].key),
            (sym.as_str(), 4411)
        );
        assert!(!format!("{known:?}").contains("4411"));
        let cp = |name: &str, symbol: &str| ContextParam {
            name: name.into(),
            symbol: symbol.into(),
        };
        // A follow-up with no parameter of its own binds the next name.
        let q = Draft {
            lang: Lang::En,
            original: "and her open invoices?".into(),
            text: "and her open invoices?".into(),
            params: vec![],
            param_spans: vec![],
            pending: vec![],
        };
        assert_eq!(bind_context(&q, &[], &known, &schema).unwrap().params, []);
        let b = bind_context(&q, &[cp("p1", &sym)], &known, &schema).unwrap();
        assert_eq!(b.params.len(), 1);
        assert_eq!(b.params[0].bound, Some(Bound::Keys(vec![4411])));
        assert_eq!(b.params[0].display, "customer");
        assert_eq!(
            b.params[0].ty,
            ParamType::Entity {
                table: "customers".into(),
                word: "customer".into()
            }
        );
        // The user did not type it: the answer names the plain word.
        let ap = crate::template::answer_params(&b, &schema);
        assert_eq!(ap[0].display, "the customer");
        // After the draft's own parameters; the question's words stay.
        let b = bind_context(&d, &[cp("p4", &sym)], &known, &schema).unwrap();
        assert_eq!(b.params.len(), 4);
        assert_eq!(crate::template::spoken(&b, "p4"), None);
        assert_eq!(
            crate::template::spoken(&b, "p1"),
            crate::template::spoken(&d, "p1")
        );
        // Fail closed: a wrong name, an issued symbol of no kept turn, an
        // unknown symbol, a repeat; and nothing without context.
        let misuse = |r: Result<Draft, MethodError>| {
            assert_eq!(r.err().map(|e| e.class), Some(ErrorClass::ParamMisuse));
        };
        misuse(bind_context(&q, &[cp("p2", &sym)], &known, &schema));
        misuse(bind_context(&d, &[cp("p1", &sym)], &known, &schema));
        misuse(bind_context(&q, &[cp("p1", &other)], &known, &schema));
        misuse(bind_context(
            &q,
            &[cp("p1", "Customer_ZZZZ")],
            &known,
            &schema,
        ));
        misuse(bind_context(
            &q,
            &[cp("p1", &sym), cp("p2", &sym)],
            &known,
            &schema,
        ));
        misuse(bind_context(&q, &[cp("p1", &sym)], &[], &schema));
    }

    #[test]
    fn canonical_sorts_keys_and_has_no_spaces() {
        let v: Value = serde_json::from_str(r#"{"b":1,"a":{"d":[1,"x y"],"c":null}}"#).unwrap();
        let mut out = Vec::new();
        write_canonical(&v, &mut out);
        assert_eq!(out, br#"{"a":{"c":null,"d":[1,"x y"]},"b":1}"#);
    }

    /// Plan 48 C1: a schema without joins has the bytes (and so the hash)
    /// it had before `joins` existed, and those bytes still parse.
    #[test]
    fn empty_joins_leave_the_schema_bytes_unchanged() {
        const BEFORE: &str = r#"{"tables":[{"columns":[{"class":"quasi","name":"city","ty":"text"}],"entity":"customer","name":"customers","rows":"<100"}]}"#;
        let s = CloudSchema {
            tables: vec![CloudTable {
                name: "customers".into(),
                rows: "<100".into(),
                columns: vec![CloudColumn {
                    name: "city".into(),
                    ty: ColType::Text,
                    class: ColumnClass::Quasi,
                    values: None,
                }],
                entity: Some("customer".into()),
            }],
            joins: vec![],
        };
        let mut out = Vec::new();
        write_canonical(&serde_json::to_value(&s).unwrap(), &mut out);
        assert_eq!(String::from_utf8(out).unwrap(), BEFORE);
        assert_eq!(
            schema_sha256(&s),
            "sha256:37d1ca0e2fac6aec9d76194a4e38e48cf05c128539cd52d9a0af0b5a71703863"
        );
        assert_eq!(serde_json::from_str::<CloudSchema>(BEFORE).unwrap(), s);
        let mut j = s.clone();
        j.joins.push(CloudJoin {
            entity: "customers".into(),
            key: "id".into(),
            table: "invoices".into(),
            column: "customer_id".into(),
        });
        assert_ne!(schema_sha256(&j), schema_sha256(&s));
    }

    #[test]
    fn retry_holds_the_hash_and_class_only() {
        let r = Retry::new("SELECT 18420 FROM t", "literal_not_allowed");
        assert_eq!(
            r.previous_method_sha256,
            method_sha256("SELECT 18420 FROM t")
        );
        let v = serde_json::to_value(&r).unwrap();
        let mut out = Vec::new();
        write_canonical(&v, &mut out);
        let c = String::from_utf8(out).unwrap();
        assert!(!c.contains("18420") && !c.contains("SELECT"), "{c}");
        assert!(serde_json::from_str::<Retry>(
            r#"{"previous_method":"SELECT 1","error_class":"syntax"}"#
        )
        .is_err());
    }

    #[test]
    fn sha256_hex_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
