//! Plan 45 Task 3: the executor. Runs a validated method on a read-only
//! snapshot with run-time caps (R45-7), the list cap, saiife's own existence
//! check per bound entity (R45-6, the primary control against "Anna Berg owes
//! 0") and the planner's self-checks. Error classes only: no rusqlite error
//! text is ever kept (it can quote data).
//!
//! Plan 49 R49-4: a method with a `LIMIT` N is fetched with N + 1 (the
//! literal or the bound row count, rewritten in the AST for the fetch
//! only); the extra row is dropped before anything reads the result, and
//! `total_rows` counts with N. When the extra row equals row N on every
//! `ORDER BY` output, [`ResultSet::tie_at_cut`] says so and the answer gets
//! [`tie_note`].
//!
//! Plan 50 R50-4: before the method runs, each of [`Validated::scalars`]
//! runs on its own (the scalar null guard, under the same caps and step
//! budget). A scalar that is NULL (an aggregate over no rows) is
//! `empty_result` with no `empty_for`, never a comparison that silently
//! counts 0. Checks run through the same path, so they get the guard too.
//! `[NOT] EXISTS` and the `LEFT JOIN … IS NULL` anti-join need nothing of
//! their own here: they run as the method's SQL, and the snapshot's FK
//! indexes ([`crate::dataset::snapshot_index_columns`]) make each probe a
//! `SEARCH`.
//!
//! Plan 49 R49-2: a phrase parameter binds as [`like_contains`] (`%…%`,
//! its `\`, `%` and `_` escaped) into the validator's `LIKE :pN ESCAPE
//! '\'`.
//!
//! `PRAGMA hard_heap_limit` is process-wide in SQLite: the calculator process
//! runs one job.

use crate::schema::{rows_band, Bound, Lang, Param};
use crate::sql::{
    limit_value, split_placeholder, Balance, EntityFilter, ErrorClass, ScalarSub, Suffix,
    Validated, ValidatedCheck,
};
use rusqlite::types::{Value, ValueRef};
use rusqlite::{Connection, ErrorCode, Statement};
use serde::{Deserialize, Serialize};
use sqlparser::ast::{Expr, LimitClause, Value as SqlValue};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// Run-time caps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caps {
    pub wall_ms: u64,
    /// SQLite VM steps (counted by the progress handler, 10 000 at a time).
    pub steps: u64,
    pub heap_bytes: i64,
    pub list_cap: u32,
}

impl Default for Caps {
    fn default() -> Caps {
        Caps {
            wall_ms: 10_000,
            steps: 2_000_000_000,
            heap_bytes: 512 * 1024 * 1024,
            list_cap: 100,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CellValue {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResultSet {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<CellValue>>,
    pub truncated: bool,
    /// Set when `truncated`: the full row count.
    pub total_rows: Option<u64>,
    pub ms: u64,
    /// `rows_band` of the total.
    pub row_band: String,
    /// R49-4: the method's `LIMIT` cut the list at row `n` (1-based, the
    /// last row kept) and the next row ties with it on every `ORDER BY`
    /// output. `None` when no such cut happened (no `LIMIT`, fewer rows, a
    /// cut by the list cap, or no tie).
    #[serde(default)]
    pub tie_at_cut: Option<u64>,
}

/// R49-4, verbatim: the note after a checked answer whose list the
/// method's `LIMIT` cut between two tied rows; `<n>` is the row number.
pub const TIE_NOTE_EN: &str =
    "(the next row ties with row <n>; the method's order cut the list here)";
pub const TIE_NOTE_DA: &str =
    "(næste række står lige med række <n>; metodens rækkefølge skar listen her)";

/// The tie note for `r` in `lang`, or `None` when the cut has no tie.
pub fn tie_note(r: &ResultSet, lang: Lang) -> Option<String> {
    let n = r.tie_at_cut?;
    let t = match lang {
        Lang::En => TIE_NOTE_EN,
        Lang::Da => TIE_NOTE_DA,
    };
    Some(t.replace("<n>", &n.to_string()))
}

/// A refusal. `empty_for` names the entity parameter for `empty_for_key`
/// (`check_failed`) and `empty_result`; never sent to the planner (R45-8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalcFailure {
    pub class: ErrorClass,
    pub empty_for: Option<String>,
}

fn class(class: ErrorClass) -> CalcFailure {
    CalcFailure {
        class,
        empty_for: None,
    }
}

fn empty_for(class: ErrorClass, param: &str) -> CalcFailure {
    CalcFailure {
        class,
        empty_for: Some(param.to_string()),
    }
}

const TRIP_TIME: u8 = 1;
const TRIP_STEPS: u8 = 2;
const OPS_PER_TICK: i32 = 10_000;

struct Ctx<'a> {
    params: &'a [Param],
    trip: Arc<AtomicU8>,
    start: Instant,
}

impl Ctx<'_> {
    /// Map a rusqlite error to a class by code only.
    fn map_err(&self, e: &rusqlite::Error) -> CalcFailure {
        let code = match e {
            rusqlite::Error::SqliteFailure(f, _) => Some(f.code),
            _ => None,
        };
        match code {
            Some(ErrorCode::OperationInterrupted) => match self.trip.load(Ordering::Relaxed) {
                TRIP_TIME => class(ErrorClass::TimeCap),
                TRIP_STEPS => class(ErrorClass::StepCap),
                _ => class(ErrorClass::RuntimeError),
            },
            Some(ErrorCode::OutOfMemory) => class(ErrorClass::MemoryCap),
            _ => class(ErrorClass::RuntimeError),
        }
    }
}

/// Run `v` on `conn`, then the `checks`. `conn` is `&mut` because SQLite's
/// progress handler is installed on it for the duration of the run.
///
/// `hard_heap_limit` is process-wide and SQLite only ever lowers it: call
/// this from a dedicated process (the `__blind-calc` child; the "weaker"
/// fallback must also use a child process), one job per process.
///
/// A zero `list_cap`, `wall_ms`, `steps` or a non-positive `heap_bytes` is a
/// `runtime_error`. For `empty_result` with several entity parameters,
/// `empty_for` names the first in `entity_filters` order.
pub fn run(
    conn: &mut Connection,
    v: &Validated,
    checks: &[ValidatedCheck],
    params: &[Param],
    caps: &Caps,
) -> Result<ResultSet, CalcFailure> {
    if caps.list_cap == 0 || caps.wall_ms == 0 || caps.steps == 0 || caps.heap_bytes <= 0 {
        return Err(class(ErrorClass::RuntimeError));
    }
    let trip = Arc::new(AtomicU8::new(0));
    let ctx = Ctx {
        params,
        trip: Arc::clone(&trip),
        start: Instant::now(),
    };
    conn.pragma_update(None, "query_only", 1)
        .map_err(|e| ctx.map_err(&e))?;
    let wall = std::time::Duration::from_millis(caps.wall_ms);
    let max_steps = caps.steps;
    let mut steps: u64 = 0;
    let t = Arc::clone(&trip);
    let start = ctx.start;
    conn.progress_handler(
        OPS_PER_TICK,
        Some(move || {
            steps = steps.saturating_add(OPS_PER_TICK as u64);
            if start.elapsed() >= wall {
                t.store(TRIP_TIME, Ordering::Relaxed);
                return true;
            }
            if steps > max_steps {
                t.store(TRIP_STEPS, Ordering::Relaxed);
                return true;
            }
            false
        }),
    )
    .map_err(|e| ctx.map_err(&e))?;
    // Last: a limit below what the connection already holds makes SQLite
    // fail with NOMEM, which is the memory cap.
    if let Err(e) = conn.pragma_update(None, "hard_heap_limit", caps.heap_bytes) {
        let _ = conn.progress_handler(0, None::<fn() -> bool>);
        return Err(ctx.map_err(&e));
    }
    let out = run_all(conn, v, checks, &ctx, caps);
    let _ = conn.progress_handler(0, None::<fn() -> bool>);
    out
}

fn run_all(
    conn: &Connection,
    v: &Validated,
    checks: &[ValidatedCheck],
    ctx: &Ctx<'_>,
    caps: &Caps,
) -> Result<ResultSet, CalcFailure> {
    let rs = run_one(conn, v, ctx, caps)?;
    let n = rs.total_rows.unwrap_or(rs.rows.len() as u64);
    for c in checks {
        match c {
            ValidatedCheck::RowsBetween { min, max } => {
                if n < *min || n > *max {
                    return Err(class(ErrorClass::CheckFailed));
                }
            }
            ValidatedCheck::Equal { a, b } => {
                let two = Caps {
                    list_cap: 2,
                    ..caps.clone()
                };
                let ra = run_one(conn, a, ctx, &two)?;
                let rb = run_one(conn, b, ctx, &two)?;
                if !scalars_equal(&ra, &rb) {
                    return Err(class(ErrorClass::CheckFailed));
                }
            }
        }
    }
    Ok(rs)
}

fn scalar(rs: &ResultSet) -> Option<&CellValue> {
    match (rs.columns.len(), rs.rows.as_slice(), rs.truncated) {
        (1, [row], false) => row.first(),
        _ => None,
    }
}

fn scalars_equal(a: &ResultSet, b: &ResultSet) -> bool {
    let (Some(x), Some(y)) = (scalar(a), scalar(b)) else {
        return false;
    };
    let num = |c: &CellValue| match c {
        CellValue::Int(i) => Some(*i as f64),
        CellValue::Real(r) => Some(*r),
        _ => None,
    };
    match (x, y) {
        (CellValue::Null, _) | (_, CellValue::Null) => false,
        (CellValue::Int(p), CellValue::Int(q)) => p == q,
        (CellValue::Text(p), CellValue::Text(q)) => p == q,
        _ => match (num(x), num(y)) {
            // Sums in another order differ in the last bits only; an
            // absolute 1e-6 is far below any currency unit.
            (Some(p), Some(q)) => (p - q).abs() <= 1e-6,
            _ => false,
        },
    }
}

fn run_one(
    conn: &Connection,
    v: &Validated,
    ctx: &Ctx<'_>,
    caps: &Caps,
) -> Result<ResultSet, CalcFailure> {
    for f in &v.entity_filters {
        existence_check(conn, f, v.count_only, ctx)?;
    }
    // R50-4: a scalar over no rows (NULL) refuses before the method runs.
    for s in &v.scalars {
        scalar_guard(conn, s, ctx)?;
    }
    // R51-4: a NULL amount in a balance's columns is "unknown", never 0.
    if let Some(b) = &v.balance {
        balance_guard(conn, b, ctx)?;
    }
    let started = Instant::now();
    // R49-4: N + 1 for the fetch only; `v.sql` (with N) is the count's.
    let limit = limit_value(v, ctx.params).map_err(|e| class(e.class))?;
    let fetch_sql = match limit {
        Some(n) => fetch_one_more(v, n)?,
        None => v.sql.clone(),
    };
    let mut stmt = conn.prepare(&fetch_sql).map_err(|e| ctx.map_err(&e))?;
    bind_all(&mut stmt, ctx.params)?;
    let columns: Vec<String> = stmt.column_names().map(|s| s.to_string()).collect();
    let ncols = columns.len();
    let mut rows: Vec<Vec<CellValue>> = Vec::new();
    let mut truncated = false;
    // The row after the method's N: read for the tie check, never kept.
    let mut extra: Option<Vec<CellValue>> = None;
    {
        let mut q = stmt.raw_query();
        loop {
            let row = match q.next() {
                Ok(Some(r)) => r,
                Ok(None) => break,
                Err(e) => return Err(ctx.map_err(&e)),
            };
            if limit.is_some_and(|n| rows.len() as u64 >= n) {
                extra = Some(read_row(row, ncols, ctx)?);
                break;
            }
            if rows.len() >= caps.list_cap as usize {
                truncated = true;
                break;
            }
            rows.push(read_row(row, ncols, ctx)?);
        }
    }
    drop(stmt);
    let tie_at_cut = match (&extra, rows.last()) {
        (Some(x), Some(last))
            if !v.order_outputs.is_empty()
                && v.order_outputs
                    .iter()
                    .all(|&i| x.get(i).is_some() && x.get(i) == last.get(i)) =>
        {
            Some(rows.len() as u64)
        }
        _ => None,
    };
    drop(extra);
    let total_rows = if truncated {
        let sql = format!("SELECT COUNT(*) FROM ({})", v.sql);
        let mut st = conn.prepare(&sql).map_err(|e| ctx.map_err(&e))?;
        bind_all(&mut st, ctx.params)?;
        let mut q = st.raw_query();
        let n = match q.next() {
            Ok(Some(r)) => r.get::<_, i64>(0).map_err(|e| ctx.map_err(&e))?,
            Ok(None) => return Err(class(ErrorClass::RuntimeError)),
            Err(e) => return Err(ctx.map_err(&e)),
        };
        Some(u64::try_from(n).map_err(|_| class(ErrorClass::RuntimeError))?)
    } else {
        None
    };
    // The entity exists (checked above); an empty answer is its own refusal.
    if let Some(first) = v.entity_filters.first() {
        let all_null = rows.len() == 1
            && !v.aggregates_nullable.is_empty()
            && v.aggregates_nullable
                .iter()
                .all(|&i| matches!(rows[0].get(i), Some(CellValue::Null)));
        if rows.is_empty() || all_null {
            return Err(empty_for(ErrorClass::EmptyResult, &first.param));
        }
    }
    let band = rows_band(total_rows.unwrap_or(rows.len() as u64));
    Ok(ResultSet {
        columns,
        rows,
        truncated,
        total_rows,
        ms: started.elapsed().as_millis() as u64,
        row_band: band,
        tie_at_cut,
    })
}

/// One result row as cells.
fn read_row(
    row: &rusqlite::Row<'_>,
    ncols: usize,
    ctx: &Ctx<'_>,
) -> Result<Vec<CellValue>, CalcFailure> {
    let mut cells = Vec::with_capacity(ncols);
    for i in 0..ncols {
        let c = match row.get_ref(i).map_err(|e| ctx.map_err(&e))? {
            ValueRef::Null => CellValue::Null,
            ValueRef::Integer(n) => CellValue::Int(n),
            ValueRef::Real(r) => CellValue::Real(r),
            ValueRef::Text(t) => match std::str::from_utf8(t) {
                Ok(s) => CellValue::Text(s.to_string()),
                Err(_) => return Err(class(ErrorClass::RuntimeError)),
            },
            ValueRef::Blob(_) => return Err(class(ErrorClass::RuntimeError)),
        };
        cells.push(c);
    }
    Ok(cells)
}

/// R49-4: the method's SQL with its outermost `LIMIT` set to `n + 1`
/// literally, rendered from the validated AST (never from text). A method
/// whose AST has no such `LIMIT` is a `runtime_error`.
fn fetch_one_more(v: &Validated, n: u64) -> Result<String, CalcFailure> {
    let mut q = v.ast.clone();
    let Some(LimitClause::LimitOffset {
        limit: Some(e),
        offset: None,
        ..
    }) = &mut q.limit_clause
    else {
        return Err(class(ErrorClass::RuntimeError));
    };
    let m = n
        .checked_add(1)
        .ok_or_else(|| class(ErrorClass::RuntimeError))?;
    *e = Expr::value(SqlValue::Number(m.to_string(), false));
    Ok(q.to_string())
}

/// R50-4: runs one scalar sub-query on its own, under the same caps (the
/// progress handler is the connection's). Its standalone SQL may carry the
/// method's whole `WITH`, so every placeholder in it is bound, also one that
/// only a CTE the scalar does not read uses. One row with one cell, or a
/// `runtime_error`; a NULL cell (an aggregate over no rows) is
/// `empty_result` with no `empty_for`: the comparison would be NULL and the
/// method would print a silent 0. A `COUNT` is never NULL.
fn scalar_guard(conn: &Connection, s: &ScalarSub, ctx: &Ctx<'_>) -> Result<(), CalcFailure> {
    let mut stmt = conn.prepare(&s.sql).map_err(|e| ctx.map_err(&e))?;
    if stmt.column_count() != 1 {
        return Err(class(ErrorClass::RuntimeError));
    }
    bind_all(&mut stmt, ctx.params)?;
    let mut q = stmt.raw_query();
    let null = match q.next() {
        Ok(Some(r)) => matches!(r.get_ref(0).map_err(|e| ctx.map_err(&e))?, ValueRef::Null),
        Ok(None) => return Err(class(ErrorClass::RuntimeError)),
        Err(e) => return Err(ctx.map_err(&e)),
    };
    match q.next() {
        Ok(None) => {}
        Ok(Some(_)) => return Err(class(ErrorClass::RuntimeError)),
        Err(e) => return Err(ctx.map_err(&e)),
    }
    if null {
        return Err(class(ErrorClass::EmptyResult));
    }
    Ok(())
}

/// R51-4: saiife's own two NULL guards of a balance, built by the validator
/// from the schema (no parameters), run under the connection's caps. Any row
/// means a NULL amount in the parent's or the child's summed column: the
/// balance would treat it as "paid 0", so the method is `check_failed` with
/// no `empty_for`. Over-strict by design (any NULL in the column refuses).
fn balance_guard(conn: &Connection, b: &Balance, ctx: &Ctx<'_>) -> Result<(), CalcFailure> {
    for sql in &b.guards {
        let mut stmt = conn.prepare(sql).map_err(|e| ctx.map_err(&e))?;
        let mut q = stmt.raw_query();
        match q.next() {
            Ok(None) => {}
            Ok(Some(_)) => return Err(class(ErrorClass::CheckFailed)),
            Err(e) => return Err(ctx.map_err(&e)),
        }
    }
    Ok(())
}

fn quote(id: &str) -> String {
    format!("\"{}\"", id.replace('"', "\"\""))
}

/// saiife's own fixed query per bound entity (R45-6): never the planner's
/// text, identifiers from the schema, the key bound as a parameter.
fn existence_check(
    conn: &Connection,
    f: &EntityFilter,
    count_only: bool,
    ctx: &Ctx<'_>,
) -> Result<(), CalcFailure> {
    let key = single_key(ctx.params, &f.param)?;
    let count = |table: &str, col: &str| -> Result<i64, CalcFailure> {
        let sql = format!(
            "SELECT COUNT(*) FROM {} WHERE {} = ?",
            quote(table),
            quote(col)
        );
        conn.query_row(&sql, [key], |r| r.get::<_, i64>(0))
            .map_err(|e| ctx.map_err(&e))
    };
    if count(&f.table, &f.key)? == 0 {
        return Err(empty_for(ErrorClass::CheckFailed, &f.param));
    }
    if !count_only {
        for (t, fk) in &f.linked {
            if count(t, fk)? == 0 {
                return Err(empty_for(ErrorClass::CheckFailed, &f.param));
            }
        }
    }
    Ok(())
}

fn single_key(params: &[Param], name: &str) -> Result<i64, CalcFailure> {
    match params.iter().find(|p| p.name == name).map(|p| &p.bound) {
        Some(Some(Bound::Keys(k))) if k.len() == 1 => Ok(k[0]),
        _ => Err(class(ErrorClass::RuntimeError)),
    }
}

/// R49-2: the `LIKE` pattern of a phrase: `%` + the phrase with each `\`,
/// `%` and `_` escaped by `\` + `%` (the validator renders `ESCAPE '\'`),
/// so the user's wildcards match literally. Case: SQLite's `LIKE` folds
/// a–z only (the preview says so).
pub fn like_contains(phrase: &str) -> String {
    let mut out = String::with_capacity(phrase.len() + 2);
    out.push('%');
    for c in phrase.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

fn bound_value(b: &Bound, sfx: Suffix) -> Option<Value> {
    Some(match (b, sfx) {
        (Bound::Keys(k), Suffix::None) if k.len() == 1 => Value::Integer(k[0]),
        (Bound::Amount(d) | Bound::Percent(d), Suffix::None) => {
            Value::Real(d.to_plain().parse::<f64>().ok()?)
        }
        (Bound::Integer(i), Suffix::None) => Value::Integer(*i),
        (Bound::Date(s) | Bound::Text(s), Suffix::None) => Value::Text(s.clone()),
        (Bound::Phrase(s), Suffix::None) => Value::Text(like_contains(s)),
        (Bound::DateRange(from, _), Suffix::From) => Value::Text(from.clone()),
        (Bound::DateRange(_, to), Suffix::To) => Value::Text(to.clone()),
        _ => return None,
    })
}

/// Bind every named parameter the statement holds (`:pN`, `:pN_from`,
/// `:pN_to`). The name is split by the validator's own `split_placeholder`
/// and the parameter is found by its exact base name; a suffix the parameter's
/// type does not take, an unknown name or an unbound parameter is a
/// `runtime_error`.
fn bind_all(stmt: &mut Statement<'_>, params: &[Param]) -> Result<(), CalcFailure> {
    let bad = || class(ErrorClass::RuntimeError);
    for i in 1..=stmt.parameter_count() {
        let name = stmt.parameter_name(i).ok_or_else(bad)?;
        let (base, sfx) = split_placeholder(name).ok_or_else(bad)?;
        let p = params.iter().find(|p| p.name == base).ok_or_else(bad)?;
        let value = p
            .bound
            .as_ref()
            .and_then(|b| bound_value(b, sfx))
            .ok_or_else(bad)?;
        stmt.raw_bind_parameter(i, value).map_err(|_| bad())?;
    }
    Ok(())
}
