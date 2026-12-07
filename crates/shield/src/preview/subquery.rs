//! Plan 50 Task 5: the preview phrases of the sub-query forms (R50-2..R50-4).
//!
//! - `[NOT] EXISTS` (and the `LEFT JOIN … IS NULL` anti-join, which the
//!   validator rewrote to `NOT EXISTS`): the n-th `Expr::Exists` of the
//!   outer WHERE is matched to `Validated::subqueries[n]`, the single source
//!   for its direction; its table, negation and correlated outer source are
//!   checked against the AST. Child direction (R is the FK side): `that have
//!   <R>` / `that have no <R>`; parent direction: `linked to <R>` / `not
//!   linked to any <R>`. The inner filters follow in the WHERE wording.
//! - A comparison with an uncorrelated scalar sub-query, in WHERE (`where
//!   <c> is above <noun>`) or HAVING (`keeping only groups whose <agg noun>
//!   is above <noun>`); the scalar must be listed in
//!   `Validated::scalars`.
//!
//! - Plan 50 Task 8: an output `<scalar> / <scalar>` of a `FROM`-less
//!   outermost block (the left operand rendered cast to REAL) reads
//!   `computing the ratio of <noun> to <noun>` (da `beregner forholdet
//!   mellem <noun> og <noun>`); both scalars must be listed in
//!   `Validated::scalars`. Another operator between scalars is a fragment.
//!
//! Every mismatch or form without a phrase is a counted fragment, never
//! dropped. Nothing is phrased before every check has passed, so a part
//! that falls back to a fragment never leaves inner fragments behind.

use super::{
    agg_of, block_tables, col_of, conjunct_phrases, conjuncts, resolve_ident, strip_reserved,
    unnest, Agg, Arg, Cx,
};
use crate::sql::SubQuery;
use sqlparser::ast::{
    BinaryOperator, Expr, ObjectNamePart, Query, Select, SelectItem, SetExpr, TableFactor,
};

/// The single block of a sub-query and its one table (shown name), no joins.
fn block(q: &Query) -> Option<(&Select, String)> {
    let SetExpr::Select(sel) = q.body.as_ref() else {
        return None;
    };
    let [twj] = sel.from.as_slice() else {
        return None;
    };
    if !twj.joins.is_empty() {
        return None;
    }
    let TableFactor::Table { name, .. } = &twj.relation else {
        return None;
    };
    let table = match name.0.as_slice() {
        [ObjectNamePart::Identifier(i)] => strip_reserved(&i.value).to_string(),
        _ => return None,
    };
    Some((sel, table))
}

/// `subject op (SELECT …)`, flipped so the subject is on the left.
fn scalar_parts(e: &Expr) -> Option<(&Expr, BinaryOperator, &Query)> {
    let Expr::BinaryOp { left, op, right } = unnest(e) else {
        return None;
    };
    if let Expr::Subquery(q) = unnest(right) {
        return Some((left, op.clone(), q));
    }
    if let Expr::Subquery(q) = unnest(left) {
        let flipped = match op {
            BinaryOperator::Gt => BinaryOperator::Lt,
            BinaryOperator::GtEq => BinaryOperator::LtEq,
            BinaryOperator::Lt => BinaryOperator::Gt,
            BinaryOperator::LtEq => BinaryOperator::GtEq,
            other => other.clone(),
        };
        return Some((right, flipped, q));
    }
    None
}

fn op_words(op: &BinaryOperator) -> Option<(&'static str, &'static str)> {
    Some(match op {
        BinaryOperator::Gt => ("above", "over"),
        BinaryOperator::GtEq => ("at least", "mindst"),
        BinaryOperator::Lt => ("below", "under"),
        BinaryOperator::LtEq => ("at most", "højst"),
        _ => return None,
    })
}

/// The phrase of an outer `WHERE` conjunct that is a `[NOT] EXISTS` or a
/// scalar comparison (a counted fragment when it has none), or `None` for
/// any other conjunct.
///
/// An `EXISTS` is matched to `subqueries[n]` by its position `n` among the
/// outermost block's `Expr::Exists` conjuncts (`cx.exists_at`), which holds
/// only while CTE bodies preview as one fragment and never reach this
/// function; if CTE bodies are ever phrased, match by fingerprint instead.
pub(super) fn where_conjunct(cx: &mut Cx, e: &Expr) -> Option<String> {
    if let Expr::Exists { subquery, .. } = unnest(e) {
        let n = cx.exists_at;
        cx.exists_at += 1;
        let subs = cx.subqueries;
        let phrase = subs.get(n).and_then(|sq| exists_phrase(cx, e, sq));
        return Some(phrase.unwrap_or_else(|| where_frag(cx, e, subquery)));
    }
    let (subject, op, q) = scalar_parts(e)?;
    let phrase = scalar_where(cx, subject, &op, q);
    Some(phrase.unwrap_or_else(|| where_frag(cx, e, q)))
}

/// The `HAVING` clause phrased per conjunct when one holds a scalar
/// comparison (R5); `None` otherwise (the caller keeps the single
/// fragment).
pub(super) fn having_phrase(cx: &mut Cx, h: &Expr) -> Option<String> {
    let mut cs = Vec::new();
    conjuncts(h, &mut cs);
    if !cs.iter().any(|c| scalar_parts(c).is_some()) {
        return None;
    }
    let mut parts = Vec::new();
    for c in cs {
        let p = match scalar_parts(c) {
            Some((subject, op, q)) => match having_scalar(cx, subject, &op, q) {
                Some(p) => p,
                None => where_frag(cx, c, q),
            },
            None => {
                let f = cx.frag(&c.to_string());
                cx.t(&format!("where {f}"), &format!("hvor {f}"))
            }
        };
        parts.push(p);
    }
    let l = parts.join(if cx.en() { " and " } else { " og " });
    Some(cx.t(
        &format!("keeping only groups {l}"),
        &format!("beholder kun grupper {l}"),
    ))
}

/// A conjunct holding the sub-query `q`, as a counted fragment: inner
/// references read as their table, and the inner alias is not repeated.
fn where_frag(cx: &mut Cx, e: &Expr, q: &Query) -> String {
    let inner = match q.body.as_ref() {
        SetExpr::Select(s) => block_tables(s).0,
        _ => Vec::new(),
    };
    let mut shown = e.clone();
    unalias(&mut shown);
    let n = cx.aliases.len();
    cx.aliases.extend(inner);
    let f = cx.frag(&shown.to_string());
    cx.aliases.truncate(n);
    cx.t(&format!("where {f}"), &format!("hvor {f}"))
}

/// Drop the table aliases of the sub-queries directly inside `e`.
fn unalias(e: &mut Expr) {
    let strip = |q: &mut Query| {
        if let SetExpr::Select(s) = q.body.as_mut() {
            for twj in &mut s.from {
                if let TableFactor::Table { alias, .. } = &mut twj.relation {
                    *alias = None;
                }
            }
        }
    };
    match e {
        Expr::Nested(i) => unalias(i),
        Expr::Exists { subquery, .. } => strip(subquery),
        Expr::Subquery(q) => strip(q),
        Expr::BinaryOp { left, right, .. } => {
            unalias(left);
            unalias(right);
        }
        _ => {}
    }
}

/// Run `f` with the inner block's aliases and tables in place of the
/// enclosing block's (the CTE pattern).
fn inner<T>(cx: &mut Cx, sel: &Select, f: impl FnOnce(&mut Cx) -> T) -> T {
    let (aliases, tables) = block_tables(sel);
    let saved_a = std::mem::replace(&mut cx.aliases, aliases);
    let saved_t = std::mem::replace(&mut cx.tables, tables);
    let r = f(cx);
    cx.aliases = saved_a;
    cx.tables = saved_t;
    r
}

/// The inner filters, each after a space, in the WHERE wording.
fn filters(cx: &mut Cx, cs: &[&Expr]) -> String {
    conjunct_phrases(cx, cs)
        .into_iter()
        .map(|p| format!(" {p}"))
        .collect()
}

/// A qualified column's qualifier.
fn qualifier(e: &Expr) -> Option<&str> {
    match unnest(e) {
        Expr::CompoundIdentifier(p) if p.len() == 2 => Some(p[0].value.as_str()),
        _ => None,
    }
}

/// The phrase of a `[NOT] EXISTS`, checked against the validator's `sq`.
fn exists_phrase(cx: &mut Cx, e: &Expr, sq: &SubQuery) -> Option<String> {
    let Expr::Exists { subquery, negated } = unnest(e) else {
        return None;
    };
    if *negated != sq.negated {
        return None;
    }
    let (sel, table) = block(subquery)?;
    if table != sq.table {
        return None;
    }
    let (inner_aliases, _) = block_tables(sel);
    let is_inner = |q: &str| inner_aliases.iter().any(|(a, _)| a == q);
    let is_outer = |q: &str| cx.aliases.iter().any(|(a, _)| a == q);
    let mut cs = Vec::new();
    conjuncts(sel.selection.as_ref()?, &mut cs);
    // The correlation: the one equality between a column of R and a column
    // of the enclosing block.
    let mut corr = None;
    for (k, c) in cs.iter().enumerate() {
        let Expr::BinaryOp {
            left,
            op: BinaryOperator::Eq,
            right,
        } = unnest(c)
        else {
            continue;
        };
        let (Some(l), Some(r)) = (qualifier(left), qualifier(right)) else {
            continue;
        };
        let side = |q: &str| (is_inner(q) && !is_outer(q), is_outer(q) && !is_inner(q));
        let outer_q = match (side(l), side(r)) {
            ((true, false), (false, true)) => r,
            ((false, true), (true, false)) => l,
            _ => continue,
        };
        if corr.is_some() {
            return None;
        }
        corr = Some((k, resolve_ident(outer_q, &cx.aliases)));
    }
    let (k, outer_table) = corr?;
    if cx.sources.get(sq.outer) != Some(&outer_table) {
        return None;
    }
    let r = &sq.table;
    let head = match (sq.parent, sq.negated) {
        (false, false) => cx.t(&format!("that have {r}"), &format!("der har {r}")),
        (false, true) => cx.t(
            &format!("that have no {r}"),
            &format!("der ikke har nogen {r}"),
        ),
        (true, false) => cx.t(&format!("linked to {r}"), &format!("koblet til {r}")),
        (true, true) => cx.t(
            &format!("not linked to any {r}"),
            &format!("ikke koblet til nogen {r}"),
        ),
    };
    let rest: Vec<&Expr> = cs
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != k)
        .map(|(_, c)| *c)
        .collect();
    let tail = inner(cx, sel, |cx| filters(cx, &rest));
    Some(format!("{head}{tail}"))
}

/// The noun of an aggregate over `s`. `with_table` false (a HAVING
/// subject) drops `of <S>` after a column aggregate and, in English, the
/// article.
fn agg_noun(cx: &Cx, a: &Agg, s: &str, with_table: bool) -> Option<String> {
    let en = cx.en();
    let col = |en_w: &str, da_w: &str, c: &str| {
        if with_table {
            cx.t(
                &format!("the {en_w} {c} of {s}"),
                &format!("{da_w} {c} for {s}"),
            )
        } else {
            cx.t(&format!("{en_w} {c}"), &format!("{da_w} {c}"))
        }
    };
    let the = if en && with_table { "the " } else { "" };
    Some(match (a.name.as_str(), a.distinct, &a.arg) {
        ("count", false, Arg::Star) => {
            cx.t(&format!("{the}number of {s}"), &format!("antallet af {s}"))
        }
        ("count", false, Arg::Col(_, c)) => cx.t(
            &format!("{the}number of {s} with a {c}"),
            &format!("antallet af {s} med {c}"),
        ),
        ("count", true, Arg::Col(_, c)) => cx.t(
            &format!("{the}number of distinct {c} of {s}"),
            &format!("antallet af forskellige {c} i {s}"),
        ),
        ("sum", false, Arg::Col(_, c)) => col("total", "summen af", c),
        ("avg", false, Arg::Col(_, c)) => col("average", "gennemsnittet af", c),
        ("min", false, Arg::Col(_, c)) => col("lowest", "den laveste", c),
        ("max", false, Arg::Col(_, c)) => col("highest", "den højeste", c),
        _ => return None,
    })
}

/// The noun of a scalar sub-query listed in `Validated::scalars`, with its
/// filters: `the average amount of invoices in 2025`.
fn scalar_noun(cx: &mut Cx, q: &Query) -> Option<String> {
    let plain = q.to_string();
    let behind = cx.with.map(|w| {
        let mut wq = q.clone();
        wq.with = Some(w.clone());
        wq.to_string()
    });
    if !cx
        .scalars
        .iter()
        .any(|s| s.sql == plain || Some(&s.sql) == behind.as_ref())
    {
        return None;
    }
    let (sel, s) = block(q)?;
    let [item] = sel.projection.as_slice() else {
        return None;
    };
    let (SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. }) = item else {
        return None;
    };
    inner(cx, sel, |cx| {
        let a = agg_of(cx, e)?;
        let noun = agg_noun(cx, &a, &s, true)?;
        let mut cs = Vec::new();
        if let Some(w) = &sel.selection {
            conjuncts(w, &mut cs);
        }
        Some(format!("{noun}{}", filters(cx, &cs)))
    })
}

/// `where <c> is above <noun>`.
fn scalar_where(cx: &mut Cx, subject: &Expr, op: &BinaryOperator, q: &Query) -> Option<String> {
    let (t, c) = col_of(cx, subject)?;
    let c = cx.colname(&t, &c);
    let (en, da) = op_words(op)?;
    let noun = scalar_noun(cx, q)?;
    Some(cx.t(
        &format!("where {c} is {en} {noun}"),
        &format!("hvor {c} er {da} {noun}"),
    ))
}

/// `whose <agg noun> is above <noun>` (da `hvor … er over …`).
fn having_scalar(cx: &mut Cx, subject: &Expr, op: &BinaryOperator, q: &Query) -> Option<String> {
    let a = agg_of(cx, subject)?;
    let s = cx.list(&cx.tables.clone());
    let agg = agg_noun(cx, &a, &s, false)?;
    let (en, da) = op_words(op)?;
    let noun = scalar_noun(cx, q)?;
    Some(cx.t(
        &format!("whose {agg} is {en} {noun}"),
        &format!("hvor {agg} er {da} {noun}"),
    ))
}

/// Plan 50 Task 8: an output `<scalar> / <scalar>` (the left one cast to
/// REAL by the validator): `computing the ratio of <noun> to <noun>`.
/// `None` for any other output, which keeps its fragment.
pub(super) fn ratio_output(cx: &mut Cx, e: &Expr) -> Option<String> {
    let Expr::BinaryOp {
        left,
        op: BinaryOperator::Divide,
        right,
    } = unnest(e)
    else {
        return None;
    };
    let left = match unnest(left) {
        Expr::Cast { expr, .. } => unnest(expr),
        other => other,
    };
    let (Expr::Subquery(a), Expr::Subquery(b)) = (left, unnest(right)) else {
        return None;
    };
    let a = scalar_noun(cx, a)?;
    let b = scalar_noun(cx, b)?;
    Some(cx.t(
        &format!("computing the ratio of {a} to {b}"),
        &format!("beregner forholdet mellem {a} og {b}"),
    ))
}
