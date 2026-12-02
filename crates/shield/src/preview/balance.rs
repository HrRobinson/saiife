//! Plan 51 Task 5: the preview phrase of a balance ("what does X owe",
//! R51-1).
//!
//! The output item at `Validated::balance.output` (the validator's single
//! source for the shape: parent table and column, child table and column,
//! the child CTE) reads, in one phrase:
//!
//! - en `summing all <P> (<pamt>) less the <C> (<amt>) linked to them, with 0
//!   for <P> that have no <C>`
//! - da `lægger alle <P> (<pamt>) sammen minus <C> (<amt>) knyttet til dem,
//!   med 0 for <P> uden nogen <C>`
//!
//! The child CTE's own `WHERE` follows in the where wording (` (only <C>
//! <where phrases>)` / ` (kun <C> …)`), and a parent zero (D51-3) ends it
//! with `, or 0 if none match` / `, eller 0 hvis ingen passer`. The
//! `LEFT JOIN` edge to the CTE and the CTE itself are said by this phrase,
//! so `describe` neither phrases that join nor shows the CTE as a fragment
//! once it is phrased. Every check is made before anything is phrased: the
//! output must be a subtraction whose right side names the CTE, and the CTE
//! must be the balance's one block over the child table. A mismatch returns
//! `None` and the item stays a counted fragment, never dropped. The text
//! is built from the validator's names and the method's own predicates, so
//! it never holds model text.

use super::{block_tables, strip_reserved, where_phrases, Cx};
use crate::sql::Balance;
use sqlparser::ast::{BinaryOperator, Expr, ObjectNamePart, SetExpr, TableFactor, With};

/// Two CTE names are the same one (case-insensitive, planner prefix aside).
pub(super) fn same_name(a: &str, b: &str) -> bool {
    strip_reserved(a).eq_ignore_ascii_case(strip_reserved(b))
}

/// The child CTE of the balance, when it is one block over the child table.
fn child_block<'a>(b: &Balance, with: &'a With) -> Option<&'a sqlparser::ast::Select> {
    let cte = with
        .cte_tables
        .iter()
        .find(|c| same_name(&c.alias.name.value, &b.cte))?;
    let SetExpr::Select(sel) = cte.query.body.as_ref() else {
        return None;
    };
    let [twj] = sel.from.as_slice() else {
        return None;
    };
    let TableFactor::Table { name, .. } = &twj.relation else {
        return None;
    };
    let table = match name.0.as_slice() {
        [ObjectNamePart::Identifier(i)] => strip_reserved(&i.value),
        _ => return None,
    };
    (twj.joins.is_empty() && table == b.child.0).then_some(sel)
}

/// The phrase of the balance output `e`, or `None` (a counted fragment).
pub(super) fn balance_phrase(cx: &mut Cx, e: &Expr, b: &Balance, with: &With) -> Option<String> {
    let Expr::BinaryOp {
        right,
        op: BinaryOperator::Minus,
        ..
    } = super::unnest(e)
    else {
        return None;
    };
    if !right
        .to_string()
        .to_lowercase()
        .contains(&strip_reserved(&b.cte).to_lowercase())
    {
        return None;
    }
    let sel = child_block(b, with)?;
    let ((p, pamt), (c, amt)) = (&b.parent, &b.child);
    // The child's own filters, in the CTE's names (nothing is phrased
    // before every check above has passed).
    let filter = match &sel.selection {
        Some(w) => {
            let (aliases, tables) = block_tables(sel);
            let saved = (
                std::mem::replace(&mut cx.aliases, aliases),
                std::mem::replace(&mut cx.tables, tables),
            );
            let ps = where_phrases(cx, w);
            cx.aliases = saved.0;
            cx.tables = saved.1;
            if ps.is_empty() {
                String::new()
            } else if cx.en() {
                format!(" (only {c} {})", ps.join(" "))
            } else {
                format!(" (kun {c} {})", ps.join(" "))
            }
        }
        None => String::new(),
    };
    let mut out = cx.t(
        &format!("summing all {p} ({pamt}) less the {c} ({amt}) linked to them, with 0 for {p} that have no {c}"),
        &format!("lægger alle {p} ({pamt}) sammen minus {c} ({amt}) knyttet til dem, med 0 for {p} uden nogen {c}"),
    );
    out.push_str(&filter);
    if b.parent_zero {
        out.push_str(&cx.t(", or 0 if none match", ", eller 0 hvis ingen passer"));
    }
    Some(out)
}
