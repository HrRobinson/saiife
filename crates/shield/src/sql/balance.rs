//! Plan 51 R51-2 / R51-3: the balance shape, "what does X owe".
//!
//! ```sql
//! WITH x AS (SELECT c.<fk> AS <k>, SUM(c.<amt>) AS <s> FROM <C> c
//!            [WHERE <conjuncts>] GROUP BY c.<fk>)
//! SELECT [<items>,] SUM(p.<pamt>) - COALESCE(SUM(x.<s>), 0) AS <alias> [, <items>]
//! FROM … <P> p … LEFT [OUTER] JOIN x ON x.<k> = p.<key> …
//! ```
//!
//! Three pieces, each fail closed:
//!
//! - [`Walk::child_sum`] marks a walked CTE body that is exactly a per-key
//!   child sum (one base table, the FK and one `SUM` over a number column,
//!   grouped by the FK alone, no `HAVING`, `DISTINCT`, join or sub-query).
//! - [`Walk::left_balance`] runs on the unwalked block, after plan 50's
//!   [`Walk::left_anti`]: the one remaining `LEFT JOIN` must be of a child
//!   CTE, in the outermost block of a method (never a self-check side), with
//!   an ON of exactly one qualified equality, and the CTE's reference name
//!   and bare column names must appear nowhere else in the block
//!   ([`ref_used_elsewhere`]) except inside a `COALESCE` call standing at the
//!   top of a `SELECT` item (every `COALESCE` but the balance item's is
//!   refused by the walk). The JOIN loop of [`Walk::select`] then checks the
//!   ON as a declared key pair with p the key side and x the FK side: a
//!   non-fan edge, no entity link.
//! - [`Walk::balance_item`] is reached only from a top-level item of the
//!   outermost projection (`Walk::bal_top`), for a `-` whose right operand is
//!   a `coalesce` call. It checks both operands, renders the canonical
//!   `SUM(…) - COALESCE(SUM(…), 0)` and gives an `Arith` item with no C-CAP
//!   leaves (`norm: None`), nullable, fingerprint `bal(<left>|<right>)`.
//!   Plan 51 Task 3 (D51-3, R51-5): the left operand may also be exactly
//!   `COALESCE(SUM(p.<pamt>), 0)` (any other left `COALESCE` is
//!   `construct_not_allowed`), the existence-backed parent zero. It stands
//!   only when the outermost block pins an entity E and p is joined
//!   directly to E by a declared entity pair, E the key side
//!   ([`Walk::parent_zero_pinned`], on the block's own join edges). The
//!   existence check then refuses an entity with no p rows at all, so the
//!   zero means "has rows, none match the filters". The item then leaves
//!   `aggregates_nullable` and `Balance::parent_zero` is set. Without the
//!   pin the method is refused, never downgraded.

use super::subquery::{bare_expr, conjuncts_ref, eq_ci, fn_args, ref_name, ref_used_elsewhere};
use super::{
    construct, fail, is_num, num_ty, Cols, ErrorClass, Item, JoinEdge, Kind, Link, OutCol, Scope,
    Walk, FUNCTIONS, R,
};
use sqlparser::ast::{
    BinaryOperator, DuplicateTreatment, Expr, Function, FunctionArg, FunctionArgExpr,
    FunctionArguments, GroupByExpr, Ident, JoinConstraint, JoinOperator, ObjectName,
    ObjectNamePart, OrderBy, Query, Select, SelectItem, SetExpr, TableFactor, Value,
};

/// R51-2: a CTE that is a per-key child sum,
/// `SELECT c.<fk> AS <k>, SUM(c.<amt>) AS <s> FROM <C> c … GROUP BY c.<fk>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ChildSum {
    /// C's snapshot table.
    pub(super) table: String,
    /// C's FK column (snapshot name).
    pub(super) fk: String,
    /// C's summed column (snapshot name).
    pub(super) amt: String,
    /// The CTE's output name of the FK column.
    pub(super) k: String,
    /// The CTE's output name of the sum.
    pub(super) s: String,
}

/// The outermost block's balance join while it is walked.
#[derive(Debug, Clone)]
pub(super) struct BalJoin {
    /// Index of the CTE in `Walk::ctes`.
    pub(super) cte: usize,
    /// x's reference name in the block, as the planner wrote it.
    pub(super) refname: String,
    /// Source index of x (set by the JOIN loop).
    pub(super) x_src: usize,
    /// Source index of p, the key side (set by the JOIN loop).
    pub(super) p_src: usize,
    /// The parent's summed column `(P, pamt)` (set by `balance_item`).
    pub(super) parent: Option<(String, String)>,
    /// D51-3: the left operand is `COALESCE(SUM(p.<pamt>), 0)`; the pin
    /// condition is checked once the block's pins are known
    /// ([`Walk::parent_zero_pinned`]).
    pub(super) parent_zero: bool,
}

/// A plain, unquoted one-part function name, lower-cased.
fn fname(f: &Function) -> Option<String> {
    match f.name.0.as_slice() {
        [ObjectNamePart::Identifier(i)] if i.quote_style.is_none() => {
            Some(i.value.to_ascii_lowercase())
        }
        _ => None,
    }
}

/// A `coalesce` function (see [`is_coalesce`]).
fn is_coalesce_fn(f: &Function) -> bool {
    fname(f).as_deref() == Some("coalesce")
}

/// A `coalesce(…)` call (any case), the right operand the hook looks for.
pub(super) fn is_coalesce(e: &Expr) -> bool {
    matches!(e, Expr::Function(f) if fname(f).as_deref() == Some("coalesce"))
}

/// The class of a refused function name: outside the allow-list it is
/// `function_not_allowed` (as [`Walk::function`] says), inside it the
/// shape is wrong.
fn wrong_fn<T>(f: &Function) -> R<T> {
    match fname(f) {
        Some(n) if FUNCTIONS.contains(&n.as_str()) => construct(),
        _ => fail(ErrorClass::FunctionNotAllowed),
    }
}

/// A plain call: no FILTER, OVER, WITHIN GROUP, null treatment, ODBC form,
/// parameters or argument clauses; `distinct` says whether DISTINCT is set.
fn plain_call(f: &Function) -> Option<(bool, &[FunctionArg])> {
    if f.uses_odbc_syntax
        || f.over.is_some()
        || f.filter.is_some()
        || f.null_treatment.is_some()
        || !f.within_group.is_empty()
        || !matches!(f.parameters, FunctionArguments::None)
    {
        return None;
    }
    let FunctionArguments::List(l) = &f.args else {
        return None;
    };
    if !l.clauses.is_empty() {
        return None;
    }
    let distinct = match l.duplicate_treatment {
        None => false,
        Some(DuplicateTreatment::Distinct) => true,
        Some(_) => return None,
    };
    Some((distinct, &l.args))
}

/// The one plain expression argument of a call.
fn one_arg(args: &[FunctionArg]) -> Option<&Expr> {
    match args {
        [FunctionArg::Unnamed(FunctionArgExpr::Expr(x))] => Some(x),
        _ => None,
    }
}

/// R51-4: saiife's own NULL-guard query for one summed column (snapshot
/// names, quoted, no parameters).
pub(super) fn null_guard(table: &str, column: &str) -> String {
    format!(
        "SELECT 1 FROM {} WHERE {} IS NULL LIMIT 1",
        Ident::with_quote('"', table),
        Ident::with_quote('"', column)
    )
}

impl Walk<'_> {
    /// R51-2: the walked CTE `q` (output columns `cols`) is a per-key child
    /// sum, or `None`. A pure shape check on the rewritten AST: snapshot
    /// table and column names, canonical aggregate names.
    pub(super) fn child_sum(&self, q: &Query, cols: &[OutCol]) -> Option<ChildSum> {
        let SetExpr::Select(sel) = q.body.as_ref() else {
            return None;
        };
        if sel.distinct.is_some() || sel.having.is_some() || q.with.is_some() {
            return None;
        }
        let [twj] = sel.from.as_slice() else {
            return None;
        };
        if !twj.joins.is_empty() {
            return None;
        }
        // A base table: it renders under its snapshot name; a CTE renders
        // under the reserved prefix, which no snapshot name uses.
        let TableFactor::Table { name, .. } = &twj.relation else {
            return None;
        };
        let [ObjectNamePart::Identifier(tn)] = name.0.as_slice() else {
            return None;
        };
        let t = self.schema.tables.iter().find(|t| t.name == tn.value)?;
        let GroupByExpr::Expressions(es, mods) = &sel.group_by else {
            return None;
        };
        if es.len() != 1 || !mods.is_empty() {
            return None;
        }
        // No sub-query in the child's WHERE.
        if let Some(w) = &sel.selection {
            let mut cs = Vec::new();
            conjuncts_ref(w, &mut cs);
            let sub = |e: &Expr| matches!(bare_expr(e), Expr::Subquery(_));
            let any_sub = cs.iter().any(|c| match c {
                Expr::Exists { .. } | Expr::Subquery(_) | Expr::InSubquery { .. } => true,
                Expr::BinaryOp { left, right, .. } => sub(left) || sub(right),
                _ => false,
            });
            if any_sub {
                return None;
            }
        }
        if cols.len() != 2 || sel.projection.len() != 2 {
            return None;
        }
        // The FK: the block's only GROUP BY item, a plain column of C that
        // is not a key side.
        let fk_at = cols
            .iter()
            .position(|c| c.unique && c.origin.as_ref().is_some_and(|(ot, _)| *ot == t.name))?;
        let sum_at = 1 - fk_at;
        let (_, fk) = cols[fk_at].origin.clone()?;
        if self.schema.is_key_side(&t.name, &fk) {
            return None;
        }
        // The sum: `SUM(c.<amt>)`, no DISTINCT, over a number column of C
        // that is not structural.
        let e = match &sel.projection[sum_at] {
            SelectItem::ExprWithAlias { expr, .. } | SelectItem::UnnamedExpr(expr) => expr,
            _ => return None,
        };
        let Expr::Function(f) = e else {
            return None;
        };
        if fname(f).as_deref() != Some("sum") {
            return None;
        }
        let (false, args) = plain_call(f)? else {
            return None;
        };
        let Expr::CompoundIdentifier(parts) = one_arg(args)? else {
            return None;
        };
        let [_, c] = parts.as_slice() else {
            return None;
        };
        let amt = t.columns.iter().find(|x| x.name == c.value)?;
        if !is_num(Some(amt.ty)) || self.is_key_col(&(t.name.clone(), amt.name.clone())) {
            return None;
        }
        Some(ChildSum {
            table: t.name.clone(),
            fk,
            amt: amt.name.clone(),
            k: cols[fk_at].name.clone()?,
            s: cols[sum_at].name.clone()?,
        })
    }

    /// R51-2: before the block is walked (after [`Walk::left_anti`]), the one
    /// remaining `LEFT [OUTER] JOIN` must be the balance join: in the
    /// outermost block of a method, of a child CTE, `ON` exactly one
    /// equality between two qualified columns, one of them x's. x's name
    /// and bare column names appear nowhere else in the block but in that
    /// ON and inside a `COALESCE` at the top of a `SELECT` item. Returns the
    /// join's index; any other LEFT join, or a second one, is refused.
    pub(super) fn left_balance(
        &mut self,
        sel: &Select,
        order_by: Option<&OrderBy>,
        outer: bool,
    ) -> R<Option<usize>> {
        let [twj] = sel.from.as_slice() else {
            // No FROM, or a comma join (refused by `select`).
            return Ok(None);
        };
        let lefts: Vec<usize> = twj
            .joins
            .iter()
            .enumerate()
            .filter(|(_, j)| {
                matches!(
                    j.join_operator,
                    JoinOperator::Left(_) | JoinOperator::LeftOuter(_)
                )
            })
            .map(|(k, _)| k)
            .collect();
        let k = match lefts.as_slice() {
            [] => return Ok(None),
            [k] => *k,
            _ => return construct(),
        };
        if !outer || !self.balance_ok {
            return construct();
        }
        let j = &twj.joins[k];
        if j.global {
            return construct();
        }
        let (JoinOperator::Left(JoinConstraint::On(on))
        | JoinOperator::LeftOuter(JoinConstraint::On(on))) = &j.join_operator
        else {
            return construct();
        };
        let TableFactor::Table { name, .. } = &j.relation else {
            return construct();
        };
        let [ObjectNamePart::Identifier(tn)] = name.0.as_slice() else {
            return construct();
        };
        let Some(ci) = self.ctes.iter().position(|c| c.name == tn.value) else {
            return construct();
        };
        if self.ctes[ci].child_sum.is_none() {
            return construct();
        }
        let Some(r) = ref_name(&j.relation) else {
            return construct();
        };
        // The ON: exactly one equality of two qualified columns, one of x.
        let Expr::BinaryOp {
            left,
            op: BinaryOperator::Eq,
            right,
        } = bare_expr(on)
        else {
            return construct();
        };
        let (Expr::CompoundIdentifier(a), Expr::CompoundIdentifier(b)) =
            (bare_expr(left), bare_expr(right))
        else {
            return construct();
        };
        let ([aq, _], [bq, _]) = (a.as_slice(), b.as_slice()) else {
            return construct();
        };
        if eq_ci(&aq.value, &r) == eq_ci(&bq.value, &r) {
            return construct();
        }
        // Allowed: the ON, and a `COALESCE` call at the top of an item (the
        // item, an operand of its operator, or an argument of its call).
        let mut allowed = vec![on as *const Expr];
        for p in &sel.projection {
            let (SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. }) = p else {
                continue;
            };
            let mut tops = vec![e];
            match e {
                Expr::BinaryOp { left, right, .. } => tops.extend([&**left, &**right]),
                Expr::Function(f) => tops.extend(fn_args(f)),
                _ => {}
            }
            allowed.extend(
                tops.into_iter()
                    .filter(|t| is_coalesce(t))
                    .map(|t| t as *const Expr),
            );
        }
        let cols: Vec<String> = self.ctes[ci]
            .cols
            .iter()
            .filter_map(|c| c.name.clone())
            .collect();
        for n in [r.as_str(), tn.value.as_str()] {
            if ref_used_elsewhere(sel, order_by, n, &cols, &allowed) {
                return construct();
            }
        }
        self.bal = Some(BalJoin {
            cte: ci,
            refname: r,
            x_src: 0,
            p_src: 0,
            parent: None,
            parent_zero: false,
        });
        Ok(Some(k))
    }

    /// R51-2: `<left> - <right>` as the balance item, `right` a `coalesce`
    /// call. Reached only from a top-level item of the outermost projection
    /// of a block with a balance join.
    pub(super) fn balance_item(
        &mut self,
        left: &mut Expr,
        right: &mut Expr,
        sc: &Scope,
    ) -> R<Item> {
        let Some(b) = self.bal.clone() else {
            return construct();
        };
        if b.parent.is_some() {
            // A second balance item.
            return construct();
        }
        let Some(child) = self.ctes.get(b.cte).and_then(|c| c.child_sum.clone()) else {
            return construct();
        };
        let (a, parent, zero) = self.balance_left(left, sc, b.p_src)?;
        let c = self.balance_right(right, sc, &b, &child)?;
        let Some(ty) = num_ty(a.ty, c.ty) else {
            return construct();
        };
        let mut it = Item::new(Kind::Arith, Some(ty), format!("bal({}|{})", a.fp, c.fp));
        // NULL when no parent row matches (R51-5 without D51-3). The
        // existence-backed zero is a number; whether the pin backs it is
        // decided once the pins are known, which clears `nullable`.
        it.nullable = !zero;
        // R45-13: a sum over an Identifier (directly or through x's sum)
        // stays `identifier_output`.
        it.ident = a.ident || c.ident;
        if let Some(x) = self.bal.as_mut() {
            x.parent = Some(parent);
            x.parent_zero = zero;
        }
        self.bal_hit = true;
        Ok(it)
    }

    /// The left operand: `SUM(p.<pamt>)` without DISTINCT, over a number
    /// column of source p that is not structural, or (D51-3, R51-5) exactly
    /// `COALESCE(SUM(p.<pamt>), 0)`. Returns the aggregate, `(P, pamt)` and
    /// whether the zero form was written. The zero form stands only under
    /// the pin condition [`Walk::parent_zero_pinned`], checked once the
    /// block's pins are known (the WHERE is walked after the projection).
    fn balance_left(
        &mut self,
        left: &mut Expr,
        sc: &Scope,
        p_src: usize,
    ) -> R<(Item, (String, String), bool)> {
        let Expr::Function(f) = left else {
            return construct();
        };
        if is_coalesce_fn(f) {
            let Some((false, args)) = plain_call(f) else {
                return construct();
            };
            let [FunctionArg::Unnamed(FunctionArgExpr::Expr(_)), FunctionArg::Unnamed(FunctionArgExpr::Expr(zero))] =
                args
            else {
                return construct();
            };
            // The zero: the integer literal `0`, nothing else.
            match zero {
                Expr::Value(v) if matches!(&v.value, Value::Number(n, false) if n == "0") => {}
                _ => return construct(),
            }
            let FunctionArguments::List(l) = &mut f.args else {
                return construct();
            };
            let Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Function(g)))) =
                l.args.first_mut()
            else {
                return construct();
            };
            let (mut it, origin) = self.balance_sum(g, sc, p_src)?;
            f.name = ObjectName::from(vec![Ident::new("COALESCE")]);
            it.fp = format!("coalesce({},0)", it.fp);
            return Ok((it, origin, true));
        }
        let (it, origin) = self.balance_sum(f, sc, p_src)?;
        Ok((it, origin, false))
    }

    /// `SUM(p.<pamt>)`: no DISTINCT, a number column of source p, a base
    /// table, not structural.
    fn balance_sum(
        &mut self,
        f: &mut Function,
        sc: &Scope,
        p_src: usize,
    ) -> R<(Item, (String, String))> {
        if is_coalesce_fn(f) {
            return construct();
        }
        if fname(f).as_deref() != Some("sum") {
            return wrong_fn(f);
        }
        let Some((false, args)) = plain_call(f) else {
            return construct();
        };
        let Some(arg) = one_arg(args) else {
            return construct();
        };
        // Resolve the column on a copy: the walk below renders it.
        let col = self.term(&mut arg.clone(), sc, false)?;
        let base_p = sc
            .sources
            .get(p_src)
            .is_some_and(|s| matches!(s.cols, Cols::Base(_)));
        let ok = col.kind == Kind::Col
            && col.src == Some(p_src)
            && col.base
            && base_p
            && is_num(col.ty)
            && !self.structural(&col);
        let (true, Some(origin)) = (ok, col.origin.clone()) else {
            return construct();
        };
        let it = self.function(f, sc)?;
        if it.kind != (Kind::Agg { count: false }) {
            return construct();
        }
        Ok((it, origin))
    }

    /// D51-3 / R51-5: the pin condition of the parent zero, on the outer
    /// block's own join edges (never `EntityFilter::linked`, which merges
    /// links from CTEs): a pinned source (`key = :pN`) is the key side of an
    /// edge that joins p, the FK side, directly; p itself is not the pinned
    /// source. The existence check then covers `(P, fk)`, so an entity with
    /// no P rows at all is refused before the zero can be printed.
    pub(super) fn parent_zero_pinned(
        &self,
        edges: &[JoinEdge],
        links: &[Option<Link>],
        pins: &[usize],
        sources: &[String],
        p_src: usize,
    ) -> bool {
        // A link exists only for an entity-key pair (never a row key), so
        // the edge's own link names the entity and P.
        edges.iter().zip(links).any(|(e, l)| {
            e.fk == p_src
                && e.key != p_src
                && pins.contains(&e.key)
                && !pins.contains(&p_src)
                && l.as_ref().is_some_and(|l| {
                    sources.get(e.key) == Some(&l.entity) && sources.get(p_src) == Some(&l.table)
                })
        })
    }

    /// The right operand: exactly `COALESCE(SUM(x.<s>), 0)`, rendered with
    /// canonical names.
    fn balance_right(
        &mut self,
        right: &mut Expr,
        sc: &Scope,
        b: &BalJoin,
        child: &ChildSum,
    ) -> R<Item> {
        let Expr::Function(f) = right else {
            return construct();
        };
        let Some((false, args)) = plain_call(f) else {
            return construct();
        };
        let [FunctionArg::Unnamed(FunctionArgExpr::Expr(sum)), FunctionArg::Unnamed(FunctionArgExpr::Expr(zero))] =
            args
        else {
            return construct();
        };
        // The zero: the integer literal `0`, nothing else.
        match zero {
            Expr::Value(v) => match &v.value {
                Value::Number(n, false) if n == "0" => {}
                Value::Number(n, _) if n.contains(['.', 'e', 'E']) => return construct(),
                _ => {
                    self.term(&mut zero.clone(), sc, false)?;
                    return construct();
                }
            },
            _ => return construct(),
        }
        // `SUM(x.<s>)`: no DISTINCT, x's sum column, qualified.
        let Expr::Function(g) = sum else {
            return construct();
        };
        if fname(g).as_deref() != Some("sum") {
            return wrong_fn(g);
        }
        let Some((false, gargs)) = plain_call(g) else {
            return construct();
        };
        let Some(Expr::CompoundIdentifier(parts)) = one_arg(gargs) else {
            return construct();
        };
        let [q, c] = parts.as_slice() else {
            return construct();
        };
        if q.value != b.refname || c.value != child.s {
            return construct();
        }
        let mut x = Expr::CompoundIdentifier(parts.clone());
        let col = self.term(&mut x, sc, false)?;
        if col.kind != Kind::Col || col.src != Some(b.x_src) {
            return construct();
        }
        // Walk and render it: aggregate rules (F3 repeats, I2 numbers).
        let FunctionArguments::List(l) = &mut f.args else {
            return construct();
        };
        let Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Function(g)))) =
            l.args.first_mut()
        else {
            return construct();
        };
        let it = self.function(g, sc)?;
        if it.kind != (Kind::Agg { count: false }) {
            return construct();
        }
        f.name = ObjectName::from(vec![Ident::new("COALESCE")]);
        Ok(it)
    }
}
