//! Plan 50 R50-1 / R50-2 / R50-4: the sub-query block, `[NOT] EXISTS` and
//! uncorrelated scalar sub-queries.
//!
//! A sub-query is one narrow block, `SELECT <one item> FROM <one source>
//! [[AS] a] [WHERE <AND of conjuncts>]`, walked in a fresh scope of its own
//! source. Its reference name collides with nothing in the enclosing block,
//! a bare name resolves against its own source only, and every inner
//! conjunct goes through the WHERE grammar of [`Walk::condition`]. The one
//! correlation (`[NOT] EXISTS` only) is an equality on a declared key pair
//! between R and the enclosing block. A scalar (`SubItem::Agg`) has no
//! correlation: its one item is an aggregate under the R50-4 rules. Every
//! match on the parser's AST ends in a refusal.

use super::{
    conjuncts, construct, fail, is_num, is_value, Clause, Cmp, ColType, Cols, ErrorClass, Item,
    Kind, MethodError, Scope, SubQuery, Suffix, Walk, MAX_JOINS, R,
};
use sqlparser::ast::{
    BinaryOperator, Expr, GroupByExpr, Query, Select, SelectFlavor, SelectItem, SetExpr, Value,
    WildcardAdditionalOptions, With,
};

/// What the sub-query's one `SELECT` item must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SubItem {
    /// `1` or a bare `*`, rendered `SELECT 1` (`[NOT] EXISTS`, R50-2).
    One,
    /// One aggregate (a scalar sub-query, R50-4), with no correlation.
    Agg,
}

/// A walked sub-query block.
#[derive(Debug)]
pub(super) struct SubBlock {
    /// The snapshot table (or CTE name) it reads.
    pub(super) source: String,
    /// The correlation: (outer source index, R is the key side).
    pub(super) corr: Option<(usize, bool)>,
    /// The correlation's fingerprint, `<R column>=<outer origin>` (empty
    /// when uncorrelated).
    pub(super) corr_fp: String,
    /// `SubItem::Agg`: the aggregate.
    pub(super) item: Option<Item>,
    /// S is a CTE of the method (its standalone SQL needs the `WITH`).
    pub(super) cte: bool,
    /// The sorted fingerprints of the other conjuncts.
    pub(super) fps: Vec<String>,
}

fn sym(c: Cmp) -> &'static str {
    match c {
        Cmp::Eq => "=",
        Cmp::Ne => "<>",
        Cmp::Lt => "<",
        Cmp::Le => "<=",
        Cmp::Gt => ">",
        Cmp::Ge => ">=",
        Cmp::In | Cmp::InMany => "in",
    }
}

/// Strip redundant parentheses.
fn bare_expr(e: &Expr) -> &Expr {
    let mut e = e;
    while let Expr::Nested(i) = e {
        e = i;
    }
    e
}

/// A `q.c` naming a source of `outer` (exact, as [`Walk::qualified`] binds).
fn outer_qualified(e: &Expr, outer: &Scope) -> bool {
    match bare_expr(e) {
        Expr::CompoundIdentifier(p) => {
            matches!(p.as_slice(), [q, _] if outer.sources.iter().any(|s| s.name == q.value))
        }
        _ => false,
    }
}

fn column_ref(e: &Expr) -> bool {
    matches!(
        bare_expr(e),
        Expr::Identifier(_) | Expr::CompoundIdentifier(_)
    )
}

/// A correlation candidate: `x = y`, both column references, exactly one of
/// them qualified with a source of the enclosing block.
fn correlates(c: &Expr, outer: &Scope) -> bool {
    match c {
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Eq,
            right,
        } => {
            column_ref(left)
                && column_ref(right)
                && (outer_qualified(left, outer) != outer_qualified(right, outer))
        }
        _ => false,
    }
}

/// R50-1: a reference to the enclosing block outside the correlation is a
/// table name the sub-query's scope does not know but the enclosing one
/// does (ignoring case, as SQLite binds it): `construct_not_allowed`, never
/// `unknown_table`.
fn outer_ref(e: MethodError, outer: &Scope) -> MethodError {
    let hit = e.class == ErrorClass::UnknownTable
        && e.detail
            .as_deref()
            .is_some_and(|d| outer.sources.iter().any(|s| s.name.eq_ignore_ascii_case(d)));
    if hit {
        MethodError::bare(ErrorClass::ConstructNotAllowed)
    } else {
        e
    }
}

impl Walk<'_> {
    /// R50-2: `[NOT] EXISTS (SELECT 1|* FROM R [a] WHERE <corr> [AND …])`
    /// in a block whose scope is `outer`. `NOT EXISTS` with R the key side
    /// (parent direction) is refused in v1: it also counts rows with a NULL
    /// or orphan FK.
    pub(super) fn exists(&mut self, q: &mut Query, negated: bool, outer: &Scope) -> R<SubQuery> {
        let b = self.sub_block(q, outer, SubItem::One)?;
        let Some((at, parent)) = b.corr else {
            return construct();
        };
        if negated && parent {
            return construct();
        }
        let fp = format!("exists({}|{}|{})", b.source, b.corr_fp, b.fps.join(";"));
        Ok(SubQuery {
            negated,
            table: b.source,
            parent,
            outer: at,
            fp,
        })
    }

    /// R50-4: an uncorrelated scalar sub-query `(SELECT <agg> FROM S [a]
    /// [WHERE <conjuncts>])` compared in a block whose scope is `outer`. S is
    /// a base table or a CTE of the method. Returns the aggregate's item with
    /// the R50-4 fingerprint `scalar(<agg fp>|<sorted conjunct
    /// fingerprints>)` as its `fp`; the caller checks it against the subject
    /// (operator and type) and never outputs it. The query is kept for
    /// [`Walk::scalar_sql`] (in walk order).
    pub(super) fn scalar(&mut self, q: &mut Query, outer: &Scope) -> R<Item> {
        let b = self.sub_block(q, outer, SubItem::Agg)?;
        let (None, Some(mut it)) = (b.corr, b.item) else {
            return construct();
        };
        it.fp = format!("scalar({}|{})", it.fp, b.fps.join(";"));
        self.scalar_qs.push((q.clone(), b.cte, it.fp.clone()));
        Ok(it)
    }

    /// R50-4: the standalone SQL of a walked scalar (snapshot names, the
    /// planner's placeholders), prefixed with the method's rendered `WITH`
    /// when it reads a CTE. The calculator's null guard runs it.
    pub(super) fn scalar_sql(&self, q: &Query, with: Option<&With>) -> String {
        let mut q = q.clone();
        q.with = with.cloned();
        q.to_string()
    }

    /// R50-1: one sub-query block. Depth 1, one join toward [`MAX_JOINS`];
    /// the walk state of the enclosing block (`agg_seen`, `outer`,
    /// `limited`) is saved and restored around it.
    pub(super) fn sub_block(&mut self, q: &mut Query, outer: &Scope, item: SubItem) -> R<SubBlock> {
        if self.depth >= 1 {
            return fail(ErrorClass::TooDeep);
        }
        self.joins += 1;
        if self.joins > MAX_JOINS {
            return fail(ErrorClass::TooManyJoins);
        }
        self.depth += 1;
        let saved_agg = std::mem::replace(&mut self.agg_seen, false);
        let saved_outer = std::mem::replace(&mut self.outer, false);
        let saved_limited = std::mem::replace(&mut self.limited, false);
        let saved_halves = std::mem::take(&mut self.sub_halves);
        let r = self.sub_walk(q, outer, item);
        let halves = std::mem::replace(&mut self.sub_halves, saved_halves);
        self.agg_seen = saved_agg;
        self.outer = saved_outer;
        self.limited = saved_limited;
        self.depth -= 1;
        let b = r?;
        // A `DateRange` half inside a sub-query needs its other half inside
        // the same sub-query (`:p3_from` outside with `:p3_to` inside asks
        // another question).
        for (base, _) in &halves {
            let has = |s: Suffix| halves.iter().any(|(x, y)| x == base && *y == s);
            if !(has(Suffix::From) && has(Suffix::To)) {
                return fail(ErrorClass::ParamMisuse);
            }
        }
        Ok(b)
    }

    fn sub_walk(&mut self, q: &mut Query, outer: &Scope, want: SubItem) -> R<SubBlock> {
        // Every field is named (review F6).
        let Query {
            with,
            body,
            order_by,
            limit_clause,
            fetch,
            locks,
            for_clause,
            settings,
            format_clause,
            pipe_operators,
        } = q;
        if with.is_some()
            || order_by.is_some()
            || limit_clause.is_some()
            || fetch.is_some()
            || !locks.is_empty()
            || for_clause.is_some()
            || settings.is_some()
            || format_clause.is_some()
            || !pipe_operators.is_empty()
        {
            return construct();
        }
        let SetExpr::Select(sel) = body.as_mut() else {
            return construct();
        };
        let Select {
            select_token: _,
            optimizer_hints,
            distinct,
            select_modifiers,
            top,
            top_before_distinct: _,
            projection,
            exclude,
            into,
            from,
            lateral_views,
            prewhere,
            selection,
            connect_by,
            group_by,
            cluster_by,
            distribute_by,
            sort_by,
            having,
            named_window,
            qualify,
            window_before_qualify: _,
            value_table_mode,
            flavor,
        } = sel.as_mut();
        let no_group = matches!(
            group_by,
            GroupByExpr::Expressions(es, mods) if es.is_empty() && mods.is_empty()
        );
        if !optimizer_hints.is_empty()
            || distinct.is_some()
            || select_modifiers.is_some()
            || top.is_some()
            || exclude.is_some()
            || into.is_some()
            || !lateral_views.is_empty()
            || prewhere.is_some()
            || !connect_by.is_empty()
            || !no_group
            || !cluster_by.is_empty()
            || !distribute_by.is_empty()
            || !sort_by.is_empty()
            || having.is_some()
            || !named_window.is_empty()
            || qualify.is_some()
            || value_table_mode.is_some()
            || !matches!(flavor, SelectFlavor::Standard)
            || projection.len() != 1
        {
            return construct();
        }
        let [twj] = from.as_mut_slice() else {
            return construct();
        };
        if !twj.joins.is_empty() {
            return construct();
        }

        // The one source, in a scope of its own. Its reference name must
        // also differ from every source of the enclosing block (the CTE and
        // cloud table names are checked by `factor`).
        let mut sc = Scope::default();
        self.factor(&mut twj.relation, &mut sc)?;
        let name = sc.sources[0].name.clone();
        self.check_ref_name(&name, Some(&name), outer)?;
        let (source, base) = match &sc.sources[0].cols {
            Cols::Base(ti) => (self.schema.tables[*ti].name.clone(), true),
            Cols::Cte(_) => {
                let id = &sc.sources[0].ident;
                (id.strip_prefix("cte:").unwrap_or(id).to_string(), false)
            }
        };

        // The one item.
        let item = match want {
            SubItem::One => {
                // R is a base table (not a CTE) for `[NOT] EXISTS`.
                if !base {
                    return construct();
                }
                let one = match &projection[0] {
                    SelectItem::UnnamedExpr(Expr::Value(v)) => {
                        matches!(&v.value, Value::Number(n, false) if n == "1")
                    }
                    SelectItem::Wildcard(WildcardAdditionalOptions {
                        wildcard_token: _,
                        opt_ilike,
                        opt_exclude,
                        opt_except,
                        opt_replace,
                        opt_rename,
                        opt_alias,
                    }) => {
                        opt_ilike.is_none()
                            && opt_exclude.is_none()
                            && opt_except.is_none()
                            && opt_replace.is_none()
                            && opt_rename.is_none()
                            && opt_alias.is_none()
                    }
                    _ => false,
                };
                if !one {
                    return construct();
                }
                projection[0] =
                    SelectItem::UnnamedExpr(Expr::value(Value::Number("1".into(), false)));
                None
            }
            SubItem::Agg => {
                let SelectItem::UnnamedExpr(Expr::Function(f)) = &mut projection[0] else {
                    return construct();
                };
                // Through `function`: `Walk::aggregate`'s F3 repeat rule,
                // I2's number rule for SUM / AVG and the structural rule.
                let it = self.function(f, &sc).map_err(|e| outer_ref(e, outer))?;
                let Kind::Agg { count } = it.kind else {
                    return construct();
                };
                // R50-4: no `COUNT(DISTINCT key)`; over an Identifier only the
                // COUNTs (ruling F-j: `ident` is set for the others); MIN /
                // MAX over a number or a DATE.
                let typed = count || is_num(it.ty) || it.ty == Some(ColType::Date);
                if it.key_count || it.ident || !typed {
                    return construct();
                }
                Some(it)
            }
        };

        // The conjuncts: exactly one correlation for `[NOT] EXISTS`, none
        // for a scalar.
        let mut cs = Vec::new();
        if let Some(e) = selection {
            conjuncts(e, &mut cs);
        }
        let cands: Vec<usize> = cs
            .iter()
            .enumerate()
            .filter(|(_, c)| correlates(c, outer))
            .map(|(k, _)| k)
            .collect();
        let corr_at = match (want, cands.as_slice()) {
            (SubItem::One, [k]) => Some(*k),
            (SubItem::Agg, []) => None,
            _ => return construct(),
        };
        let mut corr = None;
        let mut corr_fp = String::new();
        let mut fps = Vec::new();
        let mut pinned = Vec::new();
        for (k, c) in cs.into_iter().enumerate() {
            if Some(k) == corr_at {
                let (at, parent, fp) = self.correlation(c, &sc, outer)?;
                corr = Some((at, parent));
                corr_fp = fp;
                continue;
            }
            let written = c.clone();
            self.condition(c, &sc, Clause::Where { outer: false }, &mut pinned)
                .map_err(|e| outer_ref(e, outer))?;
            fps.push(self.conjunct_fp(written, &sc)?);
        }
        fps.sort();
        Ok(SubBlock {
            source,
            corr,
            corr_fp,
            item,
            cte: !base,
            fps,
        })
    }

    /// R50-2: the correlation `x = y`, one side a plain column of R (`sc`),
    /// the other a plain column of the enclosing block (`outer`), the two
    /// origins a declared key pair ([`Walk::key_pair`]). Returns the outer
    /// source, whether R is the key side, and `<R column>=<outer origin>`.
    /// The sub-query's table is never linked (R50-1: no links).
    fn correlation(&mut self, c: &mut Expr, sc: &Scope, outer: &Scope) -> R<(usize, bool, String)> {
        let Expr::BinaryOp {
            left,
            op: BinaryOperator::Eq,
            right,
        } = c
        else {
            return construct();
        };
        let (inner_e, outer_e) = if outer_qualified(left, outer) {
            (right, left)
        } else {
            (left, right)
        };
        let a = self
            .term(inner_e, sc, false)
            .map_err(|e| outer_ref(e, outer))?;
        let b = self.term(outer_e, outer, false)?;
        let (Kind::Col, Kind::Col) = (a.kind, b.kind) else {
            return construct();
        };
        let (Some(oa), Some(ob), Some(at)) = (&a.origin, &b.origin, b.src) else {
            return construct();
        };
        let Some((_, r_is_key)) = self.key_pair(oa, ob) else {
            return construct();
        };
        let fp = format!("{}.{}={}.{}", oa.0, oa.1, ob.0, ob.1);
        Ok((at, r_is_key, fp))
    }

    /// R50-2: the fingerprint of one inner conjunct as the planner wrote it
    /// (already accepted by [`Walk::condition`]): `<subject fp> <op>
    /// <operand>`, the operand the placeholder text or the literal as
    /// written, `IN` items sorted.
    fn conjunct_fp(&mut self, mut c: Expr, sc: &Scope) -> R<String> {
        match &mut c {
            Expr::BinaryOp { left, op, right } => {
                let Some(cmp) = Cmp::of(op) else {
                    return construct();
                };
                let (subject, operand, cmp) = match (is_value(left), is_value(right)) {
                    (false, true) => (left, right, cmp),
                    (true, false) => (right, left, cmp.flip()),
                    _ => return construct(),
                };
                let it: Item = self.term(subject, sc, false)?;
                Ok(format!("{} {} {}", it.fp, sym(cmp), operand))
            }
            Expr::InList {
                expr,
                list,
                negated: false,
            } => {
                let it = self.term(expr, sc, false)?;
                let mut items: Vec<String> = list.iter().map(|x| x.to_string()).collect();
                items.sort();
                Ok(format!("{} in ({})", it.fp, items.join(",")))
            }
            Expr::IsNull(x) => Ok(format!("{} is null", self.term(x, sc, false)?.fp)),
            Expr::IsNotNull(x) => Ok(format!("{} is not null", self.term(x, sc, false)?.fp)),
            _ => construct(),
        }
    }
}
