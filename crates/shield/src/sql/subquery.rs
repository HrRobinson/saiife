//! Plan 50 R50-1 / R50-2 / R50-3 / R50-4: the sub-query block, `[NOT]
//! EXISTS`, the `LEFT JOIN … IS NULL` anti-join (rewritten to `NOT EXISTS`
//! before its block is walked) and uncorrelated scalar sub-queries.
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
    conjuncts, construct, fail, is_num, is_value, tcloud, Clause, Cmp, ColType, Cols, ErrorClass,
    Item, Kind, MethodError, Scope, SubQuery, Suffix, Walk, MAX_JOINS, R,
};
use sqlparser::ast::{
    BinaryOperator, Expr, Function, FunctionArg, FunctionArgExpr, FunctionArguments, GroupByExpr,
    JoinConstraint, JoinOperator, ObjectNamePart, OrderBy, Query, Select, SelectFlavor, SelectItem,
    SetExpr, Statement, TableFactor, Value, WildcardAdditionalOptions, With,
};
use sqlparser::dialect::SQLiteDialect;
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Token, Tokenizer};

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
pub(super) fn bare_expr(e: &Expr) -> &Expr {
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

/// R50-3: the names a piece of rendered SQL uses, read from its tokens (so
/// nothing nested is missed): every word, the words used as a qualifier
/// (`q.`), and the bare words (neither side of a `.`, not a function name).
/// A text the tokenizer refuses is `construct_not_allowed`.
struct Names {
    words: Vec<String>,
    quals: Vec<String>,
    bare: Vec<String>,
}

fn names(text: &str) -> R<Names> {
    let Ok(ts) = Tokenizer::new(&SQLiteDialect {}, text).tokenize() else {
        return construct();
    };
    let ts: Vec<Token> = ts
        .into_iter()
        .filter(|t| !matches!(t, Token::Whitespace(_)))
        .collect();
    let mut n = Names {
        words: Vec::new(),
        quals: Vec::new(),
        bare: Vec::new(),
    };
    for (i, t) in ts.iter().enumerate() {
        let Token::Word(w) = t else { continue };
        n.words.push(w.value.clone());
        let prev_dot = i > 0 && ts[i - 1] == Token::Period;
        let next = ts.get(i + 1);
        if next == Some(&Token::Period) {
            n.quals.push(w.value.clone());
        } else if !prev_dot && next != Some(&Token::LParen) {
            n.bare.push(w.value.clone());
        }
    }
    Ok(n)
}

/// The reference name of a `FROM` / `JOIN` table factor (its alias, or the
/// table's own one-part name); `None` for anything else.
pub(super) fn ref_name(tf: &TableFactor) -> Option<String> {
    let TableFactor::Table { name, alias, .. } = tf else {
        return None;
    };
    if let Some(a) = alias {
        return Some(a.name.value.clone());
    }
    match name.0.as_slice() {
        [ObjectNamePart::Identifier(i)] => Some(i.value.clone()),
        _ => None,
    }
}

/// The `ON` of a join the block may keep (inner) or rewrite (LEFT).
pub(super) fn on_of(op: &JoinOperator) -> Option<&Expr> {
    match op {
        JoinOperator::Join(JoinConstraint::On(e))
        | JoinOperator::Inner(JoinConstraint::On(e))
        | JoinOperator::Left(JoinConstraint::On(e))
        | JoinOperator::LeftOuter(JoinConstraint::On(e)) => Some(e),
        _ => None,
    }
}

pub(super) fn eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// R50-3: the reference name `r` appears nowhere in `text`, and no bare
/// word of it names a column of R (`r_cols`, cloud names), compared
/// ignoring case as SQLite binds names. A text the tokenizer refuses counts
/// as a use (fail closed).
fn text_used(text: &str, r: &str, r_cols: &[String]) -> bool {
    let Ok(n) = names(text) else {
        return true;
    };
    let named = n.words.iter().any(|w| eq_ci(w, r));
    let bare = n.bare.iter().any(|b| r_cols.iter().any(|c| eq_ci(b, c)));
    named || bare
}

/// The top-level AND conjuncts of `e` (through parentheses), by
/// reference, split exactly as [`conjuncts`] splits them.
pub(super) fn conjuncts_ref<'e>(e: &'e Expr, out: &mut Vec<&'e Expr>) {
    match e {
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => {
            conjuncts_ref(left, out);
            conjuncts_ref(right, out);
        }
        Expr::Nested(i) => conjuncts_ref(i, out),
        other => out.push(other),
    }
}

fn is_allowed(e: &Expr, allowed: &[*const Expr]) -> bool {
    allowed.contains(&(e as *const Expr))
}

/// The plain expression arguments of a function call.
pub(super) fn fn_args(f: &Function) -> Vec<&Expr> {
    match &f.args {
        FunctionArguments::List(l) => l
            .args
            .iter()
            .filter_map(|a| match a {
                FunctionArg::Unnamed(FunctionArgExpr::Expr(x)) => Some(x),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// `e` is an allowed node, or holds one through the nodes [`expr_used`]
/// splits (parentheses, binary operators, plain function arguments).
fn holds(e: &Expr, allowed: &[*const Expr]) -> bool {
    if is_allowed(e, allowed) {
        return true;
    }
    match e {
        Expr::Nested(i) => holds(i, allowed),
        Expr::BinaryOp { left, right, .. } => holds(left, allowed) || holds(right, allowed),
        Expr::Function(f) => fn_args(f).into_iter().any(|a| holds(a, allowed)),
        _ => false,
    }
}

/// One expression uses `r` or a bare column of it outside the `allowed`
/// nodes. A node that holds no allowed node is judged by its whole text;
/// one that does is split, and each other part judged by its text.
fn expr_used(e: &Expr, r: &str, r_cols: &[String], allowed: &[*const Expr]) -> bool {
    if is_allowed(e, allowed) {
        return false;
    }
    if !holds(e, allowed) {
        return text_used(&e.to_string(), r, r_cols);
    }
    match e {
        Expr::Nested(i) => expr_used(i, r, r_cols, allowed),
        Expr::BinaryOp { left, op, right } => {
            text_used(&op.to_string(), r, r_cols)
                || expr_used(left, r, r_cols, allowed)
                || expr_used(right, r, r_cols, allowed)
        }
        Expr::Function(f) => {
            // Everything but the arguments (the name, FILTER, OVER, …).
            let mut g = f.clone();
            g.args = FunctionArguments::None;
            if text_used(&g.to_string(), r, r_cols) {
                return true;
            }
            let FunctionArguments::List(l) = &f.args else {
                return true;
            };
            l.clauses
                .iter()
                .any(|c| text_used(&c.to_string(), r, r_cols))
                || l.args.iter().any(|a| match a {
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(x)) => {
                        expr_used(x, r, r_cols, allowed)
                    }
                    other => text_used(&other.to_string(), r, r_cols),
                })
        }
        // `holds` splits no other node.
        _ => true,
    }
}

/// R50-3 / R51-2: the reference name `r` (or a bare column name of it,
/// `r_cols`) appears nowhere in the block outside the `allowed` nodes: not
/// in a WHERE conjunct, the `SELECT` list, `GROUP BY`, `HAVING`, `ORDER BY`
/// or an `ON`. Read on the unwalked AST, as the planner wrote it, ignoring
/// case as SQLite binds names. An allowed node is a WHERE conjunct, an `ON`,
/// or a node inside a `SELECT` item (reached through parentheses, binary
/// operators and plain function arguments).
pub(super) fn ref_used_elsewhere(
    sel: &Select,
    order_by: Option<&OrderBy>,
    r: &str,
    r_cols: &[String],
    allowed: &[*const Expr],
) -> bool {
    if let Some(w) = &sel.selection {
        let mut cs = Vec::new();
        conjuncts_ref(w, &mut cs);
        if cs.iter().any(|c| expr_used(c, r, r_cols, allowed)) {
            return true;
        }
    }
    for p in &sel.projection {
        let used = match p {
            SelectItem::UnnamedExpr(e) => expr_used(e, r, r_cols, allowed),
            SelectItem::ExprWithAlias { expr, alias } if holds(expr, allowed) => {
                expr_used(expr, r, r_cols, allowed) || text_used(&alias.to_string(), r, r_cols)
            }
            other => text_used(&other.to_string(), r, r_cols),
        };
        if used {
            return true;
        }
    }
    if text_used(&sel.group_by.to_string(), r, r_cols) {
        return true;
    }
    if let Some(h) = &sel.having {
        if expr_used(h, r, r_cols, allowed) {
            return true;
        }
    }
    if let Some(o) = order_by {
        if text_used(&o.to_string(), r, r_cols) {
            return true;
        }
    }
    sel.from
        .iter()
        .flat_map(|t| &t.joins)
        .any(|j| on_of(&j.join_operator).is_some_and(|e| expr_used(e, r, r_cols, allowed)))
}

impl Walk<'_> {
    /// R50-3: before a block is walked, rewrite each `LEFT [OUTER] JOIN R
    /// [a] ON <key pair> [AND <R-only conjuncts>]` whose block's WHERE holds
    /// exactly one top-level `a.<R's key-pair column> IS NULL` into `NOT
    /// EXISTS (SELECT 1 FROM R [a] WHERE <the ON>)`, put where the `IS NULL`
    /// stood, and remove the join; R50-2 then validates it like the written
    /// `NOT EXISTS`. The conditions are checked on the unwalked AST, so any
    /// other `LEFT JOIN` is `construct_not_allowed` before the projection is
    /// walked: R a base table, qualified names only in the ON, its key-pair
    /// side an earlier source, and R's reference name (or a bare column name
    /// of R) nowhere else in the block. Other non-inner joins are left for
    /// the JOIN loop of [`Walk::select`] to refuse.
    ///
    /// Plan 51 R51-2: a `LEFT JOIN` of a CTE of the method with no top-level
    /// `IS NULL` conjunct on it is left untouched for [`Walk::left_balance`]
    /// to judge; with such an `IS NULL` it stays this refusal.
    pub(super) fn left_anti(&self, sel: &mut Select, order_by: Option<&OrderBy>) -> R<()> {
        loop {
            let [twj] = sel.from.as_slice() else {
                // No FROM, or a comma join (refused by `select`).
                return Ok(());
            };
            let Some(k) = twj.joins.iter().position(|j| {
                matches!(
                    j.join_operator,
                    JoinOperator::Left(_) | JoinOperator::LeftOuter(_)
                ) && !self.balance_candidate(sel, &j.relation)
            }) else {
                return Ok(());
            };
            let at = self.left_check(sel, k, order_by)?;
            let j = sel.from[0].joins.remove(k);
            let (JoinOperator::Left(JoinConstraint::On(on))
            | JoinOperator::LeftOuter(JoinConstraint::On(on))) = j.join_operator
            else {
                return construct();
            };
            let Ok(mut stmts) = Parser::parse_sql(&SQLiteDialect {}, "SELECT 1 FROM r WHERE 1 = 1")
            else {
                return construct();
            };
            let Some(Statement::Query(mut q)) = stmts.pop() else {
                return construct();
            };
            let SetExpr::Select(s) = q.body.as_mut() else {
                return construct();
            };
            let Some(f) = s.from.first_mut() else {
                return construct();
            };
            f.relation = j.relation;
            // `ON (a AND b)`: the outer parentheses are dropped, so the SQL
            // equals the written `NOT EXISTS (… WHERE a AND b)` form.
            let mut on = on;
            while let Expr::Nested(inner) = on {
                on = *inner;
            }
            s.selection = Some(on);
            let Some(w) = sel.selection.as_mut() else {
                return construct();
            };
            let mut cs = Vec::new();
            conjuncts(w, &mut cs);
            let Some(slot) = cs.into_iter().nth(at) else {
                return construct();
            };
            *slot = Expr::Exists {
                subquery: q,
                negated: true,
            };
        }
    }

    /// R51-2: the right side `tf` of a LEFT join is a CTE of the method
    /// (ignoring case) and no top-level WHERE conjunct is `IS NULL` on a
    /// column qualified with its reference or CTE name.
    fn balance_candidate(&self, sel: &Select, tf: &TableFactor) -> bool {
        let TableFactor::Table { name, .. } = tf else {
            return false;
        };
        let [ObjectNamePart::Identifier(tn)] = name.0.as_slice() else {
            return false;
        };
        if !self.ctes.iter().any(|c| eq_ci(&c.name, &tn.value)) {
            return false;
        }
        let Some(r) = ref_name(tf) else {
            return false;
        };
        let Some(w) = &sel.selection else {
            return true;
        };
        let mut cs = Vec::new();
        conjuncts_ref(w, &mut cs);
        !cs.iter().any(|c| match c {
            Expr::IsNull(x) => match bare_expr(x) {
                Expr::CompoundIdentifier(p) => {
                    matches!(p.as_slice(), [q, _] if eq_ci(&q.value, &r) || eq_ci(&q.value, &tn.value))
                }
                _ => false,
            },
            _ => false,
        })
    }

    /// R50-3: the conditions for rewriting join `k` of the block; returns
    /// the index of its `IS NULL` conjunct among the WHERE conjuncts.
    fn left_check(&self, sel: &Select, k: usize, order_by: Option<&OrderBy>) -> R<usize> {
        let twj = &sel.from[0];
        let j = &twj.joins[k];
        if j.global {
            return construct();
        }
        let Some(on) = on_of(&j.join_operator) else {
            return construct();
        };
        // R is a base table, never a CTE.
        let TableFactor::Table { name, .. } = &j.relation else {
            return construct();
        };
        let [ObjectNamePart::Identifier(tn)] = name.0.as_slice() else {
            return construct();
        };
        if self.ctes.iter().any(|c| eq_ci(&c.name, &tn.value)) {
            return construct();
        }
        let Some(t) = self.schema.tables.iter().find(|t| tcloud(t) == tn.value) else {
            return Err(MethodError::named(ErrorClass::UnknownTable, &tn.value));
        };
        let Some(r) = ref_name(&j.relation) else {
            return construct();
        };
        let r_cols: Vec<String> = t
            .columns
            .iter()
            .map(|c| c.alias.clone().unwrap_or_else(|| c.name.clone()))
            .collect();
        // Every cloud column name the block could bind a bare word to.
        let mut all_cols: Vec<String> = self
            .schema
            .tables
            .iter()
            .flat_map(|t| {
                t.columns
                    .iter()
                    .map(|c| c.alias.clone().unwrap_or_else(|| c.name.clone()))
            })
            .collect();
        all_cols.extend(
            self.ctes
                .iter()
                .flat_map(|c| c.cols.iter().filter_map(|o| o.name.clone())),
        );

        // The other sources: none shares R's name; the earlier ones may be
        // the outer side of the key pair.
        let others: Vec<(usize, &TableFactor)> = std::iter::once((0, &twj.relation))
            .chain(
                twj.joins
                    .iter()
                    .enumerate()
                    .filter(|(x, _)| *x != k)
                    .map(|(x, o)| (x + 1, &o.relation)),
            )
            .collect();
        let mut earlier = Vec::new();
        for (pos, tf) in &others {
            let Some(n) = ref_name(tf) else {
                return construct();
            };
            if eq_ci(&n, &r) {
                return construct();
            }
            if *pos <= k {
                earlier.push(n);
            }
        }

        // The ON: qualified names only; exactly one conjunct reaches past R,
        // and it is `R.x = E.y` with E an earlier source.
        let mut on_c = on.clone();
        let mut cs = Vec::new();
        conjuncts(&mut on_c, &mut cs);
        let mut key_col = None;
        for c in cs {
            let n = names(&c.to_string())?;
            if n.bare.iter().any(|b| all_cols.iter().any(|x| eq_ci(b, x))) {
                return construct();
            }
            if n.quals.iter().all(|q| eq_ci(q, &r)) {
                continue;
            }
            if key_col.is_some() {
                return construct();
            }
            let Expr::BinaryOp {
                left,
                op: BinaryOperator::Eq,
                right,
            } = bare_expr(c)
            else {
                return construct();
            };
            let (Expr::CompoundIdentifier(a), Expr::CompoundIdentifier(b)) =
                (bare_expr(left), bare_expr(right))
            else {
                return construct();
            };
            let ([aq, ac], [bq, bc]) = (a.as_slice(), b.as_slice()) else {
                return construct();
            };
            let (rc, eq) = match (eq_ci(&aq.value, &r), eq_ci(&bq.value, &r)) {
                (true, false) => (ac, bq),
                (false, true) => (bc, aq),
                _ => return construct(),
            };
            if !earlier.iter().any(|n| eq_ci(n, &eq.value)) {
                return construct();
            }
            key_col = Some(rc.value.clone());
        }
        let Some(key_col) = key_col else {
            return construct();
        };

        // The WHERE: exactly one `R.<key col> IS NULL`.
        let Some(w) = &sel.selection else {
            return construct();
        };
        let mut cs = Vec::new();
        conjuncts_ref(w, &mut cs);
        let mut at = None;
        for (i, c) in cs.iter().enumerate() {
            if let Expr::IsNull(x) = c {
                if let Expr::CompoundIdentifier(p) = bare_expr(x) {
                    if let [q, col] = p.as_slice() {
                        if eq_ci(&q.value, &r) {
                            if !eq_ci(&col.value, &key_col) || at.is_some() {
                                return construct();
                            }
                            at = Some(i);
                        }
                    }
                }
            }
        }
        let Some(at) = at else {
            return construct();
        };

        // R nowhere else in the block: not in the other WHERE conjuncts,
        // the `SELECT` list, `GROUP BY`, `HAVING`, `ORDER BY` or another ON.
        let allowed = [cs[at] as *const Expr, on as *const Expr];
        if ref_used_elsewhere(sel, order_by, &r, &r_cols, &allowed) {
            return construct();
        }
        Ok(at)
    }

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
        it.share = Some((b.source.clone(), it.fp.clone(), b.fps.clone()));
        // The table it reads, even when no column is named (`COUNT(*)`).
        self.read
            .borrow_mut()
            .push((b.source.clone(), String::new()));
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
        let saved_scalar = std::mem::replace(&mut self.scalar_block, false);
        let r = self.sub_walk(q, outer, item);
        self.scalar_block = saved_scalar;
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
