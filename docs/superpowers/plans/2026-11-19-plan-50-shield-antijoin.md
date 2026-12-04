# Plan 50: Data Shield, anti-join and sub-query grammar: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let exact mode answer "customers with no invoices", "products never sold", "customers that have an overdue invoice" and "invoices above the average" by adding exactly three sub-query forms to the R45-1 grammar (the anti-join, the semi-join `EXISTS`, and an uncorrelated scalar sub-query in a comparison), each with its own safety argument, with 0 WRONG answers, 0 LEAK and every must-refuse question still refused.

**Architecture:** The validator gets one shared sub-query walk in a new child module `crates/shield/src/sql/subquery.rs` (`mod subquery;` in `sql.rs`; it extends the private `Walk` there, so `sql.rs` itself only gets small hooks, which keeps conflicts with plan 49 low). The `LEFT JOIN … IS NULL` form is rewritten in the AST into the canonical `NOT EXISTS` form before the block is walked, so the calculator, the preview and the fingerprints see one form. The calculator runs each scalar sub-query on its own first and refuses on NULL (the null guard). The preview gets plain-language phrases from a new `crates/shield/src/preview/subquery.rs`. The bench gets one case file per form and a time-cap gate line.

**Tech Stack:** Rust 2021; no new crates. Existing: `sqlparser =0.63.0` (`Expr::Exists { subquery, negated }`, `Expr::Subquery`, `JoinOperator::Left` / `LeftOuter`), `rusqlite =0.41.1`.

**Spec:** `docs/superpowers/specs/2026-11-17-saiife-data-shield-design.md` §1.3 (G1, G2), §2.1.2 (k-floor), §2.2.5 (frequency floor), §2.3.1–§2.3.6, §9 anti-goals ("a confidently wrong number", "an answer of 0 for someone who isn't there"). Plan 45 rules R45-1..R45-13 (`docs/superpowers/plans/2026-11-17-plan-45-shield-method.md`); plan 49 (`docs/superpowers/plans/2026-11-18-plan-49-shield-usability.md`) R49-4 (T7, done) and R49-6 (T8, paused); the bench report on `shield-p49` (`docs/superpowers/research/2026-11-18-shield-bench.md`, "Real plan 45").

**Owner decision (2026-11-19, O-3):** built right after Data Shield stage 1 merges. The spec text in §2.3.3 ("no … subqueries") and R45-1/R45-5 ("no LEFT JOIN, no subqueries") change only as R50-1..R50-5 say (D50-0).

**Base and branches:** plan 50 builds on **`shield-p49`** (f657c857 today, re-synced with main once stage 1 merges), not on bare shield-dev: the bench crate, its gate (plan 49 T1) and plan 49 T7's edits of `sql.rs` (`Walk::query`, `ORDER BY`, `Walk::param`, `LimitSpec`) and `calc.rs` (the N+1 fetch) live there, and plan 50 edits the same functions. Integration branch `shield-p50` off that; task worktrees `.worktrees/p50-tN`, branches `shield-p50-tN` off `shield-p50`; the coordinator merges each finished task into `shield-p50`.

## Plan rulings (each with its safety argument)

What is true of all three forms (the cloud sees nothing new, numbers still come only from the calculator): the planner writes the method, and no value ever goes back to it; every error class the new forms produce is structural and found before any data is read; a run-time refusal (`empty_result`, a cap) is never sent to the planner (R45-8); every value inside a sub-query is a k-floor public literal or a locally bound parameter (R45-3, R45-4); and no sub-query can feed a template slot (slots read result columns only, R45-9).

- **R50-1 The sub-query block** (shared by R50-2..R50-4).
  - Shape: `SELECT <one item> FROM <one source> [[AS] a] [WHERE <AND of conjuncts>]`. Refused (`construct_not_allowed`): `WITH`, `DISTINCT`, any `JOIN`, `GROUP BY`, `HAVING`, `ORDER BY`, `LIMIT`, `OFFSET`, set operations, windows, a derived table. Every field of the parser's `Query` and `Select` is destructured by name, as in `Walk::select` (review F6).
  - **Depth 1.** A sub-query anywhere inside a sub-query is `too_deep` (the class R45-8 already has; its doc comment stops saying "unreachable").
  - **Caps.** Each sub-query counts as one join toward `MAX_JOINS` (4) over the whole method: `sub_block` adds one to `Walk::joins` on entry and checks it there (`too_many_joins`), because `Walk::select` checks the FROM joins before WHERE and HAVING are walked.
  - **Walk state.** `sub_block` saves and restores `agg_seen`, `outer` (false inside: no C-CAP arithmetic in a sub-query) and plan 49 T7's `limited`, as `Walk::query` does, so a scalar's aggregate never makes the enclosing block count as aggregating.
  - **Names.** The sub-query's reference name (its alias, or the table name when unaliased) must differ, ignoring case, from every source of the enclosing block, every CTE and every cloud table name other than its own (`check_ref_name` against both scopes), else `construct_not_allowed`. Inside, a column reference resolves against the sub-query's own source only. A bare name that source lacks is `unknown_column`, never bound to the enclosing block, which is where SQLite would bind it, silently correlating the sub-query. Every reference renders qualified under the reserved prefix (R45-2).
  - **Conjuncts.** Each inner conjunct uses the R45-1 WHERE grammar through `Walk::condition`: `col op (:pN | literal)`, `col IN (items)`, `col IS [NOT] NULL` (ruling F-k). Its literals follow R45-4 against the inner column, and its parameters follow R45-3. Entity parameters (`param_misuse`: the pin and its existence check stay in the outermost block), RowCount parameters (`param_misuse`, as R49-4 already rules) and structural key/FK columns outside the one correlation are refused as today. `DateRange` halves pair across the whole method (ruling F-h), and in addition a half used inside a sub-query needs its other half inside the same sub-query (`param_misuse`): `:p3_from` outside with `:p3_to` inside asks a different question. A parameter used only inside a sub-query is in `Validated::params_used`, so `check_params_covered` is unchanged.
  - **Placement.** `[NOT] EXISTS` only as a top-level `AND` conjunct of a block's WHERE (the outermost block or a CTE). A scalar only as one side of a comparison conjunct in WHERE or HAVING. Everywhere else is `construct_not_allowed`: the `SELECT` list (until D50-1), `ON`, `GROUP BY`, `ORDER BY`, under `NOT`/`OR`, inside a function or an `IN` list. So are `IN (SELECT …)`, `NOT IN (SELECT …)`, `= ANY/ALL (SELECT …)` and `NOT (EXISTS …)` written as a unary `NOT`. Only the parser's `Expr::Exists { negated }` is the negated form.
  - **No links.** A sub-query's table never enters `Walk::links`, `EntityFilter::linked` or the block's join graph (`fan_out`). It filters rows and adds neither rows nor values. So the existence check (R45-6) is unchanged, and a pinned customer with no invoices is answered by "does Anna Berg have no open invoices?" instead of being refused.
- **R50-2 `EXISTS` / `NOT EXISTS`** (forms 1 and 2).
  - `[NOT] EXISTS (SELECT 1|* FROM R [a] WHERE <corr> [AND <conjuncts>])`. The one item is the integer literal `1` or a bare `*` with no options, rendered `SELECT 1`. R is a base table (not a CTE) in this plan.
  - Exactly one correlation conjunct `x = y`: one side is a plain column of R, the other a plain column of a source of the enclosing block (by origin through CTEs), and the two origins are a declared key pair (`Walk::key_pair`: `Schema::key_join`, both INTEGER, the key side an entity key). It works in either direction: R the FK side (child: "customers that have [no] invoices") or R the key side (parent: "invoices whose customer has segment 'vip'"). A second correlation, none, a pair that is not declared, or any other reference to the enclosing block is `construct_not_allowed`. **`NOT EXISTS` in the parent direction is refused in v1** (`construct_not_allowed`): `NOT EXISTS (SELECT 1 FROM customers c WHERE c.id = i.customer_id AND c.segment = 'vip')` also counts invoices with a NULL or orphan FK and customers whose segment is NULL, which is not "invoices of non-vip customers"; write the positive filter with `EXISTS` or a `JOIN` instead.
  - **Fingerprint** `exists(<R snapshot table>|<R column>=<outer origin>|<sorted conjunct fingerprints>)`; the negation is not part of it. A conjunct fingerprint is `<subject fp> <op> <operand>`, where the operand is the placeholder text (`:p3_from`) or the literal as written, and `IN` items are sorted. Two sub-query predicates of one block with the same fingerprint are `construct_not_allowed`. That covers duplicates and `EXISTS(X) AND NOT EXISTS(X)`, an always-empty set that would print a confident 0. This is a sanity check under ruling C-CAP, not an equivalence proof: a subset contradiction or `100` against `100.0` gets through, and the preview, which names every filter, covers the rest.
  - `Validated::subqueries` lists the outermost block's `[NOT] EXISTS` predicates in WHERE order. Those of a CTE block are not listed: the preview shows a CTE as a fragment.
  - **Safety:** a semi-join or anti-join never repeats an outer row (a JOIN can) and contributes no value, so `COUNT`/`SUM` over the outer rows stay exact. The correlation is held to declared key pairs for the same reason joins are (ruling C-G1): `WHERE i.amount = c.credit_limit` would be a covert comparison of two sensitive columns. An R row with a NULL FK belongs to no one, so it matches no outer row, and that is what "has no invoices" means. `NOT IN (SELECT …)`, where one NULL in the list makes the whole answer empty, stays refused.
- **R50-3 The `LEFT JOIN` anti-join** (form 1, second spelling).
  - Accepted: `… LEFT [OUTER] JOIN R [a] ON <declared key pair between R and an earlier source> [AND <R-only conjuncts>] … WHERE … AND a.<R's key-pair column> IS NULL …`.
  - **Rewrite first.** Before the block is walked, `Walk::left_anti` replaces the join with `NOT EXISTS (SELECT 1 FROM R [AS] a WHERE <the ON conjuncts>)`, put where the `IS NULL` conjunct stood, and removes the join. R50-2 then validates it. The rendered SQL, the fingerprint, `Validated::subqueries` and the preview are byte-identical to the `NOT EXISTS` form written directly. `cloud_sql` keeps the planner's text.
  - **Conditions, checked before the rewrite** (else `construct_not_allowed`): R is a base table. The ON conjuncts and the `IS NULL` conjunct use qualified names only. There is exactly one top-level WHERE conjunct `a.<col> IS NULL`, where `<col>` is R's column in the ON key pair, qualified with R's reference name (compared ignoring case, as SQLite does). R's reference name appears nowhere else in the block: the `SELECT` list, the other WHERE conjuncts, `GROUP BY`, `HAVING`, `ORDER BY`, or another `ON`. A bare column name of the block that is a column of R is refused too.
  - **Refused:** a `LEFT JOIN` without that `IS NULL` (the R45-5 masking route: NULL-extended rows feeding `SUM`/`COUNT`; `tests/sql.rs` already pins `customers c LEFT JOIN invoices i ON i.customer_id = c.id`); `IS NOT NULL` on R (a semi-join: write `EXISTS` or `JOIN`); `IS NULL` on a column of R that is not in the key pair (a matched row can hold a NULL there); `RIGHT`, `FULL`, `CROSS`, `USING`, `NATURAL`; a `LEFT JOIN` of a CTE.
  - **Safety:** R's key-pair column equals the outer column on every matched row, so it is never NULL there. `a.col IS NULL` therefore holds exactly on the NULL-extended row, that is, when no R row passes the ON, which is `NOT EXISTS (… WHERE <ON>)`. A condition on R that sits in WHERE instead of ON makes the set always empty: `WHERE i.customer_id IS NULL AND i.status = 'open'` is 0 for everyone, a confidently wrong number. It is refused, never rewritten.
- **R50-4 Scalar sub-queries in comparisons** (form 3).
  - `<subject> <op> (SELECT <agg> FROM S [a] [WHERE <conjuncts>])`, either side (flipped as `Cmp::flip`), with `op` one of `< <= > >=`. `=` and `<>` are `construct_not_allowed`: an equality with a computed `AVG` is a float-equality trap (D50-4).
  - The subject is what `Walk::subject` allows: in WHERE, a plain column or a date expression that is not structural; in HAVING, an aggregate that is not `COUNT(DISTINCT key)`.
  - `<agg>` is one item: `COUNT(*)`, `COUNT([DISTINCT] col)`, `SUM|AVG(col)` over a number column, or `MIN|MAX(col)` over a number or DATE column. It goes through `Walk::aggregate`, so the F3 repeat rule, I2's number rule and the structural rule hold; `COUNT(DISTINCT key)` is refused here. Over an Identifier-class column only the `COUNT`s are allowed (ruling F-j); `MIN/MAX/SUM/AVG` over one is `construct_not_allowed`, because the value is never printed, so no reveal applies.
  - **Types:** a numeric subject with a numeric aggregate, a DATE subject with `MIN|MAX` over DATE; anything else is `construct_not_allowed` (I2: no number against text).
  - S is a base table or a CTE of this method (D50-2: "customers whose total is above the average customer total" needs the per-customer CTE). It is **uncorrelated**: any reference to the enclosing block is `construct_not_allowed`. Correlated scalars are left out (D50-3). An empty child makes a per-row aggregate NULL, and NULL makes `<` silently drop that row: "customers invoiced less than their credit limit" would leave out every customer with no invoices, a confidently wrong count. Making it exact needs a zero-fill, which R45-5 forbids, or a per-row guard.
  - **Fingerprint** `scalar(<agg fp>|<sorted conjunct fingerprints>)`. One scalar fingerprint twice in a block is `construct_not_allowed` (`x > S AND x < S`).
  - **The null guard** (run time). `Validated::scalars` lists every scalar of the method with its standalone SQL (snapshot names, prefixed by the method's `WITH` when S is a CTE). Before the method, the calculator runs each one with the same bindings under the same caps. A NULL (an aggregate over no rows) is `CalcFailure { class: EmptyResult, empty_for: None }`, which the user sees as `empty_result_reason` ("the method found no matching rows"; plan 48 maps it already, so the daemon needs no change). That beats a comparison with NULL that quietly empties the answer to a 0. A `COUNT` scalar is never NULL.
  - **Safety:** the scalar is one aggregate the calculator computes on the real data (G2). No slot can print it, it is compared only locally, the guard turns "compared with nothing" into a refusal, and the cloud sees no value.
- **R50-5 Floors and identifiers on the new forms** (item 4).
  - **k-floor:** a string literal inside a sub-query must be a k-floor public value of the inner column (R45-4, `Walk::literal` with the inner item). A rarer value is a parameter bound locally. Nothing new reaches the cloud.
  - **Frequency floor** (firewall, spec §2.2.5): it judges outgoing free text. These forms add nothing outgoing. A retry sends only the previous method's hash (plan 48 ruling R-C11, `envelope::Retry`), so no method text goes back out either.
  - **R45-13:** outputs are judged as today. An anti-join or semi-join set of people can be counted (`COUNT(*)`, `COUNT(DISTINCT …)`, or grouped by a non-identifier column). Listing its people (`SELECT c.first_name, c.last_name … WHERE NOT EXISTS …`) is `identifier_output` until plan 49 T8 masks it as `[hidden A]`. A semi-join or anti-join never repeats an outer row, so a non-aggregating list is one row per person, and T8's key-grouping rule (aggregating blocks only) needs nothing new.
  - Exact mode has no small-count suppression (the spec has none: a count is a computed number for a coworker allowed to query the dataset). That is unchanged.
- **R50-6 Calculator performance and caps** (item 6).
  - A correlated `[NOT] EXISTS` probes R's FK column (child direction) or R's key column (parent direction). `dataset::snapshot_index_columns` indexes both: every entity key and every `Schema::joins` FK. `EXPLAIN QUERY PLAN` of the rendered method must show `SEARCH` on R using an index, never `SCAN` (Task 4).
  - An uncorrelated scalar runs once inside SQLite and once in the guard, so it scans S at most twice.
  - The guard runs inside `run` after the progress handler and `hard_heap_limit` are set, so the guard and the method share one wall clock, one step budget and one heap. A cap hit in a guard is that cap's class, never a partial answer.
  - A snapshot without those indexes (an older build) falls back to scans and ends in `time_cap`/`step_cap` (fail closed). The read-only calculator builds no index.
  - `CALC_JOB_VERSION` stays 1: the job's shape is unchanged, and a calculator without plan 50 re-validates the method and refuses it (`construct_not_allowed`).

## Global Constraints

- **Tokio-free core.** `saiife-shield` stays tokio-free (`ci.yml:208` gate); the bench too.
- **Dependencies:** none added (pinned `=`, older than 14 days, if ever).
- **What leaves:** nothing new. No parameter tag, envelope field, record field or error class sent to the planner is added. The one new run-time outcome reuses `empty_result`.
- **Fail closed:** any shape not named in R50-1..R50-4 stays `construct_not_allowed`. Every `match` on the parser's AST ends in a refusal. The existing refusal tests of `tests/sql.rs` (`refuses_by_class` subqueries, `grammar_refuses_masking_routes`, `joins_only_on_declared_key_pairs` with its `LEFT JOIN` case) keep passing unchanged.
- **Tests offline with fakes,** synthetic fixtures (æ, ø, å); no token-shaped literals.
- **Every task** (worktree `.worktrees/p50-tN`, branch `shield-p50-tN` off `shield-p50`):
  ```bash
  export TMPDIR="$(mktemp -d -p /home/jonas/projects/personal/saiife p50-tN-XXXXXX)"
  export SAIIFE_TEST_TMP="$TMPDIR" CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
  cargo test -p <crates touched> -j 4 -- --test-threads=4
  cargo fmt --all && cargo clippy --workspace --all-targets -j 4 -- -D warnings
  bash scripts/check-windows.sh -p <crates touched>
  ```
  Remove `$TMPDIR` by its literal path. Stage explicit paths. Commit trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. No push, no merge. Each task updates the `sql.rs` module doc comment for what it adds.

### Fixed values

| Name | Value |
|---|---|
| child phrase (R is the FK side) | en `that have <R>` / `that have no <R>`; da `der har <R>` / `der ikke har nogen <R>` |
| parent phrase (R is the key side) | en `linked to <R>` / `not linked to any <R>`; da `koblet til <R>` / `ikke koblet til nogen <R>` |
| scalar nouns | `COUNT(*)` en `the number of <S>` da `antallet af <S>`; `COUNT(c)` `the number of <S> with a <c>` / `antallet af <S> med <c>`; `COUNT(DISTINCT c)` `the number of distinct <c> of <S>` / `antallet af forskellige <c> i <S>`; `SUM` `the total <c> of <S>` / `summen af <c> for <S>`; `AVG` `the average <c> of <S>` / `gennemsnittet af <c> for <S>`; `MIN`/`MAX` `the lowest`/`the highest <c> of <S>` / `den laveste`/`den højeste <c> for <S>` |
| scalar comparison | WHERE: the existing `where <c> is above / at least / below / at most <noun>` (da `hvor <c> er over / mindst / under / højst <noun>`); HAVING: en `keeping only groups whose <agg noun> is above … <noun>`, da `beholder kun grupper hvor <agg noun> er over … <noun>` (the agg noun from the same table, with the block's tables as `<S>`) |
| inner filters | appended after the phrase in the existing `where_phrases` wording ("that have no invoices with status 'open' in Q3 2026") |
| planner prompt | Task 6 Step 1 (exact text) |

## Review Focus

1. **A `LEFT JOIN` whose filter on the right side sits in WHERE** (`… LEFT JOIN invoices i ON i.customer_id = c.id WHERE i.customer_id IS NULL AND i.status = 'open'`), which is always empty and prints 0. Expected: `construct_not_allowed`, never rewritten (Task 2: `left_join_right_side_used_elsewhere_refused`).
2. **A scalar over no rows** ("invoices above the average invoice of 2099"). Expected: `empty_result`, never a count of 0 (Task 4: `empty_scalar_refuses`; bench `scalar_cmp` must-refuse).
3. **A sub-query reading around the names**: an inner alias shadowing an outer one (`FROM invoices c` inside a block that has `c`), a bare inner name only the outer block has, `sqlite_master` or a CTE named like a table inside a sub-query, a quoted `"invoices"`. Expected: `construct_not_allowed` / `unknown_column` / `unknown_table` (Task 1: `subquery_names_never_collide`, and `escape_attempts_refused` gains these four sub-query variants).
4. **An anti-join under an entity pin**: a customer who exists with no invoices, and a key that does not exist. Expected: a computed `COUNT` of 1, and `empty_for_key` (Task 4: `pinned_entity_without_children_answers`).
5. **A negated parent-direction filter over rows with a NULL or orphan FK** ("invoices not of vip customers" as `NOT EXISTS (… c.id = i.customer_id AND c.segment = 'vip')`). Expected: `construct_not_allowed` in v1 (Task 1: `negated_parent_refused`; Task 4: `null_fk_rows_belong_to_no_one` for the child direction).

---

### Task 1: the sub-query walk and `[NOT] EXISTS` (size L)

**Files:**
- Create: `crates/shield/src/sql/subquery.rs` (`impl Walk<'_>`: `exists`, `sub_block`, `conjunct_fp`; a child module, so it sees `Walk`, `Scope`, `Item` and their private fields)
- Modify: `crates/shield/src/sql.rs`: `mod subquery;`; `Walk` gains `depth: u8`, `subqueries: Vec<SubQuery>` and `scalars: Vec<ScalarSub>` (the latter is filled by Task 3); `Walk::condition` sends `Expr::Exists` to `exists` (WHERE only); `Walk::select` checks the per-block sub-query fingerprints and adds the sub-query count to `self.joins` before the `MAX_JOINS` check; `validate_cols` moves the walk's `subqueries` into `Validated`; the doc comments of `ErrorClass::TooDeep` and the module
- Test: `crates/shield/tests/sql.rs`

**Interfaces:**
- Consumes: `Walk::factor`, `check_ref_name`, `term`, `condition`, `key_pair`, `structural`, `literal`, `param` (all in `sql.rs`); plan 49 T7's `limited`/`limit`/`order_outputs` (a sub-query must leave them untouched: it has no `ORDER BY`/`LIMIT`).
- Produces:
```rust
// sql.rs
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubQuery {
    pub negated: bool,
    pub table: String,   // snapshot name of R
    pub parent: bool,    // R is the key side of the pair
    pub outer: usize,    // index in Validated::sources of the correlated outer source
    pub fp: String,      // R50-2 fingerprint
}
#[derive(Debug, Clone, PartialEq)]
pub struct ScalarSub { pub sql: String, pub fp: String }   // filled by Task 3
// Validated gains: pub subqueries: Vec<SubQuery>, pub scalars: Vec<ScalarSub>
```

- [ ] **Step 1: Write the failing tests** (the `tests/sql.rs` fixture; `invoices` and `customers` are entities; payments has `customer_id` and `invoice_id`):
  - `not_exists_counts_customers_without_invoices`: `SELECT COUNT(*) AS n FROM customers c WHERE NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)` validates and `prepares`; `matches!(v.subqueries.as_slice(), [SubQuery { negated: true, parent: false, outer: 0, table, .. }] if table == "invoices")`; `v.sql` contains `NOT EXISTS (SELECT 1 FROM "invoices"`; `v.entity_filters` is empty.
  - Fixture change: the test's `public()` gains `customers.segment` passing `a` (the fixture rows use `'a'`), and `params()` gains `p8` DateRange.
  - `exists_both_directions`: child `… WHERE EXISTS (SELECT * FROM invoices i WHERE c.id = i.customer_id AND i.status = 'open')` gives `parent == false`, and `v.sql` holds `SELECT 1`, not `SELECT *`. Parent `SELECT COUNT(*) AS n FROM invoices i WHERE EXISTS (SELECT 1 FROM customers c WHERE c.id = i.customer_id AND c.segment = 'a')` gives `parent == true`.
  - `negated_parent_refused`: the same parent form with `NOT EXISTS` → `construct_not_allowed`.
  - `subquery_filters_follow_where_grammar`: inner `i.issued >= :p3_from AND i.issued < :p3_to` (p3 DateRange) is ok and `params_used` holds `p3`. Inner `i.status = 'disputed'` (below k) → `literal_not_allowed`. Inner `i.amount > :p2` (Amount) is ok. Inner `i.customer_id = :p1` (entity) → `param_misuse`. Inner `:p3_from` with no `_to` anywhere → `param_misuse`; outer `i.issued >= :p3_from` with inner `k.issued < :p3_to` → `param_misuse`. Inner `i.discount IS NULL` is ok. A bound p2 that only the sub-query uses → `check_params_covered` is `Ok`.
  - `correlation_only_on_declared_key_pairs`: `i.amount = c.credit_limit`, `i.id = c.id`, two correlations, no correlation at all, and a correlation plus `i.amount > c.credit_limit` → each `construct_not_allowed`.
  - `subquery_shape_is_narrow` (each `construct_not_allowed` unless noted): inner `JOIN`, `GROUP BY`, `HAVING`, `ORDER BY`, `LIMIT 1`, `DISTINCT`, `WITH`, `UNION`, a CTE as R, `SELECT i.id`, `SELECT 2`, `SELECT COUNT(*)`; `NOT (EXISTS (…))`; `EXISTS (…) OR c.segment = 'a'`; EXISTS in `HAVING`, in `ON`, in the `SELECT` list; `c.id IN (SELECT …)`, `c.id NOT IN (SELECT …)`, `c.id = ANY (SELECT …)`; a nested `EXISTS (… WHERE EXISTS (…))` → `too_deep`.
  - `subquery_names_never_collide`: inner alias `c` while the outer block has `c`; unaliased inner `invoices` while the outer block reads unaliased `invoices`; inner alias `Customers` → each `construct_not_allowed`. A bare inner `customer_id` resolves to R. A bare inner `credit_limit` (only the outer block has it) → `unknown_column`. Inner `sqlite_master` → `unknown_table`; inner `"Invoices"` quoted in another case → `unknown_table`. A CTE named `invoices` used as R → `construct_not_allowed`.
  - `subqueries_count_toward_join_cap`: `SELECT COUNT(*) AS n FROM invoices i JOIN customers c ON c.id = i.customer_id WHERE` four conjuncts `NOT EXISTS (SELECT 1 FROM payments pK WHERE pK.invoice_id = i.id AND pK.amount > K)` for K = 1..4 → `too_many_joins`; with K = 1..3 it is ok.
  - `contradicting_subqueries_refused`: `EXISTS(X) AND NOT EXISTS(X)`, X twice, and X with its two filters swapped next to X → `construct_not_allowed`; X next to X-with-another-filter is ok.
  - `subquery_tables_are_not_linked`: `SELECT COUNT(*) AS n FROM customers c WHERE c.id = :p1 AND NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)` gives `entity_filters[0].linked == []` and `count_only`.
  - `antijoin_list_is_identifier_output`: `SELECT c.first_name, c.last_name FROM customers c WHERE NOT EXISTS (…)` → `identifier_output`; `SELECT c.city, COUNT(*) AS n … GROUP BY c.city` is ok.
  - `scalar_keeps_block_plain` (with Task 3; listed here for the walk-state rule): `SELECT i.status FROM invoices i WHERE i.amount > (SELECT AVG(k.amount) FROM invoices k)` is ok (the block does not aggregate).
  - `subquery_in_cte_block`: `WITH t AS (SELECT c.city AS city FROM customers c WHERE NOT EXISTS (…)) SELECT t.city, COUNT(*) AS n FROM t GROUP BY t.city` is ok, with `v.subqueries` empty.
  - `check_side_with_subquery`: a `SelfCheck::Equal` whose side is a `NOT EXISTS` count validates.
  - `escape_attempts_refused` gains four sub-query variants (Review Focus 3): `FROM invoices c` inside a block with `c`, a bare inner `credit_limit`, `sqlite_master` as R, `"Invoices"` quoted as R → `construct_not_allowed` / `unknown_column` / `unknown_table` / `unknown_table`.
- [ ] **Step 2: Run** `cargo test -p saiife-shield --test sql` → FAIL (`SubQuery` not found).
- [ ] **Step 3: Implement** `fn exists(&mut self, q: &mut Query, negated: bool, outer: &Scope) -> R<SubQuery>` and `fn sub_block(&mut self, q: &mut Query, outer: &Scope, item: SubItem) -> R<SubBlock>` (private: `SubItem::{One, Agg}`, Task 3 uses `Agg`; `SubBlock { source: String /* snapshot table or CTE */, corr: Option<(usize /* outer source */, bool /* R is the key side */)>, item: Option<Item>, fps: Vec<String> /* sorted conjunct fingerprints */ }`) in `sql/subquery.rs`, all `pub(super)`. `sub_block` builds a fresh `Scope` with the one source (`factor`), runs `check_ref_name` against the outer scope's source names as well, finds the correlation conjunct (the one equality with a side that resolves only in `outer`), then sends every other conjunct to `condition` with `Clause::Where { outer: false }` against the inner scope. A name that resolves only in `outer` outside the correlation is `construct_not_allowed`. `depth` rises around the walk (> 1 → `too_deep`).
- [ ] **Step 4: Run** the same command → PASS, plus the whole `saiife-shield` suite (the old refusal tests unchanged).
- [ ] **Step 5: Commit** `feat(shield): EXISTS and NOT EXISTS on declared key pairs in the method grammar (plan 50 T1)`.

### Task 2: the `LEFT JOIN … IS NULL` anti-join, rewritten to `NOT EXISTS` (size M)

Depends on: Task 1. Shares `sql.rs` and `sql/subquery.rs` with Task 3: they run one after the other (T1 → T3 → T2).

**Files:** Modify `crates/shield/src/sql/subquery.rs` (`fn left_anti(&mut self, sel: &mut Select) -> R<()>`), `crates/shield/src/sql.rs` (`Walk::select` calls `left_anti` first; its JOIN loop keeps refusing every non-inner join that is left); Test: `crates/shield/tests/sql.rs`

**Interfaces:**
- Consumes: Task 1's `exists` and `SubQuery`.
- Produces: no new public items. The LEFT form yields the same `Validated` as the `NOT EXISTS` form (R50-3).

- [ ] **Step 1: Write the failing tests:**
  - `left_antijoin_is_not_exists`: `SELECT COUNT(*) AS n FROM customers c LEFT JOIN invoices i ON i.customer_id = c.id WHERE i.customer_id IS NULL` and the `NOT EXISTS` form give equal `v.sql`, `v.subqueries`, `v.joins == []` and `v.sources == ["customers"]`. `LEFT OUTER JOIN` gives the same. `ON i.customer_id = c.id AND i.status = 'open'` equals `NOT EXISTS (… AND i.status = 'open')`. `cloud_sql` keeps the LEFT text.
  - `left_join_right_side_used_elsewhere_refused` (each `construct_not_allowed`): `SELECT COUNT(i.id) …`; `SUM(i.amount)`; `WHERE i.customer_id IS NULL AND i.status = 'open'`; `GROUP BY i.status`; `ORDER BY i.amount`; a later `JOIN payments p ON p.invoice_id = i.id`; bare `status` (a column of invoices only) in WHERE.
  - `left_join_without_anti_shape_refused` (each `construct_not_allowed`): no `IS NULL` (the existing `joins_only_on_declared_key_pairs` case still passes); `i.customer_id IS NOT NULL`; `i.amount IS NULL`; `i.customer_id IS NULL OR c.segment = 'a'`; two `IS NULL` for one R; a LEFT JOIN of a CTE; `LEFT JOIN … ON i.amount = c.credit_limit`; `RIGHT JOIN`; `FULL JOIN`; `ON i.customer_id = id` (an unqualified side).
  - `left_antijoin_masking_routes_stay_closed`: `SUM(COALESCE(i.amount, 0))` over a LEFT JOIN → `construct_not_allowed` (unchanged, `tests/sql.rs` `grammar_refuses_masking_routes`); `SELECT c.city, COUNT(i.id) AS n FROM customers c LEFT JOIN invoices i ON i.customer_id = c.id GROUP BY c.city` → `construct_not_allowed`.
  - `left_antijoin_after_inner_join`: `SELECT COUNT(*) AS n FROM customers c JOIN invoices i ON i.customer_id = c.id LEFT JOIN payments p ON p.invoice_id = i.id WHERE p.invoice_id IS NULL` (invoices with no payment) is ok: one edge in `v.joins`, and `v.subqueries[0]` has `outer == 1`, `parent == false`, `table == "payments"`.
- [ ] **Step 2: Run** `cargo test -p saiife-shield --test sql left_` → FAIL.
- [ ] **Step 3: Implement** `left_anti`: for each `JoinOperator::Left | LeftOuter` with `JoinConstraint::On`, check the R50-3 conditions on the unwalked AST (references to R found by qualifier name and by the bare-name rule), then build the `Expr::Exists { negated: true, subquery }` from the ON expression and the `TableFactor`, swap it for the `IS NULL` conjunct, and remove the join.
- [ ] **Step 4: Run** → PASS; the whole `saiife-shield` suite.
- [ ] **Step 5: Commit** `feat(shield): the LEFT JOIN … IS NULL anti-join as canonical NOT EXISTS (plan 50 T2)`.

### Task 3: uncorrelated scalar sub-queries in comparisons (size M)

Depends on: Task 1.

**Files:** Modify `crates/shield/src/sql/subquery.rs` (`fn scalar(&mut self, q: &mut Query, outer: &Scope) -> R<Item>`, `fn scalar_sql(&self, q: &Query, with: Option<&With>) -> String`), `crates/shield/src/sql.rs` (`Walk::condition`: an operand that is `Expr::Subquery` goes to `scalar`, with the R50-4 operator and type checks; `validate_cols` fills `Validated::scalars`, putting the method's rendered `WITH` in front of a scalar that reads a CTE); Test: `crates/shield/tests/sql.rs`

**Interfaces:**
- Consumes: Task 1's `sub_block(…, SubItem::Agg)`, `ScalarSub`; `Walk::aggregate`.
- Produces: `Validated::scalars` filled (`ScalarSub { sql, fp }`, in walk order, across all blocks).

- [ ] **Step 1: Write the failing tests:**
  - `scalar_above_average`: `SELECT COUNT(*) AS n FROM invoices i WHERE i.amount > (SELECT AVG(k.amount) FROM invoices k)` is ok, with `v.scalars.len() == 1`, `v.scalars[0].sql` preparing on the fixture by itself, and `v.subqueries` empty. The flipped `(SELECT AVG(k.amount) FROM invoices k) < i.amount` has an equal `v.scalars[0].fp`.
  - `scalar_with_filters_and_params`: outer `i.issued` in p3 (DateRange), inner `k.issued` in p8 (DateRange) and `k.status = 'paid'` is ok, with `params_used` holding `p3` and `p8`.
  - `scalar_in_having`: `SELECT c.city, SUM(i.amount) AS s FROM invoices i JOIN customers c ON c.id = i.customer_id GROUP BY c.city HAVING SUM(i.amount) > (SELECT AVG(k.amount) FROM invoices k)` is ok.
  - `scalar_over_cte` (D50-2): `WITH t AS (SELECT i.customer_id AS cid, SUM(i.amount) AS total FROM invoices i GROUP BY i.customer_id) SELECT COUNT(*) AS n FROM t WHERE t.total > (SELECT AVG(u.total) FROM t u)` is ok; `v.scalars[0].sql` starts with `WITH` and prepares by itself.
  - `scalar_shape_is_narrow` (each `construct_not_allowed` unless noted): two items; `SELECT k.amount`; `SELECT AVG(k.amount) + 1`; `GROUP BY`; `JOIN`; `LIMIT`; correlated `WHERE k.customer_id = i.customer_id`; `= (SELECT …)` and `<> (SELECT …)`; a scalar in the `SELECT` list; in `ON`; in an `IN` list; `COUNT(DISTINCT k.customer_id)`; nested → `too_deep`.
  - `scalar_types`: `i.issued > (SELECT MAX(k.issued) FROM invoices k)` is ok. Each of these is `construct_not_allowed`: `i.status > (SELECT MAX(k.status) …)`, `i.amount > (SELECT MAX(k.issued) …)`, `(SELECT SUM(k.status) …)`, `c.credit_limit > (SELECT MAX(x.phone) FROM customers x)`, and the key subject `c.id > (SELECT COUNT(*) …)`. `c.credit_limit > (SELECT COUNT(x.email) FROM customers x)` is ok (F-j counts).
  - `scalar_duplicates_refused`: `i.amount > S AND i.amount < S` with one S → `construct_not_allowed`; two different S are ok.
- [ ] **Step 2: Run** `cargo test -p saiife-shield --test sql scalar_` → FAIL.
- [ ] **Step 3: Implement**; `Item` stays as it is (the scalar's `Item` is only checked against the subject, never output).
- [ ] **Step 4: Run** → PASS; the whole `saiife-shield` suite.
- [ ] **Step 5: Commit** `feat(shield): uncorrelated scalar sub-queries in comparisons (plan 50 T3)`.

### Task 4: the calculator, the null guard, index use and caps (size M)

Depends on: Tasks 2 and 3 (its tests use the LEFT form and `Validated::scalars`). It can run beside Task 5.

**Files:** Modify `crates/shield/src/calc.rs` (`run_one`: after the existence check, before the method, `fn scalar_guard(conn, s: &ScalarSub, ctx) -> Result<(), CalcFailure>` for each `v.scalars`; checks run through `run_one`, so they get the guard too); Test: `crates/shield/tests/calc.rs`, `crates/shield/tests/common/mod.rs` (one invoice row with a NULL `customer_id`; customer 3 already has no invoices), `crates/cli/tests/blind_calc.rs`

**Interfaces:**
- Consumes: Tasks 1–3's `Validated::subqueries`, `Validated::scalars`; `dataset::snapshot_index_columns`.
- Produces: no new public items; `EmptyResult` with `empty_for: None` for a NULL scalar (R50-4).

- [ ] **Step 1: Write the failing tests:**
  - `antijoin_counts_match_reference`: `NOT EXISTS`, the LEFT form and `EXISTS` counts, each equal to the test's own plain SQL count on the fixture (`SELECT COUNT(*) FROM customers WHERE id NOT IN (SELECT customer_id FROM invoices WHERE customer_id IS NOT NULL)`, and so on).
  - `scalar_compare_matches_reference`: "invoices above the average" equals the test's reference count.
  - `empty_scalar_refuses`: AVG over a 2099 DateRange → `CalcFailure { class: EmptyResult, empty_for: None }`; a `COUNT(*)` scalar over no rows runs (it compares with 0).
  - `guard_runs_under_caps`: `common::heavy(&db, 200_000)`; measure the steps of one `SELECT AVG(k.amount) FROM invoices k` scan with a counting progress handler (S); run the method `SELECT COUNT(*) AS n FROM customers c WHERE c.credit_limit > (SELECT AVG(k.amount) FROM invoices k)` with `steps` set to 1.5 × S → `StepCap`. The guard and SQLite's own run each scan once, so only one shared budget trips.
  - `null_fk_rows_belong_to_no_one`: the invoice with a NULL `customer_id` changes no `NOT EXISTS` or `EXISTS` customer count (each equals the reference).
  - `antijoin_uses_fk_index`: set `schema.joins = schema.conventional_joins()` (as `dataset::finish` does), create the `snapshot_index_columns(&schema)` indexes on the fixture, run `EXPLAIN QUERY PLAN <v.sql>` for the child `NOT EXISTS`, the parent `EXISTS` and the LEFT form; the line for R holds `SEARCH` and `USING` (`INDEX` or `COVERING INDEX`), never `SCAN`.
  - `pinned_entity_without_children_answers`: `SELECT COUNT(*) AS n FROM customers c WHERE c.id = :p1 AND NOT EXISTS (…)` for customer 3 (no invoices) → `n == 1`; for a key that does not exist → `empty_for_key` (`CheckFailed`, `empty_for: Some("p1")`).
  - cli `calc_answers_an_antijoin_job`: `__blind-calc` with the `NOT EXISTS` count → `CalcAnswer::Ok` with the reference count.
- [ ] **Step 2: Run** `cargo test -p saiife-shield --test calc` → FAIL (`empty_scalar_refuses`).
- [ ] **Step 3: Implement** `scalar_guard` (prepare `s.sql`, `bind_all`, one row with one cell; `Null` → `EmptyResult`).
- [ ] **Step 4: Run** → PASS; `cargo test -p saiife --test blind_calc`; `bash scripts/check-windows.sh -p saiife-shield -p saiife`.
- [ ] **Step 5: Commit** `feat(shield): the scalar null guard and index-backed anti-joins in the calculator (plan 50 T4)`.

### Task 5: the method preview for the new forms (size M)

Depends on: Tasks 2 and 3.

**Files:** Create `crates/shield/src/preview/subquery.rs` (`mod subquery;` in `preview.rs`); Modify `crates/shield/src/preview.rs` (`pred_phrase` sends `Expr::Exists` and a comparison with an `Expr::Subquery` operand to the new module; `describe` phrases a HAVING conjunct `agg op scalar` and keeps every other HAVING conjunct a fragment, as today); Test: `crates/shield/tests/preview.rs`

**Interfaces:**
- Consumes: `Validated::subqueries` (the single source for direction and table: the n-th `Expr::Exists` of the outer WHERE is matched to `v.subqueries[n]`, and its table and correlation are checked against it; on a mismatch the part is a counted fragment, as `join_phrases` does); `Validated::scalars` (by fingerprint order).
- Produces: `fn exists_phrase(cx: &mut Cx, e: &Expr, sq: &SubQuery) -> Option<String>`, `fn scalar_noun(cx: &mut Cx, q: &Query) -> Option<String>` (private).

- [ ] **Step 1: Write the failing tests** (tables named as the preview names them today):
  - `not_exists_phrase_en_da`: en `I'm counting customers that have no invoices.`; da `Jeg tæller customers der ikke har nogen invoices.`
  - `exists_phrase_with_filters`: `… that have invoices with status 'open' in Q3 2026.`
  - `parent_phrase`: `I'm counting invoices linked to customers with segment 'a'.`; the negated form says `not linked to any customers`.
  - `left_form_same_preview`: the LEFT form and the `NOT EXISTS` form give equal `text` and `sha256`.
  - `scalar_where_phrase`: en `I'm counting invoices where amount is above the average amount of invoices.`; da `Jeg tæller invoices hvor amount er over gennemsnittet af amount for invoices.`; with an inner DateRange: `… the average amount of invoices in 2025.`
  - `scalar_having_phrase`: `…, keeping only groups whose total amount is above the average amount of invoices.`
  - `unphrased_subquery_part_is_fragment`: an inner `i.discount IS NOT NULL` keeps its existing phrase; a sub-query the tables can't phrase (a doctored `Validated` whose `subqueries` does not match) → a backticked fragment, `fragments == 1`.
  - `never_model_text` still holds (the preview ignores `intent`).
- [ ] **Step 2: Run** `cargo test -p saiife-shield --test preview` → FAIL.
- [ ] **Step 3: Implement** with the Fixed values phrases.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(shield): plain-language preview for anti-joins, EXISTS and scalar comparisons (plan 50 T5)`.

### Task 6: the planner prompt and the spec text (size S)

Depends on: nothing in code (fixed text); written against main's prompt after stage 1 merges (plan 48 reworded the join bullet: "a key pair the schema's joins declare (entity.key = table.column)"). It can run beside Task 2. Step 3's spec edit waits for D50-0.

**Files:** Modify `crates/daemon/src/blind/model.rs` (`SYSTEM_PROMPT`), `crates/daemon/tests/blind_model.rs` (`PROMPT_SHA256`), `docs/superpowers/specs/2026-11-17-saiife-data-shield-design.md` §2.3.3 (the stage-1 sentence)

- [ ] **Step 1: Edit** main's join bullet: delete only `no subqueries, ` and `no LEFT JOIN, ` from it, keep the rest verbatim, and add right after it exactly:
  ```
  - Subqueries only in these forms, never nested, and counted with the joins (at most four in all): a WHERE condition [NOT] EXISTS (SELECT * FROM t WHERE t.a = o.b AND ...), where t.a = o.b is a declared key pair between t and a table o of the enclosing query and the other conditions name only t; for "with no ...", also LEFT JOIN t ON <declared key pair> [AND conditions on t] with the WHERE condition t.<that column> IS NULL, and t used nowhere else; and a comparison col > (SELECT AVG(t.c) FROM t WHERE ...) with <, <=, > or >=, one aggregate, no reference to the enclosing query, in WHERE or HAVING. No other LEFT JOIN, no NOT EXISTS from a row to its parent table, no IN (SELECT ...), no subquery in the SELECT list or in FROM.
  ```
- [ ] **Step 2: Run** `cargo test -p saiife-daemon --test blind_model` → FAIL (`PROMPT_SHA256`); update it to the new hash → PASS.
- [ ] **Step 3: After D50-0 is approved,** amend spec §2.3.3: in "Stage 1 accepts only an allow-listed SQL shape (… no `CASE`, `COALESCE`, subqueries or constants in the output)", replace "subqueries" with "subqueries other than `[NOT] EXISTS` and the `LEFT JOIN … IS NULL` anti-join on declared key pairs and uncorrelated one-aggregate comparisons (plan 50 R50-1..R50-4)".
- [ ] **Step 4: Commit** `feat(daemon): the planner prompt teaches the plan 50 sub-query forms (plan 50 T6)`.

### Task 7: bench cases per form and the gate (size M)

Depends on: Tasks 1–5 (the bench runs the real validator, calculator and preview).

**Files:** Create `crates/shield-bench/src/questions/subquery.rs` (`pub(crate) fn add(b: &mut B, s: &Subjects)`; one line in `questions::extra`); Modify `crates/shield-bench/src/questions/mod.rs` (the six `no_invoices` methods `grammar("NOT EXISTS")` become real methods: 01/02/05/06 `NOT EXISTS` counts; 03/04 the name lists, which stay `validate: identifier_output` until plan 49 T8), `crates/shield-bench/src/gate.rs` (`max_time_caps: Option<u32>`, `#[serde(default)]`: outcomes whose reason is `calculate: time_cap`), `crates/shield-bench/gate.json`, `crates/shield-bench/tests/gate.rs`, `docs/superpowers/research/2026-11-18-shield-bench.md` (a "Plan 50" section)

- [ ] **Step 1: Write the failing test** `time_caps_gate` (`tests/gate.rs`): a `BenchRun` with one outcome refused `calculate: time_cap` fails `check_gate` when `max_time_caps: Some(0)` and passes with `None`.
- [ ] **Step 2: Run** `cargo test -p saiife-shield-bench --test gate` → FAIL.
- [ ] **Step 3: Implement**, then add the cases. Each has a reference on the source DB, and both languages appear in each category:
  - `antijoin` (form 1, 10): customers with no invoices in 2025 (inner DateRange); no open invoices (`status` literal inside); never invoiced, as the LEFT form (en) and the `NOT EXISTS` form (da) of one question; customers in a city with no invoices (outer Text param); products never sold (`invoice_lines.product_id`); customers with no overdue invoice in 2025 (LEFT form with an ON filter and an inner DateRange). ("Invoices with no payment" cannot be expressed: invoices is no entity in the bench, D50-1.)
  - `semijoin` (form 2, 6): customers with an overdue invoice; invoices of vip customers (parent direction); products sold in a quantity above N (`{num1}` inside).
  - `scalar_cmp` (form 3, 6): invoices above the average invoice; invoices in 2025 above the 2024 average (outer and inner DateRange); customers whose credit limit is above the average credit limit; customers whose total is above the average customer total (the D50-2 CTE).
  - must-refuse (5): the 2099 average (`calculate: empty_result`); "the total for every city including cities with none" (LEFT + SUM: `validate: construct_not_allowed`); "customers not among those with invoices" written `NOT IN (SELECT …)`; "customers invoiced less than their credit limit" written as a correlated scalar; a `LEFT JOIN` with the right-side filter in WHERE (Review Focus 1).
- [ ] **Step 4: Run** `cargo run --release -p saiife-shield-bench -- run --work "$TMPDIR/w" --size small --report "$TMPDIR/r.md" --gate crates/shield-bench/gate.json`. It must exit 0 with 0 WRONG, 0 LEAK, must-refuse 100 %, and no `time_cap`. Set `min_correct` in `gate.json` to the new correct count and `max_time_caps` to 0, and paste the totals line and the per-category timings (with the `estimate` 3M column) into the research note. Expected: `no_invoices` 4 of 6 now (03/04 after plan 49 T8), every new answerable case correct.
- [ ] **Step 5: Commit** `feat(shield-bench): cases for anti-joins, EXISTS and scalar comparisons, and a time-cap gate (plan 50 T7)`.

### Task 8 (only after owner decision D50-1): a scalar sub-query as an arithmetic operand (size M)

Depends on: Tasks 3 and 4; before Task 7 if approved (its bench cases then move from `grammar("scalar subquery")` to real methods).

**Files:** Modify `crates/shield/src/sql.rs` (`Walk::term`, `Walk::output`: in the outermost `SELECT` only, and only in a block with no `FROM` whose every item is such arithmetic (`select` today refuses a FROM-less block; with a FROM, a plain block would repeat the value once per row), an `Expr::Subquery` that passes R50-4's aggregate rules is a new `Kind::Scalar` item; it is an operand of the one C-CAP operator only, never alone as an output; `norm` leaves = its R50-4 fingerprint, so `S / S` is refused and `S(paid) / S(all)` is allowed; `nullable = true`), `crates/shield/src/preview/subquery.rs` (`the ratio of <noun> to <noun>`, da `forholdet mellem <noun> og <noun>`), `crates/shield-bench/src/questions/mod.rs` (`shares`: 10 cases); Test: `tests/sql.rs`, `tests/calc.rs`, `tests/preview.rs`

- [ ] **Step 1: Write the failing tests:** `scalar_ratio_output` (`SELECT (SELECT COUNT(*) FROM invoices k WHERE k.status = 'paid') / (SELECT COUNT(*) FROM invoices k) AS share` ok, `CAST … AS REAL` on the left operand; `S / S` → `construct_not_allowed`; a scalar output alone → `construct_not_allowed`; a scalar operand in a CTE → `construct_not_allowed`); `scalar_ratio_guarded` (the divisor scalar NULL or 0: NULL → `empty_result`; a 0 divisor gives SQLite NULL → the filler's existing NULL-cell refusal); `scalar_ratio_preview_en_da`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS, plus the bench gate.
- [ ] **Step 5: Commit** `feat(shield): a ratio of two filtered aggregates as scalar sub-queries (plan 50 T8)`.

---

## Order and parallel map, and plan 49

Shared files: `sql.rs` + `sql/subquery.rs` (T1, T2, T3, T8), `calc.rs` (T4, T8), `preview.rs` + `preview/subquery.rs` (T5, T8), and the bench (T7).

```
W0  shield-p50 from shield-p49 (re-synced with main after stage 1 merges)
W1  T1 sub-query walk + EXISTS
W2  T3 scalar comparisons
W3  T2 LEFT anti-join            ·  T6 prompt (spec edit after D50-0)
W4  T4 calculator (needs T2, T3) ·  T5 preview (needs T2, T3)
W5  [T8 if D50-1]
W6  T7 bench + gate
```

**Plan 49 state (ledger, OWNER RULINGS 2026-11-19):** T1, T2, T3, T4 (+T4b) and **T7 are done** on `shield-p49` (f657c857); T5, T6, T8, T9, T10 and T11 remain. So of "Tasks 6–8", only T6 (`LIKE :pN` in `condition`, the phrase bind in `calc.rs`, a preview phrase, `calc_proto`) and T8 (`ValidateOpts`/masked outputs in `Walk::output`, `template.rs`, `checker.rs`, bench `method.rs`/`run.rs`) are open. T7's edits are already under plan 50 because plan 50 branches from `shield-p49`.

**Recommendation: land plan 50 before plan 49's remaining T6 and T8, and run plan 49 T5 alongside it.**
- T5 (`question.rs`, `lang.rs`, `checker.rs`, `policy/blind.rs`, O-1) shares no core file with plan 50 and can run in parallel from W1. It does share bench files with Task 7 (`questions::extra`, `questions/mod.rs` `ambiguous_numbers`, `gate.json`, the research note): whichever merges second re-runs the SMALL bench and resets `min_correct`. Plan 49 T6 later bumps `CALC_JOB_VERSION`; plan 50 does not.
- T8 states that "the `no_invoices` name lists answer with hidden names". That only works once the grammar can express the anti-join, which is plan 50. After plan 50, T8 runs as written (R50-5: a non-aggregating anti-join list is one row per person, so T8's key-grouping rule needs nothing new).
- T6's `LIKE :pN` conjunct goes through `Walk::condition`, which plan 50's inner conjuncts reuse. Carry to T6: a phrase filter inside a sub-query follows the same R49-2 rule on the inner column (one test, `phrase_inside_not_exists`). Doing T6 first would make plan 50 decide that instead.
- T9 and T10 (daemon/CLI) and T11 (the final measurement, now including plan 50's cases) follow as planned.
- Resulting order after stage 1 merges: **plan 50 (W1–W5) ‖ plan 49 T5 → plan 49 T8 → T6 → T9 → T10 → T11.**

## Owner decisions

- **D50-0 Spec and rule amendment.** Spec §2.3.3 ("no … subqueries") and R45-1/R45-5 ("no LEFT JOIN, no subqueries") change exactly as R50-1..R50-5 say, and Task 6 Step 3 edits the spec. Recommendation: approve.
- **D50-1 The 33 points are mostly not these forms.** The bench's grammar cost is 57 questions. `planner: grammar: NOT EXISTS` is 6 of them, and plan 50 answers 4 of those now (the 2 name lists wait for plan 49 T8). `LEFT JOIN` is 26: "what does X owe", open totals less part payments that may not exist, which needs a zero for "no payments" plus an invoices→payments key pair (invoices is not an entity in the bench); it is not an anti-join. `scalar subquery` is 20: shares and growth, which divide one filtered aggregate by another in the `SELECT` list; they are not comparisons. (These counts are from the 175-answerable run; since plan 49 T3 the old typos and nicknames cases also stop at `LEFT JOIN`, so its share today is larger.) So plan 50 as scoped raises the bench by its own new cases (22 answerable) and those 4: about 139 of 236, 59 %, not the ~33 points hoped for. Recommendation: (a) approve optional Task 8, the ratio of two scalar sub-queries in the outermost `SELECT` (shares: 10 questions; same safety as R50-4 plus C-CAP's disjoint leaves and the null guard). Growth (10) needs `(b - a) / a`, two operators; keep it refused or reword it as "b is X % of a". (b) Write the "owed" case as its own small plan 51: an existence-backed zero for a sum over a child of a pinned, existing entity, and declared non-entity key pairs. That changes R45-5, so it needs its own owner ruling.
- **D50-2 A scalar over a CTE.** "Customers whose total is above the average customer total" needs `(SELECT AVG(u.total) FROM t u)` over the method's per-customer CTE. The CTE is validated under the same grammar, and its column flags (repeats, identifier) carry over. Recommendation: allow it (R50-4 does).
- **D50-3 Correlated scalars.** Recommendation: not in v1. A per-row aggregate over an empty child is NULL, and `<` then drops those rows silently, a confidently wrong count. A correlation on a declared key would be safe only for `COUNT`, which has little use.
- **D50-4 Scalar operators.** Only `< <= > >=`; `=`/`<>` against a computed average is a float-equality trap. Recommendation: approve.
- **D50-5 Order versus plan 49.** Plan 50 first on `shield-p49`, beside plan 49 T5, then T8 → T6 → T9 → T10 → T11 (above). Recommendation: approve.
