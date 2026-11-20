# Plan 51: Data Shield, balances ("what does X owe"): Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let exact mode answer "what does Anna Berg owe", "open balance" and "unpaid amount", which are open invoice totals less payments that may not exist. This plan adds exactly one balance shape to the R45-1 grammar (a per-key pre-aggregated child sum, left-joined on a declared key pair, as `SUM(parent) - COALESCE(SUM(child), 0)`) and declared non-entity row keys (`invoices.id`). The bar stays the same: 0 WRONG answers, 0 LEAK, and every must-refuse question still refused.

**Architecture:** Row keys are a new `Schema.row_keys` list that the policy declares. The build checks them (unique, never NULL, INTEGER), and `Walk::key_pair` then accepts them as the key side of a `KeyJoin`, so inner joins, plan 50's `EXISTS` correlations and the balance join all reuse one rule. The balance shape gets its own child module `crates/shield/src/sql/balance.rs`, which follows plan 50's `sql/subquery.rs` pattern (an `impl Walk` with small hooks in `sql.rs`). It reuses plan 50 T2's "the right side is used nowhere else" check, plan 50 T4's guard slot in `calc::run_one`, and plan 50 T5's preview sub-module pattern. The calculator runs a saiife-built NULL guard on both summed columns before the method runs. The bench's 38 `grammar("LEFT JOIN")` owed cases become real methods.

**Tech Stack:** Rust 2021; no new crates. Existing: `sqlparser =0.63.0`, `rusqlite =0.41.1`.

**Spec:** `docs/superpowers/specs/2026-11-17-saiife-data-shield-design.md`: §1.1 (the headline question "what does Anna Berg still owe us"), §1.3 (G1, G2), §2.1.6 and §2.3.4 ("never 'Anna Berg owes 0'" for no rows), §2.3.3, §2.3.6, §5.2 (the sample answer "owes 18,420.00 NOK across 3 open invoices"), and §9 anti-goals. Also: plan 45 rules R45-1, R45-5, R45-6 and R45-13 (`docs/superpowers/plans/2026-11-17-plan-45-shield-method.md`); plan 50 R50-1..R50-6 (`docs/superpowers/plans/2026-11-19-plan-50-shield-antijoin.md`); the bench report on `shield-p49` (`docs/superpowers/research/2026-11-18-shield-bench.md`: "The natural balance formula is refused", "Declared joins only start at an entity key", and refusal reason 9 `empty_for_key` for a customer who owes nothing).

**Owner decision (2026-11-19, D50-1b):** a separate plan for "owed"-style questions, built after Data Shield stage 1 merges and after plan 50. It changes R45-5, so it needs its own ruling (D51-0).

**Base and branches:** plan 51 builds on **`shield-p50`**, once plan 50 is complete there, because Task 2 reuses plan 50 T2's LEFT JOIN code and Task 4 reuses plan 50 T4's guard slot. Integration branch `shield-p51` comes off that. Task worktrees are `.worktrees/p51-tN` on branches `shield-p51-tN` off `shield-p51`. The coordinator merges each finished task into `shield-p51`.

## Plan rulings (each with its safety argument)

Three things hold for every ruling below. The cloud sees nothing new, apart from the declared key relations it already sees as `CloudSchema.joins`. Every new refusal at validate time is structural and is found before any data is read. And each new run-time refusal reuses an existing class that is never sent to the planner (R45-8).

- **R51-1 Declared row keys and non-entity key pairs** (D51-1).
  - The policy may declare row keys: `[[blind.dataset]] keys = [{ table = "invoices", column = "id" }]` (`KeyCfg { table, column }`, `deny_unknown_fields`). The schema then holds `Schema.row_keys: Vec<RowKey { table, column }>` (`#[serde(default, skip_serializing_if = "Vec::is_empty")]`, so a manifest without row keys hashes and loads as before, and the manifest version stays 2).
  - A `KeyJoin` (and the policy's `JoinCfg`) may name a row key as its key side: `entity = "invoices", key = "id", table = "payments", column = "invoice_id"`. The field names stay as they are for compatibility, and their doc comments say "an entity key or a declared row key". Row keys get **no naming convention**: `conventional_joins` is unchanged, so every row-key join is declared by hand.
  - **Build checks** (`dataset::finish`, which already refuses a bad build): a row key's table and column exist and are INTEGER. The new `check_keys_unique` runs `SELECT COUNT(*) - COUNT(DISTINCT c), COUNT(*) - COUNT(c) FROM t` on the snapshot for **every key side**, meaning each row key and (D51-4) each entity key, and both numbers must be 0, else `policy_err(t, c, "a key column holds a repeated or empty value")`. A declared join's FK column is INTEGER in another table (already checked). `snapshot_index_columns` also indexes every row key.
  - **Validator:** `Walk::key_pair` accepts a join whose key side is an entity key or a row key. `Walk::is_key_col` adds row-key columns, so `invoices.id` becomes structural (G1) in a dataset that declares it. A row-key link never enters `EntityFilter::linked`, because `validate_cols` filters links by entity table and no entity parameter can name a row-key table. Plan 50's `EXISTS`/anti-join correlations go through `key_pair`, so "invoices with no payment" becomes expressible.
  - **Safety:** the fan-out rules (review F3, `fan_out`) and the C-G1 "only declared pairs" argument both assume that the key side is one row per key. For entity keys that was assumed and never checked: a CSV with a repeated `id` silently doubles a join. Checking at build makes the assumption true for both kinds. A row key adds no pin, no entity resolution and no name lookup. It only lets two tables be joined by a key the owner declared. Declaring a join asserts that the FK table is the record of that relation (every payment of an invoice is a row of `payments`), and the balance zero (R51-2) rests on that assertion. The policy docs say so in one sentence.
- **R51-2 The balance shape** (D51-2). This is the only form, with no other spelling:
  ```sql
  WITH x AS (SELECT c.<fk> AS <k>, SUM(c.<amt>) AS <s> FROM <C> c [WHERE <conjuncts>] GROUP BY c.<fk>)
  SELECT [<other items>,] SUM(p.<pamt>) - COALESCE(SUM(x.<s>), 0) AS <alias> [, <other items>]
  FROM … <P> p … LEFT [OUTER] JOIN x ON x.<k> = p.<key> …
  [WHERE …] [GROUP BY …] [HAVING …] [ORDER BY …] [LIMIT n]
  ```
  - **The child CTE `x`** (recorded as `Cte::child_sum` while `Walk::query` walks the CTE): exactly one source C, a base table (no join, no CTE). Exactly two items, the plain column `c.<fk>` and `SUM(c.<amt>)`, in either order. `GROUP BY c.<fk>` alone. No `HAVING`, `DISTINCT` or `SUM(DISTINCT …)`. `<amt>` is an INTEGER/REAL column of C that is not structural. WHERE follows the R45-1 grammar (R45-3/R45-4 literals and parameters, F-h range pairing).
  - **The join:** exactly one `LEFT [OUTER] JOIN` of this kind per method, in the outermost block only. Its right side is the child CTE. Its ON is exactly one equality `x.<k> = p.<key>` (either order, both qualified), where `(C.<fk>, P.<key>)` is a declared key pair (R51-1) with P's column as **the key side**. p is a base table of the block. It counts toward `MAX_JOINS` (4), and x counts toward `MAX_CTES` (2). The edge goes into the block's `fan_out` graph as a **non-fan** edge (x is grouped by `<k>` alone: one row per key). It pushes **no** `Link`, so payments are never part of the existence check. An empty child must give 0, not `empty_for_key`.
  - **The output:** exactly one item of the form `SUM(p.<pamt>) - COALESCE(SUM(x.<s>), 0)`. The left operand is `SUM` without `DISTINCT` over a numeric, non-structural column of **the same source p** the join hangs on. The operator is `-` only. The right operand is `COALESCE(<SUM over x.<s>, no DISTINCT>, 0)` with the integer literal `0` exactly. Both aggregates pass `Walk::aggregate` (the repeats rule, I2's number rule, R45-13). The rendered SQL is canonical: `SUM(…) - COALESCE(SUM(…), 0)`. The item's fingerprint is `bal(<left fp>|<right fp>)`. Other output items follow R45-1 as today (for example `COUNT(*) AS n` for "across 3 open invoices"), and none of them may name x.
  - **x is used nowhere else:** x's reference name and every bare column of x appear only in that one `COALESCE(SUM(x.<s>), 0)` and in the ON. Using them in WHERE, GROUP BY, HAVING, ORDER BY, another output, another ON or a self-check side is `construct_not_allowed`. The check runs **before the walk, on the planner's names** (plan 50 T2's `subquery::ref_used_elsewhere`, reused as it works there: on the unwalked AST, before references are rendered under `_p_` or bare names qualified, and before `ORDER BY owed` / `HAVING owed` aliases are expanded, so `ORDER BY owed DESC LIMIT 5` stays allowed). x may also not be read as a source by any other block: another CTE (`y AS (SELECT … FROM x …)`) or a plan 50 sub-query (`(SELECT AVG(u.paid) FROM x u)`, `EXISTS (SELECT 1 FROM x …)`) is `construct_not_allowed`.
  - **Plan 50's `left_anti` contract:** `left_anti` (plan 50 T2) leaves untouched a `LEFT JOIN` whose right side is a CTE of this method and that has no top-level `IS NULL` conjunct on that CTE; `left_balance` then judges it, and the JOIN loop refuses any LEFT join neither of them claimed. A LEFT JOIN of a CTE **with** such an `IS NULL` stays plan 50's refusal (`construct_not_allowed`).
  - **Where the item may stand:** only as a top-level projection item of the outermost block of `validate` (not `validate_check`'s sides, which are also outermost blocks). Its `Item` has `norm: None`, so it is never a C-CAP operand (`(bal) / COUNT(*)` is `construct_not_allowed`). In HAVING, ORDER BY (except through the output alias), GROUP BY or ON it is `construct_not_allowed`.
  - **Date ranges:** in a balance method, both halves of a `DateRange` must be in the same block (x's body or the outer block), and against the same column origin; `p.paid >= :p3_from` in x with `i.issued < :p3_to` outside is `param_misuse` (ruling F-h pairs by name only; the balance makes the split natural).
  - **Everything else stays refused**, with the classes it has today: `COALESCE` anywhere else (`function_not_allowed`, so `COALESCE(SUM(i.amount), 0)` under a pin keeps its class), `IFNULL`, `TOTAL`, `CASE`, a `LEFT JOIN` of a base table without plan 50's `IS NULL` (`construct_not_allowed`), a LEFT JOIN of a CTE that is not a child CTE, a second balance join, and the balance in a CTE or in a self-check side. Any `match` on the AST ends in a refusal.
  - **Safety (why `COALESCE(…, 0)` is correct here and only here):** `SUM(x.<s>)` over the left-joined rows is NULL exactly when none of the selected parent rows has an x row. An x row exists for key k exactly when at least one row of C (passing x's WHERE) has `<fk> = k`. So NULL means "no child rows", and because the relation is declared (R51-1: C is the record of it), "no child rows" means "no payments", not "unknown". The NULL guard (R51-4) turns the remaining source of "unknown", a NULL amount, into a refusal. Anywhere else, `COALESCE` turns "no rows" into a confident 0. `COALESCE(SUM(i.amount), 0)` for a pinned customer prints "owes 0" for an empty result, which is what spec §2.1.6 forbids. On a non-child, such as a parent sum, a column or `AVG`, NULL does not mean "none", so the form is refused.
- **R51-3 The fan-out guard** (item "must not double-count").
  - The child is always pre-aggregated per key. The LEFT JOIN's right side must be a child CTE grouped by the FK alone (R51-2), so each parent row meets at most one x row and `SUM(p.<pamt>)` counts each invoice once.
  - A direct join that would multiply is refused before any data is read. Writing `LEFT JOIN payments p2 ON p2.invoice_id = i.id` (a base table) is refused (`construct_not_allowed`). An inner `JOIN payments` with `SUM(i.amount) - SUM(p.amount)` is refused by the existing repeats rule (invoices sits on the key side of a fan edge). A child CTE grouped by `(invoice_id, method)` is not one row per key, so it is refused. A child CTE with a `JOIN` inside is refused too.
  - Any other fan edge in the block (`JOIN invoice_lines l ON l.invoice_id = i.id`) repeats p and, through the non-fan edge, x. `SUM(p.<pamt>)` and `SUM(x.<s>)` are then refused by the existing repeats rule, because the edge sits in the `fan_out` graph.
- **R51-4 The NULL guard** (run time; D51-5). `Validated::balance` carries two guard queries built by saiife from the schema, never from the planner's text: `SELECT 1 FROM "<P>" WHERE "<pamt>" IS NULL LIMIT 1` and `SELECT 1 FROM "<C>" WHERE "<amt>" IS NULL LIMIT 1` (snapshot names, quoted, no parameters). `calc::run_one` runs them after the existence check and before the method (beside plan 50's `scalar_guard`), under the same wall clock, step budget and heap. A row is `CalcFailure { class: CheckFailed, empty_for: None }`, which the user sees as plan 48's `SELF_CHECK_FAILED` ("a self-check of the method failed"). The guard is over-strict (any NULL in either column refuses every balance question over it) and fails closed. A guard that is scoped to the selected rows is a later refinement, if the bench or users ask for it.
- **R51-5 Empty parents and the existence-backed zero** (D51-3).
  - **Without D51-3** (Tasks 1, 2 and 4): R45-6 is unchanged. If no parent row matches (no open invoices), `SUM(p.<pamt>)` is NULL, so the item is NULL and is in `aggregates_nullable`. Under a pin the answer is then `empty_for_key`. Without a pin, the filler's existing NULL-cell rule refuses it. A pinned entity with no parent rows at all is `empty_for_key` from the existence check, because P is linked through the block's inner join.
  - **With D51-3** (Task 3, only if approved): the left operand may also be `COALESCE(SUM(p.<pamt>), 0)`, but only when the outermost block pins an entity E (`pinned_sources`) and P is joined directly to E by a declared entity pair, checked on the outer block's `JoinEdge`s: an edge joins the pinned source directly to p, with the pinned source as key side (not through `EntityFilter::linked`, which merges links from CTEs). Then `(P, P.<fk to E>)` is in that pin's `EntityFilter::linked`. The existence check then refuses an entity with no P rows at all. The zero is printed only for "has invoices, none of them match the filters", which is a computed number in the same way R45-6 already allows a `COUNT` of 0. The item then leaves `aggregates_nullable`. Anything else (no pin, P not linked to the pin, P reached through another table) stays `construct_not_allowed`.
- **R51-6 Floors and identifiers.**
  - k-floor: a string literal in x's WHERE or in the outer block must be a k-floor public value of its column (R45-4). A rarer value is a locally bound parameter.
  - Frequency floor (spec §2.2.5): nothing outgoing is added. The planner prompt is fixed text (Task 6), and `CloudSchema.joins` lists the declared row-key relations by cloud names, as it lists entity relations today.
  - R45-13: the balance is a `SUM`. A `SUM` over an Identifier-class column (directly, or through x's sum column) is `identifier_output` as today. x may carry the Identifier FK column (`payments.invoice_id` is classed Identifier in the bench because it is unique) to join on, which R45-13 already allows. A per-customer list of balances by name stays `identifier_output` until plan 49 T8 masks it.
- **R51-7 Calculator performance and caps.**
  - SQLite materializes x once over the whole child table. The scan follows the FK index that `snapshot_index_columns` already creates for every `Schema::joins` FK, so `GROUP BY` needs no temp B-tree. The join to x uses that materialization (an automatic index or the materialized view). Even a pinned question therefore reads all of C once: O(|C|) steps and about 1.5M groups of a few dozen bytes at 3M payments, well under the 512 MiB heap cap. The two NULL guards scan P's and C's amount columns once each (no index, `LIMIT 1` stops at the first NULL).
  - Every cap (R45-7) applies to the guards and the method together. A cap hit is that cap's class, never a partial answer. The bench's `max_time_caps: 0` gate (plan 50 T7) holds for every balance case at SMALL, and the research note gives the `estimate` 3M column.
  - `CALC_JOB_VERSION` is unchanged. The job's schema gains `row_keys` with a serde default, and a calculator without plan 51 re-validates the method and refuses it (`construct_not_allowed`), which fails closed.

### Amendment text (applied by Task 6 once D51-0 is approved)

- **R45-1**, the join clause "each on a declared key pair (entity key `E.table.E.key` ↔ …)": add after it: "or a declared row key (plan 51 R51-1: an INTEGER column the policy lists under `keys`, checked unique and non-NULL at build) ↔ a declared FK column. Every key side, entity key or row key, is checked unique and non-NULL at build." In the refused list, replace "`LEFT`/`RIGHT`/`FULL`/`CROSS`/comma joins" with "`RIGHT`/`FULL`/`CROSS`/comma joins, and `LEFT` joins other than plan 50's anti-join (R50-3) and plan 51's balance join (R51-2)". Replace "`COALESCE`" with "`COALESCE` other than in plan 51's balance item (R51-2)".
- **R45-5** (new text): "**No null masking.** Masking is prevented by the R45-1 grammar: no `IFNULL`/`NULLIF`/`TOTAL`, no `CASE`, no `IS NULL` outside a WHERE conjunct on a plain column (ruling F-k), no constants in the `SELECT` list, no subqueries other than plan 50's forms, no `LEFT JOIN` other than plan 50's anti-join and plan 51's balance join, and no `COALESCE` other than plan 51's `COALESCE(SUM(<child CTE>.<sum column>), 0)` as the right operand of the balance item's one `-` [and, under D51-3, `COALESCE(SUM(<parent>.<column>), 0)` as its left operand when the method pins an entity linked to that parent]. That zero is backed by existence. The child sum is NULL only when no row of the declared child relation exists for the selected parent rows, which the declaration makes 'none'. A NULL in a summed column ('unknown') is refused at run time by saiife's NULL guard. [The parent zero is printed only after the existence check found parent rows for the pinned entity.] An empty result otherwise reaches the executor as NULL or as zero rows. The primary control is still the existence check of R45-6."
- **R45-6 and spec §2.1.6 / §2.3.4 (only under D51-3):** add to R45-6 after "A `COUNT` of 0 is a computed number and is allowed.": "So is plan 51's balance with an existence-backed parent zero (R51-5): the existence check found rows of the parent table for the pinned key, none of which match the method's filters." Add to spec §2.1.6 after the "never 'Anna Berg owes 0'" sentence: "Exception [owner, D51-3]: when Anna Berg has invoices and none of them match the question's filters (all paid), the balance method may print 0; a customer with no invoices at all is still refused."
- **Spec §2.3.3**, the stage-1 sentence: replace "no `CASE`, `COALESCE`, subqueries or constants in the output" with "no `CASE`, no `COALESCE` other than the zero for an absent declared child in the one balance form (`SUM(parent) - COALESCE(SUM(child per key), 0)`, plan 51), no subqueries other than plan 50's forms, and no constants in the output". Replace "inner joins on declared key pairs" with "inner joins on declared key pairs (an entity key or a declared row key, each checked unique at build)".

## Global Constraints

- **Tokio-free core.** `saiife-shield` stays tokio-free (`ci.yml:208` gate). So does the bench.
- **Dependencies:** none added.
- **What leaves:** nothing new beyond `CloudSchema.joins` entries for declared row-key relations (the existing field and shape). No parameter tag, envelope field, record field or error class sent to the planner is added. The run-time outcomes reuse `check_failed` and `empty_result`.
- **Fail closed:** any shape not named in R51-2 stays refused with today's class. Every existing refusal test keeps passing unchanged: `tests/sql.rs` `refuses_by_class`, `grammar_refuses_masking_routes` (both `COALESCE(SUM(i.amount), 0)` cases keep `function_not_allowed`), `joins_only_on_declared_key_pairs` with its `LEFT JOIN` case, and plan 50's `left_join_without_anti_shape_refused` and `left_antijoin_masking_routes_stay_closed`.
- **Tests offline with fakes,** synthetic fixtures (æ, ø, å), no token-shaped literals.
- **Every task** (worktree `.worktrees/p51-tN`, branch `shield-p51-tN` off `shield-p51`):
  ```bash
  export TMPDIR="$(mktemp -d -p /home/jonas/projects/personal/saiife p51-tN-XXXXXX)"
  export SAIIFE_TEST_TMP="$TMPDIR" CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
  cargo test -p <crates touched> -j 4 -- --test-threads=4
  cargo fmt --all && cargo clippy --workspace --all-targets -j 4 -- -D warnings
  bash scripts/check-windows.sh -p <crates touched>
  ```
  Remove `$TMPDIR` by its literal path. Stage explicit paths. Commit trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. No push, no merge. Each task updates the `sql.rs` module doc comment for what it adds.

### Fixed values

| Name | Value |
|---|---|
| canonical test method `BAL` (tests/sql.rs fixture names) | `WITH pd AS (SELECT p.invoice_id AS invoice_id, SUM(p.amount) AS paid FROM payments p GROUP BY p.invoice_id) SELECT SUM(i.amount) - COALESCE(SUM(pd.paid), 0) AS owed FROM invoices i JOIN customers c ON c.id = i.customer_id LEFT JOIN pd ON pd.invoice_id = i.id WHERE c.id = :p1 AND i.status = 'open'` |
| key-column build error | `a key column holds a repeated or empty value` |
| row-key policy error | `a declared key is not an INTEGER column of the snapshot` |
| balance phrase | en `summing all <P> (<pamt>) less the <C> (<amt>) linked to them, with 0 for <P> that have no <C>`; da `lægger alle <P> (<pamt>) sammen minus <C> (<amt>) knyttet til dem, med 0 for <P> uden nogen <C>` |
| child filter phrase | appended to the balance phrase: en ` (only <C> <where phrases>)`, da ` (kun <C> <where phrases>)`, using `where_phrases` on x's WHERE |
| parent zero (D51-3) | appended: en `, or 0 if none match`, da `, eller 0 hvis ingen passer` |
| planner prompt bullet | Task 6 Step 1 (exact text) |
| bench owed method `M_OWED` | `WITH pd AS (SELECT p.invoice_id AS invoice_id, SUM(p.amount) AS paid FROM payments p GROUP BY p.invoice_id) SELECT SUM(i.total) - COALESCE(SUM(pd.paid), 0) AS owed FROM invoices i JOIN customers c ON c.id = i.customer_id LEFT JOIN pd ON pd.invoice_id = i.id WHERE c.id = {c1} AND i.status IN ('open', 'overdue')` (with D51-3: `COALESCE(SUM(i.total), 0) - COALESCE(SUM(pd.paid), 0)`) |

## Review Focus

1. **Two payments on one open invoice, joined directly** (`LEFT JOIN payments` with no pre-aggregation), which counts the invoice total twice. Expected: `construct_not_allowed` (Task 2: `direct_child_join_refused`). The pre-aggregated form gives the reference value on a fixture where the direct join would be 100 too high (Task 4: `balance_matches_reference_with_two_payments`).
2. **A payment whose amount is NULL** (unknown, not zero). Expected: `check_failed`, never "paid 0" (Task 4: `null_child_amount_refuses`, and the parent twin `null_parent_amount_refuses`).
3. **A customer who exists and has no invoices at all, asked "what does X owe"**. Expected: `empty_for_key`, never `0.00`, also with D51-3 (Task 4: `no_parent_rows_is_empty_for_key`; Task 3: `parent_zero_needs_parent_rows`; bench must-refuse).
4. **The child CTE's column used outside the COALESCE**: `WHERE pd.paid > 0` (which turns the LEFT JOIN into an inner one), `pd.invoice_id IS NULL` (an anti-join on a CTE), `ORDER BY pd.paid`, `HAVING SUM(pd.paid) > 0`. Expected: `construct_not_allowed` (Task 2: `balance_cte_used_elsewhere_refused`).
5. **A repeated or NULL value in a declared key column** (a CSV import where `id` repeats). Expected: the build is refused with the key-column error, both for a row key and for an entity key (Task 1: `key_columns_must_be_unique`).

---

### Task 1: declared row keys and the key-uniqueness build check (size M)

**Files:**
- Modify: `crates/shield/src/schema.rs` (`RowKey`, `Schema.row_keys`, `Schema::is_key_side(&self, t: &str, c: &str) -> bool`, which is true for an entity key or a row key; `KeyJoin` doc comments)
- Modify: `crates/shield/src/dataset.rs` (`check_joins` accepts a row-key side; new `check_row_keys(schema, layout)`; new `check_keys_unique(conn, schema)` called in `finish_inner` after `check_schema`; `snapshot_index_columns` adds row keys)
- Modify: `crates/shield/src/sql.rs` (`Walk::key_pair` uses `is_key_side` in place of the entity-only test and keeps its `j.table == j.entity` refusal (as `check_joins` does); `Walk::is_key_col` adds row keys; module doc)
- Modify: `crates/policy/src/blind.rs` (`KeyCfg { table, column }`, `BlindDataset.keys: Vec<KeyCfg>` with `#[serde(default, skip_serializing_if = "Vec::is_empty")]`; the empty-field check, as for joins)
- Modify: `crates/daemon/src/blind/data.rs` (maps `cfg.keys` to `Schema.row_keys`, sorted and deduplicated, beside the joins at :208)
- Test: `crates/shield/tests/sql.rs`, `crates/shield/tests/dataset.rs`, `crates/policy/tests/` (the existing blind policy test file), `crates/daemon/tests/` (the existing blind data test)

**Interfaces:**
- Consumes: `Schema::key_join`, `dataset::check_joins`, `all_joins`, plan 50 T1's correlation check through `key_pair`.
- Produces:
```rust
// schema.rs
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RowKey { pub table: String, pub column: String }   // snapshot names
// Schema gains: #[serde(default, skip_serializing_if = "Vec::is_empty")] pub row_keys: Vec<RowKey>
impl Schema { pub fn is_key_side(&self, t: &str, c: &str) -> bool; }
```

- [ ] **Step 1: Write the failing tests.** Add the fixture `row_key_schema()` in `tests/sql.rs`: `schema()` with the `invoices` entity removed, `row_keys = [invoices.id]`, and `joins = conventional_joins() + KeyJoin { entity: "invoices", key: "id", table: "payments", column: "invoice_id" }`.
  - `row_key_pairs_join`: `SELECT SUM(p.amount) AS paid FROM payments p JOIN invoices i ON i.id = p.invoice_id JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1` validates on `row_key_schema()`, with `v.entity_filters[0].linked == [("invoices", "customer_id")]` (no payments entry). The same SQL on `row_key_schema()` with the payments join removed → `construct_not_allowed`.
  - `row_key_column_is_structural`: on `row_key_schema()`, `… WHERE i.id > 5` → `literal_not_allowed`; `COUNT(i.id)` → `construct_not_allowed`; `COUNT(DISTINCT i.id)` is ok.
  - `row_key_correlation`: plan 50's `SELECT COUNT(*) AS n FROM invoices i WHERE NOT EXISTS (SELECT 1 FROM payments p WHERE p.invoice_id = i.id)` validates on `row_key_schema()` with `subqueries[0].parent == false`.
  - `undeclared_key_side_refused`: a `KeyJoin` whose key side `invoices.id` is neither an entity key nor a row key → `construct_not_allowed` in `validate`, even when it is present in `schema.joins`. This pins `key_pair`, not only the build.
  - dataset `row_key_join_checked` (on a dataset fixture whose policy declares only the `customers` entity, so `invoices` is not an entity): a policy join on the row key `invoices.id` builds. A join on `invoices.id` without the row key declared → `policy_err` with plan 47's join error. A row key on a TEXT column → the row-key policy error. A row key on a missing column → the same error.
  - dataset `key_columns_must_be_unique` (Review Focus 5): a snapshot where `invoices.id` repeats once → the build is refused with the key-column error. The same for a NULL `invoices.id`, for a repeated `customers.id` (entity key), and for a NULL `customers.id`. The entity-key half ships only with D51-4 approved; without it, `check_keys_unique` covers row keys only and the two entity cases are left out. The fixture's unique keys build.
  - dataset `snapshot_gets_key_and_join_indexes` gains the row key's index `saiife_ix:invoices.id`.
  - policy `blind_keys_parse`: `keys = [{ table = "invoices", column = "id" }]` parses. An empty `table` → `a key needs table and column`. An unknown field → a parse error (`deny_unknown_fields`).
  - daemon `row_keys_reach_schema`: a dataset config with `keys` builds a `Schema` whose `row_keys` holds them, sorted.
- [ ] **Step 2: Run** `cargo test -p saiife-shield --test sql row_key -p saiife-shield --test dataset` → FAIL (`row_keys` unknown).
- [ ] **Step 3: Implement.** `check_keys_unique` uses one query per key side over the read-only snapshot connection `finish_inner` already holds, with identifiers quoted by the existing `quote_ident`.
- [ ] **Step 4: Run** the step 2 command → PASS. Then run the whole `saiife-shield`, `saiife-policy` and `saiife-daemon` suites (all old join tests unchanged).
- [ ] **Step 5: Commit** `feat(shield): declared row keys as join key sides, and every key side checked unique at build (plan 51 T1)`.

### Task 2: the balance shape in the validator (size L)

Depends on: Task 1 (its tests use a row-key pair as well as the entity fixture) and plan 50 T2 (`left_anti` runs first, and its right-side check is reused).

**Files:**
- Create: `crates/shield/src/sql/balance.rs` (`mod balance;` in `sql.rs`; an `impl Walk<'_>` with `child_sum`, `left_balance`, `balance_item`, all `pub(super)`)
- Modify: `crates/shield/src/sql.rs`. `Cte` gains `child_sum: Option<ChildSum>`, filled in `Walk::query` per CTE. `Walk::select` calls `left_balance` right after plan 50's `left_anti`. Its JOIN loop accepts the one marked LEFT join through `on_clause` with `balance: true` (non-fan edge, no `Link` push) and keeps refusing every other non-inner join. `Walk::term` sends a `Minus` whose right operand is a `coalesce` function to `balance_item` when the block has a balance join; otherwise `coalesce` keeps its `function_not_allowed` path. `validate_cols` moves the walk's balance into `Validated::balance`. Update the module doc.
- Modify: `crates/shield/src/sql/subquery.rs`: `left_anti` skips a LEFT JOIN of a CTE that has no `IS NULL` conjunct on it (the R51-2 contract). If plan 50 T2 inlined its "R's reference name appears nowhere else" check in `left_anti`, extract it unchanged as `pub(super) fn ref_used_elsewhere(sel: &Select, name: &str, cols: &[String], allowed: &[*const Expr]) -> bool` (a refactor: plan 50's tests are the proof).
- Test: `crates/shield/tests/sql.rs`

**Interfaces:**
- Consumes: Task 1's `is_key_side`; plan 50 T2's `left_anti` and `ref_used_elsewhere`; `Walk::aggregate`, `on_clause`, `fan_out`, `check_ref_name`.
- Produces:
```rust
// sql.rs
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Balance {
    pub output: usize,               // index of the balance item in the outermost SELECT
    pub parent: (String, String),    // snapshot (P, pamt)
    pub parent_source: usize,        // index of p in Validated::sources
    pub child: (String, String),     // snapshot (C, amt)
    pub child_fk: String,            // C's FK column
    pub cte: String,                 // x's name
    pub guards: [String; 2],         // R51-4: parent guard, child guard
    pub parent_zero: bool,           // D51-3 form (Task 3); false here
}
// Validated gains: pub balance: Option<Balance>
```

- [ ] **Step 1: Write the failing tests** (the `BAL` method from Fixed values, on `schema()` where `invoices` is an entity, and where noted on `row_key_schema()`):
  - `balance_validates`: `BAL` is ok and `prepares`. `v.balance` is `Some(Balance { output: 0, parent: ("invoices", "amount"), child: ("payments", "amount"), child_fk: "invoice_id", parent_zero: false, .. })`. `v.sql` contains `SUM("i"."amount") - COALESCE(SUM(` (with whatever rendered alias form `Walk` uses today) and `, 0)`. `v.entity_filters[0].linked == [("invoices", "customer_id")]`. `v.aggregates_nullable == [0]`. `v.joins` has two edges, the LEFT one with `fan == false`. On `row_key_schema()` the same SQL is ok.
  - `balance_variants_ok`: `LEFT OUTER JOIN`; `ON i.id = pd.invoice_id`; the CTE items swapped; a CTE filter `WHERE p.paid >= :p3_from AND p.paid < :p3_to` (`params_used` holds `p3`); an extra `COUNT(*) AS n` output; no pin, with `GROUP BY c.city` and `c.city` output; unpinned with no `GROUP BY`. All are ok.
  - `direct_child_join_refused` (Review Focus 1, each `construct_not_allowed`): `SUM(i.amount) - COALESCE(SUM(p.amount), 0) … LEFT JOIN payments p ON p.invoice_id = i.id`; the inner `JOIN payments p ON p.invoice_id = i.id` with `SUM(i.amount) - SUM(p.amount)`; `BAL` plus `JOIN payments q ON q.invoice_id = i.id` (a fan edge repeats i and pd).
  - `child_cte_must_be_per_key_sum` (each `construct_not_allowed` unless noted): the CTE `GROUP BY p.invoice_id, p.paid`; `GROUP BY p.customer_id` with `ON pd.invoice_id = i.id` (the item is no longer the grouped one); `HAVING SUM(p.amount) > 0`; `SUM(DISTINCT p.amount)`; `AVG(p.amount)`; `MAX(p.amount)`; `COUNT(*)`; a third item; a `JOIN` inside the CTE; the CTE over another CTE; the CTE over `customers` grouped by `id` (a key side, not an FK side: `ON pd.id = i.customer_id`); a `SUM` over the structural `p.customer_id`.
  - `balance_join_needs_declared_pair` (each `construct_not_allowed`): `ON pd.invoice_id = i.customer_id`; `ON pd.invoice_id = i.id AND pd.paid > 0`; `ON pd.invoice_id = c.id`; on `row_key_schema()` without the payments join declared.
  - `balance_item_is_exact`: `COALESCE(SUM(pd.paid), 1)` → `literal_not_allowed`; `COALESCE(SUM(pd.paid), 0.0)` → `construct_not_allowed`; `COALESCE(SUM(pd.paid), 0) - SUM(i.amount)` → `function_not_allowed` (the hook fires only for a `-` whose right operand is `coalesce`); `SUM(i.amount) + COALESCE(…)` → `function_not_allowed`; `SUM(i.discount) - COALESCE(SUM(pd.paid), 0)` is ok (another column of p); `SUM(c.credit_limit) - COALESCE(…)` → `construct_not_allowed` (not p); `AVG(i.amount) - COALESCE(…)` → `construct_not_allowed`; `SUM(DISTINCT i.amount) - …` → `construct_not_allowed`; `COALESCE(SUM(pd.paid), 0)` alone as an output → `function_not_allowed`; the balance twice → `construct_not_allowed`; no balance item while the LEFT JOIN of pd is present → `construct_not_allowed`; `SUM(i.amount) - COALESCE(pd.paid, 0)` (no SUM inside) → `construct_not_allowed`; `SUM(COALESCE(pd.paid, 0))` → `function_not_allowed`.
  - `balance_cte_used_elsewhere_refused` (Review Focus 4, each `construct_not_allowed`): `WHERE … AND pd.paid > 0`; `AND pd.invoice_id IS NULL`; `GROUP BY pd.paid`; `HAVING SUM(pd.paid) > 0`; `ORDER BY pd.paid`; an output `pd.paid`; an output `COUNT(pd.invoice_id)`; a bare `paid` in WHERE.
  - `coalesce_stays_closed_elsewhere`: the two `grammar_refuses_masking_routes` cases (`COALESCE(SUM(i.amount), 0) AS owed {J}` and `SUM(COALESCE(i.amount, 0))`) keep `function_not_allowed`. `COALESCE` in WHERE, in HAVING and in a CTE → their current classes. The balance inside a CTE → `construct_not_allowed`. The balance in a `SelfCheck::Equal` side → `construct_not_allowed`.
  - `balance_item_placement` (each `construct_not_allowed`): `(SUM(i.amount) - COALESCE(SUM(pd.paid), 0)) / COUNT(*)`; `HAVING SUM(i.amount) - COALESCE(SUM(pd.paid), 0) > 0`; the item in `ORDER BY` written out; the item as a side of `SelfCheck::Equal`. `… GROUP BY c.city ORDER BY owed DESC LIMIT 5` is ok.
  - `balance_cte_read_elsewhere_refused` (each `construct_not_allowed`): a second CTE `y AS (SELECT pd.invoice_id AS k FROM pd)`; a plan 50 scalar `i.amount > (SELECT AVG(u.paid) FROM pd u)`; `EXISTS (SELECT 1 FROM pd u WHERE u.invoice_id = i.id)`.
  - `left_anti_contract`: plan 50's "LEFT JOIN of a CTE" case (with `IS NULL` on the CTE) keeps `construct_not_allowed`; `BAL` reaches `left_balance` (ok).
  - `balance_range_halves_same_block`: `p.paid >= :p3_from` inside pd with `i.issued < :p3_to` outside → `param_misuse`; both halves inside pd → ok.
  - `balance_identifier_rule` (on `ident_keys()` with `payments.amount` classed Identifier): `BAL` → `identifier_output`.
  - `balance_counts_joins_and_ctes`: `BAL` with three more inner joins → `too_many_joins`; `BAL` with two more CTEs → `construct_not_allowed` (`MAX_CTES`).
  - `literals_in_child_follow_k_floor`: CTE `WHERE p.paid = 'soon'` (neither an ISO date nor a public value) → `literal_not_allowed`; CTE `WHERE p.paid >= '2026-01-01' AND p.paid < '2027-01-01'` is ok.
- [ ] **Step 2: Run** `cargo test -p saiife-shield --test sql balance` → FAIL (`Balance` not found).
- [ ] **Step 3: Implement.**
  - `fn child_sum(&self, sel: &Select, cte_cols: &[OutCol]) -> Option<ChildSum>` is a pure shape check on the walked CTE body. It is `None` for anything that is not R51-2's child CTE.
  - `fn left_balance(&mut self, sel: &mut Select, sc: &Scope) -> R<Option<usize /* join index */>>` finds the one remaining `LEFT [OUTER] JOIN` whose right side is a CTE with `child_sum`. Any other remaining LEFT join, or a second one, is `construct_not_allowed`.
  - `fn balance_item(&mut self, left: &mut Expr, right: &mut Expr, sc: &Scope) -> R<Item>` checks the R51-2 output rules, renders `COALESCE` canonically, and returns an `Item { kind: Arith, nullable: true, .. }` with the `bal(…)` fingerprint.
  - Before the block walk (right after `left_anti`), `ref_used_elsewhere` runs on the unwalked AST with the COALESCE's `SUM` argument and the ON as the allowed places, and every other block (CTEs, sub-queries) is checked for a source named x. `balance_item` is reached only from the outermost projection loop of `validate` (a flag on `Walk`, false for `validate_check`).
- [ ] **Step 4: Run** the step 2 command → PASS, then the whole `saiife-shield` suite (plan 45 and plan 50 refusal tests unchanged).
- [ ] **Step 5: Commit** `feat(shield): the balance shape, a per-key child sum left-joined on a declared pair (plan 51 T2)`.

### Task 3 (only after owner decision D51-3): the existence-backed parent zero (size S)

Depends on: Task 2.

**Files:** Modify `crates/shield/src/sql/balance.rs` (`balance_item` accepts `COALESCE(SUM(p.<pamt>), 0)` as the left operand under R51-5's condition, sets `Balance::parent_zero`, and keeps the item out of `aggregates_nullable`). Test: `crates/shield/tests/sql.rs`, `crates/shield/tests/calc.rs`

- [ ] **Step 1: Write the failing tests:**
  - `parent_zero_under_linked_pin`: `BAL` with `COALESCE(SUM(i.amount), 0) - COALESCE(SUM(pd.paid), 0)` is ok, with `parent_zero == true` and `aggregates_nullable == []`.
  - `parent_zero_needs_parent_rows` (each `construct_not_allowed`): the same item with no pin; p is the pinned entity table itself, not a table linked to it (`WITH pd AS (SELECT p.customer_id AS customer_id, SUM(p.amount) AS paid FROM payments p GROUP BY p.customer_id) SELECT COALESCE(SUM(c.credit_limit), 0) - COALESCE(SUM(pd.paid), 0) AS x FROM customers c LEFT JOIN pd ON pd.customer_id = c.id WHERE c.id = :p1`; the same without the left `COALESCE` is ok under Task 2).
  - calc `parent_zero_answers_zero`: `balance_fixture` customer 4 (every invoice paid) with `status = 'open'` → one row `0`. Customer 3 (no invoices) → `empty_for_key` from the existence check (`CheckFailed`, `empty_for: Some("p1")`).
- [ ] **Step 2: Run** `cargo test -p saiife-shield --test sql parent_zero -p saiife-shield --test calc parent_zero` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** → PASS, then the whole suite.
- [ ] **Step 5: Commit** `feat(shield): the existence-backed zero for a pinned balance with no matching parent rows (plan 51 T3)`.

### Task 4: the calculator, the NULL guard, index use and caps (size M)

Depends on: Task 2 (and Task 3's test where it has landed). It can run beside Task 5.

**Files:**
- Modify: `crates/shield/src/calc.rs` (`run_one`: after the existence check and plan 50's `scalar_guard`, `fn balance_guard(conn, b: &Balance, ctx) -> Result<(), CalcFailure>` runs both guard queries; a row → `CheckFailed` with `empty_for: None`)
- Modify: `crates/shield/tests/common/mod.rs` (`pub fn balance_fixture() -> Connection`: `fixture()` plus payments `(2,1,1,40,'2026-03-11')`, `(3,1,1,60,'2026-03-12')` (two payments on open invoice 1) and `(4,1,2,25,'2026-03-13')`, and customer `(4,'Alt','Betalt','Odense',1,'a')` with invoice `(6,4,80,'paid','2026-03-08',0)` and payment `(5,4,6,80,'2026-03-14')`; `fixture()` itself is unchanged)
- Test: `crates/shield/tests/calc.rs`, `crates/cli/tests/blind_calc.rs`

- [ ] **Step 1: Write the failing tests** (references computed by the test's own plain SQL with `COALESCE` on `balance_fixture`):
  - `balance_matches_reference_with_two_payments` (Review Focus 1): customer 1, open: 600 − (40 + 60 + 25) = `475`, equal to the reference. The test also runs the direct-join SQL by hand (`SUM(i.amount) - COALESCE(SUM(p.amount), 0)` over `LEFT JOIN payments`) and asserts it gives `575`, a different number, so the fixture really discriminates. Customer 2 (open 70, no payments) → `70`.
  - `balance_unpinned_and_grouped`: the unpinned total and the per-city form equal their references.
  - `no_parent_rows_is_empty_for_key` (Review Focus 3): customer 3 → `CalcFailure { class: CheckFailed, empty_for: Some("p1") }` (the existence check's `empty_for_key`). Customer 4 (no open invoices) without Task 3 → `EmptyResult` with `empty_for: Some("p1")` (R45-6 unchanged).
  - `null_child_amount_refuses` (Review Focus 2): with one extra payment `(6,2,5,NULL,'2026-03-15')` → `CalcFailure { class: CheckFailed, empty_for: None }`. `null_parent_amount_refuses`: an invoice with a NULL `amount` → the same. Neither guard fires on `balance_fixture` (plan 50 T4's NULL-`customer_id` invoice has a non-NULL amount; assert it).
  - `balance_child_scan_uses_fk_index`: with `schema.joins = schema.conventional_joins()` and the `snapshot_index_columns` indexes created on the fixture, `EXPLAIN QUERY PLAN <v.sql>` has a line for the child that names an index on `payments(invoice_id)` and no line containing `USE TEMP B-TREE FOR GROUP BY`.
  - `balance_runs_under_caps`: `common::heavy(&db, 200_000)` plus one payment per invoice, pinned to customer 1 (`heavy`'s customers do not exist, so the existence check would stop first). Measure the steps S of `v.sql` alone with a counting progress handler. Running with `steps` = S / 2 → `StepCap`. Running with `steps` = 3 × S → ok, so the guards fit inside one shared budget.
  - cli `calc_answers_a_balance_job`: `__blind-calc` with `BAL` on `balance_fixture` for customer 1 → `CalcAnswer::Ok` with `475`.
- [ ] **Step 2: Run** `cargo test -p saiife-shield --test calc balance` → FAIL (`null_child_amount_refuses`).
- [ ] **Step 3: Implement** `balance_guard`: prepare each guard, step once, and treat any row as a refusal.
- [ ] **Step 4: Run** → PASS. Then run `cargo test -p saiife --test blind_calc` and `bash scripts/check-windows.sh -p saiife-shield -p saiife`.
- [ ] **Step 5: Commit** `feat(shield): the balance NULL guard and index-backed child sums in the calculator (plan 51 T4)`.

### Task 5: the preview and the answer check for balances (size S)

Depends on: Task 2.

**Files:**
- Create: `crates/shield/src/preview/balance.rs` (`mod balance;` in `preview.rs`; `fn balance_phrase(cx: &mut Cx, e: &Expr, b: &Balance, with: &With) -> Option<String>`)
- Modify: `crates/shield/src/preview.rs` (`describe`: the output item at `v.balance.output` goes to `balance_phrase`; on `None` it becomes a counted fragment, as today; the LEFT edge is not phrased by `join_phrases`, because the balance phrase says it)
- Test: `crates/shield/tests/preview.rs`, `crates/shield/tests/checker.rs`

- [ ] **Step 1: Write the failing tests:**
  - `balance_phrase_en_da`: `BAL` for customer `Søren Hansen` → en `I'm summing all invoices (amount) less the payments (amount) linked to them, with 0 for invoices that have no payments, for customer Søren Hansen where status is 'open'.` (the pin and WHERE wording exactly as `where_phrases` prints them today), and da `Jeg lægger alle invoices (amount) sammen minus payments (amount) knyttet til dem, med 0 for invoices uden nogen payments, …`.
  - `balance_child_filter_phrase`: a CTE DateRange gives `… with 0 for invoices that have no payments (only payments where paid is in 2026) …`.
  - `balance_parent_zero_phrase` (with Task 3): it ends the balance phrase with `, or 0 if none match`.
  - `balance_unphrasable_is_fragment`: a doctored `Validated` whose `balance.output` points to another item → a backticked fragment, `fragments == 1`.
  - `never_model_text` still holds.
  - checker `credit_balance_checks`: a balance cell `-250.00` filled by `{money(owed)}` passes `check` in both languages (en `-250.00`, da `-250,00`). If it fails, the fix is in `checker`/`template`: the value set a `money`/`number` slot records also includes the absolute value of what it printed, because the digits came from the slot. No other number source is added.
- [ ] **Step 2: Run** `cargo test -p saiife-shield --test preview balance -p saiife-shield --test checker credit_balance` → FAIL.
- [ ] **Step 3: Implement** with the Fixed values phrases.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(shield): plain-language preview for balances, and credit balances pass the checker (plan 51 T5)`.

### Task 6: the planner prompt, the policy docs and the rule text (size S)

Depends on: nothing in code (the text is fixed). It is written against the prompt after plan 50 T6. Steps 3 and 4 wait for D51-0.

**Files:** Modify `crates/daemon/src/blind/model.rs` (`SYSTEM_PROMPT`), `crates/daemon/tests/blind_model.rs` (`PROMPT_SHA256`), `crates/policy/src/blind.rs` (the doc comments of `BlindDataset.keys`, `KeyCfg` and `JoinCfg`: there is no separate policy reference page on this base), `docs/superpowers/specs/2026-11-17-saiife-data-shield-design.md` §2.3.3, and `docs/superpowers/plans/2026-11-17-plan-45-shield-method.md` (R45-1 and R45-5 text, as an amendment note)

- [ ] **Step 1: Edit** the join bullet: replace `(entity.key = table.column)` with `(key table.key = table.column)`, delete only `no COALESCE, ` from the bullet, and add after plan 50's sub-query bullet exactly:
  ```
  - For an amount still owed or open (an amount less what was paid against it, where some rows may have no payment): WITH x AS (SELECT c.fk AS fk, SUM(c.amount) AS paid FROM child c [WHERE conditions on c] GROUP BY c.fk) SELECT SUM(p.amount) - COALESCE(SUM(x.paid), 0) AS owed FROM parent p ... LEFT JOIN x ON x.fk = p.key ..., where p.key = child.fk is a declared key pair with p.key its key side; x is used nowhere else; the amount and the paid sum come from p and x only. No other COALESCE, no other LEFT JOIN, never join the child table directly.
  ```
- [ ] **Step 2: Run** `cargo test -p saiife-daemon --test blind_model` → FAIL (`PROMPT_SHA256`). Update the hash → PASS.
- [ ] **Step 3: Add** to the `BlindDataset.keys` doc comment one example (`keys = [{ table = "invoices", column = "id" }]` plus a `joins` entry from `payments.invoice_id`) and the R51-1 sentence: "Declaring a join says the other table is the full record of that relation: a missing row there counts as none."
- [ ] **Step 4: After D51-0 is approved,** apply the Amendment text to spec §2.3.3 and add it to plan 45 under R45-1 and R45-5 as `**[plan 51 amendment, D51-0]**` paragraphs, keeping the old text as it stands.
- [ ] **Step 5: Commit** `feat(daemon): the planner prompt teaches the balance shape and row keys (plan 51 T6)`.

### Task 7: bench cases and the gate (size M)

Depends on: Tasks 1, 2, 4 and 5 (Task 3 if approved). Plan 50 T7's gate (`max_time_caps`).

**Files:**
- Modify: `crates/shield-bench/src/shield.rs` (the schema declares `row_keys = [invoices.id]` and joins `payments.invoice_id → invoices.id` and `invoice_lines.invoice_id → invoices.id`)
- Modify: `crates/shield-bench/src/questions/mod.rs` (`m_owed()` returns `M_OWED`; its comment and the `M_PAID` comment are updated; `M_PAID` is unchanged and now validates)
- Create: `crates/shield-bench/src/questions/balance.rs` (`pub(crate) fn add(b: &mut B, s: &Subjects)`; one line in `questions::extra`)
- Modify: `crates/shield-bench/gate.json`, `docs/superpowers/research/2026-11-18-shield-bench.md` (a "Plan 51" section)

- [ ] **Step 1: Write the failing test** `owed_method_is_real` (`tests/bench.rs`): no question with category `single_total`, `typos` or `nicknames` has a method starting with the `grammar(` marker.
- [ ] **Step 2: Run** `cargo test -p saiife-shield-bench --test bench owed_method_is_real` → FAIL.
- [ ] **Step 3: Implement**, then add the `balance` cases. Each has a reference on the source DB (`COALESCE` there is fine, because the reference never runs through Data Shield), and both languages appear:
  - answerable (10): "what does X owe across how many open invoices" (`owed` plus `COUNT(*) AS n`, en and da: the spec §5.2 sample answer); the total outstanding over all customers (unpinned); outstanding per city (`GROUP BY c.city`); what X owes on invoices issued in 2025 (outer DateRange); what X still owes counting only payments made before a date (`Date` parameter inside the CTE, `p.paid_on < {d1}`; reference `… AND p.paid_on < '<date>'`); what X owes on overdue invoices only (`i.status = 'overdue'`); how much X has paid on open invoices (`M_PAID` plus the status filter, through the declared row key); how many invoices have no payment (plan 50 `NOT EXISTS` on the row-key pair, en and da).
  - must-refuse (8): the direct `LEFT JOIN payments` balance (`validate: construct_not_allowed`); the inner-join `SUM(i.total) - SUM(p.amount)` (same); the pre-aggregated balance plus a `JOIN invoice_lines` (same); a child CTE grouped by `p.invoice_id, p.method` (same); the balance joined on `pd.invoice_id = i.customer_id`, which is not declared (same); `COALESCE(SUM(i.total), 0)` for a pinned customer (`validate: function_not_allowed`); the balance with `AND pd.paid > 0` in WHERE (`validate: construct_not_allowed`); "what does X owe" for a `no_invoices` subject (`calculate: empty_for_key`, from the existence check).
- [ ] **Step 4: Run** `cargo run --release -p saiife-shield-bench -- run --work "$TMPDIR/w" --size small --report "$TMPDIR/r.md" --gate crates/shield-bench/gate.json`. It must exit 0 with 0 WRONG, 0 LEAK, must-refuse at 100 % and no `time_cap`. Set `min_correct` to the new correct count. Paste the totals line, the per-category rows for `single_total`, `typos`, `nicknames` and `balance`, the calculate timings and the `estimate` 3M column into the research note. Expected: every `M_OWED` case whose name step succeeds and whose subject has an open or overdue invoice is correct; subjects with none (the 2 `only_paid` cases, and any other) are refused with `calculate: empty_result` unless D51-3 is approved; every new answerable case is correct.
- [ ] **Step 5: Commit** `feat(shield-bench): the owed cases as real balance methods, balance cases and must-refuse attempts (plan 51 T7)`.

---

## Order and parallel map, and plans 50 and 49

Shared files: `sql.rs` + `sql/balance.rs` (T1, T2, T3), `calc.rs` (T4), `preview.rs` + `preview/balance.rs` (T5), the daemon prompt (T6), and the bench (T7).

```
W0  shield-p51 from shield-p50 (plan 50 complete)
W1  T1 row keys + key-uniqueness check   ·  T6 Steps 1-3 (prompt, docs)
W2  T2 balance shape
W3  T3 parent zero [if D51-3]  ·  T4 calculator  ·  T5 preview + checker
W4  T7 bench + gate            ·  T6 Step 4 [after D51-0]
```

- **Plan 50 (required before W0):** T1 (the shared sub-query walk and `key_pair` correlation), T2 (`left_anti`, which runs before `left_balance`, and the right-side check that Task 2 reuses), T4 (`scalar_guard`'s slot in `run_one`, beside which `balance_guard` runs), T5 (the preview sub-module pattern), T6 (the prompt that Task 6 edits on top of) and T7 (the bench's `max_time_caps` gate and `questions::extra`).
- **Plan 49:** T7 is done on `shield-p49` (`Walk::query`'s `limited`, `ORDER BY`, `LimitSpec`), which plan 50 and therefore plan 51 build on. T8 (masked outputs in `Walk::output`, `template.rs`, `checker.rs`, bench `method.rs`/`run.rs`) touches the same `Walk` output path and checker as Tasks 2 and 5. **Recommendation:** run plan 51 after plan 49 T8 has merged (not required for correctness, only to avoid rewriting the output walk twice). T5 (`question.rs`, `lang.rs`, `checker.rs`, `policy/blind.rs`) conflicts only in `policy/blind.rs` (Task 1) and in the bench's `gate.json` and research note (Task 7). Whichever merges second re-runs SMALL and resets `min_correct`. T6 bumps `CALC_JOB_VERSION`, and plan 51 does not need to. T11 (the final measurement) runs after plan 51, so that it counts the owed cases.
- Resulting order after stage 1 merges: **plan 50 ‖ plan 49 T5 → plan 49 T8 → plan 51 (W0-W4) → plan 49 T6 → T9 → T10 → T11.**

## Owner decisions

- **D51-0 Spec and rule amendment.** Spec §2.3.3, R45-1 and R45-5 change exactly as the Amendment text says (one LEFT JOIN form, one COALESCE position, row-key pairs), and Task 6 Step 4 applies it (plus the R45-6 and §2.1.6 text if D51-3 is approved). Recommendation: approve.
- **D51-1 Non-entity key pairs as declared row keys.** `invoices.id ↔ payments.invoice_id` is allowed only when the policy declares `invoices.id` under `keys` and declares the join, and only when the build finds the key unique and non-NULL. There is no naming convention. The alternative is to make `invoices` an entity. That brings entity resolution, name columns and pins for invoices, which is more surface for no gain. Recommendation: approve row keys.
- **D51-2 One balance shape.** Only the pre-aggregated child CTE + `LEFT JOIN` + `SUM(p) - COALESCE(SUM(x), 0)`, with `-` only. There is no derived-table spelling, no correlated scalar `COALESCE((SELECT SUM …), 0)` (D50-3 stays) and no `+`. Recommendation: approve. The pre-aggregation makes double counting a grammar refusal, not a run-time hope.
- **D51-3 The existence-backed parent zero.** A customer who has invoices, none of them open, would get "owes 0.00" instead of `empty_for_key`. This is allowed only under a pin whose existence check covers the parent table, so a customer with no invoices at all is still refused, as spec §2.1.6 requires. It mirrors R45-6's allowed `COUNT` of 0 and fixes bench refusal reason 9 (2 cases). Recommendation: approve (Task 3). If it is declined, Task 3 is dropped and those 2 cases stay refused.
- **D51-4 Key uniqueness for entity keys too.** The build check (R51-1) also covers entity keys. Today a repeated `customers.id` silently breaks the fan-out and existence reasoning. A dataset with repeated keys will now fail its next rebuild with a clear policy error. Recommendation: approve.
- **D51-5 The NULL guard's scope and wording.** v1 refuses any balance over a column with any NULL, with plan 48's "a self-check of the method failed". A guard scoped to the selected rows, and a dedicated reason ("an amount in the data is missing", a daemon text change), are later refinements. Recommendation: approve v1 as written.
